// SPDX-License-Identifier: AGPL-3.0-only

// Package controllerbundle holds what the bundle-installed Nex Controller and its root update helper
// share: install.conf, the update request the Controller writes and the status the helper reports.
// The Controller only writes requests and reads status; the helper (internal/controllerbundle/updatehelper)
// does the work as root.
package controllerbundle

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// UpdateDir is root-owned: the helper's status, trust chain, floors and data checkpoint.
	UpdateDir  = "/var/lib/nex-controller-update"
	StatusFile = "status.json"
	// RequestFile is written by the Controller into its own data directory.
	RequestFile = "update-request.json"
	// MaxRequestBytes caps a request: it carries only an id and an action.
	MaxRequestBytes = 4 << 10
	// StaleAfter bounds a running operation's heartbeat age. A queued request remains
	// pending until consumed because the helper can still execute it.
	StaleAfter = 30 * time.Minute

	maxStatusBytes = 64 << 10
)

// InstallConfig is /etc/nex-controller/install.conf, written by the installer.
type InstallConfig struct {
	Method     string
	Channel    string
	UpdatesURL string
	Listen     string
}

// ReadInstallConfig reads and validates install.conf: the method must be bundle.
func ReadInstallConfig(path string) (InstallConfig, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return InstallConfig{}, err
	}
	var c InstallConfig
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		key, value, ok := strings.Cut(line, "=")
		if line == "" || strings.HasPrefix(line, "#") || !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "method":
			c.Method = strings.TrimSpace(value)
		case "channel":
			c.Channel = strings.TrimSpace(value)
		case "updates_url":
			c.UpdatesURL = strings.TrimSpace(value)
		case "listen":
			c.Listen = strings.TrimSpace(value)
		}
	}
	if c.Method != "bundle" {
		return InstallConfig{}, fmt.Errorf("%s: method must be bundle", path)
	}
	if c.Channel != "stable" && c.Channel != "dev" {
		return InstallConfig{}, fmt.Errorf("%s: channel must be stable or dev", path)
	}
	if _, port, err := net.SplitHostPort(c.Listen); err != nil {
		return InstallConfig{}, fmt.Errorf("%s: listen must be host:port or :port", path)
	} else if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return InstallConfig{}, fmt.Errorf("%s: listen has an invalid port", path)
	}
	return c, nil
}

var requestIDRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{7,63}$`)

// ValidRequestID is the same idempotency-key rule the appliance update path applies.
func ValidRequestID(id string) bool { return requestIDRE.MatchString(id) }

// Request is update-request.json: the only thing the unprivileged Controller can ask of the helper.
type Request struct {
	ID     string `json:"id"`
	Action string `json:"action"`
}

// Valid reports whether the request names a usable id and action.
func (r Request) Valid() error {
	if !ValidRequestID(r.ID) || r.Action != "check" && r.Action != "apply" {
		return errors.New("the update request needs a valid id and the action check or apply")
	}
	return nil
}

// ParseRequest decodes a request strictly: one object, known fields only.
func ParseRequest(b []byte) (Request, error) {
	var r Request
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil || d.More() {
		return Request{}, errors.New("the update request is malformed")
	}
	return r, r.Valid()
}

// Operation is one check or apply, as the API reports it.
type Operation struct {
	ID          string     `json:"id"`
	Action      string     `json:"action"`
	State       string     `json:"state"` // pending, running, succeeded, failed, rolled_back
	Stage       string     `json:"stage"`
	Detail      string     `json:"detail"`
	Error       string     `json:"error"`
	FromVersion string     `json:"from_version"`
	ToVersion   string     `json:"to_version"`
	StartedAt   *time.Time `json:"started_at"`
	FinishedAt  *time.Time `json:"finished_at"`
}

// Active reports whether the operation has not finished.
func (o Operation) Active() bool { return o.State == "pending" || o.State == "running" }

// Available is the newest release the last successful check found.
type Available struct {
	Version  string `json:"version"`
	Sequence int    `json:"sequence"`
}

// Status is status.json, written atomically by the helper at every stage.
type Status struct {
	Available *Available `json:"available"`
	CheckedAt *time.Time `json:"checked_at"`
	Operation *Operation `json:"operation"`
	UpdatedAt time.Time  `json:"updated_at"`
}

// ReadStatus reads status.json; a missing file is a Controller that was never checked.
func ReadStatus(path string) (Status, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return Status{}, nil
	}
	if err != nil {
		return Status{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxStatusBytes {
		return Status{}, errors.New("status.json is not a regular file of a sane size")
	}
	f, err := os.Open(path)
	if err != nil {
		return Status{}, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxStatusBytes))
	if err != nil {
		return Status{}, err
	}
	var s Status
	if err = json.Unmarshal(b, &s); err != nil {
		return Status{}, err
	}
	return s, nil
}

// WriteFileAtomic writes b to path through a temporary file and a rename.
func WriteFileAtomic(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err == nil {
		err = SyncDir(filepath.Dir(path))
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// SyncDir makes directory entry changes durable.
func SyncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
