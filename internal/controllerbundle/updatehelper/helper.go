// SPDX-License-Identifier: AGPL-3.0-only

// Package updatehelper is `nex-controller update-helper`: the root half of updating a Controller installed from
// the bundle. The unprivileged Controller only writes /var/lib/nex-controller/update-request.json; this helper,
// started by nex-controller-update.path, consumes it, verifies the release with the same trust chain, channel
// replay and floor rules as Nex Core's update engine, and for apply unpacks the new release, switches
// /opt/nex-controller/current and restarts the Controller, restoring the previous release and data when the
// new one does not become healthy.
package updatehelper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/nexvirtualization/nex/internal/controllerbundle"
	"github.com/nexvirtualization/nex/internal/nexupdate"
)

// Paths of an installed bundle, below Helper.Root.
const (
	optDir         = "/opt/nex-controller"
	installConf    = "/etc/nex-controller/install.conf"
	tlsCert        = "/etc/nex-controller/tls.crt"
	dataDir        = "/var/lib/nex-controller"
	unitDir        = "/etc/systemd/system"
	service        = "nex-controller.service"
	processingFile = "processing.json"
	recoveryFile   = "recovery.json"
	stateFile      = "state.json"
)

// Helper runs one update request. Root prefixes every path so tests run without root; Exec runs systemctl.
type Helper struct {
	Root string
	Exec func(ctx context.Context, name string, args ...string) error
	// Source replaces the update server of install.conf (tests).
	Source         nexupdate.Source
	Now            func() time.Time
	HealthTimeout  time.Duration
	HealthInterval time.Duration
	// StallTimeout is how long a connection to the update server may stay silent; 0 means the default.
	StallTimeout time.Duration
}

// New is a Helper for the real host.
func New() *Helper {
	return &Helper{Exec: execCommand, Now: time.Now, HealthTimeout: 5 * time.Minute, HealthInterval: 2 * time.Second}
}

func execCommand(ctx context.Context, name string, args ...string) error {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (h *Helper) p(parts ...string) string {
	return filepath.Join(append([]string{h.Root}, parts...)...)
}

func (h *Helper) updateDir() string { return h.p(controllerbundle.UpdateDir) }

func (h *Helper) systemctl(ctx context.Context, args ...string) error {
	return h.Exec(ctx, "systemctl", args...)
}

// state is the helper's own durable record, state.json: what only ever ratchets forward.
type state struct {
	TrustVersion  int `json:"trust_version"`
	RollbackFloor int `json:"rollback_floor"`
	// Replay is the newest channel pointer accepted per update source and channel.
	Replay map[string]replayPoint `json:"replay"`
	// InstalledSequence is the release sequence of the installed bundle: the installer seeds it from the
	// first-install pointer and every successful apply raises it. It is the no-downgrade floor, so a state
	// without it (0) refuses every release.
	InstalledSequence int `json:"installed_sequence"`
}

type replayPoint struct {
	Serial int    `json:"serial"`
	SHA    string `json:"manifest_sha256,omitempty"`
}

// run is one request being processed.
type run struct {
	h        *Helper
	req      controllerbundle.Request
	cfg      controllerbundle.InstallConfig
	st       state
	status   controllerbundle.Status
	op       *controllerbundle.Operation
	current  string // version of the running release
	lastBeat time.Time
}

func (h *Helper) now() time.Time { return h.Now().UTC() }

func (h *Helper) lock(nonblock bool) (*os.File, error) {
	if err := os.MkdirAll(h.updateDir(), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(h.p(controllerbundle.UpdateDir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	flags := syscall.LOCK_EX
	if nonblock {
		flags |= syscall.LOCK_NB
	}
	if err = syscall.Flock(int(f.Fd()), flags); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func removeDurable(path string) error {
	if err := os.Remove(path); err != nil {
		return err
	}
	return controllerbundle.SyncDir(filepath.Dir(path))
}

// RecoverBeforeStart is the Controller's root-only startup gate. It restores offline
// when no updater is running; an updater may start the Controller only after its
// journal says the candidate or restored release is ready.
func (h *Helper) RecoverBeforeStart(ctx context.Context) error {
	lock, err := h.lock(true)
	if err == nil {
		defer lock.Close()
		return h.recover(ctx, true)
	}
	if !errors.Is(err, syscall.EWOULDBLOCK) {
		return err
	}
	b, err := readRegular(h.p(controllerbundle.UpdateDir, recoveryFile), controllerbundle.MaxRequestBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var rec recovery
	if err = json.Unmarshal(b, &rec); err != nil {
		return err
	}
	if rec.Phase != "starting" && rec.Phase != "restored" && rec.Phase != "committed" {
		return errors.New("Controller startup blocked while an update is switching")
	}
	return nil
}

// Process handles pending requests after recovery. Ordinary request failures are
// reported in status; an unfinished recovery returns an error so systemd retries.
func (h *Helper) Process(ctx context.Context) (result error) {
	lock, err := h.lock(false)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := h.recover(ctx, false); err != nil {
		return err
	}
	req, found, err := h.consume()
	if !found || err != nil {
		return err
	}
	r := &run{h: h, req: req}
	defer func() {
		if result != nil {
			return
		}
		if _, err := os.Stat(h.p(controllerbundle.UpdateDir, recoveryFile)); err == nil {
			result = errors.New("update recovery remains unfinished")
			return
		} else if !errors.Is(err, fs.ErrNotExist) {
			result = err
			return
		}
		status, err := controllerbundle.ReadStatus(h.p(controllerbundle.UpdateDir, controllerbundle.StatusFile))
		if err != nil {
			result = err
			return
		}
		if status.Operation == nil || status.Operation.ID != req.ID || status.Operation.Active() ||
			status.Operation.FinishedAt == nil || r.op == nil || r.op.StartedAt == nil ||
			status.Operation.StartedAt == nil || !status.Operation.StartedAt.Equal(*r.op.StartedAt) {
			result = errors.New("update terminal status was not recorded")
			return
		}
		result = removeDurable(h.p(controllerbundle.UpdateDir, processingFile))
	}()
	r.status, _ = controllerbundle.ReadStatus(h.p(controllerbundle.UpdateDir, controllerbundle.StatusFile))
	r.current = h.installedVersion()
	started := h.now()
	r.op = &controllerbundle.Operation{ID: req.ID, Action: req.Action, State: "running", Stage: "starting", FromVersion: r.current, StartedAt: &started}
	if err = r.save(); err != nil {
		return err
	}
	if err = r.execute(ctx); err != nil {
		if r.op.State != "failed" {
			if saveErr := r.fail(err); saveErr != nil {
				return saveErr
			}
		}
		if _, statErr := os.Stat(h.p(controllerbundle.UpdateDir, recoveryFile)); statErr == nil {
			return err
		} else if !errors.Is(statErr, fs.ErrNotExist) {
			return statErr
		}
		return nil
	}
	return nil
}

func (h *Helper) installedVersion() string {
	b, err := os.ReadFile(h.p(optDir, "current", "VERSION"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// consume takes the request out of the Controller's directory before anything else, even when it is bad, so a
// request the helper cannot handle never retriggers the path unit. It refuses links, non-regular files and
// anything over MaxRequestBytes. The renamed file sits in a root-owned directory, so what is checked is what
// is read.
func (h *Helper) consume() (controllerbundle.Request, bool, error) {
	dst := h.p(controllerbundle.UpdateDir, processingFile)
	if err := os.MkdirAll(h.updateDir(), 0o755); err != nil {
		return controllerbundle.Request{}, false, err
	}
	src := h.p(dataDir, controllerbundle.RequestFile)
	if err := os.Rename(src, dst); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return controllerbundle.Request{}, false, nil
		}
		os.RemoveAll(src)
		return controllerbundle.Request{}, false, fmt.Errorf("cannot take the update request: %w", err)
	}
	if err := controllerbundle.SyncDir(h.updateDir()); err != nil {
		return controllerbundle.Request{}, false, err
	}
	if err := controllerbundle.SyncDir(filepath.Dir(src)); err != nil {
		return controllerbundle.Request{}, false, err
	}
	b, err := readRegular(dst, controllerbundle.MaxRequestBytes)
	if err != nil {
		os.RemoveAll(dst)
		return controllerbundle.Request{}, false, fmt.Errorf("update request refused: %w", err)
	}
	req, err := controllerbundle.ParseRequest(b)
	if err != nil {
		os.Remove(dst)
		return controllerbundle.Request{}, false, fmt.Errorf("update request refused: %w", err)
	}
	return req, true, nil
}

// readRegular reads a regular file of at most limit bytes without following a link.
func readRegular(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if info.Size() > limit {
		return nil, errors.New("file is too large")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if opened, err := f.Stat(); err != nil || !os.SameFile(info, opened) {
		return nil, errors.New("file changed while it was opened")
	}
	return io.ReadAll(io.LimitReader(f, limit))
}

func (r *run) execute(ctx context.Context) error {
	cfg, err := controllerbundle.ReadInstallConfig(r.h.p(installConf))
	if err != nil {
		return err
	}
	r.cfg = cfg
	if err = r.loadState(); err != nil {
		return err
	}
	r.stage("verifying", "Checking the update server")
	rel, err := r.verify(ctx)
	if err != nil {
		return err
	}
	r.status.CheckedAt = new(r.h.now())
	newer := r.newer(rel)
	r.status.Available = nil
	if newer {
		r.status.Available = &controllerbundle.Available{Version: rel.version, Sequence: rel.sequence}
	}
	if r.req.Action == "check" {
		r.op.ToVersion = ""
		detail := "The Controller is up to date"
		if newer {
			r.op.ToVersion, detail = rel.version, "Version "+rel.version+" is available"
		}
		return r.finish("succeeded", detail, "")
	}
	if !newer {
		return errors.New("there is no newer Controller release to install")
	}
	r.op.ToVersion = rel.version
	return r.apply(ctx, rel)
}

// newer reports whether rel is an update: only a higher sequence than the installed one is. verify has already
// refused a state that records no installed sequence, so the comparison never falls back to version strings.
func (r *run) newer(rel *release) bool {
	return rel.sequence > r.st.InstalledSequence
}

func (r *run) loadState() error {
	b, err := os.ReadFile(r.h.p(controllerbundle.UpdateDir, stateFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err == nil {
		err = json.Unmarshal(b, &r.st)
	}
	if err != nil {
		return fmt.Errorf("the update state file is unreadable; it is kept because it stops older releases from being reinstalled: %w", err)
	}
	return nil
}

func (r *run) saveState() error {
	b, _ := json.Marshal(r.st)
	return controllerbundle.WriteFileAtomic(r.h.p(controllerbundle.UpdateDir, stateFile), b, 0o600)
}

// save writes status.json atomically.
func (r *run) save() error {
	r.status.Operation = r.op
	r.status.UpdatedAt = r.h.now()
	b, _ := json.Marshal(r.status)
	r.lastBeat = r.status.UpdatedAt
	return controllerbundle.WriteFileAtomic(r.h.p(controllerbundle.UpdateDir, controllerbundle.StatusFile), b, 0o644)
}

func (r *run) stage(stage, detail string) {
	r.op.State, r.op.Stage, r.op.Detail = "running", stage, detail
	r.save()
}

// progress records download progress at most every 10 seconds; it doubles as the heartbeat that tells the
// Controller the helper is alive.
func (r *run) progress(done, total int64) {
	if r.h.now().Sub(r.lastBeat) >= 10*time.Second {
		r.stage("downloading", fmt.Sprintf("Downloaded %d of %d MiB", done>>20, total>>20))
	}
}

func (r *run) finish(state, detail, errMsg string) error {
	r.op.State, r.op.Detail, r.op.Error, r.op.FinishedAt = state, detail, errMsg, new(r.h.now())
	return r.save()
}

func (r *run) fail(err error) error {
	return r.finish("failed", r.op.Detail, err.Error())
}

func (r *run) source() nexupdate.Source {
	if r.h.Source != nil {
		return r.h.Source
	}
	base := r.cfg.UpdatesURL
	if base == "" {
		base = nexupdate.DefaultBaseURL
	}
	return nexupdate.HTTPSource{Base: base, Client: newHTTPClient(r.h.StallTimeout)}
}
