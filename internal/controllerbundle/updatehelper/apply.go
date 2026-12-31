// SPDX-License-Identifier: AGPL-3.0-only
package updatehelper

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/nexvirtualization/nex/internal/controllerbundle"
	"github.com/nexvirtualization/nex/internal/nexupdate"
)

// dbFiles are the Controller data the checkpoint keeps while a new release first runs against it.
var dbFiles = []string{"controller.db", "controller.db-wal", "controller.db-shm"}

var unitFiles = []string{"nex-controller.service", "nex-controller-update.path", "nex-controller-update.service"}

const checkpointComplete = "complete"

func (r *run) releasesDir() string { return r.h.p(optDir, "releases") }

func (r *run) checkpointDir() string { return r.h.p(controllerbundle.UpdateDir, "checkpoint") }

// recovery records the identity and progress of a switch before the Controller is stopped.
type recovery struct {
	Previous string `json:"previous"`
	Version  string `json:"version"`
	Sequence int    `json:"sequence"`
	Phase    string `json:"phase"`
}

func (r *run) saveRecovery(rec recovery) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return controllerbundle.WriteFileAtomic(r.h.p(controllerbundle.UpdateDir, recoveryFile), b, 0o600)
}

// refreshHelper replaces the independent recovery executable only after the candidate commits.
func (h *Helper) refreshHelper(version string) error {
	dir := h.p(optDir, "update-helper")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp := filepath.Join(dir, "nex-controller.new")
	os.Remove(tmp)
	if err := copyFile(h.p(optDir, "releases", version, "bin/nex-controller"), tmp, nil); err != nil {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	if err = f.Chmod(0o755); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(tmp, filepath.Join(dir, "nex-controller")); err != nil {
		return err
	}
	if err = controllerbundle.SyncDir(dir); err != nil {
		return err
	}
	return controllerbundle.SyncDir(h.p(optDir))
}

// syncTree persists extracted files and directory entries before the release is selected.
func syncTree(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := filepath.Join(dir, entry.Name())
		if entry.IsDir() {
			if err := syncTree(name); err != nil {
				return err
			}
		} else if entry.Type().IsRegular() {
			f, err := openRegular(name)
			if err != nil {
				return err
			}
			err = f.Sync()
			if closeErr := f.Close(); err == nil {
				err = closeErr
			}
			if err != nil {
				return err
			}
		}
	}
	return controllerbundle.SyncDir(dir)
}

// recover resolves an interrupted request before accepting another one. A sequence already
// ratcheted into state.json commits the new release even if the helper died before cleanup.
func (h *Helper) recover(ctx context.Context, offline bool) error {
	path := h.p(controllerbundle.UpdateDir, processingFile)
	b, err := readRegular(path, controllerbundle.MaxRequestBytes)
	if errors.Is(err, fs.ErrNotExist) {
		if _, err = os.Stat(h.p(controllerbundle.UpdateDir, recoveryFile)); err == nil {
			return errors.New("update recovery record exists without its request")
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	if err != nil {
		return err
	}
	req, err := controllerbundle.ParseRequest(b)
	if err != nil {
		return fmt.Errorf("interrupted update request is unreadable: %w", err)
	}
	r := &run{h: h, req: req}
	r.status, err = controllerbundle.ReadStatus(h.p(controllerbundle.UpdateDir, controllerbundle.StatusFile))
	if err != nil {
		return err
	}
	r.op = r.status.Operation
	if r.op == nil || r.op.ID != req.ID {
		started := h.now()
		r.op = &controllerbundle.Operation{ID: req.ID, Action: req.Action, State: "running", StartedAt: &started}
	}
	b, err = readRegular(h.p(controllerbundle.UpdateDir, recoveryFile), controllerbundle.MaxRequestBytes)
	if errors.Is(err, fs.ErrNotExist) {
		if r.op.Active() {
			if err = r.fail(errors.New("update interrupted before switching releases")); err != nil {
				return err
			}
		}
		return removeDurable(path)
	}
	if err != nil {
		return err
	}
	var rec recovery
	if err = json.Unmarshal(b, &rec); err != nil {
		return fmt.Errorf("update recovery record is unreadable: %w", err)
	}
	if rec.Previous == "" || rec.Version == "" || rec.Sequence <= 0 ||
		(rec.Phase != "switching" && rec.Phase != "starting" && rec.Phase != "rolling-back" && rec.Phase != "restored" && rec.Phase != "committed") {
		return errors.New("update recovery record is invalid")
	}
	if err = r.loadState(); err != nil {
		return err
	}
	if rec.Phase == "committed" && r.st.InstalledSequence < rec.Sequence {
		return errors.New("committed update is missing its installed sequence")
	}
	if rec.Phase != "restored" && r.st.InstalledSequence >= rec.Sequence {
		if err = r.saveState(); err != nil {
			return err
		}
		if err = h.refreshHelper(rec.Version); err != nil {
			return err
		}
		r.status.Available = nil
		if err = r.finish("succeeded", "Updated to version "+rec.Version, ""); err != nil {
			return err
		}
		if err = os.RemoveAll(r.checkpointDir()); err != nil {
			return err
		}
		r.prune(rec.Version, rec.Previous)
		if err = removeDurable(h.p(controllerbundle.UpdateDir, recoveryFile)); err != nil {
			return err
		}
	} else if err = r.rollback(errors.New("update interrupted"), rec, offline); err != nil {
		return err
	}
	return removeDurable(path)
}

// apply downloads, unpacks and switches to rel. Until the Controller is stopped a failure changes nothing and
// is reported as failed; afterwards it is rolled back.
func (r *run) apply(ctx context.Context, rel *release) error {
	h := r.h
	r.stage("downloading", "Downloading version "+rel.version)
	blob, err := nexupdate.FetchBlob(ctx, rel.src, rel.comp, h.p(controllerbundle.UpdateDir, "download"), r.progress)
	if err != nil {
		return err
	}
	r.stage("unpacking", "Unpacking version "+rel.version)
	partial := filepath.Join(r.releasesDir(), rel.version+".partial")
	final := filepath.Join(r.releasesDir(), rel.version)
	defer os.RemoveAll(partial)
	if err = unpack(blob, partial, "nex-controller-"+rel.version); err != nil {
		return err
	}
	if err = r.validateRelease(partial, rel); err != nil {
		return err
	}
	if err = syncTree(partial); err != nil {
		return err
	}
	previous, err := os.Readlink(h.p(optDir, "current"))
	if err != nil {
		return fmt.Errorf("cannot read the current release: %w", err)
	}
	if filepath.Base(previous) == rel.version {
		return errors.New("that version is already installed")
	}
	if err = os.RemoveAll(final); err == nil {
		err = os.Rename(partial, final)
	}
	if err != nil {
		return err
	}
	if err = controllerbundle.SyncDir(r.releasesDir()); err != nil {
		return err
	}
	if err = r.switchTo(ctx, rel, previous); err != nil {
		return err
	}
	os.RemoveAll(h.p(controllerbundle.UpdateDir, "download"))
	return nil
}

// switchTo stops the Controller, checkpoints its data, points current at the new release and starts it. A
// Controller that does not become healthy is stopped again and the checkpoint and previous release restored.
func (r *run) switchTo(ctx context.Context, rel *release, previous string) error {
	h := r.h
	r.stage("stopping", "Stopping the Controller")
	// The data directory belongs to the unprivileged Controller: refuse links and special files before anything stops.
	if err := r.checkData(); err != nil {
		return err
	}
	rec := recovery{Previous: previous, Version: rel.version, Sequence: rel.sequence, Phase: "switching"}
	if err := r.saveRecovery(rec); err != nil {
		return err
	}
	if err := h.systemctl(ctx, "stop", service); err != nil {
		return err
	}
	err := r.checkpoint()
	if err == nil {
		r.stage("switching", "Starting version "+rel.version)
		err = h.switchCurrent(filepath.Join("releases", rel.version))
	}
	if err == nil {
		err = h.syncUnits(ctx, filepath.Join(r.releasesDir(), rel.version))
	}
	if err == nil {
		rec.Phase = "starting"
		err = r.saveRecovery(rec)
	}
	if err == nil {
		err = h.systemctl(ctx, "start", service)
	}
	if err == nil {
		r.stage("health", "Waiting for the Controller to answer")
		err = r.waitHealthy(ctx)
	}
	if err != nil {
		return r.rollback(err, rec, false)
	}
	r.st.InstalledSequence = rel.sequence
	if err = r.saveState(); err != nil {
		return err
	}
	rec.Phase = "committed"
	if err = r.saveRecovery(rec); err != nil {
		return err
	}
	if err = h.refreshHelper(rel.version); err != nil {
		return err
	}
	r.status.Available = nil
	if err = r.finish("succeeded", "Updated to version "+rel.version, ""); err != nil {
		return err
	}
	if err = os.RemoveAll(r.checkpointDir()); err != nil {
		return err
	}
	r.prune(rel.version, previous)
	return removeDurable(h.p(controllerbundle.UpdateDir, recoveryFile))
}

// rollback returns to the previous release and the checkpointed data after cause, and records the outcome.
// It runs on its own deadline so an interrupted helper still tries to leave a running Controller.
func (r *run) rollback(cause error, rec recovery, offline bool) error {
	h := r.h
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	r.stage("rolling back", "Restoring the previous release")
	fail := func(err error) error {
		detail := fmt.Sprintf("%v; rollback: %v", cause, err)
		if saveErr := r.finish("failed", "The update failed and the previous release could not be restored", detail); saveErr != nil {
			return errors.Join(err, saveErr)
		}
		return fmt.Errorf("rollback: %w", err)
	}
	if rec.Phase != "restored" {
		rec.Phase = "rolling-back"
		if err := r.saveRecovery(rec); err != nil {
			return fail(err)
		}
		if !offline {
			if err := h.systemctl(ctx, "stop", service); err != nil {
				return fail(err)
			}
		}
		if err := r.restoreCheckpoint(); err != nil {
			return fail(err)
		}
		if err := h.switchCurrent(rec.Previous); err != nil {
			return fail(err)
		}
		if err := h.syncUnits(ctx, filepath.Join(h.p(optDir), rec.Previous)); err != nil {
			return fail(err)
		}
		rec.Phase = "restored"
		if err := r.saveRecovery(rec); err != nil {
			return fail(err)
		}
	}
	if !offline {
		if err := h.systemctl(ctx, "start", service); err != nil {
			return fail(err)
		}
	}
	if err := r.finish("rolled_back", "The update was rolled back to the previous release", cause.Error()); err != nil {
		return err
	}
	if err := os.RemoveAll(r.checkpointDir()); err != nil {
		return err
	}
	if err := os.RemoveAll(filepath.Join(r.releasesDir(), rec.Version)); err != nil {
		return err
	}
	return removeDurable(h.p(controllerbundle.UpdateDir, recoveryFile))
}

// prune keeps the new and the previous release and removes the rest.
func (r *run) prune(keep ...string) {
	entries, _ := os.ReadDir(r.releasesDir())
	for _, e := range entries {
		if e.Name() != keep[0] && e.Name() != filepath.Base(keep[1]) {
			os.RemoveAll(filepath.Join(r.releasesDir(), e.Name()))
		}
	}
}

// switchCurrent atomically points /opt/nex-controller/current at target (relative to /opt/nex-controller).
func (h *Helper) switchCurrent(target string) error {
	link := h.p(optDir, "current")
	tmp := link + ".new"
	os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, link); err != nil {
		os.Remove(tmp)
		return err
	}
	return controllerbundle.SyncDir(filepath.Dir(link))
}

// syncUnits installs the release's unit files when they differ from the installed ones.
func (h *Helper) syncUnits(ctx context.Context, releaseDir string) error {
	changed := false
	for _, name := range unitFiles {
		want, err := os.ReadFile(filepath.Join(releaseDir, "lib", "systemd", name))
		if err != nil {
			return err
		}
		if have, _ := os.ReadFile(h.p(unitDir, name)); bytes.Equal(have, want) {
			continue
		}
		if err = controllerbundle.WriteFileAtomic(h.p(unitDir, name), want, 0o644); err != nil {
			return err
		}
		changed = true
	}
	if changed {
		return h.systemctl(ctx, "daemon-reload")
	}
	return nil
}

// checkpoint copies the Controller's database files to the helper's directory. The complete marker says the
// copy can be trusted for a restore.
func (r *run) checkpoint() error {
	dir := r.checkpointDir()
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, name := range dbFiles {
		if err := copyFile(r.h.p(dataDir, name), filepath.Join(dir, name), nil); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("checkpoint of %s: %w", name, err)
		}
	}
	if err := controllerbundle.WriteFileAtomic(filepath.Join(dir, checkpointComplete), nil, 0o600); err != nil {
		return err
	}
	return controllerbundle.SyncDir(r.h.updateDir())
}

// restoreCheckpoint puts the checkpointed database files back, owned like the data directory. Without a
// complete checkpoint the data was never touched and nothing is restored.
func (r *run) restoreCheckpoint() error {
	dir := r.checkpointDir()
	if _, err := os.Stat(filepath.Join(dir, checkpointComplete)); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	info, err := os.Stat(r.h.p(dataDir))
	if err != nil {
		return err
	}
	owner, _ := info.Sys().(*syscall.Stat_t)
	for _, name := range dbFiles {
		dst := r.h.p(dataDir, name)
		if err = os.Remove(dst); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err = copyFile(filepath.Join(dir, name), dst, owner); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("restoring %s: %w", name, err)
		}
	}
	return controllerbundle.SyncDir(r.h.p(dataDir))
}

// checkData refuses a database file that is not a regular file. The data directory is writable by the
// unprivileged Controller, so a link there would make the root helper copy (and later restore) a file it chose.
func (r *run) checkData() error {
	for _, name := range dbFiles {
		info, err := os.Lstat(r.h.p(dataDir, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s in the Controller data directory is not a regular file", name)
		}
	}
	return nil
}

// openRegular opens a regular file without following a link and checks the opened file is the one inspected.
func openRegular(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	if opened, err := f.Stat(); err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		f.Close()
		return nil, errors.New("file changed while it was opened")
	}
	return f, nil
}

// copyFile copies a regular file src to a new file dst; owner, when set, owns dst.
func copyFile(src, dst string, owner *syscall.Stat_t) error {
	in, err := openRegular(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if owner != nil {
		err = out.Chown(int(owner.Uid), int(owner.Gid))
	}
	if err == nil {
		_, err = io.Copy(out, in)
	}
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}

// waitHealthy connects to the configured listener and pins the installed certificate.
func (r *run) waitHealthy(ctx context.Context) error {
	pemBytes, err := os.ReadFile(r.h.p(tlsCert))
	if err != nil {
		return err
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		return errors.New("tls.crt holds no certificate")
	}
	host, port, err := net.SplitHostPort(r.cfg.Listen)
	if err != nil {
		return err
	}
	if host == "" {
		host = "127.0.0.1"
	} else if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		if ip.To4() == nil {
			host = "::1"
		} else {
			host = "127.0.0.1"
		}
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS12, InsecureSkipVerify: true,
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) == 0 || !bytes.Equal(s.PeerCertificates[0].Raw, block.Bytes) {
				return errors.New("the Controller does not present the installed certificate")
			}
			return nil
		}}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	deadline := time.Now().Add(r.h.HealthTimeout)
	for {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+net.JoinHostPort(host, port)+"/", nil)
		resp, err := client.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode < 500 {
				return nil
			}
			err = fmt.Errorf("the Controller answered %s", resp.Status)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the new release did not become healthy: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(r.h.HealthInterval):
		}
	}
}
