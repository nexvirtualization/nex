// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/nexvirtualization/nex/internal/controllerbundle"
	"github.com/nexvirtualization/nex/internal/version"
)

// A Controller installed from the bundle updates through a root helper (nex-controller update-helper), not
// through a host. This side only writes the request file the helper's path unit watches and reports the
// status the helper writes; it verifies, downloads and installs nothing.

// bundleUpdateDir is the root-owned directory holding the helper's status.json.
func (c *Controller) bundleUpdateDir() string {
	if c.cfg.BundleUpdateDir != "" {
		return c.cfg.BundleUpdateDir
	}
	return controllerbundle.UpdateDir
}

func (c *Controller) bundleRequestPath() string {
	return filepath.Join(c.cfg.DataDir, controllerbundle.RequestFile)
}

// bundleView is GET /api/v1/controller/updates of a bundle-installed Controller.
type bundleView struct {
	Mode   string `json:"mode"`
	Bundle struct {
		Version   string                      `json:"version"`
		Channel   string                      `json:"channel"`
		Available *controllerbundle.Available `json:"available"`
		CheckedAt *time.Time                  `json:"checked_at"`
		Operation *controllerbundle.Operation `json:"operation"`
	} `json:"bundle"`
}

// bundleOperation reports a queued request until the helper consumes it. A missing heartbeat
// marks a running operation as failed, but cannot abandon a request the helper can still execute.
func (c *Controller) bundleOperation() (controllerbundle.Status, *controllerbundle.Operation, error) {
	status, err := controllerbundle.ReadStatus(filepath.Join(c.bundleUpdateDir(), controllerbundle.StatusFile))
	if err != nil {
		return status, nil, err
	}
	if req, mtime, ok := c.pendingBundleRequest(); ok {
		return status, &controllerbundle.Operation{ID: req.ID, Action: req.Action, State: "pending", FromVersion: version.Display(), StartedAt: &mtime}, nil
	}
	op := status.Operation
	if op != nil && op.Active() && time.Since(status.UpdatedAt) > controllerbundle.StaleAfter {
		stale := *op
		stale.State, stale.Error, stale.FinishedAt = "failed", "the update helper stopped responding", &status.UpdatedAt
		op = &stale
	}
	return status, op, nil
}

// pendingBundleRequest reads the request file the helper has not consumed yet. Anything but a small regular
// file holding a valid request is not pending: the helper consumes and discards it.
func (c *Controller) pendingBundleRequest() (controllerbundle.Request, time.Time, bool) {
	path := c.bundleRequestPath()
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > controllerbundle.MaxRequestBytes {
		return controllerbundle.Request{}, time.Time{}, false
	}
	f, err := os.Open(path)
	if err != nil {
		return controllerbundle.Request{}, time.Time{}, false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, controllerbundle.MaxRequestBytes))
	if err != nil {
		return controllerbundle.Request{}, time.Time{}, false
	}
	req, err := controllerbundle.ParseRequest(b)
	return req, info.ModTime(), err == nil
}

// bundleUpdates implements GET /api/v1/controller/updates of a bundle-installed Controller.
func (c *Controller) bundleUpdates(w http.ResponseWriter) {
	c.bundleMu.Lock()
	status, op, err := c.bundleOperation()
	c.bundleMu.Unlock()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the update status cannot be read")
		return
	}
	var v bundleView
	v.Mode = "bundle"
	v.Bundle.Version, v.Bundle.Channel = version.Display(), c.cfg.Bundle.Channel
	v.Bundle.Available, v.Bundle.CheckedAt, v.Bundle.Operation = status.Available, status.CheckedAt, op
	write(w, http.StatusOK, v)
}

// bundleUpdateRequest implements POST /api/v1/controller/updates/{action} of a bundle-installed Controller:
// it asks the helper to check or apply and returns without waiting.
func (c *Controller) bundleUpdateRequest(w http.ResponseWriter, user, credential, action, requestID, hostID string) {
	if hostID != "" {
		fail(w, http.StatusBadRequest, "host_id does not apply to a Controller installed from the bundle")
		return
	}
	req := controllerbundle.Request{ID: requestID, Action: action}
	if err := req.Valid(); err != nil {
		fail(w, http.StatusBadRequest, "the action is check or apply and request_id must be 8 to 64 letters, digits, - or _")
		return
	}
	c.bundleMu.Lock()
	defer c.bundleMu.Unlock()
	_, op, err := c.bundleOperation()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the update status cannot be read")
		return
	}
	if op != nil && op.ID == req.ID {
		if op.Action != action {
			fail(w, http.StatusConflict, "request_id was already used for a different update action")
			return
		}
		write(w, http.StatusOK, map[string]any{"mode": "bundle", "action": action, "operation": op})
		return
	}
	if op != nil && op.Active() {
		fail(w, http.StatusConflict, "a Controller update is already in progress")
		return
	}
	b, _ := json.Marshal(req)
	started := time.Now().UTC()
	if err = controllerbundle.WriteFileAtomic(c.bundleRequestPath(), b, 0o600); err != nil {
		fail(w, http.StatusInternalServerError, "the update request cannot be written")
		return
	}
	tx, err := c.db.Begin()
	if err == nil {
		defer tx.Rollback()
		if err = c.audit(tx, user, credential, "controller-update-"+action, req.ID); err == nil {
			err = tx.Commit()
		}
	}
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller could not save the audit record")
		return
	}
	pending := controllerbundle.Operation{ID: req.ID, Action: action, State: "pending", FromVersion: version.Display(), StartedAt: &started}
	write(w, http.StatusAccepted, map[string]any{"mode": "bundle", "action": action, "operation": pending})
}
