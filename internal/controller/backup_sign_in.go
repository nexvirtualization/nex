// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"net/http"
	"net/url"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// A Google sign-in runs on the cluster master and lives in its memory. These handlers only pass it on:
// the requests carry the app's secret and Google's code, so nothing here is stored, queued or logged.

func (c *Controller) startBackupSignIn(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body protocol.BackupSignInRequest
	if !decode(w, r, &body) {
		return
	}
	c.relayBackupSignIn(w, r, http.StatusAccepted, protocol.BackupSignInStartAction, protocol.BackupSignInCall{Start: &body})
}

func (c *Controller) completeBackupSignIn(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body protocol.BackupSignInAnswer
	if !decode(w, r, &body) {
		return
	}
	c.relayBackupSignIn(w, r, http.StatusAccepted, protocol.BackupSignInCompleteAction, protocol.BackupSignInCall{RequestID: r.PathValue("request_id"), Answer: &body})
}

func (c *Controller) cancelBackupSignIn(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.relayBackupSignIn(w, r, http.StatusOK, protocol.BackupSignInCancelAction, protocol.BackupSignInCall{RequestID: r.PathValue("request_id")})
}

func (c *Controller) relayBackupSignIn(w http.ResponseWriter, r *http.Request, success int, action string, call protocol.BackupSignInCall) {
	if err := call.Valid(action); err != nil {
		fail(w, 400, err.Error())
		return
	}
	cluster := r.PathValue("id")
	master, ok := c.freshBackupMaster(w, cluster)
	if !ok {
		return
	}
	// The relay has its own ID: the sign-in's repeats, and a repeated active one is refused.
	result, ok := c.relayClusterRequest(w, r, protocol.ClusterRequest{RequestID: random(), ClusterID: cluster, HostID: master, Action: action, BackupSignIn: &call})
	switch {
	case !ok:
	case result.Status == "succeeded":
		write(w, success, result.BackupSignIn)
	case result.Error == protocol.BackupSignInUnknown:
		fail(w, 404, result.Error)
	default:
		fail(w, 409, result.Error)
	}
}

func (c *Controller) backupSignIn(w http.ResponseWriter, r *http.Request, user, csrf string) {
	id := r.PathValue("request_id")
	if !protocol.ValidSnapshotOperationID(id) {
		fail(w, 400, protocol.BackupSignInUnknown)
		return
	}
	master, ok := c.freshBackupMaster(w, r.PathValue("id"))
	if !ok {
		return
	}
	status, body, _, ok := c.askAgent(w, r, master, "/backup-sign-in", url.Values{"request_id": {id}}, "sign-in status")
	if !ok {
		return
	}
	var view protocol.BackupSignIn
	switch {
	case status == 404:
		fail(w, 404, protocol.BackupSignInUnknown)
	case status != 200:
		fail(w, 503, "The cluster master cannot answer now. Try again in a minute.")
	case json.Unmarshal(body, &view) != nil || view.RequestID != id:
		fail(w, 502, "The cluster master gave an answer Nex cannot read. Try again in a minute.")
	default:
		write(w, 200, view)
	}
}
