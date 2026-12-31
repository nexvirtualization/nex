// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

type storageFilesAPIRequest struct {
	HostID   string `json:"host_id"`
	Action   string `json:"action"`
	Path     string `json:"path"`
	Confirm  string `json:"confirm,omitempty"`
	Identity string `json:"identity,omitempty"`
	// DiscardWaitingVM confirms deleting a VM that is waiting to be recovered.
	DiscardWaitingVM bool `json:"discard_waiting_vm,omitempty"`
}

func (c *Controller) storageFiles(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body storageFilesAPIRequest
	if !decode(w, r, &body) {
		return
	}
	request := protocol.StorageFilesRequest{StorageID: r.PathValue("id"), Action: body.Action, Path: body.Path, Confirm: body.Confirm, Identity: body.Identity, DiscardWaitingVM: body.DiscardWaitingVM}
	if !nameValid(body.HostID) {
		fail(w, http.StatusBadRequest, "invalid host")
		return
	}
	if err := request.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	// An unknown host and a host of another cluster answer alike, so the route reveals no host outside
	// the repository's cluster.
	var cluster string
	if err = tx.QueryRow("SELECT cluster_id FROM active_cluster_hosts WHERE id=? AND revoked=0", body.HostID).Scan(&cluster); err != nil {
		fail(w, http.StatusNotFound, "storage repository is not registered in this cluster")
		return
	}
	var status, cmdRaw string
	if err = tx.QueryRow("SELECT o.status, r.command FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id WHERE r.id=? AND r.kind='storage-register' AND r.cluster_id=?", request.StorageID, cluster).Scan(&status, &cmdRaw); err != nil || status != "succeeded" {
		fail(w, http.StatusNotFound, "storage repository is not registered in this cluster")
		return
	}
	var stored protocol.Command
	_ = json.Unmarshal([]byte(cmdRaw), &stored)
	reg := stored.Storage
	sharedMasterHost := func(tx *sql.Tx, cluster, host string) error {
		master, _, err := clusterMasterOf(tx, cluster)
		if err != nil || master != host {
			return fmt.Errorf("detached disk operations on shared storage require the cluster master")
		}
		return c.managedHost(tx, cluster, host)
	}
	hostCheck := c.managedHost
	switch request.Action {
	case "volumes":
		hostCheck = c.iscsiStorageHost
	case "delete-volume":
		hostCheck = c.iscsiStorageHost
	case "detached-disks":
		if reg == nil {
			fail(w, http.StatusNotFound, "storage repository is not registered in this cluster")
			return
		}
		if protocol.IsClusterSharedStorage(*reg) {
			hostCheck = sharedMasterHost
		} else {
			ownsLocal := reg.HostID == body.HostID
			if !ownsLocal && reg.ZFSProvisioned {
				for _, access := range reg.ZFSHostAccess {
					if access.HostID == body.HostID {
						ownsLocal = true
						break
					}
				}
			}
			if !ownsLocal {
				fail(w, http.StatusConflict, "a detached disk on local storage can only be changed on the host that holds it")
				return
			}
		}
	case "inspect", "delete":
		if (request.Path == protocol.NexShareDetachedDir || strings.HasPrefix(request.Path, protocol.NexShareDetachedDir+"/")) && reg != nil && protocol.IsClusterSharedStorage(*reg) {
			hostCheck = sharedMasterHost
		}
	}
	if err = hostCheck(tx, cluster, body.HostID); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	if err = tx.Commit(); err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	requestID := random()
	result, ok := c.relayClusterRequest(w, r, protocol.ClusterRequest{RequestID: requestID, ClusterID: cluster, HostID: body.HostID, Action: "storage-files", StorageFiles: &request})
	var task string
	if request.Action == "delete-volume" {
		// The deletion is Core's and already finished; the task is this Controller's history of it.
		task = c.recordVolumeDeletion(user, requestCredential(r), body.HostID, requestID, request, result, ok)
	}
	if !ok {
		return
	}
	if result.Status != "succeeded" {
		fail(w, http.StatusConflict, result.Error)
		return
	}
	if task != "" {
		write(w, http.StatusOK, struct {
			*protocol.StorageFilesResult
			OperationID string `json:"operation_id"`
		}{result.StorageFiles, task})
		return
	}
	write(w, http.StatusOK, result.StorageFiles)
}

// recordVolumeDeletion keeps a finished task and an audit entry for one volume deletion: it
// succeeded (or the volume was already gone), Core refused it, or no answer came and the
// outcome is unknown. It returns the task, or "" if it could not be recorded.
func (c *Controller) recordVolumeDeletion(user, credential, host, requestID string, request protocol.StorageFilesRequest, result protocol.ClusterResult, answered bool) string {
	status, detail := "succeeded", "volume "+request.Path+" deleted"
	switch {
	case !answered:
		status, detail = "needs_attention", "volume "+request.Path+": Nex Core did not answer, so it is unknown whether it was deleted; refresh the volume list before trying again"
	case result.Status != "succeeded":
		status, detail = "failed", "volume "+request.Path+": "+result.Error
	case result.StorageFiles.Status == "absent":
		detail = "volume " + request.Path + " was already gone"
	}
	failure := ""
	if status != "succeeded" {
		failure = clip(detail, 4096)
	}
	id, now := random(), stamp()
	tx, err := c.db.Begin()
	if err != nil {
		return ""
	}
	defer tx.Rollback()
	if _, err = tx.Exec("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?)", id, host, "storage-volume-delete", requestID, status, failure, now, now, user); err != nil ||
		c.auditWithDetail(tx, user, credential, "storage.volume.delete", request.StorageID, clip(detail, 4096)) != nil || tx.Commit() != nil {
		return ""
	}
	return id
}
