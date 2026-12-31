// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// Guided VM recovery is a job the cluster master's Core runs (cluster/recovery.json). The
// Controller authenticates the operator, relays discovery and preflight as one brokered report
// round trip each (nothing is stored), carries the confirmed recovery to the master as one durable
// cluster-recover command, and shows the master's reported job from inventory. It decides,
// schedules and remembers nothing: a fresh Controller reads the same job from the master.

func init() {
	clusterRequestCopyByAction[protocol.ClusterRequestRecoveryDiscover] = clusterRequestCopy{
		abandoned: "the client disconnected before the cluster master answered the recovery discovery; retry",
		deadline:  "the cluster master did not answer the recovery discovery before the deadline; retry",
	}
	clusterRequestCopyByAction[protocol.ClusterRequestRecoveryPreflight] = clusterRequestCopy{
		abandoned: "the client disconnected before the cluster master answered the recovery preflight; retry",
		deadline:  "the cluster master did not answer the recovery preflight before the deadline; retry",
	}
}

// clusterRecoveryView is GET /api/v1/clusters/{id}/recovery: the master's own recovery job.
type clusterRecoveryView struct {
	ClusterID  string                `json:"cluster_id"`
	Connection string                `json:"connection"`
	Recovery   *protocol.RecoveryJob `json:"recovery,omitempty"`
}

// clusterRecovery implements GET /api/v1/clusters/{id}/recovery.
func (c *Controller) clusterRecovery(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster := r.PathValue("id")
	if !nameValid(cluster) {
		fail(w, http.StatusBadRequest, "cluster is required")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	master, status, err := clusterMasterOf(tx, cluster)
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	inv, err := hostInventory(tx, master)
	if err != nil {
		fail(w, http.StatusInternalServerError, "inventory unavailable")
		return
	}
	row, err := c.loadHostRow(tx, master)
	if err != nil {
		fail(w, http.StatusNotFound, "host not found")
		return
	}
	view := clusterRecoveryView{ClusterID: cluster, Connection: row.connection}
	if inv.Managed != nil && (inv.Managed.Recovery == nil || inv.Managed.Recovery.Valid() == nil) {
		view.Recovery = inv.Managed.Recovery
	}
	write(w, http.StatusOK, view)
}

// relayClusterRecovery implements the two read-only routes: discover and preflight. Each is one
// brokered report round trip to the cluster master and stores nothing.
func (c *Controller) relayClusterRecovery(action string) func(http.ResponseWriter, *http.Request, string, string) {
	return func(w http.ResponseWriter, r *http.Request, user, csrf string) {
		cluster := r.PathValue("id")
		var plan protocol.RecoveryPlan
		if !decode(w, r, &plan) {
			return
		}
		if !nameValid(cluster) {
			fail(w, http.StatusBadRequest, "cluster is required")
			return
		}
		valid := plan.Valid
		if action == protocol.ClusterRequestRecoveryDiscover {
			valid = plan.ValidDiscovery
		}
		if err := valid(); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		master, ok := c.recoveryMaster(w, cluster, "ask for recovery information")
		if !ok {
			return
		}
		result, ok := c.relayClusterRequest(w, r, protocol.ClusterRequest{RequestID: random(), ClusterID: cluster, HostID: master, Action: action, Recovery: &plan})
		if !ok {
			return
		}
		switch {
		case result.Status != "succeeded":
			refusal := result.Error
			if refusal == "" {
				refusal = "the cluster master could not answer the recovery request"
			}
			fail(w, http.StatusConflict, refusal)
		case action == protocol.ClusterRequestRecoveryDiscover:
			write(w, http.StatusOK, map[string]any{"cluster_id": cluster, "discovery": result.RecoveryDiscovery})
		default:
			write(w, http.StatusOK, map[string]any{"cluster_id": cluster, "preflight": result.RecoveryPreflight})
		}
	}
}

// recoveryMaster is the cluster's fresh master when it supports guided recovery; otherwise it has
// written the refusal.
func (c *Controller) recoveryMaster(w http.ResponseWriter, cluster, purpose string) (string, bool) {
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return "", false
	}
	defer tx.Rollback()
	master, status, err := c.freshClusterMaster(tx, cluster, purpose)
	if err != nil {
		fail(w, status, err.Error())
		return "", false
	}
	return master, true
}

type clusterRecoveryAPIRequest struct {
	RequestID string `json:"request_id"`
	// Confirmation is the cluster's name, typed.
	Confirmation string `json:"confirmation"`
	protocol.RecoveryExecuteRequest
}

// clusterRecoveryPayload is the replay record: the client request plus the cluster it addressed.
type clusterRecoveryPayload struct {
	ClusterID string `json:"cluster_id"`
	clusterRecoveryAPIRequest
}

// normalised sorts every list that is a set, so the same choices typed in another order are the
// same request and replay rather than a second recovery.
func (b *clusterRecoveryAPIRequest) normalise() {
	slices.SortFunc(b.VMs, func(x, y protocol.RecoveryVMChoice) int { return strings.Compare(x.VMID, y.VMID) })
	slices.Sort(b.StorageIDs)
	slices.Sort(b.AllowUnrecordedVolumes)
	slices.Sort(b.PoweredOffHosts)
}

// recoverClusterVMs implements POST /api/v1/clusters/{id}/recovery: one durable cluster-recover
// command to the cluster master, which checks the operator's confirmation and every ownership
// proof itself.
func (c *Controller) recoverClusterVMs(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster := r.PathValue("id")
	var body clusterRecoveryAPIRequest
	if !decode(w, r, &body) {
		return
	}
	if !nameValid(cluster) || !nameValid(body.RequestID) {
		fail(w, http.StatusBadRequest, "cluster and a stable request_id are required")
		return
	}
	body.normalise()
	if err := body.RecoveryExecuteRequest.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	payload := clusterRecoveryPayload{ClusterID: cluster, clusterRecoveryAPIRequest: body}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, body.RequestID, "cluster-recover", payload) {
		return
	}
	var clusterName string
	if err = tx.QueryRow("SELECT name FROM clusters WHERE id=?", cluster).Scan(&clusterName); err != nil {
		fail(w, http.StatusNotFound, "cluster not found")
		return
	}
	if !confirmedName(body.Confirmation, clusterName) {
		fail(w, http.StatusBadRequest, fmt.Sprintf("the confirmation must be the cluster name %q", clusterName))
		return
	}
	master, status, err := c.freshClusterMaster(tx, cluster, "recover VMs")
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	opID := random()
	request := body.RecoveryExecuteRequest
	cmd := protocol.Command{OperationID: opID, Kind: "cluster-recover", Cluster: &protocol.ClusterCommand{
		RequestID: body.RequestID, Action: protocol.ClusterCommandRecover, Membership: protocol.ClusterMembership{MasterHostID: master}, Recovery: &request}}
	op, err := c.saveResource(tx, user, requestCredential(r), body.RequestID, cluster, master, master, "cluster-recover:"+cluster+":"+opID, cmd, payload)
	if err != nil || c.audit(tx, user, requestCredential(r), "cluster.recover", cluster) != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "the Controller could not save the recovery request")
		return
	}
	write(w, http.StatusAccepted, resourceResponse(cmd, op))
}

type clusterRecoveryCancelAPIRequest struct {
	RequestID  string `json:"request_id"`
	RecoveryID string `json:"recovery_id"`
}

type clusterRecoveryCancelPayload struct {
	ClusterID string `json:"cluster_id"`
	clusterRecoveryCancelAPIRequest
}

// cancelClusterRecovery implements POST /api/v1/clusters/{id}/recovery/cancel. Core cancels
// the VMs it has not begun, and says so when it has begun them all.
func (c *Controller) cancelClusterRecovery(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster := r.PathValue("id")
	var body clusterRecoveryCancelAPIRequest
	if !decode(w, r, &body) {
		return
	}
	if !nameValid(cluster) || !nameValid(body.RequestID) || !nameValid(body.RecoveryID) {
		fail(w, http.StatusBadRequest, "cluster, a stable request_id and the recovery to cancel are required")
		return
	}
	payload := clusterRecoveryCancelPayload{ClusterID: cluster, clusterRecoveryCancelAPIRequest: body}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, body.RequestID, "cluster-recover", payload) {
		return
	}
	master, status, err := c.freshClusterMaster(tx, cluster, "cancel a recovery")
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	opID := random()
	cmd := protocol.Command{OperationID: opID, Kind: "cluster-recover", Cluster: &protocol.ClusterCommand{
		RequestID: body.RequestID, Action: protocol.ClusterCommandRecoverCancel, Membership: protocol.ClusterMembership{MasterHostID: master}, RecoveryID: body.RecoveryID}}
	op, err := c.saveResource(tx, user, requestCredential(r), body.RequestID, cluster, master, master, "cluster-recover:"+cluster+":"+opID, cmd, payload)
	if err != nil || c.audit(tx, user, requestCredential(r), "cluster.recover.cancel", cluster) != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "the Controller could not save the recovery cancellation")
		return
	}
	write(w, http.StatusAccepted, resourceResponse(cmd, op))
}

// clusterRecoveryResultValid bounds a brokered recovery answer, which is the whole trust boundary
// because nothing in it is stored: a failed answer carries nothing, a succeeded one carries
// exactly the report that was asked for, and no other payload rides along.
func clusterRecoveryResultValid(action string, v protocol.ClusterResult) bool {
	rest := v
	rest.RequestID, rest.ClusterID, rest.HostID, rest.Status, rest.Error, rest.ObservedAt = "", "", "", "", "", time.Time{}
	rest.RecoveryDiscovery, rest.RecoveryPreflight = nil, nil
	if !reflect.DeepEqual(rest, protocol.ClusterResult{}) {
		return false
	}
	switch {
	case v.Status == "failed":
		return v.RecoveryDiscovery == nil && v.RecoveryPreflight == nil
	case action == protocol.ClusterRequestRecoveryDiscover:
		return v.RecoveryPreflight == nil && v.RecoveryDiscovery != nil && v.RecoveryDiscovery.Valid() == nil
	default:
		return v.RecoveryDiscovery == nil && v.RecoveryPreflight != nil && v.RecoveryPreflight.Valid() == nil
	}
}
