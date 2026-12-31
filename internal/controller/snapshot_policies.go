// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"net/http"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

type upsertSnapshotPolicyRequest struct {
	RequestID        string                      `json:"request_id"`
	ExpectedRevision *uint64                     `json:"expected_revision,omitempty"`
	ID               string                      `json:"id,omitempty"`
	Name             string                      `json:"name"`
	Enabled          bool                        `json:"enabled"`
	Paused           bool                        `json:"paused"`
	TimeZone         string                      `json:"time_zone"`
	Rule             protocol.BackupScheduleRule `json:"rule"`
	VMIDs            []string                    `json:"vm_ids"`
	Keep             int                         `json:"keep"`
}

type pauseSnapshotPolicyRequest struct {
	RequestID string `json:"request_id"`
	Paused    bool   `json:"paused"`
}

type deleteSnapshotPolicyRequest struct {
	RequestID    string `json:"request_id"`
	Confirmation string `json:"confirmation"`
}

// deleteSnapshotPolicyIntent includes the path policy so request_id replay cannot retarget
// an accepted delete to another policy with the same body.
type deleteSnapshotPolicyIntent struct {
	RequestID    string `json:"request_id"`
	PolicyID     string `json:"policy_id"`
	Confirmation string `json:"confirmation"`
}

func (c *Controller) listSnapshotPolicies(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.listClusterBackupInventory(w, r.PathValue("id"), "snapshot policies", func(m *protocol.ManagedState, _ bool) (bool, any) {
		if !m.SnapshotPoliciesReported {
			return false, nil
		}
		return true, append([]protocol.SnapshotPolicy{}, m.SnapshotPolicies...)
	})
}

func (c *Controller) createSnapshotPolicy(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster := r.PathValue("id")
	var body upsertSnapshotPolicyRequest
	if !decode(w, r, &body) {
		return
	}
	id := body.ID
	if id == "" {
		id = random()
	}
	policy := snapshotPolicyFromRequest(cluster, id, body)
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if body.ExpectedRevision != nil || policy.Valid() != nil {
		fail(w, 400, "stable request_id and valid snapshot policy required")
		return
	}
	c.enqueueSnapshotPolicy(w, cluster, user, requestCredential(r), body.RequestID, protocol.Command{
		OperationID: body.RequestID, Kind: "snapshot-policy-upsert", SnapshotPolicy: &policy,
	}, body, "")
}

func (c *Controller) updateSnapshotPolicy(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster, policyID := r.PathValue("id"), r.PathValue("policy_id")
	var body upsertSnapshotPolicyRequest
	if !decode(w, r, &body) {
		return
	}
	policy := snapshotPolicyFromRequest(cluster, policyID, body)
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if policy.Valid() != nil {
		fail(w, 400, "stable request_id and valid snapshot policy required")
		return
	}
	if body.ExpectedRevision == nil || *body.ExpectedRevision == 0 {
		fail(w, 400, "expected_revision is required; reload the policy before updating")
		return
	}
	policy.ExpectedRevision = body.ExpectedRevision
	c.enqueueSnapshotPolicy(w, cluster, user, requestCredential(r), body.RequestID, protocol.Command{
		OperationID: body.RequestID, Kind: "snapshot-policy-upsert", SnapshotPolicy: &policy,
	}, body, policyID)
}

func snapshotPolicyFromRequest(cluster, id string, body upsertSnapshotPolicyRequest) protocol.SnapshotPolicy {
	return protocol.SnapshotPolicy{
		ID: id, ClusterID: cluster, Name: strings.TrimSpace(body.Name), Enabled: body.Enabled, Paused: body.Paused,
		TimeZone: body.TimeZone, Rule: body.Rule, VMIDs: body.VMIDs, Keep: body.Keep, Revision: 1,
	}
}

func (c *Controller) pauseSnapshotPolicy(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster, policyID := r.PathValue("id"), r.PathValue("policy_id")
	var body pauseSnapshotPolicyRequest
	if !decode(w, r, &body) {
		return
	}
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if !protocol.ValidSnapshotOperationID(policyID) || body.RequestID == policyID {
		fail(w, 400, "stable request_id distinct from policy id required")
		return
	}
	c.enqueueSnapshotPolicy(w, cluster, user, requestCredential(r), body.RequestID, protocol.Command{
		OperationID: body.RequestID, Kind: "snapshot-policy-pause",
		SnapshotPolicy: &protocol.SnapshotPolicy{ID: policyID, ClusterID: cluster, Paused: body.Paused},
	}, body, policyID)
}

func (c *Controller) deleteSnapshotPolicy(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster, policyID := r.PathValue("id"), r.PathValue("policy_id")
	var body deleteSnapshotPolicyRequest
	if !decode(w, r, &body) {
		return
	}
	req := protocol.DeleteSnapshotPolicyRequest{PolicyID: policyID, Confirmation: body.Confirmation}
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if body.RequestID == policyID || req.Valid() != nil || body.Confirmation == "" {
		fail(w, 400, "stable request_id distinct from policy id and the snapshot schedule name required")
		return
	}
	intent := deleteSnapshotPolicyIntent{RequestID: body.RequestID, PolicyID: policyID, Confirmation: body.Confirmation}
	c.enqueueSnapshotPolicy(w, cluster, user, requestCredential(r), body.RequestID, protocol.Command{
		OperationID: body.RequestID, Kind: "snapshot-policy-delete", DeleteSnapPolicy: &req,
	}, intent, policyID)
}

// enqueueSnapshotPolicy queues one snapshot policy command on the cluster master.
func (c *Controller) enqueueSnapshotPolicy(w http.ResponseWriter, cluster, user, credential, requestID string, cmd protocol.Command, payload any, targetID string) {
	name := targetID
	if cmd.SnapshotPolicy != nil {
		name = cmd.SnapshotPolicy.ID
		if cmd.SnapshotPolicy.Name != "" {
			name = cmd.SnapshotPolicy.Name
		}
	}
	if name == "" {
		name = requestID
	}
	c.enqueuePolicyCommand(w, cluster, user, credential, requestID, "snapshot-policy", name, cmd, payload, targetID, func(*sql.Tx, string) bool { return true })
}
