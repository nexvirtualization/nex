// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

type upsertBackupPolicyRequest struct {
	RequestID        string                             `json:"request_id"`
	ExpectedRevision *uint64                            `json:"expected_revision,omitempty"`
	ID               string                             `json:"id,omitempty"`
	ScheduleID       string                             `json:"schedule_id,omitempty"`
	Name             string                             `json:"name"`
	Enabled          bool                               `json:"enabled"`
	Paused           bool                               `json:"paused"`
	RepositoryID     string                             `json:"repository_id"`
	CaptureMode      string                             `json:"capture_mode"`
	TimeZone         string                             `json:"time_zone"`
	Rule             protocol.BackupScheduleRule        `json:"rule"`
	VMIDs            []string                           `json:"vm_ids"`
	Retention        protocol.BackupRetention           `json:"retention"`
	Limits           protocol.BackupPolicyLimitsRequest `json:"limits,omitempty"`
	Overrides        []protocol.BackupPolicyVMOverride  `json:"overrides,omitempty"`
	Apps             []protocol.BackupPolicyApp         `json:"apps,omitempty"`
}

type pauseBackupPolicyRequest struct {
	RequestID string `json:"request_id"`
	Paused    bool   `json:"paused"`
}

type deleteBackupPolicyRequest struct {
	RequestID    string `json:"request_id"`
	Confirmation string `json:"confirmation"`
}

// deleteBackupPolicyIntent includes the path policy so request_id replay cannot retarget
// an accepted delete to another policy with the same body.
type deleteBackupPolicyIntent struct {
	RequestID    string `json:"request_id"`
	PolicyID     string `json:"policy_id"`
	Confirmation string `json:"confirmation"`
}

type runNowBackupPolicyRequest struct {
	RequestID string `json:"request_id"`
	VMID      string `json:"vm_id"`
}

func (c *Controller) listBackupPolicies(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.listClusterBackupInventory(w, r.PathValue("id"), "backup policies", func(m *protocol.ManagedState, _ bool) (bool, any) {
		if !m.BackupPoliciesReported {
			return false, nil
		}
		out := append([]protocol.BackupPolicy{}, m.BackupPolicies...)
		return true, out
	})
}

func (c *Controller) createBackupPolicy(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster := r.PathValue("id")
	var body upsertBackupPolicyRequest
	if !decode(w, r, &body) {
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	id, scheduleID := body.ID, body.ScheduleID
	if id == "" {
		id = random()
	}
	if scheduleID == "" {
		scheduleID = id
	}
	capture := body.CaptureMode
	if capture == "" {
		capture = protocol.BackupCaptureAuto
	}
	policy := protocol.BackupPolicy{
		ID: id, ScheduleID: scheduleID, ClusterID: cluster, Name: body.Name,
		Enabled: body.Enabled, Paused: body.Paused, RepositoryID: body.RepositoryID,
		CaptureMode: capture, TimeZone: body.TimeZone, Rule: body.Rule, VMIDs: body.VMIDs,
		Retention: body.Retention, Limits: body.Limits.Limits(), Overrides: body.Overrides, Apps: body.Apps, Revision: 1,
	}
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if body.ExpectedRevision != nil {
		fail(w, 400, "stable request_id and valid backup policy required")
		return
	}
	if err := policy.Valid(); err != nil {
		fail(w, 400, err.Error())
		return
	}
	c.enqueueBackupPolicy(w, cluster, user, requestCredential(r), body.RequestID, "backup-policy-upsert", &policy, nil, body, "")
}

func (c *Controller) updateBackupPolicy(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster, policyID := r.PathValue("id"), r.PathValue("policy_id")
	var body upsertBackupPolicyRequest
	if !decode(w, r, &body) {
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	capture := body.CaptureMode
	if capture == "" {
		capture = protocol.BackupCaptureAuto
	}
	policy := protocol.BackupPolicy{
		ID: policyID, ScheduleID: body.ScheduleID, ClusterID: cluster, Name: body.Name,
		Enabled: body.Enabled, Paused: body.Paused, RepositoryID: body.RepositoryID,
		CaptureMode: capture, TimeZone: body.TimeZone, Rule: body.Rule, VMIDs: body.VMIDs,
		Retention: body.Retention, Limits: body.Limits.Limits(), Overrides: body.Overrides, Apps: body.Apps, Revision: 1,
		ExpectedRevision: body.ExpectedRevision,
	}
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if !protocol.ValidSnapshotOperationID(policyID) {
		fail(w, 400, "stable request_id and valid backup policy required")
		return
	}
	if body.ExpectedRevision == nil || *body.ExpectedRevision == 0 {
		fail(w, 400, "expected_revision is required; reload the policy before updating")
		return
	}
	c.enqueueBackupPolicy(w, cluster, user, requestCredential(r), body.RequestID, "backup-policy-upsert", &policy, nil, body, policyID)
}

func reportedBackupScheduleID(tx *sql.Tx, master, policyID string) (string, bool) {
	inv, err := hostInventory(tx, master)
	if err != nil || inv.Managed == nil || !inv.Managed.BackupPoliciesReported {
		return "", false
	}
	for _, policy := range inv.Managed.BackupPolicies {
		if policy.ID == policyID {
			return policy.ScheduleID, true
		}
	}
	return "", false
}

func (c *Controller) pauseBackupPolicy(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster, policyID := r.PathValue("id"), r.PathValue("policy_id")
	var body pauseBackupPolicyRequest
	if !decode(w, r, &body) {
		return
	}
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if !protocol.ValidSnapshotOperationID(policyID) {
		fail(w, 400, "stable request_id and policy id required")
		return
	}
	policy := protocol.BackupPolicy{ID: policyID, ClusterID: cluster, Paused: body.Paused}
	c.enqueueBackupPolicy(w, cluster, user, requestCredential(r), body.RequestID, "backup-policy-pause", &policy, nil, body, policyID)
}

func (c *Controller) deleteBackupPolicy(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster, policyID := r.PathValue("id"), r.PathValue("policy_id")
	var body deleteBackupPolicyRequest
	if !decode(w, r, &body) {
		return
	}
	req := protocol.DeleteBackupPolicyRequest{PolicyID: policyID, Confirmation: body.Confirmation}
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if body.RequestID == policyID || req.Valid() != nil || body.Confirmation == "" {
		fail(w, 400, "stable request_id distinct from policy id and the backup job name required")
		return
	}
	intent := deleteBackupPolicyIntent{RequestID: body.RequestID, PolicyID: policyID, Confirmation: body.Confirmation}
	c.enqueueBackupMasterSync(w, cluster, user, requestCredential(r), body.RequestID, "backup-policy-delete", protocol.Command{
		OperationID: body.RequestID, Kind: "backup-policy-delete", PolicyDelete: &req,
	}, intent, policyID)
}

func (c *Controller) runNowBackupPolicy(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster, policyID := r.PathValue("id"), r.PathValue("policy_id")
	var body runNowBackupPolicyRequest
	if !decode(w, r, &body) {
		return
	}
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if !protocol.ValidSnapshotOperationID(policyID) ||
		len(body.VMID) > 128 || body.RequestID == policyID {
		fail(w, 400, "stable request_id and policy id required")
		return
	}
	policy := protocol.BackupPolicy{ID: policyID, ClusterID: cluster}
	var vm *protocol.VMCreateSpec // none runs the whole job
	if body.VMID != "" {
		vm = &protocol.VMCreateSpec{ID: body.VMID}
	}
	c.enqueueBackupPolicy(w, cluster, user, requestCredential(r), body.RequestID, "backup-policy-run-now", &policy, vm, body, policyID)
}

func (c *Controller) enqueueBackupPolicy(w http.ResponseWriter, cluster, user, credential, requestID, kind string, policy *protocol.BackupPolicy, vm *protocol.VMCreateSpec, payload any, targetID string) {
	name := policy.Name
	if name == "" {
		name = policy.ID
	}
	cmd := protocol.Command{OperationID: requestID, Kind: kind, BackupPolicy: policy, VM: vm}
	c.enqueuePolicyCommand(w, cluster, user, credential, requestID, "backup-policy", name, cmd, payload, targetID, func(tx *sql.Tx, master string) bool {
		if kind != "backup-policy-upsert" {
			return true
		}
		if policy.ScheduleID == "" {
			var ok bool
			policy.ScheduleID, ok = reportedBackupScheduleID(tx, master, policy.ID)
			if !ok {
				fail(w, 503, "backup policy is unavailable from the cluster master")
				return false
			}
		}
		if err := policy.Valid(); err != nil {
			fail(w, 400, err.Error())
			return false
		}
		return true
	})
}

// enqueuePolicyCommand queues one policy command as a Controller resource: the transaction,
// request_id replay, host check, identity check and row are the same for backup and snapshot
// policies. A command naming one VM (a one-VM run-now) goes to that VM's host, master or member;
// every other command goes to the cluster master. kind names the row ("backup-policy:<request_id>")
// and its failure messages; prepare runs once the master is known and writes its own refusal.
func (c *Controller) enqueuePolicyCommand(w http.ResponseWriter, cluster, user, credential, requestID, kind, name string, cmd protocol.Command, payload any, targetID string, prepare func(tx *sql.Tx, master string) bool) {
	label := strings.ReplaceAll(kind, "-", " ")
	if !nameValid(cluster) {
		fail(w, 404, "cluster not found")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	scope := []string{cluster}
	if targetID != "" {
		scope = append(scope, targetID)
	}
	if c.replayResource(w, tx, requestID, cmd.Kind, payload, scope...) {
		return
	}
	var master string
	if err = tx.QueryRow("SELECT master_host_id FROM clusters WHERE id=?", cluster).Scan(&master); err != nil || master == "" {
		failClusterMaster(w, err)
		return
	}
	host := master
	if cmd.VM != nil {
		if _, vmCluster, _ := c.accessPlace(accessTarget{"vm", cmd.VM.ID}); vmCluster != cluster {
			fail(w, 404, "VM not found")
			return
		}
		if host, _, _, _, err = c.vmPlacement(cmd.VM.ID); err != nil {
			c.failMissingVM(w, cmd.VM.ID)
			return
		}
	}
	if err = c.managedHost(tx, cluster, host); err != nil {
		// Name the outage only when the master has stopped reporting, not when it is revoked or outdated.
		var revoked bool
		tx.QueryRow("SELECT revoked FROM hosts WHERE id=?", host).Scan(&revoked)
		c.mu.Lock()
		offline := host == master && !revoked && time.Since(c.seen[host]) > c.cfg.StaleAfter
		c.mu.Unlock()
		if offline {
			err = errors.New("the cluster master is offline or not reporting; wait for it to come back")
		}
		fail(w, 409, err.Error())
		return
	}
	if !prepare(tx, master) {
		return
	}
	var held int
	if err = tx.QueryRow("SELECT count(*) FROM managed_resources WHERE id=? OR operation_id=?", requestID, requestID).Scan(&held); err != nil {
		fail(w, 500, label+" identity lookup failed")
		return
	}
	if held > 0 {
		fail(w, 409, "request_id already used for another operation")
		return
	}
	op, err := c.saveResource(tx, user, credential, requestID, cluster, host, name, kind+":"+requestID, cmd, payload)
	if err != nil || tx.Commit() != nil {
		fail(w, 500, "the Controller could not save the "+label+" request")
		return
	}
	write(w, 202, resourceResponse(cmd, op))
}
