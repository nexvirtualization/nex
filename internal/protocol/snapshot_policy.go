// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

// Origin of a catalog point: empty is a manual snapshot. The schedule origin carries the
// snapshot policy ID in OriginID; the backup origin carries the ID of the backup run that took it.
const (
	SnapshotOriginSchedule = "schedule"
	SnapshotOriginBackup   = "backup"

	// SnapshotPolicyKeepMax leaves room for a manual point under the catalog's 32-point limit.
	SnapshotPolicyKeepMax = 31
	// ClusterSnapshotMaxPolicies bounds the snapshot policies a cluster master holds.
	ClusterSnapshotMaxPolicies = 256
	// SnapshotPolicyMaxVMs bounds the VMs one snapshot policy selects.
	SnapshotPolicyMaxVMs = 256
	// SnapshotRunErrorMax bounds a run's stored error by its JSON-encoded length. A policy at
	// every bound (256 VMs of longest IDs, each with a run and a prune record) must still fit one
	// authority page.
	SnapshotRunErrorMax = 100
)

// Per-VM outcome of the latest scheduled occurrence of a snapshot policy.
const (
	SnapshotRunPending    = "pending"    // due, not yet accepted by the VM's owner; retried
	SnapshotRunDispatched = "dispatched" // accepted by the VM's owner; the catalog does not show the point yet
	SnapshotRunTaken      = "taken"      // the catalog holds the point
	SnapshotRunFailed     = "failed"     // the owner refused, or the slot ended before a point appeared
)

// ValidSnapshotOrigin reports whether origin and its ID are a recordable pair.
func ValidSnapshotOrigin(origin, originID string) bool {
	switch origin {
	case "":
		return originID == ""
	case SnapshotOriginSchedule, SnapshotOriginBackup:
		return ValidSnapshotOperationID(originID)
	default:
		return false
	}
}

// SnapshotMessageLen is a stored message's JSON-encoded length without its quotes, the size it
// takes in an authority page: quotes, <, >, &, control characters and invalid UTF-8 encode longer.
func SnapshotMessageLen(message string) int {
	encoded, _ := json.Marshal(message)
	return len(encoded) - 2
}

// BackupSnapshotID is the operation ID, and so the catalog ID, of the snapshot a backup run takes
// before its capture. It derives from the run ID alone, so a retried or resumed run never takes
// a second one.
func BackupSnapshotID(runID string) string {
	sum := sha256.Sum256([]byte("backup-snapshot\x00" + runID))
	return "bsn-" + hex.EncodeToString(sum[:14])
}

// BackupSnapshotPruneID is the operation ID of the delete of one earlier backup snapshot that a
// backup run's retention asks for. A delete that failed is retried by the next run of the VM under
// that run's own ID.
func BackupSnapshotPruneID(runID, snapshotID string) string {
	sum := sha256.Sum256([]byte("backup-snapshot-prune\x00" + runID + "\x00" + snapshotID))
	return "bsp-" + hex.EncodeToString(sum[:14])
}

// SnapshotPolicyVMRun is the latest scheduled occurrence for one VM of a policy.
type SnapshotPolicyVMRun struct {
	VMID        string    `json:"vm_id"`
	Slot        time.Time `json:"slot"`
	OperationID string    `json:"operation_id"`
	Status      string    `json:"status"`
	Error       string    `json:"error,omitempty"`
	// Missed counts the occurrences before Slot that Core was not running for; they are never
	// caught up, only the latest due slot is taken.
	Missed int `json:"missed,omitempty"`
	// FirstAttemptAt is when Core first asked the owner for this slot's create. The grace for an
	// owner that does not accept runs from it, never from the slot, so a late tick or a restart
	// does not fail a slot Core has not tried yet.
	FirstAttemptAt time.Time `json:"first_attempt_at,omitempty"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// SnapshotPolicyPrune is a retention delete a policy dispatched and has not seen finish: the
// point still in the catalog after the grace is recorded as the policy's prune error.
type SnapshotPolicyPrune struct {
	VMID         string    `json:"vm_id"`
	SnapshotID   string    `json:"snapshot_id"`
	OperationID  string    `json:"operation_id"`
	DispatchedAt time.Time `json:"dispatched_at"`
}

func (r SnapshotPolicyVMRun) valid() bool {
	switch r.Status {
	case SnapshotRunPending, SnapshotRunDispatched, SnapshotRunTaken, SnapshotRunFailed:
	default:
		return false
	}
	return r.VMID != "" && len(r.VMID) <= 128 && ValidSnapshotOperationID(r.OperationID) && SnapshotMessageLen(r.Error) <= SnapshotRunErrorMax && !r.Slot.IsZero()
}

// SnapshotPolicy is one master-owned scheduled-snapshot definition under
// cluster/snapshot-policies.json. It reuses the backup schedule rule and evaluator.
type SnapshotPolicy struct {
	ID               string             `json:"id"`
	ClusterID        string             `json:"cluster_id"`
	Name             string             `json:"name"`
	Enabled          bool               `json:"enabled"`
	Paused           bool               `json:"paused"`
	TimeZone         string             `json:"time_zone"`
	Rule             BackupScheduleRule `json:"rule"`
	VMIDs            []string           `json:"vm_ids"`
	Keep             int                `json:"keep"`
	Revision         uint64             `json:"revision"`
	ExpectedRevision *uint64            `json:"expected_revision,omitempty"`
	NextDispatchAt   time.Time          `json:"next_dispatch_at,omitempty"`
	LastDispatchAt   time.Time          `json:"last_dispatch_at,omitempty"`
	// Runs is the latest occurrence per VM; PruneError is the last retention failure, cleared
	// when a later prune succeeds.
	Runs       []SnapshotPolicyVMRun `json:"runs,omitempty"`
	Prunes     []SnapshotPolicyPrune `json:"prunes,omitempty"`
	PruneError string                `json:"prune_error,omitempty"`
	CreatedAt  time.Time             `json:"created_at,omitempty"`
	UpdatedAt  time.Time             `json:"updated_at,omitempty"`
}

func (p SnapshotPolicy) Valid() error {
	// cluster_id may be omitted on create/update requests; Core fills it from the enrolled identity.
	if !ValidSnapshotOperationID(p.ID) || (p.ClusterID != "" && len(p.ClusterID) > 128) || !ValidResourceName(p.Name) || p.Revision == 0 {
		return errors.New("policy name or ID is not valid; names are 1 to 200 characters (fewer with accented or non-Latin letters), with no slashes or control characters")
	}
	if p.Keep < 1 || p.Keep > SnapshotPolicyKeepMax {
		return errors.New("keep must be 1 to 31 snapshots")
	}
	if _, err := time.LoadLocation(p.TimeZone); err != nil || p.TimeZone == "" || len(p.TimeZone) > 64 {
		return errors.New("choose a valid time zone, such as Australia/Sydney")
	}
	if err := p.Rule.Valid(); err != nil {
		return err
	}
	if len(p.VMIDs) == 0 || len(p.VMIDs) > SnapshotPolicyMaxVMs {
		return errors.New("choose 1 to 256 VMs to snapshot")
	}
	seen := map[string]bool{}
	for _, id := range p.VMIDs {
		if id == "" || len(id) > 128 || seen[id] {
			return errors.New("a VM is chosen twice or is not valid")
		}
		seen[id] = true
	}
	seenRun := map[string]bool{}
	for _, run := range p.Runs {
		if !run.valid() || !seen[run.VMID] || seenRun[run.VMID] {
			return errors.New("snapshot policy run record is invalid")
		}
		seenRun[run.VMID] = true
	}
	// A policy holds one outstanding retention delete per VM: a later slot's delete replaces it.
	seenPrune := map[string]bool{}
	for _, prune := range p.Prunes {
		if !seen[prune.VMID] || !ValidSnapshotOperationID(prune.SnapshotID) || !ValidSnapshotOperationID(prune.OperationID) || seenPrune[prune.VMID] {
			return errors.New("snapshot policy prune record is invalid")
		}
		seenPrune[prune.VMID] = true
	}
	if SnapshotMessageLen(p.PruneError) > 512 {
		return errors.New("snapshot policy prune error is too long")
	}
	return nil
}

// DeleteSnapshotPolicyRequest removes a snapshot policy. Confirmation is the policy name.
// Points the policy already took stay as ordinary catalog points.
type DeleteSnapshotPolicyRequest struct {
	PolicyID     string `json:"policy_id"`
	Confirmation string `json:"confirmation"`
}

func (r DeleteSnapshotPolicyRequest) Valid() error {
	if !ValidSnapshotOperationID(r.PolicyID) || len(r.Confirmation) > 256 {
		return errors.New("delete snapshot policy request is invalid")
	}
	return nil
}

// SnapshotOccurrenceID is the operation ID of the scheduled create for one policy, VM and
// slot. It never repeats for another slot, so a retry or a missed-slot pass cannot take a
// second point for the same slot.
func SnapshotOccurrenceID(policyID, vmID string, slotUTC time.Time) string {
	sum := sha256.Sum256([]byte("create\x00" + policyID + "\x00" + vmID + "\x00" + slotUTC.UTC().Format(time.RFC3339)))
	return "sso-" + hex.EncodeToString(sum[:14])
}

// SnapshotPruneID is the operation ID of the retention delete of one point of a policy, for
// the policy's latest slot. A delete that failed is retried at the next slot under a new ID;
// within a slot the same ID makes a repeat dispatch a no-op.
func SnapshotPruneID(policyID, vmID, snapshotID string, slotUTC time.Time) string {
	sum := sha256.Sum256([]byte("prune\x00" + policyID + "\x00" + vmID + "\x00" + snapshotID + "\x00" + slotUTC.UTC().Format(time.RFC3339)))
	return "ssp-" + hex.EncodeToString(sum[:14])
}
