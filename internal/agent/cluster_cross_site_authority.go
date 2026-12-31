// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// The master's cross-site state rides with the authority replica, sealed for each member beside the
// cluster CA key, with the same one-member, one-generation context plus a purpose of its own: its
// unfinished outgoing jobs (they hold the destination's credential), its finished moves whose
// source copy is still kept (credentials scrubbed), a receipt of each other outgoing move that ended
// within crossSiteRetention, and its incoming reservations (token hashes only). A promoted master
// opens its copy and answers the destination's control calls, carries a move on, cancels it or
// removes its source copy. Nothing of it is in the plain VM record.

// crossSiteReplicated is the sealed payload. CancelReserve is always written so the payload length
// moves linearly with the room reserved for unfinished pre-commit jobs to record a cancellation.
type crossSiteReplicated struct {
	Jobs          []*crossSiteOutgoing `json:"jobs,omitempty"`
	Ended         []crossSiteReceipt   `json:"ended,omitempty"`
	Incoming      []crossSiteIncoming  `json:"incoming,omitempty"`
	CancelReserve string               `json:"cancel_reserve"`
}

// crossSiteReceipt is the receipt of an outgoing move that ended, so a master that kept an older copy
// of the job from its own term settles that copy instead of holding it unfinished. EndedAt is when the
// move ended, which every copy of the receipt keeps.
type crossSiteReceipt struct {
	VMID        string    `json:"vm_id"`
	OperationID string    `json:"operation_id"`
	Outcome     string    `json:"outcome"`
	EndedAt     time.Time `json:"ended_at"`
}

func crossSiteReceiptOf(job *crossSiteOutgoing) crossSiteReceipt {
	return crossSiteReceipt{VMID: job.VMID, OperationID: job.OperationID, Outcome: job.Outcome, EndedAt: job.EndedAt}
}

func crossSiteJobsContext(clusterID, memberHostID string, generation uint64) string {
	return clusterReplicaKeyContext(clusterID, memberHostID, generation) + "\x00cross-site jobs"
}

// crossSiteReplicaPayload is what the replica carries, or nil when there is nothing to carry. Its
// bytes are the same for every member, so their digest tells when a push is due.
func crossSiteReplicaPayload(s *Store) ([]byte, error) {
	clusterCrossSiteMu.Lock()
	defer clusterCrossSiteMu.Unlock()
	return crossSiteReplicaPayloadLocked(s, nil, nil)
}

// crossSiteReplicaPayloadLocked is the payload of the saved records, with job, when given, in place of
// the saved job of its VM and incoming, when given, in place of the saved incoming records. The caller
// holds clusterCrossSiteMu.
func crossSiteReplicaPayloadLocked(s *Store, job *crossSiteOutgoing, incoming *crossSiteIncomingState) ([]byte, error) {
	jobs, err := listCrossSiteOutgoingLocked(s)
	if err != nil {
		return nil, err
	}
	if job != nil {
		jobs = slices.DeleteFunc(jobs, func(j *crossSiteOutgoing) bool { return j.VMID == job.VMID })
		jobs = append(jobs, job)
		slices.SortFunc(jobs, func(a, b *crossSiteOutgoing) int { return cmp.Compare(a.VMID, b.VMID) })
	}
	ended, err := loadCrossSiteEndedLocked(s)
	if err != nil {
		return nil, err
	}
	var payload crossSiteReplicated
	for _, job := range jobs {
		switch {
		case !job.Done, job.Outcome == "succeeded" && job.SourceCopy == "kept":
			payload.Jobs = append(payload.Jobs, job)
		default:
			ended = append(ended, crossSiteReceiptOf(job))
		}
	}
	payload.Ended = crossSiteCurrentReceipts(ended)
	if incoming == nil {
		state, err := loadCrossSiteIncomingLocked(s)
		if err != nil {
			return nil, err
		}
		incoming = &state
	}
	// Every record rides along, settled ones too, so a successor still answers the source.
	for _, id := range slices.Sorted(maps.Keys(incoming.Transfers)) {
		payload.Incoming = append(payload.Incoming, incoming.Transfers[id])
	}
	if len(payload.Jobs) == 0 && len(payload.Ended) == 0 && len(payload.Incoming) == 0 {
		return nil, nil
	}
	pad, err := crossSiteCancelReserveBytes(payload.Jobs)
	if err != nil {
		return nil, err
	}
	if pad > 0 {
		payload.CancelReserve = strings.Repeat(" ", pad)
	}
	return json.Marshal(payload)
}

// crossSiteCancelReserveOp is the worst-case JSON-encoded cancel operation ID
// (validClusterVMUpdateOperation allows up to 200 bytes; each byte JSON-escapes to at most 6 bytes).
var crossSiteCancelReserveOp = strings.Repeat("<", 200)

// crossSiteCancelReserveBytes returns the padding bytes needed so every unfinished pre-commit job
// can transition to cancelling (with any valid cancel operation ID and timestamp) or back to
// committing on a temporary 409 without making the sealed payload larger.
func crossSiteCancelReserveBytes(jobs []*crossSiteOutgoing) (int, error) {
	pad := 0
	for _, job := range jobs {
		if job.Done || job.Stage == protocol.CrossSiteStageCommitted {
			continue
		}
		current, err := json.Marshal(job)
		if err != nil {
			return 0, err
		}
		cancelled := *job
		cancelled.Stage = protocol.CrossSiteStageCancelling
		cancelled.Cancel, cancelled.Refused, cancelled.AbortSend, cancelled.SenderAborted, cancelled.NeedsAttention = false, false, false, false, false
		cancelled.CancelOperationID = crossSiteCancelReserveOp
		cancelled.Error = ""
		cancelled.UpdatedAt = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		crossSiteDropCopy(&cancelled)
		worst, err := json.Marshal(&cancelled)
		if err != nil {
			return 0, err
		}
		if len(worst) > len(current) {
			pad += len(worst) - len(current)
		}
	}
	return pad, nil
}

// crossSiteCurrentReceipts are the receipts of moves that ended within crossSiteRetention, one per
// move, in a fixed order.
func crossSiteCurrentReceipts(receipts []crossSiteReceipt) []crossSiteReceipt {
	var out []crossSiteReceipt
	for _, receipt := range receipts {
		if time.Since(receipt.EndedAt) < crossSiteRetention && !slices.ContainsFunc(out, func(r crossSiteReceipt) bool {
			return r.VMID == receipt.VMID && r.OperationID == receipt.OperationID
		}) {
			out = append(out, receipt)
		}
	}
	slices.SortFunc(out, func(a, b crossSiteReceipt) int {
		return cmp.Or(cmp.Compare(a.VMID, b.VMID), cmp.Compare(a.OperationID, b.OperationID))
	})
	return out
}

// errCrossSiteReplicaFull refuses a change to this master's cross-site records that the authority
// replica has no room for. On the control route it is the destination's definite refusal.
var errCrossSiteReplicaFull = refuseCrossSite(http.StatusConflict, "this cluster's authority replica has no room for this change to its cross-site moves")

// crossSiteSizing runs once a cross-site write that grows the records has the replica it is sized
// against; tests hold the write there.
var crossSiteSizing = func() {}

// crossSiteSized runs after the final addressed-replica size check of a growing write passed,
// immediately before the write; tests cancel the caller there.
var crossSiteSized = func() {}

// crossSiteSave saves a change to this master's cross-site records. change loads what it changes,
// under clusterCrossSiteMu, and answers the job or the incoming records to save; it saves nothing
// itself and may run twice. A change that leaves the sealed payload no larger is saved as it is, so
// a cancellation or a settlement, which only shrinks a record, is never refused for room. A larger
// one is saved only if the authority replica, as it will be with the change, fits. The caller's ctx
// is checked again immediately before writing, after the final size check. The caller holds
// clusterVMMu, under which every VM write sizes and saves, so two writes that each fit alone are
// never both saved.
func crossSiteSave(ctx context.Context, s *Store, change func() (*crossSiteOutgoing, *crossSiteIncomingState, error)) error {
	var base *protocol.ClusterAuthorityReplica
	var caKeyPEM string
	for {
		clusterCrossSiteMu.Lock()
		job, incoming, err := change()
		if job != nil {
			job.UpdatedAt = time.Now().UTC().Truncate(time.Second)
			crossSiteStamp(job)
		}
		var before, after []byte
		if err == nil {
			before, err = crossSiteReplicaPayloadLocked(s, nil, nil)
		}
		if err == nil {
			after, err = crossSiteReplicaPayloadLocked(s, job, incoming)
		}
		grows := err == nil && len(after) > len(before)
		if grows && base == nil {
			clusterCrossSiteMu.Unlock()
			if base, caKeyPEM, err = crossSiteReplicaBase(s); err != nil {
				return err
			}
			crossSiteSizing()
			continue
		}
		if grows {
			// The digest the replica carries is part of its size, so it is the one after the change.
			replica := *base
			replica.CrossSiteSHA256 = crossSiteReplicaSHA256(after)
			if clusterAuthorityReplicaFitsWith(s, replica, caKeyPEM, after) != nil {
				err = errCrossSiteReplicaFull
			} else {
				crossSiteSized()
			}
		}
		if err == nil && ctx != nil {
			err = ctx.Err()
		}
		if err == nil && job != nil {
			err = writeCrossSiteOutgoingLocked(s, job)
		}
		if err == nil && incoming != nil {
			err = saveCrossSiteIncomingLocked(s, *incoming)
		}
		clusterCrossSiteMu.Unlock()
		return err
	}
}

// crossSiteReplicaBase is the authority replica as the VM records and the other sections make it now,
// and the CA key each member's copy wraps. The caller holds clusterVMMu and not clusterCrossSiteMu.
func crossSiteReplicaBase(s *Store) (*protocol.ClusterAuthorityReplica, string, error) {
	peer, err := loadClusterPeer(s)
	if err != nil {
		return nil, "", err
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		return nil, "", err
	}
	vms, err := json.Marshal(state.VMs)
	if err != nil {
		return nil, "", err
	}
	replica, _, err := buildClusterAuthorityReplicaForMembership(s, peer.Membership, vms)
	if err != nil {
		return nil, "", err
	}
	return &replica, peer.CAKeyPEM, nil
}

// crossSiteReplicaSHA256 is the digest the replica's content carries, so that a change to the sealed
// state advances the authority generation and is pushed; "" when nothing is carried.
func crossSiteReplicaSHA256(payload []byte) string {
	if payload == nil {
		return ""
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// sealCrossSiteJobs seals the master's cross-site state for one member; nil when there is none.
func sealCrossSiteJobs(plaintext []byte, clusterID, memberHostID string, generation uint64, member *ecdsa.PublicKey) (*protocol.ClusterWrappedKey, error) {
	if plaintext == nil {
		return nil, nil
	}
	return sealForMember(plaintext, crossSiteJobsContext(clusterID, memberHostID, generation), member)
}

// restoreCrossSiteJobs opens the sealed state of an adopted replica with this host's own key and
// takes it as this host's own, as adoptClusterVMAuthority takes the VM records: the replica is the
// lineage's latest word this host holds, so each of its records replaces the local copy and nothing
// compares stages, times or flags. A local record the replica lacks is from a term the lineage never
// saw or one it settled and pruned: an incoming one is abandoned, and an unfinished outgoing job is
// settled by the replica's receipt of it, or else refused to wait for the operator's cancel, which
// unseals only on the destination's own word. Every other receipt is kept, whatever job of its VM
// this host holds, so it rides on to the next master.
func restoreCrossSiteJobs(s *Store, keyPEM string, replica protocol.ClusterAuthorityReplica) error {
	var plaintext []byte
	if replica.CrossSiteWrapped != nil {
		var err error
		if plaintext, err = openForMember(keyPEM, *replica.CrossSiteWrapped, crossSiteJobsContext(replica.ClusterID, replica.MemberHostID, replica.Generation)); err != nil {
			return errors.New("the replicated cross-site moves cannot be opened on this host")
		}
	}
	// The signed digest covers what was sealed, so a missing or altered payload never changes
	// this host's records.
	if crossSiteReplicaSHA256(plaintext) != replica.CrossSiteSHA256 {
		return errors.New("the replicated cross-site moves do not match the replica")
	}
	var payload crossSiteReplicated
	if plaintext != nil {
		if err := json.Unmarshal(plaintext, &payload); err != nil {
			return errors.New("the replicated cross-site moves are invalid")
		}
	}
	adopted := map[string]bool{}
	for _, job := range payload.Jobs {
		adopted[job.VMID] = true
		if !job.Done {
			// A replica older than the last master's word can lack a commit that went out, at any
			// stage it was saved at, so a cancel waits for the destination's answer.
			job.CommitSent = true
		}
		if err := saveCrossSiteOutgoing(s, job); err != nil {
			return err
		}
	}
	local, err := listCrossSiteOutgoing(s)
	if err != nil {
		return err
	}
	ended := payload.Ended
	for _, job := range local {
		if adopted[job.VMID] || job.Done {
			continue
		}
		if i := slices.IndexFunc(ended, func(r crossSiteReceipt) bool { return r.VMID == job.VMID && r.OperationID == job.OperationID }); i >= 0 {
			crossSiteSettleEnded(job, ended[i])
		} else {
			job.Refused, job.CommitSent, job.NeedsAttention = true, true, true
			job.Error = "This move was started by an earlier cluster master and is not in this cluster's records, so it will not continue. Cancel it; the VM stays locked until the destination cluster answers."
		}
		if err = saveCrossSiteOutgoing(s, job); err != nil {
			return err
		}
	}
	clusterCrossSiteMu.Lock()
	defer clusterCrossSiteMu.Unlock()
	if err = saveCrossSiteEndedLocked(s, ended); err != nil {
		return err
	}
	state, err := loadCrossSiteIncomingLocked(s)
	if err != nil {
		return err
	}
	for id, in := range state.Transfers {
		in.Abandoned = true
		state.Transfers[id] = in
	}
	for _, in := range payload.Incoming {
		state.Transfers[in.TransferID] = in
	}
	return saveCrossSiteIncomingLocked(s, state)
}

// crossSiteSettleEnded ends job as its receipt says another master ended it, at the time it ended.
// A move that succeeded is carried whole while its source copy is kept, so a receipt of one says the
// copy is gone.
func crossSiteSettleEnded(job *crossSiteOutgoing, receipt crossSiteReceipt) {
	job.Done, job.Outcome, job.EndedAt, job.Cancel, job.Refused, job.NeedsAttention = true, receipt.Outcome, receipt.EndedAt, false, false, false
	job.Error = "This move ended under another master of this cluster."
	if receipt.Outcome == "succeeded" {
		job.SourceCopy, job.SourceCopyBytes = "removed", 0
	}
}

// crossSiteAbandonedText is what an abandoned incoming transfer answers and shows.
func crossSiteAbandonedText(in crossSiteIncoming) string {
	return "this cluster lost track of transfer " + in.TransferID + " after a master change; check host " + in.TargetHostID + " for its copy or an imported VM"
}
