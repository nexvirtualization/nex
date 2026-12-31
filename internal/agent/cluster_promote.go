// SPDX-License-Identifier: AGPL-3.0-only
package agent

// An operator chooses a surviving member after losing the master. Core never elects
// a master or powers off a host. The candidate must verify all four conditions.
//
//  1. Verify the stored replica against the CA pinned at join. Require every section,
//     matching cluster and host IDs, and a CA key this host can open. Operator
//     confirmation cannot replace a missing or unverifiable replica.
//  2. Probe every member. A reachable host with a higher authority or replica generation
//     blocks promotion and is named as a better candidate. List unreachable hosts for check 4.
//  3. Check each VM against its reachable owner's records. A disagreement blocks promotion.
//     VMs with powered-off or unreachable owners stay visible but cannot start until reconciled.
//  4. Require power-off confirmation for exactly the old master and all other unreachable
//     ready members. A peer reply or live sanlock host lease blocks promotion. Use a planned
//     master change if the old master is reachable and cooperative.
//
// A restarted master keeps probing members until one reports a newer master.
// Core durably blocks starts on the superseded host until it rejoins, even offline
// from the Controller.

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const clusterRestrictedCheck = "cluster-restricted"
const clusterPromotionCheck = "cluster-promotion"

// The reason a host restricts itself. It is a whole sentence because it is what an operator
// reads, in Core's own words, in inventory and in the libvirt start refusal.
const clusterRestrictedSuperseded = "superseded"
const clusterSupersededReason = "another host became the cluster master while this host was away; this host starts no VMs on shared storage and makes no cluster changes until it rejoins"

// clusterSanlockHostState is the storage-lease seam: the sanlock state of one host's lease in
// one lockspace. A test replaces it so no test runs sanlock.
var clusterSanlockHostState = func(ctx context.Context, lockspace string, hostID uint64) (string, error) {
	status, err := vmhost.ReadSanlockHostStatus(ctx, lockspace, hostID)
	return status.HostState, err
}

type clusterRestrictedRecord struct {
	Kind      string
	Reason    string
	Since     time.Time
	Conflicts []string
}

func clusterRestrictedReason(record *clusterRestrictedRecord) string {
	if record == nil {
		return ""
	}
	if len(record.Conflicts) != 0 {
		return record.Reason + " (VM ownership conflicts: " + strings.Join(record.Conflicts, ", ") + ")"
	}
	return record.Reason
}

func clusterRestrictedStatus(record *clusterRestrictedRecord) *protocol.ClusterRestrictedStatus {
	if record == nil {
		return nil
	}
	return &protocol.ClusterRestrictedStatus{
		Kind: record.Kind, Reason: clusterRestrictedReason(record), Since: record.Since,
		Conflicts: append([]string(nil), record.Conflicts...), ObservedAt: time.Now().UTC(),
	}
}

func supersededClusterRestriction(current *clusterRestrictedRecord) *clusterRestrictedRecord {
	since := time.Now().UTC()
	conflicts := []string(nil)
	if current != nil && current.Kind == clusterRestrictedSuperseded {
		since, conflicts = current.Since, current.Conflicts
	}
	return &clusterRestrictedRecord{Kind: clusterRestrictedSuperseded, Reason: clusterSupersededReason, Since: since, Conflicts: conflicts}
}

// ClusterRestrictedReport is this host's own restriction, for inventory.
func ClusterRestrictedReport(s *Store) *protocol.ClusterRestrictedStatus {
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil {
		return nil
	}
	return clusterRestrictedStatus(state.Restricted)
}

// ClusterRestrictedCheck reports Core's current restriction state. A clear restriction is an
// explicit fresh healthy sample so an inventory consumer can replace a previous failure
// instead of retaining it as an omitted, possibly stale check.
func ClusterRestrictedCheck(s *Store) []protocol.Check {
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil {
		return nil
	}
	if state.Restricted == nil {
		return []protocol.Check{{Name: clusterRestrictedCheck, Status: "healthy", Freshness: "fresh", ObservedAt: time.Now().UTC()}}
	}
	return []protocol.Check{{Name: clusterRestrictedCheck, Status: "failed", Freshness: "fresh", ObservedAt: time.Now().UTC(), Error: clusterRestrictedReason(state.Restricted)}}
}

// clusterConfirmationPeers are the hosts a master asks whether it is still the master: every
// other ready member, because only a ready member can ever have been promoted.
func clusterConfirmationPeers(membership protocol.ClusterMembership, self string) []protocol.ClusterMember {
	out := []protocol.ClusterMember{}
	for _, member := range membership.Members {
		if member.HostID != self && member.Status == "ready" {
			out = append(out, member)
		}
	}
	return out
}

func clusterConfirmationPeersForState(s *Store, state clusterPeerState) []protocol.ClusterMember {
	peers := clusterConfirmationPeers(state.Membership, s.State.HostID)
	provisional := provisionalBondJoinHost(s, state)
	if provisional == "" {
		return peers
	}
	return slices.DeleteFunc(peers, func(member protocol.ClusterMember) bool { return member.HostID == provisional })
}

// ReconcileClusterRestriction is the tick half. A master keeps asking its members whether one of
// them was promoted over it; a superseded host converges on the master that replaced it. A
// restarted master stays master: only an operator promotes another member, and only after
// confirming this one powered off, so this host learns it was replaced when it next reaches a
// member. It never clears a restriction on a timeout, and it never guesses.
func ReconcileClusterRestriction(ctx context.Context, s *Store, timeout time.Duration) {
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || state.Membership.Valid() != nil {
		return
	}
	if state.Restricted == nil {
		if state.Membership.MasterHostID == s.State.HostID && (state.Transfer == nil || clusterTransferTerminal(state.Transfer.Stage)) {
			detectSupersedingMaster(ctx, s, state, timeout)
		}
		return
	}
	reconcileClusterRejoin(ctx, s, state, timeout)
}

// detectSupersedingMaster asks every reachable ready member which host it follows. A member that
// names another master, or is a master itself, means this host was promoted away while it was
// off or cut off; it restricts itself and converges on signed evidence alone. An unreachable
// member is not evidence of anything.
func detectSupersedingMaster(ctx context.Context, s *Store, state clusterPeerState, timeout time.Duration) {
	self := s.State.HostID
	for _, member := range clusterConfirmationPeersForState(s, state) {
		if member.PeerOrigin == "" {
			continue
		}
		status, err := probeClusterAuthority(ctx, s, member.PeerOrigin, member.HostID, timeout)
		if err != nil {
			continue
		}
		superseding := status.MasterHostID
		if status.Role == "master" {
			superseding = status.HostID
		}
		if superseding != "" && superseding != self {
			markClusterAuthoritySuperseded(s)
			convergeSupersededMaster(ctx, s, superseding, timeout)
			return
		}
	}
}

// markClusterAuthoritySuperseded records the second restriction durably before this host tries
// to converge, so an interrupted convergence still leaves a host that starts nothing.
func markClusterAuthoritySuperseded(s *Store) {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil || (state.Restricted != nil && state.Restricted.Kind == clusterRestrictedSuperseded) {
		return
	}
	state.Restricted = supersededClusterRestriction(state.Restricted)
	_ = saveClusterPeer(s, state)
}

// convergeSupersededMaster asks the host another member named and adopts its signed re-point
// notice. A name is a hint; only the signature at a strictly higher membership generation
// changes anything on this host.
func convergeSupersededMaster(ctx context.Context, s *Store, hostID string, timeout time.Duration) {
	member, err := currentClusterMember(s, hostID)
	if err != nil {
		return
	}
	status, err := probeClusterAuthority(ctx, s, member.PeerOrigin, member.HostID, timeout)
	if err != nil || status.Notice == nil {
		return
	}
	_, _ = applyClusterRepoint(s, member, protocol.ClusterTransferRequest{OperationID: status.Notice.OperationID, Action: "repoint", Notice: *status.Notice})
}

// reconcileClusterRejoin is the returning host's gate. The restriction clears only when this
// host has re-pointed to the current master, holds that master's current authority replica,
// has published a VM inventory the master accepted, and has no VM the master records as
// running somewhere else. A conflict leaves it restricted and names the VM: Core never
// starts a second copy of a guest that was recovered elsewhere, and it never deletes the
// local record of one either.
func reconcileClusterRejoin(ctx context.Context, s *Store, state clusterPeerState, timeout time.Duration) {
	if state.Membership.MasterHostID == s.State.HostID {
		return // Still recorded as master: it has not re-pointed yet.
	}
	master, ok := clusterMemberByID(state.Membership, state.Membership.MasterHostID)
	if !ok || master.PeerOrigin == "" {
		return
	}
	status, err := probeClusterAuthority(ctx, s, master.PeerOrigin, master.HostID, timeout)
	if err != nil || status.Role != "master" || status.CallerStatus != "ready" {
		return
	}
	replica, err := loadClusterReplica(s)
	if err != nil || replica == nil || !replica.Verified || replica.Replica.MasterHostID != master.HostID {
		return // The current master has not replicated its authority to this host yet.
	}
	if replica.Replica.Membership.Generation < state.Membership.Generation {
		return
	}
	// Ownership first: a guest the current authority records elsewhere is the refusal an
	// operator must see, and it is decided from this host's own journal alone.
	conflicts := clusterOwnershipConflicts(ctx, s, replica.Replica)
	if len(conflicts) != 0 {
		recordClusterRestrictionConflicts(s, conflicts)
		return
	}
	if err = PublishClusterVMInventory(ctx, s); err != nil {
		return // The master has not accepted this host's own record of its guests.
	}
	clearClusterRestriction(s)
}

// clusterOwnershipConflicts lists locally defined VMs on shared storage that another
// host owns. Keep those definitions intact and never start them here.
func clusterOwnershipConflicts(ctx context.Context, s *Store, replica protocol.ClusterAuthorityReplica) []string {
	var vms map[string]clusterVMRecord
	if json.Unmarshal(replica.VMs, &vms) != nil {
		return []string{"the current cluster authority's VM ownership record is unreadable"}
	}
	managed, readable := localClusterManagedVMs(ctx, s)
	if !readable {
		return []string{"this host's own VM inventory is unavailable"}
	}
	shared := map[string]bool{}
	for _, storage := range managed.Storage {
		if protocol.IsClusterSharedStorage(storage) {
			shared[storage.ID] = true
		}
	}
	conflicts := []string{}
	for _, vm := range managed.VMs {
		onShared := false
		for _, disk := range vm.Disks {
			onShared = onShared || shared[disk.StorageID]
		}
		record, known := vms[vm.ID]
		if !onShared || !known || record.HostID == s.State.HostID {
			continue
		}
		conflicts = append(conflicts, vm.ID)
	}
	sort.Strings(conflicts)
	return conflicts
}

func recordClusterRestrictionConflicts(s *Store, conflicts []string) {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil || state.Restricted == nil || slices.Equal(state.Restricted.Conflicts, conflicts) {
		return
	}
	state.Restricted.Conflicts = conflicts
	_ = saveClusterPeer(s, state)
}

func clearClusterRestriction(s *Store) {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil || state.Restricted == nil {
		return
	}
	state.Restricted = nil
	_ = saveClusterPeer(s, state)
}

// requireClusterStartPath is the refusal every start, definition and placement path takes on the
// host that would run the guest. The master-side guards live inside the durable ownership
// record (requireClusterVMAuthorityWritable); this one is the same rule on the asking side, so a
// superseded host does not even request a permit it must not have.
func requireClusterStartPath(s *Store) error {
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil {
		return errors.New("could not read the cluster settings")
	}
	if state.Restricted != nil {
		return errors.New(clusterRestrictedReason(state.Restricted))
	}
	return nil
}

// localClusterVMOwnership is this host's own statement about the VMs it defines, from its own
// managed journal. It is the evidence a promotion candidate asks a reachable owner for.
//
// It requires the journal to be readable whole and nothing else: which host owns a
// definition is a durable journal fact, while whether libvirt currently lists that domain is
// runtime state, and a host whose libvirt is down still owns exactly what it owned before.
// The second return separates "this host defines no VM" from "this host could not tell".
func localClusterVMOwnership(ctx context.Context, s *Store) ([]protocol.ClusterVMOwnership, bool) {
	managed, readable := localClusterManagedVMs(ctx, s)
	if !readable {
		return nil, false
	}
	out := make([]protocol.ClusterVMOwnership, 0, len(managed.VMs))
	for _, vm := range managed.VMs {
		out = append(out, protocol.ClusterVMOwnership{VMID: vm.ID, HostID: vm.HostID, Revision: vm.Revision, ClusterID: vm.ClusterID})
	}
	for _, tombstone := range managed.DeletedVMs {
		if tombstone.ID != "" && tombstone.HostID == s.State.HostID && tombstone.ClusterID == s.State.ClusterID {
			out = append(out, protocol.ClusterVMOwnership{VMID: tombstone.ID, HostID: tombstone.HostID, ClusterID: tombstone.ClusterID, Deleted: true})
		}
	}
	slices.SortFunc(out, func(a, b protocol.ClusterVMOwnership) int { return strings.Compare(a.VMID, b.VMID) })
	return out, true
}

// localClusterManagedVMs is this host's own durable managed state, gated on the journal being
// readable whole and on nothing else. Whether libvirt currently lists a domain is runtime
// state and a separate question from which host owns a definition.
func localClusterManagedVMs(ctx context.Context, s *Store) (*protocol.ManagedState, bool) {
	work, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	managed, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).Applied(work)
	for _, check := range checks {
		if check.Name == "managed-journal" && check.Status != "healthy" && check.Status != "passed" {
			return nil, false
		}
	}
	return managed, managed != nil
}

// ClusterPromotionReport is the candidate's own promotion, for inventory.
func ClusterPromotionReport(s *Store) *protocol.ClusterPromotionStatus {
	record, err := loadClusterTransfer(s)
	if err != nil || record == nil || record.Role != "candidate" {
		return nil
	}
	status := clusterTransferStatus(record)
	return &protocol.ClusterPromotionStatus{
		OperationID: record.OperationID, Stage: record.Stage, Status: status.Status,
		Error: record.LastError, Cancellable: status.Cancellable, ObservedAt: status.ObservedAt,
	}
}

// ClusterPromotionCheck reports the current candidate promotion state. A finished promotion
// emits an explicit healthy sample so inventory consumers replace any earlier failure rather
// than retaining it after this host has recovered.
func ClusterPromotionCheck(s *Store) []protocol.Check {
	record, err := loadClusterTransfer(s)
	if err != nil {
		return nil
	}
	if record == nil || record.Role != "candidate" {
		return []protocol.Check{{Name: clusterPromotionCheck, Status: "healthy", Freshness: "fresh", ObservedAt: time.Now().UTC()}}
	}
	status := clusterTransferStatus(record)
	if status.Status == "succeeded" {
		return []protocol.Check{{Name: clusterPromotionCheck, Status: "healthy", Freshness: "fresh", ObservedAt: status.ObservedAt}}
	}
	check := protocol.Check{Name: clusterPromotionCheck, Status: "unknown", Freshness: "fresh", ObservedAt: status.ObservedAt, Error: status.Error}
	if status.Status == "failed" || status.Status == "needs_attention" {
		check.Status = "failed"
	}
	if check.Error == "" {
		check.Error = "This host is being made the cluster master."
	}
	return []protocol.Check{check}
}

// ClusterPromotionPreflight computes the whole verdict and changes nothing. It is the call the
// Controller makes so an operator sees, in Core's words, exactly what blocks a promotion and
// which hosts they must power off before confirming it.
func ClusterPromotionPreflight(ctx context.Context, s *Store, operationID string, timeout time.Duration) protocol.ClusterPromotionVerdict {
	record, err := loadClusterTransfer(s)
	if err == nil && record != nil && record.Role == "candidate" && (operationID == "" || record.OperationID == operationID) {
		operationID = record.OperationID
	}
	return evaluateClusterPromotion(ctx, s, operationID, nil, timeout)
}

// ExecuteClusterPromotionRequest answers the Controller's brokered preflight in one report round
// trip. Nothing about it is durable and nothing is stored by the Controller.
func ExecuteClusterPromotionRequest(ctx context.Context, s *Store, request protocol.ClusterRequest, timeout time.Duration) protocol.ClusterResult {
	result := protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "failed", ObservedAt: time.Now().UTC()}
	if request.RequestID == "" || len(request.RequestID) > 128 || request.HostID != s.State.HostID || request.ClusterID != s.State.ClusterID {
		result.Error = "This request was sent to the wrong host."
		return result
	}
	verdict := ClusterPromotionPreflight(ctx, s, "", timeout)
	result.Status, result.Promotion = "succeeded", &verdict
	return result
}

func clusterPromotionBlocked(verdict *protocol.ClusterPromotionVerdict, name, status, reason string, hosts, vms []string) {
	verdict.Checks = append(verdict.Checks, protocol.ClusterPromotionCheck{Name: name, Status: status, Reason: reason, Hosts: hosts, VMs: vms})
	if status != "passed" {
		verdict.Blocking = append(verdict.Blocking, reason)
	}
}

// evaluateClusterPromotion runs the whole proof against live evidence. confirmed is the host list
// the operator confirmed powered off; a preflight has none. It is deliberately re-run
// immediately before the activation as well as at the preflight: a member that came back
// holding a higher generation between the two must stop the promotion.
func evaluateClusterPromotion(ctx context.Context, s *Store, operationID string, confirmed []string, timeout time.Duration) protocol.ClusterPromotionVerdict {
	verdict := protocol.ClusterPromotionVerdict{
		CandidateHostID: s.State.HostID, ClusterID: s.State.ClusterID, OperationID: operationID,
		ObservedAt: time.Now().UTC(),
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || state.Membership.Valid() != nil || state.CAPEM == "" {
		clusterPromotionBlocked(&verdict, "replica-integrity", "blocked", "cluster membership is unavailable", nil, nil)
		return verdict
	}
	verdict.ClusterID, verdict.OldMasterHostID = state.Membership.ClusterID, state.Membership.MasterHostID
	if state.Membership.MasterHostID == s.State.HostID {
		clusterPromotionBlocked(&verdict, "replica-integrity", "blocked", "this host is already the master of its cluster", nil, nil)
		return verdict
	}
	replica := verifiedClusterPromotionReplica(s, state, &verdict)
	if replica == nil {
		return verdict
	}
	verdict.AuthorityGeneration, verdict.OldMasterHostID = replica.Generation, replica.MasterHostID
	if err := validateClusterBondAdoptionMembership(*replica); err != nil {
		clusterPromotionBlocked(&verdict, "bond-authority", "blocked", err.Error(), nil, nil)
	}
	if err := ReconcileClusterBondPromotion(ctx, s, *replica, timeout); err != nil {
		clusterPromotionBlocked(&verdict, "bond-reservations", "blocked", err.Error(), nil, nil)
	}
	if err := replicatedBondJoinRefusal(*replica); err != nil {
		clusterPromotionBlocked(&verdict, "bond-join", "blocked", err.Error(), nil, nil)
	}
	if err := unresolvedStorageInitializationRefusal(replica.ResourceMutations); err != nil {
		clusterPromotionBlocked(&verdict, "storage-initialization", "blocked", err.Error(), []string{replica.MasterHostID}, nil)
	}
	reachable := probeClusterPromotionHosts(ctx, s, *replica, confirmed, &verdict, timeout)
	checkClusterPromotionOwnership(ctx, s, *replica, reachable, confirmed, &verdict)
	checkClusterPromotionExclusion(ctx, *replica, reachable, confirmed, &verdict)
	verdict.CanPromote = len(verdict.Blocking) == 0
	// Ready to fence is the offer a caller may make: everything but the exclusion holds, and
	// the exclusion is open only because nobody has confirmed the listed hosts powered off.
	// It is computed here so no caller has to read Core's sentences.
	verdict.ReadyToFence = len(verdict.FenceHostIDs) != 0
	for _, host := range verdict.Hosts {
		// Every host that blocks must be one the operator can power off and confirm. A
		// blocking host that is not listed is a refusal an operator has to resolve.
		if host.Blocks && !slices.Contains(verdict.FenceHostIDs, host.HostID) {
			verdict.ReadyToFence = false
		}
	}
	for _, check := range verdict.Checks {
		switch check.Name {
		case "old-master-exclusion":
			verdict.ReadyToFence = verdict.ReadyToFence && check.Status == "unknown"
		case "replica-supremacy":
			// Unknown here means "hosts that are silent and not yet confirmed off", which is
			// exactly what the confirmation resolves.
			verdict.ReadyToFence = verdict.ReadyToFence && (check.Status == "passed" || check.Status == "unknown")
		default:
			verdict.ReadyToFence = verdict.ReadyToFence && check.Status == "passed"
		}
	}
	return verdict
}

// checkClusterPromotionExclusion proves check 4 over every host this promotion must exclude: the
// old master, and every other unreachable ready member. Core cannot observe a power-off, so
// the operator confirms it; Core refuses whatever it can see contradicting that confirmation.
func checkClusterPromotionExclusion(ctx context.Context, replica protocol.ClusterAuthorityReplica, reachable map[string]protocol.ClusterAuthorityStatus, confirmed []string, verdict *protocol.ClusterPromotionVerdict) {
	if status, ok := reachable[replica.MasterHostID]; ok && status.Role == "master" && !status.HandedOff && status.Restricted == nil {
		clusterPromotionBlocked(verdict, "old-master-exclusion", "blocked", "the cluster master "+replica.MasterHostID+" is reachable and holds this cluster's authority; change the cluster master with a planned master change instead of promoting", []string{replica.MasterHostID}, nil)
		return
	}
	// Every host that must be powered off for this promotion to be safe, named before the
	// operator confirms anything: the old master, plus every unreachable ready member, which
	// holds the same replica and could be promoted itself.
	required := []string{replica.MasterHostID}
	for _, host := range verdict.Hosts {
		if member, ok := clusterMemberByID(replica.Membership, host.HostID); ok && !host.Reachable && host.HostID != replica.MasterHostID && member.Status == "ready" {
			required = append(required, host.HostID)
		}
	}
	slices.Sort(required)
	verdict.FenceHostIDs = required
	answering := []string{}
	for _, hostID := range required {
		if _, ok := reachable[hostID]; ok {
			answering = append(answering, hostID)
		}
	}
	if len(answering) != 0 {
		clusterPromotionBlocked(verdict, "old-master-exclusion", "blocked", "cluster host "+strings.Join(answering, ", ")+" answers over the cluster network, so it is not powered off; power it off before promoting this host", answering, nil)
		return
	}
	live, err := clusterLivePromotionLeases(ctx, replica.Membership, replica.Storage, required, false)
	agreed := slices.Clone(confirmed)
	slices.Sort(agreed)
	switch {
	case err != nil:
		clusterPromotionBlocked(verdict, "old-master-exclusion", "blocked", err.Error()+"; Core promotes only once it can see that no listed host still holds its storage lease", required, nil)
	case len(live) != 0:
		clusterPromotionBlocked(verdict, "old-master-exclusion", "blocked", "cluster host "+strings.Join(live, ", ")+" still holds a live storage lease, so it is still running; power it off and confirm again once its lease has expired", live, nil)
	case !slices.Equal(agreed, required):
		clusterPromotionBlocked(verdict, "old-master-exclusion", "unknown", "Core cannot see whether cluster host "+strings.Join(required, ", ")+" is powered off; power it off, then confirm it to promote this host", required, nil)
	default:
		clusterPromotionBlocked(verdict, "old-master-exclusion", "passed", "", required, nil)
	}
}

// clusterLivePromotionLeases names the hosts that may still hold a live sanlock host lease in any
// lockspace a promotion must see quiet: the authority lockspace of the NFS storage lease and
// lvmlockd's lockspace of every shared LVM repository in the replicated storage. A shared LVM
// repository's lease is how Core sees a host that still has its volumes active, and a host
// that was not seen stopped there is not off. The candidate joins a volume group's lockspace only
// when it imports the repository at activation, so until then (joined false) an unreadable
// volume group lease does not block, while one read live always does; once joined, it must read.
func clusterLivePromotionLeases(ctx context.Context, membership protocol.ClusterMembership, storage []protocol.StorageRegistration, hosts []string, joined bool) ([]string, error) {
	live, err := clusterLiveStorageLeases(ctx, membership, hosts)
	if err != nil {
		return nil, err
	}
	for _, repository := range storage {
		if repository.Tombstone || !protocol.IsSharedLVM(repository) {
			continue
		}
		// One host at a time, so a host read live blocks whatever another host's read does.
		for _, host := range hosts {
			more, err := clusterLiveSanlockLeases(ctx, membership, []string{"lvm_" + repository.Source.ISCSI.VolumeGroup}, []string{host})
			live = append(live, more...)
			if err != nil && joined {
				return live, err
			}
		}
	}
	slices.Sort(live)
	return slices.Compact(live), nil
}

// clusterLiveStorageLeases names the hosts that may still hold a live sanlock host lease in the
// cluster's authority lockspace. A cluster without storage leases has nothing to read.
func clusterLiveStorageLeases(ctx context.Context, membership protocol.ClusterMembership, hosts []string) ([]string, error) {
	lease := membership.StorageLease
	if lease == nil {
		return nil, nil
	}
	lockspace := ""
	for _, repository := range lease.Repositories {
		if repository.RepositoryID == lease.AuthorityRepositoryID {
			lockspace = repository.Lockspace
		}
	}
	return clusterLiveSanlockLeases(ctx, membership, []string{lockspace}, hosts)
}

// errClusterLeaseWaiting marks a lease Core cannot judge yet, only because the reading host has just
// joined the lockspace: time resolves it, so a caller waits instead of failing.
var errClusterLeaseWaiting = errors.New("waiting for the storage lease")

type clusterLeaseWait struct{ host string }

func (e clusterLeaseWait) Error() string {
	return "waiting: this host has just joined the storage lockspace and has not watched the lease of cluster host " + e.host + " long enough; retry in about 2 minutes"
}

func (e clusterLeaseWait) Is(target error) bool { return target == errClusterLeaseWaiting }

// clusterLiveSanlockLeases names the hosts that may still hold a live sanlock host lease in any of
// lockspaces. A lease that cannot be read is an error, never "not live". Only a lease sanlock
// reports dead or free proves its host stopped: a failing one may run until its watchdog resets
// it, and an unknown one has not been watched long enough since this host joined the lockspace.
func clusterLiveSanlockLeases(ctx context.Context, membership protocol.ClusterMembership, lockspaces, hosts []string) ([]string, error) {
	if len(lockspaces) == 0 {
		return nil, nil
	}
	live := []string{}
	for _, hostID := range hosts {
		member, ok := clusterMemberByID(membership, hostID)
		if !ok || member.SanlockHostID == 0 {
			return live, errors.New("Core cannot read the storage lease of cluster host " + hostID)
		}
		for _, lockspace := range lockspaces {
			if lockspace == "" {
				return live, errors.New("Core cannot read the storage lease of cluster host " + hostID)
			}
			state, err := clusterSanlockHostState(ctx, lockspace, member.SanlockHostID)
			if err != nil {
				return live, errors.New("Core cannot read the storage lease of cluster host " + hostID + ": " + err.Error())
			}
			if state == "HOST_UNKNOWN" {
				return live, clusterLeaseWait{host: hostID}
			}
			if state != "HOST_DEAD" && state != "HOST_FREE" {
				live = append(live, hostID)
				break
			}
		}
	}
	return live, nil
}

// verifiedClusterPromotionReplica proves check 1 and returns the replica the promotion would
// activate. Everything it checks is checked again by the activation itself.
func verifiedClusterPromotionReplica(s *Store, state clusterPeerState, verdict *protocol.ClusterPromotionVerdict) *protocol.ClusterAuthorityReplica {
	stored, err := loadClusterReplica(s)
	if err != nil || stored == nil {
		clusterPromotionBlocked(verdict, "replica-integrity", "blocked", "this host holds no cluster authority replica; it cannot be promoted", nil, nil)
		return nil
	}
	replica := stored.Replica
	if !stored.Verified {
		clusterPromotionBlocked(verdict, "replica-integrity", "blocked", "this host's cluster authority replica was never verified", nil, nil)
		return nil
	}
	if replica.ClusterID != state.Membership.ClusterID || replica.MemberHostID != s.State.HostID {
		clusterPromotionBlocked(verdict, "replica-integrity", "blocked", "this host's cluster authority replica names another cluster or another member", nil, nil)
		return nil
	}
	if err = replica.Valid(); err != nil {
		reason := err.Error()
		if errors.Is(err, protocol.ErrClusterAuthorityReplicaSections) {
			reason = "this host's stored cluster authority replica predates this build; it cannot be promoted until the cluster master pushes a new one"
		}
		clusterPromotionBlocked(verdict, "replica-integrity", "blocked", reason, nil, nil)
		return nil
	}
	if err = verifyClusterAuthorityReplica(state.CAPEM, replica); err != nil {
		clusterPromotionBlocked(verdict, "replica-integrity", "blocked", err.Error(), nil, nil)
		return nil
	}
	if err = validatePrivateNetworkRetirements(replica); err != nil {
		clusterPromotionBlocked(verdict, "replica-integrity", "blocked", err.Error(), nil, nil)
		return nil
	}
	self, ok := clusterMemberByID(replica.Membership, s.State.HostID)
	if !ok || self.Status != "ready" {
		clusterPromotionBlocked(verdict, "replica-integrity", "blocked", "this host is not a ready member of the cluster its replica describes", nil, nil)
		return nil
	}
	caKeyPEM, err := unwrapClusterCAKey(state.KeyPEM, replica)
	if err != nil {
		clusterPromotionBlocked(verdict, "replica-integrity", "blocked", err.Error(), nil, nil)
		return nil
	}
	if _, err = parseClusterCAKey(caKeyPEM); err != nil {
		clusterPromotionBlocked(verdict, "replica-integrity", "blocked", "the wrapped cluster CA key is unusable on this host", nil, nil)
		return nil
	}
	clusterPromotionBlocked(verdict, "replica-integrity", "passed", "", nil, nil)
	return &replica
}

// probeClusterPromotionHosts proves check 2 and collects the live evidence check 3 needs. It
// returns the hosts that answered.
func probeClusterPromotionHosts(ctx context.Context, s *Store, replica protocol.ClusterAuthorityReplica, confirmed []string, verdict *protocol.ClusterPromotionVerdict, timeout time.Duration) map[string]protocol.ClusterAuthorityStatus {
	answers := map[string]protocol.ClusterAuthorityStatus{}
	better, silent, contending := []string{}, []string{}, []string{}
	for _, member := range replica.Membership.Members {
		if member.HostID == s.State.HostID || member.Status == "ejected" {
			continue
		}
		host := protocol.ClusterPromotionHost{HostID: member.HostID}
		var status protocol.ClusterAuthorityStatus
		err := errors.New("this host has never advertised a peer endpoint")
		if member.PeerOrigin != "" {
			status, err = probeClusterAuthorityVMs(ctx, s, member.PeerOrigin, member.HostID, timeout)
		}
		if err != nil {
			host.Error = clusterTransferError(err)
			// An unreachable host that is not the old master is the case this check exists
			// for: it is a ready member, so it holds the same replica and could be promoted
			// itself, and its silence is not evidence that it was not. It blocks unless the
			// operator confirmed it powered off for this promotion.
			if member.Status == "ready" && member.HostID != replica.MasterHostID && !slices.Contains(confirmed, member.HostID) {
				host.Blocks = true
				silent = append(silent, member.HostID)
			}
			if member.HostID == replica.MasterHostID && !slices.Contains(confirmed, member.HostID) {
				host.Blocks = true
			}
			verdict.Hosts = append(verdict.Hosts, host)
			continue
		}
		answers[member.HostID] = status
		host.Reachable, host.Role = true, status.Role
		host.AuthorityGeneration, host.ReplicaGeneration = status.AuthorityGeneration, status.ReplicaGeneration
		host.MembershipGeneration = status.MembershipGeneration
		switch {
		case status.AuthorityGeneration > replica.Generation || status.ReplicaGeneration > replica.Generation:
			host.Blocks = true
			better = append(better, member.HostID)
		case status.Role == "master" && member.HostID != replica.MasterHostID:
			host.Blocks = true
			better = append(better, member.HostID)
		case clusterPromotionContending(status, s.State.HostID):
			// Another candidate is already performing a promotion of its own from this same
			// authority. Exactly one of them may proceed, and it is the one that recorded
			// its promotion first; this one refuses rather than racing it.
			host.Blocks = true
			contending = append(contending, member.HostID)
		case member.HostID == replica.MasterHostID && status.Role == "master" && !status.HandedOff && status.Restricted == nil:
			host.Blocks = true
		}
		verdict.Hosts = append(verdict.Hosts, host)
	}
	// This host's own row, so an operator sees the candidate beside the others.
	verdict.Hosts = append(verdict.Hosts, protocol.ClusterPromotionHost{
		HostID: s.State.HostID, Reachable: true, Role: "member",
		ReplicaGeneration: replica.Generation, MembershipGeneration: replica.Membership.Generation,
	})
	switch {
	case len(better) != 0:
		clusterPromotionBlocked(verdict, "replica-supremacy", "blocked", "cluster host "+strings.Join(better, ", ")+" holds a newer cluster authority than this host; promote it instead", better, nil)
	case len(contending) != 0:
		clusterPromotionBlocked(verdict, "replica-supremacy", "blocked", "cluster host "+strings.Join(contending, ", ")+" is already performing a promotion of this cluster; let it finish or cancel it before promoting another host", contending, nil)
	case len(silent) != 0:
		// Unreachable surviving members do not veto quietly: they are named, and the
		// promotion may only proceed once each of them is confirmed powered off.
		clusterPromotionBlocked(verdict, "replica-supremacy", "unknown", "cluster host "+strings.Join(silent, ", ")+" is unreachable and holds this cluster's authority replica, so it could be promoted too; power it off and confirm it before this host can be promoted", silent, nil)
	default:
		clusterPromotionBlocked(verdict, "replica-supremacy", "passed", "", nil, nil)
	}
	return answers
}

// clusterPromotionContending reports that a reachable host is itself in the middle of a
// promotion of this cluster, addressed to some host other than the one asking.
func clusterPromotionContending(status protocol.ClusterAuthorityStatus, self string) bool {
	transfer := status.Transfer
	if transfer == nil || transfer.Role != "candidate" || transfer.Action != "promote" {
		return false
	}
	if transfer.Status == "succeeded" || transfer.Status == "failed" {
		return false
	}
	return transfer.TargetHostID != self
}

// checkClusterPromotionOwnership proves check 3. A VM whose reachable owner disagrees with the
// replica is ambiguous authority and blocks the promotion; a VM whose owner is confirmed
// powered off or simply unreachable stays visible and unstartable, and blocks nothing.
func checkClusterPromotionOwnership(ctx context.Context, s *Store, replica protocol.ClusterAuthorityReplica, reachable map[string]protocol.ClusterAuthorityStatus, confirmed []string, verdict *protocol.ClusterPromotionVerdict) {
	var vms map[string]clusterVMRecord
	if json.Unmarshal(replica.VMs, &vms) != nil {
		clusterPromotionBlocked(verdict, "accepted-ownership", "blocked", "the replicated VM ownership record is unreadable", nil, nil)
		return
	}
	owned, reported := map[string][]protocol.ClusterVMOwnership{}, map[string]bool{}
	owned[s.State.HostID], reported[s.State.HostID] = localClusterVMOwnership(ctx, s)
	for host, status := range reachable {
		owned[host], reported[host] = status.VMs, status.VMsReported
	}
	ids := make([]string, 0, len(vms))
	for id := range vms {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	mismatched := []string{}
	for _, id := range ids {
		record := vms[id]
		entry := protocol.ClusterPromotionVM{VMID: id, HostID: record.HostID}
		_, ownerReachable := reachable[record.HostID]
		ownerReachable = ownerReachable || record.HostID == s.State.HostID
		switch {
		case record.PendingUpdate != nil:
			entry.State, entry.Reason = "blocked", "a change to this VM's settings did not finish, so it stays blocked until Nex settles it"
		case ownerReachable && !reported[record.HostID]:
			entry.State, entry.Reason = "blocked", "its host could not report its VMs, so Nex cannot tell which host owns this VM"
			mismatched = append(mismatched, id)
		case ownerReachable:
			if err := clusterPromotionOwnerAgrees(record, owned, reported); err != nil {
				entry.State, entry.Reason = "blocked", err.Error()
				mismatched = append(mismatched, id)
			} else {
				entry.State = "confirmed"
			}
		case slices.Contains(confirmed, record.HostID):
			entry.State, entry.Reason = "fenced", "its host was confirmed powered off for this change; the VM stays listed and you start it again by moving it to a running host"
		default:
			entry.State, entry.Reason = "blocked", "its host is unreachable, so this VM stays listed but cannot start until that host reports back"
		}
		verdict.VMs = append(verdict.VMs, entry)
	}
	if len(mismatched) != 0 {
		clusterPromotionBlocked(verdict, "accepted-ownership", "blocked", "cluster VM "+strings.Join(mismatched, ", ")+" is recorded differently by the host that owns it; resolve that before promoting", nil, mismatched)
		return
	}
	clusterPromotionBlocked(verdict, "accepted-ownership", "passed", "", nil, nil)
}

// clusterPromotionOwnerAgrees compares one replica record with its owner's own statement. The
// execution epoch is deliberately not compared: it is the master's number and its owner has
// never held it, so it could only be repeated back rather than confirmed.
func clusterPromotionOwnerAgrees(record clusterVMRecord, owned map[string][]protocol.ClusterVMOwnership, reported map[string]bool) error {
	for _, vm := range owned[record.HostID] {
		if vm.VMID != record.VMID {
			continue
		}
		if vm.Deleted {
			// The owner deleted it, so the replica merely missed that. It is only accepted when
			// every reachable host reported and none defines the VM; the new master prunes the
			// record when the owner next reports the tombstone.
			for host, others := range owned {
				if !reported[host] {
					return errors.New("its owner reports it deleted, but host " + host + " did not report its VMs")
				}
				for _, other := range others {
					if host != record.HostID && other.VMID == record.VMID && !other.Deleted {
						return errors.New("its owner reports it deleted, but host " + host + " still defines it")
					}
				}
			}
			return nil
		}
		if vm.HostID != record.HostID {
			return errors.New("its owner reports it on host " + vm.HostID)
		}
		if vm.Revision != record.Spec.Revision {
			return errors.New("its owner reports definition revision " + strconv.Itoa(vm.Revision) + ", not " + strconv.Itoa(record.Spec.Revision))
		}
		return nil
	}
	return errors.New("the host recorded as its owner does not define it")
}

// ExecuteClusterPromotion records the Controller's durable promotion command on the candidate
// the operator selected and drives it as far as it gets in this pass. Every later pass
// resumes it from the tick, with no Controller connection at all.
func ExecuteClusterPromotion(ctx context.Context, s *Store, cmd protocol.Command) protocol.Result {
	result := protocol.Result{OperationID: cmd.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	v := cmd.Cluster
	if v == nil || v.Valid() != nil || v.Action != "promote" {
		result.Error = "cluster promotion command carries no promotion request"
		return result
	}
	if v.MemberHostID != s.State.HostID {
		result.Error = "This request must go to the host being made cluster master."
		return result
	}
	if !v.FenceConfirmed || len(v.FenceHostIDs) == 0 {
		result.Error = "a promotion needs the operator's confirmation that the hosts this cluster reports are powered off; power them off and confirm them"
		return result
	}
	clusterTransferMu.Lock()
	defer clusterTransferMu.Unlock()
	record, err := loadClusterTransfer(s)
	if err != nil {
		result.Error = "Could not read the progress of the cluster master change."
		return result
	}
	if record != nil && record.OperationID != cmd.OperationID && !clusterTransferTerminal(record.Stage) {
		result.Error = "another cluster authority transfer is already in progress on this cluster"
		return result
	}
	if record == nil || record.OperationID != cmd.OperationID {
		record = &clusterTransferRecord{OperationID: cmd.OperationID, Action: "promote", Role: "candidate", TargetHostID: s.State.HostID, Stage: "preflight", Status: "pending", FenceAgreed: append([]string(nil), v.FenceHostIDs...)}
		if err = saveClusterTransfer(s, record); err != nil {
			result.Error = "Could not save the cluster master change."
			return result
		}
	}
	status := advanceClusterTransfer(ctx, s, record, 20*time.Second)
	result.Status, result.Error, result.ObservedAt = status.Status, status.Error, status.ObservedAt
	if result.Status == "pending" {
		// The command is terminal for the Controller; this host keeps working and reports
		// its true stage in inventory rather than holding the operation open.
		result.Status = "needs_attention"
	}
	return result
}

// advanceClusterPromotion is the candidate's stage machine: prove, activate, re-point. Every
// stage persists before the next begins, so a crash at any point resumes at the stage that
// did not complete and the cluster still ends with exactly one master.
func advanceClusterPromotion(ctx context.Context, s *Store, record *clusterTransferRecord, timeout time.Duration) error {
	switch record.Stage {
	case "preflight":
		verdict := evaluateClusterPromotion(ctx, s, record.OperationID, record.FenceAgreed, timeout)
		if err := clusterPromotionRefusal(verdict, "old-master-exclusion", "replica-supremacy"); err != nil {
			return err
		}
		// The operator's confirmation must name exactly the hosts Core says must be off.
		if err := clusterPromotionFenceListAgreed(verdict, record); err != nil {
			return err
		}
		record.AuthorityGeneration = verdict.AuthorityGeneration
		record.TargetHostID = s.State.HostID
		record.Notice = nil
		record.Stage = "activate"
		return nil
	case "activate":
		return activatePromotedClusterAuthority(ctx, s, record, timeout)
	case "repoint":
		return repointClusterMembers(ctx, s, record, timeout)
	}
	return errors.New("unknown cluster promotion stage")
}

// clusterPromotionRefusal turns a verdict into the one sentence an operator reads. pending names
// the checks the confirmation comparison below is allowed to report instead, and only while
// they are "unknown". A check that is *blocked* is a refusal now, whatever its name: that is
// what stops a promotion over a master that is reachable and healthy.
func clusterPromotionRefusal(verdict protocol.ClusterPromotionVerdict, pending ...string) error {
	for _, check := range verdict.Checks {
		if check.Status == "passed" || (check.Status == "unknown" && slices.Contains(pending, check.Name)) {
			continue
		}
		return errors.New(check.Reason)
	}
	return nil
}

// clusterPromotionFenceListAgreed refuses a confirmation that does not name exactly the hosts
// Core lists. The comparison is against Core's own computed list at execution time, not
// against the list the command was composed from, so a cluster that changed since the preflight
// stops the promotion instead of quietly covering a host the operator was not shown.
func clusterPromotionFenceListAgreed(verdict protocol.ClusterPromotionVerdict, record *clusterTransferRecord) error {
	required, agreed := slices.Clone(verdict.FenceHostIDs), slices.Clone(record.FenceAgreed)
	slices.Sort(required)
	slices.Sort(agreed)
	if slices.Equal(required, agreed) {
		return nil
	}
	return errors.New("this promotion needs " + strings.Join(required, ", ") +
		" confirmed powered off, which is not what was confirmed; power off and confirm the hosts this cluster reports and try again")
}

// activatePromotedClusterAuthority re-proves the whole verdict against live evidence and only
// then adopts the authority at generation+1. The re-proof matters: between the confirmation
// and this step a member could have come back holding a newer authority, or a confirmed host
// could have been powered on again, and promoting over it would be the second writer
// everything here exists to prevent.
func activatePromotedClusterAuthority(ctx context.Context, s *Store, record *clusterTransferRecord, timeout time.Duration) error {
	// A commit can land even when its caller received a durability error. Resume
	// its durable stage rather than treating the adopted master as a new candidate.
	clusterPeerMu.Lock()
	state, stateErr := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if stateErr != nil {
		return stateErr
	}
	if state.Membership.MasterHostID == s.State.HostID && state.Transfer != nil &&
		state.Transfer.OperationID == record.OperationID && state.AuthorityGeneration > record.AuthorityGeneration {
		return finishAdoptedClusterPromotion(ctx, s, record, timeout)
	}
	epochs := clusterHostLivenessEpochs(s, record.FenceAgreed)
	verdict := evaluateClusterPromotion(ctx, s, record.OperationID, record.FenceAgreed, timeout)
	if !verdict.CanPromote {
		if err := clusterPromotionRefusal(verdict); err != nil {
			return err
		}
		return errors.New("this cluster promotion is not proved")
	}
	stored, err := loadClusterReplica(s)
	if err != nil || stored == nil {
		return errors.New("this host holds no cluster authority replica; it cannot be promoted")
	}
	if err := recordClusterHostsPoweredOffIfUnchanged(s, record.FenceAgreed, epochs); err != nil {
		return err
	}
	record.LivenessEpochs = epochs
	if _, err = adoptClusterAuthorityFromReplica(ctx, s, stored.Replica, record); err != nil {
		return err
	}
	return finishAdoptedClusterPromotion(ctx, s, record, timeout)
}

// Repair an interrupted activation before publishing any re-point notice. The
// adopted authority stays frozen until the exclusion record is durable.
func finishAdoptedClusterPromotion(ctx context.Context, s *Store, record *clusterTransferRecord, timeout time.Duration) error {
	epochs := record.LivenessEpochs
	if epochs == nil {
		// A replay has no in-process proof; establish one before repairing the
		// already-adopted authority's exclusion record.
		epochs = clusterHostLivenessEpochs(s, record.FenceAgreed)
		clusterPeerMu.Lock()
		state, err := loadClusterPeer(s)
		clusterPeerMu.Unlock()
		if err != nil {
			return err
		}
		for _, host := range record.FenceAgreed {
			member, ok := clusterMemberByID(state.Membership, host)
			if !ok {
				return errors.New("a confirmed powered-off host is no longer in this cluster")
			}
			if _, err := probeClusterAuthority(ctx, s, member.PeerOrigin, host, timeout); err == nil {
				return errors.New("cluster host " + host + " answers over the cluster network, so it is not powered off")
			}
		}
		stored, err := loadClusterReplica(s)
		if err != nil || stored == nil {
			return errors.New("this host's cluster authority replica is unavailable")
		}
		live, err := clusterLivePromotionLeases(ctx, state.Membership, stored.Replica.Storage, record.FenceAgreed, true)
		if err != nil {
			return err
		}
		if len(live) != 0 {
			return errors.New("a confirmed powered-off host still holds a live storage lease")
		}
		if err := recordClusterHostsPoweredOffIfUnchanged(s, record.FenceAgreed, epochs); err != nil {
			return err
		}
	}
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	if !clusterHostLivenessEpochsUnchangedLocked(s, record.FenceAgreed, epochs) {
		return errors.New("a cluster host returned during promotion activation")
	}
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil || state.Transfer == nil || state.Transfer.OperationID != record.OperationID {
		return errors.New("the adopted cluster promotion changed during activation")
	}
	next := *record
	next.Stage, next.Frozen = "repoint", false
	state.Transfer = &next
	if err := saveClusterPromotionConfirmation(s, state); err != nil {
		return err
	}
	*record = next
	return nil
}

var saveClusterPromotionConfirmation = saveClusterPeer
