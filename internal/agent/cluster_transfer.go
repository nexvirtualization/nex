// SPDX-License-Identifier: AGPL-3.0-only
package agent

// Core persists master changes and ejections under the Controller's operation ID.
// The Controller submits the command and displays progress. Core can resume after
// a restart and finish without a Controller connection.
//
// The handoff preserves a single writer through these checks.
//
//  1. Persist the freeze in cluster/peer.json. Check it under the same lock as each
//     authority write so no new grants race the freeze.
//  2. Pin generation N so the outgoing master cannot issue N+1.
//  3. Build the replica under the VM lock after freezing to include writes already
//     in progress. Require the target to acknowledge exactly N.
//  4. Persist HandedOff before issuing the cluster-CA-signed handoff for N.
//     The source cannot write under the authority it signed away.
//  5. The target activates only on that signed hand-off and only against a verified replica
//     at exactly N, and it activates at N+1, adopting the authority in its own durable
//     files before it records itself master.
//  6. Members and the outgoing master adopt the new master only from a cluster-CA-signed
//     re-point notice at a strictly higher membership generation, never from a claim.
//  7. Serialize abort and activation under the target's lock. An acknowledged abort
//     durably rules out past and future activation for that operation. If the target
//     is unreachable, only fenced recovery can resume the source at a higher generation.
//
// Eject keeps the master, marks the member ejected at the next generation, repoints
// the remaining members and tells the ejected host to leave. The freeze blocks new
// placements, ownership changes, starts, membership and registry changes. Running
// guests are unaffected, and stop, shutdown and power-off remain available.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const clusterTransferPath = "/api/v1/cluster/transfer"
const clusterAuthorityPath = "/api/v1/cluster/authority"
const clusterTransferCheck = "cluster-authority-transfer"

// clusterAuthorityFrozenRefusal is the one sentence every frozen authority write carries, so a
// Controller maps it to one retryable conflict without parsing several messages.
const clusterAuthorityFrozenRefusal = "cluster authority is frozen for a master change; retry when it completes"

// clusterAuthorityHandedOffRefusal is permanent for this generation: this host signed its
// authority away and may never write it again.
const clusterAuthorityHandedOffRefusal = "cluster authority was handed to another host; this host is no longer the cluster master"

// clusterTransferMaxAttempts bounds retries of a stage, so an unreachable target ends as an
// honest needs_attention instead of a permanent pending.
// Fixed attempt bound; make it time-based if operators need a deadline.
const clusterTransferMaxAttempts = 10

// clusterTransferMu single-flights the machine per process: a command and a tick resume must
// not run it at once. It is never held while the stages take clusterPeerMu.
var clusterTransferMu sync.Mutex

// clusterTransferFailSavePeerAfterVMAdopt is set by tests to force the peer-state write that
// completes activation to fail after VM adoption, so rollback is exercised.
var clusterTransferFailSavePeerAfterVMAdopt func() error

var saveClusterAuthorityAdoption = saveClusterPeer
var beforeFreezeClusterAuthorityVMLock atomic.Pointer[func()]

func clusterAuthorityVMSectionMatches(expected json.RawMessage, current map[string]clusterVMRecord) (bool, error) {
	encoded, err := json.Marshal(current)
	if err != nil {
		return false, err
	}
	return bytes.Equal(expected, encoded), nil
}

// clusterTransferRecord is the durable record in cluster/peer.json. Stage names the step still to
// perform, as the staged join does, so a host that froze but has not replicated reports
// "replicate", which is the truth a caller needs.
type clusterTransferRecord struct {
	OperationID, Action, Role, TargetHostID string
	Stage, Status, LastError                string
	AuthorityGeneration                     uint64
	MembershipGeneration                    uint64
	// Frozen blocks new grants. HandedOff blocks writes under the signed-away authority.
	Frozen, HandedOff bool
	// Notice is the signed hand-off this host issued (source) or activated on (target).
	Notice *protocol.ClusterAuthorityNotice
	// FenceAgreed is the exact host list the operator confirmed powered off. Core compares
	// it with what its own proof requires at execution time and refuses a mismatch.
	FenceAgreed    []string
	LivenessEpochs map[string]uint64 `json:"-"`
	// Repointed are the hosts that have acknowledged the new authority, so a resumed
	// re-point contacts only the ones that have not.
	Repointed []string
	// NewClusterID is the identity an ejected host takes for its own new cluster.
	NewClusterID string
	Attempts     int
	UpdatedAt    time.Time
}

func (r *clusterTransferRecord) repointed(host string) bool {
	return slices.Contains(r.Repointed, host)
}

// clusterAuthorityWritable is the guard, answered from an already-loaded record so a caller
// that holds the peer lock for its own read-modify-write checks the same bytes it writes.
func clusterAuthorityWritable(state clusterPeerState) error {
	if state.SourceBondJoin != nil {
		return errors.New("cluster mutations are frozen for retained bond join adoption")
	}
	if state.PendingBondJoin != nil {
		return errors.New("retained bond join adoption requires recovery")
	}
	if record := state.Transfer; record != nil {
		if record.HandedOff {
			return errors.New(clusterAuthorityHandedOffRefusal)
		}
		if record.Frozen {
			return errors.New(clusterAuthorityFrozenRefusal)
		}
	}
	// A host that cannot prove it holds this cluster's current authority writes none of it.
	// This is checked last so a frozen or handed-over transfer still reports its own, more
	// specific sentence.
	if state.Restricted != nil {
		return errors.New(clusterRestrictedReason(state.Restricted))
	}
	return nil
}

// requireClusterAuthorityWritable is the same guard for a caller that holds no lock yet. It
// must be called inside the lock section that performs the write, never before it.
func requireClusterAuthorityWritable(s *Store) error {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil {
		return errors.New("could not read the cluster settings")
	}
	return clusterAuthorityWritable(state)
}

// requireClusterVMAuthorityWritable blocks new grants and snapshot metadata changes
// during a freeze but permits settlement of admitted work. Handoff blocks all writes
// through this guard. Stop, shutdown and force-stop remain available.
func requireClusterVMAuthorityWritable(s *Store, action string, create bool) error {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil {
		return errors.New("could not read the cluster settings")
	}
	refusal := clusterAuthorityWritable(state)
	if refusal == nil {
		return nil
	}
	if state.Transfer != nil && state.Transfer.HandedOff {
		return refusal
	}
	if action == "update-reserve" || action == "snapshot-reserve" || action == "snapshot-metadata" || action == "delete-check" || action == "start" || (action == "define" && create) {
		return refusal
	}
	return nil
}

// clusterRegistryCommandWritable refuses a Controller-driven cluster registry change while this
// host's authority is frozen or handed over. VM commands are not listed here on purpose:
// they are guarded inside the durable ownership record, so a stop, a shutdown or a
// force-stop is never blocked by a master change.
func clusterRegistryCommandWritable(s *Store, cmd protocol.Command) error {
	switch cmd.Kind {
	case "storage-register", "storage-update", "storage-detach", "storage-credential-retire",
		"storage-zfs-provision", "network-register", "network-remove", "network-update",
		"network-map", "media-remove", "iso-import":
		return requireClusterAuthorityWritable(s)
	}
	return nil
}

func loadClusterTransfer(s *Store) (*clusterTransferRecord, error) {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil || state.Transfer == nil {
		return nil, err
	}
	record := *state.Transfer
	return &record, nil
}

func saveClusterTransfer(s *Store, record *clusterTransferRecord) error {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil {
		return err
	}
	if record.Frozen && record.Role == "source" && state.Membership.MasterHostID == s.State.HostID &&
		(state.Transfer == nil || state.Transfer.OperationID != record.OperationID || !state.Transfer.Frozen) {
		if record.Action == "promote" && state.Membership.StorageLease != nil && state.Membership.StorageLease.PreparedGeneration == 0 {
			return errors.New("cluster storage authority lease is not prepared")
		}
		for _, member := range state.Membership.Members {
			if member.Status != "ready" || member.Power == nil || !member.Power.Active() {
				continue
			}
			// An accepted shutdown issues no more power commands. Eject still runs
			// its own removal checks, and the host cannot become the new master.
			// Ejecting the power target itself ends a request whose host may never
			// answer again: eject needs that host to answer or to be confirmed off.
			if record.Action == "eject" && member.HostID == record.TargetHostID ||
				hostPowerShutdownAccepted(member.Power) && (record.Action == "eject" || member.HostID != record.TargetHostID) {
				continue
			}
			return errors.New("wait for the outstanding host power action to finish before changing the cluster master")
		}
		if err := refuseUnsettledBondJoins(s, state); err != nil {
			return err
		}
		if err := RefuseActiveBondNetworkParents(s); err != nil {
			return err
		}
		if err := RefusePendingBondReservations(s); err != nil {
			return err
		}
	}
	record.UpdatedAt = time.Now().UTC()
	stored := *record
	state.Transfer = &stored
	return saveClusterPeer(s, state)
}

// clusterAuthorityHandedOff reports whether this host signed its cluster authority away and so
// refuses every authority write until it learns the outcome.
func clusterAuthorityHandedOff(s *Store) bool {
	record, err := loadClusterTransfer(s)
	return err == nil && record != nil && record.HandedOff
}

func clusterTransferTerminal(stage string) bool { return stage == "done" || stage == "aborted" }

// clusterTransferCancellable keeps status and enforcement in sync. Only the source can
// request cancellation. After handoff it needs a confirmed abort or fenced recovery.
// The membership write makes eject irreversible. Promotion requires the old master's
// power-off and cannot be cancelled.
func clusterTransferCancellable(record *clusterTransferRecord) bool {
	switch {
	case record == nil || clusterTransferTerminal(record.Stage) || record.Role != "source":
		return false
	case record.Action == "eject":
		return record.Stage == "freeze" || record.Stage == "remove"
	default:
		return true
	}
}

// clusterTransferForwardOnly is the sentence a cancel gets once the transfer has taken that
// step and can only go forward.
func clusterTransferForwardOnly(record *clusterTransferRecord) string {
	if record.Role == "candidate" {
		return "this cluster promotion has powered the old cluster master off; it cannot be cancelled and can only go forward"
	}
	if record.Action != "eject" {
		return "this cluster master change has handed authority to another host; it cannot be cancelled and can only go forward"
	}
	return "host " + record.TargetHostID + " is already removed from this cluster's membership; the eject can only go forward"
}

// clusterTransferStatus is the honest projection of a stage. A host that handed its authority
// away but has not demoted is needs_attention: the transfer is neither undone nor complete.
func clusterTransferStatus(record *clusterTransferRecord) protocol.ClusterTransferStatus {
	status := protocol.ClusterTransferStatus{
		OperationID: record.OperationID, Action: record.Action, Role: record.Role,
		TargetHostID: record.TargetHostID, Stage: record.Stage, Error: record.LastError,
		AuthorityGeneration: record.AuthorityGeneration, Frozen: record.Frozen,
		Cancellable: clusterTransferCancellable(record), HandedOff: record.HandedOff,
		ObservedAt: time.Now().UTC(),
	}
	switch {
	case record.Stage == "done":
		status.Status = "succeeded"
	case record.Stage == "aborted":
		status.Status = "failed"
	case record.HandedOff || record.Attempts >= clusterTransferMaxAttempts:
		status.Status = "needs_attention"
	case record.LastError != "" && (record.Stage == "freeze" || record.Stage == "preflight"):
		// A refusal at the freeze is a decision, not a transient error: nothing moved.
		status.Status = "failed"
	default:
		status.Status = "pending"
	}
	return status
}

// ClusterTransferReport is this host's own part of a transfer, for inventory and for the
// host-local cluster view. It carries no notice, no key material and no credential.
func ClusterTransferReport(s *Store) *protocol.ClusterTransferStatus {
	record, err := loadClusterTransfer(s)
	if err != nil || record == nil {
		return nil
	}
	status := clusterTransferStatus(record)
	return &status
}

// ClusterTransferCheck reports the current transfer state. A completed transfer emits an
// explicit healthy sample so inventory consumers replace any earlier failed or pending
// observation instead of retaining it when this host has recovered.
func ClusterTransferCheck(s *Store) []protocol.Check {
	record, err := loadClusterTransfer(s)
	if err != nil {
		return nil
	}
	if record == nil {
		return []protocol.Check{{Name: clusterTransferCheck, Status: "healthy", Freshness: "fresh", ObservedAt: time.Now().UTC()}}
	}
	status := clusterTransferStatus(record)
	if status.Status == "succeeded" {
		return []protocol.Check{{Name: clusterTransferCheck, Status: "healthy", Freshness: "fresh", ObservedAt: status.ObservedAt}}
	}
	check := protocol.Check{Name: clusterTransferCheck, Status: "unknown", Freshness: "fresh", ObservedAt: status.ObservedAt, Error: status.Error}
	switch status.Status {
	case "failed":
		check.Status = "failed"
	case "needs_attention":
		check.Status = "failed"
		if check.Error == "" {
			check.Error = "A cluster master change did not finish on this host."
		}
	default:
		if check.Error == "" {
			check.Error = "A cluster master change is in progress."
		}
	}
	return []protocol.Check{check}
}

// signClusterAuthorityNotice signs with the cluster CA key this host holds. Only a host that is
// the cluster master holds it, which is what makes a notice evidence rather than a claim.
func signClusterAuthorityNotice(caKeyPEM string, notice *protocol.ClusterAuthorityNotice) error {
	signer, err := parseClusterCAKey(caKeyPEM)
	if err != nil {
		return err
	}
	notice.Signature = ""
	sig, err := signClusterCADigest(signer, notice.SigningBytes)
	if err != nil {
		return err
	}
	notice.Signature = sig
	return nil
}

func verifyClusterAuthorityNotice(caPEM string, notice protocol.ClusterAuthorityNotice) error {
	if err := notice.Valid(); err != nil {
		return err
	}
	return verifyClusterCASignature(caPEM, notice.Signature, notice.SigningBytes, "cluster authority notice is not signed by this cluster's CA")
}

func clusterTransferError(err error) string {
	return boundClusterPeerText(240, "the cluster master change was refused", err.Error())
}

// nextClusterMembership advances a membership by one generation, keeping every identity,
// name, certificate and peer origin byte for byte. A master change moves exactly one
// field: which member is the master.
func nextClusterMembership(current protocol.ClusterMembership, masterHostID string, eject string) protocol.ClusterMembership {
	next := current
	next.MasterHostID = masterHostID
	next.Generation = current.Generation + 1
	next.Members = append([]protocol.ClusterMember(nil), current.Members...)
	for i := range next.Members {
		next.Members[i].Generation = next.Generation
		if eject != "" && next.Members[i].HostID == eject {
			next.Members[i].Status = "ejected"
			next.Members[i].Maintenance, next.Members[i].MaintenanceSince = false, time.Time{}
		}
		if next.Members[i].HostID == masterHostID {
			next.Members[i].Status = "ready"
		}
	}
	return next
}

func clusterMemberByID(membership protocol.ClusterMembership, hostID string) (protocol.ClusterMember, bool) {
	for _, member := range membership.Members {
		if member.HostID == hostID {
			return member, true
		}
	}
	return protocol.ClusterMember{}, false
}

// clusterTransferClient opens an mTLS connection to one named host. A member reaches its own
// master through the existing pinned client; every other direction pins the certificate to
// the exact membership record this host already holds, so a peer origin can never introduce
// a host, and a host whose row is marked ejected can still be told that it was.
func clusterTransferClient(s *Store, origin, hostID string) (*http.Client, error) {
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil {
		return nil, err
	}
	if state.Membership.Valid() != nil {
		return nil, errors.New("cluster membership is unavailable")
	}
	if hostID == state.Membership.MasterHostID && hostID != s.State.HostID {
		return ClusterPeerClient(s, origin)
	}
	if _, err = peerOrigin(origin); err != nil {
		return nil, err
	}
	member, ok := clusterMemberByID(state.Membership, hostID)
	if !ok || member.CertificateSHA256 == "" {
		return nil, errors.New("peer is not a current membership record")
	}
	return clusterMTLSClient(s, state, hostID, member.CertificateSHA256)
}

func clusterTransferRPC(ctx context.Context, s *Store, origin, hostID string, request protocol.ClusterTransferRequest, timeout time.Duration) (protocol.ClusterTransferReply, error) {
	var reply protocol.ClusterTransferReply
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	client, err := clusterTransferClient(s, origin, hostID)
	if err != nil {
		return reply, err
	}
	defer client.CloseIdleConnections()
	work, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	body, err := json.Marshal(request)
	if err != nil {
		return reply, err
	}
	req, err := http.NewRequestWithContext(work, http.MethodPost, strings.TrimRight(origin, "/")+clusterTransferPath, bytes.NewReader(body))
	if err != nil {
		return reply, err
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := client.Do(req)
	if err != nil {
		return reply, fmt.Errorf("cluster peer %s is unreachable for this transfer step: %w", hostID, err)
	}
	defer response.Body.Close()
	if json.NewDecoder(io.LimitReader(response.Body, protocol.ClusterTransferLimit)).Decode(&reply) != nil {
		return reply, errors.New("cluster peer " + hostID + " did not answer this transfer step")
	}
	if !reply.Accepted {
		if reply.Error != "" {
			return reply, errors.New(reply.Error)
		}
		return reply, errors.New("cluster peer " + hostID + " refused this transfer step")
	}
	return reply, nil
}

// probeClusterAuthority is the read-only authority probe. It is the one call a host makes to
// learn where authority actually is: the replicate stage proves the target's generation
// with it, an abort proves the target never activated with it, and a returning or
// superseded host discovers the current master with it.
func probeClusterAuthority(ctx context.Context, s *Store, origin, hostID string, timeout time.Duration) (protocol.ClusterAuthorityStatus, error) {
	return probeClusterAuthorityQuery(ctx, s, origin, hostID, timeout, "")
}

// probeClusterAuthorityVMs additionally asks the host for its own view of the VMs it defines.
// It is the accepted-ownership evidence a promotion candidate needs from a reachable owner:
// that host's own record, not the candidate's replica repeated back to itself.
func probeClusterAuthorityVMs(ctx context.Context, s *Store, origin, hostID string, timeout time.Duration) (protocol.ClusterAuthorityStatus, error) {
	return probeClusterAuthorityQuery(ctx, s, origin, hostID, timeout, "?vms=1")
}

func probeClusterAuthorityQuery(ctx context.Context, s *Store, origin, hostID string, timeout time.Duration, query string) (protocol.ClusterAuthorityStatus, error) {
	var status protocol.ClusterAuthorityStatus
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	client, err := clusterTransferClient(s, origin, hostID)
	if err != nil {
		return status, err
	}
	defer client.CloseIdleConnections()
	work, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(work, http.MethodGet, strings.TrimRight(origin, "/")+clusterAuthorityPath+query, nil)
	if err != nil {
		return status, err
	}
	response, err := client.Do(req)
	if err != nil {
		return status, fmt.Errorf("cluster peer %s is unreachable: %w", hostID, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return status, errors.New("cluster peer " + hostID + " refused the authority probe")
	}
	if json.NewDecoder(io.LimitReader(response.Body, protocol.ClusterTransferLimit)).Decode(&status) != nil {
		return status, errors.New("cluster peer " + hostID + " did not report its authority")
	}
	if status.HostID != hostID {
		return status, errors.New("cluster peer reported another host's authority")
	}
	return status, nil
}

// ClusterAuthorityHandler answers the read-only probe to any holder of a certificate this
// cluster's CA issued, including one this cluster has ejected: that host must be able to learn it
// is no longer a member, and it can only learn that from the cluster that ejected it.
func ClusterAuthorityHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "cluster peer certificate is required", http.StatusUnauthorized)
			return
		}
		caller := r.TLS.PeerCertificates[0].Subject.CommonName
		callerHash := fmt.Sprintf("%x", sha256.Sum256(r.TLS.PeerCertificates[0].Raw))
		clusterPeerMu.Lock()
		state, err := loadClusterPeer(s)
		clusterPeerMu.Unlock()
		if err != nil || state.Membership.Valid() != nil {
			http.Error(w, "cluster membership is unavailable", http.StatusConflict)
			return
		}
		status := protocol.ClusterAuthorityStatus{
			HostID: s.State.HostID, ClusterID: state.Membership.ClusterID, Role: "member",
			MasterHostID: state.Membership.MasterHostID, AuthorityGeneration: state.AuthorityGeneration,
			MembershipGeneration: state.Membership.Generation, ObservedAt: time.Now().UTC(),
		}
		if master, ok := clusterMemberByID(state.Membership, state.Membership.MasterHostID); ok {
			status.MasterPeerOrigin = master.PeerOrigin
		}
		if state.Membership.MasterHostID == s.State.HostID {
			status.Role = "master"
		}
		if record := state.Transfer; record != nil {
			status.Frozen, status.HandedOff = record.Frozen, record.HandedOff
			reported := clusterTransferStatus(record)
			status.Transfer = &reported
		}
		if replica, replicaErr := loadClusterReplica(s); replicaErr == nil && replica != nil {
			status.ReplicaGeneration, status.ReplicaVerified = replica.Replica.Generation, replica.Verified
		}
		// A restricted host says so to every peer that asks. A promotion candidate needs
		// it: a host that answers the probe but refuses to act on its own authority is not
		// evidence that authority is where it says it is.
		status.Restricted = clusterRestrictedStatus(state.Restricted)
		if r.URL.Query().Get("vms") == "1" {
			status.VMs, status.VMsReported = localClusterVMOwnership(r.Context(), s)
		}
		// The caller's own membership status, decided from the certificate the transport
		// proved, not from a name in a body. This is how an ejected host learns it is no
		// longer a member: its certificate is no longer pinned to a ready record.
		if member, ok := clusterMemberByID(state.Membership, caller); ok && member.CertificateSHA256 == callerHash {
			if err := clearClusterHostPoweredOff(s, caller); err != nil {
				http.Error(w, "the returning cluster host could not be recorded durably", http.StatusServiceUnavailable)
				return
			}
			status.CallerStatus = member.Status
			// A master answers a member that is behind with a signed re-point notice, so
			// a host that missed the push converges from the master it can reach without
			// having to trust anything a stale host says.
			// A host that refuses to write its own authority also refuses to issue signed
			// statements that move other hosts: a restricted or handed-over master is
			// exactly the host whose view of the cluster may be the stale one.
			handedOff := state.Transfer != nil && state.Transfer.HandedOff
			if status.Role == "master" && state.CAKeyPEM != "" && member.Status == "ready" && state.Restricted == nil && !handedOff {
				notice := protocol.ClusterAuthorityNotice{
					ClusterID: state.Membership.ClusterID, OperationID: clusterRepointOperation(state), Action: "promote",
					FromHostID: s.State.HostID, ToHostID: caller, TargetHostID: s.State.HostID,
					AuthorityGeneration: state.AuthorityGeneration, Membership: state.Membership, IssuedAt: time.Now().UTC(),
				}
				if notice.AuthorityGeneration == 0 {
					notice.AuthorityGeneration = 1
				}
				if signClusterAuthorityNotice(state.CAKeyPEM, &notice) == nil {
					status.Notice = &notice
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(status)
	})
}

// clusterRepointOperation names the notice a probe answers with. A converging host has no
// operation of its own to quote, and the notice is evidence because it is signed and
// higher, not because of its name.
func clusterRepointOperation(state clusterPeerState) string {
	if state.Transfer != nil && state.Transfer.OperationID != "" {
		return state.Transfer.OperationID
	}
	return "cluster-authority-" + state.Membership.ClusterID
}

// ClusterTransferHandler accepts activate, abort and leave only from the pinned master.
// Any member may send repoint because the signed notice proves the sender became master
// before this host learned of the change.
func ClusterTransferHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var request protocol.ClusterTransferRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, protocol.ClusterTransferLimit))
		if decoder.Decode(&request) != nil || decoder.Decode(new(any)) != io.EOF || request.Valid() != nil {
			http.Error(w, "invalid cluster transfer request", http.StatusBadRequest)
			return
		}
		caller, err := authenticateClusterTransferPeer(s, r, request.Action)
		if err != nil {
			http.Error(w, "cluster transfer peer rejected", http.StatusUnauthorized)
			return
		}
		var reply protocol.ClusterTransferReply
		switch request.Action {
		case "activate":
			// The catalog import may outlast the caller's request; it keeps its own bound.
			reply, err = activateClusterAuthority(context.WithoutCancel(r.Context()), s, caller, request)
		case "abort":
			reply, err = abortClusterAuthorityTarget(s, request)
		case "repoint":
			reply, err = applyClusterRepoint(s, caller, request)
		case "leave":
			reply, err = recordClusterLeave(s, caller, request)
		default:
			err = errors.New("invalid cluster transfer action")
		}
		reply.HostID, reply.OperationID, reply.Action = s.State.HostID, request.OperationID, request.Action
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			reply.Accepted, reply.Error = false, clusterTransferError(err)
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(reply)
			return
		}
		reply.Accepted = true
		_ = json.NewEncoder(w).Encode(reply)
	})
}

// authenticateClusterTransferPeer admits the pinned master for the master-issued actions and
// any current ready member for a re-point. Both end at the same place: the notice must be
// signed by the cluster CA, and the handler checks that separately.
func authenticateClusterTransferPeer(s *Store, r *http.Request, action string) (protocol.ClusterMember, error) {
	if action == "repoint" {
		return authenticateClusterMember(s, r)
	}
	return AuthenticateClusterMaster(s, r)
}

// authenticateClusterMember admits any current ready member, the master included, on any host
// of the cluster.
func authenticateClusterMember(s *Store, r *http.Request) (protocol.ClusterMember, error) {
	if r == nil || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		return protocol.ClusterMember{}, errors.New("cluster peer client certificate is required")
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || state.Membership.Valid() != nil {
		return protocol.ClusterMember{}, errors.New("cluster membership is unavailable")
	}
	leaf := r.TLS.PeerCertificates[0]
	hash := fmt.Sprintf("%x", sha256.Sum256(leaf.Raw))
	member, ok := clusterMemberByID(state.Membership, leaf.Subject.CommonName)
	if !ok || member.CertificateSHA256 != hash || member.Status != "ready" {
		return protocol.ClusterMember{}, errors.New("cluster peer is not an admitted member")
	}
	return member, nil
}

// activateClusterAuthority replays the result by operation ID so a lost reply
// cannot trigger a second activation or advance the generation twice.
func activateClusterAuthority(ctx context.Context, s *Store, master protocol.ClusterMember, request protocol.ClusterTransferRequest) (protocol.ClusterTransferReply, error) {
	var reply protocol.ClusterTransferReply
	clusterStorageReconcileMu.Lock()
	defer clusterStorageReconcileMu.Unlock()
	notice := request.Notice
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || state.Membership.Valid() != nil || state.CAPEM == "" {
		return reply, errors.New("cluster membership is unavailable")
	}
	if record := state.Transfer; record != nil && record.OperationID == request.OperationID && record.Role == "target" {
		if record.Stage == "aborted" {
			return reply, errors.New("this cluster master change was aborted on this host")
		}
		if state.Membership.MasterHostID == s.State.HostID {
			// Already activated. Answer with the same signed re-point notice.
			repoint, noticeErr := clusterRepointNotice(s, state, record)
			if noticeErr != nil {
				return reply, noticeErr
			}
			reply.Activated, reply.AuthorityGeneration = true, state.AuthorityGeneration
			reply.MembershipGeneration, reply.Notice = state.Membership.Generation, repoint
			return reply, nil
		}
	}
	if state.Membership.MasterHostID == s.State.HostID {
		return reply, errors.New("this host is already the master of its cluster")
	}
	if notice.Action != "promote" || notice.ClusterID != state.Membership.ClusterID || notice.ToHostID != s.State.HostID || notice.TargetHostID != s.State.HostID {
		return reply, errors.New("cluster master change notice does not address this host")
	}
	if notice.FromHostID != state.Membership.MasterHostID || notice.FromHostID != master.HostID {
		return reply, errors.New("cluster master change notice is not from the current cluster master")
	}
	if err = verifyClusterAuthorityNotice(state.CAPEM, notice); err != nil {
		return reply, err
	}
	// The authority this host adopts is the replica it already holds and verified, at
	// exactly the generation the outgoing master froze and signed away. A replica that is
	// missing, unverified or at another generation blocks the activation; nothing about
	// this step recomputes or invents authority.
	replica, err := loadClusterReplica(s)
	if err != nil || replica == nil {
		return reply, errors.New("this host holds no cluster authority replica to activate")
	}
	if !replica.Verified || replica.Replica.Generation != notice.AuthorityGeneration {
		return reply, errors.New("this host's cluster authority replica is not the generation being handed over")
	}
	if replica.Replica.ClusterID != state.Membership.ClusterID || replica.Replica.MasterHostID != notice.FromHostID || replica.Replica.MemberHostID != s.State.HostID {
		return reply, errors.New("this host's cluster authority replica names another cluster, master or member")
	}
	if err = verifyClusterAuthorityReplica(state.CAPEM, replica.Replica); err != nil {
		return reply, err
	}
	if err = replica.Replica.Valid(); err != nil {
		return reply, err
	}
	record := &clusterTransferRecord{
		OperationID: request.OperationID, Action: "promote", Role: "target", TargetHostID: s.State.HostID,
		Stage: "activate", Frozen: true, AuthorityGeneration: notice.AuthorityGeneration, Notice: &notice,
	}
	if err := prepareClusterAuthorityTarget(ctx, s, master, replica.Replica, record); err != nil {
		return reply, err
	}
	repoint, err := adoptClusterAuthorityFromReplicaLocked(ctx, s, replica.Replica, record)
	if err != nil {
		return reply, err
	}
	reply.Activated, reply.AuthorityGeneration = true, notice.AuthorityGeneration+1
	reply.MembershipGeneration, reply.Notice = record.MembershipGeneration, repoint
	return reply, nil
}

// The caller holds the adoption fence. A new target permit needs the source's
// current durable hand-off, not an old signed notice whose abort receipt moved on.
func prepareClusterAuthorityTarget(ctx context.Context, s *Store, master protocol.ClusterMember, replica protocol.ClusterAuthorityReplica, record *clusterTransferRecord) error {
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil {
		return err
	}
	if state.Membership.ClusterID != replica.ClusterID || state.Membership.MasterHostID != replica.MasterHostID ||
		state.Membership.Generation > replica.Membership.Generation {
		return errors.New("cluster membership changed before authority activation")
	}
	if previous := state.Transfer; previous != nil && !clusterTransferTerminal(previous.Stage) {
		if err := clusterAuthorityAdoptionRefusal(state, replica, record); err != nil {
			return err
		}
	}
	if previous := state.Transfer; previous != nil && previous.OperationID == record.OperationID && previous.Stage == "aborted" {
		return errors.New("this cluster master change was aborted on this host")
	}
	origin, err := ClusterMasterURL(s)
	if err != nil {
		return err
	}
	status, err := probeClusterAuthority(ctx, s, origin, master.HostID, 20*time.Second)
	if err != nil {
		return err
	}
	current := status.Transfer
	if status.ClusterID != replica.ClusterID || status.MasterHostID != replica.MasterHostID || status.Role != "master" ||
		status.MembershipGeneration != replica.Membership.Generation || status.AuthorityGeneration != replica.Generation ||
		!status.Frozen || !status.HandedOff || current == nil || current.Role != "source" || current.Action != "promote" ||
		current.OperationID != record.OperationID || current.TargetHostID != s.State.HostID ||
		current.Stage != "activate" || current.AuthorityGeneration != replica.Generation {
		return errors.New("the outgoing Core no longer authorizes this exact cluster master change")
	}
	return saveClusterTransfer(s, record)
}

// adoptClusterAuthorityFromReplica is the one activation path, used by a planned master change
// and by an operator-confirmed promotion alike. It opens the cluster CA key the replica sealed for
// this host, adopts the replicated VM ownership record, and only then makes this host the
// master at generation+1, in one atomic write. The caller has already established this
// host's right to do it: a signed hand-off from the outgoing master, or a promotion verdict
// whose excluded hosts the operator confirmed powered off.
func adoptClusterAuthorityFromReplica(ctx context.Context, s *Store, replica protocol.ClusterAuthorityReplica, record *clusterTransferRecord) (*protocol.ClusterAuthorityNotice, error) {
	clusterStorageReconcileMu.Lock()
	defer clusterStorageReconcileMu.Unlock()
	return adoptClusterAuthorityFromReplicaLocked(ctx, s, replica, record)
}

func adoptClusterAuthorityFromReplicaLocked(ctx context.Context, s *Store, replica protocol.ClusterAuthorityReplica, record *clusterTransferRecord) (*protocol.ClusterAuthorityNotice, error) {
	if !hostPowerTargetMu.TryLock() {
		return nil, ErrHostPowerInProgress
	}
	defer hostPowerTargetMu.Unlock()
	receipt, err := readHostPowerReceipt(s.dir)
	if err != nil {
		return nil, err
	}
	if receipt.ID != "" && receipt.Stage != "failed" {
		bootID, err := clusterVMAutostartBootID()
		if err != nil {
			return nil, err
		}
		if receipt.BootID == bootID {
			return nil, ErrHostPowerInProgress
		}
	}
	if err := replicatedBondJoinRefusal(replica); err != nil {
		return nil, err
	}
	if err := unresolvedStorageInitializationRefusal(replica.ResourceMutations); err != nil {
		return nil, err
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || state.Membership.Valid() != nil {
		return nil, errors.New("cluster membership is unavailable")
	}
	if err := clusterAuthorityAdoptionRefusal(state, replica, record); err != nil {
		return nil, err
	}
	if appsHasSwarmNetworks(replica.Membership.Apps) {
		if err := reserveLocalAppSwarmNetworks(ctx); err != nil {
			return nil, err
		}
	}
	bondReplica := replica
	if record.Role == "candidate" {
		bondReplica, err = settledClusterBondPromotion(s, replica)
		if err != nil {
			return nil, err
		}
	}
	if err := replicatedPendingBondRefusal(bondReplica); err != nil {
		return nil, err
	}
	if replica.MemberHostID != s.State.HostID || replica.ClusterID != state.Membership.ClusterID || replica.Valid() != nil || verifyClusterAuthorityReplica(state.CAPEM, replica) != nil {
		return nil, errors.New("authority adoption requires this host's valid signed cluster replica")
	}
	stored, err := loadClusterReplicaUnchecked(s)
	digest, digestErr := replica.ContentDigest()
	if err != nil || digestErr != nil || stored == nil || !stored.Verified || stored.Replica.Generation != replica.Generation || stored.Digest != digest {
		return nil, errors.New("authority adoption requires the latest accepted cluster replica")
	}
	localMembershipGeneration := state.Membership.Generation
	caKeyPEM, err := unwrapClusterCAKey(state.KeyPEM, replica)
	if err != nil {
		return nil, err
	}
	if _, err = parseClusterCAKey(caKeyPEM); err != nil {
		return nil, errors.New("the wrapped cluster CA key is unusable on this host")
	}
	if record.Role == "target" {
		if err := setClusterStorageAuthorityLease(ctx, s, replica.Membership, true, false); err != nil {
			return nil, err
		}
	}
	if err = restoreCrossSiteJobs(s, state.KeyPEM, replica); err != nil {
		return nil, err
	}
	membership := nextClusterMembership(replica.Membership, s.State.HostID, "")
	if record.Action == "promote" && record.Role == "candidate" {
		if record.TargetHostID != s.State.HostID || record.AuthorityGeneration != replica.Generation {
			return nil, errors.New("the confirmed promotion does not match the authority being adopted")
		}
		// The hosts the operator confirmed powered off acknowledge nothing until they rejoin.
		for _, hostID := range record.FenceAgreed {
			if _, ok := clusterMemberByID(replica.Membership, hostID); !ok {
				return nil, errors.New("a confirmed powered-off host is no longer in the cluster membership")
			}
			for i := range membership.Members {
				if membership.Members[i].HostID == hostID {
					membership.Members[i].ReplicaAckExcluded = true
					break
				}
			}
		}
	}
	if err = membership.Valid(); err != nil {
		return nil, errors.New("the replicated membership cannot name this host as master")
	}
	if err = validatePrivateVNIAuthority(replica.Networks, replica.PrivateVNIReservations); err != nil {
		return nil, err
	}
	if err = validateClusterBondAdoptionMembership(bondReplica); err != nil {
		return nil, err
	}
	record.AuthorityGeneration, record.MembershipGeneration = replica.Generation, membership.Generation
	// Recorded before anything is adopted, so a crash mid-activation resumes here instead
	// of leaving a host that cannot say what it was doing.
	if err = saveClusterTransfer(s, record); err != nil {
		return nil, errors.New("the cluster master change could not be recorded durably")
	}
	if err := adoptClusterAuthoritySharedLVM(ctx, s, replica, record.OperationID); err != nil {
		return nil, err
	}
	clusterVMMu.Lock()
	vmSnapshot, snapErr := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if snapErr != nil {
		return nil, errors.New("this host's VM execution state is unavailable")
	}
	// The VM ownership record is adopted before this host records itself master, so it is
	// never master without knowing who owns which guest. Adoption is idempotent and the
	// published inventory snapshots are this host's own observations, which are kept.
	if err = adoptClusterVMAuthority(s, replica); err != nil {
		return nil, err
	}
	if err = adoptPrivateVNIs(s, replica.PrivateVNIReservations); err != nil {
		return nil, err
	}
	if err = adoptClusterBondAuthority(ctx, s, bondReplica); err != nil {
		return nil, err
	}
	if err = AdoptBondNetworkAuthority(s, replica.BondNetworkOperations); err != nil {
		return nil, err
	}
	if err = adoptBondJoinAuthority(s, replica.BondJoinAdmissions, replica.Membership); err != nil {
		return nil, err
	}
	removedNetworks := map[string]bool{}
	if err = adoptClusterNetworkUplinks(ctx, s, replica, record.OperationID, removedNetworks); err != nil {
		return nil, err
	}
	// The deletion can reach a member before the replica that retires its removal marker.
	mutations := slices.DeleteFunc(slices.Clone(replica.ResourceMutations), func(m protocol.ClusterResourceMutation) bool {
		return m.Resource == "network" && removedNetworks[m.ResourceID]
	})
	// Backup repositories, policies, retained runs and catalog index land with the same
	// activation: the survivor must not become master with empty backup authority while
	// the signed replica still named those jobs (Campaign B).
	backupRoot, rollbackBackup, releaseBackup, err := stageClusterBackupAuthorityActivationPages(s, replica.BackupManifest, replica.Generation)
	if err != nil {
		clusterVMMu.Lock()
		for host := range vmSnapshot.PoweredOff {
			if clusterHostPoweredOffInvalidatedLocked(s, host) {
				delete(vmSnapshot.PoweredOff, host)
			}
		}
		_ = saveClusterVMs(s, vmSnapshot)
		clusterVMMu.Unlock()
		return nil, err
	}
	defer releaseBackup()
	clusterVMMu.Lock()
	clusterPeerMu.Lock()
	state, err = loadClusterPeer(s)
	if err == nil {
		err = clusterAuthorityAdoptionRefusal(state, replica, record)
	}
	if err == nil && state.Membership.Generation != localMembershipGeneration {
		err = errors.New("cluster membership changed during authority activation")
	}
	if err == nil && record.Role == "candidate" &&
		!clusterHostLivenessEpochsUnchangedLocked(s, record.FenceAgreed, record.LivenessEpochs) {
		err = errors.New("a cluster host returned during promotion activation; retry its power-off confirmation")
	}
	var rollbackResourceMutations, rollbackRollout func()
	if err == nil {
		state.CAKeyPEM, state.Membership = caKeyPEM, membership
		state.AuthorityGeneration, state.AuthorityDigest = replica.Generation+1, ""
		state.SilentSince = nil // A silence recorded in an earlier term as master is not this term's.
		state.BackupActiveRoot = backupRoot
		state.Offers = map[string]clusterJoinOffer{}
		state.Restricted = nil
		if self, ok := clusterMemberByID(membership, s.State.HostID); ok && self.PeerOrigin != "" {
			state.MasterURL = self.PeerOrigin
		}
		record.Stage = "repoint"
		record.Frozen = false
		if record.Role == "candidate" {
			record.Stage, record.Frozen = "activate", true
		}
		record.UpdatedAt = time.Now().UTC()
		stored := *record
		state.Transfer = &stored
		// A rollout the old master was running is inherited paused, never continued: an
		// operator decides resume or abort. It is on this host's disk before the write that
		// makes this host the master, so there is never a master without it.
		rollbackRollout, err = AdoptClusterUpdateOnPromotion(s, replica.UpdateRollout)
		if err == nil && clusterTransferFailSavePeerAfterVMAdopt != nil {
			err = clusterTransferFailSavePeerAfterVMAdopt()
		}
		if err == nil {
			rollbackResourceMutations, err = adoptClusterResourceMutations(s, mutations)
		}
		if err == nil {
			// One atomic write makes this host the master: the CA key, the membership and the
			// new generation land together or not at all.
			err = saveClusterAuthorityAdoption(s, state)
		}
	}
	clusterPeerMu.Unlock()
	clusterVMMu.Unlock()
	if err != nil {
		// saveClusterPeer can report a late durability error after its rename.
		// If the peer record may already select the new backup tree, leave the
		// adopted VM and resource state intact for transfer reconciliation.
		observed, readErr := loadClusterPeer(s)
		record.Stage = "activate"
		if readErr != nil || observed.BackupActiveRoot == backupRoot {
			return nil, errors.New("it is not known whether the cluster master change was saved; check the cluster before trying again")
		}
		if rollbackRollout != nil {
			rollbackRollout()
		}
		if rollbackResourceMutations != nil {
			rollbackResourceMutations()
		}
		if rollbackBackup != nil {
			rollbackBackup()
		}
		clusterVMMu.Lock()
		for host := range vmSnapshot.PoweredOff {
			if clusterHostPoweredOffInvalidatedLocked(s, host) {
				delete(vmSnapshot.PoweredOff, host)
			}
		}
		restoreErr := saveClusterVMs(s, vmSnapshot)
		clusterVMMu.Unlock()
		if restoreErr != nil {
			return nil, errors.New("the cluster master change could not be recorded durably and the VM ownership snapshot could not be restored")
		}
		return nil, errors.New("the cluster master change could not be recorded durably")
	}
	releaseBackup()
	return clusterRepointNotice(s, state, record)
}

func clusterAuthorityAdoptionRefusal(state clusterPeerState, replica protocol.ClusterAuthorityReplica, record *clusterTransferRecord) error {
	previous := state.Transfer
	if previous == nil || previous.OperationID != record.OperationID || previous.Role != record.Role ||
		previous.Action != "promote" || previous.Stage != "activate" || previous.TargetHostID != record.TargetHostID ||
		previous.AuthorityGeneration != replica.Generation || (record.Role != "candidate" && record.Role != "target") {
		return errors.New("this exact cluster master change is no longer authorized on this host")
	}
	if state.Membership.ClusterID != replica.ClusterID || state.Membership.MasterHostID != replica.MasterHostID ||
		state.Membership.Generation > replica.Membership.Generation {
		return errors.New("cluster membership changed before authority activation")
	}
	return nil
}

func adoptClusterResourceMutations(s *Store, mutations []protocol.ClusterResourceMutation) (func(), error) {
	if err := protocol.ValidateClusterResourceMutations(mutations); err != nil {
		return nil, errors.New("replicated cluster resource mutations are invalid")
	}
	clusterStorageMu.Lock()
	state, err := loadClusterStorage(s)
	if err != nil {
		clusterStorageMu.Unlock()
		return nil, errors.New("cluster resource mutation state is unavailable")
	}
	previous := make(map[string]string)
	for key, operation := range state.Mutations {
		if strings.HasPrefix(key, clusterResourceMutationPrefix) {
			previous[key] = operation
			delete(state.Mutations, key)
		}
	}
	for _, mutation := range mutations {
		state.Mutations[clusterResourceMutationKey(mutation.Resource, mutation.ResourceID)] = mutation.OperationID
	}
	err = saveClusterStorage(s, state)
	clusterStorageMu.Unlock()
	if err != nil {
		return nil, err
	}
	return func() {
		clusterStorageMu.Lock()
		defer clusterStorageMu.Unlock()
		current, loadErr := loadClusterStorage(s)
		if loadErr != nil {
			return
		}
		for key := range current.Mutations {
			if strings.HasPrefix(key, clusterResourceMutationPrefix) {
				delete(current.Mutations, key)
			}
		}
		for key, operation := range previous {
			current.Mutations[key] = operation
		}
		_ = saveClusterStorage(s, current)
	}, nil
}

// clusterRepointNotice is the new master's signed statement of the new membership. Every other
// host adopts the master change from this and nothing else.
func clusterRepointNotice(s *Store, state clusterPeerState, record *clusterTransferRecord) (*protocol.ClusterAuthorityNotice, error) {
	if state.CAKeyPEM == "" || state.Membership.MasterHostID != s.State.HostID {
		return nil, errors.New("only the cluster master signs a re-point notice")
	}
	notice := protocol.ClusterAuthorityNotice{
		ClusterID: state.Membership.ClusterID, OperationID: record.OperationID, Action: record.Action,
		FromHostID: s.State.HostID, ToHostID: s.State.HostID, TargetHostID: record.TargetHostID,
		AuthorityGeneration: state.AuthorityGeneration, Membership: state.Membership, IssuedAt: time.Now().UTC(),
	}
	if err := signClusterAuthorityNotice(state.CAKeyPEM, &notice); err != nil {
		return nil, err
	}
	return &notice, nil
}

// adoptClusterVMAuthority writes the replicated VM ownership record into this host's own
// cluster/vms.json, byte for byte: every VM ID, owner, epoch, spec revision and pending
// update is preserved. The per-member published inventory snapshots are observations this
// host collected and keeps; a promoted master re-collects the rest.
func adoptClusterVMAuthority(s *Store, replica protocol.ClusterAuthorityReplica) error {
	var vms map[string]clusterVMRecord
	if json.Unmarshal(replica.VMs, &vms) != nil {
		return errors.New("the replicated VM ownership record is unreadable")
	}
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	state, err := loadClusterVMs(s)
	if err != nil {
		return errors.New("this host's VM execution state is unavailable")
	}
	if state.VMs == nil {
		state.VMs = map[string]clusterVMRecord{}
	}
	for id, record := range vms {
		state.VMs[id] = record
	}
	if err := mergeNICRefusalAuthority(s, &state, replica); err != nil {
		return err
	}
	if err = saveClusterVMs(s, state); err != nil {
		return errors.New("the replicated VM ownership record could not be stored")
	}
	return nil
}

// adoptClusterNetworkUplinks carries the old master's per-host uplink rows into this host's own
// registration of each cluster VLAN. A member's copy never holds them: the master hands every
// member only its own uplink. Without this step the new master would resolve every other
// host to no uplink and drop each operator-chosen map. The old master's own NIC becomes its
// row; this host's row is dropped, because its uplink is the registration's own. Each row is
// one network-map step on Core's generation chain, and the registration is stepped up to the
// replica's generation so a member's later remap is not refused as stale. Steps are skipped
// once applied, so a resumed activation repeats nothing, and they are inert while this host
// is still a member: the rows are served only by a master. Shared networks carry their
// whole host list, or an explicit removal if the last pull missed it.
func adoptClusterNetworkUplinks(ctx context.Context, s *Store, replica protocol.ClusterAuthorityReplica, operationID string, removedNetworks map[string]bool) error {
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	current := func(id string) (protocol.NetworkRegistration, bool, error) {
		applied, err := engine.AppliedNetworks()
		if err != nil {
			return protocol.NetworkRegistration{}, false, err
		}
		for _, n := range applied {
			if n.ID == id && !n.Tombstone {
				return n, true, nil
			}
		}
		return protocol.NetworkRegistration{}, false, nil
	}
	step := func(n protocol.NetworkRegistration, name string, row *protocol.HostUplink, mtu *int) error {
		generation := protocol.NetworkGeneration(n)
		kind, action := "network-update", "update"
		if row != nil {
			kind, action = "network-map", "map"
		}
		return executeClusterResourceLifecycle(ctx, engine, protocol.Command{
			OperationID: fmt.Sprintf("%x", sha256.Sum256([]byte("adopt-network-uplink\x00"+operationID+"\x00"+n.ID+"\x00"+strconv.FormatUint(generation, 10)))),
			Kind:        kind,
			ResourceLifecycle: &protocol.ResourceLifecycleRequest{
				Resource: "network", Action: action, ResourceID: n.ID, ClusterID: s.State.ClusterID, HostID: s.State.HostID,
				ExpectedGeneration: generation, Name: name, HostUplink: row, MTU: mtu,
			},
		})
	}
	// Read the existing tombstones once. Only missing removals need a journal operation.
	applied, err := engine.ReplicaNetworks(s.State.ClusterID)
	if err != nil {
		return err
	}
	local := make(map[string]protocol.NetworkRegistration, len(applied))
	for _, n := range applied {
		local[n.ID] = n
	}
	for _, old := range replica.Networks {
		n, ok := local[old.ID]
		// A pull since the last replica may have removed this ID permanently.
		// ReplicaNetworks omits member-only eject cleanup, which still needs reapplication.
		if n.Tombstone && old.Kind == "shared" && old.ClusterID == s.State.ClusterID {
			removedNetworks[old.ID] = true
			continue
		}
		if old.Tombstone {
			if old.Kind != "shared" || old.ClusterID != s.State.ClusterID || old.Generation < 2 ||
				ok && (n.Kind != "shared" || n.ClusterID != old.ClusterID || n.HostID != s.State.HostID) {
				return errors.New("replicated shared network removal does not match this host")
			}
			removedNetworks[old.ID] = true
			remove := protocol.ResourceLifecycleRequest{
				Resource: "network", Action: "remove", ResourceID: old.ID, ClusterID: old.ClusterID,
				HostID: s.State.HostID, ExpectedGeneration: old.Generation - 1,
			}
			if !ok {
				if err := engine.AdoptAbsentSharedNetworkRemoval(ctx, remove, replica.Membership.Generation); err != nil {
					return err
				}
				continue
			}
			// A member may have missed edits before the removal. The ID is permanent.
			remove.ExpectedGeneration = protocol.NetworkGeneration(n)
			if err := engine.CheckNetworkRemoval(ctx, n.ID); err != nil {
				return err
			}
			if err := executeClusterResourceLifecycle(ctx, engine, protocol.Command{
				OperationID: clusterConvergeOperation("network-remove", n.ID, remove.ExpectedGeneration),
				Kind:        "network-remove", ResourceLifecycle: &remove,
			}); err != nil {
				return err
			}
			continue
		}
		ok = ok && !n.Tombstone
		if old.Kind == "shared" {
			// A member already holds the whole host list and only catches up, as it does from its
			// master. A bridge missing here leaves this host not ready; it never stops the change.
			if !ok || protocol.NetworkGeneration(n) < protocol.NetworkGeneration(old) {
				applyErr := applyClusterNetwork(ctx, s, clusterNetworkFor(old, s.State.HostID, replica.MasterHostID))
				if n, ok, err = current(old.ID); err != nil {
					return err
				}
				if !ok || protocol.NetworkGeneration(n) < protocol.NetworkGeneration(old) {
					return fmt.Errorf("shared network %s is not up to date on this host: %v", old.Name, applyErr)
				}
			}
			sameGeneration := protocol.NetworkGeneration(n) == protocol.NetworkGeneration(old)
			if n.Kind != "shared" || sameGeneration && (n.Name != old.Name || !slices.Equal(n.Bridges, old.Bridges)) {
				return fmt.Errorf("shared network %s conflicts with the cluster's record", old.Name)
			}
			continue
		}
		if old.Kind == "private" {
			if !ok || n.Kind != "private" || n.Name != old.Name || n.Source != old.Source || protocol.NetworkGeneration(n) != protocol.NetworkGeneration(old) || !reflect.DeepEqual(n.Private, old.Private) {
				return errors.New("replicated private network is not current on the promotion target")
			}
			continue
		}
		if !ok {
			continue
		}
		rows := slices.DeleteFunc(slices.Clone(old.HostUplinks), func(m protocol.HostUplink) bool { return m.HostID == s.State.HostID })
		if old.Uplink != "" && !slices.ContainsFunc(rows, func(m protocol.HostUplink) bool { return m.HostID == replica.MasterHostID }) {
			rows = append(rows, protocol.HostUplink{HostID: replica.MasterHostID, Uplink: old.Uplink, Method: "manual"})
		}
		for _, row := range rows {
			if slices.Contains(n.HostUplinks, row) {
				continue
			}
			if err = step(n, "", &row, nil); err != nil {
				return err
			}
			if n, _, err = current(old.ID); err != nil {
				return err
			}
		}
		for protocol.NetworkGeneration(n) < protocol.NetworkGeneration(old) || n.Name != old.Name || n.MTU != old.MTU {
			var mtu *int
			if n.MTU != old.MTU {
				v := old.MTU
				mtu = &v
			}
			if err = step(n, old.Name, nil, mtu); err != nil {
				return err
			}
			if n, _, err = current(old.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// abortClusterAuthorityTarget is the target's half of the abort rule. It is one decision under
// this host's own lock: either it has already adopted the authority, and says so, or it
// records that it never will for this operation.
func abortClusterAuthorityTarget(s *Store, request protocol.ClusterTransferRequest) (protocol.ClusterTransferReply, error) {
	var reply protocol.ClusterTransferReply
	clusterStorageReconcileMu.Lock()
	defer clusterStorageReconcileMu.Unlock()
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || state.Membership.Valid() != nil {
		return reply, errors.New("cluster membership is unavailable")
	}
	if state.Membership.MasterHostID == s.State.HostID {
		reply.Activated, reply.AuthorityGeneration = true, state.AuthorityGeneration
		reply.MembershipGeneration = state.Membership.Generation
		return reply, errors.New("this host has already activated the cluster authority; the master change can only go forward")
	}
	record := state.Transfer
	if record != nil && record.OperationID == request.OperationID && record.Role == "target" && !clusterTransferTerminal(record.Stage) {
		replica, err := loadClusterReplicaUnchecked(s)
		if err != nil || replica == nil || !replica.Verified || replica.Replica.Generation != record.AuthorityGeneration ||
			replica.Replica.ClusterID != state.Membership.ClusterID || replica.Replica.MasterHostID != state.Membership.MasterHostID ||
			replica.Replica.MemberHostID != s.State.HostID || replica.Replica.Valid() != nil || verifyClusterAuthorityReplica(state.CAPEM, replica.Replica) != nil {
			return reply, errors.New("the target's authority lease scope is not confirmed by its accepted replica")
		}
		if err := setClusterStorageAuthorityLease(context.Background(), s, replica.Replica.Membership, false, false); err != nil {
			return reply, err
		}
	}
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	current, err := loadClusterPeer(s)
	if err != nil || current.Membership.Generation != state.Membership.Generation || current.Membership.MasterHostID != state.Membership.MasterHostID {
		return reply, errors.New("cluster membership changed during authority abort")
	}
	state = current
	record = state.Transfer
	if record == nil || record.OperationID != request.OperationID {
		record = &clusterTransferRecord{OperationID: request.OperationID, Action: "promote", Role: "target", TargetHostID: s.State.HostID}
	}
	record.Stage, record.Status, record.Frozen, record.HandedOff = "aborted", "failed", false, false
	record.UpdatedAt = time.Now().UTC()
	stored := *record
	state.Transfer = &stored
	if err = saveClusterPeer(s, state); err != nil {
		return reply, errors.New("the abort could not be recorded durably")
	}
	reply.MembershipGeneration = state.Membership.Generation
	return reply, nil
}

// applyClusterRepoint adopts a new master. It is the only way a host changes which host it
// follows: a cluster-CA-signed notice whose membership is at a strictly higher generation and
// names the caller as its master. A lower or equal generation is refused, so a stale master
// can never call a host back.
func applyClusterRepoint(s *Store, caller protocol.ClusterMember, request protocol.ClusterTransferRequest) (protocol.ClusterTransferReply, error) {
	var reply protocol.ClusterTransferReply
	if !hostPowerTargetMu.TryLock() {
		return reply, ErrHostPowerInProgress
	}
	defer hostPowerTargetMu.Unlock()
	notice := request.Notice
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil || state.Membership.Valid() != nil || state.CAPEM == "" {
		return reply, errors.New("cluster membership is unavailable")
	}
	reply.MembershipGeneration = state.Membership.Generation
	// The notice is addressed either to this host or to its sender; the signature covers
	// that field either way, so neither form can be re-addressed in transit.
	if notice.ClusterID != state.Membership.ClusterID || (notice.ToHostID != s.State.HostID && notice.ToHostID != caller.HostID) {
		return reply, errors.New("cluster re-point notice does not address this host")
	}
	if notice.Membership.Valid() != nil || notice.Membership.ClusterID != state.Membership.ClusterID || notice.Membership.MasterHostID != caller.HostID {
		return reply, errors.New("cluster re-point notice does not name its sender as the cluster master")
	}
	if err = verifyClusterAuthorityNotice(state.CAPEM, notice); err != nil {
		return reply, err
	}
	if notice.Membership.Generation <= state.Membership.Generation {
		if state.Membership.MasterHostID == caller.HostID {
			// Already following this master at this generation or later.
			reply.AuthorityGeneration = state.AuthorityGeneration
			return reply, nil
		}
		return reply, errors.New("cluster re-point notice is not newer than this host's membership")
	}
	if _, ok := clusterMemberByID(notice.Membership, s.State.HostID); !ok {
		return reply, errors.New("cluster re-point notice does not name this host")
	}
	master, _ := clusterMemberByID(notice.Membership, caller.HostID)
	if master.PeerOrigin == "" {
		return reply, errors.New("cluster re-point notice carries no master peer origin")
	}
	if _, err = peerOrigin(master.PeerOrigin); err != nil {
		return reply, errors.New("cluster re-point notice carries an invalid master peer origin")
	}
	demoted := state.Membership.MasterHostID == s.State.HostID
	// A master that handed its own authority over knows exactly what happened and is not
	// restricted by it. Any other demotion is a host discovering that the cluster moved on
	// without it, which is the case that must start nothing until it has reconciled.
	handedOver := state.Transfer != nil && state.Transfer.Role == "source" && state.Transfer.HandedOff && state.Transfer.OperationID == notice.OperationID
	state.Membership, state.MasterURL = notice.Membership, master.PeerOrigin
	if demoted {
		// A demoted master keeps its identity, its certificate and its membership row and
		// gives up exactly one thing: the key that lets it sign this cluster's authority.
		state.CAKeyPEM, state.Offers = "", map[string]clusterJoinOffer{}
		state.AuthorityGeneration, state.AuthorityDigest, state.SilentSince = 0, "", nil
		// Its replica is the one it held before it became master, older than the records it
		// then kept: read as the new master's, it would run backup jobs deleted since. It waits
		// for the new master's replica instead. Removed before the demotion is saved, so a crash
		// in between leaves a master, not a member with the old copy.
		clusterReplicaMu.Lock()
		err = os.Remove(clusterReplicaFile(s))
		clusterReplicaMu.Unlock()
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return reply, errors.New("the previous cluster authority replica could not be removed")
		}
		if !handedOver {
			state.Restricted = supersededClusterRestriction(state.Restricted)
		}
	}
	if record := state.Transfer; record != nil && record.Role == "source" && !clusterTransferTerminal(record.Stage) {
		record.Stage, record.Status, record.Frozen, record.HandedOff = "done", "succeeded", false, false
		record.MembershipGeneration, record.LastError = notice.Membership.Generation, ""
		if record.OperationID != notice.OperationID {
			// The cluster moved on by another operation; this transfer did not produce it.
			record.Stage, record.Status = "aborted", "failed"
			record.LastError = "the cluster changed master by another operation"
		}
		record.UpdatedAt = time.Now().UTC()
	}
	if err = saveClusterPeer(s, state); err != nil {
		return reply, errors.New("the new cluster master could not be recorded durably")
	}
	reply.MembershipGeneration, reply.AuthorityGeneration = notice.Membership.Generation, state.AuthorityGeneration
	return reply, nil
}

// recordClusterLeave records an eject on the host being ejected. It performs nothing here: the
// re-initialization rewrites this Core's own cluster identity, so it runs on the goroutine
// that owns the Store, exactly as a completed join does.
func recordClusterLeave(s *Store, master protocol.ClusterMember, request protocol.ClusterTransferRequest) (protocol.ClusterTransferReply, error) {
	var reply protocol.ClusterTransferReply
	if !hostPowerTargetMu.TryLock() {
		return reply, ErrHostPowerInProgress
	}
	defer hostPowerTargetMu.Unlock()
	notice := request.Notice
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil || state.Membership.Valid() != nil || state.CAPEM == "" {
		return reply, errors.New("cluster membership is unavailable")
	}
	reply.MembershipGeneration = state.Membership.Generation
	if notice.Action != "eject" || notice.ClusterID != state.Membership.ClusterID || notice.TargetHostID != s.State.HostID || notice.ToHostID != s.State.HostID {
		return reply, errors.New("cluster eject notice does not address this host")
	}
	if notice.FromHostID != state.Membership.MasterHostID || notice.FromHostID != master.HostID {
		return reply, errors.New("cluster eject notice is not from the current cluster master")
	}
	if err = verifyClusterAuthorityNotice(state.CAPEM, notice); err != nil {
		return reply, err
	}
	if notice.Membership.Valid() != nil || notice.Membership.Generation <= state.Membership.Generation {
		return reply, errors.New("cluster eject notice is not newer than this host's membership")
	}
	if member, ok := clusterMemberByID(notice.Membership, s.State.HostID); ok && member.Status == "ready" {
		return reply, errors.New("cluster eject notice still names this host as a ready member")
	}
	if record := state.Transfer; record != nil && record.Role == "ejected" && record.OperationID == request.OperationID {
		return reply, nil
	}
	state.Transfer = &clusterTransferRecord{
		OperationID: request.OperationID, Action: "eject", Role: "ejected", TargetHostID: s.State.HostID,
		Stage: "leave", Status: "pending", MembershipGeneration: notice.Membership.Generation,
		Notice: &notice, UpdatedAt: time.Now().UTC(),
	}
	if err = saveClusterPeer(s, state); err != nil {
		return reply, errors.New("the eject could not be recorded durably")
	}
	return reply, nil
}

// ExecuteClusterTransfer records the Controller's durable transfer command on the current
// master and drives it as far as it gets in this pass. Every later pass resumes it from the
// tick with no Controller at all.
func ExecuteClusterTransfer(ctx context.Context, s *Store, cmd protocol.Command) protocol.Result {
	result := protocol.Result{OperationID: cmd.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	v := cmd.Cluster
	if v == nil || v.Valid() != nil || (v.Action != "master-change" && v.Action != "eject" && v.Action != "transfer-cancel") {
		result.Error = "cluster transfer command carries no transfer request"
		return result
	}
	clusterTransferMu.Lock()
	defer clusterTransferMu.Unlock()
	// Serialize abandoning an import with every manifest/import drive. Native arrivals
	// already admitted by this master must finish before the frozen membership removal.
	if v.Action == "eject" {
		runtime := clusterStorageManifestRuntimeFor(s)
		runtime.work.Lock()
		defer runtime.work.Unlock()
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || state.Membership.Valid() != nil {
		result.Error = "cluster membership is unavailable"
		return result
	}
	// After activation the old master is deliberately demoted but keeps the exact durable
	// receipt. Return its irreversible result even when the Controller still carries the
	// pre-handoff generation; every cancellation that could still mutate stays behind the
	// normal authority and version guards below.
	if v.Action == "transfer-cancel" && irreversibleMasterChangeReceipt(state.Transfer, v.MemberHostID) {
		result.Error = "the target has already activated this cluster authority; the master change can only go forward"
		return result
	}
	if state.Membership.MasterHostID != s.State.HostID || v.Membership.MasterHostID != s.State.HostID {
		result.Error = "only the cluster master starts a master change or an eject"
		return result
	}
	if v.ExpectedVersion != 0 && v.ExpectedVersion != state.Membership.Generation {
		result.Error = "cluster membership changed since this request was composed; review the cluster and try again"
		return result
	}
	if v.Action == "transfer-cancel" {
		status, cancelErr := cancelClusterTransfer(ctx, s, cmd.OperationID, v.MemberHostID, v)
		if cancelErr != nil {
			result.Error = clusterTransferError(cancelErr)
			return result
		}
		// The cancellation succeeded. Inventory reports the transfer's terminal stage
		// separately, and a refused cancellation returns a failed status above.
		result.Status, result.Error = "succeeded", status.Error
		if status.Status == "pending" {
			result.Status = "needs_attention"
		}
		return result
	}
	record := state.Transfer
	if record != nil && record.OperationID != cmd.OperationID && !clusterTransferTerminal(record.Stage) {
		result.Error = "another cluster authority transfer is already in progress on this cluster"
		return result
	}
	if record == nil || record.OperationID != cmd.OperationID {
		action := "promote"
		if v.Action == "eject" {
			action = "eject"
		}
		record = &clusterTransferRecord{OperationID: cmd.OperationID, Action: action, Role: "source", TargetHostID: v.MemberHostID, Stage: "freeze", Status: "pending", Frozen: true}
		// Hold the backup write lock through the first durable freeze. Otherwise
		// a backup can be admitted between the unresolved-work check and the
		// transfer record, or be blocked from settling by a refused transfer.
		clusterBackupAuthorityMu.Lock()
		backupErr := clusterRecoveryTransferRefusal(s, action)
		if backupErr == nil {
			backupErr = unsettledBackupTransferRefusal(s, action, v.MemberHostID)
		}
		if backupErr == nil {
			backupErr = saveClusterTransfer(s, record)
		}
		clusterBackupAuthorityMu.Unlock()
		if backupErr != nil {
			result.Error = clusterTransferError(backupErr)
			return result
		}
	}
	status := advanceClusterTransfer(ctx, s, record, 20*time.Second)
	result.Status, result.Error, result.ObservedAt = status.Status, status.Error, status.ObservedAt
	if result.Status == "pending" {
		// The command is terminal for the Controller; the hosts keep working and report
		// their true stage in inventory rather than holding the operation open.
		result.Status = "needs_attention"
	}
	return result
}

func irreversibleMasterChangeReceipt(record *clusterTransferRecord, targetHostID string) bool {
	return record != nil && record.Action == "promote" && record.TargetHostID == targetHostID && (record.Role == "target" || (record.Role == "source" && record.Stage == "done"))
}

// cancelClusterTransfer is the abort rule, gated by clusterTransferCancellable. Before the
// hand-off a master change simply unfreezes and keeps the current master; in the hand-off
// window it is allowed only when the target proves, under its own lock, that it never
// activated and never will for this operation. An eject whose membership is already written
// and a promotion that has activated are refused outright: they can only go forward.
func cancelClusterTransfer(ctx context.Context, s *Store, operationID, targetHostID string, fence *protocol.ClusterCommand) (protocol.ClusterTransferStatus, error) {
	record, err := loadClusterTransfer(s)
	if err != nil {
		return protocol.ClusterTransferStatus{}, errors.New("cluster authority transfer state is unavailable")
	}
	if record == nil || (record.Role != "source" && record.Role != "candidate" && record.Role != "target") {
		return protocol.ClusterTransferStatus{}, errors.New("no cluster authority transfer is in progress on this cluster")
	}
	if targetHostID != "" && targetHostID != record.TargetHostID {
		return protocol.ClusterTransferStatus{}, errors.New("the cluster authority transfer in progress has another target")
	}
	if clusterTransferTerminal(record.Stage) {
		return protocol.ClusterTransferStatus{}, errors.New("no cluster authority transfer is in progress on this cluster")
	}
	if !clusterTransferCancellable(record) {
		return protocol.ClusterTransferStatus{}, errors.New(clusterTransferForwardOnly(record))
	}
	if record.HandedOff {
		member, err := currentClusterMember(s, record.TargetHostID)
		if err != nil {
			return protocol.ClusterTransferStatus{}, err
		}
		reply, err := clusterTransferRPC(ctx, s, member.PeerOrigin, member.HostID, protocol.ClusterTransferRequest{OperationID: record.OperationID, Action: "abort"}, 20*time.Second)
		if err != nil {
			if reply.Activated {
				return protocol.ClusterTransferStatus{}, errors.New("the target has already activated this cluster authority; the master change can only go forward")
			}
			// Silence cannot rule out activation. Resuming requires confirmed power-off
			// and a check for live storage leases.
			if resumeErr := resumeAfterFencedClusterTarget(ctx, s, record, member, fence); resumeErr != nil {
				return protocol.ClusterTransferStatus{}, resumeErr
			}
			return clusterTransferStatus(record), nil
		}
	}
	if record.Action == "promote" && record.Frozen && (record.Stage == "activate" || record.HandedOff) {
		membership, err := Membership(s)
		if err != nil {
			return protocol.ClusterTransferStatus{}, err
		}
		if err := setClusterStorageAuthorityLease(ctx, s, membership, true, false); err != nil {
			return protocol.ClusterTransferStatus{}, err
		}
	}
	cancelled := "the cluster master change was cancelled by an operator"
	if record.Action == "eject" {
		cancelled = "the cluster member eject was cancelled by an operator"
	}
	record.Stage, record.Status, record.Frozen, record.HandedOff, record.LastError = "aborted", "failed", false, false, cancelled
	if err = saveClusterTransfer(s, record); err != nil {
		return protocol.ClusterTransferStatus{}, errors.New("the cancellation could not be recorded durably")
	}
	if membership, err := Membership(s); err == nil && record.Action == "eject" {
		if target, ok := clusterMemberByID(membership, record.TargetHostID); ok {
			liftEjectStorageBlocks(s, target, record.OperationID)
		}
	}
	return clusterTransferStatus(record), nil
}

// resumeAfterFencedClusterTarget requires the unrestricted source to remain the recorded
// master with the CA key. Confirm power-off for the target alone and reject any peer reply,
// live authority lease or unreadable lease state.
// Resuming at N+2/M+2 supersedes the N+1/M+1 the target could have issued before failing.
// A returning target must follow the superseded path before it can write.
func resumeAfterFencedClusterTarget(ctx context.Context, s *Store, record *clusterTransferRecord, target protocol.ClusterMember, fence *protocol.ClusterCommand) error {
	if fence == nil || !fence.FenceConfirmed || len(fence.FenceHostIDs) != 1 || fence.FenceHostIDs[0] != target.HostID {
		return errors.New("cluster peer " + target.HostID + " did not answer, and this cluster's authority stays with it until that host is powered off; confirm powering off " + target.HostID + " to resume this master change's source")
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || state.Membership.Valid() != nil {
		return errors.New("cluster membership is unavailable")
	}
	if state.Restricted != nil {
		return errors.New(clusterRestrictedReason(state.Restricted))
	}
	if state.Membership.MasterHostID != s.State.HostID || state.CAKeyPEM == "" {
		return errors.New("only the host that handed this cluster's authority over can resume it")
	}
	// It must really be unreachable. A target that answers is cancelled by its own answer,
	// never by powering it off.
	epochs := clusterHostLivenessEpochs(s, []string{target.HostID})
	if status, probeErr := probeClusterAuthority(ctx, s, target.PeerOrigin, target.HostID, 10*time.Second); probeErr == nil {
		if status.Transfer != nil && status.Role == "master" {
			return errors.New("the target has already activated this cluster authority; the master change can only go forward")
		}
		return errors.New("cluster peer " + target.HostID + " is reachable; retry the cancellation rather than powering it off")
	}
	live, err := clusterLiveStorageLeases(ctx, state.Membership, []string{target.HostID})
	if err != nil {
		return errors.New(err.Error() + "; Core resumes only once it can see that the target no longer holds its storage lease")
	}
	if len(live) != 0 {
		return errors.New("cluster host " + target.HostID + " still holds a live storage lease, so it is still running; power it off and confirm again once its lease has expired")
	}
	if err := setClusterStorageAuthorityLease(ctx, s, state.Membership, true, false); err != nil {
		return err
	}
	generation := record.AuthorityGeneration
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	if !clusterHostLivenessEpochsUnchangedLocked(s, []string{target.HostID}, epochs) {
		return errors.New("the target returned while resuming this cluster's authority; retry cancellation")
	}
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err = loadClusterPeer(s)
	if err != nil || state.Membership.Valid() != nil {
		return errors.New("cluster membership is unavailable")
	}
	membership := nextClusterMembership(state.Membership, s.State.HostID, "")
	membership.Generation++
	for i := range membership.Members {
		membership.Members[i].Generation = membership.Generation
	}
	if err = membership.Valid(); err != nil {
		return errors.New("the cluster membership would be invalid after resuming")
	}
	state.Membership = membership
	state.AuthorityGeneration, state.AuthorityDigest = generation+2, ""
	record.Stage, record.Status, record.Frozen, record.HandedOff = "aborted", "failed", false, false
	record.MembershipGeneration = membership.Generation
	record.LastError = "the new master was powered off before it could take over, so this host is the cluster master again"
	record.UpdatedAt = time.Now().UTC()
	stored := *record
	state.Transfer = &stored
	// One atomic write ends the hand-off and resumes this host above anything the target
	// could have minted.
	if err = saveClusterPeer(s, state); err != nil {
		return errors.New("resuming this cluster's authority could not be recorded durably")
	}
	return nil
}

func currentClusterMember(s *Store, hostID string) (protocol.ClusterMember, error) {
	membership, err := Membership(s)
	if err != nil {
		return protocol.ClusterMember{}, errors.New("cluster membership is unavailable")
	}
	member, ok := clusterMemberByID(membership, hostID)
	if !ok {
		return protocol.ClusterMember{}, errors.New("no such member of this cluster")
	}
	if member.PeerOrigin == "" {
		return protocol.ClusterMember{}, errors.New("cluster member " + hostID + " has not advertised a peer endpoint")
	}
	return member, nil
}

// advanceClusterTransfer executes each remaining stage in order, persisting after every one,
// so a crash resumes at the stage that did not complete. Every stage is individually
// idempotent on both hosts.
func advanceClusterTransfer(ctx context.Context, s *Store, record *clusterTransferRecord, timeout time.Duration) protocol.ClusterTransferStatus {
	for !clusterTransferTerminal(record.Stage) {
		var err error
		switch record.Role {
		case "source":
			err = advanceClusterTransferSource(ctx, s, record, timeout)
		case "candidate":
			err = advanceClusterPromotion(ctx, s, record, timeout)
		case "target":
			err = advanceClusterTransferTarget(ctx, s, record, timeout)
		case "ejected":
			// The re-initialization rewrites this Core's cluster identity and runs only on
			// the goroutine that owns the Store; the tick never performs it.
			return clusterTransferStatus(record)
		default:
			err = errors.New("unknown cluster authority transfer role")
		}
		if err != nil {
			record.Attempts++
			record.LastError = clusterTransferError(err)
			break
		}
		record.Attempts, record.LastError = 0, ""
		if saveErr := saveClusterTransfer(s, record); saveErr != nil {
			record.Attempts++
			record.LastError = clusterTransferError(saveErr)
			break
		}
	}
	if (record.Stage == "freeze" || record.Stage == "preflight") && record.LastError != "" {
		// A refusal at the freeze, or at a promotion's preflight, is a decision and nothing
		// moved, so the transfer is over rather than in progress: the cluster is not left
		// holding an operation that would block the next one.
		record.Stage, record.Frozen = "aborted", false
	}
	status := clusterTransferStatus(record)
	record.Status = status.Status
	if err := saveClusterTransfer(s, record); err != nil && status.Status == "succeeded" {
		status.Status, status.Error = "needs_attention", clusterTransferError(err)
	}
	return status
}

func advanceClusterTransferSource(ctx context.Context, s *Store, record *clusterTransferRecord, timeout time.Duration) error {
	switch record.Stage {
	case "freeze":
		return freezeClusterAuthority(s, record)
	case "replicate":
		return replicateClusterAuthority(ctx, s, record, timeout)
	case "activate":
		return handOffClusterAuthority(ctx, s, record, timeout)
	case "remove":
		return removeClusterMembership(s, record)
	case "repoint":
		return repointClusterMembers(ctx, s, record, timeout)
	case "leave":
		return tellClusterMemberToLeave(ctx, s, record, timeout)
	}
	return errors.New("unknown cluster authority transfer stage")
}

func advanceClusterTransferTarget(ctx context.Context, s *Store, record *clusterTransferRecord, timeout time.Duration) error {
	if record.Stage == "repoint" {
		return repointClusterMembers(ctx, s, record, timeout)
	}
	// An activation interrupted before this host recorded itself master is retried by the
	// outgoing master, which is the only host that may issue the hand-off.
	return errors.New("awaiting the outgoing cluster master")
}

// freezeClusterAuthority persists the freeze and pins the generation before transfer
// so the outgoing master cannot grant new authority or renumber it.
func freezeClusterAuthority(s *Store, record *clusterTransferRecord) (err error) {
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return errors.New("only the cluster master freezes cluster authority")
	}
	target, ok := clusterMemberByID(membership, record.TargetHostID)
	if !ok || record.TargetHostID == s.State.HostID {
		return errors.New("no such member of this cluster")
	}
	if record.Action == "promote" && (target.Status != "ready" || target.PeerOrigin == "") {
		return errors.New("only a ready member with a peer endpoint can become the cluster master")
	}
	if record.Action == "eject" {
		if err = clusterEjectRefusal(s, membership, target, record.OperationID); err != nil {
			return err
		}
		defer func() {
			if err != nil {
				liftEjectStorageBlocks(s, target, record.OperationID)
			}
		}()
	}
	if err = clusterRecoveryTransferRefusal(s, record.Action); err != nil {
		return err
	}
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	if err := unsettledBackupTransferRefusal(s, record.Action, record.TargetHostID); err != nil {
		return err
	}
	// The master's own peer origin is what every member already uses to reach it, and what
	// a new master needs to reach it back. Record it before the authority is numbered, so
	// the number covers the content that is then frozen.
	if err = recordClusterMasterPeerOrigin(s); err != nil {
		return err
	}
	// Number the current authority before pinning it, so the generation the target must
	// acknowledge is the content that is actually frozen.
	digest := ""
	for attempt := 0; attempt < 3; attempt++ {
		var generation uint64
		var replica protocol.ClusterAuthorityReplica
		replica, digest, err = buildClusterAuthorityReplica(s)
		if err != nil {
			return err
		}
		if generation, err = advanceClusterAuthorityGeneration(s, digest); err != nil {
			return err
		}
		record.AuthorityGeneration = generation
		if hook := beforeFreezeClusterAuthorityVMLock.Load(); hook != nil {
			(*hook)()
		}
		clusterVMMu.Lock()
		vmState, vmErr := loadClusterVMs(s)
		matches, compareErr := clusterAuthorityVMSectionMatches(replica.VMs, vmState.VMs)
		refusalsMatch, refusalErr := clusterNICRefusalAuthorityMatches(s, vmState.NICRefusals, replica)
		if vmErr != nil || compareErr != nil || refusalErr != nil {
			clusterVMMu.Unlock()
			return errors.New("cluster VM authority is unavailable while freezing")
		}
		if !matches || !refusalsMatch {
			clusterVMMu.Unlock()
			continue
		}
		clusterPeerMu.Lock()
		state, loadErr := loadClusterPeer(s)
		if loadErr != nil {
			clusterPeerMu.Unlock()
			clusterVMMu.Unlock()
			return loadErr
		}
		if state.AuthorityDigest != digest || state.AuthorityGeneration != generation || !reflect.DeepEqual(state.Membership, replica.Membership) {
			clusterPeerMu.Unlock()
			clusterVMMu.Unlock()
			continue
		}
		if err := RefusePendingBondReservations(s); err != nil {
			clusterPeerMu.Unlock()
			clusterVMMu.Unlock()
			return err
		}
		joins, joinErr := loadBondJoinAuthority(s)
		if joinErr != nil || !bytes.Equal(joins, replica.BondJoinAdmissions) {
			clusterPeerMu.Unlock()
			clusterVMMu.Unlock()
			if joinErr != nil {
				return joinErr
			}
			continue
		}
		parents, parentErr := LoadBondNetworkAuthority(s)
		if parentErr != nil || !bytes.Equal(parents, replica.BondNetworkOperations) {
			clusterPeerMu.Unlock()
			clusterVMMu.Unlock()
			if parentErr != nil {
				return parentErr
			}
			continue
		}
		clusterStorageMu.Lock()
		storage, storageErr := loadClusterStorage(s)
		currentMutations, mutationErr := clusterResourceMutationsFromStorage(storage)
		if storageErr != nil || mutationErr != nil {
			clusterStorageMu.Unlock()
			clusterPeerMu.Unlock()
			clusterVMMu.Unlock()
			return errors.New("cluster resource mutation state is unavailable while freezing")
		}
		if err := unresolvedStorageInitializationRefusal(currentMutations); err != nil {
			clusterStorageMu.Unlock()
			clusterPeerMu.Unlock()
			clusterVMMu.Unlock()
			return err
		}
		if clusterResourceMutationPending(storage) {
			clusterStorageMu.Unlock()
			clusterPeerMu.Unlock()
			clusterVMMu.Unlock()
			return errors.New("a cluster resource removal has not finished; wait for it to finish or resolve it before changing the master")
		}
		if !slices.Equal(currentMutations, replica.ResourceMutations) {
			clusterStorageMu.Unlock()
			clusterPeerMu.Unlock()
			clusterVMMu.Unlock()
			continue
		}

		if record.Action == "eject" {
			if err := appsFilesEjectRefusal(state.Membership, record.TargetHostID); err != nil {
				clusterStorageMu.Unlock()
				clusterPeerMu.Unlock()
				clusterVMMu.Unlock()
				return err
			}
		}
		record.Frozen, record.MembershipGeneration = true, state.Membership.Generation
		record.Stage = "replicate"
		if record.Action == "eject" {
			record.Stage = "remove"
		}
		record.UpdatedAt = time.Now().UTC()
		stored := *record
		state.Transfer = &stored
		err = saveClusterPeer(s, state)
		clusterStorageMu.Unlock()
		clusterPeerMu.Unlock()
		clusterVMMu.Unlock()
		return err
	}
	return errors.New("the cluster settings kept changing while the master change was being prepared; nothing was changed, so start the master change again")
}

// clusterRecoveryTransferRefusal refuses a planned master change while the master's recovery job
// runs: the job is not replicated, so the new master would not finish it.
func clusterRecoveryTransferRefusal(s *Store, action string) error {
	if action != "promote" {
		return nil
	}
	// Under the record lock, so a start that already passed its own authority check has saved its job.
	clusterRecoveryMu.Lock()
	job, err := LoadClusterRecovery(s)
	clusterRecoveryMu.Unlock()
	if err != nil {
		return errors.New("VM recovery state is unavailable while changing the cluster master")
	}
	if job != nil && job.State == protocol.RecoveryJobRunning {
		return errors.New("a VM recovery is still running on this cluster; let it finish, or cancel its VMs that have not begun, before changing the cluster master")
	}
	return nil
}

// unsettledBackupTransferRefusal ignores backup operations reserved on the host being ejected
// or on a member that is not ready: no member can settle them, and they must not pin the
// cluster. An eject ignores too an application backup or restore none of whose folders is on
// the host while it waits only for the hosts, which may be that host, to confirm the application
// stopped or hold the restore's record, or a restore nothing drives now: the eject settles that
// wait, and the run goes on by itself once the host is gone. The caller holds
// clusterBackupAuthorityMu. It changes nothing unless it returns nil, and then it only settles
// aged receipts.
func unsettledBackupTransferRefusal(s *Store, action, targetHostID string) error {
	unresolved := errors.New("a backup or restore is running; wait for it to finish, then change the cluster master")
	// A live local mutation owner is running work, however old its receipt is.
	for key := range backupRepositoryMutations {
		if strings.HasPrefix(key, s.dir+"\x00") {
			return unresolved
		}
	}
	runs, err := listClusterBackupRuns(s)
	if err != nil {
		return errors.New("backup run history is unavailable while freezing cluster authority")
	}
	membership, err := Membership(s)
	if err != nil {
		return errors.New("cluster membership is unavailable while freezing cluster authority")
	}
	// A run whose owner cannot settle it: the ejected host, a host that left the cluster, or a
	// member that is not ready.
	unsettleable := func(run protocol.BackupRun) bool {
		if action == "eject" && appBackupRunWaitsWithout(s, run, targetHostID) {
			return true
		}
		if run.HostID == "" || run.HostID == s.State.HostID {
			return false
		}
		owner, found := clusterMemberByID(membership, run.HostID)
		// An application's capture still running on the host being ejected holds the application: it
		// waits. One the master no longer counts as pending holds nothing, and can never settle there.
		return action == "eject" && run.HostID == targetHostID && (run.AppID == "" || run.Status != "pending") || !found || owner.Status != "ready"
	}
	byID := make(map[string]protocol.BackupRun, len(runs))
	for _, run := range runs {
		byID[run.OperationID] = run
	}
	// An operation whose durable run or receipt already ended succeeded or failed is
	// settled; only its journal entry is stale, so it must not pin the cluster.
	live := map[string]JournalEntry{}
	for id, entry := range s.State.Journal {
		if entry.Status == "needs_attention" && backupOperationEnded(s, id) {
			continue
		}
		if run, ok := byID[id]; ok && unsettleable(run) {
			continue
		}
		live[id] = entry
	}
	for _, run := range runs {
		if run.Status == "pending" && !unsettleable(run) {
			return unresolvedBackup(run.OperationID, run.Kind)
		}
	}
	for id, entry := range live {
		if hasUnsettledBackup(map[string]JournalEntry{id: entry}, "") {
			return unresolvedBackup(id, entry.Command.Kind)
		}
	}
	receipts, err := listClusterBackupMetadataReceipts(s)
	if err != nil {
		return errors.New("backup operation receipts are unavailable while freezing cluster authority")
	}
	var aged []protocol.BackupMetadataReceipt
	for _, receipt := range receipts {
		if receipt.Status != "pending" {
			continue
		}
		if time.Since(receipt.ObservedAt) <= peerBackupRunLimit {
			return unresolvedBackup(receipt.OperationID, receipt.Kind)
		}
		aged = append(aged, receipt)
	}
	for _, receipt := range aged {
		// Nothing has progressed it for the run limit, so it is not running work. Record the
		// reason; promotion settles an unresolved receipt this way too.
		receipt.Status, receipt.ObservedAt = "needs_attention", time.Now().UTC()
		receipt.Error = "This action did not finish within " + peerBackupRunLimit.String() + " and no longer blocks the cluster master change. Its result is unknown, so check the target before trying again."
		if err := saveClusterBackupMetadataReceipt(s, receipt); err != nil {
			return errors.New("backup operation receipts could not be settled while freezing cluster authority")
		}
	}
	return nil
}

// unresolvedBackup names the backup operation that refuses a change of cluster authority.
func unresolvedBackup(id, kind string) error {
	return errors.New("backup or restore " + id + " (" + kind + ") has not finished; wait for it to finish (its host must be online), then try again")
}

// appBackupRunWaitsWithout reports an application backup or restore that reads or changes no
// folder on host and is waiting only for the hosts: a capture on another host, or a restore whose
// plan, once made, names no folder there and that nothing drives now.
func appBackupRunWaitsWithout(s *Store, run protocol.BackupRun, host string) bool {
	key := s.dir + "/" + run.OperationID
	_, awaiting := appBackupAwaitingHosts.Load(key)
	switch {
	case run.Kind == protocol.BackupKindAppRestoreReplace || run.Kind == protocol.BackupKindAppRestoreRecreate:
		_, driven := appRestoreDriving.Load(key)
		return run.Stage != "reserved" && (awaiting || !driven) &&
			!slices.ContainsFunc(run.AppRestore, func(f protocol.AppRestoreFolder) bool { return f.HostID == host })
	case run.AppID != "":
		return awaiting && run.HostID != host
	}
	return false
}

// backupOperationEnded reports whether the operation's durable run or receipt is terminal.
func backupOperationEnded(s *Store, id string) bool {
	ended := func(status string) bool { return status == "succeeded" || status == "failed" }
	if run, err := loadClusterBackupRun(s, id); err == nil {
		return ended(run.Status)
	}
	receipt, err := loadClusterBackupMetadataReceipt(s, id)
	return err == nil && ended(receipt.Status)
}

// recordClusterMasterPeerOrigin records the master's own peer origin in its membership row if
// it has none. The first join invitation records it; a master that never invited a member has
// none, and a new master cannot reach its predecessor without it. Like the advertise handler this is a
// recorded observation, not a membership change, so it does not move the generation.
func recordClusterMasterPeerOrigin(s *Store) error {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil || state.Membership.Valid() != nil || state.MasterURL == "" {
		return err
	}
	for i := range state.Membership.Members {
		if state.Membership.Members[i].HostID != s.State.HostID || state.Membership.Members[i].PeerOrigin != "" {
			continue
		}
		if _, originErr := peerOrigin(state.MasterURL); originErr != nil {
			return nil
		}
		state.Membership.Members[i].PeerOrigin = state.MasterURL
		return saveClusterPeer(s, state)
	}
	return nil
}

// clusterEjectRefusal holds every refusal an eject owes its operator, named from the master's
// own durable records. A host is never ejected while the cluster still expects it to run or
// hold anything. operation names the blocks the host puts on its shared storage for the check.
func clusterEjectRefusal(s *Store, membership protocol.ClusterMembership, target protocol.ClusterMember, operation string) error {
	if err := appsFilesEjectRefusal(membership, target.HostID); err != nil {
		return err
	}
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	_, poweredOff := state.PoweredOff[target.HostID]
	poweredOff = poweredOff && !clusterHostPoweredOffInvalidatedLocked(s, target.HostID)
	clusterVMMu.Unlock()
	if err != nil {
		return errors.New("cluster VM ownership state is unavailable")
	}
	if err = clusterEjectOwnerRefusal(state, membership, target, poweredOff); err != nil {
		return err
	}
	clusterStorageMu.Lock()
	storage, storageErr := loadClusterStorage(s)
	clusterStorageMu.Unlock()
	if storageErr != nil {
		return errors.New("cluster storage mutation state is unavailable")
	}
	if clusterResourceMutationPending(storage) {
		return errors.New("a cluster resource removal has not finished; wait for it to finish or resolve it before ejecting a host")
	}
	if err := clusterEjectLocalDependencyRefusal(s, membership, state, target, poweredOff); err != nil || poweredOff {
		return err
	}
	return storageEjectRefusal(s, target, operation)
}

// clusterEjectCurrentInventory reports whether the target reported its VM inventory at the
// current membership.
func clusterEjectCurrentInventory(state clusterVMState, membership protocol.ClusterMembership, target protocol.ClusterMember) bool {
	inventory, ok := state.Inventory[target.HostID]
	return ok && inventory.HostID == target.HostID && inventory.Generation == membership.Generation
}

// clusterEjectOwnerRefusal distinguishes a locally contained VM from one still owned by the
// old cluster. A fresh target inventory is the proof for both cases: without it, a missing
// owner record could hide a running shared-disk guest. A host the operator confirmed powered
// off runs no guest and reports no inventory again, as VM recovery relies on; it is ejected
// without one once it owns no cluster VM record. Local-only records are retired only after
// the authority freeze, immediately before the durable membership removal.
func clusterEjectOwnerRefusal(state clusterVMState, membership protocol.ClusterMembership, target protocol.ClusterMember, poweredOff bool) error {
	current := clusterEjectCurrentInventory(state, membership, target)
	if !current && !poweredOff {
		return errors.New("host " + target.HostID + " has not reported a current VM inventory; wait for it before ejecting it")
	}
	inventory := state.Inventory[target.HostID]
	owned := []string{}
	recovering := []string{}
	snapshotted := []string{}
	for id, vm := range state.VMs {
		if vm.HostID != target.HostID {
			continue
		}
		if !current {
			// Without the host's report, nothing it owns is known to be local only.
			owned = append(owned, id)
			continue
		}
		if clusterEjectProvisionalImport(vm, membership, target, inventory) {
			continue
		}
		if vm.PendingMigration != nil {
			owned = append(owned, id)
			continue
		}
		if clusterStorageImportFenced(vm, "") {
			owned = append(owned, id)
			continue
		}
		if len(vm.Snapshots) != 0 {
			snapshotted = append(snapshotted, id)
		}
		if vm.PendingRecovery != nil || vm.PendingSnapshotGrowth != "" {
			recovering = append(recovering, id)
			continue
		}
		current := findClusterVMInventorySpec(inventory, id)
		if !clusterVMRecordMatchesSpec(vm, current) || vmUsesInventorySharedStorage(current, inventory.Storage) {
			owned = append(owned, id)
		}
	}
	if len(recovering) != 0 {
		slices.Sort(recovering)
		return errors.New("host " + target.HostID + " has unfinished snapshot tasks for VMs (" + strings.Join(recovering, ", ") + "); finish or settle them before ejecting it")
	}
	if len(snapshotted) != 0 {
		slices.Sort(snapshotted)
		return errors.New("host " + target.HostID + " has VM snapshots that are not yet transferable (" + strings.Join(snapshotted, ", ") + "); delete the snapshots before ejecting it")
	}
	if len(owned) != 0 {
		names := strings.Join(owned, ", ")
		if len(names) > 120 {
			names = names[:120] + "…"
		}
		return errors.New("host " + target.HostID + " still owns cluster VM records (" + names + "); move or delete them before ejecting it")
	}
	return nil
}

// A provisional import has no committed history/catalog or ordinary owner work. A
// matching stopped inventory/layout is an arrival observation, not owner commitment:
// this exact import fence has never allowed a start, even if definition already succeeded.
func clusterEjectProvisionalImport(vm clusterVMRecord, membership protocol.ClusterMembership, target protocol.ClusterMember, inventory clusterVMInventory) bool {
	p := vm.PendingMigration
	if p == nil || p.Stage != clusterVMMigrateImport {
		return false
	}
	prefix := "storage-import-" + vm.VMID + "-"
	if !strings.HasPrefix(p.OperationID, prefix) || len(p.OperationID) != len(prefix)+12 ||
		p.SourceHostID != "" || p.TargetHostID != target.HostID || p.Live || p.Resolving || p.Resolved || p.Adopted || p.Activated ||
		p.Layout != nil || len(p.TargetDomain) != 0 || vm.ClusterID != membership.ClusterID || vm.HostID != target.HostID ||
		vm.VMID != vm.Spec.ID || vm.Spec.ClusterID != vm.ClusterID || vm.Spec.HostID != vm.HostID || !reflect.DeepEqual(p.Next, vm.Spec) ||
		vm.State != "stopped" || vm.CreateOperationID != "" || vm.Autostart || vm.LayoutBlocked != "" || vm.LastMigration != nil ||
		vm.Layout != nil && !reflect.DeepEqual(vm.Layout.Spec, vm.Spec) {
		return false
	}
	if _, err := strconv.ParseUint(strings.TrimPrefix(p.OperationID, prefix), 16, 64); err != nil {
		return false
	}
	current := findClusterVMInventorySpec(inventory, vm.VMID)
	if current.ID != "" && (!clusterVMRecordMatchesSpec(vm, current) || inventory.Observed[vm.VMID] != "shut off") {
		return false
	}
	vm.Layout = nil // inventory may have observed this still-uncommitted arrival
	vm.PendingMigration = nil
	return clusterStorageImportBare(vm)
}

// requireClusterStorageRecoveryTarget has the target acknowledge this master's cluster
// authority before the master creates the provisional import fence.
func requireClusterStorageRecoveryTarget(ctx context.Context, s *Store, membership protocol.ClusterMembership, hostID string) error {
	if hostID == s.State.HostID {
		return nil
	}
	target, ok := clusterMemberByID(membership, hostID)
	if !ok || target.PeerOrigin == "" {
		return errors.New("VM import target is not a reachable cluster member")
	}
	client, err := ClusterMemberPeerClient(s, target.PeerOrigin, hostID)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(target.PeerOrigin, "/")+clusterAuthorityPath, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("target host " + hostID + " did not answer the cluster authority check")
	}
	var status protocol.ClusterAuthorityStatus
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&status); err != nil {
		return err
	}
	if status.HostID != hostID || status.ClusterID != membership.ClusterID || status.CallerStatus != "ready" {
		return errors.New("VM import target did not acknowledge this cluster authority")
	}
	return nil
}

// clusterEjectLocalDependencyRefusal uses the master's inventory to flag local VMs
// that depend on cluster VLANs or ISOs before eject. The operator must detach them
// because Core preserves local VMs and their NICs.
func clusterEjectLocalDependencyRefusal(s *Store, membership protocol.ClusterMembership, state clusterVMState, target protocol.ClusterMember, poweredOff bool) error {
	if !clusterEjectCurrentInventory(state, membership, target) {
		if poweredOff {
			// Its last report predates this membership and can list VMs since moved away. If it
			// starts again, its own leave refuses to remove what a local VM still uses.
			return nil
		}
		return errors.New("host " + target.HostID + " has not reported a current VM inventory; wait for it before ejecting it")
	}
	inventory := state.Inventory[target.HostID]
	networks, err := clusterReplicaNetworks(s)
	if err != nil {
		return errors.New("cluster network records are unavailable")
	}
	cluster := map[string]string{}
	for _, network := range networks {
		if !network.Tombstone {
			cluster[network.ID] = "cluster network " + network.ID
		}
	}
	// Only a VM with an ISO attached needs the shared repositories scanned, so an unrelated share
	// that is down cannot hold up the eject of a host whose VMs use none.
	if slices.ContainsFunc(inventory.VMs, func(vm protocol.VMCreateSpec) bool { return vm.MediaID != "" || vm.DriversMediaID != "" }) {
		scanCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		media, err := clusterSharedMediaOnHost(scanCtx, s)
		cancel()
		if err != nil {
			return errors.New("cluster ISO records are unavailable")
		}
		engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
		for _, m := range media {
			ids, known := engine.MediaAliases(m.ID)
			if !known {
				return errors.New("cluster ISO records are not yet complete; try again shortly")
			}
			for _, id := range ids {
				cluster[id] = "cluster ISO " + m.ID
			}
		}
	}
	var held []string
	for _, vm := range inventory.VMs {
		if clusterEjectProvisionalImport(state.VMs[vm.ID], membership, target, inventory) {
			continue
		}
		for _, nic := range vm.NICs {
			if name, ok := cluster[nic.NetworkID]; ok {
				held = append(held, "VM "+vm.ID+" uses "+name)
			}
		}
		for _, id := range []string{vm.MediaID, vm.DriversMediaID} {
			if name, ok := cluster[id]; id != "" && ok {
				held = append(held, "VM "+vm.ID+" uses "+name)
			}
		}
	}
	if len(held) == 0 {
		return nil
	}
	slices.Sort(held)
	held = slices.Compact(held)
	names := strings.Join(held, "; ")
	if len(names) > 200 {
		names = names[:200] + "…"
	}
	return errors.New("host " + target.HostID + " has local VMs that depend on resources leaving with the cluster (" + names + "); detach them from the cluster network or ISO before ejecting it")
}

// clusterSharedMediaOnHost scans this host's cluster-shared ISO-capable repositories.
// It fails closed if any ISO-capable shared storage cannot be scanned exhaustively, so
// an unreachable mount cannot hide a member VM's attached shared ISO during ejection.
func clusterSharedMediaOnHost(ctx context.Context, s *Store) ([]protocol.Media, error) {
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	storage, checks := engine.AppliedStorage()
	for _, check := range checks {
		if check.Status == "failed" {
			return nil, vmhost.ErrManagedJournalIncomplete
		}
	}
	var media []protocol.Media
	for _, repo := range storage {
		if !protocol.IsClusterSharedStorage(repo) || repo.Tombstone || protocol.IsSharedLVM(repo) || repo.ZFSProvisioned {
			continue
		}
		items, exhaustive, err := vmhost.ScanStorageMedia(ctx, repo)
		if err != nil || !exhaustive {
			return nil, errors.New("shared ISO repository " + repo.ID + " could not be scanned; verify storage access before ejecting")
		}
		media = append(media, items...)
	}
	return media, nil
}

// replicateClusterAuthority requires acknowledgement of the exact frozen generation.
func replicateClusterAuthority(ctx context.Context, s *Store, record *clusterTransferRecord, timeout time.Duration) error {
	member, err := currentClusterMember(s, record.TargetHostID)
	if err != nil {
		return err
	}
	// Every member is caught up here, not only the target: a member that is behind cannot
	// re-point later without a replica. An unreachable one does not block the transfer.
	_ = PushClusterAuthorityReplicas(ctx, s, timeout)
	status, err := probeClusterAuthorityQuery(ctx, s, member.PeerOrigin, member.HostID, timeout, "")
	if err != nil {
		return err
	}
	if status.ClusterID != s.State.ClusterID {
		return errors.New("cluster member " + member.HostID + " reports another cluster")
	}
	if status.ReplicaGeneration != record.AuthorityGeneration || !status.ReplicaVerified {
		return errors.New("cluster member " + member.HostID + " has not acknowledged the frozen cluster authority generation")
	}
	record.Stage = "activate"
	return nil
}

// handOffClusterAuthority persists the handoff before sending it. This ordering
// prevents a second writer even if the request times out.
func handOffClusterAuthority(ctx context.Context, s *Store, record *clusterTransferRecord, timeout time.Duration) error {
	member, err := currentClusterMember(s, record.TargetHostID)
	if err != nil {
		return err
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || state.Transfer == nil || state.Transfer.OperationID != record.OperationID || !state.Transfer.Frozen || state.Membership.MasterHostID != s.State.HostID {
		return errors.New("the outgoing cluster authority is not confirmed frozen")
	}
	if err := setClusterStorageAuthorityLease(ctx, s, state.Membership, false, false); err != nil {
		return err
	}
	if record.Notice == nil || !record.HandedOff {
		clusterPeerMu.Lock()
		state, loadErr := loadClusterPeer(s)
		if loadErr != nil {
			clusterPeerMu.Unlock()
			return loadErr
		}
		if state.CAKeyPEM == "" || state.Membership.MasterHostID != s.State.HostID {
			clusterPeerMu.Unlock()
			return errors.New("only the cluster master hands its authority over")
		}
		notice := protocol.ClusterAuthorityNotice{
			ClusterID: state.Membership.ClusterID, OperationID: record.OperationID, Action: "promote",
			FromHostID: s.State.HostID, ToHostID: member.HostID, TargetHostID: member.HostID,
			AuthorityGeneration: record.AuthorityGeneration, IssuedAt: time.Now().UTC(),
		}
		if err = signClusterAuthorityNotice(state.CAKeyPEM, &notice); err != nil {
			clusterPeerMu.Unlock()
			return err
		}
		record.Notice, record.HandedOff = &notice, true
		record.UpdatedAt = time.Now().UTC()
		stored := *record
		state.Transfer = &stored
		err = saveClusterPeer(s, state)
		clusterPeerMu.Unlock()
		if err != nil {
			return errors.New("the cluster authority hand-off could not be recorded durably")
		}
	}
	reply, err := clusterTransferRPC(ctx, s, member.PeerOrigin, member.HostID, protocol.ClusterTransferRequest{OperationID: record.OperationID, Action: "activate", Notice: *record.Notice}, timeout)
	if err != nil {
		return errors.New("cluster authority was handed to " + member.HostID + " but its activation is not confirmed yet; this host keeps refusing authority writes and converges by itself once that host answers, so wait and do not power off either host")
	}
	if !reply.Activated || reply.Notice == nil {
		return errors.New("cluster member " + member.HostID + " did not activate the cluster authority")
	}
	// The outgoing master demotes itself on the new master's signed re-point notice, not
	// on its own assumption: the same evidence every other host requires.
	if _, err = applyClusterRepoint(s, member, protocol.ClusterTransferRequest{OperationID: record.OperationID, Action: "repoint", Notice: *reply.Notice}); err != nil {
		return err
	}
	record.Stage, record.Frozen, record.HandedOff = "done", false, false
	record.MembershipGeneration = reply.MembershipGeneration
	return nil
}

// removeClusterMembership is the eject's durable membership change: the target's row is marked
// ejected at the next membership generation, so its certificate stops being an admitted
// peer everywhere the cluster checks membership.
func removeClusterMembership(s *Store, record *clusterTransferRecord) error {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil || state.Membership.Valid() != nil {
		return errors.New("cluster membership is unavailable")
	}
	if state.Membership.MasterHostID != s.State.HostID {
		return errors.New("only the cluster master ejects a member")
	}
	target, ok := clusterMemberByID(state.Membership, record.TargetHostID)
	if !ok {
		return errors.New("no such member of this cluster")
	}
	if target.Status != "ejected" {
		clusterPeerMu.Unlock()
		err = retireEjectedLocalClusterVMOwners(s, record.TargetHostID)
		clusterPeerMu.Lock()
		if err != nil {
			return err
		}
		state, err = loadClusterPeer(s)
		if err != nil || state.Membership.Valid() != nil {
			return errors.New("cluster membership is unavailable")
		}
		state.Membership = nextClusterMembership(state.Membership, s.State.HostID, record.TargetHostID)
		if err = state.Membership.Valid(); err != nil {
			return errors.New("the cluster membership would be invalid after this eject")
		}
	}
	if err = retireBondJoins(s, &state, record.TargetHostID); err != nil {
		return err
	}
	// The eject is durable from here, so nothing more is frozen: the remaining members and
	// the ejected host converge on the new membership, and the cluster keeps working.
	record.Stage, record.Frozen = "repoint", false
	record.MembershipGeneration = state.Membership.Generation
	record.AuthorityGeneration = state.AuthorityGeneration
	record.UpdatedAt = time.Now().UTC()
	stored := *record
	state.Transfer = &stored
	return saveClusterPeer(s, state)
}

func retireEjectedLocalClusterVMOwners(s *Store, hostID string) error {
	membership, err := Membership(s)
	if err != nil {
		return errors.New("cluster membership is unavailable")
	}
	target, ok := clusterMemberByID(membership, hostID)
	if !ok {
		return errors.New("no such member of this cluster")
	}
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	state, err := loadClusterVMs(s)
	if err != nil {
		return errors.New("cluster VM ownership state is unavailable")
	}
	_, poweredOff := state.PoweredOff[hostID]
	if err = clusterEjectOwnerRefusal(state, membership, target, poweredOff && !clusterHostPoweredOffInvalidatedLocked(s, hostID)); err != nil {
		return err
	}
	for id, vm := range state.VMs {
		// Keep provisional arrivals until the membership removal is durable. Import
		// retry then releases this fence; an interrupted/cancelled eject must not let
		// a newer replica erase the target's exact returning-host cleanup authority.
		if vm.HostID == hostID && !clusterEjectProvisionalImport(vm, membership, target, state.Inventory[hostID]) {
			delete(state.VMs, id)
		}
	}
	if err = saveClusterVMs(s, state); err != nil {
		return errors.New("local VM owner records could not be retired before ejecting this host")
	}
	return nil
}

// repointClusterMembers sends a signed notice naming the master and membership generation.
// Unreachable hosts do not block progress. They can catch up on later ticks or by probing peers.
func repointClusterMembers(ctx context.Context, s *Store, record *clusterTransferRecord, timeout time.Duration) error {
	if err := repointClusterMembership(ctx, s, record, timeout); err != nil {
		return err
	}
	if err := reconcileEjectedClusterReferences(ctx, s); err != nil {
		return err
	}
	record.Stage = "done"
	if record.Action == "eject" {
		record.Stage = "leave"
	}
	// Publish resources only after their journal-derived projection is available.
	_ = PushClusterAuthorityReplicas(ctx, s, timeout)
	return nil
}

// repointClusterMembership delivers committed membership without depending on resource
// journals. A nil record sends the same current authority notice used by probes.
func repointClusterMembership(ctx context.Context, s *Store, record *clusterTransferRecord, timeout time.Duration) error {
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || state.Membership.Valid() != nil {
		return errors.New("cluster membership is unavailable")
	}
	if state.Membership.MasterHostID != s.State.HostID {
		return errors.New("only the cluster master re-points its members")
	}
	if record == nil {
		if err := clusterAuthorityWritable(state); err != nil {
			return err
		}
		record = &clusterTransferRecord{OperationID: clusterRepointOperation(state), Action: "promote", TargetHostID: s.State.HostID}
	}
	notice, err := clusterRepointNotice(s, state, record)
	if err != nil {
		return err
	}
	var failed error
	for _, member := range state.Membership.Members {
		if member.HostID == s.State.HostID || record.repointed(member.HostID) {
			continue
		}
		if member.Status != "ready" || member.PeerOrigin == "" {
			// An ejected or pending host is not re-pointed: the eject's own leave step
			// addresses the ejected host, and a pending one has no authority to follow.
			record.Repointed = append(record.Repointed, member.HostID)
			continue
		}
		if slices.Contains(record.FenceAgreed, member.HostID) {
			// A host the operator confirmed powered off for this promotion is not waited
			// for and its silence is not a failure. It keeps its membership row and learns
			// what happened from the authority probe when it comes back, which is the only
			// evidence it will accept anyway.
			record.Repointed = append(record.Repointed, member.HostID)
			continue
		}
		addressed := *notice
		addressed.ToHostID = member.HostID
		if err = signClusterAuthorityNotice(state.CAKeyPEM, &addressed); err != nil {
			return err
		}
		reply, rpcErr := clusterTransferRPC(ctx, s, member.PeerOrigin, member.HostID, protocol.ClusterTransferRequest{OperationID: record.OperationID, Action: "repoint", Notice: addressed}, timeout)
		if rpcErr != nil && reply.MembershipGeneration < state.Membership.Generation {
			failed = rpcErr
			continue
		}
		record.Repointed = append(record.Repointed, member.HostID)
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return failed
}

// tellClusterMemberToLeave is the eject's last step. An ejected host that cannot be reached is
// left alone: it is no longer an admitted peer anywhere in this cluster, and it learns what
// happened from the authority probe when it comes back.
func tellClusterMemberToLeave(ctx context.Context, s *Store, record *clusterTransferRecord, timeout time.Duration) error {
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || state.Membership.Valid() != nil || state.CAKeyPEM == "" {
		return errors.New("cluster membership is unavailable")
	}
	target, ok := clusterMemberByID(state.Membership, record.TargetHostID)
	if !ok || target.Status != "ejected" {
		return errors.New("the ejected host is no longer recorded")
	}
	record.Stage = "done"
	if target.PeerOrigin == "" {
		return nil
	}
	notice := protocol.ClusterAuthorityNotice{
		ClusterID: state.Membership.ClusterID, OperationID: record.OperationID, Action: "eject",
		FromHostID: s.State.HostID, ToHostID: target.HostID, TargetHostID: target.HostID,
		AuthorityGeneration: state.AuthorityGeneration, Membership: state.Membership, IssuedAt: time.Now().UTC(),
	}
	if err = signClusterAuthorityNotice(state.CAKeyPEM, &notice); err != nil {
		return err
	}
	if _, err = clusterTransferRPC(ctx, s, target.PeerOrigin, target.HostID, protocol.ClusterTransferRequest{OperationID: record.OperationID, Action: "leave", Notice: notice}, timeout); err != nil {
		// Not a failure of the eject: the membership change is durable either way.
		record.LastError = clusterTransferError(err)
	}
	return nil
}

// AdvanceClusterAuthorityTransfer resumes this host's own durable transfer from the probe
// tick. It is what makes every stage crash-resumable on both hosts with no Controller.
func AdvanceClusterAuthorityTransfer(ctx context.Context, s *Store, timeout time.Duration) {
	if !clusterTransferMu.TryLock() {
		return
	}
	defer clusterTransferMu.Unlock()
	record, err := loadClusterTransfer(s)
	if err != nil {
		return
	}
	if record == nil || clusterTransferTerminal(record.Stage) {
		// Membership, not the latest transfer receipt, is the durable cleanup intent.
		// A failed pass is retried on the next tick and by replica publication.
		_ = reconcileEjectedClusterReferences(ctx, s)
		return
	}
	if record.Role == "ejected" {
		return
	}
	if record.Action == "eject" {
		runtime := clusterStorageManifestRuntimeFor(s)
		runtime.work.Lock()
		defer runtime.work.Unlock()
	}
	if record.Role == "source" && record.HandedOff && record.Stage != "done" {
		// This host signed its authority away and has not yet learned the outcome. It
		// refuses every authority write meanwhile; it converges by asking the target.
		convergeClusterAuthorityFrom(ctx, s, record, timeout)
		return
	}
	advanceClusterTransfer(ctx, s, record, timeout)
}

// The transfer runs on a probe goroutine; reconcile its command receipt on Run's
// journal-owning loop once the durable cluster state shows the outcome. A candidate's
// promotion reads its own transfer record. The old master's planned change returns before
// the new master's answer arrives and its transfer record may be gone or replaced by then,
// so it settles only when the cluster shows the target as master and this host's source record
// for the same operation finished: another change that made the target master is not this
// receipt's success.
func reconcileClusterPromotionJournal(s *Store) bool {
	changed := false
	for id, entry := range s.State.Journal {
		if entry.Command == nil || (entry.Command.Kind != "cluster-promote" && entry.Command.Kind != "cluster-transfer") || entry.Status != "needs_attention" {
			continue
		}
		observed := time.Now().UTC()
		if v := entry.Command.Cluster; entry.Command.Kind == "cluster-transfer" {
			if v == nil || v.Action != "master-change" {
				continue
			}
			membership, err := Membership(s)
			if err != nil || membership.MasterHostID != v.MemberHostID {
				continue
			}
			record, err := loadClusterTransfer(s)
			if err != nil || record == nil || record.OperationID != id || record.Role != "source" || record.Stage != "done" {
				const moved = "the target became master through another operation, not this master change"
				if entry.Error != moved {
					entry.Error = moved
					s.State.Journal[id] = entry
					changed = true
				}
				continue
			}
		} else {
			// Only a waiting receipt reads the transfer record under clusterPeerMu.
			record, err := loadClusterTransfer(s)
			if err != nil || record == nil || record.OperationID != id || record.Action != "promote" ||
				record.Stage != "done" {
				continue
			}
			observed = record.UpdatedAt
		}
		entry.Status, entry.Error, entry.ObservedAt, entry.Acknowledged = "succeeded", "", observed, false
		s.State.Journal[id] = entry
		changed = true
	}
	return changed
}

// convergeClusterAuthorityFrom asks the transfer's target where authority actually is. A host
// that handed its authority over demotes itself only on the new master's signed notice; a
// target that never activated leaves this host frozen and honest, never a second writer.
func convergeClusterAuthorityFrom(ctx context.Context, s *Store, record *clusterTransferRecord, timeout time.Duration) {
	member, err := currentClusterMember(s, record.TargetHostID)
	if err != nil {
		return
	}
	status, err := probeClusterAuthority(ctx, s, member.PeerOrigin, member.HostID, timeout)
	if err != nil {
		record.Attempts, record.LastError = record.Attempts+1, clusterTransferError(err)
		_ = saveClusterTransfer(s, record)
		return
	}
	if status.Role != "master" || status.Notice == nil {
		advanceClusterTransfer(ctx, s, record, timeout)
		return
	}
	if _, err = applyClusterRepoint(s, member, protocol.ClusterTransferRequest{OperationID: record.OperationID, Action: "repoint", Notice: *status.Notice}); err != nil {
		record.Attempts, record.LastError = record.Attempts+1, clusterTransferError(err)
		_ = saveClusterTransfer(s, record)
	}
}

// ConvergeClusterAuthority is what a member does on every tick: one bounded probe of the host
// it believes is its master. It re-points on a signed notice at a higher generation, it
// follows a demoted master's answer to the host that is master now, and it records an eject
// when the cluster it followed no longer admits its certificate. It never concludes anything
// from a timeout, and it changes nothing without a signature.
func ConvergeClusterAuthority(ctx context.Context, s *Store, timeout time.Duration) {
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || state.Membership.Valid() != nil || state.Membership.MasterHostID == s.State.HostID {
		return
	}
	if state.Transfer != nil && state.Transfer.Role == "ejected" && !clusterTransferTerminal(state.Transfer.Stage) {
		return
	}
	master, ok := clusterMemberByID(state.Membership, state.Membership.MasterHostID)
	if !ok {
		return
	}
	// A member's own copy of the membership may predate the master recording its own peer
	// origin; the durable master URL it already pulls from is the same endpoint.
	origin := master.PeerOrigin
	if origin == "" {
		origin = state.MasterURL
	}
	if origin == "" {
		return
	}
	status, err := probeClusterAuthority(ctx, s, origin, master.HostID, timeout)
	if err != nil {
		return
	}
	if status.Notice != nil {
		_, _ = applyClusterRepoint(s, master, protocol.ClusterTransferRequest{OperationID: status.Notice.OperationID, Action: "repoint", Notice: *status.Notice})
		return
	}
	if status.CallerStatus == "" || status.CallerStatus == "ejected" {
		// The cluster this host followed no longer admits its certificate, said by the master
		// this host has pinned, at a membership generation newer than its own. That is an
		// eject it missed, not an outage.
		if status.Role == "master" && status.MembershipGeneration > state.Membership.Generation {
			recordMissedClusterEject(s, status)
		}
		return
	}
	if status.Role == "member" && status.MasterHostID != "" && status.MasterHostID != master.HostID && status.MasterPeerOrigin != "" {
		// The host this one followed is a member now too. Ask the host it names; only a
		// signed notice from that host at a higher generation changes anything here.
		next, nextErr := probeClusterAuthority(ctx, s, status.MasterPeerOrigin, status.MasterHostID, timeout)
		if nextErr != nil || next.Notice == nil {
			return
		}
		if member, found := clusterMemberByID(state.Membership, status.MasterHostID); found {
			_, _ = applyClusterRepoint(s, member, protocol.ClusterTransferRequest{OperationID: next.Notice.OperationID, Action: "repoint", Notice: *next.Notice})
		}
	}
}

func recordMissedClusterEject(s *Store, status protocol.ClusterAuthorityStatus) {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil || state.Membership.Valid() != nil || status.MembershipGeneration <= state.Membership.Generation {
		return
	}
	// A completed eject receipt survives a later rejoin as historical evidence. It must
	// not suppress a newer missed eject: the master is already reporting this certificate
	// ejected at a higher membership generation. An active leave still wins, so repeated
	// probes cannot replace an in-progress reinitialization.
	if state.Transfer != nil && state.Transfer.Role == "ejected" && !clusterTransferTerminal(state.Transfer.Stage) {
		return
	}
	operation := status.HostID + "-eject-" + s.State.HostID
	state.Transfer = &clusterTransferRecord{
		OperationID: operation, Action: "eject", Role: "ejected", TargetHostID: s.State.HostID,
		Stage: "leave", Status: "pending", MembershipGeneration: status.MembershipGeneration,
		LastError: "this host was ejected from its cluster while it was unreachable", UpdatedAt: time.Now().UTC(),
	}
	_ = saveClusterPeer(s, state)
}

// ResumeClusterLeave completes an eject on the ejected host: it becomes the master of a new
// single-host cluster of its own, keeping its host ID, its local storage and its local VMs. It
// must run on the goroutine that owns the Store, like a completed join, because it rewrites
// this Core's cluster identity; it reports whether it did.
func ResumeClusterLeave(ctx context.Context, s *Store) bool {
	clusterTransferMu.Lock()
	defer clusterTransferMu.Unlock()
	record, err := loadClusterTransfer(s)
	if err != nil || record == nil || record.Role != "ejected" || clusterTransferTerminal(record.Stage) {
		return false
	}
	before := s.State.ClusterID
	if err = reinitializeOwnCluster(ctx, s, record); err != nil {
		record.Attempts, record.LastError = record.Attempts+1, clusterTransferError(err)
		_ = saveClusterTransfer(s, record)
		return s.State.ClusterID != before
	}
	record.Stage, record.Status, record.LastError = "done", "succeeded", ""
	_ = saveClusterTransfer(s, record)
	return s.State.ClusterID != before
}

// reinitializeOwnCluster turns an ejected host back into the master of its own single-host
// cluster. Every step is idempotent, so an interrupted eject finishes on the next pass: the
// old cluster's shared registrations are detached through the same orphan paths a member
// already uses, then this Core takes a new cluster identity and a new cluster CA. Its host ID,
// its local storage and its local VMs are untouched, and the old cluster's files on shared
// storage are left exactly where they are: they belong to the cluster, not to this host.
func reinitializeOwnCluster(ctx context.Context, s *Store, record *clusterTransferRecord) error {
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	if err := cleanupEjectedClusterImports(ctx, s, engine); err != nil {
		return err
	}
	// Its copies of the cluster's applications stop before the shares they bind are detached.
	if err := appsLeaveSwarm(ctx); err != nil {
		return err
	}
	if err := detachClusterSharedResources(ctx, s, engine, record); err != nil {
		return err
	}
	if s.State.HostID == "" {
		return errors.New("this host has no identity to re-initialize")
	}
	// A new cluster identity exactly as an enrolling host takes one, named after this host: a
	// new cluster ID is what keeps the cluster it left unambiguous.
	name := s.State.ClusterName
	if hostname, err := osHostname(); err == nil && hostname != "" {
		name = defaultClusterName(hostname)
	}
	// Kept in the record, so a retry after a later step fails reuses the same identity.
	if record.NewClusterID == "" {
		record.NewClusterID = newUUID()
		if err := saveClusterTransfer(s, record); err != nil {
			return persistenceError{err}
		}
	}
	clusterID := record.NewClusterID
	if err := preserveEjectedBondAuthority(ctx, s, engine, record); err != nil {
		return err
	}
	clusterPeerMu.Lock()
	source, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil {
		return err
	}
	oldCluster := ejectedSourceCluster(s, source, record)
	if err := archiveEjectedPrivateAuthority(s, oldCluster, record.MembershipGeneration); err != nil {
		return err
	}
	if err := archiveTerminalBondNetworkParents(s, oldCluster); err != nil {
		return err
	}
	// Clear source authority only after the retained bond transition is durable.
	if err := os.Remove(clusterReplicaFile(s)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("the previous cluster's authority replica could not be removed")
	}
	if err := os.Remove(clusterUpdatePath(s)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("the previous cluster's rollout record could not be removed")
	}
	if err := discardForeignBondAuthority(s, clusterID); err != nil {
		return err
	}
	s.State.ClusterID, s.State.ClusterName = clusterID, name
	if err := s.Save(); err != nil {
		return persistenceError{err}
	}
	if err := eraseForeignBackupRepositories(ctx, s); err != nil {
		return errors.New("the previous cluster's backup repositories could not be detached")
	}
	if err := eraseForeignBackupCredentials(s); err != nil {
		return errors.New("the previous cluster's backup credentials could not be erased")
	}
	// A host that has never journalled anything has no scope to re-home.
	if err := vmhost.RehomeLeavingClusterScope(filepath.Join(s.dir, vmhost.JournalDir), clusterID, s.State.HostID); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	clusterVMMu.Lock()
	vms, err := loadClusterVMs(s)
	if err == nil && len(vms.VMs)+len(vms.Inventory) != 0 {
		vms.VMs, vms.Inventory = map[string]clusterVMRecord{}, map[string]clusterVMInventory{}
		err = saveClusterVMs(s, vms)
	}
	clusterVMMu.Unlock()
	if err != nil {
		return errors.New("the previous cluster's VM ownership records could not be cleared")
	}
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil {
		return err
	}
	state.CAPEM, state.CAKeyPEM, state.CertificatePEM, state.KeyPEM = "", "", "", ""
	state.MasterURL, state.PendingPeerOrigin, state.PendingJoin, state.PendingRehome = "", "", nil, nil
	state.PendingKeyPEM, state.PendingCSRPEM = "", ""
	state.AuthorityGeneration, state.AuthorityDigest = 0, ""
	state.Membership = protocol.ClusterMembership{}
	state.Offers = map[string]clusterJoinOffer{}
	if err = initClusterMaster(s, &state); err != nil {
		return err
	}
	completed := *record
	completed.Stage, completed.Status, completed.LastError = "done", "succeeded", ""
	state.Transfer = &completed
	return saveClusterPeer(s, state)
}

// Each native import first required this host to acknowledge its exact provisional record.
// Keep that verified replica until every such arrival is fenced and aborted locally. Ejection
// (including a missed eject learned from authenticated authority status) is not permission to
// rehome a shared-disk definition that the old cluster never committed.
func cleanupEjectedClusterImports(ctx context.Context, s *Store, engine *vmhost.ManagedEngine) error {
	ctx, release, err := vmhost.WithBondStorageConsumer(ctx, s.dir)
	if err != nil {
		return err
	}
	defer release()
	replica, err := loadClusterReplica(s)
	if err != nil {
		return errors.New("the previous cluster's provisional VM imports cannot be read")
	}
	if replica == nil {
		return engine.CheckClusterImportLeaveAuthority(ctx)
	}
	r := replica.Replica
	if r.ClusterID != s.State.ClusterID || r.MemberHostID != s.State.HostID {
		return errors.New("the previous cluster's provisional VM import authority does not match this host")
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || state.Membership.ClusterID != r.ClusterID || !replica.Verified {
		return errors.New("the previous cluster's provisional VM import authority is not verified")
	}
	// This retained acknowledgement predates ejection, so its generation need not
	// match current membership. Its old-cluster signature and contents must still verify.
	if err := r.Valid(); err != nil {
		return fmt.Errorf("the previous cluster's provisional VM import authority is invalid: %w", err)
	}
	if err := verifyClusterAuthorityReplica(state.CAPEM, r); err != nil {
		return fmt.Errorf("the previous cluster's provisional VM import authority is not authentic: %w", err)
	}
	digest, err := r.ContentDigest()
	if err != nil || digest != replica.Digest {
		return errors.New("the previous cluster's provisional VM import authority digest does not match")
	}
	target, ok := clusterMemberByID(r.Membership, s.State.HostID)
	if !ok {
		return errors.New("the previous cluster's provisional VM import target is unavailable")
	}
	var vms map[string]clusterVMRecord
	if err := json.Unmarshal(r.VMs, &vms); err != nil {
		return errors.New("the previous cluster's provisional VM import records are invalid")
	}
	for _, vm := range vms {
		if clusterEjectProvisionalImport(vm, r.Membership, target, clusterVMInventory{}) {
			op := vm.PendingMigration.OperationID
			if err := engine.FenceAbandonedClusterImport(ctx, op, vm.Spec); err != nil {
				return fmt.Errorf("the previous cluster's provisional VM import %s cannot be abandoned: %w", vm.VMID, err)
			}
			step := clusterVMMigrateStep{Step: "abort", OperationID: op, VMID: vm.VMID, Spec: &vm.Spec, Epoch: vm.Epoch}
			if err := clusterVMMigrateNative.abort(ctx, s, step); err != nil {
				return fmt.Errorf("the previous cluster's provisional VM import %s could not be undone: %w", vm.VMID, err)
			}
			continue
		}
		if clusterEjectPendingMoveTarget(vm, s.State.HostID) {
			p := vm.PendingMigration
			spec := p.Next
			if spec.ID == "" {
				spec = vm.Spec
			}
			var copyPlan *clusterVMCopy
			if p.Copy != nil && p.Copy.TransferID != "" {
				copyPlan = p.Copy
			}
			abort := p.Stage == clusterVMMigrateAbortTarget || vmUsesReplicaSharedStorage(spec, r.Storage)
			if !abort && copyPlan != nil {
				present, err := diskTransferReservationPresent(s, copyPlan.TransferID)
				if err != nil {
					return fmt.Errorf("the previous cluster's pending VM move %s reservation could not be checked: %w", vm.VMID, err)
				}
				abort = present
			}
			if !abort {
				continue
			}
			step := clusterVMMigrateStep{
				Step: "abort", OperationID: p.OperationID, Live: p.Live,
				VMID: vm.VMID, Spec: &spec, Layout: p.Layout, Copy: copyPlan,
			}
			if err := clusterVMMigrateNative.abort(ctx, s, step); err != nil {
				return fmt.Errorf("the previous cluster's pending VM move %s could not be undone: %w", vm.VMID, err)
			}
		}
	}
	return engine.CheckClusterImportLeaveAuthority(ctx)
}

func diskTransferReservationPresent(s *Store, id string) (bool, error) {
	if !diskTransferIDPattern.MatchString(id) {
		return false, nil
	}
	_, err := os.Stat(filepath.Join(diskTransferReceiverDir(s, id), "reservation.json"))
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

func vmUsesReplicaSharedStorage(spec protocol.VMCreateSpec, storage []protocol.StorageRegistration) bool {
	shared := map[string]bool{}
	for _, reg := range storage {
		if protocol.IsClusterSharedStorage(reg) {
			shared[reg.ID] = true
		}
	}
	for _, disk := range spec.Disks {
		if shared[disk.StorageID] {
			return true
		}
	}
	return false
}

// clusterEjectPendingMoveTarget identifies an in-cluster VM move whose target is this host and
// whose cutover never occurred (the source still owns the VM). Because the target had to persist
// this verified replica before disk-reserve or import ran, durable leave processing can undo any
// local domain, volume activation, start permit and copied-disk reservation before reinitializing.
func clusterEjectPendingMoveTarget(vm clusterVMRecord, hostID string) bool {
	p := vm.PendingMigration
	return p != nil && p.TargetHostID == hostID && vm.HostID != hostID &&
		p.Stage != clusterVMMigrateImport && p.Stage != clusterVMMigrateReleaseSource &&
		!p.TargetUndone
}

// detachClusterSharedResources removes ISO registrations before their repositories,
// then cluster VLANs. ISO files belong to the cluster and stay on shared storage.
// Use the same prechecks as orphan cleanup. A local VM using a cluster VLAN or ISO
// blocks leave without a journal entry. Name the VM and retry next tick without
// deleting it or changing its NICs.
func detachClusterSharedResources(ctx context.Context, s *Store, engine *vmhost.ManagedEngine, record *clusterTransferRecord) error {
	clusterID, hostID, generation, signed := signedEjectCleanupProvenance(s, record)
	executeCleanup := func(cmd protocol.Command) error {
		var result protocol.Result
		var err error
		if signed {
			result, err = engine.ExecuteEjectCleanup(ctx, cmd, clusterID, hostID, generation)
		} else {
			// An unreachable host learns ejection from authenticated status rather than a
			// retained notice. Preserve its old fail-closed cleanup behavior; it receives
			// no automatic rejoin grant without the signed notice provenance.
			result, err = engine.Execute(ctx, cmd, nil)
		}
		if err != nil {
			return err
		}
		if result.Status != "succeeded" {
			return errors.New(result.Error)
		}
		return nil
	}
	managed, _ := engine.Applied(ctx)
	if managed == nil {
		return errors.New("this host's managed state is unavailable")
	}
	shared := map[string]bool{}
	for _, storage := range managed.Storage {
		if protocol.IsClusterSharedStorage(storage) && !storage.Tombstone {
			shared[storage.ID] = true
		}
	}
	var blocked error
	for _, storage := range managed.Storage {
		if !shared[storage.ID] {
			continue
		}
		if err := engine.CheckStorageDetach(ctx, storage.ID); err != nil {
			blocked = clusterLeaveBlockedf("the previous cluster's repository %s cannot be detached from this host: %s", storage.ID, err)
			continue
		}
		cmd := protocol.Command{
			OperationID: clusterLeaveCleanupOperation(record, "storage-detach", storage.ID, storage.Generation),
			Kind:        "storage-detach",
			StorageLifecycle: &protocol.StorageLifecycleRequest{
				Action: "detach", RepositoryID: storage.ID,
				ClusterID: s.State.ClusterID, HostID: s.State.HostID, ExpectedGeneration: storage.Generation,
			},
		}
		if err := executeCleanup(cmd); err != nil {
			blocked = clusterLeaveBlockedf("the previous cluster's repository %s could not be detached from this host: %s", storage.ID, err)
		}
	}
	// The VLAN networks depend on nothing above, so they are torn down even while a
	// repository is still blocked: one stuck resource never strands the others.
	for _, network := range managed.Networks {
		if !protocol.IsClusterSharedNetwork(network) || network.Tombstone {
			continue
		}
		if err := engine.CheckNetworkRemoval(ctx, network.ID); err != nil {
			if blocked == nil {
				blocked = clusterLeaveBlockedf("the previous cluster's network %s cannot be released from this host: %s", network.ID, err)
			}
			continue
		}
		cmd := protocol.Command{
			OperationID: clusterLeaveCleanupOperation(record, "network-remove", network.ID, protocol.NetworkGeneration(network)),
			Kind:        "network-remove",
			ResourceLifecycle: &protocol.ResourceLifecycleRequest{
				Action: "remove", Resource: "network", ResourceID: network.ID,
				ClusterID: s.State.ClusterID, HostID: s.State.HostID, ExpectedGeneration: protocol.NetworkGeneration(network),
			},
		}
		if err := executeCleanup(cmd); err != nil {
			if blocked == nil {
				blocked = clusterLeaveBlockedf("the previous cluster's network %s could not be released from this host: %s", network.ID, err)
			}
		}
	}
	return blocked
}

// clusterLeaveCleanupOperation is stable for retries of one durable leave, and distinct for a
// later signed eject even when the master's resource generation did not change.  A cleanup
// receipt is membership-scoped provenance, so replaying an earlier leave's successful ID
// would falsely report a new cleanup without recording its tombstone.
func clusterLeaveCleanupOperation(record *clusterTransferRecord, action, id string, resourceGeneration uint64) string {
	membershipGeneration := uint64(0)
	operation := ""
	if record != nil {
		membershipGeneration, operation = record.MembershipGeneration, record.OperationID
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte("cluster-leave-cleanup\x00"+operation+"\x00"+strconv.FormatUint(membershipGeneration, 10)+"\x00"+action+"\x00"+id+"\x00"+strconv.FormatUint(resourceGeneration, 10))))
}

// signedEjectCleanupProvenance keeps the leave-only grant bound to the notice the member
// verified before entering its durable leave state. Status-only recovery has no such notice.
func signedEjectCleanupProvenance(s *Store, record *clusterTransferRecord) (clusterID, hostID string, generation uint64, ok bool) {
	if record == nil || record.Action != "eject" || record.Notice == nil || record.Notice.Membership.Generation != record.MembershipGeneration || record.Notice.ClusterID != s.State.ClusterID || record.Notice.TargetHostID != s.State.HostID {
		return "", "", 0, false
	}
	return s.State.ClusterID, s.State.HostID, record.MembershipGeneration, true
}

// clusterLeaveBlockedf is the leave's own refusal sentence. It carries Core's own words for the
// blocker, bounded, so the ejected host's reported transfer names what an operator must fix.
func clusterLeaveBlockedf(format string, args ...any) error {
	detail := fmt.Sprintf(format, args...)
	if len(detail) > 300 {
		detail = detail[:300]
	}
	return errors.New(detail)
}
