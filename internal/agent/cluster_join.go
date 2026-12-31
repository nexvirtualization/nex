// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
	"net"
	"net/url"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// A Controller-driven join hands the joining Core one credential and nothing else: the
// Controller asks the master for an invitation and hands it over as a durable command, and
// the joining Core performs the whole CSR/join/rehome exchange with the master itself. The
// invitation is bound to the cluster, the master and the member host ID; its CSR is bound by
// the master at first redemption, so no Controller-orchestrated ordering is required.
const clusterJoinInvitationTTL = 15 * time.Minute

// clusterJoinMaxAttempts bounds retries of a stage that has not yet changed membership, so an
// expired or unusable invitation ends as an honest failure instead of a permanent pending.
// Fixed attempt bound; carry the invitation expiry if operators need it sooner.
const clusterJoinMaxAttempts = 10

// clusterJoinStages is the durable stage order. A stage names the step still to perform, so a
// host that joined but has not rehomed reports "rehomed", which is the truth a caller needs.
var clusterJoinStages = []string{"precheck", "csr", "joined", "rehomed", "advertised", "ready"}

// clusterJoinMu single-flights the staged machine: a command and a tick resume must not run it
// at once. It is never held while clusterPeerMu is taken by the stages themselves.
var clusterJoinMu sync.Mutex

// clusterPendingJoin is the joining host's durable record in cluster/peer.json. Invitation is a
// secret: it is never logged, reported or returned by ClusterJoinReport.
type clusterPendingJoin struct {
	OperationID, MasterURL, CAPEM, Invitation, PeerOrigin string
	Stage, Status, LastError                              string
	RecoveryInputHash                                     string
	Attempts                                              int
	UpdatedAt                                             time.Time
}

// CreateClusterJoinInvitation mints a single-use, short-lived invitation on the master. It
// reuses the existing offer record with no CSR hash, which means "bind the CSR at first
// redemption"; the CSR-first host-local offer path is unchanged and still supported.
func CreateClusterJoinInvitation(s *Store, masterURL, memberHostID string) (protocol.ClusterJoinInvitation, error) {
	var out protocol.ClusterJoinInvitation
	var u *url.URL
	var err error
	if masterURL != "" {
		if u, err = peerOrigin(masterURL); err != nil {
			return out, err
		}
	}
	if s.State.HostID == "" || s.State.ClusterID == "" {
		return out, errors.New("cluster master identity is unavailable")
	}
	if memberHostID == "" || len(memberHostID) > 128 || memberHostID == s.State.HostID {
		return out, errors.New("member host identity is required")
	}
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil {
		return out, err
	}
	if state.Membership.ClusterID == "" {
		if err = initClusterMaster(s, &state); err != nil {
			return out, err
		}
	} else if state.Membership.ClusterID != s.State.ClusterID || state.Membership.MasterHostID != s.State.HostID || state.CAKeyPEM == "" {
		return out, errors.New("cluster peer state does not match this master")
	}
	bondJoinMu.Lock()
	admissions, joinErr := readBondJoinAdmissions(s)
	bondJoinMu.Unlock()
	if joinErr != nil {
		return out, joinErr
	}
	recoveryAdmission := ""
	var recoveryRecord *bondJoinAdmission
	for _, member := range state.Membership.Members {
		if member.HostID != memberHostID || member.Status == "ejected" {
			continue
		}
		for _, admission := range admissions {
			if admission.HostID != memberHostID || admission.DestinationClusterID != state.Membership.ClusterID || admission.CertificatePEM == "" {
				continue
			}
			if hash, hashErr := certificateHash(admission.CertificatePEM); hashErr == nil && hash == member.CertificateSHA256 {
				recoveryAdmission = admission.OfferDigest
				copy := admission
				recoveryRecord = &copy
			}
		}
		if recoveryAdmission == "" {
			return out, errors.New("host is already a cluster member")
		}
	}
	// Admitting a member is a membership write: a cluster whose authority is being handed over
	// must not gain one between the replica and the activation.
	if err = clusterAuthorityWritable(state); err != nil {
		return out, err
	}
	if err := pruneExpiredBondJoins(s, state); err != nil {
		return out, err
	}
	uncommitted, err := supersedeUncommittedBondJoin(s, &state, memberHostID)
	if err != nil {
		return out, err
	}
	// Only members advertise to the master. The first brokered invitation records the master's
	// supplied or inferred origin without advancing the membership generation. Later callers
	// cannot override a usable origin.
	for i := range state.Membership.Members {
		if state.Membership.Members[i].HostID != state.Membership.MasterHostID {
			continue
		}
		if recorded, recErr := peerOrigin(state.Membership.Members[i].PeerOrigin); recErr == nil {
			u = recorded
		} else {
			if u == nil {
				if u, err = ownPeerOrigin(); err != nil {
					return out, err
				}
			}
			state.Membership.Members[i].PeerOrigin = u.String()
		}
		break
	}
	if u == nil {
		return out, errors.New("cluster master must be an HTTPS origin")
	}
	state.MasterURL = u.String()
	tokenBytes := make([]byte, 32)
	if _, err = rand.Read(tokenBytes); err != nil {
		return out, err
	}
	token := base64.RawURLEncoding.EncodeToString(tokenBytes)
	digest := offerDigest(token, state.Membership.ClusterID, state.Membership.MasterHostID, memberHostID, "")
	retainExpiredClusterJoinOffers(&state, admissions)
	expires := time.Now().Add(clusterJoinInvitationTTL).UTC()
	state.Offers[digest] = clusterJoinOffer{Digest: digest, ClusterID: state.Membership.ClusterID, Master: state.Membership.MasterHostID, HostID: memberHostID, Expires: expires, RecoveryAdmission: recoveryAdmission}
	wire := peerOffer{URL: u.String(), CAPEM: state.CAPEM, ClusterID: state.Membership.ClusterID, ClusterName: cmp.Or(state.Membership.Name, s.State.ClusterName), MasterHostID: state.Membership.MasterHostID, MemberHostID: memberHostID, Token: token}
	if recoveryRecord != nil || len(uncommitted) != 0 {
		wire.RecoveryRefusedAdmissions, wire.RecoveryExpires = uncommitted, expires
		if recoveryRecord != nil {
			wire.RecoveryAdmission, wire.RecoveryCSRHash, wire.RecoveryExpires = recoveryRecord.OfferDigest, recoveryRecord.CSRHash, expires
			wire.RecoveryBindingsDigest, err = retainedBondDigest(recoveryRecord.Bonds)
			if err != nil {
				return out, err
			}
		}
		signer, signErr := parseClusterCAKey(state.CAKeyPEM)
		if signErr != nil {
			return out, signErr
		}
		wire.RecoverySignature, err = signClusterCADigest(signer, func() ([]byte, error) { return recoveryOfferSigningBytes(wire) })
		if err != nil {
			return out, err
		}
	}
	encoded, err := encodePeerOffer(wire)
	if err != nil {
		return out, err
	}
	if err = saveClusterPeer(s, state); err != nil {
		return out, err
	}
	return protocol.ClusterJoinInvitation{MasterURL: u.String(), ClusterCAPEM: state.CAPEM, Invitation: encoded, ExpiresAt: expires}, nil
}

// ownPeerOrigin is this host's configured peer listener. A wildcard bind names no address,
// so it falls back to the address this host uses for its default route, which on Nex Core is
// the management interface. Connecting a UDP socket sends nothing.
// A derived origin is recorded for good; pick by the joining host's route if a
// master ever needs a different address per member.
func ownPeerOrigin() (*url.URL, error) {
	host, port, err := net.SplitHostPort(ClusterPeerListen)
	if err != nil {
		return nil, errors.New("the cluster master's peer listen address is not an address and port")
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		conn, dialErr := net.Dial("udp", "192.0.2.1:9")
		if dialErr != nil {
			return nil, errors.New("the cluster master cannot work out its own peer address because it has no default route")
		}
		defer conn.Close()
		host = conn.LocalAddr().(*net.UDPAddr).IP.String()
	}
	return &url.URL{Scheme: "https", Host: net.JoinHostPort(host, port)}, nil
}

// ExecuteClusterRequest answers one Controller-brokered cluster request on the master. The
// envelope is transient: the Controller holds the invitation only for the remainder of the
// HTTP request it answers, and Core keeps the authoritative offer record.
func ExecuteClusterRequest(s *Store, request protocol.ClusterRequest) protocol.ClusterResult {
	result := protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "failed", ObservedAt: time.Now().UTC()}
	if request.RequestID == "" || len(request.RequestID) > 128 || request.Action != "invite" || request.HostID != s.State.HostID || request.ClusterID != s.State.ClusterID {
		result.Error = "This request was sent to the wrong host."
		return result
	}
	invitation, err := CreateClusterJoinInvitation(s, request.MasterURL, request.MemberHostID)
	if err != nil {
		result.Error = resultError(err.Error())
		return result
	}
	result.Status, result.Invitation = "succeeded", &invitation
	return result
}
func markClusterJoinStarted(s *Store, id string) error {
	entry := s.State.Journal[id]
	if !entry.JoinNotStarted {
		return nil
	}
	entry.JoinNotStarted = false
	s.State.Journal[id] = entry
	return s.Save()
}

// abandonClusterJoin runs on Run's Store owner, serialized with command admission and join
// execution. A successful answer means this operation can never be dispatched by this host.
func abandonClusterJoin(s *Store, request protocol.ClusterRequest) (protocol.ClusterResult, error) {
	result := protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "failed", ObservedAt: time.Now().UTC()}
	if request.Valid() != nil || request.Action != "join-abandon" || request.HostID != s.State.HostID || request.ClusterID != s.State.ClusterID {
		result.Error = "This request was sent to the wrong host."
		return result, nil
	}
	pending, err := loadPendingJoin(s)
	if err != nil {
		result.Error = "Could not read this host's join progress."
		return result, nil
	}
	if pending != nil && pending.OperationID == request.RequestID {
		result.Error = "Joining the cluster has already started, or it is not known whether it finished."
		return result, nil
	}
	entry, exists := s.State.Journal[request.RequestID]
	if exists && entry.JoinAbandoned && (entry.Command == nil || entry.Command.Kind != "cluster-join" || entry.Status != "failed" || entry.JoinNotStarted) {
		result.Error = "This host's join records do not agree with each other."
		return result, nil
	}
	if exists && !entry.JoinAbandoned {
		if entry.Command == nil || entry.Command.Kind != "cluster-join" || entry.Command.Cluster == nil ||
			entry.Command.Cluster.MemberHostID != s.State.HostID || entry.PeerDispatched ||
			entry.Status != "pending" || !entry.JoinNotStarted {
			result.Error = "Joining the cluster has already started, or it is not known whether it finished."
			return result, nil
		}
	}
	if !exists {
		if len(s.State.Journal) >= commandJournalCap {
			result.Error = "This host's list of pending actions is full. It needs manual recovery."
			return result, nil
		}
		entry.Command = &protocol.Command{OperationID: request.RequestID, Kind: "cluster-join"}
		entry.RequestedAt = result.ObservedAt
	}
	previous := entry
	entry.JoinAbandoned, entry.JoinNotStarted = true, false
	entry.Status, entry.Error, entry.ObservedAt, entry.Acknowledged = "failed", "Joining the cluster was cancelled before it started.", result.ObservedAt, true
	s.State.Journal[request.RequestID] = entry
	if err := s.Save(); err != nil {
		if !stateWasPublished(err) {
			if exists {
				s.State.Journal[request.RequestID] = previous
			} else {
				delete(s.State.Journal, request.RequestID)
			}
		}
		return result, err
	}
	result.Status = "succeeded"
	return result, nil
}

// ExecuteStorageAbandonInitialization relays to the authoritative Core journal; neither
// a Controller operation row nor a missing repository identity proves cleanup is safe.
func ExecuteStorageAbandonInitialization(ctx context.Context, s *Store, request protocol.ClusterRequest) protocol.ClusterResult {
	result := protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "failed", ObservedAt: time.Now().UTC()}
	if request.Valid() != nil || request.Action != "storage-abandon-initialization" || request.HostID != s.State.HostID || request.ClusterID != s.State.ClusterID {
		result.Error = "This request was sent to the wrong host."
		return result
	}
	membership, err := Membership(s)
	if err != nil || membership.ClusterID != request.ClusterID || membership.MasterHostID != s.State.HostID {
		result.Error = "Only the cluster master can abandon storage setup."
		return result
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	command, found := engine.JournaledCommand(request.RequestID)
	if !found || command.Storage == nil || command.Storage.ClusterID != request.ClusterID || command.Storage.HostID != request.HostID {
		result.Error = "This storage setup was not started by this cluster master."
		return result
	}
	if err := engine.AbandonISCSIInitialization(ctx, request.RequestID); err != nil {
		result.Error = resultError(err.Error())
		return result
	}
	result.Status = "succeeded"
	return result
}

// ClusterJoinPrecheck holds every refusal a joining host owes its operator, for both callers:
// the host-local endpoint and the Controller command path. One guard, all callers.
func ClusterJoinPrecheck(ctx context.Context, s *Store, engine *vmhost.ManagedEngine) error {
	if s.State.HostID == "" {
		return errors.New("enroll this Core before joining a cluster")
	}
	if engine == nil {
		engine = vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	}
	clusterPeerMu.Lock()
	err := verifySourcePrivateRetirement(s, engine)
	clusterPeerMu.Unlock()
	if err != nil {
		return errors.New("joining a cluster with active or unresolved private networks is not supported; remove them first")
	}
	networks, err := engine.AppliedNetworks()
	if err != nil {
		return errors.New("local network authority is unavailable")
	}
	for _, network := range networks {
		if network.Kind == "private" && !network.Tombstone {
			return errors.New("joining a cluster with private networks is not supported; remove them first")
		}
	}
	pendingNICs, err := engine.PendingVMNormalizations()
	if err != nil {
		return errors.New("VM normalization intents are unavailable")
	}
	if len(pendingNICs) != 0 {
		return errors.New("joining a cluster with unresolved VM normalization is not supported; reconcile it first")
	}
	bondJoinMu.Lock()
	admissions, err := readBondJoinAdmissions(s)
	bondJoinMu.Unlock()
	if err != nil || slices.ContainsFunc(admissions, func(a bondJoinAdmission) bool { return a.DestinationClusterID == s.State.ClusterID }) {
		return errors.New("joining a cluster with retained bond join authority is not supported")
	}
	if err := RefuseActiveBondNetworkParents(s); err != nil {
		return errors.New("joining a cluster with active bond network operations is not supported; reconcile them first")
	}
	if err := RefusePendingBondReservations(s); err != nil {
		return errors.New("joining a cluster with unresolved bond operations is not supported; reconcile them first")
	}
	bonds, err := engine.AppliedBondsForCluster(s.State.ClusterID)
	if err != nil {
		return errors.New("bond authority is unavailable")
	}
	outcomes, err := engine.LocalBondOutcomes()
	if err != nil {
		return errors.New("local bond ownership is unavailable")
	}
	if len(bonds) != 0 || len(outcomes) != 0 {
		if _, err := exportRetainedBondJoin(ctx, engine, s.State.ClusterID, s.State.HostID); err != nil {
			return fmt.Errorf("retained bonds inventory is unavailable: %w", err)
		}
	}
	managed, _ := engine.Applied(ctx)
	if len(managed.VMs) != 0 {
		return errors.New("joining a cluster with managed VMs is not supported; migrate or remove workloads first")
	}
	for _, storage := range managed.Storage {
		if protocol.StorageBlocksClusterJoin(storage) {
			return errors.New("joining a cluster with existing remote storage is not supported; detach it first")
		}
	}
	for _, initialization := range managed.StorageInitializations {
		if initialization.Status == "pending" || initialization.Status == "needs_attention" {
			return errors.New("joining a cluster with unresolved storage initialization is not supported; reconcile or abandon it first")
		}
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil {
		return err
	}
	// A host may join another cluster only as the master of its own cluster with no live other
	// member. Ejected rows stay as security history and do not count, but an eject still
	// running from this host must finish first.
	if state.Membership.ClusterID != "" {
		if state.Membership.MasterHostID != s.State.HostID || clusterHasLiveOtherMember(state.Membership, s.State.HostID) {
			return errors.New("only the master of its own single-host cluster can join another cluster")
		}
		if state.Transfer != nil && !clusterTransferTerminal(state.Transfer.Stage) {
			return errors.New("an eject from this host's cluster is still finishing; wait for it to complete, then retry the join")
		}
	}
	return nil
}

// clusterHasLiveOtherMember reports whether the membership holds a row, other than hostID,
// that has not been ejected. Ejected rows stay as security history and do not count.
func clusterHasLiveOtherMember(membership protocol.ClusterMembership, hostID string) bool {
	for _, member := range membership.Members {
		if member.HostID != hostID && member.Status != "ejected" {
			return true
		}
	}
	return false
}

// ExecuteClusterJoin records the Controller's durable join command and drives it as far as it
// gets in this pass. It must run on the goroutine that owns the Store: a completed join
// rewrites this Core's cluster identity. The second return reports whether it did.
func ExecuteClusterJoin(ctx context.Context, s *Store, cmd protocol.Command) (protocol.Result, bool) {
	result := protocol.Result{OperationID: cmd.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	v := cmd.Cluster
	if v == nil || v.Action != "join" || v.Valid() != nil || v.MemberHostID != s.State.HostID {
		result.Error = "This join request was sent to the wrong host."
		return result, false
	}
	master, err := peerOrigin(v.MasterURL)
	if err != nil || !x509.NewCertPool().AppendCertsFromPEM([]byte(v.ClusterCAPEM)) || ValidateClusterJoinOffer(v.Invitation) != nil {
		result.Error = "The join request needs the cluster master's address, its certificate and a one-use invitation."
		return result, false
	}
	origin := ""
	if v.PeerOrigin != "" {
		u, originErr := peerOrigin(v.PeerOrigin)
		if originErr != nil {
			result.Error = "The host address must be a plain HTTPS address, such as https://host.example."
			return result, false
		}
		origin = u.String()
	}
	clusterJoinMu.Lock()
	defer clusterJoinMu.Unlock()
	pending, err := loadPendingJoin(s)
	if err != nil {
		result.Error = "Could not read this host's join progress."
		return result, false
	}
	if pending != nil && pending.OperationID != cmd.OperationID && pending.Status != "succeeded" && pending.Status != "failed" {
		result.Error = "This host is already joining a cluster."
		return result, false
	}
	if pending == nil || pending.OperationID != cmd.OperationID {
		pending = &clusterPendingJoin{OperationID: cmd.OperationID, MasterURL: master.String(), CAPEM: v.ClusterCAPEM, Invitation: v.Invitation, PeerOrigin: origin, Stage: "precheck", Status: "pending"}
		if err = savePendingJoin(s, pending); err != nil {
			result.Error = "Could not save this host's join progress."
			return result, false
		}
	}
	before := s.State.ClusterID
	status := advanceClusterJoin(ctx, s, pending)
	result.Status, result.Error, result.ObservedAt = status.Status, status.Error, status.ObservedAt
	if status.Status == "pending" {
		// The command is terminal for the Controller; the host keeps retrying and reports
		// its true stage in inventory rather than holding the operation open forever.
		result.Status = "needs_attention"
	}
	return result, s.State.ClusterID != before
}

// ResumeClusterJoin re-attempts a persisted staged join after a restart, a reboot or a
// Controller outage. Like ExecuteClusterJoin it must run on the Store's owning goroutine and
// reports whether this Core's cluster identity changed.
func ResumeClusterJoin(ctx context.Context, s *Store) bool {
	clusterJoinMu.Lock()
	defer clusterJoinMu.Unlock()
	pending, err := loadPendingJoin(s)
	if err != nil || pending == nil || (pending.Status != "pending" && pending.Status != "needs_attention") {
		return false
	}
	before := s.State.ClusterID
	advanceClusterJoin(ctx, s, pending)
	return s.State.ClusterID != before
}

// CompleteClusterJoinStages runs the stages that follow a redeemed offer on the host-local
// path. The host is already a member there, so an interrupted rehome is reported as a stage
// still to perform, never as a failed join.
func CompleteClusterJoinStages(ctx context.Context, s *Store, advertisedOrigin string) protocol.ClusterJoinStatus {
	origin := ""
	if advertisedOrigin != "" {
		u, err := peerOrigin(advertisedOrigin)
		if err != nil {
			return protocol.ClusterJoinStatus{Stage: "advertised", Status: "needs_attention", Error: "The host address must be a plain HTTPS address, such as https://host.example.", ObservedAt: time.Now().UTC()}
		}
		origin = u.String()
	}
	clusterJoinMu.Lock()
	defer clusterJoinMu.Unlock()
	stored, err := loadPendingJoin(s)
	if err != nil {
		return protocol.ClusterJoinStatus{Stage: "rehomed", Status: "needs_attention", Error: "Could not read this host's join progress.", ObservedAt: time.Now().UTC()}
	}
	// A Controller-driven join's record is the only durable trace of that operation, so it
	// is advanced, never replaced: the exchange this path just completed is the same
	// admission that record was waiting on. Its identity, and the operation the Controller
	// is still tracking, survive.
	pending := &clusterPendingJoin{PeerOrigin: origin, Stage: "rehomed"}
	if stored != nil && stored.Status != "succeeded" && stored.Status != "failed" {
		pending = stored
		pending.Invitation, pending.Attempts, pending.LastError = "", 0, ""
		if origin != "" {
			pending.PeerOrigin = origin
		}
		if slices.Index(clusterJoinStages, pending.Stage) < slices.Index(clusterJoinStages, "rehomed") {
			pending.Stage = "rehomed"
		}
	}
	if err := savePendingJoin(s, pending); err != nil {
		return protocol.ClusterJoinStatus{Stage: "rehomed", Status: "needs_attention", Error: "Could not save this host's join progress.", ObservedAt: time.Now().UTC()}
	}
	return advanceClusterJoin(ctx, s, pending)
}

// ClusterJoinReport is the durable join as inventory and the host-local cluster view see it. It
// never exposes the invitation or any other credential.
func ClusterJoinReport(s *Store) *protocol.ClusterJoinStatus {
	pending, err := loadPendingJoin(s)
	if err != nil || pending == nil {
		return nil
	}
	status := clusterJoinStatus(pending)
	return &status
}

// ClusterJoinRetainsBonds reports whether the pending join handed retained bonds to its master.
// Only such a join can be resumed with a replacement invitation.
func ClusterJoinRetainsBonds(s *Store) bool {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	return err == nil && state.PendingJoin != nil && state.SourceBondJoin != nil && len(state.SourceBondJoin.Bonds) != 0
}

// advanceClusterJoin executes each remaining stage in order, persisting after every one, so a
// crash resumes at the stage that did not complete. Every stage is individually idempotent.
// clusterJoinMu must be held; the stages take clusterPeerMu themselves.
func advanceClusterJoin(ctx context.Context, s *Store, pending *clusterPendingJoin) protocol.ClusterJoinStatus {
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	for pending.Stage != "ready" {
		var err error
		switch pending.Stage {
		case "precheck":
			err = ClusterJoinPrecheck(ctx, s, engine)
		case "csr":
			_, err = ClusterJoinCSR(s)
		case "joined":
			err = redeemClusterJoin(ctx, s, pending)
		case "rehomed":
			// The rehome is two durable steps: this Core's own cluster identity, then the
			// scope recorded in its managed journal. Both are safe to repeat.
			if err = ResumeClusterRehome(ctx, s); err == nil {
				err = vmhost.RehomeClusterScope(filepath.Join(s.dir, vmhost.JournalDir), s.State.ClusterID, s.State.HostID)
			}
		case "advertised":
			if pending.PeerOrigin != "" {
				err = AdvertiseClusterPeerOrigin(ctx, s, pending.PeerOrigin)
			}
		default:
			err = errors.New("unknown cluster join stage")
		}
		if err != nil {
			if !errors.Is(err, errBondPermitPending) {
				pending.Attempts++
			}
			pending.LastError = resultError(err.Error())
			break
		}
		// The invitation is a bearer credential and it is done with: anyone who could read
		// this file inside its TTL could present it with their own CSR. Nothing after the
		// admission stage needs it, and a resume from any later stage does not.
		if pending.Stage == "joined" {
			pending.Invitation = ""
		}
		pending.Stage, pending.Attempts, pending.LastError = nextClusterJoinStage(pending.Stage), 0, ""
		if saveErr := savePendingJoin(s, pending); saveErr != nil {
			pending.Attempts++
			pending.LastError = resultError(saveErr.Error())
			break
		}
	}
	status := clusterJoinStatus(pending)
	if err := savePendingJoin(s, pending); err != nil && status.Status == "succeeded" {
		// The stage completed natively; only its record did not. Report the uncertainty.
		status.Status, status.Error = "needs_attention", resultError(err.Error())
	}
	return status
}

// redeemClusterJoin presents this host's own CSR against the master's invitation. A replay of
// the same invitation returns the same certificate and membership, never a second member.
func redeemClusterJoin(ctx context.Context, s *Store, pending *clusterPendingJoin) error {
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil {
		return err
	}
	// The master committed membership before this Core recorded the stage: the join is
	// done, and redeeming again would only risk a second exchange for the same host.
	if state.Membership.Valid() == nil && state.Membership.MasterHostID != s.State.HostID {
		return nil
	}
	if state.PendingCSRPEM == "" {
		return errors.New("member CSR is unavailable for this join")
	}
	bound, err := bindClusterJoinInvitation(pending.Invitation, state.PendingCSRPEM)
	if err != nil {
		return err
	}
	return JoinClusterPeer(ctx, s, pending.MasterURL, pending.CAPEM, bound)
}

// bindClusterJoinInvitation records this host's CSR hash in its own copy of the invitation. The
// master issued it without one and binds the presented CSR at first redemption; naming the
// CSR locally keeps every pinned-offer check in JoinClusterPeer exactly as it is.
func bindClusterJoinInvitation(invitation, csrPEM string) (string, error) {
	decoded, err := decodePeerOffer(invitation)
	if err != nil {
		return "", err
	}
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(csrPEM)))
	if decoded.CSRHash != "" && decoded.CSRHash != hash {
		return "", errors.New("join invitation is bound to a different member key")
	}
	decoded.CSRHash = hash
	b, err := json.Marshal(decoded)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// clusterJoinStatus is the honest projection of a staged join. A host that is already a member
// but has not finished is needs_attention: the join is not undone and is not complete.
func clusterJoinStatus(pending *clusterPendingJoin) protocol.ClusterJoinStatus {
	status := protocol.ClusterJoinStatus{OperationID: pending.OperationID, Stage: pending.Stage, Error: pending.LastError, ObservedAt: time.Now().UTC()}
	switch {
	case pending.Stage == "ready":
		status.Status = "succeeded"
	case pending.Stage == "rehomed" || pending.Stage == "advertised":
		status.Status = "needs_attention"
	case pending.Stage == "joined" && pending.LastError != "" && pending.Attempts >= clusterJoinMaxAttempts:
		// A lost reply can hide committed membership. Minting and redeeming both reject existing
		// members, so keep retrying and alert the operator. Once a certificate is issued, the
		// invitation can replay even after expiry.
		status.Status = "needs_attention"
	case pending.LastError != "" && (pending.Stage == "precheck" || pending.Attempts >= clusterJoinMaxAttempts):
		// A precheck refusal is a decision, not a transient error, and a pre-admission
		// stage that keeps failing is not retried forever as "pending". Only the stages
		// before the master could have admitted this host are bounded this way.
		status.Status = "failed"
	default:
		status.Status = "pending"
	}
	return status
}

func nextClusterJoinStage(stage string) string {
	for i, name := range clusterJoinStages[:len(clusterJoinStages)-1] {
		if name == stage {
			return clusterJoinStages[i+1]
		}
	}
	return "ready"
}

func loadPendingJoin(s *Store) (*clusterPendingJoin, error) {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil || state.PendingJoin == nil {
		return nil, err
	}
	pending := *state.PendingJoin
	return &pending, nil
}

// savePendingJoin records the stage and the status derived from it together, so a crash
// between two stages never leaves a status that contradicts the stage it was saved with.
func savePendingJoin(s *Store, pending *clusterPendingJoin) error {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil {
		return err
	}
	pending.Status = clusterJoinStatus(pending).Status
	pending.UpdatedAt = time.Now().UTC()
	record := *pending
	state.PendingJoin = &record
	return saveClusterPeer(s, state)
}

// ReplacePendingJoinInvitation resumes the same retained join after its master changes.
// The authenticated caller supplies a fresh invitation; the original operation and
// retained source snapshot remain unchanged.
func ReplacePendingJoinInvitation(s *Store, operationID, invitation, masterURL, caPEM string) error {
	decoded, err := decodePeerOffer(invitation)
	if err != nil {
		return err
	}
	origin, err := peerOrigin(masterURL)
	if err != nil {
		return err
	}
	clusterJoinMu.Lock()
	defer clusterJoinMu.Unlock()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil {
		return err
	}
	if state.PendingJoin == nil || state.PendingJoin.OperationID != operationID {
		return errors.New("pending join operation does not match")
	}
	sum := sha256.Sum256([]byte(invitation + "\x00" + origin.String() + "\x00" + caPEM))
	inputHash := fmt.Sprintf("%x", sum)
	if state.PendingJoin.RecoveryInputHash == inputHash {
		return nil
	}
	if err := verifyRetainedJoinRecoveryOffer(decoded, state.SourceBondJoin); err != nil {
		return err
	}
	if state.PendingJoin.Stage != "joined" || state.SourceBondJoin == nil || state.PendingRehome != nil || decoded.ClusterID != state.SourceBondJoin.DestinationClusterID || decoded.MemberHostID != s.State.HostID || decoded.URL != origin.String() || decoded.CAPEM != caPEM || state.PendingJoin.CAPEM != caPEM || decoded.Token == "" {
		return errors.New("recovery invitation does not match the pending retained join")
	}
	state.PendingJoin.MasterURL, state.PendingJoin.CAPEM, state.PendingJoin.Invitation = origin.String(), caPEM, invitation
	state.PendingJoin.Attempts, state.PendingJoin.LastError, state.PendingJoin.Status = 0, "", "pending"
	state.PendingJoin.RecoveryInputHash = inputHash
	return saveClusterPeer(s, state)
}
