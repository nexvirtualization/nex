// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"
)

const clusterJoinPath = "/api/v1/cluster/join"

type peerOffer struct {
	URL, CAPEM, ClusterID, ClusterName, MasterHostID, MemberHostID, CSRHash, Token string
	RecoveryAdmission, RecoveryCSRHash, RecoveryBindingsDigest, RecoverySignature  string
	RecoveryExpires                                                                time.Time
	RecoveryRefusedAdmissions                                                      []string `json:",omitempty"`
}
type peerJoinRequest struct {
	BondJoinSource        string                      `json:"bond_join_source,omitempty"`
	RetainedBonds         []protocol.BondRegistration `json:"retained_bonds,omitempty"`
	Offer, HostID, CSRPEM string
	Hostname              string `json:"hostname,omitempty"`
	swarmNetworks         bool
	hostPower             bool
	bondJoinGeneration    uint64
	bondJoinDigest        string
}

// errJoinHostnameRequired is the one refusal the master states to the joiner: a Core that
// predates hostname reporting cannot join until it is upgraded and restarted.
var errJoinHostnameRequired = errors.New("joining Core did not report a valid hostname")

var errJoinHostPowerRequired = errors.New("upgrade the joining host before joining a cluster with a host power record")
var errJoinSwarmNetworksRequired = errors.New("upgrade the joining host before joining a cluster with custom Docker Swarm networks")

func peerJoinSupportsHostPower(membership protocol.ClusterMembership, request peerJoinRequest) bool {
	return request.hostPower || !clusterHasHostPower(membership)
}

func clusterHasHostPower(membership protocol.ClusterMembership) bool {
	return slices.ContainsFunc(membership.Members, func(member protocol.ClusterMember) bool { return member.Power != nil })
}

type peerJoinResponse struct {
	CertificatePEM string                     `json:"certificate_pem"`
	Membership     protocol.ClusterMembership `json:"membership"`
}

// initClusterMaster makes this Core the ready master of its own cluster. A Core that has not
// joined another cluster is always its cluster's master; there is no separate standalone mode.
func initClusterMaster(s *Store, state *clusterPeerState) error {
	var err error
	hostname, err := osHostname()
	if err != nil {
		return err
	}
	if !protocol.ValidClusterHostname(hostname) {
		return errors.New("invalid local hostname")
	}
	state.CAPEM, state.CAKeyPEM, state.CertificatePEM, state.KeyPEM, err = newClusterCA(s.State.HostID)
	if err != nil {
		return err
	}
	hash, err := certificateHash(state.CertificatePEM)
	if err != nil {
		return err
	}
	state.Membership = protocol.ClusterMembership{ClusterID: s.State.ClusterID, MasterHostID: s.State.HostID, Generation: 1, NextSanlockHostID: 2, Members: []protocol.ClusterMember{{HostID: s.State.HostID, Hostname: hostname, SanlockHostID: 1, CertificateSHA256: hash, Generation: 1, Status: "ready", ObservedAt: time.Now().UTC()}}}
	return nil
}

// EnsureClusterMembership records an enrolled Core that has not joined another cluster as the
// master of its own single-host cluster. Core startup calls it before any cluster work runs.
func EnsureClusterMembership(s *Store) error {
	if s.State.HostID == "" || s.State.ClusterID == "" {
		return nil
	}
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil || state.Membership.ClusterID != "" {
		return err
	}
	if err = initClusterMaster(s, &state); err != nil {
		return err
	}
	return saveClusterPeer(s, state)
}

// ErrClusterHostnameLocked refuses a rename while other members of the cluster record this host's name.
var ErrClusterHostnameLocked = errors.New("this host is in a cluster with other hosts, whose records name it; eject it from the cluster before renaming it")

// ErrClusterJoinInFlight refuses a rename while this process is exchanging a join with a master,
// which records the name this host sends.
var ErrClusterJoinInFlight = errors.New("this host is joining a cluster; rename it after the join finishes")

// clusterJoinsInFlight counts JoinClusterPeer calls between reading the host name and returning.
// Guarded by clusterPeerMu; process-local, so a crashed join cannot leave it set.
var clusterJoinsInFlight int
var clusterJoinSources = map[string]bool{} // store directory, under clusterPeerMu

// RenameClusterHost runs rename, which changes the host's own name, and records the new name in
// this host's membership row. Both happen under the cluster lock so a join cannot slip in between
// the checks (no other live member holds the name, no join is sending it) and the change.
func RenameClusterHost(s *Store, hostname string, rename func() error) error {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil {
		return err
	}
	if clusterJoinsInFlight > 0 {
		return ErrClusterJoinInFlight
	}
	if clusterHasLiveOtherMember(state.Membership, s.State.HostID) {
		return ErrClusterHostnameLocked
	}
	if err = rename(); err != nil {
		return err
	}
	for i := range state.Membership.Members {
		if state.Membership.Members[i].HostID == s.State.HostID {
			state.Membership.Members[i].Hostname = hostname
			return saveClusterPeer(s, state)
		}
	}
	return nil
}

// CreateClusterJoinOffer initializes a master-owned cluster CA on first use and returns the
// CA and a short-lived, single-use offer. masterURL must be the bare HTTPS peer origin.
func CreateClusterJoinOffer(s *Store, masterURL, memberHostID, memberCSRPEM string) (clusterCAPEM, offer string, err error) {
	u, err := peerOrigin(masterURL)
	if err != nil {
		return "", "", err
	}
	if s.State.HostID == "" || s.State.ClusterID == "" {
		return "", "", errors.New("cluster master identity is unavailable")
	}
	if memberHostID == "" || len(memberHostID) > 128 {
		return "", "", errors.New("member host identity is required")
	}
	if _, err = parsePeerCSR(memberCSRPEM, memberHostID); err != nil {
		return "", "", err
	}
	csrHash := fmt.Sprintf("%x", sha256.Sum256([]byte(memberCSRPEM)))
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil {
		return "", "", err
	}
	if state.Membership.ClusterID == "" {
		if err = initClusterMaster(s, &state); err != nil {
			return "", "", err
		}
	} else if state.Membership.ClusterID != s.State.ClusterID || state.Membership.MasterHostID != s.State.HostID || state.CAKeyPEM == "" {
		return "", "", errors.New("cluster peer state does not match this master")
	}
	state.MasterURL = u.String()
	tokenBytes := make([]byte, 32)
	if _, err = rand.Read(tokenBytes); err != nil {
		return "", "", err
	}
	token := base64.RawURLEncoding.EncodeToString(tokenBytes)
	digest := offerDigest(token, state.Membership.ClusterID, state.Membership.MasterHostID, memberHostID, csrHash)
	bondJoinMu.Lock()
	admissions, joinErr := readBondJoinAdmissions(s)
	bondJoinMu.Unlock()
	if joinErr != nil {
		return "", "", joinErr
	}
	if err := pruneExpiredBondJoins(s, state); err != nil {
		return "", "", err
	}
	uncommitted, err := supersedeUncommittedBondJoin(s, &state, memberHostID)
	if err != nil {
		return "", "", err
	}
	retainExpiredClusterJoinOffers(&state, admissions)
	expires := time.Now().Add(15 * time.Minute).UTC()
	state.Offers[digest] = clusterJoinOffer{Digest: digest, ClusterID: state.Membership.ClusterID, Master: state.Membership.MasterHostID, HostID: memberHostID, CSRHash: csrHash, Expires: expires}
	wire := peerOffer{URL: u.String(), CAPEM: state.CAPEM, ClusterID: state.Membership.ClusterID, ClusterName: cmp.Or(state.Membership.Name, s.State.ClusterName), MasterHostID: state.Membership.MasterHostID, MemberHostID: memberHostID, CSRHash: csrHash, Token: token}
	if len(uncommitted) != 0 {
		wire.RecoveryRefusedAdmissions, wire.RecoveryExpires = uncommitted, expires
		signer, err := parseClusterCAKey(state.CAKeyPEM)
		if err != nil {
			return "", "", err
		}
		wire.RecoverySignature, err = signClusterCADigest(signer, func() ([]byte, error) { return recoveryOfferSigningBytes(wire) })
		if err != nil {
			return "", "", err
		}
	}
	encoded, err := encodePeerOffer(wire)
	if err != nil {
		return "", "", err
	}
	if err = saveClusterPeer(s, state); err != nil {
		return "", "", err
	}
	return state.CAPEM, encoded, nil
}

// Membership returns Core's durable membership record. A fresh Controller adopts this
// record from the master rather than retaining a separate cluster membership model.
func Membership(s *Store) (protocol.ClusterMembership, error) {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil {
		return protocol.ClusterMembership{}, err
	}
	if err = state.Membership.Valid(); err != nil {
		return protocol.ClusterMembership{}, errors.New("cluster membership is unavailable")
	}
	return state.Membership, nil
}

// ClusterMasterURL returns the private peer origin used only for Core reconciliation.
// It is deliberately absent from membership and Controller-facing inventory.
func ClusterMasterURL(s *Store) (string, error) {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil {
		return "", err
	}
	if state.Membership.Valid() != nil || state.MasterURL == "" {
		return "", errors.New("cluster master endpoint is unavailable")
	}
	u, err := peerOrigin(state.MasterURL)
	if err != nil {
		return "", errors.New("cluster master endpoint is invalid")
	}
	return u.String(), nil
}

// ClusterPeerHandler serves the one-time CSR exchange at POST /api/v1/cluster/join.
func ClusterPeerHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := observeAuthenticatedClusterRequest(s, r); err != nil {
			http.Error(w, "the returning cluster host could not be recorded durably", http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path == "/api/v1/cluster/advertise" {
			member, err := AuthenticateClusterPeer(s, r)
			if err != nil {
				http.Error(w, "peer rejected", 401)
				return
			}
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", http.MethodPost)
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			// A member advertises its own observations: where it listens, the watchdog
			// its machine has, its sanlock host generation and the progress of its VM
			// backups. Each is sent whenever it is out of date and each is recorded on its own.
			var v struct {
				Origin                string                        `json:"origin,omitempty"`
				Watchdog              *protocol.ClusterHostWatchdog `json:"watchdog,omitempty"`
				SanlockHostGeneration uint64                        `json:"sanlock_host_generation,omitempty"`
				PreparedGeneration    uint64                        `json:"prepared_generation,omitempty"`
				BackupProgress        []protocol.BackupProgress     `json:"backup_progress,omitempty"`
			}
			if json.NewDecoder(io.LimitReader(r.Body, clusterAdvertiseLimit)).Decode(&v) != nil {
				http.Error(w, "invalid peer origin", 400)
				return
			}
			origin, err := peerOrigin(v.Origin)
			if err != nil && (v.Origin != "" || v.Watchdog == nil && v.SanlockHostGeneration == 0 && len(v.BackupProgress) == 0) {
				http.Error(w, "invalid peer origin", 400)
				return
			}
			if v.Watchdog != nil && v.Watchdog.Valid() != nil {
				http.Error(w, "invalid watchdog report", 400)
				return
			}
			// Progress is shown on the run page only, never stored, so it needs no authority write.
			relayHostBackupProgress(s, member.HostID, nil, v.BackupProgress)
			clusterPeerMu.Lock()
			state, e := loadClusterPeer(s)
			// A member's advertised endpoint is part of the membership, which is a
			// replicated section, so recording it is an authority write and takes the same
			// guard inside the same lock section. A refusal is deferred, not dropped: the
			// member re-advertises from its own retry, and the cluster reaches the same place
			// once the transfer is over.
			if e == nil {
				e = clusterAuthorityWritable(state)
			}
			if e == nil {
				for i := range state.Membership.Members {
					if state.Membership.Members[i].HostID != member.HostID {
						continue
					}
					record := &state.Membership.Members[i]
					changed := false
					if err == nil && record.PeerOrigin != origin.String() {
						record.PeerOrigin, changed = origin.String(), true
					}
					if v.Watchdog != nil {
						// A host describes its own hardware and decides nothing.
						// applyClusterWatchdogReport saves the state itself and saves
						// nothing when the capability has not changed, so `changed` is
						// left alone here.
						e = applyClusterWatchdogReport(s, &state, member.HostID, *v.Watchdog)
					}
					if v.SanlockHostGeneration != 0 && e == nil {
						// A generation counts joins of one lockspace: one read under any other
						// prepared selection says nothing about this one's authority lockspace.
						lease := state.Membership.StorageLease
						if record.SanlockHostID == 0 || lease == nil || lease.PreparedGeneration == 0 || v.PreparedGeneration != lease.PreparedGeneration ||
							v.SanlockHostGeneration < record.SanlockHostGeneration {
							e = errors.New("invalid sanlock host generation report")
						} else if record.SanlockHostGeneration != v.SanlockHostGeneration {
							record.SanlockHostGeneration, changed = v.SanlockHostGeneration, true
						}
					}
					if changed && e == nil {
						e = saveClusterPeer(s, state)
					}
					break
				}
			}
			clusterPeerMu.Unlock()
			if e != nil {
				http.Error(w, "peer origin unavailable", 409)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.URL.Path == controllerHandoverPeerPath {
			ControllerHandoverHandler(s).ServeHTTP(w, r)
			return
		}
		if r.URL.Path == operationsPeerPath {
			operationsPeerHandler(s).ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, hostObservationPeerPath) {
			hostObservationPeerHandler(s).ServeHTTP(w, r)
			return
		}
		if r.URL.Path == hostCommandPeerPath || strings.HasPrefix(r.URL.Path, hostCommandPeerPath+"/") {
			hostCommandPeerHandler(s).ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, hostProxyPeerPath) {
			hostProxyPeerHandler(s).ServeHTTP(w, r)
			return
		}
		if r.URL.Path == hostConsolePeerPath {
			hostConsolePeerHandler(s).ServeHTTP(w, r)
			return
		}
		if r.URL.Path == hostPowerPeerPath || r.URL.Path == hostPowerPreparePeerPath {
			hostPowerPeer(s, w, r)
			return
		}
		if clusterUpdatePeerPath(r.URL.Path) {
			ClusterUpdateHandler(s).ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, clusterCPUPath) {
			ClusterCPUHandler(s).ServeHTTP(w, r)
			return
		}
		if r.URL.Path == clusterReplicaPath {
			ClusterReplicaHandler(s).ServeHTTP(w, r)
			return
		}
		if r.URL.Path == clusterBondOutcomePath {
			ClusterBondOutcomeHandler(s).ServeHTTP(w, r)
			return
		}
		if r.URL.Path == clusterBondPromotionReceiptPath {
			ClusterBondPromotionReceiptHandler(s).ServeHTTP(w, r)
			return
		}
		if r.URL.Path == clusterBondPreparePath {
			ClusterBondPrepareHandler(s).ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/api/v1/cluster/bond-storage-authority" {
			BondStorageAuthorityPeerHandler(s).ServeHTTP(w, r)
			return
		}
		if r.URL.Path == clusterBackupTurnPath {
			handleBackupTurn(s, w, r)
			return
		}
		if r.URL.Path == clusterBackupPagePath {
			ClusterBackupPageHandler(s).ServeHTTP(w, r)
			return
		}
		if r.URL.Path == clusterBackupPeerPath+"/credentials" {
			handlePeerBackupCredentials(s, w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, clusterBackupPeerPath+"/run/") {
			handlePeerBackupRun(s, w, r)
			return
		}
		if r.URL.Path == clusterBackupPeerPath || strings.HasPrefix(r.URL.Path, clusterBackupPeerPath+"/") {
			ClusterBackupPeerHandler(s).ServeHTTP(w, r)
			return
		}
		if r.URL.Path == clusterRestoreClaimPath {
			serveRestoreClaim(s, w, r)
			return
		}
		if r.URL.Path == clusterStorageRemovalPath {
			serveStorageRemovalCheck(s, w, r)
			return
		}
		if r.URL.Path == clusterRecoveryRecordPath {
			serveClusterRecoveryRecord(s, w, r)
			return
		}
		if r.URL.Path == clusterClonePath {
			serveCloneStep(s, w, r)
			return
		}
		if r.URL.Path == clusterTransferPath {
			ClusterTransferHandler(s).ServeHTTP(w, r)
			return
		}
		if r.URL.Path == clusterAuthorityPath {
			ClusterAuthorityHandler(s).ServeHTTP(w, r)
			return
		}
		if r.URL.Path == clusterPlacementPath {
			ClusterPlacementHandler(s).ServeHTTP(w, r)
			return
		}
		if r.URL.Path == clusterZFSLifecyclePath {
			ClusterZFSLifecycleHandler(s).ServeHTTP(w, r)
			return
		}
		if r.URL.Path == clusterZFSReplacePath {
			ClusterZFSReplaceHandler(s).ServeHTTP(w, r)
			return
		}
		if r.URL.Path == clusterZFSPath || strings.HasPrefix(r.URL.Path, clusterZFSPath+"/") {
			ClusterZFSHandler(s).ServeHTTP(w, r)
			return
		}
		if r.URL.Path == snapshotSchedulePeerPath {
			ClusterSnapshotScheduleHandler(s).ServeHTTP(w, r)
			return
		}
		if r.URL.Path == clusterVMMigratePath {
			ClusterVMMigrateHandler(s).ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, clusterHAPath) {
			ClusterHAHandler(s).ServeHTTP(w, r)
			return
		}
		if r.URL.Path == swarmNetworksReservePath {
			serveAppSwarmNetworksReserve(s, w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, clusterAppsPath) {
			ClusterAppsHandler(s).ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, clusterCrossSitePath) {
			ClusterCrossSiteHandler(s).ServeHTTP(w, r)
			return
		}
		if r.URL.Path == clusterLibvirtTLSPath {
			ClusterLibvirtTLSHandler(s).ServeHTTP(w, r)
			return
		}
		if r.URL.Path == strings.TrimSuffix(clusterVMPath, "/") || strings.HasPrefix(r.URL.Path, clusterVMPath) {
			ClusterVMHandler(s).ServeHTTP(w, r)
			return
		}
		if r.URL.Path == strings.TrimSuffix(clusterStoragePath, "/") || strings.HasPrefix(r.URL.Path, clusterStoragePath) {
			ClusterStorageHandler(s).ServeHTTP(w, r)
			return
		}
		if r.URL.Path == strings.TrimSuffix(clusterNetworkPath, "/") || strings.HasPrefix(r.URL.Path, clusterNetworkPath) {
			ClusterNetworkHandler(s).ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, diskTransferPath) {
			DiskTransferHandler(s).ServeHTTP(w, r)
			return
		}
		if r.URL.Path == snapshotGrowthExecutionPath {
			serveSnapshotGrowthExecution(s, w, r)
			return
		}
		if r.URL.Path != clusterJoinPath {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var request peerJoinRequest
		decoder := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
		if err := decoder.Decode(&request); err != nil {
			http.Error(w, "invalid join request", http.StatusBadRequest)
			return
		}
		if decoder.Decode(new(any)) != io.EOF {
			http.Error(w, "invalid join request", http.StatusBadRequest)
			return
		}
		request.swarmNetworks = r.Header.Get(swarmNetworksJoinHeader) == "1"
		request.hostPower = r.Header.Get("Nex-Host-Power") == "2"
		clusterPeerMu.Lock()
		state, authErr := loadClusterPeer(s)
		if authErr == nil {
			_, authErr = validatePeerJoinOffer(state, request, false)
		}
		clusterPeerMu.Unlock()
		refuse := func(reason string) {
			if refuseUncommittedPeerJoin(s, request) {
				w.Header().Set("X-Nex-Join-Refused", "true")
			}
			http.Error(w, reason, http.StatusConflict)
		}
		if request.HostID != "" && len(request.HostID) <= 128 && len(request.Offer) <= 4096 && !protocol.ValidClusterHostname(request.Hostname) {
			refuse(errJoinHostnameRequired.Error())
			return
		}
		if authErr != nil {
			refuse("join refused")
			return
		}
		if !peerJoinSupportsHostPower(state.Membership, request) {
			refuse(errJoinHostPowerRequired.Error())
			return
		}
		if appsHasSwarmNetworks(state.Membership.Apps) && !request.swarmNetworks {
			w.Header().Set(swarmNetworksJoinHeader, "1")
			http.Error(w, errJoinSwarmNetworksRequired.Error(), http.StatusConflict)
			return
		}
		if err := resumePendingBondJoin(r.Context(), s); err != nil {
			status := http.StatusConflict
			if errors.Is(err, errBondPermitPending) {
				status = http.StatusAccepted
			}
			http.Error(w, "bond join recovery pending", status)
			return
		}
		ready, err := prepareBondJoin(s, &request)
		if err != nil {
			refuse("join refused")
			return
		}
		if !ready {
			http.Error(w, "bond join awaits authority replication", http.StatusAccepted)
			return
		}
		response, err := acceptPeerJoinRequest(s, request)
		if errors.Is(err, errJoinHostPowerRequired) || errors.Is(err, errJoinSwarmNetworksRequired) {
			refuse(err.Error())
			return
		}
		if err != nil {
			refuse("join refused")
			return
		}
		if err := resumePendingBondJoin(r.Context(), s); err != nil {
			status := http.StatusConflict
			if errors.Is(err, errBondPermitPending) {
				status = http.StatusAccepted
			}
			http.Error(w, "bond join recovery pending", status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	})
}

// ReportClusterSanlockHostGeneration reports this host's exact live generation in the
// configured authority lockspace. A query of any other ID/state is not evidence.
func ReportClusterSanlockHostGeneration(ctx context.Context, s *Store) error {
	membership, err := Membership(s)
	if err != nil || membership.StorageLease == nil || membership.StorageLease.PreparedGeneration == 0 {
		return nil
	}
	member, ok := clusterMemberByID(membership, s.State.HostID)
	if !ok || member.Status != "ready" || member.SanlockHostID == 0 {
		return errors.New("this host has no prepared storage-lease membership")
	}
	var authority protocol.ClusterStorageLeaseRepository
	found := false
	for _, repository := range membership.StorageLease.Repositories {
		if repository.RepositoryID == membership.StorageLease.AuthorityRepositoryID {
			authority, found = repository, true
			break
		}
	}
	if !found {
		return errors.New("the authority lease repository is unavailable")
	}
	registrations, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		return errors.New("managed storage state is unavailable")
	}
	for _, storage := range registrations {
		if storage.ID != authority.RepositoryID {
			continue
		}
		if storage.Tombstone || storage.Generation != authority.RepositoryGeneration || storage.Identity.String() != authority.RepositoryIdentity.String() || !clusterNFSIdentity(storage.Identity) {
			return errors.New("authority lease repository identity changed")
		}
		status, queryErr := vmhost.ReadSanlockHostStatus(ctx, authority.Lockspace, member.SanlockHostID)
		if queryErr != nil || status.HostState != "HOST_LIVE" || status.Generation == 0 {
			return errors.New("authority sanlock host lease is not live")
		}
		if membership.MasterHostID == s.State.HostID {
			clusterPeerMu.Lock()
			state, stateErr := loadClusterPeer(s)
			if stateErr == nil {
				for i := range state.Membership.Members {
					if state.Membership.Members[i].HostID == s.State.HostID && state.Membership.Members[i].SanlockHostGeneration != status.Generation {
						if stateErr = clusterAuthorityWritable(state); stateErr == nil {
							state.Membership.Members[i].SanlockHostGeneration = status.Generation
							stateErr = saveClusterPeer(s, state)
						}
						break
					}
				}
			}
			clusterPeerMu.Unlock()
			return stateErr
		}
		return postClusterAdvertise(ctx, s, map[string]any{"sanlock_host_generation": status.Generation, "prepared_generation": membership.StorageLease.PreparedGeneration})
	}
	return errors.New("authority lease repository is not applied on this host")
}

var acceptPeerJoinRequest = acceptPeerJoin

func acceptPeerJoin(s *Store, request peerJoinRequest) (peerJoinResponse, error) {
	if request.HostID == "" || len(request.HostID) > 128 || len(request.Offer) > 4096 {
		return peerJoinResponse{}, errors.New("invalid join identity")
	}
	if !protocol.ValidClusterHostname(request.Hostname) {
		return peerJoinResponse{}, errJoinHostnameRequired
	}
	// Check-then-bind is one critical section under this lock, which is why two concurrent
	// redemptions cannot both admit a member. That is only sound because one process owns
	// an agent state directory, and that is enforced rather than assumed: OpenStore takes
	// an exclusive flock on <state dir>/lock and refuses to start otherwise (state.go), so
	// the local service and the standalone agent unit cannot serve this handler at once
	// even if their systemd Conflicts= were ever dropped.
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil {
		return peerJoinResponse{}, err
	}
	if state.CAKeyPEM == "" || state.Membership.Valid() != nil {
		return peerJoinResponse{}, errors.New("not a cluster master")
	}
	if !peerJoinSupportsHostPower(state.Membership, request) {
		return peerJoinResponse{}, errJoinHostPowerRequired
	}
	if appsHasSwarmNetworks(state.Membership.Apps) && !request.swarmNetworks {
		return peerJoinResponse{}, errJoinSwarmNetworksRequired
	}
	// The membership write itself, checked against the bytes it is about to rewrite: an
	// invitation issued before a master change must not admit a member during one.
	if err = clusterAuthorityWritable(state); err != nil {
		return peerJoinResponse{}, err
	}
	csrHash := fmt.Sprintf("%x", sha256.Sum256([]byte(request.CSRPEM)))
	digest := offerDigest(request.Offer, state.Membership.ClusterID, state.Membership.MasterHostID, request.HostID, csrHash)
	offer, ok := state.Offers[digest]
	if !ok {
		// A Controller-relayed invitation is issued with no CSR hash: this master binds
		// the presented CSR at first redemption and keeps it under the unbound digest, so
		// the same invitation still returns the same certificate and never a second one.
		digest = offerDigest(request.Offer, state.Membership.ClusterID, state.Membership.MasterHostID, request.HostID, "")
		offer, ok = state.Offers[digest]
	}
	// Expiry limits first redemption. A retry by the same host and public key returns
	// the same certificate because membership already exists after a lost reply,
	// blocking new offers and redemptions. A bound inventory must still match on every retry
	// so an empty or different request cannot turn the admission into an ordinary join.
	if err := pruneExpiredBondJoins(s, state); err != nil {
		return peerJoinResponse{}, err
	}
	bondJoinMu.Lock()
	retainedAdmissions, retainedErr := readBondJoinAdmissions(s)
	bondJoinMu.Unlock()
	if retainedErr != nil {
		return peerJoinResponse{}, retainedErr
	}
	for _, admission := range retainedAdmissions {
		if admission.HostID != request.HostID {
			continue
		}
		if admission.OfferDigest == digest && (len(request.RetainedBonds) == 0 || request.BondJoinSource != admission.SourceClusterID || !reflect.DeepEqual(request.RetainedBonds, admission.Bonds)) {
			return peerJoinResponse{}, errors.New("retained join request changed")
		}
		if admission.OfferDigest != digest && offer.RecoveryAdmission != admission.OfferDigest && admission.CertificatePEM == "" {
			return peerJoinResponse{}, errors.New("another retained join preparation is pending")
		}
	}
	issued := offer.CertificatePEM != ""
	if !ok || offer.Digest != digest || offer.ClusterID != state.Membership.ClusterID || offer.Master != state.Membership.MasterHostID || offer.HostID != request.HostID || (offer.CSRHash != "" && offer.CSRHash != csrHash) || (!issued && time.Now().After(offer.Expires)) {
		return peerJoinResponse{}, errors.New("invalid or expired offer")
	}
	csr, err := parsePeerCSR(request.CSRPEM, request.HostID)
	if err != nil {
		return peerJoinResponse{}, err
	}
	if offer.RecoveryAdmission != "" {
		bondJoinMu.Lock()
		admissions, joinErr := readBondJoinAdmissions(s)
		bondJoinMu.Unlock()
		if joinErr != nil {
			return peerJoinResponse{}, joinErr
		}
		for _, admission := range admissions {
			if admission.OfferDigest != offer.RecoveryAdmission {
				continue
			}
			if admission.CSRHash != csrHash || admission.HostID != request.HostID || admission.SourceClusterID != request.BondJoinSource || admission.DestinationClusterID != state.Membership.ClusterID || !reflect.DeepEqual(admission.Bonds, request.RetainedBonds) {
				return peerJoinResponse{}, errors.New("retained join recovery changed")
			}
			hash, hashErr := certificateHash(admission.CertificatePEM)
			member, ok := clusterMemberByID(state.Membership, request.HostID)
			if hashErr != nil || !ok || member.Status != "ready" || member.CertificateSHA256 != hash {
				return peerJoinResponse{}, errors.New("retained join certificate is unavailable")
			}
			offer.CertificatePEM, offer.CSRHash = admission.CertificatePEM, csrHash
			state.Offers[digest] = offer
			if err := saveClusterPeer(s, state); err != nil {
				return peerJoinResponse{}, err
			}
			return peerJoinResponse{CertificatePEM: admission.CertificatePEM, Membership: state.Membership}, nil
		}
		return peerJoinResponse{}, errors.New("retained join recovery is unavailable")
	}
	if offer.CertificatePEM != "" {
		hash, hashErr := certificateHash(offer.CertificatePEM)
		if hashErr != nil {
			return peerJoinResponse{}, hashErr
		}
		for _, member := range state.Membership.Members {
			if member.HostID == request.HostID && member.CertificateSHA256 == hash && member.Status == "ready" {
				return peerJoinResponse{CertificatePEM: offer.CertificatePEM, Membership: state.Membership}, nil
			}
		}
		return peerJoinResponse{}, errors.New("issued membership is unavailable")
	}
	cert, err := signPeerCSR(state, csr)
	if err != nil {
		return peerJoinResponse{}, err
	}
	if len(request.RetainedBonds) != 0 {
		bondJoinMu.Lock()
		admissions, admissionErr := readBondJoinAdmissions(s)
		index := slices.IndexFunc(admissions, func(a bondJoinAdmission) bool { return a.OfferDigest == digest && a.CSRHash == csrHash })
		if admissionErr != nil || index < 0 {
			bondJoinMu.Unlock()
			return peerJoinResponse{}, errors.New("prepared bond join certificate is unavailable")
		}
		if admissions[index].CertificatePEM != "" {
			block, _ := pem.Decode([]byte(admissions[index].CertificatePEM))
			if block == nil {
				bondJoinMu.Unlock()
				return peerJoinResponse{}, errors.New("prepared certificate is invalid")
			}
			parsed, parseErr := x509.ParseCertificate(block.Bytes)
			var certKey, csrKey []byte
			if parseErr == nil {
				certKey, parseErr = x509.MarshalPKIXPublicKey(parsed.PublicKey)
			}
			if parseErr == nil {
				csrKey, parseErr = x509.MarshalPKIXPublicKey(csr.PublicKey)
			}
			if parseErr != nil || parsed.Subject.CommonName != request.HostID || !bytes.Equal(certKey, csrKey) {
				bondJoinMu.Unlock()
				return peerJoinResponse{}, errors.New("prepared certificate does not match the join key")
			}
			cert = admissions[index].CertificatePEM
		} else {
			admissions[index].CertificatePEM = cert
			if admissionErr = saveBondJoinAdmissions(s, admissions); admissionErr != nil {
				bondJoinMu.Unlock()
				return peerJoinResponse{}, admissionErr
			}
		}
		bondJoinMu.Unlock()
	}
	hash, err := certificateHash(cert)
	if err != nil {
		return peerJoinResponse{}, err
	}
	replace := -1
	for i, member := range state.Membership.Members {
		if member.HostID == request.HostID && member.Status != "ejected" {
			return peerJoinResponse{}, errors.New("host is already a cluster member")
		}
		if member.HostID == request.HostID {
			// Eject commits membership before retiring network bindings. Do not let
			// a rejoin make the old bridge usable in that interval.
			networks, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedNetworks()
			if err != nil {
				return peerJoinResponse{}, err
			}
			for _, n := range networks {
				if !n.Tombstone && n.ClusterID == state.Membership.ClusterID && n.Kind == "shared" && protocol.LocalBridge(n, request.HostID) != "" {
					return peerJoinResponse{}, fmt.Errorf("the previous eject is still clearing shared network %s; try joining again shortly", n.Name)
				}
			}
			replace = i
		}
	}
	if err := RefusePendingBondReservations(s); err != nil {
		return peerJoinResponse{}, err
	}
	if err := RefuseActiveBondNetworkParents(s); err != nil {
		return peerJoinResponse{}, err
	}
	if len(request.RetainedBonds) != 0 {
		if request.bondJoinGeneration == 0 || state.AuthorityGeneration != request.bondJoinGeneration || state.AuthorityDigest != request.bondJoinDigest {
			return peerJoinResponse{}, errors.New("bond join replication changed before membership")
		}
		bondJoinMu.Lock()
		admissions, joinErr := readBondJoinAdmissions(s)
		bondJoinMu.Unlock()
		matched := false
		for _, admission := range admissions {
			matched = matched || admission.OfferDigest == digest && admission.CSRHash == csrHash && admission.HostID == request.HostID && admission.MembershipGeneration == state.Membership.Generation && reflect.DeepEqual(admission.Bonds, request.RetainedBonds)
		}
		if joinErr != nil || !matched {
			return peerJoinResponse{}, errors.New("bond join admission changed before membership")
		}
		for _, peer := range state.Membership.Members {
			if peer.HostID != s.State.HostID && clusterMemberAcknowledges(peer) && !clusterReplicaPostAckMatches(s, peer.HostID, request.bondJoinGeneration, request.bondJoinDigest) {
				return peerJoinResponse{}, errors.New("bond join acknowledgement changed")
			}
		}
		current, joinErr := ClusterBondAuthority(s)
		if joinErr != nil {
			return peerJoinResponse{}, joinErr
		}
		for _, old := range request.RetainedBonds {
			for _, existing := range current {
				if old.Bond.ID == existing.Bond.ID || old.OperationID == existing.OperationID {
					return peerJoinResponse{}, errors.New("retained bond now conflicts with destination")
				}
			}
		}
		state.PendingBondJoin = &pendingBondJoin{OfferDigest: digest}
	}
	state.Membership.Generation++
	// A previous-release joiner abandons a membership that still holds this removed flag.
	state.Membership.SnapshotVolumeGrowth = false
	if state.Membership.StorageLease != nil {
		state.Membership.StorageLease.PreparedGeneration = 0
	}
	for i := range state.Membership.Members {
		state.Membership.Members[i].Generation = state.Membership.Generation
	}
	hostLeaseID, idErr := nextClusterSanlockHostID(&state.Membership)
	if idErr != nil {
		return peerJoinResponse{}, idErr
	}
	member := protocol.ClusterMember{HostID: request.HostID, Hostname: request.Hostname, SanlockHostID: hostLeaseID, CertificateSHA256: hash, Generation: state.Membership.Generation, Status: "ready", ObservedAt: time.Now().UTC()}
	if replace >= 0 {
		state.Membership.Members[replace] = member
	} else {
		state.Membership.Members = append(state.Membership.Members, member)
	}
	// Retain this exact certificate, and the CSR an invitation bound here, for a retry
	// after a lost response. It cannot admit a different member or public key, and the
	// private record still expires.
	offer.CertificatePEM, offer.CSRHash = cert, csrHash
	state.Offers[digest] = offer
	if err = saveClusterPeer(s, state); err != nil {
		return peerJoinResponse{}, err
	}
	return peerJoinResponse{CertificatePEM: cert, Membership: state.Membership}, nil
}

func nextClusterSanlockHostID(membership *protocol.ClusterMembership) (uint64, error) {
	used := make(map[uint64]bool, len(membership.Members))
	for _, member := range membership.Members {
		if member.SanlockHostID != 0 {
			used[member.SanlockHostID] = true
		}
	}
	for id := max(membership.NextSanlockHostID, 1); id <= protocol.ClusterSanlockMaxHostID; id++ {
		if !used[id] {
			membership.NextSanlockHostID = id + 1
			return id, nil
		}
	}
	return 0, errors.New("this cluster has no available sanlock host IDs")
}

// JoinClusterPeer joins the master named by the offer. masterURL and clusterCAPEM are supplied
// separately by the local authenticated handoff and must exactly match the pinned offer.
func ClusterJoinCSR(s *Store) (string, error) {
	if s.State.HostID == "" {
		return "", errors.New("host identity is unavailable")
	}
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil {
		return "", err
	}
	if state.PendingCSRPEM == "" {
		state.PendingKeyPEM, state.PendingCSRPEM, err = peerKeyCSR(s.State.HostID)
		if err != nil {
			return "", err
		}
		if err = saveClusterPeer(s, state); err != nil {
			return "", err
		}
	}
	return state.PendingCSRPEM, nil
}

// ClusterPeerClient returns an mTLS client for the current member. It pins the cluster
// CA and the durable master host identity, rather than trusting the endpoint name.
func ClusterPeerClient(s *Store, masterURL string) (*http.Client, error) {
	return clusterPeerClient(s, masterURL, "")
}

// ClusterMemberPeerClient opens a master-to-member mTLS connection. The endpoint is
// accepted only when it is the current ready member's advertised peer origin, and
// the server certificate is pinned to that exact membership record. It is for the
// few Core-master workflows which must contact a survivor directly; members must
// continue to use ClusterPeerClient when contacting their master.
func ClusterMemberPeerClient(s *Store, memberURL, memberHostID string) (*http.Client, error) {
	return clusterPeerClient(s, memberURL, memberHostID)
}

// clusterPeerClientTimeout bounds a whole peer request. A caller whose request may legitimately
// take longer sets client.Timeout = 0 and bounds it with its request context instead.
var clusterPeerClientTimeout = 15 * time.Second

// clusterPeerIdentityError marks a peer that answered the handshake but failed the membership pin.
type clusterPeerIdentityError struct{ error }

type clusterHostLivenessPersistenceError struct{ error }

func (e *clusterHostLivenessPersistenceError) Unwrap() error { return e.error }

type clusterLivenessTransport struct {
	*http.Transport
	store *Store
	host  string
}

func (t *clusterLivenessTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := t.Transport.RoundTrip(request)
	if err != nil {
		return response, err
	}
	if err := clearClusterHostPoweredOff(t.store, t.host); err != nil {
		_ = response.Body.Close()
		return nil, &clusterHostLivenessPersistenceError{err}
	}
	return response, nil
}

func clusterMTLSClient(s *Store, state clusterPeerState, expectedHost, expectedHash string) (*http.Client, error) {
	if state.CAPEM == "" || state.CertificatePEM == "" || state.KeyPEM == "" {
		return nil, errors.New("cluster peer identity is unavailable")
	}
	cert, err := tls.X509KeyPair([]byte(state.CertificatePEM), []byte(state.KeyPEM))
	if err != nil {
		return nil, errors.New("cluster peer identity is invalid")
	}
	leaf := cert.Leaf
	if leaf == nil {
		leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil, errors.New("cluster peer identity is invalid")
		}
	}
	if now := time.Now(); now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, errors.New("local cluster peer certificate is outside its validity period")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(state.CAPEM)) {
		return nil, errors.New("invalid cluster CA")
	}
	config := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, InsecureSkipVerify: true, VerifyConnection: func(c tls.ConnectionState) error {
		if err := verifyClusterPeer(c, roots, expectedHost, expectedHash); err != nil {
			return clusterPeerIdentityError{err}
		}
		return nil
	}}
	return &http.Client{Timeout: clusterPeerClientTimeout, Transport: &clusterLivenessTransport{Transport: &http.Transport{TLSClientConfig: config}, store: s, host: expectedHost}, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("peer redirects refused") }}, nil
}

func clusterPeerClient(s *Store, endpoint, memberHostID string) (*http.Client, error) {
	u, err := peerOrigin(endpoint)
	if err != nil {
		return nil, err
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil {
		return nil, err
	}
	if err = state.Membership.Valid(); err != nil {
		return nil, errors.New("cluster peer identity is unavailable")
	}
	expectedHost, expectedHash := state.Membership.MasterHostID, ""
	if memberHostID != "" {
		if s.State.HostID != state.Membership.MasterHostID {
			return nil, errors.New("only the cluster master can contact a member peer")
		}
		expectedHost = memberHostID
		memberFound := false
		for _, member := range state.Membership.Members {
			if member.HostID == memberHostID {
				memberFound = member.Status == "ready" && member.PeerOrigin != ""
				expectedHash = member.CertificateSHA256
				memberOrigin, originErr := peerOrigin(member.PeerOrigin)
				if originErr != nil || memberOrigin.String() != u.String() {
					memberFound = false
				}
				break
			}
		}
		if !memberFound {
			return nil, errors.New("member peer is not a current ready membership origin")
		}
	}
	return clusterMTLSClient(s, state, expectedHost, expectedHash)
}

// AdvertiseClusterPeerOrigin records a member's validated peer listener on its master.
// It is authenticated by the member certificate; Controller input cannot name a member.
func AdvertiseClusterPeerOrigin(ctx context.Context, s *Store, origin string) error {
	if _, err := peerOrigin(origin); err != nil {
		return err
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	if err == nil {
		state.PendingPeerOrigin = origin
		err = saveClusterPeer(s, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		return err
	}
	if err = postClusterAdvertise(ctx, s, map[string]any{"origin": origin}); err != nil {
		return err
	}
	clusterPeerMu.Lock()
	state, err = loadClusterPeer(s)
	if err == nil {
		state.PendingPeerOrigin = ""
		for i := range state.Membership.Members {
			if state.Membership.Members[i].HostID == s.State.HostID {
				state.Membership.Members[i].PeerOrigin = origin
				break
			}
		}
		err = saveClusterPeer(s, state)
	}
	clusterPeerMu.Unlock()
	return nil
}

// postClusterAdvertise sends one member-to-master advertisement over the cluster's own mTLS.
// clusterAdvertiseLimit bounds an advertise body; a full progress report fits it.
const clusterAdvertiseLimit = 32 << 10

func postClusterAdvertise(ctx context.Context, s *Store, body map[string]any) error {
	master, err := ClusterMasterURL(s)
	if err != nil {
		return err
	}
	c, err := ClusterPeerClient(s, master)
	if err != nil {
		return err
	}
	defer c.CloseIdleConnections()
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(master, "/")+"/api/v1/cluster/advertise", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return errors.New("cluster master rejected peer advertisement")
	}
	return nil
}

func RetryClusterPeerOrigin(ctx context.Context, s *Store) error {
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	origin := state.PendingPeerOrigin
	clusterPeerMu.Unlock()
	if err != nil || origin == "" {
		return err
	}
	if own, ownErr := ownPeerOrigin(); ownErr == nil {
		if pending, parseErr := peerOrigin(origin); parseErr == nil && peerOriginShouldFollowOwn(pending, own) {
			origin = own.String()
		}
	}
	return AdvertiseClusterPeerOrigin(ctx, s, origin)
}

func peerOriginShouldFollowOwn(recorded, own *url.URL) bool {
	if recorded == nil {
		return true
	}
	if host, _, err := net.SplitHostPort(ClusterPeerListen); err == nil {
		if ip := net.ParseIP(host); host != "" && (ip == nil || !ip.IsUnspecified()) {
			return true
		}
	}
	ip := net.ParseIP(recorded.Hostname())
	if ip == nil || ip.IsLoopback() {
		return false
	}
	return recorded.Port() == own.Port()
}

// SyncClusterPeerOrigin keeps this host's recorded cluster peer origin aligned with its live
// peer listener address after IP changes (management-network apply, rollback, or DHCP renewal).
// On the master, saving the updated origin lets authority replication propagate it to members;
// on a member, it re-advertises the new origin to the master over mTLS.
func SyncClusterPeerOrigin(ctx context.Context, s *Store) error {
	own, err := ownPeerOrigin()
	if err != nil {
		return nil
	}
	want := own.String()
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	if err != nil || state.Membership.Valid() != nil || state.PendingPeerOrigin != "" {
		clusterPeerMu.Unlock()
		return nil
	}
	if state.Membership.MasterHostID == s.State.HostID {
		defer clusterPeerMu.Unlock()
		if clusterAuthorityWritable(state) != nil {
			return nil
		}
		for i := range state.Membership.Members {
			if state.Membership.Members[i].HostID != s.State.HostID {
				continue
			}
			recorded, _ := peerOrigin(cmp.Or(state.Membership.Members[i].PeerOrigin, state.MasterURL))
			// Leave an unrecorded master origin empty until the first join invitation fixes it
			// (honoring any explicit master_url or falling back to ownPeerOrigin).
			if recorded == nil || !peerOriginShouldFollowOwn(recorded, own) || (state.Membership.Members[i].PeerOrigin == want && state.MasterURL == want) {
				return nil
			}
			state.Membership.Members[i].PeerOrigin = want
			state.MasterURL = want
			return saveClusterPeer(s, state)
		}
		return nil
	}
	advertise := false
	for _, member := range state.Membership.Members {
		if member.HostID != s.State.HostID {
			continue
		}
		recorded, _ := peerOrigin(member.PeerOrigin)
		advertise = peerOriginShouldFollowOwn(recorded, own) && member.PeerOrigin != want
		break
	}
	clusterPeerMu.Unlock()
	if !advertise {
		return nil
	}
	return AdvertiseClusterPeerOrigin(ctx, s, want)
}

// Liveness epochs serialize a power-off proof with every authenticated observation.
// clusterVMMu guards both maps and the durable powered-off record.
var clusterHostLiveness = map[string]map[string]uint64{}
var clusterHostOffInvalidations = map[string]map[string]bool{}

func observeClusterHostLivenessLocked(s *Store, host string) {
	if clusterHostLiveness[s.dir] == nil {
		clusterHostLiveness[s.dir] = map[string]uint64{}
		clusterHostOffInvalidations[s.dir] = map[string]bool{}
	}
	clusterHostLiveness[s.dir][host]++
	clusterHostOffInvalidations[s.dir][host] = true
}

func clusterHostPoweredOffInvalidatedLocked(s *Store, host string) bool {
	return clusterHostOffInvalidations[s.dir][host]
}

func acceptClusterHostsPoweredOffLocked(s *Store, hosts []string) {
	for _, host := range hosts {
		delete(clusterHostOffInvalidations[s.dir], host)
	}
}

func clusterHostLivenessEpochs(s *Store, hosts []string) map[string]uint64 {
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	epochs := make(map[string]uint64, len(hosts))
	for _, host := range hosts {
		epochs[host] = clusterHostLiveness[s.dir][host]
	}
	return epochs
}

func clusterHostLivenessEpochsUnchangedLocked(s *Store, hosts []string, epochs map[string]uint64) bool {
	for _, host := range hosts {
		if epoch, ok := epochs[host]; !ok || clusterHostLiveness[s.dir][host] != epoch {
			return false
		}
	}
	return true
}

func observeAuthenticatedClusterRequest(s *Store, r *http.Request) error {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		return nil // the one-time join also serves unauthenticated requests.
	}
	leaf := r.TLS.PeerCertificates[0]
	hash := fmt.Sprintf("%x", sha256.Sum256(leaf.Raw))
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil {
		return err
	}
	if member, ok := clusterMemberByID(state.Membership, leaf.Subject.CommonName); ok && member.CertificateSHA256 == hash {
		return clearClusterHostPoweredOff(s, member.HostID)
	}
	return nil
}

// AuthenticateClusterPeer proves that this TLS request came from a current ready
// member. Resource handlers must call it before reading an opaque offer or credential.
func AuthenticateClusterPeer(s *Store, r *http.Request) (protocol.ClusterMember, error) {
	member, err := authenticateClusterPeer(s, r)
	if err == nil {
		// A host that answers is running: a powered-off confirmation no longer covers it.
		err = clearClusterHostPoweredOff(s, member.HostID)
	}
	return member, err
}

func authenticateClusterPeer(s *Store, r *http.Request) (protocol.ClusterMember, error) {
	if r == nil || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		return protocol.ClusterMember{}, errors.New("cluster peer client certificate is required")
	}
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil {
		return protocol.ClusterMember{}, err
	}
	if state.CAKeyPEM == "" || state.Membership.Valid() != nil || state.Membership.MasterHostID != s.State.HostID {
		return protocol.ClusterMember{}, errors.New("this Core is not the cluster master")
	}
	leaf := r.TLS.PeerCertificates[0]
	hash := fmt.Sprintf("%x", sha256.Sum256(leaf.Raw))
	for _, member := range state.Membership.Members {
		if member.HostID == leaf.Subject.CommonName && member.CertificateSHA256 == hash && member.Status == "ready" {
			return member, nil
		}
	}
	return protocol.ClusterMember{}, errors.New("cluster peer is not an admitted member")
}

// AuthenticateClusterMaster admits the current certificate-pinned master to the
// narrow member-serving paths. It must not be used by master-owned handlers:
// those continue to admit only current ready members through AuthenticateClusterPeer.
func AuthenticateClusterMaster(s *Store, r *http.Request) (protocol.ClusterMember, error) {
	member, err := authenticateClusterMaster(s, r)
	if err == nil {
		err = clearClusterHostPoweredOff(s, member.HostID)
	}
	return member, err
}

func authenticateClusterMaster(s *Store, r *http.Request) (protocol.ClusterMember, error) {
	if r == nil || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		return protocol.ClusterMember{}, errors.New("cluster master certificate is required")
	}
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil {
		return protocol.ClusterMember{}, err
	}
	if state.Membership.Valid() != nil || state.Membership.MasterHostID == s.State.HostID {
		return protocol.ClusterMember{}, errors.New("this Core does not serve master peer requests")
	}
	leaf := r.TLS.PeerCertificates[0]
	hash := fmt.Sprintf("%x", sha256.Sum256(leaf.Raw))
	for _, member := range state.Membership.Members {
		if member.HostID == state.Membership.MasterHostID && member.HostID == leaf.Subject.CommonName && member.CertificateSHA256 == hash && member.Status == "ready" {
			return member, nil
		}
	}
	return protocol.ClusterMember{}, errors.New("cluster master is not the current admitted master")
}

func JoinClusterPeer(ctx context.Context, s *Store, masterURL, clusterCAPEM, offer string) error {
	u, err := peerOrigin(masterURL)
	if err != nil {
		return err
	}
	if s.State.HostID == "" {
		return errors.New("host identity is unavailable")
	}
	decoded, err := decodePeerOffer(offer)
	if err != nil {
		return err
	}
	if decoded.URL != u.String() || decoded.CAPEM != clusterCAPEM || decoded.ClusterID == "" || decoded.MasterHostID == "" || decoded.MemberHostID != s.State.HostID || decoded.CSRHash == "" {
		return errors.New("join offer does not match pinned master")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(clusterCAPEM)) {
		return errors.New("invalid cluster CA")
	}
	clusterPeerMu.Lock()
	if clusterJoinSources[s.dir] {
		clusterPeerMu.Unlock()
		return errors.New("a cluster join is already running on this host")
	}
	clusterJoinSources[s.dir] = true
	clusterJoinsInFlight++
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	defer func() {
		clusterPeerMu.Lock()
		clusterJoinsInFlight--
		delete(clusterJoinSources, s.dir)
		clusterPeerMu.Unlock()
	}()
	if err != nil {
		return err
	}
	if state.PendingKeyPEM == "" || state.PendingCSRPEM == "" {
		return errors.New("prepare member CSR before requesting a join offer")
	}
	key, csrPEM := state.PendingKeyPEM, state.PendingCSRPEM
	if fmt.Sprintf("%x", sha256.Sum256([]byte(csrPEM))) != decoded.CSRHash {
		return errors.New("join offer is bound to a different member key")
	}
	hostname, err := osHostname()
	if err != nil {
		return err
	}
	if !protocol.ValidClusterHostname(hostname) {
		return errors.New("invalid local hostname")
	}
	config := &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, VerifyConnection: func(c tls.ConnectionState) error { return verifyMaster(c, roots, decoded.MasterHostID) }}
	c := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: config}, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("peer redirects refused") }}
	defer c.CloseIdleConnections()
	// Freeze source bond mutations durably before taking the native inventory.
	clusterPeerMu.Lock()
	currentSource, sourceErr := loadClusterPeer(s)
	if sourceErr != nil {
		clusterPeerMu.Unlock()
		return sourceErr
	}
	offerHash := fmt.Sprintf("%x", sha256.Sum256([]byte(decoded.Token)))
	sourceSafeToAbandon := currentSource.SourceBondJoin == nil
	var sourceCluster string
	if currentSource.SourceBondJoin == nil {
		if err := verifySourcePrivateRetirement(s, vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))); err != nil {
			clusterPeerMu.Unlock()
			return errors.New("source private network authority prevents joining")
		}
		sourceCluster = currentSource.Membership.ClusterID
		if sourceCluster == "" {
			sourceCluster = s.State.ClusterID
		}
		currentSource.SourceBondJoin = &sourceBondJoin{OfferHash: offerHash, SourceClusterID: sourceCluster, DestinationClusterID: decoded.ClusterID, BoundAdmission: offerDigest(decoded.Token, decoded.ClusterID, decoded.MasterHostID, s.State.HostID, decoded.CSRHash), UnboundAdmission: offerDigest(decoded.Token, decoded.ClusterID, decoded.MasterHostID, s.State.HostID, ""), CSRHash: decoded.CSRHash}
		sourceErr = saveClusterPeer(s, currentSource)
	} else if currentSource.SourceBondJoin.DestinationClusterID != decoded.ClusterID || currentSource.SourceBondJoin.SourceClusterID != s.State.ClusterID {
		sourceErr = errors.New("another retained bond join is pending")
	} else if currentSource.SourceBondJoin.OfferHash != offerHash {
		if err := verifyRetainedJoinRecoveryOffer(decoded, currentSource.SourceBondJoin); err != nil {
			clusterPeerMu.Unlock()
			return err
		}
		currentSource.SourceBondJoin.OfferHash = offerHash
		if len(decoded.RecoveryRefusedAdmissions) != 0 {
			sourceSafeToAbandon = true
			currentSource.SourceBondJoin.BoundAdmission = offerDigest(decoded.Token, decoded.ClusterID, decoded.MasterHostID, s.State.HostID, decoded.CSRHash)
			currentSource.SourceBondJoin.UnboundAdmission = offerDigest(decoded.Token, decoded.ClusterID, decoded.MasterHostID, s.State.HostID, "")
		}
		sourceErr = saveClusterPeer(s, currentSource)
	}
	clusterPeerMu.Unlock()
	if sourceErr != nil {
		return sourceErr
	}
	sourceCluster = currentSource.SourceBondJoin.SourceClusterID
	joinRequestSent := false
	joinRefused := false
	var retained []protocol.BondRegistration
	defer func() {
		// Only a join that handed bonds over must outlive an answer that never came: with
		// none, nothing was adopted, and the fence would only refuse every later invitation.
		if !joinRefused && (!sourceSafeToAbandon || joinRequestSent && len(retained) != 0) {
			return
		}
		clusterPeerMu.Lock()
		defer clusterPeerMu.Unlock()
		latest, err := loadClusterPeer(s)
		if err == nil && latest.SourceBondJoin != nil && latest.SourceBondJoin.OfferHash == offerHash && latest.PendingRehome == nil && (latest.Membership.ClusterID == sourceCluster || latest.Membership.ClusterID == "") {
			latest.SourceBondJoin = nil
			_ = saveClusterPeer(s, latest)
		}
	}()
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	if err := os.MkdirAll(filepath.Join(s.dir, vmhost.JournalDir), 0700); err != nil {
		return err
	}
	retained, err = exportRetainedBondJoin(ctx, engine, currentSource.SourceBondJoin.SourceClusterID, s.State.HostID)
	if err != nil {
		return err
	}
	clusterPeerMu.Lock()
	currentSource, sourceErr = loadClusterPeer(s)
	if sourceErr == nil && currentSource.SourceBondJoin != nil && currentSource.SourceBondJoin.OfferHash == offerHash {
		if currentSource.SourceBondJoin.Bonds == nil {
			currentSource.SourceBondJoin.Bonds = retained
			sourceErr = saveClusterPeer(s, currentSource)
		} else {
			if len(currentSource.SourceBondJoin.Bonds) != len(retained) {
				sourceErr = errors.New("retained bond inventory changed")
			} else {
				for i := range retained {
					if !reflect.DeepEqual(currentSource.SourceBondJoin.Bonds[i].Bond, retained[i].Bond) || currentSource.SourceBondJoin.Bonds[i].OperationID != retained[i].OperationID {
						sourceErr = errors.New("retained bond inventory changed")
					}
				}
				retained = currentSource.SourceBondJoin.Bonds
			}
		}
	} else if sourceErr == nil {
		sourceErr = errors.New("source bond join fence changed")
	}
	clusterPeerMu.Unlock()
	if sourceErr != nil {
		return sourceErr
	}
	body, _ := json.Marshal(peerJoinRequest{Offer: decoded.Token, HostID: s.State.HostID, Hostname: hostname, CSRPEM: csrPEM, BondJoinSource: func() string {
		if len(retained) > 0 {
			return currentSource.SourceBondJoin.SourceClusterID
		}
		return ""
	}(), RetainedBonds: retained})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(masterURL, "/")+clusterJoinPath, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if checkHostPowerState(ctx) == nil {
		req.Header.Set("Nex-Host-Power", "2")
	}
	joinRequestSent = true
	var resp *http.Response
	for {
		resp, err = c.Do(req)
		if err != nil {
			return fmt.Errorf("cluster master connection failed: %w", err)
		}
		if resp.StatusCode == http.StatusOK {
			break
		}
		reason, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		resp.Body.Close()
		if resp.StatusCode == http.StatusAccepted {
			return errBondPermitPending
		}
		joinRefused = resp.StatusCode == http.StatusConflict && resp.Header.Get("X-Nex-Join-Refused") == "true"
		message := strings.TrimSpace(strings.ToValidUTF8(string(reason), ""))
		if resp.StatusCode == http.StatusConflict {
			var header string
			var reserve func(context.Context) error
			var required error
			switch message {
			case errJoinSwarmNetworksRequired.Error():
				header, reserve, required = swarmNetworksJoinHeader, reserveLocalAppSwarmNetworks, errJoinSwarmNetworksRequired
			}
			if reserve != nil {
				if resp.Header.Get(header) == "1" && req.Header.Get(header) == "" {
					// The pinned master challenged before preparing bond admission.
					// An older source fence may still refer to an earlier ambiguous send.
					joinRequestSent = false
				}
				if joinRefused || req.Header.Get(header) == "1" || reserve(ctx) != nil {
					return required
				}
				retry := req.Clone(ctx)
				retry.Body, err = req.GetBody()
				if err != nil {
					return err
				}
				retry.Header.Set(header, "1")
				req = retry
				joinRequestSent = true
				joinRefused = false
				continue
			}
		}
		if message != "" {
			return fmt.Errorf("cluster master rejected join (HTTP %d): %s", resp.StatusCode, message)
		}
		return fmt.Errorf("cluster master rejected join (HTTP %d)", resp.StatusCode)
	}
	defer resp.Body.Close()
	var joined peerJoinResponse
	if err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&joined); err != nil {
		return errors.New("invalid cluster master response")
	}
	if err = joined.Membership.Valid(); err != nil || joined.Membership.ClusterID != decoded.ClusterID || joined.Membership.MasterHostID != decoded.MasterHostID {
		return errors.New("invalid joined membership")
	}
	if err = verifyMemberCertificate(joined.CertificatePEM, key, roots, s.State.HostID); err != nil {
		return err
	}
	if appsHasSwarmNetworks(joined.Membership.Apps) && req.Header.Get(swarmNetworksJoinHeader) != "1" {
		return errJoinSwarmNetworksRequired
	}
	if err = requireReplicatedHostPowerState(s, joined.Membership); err != nil {
		return err
	}
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err = loadClusterPeer(s)
	if err != nil {
		return err
	}
	// A Core that is the master of its own cluster with no live other member may join another;
	// a master with live members, or a member of a different cluster, may not.
	solo := state.Membership.MasterHostID == s.State.HostID && !clusterHasLiveOtherMember(state.Membership, s.State.HostID)
	if state.Membership.ClusterID != "" && !solo && (state.Membership.ClusterID != joined.Membership.ClusterID || state.Membership.MasterHostID != joined.Membership.MasterHostID) {
		return errors.New("host already belongs to another cluster")
	}
	state.CAPEM, state.CertificatePEM, state.KeyPEM, state.Membership, state.MasterURL = clusterCAPEM, joined.CertificatePEM, key, joined.Membership, u.String()
	state.CAKeyPEM, state.Offers = "", map[string]clusterJoinOffer{}
	// A member leaves its authority counter empty; the old cluster's would be reported as
	// this host's in the new cluster.
	state.AuthorityGeneration, state.AuthorityDigest = 0, ""
	state.PendingKeyPEM, state.PendingCSRPEM = "", ""
	state.PendingRehome = &clusterRehome{ClusterID: joined.Membership.ClusterID, ClusterName: decoded.ClusterName, BondSourceClusterID: currentSource.SourceBondJoin.SourceClusterID, RetainedBonds: retained}
	if err = saveClusterPeer(s, state); err != nil {
		return err
	}
	clusterPeerMu.Unlock()
	err = ResumeClusterRehome(ctx, s)
	clusterPeerMu.Lock()
	return err
}

// ResumeClusterRehome completes a persisted Core-owned rehome after a crash or write
// failure. Call it during Core startup and after JoinClusterPeer; it retries until ctx ends.
func ResumeClusterRehome(ctx context.Context, s *Store) error {
	for {
		clusterPeerMu.Lock()
		state, err := loadClusterPeer(s)
		if err != nil {
			clusterPeerMu.Unlock()
			return err
		}
		pending := state.PendingRehome
		clusterPeerMu.Unlock()
		if pending == nil {
			return nil
		}
		// Cluster rehome clears the former cluster's VM ownership projection. A snapshot
		// intent is already a durable local fence before the master reservation is
		// acknowledged, so it must block both identity change and record retirement.
		if hasUnsettledSnapshot(s.State.Journal, "") {
			return errors.New("host has unresolved snapshot recovery; reconcile it before cluster rehome")
		}
		if len(pending.RetainedBonds) != 0 || pending.BondSourceClusterID != "" && pending.BondSourceClusterID != pending.ClusterID {
			target := append([]protocol.BondRegistration(nil), pending.RetainedBonds...)
			for i := range target {
				target[i] = destinationRetainedBond(target[i], pending.ClusterID)
			}
			if err := adoptRetainedBondJoin(ctx, vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)), pending.BondSourceClusterID, pending.ClusterID, s.State.HostID, target); err != nil {
				return err
			}
		}
		if err := archiveSourcePrivateAuthority(s, pending.BondSourceClusterID); err != nil {
			return err
		}
		if err := ArchiveTerminalBondNetworkParents(s, pending.BondSourceClusterID); err != nil {
			return err
		}
		if err := discardForeignBondAuthority(s, pending.ClusterID); err != nil {
			return err
		}
		s.State.ClusterID, s.State.ClusterName = pending.ClusterID, pending.ClusterName
		if err = s.Save(); err == nil {
			err = discardForeignClusterAuthority(s, pending.ClusterID)
		}
		if err == nil {
			// A joining host's former single-host owner projection belongs to the cluster it
			// just left. ClusterJoinPrecheck has already refused live managed VMs, so retaining
			// it could only later leak stale authority into a replica after promotion.
			clusterVMMu.Lock()
			vms, vmErr := loadClusterVMs(s)
			if vmErr == nil && (len(vms.VMs) != 0 || len(vms.Inventory) != 0) {
				vms.VMs, vms.Inventory = map[string]clusterVMRecord{}, map[string]clusterVMInventory{}
				vmErr = saveClusterVMs(s, vms)
			}
			clusterVMMu.Unlock()
			if vmErr != nil {
				err = errors.New("the previous cluster's VM ownership records could not be cleared")
			}
			if err == nil {
				err = eraseForeignBackupRepositories(ctx, s)
			}
			if err == nil {
				err = eraseForeignBackupCredentials(s)
			}
			if err == nil {
				if err = pullPeerBackupCredentials(ctx, s, state.MasterURL); err != nil {
					return err
				}
			}
			if err == nil {
				clusterPeerMu.Lock()
				state, err = loadClusterPeer(s)
				if err == nil && state.PendingRehome != nil && state.PendingRehome.ClusterID == pending.ClusterID && state.PendingRehome.ClusterName == pending.ClusterName {
					state.PendingRehome = nil
					state.SourceBondJoin = nil
					err = saveClusterPeer(s, state)
				}
				clusterPeerMu.Unlock()
				if err == nil {
					return nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// discardForeignClusterAuthority removes what only the cluster this host just left can use: its
// authority replica (including its sealed CA key), its rollout record and the process-local
// push observations. Left in place, the stored replica's generation would be compared with
// the new cluster's and refuse its replicas. It is idempotent, so a rehome retried after a
// crash repeats it.
func discardForeignClusterAuthority(s *Store, clusterID string) error {
	clusterReplicaMu.Lock()
	defer clusterReplicaMu.Unlock()
	clusterBackupPushSessionMu.Lock()
	defer clusterBackupPushSessionMu.Unlock()
	replica, err := loadClusterReplicaUnchecked(s)
	if err != nil {
		// Unreadable is not provably the new cluster's: it cannot be kept.
		replica = &clusterReplicaRecord{}
	}
	if replica != nil && replica.Replica.ClusterID != clusterID {
		if err = os.Remove(clusterReplicaFile(s)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return errors.New("the previous cluster's authority replica could not be removed")
		}
	}
	if err = os.Remove(clusterUpdatePath(s)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("the previous cluster's rollout record could not be removed")
	}
	delete(clusterReplicaAcks, s.dir)
	delete(clusterReplicaPostAcks, s.dir)
	delete(clusterReplicaRefusals, s.dir)
	delete(clusterReplicaMasterErrors, s.dir)
	delete(clusterReplicaPolls, s.dir)
	delete(clusterBackupPushSessions, s.dir)
	return nil
}

func peerOrigin(origin string) (*url.URL, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("cluster master must be an HTTPS origin")
	}
	u.Path = ""
	return u, nil
}
func offerDigest(token, cluster, master, host, csrHash string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(token+"\x00"+cluster+"\x00"+master+"\x00"+host+"\x00"+csrHash)))
}

const peerOfferSizeLimit = 8192

func encodePeerOffer(v peerOffer) (string, error) {
	bound := v
	if bound.CSRHash == "" {
		// Brokered invitations must still fit after the joining host binds its CSR.
		bound.CSRHash = strings.Repeat("0", sha256.Size*2)
	}
	b, err := json.Marshal(bound)
	if err != nil {
		return "", err
	}
	if base64.RawURLEncoding.EncodedLen(len(b)) > peerOfferSizeLimit {
		return "", errors.New("join offer exceeds the supported size limit")
	}
	b, err = json.Marshal(v)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func decodePeerOffer(offer string) (peerOffer, error) {
	var v peerOffer
	b, err := base64.RawURLEncoding.DecodeString(offer)
	if err != nil || len(b) > peerOfferSizeLimit || json.Unmarshal(b, &v) != nil || v.Token == "" {
		return v, errors.New("invalid join offer")
	}
	return v, nil
}

// ValidateClusterJoinOffer performs only bounded structural validation at the local API
// boundary. Redemption remains authenticated against the selected master in JoinClusterPeer.
func ValidateClusterJoinOffer(offer string) error {
	_, err := decodePeerOffer(offer)
	return err
}
func peerKeyCSR(host string) (string, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", err
	}
	request, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: host}}, key)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: request})), nil
}
func parsePeerCSR(data, host string) (*x509.CertificateRequest, error) {
	b, _ := pem.Decode([]byte(data))
	if b == nil || b.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("invalid member CSR")
	}
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil || csr.CheckSignature() != nil || csr.Subject.CommonName != host {
		return nil, errors.New("invalid member CSR")
	}
	return csr, nil
}
func signPeerCSR(state clusterPeerState, csr *x509.CertificateRequest) (string, error) {
	caBlock, _ := pem.Decode([]byte(state.CAPEM))
	keyBlock, _ := pem.Decode([]byte(state.CAKeyPEM))
	if caBlock == nil || keyBlock == nil {
		return "", errors.New("invalid cluster CA")
	}
	ca, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		return "", err
	}
	key, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return "", err
	}
	signer, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return "", errors.New("invalid cluster CA key")
	}
	now := time.Now().UTC()
	cert := &x509.Certificate{SerialNumber: serial(), Subject: csr.Subject, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(2, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, ca, csr.PublicKey, signer)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}
func verifyMaster(c tls.ConnectionState, roots *x509.CertPool, host string) error {
	return verifyClusterPeer(c, roots, host, "")
}

func verifyClusterPeer(c tls.ConnectionState, roots *x509.CertPool, host, certificateSHA256 string) error {
	if len(c.PeerCertificates) == 0 {
		return errors.New("cluster peer did not present a certificate")
	}
	leaf := c.PeerCertificates[0]
	if leaf.Subject.CommonName != host {
		return errors.New("cluster peer identity does not match membership")
	}
	if certificateSHA256 != "" && fmt.Sprintf("%x", sha256.Sum256(leaf.Raw)) != certificateSHA256 {
		return errors.New("cluster peer certificate does not match membership")
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates(c.PeerCertificates[1:]), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err
}
func verifyMemberCertificate(certPEM, keyPEM string, roots *x509.CertPool, host string) error {
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return errors.New("cluster master returned a certificate for another key")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.Subject.CommonName != host {
		return errors.New("cluster master returned a certificate for another host")
	}
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	return err
}
func intermediates(certs []*x509.Certificate) *x509.CertPool {
	cluster := x509.NewCertPool()
	for _, cert := range certs {
		cluster.AddCert(cert)
	}
	return cluster
}
