// SPDX-License-Identifier: AGPL-3.0-only
package agent

// The member authority replica is the cluster master's signed, read-only copy of its own
// durable cluster authority on every ready member. It exists so a cluster survives the permanent
// loss of its master: a promotion reads it, and nothing else does. It is never an
// independent authority, never health evidence and never a Controller record.
//
// Signing key: the cluster CA private key (cluster/peer.json CAKeyPEM), ECDSA P-256 over
// SHA-256 of the replica's canonical JSON minus its own signature. Every member already
// holds the cluster CA certificate it pinned at join, and it is the same root that admits
// every peer certificate, so a member can verify a replica offline, indefinitely, after
// the master that signed it is gone. No second PKI is introduced.

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/url"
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

const clusterReplicaPath = "/api/v1/cluster/replica"
const clusterBackupPagePath = "/api/v1/cluster/replica/backup-page"
const clusterReplicaFileName = "cluster/replica.json"
const clusterReplicaCheck = "cluster-authority-replica"

// clusterReplicaRecord is the member's stored file. It keeps the replica exactly as received
// together with the member's own observation of when it arrived, so freshness survives a
// restart instead of restarting from an empty memory map.
type clusterReplicaRecord struct {
	AppFilesSealed map[string]uint64                `json:"app_files_sealed,omitempty"`
	Replica        protocol.ClusterAuthorityReplica `json:"replica"`
	Digest         string                           `json:"digest"`
	ReceivedAt     time.Time                        `json:"received_at"`
	Verified       bool                             `json:"verified"`
}

// Everything below the mutex is a process-local observation, in the manner of member
// access: acknowledgements a master collected, the last refusal a member
// reported and the last time its master spoke to it about the replica. None of it is
// durable, none of it is authority, and a restart starts it honestly empty.
var clusterReplicaMu sync.Mutex
var clusterReplicaAcks = map[string]map[string]protocol.ClusterReplicaStatus{}     // dir -> member -> last POST ack or push failure
var clusterReplicaPostAcks = map[string]map[string]protocol.ClusterReplicaStatus{} // dir -> member -> last successful POST ack
var clusterReplicaRefusals = map[string]protocol.ClusterReplicaStatus{}            // dir -> member's last refusal
var clusterReplicaMasterErrors = map[string]protocol.ClusterReplicaStatus{}        // dir -> master's last local push-preparation failure
var clusterReplicaPolls = map[string]time.Time{}                                   // dir -> master last confirmed
var clusterReplicaPushing = map[string]bool{}                                      // dir -> single flight

// clusterReplicaUnreachableGrace is how long a member's pushes may go unanswered before the master
// records it behind (ReplicaAckExcluded), so one powered-off member cannot stall the cluster.
const clusterReplicaUnreachableGrace = 3 * time.Minute

// clusterBackupPushBudget is the least time one member gets for a page-backed replica push.
const clusterBackupPushBudget = 2 * time.Minute

var errClusterAuthorityReplicaBusy = errors.New("cluster authority replica push already in progress")
var errClusterAuthorityChangedDuringPush = errors.New("cluster authority changed during its replica push; retry it")

// ClearClusterReplicaStateForTest drops the process-local replica observations for one store.
func ClearClusterReplicaStateForTest(s *Store) {
	clusterReplicaMu.Lock()
	defer clusterReplicaMu.Unlock()
	delete(clusterReplicaAcks, s.dir)
	delete(clusterReplicaPostAcks, s.dir)
	delete(clusterReplicaRefusals, s.dir)
	delete(clusterReplicaMasterErrors, s.dir)
	delete(clusterReplicaPolls, s.dir)
}

// ClearClusterReplicaPostAcksForTest drops only the in-memory POST acknowledgements for one
// master store, simulating a process restart while members may still hold replicas.
func ClearClusterReplicaPostAcksForTest(s *Store) {
	clusterReplicaMu.Lock()
	defer clusterReplicaMu.Unlock()
	delete(clusterReplicaPostAcks, s.dir)
}

func clusterReplicaFile(s *Store) string { return filepath.Join(s.dir, clusterReplicaFileName) }

func loadClusterReplica(s *Store) (*clusterReplicaRecord, error) {
	record, err := loadClusterReplicaUnchecked(s)
	if err != nil || record == nil {
		return record, err
	}
	if record.Replica.BackupManifest != nil {
		if err := verifyClusterBackupAuthorityPages(s, record.Replica.BackupManifest); err != nil {
			return nil, err
		}
	}
	return record, nil
}

func loadClusterReplicaUnchecked(s *Store) (*clusterReplicaRecord, error) {
	b, err := os.ReadFile(clusterReplicaFile(s))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(b) > protocol.ClusterReplicaLimit {
		return nil, errors.New("stored cluster authority replica is too large")
	}
	var record clusterReplicaRecord
	if json.Unmarshal(b, &record) != nil {
		return nil, errors.New("stored cluster authority replica is invalid")
	}
	return &record, nil
}

// saveClusterReplica writes the member's copy atomically at 0600 in the already-0700 state
// directory. An interrupted write leaves the previous replica intact.
func saveClusterReplica(s *Store, record clusterReplicaRecord) error {
	b, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if len(b) > protocol.ClusterReplicaLimit {
		return errors.New("cluster authority replica is too large to store")
	}
	return vmhost.AtomicWrite(clusterReplicaFile(s), b, 0600)
}

func clusterReplicaStorageProjection(storage []protocol.StorageRegistration) []protocol.StorageRegistration {
	out := []protocol.StorageRegistration{}
	for _, entry := range storage {
		if entry.Tombstone || !protocol.IsClusterSharedStorage(entry) {
			continue
		}
		entry.MemberAccess, entry.CredentialReceipt = nil, ""
		out = append(out, entry)
	}
	slices.SortFunc(out, func(a, b protocol.StorageRegistration) int { return strings.Compare(a.ID, b.ID) })
	return out
}

func clusterReplicaNetworks(s *Store) ([]protocol.NetworkRegistration, error) {
	networks, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedNetworks()
	if err != nil {
		return nil, err
	}
	out := []protocol.NetworkRegistration{}
	for _, entry := range networks {
		if entry.Tombstone || !protocol.IsClusterSharedNetwork(entry) {
			continue
		}
		entry.MemberAccess = nil
		out = append(out, entry)
	}
	slices.SortFunc(out, func(a, b protocol.NetworkRegistration) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

// clusterReplicaVMs is the cluster/vms.json owner projection: ownership, epochs, specs and
// pending updates. The per-member published inventory snapshots in the same file are
// observations, not authority, and are deliberately not replicated; a promoted master
// re-collects fresh ones.
func clusterReplicaVMs(s *Store) (json.RawMessage, error) {
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(state.VMs)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(b), nil
}

var beforeClusterReplicaStorageLock atomic.Pointer[func()]

// Storage and initialization markers form one snapshot. Removing a completed
// marker from a newer journal beside an older storage list would let a survivor
// lose the new repository, so settlement and both reads share clusterStorageMu.
func clusterReplicaStorageAuthority(s *Store) ([]protocol.StorageRegistration, []protocol.ClusterResourceMutation, error) {
	if hook := beforeClusterReplicaStorageLock.Load(); hook != nil {
		(*hook)()
	}
	clusterStorageMu.Lock()
	defer clusterStorageMu.Unlock()
	state, err := loadClusterStorage(s)
	if err != nil {
		return nil, nil, err
	}
	storage, err := clusterPeerStorageList(s)
	if err != nil {
		return nil, nil, err
	}
	changed, err := settleClusterStorageInitializations(s, &state, storage)
	if err != nil {
		return nil, nil, err
	}
	if changed {
		if err := saveClusterStorage(s, state); err != nil {
			return nil, nil, err
		}
	}
	mutations, err := clusterResourceMutationsFromStorage(state)
	return clusterReplicaStorageProjection(storage), mutations, err
}

func settleClusterStorageInitializations(s *Store, state *clusterStorageState, storage []protocol.StorageRegistration) (bool, error) {
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	changed := false
	for key, operation := range state.Mutations {
		if key != clusterResourceMutationKey(protocol.ClusterResourceStorageInitialization, operation) {
			continue
		}
		id, settled, err := engine.SettledStorageInitialization(operation, s.State.ClusterID, s.State.HostID)
		if err != nil {
			return false, err
		}
		if !settled || (id != "" && !slices.ContainsFunc(storage, func(entry protocol.StorageRegistration) bool { return entry.ID == id })) {
			continue
		}
		delete(state.Mutations, key)
		changed = true
	}
	return changed, nil
}

func unresolvedStorageInitializationRefusal(mutations []protocol.ClusterResourceMutation) error {
	for _, mutation := range mutations {
		if mutation.Resource == protocol.ClusterResourceStorageInitialization {
			return errors.New("storage initialization " + mutation.OperationID + " is unresolved on the original cluster master; reconnect that Core and finish or safely abandon it before changing the master, then wait for a fresh authority replica")
		}
	}
	return nil
}

func clusterResourceMutationsFromStorage(state clusterStorageState) ([]protocol.ClusterResourceMutation, error) {
	out := make([]protocol.ClusterResourceMutation, 0)
	for key, operationID := range state.Mutations {
		if !strings.HasPrefix(key, clusterResourceMutationPrefix) {
			continue
		}
		parts := strings.Split(strings.TrimPrefix(key, clusterResourceMutationPrefix), "/")
		if len(parts) != 2 {
			return nil, errors.New("cluster resource mutation key is invalid")
		}
		mutation := protocol.ClusterResourceMutation{Resource: parts[0], ResourceID: parts[1], OperationID: operationID}
		if mutation.Valid() != nil {
			return nil, errors.New("cluster resource mutation record is invalid")
		}
		out = append(out, mutation)
	}
	slices.SortFunc(out, func(a, b protocol.ClusterResourceMutation) int {
		if c := strings.Compare(a.Resource, b.Resource); c != 0 {
			return c
		}
		return strings.Compare(a.ResourceID, b.ResourceID)
	})
	return out, protocol.ValidateClusterResourceMutations(out)
}

// buildClusterAuthorityReplica assembles the master's current authority. It returns the
// replica without its per-member fields, wrap or signature, plus the content digest that
// identifies this authority regardless of which member it is later addressed to.
func buildClusterAuthorityReplica(s *Store) (protocol.ClusterAuthorityReplica, string, error) {
	captured, digest, err := captureClusterAuthorityReplica(s)
	return captured.ClusterAuthorityReplica, digest, err
}

// clusterAuthorityReplicaPush is a replica with the cross-site plaintext its digest was taken
// from, so every member's sealed copy holds the bytes the signed digest names.
type clusterAuthorityReplicaPush struct {
	protocol.ClusterAuthorityReplica
	crossSite []byte
}

func captureClusterAuthorityReplica(s *Store) (clusterAuthorityReplicaPush, string, error) {
	membership, err := Membership(s)
	if err != nil {
		return clusterAuthorityReplicaPush{}, "", err
	}
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	var vmSection, refusals json.RawMessage
	var storage []protocol.StorageRegistration
	var mutations []protocol.ClusterResourceMutation
	if err == nil {
		vmSection, err = json.Marshal(state.VMs)
	}
	if err == nil {
		refusals, err = encodeNICRefusalsForCluster(state.NICRefusals, membership.ClusterID)
	}
	// Removal checks VM references and writes its marker under this hold, so a VM is never
	// numbered beside a removal marker newer than it.
	if err == nil {
		storage, mutations, err = clusterReplicaStorageAuthority(s)
	}
	clusterVMMu.Unlock()
	if err != nil {
		return clusterAuthorityReplicaPush{}, "", err
	}
	crossSite, err := crossSiteReplicaPayload(s)
	if err != nil {
		return clusterAuthorityReplicaPush{}, "", err
	}
	replica, digest, err := completeClusterAuthorityReplica(s, membership, vmSection, refusals, storage, mutations, crossSite)
	return clusterAuthorityReplicaPush{replica, crossSite}, digest, err
}

// buildClusterAuthorityReplicaWithVMs builds the same authority projection with
// a caller's prospective VM section, used to reject writes that would make the
// signed replica unrepresentable before native work starts.
func buildClusterAuthorityReplicaWithVMs(s *Store, vmSection json.RawMessage) (protocol.ClusterAuthorityReplica, string, error) {
	membership, err := Membership(s)
	if err != nil {
		return protocol.ClusterAuthorityReplica{}, "", err
	}
	return buildClusterAuthorityReplicaForMembership(s, membership, vmSection)
}

func buildClusterAuthorityReplicaForMembership(s *Store, membership protocol.ClusterMembership, vmSection json.RawMessage) (protocol.ClusterAuthorityReplica, string, error) {
	// Sizing callers already hold the VM lock. Atomic journal reads avoid taking it again.
	state, err := loadClusterVMs(s)
	if err != nil {
		return protocol.ClusterAuthorityReplica{}, "", err
	}
	refusals, err := encodeNICRefusalsForCluster(state.NICRefusals, membership.ClusterID)
	if err != nil {
		return protocol.ClusterAuthorityReplica{}, "", err
	}
	return buildClusterAuthorityReplicaWithNICRefusals(s, membership, vmSection, refusals)
}

// The caller holds the VM lock, so the storage read keeps the VM, then storage lock order.
func buildClusterAuthorityReplicaWithNICRefusals(s *Store, membership protocol.ClusterMembership, vmSection, refusals json.RawMessage) (protocol.ClusterAuthorityReplica, string, error) {
	storage, mutations, err := clusterReplicaStorageAuthority(s)
	if err != nil {
		return protocol.ClusterAuthorityReplica{}, "", err
	}
	crossSite, err := crossSiteReplicaPayload(s)
	if err != nil {
		return protocol.ClusterAuthorityReplica{}, "", err
	}
	return completeClusterAuthorityReplica(s, membership, vmSection, refusals, storage, mutations, crossSite)
}

func completeClusterAuthorityReplica(s *Store, membership protocol.ClusterMembership, vmSection, refusals json.RawMessage, storage []protocol.StorageRegistration, mutations []protocol.ClusterResourceMutation, crossSite []byte) (protocol.ClusterAuthorityReplica, string, error) {
	if membership.MasterHostID != s.State.HostID {
		return protocol.ClusterAuthorityReplica{}, "", errors.New("only the cluster master builds an authority replica")
	}
	var err error
	replica := protocol.ClusterAuthorityReplica{ClusterID: membership.ClusterID, MasterHostID: membership.MasterHostID, Membership: membership}
	replica.VMs = vmSection
	if replica.NICRefusals, err = encodeNICRefusalHistory(refusals); err != nil {
		return protocol.ClusterAuthorityReplica{}, "", err
	}
	replica.Storage, replica.ResourceMutations = storage, mutations
	// A bond network parent completes after its VLAN child registers, so reading the parents
	// first means every completed parent's network is present in the networks read next.
	if replica.BondNetworkOperations, err = LoadBondNetworkAuthority(s); err != nil {
		return protocol.ClusterAuthorityReplica{}, "", err
	}
	if replica.Networks, err = clusterReplicaNetworks(s); err != nil {
		return protocol.ClusterAuthorityReplica{}, "", err
	}
	if replica.Bonds, err = ClusterBondAuthority(s); err != nil {
		return protocol.ClusterAuthorityReplica{}, "", err
	}
	if replica.BondJoinAdmissions, err = loadBondJoinAuthority(s); err != nil {
		return protocol.ClusterAuthorityReplica{}, "", err
	}
	if replica.PrivateVNIReservations, err = loadPrivateVNIs(s); err != nil {
		return protocol.ClusterAuthorityReplica{}, "", err
	}
	if err = validatePrivateVNIAuthority(replica.Networks, replica.PrivateVNIReservations); err != nil {
		return protocol.ClusterAuthorityReplica{}, "", err
	}
	if replica.RetiredPrivateVNIReservations, err = retiredPrivateNetworkAllocations(s, replica.PrivateVNIReservations); err != nil {
		return protocol.ClusterAuthorityReplica{}, "", err
	}
	if err = validatePrivateNetworkRetirements(replica); err != nil {
		return protocol.ClusterAuthorityReplica{}, "", err
	}
	// ISOs are discovered directly from mounted storage rather than replicated as cluster authority.
	replica.Media = []protocol.Media{}
	// Only the manifest is needed here; the push stages pages it will send.
	if replica.BackupManifest, err = encodeClusterBackupAuthorityFromStoreWithNICRefusals(s, refusals, nil); err != nil {
		return protocol.ClusterAuthorityReplica{}, "", err
	}
	if replica.UpdateRollout, err = LoadClusterUpdate(s); err != nil {
		return protocol.ClusterAuthorityReplica{}, "", err
	}
	replica.CrossSiteSHA256 = crossSiteReplicaSHA256(crossSite)
	if replica.Sections, err = replica.SectionDigests(); err != nil {
		return protocol.ClusterAuthorityReplica{}, "", err
	}
	digest, err := replica.ContentDigest()
	if err != nil {
		return protocol.ClusterAuthorityReplica{}, "", err
	}
	return replica, digest, nil
}

// errClusterAuthorityCaptureChanged is a sizing refusal that says nothing about size: the cross-site
// state moved on since the replica was built, so the caller retries with a fresh capture.
var errClusterAuthorityCaptureChanged = errors.New("cross-site state changed since the cluster authority replica was built; retry it")

// clusterAuthorityReplicaFitsAddressedBodies checks the exact JSON size shape sent
// to every ready member. Wrapped ciphertext lengths are deterministic for a
// plaintext, so dummy base64 values preserve the real encoded size; the maximum
// P-256 ASN.1 signature length leaves the check conservative.
func clusterAuthorityReplicaFitsAddressedBodies(s *Store, replica protocol.ClusterAuthorityReplica, caKeyPEM string) error {
	crossSite, err := crossSiteReplicaPayload(s)
	if err != nil {
		return err
	}
	if crossSiteReplicaSHA256(crossSite) != replica.CrossSiteSHA256 {
		return errClusterAuthorityCaptureChanged
	}
	return clusterAuthorityReplicaFitsWith(s, replica, caKeyPEM, crossSite)
}

// clusterAuthorityReplicaFitsWith checks the replica's addressed bodies with crossSite as their
// sealed cross-site state.
func clusterAuthorityReplicaFitsWith(s *Store, replica protocol.ClusterAuthorityReplica, caKeyPEM string, crossSite []byte) error {
	reserved, err := bondNetworkAuthorityReservedGrowth(replica.BondNetworkOperations)
	if err != nil || reserved < 0 || reserved > protocol.ClusterReplicaLimit {
		return errors.New("bond network result reservation exceeds the peer body limit")
	}
	joinReserved, joinErr := bondJoinReservedGrowth(replica.BondJoinAdmissions, replica.Bonds, replica.Membership)
	if joinErr != nil || joinReserved > protocol.ClusterReplicaLimit-reserved {
		return errors.New("retained bond join reservation exceeds the peer body limit")
	}
	reserved += joinReserved
	for _, bond := range replica.Bonds {
		for _, reservation := range bond.Reservations {
			if reservation.Valid() != nil {
				return errors.New("bond result reservation is invalid")
			}
			if reservation.Status == "pending" {
				if reservation.ReservedResultBytes > protocol.ClusterReplicaLimit-reserved {
					return errors.New("bond result reservation exceeds the peer body limit")
				}
				reserved += reservation.ReservedResultBytes
			}
		}
	}
	if replica.UpdateRollout != nil {
		for _, control := range replica.UpdateRollout.Controls {
			if control.ReservedResultBytes < 0 || control.ReservedResultBytes > protocol.ClusterReplicaLimit-reserved {
				return errors.New("cluster update result reservation exceeds the peer body limit")
			}
			reserved += control.ReservedResultBytes
		}
	}
	baseBody, err := json.Marshal(replica)
	if err != nil || len(baseBody) > protocol.ClusterReplicaLimit-reserved {
		return errors.New("cluster authority replica would exceed the peer body limit")
	}
	wrapped := func(plaintext []byte) *protocol.ClusterWrappedKey {
		return &protocol.ClusterWrappedKey{
			EphemeralPublicKey: strings.Repeat("A", base64.StdEncoding.EncodedLen(65)),
			Nonce:              strings.Repeat("A", base64.StdEncoding.EncodedLen(12)),
			Ciphertext:         strings.Repeat("A", base64.StdEncoding.EncodedLen(len(plaintext)+16)),
		}
	}
	for _, member := range replica.Membership.Members {
		if member.HostID == s.State.HostID || member.Status != "ready" || member.PeerOrigin == "" {
			continue
		}
		addressed := replica
		addressed.MemberHostID = member.HostID
		addressed.Generation = ^uint64(0)
		addressed.CreatedAt = time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)
		addressed.CAKeyWrapped = wrapped([]byte(caKeyPEM))
		if crossSite != nil {
			addressed.CrossSiteWrapped = wrapped(crossSite)
		}
		// P-256 ECDSA ASN.1 signatures are at most 72 bytes, or 96 base64 chars.
		addressed.Signature = strings.Repeat("A", base64.StdEncoding.EncodedLen(72))
		body, err := json.Marshal(addressed)
		if err != nil || len(body) > protocol.ClusterReplicaLimit-reserved {
			return errors.New("cluster authority replica would exceed the peer body limit")
		}
	}
	return nil
}

// advanceClusterAuthorityGeneration persists the generation before anything is pushed, so a
// master that crashes between the write and the push simply pushes the same generation on
// the next tick and a generation never goes backwards. The generation advances when the
// content digest changes, which is what a durable authority write produces; generations
// are allowed to skip, and an unchanged authority keeps its generation.
func advanceClusterAuthorityGeneration(s *Store, digest string) (uint64, error) {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil {
		return 0, err
	}
	// The admission freeze starts before its content is numbered. Only the
	// stages after "freeze" pin that number; otherwise settling old work while
	// building the initial snapshot would leave its former digest pinned forever.
	if state.Transfer != nil && state.Transfer.HandedOff {
		return 0, errors.New(clusterAuthorityHandedOffRefusal)
	}
	// A restricted host numbers nothing: an authority generation it minted while it could
	// not prove it is still the master is exactly the number a stale host would use to
	// out-rank the real one.
	if state.Restricted != nil {
		return 0, errors.New(clusterRestrictedReason(state.Restricted))
	}
	if state.Transfer != nil && state.Transfer.Frozen && state.Transfer.Stage != "freeze" && state.AuthorityGeneration != 0 {
		return state.AuthorityGeneration, nil
	}
	if state.AuthorityGeneration != 0 && state.AuthorityDigest == digest {
		return state.AuthorityGeneration, nil
	}
	state.AuthorityGeneration, state.AuthorityDigest = state.AuthorityGeneration+1, digest
	if err = saveClusterPeer(s, state); err != nil {
		return 0, err
	}
	return state.AuthorityGeneration, nil
}

// ClusterAuthorityGeneration reports the master's persisted authority generation.
func ClusterAuthorityGeneration(s *Store) (uint64, string, error) {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil {
		return 0, "", err
	}
	return state.AuthorityGeneration, state.AuthorityDigest, nil
}

// ClusterAuthorityReport is the master's own durable authority number, for inventory. A member
// reports nothing here: it holds a replica of an authority, never an authority.
func ClusterAuthorityReport(s *Store) *protocol.ClusterAuthorityRecord {
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || state.Membership.Valid() != nil || state.Membership.MasterHostID != s.State.HostID {
		return nil
	}
	return &protocol.ClusterAuthorityRecord{Generation: state.AuthorityGeneration, Digest: state.AuthorityDigest, ObservedAt: time.Now().UTC()}
}

func clusterCASigner(s *Store) (*ecdsa.PrivateKey, error) {
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil {
		return nil, err
	}
	return parseClusterCAKey(state.CAKeyPEM)
}

func parsePeerSigningKey(keyPEM, unavailable string) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil {
		return nil, errors.New(unavailable)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New(unavailable)
	}
	signer, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New(unavailable)
	}
	return signer, nil
}

func parseClusterCAKey(keyPEM string) (*ecdsa.PrivateKey, error) {
	return parsePeerSigningKey(keyPEM, "cluster CA key is unavailable")
}

func signClusterCADigest(signer *ecdsa.PrivateKey, signingBytes func() ([]byte, error)) (string, error) {
	b, err := signingBytes()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	signature, err := ecdsa.SignASN1(rand.Reader, signer, sum[:])
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(signature), nil
}

func verifyClusterCASignature(caPEM, signatureB64 string, signingBytes func() ([]byte, error), invalidMsg string) error {
	key, err := clusterCAPublicKey(caPEM)
	if err != nil {
		return err
	}
	signature, err := base64.StdEncoding.DecodeString(signatureB64)
	if err != nil || len(signature) == 0 {
		return errors.New(invalidMsg)
	}
	b, err := signingBytes()
	if err != nil {
		return err
	}
	sum := sha256.Sum256(b)
	if !ecdsa.VerifyASN1(key, sum[:], signature) {
		return errors.New(invalidMsg)
	}
	return nil
}

func clusterCAPublicKey(caPEM string) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(caPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("cluster CA is unavailable")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, errors.New("cluster CA is unavailable")
	}
	key, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("cluster CA is unavailable")
	}
	return key, nil
}

func signClusterAuthorityReplica(signer *ecdsa.PrivateKey, replica *protocol.ClusterAuthorityReplica) error {
	sig, err := signClusterCADigest(signer, replica.SigningBytes)
	if err != nil {
		return err
	}
	replica.Signature = sig
	return nil
}

func verifyClusterAuthorityReplica(caPEM string, replica protocol.ClusterAuthorityReplica) error {
	return verifyClusterCASignature(caPEM, replica.Signature, replica.SigningBytes, "cluster authority replica is not signed by this cluster's CA")
}

// clusterReplicaKeyContext binds a wrap to exactly one cluster, member and generation. It is the
// HKDF info and the AES-GCM additional data, so a replica wrapped for member A cannot be
// opened by member B, nor replayed at another generation.
func clusterReplicaKeyContext(clusterID, memberHostID string, generation uint64) string {
	return "nex cluster authority replica v1\x00" + clusterID + "\x00" + memberHostID + "\x00" + strconv.FormatUint(generation, 10)
}

// wrapClusterCAKey seals the cluster CA private key for one member with a fresh ephemeral key.
// Nothing here is ever logged: the caller carries the sealed bytes only.
func wrapClusterCAKey(caKeyPEM, clusterID, memberHostID string, generation uint64, member *ecdsa.PublicKey) (*protocol.ClusterWrappedKey, error) {
	return sealForMember([]byte(caKeyPEM), clusterReplicaKeyContext(clusterID, memberHostID, generation), member)
}

// sealForMember is the one sealing implementation: ECDH from a fresh ephemeral P-256 key to
// the member's certified peer key, HKDF-SHA256 bound to the caller's context, then AES-256-GCM
// with the same context as its additional data. The context is what makes a sealed value
// openable by exactly one member, at exactly one generation, for exactly one purpose.
func sealForMember(plaintext []byte, context string, member *ecdsa.PublicKey) (*protocol.ClusterWrappedKey, error) {
	peer, err := member.ECDH()
	if err != nil {
		return nil, errors.New("member peer key cannot receive a wrapped cluster CA key")
	}
	ephemeral, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := ephemeral.ECDH(peer)
	if err != nil {
		return nil, errors.New("member peer key cannot receive a wrapped cluster CA key")
	}
	key, err := hkdf.Key(sha256.New, shared, nil, context, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}
	sealed := gcm.Seal(nil, nonce, plaintext, []byte(context))
	return &protocol.ClusterWrappedKey{
		EphemeralPublicKey: base64.StdEncoding.EncodeToString(ephemeral.PublicKey().Bytes()),
		Nonce:              base64.StdEncoding.EncodeToString(nonce),
		Ciphertext:         base64.StdEncoding.EncodeToString(sealed),
	}, nil
}

// unwrapClusterCAKey uses this host's peer private key to recover the cluster CA key
// during promotion or planned handoff.
func unwrapClusterCAKey(keyPEM string, replica protocol.ClusterAuthorityReplica) (string, error) {
	if replica.CAKeyWrapped == nil {
		return "", errors.New("cluster authority replica carries no wrapped cluster CA key")
	}
	context := clusterReplicaKeyContext(replica.ClusterID, replica.MemberHostID, replica.Generation)
	opened, err := openForMember(keyPEM, *replica.CAKeyWrapped, context)
	if err != nil {
		return "", err
	}
	return string(opened), nil
}

// openForMember opens what sealForMember sealed, with this host's own peer private key.
func openForMember(keyPEM string, wrapped protocol.ClusterWrappedKey, context string) ([]byte, error) {
	signer, err := parsePeerSigningKey(keyPEM, "this host's peer key is unavailable")
	if err != nil {
		return nil, err
	}
	private, err := signer.ECDH()
	if err != nil {
		return nil, errors.New("this host's peer key is unavailable")
	}
	ephemeralBytes, err := base64.StdEncoding.DecodeString(wrapped.EphemeralPublicKey)
	if err != nil {
		return nil, errors.New("wrapped cluster CA key is invalid")
	}
	ephemeral, err := ecdh.P256().NewPublicKey(ephemeralBytes)
	if err != nil {
		return nil, errors.New("wrapped cluster CA key is invalid")
	}
	shared, err := private.ECDH(ephemeral)
	if err != nil {
		return nil, errors.New("wrapped cluster CA key is not addressed to this host")
	}
	key, err := hkdf.Key(sha256.New, shared, nil, context, 32)
	if err != nil {
		return nil, err
	}
	aesBlock, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(aesBlock)
	if err != nil {
		return nil, err
	}
	nonce, err := base64.StdEncoding.DecodeString(wrapped.Nonce)
	if err != nil || len(nonce) != gcm.NonceSize() {
		return nil, errors.New("wrapped cluster CA key is invalid")
	}
	sealed, err := base64.StdEncoding.DecodeString(wrapped.Ciphertext)
	if err != nil {
		return nil, errors.New("wrapped cluster CA key is invalid")
	}
	opened, err := gcm.Open(nil, nonce, sealed, []byte(context))
	if err != nil {
		return nil, errors.New("wrapped cluster CA key is not addressed to this host")
	}
	return opened, nil
}

// acceptClusterAuthorityReplica stores one verified replica and returns the member's
// acknowledgement. Aside from refreshing the master's peer origin when it moves, it never acts
// on the contents: no VM, storage, network or media record on this host is changed by a replica.
func acceptClusterAuthorityReplica(s *Store, master protocol.ClusterMember, replica protocol.ClusterAuthorityReplica) (protocol.ClusterReplicaAck, error) {
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil {
		return protocol.ClusterReplicaAck{}, errors.New("cluster peer state is unavailable")
	}
	membership := state.Membership
	if membership.Valid() != nil || state.CAPEM == "" {
		return protocol.ClusterReplicaAck{}, errors.New("cluster membership is unavailable")
	}
	if replica.ClusterID != membership.ClusterID {
		return protocol.ClusterReplicaAck{}, errors.New("cluster authority replica names another cluster")
	}
	if replica.MasterHostID != membership.MasterHostID || replica.MasterHostID != master.HostID {
		return protocol.ClusterReplicaAck{}, errors.New("cluster authority replica is not from the current cluster master")
	}
	if replica.MemberHostID != s.State.HostID {
		return protocol.ClusterReplicaAck{}, errors.New("cluster authority replica is addressed to another host")
	}
	if err = replica.Valid(); err != nil {
		return protocol.ClusterReplicaAck{}, err
	}
	if err = validatePrivateNetworkRetirements(replica); err != nil {
		return protocol.ClusterReplicaAck{}, err
	}
	if len(replica.BondJoinAdmissions) != 0 {
		admissions, decodeErr := decodeBondJoinAdmissions(replica.BondJoinAdmissions)
		if decodeErr != nil {
			return protocol.ClusterReplicaAck{}, decodeErr
		}
		for _, admission := range admissions {
			if admission.DestinationClusterID != replica.ClusterID {
				return protocol.ClusterReplicaAck{}, errors.New("bond join admission belongs to another cluster")
			}
			if member, found := clusterMemberByID(replica.Membership, admission.HostID); found && member.Status == "ready" {
				hash, hashErr := certificateHash(admission.CertificatePEM)
				if hashErr != nil || hash != member.CertificateSHA256 {
					return protocol.ClusterReplicaAck{}, errors.New("bond join certificate does not match membership")
				}
			}
		}
	}
	if len(replica.BondNetworkOperations) != 0 {
		parents, decodeErr := decodeBondNetworkRecords(replica.BondNetworkOperations)
		if decodeErr != nil {
			return protocol.ClusterReplicaAck{}, decodeErr
		}
		if err := validateBondNetworkReplica(parents, replica.Bonds); err != nil {
			return protocol.ClusterReplicaAck{}, err
		}
		for _, parent := range parents {
			if parent.Request.ClusterID != replica.ClusterID {
				return protocol.ClusterReplicaAck{}, errors.New("bond network parent names another cluster")
			}
		}
	}
	if err = verifyClusterAuthorityReplica(state.CAPEM, replica); err != nil {
		return protocol.ClusterReplicaAck{}, err
	}
	if appsHasSwarmNetworks(replica.Membership.Apps) {
		if err := reserveLocalAppSwarmNetworks(context.Background()); err != nil {
			return protocol.ClusterReplicaAck{}, err
		}
	}
	if err = requireReplicatedHostPowerState(s, replica.Membership); err != nil {
		return protocol.ClusterReplicaAck{}, err
	}
	var localSanlockGeneration uint64
	if replica.Membership.StorageLease != nil {
		localSanlockGeneration, err = prepareClusterStorageLeaseHost(context.Background(), s, replica.Membership, false)
		if err != nil {
			return protocol.ClusterReplicaAck{}, err
		}
	}
	digest, err := replica.ContentDigest()
	if err != nil {
		return protocol.ClusterReplicaAck{}, err
	}
	ack, err := func() (protocol.ClusterReplicaAck, error) {
		clusterReplicaMu.Lock()
		defer clusterReplicaMu.Unlock()
		clusterBackupPushSessionMu.Lock()
		defer clusterBackupPushSessionMu.Unlock()
		clusterBackupBlobMu.Lock()
		defer clusterBackupBlobMu.Unlock()
		if err = validateClusterNICRefusalAuthority(s, replica); err != nil {
			return protocol.ClusterReplicaAck{}, err
		}
		if replica.BackupManifest != nil {
			rememberStagedClusterBackupRoot(stagedReplicaSlot(s), replica.BackupManifest.SHA256)
		}
		current, err := loadClusterReplicaUnchecked(s)
		if err != nil {
			return protocol.ClusterReplicaAck{}, errors.New("stored cluster authority replica is unavailable")
		}
		if current != nil {
			if replica.Generation < current.Replica.Generation {
				return protocol.ClusterReplicaAck{}, errors.New("cluster authority replica generation is older than the stored replica")
			}
			if replica.Generation == current.Replica.Generation && digest != current.Digest {
				return protocol.ClusterReplicaAck{}, errors.New("cluster authority replica generation was already stored with different contents")
			}
		}
		record := clusterReplicaRecord{Replica: replica, Digest: digest, ReceivedAt: time.Now().UTC(), Verified: true}
		if current != nil && current.Replica.ClusterID == replica.ClusterID {
			for app, generation := range current.AppFilesSealed {
				if generation > copyClusterApps(replica.Membership.Apps).Generation {
					if record.AppFilesSealed == nil {
						record.AppFilesSealed = map[string]uint64{}
					}
					record.AppFilesSealed[app] = generation
				}
			}
		}
		err = saveClusterReplica(s, record)
		if err != nil {
			return protocol.ClusterReplicaAck{}, fmt.Errorf("cluster authority replica could not be stored: %w", err)
		}
		delete(clusterReplicaRefusals, s.dir)
		// The replica is stored: its push is over, and its pages must not be rewritten through a
		// session that is still open for it.
		if session, ok := clusterBackupPushSessions[s.dir]; ok && session.generation <= replica.Generation {
			delete(clusterBackupPushSessions, s.dir)
		}
		clusterReplicaPolls[s.dir] = record.ReceivedAt
		return protocol.ClusterReplicaAck{HostID: s.State.HostID, Generation: replica.Generation, Digest: digest,
			SanlockHostGeneration: localSanlockGeneration, Verified: true}, nil
	}()
	if err != nil {
		return protocol.ClusterReplicaAck{}, err
	}
	if replicatedMaster, ok := clusterMemberByID(replica.Membership, replica.MasterHostID); ok {
		if origin, originErr := peerOrigin(replicatedMaster.PeerOrigin); originErr == nil {
			if err = syncMemberMasterOrigin(s, replica.MasterHostID, origin.String(), replica.Generation); err != nil {
				return protocol.ClusterReplicaAck{}, err
			}
		}
	}
	return ack, nil
}

func syncMemberMasterOrigin(s *Store, masterHostID, origin string, generation uint64) error {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	clusterReplicaMu.Lock()
	current, loadErr := loadClusterReplicaUnchecked(s)
	clusterReplicaMu.Unlock()
	if loadErr != nil {
		return loadErr
	}
	if current != nil && current.Replica.Generation > generation {
		return nil
	}
	state, err := loadClusterPeer(s)
	if err != nil || state.Membership.Valid() != nil || state.Membership.MasterHostID != masterHostID || state.Membership.MasterHostID == s.State.HostID {
		return err
	}
	changed := state.MasterURL != origin
	state.MasterURL = origin
	for i := range state.Membership.Members {
		if state.Membership.Members[i].HostID == masterHostID && state.Membership.Members[i].PeerOrigin != origin {
			state.Membership.Members[i].PeerOrigin = origin
			changed = true
			break
		}
	}
	if !changed {
		return nil
	}
	return saveClusterPeer(s, state)
}

// clusterBackupPushSession is the signed replica a member verified once for the
// current push. Page requests name only its manifest SHA-256.
type clusterBackupPushSession struct {
	manifest     *protocol.ClusterBackupManifest
	masterHostID string
	generation   uint64
	expires      time.Time
}

// clusterBackupPushSessionTTL is how long a session lives after its last accepted page.
var clusterBackupPushSessionTTL = 10 * time.Minute
var clusterBackupPushSessions = map[string]clusterBackupPushSession{} // by store dir: a member has one master
var clusterBackupPushSessionMu sync.Mutex

// ClusterBackupPageHandler stages backup authority pages for a push. A request with
// the signed replica opens a session after one verification. Later page requests
// carry only the manifest SHA-256 and are accepted for the live session.
// Pages are untrusted until the final replica verifies the complete manifest.
func ClusterBackupPageHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		master, err := AuthenticateClusterMaster(s, r)
		if err != nil {
			http.Error(w, "replica peer rejected", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var upload clusterBackupPageUpload
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, protocol.ClusterReplicaLimit+2*protocol.ClusterBackupPageLimit))
		if decoder.Decode(&upload) != nil || decoder.Decode(new(any)) != io.EOF {
			http.Error(w, "invalid backup authority page", http.StatusBadRequest)
			return
		}
		if upload.Replica != nil {
			if upload.Index != -1 || len(upload.Data) != 0 || upload.ReuseSHA256 != "" || upload.ManifestSHA256 != "" {
				http.Error(w, "backup authority session request is invalid", http.StatusBadRequest)
				return
			}
			openClusterBackupPushSession(s, w, master.HostID, *upload.Replica)
			return
		}
		clusterReplicaMu.Lock()
		defer clusterReplicaMu.Unlock()
		clusterBackupPushSessionMu.Lock()
		defer clusterBackupPushSessionMu.Unlock()
		session, ok := clusterBackupPushSessions[s.dir]
		if !ok || session.manifest.SHA256 != upload.ManifestSHA256 || session.masterHostID != master.HostID || !time.Now().Before(session.expires) {
			http.Error(w, "backup authority push session is not open", http.StatusConflict)
			return
		}
		m := session.manifest
		if upload.Index < 0 || upload.Index >= m.PageCount {
			http.Error(w, "backup authority page index is invalid", http.StatusBadRequest)
			return
		}
		if len(upload.Data) > protocol.ClusterBackupPageLimit || (upload.ReuseSHA256 == "" && len(upload.Data) == 0) ||
			(upload.ReuseSHA256 != "" && (len(upload.Data) != 0 || !validClusterBackupHash(upload.ReuseSHA256))) {
			http.Error(w, "backup authority page digest does not match", http.StatusBadRequest)
			return
		}
		current, err := loadClusterReplicaUnchecked(s)
		if err != nil || (current != nil && session.generation < current.Replica.Generation) {
			http.Error(w, "backup authority page generation is stale", http.StatusConflict)
			return
		}
		path := clusterBackupPageFile(s, m.SHA256, upload.Index)
		clusterBackupBlobMu.Lock()
		defer clusterBackupBlobMu.Unlock()
		hash := upload.ReuseSHA256
		if hash == "" {
			hash, err = storeClusterBackupBlob(s, upload.Data)
		}
		if err == nil {
			err = linkClusterBackupBlob(s, hash, path)
		}
		if (errors.Is(err, os.ErrNotExist) || errors.Is(err, errClusterBackupBlobCorrupt)) && upload.ReuseSHA256 != "" {
			http.Error(w, "backup authority page blob is unavailable", http.StatusNotFound)
			return
		}
		if err != nil {
			http.Error(w, "backup authority page could not be stored", http.StatusInternalServerError)
			return
		}
		// Each accepted page extends the session, so a slow push is not cut off mid-way.
		session.expires = time.Now().Add(clusterBackupPushSessionTTL)
		clusterBackupPushSessions[s.dir] = session
		w.WriteHeader(http.StatusNoContent)
	})
}

// openClusterBackupPushSession verifies the signed replica once, opens the session
// and reports the first page the member still needs.
func openClusterBackupPushSession(s *Store, w http.ResponseWriter, masterHostID string, replica protocol.ClusterAuthorityReplica) {
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || state.Membership.Valid() != nil || state.CAPEM == "" ||
		replica.ClusterID != state.Membership.ClusterID ||
		replica.MasterHostID != state.Membership.MasterHostID ||
		replica.MasterHostID != masterHostID || replica.MemberHostID != s.State.HostID ||
		replica.Valid() != nil || verifyClusterAuthorityReplica(state.CAPEM, replica) != nil {
		http.Error(w, "backup authority page replica is not authorized", http.StatusConflict)
		return
	}
	m := replica.BackupManifest
	if m == nil {
		http.Error(w, "backup authority page index is invalid", http.StatusBadRequest)
		return
	}
	clusterReplicaMu.Lock()
	current, err := loadClusterReplicaUnchecked(s)
	defer clusterReplicaMu.Unlock()
	clusterBackupPushSessionMu.Lock()
	defer clusterBackupPushSessionMu.Unlock()
	clusterBackupBlobMu.Lock()
	defer clusterBackupBlobMu.Unlock()
	if err != nil || (current != nil && replica.Generation < current.Replica.Generation) {
		http.Error(w, "backup authority page generation is stale", http.StatusConflict)
		return
	}
	if current != nil && replica.Generation == current.Replica.Generation {
		digest, digestErr := replica.ContentDigest()
		if digestErr != nil || digest != current.Digest {
			http.Error(w, "backup authority page generation conflicts with the stored replica", http.StatusConflict)
			return
		}
	}
	next := m.PageCount
	for index := 0; index < m.PageCount; index++ {
		// Presence is enough here; the complete root is verified once below.
		if _, err := os.Stat(clusterBackupPageFile(s, m.SHA256, index)); err != nil {
			next = index
			break
		}
	}
	if next == m.PageCount {
		verifyErr := verifyClusterBackupAuthorityPages(s, m)
		var readErr *fs.PathError
		if errors.As(verifyErr, &readErr) {
			// A failed read is not evidence the staged root is wrong.
			http.Error(w, "backup authority staging could not be read", http.StatusInternalServerError)
			return
		}
		if verifyErr != nil {
			err = os.RemoveAll(filepath.Join(s.dir, clusterBackupPageDir, m.SHA256))
			next = 0
		}
		if err != nil {
			http.Error(w, "invalid backup authority staging could not be cleared", http.StatusInternalServerError)
			return
		}
	}
	clusterBackupPushSessions[s.dir] = clusterBackupPushSession{manifest: m, masterHostID: masterHostID,
		generation: replica.Generation, expires: time.Now().Add(clusterBackupPushSessionTTL)}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(clusterBackupPageProgress{NextIndex: next})
}

// boundClusterPeerText bounds peer-facing text that crosses the wire or enters a check.
func boundClusterPeerText(limit int, fallback, message string) string {
	message = strings.TrimSpace(message)
	if len(message) > limit {
		message = message[:limit]
	}
	if strings.ContainsAny(message, "\r\n\x00") {
		return fallback
	}
	return message
}

// clusterReplicaError bounds every refusal that crosses the wire or enters a check.
func clusterReplicaError(err error) string {
	return boundClusterPeerText(200, "the cluster settings copy was refused", err.Error())
}

// clusterReplicaMemberError words a failed push to one member for the master's check. A
// transport failure carries the member's address and Go's wording, so the check gets a plain
// phrase naming the host and the raw error goes to the log.
func clusterReplicaMemberError(member protocol.ClusterMember, err error) string {
	var transport *url.Error
	var identity clusterPeerIdentityError
	if !errors.As(err, &transport) || errors.As(err, &identity) {
		return clusterReplicaError(err)
	}
	log.Printf("cluster authority replica push to member %s failed: %v", member.HostID, err)
	name := member.Hostname
	if name == "" {
		name = member.HostID
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return name + " did not answer in time"
	}
	return name + " could not be reached"
}

// ClusterReplicaHandler serves the member side: GET reports what this host holds, POST
// accepts one replica. Only the current certificate-pinned master is admitted.
func ClusterReplicaHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		master, err := AuthenticateClusterMaster(s, r)
		if err != nil {
			http.Error(w, "replica peer rejected", http.StatusUnauthorized)
			return
		}
		switch r.Method {
		case http.MethodGet:
			status := ClusterReplicaReport(s)
			if status == nil {
				status = &protocol.ClusterReplicaStatus{}
			}
			clusterReplicaMu.Lock()
			clusterReplicaPolls[s.dir] = time.Now().UTC()
			clusterReplicaMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(status)
		case http.MethodPost:
			var replica protocol.ClusterAuthorityReplica
			decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, protocol.ClusterReplicaLimit))
			if decoder.Decode(&replica) != nil || decoder.Decode(new(any)) != io.EOF {
				http.Error(w, "invalid cluster authority replica", http.StatusBadRequest)
				return
			}
			ack, err := acceptClusterAuthorityReplica(s, master, replica)
			if err != nil {
				message := clusterReplicaError(err)
				clusterReplicaMu.Lock()
				clusterReplicaRefusals[s.dir] = protocol.ClusterReplicaStatus{Generation: replica.Generation, MasterHostID: master.HostID, ReceivedAt: time.Now().UTC(), Error: message}
				clusterReplicaPolls[s.dir] = time.Now().UTC()
				clusterReplicaMu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(protocol.ClusterReplicaAck{HostID: s.State.HostID, Generation: replica.Generation, Error: message})
				return
			}
			keep := ""
			if replica.BackupManifest != nil {
				keep = replica.BackupManifest.SHA256
			}
			if err := gcClusterBackupPages(s, keep); err != nil {
				log.Printf("backup authority page cleanup could not complete: %v", err)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(ack)
		default:
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
}

// ClusterReplicaReport is this host's own observed replica state for inventory.
func ClusterReplicaReport(s *Store) *protocol.ClusterReplicaStatus {
	clusterReplicaMu.Lock()
	record, err := loadClusterReplicaUnchecked(s)
	// The master reads this on every push; verify the pages once, then only confirm they are still there.
	if err == nil && record != nil && record.Replica.BackupManifest != nil && !clusterBackupRootStaged(s, stagedReplicaSlot(s), record.Replica.BackupManifest) {
		err = errors.New("stored cluster authority replica backup pages are invalid")
	}
	refusal, refused := clusterReplicaRefusals[s.dir]
	clusterReplicaMu.Unlock()
	if err != nil {
		return &protocol.ClusterReplicaStatus{Error: "This host's copy of the cluster settings could not be read."}
	}
	if record == nil {
		if refused {
			return &refusal
		}
		return nil
	}
	status := protocol.ClusterReplicaStatus{
		Generation: record.Replica.Generation, Digest: record.Digest, MasterHostID: record.Replica.MasterHostID,
		SignedAt: record.Replica.CreatedAt, ReceivedAt: record.ReceivedAt, Verified: record.Verified,
	}
	if refused {
		status.Error = refusal.Error
	}
	return &status
}

// ClusterReplicaMembership overlays the master's acknowledgements onto the membership copy it
// reports. The durable membership record is never written with them.
func ClusterReplicaMembership(s *Store, membership *protocol.ClusterMembership) *protocol.ClusterMembership {
	if membership == nil || membership.MasterHostID != s.State.HostID {
		return membership
	}
	clusterReplicaMu.Lock()
	acks := map[string]protocol.ClusterReplicaStatus{}
	for host, ack := range clusterReplicaAcks[s.dir] {
		acks[host] = ack
	}
	clusterReplicaMu.Unlock()
	out := *membership
	out.Members = append([]protocol.ClusterMember(nil), membership.Members...)
	for i := range out.Members {
		ack, ok := acks[out.Members[i].HostID]
		if !ok {
			continue
		}
		out.Members[i].ReplicaGeneration = ack.Generation
		out.Members[i].ReplicaDigest = ack.Digest
		out.Members[i].ReplicaError = ack.Error
		out.Members[i].ReplicaObservedAt = ack.ReceivedAt
	}
	return &out
}

// ClusterReplicaChecks reports each host's own authority-replica health. On a member it
// reports whether that member's stored replica is current and verified; on the master it
// checks only the master's own cluster authority so unreachable or failing members do not
// mark the healthy master failed (per-member replica state is reported via
// ClusterReplicaMembership and each member's own check).
func ClusterReplicaChecks(s *Store, probeInterval time.Duration) []protocol.Check {
	membership, err := Membership(s)
	if err != nil {
		return nil
	}
	window := 2 * probeInterval
	if window < time.Minute {
		window = time.Minute
	}
	now := time.Now().UTC()
	if membership.MasterHostID != s.State.HostID {
		clusterReplicaMu.Lock()
		polled := clusterReplicaPolls[s.dir]
		clusterReplicaMu.Unlock()
		// Stored pages are re-read in full at start, after each accept and hourly; probes in between only confirm they are present.
		reverifyStagedClusterBackupRootWhenDue(s)
		status := ClusterReplicaReport(s)
		if status == nil {
			return []protocol.Check{{Name: clusterReplicaCheck, Status: "unknown", Freshness: "unknown", ObservedAt: now, Error: "Waiting for the first copy of the cluster settings from the cluster master."}}
		}
		if status.Error != "" {
			return []protocol.Check{{Name: clusterReplicaCheck, Status: "failed", Freshness: "fresh", ObservedAt: status.ReceivedAt, Error: status.Error}}
		}
		observed := status.ReceivedAt
		if polled.After(observed) {
			observed = polled
		}
		if now.Sub(observed) > window {
			return []protocol.Check{{Name: clusterReplicaCheck, Status: "unknown", Freshness: "stale", ObservedAt: observed, Error: "No recent copy of the cluster settings from the cluster master."}}
		}
		return []protocol.Check{{Name: clusterReplicaCheck, Status: "healthy", Freshness: "fresh", ObservedAt: observed}}
	}
	if _, _, err := ClusterAuthorityGeneration(s); err != nil {
		return []protocol.Check{{Name: clusterReplicaCheck, Status: "failed", Freshness: "fresh", ObservedAt: now, Error: "Could not read the cluster settings on this cluster master."}}
	}
	clusterReplicaMu.Lock()
	masterErr := clusterReplicaMasterErrors[s.dir]
	clusterReplicaMu.Unlock()
	if masterErr.Error != "" {
		observed := masterErr.ReceivedAt
		if observed.IsZero() {
			observed = now
		}
		return []protocol.Check{{Name: clusterReplicaCheck, Status: "failed", Freshness: "fresh", ObservedAt: observed, Error: masterErr.Error}}
	}
	return []protocol.Check{{Name: clusterReplicaCheck, Status: "healthy", Freshness: "fresh", ObservedAt: now}}
}

func recordClusterReplicaMasterError(s *Store, err error) {
	clusterReplicaMu.Lock()
	defer clusterReplicaMu.Unlock()
	if err == nil {
		delete(clusterReplicaMasterErrors, s.dir)
		return
	}
	clusterReplicaMasterErrors[s.dir] = protocol.ClusterReplicaStatus{ReceivedAt: time.Now().UTC(), Error: err.Error()}
}

func recordClusterReplicaAck(s *Store, host string, ack protocol.ClusterReplicaStatus) {
	clusterReplicaMu.Lock()
	defer clusterReplicaMu.Unlock()
	if clusterReplicaAcks[s.dir] == nil {
		clusterReplicaAcks[s.dir] = map[string]protocol.ClusterReplicaStatus{}
	}
	ack.ReceivedAt = time.Now().UTC()
	clusterReplicaAcks[s.dir][host] = ack
}

// noteClusterReplicaAnswered starts or ends a member's run of unanswered pushes in the master's
// peer state (SilentSince), so a restarted master does not start the grace period again. Only a
// transport failure counts: a member that answered, even with a refusal, is reachable.
func noteClusterReplicaAnswered(s *Store, host string, answered bool) {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	if answered && clusterReplicaAnswering[s.dir][host] {
		return
	}
	if !answered {
		delete(clusterReplicaAnswering[s.dir], host)
	}
	state, err := loadClusterPeer(s)
	silence, running := state.SilentSince[host]
	now := time.Now().UTC()
	switch {
	case err != nil:
		return
	case answered && !running:
		markClusterReplicaAnswering(s, host)
		return
	case answered:
		delete(state.SilentSince, host)
	case !running || now.Before(silence.Since) || now.Sub(silence.Last) > clusterReplicaUnreachableGrace:
		// No failure seen for a whole grace (the master was off, say after a site power loss) or
		// a clock step: the run starts again rather than counting the gap as silence.
		if state.SilentSince == nil {
			state.SilentSince = map[string]clusterMemberSilence{}
		}
		state.SilentSince[host] = clusterMemberSilence{Since: now, Last: now}
	case now.Sub(silence.Last) >= time.Minute:
		silence.Last = now // At most one write a minute for a member that stays silent.
		state.SilentSince[host] = silence
	default:
		return
	}
	if err = saveClusterPeer(s, state); err != nil {
		log.Printf("the silence of cluster member %s could not be recorded: %v", host, err)
	} else if answered {
		markClusterReplicaAnswering(s, host)
	}
}

// clusterReplicaAnswering holds the members (dir -> host) the peer state records no run of
// unanswered pushes for, so a status read that is answered again reads no state. Only this file
// records a run, and it forgets the member first; a restart starts empty and reads the state once.
// Guarded by clusterPeerMu.
var clusterReplicaAnswering = map[string]map[string]bool{}

func markClusterReplicaAnswering(s *Store, host string) {
	if clusterReplicaAnswering[s.dir] == nil {
		clusterReplicaAnswering[s.dir] = map[string]bool{}
	}
	clusterReplicaAnswering[s.dir][host] = true
}

// clusterMemberSilentSince is when a member's current run of unanswered pushes began.
func clusterMemberSilentSince(s *Store, host string) (time.Time, bool) {
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	silence, silent := state.SilentSince[host]
	return silence.Since, err == nil && silent
}

// recordClusterMembersBehind sets ReplicaAckExcluded on members silent past the grace period. From
// then on no acknowledgement or inventory of theirs is required and the master admits no start
// of theirs. They are still pushed to on every write, a push that one of them answers without
// taking the replica fails, and completeClusterVMReplicaRejoin clears the mark once a member holds
// the current replica and has reported its VMs again.
func recordClusterMembersBehind(s *Store, hosts []string) error {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil || state.Membership.MasterHostID != s.State.HostID {
		return errors.New("cluster membership is unavailable for recording a silent member")
	}
	// A pending bond join waits for the members' acknowledgements; recording one behind is what lets it settle.
	unfenced := state
	unfenced.PendingBondJoin = nil
	if err = clusterAuthorityWritable(unfenced); err != nil {
		return err
	}
	for i, member := range state.Membership.Members {
		if member.Status == "ready" && slices.Contains(hosts, member.HostID) {
			state.Membership.Members[i].ReplicaAckExcluded = true
			log.Printf("cluster member %s has not answered for %s; it is recorded behind and catches up when it returns", member.HostID, clusterReplicaUnreachableGrace)
		}
	}
	return saveClusterPeer(s, state)
}

func recordClusterReplicaPostAck(s *Store, host string, ack protocol.ClusterReplicaStatus) {
	clusterReplicaMu.Lock()
	defer clusterReplicaMu.Unlock()
	if clusterReplicaPostAcks[s.dir] == nil {
		clusterReplicaPostAcks[s.dir] = map[string]protocol.ClusterReplicaStatus{}
	}
	ack.ReceivedAt = time.Now().UTC()
	clusterReplicaPostAcks[s.dir][host] = ack
}

func clusterReplicaPostAckMatches(s *Store, host string, generation uint64, digest string) bool {
	clusterReplicaMu.Lock()
	defer clusterReplicaMu.Unlock()
	ack, ok := clusterReplicaPostAcks[s.dir][host]
	return ok && ack.Error == "" && ack.Verified && ack.Generation == generation && ack.Digest == digest
}

// clusterAuthorityReplicaAckRequired applies to snapshot reservation/settlement, backup authority
// growth and ordinary replica-push failure aggregation. poweredOff is the master's record of
// hosts an operator confirmed powered off (clusterHostsPoweredOff): Core recorded each only while it
// sent no answer and held no live storage lease, and drops it the moment the host answers, so
// a returning host's acknowledgement is mandatory again before it can be skipped.
// With skipBehind, a member recorded behind (clusterMemberAcknowledges) is not required either.
// The hosts a move acts on pass false: each must hold the record it acts on.
func clusterAuthorityReplicaAckRequired(member protocol.ClusterMember, poweredOff map[string]time.Time, skipBehind bool) bool {
	_, off := poweredOff[member.HostID]
	return member.Status == "ready" && !off && (!skipBehind || clusterMemberAcknowledges(member))
}

// clusterMemberAcknowledges reports whether a member's acknowledgement and inventory report are
// required: it is ready and not recorded behind (recordClusterMembersBehind).
func clusterMemberAcknowledges(member protocol.ClusterMember) bool {
	return member.Status == "ready" && !member.ReplicaAckExcluded
}

var advanceClusterAuthorityGenerationForPush = advanceClusterAuthorityGeneration

// PushClusterAuthorityReplicas advances and persists this master's authority generation, then
// pushes the current replica to every ready member that is behind. It is single-flight per
// store, safe to call from every probe tick, and safe to retry: a member acknowledges the
// same generation idempotently.
func PushClusterAuthorityReplicas(ctx context.Context, s *Store, timeout time.Duration) error {
	return pushClusterAuthorityReplicas(ctx, s, timeout, false)
}

func isTransientAuthorityPushError(err error) bool {
	return errors.Is(err, errClusterAuthorityReplicaBusy) ||
		errors.Is(err, errClusterAuthorityChangedDuringPush) ||
		errors.Is(err, errClusterMembershipMovedDuringCapture)
}

// pushRequiredClusterAuthorityReplicas pushes the authority replica with all ready members
// required, waiting briefly when a background push is already in flight or another writer
// updates unrelated cluster state (such as applications) mid-push.
func pushRequiredClusterAuthorityReplicas(ctx context.Context, s *Store, timeout time.Duration) error {
	deadline := time.Now().Add(clusterPushBusyWait)
	for {
		err := pushClusterAuthorityReplicas(ctx, s, timeout, true)
		if !isTransientAuthorityPushError(err) || time.Now().After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func pushClusterAuthorityReplicas(ctx context.Context, s *Store, timeout time.Duration, requireCurrentReadyMembers bool) error {
	// The flag comes first, so at most one push per store ever waits for the backup lock;
	// every other caller is turned away as busy instead of queueing behind it.
	clusterReplicaMu.Lock()
	if clusterReplicaPushing[s.dir] {
		clusterReplicaMu.Unlock()
		return errClusterAuthorityReplicaBusy
	}
	clusterReplicaPushing[s.dir] = true
	clusterReplicaMu.Unlock()
	defer func() {
		clusterReplicaMu.Lock()
		delete(clusterReplicaPushing, s.dir)
		clusterReplicaMu.Unlock()
	}()
	if err := reconcileEjectedClusterReferences(ctx, s); err != nil {
		// Resource evidence may be unreadable, but committed revocation still travels.
		return errors.Join(err, repointClusterMembership(ctx, s, nil, timeout))
	}
	// NFS and sanlock preparation is slow when a mount hangs and ctx cannot interrupt it, so
	// it runs before the backup lock: a stalled mount delays this push, never a backup write.
	if err := prepareClusterStorageLeaseForPush(ctx, s); err != nil {
		if ctx.Err() == nil {
			recordClusterReplicaMasterError(s, err)
		}
		return err
	}
	recordClusterReplicaMasterError(s, nil)
	signer, err := clusterCASigner(s)
	if err != nil {
		return err
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil {
		return err
	}
	caKeyPEM := state.CAKeyPEM
	// One pass learns native host generations, one activates the acknowledged
	// lease, and one acknowledges that activation. No other authority mutation
	// is retried here: its writer must submit a fresh push. A membership observation that lands
	// during a capture is the same kind of progress, so the next pass captures again.
	var moved error
	for range 3 {
		replica, digest, err := numberClusterAuthorityReplicaForPush(ctx, s, timeout)
		if errors.Is(err, errClusterMembershipMovedDuringCapture) {
			moved = err
			continue
		}
		if err != nil {
			return err
		}
		moved = nil
		var failed error
		var behind []string
		var targets []protocol.ClusterMember
		for _, member := range replica.Membership.Members {
			if member.HostID == s.State.HostID {
				continue
			}
			if requireCurrentReadyMembers && member.Status == "ready" && member.PeerOrigin == "" &&
				clusterAuthorityReplicaAckRequired(member, clusterHostsPoweredOff(s), false) {
				return errors.New("a ready cluster member has no peer origin")
			}
			if member.Status != "ready" || member.PeerOrigin == "" {
				// A member that is not pushed to must not carry an old streak back in when it rejoins.
				noteClusterReplicaAnswered(s, member.HostID, true)
				continue
			}
			targets = append(targets, member)
		}
		// Members are pushed at once: each joins any new storage-lease lockspace before it
		// acknowledges, which sanlock takes about 20 seconds for.
		errs := make([]error, len(targets))
		var pushes sync.WaitGroup
		for i, member := range targets {
			pushes.Add(1)
			go func() {
				defer pushes.Done()
				errs[i] = pushClusterReplicaToMember(ctx, s, member, replica, digest, caKeyPEM, signer, timeout)
			}()
		}
		pushes.Wait()
		for i, member := range targets {
			if errs[i] != nil {
				recordClusterReplicaAck(s, member.HostID, protocol.ClusterReplicaStatus{Error: clusterReplicaMemberError(member, errs[i])})
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		for i, member := range targets {
			if err = errs[i]; err == nil {
				continue
			}
			// Read after the attempt: a host that answered is required again, even one recorded
			// behind, until it holds the current replica.
			if clusterAuthorityReplicaAckRequired(member, clusterHostsPoweredOff(s), false) {
				if requireCurrentReadyMembers {
					return err
				}
				since, silent := clusterMemberSilentSince(s, member.HostID)
				switch {
				case silent && member.ReplicaAckExcluded:
				case silent && time.Since(since) >= clusterReplicaUnreachableGrace:
					behind = append(behind, member.HostID)
				case failed == nil:
					failed = err
				}
			}
		}
		// The next pass numbers and sends the authority that records them behind. While authority
		// writes are refused (a frozen master change) they cannot be recorded, and are only not waited for.
		if len(behind) != 0 && recordClusterMembersBehind(s, behind) == nil && failed == nil {
			continue
		}
		if failed == nil {
			failed = markClusterStorageLeasePrepared(s, replica.Generation, digest)
		}
		// A missed member is sent the next current root, never an older one.
		keep := ""
		if replica.BackupManifest != nil {
			keep = replica.BackupManifest.SHA256
		}
		if err := gcClusterBackupPages(s, keep); err != nil {
			log.Printf("backup authority page cleanup could not complete: %v", err)
		}
		if failed != nil {
			return failed
		}
		current, currentDigest, err := buildClusterAuthorityReplica(s)
		if err != nil {
			return err
		}
		if currentDigest == digest {
			if err := holdClusterStorageAuthorityLease(ctx, s); err != nil {
				return err
			}
			if err := releaseFormerClusterStorageAuthority(ctx, s); err != nil {
				log.Printf("%v", err)
			}
			return nil
		}
		if !clusterReplicaPushLeaseProgress(replica.ClusterAuthorityReplica, current, digest) {
			return errClusterAuthorityChangedDuringPush
		}
	}
	if moved != nil {
		return moved
	}
	return errors.New("cluster storage lease observations did not settle during the authority replica push; retry it")
}

// Recognize only the two membership observations this push can persist. Restore
// those fields in the newly built copy and require every other signed byte to
// match the authority that members just acknowledged.
func clusterReplicaPushLeaseProgress(previous, current protocol.ClusterAuthorityReplica, digest string) bool {
	before, after := previous.Membership, &current.Membership
	if len(before.Members) != len(after.Members) {
		return false
	}
	// Generations move only forward while the pushed selection is prepared, as
	// recordClusterSanlockHostGeneration records them.
	prepared := before.StorageLease != nil && before.StorageLease.PreparedGeneration != 0
	for i := range before.Members {
		if after.Members[i].HostID != before.Members[i].HostID ||
			prepared && after.Members[i].SanlockHostGeneration < before.Members[i].SanlockHostGeneration {
			return false
		}
		after.Members[i].SanlockHostGeneration = before.Members[i].SanlockHostGeneration
	}
	if before.StorageLease != nil && after.StorageLease != nil {
		if after.StorageLease.PreparedGeneration != before.StorageLease.PreparedGeneration &&
			(before.StorageLease.PreparedGeneration != 0 || after.StorageLease.PreparedGeneration != previous.Generation) {
			return false
		}
		after.StorageLease.PreparedGeneration = before.StorageLease.PreparedGeneration
	}
	var err error
	current.Sections, err = current.SectionDigests()
	if err != nil {
		return false
	}
	normalized, err := current.ContentDigest()
	return err == nil && normalized == digest
}

// prepareClusterStorageLeaseForPush selects and prepares this host's storage lease. It must not
// run under clusterBackupAuthorityMu.
var prepareClusterStorageLeaseForPush = func(ctx context.Context, s *Store) error {
	if err := reconcileClusterStorageLeaseSelection(s); err != nil {
		return err
	}
	membership, err := Membership(s)
	if err != nil {
		return err
	}
	if membership.StorageLease != nil {
		_, err = prepareClusterStorageLeaseHost(ctx, s, membership, true)
	}
	return err
}

// lockClusterBackupAuthority takes clusterBackupAuthorityMu, giving up when ctx ends so a writer
// stuck inside the lock cannot leave a blocked push behind every probe tick.
func lockClusterBackupAuthority(ctx context.Context) error {
	for delay := time.Millisecond; !clusterBackupAuthorityMu.TryLock(); delay = min(2*delay, 50*time.Millisecond) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
	return nil
}

// numberClusterAuthorityReplicaForPush builds the replica, stages its backup pages and numbers it
// in one hold of clusterBackupAuthorityMu, so the pages, the digest and the generation describe
// one backup state. The wait for the lock is bounded by timeout.
func numberClusterAuthorityReplicaForPush(ctx context.Context, s *Store, timeout time.Duration) (clusterAuthorityReplicaPush, string, error) {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	waiting, cancel := context.WithTimeout(ctx, timeout)
	err := lockClusterBackupAuthority(waiting)
	cancel()
	if err != nil {
		return clusterAuthorityReplicaPush{}, "", errors.New("cluster authority replica push could not take the backup authority lock")
	}
	defer clusterBackupAuthorityMu.Unlock()
	replica, digest, err := captureClusterAuthorityReplica(s)
	if err == nil {
		err = stageClusterBackupReplicaPages(s, replica.BackupManifest)
	}
	// Join and eject commit membership before their bond and network writes, which share no
	// lock with capture, so a capture spanning a commit pairs old membership with new bonds.
	var membership protocol.ClusterMembership
	if err == nil {
		membership, err = Membership(s)
	}
	if err == nil && !reflect.DeepEqual(membership, replica.Membership) {
		err = errClusterMembershipMovedDuringCapture
	}
	if err == nil {
		replica.Generation, err = advanceClusterAuthorityGenerationForPush(s, digest)
	}
	return replica, digest, err
}

var errClusterMembershipMovedDuringCapture = errors.New("cluster membership changed during its authority capture; retry it")

var clusterStorageAuthorityLeaseMu sync.Mutex

var setSanlockAuthorityLease = vmhost.SetSanlockAuthorityLease
var ensureSanlockAuthorityResource = vmhost.EnsureSanlockResource

// holdClusterStorageAuthorityLease acquires the single authority resource only after the
// exact lockspaces and membership IDs have been acknowledged and this host's reported
// watchdog is held by wdmd.
var holdClusterStorageAuthorityLease = func(ctx context.Context, s *Store) error {
	return setClusterStorageAuthorityLease(ctx, s, protocol.ClusterMembership{}, true, true)
}

func setClusterStorageAuthorityLease(ctx context.Context, s *Store, membership protocol.ClusterMembership, hold, initialize bool) error {
	if !initialize && membership.StorageLease == nil {
		return nil
	}
	if !clusterStorageAuthorityLeaseMu.TryLock() {
		return errors.New("cluster storage authority lease change is already in progress")
	}
	defer clusterStorageAuthorityLeaseMu.Unlock()
	ctx, release, err := vmhost.WithBondStorageConsumer(ctx, s.dir)
	if err != nil {
		return err
	}
	defer release()
	if initialize {
		clusterPeerMu.Lock()
		state, loadErr := loadClusterPeer(s)
		clusterPeerMu.Unlock()
		if loadErr != nil {
			return loadErr
		}
		membership = state.Membership
		if membership.MasterHostID != s.State.HostID || membership.StorageLease == nil || membership.StorageLease.PreparedGeneration == 0 {
			return nil
		}
		if state.Transfer != nil && (state.Transfer.Frozen || state.Transfer.HandedOff) {
			return nil
		}
	}
	if membership.StorageLease == nil {
		return nil
	}
	lease := membership.StorageLease
	if membership.Valid() != nil || lease.Valid(membership.ClusterID) != nil || lease.PreparedGeneration == 0 {
		return errors.New("cluster storage authority lease is not prepared")
	}
	self, ok := clusterMemberByID(membership, s.State.HostID)
	if !ok || self.Status != "ready" || self.SanlockHostID == 0 || self.SanlockHostGeneration == 0 || self.Watchdog == nil {
		return errors.New("cluster storage authority watchdog configuration is unavailable")
	}
	if hold {
		if !initialize {
			generation, err := prepareClusterStorageLeaseHost(ctx, s, membership, false)
			if err != nil {
				return err
			}
			if generation != self.SanlockHostGeneration {
				return errors.New("cluster storage authority host lease generation changed")
			}
		} else if _, err := checkSanlockWatchdogReady(ctx, *self.Watchdog); err != nil {
			return errors.New("cluster storage authority lease needs this host's watchdog held by wdmd")
		}
	}
	var repository *protocol.ClusterStorageLeaseRepository
	for i := range lease.Repositories {
		if lease.Repositories[i].RepositoryID == lease.AuthorityRepositoryID {
			repository = &lease.Repositories[i]
			break
		}
	}
	if repository == nil {
		return errors.New("cluster storage authority repository is unavailable")
	}
	registrations, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		return errors.New("cluster storage authority repository state is unavailable")
	}
	for _, storage := range registrations {
		if storage.ID != repository.RepositoryID || storage.Tombstone || storage.Generation != repository.RepositoryGeneration ||
			storage.Identity.String() != repository.RepositoryIdentity.String() || !clusterNFSIdentity(storage.Identity) || !protocol.IsClusterSharedStorage(storage) {
			continue
		}
		storage, err = validateClusterLeaseStorageAccess(ctx, storage)
		if err != nil || storage.Identity.String() != repository.RepositoryIdentity.String() {
			return errors.New("cluster storage authority repository is not mounted with the recorded NFS identity")
		}
		resource, err := vmhost.SanlockAuthorityLease(membership.ClusterID, repository.Lockspace, storage.Path)
		if err != nil {
			return errors.New("cluster storage authority resource path is invalid")
		}
		if hold {
			create := false
			if initialize {
				if _, statErr := os.Lstat(resource.Path); os.IsNotExist(statErr) {
					create = true
				} else if statErr != nil {
					return errors.New("cluster storage authority resource state is unavailable")
				}
			}
			if err = ensureSanlockAuthorityResource(ctx, vmhost.SanlockResourceConfig{
				SanlockResource: resource, Initialize: create, MasterAuthorized: create,
			}); err != nil {
				return err
			}
		}
		expected := vmhost.SanlockAuthorityReleased
		if hold {
			expected = vmhost.SanlockAuthorityHeld
		}
		status, err := setSanlockAuthorityLease(ctx, resource, hold)
		if err != nil || status.State != expected {
			return fmt.Errorf("cluster storage authority lease is not confirmed %s", expected)
		}
		return nil
	}
	return errors.New("cluster storage authority repository does not match this host's applied registration")
}

// clusterAuthorityReleased is the selection, by store directory, whose former authority leases
// this master has released since Core started.
var clusterAuthorityReleased = struct {
	sync.Mutex
	selection map[string]string
}{selection: map[string]string{}}

// releaseFormerClusterStorageAuthority releases this master's authority lease on every NFS
// repository the prepared selection does not name as authority: one the authority moved off,
// or any while no lease is selected. Handover releases only the current authority lease, so a
// former one would otherwise keep that repository's lockspace and mount busy. A push calls it
// once it holds the new authority lease. Promotion and handover only take the authority lease
// of the prepared selection, so a lease on any other repository protects nothing.
func releaseFormerClusterStorageAuthority(ctx context.Context, s *Store) error {
	// The membership is read under the lease lock, so a lease taken meanwhile is never released.
	clusterStorageAuthorityLeaseMu.Lock()
	defer clusterStorageAuthorityLeaseMu.Unlock()
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return nil
	}
	lease, selection, authority := membership.StorageLease, "none", ""
	if lease != nil {
		if lease.PreparedGeneration == 0 {
			return nil
		}
		authority = lease.AuthorityRepositoryID
		selection = authority + "@" + strconv.FormatUint(lease.PreparedGeneration, 10)
	}
	clusterAuthorityReleased.Lock()
	done := clusterAuthorityReleased.selection[s.dir] == selection
	clusterAuthorityReleased.Unlock()
	if done {
		return nil
	}
	registrations, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		return errors.New("the cluster master's former storage leases wait for its storage state")
	}
	for _, storage := range registrations {
		if storage.Tombstone || storage.ID == authority || storage.Kind != protocol.StorageKindNFS || !protocol.IsClusterSharedStorage(storage) {
			continue
		}
		resource, err := vmhost.SanlockAuthorityLease(membership.ClusterID, protocol.ClusterStorageLeaseLockspaceName(membership.ClusterID, storage.ID), storage.Path)
		if err == nil {
			var status vmhost.SanlockAuthorityStatus
			status, err = setSanlockAuthorityLease(ctx, resource, false)
			if err == nil && status.State != vmhost.SanlockAuthorityReleased {
				err = errors.New("its release is unconfirmed")
			}
		}
		if err != nil {
			return fmt.Errorf("the cluster master's former storage lease on %s could not be released: %w", storage.Name, err)
		}
	}
	clusterAuthorityReleased.Lock()
	clusterAuthorityReleased.selection[s.dir] = selection
	clusterAuthorityReleased.Unlock()
	return nil
}

// markClusterStorageLeasePrepared enables the durable lease record only after every ready
// member has acknowledged the exact authority replica containing its IDs and lockspace.
func markClusterStorageLeasePrepared(s *Store, generation uint64, digest string) error {
	_, currentDigest, err := buildClusterAuthorityReplica(s)
	if err != nil {
		return err
	}
	if currentDigest != digest {
		// A member reported a new native host generation during this push. That
		// durable observation advances authority; all ready members must ACK it first.
		return nil
	}
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil || state.Membership.Valid() != nil || state.Membership.MasterHostID != s.State.HostID {
		return errors.New("cluster membership is unavailable for storage-lease preparation")
	}
	lease := state.Membership.StorageLease
	if lease == nil || lease.PreparedGeneration != 0 {
		return nil
	}
	for _, member := range state.Membership.Members {
		if member.Status != "ready" {
			continue
		}
		if member.SanlockHostID == 0 || member.SanlockHostID > protocol.ClusterSanlockMaxHostID {
			return errors.New("storage-lease host IDs are not assigned to every ready member")
		}
		// A member recorded behind is still required: it never joins the lockspace, so its free
		// sanlock slot would read as "not running" to a later powered-off confirmation.
		if member.HostID == s.State.HostID {
			continue
		}
		if member.PeerOrigin == "" || !clusterReplicaPostAckMatches(s, member.HostID, generation, digest) {
			return errors.New("every ready member must acknowledge the storage-lease host IDs and lockspace before activation")
		}
	}
	if err = clusterAuthorityWritable(state); err != nil {
		return err
	}
	lease.PreparedGeneration = generation
	return saveClusterPeer(s, state)
}

func pushClusterReplicaToMember(ctx context.Context, s *Store, member protocol.ClusterMember, replica clusterAuthorityReplicaPush, digest, caKeyPEM string, signer *ecdsa.PrivateKey, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	reachTimeout := timeout
	if replica.BackupManifest != nil {
		// The probe's short budget is for reaching a member, not for a member verifying tens of MiB of pages.
		timeout = max(timeout, clusterBackupPushBudget)
	}
	client, err := ClusterMemberPeerClient(s, member.PeerOrigin, member.HostID)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	// The caller's budget (the context below) bounds the push; the client's own 15 s cap
	// would cut off a member still verifying a large authority the caller allowed time for.
	client.Timeout = 0
	work, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// The status read is also how this master learns the member's certified public key
	// for the wrap: the transport already pinned that certificate to this exact
	// membership record, so nothing else has to be trusted to address the sealed key.
	// A member that does not answer this read must not hold the long page budget, or the
	// healthy members behind it wait that long for their turn.
	reach, cancelReach := context.WithTimeout(work, reachTimeout)
	defer cancelReach()
	request, err := http.NewRequestWithContext(reach, http.MethodGet, strings.TrimRight(member.PeerOrigin, "/")+clusterReplicaPath, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	var identity clusterPeerIdentityError
	if err != nil {
		// Only no answer at all counts; a peer failing its identity check is misconfigured, not off.
		if ctx.Err() == nil && !errors.As(err, &identity) {
			noteClusterReplicaAnswered(s, member.HostID, false)
		}
		return err
	}
	noteClusterReplicaAnswered(s, member.HostID, true)
	var status protocol.ClusterReplicaStatus
	decodeErr := json.NewDecoder(io.LimitReader(response.Body, 1<<16)).Decode(&status)
	code := response.StatusCode
	peerCertificates := response.TLS
	response.Body.Close()
	if code != http.StatusOK || decodeErr != nil || peerCertificates == nil || len(peerCertificates.PeerCertificates) == 0 {
		return errors.New("cluster member did not report its authority replica")
	}
	if clusterReplicaPostAckMatches(s, member.HostID, replica.Generation, digest) &&
		status.Verified && status.Error == "" && status.Generation == replica.Generation && status.Digest == digest {
		// The member already holds this generation; this read is the fresh acknowledgement,
		// or the master's check goes stale a minute after every push.
		recordClusterReplicaAck(s, member.HostID, status)
		return nil
	}
	key, ok := peerCertificates.PeerCertificates[0].PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("cluster member peer certificate cannot receive a wrapped cluster CA key")
	}
	addressed := replica.ClusterAuthorityReplica
	addressed.MemberHostID, addressed.CreatedAt = member.HostID, time.Now().UTC()
	if addressed.CAKeyWrapped, err = wrapClusterCAKey(caKeyPEM, replica.ClusterID, member.HostID, replica.Generation, key); err != nil {
		return err
	}
	if addressed.CrossSiteWrapped, err = sealCrossSiteJobs(replica.crossSite, replica.ClusterID, member.HostID, replica.Generation, key); err != nil {
		return err
	}
	if err = signClusterAuthorityReplica(signer, &addressed); err != nil {
		return err
	}
	if manifest := addressed.BackupManifest; manifest != nil {
		post := func(upload clusterBackupPageUpload) (*http.Response, error) {
			body, err := json.Marshal(upload)
			if err != nil {
				return nil, err
			}
			request, err := http.NewRequestWithContext(work, http.MethodPost, strings.TrimRight(member.PeerOrigin, "/")+clusterBackupPagePath, bytes.NewReader(body))
			if err != nil {
				return nil, err
			}
			request.Header.Set("Content-Type", "application/json")
			return client.Do(request)
		}
		// The signed replica is sent once to open the session; pages name only its root.
		opened, openErr := post(clusterBackupPageUpload{Replica: &addressed, Index: -1})
		if openErr != nil {
			return openErr
		}
		var progress clusterBackupPageProgress
		if opened.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(opened.Body, 1<<12)).Decode(&progress) != nil {
			_ = opened.Body.Close()
			return errors.New("cluster member did not report backup authority page progress")
		}
		_ = opened.Body.Close()
		if progress.NextIndex < 0 || progress.NextIndex > manifest.PageCount {
			return errors.New("cluster member reported invalid backup authority page progress")
		}
		for index := progress.NextIndex; index < manifest.PageCount; index++ {
			page, pageErr := readClusterBackupPage(s, manifest, index)
			if pageErr != nil {
				forgetStagedClusterBackupRoot(s) // Verify the whole root again on the next push.
				return pageErr
			}
			reuseResponse, reuseErr := post(clusterBackupPageUpload{ManifestSHA256: manifest.SHA256, Index: index, ReuseSHA256: clusterBackupHash(page)})
			if reuseErr != nil {
				return reuseErr
			}
			_ = reuseResponse.Body.Close()
			if reuseResponse.StatusCode == http.StatusNoContent {
				continue
			}
			if reuseResponse.StatusCode != http.StatusNotFound {
				return errors.New("cluster member refused backup authority page reuse")
			}
			pageResponse, pageErr := post(clusterBackupPageUpload{ManifestSHA256: manifest.SHA256, Index: index, Data: page})
			if pageErr != nil {
				return pageErr
			}
			_ = pageResponse.Body.Close()
			if pageResponse.StatusCode != http.StatusNoContent {
				return errors.New("cluster member refused a backup authority page")
			}
		}
	}
	body, err := json.Marshal(addressed)
	if err != nil {
		return err
	}
	if len(body) > protocol.ClusterReplicaLimit {
		return errors.New("cluster authority replica exceeds the peer body limit")
	}
	request, err = http.NewRequestWithContext(work, http.MethodPost, strings.TrimRight(member.PeerOrigin, "/")+clusterReplicaPath, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err = client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	var ack protocol.ClusterReplicaAck
	if json.NewDecoder(io.LimitReader(response.Body, 1<<16)).Decode(&ack) != nil {
		return errors.New("cluster member did not acknowledge the authority replica")
	}
	if response.StatusCode != http.StatusOK || !ack.Verified || ack.Generation != replica.Generation || ack.Digest != digest {
		forgetStagedClusterBackupRoot(s) // A refusal may name pages the master staged wrongly.
		refusal := errors.New("cluster member refused the authority replica")
		if ack.Error != "" {
			refusal = errors.New(ack.Error)
		}
		return refusal
	}
	if replica.Membership.StorageLease != nil {
		if ack.SanlockHostGeneration == 0 {
			return errors.New("cluster member acknowledged the replica without joining the authority sanlock lockspace")
		}
		if err = recordClusterSanlockHostGeneration(s, member.HostID, ack.SanlockHostGeneration); err != nil {
			return err
		}
	}
	postAck := protocol.ClusterReplicaStatus{
		Generation: ack.Generation, Digest: ack.Digest, MasterHostID: s.State.HostID,
		SignedAt: addressed.CreatedAt, Verified: true,
	}
	recordClusterReplicaPostAck(s, member.HostID, postAck)
	recordClusterReplicaAck(s, member.HostID, postAck)
	return nil
}

func recordClusterSanlockHostGeneration(s *Store, hostID string, generation uint64) error {
	if generation == 0 {
		return errors.New("sanlock host generation is unavailable")
	}
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil || state.Membership.MasterHostID != s.State.HostID {
		return errors.New("cluster master membership is unavailable")
	}
	for i := range state.Membership.Members {
		member := &state.Membership.Members[i]
		if member.HostID != hostID {
			continue
		}
		// A generation counts joins of one lockspace, so it only moves forward while the
		// selection is prepared. A changed selection is unprepared and may name a new authority
		// lockspace, where every generation restarts; the acknowledgements that prepare it
		// carry the generations it starts from.
		lease := state.Membership.StorageLease
		if member.SanlockHostID == 0 || lease != nil && lease.PreparedGeneration != 0 && generation < member.SanlockHostGeneration {
			return errors.New("cluster member reported an invalid sanlock host generation")
		}
		if member.SanlockHostGeneration == generation {
			return nil
		}
		if err = clusterAuthorityWritable(state); err != nil {
			return err
		}
		member.SanlockHostGeneration = generation
		return saveClusterPeer(s, state)
	}
	return errors.New("sanlock host generation names a nonmember")
}

// Replicas carry the master's observations, while members refresh their local
// membership independently. Compare authority identities, not display, liveness
// or maintenance fields that may legitimately differ at the same generation.
func clusterVMReplicaAuthorityCurrent(s *Store, membership protocol.ClusterMembership, stored *clusterReplicaRecord) bool {
	if stored == nil || !stored.Verified || membership.Valid() != nil {
		return false
	}
	replica := stored.Replica
	if replica.ClusterID != s.State.ClusterID || replica.ClusterID != membership.ClusterID ||
		replica.MasterHostID != membership.MasterHostID || replica.MemberHostID != s.State.HostID ||
		replica.Membership.Valid() != nil || replica.Membership.ClusterID != membership.ClusterID ||
		replica.Membership.MasterHostID != membership.MasterHostID || replica.Membership.Generation != membership.Generation {
		return false
	}
	for _, host := range []string{membership.MasterHostID, s.State.HostID} {
		local, localOK := clusterMemberByID(membership, host)
		captured, capturedOK := clusterMemberByID(replica.Membership, host)
		if !localOK || !capturedOK || local.Status != "ready" || captured.Status != "ready" ||
			local.CertificateSHA256 != captured.CertificateSHA256 || local.Generation != captured.Generation ||
			local.SanlockHostID != captured.SanlockHostID {
			return false
		}
	}
	return true
}
