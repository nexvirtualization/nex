// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// ClusterMember is a Core-master-owned membership record.  The Controller mirrors it from
// inventory; it must not infer membership from which hosts happen to be connected.
// ObservedAt is when the master admitted the member, or created the cluster for its founding
// host.  Nothing rewrites it afterwards, so it is the member's join time.
type ClusterMember struct {
	HostID string `json:"host_id"`
	// Hostname is reported by this Core when it initialises or joins a cluster; it is omitted
	// when the host reported none, and nothing backfills it.
	Hostname string `json:"hostname,omitempty"`
	// SanlockHostID is assigned once by the cluster master and remains stable for this
	// membership identity. Sanlock host IDs are 1..2000; zero means this member has no
	// assigned ID and cannot participate in storage leases.
	SanlockHostID uint64 `json:"sanlock_host_id,omitempty"`
	// SanlockHostGeneration is the last native sanlock generation this host itself observed
	// while its exact lease ID was live in the current authority lockspace. Before holding the
	// authority lease, a host checks its own live generation against it.
	SanlockHostGeneration uint64    `json:"sanlock_host_generation,omitempty"`
	CertificateSHA256     string    `json:"certificate_sha256"`
	Generation            uint64    `json:"generation"`
	Status                string    `json:"status"`
	ObservedAt            time.Time `json:"observed_at"`
	Error                 string    `json:"error,omitempty"`
	PeerOrigin            string    `json:"peer_origin,omitempty"`
	// ReplicaAckExcluded records a member behind: one an operator confirmed powered off for a
	// promotion, or one whose replica pushes went unanswered for the master's grace period. It
	// keeps its membership and VM ownership, but no acknowledgement or inventory report of its
	// own is required (VM moves still require it) and the master admits no start from it.
	// The current master still attempts delivery, and only clears this after the host
	// has adopted the current replica and its current-generation VM inventory is accepted.
	// This authority field is covered by the signed replica digest but does not advance
	// membership generation: it changes no identity, role, or master re-point target.
	ReplicaAckExcluded bool `json:"replica_ack_excluded,omitempty"`
	// Maintenance is the master's durable drain intent for this host: it refuses new
	// placements and new starts there and changes nothing that is already running.  It is
	// deliberately outside the generation equality rule below, so draining a host never
	// invalidates an in-flight placement, a published inventory or a peer generation check.
	// MaintenanceSince is always present and is the zero time when Maintenance is false,
	// in the manner of ObservedAt above: a time.Time cannot be omitted when it is zero,
	// and a member that reports a zero time is one that is not drained.
	Maintenance      bool       `json:"maintenance,omitempty"`
	MaintenanceSince time.Time  `json:"maintenance_since"`
	Power            *HostPower `json:"power,omitempty"`
	// ReplicaGeneration, ReplicaDigest and ReplicaObservedAt are the master's observation
	// of what this member acknowledged holding of the signed authority replica.  They are
	// memory-only observations overlaid on the reported copy of this record, never part of
	// the durable membership and never an input to the generation equality rule below: a
	// member that has not acknowledged anything is reported at generation 0, honestly.
	ReplicaGeneration uint64    `json:"replica_generation,omitempty"`
	ReplicaDigest     string    `json:"replica_digest,omitempty"`
	ReplicaError      string    `json:"replica_error,omitempty"`
	ReplicaObservedAt time.Time `json:"replica_observed_at"`
	// Watchdog is this host's own report of the watchdog device it has, read from sysfs
	// while it was alive. NFS storage leases need one on every ready member. It is a
	// slow-changing capability rather than a running observation: it is written only when
	// the finding changes, and it carries no timestamp. A member that reports none stays nil,
	// which is "not reported" and never counts.
	Watchdog *ClusterHostWatchdog `json:"watchdog,omitempty"`
}

// ValidClusterHostname accepts a printable display name: operators see it, and a member
// reports its own, so control, format (bidi) and edge whitespace characters are refused.
func ValidClusterHostname(name string) bool {
	return name != "" && strings.TrimSpace(name) == name && len(name) <= 200 && utf8.ValidString(name) &&
		!strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) })
}

// ClusterMembership is retained by the master and copied to a member only after the member
// proves the master's certificate-bound identity.  Generation prevents an old peer request
// from resurrecting an ejected member.
type ClusterMembership struct {
	Name        string   `json:"name,omitempty"`
	BackupNames []string `json:"backup_names,omitempty"`
	// BackupSites are the site names this cluster's backup repositories were registered with,
	// so its points under a site's earlier folder stay its own after a rename.
	BackupSites  []string                        `json:"backup_sites,omitempty"`
	Renames      map[string]ClusterRenameRequest `json:"renames,omitempty"`
	ClusterID    string                          `json:"cluster_id"`
	MasterHostID string                          `json:"master_host_id"`
	Generation   uint64                          `json:"generation"`
	Members      []ClusterMember                 `json:"members"`

	// NextSanlockHostID is a monotonic allocator watermark. It prevents a lease ID
	// from being reused after an ejected membership row is replaced by a rejoin.
	NextSanlockHostID uint64 `json:"next_sanlock_host_id,omitempty"`
	// StorageLease is the master's durable choice of the exact shared NFS repository
	// whose native sanlock lockspace protects cluster authority.
	StorageLease *ClusterStorageLeaseConfig `json:"storage_lease,omitempty"`
	// HA is the cluster's HA setting; nil means HA is off.
	HA *ClusterHA `json:"ha,omitempty"`
	// Apps is the cluster's applications setting; nil means nothing was ever set.
	Apps *ClusterApps `json:"apps,omitempty"`
	// Keep SnapshotVolumeGrowth for one rollout to verify signed memberships
	// from older masters that set it. Its value is otherwise ignored.
	SnapshotVolumeGrowth bool `json:"snapshot_volume_growth,omitempty"`
	// TagColours maps a tag to its #rrggbb colour. While it is not empty, only a Core with
	// cluster-tag-colours-v1 may join or become master, so no Core drops it on a rewrite.
	TagColours map[string]string `json:"tag_colours,omitempty"`
}

const ClusterSanlockMaxHostID uint64 = 2000

// ClusterStorageLeaseLockspaceName binds a short native sanlock name to exactly one cluster
// repository. The full IDs remain in the durable record; the digest avoids truncation.
func ClusterStorageLeaseLockspaceName(clusterID, repositoryID string) string {
	digest := sha256.Sum256([]byte("nex-storage-lease-v1\x00" + clusterID + "\x00" + repositoryID))
	return "nex" + hex.EncodeToString(digest[:22])
}

type ClusterStorageLeaseRepository struct {
	RepositoryID         string          `json:"repository_id"`
	RepositoryGeneration uint64          `json:"repository_generation"`
	RepositoryIdentity   StorageIdentity `json:"repository_identity"`
	Lockspace            string          `json:"lockspace"`
}

type ClusterStorageLeaseConfig struct {
	Repositories          []ClusterStorageLeaseRepository `json:"repositories"`
	AuthorityRepositoryID string                          `json:"authority_repository_id"`
	IOTimeoutSeconds      int                             `json:"io_timeout_seconds"`
	HostDeadSeconds       int                             `json:"host_dead_seconds"`
	FenceTimeoutSeconds   int                             `json:"fence_timeout_seconds"`
	// PreparedGeneration is the authority generation whose exact lease config and
	// host IDs every ready member acknowledged before the master enabled lease use.
	PreparedGeneration uint64 `json:"prepared_generation,omitempty"`
}

func (c ClusterStorageLeaseConfig) Valid(clusterID string) error {
	if len(c.Repositories) == 0 || len(c.Repositories) > 64 || c.IOTimeoutSeconds <= 0 || c.IOTimeoutSeconds > 600 || c.HostDeadSeconds <= 0 || c.FenceTimeoutSeconds < c.HostDeadSeconds ||
		c.FenceTimeoutSeconds > 86400 {
		return errors.New("cluster storage-lease repository or timing record is invalid")
	}
	seen, authority := map[string]bool{}, false
	previous := ""
	for _, repository := range c.Repositories {
		identity := repository.RepositoryIdentity.NFS
		if !storageOpaqueID.MatchString(repository.RepositoryID) || repository.RepositoryGeneration == 0 ||
			identity == nil || repository.RepositoryIdentity.count() != 1 || identity.Server == "" || identity.Export == "" || identity.FilesystemID == "" ||
			repository.Lockspace != ClusterStorageLeaseLockspaceName(clusterID, repository.RepositoryID) || seen[repository.RepositoryID] ||
			previous != "" && previous >= repository.RepositoryID {
			return errors.New("cluster storage-lease repository record is invalid")
		}
		seen[repository.RepositoryID] = true
		previous = repository.RepositoryID
		authority = authority || repository.RepositoryID == c.AuthorityRepositoryID
	}
	if !authority {
		return errors.New("cluster storage-lease authority repository is not configured")
	}
	return nil
}

// DefaultClusterPeerPort is the port a Core's cluster-peer listener binds unless configured
// otherwise; a Controller assumes it only for a host that does not report its peer origin.
const DefaultClusterPeerPort = 9444

// ClusterTransferLimit bounds one transfer body.  A notice carries one membership record and
// nothing else, so it is far smaller than a replica.
const ClusterTransferLimit = 256 << 10

// ClusterAuthorityNotice records a transfer in two notices. Each host verifies
// both signatures against its existing cluster CA.
//
// The outgoing master signs a handoff naming the target and frozen authority
// generation. Membership is empty. The target needs a replica at that exact generation.
//
// The new master signs the new membership with the transferred CA key. All other
// hosts, including the outgoing master, require a strictly higher membership generation.
type ClusterAuthorityNotice struct {
	ClusterID   string `json:"cluster_id"`
	OperationID string `json:"operation_id"`
	Action      string `json:"action"` // promote or eject
	// FromHostID issued this notice; ToHostID is the host it addresses.  TargetHostID is
	// the transfer's subject: the promoted host, or the ejected one.
	FromHostID          string            `json:"from_host_id"`
	ToHostID            string            `json:"to_host_id"`
	TargetHostID        string            `json:"target_host_id"`
	AuthorityGeneration uint64            `json:"authority_generation"`
	Membership          ClusterMembership `json:"membership"`
	IssuedAt            time.Time         `json:"issued_at"`
	Signature           string            `json:"signature,omitempty"`
}

// SigningBytes is the whole notice but its signature.
func (n ClusterAuthorityNotice) SigningBytes() ([]byte, error) {
	return signingBytesClearSignature(n, func(v *ClusterAuthorityNotice) { v.Signature = "" })
}

func (n ClusterAuthorityNotice) Valid() error {
	if n.ClusterID == "" || len(n.ClusterID) > 128 || n.OperationID == "" || len(n.OperationID) > 128 {
		return errors.New("cluster authority notice requires a cluster and an operation")
	}
	if n.Action != "promote" && n.Action != "eject" {
		return errors.New("cluster authority notice action is not a master change or an eject")
	}
	for _, host := range []string{n.FromHostID, n.ToHostID, n.TargetHostID} {
		if host == "" || len(host) > 128 {
			return errors.New("cluster authority notice requires issuing, addressed and target hosts")
		}
	}
	if n.AuthorityGeneration == 0 {
		return errors.New("cluster authority notice requires an authority generation")
	}
	if n.Signature == "" || len(n.Signature) > 1024 {
		return errors.New("cluster authority notice is not signed")
	}
	return nil
}

// ClusterTransferRequest is one step of a transfer, addressed to one peer.  Every action is
// idempotent by operation ID: the same request repeated after a lost reply returns the same
// answer and performs the step at most once.
type ClusterTransferRequest struct {
	OperationID string                 `json:"operation_id"`
	Action      string                 `json:"action"` // activate, abort, repoint or leave
	Notice      ClusterAuthorityNotice `json:"notice"`
}

func (r ClusterTransferRequest) Valid() error {
	if r.OperationID == "" || len(r.OperationID) > 128 {
		return errors.New("cluster transfer requires an operation")
	}
	switch r.Action {
	case "activate", "repoint", "leave":
		if err := r.Notice.Valid(); err != nil {
			return err
		}
		if r.Notice.OperationID != r.OperationID {
			return errors.New("cluster transfer notice names another operation")
		}
		return nil
	case "abort":
		return nil
	}
	return errors.New("invalid cluster transfer action")
}

// ClusterTransferReply is the addressed host's own answer.  Activated is the fact an abort
// needs: whether this host had already adopted the authority, decided once under its own
// lock, so an abort and an activation can never both succeed.
type ClusterTransferReply struct {
	HostID               string `json:"host_id"`
	OperationID          string `json:"operation_id"`
	Action               string `json:"action"`
	Accepted             bool   `json:"accepted"`
	Activated            bool   `json:"activated,omitempty"`
	AuthorityGeneration  uint64 `json:"authority_generation,omitempty"`
	MembershipGeneration uint64 `json:"membership_generation,omitempty"`
	// Notice is the new master's signed re-point notice, returned with an accepted
	// activation so the outgoing master demotes itself on signed evidence, not on its own
	// assumption that the activation worked.
	Notice *ClusterAuthorityNotice `json:"notice,omitempty"`
	Error  string                  `json:"error,omitempty"`
}

// ClusterAuthorityStatus is the read-only authority probe every host answers to any holder of
// a cluster certificate.  It is how a returning or restarted host discovers that it has been
// superseded or ejected, and how a host that missed a re-point finds the current master
// without trusting a stale one: the notice below is signed, and a probe answer alone
// changes nothing.
type ClusterAuthorityStatus struct {
	HostID               string `json:"host_id"`
	ClusterID            string `json:"cluster_id"`
	Role                 string `json:"role"` // master or member
	MasterHostID         string `json:"master_host_id"`
	MasterPeerOrigin     string `json:"master_peer_origin,omitempty"`
	AuthorityGeneration  uint64 `json:"authority_generation"`
	MembershipGeneration uint64 `json:"membership_generation"`
	ReplicaGeneration    uint64 `json:"replica_generation"`
	ReplicaVerified      bool   `json:"replica_verified"`
	Frozen               bool   `json:"frozen"`
	HandedOff            bool   `json:"handed_off"`
	// CallerStatus is the membership status this host holds for the calling certificate:
	// ready, pending, failed, ejected, or empty when it names no member at all.
	CallerStatus string                  `json:"caller_status,omitempty"`
	Transfer     *ClusterTransferStatus  `json:"transfer,omitempty"`
	Notice       *ClusterAuthorityNotice `json:"notice,omitempty"`
	// Restricted is this host's own refusal to act on cluster authority: it is set while the
	// host cannot prove it holds the cluster's current authority, and every start path,
	// placement admission and authority write on it is refused meanwhile.
	Restricted *ClusterRestrictedStatus `json:"restricted,omitempty"`
	// VMs is this host's own view of the VM definitions it owns, answered only when the
	// caller asks for it (`?vms=1`).  It is the accepted-ownership evidence a promotion
	// candidate needs from a reachable owner, read from that host's own managed journal.
	VMs []ClusterVMOwnership `json:"vms,omitempty"`
	// VMsReported separates "this host defines no VM" from "this host could not read its
	// own record": an empty list means the first only when this is true.
	VMsReported bool      `json:"vms_reported,omitempty"`
	ObservedAt  time.Time `json:"observed_at"`
}

// ClusterVMOwnership is a host's own VM ownership evidence, or the master's durable
// cluster-wide owner/definition projection in managed inventory. Epoch is
// deliberately absent: the execution epoch is the master's number and a member never holds
// it, so a member could only repeat it back rather than confirm it.
type ClusterVMOwnership struct {
	VMID      string `json:"vm_id"`
	HostID    string `json:"host_id"`
	Revision  int    `json:"revision"`
	ClusterID string `json:"cluster_id,omitempty"`
	// Spec is the master's complete durable definition for Controller adoption, not
	// a runtime observation or permission to execute the VM. Peer owner evidence omits it.
	Spec *VMCreateSpec `json:"spec,omitempty"`
	// Deleted marks the owner's durable vm-delete tombstone: the VM was deleted here and
	// can never be defined again, which is positive evidence rather than plain absence.
	Deleted bool `json:"deleted,omitempty"`
	// SourceClusterID is the cluster a recovered VM came from, so its old backups still belong to
	// it.
	SourceClusterID string `json:"source_cluster_id,omitempty"`
	// Conflict is set by the master when another member also defines this VM's ID, or another
	// recorded VM uses one of its MAC addresses; restores made while the master was away can
	// cause either. Nothing is changed.
	Conflict string `json:"conflict,omitempty"`
}

// ClusterRestrictedStatus is a Core-enforced state, not a Controller flag: a host that cannot
// prove it holds the cluster's current authority refuses every start path, placement admission
// and authority write until it has reconciled, whether or not a Controller is connected.
// Stop, power-off, local console and recovery access and reporting keep working.
type ClusterRestrictedStatus struct {
	// Kind is the structural form of Reason, so no caller has to match on the sentence:
	// "superseded" is a host that found a higher authority elsewhere.
	Kind   string    `json:"kind,omitempty"`
	Reason string    `json:"reason"`
	Since  time.Time `json:"since"`
	// Conflicts names the VMs this host still defines that the current cluster master records
	// as running elsewhere.  A conflict is never resolved by guessing: the host stays
	// restricted and reports it.
	Conflicts  []string  `json:"conflicts,omitempty"`
	ObservedAt time.Time `json:"observed_at"`
}

// ClusterPromotionCheck is one named check of the promotion proof.  Status is passed, blocked
// or unknown; unknown is an honest "this could not be established", which blocks a
// promotion exactly as a refusal does and is reported differently so an operator can tell
// a refusal from an outage.
type ClusterPromotionCheck struct {
	Name   string   `json:"name"` // replica-integrity, replica-supremacy, accepted-ownership, old-master-exclusion
	Status string   `json:"status"`
	Reason string   `json:"reason,omitempty"`
	Hosts  []string `json:"hosts,omitempty"`
	VMs    []string `json:"vms,omitempty"`
}

// ClusterPromotionHost is one probed host of the replica's membership, as the candidate found
// it.  An unreachable host is reported unreachable, never assumed stopped.
type ClusterPromotionHost struct {
	HostID               string `json:"host_id"`
	Reachable            bool   `json:"reachable"`
	Role                 string `json:"role,omitempty"`
	AuthorityGeneration  uint64 `json:"authority_generation,omitempty"`
	ReplicaGeneration    uint64 `json:"replica_generation,omitempty"`
	MembershipGeneration uint64 `json:"membership_generation,omitempty"`
	// Blocks is this host's own answer to "does this host stop the promotion as things
	// stand": an unreachable member that could have been promoted itself, or a reachable one
	// that disagrees. An unreachable blocking host appears in the verdict's FenceHostIDs,
	// which the operator confirms are powered off.
	Blocks bool   `json:"blocks"`
	Error  string `json:"error,omitempty"`
}

// ClusterPromotionVM is one VM record of the replica, classified: confirmed by its reachable
// owner, fenced (its owner is a host the operator confirmed powered off), or blocked.  A
// blocked VM never blocks the cluster's promotion; it stays visible and unstartable until it
// is reconciled.
type ClusterPromotionVM struct {
	VMID   string `json:"vm_id"`
	HostID string `json:"host_id"`
	State  string `json:"state"` // confirmed, fenced or blocked
	Reason string `json:"reason,omitempty"`
}

// ClusterPromotionVerdict is the candidate Core's whole structured answer, computed on Core
// from its own replica and its own live probes.  A preflight returns it without changing
// anything, so an operator sees exactly what blocks before confirming that hosts are off.
type ClusterPromotionVerdict struct {
	ClusterID           string `json:"cluster_id"`
	CandidateHostID     string `json:"candidate_host_id"`
	OldMasterHostID     string `json:"old_master_host_id,omitempty"`
	OperationID         string `json:"operation_id,omitempty"`
	AuthorityGeneration uint64 `json:"authority_generation"`
	// CanPromote is true only when the whole proof holds right now, the operator's
	// confirmation included. A preflight carries no confirmation, so it is false there:
	// that is an honest "not confirmed", not a refusal.
	CanPromote bool `json:"can_promote"`
	// ReadyToFence is the state a caller offers the operator the promotion in: every check
	// but the exclusion has passed, and the exclusion is open only because nobody has yet
	// confirmed that the hosts in FenceHostIDs are powered off.
	ReadyToFence bool `json:"ready_to_fence"`
	// FenceHostIDs is every host the operator must power off and confirm, sorted: the old
	// master, and every other unreachable ready member that holds the replica. The promotion
	// command must carry it back verbatim.
	FenceHostIDs []string                `json:"fence_host_ids,omitempty"`
	Checks       []ClusterPromotionCheck `json:"checks,omitempty"`
	Hosts        []ClusterPromotionHost  `json:"hosts,omitempty"`
	VMs          []ClusterPromotionVM    `json:"vms,omitempty"`
	Blocking     []string                `json:"blocking,omitempty"`
	ObservedAt   time.Time               `json:"observed_at"`
}

// ClusterPromotionStatus is the candidate's durable promotion, for inventory.  Verdict is the
// last computed one; it is recomputed rather than stored, because a verdict is an
// observation with a lifetime, not a record.
type ClusterPromotionStatus struct {
	OperationID string                   `json:"operation_id,omitempty"`
	Stage       string                   `json:"stage,omitempty"`
	Status      string                   `json:"status,omitempty"` // pending, succeeded, failed or needs_attention
	Error       string                   `json:"error,omitempty"`
	Verdict     *ClusterPromotionVerdict `json:"verdict,omitempty"`
	// Cancellable is the same Core-computed answer ClusterTransferStatus carries.  A promotion
	// can only go forward once recorded, so it is never true; it is reported rather than
	// inferred so a caller reads one field for every kind of transfer.
	Cancellable bool      `json:"cancellable"`
	ObservedAt  time.Time `json:"observed_at"`
}

// ClusterTransferStatus is every participant's own report of the transfer it is part of.  The
// Controller assembles one honest picture from several hosts rather than keeping a job.
type ClusterTransferStatus struct {
	OperationID         string `json:"operation_id"`
	Action              string `json:"action"`
	Role                string `json:"role"` // source, target or ejected
	TargetHostID        string `json:"target_host_id"`
	Stage               string `json:"stage"`
	Status              string `json:"status"` // pending, succeeded, failed or needs_attention
	Error               string `json:"error,omitempty"`
	AuthorityGeneration uint64 `json:"authority_generation,omitempty"`
	Frozen              bool   `json:"frozen,omitempty"`
	// Cancellable is Core's own answer to "may this still be cancelled?", so no caller has
	// to infer it from stage names.  It is true only before the transfer's first
	// irreversible durable step: the signed hand-off of a master change, the membership
	// written without the member of an eject, and never for a promotion.
	Cancellable bool `json:"cancellable"`
	// HandedOff is the source's own durable answer to "have I signed this cluster's authority
	// away?".  It is reported, like Cancellable, so a caller never infers the irreversible
	// step from stage names or from a refusal sentence.  Only the outgoing master records
	// it, so it is set only on the source's own report; it is always present, so an older
	// Core that omits it is distinguishable from one that reports false.
	HandedOff  bool      `json:"handed_off"`
	ObservedAt time.Time `json:"observed_at"`
}

// ClusterReplicaLimit bounds one replica body on the wire and one stored replica file.  A
// cluster whose authority no longer fits is a refusal on the master, never a short replica: a
// truncated copy is exactly what the section digests below exist to make impossible.
const ClusterReplicaLimit = 1 << 20

// VMSnapshotRequest carries create metadata or a revert target. The operation
// ID remains on Command; SnapshotID is the distinct catalog-point identity.
// A create carries no capture mode: the owner decides it from the VM's state.
// An empty create Name asks the owner to name the point after the capture time.
type VMSnapshotRequest struct {
	SnapshotID  string             `json:"snapshot_id,omitempty"`
	SnapshotIDs []string           `json:"snapshot_ids,omitempty"`
	Target      *ClusterVMSnapshot `json:"target,omitempty"`
	Name        string             `json:"name"`
	Description string             `json:"description,omitempty"`
	// Origin and OriginID mark a point Core took on a schedule (see SnapshotPolicy); a manual
	// create carries neither. Only Core sets them: no Controller or local route accepts them.
	Origin   string `json:"origin,omitempty"`
	OriginID string `json:"origin_id,omitempty"`
	// Clone is the new VM a snapshot-clone creates from the point SnapshotID names.
	Clone *SnapshotCloneRequest `json:"clone,omitempty"`
	// StopFirst and SafetySnapshot apply to a revert only. StopFirst has Core shut a running VM
	// down itself (gracefully, then forced) before it reverts; SafetySnapshot has Core keep the
	// VM's current state as a new snapshot first. Without StopFirst a running VM is refused.
	StopFirst      bool `json:"stop_first,omitempty"`
	SafetySnapshot bool `json:"safety_snapshot,omitempty"`
}

func (r VMSnapshotRequest) Valid() error {
	if r.SnapshotID != "" || len(r.SnapshotIDs) > 0 || r.Target != nil || r.Clone != nil || r.StopFirst || r.SafetySnapshot || r.Name == "" || len(r.Name) > 64 || strings.TrimSpace(r.Name) != r.Name || strings.ContainsRune(r.Name, '\x00') ||
		len(r.Description) > 512 || strings.ContainsRune(r.Description, '\x00') || !ValidSnapshotOrigin(r.Origin, r.OriginID) {
		return errors.New("VM snapshot request is invalid")
	}
	return nil
}

// ValidBulkDelete validates a bulk snapshot-delete request carrying 1 to 32
// distinct snapshot IDs resolved per step by the owner Core. Kept separate from
// ValidFor("snapshot-delete") so callers that require a single bound target
// descriptor never see a nil Target.
func (r VMSnapshotRequest) ValidBulkDelete() error {
	if r.StopFirst || r.SafetySnapshot {
		return errors.New("only a snapshot revert can stop the VM or keep a safety snapshot")
	}
	if len(r.SnapshotIDs) == 0 || len(r.SnapshotIDs) > 32 || r.SnapshotID != "" || r.Target != nil || r.Name != "" || r.Description != "" || r.Clone != nil {
		return errors.New("VM snapshot bulk delete request is invalid")
	}
	seen := make(map[string]bool, len(r.SnapshotIDs))
	for _, id := range r.SnapshotIDs {
		if !ValidSnapshotOperationID(id) || seen[id] {
			return errors.New("VM snapshot bulk delete request is invalid")
		}
		seen[id] = true
	}
	return nil
}

// ValidFor validates the kind-specific snapshot request carried by a managed
// command. Revert and single-target delete carry the exact catalog descriptor
// observed by the owner so local intent and the master's reservation bind the
// same target point; bulk delete uses ValidBulkDelete instead.
func (r VMSnapshotRequest) ValidFor(kind string) error {
	switch kind {
	case "snapshot-create":
		if r.Name == "" {
			r.Name = "-" // the owner names the point; the rest still has to be valid
		}
		return r.Valid()
	case "snapshot-revert":
		if !ValidSnapshotOperationID(r.SnapshotID) || len(r.SnapshotIDs) > 0 || r.Target == nil || r.Target.Valid() != nil || r.Target.ID != r.SnapshotID || r.Name != "" || r.Description != "" || r.Clone != nil {
			return errors.New("VM snapshot target binding is invalid")
		}
		return nil
	case "snapshot-delete":
		if r.StopFirst || r.SafetySnapshot {
			return errors.New("only a snapshot revert can stop the VM or keep a safety snapshot")
		}
		if !ValidSnapshotOperationID(r.SnapshotID) || len(r.SnapshotIDs) > 0 || r.Target == nil || r.Target.Valid() != nil || r.Target.ID != r.SnapshotID || r.Name != "" || r.Description != "" || r.Clone != nil {
			return errors.New("VM snapshot target binding is invalid")
		}
		return nil
	case "snapshot-clone":
		if !ValidSnapshotOperationID(r.SnapshotID) || len(r.SnapshotIDs) > 0 || r.Target == nil || r.Target.Valid() != nil || r.Target.ID != r.SnapshotID || r.Name != "" || r.Description != "" ||
			r.Clone == nil || r.Clone.Valid() != nil || r.StopFirst || r.SafetySnapshot {
			return errors.New("VM snapshot clone binding is invalid")
		}
		return nil
	case "snapshot-metadata":
		if !ValidSnapshotOperationID(r.SnapshotID) || len(r.SnapshotIDs) > 0 || r.Target != nil || r.StopFirst || r.SafetySnapshot ||
			(VMSnapshotRequest{Name: r.Name, Description: r.Description}).Valid() != nil {
			return errors.New("VM snapshot metadata update is invalid")
		}
		return nil
	default:
		return errors.New("VM snapshot request kind is unsupported")
	}
}

// ClusterVMSnapshotDependencies records the resources referenced at capture. Retained
// points require their storage, not their historical network or media attachments.
// Unresolved operations still protect every resource they may use.
type ClusterVMSnapshotDependencies struct {
	StorageIDs []string `json:"storage_ids"`
	NetworkIDs []string `json:"network_ids"`
	MediaIDs   []string `json:"media_ids"`
}

// ClusterVMSnapshotDependenciesForSpec returns the sorted, de-duplicated cluster
// resource IDs referenced by a valid VM definition.
func ClusterVMSnapshotDependenciesForSpec(spec VMCreateSpec) (ClusterVMSnapshotDependencies, error) {
	if err := ValidateVMSpec(spec); err != nil {
		return ClusterVMSnapshotDependencies{}, err
	}
	deps := ClusterVMSnapshotDependencies{
		StorageIDs: make([]string, 0, len(spec.Disks)),
		NetworkIDs: make([]string, 0, len(spec.NICs)),
		MediaIDs:   make([]string, 0, 2),
	}
	for _, disk := range spec.Disks {
		deps.StorageIDs = append(deps.StorageIDs, disk.StorageID)
	}
	for _, nic := range spec.NICs {
		deps.NetworkIDs = append(deps.NetworkIDs, nic.NetworkID)
	}
	if spec.MediaID != "" {
		deps.MediaIDs = append(deps.MediaIDs, spec.MediaID)
	}
	if spec.DriversMediaID != "" {
		deps.MediaIDs = append(deps.MediaIDs, spec.DriversMediaID)
	}
	deps.StorageIDs = sortedUniqueSnapshotIDs(deps.StorageIDs)
	deps.NetworkIDs = sortedUniqueSnapshotIDs(deps.NetworkIDs)
	deps.MediaIDs = sortedUniqueSnapshotIDs(deps.MediaIDs)
	if err := deps.Valid(); err != nil {
		return ClusterVMSnapshotDependencies{}, err
	}
	return deps, nil
}

func sortedUniqueSnapshotIDs(ids []string) []string {
	slices.Sort(ids)
	return slices.Compact(ids)
}

func (d ClusterVMSnapshotDependencies) Valid() error {
	if d.StorageIDs == nil || d.NetworkIDs == nil || d.MediaIDs == nil || len(d.StorageIDs) > 8 || len(d.NetworkIDs) > 8 || len(d.MediaIDs) > 2 ||
		!validSortedSnapshotIDs(d.StorageIDs) || !validSortedSnapshotIDs(d.NetworkIDs) || !validSortedSnapshotIDs(d.MediaIDs) {
		return errors.New("cluster VM snapshot dependencies are invalid")
	}
	return nil
}

func validSortedSnapshotIDs(ids []string) bool {
	for i, id := range ids {
		if !storageOpaqueID.MatchString(id) || (i > 0 && ids[i-1] >= id) {
			return false
		}
	}
	return true
}

// ClusterVMSnapshot is the compact cluster-master catalog entry. Native XML and disk
// paths remain in the owning Core's managed journal and snapshot metadata.
type ClusterVMSnapshot struct {
	ID                 string                         `json:"id"`
	VMID               string                         `json:"vm_id"`
	Name               string                         `json:"name"`
	Description        string                         `json:"description,omitempty"`
	CreatedAt          time.Time                      `json:"created_at"`
	SpecRevision       int                            `json:"spec_revision"`
	SpecSHA256         string                         `json:"spec_sha256"`
	DiskIdentitySHA256 string                         `json:"disk_identity_sha256"`
	Dependencies       *ClusterVMSnapshotDependencies `json:"dependencies,omitempty"`
	// Capture is what Core actually took: stopped, quiesced or crash. CaptureNote is the
	// reason when a quiesced capture fell back to crash. Both are in the descriptor digest.
	Capture     string `json:"capture,omitempty"`
	CaptureNote string `json:"capture_note,omitempty"`
	// Origin is empty for a manual point and "schedule" for one a snapshot policy took, with
	// the policy ID in OriginID. Retention prunes only its own origin. Part of the digest.
	Origin   string `json:"origin,omitempty"`
	OriginID string `json:"origin_id,omitempty"`
}

// ClusterVMSnapshotDescriptorSHA256 binds an operation to the exact current master
// catalog entry, including metadata that may have changed since creation.
func ClusterVMSnapshotDescriptorSHA256(snapshot ClusterVMSnapshot) (string, error) {
	if snapshot.Valid() != nil {
		return "", errors.New("cluster VM snapshot descriptor is invalid")
	}
	b, err := json.Marshal(snapshot)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(b)
	return hex.EncodeToString(digest[:]), nil
}

// ClusterVMSnapshotRevertSpec restores captured disks and their boot/firmware profile,
// preserving current resource allocation, physical devices, network/media attachments and
// management settings. Devices are host hardware, not guest state, so a point never gives or takes any.
func ClusterVMSnapshotRevertSpec(captured, current VMCreateSpec) (VMCreateSpec, error) {
	// The captured host is only where the point was taken: a VM that moved since reverts on its
	// current host, which the result keeps.
	if ValidateVMSpec(captured) != nil || ValidateVMSpec(current) != nil ||
		captured.ID != current.ID || current.Revision < 0 {
		return VMCreateSpec{}, errors.New("VM snapshot revert specifications are incompatible")
	}
	if captured.ClusterID != current.ClusterID {
		return VMCreateSpec{}, errors.New(ImportedSnapshotRevertRefusal)
	}
	next := current
	next.GuestOS = captured.GuestOS
	next.Disks = append([]VMDisk(nil), captured.Disks...)
	next.Boot = captured.Boot
	next.Revision = current.Revision + 1
	if err := ValidateVMSpec(next); err != nil {
		return VMCreateSpec{}, err
	}
	return next, nil
}

// ValidateClusterVMSnapshotRevertResult validates a recorded result without changing the
// meaning of an already-admitted operation. Callers must also verify its bound intent and
// reservation hashes. New admission must use ClusterVMSnapshotRevertSpec instead.
func ValidateClusterVMSnapshotRevertResult(captured, current, result VMCreateSpec) error {
	expected, err := ClusterVMSnapshotRevertSpec(captured, current)
	if err != nil {
		return err
	}
	if reflect.DeepEqual(result, expected) {
		return nil
	}
	// Existing receipts may have frozen the full captured configuration. They remain
	// authoritative until their operation settles; they are not a selectable restore mode.
	expected.CPU = captured.CPU
	expected.Memory = captured.Memory
	expected.NICs = captured.NICs
	if len(expected.NICs) == 0 {
		expected.NICs = nil
	}
	expected.MediaID = captured.MediaID
	expected.DriversMediaID = captured.DriversMediaID
	if !reflect.DeepEqual(result, expected) {
		return errors.New("recorded snapshot revert result differs from its captured and current specifications")
	}
	return nil
}

func (s ClusterVMSnapshot) Valid() error {
	if !ValidSnapshotOperationID(s.ID) || s.VMID == "" || len(s.VMID) > 128 ||
		(VMSnapshotRequest{Name: s.Name, Description: s.Description}).Valid() != nil || s.CreatedAt.IsZero() ||
		s.SpecRevision < 0 || !lowerSHA256(s.SpecSHA256) || !lowerSHA256(s.DiskIdentitySHA256) ||
		(s.Dependencies != nil && s.Dependencies.Valid() != nil) || !ValidSnapshotCapture(s.Capture, s.CaptureNote) || !ValidSnapshotOrigin(s.Origin, s.OriginID) {
		return errors.New("cluster VM snapshot descriptor is invalid")
	}
	return nil
}

// Capture kinds Core records on a catalog entry. An entry recorded before Core
// recorded them has neither.
const (
	SnapshotCaptureStopped  = "stopped"
	SnapshotCaptureQuiesced = "quiesced"
	SnapshotCaptureCrash    = "crash"
)

// SnapshotCaptureNoteLimit bounds a capture note in bytes.
const SnapshotCaptureNoteLimit = 256

// ValidSnapshotCapture reports whether capture and note are a recordable pair: the
// note, which explains a fallback, needs a capture to explain.
func ValidSnapshotCapture(capture, note string) bool {
	switch capture {
	case "":
		return note == ""
	case SnapshotCaptureStopped, SnapshotCaptureQuiesced, SnapshotCaptureCrash:
		return len(note) <= SnapshotCaptureNoteLimit && utf8.ValidString(note) && !strings.ContainsRune(note, '\x00')
	default:
		return false
	}
}

func validClusterOperationID(id string) bool {
	return id != "" && len(id) <= 128 && strings.TrimSpace(id) == id && !strings.ContainsAny(id, "/\\\x00")
}

// ValidSnapshotOperationID matches the native managed-journal filename syntax and
// is also used for snapshot IDs; operation and snapshot IDs remain separate values.
func ValidSnapshotOperationID(id string) bool {
	if len(id) == 0 || len(id) > 64 || !((id[0] >= 'a' && id[0] <= 'z') || (id[0] >= 'A' && id[0] <= 'Z') || (id[0] >= '0' && id[0] <= '9')) {
		return false
	}
	for i := 1; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// ClusterVMRecoveryReservation is the cluster master's compact reservation for one
// snapshot transition. It binds the operation to the current durable owner,
// exact VM definition, and normalized native intent digest.
type ClusterVMRecoveryReservation struct {
	OperationID         string `json:"operation_id"`
	Kind                string `json:"kind"`
	OwnerOperationOrder uint64 `json:"owner_operation_order,omitempty"`
	// AdmissionRefusal records a definitive master-side no-effect decision for a
	// snapshot create. The Core must settle it with failed-before-effects evidence.
	AdmissionRefusal     string `json:"admission_refusal,omitempty"`
	ClusterID            string `json:"cluster_id"`
	VMID                 string `json:"vm_id"`
	OwnerHostID          string `json:"owner_host_id"`
	Epoch                uint64 `json:"epoch"`
	SpecRevision         int    `json:"spec_revision"`
	SpecSHA256           string `json:"spec_sha256"`
	DiskIdentitySHA256   string `json:"disk_identity_sha256"`
	IntentSHA256         string `json:"intent_sha256"`
	TargetSnapshotID     string `json:"target_snapshot_id,omitempty"`
	TargetSnapshotSHA256 string `json:"target_snapshot_sha256,omitempty"`
	ResultSpecSHA256     string `json:"result_spec_sha256,omitempty"`
}

func (r ClusterVMRecoveryReservation) Valid() error {
	if r.OperationID == "" || len(r.OperationID) > 128 || strings.TrimSpace(r.OperationID) != r.OperationID || strings.ContainsAny(r.OperationID, "/\\\x00") ||
		r.ClusterID == "" || len(r.ClusterID) > 128 || r.VMID == "" || len(r.VMID) > 128 || r.OwnerHostID == "" || len(r.OwnerHostID) > 128 ||
		r.Epoch == 0 || r.SpecRevision < 0 || !lowerSHA256(r.SpecSHA256) || !lowerSHA256(r.DiskIdentitySHA256) || !lowerSHA256(r.IntentSHA256) {
		return errors.New("snapshot recovery reservation is invalid")
	}
	switch r.Kind {
	case "snapshot-create", "snapshot-revert", "snapshot-delete":
		if r.Kind == "snapshot-create" && (!ValidSnapshotOperationID(r.OperationID) || r.OwnerOperationOrder == 0) {
			return errors.New("snapshot create operation identity is invalid")
		}
		if r.Kind == "snapshot-revert" && (!ValidSnapshotOperationID(r.OperationID) || r.OperationID == r.TargetSnapshotID || r.OwnerOperationOrder == 0 ||
			!ValidSnapshotOperationID(r.TargetSnapshotID) || !lowerSHA256(r.TargetSnapshotSHA256) || !lowerSHA256(r.ResultSpecSHA256)) {
			return errors.New("snapshot revert operation binding is invalid")
		}
		if r.Kind == "snapshot-delete" && (!ValidSnapshotOperationID(r.OperationID) || r.OperationID == r.TargetSnapshotID || r.OwnerOperationOrder == 0 ||
			!ValidSnapshotOperationID(r.TargetSnapshotID) || !lowerSHA256(r.TargetSnapshotSHA256) || r.ResultSpecSHA256 != "") {
			return errors.New("snapshot delete operation binding is invalid")
		}
		if r.Kind != "snapshot-revert" && r.Kind != "snapshot-delete" && (r.TargetSnapshotID != "" || r.TargetSnapshotSHA256 != "" || r.ResultSpecSHA256 != "") {
			return errors.New("snapshot target binding is unsupported for this recovery kind")
		}
		if r.AdmissionRefusal != "" && (r.Kind != "snapshot-create" || (r.AdmissionRefusal != "name-in-use" && r.AdmissionRefusal != "catalog-full")) {
			return errors.New("snapshot recovery admission refusal is invalid")
		}
		return nil
	default:
		return errors.New("snapshot recovery reservation kind is unsupported")
	}
}

// ClusterVMRecoveryEvidence is constructed from the exact terminal managed-journal
// record by the executing Core. Unknown and partial outcomes have no evidence and
// keep the reservation held.
type ClusterVMRecoveryEvidence struct {
	Reservation   ClusterVMRecoveryReservation `json:"reservation"`
	Outcome       string                       `json:"outcome"` // completed or failed-before-effects
	JournalSHA256 string                       `json:"journal_sha256"`
	Snapshot      *ClusterVMSnapshot           `json:"snapshot,omitempty"`
	ResultSpec    *VMCreateSpec                `json:"result_spec,omitempty"`
}

func (e ClusterVMRecoveryEvidence) Valid() error {
	if err := e.Reservation.Valid(); err != nil {
		return err
	}
	if (e.Outcome != "completed" && e.Outcome != "failed-before-effects") || !lowerSHA256(e.JournalSHA256) {
		return errors.New("snapshot recovery journal evidence is invalid")
	}
	if e.Reservation.AdmissionRefusal != "" && e.Outcome != "failed-before-effects" {
		return errors.New("refused snapshot admission cannot have native effects")
	}
	if e.Reservation.Kind == "snapshot-create" && e.Outcome == "completed" {
		if e.Snapshot == nil || e.Snapshot.Valid() != nil || e.Snapshot.ID != e.Reservation.OperationID || e.Snapshot.VMID != e.Reservation.VMID || e.Snapshot.SpecRevision != e.Reservation.SpecRevision || e.Snapshot.SpecSHA256 != e.Reservation.SpecSHA256 || e.Snapshot.DiskIdentitySHA256 != e.Reservation.DiskIdentitySHA256 {
			return errors.New("completed snapshot recovery evidence has no matching catalog descriptor")
		}
	} else if e.Snapshot != nil {
		return errors.New("snapshot descriptor is not valid for this recovery outcome")
	}
	if e.Reservation.Kind == "snapshot-revert" && e.Outcome == "completed" {
		if e.ResultSpec == nil || ValidateVMSpec(*e.ResultSpec) != nil || e.ResultSpec.ID != e.Reservation.VMID ||
			e.ResultSpec.ClusterID != e.Reservation.ClusterID || e.ResultSpec.HostID != e.Reservation.OwnerHostID ||
			e.ResultSpec.Revision != e.Reservation.SpecRevision+1 {
			return errors.New("completed snapshot revert evidence has no matching resulting VM definition")
		}
		b, err := json.Marshal(e.ResultSpec)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(b)
		if hex.EncodeToString(digest[:]) != e.Reservation.ResultSpecSHA256 {
			return errors.New("snapshot revert result differs from its reservation")
		}
	} else if e.ResultSpec != nil {
		return errors.New("snapshot result specification is not valid for this recovery outcome")
	}
	return nil
}

// ClusterVMSnapshotHistoryItemLimit bounds one item of a snapshot history: a point's native
// definition or one managed journal, which Core itself bounds at 1 MiB.
const ClusterVMSnapshotHistoryItemLimit = 1 << 20

// ClusterVMSnapshotHistoryItem names one item of a snapshot history by the SHA-256 of its exact
// bytes. ID is the catalog snapshot ID of a point, or the operation ID of a journal.
type ClusterVMSnapshotHistoryItem struct {
	ID     string `json:"id"`
	SHA256 string `json:"sha256"`
}

// ClusterVMSnapshotHistory is the manifest of a VM's portable snapshot history: each catalog
// point's exact native definition (snapshot-dumpxml), the current point, and the settled
// snapshot-create and snapshot-revert journals later reverts and deletes rely on. The cluster
// master keeps it in the paged cluster authority, so the VM's points can be re-established on
// whichever host the VM moves to.
type ClusterVMSnapshotHistory struct {
	VMID     string                         `json:"vm_id"`
	Current  string                         `json:"current,omitempty"`
	Points   []ClusterVMSnapshotHistoryItem `json:"points"`
	Journals []ClusterVMSnapshotHistoryItem `json:"journals"`
	// NativeSHA256 is ClusterVMSnapshotHistoryNativeSHA256 of Current and Points, which any host
	// can compute from its libvirt alone.
	NativeSHA256 string `json:"native_sha256"`
}

// ClusterVMSnapshotHistoryBinding is a VM record's reference to its stored snapshot history.
type ClusterVMSnapshotHistoryBinding struct {
	SHA256       string `json:"sha256"`
	NativeSHA256 string `json:"native_sha256"`
}

// ClusterVMSnapshotHistoryBlob is one stored history item.
type ClusterVMSnapshotHistoryBlob struct {
	SHA256 string `json:"sha256"`
	Data   []byte `json:"data"`
}

func (b ClusterVMSnapshotHistoryBlob) Valid() error {
	digest := sha256.Sum256(b.Data)
	if len(b.Data) == 0 || len(b.Data) > ClusterVMSnapshotHistoryItemLimit || hex.EncodeToString(digest[:]) != b.SHA256 {
		return errors.New("snapshot history item is invalid")
	}
	return nil
}

// ClusterVMSnapshotHistoryNativeSHA256 digests the native half of a history: the current point
// and each point's native definition, in catalog ID order.
func ClusterVMSnapshotHistoryNativeSHA256(current string, points []ClusterVMSnapshotHistoryItem) string {
	digest := sha256.New()
	digest.Write([]byte("nex-snapshot-history-v1\x00" + current + "\x00"))
	for _, point := range points {
		digest.Write([]byte(point.ID + "\x00" + point.SHA256 + "\x00"))
	}
	return hex.EncodeToString(digest.Sum(nil))
}

func (h ClusterVMSnapshotHistory) Valid() error {
	sortedItems := func(items []ClusterVMSnapshotHistoryItem, limit int) bool {
		if items == nil || len(items) > limit {
			return false
		}
		for i, item := range items {
			if !ValidSnapshotOperationID(item.ID) || !lowerSHA256(item.SHA256) || i > 0 && items[i-1].ID >= item.ID {
				return false
			}
		}
		return true
	}
	if h.VMID == "" || len(h.VMID) > 128 || len(h.Points) == 0 || !sortedItems(h.Points, 32) || !sortedItems(h.Journals, 1024) ||
		h.Current != "" && !slices.ContainsFunc(h.Points, func(point ClusterVMSnapshotHistoryItem) bool { return point.ID == h.Current }) ||
		h.NativeSHA256 != ClusterVMSnapshotHistoryNativeSHA256(h.Current, h.Points) {
		return errors.New("snapshot history manifest is invalid")
	}
	return nil
}

// Binding is the reference a VM record keeps to this exact manifest.
func (h ClusterVMSnapshotHistory) Binding() (ClusterVMSnapshotHistoryBinding, error) {
	if err := h.Valid(); err != nil {
		return ClusterVMSnapshotHistoryBinding{}, err
	}
	b, err := json.Marshal(h)
	if err != nil {
		return ClusterVMSnapshotHistoryBinding{}, err
	}
	digest := sha256.Sum256(b)
	return ClusterVMSnapshotHistoryBinding{SHA256: hex.EncodeToString(digest[:]), NativeSHA256: h.NativeSHA256}, nil
}

// ClusterVMSnapshotHistoryRequest is the owner's upload of its VM's history to the cluster master:
// the manifest, then the items the master answered missing, in batches. Bind asks the master
// to bind the manifest to the VM's record outside a settlement, for points that predate it.
type ClusterVMSnapshotHistoryRequest struct {
	History ClusterVMSnapshotHistory       `json:"history"`
	Items   []ClusterVMSnapshotHistoryBlob `json:"items,omitempty"`
	Bind    bool                           `json:"bind,omitempty"`
}

// ClusterVMSnapshotHistoryReply names the items the master still lacks, and whether it bound
// the manifest.
type ClusterVMSnapshotHistoryReply struct {
	SHA256  string   `json:"sha256"`
	Missing []string `json:"missing,omitempty"`
	Bound   bool     `json:"bound,omitempty"`
}

func lowerSHA256(value string) bool {
	if len(value) != 64 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

// ClusterResourceMutation is an in-progress destructive cluster-resource operation. It is
// replicated so promotion cannot forget an outcome the former master has not settled.
type ClusterResourceMutation struct {
	Resource    string `json:"resource"`
	ResourceID  string `json:"resource_id"`
	OperationID string `json:"operation_id"`
}

const ClusterResourceStorageInitialization = "storage-initialization"

func (m ClusterResourceMutation) Valid() error {
	if (m.Resource != "network" && m.Resource != "media" && m.Resource != ClusterResourceStorageInitialization) || !storageOpaqueID.MatchString(m.ResourceID) || !validClusterOperationID(m.OperationID) {
		return errors.New("cluster resource mutation is invalid")
	}
	if m.Resource == ClusterResourceStorageInitialization && m.ResourceID != m.OperationID {
		return errors.New("storage initialization mutation must name its original operation")
	}
	return nil
}

func ValidateClusterResourceMutations(mutations []ClusterResourceMutation) error {
	if len(mutations) > 128 {
		return errors.New("cluster resource mutation list exceeds its bound")
	}
	previous := ""
	for _, mutation := range mutations {
		key := mutation.Resource + "\x00" + mutation.ResourceID
		if mutation.Valid() != nil || (previous != "" && previous >= key) {
			return errors.New("cluster resource mutation list is invalid or unsorted")
		}
		previous = key
	}
	return nil
}

// ClusterReplicaSections are the sections every replica declares, in this order.  A member
// recomputes each digest and refuses a replica that declares a different set, so a section
// cannot be dropped, reordered or replaced without invalidating the whole copy.
var ClusterReplicaSections = []string{"membership", "vms", "storage", "networks", "media", "resource_mutations"}

// ClusterReplicaUpdateRolloutSection names the optional rollout section; see SectionDigests.
const ClusterReplicaUpdateRolloutSection = "update_rollout"

type ClusterReplicaSection struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

// ClusterWrappedKey is the cluster CA private key sealed for exactly one member: ECDH between a
// fresh ephemeral P-256 key and that member's certified peer public key, HKDF-SHA256 bound
// to cluster, member and generation, then AES-256-GCM with the same binding as its additional
// data.  A member stores it sealed; only a promotion it is told to perform opens it.
type ClusterWrappedKey struct {
	EphemeralPublicKey string `json:"ephemeral_public_key"`
	Nonce              string `json:"nonce"`
	Ciphertext         string `json:"ciphertext"`
}

// ClusterAuthorityReplica is the cluster master's signed, read-only copy of its own durable cluster
// authority.  It is stored by every ready member and acted on by none of them: it is the
// recoverable record a promotion reads, never an independent authority and never health
// evidence.  The signature is made with the cluster CA key, so a member verifies it against
// the cluster CA it already holds long after the master that signed it is gone.
type ClusterAuthorityReplica struct {
	ClusterID    string    `json:"cluster_id"`
	MasterHostID string    `json:"master_host_id"`
	Generation   uint64    `json:"generation"`
	MemberHostID string    `json:"member_host_id"`
	CreatedAt    time.Time `json:"created_at"`
	// VMs is the master's cluster/vms.json owner projection kept as received bytes, so
	// ownership, epochs and pending updates survive replication unchanged.
	Membership                    ClusterMembership         `json:"membership"`
	VMs                           json.RawMessage           `json:"vms"`
	NICRefusals                   json.RawMessage           `json:"nic_refusals,omitempty"`
	BondNetworkOperations         json.RawMessage           `json:"bond_network_operations,omitempty"`
	BondJoinAdmissions            json.RawMessage           `json:"bond_join_admissions,omitempty"`
	Storage                       []StorageRegistration     `json:"storage"`
	Networks                      []NetworkRegistration     `json:"networks"`
	Bonds                         []BondRegistration        `json:"bonds,omitempty"`
	PrivateVNIReservations        []PrivateVNIReservation   `json:"private_vni_reservations,omitempty"`
	RetiredPrivateVNIReservations []PrivateVNIReservation   `json:"retired_private_vni_reservations,omitempty"`
	Media                         []Media                   `json:"media"`
	ResourceMutations             []ClusterResourceMutation `json:"resource_mutations"`
	CAKeyWrapped                  *ClusterWrappedKey        `json:"ca_key_wrapped,omitempty"`
	// CrossSiteWrapped seals, for this member alone, the master's unfinished cross-site move jobs
	// with the destination's credential, so a promoted master resumes or cancels the move. Like
	// CAKeyWrapped it is addressed per member and excluded from the content digest.
	CrossSiteWrapped *ClusterWrappedKey `json:"cross_site_wrapped,omitempty"`
	// CrossSiteSHA256 is the digest of the master's sealed cross-site state, in the content digest so
	// a change to it advances the authority generation and is pushed to every member.
	CrossSiteSHA256 string `json:"cross_site_sha256,omitempty"`
	// BackupManifest binds the paged backup authority (repositories, policy/schedule
	// definitions, retained runs, catalog index) for master takeover. Full NFS
	// recovery-point payloads are never embedded. Covered by ContentDigest and signature.
	BackupManifest *ClusterBackupManifest `json:"backup_manifest,omitempty"`
	// UpdateRollout is the master's cluster/update.json: the one section declared only while a
	// rollout record exists. A promoted master adopts it paused (master_changed).
	UpdateRollout *ClusterUpdateRollout   `json:"update_rollout,omitempty"`
	Sections      []ClusterReplicaSection `json:"sections"`
	Signature     string                  `json:"signature,omitempty"`
}

// SigningBytes is everything but the signature: the per-member fields are deliberately
// inside it, so a replica wrapped for one member cannot be presented to another.
func (r ClusterAuthorityReplica) SigningBytes() ([]byte, error) {
	return signingBytesClearSignature(r, func(v *ClusterAuthorityReplica) { v.Signature = "" })
}

// ContentDigest identifies the replicated authority itself.  The per-member address, the
// per-push wrap, the creation time, the signature and the generation are excluded, so a
// master can number an authority by what changed in it, every member of one generation
// reports the same digest, and a re-push of the same generation is recognizable as
// identical rather than as a conflicting second copy.  The signature still covers all of
// them, so nothing excluded here can be altered in transit.
func (r ClusterAuthorityReplica) ContentDigest() (string, error) {
	r.MemberHostID, r.CreatedAt, r.CAKeyWrapped, r.CrossSiteWrapped, r.Signature, r.Generation = "", time.Time{}, nil, nil, "", 0
	b, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(b)), nil
}

// SectionDigests recomputes the per-section digests from the replica's own fields.
func (r ClusterAuthorityReplica) SectionDigests() ([]ClusterReplicaSection, error) {
	values := []any{r.Membership, r.VMs, r.Storage, r.Networks, r.Media, r.ResourceMutations}
	names := append([]string{}, ClusterReplicaSections...)
	if len(r.Bonds) != 0 {
		values, names = append(values, r.Bonds), append(names, "bonds")
	}
	if len(r.PrivateVNIReservations) != 0 {
		values, names = append(values, r.PrivateVNIReservations), append(names, "private_vni_reservations")
	}
	if len(r.RetiredPrivateVNIReservations) != 0 {
		values, names = append(values, r.RetiredPrivateVNIReservations), append(names, "retired_private_vni_reservations")
	}
	if len(r.NICRefusals) != 0 {
		values, names = append(values, r.NICRefusals), append(names, "nic_refusals")
	}
	if len(r.BondNetworkOperations) != 0 {
		values, names = append(values, r.BondNetworkOperations), append(names, "bond_network_operations")
	}
	if len(r.BondJoinAdmissions) != 0 {
		values, names = append(values, r.BondJoinAdmissions), append(names, "bond_join_admissions")
	}
	// update_rollout is declared only while a rollout record exists, so a cluster that never
	// rolled out keeps the section layout every older member verifies.
	if r.UpdateRollout != nil {
		values, names = append(values, r.UpdateRollout), append(names, ClusterReplicaUpdateRolloutSection)
	}
	out := make([]ClusterReplicaSection, 0, len(names))
	for i, name := range names {
		b, err := json.Marshal(values[i])
		if err != nil {
			return nil, err
		}
		out = append(out, ClusterReplicaSection{Name: name, SHA256: fmt.Sprintf("%x", sha256.Sum256(b))})
	}
	return out, nil
}

// ErrClusterAuthorityReplicaSections is returned for a replica that declares fewer or more
// sections than this build defines.
var ErrClusterAuthorityReplicaSections = errors.New("cluster authority replica does not declare every section")

// VerifySections proves the stored sections are the ones the signature covers and that
// none of them is missing.  A replica that declares fewer sections is refused, not used.
func (r ClusterAuthorityReplica) VerifySections() error {
	want, err := r.SectionDigests()
	if err != nil {
		return err
	}
	if len(r.Sections) != len(want) {
		return ErrClusterAuthorityReplicaSections
	}
	for i, section := range r.Sections {
		if section.Name != want[i].Name || section.SHA256 != want[i].SHA256 {
			return errors.New("cluster authority replica section digest does not match")
		}
	}
	return nil
}

func (r ClusterAuthorityReplica) Valid() error {
	if r.ClusterID == "" || len(r.ClusterID) > 128 || r.MasterHostID == "" || len(r.MasterHostID) > 128 || r.MemberHostID == "" || len(r.MemberHostID) > 128 {
		return errors.New("cluster authority replica requires cluster, master and member identities")
	}
	if r.Generation == 0 {
		return errors.New("cluster authority replica requires a generation")
	}
	if err := r.Membership.Valid(); err != nil {
		return err
	}
	if r.Membership.ClusterID != r.ClusterID || r.Membership.MasterHostID != r.MasterHostID {
		return errors.New("cluster authority replica membership names another cluster or master")
	}
	if len(r.VMs) == 0 || !json.Valid(r.VMs) {
		return errors.New("cluster authority replica VM ownership record is invalid")
	}
	if len(r.NICRefusals) != 0 && (!json.Valid(r.NICRefusals) || r.NICRefusals[0] != '{') {
		return errors.New("cluster authority replica NIC refusals are invalid")
	}
	if len(r.BondNetworkOperations) != 0 && (!json.Valid(r.BondNetworkOperations) || r.BondNetworkOperations[0] != '[') {
		return errors.New("cluster authority replica bond network operations are invalid")
	}
	if len(r.BondJoinAdmissions) != 0 && (!json.Valid(r.BondJoinAdmissions) || r.BondJoinAdmissions[0] != '[') {
		return errors.New("cluster authority replica bond join admissions are invalid")
	}
	if err := ValidateClusterResourceMutations(r.ResourceMutations); err != nil {
		return err
	}
	if r.BackupManifest != nil && r.BackupManifest.Valid() != nil {
		return errors.New("cluster authority replica backup manifest is invalid")
	}
	if r.UpdateRollout != nil && r.UpdateRollout.Valid() != nil {
		return errors.New("cluster authority replica update rollout is invalid")
	}
	return r.VerifySections()
}

// ClusterAuthorityRecord is the cluster master's durable authority number and the digest of the
// content it numbered.  It is reported by the master alone; a Controller mirrors it and
// compares each member's acknowledged replica generation against it, and stores neither.
type ClusterAuthorityRecord struct {
	Generation uint64    `json:"generation"`
	Digest     string    `json:"digest,omitempty"`
	ObservedAt time.Time `json:"observed_at"`
}

// ClusterReplicaAck is the member's answer to one push.  Re-pushing the same generation
// returns the same acknowledgement; a refusal carries a bounded reason, never a drop.
type ClusterReplicaAck struct {
	HostID                string `json:"host_id"`
	Generation            uint64 `json:"generation"`
	Digest                string `json:"digest,omitempty"`
	SanlockHostGeneration uint64 `json:"sanlock_host_generation,omitempty"`
	Verified              bool   `json:"verified"`
	Error                 string `json:"error,omitempty"`
}

// ClusterReplicaStatus is observed state on both sides: what a host holds and how fresh that
// observation is.  The Controller mirrors it for display and stores none of it.
type ClusterReplicaStatus struct {
	Generation   uint64    `json:"generation"`
	Digest       string    `json:"digest,omitempty"`
	MasterHostID string    `json:"master_host_id,omitempty"`
	SignedAt     time.Time `json:"signed_at"`
	ReceivedAt   time.Time `json:"received_at"`
	Verified     bool      `json:"verified"`
	Error        string    `json:"error,omitempty"`
}

// ClusterCommand is sent to the cluster master, except for the join action, which is sent to the
// joining host.  The Controller is a transport for this request and never persists
// membership intent as authoritative state.
type ClusterCommand struct {
	RequestID       string            `json:"request_id"`
	Action          string            `json:"action"`
	Membership      ClusterMembership `json:"membership"`
	MemberEndpoint  string            `json:"member_endpoint,omitempty"`
	RepositoryID    string            `json:"repository_id,omitempty"`
	ExpectedVersion uint64            `json:"expected_version,omitempty"`
	// MemberHostID names the joining host; for action "join" it is the command's target.
	// For action "maintenance" it names the host being drained, which is not the target:
	// that command goes to the master, addressed by Membership.MasterHostID.
	MemberHostID string `json:"member_host_id,omitempty"`
	// Enabled is the desired maintenance state for MemberHostID.  It is a desired state,
	// not a transition, so re-sending it is a success and never a conflict.
	Enabled bool `json:"enabled,omitempty"`
	// MasterURL, ClusterCAPEM and Invitation are the master-issued join credential the
	// joining Core redeems by itself. The Controller holds it for command delivery and
	// scrubs it after a reported outcome or its delivery window. PeerOrigin is the bare HTTPS
	// origin this host will advertise to its new master.
	MasterURL    string `json:"master_url,omitempty"`
	ClusterCAPEM string `json:"cluster_ca_pem,omitempty"`
	Invitation   string `json:"invitation,omitempty"`
	PeerOrigin   string `json:"peer_origin,omitempty"`
	// FenceConfirmed is the operator's statement that every host in FenceHostIDs is already
	// powered off, for action "promote" and for resuming a transfer whose target is lost.
	// Promotion refuses while a listed host answers over the peer route or holds a live storage
	// lease.
	FenceConfirmed bool `json:"fence_confirmed,omitempty"`
	// FenceHostIDs is the exact set of hosts the operator confirmed powered off, as Core's own
	// preflight named them. Core re-computes that set when the promotion runs and refuses if
	// it differs, so a confirmation never covers a host the operator was not shown.
	FenceHostIDs []string `json:"fence_host_ids,omitempty"`
	// Update is the request of the update-rollout and update-control actions.
	Update *ClusterUpdateRequest `json:"update,omitempty"`
	// Migrate is the request of the migrate action: move one cluster VM to another member.
	Migrate *ClusterVMMigrateRequest `json:"migrate,omitempty"`
	// SnapshotSettle is the request of the snapshot-settle action: the operator's outcome of a
	// dead owner's interrupted snapshot delete.
	SnapshotSettle *ClusterVMSnapshotSettleRequest `json:"snapshot_settle,omitempty"`
	// Evacuation is the request of the evacuate action, which goes to the master: move the VMs off
	// MemberHostID, move them back, or stop issuing moves.
	Evacuation     *ClusterEvacuationRequest `json:"evacuation,omitempty"`
	Power          *HostPowerRequest         `json:"power,omitempty"`
	PowerExpiresAt time.Time                 `json:"power_expires_at,omitzero"`
	// CrossSite is the request of the migrate-site, migrate-site-cancel and migrate-site-cleanup
	// actions: move one stopped VM to another cluster, cancel that move before the destination
	// commits, and remove the source copy it kept.
	CrossSite *CrossSiteCommand `json:"cross_site,omitempty"`
	// Recovery is the request of the recover action, which goes to the master: recover the
	// selected VMs from the shared repositories' recovery records. RecoveryID names the recovery
	// a recover-cancel stops; a recover is named by its RequestID.
	Recovery   *RecoveryExecuteRequest `json:"recovery,omitempty"`
	RecoveryID string                  `json:"recovery_id,omitempty"`
}

// The operator's outcomes of a snapshot delete whose owner died while it merged the layer a
// running VM wrote into. pivoted: the VM already moved to the parent layer, which holds the
// merged data and the guest's later writes. not_pivoted: the guest never ran on the parent, so
// the layer still holds the newest data.
const (
	SnapshotSettlePivoted    = "pivoted"
	SnapshotSettleNotPivoted = "not_pivoted"
)

// ClusterVMSnapshotSettleRequest is the operator's statement to the cluster master of what an
// interrupted snapshot delete of VMID did, so the VM's move can finish it.
type ClusterVMSnapshotSettleRequest struct {
	VMID    string `json:"vm_id"`
	Outcome string `json:"outcome"`
}

func (r ClusterVMSnapshotSettleRequest) Valid() error {
	if err := requireNonEmptyBoundedID(r.VMID, "a snapshot settlement requires the VM"); err != nil {
		return err
	}
	if r.Outcome != SnapshotSettlePivoted && r.Outcome != SnapshotSettleNotPivoted {
		return errors.New("a snapshot settlement outcome is pivoted or not_pivoted")
	}
	return nil
}

// ClusterVMMigrateConfirmAction moves a VM whose interrupted move the operator confirmed powered off.
const ClusterVMMigrateConfirmAction = "migrate-confirm"

func (c *ClusterCommand) IsVMMigration() bool {
	return c != nil && (c.Action == "migrate" || c.Action == ClusterVMMigrateConfirmAction)
}

// ClusterVMMigrateRequest asks the cluster master to move a VM to TargetHostID: live when it
// runs, relocated when it is stopped or its owner was confirmed powered off. Disks on cluster-shared
// storage stay where they are; the others are copied to the target. The master reads the VM's
// owner from its own record.
type ClusterVMMigrateRequest struct {
	VMID         string `json:"vm_id"`
	TargetHostID string `json:"target_host_id"`
	// SourcePoweredOff is the operator's statement, for a new move, that the VM's owner, a member,
	// is powered off; an interrupted move is confirmed with ConfirmPoweredOff. The master still
	// refuses while that host answers over the peer route or holds a live sanlock host lease in a
	// lockspace covering the VM's storage.
	SourcePoweredOff  bool                        `json:"source_powered_off,omitempty"`
	ConfirmPoweredOff ClusterVMMigrateAttestation `json:"confirm_powered_off,omitzero"`
	// StorageMap overrides the target storage Core chooses for copied disks: source storage ID
	// to a storage registration of the target host. Absent, Core chooses.
	StorageMap map[string]string `json:"storage_map,omitempty"`
}

type ClusterVMMigrateAttestation struct {
	OperationID string   `json:"operation_id"`
	HostIDs     []string `json:"host_ids"`
}

func (a ClusterVMMigrateAttestation) IsZero() bool {
	return a.OperationID == "" && a.HostIDs == nil
}

// UnmarshalJSON refuses unknown fields: the attestation is the operator's own confirmation that
// hosts are powered off, carried verbatim from their request.
func (a *ClusterVMMigrateAttestation) UnmarshalJSON(data []byte) error {
	type wire ClusterVMMigrateAttestation
	var value wire
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return err
	}
	*a = ClusterVMMigrateAttestation(value)
	return a.validate()
}

func (a ClusterVMMigrateAttestation) Valid(sourcePoweredOff bool) error {
	if a.IsZero() {
		return nil
	}
	if sourcePoweredOff {
		return errors.New("confirm_powered_off cannot be combined with source_powered_off")
	}
	return a.validate()
}

func (a ClusterVMMigrateAttestation) validate() error {
	validID := func(id string, max int) bool {
		return len(id) > 0 && len(id) <= max && strings.TrimSpace(id) == id && !strings.ContainsAny(id, "/\\\r\n\x00")
	}
	if !validID(a.OperationID, 200) {
		return errors.New("confirm_powered_off requires the interrupted move's operation_id")
	}
	if len(a.HostIDs) < 1 || len(a.HostIDs) > 2 || len(a.HostIDs) == 2 && a.HostIDs[0] == a.HostIDs[1] {
		return errors.New("confirm_powered_off requires one or two distinct host_ids")
	}
	for _, id := range a.HostIDs {
		if !validID(id, maxClusterWireID) {
			return errors.New("confirm_powered_off contains an invalid host ID")
		}
	}
	return nil
}

// ClusterVMMigration is the master's durable record of one VM move in progress
// (pending_migration in cluster/vms.json), reported for display.
type ClusterVMMigration struct {
	VMID         string `json:"vm_id"`
	OperationID  string `json:"operation_id"`
	SourceHostID string `json:"source_host_id"`
	TargetHostID string `json:"target_host_id"`
	Live         bool   `json:"live"`
	Stage        string `json:"stage"`
	// Retargetable permits asking for another target after snapshot resolution began.
	// Core still validates placement and requires the previous target to undo or leave.
	Retargetable bool `json:"retargetable,omitempty"`
	// SnapshotSettlement is "needed" while the move's snapshot resolution is refused until the
	// operator settles an interrupted delete, then the operator's recorded outcome (see
	// ClusterVMSnapshotSettleRequest) until the move's resolve step has finished the delete.
	SnapshotSettlement string `json:"snapshot_settlement,omitempty"`
	// Progress is the source host's libvirt migration job, sampled by the master while the
	// stage is migrating. It is an observation only: never durable, absent after a restart.
	Progress *ClusterVMMigrationProgress `json:"progress,omitempty"`
	// SourceCoreVersion and TargetCoreVersion are the Nex Core versions the two hosts answered the
	// move's steps with. They are reported only; a difference never stops a move. Absent until
	// the host answered and after a master restart.
	SourceCoreVersion string `json:"source_core_version,omitempty"`
	TargetCoreVersion string `json:"target_core_version,omitempty"`
	// Copies are the disks the move copies to the target and the storage chosen for them. While
	// the stage is copy-disks, Progress carries the bytes copied so far.
	Copies []ClusterVMMoveCopy `json:"copies,omitempty"`
	// SourceUndone and TargetUndone report which host's part of a failed move's undo
	// (stage abort-target) has already settled.
	SourceUndone bool `json:"source_undone,omitempty"`
	TargetUndone bool `json:"target_undone,omitempty"`
}

// ClusterVMMigrationProgress is libvirt's live migration job on the source host. Total is the
// data libvirt expects to send, which grows when the guest dirties memory again.
type ClusterVMMigrationProgress struct {
	ProcessedBytes uint64 `json:"processed_bytes"`
	RemainingBytes uint64 `json:"remaining_bytes"`
	TotalBytes     uint64 `json:"total_bytes"`
	// BytesPerSecond is measured by the master from successive processed-byte observations.
	// It is absent until sampled, after a counter reset, and while stalled or stale.
	BytesPerSecond uint64    `json:"bytes_per_second,omitempty"`
	ObservedAt     time.Time `json:"observed_at"`
}

func (c ClusterCommand) Valid() error {
	if c.Action == "host-power" {
		if c.RequestID == "" || c.Power == nil {
			return errors.New("a host power command requires a request ID and body")
		}
		if err := requireClusterCommandTargets(c.Membership.MasterHostID, c.MemberHostID, "host power requires the cluster master", "host power requires the target host"); err != nil {
			return err
		}
		return c.Power.Valid(c.MemberHostID)
	}
	if c.Action == CrossSiteActionMigrate || c.Action == CrossSiteActionCancel || c.Action == CrossSiteActionCleanup {
		if err := requireNonEmptyBoundedID(c.Membership.MasterHostID, "a cross-site move requires the source cluster master"); err != nil {
			return err
		}
		if c.RequestID == "" || c.CrossSite == nil {
			return errors.New("a cross-site command carries its request and body")
		}
		return c.CrossSite.Valid(c.Action)
	}
	// An evacuation goes to the master, which reads its own membership and VM records.
	if c.Action == "evacuate" {
		if c.RequestID == "" || c.Evacuation == nil {
			return errors.New("an evacuation command carries its request")
		}
		if err := requireClusterCommandTargets(c.Membership.MasterHostID, c.MemberHostID, "a host evacuation requires the cluster master", "a host evacuation requires the host"); err != nil {
			return err
		}
		return c.Evacuation.Valid()
	}
	if c.RequestID != "" && (c.Action == ClusterCommandRecover || c.Action == ClusterCommandRecoverCancel) {
		return c.validRecoveryCommand()
	}
	if c.RequestID == "" || c.Action != "member-join" && c.Action != "storage-reconcile" && c.Action != "join" && c.Action != "maintenance" && c.Action != "master-change" && c.Action != "eject" && c.Action != "transfer-cancel" && c.Action != "promote" && c.Action != "update-rollout" && c.Action != "update-control" && !c.IsVMMigration() && c.Action != "snapshot-settle" {
		return errors.New("invalid cluster command action")
	}
	// A rollout is the master's own multi-step job: it carries only the routing target and its
	// request; the master reads its own membership.
	if c.Action == "update-rollout" || c.Action == "update-control" {
		if c.Update == nil {
			return errors.New("a cluster update command carries no update request")
		}
		if err := requireNonEmptyBoundedID(c.Membership.MasterHostID, "a cluster update requires the cluster master"); err != nil {
			return err
		}
		return c.Update.Valid(c.Action)
	}
	// A promotion is the one transfer action addressed to a host that is not the master:
	// the old master is gone, so the operator's chosen candidate performs it.  No
	// membership is on the wire, because the candidate reads the replica it already holds.
	if c.Action == "promote" {
		return requireNonEmptyBoundedID(c.MemberHostID, "cluster promotion requires the candidate host")
	}
	// A move goes to the master, which reads the VM's owner and the membership itself.
	if c.IsVMMigration() {
		if err := requireNonEmptyBoundedID(c.Membership.MasterHostID, "a VM move requires the cluster master"); err != nil {
			return err
		}
		if c.Migrate == nil {
			return errors.New("a VM move carries no migrate request")
		}
		if err := requireNonEmptyBoundedID(c.Migrate.VMID, "a VM move requires the VM"); err != nil {
			return err
		}
		if err := ValidClusterVMStorageMap(c.Migrate.StorageMap); err != nil {
			return err
		}
		if (c.Action == ClusterVMMigrateConfirmAction) == c.Migrate.ConfirmPoweredOff.IsZero() {
			return errors.New("migrate-confirm requires confirm_powered_off, and confirm_powered_off requires migrate-confirm")
		}
		if err := c.Migrate.ConfirmPoweredOff.Valid(c.Migrate.SourcePoweredOff); err != nil {
			return err
		}
		return requireNonEmptyBoundedID(c.Migrate.TargetHostID, "a VM move requires a target host")
	}
	// A snapshot settlement goes to the master, which checks the VM's move itself.
	if c.Action == "snapshot-settle" {
		if err := requireNonEmptyBoundedID(c.Membership.MasterHostID, "a snapshot settlement requires the cluster master"); err != nil {
			return err
		}
		if c.SnapshotSettle == nil {
			return errors.New("a snapshot settlement carries no request")
		}
		return c.SnapshotSettle.Valid()
	}
	// A master change, an eject and a cancel carry no membership for the same reason
	// maintenance does not: the master reads its own record, and a membership composed in
	// the Controller could already be stale.  Only the routing target and the subject host
	// are on the wire; ExpectedVersion, when set, is checked against the master's own
	// membership generation.
	if c.Action == "master-change" || c.Action == "eject" || c.Action == "transfer-cancel" {
		return requireClusterCommandTargets(c.Membership.MasterHostID, c.MemberHostID, "cluster authority transfer requires the cluster master", "cluster authority transfer requires a target host")
	}
	// Maintenance carries no membership either: the master reads its own, and composing one
	// in the Controller would make a drain depend on a mirror that may already be stale.
	// Only the routing target and the drained host are on the wire.
	if c.Action == "maintenance" {
		return requireClusterCommandTargets(c.Membership.MasterHostID, c.MemberHostID, "cluster maintenance requires the cluster master", "cluster maintenance requires a member host")
	}
	// A join carries the master's invitation instead of a membership record: the target is
	// not a member yet, and the Controller never composes a membership for it.
	if c.Action == "join" {
		if c.MemberHostID == "" || len(c.MemberHostID) > 128 || c.MasterURL == "" || len(c.MasterURL) > 512 {
			return errors.New("cluster join requires a member host and master URL")
		}
		if c.ClusterCAPEM == "" || len(c.ClusterCAPEM) > 16384 || c.Invitation == "" || len(c.Invitation) > 8192 {
			return errors.New("cluster join requires a cluster CA and invitation")
		}
		if len(c.PeerOrigin) > 512 {
			return errors.New("cluster join peer origin is too long")
		}
		return nil
	}
	if err := c.Membership.Valid(); err != nil {
		return err
	}
	if c.ExpectedVersion != 0 && c.ExpectedVersion != c.Membership.Generation {
		return errors.New("cluster command membership generation changed")
	}
	if c.Action == "storage-reconcile" && c.RepositoryID == "" {
		return errors.New("cluster storage reconciliation requires a repository")
	}
	return nil
}

// ClusterHostWatchdog is one host's own report of the watchdog device it has, read from sysfs
// only.  Nex Core never opens /dev/watchdog to find out: on most drivers opening the device
// starts the timer, and sanlock's watchdog daemon is the only thing that may feed it.
type ClusterHostWatchdog struct {
	// Kind is the closed classification: hardware, software (the kernel's softdog),
	// emulated (a hypervisor's device on a virtual host), unknown or none.
	Kind string `json:"kind"`
	// Device is a sysfs name such as watchdog0. Nothing here opens a /dev path.
	// Driver names the kernel module so operators can check the classification.
	Device string `json:"device,omitempty"`
	Driver string `json:"driver,omitempty"`
	// TimeoutSeconds is the device's configured timeout. Zero means the kernel did not say.
	TimeoutSeconds int `json:"timeout_seconds,omitempty"`
	// NoWayOut is the kernel's own setting that closing the device does not stop the
	// timer, and InUse that something already holds the device open.  Both are read from
	// sysfs; a device already in use is reported, not taken.
	NoWayOut bool `json:"nowayout,omitempty"`
	InUse    bool `json:"in_use,omitempty"`
}

// The watchdog classifications.  Closed: the Controller and the UI switch on them.
const (
	ClusterWatchdogHardware = "hardware"
	ClusterWatchdogSoftware = "software"
	ClusterWatchdogUnknown  = "unknown"
	ClusterWatchdogNone     = "none"
	// ClusterWatchdogEmulated is a device a hypervisor presents to a host that is itself a
	// virtual machine. A physical host never reports it.
	ClusterWatchdogEmulated = "emulated"
)

// Valid bounds what a host may report about its own watchdog.
func (w ClusterHostWatchdog) Valid() error {
	switch w.Kind {
	case ClusterWatchdogHardware, ClusterWatchdogEmulated, ClusterWatchdogSoftware, ClusterWatchdogUnknown, ClusterWatchdogNone:
	default:
		return errors.New("unsupported watchdog kind")
	}
	if len(w.Device) > 64 || len(w.Driver) > 128 ||
		strings.ContainsAny(w.Device+w.Driver, "\x00\r\n") ||
		w.TimeoutSeconds < 0 || w.TimeoutSeconds > 86400 {
		return errors.New("invalid watchdog report")
	}
	return nil
}

func (m ClusterMembership) Valid() error {
	if m.ClusterID == "" || m.MasterHostID == "" || m.Generation == 0 {
		return errors.New("cluster membership requires cluster, master and generation")
	}
	if m.Name != "" && !ValidResourceName(m.Name) {
		return errors.New("cluster membership has an invalid name")
	}
	for _, name := range m.BackupNames {
		if !ValidResourceName(name) {
			return errors.New("cluster membership has an invalid historical backup name")
		}
	}
	for _, site := range m.BackupSites {
		if len(site) > 200 || !utf8.ValidString(site) {
			return errors.New("cluster membership has an invalid backup site name")
		}
	}
	for operationID, rename := range m.Renames {
		if !ValidSnapshotOperationID(operationID) || rename.Valid() != nil || rename.ClusterID != m.ClusterID {
			return errors.New("cluster membership has an invalid rename receipt")
		}
	}
	if m.StorageLease != nil {
		if err := m.StorageLease.Valid(m.ClusterID); err != nil {
			return err
		}
	}
	if m.HA != nil {
		if err := m.HA.Valid(); err != nil {
			return err
		}
	}
	if err := ValidTagColours(m.TagColours); err != nil {
		return err
	}
	seen, leaseIDs, master := map[string]bool{}, map[uint64]bool{}, false
	maxLeaseID := uint64(0)
	for _, member := range m.Members {
		_, hexErr := hex.DecodeString(member.CertificateSHA256)
		if member.HostID == "" || seen[member.HostID] || len(member.CertificateSHA256) != 64 || hexErr != nil || member.Generation != m.Generation || (member.Status != "ready" && member.Status != "pending" && member.Status != "failed" && member.Status != "ejected") {
			return errors.New("invalid cluster member record")
		}
		if member.Hostname != "" && !ValidClusterHostname(member.Hostname) {
			return errors.New("invalid cluster member hostname")
		}
		if member.Power != nil && member.Power.Valid(member.HostID) != nil {
			return errors.New("invalid cluster member power record")
		}
		if member.SanlockHostID > ClusterSanlockMaxHostID || member.SanlockHostID != 0 && leaseIDs[member.SanlockHostID] ||
			m.StorageLease != nil && member.SanlockHostID == 0 {
			return errors.New("cluster member sanlock host IDs are missing, duplicated or out of range")
		}
		if member.SanlockHostID != 0 {
			leaseIDs[member.SanlockHostID] = true
			if member.SanlockHostID > maxLeaseID {
				maxLeaseID = member.SanlockHostID
			}
		}
		seen[member.HostID] = true
		master = master || member.HostID == m.MasterHostID && member.Status == "ready"
	}
	if !master {
		return errors.New("cluster membership omits ready master")
	}
	if m.NextSanlockHostID != 0 && (m.NextSanlockHostID > ClusterSanlockMaxHostID+1 || m.NextSanlockHostID <= maxLeaseID) {
		return errors.New("cluster sanlock host ID allocator watermark is invalid")
	}
	return nil
}

const (
	BackupCancelAction     = "backup-cancel"
	BackupCancelUnknown    = "Backup run not found."
	BackupCancelledMessage = "Backup cancelled by operator."
)

// ClusterRequest and ClusterResult are a transient Controller/Core envelope carried by one
// report round trip. Core owns each decision: the master owns invitations and preflights,
// while a joining host durably fences its own command for join-abandon.
type ClusterRequest struct {
	RequestID    string               `json:"request_id"`
	ClusterID    string               `json:"cluster_id"`
	HostID       string               `json:"host_id"`
	Action       string               `json:"action"` // invite, join-abandon, promotion-preflight or storage-abandon-initialization
	MemberHostID string               `json:"member_host_id,omitempty"`
	MasterURL    string               `json:"master_url,omitempty"`
	StorageFiles *StorageFilesRequest `json:"storage_files,omitempty"`
	// CrossSite is the body of the cross-site-source-preflight, cross-site-destination-preflight
	// and cross-site-accept actions.
	CrossSite *CrossSiteRequest `json:"cross_site,omitempty"`
	// VMMove is the body of the vm-move-preview action.
	VMMove *ClusterVMMovePreviewRequest `json:"vm_move,omitempty"`
	// Recovery is the body of the recovery-discover and recovery-preflight actions.
	Recovery *RecoveryPlan `json:"recovery,omitempty"`
	// Apps is the body of the apps-* actions.
	Apps              *AppsQuery           `json:"apps,omitempty"`
	RestorePreview    *RestorePreviewQuery `json:"restore_preview,omitempty"`
	BackupOperationID string               `json:"backup_operation_id,omitempty"`
	// BackupSignIn is the body of the backup-sign-in-* actions.
	BackupSignIn *BackupSignInCall `json:"backup_sign_in,omitempty"`
}

func (r ClusterRequest) Valid() error {
	if r.RequestID == "" || len(r.RequestID) > 128 || r.ClusterID == "" || r.HostID == "" {
		return errors.New("cluster request does not address a host")
	}
	if r.BackupOperationID != "" || r.Action == BackupCancelAction {
		only := ClusterRequest{RequestID: r.RequestID, ClusterID: r.ClusterID, HostID: r.HostID, Action: BackupCancelAction, BackupOperationID: r.BackupOperationID}
		if r != only || !ValidSnapshotOperationID(r.BackupOperationID) {
			return errors.New("invalid backup cancellation request")
		}
		return nil
	}
	if r.BackupSignIn != nil || strings.HasPrefix(r.Action, "backup-sign-in-") {
		only := ClusterRequest{RequestID: r.RequestID, ClusterID: r.ClusterID, HostID: r.HostID, Action: r.Action, BackupSignIn: r.BackupSignIn}
		if r.BackupSignIn == nil || r != only {
			return errors.New("invalid backup sign-in request")
		}
		return r.BackupSignIn.Valid(r.Action)
	}
	if r.RestorePreview != nil || r.Action == RestorePreviewAction {
		if r.Action != RestorePreviewAction || r.RestorePreview == nil || r.RestorePreview.Request.HostID != r.HostID || r.MemberHostID != "" || r.MasterURL != "" || r.StorageFiles != nil || r.CrossSite != nil || r.VMMove != nil || r.Recovery != nil || r.Apps != nil {
			return errors.New("invalid restore preview")
		}
		return r.RestorePreview.Request.Valid()
	}
	if r.Apps != nil || strings.HasPrefix(r.Action, "apps-") {
		if r.Apps == nil || r.MemberHostID != "" || r.MasterURL != "" || r.StorageFiles != nil || r.CrossSite != nil || r.VMMove != nil || r.Recovery != nil {
			return errors.New("an applications request carries only its applications body")
		}
		return r.Apps.Valid(r.Action)
	}
	if r.Recovery != nil || r.Action == ClusterRequestRecoveryDiscover || r.Action == ClusterRequestRecoveryPreflight {
		return r.validRecovery()
	}
	if r.CrossSite != nil || r.Action == CrossSiteActionSourcePreflight || r.Action == CrossSiteActionDestinationPreflight || r.Action == CrossSiteActionAccept {
		if r.CrossSite == nil || r.MemberHostID != "" || r.MasterURL != "" || r.StorageFiles != nil {
			return errors.New("a cross-site request carries only its cross-site body")
		}
		return r.CrossSite.Valid(r.Action)
	}
	if r.Action != "storage-files" && r.StorageFiles != nil {
		return errors.New("unexpected storage files request")
	}
	if r.Action != ClusterVMMovePreviewAction && r.VMMove != nil {
		return errors.New("unexpected VM move preview request")
	}
	switch r.Action {
	case "invite", "promotion-preflight":
	case "join-abandon":
		// RequestID is the join operation to fence on the joining host.
		if r.MemberHostID != "" || r.MasterURL != "" {
			return errors.New("a join abandon names only its host and operation")
		}
	case ClusterVMMovePreviewAction:
		if r.MemberHostID != "" || r.MasterURL != "" || r.VMMove == nil {
			return errors.New("a move preview names only the VM and the target host")
		}
		return r.VMMove.Valid()
	case "storage-files":
		if r.MemberHostID != "" || r.MasterURL != "" || r.StorageFiles == nil {
			return errors.New("storage files request requires only its selected repository")
		}
		return r.StorageFiles.Valid()
	case ClusterEvacuationPreviewAction:
		// MemberHostID is the host an evacuation would empty; HostID is the master that plans it.
		if r.MemberHostID == "" || len(r.MemberHostID) > 128 || r.MasterURL != "" {
			return errors.New("an evacuation preview names only the host to evacuate")
		}
	case "storage-abandon-initialization":
		// RequestID is the storage-register task whose initialization is abandoned.
		if r.MemberHostID != "" || r.MasterURL != "" {
			return errors.New("an initialization abandon names only its host and task")
		}
	default:
		return errors.New("unknown cluster request")
	}
	return nil
}

// ClusterJoinInvitation is the master-issued, single-use credential a joining Core redeems
// against the master by itself. The Controller retains it only for command delivery and
// scrubs it after a reported outcome or its delivery window; it is not logged or audited.
type ClusterJoinInvitation struct {
	MasterURL    string    `json:"master_url"`
	ClusterCAPEM string    `json:"cluster_ca_pem"`
	Invitation   string    `json:"invitation"`
	ExpiresAt    time.Time `json:"expires_at"`
}

type ClusterResult struct {
	RequestID    string                 `json:"request_id"`
	ClusterID    string                 `json:"cluster_id"`
	HostID       string                 `json:"host_id"`
	Status       string                 `json:"status"` // succeeded or failed
	Error        string                 `json:"error,omitempty"`
	ObservedAt   time.Time              `json:"observed_at"`
	Invitation   *ClusterJoinInvitation `json:"invitation,omitempty"`
	StorageFiles *StorageFilesResult    `json:"storage_files,omitempty"`
	// Promotion is the candidate's full structured verdict, answered to a preflight.  It
	// is computed on Core for that one round trip and stored by no one.
	Promotion *ClusterPromotionVerdict `json:"promotion,omitempty"`
	// CrossSite is the answer of a cross-site preflight or accept: the VM summary, the plan or the
	// reservation, computed on Core for that one round trip. An acceptance carries a secret the
	// Controller holds in memory only.
	CrossSite *CrossSiteAnswer `json:"cross_site,omitempty"`
	// Evacuation is the master's plan, answered to an evacuation-preview for that one round trip.
	Evacuation *ClusterEvacuationPreview `json:"evacuation,omitempty"`
	// VMMove is the master's answer to a vm-move-preview for that one round trip.
	VMMove *ClusterVMMovePreview `json:"vm_move,omitempty"`
	// RecoveryDiscovery and RecoveryPreflight answer recovery-discover and recovery-preflight for
	// that one round trip; no one stores them.
	RecoveryDiscovery *RecoveryDiscovery `json:"recovery_discovery,omitempty"`
	RecoveryPreflight *RecoveryPreflight `json:"recovery_preflight,omitempty"`
	// Apps answers the apps-* actions for that one round trip.
	Apps           *AppsAnswer     `json:"apps,omitempty"`
	RestorePreview *RestorePreview `json:"restore_preview,omitempty"`
	// BackupSignIn answers the backup-sign-in-* actions for that one round trip.
	BackupSignIn *BackupSignIn `json:"backup_sign_in,omitempty"`
}

// ClusterJoinStatus is the joining host's own report of its durable staged join.  Stage is the
// step it must still perform (precheck, csr, joined, rehomed, advertised) or "ready"; a host
// that is already a member but has not finished reports needs_attention, never success.
type ClusterJoinStatus struct {
	OperationID string    `json:"operation_id"`
	Stage       string    `json:"stage"`
	Status      string    `json:"status"` // pending, succeeded, failed or needs_attention
	Error       string    `json:"error,omitempty"`
	ObservedAt  time.Time `json:"observed_at"`
}

// ClusterStorageAccess is a member's observed access to a master-owned repository.  It is not
// a placement grant: Core checks current access again before every VM write or start.
type ClusterStorageAccess struct {
	RepositoryID string    `json:"repository_id"`
	HostID       string    `json:"host_id"`
	Generation   uint64    `json:"generation"`
	Identity     string    `json:"identity"`
	Readable     bool      `json:"readable"`
	Writable     bool      `json:"writable"`
	QEMUWritable bool      `json:"qemu_writable"`
	Locking      bool      `json:"locking"`
	ObservedAt   time.Time `json:"observed_at"`
	Error        string    `json:"error,omitempty"`
	// ISCSIPaths is the member's path health of a multipath iSCSI repository.
	ISCSIPaths []ISCSIPathStatus `json:"iscsi_paths,omitempty"`
}

// ClusterNetworkAccess is a member's observed apply of a master-owned VLAN network. It is not
// a placement grant: Core checks the bridge again before attaching a guest NIC.
type ClusterNetworkAccess struct {
	NetworkID            string                     `json:"network_id"`
	HostID               string                     `json:"host_id"`
	Generation           uint64                     `json:"generation"`
	Bridge               string                     `json:"bridge,omitempty"`
	UplinkPresent        bool                       `json:"uplink_present"`
	ObservedAt           time.Time                  `json:"observed_at"`
	Error                string                     `json:"error,omitempty"`
	State                string                     `json:"state,omitempty"`
	MembershipGeneration uint64                     `json:"membership_generation,omitempty"`
	EndpointDigest       string                     `json:"endpoint_digest,omitempty"`
	EffectiveMTU         int                        `json:"effective_mtu,omitempty"`
	PolicyVerified       bool                       `json:"policy_verified,omitempty"`
	Peers                []PrivateNetworkPeerAccess `json:"peers,omitempty"`
	ExpiresAt            *time.Time                 `json:"expires_at,omitempty"`
}

// PrivateNetworkPeerAccess is a fresh, operation-bound observation of both directions.
type PrivateNetworkPeerAccess struct {
	HostID     string    `json:"host_id"`
	Forward    bool      `json:"forward"`
	Reverse    bool      `json:"reverse"`
	ObservedAt time.Time `json:"observed_at"`
	Error      string    `json:"error,omitempty"`
}
