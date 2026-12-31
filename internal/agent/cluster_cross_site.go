// SPDX-License-Identifier: AGPL-3.0-only
package agent

// A cross-site move carries one VM from this cluster to another cluster the same Controller
// manages. The source master runs the move as a durable job (cluster_cross_site_source.go) and the
// destination master keeps a durable incoming reservation (cluster_cross_site_dest.go). The two
// masters talk over the destination master's token-authenticated control route
// (cluster_cross_site_peer.go); disks go host to host over the shared disk-transfer data plane.
// The Controller only brokers the preflight and acceptance requests in memory and delivers the
// destination's credential to the source master inside one durable command.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const (
	clusterCrossSitePath     = "/api/v1/cluster/cross-site/"
	clusterCrossSiteStepPath = clusterCrossSitePath + "step"
	crossSiteTransferPath    = clusterCrossSitePath + "transfers/"
	crossSiteReservationTTL  = 24 * time.Hour
	// crossSiteRetention is how long a settled incoming record stays, in the replicas too, so the
	// source can still learn the outcome after any number of destination master changes.
	crossSiteRetention = 30 * 24 * time.Hour
)

// clusterVMPendingCrossSite is the small replicated fence on a VM that is moving to another
// cluster. Tokens, file lists and progress live in the source master's own job file, never in the
// authority replica. While it is set the VM is sealed: no start, autostart, update, snapshot,
// backup, delete or local move is admitted (clusterVMMigrationBusy), and only a stop is.
type clusterVMPendingCrossSite struct {
	OperationID          string `json:"operation_id"`
	TransferID           string `json:"transfer_id"`
	DestinationClusterID string `json:"destination_cluster_id"`
	DestinationHostID    string `json:"destination_host_id"`
	Stage                string `json:"stage"`
}

// crossSiteSealedRefusal is the words every refused operation on a sealed VM carries.
func crossSiteSealedRefusal(vmID string, p *clusterVMPendingCrossSite) error {
	return errors.New("VM " + vmID + " is being moved to another cluster (operation " + p.OperationID + "); wait for the move to finish or cancel it")
}

// crossSiteIncoming is the destination master's durable reservation of one arriving VM.
type crossSiteIncoming struct {
	TransferID      string `json:"transfer_id"`
	RequestID       string `json:"request_id"`
	TokenSHA256     string `json:"token_sha256"`
	VMID            string `json:"vm_id"`
	SourceClusterID string `json:"source_cluster_id"`
	SourceHostID    string `json:"source_host_id"`
	TargetHostID    string `json:"target_host_id"`
	// Spec is the definition the VM has here: mapped storage and networks, this cluster and host.
	// A settled record drops it, the maps and the file lists (crossSiteSettled).
	Spec        protocol.VMCreateSpec          `json:"spec,omitzero"`
	SpecSHA256  string                         `json:"spec_sha256"`
	StorageMap  map[string]string              `json:"storage_map,omitempty"`
	NetworkMap  map[string]string              `json:"network_map,omitempty"`
	Files       []protocol.CrossSiteFileTarget `json:"files,omitempty"`
	SourceFiles []protocol.CrossSiteFile       `json:"source_files,omitempty"`
	TotalBytes  int64                          `json:"total_bytes"`
	// Stage is reserved, committing, committed or cancelled.
	Stage       string    `json:"stage"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	CommittedAt time.Time `json:"committed_at,omitempty"`
	// WasRunning is the source's word at commit that the guest was running, kept so a tick that
	// finishes the commit still starts it. StartPending is a guest that was running before the
	// move and is still to be started here.
	WasRunning    bool   `json:"was_running,omitempty"`
	StartPending  bool   `json:"start_pending,omitempty"`
	StartError    string `json:"start_error,omitempty"`
	StartAttempts int    `json:"start_attempts,omitempty"`
	// SettledAt is when the target acknowledged what the ended transfer owed it: the discard of a
	// cancelled one, the finish of a committed one. Until then the tick asks again.
	SettledAt time.Time `json:"settled_at,omitempty"`
	// Abandoned is a record this host held when it became master that the adopted replica lacked:
	// the cluster lost track of it. It never answers the source, reserves or is picked for a retry.
	Abandoned bool `json:"abandoned,omitempty"`
	// ImportRefused is the target's refusal to discard the copy because an import of the transfer is
	// marked there. It needs the operator, and from then on only the target's discard confirms a
	// cancellation.
	ImportRefused bool `json:"import_refused,omitempty"`
	// ImportAttempt is the commit's import attempt, which the target marks (import-begun). It is saved
	// and replicated before the target is asked, so a successor resumes it.
	ImportAttempt string `json:"import_attempt,omitempty"`
	// ImportUndoing is an undo of ImportAttempt begun, saved and replicated before the target is asked
	// to clear its mark; both are cleared once the target confirms it. A later commit finishes an
	// unconfirmed undo and imports under a new attempt, so an earlier undo that reaches the target
	// late never clears the new mark. It is always written, so beginning an undo never makes the
	// record larger and is never refused for room.
	ImportUndoing bool `json:"import_undoing"`
}

// crossSiteLive is an incoming transfer still under way: reserved or committing, and neither settled
// nor abandoned.
func crossSiteLive(in crossSiteIncoming) bool {
	return (in.Stage == crossSiteReserved || in.Stage == crossSiteCommitting) && in.SettledAt.IsZero() && !in.Abandoned
}

const (
	crossSiteReserved   = "reserved"
	crossSiteCommitting = "committing"
	crossSiteCommitted  = "committed"
	crossSiteCancelled  = "cancelled"
)

// crossSiteOutgoing is the source master's durable job for one VM. It holds the destination's
// credential, so the file is 0600 and never replicated.
type crossSiteOutgoing struct {
	VMID        string                   `json:"vm_id"`
	Name        string                   `json:"name"`
	OperationID string                   `json:"operation_id"`
	Accept      protocol.CrossSiteAccept `json:"accept"`
	OwnerHostID string                   `json:"owner_host_id"`
	// Stage is a protocol.CrossSiteStage* value.
	Stage      string `json:"stage"`
	WasRunning bool   `json:"was_running"`
	// Layout and Files are what the stopped VM actually has, listed once the guest is off.
	Layout  *vmhost.MigrationLayout `json:"layout,omitempty"`
	Files   []crossSiteSendFile     `json:"files,omitempty"`
	Bytes   int64                   `json:"bytes,omitempty"`
	Total   int64                   `json:"total,omitempty"`
	Rate    int64                   `json:"rate,omitempty"`
	LastAt  time.Time               `json:"last_at,omitempty"`
	LastSum int64                   `json:"last_sum,omitempty"`
	// SendAttempts counts the times the send job was started again after it failed.
	SendAttempts int `json:"send_attempts,omitempty"`
	// StoppingSince is when the guest was asked to shut down; ContactLost is when the destination
	// last stopped answering, zero while it does.
	StoppingSince time.Time `json:"stopping_since,omitempty"`
	ContactLost   time.Time `json:"contact_lost,omitempty"`
	// Cancel is set once the operator asked to cancel; CommitSent once a commit may have reached
	// the destination, after which a cancel needs the destination's own word. These flags, and
	// Refused, AbortSend, SenderAborted and NeedsAttention, are always written, so setting any of
	// them never makes the job larger.
	Cancel     bool `json:"cancel"`
	CommitSent bool `json:"commit_sent"`
	// Refused is a destination's definite refusal, after which Core stops asking and the move
	// waits for the operator to cancel it.
	Refused bool `json:"refused"`
	// AbortSend is a copy to stop on the owner host because the destination lost track of the
	// transfer; it stays set until the host acknowledges the abort.
	AbortSend bool `json:"abort_send"`
	// SenderAborted records that a cancellation already confirmed the destination's answer and
	// stopped the copy on the owner host, persisted before the VM is unsealed so a retry after a
	// crash does not ask for a sender abort that requires the seal.
	SenderAborted bool `json:"sender_aborted"`
	// Policies are the backup policies the VM left, kept for the operator's record.
	Policies []string `json:"policies,omitempty"`
	// Done is set when the job ended: Outcome is succeeded (the destination owns the VM) or failed
	// (the VM stays with its source). Error is Core's wording of the failure or the attention.
	Done           bool   `json:"done,omitempty"`
	Outcome        string `json:"outcome,omitempty"`
	Error          string `json:"error,omitempty"`
	NeedsAttention bool   `json:"needs_attention"`
	// SourceCopy is "kept" while the non-runnable copy stays on the source host, then "removed".
	SourceCopy      string     `json:"source_copy,omitempty"`
	SourceCopyBytes int64      `json:"source_copy_bytes,omitempty"`
	CopyChains      [][]string `json:"copy_chains,omitempty"`
	// CopyExtras are the files, directories and volumes beside the disk chains that belong to the
	// source copy: the shared firmware and the firmware copies of the snapshot points.
	CopyExtras []string `json:"copy_extras,omitempty"`
	// Artifacts are the firmware files exported for the copy; the destination installs them.
	Artifacts []protocol.BackupFirmwareArtifact `json:"artifacts,omitempty"`
	// CancelOperationID is the cancel command waiting for this job to end.
	CancelOperationID string    `json:"cancel_operation_id,omitempty"`
	StartedAt         time.Time `json:"started_at"`
	UpdatedAt         time.Time `json:"updated_at"`
	// EndedAt is when the job was first saved done; its receipt keeps it (crossSiteReceipt).
	EndedAt time.Time `json:"ended_at,omitempty"`
}

// crossSiteSendFile is one file the source host sends: where it is there, where it lands there.
type crossSiteSendFile struct {
	Index         int    `json:"index"`
	Kind          string `json:"kind"`
	Disk          int    `json:"disk"`
	Layer         int    `json:"layer"`
	Point         string `json:"point,omitempty"`
	Source        string `json:"source"`
	Target        string `json:"target"`
	Size          int64  `json:"size"`
	Format        string `json:"format"`
	BackingTarget string `json:"backing_target,omitempty"`
}

// clusterCrossSiteMu guards the incoming and outgoing files of this process. It is a leaf lock:
// no other lock is taken while it is held.
var clusterCrossSiteMu sync.Mutex

func crossSiteIncomingFile(s *Store) string {
	return filepath.Join(s.dir, "cluster/cross-site-in.json")
}

func crossSiteOutgoingFile(s *Store, vmID string) (string, error) {
	if !uuidLike(vmID) {
		return "", errors.New("invalid VM identity")
	}
	return filepath.Join(s.dir, "cluster/cross-site-out", vmID+".json"), nil
}

type crossSiteIncomingState struct {
	Transfers map[string]crossSiteIncoming `json:"transfers"`
}

func loadCrossSiteIncomingLocked(s *Store) (crossSiteIncomingState, error) {
	state := crossSiteIncomingState{Transfers: map[string]crossSiteIncoming{}}
	b, err := os.ReadFile(crossSiteIncomingFile(s))
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	if err = json.Unmarshal(b, &state); err != nil || state.Transfers == nil {
		return crossSiteIncomingState{Transfers: map[string]crossSiteIncoming{}}, errors.New("invalid cross-site incoming state")
	}
	return state, nil
}

func saveCrossSiteIncomingLocked(s *Store, state crossSiteIncomingState) error {
	b, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return vmhost.AtomicWrite(crossSiteIncomingFile(s), b, 0600)
}

// updateCrossSiteIncoming applies change to the reservation of transferID and saves it
// (crossSiteSave). A change that returns an error saves nothing.
func updateCrossSiteIncoming(s *Store, transferID string, change func(*crossSiteIncoming) error) (crossSiteIncoming, error) {
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	return changeCrossSiteIncoming(s, transferID, change)
}

// changeCrossSiteIncoming is updateCrossSiteIncoming for a caller that holds clusterVMMu.
func changeCrossSiteIncoming(s *Store, transferID string, change func(*crossSiteIncoming) error) (crossSiteIncoming, error) {
	var record crossSiteIncoming
	err := crossSiteSave(context.Background(), s, func() (*crossSiteOutgoing, *crossSiteIncomingState, error) {
		state, err := loadCrossSiteIncomingLocked(s)
		if err != nil {
			return nil, nil, err
		}
		var ok bool
		if record, ok = state.Transfers[transferID]; !ok {
			return nil, nil, errors.New("no such incoming transfer")
		}
		if err = change(&record); err != nil {
			return nil, nil, err
		}
		state.Transfers[transferID] = record
		return nil, &state, nil
	})
	return record, err
}

func readCrossSiteIncoming(s *Store, transferID string) (crossSiteIncoming, bool, error) {
	clusterCrossSiteMu.Lock()
	defer clusterCrossSiteMu.Unlock()
	state, err := loadCrossSiteIncomingLocked(s)
	record, ok := state.Transfers[transferID]
	return record, ok, err
}

func loadCrossSiteOutgoing(s *Store, vmID string) (*crossSiteOutgoing, error) {
	clusterCrossSiteMu.Lock()
	defer clusterCrossSiteMu.Unlock()
	return loadCrossSiteOutgoingLocked(s, vmID)
}

func loadCrossSiteOutgoingLocked(s *Store, vmID string) (*crossSiteOutgoing, error) {
	path, err := crossSiteOutgoingFile(s, vmID)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var job crossSiteOutgoing
	if err = json.Unmarshal(b, &job); err != nil || job.VMID != vmID {
		return nil, errors.New("invalid cross-site job state")
	}
	return &job, nil
}

// saveCrossSiteOutgoing writes the job durably, unsized and keeping its save time: only adoption,
// which takes the records of a replica that was sized, uses it.
func saveCrossSiteOutgoing(s *Store, job *crossSiteOutgoing) error {
	clusterCrossSiteMu.Lock()
	defer clusterCrossSiteMu.Unlock()
	crossSiteStamp(job)
	return writeCrossSiteOutgoingLocked(s, job)
}

// crossSiteStamp makes job ready to save. An ended job keeps when it first ended, and what it no
// longer uses goes: the destination's credentials, members and the master's pin, its copy's files
// and layout. The master it last asked, the firmware it sent and its source copy's chains and files
// stay, for the record and the cleanup. Ending never makes the job larger.
func crossSiteStamp(job *crossSiteOutgoing) {
	if !job.Done {
		return
	}
	if job.EndedAt.IsZero() {
		job.EndedAt = job.UpdatedAt
	}
	accept := job.Accept
	job.Accept = protocol.CrossSiteAccept{TransferID: accept.TransferID, DestinationClusterID: accept.DestinationClusterID, DestinationHostID: accept.DestinationHostID,
		Control: protocol.CrossSiteEndpoint{Origin: accept.Control.Origin}}
	crossSiteDropCopy(job)
	job.Layout = nil
}

// crossSiteDropCopy drops what only the copy uses: the receiver, the destination's file targets and
// mappings, the definition digest checked at the seal, the files and their progress. A cancel and the
// commit drop it, so neither makes the job larger.
func crossSiteDropCopy(job *crossSiteOutgoing) {
	job.Accept.Receiver, job.Accept.Files, job.Accept.StorageMap, job.Accept.NetworkMap, job.Accept.SpecSHA256 = protocol.CrossSiteEndpoint{}, nil, nil, nil, ""
	job.Files, job.Rate, job.LastAt, job.LastSum, job.SendAttempts, job.StoppingSince = nil, 0, time.Time{}, 0, 0, time.Time{}
}

var crossSiteWriteOutgoing = vmhost.AtomicWrite

func writeCrossSiteOutgoingLocked(s *Store, job *crossSiteOutgoing) error {
	path, err := crossSiteOutgoingFile(s, job.VMID)
	if err != nil {
		return err
	}
	b, err := json.Marshal(job)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return crossSiteWriteOutgoing(path, b, 0600)
}

// updateCrossSiteOutgoing loads, changes and saves the job of vmID (crossSiteSave).
func updateCrossSiteOutgoing(s *Store, vmID string, change func(*crossSiteOutgoing)) (*crossSiteOutgoing, error) {
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	return changeCrossSiteOutgoing(s, vmID, func(job *crossSiteOutgoing) error { change(job); return nil })
}

// changeCrossSiteOutgoing is updateCrossSiteOutgoing for a caller that holds clusterVMMu. A change
// that returns an error saves nothing.
func changeCrossSiteOutgoing(s *Store, vmID string, change func(*crossSiteOutgoing) error) (*crossSiteOutgoing, error) {
	var job *crossSiteOutgoing
	err := crossSiteSave(context.Background(), s, func() (*crossSiteOutgoing, *crossSiteIncomingState, error) {
		var err error
		if job, err = loadCrossSiteOutgoingLocked(s, vmID); err != nil || job == nil {
			return nil, nil, errors.Join(err, errors.New("no cross-site move is recorded for this VM"))
		}
		return job, nil, change(job)
	})
	return job, err
}

// listCrossSiteOutgoing is every job file of this master.
func listCrossSiteOutgoing(s *Store) ([]*crossSiteOutgoing, error) {
	clusterCrossSiteMu.Lock()
	defer clusterCrossSiteMu.Unlock()
	return listCrossSiteOutgoingLocked(s)
}

func listCrossSiteOutgoingLocked(s *Store) ([]*crossSiteOutgoing, error) {
	entries, err := os.ReadDir(filepath.Join(s.dir, "cluster/cross-site-out"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var jobs []*crossSiteOutgoing
	for _, entry := range entries {
		id, ok := strings.CutSuffix(entry.Name(), ".json")
		if !ok || !uuidLike(id) {
			continue
		}
		job, err := loadCrossSiteOutgoingLocked(s, id)
		if err != nil {
			return nil, err
		}
		if job != nil {
			jobs = append(jobs, job)
		}
	}
	return jobs, nil
}

// crossSiteEndedLimit bounds the receipts kept apart from their jobs; the oldest go first.
const crossSiteEndedLimit = 128

// The receipts of outgoing moves that ended and that no job file keeps any longer: a later move of the
// same VM replaced the job, or a master change brought the receipt while this host holds another job
// of the VM.
func crossSiteEndedFile(s *Store) string {
	return filepath.Join(s.dir, "cluster/cross-site-ended.json")
}

func loadCrossSiteEndedLocked(s *Store) ([]crossSiteReceipt, error) {
	b, err := os.ReadFile(crossSiteEndedFile(s))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var receipts []crossSiteReceipt
	if err == nil && json.Unmarshal(b, &receipts) != nil {
		err = errors.New("invalid cross-site receipts")
	}
	return receipts, err
}

// saveCrossSiteEndedLocked keeps the latest crossSiteEndedLimit of the receipts still within
// crossSiteRetention.
func saveCrossSiteEndedLocked(s *Store, receipts []crossSiteReceipt) error {
	receipts = crossSiteCurrentReceipts(receipts)
	if len(receipts) > crossSiteEndedLimit {
		slices.SortFunc(receipts, func(a, b crossSiteReceipt) int { return b.EndedAt.Compare(a.EndedAt) })
		receipts = receipts[:crossSiteEndedLimit]
	}
	b, err := json.Marshal(receipts)
	if err != nil {
		return err
	}
	return vmhost.AtomicWrite(crossSiteEndedFile(s), b, 0600)
}

// crossSiteSourceCopyKept is a VM whose source copy this cluster still holds after a move: its
// inventory seeds no owner record while the copy stays, because the host no longer defines it and
// the VM belongs to the other cluster.
func crossSiteSourceCopyKept(s *Store, vmID string) bool {
	job, err := loadCrossSiteOutgoing(s, vmID)
	return err == nil && job != nil && job.Outcome == "succeeded" && job.SourceCopy == "kept"
}

func crossSiteToken() (token, sha string, err error) {
	var b [32]byte
	if _, err = rand.Read(b[:]); err != nil {
		return "", "", err
	}
	token = base64.RawURLEncoding.EncodeToString(b[:])
	return token, crossSiteTokenSHA256(token), nil
}

func crossSiteTokenSHA256(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// crossSiteSpecSHA256 fingerprints the parts of a definition a move carries: the source master
// checks it again before it stops the guest, so a VM edited since the preview is never moved
// under the old plan.
func crossSiteSpecSHA256(spec protocol.VMCreateSpec) (string, error) {
	b, err := json.Marshal(spec)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// crossSiteHostOrigin is the HTTPS origin and certificate pin another cluster's host reaches
// hostID at: its advertised peer origin (this host's own when it advertises none) and the leaf
// certificate the membership records.
func crossSiteHostOrigin(membership protocol.ClusterMembership, self string, hostID string) (origin, pin string, err error) {
	member, ok := clusterMemberByID(membership, hostID)
	if !ok || member.Status != "ready" {
		return "", "", errors.New("host " + hostID + " is not a ready member of this cluster")
	}
	origin = member.PeerOrigin
	if origin == "" && hostID == self {
		own, ownErr := ownPeerOrigin()
		if ownErr != nil {
			return "", "", ownErr
		}
		origin = own.String()
	}
	if origin == "" || member.CertificateSHA256 == "" {
		return "", "", errors.New("host " + hostID + " has not advertised a peer endpoint")
	}
	if _, err = peerOrigin(origin); err != nil {
		return "", "", err
	}
	return strings.TrimRight(origin, "/"), member.CertificateSHA256, nil
}

// crossSiteMembers are this cluster's ready hosts as another cluster reaches them, at most
// protocol.CrossSiteMaxMembers: the hosts a source asks when the master it knows stops answering.
func crossSiteMembers(membership protocol.ClusterMembership, self string) []protocol.CrossSiteMember {
	var out []protocol.CrossSiteMember
	for _, member := range membership.Members {
		if len(out) == protocol.CrossSiteMaxMembers {
			break
		}
		if origin, pin, err := crossSiteHostOrigin(membership, self, member.HostID); err == nil {
			out = append(out, protocol.CrossSiteMember{HostID: member.HostID, Origin: origin, PinSHA256: pin})
		}
	}
	return out
}

// crossSiteNames lists a VM's effective MAC addresses.
func crossSiteMACs(spec protocol.VMCreateSpec) []string {
	macs := make([]string, len(spec.NICs))
	for i, nic := range spec.NICs {
		macs[i] = strings.ToLower(protocol.NICMAC(spec.ID, i, nic))
	}
	return macs
}

// ClusterVMCrossSiteReport is this master's cross-site moves for the Controller's display: its
// jobs, outgoing, until the source copy is removed, and its incoming transfers under way or abandoned
// unsettled.
func ClusterVMCrossSiteReport(s *Store) []protocol.ClusterVMCrossSite {
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return nil
	}
	var out []protocol.ClusterVMCrossSite
	jobs, _ := listCrossSiteOutgoing(s)
	now := time.Now()
	for _, job := range jobs {
		if job.Done && (job.Outcome != "succeeded" || job.SourceCopy != "kept") {
			continue
		}
		committed := job.Stage == protocol.CrossSiteStageCommitted || job.Outcome == "succeeded"
		var rate int64
		if age := now.Sub(job.LastAt); job.Stage == protocol.CrossSiteStageCopying && !job.Cancel && !job.NeedsAttention && age >= 0 && age < 30*time.Second {
			rate = job.Rate
		}
		out = append(out, protocol.ClusterVMCrossSite{
			VMID: job.VMID, Name: job.Name, TransferID: job.Accept.TransferID, OperationID: job.OperationID, Direction: "outgoing",
			SourceClusterID: membership.ClusterID, SourceHostID: job.OwnerHostID,
			DestinationClusterID: job.Accept.DestinationClusterID, DestinationHostID: job.Accept.DestinationHostID,
			Stage: job.Stage, Bytes: job.Bytes, TotalBytes: job.Total, BytesPerSecond: rate, Committed: committed,
			Cancellable: !committed && !job.Done, NeedsAttention: job.NeedsAttention, SourceCopy: job.SourceCopy,
			SourceCopyBytes: job.SourceCopyBytes, Error: resultError(job.Error),
		})
	}
	clusterCrossSiteMu.Lock()
	incoming, err := loadCrossSiteIncomingLocked(s)
	clusterCrossSiteMu.Unlock()
	if err != nil {
		return out
	}
	for _, in := range incoming.Transfers {
		abandoned, refused := in.Abandoned && in.SettledAt.IsZero(), in.ImportRefused && in.SettledAt.IsZero()
		if !crossSiteLive(in) && !abandoned && !refused {
			continue
		}
		expires := in.ExpiresAt
		entry := protocol.ClusterVMCrossSite{
			VMID: in.VMID, Name: in.Spec.Name, TransferID: in.TransferID, Direction: "incoming",
			SourceClusterID: in.SourceClusterID, SourceHostID: in.SourceHostID,
			DestinationClusterID: membership.ClusterID, DestinationHostID: in.TargetHostID,
			Stage: map[string]string{crossSiteReserved: protocol.CrossSiteStagePreparing, crossSiteCommitting: protocol.CrossSiteStageCommitting,
				crossSiteCommitted: protocol.CrossSiteStageCommitted, crossSiteCancelled: protocol.CrossSiteStageCancelling}[in.Stage],
			TotalBytes: in.TotalBytes, ExpiresAt: &expires,
		}
		switch {
		case abandoned:
			entry.NeedsAttention, entry.Error = true, crossSiteAbandonedText(in)
		case refused:
			entry.NeedsAttention, entry.Error = true, "Host "+in.TargetHostID+" refused to discard the copy because an import of it began there; it may hold the VM's disks. Check the host; Core keeps asking."
		}
		out = append(out, entry)
	}
	slices.SortFunc(out, func(a, b protocol.ClusterVMCrossSite) int { return strings.Compare(a.TransferID, b.TransferID) })
	return out
}

// crossSiteResult builds a command result.
func crossSiteResult(operationID, status, message string) protocol.Result {
	return protocol.Result{OperationID: operationID, Status: status, Error: resultError(message), ObservedAt: time.Now().UTC()}
}

var errCrossSiteNotMaster = errors.New("a cross-site move is performed by the cluster master")

// crossSiteMaster is this cluster's membership when this host is its master with writable authority.
func crossSiteMaster(s *Store) (protocol.ClusterMembership, error) {
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return membership, errCrossSiteNotMaster
	}
	if err = requireClusterAuthorityWritable(s); err != nil {
		return membership, err
	}
	return membership, nil
}

// changeCrossSiteRecord replaces vmID's record under the master's authority. change returns nil to
// remove the record.
func changeCrossSiteRecord(s *Store, vmID string, change func(record clusterVMRecord, exists bool) (*clusterVMRecord, error)) error {
	return changeClusterStorageImport(s, vmID, change)
}

func crossSiteStageText(job *crossSiteOutgoing) string {
	switch job.Stage {
	case protocol.CrossSiteStagePreparing:
		return "preparing the move of VM " + job.Name
	case protocol.CrossSiteStageStopping:
		return "waiting for VM " + job.Name + " to shut down"
	case protocol.CrossSiteStageCopying:
		return fmt.Sprintf("copying VM %s to cluster %s: %d of %d bytes", job.Name, job.Accept.DestinationClusterID, job.Bytes, job.Total)
	case protocol.CrossSiteStageCommitting:
		return "waiting for cluster " + job.Accept.DestinationClusterID + " to take ownership of VM " + job.Name
	case protocol.CrossSiteStageCancelling:
		return "cancelling the move of VM " + job.Name
	}
	return "moving VM " + job.Name + " to another cluster"
}

// crossSiteKind is a cross-site command kind: the migrate, cancel and cleanup commands to the
// source master.
func crossSiteKind(kind string) bool {
	return kind == protocol.CrossSiteKindMigrate || kind == protocol.CrossSiteKindCancel || kind == protocol.CrossSiteKindCleanup
}

var crossSiteTicking atomic.Bool

// StartClusterCrossSiteTick takes this master's cross-site jobs one step further in the
// background, so the worker that runs commands is never held by a guest shutting down, a copy or a
// commit. A tick still running makes the next one a no-op; deliver gets each result.
func StartClusterCrossSiteTick(ctx context.Context, s *Store, deliver func(protocol.Result)) {
	if !crossSiteTicking.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer crossSiteTicking.Store(false)
		for _, result := range ReconcileClusterCrossSites(ctx, s) {
			deliver(result)
		}
	}()
}

// scrubCrossSiteCommand drops the destination's credentials from a journaled migrate command whose
// operation ended; the Controller scrubs its own copy the same way.
func scrubCrossSiteCommand(cmd *protocol.Command) {
	if cmd.Cluster != nil && cmd.Cluster.CrossSite != nil && cmd.Cluster.CrossSite.Accept != nil {
		accept := *cmd.Cluster.CrossSite.Accept
		accept.Control.Token, accept.Receiver.Token = "", ""
		body := *cmd.Cluster.CrossSite
		body.Accept = &accept
		cluster := *cmd.Cluster
		cluster.CrossSite = &body
		cmd.Cluster = &cluster
	}
}

// crossSiteReservationFor is how long a reservation of total bytes lasts: a day, plus an hour per
// 36 GiB (a 10 MiB/s link), capped at the receiver's maximum lifetime (the receiver renews as bytes
// arrive).
func crossSiteReservationFor(total int64) time.Duration {
	extra := max(total, 0) / (10 << 20)
	limit := int64((diskTransferMaxLifetime - crossSiteReservationTTL) / time.Second)
	return crossSiteReservationTTL + time.Duration(min(extra, limit))*time.Second
}
