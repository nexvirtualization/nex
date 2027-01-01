// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"log"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// ManagedEngine owns Controller-created guests separately from local appliance recovery.
// Its journal survives Controller disconnects. The only command that starts a guest is a
// vm-create asking for start_after_create, and it starts that guest once, after the definition
// is verified; every other command leaves power state to vm-power.
type ManagedEngine struct {
	stateDir, networkDir string
	// cacheJournals keeps decoded journals in decodedJournals. NewManaged sets it; the engines
	// built over temporary staging directories leave it off, so a deleted directory's journals
	// are not kept in memory.
	cacheJournals bool
	// observe verifies an interrupted creation or edit in the given libvirt state; nil selects
	// observeDefinition (tests stub it).
	observe func(context.Context, managedJournal, string) error
	// observeChains is injectable for lifecycle tests that deliberately model libvirt without
	// qemu-img; production leaves it nil and reads the full native chain.
	observeChains func(context.Context, []managedJournal, managedJournal) ([][]string, error)
	usbMu         sync.Mutex
	usbConnected  map[string]usbObservation
}

type managedOperationsLockKey struct{}
type managedOperationsLockScope struct {
	stateDir string
	held     atomic.Bool
}

// Remote reconciliation validates private topology while already owning operations.lock.
func withManagedOperationsLock(ctx context.Context, stateDir string) (context.Context, func()) {
	scope := &managedOperationsLockScope{stateDir: stateDir}
	scope.held.Store(true)
	return context.WithValue(ctx, managedOperationsLockKey{}, scope), func() { scope.held.Store(false) }
}

type urgentStopKey struct{}

// WithUrgentStop lets a Force stop run while another VM's task holds the operations lock. It only pulls
// the VM's power, which a guest can also do by itself at any moment, and writes its own journal.
func WithUrgentStop(ctx context.Context) context.Context {
	return context.WithValue(ctx, urgentStopKey{}, true)
}

func managedOperationsLockHeld(ctx context.Context, stateDir string) bool {
	scope, ok := ctx.Value(managedOperationsLockKey{}).(*managedOperationsLockScope)
	return ok && scope.stateDir == stateDir && scope.held.Load()
}

func (e *ManagedEngine) diskChains(ctx context.Context, js []managedJournal, j managedJournal) ([][]string, error) {
	if e.observeChains != nil {
		return e.observeChains(ctx, js, j)
	}
	return verifyManagedDiskChains(ctx, js, j)
}

// VMUpdateEvidence is read-only proof that a particular successful vm-update
// advanced one locally journaled VM definition.  Cluster ownership code uses the
// exact predecessor and successor definitions to settle a previously approved
// update without accepting an untrusted inventory rewrite.
type VMUpdateEvidence struct {
	OperationID string
	Status      string
	Previous    protocol.VMCreateSpec
	Current     protocol.VMCreateSpec
}

// ResourceRemovalReconcile is the exact durable command selected for a safe
// cluster-authorized retry. It intentionally omits the journal's local error text.
type ResourceRemovalReconcile struct {
	Command protocol.Command
	Result  protocol.Result
	Stage   string
}

// hostNetworkDir is the host's ifupdown directory every engine starts with.
var hostNetworkDir = "/etc/network"

// HostNetworkDirForTests points engines created afterwards at a scratch directory, so a test
// that reaches the native network apply or removal as root cannot write the stanza of a
// guest bridge into the developer's real /etc/network/interfaces.d. It returns the restore
// function.
func HostNetworkDirForTests(dir string) func() {
	previous := hostNetworkDir
	hostNetworkDir = dir
	return func() { hostNetworkDir = previous }
}

// JournalDir is the agent state subfolder holding the operation journal of every kind.
const JournalDir = "journal"

func NewManaged(stateDir string) *ManagedEngine {
	return &ManagedEngine{stateDir: stateDir, networkDir: hostNetworkDir, cacheJournals: true}
}

// inFlight holds the operation IDs this process is executing, so a report can tell a pending
// entry that is in progress from one an earlier process left behind. One agent process owns a
// host and its report path opens its own engine, so the set is process-wide.
var inFlight = struct {
	sync.Mutex
	ids map[string]bool
}{ids: map[string]bool{}}

func (e *ManagedEngine) observer() func(context.Context, managedJournal, string) error {
	if e.observe != nil {
		return e.observe
	}
	return e.observeInterrupted
}

// startInterrupted is the recorded start outcome when the process died between persisting
// stage "starting" and recording libvirt's answer, and the domain is not running now.
const startInterrupted = "interrupted before the automatic start completed"
const startOutcomeUncertain = "libvirt did not confirm the start request; inspect the VM on its host"

const (
	startOutcomeStarted             = "started"
	startOutcomeFailedBeforeRequest = "failed-before-request"
	startOutcomeRefused             = "refused"
	startOutcomeUncertainRequest    = "uncertain"
)

// errStartRefused marks a start the libvirt daemon answered with an error, after which libvirt held
// no job on the domain and found it shut off (startRefused): nothing of the request remains.
var errStartRefused = errors.New("libvirt refused the start request")

// errDefineRefused marks an edit whose new definition the libvirt daemon answered with an error, so
// libvirt is not still saving it.
var errDefineRefused = errors.New("the host refused the VM's new settings; check the VM on its host before retrying")

// errPowerRequestUncertain marks a failure after libvirt received a power request.
// Preflight state validation stays terminal; after the request crosses the process
// boundary only a subsequent observation can prove whether it took effect.
var errPowerRequestUncertain = errors.New("Core cannot confirm the power change took effect")

type powerRequestError struct {
	action string
	cause  error
}

// A killed virsh client can leave libvirt working on the request. Keep the
// outcome uncertain and include the cause, which can carry libvirt's last stderr line.
func (e powerRequestError) Error() string {
	return "libvirt did not confirm the " + e.action + " request; inspect the VM on its host: " + e.cause.Error()
}

func (e powerRequestError) Unwrap() []error { return []error{errPowerRequestUncertain, e.cause} }

// shutdownGuestWait is how long a guest may take to stop after its shutdown request before the
// result says it did not respond; a revert gives a graceful shutdown the same two minutes before
// it forces the VM off. Tests replace it.
var shutdownGuestWait = 2 * time.Minute

type powerRequestOnlyKey struct{}

// WithPowerRequestOnly makes a shutdown report as soon as libvirt accepts the ACPI request, for
// a caller that watches the guest itself (a revert, a cluster update step).
func WithPowerRequestOnly(ctx context.Context) context.Context {
	return context.WithValue(ctx, powerRequestOnlyKey{}, true)
}

// guestShutdownPending is a shutdown request the guest has not acted on. It is uncertain, not
// failed: the guest may still stop, and Core observes it until it does.
type guestShutdownPending struct{ since time.Time }

const (
	shutdownWaiting    = "Waiting for the guest to shut down"
	shutdownNoResponse = "The guest did not shut down"
)

// ShutdownStillWaiting reports whether a needs_attention shutdown result is a guestShutdownPending
// message: Core is still watching the guest, before or after shutdownGuestWait, so the task is
// not final.
func ShutdownStillWaiting(message string) bool {
	return strings.HasPrefix(message, shutdownWaiting) || strings.HasPrefix(message, shutdownNoResponse)
}

func (e guestShutdownPending) Error() string {
	if time.Since(e.since) < shutdownGuestWait {
		return shutdownWaiting + "."
	}
	return shutdownNoResponse + ". Use Force stop to power it off."
}

func (guestShutdownPending) Is(target error) bool { return target == errPowerRequestUncertain }

type managedJournal struct {
	BondRecord      *managedBondRecord              `json:"bond_record,omitempty"`
	OriginalCommand *protocol.Command               `json:"original_command,omitempty"`
	PrivateRetarget *PrivateNetworkRetargetEvidence `json:"private_retarget,omitempty"`
	Command         protocol.Command                `json:"command"`
	Result          protocol.Result                 `json:"result"`
	Stage           string                          `json:"stage"`
	// ClusterImportOperationID retains the original operation of a recovery import;
	// MigrationJournalID alone is one-way and cannot prove its cleanup authority.
	ClusterImportOperationID string                                 `json:"cluster_import_operation_id,omitempty"`
	RecoveryReservation      *protocol.ClusterVMRecoveryReservation `json:"recovery_reservation,omitempty"`
	RecoveryStage            string                                 `json:"recovery_stage,omitempty"`
	RecoveryOutcome          string                                 `json:"recovery_outcome,omitempty"`
	RecoverySettled          bool                                   `json:"recovery_settled,omitempty"`
	Snapshot                 *managedSnapshotRecord                 `json:"snapshot,omitempty"`
	SnapshotRevert           *managedSnapshotRevertRecord           `json:"snapshot_revert,omitempty"`
	SnapshotDelete           *managedSnapshotDeleteRecord           `json:"snapshot_delete,omitempty"`
	CurrentProjection        *managedSnapshotCurrentProjection      `json:"current_projection,omitempty"`
	projectionView           bool                                   `json:"-"`
	Disks                    []string                               `json:"disks,omitempty"`
	// BackupRestore marks the definition a restore registered (RestoreDefine).
	BackupRestore bool `json:"backup_restore,omitempty"`
	// RestoreWritten is, for a restore as new, when its disks and then any NVRAM were last
	// written as it was defined, ordered with them; a volume's is zero. RestoreDiscardUnused
	// counts any later write as use.
	RestoreWritten []time.Time `json:"restore_written,omitempty"`
	// SnapshotRename is, on a local VM's point, the name and description its owner last gave it
	// (RenameSnapshot); Snapshot keeps the ones it was captured with, which its intent binds.
	SnapshotRename *protocol.VMSnapshotRequest `json:"snapshot_rename,omitempty"`
	// RetainedReleaseProducers binds a release's admitted resources to the exact edits
	// that retained them; an older receipt cannot release a reused path's later owner.
	RetainedReleaseProducers []string `json:"retained_release_producers,omitempty"`
	NVRAMInitializationPath  string   `json:"nvram_initialization_path,omitempty"`
	NVRAMInitialized         bool     `json:"nvram_initialized,omitempty"`
	// DiskChains is ordered with Disks; each chain is its active head followed by every
	// backing image. Paths stay in this host journal and never cross the Core API.
	DiskChains      [][]string      `json:"disk_chains,omitempty"`
	MediaPath       string          `json:"media_path,omitempty"`
	DownloadedMedia *protocol.Media `json:"downloaded_media,omitempty"`
	DownloadedBytes int64           `json:"downloaded_bytes,omitempty"`
	DownloadTotal   int64           `json:"download_total,omitempty"`
	// DownloadRate is bytes per second as of DownloadSampledAt; a stalled transfer saves no
	// newer sample, so the report treats an old rate as zero.
	DownloadRate      int64     `json:"download_rate,omitempty"`
	DownloadSampledAt time.Time `json:"download_sampled_at,omitzero"`
	// AppliedStorage is Core's verified projection of a storage command. Command remains the
	// original request so idempotent replay compares exactly what the caller sent.
	AppliedStorage *protocol.StorageRegistration `json:"applied_storage,omitempty"`
	Domain         []byte                        `json:"domain,omitempty"`
	// Repeats are later requests for this same edit, which this entry answers (InterruptedUpdate).
	Repeats []string `json:"repeats,omitempty"`
	// Start and StartOutcome record the automatic-start result. The enum preserves whether a
	// failure happened before libvirt received the request; Start remains the operator-facing
	// explanation.
	Start        string `json:"start,omitempty"`
	StartOutcome string `json:"start_outcome,omitempty"`
	// Targets are the disks' libvirt target names, positional with Disks; they are assigned
	// once and kept across edits so a guest never sees its disks renamed. MediaTarget and
	// DriversTarget are the install and driver-disc CD drives every VM carries. An entry
	// with no DriversTarget has managedCurrent place it beside the targets that entry already
	// holds, so adding it renames nothing.
	Targets       []string `json:"targets,omitempty"`
	MediaTarget   string   `json:"media_target,omitempty"`
	DriversTarget string   `json:"drivers_target,omitempty"`
	// DriversPath is the resolved host path of the driver disc, recorded with MediaPath.
	DriversPath string `json:"drivers_path,omitempty"`
	// NVRAMPath is the observed UEFI variable-store path retained across the UEFI-to-BIOS
	// cleanup boundary. It is host state, not Controller state, and lets recovery remove the
	// exact file after libvirt has removed the definition.
	NVRAMPath string `json:"nvram_path,omitempty"`
	// TPMContainer is the TPM container a VM that moved here uses (MigrationLayout.TPM); empty,
	// the VM uses the one derived from its first disk (vmTPMContainer).
	TPMContainer string `json:"tpm_container,omitempty"`
	// FirmwareMoveOldNVRAM/NewNVRAM and FirmwareMoveOldTPM/NewTPM record a stopped firmware
	// anchor migration (0-disk <-> the first disk's storage) across redefine and cleanup.
	FirmwareMoveOldNVRAM string `json:"firmware_move_old_nvram,omitempty"`
	FirmwareMoveNewNVRAM string `json:"firmware_move_new_nvram,omitempty"`
	FirmwareMoveOldTPM   string `json:"firmware_move_old_tpm,omitempty"`
	FirmwareMoveNewTPM   string `json:"firmware_move_new_tpm,omitempty"`
	// SecureBootNVRAM is an in-place logical update of the UEFI store.  The staged hashes make
	// an interrupted native edit observable: Core only retries while the original store remains, or
	// from the complete new copy when a volume was left half written, and only accepts the result
	// after the exact desired value is present.
	SecureBootNVRAM     string `json:"secure_boot_nvram,omitempty"`
	SecureBootTemporary string `json:"secure_boot_temporary,omitempty"`
	SecureBootBefore    string `json:"secure_boot_before,omitempty"`
	SecureBootAfter     string `json:"secure_boot_after,omitempty"`
	SecureBootEnabled   bool   `json:"secure_boot_enabled,omitempty"`
	SecureBootMode      uint32 `json:"secure_boot_mode,omitempty"`
	SecureBootUID       uint32 `json:"secure_boot_uid,omitempty"`
	SecureBootGID       uint32 `json:"secure_boot_gid,omitempty"`
	// SecureBootPreviousDomain is the exact inactive definition observed before the native
	// transition. It makes a combined rename and Secure Boot change recoverable without
	// treating a guessed XML predecessor as authority.
	SecureBootPreviousDomain []byte `json:"secure_boot_previous_domain,omitempty"`
	// Retained lists disk files an edit detached from the VM; edits never delete data.
	Retained []string `json:"retained,omitempty"`
	// RehomedDisks records atomic moves into or out of nex/detached for crash recovery.
	RehomedDisks []managedDiskMove `json:"rehomed_disks,omitempty"`
	// MigrationCopies names the destination files of a disk migration, saved before it creates any.
	MigrationCopies []string `json:"migration_copies,omitempty"`
	// MigrationCopyIDs identifies the file it created for each of them; only that file may be
	// removed when the migration did not switch.
	MigrationCopyIDs []string `json:"migration_copy_ids,omitempty"`
	// MigrationFailure is why the copy of a disk migration failed, when a stop of Core did not end it.
	MigrationFailure string `json:"migration_failure,omitempty"`
	// CreatedFiles lists the disk and firmware paths a creation made or is about to make, saved once
	// each is proven free; only these may be removed when the VM was never defined.
	CreatedFiles []string `json:"created_files,omitempty"`
	// RetainedStorage names the storage of a retained file no revision's disk chain lists: a layer
	// a pivoted orphan snapshot delete left (MigrationLayout.Retained). Its ownership check reads it.
	RetainedStorage map[string]string `json:"retained_storage,omitempty"`
	// RetainedFrom is, for a restore replace, where each Retained original was before the
	// replace set it aside.
	RetainedFrom []string `json:"retained_from,omitempty"`
	// A failed edit may release the master's reservation only after Core verifies the undo.
	UnappliedObserved bool `json:"unapplied_observed,omitempty"`
	// Rollback needs the original device addresses, the guest's actual trays and NICs,
	// and the identities of files or volumes this edit exclusively created.
	PreviousDomain []byte           `json:"previous_domain,omitempty"`
	PreviousLive   *liveEditDevices `json:"previous_live,omitempty"`
	EditArtifacts  []OwnedArtifact  `json:"edit_artifacts,omitempty"`
	// After sending a hot-plug the guest may have written to the disk, even if it has since stopped.
	LiveDiskRequested bool `json:"live_disk_requested,omitempty"`
	// EjectCleanup is written only by the local cluster-leave state machine before it
	// removes a member projection.  It is not a wire field: it binds the exact
	// successful cleanup to the signed membership generation that caused it.
	EjectCleanup *ejectCleanup `json:"eject_cleanup,omitempty"`
	// EjectCleanupReapply consumes EjectCleanup logically only once this entry has
	// succeeded.  Keeping the receipt in the successful reapply makes a crash before
	// success fail closed without rewriting historical removal evidence.
	EjectCleanupReapply *ejectCleanupReapply `json:"eject_cleanup_reapply,omitempty"`
	// LocalUplinkRemap marks a network-map that a cluster member's converge loop issued for its
	// own copy of a cluster VLAN (ExecuteLocalUplinkRemap). It is not a wire field: Execute never
	// sets it, so a Controller-relayed map can never move the cluster master's own uplink.
	LocalUplinkRemap bool `json:"local_uplink_remap,omitempty"`
	// SnapshotAdoption is, on a migrate-in entry, the snapshot points the move re-established
	// here and their metadata as this host's libvirt holds them.
	SnapshotAdoption *managedSnapshotAdoption `json:"snapshot_adoption,omitempty"`
	// DeleteSnapshots is, on a vm-delete entry, what the delete removes because the VM's snapshot
	// points made it. It is frozen before the delete's first effect.
	DeleteSnapshots *managedDeleteSnapshots `json:"delete_snapshots,omitempty"`
	// ClusterUpdateConfirmed records the owner's exact definition and recovery-manifest
	// acknowledgement. Native success alone cannot release an automatic CPU pin's start fence.
	ClusterUpdateConfirmed bool `json:"cluster_update_confirmed,omitempty"`
	// PowerRequestedAt is when libvirt accepted a shutdown request the guest had not yet acted on; it dates the
	// "did not respond" message across Core's later observations.
	PowerRequestedAt time.Time `json:"power_requested_at,omitzero"`
}

type ejectCleanup struct {
	ClusterID, HostID, Resource, ResourceID string
	MembershipGeneration                    uint64
}

type ejectCleanupReapply struct {
	RemovalOperationID   string
	MembershipGeneration uint64
}

const managedJournalMaxBytes = 1 << 20

func (e *ManagedEngine) save(j managedJournal) error {
	if j.Result.Status == "succeeded" || j.Result.Status == "failed" {
		j.PreviousDomain, j.PreviousLive, j.EditArtifacts, j.LiveDiskRequested = nil, nil, nil, false
	}
	if j.projectionView {
		path := filepath.Join(e.stateDir, j.Command.OperationID+".json")
		current, err := e.readJournal(filepath.Base(path))
		if err != nil || current.Command.Kind != "snapshot-revert" || !current.RecoverySettled || current.RecoveryStage != "completed" || current.SnapshotRevert == nil || j.Command.VM == nil {
			return errors.New("snapshot revert current projection owner changed")
		}
		current.CurrentProjection = &managedSnapshotCurrentProjection{
			Spec: *j.Command.VM, Disks: append([]string(nil), j.Disks...),
			DiskChains: cloneDiskChains(j.DiskChains), Domain: append([]byte(nil), j.Domain...),
			Targets: append([]string(nil), j.Targets...), MediaTarget: j.MediaTarget, DriversTarget: j.DriversTarget,
		}
		j = current
	}
	b, err := json.Marshal(j)
	if err != nil {
		return err
	}
	if len(b) > managedJournalMaxBytes {
		return errors.New("managed journal exceeds 1 MiB")
	}
	return atomicWrite(filepath.Join(e.stateDir, j.Command.OperationID+".json"), b)
}

type managedSnapshotCurrentProjection struct {
	Spec          protocol.VMCreateSpec `json:"spec"`
	Disks         []string              `json:"disks"`
	DiskChains    [][]string            `json:"disk_chains"`
	Domain        []byte                `json:"domain"`
	Targets       []string              `json:"targets"`
	MediaTarget   string                `json:"media_target"`
	DriversTarget string                `json:"drivers_target"`
}

// validSettledSnapshotProjection keeps the revert receipt immutable while allowing later
// snapshot captures to advance writable disk heads, media operations to change CD sources and
// a leave to move the VM to the host's new cluster. Other VM settings and domain devices must
// still match the native revert observation.
func validSettledSnapshotProjection(j managedJournal) bool {
	if j.SnapshotRevert == nil || j.CurrentProjection == nil || j.RecoveryStage != "completed" {
		return false
	}
	p := j.CurrentProjection
	if !j.RecoverySettled {
		return reflect.DeepEqual(p.Spec, j.SnapshotRevert.ResultSpec) && reflect.DeepEqual(p.Domain, j.SnapshotRevert.ObservedDomain)
	}
	want := j.SnapshotRevert.ResultSpec
	want.ClusterID, want.MediaID, want.DriversMediaID = p.Spec.ClusterID, p.Spec.MediaID, p.Spec.DriversMediaID
	if p.Spec.Revision > want.Revision {
		want.Revision = p.Spec.Revision
	}
	if !reflect.DeepEqual(want, p.Spec) {
		return false
	}
	var observed, projected managedDomain
	if xml.Unmarshal(j.SnapshotRevert.ObservedDomain, &observed) != nil || xml.Unmarshal(p.Domain, &projected) != nil {
		return false
	}
	if verifyManagedDiskHeads(projected, p.Targets, p.Disks) != nil {
		return false
	}
	for _, disk := range observed.Devices.Disks {
		if disk.Device != "cdrom" {
			continue
		}
		mediaUnchanged := disk.Target.Dev == p.MediaTarget && p.Spec.MediaID == j.SnapshotRevert.ResultSpec.MediaID ||
			disk.Target.Dev == p.DriversTarget && p.Spec.DriversMediaID == j.SnapshotRevert.ResultSpec.DriversMediaID ||
			disk.Target.Dev != p.MediaTarget && disk.Target.Dev != p.DriversTarget
		got := cdromMediaForTarget(projected.Devices.Disks, disk.Target.Dev)
		want := cdromMedia(disk)
		// Same MediaID may still advance from a libvirt-generated overlay back to the
		// published ISO after a current-leaf snapshot delete consolidates media.
		if mediaUnchanged && got != want && !cdromRestoredFromOverlay(want, got) {
			return false
		}
	}
	clearCurrentProjectionSources(observed.Devices.Disks)
	clearCurrentProjectionSources(projected.Devices.Disks)
	return reflect.DeepEqual(observed, projected)
}

func managedDiskMatchesOwnership(got, want managedDisk) bool {
	if got.Type != want.Type || got.Device != want.Device || got.Driver.IOThread != want.Driver.IOThread ||
		(got.Readonly != nil) != (want.Readonly != nil) || got.Shareable != nil ||
		(got.Source != nil && (got.Source.Protocol != "" || (got.Source.Dev != "") != (got.Type == "block"))) ||
		got.Target != want.Target || !sameDiskController(got, want) || bootOrder(got.Boot) != bootOrder(want.Boot) {
		return false
	}
	gotFile, wantFile := diskFile(got), diskFile(want)
	if gotFile == wantFile {
		// Libvirt may report raw for a published ISO while a retained projection still
		// records qcow2 from a temporary media overlay (or the reverse after restore).
		if got.Device == "cdrom" {
			return true
		}
		return got.Driver.Type == want.Driver.Type
	}
	if got.Device == "cdrom" && want.Device == "cdrom" &&
		(cdromRestoredFromOverlay(gotFile, wantFile) || cdromRestoredFromOverlay(wantFile, gotFile)) {
		return true
	}
	return false
}

// cdromRestoredFromOverlay reports the published ISO path after a leaf delete restores
// media from a temporary qcow2 overlay named <iso-stem>.<uuid>.
func cdromRestoredFromOverlay(observed, projected string) bool {
	if observed == "" || projected == "" || observed == projected || !strings.HasSuffix(projected, ".iso") {
		return false
	}
	stem := strings.TrimSuffix(projected, ".iso")
	return strings.HasPrefix(observed, stem+".") && !strings.HasSuffix(observed, ".iso")
}

func cdromMediaForTarget(disks []managedDisk, target string) string {
	for _, disk := range disks {
		if disk.Device == "cdrom" && disk.Target.Dev == target {
			return cdromMedia(disk)
		}
	}
	return ""
}

func clearCurrentProjectionSources(disks []managedDisk) {
	for i := range disks {
		if disks[i].Device == "cdrom" {
			// Overlay restore may keep or rewrite driver type (qcow2 vs raw) for the same tray.
			disks[i].Driver.Type = ""
		}
		if disks[i].Source == nil || disks[i].Device != "cdrom" && (disks[i].Device != "disk" || disks[i].Readonly != nil) {
			continue
		}
		// A writable head on shared LVM is a block device: its dev moves like a file source.
		disks[i].Source.File, disks[i].Source.Dev = "", ""
		if *disks[i].Source == (sourceXML{}) {
			disks[i].Source = nil
		}
	}
}

func cloneDiskChains(chains [][]string) [][]string {
	cloned := make([][]string, len(chains))
	for i := range chains {
		cloned[i] = append([]string(nil), chains[i]...)
	}
	return cloned
}
func (e *ManagedEngine) journals() ([]managedJournal, error) {
	beforeRead := time.Now()
	entries, err := os.ReadDir(e.stateDir)
	if err != nil {
		return nil, err
	}
	e.forgetRemovedJournals(entries, beforeRead)
	out := []managedJournal{}
	for _, entry := range entries {
		if appHardwareRecord(entry.Name()) || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		if len(out) >= 10000 {
			return nil, errors.New("managed journal capacity exceeded")
		}
		j, err := e.readJournal(entry.Name())
		if errors.Is(err, os.ErrNotExist) {
			continue // removed since the listing, whole: a discarded restore's (undefineRestore)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, nil
}

func (e *ManagedEngine) journalsShared() ([]*managedJournal, error) {
	beforeRead := time.Now()
	entries, err := os.ReadDir(e.stateDir)
	if err != nil {
		return nil, err
	}
	e.forgetRemovedJournals(entries, beforeRead)
	out := make([]*managedJournal, 0, len(entries))
	for _, entry := range entries {
		if appHardwareRecord(entry.Name()) || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		if len(out) >= 10000 {
			return nil, errors.New("managed journal capacity exceeded")
		}
		j, err := e.readJournalShared(entry.Name())
		if errors.Is(err, os.ErrNotExist) {
			continue // removed since the listing, whole: a discarded restore's (undefineRestore)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, nil
}

// SuccessfulVMUpdateEvidence returns the newest succeeded vm-update and its
// exact succeeded predecessor. It never changes journal or native state. An
// incomplete, duplicate, or unreadable history is not evidence for changing a
// master-owned VM definition.
func (e *ManagedEngine) SuccessfulVMUpdateEvidence(ctx context.Context, vmID string) (VMUpdateEvidence, error) {
	if vmID == "" {
		return VMUpdateEvidence{}, errors.New("VM identity is required")
	}
	if err := ctx.Err(); err != nil {
		return VMUpdateEvidence{}, err
	}
	js, err := e.journalsShared()
	if err != nil {
		return VMUpdateEvidence{}, errors.New("managed VM journal is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return VMUpdateEvidence{}, err
	}
	var current *managedJournal
	for _, j := range js {
		if err := ctx.Err(); err != nil {
			return VMUpdateEvidence{}, err
		}
		if j.Result.Status != "succeeded" || j.Command.Kind != "vm-update" || j.Command.VM == nil || j.Command.VM.ID != vmID {
			continue
		}
		if current == nil || j.Command.VM.Revision > current.Command.VM.Revision {
			current = j
			continue
		}
		if j.Command.VM.Revision == current.Command.VM.Revision {
			return VMUpdateEvidence{}, errors.New("managed VM update evidence is ambiguous")
		}
	}
	if current == nil {
		return VMUpdateEvidence{}, errors.New("no succeeded VM update evidence")
	}
	// A pending or needs-attention definition can have crossed a native boundary
	// without a conclusive result. Never settle an older update while that newer
	// definition remains unresolved. Failed updates are intentionally excluded:
	// the managed journal's existing revision semantics do not treat them as
	// current definitions.
	for _, j := range js {
		if err := ctx.Err(); err != nil {
			return VMUpdateEvidence{}, err
		}
		if j.Command.VM == nil || j.Command.VM.ID != vmID || (j.Command.Kind != "vm-create" && j.Command.Kind != "vm-update") || (j.Result.Status != "pending" && j.Result.Status != "needs_attention") {
			continue
		}
		if j.Command.VM.Revision >= current.Command.VM.Revision {
			return VMUpdateEvidence{}, errors.New("managed VM update evidence is superseded or unresolved")
		}
	}
	// Keep this evidence aligned with the journal's authoritative definition
	// projection. This is intentionally journal-only: the succeeded result was
	// produced after the normal native definition observation, while this helper
	// must not cause another native effect during master recovery.
	authoritative, ok := currentDefinitionsShared(js)[vmID]
	if !ok || !reflect.DeepEqual(authoritative, *current.Command.VM) {
		return VMUpdateEvidence{}, errors.New("managed VM update evidence is not the current definition")
	}
	var previous *protocol.VMCreateSpec
	for _, j := range js {
		if err := ctx.Err(); err != nil {
			return VMUpdateEvidence{}, err
		}
		candidate := journalVMDefinition(j)
		if j.Result.Status != "succeeded" || candidate == nil || candidate.ID != vmID || candidate.Revision != current.Command.VM.Revision-1 {
			continue
		}
		if previous != nil {
			return VMUpdateEvidence{}, errors.New("managed VM update predecessor is ambiguous")
		}
		previous = candidate
	}
	if previous == nil {
		return VMUpdateEvidence{}, errors.New("managed VM update predecessor is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return VMUpdateEvidence{}, err
	}
	return VMUpdateEvidence{OperationID: current.Command.OperationID, Status: current.Result.Status, Previous: cloneVMCreateSpec(*previous), Current: cloneVMCreateSpec(*current.Command.VM)}, nil
}

// VMHasClusterSharedStorageHistory reports whether a successful durable VM
// definition ever referenced a repository that was successfully registered as
// cluster-shared. It intentionally retains old registration journals after a
// later detach: a formerly shared VM must not silently lose its master-owned
// execution fence merely because its newest definition has local disks.
// This is journal-only and performs no libvirt or storage observation.
func (e *ManagedEngine) VMHasClusterSharedStorageHistory(ctx context.Context, vmID string) (bool, error) {
	if vmID == "" {
		return false, errors.New("VM identity is required")
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	js, err := e.journalsShared()
	if err != nil {
		return false, errors.New("managed VM journal is unavailable")
	}
	return sharedStorageHistoryShared(js)[vmID], nil
}

// sharedStorageHistory names the VMs a succeeded definition ever put on a successfully
// registered cluster-shared repository.
func sharedStorageHistory(js []managedJournal) map[string]bool {
	return sharedStorageHistoryShared(sharedJournalsOf(js))
}

func sharedStorageHistoryShared(js []*managedJournal) map[string]bool {
	shared, used := map[string]bool{}, map[string]bool{}
	for _, j := range js {
		if j.Result.Status == "succeeded" && j.Command.Kind == "storage-register" && j.Command.Storage != nil && protocol.IsClusterSharedStorage(*j.Command.Storage) {
			shared[j.Command.Storage.ID] = true
		}
	}
	for _, j := range js {
		if j.Result.Status == "succeeded" && (j.Command.Kind == "vm-create" || j.Command.Kind == "vm-update") && j.Command.VM != nil &&
			slices.ContainsFunc(j.Command.VM.Disks, func(d protocol.VMDisk) bool { return shared[d.StorageID] }) {
			used[j.Command.VM.ID] = true
		}
	}
	return used
}

// JournaledCommand returns the command a previous execution durably recorded under
// operationID. A redelivered request must be applied exactly as it was journaled: Execute
// compares the whole command, so a caller that derives part of it from state the first
// attempt already changed has to reuse what that attempt wrote instead of recomputing it.
func (e *ManagedEngine) JournaledCommand(operationID string) (protocol.Command, bool) {
	if !identifier.MatchString(operationID) {
		return protocol.Command{}, false
	}
	// A journal is named for its operation, so read that one file, not the whole directory.
	j, err := e.readJournalShared(operationID + ".json")
	if err != nil {
		return protocol.Command{}, false
	}
	return deepCopy(j.Command), true
}

// CancelPower records an accepted power request as failed with reason, and reports whether it could:
// not when the request may have reached libvirt, which only the VM's state can settle. It takes no
// lock, which another VM's task may hold for hours: the caller knows this operation is not running.
func (e *ManagedEngine) CancelPower(operationID, reason string) (bool, error) {
	j, err := e.readJournal(operationID + ".json")
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if j.Command.Kind != "vm-power" || j.Stage == "powering" || j.Result.Status != "pending" {
		return false, nil
	}
	j.Result.Status, j.Result.Error, j.Result.ObservedAt = "failed", reason, time.Now().UTC()
	return true, e.save(j)
}

func (e *ManagedEngine) CanReconcilePowerStop(command protocol.Command) bool {
	if command.Kind != "vm-power" || command.Power == nil ||
		(command.Power.Action != "shutdown" && command.Power.Action != "force-stop") || !identifier.MatchString(command.OperationID) {
		return false
	}
	journal, err := e.readJournalShared(command.OperationID + ".json")
	return err == nil && journal.Stage == "powering" &&
		(journal.Result.Status == "pending" || journal.Result.Status == "needs_attention" || journal.Result.Status == "succeeded") &&
		reflect.DeepEqual(journal.Command, command)
}

// JournaledRequest returns the request of a journaled operation (journaledRequest).
func (e *ManagedEngine) JournaledRequest(operationID string) (protocol.Command, bool) {
	if !identifier.MatchString(operationID) {
		return protocol.Command{}, false
	}
	j, err := e.readJournalShared(operationID + ".json")
	if err != nil {
		return protocol.Command{}, false
	}
	return journaledRequest(*j), true
}

// VMNormalizationPending identifies a raw intent that has not yet received its master result.
func (e *ManagedEngine) VMNormalizationPending(operationID string) bool {
	if !identifier.MatchString(operationID) {
		return false
	}
	j, err := e.readJournalShared(operationID + ".json")
	return err == nil && j.Stage == "normalizing" && j.Result.Status == "pending"
}

func (e *ManagedEngine) VMNormalizationRefusal(original protocol.Command) (protocol.Result, bool) {
	if !original.NormalizeNICs || !identifier.MatchString(original.OperationID) {
		return protocol.Result{}, false
	}
	j, err := e.readJournalShared(original.OperationID + ".json")
	if err != nil || j.Stage != "validating" || j.Result.Status != "failed" || j.OriginalCommand != nil || !reflect.DeepEqual(j.Command, original) {
		return protocol.Result{}, false
	}
	return cloneResult(j.Result), true
}

func (e *ManagedEngine) PendingVMNormalizations() ([]protocol.Command, error) {
	js, bad := e.readableShared()
	if len(bad) != 0 {
		return nil, ErrManagedJournalIncomplete
	}
	var commands []protocol.Command
	for _, j := range js {
		if j.Stage == "normalizing" && j.Result.Status == "pending" {
			commands = append(commands, deepCopy(j.Command))
		}
	}
	return commands, nil
}

// ReserveVMNormalization saves the exact raw request before asking the master for identities and
// reports whether this call saved it.
func (e *ManagedEngine) ReserveVMNormalization(ctx context.Context, original protocol.Command) (bool, error) {
	if !original.NormalizeNICs || (original.Kind != "vm-create" && original.Kind != "vm-update") || validateManaged(original) != nil {
		return false, errors.New("invalid VM normalization request")
	}
	if !filepath.IsAbs(e.stateDir) || filepath.Clean(e.stateDir) == "/" {
		return false, errors.New("managed state requires an absolute non-root directory")
	}
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		return false, err
	}
	if real, err := filepath.EvalSymlinks(e.stateDir); err != nil || real != e.stateDir {
		return false, errors.New("managed state must not use symlinks")
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return false, err
	}
	defer unlock(lock)
	js, err := e.journals()
	if err != nil {
		return false, err
	}
	for _, j := range js {
		if j.Command.OperationID != original.OperationID {
			continue
		}
		request := j.Command
		if j.OriginalCommand != nil {
			request = *j.OriginalCommand
		}
		if !reflect.DeepEqual(request, original) {
			return false, errors.New("operation ID already belongs to different input")
		}
		return false, nil
	}
	if len(js) >= 10000 {
		return false, errors.New("this host has too many unfinished tasks; finish or clear them first")
	}
	if err := e.save(managedJournal{Command: original, Stage: "normalizing", Result: protocol.Result{OperationID: original.OperationID, Status: "pending", ObservedAt: time.Now().UTC()}}); err != nil {
		return false, err
	}
	return true, nil
}

// RejectVMNormalization records a refusal of the raw intent: one the master recorded on every
// host, or the refusal of a first attempt, which no earlier request of it can still reach.
func (e *ManagedEngine) RejectVMNormalization(ctx context.Context, original protocol.Command, reason string) (protocol.Result, error) {
	if !original.NormalizeNICs || original.VM == nil || (original.Kind != "vm-create" && original.Kind != "vm-update") || validateManaged(original) != nil || reason == "" || len(reason) > 512 {
		return protocol.Result{}, errors.New("invalid VM normalization refusal")
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return protocol.Result{}, err
	}
	defer unlock(lock)
	j, err := e.readJournal(original.OperationID + ".json")
	if err != nil || !reflect.DeepEqual(j.Command, original) || j.OriginalCommand != nil {
		return protocol.Result{}, errors.New("VM normalization refusal does not match its local intent")
	}
	if j.Stage == "validating" && j.Result.Status == "failed" && j.Result.Error == reason {
		return j.Result, nil
	}
	if j.Stage != "normalizing" || j.Result.Status != "pending" {
		return protocol.Result{}, errors.New("VM normalization is no longer awaiting admission")
	}
	j.Stage = "validating"
	j.Result = protocol.Result{OperationID: original.OperationID, Status: "failed", Error: reason, ObservedAt: time.Now().UTC()}
	return j.Result, e.save(j)
}

// CurrentVMDefinitionCommand returns the journal command behind the VM's current
// definition without requiring a complete predecessor history or observing libvirt.
func (e *ManagedEngine) CurrentVMDefinitionCommand(ctx context.Context, vmID string) (protocol.Command, error) {
	if err := ctx.Err(); err != nil {
		return protocol.Command{}, err
	}
	js, err := e.journalsShared()
	if err != nil {
		return protocol.Command{}, err
	}
	current, err := managedCurrentShared(js, vmID)
	if err != nil {
		return protocol.Command{}, err
	}
	return deepCopy(current.Command), nil
}

// VMUpdateClusterConfirmed reads the receipt attached to this exact native update.
func (e *ManagedEngine) VMUpdateClusterConfirmed(c protocol.Command) (bool, error) {
	if c.Kind != "vm-update" || c.VM == nil || validateManaged(c) != nil {
		return false, errors.New("invalid VM update confirmation")
	}
	j, err := e.readJournalShared(c.OperationID + ".json")
	if err != nil {
		return false, err
	}
	if !reflect.DeepEqual(j.Command, c) || j.Result.Status != "succeeded" {
		return false, errors.New("VM update confirmation does not match the succeeded native command")
	}
	return j.ClusterUpdateConfirmed, nil
}

// VMStartReadinessRefused proves this exact start failed before the native power boundary.
func (e *ManagedEngine) VMStartReadinessRefused(c protocol.Command) (bool, error) {
	if c.Kind != "vm-power" || c.Power == nil || c.Power.Action != "start" || validateManaged(c) != nil {
		return false, errors.New("invalid VM start readiness evidence request")
	}
	j, err := e.readJournalShared(c.OperationID + ".json")
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return reflect.DeepEqual(j.Command, c) && j.Result.Status == "failed" && j.Stage == "validating", nil
}

// ConfirmVMUpdateCluster persists Core's receipt without changing the native definition.
func (e *ManagedEngine) ConfirmVMUpdateCluster(ctx context.Context, c protocol.Command) error {
	if c.Kind != "vm-update" || c.VM == nil || validateManaged(c) != nil {
		return errors.New("invalid VM update confirmation")
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	js, err := e.journals()
	if err != nil {
		return err
	}
	current, ok := currentDefinitions(js)[c.VM.ID]
	if !ok || !reflect.DeepEqual(current, *c.VM) || unresolvedVMChange(js, c.OperationID, c.VM.ID) {
		return errors.New("VM update definition changed before cluster confirmation")
	}
	for _, j := range js {
		if j.Command.OperationID != c.OperationID {
			continue
		}
		if !reflect.DeepEqual(j.Command, c) || j.Result.Status != "succeeded" {
			break
		}
		if j.ClusterUpdateConfirmed {
			return nil
		}
		j.ClusterUpdateConfirmed = true
		return e.save(j)
	}
	return errors.New("VM update confirmation does not match the succeeded native command")
}

// SettledStorageInitialization reads only terminal evidence from the original
// Core journal. A successful result names the repository that must also appear
// in the authority's storage snapshot before its initialization fence is retired.
func (e *ManagedEngine) SettledStorageInitialization(operationID, clusterID, hostID string) (string, bool, error) {
	if !identifier.MatchString(operationID) || clusterID == "" || hostID == "" {
		return "", false, errors.New("invalid storage initialization settlement scope")
	}
	j, err := e.readJournalShared(operationID + ".json")
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	c := j.Command
	if c.Kind != "storage-register" || c.StorageInitialization == nil || c.Storage == nil ||
		c.Storage.ClusterID != clusterID || c.Storage.HostID != hostID {
		return "", false, errors.New("storage initialization journal does not belong to this cluster master")
	}
	if j.Result.Status == "succeeded" {
		if j.AppliedStorage == nil || j.AppliedStorage.ID == "" {
			return "", false, errors.New("completed storage initialization has no repository identity")
		}
		return j.AppliedStorage.ID, true, nil
	}
	return "", j.Result.Status == "failed" && (j.Stage == "" || j.Stage == "validating" || j.Stage == "abandoned"), nil
}

// CreateStartOutcome returns the exact automatic-start result recorded with a
// successful vm-create. A missing or incomplete journal is not evidence that
// the start failed, so callers must leave the owner transition unresolved. An interrupted start has
// succeeded once the VM is seen running, and failed once libvirt shows it over and the VM off; the
// minute since the creation was settled covers a request libvirt had not begun when Core lost it.
// While another task holds the operations lock the start stays as it is.
func (e *ManagedEngine) CreateStartOutcome(ctx context.Context, operationID string) (protocol.ManagedOutcome, bool, error) {
	if !identifier.MatchString(operationID) {
		return protocol.ManagedOutcome{}, false, errors.New("invalid VM create operation ID")
	}
	read := func() (j managedJournal, outcome protocol.ManagedOutcome, found bool, err error) {
		if j, err = e.readJournal(operationID + ".json"); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				err = nil
			}
			return j, outcome, false, err
		}
		outcome, found = managedCreateStartOutcome(j)
		return j, outcome, found, nil
	}
	j, outcome, found, err := read()
	if err != nil || !found || j.StartOutcome != startOutcomeUncertainRequest {
		return outcome, found, err
	}
	running := startObserved(ctx, j.Command.VM.ID)
	if !running && (observedLately(j.Result.ObservedAt, time.Now()) || !startEnded(ctx, j.Command.VM.ID)) {
		return outcome, true, nil
	}
	lock, err := e.lockBriefly(ctx)
	if err != nil || lock == nil {
		return outcome, err == nil, err
	}
	defer unlock(lock)
	if j, outcome, found, err = read(); err != nil || !found || j.StartOutcome != startOutcomeUncertainRequest {
		return outcome, found, err
	}
	if !running {
		j.StartOutcome = startOutcomeRefused
	} else if settleStartedUSB(ctx, j.Command.VM) != nil {
		return outcome, true, nil
	} else {
		j.Start, j.StartOutcome = "started", startOutcomeStarted
	}
	if err := e.save(j); err != nil {
		return protocol.ManagedOutcome{}, false, err
	}
	outcome, found = managedCreateStartOutcome(j)
	return outcome, found, nil
}

// SettleInterruptedStart settles a start whose answer Core lost and returns its status: succeeded
// once the VM is seen running, failed once the start is over with the VM off, and "" while neither
// is known or another task holds the operations lock. A start Core died in is still pending; one
// that runs holds that lock.
func (e *ManagedEngine) SettleInterruptedStart(ctx context.Context, operationID string) (string, error) {
	j, err := e.readJournal(operationID + ".json")
	if err != nil {
		return "", err
	}
	if !lostStart(j) {
		return "", nil
	}
	running := startObserved(ctx, j.Command.Power.VMID)
	if !running && !interruptedStartEnded(ctx, j) {
		return "", nil
	}
	lock, err := e.lockBriefly(ctx)
	if err != nil || lock == nil {
		return "", err
	}
	defer unlock(lock)
	if j, err = e.readJournal(operationID + ".json"); err != nil || !lostStart(j) {
		return "", err
	}
	if !running {
		j.Result.Status, j.Result.Error = "failed", errStartInterrupted
	} else if e.observeRecoveredPower(ctx, *j.Command.Power) != nil {
		return "", nil
	} else {
		j.Result.Status, j.Result.Error = "succeeded", ""
	}
	j.Result.ObservedAt = time.Now().UTC()
	return j.Result.Status, e.save(j)
}

// lockBriefly takes the operations lock, or returns nil when another task keeps it: a disk copy
// holds it for its whole length, and a report must not wait for that.
func (e *ManagedEngine) lockBriefly(ctx context.Context) (*os.File, error) {
	wait, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(wait)
	if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
		return nil, nil
	}
	return lock, err
}

func startObserved(ctx context.Context, vmID string) bool {
	state, err := ManagedVMState(ctx, vmID)
	return err == nil && state == "running"
}

const errStartInterrupted = "the start was interrupted and the VM is off; start it again"

// lostStart reports a start request libvirt may have received and whose answer is not recorded.
func lostStart(j managedJournal) bool {
	return j.Command.Kind == "vm-power" && j.Command.Power.Action == "start" && j.Stage == "powering" &&
		(j.Result.Status == "pending" || j.Result.Status == "needs_attention")
}

// interruptedStartEnded is what startEnded proves, for a start request whose answer Core lost: a
// minute on, libvirt has begun every request it received.
func interruptedStartEnded(ctx context.Context, j managedJournal) bool {
	return lostStart(j) && !observedLately(j.Result.ObservedAt, time.Now()) && startEnded(ctx, j.Command.Power.VMID)
}

func managedCreateStartOutcome(j managedJournal) (protocol.ManagedOutcome, bool) {
	c := j.Command
	if c.Kind != "vm-create" || c.VM == nil || !c.VM.StartAfterCreate ||
		j.Result.Status != "succeeded" || j.Stage != "started" || j.Start == "" {
		return protocol.ManagedOutcome{}, false
	}
	status := "needs_attention"
	switch j.StartOutcome {
	case startOutcomeStarted:
		if j.Start == "started" {
			status = "succeeded"
		}
	case startOutcomeFailedBeforeRequest, startOutcomeRefused:
		status = "failed"
	case startOutcomeUncertainRequest:
		status = "needs_attention"
	default:
		// Without a recorded outcome the operator-facing prose is all there is. Except for
		// the exact success marker, that text cannot prove whether libvirt received the request.
		if j.StartOutcome == "" && j.Start == "started" {
			status = "succeeded"
		}
	}
	errorText := ""
	if status != "succeeded" {
		errorText = "VM created but not started: " + j.Start
	}
	return protocol.ManagedOutcome{
		OperationID: c.OperationID + ":start",
		Kind:        "vm-power",
		ID:          c.VM.ID,
		Name:        c.VM.Name,
		Status:      status,
		Error:       errorText,
	}, true
}

// RecordRefusal journals a command refused before it reached Execute as failed while still
// validating, exactly as Execute records its own refusals. The entry is the durable proof a
// cluster master needs to release a reservation it took for this operation, and a redelivery of
// the same operation returns this failure instead of executing. An existing entry is kept.
func (e *ManagedEngine) RecordRefusal(ctx context.Context, c protocol.Command, reason string) error {
	if err := validateManaged(c); err != nil {
		return err
	}
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		return err
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	js, err := e.journals()
	if err != nil {
		return err
	}
	for _, old := range js {
		if old.Command.OperationID == c.OperationID {
			return nil
		}
	}
	return e.save(managedJournal{Command: c, Result: protocol.Result{OperationID: c.OperationID, Status: "failed", Error: reason, ObservedAt: time.Now().UTC()}, Stage: "validating"})
}

// FailedVMUpdateEvidence proves that one exact vm-update failed without
// replacing its predecessor. It derives that predecessor from the local
// journal, so a member never needs a replicated master VM definition. A failed
// result has the existing managed-journal meaning that no definition became
// current; pending and needs-attention results are not safe failure evidence.
func (e *ManagedEngine) FailedVMUpdateEvidence(ctx context.Context, vmID, operationID string, attempted protocol.VMCreateSpec) (VMUpdateEvidence, error) {
	if vmID == "" || operationID == "" || attempted.ID != vmID || attempted.Revision < 1 || protocol.ValidateVMSpec(attempted) != nil {
		return VMUpdateEvidence{}, errors.New("the change to check is not valid")
	}
	if err := ctx.Err(); err != nil {
		return VMUpdateEvidence{}, err
	}
	js, err := e.journalsShared()
	if err != nil {
		return VMUpdateEvidence{}, errors.New("this host cannot read its task records")
	}
	if err := ctx.Err(); err != nil {
		return VMUpdateEvidence{}, err
	}
	failed, secureBootRefused := false, false
	var previous *protocol.VMCreateSpec
	for _, j := range js {
		if err := ctx.Err(); err != nil {
			return VMUpdateEvidence{}, err
		}
		definition := journalVMDefinition(j)
		if definition == nil || definition.ID != vmID {
			continue
		}
		v := *definition
		if j.Command.Kind == "vm-update" && j.Command.OperationID == operationID {
			// Older hosts could refuse Secure Boot after growing disks or renaming the
			// VM. A missing store only rules out a write to the variables themselves.
			secureBootRefused = !j.UnappliedObserved && j.Stage == secureBootVariablesStage && j.SecureBootNVRAM == ""
			if j.Result.Status != "failed" || (j.Stage != "validating" && !j.UnappliedObserved && !secureBootRefused) || !reflect.DeepEqual(v, attempted) {
				return VMUpdateEvidence{}, errors.New("this host's record of the change does not show that nothing changed")
			}
			failed = true
			continue
		}
		if (j.Result.Status == "pending" || j.Result.Status == "needs_attention") && v.Revision >= attempted.Revision-1 {
			return VMUpdateEvidence{}, errors.New("another change to this VM is unfinished")
		}
		if j.Result.Status == "succeeded" {
			if v.Revision >= attempted.Revision {
				return VMUpdateEvidence{}, errors.New("a later change to this VM was saved")
			}
			if v.Revision == attempted.Revision-1 {
				if previous != nil {
					return VMUpdateEvidence{}, errors.New("this host has more than one record of the VM's previous settings")
				}
				candidate := v
				previous = &candidate
			}
		}
	}
	if !failed {
		return VMUpdateEvidence{}, errors.New("this host has no record that the change failed")
	}
	if previous == nil {
		return VMUpdateEvidence{}, errors.New("this host has no single record of the VM's previous settings")
	}
	if secureBootRefused && (attempted.Name != previous.Name || requestsDiskGrowth(*previous, attempted)) {
		return VMUpdateEvidence{}, errors.New("the VM may have been renamed or a disk may have grown before the change failed")
	}
	authoritative, ok := currentDefinitionsShared(js)[vmID]
	if !ok || !reflect.DeepEqual(authoritative, *previous) {
		return VMUpdateEvidence{}, errors.New("the VM's current settings on this host are not the previous ones")
	}
	if err := ctx.Err(); err != nil {
		return VMUpdateEvidence{}, err
	}
	// For failed evidence Current names the exact attempted, unapplied definition;
	// Previous is the still-current definition. This preserves one evidence type
	// while making the abort binding explicit to the cluster owner.
	return VMUpdateEvidence{OperationID: operationID, Status: "failed", Previous: cloneVMCreateSpec(*previous), Current: cloneVMCreateSpec(attempted)}, nil
}

// journalValidations counts full decodes, each followed by validation; tests assert the cache holds.
var journalValidations atomic.Int64

// journalFileReads counts open+read passes in readJournalShared's slow/verification path.
var journalFileReads atomic.Int64

const journalStatSettleWindow = 50 * time.Millisecond

type journalStatKey struct {
	dev       uint64
	ino       uint64
	size      int64
	mtimeSec  int64
	mtimeNsec int64
	ctimeSec  int64
	ctimeNsec int64
}

func (k journalStatKey) mtime() time.Time {
	return time.Unix(k.mtimeSec, k.mtimeNsec)
}

func (k journalStatKey) ctime() time.Time {
	return time.Unix(k.ctimeSec, k.ctimeNsec)
}

func journalStatFromInfo(info os.FileInfo) (journalStatKey, bool) {
	if info == nil {
		return journalStatKey{}, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return journalStatKey{}, false
	}
	return journalStatKey{
		dev:       uint64(st.Dev),
		ino:       uint64(st.Ino),
		size:      int64(st.Size),
		mtimeSec:  int64(st.Mtim.Sec),
		mtimeNsec: int64(st.Mtim.Nsec),
		ctimeSec:  int64(st.Ctim.Sec),
		ctimeNsec: int64(st.Ctim.Nsec),
	}, true
}

// decodedJournals maps a journal path to a hash of the bytes that last passed the validation below
// and the immutable journal decoded from them. Once a file's mtime and ctime have settled past
// journalStatSettleWindow and a post-settle byte read has verified the hash, later reads trust the
// stat key without reopening the file.
var decodedJournals sync.Map

type journalDirState struct {
	stat          journalStatKey
	count         int
	statTrustable bool
}

var journalDirStates sync.Map

var journalHashSeed = maphash.MakeSeed()

// forgetRemovedJournals drops the decoded copies of journals no longer in the state directory. A
// deleted or archived journal makes room for a new one, so only this keeps the cache within the
// directory's journal limit.
func (e *ManagedEngine) forgetRemovedJournals(entries []os.DirEntry, beforeRead time.Time) {
	if !e.cacheJournals {
		return
	}
	dir := filepath.Clean(e.stateDir)
	info, statErr := os.Stat(dir)
	curStat, statOK := journalStatFromInfo(info)
	if statErr == nil && statOK {
		if cached, ok := journalDirStates.Load(dir); ok {
			prev := cached.(journalDirState)
			if prev.statTrustable && prev.stat == curStat && prev.count == len(entries) {
				return
			}
		}
	}
	present := make(map[string]bool, len(entries))
	for _, entry := range entries {
		present[entry.Name()] = true
	}
	decodedJournals.Range(func(key, _ any) bool {
		if path := key.(string); filepath.Dir(path) == dir && !present[filepath.Base(path)] {
			decodedJournals.Delete(key)
		}
		return true
	})
	if statErr == nil && statOK {
		settled := beforeRead.Sub(curStat.ctime()) >= journalStatSettleWindow &&
			beforeRead.Sub(curStat.mtime()) >= journalStatSettleWindow
		journalDirStates.Store(dir, journalDirState{
			stat:          curStat,
			count:         len(entries),
			statTrustable: settled,
		})
	} else {
		journalDirStates.Delete(dir)
	}
}

type decodedJournal struct {
	sum           uint64
	journal       *managedJournal
	stat          journalStatKey
	statTrustable bool
}

// deepCopy returns v with every pointer, slice and map it reaches copied, so callers can change
// a cached journal's copy freely. Strings and unexported fields are shared; JSON decoding never
// sets unexported fields, and strings are immutable.
func deepCopy[T any](v T) T {
	var out T
	copyValue(reflect.ValueOf(&out).Elem(), reflect.ValueOf(&v).Elem())
	return out
}

func copyValue(dst, src reflect.Value) {
	switch src.Kind() {
	case reflect.Pointer:
		if !src.IsNil() {
			p := reflect.New(src.Type().Elem())
			copyValue(p.Elem(), src.Elem())
			dst.Set(p)
		}
	case reflect.Interface:
		if !src.IsNil() {
			v := reflect.New(src.Elem().Type()).Elem()
			copyValue(v, src.Elem())
			dst.Set(v)
		}
	case reflect.Slice:
		if !src.IsNil() {
			s := reflect.MakeSlice(src.Type(), src.Len(), src.Len())
			if kind := src.Type().Elem().Kind(); kind <= reflect.Complex128 || kind == reflect.String {
				reflect.Copy(s, src)
			} else {
				for i := range src.Len() {
					copyValue(s.Index(i), src.Index(i))
				}
			}
			dst.Set(s)
		}
	case reflect.Map:
		if !src.IsNil() {
			m := reflect.MakeMapWithSize(src.Type(), src.Len())
			for it := src.MapRange(); it.Next(); {
				v := reflect.New(src.Type().Elem()).Elem()
				copyValue(v, it.Value())
				m.SetMapIndex(it.Key(), v)
			}
			dst.Set(m)
		}
	case reflect.Struct:
		dst.Set(src)
		for i := range src.NumField() {
			if dst.Field(i).CanSet() {
				copyValue(dst.Field(i), src.Field(i))
			}
		}
	case reflect.Array:
		for i := range src.Len() {
			copyValue(dst.Index(i), src.Index(i))
		}
	default:
		dst.Set(src)
	}
}

func (e *ManagedEngine) readJournal(name string) (managedJournal, error) {
	j, err := e.readJournalShared(name)
	if err != nil {
		return managedJournal{}, err
	}
	if !e.cacheJournals {
		return *j, nil
	}
	return deepCopy(*j), nil
}

func (e *ManagedEngine) readJournalShared(name string) (*managedJournal, error) {
	path := filepath.Join(e.stateDir, name)
	var preSize int64 = -1
	if e.cacheJournals {
		info, err := os.Stat(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				decodedJournals.Delete(path)
				return nil, err
			}
		} else if info.Mode().IsRegular() && info.Size() <= managedJournalMaxBytes {
			preSize = info.Size()
			if curStat, ok := journalStatFromInfo(info); ok {
				if cached, ok := decodedJournals.Load(path); ok {
					entry := cached.(decodedJournal)
					if entry.statTrustable && entry.stat == curStat {
						return entry.journal, nil
					}
				}
			}
		}
	}

	beforeRead := time.Now()
	journalFileReads.Add(1)
	f, err := os.Open(path)
	if err != nil {
		if e.cacheJournals {
			decodedJournals.Delete(path)
		}
		return nil, err
	}
	defer f.Close()
	var buf bytes.Buffer
	if preSize >= 0 {
		buf.Grow(int(preSize) + bytes.MinRead)
	} else if info, err := f.Stat(); err == nil && info.Size() <= managedJournalMaxBytes {
		buf.Grow(int(info.Size()) + bytes.MinRead)
	}
	_, err = buf.ReadFrom(io.LimitReader(f, managedJournalMaxBytes+1))
	if int64(buf.Len()) > managedJournalMaxBytes {
		if e.cacheJournals {
			decodedJournals.Delete(path)
		}
		return nil, errors.New("file too large")
	}
	if err != nil {
		if e.cacheJournals {
			decodedJournals.Delete(path)
		}
		return nil, err
	}
	b := buf.Bytes()
	afterInfo, statErr := f.Stat()
	statAfter, statOK := journalStatFromInfo(afterInfo)
	statTrustable := statErr == nil && statOK && afterInfo.Mode().IsRegular() &&
		int64(len(b)) == afterInfo.Size() &&
		beforeRead.Sub(statAfter.ctime()) >= journalStatSettleWindow &&
		beforeRead.Sub(statAfter.mtime()) >= journalStatSettleWindow

	var sum uint64
	if e.cacheJournals {
		sum = maphash.Bytes(journalHashSeed, b)
		if cached, ok := decodedJournals.Load(path); ok {
			entry := cached.(decodedJournal)
			if entry.sum == sum {
				if statTrustable && (!entry.statTrustable || entry.stat != statAfter) {
					entry.stat = statAfter
					entry.statTrustable = true
					decodedJournals.Store(path, entry)
				}
				return entry.journal, nil
			}
		}
	}

	journalValidations.Add(1)
	j := new(managedJournal)
	if err := decodeAndValidateManagedJournal(name, b, j); err != nil {
		if e.cacheJournals {
			decodedJournals.Delete(path)
		}
		return nil, err
	}
	if e.cacheJournals {
		decodedJournals.Store(path, decodedJournal{
			sum:           sum,
			journal:       j,
			stat:          statAfter,
			statTrustable: statTrustable,
		})
	}
	return j, nil
}

func decodeAndValidateManagedJournal(name string, b []byte, j *managedJournal) error {
	if err := json.Unmarshal(b, j); err != nil {
		return err
	}
	failedInitialization := j.Result.Status == "failed" && j.Stage == "validating"
	allowCreateRevision := j.Result.Status == "succeeded" && j.Command.Kind == "vm-create"
	if err := validateManagedCommand(j.Command, failedInitialization, allowCreateRevision, true); err != nil || name != j.Command.OperationID+".json" || j.Result.OperationID != j.Command.OperationID {
		return errors.New("invalid managed journal identity or command")
	}
	if j.PrivateRetarget != nil {
		if j.OriginalCommand == nil || validatePrivateNetworkRetarget(*j.OriginalCommand, j.Command, *j.PrivateRetarget) != nil {
			return errors.New("invalid private network retarget journal")
		}
	} else if j.OriginalCommand != nil && validateNormalizedVMCommandAllowed(*j.OriginalCommand, j.Command, allowCreateRevision) != nil {
		return errors.New("invalid normalized managed VM request")
	}
	if err := validateManagedBondJournal(*j); err != nil {
		return err
	}
	if j.Command.Kind == "bond-adopt" && (j.Stage != "bond-adopted" || j.BondRecord != nil || j.Result.Status != "succeeded" || j.Result.Bond == nil || j.Result.Bond.Status != "succeeded" || j.Result.Bond.OperationID != j.Command.OperationID || j.Result.Bond.Tombstone != (j.Command.Bond.Action == "remove") || !reflect.DeepEqual(j.Result.Bond.Bond, j.Command.Bond.Bond)) {
		return errors.New("invalid adopted bond authority")
	}
	if j.Stage == "normalizing" && (j.OriginalCommand != nil || j.Result.Status != "pending" || !j.Command.NormalizeNICs || (j.Command.Kind != "vm-create" && j.Command.Kind != "vm-update") || len(j.Domain) != 0 || len(j.Disks) != 0) {
		return errors.New("invalid VM normalization intent")
	}
	if err := validateRehomedDisksJournal(*j); err != nil {
		return err
	}
	if j.ClusterImportOperationID != "" && (j.Command.Kind != "vm-update" || j.Command.VM == nil ||
		!clusterImportOperationMatches(j.ClusterImportOperationID, j.Command.VM.ID) || j.Command.OperationID != MigrationJournalID(j.ClusterImportOperationID)) {
		return errors.New("invalid managed cluster import operation identity")
	}
	if j.DownloadedMedia != nil {
		if j.Command.Kind != "iso-import" || j.Command.Media.URL == "" {
			return errors.New("unexpected downloaded ISO metadata")
		}
		resolved := *j.Command.Media
		resolved.URL, resolved.SizeBytes, resolved.SHA256 = "", j.DownloadedMedia.SizeBytes, j.DownloadedMedia.SHA256
		cmd := j.Command
		cmd.Media = &resolved
		if !reflect.DeepEqual(resolved, *j.DownloadedMedia) || validateManaged(cmd) != nil {
			return errors.New("invalid downloaded ISO metadata")
		}
	}
	if j.Command.Kind == "snapshot-create" {
		if j.Snapshot == nil || j.SnapshotRevert != nil || j.SnapshotDelete != nil || j.Command.Snapshot == nil || j.Snapshot.SnapshotID != j.Command.OperationID ||
			j.Snapshot.Name != j.Command.Snapshot.Name || j.Snapshot.Description != j.Command.Snapshot.Description ||
			j.Snapshot.CreatedAt.IsZero() {
			return errors.New("invalid managed snapshot record")
		}
		if j.RecoveryStage == "preflight" {
			if j.RecoveryReservation != nil || j.RecoveryOutcome != "" || j.RecoverySettled || j.Result.Status != "pending" ||
				!reflect.DeepEqual(j.Snapshot.Before, managedSnapshotObservation{}) || !reflect.DeepEqual(j.Snapshot.ExpectedAfter, managedSnapshotObservation{}) ||
				j.Snapshot.ObservedAfter != nil || len(j.Snapshot.Firmware) != 0 || len(j.Snapshot.StorageDependencies) != 0 || j.Snapshot.Dependencies != nil {
				return errors.New("managed snapshot preflight record contains execution state")
			}
		} else {
			if validateManagedSnapshotRecord(j.Command.OperationID, *j.Snapshot) != nil {
				return errors.New("invalid managed snapshot record")
			}
			digest, err := managedSnapshotIntentDigest(j.Command, *j.Snapshot)
			if err != nil || j.RecoveryReservation != nil && j.RecoveryReservation.IntentSHA256 != digest {
				return errors.New("managed snapshot intent differs from its recovery reservation")
			}
		}
	} else if j.Command.Kind == "snapshot-revert" {
		if j.Snapshot != nil || j.SnapshotDelete != nil || j.SnapshotRevert == nil {
			return errors.New("invalid managed snapshot revert record")
		}
		if j.RecoveryStage == "preflight" {
			if j.RecoveryReservation != nil || j.RecoveryOutcome != "" || j.RecoverySettled || j.Result.Status != "pending" ||
				j.SnapshotRevert.TargetSnapshotID != j.Command.Snapshot.SnapshotID || j.SnapshotRevert.CreatedAt.IsZero() ||
				len(j.SnapshotRevert.Before.Disks) != 0 || len(j.SnapshotRevert.Target.Disks) != 0 || len(j.SnapshotRevert.Firmware) != 0 ||
				len(j.SnapshotRevert.BeforeDomain) != 0 || len(j.SnapshotRevert.TargetDomain) != 0 || j.SnapshotRevert.ObservedAfter != nil {
				return errors.New("managed snapshot revert preflight contains execution state")
			}
		} else {
			if j.SnapshotRevert.TargetSnapshotID != j.Command.Snapshot.SnapshotID || validateManagedSnapshotRevertRecord(j.Command, *j.SnapshotRevert) != nil {
				return errors.New("invalid managed snapshot revert intent")
			}
		}
		if j.RecoveryReservation != nil {
			if err := validateManagedSnapshotRevertReservation(j.Command, *j.SnapshotRevert, *j.RecoveryReservation); err != nil {
				return err
			}
			if j.RecoveryStage != "reserved" && j.RecoveryStage != "native" && j.RecoveryStage != "completed" && j.RecoveryStage != "failed-before-effects" {
				return errors.New("invalid managed snapshot revert recovery stage")
			}
			if (j.RecoveryStage == "reserved" || j.RecoveryStage == "native") && j.RecoveryOutcome != "" ||
				j.RecoveryStage == "completed" && j.RecoveryOutcome != "completed" ||
				j.RecoveryStage == "failed-before-effects" && j.RecoveryOutcome != "failed-before-effects" {
				return errors.New("invalid managed snapshot revert recovery outcome")
			}
			if j.RecoveryStage == "completed" {
				if j.SnapshotRevert.ObservedAfter == nil || len(j.SnapshotRevert.ObservedDomain) == 0 || j.CurrentProjection == nil ||
					!validSettledSnapshotProjection(*j) {
					return errors.New("completed managed snapshot revert lacks its observed current projection")
				}
			} else if j.SnapshotRevert.ObservedAfter != nil || len(j.SnapshotRevert.ObservedDomain) != 0 || j.CurrentProjection != nil {
				return errors.New("incomplete managed snapshot revert contains terminal observation")
			}
		} else if j.RecoveryStage != "local-intent" && j.RecoveryStage != "preflight" || j.RecoveryOutcome != "" || j.RecoverySettled {
			return errors.New("managed snapshot revert local intent has invalid reservation state")
		}
		if j.RecoverySettled {
			terminal := j.RecoveryStage == "completed" && j.RecoveryOutcome == "completed" && j.Result.Status == "succeeded" ||
				j.RecoveryStage == "failed-before-effects" && j.RecoveryOutcome == "failed-before-effects" && j.Result.Status == "failed"
			if j.RecoveryReservation == nil || !terminal {
				return errors.New("managed snapshot revert settlement does not match a terminal outcome")
			}
		} else if j.Result.Status != "pending" && j.Result.Status != "needs_attention" {
			return errors.New("unsettled managed snapshot revert has an invalid public result")
		}
	} else if j.Command.Kind == "snapshot-delete" {
		if j.Snapshot != nil || j.SnapshotRevert != nil || j.SnapshotDelete == nil || j.CurrentProjection != nil {
			return errors.New("invalid managed snapshot delete record")
		}
		if j.RecoveryStage == "preflight" {
			if j.RecoveryReservation != nil || j.RecoveryOutcome != "" || j.RecoverySettled || j.Result.Status != "pending" ||
				j.SnapshotDelete.TargetSnapshotID != j.Command.Snapshot.SnapshotID || j.SnapshotDelete.CreatedAt.IsZero() ||
				len(j.SnapshotDelete.Before.Disks) != 0 || len(j.SnapshotDelete.TargetOverlays) != 0 || j.SnapshotDelete.ObservedAfter != nil {
				return errors.New("managed snapshot delete preflight contains execution state")
			}
		} else {
			if j.SnapshotDelete.TargetSnapshotID != j.Command.Snapshot.SnapshotID || validateManagedSnapshotDeleteRecord(j.Command, *j.SnapshotDelete) != nil {
				return errors.New("invalid managed snapshot delete intent")
			}
		}
		if j.RecoveryReservation != nil {
			if err := validateManagedSnapshotDeleteReservation(j.Command, *j.SnapshotDelete, *j.RecoveryReservation); err != nil {
				return err
			}
			if j.RecoveryStage != "reserved" && j.RecoveryStage != "native" && j.RecoveryStage != "completed" && j.RecoveryStage != "failed-before-effects" {
				return errors.New("invalid managed snapshot delete recovery stage")
			}
			if (j.RecoveryStage == "reserved" || j.RecoveryStage == "native") && j.RecoveryOutcome != "" ||
				j.RecoveryStage == "completed" && j.RecoveryOutcome != "completed" ||
				j.RecoveryStage == "failed-before-effects" && j.RecoveryOutcome != "failed-before-effects" {
				return errors.New("invalid managed snapshot delete recovery outcome")
			}
			if j.RecoveryStage == "completed" {
				if j.SnapshotDelete.ObservedAfter == nil || len(j.SnapshotDelete.ObservedDomain) == 0 || !j.SnapshotDelete.MetadataDeleted {
					return errors.New("completed managed snapshot delete lacks its observed result")
				}
			} else if j.SnapshotDelete.ObservedAfter != nil || len(j.SnapshotDelete.ObservedDomain) != 0 {
				return errors.New("incomplete managed snapshot delete contains terminal observation")
			}
		} else if j.RecoveryStage != "local-intent" && j.RecoveryStage != "preflight" || j.RecoveryOutcome != "" || j.RecoverySettled {
			return errors.New("managed snapshot delete local intent has invalid reservation state")
		}
		if j.RecoverySettled {
			terminal := j.RecoveryStage == "completed" && j.RecoveryOutcome == "completed" && j.Result.Status == "succeeded" ||
				j.RecoveryStage == "failed-before-effects" && j.RecoveryOutcome == "failed-before-effects" && j.Result.Status == "failed"
			if j.RecoveryReservation == nil || !terminal {
				return errors.New("managed snapshot delete settlement does not match a terminal outcome")
			}
		} else if j.Result.Status != "pending" && j.Result.Status != "needs_attention" {
			return errors.New("unsettled managed snapshot delete has an invalid public result")
		}
	} else if j.Snapshot != nil || j.SnapshotRevert != nil || j.SnapshotDelete != nil || j.CurrentProjection != nil || j.RecoverySettled {
		return errors.New("unexpected managed snapshot journal fields")
	}
	if j.SnapshotAdoption != nil && (!IsMigrationJournalID(j.Command.OperationID) || !j.SnapshotAdoption.valid()) {
		return errors.New("invalid managed snapshot adoption")
	}
	if j.Command.Kind == "snapshot-create" || j.Command.Kind == "snapshot-revert" || j.Command.Kind == "snapshot-delete" {
		if j.RecoveryStage == "preflight" {
			// The preflight row is a short-lived same-VM/storage fence while expensive,
			// read-only observations are gathered. It cannot produce settlement evidence.
		} else if j.RecoveryReservation != nil {
			if err := j.RecoveryReservation.Valid(); err != nil || j.Command.VM == nil || j.RecoveryReservation.OperationID != j.Command.OperationID ||
				j.RecoveryReservation.VMID != j.Command.VM.ID || j.RecoveryReservation.ClusterID != j.Command.VM.ClusterID || j.RecoveryReservation.OwnerHostID != j.Command.VM.HostID ||
				j.RecoveryReservation.SpecRevision != j.Command.VM.Revision {
				return errors.New("invalid managed snapshot recovery reservation")
			}
			if j.RecoveryStage != "reserved" && j.RecoveryStage != "native" && j.RecoveryStage != "completed" && j.RecoveryStage != "failed-before-effects" {
				return errors.New("invalid managed snapshot recovery stage")
			}
			if (j.RecoveryStage == "reserved" || j.RecoveryStage == "native") && j.RecoveryOutcome != "" ||
				j.RecoveryStage == "completed" && j.RecoveryOutcome != "completed" ||
				j.RecoveryStage == "failed-before-effects" && j.RecoveryOutcome != "failed-before-effects" {
				return errors.New("invalid managed snapshot recovery outcome")
			}
		} else if j.RecoveryStage != "local-intent" || j.RecoveryOutcome != "" || j.RecoverySettled {
			return errors.New("managed snapshot local intent has invalid reservation state")
		}
		if j.RecoverySettled {
			terminal := (j.RecoveryStage == "completed" && j.RecoveryOutcome == "completed" && j.Result.Status == "succeeded") ||
				(j.RecoveryStage == "failed-before-effects" && j.RecoveryOutcome == "failed-before-effects" && j.Result.Status == "failed")
			if j.RecoveryReservation == nil || !terminal {
				return errors.New("managed snapshot settlement does not match a terminal outcome")
			}
		} else if j.Result.Status != "pending" && j.Result.Status != "needs_attention" {
			return errors.New("unsettled managed snapshot has an invalid public result")
		}
	} else if j.RecoveryReservation != nil || j.RecoveryStage != "" || j.RecoveryOutcome != "" {
		return errors.New("unexpected managed recovery journal fields")
	}
	if j.CurrentProjection != nil {
		p := j.CurrentProjection
		if j.Command.Kind != "snapshot-revert" || j.RecoveryStage != "completed" || j.SnapshotRevert == nil ||
			protocol.ValidateVMSpec(p.Spec) != nil || p.Spec.ID != j.Command.VM.ID ||
			p.Spec.Revision < j.SnapshotRevert.ResultSpec.Revision || (!j.RecoverySettled && p.Spec.Revision != j.SnapshotRevert.ResultSpec.Revision) ||
			len(p.Disks) != len(p.Spec.Disks) || len(p.Targets) != len(p.Disks) || len(p.Domain) == 0 {
			return errors.New("invalid managed snapshot revert current projection")
		}
		if _, err := managedDiskChains(managedJournal{Disks: p.Disks, DiskChains: p.DiskChains}); err != nil {
			return err
		}
	}
	if j.Command.Kind != "snapshot-create" && j.Command.Kind != "snapshot-revert" && j.Command.Kind != "snapshot-delete" {
		if _, err := managedDiskChains(*j); err != nil {
			return err
		}
	}
	switch j.Result.Status {
	case "pending", "succeeded", "failed", "needs_attention":
	default:
		return errors.New("invalid managed journal result")
	}
	return nil
}

// readable lists every journal entry that can be read and names the files that cannot.
// Execute fails closed on one corrupt file; reporting must not, or a replaced Controller
// would adopt nothing from a cluster over one bad file.
func (e *ManagedEngine) readable() ([]managedJournal, []string) {
	beforeRead := time.Now()
	entries, err := os.ReadDir(e.stateDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, []string{err.Error()}
	}
	e.forgetRemovedJournals(entries, beforeRead)
	var out []managedJournal
	var bad []string
	for _, entry := range entries {
		if appHardwareRecord(entry.Name()) || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		if len(out) >= 10000 {
			bad = append(bad, "managed journal capacity exceeded")
			break
		}
		j, err := e.readJournal(entry.Name())
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			bad = append(bad, entry.Name()+": "+err.Error())
			continue
		}
		out = append(out, j)
	}
	return out, bad
}

func (e *ManagedEngine) readableShared() ([]*managedJournal, []string) {
	beforeRead := time.Now()
	entries, err := os.ReadDir(e.stateDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, []string{err.Error()}
	}
	e.forgetRemovedJournals(entries, beforeRead)
	out := make([]*managedJournal, 0, len(entries))
	var bad []string
	for _, entry := range entries {
		if appHardwareRecord(entry.Name()) || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		if len(out) >= 10000 {
			bad = append(bad, "managed journal capacity exceeded")
			break
		}
		j, err := e.readJournalShared(entry.Name())
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			bad = append(bad, entry.Name()+": "+err.Error())
			continue
		}
		out = append(out, j)
	}
	return out, bad
}

// Execute records intent before effects. Repeated IDs return the durable result;
// interrupted mutations are observed, never replayed. Errors indicate persistence
// failure; callers must retain the command and report an uncertain outcome.
func (e *ManagedEngine) Execute(ctx context.Context, c protocol.Command, fetch func(context.Context, string) (io.ReadCloser, error)) (protocol.Result, error) {
	return e.execute(ctx, c, fetch, nil, nil, nil)
}

type normalizedVMRequestKey struct{}

type admissionFenceKey struct{}

// WithAdmissionFence makes Execute and RenameSnapshot refuse a new operation when fence fails
// under the managed operations lock, before any effect.
func WithAdmissionFence(ctx context.Context, fence func() error) context.Context {
	return context.WithValue(ctx, admissionFenceKey{}, fence)
}

func admissionFenced(ctx context.Context) error {
	if fence, ok := ctx.Value(admissionFenceKey{}).(func() error); ok {
		return fence()
	}
	return nil
}

// ExecuteNormalized binds the original request to the master's normalized definition.
func (e *ManagedEngine) ExecuteNormalized(ctx context.Context, original, normalized protocol.Command, fetch func(context.Context, string) (io.ReadCloser, error)) (protocol.Result, error) {
	if err := validateNormalizedVMCommand(original, normalized); err != nil {
		return protocol.Result{OperationID: original.OperationID, Status: "failed", Error: err.Error(), ObservedAt: time.Now().UTC()}, nil
	}
	return e.execute(context.WithValue(ctx, normalizedVMRequestKey{}, original), normalized, fetch, nil, nil, nil)
}

func validateNormalizedVMCommand(original, normalized protocol.Command) error {
	return validateNormalizedVMCommandAllowed(original, normalized, false)
}

func validateNormalizedVMCommandAllowed(original, normalized protocol.Command, allowCreateRevision bool) error {
	if original.Kind == "network-register" && original.Network != nil && original.Network.Kind == "private" && original.Network.Private != nil && normalized.Network != nil && normalized.Network.Private != nil {
		if original.Network.Private.VNI != 0 || original.Network.Source != "" || normalized.Network.Private.VNI == 0 {
			return errors.New("invalid normalized private network request")
		}
		network := *original.Network
		private := *network.Private
		private.VNI = normalized.Network.Private.VNI
		network.Private = &private
		network.Source, _ = PrivateNetworkDevices(network.ID)
		copyCommand := original
		copyCommand.Network = &network
		if !reflect.DeepEqual(copyCommand, normalized) || validateManaged(normalized) != nil {
			return errors.New("normalized private network changes other fields or is invalid")
		}
		return nil
	}
	if !original.NormalizeNICs || (original.Kind != "vm-create" && original.Kind != "vm-update") || original.VM == nil || normalized.VM == nil || len(original.VM.NICs) != len(normalized.VM.NICs) {
		return errors.New("invalid normalized VM request")
	}
	copyVM := *original.VM
	copyVM.NICs = slices.Clone(original.VM.NICs)
	seen := map[string]bool{}
	for i, nic := range normalized.VM.NICs {
		raw := original.VM.NICs[i]
		if original.Kind == "vm-update" && raw.ID == "" && nic == raw {
			continue
		}
		if !uuidPattern.MatchString(nic.ID) || seen[nic.ID] || nic.MAC == "" || (raw.ID != "" && (raw.ID != nic.ID || raw.MAC == "")) || (raw.MAC != "" && raw.MAC != nic.MAC) {
			return errors.New("invalid normalized network interface identity or address")
		}
		seen[nic.ID] = true
		copyVM.NICs[i].ID, copyVM.NICs[i].MAC = nic.ID, nic.MAC
	}
	copyCommand := original
	copyCommand.VM = &copyVM
	if !reflect.DeepEqual(copyCommand, normalized) || validateManagedCommand(normalized, false, allowCreateRevision, false) != nil {
		return errors.New("normalized VM request changes other fields or is invalid")
	}
	return nil
}

// ExecuteEjectCleanup is the leave state machine's private removal path. The marker is
// persisted with intent before native removal, so an interrupted leave cannot be mistaken
// for a deliberate removal or silently reopened on a later join.
func (e *ManagedEngine) ExecuteEjectCleanup(ctx context.Context, c protocol.Command, clusterID, hostID string, membershipGeneration uint64) (protocol.Result, error) {
	resource, id, generation, ok := lifecycleResource(c)
	if !ok || clusterID == "" || hostID == "" || membershipGeneration == 0 || generation == 0 {
		return protocol.Result{OperationID: c.OperationID, Status: "failed", Error: "invalid eject cleanup", ObservedAt: time.Now().UTC()}, nil
	}
	return e.execute(ctx, c, nil, &ejectCleanup{ClusterID: clusterID, HostID: hostID, Resource: resource, ResourceID: id, MembershipGeneration: membershipGeneration}, nil, nil)
}

// ExecuteEjectCleanupReapply is the member's private, authenticated rejoin path. It grants
// the one matching cleanup tombstone only to a later membership and records consumption in
// the normal successful registration journal entry.
func (e *ManagedEngine) ExecuteEjectCleanupReapply(ctx context.Context, c protocol.Command, clusterID, hostID string, membershipGeneration uint64) (protocol.Result, error) {
	if clusterID == "" || hostID == "" || membershipGeneration == 0 {
		return protocol.Result{OperationID: c.OperationID, Status: "failed", Error: "invalid eject cleanup reapply", ObservedAt: time.Now().UTC()}, nil
	}
	js, bad := e.readable()
	if len(bad) != 0 {
		return protocol.Result{OperationID: c.OperationID, Status: "failed", Error: ErrManagedJournalIncomplete.Error(), ObservedAt: time.Now().UTC()}, nil
	}
	removal, err := eligibleEjectCleanup(js, c, clusterID, hostID, membershipGeneration)
	if err != nil {
		return protocol.Result{OperationID: c.OperationID, Status: "failed", Error: err.Error(), ObservedAt: time.Now().UTC()}, nil
	}
	// A member reconcile command can intentionally be stable for an unchanged master
	// resource. It cannot also name every later eject cleanup: Execute would return the
	// earlier completed receipt before applying or recording consumption of this removal.
	// Bind the internal receipt to the exact selected cleanup instead. The result is stable
	// for retries of this cleanup and distinct for the next signed eject of the same ID.
	c.OperationID = ejectCleanupReapplyOperation(c.OperationID, removal.Command.OperationID)
	return e.execute(ctx, c, nil, nil, &ejectCleanupReapply{RemovalOperationID: removal.Command.OperationID, MembershipGeneration: membershipGeneration}, nil)
}

type localUplinkRemapKey struct{}

// ExecuteLocalUplinkRemap is a cluster member's private path for moving its own copy of a cluster
// VLAN onto the NIC the master mapped for it: a network-map whose host is this registration's
// own host. Execute refuses that command, because on the cluster master the registration's uplink
// is the network's own and never moves.
func (e *ManagedEngine) ExecuteLocalUplinkRemap(ctx context.Context, c protocol.Command) (protocol.Result, error) {
	return e.execute(context.WithValue(ctx, localUplinkRemapKey{}, true), c, nil, nil, nil, nil)
}

// ErrHostUplinkRetirementDeferred leaves an unresolved lifecycle or removal marker
// authoritative while it recovers; retirement must not obstruct its replica ACK.
var ErrHostUplinkRetirementDeferred = errors.New("host uplink retirement is deferred")

// HostUplinkRetirementCommand identifies Core's metadata-only retirement receipts.
func HostUplinkRetirementCommand(network protocol.NetworkRegistration, hostID string, generation uint64) protocol.Command {
	return protocol.Command{
		OperationID: fmt.Sprintf("%x", sha256.Sum256([]byte("eject-network-uplink\x00"+network.ClusterID+"\x00"+network.ID+"\x00"+hostID+"\x00"+strconv.FormatUint(generation, 10)))),
		Kind:        "network-map",
		ResourceLifecycle: &protocol.ResourceLifecycleRequest{
			Resource: "network", Action: "map", ResourceID: network.ID, ClusterID: network.ClusterID, HostID: network.HostID,
			ExpectedGeneration: generation, HostUplink: &protocol.HostUplink{HostID: hostID},
		},
	}
}

func pendingHostUplinkRetirement(j managedJournal) bool {
	return pendingHostUplinkRetirementShared(&j)
}

func pendingHostUplinkRetirementShared(j *managedJournal) bool {
	if j.Result.Status != "pending" && j.Result.Status != "needs_attention" {
		return false
	}
	v := j.Command.ResourceLifecycle
	if v == nil || v.HostUplink == nil || v.HostUplink.HostID == v.HostID {
		return false
	}
	network := protocol.NetworkRegistration{ID: v.ResourceID, ClusterID: v.ClusterID, HostID: v.HostID}
	return reflect.DeepEqual(j.Command, HostUplinkRetirementCommand(network, v.HostUplink.HostID, v.ExpectedGeneration))
}

// ReconcileHostUplinkRetirements settles interrupted metadata-only clears after
// rejoin. superseded retains current cluster admission through the terminal save.
func (e *ManagedEngine) ReconcileHostUplinkRetirements(ctx context.Context, superseded func(*protocol.ResourceLifecycleRequest) (func(), bool, error)) error {
	js, bad := e.readableShared()
	if len(bad) != 0 {
		return ErrManagedJournalIncomplete
	}
	if !slices.ContainsFunc(js, pendingHostUplinkRetirementShared) {
		return nil
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	locked, err := e.journals()
	if err != nil {
		return err
	}
	for _, j := range locked {
		if !pendingHostUplinkRetirement(j) {
			continue
		}
		release, rejoined, err := superseded(j.Command.ResourceLifecycle)
		if err == nil && rejoined {
			j.Result.Status = "failed"
			j.Result.Error = "host rejoined before its uplink retirement completed"
			j.Result.ObservedAt = time.Now().UTC()
			j.Stage = "validating"
			err = e.save(j)
		}
		if release != nil {
			release()
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// ExecuteHostUplinkRetirement admits a remote mapping clear under operations.lock.
// admit acquires the cluster authority lock and returns its release function, retained
// through journal persistence. Callers must hold no cluster locks on entry.
func (e *ManagedEngine) ExecuteHostUplinkRetirement(ctx context.Context, c protocol.Command, admit func() (func(), error)) (protocol.Result, error) {
	v := c.ResourceLifecycle
	if c.Kind != "network-map" || v == nil || v.HostUplink == nil || v.HostUplink.Uplink != "" || v.HostUplink.Method != "" || v.HostUplink.HostID == v.HostID || admit == nil {
		return protocol.Result{OperationID: c.OperationID, Status: "failed", Error: "invalid host uplink retirement"}, nil
	}
	var release func()
	defer func() {
		if release != nil {
			release()
		}
	}()
	deferred := false
	guard := func(_ context.Context, js []managedJournal) error {
		for _, j := range js {
			prior := j.Command.ResourceLifecycle
			if j.Command.OperationID != c.OperationID && prior != nil && prior.Resource == v.Resource && prior.ResourceID == v.ResourceID && (j.Result.Status == "pending" || j.Result.Status == "needs_attention") {
				deferred = true
				return ErrHostUplinkRetirementDeferred
			}
		}
		current, err := managedNetwork(js, v.ResourceID)
		if err != nil {
			return err
		}
		if current.ClusterID != v.ClusterID || current.HostID != v.HostID || protocol.NetworkGeneration(current) != v.ExpectedGeneration {
			return errors.New("network authority changed before retiring its host uplink")
		}
		release, err = admit()
		deferred = errors.Is(err, ErrHostUplinkRetirementDeferred)
		return err
	}
	result, err := e.execute(ctx, c, nil, nil, nil, guard)
	if deferred {
		return result, ErrHostUplinkRetirementDeferred
	}
	return result, err
}

func ejectCleanupReapplyOperation(commandOperation, removalOperation string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte("eject-cleanup-reapply\x00"+commandOperation+"\x00"+removalOperation)))
}

// EjectCleanupReapplyAvailable tells a local reconciler whether an old tombstone names this
// resource and, if it does, whether its one safe reapply grant is currently valid.
func (e *ManagedEngine) EjectCleanupReapplyAvailable(c protocol.Command, clusterID, hostID string, membershipGeneration uint64) (bool, error) {
	js, bad := e.readable()
	if len(bad) != 0 {
		return false, ErrManagedJournalIncomplete
	}
	resource, id, _, _, _, ok := cleanupResource(c)
	if !ok {
		return false, nil
	}
	found, marked := false, false
	for _, j := range js {
		kind, removedID, _, removed := lifecycleResource(j.Command)
		if removed && j.Result.Status == "succeeded" && kind == resource && removedID == id {
			found = true
			marked = marked || j.EjectCleanup != nil
		}
	}
	if !found {
		return false, nil
	}
	if !marked {
		return false, nil
	}
	_, err := eligibleEjectCleanup(js, c, clusterID, hostID, membershipGeneration)
	return err == nil, err
}

func (e *ManagedEngine) execute(ctx context.Context, c protocol.Command, fetch func(context.Context, string) (io.ReadCloser, error), cleanup *ejectCleanup, reapply *ejectCleanupReapply, guard func(context.Context, []managedJournal) error) (protocol.Result, error) {
	result := protocol.Result{OperationID: c.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	if err := validateManagedCommand(c, false, false, ctx.Value(masterNetworkKey{}) != nil); err != nil {
		result.Error = err.Error()
		return result, nil
	}
	if c.Kind == "bond-adopt" || (c.Kind == "bond-create" || c.Kind == "bond-update" || c.Kind == "bond-remove") && !masterBondExecution(ctx) || (c.Kind == "bond-local-create" || c.Kind == "bond-local-update" || c.Kind == "bond-local-remove" || c.Kind == "bond-local-rehome") && !localBondExecution(ctx) {
		result.Error = "send bond changes through the cluster master"
		return result, nil
	}
	original, normalized := ctx.Value(normalizedVMRequestKey{}).(protocol.Command)
	if !normalized && (c.Kind == "vm-create" || c.Kind == "vm-update") && (c.NormalizeNICs || (c.Kind == "vm-create" && c.VM != nil && slices.ContainsFunc(c.VM.NICs, func(n protocol.VMNIC) bool { return n.ID != "" }))) {
		result.Error = "network adapter changes must go through the cluster master"
		return result, nil
	}
	inFlight.Lock()
	inFlight.ids[c.OperationID] = true
	inFlight.Unlock()
	defer func() { inFlight.Lock(); delete(inFlight.ids, c.OperationID); inFlight.Unlock() }()
	if !filepath.IsAbs(e.stateDir) || filepath.Clean(e.stateDir) == "/" {
		return result, errors.New("managed state requires an absolute non-root directory")
	}
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		return result, err
	}
	real, err := filepath.EvalSymlinks(e.stateDir)
	if err != nil || real != e.stateDir {
		return result, errors.New("managed state must not use symlinks")
	}
	urgentStop := ctx.Value(urgentStopKey{}) != nil && c.Kind == "vm-power" && c.Power.Action == "force-stop"
	if !urgentStop {
		lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
		if err != nil {
			return result, err
		}
		defer unlock(lock)
	}
	ctx, releasePrivateAuthority := beginPrivateNetworkAuthorityScope(ctx)
	defer releasePrivateAuthority()
	js, err := e.journals()
	if err != nil {
		return result, err
	}
	// Core derives some updates itself (a media change, the CPU vendor pin). Their NICs are the
	// current definition's, so they carry no identity that needed admission.
	if !normalized && c.Kind == "vm-update" && c.VM != nil && slices.ContainsFunc(c.VM.NICs, func(n protocol.VMNIC) bool { return n.ID != "" }) {
		if current, currentErr := managedVM(js, c.VM.ID); currentErr != nil || !reflect.DeepEqual(current.NICs, c.VM.NICs) {
			result.Error = "network adapter changes must go through the cluster master"
			return result, nil
		}
	}
	if guard != nil {
		if err := guard(ctx, js); err != nil {
			result.Error = err.Error()
			return result, nil
		}
	}
	// A new command's admission fence runs under the operations lock, so an admission decided
	// before it cannot race a step that takes the same lock, such as a move's export. The
	// reservation of a NIC-normalized create or update is no earlier execution: it is new too.
	if !slices.ContainsFunc(js, func(j managedJournal) bool { return j.Command.OperationID == c.OperationID && j.Stage != "normalizing" }) {
		if err := admissionFenced(ctx); err != nil {
			result.Error = err.Error()
			return result, nil
		}
	}
	if reapply != nil {
		_, _, clusterID, hostID, _, _ := cleanupResource(c)
		removal, checkErr := eligibleEjectCleanup(js, c, clusterID, hostID, reapply.MembershipGeneration)
		if checkErr != nil || removal.Command.OperationID != reapply.RemovalOperationID {
			if checkErr != nil {
				result.Error = checkErr.Error()
			} else {
				result.Error = "this cleanup no longer matches the host removal it belongs to"
			}
			return result, nil
		}
	}
	want, _ := json.Marshal(c)
	replayFence := recoveryReservationRefusal(js, c)
	for i, old := range js {
		if old.Command.OperationID == c.OperationID {
			if normalized && old.Stage == "normalizing" && old.Result.Status == "pending" && old.OriginalCommand == nil && reflect.DeepEqual(old.Command, original) {
				old.Command, old.OriginalCommand, old.Stage = c, &original, "validating"
				if err := e.save(old); err != nil {
					return result, err
				}
				js = append(js[:i], js[i+1:]...)
				break
			}
			if normalized != (old.OriginalCommand != nil) || (normalized && !reflect.DeepEqual(*old.OriginalCommand, original)) {
				result.Error = "operation ID already belongs to different input"
				return result, nil
			}
			got, _ := json.Marshal(old.Command)
			if string(got) != string(want) {
				result.Error = "operation ID already belongs to different input"
				return result, nil
			}
			if replayFence != nil {
				result.Status, result.Error = "needs_attention", replayFence.Error()
				return result, nil
			}
			if old.Result.Status == "pending" || old.Result.Status == "needs_attention" {
				if (old.Command.Kind == "snapshot-create" || old.Command.Kind == "snapshot-revert" || old.Command.Kind == "snapshot-delete") && !old.RecoverySettled {
					result.Status = "needs_attention"
					result.Error = "an earlier snapshot task is unfinished; retry that task first"
					return result, nil
				}
				if old.RecoveryReservation != nil {
					if old.Result.Status == "pending" {
						result.Status, result.Error = "needs_attention", "an earlier snapshot task is unfinished and is held until it is retried"
						return result, nil
					}
					return old.Result, nil
				}
				if err := recoveryReservationRefusal(js, c); err != nil {
					if old.Result.Status == "pending" {
						result.Status = "needs_attention"
					}
					result.Error = err.Error()
					return result, nil
				}
				return e.reconcile(ctx, old)
			}
			// Retirement's guard rechecks current authority and unresolved lifecycles;
			// its metadata-only clear can recover a durable refusal at the same generation.
			if old.Result.Status == "failed" && guard != nil {
				return e.reconcile(ctx, old)
			}
			if old.Result.Status == "failed" && isResourceRemovalCommand(c) && old.Stage != "removal-refused" {
				old.Result.Status, old.Result.Error = "needs_attention", "Core cannot confirm whether the removal finished; retry it"
				old.Stage = "validating"
				if err := e.save(old); err != nil {
					return result, err
				}
				return e.reconcile(ctx, old)
			}
			// A completed ZFS pool may need its non-destructive local registration
			// retried after a host prerequisite (for example libvirt's storage
			// driver) is repaired. The cluster provision receipt remains the authority;
			// retry only the exact failed registration, never the disk operation.
			if old.Result.Status == "failed" && c.Kind == "storage-register" && c.Storage != nil && c.Storage.ZFSProvisioned && zfsRegistrationRetryAllowed(ctx) {
				return e.retryFailedStorageRegistration(ctx, old, js, fetch)
			}
			if old.Result.Status == "failed" && clusterStorageAuthorityImport(ctx) {
				return e.retryFailedStorageRegistration(ctx, old, js, fetch)
			}
			return old.Result, nil
		}
	}
	if err := replayFence; err != nil {
		j := managedJournal{Command: c, Result: result, Stage: "validating", EjectCleanup: cleanup, EjectCleanupReapply: reapply}
		if normalized {
			j.OriginalCommand = &original
			if retarget, ok := ctx.Value(privateNetworkRetargetKey{}).(PrivateNetworkRetargetEvidence); ok {
				j.PrivateRetarget = &retarget
			}
		}
		j.Result.Error = err.Error()
		return j.Result, e.save(j)
	}
	if len(js) >= 10000 {
		return result, errors.New("this host has too many unfinished tasks; finish or clear them first")
	}
	j := managedJournal{Command: c, Result: result, Stage: "validating", EjectCleanup: cleanup, EjectCleanupReapply: reapply, LocalUplinkRemap: ctx.Value(localUplinkRemapKey{}) != nil}
	if normalized {
		j.OriginalCommand = &original
		if retarget, ok := ctx.Value(privateNetworkRetargetKey{}).(PrivateNetworkRetargetEvidence); ok {
			j.PrivateRetarget = &retarget
		}
	}
	if c.Kind == "storage-register" && c.Storage.ID == "" {
		allocated := *c.Storage
		allocated.ID, allocated.Generation = hostID(), 1
		if c.StorageInitialization != nil {
			// Core journals the generated volume group name before any write to the LUN.
			source := *allocated.Source.ISCSI
			if err = newISCSIInitializationIdentity(&source); err != nil {
				return result, err
			}
			allocated.Source.ISCSI = &source
		}
		j.AppliedStorage = &allocated
	}
	// A detach frees its repository's ID: the cluster may import the same share again under it,
	// above the detach's generation, and every member then registers it again.
	reregistration := false
	if c.Kind == "storage-register" && c.Storage.ID != "" {
		tombstone, detached := storageTombstones(js)[c.Storage.ID]
		_, registered := storageProjection(js)[c.Storage.ID]
		reregistration = detached && !registered && tombstone.ClusterID == c.Storage.ClusterID && c.Storage.Generation > tombstone.Generation
	}
	// Reserve every resource ID, even when its operation was interrupted or failed. A failed
	// or needs_attention vm-update is the exception: Applied does not treat either as the
	// current definition (only succeeded revisions are), so the revision they named is still
	// the next one the Controller sends; update's revision check serialises the retries.
	for _, old := range js {
		if c.StorageLifecycle != nil && old.Command.StorageLifecycle != nil && old.Command.StorageLifecycle.RepositoryID == c.StorageLifecycle.RepositoryID && (old.Result.Status == "pending" || old.Result.Status == "needs_attention") {
			j.Result.Error = "an earlier change to this storage is unfinished; check or retry it first"
			return j.Result, e.save(j)
		}
		if c.ResourceLifecycle != nil && old.Command.ResourceLifecycle != nil && old.Command.ResourceLifecycle.Resource == c.ResourceLifecycle.Resource && old.Command.ResourceLifecycle.ResourceID == c.ResourceLifecycle.ResourceID && (old.Result.Status == "pending" || old.Result.Status == "needs_attention") {
			j.Result.Error = c.ResourceLifecycle.Resource + " lifecycle operation is unresolved; inspect or reconcile it before retrying"
			return j.Result, e.save(j)
		}
		if c.CredentialRetire != nil && old.Command.CredentialRetire != nil && old.Command.CredentialRetire.Receipt == c.CredentialRetire.Receipt && (old.Result.Status == "pending" || old.Result.Status == "needs_attention") {
			j.Result.Error = "removing the earlier storage credentials is unfinished; check or retry it first"
			return j.Result, e.save(j)
		}
		if old.Command.Kind == "vm-update" && (old.Result.Status == "failed" || old.Result.Status == "needs_attention") {
			continue
		}
		// A failed remote storage preparation has no applied projection; a later Core
		// reconciliation may retry the repository, at any generation, after its server recovers.
		// needs_attention remains reserved because native rollback is ambiguous.
		if c.Kind == "storage-register" && old.Command.Kind == "storage-register" && old.Result.Status == "failed" && old.Command.Storage != nil && c.Storage != nil && old.Command.Storage.ID == c.Storage.ID {
			continue
		}
		if reregistration && old.Command.Kind == "storage-register" && old.Result.Status == "succeeded" && old.Command.Storage != nil && old.Command.Storage.ID == c.Storage.ID {
			continue
		}
		if clusterStorageAuthorityImport(ctx) && old.Result.Status == "succeeded" && old.Command.Storage != nil && old.Command.Storage.ID == c.Storage.ID {
			continue
		}
		// A failed guest VLAN apply left no applied projection, and building the bridge is
		// idempotent, so a member may retry the same cluster network once its uplink or trunk is
		// fixed. needs_attention stays reserved, as it does for storage.
		if c.Kind == "network-register" && old.Command.Kind == "network-register" && old.Result.Status == "failed" && old.Command.Network != nil && c.Network != nil && old.Command.Network.ID == c.Network.ID && old.Command.Network.Kind == c.Network.Kind && protocol.IsClusterSharedNetwork(*c.Network) && protocol.IsClusterSharedNetwork(*old.Command.Network) && (c.Network.Kind != "private" || (c.Network.Private != nil && old.Command.Network.Private != nil && c.Network.Private.VNI == old.Command.Network.Private.VNI)) {
			continue
		}
		// Directory-backed ISO identities are deterministic from (storage_id, rel_path). A
		// completed or failed earlier import for the same path must not block re-uploading or
		// retrying after the file was removed or the failed attempt was discarded; apply checks
		// the filesystem directly to refuse overwriting an existing ISO. Only an unresolved
		// (pending / needs_attention) import keeps the slot reserved.
		if c.Kind == "iso-import" && old.Command.Kind == "iso-import" && (old.Result.Status == "failed" || old.Result.Status == "succeeded") {
			continue
		}
		if managedResourceID(old.Command) == managedResourceID(c) && !(reapply != nil && (old.Result.Status == "succeeded" || old.Result.Status == "failed")) {
			j.Result.Error = "another task is already using this item"
			return j.Result, e.save(j)
		}
	}
	if err := e.countDiskChange(ctx, js, c); err != nil {
		return result, err
	}
	j.Result.Status = "pending"
	if err = e.save(j); err != nil {
		return result, err
	}
	err = e.apply(ctx, &j, js, fetch)
	if id, _ := managedIdentity(c); !urgentStop && vmChangeKind(c.Kind) || c.Kind == "vm-release-retained" {
		// After an urgent stop, the next stop observation releases the volumes under the lock.
		if after, readErr := e.journals(); readErr == nil {
			releaseStoppedVMVolumes(ctx, append(after, j), id)
		}
	}
	j.Result.ObservedAt = time.Now().UTC()
	if err == nil {
		j.Result.Status = "succeeded"
		j.Result.Error = ""
	} else {
		j.Result.Status = "failed"
		if isResourceRemovalCommand(c) && j.Stage != "removing" {
			j.Stage = "removal-refused"
		}
		if errors.Is(err, ErrStorageRollbackUncertain) || errors.Is(err, errPowerRequestUncertain) || j.Stage == "private-applying" || j.Stage == "allocating" || j.Stage == "defining" || j.Stage == "detaching" || j.Stage == firmwareMovingStage || j.Stage == firmwareCleaningStage || j.Stage == nvramInitializationStage || j.Stage == secureBootVariablesStage || j.Stage == secureBootDefiningStage || j.Stage == "cleaning-nvram" || (c.Kind == "vm-update" && j.Stage == "defined") || j.Stage == "starting" || j.Stage == "attaching" || j.Stage == usbUpdateStage || j.Stage == "ejecting-media" || j.Stage == "undefining" || j.Stage == "wiping" || j.Stage == "removing" {
			j.Result.Status = "needs_attention"
		}
		j.Result.Error = err.Error()
		// Failed preparations discard unbound secrets; peer receipts remain retryable.
		if j.Result.Status == "failed" && c.Kind == "storage-register" && c.Storage.CredentialReceipt != "" && !storageCredentialAttached(js, c.Storage.CredentialReceipt) {
			retryPeer := c.Storage.CredentialRequestID == ClusterStorageCredentialRequestID(c.Storage.ID, c.Storage.Generation)
			if cleanupErr := removeStorageCredential(filepath.Dir(e.stateDir), c.Storage.CredentialReceipt, c.Storage.ClusterID, c.Storage.HostID, false, retryPeer); cleanupErr != nil {
				j.Result.Status = "needs_attention"
				j.Result.Error = errors.Join(err, fmt.Errorf("release failed registration credential: %w", cleanupErr)).Error()
			}
		}
		stopped := errors.Is(ctx.Err(), context.Canceled)
		if stopped {
			log.Printf("task %s stopped with Core: %v", c.OperationID, err)
			switch {
			case c.Kind == "vm-create" && (j.Stage == "validating" || j.Stage == "allocating"):
				j.Result.Error = errCreateInterruptedUnallocated
			case isDiskMigration(j) && j.Stage == "validating":
				j.Result.Error = errDiskNotMoved
			}
		}
		settleUnappliedMigration(ctx, js, &j)
		settleUnappliedCreate(context.WithoutCancel(ctx), js, &j)
		if errors.Is(err, errDefineRefused) || j.Stage == secureBootVariablesStage {
			settleUnappliedUpdate(ctx, js, &j)
			if j.UnappliedObserved && errors.As(err, new(*commandError)) {
				j.Result.Error = editNotSaved(err)
			}
		}
		e.undoFailedUpdate(ctx, js, &j, err)
		unfinished := unfinishedAtStop(ctx, j)
		if unfinished {
			j.Result.Status, j.Result.Error = "pending", ""
		}
		if stopped {
			logInterruptedMigration(j)
		}
		if unfinished {
			return j.Result, errors.Join(ctx.Err(), e.save(j))
		}
	}
	return j.Result, e.save(j)
}

// reconciledByCore names the operations Core itself settles after an interruption, without the
// request being sent again.
func reconciledByCore(c protocol.Command) bool {
	return c.Kind == "vm-create" || c.Kind == "vm-update" || isResourceRemovalCommand(c)
}

// observedLately reports a result under a minute old. One dated ahead, as after the clock went back,
// is not, or its task would wait for the clock to catch up.
func observedLately(at, now time.Time) bool {
	age := now.Sub(at)
	return age >= 0 && age < time.Minute
}

// unfinishedAtStop reports an operation left unsettled only because Core is stopping. Its error is
// that of a killed command, so it stays pending, as after a crash, and is settled after the restart.
func unfinishedAtStop(ctx context.Context, j managedJournal) bool {
	return j.Result.Status == "needs_attention" && reconciledByCore(j.Command) && errors.Is(ctx.Err(), context.Canceled)
}

// saveReconciled records what a reconciliation found, unless Core's stop cut it short.
func (e *ManagedEngine) saveReconciled(ctx context.Context, j managedJournal) error {
	if unfinishedAtStop(ctx, j) {
		return ctx.Err()
	}
	logInterruptedMigration(j)
	return e.save(j)
}

// recoveryReservationRefusal protects the exact VM definition and its disk
// repositories while a snapshot reservation remains in the local journal. A
// terminal native result is not the cluster master's settlement acknowledgement,
// so only an identical retry of the reserved operation is exempt. Operators
// may still stop the VM to make recovery safer.
func recoveryReservationRefusal(js []managedJournal, c protocol.Command) error {
	vmID, _ := managedIdentity(c)
	if vmID != "" {
		if err := recoveryVMReservationRefusal(js, vmID, c.OperationID); err != nil {
			if c.Kind != "vm-power" || c.Power.Action != "shutdown" && c.Power.Action != "force-stop" {
				return err
			}
		}
	}
	if c.StorageLifecycle != nil && c.StorageLifecycle.Action == "detach" {
		return storageRecoveryReservationRefusal(js, c.StorageLifecycle.RepositoryID)
	}
	return nil
}

// ErrSnapshotReservationUnconfirmed is returned by a snapshot reserve callback when the
// cluster master may have saved the reservation without acknowledging it. The operation
// must stay retryable: abandoning it strands the master's reservation.
var ErrSnapshotReservationUnconfirmed = errors.New("the cluster master has not confirmed the snapshot yet")

// retainedSnapshotIDs lists the points the host retains for vmID: those whose capture settled
// and no settled delete has removed. The check runs under operations.lock, which serializes it
// with snapshot intent persistence and native capture.
func retainedSnapshotIDs(js []managedJournal, vmID string) []string {
	settled := func(j managedJournal, kind string) bool {
		return j.Command.Kind == kind && j.Command.VM != nil && j.Command.VM.ID == vmID && snapshotSettledCompleted(j)
	}
	deleted := map[string]bool{}
	for _, j := range js {
		if settled(j, "snapshot-delete") {
			deleted[j.Command.Snapshot.SnapshotID] = true
		}
	}
	var ids []string
	for _, j := range js {
		if settled(j, "snapshot-create") && !deleted[j.Command.OperationID] && !slices.Contains(ids, j.Command.OperationID) {
			ids = append(ids, j.Command.OperationID)
		}
	}
	slices.Sort(ids)
	return ids
}

// LocalVMJournal is what one read of the managed journal says about this host's VMs: each VM's
// retained points as their entries record them (Catalogs, or the reason in Failed), the points
// RenameSnapshot renamed, and the VMs that ever had a disk on cluster-shared storage.
type LocalVMJournal struct {
	Catalogs      map[string][]protocol.ClusterVMSnapshot
	Failed        map[string]error
	Renamed       map[string]bool
	SharedHistory map[string]bool
}

func (e *ManagedEngine) LocalVMJournal() (LocalVMJournal, error) {
	js, err := e.journals()
	if err != nil {
		return LocalVMJournal{}, err
	}
	return localVMJournal(js), nil
}

func localVMJournal(js []managedJournal) LocalVMJournal {
	out := LocalVMJournal{Catalogs: map[string][]protocol.ClusterVMSnapshot{}, Failed: map[string]error{}, Renamed: map[string]bool{}, SharedHistory: sharedStorageHistory(js)}
	for _, j := range js {
		if j.Command.Kind != "snapshot-create" || j.Command.VM == nil || out.Catalogs[j.Command.VM.ID] != nil || out.Failed[j.Command.VM.ID] != nil {
			continue
		}
		if catalog, named, err := snapshotCatalog(js, j.Command.VM.ID); err != nil {
			out.Failed[j.Command.VM.ID] = err
		} else {
			out.Catalogs[j.Command.VM.ID] = catalog
			maps.Copy(out.Renamed, named)
		}
	}
	return out
}

func snapshotCatalog(js []managedJournal, vmID string) ([]protocol.ClusterVMSnapshot, map[string]bool, error) {
	catalog, renamed := []protocol.ClusterVMSnapshot{}, map[string]bool{}
	for _, id := range retainedSnapshotIDs(js, vmID) {
		i := slices.IndexFunc(js, func(j managedJournal) bool { return j.Command.Kind == "snapshot-create" && j.Command.OperationID == id })
		if js[i].RecoveryReservation == nil || js[i].Snapshot == nil {
			return nil, nil, errors.New("snapshot " + id + " has no reservation in its journal")
		}
		descriptor, err := managedSnapshotDescriptor(js[i].Command, *js[i].RecoveryReservation, *js[i].Snapshot)
		if err != nil {
			return nil, nil, err
		}
		if r := js[i].SnapshotRename; r != nil {
			descriptor.Name, descriptor.Description, renamed[id] = r.Name, r.Description, true
		}
		catalog = append(catalog, descriptor)
	}
	return catalog, renamed, nil
}

// RenameSnapshot records a new name and description for a point vmID retains, on the point's
// journal entry. It refuses while the VM has an unresolved snapshot or restore, whose journals
// may bind that entry, or when ctx's admission fence fails; the caller checks the name against
// the VM's catalogue.
func (e *ManagedEngine) RenameSnapshot(ctx context.Context, vmID string, req protocol.VMSnapshotRequest) error {
	if req.ValidFor("snapshot-metadata") != nil {
		return errors.New("invalid snapshot metadata update")
	}
	vmLock, err := managedSnapshotOperationLock(ctx, e.stateDir, vmID)
	if err != nil {
		return err
	}
	defer managedSnapshotUnlock(vmLock)
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	js, err := e.journals()
	if err != nil {
		return err
	}
	if err := recoveryVMReservationRefusal(js, vmID, ""); err != nil {
		return err
	}
	if err := admissionFenced(ctx); err != nil {
		return err
	}
	if !slices.Contains(retainedSnapshotIDs(js, vmID), req.SnapshotID) {
		return errors.New("snapshot " + req.SnapshotID + " is not retained for this VM")
	}
	i := slices.IndexFunc(js, func(j managedJournal) bool {
		return j.Command.Kind == "snapshot-create" && j.Command.OperationID == req.SnapshotID
	})
	js[i].SnapshotRename = &protocol.VMSnapshotRequest{SnapshotID: req.SnapshotID, Name: req.Name, Description: req.Description}
	return e.save(js[i])
}

// retainedSnapshotDeleteRefusal protects the files captured points may still need. A VM delete
// does not ask it: the VM's points go with the VM (planDeleteSnapshots).
func retainedSnapshotDeleteRefusal(js []managedJournal, vmID string) error {
	if len(retainedSnapshotIDs(js, vmID)) != 0 {
		return errors.New("VM has retained snapshots")
	}
	return nil
}

// recoveryVMReservationRefusal is the lock-held VM-only gate used by managed
// commands and by native snapshot execution in this package.
func recoveryVMReservationRefusal(js []managedJournal, vmID, operationID string) error {
	return recoveryVMReservationRefusalShared(sharedJournalsOf(js), vmID, operationID)
}

func recoveryVMReservationRefusalShared(js []*managedJournal, vmID, operationID string) error {
	if vmID == "" {
		return nil
	}
	for _, j := range js {
		if (j.Command.Kind == "snapshot-create" || j.Command.Kind == "snapshot-revert" || j.Command.Kind == "snapshot-delete") && !j.RecoverySettled && j.Command.VM != nil && vmID == j.Command.VM.ID && operationID != j.Command.OperationID {
			return errors.New("an earlier snapshot task for this VM is unfinished; retry it first")
		}
		reservation := j.RecoveryReservation
		if reservation != nil && !j.RecoverySettled && operationID != reservation.OperationID && vmID == reservation.VMID {
			return errors.New("an earlier snapshot task for this VM is waiting on the cluster master; retry it first")
		}
	}
	return nil
}

func storageRecoveryReservationRefusal(js []managedJournal, storageID string) error {
	return storageRecoveryReservationRefusalShared(sharedJournalsOf(js), storageID)
}

func storageRecoveryReservationRefusalShared(js []*managedJournal, storageID string) error {
	if storageID == "" {
		return nil
	}
	for _, j := range js {
		if (j.Command.Kind != "snapshot-create" && j.Command.Kind != "snapshot-revert" && j.Command.Kind != "snapshot-delete") || j.RecoverySettled || j.Command.VM == nil {
			continue
		}
		if slices.ContainsFunc(j.Command.VM.Disks, func(d protocol.VMDisk) bool { return d.StorageID == storageID }) {
			return errors.New("a VM on this storage has an unfinished snapshot task; retry it first")
		}
	}
	return nil
}

type zfsRegistrationRetryContextKey struct{}

// WithZFSProvisionRegistrationRetry authorizes one retry of a failed local ZFS
// registration. Callers may use it only after ZFSProvisioner.Provision returned
// succeeded for the same operation, which re-reads the tagged pool/dataset and
// GUIDs. Ordinary storage reconciliation must never infer that proof from a
// registration request alone.
func WithZFSProvisionRegistrationRetry(ctx context.Context) context.Context {
	return context.WithValue(ctx, zfsRegistrationRetryContextKey{}, true)
}

func zfsRegistrationRetryAllowed(ctx context.Context) bool {
	allowed, _ := ctx.Value(zfsRegistrationRetryContextKey{}).(bool)
	return allowed
}

func (e *ManagedEngine) retryFailedStorageRegistration(ctx context.Context, j managedJournal, js []managedJournal, fetch func(context.Context, string) (io.ReadCloser, error)) (protocol.Result, error) {
	j.Result = protocol.Result{OperationID: j.Command.OperationID, Status: "pending", ObservedAt: time.Now().UTC()}
	j.Stage = "validating"
	if err := e.save(j); err != nil {
		return j.Result, err
	}
	err := e.apply(ctx, &j, js, fetch)
	j.Result.ObservedAt = time.Now().UTC()
	if err == nil {
		j.Result.Status, j.Result.Error = "succeeded", ""
	} else {
		j.Result.Status, j.Result.Error = "failed", err.Error()
		if errors.Is(err, ErrStorageRollbackUncertain) || j.Stage == "attaching" {
			j.Result.Status = "needs_attention"
		}
	}
	return j.Result, e.save(j)
}

// AppliedStorage lists the durable storage registrations this host has applied.
// It is deliberately a journal projection only: unlike Applied, it does not
// promote interrupted VM or media work, inspect credentials, or query libvirt.
// Callers which need those observations must continue to use Applied.
func (e *ManagedEngine) AppliedStorage() ([]protocol.StorageRegistration, []protocol.Check) {
	js, bad := e.readableShared()
	return appliedStorageProjectionShared(js, bad)
}

// ErrManagedJournalIncomplete reports that this host's journal could not be read whole:
// an entry is unparseable or the retained-entry cap truncated the listing. A projection built
// from it is a subset of what this host actually holds, so a peer must never read absence from
// it as removal. The text is fixed and names no file, so it is safe to return over the wire.
var ErrManagedJournalIncomplete = errors.New("managed journal is incomplete")

// AppliedNetworks lists succeeded network registrations from the journal without
// promoting interrupted work or querying libvirt. Peer cluster list handlers use this, and a
// member deletes what an authoritative list omits, so an incomplete journal is an error here
// rather than a short list: the host's own inventory report keeps using Applied, which
// surfaces the same condition as the managed-journal check instead of failing.
func (e *ManagedEngine) AppliedNetworks() ([]protocol.NetworkRegistration, error) {
	js, bad := e.readableShared()
	if len(bad) != 0 {
		return nil, ErrManagedJournalIncomplete
	}
	out := appliedNetworkProjectionShared(js)
	for i := range out {
		out[i].MemberAccess = nil
	}
	return out, nil
}

// NetworkRemoved reports whether this host durably removed the network, which is permanent:
// Execute reserves the resource ID for good, so the same ID can never be registered again here.
func (e *ManagedEngine) NetworkRemoved(id string) (bool, error) {
	js, bad := e.readableShared()
	if len(bad) != 0 {
		return false, ErrManagedJournalIncomplete
	}
	_, ok := networkTombstonesShared(js)[id]
	return ok, nil
}

func lifecycleResource(c protocol.Command) (string, string, uint64, bool) {
	if v := c.ResourceLifecycle; v != nil && v.Action == "remove" {
		return v.Resource, v.ResourceID, v.ExpectedGeneration, true
	}
	if v := c.StorageLifecycle; v != nil && v.Action == "detach" {
		return "storage", v.RepositoryID, v.ExpectedGeneration, true
	}
	return "", "", 0, false
}

func cleanupResource(c protocol.Command) (resource, id, clusterID, hostID string, generation uint64, ok bool) {
	if c.Network != nil {
		return "network", c.Network.ID, c.Network.ClusterID, c.Network.HostID, protocol.NetworkGeneration(*c.Network), true
	}
	if c.Storage != nil {
		return "storage", c.Storage.ID, c.Storage.ClusterID, c.Storage.HostID, c.Storage.Generation, true
	}
	return "", "", "", "", 0, false
}

// eligibleEjectCleanup intentionally decides from generations and explicit provenance,
// never journal filenames or operation IDs. Any later unmarked removal is authoritative.
func eligibleEjectCleanup(js []managedJournal, c protocol.Command, clusterID, hostID string, membershipGeneration uint64) (managedJournal, error) {
	resource, id, commandCluster, commandHost, generation, ok := cleanupResource(c)
	if !ok || resource == "" || id == "" || commandCluster != clusterID || commandHost != hostID {
		return managedJournal{}, errors.New("eject cleanup reapply does not match this resource")
	}
	var found *managedJournal
	for i := range js {
		j := &js[i]
		kind, removedID, removedGeneration, removed := lifecycleResource(j.Command)
		if !removed || j.Result.Status != "succeeded" || kind != resource || removedID != id {
			continue
		}
		if j.EjectCleanup == nil || j.EjectCleanup.ClusterID != clusterID || j.EjectCleanup.HostID != hostID || j.EjectCleanup.Resource != resource || j.EjectCleanup.ResourceID != id {
			continue
		}
		// Eject cleanup is member-local. The master retained this resource at the
		// removal's expected generation, so rejoin normally reapplies that same
		// generation; only an older desired revision is stale.
		if membershipGeneration <= j.EjectCleanup.MembershipGeneration || generation < removedGeneration {
			continue
		}
		// A member can be ejected and rejoined more than once without the master
		// changing this resource's generation. Membership generation is therefore
		// the durable cleanup sequence; resource generation only breaks a tie.
		if found == nil || j.EjectCleanup.MembershipGeneration > found.EjectCleanup.MembershipGeneration ||
			(j.EjectCleanup.MembershipGeneration == found.EjectCleanup.MembershipGeneration && removedGeneration > lifecycleGeneration(found.Command)) {
			copy := *j
			found = &copy
			continue
		}
		if j.EjectCleanup.MembershipGeneration == found.EjectCleanup.MembershipGeneration && removedGeneration == lifecycleGeneration(found.Command) && j.Command.OperationID != found.Command.OperationID {
			return managedJournal{}, errors.New("eject cleanup provenance is ambiguous")
		}
	}
	if found == nil {
		return managedJournal{}, errors.New("eject cleanup reapply has stale membership or resource generation")
	}
	if ejectCleanupConsumed(js, found) {
		return managedJournal{}, errors.New("eject cleanup reapply was already consumed")
	}
	// A deliberate removal with at least the cleanup's generation is later in the only
	// durable resource sequence available. Equal generations are ambiguous and fail closed.
	base := lifecycleGeneration(found.Command)
	for _, j := range js {
		kind, removedID, removedGeneration, removed := lifecycleResource(j.Command)
		if removed && j.Result.Status == "succeeded" && kind == resource && removedID == id && j.EjectCleanup == nil && removedGeneration >= base {
			return managedJournal{}, errors.New("resource has a deliberate removal after eject cleanup")
		}
	}
	return *found, nil
}

func lifecycleGeneration(c protocol.Command) uint64 {
	_, _, generation, _ := lifecycleResource(c)
	return generation
}

// appliedNetworkProjection lists the networks this host still holds, in journal order, with
// renames applied, followed by a tombstone row for each network it removed.
func appliedNetworkProjection(js []managedJournal) []protocol.NetworkRegistration {
	return appliedNetworkProjectionShared(sharedJournalsOf(js))
}

func appliedNetworkProjectionShared(js []*managedJournal) []protocol.NetworkRegistration {
	live, removed := networkProjectionShared(js), networkTombstonesShared(js)
	out, seen := make([]protocol.NetworkRegistration, 0, len(live)+len(removed)), map[string]bool{}
	for _, j := range js {
		if j.Result.Status != "succeeded" || j.Command.Kind != "network-register" || j.Command.Network == nil {
			continue
		}
		n, ok := live[j.Command.Network.ID]
		if !ok || seen[n.ID] {
			continue
		}
		seen[n.ID] = true
		out = append(out, cloneNetworkRegistration(n))
	}
	for _, id := range slices.Sorted(maps.Keys(removed)) {
		out = append(out, removed[id])
	}
	return out
}

// EnsureAppliedNetwork observes a network this host has already journalled and, for a VLAN
// guest bridge removed out of band, re-applies the unchanged registration. Execute cannot:
// it reserves the network's resource ID permanently, so cluster converge would otherwise
// report a journal match as success forever without ever observing the bridge.
func (e *ManagedEngine) EnsureAppliedNetwork(ctx context.Context, id string) error {
	js, err := e.journals()
	if err != nil {
		return err
	}
	n, err := managedNetwork(js, id)
	if err != nil {
		return err
	}
	if err = verifyNetwork(ctx, n); err == nil || n.Kind != "vlan" {
		return err
	}
	// Rebuilding rewrites host network configuration, so it takes the lock Execute holds.
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	return ensureGuestBridge(ctx, n, e.networkDir)
}

func appliedStorageProjection(js []managedJournal, bad []string) ([]protocol.StorageRegistration, []protocol.Check) {
	return appliedStorageProjectionShared(sharedJournalsOf(js), bad)
}

func appliedStorageProjectionShared(js []*managedJournal, bad []string) ([]protocol.StorageRegistration, []protocol.Check) {
	live, tombstones := storageProjectionShared(js), storageTombstonesShared(js)
	storage := make([]protocol.StorageRegistration, 0, len(live)+len(tombstones))
	for _, s := range live {
		s.OperationID, s.Status, s.Error = "", "", ""
		storage = append(storage, cloneStorageRegistration(s))
	}
	for id, s := range tombstones {
		// A repository registered again after its detach is live, not removed.
		if _, registered := live[id]; !registered {
			storage = append(storage, s)
		}
	}
	journal := managedJournalCheck(bad, time.Now().UTC())
	return storage, []protocol.Check{journal}
}

func managedJournalCheck(bad []string, observedAt time.Time) protocol.Check {
	journal := protocol.Check{Name: "managed-journal", Status: "healthy", ObservedAt: observedAt}
	if len(bad) > 0 {
		journal.Status, journal.Error = "failed", "Core skipped unreadable task records: "+strings.Join(bad, "; ")
	} else {
		journal.LastSuccess = &observedAt
	}
	return journal
}
func managedResourceID(c protocol.Command) string {
	switch c.Kind {
	case "bond-create":
		return "bond:" + c.Bond.Bond.ID
	case "bond-update", "bond-remove":
		return "bond-operation:" + c.Bond.Bond.ID + ":" + c.OperationID
	case "bond-local-create", "bond-local-update", "bond-local-remove", "bond-local-rehome":
		return "bond-local:" + c.Bond.Bond.ID + ":" + c.OperationID
	case "bond-adopt":
		return "bond-adopt:" + c.Bond.Bond.ID + ":" + c.OperationID
	case "storage-register":
		if c.Storage.ID == "" {
			return "storage-op:" + c.OperationID
		}
		return "storage:" + c.Storage.ID
	case "storage-update", "storage-recheck", "storage-detach":
		return "storage-lifecycle:" + c.StorageLifecycle.RepositoryID + ":" + c.OperationID
	case "storage-credential-retire":
		return "storage-credential-retire:" + c.CredentialRetire.Receipt + ":" + c.OperationID
	case "network-remove", "network-update", "network-map", "media-remove":
		// A lifecycle change cannot reuse the permanent network:/media: reservation the
		// registration holds, so each one gets its own slot.
		return c.ResourceLifecycle.Resource + "-lifecycle:" + c.ResourceLifecycle.ResourceID + ":" + c.OperationID
	case "network-register":
		return "network:" + c.Network.ID
	case "iso-import":
		return "media:" + c.Media.ID
	case "vm-create":
		return "vm:" + c.VM.ID
	case "snapshot-create":
		return "snapshot:" + c.OperationID
	case "snapshot-revert":
		return "snapshot-revert:" + c.OperationID
	case "snapshot-delete":
		return "snapshot-delete:" + c.OperationID
	case "vm-update":
		return fmt.Sprintf("vm-update:%s:%d", c.VM.ID, c.VM.Revision)
	case "vm-power":
		return "power:" + c.OperationID
	case "vm-delete":
		return "vm-delete:" + c.OperationID
	case "vm-media":
		return "vm-media:" + c.OperationID
	case "vm-disk-detach", "vm-disk-migrate":
		return c.Kind + ":" + c.OperationID
	case "vm-disk-attach":
		return "vm-disk-attach:" + c.OperationID
	case "vm-release-retained":
		return "vm-release-retained:" + c.OperationID
	}
	return ""
}

var managedSource = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)

func validateManaged(c protocol.Command) error {
	return validateManagedCommand(c, false, false, false)
}

func validateManagedCommand(c protocol.Command, failedInitialization, allowCreateRevision, allowEmptyBridges bool) error {
	if !identifier.MatchString(c.OperationID) {
		return errors.New("invalid operation ID")
	}
	count := 0
	for _, present := range []bool{c.Storage != nil, c.Network != nil, c.Media != nil, c.VM != nil, c.Snapshot != nil, c.Power != nil, c.Delete != nil, c.VMMedia != nil, c.DiskDetach != nil, c.DiskAttach != nil, c.ReleaseRetained != nil, c.StorageLifecycle != nil, c.ResourceLifecycle != nil, c.CredentialRetire != nil, c.ZFSProvision != nil, c.Bond != nil} {
		if present {
			count++
		}
	}
	expectedPayloads := 1
	if c.Kind == "snapshot-create" || c.Kind == "snapshot-revert" || c.Kind == "snapshot-delete" {
		expectedPayloads = 2
	}
	if c.Kind == "vm-update" && (c.DiskDetach != nil || c.DiskAttach != nil) {
		expectedPayloads = 2
	}
	if count != expectedPayloads {
		return errors.New("command payload count does not match command kind")
	}
	var id, cluster, host string
	switch c.Kind {
	case "bond-create", "bond-update", "bond-remove", "bond-local-create", "bond-local-update", "bond-local-remove", "bond-local-rehome", "bond-adopt":
		if c.Bond == nil || c.Bond.Valid() != nil || c.Bond.OperationID != c.OperationID || (c.Kind == "bond-local-remove" || c.Kind == "bond-remove") && c.Bond.Action != "remove" || (c.Kind == "bond-update" || c.Kind == "bond-local-update") && c.Bond.Action != "update" || c.Kind == "bond-local-rehome" && c.Bond.Action != "create" && c.Bond.Action != "update" || c.Kind != "bond-local-remove" && c.Kind != "bond-remove" && c.Kind != "bond-update" && c.Kind != "bond-local-update" && c.Kind != "bond-local-rehome" && c.Kind != "bond-adopt" && c.Bond.Action != "create" {
			return errors.New("invalid bond command")
		}
		id, cluster, host = c.Bond.Bond.ID, c.Bond.Bond.ClusterID, c.Bond.HostID
	case "storage-zfs-provision":
		if c.ZFSProvision == nil {
			return errors.New("ZFS provision payload required")
		}
		if err := protocol.ValidateZFSProvision(*c.ZFSProvision); err != nil {
			return err
		}
		id, cluster = c.OperationID, c.ZFSProvision.ClusterID
	case "storage-register":
		if c.Storage == nil {
			return errors.New("storage payload required")
		}
		s := c.Storage
		id, cluster, host = s.ID, s.ClusterID, s.HostID
		var err error
		if failedInitialization && c.StorageInitialization != nil {
			err = c.StorageInitialization.ValidRecordedFailure(*s)
		} else {
			err = protocol.ValidateStorageRegistrationRequest(*s, c.StorageInitialization, c.StorageImport)
		}
		if err != nil {
			return err
		}
	case "storage-update", "storage-recheck", "storage-detach":
		if c.StorageLifecycle == nil || c.StorageLifecycle.Action != strings.TrimPrefix(c.Kind, "storage-") {
			return errors.New("storage lifecycle payload does not match command")
		}
		if err := protocol.ValidateStorageLifecycle(*c.StorageLifecycle); err != nil {
			return err
		}
		id, cluster, host = c.StorageLifecycle.RepositoryID, c.StorageLifecycle.ClusterID, c.StorageLifecycle.HostID
	case "network-remove", "network-update", "network-map", "media-remove":
		if c.ResourceLifecycle == nil || c.Kind != c.ResourceLifecycle.Resource+"-"+c.ResourceLifecycle.Action {
			return errors.New("resource lifecycle payload does not match command")
		}
		validate := protocol.ValidateResourceLifecycle
		if allowEmptyBridges {
			validate = protocol.ValidateResourceLifecycleRecord
		}
		if err := validate(*c.ResourceLifecycle); err != nil {
			return err
		}
		id, cluster, host = c.ResourceLifecycle.ResourceID, c.ResourceLifecycle.ClusterID, c.ResourceLifecycle.HostID
	case "storage-credential-retire":
		if c.CredentialRetire == nil {
			return errors.New("storage credential retirement payload required")
		}
		if err := protocol.ValidateStorageCredentialRetire(*c.CredentialRetire); err != nil {
			return err
		}
		id, cluster, host = c.CredentialRetire.Receipt, c.CredentialRetire.ClusterID, c.CredentialRetire.HostID
	case "network-register":
		if c.Network == nil {
			return errors.New("network payload required")
		}
		n := c.Network
		id, cluster, host = n.ID, n.ClusterID, n.HostID
		if n.Kind != "private" && n.Private != nil {
			return errors.New("private configuration requires a private network")
		}
		if n.Kind != "shared" && n.Bridges != nil {
			return errors.New("host bridges require a shared network")
		}
		if err := validateRegistrationUplinks(*n); err != nil {
			return err
		}
		if n.Kind == "shared" {
			if !allowEmptyBridges && len(n.Bridges) == 0 {
				return protocol.ValidateHostBridges(n.Bridges)
			}
			if err := protocol.ValidateSharedNetwork(*n); err != nil {
				return err
			}
		} else if n.Kind == "vlan" {
			if err := protocol.ValidateVLAN(*n); err != nil {
				return err
			}
		} else if n.Kind == "private" {
			if n.Private == nil || n.Uplink != "" || n.VLAN != 0 || n.MTU != 0 {
				return errors.New("invalid private network")
			}
			bridge, _ := PrivateNetworkDevices(n.ID)
			if n.Source != bridge {
				return errors.New("invalid private network bridge")
			}
			if err := protocol.ValidatePrivateNetwork(*n.Private); err != nil {
				return err
			}
		} else if (n.Kind != "bridge" && n.Kind != "network") || !managedSource.MatchString(n.Source) || n.VLAN != 0 || n.MTU != 0 || (n.Uplink != "" && (n.Kind != "bridge" || !protocol.ValidUplink(n.Uplink))) {
			return errors.New("select an existing bridge or libvirt network")
		}
	case "iso-import":
		if c.Media == nil {
			return errors.New("media payload required")
		}
		m := c.Media
		id, cluster, host = m.ID, m.ClusterID, m.HostID
		if m.File != "" && !protocol.ValidISOFile(m.File) && !protocol.ValidISORelPath(m.File) {
			return errors.New("invalid ISO file name")
		}
		if m.URL != "" {
			if err := protocol.ValidateISOURL(m.URL); err != nil {
				return err
			}
			if !identifier.MatchString(m.StorageID) || m.SizeBytes != 0 || m.SHA256 != "" {
				return errors.New("URL ISO requires storage and host-computed size and SHA-256")
			}
			break
		}
		h, err := hex.DecodeString(m.SHA256)
		if !identifier.MatchString(m.StorageID) || m.SizeBytes < 32774 || err != nil || len(h) != 32 || strings.ToLower(m.SHA256) != m.SHA256 {
			return errors.New("invalid ISO storage, size or SHA-256")
		}
	case "vm-create", "vm-update", "snapshot-create", "snapshot-revert", "snapshot-delete":
		if c.VM == nil {
			return errors.New("VM payload required")
		}
		if c.Kind == "snapshot-create" && (c.Snapshot == nil || validateManagedSnapshotRequest(c) != nil) {
			return errors.New("snapshot request payload required")
		}
		if c.Kind == "snapshot-revert" && validateManagedSnapshotRevertRequest(c) != nil {
			return errors.New("snapshot revert request payload required")
		}
		if c.Kind == "snapshot-delete" && validateManagedSnapshotDeleteRequest(c) != nil {
			return errors.New("snapshot delete request payload required")
		}
		if c.Kind != "snapshot-create" && c.Kind != "snapshot-revert" && c.Kind != "snapshot-delete" && c.Snapshot != nil {
			return errors.New("unexpected snapshot request payload")
		}
		if c.Kind != "vm-update" && (c.DiskDetach != nil || c.DiskAttach != nil) {
			return errors.New("unexpected disk detach or attach payload")
		}
		v := c.VM
		if c.DiskDetach != nil {
			if err := c.DiskDetach.Valid(); err != nil {
				return err
			}
			if c.DiskDetach.VMID != v.ID || c.DiskDetach.ClusterID != v.ClusterID || c.DiskDetach.HostID != v.HostID {
				return errors.New("disk detach payload does not match VM update target")
			}
			if dst := c.DiskDetach.DestinationStorageID; dst != "" {
				if !identifier.MatchString(dst) || !slices.ContainsFunc(v.Disks, func(d protocol.VMDisk) bool { return d.Name == c.DiskDetach.DiskName && d.StorageID == dst }) {
					return errors.New("disk migration destination does not match VM update")
				}
			} else if slices.ContainsFunc(v.Disks, func(d protocol.VMDisk) bool { return d.Name == c.DiskDetach.DiskName }) {
				return errors.New("detached disk must not remain in the updated VM definition")
			}
		}
		if c.DiskAttach != nil {
			if err := c.DiskAttach.Valid(); err != nil {
				return err
			}
			if c.DiskAttach.VMID != v.ID || c.DiskAttach.ClusterID != v.ClusterID || c.DiskAttach.HostID != v.HostID || !identifier.MatchString(c.DiskAttach.StorageID) {
				return errors.New("disk attach payload does not match VM update target")
			}
			if !slices.ContainsFunc(v.Disks, func(d protocol.VMDisk) bool {
				return d.Name == c.DiskAttach.Name && d.StorageID == c.DiskAttach.StorageID && d.Bus == c.DiskAttach.Bus && d.BootOrder == c.DiskAttach.BootOrder
			}) {
				return errors.New("attached disk must match the updated VM definition")
			}
		}
		id, cluster, host = v.ID, v.ClusterID, v.HostID
		if !uuidPattern.MatchString(id) || v.CPU.Count > 64 || v.Memory.SizeMiB > 262144 {
			return errors.New("invalid VM identity, vCPU count or memory")
		}
		// Creation starts at revision 0; a succeeded vm-create journal may advance Revision after recordVMMedia.
		if (c.Kind == "vm-create" && (v.Revision < 0 || (!allowCreateRevision && v.Revision != 0))) || (c.Kind == "vm-update" && (v.Revision < 1 || v.StartAfterCreate)) {
			return errors.New("invalid VM definition revision")
		}
		// Shape and bounds come from the specification both sides enforce; only host-side
		// reference syntax is checked here.
		if err := protocol.ValidateVMSpec(*v); err != nil {
			return err
		}
		for _, d := range v.Disks {
			if !identifier.MatchString(d.StorageID) {
				return errors.New("invalid disk storage reference")
			}
		}
		for _, n := range v.NICs {
			if !identifier.MatchString(n.NetworkID) {
				return errors.New("invalid network reference")
			}
		}
		if v.MediaID != "" && !identifier.MatchString(v.MediaID) {
			return errors.New("invalid install media reference")
		}
		if v.DriversMediaID != "" && !identifier.MatchString(v.DriversMediaID) {
			return errors.New("invalid driver disc reference")
		}
	case "vm-power":
		if c.Power == nil {
			return errors.New("power payload required")
		}
		p := c.Power
		id, cluster, host = p.VMID, p.ClusterID, p.HostID
		if !uuidPattern.MatchString(p.VMID) || !protocol.ValidPowerAction(p.Action) {
			return errors.New("invalid VM identity or power action")
		}
		if p.AfterOperationID != "" && (!identifier.MatchString(p.AfterOperationID) || p.AfterOperationID == c.OperationID) {
			return errors.New("invalid predecessor operation ID")
		}
	case "vm-delete":
		if c.Delete == nil {
			return errors.New("delete payload required")
		}
		d := c.Delete
		id, cluster, host = d.VMID, d.ClusterID, d.HostID
		if !uuidPattern.MatchString(d.VMID) {
			return errors.New("invalid VM identity")
		}
		if d.SnapshotCount < 0 || d.SnapshotCount > 32 {
			return errors.New("invalid confirmed snapshot count")
		}
	case "vm-media":
		if c.VMMedia == nil {
			return errors.New("media-change payload required")
		}
		m := c.VMMedia
		id, cluster, host = m.VMID, m.ClusterID, m.HostID
		if !uuidPattern.MatchString(m.VMID) || !protocol.ValidMediaAction(m.Action) {
			return errors.New("invalid VM identity or media action")
		}
		if !protocol.ValidMediaDrive(m.Drive) {
			return errors.New("invalid CD drive")
		}
		if m.Action == "insert" && !identifier.MatchString(m.MediaID) {
			return errors.New("insert requires a media identity")
		}
		if m.Action == "eject" && m.MediaID != "" {
			return errors.New("eject must not name media")
		}
	case "vm-disk-detach", "vm-disk-migrate":
		if c.DiskDetach == nil {
			return errors.New("disk detach payload required")
		}
		if err := c.DiskDetach.Valid(); err != nil {
			return err
		}
		dst := c.DiskDetach.DestinationStorageID
		if (c.Kind == "vm-disk-migrate") != (dst != "") || dst != "" && !identifier.MatchString(dst) {
			return errors.New("invalid destination for disk operation")
		}
		if !uuidPattern.MatchString(c.DiskDetach.VMID) {
			return errors.New("invalid VM identity")
		}
		id, cluster, host = c.DiskDetach.VMID, c.DiskDetach.ClusterID, c.DiskDetach.HostID
	case "vm-disk-attach":
		if c.DiskAttach == nil {
			return errors.New("disk attach payload required")
		}
		if err := c.DiskAttach.Valid(); err != nil {
			return err
		}
		if !uuidPattern.MatchString(c.DiskAttach.VMID) || !identifier.MatchString(c.DiskAttach.StorageID) {
			return errors.New("invalid VM or storage identity")
		}
		id, cluster, host = c.DiskAttach.VMID, c.DiskAttach.ClusterID, c.DiskAttach.HostID
	case "vm-release-retained":
		if c.ReleaseRetained == nil || c.ReleaseRetained.Valid() != nil || !uuidPattern.MatchString(c.ReleaseRetained.VMID) {
			return errors.New("invalid VM identity or release confirmation")
		}
		id, cluster, host = c.ReleaseRetained.VMID, c.ReleaseRetained.ClusterID, c.ReleaseRetained.HostID
	default:
		return errors.New("unsupported managed command")
	}
	if ((c.Kind != "storage-register" || id != "") && !identifier.MatchString(id)) || !identifier.MatchString(cluster) || (c.Kind != "storage-zfs-provision" && !identifier.MatchString(host)) {
		return errors.New("invalid resource scope")
	}
	return nil
}

// ValidateManagedCommand applies the complete no-side-effect managed-command
// validation used by Execute. Admission code uses it before reserving a remote
// cluster transition, so invalid resource references cannot leave a master-owned
// pending update without a native journal from which to reconcile it.
func ValidateManagedCommand(c protocol.Command) error {
	return validateManaged(c)
}

// Privileged writes must never traverse a directory replaceable by an ordinary user.
// Require ordinary execute permission so QEMU can traverse without special ACLs.
func managedStoragePermissions(uid uint32, mode os.FileMode) bool {
	return uid == 0 && mode.Perm()&0022 == 0 && mode.Perm()&0001 != 0
}

var trustedManagedPathFn = checkTrustedManagedPath

func trustedManagedPath(path string) error {
	return trustedManagedPathFn(path)
}

func checkTrustedManagedPath(path string) error {
	for p := path; ; p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || !ok || !managedStoragePermissions(st.Uid, info.Mode()) {
			return errors.New("storage ancestors must be root-owned directories, executable by others for QEMU, without group or other write access")
		}
		if p == "/" {
			return nil
		}
	}
}
func localStorage(path string) error {
	if err := trustedManagedPath(path); err != nil {
		return err
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil || real != path {
		return errors.New("storage is unavailable or uses symlinks")
	}
	info, err := os.Stat(path)
	if err != nil || !info.IsDir() {
		return errors.New("storage must be an existing directory")
	}
	var stat syscall.Statfs_t
	if err = syscall.Statfs(path, &stat); err != nil {
		return err
	}
	switch uint64(stat.Type) {
	case 0xef53, 0x58465342, 0x9123683e:
	default:
		return errors.New("storage must use local ext4, XFS or Btrfs")
	}
	return nil
}

// managedStorageReady is the sole path from a durable repository record to a
// writable directory.  In particular, remote storage may not silently fall
// back to an empty mountpoint after a mount/session is lost.
func managedStorageReady(ctx context.Context, s protocol.StorageRegistration, required uint64) (storageAccess, error) {
	a, err := storageInspect(ctx, s)
	if err != nil {
		return storageAccess{}, err
	}
	if a.ReadOnly {
		return storageAccess{}, errors.New("storage is read-only")
	}
	if a.Path == "" || (s.Path != "" && filepath.Clean(a.Path) != s.Path) {
		return storageAccess{}, errors.New("the storage mounted at this path is not the registered one")
	}
	if err = storageVerify(ctx, s, a); err != nil {
		return storageAccess{}, err
	}
	if a.Available < required {
		return storageAccess{}, storageRoomRefusal(s, a.Available, required)
	}
	return a, nil
}

// storageRoomRefusal names the storage, this host and both sizes.
func storageRoomRefusal(s protocol.StorageRegistration, available, required uint64) error {
	host, _ := os.Hostname()
	return fmt.Errorf("%s on %s has %.1f GiB free; this needs %.1f GiB", cmp.Or(s.Name, s.ID), cmp.Or(host, "this host"),
		float64(available)/(1<<30), float64(required)/(1<<30))
}

// ValidateStorageFilesAccess rechecks the registered backing without mounting it.
func ValidateStorageFilesAccess(ctx context.Context, s protocol.StorageRegistration) (string, error) {
	return validateStorageFilesAccessFn(ctx, s)
}

func validateStorageFilesAccess(ctx context.Context, s protocol.StorageRegistration) (string, error) {
	if s.StorageKind() == protocol.StorageKindISCSI {
		return "", errors.New("block storage has no browsable filesystem")
	}
	if s.StorageKind() == protocol.StorageKindLocal {
		if err := verifyLocalFilesIdentity(s); err != nil {
			return "", err
		}
	}
	access, err := managedStorageReady(ctx, s, 0)
	if err != nil {
		return "", err
	}
	if s.StorageKind() == protocol.StorageKindLocal {
		if err := verifyLocalFilesIdentity(s); err != nil {
			return "", err
		}
	}
	if _, err := snapshotStorageIdentityDigest(s, access); err != nil {
		return "", err
	}
	return access.Path, nil
}

// Test hooks keep admission/rollback coverage free of a full native prepare. Production
// keeps the real prepare and readiness helpers.
var (
	storagePrepareAtFn           = storagePrepareAt
	managedStorageReadyFn        = managedStorageReady
	validateStorageFilesAccessFn = validateStorageFilesAccess
)

// KVMDeviceForTests replaces the KVM device that capacity checks open, for tests on a host without one.
func KVMDeviceForTests(path string) func() {
	previous := managedKVMDevice
	managedKVMDevice = path
	return func() { managedKVMDevice = previous }
}

// ManagedStorageReadyForTests stubs repository readiness for tests that cannot create
// root-owned storage paths. Callers must restore via the returned function (typically t.Cleanup).
func ManagedStorageReadyForTests() func() {
	previous := managedStorageReadyFn
	previousTrust := trustedManagedPathFn
	trustedManagedPathFn = func(string) error { return nil }
	managedStorageReadyFn = func(_ context.Context, s protocol.StorageRegistration, _ uint64) (storageAccess, error) {
		path := s.Path
		if path == "" {
			path = filepath.Join(storageMountRoot, s.ID)
		}
		return storageAccess{Path: path, Available: 1 << 40}, nil
	}
	return func() {
		managedStorageReadyFn = previous
		trustedManagedPathFn = previousTrust
	}
}

// StoragePrepareForTests stubs the native mount or login and readiness of a repository with
// observe, which returns its path and observed identity. Callers must restore via the returned
// function (typically t.Cleanup).
func StoragePrepareForTests(observe func(protocol.StorageRegistration) (string, protocol.StorageIdentity, error)) func() {
	previousPrepare, previousReady := storagePrepareAtFn, managedStorageReadyFn
	access := func(s protocol.StorageRegistration) (storageAccess, error) {
		path, observed, err := observe(s)
		return storageAccess{Path: path, Observed: observed, Health: "healthy", Available: 1 << 40}, err
	}
	storagePrepareAtFn = func(_ context.Context, s protocol.StorageRegistration, _ string) (storageAccess, error) {
		return access(s)
	}
	managedStorageReadyFn = func(_ context.Context, s protocol.StorageRegistration, _ uint64) (storageAccess, error) {
		return access(s)
	}
	return func() { storagePrepareAtFn, managedStorageReadyFn = previousPrepare, previousReady }
}

// StorageFilesAccessForTests stubs repository filesystem validation for tests that
// cannot create root-owned ext4/XFS/Btrfs paths. Callers must restore via the returned
// function (typically t.Cleanup).
func StorageFilesAccessForTests() func() {
	previous := validateStorageFilesAccessFn
	validateStorageFilesAccessFn = func(_ context.Context, s protocol.StorageRegistration) (string, error) {
		if s.StorageKind() == protocol.StorageKindISCSI {
			return "", errors.New("block storage has no browsable filesystem")
		}
		return s.Path, nil
	}
	return func() { validateStorageFilesAccessFn = previous }
}

type expectedStorageIdentityContextKey struct{}
type clusterStorageExpectation struct {
	identity   protocol.StorageIdentity
	generation uint64
}

// WithExpectedStorageIdentity carries a trusted peer master's observation into the
// private storage transaction. It is not a Controller command field: public commands
// remain unable to supply Core-observed mount identities.
func WithExpectedStorageIdentity(ctx context.Context, identity protocol.StorageIdentity) context.Context {
	return WithClusterStorageExpectation(ctx, identity, 0)
}

// WithClusterStorageExpectation additionally carries a trusted master generation for a
// first member import. Public storage-register commands still start at generation one.
func WithClusterStorageExpectation(ctx context.Context, identity protocol.StorageIdentity, generation uint64) context.Context {
	return context.WithValue(ctx, expectedStorageIdentityContextKey{}, clusterStorageExpectation{identity: identity, generation: generation})
}

type clusterStorageAuthorityImportKey struct{}

func clusterStorageAuthorityImport(ctx context.Context) bool {
	allowed, _ := ctx.Value(clusterStorageAuthorityImportKey{}).(bool)
	return allowed
}

// ImportClusterSharedLVMStorage imports a signed authority's completed repository.
// It never initializes a LUN, preserves tombstones and newer local authority, and
// publishes a successful journal only after native identity and access are proven.
func (e *ManagedEngine) ImportClusterSharedLVMStorage(ctx context.Context, operationID string, storage protocol.StorageRegistration) error {
	if !protocol.IsSharedLVM(storage) || storage.Generation == 0 || storage.Identity.ISCSI == nil || storage.Identity.ISCSI.VolumeGroupUUID == "" {
		return errors.New("authority storage import requires a completed shared LVM repository")
	}
	if err := protocol.ValidateStoredStorageRegistration(storage, false); err != nil {
		return err
	}
	intent := storage
	intent.Path, intent.Identity, intent.Capabilities, intent.Access = "", protocol.StorageIdentity{}, protocol.StorageCapabilities{}, protocol.StorageAccess{}
	intent.MemberAccess = nil
	intent.Status, intent.Error, intent.OperationID = "", "", ""
	command := protocol.Command{OperationID: operationID, Kind: "storage-register", Storage: &intent}
	ctx = WithClusterStorageExpectation(ctx, storage.Identity, storage.Generation)
	ctx = context.WithValue(ctx, clusterStorageAuthorityImportKey{}, true)
	guard := func(_ context.Context, js []managedJournal) error {
		if _, removed := storageTombstones(js)[storage.ID]; removed {
			return errors.New("authority storage import cannot resurrect a local repository tombstone")
		}
		for _, journal := range js {
			if journal.Command.OperationID == operationID || (journal.Result.Status != "pending" && journal.Result.Status != "needs_attention") {
				continue
			}
			if (journal.Command.Storage != nil && journal.Command.Storage.ID == storage.ID) ||
				(journal.Command.StorageLifecycle != nil && journal.Command.StorageLifecycle.RepositoryID == storage.ID) {
				return errors.New("authority storage import has an unresolved local repository operation")
			}
		}
		if current, ok := storageProjection(js)[storage.ID]; ok {
			if current.ClusterID != storage.ClusterID || current.HostID != storage.HostID || current.Generation > storage.Generation ||
				!protocol.IsSharedLVM(current) || !reflect.DeepEqual(current.Source, storage.Source) ||
				!StorageIdentityMatchesExpected(storage.Identity, current.Identity) ||
				(current.Generation == storage.Generation && current.Name != storage.Name) {
				return errors.New("authority storage import conflicts with this host's repository identity or generation")
			}
		}
		return nil
	}
	result, err := e.execute(ctx, command, nil, nil, nil, guard)
	if err != nil {
		return err
	}
	if result.Status != "succeeded" {
		return errors.New(result.Error)
	}
	applied, checks := e.AppliedStorage()
	for _, check := range checks {
		if check.Status != "healthy" {
			return ErrManagedJournalIncomplete
		}
	}
	for _, current := range applied {
		if current.ID == storage.ID && !current.Tombstone && current.Generation == storage.Generation && current.Name == storage.Name &&
			reflect.DeepEqual(current.Source, storage.Source) && StorageIdentityMatchesExpected(storage.Identity, current.Identity) {
			// A replayed successful import is not proof that attachment stayed
			// healthy while this candidate waited to activate.
			access, err := managedStorageReadyFn(ctx, current, 0)
			if err != nil {
				return err
			}
			if access.ReadOnly || !StorageIdentityMatchesExpected(storage.Identity, access.Observed) {
				return errors.New("authority storage import native access or identity changed before activation")
			}
			return nil
		}
	}
	return errors.New("authority storage import has no matching durable repository")
}

// managedStoragePrepare is reserved for registration and configuration changes. Ordinary
// lifecycle reads must inspect an existing mount/session and never replay login or mount work.
// Native preparation is provisional until readiness and capacity succeed; otherwise Core
// tears the attachment down so a refused registration cannot leave sessions or mounts behind.
func (e *ManagedEngine) managedStoragePrepare(ctx context.Context, s protocol.StorageRegistration, required uint64) (storageAccess, error) {
	credentialRoot := filepath.Join(filepath.Dir(e.stateDir), credentialDirectory)
	prepared, err := storagePrepareAtFn(ctx, s, credentialRoot)
	if err != nil {
		return storageAccess{}, err
	}
	verified := s
	verified.Path, verified.Identity = prepared.Path, prepared.Observed
	if expectation, ok := ctx.Value(expectedStorageIdentityContextKey{}).(clusterStorageExpectation); ok && !StorageIdentityMatchesExpected(expectation.identity, prepared.Observed) {
		if cleanupErr := storageDetachAt(context.Background(), verified, credentialRoot); cleanupErr != nil {
			return storageAccess{}, errors.Join(errors.New("the storage this host prepared is not the one the cluster master sees"), fmt.Errorf("%w: clean up rejected storage preparation: %v", ErrStorageRollbackUncertain, cleanupErr))
		}
		return storageAccess{}, errors.New("the storage this host prepared is not the one the cluster master sees")
	}
	access, err := managedStorageReadyFn(ctx, verified, required)
	if err == nil {
		return access, nil
	}
	if cleanupErr := storageDetachAt(context.Background(), verified, credentialRoot); cleanupErr != nil {
		return storageAccess{}, errors.Join(err, fmt.Errorf("%w: clean up rejected storage preparation: %v", ErrStorageRollbackUncertain, cleanupErr))
	}
	return storageAccess{}, err
}

// StorageIdentityMatchesExpected compares Core observations using the durable backing
// identity. In particular, a marker-backed SMB share deliberately ignores CIFS's
// reconnect-varying filesystem diagnostic while requiring its stable marker.
func StorageIdentityMatchesExpected(expected, actual protocol.StorageIdentity) bool {
	return storageSameBacking(expected, actual)
}

// registerStorage keeps a successful native prepare provisional until post-prepare
// conflict checks and the writable probe succeed. Cleanup failures become uncertain.
func (e *ManagedEngine) registerStorage(ctx context.Context, j *managedJournal, js []managedJournal, c protocol.Command) (retErr error) {
	requested := *c.Storage
	if j.AppliedStorage != nil {
		requested.ID = j.AppliedStorage.ID
		if c.StorageInitialization != nil {
			requested.Source = j.AppliedStorage.Source // carries Core's journaled volume group
		}
	}
	prepareCtx := ctx
	if c.StorageInitialization != nil {
		defer func() {
			if retErr != nil && j.Stage == "initializing" && !errors.Is(retErr, ErrStorageRollbackUncertain) {
				retErr = fmt.Errorf("%w: the LUN may already be formatted; Core will not format it again: %v", ErrStorageRollbackUncertain, retErr)
			}
		}()
		// Once formatting may have started, a retry only inspects and mounts.
		if j.Stage != "initializing" {
			prepareCtx = context.WithValue(ctx, iscsiInitializeKey{}, iscsiInitialization{SizeBytes: c.StorageInitialization.ExpectedSizeBytes, Started: func() error {
				j.Stage = "initializing"
				return e.save(*j)
			}})
		}
	}
	if c.StorageImport != nil {
		prepareCtx = context.WithValue(ctx, iscsiImportKey{}, c.StorageImport.ExpectedSizeBytes)
	}
	if imp := c.StorageImport; imp != nil && imp.FilesystemUUID != "" {
		for _, old := range storageProjection(js) {
			if old.Identity.Local != nil && old.Identity.Local.FilesystemUUID == imp.FilesystemUUID {
				return errors.New("this filesystem is already registered on this host as " + old.Name)
			}
		}
		// Core mounts the filesystem at its own mount point, which a refused import removes again.
		requested.Path = remoteMountPath(requested)
		if err := localFilesystemImportable(ctx, js, imp.FilesystemUUID, requested.Path); err != nil {
			return err
		}
		defer func() {
			if retErr == nil {
				return
			}
			if cleanupErr := storageDetachAt(context.Background(), requested, filepath.Join(filepath.Dir(e.stateDir), credentialDirectory)); cleanupErr != nil {
				retErr = errors.Join(retErr, fmt.Errorf("%w: remove the mount of the refused import: %v", ErrStorageRollbackUncertain, cleanupErr))
			}
		}()
		if err := mountLocalFilesystem(ctx, imp.FilesystemUUID, requested.Path); err != nil {
			return err
		}
		folder, err := localImportFolder(requested.Path)
		if err != nil {
			return err
		}
		requested.Path = filepath.Join(requested.Path, folder)
	} else if imp != nil && requested.Source.ZFS != nil {
		source, imported, err := importZFSSource(ctx, *requested.Source.ZFS, imp.FormerHostPoweredOff)
		if err != nil {
			return err
		}
		requested.Source.ZFS = &source
		if imported {
			defer func() {
				if retErr != nil {
					retErr = errors.Join(retErr, exportImportedZFSPool(source.Pool))
				}
			}()
		}
	}
	if requested.CredentialReceipt != "" {
		if err := bindCredentialReceiptAs(filepath.Dir(e.stateDir), requested.CredentialReceipt, requested.ID, requested.ClusterID, requested.HostID, requested.CredentialRequestID, c.StorageImport != nil); err != nil {
			return err
		}
		requested.CredentialPresent = true
	}
	if requested.Path != "" && (requested.Path == e.stateDir || strings.HasPrefix(e.stateDir, requested.Path+"/") || strings.HasPrefix(requested.Path, e.stateDir+"/")) {
		return errors.New("storage must be separate from agent state")
	}
	conflict := c
	conflict.Storage = &requested
	if err := registrationConflict(js, conflict); err != nil {
		return err
	}
	access, err := e.managedStoragePrepare(prepareCtx, requested, 1<<30)
	if err != nil {
		return err
	}
	if c.StorageImport != nil && !protocol.IsSharedLVM(requested) {
		if requested, access, err = e.restoreImportedFileStorage(ctx, js, c, requested, access); err != nil {
			return err
		}
	}
	// Source aliases can only be proven after Core observes the mounted backing
	// identity. Keep the attachment provisional until every post-prepare check and
	// the writable probe succeed; otherwise tear it down before returning.
	observed := requested
	observed.Path, observed.Identity = access.Path, access.Observed
	credentialRoot := filepath.Join(filepath.Dir(e.stateDir), credentialDirectory)
	committed := false
	defer func() {
		if committed {
			return
		}
		if cleanupErr := storageDetachAt(context.Background(), observed, credentialRoot); cleanupErr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("%w: clean up rejected storage registration: %v", ErrStorageRollbackUncertain, cleanupErr))
		}
	}()
	postPrepare := c
	postPrepare.Storage = &observed
	if err := registrationConflict(js, postPrepare); err != nil {
		return err
	}
	if err := refuseUnclaimedFileRecord(ctx, withRecordIdentity(observed, access)); err != nil {
		return err
	}
	if access.Path == e.stateDir || strings.HasPrefix(e.stateDir, access.Path+"/") || strings.HasPrefix(access.Path, e.stateDir+"/") {
		return errors.New("storage must be separate from agent state")
	}
	// A missing baseline must never be filled in later from an arbitrary mount, and without it Core
	// could never tell a deleted file from an unmounted disk.
	var localFilesIdentity *protocol.LocalStorageIdentity
	if requested.StorageKind() == protocol.StorageKindLocal {
		if localFilesIdentity, err = observedLocalFilesIdentity(access); err != nil {
			return localFilesystemUnknown(err)
		}
	}
	// A shared volume group holds no filesystem; its started lockspace proved access instead.
	if !protocol.IsSharedLVM(requested) {
		f, err := os.CreateTemp(access.Path, accessProbePrefix)
		if err != nil {
			return errors.New("storage is not writable")
		}
		name := f.Name()
		removeStaleProbes(access.Path, f)
		err = f.Sync()
		closeErr := f.Close()
		if err == nil {
			err = closeErr
		}
		removeErr := os.Remove(name)
		if err != nil {
			return err
		}
		if removeErr != nil {
			return removeErr
		}
	}
	applied := requested
	applied.Path = access.Path
	if expectation, ok := ctx.Value(expectedStorageIdentityContextKey{}).(clusterStorageExpectation); ok && expectation.generation != 0 {
		applied.Generation = expectation.generation
	} else {
		applied.Generation = 1
	}
	applied.Identity = access.Observed
	if localFilesIdentity != nil {
		applied.Identity.Local = localFilesIdentity
		if err := verifyLocalFilesIdentity(applied); err != nil {
			return localFilesystemUnknown(err)
		}
	}
	applied.ImportFound = nil
	if c.StorageImport != nil {
		id, generation, ok, err := importedStorageIdentity(ctx, js, c.OperationID, withRecordIdentity(applied, access))
		if err != nil {
			return err
		}
		if ok {
			applied.ID, applied.Generation = id, generation
		}
		applied.ImportFound = storageImportFound(ctx, withRecordIdentity(applied, access))
	}
	applied.Capabilities = storageCapabilities(applied)
	applied.Access = observedStorageAccess(access, time.Now().UTC())
	j.AppliedStorage = &applied
	committed = true
	return nil
}

// importedStorageIdentity is the repository ID and generation the recovery record of an
// imported repository holds, so VM disk references and snapshot generation checks stay
// valid without rewriting. It applies only to the exact volume group (name and UUID) of a shared
// LVM repository, or to the file repository whose identity and marker the record names, and
// to an ID no other operation on this host ever used. A repository without a usable record attaches
// under its new ID with nothing to restore. A record Core could not read fails the import
// instead: committing the new ID would strand the VMs the record holds, while a retry can
// still restore it. A replay reads the same record and journals the same identity.
func importedStorageIdentity(ctx context.Context, js []managedJournal, operationID string, s protocol.StorageRegistration) (string, uint64, bool, error) {
	recorded, found, err := importedRecordedRepository(ctx, s)
	if err != nil || !found {
		return "", 0, false, err
	}
	id, generation := recorded.ID, recorded.Generation
	// A share this cluster detached holds its old ID only as a tombstone: the same share, proved
	// by the marker its record carries, takes the ID again, above the tombstone's generation so
	// the registration shows in the projection.
	tombstone, detached := storageTombstones(js)[id]
	_, registered := storageProjection(js)[id]
	if detached && !registered && recorded.Kind != "" && tombstone.ClusterID == s.ClusterID {
		return id, max(generation, tombstone.Generation+1), true, nil
	}
	for _, old := range js {
		if old.Command.OperationID == operationID {
			continue
		}
		if old.Command.Storage != nil && old.Command.Storage.ID == id || old.AppliedStorage != nil && old.AppliedStorage.ID == id ||
			old.Command.StorageLifecycle != nil && old.Command.StorageLifecycle.RepositoryID == id {
			return "", 0, false, nil
		}
	}
	return id, generation, true, nil
}

// importedRecordedRepository is the identity the imported repository's own record gives it, and
// whether the record belongs to exactly this repository.
func importedRecordedRepository(ctx context.Context, s protocol.StorageRegistration) (SharedLVMManifestRepository, bool, error) {
	if !protocol.IsSharedLVM(s) {
		loc, keeps, err := fileRecordLocation(s)
		if err == nil && !keeps {
			return SharedLVMManifestRepository{}, false, nil
		}
		var m *SharedLVMManifest
		if err == nil {
			m, err = ReadFileRecovery(ctx, loc)
		}
		if err != nil && !errors.Is(err, ErrFileRecoveryInvalid) && !errors.Is(err, ErrFileRecoveryIncompatible) {
			return SharedLVMManifestRepository{}, false, fmt.Errorf("the repository's recovery record could not be read: %w; nothing was changed on it; retry the import", err)
		}
		if err != nil || m == nil {
			return SharedLVMManifestRepository{}, false, nil
		}
		return m.Repository, true, nil
	}
	vg := s.Source.ISCSI.VolumeGroup
	m, err := ReadSharedLVMManifest(ctx, vg)
	if err != nil && !(errors.Is(err, ErrSharedLVMManifestInvalid) && !errors.Is(err, ErrStorageRollbackUncertain)) {
		return SharedLVMManifestRepository{}, false, fmt.Errorf("the repository's recovery manifest could not be read: %w; nothing was changed on the LUN; retry the import", err)
	}
	if err != nil || m == nil || s.Identity.ISCSI == nil || m.Repository.VolumeGroup != vg || m.Repository.VolumeGroupUUID != s.Identity.ISCSI.VolumeGroupUUID {
		return SharedLVMManifestRepository{}, false, nil
	}
	return m.Repository, true, nil
}

func storageRegistrationPath(s protocol.StorageRegistration) string {
	if s.Path != "" {
		return s.Path
	}
	if s.Source.ZFS != nil {
		return s.Source.ZFS.MountPath
	}
	if protocol.IsSharedLVM(s) {
		return sharedLVMPath(s.Source.ISCSI)
	}
	return filepath.Join(storageMountRoot, s.ID)
}

func storageCapabilities(s protocol.StorageRegistration) protocol.StorageCapabilities {
	thick := s.StorageKind() == protocol.StorageKindLocal || s.StorageKind() == protocol.StorageKindNFS || s.StorageKind() == protocol.StorageKindISCSI
	caps := protocol.StorageCapabilities{VMDisk: true, ISO: true, Thin: true, Thick: thick, EligibleHostIDs: []string{s.HostID}}
	if s.ZFSProvisioned {
		// Media placement cannot target a host. An ISO on cluster-local ZFS
		// may exist only on another host.
		caps.ISO = false
	}
	if protocol.IsSharedLVM(s) {
		// Logical volumes are fully allocated (a shared volume group holds no thin pool), and
		// there is no filesystem to keep ISO files on.
		caps.ISO, caps.Thin = false, false
	}
	return caps
}

func managedStorageByID(ctx context.Context, js []managedJournal, id string, required uint64) (protocol.StorageRegistration, storageAccess, error) {
	s, err := managedStorage(js, id)
	if err != nil {
		return protocol.StorageRegistration{}, storageAccess{}, err
	}
	a, err := managedStorageReadyFn(ctx, s, required)
	return s, a, err
}

// ensureVMStorage rechecks every repository immediately before a guest can
// start. A controller report is only an observation; libvirt must never start
// a guest against a replaced or missing mount. A VM's shared LVM volumes are then
// activated in mode: "ey" (exclusive, which fails while another host still holds
// them, with the TPM container mounted for the guest) before a start, "sy" for a live
// move whose source keeps them shared.
func ensureVMStorage(ctx context.Context, js []managedJournal, v protocol.VMCreateSpec, mode string) error {
	seen := map[string]bool{}
	for _, d := range v.Disks {
		if seen[d.StorageID] {
			continue
		}
		seen[d.StorageID] = true
		if _, err := managedStorage(js, d.StorageID); err != nil {
			// Older host-local domains predate repository records. They are guarded by
			// libvirt's existing local path checks and are not a storage repository.
			continue
		}
		if _, _, err := managedStorageByID(ctx, js, d.StorageID, 0); err != nil {
			return err
		}
	}
	if err := activateVMVolumes(ctx, js, v, mode); err != nil || mode != "ey" {
		return err
	}
	return mountVMTPM(ctx, js, v.ID)
}
func managedVirsh(ctx context.Context, args ...string) ([]byte, error) {
	return managedVirshEnv(ctx, nil, args...)
}

// managedVirshEnv is managedVirsh with extra environment for the client.
func managedVirshEnv(ctx context.Context, env []string, args ...string) ([]byte, error) {
	return (&Engine{config: Config{VirshURI: "qemu:///system"}}).virshEnv(ctx, env, args...)
}

// ShutdownUnmanagedVM asks libvirt to shut down a guest without a Nex ownership record.
func ShutdownUnmanagedVM(ctx context.Context, id string) error {
	if !uuidPattern.MatchString(id) {
		return errors.New("invalid VM identity")
	}
	_, err := managedVirsh(ctx, "shutdown", id)
	return err
}

// ManagedVMState is a narrow local observation used to confirm a stop or start to
// the cluster master.  It does not authorize anything and treats an unavailable domain as unknown.
func ManagedVMState(ctx context.Context, id string) (string, error) {
	if !uuidPattern.MatchString(id) {
		return "", errors.New("invalid VM identity")
	}
	b, err := managedVirsh(ctx, "domstate", id)
	if err != nil {
		return "", err
	}
	state := strings.TrimSpace(string(b))
	if state == domainAsleep {
		// The guest put itself to sleep (ACPI S3). Its QEMU process is alive and holds
		// the disks, so for ownership and inventory it is running; powerVM wakes it.
		return "running", nil
	}
	if state == "paused" || state == "crashed" {
		return "", ErrVMForceStopOnly
	}
	if state != "running" && state != "shut off" {
		return "", errors.New("cannot confirm the VM's state")
	}
	return state, nil
}

// ErrVMForceStopOnly is ManagedVMState's refusal of a paused or crashed VM, which only Force stop
// stops. Its text is the one every other unconfirmable state gets.
var ErrVMForceStopOnly = errors.New("cannot confirm the VM's state")

// domainAsleep is the virsh domstate of a guest that entered ACPI S3 by itself.
const domainAsleep = "pmsuspended"

// ManagedVMAsleep reports whether the domain is observed pmsuspended. Callers that admit a
// start use it to ask the cluster master for a wake instead of a second execution.
func ManagedVMAsleep(ctx context.Context, id string) (bool, error) {
	if !uuidPattern.MatchString(id) {
		return false, errors.New("invalid VM identity")
	}
	b, err := managedVirsh(ctx, "domstate", id)
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(b)) == domainAsleep, nil
}
func verifyNetwork(ctx context.Context, n protocol.NetworkRegistration) error {
	if n.Kind == "private" {
		if err := verifyPrivateNetworkProof(ctx, n); err != nil {
			return err
		}
		return verifyPrivateVMNetworkGuard(ctx, n)
	}
	if n.Kind == "vlan" {
		return verifyGuestBridge(n)
	}
	if n.Kind == "shared" {
		if n.Source == "" {
			return errors.New(n.Name + " isn't set up on this host. Edit the network and tick a bridge here.")
		}
		return CheckSharedBridge(n.Source)
	}
	if n.Kind == "bridge" {
		if _, err := os.Stat(filepath.Join("/sys/class/net", n.Source, "bridge")); err != nil {
			return errors.New("selected bridge does not exist; configure networking separately")
		}
		return nil
	}
	b, err := managedVirsh(ctx, "net-list", "--name")
	if err != nil {
		return err
	}
	for _, name := range strings.Fields(string(b)) {
		if name == n.Source {
			return nil
		}
	}
	return errors.New("selected libvirt network is not active")
}

// Host-side references match by resource ID only: cluster and host IDs in the journal belong
// to whichever Controller issued the command and change when the host is re-enrolled.
func managedStorage(js []managedJournal, id string) (protocol.StorageRegistration, error) {
	return managedStorageShared(sharedJournalsOf(js), id)
}

func managedStorageShared(js []*managedJournal, id string) (protocol.StorageRegistration, error) {
	if s, ok := storageProjectionShared(js)[id]; ok {
		return s, nil
	}
	return protocol.StorageRegistration{}, UnregisteredStorage{ID: id}
}

// UnregisteredStorage is storage this host has not applied, by ID; the caller can name it.
type UnregisteredStorage struct{ ID string }

func (UnregisteredStorage) Error() string { return "storage is not registered on this host" }

func storageWasPrepared(js []managedJournal, id string) bool {
	for _, j := range js {
		// New repository registrations keep the caller's empty ID in Command and
		// place Core's allocated ID in AppliedStorage.  Match that projection first
		// so media and VM checks re-inspect the actual repository instead of treating
		// it as an old unprepared local record.
		if j.AppliedStorage != nil && j.AppliedStorage.ID == id {
			return true
		}
		if j.Command.Storage != nil && j.Command.Storage.ID == id && j.AppliedStorage != nil {
			return true
		}
	}
	return false
}

// storageProjection folds successful journal events by generation.  A detach is a tombstone,
// so an older successful registration cannot reappear after Controller replacement.
func storageProjection(js []managedJournal) map[string]protocol.StorageRegistration {
	return storageProjectionShared(sharedJournalsOf(js))
}

func storageProjectionShared(js []*managedJournal) map[string]protocol.StorageRegistration {
	out := map[string]protocol.StorageRegistration{}
	tombstone := map[string]uint64{}
	for _, j := range js {
		if j.Result.Status != "succeeded" {
			continue
		}
		if s := j.Command.Storage; s != nil {
			copy := *s
			if j.AppliedStorage != nil {
				copy = *j.AppliedStorage
			}
			if copy.Generation == 0 {
				copy.Generation = 1
			}
			// The command carries the Controller's request state ("queued"); only
			// succeeded entries reach here, so it is never an observation.
			copy.OperationID, copy.Status, copy.Error = "", "", ""
			if copy.Generation > tombstone[copy.ID] {
				if prior, ok := out[copy.ID]; !ok || copy.Generation >= prior.Generation {
					out[copy.ID] = copy
				}
			}
		}
	}
	// Journal filenames are operation IDs, not an event sequence. Repeated passes apply the
	// generation chain independently of directory order; each successful pass advances one
	// repository and the bounded loop cannot spin on malformed history.
	for pass := 0; pass < len(js); pass++ {
		changed := false
		for _, j := range js {
			if j.Result.Status != "succeeded" || j.Command.StorageLifecycle == nil || ejectCleanupConsumedShared(js, j) || ejectCleanupSupersededShared(js, j) {
				continue
			}
			v := j.Command.StorageLifecycle
			s, known := out[v.RepositoryID]
			if !known || s.Generation != v.ExpectedGeneration {
				continue
			}
			switch v.Action {
			case "update":
				if v.Registration == nil {
					continue
				}
				next := *v.Registration
				if j.AppliedStorage != nil {
					next = *j.AppliedStorage
				}
				next.ID, next.ClusterID, next.HostID, next.Generation = v.RepositoryID, v.ClusterID, v.HostID, s.Generation+1
				if v.CredentialReceipt != "" {
					next.CredentialReceipt, next.CredentialPresent = v.CredentialReceipt, true
				}
				out[v.RepositoryID], changed = next, true
			case "detach":
				delete(out, v.RepositoryID)
				tombstone[v.RepositoryID], changed = s.Generation+1, true
			}
		}
		if !changed {
			break
		}
	}
	return out
}

func storageTombstones(js []managedJournal) map[string]protocol.StorageRegistration {
	return storageTombstonesShared(sharedJournalsOf(js))
}

func storageTombstonesShared(js []*managedJournal) map[string]protocol.StorageRegistration {
	out := map[string]protocol.StorageRegistration{}
	for _, j := range js {
		if j.Result.Status != "succeeded" || j.Command.StorageLifecycle == nil || j.Command.StorageLifecycle.Action != "detach" || ejectCleanupConsumedShared(js, j) || ejectCleanupSupersededShared(js, j) {
			continue
		}
		v := j.Command.StorageLifecycle
		if prior, ok := out[v.RepositoryID]; ok && prior.Generation >= v.ExpectedGeneration+1 {
			continue
		}
		out[v.RepositoryID] = protocol.StorageRegistration{ID: v.RepositoryID, ClusterID: v.ClusterID, HostID: v.HostID, Generation: v.ExpectedGeneration + 1, Tombstone: true}
	}
	return out
}

func storageCredentialAttached(js []managedJournal, receipt string) bool {
	return storageCredentialAttachedShared(sharedJournalsOf(js), receipt)
}

func storageCredentialAttachedShared(js []*managedJournal, receipt string) bool {
	if receipt == "" {
		return false
	}
	for _, s := range storageProjectionShared(js) {
		if s.CredentialReceipt == receipt {
			return true
		}
	}
	for _, j := range js {
		if j.Result.Status != "pending" && j.Result.Status != "needs_attention" {
			continue
		}
		if j.Command.Storage != nil && j.Command.Storage.CredentialReceipt == receipt || j.Command.StorageLifecycle != nil && j.Command.StorageLifecycle.CredentialReceipt == receipt {
			return true
		}
	}
	return false
}

// storageContentDependencies names references in the current projection and in retained
// content. It is also used by storage rechecks, which must not be blocked by historical VM
// snapshots because rechecking does not change the registered resource.
func storageContentDependencies(js []managedJournal, id string) []string {
	return storageContentDependenciesShared(sharedJournalsOf(js), id, false)
}

// storageContentDependenciesShared also counts the ISOs retained snapshots had attached when
// retained is set; a recheck leaves them out, as it does retained snapshots' other references.
func storageContentDependenciesShared(js []*managedJournal, id string, retained bool) []string {
	var out []string
	defs := currentDefinitionsShared(js)
	// The ISOs VMs use now and, for a detach, those a retained snapshot had attached: its CD
	// overlay still needs the ISO after the VM ejects it.
	type isoUse struct{ id, user string }
	var isoUses []isoUse
	for vmID, v := range defs {
		for _, mid := range []string{v.MediaID, v.DriversMediaID} {
			if mid != "" {
				isoUses = append(isoUses, isoUse{mid, "VM " + vmID})
			}
		}
	}
	if retained {
		for _, spec := range retainedSnapshotSpecsShared(js) {
			for _, mid := range []string{spec.MediaID, spec.DriversMediaID} {
				if mid != "" {
					isoUses = append(isoUses, isoUse{mid, "snapshot of VM " + spec.ID})
				}
			}
		}
	}
	var repoISOs, elsewhere map[string]bool
	isoScanFailed := false
	if len(isoUses) > 0 {
		if s, err := managedStorageShared(js, id); err == nil && storageSupportsISOScan(s) {
			// The storage monitor's last scan, never a walk of the share: this runs under the
			// operations lock, and a hung NFS server would hold it.
			var items []protocol.Media
			scanned := false
			if monitor := mediaMonitor.Load(); monitor != nil {
				var ids []string
				items, ids = monitor.Media([]protocol.StorageRegistration{s})
				scanned = slices.Contains(ids, id)
			}
			if !scanned {
				isoScanFailed = true
				elsewhere = mediaSeenElsewhere(js, id)
			} else if len(items) > 0 {
				repoISOs = make(map[string]bool, len(items))
				for _, item := range items {
					repoISOs[item.ID] = true
				}
			}
		}
	}
	for vmID, v := range defs {
		if slices.ContainsFunc(v.Disks, func(d protocol.VMDisk) bool { return d.StorageID == id }) {
			out = append(out, "VM "+vmID)
		}
	}
	for _, use := range isoUses {
		if repoISOs[use.id] {
			out = append(out, "ISO "+use.id+" ("+use.user+")")
		} else if isoScanFailed && !elsewhere[use.id] {
			out = append(out, "ISO "+use.id+" ("+use.user+", storage scan unavailable)")
		}
	}
	// A succeeded wipe delete removed every retained path of its VM (managedDeleteDiskPaths).
	wiped := map[string]bool{}
	releasedByVM := map[string]map[managedRetainedReleaseResource]bool{}
	for _, j := range js {
		if j.Command.Kind == "vm-delete" && j.Result.Status == "succeeded" && j.Command.Delete != nil && j.Command.Delete.DeleteDisks {
			wiped[j.Command.Delete.VMID] = true
		}
	}
	type keptFiles struct {
		vmID    string
		deleted bool
		paths   []string
	}
	var kept []keptFiles
	var keptPaths []string
	storage, storageErr := managedStorageShared(js, id)
	for _, j := range js {
		if j.Result.Status != "succeeded" || storageErr != nil {
			continue
		}
		if len(j.Retained) == 0 {
			continue
		}
		vmID := ""
		switch {
		case j.Command.VM != nil:
			vmID = j.Command.VM.ID
		case j.Command.Delete != nil:
			vmID = j.Command.Delete.VMID
		}
		if vmID == "" || wiped[vmID] {
			continue
		}
		released, known := releasedByVM[vmID]
		if !known {
			released = releasedRetainedResourcesShared(js, vmID)
			releasedByVM[vmID] = released
		}
		files := keptFiles{vmID: vmID, deleted: j.Command.Delete != nil}
		for _, path := range j.Retained {
			if !released[managedRetainedReleaseResource{Producer: j.Command.OperationID, Path: path}] && (path == storage.Path || strings.HasPrefix(path, storage.Path+"/")) {
				files.paths = append(files.paths, path)
			}
		}
		kept, keptPaths = append(kept, files), append(keptPaths, files.paths...)
	}
	present := retainedFilesPresent(storage, keptPaths)
	for _, files := range kept {
		paths := slices.DeleteFunc(files.paths, func(path string) bool { return !slices.Contains(present, path) })
		switch {
		case len(paths) == 0:
		case files.deleted:
			out = append(out, keptDisksOfDeletedVM(js, files.vmID, paths))
		default:
			out = append(out, "retained disk for VM "+files.vmID)
		}
	}
	if s, err := managedStorageShared(js, id); err == nil {
		root := storageRegistrationPath(s)
		vg := sharedLVMVolumeGroup(s)
		pathOnStorage := func(path string) bool {
			if path == "" {
				return false
			}
			if vg != "" {
				pvg, _, ok := lvmVolumeOf(path)
				return ok && pvg == vg
			}
			return root != "" && (path == root || strings.HasPrefix(path, root+"/"))
		}
		for _, j := range js {
			if (j.Result.Status != "pending" && j.Result.Status != "needs_attention") || j.Command.VM == nil {
				continue
			}
			if pathOnStorage(j.FirmwareMoveOldNVRAM) || pathOnStorage(j.FirmwareMoveOldTPM) ||
				pathOnStorage(j.FirmwareMoveNewNVRAM) || pathOnStorage(j.FirmwareMoveNewTPM) {
				out = append(out, "pending firmware migration for VM "+j.Command.VM.ID)
			}
		}
	}
	return out
}

// storageDependencies includes VM definitions retained by successful snapshots. Those
// historical references prevent storage detach or source changes after a VM edit.
func storageDependencies(js []managedJournal, id string) []string {
	return storageDependenciesShared(sharedJournalsOf(js), id)
}

func storageDependenciesShared(js []*managedJournal, id string) []string {
	out := storageContentDependenciesShared(js, id, true)
	for _, dependency := range snapshotResourceDependenciesShared(js, id, true, func(d protocol.ClusterVMSnapshotDependencies) []string { return d.StorageIDs }) {
		out = append(out, dependency)
	}
	slices.Sort(out)
	out = slices.Compact(out)
	return out
}

func credentialRotationSafe(ctx context.Context, js []managedJournal, id string) error {
	for vmID, v := range currentDefinitions(js) {
		if !slices.ContainsFunc(v.Disks, func(d protocol.VMDisk) bool { return d.StorageID == id }) {
			continue
		}
		state, err := managedVirsh(ctx, "domstate", vmID)
		if err != nil || strings.TrimSpace(string(state)) != "shut off" {
			return errors.New("stop every VM using this storage before rotating credentials")
		}
	}
	for _, j := range js {
		if j.Result.Status != "pending" && j.Result.Status != "needs_attention" {
			continue
		}
		if j.Command.VM != nil && (j.Command.Kind == "vm-create" || j.Command.Kind == "vm-update") && slices.ContainsFunc(j.Command.VM.Disks, func(d protocol.VMDisk) bool { return d.StorageID == id }) {
			return errors.New("storage has a pending VM disk operation")
		}
		if j.Command.VMMedia != nil {
			return errors.New("storage has a pending media operation")
		}
		if j.Command.Media != nil && j.Command.Media.StorageID == id {
			return errors.New("storage has a pending ISO operation")
		}
	}
	return nil
}

// validateRegistrationUplinks accepts the operator's per-host NIC choices on a new cluster VLAN
// registration: one manual row per member, never the master, whose own NIC is the registration's.
// Later changes go through network-map.
func validateRegistrationUplinks(n protocol.NetworkRegistration) error {
	if len(n.HostUplinks) > 0 && n.Kind != "vlan" {
		return errors.New("host uplinks apply only to a cluster VLAN registration")
	}
	seen := map[string]bool{}
	for _, row := range n.HostUplinks {
		if row.Uplink == "" || row.Method != "manual" || row.HostID == n.HostID || seen[row.HostID] || protocol.ValidateHostUplink(row) != nil {
			return errors.New("a network registration may carry one manual uplink for each other host")
		}
		seen[row.HostID] = true
	}
	return nil
}

// networkProjection folds successful network events by generation: a rename advances the
// generation and changes only the name, a shared network's edit replaces its host list, a map
// sets one host's uplink row (or, on a member's own copy, its uplink and bridge), and a removal
// is a tombstone, so neither an older registration nor a pre-rename name can reappear after
// Controller replacement.
func networkProjection(js []managedJournal) map[string]protocol.NetworkRegistration {
	return networkProjectionShared(sharedJournalsOf(js))
}

func networkProjectionShared(js []*managedJournal) map[string]protocol.NetworkRegistration {
	out := map[string]protocol.NetworkRegistration{}
	for _, j := range js {
		if j.Result.Status != "succeeded" || j.Command.Kind != "network-register" || j.Command.Network == nil {
			continue
		}
		n := *j.Command.Network
		n.OperationID, n.Status, n.Error = "", "", ""
		if prior, ok := out[n.ID]; !ok || protocol.NetworkGeneration(n) >= protocol.NetworkGeneration(prior) {
			out[n.ID] = n
		}
	}
	// Journal filenames are operation IDs, not an event sequence. Repeated passes apply the
	// generation chain independently of directory order; each pass advances one network and
	// the bounded loop cannot spin on malformed history.
	for pass := 0; pass < len(js); pass++ {
		changed := false
		for _, j := range js {
			if j.Result.Status != "succeeded" || j.Command.ResourceLifecycle == nil || j.Command.ResourceLifecycle.Resource != "network" || ejectCleanupConsumedShared(js, j) || ejectCleanupSupersededShared(js, j) {
				continue
			}
			v := j.Command.ResourceLifecycle
			n, known := out[v.ResourceID]
			if !known || protocol.NetworkGeneration(n) != v.ExpectedGeneration {
				continue
			}
			switch v.Action {
			case "update":
				if v.Name != "" {
					n.Name = v.Name
				}
				if v.MTU != nil {
					n.MTU = *v.MTU
				}
				if v.Bridges != nil {
					n.Bridges = v.Bridges
					n.Source = protocol.LocalBridge(n, n.HostID)
				}
				n.Generation = v.ExpectedGeneration + 1
				out[v.ResourceID], changed = n, true
			case "map":
				if v.PrivateBinding != nil {
					mapped, err := mappedPrivateNetwork(n, *v.PrivateBinding)
					if err != nil {
						continue
					}
					mapped.Generation = v.ExpectedGeneration + 1
					out[v.ResourceID], changed = mapped, true
					continue
				}
				row := *v.HostUplink
				if row.HostID == n.HostID {
					n = remappedNetwork(n, row.Uplink)
				} else {
					rows := slices.DeleteFunc(slices.Clone(n.HostUplinks), func(m protocol.HostUplink) bool { return m.HostID == row.HostID })
					if row.Uplink != "" {
						rows = append(rows, row)
					}
					if len(rows) == 0 {
						rows = nil
					}
					n.HostUplinks = rows
				}
				n.Generation = v.ExpectedGeneration + 1
				out[v.ResourceID], changed = n, true
			case "remove":
				delete(out, v.ResourceID)
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	return out
}

// networkTombstones names the networks this host durably removed, as Controller mirror rows.
func networkTombstones(js []managedJournal) map[string]protocol.NetworkRegistration {
	return networkTombstonesShared(sharedJournalsOf(js))
}

func networkTombstonesShared(js []*managedJournal) map[string]protocol.NetworkRegistration {
	return resourceTombstonesShared(js, "network", func(v protocol.ResourceLifecycleRequest) protocol.NetworkRegistration {
		return protocol.NetworkRegistration{ID: v.ResourceID, ClusterID: v.ClusterID, HostID: v.HostID, Generation: v.ExpectedGeneration + 1, Tombstone: true}
	})
}

func resourceTombstones[T any](js []managedJournal, resource string, row func(protocol.ResourceLifecycleRequest) T) map[string]T {
	return resourceTombstonesShared(sharedJournalsOf(js), resource, row)
}

func resourceTombstonesShared[T any](js []*managedJournal, resource string, row func(protocol.ResourceLifecycleRequest) T) map[string]T {
	out, at := map[string]T{}, map[string]uint64{}
	for _, j := range js {
		v := j.Command.ResourceLifecycle
		if j.Result.Status != "succeeded" || v == nil || v.Resource != resource || v.Action != "remove" || ejectCleanupConsumedShared(js, j) || ejectCleanupSupersededShared(js, j) {
			continue
		}
		if prior, ok := at[v.ResourceID]; ok && prior >= v.ExpectedGeneration+1 {
			continue
		}
		out[v.ResourceID], at[v.ResourceID] = row(*v), v.ExpectedGeneration+1
	}
	return out
}

func ejectCleanupConsumed(js []managedJournal, removal *managedJournal) bool {
	return ejectCleanupConsumedShared(sharedJournalsOf(js), removal)
}

func ejectCleanupConsumedShared(js []*managedJournal, removal *managedJournal) bool {
	if removal.EjectCleanup == nil || removal.Result.Status != "succeeded" {
		return false
	}
	for _, candidate := range js {
		if candidate.Result.Status != "succeeded" || candidate.EjectCleanupReapply == nil || candidate.EjectCleanupReapply.RemovalOperationID != removal.Command.OperationID || candidate.EjectCleanupReapply.MembershipGeneration <= removal.EjectCleanup.MembershipGeneration {
			continue
		}
		resource, id, clusterID, hostID, generation, ok := cleanupResource(candidate.Command)
		removedResource, removedID, removedGeneration, removed := lifecycleResource(removal.Command)
		if ok && removed && resource == removedResource && id == removedID && clusterID == removal.EjectCleanup.ClusterID && hostID == removal.EjectCleanup.HostID && generation >= removedGeneration {
			return true
		}
	}
	return false
}

// A later signed eject is a later lifecycle event even when the master retained the
// resource's generation. Its cleanup supersedes an older cleanup on this host; otherwise a
// deterministic media-adoption receipt rewritten for the newer cycle would resurrect the old
// tombstone in projections.
func ejectCleanupSuperseded(js []managedJournal, removal *managedJournal) bool {
	return ejectCleanupSupersededShared(sharedJournalsOf(js), removal)
}

func ejectCleanupSupersededShared(js []*managedJournal, removal *managedJournal) bool {
	if removal.EjectCleanup == nil || removal.Result.Status != "succeeded" {
		return false
	}
	resource, id, generation, ok := lifecycleResource(removal.Command)
	if !ok {
		return false
	}
	for _, candidate := range js {
		otherResource, otherID, otherGeneration, removed := lifecycleResource(candidate.Command)
		if !removed || candidate.Result.Status != "succeeded" || candidate.EjectCleanup == nil || otherResource != resource || otherID != id {
			continue
		}
		if candidate.EjectCleanup.ClusterID == removal.EjectCleanup.ClusterID && candidate.EjectCleanup.HostID == removal.EjectCleanup.HostID &&
			(candidate.EjectCleanup.MembershipGeneration > removal.EjectCleanup.MembershipGeneration ||
				(candidate.EjectCleanup.MembershipGeneration == removal.EjectCleanup.MembershipGeneration && otherGeneration > generation)) {
			return true
		}
	}
	return false
}

// networkDependencies names the VM definitions this host holds that attach the network.
func networkDependencies(js []managedJournal, id string) []string {
	return networkDependenciesShared(sharedJournalsOf(js), id)
}

func networkDependenciesShared(js []*managedJournal, id string) []string {
	var out []string
	for vmID, v := range currentDefinitionsShared(js) {
		if slices.ContainsFunc(v.NICs, func(n protocol.VMNIC) bool { return n.NetworkID == id }) {
			out = append(out, vmID)
		}
	}
	out = append(out, snapshotResourceDependenciesShared(js, id, false, func(d protocol.ClusterVMSnapshotDependencies) []string { return d.NetworkIDs })...)
	slices.Sort(out)
	out = slices.Compact(out)
	return out
}

// mediaDependencies names the VM definitions this host holds that hold the ISO in a CD drive.
func mediaDependencies(js []managedJournal, id string) []string {
	return mediaDependenciesShared(sharedJournalsOf(js), id)
}

func mediaDependenciesShared(js []*managedJournal, id string) []string {
	var out []string
	for vmID, v := range currentDefinitionsShared(js) {
		if v.MediaID == id || v.DriversMediaID == id {
			out = append(out, vmID)
		}
	}
	out = append(out, snapshotResourceDependenciesShared(js, id, false, func(d protocol.ClusterVMSnapshotDependencies) []string { return d.MediaIDs })...)
	slices.Sort(out)
	out = slices.Compact(out)
	return out
}

// retainedSnapshotSpecsShared is the VM definition each retained snapshot point recorded.
func retainedSnapshotSpecsShared(js []*managedJournal) []protocol.VMCreateSpec {
	deletedVMs, deletedPoints := managedDeletedVMsShared(js), map[string]bool{}
	for _, j := range js {
		if j.Command.Kind == "snapshot-delete" && j.Command.Snapshot != nil && snapshotSettledCompleted(*j) {
			deletedPoints[j.Command.Snapshot.SnapshotID] = true
		}
	}
	var out []protocol.VMCreateSpec
	for _, j := range js {
		if j.Command.Kind == "snapshot-create" && j.Command.VM != nil && snapshotSettledCompleted(*j) &&
			!deletedVMs[j.Command.VM.ID] && !deletedPoints[j.Command.OperationID] {
			out = append(out, *j.Command.VM)
		}
	}
	return out
}

// snapshotResourceDependencies protects unresolved operations and, for storage,
// retained points. Captured network/media selections alone are not live dependencies.
// Physical ISO-backed artifacts are checked separately before media removal.
func snapshotResourceDependencies(js []managedJournal, id string, includeRetained bool, selectIDs func(protocol.ClusterVMSnapshotDependencies) []string) []string {
	return snapshotResourceDependenciesShared(sharedJournalsOf(js), id, includeRetained, selectIDs)
}

func snapshotResourceDependenciesShared(js []*managedJournal, id string, includeRetained bool, selectIDs func(protocol.ClusterVMSnapshotDependencies) []string) []string {
	var out []string
	deletedVMs := managedDeletedVMsShared(js)
	deletedPoints := map[string]bool{}
	for _, j := range js {
		if j.Command.Kind == "snapshot-delete" && j.Command.VM != nil && j.Command.Snapshot != nil && snapshotSettledCompleted(*j) {
			deletedPoints[j.Command.Snapshot.SnapshotID] = true
		}
	}
	for _, j := range js {
		if j.Command.Kind != "snapshot-create" && j.Command.Kind != "snapshot-revert" && j.Command.Kind != "snapshot-delete" {
			continue
		}
		if j.Command.VM == nil {
			out = append(out, "snapshot VM (dependencies unknown)")
			continue
		}
		retained := j.Command.Kind == "snapshot-create" && snapshotSettledCompleted(*j)
		if j.RecoverySettled && (!retained || !includeRetained) {
			continue
		}
		if retained && (deletedPoints[j.Command.OperationID] || deletedVMs[j.Command.VM.ID]) {
			continue
		}
		var dependencies *protocol.ClusterVMSnapshotDependencies
		if j.Snapshot != nil {
			dependencies = j.Snapshot.Dependencies
		}
		if dependencies == nil && !retained {
			derived, err := protocol.ClusterVMSnapshotDependenciesForSpec(*j.Command.VM)
			if err == nil {
				dependencies = &derived
			}
		}
		if dependencies == nil {
			out = append(out, j.Command.VM.ID+" (snapshot dependencies unknown)")
			continue
		}
		if slices.Contains(selectIDs(*dependencies), id) {
			out = append(out, j.Command.VM.ID)
		}
		if !retained && j.SnapshotRevert != nil {
			resultDependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(j.SnapshotRevert.ResultSpec)
			if err != nil || slices.Contains(selectIDs(resultDependencies), id) {
				out = append(out, j.Command.VM.ID)
			}
		}
	}
	return out
}

// NetworkDependencies reports local VM definitions that would refuse this network's removal.
// Cluster convergence calls it as a precheck, so a persistent refusal writes no journal entry.
func (e *ManagedEngine) NetworkDependencies(id string) []string {
	js, _ := e.readableShared()
	return networkDependenciesShared(js, id)
}

// MediaDependencies reports journal dependencies; removal also checks native backing artifacts.
func (e *ManagedEngine) MediaDependencies(id string) []string {
	js, _ := e.readableShared()
	return mediaDependenciesShared(js, id)
}

// networkRemovalRefusal is the whole refusal set of a network-remove for a network this host
// holds: the VM dependency and every native precondition of the teardown. apply calls it
// immediately before the teardown and CheckNetworkRemoval calls it with no effect at all, so
// the dry run and the real thing cannot drift.
func (e *ManagedEngine) networkRemovalRefusal(js []managedJournal, n protocol.NetworkRegistration) error {
	return e.networkRemovalRefusalShared(sharedJournalsOf(js), n)
}

func (e *ManagedEngine) networkRemovalRefusalShared(js []*managedJournal, n protocol.NetworkRegistration) error {
	if !protocol.IsClusterSharedNetwork(n) {
		// Every host re-registers its automatic untagged networks once a minute
		// (RegisterDefaults), so removing one would only flap.
		return errors.New("only cluster networks can be changed or removed")
	}
	if deps := networkDependenciesShared(js, n.ID); len(deps) > 0 {
		return errors.New("network cannot be removed while used by VM " + strings.Join(deps, ", "))
	}
	if n.Kind == "private" {
		if deps := privateMapDependenciesShared(js, n.ID); len(deps) > 0 {
			return errors.New("network cannot be removed while used by VM " + strings.Join(deps, ", "))
		}
		if _, err := privateNetworksForApplyShared(js); err != nil {
			return err
		}
		return checkPrivateNetworkRemovable(n)
	}
	if n.Kind == "shared" {
		return nil // Only the record goes; the bridge was never Nex's.
	}
	return checkGuestBridgeRemovable(n, e.networkDir)
}

// CheckNetworkRemoval reports why this host would refuse to remove the cluster network, without
// journalling, locking or changing anything. Cluster convergence calls it before Execute: a
// removal that is refused on every probe tick would otherwise mint a journal entry per tick
// and reach the retained-entry cap, after which every managed operation on the host fails.
func (e *ManagedEngine) CheckNetworkRemoval(ctx context.Context, id string) error {
	js, bad := e.readableShared()
	if len(bad) != 0 {
		return ErrManagedJournalIncomplete
	}
	n, err := managedNetworkShared(js, id)
	if err != nil {
		return err
	}
	return e.networkRemovalRefusalShared(js, n)
}

// remappedNetwork is this host's copy of a cluster VLAN carried on another local NIC.
func remappedNetwork(n protocol.NetworkRegistration, uplink string) protocol.NetworkRegistration {
	n.Uplink, n.Source = uplink, protocol.GuestBridge(uplink, n.VLAN)
	return n
}

// uplinkRemapRefusal is the whole refusal set of moving this host's copy of a cluster VLAN onto
// another NIC: no local VM may use it, Nex must be able to remove the old bridge and build the
// new one. apply calls it before the teardown and CheckLocalUplinkRemap calls it with no
// effect at all, so the dry run and the real thing cannot drift.
func (e *ManagedEngine) uplinkRemapRefusal(js []managedJournal, current, next protocol.NetworkRegistration) error {
	return e.uplinkRemapRefusalShared(sharedJournalsOf(js), current, next)
}

func (e *ManagedEngine) uplinkRemapRefusalShared(js []*managedJournal, current, next protocol.NetworkRegistration) error {
	if deps := networkDependenciesShared(js, current.ID); len(deps) > 0 {
		return errors.New("network is used by VM " + strings.Join(deps, ", ") + "; move or detach it before changing this host's uplink")
	}
	if err := checkGuestBridgeRemovable(current, e.networkDir); err != nil {
		return err
	}
	return CheckNetworkApply(next)
}

// CheckLocalUplinkRemap reports why this host would refuse to move its copy of the cluster VLAN
// onto uplink, without journalling, so a refusal on every converge pass mints no entry.
func (e *ManagedEngine) CheckLocalUplinkRemap(id, uplink string) error {
	js, bad := e.readableShared()
	if len(bad) != 0 {
		return ErrManagedJournalIncomplete
	}
	current, err := managedNetworkShared(js, id)
	if err != nil {
		return err
	}
	return e.uplinkRemapRefusalShared(js, current, remappedNetwork(current, uplink))
}

// mediaRemovalRefusal is the same for an imported ISO. The unlink itself has no precondition
// beyond the dependency: an absent file is a completed removal.
func mediaRemovalRefusal(js []managedJournal, id string) error {
	return mediaRemovalRefusalShared(sharedJournalsOf(js), id)
}

func mediaRemovalRefusalShared(js []*managedJournal, id string) error {
	if deps := mediaDependenciesShared(js, id); len(deps) > 0 {
		return errors.New("ISO cannot be removed while attached to VM " + strings.Join(deps, ", "))
	}
	return nil
}

// storageDetachRefusal is the whole durable-dependency refusal of a storage-detach. The
// detach itself calls it and CheckStorageDetach calls it with no effect at all, so the dry
// run and the real thing cannot drift.
func storageDetachRefusal(js []managedJournal, id string) error {
	return storageDetachRefusalShared(sharedJournalsOf(js), id)
}

func storageDetachRefusalShared(js []*managedJournal, id string) error {
	if err := storageRecoveryReservationRefusalShared(js, id); err != nil {
		return err
	}
	if deps := storageDependenciesShared(js, id); len(deps) > 0 {
		return errors.New("storage cannot detach while used by " + strings.Join(deps, ", "))
	}
	return nil
}

// verifyStorageVMChains proves the disk chains of every VM on the repository. The probe
// activates a shared LVM VM's volumes exclusively; release then gives back those of a VM that
// is not running here, so a later start or move on another host is not refused.
func (e *ManagedEngine) verifyStorageVMChains(ctx context.Context, js []managedJournal, storageID string, release func(vmID string)) error {
	return e.verifyStorageVMChainsShared(ctx, sharedJournalsOf(js), storageID, release)
}

func (e *ManagedEngine) verifyStorageVMChainsShared(ctx context.Context, js []*managedJournal, storageID string, release func(vmID string)) error {
	// A creation that has not settled has no chains to prove, and needs the storage to finish or to
	// remove its files.
	for _, j := range js {
		if j.Command.Kind == "vm-create" && (j.Result.Status == "pending" || j.Result.Status == "needs_attention") &&
			slices.ContainsFunc(j.Command.VM.Disks, func(d protocol.VMDisk) bool { return d.StorageID == storageID }) {
			return errors.New("VM " + j.Command.VM.Name + " is still being created here. Wait for it to finish or fail, then detach.")
		}
	}
	var copied []managedJournal
	for vmID, vm := range currentDefinitionsShared(js) {
		if !slices.ContainsFunc(vm.Disks, func(d protocol.VMDisk) bool { return d.StorageID == storageID }) {
			continue
		}
		cur, err := managedCurrentShared(js, vmID)
		if err != nil {
			return err
		}
		if copied == nil {
			copied = copyJournalsFromShared(js)
		}
		_, err = e.diskChains(ctx, copied, deepCopy(cur))
		release(vmID)
		if err != nil {
			return err
		}
	}
	return nil
}

// CheckStorageDetach is CheckNetworkRemoval for a repository: it reports why this host would
// refuse to detach it, without journalling. A leaving host and a member's orphan pass call it
// before Execute, so a detach that is refused on every probe tick mints no journal entry at all
// and is re-evaluated for free on the next one. Volumes its chain probe activated for a stopped
// VM are released again.
func (e *ManagedEngine) CheckStorageDetach(ctx context.Context, id string) error {
	js, bad := e.readableShared()
	if len(bad) != 0 {
		return ErrManagedJournalIncomplete
	}
	current, err := managedStorageShared(js, id)
	if err != nil {
		return err
	}
	if err := e.verifyStorageVMChainsShared(ctx, js, current.ID, func(vmID string) { e.releaseProbedVMVolumes(ctx, vmID) }); err != nil {
		return err
	}
	return storageDetachRefusalShared(js, current.ID)
}

// StorageDependencies names what on this host still needs repository id: VM disks and ISOs,
// retained snapshots and replaced originals.
func (e *ManagedEngine) StorageDependencies(id string) ([]string, error) {
	js, bad := e.readableShared()
	if len(bad) != 0 {
		return nil, ErrManagedJournalIncomplete
	}
	return storageDependenciesShared(js, id), nil
}

// UnsettledCommand is a journal's command that is still pending or needs attention.
type UnsettledCommand struct {
	Command protocol.Command
	Status  string
}

// UnsettledCommands returns every journal's command that is still pending or needs attention.
func (e *ManagedEngine) UnsettledCommands() ([]UnsettledCommand, error) {
	js, bad := e.readableShared()
	if len(bad) != 0 {
		return nil, ErrManagedJournalIncomplete
	}
	var out []UnsettledCommand
	for _, j := range js {
		if j.Result.Status == "pending" || j.Result.Status == "needs_attention" {
			out = append(out, UnsettledCommand{Command: deepCopy(j.Command), Status: j.Result.Status})
		}
	}
	return out, nil
}

func managedNetwork(js []managedJournal, id string) (protocol.NetworkRegistration, error) {
	return managedNetworkShared(sharedJournalsOf(js), id)
}

func managedNetworkShared(js []*managedJournal, id string) (protocol.NetworkRegistration, error) {
	if n, ok := networkProjectionShared(js)[id]; ok {
		return n, nil
	}
	return protocol.NetworkRegistration{}, errors.New("network is not registered on this host")
}

// managedTarget is one storage registration a VM's disks land on: the space that target must
// provide for them, and the exclusive per-VM directory that reserves it. A shared LVM target
// has no directory: each disk is its own volume in VolumeGroup, and lvcreate is the reservation.
type managedTarget struct {
	ID          string
	Path        string
	Dir         string
	VolumeGroup string
	Bytes       uint64
	Thin        bool
	Thick       bool
}

// managedStorageTarget is registration s as a target of the VM whose recorded folder is folder.
func managedStorageTarget(s *protocol.StorageRegistration, folder string) (managedTarget, error) {
	caps := s.Capabilities
	if !caps.VMDisk {
		caps = storageCapabilities(*s)
	}
	t := managedTarget{ID: s.ID, Path: storageRegistrationPath(*s), VolumeGroup: sharedLVMVolumeGroup(*s), Bytes: 4 << 30, Thin: caps.Thin, Thick: caps.Thick}
	if t.VolumeGroup == "" {
		if !protocol.ValidStorageFolder(folder) {
			return t, errors.New("the VM has no valid storage folder recorded")
		}
		t.Dir = filepath.Join(t.Path, protocol.NexShareVMsDir, folder)
	}
	return t, nil
}

func (t *managedTarget) validateProvisioning(thin bool) error {
	if (thin && !t.Thin) || (!thin && !t.Thick) {
		return errors.New("storage does not support the selected disk provisioning mode")
	}
	return nil
}

// managedDiskPlan resolves each disk's storage target once, sums what every target must provide
// so free space is checked per target rather than per disk, and names each disk inside its
// target's exclusive VM directory. Disk index keeps names stable across targets.
func managedDiskPlan(js []managedJournal, v protocol.VMCreateSpec) ([]managedTarget, []string, error) {
	targets, at, disks := []managedTarget{}, map[string]int{}, make([]string, len(v.Disks))
	for i, d := range v.Disks {
		index, known := at[d.StorageID]
		if !known {
			s, err := managedStorage(js, d.StorageID)
			if err != nil {
				return nil, nil, err
			}
			t, err := managedStorageTarget(&s, v.Folder)
			if err != nil {
				return nil, nil, err
			}
			index = len(targets)
			at[d.StorageID] = index
			targets = append(targets, t)
		}
		if err := targets[index].validateProvisioning(d.Thin); err != nil {
			return nil, nil, err
		}
		targets[index].Bytes += uint64(d.SizeGiB) << 30
		if vg := targets[index].VolumeGroup; vg != "" {
			disks[i] = lvmVolumePath(vg, lvmDiskName(v.ID, i))
		} else {
			disks[i] = filepath.Join(targets[index].Dir, fmt.Sprintf("disk-%d.qcow2", i))
		}
	}
	// Reserve firmware state with the first disk before allocating any VM artifacts.
	if v.Boot.TPMEnabled() && len(targets) > 0 {
		targets[0].Bytes += tpmContainerBytes
	}
	if v.Boot.Firmware == "uefi" && len(targets) > 0 {
		targets[0].Bytes += nvramVolumeBytes
	}
	return targets, disks, nil
}

// qemuCreateArgs builds one allocation. A thick disk is preallocated so the guest cannot meet
// ENOSPC on a write the host already reported as complete.
func qemuCreateArgs(path string, d protocol.VMDisk) []string {
	args := []string{"create", "-f", "qcow2"}
	if !d.Thin {
		args = append(args, "-o", "preallocation=falloc")
	}
	return append(args, path, fmt.Sprintf("%dG", d.SizeGiB))
}

// Applied lists the cluster-scoped configuration this host has durably applied, for a replaced
// Controller to mirror, with the checks that qualify it. Per-operation fields are cleared.
// Terminal entries are reported as outcomes, as is a pending entry
// no longer executing in this process (an earlier process died with it) and a creation whose
// automatic start did not complete (outcome <operation>:start, kind vm-power, while the VM
// itself stays a normal managed VM); interrupted creations are re-observed first (see promote);
// VMs libvirt no longer defines are listed as missing.
func (e *ManagedEngine) Applied(ctx context.Context) (*protocol.ManagedState, []protocol.Check) {
	return e.applied(ctx, true, nil)
}

// JournalInventory observes the host without settling interrupted commands during
// a restore preview or a reservation.
func (e *ManagedEngine) JournalInventory(ctx context.Context) (*protocol.ManagedState, []protocol.Check) {
	return e.applied(ctx, false, nil)
}

// AppliedForReport lets the host account for expected migration departures in
// the health check. Adoption and command validation still see every missing VM.
func (e *ManagedEngine) AppliedForReport(ctx context.Context, unexpected func([]string) []string) (*protocol.ManagedState, []protocol.Check) {
	return e.applied(ctx, true, unexpected)
}

func (e *ManagedEngine) applied(ctx context.Context, reconcile bool, unexpected func([]string) []string) (*protocol.ManagedState, []protocol.Check) {
	out := &protocol.ManagedState{}
	// Read and snapshot together: an entry pending on disk while its ID is in flight is
	// executing; Execute registers the ID before the pending save and drops it after the final one.
	inFlight.Lock()
	js, bad := e.readableShared()
	running := maps.Clone(inFlight.ids)
	inFlight.Unlock()
	// Preserve local interrupted-operation recovery, but never let heartbeat reporting probe a
	// remote repository. Remote entries remain uncertain until an explicit retry reconciles them.
	if reconcile {
		js = e.promoteShared(ctx, js, running)
	}
	deleted := managedDeletedVMsShared(js)
	for _, j := range js {
		c := j.Command
		id, name := managedIdentity(c)
		if c.Kind == "storage-register" && j.AppliedStorage != nil {
			id, name = j.AppliedStorage.ID, j.AppliedStorage.Name
		}
		outcome := protocol.ManagedOutcome{OperationID: c.OperationID, Kind: c.Kind, ID: id, Name: name, Status: j.Result.Status, Error: j.Result.Error, ObservedAt: j.Result.ObservedAt}
		if c.Kind == "storage-register" && c.StorageInitialization != nil && c.Storage != nil && j.Result.Status != "succeeded" && j.Stage != "abandoned" {
			source := c.Storage.Source
			if j.AppliedStorage != nil {
				source = j.AppliedStorage.Source
			}
			status, failure := j.Result.Status, j.Result.Error
			if status == "pending" && !running[c.OperationID] {
				status = "needs_attention"
				failure = "initialization interrupted; inspect the recorded outcome before retrying"
			}
			out.StorageInitializations = append(out.StorageInitializations, protocol.StorageInitializationResult{
				OperationID: c.OperationID, ClusterID: c.Storage.ClusterID, HostID: c.Storage.HostID,
				Name: c.Storage.Name, Status: status, Error: managedResultError(failure), Stage: j.Stage,
				Source: cloneStorageSource(source), ExpectedSizeBytes: c.StorageInitialization.ExpectedSizeBytes,
			})
		}
		switch j.Result.Status {
		case "succeeded":
			out.Outcomes = append(out.Outcomes, outcome)
		case "failed", "needs_attention":
			out.Outcomes = append(out.Outcomes, outcome)
			continue
		case "pending":
			if running[c.OperationID] && c.Kind == "iso-import" && c.Media.URL != "" {
				rate := j.DownloadRate
				if age := time.Since(j.DownloadSampledAt); age < 0 || age > isoDownloadStall {
					rate = 0
				}
				out.ISODownloads = append(out.ISODownloads, protocol.ISODownloadProgress{OperationID: c.OperationID, ReceivedBytes: j.DownloadedBytes, TotalBytes: j.DownloadTotal, BytesPerSecond: rate})
			}
			// A normalization reservation is not an interrupted run: it awaits the master's
			// admission and the owner resumes it. One that just stopped with Core is settled first.
			settling := reconciledByCore(c) && observedLately(j.Result.ObservedAt, time.Now())
			if !running[c.OperationID] && j.Stage != "normalizing" && !settling {
				outcome.Status = "needs_attention"
				if c.Kind == "snapshot-create" || c.Kind == "snapshot-revert" || c.Kind == "snapshot-delete" {
					outcome.Error = "the snapshot task was interrupted; retry it"
				} else {
					outcome.Error = "interrupted before completion; retry from a new request"
				}
				out.Outcomes = append(out.Outcomes, outcome)
			}
			continue
		}
		if start, ok := managedCreateStartOutcome(*j); ok && start.Status != "succeeded" {
			out.Outcomes = append(out.Outcomes, start)
		}
		switch c.Kind {
		// Storage, networks and media are projections: registrations folded with the
		// rename and removal events that followed them, appended after this loop.
		case "storage-register", "storage-update", "storage-recheck", "storage-detach",
			"network-register", "network-remove", "network-update", "network-map", "iso-import", "media-remove":
		case "vm-create", "vm-update":
			// The current definition is the highest succeeded revision; the create entry is
			// revision 0. Succeeded deletes remove the VM from the reported inventory.
			if deleted[c.VM.ID] {
				break
			}
			replaced := false
			for i, existing := range out.VMs {
				if existing.ID == c.VM.ID {
					replaced = true
					if c.VM.Revision > existing.Revision {
						out.VMs[i] = *c.VM
					}
				}
			}
			if !replaced {
				out.VMs = append(out.VMs, *c.VM)
			}
		case "snapshot-revert":
			if !j.RecoverySettled || j.RecoveryStage != "completed" || j.RecoveryOutcome != "completed" || j.SnapshotRevert == nil {
				continue
			}
			vm := j.SnapshotRevert.ResultSpec
			if j.CurrentProjection != nil {
				vm = j.CurrentProjection.Spec
			}
			if deleted[vm.ID] {
				break
			}
			replaced := false
			for i, existing := range out.VMs {
				if existing.ID == vm.ID {
					replaced = true
					if vm.Revision > existing.Revision {
						out.VMs[i] = vm
					}
				}
			}
			if !replaced {
				out.VMs = append(out.VMs, vm)
			}
		case "vm-delete":
			if j.Result.Status == "succeeded" && c.Delete != nil {
				out.DeletedVMs = append(out.DeletedVMs, protocol.VMTombstone{ID: c.Delete.VMID, ClusterID: c.Delete.ClusterID, HostID: c.Delete.HostID, Tombstone: true})
			}
		}
	}
	for i := range out.VMs {
		out.VMs[i] = cloneVMCreateSpec(out.VMs[i])
		if hasRetainedOriginalsShared(js, out.VMs[i].ID) {
			out.RetainedOriginals = append(out.RetainedOriginals, out.VMs[i].ID)
		}
	}
	out.Storage, _ = appliedStorageProjectionShared(js, nil)
	out.Networks = appliedNetworkProjectionShared(js)
	// ISO discovery walks mounted repositories asynchronously inside StorageMonitor (or
	// on demand via ScanManagedMedia), never synchronously inside Applied(), so a hung NFS/SMB
	// mount cannot stall host heartbeats or journal queries.
	if len(bad) == 0 {
		bonds, bondErr := appliedBondProjectionShared(js)
		local, localErr := localBondProjectionShared(js, running)
		if bondErr != nil || localErr != nil {
			bad = append(bad, "invalid bond journal")
		} else {
			out.Bonds, out.BondLocalOutcomes = bonds, local
		}
	}
	// Overlap the libvirt domain list with credential projection when VMs need verifying.
	// Report bounds Applied with ProbeTimeout; doing list only after all local file work meant
	// a tight deadline could expire without starting virsh (TestReportBoundsManagedLibvirtObservation).
	// Only start when out.VMs is non-empty so a tombstoned create does not re-list (delete resume).
	var domainsCh chan map[string]bool
	if len(out.VMs) > 0 {
		domainsCh = make(chan map[string]bool, 1)
		go func() { domainsCh <- domains(ctx) }()
	}
	if receipts, err := StorageCredentialReceipts(filepath.Dir(e.stateDir)); err == nil {
		for i := range receipts {
			receipts[i].RetireEligible = receipts[i].Status == "ready" && !storageCredentialAttachedShared(js, receipts[i].Receipt)
		}
		out.CredentialReceipts = receipts
	}
	now := time.Now().UTC()
	journal := managedJournalCheck(bad, now)
	vms := protocol.Check{Name: "managed-vms", Status: "healthy", ObservedAt: now}
	if len(out.VMs) > 0 {
		defined := <-domainsCh
		if defined == nil {
			vms.Status, vms.Error = "unknown", "libvirt did not list its VMs, so Core cannot check them"
		} else {
			for _, v := range out.VMs {
				if !defined[strings.ToLower(v.ID)] {
					out.MissingVMs = append(out.MissingVMs, v.ID)
				}
			}
			missing := out.MissingVMs
			if len(missing) > 0 && unexpected != nil {
				missing = unexpected(missing)
			}
			if len(missing) > 0 {
				vms.Status, vms.Error = "failed", "VMs Core knows about are missing from libvirt: "+strings.Join(missing, ", ")
			}
		}
	}
	if vms.Status == "healthy" {
		vms.LastSuccess = &now
	}
	return out, []protocol.Check{journal, vms, e.snapshotGrowthCheck(now)}
}

// Wire observations share Controller's UTF-8 byte bound; journal diagnostics stay whole.
func managedResultError(detail string) string {
	detail = strings.ToValidUTF8(detail, "�")
	if len(detail) > 4096 {
		detail = detail[:4096]
		for !utf8.ValidString(detail) {
			detail = detail[:len(detail)-1]
		}
	}
	return detail
}

// ReconcileStorage retries one durable unresolved storage operation using its original command.
// The managed worker calls this from its periodic lane, never from heartbeat reporting.
func (e *ManagedEngine) ReconcileStorage(ctx context.Context) error {
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	js, err := e.journals()
	if err != nil {
		return err
	}
	due := nextStorageReconcile(js, time.Now().UTC())
	if due != nil {
		_, err = e.reconcile(ctx, *due)
		return err
	}
	return nil
}

// PendingResourceRemoval returns one old unresolved network or media removal.
// The caller must revalidate cluster admission before executing the exact command.
func (e *ManagedEngine) PendingResourceRemoval(ctx context.Context, clusterID, hostID string) (*ResourceRemovalReconcile, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if clusterID == "" || hostID == "" {
		return nil, errors.New("resource-removal reconciliation requires the current cluster and host")
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock(lock)
	js, err := e.journals()
	if err != nil {
		return nil, err
	}
	due := nextResourceRemovalReconcile(js, time.Now().UTC(), clusterID, hostID)
	if due == nil {
		return nil, nil
	}
	return &ResourceRemovalReconcile{
		Command: due.Command,
		Result:  due.Result,
		Stage:   due.Stage,
	}, nil
}

// ResourceRemovalOutcome returns a definitive terminal result for the exact
// operation named by a durable cluster removal marker. Ambiguous entries are never
// returned, and the caller must still verify that the marker names this command.
func (e *ManagedEngine) ResourceRemovalOutcome(ctx context.Context, operationID string) (*ResourceRemovalReconcile, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !identifier.MatchString(operationID) {
		return nil, errors.New("invalid resource removal operation ID")
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock(lock)
	js, err := e.journals()
	if err != nil {
		return nil, err
	}
	for i := range js {
		j := &js[i]
		if j.Command.OperationID != operationID || !isResourceRemovalCommand(j.Command) || j.Result.ObservedAt.IsZero() {
			continue
		}
		if j.Result.Status != "succeeded" && !(j.Result.Status == "failed" && j.Stage == "removal-refused") {
			return nil, nil
		}
		return &ResourceRemovalReconcile{
			Command: j.Command,
			Result:  j.Result,
			Stage:   j.Stage,
		}, nil
	}
	return nil, nil
}

func isResourceRemovalCommand(c protocol.Command) bool {
	request := c.ResourceLifecycle
	return request != nil && request.Action == "remove" &&
		((c.Kind == "network-remove" && request.Resource == "network") ||
			(c.Kind == "media-remove" && request.Resource == "media"))
}

func nextResourceRemovalReconcile(js []managedJournal, now time.Time, clusterID, hostID string) *managedJournal {
	var due *managedJournal
	for i := range js {
		j := &js[i]
		request := j.Command.ResourceLifecycle
		if !isResourceRemovalCommand(j.Command) ||
			request.ClusterID != clusterID || request.HostID != hostID ||
			(j.Result.Status != "pending" && j.Result.Status != "needs_attention" && !(j.Result.Status == "failed" && j.Stage != "removal-refused")) ||
			j.Result.ObservedAt.IsZero() ||
			observedLately(j.Result.ObservedAt, now) {
			continue
		}
		if due == nil || j.Result.ObservedAt.Before(due.Result.ObservedAt) ||
			(j.Result.ObservedAt.Equal(due.Result.ObservedAt) && j.Command.OperationID < due.Command.OperationID) {
			due = j
		}
	}
	return due
}

func nextStorageReconcile(js []managedJournal, now time.Time) *managedJournal {
	var due *managedJournal
	for i := range js {
		j := &js[i]
		if (j.Result.Status != "pending" && j.Result.Status != "needs_attention") || !strings.HasPrefix(j.Command.Kind, "storage-") || observedLately(j.Result.ObservedAt, now) {
			continue
		}
		if due == nil || j.Result.ObservedAt.Before(due.Result.ObservedAt) || (j.Result.ObservedAt.Equal(due.Result.ObservedAt) && j.Command.OperationID < due.Command.OperationID) {
			due = j
		}
	}
	return due
}

// ReconcileRemoteVMCreateStopped settles one interrupted remote-storage creation only
// after the caller has revalidated its cluster execution admission.  It observes the durable
// stopped definition; it never recreates disks, starts a guest, or changes cluster permits.
// Remote storage is deliberately excluded from Applied's generic promotion because that
// report path cannot make the required current cluster-owner and storage-readiness checks.
func (e *ManagedEngine) ReconcileRemoteVMCreateStopped(ctx context.Context, validate func(context.Context, protocol.VMCreateSpec) error, beforeSettle func(protocol.VMCreateSpec) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	ctx, releaseLockScope := withManagedOperationsLock(ctx, e.stateDir)
	defer releaseLockScope()
	js, err := e.journals()
	if err != nil {
		return err
	}
	due := nextRemoteVMCreateReconcile(js, time.Now().UTC())
	if due == nil {
		return nil
	}
	// Re-read under the journal lock. A concurrent command may have settled it
	// after selection, and a stale snapshot must never be promoted.
	current, err := e.journals()
	if err != nil {
		return err
	}
	due = nextRemoteVMCreateReconcile(current, time.Now().UTC())
	if due == nil {
		return nil
	}
	j := *due
	// The observation activates a shared LVM VM's volumes; a VM left stopped gives them back.
	defer releaseStoppedVMVolumes(ctx, current, j.Command.VM.ID)
	err = validate(ctx, *j.Command.VM)
	validated := err == nil
	if j.Stage == "allocating" {
		if err == nil {
			settleUnappliedCreate(ctx, current, &j)
		} else {
			log.Printf("create of VM %s: its unfinished files stay until this host is confirmed as its owner: %v", j.Command.VM.ID, err)
			j.Result.Status = "needs_attention"
			if j.Result.Error == "" {
				j.Result.Error = errCreateInterruptedUnallocated + createFilesRemain
			}
		}
		j.Result.ObservedAt = time.Now().UTC()
		return e.saveReconciled(ctx, j)
	}
	if err == nil && (j.Stage == "starting" || j.Stage == "started") {
		// The definition was verified before the start was asked for; only the start is in doubt.
		if err = settleStart(ctx, &j); err == nil && beforeSettle != nil {
			err = beforeSettle(*j.Command.VM)
		}
		if err == nil {
			j.Result.Status, j.Result.Error = "succeeded", ""
		} else {
			j.Result.Status, j.Result.Error = "needs_attention", err.Error()
		}
		j.Result.ObservedAt = time.Now().UTC()
		return e.saveReconciled(ctx, j)
	}
	if err == nil {
		err = e.finishNVRAMInitialization(ctx, &j)
	}
	if err == nil {
		if err = ctx.Err(); err != nil {
			// Do not let a validation seam that returned after its deadline turn an
			// ambiguous definition into a healthy outcome.
			j.Result.Status, j.Result.Error = "needs_attention", err.Error()
			j.Result.ObservedAt = time.Now().UTC()
			return e.saveReconciled(ctx, j)
		}
		err = e.observer()(ctx, j, "shut off")
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil && beforeSettle != nil {
		err = beforeSettle(*j.Command.VM)
		if err == nil {
			err = ctx.Err()
		}
	}
	if err == nil {
		j.Result.Status, j.Result.Error, j.Stage = "succeeded", "", "defined"
		if j.Command.VM.StartAfterCreate && j.Start == "" {
			j.Start = startInterrupted
			j.StartOutcome = startOutcomeUncertainRequest
		}
	} else {
		j.Result.Status, j.Result.Error = "needs_attention", err.Error()
		if validated && ctx.Err() == nil {
			settleUndefinedCreate(ctx, current, &j)
		}
	}
	j.Result.ObservedAt = time.Now().UTC()
	return e.saveReconciled(ctx, j)
}

func nextRemoteVMCreateReconcile(js []managedJournal, now time.Time) *managedJournal {
	var due *managedJournal
	shared := sharedJournalsOf(js)
	for i := range js {
		j := &js[i]
		if j.Command.Kind != "vm-create" || j.Command.VM == nil || recoveryVMReservationRefusal(js, j.Command.VM.ID, "") != nil || (j.Result.Status != "pending" && j.Result.Status != "needs_attention") || observedLately(j.Result.ObservedAt, now) {
			continue
		}
		if (j.Stage != "allocating" && !createObservable(j.Stage)) || !createOnClusterStorage(shared, j) {
			continue
		}
		if due == nil || j.Result.ObservedAt.Before(due.Result.ObservedAt) || (j.Result.ObservedAt.Equal(due.Result.ObservedAt) && j.Command.OperationID < due.Command.OperationID) {
			due = j
		}
	}
	return due
}

// ReconcileRemoteVMUpdate settles one unresolved remote-storage vm-update after the caller has
// revalidated its cluster execution identity. Only then can Core complete guarded native steps,
// confirm the requested definition or undo a partial edit. The report path lacks this validation.
func (e *ManagedEngine) ReconcileRemoteVMUpdate(ctx context.Context, validate func(context.Context, protocol.VMCreateSpec) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	ctx, releaseLockScope := withManagedOperationsLock(ctx, e.stateDir)
	defer releaseLockScope()
	js, err := e.journals()
	if err != nil {
		return err
	}
	due := nextRemoteVMUpdateReconcile(js, time.Now().UTC())
	if due == nil {
		return nil
	}
	j := *due
	// The observation activates a shared LVM VM's volumes; a VM left stopped gives them back.
	defer releaseStoppedVMVolumes(ctx, js, j.Command.VM.ID)
	err = validate(ctx, *j.Command.VM)
	validated := err == nil
	if validated && j.Stage == editCleanupStage {
		return e.finishEditCleanup(ctx, js, &j)
	}
	usbUpdate := j.Stage == usbUpdateStage
	if err == nil {
		err = ctx.Err()
	}
	rehomePending := len(j.RehomedDisks) > 0 && (j.Stage == "allocating" || j.Stage == "defining" || j.Stage == "detaching")
	movePending := firmwareMovePending(j)
	if err == nil && !rehomePending && !movePending {
		err = e.finishUpdateFirmware(ctx, &j)
	}
	if err == nil && rehomePending {
		err = e.finishRehomedDisksUpdate(ctx, &j, js)
	}
	if err == nil && movePending {
		err = e.finishFirmwareMigrationUpdate(ctx, &j, js)
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil && usbUpdate {
		err = e.finishUSBUpdate(ctx, &j, js)
	} else if err == nil {
		err = e.observer()(ctx, j, updateState(j))
	}
	if err == nil {
		err = e.settleFirmwareMigration(ctx, &j, js)
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		j.Result.Status, j.Result.Error, j.Stage = "succeeded", "", "defined"
	} else {
		j.Result.Status, j.Result.Error = "needs_attention", err.Error()
		if validated {
			settleUnappliedMigration(ctx, js, &j)
			settleUnappliedUpdate(ctx, js, &j)
			e.undoInterruptedUpdate(ctx, js, &j, err)
		}
	}
	j.Result.ObservedAt = time.Now().UTC()
	return e.saveReconciled(ctx, j)
}

func nextRemoteVMUpdateReconcile(js []managedJournal, now time.Time) *managedJournal {
	var due *managedJournal
	for i := range js {
		j := &js[i]
		if j.Command.Kind != "vm-update" || j.Command.VM == nil || recoveryVMReservationRefusal(js, j.Command.VM.ID, "") != nil || (!updateObservable(j.Stage) && j.Stage != editCleanupStage && j.Stage != "allocating" && j.Stage != firmwareMovingStage && !firmwareUpdatePending(*j)) || (j.Result.Status != "pending" && j.Result.Status != "needs_attention") || !promotionUsesRemoteStorage(js, *j) || observedLately(j.Result.ObservedAt, now) {
			continue
		}
		// A later success of the same or a newer revision (for example an operator retry) owns
		// the definition now; observing it would relabel this attempt's history.
		superseded := false
		for k := range js {
			p := &js[k]
			if p.Result.Status == "succeeded" && (p.Command.Kind == "vm-create" || p.Command.Kind == "vm-update") && p.Command.VM != nil && p.Command.VM.ID == j.Command.VM.ID && p.Command.VM.Revision >= j.Command.VM.Revision {
				superseded = true
				break
			}
		}
		if superseded {
			continue
		}
		if due == nil || j.Result.ObservedAt.Before(due.Result.ObservedAt) || (j.Result.ObservedAt.Equal(due.Result.ObservedAt) && j.Command.OperationID < due.Command.OperationID) {
			due = j
		}
	}
	return due
}

const errEditNotSaved = "The change was not saved. The VM keeps its previous settings. Try again; if that fails too, check the Core log on its host."

// settleUnappliedUpdate fails an edit that updateProvenUnapplied proves never changed the VM. Right
// after a define, only an error libvirt answered allows that: after any other, libvirt may still
// save the definition.
func settleUnappliedUpdate(ctx context.Context, js []managedJournal, j *managedJournal) {
	if j.Command.Kind != "vm-update" || j.LiveDiskRequested || len(j.EditArtifacts) != 0 || isDiskMigration(*j) || ctx.Err() != nil || !updateProvenUnapplied(ctx, js, *j) {
		return
	}
	if j.Stage == secureBootVariablesStage {
		if err := removeSecureBootTemporary(j.SecureBootNVRAM, j.SecureBootTemporary); err != nil {
			return
		}
		log.Printf("change of VM %s: Secure Boot was not changed: %s", j.Command.VM.ID, j.Result.Error)
	}
	j.Result.Status, j.UnappliedObserved = "failed", true
	j.Result.Error = errEditNotSaved
}

// updateProvenUnapplied reports whether an update interrupted at allocation, define or a live
// attachment left the shut-off VM exactly on its single succeeded predecessor definition. A
// running guest, a rename, a disk that already grew or any other difference stays ambiguous. An
// edit that only grows disks has its predecessor's definition, so the disks' sizes alone decide, on
// a running guest too: libvirt reads them only after a resize it was still doing.
func updateProvenUnapplied(ctx context.Context, js []managedJournal, j managedJournal) bool {
	if (j.Stage != "allocating" && j.Stage != "defining" && j.Stage != "attaching" && j.Stage != "tpm-rolled-back" && j.Stage != secureBootVariablesStage) || len(j.Domain) == 0 {
		return false
	}
	if j.Stage == secureBootVariablesStage {
		if digest, _, _, _, err := secureBootStore(ctx, j.SecureBootNVRAM); err != nil || digest != j.SecureBootBefore {
			return false
		}
	}
	for _, move := range j.RehomedDisks {
		srcExists, err := managedDiskPathExists(ctx, move.Source)
		if err != nil || !srcExists {
			return false
		}
		dstExists, err := managedDiskPathExists(ctx, move.Dest)
		if err != nil || dstExists {
			return false
		}
	}
	if hasFirmwareMove(j) {
		if j.FirmwareMoveNewNVRAM != "" {
			if exists, err := managedDiskPathExists(ctx, j.FirmwareMoveNewNVRAM); err != nil || exists {
				return false
			}
		}
		if j.FirmwareMoveNewTPM != "" {
			if tpmContainer(j.FirmwareMoveNewTPM) {
				if exists, err := tpmContainerExists(ctx, j.FirmwareMoveNewTPM); err != nil || exists {
					return false
				}
			} else if entries, err := os.ReadDir(j.FirmwareMoveNewTPM); err == nil && len(entries) > 0 {
				return false
			}
		}
	}
	var previous *managedJournal
	for i := range js {
		p := &js[i]
		if p.Result.Status != "succeeded" || (p.Command.Kind != "vm-create" && p.Command.Kind != "vm-update") || p.Command.VM == nil || p.Command.VM.ID != j.Command.VM.ID || p.Command.VM.Revision != j.Command.VM.Revision-1 {
			continue
		}
		if previous != nil {
			return false
		}
		previous = p
	}
	if previous == nil || len(previous.Domain) == 0 {
		return false
	}
	state, err := managedVirsh(ctx, "domstate", j.Command.VM.ID)
	if err != nil {
		return false
	}
	current := strings.TrimSpace(string(state))
	b, err := managedVirsh(ctx, "dumpxml", j.Command.VM.ID, "--inactive")
	if err != nil || validateEditedDefinition(b, previous.Domain, previous.Command.VM.USBDevices) != nil {
		return false
	}
	// Disks grow before the definition changes, and it does not hold their size.
	grows, kept, _ := diskGrowth(ctx, *previous.Command.VM, j, current == "running")
	if validateAppliedEdit(b, previous.Domain, j.Domain, previous.Command.VM.USBDevices, j.Command.VM.USBDevices) != nil {
		return current == "shut off" && kept == grows
	}
	return (current == "shut off" || current == "running") && grows > 0 && kept == grows
}

// diskGrowth counts the disks an edit grows, and those of them seen at their previous and at their
// new size.
func diskGrowth(ctx context.Context, prev protocol.VMCreateSpec, j managedJournal, running bool) (grows, kept, grown int) {
	next := j.Command.VM.Disks
	for i, d := range next {
		old := slices.IndexFunc(prev.Disks, func(o protocol.VMDisk) bool { return o.Name == d.Name })
		if old < 0 || d.SizeGiB <= prev.Disks[old].SizeGiB {
			continue
		}
		grows++
		if len(j.Disks) != len(next) || len(j.Targets) != len(next) {
			continue
		}
		have, err := diskVirtualBytes(ctx, j.Command.VM.ID, j.Disks[i], j.Targets[i], running)
		switch {
		case err != nil:
		case have == uint64(prev.Disks[old].SizeGiB)<<30:
			kept++
		case have == uint64(d.SizeGiB)<<30:
			grown++
		}
	}
	return grows, kept, grown
}

type finishUpdateKey struct{}

// WithFinishUpdate makes Execute of an interrupted vm-update apply it again from its journal
// entry when nothing settles it. Unless the operator asked, which is the same edit sent again, it
// does so only for a grown disk with all that growthProven names.
func WithFinishUpdate(ctx context.Context, asked bool) context.Context {
	return context.WithValue(ctx, finishUpdateKey{}, asked)
}

// resumableUpdate reports an unsettled edit whose steps can all be repeated: update compares each
// with what the host holds. A later change of the VM, a moved disk or moved firmware state has its
// own recovery.
func resumableUpdate(js []managedJournal, j managedJournal) bool {
	if j.Command.Kind != "vm-update" || j.Command.VM == nil || j.Result.Status != "pending" && j.Result.Status != "needs_attention" ||
		!slices.Contains([]string{"validating", "allocating", "defining", "attaching"}, j.Stage) ||
		j.Command.DiskDetach != nil || j.Command.DiskAttach != nil || len(j.RehomedDisks) > 0 || hasFirmwareMove(j) {
		return false
	}
	current, err := managedCurrent(js, j.Command.VM.ID)
	return err == nil && current.Command.VM.Revision == j.Command.VM.Revision-1
}

// growthProven reports that an interrupted edit which grew a disk can be finished unasked: the VM
// is off, its saved definition is the one the edit started from, and each disk the edit grows is
// at its previous or its new size. An edit that grew none is settled as not applied instead.
func growthProven(ctx context.Context, js []managedJournal, j managedJournal) bool {
	previous, err := managedCurrent(js, j.Command.VM.ID)
	if err != nil || len(previous.Domain) == 0 || j.Stage == "validating" {
		return false
	}
	if state, err := managedVirsh(ctx, "domstate", j.Command.VM.ID); err != nil || strings.TrimSpace(string(state)) != "shut off" {
		return false
	}
	b, err := managedVirsh(ctx, "dumpxml", j.Command.VM.ID, "--inactive")
	if err != nil || validateEditedDefinition(b, previous.Domain, previous.Command.VM.USBDevices) != nil ||
		activateVMVolumes(ctx, js, *previous.Command.VM, "ey") != nil {
		return false
	}
	grows, kept, grown := diskGrowth(ctx, *previous.Command.VM, j, false)
	return grown > 0 && kept+grown == grows
}

// undoRename gives a stopped VM back the name it had, when the interrupted edit had already renamed
// it: the edit's own checks expect the VM as it was.
func undoRename(ctx context.Context, js []managedJournal, v protocol.VMCreateSpec) error {
	previous, err := managedCurrent(js, v.ID)
	if err != nil || previous.Command.VM.Name == v.Name {
		return err
	}
	domain, err := dumpManagedDomain(ctx, v.ID, false)
	if err != nil || domain.Name != v.Name {
		return err
	}
	_, err = managedVirsh(ctx, "domrename", v.ID, "--", previous.Command.VM.Name)
	return err
}

// finishUpdate applies the interrupted edit j again. One that fails keeps needing attention: what
// it already changed stays.
func (e *ManagedEngine) finishUpdate(ctx context.Context, j managedJournal, js []managedJournal) (protocol.Result, error) {
	js = slices.DeleteFunc(slices.Clone(js), func(o managedJournal) bool { return o.Command.OperationID == j.Command.OperationID })
	defer releaseStoppedVMVolumes(ctx, js, j.Command.VM.ID)
	err := admissionFenced(ctx)
	if err == nil {
		j.Result.Status, j.Result.Error, j.Result.ObservedAt = "pending", "", time.Now().UTC()
		if err := e.save(j); err != nil {
			return j.Result, err
		}
		if err = undoRename(ctx, js, *j.Command.VM); err == nil {
			err = e.update(ctx, &j, js)
		}
		if err != nil {
			// The entry as the last step saved it: update changes it before it saves.
			saved, readErr := e.readJournal(j.Command.OperationID + ".json")
			if readErr != nil {
				return j.Result, readErr
			}
			j = saved
		}
	}
	if err == nil {
		j.Result.Status, j.Result.Error = "succeeded", ""
	} else {
		j.Result.Status, j.Result.Error = "needs_attention", err.Error()
	}
	j.Result.ObservedAt = time.Now().UTC()
	return j.Result, e.saveReconciled(ctx, j)
}

// InterruptedGrowths lists the requests of edits that grew a disk, were interrupted and may be
// finished unasked, for VMs that are off. Execute with WithFinishUpdate checks the rest.
func (e *ManagedEngine) InterruptedGrowths(ctx context.Context) ([]protocol.Command, error) {
	js, err := e.journals()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		return nil, err
	}
	var requests []protocol.Command
	for _, j := range js {
		if executing(j.Command.OperationID) || !resumableUpdate(js, j) || !growsDisk(js, *j.Command.VM) {
			continue
		}
		if state, err := ManagedVMState(ctx, j.Command.VM.ID); err != nil || state != "shut off" {
			continue
		}
		requests = append(requests, journaledRequest(j))
	}
	return requests, nil
}

// ErrOperationIDReused refuses a request whose operation ID an earlier, different request holds.
var ErrOperationIDReused = errors.New("operation ID already belongs to different input")

// InterruptedUpdate returns the interrupted edit that c asks for again under another operation ID.
// The edit's entry keeps that ID before anything is changed, so c delivered again finds the same
// edit however it ended.
func (e *ManagedEngine) InterruptedUpdate(ctx context.Context, c protocol.Command) (protocol.Command, bool, error) {
	if c.Kind != "vm-update" || c.VM == nil {
		return protocol.Command{}, false, nil
	}
	find := func() (*managedJournal, error) {
		js, err := e.journals()
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if err != nil || slices.ContainsFunc(js, func(j managedJournal) bool { return j.Command.OperationID == c.OperationID }) {
			return nil, err
		}
		want, _ := json.Marshal(c)
		var found *managedJournal
		for i, j := range js {
			if j.Command.Kind != "vm-update" || j.Command.VM == nil {
				continue
			}
			request := journaledRequest(j)
			request.OperationID = c.OperationID
			got, _ := json.Marshal(request)
			if slices.Contains(j.Repeats, c.OperationID) {
				if !bytes.Equal(got, want) {
					return nil, ErrOperationIDReused
				}
				return &js[i], nil
			}
			if bytes.Equal(got, want) && !executing(j.Command.OperationID) && resumableUpdate(js, j) && (found == nil || j.Result.ObservedAt.After(found.Result.ObservedAt)) {
				found = &js[i]
			}
		}
		return found, nil
	}
	found, err := find()
	if err != nil || found == nil {
		return protocol.Command{}, false, err
	}
	if !slices.Contains(found.Repeats, c.OperationID) {
		lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
		if err != nil {
			return protocol.Command{}, false, err
		}
		defer unlock(lock)
		if found, err = find(); err != nil || found == nil {
			return protocol.Command{}, false, err
		}
		found.Repeats = append(found.Repeats, c.OperationID)
		if err := e.save(*found); err != nil {
			return protocol.Command{}, false, err
		}
	}
	return journaledRequest(*found), true, nil
}

// UpdateSucceeded reports whether the edit journaled under operationID was made on this host.
func (e *ManagedEngine) UpdateSucceeded(operationID string) bool {
	j, err := e.readJournal(operationID + ".json")
	return err == nil && j.Command.Kind == "vm-update" && j.Result.Status == "succeeded"
}

func growsDisk(js []managedJournal, next protocol.VMCreateSpec) bool {
	current, err := managedCurrent(js, next.ID)
	return err == nil && requestsDiskGrowth(*current.Command.VM, next)
}

func requestsDiskGrowth(current, next protocol.VMCreateSpec) bool {
	return slices.ContainsFunc(next.Disks, func(d protocol.VMDisk) bool {
		return slices.ContainsFunc(current.Disks, func(o protocol.VMDisk) bool { return o.Name == d.Name && d.SizeGiB > o.SizeGiB })
	})
}

func executing(operationID string) bool {
	inFlight.Lock()
	defer inFlight.Unlock()
	return inFlight.ids[operationID]
}

// journaledRequest is the exact request before any master normalization.
func journaledRequest(j managedJournal) protocol.Command {
	if j.OriginalCommand != nil {
		return deepCopy(*j.OriginalCommand)
	}
	return deepCopy(j.Command)
}

// managedIdentity is the resource ID and operator name a command addresses.
func managedIdentity(c protocol.Command) (string, string) {
	switch c.Kind {
	case "bond-create", "bond-update", "bond-remove", "bond-local-create", "bond-local-update", "bond-local-remove", "bond-local-rehome", "bond-adopt":
		if c.Bond != nil {
			return c.Bond.Bond.ID, c.Bond.Bond.Name
		}
	case "storage-register":
		return c.Storage.ID, c.Storage.Name
	case "storage-update", "storage-recheck", "storage-detach":
		if c.StorageLifecycle != nil {
			return c.StorageLifecycle.RepositoryID, ""
		}
	case "network-remove", "network-update", "network-map", "media-remove":
		if c.ResourceLifecycle != nil {
			return c.ResourceLifecycle.ResourceID, c.ResourceLifecycle.Name
		}
	case "storage-credential-retire":
		if c.CredentialRetire != nil {
			return c.CredentialRetire.Receipt, ""
		}
	case "network-register":
		return c.Network.ID, c.Network.Name
	case "iso-import":
		return c.Media.ID, c.Media.Name
	case "vm-create", "vm-update":
		return c.VM.ID, c.VM.Name
	case "snapshot-create", "snapshot-revert", "snapshot-delete":
		return c.VM.ID, c.Snapshot.Name
	case "vm-power":
		return c.Power.VMID, ""
	case "vm-delete":
		return c.Delete.VMID, ""
	case "vm-media":
		return c.VMMedia.VMID, ""
	case "vm-disk-detach", "vm-disk-migrate":
		return c.DiskDetach.VMID, ""
	case "vm-disk-attach":
		return c.DiskAttach.VMID, ""
	case "vm-release-retained":
		return c.ReleaseRetained.VMID, ""
	}
	return "", ""
}

// domains lists the persistent domains libvirt holds; nil when it cannot answer, which
// proves nothing about any VM.
func domains(ctx context.Context) map[string]bool {
	b, err := managedVirsh(ctx, "list", "--all", "--uuid")
	if err != nil {
		return nil
	}
	out := map[string]bool{}
	for _, id := range strings.Fields(string(b)) {
		out[strings.ToLower(id)] = true
	}
	return out
}

// promote reconciles completed ISO publications and interrupted VM creates
// and updates without waiting for a replacement Controller to resend them.
// Check each entry at most once a minute and skip a round if an operation
// holds the journal lock.
//
// A matching persistent definition confirms the edit. For interrupted starts,
// settleStart checks libvirt and records skipped starts without starting a guest.
// USB changes resume their guarded transaction to prove attachment or removal
// because persistent definitions tolerate missing devices.
func (e *ManagedEngine) promote(ctx context.Context, js []managedJournal, running map[string]bool) []managedJournal {
	promoted := e.promoteShared(ctx, sharedJournalsOf(js), running)
	out := make([]managedJournal, len(promoted))
	for i, j := range promoted {
		out[i] = *j
	}
	return out
}

func (e *ManagedEngine) promoteShared(ctx context.Context, js []*managedJournal, running map[string]bool) []*managedJournal {
	var due []int
	for i, j := range js {
		if j.Command.VM != nil && recoveryVMReservationRefusalShared(js, j.Command.VM.ID, "") != nil {
			continue
		}
		undefinedCreate := j.Command.Kind == "vm-create" && (j.Stage == "validating" || j.Stage == "allocating")
		remote := promotionUsesRemoteStorageShared(js, j)
		if j.Command.Kind == "vm-create" {
			remote = j.Stage != "validating" && createOnClusterStorage(js, j)
		}
		if remote {
			continue
		}
		observable := undefinedCreate || (j.Command.Kind == "iso-import" && j.Command.Media.URL != "" && j.MediaPath != "") || (j.Command.Kind == "vm-create" && createObservable(j.Stage)) || (j.Command.Kind == "vm-update" && (updateObservable(j.Stage) || j.Stage == editCleanupStage || j.Stage == "allocating" || firmwareUpdatePending(*j)))
		if observable && (j.Result.Status == "needs_attention" || j.Result.Status == "pending") && !running[j.Command.OperationID] && !observedLately(j.Result.ObservedAt, time.Now()) {
			due = append(due, i)
		}
	}
	if len(due) == 0 {
		return js
	}
	lock, err := e.lockBriefly(ctx)
	if err != nil || lock == nil {
		return js
	}
	defer unlock(lock)
	observe := e.observer()
	lockedJournals, err := e.journals()
	if err != nil {
		return js
	}
	out := slices.Clone(js)
	for _, i := range due {
		// Re-read under the lock: the entry may have moved on since it was listed.
		j, err := e.readJournal(out[i].Command.OperationID + ".json")
		if err != nil || (j.Result.Status != "needs_attention" && j.Result.Status != "pending") {
			continue
		}
		if j.Command.VM != nil && recoveryVMReservationRefusal(lockedJournals, j.Command.VM.ID, "") != nil {
			continue
		}
		if j.Command.Kind == "vm-update" && firmwareUpdatePending(j) {
			current, err := managedCurrent(lockedJournals, j.Command.VM.ID)
			if err != nil || current.Command.VM.Revision != j.Command.VM.Revision-1 {
				continue
			}
		}
		if j.Stage == editCleanupStage {
			if e.finishEditCleanup(ctx, lockedJournals, &j) == nil {
				saved := j
				out[i] = &saved
			}
			continue
		}
		if j.Command.Kind == "vm-create" && j.Stage == "validating" {
			// No observation needed: the journal stage alone proves nothing was created.
			j.Result.Status, j.Result.Error = "failed", errCreateInterruptedUnallocated
			j.Result.ObservedAt = time.Now().UTC()
			if e.saveReconciled(ctx, j) == nil {
				saved := j
				out[i] = &saved
			}
			continue
		}
		if j.Command.Kind == "vm-create" && j.Stage == "allocating" {
			settleUnappliedCreate(ctx, lockedJournals, &j)
			j.Result.ObservedAt = time.Now().UTC()
			if e.saveReconciled(ctx, j) == nil {
				saved := j
				out[i] = &saved
			}
			continue
		}
		if j.Command.Kind == "iso-import" {
			err = verifyImportedISO(ctx, j)
			if err != nil {
				_ = os.Remove(j.MediaPath + ".partial")
			}
		} else if j.Stage == "starting" || j.Stage == "started" {
			err = settleStart(ctx, &j)
		} else if j.Stage == usbUpdateStage {
			err = e.finishUSBUpdate(ctx, &j, lockedJournals)
			if err == nil {
				j.Stage = "defined"
			}
		} else if j.Command.Kind == "vm-update" && len(j.RehomedDisks) > 0 && (j.Stage == "allocating" || j.Stage == "defining" || j.Stage == "detaching") {
			if err = e.finishRehomedDisksUpdate(ctx, &j, lockedJournals); err == nil {
				if err = observe(ctx, j, updateState(j)); err == nil {
					j.Stage = "defined"
				}
			}
		} else if err = e.finishUpdateFirmware(ctx, &j); err == nil {
			err = observe(ctx, j, updateState(j))
			if err == nil {
				j.Stage = "defined"
				if j.Command.Kind == "vm-create" && j.Command.VM.StartAfterCreate && j.Start == "" {
					j.Start = startInterrupted
					j.StartOutcome = startOutcomeUncertainRequest
				}
			}
		}
		if err == nil {
			j.Result.Status, j.Result.Error = "succeeded", ""
		} else {
			j.Result.Status, j.Result.Error = "needs_attention", err.Error()
			settleUnappliedMigration(ctx, lockedJournals, &j)
			settleUnappliedUpdate(ctx, lockedJournals, &j)
			e.undoInterruptedUpdate(ctx, lockedJournals, &j, err)
			settleUndefinedCreate(ctx, lockedJournals, &j)
		}
		j.Result.ObservedAt = time.Now().UTC()
		if e.saveReconciled(ctx, j) == nil {
			saved := j
			out[i] = &saved
		}
	}
	return out
}

func promotionUsesRemoteStorage(js []managedJournal, j managedJournal) bool {
	return promotionUsesRemoteStorageShared(sharedJournalsOf(js), &j)
}

func promotionUsesRemoteStorageShared(js []*managedJournal, j *managedJournal) bool {
	if j.Command.VM == nil {
		return false
	}
	isRemote := func(storageID string) bool {
		if storageID == "" {
			return false
		}
		s, err := managedStorageShared(js, storageID)
		return err == nil && s.StorageKind() != protocol.StorageKindLocal
	}
	for _, d := range j.Command.VM.Disks {
		if isRemote(d.StorageID) {
			return true
		}
	}
	if j.Command.DiskAttach != nil && isRemote(j.Command.DiskAttach.StorageID) {
		return true
	}
	if j.Command.DiskDetach != nil {
		for _, prev := range js {
			if prev.Result.Status == "succeeded" && (prev.Command.Kind == "vm-create" || prev.Command.Kind == "vm-update") &&
				prev.Command.VM != nil && prev.Command.VM.ID == j.Command.VM.ID && prev.Command.VM.Revision == j.Command.VM.Revision-1 {
				for _, d := range prev.Command.VM.Disks {
					if d.Name == j.Command.DiskDetach.DiskName && isRemote(d.StorageID) {
						return true
					}
				}
			}
		}
	}
	if hasFirmwareMove(*j) {
		return true
	}
	if len(j.RehomedDisks) > 0 {
		repositories := storageProjectionShared(js)
		for _, move := range j.RehomedDisks {
			for _, path := range []string{move.Source, move.Dest} {
				if _, _, ok := lvmAnyVolumeOf(path); ok {
					return true
				}
				if s, err := storageStartupRepository(path, repositories); err == nil && s.StorageKind() != protocol.StorageKindLocal {
					return true
				}
			}
		}
	}
	return false
}

// errCreateInterruptedUnallocated settles a vm-create interrupted while validating: create saves
// "allocating" before its first VM-specific effect, so nothing was created and the name is free.
const errCreateInterruptedUnallocated = "creation was interrupted before the VM existed; create it again"

const createFilesRemain = "; Core will retry removing its unfinished files"

// createFilesUnknown replaces createFilesRemain where only the VM's folder can show that the storage
// is there.
const createFilesUnknown = "; Core cannot tell whether its unfinished files are gone. Check that the storage is mounted and has the VM's folder, even an empty one"

var errCreateFilesUnknown = errors.New("the storage has no recorded filesystem and the VM's folder is not on it")

// settleUnappliedCreate fails a creation that stopped while allocating and removes the files it
// made. Create saves "defining" before it asks libvirt for the VM, so the stage proves the VM never
// existed; a VM libvirt lists under this ID all the same, or storage that is not there, leaves the
// creation unsettled.
func settleUnappliedCreate(ctx context.Context, js []managedJournal, j *managedJournal) {
	if j.Command.Kind != "vm-create" || j.Stage != "allocating" {
		return
	}
	reason := strings.TrimSuffix(strings.TrimSuffix(j.Result.Error, createFilesRemain), createFilesUnknown)
	if reason == "" {
		reason = errCreateInterruptedUnallocated
	}
	if err := removeCreatedFiles(ctx, js, *j); err != nil {
		log.Printf("create of VM %s: cannot remove its unfinished files: %v", j.Command.VM.ID, err)
		j.Result.Status, j.Result.Error = "needs_attention", reason+createFilesRemain
		if errors.Is(err, errCreateFilesUnknown) {
			j.Result.Error = reason + createFilesUnknown
		}
		return
	}
	j.Stage, j.CreatedFiles = "validating", nil
	j.Result.Status, j.Result.Error = "failed", reason
}

// settleUndefinedCreate also fails a creation that stopped while defining, once libvirt answers that
// it has no such VM. Only a later observation may call it: right after a failed define, libvirt may
// still finish it. A restore has no files of its own recorded and drives its definition itself.
func settleUndefinedCreate(ctx context.Context, js []managedJournal, j *managedJournal) {
	if j.Command.Kind != "vm-create" || j.Stage != "defining" || j.BackupRestore || len(j.CreatedFiles) < len(j.Disks) {
		return
	}
	if defined := domains(ctx); defined == nil || defined[strings.ToLower(j.Command.VM.ID)] {
		return
	}
	j.Stage, j.Result.Error = "allocating", ""
	settleUnappliedCreate(ctx, js, j)
}

func removeCreatedFiles(ctx context.Context, js []managedJournal, j managedJournal) error {
	defined := domains(ctx)
	if defined == nil || defined[strings.ToLower(j.Command.VM.ID)] {
		return errors.New("libvirt does not confirm that the VM was never defined")
	}
	targets, _, err := managedDiskPlan(js, *j.Command.VM)
	if err != nil {
		return err
	}
	// Storage that is not there, before or after, would make the files look already removed.
	// Storage registered without its filesystem's identity is there while it has the VM's folder.
	there := func(removed bool) error {
		for _, t := range targets {
			s, err := managedStorage(js, t.ID)
			switch {
			case err != nil || len(j.CreatedFiles) == 0:
			case filesystemRecorded(s):
				err = storageHoldsItsFiles(ctx, s)
			case !removed:
				if exists, statErr := managedDiskPathExists(ctx, t.Dir); statErr != nil {
					err = statErr
				} else if !exists {
					err = errCreateFilesUnknown
				}
			}
			if err == nil && t.VolumeGroup == "" {
				err = managedRepositorySubdir(ctx, js, t.ID, filepath.Dir(t.Dir))
			}
			if err != nil {
				return err
			}
		}
		return nil
	}
	if err := there(false); err != nil {
		return err
	}
	for _, path := range j.CreatedFiles {
		_, _, volume := lvmVolumeOf(path)
		switch {
		case tpmContainer(path):
			err = errors.Join(removeTPMContainer(ctx, nvramCopyPartial(path)), removeTPMContainer(ctx, path))
		case volume:
			err = lvmRemoveVolume(ctx, path)
		default:
			if err = os.Remove(path); errors.Is(err, os.ErrNotExist) {
				err = nil
			}
		}
		if err != nil {
			return err
		}
	}
	for _, t := range targets {
		if t.VolumeGroup == "" {
			if err := removeEmptyVMFolder(t.Dir); err != nil {
				return err
			}
		}
	}
	return there(true)
}

// createOnClusterStorage reports a creation on storage other hosts share. It is settled, and its
// files removed, only after the cluster master confirms this host still owns the VM; storage of this
// host alone needs no such answer. Storage that is no longer registered may have been shared.
func createOnClusterStorage(js []*managedJournal, j *managedJournal) bool {
	return slices.ContainsFunc(j.Command.VM.Disks, func(d protocol.VMDisk) bool {
		s, err := managedStorageShared(js, d.StorageID)
		if err != nil {
			return j.Stage == "allocating"
		}
		return protocol.IsClusterSharedStorage(s)
	})
}

// createObservable reports whether a vm-create stage has a definition to observe.
func createObservable(stage string) bool {
	return stage == "defining" || stage == nvramInitializationStage || stage == "defined" || stage == "starting" || stage == "started"
}

// updateObservable reports whether a vm-update stage has a definition to observe.
func updateObservable(stage string) bool {
	return stage == "ejecting-media" || stage == "defining" || stage == "detaching" || stage == nvramInitializationStage || stage == secureBootDefiningStage || stage == firmwareCleaningStage || stage == "attaching" || stage == usbUpdateStage || stage == "defined"
}

// updateState is the libvirt state an interrupted operation left the guest in: an edit
// applied live began with it running, as may one still growing its disks; the USB transaction
// separately verifies its current state.
func updateState(j managedJournal) string {
	if j.Command.Kind == "vm-update" && (j.Stage == "allocating" || j.Stage == "attaching" || j.Stage == usbUpdateStage) {
		return "running"
	}
	return "shut off"
}

// settleStart resolves an automatic start whose outcome the journal never recorded: the
// single request was issued or interrupted, and libvirt's state says which. A recorded
// outcome, started or the failure reason, is kept.
func settleStart(ctx context.Context, j *managedJournal) error {
	if j.Start != "started" {
		if err := settleStartedUSB(ctx, j.Command.VM); err != nil {
			return err
		}
	}
	if j.Start != "" {
		if j.StartOutcome == "" {
			if j.Start == "started" {
				j.StartOutcome = startOutcomeStarted
			} else {
				j.StartOutcome = startOutcomeUncertainRequest
			}
		}
		j.Stage = "started"
		return nil
	}
	state, err := managedVirsh(ctx, "domstate", j.Command.VM.ID)
	if err != nil {
		return errors.New("VM state cannot be established after an interrupted start")
	}
	j.Start, j.StartOutcome, j.Stage = startInterrupted, startOutcomeUncertainRequest, "started"
	if strings.TrimSpace(string(state)) == "running" {
		j.Start, j.StartOutcome = "started", startOutcomeStarted
	}
	return nil
}
func managedSubdir(path string) error {
	if err := trustedManagedPath(filepath.Dir(path)); err != nil {
		return err
	}
	info, created, err := managedDirectory(path)
	if err != nil {
		return err
	}
	if created {
		return nil
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("managed path is not a directory")
	}
	return trustedManagedPath(path)
}

// managedDirectory creates a Core-owned directory with the intended traversal mode even
// when the agent service runs with UMask=0077. Existing directories are never chmodded here:
// on remote repositories their ownership and mode can be controlled by the storage server.
func managedDirectory(path string) (os.FileInfo, bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if err = os.Mkdir(path, 0711); err != nil {
			return nil, false, err
		}
		// The remote mount leaf may be writable by the storage server. Never chmod by
		// pathname after mkdir: an attacker could replace it with a symlink between
		// those calls. Open the newly created directory without following links, set
		// its mode through that descriptor, then prove the pathname still names it.
		fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			return nil, false, err
		}
		f := os.NewFile(uintptr(fd), path)
		defer f.Close()
		if err = f.Chmod(0711); err != nil {
			return nil, false, err
		}
		info, err = f.Stat()
		if err != nil {
			return nil, false, err
		}
		atPath, err := os.Lstat(path)
		if err != nil || atPath.Mode()&os.ModeSymlink != 0 || !os.SameFile(info, atPath) {
			return nil, false, errors.New("managed directory changed during creation")
		}
		return info, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, false, errors.New("managed directory uses a symlink")
	}
	return info, false, nil
}

// managedRepositorySubdir makes path and every missing folder between it and its repository
// root, as nex/vms/<vm> needs nex and nex/vms first. Local storage keeps its strict root-owned
// ancestry rule. Remote mounts are different: the verified mount leaf may be owned/mapped by
// the file server for libvirt-qemu, so only its trusted local parent and every no-symlink
// component are required.
func managedRepositorySubdir(ctx context.Context, js []managedJournal, id, path string) error {
	s, _, err := managedStorageByID(ctx, js, id, 0)
	if err != nil {
		return err
	}
	if s.StorageKind() == protocol.StorageKindLocal {
		if !strings.HasPrefix(path, s.Path+"/") || filepath.Clean(path) != path {
			return errors.New("managed storage directory escapes its repository")
		}
		p := s.Path
		for _, part := range strings.Split(strings.TrimPrefix(path, s.Path+"/"), "/") {
			p = filepath.Join(p, part)
			if err := managedSubdir(p); err != nil {
				return err
			}
		}
		return nil
	}
	root := remoteMountPath(s)
	// A ZFS repository registered at its dataset's own mount path sits directly beneath
	// storageMountRoot; it has no bind alias.
	if s.StorageKind() == protocol.StorageKindZFS && s.Source.ZFS != nil && s.Path == s.Source.ZFS.MountPath {
		root = s.Path
	}
	if !strings.HasPrefix(path, root+"/") || filepath.Clean(path) != path {
		return errors.New("managed storage directory escapes its repository mount")
	}
	if err := trustedManagedPath(filepath.Dir(root)); err != nil {
		return err
	}
	check := func(p string) error {
		info, _, err := managedDirectory(p)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("managed storage directory is unavailable or uses a symlink")
		}
		return nil
	}
	if err := check(root); err != nil {
		return err
	}
	p := root
	for _, part := range strings.Split(strings.TrimPrefix(path, root+"/"), "/") {
		p = filepath.Join(p, part)
		if err := check(p); err != nil {
			return err
		}
	}
	return nil
}
func (e *ManagedEngine) apply(ctx context.Context, j *managedJournal, js []managedJournal, fetch func(context.Context, string) (io.ReadCloser, error)) error {
	c := j.Command
	switch c.Kind {
	case "bond-create", "bond-update", "bond-remove":
		if !masterBondExecution(ctx) {
			return errors.New("bond desired state requires master authority admission")
		}
		return e.recordBondDesired(j, js)
	case "bond-local-create":
		if !localBondExecution(ctx) {
			return errors.New("bond apply requires local authority admission")
		}
		return e.createUnusedBond(ctx, j, js)
	case "bond-local-update":
		if !localBondExecution(ctx) {
			return errors.New("bond metadata update requires local authority admission")
		}
		if !e.localBondOwned(js, c.Bond.Bond, c.Bond.HostID) {
			return e.createUnusedBond(ctx, j, js)
		}
		status, err := e.observeManagedBondDesiredLocked(ctx, js, c.Bond.Bond, c.Bond.HostID)
		if err != nil {
			return e.updateUnusedBond(ctx, j, js)
		}
		status.OperationID, status.Action, status.Generation, status.AppliedRevision = c.OperationID, "update", c.Bond.Bond.Generation, c.Bond.Bond.Generation
		j.Result.Bond = &protocol.BondRegistration{Bond: c.Bond.Bond, OperationID: c.OperationID, Status: "succeeded", MemberAccess: []protocol.BondStatus{status}}
		return nil
	case "bond-local-rehome":
		if !localBondExecution(ctx) {
			return errors.New("bond rehome requires local authority admission")
		}
		marker, err := loadRetainedBondRehome(e)
		if err != nil || marker == nil || marker.NewCluster != c.Bond.Bond.ClusterID || marker.HostID != c.Bond.HostID {
			return errors.New("retained bond rehome authority is unavailable")
		}
		found := false
		for _, pair := range marker.Pairs {
			found = found || reflect.DeepEqual(pair.New, c.Bond.Bond)
		}
		if !found {
			return errors.New("retained bond does not match its accepted rehome")
		}
		status, err := e.observeManagedBondCurrentLocked(ctx, js, c.Bond.Bond, c.Bond.HostID)
		if err != nil {
			return err
		}
		status.OperationID, status.Action, status.Generation, status.AppliedRevision, status.ClusterID = c.OperationID, c.Bond.Action, c.Bond.Bond.Generation, c.Bond.Bond.Generation, c.Bond.Bond.ClusterID
		j.Result.Bond = &protocol.BondRegistration{Bond: c.Bond.Bond, OperationID: c.OperationID, Status: "succeeded", MemberAccess: []protocol.BondStatus{status}}
		return nil
	case "bond-local-remove":
		if !localBondExecution(ctx) {
			return errors.New("bond removal requires local authority admission")
		}
		return e.removeUnusedBond(ctx, j, js)
	case "vm-power":
		if c.Power.AfterOperationID != "" {
			ready := false
			for _, before := range js {
				if before.Command.OperationID != c.Power.AfterOperationID {
					continue
				}
				switch before.Command.Kind {
				case "vm-create", "vm-update", "vm-power", "vm-media":
					id, _ := managedIdentity(before.Command)
					if id != c.Power.VMID {
						return errors.New("the previous task belongs to another VM")
					}
					if before.Result.Status != "succeeded" {
						return fmt.Errorf("the previous task for this VM did not succeed (%s); check it before trying again", before.Result.Status)
					}
					ready = true
				case "snapshot-create", "snapshot-revert", "snapshot-delete":
					id, _ := managedIdentity(before.Command)
					if id != c.Power.VMID {
						return errors.New("the previous task belongs to another VM")
					}
					if c.Power.Action == "shutdown" || c.Power.Action == "force-stop" {
						ready = true
					} else if before.Result.Status == "succeeded" && before.RecoverySettled && before.RecoveryStage == "completed" && before.RecoveryOutcome == "completed" {
						ready = true
					} else {
						return errors.New("an earlier snapshot task for this VM is unfinished; only Shut down or Force stop work until it is settled")
					}
				}
				break
			}
			if !ready {
				return errors.New("the previous task for this VM is not on this host")
			}
		}
		var spec *protocol.VMCreateSpec
		if c.Power.Action == "start" {
			spec = effectivePowerSpec(js, c.Power.VMID)
			if spec != nil {
				if err := checkUSBClaims(ctx, *spec, js, false); err != nil {
					return err
				}
				for _, nic := range spec.NICs {
					network, err := managedNetwork(js, nic.NetworkID)
					if err != nil {
						return err
					}
					if network.Kind == "private" {
						if err := verifyPrivateVMNetwork(ctx, network, *spec); err != nil {
							return err
						}
					} else if network.Kind == "shared" {
						if err := verifyNetwork(ctx, network); err != nil {
							return err
						}
					}
				}
				if len(spec.Disks) > 0 {
					if err := ensureVMStorage(ctx, js, *spec, "ey"); err != nil {
						return err
					}
				}
				if err := ensureVMLeaseDefinition(ctx, js, *spec); err != nil {
					return err
				}
			}
		}
		if c.Power.Action == "start" || c.Power.Action == "reboot" || c.Power.Action == "force-reboot" {
			if cur, err := managedCurrent(js, c.Power.VMID); err == nil {
				if _, err := e.diskChains(ctx, js, cur); err != nil {
					return err
				}
			}
		}
		// Stage "powering" is persisted before the single virsh call so an interruption is
		// reconciled by observation instead of a second request.
		j.Stage, j.Result.ObservedAt = "powering", time.Now().UTC()
		if err := e.save(*j); err != nil {
			return err
		}
		if err := e.powerVM(ctx, *c.Power, spec); err != nil || c.Power.Action != "shutdown" || ctx.Value(powerRequestOnlyKey{}) != nil {
			return err
		}
		// The guest decides when it stops. Waiting here would hold the operations lock, and with
		// it every other command, so report what is known now and let Core's re-observation
		// settle the task when the VM is seen shut off.
		j.PowerRequestedAt = time.Now().UTC()
		if state, err := ManagedVMState(ctx, c.Power.VMID); err == nil && state == "shut off" {
			return nil
		}
		return guestShutdownPending{j.PowerRequestedAt}
	case "vm-media":
		// changeMedia persists Stage "changing-media" itself, immediately before its virsh
		// call: an interruption before that point issued nothing, so reconcile re-runs it.
		return e.changeMedia(ctx, j, js)
	case "storage-credential-retire":
		return retireStorageCredential(filepath.Dir(e.stateDir), c.CredentialRetire.Receipt, c.CredentialRetire.ClusterID, c.CredentialRetire.HostID, storageCredentialAttached(js, c.CredentialRetire.Receipt))
	case "storage-register":
		return e.registerStorage(ctx, j, js, c)
	case "storage-update", "storage-recheck", "storage-detach":
		v := c.StorageLifecycle
		current, err := managedStorage(js, v.RepositoryID)
		if err != nil {
			return err
		}
		if c.Kind == "storage-update" {
			if err := protocol.ValidateStorageUpdate(current, *v); err != nil {
				return err
			}
		}
		if v.Action != "recheck" && current.Generation != v.ExpectedGeneration {
			return errors.New("the storage changed since it was loaded; refresh and try again")
		}
		switch v.Action {
		case "recheck":
			if err := repairStaleRemoteMount(ctx, js, current); err != nil {
				return err
			}
			startRemoteMount(ctx, current)
			pathErr := reconnectISCSIPaths(ctx, current)
			if _, err := managedStorageReady(ctx, current, 0); err != nil {
				return err
			}
			return pathErr
		case "detach":
			if err := e.verifyStorageVMChains(ctx, js, current.ID, func(vmID string) { releaseStoppedVMVolumes(ctx, js, vmID) }); err != nil {
				return err
			}
			if err := storageDetachRefusal(js, current.ID); err != nil {
				return err
			}
			if current.StorageKind() == protocol.StorageKindNFS {
				if err := leaveRepositoryLockspaces(ctx, current); err != nil {
					return err
				}
			}
			credentialRoot := filepath.Join(filepath.Dir(e.stateDir), credentialDirectory)
			if err := storageDetachAt(ctx, current, credentialRoot); err != nil {
				return err
			}
			// Same lifecycle as registering a password with a repository: detach removes the
			// Core-local secret for that repository. Mid-flight leftovers with no repository
			// are left alone.
			return releaseStorageCredential(filepath.Dir(e.stateDir), current)
		case "update":
			next := *v.Registration
			if sharedLVMVolumeGroup(current) != "" {
				next = current
				next.Name = v.Registration.Name
			}
			next.ID, next.ClusterID, next.HostID, next.Generation = current.ID, current.ClusterID, current.HostID, current.Generation+1
			sourceChanged := storageSourceChanged(next, current) || (next.StorageKind() == protocol.StorageKindLocal && next.Path != current.Path)
			credentialChanged := v.CredentialReceipt != ""
			transportChanged := sourceChanged || credentialChanged
			if !transportChanged {
				// A metadata-only rename does not disturb an active mount/session.
				next.Path, next.Identity, next.Capabilities, next.Access = current.Path, current.Identity, current.Capabilities, current.Access
				next.CredentialReceipt, next.CredentialPresent, next.CredentialRequestID = current.CredentialReceipt, current.CredentialPresent, current.CredentialRequestID
				j.AppliedStorage = &next
				return nil
			}
			if sourceChanged {
				if err := registrationConflict(js, protocol.Command{OperationID: c.OperationID, Kind: "storage-register", Storage: &next}); err != nil {
					return err
				}
				if deps := storageDependencies(js, current.ID); len(deps) > 0 {
					return errors.New("storage cannot update while used by " + strings.Join(deps, ", "))
				}
			} else if credentialChanged {
				if err := credentialRotationSafe(ctx, js, current.ID); err != nil {
					return err
				}
			}
			if v.CredentialReceipt != "" {
				if err := credentialReceiptValid(filepath.Dir(e.stateDir), v.CredentialReceipt, next.ID, next.ClusterID, next.HostID); err != nil {
					return err
				}
				next.CredentialReceipt, next.CredentialPresent = v.CredentialReceipt, true
			} else {
				next.CredentialReceipt, next.CredentialPresent = current.CredentialReceipt, current.CredentialPresent
			}
			credentialRoot := filepath.Join(filepath.Dir(e.stateDir), credentialDirectory)
			access, err := storagePrepareWithPrevious(allowStorageRemount(ctx), next, credentialRoot, current)
			if err != nil {
				return err
			}
			var localFilesIdentity *protocol.LocalStorageIdentity
			if sourceChanged && next.StorageKind() == protocol.StorageKindLocal {
				if localFilesIdentity, err = observedLocalFilesIdentity(access); err != nil {
					return localFilesystemUnknown(err)
				}
			}
			next.Path, next.Identity = access.Path, access.Observed
			if err = storageVerify(allowStorageRemount(ctx), next, access); err != nil || access.ReadOnly || access.Available < 1<<30 {
				fail := err
				if fail == nil {
					fail = errors.New("storage is unavailable, read-only, or lacks reserve capacity")
				}
				// A source change already replaced the previous attachment. Tear down the
				// refused new one and mark the outcome uncertain: automatic restore of the
				// prior source is not proven here.
				if sourceChanged {
					if cleanupErr := storageDetachAt(context.Background(), next, credentialRoot); cleanupErr != nil {
						return errors.Join(fail, fmt.Errorf("%w: clean up rejected storage update: %v", ErrStorageRollbackUncertain, cleanupErr))
					}
					return errors.Join(fail, fmt.Errorf("%w: previous storage was replaced and was not restored after rejected update", ErrStorageRollbackUncertain))
				}
				return fail
			}
			next.Path = access.Path
			next.Identity = access.Observed
			if localFilesIdentity != nil {
				next.Identity.Local = localFilesIdentity
				if err := verifyLocalFilesIdentity(next); err != nil {
					return localFilesystemUnknown(err)
				}
			}
			next.Capabilities = storageCapabilities(next)
			next.Access = observedStorageAccess(access, time.Now().UTC())
			j.AppliedStorage = &next
			if credentialChanged && current.CredentialReceipt != "" && current.CredentialReceipt != next.CredentialReceipt {
				if err := releaseStorageCredential(filepath.Dir(e.stateDir), protocol.StorageRegistration{CredentialReceipt: current.CredentialReceipt, ClusterID: current.ClusterID, HostID: current.HostID}); err != nil {
					return err
				}
			}
			return nil
		}
	case "network-remove", "network-update", "network-map":
		v := c.ResourceLifecycle
		current, err := managedNetwork(js, v.ResourceID)
		if err != nil && c.Kind == "network-remove" {
			current, err = privateNetworkForRemoval(js, *v)
		}
		if err != nil {
			return err
		}
		if !protocol.IsClusterSharedNetwork(current) {
			return errors.New("only cluster networks can be changed or removed")
		}
		if protocol.NetworkGeneration(current) != v.ExpectedGeneration {
			return errors.New("the network changed since it was loaded; refresh and try again")
		}
		if c.Kind == "network-update" {
			if current.Kind == "shared" {
				if v.MTU != nil {
					return errors.New("a shared network uses each bridge's own MTU")
				}
				if v.Bridges == nil {
					return nil
				}
				if err := sharedBridgeInUse(sharedJournalsOf(js), current, v.Bridges); err != nil {
					return err
				}
				next := current
				next.Bridges = v.Bridges
				if next.Source = protocol.LocalBridge(next, next.HostID); next.Source == current.Source {
					next.Source = "" // An edit of other hosts does not depend on this host's bridge.
				}
				return checkSharedNetwork(ctx, js, next)
			}
			if v.Bridges != nil {
				return errors.New("only a shared network has host bridges")
			}
			if current.Kind == "private" {
				if v.MTU != nil {
					return errors.New("MTU updates apply only to cluster VLAN networks")
				}
				return nil
			}
			if v.Name != "" {
				current.Name = v.Name
			}
			mtuChanged := v.MTU != nil && *v.MTU != current.MTU
			if v.MTU != nil {
				current.MTU = *v.MTU
			}
			if mtuChanged {
				if err := applyGuestBridgeMTU(ctx, current); err != nil {
					return err
				}
			}
			return writeGuestBridgeFile(current, e.networkDir)
		}
		if c.Kind == "network-map" {
			if v.PrivateBinding != nil {
				next, err := mappedPrivateNetwork(current, *v.PrivateBinding)
				if err != nil {
					return err
				}
				retire := ctx.Value(privatePeerRetirementKey{}) != nil
				// Another host's row only changes this host's peers, so an open tunnel keeps its guests.
				_, tunnel := PrivateNetworkDevices(current.ID)
				if retire || v.PrivateBinding.HostID != current.HostID && exists(sysNet+tunnel) {
					others := slices.DeleteFunc(slices.Clone(js), func(entry managedJournal) bool { return entry.Command.OperationID == c.OperationID })
					networks, err := privateNetworksForApply(others, current.ID)
					if err != nil {
						return err
					}
					j.Stage = "private-applying"
					if err = e.save(*j); err != nil {
						return err
					}
					if retire {
						return RetirePrivatePeer(ctx, current, next, networks, current.HostID, v.PrivateBinding.HostID)
					}
					return updatePrivatePeers(ctx, current, next, networks, current.HostID)
				}
				if deps := privateMapDependencies(js, current.ID); len(deps) > 0 {
					return errors.New("private network cannot change while used by VM " + strings.Join(deps, ", "))
				}
				others := slices.DeleteFunc(slices.Clone(js), func(entry managedJournal) bool { return entry.Command.OperationID == c.OperationID })
				remaining, err := privateNetworksForApply(others, current.ID)
				if err != nil {
					return err
				}
				remaining = slices.DeleteFunc(remaining, func(n protocol.NetworkRegistration) bool { return n.ID == current.ID })
				local := slices.ContainsFunc(next.Private.Bindings, func(b protocol.PrivateBinding) bool { return b.HostID == current.HostID })
				if local {
					release, guardErr := acquirePrivateNetworkBondGuard(ctx, next)
					if guardErr != nil {
						return guardErr
					}
					defer release()
					if err = privateTransportCheck(*next.Private, current.HostID); err != nil {
						return err
					}
				}
				j.Stage = "private-applying"
				if err = e.save(*j); err != nil {
					return err
				}
				if err = RemovePrivateNetwork(ctx, current, remaining, current.HostID); err != nil {
					return err
				}
				if !local {
					return nil
				}
				return ApplyPrivateNetwork(ctx, next, remaining, current.HostID)
			}
			if current.Kind == "private" {
				return errors.New("private networks require a private transport mapping")
			}
			if current.Kind == "shared" {
				return errors.New("edit a shared network's bridges to change its hosts")
			}
			row := *v.HostUplink
			if row.HostID != current.HostID {
				// The cluster master records another host's row; nothing on this host changes.
				// Detection never replaces a row: only an operator's change or clear does.
				if row.Method == "detected" && slices.ContainsFunc(current.HostUplinks, func(m protocol.HostUplink) bool { return m.HostID == row.HostID }) {
					return errors.New("host " + row.HostID + " already has an uplink for this network; clear it to detect again")
				}
				return nil
			}
			if !j.LocalUplinkRemap || row.Uplink == "" {
				return errors.New("the cluster master's uplink is the network's own; remove and re-add the network to change it")
			}
			// A member moves its own copy onto the NIC the master mapped for it. Both steps
			// are idempotent, so an interrupted remap settles by re-running.
			next := remappedNetwork(current, row.Uplink)
			if err = e.uplinkRemapRefusal(js, current, next); err != nil {
				return err
			}
			if err = removeGuestBridge(ctx, current, e.networkDir); err != nil {
				return err
			}
			return ensureGuestBridge(ctx, next, e.networkDir)
		}
		// The same refusals CheckNetworkRemoval reports, so a converge precheck that let
		// this operation through and the operation itself cannot disagree.
		others := slices.DeleteFunc(slices.Clone(js), func(entry managedJournal) bool { return entry.Command.OperationID == c.OperationID })
		if err = e.networkRemovalRefusal(others, current); err != nil {
			return err
		}
		j.Stage = "removing"
		if err = e.save(*j); err != nil {
			return err
		}
		if current.Kind == "private" {
			remaining, err := privateNetworksForApply(others, current.ID)
			if err != nil {
				return err
			}
			remaining = slices.DeleteFunc(remaining, func(n protocol.NetworkRegistration) bool { return n.ID == current.ID })
			return RemovePrivateNetwork(ctx, current, remaining, current.HostID)
		}
		if current.Kind == "shared" {
			return nil
		}
		return removeGuestBridge(ctx, current, e.networkDir)
	case "media-remove":
		v := c.ResourceLifecycle
		media, path, root, err := resolveMediaPath(ctx, js, v.ResourceID)
		if err != nil {
			return err
		}
		if err = mediaRemovalRefusal(js, v.ResourceID); err != nil {
			return err
		}
		if err = e.snapshotMediaArtifactRefusal(ctx, js, v.ResourceID); err != nil {
			return err
		}
		if err = verifyISOFile(ctx, root, path); err != nil {
			return err
		}
		if err = sameFileMediaRefusal(js, v.ResourceID, path); err != nil {
			return err
		}
		if err = syscall.Access(filepath.Dir(path), 0x2); err != nil {
			return errors.New("ISO storage directory is not writable")
		}
		j.MediaPath = path
		j.Stage = "removing"
		if err = e.save(*j); err != nil {
			return err
		}
		if err = unlinkISOConfined(root, media.File); err != nil {
			return err
		}
		forgetHostMedia(path)
		return nil
	case "network-register":
		if err := registrationConflict(js, c); err != nil {
			return err
		}
		if _, removed := networkTombstones(js)[c.Network.ID]; removed && j.EjectCleanupReapply == nil {
			return errors.New("network identity was removed; register a new network")
		}
		if c.Network.Kind == "private" {
			if !slices.ContainsFunc(c.Network.Private.Bindings, func(binding protocol.PrivateBinding) bool { return binding.HostID == c.Network.HostID }) {
				return nil
			}
			release, guardErr := acquirePrivateNetworkBondGuard(ctx, *c.Network)
			if guardErr != nil {
				return guardErr
			}
			defer release()
			others := slices.DeleteFunc(slices.Clone(js), func(entry managedJournal) bool { return entry.Command.OperationID == c.OperationID })
			existing, err := privateNetworksForApply(others, c.Network.ID)
			if err != nil {
				return err
			}
			j.Stage = "private-applying"
			if err = e.save(*j); err != nil {
				return err
			}
			return ApplyPrivateNetwork(ctx, *c.Network, existing, c.Network.HostID)
		}
		if c.Network.Kind == "shared" {
			return checkSharedNetwork(ctx, js, *c.Network)
		}
		if err := sharedNetworkConflict(js, *c.Network); err != nil {
			return err
		}
		if c.Network.Kind == "vlan" {
			return ensureGuestBridge(ctx, *c.Network, e.networkDir)
		}
		return verifyNetwork(ctx, *c.Network)
	case "iso-import":
		m := c.Media
		_, access, err := managedStorageByID(ctx, js, m.StorageID, uint64(m.SizeBytes)+(1<<30))
		if err != nil {
			return err
		}
		dir := filepath.Join(access.Path, protocol.NexShareISODir)
		if err = managedRepositorySubdir(ctx, js, m.StorageID, dir); err != nil {
			return err
		}
		// The file is chosen once; a retry keeps it. When the caller names a relative path
		// under nex/iso/, publish directly there so its deterministic MediaIDForFile matches.
		if j.MediaPath == "" {
			if m.File != "" && protocol.ValidISORelPath(m.File) && strings.HasPrefix(m.File, protocol.NexShareISODir+"/") && !strings.Contains(strings.TrimPrefix(m.File, protocol.NexShareISODir+"/"), "/") {
				candidate := filepath.Join(access.Path, filepath.FromSlash(m.File))
				if _, statErr := os.Lstat(candidate); !errors.Is(statErr, os.ErrNotExist) {
					return errors.New("an ISO named " + filepath.Base(candidate) + " already exists on this storage")
				}
				j.MediaPath = candidate
			} else if j.MediaPath, err = isoFilePath(dir, *m, js); err != nil {
				return err
			}
		}
		j.Stage = "receiving"
		if err = e.save(*j); err != nil {
			return err
		}
		if m.URL != "" {
			var stat syscall.Statfs_t
			if err := syscall.Statfs(access.Path, &stat); err != nil {
				return err
			}
			limit := int64(stat.Bavail)*stat.Bsize - (1 << 30)
			if limit < 32774 {
				return errors.New("insufficient free storage including reserve")
			}
			client := publicISOClient()
			defer client.CloseIdleConnections()
			return e.downloadISO(ctx, j, client, limit)
		}
		if fetch == nil {
			return errors.New("ISO transfer unavailable")
		}
		body, err := fetch(ctx, m.ID)
		if err != nil {
			return err
		}
		defer body.Close()
		return receiveISO(ctx, j.MediaPath, *m, body)
	case "vm-create":
		return e.create(ctx, j, js)
	case "vm-update":
		return e.update(ctx, j, js)
	case "vm-delete":
		return e.deleteVM(ctx, j, js)
	case "vm-disk-detach", "vm-disk-migrate", "vm-disk-attach":
		return errors.New("detached disk operation must be translated to a VM update")
	case "vm-release-retained":
		return e.releaseRetainedOriginals(ctx, j, js)
	}
	return errors.New("unsupported managed command")
}

// isoFilePath chooses where an ISO is stored in dir: under its name, or with part of its ID's
// digest added when that file exists or another import on this host has not settled: an
// interrupted import keeps its name until it is resolved.
func isoFilePath(dir string, m protocol.Media, js []managedJournal) (string, error) {
	taken := func(path string) bool {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return true
		}
		return slices.ContainsFunc(js, func(j managedJournal) bool {
			unresolved := j.Result.Status == "pending" || j.Result.Status == "needs_attention"
			return j.Command.Kind == "iso-import" && unresolved && j.MediaPath == path
		})
	}
	name := protocol.ISOFileName(m.Name, m.ID)
	if path := filepath.Join(dir, name); !taken(path) {
		return path, nil
	}
	digest := sha256.Sum256([]byte(m.ID))
	ext := filepath.Ext(name)
	if path := filepath.Join(dir, strings.TrimSuffix(name, ext)+"-"+hex.EncodeToString(digest[:4])+ext); !taken(path) {
		return path, nil
	}
	return "", errors.New("an ISO named " + name + " already exists on this storage")
}

func receiveISO(ctx context.Context, path string, m protocol.Media, body io.Reader) error {
	return receiveISOContent(ctx, path, m, body, m.SizeBytes, nil)
}

func receiveISOContent(ctx context.Context, path string, m protocol.Media, body io.Reader, limit int64, record func(protocol.Media) error) error {
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return errors.New("ISO destination already exists or cannot be inspected")
	}
	f, err := os.OpenFile(path+".partial", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(&managedContextReader{ctx, body}, limit+1))
	if err != nil {
		return err
	}
	if n > limit {
		return errors.New("the ISO is larger than the free space on the storage (Core keeps some in reserve)")
	}
	if m.URL == "" && (n != m.SizeBytes || hex.EncodeToString(h.Sum(nil)) != m.SHA256) {
		return errors.New("the ISO did not arrive intact (wrong size or SHA-256)")
	}
	marker := make([]byte, 5)
	if _, err = f.ReadAt(marker, 32769); err != nil || string(marker) != "CD001" {
		return errors.New("the file is not an ISO image")
	}
	if err = f.Chmod(0444); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	// Save computed metadata before publication so a crash can verify the final file
	// without fetching the URL again; the original command remains immutable.
	if record != nil {
		m.SizeBytes, m.SHA256, m.URL = n, hex.EncodeToString(h.Sum(nil)), ""
		if err := record(m); err != nil {
			return err
		}
	}
	// Link publishes without overwriting an existing destination, unlike Rename.
	if err = os.Link(path+".partial", path); err != nil {
		return err
	}
	if err = os.Remove(path + ".partial"); err != nil {
		return err
	}
	return syncManagedDir(filepath.Dir(path))
}

type managedContextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r *managedContextReader) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(b)
}
func syncManagedDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

type managedOS struct {
	Firmware string    `xml:"firmware,attr,omitempty"`
	Type     osTypeXML `xml:"type"`
	// FirmwareFeatures states Secure Boot and the enrolled keys instead of leaving libvirt to
	// pick a firmware build from the rest of the domain (see applyFirmware).
	FirmwareFeatures *firmwareXML  `xml:"firmware,omitempty"`
	Loader           *loaderXML    `xml:"loader,omitempty"`
	NVRAM            *nvramXML     `xml:"nvram,omitempty"`
	Boot             []managedBoot `xml:"boot"`
}
type managedBoot struct {
	Dev string `xml:"dev,attr"`
}

// managedBootOrder is the per-device boot entry. libvirt forbids mixing it with an <os> boot
// list, so the domain carries one form only.
type managedBootOrder struct {
	Order int `xml:"order,attr"`
}
type managedDisk struct {
	XMLName   xml.Name          `xml:"disk"`
	Type      string            `xml:"type,attr"`
	Device    string            `xml:"device,attr"`
	Driver    driverXML         `xml:"driver"`
	Source    *sourceXML        `xml:"source,omitempty"`
	Target    targetXML         `xml:"target"`
	Readonly  *struct{}         `xml:"readonly,omitempty"`
	Shareable *struct{}         `xml:"shareable,omitempty"`
	Boot      *managedBootOrder `xml:"boot,omitempty"`
	// Alias names a CD drive across definitions; only the two drive aliases are written.
	Alias *aliasXML `xml:"alias,omitempty"`
	// Address places a SCSI disk on its own controller; libvirt reports every disk's.
	Address *managedAddress `xml:"address,omitempty"`
}
type managedLease struct {
	Lockspace string             `xml:"lockspace"`
	Key       string             `xml:"key"`
	Target    sanlockLeaseTarget `xml:"target"`
}
type sanlockLeaseTarget struct {
	Path   string `xml:"path,attr"`
	Offset uint64 `xml:"offset,attr"`
}
type managedController struct {
	XMLName xml.Name   `xml:"controller"`
	Type    string     `xml:"type,attr"`
	Index   *int       `xml:"index,attr,omitempty"`
	Model   string     `xml:"model,attr,omitempty"`
	Driver  *driverXML `xml:"driver,omitempty"`
}
type managedTopology struct {
	Sockets int `xml:"sockets,attr"`
	Cores   int `xml:"cores,attr"`
	Threads int `xml:"threads,attr"`
}
type managedCPU struct {
	Mode     string           `xml:"mode,attr"`
	Match    string           `xml:"match,attr,omitempty"`
	Check    string           `xml:"check,attr,omitempty"`
	Model    *cpuModelXML     `xml:"model,omitempty"`
	Topology *managedTopology `xml:"topology,omitempty"`
	Features []cpuFeatureXML  `xml:"feature"`
}
type cpuModelXML struct {
	Fallback string `xml:"fallback,attr,omitempty"`
	VendorID string `xml:"vendor_id,attr,omitempty"`
	Value    string `xml:",chardata"`
}

// Maximum uses a virtio balloon to report free guest pages; dedicated has no balloon
// and uses physical memory backing below. The stats period lets the guest's balloon driver
// report memory used inside the guest for usage history; it is never compared on
// validation, because it changes nothing the guest can be tricked by.
type managedBalloon struct {
	Model             string               `xml:"model,attr"`
	FreePageReporting string               `xml:"freePageReporting,attr,omitempty"`
	Stats             *managedBalloonStats `xml:"stats,omitempty"`
}
type managedBalloonStats struct {
	Period int `xml:"period,attr"`
}
type managedMemoryBacking struct {
	NoSharePages *struct{} `xml:"nosharepages,omitempty"`
	Locked       *struct{} `xml:"locked,omitempty"`
	Allocation   struct {
		Mode string `xml:"mode,attr"`
	} `xml:"allocation"`
}

func dedicatedMemoryBacking() *managedMemoryBacking {
	b := &managedMemoryBacking{NoSharePages: &struct{}{}, Locked: &struct{}{}}
	b.Allocation.Mode = "immediate"
	return b
}

type managedNIC struct {
	XMLName xml.Name `xml:"interface"`
	Type    string   `xml:"type,attr"`
	Source  struct {
		Bridge  string `xml:"bridge,attr,omitempty"`
		Network string `xml:"network,attr,omitempty"`
	} `xml:"source"`
	MAC struct {
		Address string `xml:"address,attr"`
	} `xml:"mac"`
	Model struct {
		Type string `xml:"type,attr"`
	} `xml:"model"`
	Driver  *managedNICDriver `xml:"driver,omitempty"`
	Alias   *aliasXML         `xml:"alias,omitempty"`
	Address *managedAddress   `xml:"address,omitempty"`
	// Libvirt sizes the host tap; only virtio can also advertise the MTU to the guest.
	MTU *mtuXML `xml:"mtu,omitempty"`
}
type managedAddress struct {
	Attributes []xml.Attr `xml:",any,attr"`
}

func (a *managedAddress) attr(name string) string {
	if a != nil {
		for _, attr := range a.Attributes {
			if attr.Name.Local == name {
				return attr.Value
			}
		}
	}
	return ""
}

type managedNICGuest struct {
	Checksum string `xml:"csum,attr,omitempty"`
	TSO4     string `xml:"tso4,attr,omitempty"`
	TSO6     string `xml:"tso6,attr,omitempty"`
	ECN      string `xml:"ecn,attr,omitempty"`
	UFO      string `xml:"ufo,attr,omitempty"`
}

type managedNICDriver struct {
	Guest  *managedNICGuest `xml:"guest,omitempty"`
	Name   string           `xml:"name,attr,omitempty"`
	Queues int              `xml:"queues,attr,omitempty"`
}
type mtuXML struct {
	Size int `xml:"size,attr"`
}

// managedPM disables ACPI S3 and S4 because sleeping guests retain their disks
// and owner slots. Guests can bypass firmware settings, so powerVM and
// ManagedVMState still handle pmsuspended.
type managedPM struct {
	Mem  pmStateXML `xml:"suspend-to-mem"`
	Disk pmStateXML `xml:"suspend-to-disk"`
}
type pmStateXML struct {
	Enabled string `xml:"enabled,attr"`
}

type managedDomain struct {
	XMLName       xml.Name              `xml:"domain"`
	Type          string                `xml:"type,attr"`
	Name          string                `xml:"name"`
	UUID          string                `xml:"uuid"`
	Memory        memoryXML             `xml:"memory"`
	CurrentMemory *memoryXML            `xml:"currentMemory,omitempty"`
	MemoryBacking *managedMemoryBacking `xml:"memoryBacking,omitempty"`
	VCPU          int                   `xml:"vcpu"`
	IOThreads     int                   `xml:"iothreads,omitempty"`
	IOThreadIDs   *managedIOThreadIDs   `xml:"iothreadids,omitempty"`
	SysInfo       []managedSysInfo      `xml:"sysinfo,omitempty"`
	OS            managedOS             `xml:"os"`
	Features      managedFeatures       `xml:"features"`
	CPU           managedCPU            `xml:"cpu"`
	Clock         *clockXML             `xml:"clock,omitempty"`
	PM            managedPM             `xml:"pm"`
	// libvirt keeps <lease> only as a <devices> child; anywhere else it is dropped silently.
	Devices struct {
		Leases      []managedLease      `xml:"lease,omitempty"`
		Disks       []managedDisk       `xml:"disk"`
		Controllers []managedController `xml:"controller"`
		Interfaces  []managedNIC        `xml:"interface"`
		Channels    []channelXML        `xml:"channel"`
		Inputs      []inputXML          `xml:"input"`
		Graphics    []graphicsXML       `xml:"graphics"`
		Video       []videoXML          `xml:"video"`
		TPM         *managedTPM         `xml:"tpm,omitempty"`
		Memballoon  managedBalloon      `xml:"memballoon"`
		Hostdev     []managedHostdev    `xml:"hostdev"`
	} `xml:"devices"`
}

// managedHostdev is a passed-through PCI function. managed="yes" has libvirt bind it to VFIO at
// start and give it back to its host driver at stop, so Core prepares nothing on the host.
type managedHostdev struct {
	Mode    string `xml:"mode,attr"`
	Type    string `xml:"type,attr"`
	Managed string `xml:"managed,attr"`
	Source  struct {
		StartupPolicy string        `xml:"startupPolicy,attr,omitempty"`
		Vendor        *managedUSBID `xml:"vendor,omitempty"`
		Product       *managedUSBID `xml:"product,omitempty"`
		Address       struct {
			Domain   string `xml:"domain,attr,omitempty"`
			Bus      string `xml:"bus,attr"`
			Slot     string `xml:"slot,attr,omitempty"`
			Function string `xml:"function,attr,omitempty"`
			Device   string `xml:"device,attr,omitempty"`
		} `xml:"address"`
	} `xml:"source"`
	Alias *struct {
		Name string `xml:"name,attr"`
	} `xml:"alias,omitempty"`
	Driver *struct {
		Name string `xml:"name,attr"`
	} `xml:"driver,omitempty"`
}

func newManagedHostdev(address string) managedHostdev {
	var domain, bus, slot, function uint
	fmt.Sscanf(address, "%x:%x:%x.%x", &domain, &bus, &slot, &function) // validated by ValidateVMSpec
	h := managedHostdev{Mode: "subsystem", Type: "pci", Managed: "yes"}
	a := &h.Source.Address
	a.Domain, a.Bus, a.Slot, a.Function = fmt.Sprintf("0x%04x", domain), fmt.Sprintf("0x%02x", bus), fmt.Sprintf("0x%02x", slot), fmt.Sprintf("0x%x", function)
	return h
}

// address is the function's PCI address as a VMDevice names it, whichever way libvirt wrote the numbers.
func (h managedHostdev) address() string {
	if h.Type == "usb" {
		return usbHostdevKey(h)
	}
	a := h.Source.Address
	hex := func(s string) uint64 { n, _ := strconv.ParseUint(strings.TrimPrefix(s, "0x"), 16, 32); return n }
	return fmt.Sprintf("%04x:%02x:%02x.%x", hex(a.Domain), hex(a.Bus), hex(a.Slot), hex(a.Function))
}

// sameHostdevs requires a domain to hold exactly the wanted passed-through PCI functions.
func sameHostdevs(got, want []managedHostdev) bool {
	addresses := func(list []managedHostdev) []string {
		out := make([]string, len(list))
		for i, h := range list {
			out[i] = h.address()
		}
		slices.Sort(out)
		return out
	}
	return !slices.ContainsFunc(got, func(h managedHostdev) bool {
		return h.Mode != "subsystem" || h.Managed != "yes" || (h.Type != "pci" && !validUSBHostdev(h)) || (h.Type == "pci" && (h.Source.Vendor != nil || h.Source.Product != nil || h.Source.StartupPolicy != "" || h.Source.Address.Device != ""))
	}) &&
		slices.Equal(addresses(got), addresses(want))
}

type managedIOThreadIDs struct {
	Threads []managedIOThread `xml:"iothread"`
}
type managedIOThread struct {
	ID int `xml:"id,attr"`
}

// ioThreadIDs lists a domain's I/O threads; libvirt numbers unnamed ones with the lowest unused IDs.
func ioThreadIDs(d managedDomain) []int {
	var ids []int
	if d.IOThreadIDs != nil {
		for _, thread := range d.IOThreadIDs.Threads {
			ids = append(ids, thread.ID)
		}
	}
	for candidate := 1; len(ids) < d.IOThreads; candidate++ {
		if !slices.Contains(ids, candidate) {
			ids = append(ids, candidate)
		}
	}
	return ids
}

func hasIOThread(d managedDomain, id int) bool {
	return id > 0 && slices.Contains(ioThreadIDs(d), id)
}

// usedIOThreads lists the I/O threads a domain's disks and controllers use.
func usedIOThreads(d managedDomain) []int {
	var ids []int
	for _, disk := range d.Devices.Disks {
		if disk.Driver.IOThread != 0 {
			ids = append(ids, disk.Driver.IOThread)
		}
	}
	for _, controller := range d.Devices.Controllers {
		if id := controllerIOThread(controller); id != 0 {
			ids = append(ids, id)
		}
	}
	return ids
}

// withIOThreads names every thread in ids, which libvirt requires once they are not 1 to N.
func withIOThreads(d *managedDomain, ids []int) {
	d.IOThreads, d.IOThreadIDs = len(ids), nil
	if len(ids) > 0 {
		d.IOThreadIDs = &managedIOThreadIDs{}
		for _, id := range ids {
			d.IOThreadIDs.Threads = append(d.IOThreadIDs.Threads, managedIOThread{id})
		}
	}
}

// consoleDevices are the guest devices behind the browser console features: the guest
// agent channel (facts, graceful operations), the qemu-vdagent channel (bidirectional
// clipboard once spice-vdagent runs in the guest), a USB tablet (absolute pointer in any
// guest without drivers) and a VirtIO display (guest resolution follows the browser).
func consoleDevices(d *managedDomain) {
	agent := channelXML{Type: "unix", Target: targetXML{Type: "virtio", Name: "org.qemu.guest_agent.0"}}
	vdagent := channelXML{Type: "qemu-vdagent", Source: &channelSourceXML{}, Target: targetXML{Type: "virtio", Name: "com.redhat.spice.0"}}
	vdagent.Source.Clipboard.Copypaste = "yes"
	vdagent.Source.Mouse.Mode = "server"
	d.Devices.Channels = []channelXML{agent, vdagent}
	// Libvirt's migration ABI check runs before it autoassigns a missing USB address.
	usbModel := "piix3-uhci"
	if q35Machine(d.OS.Type.Machine) {
		usbModel = "qemu-xhci"
	}
	d.Devices.Controllers = append(d.Devices.Controllers, managedController{Type: "usb", Model: usbModel})
	d.Devices.Inputs = []inputXML{{Type: "tablet", Bus: "usb", Address: &usbAddressXML{Type: "usb", Bus: "0", Port: "1"}}}
	d.Devices.Video = []videoXML{{}}
	d.Devices.Video[0].Model.Type = "virtio"
}

func managedMachine(v protocol.VMCreateSpec) string {
	if v.Boot.Machine == "" {
		return "q35"
	}
	return v.Boot.Machine
}

// nextTarget assigns the first free libvirt target name for a bus: virtio disks take vdX;
// SATA and SCSI disks share sdX with the CD drive.
func nextTarget(bus string, used map[string]bool) (string, error) {
	prefix := "sd"
	if bus == "virtio" {
		prefix = "vd"
	}
	for letter := 'a'; letter <= 'z'; letter++ {
		dev := prefix + string(letter)
		if !used[dev] {
			used[dev] = true
			return dev, nil
		}
	}
	return "", errors.New("no free disk target names remain on this bus")
}

// managedTargets assigns creation-time target names positionally, plus both CD drives'.
func managedTargets(v protocol.VMCreateSpec) (targets []string, media, drivers string) {
	used := map[string]bool{}
	targets = make([]string, len(v.Disks))
	for i, d := range v.Disks {
		targets[i], _ = nextTarget(d.Bus, used)
	}
	media, _ = nextTarget("sata", used)
	drivers, _ = nextTarget("sata", used)
	return targets, media, drivers
}

// driversTarget places the drivers CD drive on a VM whose disk and install-media targets are
// already assigned, so adding it never renames a device the guest already has.
func driversTarget(targets []string, media string) string {
	used := map[string]bool{media: true}
	for _, t := range targets {
		used[t] = true
	}
	dev, _ := nextTarget("sata", used)
	return dev
}

// q35Machine reports whether a machine type is the PCIe q35 family, which takes root ports.
func q35Machine(machine string) bool {
	return machine == "q35" || strings.HasPrefix(machine, "pc-q35-")
}

// A recovered VM definition can be copied into every repository holding one of
// its disks. Only emit the new policy when every copy has the format boundary.
func storageDomainXML(ctx context.Context, js []managedJournal, v protocol.VMCreateSpec, nets []protocol.NetworkRegistration, disks, targets []string, mediaTarget, iso, driversTarget, driversISO, nvram string, leases []managedLease) ([]byte, error) {
	compact := len(disks) > 0 && len(disks) == len(v.Disks) && len(leases) == 0
	seen := make(map[string]bool)
	for i, path := range disks {
		vg, _, block := lvmVolumeOf(path)
		if !block || !compact {
			compact = false
			break
		}
		id := v.Disks[i].StorageID
		if seen[id] {
			continue
		}
		seen[id] = true
		store, err := managedStorage(js, id)
		if err != nil {
			return nil, err
		}
		manifest, err := ReadSharedLVMManifest(ctx, vg)
		if err != nil {
			return nil, err
		}
		compact = manifest != nil && manifest.Format == SharedLVMManifestFormatCompact
		if compact && (manifest.Repository.ID != id || store.Identity.ISCSI == nil ||
			manifest.Repository.VolumeGroupUUID != store.Identity.ISCSI.VolumeGroupUUID ||
			manifest.Repository.Generation != store.Generation) {
			return nil, errors.New("compact snapshot repository identity differs from the VM registration")
		}
	}
	if !compact {
		if err := requireNoCompactSnapshotLayers(ctx, js, v.ID, disks); err != nil {
			return nil, err
		}
	}
	return renderManagedDomainXML(compact, v, nets, disks, targets, mediaTarget, iso, driversTarget, driversISO, nvram, leases)
}

// Migration can reach the destination before the owner journal is installed there.
func requireNoCompactSnapshotLayers(ctx context.Context, js []managedJournal, vmID string, disks []string) error {
	refusal := errors.New("VM has compact snapshot layers that require compatible storage on every disk")
	retired := map[string]bool{}
	for _, j := range js {
		if j.Command.VM != nil && j.Command.VM.ID == vmID && j.SnapshotDelete != nil && snapshotSettledCompleted(j) {
			retired[j.SnapshotDelete.TargetSnapshotID] = true
		}
	}
	for _, j := range js {
		if j.Command.VM != nil && j.Command.VM.ID == vmID && j.Snapshot != nil && j.Snapshot.GrowableVolumes && snapshotSettledCompleted(j) && !retired[j.Snapshot.SnapshotID] {
			return refusal
		}
	}
	for _, path := range disks {
		vg, name, ok := lvmVolumeOf(path)
		if !ok || !strings.HasPrefix(name, "nex-"+vmID+"-snap-") {
			continue
		}
		out, err := nativeRun(ctx, "lvs", "--noheadings", "-o", "lv_tags", vg+"/"+name)
		if err != nil {
			return err
		}
		if slices.Contains(strings.Split(strings.TrimSpace(string(out)), ","), SnapshotGrowthVolumeTag) {
			return refusal
		}
	}
	return nil
}

// renderManagedDomainXML builds the persistent definition. nets, disks and targets are positional:
// nets[i] carries NICs[i]'s registration, disks[i] the path allocated for Disks[i] and
// targets[i] its libvirt target; a disk on a shared LVM volume is a block disk. Every VM
// carries two SATA CD drives, so an ISO can be inserted or ejected later without hot-plugging
// a SATA device: the install drive at mediaTarget holding iso, and the driver-disc drive at
// driversTarget holding driversISO. Either is empty when its path is. Each carries the user
// alias that names it in a media request. nvram is a UEFI VM's variable store
// (managedNVRAMPath).
func renderManagedDomainXML(compact bool, v protocol.VMCreateSpec, nets []protocol.NetworkRegistration, disks, targets []string, mediaTarget, iso, driversTarget, driversISO, nvram string, leases ...[]managedLease) ([]byte, error) {
	if len(nets) != len(v.NICs) || len(disks) != len(v.Disks) || len(targets) != len(v.Disks) || mediaTarget == "" || driversTarget == "" || mediaTarget == driversTarget || (v.Boot.Firmware == "uefi" && nvram == "") {
		return nil, errors.New("the VM's devices in libvirt do not match its settings")
	}
	d := managedDomain{Type: "kvm", Name: v.Name, UUID: v.ID, Memory: memoryXML{"MiB", v.Memory.SizeMiB}, VCPU: v.CPU.Count, OS: managedOS{Type: osTypeXML{"x86_64", managedMachine(v), "hvm"}}}
	d.PM = managedPM{Mem: pmStateXML{"no"}, Disk: pmStateXML{"no"}}
	if len(leases) > 1 {
		return nil, errors.New("domain has multiple storage lease sets")
	}
	if len(leases) == 1 {
		d.Devices.Leases = append([]managedLease(nil), leases[0]...)
	}
	applyFirmware(&d, v.Boot, nvram)
	d.SysInfo = mmio64SysInfo(v)
	applyGuestOSDefaults(&d, v.GuestOS)
	if v.Boot.TPMEnabled() {
		d.Devices.TPM = emulatedTPM()
	}
	// Dedicated claims physical RAM before guest execution, prevents swapping/KSM and removes
	// the balloon. A stopped domain retains only its admission commitment. Do not guess a QEMU
	// hard_limit: it includes variable process overhead and an undersized limit kills the VM.
	if v.Memory.Mode == "dedicated" {
		current := memoryXML{"MiB", v.Memory.SizeMiB}
		d.CurrentMemory = &current
		d.MemoryBacking = dedicatedMemoryBacking()
		d.Devices.Memballoon = managedBalloon{Model: "none"}
	} else {
		d.Devices.Memballoon = managedBalloon{Model: "virtio", FreePageReporting: "on", Stats: &managedBalloonStats{Period: 5}}
	}
	sockets, cores, threads := v.CPU.Topology()
	d.CPU = managedCPU{Mode: v.CPU.Model, Check: "none", Topology: &managedTopology{sockets, cores, threads}}
	if v.CPU.Model == "max" {
		d.CPU.Mode = "maximum"
		d.CPU.Check = ""
	} else if v.CPU.Model != "host-passthrough" && v.CPU.Model != "host-model" {
		// check=partial: KVM always exposes extras (hypervisor, x2apic, …) beyond a
		// named baseline, so check=full refuses even models libvirt marks usable=yes.
		d.CPU = managedCPU{Mode: "custom", Match: "exact", Check: "partial", Model: &cpuModelXML{Fallback: "forbid", VendorID: v.CPU.VendorID, Value: v.CPU.Model}, Topology: &managedTopology{sockets, cores, threads}}
	}
	d.CPU.Features = specCPUFeatures(v.CPU.Features)
	scsi := 0
	for i, disk := range v.Disks {
		x := managedDisk{Type: "file", Device: "disk", Driver: driverXML{Name: "qemu", Type: "qcow2", Cache: disk.Cache}, Source: &sourceXML{File: disks[i]}, Target: targetXML{Dev: targets[i], Bus: disk.Bus}}
		_, _, onLVM := lvmVolumeOf(disks[i])
		if onLVM {
			x.Type, x.Source = "block", &sourceXML{Dev: disks[i]}
			if compact {
				x.Driver.ErrorPolicy = "stop"
			}
		}
		// TRIM can reclaim SAN blocks while the LV keeps its extents.
		// A thick file would lose its preallocation.
		if disk.Thin || onLVM {
			x.Driver.Discard = "unmap"
		}
		// Each VirtIO disk, and each SCSI disk's own controller, gets an I/O thread numbered from
		// the disk's target letter, so it keeps it as other disks come and go: vda uses thread 1,
		// sda thread 27. SCSI controllers are numbered from 0 in disk order, because libvirt fills
		// any gap with controllers of its own. libvirt has no rotation rate for VirtIO; on SATA and
		// SCSI the guest sees an SSD.
		letter := int(targets[i][len(targets[i])-1] - 'a')
		switch disk.Bus {
		case "virtio":
			x.Driver.IOThread = letter + 1
		case "scsi":
			index := scsi
			scsi++
			d.Devices.Controllers = append(d.Devices.Controllers, managedController{Type: "scsi", Index: &index, Model: "virtio-scsi", Driver: &driverXML{IOThread: letter + 27}})
			x.Address = scsiDriveAddress(index)
		}
		if disk.Bus != "virtio" {
			x.Target.RotationRate = 1
		}
		if disk.BootOrder > 0 {
			x.Boot = &managedBootOrder{disk.BootOrder}
		}
		d.Devices.Disks = append(d.Devices.Disks, x)
	}
	withIOThreads(&d, usedIOThreads(d))
	// Explicit PCIe root ports are consumed by the defined devices first, and libvirt adds no
	// spare beside them (observed: "No more available PCI slots" on hot-plug with four listed
	// ports), so enough are defined for every PCIe device plus four free ones for hot-plug.
	// Only the q35 family has root ports, and once any PCI controller is listed libvirt
	// requires the first (index 0) to be the pcie-root itself.
	if q35Machine(managedMachine(v)) {
		// Primary video uses the root bus, not a root port. Keep the controller count
		// stable: adding a port would break live migration of already-running VMs.
		ports := 4 + len(v.NICs) + 3 // USB, virtio-serial and balloon
		for _, disk := range v.Disks {
			if disk.Bus == "virtio" || disk.Bus == "scsi" {
				ports++
			}
		}
		// A host-bound VM never migrates, so its ports can grow without touching the migration ABI.
		ports += len(v.Devices)
		d.Devices.Controllers = append(d.Devices.Controllers, managedController{Type: "pci", Model: "pcie-root"})
		for range ports {
			d.Devices.Controllers = append(d.Devices.Controllers, managedController{Type: "pci", Model: "pcie-root-port"})
		}
	}
	cdrom := managedDisk{Type: "file", Device: "cdrom", Driver: driverXML{Name: "qemu", Type: "raw"}, Target: targetXML{Dev: mediaTarget, Bus: "sata"}, Readonly: &struct{}{}, Alias: &aliasXML{Name: cdromInstallAlias}}
	if iso != "" {
		cdrom.Source = &sourceXML{File: iso}
	}
	if v.Boot.MediaBootOrder > 0 {
		cdrom.Boot = &managedBootOrder{v.Boot.MediaBootOrder}
	}
	d.Devices.Disks = append(d.Devices.Disks, cdrom)
	// The driver disc never takes a boot order: it holds storage and network drivers an
	// installer loads from inside Setup, and giving it one would let the VM boot from it.
	drivers := managedDisk{Type: "file", Device: "cdrom", Driver: driverXML{Name: "qemu", Type: "raw"}, Target: targetXML{Dev: driversTarget, Bus: "sata"}, Readonly: &struct{}{}, Alias: &aliasXML{Name: cdromDriversAlias}}
	if driversISO != "" {
		drivers.Source = &sourceXML{File: driversISO}
	}
	d.Devices.Disks = append(d.Devices.Disks, drivers)
	for i, requested := range v.NICs {
		nic := managedNIC{Type: "bridge"}
		if requested.ID != "" {
			nic.Alias = &aliasXML{Name: "ua-nex-nic-" + requested.ID}
		}
		if nets[i].Kind == "network" {
			nic.Type = "network"
			nic.Source.Network = nets[i].Source
		} else {
			nic.Source.Bridge = nets[i].Source
		}
		nic.MAC.Address = requested.MAC
		if nic.MAC.Address == "" {
			nic.MAC.Address = protocol.DerivedMAC(v.ID, i)
		}
		nic.Model.Type = requested.Model
		if requested.Model == "virtio" && (requested.DisableRXChecksumOffload || v.CPU.Count > 1) {
			nic.Driver = &managedNICDriver{}
			if v.CPU.Count > 1 {
				nic.Driver.Queues = min(v.CPU.Count, 4)
			}
			if requested.DisableRXChecksumOffload {
				nic.Driver.Guest = &managedNICGuest{Checksum: "off", TSO4: "off", TSO6: "off", ECN: "off", UFO: "off"}
			}
		}
		mtu := requested.MTU
		if nets[i].Private != nil {
			if mtu > nets[i].Private.MTU {
				return nil, errors.New("network adapter MTU exceeds the private network MTU")
			}
			if mtu == 0 {
				mtu = nets[i].Private.MTU
			}
		}
		if mtu != 0 {
			nic.MTU = &mtuXML{Size: mtu}
		}
		d.Devices.Interfaces = append(d.Devices.Interfaces, nic)
	}
	consoleDevices(&d)
	g := graphicsXML{Type: "vnc", Autoport: "no"}
	g.Listen.Type = "socket"
	d.Devices.Graphics = []graphicsXML{g}
	for _, device := range v.Devices {
		d.Devices.Hostdev = append(d.Devices.Hostdev, newManagedHostdev(device.Address))
	}
	if len(v.USBDevices) > 0 {
		observed, err := observeUSB(managedPCIRoot)
		for _, assignment := range v.USBDevices {
			if err != nil {
				break
			}
			device, _, err := resolveUSB(assignment, observed)
			if err == nil {
				d.Devices.Hostdev = append(d.Devices.Hostdev, newUSBHostdev(assignment.ID, device))
			}
		}
	}
	slices.SortFunc(d.Devices.Hostdev, func(a, b managedHostdev) int { return strings.Compare(a.address(), b.address()) })
	return xml.MarshalIndent(d, "", "  ")
}

func preserveNICAddresses(expected []byte, got managedDomain, current protocol.VMCreateSpec) ([]byte, error) {
	var want managedDomain
	if err := xml.Unmarshal(expected, &want); err != nil {
		return nil, err
	}
	if q35Machine(want.OS.Type.Machine) != q35Machine(got.OS.Type.Machine) {
		return expected, nil
	}
	old := map[string]string{}
	for _, nic := range current.NICs {
		if nic.ID != "" {
			if nic.MAC == "" || old["ua-nex-nic-"+nic.ID] != "" {
				return nil, errors.New("existing network interface identity or address is ambiguous")
			}
			old["ua-nex-nic-"+nic.ID] = nic.MAC
		}
	}
	observed := map[string]managedNIC{}
	for _, nic := range got.Devices.Interfaces {
		if nic.Alias == nil || old[nic.Alias.Name] == "" {
			continue
		}
		if _, duplicate := observed[nic.Alias.Name]; duplicate || nic.Address == nil || !strings.EqualFold(nic.MAC.Address, old[nic.Alias.Name]) {
			return nil, errors.New("existing network interface identity or native address is ambiguous")
		}
		observed[nic.Alias.Name] = nic
	}
	for i := range want.Devices.Interfaces {
		nic := &want.Devices.Interfaces[i]
		if nic.Alias == nil || old[nic.Alias.Name] == "" {
			continue
		}
		current, ok := observed[nic.Alias.Name]
		if !ok {
			return nil, errors.New("existing network interface identity is missing from the native definition")
		}
		nic.Address = current.Address
	}
	return xml.MarshalIndent(want, "", "  ")
}

// Legacy interfaces can acquire aliases only in a separate stopped revision with unchanged NICs.
func legacyNICNormalization(current, next protocol.VMCreateSpec) (bool, error) {
	if !slices.ContainsFunc(current.NICs, func(n protocol.VMNIC) bool { return n.ID == "" }) ||
		!slices.ContainsFunc(next.NICs, func(n protocol.VMNIC) bool { return n.ID != "" }) {
		return false, nil
	}
	if len(current.NICs) != len(next.NICs) {
		return false, errors.New("normalize existing network interfaces in a separate stopped revision")
	}
	old := map[string]protocol.VMNIC{}
	for i, nic := range current.NICs {
		mac := protocol.NICMAC(current.ID, i, nic)
		if nic.ID != "" || old[mac].NetworkID != "" {
			return false, errors.New("legacy network interface identity is ambiguous")
		}
		nic.MAC = mac
		old[mac] = nic
	}
	for _, nic := range next.NICs {
		before, ok := old[nic.MAC]
		if !ok || nic.ID == "" {
			return false, errors.New("normalize existing network interfaces in a separate stopped revision")
		}
		nic.ID = ""
		if nic != before {
			return false, errors.New("normalize existing network interfaces before changing them")
		}
		delete(old, nic.MAC)
	}
	before := current
	before.Revision, before.StartAfterCreate, before.NICs = next.Revision, next.StartAfterCreate, next.NICs
	if !reflect.DeepEqual(before, next) {
		return false, errors.New("normalize existing network interfaces in a separate stopped revision")
	}
	return true, nil
}

func validateNICUpdate(current, next protocol.VMCreateSpec, running bool) (bool, error) {
	legacy, err := legacyNICNormalization(current, next)
	if err != nil {
		return false, err
	}
	if legacy && running {
		return false, errors.New("stop the VM before normalizing network interface identities")
	}
	if running {
		oldIDs := map[string]bool{}
		for _, nic := range current.NICs {
			oldIDs[nic.ID] = true
		}
		oldMACs := vmMACs(current)
		for _, nic := range next.NICs {
			if !oldIDs[nic.ID] && slices.Contains(oldMACs, nic.MAC) {
				return false, errors.New("a new network interface cannot reuse the MAC of a live interface; stop the VM first")
			}
		}
	}
	return legacy, nil
}

func preserveLegacyNICAddresses(expected []byte, got managedDomain, current protocol.VMCreateSpec) ([]byte, error) {
	var want managedDomain
	if err := xml.Unmarshal(expected, &want); err != nil {
		return nil, err
	}
	observed := map[string]managedNIC{}
	for _, nic := range got.Devices.Interfaces {
		mac := strings.ToLower(nic.MAC.Address)
		if _, duplicate := observed[mac]; duplicate || nic.Address == nil {
			return nil, errors.New("legacy native network interface identity or address is ambiguous")
		}
		observed[mac] = nic
	}
	if len(observed) != len(current.NICs) {
		return nil, errors.New("legacy native network interfaces differ from the managed definition")
	}
	for i := range want.Devices.Interfaces {
		nic := &want.Devices.Interfaces[i]
		current, ok := observed[nic.MAC.Address]
		if !ok {
			return nil, errors.New("legacy network interface is missing from the native definition")
		}
		nic.Address = current.Address
	}
	return xml.MarshalIndent(want, "", "  ")
}

// A live edit cannot change device tuning or the guest's timing ABI.
// Keep observed policy in the journaled target; a stopped save recalculates defaults.
func preserveLiveTuning(expected []byte, got managedDomain) ([]byte, error) {
	return preserveDomainTuning(expected, got, true)
}

func preserveDomainTuning(expected []byte, got managedDomain, running bool) ([]byte, error) {
	var want managedDomain
	if err := xml.Unmarshal(expected, &want); err != nil {
		return nil, err
	}
	want.Clock, want.Features.HyperV = got.Clock, got.Features.HyperV
	disks := map[string]managedDisk{}
	for _, disk := range got.Devices.Disks {
		disks[disk.Target.Dev] = disk
	}
	for i := range want.Devices.Disks {
		disk := &want.Devices.Disks[i]
		if disk.Device != "disk" {
			continue
		}
		if current, ok := disks[disk.Target.Dev]; ok {
			if diskFile(current) != diskFile(*disk) || current.Target.Bus != disk.Target.Bus || current.Device != disk.Device {
				return nil, errors.New("existing VM disk differs from its managed assignment")
			}
			// An attached disk keeps its I/O thread, SCSI controller, SSD flag and TRIM setting.
			disk.Driver.IOThread, disk.Driver.Discard, disk.Target = current.Driver.IOThread, current.Driver.Discard, current.Target
			if disk.Target.Bus == "scsi" {
				disk.Address = current.Address
			}
			if current.Driver.ErrorPolicy == "stop" && disk.Driver.ErrorPolicy != "stop" {
				return nil, errors.New("live disk attachment would remove the snapshot capacity error policy")
			}
			if running || current.Driver.ErrorPolicy == "stop" {
				disk.Driver.ErrorPolicy = current.Driver.ErrorPolicy
			}
		}
	}
	// The running SCSI controllers stay, including one a removed disk left behind. A newly
	// attached SCSI disk takes such an empty controller, with its thread, or else its own new
	// controller at the lowest free index, so none is skipped and spare ports are not used up.
	var controllers, others []managedController
	for _, current := range got.Devices.Controllers {
		if current.Type == "scsi" {
			controllers = append(controllers, current)
		}
	}
	rendered := map[string]managedController{}
	for _, controller := range want.Devices.Controllers {
		if controller.Type == "scsi" {
			rendered[strconv.Itoa(controllerIndex(controller))] = controller
		} else {
			others = append(others, controller)
		}
	}
	// A disk this edit removes still holds its controller until it is detached.
	used := map[string]bool{}
	for _, disk := range got.Devices.Disks {
		if disk.Target.Bus == "scsi" {
			used[disk.Address.attr("controller")] = true
		}
	}
	for i := range want.Devices.Disks {
		disk := &want.Devices.Disks[i]
		if _, attached := disks[disk.Target.Dev]; attached || disk.Target.Bus != "scsi" {
			continue
		}
		empty := slices.IndexFunc(controllers, func(c managedController) bool { return !used[strconv.Itoa(controllerIndex(c))] })
		if empty < 0 {
			controller := rendered[disk.Address.attr("controller")]
			index := 0
			for hasSCSIController(controllers, index) {
				index++
			}
			controller.Index = &index
			controllers = append(controllers, controller)
			empty = len(controllers) - 1
		}
		at := controllerIndex(controllers[empty])
		used[strconv.Itoa(at)] = true
		disk.Address = scsiDriveAddress(at)
	}
	want.Devices.Controllers = append(controllers, others...)
	nics := map[string]managedNIC{}
	for _, nic := range got.Devices.Interfaces {
		nics[nic.MAC.Address] = nic
	}
	for i := range want.Devices.Interfaces {
		nic := &want.Devices.Interfaces[i]
		if current, ok := nics[nic.MAC.Address]; ok {
			if current.Type != nic.Type || !sameNICSource(current, *nic) || current.Model != nic.Model {
				return nil, errors.New("existing VM network interface differs from its managed assignment")
			}
			var guest *managedNICGuest
			if nic.Driver != nil {
				guest = nic.Driver.Guest
			}
			nic.Driver = nil
			if current.Driver != nil {
				driver := *current.Driver
				nic.Driver = &driver
			}
			if guest != nil && nic.Driver == nil {
				nic.Driver = &managedNICDriver{}
			}
			if nic.Driver != nil {
				nic.Driver.Guest = guest
			}
		}
	}
	// The VM keeps the I/O threads it has and gains those its new devices use.
	threads := ioThreadIDs(got)
	for _, id := range usedIOThreads(want) {
		if !slices.Contains(threads, id) {
			threads = append(threads, id)
		}
	}
	withIOThreads(&want, threads)
	return xml.MarshalIndent(want, "", "  ")
}

// managedMemoryFits applies the ceiling in both memory modes: a "maximum" VM reserves nothing
// but must still be able to reach its ceiling, so a start refuses what the host cannot meet now.
func managedMemoryFits(availableKiB uint64, m protocol.VMMemory) bool {
	return availableKiB >= uint64(m.SizeMiB+2048)*1024
}

// dedicatedCommitted sums the dedicated memory this host has already promised, in MiB: every
// other vm-create the journal still holds, including pending and uncertain ones, because a
// stopped dedicated VM consumes nothing yet and MemAvailable proves nothing about it.
func dedicatedCommitted(js []managedJournal, except string) int {
	total := 0
	for _, v := range currentDefinitions(js) {
		if v.ID != except && v.Memory.Mode == "dedicated" {
			total += v.Memory.SizeMiB
		}
	}
	return total
}

func journalVMDefinition(j *managedJournal) *protocol.VMCreateSpec {
	if j.Command.VM == nil {
		return nil
	}
	switch j.Command.Kind {
	case "vm-create", "vm-update":
		return j.Command.VM
	case "snapshot-revert":
		if j.RecoverySettled && j.Result.Status == "succeeded" && j.RecoveryStage == "completed" && j.RecoveryOutcome == "completed" && j.SnapshotRevert != nil {
			if j.CurrentProjection != nil {
				return &j.CurrentProjection.Spec
			}
			return &j.SnapshotRevert.ResultSpec
		}
	}
	return nil
}

// currentDefinitions is every VM's current definition the journal still holds: the highest
// revision among its non-failed vm-create and vm-update entries, pending and uncertain ones
// included, and settled snapshot reverts. Promised or reserved definitions do not wait for
// a result. A succeeded vm-delete removes the VM from the map.
func currentDefinitions(js []managedJournal) map[string]protocol.VMCreateSpec {
	return currentDefinitionsShared(sharedJournalsOf(js))
}

func currentDefinitionsShared(js []*managedJournal) map[string]protocol.VMCreateSpec {
	out := map[string]protocol.VMCreateSpec{}
	deleted := managedDeletedVMsShared(js)
	for _, j := range js {
		candidate := journalVMDefinition(j)
		if candidate == nil || j.Result.Status == "failed" || deleted[candidate.ID] {
			continue
		}
		if cur, ok := out[candidate.ID]; !ok || candidate.Revision > cur.Revision {
			out[candidate.ID] = *candidate
		}
	}
	return out
}

// NeverCreatedVMs lists VMs whose every create and update failed while still validating.
// Create saves "allocating" before its first VM-specific effect, so this is journal proof
// that the VM never existed on this host; a cluster master releases the owner record it took
// when it admitted the create. Call after Applied, which settles interrupted creates.
func (e *ManagedEngine) NeverCreatedVMs() ([]string, error) {
	js, err := e.journalsShared()
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	touched, failed := map[string]bool{}, map[string]bool{}
	for _, j := range js {
		if (j.Command.Kind != "vm-create" && j.Command.Kind != "vm-update") || j.Command.VM == nil {
			continue
		}
		if j.Result.Status == "failed" && j.Stage == "validating" {
			failed[j.Command.VM.ID] = failed[j.Command.VM.ID] || j.Command.Kind == "vm-create"
		} else {
			touched[j.Command.VM.ID] = true
		}
	}
	var ids []string
	for id, created := range failed {
		if created && !touched[id] {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids, nil
}

// managedDeletedVMs lists VMs with a succeeded vm-delete entry.
func managedDeletedVMs(js []managedJournal) map[string]bool {
	return managedDeletedVMsShared(sharedJournalsOf(js))
}

func managedDeletedVMsShared(js []*managedJournal) map[string]bool {
	out := map[string]bool{}
	for _, j := range js {
		if j.Command.Kind == "vm-delete" && j.Result.Status == "succeeded" && j.Command.Delete != nil {
			out[j.Command.Delete.VMID] = true
		}
	}
	return out
}

// dedicatedFits admission-controls a dedicated VM against total host memory: what is already
// promised, this VM and the 2 GiB host reserve must fit. Maximum mode reserves nothing.
func dedicatedFits(totalKiB uint64, committedMiB int, m protocol.VMMemory) bool {
	return m.Mode != "dedicated" || uint64(committedMiB+m.SizeMiB+2048)*1024 <= totalKiB
}

// managedKVMDevice and managedMeminfo are the host files capacity and start checks read;
// tests point them at fakes.
var managedKVMDevice, managedMeminfo = "/dev/kvm", "/proc/meminfo"

// hostMemory reads MemAvailable and MemTotal, in KiB.
func hostMemory() (available, total uint64, err error) {
	mem, err := os.ReadFile(managedMeminfo)
	if err != nil {
		return 0, 0, err
	}
	for _, line := range strings.Split(string(mem), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 1 && fields[0] == "MemAvailable:" {
			available, _ = strconv.ParseUint(fields[1], 10, 64)
		}
		if len(fields) > 1 && fields[0] == "MemTotal:" {
			total, _ = strconv.ParseUint(fields[1], 10, 64)
		}
	}
	return available, total, nil
}

// managedPCIRoot is where the host's PCI devices are read ("" is the real /); tests point it at a fake tree.
var managedPCIRoot = ""

// checkVMDevices refuses a definition whose physical devices are missing, not assignable, or in use
// by another VM of this host.
func checkVMDevices(v protocol.VMCreateSpec, js []managedJournal, stateDir ...string) error {
	if len(stateDir) != 0 {
		if err := checkVMAppClaims(stateDir[0], managedPCIRoot, v); err != nil {
			return err
		}
	}
	if err := checkUSBClaims(context.Background(), v, js, false); err != nil {
		return err
	}
	if len(v.Devices) == 0 {
		return nil
	}
	for id, other := range currentDefinitions(js) {
		if id == v.ID {
			continue
		}
		for _, device := range other.Devices {
			if slices.ContainsFunc(v.Devices, func(wanted protocol.VMDevice) bool { return wanted.Address == device.Address }) {
				return fmt.Errorf("physical device %s is already used by VM %s on this host", device.Address, other.Name)
			}
		}
	}
	return CheckPCIAssignment(managedPCIRoot, v.Devices)
}

func managedCapacity(ctx context.Context, v protocol.VMCreateSpec, js []managedJournal, timing ...*GuestTiming) error {
	return managedCapacityAt(ctx, "", &v, js, nil, false, timing...)
}

func (e *ManagedEngine) managedCapacity(ctx context.Context, v protocol.VMCreateSpec, js []managedJournal, timing ...*GuestTiming) error {
	return managedCapacityAt(ctx, e.stateDir, &v, js, nil, false, timing...)
}

func availableVMDevices(ctx context.Context, stateDir string, v protocol.VMCreateSpec, js []managedJournal) error {
	if err := checkVMDevices(v, js, stateDir); err != nil {
		return err
	}
	if len(v.USBDevices) > 0 {
		devices, err := observeUSB(managedPCIRoot)
		for _, assignment := range v.USBDevices {
			if err != nil {
				break
			}
			device, _, err := resolveUSB(assignment, devices)
			if err == nil {
				if err := usbLiveAvailable(ctx, v.ID, assignment.ID, device); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func managedCapacityAt(ctx context.Context, stateDir string, v *protocol.VMCreateSpec, js []managedJournal, notes *[]protocol.BackupAdvisory, defining bool, timing ...*GuestTiming) error {
	restore, _ := ctx.Value(restorePlacementKey{}).(bool)
	warn := func(code, subject, recorded, message string) {
		if notes != nil {
			*notes = append(*notes, protocol.BackupAdvisory{Code: code, Subject: subject, Recorded: recorded, Message: message})
		}
	}
	// A restore rechecks its settings after copying and can still drop a device
	// or switch to maximum memory. Only the locked definition commits the claims.
	checkClaims := !restore || defining
	if checkClaims {
		if err := availableVMDevices(ctx, stateDir, *v, js); err != nil {
			return err
		}
	}
	if len(v.CPU.Features) > 0 && (!restore || notes != nil) {
		if err := NativeCPUCompare(ctx, v.CPU.Model, v.CPU.Features, managedMachine(*v)); err != nil {
			if !restore {
				return err
			}
			warn("cpu_unavailable", "CPU", v.CPU.Model, "CPU features are unavailable. Choose a compatible host or CPU before starting.")
		}
	}
	if runtime.GOARCH != "amd64" || v.CPU.Count > runtime.NumCPU() {
		if !restore {
			return errors.New("this host has too few CPUs for the VM, or is not a 64-bit x86 host")
		}
		warn("too_large", "CPU", strconv.Itoa(v.CPU.Count), "Too many processors for this host. Reduce the count before starting.")
	}
	f, err := os.OpenFile(managedKVMDevice, os.O_RDWR, 0)
	if err != nil {
		return errors.New("KVM acceleration unavailable")
	}
	f.Close()
	// Memory free right now is a start-time check (powerVM): a VM that cannot start yet can
	// still be created or edited while stopped. The durable dedicated promise stays here.
	_, total, err := hostMemory()
	if err != nil {
		return err
	}
	committed := dedicatedCommitted(js, v.ID)
	if notes != nil {
		change := !dedicatedFits(total, committed, v.Memory)
		if change {
			v.Memory.Mode = "maximum"
			warn("memory_mode_changed", "Memory", "dedicated", "Dedicated memory did not fit. Check the new maximum memory setting before starting.")
		}
		restoreDevices(ctx, stateDir, v, js, change, notes)
	} else if checkClaims && !dedicatedFits(total, committed, v.Memory) {
		host, _ := os.Hostname()
		// Tenths of a GiB, what is left rounded down and what is needed up, so the two never read the same.
		left := max(int64(total/1024)-int64(committed)-2048, 0) * 10 / 1024
		needed := (int64(v.Memory.SizeMiB)*10 + 1023) / 1024
		return fmt.Errorf("%s has %.1f GiB of memory left for dedicated VMs; this needs %.1f GiB. Free a dedicated VM or use the maximum memory mode",
			cmp.Or(host, "this host"), float64(left)/10, float64(needed)/10)
	}
	// QEMU cannot even reserve a guest larger than the host, whatever the memory mode.
	if uint64(v.Memory.SizeMiB)*1024 > total {
		if !restore {
			return fmt.Errorf("the VM's %.1f GiB of memory is more than this host has (%.1f GiB); lower its memory or choose a larger host", float64(v.Memory.SizeMiB)/1024, float64(total)/1024/1024)
		}
		warn("too_large", "Memory", fmt.Sprintf("%d MiB", v.Memory.SizeMiB), "Memory exceeds this host's capacity. Reduce it before starting.")
	}
	b, err := managedVirsh(ctx, "domcapabilities", "--virttype", "kvm", "--arch", "x86_64", "--machine", managedMachine(*v))
	if err != nil {
		return errors.New("cannot check whether this host supports the VM's machine type")
	}
	if v.CPU.Model == "max" && !SupportsCPUMode(b, "maximum") {
		if !restore {
			return errors.New("maximum CPU mode is not available on this host")
		}
		warn("cpu_unavailable", "CPU", v.CPU.Model, "Maximum CPU mode is unavailable. Change the CPU before starting.")
	}
	if len(v.CPU.Features) == 0 && v.CPU.Model != "host-passthrough" && v.CPU.Model != "host-model" && v.CPU.Model != "max" {
		if models, e := UsableCPUModels(b); e != nil || !slices.Contains(models, v.CPU.Model) {
			if !restore {
				return fmt.Errorf("CPU model %s is not available on this host", v.CPU.Model)
			}
			warn("cpu_unavailable", "CPU", v.CPU.Model, "CPU model unavailable. Choose a compatible host or CPU before starting.")
		}
	}
	var caps domainCapabilities
	if xml.Unmarshal(b, &caps) != nil || caps.Domain != "kvm" || caps.Arch != "x86_64" || caps.OS.Supported != "yes" {
		return errors.New("this host does not support the VM's machine type")
	}
	if v.Boot.Firmware == "uefi" {
		found := false
		for _, enum := range caps.OS.Enums {
			if enum.Name == "firmware" {
				for _, value := range enum.Values {
					found = found || value == "efi"
				}
			}
		}
		if !found {
			return errors.New("UEFI firmware is not available on this host")
		}
	}
	// A stopped restore keeps the recorded TPM even if it cannot start here.
	if v.Boot.TPMEnabled() {
		if err = hostTPMSupport(caps); err != nil {
			if !restore {
				return err
			}
			warn("tpm_unsupported", "TPM", "2.0", "This host cannot run the virtual TPM. Use a host with TPM support before starting.")
		}
	}
	// Since Secure Boot is stated explicitly rather than left
	// to libvirt, a host without a matching OVMF build fails the define with an error that
	// never mentions Secure Boot. Refuse here in terms of the setting instead.
	if err = hostSecureBootSupport(caps, v.Boot); err != nil {
		return err
	}
	if len(timing) != 0 {
		if err = hostGuestTimingSupport(caps, timing[0]); err != nil {
			return err
		}
	} else if v.GuestOS == "windows" {
		var d managedDomain
		applyGuestOSDefaults(&d, v.GuestOS)
		if err = hostGuestTimingSupport(caps, guestTimingFromDomain(d)); err != nil {
			return err
		}
	}
	return nil
}

// availableCPUModel reports whether model is marked usable on this host for the
// default q35 machine. Tests inject query; production uses managedVirsh.
func availableCPUModel(ctx context.Context, model string, query func(context.Context, ...string) ([]byte, error)) bool {
	b, err := query(ctx, "domcapabilities", "--virttype", "kvm", "--arch", "x86_64", "--machine", "q35")
	if err != nil {
		return false
	}
	models, err := UsableCPUModels(b)
	return err == nil && slices.Contains(models, model)
}
func (e *ManagedEngine) create(ctx context.Context, j *managedJournal, js []managedJournal) error {
	v := *j.Command.VM
	targets, disks, err := managedDiskPlan(js, v)
	if err != nil {
		return err
	}
	for _, t := range targets {
		_, access, readyErr := managedStorageByID(ctx, js, t.ID, t.Bytes)
		if readyErr != nil || access.Path != t.Path {
			if readyErr != nil {
				return readyErr
			}
			return errors.New("the storage mount changed before the disk was created")
		}
		if t.VolumeGroup != "" {
			continue
		}
		if err = managedRepositorySubdir(ctx, js, t.ID, filepath.Join(access.Path, protocol.NexShareVMsDir)); err != nil {
			return err
		}
	}
	nets := make([]protocol.NetworkRegistration, len(v.NICs))
	for i, requested := range v.NICs {
		if nets[i], err = managedNetwork(js, requested.NetworkID); err != nil {
			return err
		}
		if err = verifyNetwork(ctx, nets[i]); err != nil {
			return err
		}
	}
	mediaPath, driversPath, err := managedMediaPaths(ctx, js, v, false)
	if err != nil {
		return err
	}
	if err = e.managedCapacity(ctx, v, js); err != nil {
		return err
	}
	if err = vmConflict(js, v); err != nil {
		return err
	}
	// A failed lookup is not evidence that a domain is absent: list first and fail closed.
	ids, err := managedVirsh(ctx, "list", "--all", "--uuid")
	if err != nil {
		return err
	}
	names, err := managedVirsh(ctx, "list", "--all", "--name")
	if err != nil {
		return err
	}
	for _, id := range strings.Fields(string(ids)) {
		if id == v.ID {
			return errors.New("a VM with this ID already exists")
		}
	}
	for _, name := range strings.Split(string(names), "\n") {
		if name == v.Name {
			return errors.New("VM name " + v.Name + " already exists on this host")
		}
	}
	if err := nativeMACConflict(ctx, strings.Fields(string(ids)), v); err != nil {
		return err
	}
	for _, t := range targets {
		if t.VolumeGroup != "" {
			continue
		}
		if err = managedRepositorySubdir(ctx, js, t.ID, filepath.Join(t.Path, protocol.NexShareVMsDir)); err != nil {
			return err
		}
	}
	leases, err := managedSanlockVMLeases(ctx, js, v)
	if err != nil {
		return err
	}
	if err = ensureManagedSanlockVMResources(ctx, leases); err != nil {
		return err
	}
	j.Disks = disks
	j.DiskChains = make([][]string, len(disks))
	for i, disk := range disks {
		j.DiskChains[i] = []string{disk}
	}
	j.Targets, j.MediaTarget, j.DriversTarget = managedTargets(v)
	j.MediaPath, j.DriversPath = mediaPath, driversPath
	nvram := managedNVRAMPath(v, disks)
	j.Domain, err = storageDomainXML(ctx, js, v, nets, disks, j.Targets, j.MediaTarget, mediaPath, j.DriversTarget, driversPath, nvram, leases)
	if err != nil {
		return err
	}
	if nvramVolume(nvram) {
		j.NVRAMInitializationPath = nvram
	}
	j.Stage = "allocating"
	if err = e.save(*j); err != nil {
		return err
	}
	// The VM folder on each target, made here or found empty, is the reservation; never overwrite or
	// reuse a disk. On shared LVM, no volume of these names may exist.
	for _, t := range targets {
		if t.VolumeGroup != "" {
			continue
		}
		if err := createDiskDir(t.Dir); err != nil {
			log.Printf("create of VM %s: folder %s: %v", v.ID, t.Dir, err)
			if !errors.Is(err, os.ErrExist) {
				return errors.New("the VM's folder could not be created; check that its storage is healthy and has space, then try again")
			}
			return fmt.Errorf("the storage already has files in the folder %q; delete them in the storage's Files, then create the VM again", filepath.Base(t.Dir))
		}
		if err = syncManagedDir(filepath.Dir(t.Dir)); err != nil {
			return err
		}
	}
	files := slices.Clone(disks)
	// A diskless VM's store is in libvirt's own folder, which libvirt fills at the first start.
	if nvramVolume(nvram) || vmDirNVRAMFile(nvram) {
		files = append(files, nvram)
	}
	tpm := managedTPMContainerPath(v, disks)
	if tpm != "" {
		files = append(files, tpm)
	}
	for _, path := range files {
		if exists, err := managedDiskPathExists(ctx, path); err != nil || exists {
			if err == nil {
				err = errors.New("the storage already has disks for this VM's ID; check the VM on its host")
			}
			return err
		}
	}
	j.CreatedFiles = files
	if err = e.save(*j); err != nil {
		return err
	}
	for i, d := range v.Disks {
		if err = allocateDisk(ctx, disks[i], d, nil); err != nil {
			return err
		}
	}
	if nvramVolume(nvram) {
		vg, name, _ := lvmVolumeOf(nvram)
		if err = lvmCreateImage(ctx, vg, name, nvramVolumeBytes); err != nil {
			return err
		}
	} else if vmDirNVRAMFile(nvram) {
		if err = writeNVRAMTemplate(ctx, v, nvram); err != nil {
			return err
		}
	}
	if tpm != "" {
		if err = createTPMContainer(ctx, tpm, false); err != nil {
			return err
		}
	}
	for _, t := range targets {
		if t.VolumeGroup != "" {
			continue
		}
		if err = syncManagedDir(t.Dir); err != nil {
			return err
		}
	}
	domainPath := filepath.Join(e.stateDir, j.Command.OperationID+".xml")
	if err = atomicWrite(domainPath, j.Domain); err != nil {
		return err
	}
	j.Stage = "defining"
	if err = e.save(*j); err != nil {
		return err
	}
	if _, err = managedVirsh(ctx, "define", domainPath); err != nil {
		return errors.New("Core cannot confirm the VM's settings were saved; check the VM on its host before retrying")
	}
	// Every managed cluster VM starts through Core after fresh owner admission. Libvirt's
	// boot-time autostart runs before Core can honor a recovery reservation or owner fence.
	if err = setAutostart(ctx, v.ID); err != nil {
		return err
	}
	if err = e.finishNVRAMInitialization(ctx, j); err != nil {
		return err
	}
	if err = e.observeCreated(ctx, *j); err != nil {
		return err
	}
	j.Stage = "defined"
	return e.startCreated(ctx, j)
}

// startCreated honours start_after_create once the definition is verified. Stage "starting" is
// persisted before the single libvirt request so an interruption is reconciled by observation,
// and the outcome lands in the same journal entry so a retry never starts the guest again. A
// start failure never fails the creation: the VM is defined and verified, so the creation
// succeeds and Start carries the reason, which Applied reports as a failed <operation>:start
// outcome. The only error is a persistence failure.
func (e *ManagedEngine) startCreated(ctx context.Context, j *managedJournal) error {
	if j.NVRAMInitializationPath != "" && !j.NVRAMInitialized {
		return errors.New("VM NVRAM initialization is incomplete")
	}
	if !j.Command.VM.StartAfterCreate || j.Start != "" {
		return nil
	}
	j.Stage = "starting"
	js, err := e.journals()
	if err != nil {
		return err
	}
	if len(j.Disks) > 0 {
		if _, err = e.diskChains(ctx, js, *j); err != nil {
			return err
		}
		if err = ensureVMStorage(ctx, js, *j.Command.VM, "ey"); err != nil {
			return err
		}
		if container := managedTPMContainerPath(*j.Command.VM, j.Disks); container != "" {
			if err = mountTPMContainer(ctx, container, j.Command.VM.ID); err != nil {
				return err
			}
		}
	}
	if err = ensureVMLeaseDefinition(ctx, js, *j.Command.VM); err != nil {
		return err
	}
	if err := e.save(*j); err != nil {
		return err
	}
	j.Start, j.StartOutcome, j.Stage = "started", startOutcomeStarted, "started"
	err = checkUSBClaims(ctx, *j.Command.VM, js, true)
	if err == nil {
		err = e.powerVM(ctx, protocol.VMPowerRequest{VMID: j.Command.VM.ID, Action: "start"}, j.Command.VM)
	}
	if err != nil {
		// The create journal has historically exposed a stable concise start outcome;
		// direct vm-power results retain the bounded native diagnostic for recovery.
		var powerErr powerRequestError
		switch {
		case errors.As(err, &powerErr):
			j.Start, j.StartOutcome = startOutcomeUncertain, startOutcomeUncertainRequest
		case errors.Is(err, errStartRefused):
			j.Start, j.StartOutcome = err.Error(), startOutcomeRefused
		default:
			j.Start, j.StartOutcome = err.Error(), startOutcomeFailedBeforeRequest
		}
	}
	return nil
}

// registrationConflict refuses a storage path, or a network source in its namespace, that
// another registration on this host still holds: pending, succeeded or uncertain. A failed
// registration releases its resource. VLAN and plain bridge registrations share the bridge
// namespace; libvirt networks have their own.
func registrationConflict(js []managedJournal, c protocol.Command) error {
	if c.Storage != nil {
		for _, old := range storageProjection(js) {
			if old.ID == c.Storage.ID || old.ID == c.OperationID {
				continue
			}
			sameSource := storageSourcesConflict(old, *c.Storage)
			sameIdentity := storageSameBacking(old.Identity, c.Storage.Identity)
			if sameSource || sameIdentity || storageRegistrationPath(old) == storageRegistrationPath(*c.Storage) {
				if old.Path != "" && old.Path == c.Storage.Path {
					return errors.New("storage path " + c.Storage.Path + " is already registered on this host as " + old.Name)
				}
				return errors.New("storage source is already registered on this host as " + old.Name)
			}
		}
	}
	removedNetworks := map[string]bool{}
	if c.Network != nil {
		for id := range networkTombstones(js) {
			removedNetworks[id] = true
		}
	}
	for _, old := range js {
		if old.Command.OperationID == c.OperationID || old.Result.Status == "failed" {
			continue
		}
		if c.Storage != nil && old.Command.Storage != nil {
			// Successful registrations are represented by storageProjection above,
			// including detach tombstones. This pass only reserves unresolved native
			// work, so an old source cannot block its own update or a later detach and
			// re-registration forever.
			if old.Result.Status != "pending" && old.Result.Status != "needs_attention" {
				continue
			}
			sameSource := storageSourcesConflict(*old.Command.Storage, *c.Storage)
			oldIdentity := old.Command.Storage.Identity
			if old.AppliedStorage != nil {
				oldIdentity = old.AppliedStorage.Identity
			}
			if sameSource || storageSameBacking(oldIdentity, c.Storage.Identity) || (c.Storage.Path != "" && old.Command.Storage.Path == c.Storage.Path) {
				return errors.New("storage source is already registered on this host as " + old.Command.Storage.Name)
			}
		}
		// A removed network released its bridge name: its registration is still in the
		// journal, but the host tore the bridge down, so it must not hold the namespace
		// against a fresh registration of the same uplink and VLAN.
		if c.Network != nil && old.Command.Network != nil && removedNetworks[old.Command.Network.ID] {
			continue
		}
		// A shared network's bridges change after it is registered, so sharedNetworkConflict
		// compares those in use now.
		if c.Network != nil && old.Command.Network != nil && (c.Network.Kind == "shared" || old.Command.Network.Kind == "shared") {
			continue
		}
		if c.Network != nil && old.Command.Network != nil && old.Command.Network.Source == c.Network.Source && (old.Command.Network.Kind == "network") == (c.Network.Kind == "network") {
			// A host that was master of its own cluster keeps that cluster's registration for
			// the same uplink and VLAN. Re-registering the identical network under the
			// joined cluster's ID configures nothing new, so refusing it would leave the
			// member unable to converge, and unable to resolve the cluster network for a
			// VM NIC, for as long as it stays in the cluster. Only a different definition,
			// or a duplicate inside one cluster, still holds the bridge namespace.
			if c.Network.Kind == "private" || old.Command.Network.ClusterID == c.Network.ClusterID || !protocol.IsClusterSharedNetwork(*c.Network) || old.Command.Network.Kind != c.Network.Kind ||
				old.Command.Network.Uplink != c.Network.Uplink || old.Command.Network.VLAN != c.Network.VLAN {
				return errors.New("network " + c.Network.Source + " is already registered on this host as " + old.Command.Network.Name)
			}
		}
	}
	return nil
}

// storageSourcesConflict rejects a second claimant on the same session or whole LUN. Sources of
// one target that share any portal share a session, and so its node settings.
func storageSourcesConflict(a, b protocol.StorageRegistration) bool {
	if a.StorageKind() == protocol.StorageKindLocal || a.StorageKind() != b.StorageKind() {
		return false
	}
	if a.StorageKind() != protocol.StorageKindISCSI {
		return reflect.DeepEqual(a.Source, b.Source)
	}
	av, bv := a.Source.ISCSI, b.Source.ISCSI
	if av == nil || bv == nil {
		return false
	}
	sameSession := iscsiPortalsOverlap(av, bv)
	// A shared volume group is the whole LUN: one LUN, one repository.
	sameLUN := av.WWID != "" && canonicalWWID(av.WWID) == canonicalWWID(bv.WWID)
	return sameSession || sameLUN
}

// storageSourceChanged compares transport and volume group identities, not observed paths.
func storageSourceChanged(a, b protocol.StorageRegistration) bool {
	if a.StorageKind() != b.StorageKind() {
		return true
	}
	if a.StorageKind() != protocol.StorageKindISCSI {
		return !reflect.DeepEqual(a.Source, b.Source)
	}
	av, bv := a.Source.ISCSI, b.Source.ISCSI
	if av == nil || bv == nil {
		return av != bv
	}
	return av.TargetIQN != bv.TargetIQN || !slices.EqualFunc(av.Portals(), bv.Portals(), func(a, b string) bool { return iscsiPortalKey(a) == iscsiPortalKey(b) }) ||
		av.LUN != bv.LUN || canonicalWWID(av.WWID) != canonicalWWID(bv.WWID) || av.Mode != bv.Mode || av.VolumeGroup != bv.VolumeGroup
}

func storageSameBacking(a, b protocol.StorageIdentity) bool {
	if a.NFS != nil && b.NFS != nil && a.NFS.FilesystemID != "" && a.NFS.FilesystemID == b.NFS.FilesystemID {
		return true
	}
	if a.SMB != nil && b.SMB != nil && a.SMB.MarkerID != "" && b.SMB.MarkerID != "" {
		// CIFS filesystem IDs are reconnect diagnostics, not durable identity: only Core's
		// marker may establish an alias, and two distinct markers must never collide just
		// because statfs reused an ID. Exact source equality is checked independently by
		// registrationConflict.
		return a.SMB.MarkerID == b.SMB.MarkerID
	}
	if a.ISCSI != nil && b.ISCSI != nil && a.ISCSI.WWID != "" && canonicalWWID(a.ISCSI.WWID) == canonicalWWID(b.ISCSI.WWID) && a.ISCSI.VolumeGroupUUID != "" && a.ISCSI.VolumeGroupUUID == b.ISCSI.VolumeGroupUUID {
		return true
	}
	return !reflect.DeepEqual(a, protocol.StorageIdentity{}) && reflect.DeepEqual(a, b)
}

// vmMACs lists a VM's effective interface addresses: the supplied MAC, or the one derived
// from the VM identity and interface index.
func vmMACs(v protocol.VMCreateSpec) []string {
	out := make([]string, len(v.NICs))
	for i, n := range v.NICs {
		out[i] = n.MAC
		if n.MAC == "" {
			out[i] = protocol.DerivedMAC(v.ID, i)
		}
	}
	return out
}

// vmConflict refuses a VM whose name or any effective MAC another vm-create in the journal
// still holds; a failed creation holds nothing, and neither does a request whose interfaces its
// cluster master has not admitted yet. libvirt's own domains are checked separately.
func vmConflict(js []managedJournal, v protocol.VMCreateSpec) error {
	macs := vmMACs(v)
	admitted := slices.DeleteFunc(slices.Clone(js), func(j managedJournal) bool { return j.Stage == "normalizing" })
	for id, old := range currentDefinitions(admitted) {
		if id == v.ID {
			continue
		}
		if old.Name == v.Name {
			return errors.New("VM name " + v.Name + " is already used on this host")
		}
		for _, mac := range vmMACs(old) {
			if slices.Contains(macs, mac) {
				return errors.New("MAC address " + mac + " is already used by VM " + old.Name + " on this host")
			}
		}
	}
	return nil
}
func (e *ManagedEngine) observeCreated(ctx context.Context, j managedJournal) error {
	return e.observeDefinition(ctx, j, "shut off")
}

// observeInterrupted is observeDefinition for work whose last step may not have run: an edit whose
// definition may still be the previous one is not proven applied (validateAppliedEdit).
func (e *ManagedEngine) observeInterrupted(ctx context.Context, j managedJournal, state string) error {
	if err := e.observeDefinition(ctx, j, state); err != nil || j.Command.Kind != "vm-update" || len(j.Domain) == 0 {
		return err
	}
	js, err := e.journals()
	if err != nil {
		return err
	}
	previous, err := managedCurrent(js, j.Command.VM.ID)
	if err != nil {
		return nil // no predecessor to mistake it for
	}
	b, err := managedVirsh(ctx, "dumpxml", j.Command.VM.ID, "--inactive")
	if err != nil {
		return errors.New("cannot read the VM's saved settings")
	}
	return validateAppliedEdit(b, previous.Domain, j.Domain, previous.Command.VM.USBDevices, j.Command.VM.USBDevices)
}

// observeDefinition proves a creation or edit landed: every disk is exclusively owned and the
// right size, autostart matches, the persistent definition matches the expected one and the VM
// is in the state the operation left it (an edit of a running guest keeps it running).
func (e *ManagedEngine) observeDefinition(ctx context.Context, j managedJournal, state string) error {
	if j.Stage == "ejecting-media" {
		js, err := e.journals()
		if err != nil {
			return err
		}
		cur, err := managedCurrent(js, j.Command.VM.ID)
		if err != nil {
			return err
		}
		drive := mediaEjectOnly(*cur.Command.VM, *j.Command.VM)
		if drive == "" {
			return errors.New("interrupted media eject has no exact predecessor")
		}
		return observeMediaEjectUpdate(ctx, j, drive)
	}
	if j.NVRAMInitializationPath != "" && !j.NVRAMInitialized {
		return errors.New("VM NVRAM initialization is incomplete")
	}
	if j.Command.VM == nil || len(j.Domain) == 0 || len(j.Disks) != len(j.Command.VM.Disks) {
		return errors.New("cannot read the VM's settings")
	}
	js, err := e.journals()
	if err != nil {
		return err
	}
	if err = activateVMVolumes(ctx, js, *j.Command.VM, "ey"); err != nil {
		return err
	}
	// Ownership is observed once per disk: exclusiveDisk rescans every domain each call, so this
	// costs disks × domains virsh calls. Batch it there if hosts ever carry many domains.
	for i, disk := range j.Disks {
		s, access, err := managedStorageByID(ctx, js, j.Command.VM.Disks[i].StorageID, 0)
		if err != nil {
			return err
		}
		if !managedVMOwns(s, access.Path, j.Command.VM.ID, disk) || s.ID != j.Command.VM.Disks[i].StorageID {
			return errors.New("created disk is outside its registered storage mount")
		}
		if _, _, ok := lvmVolumeOf(disk); ok {
			if err = checkManagedVolume(disk); err != nil {
				return err
			}
		} else {
			real, err := filepath.EvalSymlinks(disk)
			if err != nil || real != disk {
				return errors.New("created disk missing or replaced by symlink")
			}
			info, err := os.Stat(disk)
			if err != nil || !info.Mode().IsRegular() {
				return errors.New("created disk unavailable")
			}
			if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 {
				return errors.New("created disk has hardlink aliases")
			}
		}
		if err = checkImageWithBacking(ctx, disk, true); err != nil {
			return err
		}
		image, err := run(ctx, "qemu-img", "info", "--force-share", "--output=json", disk)
		if err != nil {
			return err
		}
		var imageInfo struct {
			Size int64 `json:"virtual-size"`
		}
		if json.Unmarshal(image, &imageInfo) != nil {
			return errors.New("cannot read the VM disk's size")
		}
		if imageInfo.Size != int64(j.Command.VM.Disks[i].SizeGiB)<<30 {
			return ErrDiskSizeChanged
		}
	}
	if _, err := e.diskChains(ctx, js, j); err != nil {
		return err
	}
	if j.Result.Status != "succeeded" {
		for _, move := range j.RehomedDisks {
			if err := verifyManagedDiskMoveComplete(ctx, move); err != nil {
				return err
			}
		}
	}
	info, err := managedVirsh(ctx, "dominfo", j.Command.VM.ID)
	if err != nil || !autostartDisabled(info) {
		return errors.New("Core cannot confirm libvirt autostart is off for this VM")
	}
	b, err := managedVirsh(ctx, "dumpxml", j.Command.VM.ID, "--inactive")
	if err != nil {
		return errors.New("cannot read the VM's saved settings")
	}
	if j.Command.Kind != "vm-update" {
		err = validateManagedDefinition(b, j.Domain, j.Command.VM.USBDevices)
	} else {
		err = validateEditedDefinition(b, j.Domain, j.Command.VM.USBDevices)
	}
	if err != nil {
		return err
	}
	observed, err := managedVirsh(ctx, "domstate", j.Command.VM.ID)
	if err == nil && strings.TrimSpace(string(observed)) == "shut off" {
		return nil // a VM edited while it ran may have been stopped since: its saved settings are the whole result
	}
	if err != nil || strings.TrimSpace(string(observed)) != state {
		return errors.New("VM state is not confirmed " + state + "; no effects replayed")
	}
	if state == "running" {
		live, err := managedVirsh(ctx, "dumpxml", j.Command.VM.ID)
		if err != nil {
			return errors.New("cannot read the running VM's devices")
		}
		if err := validateManagedLiveDevices(live, j.Domain, j.Command.VM.USBDevices); err != nil {
			return err
		}
	}
	return nil
}

// Extra live devices are allowed while a guest is still acknowledging a detach. Every
// requested device must already be present and tuned before a live edit can succeed.
func validateManagedLiveDevices(b, expected []byte, usb ...[]protocol.VMUSBDevice) error {
	var got, want managedDomain
	if xml.Unmarshal(b, &got) != nil || xml.Unmarshal(expected, &want) != nil {
		return errors.New("invalid running VM definition")
	}
	for _, disk := range want.Devices.Disks {
		if disk.Device != "disk" {
			continue
		}
		found := false
		for _, current := range got.Devices.Disks {
			if current.Target == disk.Target && diskFile(current) == diskFile(disk) && current.Driver.IOThread == disk.Driver.IOThread && sameDiskController(current, disk) {
				found = true
				break
			}
		}
		if !found || (disk.Driver.IOThread != 0 && !hasIOThread(got, disk.Driver.IOThread)) {
			return errors.New("running VM disk IOThread or attachment differs from the requested definition")
		}
	}
	for _, controller := range want.Devices.Controllers {
		if controller.Type != "scsi" || controller.Model != "virtio-scsi" {
			continue
		}
		found := false
		for _, current := range got.Devices.Controllers {
			if sameSCSIController(current, controller) {
				found = true
				break
			}
		}
		if !found || (controllerIOThread(controller) != 0 && !hasIOThread(got, controllerIOThread(controller))) {
			return errors.New("running VM SCSI controller IOThread differs from the requested definition")
		}
	}
	for _, nic := range want.Devices.Interfaces {
		found := false
		for _, current := range got.Devices.Interfaces {
			if current.MAC == nic.MAC && current.Type == nic.Type && sameNICSource(current, nic) && current.Model == nic.Model && nicQueues(current) == nicQueues(nic) && sameNICGuest(current, nic) {
				found = true
				break
			}
		}
		if !found {
			return errors.New("running VM network queues or attachment differ from the requested definition")
		}
	}
	if !sameProjectedHostdevs(got.Devices.Hostdev, want.Devices.Hostdev, usb...) {
		return errors.New("running VM physical devices differ from the requested definition")
	}
	return nil
}

// autostartDisabled requires an explicit disabled value from virsh dominfo.
func autostartDisabled(b []byte) bool {
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "Autostart:" {
			return f[1] == "disable"
		}
	}
	return false
}
func bootOrder(b *managedBootOrder) int {
	if b == nil {
		return 0
	}
	return b.Order
}
func managedMemoryKiB(memory memoryXML) (uint64, bool) {
	if memory.Value < 0 {
		return 0, false
	}
	unit := uint64(1)
	switch memory.Unit {
	case "", "KiB", "k": // libvirt defaults an omitted unit to KiB.
	case "MiB":
		unit = 1024
	default:
		return 0, false
	}
	value := uint64(memory.Value)
	if value > ^uint64(0)/unit {
		return 0, false
	}
	return value * unit, true
}
func validateManagedDefinition(b, expected []byte, usb ...[]protocol.VMUSBDevice) error {
	var got, want managedDomain
	if xml.Unmarshal(b, &got) != nil || xml.Unmarshal(expected, &want) != nil {
		return errors.New("invalid persistent VM definition")
	}
	return validateManagedDomain(b, got, want, usb...)
}

// validateEditedDefinition also compares what an edit can change and validateManagedDefinition lets
// differ, so an edit that never reached libvirt is not taken for one that did.
func validateEditedDefinition(b, expected []byte, usb ...[]protocol.VMUSBDevice) error {
	if err := validateManagedDefinition(b, expected, usb...); err != nil {
		return err
	}
	var got, want managedDomain
	if xml.Unmarshal(b, &got) != nil || xml.Unmarshal(expected, &want) != nil {
		return errors.New("invalid persistent VM definition")
	}
	if !sameCPUFeatures(got.CPU.Features, want.CPU.Features) {
		return errors.New("VM CPU features changed")
	}
	for _, disk := range want.Devices.Disks {
		if disk.Device == "disk" && !slices.ContainsFunc(got.Devices.Disks, func(g managedDisk) bool {
			return g.Target.Dev == disk.Target.Dev && g.Driver.Cache == disk.Driver.Cache
		}) {
			return errors.New("VM disk cache mode changed")
		}
	}
	for _, nic := range want.Devices.Interfaces {
		if nic.MTU == nil && slices.ContainsFunc(got.Devices.Interfaces, func(g managedNIC) bool { return g.MAC == nic.MAC && g.MTU != nil }) {
			return errors.New("VM network adapter MTU changed")
		}
	}
	if clockOffset(got) != clockOffset(want) || (got.Features.HyperV == nil) != (want.Features.HyperV == nil) {
		return errors.New("VM clock or Windows settings changed")
	}
	return nil
}

// clockOffset is where a domain's clock starts; libvirt states "utc" for a domain that names none.
func clockOffset(d managedDomain) string {
	if d.Clock == nil {
		return "utc"
	}
	return d.Clock.Offset
}

// validateAppliedEdit is validateEditedDefinition for an edit of the definition previous that may not
// have been saved. A machine alias such as q35 also matches a version of it, so an edit from that
// version to the alias is not proven applied while the definition equals the previous one. After a
// define that succeeded the two may well be equal: the alias can stand for that very version.
func validateAppliedEdit(b, previous, expected []byte, previousUSB, usb []protocol.VMUSBDevice) error {
	if err := validateEditedDefinition(b, expected, usb); err != nil {
		return err
	}
	if machine := machineOf(b); machine != machineOf(expected) && machine == machineOf(previous) && validateEditedDefinition(b, previous, previousUSB) == nil {
		return errors.New("VM machine type is not changed")
	}
	return nil
}

func machineOf(b []byte) string {
	var d managedDomain
	_ = xml.Unmarshal(b, &d)
	return d.OS.Type.Machine
}

func validateManagedDomain(b []byte, got, want managedDomain, usb ...[]protocol.VMUSBDevice) error {
	gotMemory, gotMemoryOK := managedMemoryKiB(got.Memory)
	wantMemory, wantMemoryOK := managedMemoryKiB(want.Memory)
	if got.UUID != want.UUID || got.Name != want.Name || got.Type != "kvm" || got.VCPU != want.VCPU || got.IOThreads != want.IOThreads || !gotMemoryOK || !wantMemoryOK || gotMemory != wantMemory || len(got.Devices.Disks) != len(want.Devices.Disks) || len(got.Devices.Interfaces) != len(want.Devices.Interfaces) {
		return errors.New("VM definition differs from requested ownership or resources")
	}
	if want.IOThreadIDs != nil {
		for _, thread := range want.IOThreadIDs.Threads {
			if !hasIOThread(got, thread.ID) {
				return errors.New("VM IOThread assignment changed")
			}
		}
	}
	// Devices are matched by identity (disk target, interface MAC), not position: libvirt
	// orders hot-plugged devices itself, and a renamed target or address is a real change.
	disks := map[string]managedDisk{}
	for _, disk := range got.Devices.Disks {
		if _, dup := disks[disk.Target.Dev]; dup {
			return errors.New("VM definition repeats a disk target")
		}
		disks[disk.Target.Dev] = disk
	}
	for _, expected := range want.Devices.Disks {
		disk, ok := disks[expected.Target.Dev]
		if !ok || !managedDiskMatchesOwnership(disk, expected) {
			return errors.New("VM disk assignment or boot order differs from requested ownership")
		}
		if expected.Driver.IOThread != 0 && !hasIOThread(got, expected.Driver.IOThread) {
			return errors.New("VM disk IOThread is missing")
		}
	}
	for _, expected := range want.Devices.Controllers {
		if expected.Type != "scsi" || expected.Model != "virtio-scsi" {
			continue
		}
		found := false
		for _, controller := range got.Devices.Controllers {
			if sameSCSIController(controller, expected) {
				found = true
				break
			}
		}
		if !found {
			return errors.New("VM SCSI controller IOThread assignment changed")
		}
		if controllerIOThread(expected) != 0 && !hasIOThread(got, controllerIOThread(expected)) {
			return errors.New("VM SCSI controller IOThread is missing")
		}
	}
	// libvirt expands a machine alias such as q35 to its versioned form, and injects
	// check="none" (and migratable) on host-passthrough when the domain omitted check.
	if got.OS.Type.Arch != want.OS.Type.Arch || got.OS.Type.Value != want.OS.Type.Value || (got.OS.Type.Machine != want.OS.Type.Machine && !strings.HasPrefix(got.OS.Type.Machine, "pc-"+want.OS.Type.Machine+"-")) || (len(want.CPU.Features) > 0 && !sameCPUFeatures(got.CPU.Features, want.CPU.Features)) || got.CPU.Mode != want.CPU.Mode || got.CPU.Match != want.CPU.Match || !sameCPUCheck(got.CPU.Check, want.CPU.Check) || (got.CPU.Model == nil) != (want.CPU.Model == nil) || (got.CPU.Model != nil && *got.CPU.Model != *want.CPU.Model) {
		return errors.New("VM CPU or machine changed")
	}
	if want.CPU.Topology != nil && (got.CPU.Topology == nil || *got.CPU.Topology != *want.CPU.Topology) {
		return errors.New("VM CPU topology changed")
	}
	if (want.OS.Firmware == "efi" && got.OS.Firmware != "efi") || (want.OS.Firmware == "" && got.OS.Firmware != "" && got.OS.Firmware != "bios") {
		return errors.New("VM firmware changed")
	}
	if want.OS.NVRAM != nil && (got.OS.NVRAM == nil || got.OS.NVRAM.location() != want.OS.NVRAM.location() || (got.OS.NVRAM.Type == "block") != (want.OS.NVRAM.Type == "block") || got.OS.NVRAM.Format != want.OS.NVRAM.Format && want.OS.NVRAM.Format != "") {
		return errors.New("VM firmware variable store changed")
	}
	if err := checkFirmwareAndTPM(got, want); err != nil {
		return err
	}
	// Per-device boot order and an <os> boot list cannot coexist; only the former is requested.
	if len(got.OS.Boot) != 0 {
		return errors.New("VM boot order changed")
	}
	// The balloon distinguishes the modes: no device for dedicated, virtio free page reporting
	// for maximum. A libvirt that does not echo the attribute must not fail every such VM.
	if got.Devices.Memballoon.Model != want.Devices.Memballoon.Model || (got.Devices.Memballoon.FreePageReporting != "" && got.Devices.Memballoon.FreePageReporting != want.Devices.Memballoon.FreePageReporting) {
		return errors.New("VM memory mode changed")
	}
	if !reflect.DeepEqual(got.MemoryBacking, want.MemoryBacking) {
		return errors.New("VM physical memory reservation differs from requested configuration")
	}
	if want.CurrentMemory != nil {
		current := got.Memory // libvirt defaults an omitted currentMemory to memory.
		if got.CurrentMemory != nil {
			current = *got.CurrentMemory
		}
		gotCurrentMemory, gotCurrentMemoryOK := managedMemoryKiB(current)
		wantCurrentMemory, wantCurrentMemoryOK := managedMemoryKiB(*want.CurrentMemory)
		if !gotCurrentMemoryOK || !wantCurrentMemoryOK || gotCurrentMemory != wantCurrentMemory {
			return errors.New("VM current memory differs from requested allocation")
		}
	}
	if !sameSysInfo(got.SysInfo, want.OS.Firmware == "efi" && pciHostdevCount(want.Devices.Hostdev) > 0) {
		return errors.New("unsupported VM firmware configuration")
	}
	var devices domainXML
	if xml.Unmarshal(b, &devices) != nil || !sameProjectedHostdevs(got.Devices.Hostdev, want.Devices.Hostdev, usb...) || len(devices.Devices.Filesystems) != 0 || len(got.Devices.Graphics) != 1 || got.Devices.Graphics[0].Type != "vnc" || got.Devices.Graphics[0].Listen.Type != "socket" {
		return errors.New("unsupported VM devices or exposed graphics")
	}
	nics := map[string]managedNIC{}
	for _, nic := range got.Devices.Interfaces {
		if _, dup := nics[nic.MAC.Address]; dup {
			return errors.New("VM definition repeats a MAC address")
		}
		nics[nic.MAC.Address] = nic
	}
	for _, w := range want.Devices.Interfaces {
		// Compared field by field rather than as whole structs: MTU is a pointer, so struct
		// equality would compare addresses and reject every adapter that carries one.
		nic, ok := nics[w.MAC.Address]
		if !ok || nic.Type != w.Type || !sameNICSource(nic, w) || nic.Model != w.Model || nicQueues(nic) != nicQueues(w) || !sameNICGuest(nic, w) || !sameMTU(nic.MTU, w.MTU) ||
			(w.Alias != nil && (nic.Alias == nil || nic.Alias.Name != w.Alias.Name)) || !sameNICAddress(nic.Address, w.Address) {
			return errors.New("VM network assignment changed")
		}
	}
	return nil
}

func sameNICAddress(got, want *managedAddress) bool {
	if want == nil {
		return true
	}
	if got == nil || len(got.Attributes) != len(want.Attributes) {
		return false
	}
	for _, attr := range want.Attributes {
		if !slices.Contains(got.Attributes, attr) {
			return false
		}
	}
	return true
}

func controllerIOThread(c managedController) int {
	if c.Driver == nil {
		return 0
	}
	return c.Driver.IOThread
}

// controllerIndex reads a controller's index; one defined without an index is the first.
func controllerIndex(c managedController) int {
	if c.Index == nil {
		return 0
	}
	return *c.Index
}

// scsiDriveAddress places a SCSI disk alone on the controller at index.
func scsiDriveAddress(index int) *managedAddress {
	attr := func(name, value string) xml.Attr { return xml.Attr{Name: xml.Name{Local: name}, Value: value} }
	return &managedAddress{Attributes: []xml.Attr{attr("type", "drive"), attr("controller", strconv.Itoa(index)), attr("bus", "0"), attr("target", "0"), attr("unit", "0")}}
}

// hasSCSIController reports whether controllers include the SCSI controller at index.
func hasSCSIController(controllers []managedController, index int) bool {
	return slices.ContainsFunc(controllers, func(c managedController) bool { return c.Type == "scsi" && controllerIndex(c) == index })
}

// sameSCSIController matches a virtio-scsi controller by index and I/O thread.
func sameSCSIController(got, want managedController) bool {
	return got.Type == want.Type && got.Model == want.Model && controllerIndex(got) == controllerIndex(want) && controllerIOThread(got) == controllerIOThread(want)
}

// sameDiskController reports whether got sits on the SCSI controller want is addressed to.
func sameDiskController(got, want managedDisk) bool {
	return want.Address == nil || got.Address.attr("controller") == want.Address.attr("controller")
}

// Omitted and explicit on are equivalent libvirt defaults.
func sameNICGuest(got, want managedNIC) bool {
	values := func(n managedNIC) managedNICGuest {
		v := managedNICGuest{}
		if n.Driver != nil && n.Driver.Guest != nil {
			v = *n.Driver.Guest
		}
		for _, value := range []*string{&v.Checksum, &v.TSO4, &v.TSO6, &v.ECN, &v.UFO} {
			if *value == "" {
				*value = "on"
			}
		}
		return v
	}
	return values(got) == values(want)
}

func nicQueues(n managedNIC) int {
	if n.Driver == nil || n.Driver.Queues == 0 {
		return 1
	}
	return n.Driver.Queues
}

func sameNICSource(got, want managedNIC) bool {
	if want.Type == "network" {
		return got.Source.Network == want.Source.Network
	}
	return got.Source == want.Source
}

// sameCPUCheck tolerates libvirt injecting check="none" when the domain omitted the attribute.
func sameCPUCheck(got, want string) bool {
	return got == want || (want == "" && got == "none")
}

// diskFile is a disk's image: its file, or the device of a block disk on shared LVM. It is
// empty for an empty CD drive.
func diskFile(d managedDisk) string {
	if d.Source == nil {
		return ""
	}
	if d.Type == "block" {
		return d.Source.Dev
	}
	return d.Source.File
}

// sameMTU enforces a requested size and tolerates one we did not request, matching how the
// balloon attribute is treated: a libvirt that adds its own default must not fail every VM.
func sameMTU(got, want *mtuXML) bool {
	return want == nil || (got != nil && *got == *want)
}

// carryFirmwareVariables keeps existing UEFI and TPM state during an edit. The observed
// definition's variable-store path is authoritative: moving to a regenerated UUID path would
// discard boot entries and Secure Boot variables.
func carryFirmwareVariables(expected, current []byte) ([]byte, error) {
	var want, got managedDomain
	if xml.Unmarshal(expected, &want) != nil || xml.Unmarshal(current, &got) != nil {
		return nil, errors.New("cannot read VM firmware variable store")
	}
	if want.OS.Firmware == "efi" && got.OS.Firmware == "efi" {
		if got.OS.NVRAM.location() == "" {
			return nil, errors.New("existing UEFI VM has no firmware variable store; inspect it on the host before editing")
		}
		want.OS.setNVRAM(got.OS.NVRAM.location())
	}
	if want.Devices.TPM != nil && got.Devices.TPM != nil {
		if _, err := managedTPMStateSource(got, got.UUID); err != nil {
			return nil, err
		}
		want.Devices.TPM.Backend.Source = got.Devices.TPM.Backend.Source
	}
	return xml.Marshal(want)
}

func firmwareRemoved(before, after protocol.VMCreateSpec) bool {
	return before.Boot.Firmware == "uefi" && after.Boot.Firmware != "uefi"
}

// firmwareVariablesFile accepts only the exact libvirt-owned NVRAM directory and one regular
// file directly within it (a diskless VM's store), or a store beside a VM's first disk: nvram.fd
// in its VM directory on file storage (vmDirNVRAMFile) or its NVRAM volume on shared LVM. A missing file is valid for a UEFI
// domain that has never started; it also makes cleanup retries idempotent. Never follow a
// symlink from a privileged cleanup.
func firmwareVariablesFile(path string) error {
	if nvramVolume(path) {
		return nil
	}
	if filepath.Clean(path) != path || (filepath.Dir(path) != firmwareVariablesDir && !vmDirNVRAMFile(path)) || filepath.Base(path) == "." {
		return errors.New("VM firmware variable store is outside libvirt's NVRAM directory")
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("VM firmware variable store is not a regular file")
	}
	return nil
}

func removeFirmwareVariables(ctx context.Context, path string) error {
	if err := firmwareVariablesFile(path); err != nil {
		return err
	}
	if nvramVolume(path) {
		return lvmRemoveVolume(ctx, path)
	}
	if err := os.Remove(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return syncManagedDir(filepath.Dir(path))
}

// nvramUndefineFlag keeps libvirt from unlinking a volume's device node: Core removes an
// NVRAM volume itself.
func nvramUndefineFlag(path string) string {
	if nvramVolume(path) {
		return "--keep-nvram"
	}
	return "--nvram"
}

const (
	secureBootVariablesStage = "updating-secure-boot-vars"
	secureBootDefiningStage  = "defining-secure-boot"
)

// secureBootChanged is deliberately separate from the XML feature change: libvirt chooses the
// firmware image, but OVMF enforces Secure Boot from this per-guest variable store.
func secureBootChanged(before, after protocol.VMCreateSpec) bool {
	return before.Boot.Firmware == "uefi" && after.Boot.Firmware == "uefi" && before.Boot.SecureBootEnabled() != after.Boot.SecureBootEnabled()
}

type firmwareVariablesJSON struct {
	Version   int                `json:"version"`
	Variables []firmwareVariable `json:"variables"`
}

type firmwareVariable struct {
	Name string `json:"name"`
	GUID string `json:"guid"`
	Attr int    `json:"attr"`
	Data string `json:"data"`
	Time string `json:"time,omitempty"`
}

const (
	efiGlobalVariableGUID          = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
	efiSecureBootEnableDisableGUID = "f0a30bc7-af08-4556-99c4-001009c93a44"
	efiCustomModeEnableGUID        = "c076ec0c-7028-4399-a072-71ee5c448b9f"
	efiImageSecurityDatabaseGUID   = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
)

// firmwareVariablesState uses the supported Debian virt-fw-vars JSON output, rather than
// parsing its human-readable print format. enrolled needs a PK and, when the offline store
// exposes it, SetupMode false.
func firmwareVariablesState(ctx context.Context, path string) (enabled, enrolled bool, err error) {
	vars, err := readFirmwareVariables(ctx, path)
	if err != nil {
		return false, false, err
	}
	values := map[string]string{}
	for _, variable := range vars.Variables {
		if variable.Name == "SecureBootEnable" || variable.Name == "SetupMode" || variable.Name == "PK" {
			wantGUID := efiGlobalVariableGUID
			if variable.Name == "SecureBootEnable" {
				wantGUID = efiSecureBootEnableDisableGUID
			}
			if strings.ToLower(variable.GUID) != wantGUID {
				return false, false, errors.New("VM firmware variable has an unexpected EFI GUID")
			}
			if _, duplicate := values[variable.Name]; duplicate {
				return false, false, errors.New("VM firmware variable state is ambiguous")
			}
		}
		values[variable.Name] = variable.Data
	}
	// The firmware build without Secure Boot never writes SecureBootEnable.
	secureBoot, ok := values["SecureBootEnable"]
	if ok && secureBoot != "00" && secureBoot != "01" {
		return false, false, errors.New("VM firmware SecureBootEnable state is invalid")
	}
	if setupMode, ok := values["SetupMode"]; ok && setupMode != "00" && setupMode != "01" {
		return false, false, errors.New("VM firmware SetupMode state is invalid")
	}
	enabled = secureBoot == "01"
	// SetupMode is a runtime-derived variable and OVMF's offline VARS templates commonly omit
	// it. A present setup-mode value is evidence; its absence is not. PK is the durable proof
	// that a previously Secure-Boot-on store remains enrolled.
	return enabled, values["PK"] != "" && values["SetupMode"] != "01", nil
}

func readFirmwareVariables(ctx context.Context, path string) (firmwareVariablesJSON, error) {
	var b []byte
	err := withRawFirmwareVariables(ctx, path, func(raw string) (err error) {
		b, err = run(ctx, "virt-fw-vars", "--input", raw, "--output-json", "-")
		return err
	})
	if err != nil {
		return firmwareVariablesJSON{}, errors.New("cannot inspect VM firmware variables: " + err.Error())
	}
	var vars firmwareVariablesJSON
	if err = json.Unmarshal(b, &vars); err != nil {
		return firmwareVariablesJSON{}, errors.New("cannot read VM firmware variable state")
	}
	seen := map[string]bool{}
	for _, variable := range vars.Variables {
		identity := variable.Name + "\x00" + strings.ToLower(variable.GUID)
		if seen[identity] {
			return firmwareVariablesJSON{}, errors.New("VM firmware variable store repeats an EFI variable")
		}
		seen[identity] = true
	}
	return vars, nil
}

// withRawFirmwareVariables gives use the variable store at path as a raw file: the store itself, or
// a private copy of a volume's guest-visible content.
func withRawFirmwareVariables(ctx context.Context, path string, use func(raw string) error) error {
	if nvramVolume(path) {
		return withRawNVRAMVolume(ctx, path, use)
	}
	return use(path)
}

// secureBootVariablesPreserved makes the native tool's intended logical in-place behavior an
// observed requirement: every existing variable except the documented Secure Boot controls must
// be byte-for-byte unchanged. This protects Boot####, BootOrder and operator-provided keys. Turning
// Secure Boot on may add the keys a store lacks (secureBootKeys), never replace one.
func secureBootVariablesPreserved(ctx context.Context, source, output string, enabled bool) error {
	before, err := readFirmwareVariables(ctx, source)
	if err != nil {
		return err
	}
	after, err := readFirmwareVariables(ctx, output)
	if err != nil {
		return err
	}
	key := firmwareVariableKey
	values := func(vars firmwareVariablesJSON) map[string]string {
		out := map[string]string{}
		for _, variable := range vars.Variables {
			out[key(variable.Name, variable.GUID)] = variable.Data
		}
		return out
	}
	allowed := func(k string) bool {
		return k == key("SecureBootEnable", efiSecureBootEnableDisableGUID) ||
			(enabled && (k == key("CustomMode", efiCustomModeEnableGUID) || k == key("dbx", efiImageSecurityDatabaseGUID)))
	}
	left, right := values(before), values(after)
	for k, value := range left {
		if !allowed(k) && right[k] != value {
			return errors.New("VM firmware tool changed a guest variable outside Secure Boot")
		}
	}
	for k := range right {
		if !allowed(k) {
			if _, exists := left[k]; !exists && !(enabled && isSecureBootKey(k)) {
				return errors.New("VM firmware tool added an unexpected guest variable")
			}
		}
	}
	return nil
}

func firmwareVariableKey(name, guid string) string { return name + "\x00" + strings.ToLower(guid) }

func isSecureBootKey(key string) bool {
	return slices.Contains([]string{
		firmwareVariableKey("PK", efiGlobalVariableGUID), firmwareVariableKey("KEK", efiGlobalVariableGUID),
		firmwareVariableKey("db", efiImageSecurityDatabaseGUID), firmwareVariableKey("dbx", efiImageSecurityDatabaseGUID),
	}, key)
}

// secureBootKeys writes to path, for virt-fw-vars --set-json, the keys a new VM with Secure Boot
// on starts with that the store at nvram lacks.
func secureBootKeys(ctx context.Context, nvram, path string) error {
	store, err := readFirmwareVariables(ctx, nvram)
	if err != nil {
		return err
	}
	keys, err := readFirmwareVariables(ctx, filepath.Join(ovmfDir, "OVMF_VARS_4M.ms.fd"))
	if err != nil {
		return err
	}
	keys.Variables = slices.DeleteFunc(keys.Variables, func(v firmwareVariable) bool {
		key := firmwareVariableKey(v.Name, v.GUID)
		return !isSecureBootKey(key) || slices.ContainsFunc(store.Variables, func(have firmwareVariable) bool {
			return firmwareVariableKey(have.Name, have.GUID) == key
		})
	})
	b, err := json.Marshal(keys)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0600)
}

// firmwareVariablesDigest hashes a variable store, or a Secure Boot edit's temporary copy of one,
// whose place the caller checked. It never follows a symlink.
func firmwareVariablesDigest(path string) (string, os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil, errors.New("VM firmware variable store does not exist; start the VM once or recreate it before changing Secure Boot")
		}
		return "", nil, err
	}
	if !info.Mode().IsRegular() {
		return "", nil, errors.New("VM firmware variable store is not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", nil, err
	}
	return hex.EncodeToString(h.Sum(nil)), info, nil
}

func secureBootMetadata(info os.FileInfo) (mode, uid, gid uint32, err error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, 0, errors.New("cannot read VM firmware variable store ownership")
	}
	return uint32(info.Mode().Perm()), stat.Uid, stat.Gid, nil
}

// secureBootStore is the digest of the variable store at path and the owner and mode its new copy
// takes. A volume's digest is of its guest-visible content, and its copy is Core's own file.
func secureBootStore(ctx context.Context, path string) (digest string, mode, uid, gid uint32, err error) {
	if nvramVolume(path) {
		digest, _, err = nvramVolumeRawDigest(ctx, path)
		return digest, 0600, uint32(os.Getuid()), uint32(os.Getgid()), err
	}
	digest, info, err := firmwareVariablesDigest(path)
	if err != nil {
		return "", 0, 0, 0, err
	}
	mode, uid, gid, err = secureBootMetadata(info)
	return digest, mode, uid, gid, err
}

func preserveFirmwareXattrs(source, target string) error {
	n, err := syscall.Listxattr(source, nil)
	if err != nil {
		if errors.Is(err, syscall.ENOTSUP) {
			return nil
		}
		return err
	}
	if n == 0 {
		return nil
	}
	names := make([]byte, n)
	if _, err = syscall.Listxattr(source, names); err != nil {
		return err
	}
	for _, name := range strings.Split(strings.TrimSuffix(string(names), "\x00"), "\x00") {
		if name == "" {
			continue
		}
		size, err := syscall.Getxattr(source, name, nil)
		if err != nil {
			return err
		}
		value := make([]byte, size)
		if _, err = syscall.Getxattr(source, name, value); err != nil {
			return err
		}
		if err = syscall.Setxattr(target, name, value, 0); err != nil {
			return err
		}
	}
	return nil
}

// secureBootCopyBase is what the new copy of the store at nvram is named after: the store itself, or
// for a volume a file in this host's variable store directory.
func secureBootCopyBase(nvram string) string {
	if nvramVolume(nvram) {
		return filepath.Join(firmwareVariablesDir, filepath.Base(nvram))
	}
	return nvram
}

func secureBootTemporary(path string, mode, uid, gid uint32) (string, error) {
	base := secureBootCopyBase(path)
	f, err := os.CreateTemp(filepath.Dir(base), "."+filepath.Base(base)+".secure-boot-")
	if err != nil {
		return "", err
	}
	name := f.Name()
	if err = f.Chmod(os.FileMode(mode)); err == nil {
		err = f.Chown(int(uid), int(gid))
	}
	if err == nil && base == path {
		err = preserveFirmwareXattrs(path, name)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}

// secureBootTemporaryOf reports the temporary copy secureBootTemporary makes of the store at
// nvram, whatever the store is called.
func secureBootTemporaryOf(nvram, path string) bool {
	base := secureBootCopyBase(nvram)
	return filepath.Clean(path) == path && filepath.Dir(path) == filepath.Dir(base) &&
		strings.HasPrefix(filepath.Base(path), "."+filepath.Base(base)+".secure-boot-")
}

func removeSecureBootTemporary(nvram, path string) error {
	if path == "" {
		return nil
	}
	if !secureBootTemporaryOf(nvram, path) {
		return errors.New("VM firmware temporary file is not beside the VM's variable store")
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("VM firmware temporary file is not a regular file")
	}
	return os.Remove(path)
}

func syncFirmwareVariables(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	err = f.Sync()
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return syncManagedDir(filepath.Dir(path))
}

func secureBootTemporaryValid(ctx context.Context, path string, j managedJournal) error {
	if !secureBootTemporaryOf(j.SecureBootNVRAM, path) {
		return errors.New("VM firmware temporary file is not beside the VM's variable store")
	}
	digest, info, err := firmwareVariablesDigest(path)
	if err != nil {
		return err
	}
	mode, uid, gid, err := secureBootMetadata(info)
	if err != nil || mode != j.SecureBootMode || uid != j.SecureBootUID || gid != j.SecureBootGID {
		return errors.New("VM firmware temporary file ownership changed")
	}
	if info.Size() == 0 {
		return errors.New("VM firmware temporary file is empty")
	}
	if j.SecureBootAfter != "" && digest != j.SecureBootAfter {
		return errors.New("VM firmware temporary file changed during Secure Boot update")
	}
	enabled, enrolled, err := firmwareVariablesState(ctx, path)
	if err != nil || enabled != j.SecureBootEnabled || (j.SecureBootEnabled && !enrolled) {
		return errors.New("VM firmware temporary file does not contain the requested Secure Boot state")
	}
	return nil
}

// prepareSecureBootVariables records the immutable source identity before any native mutation.
func (e *ManagedEngine) prepareSecureBootVariables(ctx context.Context, j *managedJournal) error {
	if j.SecureBootNVRAM != "" {
		return nil
	}
	if len(j.SecureBootPreviousDomain) == 0 {
		return errors.New("Core did not record the VM's Secure Boot setting before the change; check the VM on its host")
	}
	path, digest, mode, uid, gid, err := secureBootSource(ctx, j.Domain)
	if err != nil {
		return err
	}
	j.SecureBootNVRAM, j.SecureBootBefore = path, digest
	j.SecureBootMode, j.SecureBootUID, j.SecureBootGID = mode, uid, gid
	return e.save(*j)
}

// secureBootSource reads, without changing anything, the variable store a Secure Boot edit
// would modify. A volume must be active on this host.
func secureBootSource(ctx context.Context, domainXML []byte) (path, digest string, mode, uid, gid uint32, err error) {
	var domain managedDomain
	if xml.Unmarshal(domainXML, &domain) != nil || domain.OS.NVRAM.location() == "" {
		return "", "", 0, 0, 0, errors.New("cannot read VM firmware variable store before changing Secure Boot")
	}
	path = domain.OS.NVRAM.location()
	if err = firmwareVariablesFile(path); err != nil {
		return "", "", 0, 0, 0, err
	}
	if digest, mode, uid, gid, err = secureBootStore(ctx, path); err != nil {
		return "", "", 0, 0, 0, err
	}
	if _, _, err = firmwareVariablesState(ctx, path); err != nil {
		return "", "", 0, 0, 0, err
	}
	return path, digest, mode, uid, gid, nil
}

// finishSecureBootVariables is safe after a process death: source and temporary hashes decide
// whether it may resume, and the desired firmware variable is observed before an atomic rename.
func (e *ManagedEngine) finishSecureBootVariables(ctx context.Context, j *managedJournal) error {
	if j.SecureBootNVRAM == "" || j.SecureBootBefore == "" {
		return errors.New("Core did not record the Secure Boot change; check the VM on its host")
	}
	if err := firmwareVariablesFile(j.SecureBootNVRAM); err != nil {
		return err
	}
	digest, mode, uid, gid, err := secureBootStore(ctx, j.SecureBootNVRAM)
	if nvramVolume(j.SecureBootNVRAM) && j.SecureBootAfter != "" && (err != nil || digest != j.SecureBootBefore && digest != j.SecureBootAfter) {
		// Writing a volume is not atomic. Its complete new copy was saved first, so write it again.
		if err = secureBootTemporaryValid(ctx, j.SecureBootTemporary, *j); err != nil {
			return err
		}
		return e.replaceSecureBootStore(ctx, j)
	}
	if err != nil {
		return err
	}
	if mode != j.SecureBootMode || uid != j.SecureBootUID || gid != j.SecureBootGID {
		return errors.New("VM firmware variable store ownership changed during Secure Boot update")
	}
	if digest == j.SecureBootAfter && j.SecureBootAfter != "" {
		enabled, enrolled, err := firmwareVariablesState(ctx, j.SecureBootNVRAM)
		if err != nil || enabled != j.SecureBootEnabled || (j.SecureBootEnabled && !enrolled) {
			return errors.New("VM firmware variable store does not contain the requested Secure Boot state")
		}
		if err = removeSecureBootTemporary(j.SecureBootNVRAM, j.SecureBootTemporary); err != nil {
			return err
		}
		j.Stage = secureBootDefiningStage
		return e.save(*j)
	}
	if digest != j.SecureBootBefore {
		return errors.New("VM firmware variable store changed during Secure Boot update; inspect the VM on its host")
	}
	if j.SecureBootTemporary == "" {
		j.SecureBootTemporary, err = secureBootTemporary(j.SecureBootNVRAM, j.SecureBootMode, j.SecureBootUID, j.SecureBootGID)
		if err != nil {
			return err
		}
		if err = e.save(*j); err != nil {
			return err
		}
	}
	if err = secureBootTemporaryValid(ctx, j.SecureBootTemporary, *j); err != nil {
		// A pre-created or partial output is never trusted. It is safe to replace only after the
		// source digest above proved the original store is still present.
		if j.SecureBootAfter != "" {
			j.SecureBootAfter = ""
			if saveErr := e.save(*j); saveErr != nil {
				return saveErr
			}
		}
		if err = removeSecureBootTemporary(j.SecureBootNVRAM, j.SecureBootTemporary); err != nil {
			return err
		}
		j.SecureBootTemporary, err = secureBootTemporary(j.SecureBootNVRAM, j.SecureBootMode, j.SecureBootUID, j.SecureBootGID)
		if err != nil {
			return err
		}
		if err = e.save(*j); err != nil {
			return err
		}
		if err = writeSecureBootCopy(ctx, *j); err != nil {
			return fmt.Errorf("cannot update VM Secure Boot variables: %w", err)
		}
	}
	if err = secureBootTemporaryValid(ctx, j.SecureBootTemporary, *j); err != nil {
		return err
	}
	if err = secureBootVariablesPreserved(ctx, j.SecureBootNVRAM, j.SecureBootTemporary, j.SecureBootEnabled); err != nil {
		return err
	}
	if err = syncFirmwareVariables(j.SecureBootTemporary); err != nil {
		return err
	}
	j.SecureBootAfter, _, err = firmwareVariablesDigest(j.SecureBootTemporary)
	if err != nil {
		return err
	}
	if err = e.save(*j); err != nil {
		return err
	}
	return e.replaceSecureBootStore(ctx, j)
}

// writeSecureBootCopy writes the store with the requested Secure Boot state to its temporary copy.
func writeSecureBootCopy(ctx context.Context, j managedJournal) error {
	args := []string{"--output", j.SecureBootTemporary}
	if j.SecureBootEnabled {
		_, enrolled, err := firmwareVariablesState(ctx, j.SecureBootNVRAM)
		if err != nil {
			return err
		}
		if !enrolled {
			dir, err := os.MkdirTemp("", "nex-secure-boot-")
			if err != nil {
				return err
			}
			defer os.RemoveAll(dir)
			keys := filepath.Join(dir, "keys.json")
			if err = secureBootKeys(ctx, j.SecureBootNVRAM, keys); err != nil {
				return err
			}
			args = append(args, "--set-json", keys)
		}
		args = append(args, "--secure-boot")
	} else {
		args = append(args, "--set-false", "SecureBootEnable")
	}
	return withRawFirmwareVariables(ctx, j.SecureBootNVRAM, func(raw string) error {
		_, err := run(ctx, "virt-fw-vars", append(args, "--input", raw)...)
		return err
	})
}

// replaceSecureBootStore puts the verified new copy in place of the store.
func (e *ManagedEngine) replaceSecureBootStore(ctx context.Context, j *managedJournal) error {
	if nvramVolume(j.SecureBootNVRAM) {
		if err := writeNVRAMVolume(ctx, j.SecureBootTemporary, j.SecureBootNVRAM, j.SecureBootAfter); err != nil {
			return err
		}
		if err := removeSecureBootTemporary(j.SecureBootNVRAM, j.SecureBootTemporary); err != nil {
			return err
		}
	} else {
		if err := os.Rename(j.SecureBootTemporary, j.SecureBootNVRAM); err != nil {
			return err
		}
		if err := syncManagedDir(filepath.Dir(j.SecureBootNVRAM)); err != nil {
			return err
		}
	}
	j.Stage = secureBootDefiningStage
	return e.save(*j)
}

func strictSecureBootPredecessor(got, expected []byte) bool {
	// Both values come from virsh dumpxml. Do not re-parse and project them through managedDomain:
	// that would silently ignore XML Core does not understand and then overwrite it. Whitespace at
	// the edges is the one harmless normalization accepted here.
	return bytes.Equal(bytes.TrimSpace(got), bytes.TrimSpace(expected))
}

// finishSecureBootDefinition resumes only the define known not to have been sent yet (the
// predecessor is still persistent), or accepts the desired definition after a crash. It never
// redefines an unrecognised domain.
func (e *ManagedEngine) finishSecureBootDefinition(ctx context.Context, j *managedJournal) error {
	b, err := managedVirsh(ctx, "dumpxml", j.Command.VM.ID, "--inactive")
	if err != nil {
		return errors.New("cannot observe VM after Secure Boot update; inspect the VM on its host")
	}
	if validateManagedDefinition(b, j.Domain, j.Command.VM.USBDevices) == nil {
		j.Stage = "defined"
		return e.save(*j)
	}
	if len(j.SecureBootPreviousDomain) == 0 || !strictSecureBootPredecessor(b, j.SecureBootPreviousDomain) {
		return errors.New("VM definition changed during Secure Boot update; inspect the VM on its host")
	}
	domainPath := filepath.Join(e.stateDir, j.Command.OperationID+".xml")
	if err = atomicWrite(domainPath, j.Domain); err != nil {
		return err
	}
	if _, err = managedVirsh(ctx, "define", domainPath); err != nil {
		log.Printf("change of VM %s: libvirt did not save the new definition: %v", j.Command.VM.ID, err)
		return errors.New("Core cannot confirm the Secure Boot change was saved; check the VM on its host before retrying")
	}
	return nil
}

func firmwareUpdatePending(j managedJournal) bool {
	return firmwareRemovalPending(j) || j.Stage == secureBootVariablesStage || j.Stage == secureBootDefiningStage
}

// Local and remote recovery must finish the same firmware steps before observing the edit.
func (e *ManagedEngine) finishUpdateFirmware(ctx context.Context, j *managedJournal) error {
	if err := e.finishNVRAMInitialization(ctx, j); err != nil || !firmwareUpdatePending(*j) {
		return err
	}
	if firmwareRemovalPending(*j) {
		return e.finishFirmwareRemoval(ctx, j)
	}
	if state, err := ManagedVMState(ctx, j.Command.VM.ID); err != nil || state != "shut off" {
		return errors.New("the VM must be stopped to finish changing Secure Boot")
	}
	js, err := e.journals()
	if err != nil {
		return err
	}
	if err = activateVMVolumes(ctx, js, *j.Command.VM, "ey"); err != nil {
		return err
	}
	if j.Stage == secureBootVariablesStage {
		if err := e.finishSecureBootVariables(ctx, j); err != nil {
			return err
		}
	}
	return e.finishSecureBootDefinition(ctx, j)
}

// firmwareRemovalPending reports a UEFI-to-BIOS edit whose BIOS define is not yet observed:
// either the undefine boundary (cleaning-nvram) or the define after it (defining, which only
// firmware removal enters with NVRAMPath recorded). Both resume through finishFirmwareRemoval,
// so an interrupted or refused define after undefine is retried instead of stranding the VM.
func firmwareRemovalPending(j managedJournal) bool {
	return j.Stage == "cleaning-nvram" || (j.Stage == "defining" && j.NVRAMPath != "")
}

// finishFirmwareRemoval is safe to retry after the journal records cleaning-nvram. A UEFI
// definition proves the BIOS redefine landed; an absent domain proves undefine landed. In both
// cases it removes the exact journaled file after path validation, because libvirt can report a
// successful --nvram undefine while leaving that file behind.
func (e *ManagedEngine) finishFirmwareRemoval(ctx context.Context, j *managedJournal) error {
	b, err := managedVirsh(ctx, "dumpxml", j.Command.VM.ID, "--inactive")
	if err == nil {
		if validateManagedDefinition(b, j.Domain, j.Command.VM.USBDevices) == nil {
			if j.NVRAMPath == "" {
				return errors.New("VM firmware cleanup path was not recorded; inspect the VM on its host")
			}
			if err = removeFirmwareVariables(ctx, j.NVRAMPath); err != nil {
				return err
			}
			j.Stage = "defined"
			return nil
		}
		var d managedDomain
		if xml.Unmarshal(b, &d) != nil || d.OS.Firmware != "efi" {
			return errors.New("Core cannot tell how far the VM's firmware cleanup got; check the VM on its host")
		}
		if j.Stage == "defining" {
			// Undefine already landed before this stage was saved; a UEFI domain now is not ours.
			return errors.New("VM definition changed during firmware cleanup; inspect the VM on its host")
		}
		if d.OS.NVRAM.location() == "" {
			return errors.New("existing UEFI VM has no firmware variable store; inspect it on the host before editing")
		}
		if j.NVRAMPath == "" {
			if err = firmwareVariablesFile(d.OS.NVRAM.location()); err != nil {
				return err
			}
			j.NVRAMPath = d.OS.NVRAM.location()
			if err = e.save(*j); err != nil {
				return err
			}
		} else if j.NVRAMPath != d.OS.NVRAM.location() {
			return errors.New("VM firmware variable store changed during cleanup; inspect the VM on its host")
		}
		if state, err := ManagedVMState(ctx, j.Command.VM.ID); err != nil || state != "shut off" {
			return errors.New("the VM must be stopped before removing its firmware variables")
		}
		// The TPM stays with the VM across the firmware change; only the variable store goes.
		if _, err = managedVirsh(ctx, "undefine", j.Command.VM.ID, nvramUndefineFlag(j.NVRAMPath), "--keep-tpm"); err != nil {
			return errors.New("Core cannot confirm the VM's firmware settings were cleaned up; check the VM on its host before retrying")
		}
	} else {
		// A successful undefine leaves no persistent domain. Define is idempotent only after
		// that observation, never blindly replayed after an interrupted libvirt request.
		ids, listErr := managedVirsh(ctx, "list", "--all", "--uuid")
		if listErr != nil || slices.Contains(strings.Fields(string(ids)), j.Command.VM.ID) {
			return errors.New("Core cannot confirm the VM's firmware files were cleaned up; check the VM on its host before retrying")
		}
	}
	if j.NVRAMPath == "" {
		return errors.New("VM firmware cleanup path was not recorded; inspect the VM on its host")
	}
	if err = removeFirmwareVariables(ctx, j.NVRAMPath); err != nil {
		return err
	}
	domainPath := filepath.Join(e.stateDir, j.Command.OperationID+".xml")
	if err = atomicWrite(domainPath, j.Domain); err != nil {
		return err
	}
	j.Stage = "defining"
	if err = e.save(*j); err != nil {
		return err
	}
	if _, err = managedVirsh(ctx, "define", domainPath); err != nil {
		log.Printf("change of VM %s: libvirt did not save the new definition: %v", j.Command.VM.ID, err)
		return errors.New("Core cannot confirm the VM's new settings were saved; check the VM on its host before retrying")
	}
	return nil
}

// reconcile resumes or observes an interrupted operation. The entry stays pending while a
// resume runs, so a helper's mid-way save never persists a provisional needs_attention; only
// a result still unsettled at the end becomes needs_attention, keeping its reason.
func (e *ManagedEngine) reconcile(ctx context.Context, j managedJournal) (r protocol.Result, err error) {
	if j.Command.Kind == "bond-create" || j.Command.Kind == "bond-update" || j.Command.Kind == "bond-remove" {
		if !masterBondExecution(ctx) {
			return j.Result, ErrBondUncertain
		}
		if j.Stage == "bond-desired" {
			return e.reconcileBondDesired(j)
		}
		if j.Result.Status == "pending" && j.Stage == "validating" {
			j.Result.Status, j.Result.Error, j.Result.ObservedAt = "failed", "bond creation was interrupted before recording desired state", time.Now().UTC()
			return j.Result, e.save(j)
		}
		return j.Result, nil
	}
	if j.Command.Kind == "bond-local-create" || j.Command.Kind == "bond-local-update" || j.Command.Kind == "bond-local-remove" || j.Command.Kind == "bond-local-rehome" {
		if !localBondExecution(ctx) {
			return j.Result, ErrBondUncertain
		}
		if j.BondRecord != nil {
			return e.reconcileUnusedBond(ctx, j)
		}
		if j.Result.Status == "pending" && j.Stage == "validating" {
			j.Result.Status, j.Result.Error, j.Result.ObservedAt = "failed", "bond operation was interrupted before native work", time.Now().UTC()
			return j.Result, e.save(j)
		}
		return j.Result, nil
	}
	if j.RecoveryReservation != nil {
		return j.Result, nil
	}
	if j.Command.Kind == "snapshot-create" || j.Command.Kind == "snapshot-revert" || j.Command.Kind == "snapshot-delete" {
		if j.Result.Status == "pending" {
			j.Result.Status = "needs_attention"
			j.Result.Error = "the snapshot task was interrupted; retry it"
			j.Result.ObservedAt = time.Now().UTC()
			return j.Result, e.save(j)
		}
		return j.Result, nil
	}
	js, err := e.journals()
	if err != nil {
		return j.Result, err
	}
	if err = recoveryReservationRefusal(js, j.Command); err != nil {
		j.Result.Status, j.Result.Error = "needs_attention", err.Error()
		j.Result.ObservedAt = time.Now().UTC()
		return j.Result, e.save(j)
	}
	if j.Stage == editCleanupStage {
		err = e.finishEditCleanup(ctx, js, &j)
		return j.Result, err
	}
	recorded := j.Result.Error
	j.Result.Status, j.Result.Error = "pending", ""
	defer func() { r = unsettledNeedsAttention(r) }()
	// Network and media removal teardown is idempotent (absent bridge, absent file, absent
	// ISO all mean done), so an interrupted removal settles by re-running it.
	if slices.Contains([]string{"storage-register", "storage-update", "storage-recheck", "storage-detach", "storage-credential-retire", "network-register", "network-remove", "network-update", "network-map", "media-remove"}, j.Command.Kind) {
		if j.Command.Kind == "media-remove" && j.Stage == "removing" && j.MediaPath != "" {
			// The file's absence proves the removal only on a present, mounted repository: an
			// unmounted share hides the file too.
			// Readable before and after the look, so the look was at the mounted share, never at the
			// empty mount point beneath it.
			readable := isoStorageReadable(js, j.MediaPath)
			_, statErr := os.Lstat(j.MediaPath)
			if !readable || !isoStorageReadable(js, j.MediaPath) || statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
				// It may already be gone: it settles once the file can be seen again, never as a
				// failure now.
				j.Result.Status, j.Result.Error = "needs_attention", "cannot read the ISO's storage; the removal finishes once it can"
				j.Result.ObservedAt = time.Now().UTC()
				return j.Result, e.save(j)
			}
			if errors.Is(statErr, os.ErrNotExist) {
				forgetHostMedia(j.MediaPath)
				j.Result.Status, j.Result.Error = "succeeded", ""
				j.Result.ObservedAt = time.Now().UTC()
				return j.Result, e.save(j)
			}
		}
		if isResourceRemovalCommand(j.Command) {
			// apply persists stage "removing" before its first native effect. Reset
			// only when reconciling a prior result so a new attempt can prove a
			// pre-effect refusal independently of an older ambiguous stage.
			j.Stage = "validating"
		}
		js, err := e.journals()
		if err != nil {
			return j.Result, err
		}
		if err = e.apply(ctx, &j, js, nil); err == nil {
			j.Result.Status = "succeeded"
			j.Result.Error = ""
		} else {
			if isResourceRemovalCommand(j.Command) && j.Stage != "removing" {
				j.Stage = "removal-refused"
			}
			if errors.Is(err, ErrStorageRollbackUncertain) || j.Stage == "removing" || j.Command.StorageInitialization != nil {
				j.Result.Status = "needs_attention"
			} else {
				j.Result.Status = "failed"
			}
			j.Result.Error = err.Error()
			if j.Command.StorageInitialization != nil && recorded != "" {
				// A new refusal does not settle earlier writes or session cleanup.
				j.Result.Error = WithInspection(recorded, err)
			}
		}
	}
	rehomePending := j.Command.Kind == "vm-update" && len(j.RehomedDisks) > 0 && (j.Stage == "allocating" || j.Stage == "defining" || j.Stage == "detaching")
	if !rehomePending && (j.Command.Kind == "vm-create" || j.Command.Kind == "vm-update") && j.NVRAMInitializationPath != "" &&
		!j.NVRAMInitialized && (j.Stage == "defining" || j.Stage == "defined" || j.Stage == nvramInitializationStage) {
		if err := e.finishNVRAMInitialization(ctx, &j); err != nil {
			j.Result.Status, j.Result.Error = "needs_attention", err.Error()
			j.Result.ObservedAt = time.Now().UTC()
			return j.Result, e.saveReconciled(ctx, j)
		}
	}
	if j.Command.Kind == "vm-create" && j.Stage == "validating" {
		j.Result.Status, j.Result.Error = "failed", errCreateInterruptedUnallocated
	}
	if j.Command.Kind == "vm-create" && j.Stage == "allocating" {
		j.Result.Error = recorded
		settleUnappliedCreate(ctx, js, &j)
	}
	if j.Command.Kind == "vm-create" && (j.Stage == "defining" || j.Stage == "defined") {
		// The start step was never reached, so the re-sent creation runs it once now.
		if err := e.observer()(ctx, j, "shut off"); err == nil {
			j.Stage = "defined"
			if err = e.startCreated(ctx, &j); err != nil {
				return j.Result, err
			}
			j.Result.Status, j.Result.Error = "succeeded", ""
		}
	}
	// An interrupted edit is proven the same way, in whichever state it was applied.
	if j.Command.Kind == "vm-update" && firmwareUpdatePending(j) {
		defer releaseStoppedVMVolumes(ctx, js, j.Command.VM.ID)
		if err := e.finishUpdateFirmware(ctx, &j); err != nil {
			j.Result.Status, j.Result.Error = "needs_attention", "interrupted edit: "+err.Error()+"; inspect the VM on its host, then stop it and submit the edit again"
			j.Result.ObservedAt = time.Now().UTC()
			return j.Result, e.saveReconciled(ctx, j)
		}
	}
	if j.Command.Kind == "vm-update" && j.Stage == usbUpdateStage {
		js, readErr := e.journals()
		if readErr == nil {
			readErr = e.finishUSBUpdate(ctx, &j, js)
		}
		if readErr == nil {
			j.Result.Status, j.Result.Error, j.Stage = "succeeded", "", "defined"
		} else {
			j.Result.Error = "USB change not confirmed yet: " + readErr.Error()
		}
	} else if j.Command.Kind == "vm-update" && (rehomePending || firmwareMovePending(j) || updateObservable(j.Stage)) {
		if rehomePending || hasFirmwareMove(j) {
			defer releaseStoppedVMVolumes(ctx, js, j.Command.VM.ID)
		}
		var editErr error
		if rehomePending {
			editErr = e.finishRehomedDisksUpdate(ctx, &j, js)
		} else if firmwareMovePending(j) {
			editErr = e.finishFirmwareMigrationUpdate(ctx, &j, js)
		}
		if editErr == nil {
			editErr = e.observer()(ctx, j, updateState(j))
		}
		if editErr == nil {
			editErr = e.settleFirmwareMigration(ctx, &j, js)
		}
		if editErr == nil {
			j.Result.Status, j.Result.Error, j.Stage = "succeeded", "", "defined"
		} else {
			j.Result.Error = "interrupted edit: " + editErr.Error() + "; inspect the VM on its host, then stop it and submit the edit again"
			settleUnappliedMigration(ctx, js, &j)
		}
	}
	if j.Command.Kind == "vm-create" && (j.Stage == "starting" || j.Stage == "started") {
		// The start request was issued or interrupted; libvirt's state says which, and a
		// recorded outcome stands. Either way the creation succeeded.
		if err := settleStart(ctx, &j); err == nil {
			j.Result.Status, j.Result.Error = "succeeded", ""
		} else {
			j.Result.Error = err.Error()
		}
	}
	if j.Command.Kind == "vm-power" {
		if j.Stage != "powering" {
			// Nothing was issued yet: run the request once now.
			js, err := e.journals()
			if err != nil {
				return j.Result, err
			}
			if err = e.apply(ctx, &j, js, nil); err == nil {
				j.Result.Status = "succeeded"
				j.Result.Error = ""
			} else {
				if errors.Is(err, errPowerRequestUncertain) {
					j.Result.Status = "needs_attention"
				} else {
					j.Result.Status = "failed"
				}
				j.Result.Error = err.Error()
			}
		} else if err := e.observeRecoveredPower(ctx, *j.Command.Power); err == nil {
			j.Result.Status = "succeeded"
			j.Result.Error = ""
		} else if interruptedStartEnded(ctx, j) {
			j.Result.Status, j.Result.Error = "failed", errStartInterrupted
		} else {
			j.Result.Error = err.Error()
			if !j.PowerRequestedAt.IsZero() {
				// ManagedVMState does not confirm "in shutdown", the guest's own shutdown under way.
				if b, stateErr := managedVirsh(ctx, "domstate", j.Command.Power.VMID); stateErr == nil && slices.Contains([]string{"running", "in shutdown"}, strings.TrimSpace(string(b))) {
					j.Result.Error = guestShutdownPending{j.PowerRequestedAt}.Error()
				}
			}
		}
	}
	if j.Command.Kind == "vm-media" {
		if j.Stage != "changing-media" {
			js, err := e.journals()
			if err != nil {
				return j.Result, err
			}
			if err = e.apply(ctx, &j, js, nil); err == nil {
				j.Result.Status = "succeeded"
				j.Result.Error = ""
			} else {
				j.Result.Status = "failed"
				j.Result.Error = err.Error()
			}
		} else if err := mediaObserved(ctx, *j.Command.VMMedia, j.MediaPath); err == nil {
			j.Result.Status = "succeeded"
			j.Result.Error = ""
			if err := e.recordVMMedia(ctx, *j.Command.VMMedia); err != nil {
				return j.Result, err
			}
		} else {
			j.Result.Error = err.Error()
		}
	}
	if j.Command.Kind == "vm-delete" {
		if j.Stage != "undefining" && j.Stage != "wiping" {
			js, err := e.journals()
			if err != nil {
				return j.Result, err
			}
			if err = e.apply(ctx, &j, js, nil); err == nil {
				j.Result.Status = "succeeded"
				j.Result.Error = ""
			} else {
				j.Result.Status = "failed"
				if j.Stage == "undefining" || j.Stage == "wiping" {
					j.Result.Status = "needs_attention"
				}
				j.Result.Error = err.Error()
			}
		} else if err := e.resumeDelete(ctx, &j); err == nil {
			j.Result.Status = "succeeded"
			j.Result.Error = ""
		} else {
			j.Result.Error = err.Error()
		}
	}
	if j.Command.Kind == "vm-release-retained" {
		// Releasing is idempotent: files already unlinked are skipped, so an interrupted request is safely run again.
		js, err := e.journals()
		if err != nil {
			return j.Result, err
		}
		if err = e.apply(ctx, &j, js, nil); err == nil {
			j.Result.Status, j.Result.Error = "succeeded", ""
		} else {
			j.Result.Error = err.Error()
		}
	}
	if j.Command.Kind == "iso-import" && j.MediaPath != "" {
		if err := verifyImportedISO(ctx, j); err == nil {
			j.Result.Status = "succeeded"
			j.Result.Error = ""
		} else {
			_ = os.Remove(j.MediaPath + ".partial")
		}
	}
	if asked, finish := ctx.Value(finishUpdateKey{}).(bool); finish && resumableUpdate(js, j) {
		defer releaseStoppedVMVolumes(ctx, js, j.Command.VM.ID)
		if asked || growthProven(ctx, js, j) {
			return e.finishUpdate(ctx, j, js)
		}
		j.Result.Error = cmp.Or(recorded, j.Result.Error)
	}
	j.Result = unsettledNeedsAttention(j.Result)
	j.Result.ObservedAt = time.Now().UTC()
	return j.Result, e.saveReconciled(ctx, j)
}

func unsettledNeedsAttention(r protocol.Result) protocol.Result {
	if r.Status == "pending" {
		r.Status = "needs_attention"
		if r.Error == "" {
			r.Error = "interrupted; check the host before starting it again"
		}
	}
	return r
}

// vmEverHad reports whether any journaled definition of this VM, at any revision and whatever
// its result, satisfied want. Deletion of per-VM host state uses it rather than the current
// definition, because an edit that drops a device does not remove the state that device left.
func vmEverHad(js []managedJournal, vmID string, want func(protocol.VMCreateSpec) bool) bool {
	for _, j := range js {
		if j.Command.Kind != "vm-create" && j.Command.Kind != "vm-update" {
			continue
		}
		if j.Command.VM != nil && j.Command.VM.ID == vmID && want(*j.Command.VM) {
			return true
		}
	}
	return false
}

// deleteVM removes a stopped managed VM from libvirt. Disk files are retained unless
// DeleteDisks is set; retained paths stay in the journal so storage detach still sees them.
func (e *ManagedEngine) deleteVM(ctx context.Context, j *managedJournal, js []managedJournal) error {
	req := j.Command.Delete
	if managedDeletedVMs(js)[req.VMID] {
		return errors.New("VM is already deleted on this host")
	}
	if create, uncreated := uncreatedVM(sharedJournalsOf(js), req.VMID); uncreated {
		return e.deleteUncreatedVM(ctx, j, js, create)
	}
	cur, err := managedCurrent(js, req.VMID)
	if err != nil {
		return err
	}
	if cur.Command.VM.ClusterID != req.ClusterID || cur.Command.VM.HostID != req.HostID {
		return errors.New("VM cluster or host does not match this host's record")
	}
	for _, old := range js {
		if old.Command.OperationID == j.Command.OperationID || (old.Result.Status != "pending" && old.Result.Status != "needs_attention") {
			continue
		}
		id, _ := managedIdentity(old.Command)
		if id == req.VMID && old.Command.Kind == "vm-delete" && (old.Stage == "undefining" || old.Stage == "wiping") {
			// A replaced Controller never re-sends the interrupted delete, so a new delete for
			// the same VM finishes it, but only when both requests make the same disk choice:
			// a new request never wipes disks it asked to keep, nor settles a wipe as a retain.
			if old.Command.Delete.DeleteDisks != req.DeleteDisks {
				return errors.New("an earlier interrupted delete for this VM made a different disk choice; re-send the delete with delete_disks=" + strconv.FormatBool(old.Command.Delete.DeleteDisks) + " to finish it, or resolve it on the host")
			}
			r, err := e.reconcile(ctx, old)
			if err != nil {
				return err
			}
			if r.Status == "succeeded" {
				return errors.New("VM is already deleted on this host: an earlier interrupted delete has now finished")
			}
			return errors.New("an earlier interrupted delete for this VM is unfinished: " + r.Error)
		}
		if id == req.VMID && vmChangeKind(old.Command.Kind) {
			return errors.New("an earlier change, power, media or delete task for this VM is unfinished")
		}
	}
	state, err := managedVirsh(ctx, "domstate", req.VMID)
	if err != nil {
		return errors.New("VM not found or its state cannot be established on this host")
	}
	if observed := strings.TrimSpace(string(state)); observed != "shut off" {
		return errors.New("stop the VM before deleting it; observed state is " + observed)
	}
	checkpoints, err := e.ownedCheckpointNames(ctx, req.VMID, nil)
	if err != nil {
		return err
	}
	chains, err := e.diskChains(ctx, js, cur)
	if err != nil {
		return err
	}
	cur.DiskChains = chains
	paths := managedDeleteDiskPaths(js, cur)
	j.DeleteSnapshots, paths, err = e.planDeleteSnapshots(ctx, js, cur, paths, req.DeleteDisks)
	if err != nil {
		return err
	}
	j.Retained = append([]string{}, paths...)
	if err := e.verifyManagedDeleteFiles(ctx, js, *j); err != nil {
		return err
	}
	if err := e.verifyDeleteSnapshotLayers(ctx, js, req.VMID, j.DeleteSnapshots); err != nil {
		return err
	}
	// Every refusal above leaves the delete failed with nothing changed; from here on an
	// interruption is resumed (resumeDelete), so the stage is set only now.
	j.Stage = "undefining"
	if err = e.save(*j); err != nil {
		return err
	}
	return e.finishDelete(ctx, j, js, true, len(checkpoints) != 0)
}

// uncreatedVM reports a VM no creation on this host ever finished, with the creation left unsettled,
// if any. A restore settles its own.
func uncreatedVM(js []*managedJournal, vmID string) (*managedJournal, bool) {
	var create *managedJournal
	for _, j := range js {
		if j.Command.VM == nil || j.Command.VM.ID != vmID || j.Result.Status == "failed" {
			continue
		}
		if j.Command.Kind != "vm-create" || j.Result.Status == "succeeded" || j.BackupRestore {
			return nil, false
		}
		create = j
	}
	return create, true
}

// UncreatedVM is uncreatedVM for admission: the definition whose creation is unsettled, nil when this
// host has none, and whether that creation recorded files.
func (e *ManagedEngine) UncreatedVM(vmID string) (spec *protocol.VMCreateSpec, files, uncreated bool, err error) {
	js, err := e.journalsShared()
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, true, nil
	}
	if err != nil {
		return nil, false, false, err
	}
	create, uncreated := uncreatedVM(js, vmID)
	if create == nil {
		return nil, false, uncreated, nil
	}
	v := cloneVMCreateSpec(*create.Command.VM)
	return &v, len(create.CreatedFiles) > 0, true, nil
}

// deleteUncreatedVM removes what an unfinished creation left and settles that creation as failed.
// Each step is safe to repeat, so an interrupted delete is simply sent again.
func (e *ManagedEngine) deleteUncreatedVM(ctx context.Context, j *managedJournal, js []managedJournal, create *managedJournal) error {
	req := j.Command.Delete
	defined := domains(ctx)
	if defined == nil {
		return errors.New("libvirt did not list its VMs, so nothing was deleted; try again")
	}
	if create == nil {
		if defined[strings.ToLower(req.VMID)] {
			return errors.New("libvirt holds a VM with this ID that Nex did not create; check it on its host")
		}
		return nil
	}
	vm := create.Command.VM
	if vm.ClusterID != req.ClusterID || vm.HostID != req.HostID {
		return errors.New("VM cluster or host does not match this host's record")
	}
	if defined[strings.ToLower(req.VMID)] {
		state, err := managedVirsh(ctx, "domstate", req.VMID)
		if err != nil {
			return errors.New("the VM's state cannot be established on this host")
		}
		if observed := strings.TrimSpace(string(state)); observed != "shut off" {
			return errors.New("stop the VM before deleting it; observed state is " + observed)
		}
		if err := unmountTPMContainer(ctx, req.VMID); err != nil {
			return err
		}
		args := []string{"undefine", req.VMID}
		if vm.Boot.Firmware == "uefi" {
			args = append(args, nvramUndefineFlag(create.NVRAMInitializationPath))
		}
		if vm.Boot.TPMEnabled() {
			args = append(args, "--tpm")
		}
		if _, err := managedVirsh(ctx, args...); err != nil {
			return err
		}
	}
	if req.DeleteDisks && len(create.CreatedFiles) > 0 {
		if err := removeCreatedFiles(ctx, js, *create); err != nil {
			log.Printf("delete of VM %s: cannot remove its unfinished files: %v", req.VMID, err)
			return errors.New("the VM's files could not be removed; check its storage, or delete the VM again without deleting its disks")
		}
	} else if len(create.CreatedFiles) > 0 {
		// Saved before the creation settles: a repeated delete no longer finds its files.
		j.Retained = slices.Clone(create.CreatedFiles)
		if err := e.save(*j); err != nil {
			return err
		}
	}
	settled := *create
	settled.Stage, settled.CreatedFiles = "validating", nil
	settled.Result.Status, settled.Result.Error = "failed", "the VM was deleted before its creation finished"
	settled.Result.ObservedAt = time.Now().UTC()
	return e.save(settled)
}

// vmChangeKind names the operations that may not overlap a delete or a release of retained
// originals of the same VM while one of them is pending or needs attention.
func vmChangeKind(kind string) bool {
	switch kind {
	case "vm-create", "vm-update", "vm-power", "vm-media", "vm-disk-detach", "vm-disk-migrate", "vm-disk-attach", "vm-delete":
		return true
	}
	return false
}

// unresolvedVMChange reports another pending or needs_attention change of vmID.
func unresolvedVMChange(js []managedJournal, operationID, vmID string) bool {
	return unresolvedVMChangeShared(sharedJournalsOf(js), operationID, vmID)
}

func unresolvedVMChangeShared(js []*managedJournal, operationID, vmID string) bool {
	for _, old := range js {
		if old.Command.OperationID == operationID || (old.Result.Status != "pending" && old.Result.Status != "needs_attention") {
			continue
		}
		if id, _ := managedIdentity(old.Command); id == vmID && vmChangeKind(old.Command.Kind) {
			return true
		}
	}
	return false
}

// finishDelete runs the effects of a delete whose disk list is already journaled: undefine
// (when the domain is still defined) and, if requested, the wipe. A resumed delete re-runs
// whichever of them the interruption left undone; both are safe to repeat.
func (e *ManagedEngine) finishDelete(ctx context.Context, j *managedJournal, js []managedJournal, undefine, checkpoints bool) error {
	req := j.Command.Delete
	groups := pathVolumeGroups(slices.Concat(j.Retained, j.DeleteSnapshots.paths()))
	if req.DeleteDisks || len(pathVolumeGroups(j.DeleteSnapshots.paths())) > 0 {
		// The checks below need each volume's device node on this host.
		for _, vg := range groups {
			if err := lvmActivateVM(ctx, vg, req.VMID, "ey"); err != nil {
				return err
			}
		}
	}
	if err := e.verifyManagedDeleteFiles(ctx, js, *j); err != nil {
		return err
	}
	if err := e.verifyDeleteSnapshotLayers(ctx, js, req.VMID, j.DeleteSnapshots); err != nil {
		return err
	}
	// The flags come from every revision the journal holds, failed ones included, but libvirt
	// removes NVRAM and swtpm state only for devices the persistent definition still carries.
	// Asking every revision does not recover state an earlier edit
	// dropped; NeedsStop refusing TPM removal and the firmware-removal cleanup are what keep
	// host state and definition in step. The flags matter only for devices still defined.
	args := []string{req.VMID}
	if vmEverHad(js, req.VMID, func(v protocol.VMCreateSpec) bool { return v.Boot.Firmware == "uefi" }) {
		// Core removes an NVRAM volume itself, so it records the store the definition names
		// before undefine: after a restore replace that is not the VM's original volume.
		if undefine && j.NVRAMPath == "" && len(groups) > 0 {
			b, err := managedVirsh(ctx, "dumpxml", req.VMID, "--inactive")
			var domain managedDomain
			if err != nil || xml.Unmarshal(b, &domain) != nil {
				return errors.New("cannot read the VM's firmware settings file before removing it")
			}
			if path := domain.OS.NVRAM.location(); nvramVolume(path) {
				j.NVRAMPath = path
				if err = e.save(*j); err != nil {
					return err
				}
			}
		}
		args = append(args, nvramUndefineFlag(j.NVRAMPath))
	}
	if vmEverHad(js, req.VMID, func(v protocol.VMCreateSpec) bool { return v.Boot.TPMEnabled() }) {
		args = append(args, "--tpm")
	}
	// libvirt removes the TPM state tree of the unmounted state directory; the container
	// holding it goes below.
	if err := unmountTPMContainer(ctx, req.VMID); err != nil {
		return err
	}
	if undefine {
		if checkpoints {
			if err := e.retireCheckpointMetadata(ctx, req.VMID, nil); err != nil {
				return err
			}
		}
		// libvirt undefines no domain that still has snapshot metadata, and deleting the whole
		// VM merges nothing: each point's metadata goes first, its layers and copies after.
		if err := deleteNativeSnapshotPoints(ctx, req.VMID, j.DeleteSnapshots); err != nil {
			return err
		}
		if _, err := managedVirsh(ctx, append([]string{"undefine"}, args...)...); err != nil {
			return err
		}
	}
	defined := domains(ctx)
	if defined == nil {
		return errors.New("libvirt did not list its VMs after removing this one; check the host before retrying")
	}
	if defined[strings.ToLower(req.VMID)] {
		return errors.New("the VM is still in libvirt after it was removed")
	}
	if err := errors.Join(e.removeCheckpointJournal(req.VMID), e.removeBackupIndexes(req.VMID)); err != nil {
		return err
	}
	if err := os.Remove(e.diskGenerationPath(req.VMID)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if container := vmTPMContainer(js, req.VMID); container != "" {
		if err := removeTPMContainer(ctx, container); err != nil {
			return err
		}
	}
	if err := removeDeleteSnapshotState(ctx, j.DeleteSnapshots); err != nil {
		return err
	}
	if req.DeleteDisks {
		j.Stage = "wiping"
		if err := e.save(*j); err != nil {
			return err
		}
		if err := e.verifyManagedDeleteFiles(ctx, js, *j); err != nil {
			return err
		}
		if err := wipeManagedDisks(ctx, j.Retained); err != nil {
			return err
		}
		if err := removeVMLeaseFiles(js, req.VMID); err != nil {
			return err
		}
	}
	for _, vg := range groups {
		if err := removeDeletedVMVolumes(ctx, vg, req.VMID, j.NVRAMPath, req.DeleteDisks); err != nil {
			return err
		}
	}
	if req.DeleteDisks {
		j.Retained = nil
	}
	removeEmptyVMFolders(ctx, js, req.VMID)
	return nil
}

// removeEmptyVMFolders removes the folders a deleted VM left empty on every storage its disks were
// on. An empty folder does no harm, so one that cannot be removed does not fail the delete.
func removeEmptyVMFolders(ctx context.Context, js []managedJournal, vmID string) {
	seen := map[string]bool{}
	for _, revision := range js {
		if revision.Command.VM == nil || revision.Command.VM.ID != vmID || len(revision.Disks) != len(revision.Command.VM.Disks) {
			continue
		}
		for i, path := range revision.Disks {
			dir := filepath.Dir(path)
			if seen[dir] || !protocol.StorageFolderOf(filepath.Base(dir), vmID) || !nexVMsDir(filepath.Dir(dir)) {
				continue
			}
			seen[dir] = true
			_, _, err := managedStorageByID(ctx, js, revision.Command.VM.Disks[i].StorageID, 0)
			if err == nil {
				err = removeEmptyVMFolder(dir)
			}
			if err != nil {
				log.Printf("delete of VM %s: folder %s: %v", vmID, dir, err)
			}
		}
	}
}

// verifyManagedDeleteFiles checks the complete frozen wipe set, including disks retained by
// earlier successful edits. It runs both before undefine and immediately before unlinking, and
// on retry skips only files already removed by a previously journaled wiping stage.
func (e *ManagedEngine) verifyManagedDeleteFiles(ctx context.Context, js []managedJournal, j managedJournal) error {
	if j.Command.Delete == nil || !j.Command.Delete.DeleteDisks {
		return nil
	}
	vmID := j.Command.Delete.VMID
	if len(j.Retained) == 0 {
		if cur, err := managedCurrent(js, vmID); err == nil && cur.Command.VM != nil && len(cur.Command.VM.Disks) == 0 && len(managedDeleteDiskPaths(js, cur)) == 0 {
			return nil
		}
		return errors.New("Core has no record of this VM's disk files; check the VM on its host")
	}
	if len(j.Retained) > 4096 {
		return errors.New("the VM has too many disk files for Core to check; check the VM on its host")
	}
	pathStorage := map[string]string{}
	for _, revision := range js {
		if revision.Result.Status != "succeeded" || revision.Command.VM == nil || revision.Command.VM.ID != vmID {
			continue
		}
		for path, storageID := range revision.RetainedStorage {
			pathStorage[path] = storageID
		}
		disks := revision.Command.VM.Disks
		if revision.Command.Kind == "snapshot-revert" && revision.SnapshotRevert != nil && revision.RecoveryStage == "completed" {
			disks = revision.SnapshotRevert.ResultSpec.Disks
		}
		chains, err := managedDiskChains(revision)
		if err != nil || len(chains) != len(disks) {
			return errors.New("Core cannot confirm which disk files belong to this VM")
		}
		for i, chain := range chains {
			storageID := disks[i].StorageID
			for _, path := range chain {
				if old, ok := pathStorage[path]; ok && old != storageID {
					return errors.New("Core cannot tell which storage holds this VM's disks")
				}
				pathStorage[path] = storageID
			}
		}
	}
	allowMissing := j.Stage == "wiping"
	var existing []string
	seen := map[string]bool{}
	type storageRoot struct {
		storage protocol.StorageRegistration
		path    string
	}
	storageRoots := map[string]storageRoot{}
	for _, path := range j.Retained {
		clean, err := cleanImagePath(path)
		if err != nil || clean != path || seen[path] {
			return errors.New("the VM's recorded disk files include an invalid or repeated path")
		}
		seen[path] = true
		storageID := pathStorage[path]
		if storageID == "" {
			return errors.New("cannot read which storage holds this VM's disks")
		}
		root, ok := storageRoots[storageID]
		if !ok {
			s, access, err := managedStorageByID(ctx, js, storageID, 0)
			if err != nil {
				return errors.New("cannot check the storage that holds this VM's disks")
			}
			root = storageRoot{s, access.Path}
			storageRoots[storageID] = root
		}
		if !managedVMOwns(root.storage, root.path, vmID, path) {
			return errors.New("a VM disk is outside its storage folder")
		}
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) && allowMissing {
			continue
		}
		if err != nil {
			return errors.New("a VM disk cannot be read; check the VM on its host")
		}
		if _, _, volume := lvmVolumeOf(path); volume {
			if err = checkManagedVolume(path); err != nil {
				return err
			}
			existing = append(existing, path)
			continue
		}
		if !singleLinkRegularFile(path, info) {
			return errors.New("a VM disk is linked elsewhere or is not a regular file")
		}
		existing = append(existing, path)
	}
	if len(existing) == 0 {
		return nil
	}
	return exclusiveManagedDisks(ctx, vmID, existing)
}

// singleLinkRegularFile reports whether info, path's Lstat, is a regular file that path names
// directly, through no symlink, and that has no other link.
func singleLinkRegularFile(path string, info os.FileInfo) bool {
	real, err := filepath.EvalSymlinks(path)
	st, ok := info.Sys().(*syscall.Stat_t)
	return err == nil && real == path && info.Mode().IsRegular() && ok && st.Nlink == 1
}

// exclusiveManagedDisks proves that no domain but vmID's own uses any of paths.
func exclusiveManagedDisks(ctx context.Context, vmID string, paths []string) error {
	return (&Engine{config: Config{VirshURI: "qemu:///system"}}).exclusiveDisks(ctx, journal{Operation: Operation{VMID: vmID}}, paths)
}

// resumeDelete finishes a delete interrupted after its disk list was journaled. A domain that
// is still defined must be shut off before it is undefined; nothing else is re-decided.
func (e *ManagedEngine) resumeDelete(ctx context.Context, j *managedJournal) error {
	js, err := e.journals()
	if err != nil {
		return err
	}
	defined := domains(ctx)
	if defined == nil {
		return errors.New("libvirt did not list its VMs after an interrupted delete")
	}
	still := defined[strings.ToLower(j.Command.Delete.VMID)]
	var checkpoints []string
	if still {
		state, err := managedVirsh(ctx, "domstate", j.Command.Delete.VMID)
		if err != nil {
			return errors.New("VM state cannot be established after an interrupted delete")
		}
		if observed := strings.TrimSpace(string(state)); observed != "shut off" {
			return errors.New("stop the VM so its interrupted delete can finish; observed state is " + observed)
		}
		checkpoints, err = e.ownedCheckpointNames(ctx, j.Command.Delete.VMID, nil)
		if err != nil {
			return err
		}
	}
	return e.finishDelete(ctx, j, js, still, len(checkpoints) != 0)
}

func managedDeleteDiskPaths(js []managedJournal, cur managedJournal) []string {
	seen := map[string]bool{}
	var out []string
	add := func(path string) {
		if path == "" || seen[path] {
			return
		}
		seen[path] = true
		out = append(out, path)
	}
	if chains, err := managedDiskChains(cur); err == nil {
		for _, chain := range chains {
			for _, path := range chain {
				add(path)
			}
		}
	}
	// Earlier revisions also name files a later snapshot delete already unlinked (an overlay
	// no chain uses any more); only the current chain must still exist.
	addIfPresent := func(path string) {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			add(path)
		}
	}
	for _, j := range js {
		if j.Result.Status != "succeeded" {
			continue
		}
		switch {
		case j.Command.VM != nil && j.Command.VM.ID == cur.Command.VM.ID:
			for _, path := range j.Retained {
				addIfPresent(path)
			}
			if chains, err := managedDiskChains(j); err == nil {
				for _, chain := range chains {
					for _, path := range chain {
						addIfPresent(path)
					}
				}
			}
		case j.Command.Delete != nil && j.Command.Delete.VMID == cur.Command.VM.ID:
			for _, path := range j.Retained {
				addIfPresent(path)
			}
			if chains, err := managedDiskChains(j); err == nil {
				for _, chain := range chains {
					for _, path := range chain {
						addIfPresent(path)
					}
				}
			}
		}
	}
	return out
}

// removeVMLeaseFiles removes the VM's sanlock lease file on each NFS repository any revision
// of the VM kept a disk on, as the wipe covers every revision's disks. The VM is shut off and
// undefined, so libvirt released its leases, and the cluster master admitted this delete on the
// VM's only owner, so no other host holds them for a running copy.
func removeVMLeaseFiles(js []managedJournal, vmID string) error {
	storages := map[string]bool{}
	for _, revision := range js {
		if revision.Result.Status != "succeeded" || revision.Command.VM == nil || revision.Command.VM.ID != vmID {
			continue
		}
		for _, disk := range revision.Command.VM.Disks {
			storages[disk.StorageID] = true
		}
		for _, id := range revision.RetainedStorage {
			storages[id] = true
		}
	}
	for id := range storages {
		storage, err := managedStorage(js, id)
		if err != nil || storage.StorageKind() != protocol.StorageKindNFS {
			continue
		}
		path, err := SanlockVMResourcePath(storageRegistrationPath(storage), vmID, id)
		if err != nil {
			return err
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func wipeManagedDisks(ctx context.Context, paths []string) error {
	dirs := map[string]bool{}
	for _, path := range paths {
		if _, _, ok := lvmVolumeOf(path); ok {
			if err := lvmRemoveVolume(ctx, path); err != nil {
				return err
			}
			continue
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("delete disk %s: %w", path, err)
		}
		dirs[filepath.Dir(path)] = true
	}
	// Remove each folder the wipe emptied, and its emptied parents up to the VM's own folder
	// (retained/<op>, retained, the VM folder), never nex/vms or above it.
	for dir := range dirs {
		for syscall.Rmdir(dir) == nil && strings.Contains(dir, "/"+protocol.NexShareVMsDir+"/") && !nexVMsDir(filepath.Dir(dir)) {
			dir = filepath.Dir(dir)
		}
	}
	return nil
}

// powerVM issues one libvirt power request. Start and stop requests are idempotent against
// the observed state; shutdown and reboot are ACPI requests the guest decides how to honor;
// force-reboot issues virsh reset and requires a running guest. A start that would boot a
// shut-off guest rechecks explicit CPU features and available memory against the recorded
// spec. The spec is nil only when the managed journal holds no definition for the VM.
func powerVM(ctx context.Context, p protocol.VMPowerRequest, spec *protocol.VMCreateSpec) error {
	return powerVMObserved(ctx, p, spec, nil)
}

func powerVMObserved(ctx context.Context, p protocol.VMPowerRequest, spec *protocol.VMCreateSpec, startedUSB func([]usbObservation)) error {
	state, err := managedVirsh(ctx, "domstate", p.VMID)
	if err != nil {
		return errors.New("VM not found or its state cannot be established on this host")
	}
	current := strings.TrimSpace(string(state))
	// A guest asleep in ACPI S3 is an active domain that runs nothing: it cannot take an
	// ACPI request until woken. Start wakes it; shutdown and reboot wake it first and then
	// ask; the force actions act on the QEMU process and need no guest cooperation.
	asleep := current == domainAsleep
	if asleep {
		current = "running"
	}
	command := ""
	switch p.Action {
	case "start":
		if asleep {
			command = "dompmwakeup"
		} else if current != "running" {
			command = "start"
		}
	case "shutdown":
		if current != "shut off" {
			command = "shutdown"
		}
	case "reboot":
		if current != "running" {
			return errors.New("VM is not running; reboot needs a running guest")
		}
		command = "reboot"
	case "force-reboot":
		if current != "running" {
			return errors.New("VM is not running; force-reboot needs a running guest")
		}
		command = "reset"
	case "force-stop":
		if current != "shut off" {
			command = "destroy"
		}
	}
	if command == "" {
		return nil
	}
	// A paused or crashed VM still has a QEMU process; only Force stop, which ends it, applies.
	if current != "running" && current != "shut off" && command != "destroy" {
		if current == "paused" {
			// A VM paused for snapshot space resumes by itself once the space is freed.
			return errors.New("VM is paused; if it does not resume, force stop it, then start it again")
		}
		return errors.New("VM is " + current + "; force stop it, then start it again")
	}
	if asleep && (command == "shutdown" || command == "reboot") {
		if _, err = managedVirsh(ctx, "dompmwakeup", p.VMID); err != nil {
			return powerRequestError{action: p.Action, cause: err}
		}
	}
	var usbStart []usbObservation
	if command == "start" && spec != nil {
		// The part may have been swapped or removed since the VM was defined.
		if len(spec.Devices) > 0 {
			if err := CheckPCIAssignment(managedPCIRoot, spec.Devices); err != nil {
				return err
			}
			if err := prepareGPUReset(ctx, managedPCIRoot, spec.Devices); err != nil {
				return err
			}
		}
		if len(spec.CPU.Features) > 0 {
			if err := NativeCPUCompare(ctx, spec.CPU.Model, spec.CPU.Features, managedMachine(*spec)); err != nil {
				return err
			}
		}
		available, _, err := hostMemory()
		if err != nil {
			return err
		}
		if !managedMemoryFits(available, spec.Memory) {
			return errors.New("not enough free memory on this host to start the VM (Core keeps 2 GiB for the host)")
		}
		usbStart, err = refreshUSBProjection(ctx, *spec)
		if err != nil {
			return err
		}
	}
	var env []string
	if command == "start" {
		// libvirt's error log on stderr shows whether a failure was the daemon's answer (startRefused).
		env = libvirtErrorLog
	}
	verifiedStart := func() error {
		if err := verifyStartedUSB(ctx, spec, usbStart); err != nil {
			return err
		}
		if startedUSB != nil && len(usbStart) > 0 {
			startedUSB(usbStart)
		}
		return nil
	}
	if _, err = managedVirshEnv(ctx, env, command, p.VMID); err != nil {
		if usbErr := verifyStartedUSB(ctx, spec, usbStart); usbErr != nil {
			return powerRequestError{action: p.Action, cause: usbErr}
		}
		// The guest may have acted despite the client error. Only "shut off"
		// confirms shutdown or force-stop. A running guest cannot prove a reboot.
		observed, observeErr := powerObserved(ctx, p)
		if observeErr == nil {
			return verifiedStart()
		}
		if command == "start" && observed == "shut off" && startRefused(ctx, p.VMID, err) {
			return fmt.Errorf("%w: %w", errStartRefused, err)
		}
		return powerRequestError{action: p.Action, cause: err}
	}
	return verifiedStart()
}

// startRefused reports whether a failed start is proven to have left the guest off, so the owner
// reports it failed and the cluster record returns to stopped. Each step must hold, or the
// start stays uncertain:
//   - every error virsh saw was the daemon's answer to the call (libvirtAnswered). libvirt answers
//     a start only after its start job ended. A lost connection or keepalive timeout proves nothing:
//     the daemon may still be starting the guest, or not yet have begun;
//   - the start is over and the domain off (startEnded).
func startRefused(ctx context.Context, vmID string, startErr error) bool {
	return libvirtAnswered(startErr) && startEnded(ctx, vmID)
}

// startEnded reports whether no start libvirt has begun can still run the guest:
//   - libvirt grants a query job on the domain and finds it inactive. domjobinfo takes that
//     job, which waits while a start (an async job admitting no queries) holds the domain, and only
//     then reports "domain is not running". A held job outlasts the query bound and fails otherwise;
//   - the domain still reports shut off afterwards.
func startEnded(ctx context.Context, vmID string) bool {
	if _, err := managedVirsh(ctx, "domjobinfo", vmID); !exitedWithError(err) ||
		!strings.HasSuffix(err.Error(), ": error: Requested operation is not valid: domain is not running") {
		return false
	}
	state, err := managedVirsh(ctx, "domstate", vmID)
	return err == nil && strings.TrimSpace(string(state)) == "shut off"
}

// powerObserved reconciles an interrupted power request from the current state alone, which it
// returns when it could read it. Reboot and force-reboot stay uncertain while still running:
// observation cannot prove the reset completed. Force-stop and shutdown succeed only when the
// guest is shut off.
func powerObserved(ctx context.Context, p protocol.VMPowerRequest) (string, error) {
	state, err := managedVirsh(ctx, "domstate", p.VMID)
	if err != nil {
		return "", errors.New("VM state cannot be established after an interrupted power request")
	}
	current := strings.TrimSpace(string(state))
	switch p.Action {
	case "start":
		if current == "running" {
			return current, nil
		}
	case "force-stop", "shutdown":
		if current == "shut off" {
			return current, nil
		}
	}
	// An ACPI or reset request may or may not have taken effect; only the guest's state can tell.
	return current, errors.New("power request was interrupted; VM is " + current + "; observe the guest and submit a new request")
}

// changeMedia inserts or ejects ISO media on a managed VM. An empty SATA tray is attached
// when the domain has none; QEMU cannot hot-plug SATA, so a running VM without a tray is refused.
func (e *ManagedEngine) changeMedia(ctx context.Context, j *managedJournal, js []managedJournal) error {
	req := *j.Command.VMMedia
	vm, err := managedVM(js, req.VMID)
	if err != nil {
		return err
	}
	path := ""
	if req.Action == "insert" {
		// The recorded definition must keep the two drives on different ISOs (ValidateVMSpec),
		// whatever the requesting Controller believes; refuse before touching libvirt.
		if driveName(req.Drive) == protocol.DriversDrive && req.MediaID == vm.MediaID {
			return errors.New("that ISO is already in the install drive; the driver disc must differ from the install media")
		}
		if driveName(req.Drive) == protocol.InstallDrive && req.MediaID == vm.DriversMediaID {
			return errors.New("that ISO is already in the driver disc drive; the install media must differ from the driver disc")
		}
		m, mediaPath, root, err := resolveMediaPath(ctx, js, req.MediaID)
		if err != nil {
			return err
		}
		if storageWasPrepared(js, m.StorageID) {
			if _, _, err = managedStorageByID(ctx, js, m.StorageID, 0); err != nil {
				return err
			}
		}
		if err = verifyISOFile(ctx, root, mediaPath); err != nil {
			return err
		}
		path = mediaPath
	}
	running, err := managedRunning(ctx, req.VMID)
	if err != nil {
		return err
	}
	dev := ""
	live := running
	if req.Action == "eject" {
		source, tray, err := cdromSource(ctx, req.VMID, req.Drive, running)
		if err != nil {
			return err
		}
		if running && source == "" {
			// The guest opened its own tray: the running domain is already empty, but the
			// persistent definition still names the ISO and would re-attach it at the next
			// start. Clear that one, and only that one: virsh refuses an eject on a tray
			// that already holds no media.
			if source, tray, err = cdromSource(ctx, req.VMID, req.Drive, false); err != nil {
				return err
			}
			live = false
		}
		if tray == "" || source == "" {
			// Nothing to eject: do not attach a tray, or call virsh, just to remove from it.
			return e.recordVMMedia(ctx, req)
		}
		dev = tray
	} else if dev, err = ensureCDROM(ctx, e.stateDir, req.VMID, req.Drive, running); err != nil {
		return err
	}
	// Persisted immediately before the virsh call, with the resolved media path, so an
	// interruption after this point reconciles by observing the tray and one before it is
	// simply re-applied.
	j.Stage, j.MediaPath = "changing-media", path
	if err = e.save(*j); err != nil {
		return err
	}
	args := []string{"change-media", req.VMID, dev, "--force"}
	if live {
		args = append(args, "--live")
	}
	args = append(args, "--config")
	if req.Action == "eject" {
		args = append(args, "--eject")
	} else {
		args = append(args, path, "--update")
	}
	if _, err = managedVirsh(ctx, args...); err != nil {
		return errors.New("libvirt refused the media change; inspect the VM on its host")
	}
	return e.recordVMMedia(ctx, req)
}

// managedRunning reports whether the domain is running, so callers read the live definition
// rather than a persistent one the guest may no longer match.
func managedRunning(ctx context.Context, id string) (bool, error) {
	state, err := managedVirsh(ctx, "domstate", id)
	if err != nil {
		return false, errors.New("VM not found or its state cannot be established on this host")
	}
	observed := strings.TrimSpace(string(state))
	return observed == "running" || observed == domainAsleep, nil
}

// dumpManagedDomain reads a domain's definition: the live one while running, otherwise the
// persistent one. Both ensureCDROM and cdromSource read the CD drive from this same parse.
func dumpManagedDomain(ctx context.Context, id string, running bool) (managedDomain, error) {
	args := []string{"dumpxml", id}
	if !running {
		args = append(args, "--inactive")
	}
	b, err := managedVirsh(ctx, args...)
	if err != nil {
		return managedDomain{}, errors.New("VM definition cannot be read on this host")
	}
	var d managedDomain
	if err = xml.Unmarshal(b, &d); err != nil {
		return managedDomain{}, err
	}
	return d, nil
}

// cdromMedia is what a tray holds: a file, or a host device (<source dev>) attached outside
// Nex, which counts as present the same as a file.
func cdromMedia(disk managedDisk) string {
	if src := diskFile(disk); src != "" {
		return src
	}
	if disk.Source != nil {
		return disk.Source.Dev
	}
	return ""
}

// cdromDrives resolves a domain's CD drives by drive name. The user aliases Nex writes are
// authoritative. A domain whose cdrom carries neither alias treats the first cdrom it holds
// as the install drive; its drivers drive is reported absent rather than guessed, because
// inserting a disc into the wrong tray of a running guest is not a recoverable mistake.
func cdromDrives(d managedDomain) map[string]*managedDisk {
	out := map[string]*managedDisk{}
	var unaliased *managedDisk
	for i := range d.Devices.Disks {
		disk := &d.Devices.Disks[i]
		if disk.Device != "cdrom" {
			continue
		}
		switch {
		case disk.Alias != nil && disk.Alias.Name == cdromInstallAlias:
			out[protocol.InstallDrive] = disk
		case disk.Alias != nil && disk.Alias.Name == cdromDriversAlias:
			out[protocol.DriversDrive] = disk
		case unaliased == nil && (disk.Alias == nil || !strings.HasPrefix(disk.Alias.Name, "ua-nex-")):
			unaliased = disk
		}
	}
	if out[protocol.InstallDrive] == nil && unaliased != nil {
		out[protocol.InstallDrive] = unaliased
	}
	return out
}

// cdromSource reports the named CD drive's target, empty when the domain has no such drive, and
// the media its tray holds. It is a read-only check so an eject on a VM with no drive, or an
// already-empty one, is recognized as already satisfied instead of failing a virsh call with
// nothing to eject. A running domain is read live: its tray may have been changed outside Nex,
// and only the live definition proves what the guest currently sees.
func cdromSource(ctx context.Context, id, drive string, running bool) (source, dev string, err error) {
	d, err := dumpManagedDomain(ctx, id, running)
	if err != nil {
		return "", "", err
	}
	tray := cdromDrives(d)[driveName(drive)]
	if tray == nil {
		return "", "", nil
	}
	return cdromMedia(*tray), tray.Target.Dev, nil
}

// driveName resolves the drive a request names; "" is the install drive.
func driveName(drive string) string {
	if drive == "" {
		return protocol.InstallDrive
	}
	return drive
}

// ensureCDROM returns the named SATA cdrom target, attaching an empty tray when the domain has
// none. SATA cannot hot-plug, so a running domain missing that drive must be stopped first.
func ensureCDROM(ctx context.Context, stateDir, id, drive string, running bool) (string, error) {
	d, err := dumpManagedDomain(ctx, id, running)
	if err != nil {
		return "", err
	}
	alias, err := driveAlias(drive)
	if err != nil {
		return "", err
	}
	if tray := cdromDrives(d)[driveName(drive)]; tray != nil {
		return tray.Target.Dev, nil
	}
	if running {
		if driveName(drive) == protocol.DriversDrive {
			return "", errors.New("the VM has no driver disc drive while running; shut it down, then insert the driver disc to add one")
		}
		return "", errors.New("the VM has no CD drive while running; shut it down, then insert or eject media to add one")
	}
	used := map[string]bool{}
	for _, disk := range d.Devices.Disks {
		used[disk.Target.Dev] = true
	}
	dev := "sda"
	for i := 0; used[dev]; i++ {
		dev = "sd" + string(rune('a'+i+1))
		if i > 24 {
			return "", errors.New("no free SATA target for a CD drive")
		}
	}
	tray := managedDisk{Type: "file", Device: "cdrom", Driver: driverXML{Name: "qemu", Type: "raw"}, Target: targetXML{Dev: dev, Bus: "sata"}, Readonly: &struct{}{}, Alias: &aliasXML{Name: alias}}
	xmlBytes, err := xml.Marshal(tray)
	if err != nil {
		return "", err
	}
	path := filepath.Join(stateDir, "cdrom-"+id+".xml")
	if err = os.WriteFile(path, xmlBytes, 0600); err != nil {
		return "", err
	}
	defer os.Remove(path)
	if _, err = managedVirsh(ctx, "attach-device", id, path, "--config"); err != nil {
		return "", errors.New("libvirt refused to add an empty CD drive; inspect the VM on its host")
	}
	return dev, nil
}

func managedVM(js []managedJournal, id string) (protocol.VMCreateSpec, error) {
	return managedVMShared(sharedJournalsOf(js), id)
}

func managedVMShared(js []*managedJournal, id string) (protocol.VMCreateSpec, error) {
	cur, err := managedCurrentShared(js, id)
	if err != nil {
		return protocol.VMCreateSpec{}, err
	}
	return cloneVMCreateSpec(*cur.Command.VM), nil
}

// VMDeleted reports whether this host's journal records the VM as deleted.
func (e *ManagedEngine) VMDeleted(id string) (bool, error) {
	js, err := e.journalsShared()
	if err != nil {
		return false, err
	}
	return managedDeletedVMsShared(js)[id], nil
}

// VMDefinition returns the current journaled definition without observing or changing
// libvirt. Snapshot admission uses it to bind a request to host-owned VM state; execution
// revalidates the definition before native effects.
func (e *ManagedEngine) VMDefinition(id string) (protocol.VMCreateSpec, error) {
	js, err := e.journalsShared()
	if err != nil {
		return protocol.VMCreateSpec{}, err
	}
	if managedDeletedVMsShared(js)[id] {
		return protocol.VMCreateSpec{}, errors.New("VM is not defined on this host")
	}
	return managedVMShared(js, id)
}

// managedCurrent returns a VM's current definition and the journal entry carrying its disk
// layout: the highest succeeded revision, where creation is revision 0.
func managedCurrent(js []managedJournal, id string) (managedJournal, error) {
	return managedCurrentShared(sharedJournalsOf(js), id)
}

func managedCurrentShared(js []*managedJournal, id string) (managedJournal, error) {
	var cur managedJournal
	found := false
	for _, j := range js {
		if j.Command.VM == nil || j.Command.VM.ID != id {
			continue
		}
		candidate := *j
		switch j.Command.Kind {
		case "vm-create", "vm-update":
			if j.Result.Status != "succeeded" {
				continue
			}
		case "snapshot-revert":
			if !j.RecoverySettled || j.Result.Status != "succeeded" || j.RecoveryStage != "completed" || j.RecoveryOutcome != "completed" || j.SnapshotRevert == nil {
				continue
			}
			vm := j.SnapshotRevert.ResultSpec
			if j.CurrentProjection != nil {
				projection := j.CurrentProjection
				vm = projection.Spec
				candidate.Disks = append([]string(nil), projection.Disks...)
				candidate.DiskChains = cloneDiskChains(projection.DiskChains)
				candidate.Domain = append([]byte(nil), projection.Domain...)
				candidate.Targets = append([]string(nil), projection.Targets...)
				candidate.MediaTarget, candidate.DriversTarget = projection.MediaTarget, projection.DriversTarget
			} else if j.SnapshotRevert.ObservedAfter != nil {
				candidate.Disks, candidate.DiskChains = snapshotObservationProjection(*j.SnapshotRevert.ObservedAfter)
				candidate.Domain = append([]byte(nil), j.SnapshotRevert.ObservedDomain...)
				candidate.Targets, candidate.MediaTarget, candidate.DriversTarget = revertedTargets(*j.SnapshotRevert.ObservedAfter, j.SnapshotRevert.ObservedDomain)
			}
			candidate.Command.VM = &vm
			candidate.Command.Kind = "vm-update"
			candidate.Command.Snapshot = nil
			candidate.projectionView = true
		default:
			continue
		}
		if !found || candidate.Command.VM.Revision > cur.Command.VM.Revision {
			cur, found = candidate, true
		}
	}
	if !found {
		return cur, errors.New("VM is not defined on this host")
	}
	if len(cur.Targets) != len(cur.Command.VM.Disks) || cur.MediaTarget == "" {
		cur.Targets, cur.MediaTarget, cur.DriversTarget = managedTargets(*cur.Command.VM)
	}
	if cur.DriversTarget == "" {
		cur.DriversTarget = driversTarget(cur.Targets, cur.MediaTarget)
	}
	return cur, nil
}

func snapshotObservationProjection(observation managedSnapshotObservation) ([]string, [][]string) {
	disks := make([]string, len(observation.Disks))
	chains := make([][]string, len(observation.Disks))
	for i, disk := range observation.Disks {
		disks[i] = disk.Source
		chains[i] = append([]string(nil), disk.Layers...)
	}
	return disks, chains
}

// recordVMMedia updates the VM's current journal entry so Applied reports the current media.
func (e *ManagedEngine) recordVMMedia(ctx context.Context, req protocol.VMMediaRequest) error {
	js, err := e.journals()
	if err != nil {
		return err
	}
	cur, err := managedCurrent(js, req.VMID)
	if err != nil {
		return err
	}
	v := protocol.ApplyVMMedia(*cur.Command.VM, req.Action, req.Drive, req.MediaID)
	// Advance Revision on real media changes so expected_revision guards concurrent VM edits.
	if v.MediaID != cur.Command.VM.MediaID || v.DriversMediaID != cur.Command.VM.DriversMediaID {
		v.Revision++
	}
	if cur.projectionView {
		mediaPath := ""
		if req.Action == "insert" {
			_, mediaPath, _, err = resolveMediaPath(ctx, js, req.MediaID)
			if err != nil {
				return err
			}
		}
		raw, dumpErr := managedVirsh(ctx, "dumpxml", req.VMID, "--inactive")
		if dumpErr != nil {
			return errors.New("cannot check the VM's saved settings after the media change")
		}
		target := cur.MediaTarget
		if driveName(req.Drive) == protocol.DriversDrive {
			target = cur.DriversTarget
		}
		if err = verifyProjectedMediaChange(cur.Domain, raw, target, mediaPath); err != nil {
			return err
		}
		var domain managedDomain
		if err = xml.Unmarshal(raw, &domain); err != nil {
			return errors.New("the VM's saved settings are invalid after the media change")
		}
		if err = verifyManagedDiskHeads(domain, cur.Targets, cur.Disks); err != nil {
			return err
		}
		cur.Domain = append([]byte(nil), raw...)
	}
	cur.Command.VM = &v
	if cur.OriginalCommand != nil && cur.OriginalCommand.VM != nil {
		orig := *cur.OriginalCommand
		origVM := *orig.VM
		origVM.MediaID, origVM.DriversMediaID, origVM.Revision = v.MediaID, v.DriversMediaID, v.Revision
		orig.VM = &origVM
		cur.OriginalCommand = &orig
	}
	return e.save(cur)
}

func verifyProjectedMediaChange(beforeXML, afterXML []byte, target, mediaPath string) error {
	if target == "" {
		return errors.New("the VM's CD drive is missing")
	}
	var before, after managedDomain
	if xml.Unmarshal(beforeXML, &before) != nil || xml.Unmarshal(afterXML, &after) != nil {
		return errors.New("the VM's saved settings are invalid after the media change")
	}
	var beforeTray, afterTray *managedDisk
	for i := range before.Devices.Disks {
		if before.Devices.Disks[i].Device == "cdrom" && before.Devices.Disks[i].Target.Dev == target {
			beforeTray = &before.Devices.Disks[i]
			break
		}
	}
	for i := range after.Devices.Disks {
		if after.Devices.Disks[i].Device == "cdrom" && after.Devices.Disks[i].Target.Dev == target {
			afterTray = &after.Devices.Disks[i]
			break
		}
	}
	if beforeTray == nil || afterTray == nil || cdromMedia(*afterTray) != mediaPath {
		return errors.New("the VM's saved media does not match the requested change")
	}
	beforeTray.Source, afterTray.Source = nil, nil
	if !reflect.DeepEqual(before, after) {
		return errors.New("the VM's saved settings changed outside the requested CD drive")
	}
	return nil
}

// mediaObserved reconciles an interrupted media change by observing the CD drive. The journal
// records Stage "changing-media" and the resolved media path together, immediately before the
// virsh call, so an insert reaching here always knows the path it was to install.
func mediaObserved(ctx context.Context, req protocol.VMMediaRequest, path string) error {
	running, err := managedRunning(ctx, req.VMID)
	if err != nil {
		return errors.New("cannot read the VM's settings after an interrupted media change")
	}
	got, _, err := cdromSource(ctx, req.VMID, req.Drive, running)
	if err != nil {
		return errors.New("cannot read the VM's settings after an interrupted media change")
	}
	want := ""
	if req.Action == "insert" {
		want = path
	}
	if got == want {
		if req.Action == "eject" && running {
			// A guest can empty its own tray, so a live-empty drive alone does not prove
			// the eject reached the persistent definition, which would otherwise re-attach
			// the ISO at the next start.
			persistent, _, err := cdromSource(ctx, req.VMID, req.Drive, false)
			if err != nil || persistent != "" {
				return errors.New("media change was interrupted; check the CD drive and try again")
			}
		}
		return nil
	}
	return errors.New("media change was interrupted; check the CD drive and try again")
}

// Default resources every host owns without operator action: its local libvirt image
// directory as storage named "Local storage", and one untagged network per host bridge that
// sits on a physical NIC, bond, or management VLAN subinterface of one, named "<port> untagged"
// with the physical/bond port recorded as the uplink.
//
// The name is only the default applied the first time this path is registered; RegisterDefaults
// matches an existing registration on DefaultStoragePath, never on its name, so a host that
// registered this directory under another name keeps the name its cluster master recorded
// and is not renamed, duplicated or re-registered.
const DefaultStorageName = "Local storage"

// DefaultStoragePath is the host directory RegisterDefaults publishes as local storage.
// Tests may point it at a temporary tree.
var DefaultStoragePath = "/var/lib/libvirt/images"

// DefaultNetworks derives the untagged default network of every bridge on a physical port,
// bond, or installer management VLAN (nexN.<tag> enslaved to br0). Core guest VLAN bridges
// named <uplink>v<tag> are not defaults; those are cluster VLAN registrations.
func DefaultNetworks(nics []protocol.NIC) []protocol.NetworkRegistration {
	var out []protocol.NetworkRegistration
	for _, bridge := range nics {
		if bridge.Kind != "bridge" || !managedSource.MatchString(bridge.Name) {
			continue
		}
		uplink := ""
		for _, port := range bridge.Ports(nics) {
			if protocol.ValidUplink(port) {
				uplink = port
				break
			}
		}
		if uplink == "" {
			for _, nic := range nics {
				if nic.Master != bridge.Name || nic.Kind != "vlan" || !protocol.ValidUplink(nic.Parent) {
					continue
				}
				tag, ok := vlanSuffix(nic.Name, nic.Parent)
				if ok && bridge.Name == protocol.GuestBridge(nic.Parent, tag) {
					continue
				}
				uplink = nic.Parent
				break
			}
		}
		if uplink == "" {
			continue
		}
		out = append(out, protocol.NetworkRegistration{Name: uplink + " untagged", Kind: "bridge", Source: bridge.Name, Uplink: uplink})
	}
	return out
}

// vlanSuffix reports the numeric tag when name is parent.<tag>, as the installer writes for
// a management VLAN port.
func vlanSuffix(name, parent string) (int, bool) {
	rest, ok := strings.CutPrefix(name, parent+".")
	if !ok || rest == "" {
		return 0, false
	}
	tag, err := strconv.Atoi(rest)
	return tag, err == nil && tag >= 0 && tag <= 4094
}

// hostID mints a host-generated resource or operation identity.
func hostID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// RegisterDefaults self-registers the host's default storage and untagged networks in the
// managed journal, through the same verification a Controller-issued registration gets, so a
// Controller only mirrors them. A journal entry already holding the path or bridge, in any
// state and whoever issued it, means nothing is added. cluster is the host's own cluster identity;
// a host that has none passes its host identity, since a Controller assigns the cluster on
// adoption and matches by resource ID only. It is safe to call on every uplink change.
// Networks are registered before storage so a storage failure cannot leave the management
// bridge off the Networks screen.
func (e *ManagedEngine) RegisterDefaults(ctx context.Context, cluster, host string, nics []protocol.NIC) error {
	if !identifier.MatchString(host) || !identifier.MatchString(cluster) {
		return errors.New("defaults need the enrolled host and cluster identity")
	}
	js, err := e.journals()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var commands []protocol.Command
	for _, n := range DefaultNetworks(nics) {
		if slices.ContainsFunc(js, func(j managedJournal) bool {
			return j.Command.Network != nil && j.Command.Network.Kind != "network" && j.Command.Network.Kind != "shared" && j.Command.Network.Source == n.Source
		}) {
			continue
		}
		n.ID, n.ClusterID, n.HostID = hostID(), cluster, host
		commands = append(commands, protocol.Command{OperationID: hostID(), Kind: "network-register", Network: &n})
	}
	if !slices.ContainsFunc(js, func(j managedJournal) bool {
		return j.Command.Storage != nil && j.Command.Storage.Path == DefaultStoragePath
	}) {
		// A journaled failure would block default registration once the directory
		// exists. Only a missing path is safe to skip.
		if _, err := os.Lstat(DefaultStoragePath); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		} else {
			commands = append(commands, protocol.Command{OperationID: hostID(), Kind: "storage-register", Storage: &protocol.StorageRegistration{ID: hostID(), ClusterID: cluster, HostID: host, Name: DefaultStorageName, Path: DefaultStoragePath}})
		}
	}
	for _, c := range commands {
		if _, err := e.Execute(ctx, c, nil); err != nil {
			return err
		}
	}
	return nil
}

// managedLayout is an edit's resolved device plan: the path and target of every disk in the
// new definition (existing disks keep theirs, matched by name), the disks to allocate, the
// files of removed disks to retain, and the space each storage target must provide.
type managedLayout struct {
	Disks, Targets             []string
	DiskChains                 [][]string
	MediaTarget, DriversTarget string
	New                        []int
	Retained                   []string
	Targets_                   []managedTarget
}

// managedUpdateLayout keeps every existing disk where it is and places each new disk in the
// VM's directory on its storage target at the first unused disk-<n>.qcow2, so a retained or
// half-allocated file is never reused. Target names come from the journal; new disks, and disks
// that change bus, take the next free letter on their bus.
func managedUpdateLayout(ctx context.Context, js []managedJournal, cur managedJournal, v protocol.VMCreateSpec) (managedLayout, error) {
	return managedUpdateLayoutWithDisk(ctx, js, cur, v, nil, nil)
}

func managedUpdateLayoutWithDisk(ctx context.Context, js []managedJournal, cur managedJournal, v protocol.VMCreateSpec, detach *protocol.VMDiskDetachRequest, attach *protocol.VMDiskAttachRequest) (managedLayout, error) {
	l := managedLayout{Disks: make([]string, len(v.Disks)), Targets: make([]string, len(v.Disks)), DiskChains: make([][]string, len(v.Disks)), MediaTarget: cur.MediaTarget, DriversTarget: cur.DriversTarget}
	oldChains, err := managedDiskChains(cur)
	if err != nil {
		return l, err
	}
	known := map[string]int{}
	used := map[string]bool{cur.MediaTarget: true, cur.DriversTarget: true}
	// libvirt takes a SATA drive's slot from the last letter of its name, so a SATA disk an earlier
	// change of bus left named vdc also holds the slot of sdc.
	held := map[string]bool{}
	for i, d := range cur.Command.VM.Disks {
		known[d.Name] = i
		used[cur.Targets[i]] = true
		if letter, vd := strings.CutPrefix(cur.Targets[i], "vd"); vd && d.Bus == "sata" {
			held["sd"+letter], used["sd"+letter] = true, true
		}
	}
	kept := map[string]bool{}
	at := map[string]int{}
	targetIndex := func(storageID string, withReserve bool) (int, error) {
		index, ok := at[storageID]
		if !ok {
			s, err := managedStorage(js, storageID)
			if err != nil {
				return 0, err
			}
			t, err := managedStorageTarget(&s, v.Folder)
			if err != nil {
				return 0, err
			}
			index = len(l.Targets_)
			at[storageID] = index
			if !withReserve {
				t.Bytes = 0
			}
			l.Targets_ = append(l.Targets_, t)
		} else if withReserve && l.Targets_[index].Bytes == 0 {
			l.Targets_[index].Bytes = 4 << 30
		}
		return index, nil
	}
	for i, d := range v.Disks {
		migrating := detach != nil && detach.DestinationStorageID != "" && detach.DiskName == d.Name
		if old, ok := known[d.Name]; ok && !migrating {
			l.Disks[i], l.Targets[i] = cur.Disks[old], cur.Targets[old]
			l.DiskChains[i] = append([]string(nil), oldChains[old]...)
			kept[d.Name] = true
			vd := strings.HasPrefix(l.Targets[i], "vd")
			if d.Bus != cur.Command.VM.Disks[old].Bus && (vd != (d.Bus == "virtio") || held[l.Targets[i]]) {
				// Snapshots find their disk by its name, so while the VM has any the disk keeps it,
				// which only SATA does not allow.
				if len(retainedSnapshotIDs(js, v.ID)) == 0 {
					if l.Targets[i], err = nextTarget(d.Bus, used); err != nil {
						return l, err
					}
				} else if d.Bus == "sata" {
					return l, fmt.Errorf("this VM has snapshots; delete them before changing disk %s to SATA", d.Name)
				}
			}
			if grow := d.SizeGiB - cur.Command.VM.Disks[old].SizeGiB; grow > 0 {
				if len(oldChains[old]) > 1 {
					return l, fmt.Errorf("disk %s has snapshots; delete them before growing it", d.Name)
				}
				index, err := targetIndex(d.StorageID, true)
				if err != nil {
					return l, err
				}
				l.Targets_[index].Bytes += uint64(grow) << 30
			}
			continue
		}
		isAttach := attach != nil && d.Name == attach.Name
		index, err := targetIndex(d.StorageID, !isAttach)
		if err != nil {
			return l, err
		}
		if err := l.Targets_[index].validateProvisioning(d.Thin); err != nil {
			return l, err
		}
		if !isAttach {
			l.Targets_[index].Bytes += uint64(d.SizeGiB) << 30
		}
		t := l.Targets_[index]
		taken := map[string]bool{}
		for _, path := range append(append([]string{}, cur.Disks...), l.Disks...) {
			taken[path] = true
		}
		path := ""
		if migrating && (t.VolumeGroup != "" || strings.HasPrefix(cur.Disks[i], "/dev/")) {
			return l, errors.New("disk migration requires file storage on both repositories")
		}
		if t.VolumeGroup != "" {
			if path, err = lvmFreeDiskPath(ctx, t.VolumeGroup, v.ID, taken); err != nil {
				return l, err
			}
		}
		for n := 0; t.VolumeGroup == "" && n < 64 && path == ""; n++ {
			candidate := filepath.Join(t.Dir, fmt.Sprintf("disk-%d.qcow2", n))
			if _, err := os.Lstat(candidate); errors.Is(err, os.ErrNotExist) && !taken[candidate] {
				path = candidate
			}
		}
		if path == "" {
			return l, errors.New("the VM directory holds too many retained disk files; clean it up on the host first")
		}
		target := ""
		if migrating {
			target = cur.Targets[i]
		} else {
			target, err = nextTarget(d.Bus, used)
			if err != nil {
				return l, err
			}
		}
		l.Disks[i], l.Targets[i] = path, target
		l.DiskChains[i] = []string{path}
		if !isAttach && !migrating {
			l.New = append(l.New, i)
		}
	}
	for i, d := range cur.Command.VM.Disks {
		if !kept[d.Name] && (detach == nil || d.Name != detach.DiskName) {
			l.Retained = append(l.Retained, oldChains[i]...)
		}
	}
	var firmwareBytes uint64
	movingToStorage := len(cur.Command.VM.Disks) == 0 && len(v.Disks) > 0
	if cur.Command.VM.Boot.Firmware != "uefi" && v.Boot.Firmware == "uefi" {
		firmwareBytes += nvramVolumeBytes
	} else if movingToStorage && cur.Command.VM.Boot.Firmware == "uefi" && v.Boot.Firmware == "uefi" {
		if s, err := managedStorage(js, v.Disks[0].StorageID); err == nil && sharedLVMVolumeGroup(s) != "" {
			firmwareBytes += nvramVolumeBytes
		}
	}
	if !cur.Command.VM.Boot.TPMEnabled() && v.Boot.TPMEnabled() {
		firmwareBytes += tpmContainerBytes
	} else if movingToStorage && cur.Command.VM.Boot.TPMEnabled() && v.Boot.TPMEnabled() {
		firmwareBytes += tpmContainerBytes
	}
	if firmwareBytes > 0 && len(v.Disks) > 0 {
		id := v.Disks[0].StorageID
		index, ok := at[id]
		if !ok {
			s, err := managedStorage(js, id)
			if err != nil {
				return l, err
			}
			t, err := managedStorageTarget(&s, v.Folder)
			if err != nil {
				return l, err
			}
			index = len(l.Targets_)
			l.Targets_ = append(l.Targets_, t)
		}
		l.Targets_[index].Bytes += firmwareBytes
	}
	return l, nil
}

func MediaEjectOnly(before, after protocol.VMCreateSpec) bool {
	return mediaEjectOnly(before, after) != ""
}

// Media, checksum policy and the start-time CPU vendor pin must not opt an existing guest into new timers.
func updateKeepsGuestTiming(before, after protocol.VMCreateSpec) bool {
	next := after
	next.Revision, next.StartAfterCreate = before.Revision, before.StartAfterCreate
	if before.MediaID != after.MediaID || before.DriversMediaID != after.DriversMediaID {
		next.MediaID, next.DriversMediaID = before.MediaID, before.DriversMediaID
	} else if before.CPU.VendorID == "" && after.CPU.VendorID == protocol.GuestCPUVendorIntel {
		next.CPU.VendorID = before.CPU.VendorID
	} else {
		if len(before.NICs) != len(after.NICs) {
			return false
		}
		next.NICs = slices.Clone(after.NICs)
		changed := false
		for i := range next.NICs {
			changed = changed || next.NICs[i].DisableRXChecksumOffload != before.NICs[i].DisableRXChecksumOffload
			next.NICs[i].DisableRXChecksumOffload = before.NICs[i].DisableRXChecksumOffload
		}
		if !changed {
			return false
		}
	}
	return reflect.DeepEqual(before, next)
}

func mediaEjectOnly(before, after protocol.VMCreateSpec) string {
	for _, drive := range []string{protocol.InstallDrive, protocol.DriversDrive} {
		next := protocol.ApplyVMMedia(before, "eject", drive, "")
		if reflect.DeepEqual(next, before) {
			continue
		}
		next.Revision = before.Revision + 1
		next.StartAfterCreate = after.StartAfterCreate
		if after.StartAfterCreate && !before.StartAfterCreate {
			continue
		}
		if reflect.DeepEqual(next, after) {
			return drive
		}
	}
	return ""
}

func observeMediaEjectUpdate(ctx context.Context, j managedJournal, drive string) error {
	state, err := managedVirsh(ctx, "domstate", j.Command.VM.ID)
	if err != nil || (strings.TrimSpace(string(state)) != "running" && strings.TrimSpace(string(state)) != "shut off") {
		return errors.New("VM state cannot be confirmed after media eject")
	}
	if strings.TrimSpace(string(state)) == "running" {
		source, _, err := cdromSource(ctx, j.Command.VM.ID, drive, true)
		if err != nil || source != "" {
			return errors.New("Core cannot confirm the media was ejected from the running VM")
		}
	}
	raw, err := managedVirsh(ctx, "dumpxml", j.Command.VM.ID, "--inactive")
	if err != nil {
		return err
	}
	target := j.MediaTarget
	if drive == protocol.DriversDrive {
		target = j.DriversTarget
	}
	return verifyProjectedMediaChange(j.Domain, raw, target, "")
}

// Eject changes one tray, while retaining the admitted definition revision and its predecessor.
func (e *ManagedEngine) updateMediaEject(ctx context.Context, j *managedJournal, cur managedJournal, drive string) error {
	id := j.Command.VM.ID
	before, err := managedVirsh(ctx, "dumpxml", id, "--inactive")
	if err != nil {
		return err
	}
	if err = validateManagedDefinition(before, cur.Domain, cur.Command.VM.USBDevices); err != nil {
		return err
	}
	running, err := managedRunning(ctx, id)
	if err != nil {
		return err
	}
	var domain managedDomain
	if err = xml.Unmarshal(before, &domain); err != nil {
		return err
	}
	var expected managedDomain
	if err = xml.Unmarshal(cur.Domain, &expected); err != nil {
		return err
	}
	if !reflect.DeepEqual(domain.Devices.Leases, expected.Devices.Leases) {
		return errors.New("the VM's shared storage locks differ from its saved settings")
	}
	info, err := managedVirsh(ctx, "dominfo", id)
	if err != nil || !autostartDisabled(info) {
		return errors.New("Core cannot confirm libvirt autostart is off for this VM")
	}
	tray := cdromDrives(domain)[drive]
	if tray == nil {
		return errors.New("the VM's CD drive is missing")
	}
	config := cdromMedia(*tray) != ""
	tray.Source = nil
	j.Domain, err = xml.Marshal(domain)
	if err != nil {
		return err
	}
	j.Disks, j.DiskChains, j.Targets = cur.Disks, cur.DiskChains, cur.Targets
	j.MediaTarget, j.DriversTarget = cur.MediaTarget, cur.DriversTarget
	j.MediaPath, j.DriversPath = cur.MediaPath, cur.DriversPath
	j.TPMContainer = cur.TPMContainer
	if drive == protocol.InstallDrive {
		j.MediaPath = ""
	} else {
		j.DriversPath = ""
	}
	live := false
	if running {
		current, readErr := dumpManagedDomain(ctx, id, true)
		if readErr != nil {
			return readErr
		}
		j.PreviousLive = liveDevices(current)
		live = j.PreviousLive.Media[drive] != ""
	}
	j.Stage = "ejecting-media"
	if err = e.save(*j); err != nil {
		return err
	}
	if live || config {
		args := []string{"change-media", id, tray.Target.Dev, "--force", "--eject"}
		if live {
			args = append(args, "--live")
		}
		if config {
			args = append(args, "--config")
		}
		if err = changeVirsh(ctx, args...); err != nil {
			return fmt.Errorf("libvirt refused the media eject (%w); inspect the VM on its host", err)
		}
	}
	if err = observeMediaEjectUpdate(ctx, *j, drive); err != nil {
		return err
	}
	j.Stage = "defined"
	return nil
}

// update applies one revision of a VM's definition, observing the native result before success.
func (e *ManagedEngine) update(ctx context.Context, j *managedJournal, js []managedJournal) error {
	v := *j.Command.VM
	cur, err := managedCurrent(js, v.ID)
	if err != nil {
		return err
	}
	if v.Revision != cur.Command.VM.Revision+1 {
		return fmt.Errorf("VM definition revision %d is not current; refresh the VM and edit again", v.Revision)
	}
	if v.Folder != cur.Command.VM.Folder {
		return errors.New("a VM's storage folder never changes; refresh the VM and edit again")
	}
	stops, err := validateDiskUpdate(*cur.Command.VM, v, j.Command.DiskDetach)
	if err != nil {
		return err
	}

	state, err := managedVirsh(ctx, "domstate", v.ID)
	if err != nil {
		return errors.New("VM not found or its state cannot be established on this host")
	}
	observed := strings.TrimSpace(string(state))
	if observed == domainAsleep {
		return errors.New("VM is asleep; use Start to wake it before editing it")
	}
	if observed != "running" && observed != "shut off" {
		return errors.New("VM is " + observed + "; resolve that state before editing it")
	}
	running := observed == "running"
	if firmwareMigratesAnchor(*cur.Command.VM, v) && running {
		return errors.New("stop the VM first to change firmware and TPM storage")
	}
	if (j.Command.DiskDetach != nil || j.Command.DiskAttach != nil) && running {
		return errors.New("stop the VM before migrating, detaching or attaching a disk")
	}
	detachIdx := -1
	if j.Command.DiskDetach != nil {
		if j.Command.DiskDetach.ExpectedRevision != nil && *j.Command.DiskDetach.ExpectedRevision != cur.Command.VM.Revision {
			return fmt.Errorf("VM definition revision %d is not current; refresh the VM and edit again", *j.Command.DiskDetach.ExpectedRevision+1)
		}
		if len(retainedSnapshotIDs(js, v.ID)) > 0 {
			return diskSnapshotsRefusal(j.Command.DiskDetach)
		}
		detachIdx = slices.IndexFunc(cur.Command.VM.Disks, func(d protocol.VMDisk) bool { return d.Name == j.Command.DiskDetach.DiskName })
		if detachIdx < 0 {
			return fmt.Errorf("disk %s not found on VM", j.Command.DiskDetach.DiskName)
		}
		if err := validateDetachBootOrder(*cur.Command.VM, v, j.Command.DiskDetach.DiskName); err != nil && j.Command.DiskDetach.DestinationStorageID == "" {
			return err
		}
	}
	if j.Command.DiskAttach != nil {
		if j.Command.DiskAttach.ExpectedRevision != nil && *j.Command.DiskAttach.ExpectedRevision != cur.Command.VM.Revision {
			return fmt.Errorf("VM definition revision %d is not current; refresh the VM and edit again", *j.Command.DiskAttach.ExpectedRevision+1)
		}
		if len(cur.Command.VM.Disks) >= 8 {
			return errors.New("a VM allows at most 8 disks")
		}
		if slices.ContainsFunc(cur.Command.VM.Disks, func(d protocol.VMDisk) bool { return d.Name == j.Command.DiskAttach.Name }) {
			return errors.New("disk names must be unique within a VM")
		}
	}
	keepTiming := updateKeepsGuestTiming(*cur.Command.VM, v)
	legacyNormalization, err := validateNICUpdate(*cur.Command.VM, v, running)
	if err != nil {
		return err
	}
	if drive := mediaEjectOnly(*cur.Command.VM, v); drive != "" {
		return e.updateMediaEject(ctx, j, cur, drive)
	}
	if running && len(stops) > 0 {
		names := make([]string, len(stops))
		for i, s := range stops {
			names[i] = string(s)
		}
		return errors.New("stop the VM first to change " + strings.Join(names, ", "))
	}
	if running && protocol.USBOnlyUpdate(*cur.Command.VM, v) {
		return e.updateUSB(ctx, j, cur, js)
	}
	if j.OriginalCommand != nil {
		oldClaims := map[string]bool{}
		for i, nic := range cur.Command.VM.NICs {
			oldClaims[nic.NetworkID+"\x00"+protocol.NICMAC(cur.Command.VM.ID, i, nic)] = true
		}
		newClaims := v
		newClaims.NICs = nil
		for _, nic := range v.NICs {
			if !oldClaims[nic.NetworkID+"\x00"+nic.MAC] {
				newClaims.NICs = append(newClaims.NICs, nic)
			}
		}
		if len(newClaims.NICs) != 0 {
			if err := vmConflict(js, newClaims); err != nil {
				return err
			}
			ids, err := managedVirsh(ctx, "list", "--all", "--uuid")
			if err != nil {
				return errors.New("cannot list existing VMs to check MAC uniqueness")
			}
			others := slices.DeleteFunc(strings.Fields(string(ids)), func(id string) bool { return id == v.ID })
			if err := nativeMACConflict(ctx, others, newClaims); err != nil {
				return err
			}
		}
	}
	var persistent managedDomain
	if running {
		// A detach drops an interface from the persistent definition at once, but the live device
		// stays until the guest acknowledges the unplug, and firmware or guests without hotplug
		// never do. Attaching a new interface with that address would put one MAC on the bridge
		// twice, so it is refused here, before allocating or attaching anything.
		persistent, err = dumpManagedDomain(ctx, v.ID, false)
		if err != nil {
			return err
		}
		live, err := dumpManagedDomain(ctx, v.ID, true)
		if err != nil {
			return err
		}
		if j.PreviousLive == nil {
			j.PreviousLive = liveDevices(live)
		}
		held := map[string]bool{}
		for _, n := range live.Devices.Interfaces {
			held[n.MAC.Address] = true
		}
		for _, n := range persistent.Devices.Interfaces {
			delete(held, n.MAC.Address)
		}
		for i, n := range v.NICs {
			if mac := protocol.NICMAC(v.ID, i, n); held[mac] {
				return fmt.Errorf("network interface MAC %s is still attached to the running VM; wait for the guest to release it or stop the VM, then save again", mac)
			}
		}
	}
	if v.Name != cur.Command.VM.Name {
		names, err := managedVirsh(ctx, "list", "--all", "--name")
		if err != nil {
			return err
		}
		for _, name := range strings.Split(string(names), "\n") {
			if name == v.Name {
				return errors.New("VM name already exists")
			}
		}
	}
	chains, err := e.diskChains(ctx, js, cur)
	if err != nil {
		return err
	}
	cur.DiskChains = chains
	layout, err := managedUpdateLayoutWithDisk(ctx, js, cur, v, j.Command.DiskDetach, j.Command.DiskAttach)
	if err != nil {
		return err
	}
	// A retry keeps disks already attached. Reuse an unattached path only with
	// proof that this operation created it. Older, unproven files stay untouched.
	acquire := Acquisition{Owned: &j.EditArtifacts, Save: func() error { return e.save(*j) }}
	again := len(j.Disks) == len(v.Disks) && len(j.Targets) == len(v.Disks)
	if again && len(layout.New) > 0 {
		attached := map[string]bool{}
		for _, live := range []bool{false, running} {
			domain, err := dumpManagedDomain(ctx, v.ID, live)
			if err != nil {
				return err
			}
			for _, disk := range domain.Devices.Disks {
				attached[diskFile(disk)] = true
			}
		}
		remaining := layout.New[:0]
		for _, i := range layout.New {
			path := j.Disks[i]
			owned, recorded := acquire.Recorded(path)
			if recorded {
				if holds, err := owned.Holds(ctx); err != nil || !holds {
					return errors.New("the disk this edit created has changed or is unavailable; check its storage")
				}
			}
			if j.LiveDiskRequested && !recorded && !attached[path] {
				return errors.New("cannot confirm the disk previously offered to the running VM")
			}
			if attached[path] || recorded {
				layout.Disks[i], layout.DiskChains[i] = path, []string{path}
				if running {
					layout.Targets[i] = j.Targets[i]
				}
			}
			if !attached[path] && (!recorded || j.Stage == "allocating" && !j.LiveDiskRequested) {
				remaining = append(remaining, i)
			}
		}
		layout.New = remaining
	}
	var detachStorageID string
	var rehomeMove *managedDiskMove
	if j.Command.DiskDetach != nil {
		if len(chains[detachIdx]) > 1 {
			return diskSnapshotsRefusal(j.Command.DiskDetach)
		}
		detachStorageID = cur.Command.VM.Disks[detachIdx].StorageID
		s, access, readyErr := managedStorageByID(ctx, js, detachStorageID, 0)
		if readyErr != nil {
			return readyErr
		}
		var destPath string
		if vg := sharedLVMVolumeGroup(s); vg != "" {
			destPath = DetachedLVMVolumePath(vg, j.Command.DiskDetach.DetachedID)
		} else {
			destPath = DetachedDiskFilePath(access.Path, j.Command.DiskDetach.DetachedID)
		}
		exists, existsErr := managedDiskPathExists(ctx, destPath)
		if existsErr != nil {
			return existsErr
		}
		if exists {
			return errors.New("detached disk destination already exists")
		}
		rehomeMove = &managedDiskMove{Source: cur.Disks[detachIdx], Dest: destPath, Kind: "detach"}
	}
	if j.Command.DiskAttach != nil {
		attachIdx := slices.IndexFunc(v.Disks, func(d protocol.VMDisk) bool { return d.Name == j.Command.DiskAttach.Name })
		if attachIdx < 0 {
			return errors.New("attached disk is missing from updated VM definition")
		}
		s, access, readyErr := managedStorageByID(ctx, js, j.Command.DiskAttach.StorageID, 0)
		if readyErr != nil {
			return readyErr
		}
		var claimedPath string
		if vg := sharedLVMVolumeGroup(s); vg != "" {
			claimedPath = DetachedLVMVolumePath(vg, j.Command.DiskAttach.DetachedID)
		} else {
			claimedPath = DetachedDiskFilePath(access.Path, j.Command.DiskAttach.DetachedID)
		}
		if journalClaimedDetachedPathsExcluding(js, j.Command.OperationID)[filepath.Clean(claimedPath)] {
			return errors.New("detached disk is claimed by an in-progress VM operation")
		}
		inspected, inspectErr := inspectDetachedDisk(ctx, s, access.Path, j.Command.DiskAttach.DetachedID, j.Command.DiskAttach.SourceIdentity)
		if inspectErr != nil {
			return inspectErr
		}
		if v.Disks[attachIdx].SizeGiB != inspected.SizeGiB || v.Disks[attachIdx].Thin != inspected.Thin {
			return errors.New("detached disk size or provisioning differs from the VM update definition")
		}
		rehomeMove = &managedDiskMove{Source: inspected.Path, Dest: layout.Disks[attachIdx], Kind: "attach"}
	}
	for _, t := range layout.Targets_ {
		_, access, readyErr := managedStorageByID(ctx, js, t.ID, t.Bytes)
		if readyErr != nil {
			return readyErr
		}
		if access.Path != t.Path {
			return errors.New("the storage mount changed before the disk was created")
		}
	}
	nets := make([]protocol.NetworkRegistration, len(v.NICs))
	for i, requested := range v.NICs {
		if nets[i], err = managedNetwork(js, requested.NetworkID); err != nil {
			return err
		}
		if err = verifyPrivateVMNetwork(ctx, nets[i], v); err != nil {
			return err
		}
	}
	leases, err := managedSanlockVMLeases(ctx, js, v)
	if err != nil {
		return err
	}
	if running {
		current, currentErr := dumpManagedDomain(ctx, v.ID, false)
		if currentErr != nil || !reflect.DeepEqual(current.Devices.Leases, leases) {
			return errors.New("stop the VM before changing which shared storage its disks use")
		}
	}
	if err = ensureManagedSanlockVMResources(ctx, leases); err != nil {
		return err
	}
	mediaPath, driversPath, err := managedMediaPaths(ctx, js, v, true)
	if err != nil {
		return err
	}
	if !running {
		var timing []*GuestTiming
		if keepTiming {
			persistent, err = dumpManagedDomain(ctx, v.ID, false)
			if err != nil {
				return err
			}
			timing = append(timing, guestTimingFromDomain(persistent))
		}
		if err = e.managedCapacity(ctx, v, js, timing...); err != nil {
			return err
		}
	}
	j.Disks, j.DiskChains, j.Targets, j.MediaTarget, j.DriversTarget = layout.Disks, layout.DiskChains, layout.Targets, layout.MediaTarget, layout.DriversTarget
	j.MediaPath, j.DriversPath, j.Retained = mediaPath, driversPath, layout.Retained
	migratingDisk := isDiskMigration(*j)
	copiesFirmware := migratingDisk && detachIdx == 0
	migratesFirmware := firmwareMigratesAnchor(*cur.Command.VM, v)
	migrateUEFI := migratesFirmware && cur.Command.VM.Boot.Firmware == "uefi" && v.Boot.Firmware == "uefi"
	migrateTPM := migratesFirmware && cur.Command.VM.Boot.TPMEnabled() && v.Boot.TPMEnabled()
	nvram := managedNVRAMPath(v, j.Disks)
	targetTPM := managedTPMContainerPath(v, j.Disks)
	if migratesFirmware || copiesFirmware {
		if v.Boot.TPMEnabled() {
			j.TPMContainer = targetTPM
		}
	} else if v.Boot.TPMEnabled() && cur.Command.VM.Boot.TPMEnabled() {
		j.TPMContainer = vmTPMContainer(js, v.ID)
	}
	addsNVRAMVolume := cur.Command.VM.Boot.Firmware != "uefi" && nvramVolume(nvram)
	if j.Domain, err = storageDomainXML(ctx, js, v, nets, j.Disks, j.Targets, j.MediaTarget, mediaPath, j.DriversTarget, driversPath, nvram, leases); err != nil {
		return err
	}
	if legacyNormalization || slices.ContainsFunc(cur.Command.VM.NICs, func(n protocol.VMNIC) bool { return n.ID != "" }) {
		if !running {
			persistent, err = dumpManagedDomain(ctx, v.ID, false)
			if err != nil {
				return err
			}
		}
		if legacyNormalization {
			j.Domain, err = preserveLegacyNICAddresses(j.Domain, persistent, *cur.Command.VM)
		} else {
			j.Domain, err = preserveNICAddresses(j.Domain, persistent, *cur.Command.VM)
		}
		if err != nil {
			return err
		}
	}
	if running {
		if j.Domain, err = preserveDomainTuning(j.Domain, persistent, true); err != nil {
			return err
		}
	} else if keepTiming {
		if j.Domain, err = preserveDomainTuning(j.Domain, persistent, false); err != nil {
			return err
		}
	}
	var current []byte
	if cur.Command.VM.Boot.Firmware == "uefi" && v.Boot.Firmware == "uefi" ||
		cur.Command.VM.Boot.TPMEnabled() && v.Boot.TPMEnabled() {
		// The journaled definition does not record the paths libvirt resolved. Read the
		// stopped definition before a rename and retain its variable-store path, so the
		// edit does not replace an installed guest's firmware variables.
		var readErr error
		current, readErr = managedVirsh(ctx, "dumpxml", v.ID, "--inactive")
		if readErr != nil {
			return errors.New("cannot read VM firmware variable store before editing")
		}
		if !migratesFirmware && !copiesFirmware {
			if j.Domain, err = carryFirmwareVariables(j.Domain, current); err != nil {
				return err
			}
		}
		if secureBootChanged(*cur.Command.VM, v) {
			j.SecureBootPreviousDomain = current
			if j.SecureBootNVRAM == "" {
				// Refuse while nothing has been allocated, renamed or recorded as started.
				if _, _, _, _, _, err = secureBootSource(ctx, j.Domain); err != nil {
					return err
				}
			}
		}
	}
	if migratesFirmware {
		var currentDomain managedDomain
		if len(current) > 0 {
			if err = xml.Unmarshal(current, &currentDomain); err != nil {
				return errors.New("cannot read VM firmware variable store before editing")
			}
		}
		if len(v.Disks) == 0 {
			if err = activateVMVolumes(ctx, js, *cur.Command.VM, "ey"); err != nil {
				return err
			}
			if migrateUEFI {
				oldNVRAM := currentDomain.OS.NVRAM.location()
				if oldNVRAM == "" {
					oldNVRAM = managedNVRAMPath(*cur.Command.VM, cur.Disks)
				}
				if err = firmwareVariablesFile(oldNVRAM); err != nil {
					return err
				}
				exists, existsErr := managedDiskPathExists(ctx, oldNVRAM)
				if existsErr != nil {
					return existsErr
				}
				if exists {
					j.FirmwareMoveOldNVRAM = oldNVRAM
					j.FirmwareMoveNewNVRAM = nvram
				}
			}
			if migrateTPM {
				oldTPM := vmTPMContainer(js, v.ID)
				exists, existsErr := tpmContainerExists(ctx, oldTPM)
				if existsErr != nil {
					return existsErr
				}
				if !exists {
					return errors.New("VM's TPM container is missing")
				}
				j.FirmwareMoveOldTPM = oldTPM
				j.FirmwareMoveNewTPM = tpmStateDir(v.ID)
			}
		} else {
			if migrateUEFI {
				oldNVRAM := currentDomain.OS.NVRAM.location()
				if oldNVRAM == "" {
					oldNVRAM = firmwareVariablesPath(v.ID)
				}
				if err = firmwareVariablesFile(oldNVRAM); err != nil {
					return err
				}
				exists, existsErr := managedDiskPathExists(ctx, oldNVRAM)
				if existsErr != nil {
					return existsErr
				}
				if exists {
					j.FirmwareMoveOldNVRAM = oldNVRAM
					j.FirmwareMoveNewNVRAM = nvram
				} else if nvramVolume(nvram) {
					addsNVRAMVolume = true
				}
			}
			if migrateTPM {
				localTPM := tpmStateDir(v.ID)
				if source, mountErr := tpmMountSource(localTPM); mountErr != nil {
					return mountErr
				} else if source != "" {
					return errors.New("a TPM container is already mounted at " + localTPM + "; inspect it before editing the VM")
				}
				if entries, readErr := os.ReadDir(localTPM); readErr == nil && len(entries) > 0 {
					j.FirmwareMoveOldTPM = localTPM
					j.FirmwareMoveNewTPM = targetTPM
				} else if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
					return readErr
				}
			}
		}
	}
	if hasFirmwareMove(*j) {
		if _, err := firmwareMigrationPredecessor(ctx, js, *j); err != nil {
			return err
		}
	}
	if addsNVRAMVolume {
		j.NVRAMInitializationPath = nvram
	}
	if rehomeMove != nil {
		j.RehomedDisks = []managedDiskMove{*rehomeMove}
	}
	if j.Command.DiskDetach != nil {
		if migratingDisk {
			j.Stage = "allocating"
			if err = e.save(*j); err != nil {
				return err
			}
			if err = e.prepareDiskMigration(ctx, js, cur, j, detachIdx); err != nil {
				// A copy that could not be removed keeps the stage, so settling removes it later.
				// So does a file that may not be ours: settling names it.
				if unknown, removeErr := removeMigrationCopies(context.WithoutCancel(ctx), js, *j); removeErr == nil && len(unknown) == 0 {
					j.Stage = "validating"
				}
				return err
			}
		}
		if hasFirmwareMove(*j) {
			j.Stage = "allocating"
			if err = e.save(*j); err != nil {
				return err
			}
			if err = migrateFirmwareStorageToHost(ctx, *j); err != nil {
				return err
			}
		}
		if err = e.applyStopped(ctx, j, *cur.Command.VM); err != nil {
			return err
		}
		j.Stage = "detaching"
		if err = e.save(*j); err != nil {
			return err
		}
		if migratingDisk {
			if err = confirmMigrationDefinition(ctx, *j); err != nil {
				return err
			}
		}
		for _, move := range j.RehomedDisks {
			if err = moveManagedDisk(ctx, js, detachStorageID, move); err != nil {
				return err
			}
		}
		if err = setAutostart(ctx, v.ID); err != nil {
			return err
		}
		if err = e.observeDefinition(ctx, *j, observed); err != nil {
			return err
		}
		if err = e.settleFirmwareMigration(ctx, j, js); err != nil {
			return err
		}
		j.Stage = "defined"
		return nil
	}
	if _, finishing := ctx.Value(finishUpdateKey{}).(bool); finishing {
		// Execute counted this edit's disk change once. A backup may have run since, so what
		// is still to be written counts again.
		if grows, _, grown := diskGrowth(ctx, *cur.Command.VM, *j, running); len(layout.New) > 0 || grown < grows {
			if err = e.countDiskChange(ctx, js, j.Command); err != nil {
				return err
			}
		}
	}
	j.Stage = "allocating"
	if err = e.save(*j); err != nil {
		return err
	}
	for _, t := range layout.Targets_ {
		if t.VolumeGroup != "" {
			continue
		}
		if err = managedRepositorySubdir(ctx, js, t.ID, t.Dir); err != nil {
			return err
		}
	}
	if j.Command.DiskAttach != nil {
		if err = moveManagedDisk(ctx, js, j.Command.DiskAttach.StorageID, *rehomeMove); err != nil {
			return err
		}
	}
	for _, i := range layout.New {
		if err = allocateDisk(ctx, j.Disks[i], v.Disks[i], &acquire); err != nil {
			return err
		}
	}
	if err = growDisks(ctx, v.ID, *cur.Command.VM, v, j.Disks, j.Targets, running); err != nil {
		return err
	}
	if addsNVRAMVolume {
		vg, name, _ := lvmVolumeOf(nvram)
		if _, err = acquire.Take(ctx, nvram, func() error {
			return lvmCreateImage(ctx, vg, name, nvramVolumeBytes)
		}); err != nil {
			return err
		}
	} else if vmDirNVRAMFile(nvram) && cur.Command.VM.Boot.Firmware != "uefi" {
		domain, readErr := dumpManagedDomain(ctx, v.ID, false)
		if readErr != nil || domain.OS.Firmware == "efi" {
			return errors.New("an earlier change to this VM's firmware is unfinished; check the VM on its host")
		}
		if _, err = acquire.Take(ctx, nvram, func() error {
			return writeNVRAMTemplate(ctx, v, nvram)
		}); err != nil {
			return err
		}
	}
	if targetTPM != "" && j.FirmwareMoveNewTPM == "" && (!cur.Command.VM.Boot.TPMEnabled() || migrateTPM) {
		if _, err = acquire.Take(ctx, targetTPM, func() error {
			return createTPMContainer(ctx, targetTPM, false)
		}); err != nil {
			return err
		}
	}
	for _, t := range layout.Targets_ {
		if t.VolumeGroup != "" {
			continue
		}
		if err = syncManagedDir(t.Dir); err != nil {
			return err
		}
	}
	if hasFirmwareMove(*j) {
		if len(j.RehomedDisks) == 0 {
			j.Stage = firmwareMovingStage
			if err = e.save(*j); err != nil {
				return err
			}
		}
		if err = moveFirmwareForUpdate(ctx, js, *j, cur); err != nil {
			return err
		}
	}
	if running {
		j.Stage = "attaching"
		if err = e.save(*j); err != nil {
			return err
		}
		if err = e.applyLive(ctx, v.ID, j.Domain, mediaPath, driversPath, j); err != nil {
			return err
		}
	} else if err = e.applyStopped(ctx, j, *cur.Command.VM); err != nil {
		return err
	}
	if err = e.finishNVRAMInitialization(ctx, j); err != nil {
		return err
	}
	if err = setAutostart(ctx, v.ID); err != nil {
		return err
	}
	if err = e.observeDefinition(ctx, *j, observed); err != nil {
		return err
	}
	if err = e.settleFirmwareMigration(ctx, j, js); err != nil {
		return err
	}
	j.Stage = "defined"
	return nil
}

// growDisks enlarges every existing disk whose requested size exceeds its recorded one. It
// compares the image's real size with the request first, so a retried edit finishes what an
// interrupted one began. A running guest grows through libvirt's blockresize; a stopped one
// through qemu-img, after extending the volume that holds the image on shared LVM.
func growDisks(ctx context.Context, vmID string, prev, next protocol.VMCreateSpec, disks, targets []string, running bool) error {
	grows := func(d protocol.VMDisk) bool {
		oldIndex := slices.IndexFunc(prev.Disks, func(o protocol.VMDisk) bool { return o.Name == d.Name })
		return oldIndex >= 0 && d.SizeGiB > prev.Disks[oldIndex].SizeGiB
	}
	// QEMU holds a running disk's image, so a thick file disk cannot be preallocated while the
	// guest runs and blockresize alone would leave the added space sparse. Refuse before any
	// disk of the edit changes.
	for i, d := range next.Disks {
		if _, _, onLVM := lvmVolumeOf(disks[i]); running && grows(d) && !d.Thin && !onLVM {
			return fmt.Errorf("disk %s is thick: shut the VM down to grow a thick disk", d.Name)
		}
	}
	// Volumes activated here stay active for the later steps of the edit; Execute releases a
	// VM left stopped.
	var activated []string
	for i, d := range next.Disks {
		if !grows(d) {
			continue
		}
		want := uint64(d.SizeGiB) << 30
		path := disks[i]
		vg, volume, onLVM := lvmVolumeOf(path)
		if onLVM && !running && !slices.Contains(activated, vg) {
			if err := lvmActivateVM(ctx, vg, vmID, "ey"); err != nil {
				return err
			}
			activated = append(activated, vg)
		}
		have, err := diskVirtualBytes(ctx, vmID, path, targets[i], running)
		if err != nil {
			return err
		}
		if have >= want {
			continue
		}
		if onLVM {
			if err = lvmGrowImage(ctx, vg, volume, want); err != nil {
				return err
			}
		}
		if running {
			err = changeVirsh(ctx, "blockresize", vmID, targets[i], fmt.Sprintf("%db", want))
		} else {
			args := []string{"resize"}
			if !d.Thin && !onLVM {
				args = append(args, "--preallocation=falloc")
			}
			_, err = run(ctx, "qemu-img", append(args, path, fmt.Sprint(want))...)
		}
		if err != nil {
			return fmt.Errorf("disk %s could not be grown; its size is unchanged or must be checked on the host: %w", d.Name, err)
		}
	}
	return nil
}

// diskVirtualBytes is the guest-visible size of a disk: what libvirt reports for a running
// guest, otherwise the image header.
func diskVirtualBytes(ctx context.Context, vmID, path, target string, running bool) (uint64, error) {
	if running {
		out, err := managedVirsh(ctx, "domblkinfo", vmID, target)
		if err != nil {
			return 0, errors.New("cannot read the running disk's size")
		}
		for _, line := range strings.Split(string(out), "\n") {
			if value, ok := strings.CutPrefix(line, "Capacity:"); ok {
				return strconv.ParseUint(strings.TrimSpace(value), 10, 64)
			}
		}
		return 0, errors.New("libvirt did not report the disk's size")
	}
	out, err := run(ctx, "qemu-img", "info", "--force-share", "--output=json", path)
	if err != nil {
		return 0, err
	}
	var info struct {
		Size uint64 `json:"virtual-size"`
	}
	if json.Unmarshal(out, &info) != nil || info.Size == 0 {
		return 0, errors.New("qemu-img returned an invalid image size")
	}
	return info.Size, nil
}

// applyStopped writes a stopped VM's new definition: Secure Boot variables, UEFI-to-BIOS
// cleanup, rename and define, each journaled so recovery observes before any retry.
func (e *ManagedEngine) applyStopped(ctx context.Context, j *managedJournal, prev protocol.VMCreateSpec) error {
	v := *j.Command.VM
	var err error
	if len(j.PreviousDomain) == 0 {
		if j.PreviousDomain, err = managedVirsh(ctx, "dumpxml", v.ID, "--inactive"); err != nil {
			return errors.New("cannot read the VM's settings before changing them")
		}
	}
	removeFirmware := firmwareRemoved(prev, v)
	changingSecureBoot := secureBootChanged(prev, v)
	if changingSecureBoot {
		if v.Name != prev.Name {
			// libvirt refuses to define an existing UUID under another name, so rename
			// before touching the variable store, then re-observe the renamed predecessor
			// (a name-derived NVRAM path may move with it).
			if err = changeVirsh(ctx, "domrename", v.ID, "--", v.Name); err != nil {
				return fmt.Errorf("libvirt refused the rename (%w); inspect the VM on its host", err)
			}
			current, readErr := managedVirsh(ctx, "dumpxml", v.ID, "--inactive")
			if readErr != nil {
				return errors.New("cannot read VM firmware variable store after rename")
			}
			if j.FirmwareMoveNewNVRAM == "" {
				if j.Domain, err = carryFirmwareVariables(j.Domain, current); err != nil {
					return err
				}
			}
			j.SecureBootPreviousDomain = current
		}
		// The XML selects the matching OVMF build, but the existing variable store is
		// authoritative for enforcement and guest boot entries. Journal its native edit
		// before invoking the tool; recovery never replaces it with a template.
		j.SecureBootEnabled = v.Boot.SecureBootEnabled()
		j.Stage = secureBootVariablesStage
		if err = e.prepareSecureBootVariables(ctx, j); err != nil {
			return err
		}
		if err = e.finishSecureBootVariables(ctx, j); err != nil {
			return err
		}
		if err = e.finishSecureBootDefinition(ctx, j); err != nil {
			return err
		}
	}
	if removeFirmware {
		// Libvirt can remove NVRAM only while the persistent definition still describes
		// UEFI. Persist this boundary first; finishFirmwareRemoval observes before any
		// retry, so an interruption cannot replay an ambiguous undefine.
		j.Stage = "cleaning-nvram"
		if err = e.save(*j); err != nil {
			return err
		}
		if err = e.finishFirmwareRemoval(ctx, j); err != nil {
			return err
		}
	}
	if v.Name != prev.Name && !removeFirmware && !changingSecureBoot {
		if err = changeVirsh(ctx, "domrename", v.ID, "--", v.Name); err != nil {
			return fmt.Errorf("libvirt refused the rename (%w); inspect the VM on its host", err)
		}
	}
	if !removeFirmware && !changingSecureBoot {
		domainPath := filepath.Join(e.stateDir, j.Command.OperationID+".xml")
		if err = atomicWrite(domainPath, j.Domain); err != nil {
			return err
		}
		j.Stage = "defining"
		if err = e.save(*j); err != nil {
			return err
		}
		// libvirt's error log on stderr shows whether a failure was the daemon's answer.
		if _, err = managedVirshEnv(ctx, libvirtErrorLog, "define", domainPath); err != nil {
			log.Printf("change of VM %s: libvirt did not save the new definition: %v", v.ID, err)
			if libvirtAnswered(err) {
				return fmt.Errorf("%w: %w", errDefineRefused, err)
			}
			return unansweredError{errors.New("Core cannot confirm the VM's new settings were saved; check the VM on its host before retrying")}
		}
	}
	return nil
}

// allocateDisk creates one new qcow2 and proves it before use: a file in the VM's directory,
// or on shared LVM a new volume holding the image.
func allocateDisk(ctx context.Context, path string, d protocol.VMDisk, acquire *Acquisition) error {
	vg, name, volume := lvmVolumeOf(path)
	if acquire != nil {
		if _, err := acquire.Take(ctx, path, func() error {
			if volume {
				return lvmCreateImage(ctx, vg, name, uint64(d.SizeGiB)<<30)
			}
			return CreateEmptyFile(path)
		}); err != nil {
			return err
		}
	} else if volume {
		if err := lvmCreateImage(ctx, vg, name, uint64(d.SizeGiB)<<30); err != nil {
			return err
		}
	}
	if volume {
		if _, err := run(ctx, "qemu-img", "create", "-f", "qcow2", path, fmt.Sprintf("%dG", d.SizeGiB)); err != nil {
			return errors.New("disk allocation outcome uncertain; inspect the VM's volumes")
		}
		return checkImage(ctx, path)
	}
	if _, err := run(ctx, "qemu-img", qemuCreateArgs(path, d)...); err != nil {
		log.Printf("create disk %s: %v", path, err)
		return fmt.Errorf("disk %s could not be created; check that its storage is healthy and has space, then try again", d.Name)
	}
	if err := checkImage(ctx, path); err != nil {
		return err
	}
	if err := os.Chmod(path, 0600); err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	err = f.Sync()
	f.Close()
	return err
}

// SetManagedVMAutostart keeps libvirt's native boot-time flag disabled for every
// managed cluster VM. Core starts desired autostart guests only after current owner
// admission; desired state remains in the managed VM spec.
func (e *ManagedEngine) SetManagedVMAutostart(ctx context.Context, v protocol.VMCreateSpec) error {
	return setAutostart(ctx, v.ID)
}

// setAutostart disables and verifies libvirt's native flag without changing the
// desired Autostart value kept in the Core-managed VM spec.
func setAutostart(ctx context.Context, vmID string) error {
	if _, err := managedVirsh(ctx, "autostart", "--disable", vmID); err != nil {
		return errors.New("Core could not turn off libvirt autostart for this VM; check the VM on its host")
	}
	info, err := managedVirsh(ctx, "dominfo", vmID)
	if err != nil || !autostartDisabled(info) {
		return errors.New("Core cannot confirm libvirt autostart is off for this VM")
	}
	return nil
}

// applyLive reconciles a running guest's persistent definition towards the expected one with
// device operations only: attach the disks and interfaces it lacks, detach the ones it should
// not have, and change each CD drive's media. Comparing against what libvirt actually holds,
// rather than the journal, makes a re-submitted edit after an interruption converge.
func (e *ManagedEngine) applyLive(ctx context.Context, id string, expected []byte, mediaPath, driversPath string, edit *managedJournal) error {
	b, err := managedVirsh(ctx, "dumpxml", id, "--inactive")
	if err != nil {
		return errors.New("cannot read the VM's persistent definition")
	}
	var got, want managedDomain
	if xml.Unmarshal(b, &got) != nil || xml.Unmarshal(expected, &want) != nil {
		return errors.New("invalid persistent VM definition")
	}
	device := func(v any) (string, error) {
		fragment, err := xml.Marshal(v)
		if err != nil {
			return "", err
		}
		path := filepath.Join(e.stateDir, id+".device.xml")
		return path, atomicWrite(path, fragment)
	}
	op := func(action string, v any) error {
		path, err := device(v)
		if err != nil {
			return err
		}
		defer os.Remove(path)
		if err = changeVirsh(ctx, action, id, path, "--persistent"); err != nil {
			return fmt.Errorf("libvirt refused to %s a device on the running VM (%w); the guest may need to release it, or stop the VM and edit again", strings.TrimSuffix(action, "-device"), err)
		}
		return nil
	}
	// A device's I/O thread must exist on both sides before the device is attached.
	if want.IOThreads > 0 {
		live, err := dumpManagedDomain(ctx, id, true)
		if err != nil {
			return errors.New("cannot read the running VM's IOThreads")
		}
		for _, thread := range ioThreadIDs(want) {
			if hasIOThread(got, thread) && hasIOThread(live, thread) {
				continue
			}
			args := []string{"iothreadadd", id, strconv.Itoa(thread)}
			if !hasIOThread(live, thread) {
				args = append(args, "--live")
			}
			if !hasIOThread(got, thread) {
				args = append(args, "--config")
			}
			addErr := changeVirsh(ctx, args...)
			got, err = dumpManagedDomain(ctx, id, false)
			if err != nil {
				return errors.New("Core cannot confirm the running VM's disk I/O thread was added; cannot read its saved settings")
			}
			live, err = dumpManagedDomain(ctx, id, true)
			if err != nil || !hasIOThread(got, thread) || !hasIOThread(live, thread) {
				return errors.Join(errors.New("Core cannot confirm the running VM's disk I/O thread was added; check the VM before retrying"), addErr, err)
			}
		}
	}
	for _, controller := range want.Devices.Controllers {
		if controller.Type == "scsi" && !hasSCSIController(got.Devices.Controllers, controllerIndex(controller)) {
			if err = op("attach-device", controller); err != nil {
				return err
			}
		}
	}
	have := map[string]managedDisk{}
	var cdrom *managedDisk
	for i, d := range got.Devices.Disks {
		if d.Device == "cdrom" {
			cdrom = &got.Devices.Disks[i]
			continue
		}
		have[d.Target.Dev] = d
	}
	wantDisks := map[string]bool{}
	for _, d := range want.Devices.Disks {
		if d.Device == "cdrom" {
			continue
		}
		wantDisks[d.Target.Dev] = true
		if _, ok := have[d.Target.Dev]; !ok {
			if edit != nil && !edit.LiveDiskRequested {
				edit.LiveDiskRequested = true
				if err = e.save(*edit); err != nil {
					return err
				}
			}
			if err = op("attach-device", d); err != nil {
				return err
			}
		}
	}
	for dev, d := range have {
		if !wantDisks[dev] {
			if err = op("detach-device", d); err != nil {
				return err
			}
		}
	}
	nics := map[string]managedNIC{}
	for _, n := range got.Devices.Interfaces {
		nics[n.MAC.Address] = n
	}
	wantNICs := map[string]bool{}
	for _, n := range want.Devices.Interfaces {
		wantNICs[n.MAC.Address] = true
		if _, ok := nics[n.MAC.Address]; !ok {
			if err = op("attach-device", n); err != nil {
				return err
			}
		}
	}
	for mac, n := range nics {
		if !wantNICs[mac] {
			n.Address = nil
			if err = op("detach-device", n); err != nil {
				return err
			}
		}
	}
	if cdrom == nil {
		return errors.New("the VM has no CD drive; stop it and edit again to add one")
	}
	// A VM that has only the install drive cannot hot-plug the second one: SATA cannot, so the
	// drivers drive is added to the persistent definition alone and appears at the next start;
	// without it the definition would never match the expected one and every live edit of such
	// a VM would fail its observation.
	if cdromDrives(got)[protocol.DriversDrive] == nil {
		if extra := cdromDrives(want)[protocol.DriversDrive]; extra != nil {
			path, err := device(*extra)
			if err != nil {
				return err
			}
			defer os.Remove(path)
			if err = changeVirsh(ctx, "attach-device", id, path, "--config"); err != nil {
				return fmt.Errorf("libvirt refused to add the driver disc drive (%w); stop the VM and save its settings", err)
			}
			if got, err = dumpManagedDomain(ctx, id, false); err != nil {
				return err
			}
		}
	}
	// The guest owns its trays while it runs: it can eject the disc the persistent definition
	// still names, and it keeps one this definition no longer does. Each side is changed only
	// where it differs, because virsh refuses an eject on a tray that is already empty.
	liveDomain, err := dumpManagedDomain(ctx, id, true)
	if err != nil {
		return errors.New("cannot read the running VM's CD drive")
	}
	persistent, live := cdromDrives(got), cdromDrives(liveDomain)
	for _, drive := range []struct {
		name, path string
	}{{protocol.InstallDrive, mediaPath}, {protocol.DriversDrive, driversPath}} {
		tray := persistent[drive.name]
		if tray == nil {
			continue
		}
		liveMedia := ""
		if held := live[drive.name]; held != nil {
			liveMedia = cdromMedia(*held)
		}
		if diskFile(*tray) == drive.path && liveMedia == drive.path {
			continue
		}
		args := []string{"change-media", id, tray.Target.Dev, "--force"}
		if liveMedia != drive.path {
			args = append(args, "--live")
		}
		if diskFile(*tray) != drive.path {
			args = append(args, "--config")
		}
		if drive.path == "" {
			args = append(args, "--eject")
		} else {
			args = append(args, drive.path, "--update")
		}
		if err = changeVirsh(ctx, args...); err != nil {
			return fmt.Errorf("libvirt refused the media change on the running VM (%w); inspect the VM on its host", err)
		}
	}
	return nil
}
