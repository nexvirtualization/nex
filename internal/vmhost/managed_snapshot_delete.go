// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

type managedSnapshotDeleteRecord struct {
	TargetSnapshotID      string                         `json:"target_snapshot_id"`
	TargetSnapshotSHA256  string                         `json:"target_snapshot_sha256"`
	TargetNativeXMLSHA256 string                         `json:"target_native_xml_sha256"`
	TargetNativeIdentity  *managedSnapshotNativeIdentity `json:"target_native_identity,omitempty"`
	CurrentSnapshotBefore string                         `json:"current_snapshot_before,omitempty"`
	WasCurrent            bool                           `json:"was_current"`
	CreatedAt             time.Time                      `json:"created_at"`
	BeforeDomain          []byte                         `json:"before_domain"`
	Before                managedSnapshotObservation     `json:"before"`
	TargetOverlays        []managedSnapshotDeleteOverlay `json:"target_overlays"`
	ParentSources         []managedSnapshotDeleteOverlay `json:"parent_sources,omitempty"`
	MediaOverlays         []managedSnapshotDeleteOverlay `json:"media_overlays,omitempty"`
	DiscardedOverlays     []managedSnapshotDeleteOverlay `json:"discarded_overlays,omitempty"`
	// RewrittenPoints are the retained points whose native metadata the delete rewrites: those
	// naming a layer it merges away, and the children of the deleted point.
	RewrittenPoints []string `json:"rewritten_points,omitempty"`
	// RewrittenNative is each rewritten point's metadata digest once the delete completed. A
	// revert of such a point binds to it instead of the digest its capture recorded.
	RewrittenNative map[string]string           `json:"rewritten_native,omitempty"`
	MetadataDeleted bool                        `json:"metadata_deleted,omitempty"`
	UnlinkedPaths   []string                    `json:"unlinked_paths,omitempty"`
	ObservedAfter   *managedSnapshotObservation `json:"observed_after,omitempty"`
	ObservedDomain  []byte                      `json:"observed_domain,omitempty"`
}

// managedSnapshotDeleteOverlay names one layer of a delete's plan. For a target overlay, Path is
// the layer the delete merges into Parent, the layer below it, and Merge says how: "active" for
// the layer the VM writes (committed and the VM left on Parent), "layer" for a layer under it
// (committed, with each of Children, the layers backed by it, pointed at Parent); "none" for a
// layer nothing is merged from, which the delete removes once nothing references it. An earlier
// Core's current-leaf delete recorded no Merge at all, which with WasCurrent means "active"; every
// plan written now says "none" explicitly, so a disk the plan skipped is never read as that.
type managedSnapshotDeleteOverlay struct {
	Target   string   `json:"target"`
	Path     string   `json:"path"`
	Parent   string   `json:"parent,omitempty"`
	Merge    string   `json:"merge,omitempty"`
	Children []string `json:"children,omitempty"`
}

func validateManagedSnapshotDeleteRequest(command protocol.Command) error {
	if command.Kind != "snapshot-delete" || command.VM == nil || command.Snapshot == nil ||
		!protocol.ValidSnapshotOperationID(command.OperationID) || command.Snapshot.ValidFor(command.Kind) != nil ||
		protocol.ValidateVMSpec(*command.VM) != nil || command.Storage != nil || command.Network != nil ||
		command.Media != nil || command.Power != nil || command.Delete != nil || command.VMMedia != nil ||
		command.DiskDetach != nil || command.DiskAttach != nil ||
		command.StorageLifecycle != nil || command.ResourceLifecycle != nil || command.CredentialRetire != nil ||
		command.ZFSProvision != nil || command.ZFSReplace != nil || command.Cluster != nil ||
		command.ManagementNetwork != nil || command.SystemDiskReplace != nil {
		return errors.New("invalid snapshot delete request")
	}
	if command.Snapshot.SnapshotID == command.OperationID || command.Snapshot.Target.VMID != command.VM.ID {
		return errors.New("snapshot delete target does not belong to this VM")
	}
	return nil
}

func managedSnapshotDeleteIntentDigest(command protocol.Command, record managedSnapshotDeleteRecord) (string, error) {
	if err := validateManagedSnapshotDeleteRequest(command); err != nil ||
		record.TargetSnapshotID != command.Snapshot.SnapshotID || record.CreatedAt.IsZero() ||
		!lowerSnapshotHash(record.TargetSnapshotSHA256) || !lowerSnapshotHash(record.TargetNativeXMLSHA256) ||
		validateSnapshotBeforeDomain(record.BeforeDomain, record.Before) != nil ||
		validateManagedSnapshotObservation(record.Before) != nil || len(record.TargetOverlays) == 0 {
		return "", errors.New("snapshot delete intent is incomplete")
	}
	if record.TargetSnapshotSHA256 != managedSnapshotDescriptorDigest(*command.Snapshot.Target) {
		return "", errors.New("snapshot delete target descriptor differs from its intent")
	}
	b, err := json.Marshal(struct {
		Command               protocol.Command               `json:"command"`
		TargetSnapshotSHA256  string                         `json:"target_snapshot_sha256"`
		TargetNativeXMLSHA256 string                         `json:"target_native_xml_sha256"`
		TargetNativeIdentity  *managedSnapshotNativeIdentity `json:"target_native_identity,omitempty"`
		CurrentSnapshotBefore string                         `json:"current_snapshot_before,omitempty"`
		WasCurrent            bool                           `json:"was_current"`
		CreatedAt             time.Time                      `json:"created_at"`
		BeforeDomain          []byte                         `json:"before_domain"`
		Before                managedSnapshotObservation     `json:"before"`
		TargetOverlays        []managedSnapshotDeleteOverlay `json:"target_overlays"`
		ParentSources         []managedSnapshotDeleteOverlay `json:"parent_sources,omitempty"`
		MediaOverlays         []managedSnapshotDeleteOverlay `json:"media_overlays,omitempty"`
		DiscardedOverlays     []managedSnapshotDeleteOverlay `json:"discarded_overlays,omitempty"`
		RewrittenPoints       []string                       `json:"rewritten_points,omitempty"`
	}{command, record.TargetSnapshotSHA256, record.TargetNativeXMLSHA256, record.TargetNativeIdentity,
		record.CurrentSnapshotBefore, record.WasCurrent, record.CreatedAt, record.BeforeDomain, record.Before,
		record.TargetOverlays, record.ParentSources, record.MediaOverlays, record.DiscardedOverlays, record.RewrittenPoints})
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(b)
	return hex.EncodeToString(digest[:]), nil
}

func validateManagedSnapshotDeleteRecord(command protocol.Command, record managedSnapshotDeleteRecord) error {
	if err := validateManagedSnapshotDeleteRequest(command); err != nil ||
		record.TargetSnapshotID != command.Snapshot.SnapshotID || record.TargetSnapshotSHA256 == "" ||
		record.TargetNativeXMLSHA256 == "" || record.CreatedAt.IsZero() ||
		record.TargetNativeIdentity != nil && record.TargetNativeIdentity.CreationTime == "" ||
		validateSnapshotBeforeDomain(record.BeforeDomain, record.Before) != nil ||
		validateManagedSnapshotObservation(record.Before) != nil || len(record.TargetOverlays) == 0 {
		return errors.New("managed snapshot delete journal is invalid")
	}
	if record.ObservedAfter != nil && validateManagedSnapshotObservation(*record.ObservedAfter) != nil {
		return errors.New("managed snapshot delete observation is invalid")
	}
	if _, err := managedSnapshotDeleteIntentDigest(command, record); err != nil {
		return err
	}
	return nil
}

func validateManagedSnapshotDeleteReservation(command protocol.Command, record managedSnapshotDeleteRecord, reservation protocol.ClusterVMRecoveryReservation) error {
	if err := reservation.Valid(); err != nil || validateManagedSnapshotDeleteRecord(command, record) != nil {
		return errors.New("snapshot delete reservation is invalid")
	}
	intent, err := managedSnapshotDeleteIntentDigest(command, record)
	if err != nil {
		return err
	}
	targetDigest, err := protocol.ClusterVMSnapshotDescriptorSHA256(*command.Snapshot.Target)
	if err != nil {
		return err
	}
	currentBytes, err := json.Marshal(command.VM)
	if err != nil {
		return err
	}
	currentDiskBytes, err := json.Marshal(command.VM.Disks)
	if err != nil {
		return err
	}
	currentSpecDigest, currentDiskDigest := sha256.Sum256(currentBytes), sha256.Sum256(currentDiskBytes)
	if reservation.Kind != "snapshot-delete" || reservation.OperationID != command.OperationID ||
		reservation.ClusterID != command.VM.ClusterID || reservation.VMID != command.VM.ID ||
		reservation.OwnerHostID != command.VM.HostID || reservation.SpecRevision != command.VM.Revision ||
		reservation.SpecSHA256 != hex.EncodeToString(currentSpecDigest[:]) ||
		reservation.DiskIdentitySHA256 != hex.EncodeToString(currentDiskDigest[:]) || reservation.IntentSHA256 != intent ||
		reservation.TargetSnapshotID != record.TargetSnapshotID || reservation.TargetSnapshotSHA256 != targetDigest ||
		reservation.ResultSpecSHA256 != "" {
		return errors.New("master snapshot delete reservation differs from the local intent")
	}
	return nil
}

// DeleteSnapshot deletes one retained point, whatever its place in the VM's chain and whether the
// VM is shut off or running. The layer the point's capture made is merged into the layer below it
// where nothing else depends on that layer, with libvirt's native block commit while the guest
// runs and qemu-img while it is shut off; the layers over it are pointed at the layer below, the
// retained points that named it are rewritten, and the point's metadata, its layer and its
// firmware copies go. Every step observes what it finds, so an interrupted delete is driven again
// to the same end whether Core, libvirt or the guest stopped.
func (e *ManagedEngine) DeleteSnapshot(
	ctx context.Context,
	command protocol.Command,
	reserve func(context.Context, protocol.Command, string) (protocol.ClusterVMRecoveryReservation, error),
	settle func(context.Context, protocol.ClusterVMRecoveryEvidence) error,
) (protocol.Result, error) {
	result := protocol.Result{OperationID: command.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	if err := validateManagedSnapshotDeleteRequest(command); err != nil || reserve == nil || settle == nil || e == nil || e.stateDir == "" {
		return result, errors.New("invalid snapshot delete operation")
	}
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		return result, err
	}
	real, err := filepath.EvalSymlinks(e.stateDir)
	if err != nil || real != e.stateDir {
		return result, errors.New("managed state must not use symlinks")
	}
	vmLock, err := managedSnapshotOperationLock(ctx, e.stateDir, command.VM.ID)
	if err != nil {
		return result, err
	}
	defer managedSnapshotUnlock(vmLock)
	defer e.releaseVMVolumes(ctx, command.VM.ID)
	inFlight.Lock()
	if inFlight.ids[command.OperationID] {
		inFlight.Unlock()
		return result, errors.New("snapshot delete operation is already running")
	}
	inFlight.ids[command.OperationID] = true
	inFlight.Unlock()
	defer func() { inFlight.Lock(); delete(inFlight.ids, command.OperationID); inFlight.Unlock() }()

	global, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return result, err
	}
	js, err := e.journals()
	if err != nil {
		unlock(global)
		return result, err
	}
	j, exists := managedSnapshotPoints(js, command.OperationID)
	if exists {
		old, _ := json.Marshal(j.Command)
		want, _ := json.Marshal(command)
		if !reflect.DeepEqual(old, want) {
			unlock(global)
			result.Error = "operation ID already belongs to different input"
			return result, nil
		}
		if j.RecoverySettled {
			unlock(global)
			return j.Result, nil
		}
	} else {
		if err := recoveryReservationRefusal(js, command); err != nil {
			unlock(global)
			result.Error = err.Error()
			return result, nil
		}
		current, currentErr := managedCurrent(js, command.VM.ID)
		if currentErr != nil || !reflect.DeepEqual(current.Command.VM, command.VM) {
			unlock(global)
			result.Error = "the VM changed since this deletion was requested; refresh and try again"
			return result, nil
		}
		now := time.Now().UTC()
		j = managedJournal{Command: command, Result: protocol.Result{OperationID: command.OperationID, Status: "pending", ObservedAt: now},
			Stage: "snapshot-delete-preflight", RecoveryStage: "preflight", SnapshotDelete: &managedSnapshotDeleteRecord{TargetSnapshotID: command.Snapshot.SnapshotID, CreatedAt: now}}
		if err := e.countDiskChange(ctx, js, command); err != nil {
			unlock(global)
			return result, err
		}
		if err := e.saveSnapshotJournal(j); err != nil {
			unlock(global)
			return result, err
		}
	}
	unlock(global)

	if j.RecoveryStage == "preflight" {
		js, err = e.journals()
		if err == nil {
			current, currentErr := managedCurrent(js, command.VM.ID)
			if currentErr != nil || !reflect.DeepEqual(current.Command.VM, command.VM) {
				err = errors.New("snapshot delete current VM definition changed")
			} else {
				record, intentErr := e.snapshotDeleteIntent(ctx, command, js, current)
				err = intentErr
				if err == nil {
					j.SnapshotDelete = &record
					j.Domain = append([]byte(nil), current.Domain...)
					j.Disks, j.DiskChains = append([]string(nil), current.Disks...), cloneDiskChains(current.DiskChains)
					j.Targets, j.MediaTarget, j.DriversTarget = append([]string(nil), current.Targets...), current.MediaTarget, current.DriversTarget
				}
			}
		}
		if err != nil {
			return e.failSnapshotPreflight(ctx, result, command.OperationID, err)
		}
		j.RecoveryStage, j.Stage = "local-intent", "snapshot-delete-local-intent"
		if err = e.saveSnapshotUnderLock(ctx, j, false); err != nil {
			return result, err
		}
	}
	if j.SnapshotDelete == nil || validateManagedSnapshotDeleteRecord(command, *j.SnapshotDelete) != nil {
		return e.snapshotAttention(ctx, j, errors.New("snapshot delete journal intent is invalid"))
	}
	if j.RecoveryStage == "completed" || j.RecoveryStage == "failed-before-effects" {
		if j.RecoveryStage == "completed" {
			if err := e.verifySnapshotDeleteCompleted(ctx, j); err != nil {
				return e.snapshotAttention(ctx, j, err)
			}
			if err := e.removeDeletedSnapshotFirmware(ctx, j); err != nil {
				return e.snapshotAttention(ctx, j, err)
			}
		}
		return e.settleSnapshotDelete(ctx, j, settle)
	}

	intent, err := managedSnapshotDeleteIntentDigest(command, *j.SnapshotDelete)
	if err != nil {
		return e.snapshotAttention(ctx, j, err)
	}
	if j.RecoveryReservation == nil {
		reservation, reserveErr := reserve(ctx, command, intent)
		if reserveErr != nil {
			return e.abortSnapshotLocalIntent(ctx, j, reserveErr)
		}
		// Master reservation succeeded: never abort/delete the journal.
		if err := validateManagedSnapshotDeleteReservation(command, *j.SnapshotDelete, reservation); err != nil {
			return e.snapshotAttention(ctx, j, err)
		}
		j.RecoveryReservation, j.RecoveryStage, j.Stage = &reservation, "reserved", "snapshot-delete-reserved"
		j.Result.Status, j.Result.Error = "pending", ""
		if err := e.saveSnapshotUnderLock(ctx, j, true); err != nil {
			return e.snapshotAttention(ctx, j, err)
		}
	} else if err := validateManagedSnapshotDeleteReservation(command, *j.SnapshotDelete, *j.RecoveryReservation); err != nil {
		return e.snapshotAttention(ctx, j, err)
	}

	var nativeCommandErr error
	metadataDeletedBefore := j.SnapshotDelete.MetadataDeleted
	if j.RecoveryStage == "reserved" {
		js, err = e.journals()
		if err != nil {
			return e.snapshotAttention(ctx, j, err)
		}
		if err = e.verifySnapshotDeleteBefore(ctx, js, j); err != nil {
			return e.snapshotAttention(ctx, j, err)
		}
		if command.Snapshot.Target.Origin == protocol.SnapshotOriginBackup {
			if err = e.accountBackupMerge(ctx, j, vmLock); err != nil {
				return e.snapshotAttention(ctx, j, err)
			}
		}
		j.RecoveryStage, j.Stage = "native", "snapshot-delete-native"
		j.Result.Status, j.Result.Error = "pending", ""
		if err = e.saveSnapshotUnderLock(ctx, j, true); err != nil {
			return result, err
		}
		nativeCommandErr = e.runNativeSnapshotDelete(ctx, command, j.SnapshotDelete)
	} else if j.RecoveryStage == "native" {
		nativeCommandErr = e.runNativeSnapshotDelete(ctx, command, j.SnapshotDelete)
	}
	// Checkpoint MetadataDeleted under lock before unlink so a crash mid-finish
	// resumes past metadata delete without re-running consolidation.
	if nativeCommandErr == nil && !metadataDeletedBefore && j.SnapshotDelete.MetadataDeleted && j.RecoveryStage == "native" {
		if err = e.saveSnapshotUnderLock(ctx, j, true); err != nil {
			return result, err
		}
	}
	if err := e.finishNativeSnapshotDelete(ctx, command, &j); err != nil {
		cause := errors.Join(nativeCommandErr, err)
		if !j.SnapshotDelete.MetadataDeleted && len(j.SnapshotDelete.UnlinkedPaths) == 0 && !snapshotDeletePlansEffects(j.SnapshotDelete) && !errors.Is(cause, ErrOwnershipUnconfirmed) {
			if failed, failErr := e.failSnapshotDeleteBeforeEffects(ctx, j, settle, cause); failErr == nil {
				return failed, nil
			} else if !errors.Is(failErr, errSnapshotDeleteEffectsPresent) {
				return failed, failErr
			}
		}
		return e.snapshotAttention(ctx, j, cause)
	}
	j.RecoveryStage, j.RecoveryOutcome, j.Stage = "completed", "completed", "snapshot-delete-completed"
	j.Result.Status, j.Result.Error = "pending", ""
	if err = e.saveSnapshotUnderLock(ctx, j, true); err != nil {
		return result, err
	}
	if err = e.removeDeletedSnapshotFirmware(ctx, j); err != nil {
		return e.snapshotAttention(ctx, j, err)
	}
	return e.settleSnapshotDelete(ctx, j, settle)
}

func (e *ManagedEngine) snapshotDeleteIntent(ctx context.Context, command protocol.Command, js []managedJournal, current managedJournal) (managedSnapshotDeleteRecord, error) {
	power, err := snapshotDeletePower(ctx, command.VM.ID)
	if err != nil {
		return managedSnapshotDeleteRecord{}, err
	}
	observed, domain, raw, err := e.observeManagedSnapshot(ctx, js, current, power == "running")
	if err != nil {
		return managedSnapshotDeleteRecord{}, err
	}
	nativeName := managedSnapshotNativeName(command.Snapshot.SnapshotID)
	snapshot, nativeRaw, err := readManagedNativeSnapshotXML(ctx, command.VM.ID, nativeName)
	if err != nil {
		return managedSnapshotDeleteRecord{}, err
	}
	nativeDigest := sha256.Sum256(nativeRaw)
	currentName, err := snapshotRevertCurrentName(ctx, command.VM.ID)
	if err != nil {
		return managedSnapshotDeleteRecord{}, err
	}
	others, err := readNativeSnapshotPoints(ctx, command.VM.ID, nativeName)
	if err != nil {
		return managedSnapshotDeleteRecord{}, err
	}
	wasCurrent := currentName == nativeName
	record, err := snapshotDeleteLayers(ctx, js, current, observed, domain, snapshot, wasCurrent, others)
	if err != nil {
		return managedSnapshotDeleteRecord{}, err
	}
	left, err := revertLayersLeft(ctx, js, command.VM.ID)
	if err != nil {
		return managedSnapshotDeleteRecord{}, err
	}
	record.DiscardedOverlays = append(record.DiscardedOverlays, left...)
	if record.RewrittenPoints, err = snapshotDeleteRewrites(record, snapshot, others); err != nil {
		return managedSnapshotDeleteRecord{}, err
	}
	if len(record.RewrittenPoints) > 0 && currentName != "" && !wasCurrent && !strings.HasPrefix(currentName, "nex-") {
		return managedSnapshotDeleteRecord{}, errors.New("the VM's current snapshot point " + currentName + " is one Nex did not make; the delete would have to restore it after rewriting points")
	}
	record.TargetSnapshotID, record.TargetSnapshotSHA256 = command.Snapshot.SnapshotID, managedSnapshotDescriptorDigest(*command.Snapshot.Target)
	record.TargetNativeXMLSHA256 = hex.EncodeToString(nativeDigest[:])
	record.TargetNativeIdentity = &managedSnapshotNativeIdentity{
		Description: snapshot.Description, CreationTime: snapshot.CreationTime, ParentName: snapshot.Parent.Name,
	}
	record.CurrentSnapshotBefore, record.WasCurrent, record.CreatedAt = currentName, wasCurrent, time.Now().UTC()
	record.BeforeDomain, record.Before = append([]byte(nil), raw...), observed
	if _, err := managedSnapshotDeleteIntentDigest(command, record); err != nil {
		return managedSnapshotDeleteRecord{}, err
	}
	return record, nil
}

// revertLayersLeft lists the layers Core-driven reverts left on storage. A layer can outlive
// its use while a point still needs it. The delete removes each with its discarded overlays
// once nothing references it.
func revertLayersLeft(ctx context.Context, js []managedJournal, vmID string) ([]managedSnapshotDeleteOverlay, error) {
	var left []managedSnapshotDeleteOverlay
	for _, tip := range coreRevertTips(js, vmID, "") {
		exists, err := snapshotLayerExists(ctx, tip.Path)
		if err != nil {
			return nil, err
		}
		if exists {
			left = append(left, tip)
		}
	}
	return left, nil
}

// snapshotDeleteLayers plans what deleting the point does to each disk (see
// managedSnapshotDeleteOverlay), the media overlays to restore when the VM goes back to the
// parents of its merged layers, and the discarded overlays: layers a revert on shared LVM left
// named in the point's metadata, which hold only thrown-away writes and are removed without a
// commit once nothing references them. others are the VM's other points.
func snapshotDeleteLayers(ctx context.Context, js []managedJournal, current managedJournal, observed managedSnapshotObservation, domain managedDomain, snapshot managedNativeSnapshotXML, wasCurrent bool, others []nativeSnapshotPoint) (managedSnapshotDeleteRecord, error) {
	record := managedSnapshotDeleteRecord{
		TargetOverlays: make([]managedSnapshotDeleteOverlay, 0, len(observed.Disks)),
		ParentSources:  make([]managedSnapshotDeleteOverlay, 0, len(observed.Disks)),
		MediaOverlays:  make([]managedSnapshotDeleteOverlay, 0),
	}
	if current.Command.VM == nil {
		return managedSnapshotDeleteRecord{}, errors.New("selected snapshot names an unmanaged writable disk")
	}
	domainByTarget := make(map[string]managedDisk, len(domain.Devices.Disks))
	for _, disk := range domain.Devices.Disks {
		domainByTarget[disk.Target.Dev] = disk
	}
	retained := snapshotRetainedDiskPaths(js, current.Command.VM.ID)
	var saved managedDomain
	if len(retained) > 0 && xml.Unmarshal([]byte(snapshot.savedDefinition()), &saved) != nil {
		return managedSnapshotDeleteRecord{}, errors.New("selected snapshot saved definition cannot be read")
	}
	for _, disk := range snapshot.Disks {
		if disk.Snapshot != "external" || disk.Source.File == "" {
			continue
		}
		index := snapshotTargetIndex(observed, disk.Name)
		if index >= 0 {
			overlay, discarded, err := planSnapshotDeleteDisk(ctx, js, current.Command.VM.ID, observed.Disks[index], snapshot, wasCurrent, others, disk.Name, disk.Source.File)
			if err != nil {
				return managedSnapshotDeleteRecord{}, err
			}
			if overlay.Merge == "active" {
				record.ParentSources = append(record.ParentSources, managedSnapshotDeleteOverlay{Target: disk.Name, Path: overlay.Parent})
			}
			record.TargetOverlays = append(record.TargetOverlays, overlay)
			record.DiscardedOverlays = append(record.DiscardedOverlays, discarded...)
			continue
		}
		// A later revert can detach a disk that this point captured. Its
		// retained chain must not be merged or removed with the point.
		detached := false
		for _, savedDisk := range saved.Devices.Disks {
			if savedDisk.Target.Dev != disk.Name || savedDisk.Device == "cdrom" || savedDisk.Readonly != nil || !retained[diskFile(savedDisk)] {
				continue
			}
			parent, err := snapshotLayerBelow(ctx, nil, disk.Source.File)
			if err != nil {
				return managedSnapshotDeleteRecord{}, err
			}
			if parent != "" && parent != diskFile(savedDisk) {
				return managedSnapshotDeleteRecord{}, errors.New("detached snapshot disk no longer backs its captured disk")
			}
			record.TargetOverlays = append(record.TargetOverlays, managedSnapshotDeleteOverlay{Target: disk.Name, Path: disk.Source.File, Parent: parent, Merge: snapshotMergeNone})
			detached = true
			break
		}
		if detached {
			continue
		}
		live, ok := domainByTarget[disk.Name]
		if !ok {
			return managedSnapshotDeleteRecord{}, errors.New("selected snapshot names an unmanaged writable disk")
		}
		iso, err := snapshotDeleteMediaOverlayParent(ctx, js, *current.Command.VM, live, disk.Source.File)
		if err != nil {
			return managedSnapshotDeleteRecord{}, err
		}
		if wasCurrent && (live.Source == nil || live.Source.File != disk.Source.File) {
			return managedSnapshotDeleteRecord{}, errors.New("current snapshot disk head differs from native metadata")
		}
		record.MediaOverlays = append(record.MediaOverlays, managedSnapshotDeleteOverlay{Target: disk.Name, Path: disk.Source.File, Parent: iso})
	}
	if len(record.TargetOverlays) == 0 {
		return managedSnapshotDeleteRecord{}, errors.New("selected snapshot has no external disk overlays")
	}
	if len(record.ParentSources) > 0 && len(record.MediaOverlays) > 0 && observed.DomainState == "running" {
		return managedSnapshotDeleteRecord{}, errors.New("the running VM still uses a media overlay of this point; shut the VM down to delete it")
	}
	return record, nil
}

// planSnapshotDeleteDisk decides what the delete does to one writable disk. x is the layer the
// point's capture made, whose content is what the guest wrote after the point and so what the point
// ends: merging x into the layer below it, below, drops the boundary the point marks. That is safe
// only while below serves nothing but x: another layer over it, or a VM running on it, would see
// its content change. The merge is then not done, which costs only the space: the point is still
// gone and every layer stays for the points that need it.
//   - x is the VM's head: an "active" merge, the VM then runs on below.
//   - The point is current and the VM runs on a layer Core put over the point's saved disk (a
//     revert's new layer): that layer is merged into below, "active", and x, which holds writes the
//     revert threw away, is discarded.
//   - x lies under the VM's head: a "layer" merge.
//   - x lies in the chain of another point, off the VM's head: an offline "layer" merge.
//   - Nothing reaches x: nothing to merge; x is removed once nothing references it.
func planSnapshotDeleteDisk(ctx context.Context, js []managedJournal, vmID string, disk managedSnapshotDiskObservation, snapshot managedNativeSnapshotXML, wasCurrent bool, others []nativeSnapshotPoint, target, x string) (managedSnapshotDeleteOverlay, []managedSnapshotDeleteOverlay, error) {
	layers, head := disk.Layers, disk.Source
	overlay := managedSnapshotDeleteOverlay{Target: target, Path: x}
	exists, err := snapshotLayerExists(ctx, x)
	if err != nil {
		return overlay, nil, err
	}
	if exists {
		if overlay.Parent, err = snapshotLayerBelow(ctx, layers, x); err != nil {
			return overlay, nil, err
		}
	}
	var discarded []managedSnapshotDeleteOverlay
	if wasCurrent && head != x {
		var below string
		if len(layers) > 1 {
			below = layers[1]
		}
		if !coreRevertTip(snapshot, js, vmID, target, x, head, below) {
			return overlay, nil, errors.New("current snapshot disk head differs from native metadata")
		}
		discarded = []managedSnapshotDeleteOverlay{{Target: target, Path: x}}
	}
	roots, err := snapshotImageRoots(ctx, others, target)
	if err != nil {
		return overlay, nil, err
	}
	retained := snapshotRetainedDiskPaths(js, vmID)
	for path := range retained {
		roots = append(roots, path)
	}
	graph, err := newSnapshotLayerGraph(ctx, append([]string{head}, roots...))
	if err != nil {
		return overlay, nil, err
	}
	only := func(below, top string) bool {
		return below != "" && slices.Equal(graph.dependents(below), []string{top})
	}
	switch {
	case retained[x] || retained[overlay.Parent] || retained[head]:
		// A detached disk is an independently retained consumer. Do not
		// commit into, empty, or rebase away any layer of its recorded chain.
	case snapshotRootsName(others, target, x):
		// Another point keeps x as its own layer or as a layer a revert put over it.
	case x == head:
		if only(overlay.Parent, x) && len(graph.dependents(x)) == 0 {
			overlay.Merge = "active"
		}
	case len(discarded) > 0:
		if only(layers[1], head) {
			overlay.Path, overlay.Parent, overlay.Merge = head, layers[1], "active"
		}
	case slices.Contains(layers, x):
		if only(overlay.Parent, x) {
			overlay.Merge, overlay.Children = "layer", graph.dependents(x)
		}
	case graph.reaches(x):
		if only(overlay.Parent, x) && overlay.Parent != head && !slices.Contains(layers, overlay.Parent) {
			overlay.Merge, overlay.Children = "layer", graph.dependents(x)
		}
	}
	if overlay.Merge == "" {
		overlay.Merge, discarded = snapshotMergeNone, nil
	}
	return overlay, discarded, nil
}

// snapshotLayerBelow is the layer below x: in chain when x is part of it, else read from x.
func snapshotLayerBelow(ctx context.Context, chain []string, x string) (string, error) {
	if i := slices.Index(chain, x); i >= 0 {
		if i+1 < len(chain) {
			return chain[i+1], nil
		}
		return "", nil
	}
	own, err := observeManagedDiskChain(ctx, x)
	if err != nil || len(own) < 2 {
		return "", err
	}
	return own[1], nil
}

// snapshotRootsName reports whether another point names layer x as its own capture layer or as
// a layer a revert put over it, which no merge can rewrite.
func snapshotRootsName(points []nativeSnapshotPoint, target, x string) bool {
	for _, point := range points {
		for _, disk := range slices.Concat(point.XML.Disks, point.XML.RevertDisks) {
			if disk.Name == target && disk.Source.File == x {
				return true
			}
		}
	}
	return false
}

// snapshotDeleteRewrites lists the retained points the delete rewrites: those naming a merged
// layer and the children of the deleted point. A point libvirt holds under a name Core did not
// give it cannot be named back from its ID, so a delete that must rewrite one is refused here,
// before any effect, instead of failing after the merge began.
func snapshotDeleteRewrites(record managedSnapshotDeleteRecord, snapshot managedNativeSnapshotXML, others []nativeSnapshotPoint) ([]string, error) {
	var ids []string
	for _, point := range others {
		if _, changed := rewriteRetainedPoint(point.Raw, record, snapshot.Name, snapshot.Parent.Name); changed {
			id, ok := strings.CutPrefix(point.Name, "nex-")
			if !ok {
				return nil, errors.New("the VM has a snapshot point " + point.Name + " that Nex did not make and the delete would have to rewrite; remove it with libvirt first")
			}
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// rewriteRetainedPoint gives a retained point the metadata it has once the point named deleted,
// whose own parent was parent, is gone: the merged layers replaced by the layers below them in its
// saved definitions, and parent as its own when deleted was its parent.
func rewriteRetainedPoint(raw []byte, record managedSnapshotDeleteRecord, deleted, parent string) ([]byte, bool) {
	text, changed := string(raw), false
	for _, overlay := range record.TargetOverlays {
		if overlay.Merge == "layer" {
			var rewritten bool
			if text, rewritten = rewriteDefinitionLayer(text, overlay.Path, overlay.Parent); rewritten {
				changed = true
			}
		}
	}
	var reparented bool
	if text, reparented = rewriteSnapshotParent(text, deleted, parent); reparented {
		changed = true
	}
	return []byte(text), changed
}

// coreRevertTip proves a head Core put over the point's saved disk. File tips additionally
// require the completed revert journal: an arbitrary sibling file must never be consolidated.
func coreRevertTip(snapshot managedNativeSnapshotXML, js []managedJournal, vmID, target, recorded, head, parent string) bool {
	if parent == "" {
		return false
	}
	_, recordedName, recordedOK := lvmVolumeOf(recorded)
	_, headName, headOK := lvmVolumeOf(head)
	if recordedOK || headOK {
		if !recordedOK || !headOK || lvmVolumeVM(recordedName) != vmID || lvmVolumeVM(headName) != vmID {
			return false
		}
	} else if !slices.ContainsFunc(coreRevertTips(js, vmID, snapshot.Name), func(tip managedSnapshotDeleteOverlay) bool {
		return tip.Target == target && tip.Path == head
	}) {
		return false
	}
	var saved managedDomain
	if xml.Unmarshal([]byte(snapshot.savedDefinition()), &saved) != nil || saved.UUID != vmID {
		return false
	}
	for _, disk := range saved.Devices.Disks {
		if disk.Target.Dev == target {
			return diskFile(disk) == parent
		}
	}
	return false
}

func snapshotDeleteMediaOverlayParent(ctx context.Context, js []managedJournal, spec protocol.VMCreateSpec, live managedDisk, overlay string) (string, error) {
	if live.Device != "cdrom" || live.Readonly == nil || live.Alias == nil {
		return "", errors.New("selected snapshot names an unmanaged writable disk")
	}
	mediaID := ""
	switch live.Alias.Name {
	case cdromInstallAlias:
		mediaID = spec.MediaID
	case cdromDriversAlias:
		mediaID = spec.DriversMediaID
	default:
		return "", errors.New("selected snapshot names an unmanaged writable disk")
	}
	if mediaID == "" {
		return "", errors.New("selected snapshot names an unmanaged writable disk")
	}
	_, iso, root, err := resolveMediaPath(ctx, js, mediaID)
	if err != nil {
		return "", errors.New("selected snapshot media overlay cannot be verified")
	}
	if verifyISOFile(ctx, root, iso) != nil {
		return "", errors.New("selected snapshot media overlay cannot be verified")
	}
	probe := live
	if probe.Source == nil || probe.Source.File != overlay {
		probe.Source = &sourceXML{File: overlay}
	}
	if probe.Driver.Type == "" {
		probe.Driver.Type = "qcow2"
	}
	expected := probe
	expected.Source = &sourceXML{File: iso}
	expected.Driver.Type = "raw"
	if err := verifyRevertMediaOverlay(ctx, js, spec, expected, probe); err != nil {
		return "", err
	}
	return iso, nil
}

// snapshotDeletePower is the power state a delete can run in: "running" or "shut off".
func snapshotDeletePower(ctx context.Context, vmID string) (string, error) {
	state, err := managedSnapshotProbe(ctx, "domstate", vmID)
	if err != nil {
		return "", err
	}
	if power := strings.TrimSpace(string(state)); power == "running" || power == "shut off" {
		return power, nil
	}
	return "", errors.New("VM must be running or shut off for a snapshot delete")
}

// snapshotObservationLayoutMatches compares two observations of the VM's definition and disks,
// whether or not the guest was running at both: the guest may stop or be stopped while a delete
// is reserved, which changes none of what the delete is bound to.
func snapshotObservationLayoutMatches(left, right managedSnapshotObservation) (bool, error) {
	left.DomainState = right.DomainState
	return snapshotObservationDigestsMatch(left, right)
}

func (e *ManagedEngine) verifySnapshotDeleteBefore(ctx context.Context, js []managedJournal, j managedJournal) error {
	record := j.SnapshotDelete
	if record == nil || j.Command.VM == nil {
		return errors.New("snapshot delete before-state is unavailable")
	}
	current, err := managedCurrent(js, j.Command.VM.ID)
	if err != nil || current.Command.VM == nil || !reflect.DeepEqual(current.Command.VM, j.Command.VM) {
		return errors.New("current VM definition changed after snapshot delete reservation")
	}
	power, err := snapshotDeletePower(ctx, j.Command.VM.ID)
	if err != nil {
		return err
	}
	observed, _, raw, err := e.observeManagedSnapshot(ctx, js, current, power == "running")
	match, digestErr := snapshotObservationLayoutMatches(observed, record.Before)
	if err != nil || digestErr != nil || !match {
		return errors.New("current VM disk state changed after snapshot delete reservation")
	}
	if err := validateManagedDefinition(raw, record.BeforeDomain, j.Command.VM.USBDevices); err != nil {
		return errors.New("current VM definition changed after snapshot delete reservation")
	}
	name, err := snapshotRevertCurrentName(ctx, j.Command.VM.ID)
	if err != nil || name != record.CurrentSnapshotBefore {
		return errors.New("current native snapshot changed after snapshot delete reservation")
	}
	digest, err := snapshotRevertNativeXMLDigest(ctx, j.Command.VM.ID, managedSnapshotNativeName(j.Command.Snapshot.SnapshotID))
	if err != nil || digest != record.TargetNativeXMLSHA256 {
		return errors.New("selected native snapshot metadata changed after reservation")
	}
	return nil
}

// runNativeSnapshotDelete carries out the delete's native steps in the order that lets each be
// observed: the merges, the retained points' metadata, then the point's own metadata, whose
// absence therefore proves every step before it. An interrupted run is driven again from the top
// and each step finds what it already did.
func (e *ManagedEngine) runNativeSnapshotDelete(ctx context.Context, command protocol.Command, record *managedSnapshotDeleteRecord) error {
	if record == nil {
		return errors.New("snapshot delete intent is unavailable")
	}
	// A re-drive enters here after the earlier drive's deferred release deactivated a stopped
	// VM's shared LVM volumes, and qemu-img cannot open the chain without them: neither for the
	// merges nor, once the metadata is gone, for the layer cleanup that follows.
	if state, stateErr := ManagedVMState(ctx, command.VM.ID); stateErr == nil && state != "running" {
		if err := e.activateStoppedVM(ctx, command.VM.ID); err != nil {
			return err
		}
	}
	if record.MetadataDeleted {
		return nil
	}
	nativeName := managedSnapshotNativeName(command.Snapshot.SnapshotID)
	absent, err := managedSnapshotAbsent(ctx, command.VM.ID, nativeName)
	if err != nil {
		return err
	}
	if !absent {
		if err := mergeSnapshotDeleteLayers(ctx, command.VM.ID, record); err != nil {
			return err
		}
		if err := rewriteRetainedSnapshotPoints(ctx, e.stateDir, command.VM.ID, record); err != nil {
			return err
		}
		if _, err := managedVirsh(ctx, "snapshot-delete", command.VM.ID, nativeName, "--metadata"); err != nil {
			return err
		}
	}
	record.MetadataDeleted = true
	return nil
}

func restoreSnapshotDeleteMediaOverlays(ctx context.Context, vmID string, overlays []managedSnapshotDeleteOverlay) error {
	if len(overlays) == 0 {
		return nil
	}
	raw, err := managedVirsh(ctx, "dumpxml", vmID, "--inactive")
	if err != nil {
		return errors.New("persistent VM definition is unavailable after media overlay restore")
	}
	var domain managedDomain
	if xml.Unmarshal(raw, &domain) != nil || domain.UUID != vmID {
		return errors.New("persistent VM definition is invalid after media overlay restore")
	}
	byTarget := make(map[string]string, len(domain.Devices.Disks))
	for _, disk := range domain.Devices.Disks {
		if disk.Device != "cdrom" || disk.Source == nil {
			continue
		}
		byTarget[disk.Target.Dev] = disk.Source.File
	}
	for _, overlay := range overlays {
		if overlay.Target == "" || overlay.Parent == "" {
			return errors.New("current leaf snapshot media overlay cannot be restored")
		}
		if byTarget[overlay.Target] == overlay.Parent {
			continue
		}
		if _, err := managedVirsh(ctx, "change-media", vmID, overlay.Target, "--force", "--config", overlay.Parent, "--update"); err != nil {
			return errors.New("current leaf snapshot media overlay cannot be restored")
		}
	}
	raw, err = managedVirsh(ctx, "dumpxml", vmID, "--inactive")
	if err != nil {
		return errors.New("persistent VM definition is unavailable after media overlay restore")
	}
	if xml.Unmarshal(raw, &domain) != nil || domain.UUID != vmID {
		return errors.New("persistent VM definition is invalid after media overlay restore")
	}
	byTarget = make(map[string]string, len(domain.Devices.Disks))
	for _, disk := range domain.Devices.Disks {
		if disk.Device != "cdrom" || disk.Source == nil {
			continue
		}
		byTarget[disk.Target.Dev] = disk.Source.File
	}
	for _, overlay := range overlays {
		if byTarget[overlay.Target] != overlay.Parent {
			return errors.New("inactive media sources did not settle on the captured ISO")
		}
	}
	return nil
}

func ensureInactiveSourcesAreParents(ctx context.Context, vmID string, parents []managedSnapshotDeleteOverlay) error {
	raw, err := managedVirsh(ctx, "dumpxml", vmID, "--inactive")
	if err != nil {
		return errors.New("persistent VM definition is unavailable after snapshot consolidation")
	}
	var domain managedDomain
	if xml.Unmarshal(raw, &domain) != nil || domain.UUID != vmID {
		return errors.New("persistent VM definition is invalid after snapshot consolidation")
	}
	byTarget := make(map[string]string, len(domain.Devices.Disks))
	for _, disk := range domain.Devices.Disks {
		if disk.Readonly != nil || disk.Device == "cdrom" || disk.Source == nil {
			continue
		}
		byTarget[disk.Target.Dev] = diskFile(disk)
	}
	for _, parent := range parents {
		if byTarget[parent.Target] != parent.Path {
			return errors.New("inactive domain sources did not settle on the consolidated parents")
		}
	}
	return nil
}

func (e *ManagedEngine) finishNativeSnapshotDelete(ctx context.Context, command protocol.Command, j *managedJournal) error {
	record := j.SnapshotDelete
	if record == nil {
		return errors.New("snapshot delete intent is unavailable")
	}
	nativeName := managedSnapshotNativeName(command.Snapshot.SnapshotID)
	absent, err := managedSnapshotAbsent(ctx, command.VM.ID, nativeName)
	if err != nil || !absent {
		return errors.New("native snapshot metadata remains after delete")
	}
	record.MetadataDeleted = true
	if err := e.unlinkUnreferencedSnapshotOverlays(ctx, command.VM.ID, record); err != nil {
		return err
	}
	if snapshotDeleteMergesLayers(record) {
		if err := e.publishSnapshotDeleteProjection(ctx, *j); err != nil {
			return err
		}
	}
	js, err := e.journals()
	if err != nil {
		return err
	}
	current, err := managedCurrent(js, command.VM.ID)
	if err != nil {
		return err
	}
	power, err := snapshotDeletePower(ctx, command.VM.ID)
	if err != nil {
		return err
	}
	observation, _, raw, err := e.observeManagedSnapshot(ctx, js, current, power == "running")
	if err != nil {
		return err
	}
	record.RewrittenNative = map[string]string{}
	for _, id := range record.RewrittenPoints {
		if record.RewrittenNative[id], err = snapshotRevertNativeXMLDigest(ctx, command.VM.ID, managedSnapshotNativeName(id)); err != nil {
			return err
		}
	}
	record.ObservedAfter, record.ObservedDomain = &observation, append([]byte(nil), raw...)
	j.Disks, j.DiskChains = snapshotObservationProjection(observation)
	j.Domain = append([]byte(nil), raw...)
	return nil
}

// snapshotDeleteMergesLayers reports whether the delete changed the VM's disk chains.
func snapshotDeleteMergesLayers(record *managedSnapshotDeleteRecord) bool {
	return slices.ContainsFunc(record.TargetOverlays, func(overlay managedSnapshotDeleteOverlay) bool {
		return snapshotDeleteMergeKind(record, overlay) != ""
	})
}

// publishSnapshotDeleteProjection records on the VM's current journal the heads and chains the
// merges left, read from the persistent definition and the images, once each merged layer is
// proven out of its chain.
func (e *ManagedEngine) publishSnapshotDeleteProjection(ctx context.Context, j managedJournal) error {
	if j.Command.VM == nil || j.SnapshotDelete == nil {
		return errors.New("completed snapshot delete has no disk projection")
	}
	record := j.SnapshotDelete
	global, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(global)
	js, err := e.journals()
	if err != nil {
		return err
	}
	if err = recoveryReservationRefusal(js, j.Command); err != nil {
		return err
	}
	cur, err := managedCurrent(js, j.Command.VM.ID)
	if err != nil || !reflect.DeepEqual(cur.Command.VM, j.Command.VM) {
		return errors.New("managed VM current definition changed during snapshot delete")
	}
	if len(cur.Targets) != len(cur.Disks) {
		return errors.New("current VM disk set differs from its targets")
	}
	disks := make([]string, len(cur.Targets))
	chains := make([][]string, len(cur.Targets))
	for i, target := range cur.Targets {
		head, err := diskHead(ctx, j.Command.VM.ID, target, true)
		if err != nil {
			return err
		}
		chain, err := observeManagedDiskChain(ctx, head)
		if err != nil {
			return err
		}
		for _, overlay := range record.TargetOverlays {
			kind := snapshotDeleteMergeKind(record, overlay)
			if overlay.Target == target && kind != "" && (slices.Contains(chain, overlay.Path) || kind == "active" && head != overlay.Parent) {
				return errors.New("snapshot layer " + overlay.Path + " is still part of the VM's disk " + target)
			}
		}
		disks[i], chains[i] = head, chain
	}
	raw, err := managedVirsh(ctx, "dumpxml", j.Command.VM.ID, "--inactive")
	if err != nil {
		return errors.New("persistent VM definition is unavailable after snapshot delete")
	}
	cur.Disks, cur.DiskChains, cur.Domain = disks, chains, append([]byte(nil), raw...)
	return e.save(cur)
}

func (e *ManagedEngine) unlinkUnreferencedSnapshotOverlays(ctx context.Context, vmID string, record *managedSnapshotDeleteRecord) error {
	js, err := e.journals()
	if err != nil {
		return err
	}
	referenced, err := collectManagedSnapshotReferences(ctx, js, vmID)
	if err != nil {
		return err
	}
	unlinked := append([]string(nil), record.UnlinkedPaths...)
	candidates := slices.Concat(record.TargetOverlays, record.MediaOverlays, record.DiscardedOverlays)
	for _, overlay := range candidates {
		if slices.Contains(unlinked, overlay.Path) {
			continue
		}
		if referenced[overlay.Path] {
			continue
		}
		if _, _, volume := lvmVolumeOf(overlay.Path); volume {
			if err := lvmRemoveVolume(ctx, overlay.Path); err != nil {
				return err
			}
			unlinked = append(unlinked, overlay.Path)
			continue
		}
		info, err := os.Lstat(overlay.Path)
		if errors.Is(err, os.ErrNotExist) {
			unlinked = append(unlinked, overlay.Path)
			continue
		}
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !info.Mode().IsRegular() || !ok || st.Nlink != 1 {
			return errors.New("snapshot overlay is not an exact single-link unreferenced file")
		}
		real, err := filepath.EvalSymlinks(overlay.Path)
		if err != nil || real != overlay.Path {
			return errors.New("snapshot overlay path is not a regular unmanaged file")
		}
		if err := os.Remove(overlay.Path); err != nil {
			return err
		}
		unlinked = append(unlinked, overlay.Path)
	}
	record.UnlinkedPaths = unlinked
	return nil
}

// snapshotRetainedDiskPaths includes detached disks until an explicit release.
// Completed snapshot work owns its retained data even before settlement ACK.
func snapshotRetainedDiskPaths(js []managedJournal, vmID string) map[string]bool {
	paths := map[string]bool{}
	released := releasedRetainedResources(js, vmID)
	for _, j := range js {
		if j.Command.VM == nil || j.Command.VM.ID != vmID ||
			j.Result.Status != "succeeded" && !(j.RecoveryStage == "completed" && j.RecoveryOutcome == "completed") {
			continue
		}
		for _, path := range j.Retained {
			if !released[managedRetainedReleaseResource{Producer: j.Command.OperationID, Path: path}] {
				paths[path] = true
			}
		}
	}
	return paths
}

// collectManagedSnapshotReferences includes retained detached disk chains as
// well as executable definitions and native points.
func collectManagedSnapshotReferences(ctx context.Context, js []managedJournal, vmID string) (map[string]bool, error) {
	referenced := map[string]bool{}
	keep := func(file snapshotPointFile) error {
		referenced[file.Path] = true
		if file.Media {
			return nil
		}
		if file.Revert {
			// A revert's layer may be gone with nothing left using it: then it holds nothing.
			if exists, err := snapshotLayerExists(ctx, file.Path); err != nil || !exists {
				return err
			}
		}
		chain, err := observeManagedDiskChain(ctx, file.Path)
		if err != nil {
			return err
		}
		for _, path := range chain {
			referenced[path] = true
		}
		return nil
	}
	for path := range snapshotRetainedDiskPaths(js, vmID) {
		if err := keep(snapshotPointFile{Path: path}); err != nil {
			return nil, err
		}
	}
	for _, args := range [][]string{{"dumpxml", vmID, "--inactive"}, {"dumpxml", vmID}} {
		raw, err := managedSnapshotProbe(ctx, args...)
		if err != nil {
			if len(args) == 2 {
				continue
			}
			return nil, err
		}
		var domain managedDomain
		if xml.Unmarshal(raw, &domain) != nil {
			return nil, errors.New("domain XML reference scan failed")
		}
		for _, disk := range domain.Devices.Disks {
			if source := diskFile(disk); source != "" {
				if err := keep(snapshotPointFile{Path: source, Media: disk.Device == "cdrom" || disk.Readonly != nil}); err != nil {
					return nil, err
				}
			}
		}
	}
	points, err := readNativeSnapshotPoints(ctx, vmID, "")
	if err != nil {
		return nil, err
	}
	for _, point := range points {
		files, err := snapshotPointFiles(point.XML)
		if err != nil {
			return nil, errors.New("domain XML reference scan failed")
		}
		for _, file := range files {
			if err := keep(file); err != nil {
				return nil, err
			}
		}
	}
	return referenced, nil
}

func (e *ManagedEngine) verifySnapshotDeleteCompleted(ctx context.Context, j managedJournal) error {
	if j.SnapshotDelete == nil || j.SnapshotDelete.ObservedAfter == nil || !j.SnapshotDelete.MetadataDeleted {
		return errors.New("completed snapshot delete lacks native observation")
	}
	absent, err := managedSnapshotAbsent(ctx, j.Command.VM.ID, managedSnapshotNativeName(j.Command.Snapshot.SnapshotID))
	if err != nil || !absent {
		return errors.New("deleted snapshot metadata is still present")
	}
	js, err := e.journals()
	if err != nil {
		return err
	}
	current, err := managedCurrent(js, j.Command.VM.ID)
	if err != nil {
		return err
	}
	power, err := snapshotDeletePower(ctx, j.Command.VM.ID)
	if err != nil {
		return err
	}
	observed, _, raw, err := e.observeManagedSnapshot(ctx, js, current, power == "running")
	match, digestErr := snapshotObservationLayoutMatches(observed, *j.SnapshotDelete.ObservedAfter)
	if err != nil || digestErr != nil || !match || !reflect.DeepEqual(raw, j.SnapshotDelete.ObservedDomain) {
		return errors.New("completed snapshot delete observation changed")
	}
	for id, want := range j.SnapshotDelete.RewrittenNative {
		if digest, err := snapshotRevertNativeXMLDigest(ctx, j.Command.VM.ID, managedSnapshotNativeName(id)); err != nil || digest != want {
			return errors.New("a retained snapshot point changed after the delete rewrote it")
		}
	}
	return nil
}

// removeDeletedSnapshotFirmware removes the firmware copies the capture of the deleted point
// made, once the delete completed and again on each replay until it settles.
func (e *ManagedEngine) removeDeletedSnapshotFirmware(ctx context.Context, j managedJournal) error {
	js, err := e.journals()
	if err != nil {
		return err
	}
	capture, ok := managedSnapshotPoints(js, j.SnapshotDelete.TargetSnapshotID)
	if !ok || capture.Snapshot == nil {
		return nil
	}
	return removeSnapshotPointFirmware(ctx, capture.Snapshot.Firmware)
}

// removeSnapshotPointFirmware removes a point's firmware copies. Each is named for the point's
// capture alone: a revert to the point swaps in a copy of its own, and a later capture makes its
// own, so no other point and never the VM's NVRAM or TPM container is one of them.
func removeSnapshotPointFirmware(ctx context.Context, firmware []managedSnapshotFirmwareArtifact) error {
	for _, artifact := range firmware {
		if err := removeFirmwareState(ctx, artifact.SnapshotPath); err != nil {
			return err
		}
	}
	return nil
}

func (e *ManagedEngine) settleSnapshotDelete(ctx context.Context, j managedJournal, settle func(context.Context, protocol.ClusterVMRecoveryEvidence) error) (protocol.Result, error) {
	if j.RecoveryReservation == nil || j.RecoveryStage != "completed" && j.RecoveryStage != "failed-before-effects" {
		return protocol.Result{OperationID: j.Command.OperationID, Status: "needs_attention", Error: "the cluster master has not finished recording this snapshot deletion; retry it"}, nil
	}
	evidence, err := e.ClusterVMRecoveryEvidence(ctx, *j.RecoveryReservation)
	if err != nil {
		return e.snapshotAttention(ctx, j, err)
	}
	raw, err := readSmall(filepath.Join(e.stateDir, j.Command.OperationID+".json"), managedSnapshotJournalLimit)
	digest := sha256.Sum256(raw)
	if err != nil || hex.EncodeToString(digest[:]) != evidence.JournalSHA256 {
		return protocol.Result{OperationID: j.Command.OperationID, Status: "needs_attention", Error: "this host's snapshot deletion record changed after the cluster master recorded it; retry it"}, nil
	}
	if err = settle(ctx, evidence); err != nil {
		return protocol.Result{OperationID: j.Command.OperationID, Status: "needs_attention", Error: "the cluster master has not confirmed this snapshot deletion yet; retry it"}, nil
	}
	global, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return protocol.Result{OperationID: j.Command.OperationID, Status: "needs_attention", Error: err.Error()}, nil
	}
	defer unlock(global)
	js, err := e.journals()
	if err != nil {
		return protocol.Result{OperationID: j.Command.OperationID, Status: "needs_attention", Error: err.Error()}, nil
	}
	latest, ok := managedSnapshotPoints(js, j.Command.OperationID)
	if !ok || latest.RecoveryReservation == nil || *latest.RecoveryReservation != *j.RecoveryReservation || latest.RecoveryStage != j.RecoveryStage {
		return protocol.Result{OperationID: j.Command.OperationID, Status: "needs_attention", Error: "this host's snapshot deletion record changed before the cluster master confirmed it; retry it"}, nil
	}
	markSnapshotSettled(&latest)
	if err = e.saveSnapshotJournal(latest); err != nil {
		return protocol.Result{OperationID: j.Command.OperationID, Status: "needs_attention", Error: err.Error()}, nil
	}
	return latest.Result, nil
}

func (e *ManagedEngine) clusterVMSnapshotDeleteEvidence(ctx context.Context, reservation protocol.ClusterVMRecoveryReservation) (protocol.ClusterVMRecoveryEvidence, error) {
	path := reservation.OperationID + ".json"
	raw, err := readSmall(filepath.Join(e.stateDir, path), managedSnapshotJournalLimit)
	if err != nil {
		return protocol.ClusterVMRecoveryEvidence{}, errors.New("snapshot delete journal is unavailable")
	}
	j, err := e.readJournal(path)
	if err != nil || j.Command.Kind != "snapshot-delete" || j.RecoveryReservation == nil || *j.RecoveryReservation != reservation ||
		j.RecoverySettled || j.Result.Status != "pending" || j.SnapshotDelete == nil ||
		validateManagedSnapshotDeleteReservation(j.Command, *j.SnapshotDelete, reservation) != nil {
		return protocol.ClusterVMRecoveryEvidence{}, errors.New("snapshot delete is not an exact unsettled terminal result")
	}
	switch {
	case j.RecoveryStage == "completed" && j.RecoveryOutcome == "completed":
		if err = e.verifySnapshotDeleteCompleted(ctx, j); err != nil {
			return protocol.ClusterVMRecoveryEvidence{}, err
		}
	case j.RecoveryStage == "failed-before-effects" && j.RecoveryOutcome == "failed-before-effects":
		absent, absentErr := managedSnapshotAbsent(ctx, j.Command.VM.ID, managedSnapshotNativeName(j.Command.Snapshot.SnapshotID))
		if absentErr != nil || absent || j.SnapshotDelete.MetadataDeleted || len(j.SnapshotDelete.UnlinkedPaths) != 0 {
			return protocol.ClusterVMRecoveryEvidence{}, errors.New("failed snapshot delete may have left native effects")
		}
	default:
		return protocol.ClusterVMRecoveryEvidence{}, errors.New("snapshot delete outcome is partial or unresolved")
	}
	latest, err := readSmall(filepath.Join(e.stateDir, path), managedSnapshotJournalLimit)
	if err != nil || !bytes.Equal(raw, latest) {
		return protocol.ClusterVMRecoveryEvidence{}, errors.New("snapshot delete journal changed during evidence collection")
	}
	digest := sha256.Sum256(raw)
	evidence := protocol.ClusterVMRecoveryEvidence{
		Reservation: reservation, Outcome: j.RecoveryOutcome, JournalSHA256: hex.EncodeToString(digest[:]),
	}
	if err = evidence.Valid(); err != nil {
		return protocol.ClusterVMRecoveryEvidence{}, err
	}
	return evidence, nil
}

var errSnapshotDeleteEffectsPresent = errors.New("snapshot delete left native effects")

func (e *ManagedEngine) failSnapshotDeleteBeforeEffects(ctx context.Context, j managedJournal, settle func(context.Context, protocol.ClusterVMRecoveryEvidence) error, cause error) (protocol.Result, error) {
	if j.SnapshotDelete == nil || j.SnapshotDelete.MetadataDeleted || len(j.SnapshotDelete.UnlinkedPaths) != 0 || snapshotDeletePlansEffects(j.SnapshotDelete) {
		return protocol.Result{}, errSnapshotDeleteEffectsPresent
	}
	absent, err := managedSnapshotAbsent(ctx, j.Command.VM.ID, managedSnapshotNativeName(j.Command.Snapshot.SnapshotID))
	if err != nil || absent {
		return protocol.Result{}, errSnapshotDeleteEffectsPresent
	}
	j.SnapshotDelete.ObservedAfter = nil
	j.SnapshotDelete.ObservedDomain = nil
	j.RecoveryStage, j.RecoveryOutcome, j.Stage = "failed-before-effects", "failed-before-effects", "snapshot-delete-failed-before-effects"
	j.Result.Status, j.Result.Error = "pending", cause.Error()
	if err := e.saveSnapshotUnderLock(ctx, j, true); err != nil {
		return j.Result, err
	}
	return e.settleSnapshotDelete(ctx, j, settle)
}
