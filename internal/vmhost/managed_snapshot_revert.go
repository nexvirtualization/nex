// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

type managedSnapshotRevertFirmware struct {
	Kind           string                      `json:"kind"`
	SourcePath     string                      `json:"source_path"`
	TargetPath     string                      `json:"target_path"`
	TemporaryPath  string                      `json:"temporary_path"`
	PreviousPath   string                      `json:"previous_path"`
	BeforeManifest managedSnapshotFileManifest `json:"before_manifest"`
	TargetManifest managedSnapshotFileManifest `json:"target_manifest"`
}

type managedSnapshotRevertRecord struct {
	TargetSnapshotID              string                         `json:"target_snapshot_id"`
	TargetSnapshotSHA256          string                         `json:"target_snapshot_sha256"`
	TargetJournalSHA256           string                         `json:"target_journal_sha256"`
	TargetNativeXMLSHA256         string                         `json:"target_native_xml_sha256"`
	TargetNativeIdentity          *managedSnapshotNativeIdentity `json:"target_native_identity,omitempty"`
	ObservedTargetNativeXMLSHA256 string                         `json:"observed_target_native_xml_sha256,omitempty"`
	CurrentSnapshotBefore         string                         `json:"current_snapshot_before,omitempty"`
	CreatedAt                     time.Time                      `json:"created_at"`
	ResultSpec                    protocol.VMCreateSpec          `json:"result_spec"`
	CapturedSpec                  protocol.VMCreateSpec          `json:"captured_spec"`
	BeforeDomain                  []byte                         `json:"before_domain"`
	TargetDomain                  []byte                         `json:"target_domain"`
	// ResultDomain is the executable recovery-policy definition. TargetDomain remains
	// immutable capture evidence; absent ResultDomain identifies already-admitted work.
	ResultDomain []byte `json:"result_domain,omitempty"`
	// PreserveGuestTiming is set only on new intents; admitted work keeps its original
	// executable definition and digest across a Core upgrade.
	PreserveGuestTiming bool                            `json:"preserve_guest_timing,omitempty"`
	Before              managedSnapshotObservation      `json:"before"`
	TargetBefore        managedSnapshotObservation      `json:"target_before"`
	Target              managedSnapshotObservation      `json:"target"`
	ObservedAfter       *managedSnapshotObservation     `json:"observed_after,omitempty"`
	ObservedDomain      []byte                          `json:"observed_domain,omitempty"`
	Firmware            []managedSnapshotRevertFirmware `json:"firmware,omitempty"`
	// ReplacedHeads are the volumes the revert replaces and removes once its new heads are
	// durable and nothing references them (snapshotRevertReplacedHeads).
	ReplacedHeads []string `json:"replaced_heads,omitempty"`
}

type managedSnapshotNativeIdentity struct {
	Description  string `json:"description"`
	CreationTime string `json:"creation_time"`
	ParentName   string `json:"parent_name,omitempty"`
}

func validateManagedSnapshotRevertRequest(command protocol.Command) error {
	if command.Kind != "snapshot-revert" || command.VM == nil || command.Snapshot == nil ||
		!protocol.ValidSnapshotOperationID(command.OperationID) || command.Snapshot.ValidFor(command.Kind) != nil ||
		protocol.ValidateVMSpec(*command.VM) != nil || command.Storage != nil || command.Network != nil ||
		command.Media != nil || command.Power != nil || command.Delete != nil || command.VMMedia != nil ||
		command.DiskDetach != nil || command.DiskAttach != nil ||
		command.StorageLifecycle != nil || command.ResourceLifecycle != nil || command.CredentialRetire != nil ||
		command.ZFSProvision != nil || command.ZFSReplace != nil || command.Cluster != nil ||
		command.ManagementNetwork != nil || command.SystemDiskReplace != nil {
		return errors.New("invalid stopped snapshot revert request")
	}
	if command.Snapshot.SnapshotID == command.OperationID || command.Snapshot.Target.VMID != command.VM.ID {
		return errors.New("snapshot revert target does not belong to this VM")
	}
	return nil
}

func managedSnapshotRevertIntentDigest(command protocol.Command, record managedSnapshotRevertRecord) (string, error) {
	if err := validateManagedSnapshotRevertRequest(command); err != nil ||
		record.TargetSnapshotID != command.Snapshot.SnapshotID || record.CreatedAt.IsZero() ||
		!lowerSnapshotHash(record.TargetSnapshotSHA256) || !lowerSnapshotHash(record.TargetJournalSHA256) ||
		!lowerSnapshotHash(record.TargetNativeXMLSHA256) || validateSnapshotBeforeDomain(record.BeforeDomain, record.Before) != nil ||
		validateSnapshotBeforeDomain(record.TargetDomain, record.TargetBefore) != nil ||
		validateManagedSnapshotObservation(record.Before) != nil || validateManagedSnapshotObservation(record.TargetBefore) != nil || validateManagedSnapshotObservation(record.Target) != nil ||
		protocol.ValidateVMSpec(record.CapturedSpec) != nil || protocol.ValidateVMSpec(record.ResultSpec) != nil ||
		record.PreserveGuestTiming && len(record.ResultDomain) == 0 {
		return "", errors.New("snapshot revert intent is incomplete")
	}
	if record.TargetSnapshotSHA256 != managedSnapshotDescriptorDigest(*command.Snapshot.Target) {
		return "", errors.New("snapshot revert target descriptor differs from its intent")
	}
	if err := protocol.ValidateClusterVMSnapshotRevertResult(record.CapturedSpec, *command.VM, record.ResultSpec); err != nil {
		return "", errors.New("snapshot revert result specification differs from the captured point")
	}
	if len(record.ResultDomain) != 0 {
		if len(record.Before.Disks) != len(command.VM.Disks) {
			return "", errors.New("snapshot revert before-state omits current disk identities")
		}
		result, err := protocol.ClusterVMSnapshotRevertSpec(record.CapturedSpec, *command.VM)
		if err != nil || !reflect.DeepEqual(result, record.ResultSpec) {
			return "", errors.New("snapshot revert executable policy differs from its result specification")
		}
		expected, err := snapshotRevertResultDomain(record)
		if err != nil || !slices.Equal(expected, record.ResultDomain) {
			return "", errors.New("snapshot revert executable definition differs from its recorded policy")
		}
	}
	b, err := json.Marshal(struct {
		Command               protocol.Command                `json:"command"`
		TargetSnapshotSHA256  string                          `json:"target_snapshot_sha256"`
		TargetJournalSHA256   string                          `json:"target_journal_sha256"`
		TargetNativeXMLSHA256 string                          `json:"target_native_xml_sha256"`
		TargetNativeIdentity  *managedSnapshotNativeIdentity  `json:"target_native_identity,omitempty"`
		CurrentSnapshotBefore string                          `json:"current_snapshot_before,omitempty"`
		CreatedAt             time.Time                       `json:"created_at"`
		ResultSpec            protocol.VMCreateSpec           `json:"result_spec"`
		CapturedSpec          protocol.VMCreateSpec           `json:"captured_spec"`
		BeforeDomain          []byte                          `json:"before_domain"`
		TargetDomain          []byte                          `json:"target_domain"`
		Before                managedSnapshotObservation      `json:"before"`
		TargetBefore          managedSnapshotObservation      `json:"target_before"`
		Target                managedSnapshotObservation      `json:"target"`
		Firmware              []managedSnapshotRevertFirmware `json:"firmware,omitempty"`
		ReplacedHeads         []string                        `json:"replaced_heads,omitempty"`
		ResultDomain          []byte                          `json:"result_domain,omitempty"`
		PreserveGuestTiming   bool                            `json:"preserve_guest_timing,omitempty"`
	}{command, record.TargetSnapshotSHA256, record.TargetJournalSHA256, record.TargetNativeXMLSHA256, record.TargetNativeIdentity,
		record.CurrentSnapshotBefore, record.CreatedAt, record.ResultSpec, record.CapturedSpec, record.BeforeDomain,
		record.TargetDomain, record.Before, record.TargetBefore, record.Target, record.Firmware, record.ReplacedHeads, record.ResultDomain, record.PreserveGuestTiming})
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(b)
	return hex.EncodeToString(digest[:]), nil
}

func managedSnapshotDescriptorDigest(descriptor protocol.ClusterVMSnapshot) string {
	digest, _ := protocol.ClusterVMSnapshotDescriptorSHA256(descriptor)
	return digest
}

func validateManagedSnapshotRevertRecord(command protocol.Command, record managedSnapshotRevertRecord) error {
	if err := validateManagedSnapshotRevertRequest(command); err != nil ||
		record.TargetSnapshotID != command.Snapshot.SnapshotID || record.TargetSnapshotSHA256 == "" ||
		record.TargetJournalSHA256 == "" || record.TargetNativeXMLSHA256 == "" || record.CreatedAt.IsZero() ||
		record.TargetNativeIdentity != nil && record.TargetNativeIdentity.CreationTime == "" ||
		validateSnapshotBeforeDomain(record.BeforeDomain, record.Before) != nil ||
		validateSnapshotBeforeDomain(record.TargetDomain, record.TargetBefore) != nil ||
		validateManagedSnapshotObservation(record.Before) != nil || validateManagedSnapshotObservation(record.TargetBefore) != nil || validateManagedSnapshotObservation(record.Target) != nil ||
		protocol.ValidateVMSpec(record.CapturedSpec) != nil || protocol.ValidateVMSpec(record.ResultSpec) != nil {
		return errors.New("managed snapshot revert journal is invalid")
	}
	if record.ObservedTargetNativeXMLSHA256 != "" && !lowerSnapshotHash(record.ObservedTargetNativeXMLSHA256) {
		return errors.New("managed snapshot revert native metadata observation is invalid")
	}
	if record.ObservedAfter != nil && validateManagedSnapshotObservation(*record.ObservedAfter) != nil {
		return errors.New("managed snapshot revert observation is invalid")
	}
	if len(record.Firmware) > 2 {
		return errors.New("managed snapshot revert firmware state is invalid")
	}
	for _, artifact := range record.Firmware {
		if (artifact.Kind != "nvram" && artifact.Kind != "swtpm") || !filepath.IsAbs(artifact.SourcePath) ||
			filepath.Clean(artifact.SourcePath) != artifact.SourcePath || !filepath.IsAbs(artifact.TargetPath) ||
			filepath.Clean(artifact.TargetPath) != artifact.TargetPath || !filepath.IsAbs(artifact.TemporaryPath) ||
			filepath.Clean(artifact.TemporaryPath) != artifact.TemporaryPath || !filepath.IsAbs(artifact.PreviousPath) ||
			filepath.Clean(artifact.PreviousPath) != artifact.PreviousPath || !validManagedSnapshotManifest(artifact.BeforeManifest) ||
			!validManagedSnapshotManifest(artifact.TargetManifest) || !artifact.BeforeManifest.Exists || !artifact.TargetManifest.Exists {
			return errors.New("managed snapshot revert firmware state is invalid")
		}
	}
	if _, err := managedSnapshotRevertIntentDigest(command, record); err != nil {
		return err
	}
	return nil
}

func validateManagedSnapshotRevertReservation(command protocol.Command, record managedSnapshotRevertRecord, reservation protocol.ClusterVMRecoveryReservation) error {
	if err := reservation.Valid(); err != nil || validateManagedSnapshotRevertRecord(command, record) != nil {
		return errors.New("snapshot revert reservation is invalid")
	}
	intent, err := managedSnapshotRevertIntentDigest(command, record)
	if err != nil {
		return err
	}
	targetDigest, err := protocol.ClusterVMSnapshotDescriptorSHA256(*command.Snapshot.Target)
	if err != nil {
		return err
	}
	resultBytes, err := json.Marshal(record.ResultSpec)
	if err != nil {
		return err
	}
	resultDigest := sha256.Sum256(resultBytes)
	currentBytes, err := json.Marshal(command.VM)
	if err != nil {
		return err
	}
	currentDiskBytes, err := json.Marshal(command.VM.Disks)
	if err != nil {
		return err
	}
	currentSpecDigest, currentDiskDigest := sha256.Sum256(currentBytes), sha256.Sum256(currentDiskBytes)
	if reservation.Kind != "snapshot-revert" || reservation.OperationID != command.OperationID ||
		reservation.ClusterID != command.VM.ClusterID || reservation.VMID != command.VM.ID ||
		reservation.OwnerHostID != command.VM.HostID || reservation.SpecRevision != command.VM.Revision ||
		reservation.SpecSHA256 != hex.EncodeToString(currentSpecDigest[:]) ||
		reservation.DiskIdentitySHA256 != hex.EncodeToString(currentDiskDigest[:]) || reservation.IntentSHA256 != intent ||
		reservation.TargetSnapshotID != record.TargetSnapshotID || reservation.TargetSnapshotSHA256 != targetDigest ||
		reservation.ResultSpecSHA256 != hex.EncodeToString(resultDigest[:]) {
		return errors.New("master snapshot revert reservation differs from the local intent")
	}
	return nil
}

// snapshotRevertCurrentName is the native name of vmID's current point, "" for none: deleting
// a current root point leaves libvirt without one while its children remain.
func snapshotRevertCurrentName(ctx context.Context, vmID string) (string, error) {
	b, err := managedSnapshotProbe(ctx, "snapshot-current", vmID, "--name")
	if err != nil {
		if !errors.Is(err, ErrOwnershipUnconfirmed) && strings.Contains(err.Error(), "no current snapshot") {
			return "", nil
		}
		return "", err
	}
	name := strings.TrimSpace(string(b))
	if name == "" || strings.ContainsAny(name, "\r\n\x00") {
		return "", errors.New("VM current snapshot identity is unavailable")
	}
	return name, nil
}

func snapshotRevertNativeXMLDigest(ctx context.Context, vmID, nativeName string) (string, error) {
	_, raw, err := readManagedNativeSnapshotXML(ctx, vmID, nativeName)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), nil
}

func (e *ManagedEngine) verifiedSnapshotRevertTargetDigest(ctx context.Context, js []managedJournal, target managedJournal) (string, error) {
	if target.Command.VM == nil || target.Snapshot == nil {
		return "", errors.New("selected snapshot capture journal is unavailable")
	}
	name := managedSnapshotNativeName(target.Command.OperationID)
	digest, err := snapshotRevertNativeXMLDigest(ctx, target.Command.VM.ID, name)
	if err != nil {
		return "", err
	}
	// Revert and delete journals are ordered by their host's admission order, which only one
	// host's journals share. On a VM that moved here, the operations journaled here since the move
	// are ordered among themselves; before them, the binding the adoption observed is the point's
	// metadata. A revert binds the point's metadata to what libvirt then held; so does a delete
	// that rewrote the point to name the layers below a layer it merged away.
	adoption := managedSnapshotAdoptionOf(js, target.Command.VM.ID)
	var latest *managedJournal
	var latestDigest string
	for i := range js {
		candidate := &js[i]
		if candidate.Command.VM == nil || candidate.Command.VM.ID != target.Command.VM.ID || candidate.Command.Snapshot == nil ||
			!candidate.RecoverySettled || candidate.RecoveryStage != "completed" || candidate.RecoveryOutcome != "completed" ||
			candidate.Result.Status != "succeeded" || candidate.RecoveryReservation == nil ||
			adoption != nil && candidate.RecoveryReservation.Epoch < adoption.Epoch {
			continue
		}
		var bound string
		switch {
		case candidate.Command.Kind == "snapshot-revert" && candidate.Command.Snapshot.SnapshotID == target.Command.OperationID && candidate.SnapshotRevert != nil:
			bound = candidate.SnapshotRevert.ObservedTargetNativeXMLSHA256
		case candidate.Command.Kind == "snapshot-delete" && candidate.SnapshotDelete != nil:
			bound = candidate.SnapshotDelete.RewrittenNative[target.Command.OperationID]
		}
		if bound != "" && (latest == nil || candidate.RecoveryReservation.OwnerOperationOrder > latest.RecoveryReservation.OwnerOperationOrder) {
			latest, latestDigest = candidate, bound
		}
	}
	if latest != nil {
		if digest != latestDigest {
			return "", errors.New("selected native snapshot metadata changed after its latest settled revert or delete")
		}
		return digest, nil
	}
	if adopted, ok := adoption.nativeSHA256(target.Command.OperationID); ok {
		if digest != adopted {
			return "", errors.New("selected native snapshot metadata changed after the VM moved to this host")
		}
		return digest, nil
	}
	initial, err := managedSnapshotXMLDigest(ctx, target.Command.VM.ID, name, *target.Snapshot)
	if err != nil || initial != target.Snapshot.NativeXMLSHA256 || digest != initial {
		return "", errors.New("selected native snapshot metadata differs from its captured state")
	}
	return digest, nil
}

func (e *ManagedEngine) snapshotRevertSource(js []managedJournal, target protocol.ClusterVMSnapshot) (managedJournal, error) {
	var found managedJournal
	for _, candidate := range js {
		if candidate.Command.OperationID != target.ID || candidate.Command.Kind != "snapshot-create" ||
			candidate.Command.VM == nil || candidate.Command.VM.ID != target.VMID || candidate.Snapshot == nil {
			continue
		}
		if found.Command.OperationID != "" {
			return managedJournal{}, errors.New("snapshot target has duplicate native create journals")
		}
		found = candidate
	}
	if found.Command.OperationID == "" || !found.RecoverySettled || found.RecoveryStage != "completed" ||
		found.RecoveryOutcome != "completed" || found.Result.Status != "succeeded" || found.RecoveryReservation == nil ||
		validateManagedSnapshotRecord(target.ID, *found.Snapshot) != nil {
		return managedJournal{}, errors.New("snapshot target has no settled, validated local capture journal")
	}
	if found.RecoveryReservation.SpecSHA256 != target.SpecSHA256 || found.RecoveryReservation.DiskIdentitySHA256 != target.DiskIdentitySHA256 ||
		found.RecoveryReservation.SpecRevision != target.SpecRevision || found.Snapshot.Dependencies == nil || target.Dependencies == nil ||
		!reflect.DeepEqual(found.Snapshot.Dependencies, target.Dependencies) {
		return managedJournal{}, errors.New("snapshot target descriptor does not match its captured VM evidence")
	}
	return found, nil
}

// SnapshotCapturedSpec returns the exact execution definition retained by a settled
// snapshot-create journal. Display metadata may have changed in the cluster catalog; the
// immutable VM and disk digests must still match.
func (e *ManagedEngine) SnapshotCapturedSpec(target protocol.ClusterVMSnapshot) (protocol.VMCreateSpec, error) {
	if e == nil || target.Valid() != nil {
		return protocol.VMCreateSpec{}, errors.New("invalid snapshot descriptor")
	}
	js, err := e.journals()
	if err != nil {
		return protocol.VMCreateSpec{}, errors.New("managed snapshot journal is unavailable")
	}
	j, err := e.snapshotRevertSource(js, target)
	if err != nil || j.Command.VM == nil {
		return protocol.VMCreateSpec{}, errors.New("snapshot captured definition is unavailable")
	}
	return *j.Command.VM, nil
}

// snapshotRevertResultDomain keeps capture evidence untouched while composing the
// definition that will actually execute. Current interfaces come from this host's
// observed definition, never the host-local bridges in a point's saved XML.
func snapshotRevertResultDomain(record managedSnapshotRevertRecord) ([]byte, error) {
	if err := validateRecoveryDefinition(record.TargetDomain, nil); err != nil {
		return nil, err
	}
	if err := validateRecoveryDefinition(record.BeforeDomain, nil); err != nil {
		return nil, err
	}
	var captured, current managedDomain
	if xml.Unmarshal(record.TargetDomain, &captured) != nil || xml.Unmarshal(record.BeforeDomain, &current) != nil || captured.UUID != current.UUID {
		return nil, errors.New("snapshot revert definitions do not identify the same VM")
	}
	preserveNICSlots := slices.ContainsFunc(record.ResultSpec.NICs, func(n protocol.VMNIC) bool { return n.ID != "" })
	if preserveNICSlots {
		if err := validateSnapshotNICSlots(record.TargetDomain, current, record.ResultSpec.NICs); err != nil {
			return nil, err
		}
	}
	domain := string(record.TargetDomain)
	replace := func(name, parent string) error {
		var elements strings.Builder
		_, err := editElements(string(record.BeforeDomain), name, func(element string) (string, error) {
			if name == "memballoon" || (name == "interface" && !preserveNICSlots) {
				// The captured disk/controller layout may occupy today's PCI slot.
				var err error
				element, err = editElements(element, "address", func(string) (string, error) { return "", nil })
				if err != nil {
					return "", err
				}
			}
			elements.WriteString(element)
			return element, nil
		})
		if err != nil {
			return err
		}
		domain, err = editElements(domain, name, func(string) (string, error) { return "", nil })
		if err != nil {
			return err
		}
		at := strings.LastIndex(domain, "</"+parent+">")
		if at < 0 {
			return errors.New("snapshot revert definition has no " + parent)
		}
		domain = domain[:at] + elements.String() + domain[at:]
		return nil
	}
	for _, name := range []string{"memory", "currentMemory", "memoryBacking", "vcpu", "cpu"} {
		if err := replace(name, "domain"); err != nil {
			return nil, err
		}
	}
	// Devices stay with the VM, but their window belongs to the resulting firmware profile.
	if len(current.Devices.Hostdev) != 0 || len(captured.Devices.Hostdev) != 0 {
		var window strings.Builder
		if len(record.ResultDomain) == 0 {
			for _, info := range mmio64SysInfo(record.ResultSpec) {
				if err := xml.NewEncoder(&window).EncodeElement(info, xml.StartElement{Name: xml.Name{Local: "sysinfo"}}); err != nil {
					return nil, err
				}
			}
		} else {
			// Admission already sized this window. Revalidation must not change the intent
			// when the host's BARs change; defined VMs accept the same valid older sizes.
			var recorded managedDomain
			if xml.Unmarshal(record.ResultDomain, &recorded) != nil ||
				!sameSysInfo(recorded.SysInfo, record.ResultSpec.Boot.Firmware == "uefi" && len(record.ResultSpec.Devices) != 0) {
				return nil, errors.New("snapshot revert firmware window is invalid")
			}
			// The exact XML is part of the admitted intent, including libvirt's formatting.
			if _, err := editElements(string(record.ResultDomain), "sysinfo", func(element string) (string, error) {
				window.WriteString(element)
				return element, nil
			}); err != nil {
				return nil, err
			}
		}
		var err error
		domain, err = editElements(domain, "sysinfo", func(string) (string, error) { return "", nil })
		if err != nil {
			return nil, err
		}
		domain = strings.Replace(domain, "</domain>", window.String()+"</domain>", 1)
		if domain, err = withHostdevs(domain, current.Devices.Hostdev); err != nil {
			return nil, err
		}
		var ports strings.Builder
		if len(record.ResultDomain) != 0 {
			controller := 0
			if _, err := editElements(string(record.ResultDomain), "controller", func(element string) (string, error) {
				if controller >= len(captured.Devices.Controllers) {
					ports.WriteString(element)
				}
				controller++
				return element, nil
			}); err != nil {
				return nil, err
			}
		} else if q35Machine(captured.OS.Type.Machine) {
			nextIndex := 0
			for _, controller := range captured.Devices.Controllers {
				if controller.Type == "pci" {
					nextIndex++
					if controller.Index != nil && *controller.Index >= nextIndex {
						nextIndex = *controller.Index + 1
					}
				}
			}
			for extra := pciHostdevCount(current.Devices.Hostdev) - pciHostdevCount(captured.Devices.Hostdev); extra > 0; extra-- {
				fmt.Fprintf(&ports, `<controller type="pci" index="%d" model="pcie-root-port"/>`, nextIndex)
				nextIndex++
			}
		}
		domain = strings.Replace(domain, "</devices>", ports.String()+"</devices>", 1)
	}
	if record.PreserveGuestTiming {
		if err := replace("clock", "domain"); err != nil {
			return nil, err
		}
		if current.Features.HyperV != nil && captured.Features.HyperV == nil {
			// A capture may omit features or use a self-closing element.
			found := false
			var err error
			domain, err = editElements(domain, "features", func(element string) (string, error) {
				found = true
				if strings.HasSuffix(element, "/>") {
					return strings.TrimSuffix(element, "/>") + "></features>", nil
				}
				return element, nil
			})
			if err != nil {
				return nil, err
			}
			if !found {
				at := strings.LastIndex(domain, "</domain>")
				domain = domain[:at] + "<features></features>" + domain[at:]
			}
		}
		if current.Features.HyperV != nil || captured.Features.HyperV != nil {
			if err := replace("hyperv", "features"); err != nil {
				return nil, err
			}
		}
	}
	for _, name := range []string{"interface", "memballoon"} {
		if err := replace(name, "devices"); err != nil {
			return nil, err
		}
	}
	currentDrives, capturedDrives := cdromDrives(current), cdromDrives(captured)
	var err error
	domain, err = editElements(domain, "disk", func(element string) (string, error) {
		var disk managedDisk
		if err := xml.Unmarshal([]byte(element), &disk); err != nil {
			return "", err
		}
		if disk.Device != "cdrom" {
			return element, nil
		}
		for drive, before := range capturedDrives {
			if before.Target.Dev != disk.Target.Dev {
				continue
			}
			now := currentDrives[drive]
			if now == nil {
				return "", errors.New("current VM is missing a managed CD drive")
			}
			// Keep the captured target and boot order, but not its media or overlay.
			disk.Type, disk.Source, disk.Driver = now.Type, now.Source, now.Driver
			raw, err := xml.Marshal(disk)
			return string(raw), err
		}
		return "", errors.New("captured VM has an unidentified CD drive")
	})
	if err != nil {
		return nil, err
	}
	for _, disk := range record.Target.Disks {
		index := snapshotTargetIndex(record.TargetBefore, disk.Target)
		if index < 0 {
			return nil, errors.New("snapshot revert disk has no captured identity")
		}
		var ok bool
		domain, ok = swapDefinitionDisk(domain, record.TargetBefore.Disks[index].Source, disk.Source)
		if !ok {
			return nil, errors.New("snapshot revert definition does not name its captured disk")
		}
	}
	domain = renameDefinition(domain, captured.Name, record.ResultSpec.Name)
	domain, err = withoutRecoveryRuntimeXML(domain)
	return []byte(domain), err
}

// withHostdevs gives a definition exactly these passed-through functions. They are written as a new
// definition writes them, without the guest address libvirt assigned: the captured layout may
// occupy that slot, and libvirt assigns a free one when it defines the result.
func withHostdevs(domain string, hostdevs []managedHostdev) (string, error) {
	domain, err := editElements(domain, "hostdev", func(string) (string, error) { return "", nil })
	if err != nil {
		return "", err
	}
	at := strings.LastIndex(domain, "</devices>")
	if at < 0 {
		return "", errors.New("snapshot revert definition has no devices")
	}
	hostdevs = slices.Clone(hostdevs)
	slices.SortFunc(hostdevs, func(left, right managedHostdev) int { return strings.Compare(left.address(), right.address()) })
	var elements strings.Builder
	encoder := xml.NewEncoder(&elements)
	for _, hostdev := range hostdevs {
		if hostdev.Type == "pci" {
			hostdev = newManagedHostdev(hostdev.address())
		}
		if err := encoder.EncodeElement(hostdev, xml.StartElement{Name: xml.Name{Local: "hostdev"}}); err != nil {
			return "", err
		}
	}
	if err := encoder.Flush(); err != nil {
		return "", err
	}
	return domain[:at] + elements.String() + domain[at:], nil
}

// New reverts retain identity-bearing NIC slots. Refuse a captured device occupying one.
func validateSnapshotNICSlots(target []byte, current managedDomain, nics []protocol.VMNIC) error {
	slots := map[string]bool{}
	interfaces := map[string]managedNIC{}
	for _, nic := range current.Devices.Interfaces {
		if nic.Alias == nil || interfaces[nic.Alias.Name].Alias != nil {
			return errors.New("current network interface aliases are missing or ambiguous")
		}
		interfaces[nic.Alias.Name] = nic
	}
	if len(interfaces) != len(nics) {
		return errors.New("current native network interfaces differ from the managed definition")
	}
	for _, nic := range nics {
		observed, ok := interfaces["ua-nex-nic-"+nic.ID]
		if nic.ID == "" || !ok || !strings.EqualFold(observed.MAC.Address, nic.MAC) || observed.Address == nil {
			return errors.New("current native network interface identity or address is unavailable")
		}
		slot, err := snapshotPCISlot(observed.Address.Attributes)
		if err != nil || slots[slot] {
			return errors.New("current network interface PCI address is unavailable or duplicated")
		}
		slots[slot] = true
	}
	remaining := string(target)
	for _, name := range []string{"interface", "memballoon", "hostdev"} {
		var err error
		remaining, err = editElements(remaining, name, func(string) (string, error) { return "", nil })
		if err != nil {
			return err
		}
	}
	decoder := xml.NewDecoder(strings.NewReader(remaining))
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return errors.New("captured device addresses cannot be read")
		}
		start, ok := token.(xml.StartElement)
		if !ok || start.Name.Local != "address" {
			continue
		}
		isPCI := slices.ContainsFunc(start.Attr, func(a xml.Attr) bool { return a.Name.Local == "type" && a.Value == "pci" })
		if !isPCI {
			continue
		}
		slot, err := snapshotPCISlot(start.Attr)
		if err != nil || slots[slot] {
			return errors.New("captured devices conflict with a current network interface PCI address")
		}
	}
}

func snapshotPCISlot(attributes []xml.Attr) (string, error) {
	values := map[string]string{}
	for _, attr := range attributes {
		if _, duplicate := values[attr.Name.Local]; duplicate {
			return "", errors.New("duplicate address attribute")
		}
		values[attr.Name.Local] = attr.Value
	}
	if values["type"] != "pci" || values["bus"] == "" || values["slot"] == "" {
		return "", errors.New("not a PCI address")
	}
	var parts [4]uint64
	for i, name := range []string{"domain", "bus", "slot", "function"} {
		value := values[name]
		if value == "" {
			value = "0"
		}
		n, err := strconv.ParseUint(value, 0, 32)
		if err != nil {
			return "", err
		}
		parts[i] = n
	}
	if parts[0] > 65535 || parts[1] > 255 || parts[2] > 31 || parts[3] > 7 || (values["multifunction"] != "" && values["multifunction"] != "on" && values["multifunction"] != "off") {
		return "", errors.New("PCI address is out of range")
	}
	return fmt.Sprint(parts), nil
}

// snapshotPlacementNetworks rechecks private paths under the native lock. The
// durable pending snapshot/VM reservation fences network changes after this check;
// it releases authority before master reservation or settlement RPCs.
func (e *ManagedEngine) snapshotPlacementNetworks(ctx context.Context, js []managedJournal, spec protocol.VMCreateSpec) error {
	hasPrivate := false
	for _, nic := range spec.NICs {
		if n, err := managedNetwork(js, nic.NetworkID); err == nil && n.Kind == "private" {
			hasPrivate = true
			break
		}
	}
	if !hasPrivate {
		return placementNetworks(ctx, js, spec)
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	ctx, release := beginPrivateNetworkAuthorityScope(ctx)
	defer release()
	current, err := e.journals()
	if err != nil {
		return err
	}
	return placementNetworks(ctx, current, spec)
}

func (e *ManagedEngine) snapshotRevertIntent(ctx context.Context, command protocol.Command, js []managedJournal, current, targetJournal managedJournal) (managedSnapshotRevertRecord, error) {
	if current.Command.VM == nil || !reflect.DeepEqual(current.Command.VM, command.VM) || targetJournal.Command.VM == nil ||
		targetJournal.Snapshot == nil || targetJournal.Snapshot.ObservedAfter == nil {
		return managedSnapshotRevertRecord{}, errors.New("snapshot revert VM or capture evidence changed")
	}
	// A point taken in another cluster before the VM was imported is refused before any read.
	capturedSpec := *targetJournal.Command.VM
	resultSpec, err := protocol.ClusterVMSnapshotRevertSpec(capturedSpec, *command.VM)
	if err != nil {
		return managedSnapshotRevertRecord{}, err
	}
	if err := e.snapshotPlacementNetworks(ctx, js, resultSpec); err != nil {
		return managedSnapshotRevertRecord{}, err
	}
	if err := placementMedia(ctx, js, resultSpec, false); err != nil {
		return managedSnapshotRevertRecord{}, err
	}
	before, _, raw, err := e.observeManagedSnapshot(ctx, js, current, false)
	if errors.Is(err, errVMNotShutOff) {
		// Only Force stop stops a paused or crashed VM; a running one can be stopped normally.
		if _, stateErr := ManagedVMState(ctx, command.VM.ID); errors.Is(stateErr, ErrVMForceStopOnly) {
			return managedSnapshotRevertRecord{}, errors.New("Force stop " + command.VM.Name + " before reverting it.")
		}
		return managedSnapshotRevertRecord{}, errors.New("Stop " + command.VM.Name + " before reverting it, or choose Stop first.")
	}
	if err != nil {
		return managedSnapshotRevertRecord{}, err
	}
	name, err := snapshotRevertCurrentName(ctx, command.VM.ID)
	if err != nil {
		return managedSnapshotRevertRecord{}, err
	}
	nativeDigest, err := e.verifiedSnapshotRevertTargetDigest(ctx, js, targetJournal)
	if err != nil {
		return managedSnapshotRevertRecord{}, err
	}
	nativeXML, _, err := readManagedNativeSnapshotXML(ctx, command.VM.ID, managedSnapshotNativeName(command.Snapshot.SnapshotID))
	if err != nil {
		return managedSnapshotRevertRecord{}, err
	}
	// Description is optional on create; libvirt omits the element when unset. CreationTime is required identity.
	if nativeXML.CreationTime == "" {
		return managedSnapshotRevertRecord{}, errors.New("selected native snapshot metadata cannot be read")
	}
	targetDescriptorDigest, err := protocol.ClusterVMSnapshotDescriptorSHA256(*command.Snapshot.Target)
	if err != nil {
		return managedSnapshotRevertRecord{}, err
	}
	targetRaw, err := os.ReadFile(filepath.Join(e.stateDir, targetJournal.Command.OperationID+".json"))
	if err != nil {
		return managedSnapshotRevertRecord{}, errors.New("selected snapshot source journal is unavailable")
	}
	targetHash := sha256.Sum256(targetRaw)
	var captured managedDomain
	if err = xml.Unmarshal(targetJournal.Snapshot.BeforeDomain, &captured); err != nil || captured.UUID != command.VM.ID {
		return managedSnapshotRevertRecord{}, errors.New("selected snapshot has no valid captured VM definition")
	}
	if (resultSpec.Boot.Firmware == "uefi") != (captured.OS.Firmware == "efi") ||
		resultSpec.Boot.TPMEnabled() != (captured.Devices.TPM != nil) {
		return managedSnapshotRevertRecord{}, errors.New("selected snapshot firmware profile differs from its captured VM configuration")
	}
	// The revert defines the point's saved definition and then requires it to match the captured
	// one; check that before any effect. A point captured running by a Core that recorded the live
	// definition fails here instead of after the define.
	savedXML := []byte(nativeXML.savedDefinition())
	savedDigest, savedErr := snapshotDefinitionDigest(savedXML)
	capturedDigest, capturedErr := snapshotDefinitionDigest(targetJournal.Snapshot.BeforeDomain)
	if len(savedXML) == 0 || savedErr != nil || capturedErr != nil || savedDigest != capturedDigest ||
		validateSavedDefinition(savedXML, targetJournal.Snapshot.BeforeDomain) != nil {
		return managedSnapshotRevertRecord{}, errors.New("selected snapshot saved definition differs from its captured VM configuration; delete the snapshot and take a new one")
	}
	artifacts := make(map[string]managedSnapshotFirmwareArtifact, len(targetJournal.Snapshot.Firmware))
	for _, artifact := range targetJournal.Snapshot.Firmware {
		artifacts[artifact.Kind] = artifact
	}
	firmware := make([]managedSnapshotRevertFirmware, 0, len(artifacts))
	for _, kind := range []string{"nvram", "swtpm"} {
		needed := kind == "nvram" && captured.OS.Firmware == "efi" || kind == "swtpm" && captured.Devices.TPM != nil
		artifact, exists := artifacts[kind]
		if !needed {
			if exists {
				return managedSnapshotRevertRecord{}, errors.New("selected snapshot captures firmware not present in its saved VM definition")
			}
			continue
		}
		if !exists || !snapshotManifestsEqual(artifact.SourceManifest, artifact.SnapshotManifest) || !artifact.SnapshotManifest.Exists {
			return managedSnapshotRevertRecord{}, errors.New("selected snapshot firmware state is incomplete")
		}
		source := artifact.SourcePath
		if kind == "nvram" {
			if captured.OS.NVRAM.location() != source || firmwareVariablesFile(source) != nil {
				return managedSnapshotRevertRecord{}, errors.New("selected snapshot NVRAM path is not a supported libvirt variable store")
			}
		} else {
			// A capture records the VM's TPM container when it has one, otherwise
			// libvirt's state directory.
			expected, sourceErr := managedTPMStateSource(captured, command.VM.ID)
			if sourceErr != nil || source != expected && !(tpmContainer(source) && tpmContainerOf(source, command.VM.ID)) {
				return managedSnapshotRevertRecord{}, errors.New("selected snapshot TPM state path is not the VM's libvirt state directory or TPM container")
			}
			// A TPM container is swapped as a whole, like an NVRAM volume: the VM's current one,
			// which a move since the capture may have renamed.
			if container := vmTPMContainer(js, command.VM.ID); container != "" {
				source = container
			}
		}
		currentManifest, manifestErr := managedSnapshotManifest(ctx, source)
		if manifestErr != nil {
			return managedSnapshotRevertRecord{}, errors.New("current paired firmware state cannot be inspected")
		}
		temporary := source + ".nex-revert-" + command.OperationID + ".tmp"
		previous := source + ".nex-revert-" + command.OperationID + ".previous"
		if vg, _, ok := lvmVolumeOf(source); ok {
			// Volumes swap by lvrename, like files by rename.
			named := snapshotNVRAMVolume
			if kind == "swtpm" {
				named = snapshotTPMVolume
			}
			temporary = named(vg, command.VM.ID, command.OperationID, "")
			previous = named(vg, command.VM.ID, command.OperationID, "prev-")
		}
		firmware = append(firmware, managedSnapshotRevertFirmware{
			Kind: kind, SourcePath: source, TargetPath: artifact.SnapshotPath,
			TemporaryPath: temporary, PreviousPath: previous,
			BeforeManifest: currentManifest, TargetManifest: artifact.SnapshotManifest,
		})
	}
	target, err := effectiveSnapshotTarget(ctx, targetJournal.Snapshot.Before, savedXML)
	if err != nil {
		return managedSnapshotRevertRecord{}, err
	}
	record := managedSnapshotRevertRecord{
		TargetSnapshotID: command.Snapshot.SnapshotID, TargetSnapshotSHA256: targetDescriptorDigest,
		TargetJournalSHA256: hex.EncodeToString(targetHash[:]), TargetNativeXMLSHA256: nativeDigest,
		TargetNativeIdentity:  &managedSnapshotNativeIdentity{Description: nativeXML.Description, CreationTime: nativeXML.CreationTime, ParentName: nativeXML.Parent.Name},
		CurrentSnapshotBefore: name, CreatedAt: time.Now().UTC(), ResultSpec: resultSpec, CapturedSpec: capturedSpec,
		BeforeDomain: append([]byte(nil), raw...), TargetDomain: append([]byte(nil), targetJournal.Snapshot.BeforeDomain...),
		Before: before, TargetBefore: *cloneSnapshotObservation(&targetJournal.Snapshot.Before),
		Target: target, Firmware: firmware,
		ReplacedHeads:       snapshotRevertReplacedHeads(js, command.VM.ID, name, before),
		PreserveGuestTiming: true,
	}
	// Disks absent from the captured layout detach without destroying their data,
	// even when their heads were created by an earlier revert.
	record.ReplacedHeads = slices.DeleteFunc(record.ReplacedHeads, func(head string) bool {
		for i, disk := range before.Disks {
			if disk.Source != head || i >= len(command.VM.Disks) {
				continue
			}
			for _, capturedDisk := range capturedSpec.Disks {
				if capturedDisk.Name == command.VM.Disks[i].Name && capturedDisk.StorageID == command.VM.Disks[i].StorageID {
					return false
				}
			}
		}
		return true
	})
	record.ResultDomain, err = snapshotRevertResultDomain(record)
	if err != nil {
		return managedSnapshotRevertRecord{}, err
	}
	if err := e.snapshotRevertArtifactPaths(ctx, record); err != nil {
		return managedSnapshotRevertRecord{}, err
	}
	if _, err := managedSnapshotRevertIntentDigest(command, record); err != nil {
		return managedSnapshotRevertRecord{}, err
	}
	return record, nil
}

func runNativeSnapshotRevert(ctx context.Context, command protocol.Command, record managedSnapshotRevertRecord) error {
	if snapshotRevertUsesCoreTips(record) {
		return runVolumeSnapshotRevert(ctx, command, record)
	}
	_, err := managedVirsh(ctx, "snapshot-revert", command.VM.ID, managedSnapshotNativeName(command.Snapshot.SnapshotID), "--force")
	return err
}

// snapshotRevertUsesCoreTips selects Core-created tips for all new policy intents,
// including files. Older admitted file reverts retain their recorded native semantics.
func snapshotRevertUsesCoreTips(record managedSnapshotRevertRecord) bool {
	if len(record.ResultDomain) != 0 {
		return true
	}
	for _, disk := range record.Target.Disks {
		if _, _, ok := lvmVolumeOf(disk.Source); ok {
			return true
		}
	}
	return false
}

// snapshotRevertTip names the new writable layer Core creates over a point's disk: a volume
// on shared LVM, or a file beside the point's head.
func snapshotRevertTip(command protocol.Command, disk managedSnapshotDiskObservation) (string, error) {
	if vg, _, ok := lvmVolumeOf(disk.Source); ok {
		return snapshotOverlayPath("/dev/"+vg, command.VM.ID, command.OperationID, disk.Target)
	}
	return managedSnapshotExternalPath(filepath.Dir(disk.Source), command.OperationID, disk.Target)
}

func runVolumeSnapshotRevert(ctx context.Context, command protocol.Command, record managedSnapshotRevertRecord) error {
	targetNative := managedSnapshotNativeName(command.Snapshot.SnapshotID)
	snapshot, _, err := readManagedNativeSnapshotXML(ctx, command.VM.ID, targetNative)
	if err != nil {
		return err
	}
	var saved managedDomain
	domain := snapshot.savedDefinition()
	if len(record.ResultDomain) != 0 {
		domain = string(record.ResultDomain)
	}
	if domain == "" || xml.Unmarshal([]byte(domain), &saved) != nil || saved.UUID != command.VM.ID ||
		len(record.CapturedSpec.Disks) != len(record.Target.Disks) {
		return errors.New("selected snapshot saved definition cannot be read")
	}
	// Imported snapshot XML may include libvirt's old host-local runtime state. Validate
	// its executable vocabulary again at the effect boundary, then let this host allocate
	// socket paths, tap names and security labels instead of reusing the old host's values.
	if err := validateRecoveryDefinition([]byte(domain), nil); err != nil {
		return err
	}
	if domain, err = withoutRecoveryRuntimeXML(domain); err != nil {
		return err
	}
	for i, disk := range record.Target.Disks {
		tip, err := snapshotRevertTip(command, disk)
		if err != nil {
			return err
		}
		size := record.CapturedSpec.Disks[i].SizeGiB
		attr := "file"
		if vg, name, ok := lvmVolumeOf(tip); ok {
			attr = "dev"
			exists, err := lvmVolumeExists(ctx, tip)
			if err != nil {
				return err
			}
			if !exists {
				err = lvmCreateImage(ctx, vg, name, uint64(size)<<30)
			} else {
				err = lvmActivateVM(ctx, vg, command.VM.ID, "ey")
			}
			if err != nil {
				return err
			}
		}
		// The VM is stopped and nothing references the new layer yet, so a retry rewrites it.
		if _, err = run(ctx, "qemu-img", "create", "-f", "qcow2", "-u", "-b", disk.Source, "-F", "qcow2", tip, fmt.Sprintf("%dG", size)); err != nil {
			return errors.New("cannot create the reverted disk layer")
		}
		if attr == "file" {
			if err = os.Chmod(tip, 0600); err != nil {
				return err
			}
		}
		var swapped bool
		// A prior master may have copied the LV's discard policy to a thick file.
		// Correct it at define time without changing the reserved intent digest.
		thickFile := attr == "file" && !record.CapturedSpec.Disks[i].Thin
		if domain, swapped = swapDefinitionDiskSource(domain, disk.Source, tip, thickFile); !swapped {
			return errors.New("selected snapshot saved definition does not name its disk exactly once")
		}
	}
	domain = renameDefinition(domain, saved.Name, record.ResultSpec.Name)
	tmp, err := os.CreateTemp("", "nex-snapshot-revert-*.xml")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.WriteString(domain)
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	if _, err = managedVirsh(ctx, "define", tmp.Name()); err != nil {
		return errors.New("Core cannot confirm the reverted VM settings were saved; check the VM on its host before retrying")
	}
	_, err = managedVirsh(ctx, "snapshot-current", command.VM.ID, targetNative)
	return err
}

// swapDefinitionDisk points the disk of domain whose source is from, a file or a volume, at to.
// ok is false unless domain names from exactly once.
func swapDefinitionDisk(domain, from, to string) (string, bool) {
	return swapDefinitionDiskSource(domain, from, to, false)
}

func swapDefinitionDiskSource(domain, from, to string, thickFile bool) (string, bool) {
	matches := 0
	updated, err := editElements(domain, "disk", func(element string) (string, error) {
		var disk managedDisk
		if err := xml.Unmarshal([]byte(element), &disk); err != nil {
			return "", err
		}
		if disk.Source == nil || disk.Source.File != from && disk.Source.Dev != from {
			return element, nil
		}
		matches++
		element, err := editElements(element, "backingStore", func(string) (string, error) { return "", nil })
		if err != nil {
			return "", err
		}
		if thickFile && disk.Driver.Discard == "unmap" {
			element, err = editElements(element, "driver", func(driver string) (string, error) {
				return xmlDiscardUnmap.ReplaceAllString(driver, ""), nil
			})
			if err != nil {
				return "", err
			}
		}
		return editElements(element, "source", func(source string) (string, error) {
			return editRecoveryXMLStart(source, func(start *xml.StartElement) {
				for i := range start.Attr {
					attr := &start.Attr[i]
					if attr.Name.Space == "" && (attr.Name.Local == "file" || attr.Name.Local == "dev") && attr.Value == from {
						attr.Value = to
					}
				}
			})
		})
	})
	if err != nil || matches != 1 {
		return domain, false
	}
	return updated, true
}

// renameDefinition gives domain, named from, the name to.
func renameDefinition(domain, from, to string) string {
	if from == to {
		return domain
	}
	var current strings.Builder
	_ = xml.EscapeText(&current, []byte(to))
	updated, err := editElements(domain, "name", func(element string) (string, error) {
		var name string
		if err := xml.Unmarshal([]byte(element), &name); err != nil {
			return "", err
		}
		if name != from {
			return element, nil
		}
		return "<name>" + current.String() + "</name>", nil
	})
	if err != nil {
		return domain
	}
	return updated
}

// verifyRevertTip proves a Core-created writable layer sits directly over the point's head.
func verifyRevertTip(ctx context.Context, captured managedDisk, tip string) error {
	invalid := errors.New("reverted snapshot writable disk projection changed")
	if _, _, ok := lvmVolumeOf(tip); ok {
		if checkManagedVolume(tip) != nil {
			return invalid
		}
	} else if info, err := os.Lstat(tip); err != nil || !info.Mode().IsRegular() {
		return invalid
	}
	b, err := run(ctx, "qemu-img", "info", "--force-share", "--backing-chain", "--output=json", tip)
	if err != nil {
		return err
	}
	layers, err := parseImageChain(tip, b)
	if err != nil || len(layers) < 2 || layers[0].Format != "qcow2" || layers[1].Path != diskFile(captured) {
		return invalid
	}
	return nil
}

// removeRevertTips removes the layers a failed Core-driven revert created; the confirmed
// before-state proves no domain references them.
func removeRevertTips(ctx context.Context, command protocol.Command, record managedSnapshotRevertRecord) error {
	for _, disk := range record.Target.Disks {
		tip, err := snapshotRevertTip(command, disk)
		if err != nil {
			return err
		}
		if _, _, ok := lvmVolumeOf(tip); ok {
			err = lvmRemoveVolume(ctx, tip)
		} else if err = os.Remove(tip); errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// coreRevertTips lists the layers completed Core-driven reverts of vmID put over a point:
// those of the reverts to the point with native name point, or of every revert when point is "".
func coreRevertTips(js []managedJournal, vmID, point string) []managedSnapshotDeleteOverlay {
	var tips []managedSnapshotDeleteOverlay
	for _, j := range js {
		if j.SnapshotRevert == nil || j.RecoveryStage != "completed" || j.Command.VM == nil || j.Command.VM.ID != vmID ||
			j.Command.Snapshot == nil || !snapshotRevertUsesCoreTips(*j.SnapshotRevert) || point != "" && managedSnapshotNativeName(j.Command.Snapshot.SnapshotID) != point {
			continue
		}
		for _, disk := range j.SnapshotRevert.Target.Disks {
			tip, err := snapshotRevertTip(j.Command, disk)
			if err == nil {
				tips = append(tips, managedSnapshotDeleteOverlay{Target: disk.Target, Path: tip})
			}
		}
	}
	return tips
}

// snapshotRevertReplacedHeads follows libvirt's revert of external snapshots, which deletes the
// layers over the current point that it replaces (qemuSnapshotRevertExternalFinish, libvirt 11.3):
// the point's <revertDisks>, the layers an earlier revert to it created, or else its own <disks>,
// the layers its capture created. On shared LVM Core creates the first kind and libvirt never
// records them, so they are the heads listed here. The second kind stays: the point's metadata
// still names those layers, and deleting the point removes them.
func snapshotRevertReplacedHeads(js []managedJournal, vmID, current string, before managedSnapshotObservation) []string {
	if current == "" {
		return nil
	}
	var heads []string
	for _, tip := range coreRevertTips(js, vmID, current) {
		for _, disk := range before.Disks {
			if disk.Target == tip.Target && disk.Source == tip.Path {
				heads = append(heads, tip.Path)
			}
		}
	}
	return heads
}

// removeReplacedRevertHeads removes the heads a revert replaced once the journal holds its new
// heads, and again on each replay until the revert settles, so an interrupted removal finishes.
// A head the reference scan finds in the VM's definitions, in any point's metadata or saved
// definition, or in a chain below one, stays. Exclusive activation first proves this host holds
// the VM's volumes.
func removeReplacedRevertHeads(ctx context.Context, vmID string, heads []string, js []managedJournal) error {
	if len(heads) == 0 {
		return nil
	}
	referenced, err := collectManagedSnapshotReferences(ctx, js, vmID)
	if err != nil {
		return err
	}
	for _, head := range heads {
		if vg, name, ok := lvmVolumeOf(head); ok {
			if lvmVolumeVM(name) != vmID {
				return errors.New("snapshot revert names a replaced head outside the VM's volumes")
			}
			if referenced[head] {
				continue
			}
			if err := lvmActivateVM(ctx, vg, vmID, "ey"); err != nil {
				return err
			}
		} else {
			if !slices.ContainsFunc(coreRevertTips(js, vmID, ""), func(tip managedSnapshotDeleteOverlay) bool { return tip.Path == head }) {
				return errors.New("snapshot revert names an unowned replaced file head")
			}
			if referenced[head] {
				continue
			}
		}
		if err := removeSnapshotLayer(ctx, head); err != nil {
			return err
		}
	}
	return nil
}

func nativeSnapshotUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for i, r := range value {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

func libvirtGeneratedMediaOverlayOwner(uid, gid int) bool {
	if uid == os.Geteuid() && gid == os.Getegid() {
		return true
	}
	account, err := user.Lookup("libvirt-qemu")
	if err != nil {
		return false
	}
	ownerUID, err := strconv.Atoi(account.Uid)
	if err != nil || uid != ownerUID {
		return false
	}
	ownerGID, err := strconv.Atoi(account.Gid)
	if err == nil && gid == ownerGID {
		return true
	}
	group, err := user.LookupGroup("libvirt-qemu")
	if err != nil {
		return false
	}
	groupGID, err := strconv.Atoi(group.Gid)
	return err == nil && gid == groupGID
}

func verifyRevertMediaOverlay(ctx context.Context, js []managedJournal, spec protocol.VMCreateSpec, expected, actual managedDisk) error {
	if expected.Device != "cdrom" || expected.Readonly == nil || actual.Readonly == nil || expected.Target != actual.Target ||
		expected.Alias == nil || actual.Alias == nil || expected.Alias.Name != actual.Alias.Name {
		return errors.New("reverted read-only media identity changed")
	}
	mediaID := ""
	switch expected.Alias.Name {
	case cdromInstallAlias:
		mediaID = spec.MediaID
	case cdromDriversAlias:
		mediaID = spec.DriversMediaID
	default:
		return errors.New("reverted read-only media is not a managed CDROM")
	}
	if mediaID == "" {
		if expected.Source == nil {
			if actual.Source != nil {
				return errors.New("reverted empty media tray gained a source")
			}
			return nil
		}
		return errors.New("captured read-only media has no owning media identity")
	}
	_, iso, root, err := resolveMediaPath(ctx, js, mediaID)
	if err != nil || expected.Source == nil || expected.Source.File != iso || verifyISOFile(ctx, root, iso) != nil {
		return errors.New("captured read-only media source cannot be verified")
	}
	if actual.Source == nil {
		return errors.New("reverted read-only media source is missing")
	}
	if actual.Source.File == iso {
		return nil
	}
	path := actual.Source.File
	base := strings.TrimSuffix(filepath.Base(iso), filepath.Ext(iso)) + "."
	if filepath.Dir(path) != filepath.Dir(iso) || !strings.HasPrefix(filepath.Base(path), base) ||
		!nativeSnapshotUUID(strings.TrimPrefix(filepath.Base(path), base)) ||
		actual.Driver.Type != "qcow2" || expected.Driver.Type != "raw" {
		return errors.New("reverted read-only media overlay path or format is not libvirt-generated")
	}
	info, err := os.Lstat(path)
	stat, ok := (*syscall.Stat_t)(nil), false
	if err == nil {
		stat, ok = info.Sys().(*syscall.Stat_t)
	}
	if err != nil || !ok || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || stat.Nlink != 1 ||
		!libvirtGeneratedMediaOverlayOwner(int(stat.Uid), int(stat.Gid)) {
		return errors.New("reverted read-only media overlay ownership is unsafe")
	}
	b, err := run(ctx, "qemu-img", "info", "--force-share", "--backing-chain", "--output=json", path)
	if err != nil {
		return err
	}
	var images []map[string]any
	if json.Unmarshal(b, &images) != nil || len(images) != 2 || unsupportedImageMetadata(images, true) {
		return errors.New("reverted read-only media overlay metadata is unsupported")
	}
	layers, err := parseImageChain(path, b)
	if err != nil || len(layers) != 2 || layers[0].Path != path || layers[0].Format != "qcow2" || layers[1].Path != iso || layers[1].Format != "raw" {
		return errors.New("reverted read-only media overlay does not back the captured ISO")
	}
	if _, err = run(ctx, "qemu-img", "check", path); err != nil {
		return errors.New("reverted read-only media overlay failed qemu-img check")
	}
	return nil
}

func (e *ManagedEngine) verifyRevertedNativeSnapshot(ctx context.Context, js []managedJournal, j managedJournal) (string, error) {
	record := j.SnapshotRevert
	if record == nil {
		return "", errors.New("snapshot revert record is unavailable")
	}
	observed, currentXML, err := e.observeSnapshotRevert(ctx, js, j)
	if err != nil {
		return "", err
	}
	currentDigest, err := snapshotDefinitionDigest(currentXML)
	if err != nil || currentDigest != observed.DefinitionSHA256 {
		return "", errors.New("reverted VM definition projection is inconsistent")
	}
	snapshot, raw, err := readManagedNativeSnapshotXML(ctx, j.Command.VM.ID, managedSnapshotNativeName(record.TargetSnapshotID))
	if err != nil || snapshot.Name != managedSnapshotNativeName(record.TargetSnapshotID) {
		return "", errors.New("reverted native snapshot identity changed")
	}
	if record.TargetNativeIdentity != nil {
		if snapshot.Description != record.TargetNativeIdentity.Description || snapshot.CreationTime != record.TargetNativeIdentity.CreationTime ||
			snapshot.Parent.Name != record.TargetNativeIdentity.ParentName {
			return "", errors.New("revert changed immutable native snapshot metadata")
		}
	} else {
		seconds, secondsErr := strconv.ParseInt(snapshot.CreationTime, 10, 64)
		if secondsErr != nil || snapshot.Parent.Name != "" || snapshot.Description != j.Command.Snapshot.Target.Description ||
			absDuration(time.Unix(seconds, 0).Sub(j.Command.Snapshot.Target.CreatedAt)) > 2*time.Minute {
			return "", errors.New("revert target metadata cannot be bounded to its captured point")
		}
	}
	var saved managedDomain
	savedXML := []byte(snapshot.savedDefinition())
	if len(savedXML) == 0 || xml.Unmarshal(savedXML, &saved) != nil || saved.UUID != j.Command.VM.ID ||
		validateSavedDefinition(savedXML, record.TargetDomain) != nil {
		return "", errors.New("reverted snapshot saved definition differs from the captured target")
	}
	savedDigest, err := snapshotDefinitionDigest(savedXML)
	targetDigest, targetErr := snapshotDefinitionDigest(record.TargetDomain)
	if err != nil || targetErr != nil || savedDigest != targetDigest {
		return "", errors.New("reverted snapshot saved configuration changed")
	}
	if len(record.ResultDomain) != 0 {
		digest := sha256.Sum256(raw)
		if hex.EncodeToString(digest[:]) != record.TargetNativeXMLSHA256 {
			return "", errors.New("Core-driven revert changed retained native snapshot metadata")
		}
		for i, disk := range record.Target.Disks {
			tip, err := snapshotRevertTip(j.Command, disk)
			if err != nil || observed.Disks[i].Source != tip {
				return "", errors.New("reverted snapshot writable disk projection changed")
			}
			captured := managedDisk{Source: &sourceXML{File: disk.Source}}
			if err := verifyRevertTip(ctx, captured, tip); err != nil {
				return "", err
			}
		}
		return hex.EncodeToString(digest[:]), nil
	}
	var current managedDomain
	if xml.Unmarshal(currentXML, &current) != nil {
		return "", errors.New("reverted current definition is invalid")
	}
	writable := make(map[string]string, len(observed.Disks))
	for _, disk := range observed.Disks {
		writable[disk.Target] = disk.Source
	}
	currentByTarget := make(map[string]managedDisk, len(current.Devices.Disks))
	for _, disk := range current.Devices.Disks {
		currentByTarget[disk.Target.Dev] = disk
	}
	savedByTarget := make(map[string]managedDisk, len(saved.Devices.Disks))
	for _, disk := range saved.Devices.Disks {
		savedByTarget[disk.Target.Dev] = disk
	}
	metadata := make(map[string]struct {
		snapshot string
		source   string
		format   string
	}, len(snapshot.Disks))
	for _, disk := range snapshot.Disks {
		if _, exists := metadata[disk.Name]; exists {
			return "", errors.New("reverted native snapshot repeats a disk target")
		}
		metadata[disk.Name] = struct {
			snapshot string
			source   string
			format   string
		}{disk.Snapshot, disk.Source.File, disk.Driver.Type}
	}
	revertByTarget := make(map[string]struct {
		snapshot string
		source   string
		format   string
	}, len(snapshot.RevertDisks))
	for _, disk := range snapshot.RevertDisks {
		if _, exists := revertByTarget[disk.Name]; exists {
			return "", errors.New("reverted native snapshot repeats a revert-disk target")
		}
		revertByTarget[disk.Name] = struct {
			snapshot string
			source   string
			format   string
		}{disk.Snapshot, disk.Source.File, disk.Driver.Type}
	}
	if len(metadata) != len(savedByTarget) {
		return "", errors.New("reverted native snapshot disk set differs from the captured VM")
	}
	for target, want := range savedByTarget {
		got, exists := metadata[target]
		live, liveExists := currentByTarget[target]
		if !exists || !liveExists {
			return "", errors.New("reverted native snapshot omits a captured disk")
		}
		if want.Readonly == nil && want.Device != "cdrom" && snapshotRevertUsesCoreTips(*record) {
			index := snapshotTargetIndex(record.Target, target)
			if index < 0 || got.snapshot != "external" {
				return "", errors.New("reverted snapshot writable disk projection changed")
			}
			tip, tipErr := snapshotRevertTip(j.Command, record.Target.Disks[index])
			if tipErr != nil || diskFile(live) != tip || writable[target] != tip {
				return "", errors.New("reverted snapshot writable disk projection changed")
			}
			if err := verifyRevertTip(ctx, want, tip); err != nil {
				return "", err
			}
			continue
		}
		if want.Readonly == nil && want.Device != "cdrom" {
			expectedSource, expectedFormat := got.source, got.format
			if revert, ok := revertByTarget[target]; ok {
				// Libvirt records the post-revert writable tip under <revertDisks>; the
				// <disks> source stays the capture-time overlay name.
				if revert.snapshot != "external" || revert.format != "qcow2" || revert.source == "" {
					return "", errors.New("reverted native snapshot writable disk projection changed")
				}
				expectedSource, expectedFormat = revert.source, revert.format
			}
			if live.Source == nil || got.snapshot != "external" || expectedSource != live.Source.File || expectedFormat != "qcow2" || writable[target] != live.Source.File {
				return "", errors.New("reverted native snapshot writable disk projection changed")
			}
			if _, ok := revertByTarget[target]; ok {
				if err := verifyLibvirtRevertDiskOverlay(ctx, want, live.Source.File); err != nil {
					return "", err
				}
			}
			continue
		}
		if got.snapshot != "no" && got.snapshot != "external" {
			return "", errors.New("reverted native snapshot read-only disk mode changed")
		}
		if got.snapshot == "external" {
			if live.Source == nil || got.source != live.Source.File || verifyRevertMediaOverlay(ctx, js, record.CapturedSpec, want, live) != nil {
				return "", errors.New("reverted native snapshot has an unverified read-only media overlay")
			}
		}
	}
	if len(snapshot.RevertDisks) != 0 {
		for _, disk := range snapshot.RevertDisks {
			if disk.Snapshot != "external" {
				continue
			}
			want, ok := savedByTarget[disk.Name]
			if !ok || want.Readonly != nil || want.Device == "cdrom" || disk.Source.File == "" {
				return "", errors.New("reverted native snapshot has an unowned revert-disk reference")
			}
			live, liveExists := currentByTarget[disk.Name]
			if !liveExists || live.Source == nil || live.Source.File != disk.Source.File {
				return "", errors.New("reverted native snapshot revert-disk tip is not current")
			}
		}
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), nil
}

func verifyLibvirtRevertDiskOverlay(ctx context.Context, captured managedDisk, livePath string) error {
	if captured.Source == nil || captured.Source.File == "" || livePath == "" {
		return errors.New("reverted native snapshot writable disk projection changed")
	}
	base := captured.Source.File
	if filepath.Dir(livePath) != filepath.Dir(base) {
		return errors.New("reverted native snapshot writable disk projection changed")
	}
	stem := strings.TrimSuffix(filepath.Base(base), filepath.Ext(base)) + "."
	if !strings.HasPrefix(filepath.Base(livePath), stem) || !nativeSnapshotUUID(strings.TrimPrefix(filepath.Base(livePath), stem)) {
		return errors.New("reverted native snapshot writable disk projection changed")
	}
	info, err := os.Lstat(livePath)
	stat, ok := (*syscall.Stat_t)(nil), false
	if err == nil {
		stat, ok = info.Sys().(*syscall.Stat_t)
	}
	if err != nil || !ok || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || stat.Nlink != 1 ||
		!libvirtGeneratedMediaOverlayOwner(int(stat.Uid), int(stat.Gid)) {
		return errors.New("reverted native snapshot writable disk projection changed")
	}
	b, err := run(ctx, "qemu-img", "info", "--force-share", "--backing-chain", "--output=json", livePath)
	if err != nil {
		return err
	}
	layers, err := parseImageChain(livePath, b)
	if err != nil || len(layers) < 2 || layers[0].Path != livePath || layers[0].Format != "qcow2" || layers[1].Path != base {
		return errors.New("reverted native snapshot writable disk projection changed")
	}
	if _, err = run(ctx, "qemu-img", "check", livePath); err != nil {
		return errors.New("reverted native snapshot writable disk projection changed")
	}
	return nil
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

func (e *ManagedEngine) RevertStoppedSnapshot(
	ctx context.Context,
	command protocol.Command,
	reserve func(context.Context, protocol.Command, string, protocol.VMCreateSpec) (protocol.ClusterVMRecoveryReservation, error),
	settle func(context.Context, protocol.ClusterVMRecoveryEvidence) error,
) (protocol.Result, error) {
	result := protocol.Result{OperationID: command.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	if err := validateManagedSnapshotRevertRequest(command); err != nil || reserve == nil || settle == nil || e == nil || e.stateDir == "" {
		return result, errors.New("invalid stopped snapshot revert operation")
	}
	return e.revertStoppedSnapshot(ctx, command, reserve, settle, result)
}

func (e *ManagedEngine) snapshotRevertArtifactPaths(ctx context.Context, record managedSnapshotRevertRecord) error {
	for _, artifact := range record.Firmware {
		for _, path := range []string{artifact.TemporaryPath, artifact.PreviousPath} {
			exists := false
			if _, _, ok := lvmVolumeOf(path); ok {
				var err error
				if exists, err = lvmVolumeExists(ctx, path); err != nil {
					return err
				}
			} else if _, err := os.Lstat(path); err == nil {
				exists = true
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if exists {
				return errors.New("snapshot revert firmware staging path already exists")
			}
		}
	}
	return nil
}

func (e *ManagedEngine) observeSnapshotRevert(ctx context.Context, js []managedJournal, j managedJournal) (managedSnapshotObservation, []byte, error) {
	record := j.SnapshotRevert
	if record == nil {
		return managedSnapshotObservation{}, nil, errors.New("snapshot revert intent is unavailable")
	}
	state, err := managedSnapshotProbe(ctx, "domstate", j.Command.VM.ID)
	if err != nil {
		return managedSnapshotObservation{}, nil, err
	}
	if strings.TrimSpace(string(state)) != "shut off" {
		return managedSnapshotObservation{}, nil, errors.New("VM must remain stopped during snapshot revert")
	}
	info, err := managedSnapshotProbe(ctx, "dominfo", j.Command.VM.ID)
	if err != nil {
		return managedSnapshotObservation{}, nil, err
	}
	if !autostartDisabled(info) {
		return managedSnapshotObservation{}, nil, errors.New("VM native autostart must remain disabled during snapshot revert")
	}
	raw, err := managedSnapshotProbe(ctx, "dumpxml", j.Command.VM.ID, "--inactive")
	if err != nil {
		return managedSnapshotObservation{}, nil, err
	}
	if record.ObservedAfter != nil && !slices.Equal(raw, record.ObservedDomain) {
		return managedSnapshotObservation{}, nil, errors.New("reverted VM definition differs from its completed observation")
	}
	var actual, expected managedDomain
	expectedDomain := record.TargetDomain
	if len(record.ResultDomain) != 0 {
		expectedDomain = record.ResultDomain
	}
	if xml.Unmarshal(raw, &actual) != nil || xml.Unmarshal(expectedDomain, &expected) != nil || actual.UUID != j.Command.VM.ID || expected.UUID != j.Command.VM.ID {
		return managedSnapshotObservation{}, nil, errors.New("snapshot revert VM definition is invalid")
	}
	expected.Name = record.ResultSpec.Name
	if err := verifyManagedDiskHeads(actual, managedSnapshotTargets(record.Target), managedSnapshotSources(actual, record.Target)); err != nil {
		return managedSnapshotObservation{}, nil, err
	}
	sources := managedSnapshotSources(actual, record.Target)
	if len(sources) != len(record.Target.Disks) {
		return managedSnapshotObservation{}, nil, errors.New("reverted VM writable disk set differs from the retained point")
	}
	if len(record.ResultDomain) != 0 {
		for i, disk := range record.Target.Disks {
			tip, err := snapshotRevertTip(j.Command, disk)
			if err != nil || sources[i] != tip {
				return managedSnapshotObservation{}, nil, errors.New("reverted VM does not use this operation's writable tips")
			}
		}
	}
	actualByTarget := make(map[string]managedDisk, len(actual.Devices.Disks))
	for _, disk := range actual.Devices.Disks {
		actualByTarget[disk.Target.Dev] = disk
	}
	for i := range expected.Devices.Disks {
		disk := &expected.Devices.Disks[i]
		if disk.Readonly != nil || disk.Device == "cdrom" {
			if len(record.ResultDomain) != 0 {
				// Current media is exact operator state, not a request to create
				// libvirt's historical ISO-backed revert overlays.
				continue
			}
			live, ok := actualByTarget[disk.Target.Dev]
			if !ok || verifyRevertMediaOverlay(ctx, js, record.CapturedSpec, *disk, live) != nil {
				return managedSnapshotObservation{}, nil, errors.New("reverted read-only media differs from the captured point")
			}
			if live.Source != nil {
				if disk.Source == nil {
					disk.Source = &sourceXML{}
				}
				disk.Source.File = live.Source.File
			} else {
				disk.Source = nil
			}
			disk.Driver.Type = live.Driver.Type
			continue
		}
		index := snapshotTargetIndex(record.Target, disk.Target.Dev)
		if index < 0 || disk.Source == nil {
			return managedSnapshotObservation{}, nil, errors.New("captured VM definition has an unmanaged writable disk")
		}
		if disk.Type == "block" {
			disk.Source.Dev = sources[index]
		} else {
			disk.Source.File = sources[index]
		}
	}
	expectedXML, err := xml.MarshalIndent(expected, "", "  ")
	if err != nil || validateManagedDefinition(raw, expectedXML) != nil {
		return managedSnapshotObservation{}, nil, errors.New("reverted VM definition differs from the captured point")
	}
	definitionDigest, err := snapshotDefinitionDigest(raw)
	if err != nil {
		return managedSnapshotObservation{}, nil, err
	}
	observation := managedSnapshotObservation{DomainState: "shut off", DefinitionSHA256: definitionDigest}
	synthetic := j
	vm := record.ResultSpec
	synthetic.Command.VM = &vm
	synthetic.Command.Kind = "vm-update"
	synthetic.Targets = managedSnapshotTargets(record.Target)
	synthetic.Disks = sources
	synthetic.DiskChains = make([][]string, len(sources))
	// Use the retained chain as the expectation. The managed verifier takes
	// exclusive LV access before opening the stopped VM's disk images.
	for i, target := range record.Target.Disks {
		storage, access, err := managedStorageByID(ctx, js, target.StorageID, 0)
		if err != nil {
			return managedSnapshotObservation{}, nil, errors.New("snapshot revert storage cannot be verified")
		}
		identity, err := snapshotStorageIdentityDigest(storage, access)
		if err != nil || identity != target.StorageIdentitySHA256 || effectiveStorageGeneration(storage) != target.StorageGeneration {
			return managedSnapshotObservation{}, nil, errors.New("snapshot revert storage identity or generation changed")
		}
		synthetic.DiskChains[i] = append([]string{sources[i]}, target.Layers...)
		observation.Disks = append(observation.Disks, managedSnapshotDiskObservation{
			Target: target.Target, StorageID: target.StorageID, StorageGeneration: target.StorageGeneration,
			StorageIdentitySHA256: target.StorageIdentitySHA256, Source: sources[i], Layers: synthetic.DiskChains[i],
		})
	}
	if _, err := verifyManagedDiskChains(ctx, js, synthetic); err != nil {
		return managedSnapshotObservation{}, nil, err
	}
	return observation, raw, nil
}

// revertedTargets reads the drive names of a reverted VM from its definition. A disk added or moved
// to another bus since the VM was created is not named as a new VM's would be.
func revertedTargets(observation managedSnapshotObservation, raw []byte) (targets []string, media, drivers string) {
	var domain managedDomain
	_ = xml.Unmarshal(raw, &domain)
	drives := cdromDrives(domain)
	if drive := drives[protocol.InstallDrive]; drive != nil {
		media = drive.Target.Dev
	}
	if drive := drives[protocol.DriversDrive]; drive != nil {
		drivers = drive.Target.Dev
	}
	return managedSnapshotTargets(observation), media, drivers
}

func managedSnapshotTargets(observation managedSnapshotObservation) []string {
	targets := make([]string, len(observation.Disks))
	for i, disk := range observation.Disks {
		targets[i] = disk.Target
	}
	return targets
}

func managedSnapshotSources(domain managedDomain, observation managedSnapshotObservation) []string {
	sources := make([]string, 0, len(observation.Disks))
	for _, target := range managedSnapshotTargets(observation) {
		for _, disk := range domain.Devices.Disks {
			if disk.Target.Dev == target && disk.Readonly == nil && disk.Device != "cdrom" && disk.Source != nil {
				sources = append(sources, diskFile(disk))
				break
			}
		}
	}
	return sources
}

func snapshotTargetIndex(observation managedSnapshotObservation, target string) int {
	for i, disk := range observation.Disks {
		if disk.Target == target {
			return i
		}
	}
	return -1
}

func (e *ManagedEngine) verifySnapshotRevertBefore(ctx context.Context, js []managedJournal, j managedJournal) error {
	record := j.SnapshotRevert
	if record == nil || j.Command.VM == nil {
		return errors.New("snapshot revert before-state is unavailable")
	}
	current, err := managedCurrent(js, j.Command.VM.ID)
	if err != nil || current.Command.VM == nil || !reflect.DeepEqual(current.Command.VM, j.Command.VM) {
		return errors.New("current VM definition changed after snapshot revert reservation")
	}
	observed, _, raw, err := e.observeManagedSnapshot(ctx, js, current, false)
	match, digestErr := snapshotObservationDigestsMatch(observed, record.Before)
	if err != nil || digestErr != nil || !match {
		return errors.New("current VM disk state changed after snapshot revert reservation")
	}
	if err := validateManagedDefinition(raw, record.BeforeDomain, j.Command.VM.USBDevices); err != nil {
		return errors.New("current VM definition changed after snapshot revert reservation")
	}
	name, err := snapshotRevertCurrentName(ctx, j.Command.VM.ID)
	if err != nil || name != record.CurrentSnapshotBefore {
		return errors.New("current native snapshot changed after snapshot revert reservation")
	}
	if err := e.verifySnapshotRevertTargetJournal(ctx, j.Command, *record); err != nil {
		return err
	}
	return e.verifySnapshotRevertFirmware(ctx, *record, false)
}

func (e *ManagedEngine) stageSnapshotRevertFirmware(ctx context.Context, record *managedSnapshotRevertRecord) error {
	for i := range record.Firmware {
		artifact := &record.Firmware[i]
		manifest, err := managedSnapshotManifest(ctx, artifact.TemporaryPath)
		if err == nil && manifest.Exists {
			if !snapshotManifestsEqual(manifest, artifact.TargetManifest) {
				return errors.New("snapshot revert firmware staging file conflicts with the retained point")
			}
			continue
		}
		if err != nil {
			return err
		}
		copied, err := copyManagedSnapshotFirmware(ctx, artifact.TargetPath, artifact.TemporaryPath)
		if err != nil || !snapshotManifestsEqual(copied, artifact.TargetManifest) {
			return errors.New("could not stage the retained firmware state")
		}
	}
	return nil
}

func (e *ManagedEngine) applySnapshotRevertFirmware(ctx context.Context, record *managedSnapshotRevertRecord) error {
	for i := range record.Firmware {
		artifact := &record.Firmware[i]
		source, sourceErr := managedSnapshotManifest(ctx, artifact.SourcePath)
		previous, previousErr := managedSnapshotManifest(ctx, artifact.PreviousPath)
		temporary, temporaryErr := managedSnapshotManifest(ctx, artifact.TemporaryPath)
		if sourceErr != nil || previousErr != nil || temporaryErr != nil {
			return errors.Join(sourceErr, previousErr, temporaryErr)
		}
		if source.Exists && snapshotManifestsEqual(source, artifact.TargetManifest) {
			if previous.Exists && !snapshotManifestsEqual(previous, artifact.BeforeManifest) {
				return errors.New("snapshot revert firmware predecessor cannot be verified")
			}
			continue
		}
		if source.Exists && snapshotManifestsEqual(source, artifact.BeforeManifest) && !previous.Exists {
			if err := renameFirmwareState(ctx, artifact.SourcePath, artifact.PreviousPath); err != nil {
				return err
			}
			if err := syncFirmwareStateDir(artifact.SourcePath); err != nil {
				return err
			}
			previous, previousErr = managedSnapshotManifest(ctx, artifact.PreviousPath)
			source, sourceErr = managedSnapshotManifest(ctx, artifact.SourcePath)
		}
		if sourceErr != nil || source.Exists || previousErr != nil || !previous.Exists || !snapshotManifestsEqual(previous, artifact.BeforeManifest) ||
			!temporary.Exists || !snapshotManifestsEqual(temporary, artifact.TargetManifest) {
			return errors.New("snapshot revert firmware state is mixed or ambiguous")
		}
		if err := renameFirmwareState(ctx, artifact.TemporaryPath, artifact.SourcePath); err != nil {
			return err
		}
		if err := syncFirmwareStateDir(artifact.SourcePath); err != nil {
			return err
		}
		restored, restoredErr := managedSnapshotManifest(ctx, artifact.SourcePath)
		if restoredErr != nil || !snapshotManifestsEqual(restored, artifact.TargetManifest) {
			return errors.New("restored firmware state differs from the selected point")
		}
	}
	return nil
}

// finishSnapshotRevertFirmware completes the firmware swap of a revert that took effect: each
// state not yet the point's is staged and swapped in as the revert itself does it.
func (e *ManagedEngine) finishSnapshotRevertFirmware(ctx context.Context, record managedSnapshotRevertRecord) error {
	pending := record
	pending.Firmware = nil
	for _, artifact := range record.Firmware {
		source, err := managedSnapshotManifest(ctx, artifact.SourcePath)
		if err != nil {
			return err
		}
		if !source.Exists || !snapshotManifestsEqual(source, artifact.TargetManifest) {
			pending.Firmware = append(pending.Firmware, artifact)
		}
	}
	if err := e.stageSnapshotRevertFirmware(ctx, &pending); err != nil {
		return err
	}
	return e.applySnapshotRevertFirmware(ctx, &pending)
}

// rollbackSnapshotRevertFirmware puts back the firmware state of a revert that did not take
// effect: the state set aside returns under the VM's name, and the point's staged copies go.
func rollbackSnapshotRevertFirmware(ctx context.Context, record managedSnapshotRevertRecord) error {
	for _, artifact := range record.Firmware {
		source, sourceErr := managedSnapshotManifest(ctx, artifact.SourcePath)
		previous, previousErr := managedSnapshotManifest(ctx, artifact.PreviousPath)
		if err := errors.Join(sourceErr, previousErr); err != nil {
			return err
		}
		if previous.Exists {
			if !snapshotManifestsEqual(previous, artifact.BeforeManifest) || source.Exists && !snapshotManifestsEqual(source, artifact.TargetManifest) {
				return errors.New("snapshot revert firmware state " + artifact.SourcePath + " is mixed or ambiguous; inspect it")
			}
			// The point's copy swapped in goes first; the point keeps its own at TargetPath.
			if err := removeFirmwareState(ctx, artifact.SourcePath); err != nil {
				return err
			}
			if err := renameFirmwareState(ctx, artifact.PreviousPath, artifact.SourcePath); err != nil {
				return err
			}
			if err := syncFirmwareStateDir(artifact.SourcePath); err != nil {
				return err
			}
		} else if !source.Exists || !snapshotManifestsEqual(source, artifact.BeforeManifest) {
			return errors.New("snapshot revert firmware state " + artifact.SourcePath + " differs from the one the revert started from; inspect it")
		}
		temporary, err := managedSnapshotManifest(ctx, artifact.TemporaryPath)
		if err != nil {
			return err
		}
		if temporary.Exists && !snapshotManifestsEqual(temporary, artifact.TargetManifest) {
			return errors.New("snapshot revert firmware staging " + artifact.TemporaryPath + " differs from the point; inspect it")
		}
		if err = removeFirmwareState(ctx, artifact.TemporaryPath); err != nil {
			return err
		}
	}
	return nil
}

// removeSnapshotRevertFirmwareCopies removes the firmware state a revert set aside and the copy
// of the point's state it staged, once the revert completed: only a rollback puts the set-aside
// state back, and a completed revert never rolls back. A replay after the swap but before the
// completed journal stages the copy again and finds the point's state already in place, so the
// copy is never consumed. Like the replaced heads both go again on each replay until the revert
// settles.
func removeSnapshotRevertFirmwareCopies(ctx context.Context, record managedSnapshotRevertRecord) error {
	for _, artifact := range record.Firmware {
		for _, path := range []string{artifact.PreviousPath, artifact.TemporaryPath} {
			if err := removeFirmwareState(ctx, path); err != nil {
				return err
			}
		}
	}
	return nil
}

// snapshotRevertGuard identifies the caller-owned lock across local settlement callbacks.
type snapshotRevertGuard struct{ stateDir, vmID string }

func (e *ManagedEngine) releaseRevertVolumes(ctx context.Context, vmID string) {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	e.releaseVMVolumes(cleanup, vmID)
}

func (e *ManagedEngine) revertStoppedSnapshot(
	ctx context.Context,
	command protocol.Command,
	reserve func(context.Context, protocol.Command, string, protocol.VMCreateSpec) (protocol.ClusterVMRecoveryReservation, error),
	settle func(context.Context, protocol.ClusterVMRecoveryEvidence) error,
	result protocol.Result,
) (protocol.Result, error) {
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
	ctx = context.WithValue(ctx, snapshotRevertGuard{e.stateDir, command.VM.ID}, true)
	defer e.releaseRevertVolumes(ctx, command.VM.ID)
	inFlight.Lock()
	if inFlight.ids[command.OperationID] {
		inFlight.Unlock()
		return result, errors.New("snapshot revert operation is already running")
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
			result.Error = "the VM changed since this revert was requested; refresh and try again"
			return result, nil
		}
		now := time.Now().UTC()
		j = managedJournal{Command: command, Result: protocol.Result{OperationID: command.OperationID, Status: "pending", ObservedAt: now},
			Stage: "snapshot-revert-preflight", RecoveryStage: "preflight", SnapshotRevert: &managedSnapshotRevertRecord{TargetSnapshotID: command.Snapshot.SnapshotID, CreatedAt: now}}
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
				err = errors.New("snapshot revert current VM definition changed")
			} else {
				targetJournal, targetErr := e.snapshotRevertSource(js, *command.Snapshot.Target)
				if targetErr != nil {
					err = targetErr
				} else {
					record, intentErr := e.snapshotRevertIntent(ctx, command, js, current, targetJournal)
					err = intentErr
					if err == nil {
						j.SnapshotRevert = &record
						j.Domain = append([]byte(nil), current.Domain...)
						j.Disks, j.DiskChains = append([]string(nil), current.Disks...), cloneDiskChains(current.DiskChains)
						j.Targets, j.MediaTarget, j.DriversTarget = append([]string(nil), current.Targets...), current.MediaTarget, current.DriversTarget
					}
				}
			}
		}
		if err != nil {
			return e.failSnapshotPreflight(ctx, result, command.OperationID, err)
		}
		j.RecoveryStage, j.Stage = "local-intent", "snapshot-revert-local-intent"
		if err = e.saveSnapshotUnderLock(ctx, j, false); err != nil {
			return result, err
		}
	}
	if j.SnapshotRevert == nil || validateManagedSnapshotRevertRecord(command, *j.SnapshotRevert) != nil {
		return e.snapshotAttention(ctx, j, errors.New("snapshot revert journal intent is invalid"))
	}
	js, err = e.journals()
	if err != nil {
		return e.snapshotAttention(ctx, j, err)
	}
	if _, err := e.snapshotRevertSource(js, *command.Snapshot.Target); err != nil {
		return e.snapshotAttention(ctx, j, errors.New("selected snapshot capture journal changed"))
	}
	if j.RecoveryStage == "native" && j.SnapshotRevert.ObservedTargetNativeXMLSHA256 == "" {
		if err := e.verifySnapshotRevertTargetJournalBytes(command, *j.SnapshotRevert); err != nil {
			return e.snapshotAttention(ctx, j, err)
		}
	} else if err := e.verifySnapshotRevertTargetJournal(ctx, command, *j.SnapshotRevert); err != nil {
		return e.snapshotAttention(ctx, j, err)
	}
	if j.RecoveryStage == "completed" || j.RecoveryStage == "failed-before-effects" {
		if j.RecoveryStage == "completed" {
			if err := e.verifySnapshotRevertCompleted(ctx, j); err != nil {
				return e.snapshotAttention(ctx, j, err)
			}
			if err := removeReplacedRevertHeads(ctx, command.VM.ID, j.SnapshotRevert.ReplacedHeads, js); err != nil {
				return e.snapshotAttention(ctx, j, err)
			}
			if err := removeSnapshotRevertFirmwareCopies(ctx, *j.SnapshotRevert); err != nil {
				return e.snapshotAttention(ctx, j, err)
			}
		}
		return e.settleSnapshotRevert(ctx, j, settle)
	}

	intent, err := managedSnapshotRevertIntentDigest(command, *j.SnapshotRevert)
	if err != nil {
		return e.snapshotAttention(ctx, j, err)
	}
	if j.RecoveryReservation == nil {
		captured := j.SnapshotRevert.CapturedSpec
		reservation, reserveErr := reserve(ctx, command, intent, captured)
		if reserveErr != nil {
			return e.abortSnapshotLocalIntent(ctx, j, reserveErr)
		}
		// Master reservation succeeded: never abort/delete the journal.
		if err := validateManagedSnapshotRevertReservation(command, *j.SnapshotRevert, reservation); err != nil {
			return e.snapshotAttention(ctx, j, err)
		}
		j.RecoveryReservation, j.RecoveryStage, j.Stage = &reservation, "reserved", "snapshot-revert-reserved"
		j.Result.Status, j.Result.Error = "pending", ""
		if err := e.saveSnapshotUnderLock(ctx, j, true); err != nil {
			return e.snapshotAttention(ctx, j, err)
		}
	} else if err := validateManagedSnapshotRevertReservation(command, *j.SnapshotRevert, *j.RecoveryReservation); err != nil {
		return e.snapshotAttention(ctx, j, err)
	}
	targetNative := managedSnapshotNativeName(command.Snapshot.SnapshotID)
	runNative := j.RecoveryStage == "reserved"
	if j.RecoveryStage == "native" && j.SnapshotRevert.ObservedTargetNativeXMLSHA256 == "" {
		if len(j.SnapshotRevert.ResultDomain) != 0 {
			if _, _, observedErr := e.observeSnapshotRevert(ctx, js, j); observedErr == nil {
				// Define can succeed before snapshot-current or its acknowledgement.
				// Complete only the marker; never truncate the already-defined tips.
				if _, err := managedVirsh(ctx, "snapshot-current", command.VM.ID, targetNative); err != nil {
					return e.snapshotAttention(ctx, j, err)
				}
			} else if err := e.verifySnapshotRevertBefore(ctx, js, j); err == nil {
				runNative = true
			} else {
				return e.snapshotAttention(ctx, j, errors.Join(observedErr, err))
			}
		} else {
			currentName, nameErr := snapshotRevertCurrentName(ctx, command.VM.ID)
			if nameErr != nil {
				return e.snapshotAttention(ctx, j, nameErr)
			}
			runNative = currentName != targetNative
		}
	}
	// Reconcile an ambiguous reservation before checking availability again: the master
	// may already hold it. Check before staging firmware whenever a native call is needed,
	// but do not block reconciliation of effects already made.
	if runNative {
		js, err = e.journals()
		if err != nil {
			return e.snapshotAttention(ctx, j, err)
		}
		if err := e.snapshotPlacementNetworks(ctx, js, j.SnapshotRevert.ResultSpec); err != nil {
			return e.snapshotAttention(ctx, j, err)
		}
		if err := placementMedia(ctx, js, j.SnapshotRevert.ResultSpec, false); err != nil {
			return e.snapshotAttention(ctx, j, err)
		}
	}
	if err = e.stageSnapshotRevertFirmware(ctx, j.SnapshotRevert); err != nil {
		return e.snapshotAttention(ctx, j, err)
	}
	var nativeCommandErr error
	if j.RecoveryStage == "reserved" {
		js, err = e.journals()
		if err != nil {
			return e.snapshotAttention(ctx, j, err)
		}
		if err = e.verifySnapshotRevertBefore(ctx, js, j); err != nil {
			return e.snapshotAttention(ctx, j, err)
		}
		j.RecoveryStage, j.Stage = "native", "snapshot-revert-native"
		j.Result.Status, j.Result.Error = "pending", ""
		if err = e.saveSnapshotUnderLock(ctx, j, true); err != nil {
			return result, err
		}
	}
	if runNative {
		nativeCommandErr = runNativeSnapshotRevert(ctx, command, *j.SnapshotRevert)
	}
	js, err = e.journals()
	if err != nil {
		return e.snapshotAttention(ctx, j, errors.Join(nativeCommandErr, err))
	}
	currentName, nameErr := snapshotRevertCurrentName(ctx, command.VM.ID)
	nativeDigest, nativeErr := e.verifyRevertedNativeSnapshot(ctx, js, j)
	// A point already current before the revert keeps that name whatever the native step did,
	// so only the disks show whether a failed step had an effect.
	alreadyCurrent := j.SnapshotRevert.CurrentSnapshotBefore == targetNative
	if nameErr != nil || nativeErr != nil || currentName != targetNative || alreadyCurrent && nativeCommandErr != nil {
		cause := errors.Join(nativeCommandErr, nameErr, nativeErr, errors.New("native snapshot revert outcome is not the exact selected point"))
		if (currentName != targetNative || alreadyCurrent) && j.SnapshotRevert.ObservedTargetNativeXMLSHA256 == "" {
			if failed, failErr := e.failSnapshotRevertBeforeEffects(ctx, j, settle, cause); failErr == nil {
				return failed, nil
			} else if !errors.Is(failErr, errSnapshotRevertEffectsPresent) {
				return failed, failErr
			}
		}
		return e.snapshotAttention(ctx, j, cause)
	}
	j.SnapshotRevert.ObservedTargetNativeXMLSHA256 = nativeDigest
	if err = e.applySnapshotRevertFirmware(ctx, j.SnapshotRevert); err != nil {
		return e.snapshotAttention(ctx, j, err)
	}
	observation, raw, err := e.observeSnapshotRevert(ctx, js, j)
	if err != nil {
		return e.snapshotAttention(ctx, j, err)
	}
	current, currentErr := managedCurrent(js, command.VM.ID)
	if currentErr != nil {
		return e.snapshotAttention(ctx, j, currentErr)
	}
	j.TPMContainer = current.TPMContainer
	j.SnapshotRevert.ObservedAfter, j.SnapshotRevert.ObservedDomain = &observation, append([]byte(nil), raw...)
	j.Disks, j.DiskChains = snapshotObservationProjection(observation)
	j.Domain = append([]byte(nil), raw...)
	targets, mediaTarget, driversTarget := revertedTargets(observation, raw)
	j.CurrentProjection = &managedSnapshotCurrentProjection{
		Spec: j.SnapshotRevert.ResultSpec, Disks: append([]string(nil), j.Disks...),
		DiskChains: cloneDiskChains(j.DiskChains), Domain: append([]byte(nil), raw...),
		Targets: targets, MediaTarget: mediaTarget, DriversTarget: driversTarget,
	}
	retainSnapshotRevertDisks(&j)
	j.RecoveryStage, j.RecoveryOutcome, j.Stage = "completed", "completed", "snapshot-revert-completed"
	j.Result.Status, j.Result.Error = "pending", ""
	if err = e.saveSnapshotUnderLock(ctx, j, true); err != nil {
		return result, err
	}
	if err = removeReplacedRevertHeads(ctx, command.VM.ID, j.SnapshotRevert.ReplacedHeads, append(js, j)); err != nil {
		return e.snapshotAttention(ctx, j, err)
	}
	if err = removeSnapshotRevertFirmwareCopies(ctx, *j.SnapshotRevert); err != nil {
		return e.snapshotAttention(ctx, j, err)
	}
	return e.settleSnapshotRevert(ctx, j, settle)
}

// retainSnapshotRevertDisks gives detached disks the same durable ownership as
// disks removed by an edit. Their complete chains survive point deletion and
// require explicit retained-resource release before an ordinary migration.
func retainSnapshotRevertDisks(j *managedJournal) {
	record := j.SnapshotRevert
	if record == nil || len(record.ResultDomain) == 0 || j.Command.VM == nil {
		return
	}
	for i, disk := range record.Before.Disks {
		current := j.Command.VM.Disks[i]
		if slices.ContainsFunc(record.ResultSpec.Disks, func(d protocol.VMDisk) bool {
			return d.Name == current.Name && d.StorageID == current.StorageID
		}) {
			continue
		}
		if j.RetainedStorage == nil {
			j.RetainedStorage = map[string]string{}
		}
		for _, path := range disk.Layers {
			if !slices.Contains(j.Retained, path) {
				j.Retained = append(j.Retained, path)
			}
			j.RetainedStorage[path] = disk.StorageID
		}
	}
}

func (e *ManagedEngine) verifySnapshotRevertCompleted(ctx context.Context, j managedJournal) error {
	if j.SnapshotRevert == nil || j.SnapshotRevert.ObservedAfter == nil || j.SnapshotRevert.ObservedTargetNativeXMLSHA256 == "" {
		return errors.New("completed snapshot revert lacks native observation")
	}
	js, err := e.journals()
	if err != nil {
		return err
	}
	if err := e.verifySnapshotRevertTargetJournal(ctx, j.Command, *j.SnapshotRevert); err != nil {
		return err
	}
	name, err := snapshotRevertCurrentName(ctx, j.Command.VM.ID)
	if err != nil || name != managedSnapshotNativeName(j.Command.Snapshot.SnapshotID) {
		return errors.New("selected native snapshot is no longer current")
	}
	ctx = withManagedSharedLVMImagePaths(ctx, js, j.Command.VM.ID)
	observed, _, err := e.observeSnapshotRevert(ctx, js, j)
	if err != nil {
		return fmt.Errorf("cannot verify completed snapshot revert: %w", err)
	}
	match, err := snapshotObservationDigestsMatch(observed, *j.SnapshotRevert.ObservedAfter)
	if err != nil || !match {
		return errors.New("completed snapshot revert no longer matches its observed VM state")
	}
	digest, err := e.verifyRevertedNativeSnapshot(ctx, js, j)
	if err != nil || digest != j.SnapshotRevert.ObservedTargetNativeXMLSHA256 {
		return errors.New("selected snapshot metadata changed after revert")
	}
	return e.verifySnapshotRevertFirmware(ctx, *j.SnapshotRevert, true)
}

func (e *ManagedEngine) verifySnapshotRevertTargetJournalBytes(command protocol.Command, record managedSnapshotRevertRecord) error {
	raw, err := readSmall(filepath.Join(e.stateDir, record.TargetSnapshotID+".json"), managedSnapshotJournalLimit)
	if err != nil {
		return errors.New("selected snapshot capture journal is unavailable")
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != record.TargetJournalSHA256 {
		return errors.New("selected snapshot capture journal changed after revert intent")
	}
	if _, err := e.snapshotRevertSourceMust(command, record); err != nil {
		return err
	}
	return nil
}

func (e *ManagedEngine) verifySnapshotRevertTargetJournal(ctx context.Context, command protocol.Command, record managedSnapshotRevertRecord) error {
	if err := e.verifySnapshotRevertTargetJournalBytes(command, record); err != nil {
		return err
	}
	if _, err := e.snapshotRevertSourceMust(command, record); err != nil {
		return err
	}
	if record.ObservedTargetNativeXMLSHA256 != "" {
		live, err := snapshotRevertNativeXMLDigest(ctx, command.VM.ID, managedSnapshotNativeName(record.TargetSnapshotID))
		if err != nil || live != record.ObservedTargetNativeXMLSHA256 {
			return errors.New("selected native snapshot metadata changed after revert")
		}
		if record.TargetNativeIdentity == nil {
			return nil
		}
		snapshot, _, err := readManagedNativeSnapshotXML(ctx, command.VM.ID, managedSnapshotNativeName(record.TargetSnapshotID))
		if err != nil || snapshot.Description != record.TargetNativeIdentity.Description ||
			snapshot.CreationTime != record.TargetNativeIdentity.CreationTime ||
			snapshot.Parent.Name != record.TargetNativeIdentity.ParentName {
			return errors.New("immutable native snapshot identity changed after revert")
		}
		return nil
	}
	// The intent bound the point's metadata as it then was: the capture's projection, or what the
	// point's latest settled revert or the VM's adoption here observed. libvirt's revert of a
	// file-backed point with no children rewrites its disks to the layer it starts over it, so the
	// capture's projection no longer holds for a second revert; only a change since the
	// intent is refused.
	live, err := snapshotRevertNativeXMLDigest(ctx, command.VM.ID, managedSnapshotNativeName(record.TargetSnapshotID))
	if err != nil || live != record.TargetNativeXMLSHA256 {
		return errors.New("selected native snapshot metadata changed after revert intent")
	}
	return nil
}

func (e *ManagedEngine) snapshotRevertSourceMust(command protocol.Command, record managedSnapshotRevertRecord) (managedJournal, error) {
	js, err := e.journals()
	if err != nil {
		return managedJournal{}, err
	}
	return e.snapshotRevertSource(js, *command.Snapshot.Target)
}

func (e *ManagedEngine) verifySnapshotRevertFirmware(ctx context.Context, record managedSnapshotRevertRecord, target bool) error {
	for _, artifact := range record.Firmware {
		manifest, err := managedSnapshotManifest(ctx, artifact.SourcePath)
		want := artifact.BeforeManifest
		if target {
			want = artifact.TargetManifest
		}
		if err != nil || !snapshotManifestsEqual(manifest, want) {
			return errors.New("paired snapshot firmware does not match the recorded state")
		}
	}
	return nil
}

func (e *ManagedEngine) settleSnapshotRevert(ctx context.Context, j managedJournal, settle func(context.Context, protocol.ClusterVMRecoveryEvidence) error) (protocol.Result, error) {
	if j.RecoveryReservation == nil || j.RecoveryStage != "completed" && j.RecoveryStage != "failed-before-effects" {
		return protocol.Result{OperationID: j.Command.OperationID, Status: "needs_attention", Error: "the cluster master has not finished recording this revert; retry it"}, nil
	}
	evidence, err := e.ClusterVMRecoveryEvidence(ctx, *j.RecoveryReservation)
	if err != nil {
		return e.snapshotAttention(ctx, j, err)
	}
	raw, err := readSmall(filepath.Join(e.stateDir, j.Command.OperationID+".json"), managedSnapshotJournalLimit)
	digest := sha256.Sum256(raw)
	if err != nil || hex.EncodeToString(digest[:]) != evidence.JournalSHA256 {
		return protocol.Result{OperationID: j.Command.OperationID, Status: "needs_attention", Error: "this host's revert record changed after the cluster master recorded it; retry it"}, nil
	}
	if err = settle(ctx, evidence); err != nil {
		return protocol.Result{OperationID: j.Command.OperationID, Status: "needs_attention", Error: "the cluster master has not confirmed this revert yet; retry it"}, nil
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
		return protocol.Result{OperationID: j.Command.OperationID, Status: "needs_attention", Error: "this host's revert record changed before the cluster master confirmed it; retry it"}, nil
	}
	markSnapshotSettled(&latest)
	if err = e.saveSnapshotJournal(latest); err != nil {
		return protocol.Result{OperationID: j.Command.OperationID, Status: "needs_attention", Error: err.Error()}, nil
	}
	return latest.Result, nil
}

var errSnapshotRevertEffectsPresent = errors.New("snapshot revert left native effects")

func (e *ManagedEngine) failSnapshotRevertBeforeEffects(ctx context.Context, j managedJournal, settle func(context.Context, protocol.ClusterVMRecoveryEvidence) error, cause error) (protocol.Result, error) {
	if j.SnapshotRevert == nil || j.SnapshotRevert.ObservedTargetNativeXMLSHA256 != "" || j.SnapshotRevert.ObservedAfter != nil ||
		len(j.SnapshotRevert.ObservedDomain) != 0 || j.CurrentProjection != nil {
		return protocol.Result{}, errSnapshotRevertEffectsPresent
	}
	js, err := e.journals()
	if err != nil {
		return protocol.Result{}, err
	}
	current, err := managedCurrent(js, j.Command.VM.ID)
	if err != nil {
		return protocol.Result{}, err
	}
	observed, _, _, err := e.observeManagedSnapshot(ctx, js, current, false)
	if err != nil {
		return protocol.Result{}, err
	}
	match, digestErr := snapshotObservationDigestsMatch(observed, j.SnapshotRevert.Before)
	if digestErr != nil || !match {
		return protocol.Result{}, errSnapshotRevertEffectsPresent
	}
	if snapshotRevertUsesCoreTips(*j.SnapshotRevert) {
		if err := removeRevertTips(ctx, j.Command, *j.SnapshotRevert); err != nil {
			return protocol.Result{}, err
		}
	}
	// The firmware swap runs only after the native step took effect, so the VM keeps its own
	// state; the point's copies staged for it go.
	if err := rollbackSnapshotRevertFirmware(ctx, *j.SnapshotRevert); err != nil {
		return protocol.Result{}, err
	}
	j.SnapshotRevert.ObservedAfter = nil
	j.SnapshotRevert.ObservedDomain = nil
	j.SnapshotRevert.ObservedTargetNativeXMLSHA256 = ""
	j.CurrentProjection = nil
	j.RecoveryStage, j.RecoveryOutcome, j.Stage = "failed-before-effects", "failed-before-effects", "snapshot-revert-failed-before-effects"
	j.Result.Status, j.Result.Error = "pending", cause.Error()
	if err := e.saveSnapshotUnderLock(ctx, j, true); err != nil {
		return j.Result, err
	}
	return e.settleSnapshotRevert(ctx, j, settle)
}

// renameFirmwareState swaps firmware state by name: lvrename for an NVRAM volume or TPM
// container volume, rename for a file or directory. A TPM container is unmounted first, so the
// VM's state directory never shows a container under its old name.
func renameFirmwareState(ctx context.Context, from, to string) error {
	if tpmContainer(from) {
		if err := unmountTPMContainerPath(ctx, from); err != nil {
			return err
		}
	}
	if vg, name, ok := lvmVolumeOf(from); ok {
		toGroup, newName, ok := lvmVolumeOf(to)
		if !ok || toGroup != vg {
			return errors.New("firmware volumes must stay in their volume group")
		}
		_, err := nativeRun(ctx, "lvrename", vg, name, newName)
		return err
	}
	return os.Rename(from, to)
}

func syncFirmwareStateDir(path string) error {
	if _, _, ok := lvmVolumeOf(path); ok {
		return nil // lvrename commits the volume group metadata itself
	}
	return syncManagedDir(filepath.Dir(path))
}
