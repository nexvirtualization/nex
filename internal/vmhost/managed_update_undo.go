// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// unansweredError marks a libvirt call that ended without the daemon's answer: it may still run.
type unansweredError struct{ error }

func (e unansweredError) Unwrap() error { return e.error }

// changeVirsh is managedVirsh for a call that changes a VM: its error tells whether libvirt answered.
func changeVirsh(ctx context.Context, args ...string) error {
	_, err := managedVirshEnv(ctx, libvirtErrorLog, args...)
	if err != nil && !libvirtAnswered(err) {
		return unansweredError{err}
	}
	return err
}

// editNotSaved is the task error of an edit that failed with cause and left the VM as it was.
func editNotSaved(cause error) string {
	const kept = "The change was not saved. The VM keeps its previous settings. "
	var failed *commandError
	if errors.As(cause, &failed) && failed.reason != "" {
		return kept + "The host said: " + strings.TrimPrefix(failed.reason, "error: ")
	}
	return kept + "Reason: " + cause.Error()
}

// undoFailedUpdate puts the VM of the failed edit j back on its previous settings and records the edit
// as failed with cause, so the cluster master releases the VM at once. An edit it cannot undo keeps
// needing attention: Core checks it again.
func (e *ManagedEngine) undoFailedUpdate(ctx context.Context, js []managedJournal, j *managedJournal, cause error) {
	if j.Command.Kind != "vm-update" || j.LiveDiskRequested || j.Result.Status != "needs_attention" || ctx.Err() != nil || errors.As(cause, new(unansweredError)) {
		return
	}
	if err := e.restorePreviousDefinition(ctx, js, *j); err != nil {
		log.Printf("change of VM %s failed and cannot be undone yet: %v", j.Command.VM.ID, err)
		return
	}
	log.Printf("change of VM %s failed and was undone: %v", j.Command.VM.ID, cause)
	j.Result.Error = editNotSaved(cause)
	if len(j.EditArtifacts) != 0 {
		// Persist the decision before deleting anything. A retry must finish
		// cleanup, never replay an edit with some of its allocations gone.
		j.Stage = editCleanupStage
		if err := e.save(*j); err != nil {
			j.Result.Error = err.Error()
			return
		}
		if err := removeEditArtifacts(ctx, js, *j); err != nil {
			j.Result.Error = err.Error()
			return
		}
	}
	j.Result.Status, j.UnappliedObserved = "failed", true
}

const editCleanupStage = "cleaning-edit"

func (e *ManagedEngine) finishEditCleanup(ctx context.Context, js []managedJournal, j *managedJournal) error {
	if err := removeEditArtifacts(ctx, js, *j); err != nil {
		j.Result.Status, j.Result.Error = "needs_attention", err.Error()
	} else {
		j.Result.Status, j.Result.Error, j.UnappliedObserved = "failed", errEditNotSaved, true
	}
	j.Result.ObservedAt = time.Now().UTC()
	return e.saveReconciled(ctx, *j)
}

func removeEditArtifacts(ctx context.Context, js []managedJournal, j managedJournal) error {
	v := j.Command.VM
	previous, err := managedCurrent(js, v.ID)
	if err != nil || previous.Command.VM.Revision != v.Revision-1 || j.LiveDiskRequested || previousSettingsSaved(ctx, previous) != nil {
		return errors.New("cannot confirm the VM's previous settings before cleanup")
	}
	state, err := ManagedVMState(ctx, v.ID)
	if err != nil || state != "running" && state != "shut off" {
		return errors.New("cannot confirm the VM's state before cleanup")
	}
	if state == "running" {
		live, err := dumpManagedDomain(ctx, v.ID, true)
		if err != nil || verifyManagedDiskHeads(live, previous.Targets, previous.Disks) != nil {
			return errors.New("cannot confirm the running VM released the disks")
		}
	}
	var paths []string
	storages := map[string]bool{}
	for _, a := range j.EditArtifacts {
		i := slices.Index(j.Disks, a.Path)
		if i == -1 && (a.Path == managedTPMContainerPath(*v, j.Disks) || a.Path == managedNVRAMPath(*v, j.Disks)) {
			i = 0
		}
		if i < 0 || i >= len(v.Disks) || slices.Contains(previous.Disks, a.Path) || a.Tree {
			return errors.New("the allocation does not belong to this VM change")
		}
		storage, access, err := managedStorageByID(ctx, js, v.Disks[i].StorageID, 0)
		if err != nil || !managedVMOwns(storage, access.Path, v.ID, a.Path) {
			return errors.New("the VM's storage is unavailable for cleanup")
		}
		storages[storage.ID] = true
		if holds, err := a.Holds(ctx); err != nil {
			return err
		} else if holds {
			paths = append(paths, a.Path)
		}
	}
	if len(paths) != 0 {
		if state == "shut off" {
			defer releaseStoppedVMVolumes(ctx, js, v.ID)
			if err := lvmActivateVolumes(ctx, paths); err != nil {
				return err
			}
		}
		if err := exclusiveManagedDisks(ctx, v.ID, paths); err != nil {
			return err
		}
		for _, a := range j.EditArtifacts {
			if slices.Contains(paths, a.Path) {
				if err := RemoveOwned(ctx, a); err != nil {
					return err
				}
			}
		}
	}
	for id := range storages {
		if _, _, err := managedStorageByID(ctx, js, id, 0); err != nil {
			return err
		}
	}
	return nil
}

// undoInterruptedUpdate is undoFailedUpdate for an edit looked at again later. One whose settings are
// all saved is left to the next look: only reading the VM failed, and its guest may use a new disk.
func (e *ManagedEngine) undoInterruptedUpdate(ctx context.Context, js []managedJournal, j *managedJournal, cause error) {
	if j.Command.Kind != "vm-update" || j.Result.Status != "needs_attention" {
		return
	}
	previous, err := managedCurrent(js, j.Command.VM.ID)
	if err != nil {
		return
	}
	saved, err := managedVirsh(ctx, "dumpxml", j.Command.VM.ID, "--inactive")
	if err != nil || len(j.Domain) > 0 && validateAppliedEdit(saved, previous.Domain, j.Domain, previous.Command.VM.USBDevices, j.Command.VM.USBDevices) == nil {
		return
	}
	e.undoFailedUpdate(ctx, js, j, cause)
}

// A guest can eject a disc or still hold an unplugged NIC. The saved XML alone
// cannot establish which devices it had when the edit started.
type liveEditDevices struct {
	MACs  []string          `json:"macs,omitempty"`
	Media map[string]string `json:"media,omitempty"`
}

func liveDevices(d managedDomain) *liveEditDevices {
	devices := &liveEditDevices{Media: make(map[string]string)}
	for _, n := range d.Devices.Interfaces {
		devices.MACs = append(devices.MACs, strings.ToLower(n.MAC.Address))
	}
	for name, drive := range cdromDrives(d) {
		devices.Media[name] = cdromMedia(*drive)
	}
	return devices
}

// restorePreviousDefinition undoes what the failed edit j saved. An edit that moved or grew a disk,
// moved or removed firmware files, or wrote the Secure Boot setting is finished by its own recovery.
func (e *ManagedEngine) restorePreviousDefinition(ctx context.Context, js []managedJournal, j managedJournal) error {
	id := j.Command.VM.ID
	if err := recoveryVMReservationRefusal(js, id, ""); err != nil {
		return err
	}
	previous, err := managedCurrent(js, id)
	if err != nil {
		return err
	}
	if previous.Command.VM.Revision != j.Command.VM.Revision-1 || len(previous.Domain) == 0 {
		return errors.New("the VM's previous settings are not recorded")
	}
	if j.Command.DiskDetach != nil || j.Command.DiskAttach != nil || len(j.RehomedDisks) > 0 || hasFirmwareMove(j) || firmwareRemoved(*previous.Command.VM, *j.Command.VM) || j.Stage == usbUpdateStage {
		return errors.New("it moves disks, devices or firmware files")
	}
	state, err := ManagedVMState(ctx, id)
	if err != nil {
		return err
	}
	running := state == "running"
	if !running && state != "shut off" || running && !slices.Contains([]string{"allocating", "attaching", "ejecting-media"}, j.Stage) {
		return errors.New("the VM is " + state)
	}
	if !running {
		defer releaseStoppedVMVolumes(ctx, js, id)
		if err := activateVMVolumes(ctx, js, *previous.Command.VM, "ey"); err != nil {
			return err
		}
	}
	if j.SecureBootNVRAM != "" {
		if digest, _, _, _, err := secureBootStore(ctx, j.SecureBootNVRAM); err != nil {
			return err
		} else if digest != j.SecureBootBefore {
			return errors.New("the Secure Boot setting is already written")
		}
		if err := removeSecureBootTemporary(j.SecureBootNVRAM, j.SecureBootTemporary); err != nil {
			return err
		}
	}
	if grows, kept, _ := diskGrowth(ctx, *previous.Command.VM, j, running); kept != grows {
		return errors.New("a disk already grew, or its size cannot be read")
	}
	if running {
		return e.restoreRunning(ctx, previous, j)
	}
	if err := undoRename(ctx, js, *j.Command.VM); err != nil {
		return err
	}
	saved, err := managedVirsh(ctx, "dumpxml", id, "--inactive")
	if err != nil {
		return err
	}
	if validateEditedDefinition(saved, previous.Domain, previous.Command.VM.USBDevices) == nil {
		return nil
	}
	// The VM must still use the very disk files of the previous settings: after a snapshot they are others.
	var domain, original managedDomain
	if xml.Unmarshal(saved, &domain) != nil || domain.UUID != id || xml.Unmarshal(j.PreviousDomain, &original) != nil {
		return errors.New("the VM's exact previous definition is unavailable")
	}
	if err := validateEditedDefinition(j.PreviousDomain, previous.Domain, previous.Command.VM.USBDevices); err != nil {
		return err
	}
	for _, path := range previous.Disks {
		if !slices.ContainsFunc(domain.Devices.Disks, func(d managedDisk) bool { return diskFile(d) == path }) {
			return fmt.Errorf("the VM no longer uses disk %s", path)
		}
	}
	if original.OS.Firmware == "efi" && original.OS.NVRAM.location() != domain.OS.NVRAM.location() {
		return errors.New("the VM's firmware variable store changed")
	}
	if original.Devices.TPM != nil {
		if _, err := managedTPMStateSource(domain, id); err != nil {
			return err
		}
	}
	// Re-encoding managedDomain would discard libvirt's unmodeled device fields.
	path := filepath.Join(e.stateDir, j.Command.OperationID+".xml")
	if err := atomicWrite(path, j.PreviousDomain); err != nil {
		return err
	}
	if err := changeVirsh(ctx, "define", path); err != nil {
		return err
	}
	return previousSettingsSaved(ctx, previous)
}

// restoreRunning takes back the devices a failed edit gave a running VM.
func (e *ManagedEngine) restoreRunning(ctx context.Context, previous, edit managedJournal) error {
	id := previous.Command.VM.ID
	// Libvirt answers this only when no other change of the running VM is still in progress.
	if _, err := managedVirsh(ctx, "dommemstat", id); err != nil {
		return fmt.Errorf("libvirt is still busy with the VM: %w", err)
	}
	// Never reverse a disk operation on a running guest. Even a fully applied
	// hot-plug can be followed by a failed autostart or inventory read.
	live, err := dumpManagedDomain(ctx, id, true)
	if err != nil {
		return err
	}
	if err = verifyManagedDiskHeads(live, previous.Targets, previous.Disks); err != nil {
		return err
	}
	var before, attempted managedDomain
	if err = xml.Unmarshal(previous.Domain, &before); err != nil {
		return err
	}
	if err = xml.Unmarshal(edit.Domain, &attempted); err != nil {
		return err
	}
	original := edit.PreviousLive
	if original == nil {
		original = liveDevices(before)
	}
	if previousSettingsSaved(ctx, previous) != nil {
		saved, err := dumpManagedDomain(ctx, id, false)
		if err != nil {
			return err
		}
		if err = verifyManagedDiskHeads(saved, previous.Targets, previous.Disks); err != nil {
			return err
		}
		if !maps.Equal(original.Media, liveDevices(before).Media) {
			return errors.New("the guest's CD drives differed from the saved settings before the change")
		}
		liveErr := e.applyLive(ctx, id, previous.Domain, previous.MediaPath, previous.DriversPath, nil)
		saved, err = dumpManagedDomain(ctx, id, false)
		if err != nil {
			return err
		}
		used := usedIOThreads(saved)
		for _, thread := range ioThreadIDs(saved) {
			if !slices.Contains(used, thread) {
				// The check below reports a thread that stays.
				_ = changeVirsh(ctx, "iothreaddel", id, strconv.Itoa(thread), "--live", "--config")
			}
		}
		if err := previousSettingsSaved(ctx, previous); err != nil {
			return errors.Join(err, liveErr)
		}
		live, err = dumpManagedDomain(ctx, id, true)
		if err != nil {
			return err
		}
		if err = verifyManagedDiskHeads(live, previous.Targets, previous.Disks); err != nil {
			return err
		}
	}
	current := liveDevices(live)
	if !maps.Equal(current.Media, original.Media) {
		return errors.New("the running VM's CD drives have changed")
	}
	for _, mac := range original.MACs {
		if !slices.Contains(current.MACs, mac) {
			return fmt.Errorf("the running VM no longer has network adapter %s", mac)
		}
	}
	for _, nic := range live.Devices.Interfaces {
		if !slices.Contains(original.MACs, strings.ToLower(nic.MAC.Address)) {
			if !hasNIC(attempted, nic) || hasNIC(before, nic) {
				return errors.New("the running VM has an unexpected network adapter")
			}
			if err := e.detachLiveNIC(ctx, id, nic); err != nil {
				return err
			}
		}
	}
	return nil
}

func hasNIC(d managedDomain, nic managedNIC) bool {
	return slices.ContainsFunc(d.Devices.Interfaces, func(n managedNIC) bool { return strings.EqualFold(n.MAC.Address, nic.MAC.Address) })
}

// detachLiveNIC takes back an adapter that only the running VM still has. The guest may be slow to
// let go of it, or never do so.
func (e *ManagedEngine) detachLiveNIC(ctx context.Context, id string, nic managedNIC) error {
	fragment, err := xml.Marshal(nic)
	if err != nil {
		return err
	}
	path := filepath.Join(e.stateDir, id+".device.xml")
	if err := atomicWrite(path, fragment); err != nil {
		return err
	}
	defer os.Remove(path)
	detachErr := changeVirsh(ctx, "detach-device", id, path, "--live")
	live, err := dumpManagedDomain(ctx, id, true)
	if err != nil {
		return err
	}
	if hasNIC(live, nic) {
		return errors.Join(fmt.Errorf("the running VM still has network adapter %s", nic.MAC.Address), detachErr)
	}
	return nil
}

func previousSettingsSaved(ctx context.Context, previous managedJournal) error {
	saved, err := managedVirsh(ctx, "dumpxml", previous.Command.VM.ID, "--inactive")
	if err != nil {
		return err
	}
	return validateEditedDefinition(saved, previous.Domain, previous.Command.VM.USBDevices)
}
