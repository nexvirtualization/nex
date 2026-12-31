// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const usbUpdateStage = "updating-usb"

// USB edits retain the native definition, including fields Nex does not project.
// withHostdevs is used only on an empty fragment: it normalizes PCI devices.
func usbUpdateXML(raw []byte, devices []managedHostdev) ([]byte, error) {
	base, err := editElements(string(raw), "hostdev", func(element string) (string, error) {
		var device managedHostdev
		if err := xml.Unmarshal([]byte(element), &device); err != nil {
			return "", err
		}
		if device.Type == "usb" {
			return "", nil
		}
		return element, nil
	})
	if err != nil {
		return nil, err
	}
	fragment, err := withHostdevs("<devices></devices>", devices)
	if err != nil {
		return nil, err
	}
	fragment = strings.TrimSuffix(strings.TrimPrefix(fragment, "<devices>"), "</devices>")
	if strings.Count(base, "</devices>") != 1 {
		return nil, errors.New("USB update definition has no unique devices element")
	}
	return []byte(strings.Replace(base, "</devices>", fragment+"</devices>", 1)), nil
}

func (e *ManagedEngine) updateUSB(ctx context.Context, j *managedJournal, cur managedJournal, js []managedJournal) error {
	before, err := managedVirsh(ctx, "dumpxml", j.Command.VM.ID, "--inactive")
	if err != nil {
		return err
	}
	if err = validateManagedDefinition(before, cur.Domain, cur.Command.VM.USBDevices); err != nil {
		return err
	}
	var native, recorded managedDomain
	if xml.Unmarshal(before, &native) != nil || xml.Unmarshal(cur.Domain, &recorded) != nil || !reflect.DeepEqual(native.Devices.Leases, recorded.Devices.Leases) {
		return errors.New("the VM's shared storage locks differ from its saved settings")
	}
	if err = errors.Join(checkUSBClaims(ctx, *j.Command.VM, js, false), checkVMAppClaims(e.stateDir, managedPCIRoot, *j.Command.VM)); err != nil {
		return err
	}
	j.Disks, j.DiskChains, j.Targets = cur.Disks, cur.DiskChains, cur.Targets
	j.MediaTarget, j.DriversTarget = cur.MediaTarget, cur.DriversTarget
	j.MediaPath, j.DriversPath = cur.MediaPath, cur.DriversPath
	j.TPMContainer, j.NVRAMPath = cur.TPMContainer, cur.NVRAMPath
	// Bus addresses are refreshed by finishUSBUpdate, never recovered from this XML.
	j.Domain, err = usbUpdateXML(before, nil)
	if err != nil {
		return err
	}
	j.Stage = usbUpdateStage
	if err = e.save(*j); err != nil {
		return err
	}
	if err = e.finishUSBUpdate(ctx, j, js); err != nil {
		return err
	}
	// Execute publishes definition and success in the same journal write.
	j.Stage = "defined"
	return nil
}

func usbUpdateRetained(assignment protocol.VMUSBDevice, before protocol.VMCreateSpec) bool {
	for _, old := range before.USBDevices {
		if protocol.SameUSBDevices([]protocol.VMUSBDevice{assignment}, []protocol.VMUSBDevice{old}) {
			return true
		}
	}
	return false
}

// Native hostdev confirmation must include the alias, not just a reusable address.
func usbUpdateDevices(domain managedDomain, assignments []protocol.VMUSBDevice) (map[string]managedHostdev, error) {
	devices := map[string]managedHostdev{}
	for _, device := range domain.Devices.Hostdev {
		if device.Type != "usb" {
			continue
		}
		if !validUSBHostdev(device) || device.Mode != "subsystem" || device.Managed != "yes" {
			return nil, errors.New("USB native attachment cannot be identified")
		}
		id := strings.TrimPrefix(device.Alias.Name, "ua-nex-usb-")
		if _, duplicate := devices[id]; duplicate {
			return nil, errors.New("USB native attachment alias is repeated")
		}
		known := false
		for _, assignment := range assignments {
			if assignment.ID == id && (assignment.Device == nil || device.Source.Vendor.ID == "0x"+assignment.Device.VendorID && device.Source.Product.ID == "0x"+assignment.Device.ProductID) {
				known = true
			}
		}
		if !known {
			return nil, errors.New("USB native attachment is outside the update's ownership")
		}
		devices[id] = device
	}
	return devices, nil
}

// An identity race invalidates both the live attachment and the cold-start
// address. Even if one cleanup fails, attempt the other and retain the intent.
func (e *ManagedEngine) cleanupUSBUpdate(ctx context.Context, j *managedJournal, id string, running bool) error {
	ctx = context.WithoutCancel(ctx)
	delete(e.usbConnected, j.Command.VM.ID+"/"+id)
	var detachErr error
	if running {
		liveCtx, cancel := context.WithTimeout(ctx, time.Second)
		detachErr = detachOwnedUSB(liveCtx, j.Command.VM.ID, id)
		cancel()
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	raw, err := managedVirsh(ctx, "dumpxml", j.Command.VM.ID, "--inactive")
	if err != nil {
		return errors.Join(detachErr, err)
	}
	cleaned, err := editElements(string(raw), "hostdev", func(element string) (string, error) {
		var device managedHostdev
		if err := xml.Unmarshal([]byte(element), &device); err != nil {
			return "", err
		}
		if device.Type == "usb" && device.Alias != nil && device.Alias.Name == "ua-nex-usb-"+id {
			return "", nil
		}
		return element, nil
	})
	if err != nil {
		return errors.Join(detachErr, err)
	}
	j.Domain = []byte(cleaned)
	if err = e.save(*j); err == nil {
		err = usbNativeXML(ctx, "define", j.Command.VM.ID, j.Domain)
	}
	if err == nil {
		var persistent managedDomain
		persistent, err = dumpManagedDomain(ctx, j.Command.VM.ID, false)
		for _, device := range persistent.Devices.Hostdev {
			if device.Type == "usb" && device.Alias != nil && device.Alias.Name == "ua-nex-usb-"+id {
				err = errors.New("USB persistent cleanup is not confirmed")
			}
		}
	}
	return errors.Join(detachErr, err)
}

// Caller owns operations.lock and, for remote recovery, validates cluster context
// before entering. USB locking follows the ordinary reconciler's lock order.
func (e *ManagedEngine) finishUSBUpdate(ctx context.Context, j *managedJournal, js []managedJournal) error {
	if j.Stage != usbUpdateStage || j.Command.Kind != "vm-update" || j.Command.VM == nil {
		return errors.New("Core did not record the USB change")
	}
	want := *j.Command.VM
	cur, err := managedCurrent(js, want.ID)
	if err != nil {
		return err
	}
	if want.Revision != cur.Command.VM.Revision+1 || !protocol.USBOnlyUpdate(*cur.Command.VM, want) || managedDeletedVMs(js)[want.ID] || unresolvedVMChange(js, j.Command.OperationID, want.ID) {
		return errors.New("USB update predecessor or current VM ownership changed")
	}
	validationErr := errors.Join(checkUSBClaims(ctx, *cur.Command.VM, js, false), checkUSBClaims(ctx, want, js, false), checkVMAppClaims(e.stateDir, managedPCIRoot, want))
	e.usbMu.Lock()
	defer e.usbMu.Unlock()
	if e.usbConnected == nil {
		e.usbConnected = map[string]usbObservation{}
	}
	state, err := managedVirsh(ctx, "domstate", want.ID)
	observedState := strings.TrimSpace(string(state))
	if err != nil || observedState != "running" && observedState != "shut off" {
		return errors.New("USB update requires a known running or stopped state; native outcome remains unconfirmed")
	}
	running := observedState == "running"
	raw, err := managedVirsh(ctx, "dumpxml", want.ID, "--inactive")
	if err != nil {
		return err
	}
	base, err := usbUpdateXML(raw, nil)
	if err != nil {
		return err
	}
	expected, err := usbUpdateXML(j.Domain, nil)
	if err != nil {
		return err
	}
	if err = validateManagedDefinition(base, expected); err != nil {
		return err
	}
	var native, recorded managedDomain
	if xml.Unmarshal(base, &native) != nil || xml.Unmarshal(expected, &recorded) != nil || !reflect.DeepEqual(native.Devices.Leases, recorded.Devices.Leases) || !reflect.DeepEqual(native.Clock, recorded.Clock) {
		return errors.New("VM leases or timers changed during USB update")
	}
	owned := append(append([]protocol.VMUSBDevice(nil), cur.Command.VM.USBDevices...), want.USBDevices...)
	persistent, err := dumpManagedDomain(ctx, want.ID, false)
	if err != nil {
		return err
	}
	persistentDevices, err := usbUpdateDevices(persistent, owned)
	if err != nil {
		return err
	}
	var live managedDomain
	attached := map[string]managedHostdev{}
	if running {
		live, err = dumpManagedDomain(ctx, want.ID, true)
		if err != nil {
			return err
		}
		attached, err = usbUpdateDevices(live, owned)
		if err != nil {
			return err
		}
	}
	observed, err := observeUSBContext(ctx, managedPCIRoot)
	validationErr = errors.Join(validationErr, err)
	resolved := map[string]usbObservation{}
	var projection []managedHostdev
	for _, assignment := range want.USBDevices {
		device, status, resolveErr := resolveUSB(assignment, observed)
		if resolveErr != nil {
			if status == "missing" && usbUpdateRetained(assignment, *cur.Command.VM) {
				continue
			}
			validationErr = errors.Join(validationErr, fmt.Errorf("USB %s: %w", assignment.Name, resolveErr))
			continue
		}
		resolved[assignment.ID] = device
		projection = append(projection, newUSBHostdev(assignment.ID, device))
	}
	if validationErr != nil {
		cleanup := map[string]bool{}
		for _, assignment := range owned {
			cleanup[assignment.ID] = true
		}
		for _, assignment := range want.USBDevices {
			device, present := resolved[assignment.ID]
			if !present || !usbUpdateRetained(assignment, *cur.Command.VM) {
				continue
			}
			key := usbHostdevKey(newUSBHostdev(assignment.ID, device))
			persistentDevice, persistentPresent := persistentDevices[assignment.ID]
			liveDevice, livePresent := attached[assignment.ID]
			if (!persistentPresent || usbHostdevKey(persistentDevice) == key) && (!livePresent || usbHostdevKey(liveDevice) == key) {
				delete(cleanup, assignment.ID)
			}
		}
		for id := range cleanup {
			validationErr = errors.Join(validationErr, e.cleanupUSBUpdate(ctx, j, id, running))
		}
		return validationErr
	}
	for id, device := range attached {
		current, retained := resolved[id]
		if retained && usbHostdevKey(device) == usbHostdevKey(newUSBHostdev(id, current)) && sameUSBObservation(e.usbConnected[want.ID+"/"+id], current) {
			continue
		}
		delete(e.usbConnected, want.ID+"/"+id)
		if err = detachOwnedUSB(ctx, want.ID, id); err != nil {
			return err
		}
		delete(attached, id)
	}
	for _, assignment := range owned {
		if _, keep := resolved[assignment.ID]; !running || !keep {
			delete(e.usbConnected, want.ID+"/"+assignment.ID)
		}
	}
	// Persist the refreshed projection before attaching. An interruption is still
	// updating-usb, so replay must prove incarnation or detach before trying again.
	j.Domain, err = usbUpdateXML(raw, projection)
	if err != nil {
		return err
	}
	if err = e.save(*j); err != nil {
		return err
	}
	if err = usbNativeXML(ctx, "define", want.ID, j.Domain); err != nil {
		return err
	}
	for _, assignment := range want.USBDevices {
		if !running {
			continue
		}
		device, present := resolved[assignment.ID]
		if !present {
			continue
		}
		if err = usbLiveAvailable(ctx, want.ID, assignment.ID, device); err != nil {
			return err
		}
		fresh, freshErr := observeUSBContext(ctx, managedPCIRoot)
		before, _, beforeErr := resolveUSB(assignment, fresh)
		if freshErr != nil || beforeErr != nil || !sameUSBObservation(device, before) {
			return errors.Join(errors.New("the USB device changed before it could be attached; the USB change is not confirmed"), e.cleanupUSBUpdate(ctx, j, assignment.ID, running))
		}
		if _, exists := attached[assignment.ID]; !exists {
			err = usbLiveDevice(ctx, "attach-device", want.ID, newUSBHostdev(assignment.ID, before))
		}
		fresh, freshErr = observeUSBContext(ctx, managedPCIRoot)
		after, _, afterErr := resolveUSB(assignment, fresh)
		if freshErr != nil || afterErr != nil || !sameUSBObservation(before, after) {
			return errors.Join(errors.New("the USB device changed while it was being attached; the USB change is not confirmed"), e.cleanupUSBUpdate(ctx, j, assignment.ID, running))
		}
		if err != nil {
			return fmt.Errorf("USB attachment outcome remains unconfirmed: %w", err)
		}
		live, err = dumpManagedDomain(ctx, want.ID, true)
		if err != nil {
			return err
		}
		confirmed, confirmErr := usbUpdateDevices(live, want.USBDevices)
		if confirmErr != nil || usbHostdevKey(confirmed[assignment.ID]) != usbHostdevKey(newUSBHostdev(assignment.ID, after)) {
			return errors.New("USB attachment alias and device are not confirmed")
		}
		e.usbConnected[want.ID+"/"+assignment.ID] = after
	}
	fresh, err := observeUSBContext(ctx, managedPCIRoot)
	if err != nil {
		return err
	}
	for _, assignment := range want.USBDevices {
		if before, present := resolved[assignment.ID]; present {
			after, _, err := resolveUSB(assignment, fresh)
			if err != nil || !sameUSBObservation(before, after) {
				return errors.Join(errors.New("USB identity changed before final confirmation"), e.cleanupUSBUpdate(ctx, j, assignment.ID, running))
			}
		}
	}
	for _, live := range []bool{true, false} {
		if live && !running {
			continue
		}
		domain, err := dumpManagedDomain(ctx, want.ID, live)
		if err != nil {
			return err
		}
		confirmed, err := usbUpdateDevices(domain, want.USBDevices)
		if err != nil || len(confirmed) != len(resolved) {
			return errors.New("USB update native removal or attachment is not confirmed")
		}
		for id, device := range resolved {
			if usbHostdevKey(confirmed[id]) != usbHostdevKey(newUSBHostdev(id, device)) {
				return errors.New("the VM's USB device in libvirt differs from the requested change")
			}
		}
	}
	state, err = managedVirsh(ctx, "domstate", want.ID)
	if err != nil || strings.TrimSpace(string(state)) != observedState {
		return errors.New("VM state changed during USB update; outcome remains unconfirmed")
	}
	return nil
}
