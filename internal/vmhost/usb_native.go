// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

type managedUSBID struct {
	ID string `xml:"id,attr"`
}

func validRecoveryUSB(element recoveryXMLElement) bool {
	sourceOK, aliasOK := false, false
	for _, child := range element.Children {
		switch child.XMLName.Local {
		case "source":
			if child.attr("startupPolicy") != "mandatory" {
				return false
			}
			vendor, product, address := false, false, false
			for _, part := range child.Children {
				switch part.XMLName.Local {
				case "vendor":
					vendor = pciHex(strings.TrimPrefix(part.attr("id"), "0x"), 4)
				case "product":
					product = pciHex(strings.TrimPrefix(part.attr("id"), "0x"), 4)
				case "address":
					address = part.attr("device") != "" && part.attr("bus") != ""
				default:
					return false
				}
			}
			sourceOK = vendor && product && address
		case "alias":
			aliasOK = strings.HasPrefix(child.attr("name"), "ua-nex-usb-")
		case "address":
		default:
			return false
		}
	}
	return sourceOK && aliasOK
}

func newUSBHostdev(id string, device usbObservation) managedHostdev {
	hostdev := managedHostdev{Mode: "subsystem", Type: "usb", Managed: "yes"}
	hostdev.Source.StartupPolicy = "mandatory"
	hostdev.Source.Vendor = &managedUSBID{ID: "0x" + device.Device.VendorID}
	hostdev.Source.Product = &managedUSBID{ID: "0x" + device.Device.ProductID}
	hostdev.Source.Address.Bus, hostdev.Source.Address.Device = strconv.Itoa(device.Bus), strconv.Itoa(device.Address)
	hostdev.Alias = &struct {
		Name string `xml:"name,attr"`
	}{Name: "ua-nex-usb-" + id}
	return hostdev
}

func validUSBHostdev(hostdev managedHostdev) bool {
	bus, busErr := strconv.Atoi(hostdev.Source.Address.Bus)
	device, deviceErr := strconv.Atoi(hostdev.Source.Address.Device)
	return hostdev.Type == "usb" && hostdev.Source.StartupPolicy == "mandatory" && hostdev.Source.Vendor != nil && hostdev.Source.Product != nil &&
		pciHex(strings.TrimPrefix(hostdev.Source.Vendor.ID, "0x"), 4) && pciHex(strings.TrimPrefix(hostdev.Source.Product.ID, "0x"), 4) &&
		busErr == nil && deviceErr == nil && bus > 0 && bus <= 255 && device > 0 && device <= 127 &&
		hostdev.Source.Address.Domain == "" && hostdev.Source.Address.Slot == "" && hostdev.Source.Address.Function == "" &&
		hostdev.Alias != nil && strings.HasPrefix(hostdev.Alias.Name, "ua-nex-usb-") && hostdev.Driver == nil
}

func usbHostdevKey(hostdev managedHostdev) string {
	if !validUSBHostdev(hostdev) {
		return "invalid-usb"
	}
	return fmt.Sprintf("usb/%s/%s/%s/%s/%s", hostdev.Alias.Name, hostdev.Source.Vendor.ID, hostdev.Source.Product.ID, hostdev.Source.Address.Bus, hostdev.Source.Address.Device)
}

func pciHostdevCount(devices []managedHostdev) int {
	count := 0
	for _, device := range devices {
		if device.Type == "pci" {
			count++
		}
	}
	return count
}

func sameProjectedHostdevs(got, want []managedHostdev, usb ...[]protocol.VMUSBDevice) bool {
	if len(usb) == 0 || len(usb[0]) == 0 {
		return sameHostdevs(got, want)
	}
	filter := func(devices []managedHostdev) ([]managedHostdev, bool) {
		var pci []managedHostdev
		seen := map[string]bool{}
		for _, device := range devices {
			if device.Type != "usb" {
				pci = append(pci, device)
				continue
			}
			if !validUSBHostdev(device) || device.Mode != "subsystem" || device.Managed != "yes" || seen[device.Alias.Name] {
				return nil, false
			}
			seen[device.Alias.Name] = true
			found := false
			for _, assignment := range usb[0] {
				if device.Alias.Name != "ua-nex-usb-"+assignment.ID {
					continue
				}
				if assignment.Device != nil && (device.Source.Vendor.ID != "0x"+assignment.Device.VendorID || device.Source.Product.ID != "0x"+assignment.Device.ProductID) {
					return nil, false
				}
				found = true
			}
			if !found {
				return nil, false
			}
		}
		return pci, true
	}
	gotPCI, gotOK := filter(got)
	wantPCI, wantOK := filter(want)
	return gotOK && wantOK && sameHostdevs(gotPCI, wantPCI)
}

func usbNativeXML(ctx context.Context, action, vmID string, data []byte) error {
	file, err := os.CreateTemp("", "nex-usb-*.xml")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err = file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	args := []string{action}
	if action != "define" {
		args = append(args, vmID)
	}
	args = append(args, file.Name())
	if action != "define" {
		args = append(args, "--live")
	}
	_, err = managedVirsh(ctx, args...)
	return err
}

func usbLiveDevice(ctx context.Context, action, vmID string, device managedHostdev) error {
	data, err := xml.Marshal(struct {
		XMLName xml.Name `xml:"hostdev"`
		managedHostdev
	}{managedHostdev: device})
	if err != nil {
		return err
	}
	return usbNativeXML(ctx, action, vmID, data)
}

func refreshUSBProjection(ctx context.Context, spec protocol.VMCreateSpec) ([]usbObservation, error) {
	if len(spec.USBDevices) == 0 {
		return nil, nil
	}
	devices, err := observeUSBContext(ctx, managedPCIRoot)
	if err != nil {
		return nil, err
	}
	var resolved []usbObservation
	for _, assignment := range spec.USBDevices {
		device, _, err := resolveUSB(assignment, devices)
		if err != nil {
			return nil, err
		}
		if err = usbLiveAvailable(ctx, spec.ID, assignment.ID, device); err != nil {
			return nil, err
		}
		resolved = append(resolved, device)
	}
	raw, err := managedVirsh(ctx, "dumpxml", spec.ID, "--inactive")
	if err != nil {
		return nil, err
	}
	projection, err := editElements(string(raw), "hostdev", func(element string) (string, error) {
		var device managedHostdev
		if err := xml.Unmarshal([]byte(element), &device); err != nil {
			return "", err
		}
		if device.Type == "usb" {
			if device.Alias == nil || !strings.HasPrefix(device.Alias.Name, "ua-nex-usb-") {
				return "", errors.New("an unmanaged USB attachment prevents start")
			}
			return "", nil
		}
		return element, nil
	})
	if err != nil {
		return nil, err
	}
	var additions strings.Builder
	encoder := xml.NewEncoder(&additions)
	for index, device := range resolved {
		if err := encoder.EncodeElement(newUSBHostdev(spec.USBDevices[index].ID, device), xml.StartElement{Name: xml.Name{Local: "hostdev"}}); err != nil {
			return nil, err
		}
	}
	if err := encoder.Flush(); err != nil {
		return nil, err
	}
	if strings.Count(projection, "</devices>") != 1 {
		return nil, errors.New("USB persistent projection is invalid")
	}
	projection = strings.Replace(projection, "</devices>", additions.String()+"</devices>", 1)
	if err := usbNativeXML(ctx, "define", spec.ID, []byte(projection)); err != nil {
		return nil, err
	}
	fresh, err := observeUSBContext(ctx, managedPCIRoot)
	if err != nil {
		return nil, err
	}
	for index, assignment := range spec.USBDevices {
		device, _, err := resolveUSB(assignment, fresh)
		if err != nil || !sameUSBObservation(resolved[index], device) {
			return nil, errors.New("USB identity changed while preparing start")
		}
	}
	return resolved, nil
}

func verifyStartedUSB(ctx context.Context, spec *protocol.VMCreateSpec, before []usbObservation) error {
	if spec == nil || len(before) == 0 {
		return nil
	}
	fresh, observeErr := observeUSBContext(ctx, managedPCIRoot)
	var mismatch bool
	var cleanupErr error
	for index, assignment := range spec.USBDevices {
		device, _, err := resolveUSB(assignment, fresh)
		if observeErr == nil && err == nil && sameUSBObservation(before[index], device) {
			continue
		}
		mismatch = true
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		cleanupErr = errors.Join(cleanupErr, detachOwnedUSB(cleanup, spec.ID, assignment.ID))
		cancel()
	}
	if cleanupErr != nil {
		return powerRequestError{action: "start", cause: fmt.Errorf("USB identity changed during start; cleanup is not confirmed: %w", cleanupErr)}
	}
	if mismatch {
		return powerRequestError{action: "start", cause: errors.New("USB identity changed during start; attachment blocked and guest state requires observation")}
	}
	return nil
}

func usbLiveAvailable(ctx context.Context, vmID, assignmentID string, device usbObservation) error {
	list, err := managedVirsh(ctx, "list", "--uuid")
	if err != nil {
		return errors.New("live USB ownership could not be inspected")
	}
	ids := strings.Fields(string(list))
	if len(ids) > 256 {
		return errors.New("live USB ownership exceeds inspection limit")
	}
	for _, id := range ids {
		domain, err := dumpManagedDomain(ctx, id, true)
		if err != nil {
			return err
		}
		for _, held := range domain.Devices.Hostdev {
			if id == vmID && held.Type == "usb" && held.Alias != nil && held.Alias.Name == "ua-nex-usb-"+assignmentID {
				continue
			}
			if held.Type == "pci" && held.address() == device.Port.Controller {
				return errors.New("USB controller is attached to another running guest")
			}
			if held.Type == "usb" {
				bus, _ := strconv.Atoi(held.Source.Address.Bus)
				address, _ := strconv.Atoi(held.Source.Address.Device)
				if bus == 0 || address == 0 || bus == device.Bus && address == device.Address {
					return errors.New("USB device is attached to another running guest or its ownership is unknown")
				}
			}
		}
	}
	return nil
}

func detachOwnedUSB(ctx context.Context, vmID, assignmentID string) error {
	domain, err := dumpManagedDomain(ctx, vmID, true)
	if err != nil {
		return err
	}
	for _, device := range domain.Devices.Hostdev {
		if device.Type == "usb" && device.Alias != nil && device.Alias.Name == "ua-nex-usb-"+assignmentID {
			_ = usbLiveDevice(ctx, "detach-device", vmID, device)
		}
	}
	domain, err = dumpManagedDomain(ctx, vmID, true)
	if err != nil {
		return err
	}
	for _, device := range domain.Devices.Hostdev {
		if device.Type == "usb" && device.Alias != nil && device.Alias.Name == "ua-nex-usb-"+assignmentID {
			return errors.New("USB detach is not yet confirmed")
		}
	}
	return nil
}

var usbReports = struct {
	sync.Mutex
	hosts map[string]map[string]protocol.USBAssignmentObservation
}{hosts: map[string]map[string]protocol.USBAssignmentObservation{}}

func (e *ManagedEngine) ReconcileUSB(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	e.usbMu.Lock()
	defer e.usbMu.Unlock()
	if e.usbConnected == nil {
		e.usbConnected = map[string]usbObservation{}
	}
	js, err := e.journalsShared()
	if err != nil {
		return err
	}
	reports := map[string]protocol.USBAssignmentObservation{}
	defer func() {
		for key := range e.usbConnected {
			if _, present := reports[key]; !present {
				delete(e.usbConnected, key)
			}
		}
		usbReports.Lock()
		usbReports.hosts[e.stateDir] = reports
		usbReports.Unlock()
	}()
	for id, spec := range currentDefinitionsShared(js) {
		if len(spec.USBDevices) == 0 {
			continue
		}
		busy := recoveryVMReservationRefusalShared(js, id, "") != nil
		for _, journal := range js {
			journalID, _ := managedIdentity(journal.Command)
			if journalID == id && journal.Result.Status != "succeeded" && journal.Result.Status != "failed" {
				busy = true
			}
		}
		running, stateErr := managedRunning(ctx, id)
		for _, assignment := range spec.USBDevices {
			if len(reports) >= protocol.HardwareMaxUSBAssignments {
				return errors.New("too many USB devices to check")
			}
			key := id + "/" + assignment.ID
			observation := protocol.USBAssignmentObservation{VMID: id, ID: assignment.ID, Status: "unknown", ObservedAt: time.Now().UTC()}
			if busy || stateErr != nil {
				observation.Reason = "another task for this VM, or a VM state Core cannot read, is holding up the USB device"
				reports[key] = observation
				continue
			}
			devices, err := observeUSBContext(ctx, managedPCIRoot)
			device, status, resolveErr := resolveUSB(assignment, devices)
			observation.Status = status
			if err != nil {
				resolveErr = err
				observation.Status = "unknown"
			}
			if resolveErr != nil {
				observation.Reason = resolveErr.Error()
			}
			if !running {
				delete(e.usbConnected, key)
				if resolveErr == nil {
					observation.Status, observation.Reason = "unknown", "VM is stopped; the USB device stays assigned to it"
				}
				reports[key] = observation
				continue
			}
			domain, nativeErr := dumpManagedDomain(ctx, id, true)
			attached := false
			for _, hostdev := range domain.Devices.Hostdev {
				if hostdev.Alias != nil && hostdev.Alias.Name == "ua-nex-usb-"+assignment.ID && hostdev.address() == newUSBHostdev(assignment.ID, device).address() {
					attached = true
				}
			}
			if resolveErr == nil && nativeErr == nil && attached && sameUSBObservation(e.usbConnected[key], device) {
				observation.Status = "connected"
				reports[key] = observation
				continue
			}
			delete(e.usbConnected, key)
			if err := detachOwnedUSB(ctx, id, assignment.ID); err != nil {
				observation.Status, observation.Reason = "unknown", "waiting to confirm the USB device was detached"
				reports[key] = observation
				continue
			}
			if resolveErr != nil {
				reports[key] = observation
				continue
			}
			if err := errors.Join(checkUSBClaimsShared(ctx, spec, js, false), checkVMAppClaims(e.stateDir, managedPCIRoot, spec)); err != nil {
				observation.Status, observation.Reason = "blocked", err.Error()
				reports[key] = observation
				continue
			}
			if err := usbLiveAvailable(ctx, id, assignment.ID, device); err != nil {
				observation.Status, observation.Reason = "blocked", err.Error()
				reports[key] = observation
				continue
			}
			fresh, freshErr := observeUSBContext(ctx, managedPCIRoot)
			before, _, beforeErr := resolveUSB(assignment, fresh)
			if freshErr != nil || beforeErr != nil || !sameUSBObservation(device, before) {
				observation.Status, observation.Reason = "blocked", "the USB device changed before it could be attached"
				reports[key] = observation
				continue
			}
			latest, latestErr := e.journalsShared()
			if latestErr != nil || !reflect.DeepEqual(currentDefinitionsShared(latest)[id], spec) || unresolvedVMChangeShared(latest, "", id) {
				observation.Status, observation.Reason = "unknown", "the VM's settings changed while the USB device was being attached"
				reports[key] = observation
				continue
			}
			attachErr := usbLiveDevice(ctx, "attach-device", id, newUSBHostdev(assignment.ID, before))
			fresh, freshErr = observeUSBContext(ctx, managedPCIRoot)
			after, _, afterErr := resolveUSB(assignment, fresh)
			if freshErr != nil || afterErr != nil || !sameUSBObservation(before, after) {
				cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
				detachErr := detachOwnedUSB(cleanup, id, assignment.ID)
				cancel()
				observation.Status, observation.Reason = "blocked", "the USB device changed while it was being attached"
				if detachErr != nil {
					observation.Status, observation.Reason = "unknown", "the USB device changed and Core cannot confirm it was detached"
				}
			} else if attachErr != nil {
				observation.Status, observation.Reason = "unknown", "waiting to confirm the USB device was attached"
			} else {
				live, err := dumpManagedDomain(ctx, id, true)
				if err == nil {
					for _, hostdev := range live.Devices.Hostdev {
						if hostdev.address() == newUSBHostdev(assignment.ID, after).address() {
							e.usbConnected[key] = after
							observation.Status = "connected"
						}
					}
				}
			}
			reports[key] = observation
		}
	}
	return nil
}

func (e *ManagedEngine) USBHardware(root string) protocol.HardwareUSB {
	report := USBDevicesFromSysfs(root)
	js, err := e.journalsShared()
	if err != nil {
		report.Unavailable, report.Reason = true, "USB assignment journals are unavailable"
		return report
	}
	// The report stays useful without application claims, as the PCI report does.
	if claims, err := readAppHardwareClaims(e.stateDir); err == nil {
		for _, c := range claims.Claims {
			for index := range report.Devices {
				device := &report.Devices[index]
				if c.USB != (AppUSBClaim{}) && usbMatches(c.USB.Assignment(), usbObservation{USBDevice: *device}) {
					device.AssignedApplicationID, device.AssignedApplicationService = c.ApplicationID, c.Service
				}
			}
		}
	}
	usbReports.Lock()
	defer usbReports.Unlock()
	for id, spec := range currentDefinitionsShared(js) {
		for _, assignment := range spec.USBDevices {
			for index := range report.Devices {
				device := &report.Devices[index]
				if usbMatches(assignment, usbObservation{USBDevice: *device}) {
					device.AssignedVMID, device.AssignedID = id, assignment.ID
				}
			}
			if len(report.Assignments) >= protocol.HardwareMaxUSBAssignments {
				report.Unavailable, report.Reason = true, "USB assignments exceed report limit"
				return report
			}
			observed := usbReports.hosts[e.stateDir][id+"/"+assignment.ID]
			if observed.ObservedAt.IsZero() || time.Since(observed.ObservedAt) > 10*time.Second {
				observed = protocol.USBAssignmentObservation{VMID: id, ID: assignment.ID, Status: "unknown", Reason: "Core has not yet checked whether the USB device is attached", ObservedAt: time.Now().UTC()}
			}
			report.Assignments = append(report.Assignments, observed)
		}
	}
	return report
}

// An interrupted start has no trustworthy attachment incarnation. Confirm removal before
// settling its power journal; the ordinary USB reconciler can then restore safe attachments.
func settleStartedUSB(ctx context.Context, spec *protocol.VMCreateSpec) error {
	if spec == nil || len(spec.USBDevices) == 0 {
		return nil
	}
	state, err := managedVirsh(ctx, "domstate", spec.ID)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(state)) == "shut off" {
		return nil
	}
	for _, assignment := range spec.USBDevices {
		if err := detachOwnedUSB(ctx, spec.ID, assignment.ID); err != nil {
			return fmt.Errorf("USB start recovery awaits confirmed cleanup: %w", err)
		}
	}
	return nil
}

func (e *ManagedEngine) observeRecoveredPower(ctx context.Context, request protocol.VMPowerRequest) error {
	if _, err := powerObserved(ctx, request); err != nil {
		return err
	}
	if request.Action != "start" {
		return nil
	}
	js, err := e.journals()
	if err != nil {
		return err
	}
	spec := effectivePowerSpec(js, request.VMID)
	if spec == nil {
		return errors.New("VM definition cannot be established for USB start recovery")
	}
	return settleStartedUSB(ctx, spec)
}

// Start and its recovery must inspect the same definition, including unresolved native edits.
func effectivePowerSpec(js []managedJournal, vmID string) *protocol.VMCreateSpec {
	var spec *protocol.VMCreateSpec
	if current, err := managedCurrent(js, vmID); err == nil {
		spec = current.Command.VM
	}
	native := slices.DeleteFunc(slices.Clone(js), func(entry managedJournal) bool { return entry.Stage == "normalizing" })
	if newest, ok := currentDefinitions(native)[vmID]; ok {
		spec = &newest
	}
	return spec
}

func (e *ManagedEngine) powerVM(ctx context.Context, request protocol.VMPowerRequest, spec *protocol.VMCreateSpec) error {
	if request.Action == "start" && spec != nil {
		if err := checkVMAppClaims(e.stateDir, managedPCIRoot, *spec); err != nil {
			return err
		}
	}
	return powerVMObserved(ctx, request, spec, func(devices []usbObservation) {
		e.usbMu.Lock()
		defer e.usbMu.Unlock()
		if e.usbConnected == nil {
			e.usbConnected = map[string]usbObservation{}
		}
		for index, device := range devices {
			e.usbConnected[spec.ID+"/"+spec.USBDevices[index].ID] = device
		}
	})
}
