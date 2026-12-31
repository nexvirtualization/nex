// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

type usbObservation struct {
	protocol.USBDevice
	dir         string
	incarnation string
	fileInfo    os.FileInfo
}

func usbText(dir, name string) string {
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil || len(data) > 512 {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func usbSerial(dir string) string {
	data, err := os.ReadFile(filepath.Join(dir, "serial"))
	if err != nil || len(data) > 257 {
		return ""
	}
	return strings.TrimSuffix(string(data), "\n")
}

func usbRootIdentity(dir string) string {
	version, protocolID := usbText(dir, "version"), usbText(dir, "bDeviceProtocol")
	if len(version) == 0 || !pciHex(protocolID, 2) || (version[0] != '1' && version[0] != '2' && version[0] != '3') {
		return ""
	}
	return "usb" + version[:1] + ":" + protocolID
}

func usbController(dir string) string {
	for current := filepath.Dir(dir); current != filepath.Dir(current); current = filepath.Dir(current) {
		if pciIdentity.MatchString(filepath.Base(current)) {
			return filepath.Base(current)
		}
	}
	return ""
}

func usbEligibility(ctx context.Context, root, dir string) string {
	data, err := os.ReadFile(filepath.Join(dir, "descriptors"))
	if err != nil || len(data) < 18 || len(data) > 65536 || data[0] != 18 || data[1] != 1 {
		return "USB descriptors could not be completely inspected"
	}
	if usbText(dir, "authorized") != "1" || usbText(dir, "bConfigurationValue") == "" || usbText(dir, "bConfigurationValue") == "0" || fmt.Sprintf("%04x", binary.LittleEndian.Uint16(data[8:10])) != usbText(dir, "idVendor") || fmt.Sprintf("%04x", binary.LittleEndian.Uint16(data[10:12])) != usbText(dir, "idProduct") {
		return "USB authorization, configuration or identity is incomplete"
	}
	if data[16] != 0 && usbSerial(dir) == "" {
		return "USB serial identity could not be inspected"
	}
	configs, interfaces := 0, 0
	configEnd, expectedInterfaces := 18, 0
	observedInterfaces := map[byte]bool{}
	for offset := 18; offset < len(data); {
		if ctx.Err() != nil {
			return "USB inspection deadline exceeded"
		}
		if offset+2 > len(data) || data[offset] < 2 || offset+int(data[offset]) > len(data) {
			return "USB descriptors are incomplete"
		}
		length, kind := int(data[offset]), data[offset+1]
		if kind == 2 {
			if offset != configEnd || len(observedInterfaces) != expectedInterfaces {
				return "USB configuration interfaces are incomplete"
			}
			if length < 9 || offset+int(binary.LittleEndian.Uint16(data[offset+2:])) > len(data) {
				return "USB configuration is incomplete"
			}
			configEnd = offset + int(binary.LittleEndian.Uint16(data[offset+2:]))
			expectedInterfaces = int(data[offset+4])
			observedInterfaces = map[byte]bool{}
			configs++
		}
		if offset+length > configEnd {
			return "USB configuration boundary is incomplete"
		}
		if kind == 4 {
			if length < 9 {
				return "USB interface is incomplete"
			}
			interfaces++
			if data[offset+3] == 0 {
				observedInterfaces[data[offset+2]] = true
			}
		}
		if kind == 11 && length < 8 {
			return "USB function association is incomplete"
		}
		offset += length
	}
	if configs != int(data[17]) || configs == 0 || interfaces == 0 || configEnd != len(data) || len(observedInterfaces) != expectedInterfaces {
		return "USB configurations or interfaces are incomplete"
	}
	return peripheralHostUse(ctx, root, dir)
}

// peripheralHostUse checks actual host consumers rather than excluding device classes.
func peripheralHostUse(ctx context.Context, root, dir string) string {
	if reason := disksInUse(root, filepath.Base(dir), mountedDevices(root), swapDevices(root)); reason != "" {
		return reason
	}
	count := 0
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, walkErr error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		count++
		if walkErr != nil || count > 4096 {
			return errors.New("device descendants could not be completely inspected")
		}
		if entry.Name() == "net" && entry.IsDir() {
			inUse, err := networkInUse(filepath.Dir(path))
			if err != nil {
				return errors.New("the host use of this network adapter could not be determined")
			}
			if inUse {
				return errors.New("the host uses this network adapter")
			}
		}
		return nil
	})
	if err != nil {
		return err.Error()
	}
	return ""
}

func observeUSB(root string) ([]usbObservation, error) {
	return observeUSBContext(context.Background(), root)
}

func observeUSBContext(ctx context.Context, root string) ([]usbObservation, error) {
	base := filepath.Join(root, "sys/bus/usb/devices")
	entries, err := os.ReadDir(base)
	if err != nil || len(entries) > 4096 {
		return nil, errors.New("USB topology is unavailable or exceeds the inspection limit")
	}
	roots := map[string]int{}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !strings.HasPrefix(entry.Name(), "usb") {
			continue
		}
		dir, resolveErr := filepath.EvalSymlinks(filepath.Join(base, entry.Name()))
		if resolveErr != nil {
			return nil, errors.New("USB root topology is incomplete")
		}
		roots[usbController(dir)+"/"+usbRootIdentity(dir)]++
	}
	var devices []usbObservation
	for _, entry := range entries {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if strings.Contains(entry.Name(), ":") || strings.HasPrefix(entry.Name(), "usb") {
			continue
		}
		dir, resolveErr := filepath.EvalSymlinks(filepath.Join(base, entry.Name()))
		if resolveErr != nil {
			return nil, errors.New("USB topology changed during inspection")
		}
		device := usbObservation{dir: dir}
		device.Device = protocol.USBDeviceSelector{VendorID: usbText(dir, "idVendor"), ProductID: usbText(dir, "idProduct"), Serial: usbSerial(dir)}
		device.Name = usbText(dir, "product")
		if len(device.Name) > 160 {
			device.Name = "USB device"
		}
		device.Bus, _ = strconv.Atoi(usbText(dir, "busnum"))
		device.Address, _ = strconv.Atoi(usbText(dir, "devnum"))
		controller := usbController(dir)
		rootDir := dir
		for rootDir != filepath.Dir(rootDir) && !strings.HasPrefix(filepath.Base(rootDir), "usb") {
			rootDir = filepath.Dir(rootDir)
		}
		device.Port = protocol.USBPortSelector{Controller: controller, VendorID: strings.TrimPrefix(usbText(pciDir(root, controller), "vendor"), "0x"), DeviceID: strings.TrimPrefix(usbText(pciDir(root, controller), "device"), "0x"), RootHub: usbRootIdentity(rootDir), Ports: usbText(dir, "devpath")}
		device.Reason = usbEligibility(ctx, root, dir)
		shape := protocol.VMUSBDevice{ID: "inspection", Name: "USB", Device: &device.Device}
		portShape := protocol.VMUSBDevice{ID: "inspection", Name: "USB", Port: &device.Port}
		if protocol.ValidateUSBDevices([]protocol.VMUSBDevice{shape}) != nil || protocol.ValidateUSBDevices([]protocol.VMUSBDevice{portShape}) != nil || device.Bus < 1 || device.Bus > 255 || device.Address < 1 || device.Address > 127 || roots[controller+"/"+device.Port.RootHub] != 1 {
			device.Reason = "USB identity or controller/root-hub route is incomplete or ambiguous"
		}
		info, statErr := os.Stat(dir)
		if statErr != nil {
			return nil, errors.New("USB device disappeared during inspection")
		}
		device.incarnation = fmt.Sprintf("%s/%d/%d/%d", dir, device.Bus, device.Address, info.ModTime().UnixNano())
		device.fileInfo = info
		device.Assignable = device.Reason == ""
		if len(device.Device.Serial) > 256 {
			device.Device.Serial = ""
		}
		if !pciHex(device.Device.VendorID, 4) {
			device.Device.VendorID = ""
		}
		if !pciHex(device.Device.ProductID, 4) {
			device.Device.ProductID = ""
		}
		if !pciHex(device.Port.VendorID, 4) {
			device.Port.VendorID = ""
		}
		if !pciHex(device.Port.DeviceID, 4) {
			device.Port.DeviceID = ""
		}
		if len(device.Port.Ports) > 32 {
			device.Port.Ports = ""
		}
		devices = append(devices, device)
		if len(devices) > protocol.HardwareMaxUSBDevices {
			return nil, errors.New("USB inventory exceeds the inspection limit")
		}
	}
	return devices, nil
}

func USBDevicesFromSysfs(root string) protocol.HardwareUSB {
	result := protocol.HardwareUSB{Devices: []protocol.USBDevice{}, Assignments: []protocol.USBAssignmentObservation{}}
	devices, err := observeUSB(root)
	if err != nil {
		result.Unavailable, result.Reason = true, err.Error()
		return result
	}
	for _, device := range devices {
		result.Devices = append(result.Devices, device.USBDevice)
	}
	return result
}

func usbMatches(want protocol.VMUSBDevice, got usbObservation) bool {
	if want.Device != nil {
		return want.Device.VendorID == got.Device.VendorID && want.Device.ProductID == got.Device.ProductID && (want.Device.Serial == "" || want.Device.Serial == got.Device.Serial)
	}
	return want.Port != nil && *want.Port == got.Port
}

func resolveUSB(want protocol.VMUSBDevice, devices []usbObservation) (usbObservation, string, error) {
	var matches []usbObservation
	for _, device := range devices {
		if usbMatches(want, device) {
			matches = append(matches, device)
		}
	}
	if len(matches) == 0 {
		return usbObservation{}, "missing", errors.New("the selected USB device or port is missing")
	}
	if len(matches) != 1 {
		return usbObservation{}, "ambiguous", errors.New("the USB selector matches multiple devices")
	}
	if !matches[0].Assignable {
		return matches[0], "blocked", errors.New(matches[0].Reason)
	}
	return matches[0], "reconnecting", nil
}

func usbOverlap(left, right protocol.VMUSBDevice, devices []usbObservation) bool {
	portOverlap := func(a, b protocol.USBPortSelector) bool {
		return a.Controller == b.Controller && a.VendorID == b.VendorID && a.DeviceID == b.DeviceID && a.RootHub == b.RootHub &&
			(a.Ports == b.Ports || strings.HasPrefix(a.Ports, b.Ports+".") || strings.HasPrefix(b.Ports, a.Ports+"."))
	}
	if left.Port != nil && right.Port != nil {
		return portOverlap(*left.Port, *right.Port)
	}
	if left.Device != nil && right.Device != nil && left.Device.VendorID == right.Device.VendorID && left.Device.ProductID == right.Device.ProductID && (left.Device.Serial == "" || right.Device.Serial == "" || left.Device.Serial == right.Device.Serial) {
		return true
	}
	for _, a := range devices {
		if !usbMatches(left, a) {
			continue
		}
		if right.Port != nil && portOverlap(a.Port, *right.Port) {
			return true
		}
		for _, b := range devices {
			if usbMatches(right, b) && portOverlap(a.Port, b.Port) {
				return true
			}
		}
	}
	if left.Port != nil {
		for _, b := range devices {
			if usbMatches(right, b) && portOverlap(*left.Port, b.Port) {
				return true
			}
		}
	}
	return false
}

func checkUSBClaims(ctx context.Context, want protocol.VMCreateSpec, js []managedJournal, requirePresent bool) error {
	return checkUSBClaimsShared(ctx, want, sharedJournalsOf(js), requirePresent)
}

func checkUSBClaimsShared(ctx context.Context, want protocol.VMCreateSpec, js []*managedJournal, requirePresent bool) error {
	definitions := currentDefinitionsShared(js)
	claims := make([]protocol.VMCreateSpec, 0, len(definitions))
	for id, spec := range definitions {
		if id == want.ID {
			continue
		}
		claims = append(claims, spec)
		if current, err := managedCurrentShared(js, id); err == nil {
			claims = append(claims, *current.Command.VM)
		}
	}
	for _, journal := range js {
		if journal.Command.VM != nil && journal.Command.VM.ID != want.ID && journal.Result.Status != "succeeded" && journal.Result.Status != "failed" {
			claims = append(claims, *journal.Command.VM)
		}
	}
	needed := len(want.USBDevices) > 0
	for _, spec := range claims {
		needed = needed || len(spec.USBDevices) > 0 && len(want.Devices) > 0
	}
	if !needed {
		return nil
	}
	var current protocol.VMCreateSpec
	if journal, err := managedCurrentShared(js, want.ID); err == nil {
		current = *journal.Command.VM
	}
	devices, err := observeUSBContext(ctx, managedPCIRoot)
	if err != nil {
		retained := !requirePresent && len(want.Devices) == 0
		for _, assignment := range want.USBDevices {
			found := false
			for _, previous := range current.USBDevices {
				if protocol.SameUSBDevices([]protocol.VMUSBDevice{assignment}, []protocol.VMUSBDevice{previous}) {
					found = true
				}
			}
			retained = retained && found
		}
		if retained {
			return nil
		}
		return err
	}
	for index, assignment := range want.USBDevices {
		retained := false
		for _, old := range current.USBDevices {
			if protocol.SameUSBDevices([]protocol.VMUSBDevice{assignment}, []protocol.VMUSBDevice{old}) {
				retained = true
			}
		}
		if _, _, err := resolveUSB(assignment, devices); err != nil && (requirePresent || !retained) {
			return fmt.Errorf("USB %s: %w", assignment.Name, err)
		}
		for _, prior := range want.USBDevices[:index] {
			if usbOverlap(assignment, prior, devices) {
				return errors.New("USB assignments overlap within this VM")
			}
		}
		for _, other := range claims {
			if other.ID == want.ID {
				continue
			}
			for _, held := range other.USBDevices {
				if usbOverlap(assignment, held, devices) {
					return fmt.Errorf("USB assignment is reserved by VM %s", other.Name)
				}
			}
		}
	}
	claims = append(claims, want)
	for _, spec := range claims {
		for _, assignment := range spec.USBDevices {
			controllers := map[string]bool{}
			if assignment.Port != nil {
				controllers[assignment.Port.Controller] = true
			}
			for _, device := range devices {
				if usbMatches(assignment, device) {
					controllers[device.Port.Controller] = true
				}
			}
			for _, owner := range claims {
				if spec.ID != want.ID && owner.ID != want.ID {
					continue
				}
				for _, pci := range owner.Devices {
					missingDeviceController := assignment.Device != nil && len(controllers) == 0 && strings.HasPrefix(usbText(pciDir(managedPCIRoot, pci.Address), "class"), "0x0c03")
					if controllers[pci.Address] || missingDeviceController {
						return errors.New("USB assignment overlaps a reserved PCI controller")
					}
				}
			}
		}
	}
	return nil
}

func sameUSBObservation(left, right usbObservation) bool {
	return left.fileInfo != nil && right.fileInfo != nil && os.SameFile(left.fileInfo, right.fileInfo) && left.incarnation == right.incarnation && reflect.DeepEqual(left.USBDevice, right.USBDevice) && right.Assignable
}
