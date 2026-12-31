// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"errors"
	"reflect"
	"regexp"
	"slices"
	"time"
	"unicode/utf8"
)

const MaxVMUSBDevices = 8
const HardwareMaxUSBDevices = 256
const HardwareMaxUSBAssignments = 1024

// USBOnlyUpdate keeps a live USB edit separate from changes to other guest settings.
func USBOnlyUpdate(before, after VMCreateSpec) bool {
	if SameUSBDevices(before.USBDevices, after.USBDevices) {
		return false
	}
	if !slices.Equal(before.Disks, after.Disks) || !slices.Equal(before.NICs, after.NICs) || !slices.Equal(before.Devices, after.Devices) || !slices.Equal(before.Tags, after.Tags) || !slices.Equal(before.CPU.Features, after.CPU.Features) {
		return false
	}
	// Empty arrays and omitted collections describe the same guest settings.
	after.Disks, after.NICs = before.Disks, before.NICs
	after.Devices, after.Tags = before.Devices, before.Tags
	after.CPU.Features = before.CPU.Features
	after.USBDevices = before.USBDevices
	after.Revision, after.StartAfterCreate = before.Revision, before.StartAfterCreate
	return reflect.DeepEqual(before, after)
}

type USBDeviceSelector struct {
	VendorID  string `json:"vendor_id"`
	ProductID string `json:"product_id"`
	Serial    string `json:"serial,omitempty"`
}

type USBPortSelector struct {
	Controller string `json:"controller"`
	VendorID   string `json:"vendor_id"`
	DeviceID   string `json:"device_id"`
	RootHub    string `json:"root_hub"`
	Ports      string `json:"ports"`
}

type VMUSBDevice struct {
	ID     string             `json:"id"`
	Name   string             `json:"name"`
	Device *USBDeviceSelector `json:"device,omitempty"`
	Port   *USBPortSelector   `json:"port,omitempty"`
}

type USBDevice struct {
	Device       USBDeviceSelector `json:"device"`
	Port         USBPortSelector   `json:"port"`
	Name         string            `json:"name"`
	Bus          int               `json:"bus"`
	Address      int               `json:"address"`
	Assignable   bool              `json:"assignable"`
	AssignedVMID string            `json:"assigned_vm_id,omitempty"`
	AssignedID   string            `json:"assigned_id,omitempty"`
	Reason       string            `json:"reason,omitempty"`
	// The application service on this host whose hardware claim holds the device.
	AssignedApplicationID      string `json:"assigned_application_id,omitempty"`
	AssignedApplicationService string `json:"assigned_application_service,omitempty"`
}

type USBAssignmentObservation struct {
	VMID       string    `json:"vm_id"`
	ID         string    `json:"id"`
	Status     string    `json:"status"`
	Reason     string    `json:"reason,omitempty"`
	ObservedAt time.Time `json:"observed_at"`
}

type HardwareUSB struct {
	Devices     []USBDevice                `json:"devices"`
	Assignments []USBAssignmentObservation `json:"assignments"`
	Unavailable bool                       `json:"unavailable,omitempty"`
	Reason      string                     `json:"reason,omitempty"`
}

var usbAssignmentID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
var usbPorts = regexp.MustCompile(`^[1-9][0-9]?(\.[1-9][0-9]?){0,6}$`)
var usbRootHub = regexp.MustCompile(`^usb[123]:[0-9a-f]{2}$`)

func ValidateUSBDevices(devices []VMUSBDevice) error {
	if len(devices) > MaxVMUSBDevices {
		return errors.New("a VM allows at most 8 USB devices")
	}
	seen := map[string]bool{}
	for _, assignment := range devices {
		if !usbAssignmentID.MatchString(assignment.ID) || seen[assignment.ID] || len(assignment.Name) == 0 || len(assignment.Name) > 160 || !utf8.ValidString(assignment.Name) {
			return errors.New("each USB device must be listed once, with a name of up to 160 characters")
		}
		seen[assignment.ID] = true
		if (assignment.Device == nil) == (assignment.Port == nil) {
			return errors.New("choose either a USB device or a USB port for each assignment, not both")
		}
		if device := assignment.Device; device != nil {
			if !pciID.MatchString(device.VendorID) || !pciID.MatchString(device.ProductID) || len(device.Serial) > 256 || !utf8.ValidString(device.Serial) {
				return errors.New("the USB device's vendor, product or serial is not valid")
			}
		}
		if port := assignment.Port; port != nil {
			if !pciAddress.MatchString(port.Controller) || !pciID.MatchString(port.VendorID) || !pciID.MatchString(port.DeviceID) || !usbRootHub.MatchString(port.RootHub) || !usbPorts.MatchString(port.Ports) {
				return errors.New("the USB port is not valid; choose it again from the host's list")
			}
		}
	}
	return nil
}

func SameUSBDevices(left, right []VMUSBDevice) bool {
	if len(left) != len(right) {
		return false
	}
	for _, wanted := range left {
		found := false
		for _, other := range right {
			if wanted.ID == other.ID && reflect.DeepEqual(wanted.Device, other.Device) && reflect.DeepEqual(wanted.Port, other.Port) {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}
