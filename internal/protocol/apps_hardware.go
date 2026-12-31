// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"errors"
	"fmt"
	"strings"
)

const AppHardwareCapability = "app-hardware-v2"

const (
	AppHardwareDevices  = "devices"
	AppHardwareNone     = "none"
	AppHardwareDisallow = "disallow"
)

// AppHardware is one service's passthrough devices (AppSettings.Hardware), on the host that has
// them. While that host can run the service, it runs there with these devices; on other hosts an
// HA policy's HAApplicationHardware chooses, and a host no policy names runs it without hardware.
type AppHardware struct {
	Service    string        `json:"service"`
	HostID     string        `json:"host_id"`
	Devices    []VMDevice    `json:"devices,omitempty"`
	USBDevices []VMUSBDevice `json:"usb_devices,omitempty"`
}

// HAApplicationHardware is a service's fallback on hosts other than its device host. It is
// independent of automatic HA actions: it also constrains normal deployment, replacement tasks
// and explicitly requested moves. It has no effect on a service without AppHardware.
type HAApplicationHardware struct {
	ApplicationID string                      `json:"application_id"`
	Service       string                      `json:"service"`
	Hosts         []HAApplicationHardwareHost `json:"hosts"`
}

type HAApplicationHardwareHost struct {
	HostID     string        `json:"host_id"`
	Mode       string        `json:"mode"`
	Devices    []VMDevice    `json:"devices,omitempty"`
	USBDevices []VMUSBDevice `json:"usb_devices,omitempty"`
}

func validAppHardwareHost(id string) bool {
	return id != "" && len(id) <= 128 && !strings.ContainsAny(id, "/ \t\r\n")
}

func validAppHardwareDevices(devices []VMDevice, usb []VMUSBDevice) error {
	if len(devices) == 0 && len(usb) == 0 {
		return errors.New("\"Use these devices\" needs at least one PCI or USB device")
	}
	if err := validateDevices(devices); err != nil {
		return fmt.Errorf("application hardware: %w", err)
	}
	if err := ValidateUSBDevices(usb); err != nil {
		return fmt.Errorf("application hardware: %w", err)
	}
	return nil
}

func validAppHardware(hardware []AppHardware) error {
	if len(hardware) > 32 {
		return errors.New("an application has too many hardware services")
	}
	seen := map[string]bool{}
	for _, h := range hardware {
		if !appPackageID.MatchString(h.Service) || seen[h.Service] {
			return errors.New("each hardware entry needs a different service name")
		}
		seen[h.Service] = true
		if !validAppHardwareHost(h.HostID) {
			return errors.New("hardware needs the host that has the devices")
		}
		if err := validAppHardwareDevices(h.Devices, h.USBDevices); err != nil {
			return err
		}
	}
	return nil
}

func validHAApplicationHardware(bindings []HAApplicationHardware) error {
	if len(bindings) > AppMaxApplications {
		return errors.New("a policy has too many application hardware mappings")
	}
	seen := map[string]bool{}
	for _, a := range bindings {
		if !ValidAppID(a.ApplicationID) || !appPackageID.MatchString(a.Service) {
			return errors.New("hardware mapping needs an application ID and service name")
		}
		key := a.ApplicationID + "/" + a.Service
		if seen[key] {
			return errors.New("application service hardware mapping is repeated")
		}
		seen[key] = true
		if len(a.Hosts) > 128 {
			return errors.New("application hardware mapping has too many hosts")
		}
		hosts := map[string]bool{}
		for _, h := range a.Hosts {
			if !validAppHardwareHost(h.HostID) || hosts[h.HostID] {
				return errors.New("each host can be listed once")
			}
			hosts[h.HostID] = true
			switch h.Mode {
			case AppHardwareDevices:
				if err := validAppHardwareDevices(h.Devices, h.USBDevices); err != nil {
					return err
				}
			case AppHardwareNone, AppHardwareDisallow:
				if len(h.Devices) != 0 || len(h.USBDevices) != 0 {
					return errors.New("devices can only be chosen on a host set to \"Use these devices\"")
				}
			default:
				return errors.New("each host must be set to Use these devices, Run without hardware, or Do not run on this host")
			}
		}
	}
	return nil
}
