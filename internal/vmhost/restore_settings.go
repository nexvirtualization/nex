// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"cmp"
	"context"
	"slices"

	"github.com/nexvirtualization/nex/internal/protocol"
)

type restorePlacementKey struct{}

// WithRestorePlacement marks a stopped restore that has already collected its
// start-time warnings. Ordinary creates, edits and snapshot clones stay strict.
func WithRestorePlacement(ctx context.Context) context.Context {
	return context.WithValue(ctx, restorePlacementKey{}, true)
}

// RestoreSettings checks a stopped VM before a restore reserves its definition.
func (e *ManagedEngine) RestoreSettings(ctx context.Context, spec *protocol.VMCreateSpec) ([]protocol.BackupAdvisory, error) {
	js, err := e.journals()
	if err != nil {
		return nil, err
	}
	var notes []protocol.BackupAdvisory
	for _, id := range []*string{&spec.MediaID, &spec.DriversMediaID} {
		if *id == "" {
			continue
		}
		disc := *spec
		disc.MediaID, disc.DriversMediaID = *id, ""
		if err := placementMedia(ctx, js, disc, false); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			subject := "Driver disc"
			if id == &spec.MediaID {
				subject = "Install disc"
				spec.Boot.MediaBootOrder = 0
				if !slices.ContainsFunc(spec.Disks, func(d protocol.VMDisk) bool { return d.BootOrder > 0 }) {
					spec.Disks = slices.Clone(spec.Disks)
					spec.Disks[0].BootOrder = 1
				}
			}
			notes = append(notes, protocol.BackupAdvisory{Code: "media_missing", Subject: subject, Recorded: *id, Message: "The disc became unavailable. Attach it after restoring the VM."})
			*id = ""
		}
	}
	err = managedCapacityAt(WithRestorePlacement(ctx), e.stateDir, spec, js, &notes, false)
	return notes, err
}

// PCI functions in one isolation group have to be assigned together.
func restoreDevices(ctx context.Context, stateDir string, v *protocol.VMCreateSpec, js []managedJournal, drop bool, notes *[]protocol.BackupAdvisory) {
	missing := func(name, recorded string) {
		*notes = append(*notes, protocol.BackupAdvisory{Code: "device_missing", Subject: name, Recorded: recorded, Message: "Device left out. Check availability and memory settings before adding it back."})
	}
	pci, usb := v.Devices, v.USBDevices
	v.Devices, v.USBDevices = nil, nil
	if len(pci) > 0 {
		byAddress := map[string]protocol.PCIDevice{}
		if !drop {
			for _, d := range PCIDevicesFromSysfs(managedPCIRoot) {
				byAddress[d.Address] = d
			}
		}
		for _, d := range pci {
			if slices.Contains(v.Devices, d) {
				continue
			}
			group := []protocol.VMDevice{d}
			for _, peer := range pci {
				if peer.Address != d.Address && slices.Contains(byAddress[d.Address].Bundle, peer.Address) {
					group = append(group, peer)
				}
			}
			candidate := *v
			candidate.Devices = group
			if drop || checkVMDevices(candidate, js, stateDir) != nil {
				missing(cmp.Or(d.Name, "PCI device"), d.Address)
				continue
			}
			v.Devices = append(v.Devices, group...)
		}
	}
	if len(usb) > 0 {
		devices, err := observeUSBContext(ctx, managedPCIRoot)
		for _, d := range usb {
			candidate := *v
			candidate.USBDevices = append(v.USBDevices, d)
			device, _, resolveErr := resolveUSB(d, devices)
			if drop || err != nil || resolveErr != nil || checkVMDevices(candidate, js, stateDir) != nil || usbLiveAvailable(ctx, v.ID, d.ID, device) != nil {
				missing(cmp.Or(d.Name, "USB device"), d.ID)
				continue
			}
			v.USBDevices = candidate.USBDevices
		}
	}
}
