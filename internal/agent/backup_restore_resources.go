// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// A name is useful only when it identifies one resource on this host.
func restoreResourceID(targets map[string]string, id, name string) string {
	if _, ok := targets[id]; ok {
		return id
	}
	var match string
	for target, label := range targets {
		if name != "" && name == label {
			if match != "" {
				return ""
			}
			match = target
		}
	}
	return match
}

func restoreStorage(s *Store, engine *vmhost.ManagedEngine, refs *protocol.BackupReferences, captured protocol.VMCreateSpec) (storage []protocol.StorageRegistration, suggestedStorageID string, ids, names []string) {
	if refs == nil {
		refs = &protocol.BackupReferences{}
	}
	storage, _ = engine.AppliedStorage()
	blocked := blockedStorageIDs(s)
	storage = slices.DeleteFunc(storage, func(r protocol.StorageRegistration) bool {
		return r.Tombstone || r.ClusterID != s.State.ClusterID || r.HostID != s.State.HostID || slices.Contains(blocked, r.ID)
	})
	targets := map[string]string{}
	for _, r := range storage {
		targets[r.ID] = r.Name
	}

	for _, d := range captured.Disks {
		if slices.Contains(ids, d.StorageID) {
			continue
		}
		ids = append(ids, d.StorageID)
		var name string
		for _, ref := range refs.Storages {
			if ref.ID == d.StorageID {
				name = ref.Name
				break
			}
		}
		names = append(names, cmp.Or(name, d.StorageID))
		if suggestedStorageID == "" {
			suggestedStorageID = restoreResourceID(targets, d.StorageID, name)
		}
	}
	return storage, suggestedStorageID, ids, names
}

func restoreResources(ctx context.Context, s *Store, engine *vmhost.ManagedEngine, manifest protocol.BackupManifest, captured protocol.VMCreateSpec, spec *protocol.VMCreateSpec) (suggestedStorageID string, notes []protocol.BackupAdvisory) {
	refs := manifest.References
	if refs == nil {
		refs = &protocol.BackupReferences{}
	}
	storage, suggestedStorageID, ids, names := restoreStorage(s, engine, refs, captured)
	if len(ids) > 1 {
		notes = append(notes, protocol.BackupAdvisory{Code: "storage_differs", Subject: "Disks", Recorded: strings.Join(names, ", "), Message: "These disks used several storage locations. All disks go to the selected storage."})
	} else if len(ids) == 1 && len(spec.Disks) > 0 && spec.Disks[0].StorageID != ids[0] && spec.Disks[0].StorageID != suggestedStorageID {
		notes = append(notes, protocol.BackupAdvisory{Code: "storage_differs", Subject: "Disks", Recorded: names[0], Message: "The selected storage differs from the backup. Check where the disks will go."})
	}

	if captured.MediaID != "" || captured.DriversMediaID != "" {
		media, _ := hostMedia(ctx, s, storage)
		discs := map[string]string{}
		for _, disc := range media {
			discs[disc.ID] = disc.Name
		}
		match := func(subject, id, other string) string {
			if id == "" {
				return ""
			}
			var name string
			for _, ref := range refs.Media {
				if ref.ID == id {
					name = ref.Name
					break
				}
			}
			if target := restoreResourceID(discs, id, name); target != "" && target != other {
				return target
			}
			notes = append(notes, protocol.BackupAdvisory{Code: "media_missing", Subject: subject, Recorded: cmp.Or(name, id), Message: "The disc could not be matched. Attach it after restoring the VM."})
			return ""
		}
		spec.MediaID = match("Install disc", captured.MediaID, captured.DriversMediaID)
		spec.DriversMediaID = match("Driver disc", captured.DriversMediaID, spec.MediaID)
	}
	// restoreDisks makes the first disk bootable if the CD was the only boot device.
	if captured.MediaID == "" || spec.MediaID != "" {
		spec.Boot.MediaBootOrder = captured.Boot.MediaBootOrder
		if len(spec.Disks) > 0 {
			spec.Disks[0].BootOrder = captured.Disks[0].BootOrder
		}
	} else {
		spec.Boot.MediaBootOrder = 0
	}

	for _, tag := range captured.Tags {
		if colour := refs.TagColours[tag]; colour != "" {
			notes = append(notes, protocol.BackupAdvisory{Code: "tag_colour_recorded", Subject: tag, Recorded: colour, Message: "The tag uses this cluster's colour. Check it in the tag editor."})
		}
	}
	hasFirmware := func(kind string) bool {
		return slices.ContainsFunc(manifest.Firmware, func(f protocol.BackupFirmwareArtifact) bool { return f.Kind == kind })
	}
	if captured.Boot.Firmware == "uefi" && !hasFirmware("nvram") {
		notes = append(notes, protocol.BackupAdvisory{Code: "nvram_missing", Subject: "Firmware", Recorded: "UEFI", Message: "UEFI settings are missing. Secure Boot keys will reset. Have the BitLocker or LUKS recovery key ready."})
	}
	if captured.Boot.TPMEnabled() && !hasFirmware("swtpm") {
		notes = append(notes, protocol.BackupAdvisory{Code: "tpm_missing", Subject: "TPM", Recorded: captured.Boot.TPM, Message: "TPM data is missing. Have the BitLocker or LUKS recovery key ready."})
	}
	return suggestedStorageID, notes
}
