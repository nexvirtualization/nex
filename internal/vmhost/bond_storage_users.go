// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"path/filepath"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

var bondStorageVirsh = managedVirsh
var bondStorageImageChain = imageChainFiles
var bondStorageCanonicalPath = filepath.EvalSymlinks
var bondStorageJobIdle = func(ctx context.Context, id string) bool {
	_, err := bondStorageVirsh(ctx, "domjobinfo", id)
	return exitedWithError(err) && strings.HasSuffix(err.Error(), ": error: Requested operation is not valid: domain is not running")
}

// SnapshotBondStorageUsers checks the managed journal and native definitions
// under the consumer fence. Agent-owned backup and peer work must be checked
// by the supplied callback under the same fence.
func (e *ManagedEngine) SnapshotBondStorageUsers(ctx context.Context, agentDir, operationID string, affected []protocol.StorageRegistration, groups []BondStorageVolumeGroup, checkAgent func(context.Context) error) ([]BondStorageVolumeGroup, error) {
	if checkAgent == nil {
		return nil, errors.New("agent storage operation verification is unavailable")
	}
	if err := BeginBondStorageGuard(ctx, agentDir, operationID); err != nil {
		return nil, err
	}
	managementMu.Lock()
	record, err := loadManagementRecord(filepath.Clean(agentDir))
	managementMu.Unlock()
	if err != nil || record == nil || record.OperationID != operationID || record.StorageGuard != operationID {
		return nil, errors.New("storage consumer fence is unavailable")
	}
	if err := checkAgent(ctx); err != nil {
		return nil, err
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock(lock)
	js, err := e.journals()
	if err != nil {
		return nil, errors.New("managed journal is unavailable")
	}
	ids := map[string]bool{}
	registrations := storageProjection(js)
	for _, item := range affected {
		current, ok := registrations[item.ID]
		if !ok || item.ID == "" || ids[item.ID] || item.Tombstone || current.Generation != item.Generation || current.Identity.String() != item.Identity.String() {
			return nil, errors.New("affected registration changed")
		}
		ids[item.ID] = true
	}
	affectedVMs := map[string]bool{}
	knownVMs := map[string]bool{}
	for _, j := range js {
		if j.Command.VM == nil {
			continue
		}
		vm := j.Command.VM
		if j.Result.Status == "succeeded" {
			knownVMs[strings.ToLower(vm.ID)] = true
		}
		for _, disk := range vm.Disks {
			if ids[disk.StorageID] {
				affectedVMs[strings.ToLower(vm.ID)] = true
			}
		}
	}
	for _, j := range js {
		if j.Result.Status == "succeeded" || j.Result.Status == "failed" && j.StartOutcome != startOutcomeUncertainRequest {
			continue
		}
		id := bondStorageCommandIdentity(j.Command)
		if id == "" || affectedVMs[strings.ToLower(id)] || ids[id] {
			return nil, errors.New("managed storage operation outcome is unsettled")
		}
		// Media, snapshot and update operations can carry paths outside the VM
		// definition; only an unrelated power request has a complete scope here.
		if j.Command.Kind != "vm-power" || !knownVMs[strings.ToLower(id)] {
			return nil, errors.New("managed storage operation scope is unknown")
		}
	}
	output, err := bondStorageVirsh(ctx, "list", "--all", "--uuid")
	if err != nil {
		return nil, errors.New("native domain inventory is unavailable")
	}
	domains := strings.Fields(string(output))
	if len(domains) > 256 {
		return nil, errors.New("native domain inventory is unavailable")
	}
	seen := map[string]bool{}
	for _, rawID := range domains {
		id := strings.ToLower(rawID)
		if !uuidPattern.MatchString(id) {
			return nil, errors.New("native domain identity is invalid")
		}
		if seen[id] {
			return nil, errors.New("native domain identity is ambiguous")
		}
		seen[id] = true
		state, err := bondStorageVirsh(ctx, "domstate", id)
		if err != nil {
			return nil, errors.New("native VM state is unavailable")
		}
		stopped := strings.TrimSpace(string(state)) == "shut off"
		uses := affectedVMs[id]
		for _, args := range [][]string{{"dumpxml", id}, {"dumpxml", id, "--inactive"}} {
			raw, err := bondStorageVirsh(ctx, args...)
			if err != nil {
				return nil, errors.New("native VM definition is unavailable")
			}
			paths, err := bondStorageDomainPaths(raw, id)
			if err != nil {
				return nil, err
			}
			if !stopped {
				heads, err := bondStorageDiskHeads(raw)
				if err != nil {
					return nil, err
				}
				for _, head := range heads {
					chain, err := bondStorageImageChain(ctx, head)
					if err != nil {
						return nil, errors.New("native VM backing chain is unavailable")
					}
					paths = append(paths, chain...)
				}
			}
			for _, path := range paths {
				observed := path
				checked := registrations
				if !stopped {
					if _, _, lvm := lvmVolumeOf(path); !lvm {
						observed, err = bondStorageCanonicalPath(path)
						if err != nil {
							return nil, errors.New("native VM storage path is unavailable")
						}
						checked = make(map[string]protocol.StorageRegistration, len(registrations))
						for key, registration := range registrations {
							if protocol.IsSharedLVM(registration) {
								checked[key] = registration
								continue
							}
							root, err := bondStorageCanonicalPath(storageRegistrationPath(registration))
							if err != nil {
								return nil, errors.New("registered storage path is unavailable")
							}
							registration.Path = root
							checked[key] = registration
						}
					}
				}
				registration, err := storageStartupRepository(observed, checked)
				if err != nil {
					return nil, errors.New("native VM storage ownership is unknown")
				}
				uses = uses || ids[registration.ID]
			}
		}
		if uses {
			if !knownVMs[id] || !stopped {
				return nil, errors.New("affected native VM is active or unmanaged")
			}
			if !bondStorageJobIdle(ctx, id) {
				return nil, errors.New("native VM job state is uncertain")
			}
		}
	}
	known := stoppedBondJournalPaths(js)
	seenGroups := map[string]bool{}
	for i := range groups {
		current, ok := registrations[groups[i].RepositoryID]
		if !ok || !ids[groups[i].RepositoryID] || seenGroups[groups[i].RepositoryID] || !protocol.IsSharedLVM(current) || current.Source.ISCSI.VolumeGroup != groups[i].Name || current.Generation != groups[i].RepositoryGeneration || current.Identity.String() != groups[i].Identity.String() || len(groups[i].Volumes) != 0 || groups[i].Stage != "" {
			return nil, errors.New("logical volume scope does not match affected storage")
		}
		seenGroups[groups[i].RepositoryID] = true
		volumes, err := SnapshotBondStorageVolumes(ctx, groups[i].Name, known)
		if err != nil {
			return nil, err
		}
		groups[i].Volumes = volumes
	}
	return groups, nil
}

func bondStorageDiskHeads(raw []byte) ([]string, error) {
	var domain struct {
		Disks []struct {
			Device string           `xml:"device,attr"`
			Source bondDomainSource `xml:"source"`
		} `xml:"devices>disk"`
	}
	if xml.Unmarshal(raw, &domain) != nil {
		return nil, errors.New("native VM definition is invalid")
	}
	var heads []string
	for _, disk := range domain.Disks {
		if disk.Device != "" && disk.Device != "disk" {
			continue
		}
		head := disk.Source.File
		if head == "" {
			head = disk.Source.Dev
		}
		if head == "" {
			return nil, errors.New("native VM disk is unavailable")
		}
		heads = append(heads, head)
	}
	return heads, nil
}

func bondStorageCommandIdentity(command protocol.Command) string {
	switch command.Kind {
	case "vm-create", "vm-update", "snapshot-create", "snapshot-revert", "snapshot-delete":
		if command.VM != nil {
			return command.VM.ID
		}
	case "vm-power":
		if command.Power != nil {
			return command.Power.VMID
		}
	case "vm-delete":
		if command.Delete != nil {
			return command.Delete.VMID
		}
	case "vm-media":
		if command.VMMedia != nil {
			return command.VMMedia.VMID
		}
	case "vm-disk-detach", "vm-disk-migrate":
		if command.DiskDetach != nil {
			return command.DiskDetach.VMID
		}
	case "vm-disk-attach":
		if command.DiskAttach != nil {
			return command.DiskAttach.VMID
		}
	case "vm-release-retained":
		if command.ReleaseRetained != nil {
			return command.ReleaseRetained.VMID
		}
	case "storage-register":
		if command.Storage != nil {
			return command.Storage.ID
		}
	case "storage-update", "storage-recheck", "storage-detach":
		if command.StorageLifecycle != nil {
			return command.StorageLifecycle.RepositoryID
		}
	}
	return ""
}

type bondDomainSource struct {
	File     string `xml:"file,attr"`
	Dev      string `xml:"dev,attr"`
	Dir      string `xml:"dir,attr"`
	Path     string `xml:"path,attr"`
	Protocol string `xml:"protocol,attr"`
}
type bondDomainBacking struct {
	Source  []bondDomainSource `xml:"source"`
	Backing *bondDomainBacking `xml:"backingStore"`
}

func bondStorageDomainPaths(raw []byte, expectedID string) ([]string, error) {
	var domain struct {
		XMLName xml.Name `xml:"domain"`
		UUID    []string `xml:"uuid"`
		NVRAM   string   `xml:"os>nvram"`
		Disks   []struct {
			Device  string             `xml:"device,attr"`
			Type    string             `xml:"type,attr"`
			Source  []bondDomainSource `xml:"source"`
			Backing *bondDomainBacking `xml:"backingStore"`
		} `xml:"devices>disk"`
		Filesystems []struct {
			Source []bondDomainSource `xml:"source"`
		} `xml:"devices>filesystem"`
		TPMs []struct {
			Backend struct {
				Source []bondDomainSource `xml:"source"`
			} `xml:"backend"`
		} `xml:"devices>tpm"`
		HostDevices []struct {
			Mode string `xml:"mode,attr"`
			Type string `xml:"type,attr"`
		} `xml:"devices>hostdev"`
	}
	if len(raw) == 0 || len(raw) > 4<<20 || xml.Unmarshal(raw, &domain) != nil || domain.XMLName.Local != "domain" || len(domain.UUID) != 1 || strings.ToLower(domain.UUID[0]) != expectedID {
		return nil, errors.New("native VM definition is invalid")
	}
	var paths []string
	add := func(source bondDomainSource, optional bool) error {
		count := 0
		for _, path := range []string{source.File, source.Dev, source.Dir, source.Path} {
			if path == "" {
				continue
			}
			count++
			if !filepath.IsAbs(path) || filepath.Clean(path) != path {
				return errors.New("native VM source path is invalid")
			}
			paths = append(paths, path)
		}
		if source.Protocol != "" || count > 1 || count == 0 && !optional {
			return errors.New("native VM source is unknown")
		}
		return nil
	}
	// A diskless VM's NVRAM store lives in libvirt's directory on the host's own disk, so a bond
	// storage change cannot affect it; a store beside a VM's disk is a source like the disk.
	if path := strings.TrimSpace(domain.NVRAM); path != "" && filepath.Dir(path) != firmwareVariablesDir {
		if err := add(bondDomainSource{File: path}, false); err != nil {
			return nil, err
		}
	}
	for _, disk := range domain.Disks {
		if disk.Type != "file" && disk.Type != "block" {
			return nil, errors.New("native VM disk type is unknown")
		}
		optional := disk.Device == "cdrom" || disk.Device == "floppy"
		if len(disk.Source) > 1 || len(disk.Source) == 0 && !optional {
			return nil, errors.New("native VM disk source is ambiguous")
		}
		source := bondDomainSource{}
		if len(disk.Source) == 1 {
			source = disk.Source[0]
		}
		if err := add(source, optional); err != nil {
			return nil, err
		}
		for backing, depth := disk.Backing, 0; backing != nil; backing, depth = backing.Backing, depth+1 {
			if depth >= 64 {
				return nil, errors.New("native VM backing chain is too deep")
			}
			if len(backing.Source) > 1 || len(backing.Source) == 0 && backing.Backing != nil {
				return nil, errors.New("native VM backing source is ambiguous")
			}
			source := bondDomainSource{}
			if len(backing.Source) == 1 {
				source = backing.Source[0]
			}
			if err := add(source, backing.Backing == nil); err != nil {
				return nil, err
			}
		}
	}
	for _, filesystem := range domain.Filesystems {
		if len(filesystem.Source) != 1 {
			return nil, errors.New("native VM filesystem source is ambiguous")
		}
		if err := add(filesystem.Source[0], false); err != nil {
			return nil, err
		}
	}
	// A passed-through PCI function is not storage Nex tracks; any other host device might be.
	for _, device := range domain.HostDevices {
		if device.Mode != "subsystem" || device.Type != "pci" {
			return nil, errors.New("native VM host device storage is unknown")
		}
	}
	for _, tpm := range domain.TPMs {
		if len(tpm.Backend.Source) > 1 {
			return nil, errors.New("native VM TPM source is ambiguous")
		}
		if len(tpm.Backend.Source) == 1 {
			if p := tpm.Backend.Source[0].Path; filepath.Clean(p) == p && strings.HasPrefix(p, backupTPMStateRoot+"/") {
				continue
			}
			if err := add(tpm.Backend.Source[0], false); err != nil {
				return nil, err
			}
		}
	}
	return paths, nil
}

func stoppedBondJournalPaths(js []managedJournal) map[string]bool {
	known := map[string]bool{}
	for _, j := range js {
		if j.Result.Status != "succeeded" || j.Command.VM == nil || !uuidPattern.MatchString(j.Command.VM.ID) {
			continue
		}
		// These native paths come from completed VM and snapshot journals, not
		// arbitrary operator strings in the command.
		records := []any{j.Disks, j.DiskChains, j.NVRAMPath, j.TPMContainer, j.Snapshot, j.SnapshotRevert, j.SnapshotDelete, j.CurrentProjection}
		for _, record := range records {
			data, err := json.Marshal(record)
			if err != nil {
				continue
			}
			var value any
			if json.Unmarshal(data, &value) != nil {
				continue
			}
			addStoppedBondPaths(known, j.Command.VM.ID, value)
		}
	}
	return known
}

func addStoppedBondPaths(known map[string]bool, vmID string, value any) {
	switch value := value.(type) {
	case string:
		_, name, ok := lvmVolumeOf(value)
		if ok && lvmVolumeVM(name) == vmID {
			known[value] = true
		}
	case []any:
		for _, item := range value {
			addStoppedBondPaths(known, vmID, item)
		}
	case map[string]any:
		for _, item := range value {
			addStoppedBondPaths(known, vmID, item)
		}
	}
}
