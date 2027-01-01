// SPDX-License-Identifier: AGPL-3.0-only
package agent

// A VM whose disks sit on storage the target host cannot reach moves by copying those disks. The
// master plans the copy once, records the plan on the move before any host acts on it, and then
// only asks: the target reserves exactly the files the plan names, the source sends them with the
// disk-transfer data plane (disk_transfer.go), and the target verifies them when it imports the VM.
// A stopped VM's whole backing chains travel and the target defines the VM on its own copies; a
// running VM's read-only backing layers travel first, the target pre-creates the empty active
// layer, and libvirt's incremental storage copy fills it during the live migration. The source
// keeps its copies, and stays able to run the VM, until the cutover is durable; its release
// step then deletes them.

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// clusterVMMigrateCopyDisks is the stage between prepare and the target taking the VM: the plan is
// recorded and the data plane carries the disks. A relocation then goes on as target-defined,
// a live migration as target-prepared.
const clusterVMMigrateCopyDisks = "copy-disks"

var (
	// clusterVMCopyPollWindow is how long one drive of the copy stage watches the transfer, so the
	// progress the inventory shows stays fresh; clusterVMCopyPollInterval is the time between readings.
	clusterVMCopyPollWindow   = 20 * time.Second
	clusterVMCopyPollInterval = 3 * time.Second
	// clusterVMCopyReservationTTL is how long the target holds its reservation; a redrive that
	// finds it gone reserves again.
	clusterVMCopyReservationTTL = 24 * time.Hour
)

// clusterVMCopyMargin is the free space a target storage keeps beyond the disks it receives.
const clusterVMCopyMargin = 256 << 20

// clusterVMCopyDisk is one disk the move copies: the storage it leaves and the one it lands on,
// its chain on each host, head first, and the virtual size of the active layer.
type clusterVMCopyDisk struct {
	Index           int      `json:"index"`
	SourceStorageID string   `json:"source_storage_id"`
	TargetStorageID string   `json:"target_storage_id,omitempty"`
	SourceChain     []string `json:"source_chain,omitempty"`
	TargetChain     []string `json:"target_chain,omitempty"`
	VirtualBytes    int64    `json:"virtual_bytes,omitempty"`
	// Device is the guest-side name of the disk (vda), which libvirt's storage copy selects it by.
	Device string `json:"device,omitempty"`
}

// clusterVMDiskReadStep are the disk steps that change nothing a move records, so they run without
// an acknowledged record; the move preview, which has none, uses them.
func clusterVMDiskReadStep(step string) bool {
	return step == "disk-sizes" || step == "disk-targets" || step == "disk-status"
}

// clusterVMCopy is the plan of a move's disk copy. It is recorded with the move before any host
// acts on it, so a restarted master resumes the same copy. Files are the data-plane files in
// order: every layer of each copied disk (a live move leaves out each active layer, which the
// target pre-creates), then the VM's snapshot firmware copies, then the staged files named in
// Staged: firmware artifacts and the archives of snapshot firmware trees, whose host-specific
// paths the hosts fill in. Display is what the operator is told. Rehome is where the VM's
// snapshot history is moved to: the storage and paths the points name are rewritten for it.
type clusterVMCopy struct {
	TransferID    string                            `json:"transfer_id"`
	Disks         []clusterVMCopyDisk               `json:"disks"`
	Files         []diskTransferFile                `json:"files,omitempty"`
	Firmware      []protocol.BackupFirmwareArtifact `json:"firmware,omitempty"`
	Extras        []clusterVMCopyExtra              `json:"extras,omitempty"`
	Staged        []string                          `json:"staged,omitempty"`
	Rehome        *vmhost.SnapshotRehome            `json:"rehome,omitempty"`
	LocalFirmware bool                              `json:"local_firmware,omitempty"`
	// SourceFirmware are the firmware files the source keeps in the VM's directory on the share
	// the move copies (the variable store, a TPM container), deleted from the source with its
	// disks. They travel as staged firmware, except that a live move sends TPM state in the
	// migration stream.
	SourceFirmware []string `json:"source_firmware,omitempty"`
	// TargetTPM is the base name of the VM's TPM container beside its first disk on the target: a
	// stopped move installs it there, a live one fills the operation-tagged container named from it
	// (vmhost.MigrationTPMContainer).
	TargetTPM string `json:"target_tpm,omitempty"`
	// Folder is the VM's folder on the target storages: its own, or the first numbered one free on
	// all of them when every disk is copied and the target holds another folder of that name. Kept
	// are the folders of the disks the move leaves in place, as the VM's current layout names them:
	// a copied disk may land beside them, in a folder the reservation uses as it is.
	Folder  string                       `json:"folder,omitempty"`
	Kept    []string                     `json:"kept,omitempty"`
	Bytes   int64                        `json:"bytes,omitempty"`
	Display []protocol.ClusterVMMoveCopy `json:"display,omitempty"`
}

// clusterVMCopyExtra is a firmware copy of a snapshot point ("nvram" or "tpm") that travels with the
// VM beside its disks. The source stages it under Name in a neutral form (the raw variable store, or
// a tar of the TPM state) whatever form it has there; the target builds it at Target in the form its
// own storage keeps it in, a file or tree beside the disks or a volume of shared LVM.
type clusterVMCopyExtra struct {
	Path   string `json:"path"`
	Target string `json:"target"`
	Kind   string `json:"kind"`
	Name   string `json:"name"`
}

// staged is the name of the extra's staged file.
func (e clusterVMCopyExtra) staged() string {
	if e.Kind == "tpm" {
		return e.Name + ".tar"
	}
	return e.Name
}

// clusterVMMigrateDisks answers a disk step. Sources, Extras and Firmware answer disk-sizes,
// Targets disk-targets, Token and Files disk-reserve (the token is a secret the master holds in
// memory for the one request that hands it to the sender), Progress disk-status, Manifests
// disk-install: the manifest of each snapshot firmware copy the target built, by its path.
type clusterVMMigrateDisks struct {
	Sources       []vmhost.MigrationDiskSource               `json:"sources,omitempty"`
	Extras        []vmhost.MigrationExtra                    `json:"extras,omitempty"`
	Firmware      []protocol.BackupFirmwareArtifact          `json:"firmware,omitempty"`
	LocalFirmware bool                                       `json:"local_firmware,omitempty"`
	FirmwareFiles []string                                   `json:"firmware_files,omitempty"`
	Targets       []vmhost.MigrationStorage                  `json:"targets,omitempty"`
	Token         string                                     `json:"token,omitempty"`
	Files         []diskTransferFile                         `json:"files,omitempty"`
	Progress      *diskTransferProgress                      `json:"progress,omitempty"`
	Manifests     map[string]vmhost.SnapshotFirmwareManifest `json:"manifests,omitempty"`
}

// clusterVMCopyTransferID is the data-plane transfer of a move: one per operation.
func clusterVMCopyTransferID(operationID string) string {
	sum := sha256.Sum256([]byte(operationID))
	return "mv-" + hex.EncodeToString(sum[:16])
}

// clusterVMCopySourceDir is where the source stages the firmware files it sends.
func clusterVMCopySourceDir(s *Store, transferID string) string {
	return filepath.Join(s.dir, "disk-transfer-source", transferID)
}

// clusterMigrationStorageShared reports whether storageID is cluster-shared in the master's
// registrations: shared LVM, or NFS whose repository the storage lease covers. A VM moves such a
// disk in place; any other disk is copied.
func clusterMigrationStorageShared(membership protocol.ClusterMembership, storage []protocol.StorageRegistration, storageID string) bool {
	return slices.ContainsFunc(storage, func(registration protocol.StorageRegistration) bool {
		if registration.ID != storageID || registration.Tombstone || registration.Status != "" && registration.Status != "succeeded" {
			return false
		}
		if protocol.IsSharedLVM(registration) {
			return true
		}
		if registration.StorageKind() != protocol.StorageKindNFS || membership.StorageLease == nil {
			return false
		}
		return slices.ContainsFunc(membership.StorageLease.Repositories, func(repository protocol.ClusterStorageLeaseRepository) bool {
			return repository.RepositoryID == storageID && repository.RepositoryGeneration == registration.Generation &&
				vmhost.StorageIdentityMatchesExpected(repository.RepositoryIdentity, registration.Identity)
		})
	})
}

// clusterMigrationStorageSharedFor is clusterMigrationStorageShared for a move from source to
// target. When the owner is confirmed powered off, no copy is possible (a copy reads from the
// owner), so a cluster-shared NFS or SMB repository the target can reach is re-homed in place too,
// like a leased one: the files stay where they are. So is a local or ZFS repository of the source
// that the target has imported since, over the same filesystem or pool and dataset at the same
// data root. Without a lease fence the exclusive-writer proof for it is the operator's powered-off
// confirmation plus Core's checks, which Recover VMs makes before it asks for
// the move. A move with a live owner keeps copying such storage.
func clusterMigrationStorageSharedFor(membership protocol.ClusterMembership, storage []protocol.StorageRegistration, storageID, source, target string, sourceOff bool) bool {
	if clusterMigrationStorageShared(membership, storage, storageID) {
		return true
	}
	return sourceOff && slices.ContainsFunc(storage, func(registration protocol.StorageRegistration) bool {
		if registration.ID != storageID || registration.Tombstone || registration.Status != "" && registration.Status != "succeeded" {
			return false
		}
		if clusterRecoveryHostRepository(registration) {
			return registration.HostID == target && clusterStorageManifestReachable(registration) && slices.ContainsFunc(storage, func(old protocol.StorageRegistration) bool {
				return old.ID == storageID && old.HostID == source && old.Path == registration.Path && clusterRecoverySameBacking(old, registration.Identity)
			})
		}
		if !protocol.IsClusterSharedStorage(registration) {
			return false
		}
		return slices.Contains(registration.Capabilities.EligibleHostIDs, target) ||
			target == membership.MasterHostID && registration.HostID == target && registration.Access.Status == "healthy" && registration.Access.Readable
	})
}

// clusterVMCopiedDisksOf are the disks the pending move of record copies: none of the file
// repositories re-homed in place for a move from a powered-off owner.
func clusterVMCopiedDisksOf(membership protocol.ClusterMembership, storage []protocol.StorageRegistration, record clusterVMRecord) []int {
	p := record.PendingMigration
	var copied []int
	for i, disk := range record.Spec.Disks {
		if p == nil && !clusterMigrationStorageShared(membership, storage, disk.StorageID) ||
			p != nil && !clusterMigrationStorageSharedFor(membership, storage, disk.StorageID, p.SourceHostID, p.TargetHostID, p.SourcePoweredOff) {
			copied = append(copied, i)
		}
	}
	return copied
}

// clusterVMCopiedDisks are the indexes of spec's disks that a move copies.
func clusterVMCopiedDisks(membership protocol.ClusterMembership, storage []protocol.StorageRegistration, spec protocol.VMCreateSpec) []int {
	var copied []int
	for i, disk := range spec.Disks {
		if !clusterMigrationStorageShared(membership, storage, disk.StorageID) {
			copied = append(copied, i)
		}
	}
	return copied
}

// clusterVMCopyTargetIDs are the storages the plan copies disks to, for the target-storage checks
// that apply to cluster-shared storage only.
func clusterVMCopyTargetIDs(plan *clusterVMCopy) []string {
	if plan == nil {
		return nil
	}
	ids := make([]string, 0, len(plan.Disks))
	for _, disk := range plan.Disks {
		ids = append(ids, disk.TargetStorageID)
	}
	return ids
}

// clusterVMMigrationLayout is the layout the VM has on the target: the source's with every copied
// disk on its target chain. Firmware state that travels is installed by the target beside the
// first disk (TargetTPM names its container).
func clusterVMMigrationLayout(p *clusterVMPendingMigration) vmhost.MigrationLayout {
	if p.Copy == nil {
		return *p.Layout
	}
	layout := *p.Layout
	layout.Disks, layout.DiskChains = slices.Clone(layout.Disks), slices.Clone(layout.DiskChains)
	for _, disk := range p.Copy.Disks {
		layout.Disks[disk.Index], layout.DiskChains[disk.Index] = disk.TargetChain[0], slices.Clone(disk.TargetChain)
	}
	// Firmware that travels is installed by the target beside the first disk.
	if p.Copy.LocalFirmware {
		layout.NVRAM, layout.TPM, layout.LocalFirmware = "", p.Copy.TargetTPM, true
	}
	return layout
}

func clusterVMCopyHostName(membership protocol.ClusterMembership, hostID string) string {
	if member, ok := clusterMemberByID(membership, hostID); ok && member.Hostname != "" {
		return member.Hostname
	}
	return hostID
}

func clusterVMCopyGiB(bytes int64) string {
	return strconv.FormatFloat(float64(bytes)/(1<<30), 'f', 1, 64) + " GiB"
}

// clusterVMMoveStorage is how a storage registration of the target is offered.
func clusterVMMoveStorage(c vmhost.MigrationStorage) protocol.ClusterVMMoveStorage {
	return protocol.ClusterVMMoveStorage{ID: c.Registration.ID, Name: c.Registration.Name, Kind: c.Registration.StorageKind(), FreeBytes: int64(min(c.FreeBytes, 1<<62))}
}

// chooseClusterVMCopyStorage picks the storage of the target that receives the disks of one source
// storage: one that fits them and is not the very storage the source reads (the target mounting
// the same share is no copy), of the source's kind first, then with the most free space. need is the
// room the disks take as files and needVolumes what they take as shared LVM volumes, which hold
// every layer fully allocated. override is the operator's choice, which must be among the storages
// that fit. fits lists them in preference order.
func chooseClusterVMCopyStorage(source protocol.StorageRegistration, need, needVolumes int64, candidates []vmhost.MigrationStorage, override string) (chosen vmhost.MigrationStorage, fits []vmhost.MigrationStorage, err error) {
	same := source.Identity.String()
	for _, candidate := range candidates {
		volumes := protocol.IsSharedLVM(candidate.Registration)
		required := need
		if volumes {
			required = needVolumes
		}
		switch {
		case same != "{}" && candidate.Registration.Identity.String() == same:
		case int64(min(candidate.FreeBytes, 1<<62)) < required+clusterVMCopyMargin:
		default:
			fits = append(fits, candidate)
		}
	}
	slices.SortStableFunc(fits, func(a, b vmhost.MigrationStorage) int {
		if sameKind := func(c vmhost.MigrationStorage) bool { return c.Registration.StorageKind() == source.StorageKind() }; sameKind(a) != sameKind(b) {
			if sameKind(a) {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(b.FreeBytes, a.FreeBytes); c != 0 {
			return c
		}
		return cmp.Compare(a.Registration.ID, b.Registration.ID)
	})
	if override != "" {
		for _, candidate := range fits {
			if candidate.Registration.ID == override {
				return candidate, fits, nil
			}
		}
		return chosen, fits, errors.New("storage " + override + " cannot hold the disks on storage " + source.Name + "; it is missing on the target host, too small or the same storage")
	}
	if len(fits) == 0 {
		return chosen, nil, errors.New("the target host has no storage that can hold the " + clusterVMCopyGiB(need) + " of disks on storage " + source.Name)
	}
	return fits[0], fits, nil
}

// buildClusterVMCopyPlan reads the disks on the source and the storage on the target and plans the
// copy: nothing changes except the firmware files the source stages (when transferID is not
// empty). next is the VM's definition on the target; its copied disks are given their target
// storage here.
func buildClusterVMCopyPlan(ctx context.Context, s *Store, membership protocol.ClusterMembership, record clusterVMRecord, p *clusterVMPendingMigration, indexes []int, transferID string, preview *migrationPreviewSource) (*clusterVMCopy, error) {
	id := record.VMID
	copied := make([]clusterVMCopyDisk, len(indexes))
	for i, index := range indexes {
		copied[i] = clusterVMCopyDisk{Index: index, SourceStorageID: record.Spec.Disks[index].StorageID}
	}
	historyFiles, err := clusterVMCopyHistoryFiles(s, record)
	if err != nil {
		return nil, err
	}
	// The copies that lie in volumes of shared LVM are shared with the cluster and stay where they are.
	historyFiles = slices.DeleteFunc(historyFiles, func(file vmhost.SnapshotHistoryFile) bool { return file.Volume })
	requested := make([]clusterVMCopyExtra, len(historyFiles))
	for i, file := range historyFiles {
		requested[i] = clusterVMCopyExtra{Path: file.Path, Kind: file.Kind, Name: "extra-" + strconv.Itoa(i)}
	}
	var sized clusterVMMigrateReply
	if preview != nil && preview.sized != nil {
		sized, err = *preview.sized, preview.sizingErr
	} else {
		sized, err = clusterVMMigrateCall(ctx, s, membership, p.SourceHostID, clusterVMMigrateStep{
			Step: "disk-sizes", OperationID: p.OperationID, VMID: id, Live: p.Live, Spec: &record.Spec, Copy: &clusterVMCopy{TransferID: transferID, Disks: copied, Extras: requested},
		})
		if preview != nil {
			preview.sized = &sized
			preview.sizingErr = err
		}
	}
	if err != nil {
		return nil, err
	}
	targets, err := clusterVMMigrateCall(ctx, s, membership, p.TargetHostID, clusterVMMigrateStep{
		Step: "disk-targets", OperationID: p.OperationID, VMID: id, Spec: &p.Next, Copy: &clusterVMCopy{Disks: copied},
	})
	if err != nil {
		return nil, err
	}
	if sized.Disks == nil || targets.Disks == nil || len(sized.Disks.Sources) != len(indexes) {
		return nil, errors.New("host " + p.SourceHostID + " did not describe the disks to copy")
	}
	plan := &clusterVMCopy{TransferID: transferID, Disks: copied, Firmware: sized.Disks.Firmware, LocalFirmware: sized.Disks.LocalFirmware, SourceFirmware: sized.Disks.FirmwareFiles}
	candidates := slices.Clone(targets.Disks.Targets)
	targetHost := clusterVMCopyHostName(membership, p.TargetHostID)
	// Disks of one source storage go to one target storage.
	var order []string
	needs, bytes := map[string]int64{}, map[string]int64{}
	names, sources := map[string][]string{}, map[string]protocol.StorageRegistration{}
	// A shared LVM volume holds a layer fully allocated, whatever the file the layer is now.
	volumeNeeds := map[string]int64{}
	for i, source := range sized.Disks.Sources {
		disk := &plan.Disks[i]
		if source.Index != disk.Index || len(source.Layers) == 0 {
			return nil, errors.New("host " + p.SourceHostID + " described the disks to copy out of order")
		}
		disk.VirtualBytes = source.VirtualBytes
		for _, layer := range source.Layers {
			disk.SourceChain = append(disk.SourceChain, layer.Path)
		}
		stored := source.Layers
		if p.Live {
			// The target pre-creates the active layer; libvirt fills it, but it will hold what the
			// source's holds, so it still needs the room.
			stored = source.Layers[1:]
			needs[source.Storage.ID] += source.Layers[0].Bytes
		}
		for _, layer := range stored {
			needs[source.Storage.ID] += layer.Bytes
			bytes[source.Storage.ID] += layer.Bytes
		}
		volumeNeeds[source.Storage.ID] += int64(len(source.Layers)) * source.VirtualBytes
		if _, known := sources[source.Storage.ID]; !known {
			order = append(order, source.Storage.ID)
			sources[source.Storage.ID] = source.Storage
		}
		names[source.Storage.ID] = append(names[source.Storage.ID], record.Spec.Disks[disk.Index].Name)
	}
	slices.Sort(order)
	// The VM's firmware state travels with the first disk and needs room beside it, or volumes of
	// its own on shared LVM.
	for _, artifact := range plan.Firmware {
		needs[plan.Disks[0].SourceStorageID] += artifact.Size
	}
	if plan.LocalFirmware {
		if record.Spec.Boot.Firmware == "uefi" {
			volumeNeeds[plan.Disks[0].SourceStorageID] += vmhost.MigrationFirmwareVolumeBytes("nvram")
		}
		if record.Spec.Boot.TPMEnabled() {
			volumeNeeds[plan.Disks[0].SourceStorageID] += vmhost.MigrationFirmwareVolumeBytes("tpm")
		}
	}
	// A snapshot point's firmware copies lie beside the first disk, in the VM's directory on its
	// storage, and follow the disks of that directory.
	dirs := map[string]string{}
	for _, source := range sized.Disks.Sources {
		dirs[filepath.Dir(source.Layers[0].Path)] = source.Storage.ID
	}
	if len(sized.Disks.Extras) != len(historyFiles) {
		return nil, errors.New("host " + p.SourceHostID + " did not describe the files of the VM's snapshots")
	}
	for i, extra := range sized.Disks.Extras {
		if storageID, copiedDir := dirs[filepath.Dir(extra.Path)]; copiedDir {
			needs[storageID] += extra.Bytes
			bytes[storageID] += extra.Bytes
			volumeNeeds[storageID] += vmhost.MigrationFirmwareVolumeBytes(historyFiles[i].Kind)
		}
	}
	chosen := map[string]vmhost.MigrationStorage{}
	for _, storageID := range order {
		pick, fits, err := chooseClusterVMCopyStorage(sources[storageID], needs[storageID], volumeNeeds[storageID], candidates, p.StorageMap[storageID])
		if err != nil {
			return nil, targetRefusal(errors.New("VM " + id + " cannot move to host " + targetHost + ": " + err.Error()))
		}
		chosen[storageID] = pick
		// Another group's disks take their room on a storage they share.
		for i := range candidates {
			if candidates[i].Registration.ID == pick.Registration.ID {
				candidates[i].FreeBytes -= min(candidates[i].FreeBytes, uint64(needs[storageID]))
			}
		}
		display := protocol.ClusterVMMoveCopy{SourceStorageID: storageID, SourceStorageName: sources[storageID].Name, Disks: names[storageID], Bytes: bytes[storageID], Target: clusterVMMoveStorage(pick)}
		for _, fit := range fits {
			display.Choices = append(display.Choices, clusterVMMoveStorage(fit))
		}
		plan.Display = append(plan.Display, display)
	}
	// The folder moves with the disks when none stays behind: the VM's own name, or the first
	// numbered one that no chosen storage holds.
	next := p.Next
	if len(indexes) == len(record.Spec.Disks) {
		if next.Folder, err = vmhost.FreeFolderOn(chosen, next.Folder); err != nil {
			return nil, targetRefusal(errors.New("VM " + id + " cannot move to host " + targetHost + ": " + err.Error()))
		}
	} else if p.Layout != nil {
		for i, path := range p.Layout.Disks {
			if dir := filepath.Dir(path); !slices.Contains(indexes, i) && !diskTransferBlock(path) && !slices.Contains(plan.Kept, dir) {
				plan.Kept = append(plan.Kept, dir)
			}
		}
	}
	plan.Folder = next.Folder
	for i, source := range sized.Disks.Sources {
		disk := &plan.Disks[i]
		target := chosen[source.Storage.ID]
		disk.TargetStorageID = target.Registration.ID
		if disk.TargetChain, err = vmhost.MigrationChainTargets(target.Registration, next, disk.Index, disk.SourceChain); err != nil {
			return nil, targetRefusal(errors.New("VM " + id + " cannot move to host " + targetHost + ": " + err.Error()))
		}
		volumes := protocol.IsSharedLVM(target.Registration)
		for k, layer := range source.Layers {
			if p.Live && k == 0 {
				continue
			}
			file := diskTransferFile{Index: len(plan.Files), Source: layer.Path, Target: disk.TargetChain[k], Size: layer.Bytes, Format: "qcow2"}
			if volumes {
				// The receiver makes the volume, sized as a new VM disk's.
				file.VirtualBytes = disk.VirtualBytes
			}
			if k+1 < len(disk.TargetChain) {
				file.BackingTarget = disk.TargetChain[k+1]
			}
			plan.Files = append(plan.Files, file)
			plan.Bytes += layer.Bytes
		}
	}
	// Firmware state that travels lives beside the first disk on the target, in volumes on shared
	// LVM or files in the VM directory, which the target's import names.
	var targetNVRAM, targetTPM string
	if plan.LocalFirmware {
		first := plan.Disks[slices.IndexFunc(plan.Disks, func(d clusterVMCopyDisk) bool { return d.Index == 0 })]
		targetNVRAM, targetTPM = vmhost.MigrationFirmwarePaths(next, first.TargetChain[0])
		plan.TargetTPM = targetTPM
	}
	rehome := vmhost.SnapshotRehome{Storage: map[string]protocol.StorageRegistration{}, Paths: map[string]string{}}
	for storageID, pick := range chosen {
		rehome.Storage[storageID] = pick.Registration
	}
	for _, disk := range plan.Disks {
		for k, path := range disk.SourceChain {
			rehome.Paths[path] = disk.TargetChain[k]
		}
		rehome.Paths[filepath.Dir(disk.SourceChain[0])] = filepath.Dir(disk.TargetChain[0])
	}
	for _, artifact := range plan.Firmware {
		plan.Staged = append(plan.Staged, artifact.Filename)
		plan.Files = append(plan.Files, diskTransferFile{Index: len(plan.Files), Size: artifact.Size, Format: "raw"})
		plan.Bytes += artifact.Size
	}
	// A snapshot point's firmware copies travel staged, after every other file, and the target builds
	// each in the form its storage keeps it in: a volume on shared LVM, otherwise a file or tree
	// beside the disks.
	for i, extra := range sized.Disks.Extras {
		storageID, copiedDir := dirs[filepath.Dir(extra.Path)]
		if !copiedDir {
			continue
		}
		file, registration := historyFiles[i], chosen[storageID].Registration
		item := requested[i]
		item.Target = filepath.Join(rehome.Paths[filepath.Dir(extra.Path)], filepath.Base(extra.Path))
		if protocol.IsSharedLVM(registration) {
			if item.Target, err = vmhost.SnapshotFirmwareTarget(registration, id, file, ""); err != nil {
				return nil, targetRefusal(errors.New("VM " + id + " cannot move to host " + targetHost + ": " + err.Error()))
			}
			rehome.Paths[extra.Path] = item.Target
		}
		// The store the point was taken from is now the VM's own on the target.
		live := targetNVRAM
		if file.Kind == "tpm" {
			live = targetTPM
		}
		if file.Source != "" && live != "" {
			rehome.Paths[file.Source] = live
		}
		plan.Extras = append(plan.Extras, item)
		plan.Staged = append(plan.Staged, item.staged())
		plan.Files = append(plan.Files, diskTransferFile{Index: len(plan.Files), Size: extra.Bytes, Format: "raw"})
		plan.Bytes += extra.Bytes
	}
	if record.SnapshotHistory != nil {
		plan.Rehome = &rehome
		// Whatever the points cannot carry is refused now, before any disk is copied. The manifests
		// of the firmware copies the target builds are not known yet.
		checked, probed, probe := rehome, *plan, record
		checked.Check, probed.Rehome = true, &checked
		probe.PendingMigration = &clusterVMPendingMigration{SourceHostID: p.SourceHostID, TargetHostID: p.TargetHostID, Copy: &probed}
		if _, err := rehomeClusterVMMigrationHistory(s, probe); err != nil {
			return nil, err
		}
	}
	return plan, nil
}

// planClusterVMMigrationCopy records the plan of a move's disk copy. Until it is recorded no host
// holds anything of the move but a source's staged firmware files.
func planClusterVMMigrationCopy(ctx context.Context, s *Store, membership protocol.ClusterMembership, record clusterVMRecord) *clusterVMMigrationOutcome {
	p := record.PendingMigration
	storage, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		return attentionClusterVMMigration(p.OperationID, "master storage observation is unavailable")
	}
	plan, err := buildClusterVMCopyPlan(ctx, s, membership, record, p, clusterVMCopiedDisksOf(membership, storage, record), clusterVMCopyTransferID(p.OperationID), nil)
	if err != nil {
		clusterVMCopyAbortSource(ctx, s, membership, record)
		return failClusterVMMigration(s, record, err)
	}
	for i, disk := range plan.Disks {
		if disk.Index < len(p.Layout.Targets) {
			plan.Disks[i].Device = p.Layout.Targets[disk.Index]
		}
	}
	// The target's refusals (CPU, network, media, conflicts) come before the first byte moves.
	if err = admitClusterVMMigrationCopy(ctx, s, membership, record, p, plan, nil); err != nil {
		clusterVMCopyAbortSource(ctx, s, membership, record)
		return failClusterVMMigration(s, record, err)
	}
	return clusterVMMigrationAdvance(s, record, func(m *clusterVMPendingMigration) {
		m.Copy, m.Next = plan, clusterVMCopiedNext(m.Next, plan)
	})
}

// clusterVMCopiedNext is the VM's definition on the target once the plan's disks are copied: each
// copied disk on the storage Core chose for it, in the folder the plan chose.
func clusterVMCopiedNext(next protocol.VMCreateSpec, plan *clusterVMCopy) protocol.VMCreateSpec {
	next.Folder = cmp.Or(plan.Folder, next.Folder)
	next.Disks = slices.Clone(next.Disks)
	for _, disk := range plan.Disks {
		next.Disks[disk.Index].StorageID = disk.TargetStorageID
	}
	return next
}

// admitClusterVMMigrationCopy runs the target's admission for the VM as it will arrive with the
// planned copy, as the import will, so a target that refuses it is found before any disk is copied.
func admitClusterVMMigrationCopy(ctx context.Context, s *Store, membership protocol.ClusterMembership, record clusterVMRecord, p *clusterVMPendingMigration, plan *clusterVMCopy, source *migrationPreviewSource) error {
	arriving := *p
	arriving.Copy, arriving.Next = plan, clusterVMCopiedNext(p.Next, plan)
	record.PendingMigration = &arriving
	_, _, err := admitClusterVMMigrationTarget(ctx, s, membership, record, source)
	return err
}

// copyClusterVMMigrationDisks takes the copy forward and watches it for a while. It starts the
// transfer when the source has no job for it (the first time, or after a restart of the source),
// and ends the stage when the source reports every file sent and verified. A failure the
// data plane calls permanent undoes the move; a source or target that does not answer only
// waits: the source still runs the VM and owns the data.
func copyClusterVMMigrationDisks(ctx context.Context, s *Store, membership protocol.ClusterMembership, record clusterVMRecord) *clusterVMMigrationOutcome {
	p := record.PendingMigration
	if p.Copy == nil {
		return planClusterVMMigrationCopy(ctx, s, membership, record)
	}
	plan, id := p.Copy, record.VMID
	waiting := func(format string, args ...any) *clusterVMMigrationOutcome {
		return runningClusterVMMigration(p.OperationID, fmt.Sprintf(format, args...))
	}
	afterCopy := clusterVMMigrateTargetDefined
	if p.Live {
		afterCopy = clusterVMMigrateTargetPrepared
	}
	// A live VM whose disks have no backing layers and no firmware to carry has nothing to send:
	// libvirt's storage copy fills the layers the target pre-creates. It still reserves, so the
	// target records the folders and heads it makes.
	if len(plan.Files) == 0 {
		if outcome := startClusterVMCopy(ctx, s, membership, record); outcome != nil {
			return outcome
		}
		return clusterVMMigrationAdvance(s, record, func(m *clusterVMPendingMigration) { m.Stage = afterCopy })
	}
	stop := time.Now().Add(clusterVMCopyPollWindow)
	started := false
	for {
		reply, err := clusterVMMigrateCall(ctx, s, membership, p.SourceHostID, clusterVMMigrateStep{Step: "disk-status", OperationID: p.OperationID, VMID: id, Spec: &record.Spec, Copy: &clusterVMCopy{TransferID: plan.TransferID}})
		if err != nil {
			return waiting("copying the disks of VM %s to host %s waits for host %s: %s", id, p.TargetHostID, p.SourceHostID, placementError(err))
		}
		var progress *diskTransferProgress
		if reply.Disks != nil {
			progress = reply.Disks.Progress
		}
		if progress == nil || progress.State == "failed" && progress.Retryable {
			if started {
				return waiting("copying the disks of VM %s to host %s did not start: %s", id, p.TargetHostID, progressError(progress))
			}
			if outcome := startClusterVMCopy(ctx, s, membership, record); outcome != nil {
				return outcome
			}
			started = true
			continue
		}
		switch progress.State {
		case "done":
			clearClusterVMCopyProgress(p.OperationID)
			return finishClusterVMCopy(ctx, s, membership, record, afterCopy)
		case "failed":
			clearClusterVMCopyProgress(p.OperationID)
			return abortClusterVMMigration(ctx, s, membership, record, errors.New("copying the disks of VM "+id+" to host "+p.TargetHostID+" failed: "+progressError(progress)))
		}
		recordClusterVMCopyProgress(p.OperationID, *progress)
		if ctx.Err() != nil || !time.Now().Before(stop) {
			return waiting("copying the disks of VM %s to host %s: %s of %s", id, p.TargetHostID, clusterVMCopyGiB(progress.Bytes), clusterVMCopyGiB(progress.Total))
		}
		select {
		case <-ctx.Done():
		case <-time.After(clusterVMCopyPollInterval):
		}
	}
}

func progressError(progress *diskTransferProgress) string {
	if progress == nil || progress.Error == "" {
		return "the source has no transfer job"
	}
	return progress.Error
}

// startClusterVMCopy reserves the files on the target and hands the sender its job. Both steps
// are repeatable: a reservation that exists is given a new token, and the sender resumes at the
// offset the target reports. A host that answers with a refusal ends the move; one that does not
// answer is waited for.
func startClusterVMCopy(ctx context.Context, s *Store, membership protocol.ClusterMembership, record clusterVMRecord) *clusterVMMigrationOutcome {
	p := record.PendingMigration
	plan, id := p.Copy, record.VMID
	retry := func(err error, host string) *clusterVMMigrationOutcome {
		return clusterVMCopyStepFailed(ctx, s, membership, record, err, host)
	}
	target, ok := clusterMemberByID(membership, p.TargetHostID)
	if !ok || target.CertificateSHA256 == "" {
		return abortClusterVMMigration(ctx, s, membership, record, targetRefusal(errors.New("target host "+p.TargetHostID+" has no cluster peer identity for the copy")))
	}
	reserved, err := clusterVMMigrateCall(ctx, s, membership, p.TargetHostID, clusterVMMigrateStep{
		Step: "disk-reserve", OperationID: p.OperationID, VMID: id, Spec: &p.Next, Copy: plan,
		ExpiresAt: diskTransferNow().Add(clusterVMCopyReservationTTL).UTC(),
	})
	if err != nil {
		return retry(err, p.TargetHostID)
	}
	if reserved.Disks == nil || reserved.Disks.Token == "" || len(reserved.Disks.Files) != len(plan.Files) {
		return abortClusterVMMigration(ctx, s, membership, record, targetRefusal(errors.New("host "+p.TargetHostID+" did not reserve the files of the copy")))
	}
	if len(plan.Files) == 0 {
		return nil
	}
	// The master's own listener is reached through the address its members know it by.
	endpoint := target.PeerOrigin
	if p.TargetHostID == membership.MasterHostID {
		endpoint = ""
	}
	job := diskTransferSendJob{TransferID: plan.TransferID, Endpoint: endpoint, PinSHA256: target.CertificateSHA256, Token: reserved.Disks.Token, Files: reserved.Disks.Files}
	if _, err = clusterVMMigrateCall(ctx, s, membership, p.SourceHostID, clusterVMMigrateStep{Step: "disk-send", OperationID: p.OperationID, VMID: id, Spec: &record.Spec, Copy: plan, Send: &job}); err != nil {
		return retry(err, p.SourceHostID)
	}
	return nil
}

// clusterVMCopyStepFailed is what a failed copy step on host does to the move: a host that does not
// answer is waited for, a host that refuses ends the move.
func clusterVMCopyStepFailed(ctx context.Context, s *Store, membership protocol.ClusterMembership, record clusterVMRecord, err error, host string) *clusterVMMigrationOutcome {
	p := record.PendingMigration
	if errors.Is(err, errClusterVMMigrateReplica) {
		return replicaClusterVMMigration(p.OperationID, err)
	}
	if errors.Is(err, errClusterVMMigrateUnreachable) {
		return runningClusterVMMigration(p.OperationID, "copying the disks of VM "+record.VMID+" waits for host "+host+", which is not answering")
	}
	if errors.Is(err, errClusterVMMigrateRetry) {
		return runningClusterVMMigration(p.OperationID, "copying the disks of VM "+record.VMID+" waits for host "+host+": "+err.Error())
	}
	cause := errors.New("copying the disks of VM " + record.VMID + " to host " + p.TargetHostID + " was refused by host " + host + ": " + placementError(err))
	if host == p.TargetHostID {
		cause = targetRefusal(cause)
	}
	return abortClusterVMMigration(ctx, s, membership, record, cause)
}

// finishClusterVMCopy ends the copy stage. The target builds the snapshot points' firmware copies
// from what was staged, and the manifests it reports are recorded in the plan before the stage
// ends: the cutover binds the history it moves to them. A restarted master that repeats the step
// finds the work done.
func finishClusterVMCopy(ctx context.Context, s *Store, membership protocol.ClusterMembership, record clusterVMRecord, afterCopy string) *clusterVMMigrationOutcome {
	p := record.PendingMigration
	if len(p.Copy.Extras) == 0 {
		return clusterVMMigrationAdvance(s, record, func(m *clusterVMPendingMigration) { m.Stage = afterCopy })
	}
	installed, err := clusterVMMigrateCall(ctx, s, membership, p.TargetHostID, clusterVMMigrateStep{Step: "disk-install", OperationID: p.OperationID, VMID: record.VMID, Spec: &p.Next, Copy: p.Copy})
	if err != nil {
		return clusterVMCopyStepFailed(ctx, s, membership, record, err, p.TargetHostID)
	}
	if installed.Disks == nil || len(installed.Disks.Manifests) != len(p.Copy.Extras) {
		return abortClusterVMMigration(ctx, s, membership, record, targetRefusal(errors.New("host "+p.TargetHostID+" did not report the firmware copies of the VM's snapshot points")))
	}
	return clusterVMMigrationAdvance(s, record, func(m *clusterVMPendingMigration) {
		rehome := *m.Copy.Rehome
		rehome.Manifests = installed.Disks.Manifests
		m.Copy.Rehome, m.Stage = &rehome, afterCopy
	})
}

// clusterVMCopyAbortSource asks the source to drop the sender's job and its staged firmware files.
// Before the copy starts it is best effort: nothing on the source is needed again by the move.
// After, a failed move keeps its undo recorded until the source confirms it, or is confirmed
// powered off: a host powered off runs no sender.
func clusterVMCopyAbortSource(ctx context.Context, s *Store, membership protocol.ClusterMembership, record clusterVMRecord) error {
	p := record.PendingMigration
	transferID := clusterVMCopyTransferID(p.OperationID)
	if p.Copy != nil {
		transferID = p.Copy.TransferID
	}
	_, err := clusterVMMigrateCall(ctx, s, membership, p.SourceHostID, clusterVMMigrateStep{Step: "disk-abort", OperationID: p.OperationID, VMID: record.VMID, Spec: &record.Spec, Copy: &clusterVMCopy{TransferID: transferID}})
	if errors.Is(err, errClusterVMMigrateUnreachable) && clusterHostPoweredOff(s, p.SourceHostID) {
		return nil
	}
	return err
}

// clusterVMCopyProgress is the last reading of each copy this master watches, by operation: an
// observation for the inventory only, gone when the copy ends.
func recordClusterVMCopyProgress(operationID string, progress diskTransferProgress) {
	clusterVMMigrateProgressMu.Lock()
	defer clusterVMMigrateProgressMu.Unlock()
	clusterVMMigrateProgress[operationID] = protocol.ClusterVMMigrationProgress{
		ProcessedBytes: uint64(max(progress.Bytes, 0)), RemainingBytes: uint64(max(progress.Total-progress.Bytes, 0)), TotalBytes: uint64(max(progress.Total, 0)),
		BytesPerSecond: uint64(max(progress.BytesPerSecond, 0)), ObservedAt: time.Now().UTC(),
	}
}

func clearClusterVMCopyProgress(operationID string) {
	clusterVMMigrateProgressMu.Lock()
	delete(clusterVMMigrateProgress, operationID)
	clusterVMMigrateProgressMu.Unlock()
}

// clusterVMPreviewWindow bounds a whole move preview and clusterVMPreviewProbeWindow its first probe,
// of the VM's owner. Both are variables so tests can shorten them. The Controller's broker wait
// (45 seconds) is longer than the preview, which a master answers within the window or says why not.
var (
	clusterVMPreviewWindow      = 20 * time.Second
	clusterVMPreviewProbeWindow = 5 * time.Second
)

// ExecuteClusterVMMovePreview answers, on the cluster master, what a move of one VM to one host
// would do, changing nothing: Core's own refusal, or the disks it would copy and where. The browser
// shows the answer and offers a choice only where Core lists more than one storage.
func ExecuteClusterVMMovePreview(ctx context.Context, s *Store, request protocol.ClusterRequest) protocol.ClusterResult {
	result := protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "failed", ObservedAt: time.Now().UTC()}
	if request.Valid() != nil || request.Action != protocol.ClusterVMMovePreviewAction || request.HostID != s.State.HostID || request.ClusterID != s.State.ClusterID {
		result.Error = "This request was sent to the wrong host."
		return result
	}
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		result.Error = "Only the cluster master can preview a VM move."
		return result
	}
	// A host that does not answer must not hold the answer back: the Controller waits only a short
	// while for it, and nothing here changes anything that a late answer would need.
	ctx, cancel := context.WithTimeout(ctx, clusterVMPreviewWindow)
	defer cancel()
	result.Status = "succeeded"
	source := readMigrationPreviewSource(s, membership, request.VMMove.VMID)
	if request.VMMove.AllHosts {
		result.VMMove = &protocol.ClusterVMMovePreview{VMID: request.VMMove.VMID}
		for _, member := range membership.Members {
			target := *request.VMMove
			target.TargetHostID = member.HostID
			answer := previewClusterVMMove(ctx, s, membership, request.RequestID, target, &source)
			result.VMMove.Targets = append(result.VMMove.Targets, *answer)
		}
	} else {
		result.VMMove = previewClusterVMMove(ctx, s, membership, request.RequestID, *request.VMMove, &source)
	}
	return result
}

type migrationPreviewSource struct {
	observed      bool
	record        clusterVMRecord
	storage       []protocol.StorageRegistration
	loadErr       error
	cpu           string
	cpuErr        error
	cpuRead       bool
	state         string
	err           error
	checkpointErr error
	sized         *clusterVMMigrateReply
	sizingErr     error
}

func readMigrationPreviewSource(s *Store, membership protocol.ClusterMembership, id string) migrationPreviewSource {
	if !uuidLike(id) {
		return migrationPreviewSource{loadErr: errors.New("invalid VM identifier")}
	}
	storage, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		return migrationPreviewSource{loadErr: errors.New("master storage observation is unavailable")}
	}
	record, err := loadClusterVMMigration(s, id)
	if err == nil && record.ClusterID != membership.ClusterID {
		err = errors.New("VM " + id + " has no cluster owner record")
	}
	return migrationPreviewSource{record: record, storage: storage, loadErr: err}
}

func previewClusterVMMove(ctx context.Context, s *Store, membership protocol.ClusterMembership, requestID string, request protocol.ClusterVMMovePreviewRequest, source *migrationPreviewSource) *protocol.ClusterVMMovePreview {
	preview := &protocol.ClusterVMMovePreview{VMID: request.VMID, TargetHostID: request.TargetHostID}
	blocked := func(err error) *protocol.ClusterVMMovePreview {
		if source.cpuErr != nil && errors.Is(err, source.cpuErr) {
			preview.Unchecked = true
		}
		preview.Blocker, preview.Copies, preview.Notices = placementError(err), nil, nil
		return preview
	}
	if ctx.Err() != nil {
		preview.Unchecked = true
		return blocked(ctx.Err())
	}
	if source.loadErr != nil {
		return blocked(source.loadErr)
	}
	record, storage := source.record, source.storage
	var err error
	if record.PendingMigration != nil {
		return blocked(errors.New("VM " + request.VMID + " is already being moved to host " + record.PendingMigration.TargetHostID))
	}
	if err = clusterVMMigrationRefusal(record, membership, storage, request.TargetHostID, false); err != nil {
		return blocked(err)
	}
	if err = sharedNetworkAdmission(s, membership, request.TargetHostID, protocol.VMCreateSpec{}, record.Spec); err != nil {
		return blocked(err)
	}
	if !source.observed {
		probe, stop := context.WithTimeout(ctx, clusterVMPreviewProbeWindow)
		step := clusterVMMigrateStep{Step: "observe", OperationID: "preview-" + requestID, VMID: record.VMID}
		reply, err := clusterVMMigrateCall(probe, s, membership, record.HostID, step)
		source.state, source.err = reply.State, err
		if probe.Err() != nil {
			source.err = errClusterVMMigrateUnreachable
		}
		if source.err == nil && source.state == "shut off" {
			step.Step = clusterVMMigrateCheckStoppedCheckpoints
			_, source.checkpointErr = clusterVMMigrateCall(probe, s, membership, record.HostID, step)
			if probe.Err() != nil {
				source.checkpointErr = errClusterVMMigrateUnreachable
			}
		}
		stop()
		source.observed = true
	}
	state := source.state
	err = source.err
	switch {
	case errors.Is(err, errClusterVMMigrateUnreachable):
		preview.Unchecked = true
		return blocked(errors.New("The VM's host does not answer. Confirm it is powered off before relocating, or use Recover VMs. Host: " + clusterVMCopyHostName(membership, record.HostID)))
	case err != nil:
		return blocked(errors.New("host " + record.HostID + " did not answer for VM " + record.VMID + ": " + placementError(err)))
	case state != "running" && state != "shut off":
		return blocked(errors.New("VM " + record.VMID + " is " + state + " on host " + record.HostID + "; it can be moved only while running or shut off"))
	}
	if err := source.checkpointErr; err != nil {
		switch {
		case errors.Is(err, errClusterVMMigrateUnreachable), err.Error() == context.DeadlineExceeded.Error():
			preview.Unchecked = true
			return blocked(errors.New("the source host did not verify the VM's native checkpoints in time; retry the preview"))
		default:
			return blocked(err)
		}
	}
	preview.Live = state == "running"
	indexes := clusterVMCopiedDisks(membership, storage, record.Spec)

	next := record.Spec
	next.HostID, next.Revision, next.StartAfterCreate = request.TargetHostID, record.Spec.Revision+1, false
	p := &clusterVMPendingMigration{OperationID: "preview-" + requestID, SourceHostID: record.HostID, TargetHostID: request.TargetHostID, Live: preview.Live, Next: next}
	if record.Layout != nil && reflect.DeepEqual(record.Layout.Spec, record.Spec) {
		p.Layout = record.Layout
	}
	if len(indexes) == 0 {
		record.PendingMigration = p
		_, _, err = admitClusterVMMigrationTarget(ctx, s, membership, record, source)
		if err != nil {
			preview.Unchecked = ctx.Err() != nil || errors.Is(err, errClusterVMMigrateUnreachable)
			return blocked(err)
		}
		return preview
	}
	plan, err := buildClusterVMCopyPlan(ctx, s, membership, record, p, indexes, "", source)
	if err == nil {
		err = admitClusterVMMigrationCopy(ctx, s, membership, record, p, plan, source)
	}
	if ctx.Err() != nil || errors.Is(err, errClusterVMMigrateUnreachable) {
		preview.Unchecked = true
		return blocked(errors.New("host " + clusterVMCopyHostName(membership, record.HostID) + " or host " + clusterVMCopyHostName(membership, request.TargetHostID) + " did not answer in time, so Core cannot say what moving VM " + record.VMID + " would copy; retry when both answer"))
	}
	if err != nil {
		return blocked(err)
	}
	preview.Copies = plan.Display
	if plan.LocalFirmware {
		// Say only what the VM has: UEFI variables, a TPM, or both.
		uefi, tpm := record.Spec.Boot.Firmware == "uefi", record.Spec.Boot.TPM == protocol.TPM20
		switch {
		case uefi && tpm:
			preview.Notices = append(preview.Notices, "The VM's UEFI variables and TPM state are copied with its disks.")
		case tpm:
			preview.Notices = append(preview.Notices, "The VM's TPM state is copied with its disks.")
		default:
			preview.Notices = append(preview.Notices, "The VM's UEFI variables are copied with its disks.")
		}
	}
	if preview.Live {
		preview.Notices = append(preview.Notices, "The VM keeps running while its disks are copied; the move takes longer the more the guest writes.")
	} else {
		preview.Notices = append(preview.Notices, "The VM stays off while its disks are copied, then can start on the target host.")
	}
	return preview
}

// nativeClusterVMMigrate.disks is every disk step on the host that performs it.
func (n nativeClusterVMMigrate) disks(ctx context.Context, s *Store, step clusterVMMigrateStep) (clusterVMMigrateDisks, error) {
	var reply clusterVMMigrateDisks
	plan, engine := step.Copy, n.engine(s)
	if plan == nil {
		return reply, errors.New("invalid VM move step")
	}
	switch step.Step {
	case "disk-sizes":
		layout, err := engine.MigrationLayout(ctx, step.VMID, true, "")
		if err != nil {
			return reply, err
		}
		indexes := make([]int, len(plan.Disks))
		for i, disk := range plan.Disks {
			indexes[i] = disk.Index
		}
		if reply.Sources, err = engine.MigrationDiskSources(ctx, *step.Spec, layout, indexes); err != nil {
			return reply, err
		}
		// Firmware kept beside the first disk goes with that disk when it is copied.
		reply.LocalFirmware = slices.Contains(indexes, 0) && (step.Spec.Boot.Firmware == "uefi" || step.Spec.Boot.TPMEnabled())
		layout.LocalFirmware = reply.LocalFirmware
		if reply.LocalFirmware {
			for _, path := range []string{layout.NVRAM, layout.TPM} {
				if path != "" && filepath.Dir(path) == filepath.Dir(layout.Disks[0]) {
					reply.FirmwareFiles = append(reply.FirmwareFiles, path)
				}
			}
		}
		if reply.LocalFirmware && plan.TransferID != "" {
			if reply.Firmware, err = engine.ExportMigrationFirmware(ctx, step.VMID, layout, clusterVMCopySourceDir(s, plan.TransferID), step.Live); err != nil {
				return reply, err
			}
		}
		if len(plan.Extras) == 0 {
			return reply, nil
		}
		paths := make([]string, len(plan.Extras))
		for i, extra := range plan.Extras {
			paths[i] = extra.Path
		}
		if reply.Extras, err = engine.MigrationExtraSizes(ctx, step.VMID, paths); err != nil {
			return reply, err
		}
		// Only the copies beside a copied disk travel; each is staged in its neutral form.
		for i, extra := range reply.Extras {
			if beside := slices.ContainsFunc(reply.Sources, func(source vmhost.MigrationDiskSource) bool {
				return filepath.Dir(source.Layers[0].Path) == filepath.Dir(extra.Path)
			}); beside && plan.TransferID != "" {
				stage := plan.Extras[i]
				if reply.Extras[i].Bytes, err = engine.ExportSnapshotFirmware(ctx, step.VMID, stage.Kind, stage.Path, clusterVMCopySourceDir(s, plan.TransferID), stage.Name); err != nil {
					return reply, err
				}
			}
		}
		return reply, nil
	case "disk-targets":
		var err error
		if reply.Targets, err = engine.MigrationTargetStorage(ctx, step.Spec.ClusterID, step.Spec.HostID); err != nil {
			return reply, err
		}
		return reply, vmhost.MigrationBusyFolders(reply.Targets, step.Spec.Folder)
	case "disk-reserve":
		files := slices.Clone(plan.Files)
		stage := diskTransferStageDir(s, plan.TransferID)
		// The source of a staged file is the sending host's to name; the reservation only needs
		// a well-formed one.
		for i, name := range plan.Staged {
			file := &files[len(files)-len(plan.Staged)+i]
			file.Source, file.Target = "/"+name, filepath.Join(stage, name)
		}
		// A live move's heads are made at import, in the folders the reservation takes now.
		var folders []string
		for _, disk := range plan.Disks {
			if head := disk.TargetChain[0]; !diskTransferBlock(head) && !slices.Contains(folders, filepath.Dir(head)) {
				folders = append(folders, filepath.Dir(head))
			}
		}
		expiresAt := step.ExpiresAt
		if expiresAt.IsZero() {
			expiresAt = diskTransferNow().Add(clusterVMCopyReservationTTL)
		}
		token, err := createDiskTransferReservation(s, diskTransferReservation{TransferID: plan.TransferID, Files: files, Folders: folders, Kept: plan.Kept, ExpiresAt: expiresAt})
		reply.Token, reply.Files = token, files
		return reply, err
	case "disk-send":
		job := *step.Send
		if job.TransferID != plan.TransferID {
			return reply, errors.New("invalid VM move step")
		}
		var err error
		if job.Endpoint == "" {
			if job.Endpoint, err = ClusterMasterURL(s); err != nil {
				return reply, err
			}
		}
		job.Files = slices.Clone(job.Files)
		for i, name := range plan.Staged {
			job.Files[len(job.Files)-len(plan.Staged)+i].Source = filepath.Join(clusterVMCopySourceDir(s, plan.TransferID), name)
		}
		return reply, startDiskTransferSend(s, job)
	case "disk-status":
		progress, err := diskTransferSendStatus(s, plan.TransferID)
		if err == nil {
			reply.Progress = &progress
		} else if !errors.Is(err, errDiskTransferUnknown) {
			return reply, err
		}
		return reply, nil
	case "disk-abort":
		// A sender still draining may yet read the staged files.
		if err := abortDiskTransfer(ctx, s, plan.TransferID); err != nil {
			return reply, err
		}
		return reply, os.RemoveAll(clusterVMCopySourceDir(s, plan.TransferID))
	case "disk-install":
		if err := clusterVMCopyReceived(s, plan); err != nil {
			return reply, err
		}
		reply.Manifests = make(map[string]vmhost.SnapshotFirmwareManifest, len(plan.Extras))
		return reply, withDiskTransferAcquisition(s, plan.TransferID, func(acquire vmhost.Acquisition) error {
			for _, extra := range plan.Extras {
				manifest, err := engine.InstallSnapshotFirmware(ctx, step.VMID, extra.Kind, diskTransferStageDir(s, plan.TransferID), extra.Name, extra.Target, acquire)
				if err != nil {
					return err
				}
				reply.Manifests[extra.Target] = manifest
			}
			return nil
		})
	case "disk-finish":
		return reply, finishDiskTransfer(s, plan.TransferID)
	}
	return reply, errors.New("invalid VM move step")
}

// clusterVMCopyReceived is the check an importing target makes that every file of the copy was
// received and verified.
func clusterVMCopyReceived(s *Store, plan *clusterVMCopy) error {
	progress, err := diskTransferReceiveStatus(s, plan.TransferID)
	if err != nil {
		return errors.New("the copied disks are not on this host: " + err.Error())
	}
	if progress.State != "done" {
		return errors.New("the disks are still being copied to this host")
	}
	return nil
}

// importCopiedDisks prepares the target for taking the VM with its copied disks: it checks the
// transfer, installs the VM's own firmware state that travelled, and for a live move pre-creates the
// empty active layer of every copied disk for libvirt's storage copy to fill. What it makes is
// recorded in the transfer's reservation, which the move's undo removes.
func (n nativeClusterVMMigrate) importCopiedDisks(ctx context.Context, s *Store, step clusterVMMigrateStep) error {
	plan, engine := step.Copy, n.engine(s)
	if err := clusterVMCopyReceived(s, plan); err != nil {
		return err
	}
	return withDiskTransferAcquisition(s, plan.TransferID, func(acquire vmhost.Acquisition) error {
		if len(plan.Firmware) != 0 {
			if err := engine.InstallMigrationFirmware(ctx, step.OperationID, *step.Spec, *step.Layout, diskTransferStageDir(s, plan.TransferID), plan.Firmware, step.Live, acquire); err != nil {
				return err
			}
		}
		if !step.Live {
			return nil
		}
		indexes := make([]int, len(plan.Disks))
		virtual := make(map[int]int64, len(plan.Disks))
		for i, disk := range plan.Disks {
			indexes[i], virtual[disk.Index] = disk.Index, disk.VirtualBytes
		}
		return engine.PrecreateMigrationOverlays(ctx, *step.Spec, *step.Layout, indexes, virtual, acquire)
	})
}

// abortCopiedDisks removes what the transfer's reservation recorded making on the target, after the
// move's definition there was undone.
func (n nativeClusterVMMigrate) abortCopiedDisks(ctx context.Context, s *Store, step clusterVMMigrateStep) error {
	return abortDiskTransfer(ctx, s, step.Copy.TransferID)
}

// clusterVMMigrateEjectedTargetSafe reports whether an ejected target's part of a failed move's
// undo may be settled on the master. A move with no disk copy, or whose copied disks landed only on
// target-local storage (local or ZFS), leaves no copied files on cluster-shared storage; if the
// ejected host returns, its durable leave (cleanupEjectedClusterImports) aborts the move and its
// reservation from its verified pre-eject replica before it can reinitialize. A copy onto
// cluster-shared storage (NFS, SMB, shared LVM), or one whose target storage cannot be proved
// local, stays fail-closed because those files may remain on shared storage if the host never
// returns.
func clusterVMMigrateEjectedTargetSafe(s *Store, p *clusterVMPendingMigration) bool {
	if p.Copy == nil {
		return true
	}
	if len(p.Copy.Disks) == 0 || len(p.Copy.Display) == 0 {
		return false
	}
	storage, err := clusterPeerStorageList(s)
	if err != nil {
		return false
	}
	shared := map[string]bool{}
	for _, reg := range storage {
		if protocol.IsClusterSharedStorage(reg) {
			shared[reg.ID] = true
		}
	}
	localTargets := map[string]bool{}
	for _, entry := range p.Copy.Display {
		if entry.Target.ID == "" || shared[entry.Target.ID] ||
			entry.Target.Kind != protocol.StorageKindLocal && entry.Target.Kind != protocol.StorageKindZFS {
			return false
		}
		localTargets[entry.Target.ID] = true
	}
	for _, disk := range p.Copy.Disks {
		if !localTargets[disk.TargetStorageID] || shared[disk.TargetStorageID] {
			return false
		}
		for _, path := range disk.TargetChain {
			if diskTransferBlock(path) {
				return false
			}
		}
	}
	for _, file := range p.Copy.Files {
		if diskTransferBlock(file.Target) {
			return false
		}
	}
	for _, extra := range p.Copy.Extras {
		if diskTransferBlock(extra.Target) {
			return false
		}
	}
	return true
}

// releaseCopiedDisks deletes the source's copies once the cutover is durable: the transfer's job
// and staged files, the disks, and the firmware state that now lives on the target.
func (n nativeClusterVMMigrate) releaseCopiedDisks(ctx context.Context, s *Store, step clusterVMMigrateStep) error {
	plan, engine := step.Copy, n.engine(s)
	var paths, extras []string
	for _, disk := range plan.Disks {
		paths = append(paths, disk.SourceChain...)
	}
	for _, extra := range plan.Extras {
		extras = append(extras, extra.Path)
	}
	extras = append(extras, plan.SourceFirmware...)
	// A sender still draining may yet read the disks.
	if err := abortDiskTransfer(ctx, s, plan.TransferID); err != nil {
		return err
	}
	err := errors.Join(os.RemoveAll(clusterVMCopySourceDir(s, plan.TransferID)), engine.RemoveMigrationExtras(ctx, step.VMID, extras), engine.RemoveMigrationDisks(ctx, step.VMID, paths))
	if plan.LocalFirmware {
		err = errors.Join(err, engine.RemoveMigrationFirmware(ctx, step.VMID))
	}
	return err
}

// The snapshot history rewrite is vmhost's; tests replace it to exercise the move without real
// capture journals.
var (
	clusterVMHistoryFiles      = vmhost.SnapshotHistoryFiles
	clusterVMRehomeHistory     = vmhost.RehomeSnapshotHistory
	clusterVMRehomedDescriptor = vmhost.RehomedSnapshotDescriptor
)

// clusterVMCopyHistoryFiles are the files of the VM's snapshot points that lie on its storage
// beside the disks, such as the firmware copies a point keeps.
func clusterVMCopyHistoryFiles(s *Store, record clusterVMRecord) ([]vmhost.SnapshotHistoryFile, error) {
	if record.SnapshotHistory == nil {
		return nil, nil
	}
	history, items, err := clusterVMSnapshotHistoryBundle(s, *record.SnapshotHistory)
	if err != nil {
		return nil, errors.New("VM " + record.VMID + "'s snapshot history cannot be read on the cluster master: " + err.Error())
	}
	files, _, _, err := clusterVMHistoryFiles(history, clusterVMHistoryBlobs(items))
	if err != nil {
		return nil, errors.New("VM " + record.VMID + "'s snapshot points cannot move: " + err.Error())
	}
	return files, nil
}

func clusterVMHistoryBlobs(items map[string][]byte) []protocol.ClusterVMSnapshotHistoryBlob {
	blobs := make([]protocol.ClusterVMSnapshotHistoryBlob, 0, len(items))
	for _, digest := range slices.Sorted(maps.Keys(items)) {
		blobs = append(blobs, protocol.ClusterVMSnapshotHistoryBlob{SHA256: digest, Data: items[digest]})
	}
	return blobs
}

// clusterVMRehomed is the snapshot history and catalog a VM has once its disks were copied: the
// points name the target's storage and paths.
type clusterVMRehomed struct {
	history   protocol.ClusterVMSnapshotHistory
	items     map[string][]byte
	binding   protocol.ClusterVMSnapshotHistoryBinding
	snapshots []protocol.ClusterVMSnapshot
}

// rehomeClusterVMMigrationHistory rewrites the VM's snapshot history for the storage its disks are
// copied to. It is nil for a move that copies no disks and, once the cutover recorded the rewritten
// history, for the rest of the move. Nothing is stored: the rewrite is repeatable from the plan.
func rehomeClusterVMMigrationHistory(s *Store, record clusterVMRecord) (*clusterVMRehomed, error) {
	p := record.PendingMigration
	if p == nil || p.Copy == nil || p.Copy.Rehome == nil || record.SnapshotHistory == nil || record.HostID != p.SourceHostID {
		return nil, nil
	}
	history, items, err := clusterVMSnapshotHistoryBundle(s, *record.SnapshotHistory)
	if err != nil {
		return nil, errors.New("VM " + record.VMID + "'s snapshot history cannot be read on the cluster master: " + err.Error())
	}
	out, blobs, captured, err := clusterVMRehomeHistory(history, clusterVMHistoryBlobs(items), *p.Copy.Rehome)
	if err != nil {
		return nil, errors.New("VM " + record.VMID + "'s snapshot points cannot move to host " + p.TargetHostID + ": " + err.Error())
	}
	rehomed := &clusterVMRehomed{history: out, items: make(map[string][]byte, len(blobs))}
	if rehomed.binding, err = out.Binding(); err != nil {
		return nil, errors.New("VM " + record.VMID + "'s moved snapshot history is invalid: " + err.Error())
	}
	for _, blob := range blobs {
		rehomed.items[blob.SHA256] = blob.Data
	}
	for _, snapshot := range record.Snapshots {
		spec, ok := captured[snapshot.ID]
		if !ok {
			return nil, errors.New("VM " + record.VMID + "'s snapshot " + snapshot.Name + " has no point in its history")
		}
		moved, err := clusterVMRehomedDescriptor(snapshot, spec)
		if err != nil {
			return nil, errors.New("VM " + record.VMID + "'s snapshot " + snapshot.Name + " cannot move: " + err.Error())
		}
		rehomed.snapshots = append(rehomed.snapshots, moved)
	}
	return rehomed, nil
}

// storeClusterVMRehomedHistory keeps the rewritten history on the master before the cutover binds it.
func storeClusterVMRehomedHistory(s *Store, rehomed *clusterVMRehomed) error {
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	for _, digest := range slices.Sorted(maps.Keys(rehomed.items)) {
		if err := writeClusterVMSnapshotHistoryItem(s, protocol.ClusterVMSnapshotHistoryBlob{SHA256: digest, Data: rehomed.items[digest]}); err != nil {
			return errors.New("the moved snapshot history could not be recorded: " + err.Error())
		}
	}
	if err := writeClusterVMSnapshotHistory(s, rehomed.history); err != nil {
		return errors.New("the moved snapshot history could not be recorded: " + err.Error())
	}
	return nil
}

// clusterVMMigrationPlacedRecord is record as the target must find it: for a move that copies
// disks, its snapshot points name the target's storage, not the source's.
func clusterVMMigrationPlacedRecord(s *Store, record clusterVMRecord) (clusterVMRecord, error) {
	rehomed, err := rehomeClusterVMMigrationHistory(s, record)
	if err == nil && rehomed != nil {
		record.Snapshots = rehomed.snapshots
	}
	return record, err
}
