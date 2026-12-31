// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// crossSiteHost is the native work of the cross-site steps on the host that performs them. The
// native implementation is libvirt, the managed engine and the disk-transfer data plane; a lab
// replaces it.
type crossSiteHost interface {
	// state is the domain state of vmID here: running, shut off or absent.
	state(ctx context.Context, s *Store, vmID string) (string, error)
	layout(ctx context.Context, s *Store, vmID string) (vmhost.MigrationLayout, error)
	// diskSources inspects every disk of the VM as this host holds it, chain layer by layer.
	diskSources(ctx context.Context, s *Store, spec protocol.VMCreateSpec, layout vmhost.MigrationLayout) ([]vmhost.MigrationDiskSource, error)
	shutdown(ctx context.Context, s *Store, operationID, vmID string) error
	// exportFirmware writes the stopped VM's UEFI variables and TPM state as plain files in dir,
	// wherever the source keeps them.
	exportFirmware(ctx context.Context, s *Store, vmID string, layout vmhost.MigrationLayout, dir string) ([]protocol.BackupFirmwareArtifact, error)
	// extraSizes are the bytes of the firmware copies the VM's snapshot points keep; the staged
	// copies' sizes are exportSnapshotFirmware's, which writes dir/name (nvram) or dir/name.tar.
	extraSizes(ctx context.Context, s *Store, vmID string, extras []crossSiteExtra) ([]int64, error)
	exportSnapshotFirmware(ctx context.Context, s *Store, vmID, kind, path, dir, name string) (int64, error)
	// activate makes the stopped VM's shared LVM volumes readable on this host, exclusively;
	// deactivate gives them back.
	activate(ctx context.Context, s *Store, spec protocol.VMCreateSpec) error
	deactivate(ctx context.Context, s *Store, spec protocol.VMCreateSpec) error
	abandon(ctx context.Context, s *Store, spec protocol.VMCreateSpec) error
	discardExport(s *Store, transferID string) error
	release(ctx context.Context, s *Store, operationID string, spec protocol.VMCreateSpec) error
	// removeCopy deletes a copy of the VM on this host: the disk chains (files or logical volumes)
	// and the other files, directories and volumes of cleanup.
	removeCopy(ctx context.Context, s *Store, vmID string, chains [][]string, cleanup []string) error
	targetStorage(ctx context.Context, s *Store) ([]vmhost.MigrationStorage, error)
	networks(s *Store) ([]protocol.NetworkRegistration, error)
	installFirmware(ctx context.Context, s *Store, operationID, transferID string, spec protocol.VMCreateSpec, layout vmhost.MigrationLayout, artifacts []protocol.BackupFirmwareArtifact, running bool) error
	// installSnapshotFirmware builds a snapshot point's firmware copy at dst, in the form this
	// host's storage keeps it in, from the neutral file name staged for transferID, and records a
	// copy it made in the transfer's reservation. liveFirmware is where the arriving VM's own
	// variable store and TPM state will be.
	installSnapshotFirmware(ctx context.Context, s *Store, transferID, vmID, kind, name, dst string) (vmhost.SnapshotFirmwareManifest, error)
	liveFirmware(ctx context.Context, s *Store, spec protocol.VMCreateSpec, layout vmhost.MigrationLayout) (nvram, tpm string, err error)
	start(ctx context.Context, s *Store, operationID, vmID string) error
	cpuCompatible(ctx context.Context, s *Store, sourceCPU, machine string) error
}

var crossSiteNative crossSiteHost = nativeCrossSiteHost{}

// The disk-transfer data plane (disk_transfer.go), behind variables a lab replaces.
var (
	crossSiteCreateReservation = createDiskTransferReservation
	crossSiteStartSend         = startDiskTransferSend
	crossSiteSendStatus        = diskTransferSendStatus
	crossSiteAbortTransfer     = abortDiskTransfer
	crossSiteExpireTransfer    = abortExpiredDiskTransfer
	crossSiteReceiveStatus     = diskTransferReceiveStatus
	crossSiteReceiptsOf        = diskTransferReceipts
	crossSiteFinishTransfer    = finishDiskTransfer
	crossSiteMarkImport        = markDiskTransferImport
)

// crossSiteImporting reports whether operationID is a transfer from another site whose import the
// destination master marked begun on this host (import-begun): the VM arrives from another cluster.
func crossSiteImporting(s *Store, operationID string) bool {
	if !strings.HasPrefix(operationID, "xs-") || !diskTransferIDPattern.MatchString(operationID) {
		return false
	}
	rec, err := loadDiskTransferReservation(s, operationID)
	return err == nil && rec.ImportAttempt != ""
}

// crossSiteStageDir is where the receiving host holds firmware files until the VM is installed.
func crossSiteStageDir(s *Store, transferID string) string {
	return diskTransferStageDir(s, transferID)
}

// crossSiteExportDir is where the sending host writes the firmware files it sends.
func crossSiteExportDir(s *Store, transferID string) string {
	return filepath.Join(s.dir, "disk-transfer-source", transferID)
}

type nativeCrossSiteHost struct{}

func (nativeCrossSiteHost) engine(s *Store) *vmhost.ManagedEngine {
	return vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
}

func (nativeCrossSiteHost) state(ctx context.Context, _ *Store, vmID string) (string, error) {
	return vmhost.MigrationDomainState(ctx, vmID)
}

func (n nativeCrossSiteHost) layout(ctx context.Context, s *Store, vmID string) (vmhost.MigrationLayout, error) {
	return n.engine(s).MigrationLayout(ctx, vmID, true, "")
}

func (n nativeCrossSiteHost) diskSources(ctx context.Context, s *Store, spec protocol.VMCreateSpec, layout vmhost.MigrationLayout) ([]vmhost.MigrationDiskSource, error) {
	indexes := make([]int, len(spec.Disks))
	for i := range indexes {
		indexes[i] = i
	}
	return n.engine(s).CrossSiteDiskSources(ctx, spec, layout, indexes)
}

// shutdown asks the guest to shut down gracefully through the ordinary stop admission; it never
// forces.
func (nativeCrossSiteHost) shutdown(ctx context.Context, s *Store, operationID, vmID string) error {
	return clusterUpdateGuestOps(s).Shutdown(ctx, operationID, vmID)
}

func (n nativeCrossSiteHost) exportFirmware(ctx context.Context, s *Store, vmID string, layout vmhost.MigrationLayout, dir string) ([]protocol.BackupFirmwareArtifact, error) {
	return n.engine(s).ExportCrossSiteFirmware(ctx, vmID, layout, dir)
}

// extraSizes are the bytes of each firmware copy a snapshot point keeps: the file's or the
// directory tree's, a volume's as the volume it is sized as. The staged copies' sizes are the
// export's.
func (n nativeCrossSiteHost) extraSizes(ctx context.Context, s *Store, vmID string, extras []crossSiteExtra) ([]int64, error) {
	sizes := make([]int64, len(extras))
	for i, extra := range extras {
		if diskTransferBlock(extra.Path) {
			sizes[i] = vmhost.MigrationFirmwareVolumeBytes(extra.Kind)
			continue
		}
		sized, err := n.engine(s).MigrationExtraSizes(ctx, vmID, []string{extra.Path})
		if err != nil || len(sized) != 1 {
			return nil, errors.Join(err, errors.New(extra.Path+" cannot be read"))
		}
		sizes[i] = sized[0].Bytes
	}
	return sizes, nil
}

// exportSnapshotFirmware stages a snapshot point's firmware copy, whatever form it is kept in, as
// dir/name (the raw variable store) or dir/name.tar (the TPM state) and answers the size.
func (n nativeCrossSiteHost) exportSnapshotFirmware(ctx context.Context, s *Store, vmID, kind, path, dir, name string) (int64, error) {
	return n.engine(s).ExportSnapshotFirmware(ctx, vmID, kind, path, dir, name)
}

func (n nativeCrossSiteHost) activate(ctx context.Context, s *Store, spec protocol.VMCreateSpec) error {
	return n.engine(s).ActivateCrossSiteVolumes(ctx, spec)
}

func (n nativeCrossSiteHost) deactivate(ctx context.Context, s *Store, spec protocol.VMCreateSpec) error {
	return n.engine(s).ReleaseCrossSiteVolumes(ctx, spec)
}

// abandon ends the hold a copy that stops before its end has on the VM's volumes and gives them
// back; without a hold it does nothing.
func (n nativeCrossSiteHost) abandon(ctx context.Context, s *Store, spec protocol.VMCreateSpec) error {
	return n.engine(s).AbandonCrossSiteVolumes(ctx, spec)
}

func (nativeCrossSiteHost) discardExport(s *Store, transferID string) error {
	return os.RemoveAll(crossSiteExportDir(s, transferID))
}

// release drops the stopped VM from this host the way a move's source does: its definition goes
// and its journals are archived; disks, firmware and TPM state stay in place as the recovery copy.
func (nativeCrossSiteHost) release(ctx context.Context, s *Store, operationID string, spec protocol.VMCreateSpec) error {
	return clusterVMMigrateNative.release(ctx, s, clusterVMMigrateStep{Step: "release", OperationID: operationID, VMID: spec.ID, Spec: &spec})
}

// removeCopy deletes the source copy: the snapshot points' files and the shared firmware beside the
// disks, every disk image of the chains (a file or a logical volume) and this host's own firmware
// state. Files and trees go first so the VM directory is empty when its last image goes.
func (n nativeCrossSiteHost) removeCopy(ctx context.Context, s *Store, vmID string, chains [][]string, cleanup []string) error {
	var files, volumes, beside []string
	for _, chain := range chains {
		for _, path := range chain {
			if diskTransferBlock(path) {
				volumes = append(volumes, path)
			} else {
				files = append(files, path)
			}
		}
	}
	for _, path := range cleanup {
		if diskTransferBlock(path) {
			volumes = append(volumes, path)
		} else {
			beside = append(beside, path)
		}
	}
	engine := n.engine(s)
	if err := engine.RemoveMigrationExtras(ctx, vmID, beside); err != nil {
		return err
	}
	if err := engine.RemoveMigrationDisks(ctx, vmID, files); err != nil {
		return err
	}
	if err := engine.RemoveMigrationVolumes(ctx, vmID, volumes); err != nil {
		return err
	}
	return engine.RemoveMigrationFirmware(ctx, vmID)
}

// targetStorage lists the storage a VM arriving from another cluster may land on: file storage. A
// local move may also copy onto shared LVM, but a cross-site destination builds its file targets
// (crossSiteFileTargets) and its layout from files, so a shared LVM registration is not offered.
func (n nativeCrossSiteHost) targetStorage(ctx context.Context, s *Store) ([]vmhost.MigrationStorage, error) {
	all, err := n.engine(s).MigrationTargetStorage(ctx, s.State.ClusterID, s.State.HostID)
	return slices.DeleteFunc(all, func(m vmhost.MigrationStorage) bool { return protocol.IsSharedLVM(m.Registration) }), err
}

func (n nativeCrossSiteHost) networks(s *Store) ([]protocol.NetworkRegistration, error) {
	return n.engine(s).AppliedNetworks()
}

func (n nativeCrossSiteHost) installFirmware(ctx context.Context, s *Store, operationID, transferID string, spec protocol.VMCreateSpec, layout vmhost.MigrationLayout, artifacts []protocol.BackupFirmwareArtifact, running bool) error {
	return withDiskTransferAcquisition(s, transferID, func(acquire vmhost.Acquisition) error {
		return n.engine(s).InstallMigrationFirmware(ctx, operationID, spec, layout, crossSiteStageDir(s, transferID), artifacts, running, acquire)
	})
}

// installSnapshotFirmware builds the firmware copy of a snapshot point at dst in the form this
// host's storage keeps it in, from what the data plane staged for transferID, records a copy it made
// in the transfer's reservation and answers its manifest.
func (n nativeCrossSiteHost) installSnapshotFirmware(ctx context.Context, s *Store, transferID, vmID, kind, name, dst string) (manifest vmhost.SnapshotFirmwareManifest, err error) {
	err = withDiskTransferAcquisition(s, transferID, func(acquire vmhost.Acquisition) error {
		manifest, err = n.engine(s).InstallSnapshotFirmware(ctx, vmID, kind, crossSiteStageDir(s, transferID), name, dst, acquire)
		return err
	})
	return manifest, err
}

// liveFirmware is where this host keeps the variable store and TPM state of the VM that arrives
// with spec and the disks layout.Disks.
func (n nativeCrossSiteHost) liveFirmware(ctx context.Context, s *Store, spec protocol.VMCreateSpec, layout vmhost.MigrationLayout) (nvram, tpm string, err error) {
	return n.engine(s).CrossSiteLiveFirmware(ctx, spec, layout.Disks)
}

func (nativeCrossSiteHost) start(ctx context.Context, s *Store, operationID, vmID string) error {
	return clusterUpdateGuestOps(s).Start(ctx, operationID, vmID)
}

func (nativeCrossSiteHost) cpuCompatible(ctx context.Context, s *Store, sourceCPU, machine string) error {
	return clusterVMHostCPUCompatible(ctx, s, sourceCPU, machine)
}

// crossSiteSourceFiles lists the files the VM's copy carries: every layer of every disk chain, head
// first (an image file, or a logical volume of shared LVM sent whole), then the firmware files,
// wherever the VM keeps them, then the firmware copies its snapshot points keep beside the disks
// (extras describe them on this host, in whatever form they are kept). Firmware files have no
// source path until the guest is stopped and they are exported, so only their kinds are listed; a
// snapshot copy's source is where it is kept until it is staged.
func crossSiteSourceFiles(ctx context.Context, s *Store, spec protocol.VMCreateSpec, layout vmhost.MigrationLayout, extras []crossSiteExtra) (files []crossSiteSendFile, storage []protocol.StorageRegistration, err error) {
	sources, err := crossSiteNative.diskSources(ctx, s, spec, layout)
	if err != nil {
		return nil, nil, err
	}
	for _, source := range sources {
		if !slices.ContainsFunc(storage, func(r protocol.StorageRegistration) bool { return r.ID == source.Storage.ID }) {
			storage = append(storage, source.Storage)
		}
		for layer, image := range source.Layers {
			files = append(files, crossSiteSendFile{Index: len(files), Kind: "disk", Disk: source.Index, Layer: layer, Source: image.Path, Size: image.Bytes, Format: "qcow2"})
		}
	}
	if spec.Boot.Firmware == "uefi" {
		files = append(files, crossSiteSendFile{Index: len(files), Kind: "nvram", Format: "raw"})
	}
	if spec.Boot.TPMEnabled() {
		files = append(files, crossSiteSendFile{Index: len(files), Kind: "swtpm", Format: "raw"})
	}
	if len(extras) == 0 {
		return files, storage, nil
	}
	sizes, err := crossSiteNative.extraSizes(ctx, s, spec.ID, extras)
	if err == nil && len(sizes) != len(extras) {
		err = errors.New("the host described a different set of files")
	}
	if err != nil {
		return nil, nil, errors.New("the firmware copies of the VM's snapshot points cannot be read: " + placementError(err))
	}
	for i, extra := range extras {
		// A snapshot point's copy lies beside a disk (in its VM directory, or in its volume group)
		// and follows it.
		disk := slices.IndexFunc(layout.DiskChains, func(chain []string) bool {
			return len(chain) != 0 && filepath.Dir(chain[0]) == filepath.Dir(extra.Path)
		})
		if disk < 0 {
			return nil, nil, errors.New("a snapshot point keeps " + extra.Path + ", which does not lie beside any disk of the VM")
		}
		files = append(files, crossSiteSendFile{Index: len(files), Kind: "snapshot-" + extra.Kind, Disk: disk, Point: extra.Point, Source: extra.Path, Size: sizes[i], Format: "raw"})
	}
	return files, storage, nil
}

func (f crossSiteSendFile) protocolFile() protocol.CrossSiteFile {
	return protocol.CrossSiteFile{Index: f.Index, Kind: f.Kind, Disk: f.Disk, Layer: f.Layer, Point: f.Point, Format: f.Format, Bytes: f.Size}
}

func (f crossSiteSendFile) transferFile() diskTransferFile {
	return diskTransferFile{Index: f.Index, Source: f.Source, Target: f.Target, Size: f.Size, Format: f.Format, BackingTarget: f.BackingTarget}
}

// crossSitePrepareStep reads the VM's state, layout and files on its owner host. It changes
// nothing and is safe on a running guest.
func crossSitePrepareStep(ctx context.Context, s *Store, step crossSiteStep, reply *crossSiteReply) error {
	if step.Spec == nil || step.Spec.ID != step.VMID {
		return errors.New("invalid cross-site step")
	}
	var err error
	if reply.State, err = crossSiteNative.state(ctx, s, step.VMID); err != nil {
		return err
	}
	if reply.State != "running" && reply.State != "shut off" {
		return errors.New("VM " + step.VMID + " is " + reply.State + " on host " + s.State.HostID + "; it must be running or shut off to move")
	}
	layout, err := crossSiteNative.layout(ctx, s, step.VMID)
	if err != nil {
		return err
	}
	if reply.Files, reply.SourceStorage, err = crossSiteSourceFiles(ctx, s, *step.Spec, layout, step.Extras); err != nil {
		return err
	}
	if reply.Networks, err = crossSiteNative.networks(s); err != nil {
		return err
	}
	reply.Layout = &layout
	return nil
}

// crossSiteStopPoll and crossSiteStopPolls bound how long one stop step watches a guest shut down.
var (
	crossSiteStopPoll  = time.Second
	crossSiteStopPolls = 10
)

// crossSiteStopStep asks a running guest to shut down and waits briefly for it. It answers the
// state it found, so the master keeps asking until the guest is off; it never forces.
func crossSiteStopStep(ctx context.Context, s *Store, step crossSiteStep) (string, error) {
	state, err := crossSiteNative.state(ctx, s, step.VMID)
	if err != nil || state != "running" {
		return state, err
	}
	if err = crossSiteNative.shutdown(ctx, s, clusterUpdateOpID(step.OperationID, step.VMID), step.VMID); err != nil {
		return state, err
	}
	for range crossSiteStopPolls {
		select {
		case <-ctx.Done():
			return state, ctx.Err()
		case <-time.After(crossSiteStopPoll):
		}
		if state, err = crossSiteNative.state(ctx, s, step.VMID); err != nil || state != "running" {
			return state, err
		}
	}
	return state, nil
}

// crossSiteExportStep lists the files of the stopped VM with their final sizes, writing its
// firmware state and the firmware copies its snapshot points keep out as plain files beside them.
// The shared LVM volumes of its disks and snapshot copies are made readable first.
func crossSiteExportStep(ctx context.Context, s *Store, step crossSiteStep, reply *crossSiteReply) error {
	if step.Spec == nil || step.Spec.ID != step.VMID || !protocol.ValidSnapshotOperationID(step.TransferID) {
		return errors.New("invalid cross-site step")
	}
	state, err := crossSiteNative.state(ctx, s, step.VMID)
	if err != nil {
		return err
	}
	if state != "shut off" {
		return errors.New("VM " + step.VMID + " is " + state + " on host " + s.State.HostID + "; it must be shut off before its files are copied")
	}
	layout, err := crossSiteNative.layout(ctx, s, step.VMID)
	if err != nil {
		return err
	}
	// As a move's export: the layout waited for any start or snapshot under the operations lock.
	if state, err = crossSiteNative.state(ctx, s, step.VMID); err != nil || state != "shut off" {
		return errors.New("VM " + step.VMID + " was started on host " + s.State.HostID + " before its files were copied")
	}
	if err = requireClusterVMHistoryNative(ctx, s, step.VMID, step.HistoryNativeSHA256); err != nil {
		return err
	}
	files, _, err := crossSiteSourceFiles(ctx, s, *step.Spec, layout, step.Extras)
	if err != nil {
		return err
	}
	dir := crossSiteExportDir(s, step.TransferID)
	if err = os.RemoveAll(dir); err != nil {
		return err
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	artifacts, err := crossSiteNative.exportFirmware(ctx, s, step.VMID, layout, dir)
	if err != nil {
		return errors.New("firmware state could not be exported: " + placementError(err))
	}
	for _, artifact := range artifacts {
		i := slices.IndexFunc(files, func(f crossSiteSendFile) bool { return f.Kind == artifact.Kind })
		if i < 0 {
			return errors.New("the VM exported firmware state (" + artifact.Kind + ") its definition does not have")
		}
		files[i].Source, files[i].Size = filepath.Join(dir, artifact.Filename), artifact.Size
	}
	for _, file := range files {
		if file.Kind != "disk" && file.Source == "" {
			return errors.New("the VM's " + file.Kind + " state was not exported")
		}
	}
	// The firmware export releases the VM's volumes when it is done, so they are made readable
	// after it, and before the snapshot copies kept in volumes are read.
	volumes := crossSiteReadsVolumes(files)
	if volumes {
		if err = crossSiteNative.activate(ctx, s, *step.Spec); err != nil {
			return errors.New("the VM's volumes could not be made readable for the copy: " + placementError(err))
		}
	}
	for i := range files {
		if !strings.HasPrefix(files[i].Kind, "snapshot-") {
			continue
		}
		name := crossSiteSnapshotName(files[i].Index)
		kind := strings.TrimPrefix(files[i].Kind, "snapshot-")
		size, exportErr := crossSiteNative.exportSnapshotFirmware(ctx, s, step.VMID, kind, files[i].Source, dir, name)
		if exportErr != nil {
			return errors.New("the firmware copy of snapshot point " + files[i].Point + " could not be staged: " + placementError(exportErr))
		}
		files[i].Source, files[i].Size = filepath.Join(dir, name+crossSiteSnapshotSuffix(kind)), size
	}
	if volumes && !crossSiteReadsVolumes(files) {
		// Only snapshot copies were read from volumes, and they are staged now.
		_ = crossSiteNative.deactivate(ctx, s, *step.Spec)
	}
	reply.Layout, reply.Files, reply.Artifacts = &layout, files, artifacts
	return nil
}

// crossSiteSnapshotName is the name a snapshot firmware copy has where it is staged, on the source
// and the destination alike: the staged file is this (a variable store) or this plus .tar (TPM state).
func crossSiteSnapshotName(index int) string { return "snapshot-" + strconv.Itoa(index) }

func crossSiteSnapshotSuffix(kind string) string {
	if kind == "tpm" {
		return ".tar"
	}
	return ""
}

// crossSiteReadsVolumes reports whether any file is read from a logical volume.
func crossSiteReadsVolumes(files []crossSiteSendFile) bool {
	return slices.ContainsFunc(files, func(f crossSiteSendFile) bool { return diskTransferBlock(f.Source) })
}

// crossSiteSendGates serializes registering a sender against marking a transfer aborted on this
// host, so a send paused before registering can never register after an abort was acknowledged.
var crossSiteSendGates = struct {
	sync.Mutex
	slots map[string]*crossSiteAcceptSlot
}{slots: map[string]*crossSiteAcceptSlot{}}

func crossSiteSendGateLock(ctx context.Context, s *Store, transferID string) (func(), error) {
	key := diskTransferKey(s, transferID)
	crossSiteSendGates.Lock()
	slot := crossSiteSendGates.slots[key]
	if slot == nil {
		slot = &crossSiteAcceptSlot{held: make(chan struct{}, 1)}
		crossSiteSendGates.slots[key] = slot
	}
	slot.users++
	crossSiteSendGates.Unlock()
	leave := func() {
		crossSiteSendGates.Lock()
		defer crossSiteSendGates.Unlock()
		if slot.users--; slot.users == 0 {
			delete(crossSiteSendGates.slots, key)
		}
	}
	select {
	case slot.held <- struct{}{}:
	case <-ctx.Done():
		leave()
		return nil, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		<-slot.held
		leave()
		return nil, err
	}
	return func() { <-slot.held; leave() }, nil
}

func crossSiteAbortedPath(s *Store, transferID string) string {
	return filepath.Join(s.dir, "disk-transfer-source", transferID+".aborted")
}

func crossSiteTransferAborted(s *Store, transferID string) bool {
	if !diskTransferIDPattern.MatchString(transferID) {
		return false
	}
	_, err := os.Lstat(crossSiteAbortedPath(s, transferID))
	return err == nil
}

// markCrossSiteTransferAborted records durably that transferID was aborted on this source host,
// under the transfer's send gate, so no delayed send can start or activate volumes after abort.
func markCrossSiteTransferAborted(ctx context.Context, s *Store, transferID string) error {
	if !diskTransferIDPattern.MatchString(transferID) {
		return nil
	}
	unlock, err := crossSiteSendGateLock(ctx, s, transferID)
	if err != nil {
		return err
	}
	defer unlock()
	root := filepath.Join(s.dir, "disk-transfer-source")
	if err = mkdirDiskTransferState(s, root); err != nil {
		return err
	}
	if entries, readErr := os.ReadDir(root); readErr == nil {
		for _, entry := range entries {
			if info, infoErr := entry.Info(); strings.HasSuffix(entry.Name(), ".aborted") && infoErr == nil && diskTransferNow().Sub(info.ModTime()) > diskTransferMaxLifetime {
				_ = os.Remove(filepath.Join(root, entry.Name()))
			}
		}
	}
	if err = os.WriteFile(crossSiteAbortedPath(s, transferID), nil, 0600); err != nil {
		return err
	}
	return diskTransferSyncDir(root)
}

// crossSiteBeforeSend runs before crossSiteSendStep acquires its send gate; tests pause a send there.
var crossSiteBeforeSend = func(string) {}

// crossSiteSendStep starts the host-to-host send of the stopped VM's files, once: a repeat finds
// the running or finished job and answers its progress. A copy of logical volumes has them made
// readable again whenever no job holds them (a host that restarted, a release the stop pass
// made) and gives them back once every file is sent.
func crossSiteSendStep(ctx context.Context, s *Store, step crossSiteStep) (*diskTransferProgress, error) {
	if step.Endpoint == nil || step.Endpoint.Valid() != nil || len(step.Files) == 0 || step.Spec == nil || !diskTransferIDPattern.MatchString(step.TransferID) {
		return nil, errors.New("invalid cross-site step")
	}
	crossSiteBeforeSend(step.TransferID)
	unlock, err := crossSiteSendGateLock(ctx, s, step.TransferID)
	if err != nil {
		return nil, err
	}
	if crossSiteTransferAborted(s, step.TransferID) {
		unlock()
		return nil, errors.New("cross-site transfer " + step.TransferID + " was aborted on this host")
	}
	volumes := crossSiteReadsVolumes(step.Files)
	if volumes {
		if progress, statusErr := crossSiteSendStatus(s, step.TransferID); statusErr != nil || progress.State == "failed" {
			if err = crossSiteNative.activate(ctx, s, *step.Spec); err != nil {
				unlock()
				return nil, errors.New("the VM's volumes could not be made readable for the copy: " + placementError(err))
			}
		}
	}
	job := diskTransferSendJob{TransferID: step.TransferID, Endpoint: step.Endpoint.Origin, PinSHA256: step.Endpoint.PinSHA256, Token: step.Endpoint.Token}
	for _, file := range step.Files {
		job.Files = append(job.Files, file.transferFile())
	}
	// If the receiver rotated its certificate or moved its endpoint, replace the stale sender
	// record without discarding the exported firmware or releasing volume holds.
	var prev diskTransferSendRecord
	if found, readErr := readDiskTransferJSON(diskTransferSendPath(s, step.TransferID), &prev); readErr == nil && found &&
		(prev.Job.Endpoint != job.Endpoint || prev.Job.PinSHA256 != job.PinSHA256) {
		if prev.Progress.State == "done" {
			unlock()
			if volumes {
				_ = crossSiteNative.deactivate(ctx, s, *step.Spec)
			}
			return &prev.Progress, nil
		}
		if err = abortDiskTransferSend(ctx, s, step.TransferID); err != nil {
			unlock()
			return nil, err
		}
	}
	err = crossSiteStartSend(s, job)
	unlock()
	if err != nil {
		return nil, err
	}
	progress, err := crossSiteStatusStep(s, step.TransferID)
	if err == nil && volumes && progress.State == "done" {
		// A volume that stays active is held exclusively by this host, which is harmless, and the
		// source copy's release repeats the attempt.
		_ = crossSiteNative.deactivate(ctx, s, *step.Spec)
	}
	return progress, err
}

func crossSiteStatusStep(s *Store, transferID string) (*diskTransferProgress, error) {
	progress, err := crossSiteSendStatus(s, transferID)
	if err != nil {
		return nil, err
	}
	return &progress, nil
}

// crossSitePlanStep is what the target host offers a VM arriving from another cluster: where it can
// put disks, which networks it has, whether its processor provides the guest's CPU, and whether it
// is in maintenance.
func crossSitePlanStep(ctx context.Context, s *Store, step crossSiteStep, reply *crossSiteReply) error {
	var err error
	if reply.Storage, err = crossSiteNative.targetStorage(ctx, s); err != nil {
		return err
	}
	if step.Spec != nil {
		if err = vmhost.MigrationBusyFolders(reply.Storage, step.Spec.Folder); err != nil {
			return err
		}
	}
	if reply.Networks, err = crossSiteNative.networks(s); err != nil {
		return err
	}
	reply.Maintenance = clusterHostInMaintenance(s, s.State.HostID) != nil
	if step.Spec != nil && step.SourceCPU != "" {
		if cpuErr := crossSiteNative.cpuCompatible(ctx, s, step.SourceCPU, clusterVMCPUMachine(*step.Spec)); cpuErr != nil {
			reply.CPUVerdict = placementError(cpuErr)
		}
	}
	return nil
}

// crossSiteReserveStep makes, or replaces, this host's reservation to receive a transfer: the disk
// targets the destination master chose, and a staging file for each firmware file. It answers every
// target (also the ones not reserved yet) and the receiver's data token, which the reservation records
// only as a hash.
func crossSiteReserveStep(_ context.Context, s *Store, step crossSiteStep, reply *crossSiteReply) error {
	if !protocol.ValidSnapshotOperationID(step.TransferID) || step.ExpiresAt.IsZero() {
		return errors.New("invalid cross-site step")
	}
	reservation := diskTransferReservation{TransferID: step.TransferID, ExpiresAt: step.ExpiresAt, Renew: step.Renew}
	targets := make([]protocol.CrossSiteFileTarget, 0, len(step.SourceFiles))
	known := true
	for _, file := range step.SourceFiles {
		target := protocol.CrossSiteFileTarget{Index: file.Index, Format: file.Format, Size: file.Bytes}
		if file.Kind == "disk" {
			i := slices.IndexFunc(step.Targets, func(t protocol.CrossSiteFileTarget) bool { return t.Index == file.Index })
			if i < 0 {
				return fmt.Errorf("no target is chosen for file %d", file.Index)
			}
			target.Target, target.BackingTarget = step.Targets[i].Target, step.Targets[i].BackingTarget
		} else {
			target.Target = filepath.Join(crossSiteStageDir(s, step.TransferID), crossSiteStagedName(file))
		}
		targets = append(targets, target)
		// The data plane refuses a file without a size, and the data plane numbers its files in order, so
		// the reservation holds the leading files whose size is known. A firmware file is sized only
		// once the guest is stopped and exported; the files step reserves the whole list then.
		if known = known && file.Bytes > 0; known {
			reservation.Files = append(reservation.Files, diskTransferFile{Index: target.Index, Target: target.Target, Size: target.Size, Format: target.Format, BackingTarget: target.BackingTarget})
		}
	}
	if len(reservation.Files) == 0 {
		return errors.New("the VM has no file of a known size to reserve")
	}
	token, err := crossSiteCreateReservation(s, reservation)
	if err != nil {
		return err
	}
	reply.Token, reply.Targets = token, targets
	return nil
}

// crossSiteStagedName is the name the receiver stages a file under until the VM is installed: the
// firmware files by kind, a snapshot point's copy as the file or archive of its index.
func crossSiteStagedName(file protocol.CrossSiteFile) string {
	switch file.Kind {
	case "swtpm":
		return "swtpm.tar"
	case "snapshot-nvram":
		return crossSiteSnapshotName(file.Index)
	case "snapshot-tpm":
		return crossSiteSnapshotName(file.Index) + crossSiteSnapshotSuffix("tpm")
	}
	return "nvram"
}

// crossSiteInstallSnapshotsStep builds, on the target host, the firmware copies of the VM's
// snapshot points in the form its storage keeps them in, from what the data plane staged, and
// answers each copy's manifest and where the VM's own variable store and TPM state will be. It
// repeats safely: a copy already built the same is accepted.
func crossSiteInstallSnapshotsStep(ctx context.Context, s *Store, step crossSiteStep, reply *crossSiteReply) error {
	if !protocol.ValidSnapshotOperationID(step.TransferID) || len(step.Installs) == 0 {
		return errors.New("invalid cross-site step")
	}
	var err error
	if reply.LiveNVRAM, reply.LiveTPM, err = crossSiteNative.liveFirmware(ctx, s, *step.Spec, *step.Layout); err != nil {
		return err
	}
	reply.Manifests = make(map[string]vmhost.SnapshotFirmwareManifest, len(step.Installs))
	for _, install := range step.Installs {
		manifest, installErr := crossSiteNative.installSnapshotFirmware(ctx, s, step.TransferID, step.VMID, install.Kind, install.Name, install.Target)
		if installErr != nil {
			return fmt.Errorf("the firmware copy %s could not be built: %w", install.Target, installErr)
		}
		reply.Manifests[install.Target] = manifest
	}
	return nil
}

// crossSiteReceiptsStep is the target host's account of what it received: the progress of the
// reservation and the verified SHA-256 of each file it holds a receipt for.
func crossSiteReceiptsStep(s *Store, transferID string) (*diskTransferProgress, map[int]string, error) {
	progress, err := crossSiteReceiveStatus(s, transferID)
	if err != nil {
		return nil, nil, err
	}
	receipts, err := crossSiteReceiptsOf(s, transferID)
	return &progress, receipts, err
}
