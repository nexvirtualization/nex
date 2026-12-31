// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
	"golang.org/x/sys/unix"
)

func ExecuteStorageFilesRequest(ctx context.Context, s *Store, r protocol.ClusterRequest) protocol.ClusterResult {
	out := protocol.ClusterResult{RequestID: r.RequestID, ClusterID: r.ClusterID, HostID: r.HostID, Status: "failed", ObservedAt: time.Now().UTC()}
	fail := func(err error) protocol.ClusterResult { out.Error = err.Error(); return out }
	if err := r.Valid(); err != nil {
		return fail(err)
	}
	if r.Action != "storage-files" || r.HostID != s.State.HostID || r.ClusterID != s.State.ClusterID {
		return fail(errors.New("storage file request addresses a different host or cluster"))
	}
	registrations, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		return fail(errors.New("managed storage state is unavailable"))
	}
	for _, storage := range registrations {
		if storage.ID != r.StorageFiles.StorageID || storage.ClusterID != r.ClusterID || storage.Tombstone {
			continue
		}
		if protocol.StorageVolumeAction(r.StorageFiles.Action) {
			result, err := executeStorageVolumes(ctx, s, storage, *r.StorageFiles)
			if err != nil {
				return fail(err)
			}
			out.Status, out.StorageFiles = "succeeded", &result
			return out
		}
		if r.StorageFiles.Action == "detached-disks" {
			result, err := executeDetachedDisks(ctx, s, storage)
			if err != nil {
				return fail(err)
			}
			out.Status, out.StorageFiles = "succeeded", &result
			return out
		}
		root, target, err := validatedStorageFilesRoot(ctx, s, storage, r.StorageFiles.Path)
		if err != nil {
			return fail(err)
		}
		if r.StorageFiles.Action == "delete" {
			// Deleting nex or nex/detached would remove detached disks past their claims. SMB shares
			// can resolve another spelling to the same folder, so compare case-insensitively.
			lower := strings.ToLower(r.StorageFiles.Path)
			if lower == protocol.NexShareControllerDir || strings.HasPrefix(lower, protocol.NexShareControllerDir+"/") {
				return fail(errors.New("Nex keeps the Controller's disks here. They cannot be deleted in Files."))
			}
			if lower == protocol.NexShareVMsDir {
				return fail(errors.New("Nex keeps VM disks here. Open this folder and delete the folders you no longer need one at a time."))
			}
			if lower == protocol.NexShareDir || lower == protocol.NexShareDetachedDir {
				return fail(errors.New("the " + r.StorageFiles.Path + " folder is protected; delete individual detached disks instead"))
			}
			if strings.HasPrefix(lower, protocol.NexShareDetachedDir+"/") {
				if !strings.HasPrefix(r.StorageFiles.Path, protocol.NexShareDetachedDir+"/") {
					return fail(errors.New("name a detached disk by its exact path"))
				}
				result, err := deleteDetachedDiskFile(ctx, s, storage, root, target, *r.StorageFiles)
				if err != nil {
					return fail(err)
				}
				out.Status, out.StorageFiles = "succeeded", &result
				return out
			}
			if strings.HasPrefix(lower, protocol.NexShareVMsDir+"/") {
				result, err := deleteVMFiles(ctx, s, storage, root, *r.StorageFiles)
				if err != nil {
					return fail(err)
				}
				out.Status, out.StorageFiles = "succeeded", &result
				return out
			}
		}
		result, err := storageFilesAt(ctx, root, *r.StorageFiles, storage.Generation)
		if err != nil {
			return fail(err)
		}
		noteWaitingVMs(ctx, s, storage, *r.StorageFiles, result.Entries)
		noteDetachedFirmware(root, *r.StorageFiles, result.Entries)
		out.Status, out.StorageFiles = "succeeded", &result
		return out
	}
	return fail(errors.New("storage is not registered on this host"))
}

func validatedStorageFilesRoot(ctx context.Context, s *Store, storage protocol.StorageRegistration, relPath string) (root, target string, err error) {
	root, err = vmhost.ValidateStorageFilesAccess(ctx, storage)
	if err != nil {
		return "", "", err
	}
	canonicalRoot, err := filepath.EvalSymlinks(root)
	if err != nil || canonicalRoot != filepath.Clean(root) {
		return "", "", errors.New("storage root has an unsafe path")
	}
	target = filepath.Join(canonicalRoot, filepath.FromSlash(relPath))
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return "", "", errors.New("cannot inspect host mounts")
	}
	if err := refuseStorageControl(mounts, target, s.dir, "/etc/nex", "/var/lib/nex", "/run/nex", "/usr/lib/nex"); err != nil {
		return "", "", err
	}
	return root, target, nil
}

// refuseStorageControl refuses a target that reaches Nex host control state. Repository mounts
// sit below storageMountRoot, inside /var/lib/nex, and application share folders are bound from
// repositories below vmhost.AppsBindDir; the rest of /var/lib/nex is host state.
func refuseStorageControl(mounts []byte, target string, controls ...string) error {
	storage, err := canonicalStorageControl(storageMountRoot)
	if err != nil {
		return errors.New("cannot resolve host control path")
	}
	appBinds, err := canonicalStorageControl(vmhost.AppsBindDir)
	if err != nil {
		return errors.New("cannot resolve host control path")
	}
	for _, control := range controls {
		canonical, err := canonicalStorageControl(control)
		if err != nil {
			return errors.New("cannot resolve host control path")
		}
		overlap, err := storageMountOverlap(mounts, target, canonical, storage, appBinds)
		if err != nil {
			return err
		}
		if !overlap && strings.HasPrefix(target, storage+"/") && strings.HasPrefix(storage, canonical+"/") {
			continue
		}
		if pathsOverlap(target, canonical) || overlap {
			return errors.New("path overlaps Nex host control state")
		}
	}
	return nil
}

func deleteDetachedDiskFile(ctx context.Context, s *Store, storage protocol.StorageRegistration, root, target string, req protocol.StorageFilesRequest) (protocol.StorageFilesResult, error) {
	pending, err := prepareStorageDelete(ctx, root, req, storage.Generation)
	if err != nil {
		return protocol.StorageFilesResult{}, err
	}
	defer pending.close()
	// The UEFI settings and TPM state kept with a detached disk go with it.
	remove := func() (protocol.StorageFilesResult, error) {
		result, err := pending.remove(ctx)
		if err == nil {
			if firmwareErr := vmhost.RemoveDetachedFirmware(target); firmwareErr != nil {
				log.Printf("firmware kept with detached disk %s: %v", target, firmwareErr)
				return protocol.StorageFilesResult{Status: "partial", Detail: "The disk was deleted, but the UEFI settings or TPM state kept with it were not. Delete the remaining files with the same name."}, nil
			}
		}
		return result, err
	}
	if protocol.IsClusterSharedStorage(storage) {
		clusterVMMu.Lock()
		defer clusterVMMu.Unlock()
		clusterPeerMu.Lock()
		defer clusterPeerMu.Unlock()
		peer, err := storageVolumesMaster(s, true)
		if err != nil {
			return protocol.StorageFilesResult{}, errors.New("deleting detached disks on shared storage requires the cluster master")
		}
		if _, err := os.Stat(clusterVMFile(s)); err != nil {
			return protocol.StorageFilesResult{}, errors.New("the cluster VM inventory is not available on this host")
		}
		vms, err := loadClusterVMs(s)
		if err != nil {
			return protocol.StorageFilesResult{}, errors.New("the cluster VM inventory cannot be read")
		}
		if silent := unansweredMember(s, peer, vms); silent != "" {
			return protocol.StorageFilesResult{}, errors.New("cannot delete detached disk while cluster member " + silent + " is not answering")
		}
		if detachedID, ok := vmhost.DetachedDiskIDFromRelPath(req.Path); ok {
			if holder, claimed := clusterDetachedDiskClaimed(vms, storage.ID, detachedID, ""); claimed {
				return protocol.StorageFilesResult{}, errors.New("cannot delete detached disk: reserved by a pending disk operation on VM " + holder)
			}
		}
		return remove()
	}
	var result protocol.StorageFilesResult
	err = vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).WithDetachedDiskDeleteLock(ctx, target, func() error {
		var delErr error
		result, delErr = remove()
		return delErr
	})
	return result, err
}

var (
	errVMFilesInUse      = errors.New("A VM is using these files. Delete the VM instead.")
	errVMFilesUnknown    = errors.New("Nex cannot tell whether a VM still needs this folder, so it was not deleted. If the VM has retained originals, release them first, then try again.")
	errVMFilesUnfinished = errors.New("A task for this VM has not finished. Check it in Activity, then try again.")
	errVMFilesWaiting    = errors.New("This VM is waiting to be recovered. Recover it, or confirm deleting it for good.")
	errVMFileWaiting     = errors.New("This file belongs to a VM that is waiting to be recovered. Recover the VM, or delete its whole folder.")
	errVMFilesForeign    = errors.New("Another cluster's recovery record lists the VM these files belong to, so they were not deleted. Delete them from that cluster.")
	errVMFilesRecovering = errors.New("This VM is being recovered. Wait for that to finish, or cancel it, then try again.")
	errVMFilesRunning    = errors.New("A VM is still running from these files. Power off the host that runs it, then try again.")
	errVMFilesUnchecked  = errors.New("Core could not check whether a VM is still running from these files, so they were not deleted. Check the storage, then try again.")
	errTransfersUnread   = errors.New("Nex cannot read this host's disk transfers, so these files were not deleted. Try again in a minute.")
	errVMFilesUnrecorded = errors.New("This storage's recovery record is missing, so these files were not deleted. Core writes it again within a few minutes; try again then.")
	errVMFilesUnlisted   = errors.New("Nex cannot read this storage's recovery record, so it cannot tell whether a VM still needs these files. Check the storage, then try again.")
)

// deleteVMFiles deletes something in nex/vms, unless a VM uses the folder it is in, an unfinished
// task is writing it, or the storage's recovery record holds it for a VM to recover. Reading the
// share and finding open files come first, without locks; the locks are then held from the verdict
// through the removal, so no import or restore can record a VM for these files in between. A VM
// waiting to be recovered is deleted only when the request says so, and leaves the recovery record
// before its first file goes: cut short in between, the folder is an ordinary leftover.
func deleteVMFiles(ctx context.Context, s *Store, storage protocol.StorageRegistration, root string, req protocol.StorageFilesRequest) (protocol.StorageFilesResult, error) {
	var out protocol.StorageFilesResult
	pending, err := prepareStorageDelete(ctx, root, req, storage.Generation)
	if err != nil {
		return out, err
	}
	defer pending.close()
	folder, inside, _ := strings.Cut(req.Path[len(protocol.NexShareVMsDir)+1:], "/")
	id := storageFolderVMID(folder)
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	// Taking the layout waits for the engine's own lock, so it cannot wait under the ones below.
	var layout *vmhost.MigrationLayout
	if _, err := engine.VMDefinition(id); err == nil {
		if taken, err := engine.MigrationLayout(ctx, id, true, ""); err == nil {
			layout = &taken
		}
	}
	var record *vmhost.SharedLVMManifest
	var recordErr error
	if clusterRecoveryRecorded(storage) {
		record, recordErr = filesRecoveryRecord(ctx, s, storage)
	}

	verdict := func() (func(), error) {
		restoreAdmissionMu.Lock()
		clusterVMMu.Lock()
		clusterPeerMu.Lock()
		unlock := func() {
			clusterPeerMu.Unlock()
			clusterVMMu.Unlock()
			restoreAdmissionMu.Unlock()
		}
		return unlock, vmFilesKept(s, engine, storage, id, folder, layout, record, recordErr)
	}
	unlock, err := verdict()
	if req.DiscardWaitingVM && errors.Is(err, errVMFilesWaiting) {
		// The owner of the record may have to write it here, so nothing is locked meanwhile.
		unlock()
		if err := refuseRunningVMFiles(ctx, filepath.Join(root, protocol.NexShareVMsDir, folder)); err != nil {
			return out, err
		}
		if err := discardWaitingVMFrom(ctx, s, storage, id); err != nil {
			return out, err
		}
		record, recordErr = filesRecoveryRecord(ctx, s, storage)
		unlock, err = verdict()
	}
	defer unlock()
	if errors.Is(err, errVMFilesWaiting) && inside != "" {
		err = errVMFileWaiting
	}
	if err != nil {
		return out, err
	}
	return pending.remove(ctx)
}

// vmFilesKept says why the files of a folder of nex/vms, named for the VM id, must stay, or nil.
// errVMFilesWaiting means nothing else keeps them. The caller holds restoreAdmissionMu, clusterVMMu
// and clusterPeerMu.
func vmFilesKept(s *Store, engine *vmhost.ManagedEngine, storage protocol.StorageRegistration, id, folder string, layout *vmhost.MigrationLayout, record *vmhost.SharedLVMManifest, recordErr error) error {
	shared := protocol.IsClusterSharedStorage(storage)
	peer, err := storageVolumesMaster(s, shared)
	master := err == nil
	if shared && !master {
		return errors.New("Delete VM files on shared storage from the cluster master.")
	}
	var vms clusterVMState
	held := map[string]bool{}
	if _, statErr := os.Stat(clusterVMFile(s)); master && (shared || !errors.Is(statErr, os.ErrNotExist)) {
		if vms, held, err = loadStorageVolumeOwners(s, peer.Membership); err != nil {
			return err
		}
	} else {
		// A member keeps only its own restores; every VM on its storage is in its journal.
		if held, err = unfinishedVMs(s, peer.Membership, vms); err != nil {
			return err
		}
	}
	if shared {
		if silent := unansweredMember(s, peer, vms); silent != "" {
			return errors.New("Host " + silent + " is not answering, so Nex cannot check whether a VM uses these files. Try again when it is back.")
		}
		if unknown := unreportedClones(s, peer, vms); unknown != "" {
			return errors.New("These files were not deleted: " + unknown)
		}
	}
	if id == "" {
		if errors.Is(recordErr, errVMFilesUnrecorded) {
			return recordErr
		}
		return nil
	}
	unsettled, err := engine.UnsettledCommands()
	if err != nil {
		return err
	}
	deleted, err := engine.VMDeleted(id)
	if err != nil {
		return err
	}
	vm, recorded := vms.VMs[id]
	if err := unfinishedImportRefusal(vm, peer.Membership); err != nil {
		return err
	}
	var uses []error
	if spec, err := engine.VMDefinition(id); err == nil {
		uses = append(uses, vmUsesFolder(spec, layout, !recorded || len(vm.Snapshots) != 0, storage.ID, folder))
	}
	if recorded && vm.HostID != s.State.HostID {
		// Another host's VM cannot use a disk only this host has.
		if shared || slices.ContainsFunc(vm.Spec.Disks, func(d protocol.VMDisk) bool { return d.StorageID == storage.ID }) {
			reported := vm.Layout
			if vm.LayoutBlocked != "" {
				reported = nil // It does not name the originals the VM keeps.
			}
			uses = append(uses, vmUsesFolder(vm.Spec, reported, len(vm.Snapshots) != 0, storage.ID, folder))
		}
	} else if recorded && len(uses) == 0 {
		uses = append(uses, vmUsesFolder(vm.Spec, nil, true, storage.ID, folder))
	}
	for _, inventory := range vms.Inventory {
		for _, spec := range inventory.VMs {
			if spec.ID == id && !recorded && len(uses) == 0 {
				uses = append(uses, vmUsesFolder(spec, nil, true, storage.ID, folder))
			}
		}
	}
	if slices.Contains(uses, errVMFilesInUse) {
		return errVMFilesInUse
	}
	arriving, err := transferWrites(s, folder)
	if err != nil {
		return err
	}
	if arriving || held[id] || vm.PendingUpdate != nil || vm.PendingRecovery != nil || vm.PendingMigration != nil || vm.PendingCrossSite != nil ||
		slices.ContainsFunc(unsettled, func(u vmhost.UnsettledCommand) bool {
			return managedCommandVMID(&u.Command) == id && (u.Status == "pending" || !deleted)
		}) {
		return errVMFilesUnfinished
	}
	if err := errors.Join(uses...); err != nil {
		return errVMFilesUnknown
	}
	if errors.Is(recordErr, errVMFilesUnrecorded) {
		return recordErr
	}
	if recordErr != nil {
		return errVMFilesUnlisted
	}
	unknown := !recorded && len(uses) == 0 && !deleted
	return recordKeepsVM(s, record, id, folder, unknown && !master)
}

// unfinishedImportRefusal refuses the files of a VM a recovery gave to a host and did not finish there.
// The import's fence blocks deleting the VM, and only recovering it again ends it: on that host, or
// on another once that host has left the cluster.
func unfinishedImportRefusal(vm clusterVMRecord, membership protocol.ClusterMembership) error {
	if !clusterStorageImportFenced(vm, "") || !strings.HasPrefix(vm.PendingMigration.OperationID, "storage-import-") {
		return nil
	}
	host := vm.HostID
	if member, ok := clusterMemberByID(membership, host); ok {
		host = clusterMemberName(member)
	}
	return errors.New("A recovery that did not finish gave this VM to host " + host + ". Recover the VM again, then delete it.")
}

// filesRecoveryRecord reads storage's recovery record. When the storage has lost it, the master still
// knows from its copy which VMs wait to be recovered there. Any other host does not: the master gives
// every such storage a record soon after it is attached, so none is errVMFilesUnrecorded, never proof
// that no VM waits.
func filesRecoveryRecord(ctx context.Context, s *Store, storage protocol.StorageRegistration) (*vmhost.SharedLVMManifest, error) {
	record, err := readClusterRecoveryRecord(ctx, s, storage)
	if err == nil && record == nil {
		if record, _ = clusterStorageManifestRuntimeFor(s).copy(clusterRecoveryKey(storage)); record == nil {
			return nil, errVMFilesUnrecorded
		}
	}
	return record, err
}

// refuseRunningVMFiles refuses the files of a folder while a guest, on any host, holds one open, or
// when Core cannot tell.
func refuseRunningVMFiles(ctx context.Context, dir string) error {
	var files []string
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && entry.Type().IsRegular() {
			files = append(files, path)
		}
		return cmp.Or(err, ctx.Err())
	})
	if err != nil {
		return errVMFilesUnchecked
	}
	probes := probeDiskLocks(ctx, files)
	if slices.ContainsFunc(probes, func(probe *diskLockProbe) bool { return probe.locked }) {
		return errVMFilesRunning
	}
	if i := slices.IndexFunc(probes, func(probe *diskLockProbe) bool { return probe.err != nil }); i >= 0 {
		return errors.New("Core could not check whether " + filepath.Base(probes[i].disk) + " is in use, so nothing was deleted. Check the storage, then try again.")
	}
	return nil
}

// discardWaitingVMFrom drops the VM id, waiting to be recovered, from the recovery record of storage.
// Only the master changes a record, so another host asks it to.
func discardWaitingVMFrom(ctx context.Context, s *Store, storage protocol.StorageRegistration, id string) error {
	membership, err := Membership(s)
	if err != nil {
		return err
	}
	if membership.MasterHostID == s.State.HostID {
		return discardWaitingVM(ctx, s, storage.ID, s.State.HostID, storage.Generation, id)
	}
	_, err = clusterRecoveryRecordCall(ctx, s, membership.MasterHostID, protocol.RecoveryRecordStep{Step: protocol.RecoveryVMDiscard, ClusterID: s.State.ClusterID, StorageID: storage.ID, Generation: storage.Generation, VMID: id})
	if err != nil && !errors.As(err, new(clusterRecoveryStepRefusal)) {
		return errors.New("The cluster master did not answer, so the VM was not deleted. Try again when it is back.")
	}
	return err
}

// noteWaitingVMs marks the folders of nex/vms among entries, a listing of it or one folder's
// inspection, that hold a VM waiting to be recovered. A record that cannot be read marks none; the
// delete refuses on it.
func noteWaitingVMs(ctx context.Context, s *Store, storage protocol.StorageRegistration, req protocol.StorageFilesRequest, entries []protocol.StorageFileEntry) {
	dir := req.Path
	if req.Action == "inspect" {
		dir = filepath.ToSlash(filepath.Dir(req.Path))
	}
	if req.Action != "list" && req.Action != "inspect" || !strings.EqualFold(dir, protocol.NexShareVMsDir) || !clusterRecoveryRecorded(storage) {
		return
	}
	record, err := filesRecoveryRecord(ctx, s, storage)
	if err != nil || record.ClusterID != s.State.ClusterID {
		return
	}
	for i, entry := range entries {
		id := storageFolderVMID(entry.Name)
		if entry.Type != "directory" || id == "" {
			continue
		}
		for _, vm := range record.VMs {
			if vm.Pending && strings.EqualFold(vm.Spec.ID, id) && recordedInFolder(vm, entry.Name) {
				entries[i].WaitingVM = &protocol.StorageFilesWaitingVM{VMID: vm.Spec.ID, Name: vm.Spec.Name}
			}
		}
	}
}

// noteDetachedFirmware names, on each detached disk among entries, the files deleting it also removes.
func noteDetachedFirmware(root string, req protocol.StorageFilesRequest, entries []protocol.StorageFileEntry) {
	dir := req.Path
	if req.Action == "inspect" {
		dir = filepath.ToSlash(filepath.Dir(req.Path))
	}
	if req.Action != "list" && req.Action != "inspect" || dir != protocol.NexShareDetachedDir {
		return
	}
	beside, err := os.ReadDir(filepath.Join(root, dir))
	if err != nil {
		return
	}
	names := make([]string, len(beside))
	for i, entry := range beside {
		names[i] = entry.Name()
	}
	for i := range entries {
		if entries[i].Type == "file" {
			entries[i].DeletesWith = vmhost.DetachedFirmware(entries[i].Name, names)
		}
	}
}

// recordKeepsVM refuses the files of a VM the storage's recovery record lists: one waiting to be
// recovered or in another cluster's record, whatever this cluster knows or deleted under that ID,
// or one of this cluster's that a member does not know (unknownHere) and its master may still have.
func recordKeepsVM(s *Store, record *vmhost.SharedLVMManifest, id, folder string, unknownHere bool) error {
	if record == nil {
		return nil
	}
	i := slices.IndexFunc(record.VMs, func(vm vmhost.SharedLVMManifestVM) bool { return strings.EqualFold(vm.Spec.ID, id) })
	switch {
	case i < 0:
		return nil
	case record.ClusterID != s.State.ClusterID:
		return errVMFilesForeign
	case record.VMs[i].Pending && !recordedInFolder(record.VMs[i], folder):
		return errors.New("A VM with this ID is waiting to be recovered from the folder " + record.VMs[i].Spec.Folder + ". Recover it, or delete that folder first.")
	case record.VMs[i].Pending:
		return errVMFilesWaiting
	case unknownHere:
		return errVMFilesInUse
	}
	return nil
}

// recordedInFolder reports whether a recorded VM keeps its files in folder, a folder of nex/vms. Only
// the exact name counts: a folder differing in case is another one, not the waiting VM's.
func recordedInFolder(vm vmhost.SharedLVMManifestVM, folder string) bool {
	files := slices.Concat([]string{vm.Layout.NVRAM, vm.Layout.TPM}, vm.Layout.Disks, slices.Concat(vm.Layout.DiskChains...))
	return vm.Spec.Folder == folder || slices.ContainsFunc(files, func(file string) bool { return strings.Contains(file, "/"+protocol.NexShareVMsDir+"/"+folder+"/") })
}

// transferWrites reports whether a disk transfer to this host, whose VM it does not know yet, is
// writing into a folder of nex/vms.
func transferWrites(s *Store, folder string) (bool, error) {
	transfers, err := os.ReadDir(diskTransferRoot(s))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, errTransfersUnread
	}
	for _, transfer := range transfers {
		if !transfer.IsDir() {
			continue
		}
		stored, err := loadDiskTransferReservation(s, transfer.Name())
		if errors.Is(err, errDiskTransferUnknown) {
			continue
		}
		if err != nil {
			return false, errTransfersUnread
		}
		paths := slices.Concat(stored.Reservation.Folders, stored.Reservation.Kept)
		for _, file := range stored.Reservation.Files {
			paths = append(paths, file.Target)
		}
		for _, owned := range stored.Owned {
			paths = append(paths, owned.Path)
		}
		if slices.ContainsFunc(paths, func(path string) bool { return inVMFolder(path, folder) }) {
			return true, nil
		}
	}
	return false, nil
}

// inVMFolder reports whether path is a folder of nex/vms or something in it, on any storage.
func inVMFolder(path, folder string) bool {
	_, inside, found := strings.Cut(path, "/"+protocol.NexShareVMsDir+"/")
	used, _, _ := strings.Cut(inside, "/")
	return found && strings.EqualFold(used, folder)
}

// storageFolderVMID is the ID a folder of nex/vms was named for, or "".
func storageFolderVMID(folder string) string {
	const idLength = len("00000000-0000-0000-0000-000000000000")
	if folder = strings.ToLower(folder); len(folder) > idLength && protocol.ValidAppID(folder[len(folder)-idLength:]) {
		return folder[len(folder)-idLength:]
	}
	return ""
}

// vmUsesFolder reports whether a VM has files in a folder of nex/vms on a storage: nil when it has
// none, errVMFilesInUse when it has, and errVMFilesUnknown without a layout of its current
// definition, which it lacks while it keeps originals. A VM keeps its files on the storage of its
// disks, except that a snapshot can hold some elsewhere under the same folder name.
func vmUsesFolder(spec protocol.VMCreateSpec, layout *vmhost.MigrationLayout, snapshots bool, storageID, folder string) error {
	onStorage := slices.ContainsFunc(spec.Disks, func(d protocol.VMDisk) bool { return d.StorageID == storageID })
	named := strings.EqualFold(spec.Folder, folder)
	if named && onStorage {
		return errVMFilesInUse
	}
	if layout == nil || !reflect.DeepEqual(layout.Spec, spec) {
		return errVMFilesUnknown
	}
	files := append([]string{layout.NVRAM, layout.TPM}, layout.Disks...)
	for _, chain := range layout.DiskChains {
		files = append(files, chain...)
	}
	for _, retained := range layout.Retained {
		files = append(files, retained.Path)
	}
	named = named || slices.ContainsFunc(files, func(file string) bool { return inVMFolder(file, folder) })
	switch {
	case !named:
		return nil
	case onStorage:
		return errVMFilesInUse
	case snapshots:
		return errVMFilesUnknown
	}
	return nil
}

func pathsOverlap(a, b string) bool {
	a, b = filepath.Clean(a), filepath.Clean(b)
	return a == b || a == string(os.PathSeparator) || b == string(os.PathSeparator) || strings.HasPrefix(a, b+string(os.PathSeparator)) || strings.HasPrefix(b, a+string(os.PathSeparator))
}

func canonicalStorageControl(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", errors.New("control path is not absolute")
	}
	path = filepath.Clean(path)
	current := path
	for {
		resolved, err := filepath.EvalSymlinks(current)
		if err == nil {
			suffix, err := filepath.Rel(current, path)
			if err != nil {
				return "", err
			}
			return filepath.Join(resolved, suffix), nil
		}
		if !errors.Is(err, os.ErrNotExist) || current == "/" {
			return "", err
		}
		current = filepath.Dir(current)
	}
}

// storageMountOverlap reports whether a's filesystem location overlaps b's, or that of any mount
// below b other than those at or below an except path. A bind names its source's device and root,
// so a bind of b, or of a filesystem separately mounted inside b, overlaps wherever it is mounted.
func storageMountOverlap(data []byte, a, b string, except ...string) (bool, error) {
	type mountEntry struct{ device, root, mount string }
	var entries []mountEntry
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	unescape := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 10 {
			return false, errors.New("malformed host mount table")
		}
		entry := mountEntry{device: fields[2], root: unescape.Replace(fields[3]), mount: unescape.Replace(fields[4])}
		if !filepath.IsAbs(entry.mount) {
			return false, errors.New("malformed host mount path")
		}
		entries = append(entries, entry)
	}
	if err := scanner.Err(); err != nil {
		return false, err
	}
	type location struct{ device, path string }
	find := func(path string) (location, error) {
		var best mountEntry
		for _, entry := range entries {
			if path != entry.mount && entry.mount != "/" && !strings.HasPrefix(path, entry.mount+"/") {
				continue
			}
			// Unrelated nsfs mounts have roots such as net:[12345], not paths.
			if !filepath.IsAbs(entry.root) {
				return location{}, errors.New("malformed host mount path")
			}
			if len(entry.mount) >= len(best.mount) {
				best = entry
			}
		}
		if best.mount == "" {
			return location{}, errors.New("path is absent from host mount table")
		}
		relative, err := filepath.Rel(best.mount, path)
		if err != nil {
			return location{}, err
		}
		return location{best.device, filepath.Join(best.root, relative)}, nil
	}
	left, err := find(a)
	if err != nil {
		return false, err
	}
	right, err := find(b)
	if err != nil {
		return false, err
	}
	covered := []location{right}
	for _, entry := range entries {
		// A namespace mount's root is not a path, so nothing can be a bind of it.
		excepted := slices.ContainsFunc(except, func(e string) bool { return entry.mount == e || strings.HasPrefix(entry.mount, e+"/") })
		if strings.HasPrefix(entry.mount, b+"/") && !excepted && filepath.IsAbs(entry.root) {
			covered = append(covered, location{entry.device, entry.root})
		}
	}
	return slices.ContainsFunc(covered, func(c location) bool {
		return c.device == left.device && pathsOverlap(left.path, c.path)
	}), nil
}

// protectedStoragePath reports whether a path has a component Nex writes as control state: a name
// that starts with ".nex-", or a temporary beside a disk or TPM container
// ("<name>.nex-revert-<id>.tmp", ".previous", "<name>.nex-restore-<id>"). A user name that merely
// contains ".nex-" is not protected.
func protectedStoragePath(path string) bool {
	for _, part := range strings.Split(strings.ToLower(path), "/") {
		if strings.HasPrefix(part, ".nex-") || strings.Contains(part, ".nex-revert-") || strings.Contains(part, ".nex-restore-") {
			return true
		}
	}
	return false
}

func openStoragePath(root int, path string, flags uint64) (int, error) {
	if path == "" {
		path = "."
	}
	return unix.Openat2(root, path, &unix.OpenHow{Flags: flags | unix.O_CLOEXEC | unix.O_NOFOLLOW, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
}

func storageFileIdentity(st *unix.Stat_t, storageID string, generation uint64, path string) string {
	return fmt.Sprintf("%x", sha256.Sum256(fmt.Appendf(nil, "%q:%d:%q:%d:%d:%d:%d:%d", storageID, generation, path, st.Dev, st.Ino, st.Mode, st.Ctim.Sec, st.Ctim.Nsec)))
}

// Directory timestamps can have coarse resolution on shared filesystems. Include
// the immediate names so a removed or added entry invalidates the inspection even
// when the filesystem reports the same timestamp.
func storageDirectoryIdentity(root int, path string, st *unix.Stat_t, storageID string, generation uint64) (string, error) {
	fd, err := openStoragePath(root, path, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(fd), "storage identity")
	defer f.Close()
	var opened unix.Stat_t
	if err := unix.Fstat(fd, &opened); err != nil {
		return "", err
	}
	if opened.Dev != st.Dev || opened.Ino != st.Ino || opened.Mode != st.Mode {
		return "", errors.New("directory changed during inspection")
	}
	names, err := f.Readdirnames(-1)
	if err != nil {
		return "", err
	}
	return storageDirectoryNamesIdentity(&opened, storageID, generation, path, names), nil
}

func storageDirectoryNamesIdentity(st *unix.Stat_t, storageID string, generation uint64, path string, names []string) string {
	sort.Strings(names)
	h := sha256.New()
	fmt.Fprint(h, storageFileIdentity(st, storageID, generation, path))
	for _, name := range names {
		fmt.Fprintf(h, "%q", name)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func storageFileEntry(name string, st *unix.Stat_t, storageID string, generation uint64, path string) protocol.StorageFileEntry {
	kind := "other"
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG:
		kind = "file"
	case unix.S_IFDIR:
		kind = "directory"
	}
	uid, gid := st.Uid, st.Gid
	return protocol.StorageFileEntry{Name: name, Type: kind, Size: st.Size, Modified: time.Unix(st.Mtim.Sec, st.Mtim.Nsec).UTC(), Identity: storageFileIdentity(st, storageID, generation, path),
		UID: &uid, GID: &gid}
}

func storageFilesAt(ctx context.Context, path string, req protocol.StorageFilesRequest, generation uint64) (protocol.StorageFilesResult, error) {
	var result protocol.StorageFilesResult
	if err := req.Valid(); err != nil {
		return result, err
	}
	if protectedStoragePath(req.Path) {
		return result, errors.New("Nex control paths are protected")
	}
	if req.Action == "delete" {
		pending, err := prepareStorageDelete(ctx, path, req, generation)
		if err != nil {
			return result, err
		}
		defer pending.close()
		return pending.remove(ctx)
	}
	root, err := openStorageRoot(path)
	if err != nil {
		return result, err
	}
	defer unix.Close(root)
	if req.Action == "mkdir" {
		// Nex's own nex folder is not the operator's to add to.
		if protocol.NexSharePath(req.Path) {
			return result, errors.New("folders Nex keeps for itself are protected")
		}
		parent, name := filepath.Split(req.Path)
		pfd, err := openStoragePath(root, strings.TrimSuffix(parent, "/"), unix.O_RDONLY|unix.O_DIRECTORY)
		if err != nil {
			return result, err
		}
		defer unix.Close(pfd)
		if err := unix.Mkdirat(pfd, name, 0755); errors.Is(err, unix.EEXIST) {
			return result, errors.New("a file or folder with that name already exists")
		} else if err != nil {
			return result, err
		}
		return protocol.StorageFilesResult{Status: "succeeded"}, nil
	}
	if req.Action == "list" {
		fd, err := openStoragePath(root, req.Path, unix.O_RDONLY|unix.O_DIRECTORY)
		if err != nil {
			return result, err
		}
		f := os.NewFile(uintptr(fd), "storage directory")
		defer f.Close()
		names, err := f.Readdirnames(-1)
		if err != nil {
			return result, err
		}
		result.Entries = make([]protocol.StorageFileEntry, 0, len(names))
		for _, name := range names {
			if protectedStoragePath(name) {
				continue
			}
			var st unix.Stat_t
			if err := unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				return result, err
			}
			entryPath := filepath.ToSlash(filepath.Join(req.Path, name))
			entry := storageFileEntry(name, &st, req.StorageID, generation, entryPath)
			if st.Mode&unix.S_IFMT == unix.S_IFDIR {
				entry.Identity, _ = storageDirectoryIdentity(root, entryPath, &st, req.StorageID, generation)
			}
			result.Entries = append(result.Entries, entry)
		}
		return result, nil
	}
	fd, st, identity, err := openStorageEntry(root, req, generation)
	if err != nil {
		return result, err
	}
	defer unix.Close(fd)
	entry := storageFileEntry(filepath.Base(req.Path), &st, req.StorageID, generation, req.Path)
	entry.Identity = identity
	result.Entries = []protocol.StorageFileEntry{entry}
	local, _ := localFileActivity(ctx, &st, fd, root, filepath.Join(path, req.Path))
	result.Activity = &protocol.StorageFilesActivity{Local: local, Remote: "unknown", Detail: "Local open-file observations are a snapshot, not a guarantee; remote use is unknown."}
	return result, nil
}

func openStorageRoot(path string) (int, error) {
	base, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	defer unix.Close(base)
	relativeRoot := strings.TrimPrefix(path, "/")
	if relativeRoot == "" {
		relativeRoot = "."
	}
	return unix.Openat2(base, relativeRoot, &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS})
}

// openStorageEntry opens the file or folder a request names and returns its identity.
func openStorageEntry(root int, req protocol.StorageFilesRequest, generation uint64) (int, unix.Stat_t, string, error) {
	var st unix.Stat_t
	fd, err := openStoragePath(root, req.Path, unix.O_PATH)
	if err != nil {
		return -1, st, "", err
	}
	identity := ""
	if err = unix.Fstat(fd, &st); err == nil {
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFLNK:
			err = errors.New("symbolic links cannot be inspected or deleted")
		case unix.S_IFDIR:
			identity, err = storageDirectoryIdentity(root, req.Path, &st, req.StorageID, generation)
		default:
			identity = storageFileIdentity(&st, req.StorageID, generation, req.Path)
		}
	}
	if err != nil {
		unix.Close(fd)
		return -1, st, "", err
	}
	return fd, st, identity, nil
}

// storageDelete is a delete whose target has been checked and that has not removed anything yet.
type storageDelete struct {
	req        protocol.StorageFilesRequest
	generation uint64
	root       int
	st         unix.Stat_t
}

func (d *storageDelete) close() { unix.Close(d.root) }

// prepareStorageDelete does the slow part of a delete: it reads the whole target, and refuses one
// that cannot be deleted or that a running VM has open. remove checks again what it removes.
func prepareStorageDelete(ctx context.Context, path string, req protocol.StorageFilesRequest, generation uint64) (_ *storageDelete, err error) {
	if err := req.Valid(); err != nil {
		return nil, err
	}
	if protectedStoragePath(req.Path) {
		return nil, errors.New("Nex control paths are protected")
	}
	root, err := openStorageRoot(path)
	if err != nil {
		return nil, err
	}
	d := &storageDelete{req: req, generation: generation, root: root}
	defer func() {
		if err != nil {
			d.close()
		}
	}()
	fd, st, identity, err := openStorageEntry(root, req, generation)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	d.st = st
	if req.Identity != identity {
		return nil, errors.New("entry changed since inspection")
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG:
		if st.Nlink != 1 {
			return nil, errors.New("hard-linked files cannot be deleted")
		}
	case unix.S_IFDIR:
		if err := preflightStorageTree(ctx, root, req.Path); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("only regular files and directories can be deleted")
	}
	if _, vm := localFileActivity(ctx, &st, fd, root, filepath.Join(path, req.Path)); vm {
		if strings.HasPrefix(strings.ToLower(req.Path), protocol.NexShareVMsDir+"/") {
			return nil, errVMFilesInUse
		}
		return nil, errors.New("A running VM is using these files. Shut it down, or eject the disc, then try again.")
	}
	return d, storageBudget(ctx)
}

// storageBudget stops file work whose request has run out of time or was cancelled.
func storageBudget(ctx context.Context) error {
	if ctx.Err() != nil {
		return errors.New("The storage took too long to answer. Refresh the folder and try again.")
	}
	return nil
}

func (d *storageDelete) remove(ctx context.Context) (protocol.StorageFilesResult, error) {
	var result protocol.StorageFilesResult
	if err := storageBudget(ctx); err != nil {
		return result, err
	}
	req, generation, st, kind := d.req, d.generation, d.st, d.st.Mode&unix.S_IFMT
	parent, name := filepath.Split(req.Path)
	pfd, err := openStoragePath(d.root, strings.TrimSuffix(parent, "/"), unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return result, err
	}
	defer unix.Close(pfd)
	if kind == unix.S_IFDIR {
		var before unix.Stat_t
		if err := unix.Fstatat(pfd, name, &before, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return result, err
		}
		currentIdentity, err := storageDirectoryIdentity(d.root, req.Path, &before, req.StorageID, generation)
		if err != nil {
			return result, err
		}
		if currentIdentity != req.Identity {
			return result, errors.New("directory changed since inspection")
		}
		if err := removeStorageTree(ctx, pfd, name, &st); err != nil {
			return protocol.StorageFilesResult{Status: "partial", Detail: err.Error()}, nil
		}
	}
	var current unix.Stat_t
	if err := unix.Fstatat(pfd, name, &current, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if kind == unix.S_IFDIR {
			return protocol.StorageFilesResult{Status: "partial", Detail: err.Error()}, nil
		}
		return result, err
	}
	if current.Dev != st.Dev || current.Ino != st.Ino || current.Mode != st.Mode || (kind == unix.S_IFREG && (current.Nlink != 1 || storageFileIdentity(&current, req.StorageID, generation, req.Path) != req.Identity)) {
		err := errors.New("entry changed during deletion")
		if kind == unix.S_IFDIR {
			return protocol.StorageFilesResult{Status: "partial", Detail: err.Error()}, nil
		}
		return result, err
	}
	flags := 0
	if kind == unix.S_IFDIR {
		flags = unix.AT_REMOVEDIR
	}
	if err := unix.Unlinkat(pfd, name, flags); err != nil {
		if kind == unix.S_IFDIR {
			return protocol.StorageFilesResult{Status: "partial", Detail: err.Error()}, nil
		}
		return result, err
	}
	return protocol.StorageFilesResult{Status: "succeeded"}, nil
}

func preflightStorageTree(ctx context.Context, root int, path string) error {
	fd, err := openStoragePath(root, path, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "storage tree")
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := storageBudget(ctx); err != nil {
			return err
		}
		if protectedStoragePath(name) {
			return errors.New("directory contains Nex control state")
		}
		child, err := openStoragePath(fd, name, unix.O_PATH)
		if err != nil {
			return err
		}
		var st unix.Stat_t
		err = unix.Fstat(child, &st)
		unix.Close(child)
		if err != nil {
			return err
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			if err := preflightStorageTree(ctx, fd, name); err != nil {
				return err
			}
		case unix.S_IFREG:
			if st.Nlink != 1 {
				return errors.New("directory contains hard-linked files")
			}
		default:
			return errors.New("directory contains a symbolic link or unsupported entry")
		}
	}
	return nil
}

func removeStorageTree(ctx context.Context, parent int, name string, expected *unix.Stat_t) error {
	fd, err := openStoragePath(parent, name, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "storage tree")
	defer f.Close()
	var opened unix.Stat_t
	if err := unix.Fstat(fd, &opened); err != nil {
		return err
	}
	if opened.Dev != expected.Dev || opened.Ino != expected.Ino || opened.Mode != expected.Mode {
		return errors.New("directory changed during deletion")
	}
	names, err := f.Readdirnames(-1)
	if err != nil {
		return err
	}
	for _, child := range names {
		if err := storageBudget(ctx); err != nil {
			return err
		}
		if protectedStoragePath(child) {
			return errors.New("directory contains Nex control state")
		}
		cfd, err := openStoragePath(fd, child, unix.O_PATH)
		if err != nil {
			return err
		}
		var before, current unix.Stat_t
		err = unix.Fstat(cfd, &before)
		unix.Close(cfd)
		if err != nil {
			return err
		}
		flags := 0
		switch before.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			if err := removeStorageTree(ctx, fd, child, &before); err != nil {
				return err
			}
			flags = unix.AT_REMOVEDIR
		case unix.S_IFREG:
			if before.Nlink != 1 {
				return errors.New("directory contains hard-linked files")
			}
		default:
			return errors.New("directory contains a symbolic link or unsupported entry")
		}
		if err := unix.Fstatat(fd, child, &current, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
		if before.Dev != current.Dev || before.Ino != current.Ino || before.Mode != current.Mode || (flags == 0 && current.Nlink != 1) {
			return errors.New("entry changed during deletion")
		}
		if err := unix.Unlinkat(fd, child, flags); err != nil {
			return err
		}
	}
	return nil
}

// statOpenFile is a test seam: a stat of a file whose server is gone never returns.
var statOpenFile = unix.Stat

// localFileActivity reports whether a process on this host has target at path, or a file in it, open,
// and whether one of them is a VM. A file on another storage is never read, only its name: a server
// that does not answer would block that read.
func localFileActivity(ctx context.Context, target *unix.Stat_t, ownFD, rootFD int, path string) (local string, vm bool) {
	type fileID struct{ dev, ino uint64 }
	ids := map[fileID]bool{{uint64(target.Dev), target.Ino}: true}
	incomplete, inUse := false, false
	if target.Mode&unix.S_IFMT == unix.S_IFDIR {
		var collect func(int) error
		collect = func(parent int) error {
			fd, err := openStoragePath(parent, "", unix.O_RDONLY|unix.O_DIRECTORY)
			if err != nil {
				return err
			}
			f := os.NewFile(uintptr(fd), "activity directory")
			defer f.Close()
			names, err := f.Readdirnames(-1)
			if err != nil {
				return err
			}
			for _, name := range names {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if protectedStoragePath(name) {
					incomplete = true
					continue
				}
				child, err := openStoragePath(fd, name, unix.O_PATH)
				if err != nil {
					incomplete = true
					continue
				}
				var st unix.Stat_t
				err = unix.Fstat(child, &st)
				if err != nil {
					incomplete = true
					unix.Close(child)
					continue
				}
				switch st.Mode & unix.S_IFMT {
				case unix.S_IFDIR:
					ids[fileID{uint64(st.Dev), st.Ino}] = true
					if err := collect(child); err != nil {
						incomplete = true
					}
				case unix.S_IFREG:
					ids[fileID{uint64(st.Dev), st.Ino}] = true
				default:
					incomplete = true
				}
				unix.Close(child)
			}
			return nil
		}
		if err := collect(ownFD); err != nil {
			incomplete = true
		}
	} else if target.Mode&unix.S_IFMT != unix.S_IFREG {
		return "unknown", false
	}
	processes, err := os.ReadDir("/proc")
	if err != nil {
		return "unknown", false
	}
	for _, process := range processes {
		if _, err := strconv.Atoi(process.Name()); err != nil {
			continue
		}
		dir := filepath.Join("/proc", process.Name(), "fd")
		fds, err := os.ReadDir(dir)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				incomplete = true
			}
			continue
		}
		sameDevice := deviceMounts(process.Name(), target.Dev)
		for _, fd := range fds {
			if process.Name() == strconv.Itoa(os.Getpid()) && (fd.Name() == strconv.Itoa(ownFD) || fd.Name() == strconv.Itoa(rootFD)) {
				continue
			}
			name, err := os.Readlink(filepath.Join(dir, fd.Name()))
			if err != nil || !filepath.IsAbs(name) || name != path && !strings.HasPrefix(name, path+"/") && !sameDevice(fd.Name()) {
				if err != nil && !errors.Is(err, os.ErrNotExist) {
					incomplete = true
				}
				continue
			}
			var observed unix.Stat_t
			if err := statOpenFile(filepath.Join(dir, fd.Name()), &observed); err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					incomplete = true
				}
				continue
			}
			if ids[fileID{uint64(observed.Dev), observed.Ino}] {
				inUse = true
				if name, err := os.ReadFile(filepath.Join("/proc", process.Name(), "comm")); err == nil && strings.HasPrefix(string(name), "qemu-system-") {
					return "in_use", true
				}
				break
			}
		}
	}
	switch {
	case inUse:
		return "in_use", false
	case incomplete:
		return "unknown", false
	}
	return "not_observed", false
}

// deviceMounts returns whether a descriptor of a process is on a mount of dev, from /proc alone: a
// container names a file by its own path to it, not the host's.
func deviceMounts(process string, dev uint64) func(fd string) bool {
	device := fmt.Sprintf("%d:%d", unix.Major(dev), unix.Minor(dev))
	var mounts []string
	return func(fd string) bool {
		info, err := os.ReadFile(filepath.Join("/proc", process, "fdinfo", fd))
		if err != nil {
			return false
		}
		if mounts == nil {
			data, _ := os.ReadFile(filepath.Join("/proc", process, "mountinfo"))
			mounts = []string{}
			for line := range strings.Lines(string(data)) {
				if fields := strings.Fields(line); len(fields) > 2 && fields[2] == device {
					mounts = append(mounts, fields[0])
				}
			}
		}
		for line := range strings.Lines(string(info)) {
			if id, found := strings.CutPrefix(line, "mnt_id:"); found {
				return slices.Contains(mounts, strings.TrimSpace(id))
			}
		}
		return false
	}
}
