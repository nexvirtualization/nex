// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestVMZeroDiskCreateUpdateAndDelete(t *testing.T) {
	env := newDetachedFileEnv(t, 0)
	spec := testDetachedVMSpec("11111111-1111-4111-8111-111111111111", "diskless-vm", "", []protocol.VMDisk{})
	spec.Boot.MediaBootOrder = 1
	ctx := context.Background()
	execute := func(cmd protocol.Command) {
		t.Helper()
		if got, err := env.engine.Execute(ctx, cmd, nil); err != nil || got.Status != "succeeded" {
			t.Fatalf("%s: %+v, %v", cmd.Kind, got, err)
		}
	}
	execute(protocol.Command{OperationID: "diskless-create", Kind: "vm-create", VM: &spec})
	edit := spec
	edit.Revision, edit.Memory.SizeMiB = 1, 2048
	execute(protocol.Command{OperationID: "diskless-update", Kind: "vm-update", VM: &edit})
	execute(protocol.Command{OperationID: "diskless-delete", Kind: "vm-delete",
		Delete: &protocol.VMDeleteRequest{VMID: spec.ID, ClusterID: spec.ClusterID, HostID: spec.HostID, DeleteDisks: true}})
	if fileExists(filepath.Join(env.domainDir, spec.ID+".xml")) {
		t.Fatal("diskless VM is still defined")
	}
}

// A VM keeps its UEFI variables and TPM state beside its first disk on any storage: losing its
// last disk moves them to the host, and a first disk moves them back into the VM's folder.
func TestVMZeroDiskFirmwareRoundTrip(t *testing.T) {
	t.Run("nfs", func(t *testing.T) { testVMZeroDiskFirmwareRoundTrip(t, false) })
	t.Run("local", func(t *testing.T) { testVMZeroDiskFirmwareRoundTrip(t, true) })
}

func testVMZeroDiskFirmwareRoundTrip(t *testing.T, local bool) {
	ctx := context.Background()
	env := newDetachedFileEnv(t, 100<<30)
	newFakeTPMHost(t)
	setForTest(t, &firmwareVariablesDir, t.TempDir())
	setForTest(t, &backupNVRAMOwner, func(context.Context) (int, int, error) {
		return os.Getuid(), os.Getgid(), nil
	})
	const vmID = "11111111-1111-4111-8111-111111111111"
	const diskID = "0123456789abcdef"
	repo := protocol.StorageRegistration{ID: env.repoID, ClusterID: "cluster-1", HostID: "host-1", Name: "Local", Path: env.repoRoot, Kind: protocol.StorageKindLocal}
	if !local {
		setForTest(t, &storageMountRoot, t.TempDir())
		repo = nfsTestStorage(filepath.Join(storageMountRoot, "nfs"))
		repo.ClusterID, repo.HostID = "cluster-1", "host-1"
		request := repo
		request.Path, request.Generation = "", 0
		if err := env.engine.save(managedJournal{
			Command:        protocol.Command{OperationID: "shared-repo", Kind: "storage-register", Storage: &request},
			Result:         protocol.Result{OperationID: "shared-repo", Status: "succeeded", ObservedAt: time.Now().UTC()},
			AppliedStorage: &repo,
		}); err != nil {
			t.Fatal(err)
		}
	}
	disk := protocol.VMDisk{StorageID: repo.ID, Name: "system", SizeGiB: 8, Bus: "virtio", Thin: true, BootOrder: 2}
	spec := testDetachedVMSpec(vmID, "shared-vm", repo.ID, []protocol.VMDisk{disk})
	spec.Boot.Firmware, spec.Boot.TPM, spec.Boot.MediaBootOrder = "uefi", protocol.TPM20, 1
	diskPath := filepath.Join(repo.Path, "nex/vms", spec.Folder, "disk-0.qcow2")
	writeFakeQcow2(t, diskPath, 8<<30, "")
	env.seedVM(t, spec, []string{diskPath}, []string{"vda"}, nil, "shut off")
	vmDirNVRAM := filepath.Join(filepath.Dir(diskPath), "nvram.fd")
	if err := os.WriteFile(vmDirNVRAM, []byte("UEFI variables"), 0600); err != nil {
		t.Fatal(err)
	}
	vmDirTPM := filepath.Join(filepath.Dir(diskPath), "tpm.img")
	tpmSource := t.TempDir()
	writeTPMState(t, tpmSource, "TPM state")
	if _, err := copyTPMContainer(ctx, tpmSource, vmDirTPM); err != nil {
		t.Fatal(err)
	}

	diskless := spec
	diskless.Disks, diskless.Revision = []protocol.VMDisk{}, 1
	for _, boot := range []protocol.VMBoot{
		{Firmware: "uefi", Machine: "q35", TPM: protocol.TPM20, MediaBootOrder: 1, SecureBoot: protocol.SecureBootOff},
		{Firmware: "bios", Machine: "q35", TPM: protocol.TPM20, MediaBootOrder: 1},
	} {
		combined := diskless
		combined.Boot = boot
		op := "change-firmware-" + boot.Firmware
		got, err := env.engine.Execute(ctx, protocol.Command{OperationID: op, Kind: "vm-update", VM: &combined}, nil)
		if err != nil || got.Status != "failed" || !strings.Contains(got.Error, "separately") {
			t.Fatalf("firmware setting change combined with a storage move was not refused: %+v, %v", got, err)
		}
	}
	detach := protocol.Command{OperationID: "detach-only", Kind: "vm-update", VM: &diskless,
		DiskDetach: &protocol.VMDiskDetachRequest{VMID: vmID, ClusterID: spec.ClusterID, HostID: spec.HostID, DiskName: disk.Name, DetachedID: diskID}}
	blockDefine := filepath.Join(env.domainDir, "block-define")
	if err := os.WriteFile(blockDefine, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := env.engine.Execute(ctx, detach, nil); err != nil || got.Status != "needs_attention" {
		t.Fatalf("detach did not reach interrupted redefine: %+v, %v", got, err)
	}
	if !fileExists(vmDirNVRAM) || !fileExists(vmDirTPM) {
		t.Fatal("interrupted redefine removed the source firmware")
	}
	if err := os.Remove(blockDefine); err != nil {
		t.Fatal(err)
	}
	engine := NewManaged(env.stateDir)
	ready := managedStorageReadyFn
	detachedPath := DetachedDiskFilePath(repo.Path, diskID)
	managedStorageReadyFn = func(ctx context.Context, s protocol.StorageRegistration, bytes uint64) (storageAccess, error) {
		if s.ID == repo.ID {
			return storageAccess{}, errors.New("repository identity unavailable")
		}
		return ready(ctx, s, bytes)
	}
	if got, err := engine.Execute(ctx, detach, nil); err != nil || got.Status != "needs_attention" || !fileExists(diskPath) {
		t.Fatalf("detach recovery proceeded without source storage: %+v, %v", got, err)
	}
	managedStorageReadyFn = func(ctx context.Context, s protocol.StorageRegistration, bytes uint64) (storageAccess, error) {
		if s.ID == repo.ID && fileExists(detachedPath) {
			return storageAccess{}, errors.New("repository identity unavailable")
		}
		return ready(ctx, s, bytes)
	}
	if got, err := engine.Execute(ctx, detach, nil); err != nil || got.Status != "needs_attention" || !fileExists(vmDirNVRAM) || !fileExists(vmDirTPM) {
		t.Fatalf("cleanup did not preserve the old state without repository access: %+v, %v", got, err)
	}
	journal, err := engine.readJournal("detach-only.json")
	if err != nil || journal.Stage != firmwareCleaningStage {
		t.Fatalf("cleanup intent not durable: %s, %v", journal.Stage, err)
	}
	managedStorageReadyFn = ready
	if got, err := engine.Execute(ctx, detach, nil); err != nil || got.Status != "succeeded" {
		t.Fatalf("restart did not finish detach: %+v, %v", got, err)
	}
	localNVRAM := firmwareVariablesPath(vmID)
	if b, err := os.ReadFile(localNVRAM); err != nil || string(b) != "UEFI variables" {
		t.Fatalf("local NVRAM = %q, %v", b, err)
	}
	if got := readTPMState(t, tpmStateDir(vmID)); got != "TPM state" {
		t.Fatalf("local TPM = %q", got)
	}
	if fileExists(vmDirNVRAM) || fileExists(vmDirTPM) {
		t.Fatal("confirmed detach did not clean up the VM folder's firmware")
	}

	info, err := os.Stat(detachedPath)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := DetachedFileIdentity(repo, diskID, info)
	if err != nil {
		t.Fatal(err)
	}
	spec.Revision = 2
	attach := protocol.Command{OperationID: "attach-first", Kind: "vm-update", VM: &spec,
		DiskAttach: &protocol.VMDiskAttachRequest{VMID: vmID, ClusterID: spec.ClusterID, HostID: spec.HostID,
			StorageID: repo.ID, DetachedID: diskID, SourceIdentity: identity, Name: disk.Name, Bus: disk.Bus, BootOrder: disk.BootOrder}}
	if got, err := engine.Execute(ctx, attach, nil); err != nil || got.Status != "succeeded" {
		t.Fatalf("first attach failed: %+v, %v", got, err)
	}
	if b, err := os.ReadFile(vmDirNVRAM); err != nil || string(b) != "UEFI variables" {
		t.Fatalf("VM folder NVRAM = %q, %v", b, err)
	}
	if err := withTPMTree(ctx, vmDirTPM, func(path string) error {
		if got := readTPMState(t, path); got != "TPM state" {
			return errors.New("VM folder TPM state changed")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if fileExists(localNVRAM) || fileExists(tpmStateDir(vmID)) || fileExists(detachedPath) {
		t.Fatal("confirmed attach left a duplicate state or disk")
	}

	// An ordinary edit allocates a fresh image. Recovery must use that image
	// if firmware staging fails after the allocation is durable.
	diskless.Revision = 3
	if got, err := engine.Execute(ctx, protocol.Command{OperationID: "remove-last", Kind: "vm-update", VM: &diskless}, nil); err != nil || got.Status != "succeeded" {
		t.Fatalf("ordinary update to zero disks failed: %+v, %v", got, err)
	}
	if err := os.WriteFile(vmDirNVRAM, []byte("different firmware"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VMHOST_TEST_DISK_BYTES", "8589934592")
	spec.Revision = 4
	add := protocol.Command{OperationID: "add-first", Kind: "vm-update", VM: &spec}
	if got, err := engine.Execute(ctx, add, nil); err != nil || got.Status != "needs_attention" {
		t.Fatalf("different firmware at destination did not block update: %+v, %v", got, err)
	}
	pending, err := engine.readJournal("add-first.json")
	if err != nil || pending.Stage != firmwareMovingStage || len(pending.Disks) != 1 || !fileExists(pending.Disks[0]) {
		t.Fatalf("new allocation not recorded before firmware staging: %s %v, %v", pending.Stage, pending.Disks, err)
	}
	allocated, err := os.Stat(pending.Disks[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(vmDirNVRAM); err != nil {
		t.Fatal(err)
	}
	if got, err := NewManaged(env.stateDir).Execute(ctx, add, nil); err != nil || got.Status != "succeeded" {
		t.Fatalf("ordinary first disk update did not recover: %+v, %v", got, err)
	}
	if same, err := os.Stat(pending.Disks[0]); err != nil || !os.SameFile(same, allocated) {
		t.Fatal("recovery replaced the already allocated disk")
	}
}
