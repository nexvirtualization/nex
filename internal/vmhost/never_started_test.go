// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const neverStartedVM = "11111111-1111-4111-8111-111111111111"

// newCreateEnv is a host that can create UEFI and TPM VMs on fake tools, with a second repository
// of kind.
func newCreateEnv(t *testing.T, kind string) (*detachedTestEnv, *fakeTPMHost, protocol.StorageRegistration) {
	t.Helper()
	env := newDetachedFileEnv(t, 100<<30)
	t.Setenv("VMHOST_TEST_DISK_BYTES", "1073741824")
	tpm := newFakeTPMHost(t)
	setForTest(t, &firmwareVariablesDir, t.TempDir())
	testFirmwareTemplates(t)
	other := protocol.StorageRegistration{ID: "repo-other", ClusterID: "cluster-1", HostID: "host-1", Name: "Other", Path: t.TempDir(), Kind: kind}
	registration := other
	if kind == protocol.StorageKindLocal {
		other.Identity.Local = testFilesystem("registered")
	}
	if kind != protocol.StorageKindLocal {
		setForTest(t, &storageMountRoot, t.TempDir())
		switch kind {
		case protocol.StorageKindNFS:
			other.Source.NFS = &protocol.NFSStorageSource{Server: "192.0.2.20", Export: "/srv/nfs"}
		case protocol.StorageKindZFS:
			other.Source.ZFS = &protocol.ZFSStorageSource{Pool: "tank", Dataset: "vms", MountPath: "/srv/vms"}
		}
		registration = other
		registration.Path = ""
		other.Path, other.Generation = filepath.Join(storageMountRoot, other.ID), 1
		if err := os.MkdirAll(filepath.Join(other.Path, protocol.NexShareVMsDir), 0711); err != nil {
			t.Fatal(err)
		}
	}
	if err := env.engine.save(managedJournal{Command: protocol.Command{OperationID: "other", Kind: "storage-register", Storage: &registration}, AppliedStorage: &other, Stage: "registered", Result: protocol.Result{OperationID: "other", Status: "succeeded", ObservedAt: time.Now().UTC()}}); err != nil {
		t.Fatal(err)
	}
	return env, tpm, other
}

func testFilesystem(id string) *protocol.LocalStorageIdentity {
	return &protocol.LocalStorageIdentity{FilesystemID: id, MountPoint: "/", MountRoot: "/", FilesystemUUID: id}
}

// mountTestFilesystem makes every local repository path lie on the filesystem id.
func mountTestFilesystem(t *testing.T, id string) {
	t.Helper()
	setForTest(t, &localFilesInspect, func(s protocol.StorageRegistration) (storageAccess, error) {
		return storageAccess{Path: s.Path, FilesystemID: id}, nil
	})
	setForTest(t, &localFilesMountInfo, func() ([]byte, error) { return []byte("10 1 8:1 / / rw - ext4 /dev/root rw\n"), nil })
	setForTest(t, &localFilesUUID, func(string) string { return id })
}

func createSpec(storageID, secureBoot, tpm string) protocol.VMCreateSpec {
	vm := testDetachedVMSpec(neverStartedVM, "example", storageID, []protocol.VMDisk{{StorageID: storageID, Name: "system", SizeGiB: 1, Bus: "virtio", Thin: true, BootOrder: 1, Cache: "none"}})
	vm.Revision = 0
	vm.Boot.Firmware, vm.Boot.SecureBoot, vm.Boot.TPM = "uefi", secureBoot, tpm
	return vm
}

func storageVMFolder(s string, vm protocol.VMCreateSpec) string {
	return filepath.Join(s, protocol.NexShareVMsDir, vm.Folder)
}

// libvirt writes a UEFI VM's variables only at its first start. Core writes them with the
// VM, so the first disk of a VM that was never started moves and its snapshot has them to restore.
func TestNeverStartedUEFIVMHasItsVariables(t *testing.T) {
	for secureBoot, template := range map[string]string{"on": "secure template", "off": "plain template"} {
		t.Run("secure boot "+secureBoot, func(t *testing.T) {
			ctx := context.Background()
			env, _, other := newCreateEnv(t, protocol.StorageKindLocal)
			vm := createSpec(env.repoID, secureBoot, "")
			if r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, nil); err != nil || r.Status != "succeeded" {
				t.Fatalf("create = %+v, %v", r, err)
			}
			nvram := filepath.Join(storageVMFolder(env.repoRoot, vm), "nvram.fd")
			if info, err := os.Stat(nvram); err != nil || info.Mode().Perm() != 0600 || readTestFile(t, nvram) != template {
				t.Fatalf("variables of a new VM: %v %v", info, err)
			}

			domain, err := dumpManagedDomain(ctx, vm.ID, false)
			if err != nil {
				t.Fatal(err)
			}
			artifacts, err := snapshotFirmwareSources(ctx, domain, vm.ID, storageVMFolder(env.repoRoot, vm), "point", "")
			if err != nil || len(artifacts) != 1 || (managedSnapshotRecord{Firmware: artifacts}).requireFirmwareSources() != nil {
				t.Fatalf("snapshot sources = %+v, %v", artifacts, err)
			}
			if _, err := copyManagedSnapshotFirmware(ctx, artifacts[0].SourcePath, artifacts[0].SnapshotPath); err != nil || readTestFile(t, artifacts[0].SnapshotPath) != template {
				t.Fatalf("a revert would not restore the variables: %v", err)
			}

			next := vm
			next.Revision++
			next.Disks = slices.Clone(vm.Disks)
			next.Disks[0].StorageID = other.ID
			move := protocol.Command{OperationID: "move", Kind: "vm-update", VM: &next, DiskDetach: &protocol.VMDiskDetachRequest{VMID: vm.ID, HostID: vm.HostID, ClusterID: vm.ClusterID, DiskName: "system", DetachedID: "0123456789abcdef", DestinationStorageID: other.ID, ExpectedRevision: &vm.Revision}}
			if r, err := env.engine.Execute(ctx, move, nil); err != nil || r.Status != "succeeded" {
				t.Fatalf("migration = %+v, %v", r, err)
			}
			if got := readTestFile(t, filepath.Join(storageVMFolder(other.Path, vm), "nvram.fd")); got != template {
				t.Fatalf("moved variables = %q", got)
			}
		})
	}
}

// A BIOS VM changed to UEFI gets fresh variables, never those an unfinished change left.
func TestBIOSToUEFIWritesVariables(t *testing.T) {
	ctx := context.Background()
	env, _, _ := newCreateEnv(t, protocol.StorageKindLocal)
	vm := createSpec(env.repoID, "", "")
	vm.Boot.Firmware = "bios"
	if r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, nil); err != nil || r.Status != "succeeded" {
		t.Fatalf("create = %+v, %v", r, err)
	}
	nvram := filepath.Join(storageVMFolder(env.repoRoot, vm), "nvram.fd")
	if fileExists(nvram) {
		t.Fatal("a BIOS VM has firmware variables")
	}
	if err := os.WriteFile(nvram, []byte("plain template"), 0600); err != nil {
		t.Fatal(err)
	}
	next := vm
	next.Revision++
	next.Boot.Firmware, next.Boot.SecureBoot = "uefi", "on"
	if r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "collision", Kind: "vm-update", VM: &next}, nil); err != nil || r.Status != "failed" || readTestFile(t, nvram) != "plain template" {
		t.Fatalf("existing variables were not protected = %+v, %v", r, err)
	}
	if err := os.Remove(nvram); err != nil {
		t.Fatal(err)
	}
	if r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "edit", Kind: "vm-update", VM: &next}, nil); err != nil || r.Status != "succeeded" {
		t.Fatalf("edit = %+v, %v", r, err)
	}
	if got := readTestFile(t, nvram); got != "secure template" {
		t.Fatalf("variables = %q", got)
	}
}

// A VM from before Core wrote the variables has none until it starts: the refusal says so and the
// destination keeps no empty folder.
func TestMissingVariablesRefusalIsPlain(t *testing.T) {
	ctx := context.Background()
	env, _, other := newCreateEnv(t, protocol.StorageKindLocal)
	vm := createSpec(env.repoID, "on", "")
	if r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, nil); err != nil || r.Status != "succeeded" {
		t.Fatalf("create = %+v, %v", r, err)
	}
	nvram := filepath.Join(storageVMFolder(env.repoRoot, vm), "nvram.fd")
	if err := os.Remove(nvram); err != nil {
		t.Fatal(err)
	}
	next := vm
	next.Revision++
	next.Disks = slices.Clone(vm.Disks)
	next.Disks[0].StorageID = other.ID
	move := protocol.Command{OperationID: "move", Kind: "vm-update", VM: &next, DiskDetach: &protocol.VMDiskDetachRequest{VMID: vm.ID, HostID: vm.HostID, ClusterID: vm.ClusterID, DiskName: "system", DetachedID: "0123456789abcdef", DestinationStorageID: other.ID, ExpectedRevision: &vm.Revision}}
	if r, err := env.engine.Execute(ctx, move, nil); err != nil || r.Status != "failed" || r.Error != errNoFirmwareVariables.Error() {
		t.Fatalf("migration = %+v, %v", r, err)
	}
	if fileExists(storageVMFolder(other.Path, vm)) {
		t.Fatal("the refused migration left an empty folder")
	}
	missing := managedSnapshotRecord{Firmware: []managedSnapshotFirmwareArtifact{{Kind: "nvram", SourcePath: nvram}}}
	if err := missing.requireFirmwareSources(); err != errNoFirmwareVariables {
		t.Fatalf("snapshot refusal = %v", err)
	}
}

// A creation that stops while allocating never defined the VM. It fails, takes its own files
// with it and frees the VM, at once and after a restart.
func TestUnappliedCreateSettlesAsFailed(t *testing.T) {
	ctx := context.Background()
	command := func(vm protocol.VMCreateSpec) protocol.Command {
		return protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}
	}
	gone := func(t *testing.T, env *detachedTestEnv, dir, reason string) {
		t.Helper()
		j, err := env.engine.readJournal("create.json")
		if err != nil || j.Result.Status != "failed" || j.Result.Error != reason {
			t.Fatalf("journal = %+v, %v; want failed %q", j.Result, err, reason)
		}
		if fileExists(dir) {
			entries, _ := os.ReadDir(dir)
			t.Fatalf("the failed creation left %s holding %v", dir, entries)
		}
		state, _ := env.engine.Applied(ctx)
		if ids, err := env.engine.NeverCreatedVMs(); err != nil || !slices.Equal(ids, []string{neverStartedVM}) || len(state.VMs) != 0 {
			t.Fatalf("never created %v, %v; VMs %+v", ids, err, state.VMs)
		}
	}
	unavailable := func(t *testing.T, id string) *bool {
		down, ready := new(bool), managedStorageReadyFn
		setForTest(t, &managedStorageReadyFn, func(ctx context.Context, s protocol.StorageRegistration, required uint64) (storageAccess, error) {
			if *down && s.ID == id {
				return storageAccess{}, errors.New("not mounted")
			}
			return ready(ctx, s, required)
		})
		return down
	}

	t.Run("TPM mount fails", func(t *testing.T) {
		env, tpm, _ := newCreateEnv(t, protocol.StorageKindLocal)
		tpm.mountErr = errors.New("mount: can't read superblock on /dev/loop0.")
		vm := createSpec(env.repoID, "on", protocol.TPM20)
		if r, err := env.engine.Execute(ctx, command(vm), nil); err != nil || r.Status != "failed" {
			t.Fatalf("create = %+v, %v", r, err)
		}
		gone(t, env, storageVMFolder(env.repoRoot, vm), errTPMStateUnreadable.Error())
		tpm.mountErr = nil
		again := command(vm)
		again.OperationID = "create-again"
		again.VM.ID = "22222222-2222-4222-8222-222222222222"
		again.VM.Folder = testVMFolder(*again.VM)
		if r, err := env.engine.Execute(ctx, again, nil); err != nil || r.Status != "succeeded" {
			t.Fatalf("the name is not free again: %+v, %v", r, err)
		}
	})

	t.Run("folder holds another VM's file", func(t *testing.T) {
		env, _, _ := newCreateEnv(t, protocol.StorageKindLocal)
		vm := createSpec(env.repoID, "on", "")
		foreign := filepath.Join(storageVMFolder(env.repoRoot, vm), "disk-0.qcow2")
		if err := os.MkdirAll(filepath.Dir(foreign), 0711); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(foreign, []byte("not ours"), 0600); err != nil {
			t.Fatal(err)
		}
		if r, err := env.engine.Execute(ctx, command(vm), nil); err != nil || r.Status != "failed" || readTestFile(t, foreign) != "not ours" {
			t.Fatalf("create = %+v, %v", r, err)
		}
	})

	t.Run("storage goes away", func(t *testing.T) {
		env, tpm, _ := newCreateEnv(t, protocol.StorageKindLocal)
		down := unavailable(t, env.repoID)
		tpm.mountErr = errors.New("mount: can't read superblock on /dev/loop0.")
		native := nativeRun
		setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if name == "mkfs.ext4" {
				*down = true
			}
			return native(ctx, name, args...)
		})
		vm := createSpec(env.repoID, "on", protocol.TPM20)
		cmd := command(vm)
		for range 2 {
			if r, err := env.engine.Execute(ctx, cmd, nil); err != nil || r.Status != "needs_attention" || r.Error != errTPMStateUnreadable.Error()+createFilesRemain {
				t.Fatalf("create = %+v, %v", r, err)
			}
		}
		if !fileExists(filepath.Join(storageVMFolder(env.repoRoot, vm), "disk-0.qcow2")) {
			t.Fatal("removed files on storage that is not there")
		}
		*down = false
		if r, err := env.engine.Execute(ctx, cmd, nil); err != nil || r.Status != "failed" {
			t.Fatalf("retry = %+v, %v", r, err)
		}
		gone(t, env, storageVMFolder(env.repoRoot, vm), errTPMStateUnreadable.Error())
	})

	// interrupt leaves what a Core restart during the allocation leaves.
	interrupt := func(t *testing.T, kind, stage string) (*detachedTestEnv, protocol.VMCreateSpec, string) {
		t.Helper()
		env, _, other := newCreateEnv(t, kind)
		vm := createSpec(other.ID, "on", protocol.TPM20)
		if r, err := env.engine.Execute(ctx, command(vm), nil); err != nil || r.Status != "succeeded" {
			t.Fatalf("create = %+v, %v", r, err)
		}
		j, err := env.engine.readJournal("create.json")
		if err != nil {
			t.Fatal(err)
		}
		dir := storageVMFolder(other.Path, vm)
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 3 {
			t.Fatalf("created %v, %v", entries, err)
		}
		j.Stage = stage
		j.Result.Status, j.Result.ObservedAt = "pending", time.Now().UTC().Add(-2*time.Minute)
		if err := env.engine.save(j); err != nil {
			t.Fatal(err)
		}
		return env, vm, dir
	}
	undefine := func(t *testing.T, env *detachedTestEnv) {
		t.Helper()
		for _, suffix := range []string{".xml", ".state"} {
			if err := os.Remove(filepath.Join(env.domainDir, neverStartedVM+suffix)); err != nil {
				t.Fatal(err)
			}
		}
	}
	owned := func(context.Context, protocol.VMCreateSpec) error { return nil }
	settle := map[string]func(*testing.T, *detachedTestEnv, protocol.VMCreateSpec){
		"promote": func(t *testing.T, env *detachedTestEnv, _ protocol.VMCreateSpec) { env.engine.Applied(ctx) },
		"resend": func(t *testing.T, env *detachedTestEnv, vm protocol.VMCreateSpec) {
			if _, err := env.engine.Execute(ctx, command(vm), nil); err != nil {
				t.Fatal(err)
			}
		},
		"remote": func(t *testing.T, env *detachedTestEnv, _ protocol.VMCreateSpec) {
			if err := env.engine.ReconcileRemoteVMCreateStopped(ctx, owned, nil); err != nil {
				t.Fatal(err)
			}
		},
	}
	// ZFS belongs to this host alone, so the pass that settles local storage settles it.
	settle["promote ZFS"] = settle["promote"]
	kindOf := func(name string) string {
		return cmp.Or(map[string]string{"remote": protocol.StorageKindNFS, "promote ZFS": protocol.StorageKindZFS}[name], protocol.StorageKindLocal)
	}
	for name, run := range settle {
		t.Run(name+" interrupted", func(t *testing.T) {
			env, vm, dir := interrupt(t, kindOf(name), "allocating")
			undefine(t, env)
			run(t, env, vm)
			gone(t, env, dir, errCreateInterruptedUnallocated)
		})
		t.Run(name+" keeps files it did not record", func(t *testing.T) {
			env, vm, dir := interrupt(t, kindOf(name), "allocating")
			undefine(t, env)
			j, err := env.engine.readJournal("create.json")
			if err != nil {
				t.Fatal(err)
			}
			j.CreatedFiles = j.CreatedFiles[:1]
			if err := env.engine.save(j); err != nil {
				t.Fatal(err)
			}
			run(t, env, vm)
			var left []string
			entries, err := os.ReadDir(dir)
			for _, entry := range entries {
				left = append(left, entry.Name())
			}
			if err != nil || !slices.Equal(left, []string{"nvram.fd", "tpm.img"}) {
				t.Fatalf("left %v, %v", left, err)
			}
		})
		t.Run(name+" VM is defined", func(t *testing.T) {
			env, vm, dir := interrupt(t, kindOf(name), "allocating")
			run(t, env, vm)
			j, err := env.engine.readJournal("create.json")
			if entries, dirErr := os.ReadDir(dir); err != nil || j.Result.Status != "needs_attention" || dirErr != nil || len(entries) != 3 {
				t.Fatalf("a defined VM was torn down: %+v %v %v %v", j.Result, err, entries, dirErr)
			}
		})
		t.Run(name+" define landed", func(t *testing.T) {
			env, vm, dir := interrupt(t, kindOf(name), "defining")
			env.engine.observe = func(context.Context, managedJournal, string) error { return nil }
			run(t, env, vm)
			j, err := env.engine.readJournal("create.json")
			if entries, dirErr := os.ReadDir(dir); err != nil || j.Result.Status != "succeeded" || j.Stage != "defined" || dirErr != nil || len(entries) != 3 {
				t.Fatalf("journal = %+v at %s, %v; files %v, %v", j.Result, j.Stage, err, entries, dirErr)
			}
		})
		t.Run(name+" define was reached", func(t *testing.T) {
			env, vm, dir := interrupt(t, kindOf(name), "defining")
			undefine(t, env)
			run(t, env, vm)
			if name != "resend" {
				gone(t, env, dir, errCreateInterruptedUnallocated)
				return
			}
			j, err := env.engine.readJournal("create.json")
			if entries, dirErr := os.ReadDir(dir); err != nil || j.Result.Status != "needs_attention" || dirErr != nil || len(entries) != 3 {
				t.Fatalf("an uncertain creation was torn down: %+v %v %v %v", j.Result, err, entries, dirErr)
			}
		})
	}
	t.Run("remote define was reached, owner not confirmed", func(t *testing.T) {
		env, _, dir := interrupt(t, protocol.StorageKindNFS, "defining")
		undefine(t, env)
		if err := env.engine.ReconcileRemoteVMCreateStopped(ctx, func(context.Context, protocol.VMCreateSpec) error { return errors.New("no answer") }, nil); err != nil {
			t.Fatal(err)
		}
		j, err := env.engine.readJournal("create.json")
		if entries, dirErr := os.ReadDir(dir); err != nil || j.Result.Status != "needs_attention" || j.Stage != "defining" || dirErr != nil || len(entries) != 3 {
			t.Fatalf("an unconfirmed creation was torn down: %+v %v %v %v", j.Result, err, entries, dirErr)
		}
	})
	for state, start := range map[string]string{"running": "started", "shut off": startInterrupted} {
		t.Run("remote interrupted at its start, VM "+state, func(t *testing.T) {
			env, _, dir := interrupt(t, protocol.StorageKindNFS, "starting")
			if err := os.WriteFile(filepath.Join(env.domainDir, neverStartedVM+".state"), []byte(state), 0600); err != nil {
				t.Fatal(err)
			}
			if err := env.engine.ReconcileRemoteVMCreateStopped(ctx, owned, nil); err != nil {
				t.Fatal(err)
			}
			j, err := env.engine.readJournal("create.json")
			if entries, dirErr := os.ReadDir(dir); err != nil || j.Result.Status != "succeeded" || j.Stage != "started" || j.Start != start || dirErr != nil || len(entries) != 3 {
				t.Fatalf("journal = %+v at %s, start %q, %v; files %v, %v", j.Result, j.Stage, j.Start, err, entries, dirErr)
			}
		})
	}
	t.Run("a restore drives its own definition", func(t *testing.T) {
		env, vm, dir := interrupt(t, protocol.StorageKindLocal, "defining")
		undefine(t, env)
		j, err := env.engine.readJournal("create.json")
		if err != nil {
			t.Fatal(err)
		}
		j.BackupRestore, j.CreatedFiles = true, nil
		if err := env.engine.save(j); err != nil {
			t.Fatal(err)
		}
		settle["promote"](t, env, vm)
		j, err = env.engine.readJournal("create.json")
		if entries, dirErr := os.ReadDir(dir); err != nil || j.Result.Status != "needs_attention" || j.Stage != "defining" || dirErr != nil || len(entries) != 3 {
			t.Fatalf("journal = %+v at %s, %v; files %v, %v", j.Result, j.Stage, err, entries, dirErr)
		}
	})
	t.Run("libvirt does not answer", func(t *testing.T) {
		env, vm, dir := interrupt(t, protocol.StorageKindZFS, "defining")
		undefine(t, env)
		fakeCommand(t, "virsh", "exit 1")
		settle["promote"](t, env, vm)
		j, err := env.engine.readJournal("create.json")
		if entries, dirErr := os.ReadDir(dir); err != nil || j.Result.Status != "needs_attention" || j.Stage != "defining" || dirErr != nil || len(entries) != 3 {
			t.Fatalf("journal = %+v at %s, %v; files %v, %v", j.Result, j.Stage, err, entries, dirErr)
		}
	})
	for _, stage := range []string{"allocating", "defining"} {
		t.Run("its storage stays until it settles from "+stage, func(t *testing.T) {
			env, vm, dir := interrupt(t, protocol.StorageKindZFS, stage)
			undefine(t, env)
			detach := func(operation string) (protocol.Result, error) {
				return env.engine.Execute(ctx, protocol.Command{OperationID: operation, Kind: "storage-detach", StorageLifecycle: &protocol.StorageLifecycleRequest{Action: "detach", RepositoryID: "repo-other", ClusterID: vm.ClusterID, HostID: vm.HostID, ExpectedGeneration: 1}}, nil)
			}
			const want = "VM example is still being created here. Wait for it to finish or fail, then detach."
			if err := env.engine.CheckStorageDetach(ctx, "repo-other"); err == nil || err.Error() != want {
				t.Fatalf("check = %v", err)
			}
			if r, err := detach("early"); err != nil || r.Status != "failed" || r.Error != want {
				t.Fatalf("detach = %+v, %v", r, err)
			}
			if err := env.engine.CheckStorageDetach(ctx, env.repoID); err != nil {
				t.Fatalf("another storage is held: %v", err)
			}
			settle["promote"](t, env, vm)
			gone(t, env, dir, errCreateInterruptedUnallocated)
			if err := env.engine.CheckStorageDetach(ctx, "repo-other"); err != nil {
				t.Fatalf("a failed creation holds its storage: %v", err)
			}
		})
	}
	t.Run("the storage's filesystem was not recorded", func(t *testing.T) {
		for _, folder := range []bool{true, false} {
			env, vm, dir := interrupt(t, protocol.StorageKindLocal, "allocating")
			undefine(t, env)
			registered, err := env.engine.readJournal("other.json")
			if err != nil {
				t.Fatal(err)
			}
			registered.AppliedStorage.Identity.Local = nil
			if err := env.engine.save(registered); err != nil {
				t.Fatal(err)
			}
			if !folder {
				if err := os.RemoveAll(dir); err != nil {
					t.Fatal(err)
				}
				settle["resend"](t, env, vm)
				settle["resend"](t, env, vm)
				if j, err := env.engine.readJournal("create.json"); err != nil || j.Result.Status != "needs_attention" || j.Result.Error != errCreateInterruptedUnallocated+createFilesUnknown {
					t.Fatalf("journal = %+v, %v", j.Result, err)
				}
				// What the message asks for lets it finish.
				if err := os.Mkdir(dir, 0711); err != nil {
					t.Fatal(err)
				}
			}
			settle["resend"](t, env, vm)
			gone(t, env, dir, errCreateInterruptedUnallocated)
		}
	})
	t.Run("shared storage waits for the owner check", func(t *testing.T) {
		env, _, dir := interrupt(t, protocol.StorageKindNFS, "allocating")
		undefine(t, env)
		env.engine.Applied(ctx)
		if err := env.engine.ReconcileRemoteVMCreateStopped(ctx, func(context.Context, protocol.VMCreateSpec) error { return errors.New("not the owner") }, nil); err != nil {
			t.Fatal(err)
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 3 {
			t.Fatalf("removed files another host may own: %v, %v", entries, err)
		}
		j, err := env.engine.readJournal("create.json")
		if want := errCreateInterruptedUnallocated + createFilesRemain; err != nil || j.Result.Status != "needs_attention" || j.Result.Error != want {
			t.Fatalf("journal = %+v, %v; want needs_attention %q", j.Result, err, want)
		}
	})
	t.Run("TPM mount fails on shared storage", func(t *testing.T) {
		env, tpm, other := newCreateEnv(t, protocol.StorageKindNFS)
		tpm.mountErr = errors.New("mount: can't read superblock on /dev/loop0.")
		vm := createSpec(other.ID, "on", protocol.TPM20)
		if r, err := env.engine.Execute(ctx, command(vm), nil); err != nil || r.Status != "failed" {
			t.Fatalf("create = %+v, %v", r, err)
		}
		gone(t, env, storageVMFolder(other.Path, vm), errTPMStateUnreadable.Error())
	})
	t.Run("another filesystem is mounted", func(t *testing.T) {
		env, vm, dir := interrupt(t, protocol.StorageKindLocal, "allocating")
		undefine(t, env)
		mountTestFilesystem(t, "another")
		settle["promote"](t, env, vm)
		j, err := env.engine.readJournal("create.json")
		if entries, dirErr := os.ReadDir(dir); err != nil || j.Result.Status != "needs_attention" || len(j.CreatedFiles) != 3 || dirErr != nil || len(entries) != 3 {
			t.Fatalf("settled on another filesystem: %+v %v %v %v", j.Result, err, entries, dirErr)
		}
	})
	t.Run("the filesystem goes away during the removal", func(t *testing.T) {
		env, vm, _ := interrupt(t, protocol.StorageKindLocal, "allocating")
		undefine(t, env)
		looks, inspect := 0, localFilesInspect
		setForTest(t, &localFilesInspect, func(s protocol.StorageRegistration) (storageAccess, error) {
			access, err := inspect(s)
			if looks++; looks > 1 {
				mountTestFilesystem(t, "another")
			}
			return access, err
		})
		settle["promote"](t, env, vm)
		if j, err := env.engine.readJournal("create.json"); err != nil || j.Result.Status != "needs_attention" || len(j.CreatedFiles) != 3 {
			t.Fatalf("settled on another filesystem: %+v %v", j.Result, err)
		}
	})
	t.Run("storage is no longer registered", func(t *testing.T) {
		env, _, dir := interrupt(t, protocol.StorageKindNFS, "allocating")
		undefine(t, env)
		if err := os.Remove(filepath.Join(env.stateDir, "other.json")); err != nil {
			t.Fatal(err)
		}
		env.engine.Applied(ctx)
		if j, err := env.engine.readJournal("create.json"); err != nil || j.Result.Status != "pending" {
			t.Fatalf("settled without the owner check: %+v, %v", j.Result, err)
		}
		if err := env.engine.ReconcileRemoteVMCreateStopped(ctx, owned, nil); err != nil {
			t.Fatal(err)
		}
		j, err := env.engine.readJournal("create.json")
		if entries, dirErr := os.ReadDir(dir); err != nil || j.Result.Status != "needs_attention" || j.Result.Error != errCreateInterruptedUnallocated+createFilesRemain || dirErr != nil || len(entries) != 3 {
			t.Fatalf("journal = %+v, %v; files %v, %v", j.Result, err, entries, dirErr)
		}
	})
	t.Run("the clock went back", func(t *testing.T) {
		env, vm, dir := interrupt(t, protocol.StorageKindLocal, "allocating")
		undefine(t, env)
		j, err := env.engine.readJournal("create.json")
		if err != nil {
			t.Fatal(err)
		}
		j.Result.ObservedAt = time.Now().UTC().Add(time.Hour)
		if err := env.engine.save(j); err != nil {
			t.Fatal(err)
		}
		managed, _ := env.engine.JournalInventory(ctx)
		if !slices.ContainsFunc(managed.Outcomes, func(o protocol.ManagedOutcome) bool {
			return o.OperationID == "create" && o.Status == "needs_attention"
		}) {
			t.Fatalf("the stopped creation is hidden: %+v", managed.Outcomes)
		}
		settle["promote"](t, env, vm)
		gone(t, env, dir, errCreateInterruptedUnallocated)
	})
}

// A VM whose creation never finished can always be deleted: with its files while their storage is
// there, and without them when it is not.
func TestDeleteOfAVMThatWasNeverFullyCreated(t *testing.T) {
	ctx := context.Background()
	stuck := func(t *testing.T, stage string, defined bool) (*detachedTestEnv, protocol.VMCreateSpec, string) {
		t.Helper()
		env, _, other := newCreateEnv(t, protocol.StorageKindNFS)
		vm := createSpec(other.ID, "on", protocol.TPM20)
		if r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, nil); err != nil || r.Status != "succeeded" {
			t.Fatalf("create = %+v, %v", r, err)
		}
		j, err := env.engine.readJournal("create.json")
		if err != nil {
			t.Fatal(err)
		}
		j.Stage, j.Result.Status, j.Result.Error = stage, "needs_attention", "interrupted"
		if err := env.engine.save(j); err != nil {
			t.Fatal(err)
		}
		if !defined {
			for _, suffix := range []string{".xml", ".state"} {
				if err := os.Remove(filepath.Join(env.domainDir, vm.ID+suffix)); err != nil {
					t.Fatal(err)
				}
			}
		}
		return env, vm, storageVMFolder(other.Path, vm)
	}
	remove := func(t *testing.T, env *detachedTestEnv, vm protocol.VMCreateSpec, operation string, disks bool) protocol.Result {
		t.Helper()
		r, err := env.engine.Execute(ctx, protocol.Command{OperationID: operation, Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, DeleteDisks: disks}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	deleted := func(t *testing.T, env *detachedTestEnv, r protocol.Result) {
		t.Helper()
		j, err := env.engine.readJournal("create.json")
		state, _ := env.engine.Applied(ctx)
		if r.Status != "succeeded" || err != nil || j.Result.Status != "failed" || len(state.DeletedVMs) != 1 || fileExists(filepath.Join(env.domainDir, neverStartedVM+".xml")) {
			t.Fatalf("delete = %+v; create = %+v, %v; deleted %+v", r, j.Result, err, state.DeletedVMs)
		}
	}
	for _, tc := range []struct {
		stage   string
		defined bool
	}{{"allocating", false}, {"defining", false}, {"defining", true}, {"defined", true}} {
		for _, disks := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, defined %v, delete disks %v", tc.stage, tc.defined, disks), func(t *testing.T) {
				env, vm, dir := stuck(t, tc.stage, tc.defined)
				deleted(t, env, remove(t, env, vm, "delete", disks))
				if fileExists(filepath.Join(dir, "disk-0.qcow2")) == disks {
					t.Fatalf("disk kept = %v", !disks)
				}
			})
		}
	}
	t.Run("still waiting for the cluster master", func(t *testing.T) {
		env, vm, _ := stuck(t, "allocating", false)
		if err := env.engine.save(managedJournal{Command: protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm, NormalizeNICs: true}, Stage: "normalizing", Result: protocol.Result{OperationID: "create", Status: "pending"}}); err != nil {
			t.Fatal(err)
		}
		deleted(t, env, remove(t, env, vm, "delete", true))
	})
	t.Run("interrupted after it settled the creation", func(t *testing.T) {
		env, vm, dir := stuck(t, "allocating", false)
		deleted(t, env, remove(t, env, vm, "delete", false))
		j, err := env.engine.readJournal("delete.json")
		if err != nil {
			t.Fatal(err)
		}
		// The delete is saved with its files before the creation settles, and is then sent again.
		j.Result.Status = "pending"
		if err := env.engine.save(j); err != nil {
			t.Fatal(err)
		}
		deleted(t, env, remove(t, env, vm, "delete", false))
		if j, err = env.engine.readJournal("delete.json"); err != nil || !slices.Contains(j.Retained, filepath.Join(dir, "disk-0.qcow2")) {
			t.Fatalf("kept files = %v, %v", j.Retained, err)
		}
	})
	t.Run("storage is gone", func(t *testing.T) {
		env, vm, dir := stuck(t, "allocating", false)
		if err := os.Remove(filepath.Join(env.stateDir, "other.json")); err != nil {
			t.Fatal(err)
		}
		if r := remove(t, env, vm, "wipe", true); r.Status != "failed" || !strings.Contains(r.Error, "without deleting its disks") {
			t.Fatalf("delete = %+v", r)
		}
		deleted(t, env, remove(t, env, vm, "keep", false))
		if !fileExists(filepath.Join(dir, "disk-0.qcow2")) {
			t.Fatal("removed files that were to be kept")
		}
	})
	t.Run("the VM runs", func(t *testing.T) {
		env, vm, _ := stuck(t, "starting", true)
		if err := os.WriteFile(filepath.Join(env.domainDir, vm.ID+".state"), []byte("running"), 0600); err != nil {
			t.Fatal(err)
		}
		if r := remove(t, env, vm, "delete", true); r.Status != "failed" || !strings.Contains(r.Error, "stop the VM") {
			t.Fatalf("delete = %+v", r)
		}
	})
	t.Run("libvirt does not answer", func(t *testing.T) {
		env, vm, dir := stuck(t, "allocating", false)
		fakeCommand(t, "virsh", "exit 1")
		if r := remove(t, env, vm, "delete", true); r.Status != "failed" || !fileExists(filepath.Join(dir, "disk-0.qcow2")) {
			t.Fatalf("delete = %+v", r)
		}
	})
	t.Run("no record of the creation", func(t *testing.T) {
		env, vm, _ := stuck(t, "allocating", false)
		if err := os.Remove(filepath.Join(env.stateDir, "create.json")); err != nil {
			t.Fatal(err)
		}
		if r := remove(t, env, vm, "delete", true); r.Status != "succeeded" {
			t.Fatalf("delete = %+v", r)
		}
	})
	t.Run("an unfinished restore", func(t *testing.T) {
		env, vm, _ := stuck(t, "defining", false)
		j, err := env.engine.readJournal("create.json")
		if err != nil {
			t.Fatal(err)
		}
		j.BackupRestore = true
		if err := env.engine.save(j); err != nil {
			t.Fatal(err)
		}
		if r := remove(t, env, vm, "delete", true); r.Status != "failed" {
			t.Fatalf("delete = %+v", r)
		}
	})
}

// On shared LVM the recorded volumes go, a TPM container still being built included, and an
// unrecorded volume stays.
func TestUnappliedCreateRemovesItsVolumes(t *testing.T) {
	vm := managedTestVM()
	vm.Disks = []protocol.VMDisk{{StorageID: "lvm", Name: "system", SizeGiB: 1, Bus: "virtio"}}
	js := lvmTestJournals(lvmTestStorage())
	stubStorageReady(t, storageAccess{Path: "/dev/" + lvmTestVG})
	fakeCommand(t, "virsh", "exit 0")
	f := newFakeTPMHost(t)
	disk, tpm := lvmDiskName(vm.ID, 0), lvmVolumeName(vm.ID, "tpm")
	for _, name := range []string{disk, lvmNVRAMName(vm.ID), tpm + "-partial", lvmVolumeName(vm.ID, "other")} {
		f.volumes[name] = true
	}
	j := managedJournal{Command: protocol.Command{Kind: "vm-create", VM: &vm}, Stage: "allocating", Result: protocol.Result{Status: "needs_attention", Error: "reason"}}
	for _, name := range []string{disk, lvmNVRAMName(vm.ID), tpm} {
		j.CreatedFiles = append(j.CreatedFiles, lvmVolumePath(lvmTestVG, name))
	}
	settleUnappliedCreate(context.Background(), js, &j)
	if j.Result.Status != "failed" || j.Result.Error != "reason" || j.Stage != "validating" {
		t.Fatalf("settled as %+v at %s", j.Result, j.Stage)
	}
	if len(f.volumes) != 1 || !f.volumes[lvmVolumeName(vm.ID, "other")] {
		t.Fatalf("volumes left: %v", f.volumes)
	}
}

// Disks kept from a deleted VM hold their storage until the operator deletes them, and the
// refusal says which; a delete leaves no empty VM folder anywhere.
func TestKeptDisksHoldStorageUntilDeleted(t *testing.T) {
	ctx := context.Background()
	env, _, other := newCreateEnv(t, protocol.StorageKindLocal)
	vm := createSpec(env.repoID, "on", "")
	if r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, nil); err != nil || r.Status != "succeeded" {
		t.Fatalf("create = %+v, %v", r, err)
	}
	next := vm
	next.Revision++
	next.Disks = slices.Clone(vm.Disks)
	next.Disks[0].StorageID = other.ID
	move := protocol.Command{OperationID: "move", Kind: "vm-update", VM: &next, DiskDetach: &protocol.VMDiskDetachRequest{VMID: vm.ID, HostID: vm.HostID, ClusterID: vm.ClusterID, DiskName: "system", DetachedID: "0123456789abcdef", DestinationStorageID: other.ID, ExpectedRevision: &vm.Revision}}
	if r, err := env.engine.Execute(ctx, move, nil); err != nil || r.Status != "succeeded" {
		t.Fatalf("migration = %+v, %v", r, err)
	}
	// The fake libvirt does not remove the variables an undefine --nvram removes.
	dir := storageVMFolder(other.Path, vm)
	if err := os.Remove(filepath.Join(dir, "nvram.fd")); err != nil {
		t.Fatal(err)
	}
	if r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "delete", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID}}, nil); err != nil || r.Status != "succeeded" {
		t.Fatalf("delete = %+v, %v", r, err)
	}
	if fileExists(storageVMFolder(env.repoRoot, vm)) {
		t.Fatal("the delete left an empty folder on the disk's first storage")
	}
	if !fileExists(DetachedDiskFilePath(env.repoRoot, "0123456789abcdef")) {
		t.Fatal("the delete removed a detached original")
	}
	err := env.engine.CheckStorageDetach(ctx, other.ID)
	if err == nil || !strings.Contains(err.Error(), "disks kept from deleted VM example ("+vm.Folder+"/disk-0.qcow2); delete them in the storage's Files first") {
		t.Fatalf("refusal = %v", err)
	}
	if err := os.Remove(filepath.Join(dir, "disk-0.qcow2")); err != nil {
		t.Fatal(err)
	}
	ready := managedStorageReadyFn
	setForTest(t, &managedStorageReadyFn, func(context.Context, protocol.StorageRegistration, uint64) (storageAccess, error) {
		return storageAccess{}, errors.New("not mounted")
	})
	if deps, err := env.engine.StorageDependencies(other.ID); err != nil || len(deps) != 1 {
		t.Fatalf("storage that is not there proved the disk gone: %v, %v", deps, err)
	}
	managedStorageReadyFn = ready
	mountTestFilesystem(t, "another")
	if deps, err := env.engine.StorageDependencies(other.ID); err != nil || len(deps) != 1 {
		t.Fatalf("another filesystem proved the disk gone: %v, %v", deps, err)
	}
	mountTestFilesystem(t, "registered")
	if err := env.engine.CheckStorageDetach(ctx, other.ID); err != nil {
		t.Fatalf("a deleted disk still holds its storage: %v", err)
	}
}

// A migration names the disk and what to do, never a host file or a tool's output.
func TestDiskMigrationRefusalsArePlain(t *testing.T) {
	native := errors.New("open /srv/repo/disk-1.qcow2: permission denied")
	for _, tc := range []struct {
		got  error
		want string
	}{
		{migrationCopyError(neverStartedVM, "disk data", errMigrationSourceChanged), "disk data could not be copied: it changed during the copy; keep the VM off, then try again"},
		{migrationCopyError(neverStartedVM, "disk data", errors.Join(errMigrationCopyDiffers, native)), "disk data could not be copied: the copy does not match the original; check the destination storage, then try again"},
		{migrationCopyError(neverStartedVM, "disk data", native), "disk data could not be copied: check that both storages are healthy and the destination has space, then try again"},
		{diskSnapshotsRefusal(&protocol.VMDiskDetachRequest{DestinationStorageID: "other"}), "this VM's disks have snapshots; delete them before migrating a disk"},
	} {
		if tc.got.Error() != tc.want {
			t.Errorf("got %q, want %q", tc.got, tc.want)
		}
	}
}

// The agent's sandbox cannot write libvirt's own NVRAM folder, so Core leaves a diskless VM's
// variables to libvirt.
func TestDisklessUEFIVMLeavesItsVariablesToLibvirt(t *testing.T) {
	ctx := context.Background()
	env, _, _ := newCreateEnv(t, protocol.StorageKindLocal)
	for _, firmware := range []string{"uefi", "bios"} {
		vm := createSpec(env.repoID, "", "")
		vm.Disks, vm.Boot.Firmware, vm.Boot.MediaBootOrder = []protocol.VMDisk{}, firmware, 1
		if firmware == "bios" {
			vm.ID, vm.Name = "22222222-2222-4222-8222-222222222222", "other"
			vm.Folder = testVMFolder(vm)
		}
		if r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "create-" + firmware, Kind: "vm-create", VM: &vm}, nil); err != nil || r.Status != "succeeded" {
			t.Fatalf("create %s = %+v, %v", firmware, r, err)
		}
		if firmware == "bios" {
			next := vm
			next.Revision++
			next.Boot.Firmware = "uefi"
			if r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "to-uefi", Kind: "vm-update", VM: &next}, nil); err != nil || r.Status != "succeeded" {
				t.Fatalf("update = %+v, %v", r, err)
			}
		}
		if fileExists(firmwareVariablesPath(vm.ID)) {
			t.Fatalf("Core wrote the %s VM's variables in libvirt's folder", firmware)
		}
	}
}

// Stopping Core during a create is no storage failure: the task says it was interrupted.
func TestCreateStoppedWithCoreSettlesAsInterrupted(t *testing.T) {
	env, _, _ := newCreateEnv(t, protocol.StorageKindLocal)
	vm := createSpec(env.repoID, "on", "")
	creating := filepath.Join(t.TempDir(), "creating")
	fakeCommand(t, "qemu-img", `touch '`+creating+`'; exec sleep 30`)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go func() {
		for !fileExists(creating) && ctx.Err() == nil {
			time.Sleep(5 * time.Millisecond)
		}
		stop()
	}()
	r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, nil)
	if err != nil || r.Status != "failed" || r.Error != errCreateInterruptedUnallocated {
		t.Fatalf("create = %+v, %v", r, err)
	}
	if fileExists(storageVMFolder(env.repoRoot, vm)) {
		t.Fatal("the stopped create left its folder")
	}
}

// However many VMs left disks on a storage, a check looks at it once: it may hold the operations lock.
func TestKeptDisksAreLookedUpOnce(t *testing.T) {
	storage := lvmTestStorage()
	js := lvmTestJournals(storage)
	fakeLVM(t, map[string]bool{})
	for _, id := range []string{neverStartedVM, "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333"} {
		js = append(js, managedJournal{Command: protocol.Command{OperationID: "delete-" + id, Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: id}},
			Retained: []string{lvmVolumePath(lvmTestVG, lvmDiskName(id, 0))}, Result: protocol.Result{Status: "succeeded"}})
	}
	looks, there := 0, false
	setForTest(t, &managedStorageReadyFn, func(context.Context, protocol.StorageRegistration, uint64) (storageAccess, error) {
		looks++
		if !there {
			return storageAccess{}, errors.New("not there")
		}
		return storageAccess{Path: storage.Path}, nil
	})
	deps := storageDependencies(js, storage.ID)
	if len(deps) != 3 || looks != 1 {
		t.Fatalf("%d looks, dependencies %v", looks, deps)
	}
	if want := "disks kept from a deleted VM (" + lvmDiskName(neverStartedVM, 0) + "); delete them in the storage's Volumes first"; !slices.Contains(deps, want) {
		t.Fatalf("dependencies %q lack %q", deps, want)
	}
	there, looks = true, 0
	if deps := storageDependencies(js, storage.ID); len(deps) != 0 || looks != 2 {
		t.Fatalf("%d looks, dependencies %v", looks, deps)
	}
}

// A stop goes ahead of an interrupted edit, so the edit must still settle to its true result from
// the stopped VM: done when its settings are the VM's, otherwise not applied. One that never changed
// a running VM settles without a stop.
func TestInterruptedEditSettlesAfterItsVMWasStopped(t *testing.T) {
	ctx := context.Background()
	memory := func(vm *protocol.VMCreateSpec) { vm.Memory.SizeMiB *= 2 }
	grow := func(vm *protocol.VMCreateSpec) { memory(vm); vm.Disks[0].SizeGiB = 2 }
	cache := func(vm *protocol.VMCreateSpec) { vm.Disks[0].Cache = "writeback" }
	features := func(vm *protocol.VMCreateSpec) { vm.CPU.Features = nil }
	for _, tc := range []struct {
		change, stage, state string
		edit                 func(*protocol.VMCreateSpec)
		applied, grown       bool
		want                 string
	}{
		{"memory", "attaching", "shut off", memory, true, false, "succeeded"},
		{"memory", "defining", "shut off", memory, true, false, "succeeded"},
		{"memory", "attaching", "shut off", memory, false, false, "failed"},
		{"memory", "defining", "shut off", memory, false, false, "failed"},
		{"memory", "allocating", "shut off", memory, false, false, "failed"},
		{"memory", "attaching", "running", memory, false, false, "failed"},
		// Disks grow before the definition changes: a disk that grew is a change to the VM.
		{"memory and disk", "allocating", "shut off", grow, false, true, "needs_attention"},
		{"memory and disk", "attaching", "shut off", grow, false, true, "needs_attention"},
		{"memory and disk", "allocating", "shut off", grow, false, false, "failed"},
		{"memory and disk", "defining", "shut off", grow, true, true, "succeeded"},
		{"cache", "allocating", "shut off", cache, false, false, "failed"},
		{"cache", "defining", "shut off", cache, true, false, "succeeded"},
		{"CPU features", "allocating", "shut off", features, false, false, "failed"},
		{"CPU features", "defining", "shut off", features, true, false, "succeeded"},
	} {
		t.Run(fmt.Sprintf("%s, %s, %s, applied %t, grown %t", tc.change, tc.stage, tc.state, tc.applied, tc.grown), func(t *testing.T) {
			env, _, _ := newCreateEnv(t, protocol.StorageKindLocal)
			vm := createSpec(env.repoID, "off", "")
			native, err := exec.LookPath("virsh")
			if err != nil {
				t.Fatal(err)
			}
			fakeCommand(t, "virsh", `case " $* " in *' domcapabilities '*) '`+native+`' "$@" | sed 's|<devices>|<cpu><mode name="custom" supported="yes"><model usable="yes">Skylake-Server</model></mode></cpu><devices>|';; *) exec '`+native+`' "$@";; esac`)
			vm.CPU.Model, vm.CPU.Features = "Skylake-Server", []protocol.CPUFeature{{Name: "aes", Policy: "require"}}
			if r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, nil); err != nil || r.Status != "succeeded" {
				t.Fatalf("create = %+v, %v", r, err)
			}
			domain := filepath.Join(env.domainDir, vm.ID+".xml")
			before := readTestFile(t, domain)
			next := vm
			next.Revision++
			next.Disks = slices.Clone(vm.Disks)
			tc.edit(&next)
			created, err := env.engine.readJournal("create.json")
			if err != nil {
				t.Fatal(err)
			}
			disk := func(gib int) { writeFakeQcow2(t, created.Disks[0], uint64(gib)<<30, "") }
			disk(next.Disks[0].SizeGiB) // the fake qemu-img does not resize
			if r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "edit", Kind: "vm-update", VM: &next}, nil); err != nil || r.Status != "succeeded" {
				t.Fatalf("edit = %+v, %v", r, err)
			}
			j, err := env.engine.readJournal("edit.json")
			if err != nil {
				t.Fatal(err)
			}
			j.Stage, j.Result.Status, j.Result.ObservedAt = tc.stage, "needs_attention", time.Now().UTC().Add(-2*time.Minute)
			if err := env.engine.save(j); err != nil {
				t.Fatal(err)
			}
			if !tc.applied {
				if err := os.WriteFile(domain, []byte(before), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if !tc.grown {
				disk(vm.Disks[0].SizeGiB)
			}
			if err := os.WriteFile(filepath.Join(env.domainDir, vm.ID+".state"), []byte(tc.state), 0600); err != nil {
				t.Fatal(err)
			}
			env.engine.Applied(ctx)
			if j, err = env.engine.readJournal("edit.json"); err != nil || j.Result.Status != tc.want || j.UnappliedObserved != (tc.want == "failed") {
				t.Fatalf("the edit settled as %+v, %v; want %s", j.Result, err, tc.want)
			}
			if tc.grown && !tc.applied {
				if r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "again", Kind: "vm-update", VM: &next}, nil); err != nil || r.Status != "succeeded" {
					t.Fatalf("the same change again = %+v, %v", r, err)
				}
			}
		})
	}
}

// An edit that only grows disks leaves the definition as it was, so the disks' sizes tell whether it
// was applied.
func TestInterruptedDiskGrowthSettlesFromTheDisks(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, state string
		system      uint64
		data        uint64
		running     string
		want        string
	}{
		{"no disk grew", "shut off", 1, 1, "", "failed"},
		{"every disk grew", "shut off", 2, 2, "", "succeeded"},
		{"one disk of two grew", "shut off", 2, 1, "", "needs_attention"},
		{"running, no disk grew", "running", 1, 1, "Capacity: 1073741824", "failed"},
		{"running, every disk grew", "running", 2, 2, "Capacity: 2147483648", "succeeded"},
		{"running, the guest has the new size", "running", 1, 1, "Capacity: 2147483648", "needs_attention"},
		{"running, the size cannot be read", "running", 1, 1, "", "needs_attention"},
		{"paused", "paused", 1, 1, "Capacity: 1073741824", "needs_attention"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, _, _ := newCreateEnv(t, protocol.StorageKindLocal)
			vm := createSpec(env.repoID, "off", "")
			data := vm.Disks[0]
			data.Name, data.BootOrder = "data", 0
			vm.Disks = append(vm.Disks, data)
			if r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, nil); err != nil || r.Status != "succeeded" {
				t.Fatalf("create = %+v, %v", r, err)
			}
			j, err := env.engine.readJournal("create.json")
			if err != nil {
				t.Fatal(err)
			}
			next := vm
			next.Revision++
			next.Disks = slices.Clone(vm.Disks)
			next.Disks[0].SizeGiB, next.Disks[1].SizeGiB = 2, 2
			j.Command = protocol.Command{OperationID: "edit", Kind: "vm-update", VM: &next}
			j.Stage = "allocating"
			j.Result = protocol.Result{OperationID: "edit", Status: "pending", ObservedAt: time.Now().UTC().Add(-2 * time.Minute)}
			if err := env.engine.save(j); err != nil {
				t.Fatal(err)
			}
			writeFakeQcow2(t, j.Disks[0], tc.system<<30, "")
			writeFakeQcow2(t, j.Disks[1], tc.data<<30, "")
			if err := os.WriteFile(filepath.Join(env.domainDir, vm.ID+".state"), []byte(tc.state), 0600); err != nil {
				t.Fatal(err)
			}
			native, err := exec.LookPath("virsh")
			if err != nil {
				t.Fatal(err)
			}
			fakeCommand(t, "virsh", `case " $* " in *' domblkinfo '*) echo '`+tc.running+`';; *) exec '`+native+`' "$@";; esac`)
			env.engine.Applied(ctx)
			if j, err = env.engine.readJournal("edit.json"); err != nil || j.Result.Status != tc.want || j.UnappliedObserved != (tc.want == "failed") {
				t.Fatalf("the edit settled as %+v, %v; want %s", j.Result, err, tc.want)
			}
			if tc.want != "failed" {
				return
			}
			if j.Result.Error != errEditNotSaved {
				t.Fatalf("reason = %q", j.Result.Error)
			}
			if _, err := env.engine.FailedVMUpdateEvidence(ctx, vm.ID, "edit", next); err != nil {
				t.Fatalf("the cluster record cannot release the edit: %v", err)
			}
		})
	}
}

// The engine's lock is held for a whole disk copy. Only an urgent Force stop goes without it.
func TestUrgentStopDoesNotWaitForTheOperationsLock(t *testing.T) {
	env, _, _ := newCreateEnv(t, protocol.StorageKindLocal)
	vm := createSpec(env.repoID, "off", "")
	if r, err := env.engine.Execute(context.Background(), protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, nil); err != nil || r.Status != "succeeded" {
		t.Fatalf("create = %+v, %v", r, err)
	}
	lock, err := (&Engine{config: Config{StateDir: env.stateDir}}).lock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer unlock(lock)
	fakeCommand(t, "virsh", `case " $* " in *' domstate '*) echo 'shut off';; esac`)
	power := func(ctx context.Context, action string) (protocol.Result, error) {
		ctx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		return env.engine.Execute(ctx, protocol.Command{OperationID: action, Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Action: action}}, nil)
	}
	if r, err := power(WithUrgentStop(context.Background()), "force-stop"); err != nil || r.Status != "succeeded" {
		t.Fatalf("the urgent stop = %+v, %v", r, err)
	}
	for _, action := range []string{"start", "shutdown"} {
		if _, err := power(WithUrgentStop(context.Background()), action); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("%s ran without the lock: %v", action, err)
		}
	}
}

// A restore that is discarded removes its journal without the operations lock, and an urgent Force
// stop reads the journals without it: one that went meanwhile must not fail the stop.
func TestUrgentStopWhileAnotherJournalIsRemoved(t *testing.T) {
	env, _, _ := newCreateEnv(t, protocol.StorageKindLocal)
	vm := createSpec(env.repoID, "off", "")
	if r, err := env.engine.Execute(context.Background(), protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, nil); err != nil || r.Status != "succeeded" {
		t.Fatalf("create = %+v, %v", r, err)
	}
	fakeCommand(t, "virsh", `case " $* " in *' domstate '*) echo 'shut off';; esac`)
	other := createSpec(env.repoID, "off", "")
	other.ID = "99999999-9999-4999-8999-999999999999"
	other.Folder = testVMFolder(other)
	discarded := managedJournal{Command: protocol.Command{OperationID: "restore", Kind: "vm-create", VM: &other}, BackupRestore: true, Stage: "defining", Result: protocol.Result{OperationID: "restore", Status: "needs_attention"}}
	stop, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if err := errors.Join(env.engine.save(discarded), os.Remove(filepath.Join(env.stateDir, "restore.json"))); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	defer func() { close(stop); <-ended }()
	for i := range 100 {
		op := fmt.Sprintf("stop-%d", i)
		r, err := env.engine.Execute(WithUrgentStop(context.Background()), protocol.Command{OperationID: op, Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Action: "force-stop"}}, nil)
		if err != nil || r.Status != "succeeded" {
			t.Fatalf("stop %d = %+v, %v", i, r, err)
		}
	}
	// A journal that is there and cannot be read still stops it.
	if err := os.WriteFile(filepath.Join(env.stateDir, "damaged.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if r, err := env.engine.Execute(WithUrgentStop(context.Background()), protocol.Command{OperationID: "stop-damaged", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Action: "force-stop"}}, nil); err == nil {
		t.Fatalf("a stop with an unreadable journal = %+v", r)
	}
}

// The definition an edit started from was taken for the edited one when only these differ.
func TestEditedDefinitionIsNotItsPredecessor(t *testing.T) {
	render := func(v protocol.VMCreateSpec) []byte {
		t.Helper()
		nets := []protocol.NetworkRegistration{{ID: "n", Kind: "bridge", Source: "br0"}}[:len(v.NICs)]
		b, err := managedDomainXML(v, nets, []string{"/s/a.qcow2"}, []string{"vda"}, "sda", "", "sdb", "", "/s/nvram.fd")
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, tc := range []struct {
		name           string
		before, edited func(*protocol.VMCreateSpec)
	}{
		{"MTU removed", nil, func(v *protocol.VMCreateSpec) { v.NICs[0].MTU = 0 }},
		{"MTU added", func(v *protocol.VMCreateSpec) { v.NICs[0].MTU = 0 }, func(v *protocol.VMCreateSpec) { v.NICs[0].MTU = 9000 }},
		{"guest is Windows now", nil, func(v *protocol.VMCreateSpec) { v.GuestOS = "windows" }},
		{"guest was Windows", func(v *protocol.VMCreateSpec) { v.GuestOS = "windows" }, func(v *protocol.VMCreateSpec) { v.GuestOS = "" }},
		{"machine version to its alias", func(v *protocol.VMCreateSpec) { v.Boot.Machine = "pc-q35-9.2" }, func(v *protocol.VMCreateSpec) { v.Boot.Machine = "q35" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := func(changes ...func(*protocol.VMCreateSpec)) protocol.VMCreateSpec {
				v := createSpec("s", "off", "")
				v.NICs = []protocol.VMNIC{{NetworkID: "n", Model: "virtio", MAC: "52:54:00:11:22:33", MTU: 9000}}
				for _, change := range changes {
					if change != nil {
						change(&v)
					}
				}
				return v
			}
			before, edited := render(spec(tc.before)), render(spec(tc.before, tc.edited))
			if err := validateAppliedEdit(before, before, edited, nil, nil); err == nil {
				t.Fatal("the previous definition passes for the edited one")
			}
			if err := errors.Join(validateAppliedEdit(edited, before, edited, nil, nil), validateEditedDefinition(before, before)); err != nil {
				t.Fatalf("a definition does not match itself: %v", err)
			}
		})
	}
	// libvirt states its default clock and the version of a machine alias.
	v := createSpec("s", "off", "")
	v.Boot.Machine = "q35"
	written := bytes.Replace(render(v), []byte(`machine="q35"`), []byte(`machine="pc-q35-9.2"`), 1)
	written = bytes.Replace(written, []byte("<pm>"), []byte(`<clock offset="utc"></clock><pm>`), 1)
	if err := validateAppliedEdit(written, render(v), render(v), nil, nil); err != nil || !bytes.Contains(written, []byte("clock")) {
		t.Fatalf("a definition as libvirt states it: %v", err)
	}
}

// An edit interrupted once a disk had grown stayed unsettled for good, and with it every later change
// of the VM. Core finishes it for a VM that is off with nothing else changed; for the same edit sent
// again it does whatever a new edit may.
func TestInterruptedGrowthIsFinished(t *testing.T) {
	const gib = uint64(1) << 30
	memory := func(next *protocol.VMCreateSpec) { next.Memory.SizeMiB *= 2 }
	addDisk := func(next *protocol.VMCreateSpec) {
		next.Disks = append(next.Disks, protocol.VMDisk{StorageID: next.Disks[0].StorageID, Name: "added", SizeGiB: 1, Bus: "virtio", Thin: true, Cache: "none"})
	}
	for _, tc := range []struct {
		name         string
		edit         func(*protocol.VMCreateSpec)
		stage, state string
		system, data uint64
		edited       string // sed for the saved definition, changed by someone else
		asked        bool
		want         string
		reason       string
	}{
		{name: "one disk of two grew", stage: "allocating", state: "shut off", system: 2 * gib, data: gib, want: "succeeded"},
		{name: "disks grew, memory did not", edit: memory, stage: "allocating", state: "shut off", system: 2 * gib, data: 2 * gib, want: "succeeded"},
		{name: "define was not confirmed", edit: memory, stage: "defining", state: "shut off", system: 2 * gib, data: 2 * gib, want: "succeeded"},
		{name: "live edit, VM off since", edit: memory, stage: "attaching", state: "shut off", system: 2 * gib, data: 2 * gib, want: "succeeded"},
		{name: "a disk was added too", edit: addDisk, stage: "allocating", state: "shut off", system: 2 * gib, data: gib, want: "succeeded"},
		{name: "no disk grew", edit: memory, stage: "allocating", state: "shut off", system: gib, data: gib, want: "needs_attention"},
		{name: "a disk has another size", stage: "allocating", state: "shut off", system: 2 * gib, data: gib + gib/2, want: "needs_attention"},
		{name: "the saved definition is another", edit: memory, stage: "allocating", state: "shut off", system: 2 * gib, data: gib, edited: "s:<vcpu>.*</vcpu>:<vcpu>7</vcpu>:", want: "needs_attention"},
		{name: "running", stage: "allocating", state: "running", system: 2 * gib, data: gib, want: "needs_attention"},
		{name: "paused", stage: "allocating", state: "paused", system: 2 * gib, data: gib, want: "needs_attention"},
		{name: "a disk has another size, asked", stage: "allocating", state: "shut off", system: 2 * gib, data: gib + gib/2, asked: true, want: "succeeded"},
		{name: "the saved definition is another, asked", edit: memory, stage: "allocating", state: "shut off", system: 2 * gib, data: gib, edited: "s:<vcpu>.*</vcpu>:<vcpu>7</vcpu>:", asked: true, want: "succeeded"},
		{name: "renamed already, asked", edit: func(next *protocol.VMCreateSpec) { next.Name = "renamed"; memory(next) }, stage: "defining", state: "shut off", system: 2 * gib, data: 2 * gib, edited: "s:<name>.*</name>:<name>renamed</name>:", asked: true, want: "succeeded"},
		{name: "running, asked", edit: memory, stage: "allocating", state: "running", system: 2 * gib, data: gib, asked: true, want: "needs_attention", reason: "stop the VM first to change"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			env, _, _ := newCreateEnv(t, protocol.StorageKindLocal)
			vm := createSpec(env.repoID, "off", "")
			data := vm.Disks[0]
			data.Name, data.BootOrder = "data", 0
			vm.Disks = append(vm.Disks, data)
			if r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, nil); err != nil || r.Status != "succeeded" {
				t.Fatalf("create = %+v, %v", r, err)
			}
			images, err := exec.LookPath("qemu-img")
			if err != nil {
				t.Fatal(err)
			}
			fakeCommand(t, "qemu-img", `if [ "$1" = resize ]; then sed -i "s/\"virtual-size\":[0-9]*/\"virtual-size\":$3/" "$2"; else exec '`+images+`' "$@"; fi`)
			virsh, err := exec.LookPath("virsh")
			if err != nil {
				t.Fatal(err)
			}
			log := filepath.Join(t.TempDir(), "log")
			fakeCommand(t, "virsh", `echo "$*" >> '`+log+`'
if [ "$3" = domrename ]; then exec sed -i "s:<name>.*</name>:<name>$6</name>:" '`+env.domainDir+`'"/$4.xml"; fi
exec '`+virsh+`' "$@"`)

			j, err := env.engine.readJournal("create.json")
			if err != nil {
				t.Fatal(err)
			}
			next := vm
			next.Revision++
			next.Disks = slices.Clone(vm.Disks)
			next.Disks[0].SizeGiB, next.Disks[1].SizeGiB = 2, 2
			if tc.edit != nil {
				tc.edit(&next)
			}
			added := ""
			if len(next.Disks) == 3 {
				added = filepath.Join(filepath.Dir(j.Disks[0]), "disk-2.qcow2")
				j.Disks, j.Targets = append(j.Disks, added), append(j.Targets, "vdc")
				j.DiskChains = append(j.DiskChains, []string{added})
				if err := os.WriteFile(added, []byte("half a disk"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			edit := protocol.Command{OperationID: "edit", Kind: "vm-update", VM: &next}
			if next.Memory != vm.Memory {
				mib := func(v protocol.VMCreateSpec) []byte { return fmt.Appendf(nil, ">%d<", v.Memory.SizeMiB) }
				j.Domain = bytes.ReplaceAll(j.Domain, mib(vm), mib(next))
			}
			j.Domain = bytes.Replace(j.Domain, []byte("<name>"+vm.Name+"<"), []byte("<name>"+next.Name+"<"), 1)
			j.Command, j.Stage = edit, tc.stage
			j.Result = protocol.Result{OperationID: "edit", Status: "pending", ObservedAt: time.Now().UTC().Add(-2 * time.Minute)}
			if err := env.engine.save(j); err != nil {
				t.Fatal(err)
			}
			writeFakeQcow2(t, j.Disks[0], tc.system, "")
			writeFakeQcow2(t, j.Disks[1], tc.data, "")
			domain := filepath.Join(env.domainDir, vm.ID+".xml")
			if tc.edited != "" {
				if out, err := exec.Command("sed", "-i", tc.edited, domain).CombinedOutput(); err != nil {
					t.Fatalf("%v: %s", err, out)
				}
			}
			before := readTestFile(t, domain)
			if err := os.WriteFile(filepath.Join(env.domainDir, vm.ID+".state"), []byte(tc.state), 0600); err != nil {
				t.Fatal(err)
			}
			listed, err := env.engine.InterruptedGrowths(ctx)
			if err != nil || (len(listed) == 1) != (tc.state == "shut off") {
				t.Fatalf("interrupted growths = %+v, %v", listed, err)
			}
			repeat := edit
			repeat.OperationID = "again"
			if earlier, ok, err := env.engine.InterruptedUpdate(ctx, repeat); err != nil || !ok || earlier.OperationID != "edit" {
				t.Fatalf("the same edit again finds %+v, %t", earlier, ok)
			}
			other := next
			other.Memory.SizeMiB += 1024
			repeat.VM = &other
			if earlier, ok, err := env.engine.InterruptedUpdate(ctx, repeat); err == nil && ok {
				t.Fatalf("another edit finds %+v", earlier)
			}

			r, err := env.engine.Execute(WithFinishUpdate(ctx, tc.asked), edit, nil)
			if err != nil || r.Status != tc.want || !strings.Contains(r.Error, tc.reason) {
				t.Fatalf("finishing = %+v, %v; want %s %q", r, err, tc.want, tc.reason)
			}
			calls := readTestFile(t, log)
			for _, action := range []string{" start ", " destroy ", " shutdown ", " blockresize ", " attach-device "} {
				if strings.Contains(calls, action) {
					t.Fatalf("finishing ran%sin: %s", action, calls)
				}
			}
			if tc.want != "succeeded" {
				if readTestFile(t, domain) != before || strings.Contains(calls, " define ") {
					t.Fatal("an unproven edit changed the VM's definition")
				}
				if size, err := diskVirtualBytes(ctx, vm.ID, j.Disks[1], "", false); err != nil || size != tc.data {
					t.Fatalf("an unproven edit resized a disk to %d, %v", size, err)
				}
				return
			}
			for _, path := range j.Disks[:2] {
				if size, err := diskVirtualBytes(ctx, vm.ID, path, "", false); err != nil || size != 2*gib {
					t.Fatalf("disk %s is %d bytes, %v", path, size, err)
				}
			}
			if added != "" {
				// This older journal has no file identity. Keep the unverified partial
				// image and finish the addition at a free path.
				finished, err := env.engine.readJournal("edit.json")
				if err != nil || len(finished.Disks) != 3 || readTestFile(t, added) != "half a disk" {
					t.Fatalf("unverified disk was replaced, or retry journal missing: %v", err)
				}
				if size, err := diskVirtualBytes(ctx, vm.ID, finished.Disks[2], "", false); err != nil || size != gib {
					t.Fatalf("the added disk is %d bytes, %v", size, err)
				}
			}
			if tc.edit != nil && !strings.Contains(calls, " define ") {
				t.Fatal("the VM's definition was not changed")
			}
			evidence, err := env.engine.SuccessfulVMUpdateEvidence(ctx, vm.ID)
			if err != nil || evidence.OperationID != "edit" || evidence.Current.Revision != next.Revision {
				t.Fatalf("the cluster record cannot take the edit: %+v, %v", evidence, err)
			}
			if listed, err := env.engine.InterruptedGrowths(ctx); err != nil || len(listed) != 0 {
				t.Fatalf("interrupted growths after it = %+v, %v", listed, err)
			}
		})
	}
}

// libvirt saves the q35 alias as the version it stands for. An edit from that very version to the
// alias leaves the definition as it was, and is done all the same.
func TestEditFromAMachineVersionToItsAlias(t *testing.T) {
	setup := func(t *testing.T) (*detachedTestEnv, protocol.Command) {
		ctx := context.Background()
		env, _, _ := newCreateEnv(t, protocol.StorageKindLocal)
		virsh, err := exec.LookPath("virsh")
		if err != nil {
			t.Fatal(err)
		}
		fakeCommand(t, "virsh", `if [ "$3" = define ]; then sed -i 's/machine="q35"/machine="pc-q35-10.0"/' "$4"; fi
exec '`+virsh+`' "$@"`)
		vm := createSpec(env.repoID, "off", "")
		vm.Boot.Machine = "pc-q35-10.0"
		if r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, nil); err != nil || r.Status != "succeeded" {
			t.Fatalf("create = %+v, %v", r, err)
		}
		vm.Revision++
		vm.Boot.Machine = ""
		return env, protocol.Command{OperationID: "edit", Kind: "vm-update", VM: &vm}
	}
	// following is the VM's next edit after revision.
	following := func(t *testing.T, env *detachedTestEnv, edit protocol.Command, revision int) {
		t.Helper()
		next := *edit.VM
		next.Revision, next.Description = revision+1, "after it"
		if r, err := env.engine.Execute(context.Background(), protocol.Command{OperationID: "next", Kind: "vm-update", VM: &next}, nil); err != nil || r.Status != "succeeded" {
			t.Fatalf("the next edit = %+v, %v", r, err)
		}
	}
	t.Run("ordinary", func(t *testing.T) {
		env, edit := setup(t)
		if r, err := env.engine.Execute(context.Background(), edit, nil); err != nil || r.Status != "succeeded" {
			t.Fatalf("edit = %+v, %v", r, err)
		}
		following(t, env, edit, edit.VM.Revision)
	})
	// Whether an interrupted one was saved cannot be told, and the VM is the same either way.
	interrupt := func(t *testing.T, env *detachedTestEnv, edit protocol.Command) {
		t.Helper()
		j, err := env.engine.readJournal("create.json")
		if err != nil {
			t.Fatal(err)
		}
		j.Command, j.Stage = edit, "defining"
		j.Domain = bytes.Replace(j.Domain, []byte("pc-q35-10.0"), []byte("q35"), 1)
		j.Result = protocol.Result{OperationID: edit.OperationID, Status: "pending", ObservedAt: time.Now().UTC().Add(-2 * time.Minute)}
		if err := env.engine.save(j); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("interrupted, sent again", func(t *testing.T) {
		env, edit := setup(t)
		interrupt(t, env, edit)
		if r, err := env.engine.Execute(WithFinishUpdate(context.Background(), true), edit, nil); err != nil || r.Status != "succeeded" {
			t.Fatalf("edit = %+v, %v", r, err)
		}
		following(t, env, edit, edit.VM.Revision)
	})
	t.Run("interrupted, left alone", func(t *testing.T) {
		env, edit := setup(t)
		interrupt(t, env, edit)
		env.engine.Applied(context.Background())
		if j, err := env.engine.readJournal("edit.json"); err != nil || j.Result.Status != "failed" || !j.UnappliedObserved {
			t.Fatalf("edit = %+v, %v", j.Result, err)
		}
		following(t, env, edit, edit.VM.Revision-1)
	})
}
