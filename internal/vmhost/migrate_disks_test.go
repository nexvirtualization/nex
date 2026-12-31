// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"archive/tar"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// migrationStorageEngine is an engine with one local registration "s" of vm's host rooted in a
// temporary directory.
func migrationStorageEngine(t *testing.T, vm protocol.VMCreateSpec) (*ManagedEngine, string) {
	t.Helper()
	e := migrationEngine(t)
	root := t.TempDir()
	s := protocol.StorageRegistration{ID: "s", ClusterID: vm.ClusterID, HostID: vm.HostID, Path: root, Kind: protocol.StorageKindLocal}
	saveMigrationJournal(t, e, managedJournal{Command: protocol.Command{OperationID: "storage-1", Kind: "storage-register", Storage: &s}})
	return e, root
}

func writeMigrationFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestMigrationDiskPaths(t *testing.T) {
	s := protocol.StorageRegistration{ID: "s", Name: "Local", Path: "/srv/nex/s", Kind: protocol.StorageKindLocal}
	spec := managedTestVM()
	dir := "/srv/nex/s/nex/vms/" + spec.Folder
	got, err := MigrationDiskPaths(s, spec, 1, 3)
	want := []string{dir + "/disk-1.qcow2", dir + "/disk-1.layer-1.qcow2", dir + "/disk-1.layer-2.qcow2"}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("chain of three = %q, %v; want %q", got, err, want)
	}
	if got, err = MigrationDiskPaths(s, spec, 0, 1); err != nil || !slices.Equal(got, []string{dir + "/disk-0.qcow2"}) {
		t.Fatalf("chain of one = %q, %v", got, err)
	}
	withFolder := func(folder string) protocol.VMCreateSpec {
		v := spec
		v.Folder = folder
		return v
	}
	iscsi := protocol.StorageRegistration{ID: "lvm", Name: "Shared volumes", Kind: protocol.StorageKindISCSI, Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Mode: protocol.ISCSIModeSharedLVM}}}
	for name, call := range map[string]func() ([]string, error){
		"shared LVM":      func() ([]string, error) { return MigrationDiskPaths(iscsi, spec, 0, 1) },
		"escaping folder": func() ([]string, error) { return MigrationDiskPaths(s, withFolder("../escape-"+spec.ID), 0, 1) },
		"no folder":       func() ([]string, error) { return MigrationDiskPaths(s, withFolder(""), 0, 1) },
		"another VM folder": func() ([]string, error) {
			return MigrationDiskPaths(s, withFolder("guest-12345678-1234-4234-8234-123456789013"), 0, 1)
		},
		"negative index":  func() ([]string, error) { return MigrationDiskPaths(s, spec, -1, 1) },
		"index too large": func() ([]string, error) { return MigrationDiskPaths(s, spec, 8, 1) },
		"no layers":       func() ([]string, error) { return MigrationDiskPaths(s, spec, 0, 0) },
		"too many layers": func() ([]string, error) { return MigrationDiskPaths(s, spec, 0, maxManagedDiskChain+1) },
	} {
		if paths, err := call(); err == nil {
			t.Errorf("%s was accepted: %q", name, paths)
		}
	}
}

func TestMigrationTargetStorageListsOnlyReadyFileStorageOfTheHost(t *testing.T) {
	register := func(id string, status string, mutate func(*protocol.StorageRegistration)) managedJournal {
		s := protocol.StorageRegistration{ID: id, ClusterID: "cluster-1", HostID: "host-1", Name: id, Path: "/srv/nex/" + id, Kind: protocol.StorageKindLocal,
			Capabilities: protocol.StorageCapabilities{VMDisk: true}}
		if mutate != nil {
			mutate(&s)
		}
		return managedJournal{Command: protocol.Command{OperationID: "register-" + id, Kind: "storage-register", Storage: &s}, Result: protocol.Result{OperationID: "register-" + id, Status: status}}
	}
	js := []managedJournal{
		register("a-local", "succeeded", nil),
		register("b-nfs", "succeeded", func(s *protocol.StorageRegistration) { s.Kind = protocol.StorageKindNFS }),
		register("c-zfs", "succeeded", func(s *protocol.StorageRegistration) { s.Kind = protocol.StorageKindZFS }),
		register("d-legacy", "succeeded", func(s *protocol.StorageRegistration) { s.Capabilities = protocol.StorageCapabilities{} }),
		register("e-iscsi", "succeeded", func(s *protocol.StorageRegistration) { s.Kind = protocol.StorageKindISCSI }),
		register("f-tombstone", "succeeded", func(s *protocol.StorageRegistration) { s.Tombstone = true }),
		register("g-other-host", "succeeded", func(s *protocol.StorageRegistration) { s.HostID = "host-2" }),
		register("h-other-cluster", "succeeded", func(s *protocol.StorageRegistration) { s.ClusterID = "cluster-2" }),
		register("i-failed", "failed", nil),
		register("j-not-ready", "succeeded", nil),
		register("k-iso-only", "succeeded", func(s *protocol.StorageRegistration) { s.Capabilities = protocol.StorageCapabilities{ISO: true} }),
		register("l-lvm", "succeeded", func(s *protocol.StorageRegistration) {
			*s = lvmTestStorage()
			s.ID, s.ClusterID, s.HostID, s.Name, s.Capabilities = "l-lvm", "cluster-1", "host-1", "l-lvm", protocol.StorageCapabilities{VMDisk: true}
		}),
	}
	setForTest(t, &managedStorageReadyFn, func(_ context.Context, s protocol.StorageRegistration, required uint64) (storageAccess, error) {
		if required != 0 {
			t.Errorf("readiness required %d bytes", required)
		}
		if s.ID == "j-not-ready" {
			return storageAccess{}, fmt.Errorf("storage is not mounted")
		}
		return storageAccess{Available: uint64(len(s.ID)) << 30}, nil
	})
	got, err := migrationTargetStorage(context.Background(), js, "cluster-1", "host-1")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, s := range got {
		ids = append(ids, s.Registration.ID)
		if s.FreeBytes != uint64(len(s.Registration.ID))<<30 {
			t.Errorf("%s free bytes = %d", s.Registration.ID, s.FreeBytes)
		}
	}
	if want := []string{"a-local", "b-nfs", "c-zfs", "d-legacy", "l-lvm"}; !slices.Equal(ids, want) {
		t.Fatalf("target storage = %q, want %q", ids, want)
	}
}

func TestMigrationLocalFirmware(t *testing.T) {
	vm := managedTestVM()
	local := firmwareVariablesPath(vm.ID)
	for _, tc := range []struct {
		name      string
		firmware  string
		tpm       string
		nvram     string
		container string
		wantNVRAM bool
		wantTPM   bool
	}{
		{"BIOS without TPM", "bios", protocol.TPMNone, "", "", false, false},
		{"UEFI with a store the owner did not observe", "uefi", protocol.TPMNone, "", "", true, false},
		{"UEFI with the host's store", "uefi", protocol.TPMNone, local, "", true, false},
		{"UEFI with a shared store", "uefi", protocol.TPMNone, "/srv/nex/s/nex/vms/" + vm.Folder + "/nvram.fd", "", false, false},
		{"TPM on the host", "bios", protocol.TPM20, "", "", false, true},
		{"TPM in a shared container", "bios", protocol.TPM20, "", "/srv/nex/s/nex/vms/" + vm.Folder + "/tpm.img", false, false},
		{"UEFI and TPM on the host", "uefi", protocol.TPM20, local, "", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := vm
			spec.Boot.Firmware, spec.Boot.TPM = tc.firmware, tc.tpm
			nvram, tpm := MigrationLocalFirmware(spec, MigrationLayout{NVRAM: tc.nvram, TPM: tc.container})
			if nvram != tc.wantNVRAM || tpm != tc.wantTPM {
				t.Fatalf("local firmware = nvram %v, tpm %v; want %v, %v", nvram, tpm, tc.wantNVRAM, tc.wantTPM)
			}
		})
	}
}

// A move that carries the firmware with its first disk moves all of it, including the store and
// the TPM container a copied share keeps in the VM's directory.
func TestMigrationLocalFirmwareOfAMoveThatCarriesIt(t *testing.T) {
	vm := managedTestVM()
	vm.Boot.Firmware, vm.Boot.TPM = "uefi", protocol.TPM20
	layout := MigrationLayout{NVRAM: "/srv/nex/s/nex/vms/" + vm.Folder + "/nvram.fd", TPM: "/srv/nex/s/nex/vms/" + vm.Folder + "/tpm.img", LocalFirmware: true}
	if nvram, tpm := MigrationLocalFirmware(vm, layout); !nvram || !tpm {
		t.Fatalf("carried firmware = nvram %v, tpm %v", nvram, tpm)
	}
	vm.Boot.Firmware, vm.Boot.TPM = "bios", protocol.TPMNone
	if nvram, tpm := MigrationLocalFirmware(vm, layout); nvram || tpm {
		t.Fatalf("a VM without firmware state carries none: nvram %v, tpm %v", nvram, tpm)
	}
}

func TestMigrationDiskSourcesInspectsTheChainOnThisHost(t *testing.T) {
	vm := managedTestVM()
	e, root := migrationStorageEngine(t, vm)
	dir := filepath.Join(root, "nex/vms", vm.Folder)
	head, base := filepath.Join(dir, "disk-0.qcow2"), filepath.Join(dir, "disk-0.layer-1.qcow2")
	writeMigrationFile(t, head, "head")
	writeMigrationFile(t, base, "base image")
	var calls []string
	setForTest(t, &nativeRun, func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return []byte(`{"virtual-size": 21474836480, "format": "qcow2"}`), nil
	})
	layout := MigrationLayout{Spec: vm, Disks: []string{head}, DiskChains: [][]string{{head, base}}}
	ctx := context.Background()

	got, err := e.MigrationDiskSources(ctx, vm, layout, []int{0})
	if err != nil || len(got) != 1 {
		t.Fatalf("sources = %+v, %v", got, err)
	}
	source := got[0]
	if source.Index != 0 || source.Storage.ID != "s" || source.VirtualBytes != 20<<30 ||
		!slices.Equal(source.Layers, []MigrationDiskLayer{{Path: head, Bytes: 4}, {Path: base, Bytes: 10}}) {
		t.Fatalf("source = %+v", source)
	}
	if len(calls) != 1 || !strings.HasPrefix(calls[0], "qemu-img info --force-share --output=json") || !strings.HasSuffix(calls[0], " "+head) {
		t.Fatalf("qemu-img calls = %q", calls)
	}

	outside := filepath.Join(t.TempDir(), "disk-0.layer-1.qcow2")
	writeMigrationFile(t, outside, "elsewhere")
	for name, tc := range map[string]struct {
		layout  MigrationLayout
		indexes []int
	}{
		"layer outside the VM directory": {MigrationLayout{Spec: vm, DiskChains: [][]string{{head, outside}}}, []int{0}},
		"layer in a subdirectory":        {MigrationLayout{Spec: vm, DiskChains: [][]string{{filepath.Join(dir, "sub", "x.qcow2")}}}, []int{0}},
		"missing layer":                  {MigrationLayout{Spec: vm, DiskChains: [][]string{{head, filepath.Join(dir, "gone.qcow2")}}}, []int{0}},
		"disk the VM does not have":      {layout, []int{1}},
	} {
		if got, err := e.MigrationDiskSources(ctx, vm, tc.layout, tc.indexes); err == nil {
			t.Errorf("%s was accepted: %+v", name, got)
		}
	}

	if err := os.Remove(base); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, base); err != nil {
		t.Fatal(err)
	}
	if _, err := e.MigrationDiskSources(ctx, vm, layout, []int{0}); err == nil || !strings.Contains(err.Error(), "system") {
		t.Fatalf("a symlinked layer was accepted or the disk not named: %v", err)
	}

	other := vm
	other.Disks = []protocol.VMDisk{{StorageID: "unknown", Name: "system", SizeGiB: 20, Bus: "virtio", BootOrder: 2}}
	if _, err := e.MigrationDiskSources(ctx, other, layout, []int{0}); err == nil {
		t.Fatal("a disk on storage this host does not register was accepted")
	}
}

// firmwareMigrationFixture is a VM with a UEFI store and a vTPM on this host, defined in a fake
// libvirt, with this host's firmware locations in temporary directories.
func firmwareMigrationFixture(t *testing.T) (e *ManagedEngine, vm protocol.VMCreateSpec, layout MigrationLayout) {
	t.Helper()
	setForTest(t, &backupTPMStateRoot, t.TempDir())
	setForTest(t, &firmwareVariablesDir, t.TempDir())
	setForTest(t, &backupNVRAMOwner, func(context.Context) (int, int, error) { return os.Getuid(), os.Getgid(), nil })
	setForTest(t, &backupTPMOwner, func() (int, int, error) { return os.Getuid(), os.Getgid(), nil })
	setForTest(t, &tpmMountSource, func(string) (string, error) { return "", nil })
	vm = managedTestVM()
	vm.Boot.Firmware, vm.Boot.TPM = "uefi", protocol.TPM20
	domain, err := testDomainXML(vm, []protocol.NetworkRegistration{{Kind: "bridge", Source: "br0"}}, []string{"/srv/vda.qcow2"}, "")
	if err != nil {
		t.Fatal(err)
	}
	writeMigrationFile(t, firmwareVariablesPath(vm.ID), "guest boot entries")
	writeMigrationFile(t, filepath.Join(tpmStateDir(vm.ID), "tpm2", "tpm2-00.permall"), "sealed secrets")
	t.Setenv("VMHOST_DOMAIN", string(domain))
	fakeCommand(t, "virsh", `case "$3" in dumpxml) printf '%s' "$VMHOST_DOMAIN";; *) exit 0;; esac`)
	return NewManaged(t.TempDir()), vm, MigrationLayout{Spec: vm}
}

func readMigrationFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestMigrationFirmwareExportsAndInstallsHostLocalState(t *testing.T) {
	e, vm, layout := firmwareMigrationFixture(t)
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "export")

	// An interrupted export is redone: stale leftovers do not break it.
	writeMigrationFile(t, filepath.Join(dir, "swtpm-tree", "stale"), "x")
	var artifacts []protocol.BackupFirmwareArtifact
	for range 2 {
		var err error
		if artifacts, err = e.ExportMigrationFirmware(ctx, vm.ID, layout, dir, false); err != nil {
			t.Fatal(err)
		}
		if len(artifacts) != 2 || artifacts[0].Kind != "nvram" || artifacts[1].Kind != "swtpm" || artifacts[1].Filename != "swtpm.tar" {
			t.Fatalf("stopped VM's firmware = %+v", artifacts)
		}
	}
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("export directory = %v, %v", info, err)
	}

	// The target host has neither.
	if err := os.Remove(firmwareVariablesPath(vm.ID)); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(tpmStateDir(vm.ID)); err != nil {
		t.Fatal(err)
	}
	acquire := testAcquisition()
	for range 2 {
		if err := e.InstallMigrationFirmware(ctx, "move-1", vm, layout, dir, artifacts, false, acquire); err != nil {
			t.Fatalf("install: %v", err)
		}
	}
	if got := readMigrationFile(t, firmwareVariablesPath(vm.ID)); got != "guest boot entries" {
		t.Fatalf("installed NVRAM = %q", got)
	}
	if got := readMigrationFile(t, filepath.Join(tpmStateDir(vm.ID), "tpm2", "tpm2-00.permall")); got != "sealed secrets" {
		t.Fatalf("installed TPM state = %q", got)
	}

	// A corrupted payload is refused by the digest check.
	writeMigrationFile(t, filepath.Join(dir, "nvram"), "tampered")
	if err := os.Remove(firmwareVariablesPath(vm.ID)); err != nil {
		t.Fatal(err)
	}
	if err := e.InstallMigrationFirmware(ctx, "move-2", vm, layout, dir, artifacts, true, testAcquisition()); err == nil {
		t.Fatal("a payload that does not match its digest was installed")
	}
}

// A running guest's TPM state travels in libvirt's migration stream, so only its UEFI store moves.
func TestMigrationFirmwareOfARunningGuestCarriesOnlyTheStore(t *testing.T) {
	e, vm, layout := firmwareMigrationFixture(t)
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "export")
	writeMigrationFile(t, filepath.Join(dir, "swtpm.tar"), "stale archive")

	artifacts, err := e.ExportMigrationFirmware(ctx, vm.ID, layout, dir, true)
	if err != nil || len(artifacts) != 1 || artifacts[0].Kind != "nvram" {
		t.Fatalf("running VM's firmware = %+v, %v", artifacts, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "swtpm.tar")); !os.IsNotExist(err) {
		t.Fatalf("the TPM archive was left in the export: %v", err)
	}
	if err := os.Remove(firmwareVariablesPath(vm.ID)); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(tpmStateDir(vm.ID)); err != nil {
		t.Fatal(err)
	}
	if err := e.InstallMigrationFirmware(ctx, "move-1", vm, layout, dir, artifacts, true, testAcquisition()); err != nil {
		t.Fatal(err)
	}
	if got := readMigrationFile(t, firmwareVariablesPath(vm.ID)); got != "guest boot entries" {
		t.Fatalf("installed NVRAM = %q", got)
	}
	if _, err := os.Lstat(tpmStateDir(vm.ID)); !os.IsNotExist(err) {
		t.Fatalf("a running guest's TPM state was installed: %v", err)
	}
}

func TestMigrationFirmwareOfAVMWithoutHostLocalStateIsEmpty(t *testing.T) {
	e := migrationEngine(t)
	vm := managedTestVM()
	vm.Boot.Firmware, vm.Boot.TPM = "bios", protocol.TPMNone
	dir := filepath.Join(t.TempDir(), "export")
	artifacts, err := e.ExportMigrationFirmware(context.Background(), vm.ID, MigrationLayout{Spec: vm}, dir, false)
	if err != nil || len(artifacts) != 0 {
		t.Fatalf("firmware of a BIOS VM = %+v, %v", artifacts, err)
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatalf("an empty export created %s: %v", dir, err)
	}
	if err := e.InstallMigrationFirmware(context.Background(), "move-1", vm, MigrationLayout{Spec: vm}, dir, nil, false, testAcquisition()); err != nil {
		t.Fatal(err)
	}
}

func TestRemoveMigrationFirmwareRefusesARunningVMAndNeverFollowsLinks(t *testing.T) {
	setForTest(t, &backupTPMStateRoot, t.TempDir())
	setForTest(t, &firmwareVariablesDir, t.TempDir())
	setForTest(t, &tpmMountSource, func(string) (string, error) { return "", nil })
	domains := migrationVirsh(t)
	vm := managedTestVM()
	e := migrationEngine(t)
	ctx := context.Background()
	store, state := firmwareVariablesPath(vm.ID), tpmStateDir(vm.ID)
	writeMigrationFile(t, store, "entries")
	writeMigrationFile(t, filepath.Join(state, "tpm2", "tpm2-00.permall"), "secrets")

	for _, running := range []string{"running", "paused"} {
		writeMigrationFile(t, filepath.Join(domains, vm.ID), running)
		if err := e.RemoveMigrationFirmware(ctx, vm.ID); err == nil || !strings.Contains(err.Error(), running) {
			t.Fatalf("firmware of a %s VM was removed or the state not named: %v", running, err)
		}
		if readMigrationFile(t, store) != "entries" || readMigrationFile(t, filepath.Join(state, "tpm2", "tpm2-00.permall")) != "secrets" {
			t.Fatalf("a refused removal changed the %s VM's firmware", running)
		}
	}

	writeMigrationFile(t, filepath.Join(domains, vm.ID), "shut off")
	if err := e.RemoveMigrationFirmware(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{store, state} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("%s remains: %v", path, err)
		}
	}
	if err := os.Remove(filepath.Join(domains, vm.ID)); err != nil {
		t.Fatal(err)
	}
	if err := e.RemoveMigrationFirmware(ctx, vm.ID); err != nil {
		t.Fatalf("removing what is already gone: %v", err)
	}

	// A symlink in the place of the state directory is removed, not followed.
	foreign := t.TempDir()
	writeMigrationFile(t, filepath.Join(foreign, "keep"), "x")
	if err := os.Symlink(foreign, state); err != nil {
		t.Fatal(err)
	}
	if err := e.RemoveMigrationFirmware(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	if readMigrationFile(t, filepath.Join(foreign, "keep")) != "x" {
		t.Fatal("the removal followed a symlink")
	}
	if _, err := os.Lstat(state); !os.IsNotExist(err) {
		t.Fatalf("the symlink remains: %v", err)
	}

	setForTest(t, &tpmMountSource, func(string) (string, error) { return "/dev/mapper/tpm", nil })
	if err := e.RemoveMigrationFirmware(ctx, vm.ID); err == nil {
		t.Fatal("firmware removal went through a mounted TPM container")
	}
}

// A live move's head is made exclusively in the VM's folder and recorded before its image is written:
// a retry rewrites only the head it recorded, and a head it did not make is refused.
func TestPrecreateMigrationOverlays(t *testing.T) {
	vm := managedTestVM()
	e, root := migrationStorageEngine(t, vm)
	dir := filepath.Join(root, "nex/vms", vm.Folder)
	if err := os.MkdirAll(dir, 0711); err != nil {
		t.Fatal(err)
	}
	head, layer := filepath.Join(dir, "disk-0.qcow2"), filepath.Join(dir, "disk-0.layer-1.qcow2")
	var calls []string
	images := map[string]string{}
	setForTest(t, &nativeRun, func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		switch args[0] {
		case "create":
			path, size := args[len(args)-2], args[len(args)-1]
			backing := ""
			if i := slices.Index(args, "-b"); i >= 0 {
				backing = args[i+1]
			}
			images[path] = fmt.Sprintf(`{"virtual-size": %s, "backing-filename": %q}`, size, backing)
			writeMigrationFile(t, path, "")
			return nil, nil
		case "info":
			return []byte(images[args[len(args)-1]]), nil
		}
		return nil, fmt.Errorf("unexpected qemu-img %s", args[0])
	})
	ctx := context.Background()
	const size = int64(20 << 30)

	acquire := testAcquisition()
	layout := MigrationLayout{Spec: vm, DiskChains: [][]string{{head, layer}}}
	for range 2 {
		if err := e.PrecreateMigrationOverlays(ctx, vm, layout, []int{0}, map[int]int64{0: size}, acquire); err != nil {
			t.Fatal(err)
		}
	}
	create := "qemu-img create -f qcow2 -b " + layer + " -F qcow2 " + head + " " + strconv.FormatInt(size, 10)
	if len(calls) != 2 || calls[0] != create || !strings.HasPrefix(calls[1], "qemu-img info") {
		t.Fatalf("qemu-img calls = %q; the retry must inspect, not create again", calls)
	}
	if _, recorded := acquire.Recorded(head); !recorded {
		t.Fatalf("the head was not recorded: %+v", *acquire.Owned)
	}
	if info, err := os.Stat(head); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("overlay = %v, %v", info, err)
	}
	// A head another attempt or VM left is never taken, whatever it holds.
	calls = nil
	if err := e.PrecreateMigrationOverlays(ctx, vm, layout, []int{0}, map[int]int64{0: size}, testAcquisition()); err == nil || !strings.Contains(err.Error(), "system") || len(calls) != 0 {
		t.Fatalf("a head this move did not make was taken: %v, %q", err, calls)
	}
	// Nor one recorded but since made again under its name.
	writeMigrationFile(t, head+".new", "")
	if err := os.Rename(head+".new", head); err != nil {
		t.Fatal(err)
	}
	if err := e.PrecreateMigrationOverlays(ctx, vm, layout, []int{0}, map[int]int64{0: size}, acquire); err == nil || len(calls) != 0 {
		t.Fatalf("a head replaced under its name was taken: %v, %q", err, calls)
	}

	// A chain of one is a plain image.
	plain := filepath.Join(dir, "disk-1.qcow2")
	two := vm
	two.Disks = append(slices.Clone(vm.Disks), protocol.VMDisk{StorageID: "s", Name: "data", SizeGiB: 10, Bus: "virtio"})
	layout = MigrationLayout{Spec: two, DiskChains: [][]string{{head, layer}, {plain}}}
	if err := e.PrecreateMigrationOverlays(ctx, two, layout, []int{1}, map[int]int64{1: 10 << 30}, testAcquisition()); err != nil {
		t.Fatal(err)
	}
	if want := "qemu-img create -f qcow2 " + plain + " 10737418240"; !slices.Equal(calls, []string{want}) {
		t.Fatalf("qemu-img calls = %q, want %q", calls, want)
	}

	// Nothing is created outside the VM's directory, or without a size.
	calls = nil
	for name, tc := range map[string]struct {
		layout MigrationLayout
		sizes  map[int]int64
	}{
		"outside the VM directory": {MigrationLayout{Spec: vm, DiskChains: [][]string{{filepath.Join(t.TempDir(), "disk-0.qcow2")}}}, map[int]int64{0: size}},
		"unknown size":             {layout, map[int]int64{}},
	} {
		if err := e.PrecreateMigrationOverlays(ctx, vm, tc.layout, []int{0}, tc.sizes, testAcquisition()); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if len(calls) != 0 {
		t.Fatalf("refused requests ran %q", calls)
	}
}

func TestRemoveMigrationDisks(t *testing.T) {
	vm := managedTestVM()
	e, root := migrationStorageEngine(t, vm)
	dir := filepath.Join(root, "nex/vms", vm.Folder)
	head, layer, gone := filepath.Join(dir, "disk-0.qcow2"), filepath.Join(dir, "disk-0.layer-1.qcow2"), filepath.Join(dir, "disk-1.qcow2")
	extra := filepath.Join(dir, "snapshot-1.qcow2")
	for _, path := range []string{head, layer, layer + ".part", extra} {
		writeMigrationFile(t, path, "data")
	}
	exists := func(path string) bool {
		_, err := os.Lstat(path)
		return err == nil
	}
	ctx := context.Background()

	// One bad path deletes nothing, not even the good ones.
	foreign := filepath.Join(t.TempDir(), "disk-0.qcow2")
	writeMigrationFile(t, foreign, "not ours")
	for name, bad := range map[string]string{
		"outside the storage": foreign,
		"relative":            "disk-0.qcow2",
		"not canonical":       dir + "/../" + vm.ID + "/disk-0.qcow2",
		"in a subdirectory":   filepath.Join(dir, "sub", "disk-0.qcow2"),
		"the VM directory":    dir,
	} {
		if err := e.RemoveMigrationDisks(ctx, vm.ID, []string{head, bad}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if err := e.RemoveMigrationDisks(ctx, "../escape", []string{head}); err == nil {
		t.Error("an invalid VM identity was accepted")
	}
	if err := os.Rename(layer, layer+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(foreign, layer); err != nil {
		t.Fatal(err)
	}
	if err := e.RemoveMigrationDisks(ctx, vm.ID, []string{head, layer}); err == nil {
		t.Error("a symlinked image was accepted")
	}
	for _, path := range []string{head, layer + ".part", extra, foreign} {
		if !exists(path) {
			t.Fatalf("a refused removal deleted %s", path)
		}
	}
	if err := os.Remove(layer); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(layer+".real", layer); err != nil {
		t.Fatal(err)
	}

	// Listed images and their .part siblings go, absent ones are fine, the directory stays while
	// anything else is in it.
	if err := e.RemoveMigrationDisks(ctx, vm.ID, []string{layer, head, gone}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{head, layer, layer + ".part"} {
		if exists(path) {
			t.Fatalf("%s remains", path)
		}
	}
	if !exists(extra) || !exists(dir) {
		t.Fatal("the removal deleted a file it was not given, or its directory")
	}
	if err := os.Remove(extra); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := e.RemoveMigrationDisks(ctx, vm.ID, []string{head}); err != nil {
			t.Fatal(err)
		}
		if exists(dir) {
			t.Fatal("the empty VM directory remains")
		}
	}
	if !exists(filepath.Join(root, "nex/vms")) {
		t.Fatal("the removal deleted the storage's VM parent directory")
	}
}

func writeMigrationArchive(t *testing.T, path string, entries ...tar.Header) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(f)
	for i := range entries {
		if err := tw.WriteHeader(&entries[i]); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestMigrationExtrasMoveAsFilesAndTrees(t *testing.T) {
	vm := managedTestVM()
	e, root := migrationStorageEngine(t, vm)
	dir := filepath.Join(root, "nex/vms", vm.Folder)
	file, tree := filepath.Join(dir, "snapshot-1-nvram"), filepath.Join(dir, "snapshot-1-swtpm")
	writeMigrationFile(t, file, "nv")
	writeMigrationFile(t, filepath.Join(tree, "tpm2", "tpm2-00.permall"), "sealed")
	writeMigrationFile(t, filepath.Join(tree, "tpm2", "tpm2-00.volatilestate"), "vol")
	if err := os.Chmod(filepath.Join(tree, "tpm2", "tpm2-00.permall"), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(tree, "tpm2"), 0750); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	sizes, err := e.MigrationExtraSizes(ctx, vm.ID, []string{file, tree})
	if want := []MigrationExtra{{Path: file, Bytes: 2}, {Path: tree, Bytes: 9, Tree: true}}; err != nil || !slices.Equal(sizes, want) {
		t.Fatalf("sizes = %+v, %v; want %+v", sizes, err, want)
	}
	outside := filepath.Join(t.TempDir(), "snapshot-1-nvram")
	writeMigrationFile(t, outside, "x")
	for name, path := range map[string]string{"outside the VM directory": outside, "missing": filepath.Join(dir, "gone"), "the VM directory": dir, "relative": "snapshot-1-nvram"} {
		if got, err := e.MigrationExtraSizes(ctx, vm.ID, []string{path}); err == nil {
			t.Errorf("%s was accepted: %+v", name, got)
		}
	}

	stage := filepath.Join(t.TempDir(), "stage")
	var size int64
	for range 2 {
		if size, err = e.ExportMigrationTree(ctx, vm.ID, tree, stage, "snapshot-1-swtpm"); err != nil {
			t.Fatal(err)
		}
	}
	if info, err := os.Stat(filepath.Join(stage, "snapshot-1-swtpm.tar")); err != nil || info.Size() != size || size == 0 {
		t.Fatalf("archive = %v, %v, reported %d bytes", info, err, size)
	}
	if _, err := os.Lstat(filepath.Join(stage, "snapshot-1-swtpm.tar.part")); !os.IsNotExist(err) {
		t.Fatalf("a partial archive remains: %v", err)
	}
	if _, err := e.ExportMigrationTree(ctx, vm.ID, file, stage, "x"); err == nil {
		t.Error("a file was archived as a tree")
	}
	if _, err := e.ExportMigrationTree(ctx, vm.ID, tree, stage, "../x"); err == nil {
		t.Error("an archive name with a separator was accepted")
	}
	if _, err := e.ExportMigrationTree(ctx, vm.ID, filepath.Dir(outside), stage, "x"); err == nil {
		t.Error("a tree outside the VM directory was archived")
	}

	// The target restores the same tree, with modes, and a retry of the install changes nothing.
	dst := filepath.Join(dir, "restored-swtpm")
	for range 2 {
		if _, err := e.InstallMigrationTree(ctx, vm.ID, stage, "snapshot-1-swtpm", dst); err != nil {
			t.Fatal(err)
		}
	}
	want, err := managedSnapshotManifest(ctx, tree)
	if err != nil {
		t.Fatal(err)
	}
	got, err := managedSnapshotManifest(ctx, dst)
	if err != nil || !snapshotManifestsEqual(got, want) {
		t.Fatalf("restored tree differs from the source: %+v, %v", got, err)
	}
	if info, err := os.Stat(filepath.Join(dst, "tpm2")); err != nil || info.Mode().Perm() != 0750 {
		t.Fatalf("restored directory = %v, %v", info, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".nex-tree-") {
			t.Fatalf("install left %s behind", entry.Name())
		}
	}
	writeMigrationFile(t, filepath.Join(dst, "tpm2", "tpm2-00.permall"), "changed")
	if _, err := e.InstallMigrationTree(ctx, vm.ID, stage, "snapshot-1-swtpm", dst); err == nil {
		t.Error("a destination with other content was accepted")
	}
	if _, err := e.InstallMigrationTree(ctx, vm.ID, stage, "snapshot-1-swtpm", filepath.Join(t.TempDir(), "tree")); err == nil {
		t.Error("a destination outside the VM directory was accepted")
	}

	// An archive that escapes its directory or holds a link installs nothing.
	uid, gid := os.Getuid(), os.Getgid()
	root0 := tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0700, Uid: uid, Gid: gid}
	for name, entry := range map[string]tar.Header{
		"escape":   {Name: "../escape", Typeflag: tar.TypeReg, Mode: 0600, Uid: uid, Gid: gid},
		"absolute": {Name: "/etc/x", Typeflag: tar.TypeReg, Mode: 0600, Uid: uid, Gid: gid},
		"symlink":  {Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc", Uid: uid, Gid: gid},
	} {
		writeMigrationArchive(t, filepath.Join(stage, name+".tar"), root0, entry)
		bad := filepath.Join(dir, "bad-"+name)
		if _, err := e.InstallMigrationTree(ctx, vm.ID, stage, name, bad); err == nil {
			t.Errorf("%s archive was installed", name)
		}
		if _, err := os.Lstat(bad); !os.IsNotExist(err) {
			t.Errorf("%s archive left %s: %v", name, bad, err)
		}
	}

	// Removal is all or nothing, then complete and idempotent.
	if err := e.RemoveMigrationExtras(ctx, vm.ID, []string{tree, outside}); err == nil {
		t.Fatal("a path outside the VM directory was accepted")
	}
	if _, err := os.Lstat(tree); err != nil {
		t.Fatalf("a refused removal deleted the tree: %v", err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if err := e.RemoveMigrationExtras(ctx, vm.ID, []string{link}); err == nil {
		t.Fatal("a symlink was accepted")
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := e.RemoveMigrationExtras(ctx, vm.ID, []string{tree, dst, file, filepath.Join(dir, "absent")}); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{tree, dst, file} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("%s remains: %v", path, err)
		}
	}
	if _, err := os.Lstat(outside); err != nil {
		t.Fatalf("a file outside the VM directory was removed: %v", err)
	}
}
