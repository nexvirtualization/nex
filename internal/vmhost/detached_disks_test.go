// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"golang.org/x/sys/unix"
)

type detachedTestEnv struct {
	stateDir  string
	repoRoot  string
	domainDir string
	repoID    string
	netID     string
	engine    *ManagedEngine
}

func newDetachedFileEnv(t *testing.T, availableBytes uint64) *detachedTestEnv {
	t.Helper()
	stateDir := t.TempDir()
	repoRoot := t.TempDir()
	domainDir := t.TempDir()
	env := &detachedTestEnv{
		stateDir:  stateDir,
		repoRoot:  repoRoot,
		domainDir: domainDir,
		repoID:    "repo-local-1",
		netID:     "net-1",
		engine:    NewManaged(stateDir),
	}
	prevReady := managedStorageReadyFn
	prevTrust := trustedManagedPathFn
	prevKVM := managedKVMDevice
	kvmFile := filepath.Join(t.TempDir(), "kvm")
	if err := os.WriteFile(kvmFile, nil, 0600); err != nil {
		t.Fatal(err)
	}
	managedKVMDevice = kvmFile
	t.Cleanup(func() {
		managedStorageReadyFn = prevReady
		trustedManagedPathFn = prevTrust
		managedKVMDevice = prevKVM
	})
	trustedManagedPathFn = func(string) error { return nil }
	managedStorageReadyFn = func(_ context.Context, s protocol.StorageRegistration, required uint64) (storageAccess, error) {
		if availableBytes < required {
			return storageAccess{}, errors.New("insufficient free storage including reserve")
		}
		path := s.Path
		if path == "" {
			path = repoRoot
		}
		return storageAccess{Path: path, Total: 100 << 30, Available: availableBytes}, nil
	}

	// Fake virsh backed by files in domainDir: <uuid>.xml and <uuid>.state.
	fakeCommand(t, "virsh", `
DIR='`+domainDir+`'
shift 2
cmd="$1"
shift
case "$cmd" in
  list)
    if echo " $* " | grep -q -- " --uuid "; then
      for f in "$DIR"/*.xml; do
        [ -e "$f" ] || continue
        basename "$f" .xml
      done
    else
      for f in "$DIR"/*.xml; do
        [ -e "$f" ] || continue
        sed -n 's:.*<name>\(.*\)</name>.*:\1:p' "$f" | head -n1
      done
    fi
    ;;
  domstate)
    id="$1"
    [ -f "$DIR/$id.state" ] || exit 1
    cat "$DIR/$id.state"
    ;;
  dominfo)
    id="$1"
    [ -f "$DIR/$id.xml" ] || exit 1
    printf 'Autostart:      disable\n'
    ;;
  autostart)
    exit 0
    ;;
  dumpxml)
    id="$1"
    [ -f "$DIR/$id.xml" ] || exit 1
    cat "$DIR/$id.xml"
    ;;
  define)
    [ ! -f "$DIR/block-define" ] || exit 1
    xml="$1"
    id=$(sed -n 's:.*<uuid>\(.*\)</uuid>.*:\1:p' "$xml" | head -n1)
    [ -n "$id" ] || exit 1
    cp "$xml" "$DIR/$id.xml"
    [ -f "$DIR/$id.state" ] || printf 'shut off\n' > "$DIR/$id.state"
    ;;
  undefine)
    id="$1"
    rm -f "$DIR/$id.xml" "$DIR/$id.state"
    ;;
  checkpoint-list)
    printf '\n'
    ;;
  domcapabilities)
    printf '<domainCapabilities><domain>kvm</domain><arch>x86_64</arch><os supported="yes"><enum name="firmware"><value>efi</value></enum></os><devices><tpm supported="yes"><enum name="model"><value>tpm-crb</value></enum><enum name="backendModel"><value>emulator</value></enum><enum name="backendVersion"><value>2.0</value></enum></tpm></devices></domainCapabilities>\n'
    ;;
  *)
    exit 0
    ;;
esac
`)

	// Fake qemu-img: our fake qcow2 files store their JSON metadata directly as file content.
	// When --backing-chain is passed, wrap the entry in a JSON array with "filename" (and
	// optional backing entry if backing-filename is present).
	fakeCommand(t, "qemu-img", `
cmd="$1"
shift
if [ "$cmd" = "info" ]; then
  last=""
  chain=0
  for a in "$@"; do
    if [ "$a" = "--backing-chain" ]; then chain=1; fi
    last="$a"
  done
  [ -f "$last" ] || exit 1
  if [ "$chain" = "1" ]; then
    body=$(cat "$last")
    inner="${body#\{}"
    back=$(printf '%s' "$body" | sed -n 's/.*"backing-filename":"\([^"]*\)".*/\1/p')
    if [ -n "$back" ] && [ -f "$back" ]; then
      bbody=$(cat "$back")
      binner="${bbody#\{}"
      printf '[{"filename":"%s",%s,{"filename":"%s",%s]\n' "$last" "$inner" "$back" "$binner"
    else
      printf '[{"filename":"%s",%s]\n' "$last" "$inner"
    fi
    exit 0
  fi
  cat "$last"
  exit 0
fi
if [ "$cmd" = "create" ]; then
  if [ -n "$VMHOST_TEST_DISK_BYTES" ]; then
    for last do path="$previous"; previous="$last"; done
    printf '{"format":"qcow2","virtual-size":%s}\n' "$VMHOST_TEST_DISK_BYTES" > "$path"
    exit $?
  fi
  echo "unexpected qemu-img create" >&2
  exit 9
fi
exit 0
`)

	mountTestFilesystem(t, "registered")
	storage := protocol.StorageRegistration{ID: env.repoID, ClusterID: "cluster-1", HostID: "host-1", Name: "Local", Path: repoRoot, Kind: protocol.StorageKindLocal}
	applied := storage
	applied.Identity.Local = testFilesystem("registered")
	if err := env.engine.save(managedJournal{
		Command:        protocol.Command{OperationID: "seed-storage", Kind: "storage-register", Storage: &storage},
		AppliedStorage: &applied,
		Result:         protocol.Result{OperationID: "seed-storage", Status: "succeeded", ObservedAt: time.Now().UTC()},
		Stage:          "registered",
	}); err != nil {
		t.Fatal(err)
	}
	netReg := protocol.NetworkRegistration{ID: env.netID, ClusterID: "cluster-1", HostID: "host-1", Name: "br0", Kind: "bridge", Source: "br0"}
	if err := env.engine.save(managedJournal{
		Command: protocol.Command{OperationID: "seed-net", Kind: "network-register", Network: &netReg},
		Result:  protocol.Result{OperationID: "seed-net", Status: "succeeded", ObservedAt: time.Now().UTC()},
		Stage:   "registered",
	}); err != nil {
		t.Fatal(err)
	}
	return env
}

func writeFakeQcow2(t *testing.T, path string, virtualBytes uint64, backing string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0711); err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{"format": "qcow2", "virtual-size": virtualBytes}
	if backing != "" {
		payload["backing-filename"] = backing
	}
	b, _ := json.Marshal(payload)
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}

func (env *detachedTestEnv) writeDomain(t *testing.T, id string, xmlBytes []byte, state string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(env.domainDir, id+".xml"), xmlBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(env.domainDir, id+".state"), []byte(state+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
}

func (env *detachedTestEnv) seedVM(t *testing.T, vm protocol.VMCreateSpec, diskPaths, targets []string, chains [][]string, state string) {
	t.Helper()
	if chains == nil {
		chains = make([][]string, len(diskPaths))
		for i, p := range diskPaths {
			chains[i] = []string{p}
		}
	}
	js, err := env.engine.journals()
	if err != nil {
		t.Fatal(err)
	}
	nets := []protocol.NetworkRegistration{}
	if len(vm.NICs) > 0 {
		n, err := managedNetwork(js, vm.NICs[0].NetworkID)
		if err != nil {
			t.Fatal(err)
		}
		nets = append(nets, n)
	}
	nvram := managedNVRAMPath(vm, diskPaths)
	xmlBytes, err := storageDomainXML(context.Background(), js, vm, nets, diskPaths, targets, "sda", "", "sdb", "", nvram, nil)
	if err != nil {
		t.Fatal(err)
	}
	env.writeDomain(t, vm.ID, xmlBytes, state)
	if err := env.engine.save(managedJournal{
		Command:       protocol.Command{OperationID: "create-" + vm.ID[:8], Kind: "vm-create", VM: &vm},
		Result:        protocol.Result{OperationID: "create-" + vm.ID[:8], Status: "succeeded", ObservedAt: time.Now().UTC()},
		Stage:         "defined",
		Disks:         diskPaths,
		DiskChains:    chains,
		Targets:       targets,
		MediaTarget:   "sda",
		DriversTarget: "sdb",
		Domain:        xmlBytes,
	}); err != nil {
		t.Fatal(err)
	}
}

func testDetachedVMSpec(id, name, repoID string, disks []protocol.VMDisk) protocol.VMCreateSpec {
	return protocol.VMCreateSpec{
		ID: id, ClusterID: "cluster-1", HostID: "host-1", Name: name, GuestOS: "linux",
		CPU:    protocol.VMCPU{Count: 2, Model: "host-model"},
		Memory: protocol.VMMemory{Mode: "maximum", SizeMiB: 1024},
		Disks:  disks,
		Boot:   protocol.VMBoot{Firmware: "bios", Machine: "q35"},
		Folder: protocol.StorageFolder(name, id),
	}
}

// keepFirmware gives two detached disks the firmware files migration retains with originals.
func keepFirmware(t *testing.T, repoRoot, detachedID string) (own, others []string) {
	t.Helper()
	disk, other := DetachedDiskFilePath(repoRoot, detachedID), DetachedDiskFilePath(repoRoot, "fedcba9876543210")
	own, others = []string{disk + ".nvram.fd", disk + ".tpm.img", disk + ".tpm-" + lvmOperationTag("live-move") + ".img"}, []string{other + ".nvram.fd", other + ".tpm.img"}
	for _, path := range append(slices.Clone(own), others...) {
		if err := os.WriteFile(path, []byte("firmware"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return own, others
}

// checkFirmwareKept: the TPM state may be all that unlocks the disk, so only deleting the disk removes it.
func checkFirmwareKept(t *testing.T, files []string) {
	t.Helper()
	for _, path := range files {
		if b, err := os.ReadFile(path); err != nil || string(b) != "firmware" {
			t.Fatalf("attaching the disk changed the firmware kept with it: %q, %v", b, err)
		}
	}
}

func TestRemoveDetachedFirmwareOnlyBesideADetachedDisk(t *testing.T) {
	root := t.TempDir()
	for _, disk := range []string{"nex/vms/example/0123456789abcdef.qcow2", "nex/detached/notes.qcow2"} {
		path := filepath.Join(root, disk)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path+".nvram.fd", nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := RemoveDetachedFirmware(path); err != nil || !fileExists(path+".nvram.fd") {
			t.Fatalf("%s: %v", disk, err)
		}
	}
	disk := DetachedDiskFilePath(root, "0123456789abcdef")
	own, others := keepFirmware(t, root, "0123456789abcdef")
	if err := RemoveDetachedFirmware(disk); err != nil || slices.ContainsFunc(own, fileExists) {
		t.Fatalf("the deleted disk left its firmware behind: %v", err)
	}
	if !fileExists(others[0]) || !fileExists(others[1]) {
		t.Fatal("removed another disk's firmware")
	}
	if err := os.Symlink(root, disk+".tpm.img"); err != nil {
		t.Fatal(err)
	}
	if err := RemoveDetachedFirmware(disk); err == nil || !fileExists(disk+".tpm.img") {
		t.Fatalf("removed something that is no firmware file: %v", err)
	}
}

func TestDetachedDiskFileLifecycleAndZeroFreeSpaceAttach(t *testing.T) {
	const vmAID = "11111111-1111-4111-8111-111111111111"
	const vmBID = "22222222-2222-4222-8222-222222222222"
	const detachedID = "0123456789abcdef"

	// Attaching an existing disk needs no free space.
	env := newDetachedFileEnv(t, 0)
	vmA := testDetachedVMSpec(vmAID, "vm-a", env.repoID, []protocol.VMDisk{
		{StorageID: env.repoID, Name: "os", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 1},
		{StorageID: env.repoID, Name: "data", SizeGiB: 20, Bus: "virtio", Thin: true, BootOrder: 0},
	})
	d0 := filepath.Join(env.repoRoot, "nex/vms", vmA.Folder, "disk-0.qcow2")
	d1 := filepath.Join(env.repoRoot, "nex/vms", vmA.Folder, "disk-1.qcow2")
	writeFakeQcow2(t, d0, 10<<30, "")
	writeFakeQcow2(t, d1, 20<<30, "")
	env.seedVM(t, vmA, []string{d0, d1}, []string{"vda", "vdb"}, nil, "shut off")

	vmB := testDetachedVMSpec(vmBID, "vm-b", env.repoID, []protocol.VMDisk{
		{StorageID: env.repoID, Name: "os", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 1},
	})
	b0 := filepath.Join(env.repoRoot, "nex/vms", vmB.Folder, "disk-0.qcow2")
	writeFakeQcow2(t, b0, 10<<30, "")
	env.seedVM(t, vmB, []string{b0}, []string{"vda"}, nil, "shut off")

	nextA := vmA
	nextA.Disks = []protocol.VMDisk{vmA.Disks[0]}
	nextA.Revision = 1
	detachCmd := protocol.Command{
		OperationID: "op-detach-1",
		Kind:        "vm-update",
		VM:          &nextA,
		DiskDetach:  &protocol.VMDiskDetachRequest{VMID: vmAID, ClusterID: "cluster-1", HostID: "host-1", DiskName: "data", DetachedID: detachedID},
	}
	res, err := env.engine.Execute(context.Background(), detachCmd, nil)
	if err != nil || res.Status != "succeeded" {
		t.Fatalf("detach failed: res=%+v err=%v", res, err)
	}
	detachedPath := DetachedDiskFilePath(env.repoRoot, detachedID)
	if _, err := os.Lstat(d1); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old disk path still exists: %v", err)
	}
	if _, err := os.Lstat(detachedPath); err != nil {
		t.Fatalf("detached disk missing at %s: %v", detachedPath, err)
	}
	// A detached disk belongs to the repository, outside VM A's retained files.
	jDetach, err := env.engine.readJournal("op-detach-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(jDetach.Retained) != 0 {
		t.Fatalf("detach must not record j.Retained: %+v", jDetach.Retained)
	}

	// Retrying the same operation must return its saved result.
	replay, err := env.engine.Execute(context.Background(), detachCmd, nil)
	if err != nil || replay.Status != "succeeded" {
		t.Fatalf("detach replay failed: %+v %v", replay, err)
	}

	// Even delete_disks=true must leave the detached disk intact.
	delCmd := protocol.Command{
		OperationID: "op-del-a",
		Kind:        "vm-delete",
		Delete:      &protocol.VMDeleteRequest{VMID: vmAID, ClusterID: "cluster-1", HostID: "host-1", DeleteDisks: true},
	}
	delRes, err := env.engine.Execute(context.Background(), delCmd, nil)
	if err != nil || delRes.Status != "succeeded" {
		t.Fatalf("vm-delete VM A failed: %+v %v", delRes, err)
	}
	if _, err := os.Lstat(detachedPath); err != nil {
		t.Fatalf("vm-delete on VM A touched detached disk: %v", err)
	}

	listed, err := ListDetachedFilesystemDisks(context.Background(), protocol.StorageRegistration{ID: env.repoID, Kind: protocol.StorageKindLocal}, env.repoRoot)
	if err != nil || len(listed) != 1 || listed[0].ID != detachedID || !listed[0].Attachable || listed[0].SizeGiB != 20 || !listed[0].Thin {
		t.Fatalf("unexpected detached listing: %+v err=%v", listed, err)
	}
	nextB := vmB
	nextB.Disks = append(slices.Clone(vmB.Disks), protocol.VMDisk{StorageID: env.repoID, Name: "attached", SizeGiB: 20, Bus: "virtio", Thin: true, BootOrder: 2})
	nextB.Revision = 1
	attachCmd := protocol.Command{
		OperationID: "op-attach-1",
		Kind:        "vm-update",
		VM:          &nextB,
		DiskAttach: &protocol.VMDiskAttachRequest{
			VMID: vmBID, ClusterID: "cluster-1", HostID: "host-1", StorageID: env.repoID,
			DetachedID: detachedID, SourceIdentity: listed[0].Identity, Name: "attached", Bus: "virtio", BootOrder: 2,
		},
	}
	// Placement must not charge for space the detached disk already occupies.
	if _, err := env.engine.CheckVMPlacement(context.Background(), attachCmd); err != nil {
		t.Fatalf("CheckVMPlacement failed with 0 free space: %v", err)
	}
	own, _ := keepFirmware(t, env.repoRoot, detachedID)
	res, err = env.engine.Execute(context.Background(), attachCmd, nil)
	if err != nil || res.Status != "succeeded" {
		t.Fatalf("attach failed: res=%+v err=%v", res, err)
	}
	checkFirmwareKept(t, own)
	if _, err := os.Lstat(detachedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("detached disk still at source after attach: %v", err)
	}
	b1 := filepath.Join(env.repoRoot, "nex/vms", vmB.Folder, "disk-1.qcow2")
	if _, err := os.Lstat(b1); err != nil {
		t.Fatalf("attached disk not rehomed into VM B prefix: %v", err)
	}

	vmBXML, err := os.ReadFile(filepath.Join(env.domainDir, vmBID+".xml"))
	if err != nil {
		t.Fatal(err)
	}
	guardRoot := t.TempDir()
	if err := os.Symlink(env.stateDir, filepath.Join(guardRoot, JournalDir)); err != nil {
		t.Fatal(err)
	}
	if err := storageGuard(context.Background(), guardRoot, bytes.NewReader(vmBXML), func(context.Context, protocol.StorageRegistration) error { return nil }); err != nil {
		t.Fatalf("StorageGuard rejected VM B after attach: %v", err)
	}
	// A restored source definition can be observed after another VM consumes the detached path.
	writeFakeQcow2(t, d0, 10<<30, "")
	env.writeDomain(t, vmAID, jDetach.Domain, "shut off")
	if err := env.engine.observeDefinition(context.Background(), jDetach, "shut off"); err != nil {
		t.Fatalf("settled source definition depends on the moved disk: %v", err)
	}
}

func TestDetachedDiskRefusals(t *testing.T) {
	const vmID = "33333333-3333-4333-8333-333333333333"
	const detachedID = "abcdef0123456789"

	t.Run("running VM refused for detach", func(t *testing.T) {
		env := newDetachedFileEnv(t, 100<<30)
		vm := testDetachedVMSpec(vmID, "vm-run", env.repoID, []protocol.VMDisk{
			{StorageID: env.repoID, Name: "os", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 1},
			{StorageID: env.repoID, Name: "data", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 0},
		})
		d0 := filepath.Join(env.repoRoot, "nex/vms", vm.Folder, "disk-0.qcow2")
		d1 := filepath.Join(env.repoRoot, "nex/vms", vm.Folder, "disk-1.qcow2")
		writeFakeQcow2(t, d0, 10<<30, "")
		writeFakeQcow2(t, d1, 10<<30, "")
		env.seedVM(t, vm, []string{d0, d1}, []string{"vda", "vdb"}, nil, "running")

		next := vm
		next.Disks = []protocol.VMDisk{vm.Disks[0]}
		next.Revision = 1
		res, err := env.engine.Execute(context.Background(), protocol.Command{
			OperationID: "op-run-detach", Kind: "vm-update", VM: &next,
			DiskDetach: &protocol.VMDiskDetachRequest{VMID: vmID, ClusterID: "cluster-1", HostID: "host-1", DiskName: "data", DetachedID: detachedID},
		}, nil)
		if err != nil || res.Status != "failed" || !strings.Contains(res.Error, "stop the VM") {
			t.Fatalf("expected running VM refusal, got %+v %v", res, err)
		}
	})

	t.Run("only boot-ordered disk refused with exact message", func(t *testing.T) {
		vm := testDetachedVMSpec(vmID, "vm-boot", "repo-1", []protocol.VMDisk{
			{StorageID: "repo-1", Name: "os", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 1},
			{StorageID: "repo-1", Name: "data", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 0},
		})
		next := vm
		next.Disks = vm.Disks[1:]
		if err := validateDetachBootOrder(vm, next, "os"); err == nil || err.Error() != "assign a boot order to another disk or the install media before detaching this disk" {
			t.Fatalf("unexpected boot order error: %v", err)
		}
		vm.Boot.MediaBootOrder, next.Boot.MediaBootOrder = 2, 2
		if err := validateDetachBootOrder(vm, next, "os"); err != nil {
			t.Fatalf("media boot order should allow detach: %v", err)
		}
	})

	t.Run("UEFI Disks[0] cross-repo anchor refused", func(t *testing.T) {
		env := newDetachedFileEnv(t, 100<<30)
		repo2 := protocol.StorageRegistration{ID: "repo-local-2", ClusterID: "cluster-1", HostID: "host-1", Name: "Local2", Path: t.TempDir(), Kind: protocol.StorageKindLocal}
		if err := env.engine.save(managedJournal{
			Command: protocol.Command{OperationID: "seed-storage-2", Kind: "storage-register", Storage: &repo2}, AppliedStorage: &repo2,
			Result: protocol.Result{OperationID: "seed-storage-2", Status: "succeeded", ObservedAt: time.Now().UTC()}, Stage: "registered",
		}); err != nil {
			t.Fatal(err)
		}
		vm := testDetachedVMSpec(vmID, "vm-uefi", env.repoID, []protocol.VMDisk{
			{StorageID: env.repoID, Name: "os", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 1},
			{StorageID: repo2.ID, Name: "data", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 2},
		})
		vm.Boot.Firmware = "uefi"
		d0 := filepath.Join(env.repoRoot, "nex/vms", vm.Folder, "disk-0.qcow2")
		d1 := filepath.Join(repo2.Path, "nex/vms", vm.Folder, "disk-1.qcow2")
		writeFakeQcow2(t, d0, 10<<30, "")
		writeFakeQcow2(t, d1, 10<<30, "")
		env.seedVM(t, vm, []string{d0, d1}, []string{"vda", "vdb"}, nil, "shut off")

		next := vm
		next.Disks = []protocol.VMDisk{vm.Disks[1]}
		next.Revision = 1
		res, err := env.engine.Execute(context.Background(), protocol.Command{
			OperationID: "op-uefi-detach", Kind: "vm-update", VM: &next,
			DiskDetach: &protocol.VMDiskDetachRequest{VMID: vmID, ClusterID: "cluster-1", HostID: "host-1", DiskName: "os", DetachedID: detachedID},
		}, nil)
		if err != nil || res.Status != "failed" || !strings.Contains(res.Error, "firmware and TPM storage") {
			t.Fatalf("expected UEFI anchor refusal, got %+v %v", res, err)
		}
	})

	t.Run("backing chain on detach and attach, symlink, hardlink, non-whole GiB, identity mismatch", func(t *testing.T) {
		env := newDetachedFileEnv(t, 100<<30)
		vm := testDetachedVMSpec(vmID, "vm-chk", env.repoID, []protocol.VMDisk{
			{StorageID: env.repoID, Name: "os", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 1},
			{StorageID: env.repoID, Name: "data", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 2},
		})
		d0 := filepath.Join(env.repoRoot, "nex/vms", vm.Folder, "disk-0.qcow2")
		d1Base := filepath.Join(env.repoRoot, "nex/vms", vm.Folder, "disk-1-base.qcow2")
		d1 := filepath.Join(env.repoRoot, "nex/vms", vm.Folder, "disk-1.qcow2")
		writeFakeQcow2(t, d0, 10<<30, "")
		writeFakeQcow2(t, d1Base, 10<<30, "")
		writeFakeQcow2(t, d1, 10<<30, d1Base)
		env.seedVM(t, vm, []string{d0, d1}, []string{"vda", "vdb"}, [][]string{{d0}, {d1, d1Base}}, "shut off")

		// A snapshot chain prevents detachment.
		nextDetach := vm
		nextDetach.Disks = []protocol.VMDisk{vm.Disks[0]}
		nextDetach.Revision = 1
		res, err := env.engine.Execute(context.Background(), protocol.Command{
			OperationID: "op-chain-detach", Kind: "vm-update", VM: &nextDetach,
			DiskDetach: &protocol.VMDiskDetachRequest{VMID: vmID, ClusterID: "cluster-1", HostID: "host-1", DiskName: "data", DetachedID: detachedID},
		}, nil)
		if err != nil || res.Status != "failed" || res.Error != "this VM's disks have snapshots; delete them before detaching a disk" {
			t.Fatalf("expected backing chain detach refusal, got %+v %v", res, err)
		}

		storage := protocol.StorageRegistration{ID: env.repoID, Kind: protocol.StorageKindLocal, Path: env.repoRoot}
		writeFakeQcow2(t, DetachedDiskFilePath(env.repoRoot, "aaaaaaaaaaaaaaaa"), 10<<30, "/some/base.qcow2")
		if _, err := inspectDetachedDisk(context.Background(), storage, env.repoRoot, "aaaaaaaaaaaaaaaa", ""); err == nil || !strings.Contains(err.Error(), "backing") {
			t.Fatalf("backing file attach not refused: %v", err)
		}
		writeFakeQcow2(t, DetachedDiskFilePath(env.repoRoot, "bbbbbbbbbbbbbbbb"), (10<<30)+512, "")
		if _, err := inspectDetachedDisk(context.Background(), storage, env.repoRoot, "bbbbbbbbbbbbbbbb", ""); err == nil || !strings.Contains(err.Error(), "whole number of GiB") {
			t.Fatalf("non-whole GiB attach not refused: %v", err)
		}
		target := filepath.Join(env.repoRoot, "real.qcow2")
		writeFakeQcow2(t, target, 10<<30, "")
		if err := os.Symlink(target, DetachedDiskFilePath(env.repoRoot, "cccccccccccccccc")); err != nil {
			t.Fatal(err)
		}
		if _, err := inspectDetachedDisk(context.Background(), storage, env.repoRoot, "cccccccccccccccc", ""); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("symlink attach not refused: %v", err)
		}
		hl := DetachedDiskFilePath(env.repoRoot, "dddddddddddddddd")
		if err := os.Link(target, hl); err != nil {
			t.Fatal(err)
		}
		if _, err := inspectDetachedDisk(context.Background(), storage, env.repoRoot, "dddddddddddddddd", ""); err == nil || !strings.Contains(err.Error(), "single-link") {
			t.Fatalf("hardlink attach not refused: %v", err)
		}
		goodPath := DetachedDiskFilePath(env.repoRoot, "eeeeeeeeeeeeeeee")
		writeFakeQcow2(t, goodPath, 10<<30, "")
		if _, err := inspectDetachedDisk(context.Background(), storage, env.repoRoot, "eeeeeeeeeeeeeeee", "wrong-identity"); err == nil || !strings.Contains(err.Error(), "changed since inspection") {
			t.Fatalf("identity mismatch not refused: %v", err)
		}
	})
}

func TestDetachedDiskSharedLVMLifecycleAndNoActiveLeak(t *testing.T) {
	const vg = "nex_0123456789abcdef0123456789abcdef"
	const vmAID = "11111111-1111-4111-8111-111111111111"
	const vmBID = "22222222-2222-4222-8222-222222222222"
	const detachedID = "fedcba9876543210"

	if kind := SharedLVMVolumeKind("nex-detached-" + detachedID); kind != "detached_disk" {
		t.Fatalf("SharedLVMVolumeKind = %q, want detached_disk", kind)
	}

	type fakeLV struct {
		size   uint64
		active bool
		uuid   string
		tags   []string
	}
	var mu sync.Mutex
	lvs := map[string]*fakeLV{
		"nex-" + vmAID + "-disk0": {size: (10 << 30) + (64 << 20), active: false, uuid: "uuid-a0"},
		"nex-" + vmAID + "-disk1": {size: (20 << 30) + (64 << 20), active: false, uuid: "uuid-a1"},
		"nex-" + vmBID + "-disk0": {size: (10 << 30) + (64 << 20), active: false, uuid: "uuid-b0"},
	}
	var lvmCalls []string

	// Directory where fake qemu-img reads JSON metadata keyed by basename(lvPath).
	qemuDir := t.TempDir()
	writeLVImg := func(lvName string, vsize uint64, backing string) {
		writeFakeQcow2(t, filepath.Join(qemuDir, lvName), vsize, backing)
	}
	writeLVImg("nex-detached-"+detachedID, 20<<30, "")

	fakeCommand(t, "qemu-img", `
QDIR='`+qemuDir+`'
cmd="$1"
shift
if [ "$cmd" = "info" ]; then
  last=""
  for a in "$@"; do last="$a"; done
  base=$(basename "$last")
  [ -f "$QDIR/$base" ] || exit 1
  cat "$QDIR/$base"
  exit 0
fi
exit 1
`)

	prevNative := nativeRun
	prevReady := managedStorageReadyFn
	t.Cleanup(func() {
		nativeRun = prevNative
		managedStorageReadyFn = prevReady
	})

	nativeRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		lvmCalls = append(lvmCalls, name+" "+strings.Join(args, " "))
		switch name {
		case "lvs":
			var lines []string
			wantsUUID := slices.Contains(args, "lv_name,lv_size,lv_active_locally,lv_uuid")
			for lvName, lv := range lvs {
				act := "0"
				if lv.active {
					act = "1"
				}
				if wantsUUID {
					lines = append(lines, fmt.Sprintf("%s|%d|%s|%s", lvName, lv.size, act, lv.uuid))
				} else {
					lines = append(lines, fmt.Sprintf("%s|%s", lvName, act))
				}
			}
			return []byte(strings.Join(lines, "\n") + "\n"), nil
		case "lvchange":
			mode := args[1]
			for _, ref := range args[2:] {
				lvName := strings.TrimPrefix(ref, vg+"/")
				lv, ok := lvs[lvName]
				if !ok {
					return nil, errors.New("lv not found: " + lvName)
				}
				lv.active = mode != "n"
			}
			return nil, nil
		case "lvrename":
			if args[0] != vg {
				return nil, errors.New("wrong vg")
			}
			oldName, newName := args[1], args[2]
			lv, ok := lvs[oldName]
			if !ok {
				return nil, errors.New("source lv missing")
			}
			if lv.active {
				return nil, errors.New("refusing lvrename on active LV")
			}
			if _, exists := lvs[newName]; exists {
				return nil, errors.New("dest lv exists")
			}
			delete(lvs, oldName)
			lvs[newName] = lv
			return nil, nil
		default:
			return nil, fmt.Errorf("unexpected nativeRun: %s %v", name, args)
		}
	}

	storage := protocol.StorageRegistration{
		ID: "repo-lvm", ClusterID: "cluster-1", HostID: "host-1", Kind: protocol.StorageKindISCSI,
		Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: vg}},
	}
	managedStorageReadyFn = func(context.Context, protocol.StorageRegistration, uint64) (storageAccess, error) {
		return storageAccess{Path: "/dev/" + vg, Total: 100 << 30, Available: 0}, nil
	}

	lvs["nex-"+vmAID+"-disk1"].active = true
	detachMove := managedDiskMove{
		Source: lvmVolumePath(vg, "nex-"+vmAID+"-disk1"),
		Dest:   DetachedLVMVolumePath(vg, detachedID),
		Kind:   "detach",
	}
	if err := moveManagedDisk(context.Background(), nil, storage.ID, detachMove); err != nil {
		t.Fatalf("LVM detach move failed: %v", err)
	}
	lv := lvs["nex-detached-"+detachedID]
	if lv == nil || lv.active || len(lv.tags) != 0 {
		t.Fatalf("detached LV state wrong: %+v", lv)
	}
	for _, call := range lvmCalls {
		if strings.Contains(call, "--addtag") {
			t.Fatalf("unexpected LVM tag command: %s", call)
		}
	}

	// Detached volumes stay out of the VM volume list.
	vmVols, err := ListSharedLVMVolumes(context.Background(), vg)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range vmVols {
		if strings.Contains(p, "nex-detached-") {
			t.Fatalf("ListSharedLVMVolumes included detached LV: %v", vmVols)
		}
	}

	// ListDetachedSharedLVMDisks derives size_gib from lv_size >> 30 without activating the LV.
	lvmCalls = nil
	detachedList, err := ListDetachedSharedLVMDisks(context.Background(), storage)
	if err != nil || len(detachedList) != 1 || detachedList[0].ID != detachedID || detachedList[0].SizeGiB != 20 || detachedList[0].SizeBytes != (20<<30)+(64<<20) || detachedList[0].Identity != "uuid-a1" || detachedList[0].Thin || !detachedList[0].Attachable {
		t.Fatalf("unexpected ListDetachedSharedLVMDisks: %+v err=%v", detachedList, err)
	}
	for _, call := range lvmCalls {
		if strings.HasPrefix(call, "lvchange") {
			t.Fatalf("listing detached LVs activated an LV: %s", call)
		}
	}

	// Inspection must deactivate the LV even when it rejects a backing file.
	writeLVImg("nex-detached-"+detachedID, 20<<30, "/dev/"+vg+"/some-backing")
	if _, err := InspectDetachedDiskForStorage(context.Background(), storage, detachedID, "uuid-a1"); err == nil {
		t.Fatal("expected refusal for backing-chain detached LV")
	}
	if lv.active {
		t.Fatal("failed attach inspection leaked an active nex-detached-* LV!")
	}

	// Successful inspection also leaves the LV inactive.
	writeLVImg("nex-detached-"+detachedID, 20<<30, "")
	inspected, err := InspectDetachedDiskForStorage(context.Background(), storage, detachedID, "uuid-a1")
	if err != nil || inspected.SizeGiB != 20 || inspected.Thin {
		t.Fatalf("InspectDetachedDiskForStorage failed: %+v err=%v", inspected, err)
	}
	if lv.active {
		t.Fatal("inspectDetachedDisk left detached LV active after returning")
	}

	// observeDefinition needs the renamed LV active after attachment.
	attachMove := managedDiskMove{
		Source: DetachedLVMVolumePath(vg, detachedID),
		Dest:   lvmVolumePath(vg, "nex-"+vmBID+"-disk1"),
		Kind:   "attach",
	}
	if err := moveManagedDisk(context.Background(), nil, storage.ID, attachMove); err != nil {
		t.Fatalf("LVM attach move failed: %v", err)
	}
	if lvs["nex-detached-"+detachedID] != nil {
		t.Fatal("source detached LV still present after attach")
	}
	dstLV := lvs["nex-"+vmBID+"-disk1"]
	if dstLV == nil || !dstLV.active {
		t.Fatalf("dest LV not present/active after attach move: %+v", dstLV)
	}
	// Recovery uses LV existence at both paths to detect a completed move.
	existsSrc, err := lvmVolumeExists(context.Background(), attachMove.Source)
	if err != nil || existsSrc {
		t.Fatalf("lvmVolumeExists(src) = %v, %v", existsSrc, err)
	}
	existsDst, err := lvmVolumeExists(context.Background(), attachMove.Dest)
	if err != nil || !existsDst {
		t.Fatalf("lvmVolumeExists(dst) = %v, %v", existsDst, err)
	}
}

func TestDetachedDiskCrashRecovery(t *testing.T) {
	const vmID = "44444444-4444-4444-8444-444444444444"
	const detachedID = "1234567890abcdef"

	t.Run("detach interrupted after virsh define before rename rolls forward in reconcile and ReconcileRemoteVMUpdate", func(t *testing.T) {
		for _, remote := range []bool{false, true} {
			name := "local-reconcile"
			if remote {
				name = "remote-reconcile"
			}
			t.Run(name, func(t *testing.T) {
				env := newDetachedFileEnv(t, 100<<30)
				if remote {
					prevMountRoot := storageMountRoot
					storageMountRoot = t.TempDir()
					t.Cleanup(func() { storageMountRoot = prevMountRoot })
					env.repoRoot = filepath.Join(storageMountRoot, env.repoID)
					if err := os.MkdirAll(env.repoRoot, 0711); err != nil {
						t.Fatal(err)
					}
					reqNFS := protocol.StorageRegistration{
						ID: env.repoID, ClusterID: "cluster-1", HostID: "host-1", Name: "NFS", Kind: protocol.StorageKindNFS,
						Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "192.0.2.20", Export: "/srv/nfs"}},
					}
					appliedNFS := reqNFS
					appliedNFS.Path, appliedNFS.Generation = env.repoRoot, 1
					if err := env.engine.save(managedJournal{
						Command: protocol.Command{OperationID: "seed-storage", Kind: "storage-register", Storage: &reqNFS}, AppliedStorage: &appliedNFS,
						Result: protocol.Result{OperationID: "seed-storage", Status: "succeeded", ObservedAt: time.Now().UTC()}, Stage: "registered",
					}); err != nil {
						t.Fatal(err)
					}
				}
				vm := testDetachedVMSpec(vmID, "vm-crash-d", env.repoID, []protocol.VMDisk{
					{StorageID: env.repoID, Name: "os", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 1},
					{StorageID: env.repoID, Name: "data", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 0},
				})
				d0 := filepath.Join(env.repoRoot, "nex/vms", vm.Folder, "disk-0.qcow2")
				d1 := filepath.Join(env.repoRoot, "nex/vms", vm.Folder, "disk-1.qcow2")
				writeFakeQcow2(t, d0, 10<<30, "")
				writeFakeQcow2(t, d1, 10<<30, "")
				env.seedVM(t, vm, []string{d0, d1}, []string{"vda", "vdb"}, nil, "shut off")

				next := vm
				next.Disks = []protocol.VMDisk{vm.Disks[0]}
				next.Revision = 1
				js, _ := env.engine.journals()
				nextXML, err := storageDomainXML(context.Background(), js, next, nil, []string{d0}, []string{"vda"}, "sda", "", "sdb", "", "", nil)
				if err != nil {
					t.Fatal(err)
				}
				// The crash falls between virsh define and the disk rename.
				env.writeDomain(t, vmID, nextXML, "shut off")
				detachedPath := DetachedDiskFilePath(env.repoRoot, detachedID)
				interrupted := managedJournal{
					Command: protocol.Command{
						OperationID: "op-crash-detach", Kind: "vm-update", VM: &next,
						DiskDetach: &protocol.VMDiskDetachRequest{VMID: vmID, ClusterID: "cluster-1", HostID: "host-1", DiskName: "data", DetachedID: detachedID},
					},
					Result:        protocol.Result{OperationID: "op-crash-detach", Status: "needs_attention", Error: "interrupted", ObservedAt: time.Now().UTC().Add(-2 * time.Minute)},
					Stage:         "detaching",
					Disks:         []string{d0},
					DiskChains:    [][]string{{d0}},
					Targets:       []string{"vda"},
					MediaTarget:   "sda",
					DriversTarget: "sdb",
					Domain:        nextXML,
					RehomedDisks:  []managedDiskMove{{Source: d1, Dest: detachedPath, Kind: "detach"}},
				}
				if err := env.engine.save(interrupted); err != nil {
					t.Fatal(err)
				}
				// The definition alone cannot prove the disk moved.
				if err := env.engine.observeDefinition(context.Background(), interrupted, "shut off"); err == nil {
					t.Fatal("observeDefinition allowed defined before detach move completed")
				}
				if remote {
					if err := env.engine.ReconcileRemoteVMUpdate(context.Background(), func(context.Context, protocol.VMCreateSpec) error { return nil }); err != nil {
						t.Fatal(err)
					}
				} else {
					res, err := env.engine.Execute(context.Background(), interrupted.Command, nil)
					if err != nil || res.Status != "succeeded" {
						t.Fatalf("reconcile failed: %+v %v", res, err)
					}
				}
				got, err := env.engine.readJournal("op-crash-detach.json")
				if err != nil || got.Result.Status != "succeeded" || got.Stage != "defined" {
					t.Fatalf("expected rolled-forward succeeded journal, got %+v err=%v", got, err)
				}
				if _, err := os.Lstat(d1); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("source still present after roll-forward: %v", err)
				}
				if _, err := os.Lstat(detachedPath); err != nil {
					t.Fatalf("detached file missing after roll-forward: %v", err)
				}
			})
		}
	})

	for _, nfs := range []bool{false, true} {
		t.Run(fmt.Sprintf("attach interrupted after move before virsh define blocks updateProvenUnapplied and rolls forward, NFS %v", nfs), func(t *testing.T) {
			env := newDetachedFileEnv(t, 100<<30)
			vm := testDetachedVMSpec(vmID, "vm-crash-a", env.repoID, []protocol.VMDisk{
				{StorageID: env.repoID, Name: "os", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 1},
			})
			d0 := filepath.Join(env.repoRoot, "nex/vms", vm.Folder, "disk-0.qcow2")
			d1 := filepath.Join(env.repoRoot, "nex/vms", vm.Folder, "disk-1.qcow2")
			writeFakeQcow2(t, d0, 10<<30, "")
			env.seedVM(t, vm, []string{d0}, []string{"vda"}, nil, "shut off")

			// The move completed before the VM definition was applied, or on NFS left both names.
			detachedPath := DetachedDiskFilePath(env.repoRoot, detachedID)
			writeFakeQcow2(t, detachedPath, 20<<30, "")
			if nfs {
				setForTest(t, &renameat2, func(int, string, int, string, uint) error { return unix.EINVAL })
				if err := os.Link(detachedPath, d1); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Rename(detachedPath, d1); err != nil {
				t.Fatal(err)
			}

			next := vm
			next.Disks = append(slices.Clone(vm.Disks), protocol.VMDisk{StorageID: env.repoID, Name: "extra", SizeGiB: 20, Bus: "virtio", Thin: true, BootOrder: 2})
			next.Revision = 1
			js, _ := env.engine.journals()
			nextXML, err := storageDomainXML(context.Background(), js, next, nil, []string{d0, d1}, []string{"vda", "vdb"}, "sda", "", "sdb", "", "", nil)
			if err != nil {
				t.Fatal(err)
			}
			interrupted := managedJournal{
				Command: protocol.Command{
					OperationID: "op-crash-attach", Kind: "vm-update", VM: &next,
					DiskAttach: &protocol.VMDiskAttachRequest{VMID: vmID, ClusterID: "cluster-1", HostID: "host-1", StorageID: env.repoID, DetachedID: detachedID, Name: "extra", Bus: "virtio", BootOrder: 2},
				},
				Result:        protocol.Result{OperationID: "op-crash-attach", Status: "needs_attention", Error: "interrupted", ObservedAt: time.Now().UTC().Add(-2 * time.Minute)},
				Stage:         "allocating",
				Disks:         []string{d0, d1},
				DiskChains:    [][]string{{d0}, {d1}},
				Targets:       []string{"vda", "vdb"},
				MediaTarget:   "sda",
				DriversTarget: "sdb",
				Domain:        nextXML,
				RehomedDisks:  []managedDiskMove{{Source: detachedPath, Dest: d1, Kind: "attach"}},
			}
			if err := env.engine.save(interrupted); err != nil {
				t.Fatal(err)
			}
			js, _ = env.engine.journals()
			// The move to d1 rules out treating this update as unapplied.
			if updateProvenUnapplied(context.Background(), js, interrupted) {
				t.Fatal("updateProvenUnapplied returned true after disk already moved")
			}
			own, _ := keepFirmware(t, env.repoRoot, detachedID)
			res, err := env.engine.Execute(context.Background(), interrupted.Command, nil)
			if err != nil || res.Status != "succeeded" {
				t.Fatalf("attach roll-forward failed: %+v %v", res, err)
			}
			checkFirmwareKept(t, own)
		})
	}
}

func TestDetachedFileIdentityStableAcrossSharedMounts(t *testing.T) {
	const detachedID = "0123456789abcdef"
	nfs := protocol.StorageRegistration{
		ID: "repo-nfs", Kind: protocol.StorageKindNFS, Generation: 1,
		Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "192.0.2.20", Export: "/srv/nfs"}},
	}
	smb := protocol.StorageRegistration{
		ID: "repo-smb", Kind: protocol.StorageKindSMB, Generation: 1,
		Source: protocol.StorageSource{SMB: &protocol.SMBStorageSource{Server: "192.0.2.21", Share: "vms"}},
	}
	local := protocol.StorageRegistration{ID: "repo-local", Kind: protocol.StorageKindLocal, Generation: 1, Path: "/var/lib/libvirt/images"}

	hostA := &syscall.Stat_t{Dev: 42, Ino: 9001, Mode: 0100600, Size: 4096, Mtim: syscall.Timespec{Sec: 1700000000, Nsec: 123}, Ctim: syscall.Timespec{Sec: 1700000001, Nsec: 1}}
	hostB := &syscall.Stat_t{Dev: 99, Ino: 9001, Mode: 0100644, Size: 4096, Mtim: syscall.Timespec{Sec: 1700000000, Nsec: 123}, Ctim: syscall.Timespec{Sec: 1700000002, Nsec: 9}}
	changed := &syscall.Stat_t{Dev: 99, Ino: 9002, Mode: 0100644, Size: 4096, Mtim: syscall.Timespec{Sec: 1700000000, Nsec: 123}}

	for _, repo := range []protocol.StorageRegistration{nfs, smb} {
		idA := detachedFileIdentityFromStat(repo, detachedID, hostA)
		idB := detachedFileIdentityFromStat(repo, detachedID, hostB)
		if idA != idB {
			t.Fatalf("%s identity differed across hosts with different st.Dev/st.Mode: %s vs %s", repo.Kind, idA, idB)
		}
		if detachedFileIdentityFromStat(repo, detachedID, changed) == idA {
			t.Fatalf("%s identity failed to change when inode changed", repo.Kind)
		}
	}
	if detachedFileIdentityFromStat(local, detachedID, hostA) == detachedFileIdentityFromStat(local, detachedID, hostB) {
		t.Fatal("local repository identity should still include host-local stat fields")
	}
}

func TestDetachedDiskReviewRegressions(t *testing.T) {
	const vmA = "11111111-1111-4111-8111-111111111111"
	const vmB = "22222222-2222-4222-8222-222222222222"
	const detachedID = "abcdef0123456789"

	t.Run("detaching last remote disk stays remote for promotion and local promote rolls forward", func(t *testing.T) {
		env := newDetachedFileEnv(t, 100<<30)
		prevMountRoot := storageMountRoot
		storageMountRoot = t.TempDir()
		t.Cleanup(func() { storageMountRoot = prevMountRoot })
		nfsRoot := filepath.Join(storageMountRoot, "repo-nfs")
		if err := os.MkdirAll(nfsRoot, 0711); err != nil {
			t.Fatal(err)
		}
		reqNFS := protocol.StorageRegistration{
			ID: "repo-nfs", ClusterID: "cluster-1", HostID: "host-1", Name: "NFS", Kind: protocol.StorageKindNFS,
			Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "192.0.2.20", Export: "/srv/nfs"}},
		}
		appliedNFS := reqNFS
		appliedNFS.Path, appliedNFS.Generation = nfsRoot, 1
		if err := env.engine.save(managedJournal{
			Command: protocol.Command{OperationID: "seed-nfs", Kind: "storage-register", Storage: &reqNFS}, AppliedStorage: &appliedNFS,
			Result: protocol.Result{OperationID: "seed-nfs", Status: "succeeded", ObservedAt: time.Now().UTC()}, Stage: "registered",
		}); err != nil {
			t.Fatal(err)
		}
		vm := testDetachedVMSpec(vmA, "vm-mixed", env.repoID, []protocol.VMDisk{
			{StorageID: env.repoID, Name: "os", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 1},
			{StorageID: "repo-nfs", Name: "shared-data", SizeGiB: 20, Bus: "virtio", Thin: true, BootOrder: 0},
		})
		dLocal := filepath.Join(env.repoRoot, "nex/vms", vm.Folder, "disk-0.qcow2")
		dNFS := filepath.Join(nfsRoot, "nex/vms", vm.Folder, "disk-0.qcow2")
		writeFakeQcow2(t, dLocal, 10<<30, "")
		writeFakeQcow2(t, dNFS, 20<<30, "")
		env.seedVM(t, vm, []string{dLocal, dNFS}, []string{"vda", "vdb"}, nil, "shut off")

		next := vm
		next.Disks = []protocol.VMDisk{vm.Disks[0]}
		next.Revision = 1
		detaching := managedJournal{
			Command: protocol.Command{
				OperationID: "op-detach-remote", Kind: "vm-update", VM: &next,
				DiskDetach: &protocol.VMDiskDetachRequest{VMID: vmA, ClusterID: "cluster-1", HostID: "host-1", DiskName: "shared-data", DetachedID: detachedID},
			},
			Result:       protocol.Result{OperationID: "op-detach-remote", Status: "needs_attention", ObservedAt: time.Now().UTC().Add(-2 * time.Minute)},
			Stage:        "detaching",
			RehomedDisks: []managedDiskMove{{Source: dNFS, Dest: DetachedDiskFilePath(nfsRoot, detachedID), Kind: "detach"}},
		}
		js, _ := env.engine.journals()
		if !promotionUsesRemoteStorage(js, detaching) {
			t.Fatal("promotionUsesRemoteStorage returned false when detaching a VM's last remote disk")
		}

		// Local storage lets promote recover an attach interrupted during allocation.
		vmLocal := testDetachedVMSpec(vmB, "vm-local-promote", env.repoID, []protocol.VMDisk{
			{StorageID: env.repoID, Name: "os", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 1},
		})
		b0 := filepath.Join(env.repoRoot, "nex/vms", vmLocal.Folder, "disk-0.qcow2")
		b1 := filepath.Join(env.repoRoot, "nex/vms", vmLocal.Folder, "disk-1.qcow2")
		writeFakeQcow2(t, b0, 10<<30, "")
		env.seedVM(t, vmLocal, []string{b0}, []string{"vda"}, nil, "shut off")
		detachedLocal := DetachedDiskFilePath(env.repoRoot, detachedID)
		writeFakeQcow2(t, detachedLocal, 20<<30, "")
		nextLocal := vmLocal
		nextLocal.Disks = append(slices.Clone(vmLocal.Disks), protocol.VMDisk{StorageID: env.repoID, Name: "extra", SizeGiB: 20, Bus: "virtio", Thin: true, BootOrder: 2})
		nextLocal.Revision = 1
		js, _ = env.engine.journals()
		nextXML, err := storageDomainXML(context.Background(), js, nextLocal, nil, []string{b0, b1}, []string{"vda", "vdb"}, "sda", "", "sdb", "", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		localInterrupted := managedJournal{
			Command: protocol.Command{
				OperationID: "op-local-promote-attach", Kind: "vm-update", VM: &nextLocal,
				DiskAttach: &protocol.VMDiskAttachRequest{VMID: vmB, ClusterID: "cluster-1", HostID: "host-1", StorageID: env.repoID, DetachedID: detachedID, Name: "extra", Bus: "virtio", BootOrder: 2},
			},
			Result:        protocol.Result{OperationID: "op-local-promote-attach", Status: "needs_attention", Error: "interrupted", ObservedAt: time.Now().UTC().Add(-2 * time.Minute)},
			Stage:         "allocating",
			Disks:         []string{b0, b1},
			DiskChains:    [][]string{{b0}, {b1}},
			Targets:       []string{"vda", "vdb"},
			MediaTarget:   "sda",
			DriversTarget: "sdb",
			Domain:        nextXML,
			RehomedDisks:  []managedDiskMove{{Source: detachedLocal, Dest: b1, Kind: "attach"}},
		}
		if err := env.engine.save(localInterrupted); err != nil {
			t.Fatal(err)
		}
		js, _ = env.engine.journals()
		promoted := env.engine.promote(context.Background(), js, map[string]bool{})
		var found *managedJournal
		for i := range promoted {
			if promoted[i].Command.OperationID == "op-local-promote-attach" {
				found = &promoted[i]
				break
			}
		}
		if found == nil || found.Result.Status != "succeeded" || found.Stage != "defined" {
			t.Fatalf("local promote() did not roll forward interrupted attach: %+v", found)
		}
	})

	t.Run("local attach refuses stealing detached disk claimed by unresolved local journal", func(t *testing.T) {
		env := newDetachedFileEnv(t, 100<<30)
		specA := testDetachedVMSpec(vmA, "vm-claim-a", env.repoID, []protocol.VMDisk{
			{StorageID: env.repoID, Name: "os", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 1},
		})
		specB := testDetachedVMSpec(vmB, "vm-claim-b", env.repoID, []protocol.VMDisk{
			{StorageID: env.repoID, Name: "os", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 1},
		})
		a0 := filepath.Join(env.repoRoot, "nex/vms", specA.Folder, "disk-0.qcow2")
		b0 := filepath.Join(env.repoRoot, "nex/vms", specB.Folder, "disk-0.qcow2")
		writeFakeQcow2(t, a0, 10<<30, "")
		writeFakeQcow2(t, b0, 10<<30, "")
		env.seedVM(t, specA, []string{a0}, []string{"vda"}, nil, "shut off")
		env.seedVM(t, specB, []string{b0}, []string{"vda"}, nil, "shut off")

		detachedPath := DetachedDiskFilePath(env.repoRoot, detachedID)
		writeFakeQcow2(t, detachedPath, 20<<30, "")

		nextA := specA
		nextA.Disks = append(slices.Clone(specA.Disks), protocol.VMDisk{StorageID: env.repoID, Name: "extra", SizeGiB: 20, Bus: "virtio", Thin: true, BootOrder: 2})
		nextA.Revision = 1
		if err := env.engine.save(managedJournal{
			Command: protocol.Command{
				OperationID: "op-claim-a", Kind: "vm-update", VM: &nextA,
				DiskAttach: &protocol.VMDiskAttachRequest{VMID: vmA, ClusterID: "cluster-1", HostID: "host-1", StorageID: env.repoID, DetachedID: detachedID, Name: "extra", Bus: "virtio", BootOrder: 2},
			},
			Result: protocol.Result{OperationID: "op-claim-a", Status: "pending", ObservedAt: time.Now().UTC()},
			Stage:  "allocating",
		}); err != nil {
			t.Fatal(err)
		}

		nextB := specB
		nextB.Disks = append(slices.Clone(specB.Disks), protocol.VMDisk{StorageID: env.repoID, Name: "extra", SizeGiB: 20, Bus: "virtio", Thin: true, BootOrder: 2})
		nextB.Revision = 1
		attachB := protocol.Command{
			OperationID: "op-claim-b", Kind: "vm-update", VM: &nextB,
			DiskAttach: &protocol.VMDiskAttachRequest{VMID: vmB, ClusterID: "cluster-1", HostID: "host-1", StorageID: env.repoID, DetachedID: detachedID, Name: "extra", Bus: "virtio", BootOrder: 2},
		}
		if _, err := env.engine.CheckVMPlacement(context.Background(), attachB); err == nil || !strings.Contains(err.Error(), "claimed by an in-progress VM operation") {
			t.Fatalf("CheckVMPlacement did not refuse claimed detached disk: %v", err)
		}
		res, err := env.engine.Execute(context.Background(), attachB, nil)
		if err == nil && res.Status == "succeeded" {
			t.Fatalf("Execute allowed stealing claimed local detached disk: %+v", res)
		}
		if !strings.Contains(res.Error, "claimed by an in-progress VM operation") {
			t.Fatalf("unexpected Execute error: %+v %v", res, err)
		}
	})
}
