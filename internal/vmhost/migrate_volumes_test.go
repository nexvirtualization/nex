// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// Copying a VM's disks onto the cluster's shared LVM: the layers become volumes named as Nex names
// them, the receiver makes them, and a failed move removes them again.

func migrationLVMRegistration() protocol.StorageRegistration {
	s := sharedLVMTestRegistration()
	s.Name = "San"
	return s
}

func TestMigrationChainTargetsNamesVolumesAsNexDoes(t *testing.T) {
	vm := managedTestVM()
	vm.Folder = protocol.StorageFolder(vm.Name, vm.ID)
	s := migrationLVMRegistration()
	dir := "/srv/nex/s/nex/vms/" + vm.Folder + "/"
	overlay, err := snapshotOverlayPath("/dev/"+lvmTestVG, vm.ID, "snap-op-1", "vda")
	if err != nil {
		t.Fatal(err)
	}
	got, err := MigrationChainTargets(s, vm, 0, []string{dir + "snapshot-snap-op-1-vda.qcow2", dir + "disk-0.qcow2"})
	if want := []string{overlay, lvmVolumePath(lvmTestVG, lvmDiskName(vm.ID, 0))}; err != nil || !slices.Equal(got, want) {
		t.Fatalf("snapshot chain = %q, %v; want %q", got, err, want)
	}
	// A layer Core did not name keeps a name of its own, and the disk's own image keeps the disk's.
	got, err = MigrationChainTargets(s, vm, 1, []string{dir + "disk-1.qcow2", dir + "template.qcow2"})
	if want := []string{lvmVolumePath(lvmTestVG, lvmDiskName(vm.ID, 1)), lvmVolumePath(lvmTestVG, lvmVolumeName(vm.ID, "disk1-layer1"))}; err != nil || !slices.Equal(got, want) {
		t.Fatalf("plain chain = %q, %v; want %q", got, err, want)
	}
	if _, err = MigrationChainTargets(s, vm, 0, []string{dir + "snapshot-a-vda.qcow2", dir + "other/snapshot-a-vda.qcow2"}); err == nil {
		t.Fatal("two layers naming one volume were accepted")
	}
	for name, call := range map[string]func() ([]string, error){
		"bad VM": func() ([]string, error) {
			return MigrationChainTargets(s, protocol.VMCreateSpec{ID: "x"}, 0, []string{dir + "disk-0.qcow2"})
		},
		"bad index": func() ([]string, error) { return MigrationChainTargets(s, vm, 99, []string{dir + "disk-0.qcow2"}) },
		"no layers": func() ([]string, error) { return MigrationChainTargets(s, vm, 0, nil) },
	} {
		if paths, err := call(); err == nil {
			t.Errorf("%s was accepted: %q", name, paths)
		}
	}
	// A file repository keeps MigrationDiskPaths' layout, in the VM's recorded folder: a VM renamed
	// since it was made keeps the folder name on the repository it moves to.
	local := protocol.StorageRegistration{ID: "s", Name: "Local", Path: "/srv/nex/s", Kind: protocol.StorageKindLocal}
	vm.Name = "renamed"
	want := []string{"/srv/nex/s/nex/vms/guest-12345678-1234-4234-8234-123456789012/disk-0.qcow2", "/srv/nex/s/nex/vms/guest-12345678-1234-4234-8234-123456789012/disk-0.layer-1.qcow2"}
	if got, err = MigrationChainTargets(local, vm, 0, []string{"/a", "/b"}); err != nil || !slices.Equal(got, want) {
		t.Fatalf("file chain = %q, %v; want %q", got, err, want)
	}
	vm.Folder = ""
	if got, err = MigrationChainTargets(local, vm, 0, []string{"/a"}); err == nil {
		t.Fatalf("a VM without a recorded folder got file targets %q", got)
	}
}

func TestMigrationFirmwarePaths(t *testing.T) {
	vm := managedTestVM()
	vm.Boot.Firmware, vm.Boot.TPM = "uefi", protocol.TPM20
	nvram, tpm := MigrationFirmwarePaths(vm, lvmVolumePath(lvmTestVG, lvmDiskName(vm.ID, 0)))
	if nvram != lvmVolumePath(lvmTestVG, lvmNVRAMName(vm.ID)) || tpm != lvmVolumePath(lvmTestVG, lvmVolumeName(vm.ID, "tpm")) {
		t.Fatalf("firmware volumes = %q, %q", nvram, tpm)
	}
	dir := filepath.Join("/srv", protocol.NexShareVMsDir, vm.Folder)
	if nvram, tpm = MigrationFirmwarePaths(vm, filepath.Join(dir, "disk-0.qcow2")); nvram != filepath.Join(dir, "nvram.fd") || tpm != filepath.Join(dir, "tpm.img") {
		t.Fatalf("file storage firmware = %q, %q", nvram, tpm)
	}
	vm.Boot.Firmware, vm.Boot.TPM = "bios", protocol.TPMNone
	if nvram, tpm = MigrationFirmwarePaths(vm, filepath.Join(dir, "disk-0.qcow2")); nvram != "" || tpm != "" {
		t.Fatalf("a VM without firmware state has firmware %q, %q", nvram, tpm)
	}
}

func TestDiskTransferNewVolumeAllowed(t *testing.T) {
	vm := managedTestVM()
	repositories := []protocol.StorageRegistration{migrationLVMRegistration()}
	ok := lvmVolumePath(lvmTestVG, lvmDiskName(vm.ID, 0))
	if s, err := DiskTransferNewVolumeAllowed(repositories, ok); err != nil || s.ID != migrationLVMRegistration().ID {
		t.Fatalf("a Nex volume of the registered group was refused: %v", err)
	}
	for _, target := range []string{
		"/dev/other_group/nex-" + vm.ID + "-disk0",
		"/dev/" + lvmTestVG + "/not-a-nex-volume",
		"/srv/nex/s/nex/vms/" + vm.Folder + "/disk-0.qcow2",
	} {
		if _, err := DiskTransferNewVolumeAllowed(repositories, target); err == nil {
			t.Errorf("%s was allowed as a new volume", target)
		}
	}
}

// A transfer's volume is made by its own lvcreate and recorded with its lv_uuid. A recorded volume
// is held again after a restart only while it is still that volume; one nobody recorded, or one made
// again under the recorded name, is refused and removed by nothing.
func TestTakeDiskTransferVolumeHoldsOnlyItsOwnVolume(t *testing.T) {
	vm := managedTestVM()
	name := lvmDiskName(vm.ID, 0)
	volumes := map[string]bool{}
	calls := fakeLVM(t, volumes)
	fakeCommand(t, "qemu-img", `echo '{"required": 393216, "fully-allocated": 10739318784}'`)
	path := lvmVolumePath(lvmTestVG, name)
	acquire := testAcquisition()
	if err := TakeDiskTransferVolume(context.Background(), acquire, path, 10<<30); err != nil || !volumes[name] {
		t.Fatalf("make = %v, volumes %v", err, volumes)
	}
	if want := "lvcreate --yes --activate ey --size 10741612544b --name " + name + " " + lvmTestVG; !slices.Contains(*calls, want) {
		t.Fatalf("lvm calls = %v, want %q", *calls, want)
	}
	if owned, recorded := acquire.Recorded(path); !recorded || owned.VolumeUUID != fakeLVMUUIDs[name] {
		t.Fatalf("recorded %+v, want lv_uuid %s", *acquire.Owned, fakeLVMUUIDs[name])
	}
	// A volume this transfer recorded is held again, since a restart of the host deactivates it.
	volumes[name] = false
	if err := TakeDiskTransferVolume(context.Background(), acquire, path, 10<<30); err != nil || !volumes[name] || len(*acquire.Owned) != 1 {
		t.Fatalf("again = %v, volumes %v, owned %+v", err, volumes, *acquire.Owned)
	}
	// One nobody recorded is never taken over, even when this transfer made it before it stopped.
	if err := TakeDiskTransferVolume(context.Background(), testAcquisition(), path, 10<<30); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("an unrecorded volume was reused: %v", err)
	}
	// Nor one made again under the recorded name, and abort leaves it.
	fakeLVMUUIDs[name] = "another"
	volumes[name] = false
	if err := TakeDiskTransferVolume(context.Background(), acquire, path, 10<<30); err == nil || volumes[name] {
		t.Fatalf("a volume made again under its name was held: %v, volumes %v", err, volumes)
	}
	if err := RemoveOwned(context.Background(), (*acquire.Owned)[0]); err != nil || !slices.Contains(slices.Collect(maps.Keys(volumes)), name) {
		t.Fatalf("removing a recorded name another volume took = %v, volumes %v", err, volumes)
	}
	if err := TakeDiskTransferVolume(context.Background(), testAcquisition(), path, 0); err == nil {
		t.Fatal("a volume without a size was made")
	}
	// The recorded volume itself is removed, once.
	fakeLVMUUIDs[name] = (*acquire.Owned)[0].VolumeUUID
	if err := RemoveOwned(context.Background(), (*acquire.Owned)[0]); err != nil || len(volumes) != 0 {
		t.Fatalf("remove = %v, volumes %v", err, volumes)
	}
	if err := RemoveOwned(context.Background(), (*acquire.Owned)[0]); err != nil {
		t.Fatalf("a volume already removed was refused: %v", err)
	}
}

// Only lvcreate's success makes a volume the reservation's: a volume another attempt made after
// the existence check is not.
func TestTakeDiskTransferVolumeOwnsOnlyWhatItMade(t *testing.T) {
	vm := managedTestVM()
	volumes := map[string]bool{}
	fakeLVM(t, volumes)
	fakeCommand(t, "qemu-img", `echo '{"required": 393216, "fully-allocated": 10739318784}'`)
	name := lvmDiskName(vm.ID, 0)
	inner := nativeRun
	setForTest(t, &nativeRun, func(ctx context.Context, cmd string, args ...string) ([]byte, error) {
		if cmd == "lvcreate" {
			volumes[name] = false // another attempt took the name first
			return nil, errors.New("Logical Volume " + name + " already exists")
		}
		return inner(ctx, cmd, args...)
	})
	acquire := testAcquisition()
	if err := TakeDiskTransferVolume(context.Background(), acquire, lvmVolumePath(lvmTestVG, name), 10<<30); err == nil || len(*acquire.Owned) != 0 {
		t.Fatalf("a volume lvcreate refused = %v, recorded %+v", err, *acquire.Owned)
	}
}

// migrationVolumeEngine is an engine whose host registers the shared LVM repository, with a fake
// lvm and a qemu-img that keeps the images it is asked to make.
func migrationVolumeEngine(t *testing.T, volumes map[string]bool) (*ManagedEngine, map[string]string, *[]string) {
	t.Helper()
	e := migrationEngine(t)
	s := migrationLVMRegistration()
	applied := s
	applied.Path = "/dev/" + testVolumeGroup
	saveMigrationJournal(t, e, managedJournal{Command: protocol.Command{OperationID: "storage-1", Kind: "storage-register", Storage: &s}, AppliedStorage: &applied})
	calls := fakeLVM(t, volumes)
	lvm := nativeRun
	images := map[string]string{}
	setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name != "qemu-img" {
			return lvm(ctx, name, args...)
		}
		*calls = append(*calls, name+" "+strings.Join(args, " "))
		switch args[0] {
		case "create":
			path, size := args[len(args)-2], args[len(args)-1]
			backing := ""
			if i := slices.Index(args, "-b"); i >= 0 {
				backing = args[i+1]
			}
			images[path] = fmt.Sprintf(`{"virtual-size": %s, "backing-filename": %q}`, size, backing)
			return nil, nil
		case "info":
			if image, ok := images[args[len(args)-1]]; ok {
				return []byte(image), nil
			}
			return nil, fmt.Errorf("not a qcow2 image")
		}
		return nil, fmt.Errorf("unexpected qemu-img %s", args[0])
	})
	fakeCommand(t, "qemu-img", `echo '{"required": 393216, "fully-allocated": 21474836480}'`)
	return e, images, calls
}

// A live move's head volume on shared LVM is the move's only when its own lvcreate made it and it
// is recorded before the image is written; a head that was already there is refused, so the move's
// undo can never remove it.
func TestPrecreateMigrationOverlaysOnSharedLVM(t *testing.T) {
	vm := managedTestVM()
	s := migrationLVMRegistration()
	vm.ClusterID, vm.HostID, vm.Disks[0].StorageID = s.ClusterID, s.HostID, s.ID
	volumes := map[string]bool{lvmDiskName(vm.ID, 0): false} // a head nobody recorded
	e, images, calls := migrationVolumeEngine(t, volumes)
	head, backing := lvmVolumePath(lvmTestVG, lvmDiskName(vm.ID, 0)), lvmVolumePath(lvmTestVG, lvmVolumeName(vm.ID, "snap-abc-vda"))
	chain := []string{head, backing}
	// The backing layer is not the head: here it is the volume the data plane filled.
	layout := MigrationLayout{Spec: vm, DiskChains: [][]string{chain}}
	const size = int64(20 << 30)
	acquire := testAcquisition()
	if err := e.PrecreateMigrationOverlays(context.Background(), vm, layout, []int{0}, map[int]int64{0: size}, acquire); err == nil || len(*acquire.Owned) != 0 {
		t.Fatalf("a head volume the move did not make was taken: %v, %+v", err, *acquire.Owned)
	}
	if strings.Contains(strings.Join(*calls, "\n"), "qemu-img create") {
		t.Fatalf("an image was written onto a volume the move did not make: %q", *calls)
	}
	delete(volumes, lvmDiskName(vm.ID, 0))
	*calls = nil
	for range 2 {
		if err := e.PrecreateMigrationOverlays(context.Background(), vm, layout, []int{0}, map[int]int64{0: size}, acquire); err != nil {
			t.Fatal(err)
		}
	}
	create := "qemu-img create -f qcow2 -b " + backing + " -F qcow2 " + head + " " + strconv.FormatInt(size, 10)
	if got := slices.Index(*calls, create); got < 0 || !volumes[lvmDiskName(vm.ID, 0)] || slices.Index(*calls, "lvcreate --yes --activate ey --size 21474836480b --name "+lvmDiskName(vm.ID, 0)+" "+lvmTestVG) > got {
		t.Fatalf("calls = %v, volumes %v", *calls, volumes)
	}
	if owned, recorded := acquire.Recorded(head); !recorded || owned.VolumeUUID == "" {
		t.Fatalf("the head was not recorded with its identity: %+v", *acquire.Owned)
	}
	// The second call found the volume and the image and made nothing again.
	if n := strings.Count(strings.Join(*calls, "\n"), "lvcreate"); n != 1 {
		t.Fatalf("lvcreate ran %d times", n)
	}
	// A recorded volume left by an interrupted attempt, without its image, gets its image.
	delete(images, head)
	if err := e.PrecreateMigrationOverlays(context.Background(), vm, layout, []int{0}, map[int]int64{0: size}, acquire); err != nil || images[head] == "" {
		t.Fatalf("interrupted attempt not repaired: %v", err)
	}
	// A volume made again under the recorded name is not the move's.
	fakeLVMUUIDs[lvmDiskName(vm.ID, 0)] = "another"
	delete(images, head)
	if err := e.PrecreateMigrationOverlays(context.Background(), vm, layout, []int{0}, map[int]int64{0: size}, acquire); err == nil || images[head] != "" {
		t.Fatalf("a volume replaced under its name was written: %v", err)
	}
	// Only this VM's volumes of the disk's own group are made.
	foreign := MigrationLayout{Spec: vm, DiskChains: [][]string{{lvmVolumePath(lvmTestVG, "nex-00000000-0000-4000-8000-000000000000-disk0")}}}
	if err := e.PrecreateMigrationOverlays(context.Background(), vm, foreign, []int{0}, map[int]int64{0: size}, testAcquisition()); err == nil {
		t.Fatal("another VM's volume was made")
	}
}
