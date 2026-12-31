// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestSnapshotRoomRefusal(t *testing.T) {
	free := map[string]uint64{"nex_a": 10 << 30, "nex_b": 3 << 30}
	setForTest(t, &vgFreeBytes, func(_ context.Context, vg string) (uint64, error) {
		if v, ok := free[vg]; ok {
			return v, nil
		}
		return 0, errors.New("vgs failed")
	})
	if got := snapshotRoomRefusal(context.Background(), map[string]uint64{"nex_a": 8 << 30}); got != "" {
		t.Fatalf("a point that fits was refused: %q", got)
	}
	if got := snapshotRoomRefusal(context.Background(), map[string]uint64{"nex_a": 8 << 30, "nex_b": 4 << 30}); !strings.Contains(got, "3 GiB free") || !strings.Contains(got, "needs 4 GiB") {
		t.Fatalf("refusal = %q", got)
	}
	if got := snapshotRoomRefusal(context.Background(), map[string]uint64{"nex_c": 1 << 30}); !strings.Contains(got, "not known") {
		t.Fatalf("unknown room = %q", got)
	}
	if got := snapshotRoomRefusal(context.Background(), nil); got != "" {
		t.Fatalf("a VM with no shared disk was refused: %q", got)
	}
}

// A shared-LVM snapshot layer is a volume sized for the measured qcow2 and rounded up to whole
// extents, so a volume group holding only the disks' virtual size does not have room for it.
func TestSharedSnapshotRoomSizesVolumesLikeTheCapture(t *testing.T) {
	storage := authoritySharedLVMStorage()
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	ready := func(context.Context, protocol.StorageRegistration, uint64) (storageAccess, error) {
		return storageAccess{Path: storage.Path, Observed: storage.Identity, Health: "healthy", Available: 2 << 30}, nil
	}
	setForTest(t, &managedStorageReadyFn, ready)
	setForTest(t, &storagePrepareAtFn, func(ctx context.Context, s protocol.StorageRegistration, _ string) (storageAccess, error) {
		return ready(ctx, s, 0)
	})
	if err := e.ImportClusterSharedLVMStorage(context.Background(), "room-import", storage); err != nil {
		t.Fatal(err)
	}
	const extent = 4 << 20
	setForTest(t, &nativeRun, func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "vgs" && strings.Contains(strings.Join(args, " "), "vg_extent_size") {
			return []byte(strconv.Itoa(extent) + "\n"), nil
		}
		return nil, errors.New("unexpected command " + name)
	})
	measured := uint64(1 << 20)
	setForTest(t, &snapshotImageBytes, func(_ context.Context, virtual uint64) (uint64, error) { return virtual + measured, nil })
	var free uint64
	setForTest(t, &vgFreeBytes, func(context.Context, string) (uint64, error) { return free, nil })
	vm := protocol.VMCreateSpec{Disks: []protocol.VMDisk{{StorageID: storage.ID, SizeGiB: 10}}}

	free = 10<<30 + 2<<20
	if got := e.SharedSnapshotRoomRefusal(context.Background(), vm); !strings.Contains(got, "10 GiB free") {
		t.Fatalf("room for the virtual size and a fraction of the extent-rounded volume: %q", got)
	}
	free = 10<<30 + extent
	if got := e.SharedSnapshotRoomRefusal(context.Background(), vm); got != "" {
		t.Fatalf("room for the extent-rounded volume was refused: %q", got)
	}
	// A UEFI TPM VM's first-disk volume group also takes a copy of its NVRAM volume and TPM
	// container per snapshot, each rounded to whole extents.
	firmware := vm
	firmware.Boot = protocol.VMBoot{Firmware: "uefi", TPM: protocol.TPM20}
	free = 10<<30 + extent + nvramVolumeBytes + tpmContainerBytes - 1
	if got := e.SharedSnapshotRoomRefusal(context.Background(), firmware); !strings.Contains(got, "volume group "+storage.Source.ISCSI.VolumeGroup+" has") {
		t.Fatalf("room without the firmware copies: %q", got)
	}
	free++
	if got := e.SharedSnapshotRoomRefusal(context.Background(), firmware); got != "" {
		t.Fatalf("room for the disk and firmware copies was refused: %q", got)
	}
	firmware.Disks = append(firmware.Disks, firmware.Disks[0])
	want := free + 10<<30 + extent
	capacity := e.SharedSnapshotCapacity(context.Background(), firmware)
	if len(capacity.Volumes) != 1 || capacity.Error != "" {
		t.Fatalf("expected one row for the two disks sharing a volume group, got %+v", capacity)
	}
	volume := capacity.Volumes[0]
	if volume.RequiredBytes == nil || *volume.RequiredBytes != want || volume.AvailableBytes == nil || *volume.AvailableBytes != free {
		t.Fatalf("preview disagrees with extent-rounded snapshot sizing: %+v", volume)
	}
	setForTest(t, &vgFreeBytes, func(context.Context, string) (uint64, error) {
		return 0, errors.New("vgs exposed an internal volume group")
	})
	capacity = e.SharedSnapshotCapacity(context.Background(), firmware)
	if len(capacity.Volumes) != 1 || capacity.Volumes[0].AvailableBytes != nil ||
		capacity.Volumes[0].RequiredBytes == nil || *capacity.Volumes[0].RequiredBytes != want ||
		capacity.Error != protocol.BackupSnapshotCapacityUnavailable {
		t.Fatalf("preview lost the requirement or exposed a private error: %+v", capacity)
	}
	setForTest(t, &snapshotImageBytes, func(context.Context, uint64) (uint64, error) { return 0, errors.New("qemu-img failed") })
	if got := e.SharedSnapshotRoomRefusal(context.Background(), vm); got == "" {
		t.Fatal("an unmeasurable volume size was treated as fitting")
	}
}

func TestSharedSnapshotRoomUsesCompactSizingOnlyWhenReady(t *testing.T) {
	manifestTestLVM(t)
	ctx := context.Background()
	storage := authoritySharedLVMStorage()
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	ready := func(context.Context, protocol.StorageRegistration, uint64) (storageAccess, error) {
		return storageAccess{Path: storage.Path, Observed: storage.Identity, Health: "healthy"}, nil
	}
	setForTest(t, &managedStorageReadyFn, ready)
	setForTest(t, &storagePrepareAtFn, func(ctx context.Context, s protocol.StorageRegistration, _ string) (storageAccess, error) {
		return ready(ctx, s, 0)
	})
	if err := e.ImportClusterSharedLVMStorage(ctx, "room-import", storage); err != nil {
		t.Fatal(err)
	}
	vm := managedTestVM()
	vm.Disks[0].StorageID, vm.Disks[0].SizeGiB = storage.ID, 10
	t.Setenv("NEX_TEST_ROOM_VM", vm.ID)
	t.Setenv("NEX_TEST_ROOM_DISK", lvmVolumePath(lvmTestVG, lvmDiskName(vm.ID, 0)))
	t.Setenv("NEX_TEST_ROOM_ERROR_POLICY", "stop")
	fakeCommand(t, "virsh", `
[ "$3" = dumpxml ] && [ "$5" = --inactive ] || exit 1
printf '<domain><uuid>%s</uuid><devices><disk type="block" device="disk"><driver type="qcow2" error_policy="%s"/><source dev="%s"/><target dev="vda"/></disk></devices></domain>' "$NEX_TEST_ROOM_VM" "$NEX_TEST_ROOM_ERROR_POLICY" "$NEX_TEST_ROOM_DISK"
`)
	setForTest(t, &snapshotImageBytes, func(_ context.Context, virtual uint64) (uint64, error) {
		return virtual + 1<<20, nil
	})
	free := uint64(2<<30 + 4<<20 + nvramVolumeBytes)
	setForTest(t, &vgFreeBytes, func(context.Context, string) (uint64, error) { return free, nil })
	if got := e.SharedSnapshotRoomRefusal(ctx, vm); got == "" {
		t.Fatal("missing compact manifest permitted compact sizing")
	}
	manifest := manifestTestManifest(time.Now())
	manifest.Repository.Name, manifest.Repository.Generation = storage.Name, storage.Generation
	manifest.Repository.VolumeGroupUUID = storage.Identity.ISCSI.VolumeGroupUUID
	manifest.Format, manifest.VMs = SharedLVMManifestFormatCompact, nil
	if err := WriteSharedLVMManifest(ctx, lvmTestVG, manifest); err != nil {
		t.Fatal(err)
	}
	if got := e.SharedSnapshotRoomRefusal(ctx, vm); got != "" {
		t.Fatalf("extent-rounded compact allocation was refused: %s", got)
	}
	free--
	if got := e.SharedSnapshotRoomRefusal(ctx, vm); got == "" {
		t.Fatal("compact allocation that exceeds free space was admitted")
	}
	free++
	t.Setenv("NEX_TEST_ROOM_ERROR_POLICY", "report")
	if got := e.SharedSnapshotRoomRefusal(ctx, vm); got == "" {
		t.Fatal("incompatible domain permitted compact sizing")
	}
}

// An unreadable managed journal hides which disks are shared LVM, so the step is refused instead of
// reporting that no shared disk needs room.
func TestSharedSnapshotRoomRefusesWhenManagedStorageIsUnreadable(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "managed")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "broken.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	e := NewManaged(dir)
	if got := e.SharedSnapshotRoomRefusal(context.Background(), protocol.VMCreateSpec{}); got == "" {
		t.Fatal("the step went ahead without readable managed storage")
	}
}

// A stopped backup after a snapshot converts from an overlay head: qemu-img reads the whole backing
// chain into one image that has no backing link and holds what the lower layers hold.
func TestCaptureBackupDiskReadsTheWholeChain(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img is not installed")
	}
	dir := t.TempDir()
	base, mid, head, out := filepath.Join(dir, "base.qcow2"), filepath.Join(dir, "mid.qcow2"), filepath.Join(dir, "head.qcow2"), filepath.Join(dir, "backup.qcow2")
	for _, args := range [][]string{
		{"create", "-f", "qcow2", base, "8M"},
		{"create", "-f", "qcow2", "-b", base, "-F", "qcow2", mid, "8M"},
		{"create", "-f", "qcow2", "-b", mid, "-F", "qcow2", head, "8M"},
	} {
		if out, err := exec.Command("qemu-img", args...).CombinedOutput(); err != nil {
			t.Fatalf("qemu-img %v: %v %s", args, err, out)
		}
	}
	// data written below the head, at two layers, as snapshots leave it
	for _, w := range []struct{ file, pattern, offset string }{{base, "0xaa", "0"}, {mid, "0xbb", "1048576"}} {
		if out, err := exec.Command("qemu-io", "-f", "qcow2", "-c", "write -P "+w.pattern+" "+w.offset+" 4096", w.file).CombinedOutput(); err != nil {
			t.Skipf("qemu-io unavailable: %v %s", err, out)
		}
	}
	if err := CaptureBackupDisk(context.Background(), head, out, 8<<20); err != nil {
		t.Fatal(err)
	}
	info, err := exec.Command("qemu-img", "info", "--output=json", out).CombinedOutput()
	if err != nil || strings.Contains(string(info), "backing-filename") {
		t.Fatalf("the backup image has a backing link: %s %v", info, err)
	}
	// the backup is independent: removing every layer it was converted from leaves it readable
	for _, f := range []string{head, mid, base} {
		if err := os.Remove(f); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range []struct{ pattern, offset string }{{"0xaa", "0"}, {"0xbb", "1048576"}} {
		if out, err := exec.Command("qemu-io", "-f", "qcow2", "-c", "read -P "+r.pattern+" "+r.offset+" 4096", out).CombinedOutput(); err != nil || strings.Contains(string(out), "Pattern verification failed") {
			t.Fatalf("backup lost data %s at %s: %v %s", r.pattern, r.offset, err, out)
		}
	}
}
