// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"archive/tar"
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// fakeTPMHost is one host's LVM, loop devices and mounts for TPM containers. Each container's
// filesystem is a directory; a mount moves its files to the mount point and an unmount moves
// them back, so a test sees what the kernel would show at each path.
type fakeTPMHost struct {
	t        *testing.T
	volumes  map[string]bool   // logical volume name → active here
	store    map[string]string // container key → its files while unmounted
	mounts   map[string]string // mount point → container key
	names    map[string]string // mount point → what tpmMountSource reports
	loops    map[string]string // loop device → image file
	calls    []string
	mountErr error
	host     bool // the command runs in PID 1's mount namespace (nsenter), the one libvirt sees
}

func newFakeTPMHost(t *testing.T) *fakeTPMHost {
	t.Helper()
	f := &fakeTPMHost{t: t, volumes: map[string]bool{}, store: map[string]string{}, mounts: map[string]string{}, names: map[string]string{}, loops: map[string]string{}}
	setForTest(t, &backupTPMStateRoot, t.TempDir())
	setForTest(t, &tpmScratchRoot, t.TempDir())
	setForTest(t, &tpmMountSource, func(mp string) (string, error) { return f.names[mp], nil })
	setForTest(t, &nativeRun, f.run)
	return f
}

// key names a container's filesystem across renames: a volume by its name, an image file by
// its inode.
func (f *fakeTPMHost) key(path string) string {
	if _, name, ok := lvmVolumeOf(path); ok {
		return "lv:" + name
	}
	info, err := os.Stat(path)
	if err != nil {
		f.t.Fatalf("container image %s: %v", path, err)
	}
	return "ino:" + strconv.FormatUint(info.Sys().(*syscall.Stat_t).Ino, 10)
}

func (f *fakeTPMHost) run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	last := args[len(args)-1]
	switch name {
	case "nsenter":
		if len(args) < 3 || args[0] != "--mount=/proc/1/ns/mnt" || args[1] != "--" {
			f.t.Fatalf("nsenter %v does not enter PID 1's mount namespace", args)
		}
		f.calls = f.calls[:len(f.calls)-1]
		f.host = true
		defer func() { f.host = false }()
		return f.run(context.Background(), args[2], args[3:]...)
	case "vgs":
		return []byte("  4194304\n"), nil
	case "lvs":
		if slices.Contains(args, "lv_uuid") {
			volume := strings.TrimPrefix(last, lvmTestVG+"/")
			if _, ok := f.volumes[volume]; !ok {
				return nil, errors.New("Failed to find logical volume")
			}
			return []byte("  uuid-" + volume + "\n"), nil
		}
		var out strings.Builder
		for volume, active := range f.volumes {
			out.WriteString("  ")
			out.WriteString(volume)
			out.WriteString("|")
			out.WriteString(map[bool]string{true: "1", false: "0"}[active])
			out.WriteString("\n")
		}
		return []byte(out.String()), nil
	case "lvcreate":
		f.volumes[args[len(args)-2]] = true
	case "lvremove":
		volume := strings.TrimPrefix(last, lvmTestVG+"/")
		if slices.Contains(slices.Collect(maps.Values(f.mounts)), "lv:"+volume) {
			return nil, errors.New("Logical volume " + last + " contains a filesystem in use.")
		}
		delete(f.volumes, volume)
		delete(f.store, "lv:"+volume)
	case "lvrename":
		from, to := args[1], args[2]
		f.volumes[to] = f.volumes[from]
		delete(f.volumes, from)
		if dir, ok := f.store["lv:"+from]; ok {
			f.store["lv:"+to] = dir
			delete(f.store, "lv:"+from)
		}
	case "lvchange":
		for _, volume := range args[2:] {
			f.volumes[strings.TrimPrefix(volume, lvmTestVG+"/")] = args[1] != "n"
		}
	case "mkfs.ext4":
		dir := f.t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "lost+found"), 0700); err != nil {
			f.t.Fatal(err)
		}
		if err := os.Chmod(dir, 0755); err != nil {
			f.t.Fatal(err)
		}
		f.store[f.key(last)] = dir
	case "losetup":
		if args[0] == "--find" {
			loop := "/dev/loop" + strconv.Itoa(len(f.loops))
			f.loops[loop] = last
			return []byte(loop + "\n"), nil
		}
	case "mount":
		if !f.host {
			f.t.Errorf("mount %v ran in nex-core-local's private mount namespace: libvirt and its hook would not see it", args)
		}
		if f.mountErr != nil {
			return nil, f.mountErr
		}
		device, mp := args[len(args)-2], last
		if image, ok := f.loops[device]; ok {
			device = image
		}
		key := f.key(device)
		f.move(f.store[key], mp)
		f.mounts[mp], f.names[mp] = key, tpmMountName(device)
	case "umount":
		if !f.host {
			f.t.Errorf("umount %s ran in nex-core-local's private mount namespace: libvirt would keep the mount", last)
		}
		key, ok := f.mounts[last]
		if !ok {
			return nil, errors.New("umount: " + last + ": not mounted")
		}
		f.move(last, f.store[key])
		delete(f.mounts, last)
		delete(f.names, last)
	}
	return nil, nil
}

// move moves every file of from into the empty to, and gives to from's mode.
func (f *fakeTPMHost) move(from, to string) {
	entries, err := os.ReadDir(from)
	if err != nil {
		f.t.Fatal(err)
	}
	if left, _ := os.ReadDir(to); len(left) > 0 {
		f.t.Fatalf("mounting over non-empty %s", to)
	}
	for _, entry := range entries {
		if err = os.Rename(filepath.Join(from, entry.Name()), filepath.Join(to, entry.Name())); err != nil {
			f.t.Fatal(err)
		}
	}
	info, err := os.Stat(from)
	if err == nil {
		err = os.Chmod(to, info.Mode().Perm())
	}
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeTPMHost) called(prefix string) bool {
	return slices.ContainsFunc(f.calls, func(call string) bool { return strings.HasPrefix(call, prefix) })
}

// tpmVirsh fakes libvirt for vmID in state ("running", "shut off" or "" for undefined).
// undefine removes the domain, unless --keep-tpm is given its TPM state tree, and with --nvram
// the variable store $VMHOST_NVRAM, as libvirt does.
func tpmVirsh(t *testing.T, vmID, state string) {
	t.Helper()
	stateFile := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(stateFile, []byte(state), 0600); err != nil {
		t.Fatal(err)
	}
	fakeCommand(t, "virsh", `case "$3" in
list) [ -s "$VMHOST_STATE" ] && printf '%s\n' "$VMHOST_VM_ID"; exit 0;;
domstate) [ -s "$VMHOST_STATE" ] || { echo "error: failed to get domain '$4'" >&2; exit 1; }; cat "$VMHOST_STATE";;
snapshot-list) exit 0;;
checkpoint-list) printf '\n';;
undefine) case " $* " in *" --keep-tpm "*) ;; *) rm -rf "$VMHOST_SWTPM"/* ;; esac; case " $* " in *" --nvram "*) rm -f "$VMHOST_NVRAM" ;; esac; rm -f "$VMHOST_STATE";;
*) exit 2;; esac`)
	t.Setenv("VMHOST_VM_ID", vmID)
	t.Setenv("VMHOST_STATE", stateFile)
	t.Setenv("VMHOST_SWTPM", tpmStateDir(vmID))
}

func nfsTestStorage(root string) protocol.StorageRegistration {
	return protocol.StorageRegistration{ID: "nfs", Name: "shared", Kind: protocol.StorageKindNFS, Path: root, Generation: 1,
		Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/vms"}}}
}

// tpmTestVM is a TPM VM created on storage s, recorded in js, with its first disk at disk.
func tpmTestVM(t *testing.T, s protocol.StorageRegistration, disk string) (protocol.VMCreateSpec, []managedJournal) {
	t.Helper()
	vm := managedTestVM()
	vm.Boot.TPM = protocol.TPM20
	vm.Disks = []protocol.VMDisk{{StorageID: s.ID, Name: "system", SizeGiB: 8, Bus: "virtio", BootOrder: 2}}
	s.ClusterID, s.HostID = vm.ClusterID, vm.HostID
	request := s
	if s.Kind == protocol.StorageKindNFS {
		request.Path, request.Generation = "", 0 // Core places a remote repository itself.
	}
	js := []managedJournal{
		{Command: protocol.Command{OperationID: "storage-" + s.ID, Kind: "storage-register", Storage: &request}, Result: protocol.Result{Status: "succeeded"}, AppliedStorage: &s},
		{Command: protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: &vm}, Result: protocol.Result{Status: "succeeded"}, Disks: []string{disk}},
	}
	return vm, js
}

func nfsTPMTestVM(t *testing.T) (protocol.VMCreateSpec, []managedJournal, string) {
	t.Helper()
	root := t.TempDir()
	vm, js := tpmTestVM(t, nfsTestStorage(root), "")
	dir := filepath.Join(root, "nex/vms", vm.Folder)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	js[1].Disks = []string{filepath.Join(dir, "disk-0.qcow2")}
	return vm, js, filepath.Join(dir, "tpm.img")
}

// localTPMTestVM is a UEFI TPM VM whose first disk is on local storage, with its VM folder made.
func localTPMTestVM(t *testing.T) (protocol.VMCreateSpec, []managedJournal, string) {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "nex/vms", managedTestVM().Folder)
	vm, js := tpmTestVM(t, lifecycleLocalStorage("local", root), filepath.Join(dir, "disk-0.qcow2"))
	vm.Boot.Firmware = "uefi"
	js[1].Command.VM = &vm
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return vm, js, filepath.Join(dir, "tpm.img")
}

func writeTPMState(t *testing.T, dir, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "tpm2"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tpm2", "tpm2-00.permall"), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func readTPMState(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "tpm2", "tpm2-00.permall"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A TPM VM is accepted on shared LVM: its TPM container is placed
// with the first disk and counted against that repository.
func TestSharedLVMPlacesATPMVMWithItsContainer(t *testing.T) {
	vm, js := tpmTestVM(t, lvmTestStorage(), "")
	targets, disks, err := managedDiskPlan(js, vm)
	if err != nil {
		t.Fatalf("TPM VM on shared LVM: %v", err)
	}
	if targets[0].Bytes != (4<<30)+(8<<30)+tpmContainerBytes+nvramVolumeBytes || managedTPMContainerPath(vm, disks) != lvmVolumePath(lvmTestVG, "nex-"+vm.ID+"-tpm") {
		t.Fatalf("plan %+v, container %q", targets, managedTPMContainerPath(vm, disks))
	}
	vm.Boot.Firmware = "bios"
	withoutNVRAM, _, err := managedDiskPlan(js, vm)
	if err != nil || len(withoutNVRAM) != 1 || withoutNVRAM[0].Bytes != targets[0].Bytes-nvramVolumeBytes {
		t.Fatalf("NVRAM reserve differs from its artifact size: %+v (%v)", withoutNVRAM, err)
	}
	vm.Boot.TPM = protocol.TPMNone
	withoutTPM, _, err := managedDiskPlan(js, vm)
	if err != nil || len(withoutTPM) != 1 || withoutTPM[0].Bytes != withoutNVRAM[0].Bytes-tpmContainerBytes {
		t.Fatalf("TPM reserve differs from its container size: %+v (%v)", withoutTPM, err)
	}
}

// The container is held only exclusively and mounted only for a guest: a live migration's
// shared activation leaves it alone, a probe's exclusive activation does not mount it, a start
// does, a stopped VM's release unmounts it, and its state survives to the next start.
func TestSharedLVMTPMContainerIsMountedOnlyWhileHeldExclusively(t *testing.T) {
	f := newFakeTPMHost(t)
	vm, js := tpmTestVM(t, lvmTestStorage(), lvmVolumePath(lvmTestVG, lvmDiskName(managedTestVM().ID, 0)))
	f.volumes[lvmDiskName(vm.ID, 0)] = false
	ctx, container, mp := context.Background(), lvmVolumePath(lvmTestVG, "nex-"+vm.ID+"-tpm"), tpmStateDir(vm.ID)
	if err := createTPMContainer(ctx, container, false); err != nil {
		t.Fatal(err)
	}
	if _, partial := f.volumes["nex-"+vm.ID+"-tpm-partial"]; partial || !f.volumes["nex-"+vm.ID+"-tpm"] || f.called("mkfs.ext4 -q -F -L nex-tpm -m 0 -O mmp") {
		t.Fatalf("container build: volumes %v calls %q", f.volumes, f.calls)
	}
	if err := createTPMContainer(ctx, container, false); err == nil {
		t.Fatal("a second container was created over an existing one")
	}
	f.volumes["nex-"+vm.ID+"-tpm"] = false
	tpmVirsh(t, vm.ID, "shut off")
	if err := activateVMVolumes(ctx, js, vm, "sy"); err != nil || f.volumes["nex-"+vm.ID+"-tpm"] || f.mounts[mp] != "" {
		t.Fatalf("shared activation touched the container: %v %v %v", err, f.volumes, f.mounts)
	}
	if err := activateVMVolumes(ctx, js, vm, "ey"); err != nil || f.mounts[mp] != "" {
		t.Fatalf("a probe's exclusive activation mounted the container: %v mounts %v", err, f.mounts)
	}
	if err := mountVMTPM(ctx, js, vm.ID); err != nil || f.mounts[mp] != "lv:nex-"+vm.ID+"-tpm" {
		t.Fatalf("activation for a start: %v mounts %v", err, f.mounts)
	}
	writeTPMState(t, mp, "endorsement")
	tpmVirsh(t, vm.ID, "running")
	if err := deactivateStoppedVMVolumes(ctx, js, vm); err == nil || f.mounts[mp] == "" {
		t.Fatalf("a running VM's TPM container was released: %v", err)
	}
	tpmVirsh(t, vm.ID, "shut off")
	if err := deactivateStoppedVMVolumes(ctx, js, vm); err != nil || f.mounts[mp] != "" || f.volumes["nex-"+vm.ID+"-tpm"] {
		t.Fatalf("stopped release: %v mounts %v volumes %v", err, f.mounts, f.volumes)
	}
	if err := errors.Join(activateVMVolumes(ctx, js, vm, "ey"), mountVMTPM(ctx, js, vm.ID)); err != nil || readTPMState(t, mp) != "endorsement" {
		t.Fatalf("TPM state after reactivation: %v", err)
	}
}

// nex-core-local runs in a private mount namespace. A start's container mount and a
// stop's unmount go to PID 1's namespace, where libvirt, swtpm and the storage-guard hook look;
// a mount made in the service's own namespace left the hook refusing every TPM VM's start.
func TestTPMContainerIsMountedInTheHostMountNamespace(t *testing.T) {
	f := newFakeTPMHost(t)
	vm, js := tpmTestVM(t, lvmTestStorage(), lvmVolumePath(lvmTestVG, lvmDiskName(managedTestVM().ID, 0)))
	f.volumes[lvmDiskName(vm.ID, 0)] = false
	ctx := context.Background()
	if err := createTPMContainer(ctx, lvmVolumePath(lvmTestVG, "nex-"+vm.ID+"-tpm"), false); err != nil {
		t.Fatal(err)
	}
	tpmVirsh(t, vm.ID, "shut off")
	f.calls = nil
	if err := errors.Join(activateVMVolumes(ctx, js, vm, "ey"), mountVMTPM(ctx, js, vm.ID), deactivateStoppedVMVolumes(ctx, js, vm)); err != nil {
		t.Fatal(err)
	}
	if !f.called("mount -t ext4") || !f.called("umount "+tpmStateDir(vm.ID)) {
		t.Fatalf("start and stop did not mount and unmount the container: %q", f.calls)
	}
	if !f.called("mount -t ext4 -o noatime,sync,nodev,nosuid,noexec " + lvmVolumePath(lvmTestVG, "nex-"+vm.ID+"-tpm") + " " + tpmStateDir(vm.ID)) {
		t.Fatalf("TPM file writes are not synchronous: %q", f.calls)
	}
}

// swtpm runs as tss and must pass through /var/lib/libvirt/swtpm. On a host whose
// first TPM VM starts through Core, Core creates that root, and its 0077 umask made it 0700:
// swtpm_setup then failed with `User tss cannot access directory …/tpm2`.
func TestTPMStateRootStaysTraversableForSwtpm(t *testing.T) {
	f := newFakeTPMHost(t)
	setForTest(t, &backupTPMStateRoot, filepath.Join(t.TempDir(), "swtpm"))
	defer syscall.Umask(syscall.Umask(0077))
	vm, js := tpmTestVM(t, lvmTestStorage(), lvmVolumePath(lvmTestVG, lvmDiskName(managedTestVM().ID, 0)))
	f.volumes[lvmDiskName(vm.ID, 0)] = false
	ctx := context.Background()
	if err := createTPMContainer(ctx, lvmVolumePath(lvmTestVG, "nex-"+vm.ID+"-tpm"), false); err != nil {
		t.Fatal(err)
	}
	tpmVirsh(t, vm.ID, "shut off")
	if err := mountVMTPM(ctx, js, vm.ID); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(backupTPMStateRoot)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0711 {
		t.Fatalf("TPM state root mode %v, want 0711", info.Mode().Perm())
	}
}

// On NFS the container is an image file with ext4 multi-mount protection, read through a
// loop device with direct I/O. A mount the protection refuses names the likely cause; any other
// failed mount does not. Neither leaves a loop device or mount behind.
func TestNFSTPMContainerUsesMultiMountProtection(t *testing.T) {
	f := newFakeTPMHost(t)
	vm, _, container := nfsTPMTestVM(t)
	ctx := context.Background()
	if err := createTPMContainer(ctx, container, false); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(container); err != nil || info.Size() != tpmContainerBytes ||
		!f.called("mkfs.ext4 -q -F -L nex-tpm -m 0 -O mmp -E root_owner=0:0,mmp_update_interval=5 "+container+"-partial") {
		t.Fatalf("image %v %v, calls %q", info, err, f.calls)
	}
	if err := mountTPMContainer(ctx, container, vm.ID); err != nil || !f.called("losetup --find --show --direct-io=on "+container) || !f.called("losetup -d /dev/loop1") {
		t.Fatalf("mount: %v calls %q", err, f.calls)
	}
	if !f.called("mount -t ext4 -o noatime,sync,nodev,nosuid,noexec /dev/loop1 " + tpmStateDir(vm.ID)) {
		t.Fatalf("TPM image file writes are not synchronous: %q", f.calls)
	}
	if err := unmountTPMContainer(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	for i, tc := range []struct {
		native string
		want   error
	}{
		{"mount: /run/nex/tpm/x: /dev/loop2 already mounted or mount point busy.", errTPMStateInUse},
		{"mount: /run/nex/tpm/x: can't read superblock on /dev/loop3.", errTPMStateUnreadable},
	} {
		f.calls, f.mountErr = nil, errors.New(tc.native)
		if err := mountTPMContainer(ctx, container, vm.ID); err != tc.want || !f.called("losetup -d /dev/loop"+strconv.Itoa(2+i)) || len(f.mounts) != 0 {
			t.Fatalf("refused mount: %v calls %q mounts %v", err, f.calls, f.mounts)
		}
	}
}

// ZFS refuses the small direct reads ext4 starts with, so an image on a dataset is read
// through the page cache; every other file system keeps direct I/O.
func TestTPMContainerDirectIOFollowsTheFileSystem(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fs     int64
		direct string
	}{{"zfs", zfsSuperMagic, "off"}, {"nfs", nfsSuperMagic, "on"}, {"smb", 0xfe534d42, "on"}, {"ext4", 0xef53, "on"}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeTPMHost(t)
			vm, _, container := nfsTPMTestVM(t)
			setForTest(t, &tpmImageStatfs, func(path string, stat *syscall.Statfs_t) error {
				if filepath.Dir(path) != filepath.Dir(container) {
					t.Errorf("read the file system of %s", path)
				}
				stat.Type = tc.fs
				return nil
			})
			ctx := context.Background()
			if err := createTPMContainer(ctx, container, false); err != nil {
				t.Fatal(err)
			}
			if err := mountTPMContainer(ctx, container, vm.ID); err != nil {
				t.Fatal(err)
			}
			for _, image := range []string{container + "-partial", container} {
				if !f.called("losetup --find --show --direct-io=" + tc.direct + " " + image) {
					t.Fatalf("%s: calls %q", image, f.calls)
				}
			}
			if !f.called("mount -t ext4 -o noatime,sync,nodev,nosuid,noexec /dev/loop1 " + tpmStateDir(vm.ID)) {
				t.Fatalf("TPM state is not written synchronously: %q", f.calls)
			}
		})
	}
	f := newFakeTPMHost(t)
	vm, _, container := nfsTPMTestVM(t)
	if err := createTPMContainer(context.Background(), container, false); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	setForTest(t, &tpmImageStatfs, func(string, *syscall.Statfs_t) error { return errors.New("stale file handle") })
	if err := mountTPMContainer(context.Background(), container, vm.ID); err != errTPMStateUnreadable || len(f.calls) != 0 {
		t.Fatalf("mounted a container on an unknown file system: %v %q", err, f.calls)
	}
}

// A probe of a stopped NFS TPM VM's disks (a storage detach check, recovery evidence) never
// mounts its container: each writable mount waits out multi-mount protection.
func TestNFSTPMContainerIsNotMountedByAProbe(t *testing.T) {
	f := newFakeTPMHost(t)
	vm, js, container := nfsTPMTestVM(t)
	ctx := context.Background()
	if err := createTPMContainer(ctx, container, false); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	tpmVirsh(t, vm.ID, "shut off")
	if err := activateVMVolumes(ctx, js, vm, "ey"); err != nil || f.called("losetup --find --show --direct-io=on "+container) || len(f.mounts) != 0 {
		t.Fatalf("a probe's activation mounted the container: %v calls %q mounts %v", err, f.calls, f.mounts)
	}
	if err := mountVMTPM(ctx, js, vm.ID); err != nil || f.mounts[tpmStateDir(vm.ID)] == "" {
		t.Fatalf("a start's mount: %v mounts %v", err, f.mounts)
	}
}

// The prepare hook refuses to start a TPM VM without its container mounted at libvirt's state
// directory: libvirt would give the guest a new, empty TPM.
func TestStorageGuardRefusesATPMStartWithoutItsContainer(t *testing.T) {
	f := newFakeTPMHost(t)
	vm, js, container := nfsTPMTestVM(t)
	domain := []byte(`<domain><uuid>` + vm.ID + `</uuid><devices><tpm model='tpm-crb'><backend type='emulator' version='2.0'/></tpm></devices></domain>`)
	mp := tpmStateDir(vm.ID)
	if err := tpmStartupMounted(domain, vm.ID, js, true); err == nil {
		t.Fatal("started a TPM VM without its container")
	}
	f.names[mp] = filepath.Join(filepath.Dir(container), "tpm-other.img")
	if err := tpmStartupMounted(domain, vm.ID, js, true); err == nil {
		t.Fatal("started a TPM VM with another container mounted")
	}
	f.names[mp] = container
	if err := tpmStartupMounted(domain, vm.ID, js, true); err != nil {
		t.Fatalf("start with the container mounted: %v", err)
	}
	// A live migration arriving here is not recorded yet: any container prepared for it counts.
	delete(f.names, mp)
	if err := tpmStartupMounted(domain, vm.ID, nil, true); err == nil {
		t.Fatal("an incoming TPM VM with a managed disk started without a container")
	}
	if err := tpmStartupMounted(domain, vm.ID, nil, false); err != nil {
		t.Fatalf("a TPM guest without a managed disk keeps libvirt's own state: %v", err)
	}
	// A VM whose first disk is local keeps its container in its VM folder too.
	local, localJS, localContainer := localTPMTestVM(t)
	if err := tpmStartupMounted(domain, local.ID, localJS, true); err == nil {
		t.Fatal("started a local TPM VM without its container")
	}
	f.names[tpmStateDir(local.ID)] = localContainer
	if err := tpmStartupMounted(domain, local.ID, localJS, true); err != nil {
		t.Fatalf("start of a local VM with its container mounted: %v", err)
	}
	// A recorded diskless VM has no container and keeps libvirt's own state.
	diskless := local
	diskless.ID, diskless.Disks = "22222222-2222-4222-8222-222222222222", []protocol.VMDisk{}
	diskless.Folder = testVMFolder(diskless)
	recorded := []managedJournal{{Command: protocol.Command{OperationID: "create-diskless", Kind: "vm-create", VM: &diskless}, Result: protocol.Result{Status: "succeeded"}}}
	if err := tpmStartupMounted(domain, diskless.ID, recorded, false); err != nil {
		t.Fatalf("a diskless TPM VM keeps libvirt's own state: %v", err)
	}
}

// An interrupted copy can leave the partial container mounted on the scratch
// root. Retry must unmount it first because lvremove refuses mounted volumes.
func TestTPMCopyRetryUnmountsTheCrashedCopysScratchMount(t *testing.T) {
	f := newFakeTPMHost(t)
	ctx, container := context.Background(), lvmVolumePath(lvmTestVG, "nex-"+managedTestVM().ID+"-tpm")
	partial := nvramCopyPartial(container)
	_, name, _ := lvmVolumeOf(partial)
	if err := lvmCreateVolume(ctx, lvmTestVG, name, tpmContainerBytes); err != nil {
		t.Fatal(err)
	}
	if _, err := nativeRun(ctx, "mkfs.ext4", partial); err != nil {
		t.Fatal(err)
	}
	if err := mountTPMContainerAt(ctx, partial, tpmScratchMount(partial), false); err != nil {
		t.Fatal(err)
	}
	if err := createTPMContainer(ctx, container, false); err != nil {
		t.Fatalf("retried copy: %v", err)
	}
	if len(f.mounts) != 0 || !f.volumes["nex-"+managedTestVM().ID+"-tpm"] {
		t.Fatalf("mounts %v volumes %v", f.mounts, f.volumes)
	}
}

// Changing a UEFI VM with a TPM to BIOS undefines it to drop its variable store; without
// --keep-tpm libvirt deleted the TPM state with it, and every key the guest sealed.
func TestUEFIToBIOSEditKeepsTheTPMState(t *testing.T) {
	setForTest(t, &firmwareVariablesDir, t.TempDir())
	setForTest(t, &backupTPMStateRoot, t.TempDir())
	old := managedTestVM()
	old.Boot.TPM = protocol.TPM20
	nets := []protocol.NetworkRegistration{{Kind: "bridge", Source: "br0"}}
	uefi, err := testDomainXML(old, nets, []string{"/disk-0.qcow2"}, "")
	if err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(t.TempDir(), "domain.xml")
	if err = os.WriteFile(state, uefi, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(firmwareVariablesPath(old.ID), []byte("variables"), 0600); err != nil {
		t.Fatal(err)
	}
	writeTPMState(t, tpmStateDir(old.ID), "sealed")
	next := old
	next.Revision, next.Boot.Firmware, next.Boot.SecureBoot = 1, "bios", ""
	bios, err := testDomainXML(next, nets, []string{"/disk-0.qcow2"}, "")
	if err != nil {
		t.Fatal(err)
	}
	fakeCommand(t, "virsh", `case "$3" in
domstate) echo "$VMHOST_POWER";;
dumpxml) [ -f "$VMHOST_STATE" ] && cat "$VMHOST_STATE" || exit 1;;
list) ;;
undefine) case " $* " in *" --keep-tpm "*) ;; *) rm -rf "$VMHOST_SWTPM"/* ;; esac; case " $* " in *" --nvram "*) rm -f "$VMHOST_NVRAM" ;; esac; rm -f "$VMHOST_STATE";;
define) cp "$4" "$VMHOST_STATE";;
*) exit 2;; esac`)
	t.Setenv("VMHOST_STATE", state)
	t.Setenv("VMHOST_SWTPM", tpmStateDir(old.ID))
	e := migrationEngine(t)
	j := managedJournal{Command: protocol.Command{OperationID: "firmware-to-bios", Kind: "vm-update", VM: &next}, Domain: bios, Stage: "cleaning-nvram"}
	t.Setenv("VMHOST_POWER", "running")
	if err = e.finishFirmwareRemoval(context.Background(), &j); err == nil {
		t.Fatal("removed firmware from a running VM")
	}
	if data, err := os.ReadFile(firmwareVariablesPath(old.ID)); err != nil || string(data) != "variables" {
		t.Fatal("the running VM lost its firmware variables")
	}
	t.Setenv("VMHOST_POWER", "shut off")
	if err = e.finishFirmwareRemoval(context.Background(), &j); err != nil {
		t.Fatal(err)
	}
	if readTPMState(t, tpmStateDir(old.ID)) != "sealed" {
		t.Fatal("the TPM state did not survive the firmware change")
	}
}

// A VM moved away keeps its TPM state: the old host's undefine passes --keep-tpm (libvirt
// otherwise deletes the state of the container still mounted there). After a live move the
// guest's state is in the target's container, so the old host removes its own; an aborted
// live move removes the container prepared for the incoming guest.
func TestMovedVMKeepsItsTPMStateAndDropsSupersededContainers(t *testing.T) {
	f := newFakeTPMHost(t)
	vm, js, container := nfsTPMTestVM(t)
	ctx := context.Background()
	e := migrationEngine(t)
	for _, j := range js {
		saveMigrationJournal(t, e, j)
	}
	if err := createTPMContainer(ctx, container, false); err != nil {
		t.Fatal(err)
	}
	if err := mountTPMContainer(ctx, container, vm.ID); err != nil {
		t.Fatal(err)
	}
	writeTPMState(t, tpmStateDir(vm.ID), "sealed")
	tpmVirsh(t, vm.ID, "shut off")
	if err := e.ReleaseMigratedVM(ctx, "move-1", vm.ID, false); err != nil {
		t.Fatal(err)
	}
	if f.mounts[tpmStateDir(vm.ID)] == "" || readTPMState(t, tpmStateDir(vm.ID)) != "sealed" {
		t.Fatal("a relocation lost the TPM state the target mounts next")
	}

	e = migrationEngine(t)
	for _, j := range js {
		saveMigrationJournal(t, e, j)
	}
	tpmVirsh(t, vm.ID, "")
	if err := e.ReleaseMigratedVM(ctx, "move-2", vm.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(container); !errors.Is(err, os.ErrNotExist) || len(f.mounts) != 0 {
		t.Fatalf("live release kept the superseded container: %v mounts %v", err, f.mounts)
	}

	incoming := MigrationTPMContainer(container, "move-3")
	if incoming != filepath.Join(filepath.Dir(container), "tpm-"+lvmOperationTag("move-3")+".img") {
		t.Fatalf("incoming container %q", incoming)
	}
	if path, err := e.PrepareIncomingTPM(ctx, "move-3", vm, MigrationLayout{Spec: vm, TPM: container}); err != nil || path != incoming || f.mounts[tpmStateDir(vm.ID)] == "" {
		t.Fatalf("incoming container %q: %v", path, err)
	}
	if path, err := e.PrepareIncomingTPM(ctx, "move-3", vm, MigrationLayout{Spec: vm, TPM: container}); err != nil || path != incoming {
		t.Fatalf("retried preparation %q: %v", path, err)
	}
	if err := e.AbortMigratedVM(ctx, "move-3", vm.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(incoming); !errors.Is(err, os.ErrNotExist) || len(f.mounts) != 0 {
		t.Fatalf("abort kept the incoming container: %v mounts %v", err, f.mounts)
	}
}

// Only exclusive creation proves ownership. A live move must refuse an existing
// TPM container even at its planned name, and undo must leave it intact.
func TestIncomingTPMContainerIsOnlyTheOneTheMoveMade(t *testing.T) {
	f := newFakeTPMHost(t)
	vm, js, container := nfsTPMTestVM(t)
	ctx := context.Background()
	e := migrationEngine(t)
	for _, j := range js {
		saveMigrationJournal(t, e, j)
	}
	tpmVirsh(t, vm.ID, "")
	leftover := MigrationTPMContainer(container, "move-4")
	if err := createTPMContainer(ctx, leftover, false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.PrepareIncomingTPM(ctx, "move-4", vm, MigrationLayout{Spec: vm, TPM: container}); err == nil || len(f.mounts) != 0 {
		t.Fatalf("a container the move did not make was taken: %v mounts %v", err, f.mounts)
	}
	if err := e.AbortMigratedVM(ctx, "move-4", vm.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(leftover); err != nil {
		t.Fatalf("the undo removed a container the move did not make: %v", err)
	}
}

// Undo must read the TPM record under the operations lock so it sees the
// container recorded by preparation and removes both together.
func TestAbortReadsTheIncomingTPMRecordUnderTheLock(t *testing.T) {
	newFakeTPMHost(t)
	vm, js, container := nfsTPMTestVM(t)
	ctx := context.Background()
	e := migrationEngine(t)
	for _, j := range js {
		saveMigrationJournal(t, e, j)
	}
	tpmVirsh(t, vm.ID, "")
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- e.AbortMigratedVM(ctx, "move-5", vm.ID) }()
	time.Sleep(20 * time.Millisecond)
	// What PrepareIncomingTPM does under the lock.
	incoming := MigrationTPMContainer(container, "move-5")
	acquire, err := e.migrationTPMAcquisition("move-5")
	if err == nil {
		_, err = acquire.Take(ctx, incoming, func() error { return createTPMContainer(ctx, incoming, false) })
	}
	unlock(lock)
	if err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(incoming); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the undo left the container the move made: %v", err)
	}
	if _, err = os.Stat(migrationTPMRecord(e.stateDir, "move-5")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the record stayed: %v", err)
	}
}

// Undo and adoption must sync deletion of the incoming TPM record before
// returning so a power loss cannot restore it.
func TestIncomingTPMRecordDropIsSynced(t *testing.T) {
	newFakeTPMHost(t)
	vm, js, container := nfsTPMTestVM(t)
	ctx := context.Background()
	e := migrationEngine(t)
	for _, j := range js {
		saveMigrationJournal(t, e, j)
	}
	tpmVirsh(t, vm.ID, "")
	var synced []string
	setForTest(t, &syncMigrationTPMRecords, func(dir string) error {
		if _, err := os.Stat(migrationTPMRecord(e.stateDir, "move-6")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("synced %s before the record was removed: %v", dir, err)
		}
		synced = append(synced, dir)
		return syncManagedDir(dir)
	})
	for _, drop := range []func() error{
		func() error { return e.AbortMigratedVM(ctx, "move-6", vm.ID) },
		func() error { return e.removeArrivalStaging("move-6") },
	} {
		synced = nil
		if _, err := e.PrepareIncomingTPM(ctx, "move-6", vm, MigrationLayout{Spec: vm, TPM: container}); err != nil {
			t.Fatal(err)
		}
		if err := drop(); err != nil || !slices.Equal(synced, []string{e.stateDir}) {
			t.Fatalf("drop = %v, synced %v", err, synced)
		}
		_ = os.Remove(MigrationTPMContainer(container, "move-6"))
	}
}

// A relocated VM is defined only over TPM state its container proves: a never-started VM's
// empty container, or swtpm's state file.
func TestRelocatedTPMStateIsVerified(t *testing.T) {
	setForTest(t, &backupTPMStateRoot, t.TempDir())
	vmID := managedTestVM().ID
	if err := os.MkdirAll(tpmStateDir(vmID), 0711); err != nil {
		t.Fatal(err)
	}
	if err := verifyTPMState(vmID); err != nil {
		t.Fatalf("never-started VM: %v", err)
	}
	if err := os.Mkdir(filepath.Join(tpmStateDir(vmID), "tpm2"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := verifyTPMState(vmID); err == nil {
		t.Fatal("accepted TPM state without its state file")
	}
	writeTPMState(t, tpmStateDir(vmID), "sealed")
	if err := verifyTPMState(vmID); err != nil {
		t.Fatal(err)
	}
}

// On shared LVM a snapshot copies the TPM state into a container of its own, and a revert swaps
// a container staged from it in for the current one, which is unmounted first and kept aside. A
// stopped VM's container is not mounted: the capture reads the container, not libvirt's empty
// state directory it is mounted on.
func TestSharedLVMTPMSnapshotAndRevertSwapContainers(t *testing.T) {
	f := newFakeTPMHost(t)
	vm, js := tpmTestVM(t, lvmTestStorage(), lvmVolumePath(lvmTestVG, lvmDiskName(managedTestVM().ID, 0)))
	ctx, current, mp := context.Background(), lvmVolumePath(lvmTestVG, "nex-"+vm.ID+"-tpm"), tpmStateDir(vm.ID)
	tpmVirsh(t, vm.ID, "shut off")
	if err := createTPMContainer(ctx, current, false); err != nil {
		t.Fatal(err)
	}
	if err := mountVMTPM(ctx, js, vm.ID); err != nil {
		t.Fatal(err)
	}
	writeTPMState(t, mp, "at-snapshot")
	if err := unmountTPMContainer(ctx, vm.ID); err != nil || len(f.mounts) != 0 {
		t.Fatalf("the stop's release: %v mounts %v", err, f.mounts)
	}
	var domain managedDomain
	domain.Devices.TPM = emulatedTPM()
	sources, err := snapshotFirmwareSources(ctx, domain, vm.ID, "/dev/"+lvmTestVG, "snap-1", vmTPMContainer(js, vm.ID))
	if err != nil || len(sources) != 1 || sources[0].SourcePath != current || sources[0].SnapshotPath != snapshotTPMVolume(lvmTestVG, vm.ID, "snap-1", "") {
		t.Fatalf("snapshot firmware %+v: %v", sources, err)
	}
	copied, err := copyManagedSnapshotFirmware(ctx, sources[0].SourcePath, sources[0].SnapshotPath)
	if err != nil || !snapshotManifestsEqual(copied, sources[0].SourceManifest) {
		t.Fatalf("snapshot copy %+v: %v", copied, err)
	}
	if again, err := managedSnapshotManifest(ctx, sources[0].SnapshotPath); err != nil || !snapshotManifestsEqual(again, copied) {
		t.Fatalf("snapshot container manifest %+v: %v", again, err)
	}
	var captured string
	if err := withTPMTree(ctx, sources[0].SnapshotPath, func(dir string) error {
		b, err := os.ReadFile(filepath.Join(dir, "tpm2", "tpm2-00.permall"))
		captured = string(b)
		return err
	}); err != nil || captured != "at-snapshot" {
		t.Fatalf("the point's TPM container holds %q: %v", captured, err)
	}
	if err := mountVMTPM(ctx, js, vm.ID); err != nil {
		t.Fatal(err)
	}
	writeTPMState(t, mp, "after-snapshot")
	staged, previous := snapshotTPMVolume(lvmTestVG, vm.ID, "revert-1", ""), snapshotTPMVolume(lvmTestVG, vm.ID, "revert-1", "prev-")
	if restaged, err := copyManagedSnapshotFirmware(ctx, sources[0].SnapshotPath, staged); err != nil || !snapshotManifestsEqual(restaged, copied) {
		t.Fatalf("revert staging %+v: %v", restaged, err)
	}
	if err := renameFirmwareState(ctx, current, previous); err != nil || len(f.mounts) != 0 {
		t.Fatalf("set aside the current container: %v mounts %v", err, f.mounts)
	}
	if err := renameFirmwareState(ctx, staged, current); err != nil {
		t.Fatal(err)
	}
	if err := mountVMTPM(ctx, js, vm.ID); err != nil || readTPMState(t, mp) != "at-snapshot" {
		t.Fatalf("reverted TPM state: %v", err)
	}
	if kept, err := managedSnapshotManifest(ctx, previous); err != nil || !kept.Exists {
		t.Fatalf("set-aside container: %+v %v", kept, err)
	}
}

// On NFS a stopped VM's snapshot copies the state its unmounted TPM container holds into a
// directory beside the disk, and a revert stages a new container from that directory.
func TestNFSTPMSnapshotCopiesTheContainersStateAndRevertStagesIt(t *testing.T) {
	f := newFakeTPMHost(t)
	vm, js, container := nfsTPMTestVM(t)
	ctx, mp := context.Background(), tpmStateDir(vm.ID)
	tpmVirsh(t, vm.ID, "shut off")
	if err := createTPMContainer(ctx, container, false); err != nil {
		t.Fatal(err)
	}
	if err := mountVMTPM(ctx, js, vm.ID); err != nil {
		t.Fatal(err)
	}
	writeTPMState(t, mp, "at-snapshot")
	if err := unmountTPMContainer(ctx, vm.ID); err != nil || len(f.mounts) != 0 {
		t.Fatalf("the stop's release: %v mounts %v", err, f.mounts)
	}
	var domain managedDomain
	domain.Devices.TPM = emulatedTPM()
	vmDir := filepath.Dir(container)
	sources, err := snapshotFirmwareSources(ctx, domain, vm.ID, vmDir, "snap-1", vmTPMContainer(js, vm.ID))
	if err != nil || len(sources) != 1 || sources[0].SourcePath != container || sources[0].SnapshotPath != filepath.Join(vmDir, "snapshot-snap-1-swtpm") {
		t.Fatalf("snapshot firmware %+v: %v", sources, err)
	}
	copied, err := copyManagedSnapshotFirmware(ctx, sources[0].SourcePath, sources[0].SnapshotPath)
	if err != nil || !snapshotManifestsEqual(copied, sources[0].SourceManifest) || readTPMState(t, sources[0].SnapshotPath) != "at-snapshot" {
		t.Fatalf("snapshot copy %+v: %v", copied, err)
	}
	if len(f.mounts) != 0 {
		t.Fatalf("the capture left mounts %v", f.mounts)
	}
	staged := container + ".nex-revert-revert-1.tmp"
	if restaged, err := copyManagedSnapshotFirmware(ctx, sources[0].SnapshotPath, staged); err != nil || !snapshotManifestsEqual(restaged, copied) {
		t.Fatalf("revert staging %+v: %v", restaged, err)
	}
}

func writeTPMArchive(t *testing.T, payload string) (string, protocol.BackupFirmwareArtifact) {
	t.Helper()
	localDir := t.TempDir()
	archivePath := filepath.Join(localDir, "swtpm.tar")
	out, err := os.Create(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	w := tar.NewWriter(out)
	for _, name := range []string{"swtpm-tree/", "swtpm-tree/tpm2/"} {
		if err = w.WriteHeader(&tar.Header{Name: name, Mode: 0700, Typeflag: tar.TypeDir}); err != nil {
			t.Fatal(err)
		}
	}
	if err = w.WriteHeader(&tar.Header{Name: "swtpm-tree/tpm2/tpm2-00.permall", Mode: 0600, Size: int64(len(payload)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	if err = errors.Join(w.Close(), out.Close()); err != nil {
		t.Fatal(err)
	}
	sum, size, err := fileSHA256(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	return localDir, protocol.BackupFirmwareArtifact{Kind: "swtpm", Filename: "swtpm.tar", SHA256: sum, Size: size}
}

// Relocation and migration expect a UEFI VM restored to NFS to keep its
// variable store in the VM directory, outside the host's libvirt directory.
func TestRestoredNFSVMKeepsItsNVRAMOnTheRepository(t *testing.T) {
	vm, js, _ := nfsTPMTestVM(t)
	vm.Boot.Firmware = "uefi"
	dir := filepath.Dir(js[1].Disks[0])
	if got := managedNVRAMPath(vm, js[1].Disks); got != filepath.Join(dir, "nvram.fd") || firmwareVariablesFile(got) != nil {
		t.Fatalf("restored NVRAM at %q", got)
	}
}

// Deleting a TPM VM removes its TPM container (and variable store for local UEFI VMs) after libvirt
// removes the unmounted state.
func TestDeletedTPMVMLosesItsContainer(t *testing.T) {
	for _, tc := range []struct {
		name      string
		fixture   func(*testing.T) (protocol.VMCreateSpec, []managedJournal, string)
		withNVRAM bool
	}{
		{"nfs", nfsTPMTestVM, false},
		{"local-uefi", localTPMTestVM, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeTPMHost(t)
			vm, js, container := tc.fixture(t)
			vm.MediaID = ""
			js[1].Command.VM = &vm
			ctx := context.Background()
			e := migrationEngine(t)
			stubManagedDiskChains(e)
			js[1].Stage, js[1].Targets, js[1].MediaTarget, js[1].DriversTarget = "defined", []string{"vda"}, "sda", "sdb"
			for _, j := range js {
				saveMigrationJournal(t, e, j)
			}
			var nvram string
			if tc.withNVRAM {
				nvram = filepath.Join(filepath.Dir(container), "nvram.fd")
				if err := os.WriteFile(nvram, []byte("UEFI variables"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := createTPMContainer(ctx, container, false); err != nil {
				t.Fatal(err)
			}
			if err := mountTPMContainer(ctx, container, vm.ID); err != nil {
				t.Fatal(err)
			}
			tpmVirsh(t, vm.ID, "shut off")
			if nvram != "" {
				t.Setenv("VMHOST_NVRAM", nvram)
			}
			del := protocol.Command{OperationID: "del-1", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID}}
			if r, err := e.Execute(ctx, del, nil); err != nil || r.Status != "succeeded" {
				t.Fatalf("delete: %+v %v", r, err)
			}
			if _, err := os.Stat(container); !errors.Is(err, os.ErrNotExist) || len(f.mounts) != 0 {
				t.Fatalf("deleted VM kept its TPM container: %v mounts %v", err, f.mounts)
			}
			if nvram != "" {
				if _, err := os.Stat(nvram); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("deleted VM kept its variable store: %v", err)
				}
			}
		})
	}
}

// A UEFI TPM VM whose first disk is on local storage keeps nvram.fd and its TPM container in its
// VM folder, as a VM on shared storage does; libvirt's per-host directories hold nothing of it.
func TestLocalUEFITPMVMKeepsItsFirmwareInItsFolder(t *testing.T) {
	f := newFakeTPMHost(t)
	setForTest(t, &firmwareVariablesDir, t.TempDir())
	vm, js, container := localTPMTestVM(t)
	dir := filepath.Dir(js[1].Disks[0])
	nvram := managedNVRAMPath(vm, js[1].Disks)
	if nvram != filepath.Join(dir, "nvram.fd") || firmwareVariablesFile(nvram) != nil {
		t.Fatalf("local VM NVRAM at %q: %v", nvram, firmwareVariablesFile(nvram))
	}
	if got := vmTPMContainer(js, vm.ID); got != container {
		t.Fatalf("local VM TPM container %q, want %q", got, container)
	}
	ctx, mp := context.Background(), tpmStateDir(vm.ID)
	if err := createTPMContainer(ctx, container, false); err != nil {
		t.Fatal(err)
	}
	tpmVirsh(t, vm.ID, "shut off")
	if err := mountVMTPM(ctx, js, vm.ID); err != nil || f.names[mp] != container {
		t.Fatalf("local VM container mount: %v mounts %v", err, f.names)
	}
	// A diskless VM keeps libvirt's per-host places.
	diskless := vm
	diskless.Disks = []protocol.VMDisk{}
	if managedNVRAMPath(diskless, nil) != firmwareVariablesPath(vm.ID) || managedTPMContainerPath(diskless, nil) != "" {
		t.Fatal("a diskless VM's firmware left the host")
	}
}

func TestTPMContainerUsesOnlyCurrentSuccessfulRevision(t *testing.T) {
	vm, js, container := nfsTPMTestVM(t)
	js[1].TPMContainer = MigrationTPMContainer(container, "arrival-old")
	next := vm
	next.Revision++
	current := MigrationTPMContainer(container, "arrival-current")
	js = append(js, managedJournal{Command: protocol.Command{Kind: "vm-update", VM: &next},
		Result: protocol.Result{Status: "succeeded"}, Disks: js[1].Disks, TPMContainer: current})
	failed := next
	failed.Revision++
	js = append(js, managedJournal{Command: protocol.Command{Kind: "vm-update", VM: &failed},
		Result: protocol.Result{Status: "failed"}, TPMContainer: "wrong"})
	js = append(js, managedJournal{Command: protocol.Command{Kind: "snapshot-create", VM: &next},
		Result: protocol.Result{Status: "succeeded"}, TPMContainer: "snapshot-copy"})
	js = append(js, managedJournal{Command: protocol.Command{Kind: "vm-update", VM: &failed},
		Result: protocol.Result{Status: "needs_attention"}, TPMContainer: "uncertain-copy"})
	if got := vmTPMContainer(js, vm.ID); got != current {
		t.Fatalf("current container %q, want %q", got, current)
	}
	disabled := next
	disabled.Revision++
	disabled.Boot.TPM = protocol.TPMNone
	js = append(js, managedJournal{Command: protocol.Command{Kind: "vm-update", VM: &disabled},
		Result: protocol.Result{Status: "succeeded"}, Disks: js[1].Disks, TPMContainer: current})
	if got := vmTPMContainer(js, vm.ID); got != "" {
		t.Fatalf("disabled TPM still selected %q", got)
	}
	reverted := next
	reverted.Revision = disabled.Revision + 1
	js = append(js, managedJournal{Command: protocol.Command{Kind: "snapshot-revert", VM: &disabled},
		Result: protocol.Result{Status: "succeeded"}, RecoverySettled: true, RecoveryStage: "completed", RecoveryOutcome: "completed",
		SnapshotRevert: &managedSnapshotRevertRecord{ResultSpec: reverted}, TPMContainer: current})
	if got := vmTPMContainer(js, vm.ID); got != current {
		t.Fatalf("successful revert did not select its current TPM container: %q", got)
	}
}

func TestUncertainStartDoesNotUnmountTPM(t *testing.T) {
	f := newFakeTPMHost(t)
	vm, js, container := nfsTPMTestVM(t)
	ctx := context.Background()
	if err := createTPMContainer(ctx, container, false); err != nil {
		t.Fatal(err)
	}
	if err := mountTPMContainer(ctx, container, vm.ID); err != nil {
		t.Fatal(err)
	}
	js = append(js, managedJournal{Command: protocol.Command{Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm.ID, Action: "start"}},
		Stage: "powering", Result: protocol.Result{Status: "needs_attention"}})
	t.Setenv("VMHOST_VM_ID", vm.ID)
	t.Setenv("VMHOST_JOB", "job-held")
	fakeCommand(t, "virsh", fakeStartVirshStderr(t)+`case "$3" in list) echo "$VMHOST_VM_ID";; domstate) echo "shut off";; domjobinfo) say "$VMHOST_JOB"; exit 1;; *) exit 2;; esac`)
	if err := deactivateStoppedVMVolumes(ctx, js, vm); err == nil || f.names[tpmStateDir(vm.ID)] == "" {
		t.Fatalf("ambiguous start unmounted TPM: %v %v", err, f.names)
	}
	t.Setenv("VMHOST_JOB", "job-ended")
	if err := deactivateStoppedVMVolumes(ctx, js, vm); err != nil || f.names[tpmStateDir(vm.ID)] != "" {
		t.Fatalf("settled start kept TPM mounted: %v %v", err, f.names)
	}
}
