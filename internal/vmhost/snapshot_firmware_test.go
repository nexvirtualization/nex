// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// snapshotFirmwareLab is a host that registers a file repository and a shared LVM repository for
// one VM. Its NVRAM volumes are files in devices (a qcow2 image is "QCOW2:" before the variables, as
// the qemu-img fake converts it), and its TPM containers are the fake TPM host's.
type snapshotFirmwareLab struct {
	t          *testing.T
	e          *ManagedEngine
	vm         protocol.VMCreateSpec
	dir        string // the VM's directory on the file repository
	devices    string
	host       *fakeTPMHost
	failWrites bool // a write to a volume fails, as when the host loses power
	// owned is what the installs recorded through acquire.
	owned   []OwnedArtifact
	acquire Acquisition
}

func newSnapshotFirmwareLab(t *testing.T) *snapshotFirmwareLab {
	t.Helper()
	vm := lvmCrossSiteVM()
	e := lvmMigrationEngine(t, vm)
	root := t.TempDir()
	s := protocol.StorageRegistration{ID: "s", ClusterID: vm.ClusterID, HostID: vm.HostID, Path: root, Kind: protocol.StorageKindLocal}
	saveMigrationJournal(t, e, managedJournal{Command: protocol.Command{OperationID: "storage-1", Kind: "storage-register", Storage: &s}})
	l := &snapshotFirmwareLab{t: t, e: e, vm: vm, dir: filepath.Join(root, "nex/vms", vm.Folder), devices: t.TempDir(), host: newFakeTPMHost(t)}
	l.acquire = Acquisition{Owned: &l.owned, Save: func() error { return nil }}
	if err := os.MkdirAll(l.dir, 0700); err != nil {
		t.Fatal(err)
	}
	setForTest(t, &backupNVRAMOwner, func(context.Context) (int, int, error) { return os.Getuid(), os.Getgid(), nil })
	device := func(path string) string { return filepath.Join(l.devices, filepath.Base(path)) }
	tpm := nativeRun
	setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		out, err := tpm(ctx, name, args...)
		if err != nil {
			return out, err
		}
		switch name {
		case "lvcreate":
			err = os.WriteFile(device(args[len(args)-2]), nil, 0600)
		case "lvremove":
			err = os.Remove(device(args[len(args)-1]))
		case "lvrename":
			err = os.Rename(device(args[1]), device(args[2]))
		}
		if errors.Is(err, os.ErrNotExist) { // a container volume has no device file
			err = nil
		}
		return out, err
	})
	setForTest(t, &openVolume, func(path string, flag int) (*os.File, error) {
		if flag&os.O_WRONLY != 0 && l.failWrites {
			return nil, errors.New("power lost")
		}
		return os.OpenFile(device(path), flag, 0)
	})
	t.Setenv("NVRAM_ROOT", l.devices)
	fakeCommand(t, "qemu-img", `map() { case "$1" in /dev/*) echo "$NVRAM_ROOT/$(basename "$1")";; *) echo "$1";; esac; }
case "$1" in
convert)
	src=$(map "$6"); dst=$(map "$7")
	if [ "$3" = qcow2 ]; then tail -c +7 "$src" > "$dst"; else { printf 'QCOW2:'; cat "$src"; } > "$dst"; fi;;
check)
	for last; do :; done
	echo "{\"image-end-offset\": $(wc -c < "$(map "$last")" | tr -d ' ')}";;
*) exit 1;;
esac`)
	return l
}

// volume is the path of the VM's volume with the name suffix.
func (l *snapshotFirmwareLab) volume(suffix string) string {
	return lvmVolumePath(lvmTestVG, lvmVolumeName(l.vm.ID, suffix))
}

// putNVRAMVolume makes an NVRAM volume that holds image.
func (l *snapshotFirmwareLab) putNVRAMVolume(path, image string) {
	l.t.Helper()
	l.host.volumes[filepath.Base(path)] = true
	writeMigrationFile(l.t, filepath.Join(l.devices, filepath.Base(path)), image)
}

func (l *snapshotFirmwareLab) image(path string) string {
	l.t.Helper()
	return readTestFile(l.t, filepath.Join(l.devices, filepath.Base(path)))
}

func (l *snapshotFirmwareLab) hasVolume(path string) bool {
	_, ok := l.host.volumes[filepath.Base(path)]
	return ok
}

func (l *snapshotFirmwareLab) count(prefix string) int {
	n := 0
	for _, call := range l.host.calls {
		if strings.HasPrefix(call, prefix) {
			n++
		}
	}
	return n
}

func entryNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func TestSnapshotFirmwareNVRAMVolumeLeavesAndEnters(t *testing.T) {
	l := newSnapshotFirmwareLab(t)
	ctx, stage := context.Background(), t.TempDir()
	source := l.volume("snap-aaaaaaaaaaaa-nvram")
	l.putNVRAMVolume(source, "QCOW2:variables")

	size, err := l.e.ExportSnapshotFirmware(ctx, l.vm.ID, "nvram", source, stage, "extra-0")
	if err != nil || size != 9 || readTestFile(t, filepath.Join(stage, "extra-0")) != "variables" {
		t.Fatalf("export = %d, %v; staged %q", size, err, entryNames(t, stage))
	}
	if _, err = l.e.ExportSnapshotFirmware(ctx, l.vm.ID, "nvram", l.volume("snap-dddddddddddd-nvram"), stage, "extra-1"); err == nil {
		t.Error("a copy that does not exist was exported")
	}

	// An install the host's power loss interrupted leaves no copy, and its retry completes.
	dst := l.volume("snap-bbbbbbbbbbbb-nvram")
	l.failWrites = true
	if _, err = l.e.InstallSnapshotFirmware(ctx, l.vm.ID, "nvram", stage, "extra-0", dst, l.acquire); err == nil || l.hasVolume(dst) {
		t.Fatalf("interrupted install: err=%v, copy exists=%v", err, l.hasVolume(dst))
	}
	l.failWrites = false
	manifest, err := l.e.InstallSnapshotFirmware(ctx, l.vm.ID, "nvram", stage, "extra-0", dst, l.acquire)
	if err != nil || !l.hasVolume(dst) || l.hasVolume(nvramCopyPartial(dst)) || l.image(dst) != "QCOW2:variables" {
		t.Fatalf("install = %v; copy %v, partial %v, image %q", err, l.hasVolume(dst), l.hasVolume(nvramCopyPartial(dst)), l.image(dst))
	}
	// A capture's copy of the same variables has this manifest.
	if want, err := nvramVolumeManifest(ctx, source); err != nil || !snapshotManifestsEqual(manifest, want) {
		t.Fatalf("manifest %+v, want %+v (%v)", manifest, want, err)
	}

	creates := l.count("lvcreate")
	again, err := l.e.InstallSnapshotFirmware(ctx, l.vm.ID, "nvram", stage, "extra-0", dst, l.acquire)
	if err != nil || !snapshotManifestsEqual(again, manifest) || l.count("lvcreate") != creates {
		t.Fatalf("retry = %+v, %v; volumes created %d, was %d", again, err, l.count("lvcreate"), creates)
	}

	writeMigrationFile(t, filepath.Join(stage, "other"), "different")
	if _, err = l.e.InstallSnapshotFirmware(ctx, l.vm.ID, "nvram", stage, "other", dst, l.acquire); err == nil || l.image(dst) != "QCOW2:variables" {
		t.Fatalf("a volume with other content was accepted or rewritten: %v, %q", err, l.image(dst))
	}
}

func TestSnapshotFirmwareNVRAMFileCarriesACapturesModeAndOwner(t *testing.T) {
	l := newSnapshotFirmwareLab(t)
	ctx, stage := context.Background(), t.TempDir()
	source := filepath.Join(l.dir, "snapshot-op1-nvram")
	writeMigrationFile(t, source, "variables")

	size, err := l.e.ExportSnapshotFirmware(ctx, l.vm.ID, "nvram", source, stage, "extra-0")
	if err != nil || size != 9 || readTestFile(t, filepath.Join(stage, "extra-0")) != "variables" {
		t.Fatalf("export = %d, %v", size, err)
	}
	// The same staged store becomes a volume, and a file again.
	volume := l.volume("snap-cccccccccccc-nvram")
	if _, err = l.e.InstallSnapshotFirmware(ctx, l.vm.ID, "nvram", stage, "extra-0", volume, l.acquire); err != nil || l.image(volume) != "QCOW2:variables" {
		t.Fatalf("install on a volume: %v, %q", err, l.image(volume))
	}
	dst := filepath.Join(l.dir, "snapshot-op2-nvram")
	want, err := managedSnapshotManifest(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got, err := l.e.InstallSnapshotFirmware(ctx, l.vm.ID, "nvram", stage, "extra-0", dst, l.acquire)
		if err != nil || !snapshotManifestsEqual(got, want) {
			t.Fatalf("install = %+v, %v; want %+v", got, err, want)
		}
	}
	if info, err := os.Stat(dst); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("installed file = %v, %v", info, err)
	}
	if names := entryNames(t, l.dir); !slices.Equal(names, []string{"snapshot-op1-nvram", "snapshot-op2-nvram"}) {
		t.Fatalf("the VM directory holds %q", names)
	}

	writeMigrationFile(t, filepath.Join(stage, "other"), "different")
	if _, err = l.e.InstallSnapshotFirmware(ctx, l.vm.ID, "nvram", stage, "other", dst, l.acquire); err == nil || readTestFile(t, dst) != "variables" {
		t.Fatalf("a file with other content was accepted or rewritten: %v", err)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	writeMigrationFile(t, outside, "untouched")
	link := filepath.Join(l.dir, "snapshot-op3-nvram")
	if err = os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if _, err = l.e.InstallSnapshotFirmware(ctx, l.vm.ID, "nvram", stage, "extra-0", link, l.acquire); err == nil || readTestFile(t, outside) != "untouched" {
		t.Fatalf("a symlink took the install: %v", err)
	}
	if _, err = l.e.ExportSnapshotFirmware(ctx, l.vm.ID, "nvram", link, stage, "linked"); err == nil {
		t.Error("a symlink was exported")
	}
}

func TestSnapshotFirmwareTPMMovesBetweenTreeAndContainer(t *testing.T) {
	l := newSnapshotFirmwareLab(t)
	ctx, stage := context.Background(), t.TempDir()
	tree := filepath.Join(l.dir, "snapshot-op1-swtpm")
	writeMigrationFile(t, filepath.Join(tree, "tpm2", "tpm2-00.permall"), "sealed")
	if err := os.Chmod(filepath.Join(tree, "tpm2", "tpm2-00.permall"), 0640); err != nil {
		t.Fatal(err)
	}
	want, err := managedSnapshotManifest(ctx, tree)
	if err != nil {
		t.Fatal(err)
	}

	if size, err := l.e.ExportSnapshotFirmware(ctx, l.vm.ID, "tpm", tree, stage, "extra-0"); err != nil || size == 0 {
		t.Fatalf("tree export = %d, %v", size, err)
	}
	container := l.volume("snap-aaaaaaaaaaaa-swtpm")
	for range 2 {
		got, err := l.e.InstallSnapshotFirmware(ctx, l.vm.ID, "tpm", stage, "extra-0", container, l.acquire)
		if err != nil || !snapshotManifestsEqual(got, want) {
			t.Fatalf("container install = %+v, %v; want %+v", got, err, want)
		}
	}
	if formats := l.count("mkfs.ext4"); formats != 1 { // only the first install builds a container
		t.Fatalf("the install built %d containers", formats)
	}
	if held, err := tpmContainerManifest(ctx, container); err != nil || !snapshotManifestsEqual(held, want) {
		t.Fatalf("container holds %+v, %v", held, err)
	}

	// The container's state travels back as a tree.
	back := t.TempDir()
	if size, err := l.e.ExportSnapshotFirmware(ctx, l.vm.ID, "tpm", container, back, "extra-1"); err != nil || size == 0 {
		t.Fatalf("container export = %d, %v", size, err)
	}
	dst := filepath.Join(l.dir, "snapshot-op2-swtpm")
	for range 2 {
		got, err := l.e.InstallSnapshotFirmware(ctx, l.vm.ID, "tpm", back, "extra-1", dst, l.acquire)
		if err != nil || !snapshotManifestsEqual(got, want) {
			t.Fatalf("tree install = %+v, %v; want %+v", got, err, want)
		}
	}

	if len(l.owned) != 2 || l.owned[0].Path != container || l.owned[1].Path != dst || l.owned[0].Tree || !l.owned[1].Tree {
		t.Fatalf("recorded %+v, want the container and the tree once each", l.owned)
	}

	// Other state never replaces a copy that exists.
	other := filepath.Join(l.dir, "snapshot-op3-swtpm")
	writeMigrationFile(t, filepath.Join(other, "tpm2", "tpm2-00.permall"), "other")
	if _, err = l.e.ExportSnapshotFirmware(ctx, l.vm.ID, "tpm", other, stage, "extra-2"); err != nil {
		t.Fatal(err)
	}
	for _, existing := range []string{container, dst} {
		if _, err = l.e.InstallSnapshotFirmware(ctx, l.vm.ID, "tpm", stage, "extra-2", existing, l.acquire); err == nil {
			t.Errorf("state replaced %s", existing)
		}
		if held, err := managedSnapshotManifest(ctx, existing); err != nil || !snapshotManifestsEqual(held, want) {
			t.Errorf("%s holds %+v, %v", existing, held, err)
		}
	}
	if len(l.host.mounts) != 0 {
		t.Fatalf("containers stay mounted: %v", l.host.mounts)
	}
	if names := entryNames(t, stage); slices.ContainsFunc(names, func(n string) bool { return strings.HasPrefix(n, ".nex-tree-") }) {
		t.Fatalf("the staging directory holds %q", names)
	}
}

// Record only copies the installer creates. Abort removes recorded trees
// with their contents and leaves existing copies alone, even on a match.
func TestSnapshotFirmwareRecordsOnlyTheCopiesItMade(t *testing.T) {
	l := newSnapshotFirmwareLab(t)
	ctx, stage := context.Background(), t.TempDir()
	writeMigrationFile(t, filepath.Join(stage, "extra-0"), "variables")
	found := filepath.Join(l.dir, "snapshot-op1-nvram")
	writeMigrationFile(t, found, "variables")
	if _, err := l.e.InstallSnapshotFirmware(ctx, l.vm.ID, "nvram", stage, "extra-0", found, l.acquire); err != nil || len(l.owned) != 0 {
		t.Fatalf("a found equal copy: %v, recorded %+v", err, l.owned)
	}
	other := filepath.Join(l.dir, "snapshot-op2-nvram")
	writeMigrationFile(t, other, "different")
	if _, err := l.e.InstallSnapshotFirmware(ctx, l.vm.ID, "nvram", stage, "extra-0", other, l.acquire); err == nil || len(l.owned) != 0 {
		t.Fatalf("a found other copy: %v, recorded %+v", err, l.owned)
	}

	tree := filepath.Join(l.dir, "snapshot-op3-swtpm")
	writeMigrationFile(t, filepath.Join(tree, "tpm2", "tpm2-00.permall"), "sealed")
	if _, err := l.e.ExportSnapshotFirmware(ctx, l.vm.ID, "tpm", tree, stage, "extra-1"); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(l.dir, "snapshot-op4-swtpm")
	if _, err := l.e.InstallSnapshotFirmware(ctx, l.vm.ID, "tpm", stage, "extra-1", dst, l.acquire); err != nil || len(l.owned) != 1 || !l.owned[0].Tree {
		t.Fatalf("a tree it built: %v, recorded %+v", err, l.owned)
	}
	if err := RemoveOwned(ctx, l.owned[0]); err != nil || exists(dst) {
		t.Fatalf("removing the recorded tree: %v, still there %v", err, exists(dst))
	}
	for _, kept := range []string{found, other, tree} {
		if !exists(kept) {
			t.Errorf("%s was removed", kept)
		}
	}
}

func TestSnapshotFirmwareRefusesWhatIsNotThisVMsSnapshotCopy(t *testing.T) {
	l := newSnapshotFirmwareLab(t)
	ctx, stage := context.Background(), t.TempDir()
	other := "00000000-0000-4000-8000-000000000000"
	nvram := l.volume("snap-aaaaaaaaaaaa-nvram")
	writeMigrationFile(t, filepath.Join(stage, "in"), "variables")
	writeMigrationFile(t, filepath.Join(stage, "in.tar"), "not an archive")
	for _, tc := range []struct{ name, kind, path string }{
		{"another VM's volume", "nvram", lvmVolumePath(lvmTestVG, lvmVolumeName(other, "snap-aaaaaaaaaaaa-nvram"))},
		{"an unregistered volume group", "nvram", lvmVolumePath("nex_"+strings.Repeat("f", 32), lvmVolumeName(l.vm.ID, "snap-aaaaaaaaaaaa-nvram"))},
		{"the VM's own NVRAM volume", "nvram", l.volume("nvram")},
		{"the VM's own TPM container", "tpm", l.volume("tpm")},
		{"a disk volume", "nvram", lvmVolumePath(lvmTestVG, lvmDiskName(l.vm.ID, 0))},
		{"a set-aside volume", "nvram", l.volume("snap-aaaaaaaaaaaa-prev-nvram")},
		{"a partial volume", "nvram", nvramCopyPartial(nvram)},
		{"TPM state named as NVRAM", "nvram", l.volume("snap-aaaaaaaaaaaa-swtpm")},
		{"NVRAM named as TPM", "tpm", nvram},
		{"an unknown kind", "firmware", nvram},
		{"another VM's directory", "nvram", filepath.Join(filepath.Dir(l.dir), other, "snapshot-op1-nvram")},
		{"outside the storage", "nvram", filepath.Join(t.TempDir(), "snapshot-op1-nvram")},
		{"a subdirectory", "nvram", filepath.Join(l.dir, "sub", "snapshot-op1-nvram")},
		{"the live store", "nvram", filepath.Join(l.dir, "nvram.fd")},
		{"a relative path", "nvram", "snapshot-op1-nvram"},
		{"an unclean path", "nvram", l.dir + "/../" + filepath.Base(l.dir) + "/snapshot-op1-nvram"},
		{"a tree named as NVRAM", "nvram", filepath.Join(l.dir, "snapshot-op1-swtpm")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := l.e.ExportSnapshotFirmware(ctx, l.vm.ID, tc.kind, tc.path, stage, "out"); err == nil {
				t.Error("exported")
			}
			if _, err := l.e.InstallSnapshotFirmware(ctx, l.vm.ID, tc.kind, stage, "in", tc.path, l.acquire); err == nil {
				t.Error("installed")
			}
		})
	}
	for _, call := range []string{"lvcreate", "lvremove", "lvrename", "mkfs.ext4"} {
		if l.count(call) != 0 {
			t.Errorf("a refused request ran %s: %q", call, l.host.calls)
		}
	}
	if names := entryNames(t, stage); !slices.Equal(names, []string{"in", "in.tar"}) {
		t.Errorf("a refused export wrote into the staging directory: %q", names)
	}

	valid := filepath.Join(l.dir, "snapshot-op1-nvram")
	writeMigrationFile(t, valid, "variables")
	for _, name := range []string{"", ".", "..", "a/b", "../in"} {
		if _, err := l.e.ExportSnapshotFirmware(ctx, l.vm.ID, "nvram", valid, stage, name); err == nil {
			t.Errorf("export staged as %q", name)
		}
		if _, err := l.e.InstallSnapshotFirmware(ctx, l.vm.ID, "nvram", stage, name, filepath.Join(l.dir, "snapshot-op2-nvram"), l.acquire); err == nil {
			t.Errorf("install from %q", name)
		}
	}
	if _, err := l.e.ExportSnapshotFirmware(ctx, l.vm.ID, "nvram", valid, "stage", "out"); err == nil {
		t.Error("export into a relative staging directory")
	}
	if _, err := l.e.ExportSnapshotFirmware(ctx, "not-a-vm", "nvram", valid, stage, "out"); err == nil {
		t.Error("export for an invalid VM identity")
	}
}
