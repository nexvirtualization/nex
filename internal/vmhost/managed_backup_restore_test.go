// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// restoreLab is a host with one local storage, a fake libvirt that holds at most the domains
// define gives it, and a staged backup of one 1 GiB disk written with real qemu-img.
type restoreLab struct {
	e       *ManagedEngine
	vm      protocol.VMCreateSpec
	storage protocol.StorageRegistration
	src     RestoreSource
	state   string // where the fake libvirt keeps its domains
}

func newRestoreLab(t *testing.T) *restoreLab {
	t.Helper()
	for _, tool := range []string{"qemu-img", "qemu-io"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " is not installed")
		}
	}
	e, vm, s := placementEngine(t)
	placementNative(t, s, func(uint64) error { return nil })
	setForTest(t, &trustedManagedPathFn, func(string) error { return nil })
	vm.ID, vm.Name = "aaaaaaaa-1111-4111-8111-111111111111", "copy"
	vm.Folder = protocol.StorageFolder(vm.Name, vm.ID)
	vm.Disks[0].SizeGiB = 1
	l := &restoreLab{e: e, vm: vm, storage: s, state: t.TempDir()}
	l.src = RestoreSource{Dir: t.TempDir()}
	staged := filepath.Join(l.src.Dir, "pt", "vda.qcow2")
	if err := os.MkdirAll(filepath.Dir(staged), 0700); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"qemu-img", "create", "-q", "-f", "qcow2", staged, "1G"}, {"qemu-io", "-c", "write -P 0x5a 0 64k", staged}} {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %v %s", args, err, out)
		}
	}
	l.src.Disks = []protocol.BackupDiskArtifact{{Target: "vda", Filename: "pt/vda.qcow2", Format: "qcow2"}}
	t.Setenv("RESTORE_STATE", l.state)
	fakeCommand(t, "virsh", `s="$RESTORE_STATE"
case "$3" in
domcapabilities) echo '<domainCapabilities><domain>kvm</domain><arch>x86_64</arch><os supported="yes"><enum name="firmware"><value>efi</value></enum></os><devices><tpm supported="yes"><enum name="model"><value>tpm-crb</value></enum><enum name="backendModel"><value>emulator</value></enum><enum name="backendVersion"><value>2.0</value></enum></tpm></devices></domainCapabilities>';;
list) for d in "$s"/*.xml; do test -f "$d" || continue; if test "$5" = --name; then cat "${d%.xml}.name"; else basename "$d" .xml; fi; done;;
domstate) test -f "$s/$4.xml" || { echo "error: failed to get domain '$4'" >&2; exit 1; }; cat "$s/$4.state" 2>/dev/null || echo 'shut off';;
dumpxml) test -f "$s/$4.xml" || { echo "error: failed to get domain '$4'" >&2; exit 1; }; cat "$s/$4.xml";;
define) if test -f "$s/define-fails"; then rm "$s/define-fails"; exit 1; fi
  id=$(sed -n 's:.*<uuid>\(.*\)</uuid>.*:\1:p' "$4" | head -1); name=$(sed -n 's:.*<name>\(.*\)</name>.*:\1:p' "$4" | head -1)
  cp "$4" "$s/$id.xml"; echo "$name" > "$s/$id.name"; echo "$id" >> "$s/defines";;
undefine) rm -f "$s/$4.xml" "$s/$4.name";;
autostart) ;;
dominfo) echo 'Autostart:      disable';;
snapshot-list) ;;
checkpoint-list) printf '\n';;
*) echo "unexpected virsh $*" >&2; exit 2;;
esac`)
	// The observer proves the definition landed; libvirt's own observation is tested elsewhere.
	e.observe = func(_ context.Context, j managedJournal, _ string) error {
		if !fileExists(filepath.Join(l.state, j.Command.VM.ID+".xml")) {
			return errors.New("the VM is not defined")
		}
		return nil
	}
	return l
}

func (l *restoreLab) define(t *testing.T, id string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(l.state, id+".xml"), []byte("<domain><uuid>"+id+"</uuid></domain>"), 0600); err != nil {
		t.Fatal(err)
	}
}

// restore writes and defines the lab's backup as new under operationID, as a re-drive does: a
// restore whose definition began is only finished.
func (l *restoreLab) restore(operationID string, spec protocol.VMCreateSpec) (RestoreOutputs, error) {
	ctx := context.Background()
	out, defined, err := l.e.RestoredOutputs(operationID)
	if err != nil {
		return out, err
	}
	if !defined {
		plan, err := l.e.RestorePlan(operationID, spec)
		if err != nil {
			return out, err
		}
		if out, err = l.e.RestoreWrite(ctx, operationID, plan.Spec, l.src); err != nil {
			return out, err
		}
	}
	return out, l.e.RestoreDefine(ctx, operationID, out, false)
}

func (l *restoreLab) vmsDir() string { return filepath.Join(l.storage.Path, protocol.NexShareVMsDir) }

func sameImageContent(t *testing.T, a, b string) {
	t.Helper()
	if out, err := exec.Command("qemu-img", "compare", "-q", a, b).CombinedOutput(); err != nil {
		t.Fatalf("%s differs from %s: %v %s", b, a, err, out)
	}
}

// A backup names each disk as the VM did, which after a disk was added or moved to another bus is
// not the name the restored VM gives it. The order says which disk is which.
func TestRestoreTakesDisksInTheBackupsOrder(t *testing.T) {
	spec := protocol.VMCreateSpec{Disks: []protocol.VMDisk{{Name: "system", SizeGiB: 1, Bus: "virtio"}, {Name: "data", SizeGiB: 1, Bus: "virtio"}}}
	for _, names := range [][]string{{"vda", "vdb"}, {"vdb", "vda"}, {"sdc", "vda"}} {
		src := RestoreSource{Dir: t.TempDir()}
		var want []string
		for _, name := range names {
			file := filepath.Join(src.Dir, name+".qcow2")
			header := binary.BigEndian.AppendUint64([]byte("QFI\xfb"+strings.Repeat("\x00", 20)), 1<<30)
			if err := os.WriteFile(file, header, 0600); err != nil {
				t.Fatal(err)
			}
			src.Disks = append(src.Disks, protocol.BackupDiskArtifact{Target: name, Filename: name + ".qcow2", Format: "qcow2"})
			want = append(want, file)
		}
		if got, err := CheckRestoreSource(context.Background(), src, spec); err != nil || !slices.Equal(got, want) {
			t.Fatalf("%v: restore reads %v, %v", names, got, err)
		}
		src.Disks = src.Disks[:1]
		if _, err := CheckRestoreSource(context.Background(), src, spec); err == nil {
			t.Fatalf("%v: a backup with a disk missing was accepted", names)
		}
	}
}

// A restore writes only outputs named after its operation and never a folder, disk or firmware
// file it found under the VM's name, even one that is empty or the restore's ordinary folder.
func TestRestoreNeverWritesFoundOutputs(t *testing.T) {
	l := newRestoreLab(t)
	found := filepath.Join(l.vmsDir(), l.vm.Folder)
	if err := os.MkdirAll(found, 0711); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"disk-0.qcow2", "nvram.fd", "tpm.img"} {
		if err := os.WriteFile(filepath.Join(found, name), []byte("another VM's "+name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := l.restore("restore-found-1", l.vm)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(l.vmsDir(), "copy-"+vmRestoreTag(l.vm, "restore-found-1")+"-"+l.vm.ID, "disk-0.qcow2"); out.Disks[0] != want || out.Spec.Folder != filepath.Base(filepath.Dir(want)) {
		t.Fatalf("restore wrote %v in folder %s, want %s", out.Disks, out.Spec.Folder, want)
	}
	for _, name := range []string{"disk-0.qcow2", "nvram.fd", "tpm.img"} {
		if got, _ := os.ReadFile(filepath.Join(found, name)); string(got) != "another VM's "+name {
			t.Fatalf("restore wrote the %s it found: %q", name, got)
		}
	}
	sameImageContent(t, filepath.Join(l.src.Dir, "pt/vda.qcow2"), out.Disks[0])

	// On shared LVM it writes its own volume, never the VM's ordinarily named one it found, and
	// gives the new volume back once the VM is defined stopped.
	t.Run("shared LVM", func(t *testing.T) {
		l := newRestoreLab(t)
		s := sharedLVMTestRegistration()
		applied := s
		applied.Path = "/dev/" + testVolumeGroup
		saveMigrationJournal(t, l.e, managedJournal{Command: protocol.Command{OperationID: "storage-lvm", Kind: "storage-register", Storage: &s}, AppliedStorage: &applied})
		setForTest(t, &managedStorageReadyFn, func(context.Context, protocol.StorageRegistration, uint64) (storageAccess, error) {
			return storageAccess{Path: applied.Path, Available: 1 << 40, Total: 2 << 40, Health: "healthy"}, nil
		})
		vm := l.vm
		vm.ClusterID, vm.HostID, vm.Disks[0].StorageID = s.ClusterID, s.HostID, s.ID
		found := lvmDiskName(vm.ID, 0)
		volumes := map[string]bool{found: false}
		calls := fakeLVM(t, volumes)
		fakeCommand(t, "qemu-img", `case "$1" in
measure) echo '{"fully-allocated": 1074135040}';;
info) echo '{"format":"qcow2"}';;
convert) eval "echo \"\${$#}\"" >> "$RESTORE_STATE/converted";;
*) exit 2;;
esac`)
		out, err := l.restore("restore-found-lv", vm)
		if err != nil {
			t.Fatal(err)
		}
		mine := lvmVolumeName(vm.ID, vmRestoreTag(vm, "restore-found-lv")+"-disk0")
		raw, _ := os.ReadFile(filepath.Join(l.state, "converted"))
		if converted := strings.Fields(string(raw)); out.Disks[0] != lvmVolumePath(testVolumeGroup, mine) || !slices.Equal(converted, out.Disks) {
			t.Fatalf("restore wrote %q into %v, want its own volume %s", raw, out.Disks, mine)
		}
		for _, call := range *calls {
			if strings.Contains(call, testVolumeGroup+"/"+found) || strings.Contains(call, "--name "+found) {
				t.Fatalf("restore touched the volume it found: %s", call)
			}
		}
		if active, ok := volumes[mine]; !ok || active {
			t.Fatalf("restored volume present %v, still active %v; calls %q", ok, active, *calls)
		}
		// A volume keeps no write time, so a copy that lost its VM ID is always kept.
		kept := vm
		kept.HostID = "host-b"
		if err := l.e.RestoreDiscardUnused(context.Background(), "restore-found-lv", out.Spec, kept); !errors.Is(err, ErrRestoredVMUsed) || !fileExists(filepath.Join(l.state, vm.ID+".xml")) {
			t.Fatalf("discard of a restored VM on shared LVM = %v", err)
		}
		if _, present := volumes[mine]; !present {
			t.Fatal("the discard removed the restored volume")
		}
	})
}

// Each stage of a restore as new may be cut short by a crash; the retry of the same operation
// removes only its own partial outputs, writes them again and ends with one VM, never touching
// anything it did not create.
func TestRestoreAsNewRetryAfterCrashAtEveryStage(t *testing.T) {
	for _, crash := range []string{"disk-create", "disk-convert", "nvram", "tpm", "defining", "define"} {
		t.Run(crash, func(t *testing.T) {
			l := newRestoreLab(t)
			vm := l.vm
			vm.Boot = protocol.VMBoot{Firmware: "uefi", TPM: protocol.TPM20}
			newFakeTPMHost(t)
			setForTest(t, &backupNVRAMOwner, func(context.Context) (int, int, error) { return os.Getuid(), os.Getgid(), nil })
			setForTest(t, &backupTPMOwner, func() (int, int, error) { return os.Getuid(), os.Getgid(), nil })
			l.src.Firmware = stagedFirmware(t, l.src.Dir)
			foreign := filepath.Join(l.vmsDir(), vm.Folder, "disk-0.qcow2")
			if err := os.MkdirAll(filepath.Dir(foreign), 0711); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(foreign, []byte("foreign"), 0600); err != nil {
				t.Fatal(err)
			}
			op := "restore-crash-" + crash
			var restoreErr error
			switch crash {
			case "disk-create", "disk-convert":
				// The convert dies after it created (or half wrote) the disk.
				real, _ := exec.LookPath("qemu-img")
				t.Setenv("RESTORE_CRASH", filepath.Join(l.state, "crash"))
				if err := os.WriteFile(filepath.Join(l.state, "crash"), []byte(crash), 0600); err != nil {
					t.Fatal(err)
				}
				fakeCommand(t, "qemu-img", `if test "$1" = convert && test -f "$RESTORE_CRASH"; then
  for last; do :; done
  if test "$(cat "$RESTORE_CRASH")" = disk-convert; then printf 'half written' > "$last"; else : > "$last"; fi
  rm "$RESTORE_CRASH"; exit 1
fi
exec `+real+` "$@"`)
			case "nvram":
				calls := 0
				setForTest(t, &backupNVRAMOwner, func(context.Context) (int, int, error) {
					if calls++; calls == 1 {
						return 0, 0, errors.New("crash")
					}
					return os.Getuid(), os.Getgid(), nil
				})
			case "tpm":
				calls := 0
				setForTest(t, &backupTPMOwner, func() (int, int, error) {
					if calls++; calls == 1 {
						return 0, 0, errors.New("crash")
					}
					return os.Getuid(), os.Getgid(), nil
				})
			case "defining":
				if err := os.WriteFile(filepath.Join(l.state, "define-fails"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "define":
				// libvirt defined the VM, then the process died before the step settled.
				observe, calls := l.e.observe, 0
				l.e.observe = func(ctx context.Context, j managedJournal, state string) error {
					if fileExists(filepath.Join(l.state, j.Command.VM.ID+".xml")) {
						if calls++; calls == 1 {
							return errors.New("crash")
						}
					}
					return observe(ctx, j, state)
				}
			}
			want := map[string]string{"disk-create": "cannot write the backup image", "disk-convert": "cannot write the backup image",
				"nvram": "crash", "tpm": "crash", "defining": "settings were saved", "define": "crash"}[crash]
			if _, restoreErr = l.restore(op, vm); restoreErr == nil || !strings.Contains(restoreErr.Error(), want) {
				t.Fatalf("the crash did not stop the restore: %v", restoreErr)
			}
			out, err := l.restore(op, vm)
			if err != nil {
				t.Fatalf("retry after a crash at %s: %v", crash, err)
			}
			defines, _ := os.ReadFile(filepath.Join(l.state, "defines"))
			if strings.Count(string(defines), vm.ID) != 1 {
				t.Fatalf("libvirt defined the VM %q", defines)
			}
			js := journalsOf(t, l.e)
			registered := slices.IndexFunc(js, func(j managedJournal) bool { return j.Command.VM != nil && j.Command.VM.ID == vm.ID })
			if registered < 0 || js[registered].Command.OperationID != op || js[registered].Stage != "defined" || js[registered].Result.Status != "succeeded" ||
				slices.ContainsFunc(js[registered+1:], func(j managedJournal) bool { return j.Command.VM != nil && j.Command.VM.ID == vm.ID }) {
				t.Fatalf("restore registered %+v", js)
			}
			if got, _ := os.ReadFile(foreign); string(got) != "foreign" {
				t.Fatalf("restore wrote a file it did not create: %q", got)
			}
			entries, _ := os.ReadDir(l.vmsDir())
			if len(entries) != 2 {
				t.Fatalf("VM folders after the retry: %v", entries)
			}
			sameImageContent(t, filepath.Join(l.src.Dir, "pt/vda.qcow2"), out.Disks[0])
			if out.NVRAM != filepath.Join(filepath.Dir(out.Disks[0]), "nvram.fd") || out.TPM != filepath.Join(filepath.Dir(out.Disks[0]), "tpm.img") || !fileExists(out.NVRAM) || !fileExists(out.TPM) {
				t.Fatalf("firmware outputs %+v", out)
			}
		})
	}
}

// stagedFirmware stages a variable store and a TPM archive the way a backup holds them.
func stagedFirmware(t *testing.T, dir string) []protocol.BackupFirmwareArtifact {
	t.Helper()
	nvram := filepath.Join(dir, "pt", "nvram")
	if err := os.WriteFile(nvram, []byte("backed-up variables"), 0600); err != nil {
		t.Fatal(err)
	}
	sum, size, err := fileSHA256(nvram)
	if err != nil {
		t.Fatal(err)
	}
	archiveDir, tpm := writeTPMArchive(t, "sealed keys")
	if err := copyNewFile(filepath.Join(archiveDir, tpm.Filename), filepath.Join(dir, "pt", tpm.Filename)); err != nil {
		t.Fatal(err)
	}
	tpm.Filename = "pt/" + tpm.Filename
	return []protocol.BackupFirmwareArtifact{{Kind: "nvram", Filename: "pt/nvram", SHA256: sum, Size: size}, tpm}
}

// A thin backup restored onto storage that offers only thick disks is written thick, as a clone
// adapts, and the VM is registered that way.
func TestRestoreThinBackupOntoThickStorage(t *testing.T) {
	l := newRestoreLab(t)
	l.storage.Capabilities = protocol.StorageCapabilities{VMDisk: true, Thick: true}
	if err := l.e.save(managedJournal{Command: protocol.Command{OperationID: "storage", Kind: "storage-register", Storage: &l.storage}, Result: protocol.Result{OperationID: "storage", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	vm := l.vm
	vm.Disks[0].Thin = true
	out, err := l.restore("restore-thick", vm)
	if err != nil {
		t.Fatal(err)
	}
	if out.Spec.Disks[0].Thin {
		t.Fatal("the restored disk is registered thin on thick-only storage")
	}
	info, err := os.Stat(out.Disks[0])
	if err != nil || info.Size() < 1<<30 {
		t.Fatalf("thick disk was not preallocated: %v %v", info, err)
	}
}

// newRestoreReplaceLab is the restore lab with the VM to replace already defined on this host.
func newRestoreReplaceLab(t *testing.T, tpm bool) (*restoreLab, protocol.VMCreateSpec, string) {
	t.Helper()
	l := newRestoreLab(t)
	current := l.vm
	original := filepath.Join(l.vmsDir(), current.Folder, "disk-0.qcow2")
	if err := os.MkdirAll(filepath.Dir(original), 0711); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("qemu-img", "create", "-q", "-f", "qcow2", original, "1G").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	j := managedJournal{Command: protocol.Command{OperationID: "create-original", Kind: "vm-create", VM: &current},
		Result: protocol.Result{OperationID: "create-original", Status: "succeeded"}, Stage: "defined",
		Disks: []string{original}, DiskChains: [][]string{{original}}, Targets: []string{"vda"}, Domain: []byte("<domain/>")}
	if err := l.e.save(j); err != nil {
		t.Fatal(err)
	}
	l.define(t, current.ID)
	l.e.observeChains = func(_ context.Context, _ []managedJournal, j managedJournal) ([][]string, error) {
		return managedDiskChains(j)
	}
	if tpm {
		newFakeTPMHost(t)
		setForTest(t, &backupNVRAMOwner, func(context.Context) (int, int, error) { return os.Getuid(), os.Getgid(), nil })
		setForTest(t, &backupTPMOwner, func() (int, int, error) { return os.Getuid(), os.Getgid(), nil })
		l.src.Firmware = stagedFirmware(t, l.src.Dir)
	}
	next := current
	next.Revision++
	if tpm {
		next.Boot = protocol.VMBoot{Firmware: "uefi", TPM: protocol.TPM20}
	}
	return l, next, original
}

func (l *restoreLab) replace(operationID string, spec protocol.VMCreateSpec) (RestoreOutputs, error) {
	ctx := context.Background()
	out, defined, err := l.e.RestoredOutputs(operationID)
	if err != nil || defined {
		if err == nil {
			err = l.e.RestoreDefine(ctx, operationID, out, true)
		}
		return out, err
	}
	plan, err := l.e.RestorePlan(operationID, spec)
	if err == nil {
		out, err = l.e.RestoreWrite(ctx, operationID, plan.Spec, l.src)
	}
	if err == nil {
		err = l.e.RestoreDefine(ctx, operationID, out, true)
	}
	return out, err
}

// A replace sets the VM's originals aside as a retained set beside them and defines the VM on
// new outputs named after the operation. (The agent deletes the VM's snapshots first.)
func TestReplaceRetainsOriginalsAsASet(t *testing.T) {
	l, next, original := newRestoreReplaceLab(t, false)
	out, err := l.replace("replace-1", next)
	if err != nil {
		t.Fatal(err)
	}
	kept := retainedPath(original, "replace-1")
	if fileExists(original) || !fileExists(kept) || kept != filepath.Join(filepath.Dir(original), "retained", "replace-1", "disk-0.qcow2") {
		t.Fatalf("original not set aside at %s", kept)
	}
	if strings.HasPrefix(out.Disks[0], filepath.Dir(original)+"/") || out.Spec.Folder == l.vm.Folder {
		t.Fatalf("replace wrote into the VM's original folder: %v", out.Disks)
	}
	js := journalsOf(t, l.e)
	if !hasRetainedOriginals(js, l.vm.ID) {
		t.Fatal("the retained set is not reported")
	}
	if generation, err := l.e.DiskGeneration(l.vm.ID); err != nil || generation == 0 {
		t.Fatalf("replace did not count a disk generation: %d %v", generation, err)
	}
	// A retry after the replace finished changes nothing.
	if _, err := l.replace("replace-1", next); err != nil || !fileExists(kept) {
		t.Fatalf("retry of a finished replace: %v", err)
	}
}

// A replace never overwrites a powered VM.
func TestReplaceRefusesRunningVM(t *testing.T) {
	l, next, original := newRestoreReplaceLab(t, false)
	if err := os.WriteFile(filepath.Join(l.state, l.vm.ID+".state"), []byte("running\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := l.replace("replace-running", next); err == nil || !strings.Contains(err.Error(), "Shut down the original VM") {
		t.Fatalf("replace of a running VM = %v", err)
	}
	if _, defined, _ := l.e.RestoredOutputs("replace-running"); defined || !fileExists(original) {
		t.Fatal("the refused replace changed the VM")
	}
}

// A VM backed up with a TPM is restored with it even when the VM being replaced has none.
func TestRestoreInstallsBackupTPMWhenVMHasNone(t *testing.T) {
	l, next, _ := newRestoreReplaceLab(t, true)
	out, err := l.replace("replace-tpm", next)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Spec.Boot.TPMEnabled() || out.TPM == "" || !fileExists(out.TPM) {
		t.Fatalf("the backup's TPM was not installed: %+v", out)
	}
	js := journalsOf(t, l.e)
	if cur, err := managedCurrent(js, l.vm.ID); err != nil || cur.TPMContainer != out.TPM {
		t.Fatalf("the VM does not use the restored TPM: %+v %v", cur.TPMContainer, err)
	}
}

// A VM that keeps originals may not move, but its own layout is known, and the recovery record needs it.
// The originals of a replace are not part of it; those an import recorded with the VM are.
func TestLayoutOfAVMThatKeepsOriginals(t *testing.T) {
	l, next, _ := newRestoreReplaceLab(t, false)
	out, err := l.replace("replace-1", next)
	if err != nil {
		t.Fatal(err)
	}
	var blocked *MigrationLayoutBlockedError
	layout, err := l.e.MigrationLayout(context.Background(), l.vm.ID, false, "")
	if !errors.As(err, &blocked) || !slices.Equal(layout.Disks, out.Disks) || layout.Spec.Folder != out.Spec.Folder || len(layout.Retained) != 0 {
		t.Fatalf("layout after a replace = %+v, %v", layout, err)
	}
	kept := MigrationRetained{Path: filepath.Join(filepath.Dir(out.Disks[0]), "old.qcow2"), StorageID: out.Spec.Disks[0].StorageID}
	op := MigrationJournalID("storage-import-1")
	if err := l.e.save(managedJournal{Command: protocol.Command{OperationID: op, Kind: "vm-update", VM: &out.Spec}, Result: protocol.Result{OperationID: op, Status: "succeeded"}, Stage: "defined",
		Disks: out.Disks, DiskChains: [][]string{out.Disks}, Targets: []string{"vda"}, Retained: []string{kept.Path}, RetainedStorage: map[string]string{kept.Path: kept.StorageID}}); err != nil {
		t.Fatal(err)
	}
	if layout, err = l.e.MigrationLayout(context.Background(), l.vm.ID, false, ""); !errors.As(err, &blocked) || !slices.Equal(layout.Retained, []MigrationRetained{kept}) {
		t.Fatalf("layout after an import with originals = %+v, %v", layout, err)
	}
}

// Releasing the retained originals removes the replace's set and nothing else: not the VM's
// current disks, and not a file of another VM's folder that happens to sit beside the set.
func TestReleaseRetainedRemovesOnlyItsSet(t *testing.T) {
	l, next, original := newRestoreReplaceLab(t, false)
	out, err := l.replace("replace-release", next)
	if err != nil {
		t.Fatal(err)
	}
	neighbour := filepath.Join(filepath.Dir(original), "retained", "other-op", "disk-0.qcow2")
	if err := os.MkdirAll(filepath.Dir(neighbour), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(neighbour, []byte("not this replace's"), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := l.e.Execute(context.Background(), protocol.Command{OperationID: "release-1", Kind: "vm-release-retained",
		ReleaseRetained: &protocol.VMReleaseRetainedRequest{VMID: l.vm.ID, ClusterID: l.vm.ClusterID, HostID: l.vm.HostID, Confirmation: l.vm.Name}}, nil)
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("release = %+v %v", result, err)
	}
	if fileExists(retainedPath(original, "replace-release")) || !fileExists(out.Disks[0]) || !fileExists(neighbour) {
		t.Fatal("release removed something other than its set, or left the set")
	}
	if hasRetainedOriginals(journalsOf(t, l.e), l.vm.ID) {
		t.Fatal("released set still reported")
	}
}

// Every VM point of both committed fixture repositories restores as new: each full, and each
// point of the incremental chain, whose disks are converted from the chain as it lies in the
// repository (a restore stages point folders side by side, as the repository keeps them).
func TestBackupFixturesRestoreAsNew(t *testing.T) {
	for _, fixture := range []string{"v098", "v1", "references"} {
		t.Run(fixture, func(t *testing.T) { restoreFixtureVMPointsAsNew(t, fixture) })
	}
}

func restoreFixtureVMPointsAsNew(t *testing.T, fixture string) {
	root := filepath.Join("..", "agent", "testdata", "backup-repository", fixture, "site-fixture", "cluster-fixture", "vms")
	points, err := filepath.Glob(filepath.Join(root, "*", "*", "manifest.json"))
	want := 5
	if fixture == "references" {
		want = 1
	}
	if err != nil || len(points) != want {
		t.Fatalf("fixture VM points %v, %v", points, err)
	}
	for _, manifestPath := range points {
		pointDir := filepath.Dir(manifestPath)
		t.Run(filepath.Base(pointDir), func(t *testing.T) {
			l := newRestoreLab(t)
			newFakeTPMHost(t)
			setForTest(t, &backupNVRAMOwner, func(context.Context) (int, int, error) { return os.Getuid(), os.Getgid(), nil })
			setForTest(t, &backupTPMOwner, func() (int, int, error) { return os.Getuid(), os.Getgid(), nil })
			raw, err := os.ReadFile(manifestPath)
			if err != nil {
				t.Fatal(err)
			}
			var manifest protocol.BackupManifest
			if err := json.Unmarshal(raw, &manifest); err != nil {
				t.Fatal(err)
			}
			captured, err := manifest.Spec()
			if err != nil {
				t.Fatal(err)
			}
			// The restore reads the point's folder and its parents' from a private copy.
			l.src = RestoreSource{Dir: t.TempDir()}
			if out, err := exec.Command("cp", "-r", filepath.Dir(pointDir)+"/.", l.src.Dir).CombinedOutput(); err != nil {
				t.Fatalf("%v %s", err, out)
			}
			for _, disk := range manifest.Disks {
				disk.Filename = filepath.Join(manifest.RecoveryPointID, disk.Filename)
				l.src.Disks = append(l.src.Disks, disk)
			}
			for _, firmware := range manifest.Firmware {
				firmware.Filename = filepath.Join(manifest.RecoveryPointID, firmware.Filename)
				l.src.Firmware = append(l.src.Firmware, firmware)
			}
			spec, err := BuildRestoreAsNewSpec(captured, protocol.RestoreAsNewRequest{RepositoryID: "repo", RecoveryPointID: manifest.RecoveryPointID,
				NewVMID: l.vm.ID, NewVMName: "copy", StorageID: l.storage.ID, HostID: l.vm.HostID}, l.vm.ClusterID, l.vm.HostID)
			if err != nil {
				t.Fatal(err)
			}
			out, err := l.restore("restore-"+manifest.RecoveryPointID, spec)
			if err != nil {
				t.Fatal(err)
			}
			for i, disk := range manifest.Disks {
				sameImageContent(t, filepath.Join(l.src.Dir, manifest.RecoveryPointID, disk.Filename), out.Disks[i])
			}
			if spec.Boot.Firmware == "uefi" {
				if sum, _, err := fileSHA256(out.NVRAM); err != nil || sum != l.src.Firmware[0].SHA256 {
					t.Fatalf("restored NVRAM %s: %v", out.NVRAM, err)
				}
			}
			if spec.Boot.TPMEnabled() && (out.TPM == "" || !fileExists(out.TPM)) {
				t.Fatalf("the backup's TPM was not restored: %+v", out)
			}
		})
	}
}

// A point whose disk is not the size its captured settings give it, or whose TPM archive does not
// hold its state under tpm2/, is refused before the restore writes anything: such a VM could
// never be defined, so the restore fails at once instead of waiting at the definition step.
func TestRestoreRefusesAPointItCannotDefine(t *testing.T) {
	l := newRestoreLab(t)
	vm := l.vm
	vm.Disks = slices.Clone(vm.Disks)
	vm.Disks[0].SizeGiB = 2
	if _, err := l.restore("restore-size", vm); err == nil || !strings.Contains(err.Error(), "is 1073741824 bytes, not the 2 GiB") {
		t.Fatalf("restore of a 1 GiB disk as 2 GiB = %v", err)
	}
	if entries, _ := os.ReadDir(l.vmsDir()); len(entries) != 0 {
		t.Fatalf("the refused restore wrote %v", entries)
	}
	if js := journalsOf(t, l.e); slices.ContainsFunc(js, func(j managedJournal) bool { return j.Command.OperationID == "restore-size" }) {
		t.Fatal("the refused restore began its definition")
	}

	// A TPM archive with its state at the tree's root.
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	state := []byte("sealed keys")
	for _, header := range []*tar.Header{
		{Name: "swtpm-tree/", Typeflag: tar.TypeDir, Mode: 0750},
		{Name: "swtpm-tree/tpm2-00.permall", Typeflag: tar.TypeReg, Mode: 0640, Size: int64(len(state))},
	} {
		if err := tw.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tw.Write(state); err != nil || tw.Close() != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(l.src.Dir, "pt", "swtpm.tar"), archive.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	src := l.src
	src.Firmware = []protocol.BackupFirmwareArtifact{{Kind: "swtpm", Filename: "pt/swtpm.tar", SHA256: strings.Repeat("a", 64), Size: int64(archive.Len())}}
	if _, err := CheckRestoreSource(context.Background(), src, l.vm); err == nil || !strings.Contains(err.Error(), "TPM state is not in the layout Nex restores") {
		t.Fatalf("flat TPM archive = %v", err)
	}
}

// A restore as new that lost its VM ID to another host removes its registered VM only while nothing
// on this host has used it: a running VM, one another operation names, or one whose disk was
// written after its definition stays with its disks. A discard cut short at any step finishes.
func TestRestoreDiscardUnusedRemovesOnlyAnUnusedRegisteredVM(t *testing.T) {
	l := newRestoreLab(t)
	out, err := l.restore("restore-unused", l.vm)
	if err != nil {
		t.Fatal(err)
	}
	vmXML := filepath.Join(l.state, l.vm.ID+".xml")
	// The cluster keeps the copy another host restored, under that host's own names.
	kept := l.vm
	kept.HostID = "host-b"
	kept.Folder = protocol.TaggedStorageFolder(l.vm.Folder, vmRestoreTag(kept, "restore-unused"))
	info, err := os.Stat(out.Disks[0])
	if err != nil {
		t.Fatal(err)
	}
	edited := out.Spec
	edited.Revision = 1
	journal := func(c protocol.Command) func() error {
		return func() error {
			raw, err := json.Marshal(map[string]any{"command": c, "result": protocol.Result{OperationID: c.OperationID, Status: "succeeded"}})
			if err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(l.e.stateDir, c.OperationID+".json"), raw, 0600)
		}
	}
	removeJournal := func(id string) func() error {
		return func() error { return os.Remove(filepath.Join(l.e.stateDir, id+".json")) }
	}
	used := []struct {
		name         string
		setup, clean func() error
	}{
		{"started by an operation",
			journal(protocol.Command{OperationID: "start-1", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: l.vm.ID, ClusterID: l.vm.ClusterID, HostID: l.vm.HostID, Action: "start"}}),
			removeJournal("start-1")},
		{"edited", journal(protocol.Command{OperationID: "edit-1", Kind: "vm-update", VM: &edited}), removeJournal("edit-1")},
		{"media ejected", journal(protocol.Command{OperationID: "media-1", Kind: "vm-media", VMMedia: &protocol.VMMediaRequest{VMID: l.vm.ID, ClusterID: l.vm.ClusterID, HostID: l.vm.HostID, Action: "eject"}}), removeJournal("media-1")},
		{"running",
			func() error { return os.WriteFile(filepath.Join(l.state, l.vm.ID+".state"), []byte("running\n"), 0600) },
			func() error { return os.Remove(filepath.Join(l.state, l.vm.ID+".state")) }},
		{"started outside Nex",
			func() error { return os.Chtimes(out.Disks[0], time.Time{}, info.ModTime().Add(time.Minute)) },
			func() error { return os.Chtimes(out.Disks[0], time.Time{}, info.ModTime()) }},
	}
	for _, tc := range used {
		if err := tc.setup(); err != nil {
			t.Fatal(err)
		}
		if err := l.e.RestoreDiscardUnused(context.Background(), "restore-unused", out.Spec, kept); !errors.Is(err, ErrRestoredVMUsed) || !fileExists(vmXML) || !fileExists(out.Disks[0]) {
			t.Fatalf("%s: discard = %v", tc.name, err)
		}
		if err := tc.clean(); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.e.RestoreDiscard(context.Background(), "restore-unused", out.Spec); err == nil || !fileExists(vmXML) {
		t.Fatalf("a failed restore's discard removed a registered VM: %v", err)
	}
	if err := l.e.RestoreDiscardUnused(context.Background(), "restore-unused", out.Spec, out.Spec); err == nil || !fileExists(vmXML) || !fileExists(out.Disks[0]) {
		t.Fatalf("the discard removed files the cluster's VM uses: %v", err)
	}
	cuts := []struct {
		name string
		cut  func() error
	}{
		{"not cut", func() error { return nil }},
		{"after the VM was undefined", func() error { return os.Remove(vmXML) }},
		{"after its record was removed", func() error {
			return errors.Join(os.Remove(vmXML), os.Remove(filepath.Join(l.e.stateDir, "restore-unused.json")), os.Remove(filepath.Join(l.e.stateDir, "restore-unused.xml")))
		}},
	}
	for _, tc := range cuts {
		if tc.name != "not cut" {
			if out, err = l.restore("restore-unused", l.vm); err != nil {
				t.Fatal(err)
			}
		}
		if err := tc.cut(); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := l.e.RestoreDiscardUnused(context.Background(), "restore-unused", out.Spec, kept); err != nil {
				t.Fatalf("%s: discard of an unused VM: %v", tc.name, err)
			}
		}
		if fileExists(vmXML) || fileExists(filepath.Dir(out.Disks[0])) {
			t.Fatalf("%s: the discard left the VM or its outputs", tc.name)
		}
		if _, defined, err := l.e.RestoredOutputs("restore-unused"); defined || err != nil {
			t.Fatalf("%s: the discarded restore is still registered: %v", tc.name, err)
		}
	}
}

// A UEFI copy whose variable store alone was written after its definition, as a firmware-only
// start outside Nex leaves it, counts as used.
func TestRestoreDiscardUnusedKeepsACopyWhoseNVRAMWasWritten(t *testing.T) {
	l := newRestoreLab(t)
	vm := l.vm
	vm.Boot = protocol.VMBoot{Firmware: "uefi", TPM: protocol.TPM20}
	newFakeTPMHost(t)
	setForTest(t, &backupNVRAMOwner, func(context.Context) (int, int, error) { return os.Getuid(), os.Getgid(), nil })
	setForTest(t, &backupTPMOwner, func() (int, int, error) { return os.Getuid(), os.Getgid(), nil })
	l.src.Firmware = stagedFirmware(t, l.src.Dir)
	out, err := l.restore("restore-nvram", vm)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(out.NVRAM)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(out.NVRAM, time.Time{}, info.ModTime().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	kept := vm
	kept.HostID = "host-b"
	if err := l.e.RestoreDiscardUnused(context.Background(), "restore-nvram", out.Spec, kept); !errors.Is(err, ErrRestoredVMUsed) || !fileExists(out.NVRAM) || !fileExists(out.Disks[0]) {
		t.Fatalf("discard of a copy whose NVRAM was written = %v", err)
	}
}

// One restore as new sent to two hosts that share a storage writes separate outputs on each: the
// second host's write and discard never touch the first host's VM.
func TestRestoreAsNewOnTwoHostsKeepsSeparateOutputs(t *testing.T) {
	l := newRestoreLab(t)
	a, err := l.restore("restore-twice", l.vm)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(a.Disks[0])
	if err != nil {
		t.Fatal(err)
	}
	b := startEngine(t)
	if err := b.save(managedJournal{Command: protocol.Command{OperationID: "storage", Kind: "storage-register", Storage: &l.storage}, Result: protocol.Result{OperationID: "storage", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	spec := l.vm
	spec.HostID = "host-b"
	plan, err := b.RestorePlan("restore-twice", spec)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Spec.Folder == a.Spec.Folder || plan.Disks[0] == a.Disks[0] {
		t.Fatalf("both hosts plan %s", plan.Disks[0])
	}
	if _, err := b.RestoreWrite(context.Background(), "restore-twice", plan.Spec, l.src); err != nil {
		t.Fatal(err)
	}
	if err := b.RestoreDiscard(context.Background(), "restore-twice", plan.Spec); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(a.Disks[0])
	if err != nil || !after.ModTime().Equal(before.ModTime()) || fileExists(filepath.Dir(plan.Disks[0])) {
		t.Fatalf("the second host touched the first host's disk or kept its own: %v", err)
	}
	sameImageContent(t, filepath.Join(l.src.Dir, "pt", "vda.qcow2"), a.Disks[0])
}

// A restore as new whose written disk is not the size its settings give it defines the VM, and
// its definition can then never be confirmed. Discarding it removes the stopped VM, its journal
// and its outputs, so the restore can fail; a VM another restore registered stays.
func TestRestoreDiscardRemovesAnUnconfirmedDefinition(t *testing.T) {
	l := newRestoreLab(t)
	observe := l.e.observe
	l.e.observe = func(ctx context.Context, j managedJournal, state string) error {
		if j.Command.OperationID == "restore-size" {
			return ErrDiskSizeChanged
		}
		return observe(ctx, j, state)
	}
	out, err := l.restore("restore-size", l.vm)
	if !errors.Is(err, ErrDiskSizeChanged) || !fileExists(filepath.Join(l.state, l.vm.ID+".xml")) {
		t.Fatalf("restore of a mismatched disk = %v", err)
	}
	if err := os.WriteFile(filepath.Join(l.state, l.vm.ID+".state"), []byte("running\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := l.e.RestoreDiscard(context.Background(), "restore-size", out.Spec); err == nil || !fileExists(filepath.Join(l.state, l.vm.ID+".xml")) {
		t.Fatalf("discard of a running restored VM = %v", err)
	}
	if err := os.Remove(filepath.Join(l.state, l.vm.ID+".state")); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := l.e.RestoreDiscard(context.Background(), "restore-size", out.Spec); err != nil {
			t.Fatalf("discard: %v", err)
		}
	}
	if fileExists(filepath.Join(l.state, l.vm.ID+".xml")) || fileExists(filepath.Dir(out.Disks[0])) || fileExists(l.e.diskGenerationPath(l.vm.ID)) {
		t.Fatal("the discard left the VM, its outputs or its disk generation")
	}
	if _, defined, err := l.e.RestoredOutputs("restore-size"); defined || err != nil {
		t.Fatalf("the discarded restore is still registered: %v", err)
	}

	vm := l.vm
	vm.ID, vm.Name = "bbbbbbbb-1111-4111-8111-111111111111", "kept"
	vm.Folder = protocol.StorageFolder(vm.Name, vm.ID)
	kept, err := l.restore("restore-kept", vm)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.e.RestoreDiscard(context.Background(), "restore-kept", kept.Spec); err == nil || !fileExists(kept.Disks[0]) || !fileExists(filepath.Join(l.state, vm.ID+".xml")) {
		t.Fatalf("discard of a registered restore = %v", err)
	}
}

// A change of another VM's name or MAC address that this host journaled while its
// cluster master had not admitted it yet held them against a restore as new whose claim the
// cluster had already confirmed, so the restore failed and the change was refused later too. Only
// what the master admitted holds a name or an address.
func TestRestoreIsNotRefusedByAChangeAwaitingItsMastersAdmission(t *testing.T) {
	l := newRestoreLab(t)
	other := managedTestVM()
	other.ID, other.Name, other.NICs = "bbbbbbbb-1111-4111-8111-111111111111", "other", nil
	other.Folder = protocol.StorageFolder(other.Name, other.ID)
	if err := l.e.save(managedJournal{Command: protocol.Command{OperationID: "create-other", Kind: "vm-create", VM: &other},
		Result: protocol.Result{OperationID: "create-other", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	changed := other
	changed.Revision, changed.Name = 1, l.vm.Name
	changed.NICs = []protocol.VMNIC{{NetworkID: "n", Model: "virtio", MAC: "02:00:00:00:00:01"}}
	change := protocol.Command{OperationID: "change-other", Kind: "vm-update", VM: &changed, NormalizeNICs: true}
	if _, err := l.e.ReserveVMNormalization(context.Background(), change); err != nil {
		t.Fatal(err)
	}
	spec := l.vm
	spec.NICs = []protocol.VMNIC{{NetworkID: "n", Model: "virtio", MAC: "02:00:00:00:00:01"}}
	js, err := l.e.journals()
	if err != nil {
		t.Fatal(err)
	}
	if err := vmConflict(js, spec); err != nil {
		t.Fatalf("a change the master has not admitted held the restore's name or address: %v", err)
	}
	spec.NICs = nil
	if _, err := l.restore("restore-claimed", spec); err != nil {
		t.Fatalf("restore = %v", err)
	}
}
