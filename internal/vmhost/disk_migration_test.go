// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"golang.org/x/sys/unix"
)

func TestDiskMigration(t *testing.T) {
	const vmID = "11111111-1111-4111-8111-111111111111"
	const detachedID = "0123456789abcdef"
	for _, mode := range []string{"bios", "uefi", "nfs", "running", "full", "bad-size", "mixed", "interrupted", "switched"} {
		t.Run(mode, func(t *testing.T) {
			free := uint64(100 << 30)
			if mode == "full" {
				free = 1
			}
			env := newDetachedFileEnv(t, free)
			dst := protocol.StorageRegistration{ID: "repo-other", ClusterID: "cluster-1", HostID: "host-1", Name: "Other", Path: t.TempDir(), Kind: protocol.StorageKindLocal}
			if mode == "nfs" {
				oldRoot := storageMountRoot
				storageMountRoot = t.TempDir()
				t.Cleanup(func() { storageMountRoot = oldRoot })
				dst.Kind = protocol.StorageKindNFS
				dst.Source.NFS = &protocol.NFSStorageSource{Server: "192.0.2.20", Export: "/srv/nfs"}
				dst.Path = filepath.Join(storageMountRoot, dst.ID)
				dst.Generation = 1
				if err := os.Mkdir(dst.Path, 0711); err != nil {
					t.Fatal(err)
				}
			}
			registration := dst
			if mode == "nfs" {
				registration.Generation = 0
				registration.Path = ""
			} else {
				dst.Identity.Local = testFilesystem("registered")
			}
			if err := env.engine.save(managedJournal{Command: protocol.Command{OperationID: "other", Kind: "storage-register", Storage: &registration}, AppliedStorage: &dst, Stage: "registered", Result: protocol.Result{OperationID: "other", Status: "succeeded", ObservedAt: time.Now().UTC()}}); err != nil {
				t.Fatal(err)
			}
			vm := testDetachedVMSpec(vmID, "example", env.repoID, []protocol.VMDisk{{StorageID: env.repoID, Name: "system", SizeGiB: 1, Bus: "virtio", Thin: true, BootOrder: 1, Cache: "none"}})
			if mode == "uefi" {
				vm.Boot.Firmware = "uefi"
			}
			source := filepath.Join(env.repoRoot, "nex/vms", vm.Folder, "disk-0.qcow2")
			size := uint64(1 << 30)
			if mode == "bad-size" {
				size *= 2
			}
			writeFakeQcow2(t, source, size, "")
			data, _ := os.ReadFile(source)
			state := "shut off"
			if mode == "running" {
				state = "running"
			}
			env.seedVM(t, vm, []string{source}, []string{"vda"}, nil, state)
			if mode == "uefi" {
				if err := os.WriteFile(managedNVRAMPath(vm, []string{source}), []byte("variables"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			next := vm
			next.Revision++
			next.Disks = []protocol.VMDisk{vm.Disks[0]}
			next.Disks[0].StorageID = dst.ID
			if mode == "mixed" {
				next.CPU.Count++
			}
			cmd := protocol.Command{Kind: "vm-update", OperationID: "migrate-disk", VM: &next, DiskDetach: &protocol.VMDiskDetachRequest{VMID: vmID, HostID: vm.HostID, ClusterID: vm.ClusterID, DiskName: "system", DetachedID: detachedID, DestinationStorageID: dst.ID, ExpectedRevision: &vm.Revision}}
			tracker := NewTransferProgress(cmd.OperationID)
			// A full phase drops its total after fullPhaseGrace, which a slow runner can exceed.
			started := time.Now()
			tracker.now = func() time.Time { return started }
			ctx := WithTransferProgress(context.Background(), tracker)
			_, preflight := env.engine.CheckVMPlacement(ctx, cmd)
			result, err := env.engine.Execute(ctx, cmd, nil)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "running", "full", "bad-size", "mixed":
				if result.Status != "failed" || (mode != "bad-size" && preflight == nil) {
					t.Fatalf("unsafe admission %v %+v", preflight, result)
				}
				if b, err := os.ReadFile(source); err != nil || !bytes.Equal(b, data) {
					t.Fatal("source modified")
				}
				return
			}
			if preflight != nil || result.Status != "succeeded" {
				t.Fatalf("preflight %v result %+v", preflight, result)
			}
			journal, err := env.engine.readJournal(cmd.OperationID + ".json")
			if err != nil {
				t.Fatal(err)
			}
			rel, err := filepath.Rel(dst.Path, journal.Disks[0])
			if err != nil || !filepath.IsLocal(rel) || journal.Targets[0] != "vda" || len(journal.Retained) != 0 {
				t.Fatalf("bad layout %v", journal.Disks)
			}
			if mode == "uefi" {
				if b, err := os.ReadFile(DetachedDiskFilePath(env.repoRoot, detachedID) + ".nvram.fd"); err != nil || string(b) != "variables" {
					t.Fatalf("source variables missing %v", err)
				}
				if b, err := os.ReadFile(managedNVRAMPath(next, journal.Disks)); err != nil || string(b) != "variables" {
					t.Fatalf("firmware %q %v", b, err)
				}
			}
			if mode == "interrupted" || mode == "switched" {
				if err := os.Rename(DetachedDiskFilePath(env.repoRoot, detachedID), source); err != nil {
					t.Fatal(err)
				}
				journal.Stage = "defining"
				journal.Result.Status = "pending"
				if mode == "interrupted" {
					old, err := env.engine.readJournal("create-11111111.json")
					if err != nil {
						t.Fatal(err)
					}
					env.writeDomain(t, vmID, old.Domain, state)
					journal.Stage = "allocating"
				}
				if err := env.engine.save(journal); err != nil {
					t.Fatal(err)
				}
				js, err := env.engine.journals()
				if err != nil {
					t.Fatal(err)
				}
				err = env.engine.finishRehomedDisksUpdate(ctx, &journal, js)
				if mode == "interrupted" {
					if err == nil || !updateProvenUnapplied(ctx, js, journal) {
						t.Fatal("partial copy promoted or source lost")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
			} else if retry, err := env.engine.Execute(ctx, cmd, nil); err != nil || retry.Status != "succeeded" {
				t.Fatalf("replay %+v %v", retry, err)
			}
			for _, path := range []string{DetachedDiskFilePath(env.repoRoot, detachedID), journal.Disks[0]} {
				if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, data) {
					t.Fatalf("disk missing or changed %s %v", path, err)
				}
			}
			if p, ok := tracker.Snapshot(); !ok || p.Phase != "verify" || p.DoneBytes != p.TotalBytes {
				t.Fatalf("progress %+v", p)
			}
		})
	}
}
func TestDiskMigrationRealImage(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img unavailable")
	}
	src, dst := filepath.Join(t.TempDir(), "source.qcow2"), filepath.Join(t.TempDir(), "copy.qcow2")
	if out, err := exec.Command("qemu-img", "create", "-f", "qcow2", src, "1G").CombinedOutput(); err != nil {
		t.Fatal(string(out), err)
	}
	out, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	if err := copyMigrationFile(context.Background(), src, out); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("qemu-img", "compare", src, dst).CombinedOutput(); err != nil {
		t.Fatal(string(out), err)
	}
}

// A stop of Core during the copy waits for one bounded flush, not for the whole disk.
func TestDiskMigrationCopyStopsAtTheNextFlush(t *testing.T) {
	const size = 3*migrationFlushBytes + 5
	src := filepath.Join(t.TempDir(), "source")
	if err := os.WriteFile(src, []byte("disk"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(src, size); err != nil {
		t.Fatal(err)
	}
	copyTo := func(ctx context.Context) (string, error) {
		out, err := os.Create(filepath.Join(t.TempDir(), "copy"))
		if err != nil {
			t.Fatal(err)
		}
		defer out.Close()
		return out.Name(), copyMigrationFile(ctx, src, out)
	}
	var flushed []int64
	stop := func() {}
	setForTest(t, &migrationFlush, func(f *os.File) error {
		info, err := f.Stat()
		if err != nil {
			return err
		}
		flushed = append(flushed, info.Size())
		stop()
		return nil
	})
	if _, err := copyTo(context.Background()); err != nil {
		t.Fatal(err)
	}
	if want := []int64{migrationFlushBytes, 2 * migrationFlushBytes, 3 * migrationFlushBytes, size}; !slices.Equal(flushed, want) {
		t.Fatalf("flushed at %v, want %v", flushed, want)
	}
	flushed = nil
	ctx, cancel := context.WithCancel(context.Background())
	stop = cancel
	if _, err := copyTo(ctx); !errors.Is(err, context.Canceled) || len(flushed) != 1 {
		t.Fatalf("stopped copy = %v after flushes at %v", err, flushed)
	}
	failed := errors.New("no space left")
	setForTest(t, &migrationFlush, func(*os.File) error { return failed })
	if _, err := copyTo(context.Background()); !errors.Is(err, failed) {
		t.Fatalf("a failed flush was trusted: %v", err)
	}
}

func TestDiskMigrationFirmwareClaim(t *testing.T) {
	const id = "0123456789abcdef"
	for _, suffix := range []string{".qcow2", ".qcow2.nvram.fd", ".QCOW2.TPM.IMG"} {
		if got, ok := DetachedDiskIDFromRelPath(protocol.NexShareDetachedDir + "/" + id + suffix); !ok || got != id {
			t.Fatalf("unclaimed migration file %s", suffix)
		}
	}
}

// An unfinished migration of a UEFI VM with a TPM never leaves its destination copies behind,
// unless libvirt may already use them.
func TestDiskMigrationRemovesUnusedCopies(t *testing.T) {
	const vmID = "11111111-1111-4111-8111-111111111111"
	ctx := context.Background()
	type fixture struct {
		env     *detachedTestEnv
		cmd     protocol.Command
		dir     string
		sources map[string]string
	}
	newFixture := func(t *testing.T, kind string, moved int) fixture {
		env := newDetachedFileEnv(t, 100<<30)
		setForTest(t, &backupTPMStateRoot, t.TempDir())
		dst := protocol.StorageRegistration{ID: "repo-other", ClusterID: "cluster-1", HostID: "host-1", Name: "Other", Path: t.TempDir(), Kind: kind}
		registration := dst
		if kind == protocol.StorageKindLocal {
			dst.Identity.Local = testFilesystem("registered")
		}
		if kind == protocol.StorageKindNFS {
			setForTest(t, &storageMountRoot, t.TempDir())
			dst.Source.NFS = &protocol.NFSStorageSource{Server: "192.0.2.20", Export: "/srv/nfs"}
			registration = dst
			registration.Path = ""
			dst.Path, dst.Generation = filepath.Join(storageMountRoot, dst.ID), 1
			if err := os.Mkdir(dst.Path, 0711); err != nil {
				t.Fatal(err)
			}
		}
		if err := env.engine.save(managedJournal{Command: protocol.Command{OperationID: "other", Kind: "storage-register", Storage: &registration}, AppliedStorage: &dst, Stage: "registered", Result: protocol.Result{OperationID: "other", Status: "succeeded", ObservedAt: time.Now().UTC()}}); err != nil {
			t.Fatal(err)
		}
		vm := testDetachedVMSpec(vmID, "example", env.repoID, []protocol.VMDisk{
			{StorageID: env.repoID, Name: "system", SizeGiB: 1, Bus: "virtio", Thin: true, BootOrder: 1, Cache: "none"},
			{StorageID: env.repoID, Name: "data", SizeGiB: 1, Bus: "virtio", Thin: true, Cache: "none"},
		})
		vm.Boot.Firmware, vm.Boot.TPM = "uefi", protocol.TPM20
		sourceDir := filepath.Join(env.repoRoot, "nex/vms", vm.Folder)
		source, second := filepath.Join(sourceDir, "disk-0.qcow2"), filepath.Join(sourceDir, "disk-1.qcow2")
		writeFakeQcow2(t, source, 1<<30, "")
		disk, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		sources := map[string]string{source: string(disk), second: string(disk), filepath.Join(sourceDir, "nvram.fd"): "variables", filepath.Join(sourceDir, "tpm.img"): "tpm state"}
		for path, content := range sources {
			if err := os.WriteFile(path, []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
		}
		env.seedVM(t, vm, []string{source, second}, []string{"vda", "vdb"}, nil, "shut off")
		next := vm
		next.Revision++
		next.Disks = slices.Clone(vm.Disks)
		next.Disks[moved].StorageID = dst.ID
		cmd := protocol.Command{Kind: "vm-update", OperationID: "migrate-disk", VM: &next, DiskDetach: &protocol.VMDiskDetachRequest{VMID: vmID, HostID: vm.HostID, ClusterID: vm.ClusterID, DiskName: vm.Disks[moved].Name, DetachedID: "0123456789abcdef", DestinationStorageID: dst.ID, ExpectedRevision: &vm.Revision}}
		return fixture{env, cmd, filepath.Join(dst.Path, "nex/vms", vm.Folder), sources}
	}
	blockDefine := func(t *testing.T, f fixture) string {
		block := filepath.Join(f.env.domainDir, "block-define")
		if err := os.WriteFile(block, nil, 0600); err != nil {
			t.Fatal(err)
		}
		return block
	}
	checkSources := func(t *testing.T, f fixture) {
		t.Helper()
		for path, want := range f.sources {
			if b, err := os.ReadFile(path); err != nil || string(b) != want {
				t.Fatalf("source %s = %q, %v", filepath.Base(path), b, err)
			}
		}
	}
	checkCopies := func(t *testing.T, f fixture, want int) {
		t.Helper()
		if want == 0 {
			if fileExists(f.dir) {
				t.Fatal("the destination keeps an empty folder")
			}
			return
		}
		if entries, err := os.ReadDir(f.dir); err != nil || len(entries) != want {
			t.Fatalf("destination holds %v, %v; want %d files", entries, err, want)
		}
	}
	retry := func(t *testing.T, f fixture, copies int) {
		t.Helper()
		f.cmd.OperationID = "migrate-again"
		if r, err := f.env.engine.Execute(ctx, f.cmd, nil); err != nil || r.Status != "succeeded" {
			t.Fatalf("retry = %+v, %v", r, err)
		}
		checkCopies(t, f, copies)
	}
	// interrupt leaves what a Core restart during the run leaves: the copies and an unsettled journal.
	interrupt := func(t *testing.T, f fixture, stage string) managedJournal {
		t.Helper()
		block := blockDefine(t, f)
		if _, err := f.env.engine.Execute(ctx, f.cmd, nil); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(block); err != nil {
			t.Fatal(err)
		}
		j, err := f.env.engine.readJournal(f.cmd.OperationID + ".json")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(f.dir, 0711); err != nil {
			t.Fatal(err)
		}
		for k, path := range j.MigrationCopies {
			if err := os.WriteFile(path, []byte(f.sources[j.RehomedDisks[k].Source]), 0600); err != nil {
				t.Fatal(err)
			}
			if j.MigrationCopyIDs[k], err = migrationCopyID(path); err != nil || j.MigrationCopyIDs[k] == "" {
				t.Fatalf("copy has no identity: %v", err)
			}
		}
		j.Stage, j.UnappliedObserved = stage, false
		j.Result.Status, j.Result.Error, j.Result.ObservedAt = "pending", "", time.Now().UTC().Add(-2*time.Minute)
		if err := f.env.engine.save(j); err != nil {
			t.Fatal(err)
		}
		return j
	}
	settle := map[string]func(*testing.T, fixture){
		"promote": func(t *testing.T, f fixture) {
			js, err := f.env.engine.journals()
			if err != nil {
				t.Fatal(err)
			}
			f.env.engine.promote(ctx, js, nil)
		},
		"resend": func(t *testing.T, f fixture) {
			if _, err := f.env.engine.Execute(ctx, f.cmd, nil); err != nil {
				t.Fatal(err)
			}
		},
		"remote": func(t *testing.T, f fixture) {
			if err := f.env.engine.ReconcileRemoteVMUpdate(ctx, func(context.Context, protocol.VMCreateSpec) error { return nil }); err != nil {
				t.Fatal(err)
			}
		},
	}
	storageKind := func(path string) string {
		if path == "remote" {
			return protocol.StorageKindNFS
		}
		return protocol.StorageKindLocal
	}
	const notMoved = "The disk was not moved. The VM still uses its original disk. Try the migration again."
	checkStatus := func(t *testing.T, f fixture, want string, left ...string) {
		t.Helper()
		message := notMoved
		if len(left) != 0 {
			message = "The disk was not moved. The VM still uses its original disk. " + unknownCopies(left)
		}
		if j, err := f.env.engine.readJournal(f.cmd.OperationID + ".json"); err != nil || j.Result.Status != want || j.UnappliedObserved != (want == "failed") || want == "failed" && j.Result.Error != message {
			t.Fatalf("journal = %+v unapplied %v, %v; want %s", j.Result, j.UnappliedObserved, err, want)
		}
	}

	captureLog := func(t *testing.T) *bytes.Buffer {
		var out bytes.Buffer
		log.SetOutput(&out)
		t.Cleanup(func() { log.SetOutput(os.Stderr) })
		return &out
	}
	for _, phase := range []string{"copy", protocol.BackupProgressVerify} {
		t.Run("Core stops during "+phase, func(t *testing.T) {
			f := newFixture(t, protocol.StorageKindLocal, 0)
			logged := captureLog(t)
			stopCtx, stop := context.WithCancel(ctx)
			defer stop()
			progress := NewTransferProgress("migrate-disk")
			progress.now = func() time.Time {
				if progress.phase == phase {
					stop()
				}
				return time.Now()
			}
			r, err := f.env.engine.Execute(WithTransferProgress(stopCtx, progress), f.cmd, nil)
			if err != nil || r.Status != "failed" || r.Error != notMoved || stopCtx.Err() == nil {
				t.Fatalf("result = %+v, %v", r, err)
			}
			if !strings.Contains(logged.String(), "disk migration task migrate-disk of VM "+vmID+": interrupted and undone, because the VM was not switched to the copy") {
				t.Fatalf("log = %s", logged)
			}
			checkCopies(t, f, 0)
			checkSources(t, f)
			retry(t, f, 3)
		})
	}
	t.Run("the folder cannot be removed", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root ignores folder permissions")
		}
		f := newFixture(t, protocol.StorageKindLocal, 0)
		interrupt(t, f, "defining")
		parent := filepath.Dir(f.dir)
		if err := os.Chmod(parent, 0500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(parent, 0700) })
		settle["promote"](t, f)
		checkStatus(t, f, "failed")
		if entries, err := os.ReadDir(f.dir); err != nil || len(entries) != 0 {
			t.Fatalf("destination holds %v, %v", entries, err)
		}
		checkSources(t, f)
	})
	t.Run("Core stops at the switch", func(t *testing.T) {
		f := newFixture(t, protocol.StorageKindLocal, 0)
		logged := captureLog(t)
		virsh, err := exec.LookPath("virsh")
		if err != nil {
			t.Fatal(err)
		}
		defined := filepath.Join(t.TempDir(), "defined")
		path := os.Getenv("PATH")
		fakeCommand(t, "virsh", `case " $* " in *" define "*) '`+virsh+`' "$@"; touch '`+defined+`'; exec sleep 30;; esac
exec '`+virsh+`' "$@"`)
		stopCtx, stop := context.WithCancel(ctx)
		defer stop()
		go func() {
			for !fileExists(defined) && stopCtx.Err() == nil {
				time.Sleep(5 * time.Millisecond)
			}
			stop()
		}()
		if r, err := f.env.engine.Execute(stopCtx, f.cmd, nil); !errors.Is(err, context.Canceled) || r.Status != "pending" || r.Error != "" {
			t.Fatalf("result = %+v, %v", r, err)
		}
		checkStatus(t, f, "pending")
		checkCopies(t, f, 3)
		managed, _ := f.env.engine.JournalInventory(ctx)
		for _, o := range managed.Outcomes {
			if o.OperationID == f.cmd.OperationID {
				t.Fatalf("an unfinished migration was reported: %+v", o)
			}
		}
		t.Setenv("PATH", path)
		// A stop during the recovery leaves it for the next start too.
		again, stopAgain := context.WithCancel(ctx)
		stopAgain()
		if j, err := f.env.engine.readJournal(f.cmd.OperationID + ".json"); err != nil {
			t.Fatal(err)
		} else if _, err = f.env.engine.reconcile(again, j); !errors.Is(err, context.Canceled) {
			t.Fatalf("stopped recovery = %v", err)
		}
		checkStatus(t, f, "pending")
		settle["resend"](t, f)
		checkStatus(t, f, "succeeded")
		for _, line := range []string{"interrupted; Core will finish it or undo it", "finished after an interruption, because the VM was already switched to the copy"} {
			if strings.Count(logged.String(), line) != 1 {
				t.Fatalf("log lacks one %q: %s", line, logged)
			}
		}
	})
	t.Run("failed define", func(t *testing.T) {
		f := newFixture(t, protocol.StorageKindLocal, 0)
		block := blockDefine(t, f)
		if r, err := f.env.engine.Execute(ctx, f.cmd, nil); err != nil || r.Status != "failed" {
			t.Fatalf("result = %+v, %v", r, err)
		}
		checkStatus(t, f, "failed")
		checkCopies(t, f, 0)
		checkSources(t, f)
		if err := os.Remove(block); err != nil {
			t.Fatal(err)
		}
		retry(t, f, 3)
	})
	t.Run("second disk", func(t *testing.T) {
		f := newFixture(t, protocol.StorageKindLocal, 1)
		interrupt(t, f, "defining")
		checkCopies(t, f, 1)
		settle["promote"](t, f)
		checkStatus(t, f, "failed")
		checkCopies(t, f, 0)
		checkSources(t, f)
		retry(t, f, 1)
	})
	t.Run("file appears before the copy", func(t *testing.T) {
		f := newFixture(t, protocol.StorageKindLocal, 0)
		foreign := filepath.Join(f.dir, "nvram.fd")
		qemuImg, err := exec.LookPath("qemu-img")
		if err != nil {
			t.Fatal(err)
		}
		// The source image is inspected again after the run is recorded as allocating.
		fakeCommand(t, "qemu-img", `if grep -q '"stage": *"allocating"' '`+filepath.Join(f.env.stateDir, f.cmd.OperationID+".json")+`'; then
mkdir -p '`+f.dir+`'; printf 'not ours' > '`+foreign+`'
fi
exec '`+qemuImg+`' "$@"`)
		if r, err := f.env.engine.Execute(ctx, f.cmd, nil); err != nil || r.Status != "failed" || !strings.Contains(r.Error, "("+filepath.Base(f.dir)+"/nvram.fd); choose another storage") {
			t.Fatalf("result = %+v, %v", r, err)
		}
		if b, err := os.ReadFile(foreign); err != nil || string(b) != "not ours" {
			t.Fatalf("other file = %q, %v", b, err)
		}
		checkCopies(t, f, 1)
		checkSources(t, f)
	})
	// Core dies after creating its files but before it recorded which they are. Someone else's file
	// is already at one of the names.
	t.Run("killed while creating the files", func(t *testing.T) {
		f := newFixture(t, protocol.StorageKindLocal, 0)
		j := interrupt(t, f, "allocating")
		for _, path := range j.MigrationCopies {
			if err := os.Rename(path, migrationStagingPath(path, f.cmd.OperationID)); err != nil {
				t.Fatal(err)
			}
		}
		j.MigrationCopyIDs = nil
		if err := f.env.engine.save(j); err != nil {
			t.Fatal(err)
		}
		foreign := filepath.Join(f.dir, "nvram.fd")
		if err := os.WriteFile(foreign, nil, 0600); err != nil {
			t.Fatal(err)
		}
		settle["promote"](t, f)
		checkStatus(t, f, "failed", filepath.Base(f.dir)+"/nvram.fd")
		if !fileExists(foreign) {
			t.Fatal("removed a file the run did not make")
		}
		checkCopies(t, f, 1)
		checkSources(t, f)
		if err := os.Remove(foreign); err != nil {
			t.Fatal(err)
		}
		retry(t, f, 3)
	})
	for _, swap := range []string{"renamed", "deleted and written again"} {
		t.Run("a copy was "+swap, func(t *testing.T) {
			f := newFixture(t, protocol.StorageKindLocal, 0)
			interrupt(t, f, "defining")
			disk := filepath.Join(f.dir, "disk-0.qcow2")
			if swap == "renamed" {
				other := filepath.Join(t.TempDir(), "other")
				if err := os.WriteFile(other, []byte("not ours"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(other, disk); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Remove(disk); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(disk, []byte("not ours"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			settle["promote"](t, f)
			checkStatus(t, f, "failed", filepath.Base(f.dir)+"/disk-0.qcow2")
			if b, err := os.ReadFile(disk); err != nil || string(b) != "not ours" {
				t.Fatalf("other file = %q, %v", b, err)
			}
			checkCopies(t, f, 1)
			checkSources(t, f)
		})
	}
	// Someone's file takes the disk's name between the rename and the copy, or during a copy that
	// then runs out of space.
	for _, when := range []string{"before", "during"} {
		t.Run("a copy was replaced "+when+" the copy", func(t *testing.T) {
			f := newFixture(t, protocol.StorageKindLocal, 0)
			disk := filepath.Join(f.dir, "disk-0.qcow2")
			replace := func() {
				if err := errors.Join(os.Remove(disk), os.WriteFile(disk, []byte("not ours"), 0600)); err != nil {
					t.Error(err)
				}
			}
			reason := "disk system could not be copied: check that both storages are healthy and the destination has space, then try again"
			if when == "before" {
				reason = migrationTargetTaken("disk system", disk).Error()
				rename := renameat2
				setForTest(t, &renameat2, func(fromDir int, from string, toDir int, to string, flags uint) error {
					err := rename(fromDir, from, toDir, to, flags)
					if to == disk {
						replace()
					}
					return err
				})
			} else {
				setForTest(t, &migrationFlush, func(*os.File) error {
					replace()
					return unix.ENOSPC
				})
			}
			r, err := f.env.engine.Execute(ctx, f.cmd, nil)
			if b, readErr := os.ReadFile(disk); readErr != nil || string(b) != "not ours" {
				t.Fatalf("other file = %q, %v", b, readErr)
			}
			want := reason + ". The disk was not moved. The VM still uses its original disk. " + unknownCopies([]string{filepath.Base(f.dir) + "/disk-0.qcow2"})
			if err != nil || r.Status != "failed" || r.Error != want {
				t.Fatalf("result = %+v, %v; want %s", r, err, want)
			}
			checkCopies(t, f, 1)
			checkSources(t, f)
		})
	}
	t.Run("another filesystem is mounted at the destination", func(t *testing.T) {
		f := newFixture(t, protocol.StorageKindLocal, 0)
		interrupt(t, f, "defining")
		away := filepath.Join(t.TempDir(), "copies")
		if err := os.Rename(f.dir, away); err != nil {
			t.Fatal(err)
		}
		inspect, mounted := localFilesInspect, "another"
		setForTest(t, &localFilesInspect, func(s protocol.StorageRegistration) (storageAccess, error) {
			access, err := inspect(s)
			if s.ID == "repo-other" {
				access.FilesystemID = mounted
			}
			return access, err
		})
		setForTest(t, &localFilesUUID, func(string) string { return "" })
		settle["promote"](t, f)
		checkStatus(t, f, "needs_attention")
		if err := os.RemoveAll(f.dir); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(away, f.dir); err != nil {
			t.Fatal(err)
		}
		mounted = "registered"
		settle["resend"](t, f)
		checkStatus(t, f, "failed")
		checkCopies(t, f, 0)
		checkSources(t, f)
	})
	t.Run("the destination is not the registered filesystem", func(t *testing.T) {
		f := newFixture(t, protocol.StorageKindLocal, 0)
		mountTestFilesystem(t, "another")
		if r, err := f.env.engine.Execute(ctx, f.cmd, nil); err != nil || r.Status != "failed" || !strings.Contains(r.Error, "the destination storage is not available as it was added") {
			t.Fatalf("result = %+v, %v", r, err)
		}
		checkCopies(t, f, 0)
		checkSources(t, f)
	})
	t.Run("destination unmounted during the copy", func(t *testing.T) {
		f := newFixture(t, protocol.StorageKindNFS, 0)
		away := filepath.Join(t.TempDir(), "share")
		qemuImg, err := exec.LookPath("qemu-img")
		if err != nil {
			t.Fatal(err)
		}
		fakeCommand(t, "qemu-img", `if [ "$1" = check ]; then mv '`+f.dir+`' '`+away+`'; exit 1; fi
exec '`+qemuImg+`' "$@"`)
		ready := managedStorageReadyFn
		setForTest(t, &managedStorageReadyFn, func(ctx context.Context, s protocol.StorageRegistration, required uint64) (storageAccess, error) {
			if _, err := os.Lstat(away); err == nil && s.ID == "repo-other" {
				return storageAccess{}, errors.New("not mounted")
			}
			return ready(ctx, s, required)
		})
		if r, err := f.env.engine.Execute(ctx, f.cmd, nil); err != nil || r.Status != "needs_attention" {
			t.Fatalf("result = %+v, %v", r, err)
		}
		if err := os.Rename(away, f.dir); err != nil {
			t.Fatal(err)
		}
		checkCopies(t, f, 3)
		settle["resend"](t, f)
		want := "disk system could not be copied: the copy does not match the original; check the destination storage, then try again. " + diskNotMoved
		if j, err := f.env.engine.readJournal(f.cmd.OperationID + ".json"); err != nil || j.Result.Status != "failed" || j.Result.Error != want {
			t.Fatalf("journal = %+v, %v; want %s", j.Result, err, want)
		}
		checkCopies(t, f, 0)
		checkSources(t, f)
	})
	// A guard: an existing file was never overwritten or removed.
	t.Run("existing destination file", func(t *testing.T) {
		f := newFixture(t, protocol.StorageKindLocal, 0)
		if err := os.MkdirAll(f.dir, 0711); err != nil {
			t.Fatal(err)
		}
		foreign := filepath.Join(f.dir, "nvram.fd")
		if err := os.WriteFile(foreign, []byte("not ours"), 0600); err != nil {
			t.Fatal(err)
		}
		if r, err := f.env.engine.Execute(ctx, f.cmd, nil); err != nil || r.Status != "failed" {
			t.Fatalf("result = %+v, %v", r, err)
		}
		if b, err := os.ReadFile(foreign); err != nil || string(b) != "not ours" {
			t.Fatalf("existing file = %q, %v", b, err)
		}
		checkCopies(t, f, 1)
		checkSources(t, f)
	})
	for name, run := range settle {
		for _, stage := range []string{"allocating", "defining"} {
			t.Run(name+" interrupted "+stage, func(t *testing.T) {
				f := newFixture(t, storageKind(name), 0)
				interrupt(t, f, stage)
				run(t, f)
				checkStatus(t, f, "failed")
				checkCopies(t, f, 0)
				checkSources(t, f)
				retry(t, f, 3)
			})
		}
		t.Run(name+" confirmed switch", func(t *testing.T) {
			f := newFixture(t, storageKind(name), 0)
			j := interrupt(t, f, "defining")
			f.env.writeDomain(t, vmID, j.Domain, "shut off")
			run(t, f)
			checkStatus(t, f, "succeeded")
			checkCopies(t, f, 3)
		})
		t.Run(name+" unknown VM state", func(t *testing.T) {
			f := newFixture(t, storageKind(name), 0)
			interrupt(t, f, "defining")
			if err := os.Remove(filepath.Join(f.env.domainDir, vmID+".state")); err != nil {
				t.Fatal(err)
			}
			run(t, f)
			checkStatus(t, f, "needs_attention")
			checkCopies(t, f, 3)
			checkSources(t, f)
		})
		t.Run(name+" unavailable destination", func(t *testing.T) {
			f := newFixture(t, storageKind(name), 0)
			interrupt(t, f, "defining")
			ready := managedStorageReadyFn
			setForTest(t, &managedStorageReadyFn, func(ctx context.Context, s protocol.StorageRegistration, required uint64) (storageAccess, error) {
				if s.ID == "repo-other" {
					return storageAccess{}, os.ErrNotExist
				}
				return ready(ctx, s, required)
			})
			run(t, f)
			checkStatus(t, f, "needs_attention")
			checkCopies(t, f, 3)
		})
	}
}

// A refused migration removes only an empty VM folder, and one it cannot remove changes nothing
// about why it was refused.
func TestRefusedMigrationFolderCleanup(t *testing.T) {
	request := func(disk string) managedJournal {
		return managedJournal{Command: protocol.Command{VM: &protocol.VMCreateSpec{ID: neverStartedVM, Disks: []protocol.VMDisk{{Name: "system"}}},
			DiskDetach: &protocol.VMDiskDetachRequest{DiskName: "system"}}, Disks: []string{disk}}
	}
	group := filepath.Join(t.TempDir(), "group")
	if err := os.Mkdir(group, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := removeMigrationCopies(context.Background(), nil, request(filepath.Join(group, "volume"))); err != nil || !fileExists(group) {
		t.Fatalf("a directory that is no VM folder was removed: %v", err)
	}
	unusable := filepath.Join(t.TempDir(), strings.Repeat("a", 300), protocol.NexShareVMsDir, "example-"+neverStartedVM, "disk-0.qcow2")
	if _, err := removeMigrationCopies(context.Background(), nil, request(unusable)); err != nil {
		t.Fatalf("the folder replaced the refusal: %v", err)
	}
}

// On a filesystem that cannot refuse to replace in the rename itself, a file made at the new name at
// any moment stays, and an interrupted move can finish.
func TestRenameNoReplaceWithoutTheAtomicRename(t *testing.T) {
	setForTest(t, &renameat2, func(int, string, int, string, uint) error { return unix.EINVAL })
	dir := t.TempDir()
	from, to := filepath.Join(dir, "from"), filepath.Join(dir, "to")
	write := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(path, want string) {
		t.Helper()
		if b, err := os.ReadFile(path); err != nil || string(b) != want {
			t.Fatalf("%s = %q, %v; want %q", filepath.Base(path), b, err, want)
		}
	}
	for range 3000 {
		write(from, "moved")
		created := make(chan error)
		go func() {
			f, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err == nil {
				err = f.Close()
			}
			created <- err
		}()
		err := RenameNoReplace(from, to)
		if createErr := <-created; (err == nil) == (createErr == nil) {
			t.Fatalf("rename %v beside create %v", err, createErr)
		}
		if err != nil {
			check(from, "moved")
		} else {
			check(to, "moved")
		}
		_ = os.Remove(from)
		if err := os.Remove(to); err != nil {
			t.Fatal(err)
		}
	}
	write(from, "moved")
	if err := os.Link(from, to); err != nil {
		t.Fatal(err)
	}
	if err := RenameNoReplace(from, to); err != nil || fileExists(from) {
		t.Fatalf("an interrupted rename did not finish: %v", err)
	}
	check(to, "moved")
	if err := RenameNoReplace(to, to); !errors.Is(err, os.ErrExist) {
		t.Fatalf("renaming a file to its own name = %v", err)
	}
	check(to, "moved")
	folder := filepath.Join(dir, "folder")
	if err := os.Mkdir(folder, 0700); err != nil {
		t.Fatal(err)
	}
	if err := RenameNoReplace(folder, to); !errors.Is(err, os.ErrExist) {
		t.Fatalf("a folder took a file's name: %v", err)
	}
	if err := RenameNoReplace(folder, filepath.Join(dir, "moved")); err != nil || fileExists(folder) {
		t.Fatalf("a folder was not renamed: %v", err)
	}
}

// A filesystem gives a new file the inode number of a deleted one, so the number alone proves nothing.
func TestMigrationCopyIDSurvivesInodeReuse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "copy")
	seen := map[string]string{}
	for range 200 {
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
		id, err := migrationCopyID(path)
		if err != nil || id == "" {
			t.Fatalf("identity %q, %v", id, err)
		}
		inode, _, _ := strings.Cut(strings.TrimPrefix(id, "inode "), " ")
		if before, reused := seen[inode]; reused {
			if before == id {
				t.Fatalf("a new file has the identity of the deleted one: %s", id)
			}
			return
		}
		seen[inode] = id
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(id, " handle ") {
			// Only the birth time tells the two files apart here, and it moves on with the clock's tick.
			time.Sleep(20 * time.Millisecond)
		}
	}
	t.Skip("this filesystem did not reuse an inode")
}
