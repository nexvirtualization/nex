// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// Each scope's latest point outlives the layer it started from. Restore every
// capture and compare it with the entire frozen image, including inherited bytes.
func TestBackupChangesAcrossPoliciesMergesTrimAndCrash(t *testing.T) {
	requireQemuNBD(t)
	root := t.TempDir()
	base := filepath.Join(root, "base")
	qemuTool(t, "", "qemu-img", "create", "-q", "-f", "qcow2", base, "8M")
	qemuTool(t, "", "qemu-io", "-c", "write -P 1 0 4M", base)
	head := base
	parents := map[string]string{}
	capture := func(scope, point string) []BackupRegion {
		t.Helper()
		// Start a fresh engine for each snapshot so no state survives in memory.
		e := NewManaged(filepath.Join(root, "state"))
		parent := parents[scope]
		layers := []string{head}
		if head != base {
			layers = append(layers, base)
		}
		next := filepath.Join(root, point+"-layer")
		qemuTool(t, "", "qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", head, next)
		disk := BackupDiskSource{Target: "vda", Source: head, Bytes: 8 << 20}
		snap := BackupSnapshot{VM: protocol.VMCreateSpec{ID: "vm"}, Disks: []BackupDiskSource{disk}, Heads: []string{next}, Layers: [][]string{layers}}
		changed := e.AdvanceBackupChanges(t.Context(), snap, scope, parent, point)[0]
		path := filepath.Join(root, point)
		c := IndexedCapture{VMID: "vm", Scope: scope, Point: point, Disk: disk, Dest: testBackupStream(t, path), Index: parent, Backing: parent, Changed: changed}
		if parent != "" && changed == nil {
			t.Fatalf("%s lost its changes since %s", point, parent)
		}
		if err := e.CaptureIndexedDisk(t.Context(), c); err != nil {
			t.Fatalf("capture %s: %v", point, err)
		}
		restored := path + "-restored"
		qemuTool(t, "", "qemu-img", "convert", "-f", "qcow2", "-O", "qcow2", path, restored)
		qemuTool(t, "", "qemu-img", "compare", restored, head)
		parents[scope] = point
		if err := e.RetireBackupIndexes("vm", scope, point, nil); err != nil {
			t.Fatal(err)
		}
		if head != base {
			qemuTool(t, "", "qemu-img", "commit", "-q", head)
			qemuTool(t, "", "qemu-img", "rebase", "-u", "-F", "qcow2", "-b", base, next)
			if err := os.Remove(head); err != nil {
				t.Fatal(err)
			}
		}
		head = next
		return changed
	}
	capture("job A", "a1")
	qemuTool(t, "", "qemu-io", "-c", "write -P 2 0 4k", head)
	capture("job B", "b1")
	qemuTool(t, "", "qemu-io", "-c", "discard 1M 64k", "-c", "read -P 0 1M 64k", head)
	capture("manual", "m1")
	// Kill the writer after a flushed write, before any orderly close.
	cmd := exec.CommandContext(t.Context(), "qemu-io", "-c", "write -P 3 2M 64k", "-c", "flush", "-c", "sigraise 9", head)
	var exit *exec.ExitError
	if out, err := cmd.CombinedOutput(); !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("writer did not crash: %s, %v", out, err)
	}
	qemuTool(t, "", "qemu-io", "-c", "read -P 3 2M 64k", head)
	want := []BackupRegion{{0, 64 << 10}, {1 << 20, 64 << 10}, {2 << 20, 64 << 10}}
	for i, tc := range []struct{ scope, point string }{{"job A", "a2"}, {"job B", "b2"}, {"manual", "m2"}, {"job A", "a3"}} {
		if got := capture(tc.scope, tc.point); !slices.Equal(got, want[i:]) {
			t.Fatalf("%s changed %v, want %v", tc.point, got, want[i:])
		}
	}
}

func TestBackupChangesMapUnreadableLayerOnce(t *testing.T) {
	e := NewManaged(t.TempDir())
	log := filepath.Join(t.TempDir(), "calls")
	t.Setenv("MAP_LOG", log)
	fakeCommand(t, "qemu-img", `echo map >> "$MAP_LOG"; exit 1`)
	disk := BackupDiskSource{Target: "vda", Source: "frozen", Bytes: 8 << 20}
	paths := []string{e.backupIndexPath("vm", "manual", "a", "vda.changes"), e.backupIndexPath("vm", "job", "b", "vda.changes")}
	for _, path := range paths {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if !(backupChanges{Head: disk.Source, Size: disk.Bytes, Regions: []BackupRegion{}}).save(path) {
			t.Fatal("could not seed changes")
		}
	}
	if got, err := e.advanceDiskChanges(t.Context(), "vm", disk, []string{disk.Source}, "active", paths[0]); err != nil || got != nil {
		t.Fatalf("expected full comparison, got %v, %v", got, err)
	}
	for _, path := range paths {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected invalidated list at %s, got %v", path, err)
		}
	}
	if calls, err := os.ReadFile(log); err != nil || string(calls) != "map\n" {
		t.Fatalf("expected one map, got %q, %v", calls, err)
	}
}

func TestBackupChangesRequireIntactMatchingHistory(t *testing.T) {
	for _, damage := range []string{"missing", "truncated", "other scope", "other point", "merged", "unreadable layer", "wrong size"} {
		t.Run(damage, func(t *testing.T) {
			e := NewManaged(t.TempDir())
			disk := BackupDiskSource{Target: "vda", Source: filepath.Join(t.TempDir(), "frozen"), Bytes: 8 << 20}
			snap := BackupSnapshot{VM: protocol.VMCreateSpec{ID: "vm"}, Disks: []BackupDiskSource{disk}, Heads: []string{"active"}, Layers: [][]string{{disk.Source}}}
			path := e.backupIndexPath("vm", "job", "p", "vda.changes")
			from := path
			c := backupChanges{Head: disk.Source, Size: disk.Bytes, Regions: []BackupRegion{}}
			switch damage {
			case "other scope":
				from = e.backupIndexPath("vm", "other", "p", "vda.changes")
			case "other point":
				from = e.backupIndexPath("vm", "job", "other", "vda.changes")
			case "merged":
				c.Head = "merged-away"
			case "wrong size":
				c.Size++
			}
			for _, p := range []string{from, path} {
				if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if damage != "missing" && !c.save(from) {
				t.Fatal("cannot seed the change list")
			}
			if from != path {
				if err := os.Rename(from, path); err != nil {
					t.Fatal(err)
				}
			}
			if damage == "truncated" {
				if err := os.Truncate(path, 24); err != nil {
					t.Fatal(err)
				}
			}
			if _, ok := loadChanges(path, disk.Bytes); ok != (damage == "merged" || damage == "unreadable layer") {
				t.Fatalf("unexpected validation result: %t", ok)
			}
			if got := e.AdvanceBackupChanges(t.Context(), snap, "job", "p", "child"); got[0] != nil {
				t.Fatalf("incomplete tracking skipped a full comparison: %v", got)
			}
		})
	}
}

// At the snapshot limit the oldest backup point can be removed before the
// new one freezes the writable layer. Only the lower layers can be mapped.
func TestBackupChangesBeforeMakeRoomMerge(t *testing.T) {
	requireQemuNBD(t)
	root := t.TempDir()
	e := NewManaged(filepath.Join(root, "state"))
	path := func(scope string) string { return e.backupIndexPath("vm", scope, "parent", "vda.changes") }
	frozen, active := filepath.Join(root, "frozen"), filepath.Join(root, "active")
	qemuTool(t, "", "qemu-img", "create", "-q", "-f", "qcow2", frozen, "1G")
	qemuTool(t, "", "qemu-io", "-c", "write -P 7 1M 64k", frozen)
	qemuTool(t, "", "qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", frozen, active)
	qemuTool(t, "", "qemu-io", "-c", "write -P 8 2M 64k", active)
	scopes := []string{"manual", "job A", "job B"}
	for _, scope := range scopes {
		if err := os.MkdirAll(filepath.Dir(path(scope)), 0700); err != nil {
			t.Fatal(err)
		}
		c := backupChanges{Head: frozen, Size: 1 << 30, Regions: []BackupRegion{{0, 64 << 10}}}
		if !c.save(path(scope)) {
			t.Fatal("could not seed changes")
		}
	}
	vm := protocol.VMCreateSpec{ID: "vm", Disks: []protocol.VMDisk{{SizeGiB: 1}}}
	record := &managedSnapshotDeleteRecord{
		Before: managedSnapshotObservation{Disks: []managedSnapshotDiskObservation{
			{Target: "vda", Source: active, Layers: []string{active, frozen}},
		}},
		TargetOverlays: []managedSnapshotDeleteOverlay{{Target: "vda", Path: frozen, Merge: "layer"}},
	}
	j := managedJournal{Command: protocol.Command{VM: &vm}, SnapshotDelete: record}
	for range 2 { // restart before native effect
		if err := e.accountBackupMerge(t.Context(), j, nil); err != nil {
			t.Fatal(err)
		}
		for _, scope := range scopes {
			c, ok := loadChanges(path(scope), 1<<30)
			if !ok || c.Head != active || !slices.Equal(c.Regions, []BackupRegion{{0, 64 << 10}, {1 << 20, 64 << 10}}) {
				t.Fatalf("%s did not retain just the frozen changes: %+v", scope, c)
			}
		}
	}
	record.TargetOverlays[0] = managedSnapshotDeleteOverlay{Target: "vda", Path: active, Merge: "active"}
	if err := e.accountBackupMerge(t.Context(), j, nil); err != nil {
		t.Fatal(err)
	}
	for _, scope := range scopes {
		if _, ok := loadChanges(path(scope), 1<<30); ok {
			t.Fatalf("%s trusted a mutable head across a pivot", scope)
		}
	}
}

func TestAdvanceBackupChangesPreservesChangesOnResume(t *testing.T) {
	e := NewManaged(t.TempDir())
	disk := BackupDiskSource{Target: "vda", Source: "/frozen", Bytes: 8 << 20}
	snap := BackupSnapshot{
		VM:     protocol.VMCreateSpec{ID: "vm"},
		Disks:  []BackupDiskSource{disk},
		Heads:  []string{"/active"},
		Layers: [][]string{{disk.Source}},
	}
	want := []BackupRegion{{Offset: 64 << 10, Length: 128 << 10}}
	p := e.backupIndexPath("vm", "job", "parent", "vda.changes")
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if !(backupChanges{Head: "/active", Size: disk.Bytes, Regions: want}).save(p) {
		t.Fatal("could not seed resumed change list")
	}
	got := e.AdvanceBackupChanges(t.Context(), snap, "job", "parent", "child")
	if !slices.Equal(got[0], want) {
		t.Fatalf("resumed AdvanceBackupChanges = %v, want %v", got[0], want)
	}
}
