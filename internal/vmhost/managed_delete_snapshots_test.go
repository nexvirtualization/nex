// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// seedRetainedPoints records, in Core's journals, the settled capture of each point of the lab and
// the firmware copies it made, as the owner holds them for a VM with retained snapshots.
func (l *simDeleteLab) seedRetainedPoints(firmware bool) {
	l.t.Helper()
	targets, _, _ := managedTargets(l.vm)
	for i, id := range l.ids {
		command, snapshot, reservation := managedRecoveryEntryForTest(l.vm, id)
		dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(l.vm)
		if err != nil {
			l.t.Fatal(err)
		}
		snapshot.Dependencies = &dependencies
		if firmware {
			nvram := filepath.Join(l.dir, "snapshot-"+id+"-nvram")
			tpm := filepath.Join(l.dir, "snapshot-"+id+"-swtpm")
			if err := os.MkdirAll(tpm, 0700); err != nil {
				l.t.Fatal(err)
			}
			for path, content := range map[string]string{nvram: "vars", filepath.Join(tpm, "tpm2-00.permall"): "tpm"} {
				if err := os.WriteFile(path, []byte(content), 0600); err != nil {
					l.t.Fatal(err)
				}
			}
			snapshot.Firmware = []managedSnapshotFirmwareArtifact{
				{Kind: "nvram", SourcePath: filepath.Join(l.dir, "nvram"), SnapshotPath: nvram},
				{Kind: "swtpm", SourcePath: filepath.Join(l.dir, "swtpm"), SnapshotPath: tpm},
			}
		}
		if reservation.IntentSHA256, err = managedSnapshotIntentDigest(command, snapshot); err != nil {
			l.t.Fatal(err)
		}
		chain := slices.Clone(l.layers[:i+1])
		slices.Reverse(chain)
		if err := l.e.save(managedJournal{Command: command, Snapshot: &snapshot, Result: protocol.Result{OperationID: id, Status: "succeeded"}, Stage: "snapshot-completed",
			RecoveryReservation: &reservation, RecoveryStage: "completed", RecoveryOutcome: "completed", RecoverySettled: true,
			Disks: []string{l.layers[i]}, DiskChains: [][]string{chain}, Targets: targets}); err != nil {
			l.t.Fatal(err)
		}
	}
}

// branch moves the VM's current disk onto a new layer over point 1, the state after a revert to it:
// every later point's layer is then used by that point alone. It returns the new head.
func (l *simDeleteLab) branch() string {
	l.t.Helper()
	head := filepath.Join(l.dir, "revert.qcow2")
	l.host.addImage(head, l.layers[1], map[int]int{9: marker(9)})
	domainXML, err := testDomainXML(l.vm, nil, []string{head}, "")
	if err != nil {
		l.t.Fatal(err)
	}
	l.host.update(func(h *simHost) { h.Persistent = string(domainXML) })
	targets, _, _ := managedTargets(l.vm)
	if err := l.e.save(managedJournal{Command: protocol.Command{OperationID: "current-create", Kind: "vm-create", VM: &l.vm},
		Result: protocol.Result{OperationID: "current-create", Status: "succeeded"}, Stage: "defined", Disks: []string{head},
		DiskChains: [][]string{{head, l.layers[1], l.layers[0]}}, Targets: targets, Domain: domainXML}); err != nil {
		l.t.Fatal(err)
	}
	return head
}

func (l *simDeleteLab) deleteCommand(operationID string, wipe bool, confirmed int) protocol.Command {
	return protocol.Command{OperationID: operationID, Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{
		VMID: l.vm.ID, ClusterID: l.vm.ClusterID, HostID: l.vm.HostID, DeleteDisks: wipe, SnapshotCount: confirmed}}
}

func (l *simDeleteLab) execute(command protocol.Command) protocol.Result {
	l.t.Helper()
	result, err := l.e.Execute(context.Background(), command, nil)
	if err != nil {
		l.t.Fatal(err)
	}
	return result
}

func (l *simDeleteLab) faults(faults ...simFault) {
	l.host.update(func(h *simHost) { h.Faults, h.Seen = faults, nil })
}

func countMutations(host *simHost, what string) int {
	count := 0
	for _, line := range host.Mutations {
		if strings.Contains(line, what) {
			count++
		}
	}
	return count
}

func (l *simDeleteLab) fileCount() int {
	count := 0
	_ = filepath.WalkDir(l.dir, func(_ string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			count++
		}
		return nil
	})
	return count
}

// wantVMGone checks everything a finished delete of the VM and its snapshots promises on the host.
func (l *simDeleteLab) wantVMGone(wipe, branched bool, points int) {
	l.t.Helper()
	host := l.host.load()
	if !host.Undefined || len(host.Snapshots) != 0 {
		l.t.Fatalf("domain undefined=%v with %d points left", host.Undefined, len(host.Snapshots))
	}
	if got := countMutations(host, "snapshot-delete"); got != points {
		l.t.Fatalf("%d snapshot-delete calls took effect, want %d: %v", got, points, host.Mutations)
	}
	if got := countMutations(host, "undefine"); got != 1 {
		l.t.Fatalf("%d undefine calls took effect: %v", got, host.Mutations)
	}
	for _, id := range l.ids {
		for _, name := range []string{"snapshot-" + id + "-nvram", "snapshot-" + id + "-swtpm"} {
			if l.exists(filepath.Join(l.dir, name)) {
				l.t.Fatalf("firmware copy %s of point %s is left", name, id)
			}
		}
	}
	switch {
	case wipe:
		if l.fileCount() != 0 {
			l.t.Fatalf("VM directory is left with %d files", l.fileCount())
		}
	case branched:
		// Kept: the current disk's chain; removed: the layers only the later points used.
		for i, layer := range l.layers {
			if want := i <= 1; l.exists(layer) != want {
				l.t.Fatalf("layer %d present=%v, want %v", i, l.exists(layer), want)
			}
		}
		if !l.exists(filepath.Join(l.dir, "revert.qcow2")) {
			l.t.Fatal("the current head was removed")
		}
	default:
		for i, layer := range l.layers {
			if !l.exists(layer) {
				l.t.Fatalf("layer %d of the current chain was removed", i)
			}
		}
	}
	js, err := l.e.journals()
	if err != nil {
		l.t.Fatal(err)
	}
	if !managedDeletedVMs(js)[l.vm.ID] {
		l.t.Fatal("the delete did not settle as a deleted VM")
	}
	if deps := storageDependencies(js, l.storage.ID); wipe && len(deps) != 0 {
		l.t.Fatalf("the deleted VM and its snapshots still block storage detach: %v", deps)
	}
}

func TestSimVMDeleteTakesEverySnapshotWithIt(t *testing.T) {
	for _, tc := range []struct {
		name           string
		wipe, branched bool
		firmware       bool
	}{
		{"keep disks, linear history", false, false, true},
		{"keep disks, branched history", false, true, true},
		{"delete disks, linear history", true, false, true},
		{"delete disks, branched history", true, true, true},
		{"delete disks, no firmware", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lab := newSimDeleteLab(t, 3, false)
			lab.seedRetainedPoints(tc.firmware)
			if tc.branched {
				lab.branch()
			}
			result := lab.execute(lab.deleteCommand("vm-delete-1", tc.wipe, 3))
			if result.Status != "succeeded" {
				t.Fatalf("delete: %+v", result)
			}
			lab.wantVMGone(tc.wipe, tc.branched, 3)
			// An exact replay returns the settled result and does nothing again.
			if again := lab.execute(lab.deleteCommand("vm-delete-1", tc.wipe, 3)); again.Status != "succeeded" {
				t.Fatalf("replay: %+v", again)
			}
			lab.wantVMGone(tc.wipe, tc.branched, 3)
		})
	}
}

func TestSimVMDeleteInterruptedAtEveryStepIsDrivenToTheSameEnd(t *testing.T) {
	for _, wipe := range []bool{false, true} {
		for _, fault := range []simFault{
			{Match: "snapshot-delete", Skip: 0, Do: "before"},
			{Match: "snapshot-delete", Skip: 1, Do: "after"},
			{Match: "snapshot-delete", Skip: 2, Do: "before"},
			{Match: "snapshot-delete", Skip: 2, Do: "after"},
			{Match: "undefine", Do: "before"},
			{Match: "undefine", Do: "after"},
		} {
			t.Run(fmt.Sprintf("wipe=%v %s %s skip %d", wipe, fault.Match, fault.Do, fault.Skip), func(t *testing.T) {
				lab := newSimDeleteLab(t, 3, false)
				lab.seedRetainedPoints(true)
				lab.branch()
				lab.faults(fault)
				command := lab.deleteCommand("vm-delete-1", wipe, 3)
				first := lab.execute(command)
				if first.Status != "needs_attention" {
					t.Fatalf("the interrupted delete settled %+v", first)
				}
				lab.faults()
				// Core was also killed after some removals: a second process finds them done.
				if !wipe && lab.exists(lab.layers[3]) {
					if err := os.Remove(lab.layers[3]); err != nil {
						t.Fatal(err)
					}
				}
				second := lab.execute(command)
				if second.Status != "succeeded" {
					t.Fatalf("re-driven delete: %+v", second)
				}
				lab.wantVMGone(wipe, true, 3)
			})
		}
	}
}

// A replaced Controller sends a new delete for the VM: it finishes the interrupted one.
func TestSimVMDeleteFinishedByANewRequestAfterAnInterruption(t *testing.T) {
	lab := newSimDeleteLab(t, 2, false)
	lab.seedRetainedPoints(false)
	lab.branch()
	lab.faults(simFault{Match: "undefine", Do: "before"})
	if first := lab.execute(lab.deleteCommand("vm-delete-1", true, 2)); first.Status != "needs_attention" {
		t.Fatalf("interrupted delete: %+v", first)
	}
	lab.faults()
	second := lab.execute(lab.deleteCommand("vm-delete-2", true, 2))
	if second.Status == "succeeded" || !strings.Contains(second.Error, "has now finished") {
		t.Fatalf("new request over an interrupted delete: %+v", second)
	}
	lab.wantVMGone(true, true, 2)
}

// A snapshot taken or deleted since the client counted them does not hold up the delete.
func TestSimVMDeleteTakesSnapshotsWhateverCountWasSent(t *testing.T) {
	for _, count := range []int{0, 2, 4} {
		lab := newSimDeleteLab(t, 3, false)
		lab.seedRetainedPoints(true)
		lab.branch()
		if result := lab.execute(lab.deleteCommand("vm-delete-1", true, count)); result.Status != "succeeded" {
			t.Fatalf("delete sent with count %d of 3: %+v", count, result)
		}
		lab.wantVMGone(true, true, 3)
	}
}

func TestSimVMDeleteRefusesBeforeAnyEffect(t *testing.T) {
	for _, tc := range []struct {
		name      string
		confirmed int
		prepare   func(*simDeleteLab)
		want      string
	}{
		{"running VM", 3, func(l *simDeleteLab) { l.host.update(func(h *simHost) { h.State = "running" }) }, "stop the VM"},
		{"snapshot point libvirt holds that Nex did not make", 3, func(l *simDeleteLab) {
			l.host.update(func(h *simHost) { h.Snapshots["by-hand"] = "<domainsnapshot><name>by-hand</name></domainsnapshot>" })
		}, "did not make"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lab := newSimDeleteLab(t, 3, false)
			lab.seedRetainedPoints(true)
			lab.branch()
			if tc.prepare != nil {
				tc.prepare(lab)
			}
			before := lab.fileCount()
			result := lab.execute(lab.deleteCommand("vm-delete-1", true, tc.confirmed))
			if result.Status != "failed" || !strings.Contains(result.Error, tc.want) {
				t.Fatalf("delete was not refused with %q: %+v", tc.want, result)
			}
			host := lab.host.load()
			if host.Undefined || countMutations(host, "snapshot-delete") != 0 || countMutations(host, "undefine") != 0 || lab.fileCount() != before {
				t.Fatalf("a refused delete had effects: undefined=%v mutations=%v files %d->%d", host.Undefined, host.Mutations, before, lab.fileCount())
			}
		})
	}
}

func TestSimVMDeleteWithoutSnapshotsKeepsItsOldBehaviour(t *testing.T) {
	lab := newSimDeleteLab(t, 0, false)
	if result := lab.execute(lab.deleteCommand("vm-delete-1", true, 1)); result.Status != "succeeded" {
		t.Fatalf("delete of a VM with no snapshots: %+v", result)
	}
	if lab.fileCount() != 0 {
		t.Fatal("files of the VM are left")
	}
}

// A point made by hand blocks undefining the domain even when Nex retains no snapshot of it.
func TestSimVMDeleteRefusesAHandMadePointOfAVMWithNoNexSnapshot(t *testing.T) {
	lab := newSimDeleteLab(t, 0, false)
	lab.host.update(func(h *simHost) {
		h.Snapshots["by-hand"] = "<domainsnapshot><name>by-hand</name></domainsnapshot>"
	})
	before := lab.fileCount()
	result := lab.execute(lab.deleteCommand("vm-delete-1", true, 0))
	if result.Status != "failed" || !strings.Contains(result.Error, "did not make") {
		t.Fatalf("delete was not refused: %+v", result)
	}
	host := lab.host.load()
	if host.Undefined || countMutations(host, "undefine") != 0 || lab.fileCount() != before {
		t.Fatalf("a refused delete had effects: undefined=%v mutations=%v files %d->%d", host.Undefined, host.Mutations, before, lab.fileCount())
	}
}

// A layer the points name that lies outside the VM's own directory (a shared base) is never removed.
func TestSimVMDeleteNeverRemovesALayerTheVMDoesNotOwn(t *testing.T) {
	lab := newSimDeleteLab(t, 3, false)
	lab.seedRetainedPoints(false)
	lab.branch()
	shared := filepath.Join(filepath.Dir(lab.dir), "shared", "base.qcow2")
	lab.host.addImage(shared, "", map[int]int{1: marker(1)})
	lab.host.update(func(h *simHost) { h.Images[lab.layers[3]].Backing = shared })
	result := lab.execute(lab.deleteCommand("vm-delete-1", false, 3))
	if result.Status != "succeeded" {
		t.Fatalf("delete: %+v", result)
	}
	if !lab.exists(shared) {
		t.Fatal("a layer outside the VM's directory was removed")
	}
	if lab.exists(lab.layers[3]) || lab.exists(lab.layers[2]) {
		t.Fatal("the VM's own point-only layers were left")
	}
}

// A layer a kept file still reads through stays, even though only a point names it.
func TestSimVMDeleteKeepsALayerUnderAFileItKeeps(t *testing.T) {
	lab := newSimDeleteLab(t, 3, false)
	lab.seedRetainedPoints(false)
	lab.branch()
	kept := filepath.Join(lab.dir, "retained-original.qcow2")
	lab.host.addImage(kept, lab.layers[2], map[int]int{8: marker(8)})
	current, err := lab.e.readJournal("current-create.json")
	if err != nil {
		t.Fatal(err)
	}
	current.Retained = []string{kept}
	if err := lab.e.save(current); err != nil {
		t.Fatal(err)
	}
	result := lab.execute(lab.deleteCommand("vm-delete-1", false, 3))
	if result.Status != "succeeded" {
		t.Fatalf("delete: %+v", result)
	}
	if !lab.exists(kept) || !lab.exists(lab.layers[2]) || !lab.exists(lab.layers[1]) {
		t.Fatal("a layer under a kept file was removed")
	}
	if lab.exists(lab.layers[3]) {
		t.Fatal("a layer nothing kept reads through was left")
	}
}

// A file the delete keeps only because an earlier revision's chain named it (a head a revert left,
// in neither the current chain nor the retained files) still reads through the point-only layers
// under it: those stay, listed with the kept files.
func TestSimVMDeleteSparesThePointLayersUnderAnEarlierRevisionsHead(t *testing.T) {
	lab := newSimDeleteLab(t, 3, false)
	lab.seedRetainedPoints(false)
	lab.branch()
	left := filepath.Join(lab.dir, "left-head.qcow2")
	lab.host.addImage(left, lab.layers[3], map[int]int{8: marker(8)})
	capture, err := lab.e.readJournal(lab.ids[2] + ".json")
	if err != nil {
		t.Fatal(err)
	}
	capture.Disks, capture.DiskChains = []string{left}, [][]string{{left, lab.layers[3], lab.layers[2], lab.layers[1], lab.layers[0]}}
	if err := lab.e.save(capture); err != nil {
		t.Fatal(err)
	}
	result := lab.execute(lab.deleteCommand("vm-delete-1", false, 3))
	if result.Status != "succeeded" {
		t.Fatalf("delete: %+v", result)
	}
	if !lab.exists(left) || !lab.exists(lab.layers[3]) || !lab.exists(lab.layers[2]) {
		t.Fatal("a point-only layer under a kept file was removed")
	}
	deleted, err := lab.e.readJournal("vm-delete-1.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{left, lab.layers[3], lab.layers[2]} {
		if !slices.Contains(deleted.Retained, path) {
			t.Fatalf("%s is not listed with the kept files: %v", path, deleted.Retained)
		}
	}
}

// A disk an edit detached stays on the host when the delete keeps the disks, even though a point
// still names it: only the layers nothing kept uses are removed.
func TestSimVMDeleteKeepingDisksKeepsADetachedDiskAPointNames(t *testing.T) {
	lab := newSimDeleteLab(t, 2, false)
	lab.seedRetainedPoints(false)
	detached := filepath.Join(lab.dir, "detached.qcow2")
	lab.host.addImage(detached, "", map[int]int{7: marker(7)})
	lab.host.update(func(h *simHost) {
		name := managedSnapshotNativeName(lab.ids[0])
		h.Snapshots[name] = strings.Replace(h.Snapshots[name], "  </disks>",
			"    <disk name=\"vdb\" snapshot=\"external\">\n      <driver type=\"qcow2\"/>\n      <source file=\""+detached+"\"/>\n    </disk>\n  </disks>", 1)
	})
	current, err := lab.e.readJournal("current-create.json")
	if err != nil {
		t.Fatal(err)
	}
	current.Retained = []string{detached}
	if err := lab.e.save(current); err != nil {
		t.Fatal(err)
	}
	result := lab.execute(lab.deleteCommand("vm-delete-1", false, 2))
	if result.Status != "succeeded" {
		t.Fatalf("delete: %+v", result)
	}
	if !lab.exists(detached) {
		t.Fatal("a detached disk the delete keeps was removed as a point-only layer")
	}
}

func TestDeleteSnapshotPlanRefusesALayerAnotherDomainUses(t *testing.T) {
	lab := newSimDeleteLab(t, 2, false)
	lab.seedRetainedPoints(false)
	lab.branch()
	other := managedTestVM()
	other.Boot.Firmware, other.NICs, other.MediaID = "bios", nil, ""
	other.ID = "22222222-2222-4222-8222-222222222222"
	other.Folder = testVMFolder(other)
	otherXML, err := testDomainXML(other, nil, []string{lab.layers[2]}, "")
	if err != nil {
		t.Fatal(err)
	}
	xmlPath := filepath.Join(t.TempDir(), "other.xml")
	if err := os.WriteFile(xmlPath, otherXML, 0600); err != nil {
		t.Fatal(err)
	}
	fakeCommand(t, "virsh", `case "$3" in
list) echo `+lab.vm.ID+`; echo `+other.ID+`;;
dumpxml) cat `+xmlPath+`;;
*) exit 2;;
esac`)
	js, err := lab.e.journals()
	if err != nil {
		t.Fatal(err)
	}
	err = lab.e.verifyDeleteSnapshotLayers(context.Background(), js, lab.vm.ID, &managedDeleteSnapshots{Points: []string{"nex-p2"}, Layers: []string{lab.layers[2]}})
	if err == nil || !strings.Contains(err.Error(), "another domain") {
		t.Fatalf("a layer another domain's chain holds was admitted: %v", err)
	}
	if err = lab.e.verifyDeleteSnapshotLayers(context.Background(), js, lab.vm.ID, &managedDeleteSnapshots{Layers: []string{filepath.Join(filepath.Dir(lab.dir), "elsewhere.qcow2")}}); err == nil {
		t.Fatal("a layer outside the VM's directory was admitted")
	}
}

func TestRetainedSnapshotDeleteRefusal(t *testing.T) {
	vm := managedTestVM()
	settled := func(id string) managedJournal {
		return managedJournal{Command: protocol.Command{OperationID: id, Kind: "snapshot-create", VM: &vm}, Result: protocol.Result{Status: "succeeded"},
			RecoveryStage: "completed", RecoveryOutcome: "completed", RecoverySettled: true}
	}
	deleted := managedJournal{Command: protocol.Command{OperationID: "d1", Kind: "snapshot-delete", VM: &vm, Snapshot: &protocol.VMSnapshotRequest{SnapshotID: "s2"}},
		Result: protocol.Result{Status: "succeeded"}, RecoveryStage: "completed", RecoveryOutcome: "completed", RecoverySettled: true}
	unsettled := settled("s9")
	unsettled.RecoverySettled = false
	js := []managedJournal{settled("s1"), settled("s2"), deleted, unsettled}
	if err := retainedSnapshotDeleteRefusal(js[1:], vm.ID); err != nil {
		t.Fatalf("a deleted or unsettled snapshot counts as retained: %v", err)
	}
	if err := retainedSnapshotDeleteRefusal(js, vm.ID); err == nil {
		t.Fatal("a release of retained originals must still refuse while a snapshot is retained")
	}
}

// A point a settled delete removed, and every point of a deleted VM, depends on nothing.
func TestSnapshotDependenciesIgnoreDeletedPointsAndVMs(t *testing.T) {
	vm := managedTestVM()
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(vm)
	if err != nil {
		t.Fatal(err)
	}
	create := managedJournal{Command: protocol.Command{OperationID: "s1", Kind: "snapshot-create", VM: &vm}, Result: protocol.Result{Status: "succeeded"},
		RecoveryStage: "completed", RecoveryOutcome: "completed", RecoverySettled: true, Snapshot: &managedSnapshotRecord{SnapshotID: "s1", Dependencies: &dependencies}}
	del := managedJournal{Command: protocol.Command{OperationID: "d1", Kind: "snapshot-delete", VM: &vm, Snapshot: &protocol.VMSnapshotRequest{SnapshotID: "s1"}},
		Result: protocol.Result{Status: "succeeded"}, RecoveryStage: "completed", RecoveryOutcome: "completed", RecoverySettled: true}
	vmDelete := managedJournal{Command: protocol.Command{OperationID: "vd", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID}},
		Result: protocol.Result{Status: "succeeded"}}
	for name, tc := range map[string]struct {
		js   []managedJournal
		want bool
	}{
		"retained point":         {[]managedJournal{create}, true},
		"point a delete removed": {[]managedJournal{create, del}, false},
		"point of a deleted VM":  {[]managedJournal{create, vmDelete}, false},
		"unfinished delete of it": {[]managedJournal{create, func() managedJournal {
			d := del
			d.Result.Status = "needs_attention"
			d.RecoverySettled = false
			return d
		}()}, true},
		"unfinished delete of a VM": {[]managedJournal{create, func() managedJournal { d := vmDelete; d.Result.Status = "needs_attention"; return d }()}, true},
	} {
		got := slices.Contains(storageDependencies(tc.js, vm.Disks[0].StorageID), vm.ID)
		if got != tc.want {
			t.Errorf("%s: blocks storage = %v, want %v", name, got, tc.want)
		}
	}
}

// On shared LVM the points' layers and firmware copies are volumes: only the VM's own are removed.
func TestDeleteSnapshotPlanOnSharedLVMOwnsOnlyTheVMsVolumes(t *testing.T) {
	host := newSimLabHost(t, managedTestVM().ID)
	vm := managedTestVM()
	vm.Boot.Firmware, vm.NICs, vm.MediaID = "bios", nil, ""
	storage := lvmTestStorage()
	storage.ID, storage.ClusterID, storage.HostID, storage.Generation = "s", vm.ClusterID, vm.HostID, 1
	previous := managedStorageReadyFn
	managedStorageReadyFn = func(context.Context, protocol.StorageRegistration, uint64) (storageAccess, error) {
		return storageAccess{Path: "/dev/" + lvmTestVG}, nil
	}
	t.Cleanup(func() { managedStorageReadyFn = previous })
	e := NewManaged(filepath.Join(t.TempDir(), "state"))
	js := lvmTestJournals(storage)
	volume := func(vmID, suffix string) string { return lvmVolumePath(lvmTestVG, lvmVolumeName(vmID, suffix)) }
	base, n1, n2, head := volume(vm.ID, "disk0"), volume(vm.ID, "snap-aaaaaaaaaaaa-vda"), volume(vm.ID, "snap-bbbbbbbbbbbb-vda"), volume(vm.ID, "snap-cccccccccccc-vda")
	foreign := volume("22222222-2222-4222-8222-222222222222", "disk0")
	nvramCopy := snapshotNVRAMVolume(lvmTestVG, vm.ID, "p1", "")
	host.addImage(foreign, "", map[int]int{1: 1})
	host.addImage(base, foreign, map[int]int{1: 1}) // the base reads through another VM's volume: never ours
	host.addImage(n1, base, map[int]int{2: 2})
	host.addImage(n2, n1, map[int]int{3: 3})
	host.addImage(head, n1, map[int]int{4: 4})
	domain := func(heads ...string) string {
		raw, err := testDomainXML(vm, nil, heads, "")
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	host.update(func(h *simHost) {
		h.Persistent = domain(head)
		h.Snapshots[managedSnapshotNativeName("p1")] = simSnapshotXML("p1", "", n1, "vda", []byte(domain(base)), 1, false)
		h.Snapshots[managedSnapshotNativeName("p2")] = simSnapshotXML("p2", managedSnapshotNativeName("p1"), n2, "vda", []byte(domain(n1)), 2, false)
	})
	volumes := map[string]bool{}
	for _, path := range []string{base, n1, n2, head, foreign, nvramCopy} {
		_, name, _ := lvmVolumeOf(path)
		volumes[name] = true
	}
	calls := fakeLVM(t, volumes)
	targets, _, _ := managedTargets(vm)
	chain := []string{head, n1, base, foreign}
	seed := func(id string, firmware []managedSnapshotFirmwareArtifact) {
		command, snapshot, reservation := managedRecoveryEntryForTest(vm, id)
		dependencies, _ := protocol.ClusterVMSnapshotDependenciesForSpec(vm)
		snapshot.Dependencies, snapshot.Firmware = &dependencies, firmware
		reservation.IntentSHA256, _ = managedSnapshotIntentDigest(command, snapshot)
		js = append(js, managedJournal{Command: command, Snapshot: &snapshot, Result: protocol.Result{OperationID: id, Status: "succeeded"}, Stage: "snapshot-completed",
			RecoveryReservation: &reservation, RecoveryStage: "completed", RecoveryOutcome: "completed", RecoverySettled: true,
			Disks: []string{head}, DiskChains: [][]string{chain}, Targets: targets})
	}
	seed("p1", []managedSnapshotFirmwareArtifact{{Kind: "nvram", SourcePath: volume(vm.ID, "nvram"), SnapshotPath: nvramCopy}})
	seed("p2", nil)
	var err error
	cur := managedJournal{Command: protocol.Command{Kind: "vm-create", VM: &vm}, Disks: []string{head}, DiskChains: [][]string{chain}, Targets: targets}
	plan, kept, err := e.planDeleteSnapshots(context.Background(), js, cur, []string{head, n1, base, n2}, false)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"nex-p1", "nex-p2"}; !slices.Equal(plan.Points, want) {
		t.Fatalf("points %v, want %v", plan.Points, want)
	}
	if want := []string{n2}; !slices.Equal(plan.Layers, want) || !slices.Equal(plan.Firmware, []string{nvramCopy}) {
		t.Fatalf("layers %v firmware %v, want only the VM's own point-only volumes %v", plan.Layers, plan.Firmware, want)
	}
	if slices.Contains(kept, n2) || !slices.Contains(kept, head) || !slices.Contains(kept, base) {
		t.Fatalf("the delete's own file list is %v", kept)
	}
	var proved []string
	setForTest(t, &proveLayersExclusive, func(_ context.Context, _ string, existing []string) error {
		proved = existing
		return nil
	})
	if err := e.verifyDeleteSnapshotLayers(context.Background(), js, vm.ID, plan); err != nil || !slices.Equal(proved, []string{n2}) {
		t.Fatalf("verification of the plan: %v, proved %v", err, proved)
	}
	if err := e.verifyDeleteSnapshotLayers(context.Background(), js, vm.ID, &managedDeleteSnapshots{Layers: []string{foreign}}); err == nil {
		t.Fatal("another VM's volume was admitted for removal")
	}
	for attempt := 0; attempt < 2; attempt++ { // a repeat finds everything gone
		if err := removeDeleteSnapshotState(context.Background(), plan); err != nil {
			t.Fatal(err)
		}
	}
	for _, gone := range []string{n2, nvramCopy} {
		_, name, _ := lvmVolumeOf(gone)
		if _, still := volumes[name]; still {
			t.Fatalf("volume %s is left", name)
		}
	}
	for _, kept := range []string{base, n1, head, foreign} {
		_, name, _ := lvmVolumeOf(kept)
		if _, ok := volumes[name]; !ok {
			t.Fatalf("volume %s was removed with the snapshots", name)
		}
	}
	removals := 0
	for _, call := range *calls {
		if strings.HasPrefix(call, "lvremove") {
			removals++
		}
	}
	if removals != 2 {
		t.Fatalf("%d volumes were removed, want 2 (once each): %v", removals, *calls)
	}
}

// A refusal found by the checks before the delete's first effect settles failed with nothing
// changed, not needs_attention: the delete never entered its resumable stage, so a later
// request is not stuck behind it.
func TestSimVMDeletePreEffectLayerRefusalFailsCleanlyAndALaterDeleteSucceeds(t *testing.T) {
	lab := newSimDeleteLab(t, 3, false)
	lab.seedRetainedPoints(false)
	lab.branch()
	alias := filepath.Join(lab.dir, "alias.qcow2")
	if err := os.Link(lab.layers[3], alias); err != nil {
		t.Fatal(err)
	}
	result := lab.execute(lab.deleteCommand("vm-delete-1", false, 3))
	if result.Status != "failed" || !strings.Contains(result.Error, "aliased") {
		t.Fatalf("a layer with a hard link alias did not fail the delete cleanly: %+v", result)
	}
	host := lab.host.load()
	if host.Undefined || countMutations(host, "snapshot-delete") != 0 || countMutations(host, "undefine") != 0 || !lab.exists(lab.layers[3]) {
		t.Fatalf("the refused delete had effects: undefined=%v mutations=%v", host.Undefined, host.Mutations)
	}
	js, err := lab.e.journals()
	if err != nil {
		t.Fatal(err)
	}
	if j, ok := managedSnapshotPoints(js, "vm-delete-1"); !ok || j.Stage == "undefining" {
		t.Fatalf("the refused delete entered its resumable stage: %+v", j.Stage)
	}
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	if again := lab.execute(lab.deleteCommand("vm-delete-2", false, 3)); again.Status != "succeeded" {
		t.Fatalf("a new delete after the refusal was cleared: %+v", again)
	}
	lab.wantVMGone(false, true, 3)
}

func TestSimVMDeletePreservesManagedSnapshotsWithUnjournaledCheckpoint(t *testing.T) {
	lab := newSimDeleteLab(t, 3, false)
	lab.seedRetainedPoints(false)
	lab.branch()
	lab.host.update(func(h *simHost) { h.CheckpointNames = "nex-cbt-legacy\n" })
	before := lab.host.load()
	files := lab.fileCount()
	result := lab.execute(lab.deleteCommand("vm-delete-1", true, 3))
	if result.Status != "failed" || !strings.Contains(result.Error, "backup checkpoint Nex didn't make") {
		t.Fatalf("legacy checkpoint did not block delete before effects: %+v", result)
	}
	after := lab.host.load()
	if after.Undefined || len(after.Snapshots) != len(before.Snapshots) ||
		countMutations(after, "snapshot-delete") != 0 || countMutations(after, "undefine") != 0 || lab.fileCount() != files {
		t.Fatalf("refused delete changed snapshots, domain, or disks: %v", after.Mutations)
	}
	journal, err := lab.e.readJournal("vm-delete-1.json")
	if err != nil || journal.Stage == "undefining" {
		t.Fatalf("refused delete entered undefining: %q, %v", journal.Stage, err)
	}
}
