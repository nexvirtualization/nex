// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// simDeleteLab is a VM with k snapshot points in a line, B <- N1 <- ... <- Nk, on the simulated
// host: point i names capture layer Ni and saved head N(i-1), B for the first. The guest wrote
// marker 0x11*i into cluster i before point i, so point i's state holds clusters 1..i, and cluster
// k+1 lies in the head.
type simDeleteLab struct {
	t        *testing.T
	host     *simLabHost
	e        *ManagedEngine
	vm       protocol.VMCreateSpec
	dir      string
	target   string
	layers   []string // B, N1 .. Nk
	ids      []string // point IDs, S1 .. Sk
	storage  protocol.StorageRegistration
	reserve  func(context.Context, protocol.Command, string) (protocol.ClusterVMRecoveryReservation, error)
	settled  []protocol.ClusterVMRecoveryEvidence
	reserved int
}

func marker(cluster int) int { return 0x11 * cluster }

func newSimDeleteLab(t *testing.T, points int, running bool) *simDeleteLab {
	t.Helper()
	root := t.TempDir()
	vm := managedTestVM()
	vm.Boot.Firmware, vm.NICs, vm.MediaID = "bios", nil, ""
	lab := &simDeleteLab{t: t, vm: vm, e: NewManaged(filepath.Join(root, "state")), dir: filepath.Join(root, "storage", "nex/vms", vm.Folder), target: "vda"}
	lab.host = newSimLabHost(t, vm.ID)
	if err := os.MkdirAll(lab.e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	snapDir := filepath.Join(lab.dir, "snapshots")
	lab.layers = []string{filepath.Join(lab.dir, "base.qcow2")}
	for i := 1; i <= points; i++ {
		lab.layers = append(lab.layers, filepath.Join(snapDir, fmt.Sprintf("snapshot-p%d-vda.qcow2", i)))
		lab.ids = append(lab.ids, fmt.Sprintf("p%d", i))
	}
	for i, path := range lab.layers {
		below := ""
		if i > 0 {
			below = lab.layers[i-1]
		}
		lab.host.addImage(path, below, map[int]int{i + 1: marker(i + 1)})
	}
	lab.setup(running)
	return lab
}

// setup records the VM, its storage and its points on the host and in Core's journals.
func (l *simDeleteLab) setup(running bool) {
	t := l.t
	t.Helper()
	root := filepath.Dir(filepath.Dir(filepath.Dir(filepath.Dir(l.dir))))
	storageRoot := filepath.Join(root, "storage")
	l.storage = protocol.StorageRegistration{ID: "s", ClusterID: l.vm.ClusterID, HostID: l.vm.HostID, Name: "disk", Path: storageRoot, Kind: protocol.StorageKindLocal, Generation: 1}
	access := storageAccess{Path: storageRoot, Identity: "local:" + storageRoot + ":fsid=test-fsid", FilesystemID: "test-fsid", Total: 1 << 30, Available: 1 << 30, Health: "healthy"}
	previous := managedStorageReadyFn
	managedStorageReadyFn = func(_ context.Context, got protocol.StorageRegistration, _ uint64) (storageAccess, error) {
		if got.ID != l.storage.ID || got.Path != l.storage.Path {
			return storageAccess{}, errors.New("unexpected storage registration")
		}
		return access, nil
	}
	t.Cleanup(func() { managedStorageReadyFn = previous })
	head := l.layers[len(l.layers)-1]
	domainXML, err := testDomainXML(l.vm, nil, []string{head}, "")
	if err != nil {
		t.Fatal(err)
	}
	targets, _, _ := managedTargets(l.vm)
	if targets[0] != l.target {
		t.Fatalf("test VM disk target is %s", targets[0])
	}
	l.host.update(func(h *simHost) {
		h.Persistent = string(domainXML)
		if running {
			h.State, h.LiveHeads = "running", map[string]string{l.target: head}
		}
		for i, id := range l.ids {
			saved, err := testDomainXML(l.vm, nil, []string{l.layers[i]}, "")
			if err != nil {
				t.Fatal(err)
			}
			parent := ""
			if i > 0 {
				parent = managedSnapshotNativeName(l.ids[i-1])
			}
			h.Snapshots[managedSnapshotNativeName(id)] = simSnapshotXML(id, parent, l.layers[i+1], l.target, saved, i+1, running)
		}
		if len(l.ids) > 0 {
			h.Current = managedSnapshotNativeName(l.ids[len(l.ids)-1])
		}
	})
	chain := l.chain(head)
	identity, err := snapshotStorageIdentityDigest(l.storage, access)
	if err != nil || identity == "" {
		t.Fatal(err)
	}
	if err := l.e.save(managedJournal{Command: protocol.Command{OperationID: "storage-seed", Kind: "storage-register", Storage: &l.storage}, AppliedStorage: &l.storage,
		Result: protocol.Result{OperationID: "storage-seed", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	if err := l.e.save(managedJournal{Command: protocol.Command{OperationID: "current-create", Kind: "vm-create", VM: &l.vm},
		Result: protocol.Result{OperationID: "current-create", Status: "succeeded"}, Stage: "defined", Disks: []string{head},
		DiskChains: [][]string{chain}, Targets: targets, Domain: domainXML}); err != nil {
		t.Fatal(err)
	}
	l.e.observeChains = func(ctx context.Context, _ []managedJournal, j managedJournal) ([][]string, error) {
		want, err := managedDiskChains(j)
		for i, disk := range j.Disks {
			got, observeErr := observeManagedDiskChain(ctx, disk)
			if err == nil && (observeErr != nil || !slices.Equal(got, want[i])) {
				err = errors.New("VM backing chain differs from its managed journal; inspect the VM on its host")
			}
		}
		return want, err
	}
	snapshotMergePoll = time.Millisecond
	t.Cleanup(func() { snapshotMergePoll = 2 * time.Second })
	l.reserve = func(_ context.Context, command protocol.Command, intent string) (protocol.ClusterVMRecoveryReservation, error) {
		l.reserved++
		specJSON, _ := json.Marshal(command.VM)
		diskJSON, _ := json.Marshal(command.VM.Disks)
		specHash, diskHash := sha256.Sum256(specJSON), sha256.Sum256(diskJSON)
		targetDigest, err := protocol.ClusterVMSnapshotDescriptorSHA256(*command.Snapshot.Target)
		return protocol.ClusterVMRecoveryReservation{
			OperationID: command.OperationID, Kind: "snapshot-delete", OwnerOperationOrder: 2, ClusterID: l.vm.ClusterID, VMID: l.vm.ID,
			OwnerHostID: l.vm.HostID, Epoch: 1, SpecRevision: l.vm.Revision, SpecSHA256: hex.EncodeToString(specHash[:]),
			DiskIdentitySHA256: hex.EncodeToString(diskHash[:]), IntentSHA256: intent,
			TargetSnapshotID: command.Snapshot.SnapshotID, TargetSnapshotSHA256: targetDigest,
		}, err
	}
}

// simSnapshotXML is the metadata libvirt holds for point id: the capture layer under <disks> and
// the definition saved before the capture.
func simSnapshotXML(id, parent, capture, target string, saved []byte, second int, running bool) string {
	state := "shutoff"
	if running {
		state = "disk-snapshot"
	}
	inner := string(saved[len(`<domain type="kvm">`) : len(saved)-len(`</domain>`)])
	var b strings.Builder
	fmt.Fprintf(&b, "<domainsnapshot>\n  <name>%s</name>\n  <description>%s</description>\n  <state>%s</state>\n", managedSnapshotNativeName(id), id, state)
	if parent != "" {
		fmt.Fprintf(&b, "  <parent>\n    <name>%s</name>\n  </parent>\n", parent)
	}
	fmt.Fprintf(&b, "  <creationTime>%d</creationTime>\n  <memory snapshot=\"no\"/>\n  <disks>\n", 1700000000+second)
	fmt.Fprintf(&b, "    <disk name=\"%s\" snapshot=\"external\">\n      <driver type=\"qcow2\"/>\n      <source file=\"%s\"/>\n    </disk>\n", target, capture)
	fmt.Fprintf(&b, "  </disks>\n  <domain type=\"kvm\">%s</domain>\n</domainsnapshot>\n", inner)
	return b.String()
}

func (l *simDeleteLab) chain(head string) []string { return l.host.load().chain(head) }

// descriptor is the catalog entry the delete binds to.
func (l *simDeleteLab) descriptor(id string) protocol.ClusterVMSnapshot {
	return protocol.ClusterVMSnapshot{ID: id, VMID: l.vm.ID, Name: id, CreatedAt: time.Unix(1700000000, 0).UTC(), SpecRevision: l.vm.Revision,
		SpecSHA256: strings.Repeat("a", 64), DiskIdentitySHA256: strings.Repeat("b", 64)}
}

func (l *simDeleteLab) command(id string) protocol.Command {
	descriptor := l.descriptor(id)
	return protocol.Command{OperationID: "delete-" + id, Kind: "snapshot-delete", VM: &l.vm,
		Snapshot: &protocol.VMSnapshotRequest{SnapshotID: id, Target: &descriptor}}
}

// drive runs the delete once, as one Core process does.
func (l *simDeleteLab) drive(id string) (protocol.Result, error) {
	settle := func(_ context.Context, evidence protocol.ClusterVMRecoveryEvidence) error {
		l.settled = append(l.settled, evidence)
		return nil
	}
	e := NewManaged(l.e.stateDir)
	e.observeChains = l.e.observeChains
	return e.DeleteSnapshot(context.Background(), l.command(id), l.reserve, settle)
}

// mustDelete drives the delete until it settles, the way the owner re-drives it.
func (l *simDeleteLab) mustDelete(id string) {
	l.t.Helper()
	for attempt := 0; attempt < 8; attempt++ {
		result, err := l.drive(id)
		if err == nil && result.Status == "succeeded" {
			return
		}
		if result.Status == "failed" {
			l.t.Fatalf("delete of %s failed: %+v %v", id, result, err)
		}
	}
	l.t.Fatalf("delete of %s did not settle", id)
}

// savedHead is the layer point id's saved definition runs on.
func (l *simDeleteLab) savedHead(id string) string {
	l.t.Helper()
	var snapshot managedNativeSnapshotXML
	text := l.host.load().Snapshots[managedSnapshotNativeName(id)]
	var saved managedDomain
	if xml.Unmarshal([]byte(text), &snapshot) != nil || xml.Unmarshal([]byte(snapshot.savedDefinition()), &saved) != nil {
		l.t.Fatalf("point %s metadata is unreadable: %s", id, text)
	}
	for _, disk := range saved.Devices.Disks {
		if disk.Target.Dev == l.target {
			return diskFile(disk)
		}
	}
	l.t.Fatalf("point %s saves no disk %s", id, l.target)
	return ""
}

// wantState checks the guest-visible content of the image at head: cluster c holds marker c up to
// last, and nothing after it.
func (l *simDeleteLab) wantState(what, head string, last int) {
	l.t.Helper()
	host := l.host.load()
	if len(host.chain(head)) == 0 {
		l.t.Fatalf("%s: no image %s", what, head)
	}
	for c := 1; c <= len(l.layers)+1; c++ {
		want := 0
		if c <= last {
			want = marker(c)
		}
		if got := host.read(head, c); got != want {
			l.t.Fatalf("%s: cluster %d of %s reads %#x, want %#x (chain %v)", what, c, head, got, want, host.chain(head))
		}
	}
}

func (l *simDeleteLab) exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// check verifies everything a finished delete of point gone promises, for the points left.
func (l *simDeleteLab) check(gone string) {
	l.t.Helper()
	host := l.host.load()
	if _, ok := host.Snapshots[managedSnapshotNativeName(gone)]; ok {
		l.t.Fatalf("point %s metadata is still there", gone)
	}
	for i, id := range l.ids {
		if id == gone {
			continue
		}
		if _, ok := host.Snapshots[managedSnapshotNativeName(id)]; !ok {
			l.t.Fatalf("point %s was lost", id)
		}
		l.wantState("point "+id, l.savedHead(id), i+1)
		parent := simParent(host.Snapshots[managedSnapshotNativeName(id)])
		if parent != "" {
			if _, ok := host.Snapshots[parent]; !ok {
				l.t.Fatalf("point %s names parent %s, which is gone", id, parent)
			}
		}
	}
	head := host.persistentHeads()[l.target]
	l.wantState("current state", head, len(l.layers))
	if host.State == "running" {
		if live := host.LiveHeads[l.target]; live != head {
			l.t.Fatalf("running guest is on %s, the persistent definition names %s", live, head)
		}
		if len(host.Jobs) != 0 {
			l.t.Fatalf("block jobs left behind: %+v", host.Jobs)
		}
	}
	// The journal of the VM names the heads and chains it really has.
	js, err := l.e.journals()
	if err != nil {
		l.t.Fatal(err)
	}
	current, err := managedCurrent(js, l.vm.ID)
	if err != nil || len(current.Disks) != 1 || current.Disks[0] != head || !slices.Equal(current.DiskChains[0], host.chain(head)) {
		l.t.Fatalf("current journal projection %v %v differs from the host %v (%v)", current.Disks, current.DiskChains, host.chain(head), err)
	}
	for _, path := range host.chain(head) {
		if !l.exists(path) {
			l.t.Fatalf("layer %s of the chain is gone", path)
		}
	}
	j, ok := managedSnapshotPoints(js, "delete-"+gone)
	if !ok || !j.RecoverySettled || j.RecoveryStage != "completed" || j.Result.Status != "succeeded" {
		l.t.Fatalf("delete journal is %+v", j.RecoveryStage)
	}
}

// layerNames lists the layers still present on the file system, by index in l.layers.
func (l *simDeleteLab) present() []int {
	var found []int
	for i, path := range l.layers {
		if l.exists(path) {
			found = append(found, i)
		}
	}
	return found
}

func TestSimDeleteEveryPointStoppedAndRunning(t *testing.T) {
	for _, running := range []bool{false, true} {
		for point := 1; point <= 3; point++ {
			name := fmt.Sprintf("point %d of 3 stopped", point)
			if running {
				name = fmt.Sprintf("point %d of 3 running", point)
			}
			t.Run(name, func(t *testing.T) {
				lab := newSimDeleteLab(t, 3, running)
				id := lab.ids[point-1]
				lab.mustDelete(id)
				lab.check(id)
				if want := []int{0, 1, 2, 3}; true {
					// The merged layer is gone, every other layer stays.
					want = slices.DeleteFunc(want, func(i int) bool { return i == point })
					if got := lab.present(); !slices.Equal(got, want) {
						t.Fatalf("layers left %v, want %v", got, want)
					}
				}
				host := lab.host.load()
				if point == 3 {
					if head := host.persistentHeads()[lab.target]; head != lab.layers[2] {
						t.Fatalf("the VM runs on %s after its current point was deleted, want %s", head, lab.layers[2])
					}
					if host.Current != managedSnapshotNativeName(lab.ids[1]) {
						t.Fatalf("current point is %s, want %s", host.Current, lab.ids[1])
					}
				}
				var commits, jobs int
				for _, line := range host.Mutations {
					if strings.HasPrefix(line, "qemu-img commit") {
						commits++
					}
					if strings.HasPrefix(line, "virsh blockcommit") {
						jobs++
					}
				}
				if running && (commits != 0 || jobs != 1) || !running && (commits != 1 || jobs != 0) {
					t.Fatalf("running=%v: qemu-img commits=%d block commits=%d: %v", running, commits, jobs, host.Mutations)
				}
				if len(lab.settled) != 1 || lab.settled[0].Outcome != "completed" || lab.reserved != 1 {
					t.Fatalf("settled=%d reserved=%d", len(lab.settled), lab.reserved)
				}
				// An exact retry of the settled delete changes nothing.
				before := len(host.Mutations)
				if replay, err := lab.drive(id); err != nil || replay.Status != "succeeded" || len(lab.host.load().Mutations) != before {
					t.Fatalf("replay=%+v err=%v", replay, err)
				}
				// The delete changed the VM's disks once, however often it was driven.
				if generation, err := lab.e.DiskGeneration(lab.vm.ID); err != nil || generation != 1 {
					t.Fatalf("disk generation after the delete = %d: %v", generation, err)
				}
			})
		}
	}
}

func TestSimDeleteResumesAfterEveryStep(t *testing.T) {
	for _, running := range []bool{false, true} {
		for point := 1; point <= 3; point++ {
			// One clean run counts the steps that change something.
			probe := newSimDeleteLab(t, 3, running)
			probe.mustDelete(probe.ids[point-1])
			steps := len(probe.host.load().Mutations)
			for step := 0; step < steps; step++ {
				for _, mode := range []string{"before", "after", "stop-after"} {
					if mode == "stop-after" && !running {
						continue
					}
					t.Run(fmt.Sprintf("running=%v point %d step %d %s", running, point, step, mode), func(t *testing.T) {
						lab := newSimDeleteLab(t, 3, running)
						id := lab.ids[point-1]
						// The same step in this lab: its directory, and no temp file name.
						name := func(line string) string {
							line = strings.ReplaceAll(strings.TrimPrefix(line, "virsh "), probe.dir, lab.dir)
							if at := strings.Index(line, " --xmlfile"); at >= 0 {
								line = line[:at]
							}
							if strings.HasPrefix(line, "define ") {
								line = "define "
							}
							return line
						}
						mutations := probe.host.load().Mutations
						target, skip := name(mutations[step]), 0
						for _, earlier := range mutations[:step] {
							if name(earlier) == target {
								skip++
							}
						}
						lab.host.update(func(h *simHost) {
							h.Faults = []simFault{{Match: target, Skip: skip, Do: mode}}
						})
						// The drive may recover within itself (it saw the effect libvirt reported as a
						// failure); the fault must have fired all the same.
						result, err := lab.drive(id)
						state := lab.host.load()
						if state.Seen["0"] < skip+1 {
							t.Fatalf("fault %q occurrence %d never fired: status=%s reason=%q error=%v mutations=%v",
								target, skip+1, result.Status, result.Error, err, state.Mutations)
						}
						lab.host.update(func(h *simHost) { h.Faults = nil })
						lab.mustDelete(id)
						lab.check(id)
						if len(lab.settled) != 1 {
							t.Fatalf("settled %d times", len(lab.settled))
						}
					})
				}
			}
		}
	}
}

func TestSimDeleteBranchedChainKeepsTheLayersAnotherPointStillNeeds(t *testing.T) {
	for _, running := range []bool{false, true} {
		t.Run(fmt.Sprintf("running=%v", running), func(t *testing.T) {
			// B <- N1 <- N2 with points p1, p2, and the VM reverted to p1: it runs on R over B.
			lab := newSimDeleteLab(t, 2, running)
			tip := filepath.Join(lab.dir, "snapshots", "revert-tip-vda.qcow2")
			lab.host.addImage(tip, lab.layers[0], map[int]int{2: 0x77})
			head, err := testDomainXML(lab.vm, nil, []string{tip}, "")
			if err != nil {
				t.Fatal(err)
			}
			lab.host.update(func(h *simHost) {
				h.Persistent, h.Current = string(head), managedSnapshotNativeName(lab.ids[1])
				if running {
					h.LiveHeads[lab.target] = tip
				}
			})
			if err := lab.e.save(managedJournal{Command: protocol.Command{OperationID: "current-create", Kind: "vm-create", VM: &lab.vm},
				Result: protocol.Result{OperationID: "current-create", Status: "succeeded"}, Stage: "defined", Disks: []string{tip},
				DiskChains: [][]string{{tip, lab.layers[0]}}, Targets: []string{lab.target}, Domain: head}); err != nil {
				t.Fatal(err)
			}
			// Deleting p1 cannot commit N1 into B: the VM's layer sits on B as well.
			lab.mustDelete("p1")
			js, err := lab.e.journals()
			if err != nil {
				t.Fatal(err)
			}
			if planned, ok := managedSnapshotPoints(js, "delete-p1"); !ok || planned.SnapshotDelete == nil || len(planned.SnapshotDelete.TargetOverlays) != 1 ||
				planned.SnapshotDelete.TargetOverlays[0].Merge != snapshotMergeNone {
				t.Fatalf("the plan does not say it merges nothing: %+v", planned.SnapshotDelete)
			}
			host := lab.host.load()
			for _, line := range host.Mutations {
				if strings.Contains(line, "commit") || strings.Contains(line, "rebase") {
					t.Fatalf("a merge ran beside another layer on the base: %v", host.Mutations)
				}
			}
			if !slices.Equal(lab.present(), []int{0, 1, 2}) || !lab.exists(tip) {
				t.Fatalf("layers left %v", lab.present())
			}
			if _, ok := host.Snapshots[managedSnapshotNativeName("p1")]; ok {
				t.Fatal("p1 is still a point")
			}
			if parent := simParent(host.Snapshots[managedSnapshotNativeName("p2")]); parent != "" {
				t.Fatalf("p2 still has parent %q", parent)
			}
			lab.wantState("p2", lab.savedHead("p2"), 2)
			lab.wantState("the VM's base", lab.layers[0], 1)
		})
	}
}

// B <- N1 <- N2 <- N3 with points p1, p2, p3 and the VM reverted to p1, so it runs on a tip R over
// B and N2 lies on the abandoned branch. Deleting p2 merges N2 into N1 while the guest runs
// elsewhere, hangs N3 on N1 and rewrites p3, which named N2.
func TestSimDeleteMergesALayerOffTheVMsChainAndRewritesThePointsAboveIt(t *testing.T) {
	for _, running := range []bool{false, true} {
		t.Run(fmt.Sprintf("running=%v", running), func(t *testing.T) {
			lab := newSimDeleteLab(t, 3, running)
			tip := filepath.Join(lab.dir, "snapshots", "revert-tip-vda.qcow2")
			lab.host.addImage(tip, lab.layers[0], map[int]int{2: 0x77})
			head, err := testDomainXML(lab.vm, nil, []string{tip}, "")
			if err != nil {
				t.Fatal(err)
			}
			lab.host.update(func(h *simHost) {
				h.Persistent, h.Current = string(head), managedSnapshotNativeName(lab.ids[0])
				if running {
					h.LiveHeads[lab.target] = tip
				}
			})
			if err := lab.e.save(managedJournal{Command: protocol.Command{OperationID: "current-create", Kind: "vm-create", VM: &lab.vm},
				Result: protocol.Result{OperationID: "current-create", Status: "succeeded"}, Stage: "defined", Disks: []string{tip},
				DiskChains: [][]string{{tip, lab.layers[0]}}, Targets: []string{lab.target}, Domain: head}); err != nil {
				t.Fatal(err)
			}
			lab.mustDelete("p2")
			host := lab.host.load()
			if !slices.Equal(host.chain(tip), []string{tip, lab.layers[0]}) || host.read(tip, 1) != marker(1) || host.read(tip, 2) != 0x77 {
				t.Fatalf("the VM's tip changed: chain %v", host.chain(tip))
			}
			if !slices.Equal(lab.present(), []int{0, 1, 3}) {
				t.Fatalf("layers left %v, want the base, N1 and N3", lab.present())
			}
			if got := lab.savedHead("p3"); got != lab.layers[1] {
				t.Fatalf("p3 is saved on %s, want N1", got)
			}
			lab.wantState("p3", lab.savedHead("p3"), 3)
			lab.wantState("p1", lab.savedHead("p1"), 1)
			if want := []string{lab.layers[3], lab.layers[1], lab.layers[0]}; !slices.Equal(host.chain(lab.layers[3]), want) {
				t.Fatalf("N3's chain is %v, want %v", host.chain(lab.layers[3]), want)
			}
			lab.wantState("N3", lab.layers[3], 4)
			if _, ok := host.Snapshots[managedSnapshotNativeName("p2")]; ok {
				t.Fatal("p2 is still a point")
			}
		})
	}
}

// A layer only a retained point's revert disks, or the persistent definition a running capture
// saved, name is still in use: the cleanup after a delete must keep it, and removes one nothing names.
func TestSimDeleteCleanupKeepsALayerOnlyARevertDiskOrASavedPersistentDefinitionNames(t *testing.T) {
	for _, kind := range []string{"revertDisks", "inactiveDomain", "unreferenced"} {
		t.Run(kind, func(t *testing.T) {
			lab := newSimDeleteLab(t, 2, false)
			extra := filepath.Join(lab.dir, "snapshots", "extra-vda.qcow2")
			lab.host.addImage(extra, lab.layers[0], map[int]int{3: 0x33})
			name := managedSnapshotNativeName(lab.ids[1])
			saved, err := testDomainXML(lab.vm, nil, []string{extra}, "")
			if err != nil {
				t.Fatal(err)
			}
			lab.host.update(func(h *simHost) {
				text := h.Snapshots[name]
				switch kind {
				case "revertDisks":
					text = strings.Replace(text, "</domainsnapshot>", `<revertDisks><disk name="`+lab.target+`" snapshot="external" type="file"><driver type="qcow2"/><source file="`+extra+`"/></disk></revertDisks></domainsnapshot>`, 1)
				case "inactiveDomain":
					inner := string(saved[len(`<domain type="kvm">`) : len(saved)-len(`</domain>`)])
					text = strings.Replace(text, "</domainsnapshot>", `<inactiveDomain type="kvm">`+inner+`</inactiveDomain></domainsnapshot>`, 1)
				}
				h.Snapshots[name] = text
			})
			record := managedSnapshotDeleteRecord{TargetOverlays: []managedSnapshotDeleteOverlay{{Target: lab.target, Path: extra, Parent: lab.layers[0], Merge: snapshotMergeNone}}}
			if err := lab.e.unlinkUnreferencedSnapshotOverlays(context.Background(), lab.vm.ID, &record); err != nil {
				t.Fatal(err)
			}
			if kept := kind != "unreferenced"; lab.exists(extra) != kept || (len(record.UnlinkedPaths) == 0) != kept {
				t.Fatalf("%s: layer present=%v, removed %v", kind, lab.exists(extra), record.UnlinkedPaths)
			}
		})
	}
}

func TestSimDeleteRefusesAVMThatIsNeitherRunningNorShutOff(t *testing.T) {
	lab := newSimDeleteLab(t, 2, false)
	lab.host.update(func(h *simHost) { h.State = "paused" })
	result, err := lab.drive("p1")
	if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "running or shut off") {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if got := lab.host.load().Mutations; len(got) != 0 {
		t.Fatalf("a refused delete changed things: %v", got)
	}
	if lab.reserved != 0 {
		t.Fatal("a refused delete reserved the point")
	}
}

// A point libvirt holds under a name Nex did not give it cannot be rewritten by ID. A delete that
// would have to rewrite one is refused before anything is reserved or merged, not left stuck after
// the merge began.
func TestSimDeleteRefusesToRewriteAPointNexDidNotName(t *testing.T) {
	lab := newSimDeleteLab(t, 2, false)
	foreign := strings.Replace(simSnapshotXML("foreign", managedSnapshotNativeName(lab.ids[0]), lab.layers[2], lab.target, savedHeadDefinition(lab), 3, false), "nex-foreign", "operator-point", 1)
	lab.host.update(func(h *simHost) { h.Snapshots["operator-point"] = foreign })
	result, err := lab.drive("p1")
	if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "operator-point") {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if got := lab.host.load().Mutations; len(got) != 0 || lab.reserved != 0 {
		t.Fatalf("a refused delete changed things (%v) or reserved the point (%d)", got, lab.reserved)
	}
}

// savedHeadDefinition is the saved definition of a point of the lab taken over its first layer.
func savedHeadDefinition(l *simDeleteLab) []byte {
	saved, err := testDomainXML(l.vm, nil, []string{l.layers[1]}, "")
	if err != nil {
		l.t.Fatal(err)
	}
	return saved
}

// Deleting the current point when it is a root (a revert made it current, then it went) leaves
// libvirt with no current point while its children remain: snapshot-delete --metadata has no
// parent to make current. Every later delete must still plan and run, not fail its preflight on
// the missing current point.
func TestSimDeleteRunsOnAVMLeftWithoutACurrentPoint(t *testing.T) {
	for _, running := range []bool{false, true} {
		t.Run(fmt.Sprintf("running=%v", running), func(t *testing.T) {
			lab := newSimDeleteLab(t, 2, running)
			lab.host.update(func(h *simHost) { h.Current = "" })
			lab.mustDelete("p2")
			lab.check("p2")
			lab.mustDelete("p1")
			host := lab.host.load()
			if len(host.Snapshots) != 0 || host.Current != "" {
				t.Fatalf("points left %v, current %q", host.Snapshots, host.Current)
			}
			lab.wantState("current state", host.persistentHeads()[lab.target], len(lab.layers))
		})
	}
}

// A layer a revert put over a retained point may be gone once nothing uses it, as the cleanup
// after a delete accepts. Planning the delete of another point must not fail on reading it.
func TestSimDeletePlansBesideARevertLayerThatIsGone(t *testing.T) {
	lab := newSimDeleteLab(t, 3, false)
	gone := filepath.Join(lab.dir, "snapshots", "revert-gone-vda.qcow2")
	name := managedSnapshotNativeName(lab.ids[0])
	lab.host.update(func(h *simHost) {
		h.Snapshots[name] = strings.Replace(h.Snapshots[name], "</domainsnapshot>", `<revertDisks><disk name="`+lab.target+`" snapshot="external" type="file"><driver type="qcow2"/><source file="`+gone+`"/></disk></revertDisks></domainsnapshot>`, 1)
	})
	lab.mustDelete("p2")
	lab.check("p2")
}

func TestSimLayerRewriteMatchesTheNestedChainsLibvirtRecords(t *testing.T) {
	saved := `<domain type="kvm"><devices>
    <disk type="file" device="disk">
      <driver name="qemu" type="qcow2"/>
      <source file="/v/N2.qcow2" index="9"/>
      <backingStore type="file" index="7">
        <format type="qcow2"/>
        <source file="/v/N1.qcow2"/>
        <backingStore type="file">
          <format type="qcow2"/>
          <source file="/v/base.qcow2"/>
          <backingStore/>
        </backingStore>
      </backingStore>
      <target dev="vdb" bus="virtio"/>
    </disk>
    <disk type="file" device="disk">
      <source file="/v/other.qcow2"/>
      <backingStore type="file"><source file="/v/N2.qcow2"/><backingStore/></backingStore>
      <target dev="vdc" bus="virtio"/>
    </disk>
    <disk type="file" device="cdrom"><source file="/v/iso"/><target dev="sda"/></disk>
  </devices></domain>`
	got, changed := rewriteDefinitionLayer(saved, "/v/N2.qcow2", "/v/N1.qcow2")
	if !changed {
		t.Fatal("nothing rewritten")
	}
	for _, want := range []string{`<source file="/v/N1.qcow2" index="9"/>`, `<source file="/v/other.qcow2"/>`, `<source file="/v/iso"/>`} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %s in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "backingStore") || strings.Contains(got, "N2.qcow2") || strings.Contains(got, "base.qcow2") {
		t.Fatalf("a stale layer record is left:\n%s", got)
	}
	if untouched, changed := rewriteDefinitionLayer(saved, "/v/absent.qcow2", "/v/N1.qcow2"); changed || untouched != saved {
		t.Fatal("a definition that does not name the layer changed")
	}
	if parent, changed := rewriteSnapshotParent("<domainsnapshot>\n  <name>nex-b</name>\n  <parent>\n    <name>nex-a</name>\n  </parent>\n  <state>x</state>\n</domainsnapshot>\n", "nex-a", ""); !changed || strings.Contains(parent, "parent") {
		t.Fatalf("parent not dropped: %q", parent)
	}
	if parent, changed := rewriteSnapshotParent("<parent><name>nex-a</name></parent>", "nex-a", "nex-z"); !changed || !strings.Contains(parent, "<name>nex-z</name>") {
		t.Fatalf("parent not replaced: %q", parent)
	}
	if _, changed := rewriteSnapshotParent("<parent><name>nex-q</name></parent>", "nex-a", "nex-z"); changed {
		t.Fatal("another point's parent changed")
	}
}

// With libvirt 12, virsh blockjob --raw prints a blank line on stdout when
// there is no job. Human-readable --info progress goes to stderr.
func TestParseBlockJob(t *testing.T) {
	for _, tc := range []struct {
		out  string
		want blockJob
		bad  bool
	}{
		{"\n", blockJob{}, false},
		{"", blockJob{}, false},
		{" type=Block Commit\n bandwidth=1\n cur=1048576\n end=46202880\n\n", blockJob{Type: "Block Commit"}, false},
		{" type=Active Block Commit\n bandwidth=0\n cur=46202879\n end=46202880\n\n", blockJob{Type: "Active Block Commit"}, false},
		{" type=Active Block Commit\n bandwidth=1\n cur=46202880\n end=46202880\n\n", blockJob{Type: "Active Block Commit", Ready: true}, false},
		{" type=Active Block Commit\n bandwidth=0\n cur=0\n end=0\n\n", blockJob{Type: "Active Block Commit", Ready: true}, false},
		{" type=Block Copy\n bandwidth=0\n cur=3\n end=100\n\n", blockJob{Type: "Block Copy"}, false},
		{"No current block job for vdb", blockJob{}, true},
		{"    Bandwidth limit: 1048576 bytes/s (1.000 MiB/s)\n", blockJob{}, true},
		{" type=Active Block Commit\n bandwidth=0\n cur=x\n end=5\n", blockJob{}, true},
		{"garbage", blockJob{}, true},
	} {
		got, err := parseBlockJob(tc.out)
		if (err != nil) != tc.bad || !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("%q: %+v %v, want %+v bad=%v", tc.out, got, err, tc.want, tc.bad)
		}
	}
	if (blockJob{Type: "Block Copy"}).isCommit() || !(blockJob{Type: "Block Commit"}).isCommit() {
		t.Fatal("job kinds misjudged")
	}
	if !pivotNotReady(errors.New("virsh failed: exit status 1: error: block copy still active: block job 'commit-vda-libvirt-9-format' not ready for pivot yet")) ||
		pivotNotReady(errors.New("virsh failed: exit status 1: error: Requested operation is not valid: domain is not running")) || pivotNotReady(nil) {
		t.Fatal("pivot refusals misjudged")
	}
}

// libvirt can show an active commit with everything copied a moment before it calls the job
// ready, and then refuses the pivot with "not ready for pivot yet". That is not a failure: the
// merge polls again and pivots once the job is ready.
func TestSimActiveMergeRetriesAPivotLibvirtIsNotReadyFor(t *testing.T) {
	lab := newSimDeleteLab(t, 3, true)
	lab.host.update(func(h *simHost) { h.PivotRefusals = 3 })
	lab.mustDelete("p3")
	lab.check("p3")
	if left := lab.host.load().PivotRefusals; left != 0 {
		t.Fatalf("%d refusals unused; the pivot was not retried", left)
	}
}
