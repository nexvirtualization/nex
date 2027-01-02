// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const (
	cloneSourceVM  = "11111111-1111-4111-8111-111111111111"
	cloneNewVM     = "22222222-2222-4222-8222-222222222222"
	cloneSourceMAC = "52:54:00:aa:bb:cc"
)

// cloneLab is a single-host cluster whose master holds one VM with one snapshot point.
type cloneLab struct {
	s      *Store
	spec   protocol.VMCreateSpec
	target protocol.ClusterVMSnapshot
}

func newCloneLab(t *testing.T) cloneLab {
	t.Helper()
	autostartVirsh(t)
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	writeTestManagedStorage(t, s, "repo-1")
	spec := *clusterVMTestSpec(cloneSourceVM, "host-a")
	if err := clusterVMLocal(s, spec.ID, "define", nil, true, &spec, nil); err != nil {
		t.Fatal(err)
	}
	state := mustLoadClusterVMs(t, s)
	record := state.VMs[cloneSourceVM]
	target := clonePoint(t, record)
	record.Snapshots = []protocol.ClusterVMSnapshot{target}
	state.VMs[cloneSourceVM] = record
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	return cloneLab{s: s, spec: spec, target: target}
}

func clonePoint(t *testing.T, record clusterVMRecord) protocol.ClusterVMSnapshot {
	t.Helper()
	created, err := clusterVMRecoveryReservationFor(record, "snapshot_point-1", "snapshot-create", strings.Repeat("c", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	return snapshotDescriptorForTest(created, "point-1", "")
}

func cloneCommand(operationID string, source protocol.VMCreateSpec, target protocol.ClusterVMSnapshot, req protocol.SnapshotCloneRequest) protocol.Command {
	return protocol.Command{OperationID: operationID, Kind: "snapshot-clone", VM: &source, Snapshot: &protocol.VMSnapshotRequest{
		SnapshotID: target.ID, Target: &target, Clone: &req}}
}

func (l cloneLab) command(operationID, newVMID string) protocol.Command {
	return cloneCommand(operationID, l.spec, l.target, protocol.SnapshotCloneRequest{NewVMID: newVMID, NewVMName: "copy of guest", StorageID: "repo-1"})
}

// cloneSteps stubs the native side of a clone, on every host, and records what ran. The engine's
// registrations are kept by engine operation: the clone's own on the source's host, a derived one
// on another host.
type cloneSteps struct {
	mu        sync.Mutex // another host's registration runs on that host's goroutine
	log       []string
	source    protocol.VMCreateSpec
	disks     [][]vmhost.MigrationDiskLayer
	checkErr  error
	stageErr  error
	writeErr  error
	defineErr error
	// free is the room each host's storage has for the clone's disks and its copy on the way.
	free        uint64
	incoming    map[string]map[string]uint64
	beforeWrite func(vmhost.RestoreSource)
	written     map[string]protocol.VMCreateSpec
	sources     map[string]vmhost.RestoreSource
	defined     map[string]protocol.VMCreateSpec
}

func installCloneSteps(t *testing.T, source protocol.VMCreateSpec) *cloneSteps {
	t.Helper()
	steps := &cloneSteps{source: source, free: 1 << 40, incoming: map[string]map[string]uint64{},
		disks:   [][]vmhost.MigrationDiskLayer{{{Path: "/point/disk-0.qcow2", Bytes: 1 << 20}}},
		written: map[string]protocol.VMCreateSpec{}, sources: map[string]vmhost.RestoreSource{}, defined: map[string]protocol.VMCreateSpec{}}
	previous := []any{planSnapshotClone, snapshotCloneSpec, stageSnapshotCloneFirmware, journaledClone, placeRestoredVM, clonePollInterval,
		restoredOutputs, restorePlan, restoreWrite, restoreDefine, holdCloneSource, releaseCloneSource}
	t.Cleanup(func() {
		planSnapshotClone = previous[0].(func(*vmhost.ManagedEngine, context.Context, protocol.ClusterVMSnapshot) (vmhost.SnapshotClonePlan, error))
		snapshotCloneSpec = previous[1].(func(*vmhost.ManagedEngine, context.Context, protocol.VMCreateSpec, protocol.SnapshotCloneRequest, string, string, map[string]uint64) (protocol.VMCreateSpec, error))
		stageSnapshotCloneFirmware = previous[2].(func(*vmhost.ManagedEngine, context.Context, vmhost.SnapshotClonePlan, string) ([]protocol.BackupFirmwareArtifact, error))
		journaledClone = previous[3].(func(*vmhost.ManagedEngine, string) (protocol.Command, bool))
		placeRestoredVM = previous[4].(func(context.Context, *Store, protocol.VMCreateSpec, string) error)
		clonePollInterval = previous[5].(time.Duration)
		restoredOutputs = previous[6].(func(*vmhost.ManagedEngine, string) (vmhost.RestoreOutputs, bool, error))
		restorePlan = previous[7].(func(*vmhost.ManagedEngine, string, protocol.VMCreateSpec) (vmhost.RestoreOutputs, error))
		restoreWrite = previous[8].(func(*vmhost.ManagedEngine, context.Context, string, protocol.VMCreateSpec, vmhost.RestoreSource) (vmhost.RestoreOutputs, error))
		restoreDefine = previous[9].(func(*vmhost.ManagedEngine, context.Context, string, vmhost.RestoreOutputs, bool) error)
		holdCloneSource = previous[10].(func(*vmhost.ManagedEngine, context.Context, string) error)
		releaseCloneSource = previous[11].(func(*vmhost.ManagedEngine, context.Context, string))
	})
	clonePollInterval = 10 * time.Millisecond
	planSnapshotClone = func(*vmhost.ManagedEngine, context.Context, protocol.ClusterVMSnapshot) (vmhost.SnapshotClonePlan, error) {
		steps.mu.Lock()
		defer steps.mu.Unlock()
		steps.log = append(steps.log, "plan")
		return vmhost.SnapshotClonePlan{Spec: steps.source, Disks: steps.disks}, nil
	}
	// The copy's definition, as the host it goes to shapes it from the source's, refused when that
	// host's storage has no room for it and the copy on its way.
	snapshotCloneSpec = func(_ *vmhost.ManagedEngine, _ context.Context, source protocol.VMCreateSpec, req protocol.SnapshotCloneRequest, clusterID, hostID string, incoming map[string]uint64) (protocol.VMCreateSpec, error) {
		steps.mu.Lock()
		defer steps.mu.Unlock()
		steps.log = append(steps.log, "spec@"+hostID)
		if incoming != nil {
			steps.incoming[hostID] = incoming
		}
		if steps.checkErr != nil {
			return protocol.VMCreateSpec{}, steps.checkErr
		}
		if 1<<30+incoming[req.StorageID] > steps.free {
			return protocol.VMCreateSpec{}, errors.New("storage " + req.StorageID + " has too little free space")
		}
		spec := source
		spec.ID, spec.Name, spec.ClusterID, spec.HostID = req.NewVMID, req.NewVMName, clusterID, hostID
		spec.Folder = protocol.StorageFolder(spec.Name, spec.ID)
		spec.Disks = []protocol.VMDisk{{StorageID: req.StorageID, Name: "disk", SizeGiB: 1, Bus: "virtio", BootOrder: 1}}
		spec.NICs = nil
		for _, nic := range source.NICs {
			nic.ID = ""
			spec.NICs = append(spec.NICs, nic)
		}
		return spec, nil
	}
	stageSnapshotCloneFirmware = func(_ *vmhost.ManagedEngine, ctx context.Context, _ vmhost.SnapshotClonePlan, _ string) ([]protocol.BackupFirmwareArtifact, error) {
		steps.mu.Lock()
		defer steps.mu.Unlock()
		steps.log = append(steps.log, "stage")
		if err := ctx.Err(); err != nil {
			return nil, err // a cut copy ends here, as a real one does
		}
		return nil, steps.stageErr
	}
	holdCloneSource = func(*vmhost.ManagedEngine, context.Context, string) error { return nil }
	releaseCloneSource = func(*vmhost.ManagedEngine, context.Context, string) {}
	journaledClone = func(_ *vmhost.ManagedEngine, op string) (protocol.Command, bool) {
		steps.mu.Lock()
		defer steps.mu.Unlock()
		spec, ok := steps.written[op]
		return protocol.Command{OperationID: op, Kind: "vm-create", VM: &spec}, ok
	}
	placeRestoredVM = func(context.Context, *Store, protocol.VMCreateSpec, string) error { return nil }
	restoredOutputs = func(_ *vmhost.ManagedEngine, op string) (vmhost.RestoreOutputs, bool, error) {
		steps.mu.Lock()
		defer steps.mu.Unlock()
		spec, ok := steps.written[op]
		return vmhost.RestoreOutputs{Spec: spec}, ok, nil
	}
	restorePlan = func(_ *vmhost.ManagedEngine, _ string, spec protocol.VMCreateSpec) (vmhost.RestoreOutputs, error) {
		return vmhost.RestoreOutputs{Spec: spec}, nil
	}
	restoreWrite = func(_ *vmhost.ManagedEngine, _ context.Context, op string, spec protocol.VMCreateSpec, src vmhost.RestoreSource) (vmhost.RestoreOutputs, error) {
		if steps.beforeWrite != nil {
			steps.beforeWrite(src)
		}
		steps.mu.Lock()
		defer steps.mu.Unlock()
		steps.log = append(steps.log, "write@"+spec.HostID)
		if steps.writeErr != nil {
			return vmhost.RestoreOutputs{}, steps.writeErr
		}
		if len(src.Disks) != 0 || len(src.Images) != len(steps.disks) {
			return vmhost.RestoreOutputs{}, errors.New("the clone is not written from the point's images")
		}
		steps.sources[op] = src
		return vmhost.RestoreOutputs{Spec: spec}, nil
	}
	restoreDefine = func(_ *vmhost.ManagedEngine, _ context.Context, op string, out vmhost.RestoreOutputs, replace bool) error {
		steps.mu.Lock()
		defer steps.mu.Unlock()
		steps.log = append(steps.log, "define")
		// RestoredOutputs sees a saved definition only once RestoreDefine begins.
		steps.written[op] = out.Spec
		if replace {
			t.Error("a clone was defined as a replace")
		}
		if steps.defineErr != nil {
			return steps.defineErr
		}
		steps.defined[op] = out.Spec
		return nil
	}
	return steps
}

func (steps *cloneSteps) ran() string {
	steps.mu.Lock()
	defer steps.mu.Unlock()
	return strings.Join(steps.log, " ")
}

func (steps *cloneSteps) reset() {
	steps.mu.Lock()
	steps.log = nil
	steps.mu.Unlock()
}

// registered is what an engine operation defined, and what it wrote it from.
func (steps *cloneSteps) registered(op string) (protocol.VMCreateSpec, vmhost.RestoreSource, bool) {
	steps.mu.Lock()
	defer steps.mu.Unlock()
	vm, ok := steps.defined[op]
	return vm, steps.sources[op], ok
}

func runClone(s *Store, ctx context.Context, cmd protocol.Command) (protocol.Result, error) {
	return executeSnapshotClone(ctx, s, vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)), cmd, 1)
}

// dirEntries lists the names in dir.
func dirEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// A clone from a snapshot is a restore as new on its host: it describes the point's copy, then
// admits the clone and writes it straight from the point's layers into outputs named after the
// operation, and defines it. Its exact retry observes the registration and never copies or
// registers again.
func TestCloneFromSnapshotUsesRestorePath(t *testing.T) {
	l := newCloneLab(t)
	steps := installCloneSteps(t, l.spec)
	cmd := l.command("clone_ok", cloneNewVM)
	steps.beforeWrite = func(vmhost.RestoreSource) {
		if staged := dirEntries(t, cloneStagingDir(l.s, cmd.OperationID)); !reflect.DeepEqual(staged, []string{"claim.json", "seal.json", "sender.json"}) {
			t.Errorf("the clone staged %v", staged)
		}
	}
	got, err := runClone(l.s, context.Background(), cmd)
	if err != nil || got.Status != "succeeded" {
		t.Fatalf("clone = %+v, %v", got, err)
	}
	if want := "plan stage spec@host-a write@host-a define"; steps.ran() != want {
		t.Fatalf("steps = %s, want %s", steps.ran(), want)
	}
	// Written straight from the point's layer, with nothing but the copy's description staged.
	source := steps.sources[cmd.OperationID]
	if source.Dir != cloneStagingDir(l.s, cmd.OperationID) || !reflect.DeepEqual(source.Images, []string{"/point/disk-0.qcow2"}) {
		t.Fatalf("the clone wrote from %+v", source)
	}
	if vm := steps.defined[cmd.OperationID]; vm.ID != cloneNewVM || vm.Name != "copy of guest" || vm.HostID != "host-a" {
		t.Fatalf("defined %+v", vm)
	}
	if exists(cloneStagingDir(l.s, cmd.OperationID)) || len(cloneClaims(l.s)) != 0 {
		t.Fatal("a finished clone kept its staging or claim")
	}
	steps.reset()
	if got, err = runClone(l.s, context.Background(), cmd); err != nil || got.Status != "succeeded" || steps.ran() != "define" {
		t.Fatalf("repeat = %+v, %v, steps %s", got, err, steps.ran())
	}
	// Stopped after the registration removed the clone's folder and the release marked it again.
	if err := writeCloneJSON(l.s, cloneStagingDir(l.s, cmd.OperationID), "released", true); err != nil {
		t.Fatal(err)
	}
	steps.reset()
	if got, err = runClone(l.s, context.Background(), cmd); err != nil || got.Status != "succeeded" || steps.ran() != "define" {
		t.Fatalf("after a stop between registration and settling = %+v, %v, steps %s", got, err, steps.ran())
	}
}

// A registration on the source's host that takes longer than one watch gives the host's snapshot
// slot back and keeps the VM held; the next drive finds it finished.
func TestCloneRegistrationOnTheSourcesHostRunsInTheBackground(t *testing.T) {
	l := newCloneLab(t)
	steps := installCloneSteps(t, l.spec)
	previousWatch := shortWatch(t)
	previous := cloneRegisterWait
	t.Cleanup(func() { cloneRegisterWait = previous })
	cloneRegisterWait = 100 * time.Millisecond
	written := make(chan struct{})
	steps.beforeWrite = func(vmhost.RestoreSource) { <-written }
	cmd := l.command("clone_slow", cloneNewVM)
	if got, err := runClone(l.s, context.Background(), cmd); err != nil || got.Status != "needs_attention" || cloneReleased(l.s, cmd.OperationID) {
		t.Fatalf("a slow registration = %+v, %v, released %v", got, err, cloneReleased(l.s, cmd.OperationID))
	}
	close(written)
	waitClone(t, l.s, cmd.OperationID)
	cloneWatchWindow = previousWatch
	if got, err := runClone(l.s, context.Background(), cmd); err != nil || got.Status != "succeeded" {
		t.Fatalf("next drive = %+v, %v", got, err)
	}
}

// waitClone waits until no registration of the clone runs on s.
func waitClone(t *testing.T, s *Store, op string) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		cloneRegistrations.Lock()
		running := cloneRegistrations.m[cloneRegistrationKey(s, op)] != nil
		cloneRegistrations.Unlock()
		if !running {
			return
		}
	}
	t.Fatal("the registration did not end")
}

func TestSnapshotCloneRefusedBeforeAnyCopyLeavesNothing(t *testing.T) {
	l := newCloneLab(t)
	steps := installCloneSteps(t, l.spec)
	steps.checkErr = errors.New("storage has too little free space")
	got, err := runClone(l.s, context.Background(), l.command("clone_refused", cloneNewVM))
	if err != nil || got.Status != "failed" || !strings.Contains(got.Error, "too little free space") {
		t.Fatalf("clone = %+v, %v", got, err)
	}
	if steps.ran() != "plan stage spec@host-a" || exists(cloneStagingDir(l.s, "clone_refused")) {
		t.Fatalf("steps %s, staging %v", steps.ran(), exists(cloneStagingDir(l.s, "clone_refused")))
	}
}

func TestSnapshotCloneInterruptedCopyRegistersNothingAndRedriveCompletes(t *testing.T) {
	l := newCloneLab(t)
	steps := installCloneSteps(t, l.spec)
	cmd := l.command("clone_cut", cloneNewVM)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := runClone(l.s, ctx, cmd); !errors.Is(err, context.Canceled) {
		t.Fatalf("an interrupted copy returned %v", err)
	}
	if strings.Contains(steps.ran(), "write") || len(steps.written) != 0 {
		t.Fatalf("steps after the cut = %s: a partly copied clone was registered", steps.ran())
	}
	steps.reset()
	if got, err := runClone(l.s, context.Background(), cmd); err != nil || got.Status != "succeeded" {
		t.Fatalf("redrive = %+v, %v", got, err)
	}
	if want := "plan stage spec@host-a write@host-a define"; steps.ran() != want {
		t.Fatalf("redrive steps = %s, want %s (the copy starts over)", steps.ran(), want)
	}
}

// A copy that fails, or a write that fails before it saved anything, fails the clone and removes
// its staging and its claim.
func TestSnapshotCloneFailureCleansUp(t *testing.T) {
	for name, set := range map[string]func(*cloneSteps){
		"copy":  func(s *cloneSteps) { s.stageErr = errors.New("qemu-img: no space left on device") },
		"write": func(s *cloneSteps) { s.writeErr = errors.New("no space left on device") },
	} {
		t.Run(name, func(t *testing.T) {
			l := newCloneLab(t)
			steps := installCloneSteps(t, l.spec)
			set(steps)
			got, err := runClone(l.s, context.Background(), l.command("clone_enospc", cloneNewVM))
			if err != nil || got.Status != "failed" || !strings.Contains(got.Error, "no space left") {
				t.Fatalf("clone = %+v, %v, steps %s", got, err, steps.ran())
			}
			if exists(cloneStagingDir(l.s, "clone_enospc")) || len(cloneClaims(l.s)) != 0 || len(steps.defined) != 0 {
				t.Fatalf("a failed clone left staging %v, claims %v or a VM", exists(cloneStagingDir(l.s, "clone_enospc")), cloneClaims(l.s))
			}
		})
	}
}

func TestSnapshotCloneUncertainRegistrationIsObservedNotRepeated(t *testing.T) {
	l := newCloneLab(t)
	steps := installCloneSteps(t, l.spec)
	steps.defineErr = errors.New("define reply lost")
	cmd := l.command("clone_unsure", cloneNewVM)
	if got, err := runClone(l.s, context.Background(), cmd); err != nil || got.Status != "needs_attention" {
		t.Fatalf("clone = %+v, %v", got, err)
	}
	if !exists(cloneStagingDir(l.s, cmd.OperationID)) || len(cloneClaims(l.s)) != 1 {
		t.Fatal("an uncertain registration dropped its sealed copy or claim")
	}
	steps.reset()
	if got, err := runClone(l.s, context.Background(), cmd); err != nil || got.Status != "needs_attention" || steps.ran() != "define" {
		t.Fatalf("redrive = %+v, %v, steps %s", got, err, steps.ran())
	}
	steps.defineErr = nil
	steps.reset()
	if got, err := runClone(l.s, context.Background(), cmd); err != nil || got.Status != "succeeded" || steps.ran() != "define" {
		t.Fatalf("settled = %+v, %v, steps %s", got, err, steps.ran())
	}
	if exists(cloneStagingDir(l.s, cmd.OperationID)) || len(cloneClaims(l.s)) != 0 {
		t.Fatal("a settled clone kept its staging or claim")
	}
}

// Admitted clones carry no target: a clone whose point was deleted after it registered its VM is
// decided by the registration, not failed on the catalog.
func TestSnapshotCloneRedriveAfterPointDeleteObservesItsRegistration(t *testing.T) {
	l := newCloneLab(t)
	steps := installCloneSteps(t, l.spec)
	state := mustLoadClusterVMs(t, l.s)
	record := state.VMs[cloneSourceVM]
	record.Snapshots = nil
	state.VMs[cloneSourceVM] = record
	if err := saveClusterVMs(l.s, state); err != nil {
		t.Fatal(err)
	}
	drive := func(op string) (protocol.Result, error) {
		cmd := l.command(op, cloneNewVM)
		cmd.Snapshot.Target = nil
		return runSnapshotOperation(context.Background(), l.s, vmhost.NewManaged(filepath.Join(l.s.dir, vmhost.JournalDir)), cmd, 1)
	}
	steps.written["clone_gone"] = protocol.VMCreateSpec{ID: cloneNewVM, Name: "copy of guest"}
	if got, err := drive("clone_gone"); err != nil || got.Status != "succeeded" || steps.ran() != "define" {
		t.Fatalf("lost result after the point was deleted: %+v %v steps %s", got, err, steps.ran())
	}
	steps.reset()
	if got, err := drive("clone_gone2"); err != nil || got.Status != "failed" || got.Error != ErrSnapshotTargetNotFound.Error() || steps.ran() != "" {
		t.Fatalf("unregistered clone of a deleted point: %+v %v steps %s", got, err, steps.ran())
	}
}

func TestCloneChecksSharedBridgeBeforeAndAfterCopy(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		explicit, down, changed bool
	}{
		{name: "ready", explicit: true},
		{name: "inherited down", down: true},
		{name: "chosen down", explicit: true, down: true},
		{name: "inherited changed", changed: true},
		{name: "chosen changed", explicit: true, changed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newCloneLab(t)
			sys := useClusterNetworkSysfs(t)
			fakeBridge(t, sys, "br7")
			fakeBridge(t, sys, "br8")
			other := protocol.HostBridge{HostID: "host-b", Bridge: "br0"}
			n := sharedNetwork("host-a", protocol.HostBridge{HostID: "host-a", Bridge: "br7"}, other)
			writeAppliedClusterNetwork(t, l.s, n)
			if tc.down {
				fakeLink(t, sys, "br7", "0")
			}
			l.spec.NICs = []protocol.VMNIC{{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", NetworkID: n.ID, Model: "virtio", MAC: cloneSourceMAC}}
			steps := installCloneSteps(t, l.spec)
			cmd := l.command("clone_shared", cloneNewVM)
			if tc.explicit {
				cmd.Snapshot.Clone.NetworkIDs = []string{n.ID}
			}
			if tc.changed {
				steps.beforeWrite = func(vmhost.RestoreSource) {
					editSharedNetwork(t, l.s, n.ID, 1, n.Name, protocol.HostBridge{HostID: "host-a", Bridge: "br8"}, other)
				}
			}
			got, err := runClone(l.s, t.Context(), cmd)
			vm, _, defined := steps.registered(cmd.OperationID)
			switch {
			case tc.explicit && (tc.changed || tc.down):
				if err != nil || got.Status != "failed" || defined || tc.down && strings.Contains(steps.ran(), "write@") {
					t.Fatalf("chosen unavailable network: %+v, %v, steps %s", got, err, steps.ran())
				}
			case tc.changed || tc.down:
				if err != nil || got.Status != "succeeded" || !defined || len(vm.NICs) != 0 || !strings.Contains(got.Error, n.ID) {
					t.Fatalf("inherited unavailable network: %+v, %v, NICs %+v", got, err, vm.NICs)
				}
			default:
				if err != nil || got.Status != "succeeded" || !defined || len(vm.NICs) != 1 || vm.NICs[0].NetworkID != n.ID {
					t.Fatalf("ready network: %+v, %v, NICs %+v", got, err, vm.NICs)
				}
			}
		})
	}
}

func TestCloneMemberChecksMasterBeforeReusingBridge(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	sys := useClusterNetworkSysfs(t)
	fakeBridge(t, sys, "br0")
	fakeBridge(t, sys, "br1")
	useFakeUplinkWire(t, map[string]int{"br1": 0})
	owner := protocol.HostBridge{HostID: master.State.HostID, Bridge: "br0"}
	n := sharedNetwork(master.State.HostID, owner, protocol.HostBridge{HostID: member.State.HostID, Bridge: "br1"})
	writeAppliedClusterNetwork(t, master, n)
	if err := pullNetworks(member); err != nil {
		t.Fatal(err)
	}
	engine := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir))
	writeTestManagedStorage(t, member, "repo-1")
	claim := cloneClaim{Spec: *clusterVMTestSpec(cloneNewVM, member.State.HostID)}
	claim.Spec.NICs = []protocol.VMNIC{{NetworkID: n.ID, Model: "virtio", MAC: cloneSourceMAC}}
	if err := claim.checkBridges(t.Context(), member, engine, "admit", true); err != nil || claim.Bridges[n.ID] != "br1" {
		t.Fatalf("working member bridge: %v, %v", claim.Bridges, err)
	}
	if err := claim.checkBridges(t.Context(), member, engine, "define", true); err == nil {
		t.Fatal("accepted a definition before the master had the claim")
	}
	const op = "clone_member"
	if _, err := cloneSender(member, op, member.State.HostID, true); err != nil {
		t.Fatal(err)
	}
	claim.Confirmed = true
	if err := writeCloneJSON(member, cloneStagingDir(member, op), "claim.json", claim); err != nil {
		t.Fatal(err)
	}
	if err := claim.checkBridges(t.Context(), member, engine, "define", true); err != nil {
		t.Fatal(err)
	}
	edit := protocol.Command{OperationID: "edit-lan", Kind: "network-update", ResourceLifecycle: sharedLANEdit(master, 1, []protocol.HostBridge{owner})}
	remove := protocol.Command{OperationID: strings.Repeat("a", 64), Kind: "network-remove", ResourceLifecycle: sharedLANEdit(master, 1, nil)}
	remove.ResourceLifecycle.Action = "remove"
	check := func(blocked bool) {
		t.Helper()
		for _, cmd := range []protocol.Command{edit, remove} {
			finish, err := BeginClusterResourceRemoval(t.Context(), master, cmd)
			if err == nil {
				finish(false, true)
				if blocked {
					t.Fatalf("%s allowed during clone", cmd.Kind)
				}
			} else if !blocked || !strings.Contains(err.Error(), "clone") {
				t.Fatalf("%s while clone held=%t: %v", cmd.Kind, blocked, err)
			}
		}
	}
	check(true)
	if err := discardClone(t.Context(), member, op, member.State.HostID, nil, false); err != nil {
		t.Fatal(err)
	}
	check(true)
	if err := publishClusterVMInventory(t.Context(), member, false, ""); err != nil {
		t.Fatal(err)
	}
	check(false)
	// The member has not pulled the edit yet and still has a working bridge.
	editSharedNetwork(t, master, n.ID, 1, "", owner)
	if err := claim.checkBridges(t.Context(), member, engine, "admit", true); err == nil {
		t.Fatal("the local registration overrode the master's removal")
	}
}

func TestCloneLeftOutNoteNamesNetworksTheCopyDoesNotJoin(t *testing.T) {
	source := []protocol.VMNIC{{NetworkID: "lan"}, {NetworkID: "overlay"}}
	if note := cloneLeftOutNote(source, nil, source[:1]); !strings.Contains(note, "network overlay") || strings.Contains(note, "lan") {
		t.Fatalf("note = %q", note)
	}
	if note := cloneLeftOutNote(source, nil, source); note != "" {
		t.Fatalf("note = %q, want none when every adapter was kept", note)
	}
	if note := cloneLeftOutNote(source, []string{"lan", ""}, source[:1]); note != "" {
		t.Fatalf("note = %q, want none when the operator chose the networks", note)
	}
}

// A clone's claim holds its new VM's name like a restore's: a restore on another host that wants
// the name is refused, and so is a restore admitted on the clone's own host.
func TestCloneClaimHoldsItsNameAgainstRestores(t *testing.T) {
	hosts := claimTestHosts(t)
	a := hosts["host-a"]
	vm := claimTestVM(cloneNewVM, "web", "52:54:00:aa:bb:01")
	vm.HostID = "host-a"
	for name, v := range map[string]any{"claim.json": cloneClaim{Spec: vm}, "sender.json": "host-a"} {
		if err := writeCloneJSON(a, cloneStagingDir(a, "clone-held"), name, v); err != nil {
			t.Fatal(err)
		}
	}
	reply, err := answerRestoreClaim(context.Background(), a, "host-b", protocol.RestoreClaim{OperationID: "restore-b",
		VMID: "33333333-3333-4333-8333-333333333333", Name: "web"})
	if err != nil || reply.Refusal == "" {
		t.Fatalf("another host's restore of the clone's name was answered %+v, %v", reply, err)
	}
	membership, err := Membership(a)
	if err != nil {
		t.Fatal(err)
	}
	restoreAdmissionMu.Lock()
	refusal := restoreClaimRefusal(a, membership, protocol.VMCreateSpec{ID: "33333333-3333-4333-8333-333333333333", Name: "web"}, false)
	restoreAdmissionMu.Unlock()
	if refusal == nil {
		t.Fatal("a restore on the clone's own host took the clone's name")
	}
}

// A command the Controller dispatches is journaled like any snapshot operation, and the owner's
// exact retry of an admitted clone is the same operation, not a second one.
func TestSnapshotCloneAdmissionJournalsTheDispatchedCommandAndRefusesAChangedRetry(t *testing.T) {
	l := newCloneLab(t)
	cmd := l.command("clone_adm", cloneNewVM)
	cmd.Snapshot.Target = nil
	if !managedCommand(cmd.Kind) || !snapshotCommand(cmd.Kind) || !snapshotTargetCommand(cmd.Kind) || !validSnapshotAdmissionRequest(&cmd) {
		t.Fatal("snapshot-clone is not admitted like the other snapshot operations")
	}
	if err := applyResponse(l.s, protocol.ReportResponse{Commands: []protocol.Command{cmd}}); err != nil {
		t.Fatal(err)
	}
	entry := l.s.State.Journal["clone_adm"]
	if entry.Command == nil || entry.Command.Kind != "snapshot-clone" || entry.Status != "pending" || entry.Order == 0 {
		t.Fatalf("journal entry = %+v", entry)
	}
	changed := *cmd.Snapshot
	clone := *changed.Clone
	clone.NewVMName = "another"
	changed.Clone = &clone
	if sameSnapshotRequest(entry.Command.Snapshot, &changed, cmd.Kind) || !sameSnapshotRequest(entry.Command.Snapshot, cmd.Snapshot, cmd.Kind) {
		t.Fatal("a retry with a different new VM matched the admitted clone")
	}
	bare := cmd
	bare.Snapshot = &protocol.VMSnapshotRequest{SnapshotID: l.target.ID}
	if validSnapshotAdmissionRequest(&bare) {
		t.Fatal("a clone without its new VM was admitted")
	}
	del := cmd
	del.Kind = "snapshot-delete"
	if validSnapshotAdmissionRequest(&del) {
		t.Fatal("a delete carrying a clone request was admitted")
	}
}

type cloneStepCall struct {
	command protocol.Command
	order   uint64
}

func installCloneStepDrive(t *testing.T, reply func(protocol.Command) (protocol.Result, error)) *[]cloneStepCall {
	t.Helper()
	previous := cloneStepDrive
	t.Cleanup(func() { cloneStepDrive = previous })
	var calls []cloneStepCall
	cloneStepDrive = func(_ context.Context, _ *Store, _ *vmhost.ManagedEngine, cmd protocol.Command, order uint64) (protocol.Result, error) {
		calls = append(calls, cloneStepCall{cmd, order})
		result, err := reply(cmd)
		result.OperationID = cmd.OperationID
		return result, err
	}
	return &calls
}

func currentClone(l cloneLab) protocol.Command {
	cmd := l.command("clone_current", cloneNewVM)
	cmd.Snapshot.SnapshotID, cmd.Snapshot.Target = "clone-point", nil
	cmd.Snapshot.Clone.FromCurrent = true
	return cmd
}

func TestCloneFromCurrentTakesATemporaryPointFirstAndNothingIfItFails(t *testing.T) {
	l := newCloneLab(t)
	engine := vmhost.NewManaged(filepath.Join(l.s.dir, vmhost.JournalDir))
	cmd := currentClone(l)
	if !cloneCurrent(cmd) || cloneCurrent(l.command("other", cloneNewVM)) {
		t.Fatal("only a clone flagged from_current takes a point of its own")
	}
	calls := installCloneStepDrive(t, func(protocol.Command) (protocol.Result, error) { return protocol.Result{Status: "succeeded"}, nil })
	if early := prepareCloneFromCurrent(context.Background(), l.s, engine, cmd, 10); early != nil {
		t.Fatalf("a taken point ended the drive: %+v", early)
	}
	got := *calls
	if len(got) != 1 || got[0].command.Kind != "snapshot-create" || got[0].command.OperationID != "clone-point" || got[0].order != 11 {
		t.Fatalf("steps = %+v, want one snapshot-create of the clone's point at the next order", got)
	}
	for status, want := range map[string]string{"failed": "failed", "needs_attention": "needs_attention", "pending": "needs_attention"} {
		installCloneStepDrive(t, func(protocol.Command) (protocol.Result, error) {
			return protocol.Result{Status: status, Error: "x"}, nil
		})
		if early := prepareCloneFromCurrent(context.Background(), l.s, engine, cmd, 10); early == nil || early.Status != want || early.OperationID != cmd.OperationID {
			t.Fatalf("a point that is %s ended the drive with %+v, want %s", status, early, want)
		}
	}
	installCloneStepDrive(t, func(protocol.Command) (protocol.Result, error) { return protocol.Result{}, errors.New("cut") })
	if early := prepareCloneFromCurrent(context.Background(), l.s, engine, cmd, 10); early == nil || early.Status != "needs_attention" {
		t.Fatalf("an unconfirmed point ended the drive with %+v", early)
	}
}

func TestCloneFromCurrentAlreadyRegisteredTakesNoSecondPoint(t *testing.T) {
	l := newCloneLab(t)
	steps := installCloneSteps(t, l.spec)
	steps.written["clone_current"] = protocol.VMCreateSpec{ID: cloneNewVM}
	calls := installCloneStepDrive(t, func(protocol.Command) (protocol.Result, error) { return protocol.Result{Status: "succeeded"}, nil })
	if early := prepareCloneFromCurrent(context.Background(), l.s, vmhost.NewManaged(filepath.Join(l.s.dir, vmhost.JournalDir)), currentClone(l), 10); early != nil || len(*calls) != 0 {
		t.Fatalf("early %+v, steps %+v: a registered clone took another point", early, *calls)
	}
}

// A clone of the VM's current state deletes its temporary point once the copy has been read, and
// only then releases the VM: a point it cannot delete yet keeps the VM held and the clone open.
func TestCloneFromCurrentRemovesItsPointOnceTheCopyIsRead(t *testing.T) {
	for _, tc := range []struct {
		name    string
		deleted protocol.Result
		err     error
		want    string
	}{
		{"removed", protocol.Result{Status: "succeeded"}, nil, "succeeded"},
		{"already gone", protocol.Result{Status: "failed", Error: ErrSnapshotTargetNotFound.Error()}, nil, "succeeded"},
		{"busy", protocol.Result{Status: "needs_attention", Error: "busy"}, nil, "needs_attention"},
		{"unconfirmed", protocol.Result{}, errors.New("cut"), "needs_attention"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newCloneLab(t)
			installCloneSteps(t, l.spec)
			cmd := currentClone(l)
			point := l.target
			point.ID = cmd.Snapshot.SnapshotID
			cmd.Snapshot.Target = &point
			calls := installCloneStepDrive(t, func(protocol.Command) (protocol.Result, error) { return tc.deleted, tc.err })
			got, err := executeSnapshotClone(context.Background(), l.s, vmhost.NewManaged(filepath.Join(l.s.dir, vmhost.JournalDir)), cmd, 10)
			if err != nil || got.Status != tc.want {
				t.Fatalf("clone = %+v, %v, want %s", got, err, tc.want)
			}
			if len(*calls) != 1 || (*calls)[0].command.Kind != "snapshot-delete" || (*calls)[0].command.Snapshot.SnapshotID != "clone-point" ||
				(*calls)[0].command.OperationID != cloneCleanupID(cmd.OperationID) || (*calls)[0].order != 12 {
				t.Fatalf("steps = %+v, want one delete of the clone's point", *calls)
			}
			if released := cloneReleased(l.s, cmd.OperationID); released {
				t.Fatal("the clone released the VM with its point still there")
			}
		})
	}
}

// cloneHosts is a master and two members, each serving the peer channel. The source VM is local
// to member-1, with one adapter, and its point is a real two-layer chain on member-1's storage;
// every host holds the master's records. A clone to member-2 goes over the real peer channel and
// disk-transfer data plane; only the native steps are stubbed.
type cloneHosts struct {
	lab    *transferLab
	source protocol.VMCreateSpec
	target protocol.ClusterVMSnapshot
	steps  *cloneSteps
	// root is member-2's storage the clones go to.
	root  string
	mu    sync.Mutex
	asked []cloneAsk
}

// cloneAsk is a claim a host answered.
type cloneAsk struct {
	host  string
	claim protocol.RestoreClaim
}

func newCloneHosts(t *testing.T) *cloneHosts {
	t.Helper()
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img is not installed")
	}
	stubDiskTransferHost(t)
	diskTransferChunk = 64 << 10
	autostartVirsh(t, cloneSourceVM)
	lab := promotionLab(t, 2)
	// Every host reaches every other one directly.
	for _, s := range lab.hosts {
		for id, origin := range lab.origin {
			setMemberPeerOrigin(t, s, id, origin)
		}
	}
	master, owner, far := lab.host("master-1"), lab.host("member-1"), lab.host("member-2")
	source := labLocalSpec(t, owner, cloneSourceVM)
	source.NICs = []protocol.VMNIC{{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", NetworkID: "net-lan", Model: "virtio", MAC: cloneSourceMAC}}
	writeLabLocalVM(t, owner, source)
	writeTestManagedStorage(t, far, "local-2")
	record := clusterVMRecord{ClusterID: "cluster-1", VMID: source.ID, HostID: owner.State.HostID, State: "stopped", Epoch: 1, Spec: source}
	writeClusterVMRecord(t, master, record)
	pushReplicas(t, master)
	h := &cloneHosts{lab: lab, source: source, target: clonePoint(t, record), steps: installCloneSteps(t, source)}
	h.steps.disks = [][]vmhost.MigrationDiskLayer{pointChain(t, storageRoot(t, owner, "local-1"), source)}
	h.root = storageRoot(t, far, "local-2")
	previous := askRestoreClaim
	t.Cleanup(func() { askRestoreClaim = previous })
	askRestoreClaim = func(ctx context.Context, s *Store, member protocol.ClusterMember, claim protocol.RestoreClaim) (protocol.RestoreClaimReply, error) {
		// A switched-off lab host still accepts connections; a real one refuses them.
		if lab.off[member.HostID] {
			return protocol.RestoreClaimReply{}, restoreClaimUnreachable{errors.New("connection refused")}
		}
		reply, err := previous(ctx, s, member, claim)
		if err == nil {
			h.mu.Lock()
			h.asked = append(h.asked, cloneAsk{member.HostID, claim})
			h.mu.Unlock()
		}
		return reply, err
	}
	return h
}

func storageRoot(t *testing.T, s *Store, id string) string {
	t.Helper()
	storage, _ := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	for _, r := range storage {
		if r.ID == id {
			return r.Path
		}
	}
	t.Fatalf("storage %s is not registered on %s", id, s.State.HostID)
	return ""
}

// pointChain writes the point of the source's disk in its folder on root: an overlay the point
// keeps read-only over the disk's base image, head first.
func pointChain(t *testing.T, root string, source protocol.VMCreateSpec) []vmhost.MigrationDiskLayer {
	t.Helper()
	dir := filepath.Join(root, protocol.NexShareVMsDir, protocol.StorageFolder(source.Name, source.ID))
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	base, head := filepath.Join(dir, "disk-0.qcow2"), filepath.Join(dir, "snapshot-point-vda.qcow2")
	for _, args := range [][]string{
		{"create", "-q", "-f", "qcow2", base, "1M"},
		{"create", "-q", "-f", "qcow2", "-b", base, "-F", "qcow2", head},
	} {
		if out, err := exec.Command("qemu-img", args...).CombinedOutput(); err != nil {
			t.Fatalf("qemu-img %v: %v %s", args, err, out)
		}
	}
	var layers []vmhost.MigrationDiskLayer
	for _, path := range []string{head, base} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		layers = append(layers, vmhost.MigrationDiskLayer{Path: path, Bytes: info.Size()})
	}
	return layers
}

func (h *cloneHosts) command(operationID, newVMID, name, hostID string) protocol.Command {
	return cloneCommand(operationID, h.source, h.target, protocol.SnapshotCloneRequest{NewVMID: newVMID, NewVMName: name, StorageID: "local-2", HostID: hostID})
}

// leftNoCopy fails the test if the clone left its folder, a received copy or a send on any host.
func (h *cloneHosts) leftNoCopy(t *testing.T, operationID string) {
	t.Helper()
	for _, s := range h.lab.hosts {
		if exists(cloneStagingDir(s, operationID)) || exists(diskTransferReceiverDir(s, cloneTransferID(operationID))) {
			t.Errorf("the clone left its copy on %s", s.State.HostID)
		}
		if _, err := diskTransferSendStatus(s, cloneTransferID(operationID)); !errors.Is(err, errDiskTransferUnknown) {
			t.Errorf("the clone left its send on %s: %v", s.State.HostID, err)
		}
	}
	if left := dirEntries(t, filepath.Join(h.root, protocol.NexShareVMsDir)); len(left) != 0 {
		t.Errorf("the clone left %v on member-2's storage", left)
	}
}

// claimHolders lists the hosts that hold the clone's claim accepted from another host.
func (h *cloneHosts) claimHolders(operationID string) []string {
	restoreAdmissionMu.Lock()
	defer restoreAdmissionMu.Unlock()
	var holders []string
	for _, s := range h.lab.hosts {
		if _, ok := restoreClaimsAccepted[s.dir+"\x00"+operationID]; ok {
			holders = append(holders, s.State.HostID)
		}
	}
	slices.Sort(holders)
	return holders
}

// A clone to another host sends the point's chain there, onto the chosen storage, and registers
// it there with the name and MAC address every other host agreed. Nothing but the copy's
// description is staged: the chain is received onto member-2's storage and the clone written from
// it, and both are gone once it is registered. Its exact retry observes the registration.
func TestCloneToAnotherHostRegistersThereWithItsClaimedNameAndMACs(t *testing.T) {
	h := newCloneHosts(t)
	owner, far := h.lab.host("member-1"), h.lab.host("member-2")
	cmd := h.command("clone_far", cloneNewVM, "copy", far.State.HostID)
	var chain []string
	h.steps.beforeWrite = func(src vmhost.RestoreSource) {
		if staged := dirEntries(t, cloneStagingDir(owner, cmd.OperationID)); !reflect.DeepEqual(staged, []string{"released", "seal.json"}) {
			t.Errorf("member-1 staged %v", staged)
		}
		if staged := dirEntries(t, diskTransferStageDir(far, cloneTransferID(cmd.OperationID))); len(staged) != 0 {
			t.Errorf("member-2 staged %v", staged)
		}
		chain = receivedChain(t, src.Images[0])
	}
	got, err := runClone(owner, context.Background(), cmd)
	if err != nil || got.Status != "succeeded" {
		t.Fatalf("clone = %+v, %v", got, err)
	}
	if want := "plan stage spec@member-2 write@member-2 define"; h.steps.ran() != want {
		t.Fatalf("steps = %s, want %s", h.steps.ran(), want)
	}
	vm, _, ok := h.steps.registered(cloneEngineOp(h.lab.host("member-2"), "member-1", cmd.OperationID))
	if !ok || vm.ID != cloneNewVM || vm.Name != "copy" || vm.HostID != far.State.HostID || len(vm.NICs) != 1 {
		t.Fatalf("member-2 registered %+v", vm)
	}
	// Written from the point's whole chain, received onto the storage the clone goes to.
	if len(chain) != 2 || !strings.HasPrefix(chain[0], h.root+"/") || !strings.HasPrefix(chain[1], h.root+"/") {
		t.Fatalf("member-2 wrote the clone from %v, not the chain it received onto its storage", chain)
	}
	mac := strings.ToLower(protocol.NICMAC(vm.ID, 0, vm.NICs[0]))
	if mac == cloneSourceMAC {
		t.Fatal("the copy took the source VM's MAC address")
	}
	agreed := map[string]bool{}
	h.mu.Lock()
	for _, ask := range h.asked {
		if ask.claim.OperationID == cmd.OperationID && !ask.claim.Withdraw && ask.claim.Name == "copy" && reflect.DeepEqual(ask.claim.MACs, []string{mac}) {
			agreed[ask.host] = true
		}
	}
	h.mu.Unlock()
	if !agreed["master-1"] || !agreed["member-1"] {
		t.Fatalf("the name and address were not agreed with every other host: %v", agreed)
	}
	h.leftNoCopy(t, cmd.OperationID)
	h.steps.reset()
	if got, err = runClone(owner, context.Background(), cmd); err != nil || got.Status != "succeeded" || h.steps.ran() != "define" {
		t.Fatalf("retry = %+v, %v, steps %s", got, err, h.steps.ran())
	}
}

// receivedChain is the chain qemu-img reads from head, head first.
func receivedChain(t *testing.T, head string) []string {
	t.Helper()
	out, err := exec.Command("qemu-img", "info", "--backing-chain", "--output=json", head).Output()
	if err != nil {
		t.Errorf("the received head %s cannot be read: %v", head, err)
		return nil
	}
	var images []struct {
		Filename string `json:"filename"`
	}
	if err := json.Unmarshal(out, &images); err != nil {
		t.Fatal(err)
	}
	var chain []string
	for _, image := range images {
		chain = append(chain, image.Filename)
	}
	return chain
}

// The host a clone goes to checks, before anything is copied, that the storage chosen there has
// room for the clone's disks and for the point's chain it receives on the way; the data plane
// charges the chain to that storage too. A storage without that room refuses the clone, and
// nothing is sent.
func TestCloneToAnotherHostChecksRoomForTheCopyOnTheChosenStorage(t *testing.T) {
	h := newCloneHosts(t)
	var chain uint64
	for _, layer := range h.steps.disks[0] {
		chain += uint64(layer.Bytes)
	}
	charged := map[string]uint64{}
	var mu sync.Mutex
	previous := diskTransferReserveSpace
	t.Cleanup(func() { diskTransferReserveSpace = previous })
	diskTransferReserveSpace = func(_ context.Context, _ *Store, storageID string, bytes uint64) error {
		mu.Lock()
		charged[storageID] += bytes
		mu.Unlock()
		return nil
	}
	owner := h.lab.host("member-1")
	if got, err := runClone(owner, context.Background(), h.command("clone_room", cloneNewVM, "copy", "member-2")); err != nil || got.Status != "succeeded" {
		t.Fatalf("clone = %+v, %v", got, err)
	}
	if want := map[string]uint64{"local-2": chain}; !reflect.DeepEqual(h.steps.incoming["member-2"], want) || !reflect.DeepEqual(charged, want) {
		t.Fatalf("checked %v and charged %v, want the chain's %d bytes on local-2", h.steps.incoming["member-2"], charged, chain)
	}

	h.steps.free = 1<<30 + chain - 1
	h.steps.reset()
	cmd := h.command("clone_tight", "33333333-3333-4333-8333-333333333333", "tight", "member-2")
	got, err := runClone(owner, context.Background(), cmd)
	if err != nil || got.Status != "failed" || !strings.Contains(got.Error, "too little free space") {
		t.Fatalf("clone without room = %+v, %v", got, err)
	}
	if h.steps.ran() != "plan stage spec@member-2" {
		t.Fatalf("steps = %s: a clone without room went on", h.steps.ran())
	}
	h.leftNoCopy(t, cmd.OperationID)
}

// With the cluster master switched off, or hung (it accepts connections and never answers), a clone
// of a VM on local storage, on the source's host or to another host, finishes: neither waits on the
// master. A hung master's answer to the claim check is waited for at most clusterPeerClientTimeout.
func TestCloneWithTheMasterUnreachableSucceeds(t *testing.T) {
	for _, hung := range []bool{false, true} {
		t.Run(map[bool]string{false: "switched off", true: "hung"}[hung], func(t *testing.T) {
			h := newCloneHosts(t)
			silent, silentConns := silentMaster(t)
			for _, id := range []string{"member-1", "member-2"} {
				s := h.lab.host(id)
				clusterPeerMu.Lock()
				peer, err := loadClusterPeer(s)
				if err == nil {
					peer.MasterURL = silent
					err = saveClusterPeer(s, peer)
				}
				clusterPeerMu.Unlock()
				if err != nil {
					t.Fatal(err)
				}
				if hung {
					setMemberPeerOrigin(t, s, "master-1", silent)
				}
			}
			if hung {
				setAgentSeam(t, &clusterPeerClientTimeout, time.Second)
			} else {
				h.lab.powerOff("master-1")
			}
			// Bound each claim check against clusterPeerClientTimeout directly and count
			// connections to the silent master so slow disk syncs during the transfer do not
			// trip a whole-clone wall-clock ceiling.
			var masterAsks atomic.Int32
			baseAsk := askRestoreClaim
			t.Cleanup(func() { askRestoreClaim = baseAsk })
			askRestoreClaim = func(ctx context.Context, s *Store, member protocol.ClusterMember, claim protocol.RestoreClaim) (protocol.RestoreClaimReply, error) {
				callStart := time.Now()
				reply, err := baseAsk(ctx, s, member, claim)
				if member.HostID == "master-1" {
					masterAsks.Add(1)
					if hung {
						if took := time.Since(callStart); took > 5*time.Second {
							t.Errorf("claim check to hung master-1 took %v (timeout %v)", took, clusterPeerClientTimeout)
						}
					}
				}
				return reply, err
			}
			owner := h.lab.host("member-1")
			for _, cmd := range []protocol.Command{
				h.command("clone_here", cloneNewVM, "copy here", ""),
				h.command("clone_there", "33333333-3333-4333-8333-333333333333", "copy there", "member-2"),
			} {
				if got, err := runClone(owner, context.Background(), cmd); err != nil || got.Status != "succeeded" {
					t.Fatalf("%s with the master unreachable = %+v, %v", cmd.OperationID, got, err)
				}
				h.leftNoCopy(t, cmd.OperationID)
			}
			if hung {
				if got := masterAsks.Load(); got != 3 {
					t.Fatalf("expected 3 claim checks to hung master-1, got %d", got)
				}
				if got := silentConns.Load(); got > masterAsks.Load() {
					t.Fatalf("something besides the %d claim checks contacted the hung master (%d connections)", masterAsks.Load(), got)
				}
			} else if got := silentConns.Load(); got != 0 {
				t.Fatalf("something contacted MasterURL while master-1 was switched off (%d connections)", got)
			}
			if _, _, ok := h.steps.registered("clone_here"); !ok {
				t.Fatal("the clone on the source's host was not registered there")
			}
			if vm, _, ok := h.steps.registered(cloneEngineOp(h.lab.host("member-2"), "member-1", "clone_there")); !ok || vm.HostID != "member-2" {
				t.Fatalf("the clone to member-2 registered %+v", vm)
			}
		})
	}
}

// A restore as new on another host that already claims the name refuses the clone's claim: the
// clone fails before anything is written, what it copied is removed from both hosts, and every
// host gives up its claim.
func TestCloneNameClashWithARestoreOnAnotherHostIsRefusedAndCleansUp(t *testing.T) {
	h := newCloneHosts(t)
	claimRestore(t, h.lab.host("master-1"), "restore-on-master", claimTestVM("44444444-4444-4444-8444-444444444444", "copy", "52:54:00:aa:bb:02"))
	cmd := h.command("clone_clash", cloneNewVM, "copy", "member-2")
	got, err := runClone(h.lab.host("member-1"), context.Background(), cmd)
	if err != nil || got.Status != "failed" || !strings.Contains(got.Error, "copy") {
		t.Fatalf("clone = %+v, %v", got, err)
	}
	if strings.Contains(h.steps.ran(), "write") {
		t.Fatalf("a refused clone was written: %s", h.steps.ran())
	}
	h.leftNoCopy(t, cmd.OperationID)
	if holders := h.claimHolders(cmd.OperationID); len(holders) != 0 {
		t.Fatalf("%v still hold the failed clone's claim", holders)
	}
}

// A copy cut off on its way to the other host gives the host's snapshot slot back after one watch
// window, still holding the source VM, and the next drive resumes it: the point is not described
// again, and the clone registers once.
func TestCloneToAnotherHostResumesAnInterruptedCopy(t *testing.T) {
	h := newCloneHosts(t)
	previous := shortWatch(t)
	owner := h.lab.host("member-1")
	cmd := h.command("clone_resume", cloneNewVM, "copy", "member-2")
	h.lab.drop("member-2", "!/api/v1/disk-transfer")
	started := time.Now()
	got, err := runClone(owner, context.Background(), cmd)
	if err != nil || got.Status != "needs_attention" || strings.Contains(h.steps.ran(), "write") {
		t.Fatalf("cut-off copy = %+v, %v, steps %s", got, err, h.steps.ran())
	}
	if took := time.Since(started); took > 10*time.Second {
		t.Fatalf("the drive watched the copy for %v", took)
	}
	if cloneReleased(owner, cmd.OperationID) {
		t.Fatal("the clone released the source VM before its copy was read")
	}
	h.lab.drop("member-2", "")
	h.steps.reset()
	cloneWatchWindow = previous
	if got, err = runClone(owner, context.Background(), cmd); err != nil || got.Status != "succeeded" {
		t.Fatalf("resumed = %+v, %v", got, err)
	}
	if want := "write@member-2 define"; h.steps.ran() != want {
		t.Fatalf("resumed steps = %s, want %s", h.steps.ran(), want)
	}
	h.leftNoCopy(t, cmd.OperationID)
}

// A clone whose target host is ejected while its copy is on the way ends there: it fails, and the
// source's host stops the send and removes what it kept, asking nothing of the host that left.
func TestCloneToAnEjectedHostFailsAndCleansUpTheSource(t *testing.T) {
	h := newCloneHosts(t)
	owner := h.lab.host("member-1")
	cmd := h.command("clone_ejected", cloneNewVM, "copy", "member-2")
	h.lab.drop("member-2", "!/api/v1/disk-transfer")
	shortWatch(t)
	got, err := runClone(owner, context.Background(), cmd)
	if err != nil || got.Status != "needs_attention" {
		t.Fatalf("cut-off copy = %+v, %v", got, err)
	}
	if _, err := diskTransferSendStatus(owner, cloneTransferID(cmd.OperationID)); err != nil {
		t.Fatalf("the copy was never sent: %v", err)
	}
	setMemberStatus(t, owner, "member-2", "ejected")
	asked := 0
	previous := cloneOnHost
	t.Cleanup(func() { cloneOnHost = previous })
	cloneOnHost = func(ctx context.Context, s *Store, member protocol.ClusterMember, step cloneStep) (cloneReply, error) {
		asked++
		return previous(ctx, s, member, step)
	}
	got, err = runClone(owner, context.Background(), cmd)
	if err != nil || got.Status != "failed" || !strings.Contains(got.Error, "member-2") {
		t.Fatalf("clone to an ejected host = %+v, %v", got, err)
	}
	if asked != 0 {
		t.Fatalf("the source asked the ejected host %d times", asked)
	}
	if exists(cloneStagingDir(owner, cmd.OperationID)) {
		t.Fatal("the source kept the clone's folder")
	}
	if _, err := diskTransferSendStatus(owner, cloneTransferID(cmd.OperationID)); !errors.Is(err, errDiskTransferUnknown) {
		t.Fatalf("the source kept its send: %v", err)
	}
}

// Only the host that sends a clone may take its steps on the host it goes to: another member can
// neither abort it nor read its registration, and the sender's abort waits for a registration
// that is running.
func TestCloneStepsAreTheSendersOnly(t *testing.T) {
	h := newCloneHosts(t)
	owner, far := h.lab.host("member-1"), h.lab.host("member-2")
	cmd := h.command("clone_owned", cloneNewVM, "copy", "member-2")
	h.lab.drop("member-2", "!/api/v1/disk-transfer")
	shortWatch(t)
	if got, err := runClone(owner, context.Background(), cmd); err != nil || got.Status != "needs_attention" {
		t.Fatalf("cut-off copy = %+v, %v", got, err)
	}
	h.lab.drop("member-2", "")
	membership, err := Membership(h.lab.host("master-1"))
	if err != nil {
		t.Fatal(err)
	}
	target, _ := clusterMemberByID(membership, "member-2")
	for _, name := range []string{"abort", "register"} {
		reply, err := postCloneStep(context.Background(), h.lab.host("master-1"), target, cloneStep{Step: name, OperationID: cmd.OperationID, Request: *cmd.Snapshot.Clone})
		if err == nil || !strings.Contains(err.Error(), "another host") {
			t.Fatalf("master-1's %s of member-1's clone = %+v, %v", name, reply, err)
		}
	}
	if !exists(diskTransferReceiverDir(far, cloneTransferID(cmd.OperationID))) {
		t.Fatal("another host's abort removed the clone's reservation")
	}
	key := cloneRegistrationKey(far, cmd.OperationID)
	cloneRegistrations.Lock()
	cloneRegistrations.m[key] = &cloneRegistration{done: make(chan struct{})}
	cloneRegistrations.Unlock()
	membership, err = Membership(owner)
	if err != nil {
		t.Fatal(err)
	}
	target, _ = clusterMemberByID(membership, "member-2")
	reply, err := postCloneStep(context.Background(), owner, target, cloneStep{Step: "abort", OperationID: cmd.OperationID, Request: *cmd.Snapshot.Clone})
	cloneRegistrations.Lock()
	delete(cloneRegistrations.m, key)
	cloneRegistrations.Unlock()
	if err != nil || reply.Status != "needs_attention" || !exists(diskTransferReceiverDir(far, cloneTransferID(cmd.OperationID))) {
		t.Fatalf("an abort during a registration = %+v, %v", reply, err)
	}
	if reply, err = postCloneStep(context.Background(), owner, target, cloneStep{Step: "abort", OperationID: cmd.OperationID, Request: *cmd.Snapshot.Clone}); err != nil || reply.Status != "ok" {
		t.Fatalf("the sender's abort = %+v, %v", reply, err)
	}
	if exists(diskTransferReceiverDir(far, cloneTransferID(cmd.OperationID))) || exists(cloneStagingDir(far, cmd.OperationID)) {
		t.Fatal("the sender's abort left the clone on member-2")
	}
}

// A registered clone's claim stays with the hosts that accepted it until their records hold the
// new VM: with the master down a host must not hand the clone's name to a VM of its own meanwhile.
func TestRegisteredCloneClaimIsHeldUntilTheRecordsShowItsVM(t *testing.T) {
	h := newCloneHosts(t)
	owner, master := h.lab.host("member-1"), h.lab.host("master-1")
	cmd := h.command("clone_kept", cloneNewVM, "copy", "member-2")
	if got, err := runClone(owner, context.Background(), cmd); err != nil || got.Status != "succeeded" {
		t.Fatalf("clone = %+v, %v", got, err)
	}
	if holders := h.claimHolders(cmd.OperationID); !reflect.DeepEqual(holders, []string{"master-1", "member-1"}) {
		t.Fatalf("the claim is held by %v once the clone is registered", holders)
	}
	h.mu.Lock()
	for _, ask := range h.asked {
		if ask.claim.Withdraw {
			t.Errorf("the registered clone withdrew its claim from %s", ask.host)
		}
	}
	h.mu.Unlock()
	refusal := func(s *Store) error {
		membership, err := Membership(s)
		if err != nil {
			t.Fatal(err)
		}
		restoreAdmissionMu.Lock()
		defer restoreAdmissionMu.Unlock()
		return restoreClaimRefusal(s, membership, protocol.VMCreateSpec{ID: "55555555-5555-4555-8555-555555555555", Name: "copy"}, false)
	}
	if refusal(owner) == nil {
		t.Fatal("member-1 gave the registered clone's name to another VM before its records showed the clone")
	}
	vm, _, _ := h.steps.registered(cloneEngineOp(h.lab.host("member-2"), "member-1", cmd.OperationID))
	writeClusterVMRecord(t, master, clusterVMRecord{ClusterID: "cluster-1", VMID: vm.ID, HostID: "member-2", State: "stopped", Epoch: 1, Spec: vm})
	pushReplicas(t, master)
	for _, s := range []*Store{master, owner} {
		if err := refusal(s); err != nil {
			t.Fatalf("%s still refuses by the claim once its records show the clone: %v", s.State.HostID, err)
		}
	}
	if holders := h.claimHolders(cmd.OperationID); len(holders) != 0 {
		t.Fatalf("%v still hold the claim once their records show the clone", holders)
	}
}

// shortWatch makes each drive watch a copy or a registration only briefly, and returns the window
// it replaced.
func shortWatch(t *testing.T) time.Duration {
	previous := cloneWatchWindow
	t.Cleanup(func() { cloneWatchWindow = previous })
	cloneWatchWindow = 300 * time.Millisecond
	return previous
}

// A point the VM took on another host before it moved here names that host in its definition; the
// clone goes ahead all the same. A step the target refuses outright fails the clone instead of
// asking again, and nothing is left on either host.
func TestCloneOfAPointTakenBeforeAMoveAndARefusedStep(t *testing.T) {
	h := newCloneHosts(t)
	h.steps.source.HostID = "master-1"
	owner := h.lab.host("member-1")
	if got, err := runClone(owner, context.Background(), h.command("clone_moved", cloneNewVM, "copy", "member-2")); err != nil || got.Status != "succeeded" {
		t.Fatalf("clone of a point taken before a move = %+v, %v", got, err)
	}
	previous := cloneOnHost
	t.Cleanup(func() { cloneOnHost = previous })
	cloneOnHost = func(ctx context.Context, s *Store, member protocol.ClusterMember, step cloneStep) (cloneReply, error) {
		if step.Step == "reserve" {
			return cloneReply{}, cloneRefusal{errors.New("invalid clone step")}
		}
		return previous(ctx, s, member, step)
	}
	cmd := h.command("clone_refused", "33333333-3333-4333-8333-333333333333", "refused", "member-2")
	got, err := runClone(owner, context.Background(), cmd)
	if err != nil || got.Status != "failed" || !strings.Contains(got.Error, "refused") {
		t.Fatalf("a refused step = %+v, %v", got, err)
	}
	h.leftNoCopy(t, cmd.OperationID)
}

// The clone's host reports the clone. Reporting its native create separately would
// leave the Controller tracking a task that nothing settles.
func TestCloneRegistrationFromAnotherHostIsNotReportedAsATask(t *testing.T) {
	s := peerStore(t, "member-2", "cluster-1")
	registration := protocol.ManagedOutcome{OperationID: cloneEngineOp(s, "member-1", "clone_far"), Kind: "vm-create", ID: cloneNewVM, Status: "needs_attention",
		Error: "local VM change requires durable cluster recovery confirmation"}
	create := protocol.ManagedOutcome{OperationID: "create-1", Kind: "vm-create", ID: "33333333-3333-4333-8333-333333333333", Status: "succeeded"}
	if got := commandOutcomes(s.State.Journal, []protocol.ManagedOutcome{registration, create}); len(got) != 1 || got[0].OperationID != create.OperationID {
		t.Fatalf("reported outcomes = %+v, want only the create", got)
	}
}

// A registration on the other host that fails after the drive stopped watching it keeps its
// outcome there: the next drive reports the failure and cleans up both hosts, and the source VM
// and its volumes are given back.
func TestCloneRegistrationThatFailsAfterTheWatchIsReported(t *testing.T) {
	h := newCloneHosts(t)
	previousWatch := shortWatch(t)
	previous := cloneRegisterWait
	t.Cleanup(func() { cloneRegisterWait = previous })
	cloneRegisterWait = 100 * time.Millisecond
	released := 0
	releaseCloneSource = func(_ *vmhost.ManagedEngine, _ context.Context, vmID string) {
		if vmID == h.source.ID {
			released++
		}
	}
	inWrite, written := make(chan struct{}), make(chan struct{})
	var closeInWrite, closeWritten sync.Once
	owner, far := h.lab.host("member-1"), h.lab.host("member-2")
	cmd := h.command("clone_late", cloneNewVM, "copy", "member-2")
	t.Cleanup(func() {
		closeWritten.Do(func() { close(written) })
		waitClone(t, far, cmd.OperationID)
	})
	h.steps.beforeWrite = func(vmhost.RestoreSource) {
		closeInWrite.Do(func() { close(inWrite) })
		<-written
	}
	h.steps.writeErr = errors.New("no space left on device")
	for deadline := time.Now().Add(10 * time.Second); ; {
		got, err := runClone(owner, context.Background(), cmd)
		if err != nil || got.Status != "needs_attention" {
			t.Fatalf("a registration still running = %+v, %v", got, err)
		}
		select {
		case <-inWrite:
			goto registering
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("clone never reached registration: last drive = %+v", got)
		}
	}
registering:
	closeWritten.Do(func() { close(written) })
	waitClone(t, far, cmd.OperationID)
	cloneWatchWindow = previousWatch
	got, err := runClone(owner, context.Background(), cmd)
	if err != nil || got.Status != "failed" || !strings.Contains(got.Error, "no space left") {
		t.Fatalf("the next drive = %+v, %v", got, err)
	}
	h.leftNoCopy(t, cmd.OperationID)
	if holders := h.claimHolders(cmd.OperationID); len(holders) != 0 {
		t.Fatalf("%v still hold the failed clone's claim", holders)
	}
	if released != 1 {
		t.Fatalf("the source's volumes were given back %d times, want once, when the copy was read", released)
	}
}

// The source's host sends only what its own description of the copy names: a target that answers
// with another file to read gets the point's chain all the same.
func TestCloneSendsOnlyWhatTheSourceDescribed(t *testing.T) {
	h := newCloneHosts(t)
	owner := h.lab.host("member-1")
	secret := filepath.Join(owner.dir, "secret")
	if err := os.WriteFile(secret, []byte("not for the target"), 0600); err != nil {
		t.Fatal(err)
	}
	previous := cloneOnHost
	t.Cleanup(func() { cloneOnHost = previous })
	cloneOnHost = func(ctx context.Context, s *Store, member protocol.ClusterMember, step cloneStep) (cloneReply, error) {
		reply, err := previous(ctx, s, member, step)
		for i := range reply.Files {
			reply.Files[i].Source, reply.Files[i].Size = secret, 18
		}
		return reply, err
	}
	cmd := h.command("clone_sources", cloneNewVM, "copy", "member-2")
	var sent []string
	h.steps.beforeWrite = func(vmhost.RestoreSource) {
		var record diskTransferSendRecord
		if _, err := readDiskTransferJSON(diskTransferSendPath(owner, cloneTransferID(cmd.OperationID)), &record); err != nil {
			t.Error(err)
		}
		for _, f := range record.Job.Files {
			sent = append(sent, f.Source)
		}
	}
	if got, err := runClone(owner, context.Background(), cmd); err != nil || got.Status != "succeeded" {
		t.Fatalf("clone = %+v, %v", got, err)
	}
	want := []string{h.steps.disks[0][0].Path, h.steps.disks[0][1].Path}
	if !reflect.DeepEqual(sent, want) {
		t.Fatalf("sent %v, want only the point's chain %v", sent, want)
	}
}

// The host a clone goes to claims the new VM before any of the copy arrives, so every host holds
// its name meanwhile. Once the source's host has left the cluster, the claim holds nothing there,
// and the next inventory pass removes what the clone left.
func TestCloneLeftByAHostThatLeftIsSweptFromTheTarget(t *testing.T) {
	h := newCloneHosts(t)
	owner, far, master := h.lab.host("member-1"), h.lab.host("member-2"), h.lab.host("master-1")
	cmd := h.command("clone_orphan", cloneNewVM, "copy", "member-2")
	h.lab.drop("member-2", "!/api/v1/disk-transfer")
	shortWatch(t)
	if got, err := runClone(owner, context.Background(), cmd); err != nil || got.Status != "needs_attention" {
		t.Fatalf("cut-off copy = %+v, %v", got, err)
	}
	h.lab.drop("member-2", "")
	if holders := h.claimHolders(cmd.OperationID); !reflect.DeepEqual(holders, []string{"master-1", "member-1"}) {
		t.Fatalf("the claim is held by %v while the copy is on its way", holders)
	}
	refusal := func() error {
		membership, err := Membership(far)
		if err != nil {
			t.Fatal(err)
		}
		restoreAdmissionMu.Lock()
		defer restoreAdmissionMu.Unlock()
		return restoreClaimRefusal(far, membership, protocol.VMCreateSpec{ID: "55555555-5555-4555-8555-555555555555", Name: "copy"}, false)
	}
	if refusal() == nil {
		t.Fatal("member-2 gave the name of a clone on its way to another VM")
	}
	for _, s := range []*Store{master, far} {
		setMemberStatus(t, s, "member-1", "ejected")
	}
	if err := refusal(); err != nil {
		t.Fatalf("a clone from a host that left still holds its name: %v", err)
	}
	sweepClones(context.Background(), far)
	if exists(cloneStagingDir(far, cmd.OperationID)) || exists(diskTransferReceiverDir(far, cloneTransferID(cmd.OperationID))) {
		t.Fatal("the sweep left the clone on member-2")
	}
	if left := dirEntries(t, filepath.Join(h.root, protocol.NexShareVMsDir)); len(left) != 0 {
		t.Fatalf("the sweep left %v on member-2's storage", left)
	}
}

// Another host holds an accepted claim only in memory. One that restarts while the copy is on its
// way forgets it, and a VM created there meanwhile may take the name; the registration agrees the
// claim again before it writes anything, so the clone fails cleanly instead of making a duplicate.
func TestCloneClaimIsAgreedAgainBeforeTheWrite(t *testing.T) {
	h := newCloneHosts(t)
	owner, master := h.lab.host("member-1"), h.lab.host("master-1")
	cmd := h.command("clone_forgotten", cloneNewVM, "copy", "member-2")
	reports, far := make(chan struct{}, 1), h.lab.host("member-2")
	clusterVMInventoryKicks.Store(far.dir, reports)
	t.Cleanup(func() { clusterVMInventoryKicks.CompareAndDelete(far.dir, reports) })
	reported := func(when string) {
		t.Helper()
		select {
		case <-reports:
		default:
			t.Fatalf("member-2 does not report its clones to the master %s", when)
		}
	}
	previous := cloneOnHost
	t.Cleanup(func() { cloneOnHost = previous })
	cloneOnHost = func(ctx context.Context, s *Store, member protocol.ClusterMember, step cloneStep) (cloneReply, error) {
		if step.Step == "register" && step.Seal != nil {
			return cloneReply{}, errors.New("connection reset")
		}
		return previous(ctx, s, member, step)
	}
	if got, err := runClone(owner, context.Background(), cmd); err != nil || got.Status != "needs_attention" || !cloneReleased(owner, cmd.OperationID) {
		t.Fatalf("a copy sent but not registered = %+v, %v", got, err)
	}
	reported("once it claims one")
	// The master restarts, and a VM created there takes the name.
	restoreAdmissionMu.Lock()
	for key := range restoreClaimsAccepted {
		if strings.HasPrefix(key, master.dir+"\x00") {
			delete(restoreClaimsAccepted, key)
		}
	}
	restoreAdmissionMu.Unlock()
	taken := claimTestVM("44444444-4444-4444-8444-444444444444", "copy", "52:54:00:aa:bb:02")
	taken.HostID = "master-1"
	writeClusterVMRecord(t, master, clusterVMRecord{ClusterID: "cluster-1", VMID: taken.ID, HostID: "master-1", State: "stopped", Epoch: 1, Spec: taken})
	cloneOnHost = previous
	h.steps.reset()
	got, err := runClone(owner, context.Background(), cmd)
	if err != nil || got.Status != "failed" || !strings.Contains(got.Error, "copy") {
		t.Fatalf("registration after the name was taken = %+v, %v", got, err)
	}
	reported("once one failed")
	if strings.Contains(h.steps.ran(), "write") {
		t.Fatalf("the clone was written with its name taken: %s", h.steps.ran())
	}
	h.leftNoCopy(t, cmd.OperationID)
}

// damage leaves a file no JSON reader accepts, as a failed write of the disk does.
func damage(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
}

// cloneFiles writes a file into the folder the clone of op, sent by from, has on s's storage root,
// and one into the same VM's folder without the clone's name, which is not the clone's.
func cloneFiles(t *testing.T, s *Store, from, op, root, storage, name string) (own, other string) {
	t.Helper()
	spec := cloneOutputsSpec(s, protocol.SnapshotCloneRequest{NewVMID: cloneNewVM, NewVMName: name, StorageID: storage})
	out, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).RestorePlan(cloneEngineOp(s, from, op), spec)
	if err != nil {
		t.Fatal(err)
	}
	own, other = out.Disks[0], filepath.Join(root, protocol.NexShareVMsDir, protocol.StorageFolder(name, cloneNewVM), "disk-0.qcow2")
	for _, path := range []string{own, other} {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("disk"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return own, other
}

// An unresolved clone claim blocks all deletions in Files, even if the claim is damaged.
func TestCloneWithADamagedClaimFailsAndRemovesOnlyItsOwnFiles(t *testing.T) {
	for _, remote := range []bool{false, true} {
		h := newCloneHosts(t)
		owner, target := h.lab.host("member-1"), h.lab.host("member-1")
		root, storage, hostID := storageRoot(t, owner, "local-1"), "local-1", ""
		if remote {
			target, root, storage, hostID = h.lab.host("member-2"), h.root, "local-2", "member-2"
		}
		cmd := cloneCommand("clone_damaged", h.source, h.target, protocol.SnapshotCloneRequest{NewVMID: cloneNewVM, NewVMName: "copy", StorageID: storage, HostID: hostID})
		own, other := cloneFiles(t, target, "member-1", cmd.OperationID, root, storage, "copy")
		// Damaged between two drives: the first is cut off as the copy is placed.
		placeRestoredVM = func(context.Context, *Store, protocol.VMCreateSpec, string) error {
			return errors.New("libvirt did not answer")
		}
		if got, err := runClone(owner, context.Background(), cmd); err != nil || got.Status != "needs_attention" {
			t.Fatalf("remote %v: cut-off clone = %+v, %v", remote, got, err)
		}
		placeRestoredVM = func(context.Context, *Store, protocol.VMCreateSpec, string) error { return nil }
		damage(t, filepath.Join(cloneStagingDir(target, cmd.OperationID), "claim.json"))
		if _, err := readCloneClaims(target); err == nil {
			t.Fatal("the damaged claim reads")
		}
		got, err := runClone(owner, context.Background(), cmd)
		if err != nil || got.Status != "failed" || !strings.Contains(got.Error, "clone the VM again") {
			t.Fatalf("remote %v: clone with a damaged claim = %+v, %v", remote, got, err)
		}
		if claims, err := readCloneClaims(target); err != nil || len(claims) != 0 || exists(cloneStagingDir(target, cmd.OperationID)) {
			t.Fatalf("remote %v: claims left = %v, %v", remote, claims, err)
		}
		if exists(filepath.Dir(own)) || !exists(other) {
			t.Fatalf("remote %v: the clone's files stay = %v, the other files stay = %v", remote, exists(own), exists(other))
		}
		if holders := h.claimHolders(cmd.OperationID); len(holders) != 0 {
			t.Fatalf("remote %v: %v still hold the failed clone's claim", remote, holders)
		}
	}
}

// A record this host cannot read for the moment, as with too many files open, is not a damaged one:
// the clone waits and keeps its copy.
func TestCloneWaitsWhileItsRecordsCannotBeRead(t *testing.T) {
	h := newCloneHosts(t)
	owner := h.lab.host("member-1")
	cmd := cloneCommand("clone_waits", h.source, h.target, protocol.SnapshotCloneRequest{NewVMID: cloneNewVM, NewVMName: "copy", StorageID: "local-1"})
	own, _ := cloneFiles(t, owner, "member-1", cmd.OperationID, storageRoot(t, owner, "local-1"), "local-1", "copy")
	placeRestoredVM = func(context.Context, *Store, protocol.VMCreateSpec, string) error {
		return errors.New("libvirt did not answer")
	}
	if got, err := runClone(owner, context.Background(), cmd); err != nil || got.Status != "needs_attention" {
		t.Fatalf("cut-off clone = %+v, %v", got, err)
	}
	placeRestoredVM = func(context.Context, *Store, protocol.VMCreateSpec, string) error { return nil }
	dir := cloneStagingDir(owner, cmd.OperationID)
	// A folder in a record's place fails to read as a disk error does.
	for _, name := range []string{"claim.json", "failed.json"} {
		record, kept := filepath.Join(dir, name), filepath.Join(dir, name+".kept")
		if err := os.Rename(record, kept); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if err := os.Mkdir(record, 0700); err != nil {
			t.Fatal(err)
		}
		got, err := runClone(owner, context.Background(), cmd)
		if err != nil || got.Status != "needs_attention" || !strings.Contains(got.Error, "Core tries again") || !exists(own) {
			t.Fatalf("clone while %s cannot be read = %+v, %v; its copy stays = %v", name, got, err, exists(own))
		}
		if name == "claim.json" {
			if err := discardClone(context.Background(), owner, cmd.OperationID, "member-1", nil, true); err == nil || !exists(dir) {
				t.Fatalf("the sweep gave up the copy's files: %v", err)
			}
		}
		if err := os.Remove(record); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(kept, record); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	if got, err := runClone(owner, context.Background(), cmd); err != nil || got.Status != "succeeded" {
		t.Fatalf("clone once its records read = %+v, %v", got, err)
	}
}

// Nothing re-drives a clone here once its sender left the cluster or its own record is damaged, so
// the sweep clears it. It removes the copy's files only while something names them.
func TestSweepClearsClonesWithDamagedRecords(t *testing.T) {
	for _, tc := range []struct {
		name    string
		sender  string // the clone's sender, and whether it left the cluster
		left    bool
		damaged []string
		removed bool
	}{
		{"sender of a member's clone", "member-1", false, []string{"sender.json"}, true},
		{"sender of this host's clone", "member-2", false, []string{"sender.json"}, true},
		{"claim after its sender left", "member-1", true, []string{"claim.json"}, false},
		{"both", "member-1", false, []string{"sender.json", "claim.json"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newCloneHosts(t)
			far, op := h.lab.host("member-2"), "clone_swept"
			dir := cloneStagingDir(far, op)
			own, other := cloneFiles(t, far, tc.sender, op, h.root, "local-2", "copy")
			spec := h.source
			spec.ID, spec.Name, spec.HostID = cloneNewVM, "copy", "member-2"
			spec.Disks = []protocol.VMDisk{{StorageID: "local-2", Name: "disk", SizeGiB: 1, Bus: "virtio", BootOrder: 1}}
			if err := errors.Join(writeCloneJSON(far, dir, "sender.json", tc.sender), writeCloneJSON(far, dir, "claim.json", cloneClaim{Spec: spec})); err != nil {
				t.Fatal(err)
			}
			if tc.left {
				setMemberStatus(t, far, tc.sender, "ejected")
			} else if sweepClones(context.Background(), far); !exists(own) || !exists(dir) {
				t.Fatal("the sweep removed a clone its sender still finishes")
			}
			for _, name := range tc.damaged {
				damage(t, filepath.Join(dir, name))
			}
			// A step of the clone that runs is left to end first.
			key := cloneRegistrationKey(far, op)
			cloneRegistrations.Lock()
			cloneRegistrations.m[key] = &cloneRegistration{done: make(chan struct{})}
			cloneRegistrations.Unlock()
			sweepClones(context.Background(), far)
			cloneRegistrations.Lock()
			delete(cloneRegistrations.m, key)
			cloneRegistrations.Unlock()
			if !exists(own) || !exists(dir) {
				t.Fatal("the sweep removed a clone during its step")
			}
			sweepClones(context.Background(), far)
			if claims, err := readCloneClaims(far); err != nil || len(claims) != 0 || exists(dir) {
				t.Fatalf("claims after the sweep = %v, %v", claims, err)
			}
			if exists(filepath.Dir(own)) == tc.removed || !exists(other) {
				t.Fatalf("the clone's files stay = %v, the other files stay = %v", exists(own), exists(other))
			}
		})
	}
}
