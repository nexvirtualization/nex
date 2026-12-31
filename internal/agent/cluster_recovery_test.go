// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// recoveryNative adds to the import lab's fake host the one thing a recovery's start asks of
// libvirt: whether the guest runs.
type recoveryNative struct {
	*manifestImportHost
	lab *recoveryWorkflowLab
}

func (n recoveryNative) observe(_ context.Context, _ *Store, vmID string) (string, error) {
	n.lab.mu.Lock()
	defer n.lab.mu.Unlock()
	if n.lab.running[vmID] {
		return "running", nil
	}
	return "shut off", nil
}

// recoveryWorkflowLab is a master whose storage carries the recovery record of a lost cluster,
// with the ownership probes and the guest start stubbed.
type recoveryWorkflowLab struct {
	*manifestLab
	mu         sync.Mutex
	running    map[string]bool
	starts     []string
	startErr   error
	answers    map[string]bool
	unresolved map[string]bool
	locked     map[string]bool
}

func newRecoveryWorkflowLab(t *testing.T) *recoveryWorkflowLab {
	t.Helper()
	l := &recoveryWorkflowLab{manifestLab: newManifestLab(t), running: map[string]bool{}, answers: map[string]bool{}, unresolved: map[string]bool{}, locked: map[string]bool{}}
	previousNative := clusterVMMigrateNative
	clusterVMMigrateNative = recoveryNative{manifestImportHost: l.host, lab: l}
	previousAnswers, previousLocked, previousStart := clusterRecoveryHostAnswers, clusterRecoveryImageLocked, clusterRecoveryStartGuest
	clusterRecoveryHostAnswers = func(_ context.Context, host string) (bool, error) {
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.unresolved[host] {
			return false, errors.New("the name does not resolve here")
		}
		return l.answers[host], nil
	}
	clusterRecoveryImageLocked = func(_ context.Context, image string) (bool, error) {
		l.mu.Lock()
		defer l.mu.Unlock()
		return l.locked[image], nil
	}
	clusterRecoveryStartGuest = func(_ context.Context, s *Store, _, vmID string) error {
		l.mu.Lock()
		l.starts = append(l.starts, vmID)
		err := l.startErr
		l.mu.Unlock()
		if err != nil {
			return err
		}
		l.mu.Lock()
		l.running[vmID] = true
		l.mu.Unlock()
		return changeClusterStorageImport(s, vmID, func(record clusterVMRecord, exists bool) (*clusterVMRecord, error) {
			if !exists {
				return nil, nil
			}
			record.State = "running"
			return &record, nil
		})
	}
	t.Cleanup(func() {
		clusterVMMigrateNative = previousNative
		clusterRecoveryHostAnswers, clusterRecoveryImageLocked, clusterRecoveryStartGuest = previousAnswers, previousLocked, previousStart
	})
	return l
}

func recoveryManifestVM(id, former string) vmhost.SharedLVMManifestVM {
	vm := formerClusterVM(id, "net-old-lan")
	vm.LastHostHostname = former
	return vm
}

// stage puts the lost cluster's record on the storage, with every VM's volumes in place.
func (l *recoveryWorkflowLab) stage(vms ...vmhost.SharedLVMManifestVM) {
	l.t.Helper()
	l.volumes.put(l.t, vmhost.SharedLVMManifest{Format: vmhost.SharedLVMManifestFormatCompact, ClusterID: "old-cluster", Repository: l.repository(),
		WrittenAt: time.Date(2026, 10, 20, 8, 0, 0, 0, time.UTC),
		Networks:  []vmhost.SharedLVMManifestNetwork{{ID: "net-old-lan", Name: "LAN", Kind: "bridge", Source: "br0"}, {ID: "net-old-dmz", Name: "DMZ", Kind: "vlan", Source: "nex1v20", Uplink: "nex1", VLAN: 20}},
		VMs:       vms})
	for _, vm := range vms {
		l.lvs.add(vm.Layout.Disks...)
	}
}

func recoveryPlan(start bool, ids ...string) protocol.RecoveryPlan {
	plan := protocol.RecoveryPlan{Start: start}
	for _, id := range ids {
		plan.VMs = append(plan.VMs, protocol.RecoveryVMChoice{VMID: id})
	}
	return plan
}

func recoveryRequest(plan protocol.RecoveryPlan, hosts ...string) protocol.RecoveryExecuteRequest {
	return protocol.RecoveryExecuteRequest{RecoveryPlan: plan, HostsPoweredOff: len(hosts) != 0, PoweredOffHosts: hosts}
}

func (l *recoveryWorkflowLab) recover(id string, request protocol.RecoveryExecuteRequest) protocol.Result {
	l.t.Helper()
	return ExecuteClusterRecovery(context.Background(), l.s, protocol.Command{OperationID: "op-" + id, Kind: "cluster-recover", Cluster: &protocol.ClusterCommand{
		RequestID: id, Action: protocol.ClusterCommandRecover, Membership: protocol.ClusterMembership{MasterHostID: "master-1"}, Recovery: &request}})
}

func (l *recoveryWorkflowLab) cancel(id string) protocol.Result {
	l.t.Helper()
	return ExecuteClusterRecovery(context.Background(), l.s, protocol.Command{OperationID: "cancel-" + id, Kind: "cluster-recover", Cluster: &protocol.ClusterCommand{
		RequestID: "cancel-" + id, Action: protocol.ClusterCommandRecoverCancel, Membership: protocol.ClusterMembership{MasterHostID: "master-1"}, RecoveryID: id}})
}

func (l *recoveryWorkflowLab) job() *protocol.RecoveryJob {
	l.t.Helper()
	job, err := LoadClusterRecovery(l.s)
	if err != nil || job == nil {
		l.t.Fatalf("recovery record = %+v, %v", job, err)
	}
	return job
}

func (l *recoveryWorkflowLab) stages() map[string]string {
	stages := map[string]string{}
	for _, vm := range l.job().VMs {
		stages[vm.VMID] = vm.Stage
	}
	return stages
}

func (l *recoveryWorkflowLab) advance() {
	l.t.Helper()
	advanceClusterRecovery(context.Background(), l.s)
}

func (l *recoveryWorkflowLab) preflight(plan protocol.RecoveryPlan) protocol.RecoveryPreflight {
	l.t.Helper()
	_, preflight, err := clusterRecoveryPreflight(context.Background(), l.s, plan)
	if err != nil {
		l.t.Fatal(err)
	}
	return preflight
}

func preflightVM(t *testing.T, p protocol.RecoveryPreflight, id string) protocol.RecoveryPreflightVM {
	t.Helper()
	for _, vm := range p.VMs {
		if vm.VMID == id {
			return vm
		}
	}
	t.Fatalf("preflight names no VM %s: %+v", id, p)
	return protocol.RecoveryPreflightVM{}
}

func failedCheck(vm protocol.RecoveryPreflightVM, name string) string {
	for _, check := range vm.Checks {
		if check.Name == name && check.Status == "failed" {
			return check.Detail
		}
	}
	return ""
}

// Discovery reads the lost cluster's record: the repository's verdict with when and by which
// cluster it was written, and each VM with its former host, Core's status and, for one that
// cannot be recovered yet, the specific cause and what to do.
func TestRecoveryDiscoverReportsRecordsAndVMs(t *testing.T) {
	l := newRecoveryWorkflowLab(t)
	ready := recoveryManifestVM(manifestVMA, "delta")
	waiting := recoveryManifestVM(manifestVMB, "delta")
	waiting.Repositories = append(waiting.Repositories, vmhost.SharedLVMManifestRepository{ID: "repo-archive", Name: "Archive", Generation: 1,
		VolumeGroup: "nex_fedcba9876543210fedcba9876543210", VolumeGroupUUID: "Zz9abc-1234"})
	l.stage(ready, waiting)

	discovery, err := clusterRecoveryDiscover(context.Background(), l.s, protocol.RecoveryPlan{})
	if err != nil {
		t.Fatal(err)
	}
	if len(discovery.Repositories) != 1 {
		t.Fatalf("repositories = %+v", discovery.Repositories)
	}
	repo := discovery.Repositories[0]
	if repo.OwnRecord || repo.RecordedVMs != 2 {
		t.Fatalf("a record another cluster wrote = %+v", repo)
	}
	if repo.ID != "repo-lvm" || repo.Record != protocol.RecoveryRecordOK || repo.SourceClusterID != "old-cluster" || repo.VMs != 2 ||
		repo.WrittenAt == nil || !repo.WrittenAt.Equal(time.Date(2026, 10, 20, 8, 0, 0, 0, time.UTC)) {
		t.Fatalf("repository = %+v", repo)
	}
	byID := map[string]protocol.RecoveryVM{}
	for _, vm := range discovery.VMs {
		byID[vm.VMID] = vm
	}
	a, b := byID[manifestVMA], byID[manifestVMB]
	if a.Status != protocol.RecoveryVMReady || a.FormerHost != "delta" || a.SourceClusterID != "old-cluster" || len(a.Blockers) != 0 ||
		len(a.Networks) != 1 || a.Networks[0].Name != "LAN" || a.Networks[0].MappedTo != "net-lan" {
		t.Fatalf("recoverable VM = %+v", a)
	}
	if b.Status != protocol.RecoveryVMBlocked || len(b.Blockers) != 1 || !strings.Contains(b.Blockers[0], "Archive") || !strings.Contains(b.Blockers[0], "not registered") ||
		!strings.Contains(b.NextAction, "Import existing data") {
		t.Fatalf("blocked VM = %+v", b)
	}
	if _, err := clusterRecoveryDiscover(context.Background(), l.s, protocol.RecoveryPlan{StorageIDs: []string{"repo-unknown"}}); err == nil || !strings.Contains(err.Error(), "repo-unknown") {
		t.Fatalf("an unregistered repository was discovered: %v", err)
	}
}

// A record Core cannot use is named by its verdict and Core's own words, never read as empty.
func TestRecoveryDiscoverClassifiesRecords(t *testing.T) {
	for _, tc := range []struct {
		name   string
		setup  func(*recoveryWorkflowLab)
		record string
		detail string
	}{
		{"missing", func(*recoveryWorkflowLab) {}, protocol.RecoveryRecordMissing, "holds no recovery record"},
		{"corrupt", func(*recoveryWorkflowLab) {
			readClusterStorageManifest = func(context.Context, string) (*vmhost.SharedLVMManifest, error) {
				return nil, fmt.Errorf("%w: the checksum does not match", vmhost.ErrSharedLVMManifestInvalid)
			}
		}, protocol.RecoveryRecordCorrupt, "damaged"},
		{"incompatible", func(*recoveryWorkflowLab) {
			readClusterStorageManifest = func(context.Context, string) (*vmhost.SharedLVMManifest, error) {
				return nil, fmt.Errorf("%w: %w: vg", vmhost.ErrSharedLVMManifestInvalid, vmhost.ErrFileRecoveryIncompatible)
			}
		}, protocol.RecoveryRecordIncompatible, "newer Nex Core"},
		{"unreadable", func(*recoveryWorkflowLab) {
			readClusterStorageManifest = func(context.Context, string) (*vmhost.SharedLVMManifest, error) {
				return nil, errors.New("the LUN did not answer")
			}
		}, protocol.RecoveryRecordUnreachable, "could not read"},
		{"no access", func(l *recoveryWorkflowLab) {
			repo := l.repo
			repo.Access = protocol.StorageAccess{Status: "unhealthy"}
			writeAppliedClusterStorage(l.t, l.s, repo)
		}, protocol.RecoveryRecordUnreachable, "no healthy access"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newRecoveryWorkflowLab(t)
			previous := readClusterStorageManifest
			t.Cleanup(func() { readClusterStorageManifest = previous })
			tc.setup(l)
			discovery, err := clusterRecoveryDiscover(context.Background(), l.s, protocol.RecoveryPlan{})
			if err != nil {
				t.Fatal(err)
			}
			repo := discovery.Repositories[0]
			if repo.Record != tc.record || !strings.Contains(repo.Detail, tc.detail) || len(discovery.VMs) != 0 {
				t.Fatalf("repository = %+v, VMs = %+v", repo, discovery.VMs)
			}
		})
	}
}

// A record whose VM has a newer entry on another repository is behind: Core says so and uses the
// newest entry.
func TestRecoveryDiscoverMarksARecordThatIsBehind(t *testing.T) {
	entry := func(sequence uint64) vmhost.SharedLVMManifestVM {
		vm := recoveryManifestVM(manifestVMA, "delta")
		vm.Sequence = sequence
		return vm
	}
	v := &clusterRecoveryView{
		selected: []protocol.StorageRegistration{{ID: "repo-a"}, {ID: "repo-b"}},
		verdicts: map[string]clusterRecoveryVerdict{"repo-a": {record: protocol.RecoveryRecordOK}, "repo-b": {record: protocol.RecoveryRecordOK}},
		run: &clusterStorageImport{copies: map[string]*vmhost.SharedLVMManifest{
			"repo-a": {VMs: []vmhost.SharedLVMManifestVM{entry(1)}}, "repo-b": {VMs: []vmhost.SharedLVMManifestVM{entry(3)}},
		}},
	}
	v.markStale()
	if got := v.verdicts["repo-a"]; got.record != protocol.RecoveryRecordStale || !strings.Contains(got.detail, "newer record of 1") {
		t.Fatalf("the repository that is behind = %+v", got)
	}
	if got := v.verdicts["repo-b"]; got.record != protocol.RecoveryRecordOK {
		t.Fatalf("the repository that is current = %+v", got)
	}
	if !v.readable("repo-a") {
		t.Fatal("a stale record cannot name VMs")
	}
}

// The preflight picks each VM's host, names the former hosts to confirm and fails, with Core's
// words, whatever would stop the VM: files missing from the storage, a network to choose, a
// decision only the operator can make, a former host that still answers.
func TestRecoveryPreflightChecksEachVM(t *testing.T) {
	l := newRecoveryWorkflowLab(t)
	good := recoveryManifestVM(manifestVMA, "delta")
	unmapped := formerClusterVM(manifestVMB, "net-old-dmz")
	unmapped.LastHostHostname = "echo"
	incomplete := recoveryManifestVM(manifestVMC, "delta")
	l.stage(good, unmapped, incomplete)
	l.lvs.mu.Lock()
	l.lvs.byVG["nex_0123456789abcdef0123456789abcdef"] = slices.DeleteFunc(l.lvs.byVG["nex_0123456789abcdef0123456789abcdef"], func(path string) bool { return strings.Contains(path, manifestVMC) })
	l.lvs.mu.Unlock()

	plan := recoveryPlan(false, manifestVMA, manifestVMB, manifestVMC)
	p := l.preflight(plan)
	if p.Ready || !p.ConfirmationRequired || !slices.Equal(p.PoweredOffHosts, []string{"delta", "echo"}) {
		t.Fatalf("preflight = %+v", p)
	}
	a := preflightVM(t, p, manifestVMA)
	if !a.Ready || a.HostID != "master-1" || len(a.HostChoices) != 1 || a.HostChoices[0].ID != "master-1" || len(a.Blockers) != 0 {
		t.Fatalf("recoverable VM = %+v", a)
	}
	b := preflightVM(t, p, manifestVMB)
	if b.Ready || !strings.Contains(failedCheck(b, "Network DMZ"), "Choose which network") || len(b.Networks) != 1 || b.Networks[0].MappedTo != "" ||
		len(b.Networks[0].Choices) != 1 || b.Networks[0].Choices[0].ID != "net-lan" || b.HostID != "" {
		t.Fatalf("VM with a network to choose = %+v", b)
	}
	c := preflightVM(t, p, manifestVMC)
	if c.Ready || !strings.Contains(failedCheck(c, "Disks and firmware"), "missing") {
		t.Fatalf("VM with missing disks = %+v", c)
	}

	// The operator's choice of network makes the VM ready, with the host Core chose.
	plan.NetworkMap = map[string]string{"net-old-dmz": "net-lan"}
	if b = preflightVM(t, l.preflight(plan), manifestVMB); !b.Ready || b.HostID != "master-1" || b.Networks[0].MappedTo != "net-lan" {
		t.Fatalf("VM after the network choice = %+v", b)
	}

	// Volumes the record does not name are a decision, which the operator makes per VM.
	l.lvs.add("/dev/nex_0123456789abcdef0123456789abcdef/nex-" + manifestVMA + "-leftover")
	single := recoveryPlan(false, manifestVMA)
	if a = preflightVM(t, l.preflight(single), manifestVMA); a.Ready || !strings.Contains(failedCheck(a, "Unrecorded volumes"), "leftover") {
		t.Fatalf("VM with unrecorded volumes = %+v", a)
	}
	single.AllowUnrecordedVolumes = []string{manifestVMA}
	if a = preflightVM(t, l.preflight(single), manifestVMA); !a.Ready {
		t.Fatalf("VM whose unrecorded volumes the operator accepted = %+v", a)
	}

	// A former host that still answers on the cluster port is not powered off.
	l.answers["delta"] = true
	if a = preflightVM(t, l.preflight(single), manifestVMA); a.Ready || !strings.Contains(failedCheck(a, "Original host"), "still answers") {
		t.Fatalf("VM whose former host answers = %+v", a)
	}
}

// What Core can check about a VM's former owner: a name it cannot tell from a host of this
// cluster, a host that answers, and a disk file a running guest still holds open.
func TestRecoveryOwnershipChecks(t *testing.T) {
	l := newRecoveryWorkflowLab(t)
	v := &clusterRecoveryView{answers: map[string]bool{}, run: &clusterStorageImport{membership: protocol.ClusterMembership{Members: []protocol.ClusterMember{{HostID: "master-1", Hostname: "Alpha"}}}}}
	vm := recoveryManifestVM(manifestVMA, "alpha")
	vm.Layout.Disks = []string{"/var/lib/nex/storage/repo-nfs/nex/vms/" + manifestVMA + "/disk.qcow2", vm.Layout.Disks[0]}
	failed := func() []string {
		var failed []string
		for _, check := range append(v.ownershipChecks(context.Background(), vm), clusterRecoveryDiskLocks(context.Background(), vm.Layout.Disks)...) {
			if check.Status == "failed" {
				failed = append(failed, check.Name)
			}
		}
		return failed
	}
	checks := v.ownershipChecks(context.Background(), vm)
	if len(checks) != 1 || checks[0].Status != "warning" || !strings.Contains(checks[0].Detail, "same name") {
		t.Fatalf("a name shared with a host of this cluster = %+v", checks)
	}

	vm.LastHostHostname = ""
	if checks = v.ownershipChecks(context.Background(), vm); len(checks) != 1 || checks[0].Status != "warning" || !strings.Contains(checks[0].Detail, "does not name") {
		t.Fatalf("a record with no former host = %+v", checks)
	}

	vm.LastHostHostname = "delta"
	l.locked[vm.Layout.Disks[0]] = true
	if got := failed(); !slices.Equal(got, []string{"Disk locks"}) {
		t.Fatalf("failed checks with a locked disk = %v", got)
	}
	l.answers["delta"] = true
	v.answers = map[string]bool{}
	if got := failed(); !slices.Equal(got, []string{"Original host", "Disk locks"}) {
		t.Fatalf("failed checks with an answering host = %v", got)
	}
}

// A recovery needs a plan whose every VM is ready, and the operator's confirmation of exactly the
// hosts Core lists. Anything else is refused in Core's words and records nothing.
func TestRecoveryIsRefusedWithoutAReadyPlanAndTheRightConfirmation(t *testing.T) {
	l := newRecoveryWorkflowLab(t)
	waiting := recoveryManifestVM(manifestVMB, "delta")
	waiting.Repositories = append(waiting.Repositories, vmhost.SharedLVMManifestRepository{ID: "repo-archive", Name: "Archive", Generation: 1,
		VolumeGroup: "nex_fedcba9876543210fedcba9876543210", VolumeGroupUUID: "Zz9abc-1234"})
	l.stage(recoveryManifestVM(manifestVMA, "delta"), waiting)
	refused := func(id string, request protocol.RecoveryExecuteRequest, want string) {
		t.Helper()
		if result := l.recover(id, request); result.Status != "failed" || !strings.Contains(result.Error, want) {
			t.Fatalf("recovery %s = %+v, want a refusal naming %q", id, result, want)
		}
		if job, err := LoadClusterRecovery(l.s); err != nil || job != nil {
			t.Fatalf("a refused recovery left a record: %+v, %v", job, err)
		}
	}
	single := recoveryPlan(false, manifestVMA)
	refused("no-confirmation", recoveryRequest(single), "confirm that delta are powered off")
	refused("other-host", recoveryRequest(single, "echo"), "not the hosts of these VMs' records (delta)")
	refused("blocked", recoveryRequest(recoveryPlan(false, manifestVMA, manifestVMB), "delta"), "not registered")
	l.answers["delta"] = true
	refused("answering", recoveryRequest(single, "delta"), "still answers")
	l.answers["delta"] = false
	l.locked[recoveryManifestVM(manifestVMA, "").Layout.Disks[0]] = true // LVM volumes are not probed: exclusive activation is their barrier.
	if result := l.recover("ok", recoveryRequest(single, "delta")); result.Status != "succeeded" {
		t.Fatalf("recovery = %+v", result)
	}
}

// setInventory stores this master's own latest report.
func (l *recoveryWorkflowLab) setInventory(inventory clusterVMInventory) {
	l.t.Helper()
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	state, err := loadClusterVMs(l.s)
	if err != nil {
		l.t.Fatal(err)
	}
	if state.Inventory == nil {
		state.Inventory = map[string]clusterVMInventory{}
	}
	inventory.HostID = "master-1"
	state.Inventory["master-1"] = inventory
	if err := saveClusterVMs(l.s, state); err != nil {
		l.t.Fatal(err)
	}
}

// A reinstalled host keeps its hardware, and often its name. Only the hardware in the record proves
// that the installation that ran a VM is gone; a shared name still needs the confirmation, and Core
// says which installation it is about.
func TestRecoveryOnTheSameMachineNeedsNoConfirmation(t *testing.T) {
	const machine = "0123456789abcdef0123456789abcdef"
	l := newRecoveryWorkflowLab(t)
	membership, err := Membership(l.s)
	if err != nil {
		t.Fatal(err)
	}
	name := membership.Members[0].Hostname
	vm := recoveryManifestVM(manifestVMA, name)
	vm.LastHostMachine = machine
	l.stage(vm)
	plan := recoveryPlan(false, manifestVMA)
	report := clusterVMInventory{Machine: machine, ObservedAt: time.Now()}

	for what, inventory := range map[string]clusterVMInventory{
		"another machine":        {Machine: "ff" + machine[2:], ObservedAt: time.Now()},
		"no machine":             {ObservedAt: time.Now()},
		"an old report":          {Machine: machine, ObservedAt: time.Now().Add(-time.Hour)},
		"a host that has the VM": {Machine: machine, ObservedAt: time.Now(), VMs: []protocol.VMCreateSpec{vm.Spec}},
	} {
		l.setInventory(inventory)
		p := l.preflight(plan)
		if !p.ConfirmationRequired || !slices.Equal(p.PoweredOffHosts, []string{name}) || !slices.Equal(p.SameNameHosts, []string{name}) {
			t.Fatalf("%s: preflight = %+v", what, p)
		}
	}
	if r := l.recover("unconfirmed", recoveryRequest(plan)); r.Status != "failed" || !strings.Contains(r.Error, "confirm that the other installation named "+name) {
		t.Fatalf("recovery without proof or confirmation = %+v", r)
	}

	l.setInventory(report)
	if p := l.preflight(plan); !p.Ready || p.ConfirmationRequired || len(p.PoweredOffHosts) != 0 || len(p.SameNameHosts) != 0 {
		t.Fatalf("preflight on the same machine = %+v", p)
	}
	discovery, err := clusterRecoveryDiscover(context.Background(), l.s, protocol.RecoveryPlan{})
	if err != nil || len(discovery.VMs) != 1 || !discovery.VMs[0].FormerHostSameMachine {
		t.Fatalf("discovery = %+v, %v", discovery.VMs, err)
	}
	if r := l.recover("job-1", recoveryRequest(plan)); r.Status != "succeeded" {
		t.Fatalf("recovery on the same machine = %+v", r)
	}
	// The proof must still hold when ownership is recorded.
	l.setInventory(clusterVMInventory{Machine: machine, ObservedAt: time.Now().Add(-time.Hour)})
	l.advance()
	if job := l.job(); job.VMs[0].Stage != protocol.RecoveryStagePending || !strings.Contains(job.VMs[0].Error, "no recent report") {
		t.Fatalf("job without a current proof = %+v", job)
	}
	l.setInventory(report)
	l.advance()
	if job := l.job(); job.State != protocol.RecoveryJobFinished || job.VMs[0].Stage != protocol.RecoveryStageLeftStopped {
		t.Fatalf("job = %+v", job)
	}
	// The record now belongs to this cluster and holds the VM: nothing found, nothing hidden.
	discovery, err = clusterRecoveryDiscover(context.Background(), l.s, protocol.RecoveryPlan{})
	if repo := discovery.Repositories[0]; err != nil || repo.VMs != 0 || repo.RecordedVMs != 1 || !repo.OwnRecord || repo.Detail == "" {
		t.Fatalf("this cluster's own record = %+v, %v", repo, err)
	}
	clusterVMMu.Lock()
	state, err := loadClusterVMs(l.s)
	clusterVMMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	entry, settled := clusterStorageManifestEntry(l.s, state.VMs[manifestVMA], []protocol.StorageRegistration{l.repo}, membership.Members, state.Inventory["master-1"].Machine)
	if !settled || entry.LastHostMachine != machine {
		t.Fatalf("the record names the machine %q, settled %v", entry.LastHostMachine, settled)
	}
}

// One recovery is one durable job: the same request again is the same job, a different one while
// it runs is refused, and a recovery that ended makes room for the next.
func TestRecoveryJobsAreIdempotentAndExclusive(t *testing.T) {
	l := newRecoveryWorkflowLab(t)
	l.stage(recoveryManifestVM(manifestVMA, "delta"), recoveryManifestVM(manifestVMB, "delta"))
	request := recoveryRequest(recoveryPlan(false, manifestVMA), "delta")
	if result := l.recover("job-1", request); result.Status != "succeeded" {
		t.Fatalf("recovery = %+v", result)
	}
	first := l.job()
	if first.State != protocol.RecoveryJobRunning || first.ID != "job-1" || len(first.VMs) != 1 || first.VMs[0].Stage != protocol.RecoveryStagePending ||
		first.VMs[0].HostID != "master-1" || !slices.Equal(first.PoweredOffHosts, []string{"delta"}) || !slices.Equal(first.SourceClusterIDs, []string{"old-cluster"}) {
		t.Fatalf("job = %+v", first)
	}
	if result := l.recover("job-1", request); result.Status != "succeeded" {
		t.Fatalf("replay = %+v", result)
	}
	if again := l.job(); !again.CreatedAt.Equal(first.CreatedAt) || len(again.VMs) != 1 {
		t.Fatalf("a replay changed the job: %+v", again)
	}
	other := recoveryRequest(recoveryPlan(true, manifestVMA), "delta")
	if result := l.recover("job-1", other); result.Status != "failed" || !strings.Contains(result.Error, "different recovery") {
		t.Fatalf("a changed plan under the same request = %+v", result)
	}
	if result := l.recover("job-2", recoveryRequest(recoveryPlan(false, manifestVMB), "delta")); result.Status != "failed" || !strings.Contains(result.Error, "still running") {
		t.Fatalf("a concurrent attempt = %+v", result)
	}
	l.advance()
	if job := l.job(); job.State != protocol.RecoveryJobFinished || job.VMs[0].Stage != protocol.RecoveryStageLeftStopped || job.VMs[0].Error != "" {
		t.Fatalf("finished job = %+v", job)
	}
	if result := l.recover("job-2", recoveryRequest(recoveryPlan(false, manifestVMB), "delta")); result.Status != "succeeded" || l.job().ID != "job-2" {
		t.Fatalf("a recovery after the last ended = %+v", result)
	}
}

// A recovery imports each VM once with its own identity, keeps its lineage, and starts it only when
// asked, once, however often the coordinator passes.
func TestRecoveryImportsAndStartsEachVMOnce(t *testing.T) {
	l := newRecoveryWorkflowLab(t)
	l.stage(recoveryManifestVM(manifestVMA, "delta"), recoveryManifestVM(manifestVMB, "delta"))
	plan := recoveryPlan(true, manifestVMA, manifestVMB)
	if result := l.recover("job-1", recoveryRequest(plan, "delta")); result.Status != "succeeded" {
		t.Fatalf("recovery = %+v", result)
	}
	l.advance()
	l.advance()
	job := l.job()
	if job.State != protocol.RecoveryJobFinished {
		t.Fatalf("job = %+v", job)
	}
	for _, id := range []string{manifestVMA, manifestVMB} {
		if stage := l.stages()[id]; stage != protocol.RecoveryStageStarted {
			t.Fatalf("VM %s ended %s: %+v", id, stage, job)
		}
		record := l.records()[id]
		if record.HostID != "master-1" || record.State != "running" || record.SourceClusterID != "old-cluster" || record.RecoveryStart != "" || record.Spec.Name != "Shared guest" ||
			record.Spec.ClusterID != "cluster-1" || record.PendingMigration != nil {
			t.Fatalf("recovered VM %s = %+v", id, record)
		}
	}
	slices.Sort(l.starts)
	if !slices.Equal(l.starts, []string{manifestVMA, manifestVMB}) || l.host.imports != 2 {
		t.Fatalf("starts = %v, imports = %d", l.starts, l.host.imports)
	}
}

// Without the operator's request to start, a recovered VM stays stopped; a later recovery of it
// only starts it, with no hosts to confirm.
func TestRecoveryLeavesVMsStoppedUntilAskedToStartThem(t *testing.T) {
	l := newRecoveryWorkflowLab(t)
	l.stage(recoveryManifestVM(manifestVMA, "delta"))
	if result := l.recover("job-1", recoveryRequest(recoveryPlan(false, manifestVMA), "delta")); result.Status != "succeeded" {
		t.Fatalf("recovery = %+v", result)
	}
	l.advance()
	if stage := l.stages()[manifestVMA]; stage != protocol.RecoveryStageLeftStopped || len(l.starts) != 0 || l.records()[manifestVMA].State != "stopped" {
		t.Fatalf("stage = %s, starts = %v", stage, l.starts)
	}

	discovery, err := clusterRecoveryDiscover(context.Background(), l.s, protocol.RecoveryPlan{})
	if err != nil || len(discovery.VMs) != 1 || discovery.VMs[0].Status != protocol.RecoveryVMRecovered {
		t.Fatalf("discovery after the recovery = %+v, %v", discovery, err)
	}
	p := l.preflight(recoveryPlan(true, manifestVMA))
	if !p.Ready || p.ConfirmationRequired || len(p.PoweredOffHosts) != 0 {
		t.Fatalf("preflight of a recovered VM = %+v", p)
	}
	if result := l.recover("job-2", recoveryRequest(recoveryPlan(true, manifestVMA))); result.Status != "succeeded" {
		t.Fatalf("start recovery = %+v", result)
	}
	l.advance()
	if stage := l.stages()[manifestVMA]; stage != protocol.RecoveryStageStarted || !slices.Equal(l.starts, []string{manifestVMA}) {
		t.Fatalf("stage = %s, starts = %v", stage, l.starts)
	}
}

// The proof is made again just before ownership is recorded: a former host that came back
// meanwhile fails the VM, and nothing of it is imported.
func TestRecoveryChecksTheFormerHostAgainBeforeRecordingOwnership(t *testing.T) {
	l := newRecoveryWorkflowLab(t)
	l.stage(recoveryManifestVM(manifestVMA, "delta"), recoveryManifestVM(manifestVMB, "delta"))
	if result := l.recover("job-1", recoveryRequest(recoveryPlan(false, manifestVMA, manifestVMB), "delta")); result.Status != "succeeded" {
		t.Fatalf("recovery = %+v", result)
	}
	l.answers["delta"] = true
	l.advance()
	job := l.job()
	for _, vm := range job.VMs {
		if vm.Stage != protocol.RecoveryStageFailed || !strings.Contains(vm.Error, "still answers") {
			t.Fatalf("job VM = %+v", vm)
		}
	}
	if job.State != protocol.RecoveryJobFinished || len(l.records()) != 0 || l.host.imports != 0 {
		t.Fatalf("job = %+v, records = %v, imports = %d", job, l.records(), l.host.imports)
	}
}

// Cancel is safe only while nothing has been recorded. After ownership of any VM is recorded it
// is refused and the recovery goes on.
func TestRecoveryCancelBoundary(t *testing.T) {
	l := newRecoveryWorkflowLab(t)
	l.stage(recoveryManifestVM(manifestVMA, "delta"), recoveryManifestVM(manifestVMB, "delta"))
	request := recoveryRequest(recoveryPlan(false, manifestVMA, manifestVMB), "delta")
	if result := l.recover("job-1", request); result.Status != "succeeded" {
		t.Fatalf("recovery = %+v", result)
	}
	if result := l.cancel("other"); result.Status != "failed" || !strings.Contains(result.Error, "not the current recovery") {
		t.Fatalf("cancel of another recovery = %+v", result)
	}
	if result := l.cancel("job-1"); result.Status != "succeeded" {
		t.Fatalf("cancel = %+v", result)
	}
	if job := l.job(); job.State != protocol.RecoveryJobCancelled || job.VMs[0].Stage != protocol.RecoveryStageCancelled || job.VMs[1].Stage != protocol.RecoveryStageCancelled {
		t.Fatalf("cancelled job = %+v", job)
	}
	if result := l.cancel("job-1"); result.Status != "succeeded" {
		t.Fatalf("a repeated cancel = %+v", result)
	}
	l.advance()
	if len(l.records()) != 0 || l.host.imports != 0 {
		t.Fatalf("a cancelled recovery imported: %v", l.records())
	}

	if result := l.recover("job-2", request); result.Status != "succeeded" {
		t.Fatalf("recovery after a cancel = %+v", result)
	}
	// A has begun: its import is recorded. The cancel ends B and leaves A to finish.
	own := func(job, id string) {
		t.Helper()
		if !setClusterRecoveryStage(l.s, job, id, protocol.RecoveryStagePending, protocol.RecoveryStageOwnershipRecorded, "", 0) {
			t.Fatal("ownership was not recorded")
		}
	}
	own("job-2", manifestVMA)
	job := *l.job()
	if err := clusterRecoveryImport(context.Background(), l.s, job, job.VMs[0]); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if result := l.cancel("job-2"); result.Status != "succeeded" {
			t.Fatalf("cancel with one VM begun = %+v", result)
		}
	}
	if job := l.job(); job.State != protocol.RecoveryJobRunning || job.VMs[0].Stage != protocol.RecoveryStageOwnershipRecorded || job.VMs[1].Stage != protocol.RecoveryStageCancelled {
		t.Fatalf("job after the cancel = %+v", job)
	}
	l.advance()
	if job := l.job(); job.State != protocol.RecoveryJobFinished || job.VMs[0].Stage != protocol.RecoveryStageLeftStopped || job.VMs[1].Stage != protocol.RecoveryStageCancelled || l.host.imports != 1 {
		t.Fatalf("ended job = %+v, %d imports", job, l.host.imports)
	}

	// With nothing left that has not begun, a cancel says so.
	if result := l.recover("job-3", recoveryRequest(recoveryPlan(false, manifestVMB), "delta")); result.Status != "succeeded" {
		t.Fatalf("recovery = %+v", result)
	}
	own("job-3", manifestVMB)
	job = *l.job()
	if err := clusterRecoveryImport(context.Background(), l.s, job, job.VMs[0]); err != nil {
		t.Fatal(err)
	}
	if result := l.cancel("job-3"); result.Status != "failed" || !strings.Contains(result.Error, "can no longer be cancelled") || l.job().CancelRequested {
		t.Fatalf("cancel once every VM has begun = %+v", result)
	}
}

// A VM whose ownership was recorded but whose import never began can wait for ever, on a host that
// does not answer. The operator can end it, and the next recovery can run.
func TestRecoveryCancelEndsAVMWhoseImportNeverBegan(t *testing.T) {
	l := newRecoveryWorkflowLab(t)
	l.stage(recoveryManifestVM(manifestVMA, "delta"))
	request := recoveryRequest(recoveryPlan(false, manifestVMA), "delta")
	if result := l.recover("job-1", request); result.Status != "succeeded" {
		t.Fatalf("recovery = %+v", result)
	}
	if !setClusterRecoveryStage(l.s, "job-1", manifestVMA, protocol.RecoveryStagePending, protocol.RecoveryStageOwnershipRecorded, "", 0) {
		t.Fatal("ownership was not recorded")
	}
	if result := l.recover("job-2", request); result.Status != "failed" || !strings.Contains(result.Error, "still running") {
		t.Fatalf("a second recovery = %+v", result)
	}
	if result := l.cancel("job-1"); result.Status != "succeeded" {
		t.Fatalf("cancel = %+v", result)
	}
	l.advance()
	if job := l.job(); job.State != protocol.RecoveryJobCancelled || job.VMs[0].Stage != protocol.RecoveryStageCancelled || l.host.imports != 0 || len(l.records()) != 0 {
		t.Fatalf("cancelled job = %+v, %d imports", job, l.host.imports)
	}
	if result := l.recover("job-2", request); result.Status != "succeeded" {
		t.Fatalf("the next recovery = %+v", result)
	}
}

// A master that restarts at any stage resumes from its record, importing a VM it had already
// imported no second time.
func TestRecoveryResumesAfterTheMasterRestarts(t *testing.T) {
	l := newRecoveryWorkflowLab(t)
	l.stage(recoveryManifestVM(manifestVMA, "delta"), recoveryManifestVM(manifestVMB, "delta"))
	plan := recoveryPlan(true, manifestVMA, manifestVMB)
	if result := l.recover("job-1", recoveryRequest(plan, "delta")); result.Status != "succeeded" {
		t.Fatalf("recovery = %+v", result)
	}
	// The master recorded ownership of A and died before it imported it, and imported B but died
	// before it recorded that.
	for _, id := range []string{manifestVMA, manifestVMB} {
		if !setClusterRecoveryStage(l.s, "job-1", id, protocol.RecoveryStagePending, protocol.RecoveryStageOwnershipRecorded, "", 0) {
			t.Fatal("ownership was not recorded")
		}
	}
	job := *l.job()
	if err := clusterRecoveryImport(context.Background(), l.s, job, job.VMs[1]); err != nil {
		t.Fatal(err)
	}
	clusterStorageManifestRuntimes.Delete(l.s.dir)
	l.advance()
	l.advance()
	if job := l.job(); job.State != protocol.RecoveryJobFinished || l.stages()[manifestVMA] != protocol.RecoveryStageStarted || l.stages()[manifestVMB] != protocol.RecoveryStageStarted {
		t.Fatalf("resumed job = %+v", job)
	}
	if l.host.imports != 2 || len(l.starts) != 2 {
		t.Fatalf("imports = %d, starts = %v: a VM was imported or started twice", l.host.imports, l.starts)
	}
}

// A master that cannot read a recovery record of the job's storage says so, at the proof and at
// the import, and waits for it rather than failing the VM, which that record may list. A damaged
// record is not worth waiting for; an unreadable record the job did not
// select changes nothing.
func TestRecoveryWaitsForAnUnreadableRecord(t *testing.T) {
	for _, tc := range []struct {
		name       string
		step       func(context.Context, *Store, protocol.RecoveryJob, protocol.RecoveryJobVM) error
		storageIDs []string
		err        error
		want       string
		wait       bool
	}{
		{"prove", clusterRecoveryProve, nil, errors.New("the LUN did not answer"), "could not read", true},
		{"import", clusterRecoveryImport, nil, errors.New("the LUN did not answer"), "the LUN did not answer", true},
		{"prove, damaged record", clusterRecoveryProve, nil, vmhost.ErrSharedLVMManifestInvalid, "damaged", false},
		{"import, damaged record", clusterRecoveryImport, nil, vmhost.ErrSharedLVMManifestInvalid, "unusable", false},
		{"import, record not selected", clusterRecoveryImport, []string{"repo-other"}, errors.New("the LUN did not answer"), "no longer list", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newRecoveryWorkflowLab(t)
			l.stage(recoveryManifestVM(manifestVMA, "delta"))
			previous := readClusterStorageManifest
			t.Cleanup(func() { readClusterStorageManifest = previous })
			readClusterStorageManifest = func(context.Context, string) (*vmhost.SharedLVMManifest, error) {
				return nil, tc.err
			}
			job := protocol.RecoveryJob{Plan: protocol.RecoveryPlan{StorageIDs: tc.storageIDs}}
			err := tc.step(context.Background(), l.s, job, protocol.RecoveryJobVM{VMID: manifestVMA, Name: "vm-a"})
			if err == nil || !strings.Contains(err.Error(), tc.want) || errors.Is(err, errClusterRecoveryWait) != tc.wait {
				t.Fatalf("%s with an unreadable record = %v", tc.name, err)
			}
		})
	}
}

// A start that was made but not recorded is not made again, and one that keeps failing leaves the
// VM stopped with the host's words once its attempts are used.
func TestRecoveryStartResumesAndGivesUp(t *testing.T) {
	l := newRecoveryWorkflowLab(t)
	l.stage(recoveryManifestVM(manifestVMA, "delta"), recoveryManifestVM(manifestVMB, "delta"))
	plan := recoveryPlan(true, manifestVMA, manifestVMB)
	if result := l.recover("job-1", recoveryRequest(plan, "delta")); result.Status != "succeeded" {
		t.Fatalf("recovery = %+v", result)
	}
	l.mu.Lock()
	l.running[manifestVMA] = true // The guest is running: the master died after the start, before it recorded it.
	l.startErr = errors.New("the host refused the start")
	l.mu.Unlock()
	for range clusterRecoveryStartAttempts + 1 {
		l.advance()
	}
	job := l.job()
	var a, b protocol.RecoveryJobVM
	for _, vm := range job.VMs {
		if vm.VMID == manifestVMA {
			a = vm
		} else {
			b = vm
		}
	}
	if a.Stage != protocol.RecoveryStageStarted {
		t.Fatalf("a guest that already runs = %+v", a)
	}
	if b.Stage != protocol.RecoveryStageLeftStopped || !strings.Contains(b.Error, "did not start") || !strings.Contains(b.Error, "the host refused the start") {
		t.Fatalf("a VM whose start failed = %+v", b)
	}
	if len(l.starts) != clusterRecoveryStartAttempts || job.State != protocol.RecoveryJobFinished {
		t.Fatalf("starts = %v, job = %+v", l.starts, job)
	}
	if record := l.records()[manifestVMB]; record.State != "stopped" || record.RecoveryStart != "" {
		t.Fatalf("the VM that did not start = %+v", record)
	}
}

// What a promoted master needs to finish a start travels on the VM's own record: it starts the
// recovered VM and clears the request with no job of its own.
func TestRecoveryStartContinuesWithoutTheJob(t *testing.T) {
	l := newRecoveryWorkflowLab(t)
	record := settledManifestRecord(manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan"))
	record.RecoveryStart = "job-of-the-lost-master"
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{manifestVMA: record}})
	l.advance()
	if got := l.records()[manifestVMA]; got.State != "running" || got.RecoveryStart != "" || !slices.Equal(l.starts, []string{manifestVMA}) {
		t.Fatalf("record = %+v, starts = %v", got, l.starts)
	}
	l.advance()
	if len(l.starts) != 1 {
		t.Fatalf("the start was repeated: %v", l.starts)
	}
}

// Only the cluster master recovers, and the brokered answers are for the host that was asked.
func TestRecoveryRequestsAreAnsweredByTheMasterOnly(t *testing.T) {
	l := newRecoveryWorkflowLab(t)
	l.stage(recoveryManifestVM(manifestVMA, "delta"))
	request := func(action string, plan protocol.RecoveryPlan) protocol.ClusterRequest {
		return protocol.ClusterRequest{RequestID: "req-" + action, ClusterID: "cluster-1", HostID: "master-1", Action: action, Recovery: &plan}
	}
	discovery := ExecuteClusterRecoveryRequest(context.Background(), l.s, request(protocol.ClusterRequestRecoveryDiscover, protocol.RecoveryPlan{}))
	if discovery.Status != "succeeded" || discovery.RecoveryDiscovery == nil || discovery.RecoveryDiscovery.Valid() != nil || len(discovery.RecoveryDiscovery.VMs) != 1 || discovery.RecoveryPreflight != nil {
		t.Fatalf("discovery = %+v", discovery)
	}
	preflight := ExecuteClusterRecoveryRequest(context.Background(), l.s, request(protocol.ClusterRequestRecoveryPreflight, recoveryPlan(false, manifestVMA)))
	if preflight.Status != "succeeded" || preflight.RecoveryPreflight == nil || !preflight.RecoveryPreflight.Ready || preflight.RecoveryPreflight.Valid() != nil || preflight.RecoveryDiscovery != nil {
		t.Fatalf("preflight = %+v", preflight)
	}
	elsewhere := request(protocol.ClusterRequestRecoveryDiscover, protocol.RecoveryPlan{})
	elsewhere.HostID = "member-1"
	if result := ExecuteClusterRecoveryRequest(context.Background(), l.s, elsewhere); result.Status != "failed" || result.RecoveryDiscovery != nil {
		t.Fatalf("a request for another host = %+v", result)
	}

	member := peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, peerStore(t, "master-2", "cluster-2"), member)
	t.Cleanup(func() { clusterStorageManifestRuntimes.Delete(member.dir) })
	if _, err := clusterRecoveryDiscover(context.Background(), member, protocol.RecoveryPlan{}); err == nil || !strings.Contains(err.Error(), "cluster master") {
		t.Fatalf("a member's discovery = %v", err)
	}
	command := protocol.Command{OperationID: "op-member", Kind: "cluster-recover", Cluster: &protocol.ClusterCommand{RequestID: "job-1", Action: protocol.ClusterCommandRecover,
		Membership: protocol.ClusterMembership{MasterHostID: "master-1"}, Recovery: &protocol.RecoveryExecuteRequest{RecoveryPlan: recoveryPlan(false, manifestVMA)}}}
	if result := ExecuteClusterRecovery(context.Background(), member, command); result.Status != "failed" || !strings.Contains(result.Error, "Only the cluster master can run guided recovery") {
		t.Fatalf("a member's recovery = %+v", result)
	}
}

// The start is a step of the owner's own: it takes only a VM and an operation, and goes through the
// permitted start path.
func TestRecoveryStartStepIsStrict(t *testing.T) {
	l := newRecoveryWorkflowLab(t)
	for _, step := range []clusterVMMigrateStep{
		{Step: "recover-stop", OperationID: "op-1", VMID: manifestVMA},
		{Step: clusterRecoveryStepStart, OperationID: "op-1", VMID: "not-a-vm"},
		{Step: clusterRecoveryStepStart, VMID: manifestVMA},
	} {
		if _, err := clusterVMMigrateLocal(context.Background(), l.s, step); err == nil {
			t.Fatalf("step %+v was accepted", step)
		}
	}
	reply, err := clusterVMMigrateLocal(context.Background(), l.s, clusterVMMigrateStep{Step: clusterRecoveryStepStart, OperationID: "op-1", VMID: manifestVMA})
	if err != nil || reply.Step != clusterRecoveryStepStart || reply.VMID != manifestVMA || !slices.Equal(l.starts, []string{manifestVMA}) {
		t.Fatalf("reply = %+v, %v, starts = %v", reply, err, l.starts)
	}
}

// A host of this cluster that stopped answering has its VMs in the master's own records. Recovery
// lists them with their former host, plans them with the move engine's refusals and relocates them
// under the powered-off confirmation, never while the host still answers.
func TestRecoveryRelocatesTheVMsOfAMemberThatDoesNotAnswer(t *testing.T) {
	ctx := context.Background()
	l := newMigrateLabOf(t, 2, "member-1", "stopped")
	l.reportLayout("member-1")
	l.powerOff("member-1")
	membership, err := Membership(l.master)
	if err != nil {
		t.Fatal(err)
	}
	view := func() *clusterRecoveryView {
		clusterVMMu.Lock()
		state, err := loadClusterVMs(l.master)
		clusterVMMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		return &clusterRecoveryView{s: l.master, state: state, answers: map[string]bool{},
			run: &clusterStorageImport{membership: membership, vms: map[string]int{}, dedicated: map[string]int{}}}
	}
	v := view()
	found, ok := v.memberVMs(ctx)[labVMA]
	if !ok || found.public.OwnerHostID != "member-1" || found.public.Status != protocol.RecoveryVMReady || found.public.FormerHost == "" {
		t.Fatalf("VMs of an unreachable member = %+v", v.members)
	}
	var planned clusterRecoveryPlanned
	v.planMember(ctx, &planned, protocol.RecoveryVMChoice{VMID: labVMA}, found)
	if !planned.pending || planned.owner != "member-1" || planned.public.HostID == "" || planned.public.HostID == "member-1" {
		t.Fatalf("plan = %+v", planned.public)
	}
	for _, check := range planned.public.Checks {
		if check.Status == "failed" {
			t.Fatalf("a failed check for a relocatable VM: %+v", check)
		}
	}

	// A member that answers is running: nothing of its is listed or relocated.
	l.powerOn("member-1")
	if listed := view().memberVMs(ctx); len(listed) != 0 {
		t.Fatalf("an answering member's VMs were listed: %+v", listed)
	}
	job := protocol.RecoveryJob{ID: "job-1"}
	vm := protocol.RecoveryJobVM{VMID: labVMA, Name: "Shared guest", HostID: planned.public.HostID, OwnerHostID: "member-1"}
	if err := clusterRecoveryProveVM(ctx, l.master, job, vm); err == nil || !strings.Contains(err.Error(), "not powered off") {
		t.Fatalf("proof with an answering owner = %v", err)
	}

	l.powerOff("member-1")
	if err := clusterRecoveryProveVM(ctx, l.master, job, vm); err != nil {
		t.Fatal(err)
	}
	if err := clusterRecoveryTake(ctx, l.master, job, vm); err != nil {
		t.Fatal(err)
	}
	if record := clusterVMRecords(t, l.master)[labVMA]; record.HostID != vm.HostID || record.State != "stopped" || record.LastMigration == nil || record.LastMigration.Status != "succeeded" ||
		record.PendingMigration == nil || record.PendingMigration.Stage != clusterVMMigrateReleaseSource {
		// The dead owner cannot release its copy: the move waits at release-source until it returns.
		t.Fatalf("relocated record = %+v", record)
	}
	if err := clusterRecoveryTake(ctx, l.master, job, vm); err != nil {
		t.Fatalf("a repeated relocation = %v", err)
	}
}

// A former host whose name Core cannot resolve is not evidence of anything: the check is a warning
// that relies on the operator's confirmation, never a pass. A reachable name that refuses the
// connection is reported as not accepting connections, which is still not proof of power-off.
func TestRecoveryOriginalHostCheckSaysWhatItCouldNotCheck(t *testing.T) {
	l := newRecoveryWorkflowLab(t)
	v := &clusterRecoveryView{answers: map[string]bool{}, run: &clusterStorageImport{}}
	vm := recoveryManifestVM(manifestVMA, "delta")
	vm.Layout.Disks = nil
	l.unresolved["delta"] = true
	checks := v.ownershipChecks(context.Background(), vm)
	if len(checks) != 1 || checks[0].Status != "warning" || !strings.Contains(checks[0].Detail, "relies on your confirmation") {
		t.Fatalf("an unresolvable former host = %+v", checks)
	}
	l.unresolved["delta"] = false
	v = &clusterRecoveryView{answers: map[string]bool{}, run: &clusterStorageImport{}}
	checks = v.ownershipChecks(context.Background(), vm)
	if len(checks) != 1 || checks[0].Status != "passed" || !strings.Contains(checks[0].Detail, "not proof") {
		t.Fatalf("a former host that refuses = %+v", checks)
	}
}

// A former host that never answers uses only its own probe's time: the check is a warning that says
// it did not answer in time, the probes of other hosts run together with it, and nothing after it
// runs on an expired context.
func TestRecoveryProbesAreBoundedEachAndRunTogether(t *testing.T) {
	newRecoveryWorkflowLab(t)
	setAgentSeam(t, &clusterRecoveryProbeTimeout, 100*time.Millisecond)
	clusterRecoveryHostAnswers = func(ctx context.Context, host string) (bool, error) {
		<-ctx.Done() // A firewalled host: the connection waits for its whole bound.
		return false, ctx.Err()
	}
	clusterRecoveryImageLocked = func(ctx context.Context, _ string) (bool, error) {
		<-ctx.Done()
		return false, ctx.Err()
	}
	v := &clusterRecoveryView{answers: map[string]bool{}, run: &clusterStorageImport{}}
	var hosts []string
	for i := range 8 {
		hosts = append(hosts, fmt.Sprintf("old-%d", i))
	}
	started := time.Now()
	v.probeHosts(context.Background(), hosts)
	if took := time.Since(started); took > 2*time.Second {
		t.Fatalf("8 silent hosts took %v: the probes ran one after another", took)
	}
	vm := recoveryManifestVM(manifestVMA, "old-0")
	vm.Layout.Disks = []string{"/var/lib/nex/storage/repo-nfs/nex/vms/" + manifestVMA + "/a.qcow2", "/var/lib/nex/storage/repo-nfs/nex/vms/" + manifestVMA + "/b.qcow2"}
	started = time.Now()
	checks := append(v.ownershipChecks(context.Background(), vm), clusterRecoveryDiskLocks(context.Background(), vm.Layout.Disks)...)
	if took := time.Since(started); took > time.Second {
		t.Fatalf("two stalled disks took %v: the probes ran one after another", took)
	}
	var host, locks []protocol.RecoveryCheck
	for _, check := range checks {
		if check.Name == "Original host" {
			host = append(host, check)
		} else {
			locks = append(locks, check)
		}
	}
	if len(host) != 1 || host[0].Status != "warning" || !strings.Contains(host[0].Detail, "did not answer in time") {
		t.Fatalf("a host that never answers = %+v", host)
	}
	if len(locks) != 2 || locks[0].Status != "warning" || !strings.Contains(locks[0].Detail, "did not answer in time") || strings.Contains(locks[0].Detail, "context") {
		t.Fatalf("stalled disks = %+v", locks)
	}
}

// The lease read has a context of its own: a request context the earlier probes already spent
// does not make a lease sanlock reports dead look unavailable.
func TestRecoveryLeaseReadDoesNotUseTheSpentContext(t *testing.T) {
	l := newMigrateLabOf(t, 2, "member-1", "stopped")
	l.reportLayout("member-1")
	l.powerOff("member-1")
	stubClusterSanlockHostState(t, func(string, uint64) (string, error) { return "HOST_DEAD", nil })
	previous := clusterSanlockHostState
	clusterSanlockHostState = func(ctx context.Context, lockspace string, id uint64) (string, error) {
		if ctx.Err() != nil {
			return "", errors.New("sanlock host status is unavailable")
		}
		return previous(ctx, lockspace, id)
	}
	t.Cleanup(func() { clusterSanlockHostState = previous })
	membership, err := Membership(l.master)
	if err != nil {
		t.Fatal(err)
	}
	spent, cancel := context.WithCancel(context.Background())
	cancel()
	if err := clusterRecoveryLeaseRefusal(spent, l.master, membership, l.record(), "member-1"); err != nil {
		t.Fatalf("the lease read on a spent context = %v", err)
	}
	if err := clusterVMHostLeaseRefusal(spent, l.master, membership, l.record(), "member-1"); err == nil {
		t.Fatal("the control read on the spent context should fail, or this test proves nothing")
	}
}

// A variable store the master's record names and the owner stops reporting is lost, not "never
// created": the record keeps the store it had, so a recovery still refuses the missing file. A VM
// that never started has none recorded, and gains it once the first start creates it.
func TestRecordedVariableStoreIsNotDroppedWhenTheOwnerStopsReportingIt(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	record := l.record()
	record.Spec.Boot.Firmware = "uefi"
	spec := record.Spec
	store := "/var/lib/nex/storage/repo-1/nex/vms/" + labVMAFolder + "/nvram.fd"
	layout := vmhost.MigrationLayout{Spec: spec, Disks: []string{"/d"}, DiskChains: [][]string{{"/d"}}, Targets: []string{"vda"}}
	record.Layout = &vmhost.MigrationLayout{Spec: spec, Disks: layout.Disks, DiskChains: layout.DiskChains, Targets: layout.Targets}
	writeClusterVMRecord(t, l.master, record)
	membership, err := Membership(l.master)
	if err != nil {
		t.Fatal(err)
	}
	report := func(nvram string) *vmhost.MigrationLayout {
		clusterVMMu.Lock()
		state, err := loadClusterVMs(l.master)
		if err != nil {
			clusterVMMu.Unlock()
			t.Fatal(err)
		}
		next := layout
		next.NVRAM = nvram
		recordClusterVMLayouts(l.master, membership, &state, "master-1", map[string]vmhost.MigrationLayout{labVMA: next}, map[string]string{labVMA: ""}, nil)
		got := state.VMs[labVMA].Layout
		clusterVMMu.Unlock()
		return got
	}
	if got := report(store); got == nil || got.NVRAM != store {
		t.Fatalf("the first start's store was not recorded: %+v", got)
	}
	// The record now names the store (persist it, then the owner reports none).
	clusterVMMu.Lock()
	saved, err := loadClusterVMs(l.master)
	if err == nil {
		r := saved.VMs[labVMA]
		r.Layout = &vmhost.MigrationLayout{Spec: spec, Disks: layout.Disks, DiskChains: layout.DiskChains, Targets: layout.Targets, NVRAM: store}
		saved.VMs[labVMA] = r
		err = saveClusterVMs(l.master, saved)
	}
	clusterVMMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if got := report(""); got == nil || got.NVRAM != store {
		t.Fatalf("a store that disappeared was dropped from the record: %+v", got)
	}
}

// A cluster-shared repository without a lease fence (SMB, or NFS the storage lease does not cover) is
// copied by a move with a live owner, but re-homed in place for a move from a powered-off owner, to a
// target that can reach it. A target that cannot reach it still cannot take the VM. A powered-off
// owner's local or ZFS repository is re-homed only onto the host that imported the same filesystem
// or pool at the same data root.
func TestMoveRehomesLeaselessSharedStorageInPlaceOnlyForAPoweredOffOwner(t *testing.T) {
	membership := protocol.ClusterMembership{MasterHostID: "master-1", Generation: 1}
	smb := protocol.StorageRegistration{ID: "repo-smb", Kind: protocol.StorageKindSMB, Source: protocol.StorageSource{SMB: &protocol.SMBStorageSource{Server: "nas.example.test", Share: "vms"}},
		Capabilities: protocol.StorageCapabilities{EligibleHostIDs: []string{"member-2"}}}
	storage := []protocol.StorageRegistration{smb}
	if clusterMigrationStorageSharedFor(membership, storage, "repo-smb", "member-1", "member-2", false) {
		t.Fatal("a move with a live owner stopped copying SMB storage")
	}
	if !clusterMigrationStorageSharedFor(membership, storage, "repo-smb", "member-1", "member-2", true) {
		t.Fatal("a move from a powered-off owner copies SMB storage it cannot read")
	}
	if clusterMigrationStorageSharedFor(membership, storage, "repo-smb", "member-1", "member-3", true) {
		t.Fatal("storage the target cannot reach was re-homed")
	}
	pool := func(host, guid, root string) protocol.StorageRegistration {
		return protocol.StorageRegistration{ID: "repo-zfs", HostID: host, Kind: protocol.StorageKindZFS, Path: root, Identity: zfsBacking(guid, "dataset-"+guid),
			Access: protocol.StorageAccess{Status: "healthy", Readable: true, Writable: true}}
	}
	old := pool("member-1", "tank", "/var/lib/nex/storage/repo-zfs")
	for name, c := range map[string]struct {
		imported  protocol.StorageRegistration
		sourceOff bool
		want      bool
	}{
		"the same pool, owner powered off": {pool("member-2", "tank", old.Path), true, true},
		"the same pool, owner running":     {pool("member-2", "tank", old.Path), false, false},
		"another pool under the same ID":   {pool("member-2", "other", old.Path), true, false},
		"the same pool at another root":    {pool("member-2", "tank", "/tank/vms"), true, false},
	} {
		if got := clusterMigrationStorageSharedFor(membership, []protocol.StorageRegistration{old, c.imported}, "repo-zfs", "member-1", "member-2", c.sourceOff); got != c.want {
			t.Fatalf("%s: re-homed in place = %v, want %v", name, got, c.want)
		}
	}
	if clusterMigrationStorageSharedFor(membership, []protocol.StorageRegistration{old}, "repo-zfs", "member-1", "member-2", true) {
		t.Fatal("a local disk no other host holds was treated as shared")
	}
	record := clusterVMRecord{VMID: labVMA, Spec: protocol.VMCreateSpec{ID: labVMA, Disks: []protocol.VMDisk{{StorageID: "repo-smb"}}},
		PendingMigration: &clusterVMPendingMigration{TargetHostID: "member-2", SourcePoweredOff: true}}
	if got := clusterVMCopiedDisksOf(membership, storage, record); len(got) != 0 {
		t.Fatalf("copied disks of a relocation from a powered-off owner = %v", got)
	}
	record.PendingMigration.SourcePoweredOff = false
	if got := clusterVMCopiedDisksOf(membership, storage, record); len(got) != 1 {
		t.Fatalf("copied disks of a move with a live owner = %v", got)
	}
}

// Before it reads a shared LVM lease Core joins this host to the volume group's lockspace, because a host
// that ran no VM on the group since it booted has not joined and could never read it. A lease it
// cannot judge yet, because the host just joined, is a wait, not "unavailable".
func TestLeaseReadJoinsTheLockspaceAndWaitsWhileUnknown(t *testing.T) {
	l := newRecoveryLab(t)
	record := settledManifestRecord(manifestSpec(manifestVMA, "cluster-1", "member-1", "net-lan"))
	membership, err := Membership(l.master)
	if err != nil {
		t.Fatal(err)
	}
	var started []string
	startClusterLVMLockspace = func(_ context.Context, vg string) error {
		started = append(started, vg)
		return nil
	}
	state := "HOST_UNKNOWN"
	stubClusterSanlockHostState(t, func(lockspace string, _ uint64) (string, error) { return state, nil })
	err = clusterVMHostLeaseRefusal(context.Background(), l.master, membership, record, "member-1")
	if !errors.Is(err, errClusterLeaseWaiting) || !strings.Contains(err.Error(), "just joined the storage lockspace") || !strings.Contains(err.Error(), "retry in about 2 minutes") || strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("a lease of a host that just joined = %v", err)
	}
	if !slices.Equal(started, []string{"nex_0123456789abcdef0123456789abcdef"}) {
		t.Fatalf("lockspaces joined = %v", started)
	}
	if err := clusterRecoveryLeaseRefusal(context.Background(), l.master, membership, record, "member-1"); !errors.Is(err, errClusterLeaseWaiting) {
		t.Fatalf("the recovery's lease read = %v", err)
	}
	state = "HOST_DEAD"
	if err := clusterVMHostLeaseRefusal(context.Background(), l.master, membership, record, "member-1"); err != nil {
		t.Fatalf("a dead lease = %v", err)
	}
	state = "HOST_LIVE"
	if err := clusterVMHostLeaseRefusal(context.Background(), l.master, membership, record, "member-1"); err == nil || !strings.Contains(err.Error(), "live storage lease") {
		t.Fatalf("a live lease = %v", err)
	}
	startClusterLVMLockspace = func(context.Context, string) error { return errors.New("lvmlockd is not running") }
	if err := clusterVMHostLeaseRefusal(context.Background(), l.master, membership, record, "member-1"); err == nil || !strings.Contains(err.Error(), "could not join the storage lockspace") {
		t.Fatalf("a lockspace that cannot be joined = %v", err)
	}
}

// A VM on an SMB repository, whose owner is powered off, relocates through admit, import and cutover
// with its files left where they are: SMB has no lease fence and a copy needs the owner, so the
// operator's confirmation and Core's checks are the proof. Without that confirmation the dead owner
// still blocks the move.
func TestMoveRelocatesAnSMBVMFromAPoweredOffOwnerInPlace(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	smb := protocol.StorageRegistration{ID: "repo-smb", ClusterID: "cluster-1", HostID: "master-1", Name: "NAS", Path: t.TempDir(), Kind: protocol.StorageKindSMB, Generation: 1,
		Source:       protocol.StorageSource{SMB: &protocol.SMBStorageSource{Server: "nas.example.test", Share: "vms"}},
		Identity:     protocol.StorageIdentity{SMB: &protocol.SMBStorageIdentity{Server: "nas.example.test", Share: "vms", FilesystemID: "smb-fs-1", MarkerID: strings.Repeat("a", 32)}},
		Access:       protocol.StorageAccess{Status: "healthy", Readable: true, Writable: true},
		Capabilities: protocol.StorageCapabilities{VMDisk: true, EligibleHostIDs: []string{"master-1", "member-1", "member-2"}}}
	for _, host := range l.hosts {
		local := smb
		local.HostID = host.State.HostID
		writeAppliedClusterStorage(t, host, local)
	}
	l.libvirt.storage = smb
	record := l.record()
	record.Spec.Disks[0].StorageID = "repo-smb"
	writeClusterVMRecord(t, l.master, record)
	l.reportLayout("member-1")
	l.powerOff("member-1")

	if result := l.move("move-0", "master-1"); result.Status != "failed" {
		t.Fatalf("a move from a dead owner with no confirmation = %+v", result)
	}
	result := l.moveConfirmedOff("move-1", "master-1")
	if result.Status != "succeeded" {
		t.Fatalf("relocation of an SMB VM from a powered-off owner = %+v", result)
	}
	got := l.record()
	if got.HostID != "master-1" || got.State != "stopped" || got.Spec.Disks[0].StorageID != "repo-smb" || got.PendingMigration == nil || got.PendingMigration.Stage != clusterVMMigrateReleaseSource ||
		got.PendingMigration.Copy != nil || got.LastMigration == nil || got.LastMigration.Status != "succeeded" {
		t.Fatalf("relocated record = %+v", got)
	}
	if l.libvirt.state("master-1", labVMA) != "shut off" || l.libvirt.called("master-1:import") != 1 || l.libvirt.called("member-1:import") != 0 {
		t.Fatalf("relocation steps = %v %v", l.libvirt.domains, l.libvirt.calls)
	}
	if !clusterHostPoweredOff(l.master, "member-1") {
		t.Fatal("the powered-off confirmation was not recorded")
	}
}

func TestRecoveryStartReceiptsBelongToTheDurableJob(t *testing.T) {
	for _, failed := range []bool{false, true} {
		t.Run(fmt.Sprint(failed), func(t *testing.T) {
			l := newRecoveryWorkflowLab(t)
			l.stage(recoveryManifestVM(manifestVMA, "delta"))
			start := clusterRecoveryStartGuest
			receipts := map[string]error{}
			clusterRecoveryStartGuest = func(ctx context.Context, s *Store, op, vm string) error {
				if err, ok := receipts[op]; ok {
					return err
				}
				err := start(ctx, s, op, vm)
				receipts[op] = err
				return err
			}
			if failed {
				l.startErr = errors.New("temporary refusal")
			}
			if r := l.recover("job-1", recoveryRequest(recoveryPlan(true, manifestVMA), "delta")); r.Status != "succeeded" {
				t.Fatal(r)
			}
			for range clusterRecoveryStartAttempts + 1 {
				l.advance()
			}
			l.startErr = nil
			l.running[manifestVMA] = false
			record := l.records()[manifestVMA]
			record.State = "stopped"
			writeClusterVMRecord(t, l.s, record)
			if r := l.recover("job-2", recoveryRequest(recoveryPlan(true, manifestVMA))); r.Status != "succeeded" {
				t.Fatal(r)
			}
			l.advance()
			if !l.running[manifestVMA] || l.stages()[manifestVMA] != protocol.RecoveryStageStarted {
				t.Fatalf("second recovery did not start VM: running=%v stages=%v", l.running, l.stages())
			}
		})
	}
}

func TestRecoveryStartKeepsJobIdentityAfterMarkerCleared(t *testing.T) {
	l := newRecoveryWorkflowLab(t)
	l.stage(recoveryManifestVM(manifestVMA, "delta"))
	start := clusterRecoveryStartGuest
	receipts := map[string]bool{}
	clusterRecoveryStartGuest = func(ctx context.Context, s *Store, op, vm string) error {
		if receipts[op] {
			return nil
		}
		if err := start(ctx, s, op, vm); err != nil {
			return err
		}
		receipts[op] = true
		return nil
	}
	if r := l.recover("job-1", recoveryRequest(recoveryPlan(true, manifestVMA), "delta")); r.Status != "succeeded" {
		t.Fatal(r)
	}
	l.advance()
	job := l.job()
	job.State, job.VMs[0].Stage = protocol.RecoveryJobRunning, protocol.RecoveryStageStarting
	if err := saveClusterRecovery(l.s, job); err != nil {
		t.Fatal(err)
	}
	record := l.records()[manifestVMA]
	if record.RecoveryStart != "" {
		t.Fatal("start marker was not cleared")
	}
	record.State = "stopped"
	writeClusterVMRecord(t, l.s, record)
	l.running[manifestVMA] = false
	l.advance()
	if len(l.starts) != 1 || l.running[manifestVMA] {
		t.Fatalf("resumed completed start with a new identity: starts=%v running=%v", l.starts, l.running)
	}
}

// tpmImportHost is a host that confirms the TPM state the import's layout names, as libvirt does.
type tpmImportHost struct{ clusterVMMigrateHost }

func (h tpmImportHost) importVM(ctx context.Context, s *Store, step clusterVMMigrateStep) ([]protocol.StorageRegistration, []byte, string, error) {
	storage, domain, _, err := h.clusterVMMigrateHost.importVM(ctx, s, step)
	return storage, domain, step.Layout.TPM, err
}

// localRecordLocations lets a temporary directory, which is not a filesystem of its own, keep a
// local or ZFS recovery record.
func localRecordLocations(t *testing.T) {
	t.Cleanup(vmhost.FileRecoveryBackingForTests())
	setAgentSeam(t, &clusterFileRecordLocation, func(repo protocol.StorageRegistration) (vmhost.FileRecoveryLocation, error) {
		switch {
		case repo.Identity.Local != nil:
			return vmhost.FileRecoveryLocation{Root: repo.Path, Kind: protocol.StorageKindLocal, FilesystemUUID: repo.Identity.Local.FilesystemUUID}, nil
		case repo.Identity.ZFS != nil:
			return vmhost.FileRecoveryLocation{Root: repo.Path, Kind: protocol.StorageKindZFS, PoolGUID: repo.Identity.ZFS.PoolGUID, DatasetGUID: repo.Identity.ZFS.DatasetGUID}, nil
		}
		return vmhost.FileRecoveryLocationOf(repo)
	})
}

// formerLocalVM is a UEFI VM with a TPM wholly on repo, as the cluster that wrote repo's record
// recorded it, with its files present under root.
func formerLocalVM(t *testing.T, id string, repo protocol.StorageRegistration, root string) vmhost.SharedLVMManifestVM {
	t.Helper()
	spec := manifestSpec(id, "old-cluster", "old-host", "net-old-lan")
	spec.Disks[0].StorageID = repo.ID
	spec.Boot = protocol.VMBoot{Firmware: "uefi", Machine: "q35", TPM: protocol.TPM20}
	spec.NICs[0].MAC = "52:54:00:12:34:56"
	layout := fileLayoutUnder(repo.ID, spec)
	folder := repo.ID + "/nex/vms/" + spec.Folder
	layout.NVRAM, layout.TPM = folder+"/nvram.fd", folder+"/tpm.img"
	for _, file := range []string{layout.Disks[0], layout.NVRAM, layout.TPM} {
		writeRecoveryFile(t, filepath.Join(root, strings.TrimPrefix(file, repo.ID+"/")))
	}
	return vmhost.SharedLVMManifestVM{Spec: spec, Layout: layout, Repositories: []vmhost.SharedLVMManifestRepository{clusterStorageManifestRepository(repo)}, LastHostHostname: "delta", Sequence: 1}
}

func writeRecoveryFile(t *testing.T, file string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
}

// putForeignRecord puts the record another cluster wrote of vms on repo, at root.
func putForeignRecord(t *testing.T, records *fileRecords, repo protocol.StorageRegistration, root string, vms ...vmhost.SharedLVMManifestVM) {
	t.Helper()
	recorded := clusterStorageManifestRepository(repo)
	recorded.MarkerID = fileRecordMarker
	records.put(t, root, vmhost.SharedLVMManifest{Format: vmhost.SharedLVMManifestFormatFiles, ClusterID: "old-cluster", Repository: recorded,
		WrittenAt: time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC), Networks: []vmhost.SharedLVMManifestNetwork{{ID: "net-old-lan", Name: "LAN", Kind: "bridge", Source: "br0"}}, VMs: vms})
}

// A sole host reinstalled over its surviving data disk finds the record its lost cluster wrote
// on its local storage. Recovery lists the VM as pending, refuses while a file is missing or a
// guest holds the disk open, and imports it in place on this host, the one that holds the storage,
// with its ID, MAC address, firmware and TPM state. A master that restarts mid-import imports it
// no second time.
func TestRecoveryImportsAForeignLocalRecordInPlace(t *testing.T) {
	l := newRecoveryWorkflowLab(t)
	records := stubFileRecords(t)
	localRecordLocations(t)
	stubFileAbsent(t, func(string) bool { return false })
	root := t.TempDir()
	repo := ownerRepository("master-1", root)
	writeAppliedClusterStorage(t, l.s, repo)
	l.host.storage = append(l.host.storage, repo)
	setAgentSeam(t, &clusterVMMigrateNative, clusterVMMigrateHost(tpmImportHost{clusterVMMigrateNative}))
	vm := formerLocalVM(t, manifestVMA, repo, root)
	putForeignRecord(t, records, repo, root, vm)

	discovery, err := clusterRecoveryDiscover(context.Background(), l.s, protocol.RecoveryPlan{StorageIDs: []string{repo.ID}})
	if err != nil {
		t.Fatal(err)
	}
	if len(discovery.Repositories) != 1 || discovery.Repositories[0].Record != protocol.RecoveryRecordOK || discovery.Repositories[0].HostID != "master-1" ||
		discovery.Repositories[0].SourceClusterID != "old-cluster" || discovery.Repositories[0].VMs != 1 {
		t.Fatalf("repositories = %+v", discovery.Repositories)
	}
	if len(discovery.VMs) != 1 || discovery.VMs[0].Status != protocol.RecoveryVMReady || discovery.VMs[0].FormerHost != "delta" {
		t.Fatalf("VMs = %+v", discovery.VMs)
	}

	plan := recoveryPlan(false, manifestVMA)
	nvram := filepath.Join(root, "nex/vms", vm.Spec.Folder, "nvram.fd")
	if err := os.Rename(nvram, nvram+".gone"); err != nil {
		t.Fatal(err)
	}
	if a := preflightVM(t, l.preflight(plan), manifestVMA); a.Ready || !strings.Contains(failedCheck(a, "Disks and firmware"), "nvram.fd") {
		t.Fatalf("a VM whose firmware file is missing = %+v", a)
	}
	if err := os.Rename(nvram+".gone", nvram); err != nil {
		t.Fatal(err)
	}
	disk := filepath.Join(root, "nex/vms", vm.Spec.Folder, "disk-0.qcow2")
	l.locked[disk] = true
	if a := preflightVM(t, l.preflight(plan), manifestVMA); a.Ready || !strings.Contains(failedCheck(a, "Disk locks"), "still open") {
		t.Fatalf("a VM whose disk a guest holds open = %+v", a)
	}
	l.locked[disk] = false
	a := preflightVM(t, l.preflight(plan), manifestVMA)
	if !a.Ready || a.HostID != "master-1" || len(a.HostChoices) != 1 || a.HostChoices[0].ID != "master-1" {
		t.Fatalf("recoverable local VM = %+v", a)
	}

	if result := l.recover("job-1", recoveryRequest(plan, "delta")); result.Status != "succeeded" {
		t.Fatalf("recovery = %+v", result)
	}
	if !setClusterRecoveryStage(l.s, "job-1", manifestVMA, protocol.RecoveryStagePending, protocol.RecoveryStageOwnershipRecorded, "", 0) {
		t.Fatal("ownership was not recorded")
	}
	job := *l.job()
	if err := clusterRecoveryImport(context.Background(), l.s, job, job.VMs[0]); err != nil {
		t.Fatal(err)
	}
	// Core stops before it records the import; the restarted master holds no copy of the record.
	clusterStorageManifestRuntimes.Delete(l.s.dir)
	l.advance()
	if stage := l.stages()[manifestVMA]; stage != protocol.RecoveryStageLeftStopped || l.host.imports != 1 {
		t.Fatalf("stage = %s, imports = %d", stage, l.host.imports)
	}
	record := l.records()[manifestVMA]
	folder := root + "/nex/vms/" + vm.Spec.Folder
	if record.HostID != "master-1" || record.Spec.ID != manifestVMA || record.SourceClusterID != "old-cluster" || record.Spec.NICs[0].MAC != "52:54:00:12:34:56" ||
		record.Layout == nil || record.Layout.Disks[0] != folder+"/disk-0.qcow2" || record.Layout.NVRAM != folder+"/nvram.fd" || record.Layout.TPM != folder+"/tpm.img" {
		t.Fatalf("recovered record = %+v", record)
	}
}

// The owner checks the files of a repository it holds, under its own root, and nothing else:
// another repository's path or another generation is refused, a path outside a VM folder is a
// bad request, and only the master may ask.
func TestRecoveryFilesCheckOnTheOwner(t *testing.T) {
	records := stubFileRecords(t)
	root := t.TempDir()
	lab := newOwnerRecordLab(t, 1, func(string) string { return root })
	member, repo := lab.host("member-1"), lab.repos["member-1"]
	vm := formerLocalVM(t, manifestVMA, repo, root)
	putForeignRecord(t, records, repo, root, vm)
	locked := filepath.Join(root, "nex/vms", vm.Spec.Folder, "disk-0.qcow2")
	setAgentSeam(t, &clusterRecoveryImageLocked, func(_ context.Context, image string) (bool, error) { return image == locked, nil })
	ctx := context.Background()

	read := protocol.RecoveryRecordStep{Step: protocol.RecoveryRecordRead, ClusterID: "cluster-1", StorageID: repo.ID, Generation: repo.Generation}
	if reply, err := readOwnedRecoveryRecord(ctx, member, read); err != nil || reply.Status != protocol.RecoveryRecordOK {
		t.Fatalf("the owner's read = %+v, %v", reply, err)
	}
	gone := repo.ID + "/nex/vms/" + vm.Spec.Folder + "/gone.fd"
	check := protocol.RecoveryRecordStep{Step: protocol.RecoveryFilesCheck, ClusterID: "cluster-1", StorageID: repo.ID, Generation: repo.Generation,
		Paths: []string{vm.Layout.NVRAM, gone}, LockPaths: vm.Layout.Disks}
	reply, err := recoveryFilesCheck(ctx, member, check)
	if err != nil || !slices.Equal(reply.Missing, []string{gone}) || len(reply.Checks) != 1 || reply.Checks[0].Status != "failed" {
		t.Fatalf("the owner's files check = %+v, %v", reply, err)
	}
	if status := lab.stepStatus(lab.master, "member-1", check); status != http.StatusOK {
		t.Fatalf("the files check over the peer route answered %d", status)
	}

	elsewhere := check
	elsewhere.Paths = []string{"repo-other/nex/vms/" + vm.Spec.Folder + "/nvram.fd"}
	unknown := check
	unknown.StorageID = "repo-other"
	stale := check
	stale.Generation = 2
	escape := check
	escape.Paths = []string{repo.ID + "/nex/vms/../../etc/shadow"}
	outside := check
	outside.Paths = []string{repo.ID + "/nex/record.nexrec"}
	for name, c := range map[string]struct {
		step   protocol.RecoveryRecordStep
		status int
	}{
		"another repository's path": {elsewhere, http.StatusNotFound},
		"unknown repository":        {unknown, http.StatusNotFound},
		"another generation":        {stale, http.StatusConflict},
		"a path that climbs out":    {escape, http.StatusBadRequest},
		"a path outside a VM":       {outside, http.StatusBadRequest},
	} {
		if status := lab.stepStatus(lab.master, "member-1", c.step); status != c.status {
			t.Fatalf("%s: the peer route answered %d, want %d", name, status, c.status)
		}
	}
	if status := lab.stepStatus(member, "master-1", check); status != http.StatusForbidden {
		t.Fatalf("a member's files check sent to the master answered %d, want 403", status)
	}
}

// newMemberRecoveryLab is a cluster whose member-1 holds, at root on its local storage, the
// record a lost cluster wrote of the VM it returns, ready to be recovered there.
func newMemberRecoveryLab(t *testing.T, root string, changes ...func(*vmhost.SharedLVMManifestVM)) (*ownerRecordLab, *manifestImportHost, vmhost.SharedLVMManifestVM) {
	t.Helper()
	records := stubFileRecords(t)
	lab := newOwnerRecordLab(t, 1, func(string) string { return root })
	repo := lab.repos["member-1"]
	membership, err := Membership(lab.master)
	if err != nil {
		t.Fatal(err)
	}
	clusterVMMu.Lock()
	state, err := loadClusterVMs(lab.master)
	if err == nil {
		inventory := state.Inventory["member-1"]
		inventory.Generation, inventory.ObservedAt = membership.Generation, time.Now().UTC()
		inventory.Networks = []protocol.NetworkRegistration{{ID: "net-lan", ClusterID: "cluster-1", HostID: "member-1", Name: "LAN", Kind: "bridge", Source: "br0"}}
		state.Inventory["member-1"] = inventory
		err = saveClusterVMs(lab.master, state)
	}
	clusterVMMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	host := &manifestImportHost{storage: []protocol.StorageRegistration{repo}, defined: map[string]protocol.VMCreateSpec{}, ops: map[string]string{}, staged: map[string]int{}}
	setAgentSeam(t, &clusterVMMigrateNative, clusterVMMigrateHost(host))
	setAgentSeam(t, &clusterRecoveryHostAnswers, func(context.Context, string) (bool, error) { return false, nil })
	setAgentSeam(t, &clusterRecoveryImageLocked, func(context.Context, string) (bool, error) { return false, nil })
	vm := formerLocalVM(t, manifestVMA, repo, root)
	for _, change := range changes {
		change(&vm)
	}
	putForeignRecord(t, records, repo, root, vm)
	return lab, host, vm
}

// A files check the owner refuses for good fails its VM with the owner's reason, so the job
// finishes; an owner that is silent, busy or ahead of the master's view is asked again. Neither
// takes the VM. The preflight says to check again only for the second.
func TestRecoveryFilesCheckFailsAVMOnlyOnADefiniteRefusal(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*ownerRecordLab, *protocol.RecoveryRecordStep)
		reply  error
		reason string
		final  bool
	}{
		"not its repository": {change: func(_ *ownerRecordLab, step *protocol.RecoveryRecordStep) { step.StorageID = "repo-elsewhere" }, reason: "keeps no recovery record for this storage", final: true},
		"invalid step": {change: func(_ *ownerRecordLab, step *protocol.RecoveryRecordStep) {
			step.Paths = append(step.Paths, ownerRepoID+"/etc/passwd")
		}, reason: "not a file of a VM folder", final: true},
		"no record kept": {change: func(*ownerRecordLab, *protocol.RecoveryRecordStep) {
			clusterFileRecordLocation = func(protocol.StorageRegistration) (vmhost.FileRecoveryLocation, error) {
				return vmhost.FileRecoveryLocation{}, vmhost.ErrFileRecoverySystemVolume
			}
		}, reason: "storage on the system data volume keeps no recovery record. Check that storage, or restore the VM from a backup.", final: true},
		"another generation": {change: func(_ *ownerRecordLab, step *protocol.RecoveryRecordStep) { step.Generation++ }, reason: "has changed"},
		"silent":             {change: func(lab *ownerRecordLab, _ *protocol.RecoveryRecordStep) { lab.powerOff("member-1") }, reason: "could not check the files"},
		"timeout":            {reply: context.DeadlineExceeded, reason: "did not answer in time"},
		"unavailable":        {reply: clusterRecoveryStepRefusal{status: http.StatusServiceUnavailable, reason: "try again"}, reason: "try again"},
		"another master":     {reply: clusterRecoveryStepRefusal{status: http.StatusForbidden, reason: "only the cluster master"}, reason: "only the cluster master"},
	} {
		t.Run(name, func(t *testing.T) {
			lab, host, _ := newMemberRecoveryLab(t, t.TempDir())
			call := clusterRecoveryRecordCall
			setAgentSeam(t, &clusterRecoveryRecordCall, func(ctx context.Context, s *Store, to string, step protocol.RecoveryRecordStep) ([]byte, error) {
				if step.Step == protocol.RecoveryFilesCheck {
					if c.reply != nil {
						return nil, c.reply
					}
					location := clusterFileRecordLocation
					c.change(lab, &step)
					defer func() {
						lab.powerOn("member-1")
						clusterFileRecordLocation = location
					}()
				}
				return call(ctx, s, to, step)
			})
			ctx := context.Background()
			plan := recoveryPlan(false, manifestVMA)
			_, preflight, err := clusterRecoveryPreflight(ctx, lab.master, plan)
			if err != nil {
				t.Fatal(err)
			}
			detail := failedCheck(preflightVM(t, preflight, manifestVMA), "Disks and firmware")
			if !strings.Contains(detail, c.reason) || strings.Contains(detail, "Check again once it answers.") == c.final {
				t.Fatalf("preflight = %q", detail)
			}

			job := protocol.RecoveryJob{ID: "job-1", ClusterID: "cluster-1", State: protocol.RecoveryJobRunning, Plan: plan, PoweredOffHosts: []string{"delta"}, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
				VMs: []protocol.RecoveryJobVM{{VMID: manifestVMA, Name: "Recovered", HostID: "member-1", Stage: protocol.RecoveryStagePending}}}
			if err := saveClusterRecovery(lab.master, &job); err != nil {
				t.Fatal(err)
			}
			wantState, wantStage := protocol.RecoveryJobRunning, protocol.RecoveryStagePending
			if c.final {
				wantState, wantStage = protocol.RecoveryJobFinished, protocol.RecoveryStageFailed
			}
			for range 2 {
				advanceClusterRecovery(ctx, lab.master)
				got, err := LoadClusterRecovery(lab.master)
				if err != nil || got.State != wantState || got.VMs[0].Stage != wantStage || !strings.Contains(got.VMs[0].Error, c.reason) {
					t.Fatalf("job = %+v, %v; want %s and %s", got, err, wantState, wantStage)
				}
			}
			clusterVMMu.Lock()
			state, err := loadClusterVMs(lab.master)
			clusterVMMu.Unlock()
			if _, taken := state.VMs[manifestVMA]; err != nil || taken || host.imports != 0 {
				t.Fatalf("the VM was taken: %v, %d imports, %v", taken, host.imports, err)
			}
		})
	}
}

// A VM whose record also names storage this cluster has not registered fails with that reason; it
// is never waited for.
func TestRecoveryFailsAVMWhoseRecordCannotBeUsed(t *testing.T) {
	lab, _, vm := newMemberRecoveryLab(t, t.TempDir(), func(vm *vmhost.SharedLVMManifestVM) {
		gone := fileRecordStorage()
		gone.ID = "repo-gone"
		vm.Repositories = append(vm.Repositories, clusterStorageManifestRepository(gone))
	})
	ctx := context.Background()
	plan := recoveryPlan(false, vm.Spec.ID)
	job := protocol.RecoveryJob{ID: "job-1", ClusterID: "cluster-1", State: protocol.RecoveryJobRunning, Plan: plan, PoweredOffHosts: []string{"delta"}, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
		VMs: []protocol.RecoveryJobVM{{VMID: vm.Spec.ID, Name: "Recovered", HostID: "member-1", Stage: protocol.RecoveryStagePending}}}
	if err := saveClusterRecovery(lab.master, &job); err != nil {
		t.Fatal(err)
	}
	advanceClusterRecovery(ctx, lab.master)
	got, err := LoadClusterRecovery(lab.master)
	if err != nil || got.State != protocol.RecoveryJobFinished || got.VMs[0].Stage != protocol.RecoveryStageFailed || !strings.Contains(got.VMs[0].Error, "record of this VM cannot be used") {
		t.Fatalf("job = %+v, %v", got, err)
	}
}

// The master lists the record a lost cluster left on a member's local storage under that host,
// checks the VM's files and disk locks on it, places the VM there, and shows the record
// unreachable, naming the host, while that host does not answer.
func TestRecoveryOfAMemberLocalRecordGoesThroughItsOwner(t *testing.T) {
	root := t.TempDir()
	lab, _, vm := newMemberRecoveryLab(t, root)
	repo := lab.repos["member-1"]
	locked := map[string]bool{}
	setAgentSeam(t, &clusterRecoveryImageLocked, func(_ context.Context, image string) (bool, error) { return locked[image], nil })
	ctx := context.Background()
	name := memberHostName(lab.master, "member-1")

	discovery, err := clusterRecoveryDiscover(ctx, lab.master, protocol.RecoveryPlan{})
	if err != nil {
		t.Fatal(err)
	}
	listed := slices.IndexFunc(discovery.Repositories, func(r protocol.RecoveryRepository) bool { return r.ID == repo.ID })
	if listed < 0 || discovery.Repositories[listed].HostID != "member-1" || discovery.Repositories[listed].HostName != name || discovery.Repositories[listed].Record != protocol.RecoveryRecordOK {
		t.Fatalf("repositories = %+v", discovery.Repositories)
	}
	if len(discovery.VMs) != 1 || discovery.VMs[0].VMID != manifestVMA {
		t.Fatalf("VMs = %+v", discovery.VMs)
	}

	plan := recoveryPlan(false, manifestVMA)
	preflight := func() protocol.RecoveryPreflightVM {
		t.Helper()
		_, out, err := clusterRecoveryPreflight(ctx, lab.master, plan)
		if err != nil || len(out.VMs) != 1 {
			t.Fatalf("preflight = %+v, %v", out, err)
		}
		return out.VMs[0]
	}
	nvram := filepath.Join(root, "nex/vms", vm.Spec.Folder, "nvram.fd")
	if err := os.Rename(nvram, nvram+".gone"); err != nil {
		t.Fatal(err)
	}
	if a := preflight(); a.Ready || !strings.Contains(failedCheck(a, "Disks and firmware"), "nvram.fd") {
		t.Fatalf("a VM whose firmware file is missing on the owner = %+v", a)
	}
	if err := os.Rename(nvram+".gone", nvram); err != nil {
		t.Fatal(err)
	}
	locked[filepath.Join(root, "nex/vms", vm.Spec.Folder, "disk-0.qcow2")] = true
	if a := preflight(); a.Ready || !strings.Contains(failedCheck(a, "Disk locks"), "still open") {
		t.Fatalf("a VM whose disk a guest holds open on the owner = %+v", a)
	}
	clear(locked)
	if a := preflight(); !a.Ready || a.HostID != "member-1" || len(a.HostChoices) != 1 || a.HostChoices[0].ID != "member-1" {
		t.Fatalf("recoverable VM on the member's storage = %+v", a)
	}

	lab.powerOff("member-1")
	discovery, err = clusterRecoveryDiscover(ctx, lab.master, protocol.RecoveryPlan{StorageIDs: []string{repo.ID}})
	if err != nil {
		t.Fatal(err)
	}
	if r := discovery.Repositories; len(r) != 1 || r[0].Record != protocol.RecoveryRecordUnreachable || !strings.Contains(r[0].Detail, "host "+name) || !strings.Contains(r[0].Detail, "does not answer") {
		t.Fatalf("the record of a silent owner = %+v", r)
	}
	if a := preflight(); a.Ready {
		t.Fatalf("a VM whose owner is silent = %+v", a)
	}
}

// A VM on the ZFS pool of a member that stopped answering goes, in place, to the host that has
// imported that pool since, and only there: never while the old host answers or a guest holds
// the disk open on the new one, and never to a host that holds the repository ID over another
// pool.
func TestRecoveryMovesAVMOnASilentMembersPoolToTheHostThatImportedIt(t *testing.T) {
	for _, imported := range []string{"tank", "other"} {
		t.Run(imported, func(t *testing.T) {
			ctx := context.Background()
			l := newMigrateLabOf(t, 2, "member-1", "stopped")
			stubFileRecords(t)
			localRecordLocations(t)
			stubFileAbsent(t, func(string) bool { return false })
			locked := map[string]bool{}
			setAgentSeam(t, &clusterRecoveryImageLocked, func(_ context.Context, image string) (bool, error) { return locked[image], nil })
			root := t.TempDir()
			pool := func(host, guid string) protocol.StorageRegistration {
				repo := vmhost.ZFSProvisionStorage("repo-zfs", "cluster-1", host, "Tank")
				repo.Generation, repo.Path, repo.Identity = 1, root, zfsBacking(guid, "dataset-"+guid)
				repo.Capabilities = protocol.StorageCapabilities{VMDisk: true, EligibleHostIDs: []string{host}}
				repo.Access = protocol.StorageAccess{Status: "healthy", Readable: true, Writable: true}
				return repo
			}
			recorded := map[string]protocol.StorageRegistration{"member-1": pool("member-1", "tank"), "member-2": pool("member-2", imported)}
			for host, repo := range recorded {
				writeAppliedClusterStorage(t, l.host(host), repo)
			}
			l.libvirt.storage = recorded["member-1"]
			record := l.record()
			record.Spec.Disks[0].StorageID = "repo-zfs"
			writeClusterVMRecord(t, l.master, record)
			membership, err := Membership(l.master)
			if err != nil {
				t.Fatal(err)
			}
			// Each member reports its pool among its recorded storage, and the owner its VM's layout there.
			disk := root + "/nex/vms/" + labVMAFolder + "/disk-0.qcow2"
			layout := vmhost.MigrationLayout{Spec: record.Spec, Disks: []string{disk}, DiskChains: [][]string{{disk}}, Targets: []string{"vda"}, MediaTarget: "sda", DriversTarget: "sdb"}
			for host, repo := range recorded {
				inventory := clusterVMInventory{HostID: host, Generation: membership.Generation, RecordedStorage: []protocol.StorageRegistration{repo}}
				if host == "member-1" {
					inventory.VMs, inventory.Observed, inventory.Layouts = []protocol.VMCreateSpec{record.Spec}, map[string]string{labVMA: "shut off"}, map[string]vmhost.MigrationLayout{labVMA: layout}
				}
				if err := recordClusterVMInventory(l.master, membership, inventory); err != nil {
					t.Fatal(err)
				}
			}
			l.powerOff("member-1")
			plan := func() protocol.RecoveryPreflightVM {
				t.Helper()
				clusterVMMu.Lock()
				state, err := loadClusterVMs(l.master)
				clusterVMMu.Unlock()
				if err != nil {
					t.Fatal(err)
				}
				v := &clusterRecoveryView{s: l.master, state: state, answers: map[string]bool{},
					run: &clusterStorageImport{membership: membership, vms: map[string]int{}, dedicated: map[string]int{}}}
				found, ok := v.memberVMs(ctx)[labVMA]
				if !ok {
					t.Fatalf("the VMs of the silent member = %+v", v.members)
				}
				var planned clusterRecoveryPlanned
				v.planMember(ctx, &planned, protocol.RecoveryVMChoice{VMID: labVMA}, found)
				return planned.public
			}

			// The record member-2 keeps of its pool lists member-1's VM until it moves, when that is
			// the pool member-1 recorded it on, and only then.
			formerRecord, err := buildClusterStorageManifest(l.master, recorded["member-1"], nil, nil, nil, nil)
			if err != nil || len(formerRecord.VMs) != 1 {
				t.Fatalf("the silent member's record = %+v, %v", formerRecord.VMs, err)
			}
			importedRecord, err := buildClusterStorageManifest(l.master, recorded["member-2"], &formerRecord, nil, nil, nil)
			if listed := slices.ContainsFunc(importedRecord.VMs, func(vm vmhost.SharedLVMManifestVM) bool { return vm.Spec.ID == labVMA }); err != nil || listed != (imported == "tank") {
				t.Fatalf("member-2's record of its pool = %+v, %v", importedRecord.VMs, err)
			}
			if imported == "other" {
				if p := plan(); !strings.Contains(failedCheck(p, "Host"), "only host") {
					t.Fatalf("a VM whose pool no other host imported = %+v", p)
				}
				if result := l.moveConfirmedOff("move-1", "member-2"); result.Status != "failed" || l.record().HostID != "member-1" {
					t.Fatalf("a move onto another pool under the same ID = %+v", result)
				}
				return
			}
			p := plan()
			if p.HostID != "member-2" {
				t.Fatalf("plan = %+v", p)
			}
			for _, check := range p.Checks {
				if check.Status == "failed" {
					t.Fatalf("a failed check for a VM on an imported pool: %+v", check)
				}
			}
			locked[disk] = true
			if p := plan(); !strings.Contains(failedCheck(p, "Disk locks"), "still open") {
				t.Fatalf("a VM whose disk a guest holds open on the new host = %+v", p)
			}
			job := protocol.RecoveryJob{ID: "job-1"}
			vm := protocol.RecoveryJobVM{VMID: labVMA, Name: "Shared guest", HostID: "member-2", OwnerHostID: "member-1"}
			if err := clusterRecoveryProveVM(ctx, l.master, job, vm); err == nil {
				t.Fatal("the proof passed while a guest holds the disk open")
			}
			clear(locked)
			call := clusterRecoveryRecordCall
			for status, wait := range map[int]bool{http.StatusNotFound: false, http.StatusServiceUnavailable: true} {
				clusterRecoveryRecordCall = func(context.Context, *Store, string, protocol.RecoveryRecordStep) ([]byte, error) {
					return nil, clusterRecoveryStepRefusal{status: status, reason: "refused"}
				}
				err := clusterRecoveryProveVM(ctx, l.master, job, vm)
				clusterRecoveryRecordCall = call
				if err == nil || errors.Is(err, errClusterRecoveryWait) != wait {
					t.Fatalf("proof when the new host answers the files check with %d = %v", status, err)
				}
			}
			l.powerOn("member-1")
			if err := clusterRecoveryProveVM(ctx, l.master, job, vm); err == nil || !strings.Contains(err.Error(), "not powered off") {
				t.Fatalf("proof with an answering owner = %v", err)
			}
			l.powerOff("member-1")
			if err := clusterRecoveryProveVM(ctx, l.master, job, vm); err != nil {
				t.Fatal(err)
			}
			if err := clusterRecoveryTake(ctx, l.master, job, vm); err != nil {
				t.Fatal(err)
			}
			got := l.record()
			if got.HostID != "member-2" || got.Spec.Disks[0].StorageID != "repo-zfs" || got.LastMigration == nil || got.LastMigration.Status != "succeeded" ||
				got.PendingMigration == nil || got.PendingMigration.Copy != nil || got.Layout == nil || got.Layout.Disks[0] != disk {
				t.Fatalf("relocated record = %+v", got)
			}
			if l.libvirt.called("member-2:import") != 1 || l.libvirt.called("member-1:import") != 0 {
				t.Fatalf("relocation steps = %v", l.libvirt.calls)
			}
		})
	}
}

// A cluster-scoped ZFS repository has one ID and a pool, with its own record, on each host. One
// ID in the plan reads every host's record; a host whose pool is unreachable is shown as such,
// does not hide the others' VMs, and is the host a VM that also lies there waits for.
func TestRecoveryReadsEveryHostOfAZFSRepositoryUnderOneID(t *testing.T) {
	ctx := context.Background()
	records := stubFileRecords(t)
	roots := map[string]string{"member-1": t.TempDir(), "member-2": t.TempDir()}
	lab := newOwnerRecordLab(t, 2, func(host string) string { return roots[host] })
	localRecordLocations(t)
	setAgentSeam(t, &clusterRecoveryHostAnswers, func(context.Context, string) (bool, error) { return false, nil })
	setAgentSeam(t, &clusterRecoveryImageLocked, func(context.Context, string) (bool, error) { return false, nil })
	pools := map[string]protocol.StorageRegistration{}
	for host := range roots {
		root := t.TempDir()
		pool := vmhost.ZFSProvisionStorage("repo-zfs", "cluster-1", host, "Tank")
		pool.Generation, pool.Path, pool.Identity = 1, root, zfsBacking("pool-"+host, "dataset-"+host)
		pool.Capabilities = protocol.StorageCapabilities{VMDisk: true, EligibleHostIDs: []string{host}}
		pool.Access = protocol.StorageAccess{Status: "healthy", Readable: true, Writable: true}
		pools[host] = pool
		writeAppliedClusterStorage(t, lab.host(host), pool)
		lab.reportRecorded(host, lab.repos[host], pool)
	}
	first := formerLocalVM(t, manifestVMA, pools["member-1"], pools["member-1"].Path)
	putForeignRecord(t, records, pools["member-1"], pools["member-1"].Path, first)
	// The second VM lies on member-2's local storage and on its pool.
	second := formerLocalVM(t, manifestVMB, lab.repos["member-2"], roots["member-2"])
	second.Repositories = append(second.Repositories, clusterStorageManifestRepository(pools["member-2"]))
	putForeignRecord(t, records, lab.repos["member-2"], roots["member-2"], second)
	putForeignRecord(t, records, pools["member-2"], pools["member-2"].Path, second)

	discover := func(ids ...string) (map[string]string, map[string]protocol.RecoveryVM) {
		t.Helper()
		out, err := clusterRecoveryDiscover(ctx, lab.master, protocol.RecoveryPlan{StorageIDs: ids})
		if err != nil {
			t.Fatal(err)
		}
		hosts, vms := map[string]string{}, map[string]protocol.RecoveryVM{}
		for _, repo := range out.Repositories {
			if repo.ID == "repo-zfs" {
				hosts[repo.HostID] = repo.Record
			}
		}
		for _, vm := range out.VMs {
			vms[vm.VMID] = vm
		}
		return hosts, vms
	}
	hosts, vms := discover("repo-zfs")
	if len(hosts) != 2 || hosts["member-1"] != protocol.RecoveryRecordOK || hosts["member-2"] != protocol.RecoveryRecordOK || len(vms) != 2 {
		t.Fatalf("records of both hosts = %v, VMs %+v", hosts, vms)
	}

	plan := recoveryPlan(false, manifestVMA, manifestVMB)
	plan.StorageIDs = []string{"repo-zfs"}
	if err := plan.Valid(); err != nil {
		t.Fatal(err)
	}
	_, preflight, err := clusterRecoveryPreflight(ctx, lab.master, plan)
	if err != nil {
		t.Fatal(err)
	}
	for id, host := range map[string]string{manifestVMA: "member-1", manifestVMB: "member-2"} {
		if vm := preflightVM(t, preflight, id); failedCheck(vm, "Recovery record") != "" || failedCheck(vm, "Storage") != "" || len(vm.HostChoices) != 1 || vm.HostChoices[0].ID != host {
			t.Fatalf("preflight of the VM on %s = %+v", host, vm)
		}
	}
	duplicate := plan
	duplicate.StorageIDs = []string{"repo-zfs", "repo-zfs"}
	if duplicate.Valid() == nil || (protocol.RecoveryPlan{StorageIDs: duplicate.StorageIDs}).ValidDiscovery() == nil {
		t.Fatal("a plan that repeats a repository ID was accepted")
	}

	lost := pools["member-2"]
	lost.Access = protocol.StorageAccess{Status: "unavailable"}
	lab.reportRecorded("member-2", lab.repos["member-2"], lost)
	hosts, vms = discover("repo-zfs", ownerRepoID)
	if hosts["member-1"] != protocol.RecoveryRecordOK || hosts["member-2"] != protocol.RecoveryRecordUnreachable || vms[manifestVMA].Status != protocol.RecoveryVMReady {
		t.Fatalf("records with one host's pool unreachable = %v, VMs %+v", hosts, vms)
	}
	if vm := vms[manifestVMB]; vm.Status != protocol.RecoveryVMUnknown || !strings.Contains(vm.NextAction, "host "+memberHostName(lab.master, "member-2")) {
		t.Fatalf("a VM waiting for member-2's pool = %+v", vm)
	}
}
