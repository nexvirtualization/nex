// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/nexupdate"
	"github.com/nexvirtualization/nex/internal/protocol"
)

func hostPowerCommand(s *Store, id, host, action string) protocol.Command {
	return protocol.Command{OperationID: id, Kind: "cluster-host-power", Cluster: &protocol.ClusterCommand{
		RequestID: id, PowerExpiresAt: time.Now().Add(protocol.HostPowerAdmissionWindow), Action: "host-power", Membership: protocol.ClusterMembership{MasterHostID: s.State.HostID},
		MemberHostID: host, Power: &protocol.HostPowerRequest{Action: action, ConfirmedHostID: host},
	}}
}

func markLabHostPowerCompatible(t *testing.T, hosts []*Store) {
	t.Helper()
	for _, host := range hosts {
		if err := os.WriteFile(filepath.Join(host.dir, nexupdate.HostPowerStateMarker), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestClusterHostPowerMoveHonorsPolicy(t *testing.T) {
	l := newEvacuationEngineLab(t, 2, "member-1", map[string]string{labVMA: "running"})
	markLabHostPowerCompatible(t, l.hosts)
	ctx := context.Background()
	s := l.master
	ha := protocol.ClusterHA{Enabled: true, Policies: []protocol.HAPolicy{{
		ID: "continuity", Name: "Continuity", VMIDs: []string{labVMA},
		Return:    protocol.HAReturn{Mode: protocol.HAReturnAsk, AfterMinutes: 5},
		Placement: protocol.HAPlacement{AvoidHostIDs: []string{"master-1"}},
		Limits:    protocol.HALimits{MaxActionsPerHour: 4},
	}}}
	editPeerState(t, s, func(state *clusterPeerState) { state.Membership.HA = &ha })
	t.Cleanup(func() { hostPowerTarget = callHostPowerTarget })
	hostPowerTarget = func(_ context.Context, _ *Store, member protocol.ClusterMember, _ *protocol.HostPower, _ hostPowerTargetMode) (hostPowerTargetStatus, error) {
		status := hostPowerTargetStatus{BootID: "boot-" + member.HostID, VMsKnown: true}
		if l.libvirt.state(member.HostID, labVMA) == "running" {
			status.Running = []string{labVMA}
		}
		return status, nil
	}
	cmd := hostPowerCommand(s, "power-0001", "member-1", "reboot")
	if result := executeClusterHostPower(ctx, s, cmd); result.Status != "succeeded" {
		t.Fatal(result)
	}
	advanceClusterHostPower(ctx, s)
	m := memberRow(t, s, "member-1")
	if !m.Maintenance || m.Power.Stage != "move" {
		t.Fatalf("the running VM was not planned: %+v", m)
	}
	records := l.advanceUntil("the HA-policy placement and return record", func(vms map[string]clusterVMRecord) bool {
		r := vms[labVMA]
		return r.HostID == "member-2" && r.PendingMigration == nil && r.Evacuation != nil && !r.Evacuation.PowerDrain
	})
	ob := records[labVMA].Evacuation
	if ob.OriginHostID != "member-1" || ob.Returning || l.libvirt.state("member-2", labVMA) != "running" {
		t.Fatalf("policy return or running state was lost: %+v", ob)
	}
	advanceClusterHostPower(ctx, s)
	if m := memberRow(t, s, "member-1"); m.Power.Stage != "drain" {
		t.Fatalf("the move was not followed by the graceful drain: %+v", m.Power)
	}
}

func TestClusterHostPowerLeavesVMWithoutHAPolicyForGracefulShutdown(t *testing.T) {
	l := newEvacuationEngineLab(t, 1, "member-1", map[string]string{labVMA: "running"})
	ctx := context.Background()
	oldTarget := hostPowerTarget
	t.Cleanup(func() { hostPowerTarget = oldTarget })
	hostPowerTarget = func(_ context.Context, _ *Store, member protocol.ClusterMember, _ *protocol.HostPower, _ hostPowerTargetMode) (hostPowerTargetStatus, error) {
		status := hostPowerTargetStatus{BootID: "boot-" + member.HostID, VMsKnown: true}
		if member.HostID == "member-1" {
			status.Running = []string{labVMA}
		}
		return status, nil
	}
	cmd := hostPowerCommand(l.master, "power-0002", "member-1", "reboot")
	if result := executeClusterHostPower(ctx, l.master, cmd); result.Status != "succeeded" {
		t.Fatal(result)
	}
	advanceClusterHostPower(ctx, l.master)
	vm, err := loadClusterVMMigration(l.master, labVMA)
	if err != nil {
		t.Fatal(err)
	}
	if vm.Evacuation != nil || vm.PendingMigration != nil || vm.HostID != "member-1" {
		t.Fatalf("a VM without an HA policy was scheduled to move: %+v", vm)
	}
	advanceClusterHostPower(ctx, l.master)
	if p := memberRow(t, l.master, "member-1").Power; p.Stage != "drain" {
		t.Fatalf("expected graceful drain: %+v", p)
	}
}

func TestClusterHostPowerRecordsStoppedGuestsBeforeDispatch(t *testing.T) {
	const owner = "member-1"
	l := newEvacuationEngineLab(t, 1, owner, map[string]string{labVMA: "running"})
	s := l.master
	ctx := context.Background()
	oldTarget, oldPush := hostPowerTarget, hostPowerPush
	t.Cleanup(func() { hostPowerTarget, hostPowerPush = oldTarget, oldPush })
	targetCalls := 0
	targetBoot := "boot-" + owner
	hostPowerTarget = func(_ context.Context, _ *Store, member protocol.ClusterMember, p *protocol.HostPower, _ hostPowerTargetMode) (hostPowerTargetStatus, error) {
		status := hostPowerTargetStatus{BootID: "boot-" + member.HostID, VMsKnown: true}
		if member.HostID == owner {
			status.BootID = targetBoot
		}
		if p != nil {
			targetCalls++
		}
		if member.HostID == owner && targetCalls > 0 {
			status.Stage, status.DispatchID = "accepted", "power-0003"
		}
		return status, nil
	}
	hostPowerPush = func(_ context.Context, _ *Store, _ time.Duration) error {
		if r := clusterVMRecords(t, s)[labVMA]; r.State != "stopped" || r.HostID != owner {
			t.Fatalf("stopped guest was not recorded before replication: %+v", r)
		}
		membership, err := Membership(s)
		if err != nil {
			t.Fatal(err)
		}
		delayed := clusterVMInventoryOf(t, s, owner)
		delayed.VMs = []protocol.VMCreateSpec{l.record().Spec}
		delayed.Observed = map[string]string{labVMA: "running"}
		if err := recordClusterVMInventory(s, membership, delayed); err != nil {
			t.Fatal(err)
		}
		if r := clusterVMRecords(t, s)[labVMA]; r.State != "stopped" {
			t.Fatalf("a delayed report revived the drained guest in Core: %+v", r)
		}
		return nil
	}
	cmd := hostPowerCommand(s, "power-0003", owner, "shutdown")
	if result := executeClusterHostPower(ctx, s, cmd); result.Status != "succeeded" {
		t.Fatal(result)
	}
	for range 4 {
		advanceClusterHostPower(ctx, s)
	}
	if p := memberRow(t, s, owner).Power; p.Stage != "waiting" || targetCalls != 1 {
		t.Fatalf("dispatch did not finish: %+v, %d calls", p, targetCalls)
	}
	// A captured report can arrive even after a new boot has cleared maintenance.
	stale := clusterVMInventoryOf(t, s, owner)
	stale.VMs = []protocol.VMCreateSpec{l.record().Spec}
	stale.Observed = map[string]string{labVMA: "running"}
	targetBoot = "boot-after-shutdown"
	advanceClusterHostPower(ctx, s)
	completed := memberRow(t, s, owner)
	if completed.Power.Stage != "complete" || completed.Power.InventoryFence == "" || completed.Maintenance {
		t.Fatalf("new boot did not fence older inventory: %+v", completed)
	}
	cmd = hostPowerCommand(s, "power-0004", owner, "force-reboot")
	if result := executeClusterHostPower(ctx, s, cmd); result.Status != "succeeded" {
		t.Fatal(result)
	}
	membership, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := recordClusterVMInventory(s, membership, stale); err == nil || !strings.Contains(err.Error(), "predates") {
		t.Fatalf("old inventory survived the reboot and a subsequent admission: %v", err)
	}
	if r := clusterVMRecords(t, s)[labVMA]; r.State != "stopped" {
		t.Fatalf("stale report undid the stopped state after reboot: %+v", r)
	}
	stale.powerFence = completed.Power.InventoryFence
	if err := recordClusterVMInventory(s, membership, stale); err != nil {
		t.Fatalf("fresh post-boot inventory was refused: %v", err)
	}
	if r := clusterVMRecords(t, s)[labVMA]; r.State != "running" {
		t.Fatalf("fresh inventory did not record the guest running again: %+v", r)
	}
}

func TestClusterHostPowerInventoryResumesOverPeerAfterReplica(t *testing.T) {
	ctx := context.Background()
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	setAgentSeam(t, &prepareHostPowerState, func(context.Context, *Store) error { return errHostPowerCompatibility })
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	owner, _ := clusterMemberByID(membership, member.State.HostID)
	p := protocol.HostPower{ID: "power-0001", RequestID: "request-1", BootID: "boot-before-reboot",
		Stage: "complete", InventoryFence: "power-0001",
		Request: protocol.HostPowerRequest{Action: "reboot", ConfirmedHostID: owner.HostID}}
	if err := saveHostPower(master, membership, owner, p, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := publishClusterVMInventory(ctx, member, false, ""); err == nil || !strings.Contains(err.Error(), "predates") {
		t.Fatalf("a publication missing the new fence reached Core: %v", err)
	}
	if err := PushClusterAuthorityReplicas(ctx, master, 5*time.Second); err == nil {
		t.Fatal("the receiver stored host power without compatible boot images")
	}
	if err := os.WriteFile(filepath.Join(member.dir, nexupdate.HostPowerStateMarker), nil, 0600); err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)
	if err := publishClusterVMInventory(ctx, member, false, ""); err != nil {
		t.Fatalf("a fresh publication with the verified fence was refused: %v", err)
	}
}

func TestClusterHostPowerFailedDispatchFencesEarlierInventory(t *testing.T) {
	const owner = "member-1"
	ctx := context.Background()
	lab := newEvacuationEngineLab(t, 1, owner, map[string]string{labVMA: "running"})
	s := lab.master
	oldTarget, oldPush := hostPowerTarget, hostPowerPush
	t.Cleanup(func() { hostPowerTarget, hostPowerPush = oldTarget, oldPush })
	hostPowerPush = func(context.Context, *Store, time.Duration) error { return nil }
	hostPowerTarget = func(_ context.Context, _ *Store, member protocol.ClusterMember, request *protocol.HostPower, _ hostPowerTargetMode) (hostPowerTargetStatus, error) {
		out := hostPowerTargetStatus{BootID: "boot-" + member.HostID, VMsKnown: true}
		if request != nil {
			out.Stage, out.Message = "failed", "systemd refused the action"
		}
		return out, nil
	}
	delayed := clusterVMInventoryOf(t, s, owner)
	delayed.VMs = []protocol.VMCreateSpec{lab.record().Spec}
	delayed.Observed = map[string]string{labVMA: "running"}
	cmd := hostPowerCommand(s, "power-0006", owner, "reboot")
	if result := executeClusterHostPower(ctx, s, cmd); result.Status != "succeeded" {
		t.Fatal(result)
	}
	for range 4 {
		advanceClusterHostPower(ctx, s)
	}
	member := memberRow(t, s, owner)
	if member.Power.Stage != "failed" || member.Power.InventoryFence != cmd.OperationID || member.Maintenance {
		t.Fatalf("failed dispatch did not fence inventory and release maintenance: %+v", member)
	}
	membership, _ := Membership(s)
	if err := recordClusterVMInventory(s, membership, delayed); err == nil || !strings.Contains(err.Error(), "predates") || lab.record().State != "stopped" {
		t.Fatalf("pre-drain inventory was accepted after a same-boot dispatch failure: %v", err)
	}
}

func TestClusterHostPowerRefusesIncompatibleFallbackBeforeAdmission(t *testing.T) {
	ctx := context.Background()
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	oldPrepare := prepareHostPowerState
	t.Cleanup(func() { prepareHostPowerState = oldPrepare })
	prepareHostPowerState = func(_ context.Context, s *Store) error {
		if s.State.HostID == member.State.HostID {
			return errHostPowerCompatibility
		}
		return nil
	}
	cmd := hostPowerCommand(master, "power-0007", master.State.HostID, "force-reboot")
	if result := executeClusterHostPower(ctx, master, cmd); result.Status != "failed" || !strings.Contains(result.Error, "every Core boot slot") {
		t.Fatalf("incompatible fallback did not block admission: %+v", result)
	}
	if memberRow(t, master, master.State.HostID).Power != nil {
		t.Fatal("the incompatible peer admitted a signed power record")
	}
	prepareHostPowerState = func(context.Context, *Store) error { return nil }
	if result := executeClusterHostPower(ctx, master, cmd); result.Status != "succeeded" {
		t.Fatalf("reachable prepared peers refused admission: %+v", result)
	}
}

func TestClusterHostPowerDrainsWhenEveryTargetRefusesCPU(t *testing.T) {
	ctx := context.Background()
	const owner = "master-1"
	l := newEvacuationEngineLab(t, 1, owner, map[string]string{labVMA: "running"})
	markLabHostPowerCompatible(t, l.hosts)
	record := l.record()
	record.Spec.CPU.Model = "host-passthrough"
	writeClusterVMRecord(t, l.master, record)
	ha := protocol.ClusterHA{Enabled: true, Policies: []protocol.HAPolicy{{
		ID: "continuity", Name: "Continuity", VMIDs: []string{labVMA},
		Limits: protocol.HALimits{MaxActionsPerHour: 4}, Return: protocol.HAReturn{Mode: protocol.HAReturnStay},
	}}}
	editPeerState(t, l.master, func(state *clusterPeerState) { state.Membership.HA = &ha })
	oldVendor, oldTarget := clusterMigrationHostVendor, hostPowerTarget
	t.Cleanup(func() { clusterMigrationHostVendor, hostPowerTarget = oldVendor, oldTarget })
	clusterMigrationHostVendor = func(_ context.Context, _ *Store, _ protocol.ClusterMembership, host string) (string, error) {
		if host == owner {
			return "Intel", nil
		}
		return "AMD", nil
	}
	hostPowerTarget = func(_ context.Context, _ *Store, member protocol.ClusterMember, _ *protocol.HostPower, _ hostPowerTargetMode) (hostPowerTargetStatus, error) {
		status := hostPowerTargetStatus{BootID: "boot-" + member.HostID, VMsKnown: true}
		if member.HostID == owner {
			status.Running = []string{labVMA}
		}
		return status, nil
	}
	cmd := hostPowerCommand(l.master, "power-0005", owner, "reboot")
	if result := executeClusterHostPower(ctx, l.master, cmd); result.Status != "succeeded" {
		t.Fatal(result)
	}
	advanceClusterHostPower(ctx, l.master)
	l.advanceUntil("CPU incompatibility to exhaust live-move targets", func(vms map[string]clusterVMRecord) bool {
		record := vms[labVMA]
		return record.LastMigration != nil && record.LastMigration.TargetRefused && record.Evacuation != nil && record.Evacuation.Blocked != ""
	})
	advanceClusterHostPower(ctx, l.master)
	if host := memberRow(t, l.master, owner); host.Power.Stage != "drain" || l.record().HostID != owner {
		t.Fatalf("host power did not fall back to drain: %+v", host.Power)
	}
}

func TestClusterHostPowerBlocksAuthorityTransferUntilDispatchSettles(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	maintenanceMembership(t, s, "master-1", maintenanceMember("master-1", false), maintenanceMember("member-1", false))
	membership, _ := Membership(s)
	member, _ := clusterMemberByID(membership, "member-1")
	p := protocol.HostPower{ID: "power-0001", RequestID: "request-1", BootID: "boot-1", Stage: "dispatch",
		Request: protocol.HostPowerRequest{Action: "force-shutdown", ConfirmedHostID: member.HostID}}
	if err := saveHostPower(s, membership, member, p, time.Time{}); err != nil {
		t.Fatal(err)
	}
	promote := &clusterTransferRecord{OperationID: "promote", Action: "promote", Role: "source", TargetHostID: member.HostID, Frozen: true}
	if err := saveClusterTransfer(s, promote); err == nil || !strings.Contains(err.Error(), "outstanding host power action") {
		t.Fatalf("an in-flight power action did not block promote: %v", err)
	}
	ejectOther := &clusterTransferRecord{OperationID: "eject-other", Action: "eject", Role: "source", TargetHostID: "master-1", Frozen: true}
	if err := saveClusterTransfer(s, ejectOther); err == nil || !strings.Contains(err.Error(), "outstanding host power action") {
		t.Fatalf("an in-flight power action did not block ejecting another host: %v", err)
	}
	// A lost reply leaves the record in dispatch while the host may be off for good; ejecting
	// that host, with eject's own checks, is the way out.
	ejectTarget := &clusterTransferRecord{OperationID: "eject-target", Action: "eject", Role: "source", TargetHostID: member.HostID, Frozen: true}
	if err := saveClusterTransfer(s, ejectTarget); err != nil {
		t.Fatalf("power policy blocked ejecting the silent power target: %v", err)
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	if err == nil {
		state.Transfer = nil
		err = saveClusterPeer(s, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	membership, _ = Membership(s)
	member, _ = clusterMemberByID(membership, "member-1")
	p.Stage = "waiting"
	if err := saveHostPower(s, membership, member, p, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := saveClusterTransfer(s, promote); err == nil || !strings.Contains(err.Error(), "outstanding host power action") {
		t.Fatalf("a host with an accepted shutdown could become master: %v", err)
	}
	eject := &clusterTransferRecord{OperationID: "eject", Action: "eject", Role: "source", TargetHostID: member.HostID, Frozen: true}
	if err := saveClusterTransfer(s, eject); err != nil {
		t.Fatalf("power policy blocked ordinary eject checks for an accepted shutdown: %v", err)
	}
}

func TestClusterHostPowerAsksForSwarmDowntimeWhileAnAppIsBeingRemoved(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	maintenanceMembership(t, s, "master-1", maintenanceMember("master-1", false))
	editPeerState(t, s, func(state *clusterPeerState) {
		state.Membership.Apps = &protocol.ClusterApps{Removals: []protocol.AppRemoval{{Application: protocol.Application{ID: "00000000-0000-4000-8000-000000000001"}}}}
	})
	result := executeClusterHostPower(context.Background(), s, hostPowerCommand(s, "power-0001", "master-1", "reboot"))
	if result.Status != "failed" || !strings.Contains(result.Error, "Swarm scheduling may be interrupted") {
		t.Fatalf("a stack still being removed was stopped without confirmation: %+v", result)
	}
}

func TestClusterHostPowerRefusesNewBackupRunsOnItsHost(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	maintenanceMembership(t, s, "master-1", maintenanceMember("master-1", false), maintenanceMember("member-1", true))
	membership, _ := Membership(s)
	member, _ := clusterMemberByID(membership, "member-1")
	p := protocol.HostPower{ID: "power-0001", RequestID: "request-1", BootID: "boot-1", Stage: "dispatch", HeldMaintenance: true,
		Request: protocol.HostPowerRequest{Action: "shutdown", ConfirmedHostID: member.HostID, AllowSwarmDowntime: true}}
	if err := saveHostPower(s, membership, member, p, time.Time{}); err != nil {
		t.Fatal(err)
	}
	run := func(id, host string) protocol.BackupRun {
		return protocol.BackupRun{OperationID: id, Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1", RepositoryID: "repo-1",
			RecoveryPointID: id, VMID: "vm-1", HostID: host, Stage: "reserved", Status: "pending", CreatedAt: time.Now().UTC()}
	}
	if _, err := ReserveClusterBackupRun(s, run("run-target", "member-1")); !errors.Is(err, ErrBackupConflict) || !strings.Contains(err.Error(), "restarted or shut down") {
		t.Fatalf("a backup started on a host being powered off: %v", err)
	}
	if _, err := ReserveClusterBackupRun(s, run("run-other", "master-1")); err != nil {
		t.Fatalf("a backup on another host was refused: %v", err)
	}
}

func TestClusterHostPowerDrainsManagedAndUnmanagedGuests(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	writeAppliedClusterVMSpec(t, s, *clusterVMTestSpec(labVMA, s.State.HostID))
	fakeDir := t.TempDir()
	t.Setenv("PATH", fakeDir)
	log := filepath.Join(fakeDir, "virsh-call")
	t.Setenv("NEX_TEST_VIRSH_LOG", log)
	t.Setenv("NEX_TEST_MANAGED_VM", labVMA)
	script := `#!/bin/sh
case "$*" in
  "--connect qemu:///system shutdown "*) printf '%s' "$4" > "$NEX_TEST_VIRSH_LOG" ;;
  *list*) printf '%s\n' "$NEX_TEST_MANAGED_VM" ;;
  *) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(fakeDir, "virsh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	guests := &stepGuests{running: map[string]bool{labVMA: true, labVMB: true}}
	setAgentSeam(t, &clusterUpdateGuestOps, func(*Store) ClusterUpdateGuests { return guests })
	out, err := drainHostPowerGuests(context.Background(), s, "power-0001", hostPowerTargetStatus{})
	if err != nil || out.Message != "" || !slices.Equal(guests.shutdown, []string{labVMA}) {
		t.Fatalf("guest drain = %+v, %v, managed VM calls = %v", out, err, guests.shutdown)
	}
	if got, err := os.ReadFile(log); err != nil || string(got) != labVMB {
		t.Fatalf("unmanaged guest was not shut down through writable libvirt: %q, %v", got, err)
	}
}

func TestClusterHostPowerResumesWithoutController(t *testing.T) {
	ctx := context.Background()
	s := peerStore(t, "master-1", "cluster-1")
	maintenanceMembership(t, s, "master-1", maintenanceMember("master-1", false))
	t.Cleanup(func() { hostPowerTarget, hostPowerPush = callHostPowerTarget, pushReplicasWaitingForBusyWithin })
	const id = "power-0001"
	status := hostPowerTargetStatus{BootID: "boot-1", VMsKnown: true, Running: []string{"guest-1"}}
	var requests []string
	var unreachable bool
	replicateErr := errors.New("replica unavailable")
	hostPowerPush = func(context.Context, *Store, time.Duration) error { return replicateErr }
	hostPowerTarget = func(_ context.Context, _ *Store, _ protocol.ClusterMember, p *protocol.HostPower, _ hostPowerTargetMode) (hostPowerTargetStatus, error) {
		if unreachable {
			return hostPowerTargetStatus{}, errors.New("target disappeared")
		}
		if p == nil {
			return status, nil
		}
		requests = append(requests, p.Stage)
		if !p.HeldMaintenance || p.BootID != status.BootID {
			t.Fatalf("unfenced request: %+v", p)
		}
		if p.Stage == "drain" {
			return status, nil
		}
		if len(status.Running) != 0 {
			t.Fatal("a running VM reached dispatch")
		}
		status.DispatchID, status.Stage = id, "accepted"
		return status, nil
	}
	cmd := hostPowerCommand(s, id, s.State.HostID, "reboot")
	if result := executeClusterHostPower(ctx, s, cmd); result.Status != "succeeded" {
		t.Fatal(result)
	}
	s = &Store{dir: s.dir, State: s.State}
	read := func() protocol.ClusterMember { return memberRow(t, s, s.State.HostID) }
	if m := read(); m.Power.Stage != "plan" || !m.Maintenance {
		t.Fatalf("no durable drain after restarting the worker: %+v", m)
	}
	advance := func() { advanceClusterHostPower(ctx, s) }
	advance()
	advance()
	advance()
	if m := read(); m.Power.Stage != "drain" || len(requests) != 0 {
		t.Fatalf("a failed replica push did not hold the drain: %+v, %v", m, requests)
	}
	replicateErr = nil
	advance()
	status.Running = nil
	advance()
	advance()
	advance()
	if m := read(); m.Power.Stage != "waiting" || !m.Maintenance || !slices.Equal(requests, []string{"drain", "dispatch"}) {
		t.Fatalf("power progress: %+v, requests %v", m, requests)
	}
	if result := executeClusterHostPower(ctx, s, cmd); result.Status != "succeeded" {
		t.Fatalf("replay failed: %+v", result)
	}
	unreachable = true
	advance()
	if m := read(); m.Power.Stage != "waiting" || !m.Maintenance {
		t.Fatalf("the unreachable target was treated as complete: %+v", m)
	}
	unreachable = false
	status.BootID = "boot-2"
	advance()
	if m := read(); m.Power.Stage != "complete" || m.Maintenance || len(requests) != 2 {
		t.Fatalf("did not recover after reboot: %+v, %v", m, requests)
	}
}

func TestClusterHostPowerOrderlyWaitsForGuestsAndAppStop(t *testing.T) {
	ctx := context.Background()
	s := peerStore(t, "master-1", "cluster-1")
	maintenanceMembership(t, s, "master-1", maintenanceMember("master-1", false))
	setClusterVMAutostartBootID(t, "11111111-2222-3333-4444-555555555555")
	oldActuate, oldStop, oldGuests := hostPowerActuate, hostPowerStopApps, clusterUpdateGuestOps
	t.Cleanup(func() {
		hostPowerActuate, hostPowerStopApps, clusterUpdateGuestOps = oldActuate, oldStop, oldGuests
	})
	guests := &stepGuests{running: map[string]bool{"guest": true}}
	clusterUpdateGuestOps = func(*Store) ClusterUpdateGuests { return guests }
	var appsStops, actuations int
	hostPowerStopApps = func(context.Context) (func() error, func(), error) {
		appsStops++
		return nil, nil, errors.New("Docker stop failed")
	}
	hostPowerActuate = func(context.Context, string) error { actuations++; return nil }
	bootID, _ := clusterVMAutostartBootID()
	membership, _ := Membership(s)
	member, _ := clusterMemberByID(membership, s.State.HostID)
	p := protocol.HostPower{ID: "power-0001", RequestID: "request-1", BootID: bootID, Stage: "dispatch", HeldMaintenance: true,
		Request: protocol.HostPowerRequest{Action: "shutdown", ConfirmedHostID: s.State.HostID}}
	if err := saveHostPower(s, membership, member, p, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if out, err := localHostPower(ctx, s, s.State.HostID, &p, false); err != nil || len(out.Running) != 1 || appsStops != 0 || actuations != 0 {
		t.Fatalf("running guest reached app stop or dispatch: %+v, %v", out, err)
	}
	guests.running["guest"] = false
	if out, err := localHostPower(ctx, s, s.State.HostID, &p, false); err != nil || out.Stage != "failed" || appsStops != 1 || actuations != 0 {
		t.Fatalf("failed app stop did not hold dispatch: %+v, %v", out, err)
	}
	var released bool
	hostPowerStopApps = func(context.Context) (func() error, func(), error) {
		editPeerState(t, s, func(state *clusterPeerState) {
			state.Transfer = &clusterTransferRecord{OperationID: "transfer-1", Role: "source", Frozen: true}
		})
		return func() error {
			t.Fatal("a stale authority persisted the app hold")
			return nil
		}, func() { released = true }, nil
	}
	if _, err := localHostPower(ctx, s, s.State.HostID, &p, false); err == nil || !released || actuations != 0 {
		t.Fatalf("authority changed during Docker stop: %v, app hold released = %t, dispatches = %d", err, released, actuations)
	}
	editPeerState(t, s, func(state *clusterPeerState) { state.Transfer = nil })
	// Docker outlasts the master's wait for the answer: the dispatch still finishes, so the
	// application engine is not started again only to be stopped on the retry.
	waiting, gaveUp := context.WithCancel(ctx)
	hostPowerStopApps = func(context.Context) (func() error, func(), error) {
		appsStops++
		gaveUp()
		return func() error { return nil }, func() { t.Fatal("the app hold was released after Docker stopped") }, nil
	}
	// Systemd is asked with its own time to answer, not what the steps before it left of theirs.
	hostPowerActuate = func(ctx context.Context, _ string) error {
		if deadline, ok := ctx.Deadline(); ctx.Err() != nil || !ok || time.Until(deadline) > 30*time.Second {
			t.Fatal("power was not dispatched under its own limit")
		}
		actuations++
		return nil
	}
	if out, err := localHostPower(waiting, s, s.State.HostID, &p, false); err != nil || out.Stage != "accepted" || appsStops != 2 || actuations != 1 {
		t.Fatalf("quiescent host did not dispatch once: %+v, %v", out, err)
	}
	if out, err := localHostPower(ctx, s, s.State.HostID, &p, false); err != nil || out.Stage != "accepted" || appsStops != 2 || actuations != 1 {
		t.Fatalf("the master's retry did not read the receipt: %+v, %v", out, err)
	}
}

func TestClusterHostPowerForceDispatchSurvivesLostReply(t *testing.T) {
	ctx := context.Background()
	s := peerStore(t, "master-1", "cluster-1")
	maintenanceMembership(t, s, "master-1", maintenanceMember("master-1", false))
	setClusterVMAutostartBootID(t, "11111111-2222-3333-4444-555555555555")
	oldActuate, oldStop := hostPowerActuate, hostPowerStopApps
	t.Cleanup(func() { hostPowerActuate, hostPowerStopApps = oldActuate, oldStop })
	hostPowerStopApps = func(context.Context) (func() error, func(), error) {
		t.Fatal("force drained applications")
		return nil, nil, nil
	}
	dispatched := 0
	hostPowerActuate = func(_ context.Context, action string) error {
		dispatched++
		if action != "force-shutdown" {
			t.Fatalf("unexpected action %q", action)
		}
		return nil
	}
	bootID, _ := clusterVMAutostartBootID()
	membership, _ := Membership(s)
	member, _ := clusterMemberByID(membership, s.State.HostID)
	p := protocol.HostPower{ID: "power-0001", RequestID: "request-1", BootID: bootID, Stage: "dispatch",
		Request: protocol.HostPowerRequest{Action: "force-shutdown", ConfirmedHostID: s.State.HostID}}
	if err := saveHostPower(s, membership, member, p, time.Time{}); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	hostPowerPeer(s, w, httptest.NewRequest("POST", hostPowerPeerPath, nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated peer dispatch = %d", w.Code)
	}
	wrong := p
	wrong.Request.ConfirmedHostID = "wrong-host"
	if _, err := localHostPower(ctx, s, s.State.HostID, &wrong, false); err == nil {
		t.Fatal("wrong target accepted")
	}
	for range 2 {
		got, err := localHostPower(ctx, s, s.State.HostID, &p, false)
		if err != nil || got.Stage != "accepted" {
			t.Fatalf("dispatch = %+v, %v", got, err)
		}
		s = &Store{dir: s.dir, State: s.State}
	}
	setClusterVMAutostartBootID(t, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
	if got, err := localHostPower(ctx, s, s.State.HostID, &p, false); err != nil || got.BootID == bootID || dispatched != 1 {
		t.Fatalf("an old request acted on a new boot: %+v, %v, %d", got, err, dispatched)
	}
}

func TestClusterHostPowerForceUsesOnlyBootObservation(t *testing.T) {
	ctx := context.Background()
	s := peerStore(t, "master-1", "cluster-1")
	maintenanceMembership(t, s, s.State.HostID, maintenanceMember(s.State.HostID, false))
	setClusterVMAutostartBootID(t, "11111111-2222-3333-4444-555555555555")
	oldGuests, oldActuate, oldPush := clusterUpdateGuestOps, hostPowerActuate, hostPowerPush
	oldPrepare := prepareHostPowerState
	t.Cleanup(func() {
		clusterUpdateGuestOps, hostPowerActuate, hostPowerPush = oldGuests, oldActuate, oldPush
		prepareHostPowerState = oldPrepare
	})
	prepareHostPowerState = func(context.Context, *Store) error { return nil }
	clusterUpdateGuestOps = func(*Store) ClusterUpdateGuests {
		t.Fatal("forced power depended on libvirt")
		return nil
	}
	hostPowerPush = func(context.Context, *Store, time.Duration) error { return nil }
	actuations := 0
	hostPowerActuate = func(_ context.Context, _ string) error {
		actuations++
		return nil
	}
	cmd := hostPowerCommand(s, "power-0001", s.State.HostID, "force-reboot")
	if result := executeClusterHostPower(ctx, s, cmd); result.Status != "succeeded" {
		t.Fatal(result)
	}
	advanceClusterHostPower(ctx, s)
	advanceClusterHostPower(ctx, s)
	if p := memberRow(t, s, s.State.HostID).Power; p.Stage != "waiting" || actuations != 1 {
		t.Fatalf("forced power did not dispatch once: %+v, %d calls", p, actuations)
	}
}

// A forced action gave up each tick to whichever background push held the replica slot.
func TestClusterHostPowerDispatchWaitsForBackgroundPush(t *testing.T) {
	ctx := context.Background()
	s := peerStore(t, "master-1", "cluster-1")
	maintenanceMembership(t, s, s.State.HostID, maintenanceMember(s.State.HostID, false))
	setAgentSeam(t, &hostPowerTarget, func(_ context.Context, _ *Store, _ protocol.ClusterMember, p *protocol.HostPower, _ hostPowerTargetMode) (hostPowerTargetStatus, error) {
		status := hostPowerTargetStatus{BootID: "boot-1"}
		if p != nil {
			status.DispatchID, status.Stage = p.ID, "accepted"
		}
		return status, nil
	})
	cmd := hostPowerCommand(s, "power-0001", s.State.HostID, "force-reboot")
	if result := executeClusterHostPower(ctx, s, cmd); result.Status != "succeeded" {
		t.Fatal(result)
	}
	clusterReplicaMu.Lock()
	clusterReplicaPushing[s.dir] = true
	clusterReplicaMu.Unlock()
	released := make(chan struct{})
	go func() {
		defer close(released)
		time.Sleep(300 * time.Millisecond)
		clusterReplicaMu.Lock()
		delete(clusterReplicaPushing, s.dir)
		clusterReplicaMu.Unlock()
	}()
	advanceClusterHostPower(ctx, s)
	<-released
	if p := memberRow(t, s, s.State.HostID).Power; p.Stage != "waiting" {
		t.Fatalf("forced power was not dispatched after the background push finished: %+v", p)
	}
}

func TestHostPowerAdmissionExpiryWindow(t *testing.T) {
	now := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name      string
		expiresAt time.Time
		want      string
	}{
		{name: "missing", want: "expired before admission"},
		{name: "expired", expiresAt: now.Add(-time.Nanosecond), want: "expired before admission"},
		{name: "at deadline", expiresAt: now, want: "expired before admission"},
		{name: "just before deadline", expiresAt: now.Add(time.Nanosecond)},
		{name: "within clock allowance", expiresAt: now.Add(protocol.HostPowerAdmissionWindow + 15*time.Second)},
		{name: "too far ahead", expiresAt: now.Add(protocol.HostPowerAdmissionWindow + 15*time.Second + time.Nanosecond), want: "too far in the future"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkHostPowerAdmissionExpiry(now, tc.expiresAt)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("admission expiry check = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestClusterHostPowerExpiredCommandCannotAdmitOnNewBoot(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	maintenanceMembership(t, s, s.State.HostID, maintenanceMember(s.State.HostID, false))
	t.Cleanup(func() { hostPowerTarget = callHostPowerTarget })
	probes := 0
	hostPowerTarget = func(context.Context, *Store, protocol.ClusterMember, *protocol.HostPower, hostPowerTargetMode) (hostPowerTargetStatus, error) {
		probes++
		return hostPowerTargetStatus{BootID: "boot-new"}, nil
	}
	ctx := context.Background()
	cmd := hostPowerCommand(s, "power-0001", s.State.HostID, "force-reboot")
	for _, expiresAt := range []time.Time{{}, time.Now().UTC().Add(-time.Minute)} {
		cmd.Cluster.PowerExpiresAt = expiresAt
		if result := executeClusterHostPower(ctx, s, cmd); result.Status != "failed" || !strings.Contains(result.Error, "expired before admission") {
			t.Fatalf("expiry %v yielded %+v", expiresAt, result)
		}
		if member := memberRow(t, s, s.State.HostID); member.Power != nil || member.Maintenance || probes != 0 {
			t.Fatalf("stale request probed the new boot or changed membership: probes=%d member=%+v", probes, member)
		}
	}
	cmd = hostPowerCommand(s, "power-0002", s.State.HostID, "force-reboot")
	cmd.Cluster.PowerExpiresAt = time.Now().UTC().Add(time.Minute)
	if result := executeClusterHostPower(ctx, s, cmd); result.Status != "succeeded" {
		t.Fatalf("fresh confirmation was refused: %+v", result)
	}
	if member := memberRow(t, s, s.State.HostID); member.Power == nil || member.Power.BootID != "boot-new" || probes != 1 {
		t.Fatalf("fresh confirmation did not bind to the new boot: probes=%d member=%+v", probes, member)
	}
}

func TestClusterHostPowerExpiryRecheckedWhenRecordingAdmission(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	maintenanceMembership(t, s, s.State.HostID, maintenanceMember(s.State.HostID, false))
	membership := peerState(t, s).Membership
	member := memberRow(t, s, s.State.HostID)
	p := protocol.HostPower{ID: "power-0001", RequestID: "request-1", BootID: "boot-1", Stage: "plan", HeldMaintenance: true,
		Request: protocol.HostPowerRequest{Action: "reboot", ConfirmedHostID: s.State.HostID}}
	if err := saveHostPower(s, membership, member, p, time.Now().UTC()); err == nil || !strings.Contains(err.Error(), "expired before admission") {
		t.Fatalf("recording after the deadline = %v", err)
	}
	if member := memberRow(t, s, s.State.HostID); member.Power != nil || member.Maintenance {
		t.Fatalf("expired admission changed membership: %+v", member)
	}
}

func TestClusterHostPowerDurableReplayAfterAdmissionExpiry(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	maintenanceMembership(t, s, s.State.HostID, maintenanceMember(s.State.HostID, false))
	cmd := hostPowerCommand(s, "power-0001", s.State.HostID, "force-reboot")
	cmd.Cluster.PowerExpiresAt = time.Now().UTC().Add(-time.Minute)
	prior := protocol.HostPower{ID: cmd.OperationID, RequestID: cmd.Cluster.RequestID, Request: *cmd.Cluster.Power, BootID: "boot-old", Stage: "complete"}
	editPeerState(t, s, func(state *clusterPeerState) { state.Membership.Members[0].Power = &prior })
	t.Cleanup(func() { hostPowerTarget = callHostPowerTarget })
	hostPowerTarget = func(context.Context, *Store, protocol.ClusterMember, *protocol.HostPower, hostPowerTargetMode) (hostPowerTargetStatus, error) {
		t.Fatal("replay contacted the target")
		return hostPowerTargetStatus{}, nil
	}
	ctx := context.Background()
	for _, expiresAt := range []time.Time{cmd.Cluster.PowerExpiresAt, {}} {
		cmd.Cluster.PowerExpiresAt = expiresAt
		if result := executeClusterHostPower(ctx, s, cmd); result.Status != "succeeded" {
			t.Fatalf("durable request failed to replay with expiry %v: %+v", expiresAt, result)
		}
	}
	changedOperation := cmd
	changedOperation.OperationID = "power-0002"
	if result := executeClusterHostPower(ctx, s, changedOperation); result.Status != "failed" || !strings.Contains(result.Error, "different input") {
		t.Fatalf("different operation replayed the request: %+v", result)
	}
	cmd.Cluster.Power.Action = "force-shutdown"
	if result := executeClusterHostPower(ctx, s, cmd); result.Status != "failed" || !strings.Contains(result.Error, "different input") {
		t.Fatalf("different action replayed the request: %+v", result)
	}
	if member := memberRow(t, s, s.State.HostID); member.Power == nil || *member.Power != prior || member.Maintenance {
		t.Fatalf("replay changed durable membership: %+v", member)
	}
}

func TestLocalHostPowerSharesClusterDispatchReservation(t *testing.T) {
	ctx := context.Background()
	s := peerStore(t, "master-1", "cluster-1")
	const bootID = "11111111-2222-3333-4444-555555555555"
	setClusterVMAutostartBootID(t, bootID)
	oldActuate, oldGuests := hostPowerActuate, clusterUpdateGuestOps
	t.Cleanup(func() { hostPowerActuate, clusterUpdateGuestOps = oldActuate, oldGuests })
	var actions, guestReads int
	hostPowerActuate = func(context.Context, string) error { actions++; return nil }
	clusterUpdateGuestOps = func(*Store) ClusterUpdateGuests {
		guestReads++
		return &stepGuests{}
	}
	maintenanceMembership(t, s, s.State.HostID, maintenanceMember(s.State.HostID, true))
	setPower := func(p protocol.HostPower) {
		editPeerState(t, s, func(state *clusterPeerState) { state.Membership.Members[0].Power = &p })
	}
	const id = "power-0001"
	check := func() error { return nil }
	reservation, err := ReserveLocalHostPower(s, id, "reboot/refuse", check)
	if err != nil || reservation == nil {
		t.Fatalf("local reservation: %v", err)
	}
	if status, err := localHostPower(ctx, s, s.State.HostID, nil, false); err != nil || !status.LocalPowerActive || status.DispatchID != "" {
		t.Fatalf("cluster observation of a local reservation: %+v, %v", status, err)
	}
	// A cluster admission can race the console after observing the target as available.
	p := protocol.HostPower{ID: id, RequestID: id, BootID: bootID, Stage: "drain",
		Request: protocol.HostPowerRequest{Action: "reboot", ConfirmedHostID: s.State.HostID}}
	setPower(p)
	guestReads = 0
	if out, err := localHostPower(ctx, s, s.State.HostID, &p, false); err != nil || out.Stage != "failed" || guestReads != 0 || actions != 0 {
		t.Fatalf("cluster drain overlapped local power: %+v, %v, guest reads %d, actions %d", out, err, guestReads, actions)
	}
	p.Stage, p.Request.Action = "dispatch", "force-reboot"
	setPower(p)
	if out, err := localHostPower(ctx, s, s.State.HostID, &p, false); err != nil || out.Stage != "failed" || actions != 0 {
		t.Fatalf("cluster dispatch overlapped local power: %+v, %v, actions %d", out, err, actions)
	}
	refused := errors.New("systemd refused the request")
	if err := reservation.Run(ctx, func(context.Context) {}, func(context.Context) error { return refused }); !errors.Is(err, refused) {
		t.Fatalf("dispatch refusal: %v", err)
	}
	if _, err := ReserveLocalHostPower(s, id, "reboot/refuse", check); !errors.Is(err, ErrHostPowerInProgress) {
		t.Fatalf("local request overlapped active Core authority: %v", err)
	}
	if out, err := localHostPower(ctx, s, s.State.HostID, &p, false); err != nil || out.Stage != "accepted" || actions != 1 {
		t.Fatalf("cluster dispatch after definitive local failure: %+v, %v, actions %d", out, err, actions)
	}
	p.Stage = "failed"
	setPower(p)
	if _, err := ReserveLocalHostPower(s, id, "reboot/refuse", check); !errors.Is(err, ErrHostPowerInProgress) {
		t.Fatalf("local request overlapped a cluster dispatch receipt: %v", err)
	}
}

func TestLocalHostPowerPreservesClusterRebootEvidence(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	const bootID = "11111111-2222-3333-4444-555555555555"
	const oldBoot = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	setClusterVMAutostartBootID(t, bootID)
	setAgentSeam(t, &clusterUpdateGuestOps, func(*Store) ClusterUpdateGuests { return &stepGuests{} })
	clusterReceipt := hostPowerReceipt{ID: "power-0001", BootID: oldBoot, Stage: "dispatching"}
	if err := writeHostPowerReceipt(s.dir, clusterReceipt); err != nil {
		t.Fatal(err)
	}
	check := func() error { return nil }
	const id, input = "local-0001", "reboot/refuse"
	reservation, err := ReserveLocalHostPower(s, id, input, check)
	if err != nil || reservation == nil {
		t.Fatalf("new boot local reservation: %v", err)
	}
	if status, err := localHostPower(ctx, s, s.State.HostID, nil, false); err != nil || status.BootID != bootID || !status.LocalPowerActive || status.DispatchID != clusterReceipt.ID || status.Stage != clusterReceipt.Stage {
		t.Fatalf("cluster reboot evidence while preparing: %+v, %v", status, err)
	}
	preparing, cancel := context.WithCancel(ctx)
	defer cancel()
	err = reservation.Run(preparing, func(context.Context) { cancel() }, func(context.Context) error {
		t.Fatal("interrupted preparation reached the actuator")
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupted preparation: %v", err)
	}
	previous := hostPowerDispatchEvidence{ID: clusterReceipt.ID, Stage: clusterReceipt.Stage}
	if receipt, err := readHostPowerReceipt(s.dir); err != nil || receipt.Stage != "preparing" || receipt.PreviousCluster != previous {
		t.Fatalf("receipt after interrupted preparation = %+v, %v", receipt, err)
	}
	restarted := &Store{dir: s.dir}
	reservation, err = ReserveLocalHostPower(restarted, id, input, check)
	if err != nil || reservation == nil {
		t.Fatalf("interrupted preparation did not resume: %v", err)
	}
	if _, err := ReserveLocalHostPower(restarted, id, "poweroff/refuse", check); !errors.Is(err, ErrHostPowerInProgress) {
		t.Fatalf("changed input got past the interrupted reservation: %v", err)
	}
	dispatch, cancelDispatch := context.WithCancel(ctx)
	defer cancelDispatch()
	err = reservation.Run(dispatch, func(context.Context) {}, func(ctx context.Context) error {
		if receipt, err := readHostPowerReceipt(s.dir); err != nil || receipt.Stage != "dispatching" || receipt.PreviousCluster != previous {
			t.Fatalf("receipt at actuator invocation = %+v, %v", receipt, err)
		}
		cancelDispatch()
		return ctx.Err()
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupted dispatch: %v", err)
	}
	if replay, err := ReserveLocalHostPower(restarted, id, input, check); err != nil || replay != nil {
		t.Fatalf("interrupted dispatch resumed the actuator: worker is nil %t, %v", replay == nil, err)
	}
	setClusterVMAutostartBootID(t, "98765432-abcd-abcd-abcd-123456789012")
	if status, err := localHostPower(ctx, s, s.State.HostID, nil, false); err != nil || status.LocalPowerActive || status.DispatchID != clusterReceipt.ID || status.Stage != clusterReceipt.Stage {
		t.Fatalf("cluster reboot evidence on another boot: %+v, %v", status, err)
	}
}

func TestLocalHostPowerChecksMemberReplicaOffline(t *testing.T) {
	s := peerStore(t, "member-1", "cluster-1")
	const bootID = "11111111-2222-3333-4444-555555555555"
	setClusterVMAutostartBootID(t, bootID)
	membership := maintenanceMembership(t, s, "master-1", maintenanceMember("master-1", false), maintenanceMember(s.State.HostID, false))
	p := &protocol.HostPower{ID: "power-0001", RequestID: "power-0001", BootID: bootID, Stage: "plan",
		Request: protocol.HostPowerRequest{Action: "shutdown", ConfirmedHostID: s.State.HostID}}
	membership.Members[1].Power = p
	replica := clusterReplicaRecord{Verified: true}
	replica.Replica.Membership = membership
	if err := saveClusterReplica(s, replica); err != nil {
		t.Fatal(err)
	}
	check := func() error { return nil }
	if _, err := ReserveLocalHostPower(s, "local-0001", "reboot/refuse", check); !errors.Is(err, ErrHostPowerInProgress) {
		t.Fatalf("active replica did not block local power: %v", err)
	}
	setClusterVMAutostartBootID(t, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
	if reservation, err := ReserveLocalHostPower(s, "local-0001", "reboot/refuse", check); err != nil || reservation == nil {
		t.Fatalf("stale replica blocked offline recovery on the new boot: %v", err)
	} else if err := reservation.Run(context.Background(), func(context.Context) {}, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
}
