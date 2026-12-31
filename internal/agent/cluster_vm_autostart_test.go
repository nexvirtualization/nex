// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// A superseded host autostarts its local guests, which conflict with no other host, and starts
// no shared guest nor spends that guest's boot attempt.
func TestRestrictedAutostartStartsOnlyLocalGuests(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	maintenanceMembership(t, s, "host-a", maintenanceMember("host-a", false))
	local, shared := autostartFixture(t, s, true, true)
	peer, err := loadClusterPeer(s)
	if err != nil {
		t.Fatal(err)
	}
	peer.Restricted = supersededClusterRestriction(nil)
	if err := saveClusterPeer(s, peer); err != nil {
		t.Fatal(err)
	}
	autostartVirsh(t, local.ID, shared.ID)
	const boot = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	setClusterVMAutostartBootID(t, boot)
	previous := joinClusterVMStorageLease
	t.Cleanup(func() { joinClusterVMStorageLease = previous })
	joinClusterVMStorageLease = func(context.Context, *Store, protocol.VMCreateSpec, []protocol.StorageRegistration, bool) (context.Context, error) {
		t.Fatal("a restricted host's shared guest reached execution admission")
		return nil, nil
	}
	previousExecute := executeClusterVMAutostart
	t.Cleanup(func() { executeClusterVMAutostart = previousExecute })
	started := []string{}
	executeClusterVMAutostart = func(_ context.Context, _ *vmhost.ManagedEngine, command protocol.Command) (protocol.Result, error) {
		started = append(started, command.Power.VMID)
		return protocol.Result{OperationID: command.OperationID, Status: "succeeded"}, nil
	}
	for range 2 {
		if reason := ReconcileClusterVMAutostart(context.Background(), s); !strings.Contains(reason, "restricted") {
			t.Fatalf("missing guest restriction: %s", reason)
		}
	}
	if len(started) != 1 || started[0] != local.ID || !autostartAttempted(t, s, local.ID, boot) {
		t.Fatalf("local guest autostart on a restricted host: started %v", started)
	}
	if autostartAttempted(t, s, shared.ID, boot) {
		t.Fatal("the restriction spent the shared guest's boot attempt")
	}
}

func TestAutostartPrivateReadinessRefusalDoesNotSpendBoot(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	maintenanceMembership(t, s, "host-a", maintenanceMember("host-a", false))
	local, shared := autostartFixture(t, s, true, false)
	local.NICs = []protocol.VMNIC{{NetworkID: "private-1", Model: "virtio", MAC: "52:54:00:00:00:01"}}
	b, err := json.Marshal(map[string]any{
		"command": protocol.Command{OperationID: "create-" + local.ID, Kind: "vm-create", VM: &local},
		"result":  protocol.Result{OperationID: "create-" + local.ID, Status: "succeeded"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, "create-"+local.ID+".json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	bridge, _ := vmhost.PrivateNetworkDevices("private-1")
	writeAppliedClusterNetwork(t, s, protocol.NetworkRegistration{ID: "private-1", Name: "Private", Source: bridge, ClusterID: s.State.ClusterID, HostID: s.State.HostID, Kind: "private", Generation: 1, Private: &protocol.PrivateNetwork{VNI: 1, MTU: 1450}})
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{local.ID: {ClusterID: s.State.ClusterID, VMID: local.ID, HostID: s.State.HostID, State: "stopped", Epoch: 1, Spec: local}}}); err != nil {
		t.Fatal(err)
	}
	log := autostartVirsh(t, local.ID, shared.ID)
	const boot = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	setClusterVMAutostartBootID(t, boot)
	for range 2 {
		if reason := ReconcileClusterVMAutostart(context.Background(), s); reason != "" {
			t.Fatalf("autostart pass: %s", reason)
		}
		if autostartAttempted(t, s, local.ID, boot) {
			t.Fatal("unavailable private readiness spent the stopped guest's boot attempt")
		}
		for _, call := range log() {
			if call == "start "+local.ID {
				t.Fatal("private guest started without readiness")
			}
		}
	}
	// A guest already observed running must consume its boot intent even when its
	// network is unavailable, so a later manual stop cannot become a new autostart.
	t.Setenv("NEX_TEST_STATE", "running")
	ReconcileClusterVMAutostart(context.Background(), s)
	if !autostartAttempted(t, s, local.ID, boot) {
		t.Fatal("running guest did not consume its boot intent")
	}
}

func TestAutostartLeaseReadinessCanRecoverBeforeBootClaim(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	maintenanceMembership(t, s, "host-a", maintenanceMember("host-a", false))
	local, shared := autostartFixture(t, s, false, true)
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{shared.ID: {ClusterID: s.State.ClusterID, VMID: shared.ID, HostID: s.State.HostID, State: "stopped", Epoch: 1, Spec: shared}}}); err != nil {
		t.Fatal(err)
	}
	autostartVirsh(t, local.ID, shared.ID)
	const boot = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	setClusterVMAutostartBootID(t, boot)
	previous := joinClusterVMStorageLease
	t.Cleanup(func() { joinClusterVMStorageLease = previous })
	ready, calls := false, 0
	joinClusterVMStorageLease = func(ctx context.Context, _ *Store, _ protocol.VMCreateSpec, _ []protocol.StorageRegistration, _ bool) (context.Context, error) {
		calls++
		if !ready {
			return nil, errors.New("storage lease is not ready")
		}
		return ctx, nil
	}
	ReconcileClusterVMAutostart(context.Background(), s)
	if calls != 1 || autostartAttempted(t, s, shared.ID, boot) {
		t.Fatal("temporary lease refusal spent the boot attempt")
	}
	ready = true
	ReconcileClusterVMAutostart(context.Background(), s)
	if calls != 2 {
		t.Fatal("readiness recovery did not reach execution admission again")
	}
	// This fixture has no native disk files, so final storage validation refuses
	// execution. Its exact failed journal must leave the boot intent retryable.
	if autostartAttempted(t, s, shared.ID, boot) {
		t.Fatal("final native readiness refusal spent the boot attempt")
	}
	t.Setenv("NEX_TEST_STATE", "running")
	ReconcileClusterVMAutostart(context.Background(), s)
	if !autostartAttempted(t, s, shared.ID, boot) {
		t.Fatal("later reconciliation lost the boot claim")
	}
}

// A shut-off guest keeps its boot intent while its records refuse it (here a restore still
// replacing its definition), starts once when they admit it, and a manual stop afterwards is
// final for that boot.
func TestAutostartRetriesRefusedAdmissionThenStartsOnce(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	maintenanceMembership(t, s, "host-a", maintenanceMember("host-a", false))
	local, shared := autostartFixture(t, s, true, false)
	autostartVirsh(t, local.ID, shared.ID)
	const boot = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	setClusterVMAutostartBootID(t, boot)
	stopped := clusterVMRecord{ClusterID: s.State.ClusterID, VMID: local.ID, HostID: s.State.HostID, State: "stopped", Epoch: 1, Spec: local}
	refusing := stopped
	refusing.PendingUpdate = &clusterVMPendingUpdate{OperationID: "restore-replace-1"}
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{local.ID: refusing}}); err != nil {
		t.Fatal(err)
	}
	previous := executeClusterVMAutostart
	t.Cleanup(func() { executeClusterVMAutostart = previous })
	starts := 0
	executeClusterVMAutostart = func(_ context.Context, _ *vmhost.ManagedEngine, command protocol.Command) (protocol.Result, error) {
		starts++
		t.Setenv("NEX_TEST_STATE", "running")
		return protocol.Result{OperationID: command.OperationID, Status: "succeeded"}, nil
	}
	pass := func() {
		t.Helper()
		if reason := ReconcileClusterVMAutostart(context.Background(), s); reason != "" {
			t.Fatalf("autostart pass: %s", reason)
		}
	}

	pass()
	if starts != 0 || autostartAttempted(t, s, local.ID, boot) {
		t.Fatalf("refused start: starts=%d attempted=%t", starts, autostartAttempted(t, s, local.ID, boot))
	}
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{local.ID: stopped}}); err != nil {
		t.Fatal(err)
	}
	pass()
	if starts != 1 || !autostartAttempted(t, s, local.ID, boot) {
		t.Fatalf("admitted start: starts=%d attempted=%t", starts, autostartAttempted(t, s, local.ID, boot))
	}
	// A local guest's start writes no record; the master's catalogue settles from inventory.
	state, err := loadClusterVMs(s)
	if err != nil || !reflect.DeepEqual(state.VMs[local.ID], stopped) {
		t.Fatalf("master record after a local start: %+v, %v", state.VMs[local.ID], err)
	}

	// The operator stops the guest: later passes must leave it off.
	t.Setenv("NEX_TEST_STATE", "shut off")
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{local.ID: stopped}}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		pass()
	}
	if starts != 1 {
		t.Fatalf("a manual stop was undone: starts=%d", starts)
	}
}

// An admission the master granted a shared guest is handed back when this boot's attempt cannot
// be recorded.
func TestAutostartReleasesAdmissionWhenClaimFails(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	maintenanceMembership(t, s, "host-a", maintenanceMember("host-a", false))
	local, shared := autostartFixture(t, s, false, true)
	autostartVirsh(t, local.ID, shared.ID)
	const boot = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	setClusterVMAutostartBootID(t, boot)
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{shared.ID: {ClusterID: s.State.ClusterID, VMID: shared.ID, HostID: s.State.HostID, State: "stopped", Epoch: 1, Spec: shared}}}); err != nil {
		t.Fatal(err)
	}
	previousLease := joinClusterVMStorageLease
	t.Cleanup(func() { joinClusterVMStorageLease = previousLease })
	joinClusterVMStorageLease = func(ctx context.Context, _ *Store, _ protocol.VMCreateSpec, _ []protocol.StorageRegistration, _ bool) (context.Context, error) {
		return ctx, nil
	}
	previous := executeClusterVMAutostart
	t.Cleanup(func() { executeClusterVMAutostart = previous })
	executeClusterVMAutostart = func(context.Context, *vmhost.ManagedEngine, protocol.Command) (protocol.Result, error) {
		t.Fatal("started a guest whose boot attempt was not recorded")
		return protocol.Result{}, nil
	}
	// The boot identity disappears only once the master has admitted the start, so the
	// check before admission passes and the claim after it fails.
	admitted := false
	clusterVMAutostartBootID = func() (string, error) {
		if state, err := loadClusterVMs(s); err == nil && state.VMs[shared.ID].State == "starting" {
			admitted = true
			return "", errors.New("local boot identity is unavailable")
		}
		return boot, nil
	}
	if reason := ReconcileClusterVMAutostart(context.Background(), s); reason != "" {
		t.Fatalf("autostart pass: %s", reason)
	}
	if !admitted {
		t.Fatal("the pass did not reach the claim after admission")
	}
	state, err := loadClusterVMs(s)
	if err != nil || state.VMs[shared.ID].State != "stopped" || state.VMs[shared.ID].PendingStartOperationID != "" {
		t.Fatalf("admission was not handed back: %+v, %v", state.VMs[shared.ID], err)
	}
}

func TestAutostartUnreachableMasterDoesNotSpendAttempt(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	maintenanceMembership(t, s, "host-b", maintenanceMember("host-a", false), protocol.ClusterMember{HostID: "host-b", Hostname: "host-b", CertificateSHA256: strings.Repeat("b", 64), Generation: 4, Status: "ready", PeerOrigin: "https://127.0.0.1:1"})
	local, shared := autostartFixture(t, s, true, false)
	autostartVirsh(t, local.ID, shared.ID)
	const boot = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	setClusterVMAutostartBootID(t, boot)
	ReconcileClusterVMAutostart(context.Background(), s)
	if autostartAttempted(t, s, local.ID, boot) {
		t.Fatal("an unreachable master spent the boot attempt")
	}
}

// The master being down must not leave a running guest unclaimed, wherever it sits in the
// list, or a manual stop would become an autostart when the master returns.
func TestAutostartUnreachableMasterStillClaimsRunningGuests(t *testing.T) {
	const boot = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	for _, runningFirst := range []bool{false, true} {
		s := peerStore(t, "host-a", "cluster-1")
		maintenanceMembership(t, s, "host-b", maintenanceMember("host-a", false), protocol.ClusterMember{HostID: "host-b", Hostname: "host-b", CertificateSHA256: strings.Repeat("b", 64), Generation: 4, Status: "ready", PeerOrigin: "https://127.0.0.1:1"})
		local, shared := autostartFixture(t, s, true, true)
		running, stopped := shared, local
		if runningFirst {
			running, stopped = local, shared
		}
		dir := t.TempDir()
		script := "#!/bin/sh\ncase \"$*\" in\n  *domstate*" + running.ID + "*) echo running ;;\n  *domstate*) echo 'shut off' ;;\n  *dominfo*) echo 'Autostart: disable' ;;\n  *list*) printf '%s\\n' " + local.ID + " " + shared.ID + " ;;\nesac\n"
		if err := os.WriteFile(filepath.Join(dir, "virsh"), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
		setClusterVMAutostartBootID(t, boot)
		ReconcileClusterVMAutostart(context.Background(), s)
		if !autostartAttempted(t, s, running.ID, boot) {
			t.Fatalf("running guest was not claimed (running first: %t)", runningFirst)
		}
		if autostartAttempted(t, s, stopped.ID, boot) {
			t.Fatalf("unreachable master spent a stopped guest's attempt (running first: %t)", runningFirst)
		}
	}
}

func TestReleaseAutostartClaimValidatesBootRecord(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	const id = "11111111-1111-4111-8111-111111111111"
	const boot = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	setClusterVMAutostartBootID(t, boot)
	if claimed, err := ClaimClusterVMAutostartAttempt(s.dir, id); err != nil || !claimed {
		t.Fatalf("claim: %t %v", claimed, err)
	}
	path := filepath.Join(s.dir, "cluster/vm-autostart-attempts", id+"-"+boot+".json")
	if err := os.WriteFile(path, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := releaseClusterVMAutostartAttempt(s.dir, id); err == nil {
		t.Fatal("released an invalid boot record")
	}
	b, _ := json.Marshal(clusterVMAutostartAttempt{VMID: id, BootID: boot})
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	if err := releaseClusterVMAutostartAttempt(s.dir, id); err != nil {
		t.Fatal(err)
	}
	if claimed, err := ClaimClusterVMAutostartAttempt(s.dir, id); err != nil || !claimed {
		t.Fatalf("retry after release: %t %v", claimed, err)
	}
}
