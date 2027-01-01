// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestRestoreRechecksSharedLinkBeforeDefinition(t *testing.T) {
	s := seedBackupMaster(t)
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	sys := useClusterNetworkSysfs(t)
	fakeBridge(t, sys, "br7")
	n := sharedLAN(s.State.HostID, 1, s.State.HostID, "br7", "other", "br0")
	n.ClusterID = s.State.ClusterID
	writeAppliedClusterNetwork(t, s, n)
	vm := protocol.VMCreateSpec{ID: schedVM1, NICs: []protocol.VMNIC{{NetworkID: n.ID, Model: "virtio"}}}
	nics, _, _, err := restoreNetworks(t.Context(), s, engine, vm, &protocol.BackupReferences{}, nil)
	if err != nil || len(nics) != 1 {
		t.Fatalf("plan = %+v, %v", nics, err)
	}
	vm.NICs = nics
	if _, notes, err := restoredNetworkContext(t.Context(), s, engine, &vm, nil, "restore-shared"); err != nil || len(vm.NICs) != 1 || len(notes) != 0 {
		t.Fatalf("healthy link before definition = %+v, %+v, %v", vm.NICs, notes, err)
	}
	fakeLink(t, sys, "br7", "0")
	_, notes, err := restoredNetworkContext(t.Context(), s, engine, &vm, nil, "restore-shared")
	if err != nil || len(vm.NICs) != 0 || len(notes) != 1 || notes[0].Code != "network_unavailable" {
		t.Fatalf("lost link during copy = %+v, %+v, %v", vm.NICs, notes, err)
	}
	vm.NICs = nics
	_, notes, err = restoredNetworkContext(t.Context(), s, engine, &vm, nics, "restore-shared")
	if err != nil || len(vm.NICs) != 1 || len(notes) != 0 {
		t.Fatalf("existing adapter during replacement = %+v, %+v, %v", vm.NICs, notes, err)
	}
}

func TestRestoreNetworkSelection(t *testing.T) {
	ref := protocol.BackupNetworkReference{ID: "old", Name: "DMZ", Kind: "vlan", VLAN: 30}
	vlan := protocol.NetworkRegistration{ID: "vlan", Name: "DMZ", Kind: "vlan", VLAN: 30}
	bridge := protocol.NetworkRegistration{ID: "bridge", Name: "DMZ", Kind: "bridge"}
	other := vlan
	other.ID, other.VLAN = "other", 20
	same := vlan
	same.ID = "old"
	duplicate := vlan
	duplicate.ID = "duplicate"
	for _, tc := range []struct {
		name      string
		targets   []protocol.NetworkRegistration
		choice    protocol.RestoreNetworkMapping
		want, why string
	}{
		{"same", []protocol.NetworkRegistration{bridge, same}, protocol.RestoreNetworkMapping{Skip: true}, "old", "same"},
		{"mapped", []protocol.NetworkRegistration{vlan, bridge}, protocol.RestoreNetworkMapping{NetworkID: "bridge"}, "bridge", "mapped"},
		{"skip", []protocol.NetworkRegistration{vlan}, protocol.RestoreNetworkMapping{Skip: true}, "", "skipped"},
		{"unique", []protocol.NetworkRegistration{bridge}, protocol.RestoreNetworkMapping{}, "bridge", "name"},
		{"tie", []protocol.NetworkRegistration{other, bridge, vlan}, protocol.RestoreNetworkMapping{}, "vlan", "name"},
		{"ambiguous", []protocol.NetworkRegistration{duplicate, bridge, vlan}, protocol.RestoreNetworkMapping{}, "", "unmatched"},
		{"gone", []protocol.NetworkRegistration{vlan}, protocol.RestoreNetworkMapping{NetworkID: "gone"}, "", "unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target, why := restoreNetworkTarget(ref, tc.choice, tc.targets)
			if target.ID != tc.want || why != tc.why {
				t.Fatalf("got %s %s", target.ID, why)
			}
		})
	}
}

func TestRestoreNetworkChoices(t *testing.T) {
	stubRestoreNativeNetwork(t)
	s := seedBackupMaster(t)
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	for _, host := range []string{s.State.HostID, "other"} {
		writeAppliedClusterNetwork(t, s, protocol.NetworkRegistration{ID: "net-" + host, ClusterID: s.State.ClusterID, HostID: host, Name: "LAN", Kind: "bridge", Source: "br0"})
	}
	nic := protocol.VMNIC{ID: "nic-a", NetworkID: "old", Model: "virtio", MAC: "52:54:00:12:34:56", MTU: 1400, DisableRXChecksumOffload: true}
	vm := protocol.VMCreateSpec{ID: schedVM1, NICs: []protocol.VMNIC{nic}}
	for _, bad := range []protocol.RestoreNetworkMap{{"old": {}}, {"old": {Skip: true, NetworkID: "x"}}, {"": {Skip: true}}} {
		if bad.Valid() {
			t.Fatalf("accepted invalid mapping %+v", bad)
		}
	}
	nics, adapters, notes, err := restoreNetworks(t.Context(), s, engine, vm, nil, nil)
	if err != nil || len(nics) != 0 || len(adapters) != 1 || len(adapters[0].Network.Choices) != 1 || len(notes) != 2 || notes[0].Code != "references_missing" || notes[1].Code != "network_unmatched" {
		t.Fatalf("choices %+v %+v %+v %v", nics, adapters, notes, err)
	}
	nics, adapters, notes, err = restoreNetworks(t.Context(), s, engine, vm, nil, protocol.RestoreNetworkMap{"old": {NetworkID: "net-" + s.State.HostID}})
	nic.NetworkID = "net-" + s.State.HostID
	if err != nil || len(nics) != 1 || nics[0] != nic || adapters[0].Match != "mapped" || notes[1].Code != "network_mapped" {
		t.Fatalf("mapped %+v %+v %+v %v", nics, adapters, notes, err)
	}
	writeAppliedClusterNetwork(t, s, protocol.NetworkRegistration{ID: "same-name", ClusterID: s.State.ClusterID, HostID: s.State.HostID, Name: "LAN", Kind: "bridge", Source: "br1"})
	_, adapters, _, err = restoreNetworks(t.Context(), s, engine, vm, nil, nil)
	if err != nil || len(adapters) != 1 || len(adapters[0].Network.Choices) != 2 || adapters[0].Network.Choices[0].Name == adapters[0].Network.Choices[1].Name {
		t.Fatalf("indistinguishable targets: %+v %v", adapters, err)
	}
}

func stubRestoreNativeNetwork(t *testing.T) {
	t.Helper()
	previous := restoreNativeNetwork
	t.Cleanup(func() { restoreNativeNetwork = previous })
	restoreNativeNetwork = func(context.Context, protocol.NetworkRegistration) error { return nil }
}

func TestRestoreNetworkSavedBridgeIsUnavailable(t *testing.T) {
	s := seedBackupMaster(t)
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	writeAppliedClusterNetwork(t, s, protocol.NetworkRegistration{ID: "lan", Name: "LAN", Kind: "bridge", Source: "nex-rest-absent", ClusterID: s.State.ClusterID, HostID: s.State.HostID})
	vm := protocol.VMCreateSpec{ID: schedVM1, NICs: []protocol.VMNIC{{NetworkID: "old-lan", Model: "virtio", MAC: "52:54:00:12:34:56"}}}
	refs := &protocol.BackupReferences{Networks: []protocol.BackupNetworkReference{{ID: "old-lan", Name: "LAN", Kind: "bridge"}}}
	nics, adapters, notes, err := restoreNetworks(t.Context(), s, engine, vm, refs, nil)
	if err != nil || len(nics) != 0 || len(adapters) != 1 || adapters[0].Match != "unavailable" || adapters[0].Network.MappedTo != "" || len(notes) != 1 || notes[0].Code != "network_unavailable" {
		t.Fatalf("missing bridge: %+v %+v %+v %v", nics, adapters, notes, err)
	}
}

func TestRestoreAsNewRechecksSavedNetworksBeforePlacement(t *testing.T) {
	h := newAsNewTestHost(t)
	req := h.cmd.Restore
	repo, err := GetClusterBackupRepository(h.s, req.RepositoryID)
	if err != nil {
		t.Fatal(err)
	}
	req.RecoveryPointID = "networked-point"
	net := protocol.NetworkRegistration{ID: "lan", Name: "LAN", Kind: "bridge", Source: "nex-rest-absent", ClusterID: h.s.State.ClusterID, HostID: h.s.State.HostID}
	writeAppliedClusterNetwork(t, h.s, net)
	seedPublishedPointNICs(t, repo.MountPath, testBackupPointPath(h.s.State.ClusterID, req.RecoveryPointID), repo.ID, h.s.State.ClusterID, schedVM1, protocol.BackupCaptureStopped,
		[]protocol.VMNIC{{NetworkID: net.ID, Model: "virtio", MAC: "52:54:00:12:34:56"}})
	refreshTestBackupListing(t, h.s)
	placements := 0
	placeRestoredVM = func(_ context.Context, _ *Store, vm protocol.VMCreateSpec, _ string) error {
		placements++
		if placements == 1 {
			if len(vm.NICs) != 1 {
				t.Fatalf("first placement: %+v", vm.NICs)
			}
			return errors.New("try placement again")
		}
		if len(vm.NICs) != 0 {
			t.Fatalf("retried placement kept the unavailable bridge: %+v", vm.NICs)
		}
		return nil
	}
	if result, err := executeRestoreAsNew(t.Context(), h.s, h.cmd, time.Now().UTC()); err != nil || result.Status != "needs_attention" {
		t.Fatalf("first placement: %+v %v", result, err)
	}
	restoreNativeNetwork = vmhost.CheckRestoreNetwork
	if result, err := executeRestoreAsNew(t.Context(), h.s, h.cmd, time.Now().UTC()); err != nil || result.Status != "succeeded" {
		t.Fatalf("retried placement: %+v %v", result, err)
	}
	run, err := loadClusterBackupRun(h.s, h.cmd.OperationID)
	if err != nil || placements != 2 || !slices.ContainsFunc(run.Advisories, func(a protocol.BackupAdvisory) bool { return a.Code == "network_unavailable" }) {
		t.Fatalf("retried run: %+v, placements %d, %v", run, placements, err)
	}
}

func TestRestoreNetworkPrivateWithoutMaster(t *testing.T) {
	_, s, vm := offlineVMEditFixture(t, "member-1", "private", false)
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	nics, adapters, notes, err := restoreNetworks(t.Context(), s, engine, vm, &protocol.BackupReferences{}, nil)
	if err != nil || len(nics) != 0 || len(notes) != 1 || notes[0].Code != "network_unavailable" || adapters[0].Match != "unavailable" || len(adapters[0].Network.Choices) != 0 {
		t.Fatalf("missing proof: %+v %+v %+v %v", nics, adapters, notes, err)
	}
}

func TestRestoreNetworkPrivateWithProof(t *testing.T) {
	stubRestoreSettings(t)
	s := seedBackupMaster(t)
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	bridge, _ := vmhost.PrivateNetworkDevices("private")
	n := protocol.NetworkRegistration{ID: "private", Name: "Private", HostID: s.State.HostID, ClusterID: s.State.ClusterID, Kind: "private", Source: bridge, Generation: 1, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: s.State.HostID, Interface: "eth0", Address: "192.0.2.1"}}}}
	writeAppliedClusterNetwork(t, s, n)
	vm := *clusterVMTestSpec(schedVM1, s.State.HostID)
	vm.NICs = []protocol.VMNIC{{NetworkID: n.ID, Model: "virtio", MAC: "52:54:00:12:34:56"}}
	digest, err := privateEndpointDigest(*n.Private, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	expiry := now.Add(time.Minute)
	proof := protocol.ClusterNetworkAccess{NetworkID: n.ID, HostID: n.HostID, State: "ready", Generation: 1, MembershipGeneration: 1, PolicyVerified: true, ObservedAt: now, ExpiresAt: &expiry, EffectiveMTU: 1450, EndpointDigest: digest}
	original := restorePrivateAccess
	t.Cleanup(func() { restorePrivateAccess = original })
	calls := 0
	restorePrivateAccess = func(ctx context.Context, _ *Store, spec protocol.VMCreateSpec) (context.Context, error) {
		calls++
		if len(spec.NICs) != 1 || spec.NICs[0] != vm.NICs[0] {
			t.Fatalf("private adapter %+v", spec.NICs)
		}
		return vmhost.WithPrivateNetworkProof(ctx, []protocol.ClusterNetworkAccess{proof}), vmhost.CheckPrivateNetworkProof(n, proof)
	}
	nics, _, notes, err := restoreNetworks(t.Context(), s, engine, vm, &protocol.BackupReferences{}, nil)
	if err != nil || len(nics) != 1 || len(notes) != 0 {
		t.Fatalf("attachment: %+v %+v %v", nics, notes, err)
	}
	if _, err := restoreDefinitionContext(t.Context(), s, engine, &protocol.BackupRun{}, &vmhost.RestoreOutputs{Spec: vm}, nil); err != nil || calls != 2 {
		t.Fatalf("define proof: calls=%d err=%v", calls, err)
	}
}

func TestSharedNetworkEditDuringRestore(t *testing.T) {
	master, member := joinedPair(t)
	a, b := master.State.HostID, member.State.HostID
	n := sharedLAN(a, 1, a, "br0", b, "br1")
	writeAppliedClusterNetwork(t, master, n)
	m, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	if err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{b: {HostID: b, Generation: m.Generation}}}); err != nil {
		t.Fatal(err)
	}
	vm := claimTestVM(schedVM1, "web", "52:54:00:00:00:01")
	vm.NICs[0].NetworkID = n.ID
	run := claimRestore(t, member, "restore-shared", vm)
	held := clusterNetworkFor(n, b, a)
	client, err := ClusterPeerClient(member, masterPeerURL(t, member))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	other := claimRestore(t, master, "restore-other", vm)
	for op, want := range map[string]int{"invalid!": 400, other.OperationID: 409, run.OperationID: 409} {
		resp, err := client.Get(masterPeerURL(t, member) + clusterNetworkPath + n.ID + "?restore_operation_id=" + op)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("restore %q returned %d, want %d", op, resp.StatusCode, want)
		}
	}
	other.Status = "failed"
	if err := saveClusterBackupRun(master, other); err != nil {
		t.Fatal(err)
	}
	published := false
	check := func() error { return confirmRestoreBridge(t.Context(), member, held, run.OperationID, &published) }
	backupSeedNFSRepo(t, master)
	if err := check(); err != nil {
		t.Fatal(err)
	}
	release := holdSharedNetwork(master, n.ID)
	if check() == nil {
		t.Fatal("attached during a bridge edit")
	}
	release()
	held.Source = "br2"
	if check() == nil {
		t.Fatal("attached to the wrong bridge")
	}
	edit := func(keep string, bridge string) error {
		return clusterNetworkBridgesRefusal(master, m, protocol.ResourceLifecycleRequest{ResourceID: n.ID, ExpectedGeneration: 1, Bridges: []protocol.HostBridge{{HostID: keep, Bridge: bridge}}})
	}
	if err := edit(a, "br0"); err == nil {
		t.Fatal("dropped the restoring host")
	}
	if err := edit(b, "br1"); err != nil {
		t.Fatal(err)
	}
	remove := &protocol.ResourceLifecycleRequest{Resource: "network", Action: "remove", ResourceID: n.ID, HostID: a, ClusterID: m.ClusterID, ExpectedGeneration: 1}
	if _, err := BeginClusterResourceRemoval(t.Context(), master, protocol.Command{OperationID: "remove-lan", Kind: "network-remove", ResourceLifecycle: remove}); err == nil || !strings.Contains(err.Error(), "restore") {
		t.Fatalf("removal during restore: %v", err)
	}
	run.Status = "failed"
	if err := saveClusterBackupRun(master, run); err != nil {
		t.Fatal(err)
	}
	if err := edit(a, "br0"); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreMemberRechecksSharedLink(t *testing.T) {
	master, member := joinedPair(t)
	a, b := master.State.HostID, member.State.HostID
	sys := useClusterNetworkSysfs(t)
	fakeBridge(t, sys, "br7")
	n := sharedLAN(b, 1, a, "br0", b, "br7")
	writeAppliedClusterNetwork(t, member, n)
	engine := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir))
	vm := claimTestVM(schedVM1, "web", "52:54:00:00:00:01")
	vm.NICs[0].NetworkID = n.ID
	check := func(want int) {
		t.Helper()
		nics, _, _, err := restoreNetworks(t.Context(), member, engine, vm, &protocol.BackupReferences{}, nil)
		if err != nil || len(nics) != want {
			t.Fatalf("got %d adapters, want %d, error %v", len(nics), want, err)
		}
	}
	check(1)
	fakeLink(t, sys, "br7", "0")
	check(0)
	fakeLink(t, sys, "br7", "1")
	check(1)
}

func TestRestoreOnEjectedMemberReleasesSharedNetwork(t *testing.T) {
	master, member := joinedPair(t)
	vm := claimTestVM(schedVM1, "web", "52:54:00:00:00:01")
	vm.NICs[0].NetworkID = "shared-1"
	run := claimRestore(t, member, "restore-shared", vm)
	if err := saveClusterBackupRun(master, run); err != nil {
		t.Fatal(err)
	}
	setMemberStatus(t, master, member.State.HostID, "ejected")
	remove := sharedLANEdit(master, 1, nil)
	remove.Action, remove.ResourceID = "remove", vm.NICs[0].NetworkID
	finish, err := BeginClusterResourceRemoval(t.Context(), master, protocol.Command{Kind: "network-remove", OperationID: strings.Repeat("a", 64), ResourceLifecycle: remove})
	if err != nil {
		t.Fatal(err)
	}
	finish(false, true)
}
