// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// leaveFixture gives one host the cluster-owned things an ejected member has to release:
// a cluster NFS repository (with a shared ISO file on it) and a cluster VLAN network.
type leaveFixture struct {
	repo    protocol.StorageRegistration
	media   protocol.Media
	vlan    protocol.NetworkRegistration
	isoPath string
}

func seedLeaveResources(t *testing.T, s *Store) leaveFixture {
	t.Helper()
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	repoDir := t.TempDir()
	// The command carries the client-shaped registration; Core's own resolved mount path is
	// the applied projection, exactly as a real register journals it.
	requested := protocol.StorageRegistration{
		ID: "repo-1", ClusterID: s.State.ClusterID, HostID: s.State.HostID, Name: "shared",
		Kind: protocol.StorageKindNFS, Generation: 1,
		Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/exports"}},
	}
	repo := requested
	repo.Path = repoDir
	entry, err := json.Marshal(map[string]any{
		"command":         protocol.Command{OperationID: "repo-op", Kind: "storage-register", Storage: &requested},
		"result":          protocol.Result{OperationID: "repo-op", Status: "succeeded"},
		"applied_storage": repo,
		"stage":           "verified",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "repo-op.json"), entry, 0600); err != nil {
		t.Fatal(err)
	}

	body := make([]byte, 40<<10)
	copy(body[32769:], "CD001")
	if err := os.MkdirAll(filepath.Join(repoDir, "nex/iso"), 0755); err != nil {
		t.Fatal(err)
	}
	rel := "nex/iso/iso-1.iso"
	isoPath := filepath.Join(repoDir, filepath.FromSlash(rel))
	if err := os.WriteFile(isoPath, body, 0644); err != nil {
		t.Fatal(err)
	}
	media := protocol.Media{
		ID:        protocol.MediaIDForFile(repo.ID, rel),
		ClusterID: s.State.ClusterID,
		HostID:    s.State.HostID,
		StorageID: repo.ID,
		Name:      "iso-1.iso",
		File:      rel,
		SizeBytes: int64(len(body)),
		Status:    "succeeded",
	}

	vlan := protocol.NetworkRegistration{ID: "vlan-100", ClusterID: s.State.ClusterID, HostID: s.State.HostID, Name: "Servers",
		Kind: "vlan", Source: protocol.GuestBridge("nexqa", 100), Uplink: "nexqa", VLAN: 100, Generation: 1}
	writeManagedJournal(t, dir, "vlan-op", protocol.Command{OperationID: "vlan-op", Kind: "network-register", Network: &vlan})
	return leaveFixture{repo: repo, media: media, vlan: vlan, isoPath: isoPath}
}

// seedLocalVM journals a VM this host keeps through the eject, holding the cluster ISO in its CD
// drive and its NIC on the cluster VLAN. Core never deletes it or edits its NICs to get past it.
func seedLocalVM(t *testing.T, s *Store, f leaveFixture) protocol.VMCreateSpec {
	t.Helper()
	vm := protocol.VMCreateSpec{ID: "11111111-1111-4111-8111-111111111111", ClusterID: s.State.ClusterID, HostID: s.State.HostID,
		Name: "Local", CPU: protocol.VMCPU{Count: 1, Model: "host-passthrough"},
		Memory: protocol.VMMemory{Mode: "dedicated", SizeMiB: 512},
		Disks:  []protocol.VMDisk{{StorageID: "local-disk", Name: "system", SizeGiB: 1, Bus: "virtio", BootOrder: 1}},
		NICs:   []protocol.VMNIC{{NetworkID: f.vlan.ID, Model: "virtio"}},
		Boot:   protocol.VMBoot{Firmware: "bios"}, MediaID: f.media.ID}
	writeManagedJournal(t, filepath.Join(s.dir, vmhost.JournalDir), "local-vm", protocol.Command{OperationID: "local-vm", Kind: "vm-create", VM: &vm})
	return vm
}

func appliedOf(t *testing.T, s *Store) *protocol.ManagedState {
	t.Helper()
	managed, _ := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).Applied(context.Background())
	if managed == nil {
		t.Fatal("managed state is unavailable")
	}
	return managed
}

func liveResourceCounts(t *testing.T, s *Store) (storage, media, networks int) {
	t.Helper()
	managed := appliedOf(t, s)
	for _, entry := range managed.Storage {
		if !entry.Tombstone {
			storage++
		}
	}
	isos, _ := vmhost.ScanManagedMedia(context.Background(), managed.Storage)
	media = len(isos)
	for _, entry := range managed.Networks {
		if !entry.Tombstone && protocol.IsClusterSharedNetwork(entry) {
			networks++
		}
	}
	return storage, media, networks
}

// ejectMember runs the real eject on the master and returns the ejected host.
func ejectMember(t *testing.T, lab *transferLab, op string) *Store {
	t.Helper()
	master, ejected := lab.host("master-1"), lab.host("member-1")
	if result := ExecuteClusterTransfer(context.Background(), master, transferCommand(op, "eject", "member-1", "master-1")); result.Status != "succeeded" {
		t.Fatalf("eject = %#v", result)
	}
	lab.requireSingleMaster("after the eject", "master-1")
	if record := peerState(t, ejected).Transfer; record == nil || record.Role != "ejected" || record.Stage != "leave" {
		t.Fatalf("ejected host record = %#v", peerState(t, ejected).Transfer)
	}
	return ejected
}

// Remove adopted ISO records before detaching their repository. The stable operation ID
// would replay a premature refusal indefinitely, blocking membership, mount and VLAN cleanup.
func TestEjectedHostReleasesClusterResourcesInDependencyOrder(t *testing.T) {
	lab := newTransferLab(t, 2)
	useClusterNetworkSysfs(t)
	member := lab.host("member-1")
	fixture := seedLeaveResources(t, member)
	if storage, media, networks := liveResourceCounts(t, member); storage != 1 || media != 1 || networks != 1 {
		t.Fatalf("fixture did not apply: storage=%d media=%d networks=%d", storage, media, networks)
	}
	ejected := ejectMember(t, lab, "op-eject-resources")
	oldCluster := ejected.State.ClusterID
	if !ResumeClusterLeave(context.Background(), ejected) {
		t.Fatalf("the ejected host did not re-initialize: %#v", peerState(t, ejected).Transfer)
	}
	if storage, media, networks := liveResourceCounts(t, ejected); storage != 0 || media != 0 || networks != 0 {
		t.Fatalf("cluster resources survived the leave: storage=%d media=%d networks=%d", storage, media, networks)
	}
	// The ISO file belongs to the cluster, not to this host: only the record leaves.
	if info, err := os.Stat(fixture.isoPath); err != nil || info.Size() != fixture.media.SizeBytes {
		t.Fatalf("the leave unlinked the cluster's own ISO file: %v", err)
	}
	if rec := peerState(t, ejected).Transfer; rec != nil && rec.LastError != "" {
		t.Fatalf("the leave completed with an error recorded: %s", rec.LastError)
	}
	if ejected.State.ClusterID == oldCluster || ejected.State.ClusterID == "" {
		t.Fatalf("the ejected host kept its old cluster ID %q", ejected.State.ClusterID)
	}
	state := peerState(t, ejected)
	if state.Membership.MasterHostID != "member-1" || state.Membership.ClusterID != ejected.State.ClusterID || len(state.Membership.Members) != 1 {
		t.Fatalf("the ejected host is not the master of its own new cluster: %#v", state.Membership)
	}
	if record := state.Transfer; record == nil || record.Stage != "done" || record.Status != "succeeded" {
		t.Fatalf("the leave did not report completion: %#v", record)
	}
	// A re-initialized host with nothing but tombstones left can be offered a join again.
	if err := ClusterJoinPrecheck(context.Background(), ejected, nil); err != nil {
		t.Fatalf("a cleanly left host cannot join a cluster again: %v", err)
	}
}

// The master removes an ejected host's swarm node, so the host's own leave must leave
// the swarm too; until it can, the leave stays open and says why.
func TestEjectedHostLeavesTheApplicationsSwarm(t *testing.T) {
	lab := newTransferLab(t, 2)
	useClusterNetworkSysfs(t)
	ejected := ejectMember(t, lab, "op-eject-swarm")
	old, left := appsLeaveSwarm, 0
	t.Cleanup(func() { appsLeaveSwarm = old })
	appsLeaveSwarm = func(context.Context) error {
		return errors.New("could not leave the applications swarm: Docker is not answering")
	}
	if ResumeClusterLeave(context.Background(), ejected) {
		t.Fatal("the host left its cluster while still in the cluster's swarm")
	}
	if record := peerState(t, ejected).Transfer; record == nil || record.Stage != "leave" || !strings.Contains(record.LastError, "swarm") {
		t.Fatalf("leave record = %#v", record)
	}
	appsLeaveSwarm = func(context.Context) error { left++; return nil }
	if !ResumeClusterLeave(context.Background(), ejected) || left != 1 {
		t.Fatalf("the leave did not finish once the swarm was left: left=%d %#v", left, peerState(t, ejected).Transfer)
	}
}

// A later signed eject in the same UTC hour must write a new cleanup receipt even when the
// master retained every resource generation. Otherwise Execute replays the first cycle's
// successful removal, whose tombstone was consumed by the intervening rejoin, and storage
// remains blocked by the apparently live ISO.
func TestSignedLeaveCleanupUsesCurrentMembershipAcrossSameHourCycles(t *testing.T) {
	member := peerStore(t, "member-1", "cluster-1")
	useClusterNetworkSysfs(t)
	fixture := seedLeaveResources(t, member)
	engine := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir))
	record := func(generation uint64) *clusterTransferRecord {
		return &clusterTransferRecord{OperationID: fmt.Sprintf("eject-cycle-%d", generation), Action: "eject", Role: "ejected", TargetHostID: member.State.HostID, MembershipGeneration: generation,
			Notice: &protocol.ClusterAuthorityNotice{ClusterID: member.State.ClusterID, TargetHostID: member.State.HostID, Membership: protocol.ClusterMembership{ClusterID: member.State.ClusterID, Generation: generation}}}
	}
	if first, retry := clusterLeaveCleanupOperation(record(25), "storage-detach", fixture.repo.ID, fixture.repo.Generation), clusterLeaveCleanupOperation(record(25), "storage-detach", fixture.repo.ID, fixture.repo.Generation); first != retry {
		t.Fatalf("one leave retry changed its cleanup operation: %s != %s", first, retry)
	} else if later := clusterLeaveCleanupOperation(record(27), "storage-detach", fixture.repo.ID, fixture.repo.Generation); first == later {
		t.Fatal("later membership reused the earlier leave cleanup operation")
	}
	if err := detachClusterSharedResources(context.Background(), member, engine, record(25)); err != nil {
		t.Fatalf("first signed leave cleanup: %v", err)
	}
	removal := func(resource, id string, generation, membership uint64) string {
		t.Helper()
		for _, entry := range journalEntries(t, member) {
			v := entry.Command.ResourceLifecycle
			matches := v != nil && v.Resource == resource && v.ResourceID == id && v.ExpectedGeneration == generation
			if resource == "storage" && entry.Command.StorageLifecycle != nil {
				s := entry.Command.StorageLifecycle
				matches = s.Action == "detach" && s.RepositoryID == id && s.ExpectedGeneration == generation
			}
			if entry.Result.Status == "succeeded" && matches {
				var raw map[string]any
				body, err := os.ReadFile(filepath.Join(member.dir, vmhost.JournalDir, entry.Command.OperationID+".json"))
				if err != nil || json.Unmarshal(body, &raw) != nil {
					t.Fatalf("read %s cleanup: %v", resource, err)
				}
				cleanup, _ := raw["eject_cleanup"].(map[string]any)
				if cleanup["MembershipGeneration"] == float64(membership) {
					return entry.Command.OperationID
				}
			}
		}
		t.Fatalf("missing membership-%d %s cleanup", membership, resource)
		return ""
	}
	storageRemoval := removal("storage", fixture.repo.ID, fixture.repo.Generation, 25)
	networkRemoval := removal("network", fixture.vlan.ID, protocol.NetworkGeneration(fixture.vlan), 25)
	// These are the durable receipts written by the normal rejoin paths.
	storageRequest := fixture.repo
	storageRequest.Path = ""
	storageReceipt := map[string]any{"command": protocol.Command{OperationID: "storage-rejoin", Kind: "storage-register", Storage: &storageRequest}, "result": protocol.Result{OperationID: "storage-rejoin", Status: "succeeded"}, "applied_storage": fixture.repo, "eject_cleanup_reapply": map[string]any{"RemovalOperationID": storageRemoval, "MembershipGeneration": 26}}
	body, err := json.Marshal(storageReceipt)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(member.dir, vmhost.JournalDir, "storage-rejoin.json"), body, 0600); err != nil {
		t.Fatal(err)
	}
	networkReceipt := map[string]any{"command": protocol.Command{OperationID: "network-rejoin", Kind: "network-register", Network: &fixture.vlan}, "result": protocol.Result{OperationID: "network-rejoin", Status: "succeeded"}, "eject_cleanup_reapply": map[string]any{"RemovalOperationID": networkRemoval, "MembershipGeneration": 26}}
	body, err = json.Marshal(networkReceipt)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(member.dir, vmhost.JournalDir, "network-rejoin.json"), body, 0600); err != nil {
		t.Fatal(err)
	}
	if storage, media, networks := liveResourceCounts(t, member); storage != 1 || media != 1 || networks != 1 {
		t.Fatalf("intervening rejoin did not restore resources: storage=%d media=%d networks=%d", storage, media, networks)
	}
	if err := saveClusterTransfer(member, record(27)); err != nil {
		t.Fatal(err)
	}
	if !ResumeClusterLeave(context.Background(), member) {
		t.Fatalf("second same-hour signed leave did not reinitialize: %#v", peerState(t, member).Transfer)
	}
	if storage, media, networks := liveResourceCounts(t, member); storage != 0 || media != 0 || networks != 0 {
		t.Fatalf("second leave kept cluster resources: storage=%d media=%d networks=%d", storage, media, networks)
	}
	secondStorage := removal("storage", fixture.repo.ID, fixture.repo.Generation, 27)
	secondNetwork := removal("network", fixture.vlan.ID, protocol.NetworkGeneration(fixture.vlan), 27)
	if secondStorage == storageRemoval || secondNetwork == networkRemoval {
		t.Fatalf("a later leave reused cleanup receipts: storage=%t network=%t", secondStorage == storageRemoval, secondNetwork == networkRemoval)
	}
}

// A local VM using cluster media or a VLAN blocks leave. Name the VM and retry next tick
// without journaling the refusal, deleting the VM or changing its NICs.
func TestLeaveRefusalNamesTheLocalVMJournalsNothingAndConverges(t *testing.T) {
	lab := newTransferLab(t, 2)
	useClusterNetworkSysfs(t)
	member := lab.host("member-1")
	fixture := seedLeaveResources(t, member)
	vm := seedLocalVM(t, member, fixture)
	ejected := ejectMember(t, lab, "op-eject-blocked")
	before := clusterJournalEntries(t, ejected)
	for pass := 0; pass < 5; pass++ {
		if ResumeClusterLeave(context.Background(), ejected) {
			t.Fatalf("pass %d: the leave completed while a local VM still held cluster resources", pass)
		}
		record := peerState(t, ejected).Transfer
		if record == nil || record.Stage != "leave" {
			t.Fatalf("pass %d: leave record = %#v", pass, record)
		}
		if !strings.Contains(record.LastError, vm.ID) {
			t.Fatalf("pass %d: the blocker is not named: %q", pass, record.LastError)
		}
		if n := clusterJournalEntries(t, ejected); n != before {
			t.Fatalf("pass %d: a refused leave journalled %d entries (was %d)", pass, n, before)
		}
	}
	// The master's own record is its own work: the membership without that host is written
	// and durable, and that is all it reports. What says whether the host has actually left
	// is the host's own report, which is what the Controller projects per participant.
	if master := ClusterTransferReport(lab.host("master-1")); master == nil || master.Stage != "done" {
		t.Fatalf("master transfer = %#v", master)
	}
	// The host reports its own progress honestly while it has not left.
	status := ClusterTransferReport(ejected)
	if status == nil || status.Role != "ejected" || status.Stage != "leave" {
		t.Fatalf("reported transfer = %#v", status)
	}
	if status.Status != "pending" && status.Status != "needs_attention" {
		t.Fatalf("a stranded host reported %q", status.Status)
	}
	if !strings.Contains(status.Error, vm.ID) {
		t.Fatalf("the reported blocker does not name the VM: %q", status.Error)
	}
	// The operator detaches the VM from the cluster ISO and the cluster VLAN. Nothing else changes.
	freed := vm
	freed.MediaID, freed.NICs, freed.Revision = "", nil, 1
	writeManagedJournal(t, filepath.Join(ejected.dir, vmhost.JournalDir), "local-vm-2", protocol.Command{OperationID: "local-vm-2", Kind: "vm-update", VM: &freed})
	if !ResumeClusterLeave(context.Background(), ejected) {
		t.Fatalf("the leave did not converge on the next tick: %#v", peerState(t, ejected).Transfer)
	}
	if storage, media, networks := liveResourceCounts(t, ejected); storage != 0 || media != 0 || networks != 0 {
		t.Fatalf("cluster resources survived the leave: storage=%d media=%d networks=%d", storage, media, networks)
	}
	if vms := appliedOf(t, ejected).VMs; len(vms) != 1 || vms[0].ID != vm.ID {
		t.Fatalf("the leave touched the host's local VM: %#v", vms)
	}
}

// The bound the hour-pinned operation ID buys the leave, measured the way the cluster network
// converge loop measures it: a persistent refusal is a precondition, so a day of ticks mints
// no journal entry at all and the host cannot reach the engine's 10000-entry cap by leaving.
func TestLeaveJournalGrowthIsBoundedOverASimulatedDay(t *testing.T) {
	lab := newTransferLab(t, 2)
	useClusterNetworkSysfs(t)
	member := lab.host("member-1")
	fixture := seedLeaveResources(t, member)
	seedLocalVM(t, member, fixture)
	ejected := ejectMember(t, lab, "op-eject-day")
	before := clusterJournalEntries(t, ejected)
	base := time.Date(2026, 9, 19, 0, 0, 0, 0, time.UTC)
	previous := clusterConvergeNow
	t.Cleanup(func() { clusterConvergeNow = previous })
	for tick := time.Duration(0); tick < 24*time.Hour; tick += time.Minute {
		clusterConvergeNow = func() time.Time { return base.Add(tick) }
		if ResumeClusterLeave(context.Background(), ejected) {
			t.Fatalf("the leave completed at %v although the blocker stands", tick)
		}
	}
	if n := clusterJournalEntries(t, ejected); n != before {
		t.Fatalf("a day of refused leave ticks journalled %d entries (was %d)", n, before)
	}
}

// Recovery for a host the released build already stranded: its journal holds the failed
// storage-detach under the old stable operation ID and its membership says ejected. It must
// finish by itself on the next ticks after the upgrade, with no manual state edit and no
// master involvement at all.
func TestStrandedEjectedHostConvergesAfterUpgrade(t *testing.T) {
	lab := newTransferLab(t, 2)
	useClusterNetworkSysfs(t)
	member := lab.host("member-1")
	fixture := seedLeaveResources(t, member)
	ejected := ejectMember(t, lab, "op-eject-stranded")
	// Exactly what the released build left behind: the leave's stable-ID storage-detach,
	// stored failed because the adopted ISO still referenced the repository.
	digest := sha256.Sum256([]byte("cluster-leave\x00storage\x00" + fixture.repo.ID))
	op := "leave-" + fmt.Sprintf("%x", digest[:])[:32]
	entry, err := json.Marshal(map[string]any{
		"command": protocol.Command{OperationID: op, Kind: "storage-detach", StorageLifecycle: &protocol.StorageLifecycleRequest{
			Action: "detach", RepositoryID: fixture.repo.ID, ClusterID: fixture.repo.ClusterID, HostID: fixture.repo.HostID, ExpectedGeneration: 1}},
		"result": protocol.Result{OperationID: op, Status: "failed", Error: "storage cannot detach while used by ISO " + fixture.media.ID},
		"stage":  "validating",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(ejected.dir, vmhost.JournalDir, op+".json"), entry, 0600); err != nil {
		t.Fatal(err)
	}
	// No master: the stranded host finishes on its own tick.
	if !ResumeClusterLeave(context.Background(), ejected) {
		t.Fatalf("the stranded host did not converge: %#v", peerState(t, ejected).Transfer)
	}
	if storage, media, networks := liveResourceCounts(t, ejected); storage != 0 || media != 0 || networks != 0 {
		t.Fatalf("cluster resources survived the recovery: storage=%d media=%d networks=%d", storage, media, networks)
	}
	if err := ClusterJoinPrecheck(context.Background(), ejected, nil); err != nil {
		t.Fatalf("a recovered host cannot join a cluster again: %v", err)
	}
}

// The master refuses the eject while the target keeps a local VM that depends on a resource
// leaving with the cluster, from its own per-member inventory, so the operator fixes it before
// the eject instead of discovering a stranded host afterwards.
func TestEjectIsRefusedWhileALocalVMDependsOnAClusterResource(t *testing.T) {
	lab := storageRemovalLab(t, 2)
	useClusterNetworkSysfs(t)
	master, member := lab.host("master-1"), lab.host("member-1")
	fixture := seedLeaveResources(t, master)
	vm := protocol.VMCreateSpec{ID: "22222222-2222-4222-8222-222222222222", ClusterID: member.State.ClusterID, HostID: member.State.HostID,
		Name: "Local", CPU: protocol.VMCPU{Count: 1, Model: "host-passthrough"},
		Memory: protocol.VMMemory{Mode: "dedicated", SizeMiB: 512},
		NICs:   []protocol.VMNIC{{NetworkID: fixture.vlan.ID, Model: "virtio"}},
		Boot:   protocol.VMBoot{Firmware: "bios"}}
	writeClusterVMInventory(t, master, member.State.HostID, []protocol.VMCreateSpec{vm})
	result := ExecuteClusterTransfer(context.Background(), master, transferCommand("op-refuse-local", "eject", "member-1", "master-1"))
	if result.Status == "succeeded" || !strings.Contains(result.Error, vm.ID) || !strings.Contains(result.Error, fixture.vlan.ID) {
		t.Fatalf("eject with a dependent local VM = %#v", result)
	}
	lab.requireSingleMaster("after a refused eject", "master-1")
	if record := peerState(t, master).Transfer; record != nil && record.Frozen {
		t.Fatalf("a refused eject left the authority frozen: %#v", record)
	}
	// The same VM on a network the cluster does not own is no reason to refuse.
	free := vm
	free.NICs = []protocol.VMNIC{{NetworkID: "local-bridge", Model: "virtio"}}
	free.Disks = []protocol.VMDisk{{StorageID: "local-disk", Name: "system", SizeGiB: 1, Bus: "virtio", BootOrder: 1}}
	if err := os.MkdirAll(filepath.Join(member.dir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	writeManagedJournal(t, filepath.Join(member.dir, vmhost.JournalDir), "local-only-vm", protocol.Command{OperationID: "local-only-vm", Kind: "vm-create", VM: &free})
	writeClusterVMInventory(t, master, member.State.HostID, []protocol.VMCreateSpec{free})
	writeClusterVMRecord(t, master, clusterVMRecord{ClusterID: free.ClusterID, VMID: free.ID, HostID: free.HostID, State: "stopped", Epoch: 1, Spec: free})
	if result := ExecuteClusterTransfer(context.Background(), master, transferCommand("op-allow-local", "eject", "member-1", "master-1")); result.Status != "succeeded" {
		t.Fatalf("eject with an independent local VM = %#v", result)
	}
	if _, kept := clusterVMRecords(t, master)[free.ID]; kept {
		t.Fatal("local VM owner record survived the eject")
	}
	if !ResumeClusterLeave(context.Background(), member) {
		t.Fatalf("local VM eject did not reinitialize: %#v", peerState(t, member).Transfer)
	}
	if vms := appliedOf(t, member).VMs; len(vms) != 1 || vms[0].ID != free.ID || vms[0].ClusterID != member.State.ClusterID || vms[0].HostID != member.State.HostID {
		t.Fatalf("local VM was not retained in the new cluster: %#v", vms)
	}
}

func writeClusterVMInventory(t *testing.T, s *Store, host string, vms []protocol.VMCreateSpec) {
	t.Helper()
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	if state.Inventory == nil {
		state.Inventory = map[string]clusterVMInventory{}
	}
	membership, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	state.Inventory[host] = clusterVMInventory{HostID: host, Generation: membership.Generation, VMs: vms, ObservedAt: time.Now().UTC()}
	if err = saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
}

// A shared ISO repository that cannot be scanned holds up only the eject of a host whose VMs have an
// ISO attached: a host whose VMs use none is ejected without scanning it.
func TestEjectWithoutAttachedISOsIgnoresAnUnscannableShare(t *testing.T) {
	lab := storageRemovalLab(t, 2)
	useClusterNetworkSysfs(t)
	master, member := lab.host("master-1"), lab.host("member-1")
	seedLeaveResources(t, master)
	vm := protocol.VMCreateSpec{ID: "22222222-2222-4222-8222-222222222222", ClusterID: member.State.ClusterID, HostID: member.State.HostID,
		Name: "Local", CPU: protocol.VMCPU{Count: 1, Model: "host-passthrough"}, Memory: protocol.VMMemory{Mode: "dedicated", SizeMiB: 512},
		NICs:  []protocol.VMNIC{{NetworkID: "local-bridge", Model: "virtio"}},
		Disks: []protocol.VMDisk{{StorageID: "local-disk", Name: "system", SizeGiB: 1, Bus: "virtio", BootOrder: 1}},
		Boot:  protocol.VMBoot{Firmware: "bios"}}
	if err := os.MkdirAll(filepath.Join(member.dir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	writeManagedJournal(t, filepath.Join(member.dir, vmhost.JournalDir), "local-only-vm", protocol.Command{OperationID: "local-only-vm", Kind: "vm-create", VM: &vm})
	writeClusterVMInventory(t, master, member.State.HostID, []protocol.VMCreateSpec{vm})
	writeClusterVMRecord(t, master, clusterVMRecord{ClusterID: vm.ClusterID, VMID: vm.ID, HostID: vm.HostID, State: "stopped", Epoch: 1, Spec: vm})
	vmhost.SetStorageRootMounted(func(string) bool { return false })
	t.Cleanup(func() { vmhost.SetStorageRootMounted(func(string) bool { return true }) })
	if result := ExecuteClusterTransfer(context.Background(), master, transferCommand("op-unscannable", "eject", "member-1", "master-1")); result.Status != "succeeded" {
		t.Fatalf("eject of a host without attached ISOs = %#v", result)
	}
}

func TestEjectArchivesTerminalBondNetworkParents(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	binding := protocol.BondBinding{HostID: member.State.HostID, MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	request := protocol.BondNetworkRequest{OperationID: "old-parent", ClusterID: member.State.ClusterID, HostID: member.State.HostID, Bond: protocol.Bond{ClusterID: member.State.ClusterID, Name: "Uplink", Mode: "active-backup", Bindings: []protocol.BondBinding{binding}}, Network: protocol.NetworkRegistration{ClusterID: member.State.ClusterID, HostID: member.State.HostID, Name: "Guests", Kind: "vlan", VLAN: 10}}
	network := request.Network
	network.ID, network.OperationID = "network-"+bondNetworkChild(request.OperationID, "network-id")[:32], bondNetworkChild(request.OperationID, "network")
	previousMembership := peerState(t, member).Membership
	previousMembership.MasterHostID = member.State.HostID
	allocated, err := normalizeBondCreate(protocol.BondRequest{OperationID: bondNetworkChild(request.OperationID, "bond"), HostID: member.State.HostID, Action: "create", Bond: request.Bond}, previousMembership)
	if err != nil {
		t.Fatal(err)
	}
	network.Generation, network.Uplink = 1, allocated.Bond.Bindings[0].Device
	network.Source = protocol.GuestBridge(network.Uplink, network.VLAN)
	record := bondNetworkRecord{Request: request, Operation: protocol.BondNetworkOperation{OperationID: request.OperationID, ClusterID: request.ClusterID, HostID: request.HostID, Revision: 1, Stage: "completed", Status: "succeeded", BondID: allocated.Bond.ID, Bond: &allocated.Bond, NetworkID: network.ID, Network: &network, ObservedAt: time.Now().UTC()}, ReservedGrowthBytes: bondNetworkReservedGrowth}
	if err := saveBondNetworkRecords(member, []bondNetworkRecord{record}); err != nil {
		t.Fatal(err)
	}
	if result := ExecuteClusterTransfer(context.Background(), master, transferCommand("eject-parent", "eject", member.State.HostID, master.State.HostID)); result.Status != "succeeded" {
		t.Fatalf("eject: %+v", result)
	}
	if !ResumeClusterLeave(context.Background(), member) {
		t.Fatalf("leave: %+v", peerState(t, member).Transfer)
	}
	if records, err := readBondNetworkRecords(member); err != nil || len(records) != 0 {
		t.Fatalf("foreign parents survived: %+v %v", records, err)
	}
	if entries, err := os.ReadDir(filepath.Join(member.dir, "retired/bond-network-authority")); err != nil || len(entries) != 1 {
		t.Fatalf("archive: %+v %v", entries, err)
	}
	if _, _, err := buildClusterAuthorityReplica(member); err != nil {
		t.Fatalf("new authority: %v", err)
	}
	if err := ClusterJoinPrecheck(context.Background(), member, nil); err != nil {
		t.Fatalf("later join: %v", err)
	}
}

func TestEjectWithoutReplicaUsesLatestBondRemoval(t *testing.T) {
	s := peerStore(t, "host-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	state := peerState(t, s)
	record := &clusterTransferRecord{OperationID: "eject-1", Role: "ejected", Action: "eject", Stage: "leave", NewClusterID: "cluster-2"}
	state.Transfer = record
	if err := saveClusterPeer(s, state); err != nil {
		t.Fatal(err)
	}
	bond := p04DesiredBond(t, s, "bond-1")
	write := func(operation, action string, generation uint64) {
		t.Helper()
		current := bond
		current.Generation = generation
		expected := generation - 1
		request := &protocol.BondRequest{OperationID: operation, HostID: s.State.HostID, Action: action, ExpectedGeneration: expected, Bond: current}
		p04WriteBondJournal(t, s, protocol.Command{OperationID: operation, Kind: "bond-local-" + action, Bond: request}, protocol.Result{OperationID: operation, Status: "succeeded"})
	}
	write("local-create", "create", 1)
	write("local-remove", "remove", 2)
	write("local-update", "update", 3)
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	if err := preserveEjectedBondAuthority(context.Background(), s, engine, record); err == nil {
		t.Fatal("live retained bond accepted without source replica")
	}
	write("local-remove", "remove", 4)
	if err := preserveEjectedBondAuthority(context.Background(), s, engine, record); err != nil {
		t.Fatalf("removed bond: %v", err)
	}
	if complete, err := engine.EjectedBondRehomeComplete("cluster-1", "cluster-2", "host-1", "eject-1"); err != nil || !complete {
		t.Fatalf("missing-replica empty boundary not durable: %v %v", complete, err)
	}
}

func TestMissedEjectIgnoresOtherHostsStaleBondReservation(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	binding := protocol.BondBinding{HostID: master.State.HostID, Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-other", ClusterID: master.State.ClusterID, Name: "Other host", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	request := protocol.BondRequest{OperationID: "desired-other", HostID: master.State.HostID, Action: "create", Bond: bond}
	engine := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir))
	if result, err := engine.ExecuteMasterBondCreate(context.Background(), protocol.Command{OperationID: request.OperationID, Kind: "bond-create", Bond: &request}, func() (func(), error) { return func() {}, nil }); err != nil || result.Status != "succeeded" {
		t.Fatalf("desired bond: %+v %v", result, err)
	}
	membership := peerState(t, master).Membership
	request.OperationID = bondChildOperation(bond.ID, master.State.HostID, "create", bond.Generation)
	if _, err := reserveClusterBondChild(master, master.State.HostID, clusterBondPrepareRequest{MembershipGeneration: membership.Generation, Request: request}); err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)
	// A former master can also retain the previous cluster's local outcome authority.
	stale, err := loadClusterBondOutcomes(master)
	if err != nil {
		t.Fatal(err)
	}
	if err := saveClusterBondOutcomes(member, stale); err != nil {
		t.Fatal(err)
	}
	// An offline member retains this signed snapshot after the other host settles its work.
	recordMissedClusterEject(member, protocol.ClusterAuthorityStatus{HostID: master.State.HostID, MembershipGeneration: membership.Generation + 1, CallerStatus: "ejected"})
	state := peerState(t, member)
	state.Transfer.NewClusterID = "new-cluster"
	if err := saveClusterPeer(member, state); err != nil {
		t.Fatal(err)
	}
	if err := preserveEjectedBondAuthority(context.Background(), member, vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir)), state.Transfer); err != nil {
		t.Fatalf("missed eject: %v", err)
	}
	if err := reinitializeOwnCluster(context.Background(), member, state.Transfer); err != nil {
		t.Fatalf("former-master leave with unrelated stale reservation: %v", err)
	}
	// A restart between the final membership write and the outer leave receipt is complete.
	if final := peerState(t, member); final.Transfer == nil || final.Transfer.Stage != "done" || final.Transfer.Status != "succeeded" {
		t.Fatalf("new membership retained an unfinished eject: %+v", final.Transfer)
	}
	if ResumeClusterLeave(context.Background(), member) {
		t.Fatal("completed eject changed identity after restart")
	}
}

func TestEjectPrivateRetirementAllowsLaterJoin(t *testing.T) {
	for _, authority := range []bool{false, true} {
		t.Run(map[bool]string{false: "member", true: "former-master"}[authority], func(t *testing.T) {
			lab := newTransferLab(t, 1)
			master, member := lab.host("master-1"), lab.host("member-1")
			network := protocol.NetworkRegistration{ID: "private-retired", ClusterID: member.State.ClusterID, HostID: member.State.HostID, Name: "Private", Kind: "private", Generation: 1, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450}}
			network.Source, _ = vmhost.PrivateNetworkDevices(network.ID)
			writeAppliedClusterNetwork(t, member, network)
			if authority {
				raw := network
				private := *network.Private
				private.VNI = 0
				raw.Source, raw.Private = "", &private
				request := protocol.Command{OperationID: "private-allocation", Kind: "network-register", Network: &raw}
				encoded, _ := json.Marshal(request)
				if err := savePrivateVNIs(member, []protocol.PrivateVNIReservation{{NetworkID: network.ID, OperationID: request.OperationID, VNI: 7, Request: &request, RequestDigest: fmt.Sprintf("%x", sha256.Sum256(encoded))}}); err != nil {
					t.Fatal(err)
				}
			}
			// The local leave completed its native teardown before the process stopped.
			remove := protocol.Command{OperationID: "private-cleanup", Kind: "network-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{Resource: "network", Action: "remove", ResourceID: network.ID, ClusterID: network.ClusterID, HostID: network.HostID, ExpectedGeneration: 1}}
			data, _ := json.Marshal(map[string]any{"command": remove, "result": protocol.Result{OperationID: remove.OperationID, Status: "succeeded"}})
			if err := os.WriteFile(filepath.Join(member.dir, vmhost.JournalDir, remove.OperationID+".json"), data, 0600); err != nil {
				t.Fatal(err)
			}
			if result := ExecuteClusterTransfer(context.Background(), master, transferCommand("eject-private-retired", "eject", member.State.HostID, master.State.HostID)); result.Status != "succeeded" {
				t.Fatalf("eject: %+v", result)
			}
			if err := os.WriteFile(clusterVMFile(member), []byte("invalid"), 0600); err != nil {
				t.Fatal(err)
			}
			if !ResumeClusterLeave(context.Background(), member) {
				t.Fatalf("leave: %+v", peerState(t, member).Transfer)
			}
			if peerState(t, member).Transfer.Stage == "done" {
				t.Fatal("injected ownership failure did not interrupt leave")
			}
			if current, err := loadPrivateVNIs(member); err != nil || len(current) != 0 {
				t.Fatalf("source authority survived interrupted archive: %+v %v", current, err)
			}
			if err := saveClusterVMs(member, clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{}}); err != nil {
				t.Fatal(err)
			}
			ResumeClusterLeave(context.Background(), member)
			if peerState(t, member).Transfer.Stage != "done" {
				t.Fatalf("leave retry: %+v", peerState(t, member).Transfer)
			}
			if err := ClusterJoinPrecheck(context.Background(), member, nil); err != nil {
				t.Fatalf("later join: %v", err)
			}
		})
	}
}
