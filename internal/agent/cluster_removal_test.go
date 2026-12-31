// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// repointClusterMaster makes the member pull from a stand-in master endpoint. The peer client
// still pins the real master's CA, so the stand-in must serve the master's TLS identity.
func repointClusterMaster(t *testing.T, member *Store, url string) {
	t.Helper()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(member)
	if err != nil {
		t.Fatal(err)
	}
	state.MasterURL = url
	if err = saveClusterPeer(member, state); err != nil {
		t.Fatal(err)
	}
}

// standInMaster serves handler with the master's peer TLS identity.
func standInMaster(t *testing.T, master *Store, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	config, err := ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

// writeAppliedClusterVM journals a valid succeeded definition: Core drops a journal whose
// command does not validate, so a half-filled spec would silently prove nothing.
func writeAppliedClusterVM(t *testing.T, s *Store, id, networkID, mediaID string) protocol.VMCreateSpec {
	t.Helper()
	vm := protocol.VMCreateSpec{
		ID: id, ClusterID: s.State.ClusterID, HostID: s.State.HostID, Name: "guest", GuestOS: "linux",
		CPU: protocol.VMCPU{Count: 1, Model: "host-passthrough"}, Memory: protocol.VMMemory{Mode: "dedicated", SizeMiB: 512},
		Disks: []protocol.VMDisk{{StorageID: "repo-1", Name: "system", SizeGiB: 1, Bus: "virtio", BootOrder: 2}},
		NICs:  []protocol.VMNIC{{NetworkID: networkID, Model: "virtio"}},
		Boot:  protocol.VMBoot{Firmware: "uefi", MediaBootOrder: 1}, MediaID: mediaID,
	}
	writeAppliedClusterVMSpec(t, s, vm)
	return vm
}

func writeAppliedClusterVMSpec(t *testing.T, s *Store, vm protocol.VMCreateSpec) {
	t.Helper()
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	op := "vm-" + vm.ID
	journal, err := json.Marshal(map[string]any{
		"command": protocol.Command{OperationID: op, Kind: "vm-create", VM: &vm},
		"result":  protocol.Result{OperationID: op, Status: "succeeded"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, op+".json"), journal, 0600); err != nil {
		t.Fatal(err)
	}
}

func journalEntries(t *testing.T, s *Store) []struct {
	Command protocol.Command `json:"command"`
	Result  protocol.Result  `json:"result"`
} {
	t.Helper()
	var out []struct {
		Command protocol.Command `json:"command"`
		Result  protocol.Result  `json:"result"`
	}
	entries, err := os.ReadDir(filepath.Join(s.dir, vmhost.JournalDir))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.dir, vmhost.JournalDir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var journal struct {
			Command protocol.Command `json:"command"`
			Result  protocol.Result  `json:"result"`
		}
		if json.Unmarshal(b, &journal) != nil {
			continue
		}
		out = append(out, journal)
	}
	return out
}

func memberNetworks(t *testing.T, s *Store) []protocol.NetworkRegistration {
	t.Helper()
	out, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedNetworks()
	if err != nil {
		t.Fatalf("applied networks: %v", err)
	}
	return out
}

func liveMemberNetwork(t *testing.T, s *Store, id string) (protocol.NetworkRegistration, bool) {
	t.Helper()
	for _, n := range memberNetworks(t, s) {
		if n.ID == id && !n.Tombstone {
			return n, true
		}
	}
	return protocol.NetworkRegistration{}, false
}

func memberNetworkTombstoned(t *testing.T, s *Store, id string) bool {
	t.Helper()
	for _, n := range memberNetworks(t, s) {
		if n.ID == id && n.Tombstone {
			return true
		}
	}
	return false
}

func clusterVLAN(id, cluster, host, name, uplink string, vlan int, generation uint64) protocol.NetworkRegistration {
	return protocol.NetworkRegistration{
		ID: id, ClusterID: cluster, HostID: host, Name: name, Kind: "vlan",
		Source: protocol.GuestBridge(uplink, vlan), Uplink: uplink, VLAN: vlan, Generation: generation,
	}
}

// joinedPair returns a master and a member that joined it, with the member pulling from the
// master's real peer handler. The VLANs here use uplink names no host has, so the native
// teardown sees an absent bridge and an absent stanza: a completed removal.
func joinedPair(t *testing.T) (*Store, *Store) {
	t.Helper()
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	ClearClusterConvergeStatusForTest(member)
	ClearClusterNetworkAccessForTest(master)
	return master, member
}

// A network the master no longer lists is removed on the member and tombstoned, so nothing
// rebuilds it. A VLAN this host kept from a former cluster is not this master's to remove.
func TestMemberRemovesNetworkTheMasterNoLongerLists(t *testing.T) {
	master, member := joinedPair(t)
	removed := clusterVLAN("vlan-gone", "cluster-1", member.State.HostID, "Servers", "nexqa", 100, 1)
	former := clusterVLAN("vlan-former", "old-cluster", member.State.HostID, "Old", "nexqb", 200, 1)
	local := protocol.NetworkRegistration{ID: "local-br", ClusterID: "cluster-1", HostID: member.State.HostID, Kind: "bridge", Source: "br0", Uplink: "nex0"}
	writeAppliedClusterNetwork(t, member, removed)
	writeAppliedClusterNetwork(t, member, former)
	writeAppliedClusterNetwork(t, member, local)

	if err := reconcileClusterNetworksFromMaster(context.Background(), member, time.Second); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if _, live := liveMemberNetwork(t, member, removed.ID); live {
		t.Fatal("member kept a network the master no longer lists")
	}
	if !memberNetworkTombstoned(t, member, removed.ID) {
		t.Fatal("removed network was not tombstoned on the member")
	}
	if _, live := liveMemberNetwork(t, member, former.ID); !live {
		t.Fatal("a former cluster's VLAN was removed by this cluster's master")
	}
	if _, live := liveMemberNetwork(t, member, local.ID); !live {
		t.Fatal("a host-local bridge was removed by cluster convergence")
	}
	// The master is unaware of the member's teardown: absence is the whole contract.
	if reported := ClusterNetworkMemberAccess(master, []protocol.NetworkRegistration{removed}); len(reported[0].MemberAccess) != 1 || reported[0].MemberAccess[0].Error == "" {
		t.Fatalf("master access rows = %#v", reported[0].MemberAccess)
	}
	// A later pass must not hand the removed network to EnsureAppliedNetwork, which would
	// rebuild its bridge, and must not re-register or re-remove it.
	entries := len(journalEntries(t, member))
	if err := reconcileClusterNetworksFromMaster(context.Background(), member, time.Second); err != nil {
		t.Fatalf("second pass: %v", err)
	}
	if _, live := liveMemberNetwork(t, member, removed.ID); live || !memberNetworkTombstoned(t, member, removed.ID) {
		t.Fatal("a second pass resurrected a removed network")
	}
	if after := len(journalEntries(t, member)); after != entries {
		t.Fatalf("a settled removal wrote %d more journal entries", after-entries)
	}
}

// Absence only means removal in a list that passed the gate. Every failing shape must
// return before the orphan loop, with the member's networks untouched.
func TestFailedMasterListRemovesNothing(t *testing.T) {
	entry := clusterVLAN("vlan-1", "cluster-1", "master-1", "Servers", "nexqa", 100, 1)
	foreign := clusterVLAN("vlan-2", "another-cluster", "master-1", "Foreign", "nexqa", 101, 1)

	cases := []struct {
		name    string
		handler http.HandlerFunc
		timeout time.Duration
	}{
		{"server error", func(w http.ResponseWriter, r *http.Request) { http.Error(w, "boom", http.StatusInternalServerError) }, time.Second},
		{"undecodable body", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("{not json")) }, time.Second},
		{"foreign cluster entry", func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode([]protocol.NetworkRegistration{foreign})
		}, time.Second},
		{"expired list context", func(w http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		}, 20 * time.Millisecond},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			master, member := joinedPair(t)
			server := standInMaster(t, master, c.handler)
			repointClusterMaster(t, member, server.URL)
			held := entry
			held.HostID = member.State.HostID
			writeAppliedClusterNetwork(t, member, held)

			if err := reconcileClusterNetworksFromMaster(context.Background(), member, c.timeout); err == nil {
				t.Fatal("a failing network list was accepted as authoritative")
			}
			if _, live := liveMemberNetwork(t, member, held.ID); !live {
				t.Fatal("a network was removed from a list that never passed the gate")
			}
		})
	}
}

// corruptJournal makes one entry of this host's managed journal unreadable, as a half-written
// or damaged file does. Every projection built from the journal is then a subset of what the
// host actually holds.
func corruptJournal(t *testing.T, s *Store) {
	t.Helper()
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "half-written.json"), []byte(`{"command":{`), 0600); err != nil {
		t.Fatal(err)
	}
}

// Members treat omissions as removals. Fail the whole list on journal damage
// to avoid tearing down cluster VLANs on every member.
func TestIncompleteMasterJournalFailsThePeerListClosed(t *testing.T) {
	master, member := joinedPair(t)
	held := clusterVLAN("vlan-1", "cluster-1", member.State.HostID, "Servers", "nexqa", 100, 1)
	writeAppliedClusterNetwork(t, member, held)
	corruptJournal(t, master)

	// The real peer handler, over the real peer TLS, answers 503 rather than 200 [].
	client, err := ClusterPeerClient(member, masterPeerURL(t, member))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	for _, path := range []string{"/api/v1/cluster/networks", "/api/v1/cluster/networks/vlan-1"} {
		response, err := client.Get(masterPeerURL(t, member) + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(io.LimitReader(response.Body, 1<<12))
		response.Body.Close()
		if response.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("%s = %d %q", path, response.StatusCode, body)
		}
		if !strings.Contains(string(body), "managed journal is incomplete") || strings.Contains(string(body), "half-written") {
			t.Fatalf("%s body = %q", path, body)
		}
	}
	// The member's gate already treats a non-200 list as "remove nothing"; prove it end to end.
	if err := reconcileClusterNetworksFromMaster(context.Background(), member, time.Second); err == nil {
		t.Fatal("an incomplete master list was accepted as authoritative")
	}
	if _, live := liveMemberNetwork(t, member, held.ID); !live {
		t.Fatal("a network was removed because the master could not read its own journal")
	}
	// A member that cannot read its own journal whole removes nothing either.
	corruptJournal(t, member)
	if err := removeOrphanClusterNetworks(context.Background(), member, map[string]bool{}, time.Second); err == nil {
		t.Fatal("a member tore down networks from its own incomplete journal")
	}
}

// A restored master may list a permanently removed ID. Refuse before Execute on
// every pass so the operator gets guidance without a new journal entry.
func TestMemberRefusesAResourceItAlreadyRemoved(t *testing.T) {
	master, member := joinedPair(t)
	vlan := clusterVLAN("vlan-back", "cluster-1", member.State.HostID, "Servers", "nexqa", 100, 1)
	writeAppliedClusterNetwork(t, member, vlan)

	// The member removes the network because the master does not list it, then the master lists it again.
	if err := reconcileClusterNetworksFromMaster(context.Background(), member, time.Second); err != nil {
		t.Fatalf("first network pass: %v", err)
	}
	if !memberNetworkTombstoned(t, member, vlan.ID) {
		t.Fatal("the member did not remove what the master stopped listing")
	}
	listed := vlan
	listed.HostID = master.State.HostID
	server := standInMaster(t, master, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/cluster/networks":
			_ = json.NewEncoder(w).Encode([]protocol.NetworkRegistration{listed})
		case "/api/v1/cluster/networks/" + listed.ID:
			_ = json.NewEncoder(w).Encode(listed)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	})
	repointClusterMaster(t, member, server.URL)

	before := len(journalEntries(t, member))
	var networkErr error
	for pass := 0; pass < 3; pass++ {
		networkErr = reconcileClusterNetworksFromMaster(context.Background(), member, time.Second)
		if networkErr == nil {
			t.Fatalf("pass %d: converge reported success for a resource this host removed", pass)
		}
	}
	if after := len(journalEntries(t, member)); after != before {
		t.Fatalf("re-listed removed resources wrote %d journal entries", after-before)
	}
	recordClusterConverge(member, clusterNetworkConvergeCheck, networkErr)
	checks := ClusterConvergeChecks(member)
	if len(checks) != 1 {
		t.Fatalf("converge checks = %#v", checks)
	}
	want := "cluster network " + vlan.ID + " was removed on this host and is listed again by the master; remove it on the master and add it again"
	if !strings.Contains(checks[0].Error, want) {
		t.Fatalf("network converge check = %q", checks[0].Error)
	}
	if _, live := liveMemberNetwork(t, member, vlan.ID); live {
		t.Fatal("a tombstoned resource came back")
	}
}

// A member refuses to tear down a network one of its own VMs uses, keeps the
// resource, reports the refusal in its converge check, and writes no journal entry for it
// however many passes run.
func TestMemberRefusesRemovalWhileALocalVMUsesTheResource(t *testing.T) {
	_, member := joinedPair(t)
	network := clusterVLAN("vlan-used", "cluster-1", member.State.HostID, "Servers", "nexqa", 100, 1)
	writeAppliedClusterNetwork(t, member, network)
	vm := writeAppliedClusterVM(t, member, "11111111-1111-4111-8111-111111111111", network.ID, "")
	before := len(journalEntries(t, member))

	for pass := 0; pass < 2; pass++ {
		networkErr := reconcileClusterNetworksFromMaster(context.Background(), member, time.Second)
		if networkErr == nil {
			t.Fatalf("pass %d: converge reported success while a local VM used the resource", pass)
		}
		recordClusterConverge(member, clusterNetworkConvergeCheck, networkErr)
	}
	if _, live := liveMemberNetwork(t, member, network.ID); !live {
		t.Fatal("a network a local VM uses was torn down")
	}
	if after := len(journalEntries(t, member)); after != before {
		t.Fatalf("refused removals wrote %d journal entries", after-before)
	}
	checks := ClusterConvergeChecks(member)
	if len(checks) != 1 || !strings.Contains(checks[0].Error, vm.ID) || !strings.Contains(checks[0].Error, network.ID) {
		t.Fatalf("network converge check = %#v", checks)
	}
	for _, check := range checks {
		if len(check.Error) > 240 {
			t.Fatalf("converge check message is unbounded: %d bytes", len(check.Error))
		}
	}
}

// A member that is behind must step through every generation Core defines, so the access
// generation it reports is one it actually applied. A changed VLAN is never re-plumbed; a
// changed uplink is a remap only when the master advanced the generation for it.
func TestClusterNetworkRenameSteps(t *testing.T) {
	current := clusterVLAN("vlan-1", "cluster-1", "member-1", "Servers", "nexqa", 100, 1)
	same := current
	if steps, remap, err := clusterNetworkRenameSteps(current, same); steps != 0 || remap || err != nil {
		t.Fatalf("identical entry = %d, %v, %v", steps, remap, err)
	}
	renamed := current
	renamed.Name, renamed.Generation = "Production", 2
	if steps, remap, err := clusterNetworkRenameSteps(current, renamed); steps != 1 || remap || err != nil {
		t.Fatalf("one rename = %d, %v, %v", steps, remap, err)
	}
	behind := current
	behind.Name, behind.Generation = "Production", 4
	if steps, _, err := clusterNetworkRenameSteps(current, behind); steps != 3 || err != nil {
		t.Fatalf("three renames behind = %d, %v", steps, err)
	}
	// Generation 0 means 1 on the wire; a master that never bumped must mean no work.
	zero, zeroed := current, current
	zero.Generation, zeroed.Generation = 0, 1
	if steps, _, err := clusterNetworkRenameSteps(zero, zeroed); steps != 0 || err != nil {
		t.Fatalf("effective generation 1 = %d, %v", steps, err)
	}
	if steps, remap, err := clusterNetworkRenameSteps(current, clusterVLAN("vlan-1", "cluster-1", "member-1", "Servers", "nexqc", 100, 3)); steps != 2 || !remap || err != nil {
		t.Fatalf("remap two generations behind = %d, %v, %v", steps, remap, err)
	}
	for _, changed := range []protocol.NetworkRegistration{
		clusterVLAN("vlan-1", "cluster-1", "member-1", "Servers", "nexqa", 101, 2),
		clusterVLAN("vlan-1", "cluster-1", "member-1", "Servers", "nexqc", 100, 1),
	} {
		if _, _, err := clusterNetworkRenameSteps(current, changed); err == nil || err.Error() != "cluster network vlan-1 changed uplink or VLAN; remove and re-add it" {
			t.Fatalf("re-plumb refusal = %v", err)
		}
	}
}

// A rename must reach Core as network-update at the member's own generation, never as a
// second network-register: the network's resource ID stays reserved by the first one.
func TestMemberRenameIssuesNetworkUpdate(t *testing.T) {
	_, member := joinedPair(t)
	useClusterNetworkSysfs(t)
	held := clusterVLAN("vlan-1", "cluster-1", member.State.HostID, "Servers", "nexqa", 100, 1)
	writeAppliedClusterNetwork(t, member, held)
	renamed := held
	renamed.Name, renamed.Generation = "Production", 2

	_ = applyClusterNetworkNative(context.Background(), member, renamed)
	updates, registers := 0, 0
	for _, journal := range journalEntries(t, member) {
		switch {
		case journal.Command.Kind == "network-update" && journal.Command.ResourceLifecycle != nil:
			updates++
			v := journal.Command.ResourceLifecycle
			if v.ResourceID != held.ID || v.ExpectedGeneration != 1 || v.Name != "Production" || v.ClusterID != member.State.ClusterID || v.HostID != member.State.HostID {
				t.Fatalf("rename payload = %#v", v)
			}
		case journal.Command.Kind == "network-register" && journal.Command.Network != nil && journal.Command.Network.ID == held.ID:
			registers++
		}
	}
	if updates != 1 || registers != 1 {
		t.Fatalf("rename journalled %d updates and %d registrations", updates, registers)
	}
}

// A member that applied its renames reports the master's generation, which is what the
// master accepts as proof of convergence. Reporting a generation it never applied would
// show the cluster converged while the member still held the old name.
func TestMemberReportsTheMasterGenerationAfterRenames(t *testing.T) {
	master, member := joinedPair(t)
	vlan := clusterVLAN("vlan-1", "cluster-1", master.State.HostID, "Production", "nexqa", 100, 3)
	writeAppliedClusterNetwork(t, master, vlan)
	held := vlan
	held.HostID, held.Name, held.Generation = member.State.HostID, "Servers", 1
	writeAppliedClusterNetwork(t, member, held)
	writeAppliedClusterNetworkRename(t, member, held.ID, 1, "Staging")
	writeAppliedClusterNetworkRename(t, member, held.ID, 2, "Production")

	local, live := liveMemberNetwork(t, member, held.ID)
	if !live || protocol.NetworkGeneration(local) != protocol.NetworkGeneration(vlan) || local.Name != "Production" {
		t.Fatalf("member network after renames = %#v", local)
	}
	if steps, _, err := clusterNetworkRenameSteps(local, vlan); steps != 0 || err != nil {
		t.Fatalf("converged member still owes %d renames (%v)", steps, err)
	}
	// The master only records an access report at a generation it currently holds.
	client, err := ClusterPeerClient(member, masterPeerURL(t, member))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	access := protocol.ClusterNetworkAccess{NetworkID: held.ID, HostID: member.State.HostID, Generation: protocol.NetworkGeneration(local), ObservedAt: time.Now().UTC()}
	if err = postClusterNetworkAccess(context.Background(), client, masterPeerURL(t, member), held.ID, access); err != nil {
		t.Fatalf("master refused the converged generation: %v", err)
	}
	stale := access
	stale.Generation = 1
	if err = postClusterNetworkAccess(context.Background(), client, masterPeerURL(t, member), held.ID, stale); err == nil {
		t.Fatal("master accepted an access report at a superseded generation")
	}
}

func masterPeerURL(t *testing.T, member *Store) string {
	t.Helper()
	url, err := ClusterMasterURL(member)
	if err != nil {
		t.Fatal(err)
	}
	return url
}

// writeAppliedClusterNetworkRename journals a succeeded rename, as Core records one.
func writeAppliedClusterNetworkRename(t *testing.T, s *Store, id string, expected uint64, name string) {
	t.Helper()
	op := "rename-" + id + "-" + name
	journal, err := json.Marshal(map[string]any{
		"command": protocol.Command{OperationID: op, Kind: "network-update", ResourceLifecycle: &protocol.ResourceLifecycleRequest{
			Resource: "network", Action: "update", ResourceID: id, ClusterID: s.State.ClusterID, HostID: s.State.HostID,
			ExpectedGeneration: expected, Name: name,
		}},
		"result": protocol.Result{OperationID: op, Status: "succeeded"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, op+".json"), journal, 0600); err != nil {
		t.Fatal(err)
	}
}

// The master removes a cluster resource for the whole cluster, so it refuses while any member's
// published VM still references it, and refuses whenever it cannot prove that it knows.
func TestMasterRefusesClusterWideResourceRemoval(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	owners, err := loadClusterVMs(master)
	if err != nil {
		t.Fatal(err)
	}
	delete(owners.Inventory, member.State.HostID)
	if err = saveClusterVMs(master, owners); err != nil {
		t.Fatal(err)
	}
	remove := protocol.Command{OperationID: strings.Repeat("a", 64), Kind: "network-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{
		Resource: "network", Action: "remove", ResourceID: "vlan-1", ClusterID: "cluster-1", HostID: master.State.HostID, ExpectedGeneration: 1,
	}}
	removeISO := protocol.Command{OperationID: strings.Repeat("b", 64), Kind: "media-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{
		Resource: "media", Action: "remove", ResourceID: "iso-1", ClusterID: "cluster-1", HostID: master.State.HostID, ExpectedGeneration: 1,
	}}

	// No member has published at this membership generation yet: fail closed.
	if _, err = BeginClusterResourceRemoval(context.Background(), master, remove); err == nil || err.Error() != "cluster VM inventory is incomplete; wait for every reachable member to report before removing this network" {
		t.Fatalf("stale inventory refusal = %v", err)
	}
	if _, err = BeginClusterResourceRemoval(context.Background(), master, removeISO); err == nil || !strings.HasSuffix(err.Error(), "removing this ISO") {
		t.Fatalf("stale ISO inventory refusal = %v", err)
	}

	vm := protocol.VMCreateSpec{
		ID: "22222222-2222-4222-8222-222222222222", ClusterID: "cluster-1", HostID: member.State.HostID,
		Name: "web", NICs: []protocol.VMNIC{{NetworkID: "vlan-1"}}, DriversMediaID: "iso-1",
	}
	state := clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{
		member.State.HostID: {HostID: member.State.HostID, Generation: membership.Generation, VMs: []protocol.VMCreateSpec{vm}},
	}}
	if err = saveClusterVMs(master, state); err != nil {
		t.Fatal(err)
	}
	if _, err = BeginClusterResourceRemoval(context.Background(), master, remove); err == nil ||
		err.Error() != "network cannot be removed while used by VM "+vm.ID+" on host "+member.State.HostID {
		t.Fatalf("member VM refusal = %v", err)
	}
	if _, err = BeginClusterResourceRemoval(context.Background(), master, removeISO); err == nil ||
		err.Error() != "ISO cannot be removed while attached to VM "+vm.ID+" on host "+member.State.HostID {
		t.Fatalf("member ISO refusal = %v", err)
	}
	// A member that drops out of ready still runs the VMs it last published: its stale
	// snapshot keeps holding the network rather than being skipped.
	setMemberStatus := func(status string) {
		t.Helper()
		clusterPeerMu.Lock()
		defer clusterPeerMu.Unlock()
		peer, err := loadClusterPeer(master)
		if err != nil {
			t.Fatal(err)
		}
		for i := range peer.Membership.Members {
			if peer.Membership.Members[i].HostID == member.State.HostID {
				peer.Membership.Members[i].Status = status
			}
		}
		if err = saveClusterPeer(master, peer); err != nil {
			t.Fatal(err)
		}
	}
	setMemberStatus("pending")
	if _, err = BeginClusterResourceRemoval(context.Background(), master, remove); err == nil || !strings.Contains(err.Error(), "used by VM "+vm.ID) {
		t.Fatalf("a not-ready member's VM stopped holding its network: %v", err)
	}
	setMemberStatus("ready")
	// A rename touches no VM definition, so the same inventory state allows it.
	rename := protocol.Command{OperationID: strings.Repeat("e", 64), Kind: "network-update", ResourceLifecycle: &protocol.ResourceLifecycleRequest{
		Resource: "network", Action: "update", ResourceID: "vlan-1", ClusterID: "cluster-1",
		HostID: master.State.HostID, ExpectedGeneration: 1, Name: "Production",
	}}
	if _, err = BeginClusterResourceRemoval(context.Background(), master, rename); err != nil {
		t.Fatalf("master refused a rename: %v", err)
	}

	// The VM stops using the resource: the master stops refusing.
	state.Inventory[member.State.HostID] = clusterVMInventory{HostID: member.State.HostID, Generation: membership.Generation}
	if err = saveClusterVMs(master, state); err != nil {
		t.Fatal(err)
	}
	setMemberStatus("pending")
	delete(state.Inventory, member.State.HostID)
	if err = saveClusterVMs(master, state); err != nil {
		t.Fatal(err)
	}
	if _, err = BeginClusterResourceRemoval(context.Background(), master, remove); err == nil || err.Error() != "cluster VM inventory is incomplete; wait for every reachable member to report before removing this network" {
		t.Fatalf("resource removal ignored a non-ejected member with no last-known inventory: %v", err)
	}
	setMemberStatus("ready")
	state.Inventory[member.State.HostID] = clusterVMInventory{HostID: member.State.HostID, Generation: membership.Generation}
	if err = saveClusterVMs(master, state); err != nil {
		t.Fatal(err)
	}
	finish, err := BeginClusterResourceRemoval(context.Background(), master, remove)
	if err != nil {
		t.Fatalf("master refused a removal no cluster VM uses: %v", err)
	}
	finish(true, true)

	// A member must not accept a Controller-issued removal at all; its own converge loop
	// applies the master's decision through the engine directly.
	memberCommand := remove
	memberCommand.ResourceLifecycle = &protocol.ResourceLifecycleRequest{
		Resource: "network", Action: "remove", ResourceID: "vlan-1", ClusterID: "cluster-1",
		HostID: member.State.HostID, ExpectedGeneration: 1,
	}
	if _, err = BeginClusterResourceRemoval(context.Background(), member, memberCommand); err == nil || !strings.Contains(err.Error(), "only the cluster master") {
		t.Fatalf("member accepted a Controller-issued removal: %v", err)
	}
}

// A single-host cluster is a cluster whose only host is its master. It has no member inventory to
// wait for, and Core's local dependency check still protects its own VMs.
func TestSingleHostClusterMasterMayRemove(t *testing.T) {
	master := peerStore(t, "solo-1", "cluster-solo")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []protocol.Command{
		{OperationID: strings.Repeat("c", 64), Kind: "network-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{
			Resource: "network", Action: "remove", ResourceID: "vlan-1", ClusterID: master.State.ClusterID, HostID: master.State.HostID, ExpectedGeneration: 1}},
		{OperationID: strings.Repeat("d", 64), Kind: "media-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{
			Resource: "media", Action: "remove", ResourceID: "iso-1", ClusterID: master.State.ClusterID, HostID: master.State.HostID, ExpectedGeneration: 1}},
	} {
		finish, err := BeginClusterResourceRemoval(context.Background(), master, cmd)
		if err != nil {
			t.Fatalf("single-host cluster refused %s: %v", cmd.Kind, err)
		}
		finish(true, true)
	}
}

func TestClusterResourceRemovalFenceSurvivesUncertainResultAndStoreReload(t *testing.T) {
	master := peerStore(t, "solo-fence", "cluster-fence")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	cmd := protocol.Command{OperationID: strings.Repeat("f", 64), Kind: "network-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{
		Resource: "network", Action: "remove", ResourceID: "vlan-1", ClusterID: master.State.ClusterID, HostID: master.State.HostID,
	}}
	finish, err := BeginClusterResourceRemoval(context.Background(), master, cmd)
	if err != nil {
		t.Fatal(err)
	}
	key := clusterResourceMutationKey("network", "vlan-1")
	state, err := loadClusterStorage(master)
	if err != nil || state.Mutations[key] != cmd.OperationID {
		t.Fatalf("resource mutation was not persisted before native removal: state=%#v err=%v", state.Mutations, err)
	}

	// A restarted Store sees the same unresolved marker, and snapshot/VM admission
	// cannot bind a new workload to the resource while its removal outcome is unknown.
	restarted := &Store{dir: master.dir, State: master.State}
	if err := clusterResourceMutationRefusal(restarted, protocol.VMCreateSpec{NICs: []protocol.VMNIC{{NetworkID: "vlan-1"}}}); err == nil {
		t.Fatal("VM admission ignored the durable resource-removal marker")
	}
	if _, err := BeginClusterResourceRemoval(context.Background(), restarted, protocol.Command{OperationID: strings.Repeat("1", 64), Kind: "network-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{
		Resource: "network", Action: "remove", ResourceID: "vlan-1", ClusterID: restarted.State.ClusterID, HostID: restarted.State.HostID,
	}}); err == nil || !strings.Contains(err.Error(), "another resource removal is pending") {
		t.Fatalf("a different operation replaced an unresolved marker: %v", err)
	}
	// An uncertain native/transport result retains the fence for exact reconciliation.
	finish(true, false)
	state, err = loadClusterStorage(restarted)
	if err != nil || state.Mutations[key] != cmd.OperationID {
		t.Fatalf("uncertain removal cleared its marker: state=%#v err=%v", state.Mutations, err)
	}
	_, mutations, err := clusterReplicaStorageAuthority(restarted)
	if err != nil || len(mutations) != 1 || mutations[0] != (protocol.ClusterResourceMutation{Resource: "network", ResourceID: "vlan-1", OperationID: cmd.OperationID}) {
		t.Fatalf("authority replica did not preserve the unresolved marker: %#v, %v", mutations, err)
	}

	// Only an exact definitive result clears the marker.
	retry, err := BeginClusterResourceRemoval(context.Background(), restarted, cmd)
	if err != nil {
		t.Fatalf("exact removal replay could not reconcile its marker: %v", err)
	}
	// A later admission refusal before Engine.Execute must not clear a marker
	// left by an earlier ambiguous attempt.
	retry(false, true)
	state, err = loadClusterStorage(restarted)
	if err != nil || state.Mutations[key] != cmd.OperationID {
		t.Fatalf("pre-execution refusal cleared an earlier ambiguous marker: state=%#v err=%v", state.Mutations, err)
	}
	retry(true, true)
	state, err = loadClusterStorage(restarted)
	if err != nil || state.Mutations[key] != "" {
		t.Fatalf("definitive removal did not clear its marker: state=%#v err=%v", state.Mutations, err)
	}
}

func TestResourceRemovalReconcileRetriesExactPendingOnlyAfterMasterAdmission(t *testing.T) {
	lab := newTransferLab(t, 1)
	master := lab.host("master-1")
	clusterVMMu.Lock()
	ownerState, err := loadClusterVMs(master)
	if err == nil {
		delete(ownerState.Inventory, "member-1")
		err = saveClusterVMs(master, ownerState)
	}
	clusterVMMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	cmd := protocol.Command{OperationID: strings.Repeat("a", 64), Kind: "network-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{
		Resource: "network", Action: "remove", ResourceID: "vlan-1", ClusterID: master.State.ClusterID, HostID: master.State.HostID, ExpectedGeneration: 1,
	}}
	writeResourceRemovalJournal(t, master, cmd, "needs_attention", "removing")
	key := clusterResourceMutationKey("network", "vlan-1")
	clusterStorageMu.Lock()
	storage, err := loadClusterStorage(master)
	if err == nil {
		storage.Mutations[key] = cmd.OperationID
		err = saveClusterStorage(master, storage)
	}
	clusterStorageMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	// The member has no current inventory. The exact pending entry cannot reach
	// Engine.Execute or clear an earlier marker until the master admission proves
	// the whole cluster safe and the replica ACK is current.
	engine := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir))
	completion, ready, err := reconcilePendingResourceRemoval(context.Background(), master, engine)
	if err == nil || ready {
		t.Fatalf("resource removal ran without complete master admission: ready=%v completion=%+v err=%v", ready, completion, err)
	}
	clusterStorageMu.Lock()
	storage, err = loadClusterStorage(master)
	clusterStorageMu.Unlock()
	if err != nil || storage.Mutations[key] != cmd.OperationID {
		t.Fatalf("admission refusal cleared earlier marker: mutations=%#v err=%v", storage.Mutations, err)
	}
	result, resultErr := engine.ResourceRemovalOutcome(context.Background(), cmd.OperationID)
	if resultErr != nil || result != nil {
		t.Fatalf("admission refusal executed native work: result=%+v err=%v", result, resultErr)
	}
}

func TestResourceRemovalReconcileSettlesExactTerminalJournalAfterCrash(t *testing.T) {
	master := peerStore(t, "solo-terminal", "cluster-terminal")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	cmd := protocol.Command{OperationID: strings.Repeat("b", 64), Kind: "network-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{
		Resource: "network", Action: "remove", ResourceID: "vlan-1", ClusterID: master.State.ClusterID, HostID: master.State.HostID, ExpectedGeneration: 1,
	}}
	writeResourceRemovalJournal(t, master, cmd, "failed", "validating")
	// Simulate a process exit after the terminal journal write but before the
	// original worker cleared the exact replicated marker.
	if _, err := BeginClusterResourceRemoval(context.Background(), master, cmd); err != nil {
		t.Fatal(err)
	}
	key := clusterResourceMutationKey("network", "vlan-1")
	engine := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir))
	completion, ready, err := reconcilePendingResourceRemoval(context.Background(), master, engine)
	if err != nil || !ready || completion.result.OperationID != cmd.OperationID || completion.result.Status != "failed" || !completion.background {
		t.Fatalf("terminal removal reconciliation = %+v, %v, %v", completion, ready, err)
	}
	clusterStorageMu.Lock()
	storage, err := loadClusterStorage(master)
	clusterStorageMu.Unlock()
	if err != nil || storage.Mutations[key] != "" {
		t.Fatalf("exact terminal evidence did not clear its marker: mutations=%#v err=%v", storage.Mutations, err)
	}
	if _, ready, err = reconcilePendingResourceRemoval(context.Background(), master, engine); err != nil || ready {
		t.Fatalf("settled terminal journal was retried again: ready=%v err=%v", ready, err)
	}
}

func writeResourceRemovalJournal(t *testing.T, s *Store, cmd protocol.Command, status, stage string) {
	t.Helper()
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	entry := struct {
		Command                      protocol.Command `json:"command"`
		Result                       protocol.Result  `json:"result"`
		Stage                        string           `json:"stage"`
		ResourceRemovalBeforeEffects bool             `json:"resource_removal_before_effects,omitempty"`
	}{
		Command:                      cmd,
		Result:                       protocol.Result{OperationID: cmd.OperationID, Status: status, ObservedAt: time.Now().Add(-2 * time.Minute)},
		Stage:                        stage,
		ResourceRemovalBeforeEffects: status == "failed" && stage != "removing",
	}
	body, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, cmd.OperationID+".json"), body, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestClusterResourceRemovalRequiresFreshExactReplicaAckBeforeReturning(t *testing.T) {
	lab := newTransferLab(t, 1)
	master := lab.host("master-1")
	cmd := protocol.Command{OperationID: "remove-vlan-1", Kind: "network-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{
		Resource: "network", Action: "remove", ResourceID: "vlan-1", ClusterID: master.State.ClusterID, HostID: master.State.HostID,
	}}
	if err := PushClusterAuthorityReplicas(context.Background(), master, time.Second); err != nil {
		t.Fatalf("baseline replica push: %v", err)
	}

	// Simulate a competing single-flight push. The previous ACK has the wrong digest
	// because it predates this marker, so a nil return from Push cannot authorize work.
	clusterReplicaMu.Lock()
	clusterReplicaPushing[master.dir] = true
	clusterReplicaMu.Unlock()
	if _, err := BeginClusterResourceRemoval(context.Background(), master, cmd); err == nil {
		t.Fatalf("single-flight push incorrectly authorized native removal: %v", err)
	}
	clusterReplicaMu.Lock()
	delete(clusterReplicaPushing, master.dir)
	clusterReplicaMu.Unlock()
	state, err := loadClusterStorage(master)
	if err != nil || state.Mutations[clusterResourceMutationKey("network", "vlan-1")] != "" {
		t.Fatalf("definite pre-native replica refusal retained a new marker: %#v (%v)", state.Mutations, err)
	}
	key := clusterResourceMutationKey("network", "vlan-1")
	state.Mutations[key] = cmd.OperationID // an earlier native attempt may have an unknown outcome
	if err := saveClusterStorage(master, state); err != nil {
		t.Fatal(err)
	}
	clusterReplicaMu.Lock()
	clusterReplicaPushing[master.dir] = true
	clusterReplicaMu.Unlock()
	if _, err := BeginClusterResourceRemoval(context.Background(), master, cmd); err == nil {
		t.Fatal("exact retry with no fresh ACK was accepted")
	}
	clusterReplicaMu.Lock()
	delete(clusterReplicaPushing, master.dir)
	clusterReplicaMu.Unlock()
	state, err = loadClusterStorage(master)
	if err != nil || state.Mutations[key] != cmd.OperationID {
		t.Fatalf("failed retry cleared a preexisting ambiguous marker: %#v (%v)", state.Mutations, err)
	}
	finishClusterStorageMutation(master, key, cmd.OperationID, true)

	// The member commits the marker but the response is lost. No native work may
	// begin; after a process restart, exact retry gets a fresh ACK idempotently.
	lab.drop("member-1", "POST:"+clusterReplicaPath)
	if _, err := BeginClusterResourceRemoval(context.Background(), master, cmd); err == nil {
		t.Fatal("lost replica acknowledgement authorized native removal")
	}
	state, err = loadClusterStorage(master)
	if err != nil || state.Mutations[key] != "" {
		t.Fatalf("new operation with a lost pre-effect ACK was not safely retired: %#v (%v)", state.Mutations, err)
	}
	memberReplica := storedReplica(t, lab.host("member-1"))
	if memberReplica == nil || !slices.Contains(memberReplica.Replica.ResourceMutations, protocol.ClusterResourceMutation{Resource: "network", ResourceID: "vlan-1", OperationID: cmd.OperationID}) {
		t.Fatalf("member did not store the exact marker before its reply was lost: %#v", memberReplica)
	}
	ClearClusterReplicaPostAcksForTest(master)
	lab.drop("member-1", "")
	finish, err := BeginClusterResourceRemoval(context.Background(), master, cmd)
	if err != nil {
		t.Fatalf("exact retry after lost ACK did not reconcile the stored replica: %v", err)
	}
	finish(true, true)
}

// The new lifecycle kinds must reach the engine with the host the payload names.
func TestResourceLifecycleCommandRouting(t *testing.T) {
	for _, kind := range []string{"network-remove", "network-update", "media-remove"} {
		if !managedCommand(kind) {
			t.Fatalf("%s is not an accepted managed command", kind)
		}
		cmd := protocol.Command{Kind: kind, ResourceLifecycle: &protocol.ResourceLifecycleRequest{HostID: "host-9"}}
		if commandHost(cmd) != "host-9" {
			t.Fatalf("%s routed to %q", kind, commandHost(cmd))
		}
	}
}

func TestClusterResourceRemovalWaitsForBackgroundPush(t *testing.T) {
	for _, timeout := range []bool{false, true} {
		name := "background push finishes"
		if timeout {
			name = "background push exceeds context deadline"
		}
		t.Run(name, func(t *testing.T) {
			master := peerStore(t, "solo-1", "cluster-solo")
			if err := EnsureClusterMembership(master); err != nil {
				t.Fatal(err)
			}
			clusterReplicaMu.Lock()
			clusterReplicaPushing[master.dir] = true
			clusterReplicaMu.Unlock()
			t.Cleanup(func() { clusterReplicaMu.Lock(); delete(clusterReplicaPushing, master.dir); clusterReplicaMu.Unlock() })
			duration := 5 * time.Second
			if timeout {
				duration = 50 * time.Millisecond
			} else {
				time.AfterFunc(100*time.Millisecond, func() { clusterReplicaMu.Lock(); delete(clusterReplicaPushing, master.dir); clusterReplicaMu.Unlock() })
			}
			ctx, cancel := context.WithTimeout(context.Background(), duration)
			defer cancel()
			command := protocol.Command{OperationID: "remove-private", Kind: "network-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{Resource: "network", Action: "remove", ResourceID: "private-1", ClusterID: master.State.ClusterID, HostID: master.State.HostID, ExpectedGeneration: 1}}
			finish, err := BeginClusterResourceRemoval(ctx, master, command)
			if timeout {
				if !errors.Is(err, errClusterAuthorityReplicaBusy) || finish != nil {
					t.Fatalf("busy removal lost its cause or admitted native work: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("background push prevented removal: %v", err)
			}
			finish(true, true)
		})
	}
}

// A member recorded behind is held to the VMs it last reported, at whatever generation, and the
// removal does not wait for its acknowledgement: it learns the removal from the replica.
func TestResourceRemovalHoldsAMemberRecordedBehindToItsLastReport(t *testing.T) {
	lab := promotionLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	pushReplicas(t, master)
	lab.powerOff(member.State.HostID)
	markMembersBehind(t, master, member.State.HostID)
	membership, err := Membership(master)
	if err != nil || membership.Generation < 2 {
		t.Fatalf("membership = %+v, %v", membership, err)
	}
	vm := protocol.VMCreateSpec{
		ID: "22222222-2222-4222-8222-222222222222", ClusterID: "cluster-1", HostID: member.State.HostID,
		Name: "web", NICs: []protocol.VMNIC{{NetworkID: "vlan-1"}},
	}
	state := clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{
		member.State.HostID: {HostID: member.State.HostID, Generation: membership.Generation - 1, VMs: []protocol.VMCreateSpec{vm}},
	}}
	if err = saveClusterVMs(master, state); err != nil {
		t.Fatal(err)
	}
	remove := protocol.Command{OperationID: strings.Repeat("a", 64), Kind: "network-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{
		Resource: "network", Action: "remove", ResourceID: "vlan-1", ClusterID: "cluster-1", HostID: master.State.HostID, ExpectedGeneration: 1,
	}}
	if _, err = BeginClusterResourceRemoval(context.Background(), master, remove); err == nil ||
		err.Error() != "network cannot be removed while used by VM "+vm.ID+" on host "+member.State.HostID {
		t.Fatalf("the last report of a member recorded behind stopped holding its network: %v", err)
	}
	state.Inventory[member.State.HostID] = clusterVMInventory{HostID: member.State.HostID, Generation: membership.Generation - 1}
	if err = saveClusterVMs(master, state); err != nil {
		t.Fatal(err)
	}
	finish, err := BeginClusterResourceRemoval(context.Background(), master, remove)
	if err != nil {
		t.Fatalf("a member recorded behind blocked a removal its last report allows: %v", err)
	}
	finish(true, true)
}

// A host that joined after the update knows a pre-change shared ISO by its path-derived ID. The
// master knows it by its journal ID, so removing it there must still see the joined host's VM.
func TestMasterRefusesRemovingALegacyISOAMemberUsesUnderItsDerivedID(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	path := filepath.Join(root, "nex", "iso", "old.iso")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	repo := protocol.StorageRegistration{ID: "stor-legacy", ClusterID: "cluster-1", HostID: master.State.HostID, Name: "legacy", Path: root}
	legacy := protocol.Media{ID: "legacy-iso-1", ClusterID: "cluster-1", HostID: master.State.HostID, StorageID: repo.ID, Name: "old.iso", File: "old.iso",
		SizeBytes: 40 << 10, SHA256: strings.Repeat("c", 64), OperationID: "legacy-import", Status: "succeeded"}
	now := time.Now().UTC()
	if err := os.MkdirAll(filepath.Join(master.dir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	for name, journal := range map[string]map[string]any{
		"legacy-storage": {"command": protocol.Command{OperationID: "legacy-storage", Kind: "storage-register", Storage: &repo}, "applied_storage": repo,
			"result": protocol.Result{OperationID: "legacy-storage", Status: "succeeded", ObservedAt: now}, "stage": "registered"},
		"legacy-import": {"command": protocol.Command{OperationID: "legacy-import", Kind: "iso-import", Media: &legacy}, "media_path": path,
			"result": protocol.Result{OperationID: "legacy-import", Status: "succeeded", ObservedAt: now}, "stage": "published"},
	} {
		raw, err := json.Marshal(journal)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(master.dir, vmhost.JournalDir, name+".json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	vm := protocol.VMCreateSpec{ID: "33333333-3333-4333-8333-333333333333", ClusterID: "cluster-1", HostID: member.State.HostID, Name: "late",
		MediaID: protocol.MediaIDForFile(repo.ID, "nex/iso/old.iso")}
	state := clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{
		member.State.HostID: {HostID: member.State.HostID, Generation: membership.Generation, VMs: []protocol.VMCreateSpec{vm}},
	}}
	if err = saveClusterVMs(master, state); err != nil {
		t.Fatal(err)
	}
	removeISO := protocol.Command{OperationID: strings.Repeat("d", 64), Kind: "media-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{
		Resource: "media", Action: "remove", ResourceID: legacy.ID, ClusterID: "cluster-1", HostID: master.State.HostID, ExpectedGeneration: 1,
	}}
	if _, err = BeginClusterResourceRemoval(context.Background(), master, removeISO); err == nil ||
		err.Error() != "ISO cannot be removed while attached to VM "+vm.ID+" on host "+member.State.HostID {
		t.Fatalf("removal of a legacy ISO a member uses under its derived ID = %v", err)
	}
}

// With nested repositories, a file has an ID on each; until the storage monitor has seen it (as
// just after a restart) its other ID cannot be named, so its removal waits rather than miss a
// member VM using it through the parent share.
func TestMasterRefusesRemovingANestedISOItCannotNameEveryIDOf(t *testing.T) {
	lab := newTransferLab(t, 1)
	master := lab.host("master-1")
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "installers"), 0755); err != nil {
		t.Fatal(err)
	}
	parent := protocol.StorageRegistration{ID: "stor-parent", ClusterID: "cluster-1", HostID: master.State.HostID, Name: "parent", Path: root}
	nested := protocol.StorageRegistration{ID: "stor-nested", ClusterID: "cluster-1", HostID: master.State.HostID, Name: "nested", Path: filepath.Join(root, "installers")}
	now := time.Now().UTC()
	if err := os.MkdirAll(filepath.Join(master.dir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	for _, repo := range []protocol.StorageRegistration{parent, nested} {
		raw, err := json.Marshal(map[string]any{"command": protocol.Command{OperationID: "reg-" + repo.ID, Kind: "storage-register", Storage: &repo}, "applied_storage": repo,
			"result": protocol.Result{OperationID: "reg-" + repo.ID, Status: "succeeded", ObservedAt: now}, "stage": "registered"})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(master.dir, vmhost.JournalDir, "reg-"+repo.ID+".json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	removeISO := protocol.Command{OperationID: strings.Repeat("e", 64), Kind: "media-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{
		Resource: "media", Action: "remove", ResourceID: protocol.MediaIDForFile(nested.ID, "linux.iso"), ClusterID: "cluster-1", HostID: master.State.HostID, ExpectedGeneration: 1,
	}}
	if _, err := BeginClusterResourceRemoval(context.Background(), master, removeISO); err == nil || !strings.Contains(err.Error(), "another storage repository") {
		t.Fatalf("removal of a nested ISO whose other IDs are unknown = %v", err)
	}
	// While the removal is pending under the parent's ID, a VM attaching the file through the
	// nested repository's ID is held back: by name once the file's IDs are known, and while they
	// are not, by any pending ISO removal.
	parentID := protocol.MediaIDForFile(parent.ID, "installers/linux.iso")
	state := clusterStorageState{Mutations: map[string]string{clusterResourceMutationKey("media", parentID): "rm-parent"}}
	spec := protocol.VMCreateSpec{MediaID: protocol.MediaIDForFile(nested.ID, "linux.iso")}
	if got := clusterResourceMutationForSpec(master, state, spec); got != "rm-parent" {
		t.Fatalf("a VM attaching a file whose IDs are unknown passed a pending ISO removal: %q", got)
	}
	imported := protocol.Media{ID: spec.MediaID, ClusterID: "cluster-1", HostID: master.State.HostID, StorageID: nested.ID, Name: "linux.iso", File: "linux.iso",
		SizeBytes: 40 << 10, SHA256: strings.Repeat("c", 64), OperationID: "imp-nested", Status: "succeeded"}
	raw, err := json.Marshal(map[string]any{"command": protocol.Command{OperationID: "imp-nested", Kind: "iso-import", Media: &imported}, "media_path": filepath.Join(nested.Path, "linux.iso"),
		"result": protocol.Result{OperationID: "imp-nested", Status: "succeeded", ObservedAt: now}, "stage": "published"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(master.dir, vmhost.JournalDir, "imp-nested.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if got := clusterResourceMutationForSpec(master, state, spec); got != "rm-parent" {
		t.Fatalf("a VM attaching the file through another repository's ID passed its pending removal: %q", got)
	}
	other := clusterStorageState{Mutations: map[string]string{clusterResourceMutationKey("media", "some-other-iso"): "rm-other"}}
	if got := clusterResourceMutationForSpec(master, other, spec); got != "" {
		t.Fatalf("a VM whose ISO's IDs are known was held back by an unrelated removal: %q", got)
	}
}
