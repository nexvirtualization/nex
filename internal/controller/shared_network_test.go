// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// newSharedNetworkLab is a two-host cluster, node1 its master, whose hosts each have a bridge br0
// on a NIC, a second bridge br1 and a bridge br9 with only a guest in it.
func newSharedNetworkLab(t *testing.T) *joinLab {
	t.Helper()
	l := newTransferLab(t)
	for name, h := range map[string]*joinHost{"node1": &l.master, "node2": &l.member} {
		h.inv.Hostname, h.inv.ObservedAt = name, time.Now().UTC()
		execSQL(t, l.a, "UPDATE hosts SET hostname=? WHERE id=?", name, h.id)
		h.inv.NICs = append(h.inv.NICs, protocol.NIC{Name: "nex1", Kind: "physical", Master: "br1"}, protocol.NIC{Name: "br1", Kind: "bridge"}, protocol.NIC{Name: "br9", Kind: "bridge"}, protocol.NIC{Name: "vnet0", Kind: "virtual", Master: "br9"},
			protocol.NIC{Name: "nex2", Kind: "physical", Master: "nex2v0"}, protocol.NIC{Name: "nex2v0", Kind: "bridge"})
		l.send(h, nil)
	}
	return l
}

func (l *joinLab) sharedRequest(request string, bridges ...protocol.HostBridge) registrationRequest {
	return registrationRequest{RequestID: request, ClusterID: l.master.cluster, HostID: l.member.id, Name: "LAN", Kind: "shared", Bridges: bridges}
}

// both is br0 on each host.
func (l *joinLab) both() []protocol.HostBridge {
	return []protocol.HostBridge{{HostID: l.master.id, Bridge: "br0"}, {HostID: l.member.id, Bridge: "br0"}}
}

// reported is the master's record of a shared network with a passing access row for each of its hosts.
func (l *joinLab) reported(id, name string, generation uint64, bridges ...protocol.HostBridge) protocol.NetworkRegistration {
	n := protocol.NetworkRegistration{ID: id, ClusterID: l.master.cluster, HostID: l.master.id, Name: name, Kind: "shared", Generation: generation, Bridges: bridges, Status: "succeeded"}
	n.Source = protocol.LocalBridge(n, l.master.id)
	for _, row := range bridges {
		n.MemberAccess = append(n.MemberAccess, protocol.ClusterNetworkAccess{NetworkID: id, HostID: row.HostID, Generation: generation, Bridge: row.Bridge, UplinkPresent: true, ObservedAt: time.Now().UTC()})
	}
	return n
}

func (l *joinLab) network(id string) *protocol.NetworkRegistration {
	l.t.Helper()
	var listed []protocol.NetworkRegistration
	read(l.t, l.a.call("GET", "/api/v1/networks", nil, nil, 200), &listed)
	for i := range listed {
		if listed[i].ID == id {
			return &listed[i]
		}
	}
	return nil
}

func (l *joinLab) refused(method, path string, body any, want int, text string) {
	l.t.Helper()
	if got := l.a.call(method, path, body, nil, want).Body.String(); !strings.Contains(got, text) {
		l.t.Fatalf("%s %s answered %s, want %q", method, path, got, text)
	}
}

func (l *joinLab) offline(h *joinHost) {
	l.a.c.mu.Lock()
	l.a.c.seen[h.id] = time.Now().Add(-2 * l.a.c.cfg.StaleAfter)
	l.a.c.mu.Unlock()
}

func TestSharedNetworkRegistrationGoesToTheMaster(t *testing.T) {
	l := newSharedNetworkLab(t)
	request := l.sharedRequest("shared-1", l.both()...)
	var created, replay protocol.NetworkRegistration
	read(t, l.a.call("POST", "/api/v1/networks", request, nil, 201), &created)
	if created.HostID != l.master.id || created.Source != "br0" || created.Generation != 1 || !slices.Equal(created.Bridges, l.both()) || created.Status != "queued" {
		t.Fatalf("unexpected registration: %+v", created)
	}
	commands := l.send(&l.master, nil).Commands
	if len(commands) != 1 || commands[0].Kind != "network-register" || commands[0].Network == nil || protocol.ValidateSharedNetwork(*commands[0].Network) != nil || commands[0].Network.ID != created.ID {
		t.Fatalf("the master did not receive a valid registration: %+v", commands)
	}
	if commands := l.send(&l.member, nil).Commands; len(commands) != 0 {
		t.Fatalf("a member received the registration: %+v", commands)
	}
	read(t, l.a.call("POST", "/api/v1/networks", request, nil, 200), &replay)
	if replay.ID != created.ID || replay.OperationID != created.OperationID {
		t.Fatalf("an identical retry was not replayed: %+v", replay)
	}
	changed := l.sharedRequest("shared-1", l.both()[0])
	l.refused("POST", "/api/v1/networks", changed, 409, "request_id already used")

	// A cluster whose master is left out sends no source.
	var without protocol.NetworkRegistration
	read(t, l.a.call("POST", "/api/v1/networks", l.sharedRequest("shared-2", protocol.HostBridge{HostID: l.member.id, Bridge: "br1"}), nil, 201), &without)
	if without.HostID != l.master.id || without.Source != "" {
		t.Fatalf("unexpected registration without the master: %+v", without)
	}
}

func TestSharedNetworkRegistrationRefusals(t *testing.T) {
	l := newSharedNetworkLab(t)
	stranger := l.a.enroll(l.a.token(l.a.site(), ""), csr(t)).HostID
	for name, test := range map[string]struct {
		change func(*registrationRequest)
		want   int
		text   string
	}{
		"no bridges":       {func(r *registrationRequest) { r.Bridges = nil }, 400, "at least one host"},
		"empty bridges":    {func(r *registrationRequest) { r.Bridges = []protocol.HostBridge{} }, 400, "at least one host"},
		"duplicate host":   {func(r *registrationRequest) { r.Bridges[1].HostID = l.master.id }, 400, "one bridge on each host"},
		"no host":          {func(r *registrationRequest) { r.Bridges[1].HostID = "" }, 400, "host ID"},
		"bad bridge name":  {func(r *registrationRequest) { r.Bridges[1].Bridge = "../br0" }, 400, "bridge name"},
		"source":           {func(r *registrationRequest) { r.Source = "br0" }, 400, "only a name and its host bridges"},
		"path":             {func(r *registrationRequest) { r.Path = "/srv" }, 400, "only a name and its host bridges"},
		"uplink":           {func(r *registrationRequest) { r.Uplink = "nex0" }, 400, "only a name and its host bridges"},
		"vlan":             {func(r *registrationRequest) { r.VLAN = 10 }, 400, "only a name and its host bridges"},
		"mtu":              {func(r *registrationRequest) { r.MTU = 9000 }, 400, "only a name and its host bridges"},
		"private settings": {func(r *registrationRequest) { r.Private = &protocol.PrivateNetwork{} }, 400, "private settings"},
		"host uplinks": {func(r *registrationRequest) {
			r.HostUplinks = []protocol.HostUplink{{HostID: l.member.id, Uplink: "nex0"}}
		}, 400, "host uplinks"},
		"bond":              {func(r *registrationRequest) { r.Bond = &protocol.Bond{} }, 400, "inline bond"},
		"bridges on vlan":   {func(r *registrationRequest) { r.Kind, r.Uplink, r.VLAN = "vlan", "nex0", 10 }, 400, "only to a shared network"},
		"bridges on bridge": {func(r *registrationRequest) { r.Kind, r.Source = "bridge", "br0" }, 400, "only to a shared network"},
		"bridges on a bond": {func(r *registrationRequest) { r.Kind, r.Bond = "vlan", &protocol.Bond{} }, 400, "only to a shared network"},
		"unknown bridge":    {func(r *registrationRequest) { r.Bridges[1].Bridge = "br7" }, 409, "host node2 has no bridge named br7"},
		"not a bridge":      {func(r *registrationRequest) { r.Bridges[1].Bridge = "nex0" }, 409, "host node2 has no bridge named nex0"},
		"no card in it":     {func(r *registrationRequest) { r.Bridges[1].Bridge = "br9" }, 409, "bridge br9 on host node2 has no network card in it"},
		"Nex's own bridge":  {func(r *registrationRequest) { r.Bridges[1].Bridge = "nex2v0" }, 409, "bridge nex2v0 on host node2 was made by Nex for another network"},
		"unknown host":      {func(r *registrationRequest) { r.Bridges[1].HostID = "nobody" }, 409, "online and in the selected cluster"},
		"foreign host":      {func(r *registrationRequest) { r.Bridges[1].HostID = stranger }, 409, "online and in the selected cluster"},
	} {
		t.Run(name, func(t *testing.T) {
			request := l.sharedRequest("refused-"+strings.ReplaceAll(name, " ", "-"), l.both()...)
			test.change(&request)
			l.refused("POST", "/api/v1/networks", request, test.want, test.text)
		})
	}
	l.a.call("POST", "/api/v1/networks", l.sharedRequest("taken-1", l.both()[1]), nil, 201)
	l.refused("POST", "/api/v1/networks", l.sharedRequest("taken-2", l.both()...), 409, "bridge br0 on host node2 is already in shared network LAN")
	l.offline(&l.member)
	request := l.sharedRequest("offline", protocol.HostBridge{HostID: l.member.id, Bridge: "br1"})
	request.HostID = l.master.id
	l.refused("POST", "/api/v1/networks", request, 409, "host node2 is offline")
	l.offline(&l.master)
	l.refused("POST", "/api/v1/networks", request, 409, "must be online")
}

func TestSharedNetworkEdit(t *testing.T) {
	l := newSharedNetworkLab(t)
	l.master.inv.Managed.Networks = []protocol.NetworkRegistration{
		l.reported("lan", "LAN", 3, l.both()[0]),
		l.reported("lab", "Lab", 1, protocol.HostBridge{HostID: l.member.id, Bridge: "br1"}),
		{ID: "guests", ClusterID: l.master.cluster, HostID: l.master.id, Name: "Guests", Kind: "vlan", Uplink: "nex0", VLAN: 100, Source: protocol.GuestBridge("nex0", 100), Generation: 1},
	}
	l.send(&l.master, nil)
	edit := func(request string, generation uint64) resourceLifecycleAPIRequest {
		return resourceLifecycleAPIRequest{RequestID: request, ClusterID: l.master.cluster, ExpectedGeneration: generation}
	}
	relayed := func(body resourceLifecycleAPIRequest) *protocol.ResourceLifecycleRequest {
		t.Helper()
		l.a.call("PATCH", "/api/v1/networks/lan", body, nil, 202)
		commands := l.send(&l.master, nil).Commands
		if len(commands) == 0 {
			t.Fatal("the edit was not dispatched")
		}
		command := commands[len(commands)-1]
		if command.Kind != "network-update" || command.ResourceLifecycle == nil || command.ResourceLifecycle.HostID != l.master.id || protocol.ValidateResourceLifecycle(*command.ResourceLifecycle) != nil {
			t.Fatalf("unexpected command: %+v", command)
		}
		return command.ResourceLifecycle
	}

	rename := edit("rename", 3)
	rename.Name = "Home LAN"
	if got := relayed(rename); got.Name != "Home LAN" || got.Bridges != nil {
		t.Fatalf("a rename carried bridges: %+v", got)
	}
	add := edit("add", 3)
	add.Bridges = l.both()
	if got := relayed(add); got.Name != "" || !slices.Equal(got.Bridges, l.both()) {
		t.Fatalf("a bridge edit was not relayed whole: %+v", got)
	}
	// An identical retry replays; any other body under that ID is refused, an empty list included.
	l.a.call("PATCH", "/api/v1/networks/lan", add, nil, 200)
	changed := add
	changed.Bridges = l.both()[:1]
	l.refused("PATCH", "/api/v1/networks/lan", changed, 409, "request_id already used")
	l.refused("PATCH", "/api/v1/networks/lan", map[string]any{"request_id": "rename", "cluster_id": l.master.cluster, "expected_generation": 3, "name": "Home LAN", "bridges": []any{}}, 400, "at least one host")

	with := func(request string, change func(*resourceLifecycleAPIRequest)) resourceLifecycleAPIRequest {
		body := edit(request, 3)
		change(&body)
		return body
	}
	mtu := 9000
	l.refused("PATCH", "/api/v1/networks/lan", with("nothing", func(*resourceLifecycleAPIRequest) {}), 400, "needs a name, MTU or host bridges")
	l.refused("PATCH", "/api/v1/networks/lan", with("mtu", func(r *resourceLifecycleAPIRequest) { r.MTU = &mtu }), 400, "MTU updates apply only to cluster VLAN networks")
	l.refused("PATCH", "/api/v1/networks/lan", with("twice", func(r *resourceLifecycleAPIRequest) { r.Bridges = append(l.both(), l.both()[0]) }), 400, "one bridge on each host")
	l.refused("PATCH", "/api/v1/networks/lan", with("missing", func(r *resourceLifecycleAPIRequest) {
		r.Bridges = []protocol.HostBridge{{HostID: l.master.id, Bridge: "br7"}}
	}), 409, "host node1 has no bridge named br7")
	l.refused("PATCH", "/api/v1/networks/lan", with("taken", func(r *resourceLifecycleAPIRequest) {
		r.Bridges = append(l.both()[:1], protocol.HostBridge{HostID: l.member.id, Bridge: "br1"})
	}), 409, "bridge br1 on host node2 is already in shared network Lab")
	stale := edit("stale", 2)
	stale.Bridges = l.both()
	l.refused("PATCH", "/api/v1/networks/lan", stale, 409, "the network changed since it was loaded")
	l.refused("PATCH", "/api/v1/networks/guests", resourceLifecycleAPIRequest{RequestID: "vlan", ClusterID: l.master.cluster, ExpectedGeneration: 1, Bridges: l.both()}, 400, "only to a shared network")
	l.refused("PUT", "/api/v1/networks/lan/host-uplinks/"+l.member.id, with("uplink", func(r *resourceLifecycleAPIRequest) { r.Uplink = "nex0" }), 400, "a shared network has no uplinks")
	l.refused("PUT", "/api/v1/networks/lan/host-transports/"+l.member.id, with("transport", func(r *resourceLifecycleAPIRequest) {
		r.PrivateBinding = &protocol.PrivateBinding{Interface: "br0", Address: "192.0.2.10"}
	}), 400, "a shared network has no uplinks")
	l.refused("DELETE", "/api/v1/networks/lan", with("remove-bridges", func(r *resourceLifecycleAPIRequest) { r.Bridges = l.both() }), 400, "removal must not carry")
	l.a.call("DELETE", "/api/v1/networks/lan", edit("remove", 3), nil, 202)
}

func TestSharedNetworkEditIgnoresAnOfflineUnchangedHost(t *testing.T) {
	l := newSharedNetworkLab(t)
	l.master.inv.Managed.Networks = []protocol.NetworkRegistration{l.reported("lan", "LAN", 1, l.both()...)}
	l.send(&l.master, nil)
	l.offline(&l.member)
	edit := func(request string, bridges ...protocol.HostBridge) resourceLifecycleAPIRequest {
		return resourceLifecycleAPIRequest{RequestID: request, ClusterID: l.master.cluster, ExpectedGeneration: 1, Bridges: bridges}
	}
	l.a.call("PATCH", "/api/v1/networks/lan", edit("others", protocol.HostBridge{HostID: l.master.id, Bridge: "br1"}, l.both()[1]), nil, 202)
	l.a.call("PATCH", "/api/v1/networks/lan", edit("leave-out", l.both()[0]), nil, 202)
	l.refused("PATCH", "/api/v1/networks/lan", edit("change", l.both()[0], protocol.HostBridge{HostID: l.member.id, Bridge: "br1"}), 409, "host node2 is offline")
}

func TestSharedNetworkPermissions(t *testing.T) {
	l := newSharedNetworkLab(t)
	l.master.inv.Managed.Networks = []protocol.NetworkRegistration{l.reported("lan", "LAN", 1, l.both()...)}
	l.send(&l.master, nil)
	foreign := l.a.enroll(l.a.token(l.a.site(), ""), csr(t)).HostID
	here, elsewhere := accessScope{ClusterID: l.master.cluster}, accessScope{ClusterID: l.a.clusterOf(foreign)}
	viewer := scopedAccessClient(t, l.a, "viewer", false, accessEntry{Scope: here, Permissions: withRequirements("config.read")})
	summary := scopedAccessClient(t, l.a, "summary", false, accessEntry{Scope: here, Permissions: []string{"inventory.read"}})
	manager := scopedAccessClient(t, l.a, "manager", false, accessEntry{Scope: here, Permissions: withRequirements("network.manage")})
	outsider := scopedAccessClient(t, l.a, "outsider", false, accessEntry{Scope: elsewhere, Permissions: withRequirements("network.delete")})

	create := l.sharedRequest("create", protocol.HostBridge{HostID: l.master.id, Bridge: "br1"})
	edit := resourceLifecycleAPIRequest{RequestID: "edit", ClusterID: l.master.cluster, ExpectedGeneration: 1, Bridges: l.both()[:1]}
	remove := resourceLifecycleAPIRequest{RequestID: "remove", ClusterID: l.master.cluster, ExpectedGeneration: 1}
	for client, want := range map[*testClient]int{viewer: 403, outsider: 404} {
		client.call("POST", "/api/v1/networks", create, nil, want)
		client.call("PATCH", "/api/v1/networks/lan", edit, nil, want)
		client.call("DELETE", "/api/v1/networks/lan", remove, nil, want)
	}
	manager.call("DELETE", "/api/v1/networks/lan", remove, nil, 403)
	// A host outside the caller's cluster gets the answer an unknown host gets.
	reach := create
	reach.RequestID, reach.Bridges = "reach", []protocol.HostBridge{{HostID: foreign, Bridge: "br0"}}
	if body := manager.call("POST", "/api/v1/networks", reach, nil, 409).Body.String(); !strings.Contains(body, "online and in the selected cluster") {
		t.Fatalf("a foreign host was described: %s", body)
	}
	manager.call("POST", "/api/v1/networks", create, nil, 201)
	manager.call("PATCH", "/api/v1/networks/lan", edit, nil, 202)

	rows := func(client *testClient) map[string]any {
		t.Helper()
		row := listed(t, client.call("GET", "/api/v1/networks", nil, nil, 200))["lan"]
		if row == nil {
			t.Fatal("the shared network is not listed")
		}
		return row
	}
	if full := rows(viewer); full["bridges"] == nil || full["member_access"] == nil {
		t.Fatalf("configuration readers must see the host list: %+v", full)
	}
	if short := rows(summary); short["kind"] != "shared" || short["bridges"] != nil || short["member_access"] != nil {
		t.Fatalf("the summary view changed: %+v", short)
	}
	if row := listed(t, outsider.call("GET", "/api/v1/networks", nil, nil, http.StatusOK))["lan"]; row != nil {
		t.Fatalf("another cluster's network is listed: %+v", row)
	}
}

func TestSharedNetworkAdoptionBesideTheHostsOwnNetwork(t *testing.T) {
	l := newSharedNetworkLab(t)
	own := func(id, host string) protocol.NetworkRegistration {
		return protocol.NetworkRegistration{ID: id, ClusterID: l.master.cluster, HostID: host, Name: "nex0 untagged", Kind: "bridge", Source: "br0", Uplink: "nex0"}
	}
	elsewhere := func(id, name, bridge string) protocol.NetworkRegistration {
		return l.reported(id, name, 1, protocol.HostBridge{HostID: l.member.id, Bridge: bridge})
	}
	// The shared network is adopted before one bridge's own network and after the other's, and two
	// networks that leave the master out both have an empty source.
	other := own("node1-own-2", l.master.id)
	other.Name, other.Source, other.Uplink = "nex1 untagged", "br1", "nex1"
	l.master.inv.Managed.Networks = []protocol.NetworkRegistration{
		l.reported("lan", "LAN", 4, l.both()...), own("node1-own", l.master.id), other,
		l.reported("lab", "Lab", 1, protocol.HostBridge{HostID: l.master.id, Bridge: "br1"}),
		elsewhere("empty-1", "Empty 1", "br1"), elsewhere("empty-2", "Empty 2", "br2"),
	}
	held := l.master.inv.Managed.Networks[0]
	held.HostID, held.Source, held.MemberAccess = l.member.id, "br0", nil
	l.member.inv.Managed.Networks = []protocol.NetworkRegistration{own("node2-own", l.member.id), held}
	for range 2 {
		l.send(&l.member, nil)
		l.send(&l.master, nil)
	}
	for _, id := range []string{"lan", "node1-own", "node1-own-2", "lab", "empty-1", "empty-2", "node2-own"} {
		if got := l.network(id); got == nil || got.Status != "succeeded" {
			t.Fatalf("%s was not adopted: %+v", id, got)
		}
	}
	lan := l.network("lan")
	if lan.Name != "LAN" || lan.Generation != 4 || lan.HostID != l.master.id || !slices.Equal(lan.Bridges, l.both()) || len(lan.MemberAccess) != 2 {
		t.Fatalf("the adopted network lost its settings: %+v", lan)
	}
	var attention int
	if err := l.a.c.db.QueryRow("SELECT count(*) FROM operations WHERE status='needs_attention'").Scan(&attention); err != nil || attention != 0 {
		t.Fatalf("adoption raised %d attention records (%v)", attention, err)
	}

	// A change made on the host's own console reaches the mirror with the next report.
	l.master.inv.Managed.Networks[0] = l.reported("lan", "Home LAN", 5, l.both()[1])
	l.send(&l.master, nil)
	if lan = l.network("lan"); lan.Name != "Home LAN" || lan.Generation != 5 || lan.Source != "" || !slices.Equal(lan.Bridges, l.both()[1:]) || len(lan.MemberAccess) != 1 {
		t.Fatalf("the mirror did not follow the master's edit: %+v", lan)
	}

	// Only the master's tombstone removes it, and the hosts' own networks stay.
	tombstone := protocol.NetworkRegistration{ID: "lan", ClusterID: l.master.cluster, HostID: l.member.id, Generation: 6, Tombstone: true}
	l.member.inv.Managed.Networks[1] = tombstone
	l.send(&l.member, nil)
	if l.network("lan") == nil {
		t.Fatal("a member's tombstone removed the cluster's network")
	}
	tombstone.HostID = l.master.id
	l.master.inv.Managed.Networks[0] = tombstone
	l.send(&l.master, nil)
	if l.network("lan") != nil || l.network("node1-own") == nil || l.network("node2-own") == nil {
		t.Fatal("the tombstone did not remove exactly the shared network")
	}
}

func TestSharedNetworkFollowsAMasterChange(t *testing.T) {
	l := newSharedNetworkLab(t)
	bridges := []protocol.HostBridge{{HostID: l.master.id, Bridge: "br0"}, {HostID: l.member.id, Bridge: "br1"}}
	l.master.inv.Managed.Networks = []protocol.NetworkRegistration{l.reported("lan", "LAN", 2, bridges...)}
	l.send(&l.master, nil)
	l.member.inv.Managed.Membership = l.transferMembership(3, l.member.id)
	moved := l.reported("lan", "LAN", 2, bridges...)
	moved.Source = "br1" // the new master's own bridge; its record still names the old master
	l.member.inv.Managed.Networks = []protocol.NetworkRegistration{moved}
	l.send(&l.member, nil)
	got := l.network("lan")
	if got == nil || got.HostID != l.member.id || got.Source != "br1" || !slices.Equal(got.Bridges, bridges) || got.Generation != 2 {
		t.Fatalf("the mirror did not follow the new master: %+v", got)
	}
	l.a.call("PATCH", "/api/v1/networks/lan", resourceLifecycleAPIRequest{RequestID: "after", ClusterID: l.master.cluster, ExpectedGeneration: 2, Bridges: bridges[1:]}, nil, 202)
	if commands := l.send(&l.member, nil).Commands; len(commands) != 1 || commands[0].ResourceLifecycle == nil || commands[0].ResourceLifecycle.HostID != l.member.id {
		t.Fatalf("the edit did not go to the new master: %+v", commands)
	}
}

func TestSharedNetworkReadinessNeedsTheHostIncluded(t *testing.T) {
	l := newSharedNetworkLab(t)
	ready := func(network protocol.NetworkRegistration, host string) error {
		t.Helper()
		l.master.inv.Managed.Networks = []protocol.NetworkRegistration{network}
		l.send(&l.master, nil)
		tx, err := l.a.c.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		_, err = l.a.c.readyNetworkForHost(tx, network.ID, l.master.cluster, host)
		return err
	}
	both := l.reported("lan", "LAN", 1, l.both()...)
	for _, host := range []string{l.master.id, l.member.id} {
		if err := ready(both, host); err != nil {
			t.Fatalf("an included host with a passing check is not ready: %v", err)
		}
	}
	if ready(l.reported("lan", "LAN", 2, l.both()[1]), l.master.id) == nil || ready(l.reported("lan", "LAN", 3, l.both()[0]), l.member.id) == nil {
		t.Fatal("a host the network leaves out was ready")
	}
	for i, host := range []string{l.master.id, l.member.id} {
		failed := l.reported("lan", "LAN", 4, l.both()...)
		failed.MemberAccess[i].Error = "bridge br0 cannot reach the other hosts"
		if ready(failed, host) == nil {
			t.Fatalf("host %d was ready with a failed check", i)
		}
	}
}

// A host left out of a shared network is converged: it has nothing to wait for.
func TestSharedNetworkLeftOutHostIsNotPending(t *testing.T) {
	l := newSharedNetworkLab(t)
	access := func(network protocol.NetworkRegistration) string {
		t.Helper()
		l.master.inv.Managed.Networks = []protocol.NetworkRegistration{network}
		l.send(&l.master, nil)
		for _, member := range l.members(t).Members {
			if member.HostID == l.member.id {
				raw, _ := json.Marshal(member.Access)
				return string(raw)
			}
		}
		t.Fatal("member missing")
		return ""
	}
	empty, _ := json.Marshal(clusterMemberAccessCounts{})
	if got := access(l.reported("lan", "LAN", 1, l.both()[0])); got != string(empty) {
		t.Fatalf("a host left out is counted: %s", got)
	}
	waiting := l.reported("lan", "LAN", 2, l.both()...)
	waiting.MemberAccess = waiting.MemberAccess[:1]
	pending, _ := json.Marshal(clusterMemberAccessCounts{Pending: 1})
	if got := access(waiting); got != string(pending) {
		t.Fatalf("an included host that has not reported is not pending: %s", got)
	}
	tx, err := l.a.c.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	resources, err := clusterResources(tx, l.master.cluster, false)
	if err != nil {
		t.Fatal(err)
	}
	host := hostRow{id: "node3", hostname: "node3", seen: "now", connection: "fresh", inventory: protocol.Inventory{NICs: labNICs("nex0")}}
	for _, row := range candidatePreview(tx, host, hostRow{}, resources).Rows {
		if row.Check == "uplink" {
			t.Fatalf("a joining host was asked for a shared network uplink: %+v", row)
		}
	}
}

// A fresh Controller shows a VM that is already there even while its shared network has a fault.
func TestSharedNetworkVMIsAdoptedWhileTheBridgeIsNotReady(t *testing.T) {
	l := newSharedNetworkLab(t)
	network := l.reported("lan", "LAN", 1, l.both()...)
	network.MemberAccess[0].Error = "br0 isn't on this host."
	vm := vmSpec(l.master.cluster, l.master.id, "files", "host-iso", "lan", "")
	vm.ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	l.master.inv.Managed.Storage = hostDefaults(l.master.id).Storage
	l.master.inv.Managed.Networks = []protocol.NetworkRegistration{network}
	l.master.inv.Managed.VMs = []protocol.VMCreateSpec{vm}
	l.send(&l.master, nil)
	var held int
	if err := l.a.c.db.QueryRow("SELECT count(*) FROM managed_resources WHERE id=? AND kind='vm-create'", vm.ID).Scan(&held); err != nil || held != 1 {
		t.Fatalf("the VM was not adopted: %d (%v)", held, err)
	}
}
