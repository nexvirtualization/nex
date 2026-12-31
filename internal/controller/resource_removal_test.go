// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"github.com/nexvirtualization/nex/internal/protocol"
	"strings"
	"testing"
)

// reportManaged is l.report with the host's managed journal adjusted, so a test can report a
// cluster VLAN, a rename or a tombstone the way the cluster master's Core does.
func reportManaged(l *managedLab, mutate func(*protocol.ManagedState), results ...protocol.Result) protocol.ReportResponse {
	l.t.Helper()
	l.seq++
	m := hostDefaults(l.host.HostID)
	if mutate != nil {
		mutate(m)
	}
	inv := &protocol.Inventory{Hostname: "core", CPUCount: 8, MemoryBytes: 16 << 30,
		NICs:    []protocol.NIC{{Name: "nex0", Kind: "physical", Master: "br0"}, {Name: "br0", Kind: "bridge"}},
		Managed: m}
	return l.a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Capabilities: l.caps, Inventory: inv, Results: results})
}

func networks(l *managedLab) []protocol.NetworkRegistration {
	l.t.Helper()
	var out []protocol.NetworkRegistration
	read(l.t, l.a.call("GET", "/api/v1/networks", nil, nil, 200), &out)
	return out
}

func mediaLibrary(l *managedLab) []protocol.Media {
	l.t.Helper()
	var out []protocol.Media
	read(l.t, l.a.call("GET", "/api/v1/media", nil, nil, 200), &out)
	return out
}

// vlanLab enrolls a cluster master and registers one applied cluster VLAN on it, which is the state
// every removal and rename test starts from.
func vlanLab(t *testing.T) (*managedLab, protocol.NetworkRegistration) {
	t.Helper()
	l := newManagedLab(t)
	var vlan protocol.NetworkRegistration
	req := registrationRequest{RequestID: "vlan-request", ClusterID: l.cluster, HostID: l.host.HostID, Name: "Guests", Kind: "vlan", Uplink: "nex0", VLAN: 100}
	read(t, l.a.call("POST", "/api/v1/networks", req, nil, 201), &vlan)
	if cmds := l.report().Commands; len(cmds) != 1 || cmds[0].Network == nil || cmds[0].Network.ID != vlan.ID {
		t.Fatalf("VLAN registration not dispatched: %+v", cmds)
	}
	l.report(protocol.Result{OperationID: vlan.OperationID, Status: "succeeded"})
	return l, vlan
}

// appliedVLAN is the master's journal row for that network, as Core reports it.
func appliedVLAN(l *managedLab, vlan protocol.NetworkRegistration) protocol.NetworkRegistration {
	return protocol.NetworkRegistration{ID: vlan.ID, ClusterID: l.cluster, HostID: l.host.HostID, Name: "Guests", Kind: "vlan",
		Source: protocol.GuestBridge("nex0", 100), Uplink: "nex0", VLAN: 100, Generation: 1}
}

// Removing a cluster VLAN is a relay: exactly one command reaches the cluster master, the Controller
// decides nothing about the network itself, and every refusal is answered before anything is
// queued.
func TestClusterNetworkRemovalRelaysOneCommandToTheMaster(t *testing.T) {
	l, vlan := vlanLab(t)
	path := "/api/v1/networks/" + vlan.ID
	body := resourceLifecycleAPIRequest{RequestID: "remove-vlan", ClusterID: l.cluster, ExpectedGeneration: 1}

	cookie, csrf := l.a.cookie, l.a.csrf
	l.a.cookie = nil
	l.a.call("DELETE", path, body, nil, 401)
	l.a.cookie = cookie
	l.a.csrf = ""
	l.a.call("DELETE", path, body, nil, 403)
	l.a.csrf = csrf

	// A client-named host is not part of the contract: the master is resolved from the cluster.
	l.a.call("DELETE", path, `{"request_id":"host-named","cluster_id":"`+l.cluster+`","expected_generation":1,"host_id":"someone-else"}`, nil, 400)
	// The host's own untagged bridge is not a cluster VLAN and is never removable.
	l.a.call("DELETE", "/api/v1/networks/"+l.network, resourceLifecycleAPIRequest{RequestID: "remove-bridge", ClusterID: l.cluster, ExpectedGeneration: 1}, nil, 409)
	// A stale generation is refused with Core's own wording.
	stale := body
	stale.RequestID, stale.ExpectedGeneration = "remove-stale", 7
	l.a.call("DELETE", path, stale, nil, 409)
	// The network belongs to this cluster only.
	other := l.a.enroll(l.a.token(l.a.site(), ""), csr(t))
	otherCluster := l.a.clusterOf(other.HostID)
	l.a.report(certificate(t, other.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Capabilities: l.caps,
		Inventory: &protocol.Inventory{Hostname: "other", Managed: &protocol.ManagedState{}}})
	foreign := body
	foreign.RequestID, foreign.ClusterID = "remove-foreign", otherCluster
	l.a.call("DELETE", path, foreign, nil, 404)
	if cmds := reportManaged(l, func(m *protocol.ManagedState) {
		m.Networks = append(m.Networks, appliedVLAN(l, vlan))
	}).Commands; len(cmds) != 0 {
		t.Fatalf("a refused removal queued a command: %+v", cmds)
	}

	read(t, l.a.call("DELETE", path, body, nil, 202), &struct{}{})
	cmds := reportManaged(l, func(m *protocol.ManagedState) {
		m.Networks = append(m.Networks, appliedVLAN(l, vlan))
	}).Commands
	if len(cmds) != 1 || cmds[0].Kind != "network-remove" || cmds[0].ResourceLifecycle == nil {
		t.Fatalf("removal command: %+v", cmds)
	}
	got := *cmds[0].ResourceLifecycle
	if got.Resource != "network" || got.Action != "remove" || got.ResourceID != vlan.ID || got.ClusterID != l.cluster || got.HostID != l.host.HostID || got.ExpectedGeneration != 1 || got.Name != "" {
		t.Fatalf("removal payload: %+v", got)
	}
	// An identical retry replays the same operation and queues nothing new.
	var replay map[string]any
	read(t, l.a.call("DELETE", path, body, nil, 200), &replay)
	if replay["resource_id"] != vlan.ID {
		t.Fatalf("replay response: %+v", replay)
	}
	// Redelivery of the same dispatched command is at-least-once delivery; a second
	// operation would be a second removal.
	if again := reportManaged(l, nil).Commands; len(again) != 1 || again[0].OperationID != cmds[0].OperationID {
		t.Fatalf("replay queued another operation: %+v", again)
	}
	// A different body under the same request_id is a conflict, not a second removal.
	changed := body
	changed.ExpectedGeneration = 2
	l.a.call("DELETE", path, changed, nil, 409)

	// Core's refusal is the operator's answer, verbatim.
	const refusal = "network cannot be removed while used by VM 11111111-2222-3333-4444-555555555555 on host core-2"
	reportManaged(l, nil, protocol.Result{OperationID: cmds[0].OperationID, Status: "failed", Error: refusal})
	found := false
	for _, op := range l.operations() {
		if op.ID == cmds[0].OperationID {
			found = op.Status == "failed" && op.Error == refusal && op.Kind == "network-remove"
		}
	}
	if !found {
		t.Fatalf("Core's refusal did not reach the task: %+v", l.operations())
	}
	if len(networks(l)) != 2 {
		t.Fatal("a refused removal changed the network library")
	}
}

// Renaming relays too, and the new name is the master's to report back.
func TestClusterNetworkRenameRelaysAndIsMirroredFromTheMaster(t *testing.T) {
	l, vlan := vlanLab(t)
	path := "/api/v1/networks/" + vlan.ID
	l.a.call("PATCH", path, resourceLifecycleAPIRequest{RequestID: "rename-blank", ClusterID: l.cluster, ExpectedGeneration: 1}, nil, 400)
	l.a.call("PATCH", path, resourceLifecycleAPIRequest{RequestID: "rename-vlan", ClusterID: l.cluster, ExpectedGeneration: 1, Name: "Lab guests"}, nil, 202)
	cmds := reportManaged(l, func(m *protocol.ManagedState) {
		m.Networks = append(m.Networks, appliedVLAN(l, vlan))
	}).Commands
	if len(cmds) != 1 || cmds[0].Kind != "network-update" || cmds[0].ResourceLifecycle == nil || cmds[0].ResourceLifecycle.Name != "Lab guests" || cmds[0].ResourceLifecycle.HostID != l.host.HostID {
		t.Fatalf("rename command: %+v", cmds)
	}
	// The Controller does not rename anything itself; the master's next report does.
	for _, n := range networks(l) {
		if n.ID == vlan.ID && n.Name != "Guests" {
			t.Fatalf("Controller renamed its mirror before the host reported: %+v", n)
		}
	}
	renamed := appliedVLAN(l, vlan)
	renamed.Name, renamed.Generation = "Lab guests", 2
	reportManaged(l, func(m *protocol.ManagedState) { m.Networks = append(m.Networks, renamed) },
		protocol.Result{OperationID: cmds[0].OperationID, Status: "succeeded"})
	mirrored := false
	for _, n := range networks(l) {
		if n.ID == vlan.ID {
			mirrored = n.Name == "Lab guests" && n.Generation == 2 && n.Source == protocol.GuestBridge("nex0", 100)
		}
	}
	if !mirrored {
		t.Fatalf("rename not mirrored from the master's report: %+v", networks(l))
	}
}

func TestClusterNetworkLinkUpdateRelaysAndMirrorsFromMaster(t *testing.T) {
	l, vlan := vlanLab(t)
	path := "/api/v1/networks/" + vlan.ID

	badMTU := 500
	l.a.call("PATCH", path, resourceLifecycleAPIRequest{
		RequestID: "bad-mtu", ClusterID: l.cluster, ExpectedGeneration: 1, MTU: &badMTU,
	}, nil, 400)
	mtu := 9000
	l.a.call("DELETE", path, resourceLifecycleAPIRequest{
		RequestID: "delete-with-mtu", ClusterID: l.cluster, ExpectedGeneration: 1, MTU: &mtu,
	}, nil, 400)

	req := resourceLifecycleAPIRequest{
		RequestID: "link-update-1", ClusterID: l.cluster, ExpectedGeneration: 1,
		MTU: &mtu,
	}
	l.a.call("PATCH", path, req, nil, 202)
	// Identical retry replays without queueing a second operation.
	l.a.call("PATCH", path, req, nil, 200)

	cmds := reportManaged(l, func(m *protocol.ManagedState) {
		m.Networks = append(m.Networks, appliedVLAN(l, vlan))
	}).Commands
	if len(cmds) != 1 || cmds[0].Kind != "network-update" || cmds[0].ResourceLifecycle == nil {
		t.Fatalf("link update command: %+v", cmds)
	}
	got := cmds[0].ResourceLifecycle
	if got.MTU == nil || *got.MTU != 9000 || got.Name != "" {
		t.Fatalf("link update payload: %+v", got)
	}

	updated := appliedVLAN(l, vlan)
	updated.MTU, updated.Generation = 9000, 2
	reportManaged(l, func(m *protocol.ManagedState) { m.Networks = append(m.Networks, updated) },
		protocol.Result{OperationID: cmds[0].OperationID, Status: "succeeded"})

	mirrored := false
	for _, n := range networks(l) {
		if n.ID == vlan.ID {
			mirrored = n.Generation == 2 && n.MTU == 9000
		}
	}
	if !mirrored {
		t.Fatalf("link update not mirrored from master report: %+v", networks(l))
	}

	// Different payload under the same request_id is a conflict (409).
	conflict := req
	otherMTU := 1500
	conflict.MTU = &otherMTU
	l.a.call("PATCH", path, conflict, nil, 409)

	// POST /api/v1/networks accepts MTU on VLAN and rejects it on bridge.
	l.a.call("POST", "/api/v1/networks", registrationRequest{
		RequestID: "bridge-with-mtu", ClusterID: l.cluster, HostID: l.host.HostID,
		Name: "BadBridge", Kind: "bridge", Source: "br0", MTU: 9000,
	}, nil, 400)
	var created protocol.NetworkRegistration
	read(t, l.a.call("POST", "/api/v1/networks", registrationRequest{
		RequestID: "vlan-with-mtu", ClusterID: l.cluster, HostID: l.host.HostID,
		Name: "Jumbo", Kind: "vlan", Uplink: "nex0", VLAN: 101, MTU: 9000,
	}, nil, 201), &created)
	if created.MTU != 9000 {
		t.Fatalf("created VLAN missing MTU: %+v", created)
	}

	// Summary (inventory.read-only) view preserves MTU honestly.
	viewer := scopedAccessClient(t, l.a, "net-viewer", false, viewerAt(accessScope{ClusterID: l.cluster}))
	summary := listed(t, viewer.call("GET", "/api/v1/networks", nil, nil, 200))
	row, ok := summary[vlan.ID]
	if !ok || row["mtu"] != float64(9000) {
		t.Fatalf("summary network view missing honest MTU: %+v", row)
	}
}

// Mapping a member's uplink relays one network-map command to the master; the map itself
// reaches the mirror only in the master's next report.
func TestClusterNetworkUplinkMapRelaysToTheMaster(t *testing.T) {
	l, vlan := vlanLab(t)
	member := l.a.enroll(l.a.token(l.a.site(), ""), csr(t))
	l.a.report(certificate(t, member.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Capabilities: l.caps,
		Inventory: &protocol.Inventory{Hostname: "member", Managed: &protocol.ManagedState{},
			NICs: []protocol.NIC{{Name: "eno1", Kind: "physical", State: "up", Master: "br0"}, {Name: "br0", Kind: "bridge"}}}})
	if _, err := l.a.c.db.Exec("UPDATE hosts SET cluster_id=? WHERE id=?", l.cluster, member.HostID); err != nil {
		t.Fatal(err)
	}
	base := "/api/v1/networks/" + vlan.ID + "/host-uplinks/"
	path := base + member.HostID
	body := resourceLifecycleAPIRequest{RequestID: "map-vlan", ClusterID: l.cluster, ExpectedGeneration: 1, Uplink: "eno1"}
	attempt := func(request, target, uplink string, generation uint64, want int) {
		t.Helper()
		l.a.call("PUT", target, resourceLifecycleAPIRequest{RequestID: request, ClusterID: l.cluster, ExpectedGeneration: generation, Uplink: uplink}, nil, want)
	}

	cookie, csrf := l.a.cookie, l.a.csrf
	l.a.cookie = nil
	l.a.call("PUT", path, body, nil, 401)
	l.a.cookie = cookie
	l.a.csrf = ""
	l.a.call("PUT", path, body, nil, 403)
	l.a.csrf = csrf

	attempt("map-long", path, "enx001122334455", 1, 400)
	l.a.call("PUT", path, `{"request_id":"map-named","cluster_id":"`+l.cluster+`","expected_generation":1,"uplink":"eno1","name":"Guests"}`, nil, 400)
	attempt("map-unknown-host", base+"no-such-host", "eno1", 1, 404)
	attempt("map-unknown-network", "/api/v1/networks/no-such-network/host-uplinks/"+member.HostID, "eno1", 1, 404)
	// The master's uplink is the registration's own and changes only by re-adding it.
	attempt("map-master", base+l.host.HostID, "nex0", 1, 409)
	other := l.a.enroll(l.a.token(l.a.site(), ""), csr(t))
	attempt("map-foreign", base+other.HostID, "eno1", 1, 409)
	attempt("map-stale", path, "eno1", 7, 409)
	attempt("map-unobserved", path, "eno9", 1, 409)
	attempt("map-bridge", path, "br0", 1, 409)
	if cmds := reportManaged(l, func(m *protocol.ManagedState) {
		m.Networks = append(m.Networks, appliedVLAN(l, vlan))
	}).Commands; len(cmds) != 0 {
		t.Fatalf("a refused map queued a command: %+v", cmds)
	}

	read(t, l.a.call("PUT", path, body, nil, 202), &struct{}{})
	cmds := reportManaged(l, func(m *protocol.ManagedState) {
		m.Networks = append(m.Networks, appliedVLAN(l, vlan))
	}).Commands
	if len(cmds) != 1 || cmds[0].Kind != "network-map" || cmds[0].ResourceLifecycle == nil {
		t.Fatalf("map command: %+v", cmds)
	}
	got := *cmds[0].ResourceLifecycle
	if got.Action != "map" || got.ResourceID != vlan.ID || got.HostID != l.host.HostID || got.ExpectedGeneration != 1 || got.HostUplink == nil || *got.HostUplink != (protocol.HostUplink{HostID: member.HostID, Uplink: "eno1", Method: "manual"}) {
		t.Fatalf("map payload: %+v", got)
	}
	// An identical retry replays; a different body under the same request_id is a conflict.
	l.a.call("PUT", path, body, nil, 200)
	changed := body
	changed.Uplink = "eno2"
	l.a.call("PUT", path, changed, nil, 409)
	// The host is part of the request's identity: the same request_id for another host is refused.
	l.a.call("PUT", base+other.HostID, body, nil, 409)
	if again := reportManaged(l, nil).Commands; len(again) != 1 || again[0].OperationID != cmds[0].OperationID {
		t.Fatalf("replay queued another operation: %+v", again)
	}

	// The master journals the row and reports it; the Controller only mirrors that.
	mapped := appliedVLAN(l, vlan)
	mapped.Generation, mapped.HostUplinks = 2, []protocol.HostUplink{{HostID: member.HostID, Uplink: "eno1", Method: "manual"}}
	reportManaged(l, func(m *protocol.ManagedState) { m.Networks = append(m.Networks, mapped) },
		protocol.Result{OperationID: cmds[0].OperationID, Status: "succeeded"})
	mirrored := false
	for _, n := range networks(l) {
		if n.ID == vlan.ID {
			mirrored = n.Generation == 2 && len(n.HostUplinks) == 1 && n.HostUplinks[0] == mapped.HostUplinks[0]
		}
	}
	if !mirrored {
		t.Fatalf("map not mirrored from the master's report: %+v", networks(l))
	}

	// Clearing the row hands the member back to detection.
	attempt("clear-stale", path, "", 1, 409)
	attempt("clear-vlan", path, "", 2, 202)
	cmds = reportManaged(l, func(m *protocol.ManagedState) { m.Networks = append(m.Networks, mapped) }).Commands
	if len(cmds) != 1 || cmds[0].Kind != "network-map" || cmds[0].ResourceLifecycle.HostUplink == nil || *cmds[0].ResourceLifecycle.HostUplink != (protocol.HostUplink{HostID: member.HostID}) {
		t.Fatalf("clear command: %+v", cmds)
	}
}

// The tombstone is the only thing that removes a mirror row, it comes from the owning host,
// and nothing ever puts the row back.
func TestNetworkTombstoneDropsTheMirrorAndNeverResurrectsIt(t *testing.T) {
	l, vlan := vlanLab(t)
	applied := appliedVLAN(l, vlan)
	reportManaged(l, func(m *protocol.ManagedState) { m.Networks = append(m.Networks, applied) })
	if len(networks(l)) != 2 {
		t.Fatalf("VLAN missing before removal: %+v", networks(l))
	}
	// A member reporting the same tombstone must not delete the master's row.
	const member = "network-tombstone-member"
	if _, err := l.a.c.db.Exec("INSERT INTO hosts(id,cluster_id,hostname) VALUES(?,?,?)", member, l.cluster, "member"); err != nil {
		t.Fatal(err)
	}
	membership := &protocol.ClusterMembership{ClusterID: l.cluster, MasterHostID: l.host.HostID, Generation: 1, Members: []protocol.ClusterMember{
		{HostID: l.host.HostID, Hostname: l.host.HostID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
		{HostID: member, Hostname: member, CertificateSHA256: strings.Repeat("b", 64), Generation: 1, Status: "ready"}}}
	tombstone := protocol.NetworkRegistration{ID: vlan.ID, ClusterID: l.cluster, HostID: l.host.HostID, Generation: 2, Tombstone: true}
	adopt := func(host string, state *protocol.ManagedState) {
		t.Helper()
		tx, err := l.a.c.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if err = l.a.c.adoptManaged(tx, host, &protocol.Inventory{Managed: state}, new(bool)); err != nil {
			tx.Rollback()
			t.Fatal(err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	adopt(member, &protocol.ManagedState{Membership: membership, Networks: []protocol.NetworkRegistration{tombstone}})
	if len(networks(l)) != 2 {
		t.Fatalf("a member's tombstone deleted the master's network: %+v", networks(l))
	}
	// Nor may a member that reports no membership at all: it must not re-home or rename the
	// master's row, which would then let its own tombstone delete it.
	hijack := applied
	hijack.Name = "Hijacked"
	adopt(member, &protocol.ManagedState{Networks: []protocol.NetworkRegistration{hijack}})
	adopt(member, &protocol.ManagedState{Networks: []protocol.NetworkRegistration{tombstone}})
	kept := false
	for _, n := range networks(l) {
		if n.ID == vlan.ID {
			kept = n.Name == vlan.Name && n.HostID == l.host.HostID
		}
	}
	if !kept {
		t.Fatalf("a member without membership changed or removed the master's network: %+v", networks(l))
	}
	// The master's tombstone does remove it.
	reportManaged(l, func(m *protocol.ManagedState) {
		m.Networks = append(m.Networks, tombstone)
		m.Membership = membership
	})
	for _, n := range networks(l) {
		if n.ID == vlan.ID {
			t.Fatalf("tombstoned network still mirrored: %+v", n)
		}
	}
	// A later report that no longer lists the network at all must not bring it back, and
	// neither may a repeat of the tombstone.
	reportManaged(l, func(m *protocol.ManagedState) { m.Membership = membership })
	reportManaged(l, func(m *protocol.ManagedState) {
		m.Networks = append(m.Networks, tombstone)
		m.Membership = membership
	})
	if len(networks(l)) != 1 {
		t.Fatalf("removed network came back: %+v", networks(l))
	}
}

// importedISO is a succeeded ISO import on the lab host, the state an ISO removal starts from.
func importedISO(t *testing.T, l *managedLab) protocol.Media {
	t.Helper()
	v := mediaDownloadRequest{RequestID: "iso-request", StorageID: l.storage, Name: "installer.iso", URL: "https://example.com/installer.iso"}
	var media protocol.Media
	read(t, l.a.call("POST", "/api/v1/media/download", v, nil, 201), &media)
	if cmds := l.report().Commands; len(cmds) != 1 {
		t.Fatalf("import not dispatched: %+v", cmds)
	}
	l.report(protocol.Result{OperationID: media.OperationID, Status: "succeeded"})
	return media
}

func TestImportedISORemovalRelaysToItsHost(t *testing.T) {
	l := newManagedLab(t)
	media := importedISO(t, l)
	path := "/api/v1/media/" + media.ID
	// An imported ISO needs a stable request_id; the old bodyless call is not enough.
	l.a.call("DELETE", path, nil, nil, 400)
	l.a.call("DELETE", path, map[string]string{"request_id": ""}, nil, 400)
	l.a.call("DELETE", path, map[string]string{"request_id": "remove-iso"}, nil, 202)
	cmds := l.report().Commands
	if len(cmds) != 1 || cmds[0].Kind != "media-remove" || cmds[0].ResourceLifecycle == nil {
		t.Fatalf("ISO removal command: %+v", cmds)
	}
	got := *cmds[0].ResourceLifecycle
	if got.Resource != "media" || got.Action != "remove" || got.ResourceID != media.ID || got.ClusterID != l.cluster || got.HostID != l.host.HostID || got.ExpectedGeneration != 1 {
		t.Fatalf("ISO removal payload: %+v", got)
	}
	l.a.call("DELETE", path, map[string]string{"request_id": "remove-iso"}, nil, 200)
	if extra := l.report().Commands; len(extra) != 1 || extra[0].OperationID != cmds[0].OperationID {
		t.Fatalf("replay queued another operation: %+v", extra)
	}
	// Core's retained journal outcome is the other route a refusal takes to the task list,
	// and it is the only one a replacement Controller ever sees.
	const refusal = "ISO cannot be removed while attached to VM 11111111-2222-3333-4444-555555555555"
	reportManaged(l, func(m *protocol.ManagedState) {
		m.Outcomes = []protocol.ManagedOutcome{{OperationID: cmds[0].OperationID, Kind: "media-remove", ID: media.ID, Name: "installer.iso", Status: "failed", Error: refusal}}
	})
	found := false
	for _, op := range l.operations() {
		if op.ID == cmds[0].OperationID {
			found = op.Status == "failed" && op.Error == refusal
		}
	}
	if !found {
		t.Fatal("Core's ISO refusal did not reach the task")
	}
	if len(mediaLibrary(l)) != 1 {
		t.Fatal("a refused ISO removal changed the library")
	}
	// A directory scan from the owning host that no longer sees the file drops the row;
	// a member host's scan does not drop the owning host's row, nor does an unscanned report.
	const member = "media-scan-member"
	if _, err := l.a.c.db.Exec("INSERT INTO hosts(id,cluster_id,hostname) VALUES(?,?,?)", member, l.cluster, "member"); err != nil {
		t.Fatal(err)
	}
	membership := &protocol.ClusterMembership{ClusterID: l.cluster, MasterHostID: l.host.HostID, Generation: 1, Members: []protocol.ClusterMember{
		{HostID: l.host.HostID, Hostname: l.host.HostID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
		{HostID: member, Hostname: member, CertificateSHA256: strings.Repeat("b", 64), Generation: 1, Status: "ready"}}}
	tx, err := l.a.c.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err = l.a.c.adoptManaged(tx, member, &protocol.Inventory{Managed: &protocol.ManagedState{Membership: membership, MediaScannedStorages: []string{l.storage}}}, new(bool)); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if len(mediaLibrary(l)) != 1 {
		t.Fatal("a member's scan deleted the owning host's ISO")
	}
	// An unscanned report (e.g. offline storage) keeps the mirrored row intact.
	reportManaged(l, nil)
	if len(mediaLibrary(l)) != 1 {
		t.Fatalf("unscanned report dropped ISO: %+v", mediaLibrary(l))
	}
	// A clean scan of l.storage without media.ID prunes the row.
	reportManaged(l, func(m *protocol.ManagedState) { m.MediaScannedStorages = []string{l.storage} })
	if len(mediaLibrary(l)) != 0 {
		t.Fatalf("removed ISO still listed: %+v", mediaLibrary(l))
	}
	// If the same file is later placed back on the share, Controller re-adopts it cleanly.
	reportManaged(l, func(m *protocol.ManagedState) {
		m.Media = []protocol.Media{{ID: media.ID, ClusterID: l.cluster, HostID: l.host.HostID, StorageID: l.storage, Name: media.Name, File: "nex/iso/" + media.Name, SizeBytes: 40000, Status: "succeeded"}}
		m.MediaScannedStorages = []string{l.storage}
	})
	if len(mediaLibrary(l)) != 1 {
		t.Fatalf("re-added ISO was not re-adopted: %+v", mediaLibrary(l))
	}
}

// The failed-import discard keeps working exactly as the library UI calls it: no body at all.
func TestFailedImportDiscardStillTakesNoBody(t *testing.T) {
	l := newManagedLab(t)
	v := mediaDownloadRequest{RequestID: "failed-iso", StorageID: l.storage, Name: "installer.iso", URL: "https://example.com/installer.iso"}
	var media protocol.Media
	read(t, l.a.call("POST", "/api/v1/media/download", v, nil, 201), &media)
	l.report()
	l.report(protocol.Result{OperationID: media.OperationID, Status: "failed", Error: "download refused"})
	l.a.call("DELETE", "/api/v1/media/"+media.ID, nil, nil, 200)
	if len(mediaLibrary(l)) != 0 {
		t.Fatalf("failed import not discarded: %+v", mediaLibrary(l))
	}
	if cmds := l.report().Commands; len(cmds) != 0 {
		t.Fatalf("a local discard queued a host command: %+v", cmds)
	}
}

// A removal Core reports done drops the ISO at once, without waiting for a complete scan of its
// share: a share too large to scan completely would otherwise keep listing it.
func TestSucceededISORemovalDropsTheRowWithoutAScan(t *testing.T) {
	l := newManagedLab(t)
	media := importedISO(t, l)
	l.a.call("DELETE", "/api/v1/media/"+media.ID, map[string]string{"request_id": "remove-big-share"}, nil, 202)
	cmds := l.report().Commands
	if len(cmds) != 1 || cmds[0].Kind != "media-remove" {
		t.Fatalf("ISO removal command: %+v", cmds)
	}
	l.report(protocol.Result{OperationID: cmds[0].OperationID, Status: "succeeded"})
	if got := mediaLibrary(l); len(got) != 0 {
		t.Fatalf("a removed ISO stayed listed without a complete scan: %+v", got)
	}
}
