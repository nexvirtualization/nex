// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func sharedNetwork(host string, bridges ...protocol.HostBridge) protocol.NetworkRegistration {
	n := protocol.NetworkRegistration{ID: "shared-1", ClusterID: "cluster-1", HostID: host, Name: "VLAN1", Kind: "shared", Bridges: bridges, Generation: 1}
	n.Source = protocol.LocalBridge(n, host)
	return n
}

// editSharedNetwork journals a succeeded edit, as the master's Core records one.
func editSharedNetwork(t *testing.T, s *Store, id string, expected uint64, name string, bridges ...protocol.HostBridge) {
	t.Helper()
	op := "edit-" + id + "-" + strconv.FormatUint(expected, 10)
	journal, err := json.Marshal(map[string]any{
		"command": protocol.Command{OperationID: op, Kind: "network-update", ResourceLifecycle: &protocol.ResourceLifecycleRequest{
			Resource: "network", Action: "update", ResourceID: id, ClusterID: s.State.ClusterID, HostID: s.State.HostID,
			ExpectedGeneration: expected, Name: name, Bridges: bridges,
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

// fakeBridge creates a bridge with one physical port that has a link in the scratch sysfs, which every host in a
// test shares, so each host's bridge has its own name.
func fakeBridge(t *testing.T, sys, name string) {
	t.Helper()
	fakeNIC(t, sys, "nic"+name)
	for _, dir := range []string{name + "/bridge", name + "/brif/nic" + name} {
		if err := os.MkdirAll(sys+dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(sys+name+"/flags", []byte("0x1003\n"), 0600); err != nil {
		t.Fatal(err)
	}
	fakeLink(t, sys, name, "1")
}

// fakeLink plugs or unplugs the cable of a bridge fakeBridge made.
func fakeLink(t *testing.T, sys, name, carrier string) {
	t.Helper()
	if err := os.WriteFile(sys+"nic"+name+"/carrier", []byte(carrier+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
}

func useSharedBridgeClock(t *testing.T) *time.Time {
	t.Helper()
	now, previous := time.Now(), uplinkProbeNow
	uplinkProbeNow = func() time.Time { return now }
	t.Cleanup(func() { uplinkProbeNow = previous })
	return &now
}

func pullNetworks(member *Store) error {
	return reconcileClusterNetworksFromMaster(context.Background(), member, 5*time.Second)
}

func sharedAccess(t *testing.T, master *Store) map[string]protocol.ClusterNetworkAccess {
	t.Helper()
	rows := map[string]protocol.ClusterNetworkAccess{}
	for _, row := range ClusterNetworkMemberAccess(master, []protocol.NetworkRegistration{masterNetwork(t, master, "shared-1")})[0].MemberAccess {
		rows[row.HostID] = row
	}
	return rows
}

func TestMemberFollowsASharedNetwork(t *testing.T) {
	master, member := joinedPair(t)
	a, b := master.State.HostID, member.State.HostID
	sys := useClusterNetworkSysfs(t)
	for _, name := range []string{"br0", "br1", "br2"} {
		fakeBridge(t, sys, name)
	}
	wire := useFakeUplinkWire(t, map[string]int{"br1": 0, "br2": 0})
	onMaster := protocol.HostBridge{HostID: a, Bridge: "br0"}
	writeAppliedClusterNetwork(t, master, sharedNetwork(a, onMaster, protocol.HostBridge{HostID: b, Bridge: "br1"}))
	check := func(source, name string, generation uint64) {
		t.Helper()
		if err := pullNetworks(member); err != nil {
			t.Fatal(err)
		}
		held, live := liveMemberNetwork(t, member, "shared-1")
		want := masterNetwork(t, master, "shared-1")
		if !live || held.Source != source || held.Name != name || held.HostID != b || protocol.NetworkGeneration(held) != generation || !slices.Equal(held.Bridges, want.Bridges) {
			t.Fatalf("member holds %+v", held)
		}
		rows := sharedAccess(t, master)
		if row, ok := rows[b]; ok != (source != "") || ok && (row.Bridge != source || !row.UplinkPresent || row.Error != "" || row.Generation != generation) {
			t.Fatalf("member row = %+v, %v", row, ok)
		}
		if row, ok := rows[a]; !ok || row.Bridge != "br0" || !row.UplinkPresent || row.Error != "" {
			t.Fatalf("master row = %+v, %v", row, ok)
		}
	}
	check("br1", "VLAN1", 1)
	if !reflect.DeepEqual(wire.ports, []string{"br0"}) {
		t.Fatalf("the master listened on %v", wire.ports)
	}
	// Three edits behind, the member ends at the master's own list and generation.
	editSharedNetwork(t, master, "shared-1", 1, "Office")
	editSharedNetwork(t, master, "shared-1", 2, "", onMaster)
	editSharedNetwork(t, master, "shared-1", 3, "", onMaster, protocol.HostBridge{HostID: b, Bridge: "br2"})
	check("br2", "Office", 4)

	// Left out, it keeps the record, sends nothing and has no row; included again it just works.
	editSharedNetwork(t, master, "shared-1", 4, "", onMaster)
	sent := wire.sent()
	check("", "Office", 5)
	if wire.sent() != sent {
		t.Fatal("a host left out of the network sent a probe")
	}
	editSharedNetwork(t, master, "shared-1", 5, "", onMaster, protocol.HostBridge{HostID: b, Bridge: "br1"})
	check("br1", "Office", 6)
	entries := clusterJournalEntries(t, member)
	check("br1", "Office", 6)
	if got := clusterJournalEntries(t, member); got != entries {
		t.Fatalf("a settled pass journalled %d entries", got-entries)
	}
	if got := masterNetwork(t, master, "shared-1"); got.Generation != 6 || got.HostUplinks != nil {
		t.Fatalf("a probe changed the master's record: %+v", got)
	}

	// The master no longer lists it: the record goes and the bridge stays.
	for _, path := range append(mustGlob(t, filepath.Join(master.dir, vmhost.JournalDir, "edit-*.json")), filepath.Join(master.dir, vmhost.JournalDir, "network-shared-1.json")) {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	if err := pullNetworks(member); err != nil {
		t.Fatal(err)
	}
	if !memberNetworkTombstoned(t, member, "shared-1") {
		t.Fatal("the removed network was not dropped")
	}
	if _, err := os.Stat(sys + "br1/brif/nicbr1"); err != nil {
		t.Fatal(err)
	}
}

// Two networks that traded bridges reach a member in whatever order the list has them.
func TestMemberFollowsSharedNetworksThatTradedBridges(t *testing.T) {
	_, member := joinedPair(t)
	b := member.State.HostID
	one, two := sharedNetwork(b, protocol.HostBridge{HostID: b, Bridge: "br1"}), sharedNetwork(b, protocol.HostBridge{HostID: b, Bridge: "br2"})
	two.ID = "shared-2"
	writeAppliedClusterNetwork(t, member, one)
	writeAppliedClusterNetwork(t, member, two)
	one.Bridges, one.Source, one.Generation = two.Bridges, "br2", 3
	two.Bridges, two.Source, two.Generation = []protocol.HostBridge{{HostID: b, Bridge: "br1"}}, "br1", 2
	for _, n := range []protocol.NetworkRegistration{one, two} {
		if err := applyClusterNetworkNative(context.Background(), member, n); err != nil {
			t.Fatal(err)
		}
		if held, _ := liveMemberNetwork(t, member, n.ID); held.Source != n.Source || held.Generation != n.Generation {
			t.Fatalf("member holds %+v", held)
		}
	}
	refused := func(what string, n protocol.NetworkRegistration) {
		t.Helper()
		if err := applyClusterNetworkNative(context.Background(), member, n); err == nil || !strings.Contains(err.Error(), "does not match its generation") {
			t.Errorf("%s = %v", what, err)
		}
	}
	other := one
	other.Bridges = append(slices.Clone(one.Bridges), protocol.HostBridge{HostID: "master-1", Bridge: "br0"})
	refused("changed list at the same generation", other)
	// A newly promoted master may be an edit behind. Only this host's own bridge has to agree.
	other.Generation = 2
	if err := applyClusterNetworkNative(context.Background(), member, other); err != nil {
		t.Errorf("another host's row at an older generation = %v", err)
	}
	other.Bridges, other.Source = []protocol.HostBridge{{HostID: b, Bridge: "br9"}}, "br9"
	refused("another bridge here at an older generation", other)
}

func TestMemberKeepsTheBridgeOfALocalVM(t *testing.T) {
	_, member := joinedPair(t)
	b := member.State.HostID
	n := sharedNetwork(b, protocol.HostBridge{HostID: b, Bridge: "br1"})
	writeAppliedClusterNetwork(t, member, n)
	vm := writeAppliedClusterVM(t, member, "33333333-3333-4333-8333-333333333333", n.ID, "")
	before := clusterJournalEntries(t, member)
	n.Bridges, n.Source, n.Generation = []protocol.HostBridge{{HostID: b, Bridge: "br2"}}, "br2", 2
	want := "VM " + vm.Name + " on this host uses this network. Move it to another network first."
	if err := applyClusterNetworkNative(context.Background(), member, n); err == nil || err.Error() != want {
		t.Fatalf("apply = %v", err)
	}
	if got := clusterJournalEntries(t, member); got != before {
		t.Fatalf("a refused edit journalled %d entries", got-before)
	}
}

// sharedBridgePass returns a function that pulls once on member, checks what the member and its row on
// the master say, and reports whether the bridge was tested.
func sharedBridgePass(t *testing.T, master, member *Store, wire *fakeUplinkWire) func(want string) bool {
	return func(want string) bool {
		t.Helper()
		sent, got := wire.sent(), ""
		if err := pullNetworks(member); err != nil {
			var refusal clusterConvergeRefusal
			if got = err.Error(); !errors.As(err, &refusal) {
				t.Fatalf("%q would not be shown to the operator", got)
			}
		}
		row := sharedAccess(t, master)[member.State.HostID]
		// A bridge that is not tested yet is no failure of the host.
		if want == clusterNetworkAccessAwaiting && got == "" && row.ObservedAt.IsZero() {
			got = want
		}
		if got != want || row.Error != want || row.UplinkPresent != (want == "") {
			t.Fatalf("pull = %q, row %+v, want %q", got, row, want)
		}
		return wire.sent() != sent
	}
}

func TestSharedBridgeOnAnotherNetworkIsReported(t *testing.T) {
	master, member := joinedPair(t)
	a, b := master.State.HostID, member.State.HostID
	sys := useClusterNetworkSysfs(t)
	fakeBridge(t, sys, "br0")
	fakeBridge(t, sys, "br1")
	fakeBridge(t, sys, "br2")
	clock := useSharedBridgeClock(t)
	wire := useFakeUplinkWire(t, map[string]int{})
	pass := sharedBridgePass(t, master, member, wire)
	onMaster := protocol.HostBridge{HostID: a, Bridge: "br0"}
	writeAppliedClusterNetwork(t, master, sharedNetwork(a, onMaster, protocol.HostBridge{HostID: b, Bridge: "br1"}))
	const waiting = clusterNetworkAccessAwaiting
	unreachable := "br1 can't reach the cluster master. Check it is plugged into the same network as the other hosts."
	if !pass(waiting) || pass(waiting) {
		t.Fatal("one miss should be tested again, but not at once")
	}
	*clock = clock.Add(uplinkProbeRetry)
	if !pass(unreachable) || pass(unreachable) {
		t.Fatal("a second miss should fail the bridge, then leave it for a minute")
	}
	wire.trunked["br1"] = 0
	*clock = clock.Add(sharedBridgeFailedInterval)
	if !pass("") || pass("") {
		t.Fatal("a failed bridge should be tested again after a minute")
	}
	// Moved to another network later, it is found on the slow interval. One miss keeps it.
	delete(wire.trunked, "br1")
	*clock = clock.Add(uplinkDetectInterval - time.Second)
	if pass("") {
		t.Fatal("a working bridge was tested too soon")
	}
	*clock = clock.Add(time.Second)
	if !pass("") || pass("") {
		t.Fatal("a working bridge was not tested again")
	}
	*clock = clock.Add(uplinkProbeRetry)
	if !pass(unreachable) {
		t.Fatal("a working bridge that missed twice was kept")
	}
	// Any edit tests at once, here with a bridge that works.
	wire.trunked["br2"] = 0
	editSharedNetwork(t, master, "shared-1", 1, "", onMaster, protocol.HostBridge{HostID: b, Bridge: "br2"})
	if !pass("") {
		t.Fatal("a new bridge was not tested at once")
	}
	// A missing bridge is named, and tested as soon as it is back. So is an unplugged one.
	if err := os.Rename(sys+"br2", sys+"gone"); err != nil {
		t.Fatal(err)
	}
	if pass("br2 isn't on this host.") {
		t.Fatal("a missing bridge was tested")
	}
	if err := os.Rename(sys+"gone", sys+"br2"); err != nil {
		t.Fatal(err)
	}
	if !pass("") {
		t.Fatal("a returned bridge was not tested at once")
	}
	fakeLink(t, sys, "br2", "0")
	if pass("br2 has no link. Check its cable and switch port.") {
		t.Fatal("an unplugged bridge was tested")
	}
	// The member is the one cut off, so the master stays ready.
	if row := sharedAccess(t, master)[a]; row.Error != "" {
		t.Fatalf("master row beside an unplugged member = %+v", row)
	}
	fakeLink(t, sys, "br2", "1")
	if !pass("") {
		t.Fatal("a bridge plugged in again was not tested at once")
	}
	// A restarted member, and one with another master, has no answer yet.
	sharedBridgeTests.Lock()
	test := sharedBridgeTests.byKey[member.dir+"\x00shared-1"]
	test.between = "br2\x00another-master\x00br0"
	sharedBridgeTests.byKey[member.dir+"\x00shared-1"] = test
	sharedBridgeTests.Unlock()
	delete(wire.trunked, "br2")
	if !pass(waiting) {
		t.Fatal("another master's answer was kept")
	}
	// With the master left out there is nothing to compare with.
	editSharedNetwork(t, master, "shared-1", 2, "", protocol.HostBridge{HostID: b, Bridge: "br2"})
	if pass("") {
		t.Fatal("a bridge was tested without the master")
	}
	if _, ok := sharedAccess(t, master)[a]; ok {
		t.Fatal("the master has a row in a network that leaves it out")
	}
}

func TestSharedBridgeTestThatCannotRunKeepsTheLastResult(t *testing.T) {
	master, member := joinedPair(t)
	a, b := master.State.HostID, member.State.HostID
	sys := useClusterNetworkSysfs(t)
	fakeBridge(t, sys, "br0")
	fakeBridge(t, sys, "br1")
	clock := useSharedBridgeClock(t)
	wire := useFakeUplinkWire(t, map[string]int{"br1": 0})
	pass := sharedBridgePass(t, master, member, wire)
	rows := []protocol.HostBridge{{HostID: a, Bridge: "br0"}, {HostID: b, Bridge: "br1"}}
	writeAppliedClusterNetwork(t, master, sharedNetwork(a, rows...))
	listen := uplinkProbeListen
	busy := func(string, []byte) (func() map[string]bool, error) { return nil, errors.New("busy") }
	stopped := func(string, []byte) (func() map[string]bool, error) {
		return func() map[string]bool { return nil }, nil
	}

	// Never tested: a master that is busy is asked again on the next pass. One whose own bridge
	// does not work cannot hold this host back, and is asked again a little later.
	uplinkProbeListen = busy
	pass(clusterNetworkAccessAwaiting)
	untested := func() {
		sharedBridgeTests.Lock()
		delete(sharedBridgeTests.byKey, member.dir+"\x00shared-1")
		sharedBridgeTests.Unlock()
	}
	uplinkProbeListen = stopped
	if !pass("") || pass("") {
		t.Fatal("want one probe, then a wait")
	}
	uplinkProbeListen = listen
	for _, broken := range []func(ok bool){
		func(ok bool) { fakeLink(t, sys, "br0", map[bool]string{true: "1", false: "0"}[ok]) },
		func(ok bool) {
			from, to := sys+"br0", sys+"gone"
			if ok {
				from, to = to, from
			}
			if err := os.Rename(from, to); err != nil {
				t.Fatal(err)
			}
		},
	} {
		untested()
		broken(false)
		if pass("") {
			t.Fatal("the master listened on a bridge that does not work")
		}
		broken(true)
		if pass("") {
			t.Fatal("tested again at once")
		}
		*clock = clock.Add(uplinkProbeRetry)
		if !pass("") {
			t.Fatal("not tested soon after the master's bridge came back")
		}
	}
	untested()
	uplinkProbeListen = busy
	pass(clusterNetworkAccessAwaiting)
	uplinkProbeListen = listen
	*clock = clock.Add(uplinkProbeRetry)
	if !pass("") {
		t.Fatal("not tested soon after")
	}

	unreachable := "br1" + sharedBridgeUnreachable
	cannotRun := func(want string) {
		t.Helper()
		for _, cannot := range []func(string, []byte) (func() map[string]bool, error){busy, stopped} {
			uplinkProbeListen = cannot
			*clock = clock.Add(uplinkDetectInterval)
			pass(want)
		}
		uplinkProbeListen = listen
		// So does a master whose own bridge lost its link, and it says so in its own row.
		fakeLink(t, sys, "br0", "0")
		*clock = clock.Add(uplinkDetectInterval)
		if pass(want) {
			t.Fatal("the master listened on a bridge with no link")
		}
		if row := sharedAccess(t, master)[a]; row.Error != "br0 has no link. Check its cable and switch port." || row.UplinkPresent {
			t.Fatalf("unplugged master's row = %+v", row)
		}
		fakeLink(t, sys, "br0", "1")
	}
	cannotRun("")
	delete(wire.trunked, "br1")
	*clock = clock.Add(uplinkDetectInterval)
	pass("")
	*clock = clock.Add(uplinkProbeRetry)
	pass(unreachable)
	cannotRun(unreachable)
	// The same bridges under a new generation keep the result too.
	uplinkProbeListen = busy
	editSharedNetwork(t, master, "shared-1", 1, "Office")
	pass(unreachable)
}

func TestSharedBridgeSendFailureIsNotAMiss(t *testing.T) {
	master, member := joinedPair(t)
	sys := useClusterNetworkSysfs(t)
	fakeBridge(t, sys, "br0")
	fakeBridge(t, sys, "br1")
	clock := useSharedBridgeClock(t)
	wire := useFakeUplinkWire(t, map[string]int{"br1": 0})
	pass := sharedBridgePass(t, master, member, wire)
	writeAppliedClusterNetwork(t, master, sharedLAN(master.State.HostID, 1, master.State.HostID, "br0", member.State.HostID, "br1"))
	send := uplinkProbeSend
	fail := func(string, int, []byte) error { return errors.New("cannot open packet socket") }
	uplinkProbeSend = fail
	for range 2 {
		pass(clusterNetworkAccessAwaiting)
		*clock = clock.Add(uplinkProbeRetry)
	}
	uplinkProbeSend = send
	pass("")
	uplinkProbeSend = fail
	*clock = clock.Add(uplinkDetectInterval)
	pass("")
	*clock = clock.Add(uplinkProbeRetry)
	pass("")
}

func TestSharedBridgeDownWithLivePort(t *testing.T) {
	master, member := joinedPair(t)
	sys := useClusterNetworkSysfs(t)
	fakeBridge(t, sys, "br0")
	fakeBridge(t, sys, "br1")
	a, b := master.State.HostID, member.State.HostID
	writeAppliedClusterNetwork(t, master, sharedLAN(a, 1, a, "br0", b, "br1"))
	for _, bridge := range []string{"br0", "br1"} {
		if err := os.WriteFile(sys+bridge+"/flags", []byte("0x1002\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if row := sharedAccess(t, master)[a]; row.UplinkPresent || !strings.Contains(row.Error, "br0 is down") {
		t.Fatalf("master bridge with live port: %+v", row)
	}
	sharedBridgePass(t, master, member, useFakeUplinkWire(t, map[string]int{"br1": 0}))("br1 is down. Bring it up on this host.")
}

// With a link but no way through its switch port the master hears nobody. Every other host then
// looks cut off, so the master must not be the one host left to move VMs to. One host that is not
// heard is more likely the one that is cut off.
func TestMasterThatHearsNobodyIsNotReady(t *testing.T) {
	lab := newTransferLab(t, 2)
	master := lab.host("master-1")
	a, b, c := master.State.HostID, lab.host("member-1").State.HostID, lab.host("member-2").State.HostID
	sys := useClusterNetworkSysfs(t)
	fakeBridge(t, sys, "br0")
	t.Cleanup(func() { ClearClusterNetworkAccessForTest(master) })
	writeAppliedClusterNetwork(t, master, sharedNetwork(a, protocol.HostBridge{HostID: a, Bridge: "br0"}, protocol.HostBridge{HostID: b, Bridge: "br1"}, protocol.HostBridge{HostID: c, Bridge: "br2"}))
	now := time.Now().UTC()
	heard := protocol.ClusterNetworkAccess{NetworkID: "shared-1", Generation: 1, Bridge: "br2", UplinkPresent: true, ObservedAt: now}
	unheard := protocol.ClusterNetworkAccess{NetworkID: "shared-1", Generation: 1, Error: "br1" + sharedBridgeUnreachable, ObservedAt: now}
	missing := protocol.ClusterNetworkAccess{NetworkID: "shared-1", Generation: 1, Error: "br1 isn't on this host.", ObservedAt: now}
	waiting := protocol.ClusterNetworkAccess{NetworkID: "shared-1", Generation: 1, Error: clusterNetworkAccessAwaiting}
	old := heard
	old.ObservedAt = now.Add(-2 * sharedBridgeFailedInterval)
	oldUnheard := unheard
	oldUnheard.ObservedAt = old.ObservedAt
	replaced := unheard
	replaced.Generation = 0
	for name, tc := range map[string]struct {
		rows  []protocol.ClusterNetworkAccess
		ready bool
	}{
		"nobody reported":            {nil, true},
		"one heard":                  {[]protocol.ClusterNetworkAccess{unheard, heard}, true},
		"none heard":                 {[]protocol.ClusterNetworkAccess{unheard, unheard}, false},
		"one bridge replaced":        {[]protocol.ClusterNetworkAccess{unheard, replaced}, true},
		"one tested, not heard":      {[]protocol.ClusterNetworkAccess{unheard, waiting}, true},
		"never tested":               {[]protocol.ClusterNetworkAccess{waiting, missing}, true},
		"the heard host went silent": {[]protocol.ClusterNetworkAccess{unheard, old}, true},
		"the other went silent":      {[]protocol.ClusterNetworkAccess{oldUnheard, oldUnheard}, true},
	} {
		clusterNetworkMu.Lock()
		rows := map[string]protocol.ClusterNetworkAccess{}
		for i, row := range tc.rows {
			row.HostID = []string{b, c}[i]
			rows[row.HostID] = row
		}
		clusterNetworkAccessFor(master)["shared-1"] = rows
		clusterNetworkMu.Unlock()
		want := ""
		if !tc.ready {
			want = "br0 can't reach any other host on this network. Check its cable and switch port."
		}
		if row := sharedAccess(t, master)[a]; row.Error != want || row.UplinkPresent != tc.ready {
			t.Errorf("%s: master row = %+v", name, row)
		}
	}
}

func TestSharedNetworkNeedsCurrentBridgeReport(t *testing.T) {
	master, member := joinedPair(t)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	host := member.State.HostID
	n := sharedNetwork(master.State.HostID, protocol.HostBridge{HostID: host, Bridge: "br1"})
	n.Generation = 2
	t.Cleanup(func() { ClearClusterNetworkAccessForTest(master) })
	for name, change := range map[string]func(*protocol.ClusterNetworkAccess){
		"old result":     func(a *protocol.ClusterNetworkAccess) { a.ObservedAt = time.Now().Add(-time.Hour) },
		"no timestamp":   func(a *protocol.ClusterNetworkAccess) { a.ObservedAt = time.Time{} },
		"old bridge":     func(a *protocol.ClusterNetworkAccess) { a.Bridge = "br0" },
		"no uplink":      func(a *protocol.ClusterNetworkAccess) { a.UplinkPresent = false },
		"old generation": func(a *protocol.ClusterNetworkAccess) { a.Generation-- },
		"old failure": func(a *protocol.ClusterNetworkAccess) {
			a.Generation--
			a.Error = "bridge missing"
			a.UplinkPresent = false
		},
	} {
		row := protocol.ClusterNetworkAccess{NetworkID: n.ID, HostID: host, Generation: n.Generation, Bridge: "br1", UplinkPresent: true, ObservedAt: time.Now()}
		change(&row)
		clusterNetworkMu.Lock()
		clusterNetworkAccessFor(master)[n.ID] = map[string]protocol.ClusterNetworkAccess{host: row}
		clusterNetworkMu.Unlock()
		n.MemberAccess = []protocol.ClusterNetworkAccess{row}
		if err := sharedNetworkRefusal(membership, n, host); err == nil || !strings.Contains(err.Error(), "still being checked") {
			t.Errorf("%s: admission = %v, want pending", name, err)
		}
		rows := ClusterNetworkMemberAccess(master, []protocol.NetworkRegistration{n})[0].MemberAccess
		if len(rows) != 1 || rows[0].Error != clusterNetworkAccessAwaiting || rows[0].Generation != n.Generation || rows[0].UplinkPresent {
			t.Errorf("%s: projected access = %+v, want pending", name, rows)
		}
	}
}

func TestSharedNetworkAccessRows(t *testing.T) {
	master, member := joinedPair(t)
	a, b := master.State.HostID, member.State.HostID
	sys := useClusterNetworkSysfs(t)
	writeAppliedClusterNetwork(t, master, sharedNetwork(a, protocol.HostBridge{HostID: a, Bridge: "br0"}))
	rows := sharedAccess(t, master)
	if row := rows[a]; len(rows) != 1 || row.Error != "br0 isn't on this host." || row.UplinkPresent || row.Bridge != "" {
		t.Fatalf("missing bridge on the master: %+v", rows)
	}
	fakeBridge(t, sys, "br0")
	// Alone in the network, the master has nobody to reach, so its link does not matter.
	for _, carrier := range []string{"1", "0"} {
		fakeLink(t, sys, "br0", carrier)
		if row := sharedAccess(t, master)[a]; row.Error != "" || !row.UplinkPresent || row.Bridge != "br0" {
			t.Fatalf("bridge present on the master, carrier %s: %+v", carrier, row)
		}
	}
	// Only a host the network includes may report.
	client, err := ClusterPeerClient(member, masterPeerURL(t, member))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	post := func(generation uint64) error {
		return postClusterNetworkAccess(context.Background(), client, masterPeerURL(t, member), "shared-1", protocol.ClusterNetworkAccess{NetworkID: "shared-1", HostID: b, Generation: generation, UplinkPresent: true})
	}
	if post(1) == nil {
		t.Fatal("a host left out reported access")
	}
	editSharedNetwork(t, master, "shared-1", 1, "", protocol.HostBridge{HostID: a, Bridge: "br0"}, protocol.HostBridge{HostID: b, Bridge: "br1"})
	if row := sharedAccess(t, master)[b]; row.Error != "awaiting member reconciliation" {
		t.Fatalf("new host's row = %+v", row)
	}
	if err := post(2); err != nil {
		t.Fatal(err)
	}
}

func TestMasterRefusesSharedBridgesItCannotAllow(t *testing.T) {
	lab := newTransferLab(t, 2)
	master, one, two := lab.host("master-1"), lab.host("member-1"), lab.host("member-2")
	a, b, c := master.State.HostID, one.State.HostID, two.State.HostID
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	row := func(host, bridge string) protocol.HostBridge {
		return protocol.HostBridge{HostID: host, Bridge: bridge}
	}
	if err = registrationUplinkRefusal(master, sharedNetwork(a, row(a, "br0"), row(b, "br0"))); err != nil {
		t.Fatal(err)
	}
	if err = registrationUplinkRefusal(master, sharedNetwork(a, row("stranger", "br0"))); err == nil || err.Error() != "stranger isn't a ready member of this cluster" {
		t.Fatalf("unknown host = %v", err)
	}
	if registrationUplinkRefusal(one, sharedNetwork(b, row(b, "br0"))) == nil {
		t.Fatal("a member registered a shared network")
	}

	writeAppliedClusterNetwork(t, master, sharedNetwork(a, row(a, "br0"), row(b, "br0")))
	edit := func(generation uint64, name string, rows ...protocol.HostBridge) error {
		_, err := BeginClusterResourceRemoval(context.Background(), master, protocol.Command{OperationID: strings.Repeat("a", 64), Kind: "network-update", ResourceLifecycle: &protocol.ResourceLifecycleRequest{
			Resource: "network", Action: "update", ResourceID: "shared-1", ClusterID: "cluster-1", HostID: a, ExpectedGeneration: generation, Name: name, Bridges: rows,
		}})
		return err
	}
	vm := protocol.VMCreateSpec{ID: "44444444-4444-4444-8444-444444444444", ClusterID: "cluster-1", Name: "web", NICs: []protocol.VMNIC{{NetworkID: "shared-1"}}}
	member, _ := clusterMemberByID(membership, b)
	host := cmp.Or(member.Hostname, b)
	inUse := func(err error) bool {
		return err != nil && err.Error() == "VM web on "+host+" uses this network. Move it to another network first."
	}
	other := protocol.VMCreateSpec{ID: vm.ID, Name: "web"}
	record := clusterVMRecord{ClusterID: "cluster-1", VMID: vm.ID, HostID: b, State: "stopped", Spec: other}
	pending, recovering, moving := record, record, record
	pending.PendingUpdate = &clusterVMPendingUpdate{Next: vm}
	recovering.PendingRecoveryResultSpec = &vm
	moving.HostID, moving.Spec, moving.PendingMigration = c, vm, &clusterVMPendingMigration{TargetHostID: b}
	for name, holds := range map[string]clusterVMRecord{"pending edit": pending, "restore": recovering, "move": moving} {
		state := clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: holds}}
		if user, known := clusterNetworkUser(master, state, membership, member, "shared-1"); user != "web" || !known {
			t.Errorf("%s: network user = %q, %v", name, user, known)
		}
	}
	if err = saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{
		b: {HostID: b, Generation: membership.Generation, VMs: []protocol.VMCreateSpec{vm}},
		c: {HostID: c, Generation: membership.Generation},
	}}); err != nil {
		t.Fatal(err)
	}
	if err = edit(1, "", row(a, "br0")); !inUse(err) {
		t.Errorf("dropping a host in use = %v", err)
	}
	if err = edit(1, "", row(a, "br0"), row(b, "br1")); !inUse(err) {
		t.Errorf("changing a host in use = %v", err)
	}
	// Every other host, and the name, can still change.
	if err = edit(1, "Office", row(b, "br0"), row(c, "br5")); err != nil {
		t.Errorf("edit of the other hosts = %v", err)
	}
	// Core settles an edit of another generation, so a repeated request is not refused here.
	if err = edit(7, "", row(a, "br0")); err != nil {
		t.Errorf("edit of another generation = %v", err)
	}
	if err = edit(1, "", row(a, "br0"), row(b, "br0"), row("stranger", "br0")); err == nil {
		t.Error("an unknown host was added")
	}

	// A host that stopped reporting holds only its own row.
	if err = saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{}}); err != nil {
		t.Fatal(err)
	}
	if err = edit(1, "Office", row(b, "br0"), row(c, "br5")); err != nil {
		t.Errorf("edit beside a silent host = %v", err)
	}
	if err = edit(1, "", row(a, "br0")); err == nil || err.Error() != "Waiting for "+host+" to report its VMs. Try again once it is online." {
		t.Errorf("dropping a silent host = %v", err)
	}
	if err = edit(1, "Office"); err != nil {
		t.Errorf("rename = %v", err)
	}
}

func TestSharedBridgeOfAnApplicationStays(t *testing.T) {
	lab := newTransferLab(t, 2)
	master := lab.host("master-1")
	a, b, c := master.State.HostID, lab.host("member-1").State.HostID, lab.host("member-2").State.HostID
	row := func(host, bridge string) protocol.HostBridge {
		return protocol.HostBridge{HostID: host, Bridge: bridge}
	}
	writeAppliedClusterNetwork(t, master, sharedNetwork(a, row(a, "br0"), row(b, "br0"), row(c, "br0")))
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	if err = saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{
		b: {HostID: b, Generation: membership.Generation}, c: {HostID: c, Generation: membership.Generation},
	}}); err != nil {
		t.Fatal(err)
	}
	app := protocol.Application{ID: "app-1", LastHostIDs: []string{b}, Settings: protocol.AppSettings{Name: "wiki", Networks: []protocol.AppNetwork{{NetworkID: "shared-1"}}}}
	removing := false
	edit := func(app protocol.Application, rows ...protocol.HostBridge) error {
		membership.Apps = &protocol.ClusterApps{Applications: []protocol.Application{app}}
		if removing {
			membership.Apps = &protocol.ClusterApps{Removals: []protocol.AppRemoval{{Application: app}}}
		}
		return clusterNetworkBridgesRefusal(master, membership, protocol.ResourceLifecycleRequest{ResourceID: "shared-1", ExpectedGeneration: 1, Bridges: rows})
	}
	// An application being removed holds its bridge until its copies are gone.
	for _, removing = range []bool{true, false} {
		if err = edit(app, row(a, "br0"), row(c, "br0")); err == nil || !strings.HasPrefix(err.Error(), "Application wiki on ") {
			t.Errorf("dropping the application's host (removing %v) = %v", removing, err)
		}
		if err = edit(app, row(a, "br0"), row(b, "br1"), row(c, "br0")); err == nil {
			t.Errorf("the application's bridge changed (removing %v)", removing)
		}
		if err = edit(app, row(a, "br0"), row(b, "br0")); err != nil {
			t.Errorf("dropping another host (removing %v) = %v", removing, err)
		}
	}
	unseen, moving := app, app
	unseen.LastHostIDs = nil
	moving.Move = &protocol.AppMove{To: c, Phase: protocol.AppMoveCopy}
	for name, app := range map[string]protocol.Application{"not seen yet": unseen, "moving": moving} {
		if edit(app, row(a, "br0"), row(b, "br0")) == nil {
			t.Errorf("%s: a host the application may start on was dropped", name)
		}
	}
}
