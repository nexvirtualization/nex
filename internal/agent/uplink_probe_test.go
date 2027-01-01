// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

type fakeUplinkFrame struct {
	nic   string
	vlan  int
	token string
}

// fakeUplinkWire joins the probe's send and listen seams in process. trunked says which VLAN
// the switch carries from each member NIC to the master's port; a frame is heard only when it
// was tagged with exactly that VLAN.
type fakeUplinkWire struct {
	mu      sync.Mutex
	trunked map[string]int
	frames  []fakeUplinkFrame
	ports   []string
}

func useFakeUplinkWire(t *testing.T, trunked map[string]int) *fakeUplinkWire {
	t.Helper()
	wire := &fakeUplinkWire{trunked: trunked}
	send, listen := uplinkProbeSend, uplinkProbeListen
	t.Cleanup(func() { uplinkProbeSend, uplinkProbeListen = send, listen })
	uplinkProbeSend = func(nic string, vlan int, token []byte) error {
		wire.mu.Lock()
		defer wire.mu.Unlock()
		wire.frames = append(wire.frames, fakeUplinkFrame{nic: nic, vlan: vlan, token: string(token)})
		return nil
	}
	uplinkProbeListen = func(port string, token []byte) (func() map[string]bool, error) {
		wire.mu.Lock()
		defer wire.mu.Unlock()
		wire.ports = append(wire.ports, port)
		start := len(wire.frames)
		return func() map[string]bool {
			wire.mu.Lock()
			defer wire.mu.Unlock()
			heard := map[string]bool{}
			for _, f := range wire.frames[start:] {
				if vlan, ok := wire.trunked[f.nic]; ok && vlan == f.vlan && f.token == string(token) {
					heard[f.nic] = true
				}
			}
			return heard
		}, nil
	}
	return wire
}

func (w *fakeUplinkWire) sent() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.frames)
}

// fakeNIC creates a link-up physical NIC in the scratch sysfs.
func fakeNIC(t *testing.T, sys, name string) {
	t.Helper()
	if err := os.MkdirAll(sys+name+"/device", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sys+name+"/operstate", []byte("up\n"), 0600); err != nil {
		t.Fatal(err)
	}
}

func masterNetwork(t *testing.T, master *Store, id string) protocol.NetworkRegistration {
	t.Helper()
	networks, err := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir)).AppliedNetworks()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range networks {
		if n.ID == id {
			return n
		}
	}
	t.Fatalf("master has no network %s", id)
	return protocol.NetworkRegistration{}
}

func stubClusterNetworkApply(t *testing.T) *[]protocol.NetworkRegistration {
	t.Helper()
	var applied []protocol.NetworkRegistration
	previous := applyClusterNetwork
	t.Cleanup(func() { applyClusterNetwork = previous })
	applyClusterNetwork = func(_ context.Context, _ *Store, network protocol.NetworkRegistration) error {
		applied = append(applied, network)
		return nil
	}
	return &applied
}

// The peer GET resolves each network for the calling member: its own row, nothing while it
// has none, and never another host's row. Only the master falls back to the registration.
func TestClusterNetworkPeerGetResolvesTheCallersUplink(t *testing.T) {
	master, member := joinedPair(t)
	vlan := clusterVLAN("vlan-4", "cluster-1", master.State.HostID, "Lab", "nex2", 4, 1)
	writeAppliedClusterNetwork(t, master, vlan)
	writeAppliedClusterNetworkMap(t, master, vlan.ID, 1, protocol.HostUplink{HostID: member.State.HostID, Uplink: "nex0", Method: "detected"})
	writeAppliedClusterNetworkMap(t, master, vlan.ID, 2, protocol.HostUplink{HostID: "member-2", Uplink: "bond0", Method: "manual"})
	client, err := ClusterPeerClient(member, masterPeerURL(t, member))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	got, err := fetchClusterNetwork(context.Background(), member, client, masterPeerURL(t, member), vlan.ID, nil)
	if err != nil || got.Uplink != "nex0" || got.Source != "nex0v4" || got.HostUplinks != nil || got.Generation != 3 || got.HostID != member.State.HostID {
		t.Fatalf("mapped member's network = %+v, %v", got, err)
	}
	resp, err := client.Get(masterPeerURL(t, member) + "/api/v1/cluster/networks")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var listed []protocol.NetworkRegistration
	if err = json.NewDecoder(resp.Body).Decode(&listed); err != nil || len(listed) != 1 || listed[0].Uplink != "nex0" || listed[0].Source != "nex0v4" || listed[0].HostUplinks != nil {
		t.Fatalf("peer list = %+v, %v", listed, err)
	}

	writeAppliedClusterNetworkMap(t, master, vlan.ID, 3, protocol.HostUplink{HostID: member.State.HostID})
	if got, err = fetchClusterNetwork(context.Background(), member, client, masterPeerURL(t, member), vlan.ID, nil); err != nil || got.Uplink != "" || got.Source != "" || got.Generation != 4 {
		t.Fatalf("cleared member's network = %+v, %v", got, err)
	}
	own := clusterNetworkFor(masterNetwork(t, master, vlan.ID), master.State.HostID, master.State.HostID)
	if own.Uplink != "nex2" || own.Source != "nex2v4" || own.HostUplinks != nil {
		t.Fatalf("master's own resolution = %+v", own)
	}
}

// The master carries VLAN 4 on nex2, but the member's only trunk is nex0.
// The member can apply nex0v4 in the same pass once the master journals the mapping.
func TestMemberDetectsItsUplinkThroughTheMaster(t *testing.T) {
	master, member := joinedPair(t)
	vlan := clusterVLAN("vlan-4", "cluster-1", master.State.HostID, "Lab", "nex2", 4, 1)
	writeAppliedClusterNetwork(t, master, vlan)
	sys := useClusterNetworkSysfs(t)
	fakeNIC(t, sys, "nex0")
	fakeNIC(t, sys, "nex1")
	wire := useFakeUplinkWire(t, map[string]int{"nex0": 4, "nex1": 7})
	applied := stubClusterNetworkApply(t)

	if err := reconcileClusterNetworksFromMaster(context.Background(), member, 5*time.Second); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if len(*applied) != 1 || (*applied)[0].Uplink != "nex0" || (*applied)[0].Source != "nex0v4" || (*applied)[0].Generation != 2 {
		t.Fatalf("member applied %+v", *applied)
	}
	if !reflect.DeepEqual(wire.ports, []string{"nex2.4"}) {
		t.Fatalf("master listened on %v", wire.ports)
	}
	recorded := masterNetwork(t, master, vlan.ID)
	want := []protocol.HostUplink{{HostID: member.State.HostID, Uplink: "nex0", Method: "detected"}}
	if recorded.Generation != 2 || !reflect.DeepEqual(recorded.HostUplinks, want) || recorded.Uplink != "nex2" {
		t.Fatalf("master record = %+v", recorded)
	}
	access := ClusterNetworkMemberAccess(master, []protocol.NetworkRegistration{recorded})[0].MemberAccess
	if len(access) != 1 || access[0].Bridge != "nex0v4" || access[0].Error != "" || access[0].Generation != 2 {
		t.Fatalf("member access = %+v", access)
	}
	// Mapped now: the next pass detects nothing and sends no frame.
	sent := wire.sent()
	if err := reconcileClusterNetworksFromMaster(context.Background(), member, 5*time.Second); err != nil || wire.sent() != sent {
		t.Fatalf("second pass: %v, %d frames", err, wire.sent()-sent)
	}
}

// Nothing heard leaves the member unmapped with an actionable error, journals nothing on the
// master, and retries no sooner than the throttle unless the candidate NICs change.
func TestMemberWithNoHeardNICStaysUnmapped(t *testing.T) {
	master, member := joinedPair(t)
	vlan := clusterVLAN("vlan-4", "cluster-1", master.State.HostID, "Lab", "nex2", 4, 1)
	writeAppliedClusterNetwork(t, master, vlan)
	sys := useClusterNetworkSysfs(t)
	wire := useFakeUplinkWire(t, map[string]int{"nex0": 5})
	applied := stubClusterNetworkApply(t)
	accessError := func() string {
		t.Helper()
		access := ClusterNetworkMemberAccess(master, []protocol.NetworkRegistration{masterNetwork(t, master, vlan.ID)})[0].MemberAccess
		if len(access) != 1 || access[0].Bridge != "" || access[0].UplinkPresent {
			t.Fatalf("member access = %+v", access)
		}
		return access[0].Error
	}

	noNIC := "no link-up NIC or bond on this host to carry VLAN 4; map an uplink"
	if err := reconcileClusterNetworksFromMaster(context.Background(), member, 5*time.Second); err == nil || err.Error() != noNIC || accessError() != noNIC || wire.sent() != 0 {
		t.Fatalf("no candidates: %v", err)
	}
	fakeNIC(t, sys, "nex0")
	notHeard := "no NIC on this host carries VLAN 4 to the cluster master; map an uplink"
	for pass := range 2 {
		if err := reconcileClusterNetworksFromMaster(context.Background(), member, 5*time.Second); err == nil || err.Error() != notHeard || accessError() != notHeard {
			t.Fatalf("pass %d: %v", pass, err)
		}
		if wire.sent() != uplinkProbeRounds {
			t.Fatalf("pass %d: %d frames, want one probe of %d", pass, wire.sent(), uplinkProbeRounds)
		}
	}
	if recorded := masterNetwork(t, master, vlan.ID); recorded.Generation != 1 || recorded.HostUplinks != nil || len(*applied) != 0 {
		t.Fatalf("an unheard probe changed state: %+v, applied %+v", recorded, *applied)
	}
	// A new NIC is a reason to try again at once.
	fakeNIC(t, sys, "nex1")
	if err := reconcileClusterNetworksFromMaster(context.Background(), member, 5*time.Second); err == nil || wire.sent() != 3*uplinkProbeRounds {
		t.Fatalf("changed candidates: %v, %d frames", err, wire.sent())
	}
}

// A probe the master could not finish says nothing about the NICs: the member neither blames them nor
// waits as long as after an answer, and does not ask on every pass.
func TestUplinkProbeThatDidNotFinishRunsAgainSoon(t *testing.T) {
	master, member := joinedPair(t)
	vlan := clusterVLAN("vlan-4", "cluster-1", master.State.HostID, "Lab", "nex2", 4, 1)
	writeAppliedClusterNetwork(t, master, vlan)
	fakeNIC(t, useClusterNetworkSysfs(t), "nex0")
	clock := useSharedBridgeClock(t)
	wire := useFakeUplinkWire(t, map[string]int{"nex0": 4})
	applied := stubClusterNetworkApply(t)
	setAgentSeam(t, &uplinkProbeListen, func(string, []byte) (func() map[string]bool, error) {
		return func() map[string]bool { return nil }, nil
	})
	detecting := "no uplink mapped on this host for VLAN 4; detecting"
	for pass, sent := range []int{1, 1, 2} {
		if pass == 2 {
			*clock = clock.Add(uplinkProbeRetry)
		}
		if err := pullNetworks(member); err == nil || err.Error() != detecting || wire.sent() != sent*uplinkProbeRounds {
			t.Fatalf("pass %d: %v, %d frames", pass, err, wire.sent())
		}
	}
	useFakeUplinkWire(t, map[string]int{"nex0": 4})
	*clock = clock.Add(uplinkProbeRetry)
	if err := pullNetworks(member); err != nil || len(*applied) != 1 || (*applied)[0].Uplink != "nex0" {
		t.Fatalf("detection after the master listened again: %v, %+v", err, *applied)
	}
}

// A member moves its bridge to the NIC the master now maps for it only when no local VM
// uses the network, and does so as a local network-map at its own generation.
func TestMemberRemapsItsUplink(t *testing.T) {
	_, member := joinedPair(t)
	sys := useClusterNetworkSysfs(t)
	t.Cleanup(vmhost.HostNetworkDirForTests(t.TempDir()))
	fakeNIC(t, sys, "nexqb")
	held := clusterVLAN("vlan-4", "cluster-1", member.State.HostID, "Lab", "nexqa", 4, 1)
	writeAppliedClusterNetwork(t, member, held)
	desired := clusterVLAN("vlan-4", "cluster-1", member.State.HostID, "Lab", "nexqb", 4, 2)

	vm := writeAppliedClusterVM(t, member, "33333333-3333-4333-8333-333333333333", held.ID, "")
	before := len(journalEntries(t, member))
	want := "network is used by VM " + vm.ID + "; move or detach it before changing this host's uplink"
	if err := applyClusterNetworkNative(context.Background(), member, desired); err == nil || err.Error() != want {
		t.Fatalf("remap with a local VM = %v", err)
	}
	if after := len(journalEntries(t, member)); after != before {
		t.Fatalf("a refused remap journalled %d entries", after-before)
	}

	// Without the VM the remap goes ahead.
	if err := os.Remove(filepath.Join(member.dir, vmhost.JournalDir, "vm-"+vm.ID+".json")); err != nil {
		t.Fatal(err)
	}
	// The native rebuild cannot run here (no real NIC); the operation it is asked for is the point.
	_ = applyClusterNetworkNative(context.Background(), member, desired)
	maps := 0
	for _, path := range mustGlob(t, filepath.Join(member.dir, vmhost.JournalDir, "*.json")) {
		var journal struct {
			Command          protocol.Command `json:"command"`
			LocalUplinkRemap bool             `json:"local_uplink_remap"`
		}
		b, _ := os.ReadFile(path)
		if json.Unmarshal(b, &journal) != nil || journal.Command.Kind != "network-map" {
			continue
		}
		maps++
		v := journal.Command.ResourceLifecycle
		if !journal.LocalUplinkRemap || v.ExpectedGeneration != 1 || v.HostID != member.State.HostID || v.HostUplink == nil ||
			v.HostUplink.HostID != member.State.HostID || v.HostUplink.Uplink != "nexqb" {
			t.Fatalf("remap journal = %+v local=%v", v, journal.LocalUplinkRemap)
		}
	}
	if maps != 1 {
		t.Fatalf("remap journalled %d network-map entries", maps)
	}
}

func mustGlob(t *testing.T, pattern string) []string {
	t.Helper()
	matches, err := filepath.Glob(pattern)
	if err != nil {
		t.Fatal(err)
	}
	return matches
}

// The master refuses a map for itself or a host outside the cluster, and refuses to change or
// clear a member's row while a VM there uses the network.
func TestMasterRefusesUplinkChangesItCannotAllow(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	vlan := clusterVLAN("vlan-1", "cluster-1", master.State.HostID, "Lab", "nex2", 4, 1)
	writeAppliedClusterNetwork(t, master, vlan)
	writeAppliedClusterNetworkMap(t, master, vlan.ID, 1, protocol.HostUplink{HostID: member.State.HostID, Uplink: "nex0", Method: "detected"})
	mapTo := func(host, uplink, method string) error {
		_, err := BeginClusterResourceRemoval(context.Background(), master, protocol.Command{OperationID: strings.Repeat("a", 64), Kind: "network-map", ResourceLifecycle: &protocol.ResourceLifecycleRequest{
			Resource: "network", Action: "map", ResourceID: vlan.ID, ClusterID: "cluster-1", HostID: master.State.HostID, ExpectedGeneration: 2,
			HostUplink: &protocol.HostUplink{HostID: host, Uplink: uplink, Method: method},
		}})
		return err
	}
	if err = mapTo(master.State.HostID, "nex1", "manual"); err == nil || err.Error() != "the cluster master's uplink is the network's own; remove and re-add the network to change it" {
		t.Fatalf("master target = %v", err)
	}
	if err = mapTo("stranger", "nex1", "manual"); err == nil || err.Error() != "host stranger is not a ready member of this cluster" {
		t.Fatalf("non-member target = %v", err)
	}
	vm := protocol.VMCreateSpec{ID: "44444444-4444-4444-8444-444444444444", ClusterID: "cluster-1", HostID: member.State.HostID, Name: "web", NICs: []protocol.VMNIC{{NetworkID: vlan.ID}}}
	if err = saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{
		member.State.HostID: {HostID: member.State.HostID, Generation: membership.Generation, VMs: []protocol.VMCreateSpec{vm}},
	}}); err != nil {
		t.Fatal(err)
	}
	inUse := "network uplink cannot change while used by VM " + vm.ID + " on host " + member.State.HostID
	for _, change := range []struct{ uplink, method string }{{"nex1", "manual"}, {"", ""}} {
		if err = mapTo(member.State.HostID, change.uplink, change.method); err == nil || err.Error() != inUse {
			t.Fatalf("change %q while in use = %v", change.uplink, err)
		}
	}
	// Confirming the same NIC moves no bridge, so it is allowed.
	if err = mapTo(member.State.HostID, "nex0", "manual"); err != nil {
		t.Fatalf("same uplink refused: %v", err)
	}
	if err = saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{
		member.State.HostID: {HostID: member.State.HostID, Generation: membership.Generation},
	}}); err != nil {
		t.Fatal(err)
	}
	if err = mapTo(member.State.HostID, "nex1", "manual"); err != nil {
		t.Fatalf("change with no VM refused: %v", err)
	}
}

// A host joining a private network only adds peers elsewhere, so a VM on another host does
// not block it; changing a host's own transport is refused while a VM there uses the network.
func TestMasterPrivateMapRefusesOnlyTheRebuiltHost(t *testing.T) {
	lab := newTransferLab(t, 2)
	master, member, joining := lab.host("master-1"), lab.host("member-1"), lab.host("member-2")
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	bridge, _ := vmhost.PrivateNetworkDevices("private-1")
	writeAppliedClusterNetwork(t, master, protocol.NetworkRegistration{ID: "private-1", ClusterID: "cluster-1", HostID: master.State.HostID, Name: "Lab", Kind: "private", Source: bridge, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{
		{HostID: master.State.HostID, Interface: "eth0", Address: "192.0.2.1"}, {HostID: member.State.HostID, Interface: "eth0", Address: "192.0.2.2"},
	}}})
	vm := protocol.VMCreateSpec{ID: "44444444-4444-4444-8444-444444444444", ClusterID: "cluster-1", HostID: master.State.HostID, Name: "web", NICs: []protocol.VMNIC{{NetworkID: "private-1"}}}
	idle := func(host string) clusterVMInventory {
		return clusterVMInventory{HostID: host, Generation: membership.Generation}
	}
	if err = saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: {ClusterID: "cluster-1", VMID: vm.ID, HostID: master.State.HostID, State: "running", Spec: vm}}, Inventory: map[string]clusterVMInventory{
		member.State.HostID: idle(member.State.HostID), joining.State.HostID: idle(joining.State.HostID),
	}}); err != nil {
		t.Fatal(err)
	}
	mapTo := func(binding protocol.PrivateBinding) error {
		return clusterNetworkMapRefusal(master, membership, protocol.ResourceLifecycleRequest{Resource: "network", Action: "map", ResourceID: "private-1", ClusterID: "cluster-1", HostID: master.State.HostID, ExpectedGeneration: 1, PrivateBinding: &binding})
	}
	for _, binding := range []protocol.PrivateBinding{
		{HostID: joining.State.HostID, Interface: "eth0", Address: "192.0.2.3"},
		{HostID: member.State.HostID, Interface: "eth1", Address: "192.0.2.4"},
		{HostID: member.State.HostID},
		{HostID: master.State.HostID, Interface: "eth0", Address: "192.0.2.1"},
	} {
		if err = mapTo(binding); err != nil {
			t.Fatalf("map %+v refused while the VM runs elsewhere: %v", binding, err)
		}
	}
	inUse := "private network transport cannot change while a VM on host " + master.State.HostID + " uses the network"
	for _, binding := range []protocol.PrivateBinding{{HostID: master.State.HostID, Interface: "eth1", Address: "192.0.2.5"}, {HostID: master.State.HostID}} {
		if err = mapTo(binding); err == nil || err.Error() != inUse {
			t.Fatalf("map %+v under the VM = %v", binding, err)
		}
	}
}

func TestUplinkProbeFrame(t *testing.T) {
	token := []byte("0123456789abcdef")
	src := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	untagged := uplinkProbeFrame(src, 0, token, "nex0")
	if name, ok := uplinkProbeName(untagged, token); !ok || name != "nex0" || len(untagged) != 61 {
		t.Fatalf("untagged frame = %q %v (%d bytes)", name, ok, len(untagged))
	}
	if _, ok := uplinkProbeName(untagged, []byte("fedcba9876543210")); ok {
		t.Fatal("a frame for another probe was heard")
	}
	tagged := uplinkProbeFrame(src, 4, token, "nex0")
	if tagged[12] != 0x81 || tagged[13] != 0x00 || tagged[14] != 0 || tagged[15] != 4 || tagged[16] != 0x88 || tagged[17] != 0xb5 {
		t.Fatalf("802.1Q header = % x", tagged[12:18])
	}
	// A VLAN port delivers its frames untagged; a frame still tagged belongs to another VLAN.
	if _, ok := uplinkProbeName(tagged, token); ok {
		t.Fatal("a tagged frame was heard on an untagged port")
	}
}

// The kernel takes an 802.1Q tag off a frame before the listener reads it, so only the socket filter
// can tell a VLAN the port passes through from the port's own traffic. This runs the filter as the
// kernel does.
func TestUplinkProbeFilterDropsFramesThatArrivedTagged(t *testing.T) {
	keeps := func(frame []byte, tagged uint32) bool {
		t.Helper()
		var a uint32
		for pc := 0; pc < len(uplinkProbeFilter); pc++ {
			switch in := uplinkProbeFilter[pc]; in.Code {
			case unix.BPF_LD | unix.BPF_B | unix.BPF_ABS:
				if in.K != vlanTagPresent {
					t.Fatalf("the filter reads byte %#x", in.K)
				}
				a = tagged
			case unix.BPF_LD | unix.BPF_H | unix.BPF_ABS:
				a = uint32(binary.BigEndian.Uint16(frame[in.K:]))
			case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K:
				if a == in.K {
					pc += int(in.Jt)
				} else {
					pc += int(in.Jf)
				}
			case unix.BPF_RET | unix.BPF_K:
				return in.K != 0
			default:
				t.Fatalf("unknown filter instruction %#x", in.Code)
			}
		}
		t.Fatal("the filter ended without an answer")
		return false
	}
	frame := uplinkProbeFrame(net.HardwareAddr{2, 0, 0, 0, 0, 1}, 0, []byte("0123456789abcdef"), "nex0")
	if !keeps(frame, 0) {
		t.Error("a probe frame was dropped")
	}
	if keeps(frame, 1) {
		t.Error("a probe frame that arrived tagged was kept")
	}
	other := slices.Clone(frame)
	other[13]++
	if keeps(other, 0) {
		t.Error("another protocol's frame was kept")
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err = attachUplinkProbeFilter(fd); err != nil {
		t.Fatalf("the kernel refused the filter: %v", err)
	}
}

// A guest that hears one candidate's broadcast must not be able to name another NIC: the frame
// never carries the token, and its MAC covers the candidate's name.
func TestUplinkProbeFrameCannotBeForgedForAnotherNIC(t *testing.T) {
	token := []byte("0123456789abcdef")
	src := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	heard := uplinkProbeFrame(src, 0, token, "nex1")
	if bytes.Contains(heard, token) {
		t.Fatal("the probe token is on the wire")
	}
	forged := uplinkProbeFrame(src, 0, token, "nex0")
	copy(forged[14+len(uplinkProbeMagic):], heard[14+len(uplinkProbeMagic):14+len(uplinkProbeMagic)+sha256.Size])
	if name, ok := uplinkProbeName(forged, token); ok {
		t.Fatalf("a frame replaying nex1's MAC under nex0 was heard as %q", name)
	}
	relabelled := slices.Clone(heard)
	copy(relabelled[14+len(uplinkProbeMagic)+sha256.Size+1:], "nex0")
	if name, ok := uplinkProbeName(relabelled, token); ok {
		t.Fatalf("a relabelled frame was heard as %q", name)
	}
	if name, ok := uplinkProbeName(heard, token); !ok || name != "nex1" {
		t.Fatalf("the genuine frame = %q %v", name, ok)
	}
}

// TestUplinkProbeNetns sends real tagged frames across a veth pair: the member's NIC is a port
// of its untagged management bridge and the master listens on its VLAN 4 device, enslaved to the
// guest bridge, as on real hosts. The master must hear the VLAN 4 probe but not one tagged for
// VLAN 5. Run it as
// root in a disposable network namespace:
//
//	go test -c -o /tmp/agent.test ./internal/agent
//	unshare -n sh -c 'NEX_NETNS_TEST=1 /tmp/agent.test -test.run TestUplinkProbeNetns -test.v'
func TestUplinkProbeNetns(t *testing.T) {
	if os.Getenv("NEX_NETNS_TEST") == "" {
		t.Skip("set NEX_NETNS_TEST=1 inside a disposable network namespace")
	}
	for _, args := range [][]string{
		{"link", "add", "pm0", "type", "veth", "peer", "name", "pm1"},
		{"link", "add", "link", "pm1", "name", "pm1.4", "type", "vlan", "id", "4"},
		{"link", "add", "pm1v4", "type", "bridge"}, {"link", "set", "pm1.4", "master", "pm1v4"},
		{"link", "add", "pmbr", "type", "bridge"}, {"link", "set", "pm0", "master", "pmbr"},
		{"link", "set", "pm0", "up"}, {"link", "set", "pm1", "up"}, {"link", "set", "pm1.4", "up"}, {"link", "set", "pm1v4", "up"}, {"link", "set", "pmbr", "up"},
	} {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	probe := func(vlan int) map[string]bool {
		t.Helper()
		token := []byte(strings.Repeat("t", 15) + string(rune('0'+vlan)))
		stop, err := listenUplinkProbe("pm1.4", token)
		if err != nil {
			t.Fatal(err)
		}
		for range uplinkProbeRounds {
			if err := sendUplinkProbe("pm0", vlan, token); err != nil {
				t.Fatal(err)
			}
			time.Sleep(uplinkProbeGap)
		}
		time.Sleep(uplinkProbeSettle)
		return stop()
	}
	if heard := probe(4); !heard["pm0"] {
		t.Fatalf("VLAN 4 probe not heard: %v", heard)
	}
	if heard := probe(5); len(heard) != 0 {
		t.Fatalf("VLAN 5 probe heard on the VLAN 4 port: %v", heard)
	}
}

// TestSharedBridgeProbeNetns tests bridge to bridge, as a shared network does: the member sends from
// its bridge and the master listens on its own, neither on a port. A bridge on another link, and one
// on a VLAN that the master's bridge only passes through, must not be heard. Run it as
// TestUplinkProbeNetns is run.
func TestSharedBridgeProbeNetns(t *testing.T) {
	if os.Getenv("NEX_NETNS_TEST") == "" {
		t.Skip("set NEX_NETNS_TEST=1 inside a disposable network namespace")
	}
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	for _, args := range [][]string{
		{"link", "add", "sb0", "type", "veth", "peer", "name", "sb1"}, {"link", "add", "sb2", "type", "veth", "peer", "name", "sb3"},
		{"link", "add", "link", "sb0", "name", "sb0.30", "type", "vlan", "id", "30"},
		{"link", "add", "master0", "type", "bridge"}, {"link", "add", "member0", "type", "bridge"},
		{"link", "add", "wrong0", "type", "bridge"}, {"link", "add", "tagged0", "type", "bridge"},
		{"link", "set", "sb1", "master", "master0"}, {"link", "set", "sb0", "master", "member0"},
		{"link", "set", "sb2", "master", "wrong0"}, {"link", "set", "sb0.30", "master", "tagged0"},
	} {
		ip(args...)
	}
	for _, link := range []string{"sb0", "sb1", "sb2", "sb3", "sb0.30", "master0", "member0", "wrong0", "tagged0"} {
		ip("link", "set", link, "up")
	}
	token := []byte("0123456789abcdef")
	probe := func(from string) map[string]bool {
		t.Helper()
		stop, err := listenUplinkProbe("master0", token)
		if err != nil {
			t.Fatal(err)
		}
		for range uplinkProbeRounds {
			if err := sendUplinkProbe(from, 0, token); err != nil {
				t.Fatal(err)
			}
			time.Sleep(uplinkProbeGap)
		}
		time.Sleep(uplinkProbeSettle)
		return stop()
	}
	if heard := probe("member0"); !heard["member0"] {
		t.Fatalf("the member's bridge was not heard: %v", heard)
	}
	for _, from := range []string{"wrong0", "tagged0", "master0"} {
		if heard := probe(from); heard == nil || len(heard) != 0 {
			t.Fatalf("%s was heard: %v", from, heard)
		}
	}
	stop, err := listenUplinkProbe("master0", token)
	if err != nil {
		t.Fatal(err)
	}
	ip("link", "set", "master0", "down")
	if heard := stop(); heard != nil {
		t.Fatalf("a bridge that went down reported a completed test: %v", heard)
	}
}
