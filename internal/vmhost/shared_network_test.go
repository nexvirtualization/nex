// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// sharedSysfs is a scratch kernel view. Each bridge lists its ports: a name with a dot is an 802.1Q
// device, one starting "bond" a bond, one starting "tap" a guest's, and any other a physical NIC.
func sharedSysfs(t *testing.T, bridges map[string][]string) string {
	t.Helper()
	sys, proc := t.TempDir()+"/", t.TempDir()+"/"
	t.Cleanup(NetworkSysfsRootsForTests(sys, proc))
	mkdir := func(path string) {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for bridge, ports := range bridges {
		mkdir(sys + bridge + "/bridge")
		mkdir(sys + bridge + "/brif")
		for _, port := range ports {
			mkdir(sys + bridge + "/brif/" + port)
			switch {
			case strings.Contains(port, "."):
				mkdir(sys + port)
				mkdir(proc + port)
			case strings.HasPrefix(port, "bond"):
				mkdir(sys + port + "/bonding")
			case strings.HasPrefix(port, "tap"):
				mkdir(sys + port)
			default:
				mkdir(sys + port + "/device")
			}
		}
	}
	return sys
}

func sharedNet(id, name string, bridges ...protocol.HostBridge) protocol.NetworkRegistration {
	n := protocol.NetworkRegistration{ID: id, ClusterID: "cluster", HostID: "host", Name: name, Kind: "shared", Bridges: bridges}
	n.Source = protocol.LocalBridge(n, n.HostID)
	return n
}

func registerNetwork(op string, n protocol.NetworkRegistration) protocol.Command {
	return protocol.Command{OperationID: op, Kind: "network-register", Network: &n}
}

func editShared(op, id string, generation uint64, name string, bridges ...protocol.HostBridge) protocol.Command {
	return protocol.Command{OperationID: op, Kind: "network-update", ResourceLifecycle: &protocol.ResourceLifecycleRequest{
		Resource: "network", Action: "update", ResourceID: id, ClusterID: "cluster", HostID: "host", ExpectedGeneration: generation, Name: name, Bridges: bridges,
	}}
}

func on(host, bridge string) protocol.HostBridge {
	return protocol.HostBridge{HostID: host, Bridge: bridge}
}

func sharedVM(t *testing.T, e *ManagedEngine, network string) protocol.VMCreateSpec {
	t.Helper()
	v := protocol.VMCreateSpec{
		ID: "12345678-1234-4234-8234-123456789012", ClusterID: "cluster", HostID: "host", Name: "web",
		CPU: protocol.VMCPU{Count: 1, Model: "host-passthrough"}, Memory: protocol.VMMemory{Mode: "dedicated", SizeMiB: 512},
		Disks: []protocol.VMDisk{{StorageID: "st-1", Name: "system", SizeGiB: 1, Bus: "virtio", BootOrder: 1}},
		NICs:  []protocol.VMNIC{{NetworkID: network, Model: "virtio"}}, Boot: protocol.VMBoot{Firmware: "bios"},
	}
	if err := e.save(managedJournal{
		Command: protocol.Command{OperationID: "op-vm", Kind: "vm-create", VM: &v},
		Result:  protocol.Result{OperationID: "op-vm", Status: "succeeded"},
	}); err != nil {
		t.Fatal(err)
	}
	return v
}

func liveNetwork(t *testing.T, e *ManagedEngine, id string) protocol.NetworkRegistration {
	t.Helper()
	for _, n := range appliedNetworks(t, e) {
		if n.ID == id && !n.Tombstone {
			return n
		}
	}
	t.Fatalf("no live network %s", id)
	return protocol.NetworkRegistration{}
}

func TestCheckSharedBridge(t *testing.T) {
	sys := sharedSysfs(t, map[string][]string{
		"br0": {"nex0", "tap1"}, "lan.1": {"bond0"}, "br7": {"nex2.30"}, "br8": {"tap2"}, "br9": nil,
		"docker0": {"nex3"}, "docker_gwbridge": {"nex4"}, "br-0123456789ab": {"nex5"}, "br-lab": {"nex6"},
		"nex7v100": {"nex7.100"}, "nex8v0": {"nex8"}, "npb0123456789": {"nex9"},
	})
	if err := os.MkdirAll(sys+"nexplain", 0700); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"br0": "", "lan.1": "", "br7": "", "br-lab": "",
		"br1":             "br1 isn't on this host.",
		"nexplain":        "nexplain isn't a bridge. Tick a bridge on this host.",
		"br8":             "br8 has no network card in it. Add one or tick another bridge.",
		"br9":             "br9 has no network card in it. Add one or tick another bridge.",
		"docker0":         "docker0 belongs to Docker. Tick another bridge.",
		"docker_gwbridge": "docker_gwbridge belongs to Docker. Tick another bridge.",
		"br-0123456789ab": "br-0123456789ab belongs to Docker. Tick another bridge.",
		"nex7v100":        "nex7v100 was made by Nex for another network. Tick another bridge.",
		"nex8v0":          "nex8v0 was made by Nex for another network. Tick another bridge.",
		"npb0123456789":   "npb0123456789 was made by Nex for another network. Tick another bridge.",
	} {
		got := ""
		if err := CheckSharedBridge(name); err != nil {
			got = err.Error()
		}
		if got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

func TestSharedNetworkRegisterEditRemove(t *testing.T) {
	sys := sharedSysfs(t, map[string][]string{"br0": {"nex0"}, "br1": {"nex1"}})
	e := newRemovalEngine(t)
	refuse(t, e, registerNetwork("op-missing", sharedNet("net-bad", "Bad", on("host", "br5"))), "br5 isn't on this host.")
	bad := sharedNet("net-bad2", "Bad", on("host", "br0"))
	bad.Source = "br1"
	refuse(t, e, registerNetwork("op-source", bad), "source must be this host's own bridge")
	vlan := vlanNet("nexq", 5)
	vlan.ClusterID, vlan.HostID, vlan.Bridges = "cluster", "host", []protocol.HostBridge{on("host", "br0")}
	refuse(t, e, registerNetwork("op-vlan", vlan), "host bridges require a shared network")

	register := registerNetwork("op-1", sharedNet("net-1", "VLAN1", on("host", "br0"), on("other", "br9")))
	succeed(t, e, register)
	succeed(t, e, register)
	rename := renameNetwork("op-2", sharedNet("net-1", ""), 1, "Office")
	succeed(t, e, rename)
	succeed(t, e, editShared("op-3", "net-1", 2, "", on("host", "br1"), on("third", "br0")))
	got := liveNetwork(t, e, "net-1")
	if got.Name != "Office" || got.Generation != 3 || got.Source != "br1" || len(got.Bridges) != 2 || got.Bridges[1] != on("third", "br0") {
		t.Fatalf("edited network = %+v", got)
	}
	// Replay returns the stored result and an edit from the older generation is refused.
	succeed(t, e, rename)
	refuse(t, e, editShared("op-4", "net-1", 2, "", on("host", "br0")), "the network changed since it was loaded")
	mtu := 9000
	tooBig := editShared("op-5", "net-1", 3, "")
	tooBig.ResourceLifecycle.MTU = &mtu
	refuse(t, e, tooBig, "a shared network uses each bridge's own MTU")
	refuse(t, e, protocol.Command{OperationID: "op-6", Kind: "network-map", ResourceLifecycle: &protocol.ResourceLifecycleRequest{
		Resource: "network", Action: "map", ResourceID: "net-1", ClusterID: "cluster", HostID: "host", ExpectedGeneration: 3,
		HostUplink: &protocol.HostUplink{HostID: "other", Uplink: "nex0", Method: "manual"},
	}}, "edit a shared network's bridges to change its hosts")

	// A bridge that has gone since does not stop an edit of the other hosts, or a removal.
	if err := os.RemoveAll(sys + "br1"); err != nil {
		t.Fatal(err)
	}
	succeed(t, e, editShared("op-7", "net-1", 3, "", on("host", "br1"), on("other", "br9")))
	refuse(t, e, editShared("op-8", "net-1", 4, "", on("host", "br6")), "br6 isn't on this host.")
	if err := e.CheckNetworkRemoval(context.Background(), "net-1"); err != nil {
		t.Fatal(err)
	}
	succeed(t, e, removeNetwork("op-9", sharedNet("net-1", ""), 4))
	if removed, err := e.NetworkRemoved("net-1"); err != nil || !removed {
		t.Fatalf("removed = %v, %v", removed, err)
	}
	if !exists(sys+"br0/bridge") || !exists(sys+"br0/brif/nex0") {
		t.Fatal("a bridge was changed")
	}
	if entries, err := os.ReadDir(e.networkDir); err != nil || len(entries) != 0 {
		t.Fatalf("host network configuration was written: %v, %v", entries, err)
	}
}

// Journal files are named by operation, not by order, so an edit may be read before the one it follows.
func TestSharedNetworkProjectionFollowsGenerations(t *testing.T) {
	js := []managedJournal{
		{Command: editShared("a", "net-1", 3, "", on("other", "br0"))},
		{Command: editShared("b", "net-1", 2, "Third", on("host", "br2"))},
		{Command: editShared("c", "net-1", 1, "", on("host", "br1"), on("other", "br0"))},
		{Command: registerNetwork("d", sharedNet("net-1", "First", on("host", "br0")))},
	}
	for count, want := range []struct {
		source, name string
		rows         int
	}{{"br0", "First", 1}, {"br1", "First", 2}, {"br2", "Third", 1}, {"", "Third", 1}} {
		view := make([]managedJournal, 0, count+1)
		for _, j := range js[len(js)-1-count:] {
			j.Result.Status = "succeeded"
			view = append(view, j)
		}
		got := networkProjection(view)["net-1"]
		if got.Source != want.source || got.Name != want.name || len(got.Bridges) != want.rows || got.Generation != uint64(count+1) && count > 0 {
			t.Errorf("after %d edits: %+v", count, got)
		}
	}
}

func TestSharedNetworkBridgeConflicts(t *testing.T) {
	sharedSysfs(t, map[string][]string{"br0": {"nex0"}, "br1": {"nex1"}})
	e := newRemovalEngine(t)
	succeed(t, e, registerNetwork("op-1", sharedNet("net-1", "One", on("host", "br0"), on("other", "br3"))))
	taken := "br0 is already used by shared network One on the same host. Tick another bridge."
	refuse(t, e, registerNetwork("op-2", sharedNet("net-2", "Two", on("host", "br0"))), taken)
	refuse(t, e, registerNetwork("op-3", sharedNet("net-3", "Three", on("other", "br3"))), "br3 is already used by shared network One")
	// The same name on another host is another bridge, and two networks may both leave a host out.
	succeed(t, e, registerNetwork("op-4", sharedNet("net-4", "Four", on("third", "br0"))))
	succeed(t, e, registerNetwork("op-5", sharedNet("net-5", "Five", on("fourth", "br0"))))
	refuse(t, e, editShared("op-6", "net-4", 1, "", on("host", "br0")), taken)

	// Only the bridge in use now counts, not the one the network was registered with.
	succeed(t, e, editShared("op-7", "net-1", 1, "", on("host", "br1")))
	succeed(t, e, editShared("op-8", "net-4", 1, "", on("host", "br0"), on("other", "br3")))
	refuse(t, e, editShared("op-9", "net-1", 2, "", on("host", "br0")), "br0 is already used by shared network Four")
	succeed(t, e, removeNetwork("op-10", sharedNet("net-4", ""), 2))
	succeed(t, e, editShared("op-11", "net-1", 2, "", on("host", "br0")))
}

// A member copies what the master decided, in any order and while its own bridge is missing.
func TestSharedNetworkFromTheMasterIsKept(t *testing.T) {
	sharedSysfs(t, map[string][]string{"br0": {"nex0"}, "br1": {"nex1"}})
	e := newRemovalEngine(t)
	ctx := WithMasterNetwork(context.Background())
	for _, c := range []protocol.Command{
		registerNetwork("op-1", sharedNet("net-1", "One", on("host", "br0"))),
		registerNetwork("op-2", sharedNet("net-2", "Two", on("host", "br1"))),
		editShared("op-3", "net-1", 1, "", on("host", "br1")),
		editShared("op-4", "net-2", 1, "", on("host", "br0")),
		registerNetwork("op-5", sharedNet("net-3", "Three", on("host", "br7"))),
	} {
		if r, err := e.Execute(ctx, c, nil); err != nil || r.Status != "succeeded" {
			t.Fatalf("%s: %v %+v", c.OperationID, err, r)
		}
	}
}

func TestOnlyCoreCanClearTheLastSharedBridge(t *testing.T) {
	e := newRemovalEngine(t)
	n := sharedNet("net-1", "Office", on("other", "br0"))
	succeed(t, e, registerNetwork("op-1", n))
	clear := editShared("op-2", n.ID, 1, "", []protocol.HostBridge{}...)
	refuse(t, e, clear, "at least one host")
	clear.OperationID = "op-3"
	result, err := e.Execute(WithMasterNetwork(t.Context()), clear, nil)
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("eject cleanup: %v, %+v", err, result)
	}
	got := liveNetwork(t, e, n.ID)
	if got.Generation != 2 || got.Bridges == nil || len(got.Bridges) != 0 || got.Source != "" {
		t.Fatalf("cleared network = %+v", got)
	}
	other := newRemovalEngine(t)
	refuse(t, other, registerNetwork("bad-create", got), "at least one host")
	result, err = other.Execute(WithMasterNetwork(t.Context()), registerNetwork("pull", got), nil)
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("pull: %v, %+v", err, result)
	}
	succeed(t, e, editShared("op-4", n.ID, 2, "", on("other", "br1")))
	if restored := liveNetwork(t, e, n.ID); restored.Generation != 3 || protocol.LocalBridge(restored, "other") != "br1" {
		t.Fatalf("re-adding a bridge = %+v", restored)
	}
}

func TestSharedNetworkBesideTheHostsOwnNetwork(t *testing.T) {
	shared := sharedNet("net-1", "VLAN1", on("host", "br0"))
	own := protocol.NetworkRegistration{ID: "own", ClusterID: "cluster", HostID: "host", Name: "nex0 untagged", Kind: "bridge", Source: "br0", Uplink: "nex0"}
	vlan := vlanNet("nex7", 100)
	vlan.ClusterID, vlan.HostID = "cluster", "host"
	onVLAN := sharedNet("net-2", "Wrong", on("host", vlan.Source))
	check := func(first, second protocol.NetworkRegistration) error {
		js := []managedJournal{{Command: registerNetwork("first", first), Result: protocol.Result{OperationID: "first", Status: "succeeded"}}}
		if err := registrationConflict(js, registerNetwork("second", second)); err != nil {
			return err
		}
		return sharedNetworkConflict(js, second)
	}
	if err := check(shared, own); err != nil {
		t.Errorf("own network after the shared one: %v", err)
	}
	if err := check(own, shared); err != nil {
		t.Errorf("shared network after the host's own: %v", err)
	}
	if check(vlan, onVLAN) == nil || check(onVLAN, vlan) == nil {
		t.Error("a cluster VLAN's bridge was shared")
	}

	// The automatic default is still registered, once, beside a shared network.
	sharedSysfs(t, map[string][]string{"br0": {"nex0"}})
	previous := DefaultStoragePath
	DefaultStoragePath = filepath.Join(t.TempDir(), "absent")
	t.Cleanup(func() { DefaultStoragePath = previous })
	e := newRemovalEngine(t)
	succeed(t, e, registerNetwork("op-1", shared))
	nics := []protocol.NIC{{Name: "br0", Kind: "bridge"}, {Name: "nex0", Kind: "physical", Master: "br0"}}
	for range 2 {
		if err := e.RegisterDefaults(context.Background(), "cluster", "host", nics); err != nil {
			t.Fatal(err)
		}
	}
	js, _ := e.readable()
	defaults := 0
	for _, j := range js {
		if j.Command.Network != nil && j.Command.Network.Kind == "bridge" && j.Command.Network.Source == "br0" {
			defaults++
		}
	}
	if defaults != 1 {
		t.Fatalf("%d default networks registered, want 1", defaults)
	}
}

func TestSharedNetworkEditKeepsTheBridgeOfAVM(t *testing.T) {
	sharedSysfs(t, map[string][]string{"br0": {"nex0"}, "br1": {"nex1"}})
	e := newRemovalEngine(t)
	succeed(t, e, registerNetwork("op-1", sharedNet("net-1", "VLAN1", on("host", "br0"))))
	v := sharedVM(t, e, "net-1")
	want := "VM web on this host uses this network. Move it to another network first."
	refuse(t, e, editShared("op-2", "net-1", 1, "", on("host", "br1")), want)
	refuse(t, e, editShared("op-3", "net-1", 1, "", on("other", "br0")), want)
	before, _ := e.readable()
	if err := e.CheckSharedNetworkEdit("net-1", []protocol.HostBridge{on("other", "br0")}); err == nil || err.Error() != want {
		t.Fatalf("precheck = %v", err)
	}
	if after, _ := e.readable(); len(after) != len(before) {
		t.Fatal("the precheck wrote a journal entry")
	}
	succeed(t, e, editShared("op-4", "net-1", 1, "Office", on("host", "br0"), on("other", "br0")))
	refuse(t, e, removeNetwork("op-5", sharedNet("net-1", ""), 2), "used by VM "+v.ID)
}

func TestSharedNetworkRefusesVMsWhereItIsNotSetUp(t *testing.T) {
	sys := sharedSysfs(t, map[string][]string{"br0": {"nex0"}})
	e := newRemovalEngine(t)
	succeed(t, e, registerNetwork("op-1", sharedNet("net-1", "VLAN1", on("other", "br0"))))
	v := sharedVM(t, e, "net-1")
	start := protocol.Command{OperationID: "op-start", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: v.ID, ClusterID: "cluster", HostID: "host", Action: "start"}}
	want := "VLAN1 isn't set up on this host. Edit the network and tick a bridge here."
	js, _ := e.readable()
	if err := placementNetworks(context.Background(), js, v); err == nil || err.Error() != want {
		t.Fatalf("placement = %v", err)
	}
	if err := CheckRestoreNetwork(context.Background(), liveNetwork(t, e, "net-1")); err == nil || err.Error() != want {
		t.Fatalf("restore = %v", err)
	}
	refuse(t, e, start, want)

	// Included again, the same record works; a missing bridge is then named.
	succeed(t, e, editShared("op-2", "net-1", 1, "", on("other", "br0"), on("host", "br0")))
	js, _ = e.readable()
	if err := placementNetworks(context.Background(), js, v); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(sys + "br0"); err != nil {
		t.Fatal(err)
	}
	if err := placementNetworks(context.Background(), js, v); err == nil || err.Error() != "br0 isn't on this host." {
		t.Fatalf("missing bridge = %v", err)
	}
}

func TestInterruptedSharedNetworkOperationsSettleOnRetry(t *testing.T) {
	sharedSysfs(t, map[string][]string{"br0": {"nex0"}, "br1": {"nex1"}})
	e := newRemovalEngine(t)
	for _, c := range []protocol.Command{
		registerNetwork("op-1", sharedNet("net-1", "VLAN1", on("host", "br0"))),
		editShared("op-2", "net-1", 1, "Office", on("host", "br1")),
		removeNetwork("op-3", sharedNet("net-1", ""), 2),
	} {
		if err := e.save(managedJournal{Command: c, Result: protocol.Result{OperationID: c.OperationID, Status: "pending"}, Stage: "validating"}); err != nil {
			t.Fatal(err)
		}
		succeed(t, e, c)
		if c.OperationID == "op-2" {
			if got := liveNetwork(t, e, "net-1"); got.Source != "br1" || got.Name != "Office" || got.Generation != 2 {
				t.Fatalf("after retry: %+v", got)
			}
		}
	}
}

// A host enrolled again gets a new host ID. Its own row follows, or its journal could not be read.
func TestSharedNetworkFollowsTheHostsNewID(t *testing.T) {
	sharedSysfs(t, map[string][]string{"br0": {"nex0"}, "br1": {"nex1"}})
	e := newRemovalEngine(t)
	succeed(t, e, registerNetwork("op-1", sharedNet("net-1", "VLAN1", on("host", "br0"), on("other", "br0"))))
	succeed(t, e, editShared("op-2", "net-1", 1, "", on("other", "br0"), on("host", "br1")))
	for _, host := range []string{"second", "second", "third"} {
		if err := RehomeClusterScope(e.stateDir, "of-"+host, host); err != nil {
			t.Fatal(err)
		}
		got := liveNetwork(t, e, "net-1")
		if got.HostID != host || got.ClusterID != "of-"+host || got.Source != "br1" || protocol.LocalBridge(got, host) != "br1" || protocol.LocalBridge(got, "other") != "br0" {
			t.Fatalf("network as %s = %+v", host, got)
		}
	}
}

func TestCheckSharedBridgeLink(t *testing.T) {
	sys := sharedSysfs(t, map[string][]string{"br0": {"nex0", "nex1", "tap1"}, "br1": {"nex2.30"}, "br2": {"bond0"}, "br3": {"tap2"}})
	carrier := func(port, value string) {
		if err := os.WriteFile(sys+port+"/carrier", []byte(value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	carrier("nex1", "1")
	carrier("nex2.30", "1")
	carrier("bond0", "0")
	carrier("tap2", "1")
	for bridge, up := range map[string]bool{"br0": true, "br1": true, "br2": false, "br3": false, "br9": false} {
		if err := CheckSharedBridgeLink(bridge); (err == nil) != up {
			t.Errorf("%s: %v", bridge, err)
		}
	}
	carrier("nex1", "0")
	if err := CheckSharedBridgeLink("br0"); err == nil || err.Error() != "br0 has no link. Check its cable and switch port." {
		t.Errorf("unplugged card = %v", err)
	}
}

func TestSharedNetworkCloneIsIndependent(t *testing.T) {
	n := sharedNet("net-1", "VLAN1", on("host", "br0"))
	copied := cloneNetworkRegistration(n)
	copied.Bridges[0].Bridge = "br9"
	if n.Bridges[0].Bridge != "br0" {
		t.Fatal("the clone shares its host list")
	}
	if b, err := json.Marshal(vlanNet("nex0", 5)); err != nil || strings.Contains(string(b), "bridges") {
		t.Fatalf("other kinds gained a field: %s, %v", b, err)
	}
}
