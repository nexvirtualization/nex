// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestBondRouteUsesMultipath(t *testing.T) {
	routes := []map[string]any{{"dst": "default", "multipath": []any{map[string]any{"dev": "nex1"}}}}
	if !bondRouteUses(routes, "nex1") || bondRouteUses(routes, "nex0") {
		t.Fatal("multipath route was not matched to the exact member")
	}
}

func TestBondConfigUsesMember(t *testing.T) {
	for _, tc := range []struct {
		config string
		uses   bool
	}{
		{"# enp1 (aa:bb) -> nex0\niface nex0 inet manual\n", false},
		{"iface nex0 inet manual\n    pre-up ip link set nex0 up\n", true},
		{"auto nex0\niface nex0 inet manual\n", true},
		{"iface nex0 inet dhcp\n", true},
		{"iface br0 inet dhcp\n    bridge_ports nex0\n", true},
	} {
		if got := bondConfigUsesMember([]byte(tc.config), "nex0"); got != tc.uses {
			t.Errorf("config %q: got %v, want %v", tc.config, got, tc.uses)
		}
	}
}

func TestBondEnvironmentRequiresRootInclude(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "interfaces.d"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "interfaces"), []byte("auto lo\niface lo inet loopback\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "interfaces.d", "unreachable"), []byte("source /etc/network/interfaces.d/*\n"), 0644); err != nil {
		t.Fatal(err)
	}
	_, _, err := inspectBondEnvironment(context.Background(), root)
	if err == nil || !strings.Contains(err.Error(), "does not source") {
		t.Fatalf("unreachable include accepted: %v", err)
	}
}

func TestLocalBondExecutionRequiresAuthorityAdmission(t *testing.T) {
	e := &ManagedEngine{stateDir: t.TempDir()}
	result, err := e.ExecuteLocalBond(context.Background(), protocol.Command{OperationID: "op-1", Kind: "bond-local-create", Bond: &protocol.BondRequest{Action: "create"}}, nil)
	if err != nil || result.Status != "failed" {
		t.Fatalf("unguarded execution was accepted: %+v %v", result, err)
	}
}

func TestBondBootConfigChecksIdentityBeforeCreatingLACP(t *testing.T) {
	binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "802.3ad", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	config := bondConfig(bond, binding)
	identity, creation := strings.Index(config, "ethtool -P nex1"), strings.Index(config, "ip link add name bond0")
	if identity < 0 || creation < identity || !strings.Contains(config, "type bond mode 802.3ad lacp_active 1 min_links 1") {
		t.Fatalf("unexpected configuration:\n%s", config)
	}
}

func TestBondCreateRecordsPredecessorBeforeNativeEffects(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires a shell command seam")
	}
	root := t.TempDir()
	sys := filepath.Join(root, "sys")
	if err := os.MkdirAll(sys, 0755); err != nil {
		t.Fatal(err)
	}
	restoreSys := NetworkSysfsRootsForTests(sys+string(os.PathSeparator), t.TempDir())
	defer restoreSys()
	restoreEtc := ManagementEtcRootForTests(root)
	defer restoreEtc()
	hook := filepath.Join(root, "etc/network/if-pre-up.d/ifenslave")
	if err := os.MkdirAll(filepath.Dir(hook), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hook, nil, 0644); err != nil {
		t.Fatal(err)
	}
	fakeCommand(t, "ip", `if [ "$2" = add ]; then mkdir -p "$BOND_TEST_SYS/bond0"; exit 0; fi
exit 1`)
	fakeCommand(t, "modprobe", `exit 1`)
	t.Setenv("BOND_TEST_SYS", sys)
	setForTest(t, &inspectBondMembers, func(_ context.Context, _ protocol.Bond, b protocol.BondBinding, _ string) ([]bondMemberBefore, error) {
		return []bondMemberBefore{{Name: b.Members[0].Name, PermanentMAC: b.Members[0].PermanentMAC, MAC: b.Members[0].PermanentMAC, MTU: 1500}}, nil
	})
	binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	request := &protocol.BondRequest{OperationID: "op-1", HostID: "host-1", Action: "create", Bond: bond}
	state := filepath.Join(root, JournalDir)
	if err := os.MkdirAll(state, 0700); err != nil {
		t.Fatal(err)
	}
	e := &ManagedEngine{stateDir: state, networkDir: filepath.Join(root, "etc/network")}
	j := managedJournal{Command: protocol.Command{OperationID: "op-1", Bond: request}, Result: protocol.Result{Status: "pending"}}
	storage := []managedJournal{
		{Command: protocol.Command{Kind: "vm-power"}, Result: protocol.Result{Status: "pending"}},
		{Command: protocol.Command{Kind: "network-register", Network: &protocol.NetworkRegistration{ID: "old-network", Uplink: "nex0"}}, Result: protocol.Result{Status: "succeeded"}},
		{Command: protocol.Command{ResourceLifecycle: &protocol.ResourceLifecycleRequest{Resource: "network", ResourceID: "old-network", Action: "remove", ExpectedGeneration: 1}}, Result: protocol.Result{Status: "succeeded"}},
		{Command: protocol.Command{Storage: &protocol.StorageRegistration{Kind: "local", Path: "/var/lib/libvirt/images"}}, Result: protocol.Result{Status: "succeeded"}},
		{Command: protocol.Command{Storage: &protocol.StorageRegistration{Kind: "nfs"}}, Result: protocol.Result{Status: "succeeded"}},
	}
	if err := e.createUnusedBond(context.Background(), &j, storage); !errors.Is(err, ErrBondUncertain) {
		t.Fatalf("want uncertain alias failure, got %v", err)
	}
	data, err := os.ReadFile(filepath.Join(state, "op-1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var saved managedJournal
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.BondRecord == nil || saved.BondRecord.Stage != "creating" || len(saved.BondRecord.Members) != 1 || saved.Stage != "attaching" {
		t.Fatalf("predecessor missing: %+v", saved)
	}
	if !exists(filepath.Join(sys, "bond0")) {
		t.Fatal("the ambiguous unowned device was deleted")
	}
	result, err := e.reconcileUnusedBond(context.Background(), saved)
	if err != nil || result.Status != "needs_attention" || !exists(filepath.Join(sys, "bond0")) {
		t.Fatalf("ambiguous creation must remain fenced: %+v %v", result, err)
	}
}

func TestBondRemovalRequiresOwnershipBeforeEffects(t *testing.T) {
	binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 2, Bindings: []protocol.BondBinding{binding}}
	request := &protocol.BondRequest{OperationID: "remove-1", HostID: "host-1", Action: "remove", ExpectedGeneration: 1, Bond: bond}
	j := managedJournal{Command: protocol.Command{OperationID: request.OperationID, Bond: request}}
	e := &ManagedEngine{stateDir: t.TempDir(), networkDir: t.TempDir()}
	storage := managedJournal{Command: protocol.Command{Storage: &protocol.StorageRegistration{}}, Result: protocol.Result{Status: "succeeded"}}
	if err := e.removeUnusedBond(context.Background(), &j, []managedJournal{storage}); err == nil || j.BondRecord != nil {
		t.Fatalf("storage dependency not refused: %v", err)
	}
}

func TestBondRemovalProvesFailedCreationHadNoEffect(t *testing.T) {
	root := t.TempDir()
	restore := NetworkSysfsRootsForTests(filepath.Join(root, "sys")+string(os.PathSeparator), t.TempDir())
	defer restore()
	network, state := filepath.Join(root, "network"), filepath.Join(root, JournalDir)
	if err := os.MkdirAll(filepath.Join(network, "interfaces.d"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(state, 0700); err != nil {
		t.Fatal(err)
	}
	binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	create := &protocol.BondRequest{OperationID: "create-1", HostID: "host-1", Action: "create", Bond: bond}
	failed := managedJournal{Command: protocol.Command{OperationID: create.OperationID, Kind: "bond-local-create", Bond: create}, Result: protocol.Result{Status: "failed"}, Stage: "validating"}
	bond.Generation = 2
	remove := &protocol.BondRequest{OperationID: "remove-1", HostID: "host-1", Action: "remove", ExpectedGeneration: 1, Bond: bond}
	j := managedJournal{Command: protocol.Command{OperationID: remove.OperationID, Kind: "bond-local-remove", Bond: remove}, Result: protocol.Result{Status: "pending"}}
	e := &ManagedEngine{stateDir: state, networkDir: network}
	if err := e.removeUnusedBond(context.Background(), &j, []managedJournal{failed}); err != nil || j.Result.Bond == nil || !j.Result.Bond.Tombstone {
		t.Fatalf("proven absent bond did not retire: %+v %v", j.Result, err)
	}
	if err := os.MkdirAll(filepath.Join(root, "sys", "bond0"), 0755); err != nil {
		t.Fatal(err)
	}
	j.Result.Bond = nil
	if err := e.removeUnusedBond(context.Background(), &j, []managedJournal{failed}); err == nil {
		t.Fatal("foreign device was treated as absent")
	}
}

func TestBondRemovalRestoresOwnedMembers(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires a shell command seam")
	}
	root := t.TempDir()
	sys := filepath.Join(root, "sys")
	for _, path := range []string{"bond0/bonding", "nex0", "nex1"} {
		if err := os.MkdirAll(filepath.Join(sys, path), 0755); err != nil {
			t.Fatal(err)
		}
	}
	for path, content := range map[string]string{"bond0/ifalias": "nex-bond:bond-1", "bond0/bonding/slaves": "nex0 nex1"} {
		if err := os.WriteFile(filepath.Join(sys, path), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"nex0", "nex1"} {
		if err := os.Symlink(filepath.Join(sys, "bond0"), filepath.Join(sys, name, "master")); err != nil {
			t.Fatal(err)
		}
	}
	restore := NetworkSysfsRootsForTests(sys+string(os.PathSeparator), t.TempDir())
	defer restore()
	network := filepath.Join(root, "etc/network")
	if err := os.MkdirAll(filepath.Join(network, "interfaces.d"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(network, "interfaces"), []byte("source /etc/network/interfaces.d/*\n# installer nex0\niface nex0 inet manual\n# installer nex1\niface nex1 inet manual\n# bond0 (02:00:00:00:00:01)\n# nex-bond-id bond-1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	fakeCommand(t, "ip", `printf '%s\n' "$*" >> "$BOND_TEST_LOG"
if [ "$1" = -j ]; then echo "$BOND_TEST_ROUTES"; exit 0; fi
if [ "$2" = set ] && [ "$5" = nomaster ]; then rm -f "$BOND_TEST_SYS/$4/master"; fi
if [ "$2" = del ]; then rm -f "$BOND_TEST_SYS/bond0/ifalias" "$BOND_TEST_SYS/bond0/bonding/slaves"; rmdir "$BOND_TEST_SYS/bond0/bonding" "$BOND_TEST_SYS/bond0"; fi
exit 0`)
	fakeCommand(t, "ethtool", `case "$2" in nex0) echo 'Permanent address: 52:54:00:00:00:01';; nex1) echo 'Permanent address: 52:54:00:00:00:02';; esac`)
	t.Setenv("BOND_TEST_SYS", sys)
	t.Setenv("BOND_TEST_ROUTES", `[{"dst":"default","dev":"bond0"}]`)
	log := filepath.Join(root, "ip.log")
	t.Setenv("BOND_TEST_LOG", log)
	setForTest(t, &bondInterfaceByName, func(name string) (*net.Interface, error) {
		mac := "52:54:00:00:00:01"
		if name == "nex1" {
			mac = "52:54:00:00:00:02"
		}
		hw, _ := net.ParseMAC(mac)
		return &net.Interface{Name: name, MTU: 1500, HardwareAddr: hw}, nil
	})
	setForTest(t, &bondInterfaceAddrs, func(*net.Interface) ([]net.Addr, error) { return nil, nil })
	binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	other := protocol.BondBinding{HostID: "host-2", Device: "bond1", MAC: "02:00:00:00:00:02", MTU: 1500, Members: []protocol.BondMember{{Name: "eth2", PermanentMAC: "52:54:00:00:00:03"}, {Name: "eth3", PermanentMAC: "52:54:00:00:00:04"}}}
	bond.Bindings = append(bond.Bindings, other)
	config := bondConfig(bond, binding)
	file := filepath.Join(network, "interfaces.d", "nex-bond-bond0")
	if err := os.WriteFile(file, []byte(config), 0644); err != nil {
		t.Fatal(err)
	}
	before := []bondMemberBefore{{Name: "nex0", PermanentMAC: binding.Members[0].PermanentMAC, MAC: binding.Members[0].PermanentMAC, MTU: 1500, Up: true}, {Name: "nex1", PermanentMAC: binding.Members[1].PermanentMAC, MAC: binding.Members[1].PermanentMAC, MTU: 1500}}
	create := &protocol.BondRequest{OperationID: "create-1", HostID: "host-1", Action: "create", Bond: bond}
	previous := managedJournal{Command: protocol.Command{OperationID: create.OperationID, Bond: create}, Result: protocol.Result{Status: "succeeded"}, BondRecord: &managedBondRecord{Local: true, Binding: binding, Members: before, Touched: 2, Stage: "applied", Config: config}}
	addedBond := bond
	addedBond.Generation = 2
	added := &protocol.BondRequest{OperationID: "add-host-1", HostID: "host-1", Action: "update", ExpectedGeneration: 1, Bond: addedBond}
	previous.Command = protocol.Command{OperationID: added.OperationID, Bond: added}
	bond.Generation = 3
	bond.Name = "Renamed uplink"
	bond.Bindings = []protocol.BondBinding{binding}
	remove := &protocol.BondRequest{OperationID: "remove-1", HostID: "host-1", Action: "remove", ExpectedGeneration: 2, Bond: bond}
	j := managedJournal{Command: protocol.Command{OperationID: remove.OperationID, Bond: remove}, Result: protocol.Result{Status: "pending"}}
	state := filepath.Join(root, JournalDir)
	if err := os.MkdirAll(state, 0700); err != nil {
		t.Fatal(err)
	}
	e := &ManagedEngine{stateDir: state, networkDir: network}
	if err := e.removeUnusedBond(context.Background(), &j, []managedJournal{previous}); !errors.Is(err, ErrBondUncertain) || !exists(filepath.Join(sys, "bond0")) {
		t.Fatalf("routed bond was not fenced before native removal: %v", err)
	}
	t.Setenv("BOND_TEST_ROUTES", `[{"dst":"fe80::/64","dev":"bond0","protocol":"kernel"},{"type":"local","dst":"fe80::1","table":"local","dev":"bond0","protocol":"kernel"},{"type":"multicast","dst":"ff00::/8","table":"local","dev":"bond0","protocol":"kernel"}]`)
	j = managedJournal{Command: protocol.Command{OperationID: remove.OperationID, Bond: remove}, Result: protocol.Result{Status: "pending"}}
	private := managedJournal{Command: protocol.Command{Kind: "network-register", Network: &protocol.NetworkRegistration{ID: "private-1", Private: &protocol.PrivateNetwork{Bindings: []protocol.PrivateBinding{{HostID: "host-1", Interface: "other0", BondID: "other-bond"}}}}}, Result: protocol.Result{Status: "succeeded"}}
	for _, transport := range []protocol.PrivateBinding{{HostID: "host-2", Interface: "other0", BondID: bond.ID}, {HostID: "host-1", Interface: binding.Device}} {
		private.Command.Network.Private.Bindings = []protocol.PrivateBinding{transport}
		if err := e.removeUnusedBond(context.Background(), &j, []managedJournal{previous, private}); err == nil || j.BondRecord != nil {
			t.Fatalf("private transport dependency was not blocked: %+v %v", transport, err)
		}
	}
	private.Command.Network.Private.Bindings = []protocol.PrivateBinding{{HostID: "host-1", Interface: "other0", BondID: "other-bond"}}
	if err := e.removeUnusedBond(context.Background(), &j, []managedJournal{previous, private}); err != nil {
		t.Fatal(err)
	}
	if exists(filepath.Join(sys, "bond0")) || exists(file) || master("nex0") != "" || master("nex1") != "" || j.Result.Bond == nil || !j.Result.Bond.Tombstone {
		t.Fatal("owned bond was not removed cleanly")
	}
	commands, err := os.ReadFile(log)
	if err != nil || !strings.Contains(string(commands), "link set dev nex0 address 52:54:00:00:00:01 mtu 1500") || !strings.Contains(string(commands), "link set dev nex0 up") || !strings.Contains(string(commands), "link set dev nex1 address 52:54:00:00:00:02 mtu 1500") {
		t.Fatalf("predecessor restoration commands missing: %s %v", commands, err)
	}
}

func TestBondRemovalRecoversDurableCompletedRollback(t *testing.T) {
	root := t.TempDir()
	restore := NetworkSysfsRootsForTests(filepath.Join(root, "sys")+string(os.PathSeparator), t.TempDir())
	defer restore()
	state := filepath.Join(root, JournalDir)
	if err := os.MkdirAll(state, 0700); err != nil {
		t.Fatal(err)
	}
	binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 2, Bindings: []protocol.BondBinding{binding}}
	request := &protocol.BondRequest{OperationID: "remove-1", HostID: "host-1", Action: "remove", ExpectedGeneration: 1, Bond: bond}
	before := []bondMemberBefore{{Name: "nex0", PermanentMAC: binding.Members[0].PermanentMAC, MAC: binding.Members[0].PermanentMAC, MTU: 1500}, {Name: "nex1", PermanentMAC: binding.Members[1].PermanentMAC, MAC: binding.Members[1].PermanentMAC, MTU: 1500}}
	j := managedJournal{Command: protocol.Command{OperationID: "remove-1", Bond: request}, BondRecord: &managedBondRecord{Local: true, Binding: binding, Members: before, Touched: 2, Stage: "rolled-back", Config: bondConfig(bond, binding)}, Result: protocol.Result{Status: "pending"}}
	e := &ManagedEngine{stateDir: state, networkDir: filepath.Join(root, "etc/network")}
	result, err := e.reconcileUnusedBond(context.Background(), j)
	if err != nil || result.Status != "succeeded" || result.Bond == nil || !result.Bond.Tombstone {
		t.Fatalf("completed removal not recovered: %+v %v", result, err)
	}
}

func TestBondRemovalJournalIsValidAfterUpdatedPredecessor(t *testing.T) {
	root := t.TempDir()
	restore := NetworkSysfsRootsForTests(filepath.Join(root, "sys")+string(os.PathSeparator), t.TempDir())
	defer restore()
	state := filepath.Join(root, JournalDir)
	network := filepath.Join(root, "etc/network")
	for _, dir := range []string{state, filepath.Join(network, "interfaces.d")} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(network, "interfaces"), []byte("source /etc/network/interfaces.d/*\n"), 0644); err != nil {
		t.Fatal(err)
	}
	binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 2, Bindings: []protocol.BondBinding{binding}}
	update := &protocol.BondRequest{OperationID: "update-1", HostID: "host-1", Action: "update", ExpectedGeneration: 1, Bond: bond}
	// A management-finalized or physically updated predecessor carries a Mutation and no Touched count.
	members := []bondMemberBefore{{Name: "nex0", PermanentMAC: binding.Members[0].PermanentMAC, MAC: binding.Members[0].PermanentMAC, MTU: 1500}, {Name: "nex1", PermanentMAC: binding.Members[1].PermanentMAC, MAC: binding.Members[1].PermanentMAC, MTU: 1500}}
	previous := managedJournal{Command: protocol.Command{OperationID: update.OperationID, Kind: "bond-local-update", Bond: update}, Result: protocol.Result{Status: "succeeded"}, BondRecord: &managedBondRecord{Local: true, Binding: binding, Members: members, Stage: "applied", Config: bondConfig(bond, binding), Mutation: &managementBondMutation{}}}
	bond.Generation = 3
	remove := &protocol.BondRequest{OperationID: "remove-1", HostID: "host-1", Action: "remove", ExpectedGeneration: 2, Bond: bond}
	j := managedJournal{Command: protocol.Command{OperationID: remove.OperationID, Kind: "bond-local-remove", Bond: remove}, Result: protocol.Result{Status: "pending"}}
	e := &ManagedEngine{stateDir: state, networkDir: network}
	_ = e.removeUnusedBond(context.Background(), &j, []managedJournal{previous})
	if j.BondRecord == nil || j.BondRecord.Mutation != nil || j.BondRecord.Touched != len(members) {
		t.Fatalf("removal record is not a fresh full-membership record: %+v", j.BondRecord)
	}
	if err := validateManagedBondJournal(j); err != nil {
		t.Fatalf("removal journal would be unreadable: %v", err)
	}
}

func TestBondRemovalReconcilesInterruptedRemovingStage(t *testing.T) {
	root := t.TempDir()
	restore := NetworkSysfsRootsForTests(filepath.Join(root, "sys")+string(os.PathSeparator), t.TempDir())
	defer restore()
	state := filepath.Join(root, JournalDir)
	network := filepath.Join(root, "etc/network")
	for _, dir := range []string{state, filepath.Join(network, "interfaces.d")} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(network, "interfaces"), []byte("source /etc/network/interfaces.d/*\n"), 0644); err != nil {
		t.Fatal(err)
	}
	binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 2, Bindings: []protocol.BondBinding{binding}}
	request := &protocol.BondRequest{OperationID: "remove-1", HostID: "host-1", Action: "remove", ExpectedGeneration: 1, Bond: bond}
	// The device was already deleted (crash before the journal advanced) and the owned file remains.
	j := managedJournal{Command: protocol.Command{OperationID: "remove-1", Kind: "bond-local-remove", Bond: request}, BondRecord: &managedBondRecord{Local: true, Binding: binding, Touched: 2, Stage: "removing", Config: bondConfig(bond, binding)}, Stage: "removing", Result: protocol.Result{Status: "needs_attention"}}
	j.BondRecord.Members = []bondMemberBefore{{Name: "nex0", PermanentMAC: binding.Members[0].PermanentMAC, MAC: binding.Members[0].PermanentMAC, MTU: 1500}, {Name: "nex1", PermanentMAC: binding.Members[1].PermanentMAC, MAC: binding.Members[1].PermanentMAC, MTU: 1500}}
	e := &ManagedEngine{stateDir: state, networkDir: network}
	file := filepath.Join(network, "interfaces.d", "nex-bond-bond0")
	if err := os.WriteFile(file, []byte(j.BondRecord.Config), 0644); err != nil {
		t.Fatal(err)
	}
	result, err := e.reconcileUnusedBond(context.Background(), j)
	if err != nil || result.Status != "succeeded" || result.Bond == nil || !result.Bond.Tombstone || exists(file) {
		t.Fatalf("interrupted removal was not completed: %+v %v", result, err)
	}
	if err := os.WriteFile(file, []byte("foreign"), 0644); err != nil {
		t.Fatal(err)
	}
	if result, _ := e.reconcileUnusedBond(context.Background(), j); result.Status != "needs_attention" {
		t.Fatalf("foreign configuration was removed: %+v", result)
	}
}

func TestBondProjectionRetainsTombstoneAndRejectsReuse(t *testing.T) {
	binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	receipt := func(action string, generation, expected uint64) managedJournal {
		b := bond
		b.Generation = generation
		id := fmt.Sprintf("op-%d", generation)
		return managedJournal{Command: protocol.Command{OperationID: id, Bond: &protocol.BondRequest{OperationID: id, HostID: "host-1", Action: action, ExpectedGeneration: expected, Bond: b}}, Result: protocol.Result{Status: "succeeded", Bond: &protocol.BondRegistration{Bond: b, OperationID: id, Status: "succeeded", Tombstone: action == "remove"}}}
	}
	created, removed := receipt("create", 1, 0), receipt("remove", 2, 1)
	got, err := appliedBondProjection([]managedJournal{removed, created})
	if err != nil || len(got) != 1 || !got[0].Tombstone || got[0].Bond.Generation != 2 {
		t.Fatalf("tombstone lost: %+v %v", got, err)
	}
	if _, err := appliedBondProjection([]managedJournal{created, removed, receipt("update", 3, 2)}); err == nil {
		t.Fatal("removed identity reused")
	}
	if _, err := appliedBondProjection([]managedJournal{created, removed, created}); err == nil {
		t.Fatal("duplicate generation accepted")
	}
	other := receipt("create", 1, 0)
	other.Command.Bond.Bond.ClusterID = "cluster-2"
	other.Result.Bond.Bond.ClusterID = "cluster-2"
	all, err := appliedBondProjection([]managedJournal{created, removed, other})
	if err != nil || len(all) != 2 || !all[0].Tombstone || all[1].Tombstone || all[1].Bond.ClusterID != "cluster-2" {
		t.Fatalf("cross-cluster bond histories collided: %+v %v", all, err)
	}
	current, err := appliedBondProjectionForCluster([]managedJournal{created, removed, other}, "cluster-2")
	if err != nil || len(current) != 1 || current[0].Bond.ClusterID != "cluster-2" || current[0].Tombstone {
		t.Fatalf("current cluster projection: %+v %v", current, err)
	}
}

func TestLocalBondOutcomeReportsInterruptedAndFailedAttempts(t *testing.T) {
	binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	request := &protocol.BondRequest{OperationID: "local-1", HostID: "host-1", Action: "create", Bond: bond}
	j := managedJournal{Command: protocol.Command{OperationID: request.OperationID, Kind: "bond-local-create", Bond: request}, Result: protocol.Result{Status: "pending"}}
	got, err := localBondProjection([]managedJournal{j}, nil)
	if err != nil || len(got) != 1 || got[0].Status != "needs_attention" || got[0].OperationID != request.OperationID {
		t.Fatalf("interrupted result: %+v %v", got, err)
	}
	got, err = localBondProjection([]managedJournal{j}, map[string]bool{request.OperationID: true})
	if err != nil || got[0].Status != "pending" {
		t.Fatalf("running result: %+v %v", got, err)
	}
	j.Result.Status, j.Result.Error = "failed", "member in use"
	j.Stage = "validating"
	got, err = localBondProjection([]managedJournal{j}, nil)
	if err != nil || got[0].Status != "failed" || got[0].Error != "member in use" {
		t.Fatalf("failed result: %+v %v", got, err)
	}
}

func TestBondDesiredJournalDoesNotRequireMasterBinding(t *testing.T) {
	binding := protocol.BondBinding{HostID: "member-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	request := &protocol.BondRequest{OperationID: "desired-1", HostID: "master-1", Action: "create", Bond: bond}
	j := managedJournal{Command: protocol.Command{OperationID: request.OperationID, Bond: request}, Result: protocol.Result{Status: "pending"}}
	e := &ManagedEngine{stateDir: t.TempDir()}
	if err := e.recordBondDesired(&j, nil); err != nil {
		t.Fatal(err)
	}
	result, err := e.reconcileBondDesired(j)
	if err != nil || result.Status != "succeeded" || result.Bond == nil {
		t.Fatalf("master desired state did not recover: %+v %v", result, err)
	}
	j.Result = result
	local := j
	local.BondRecord = &managedBondRecord{Local: true}
	if got, err := appliedBondProjection([]managedJournal{j, local}); err != nil || len(got) != 1 {
		t.Fatalf("local receipt duplicated authority: %+v %v", got, err)
	}
	if err := e.recordBondDesired(&managedJournal{Command: j.Command}, []managedJournal{j}); err == nil {
		t.Fatal("desired identity was reused")
	}
	second := bond
	second.ID = "bond-2"
	secondRequest := &protocol.BondRequest{OperationID: "desired-2", HostID: "master-1", Action: "create", Bond: second}
	if err := e.recordBondDesired(&managedJournal{Command: protocol.Command{OperationID: secondRequest.OperationID, Bond: secondRequest}}, []managedJournal{j}); err == nil {
		t.Fatal("same members assigned to another bond")
	}
}

func TestMasterBondExecutionJournalsAndReplaysDesired(t *testing.T) {
	binding := protocol.BondBinding{HostID: "member-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	request := &protocol.BondRequest{OperationID: "desired-1", HostID: "master-1", Action: "create", Bond: bond}
	command := protocol.Command{OperationID: request.OperationID, Kind: "bond-create", Bond: request}
	e := NewManaged(filepath.Join(t.TempDir(), JournalDir))
	refused, err := e.Execute(context.Background(), command, nil)
	if err != nil || refused.Status != "failed" {
		t.Fatalf("unadmitted command accepted: %+v %v", refused, err)
	}
	admit := func() (func(), error) { return func() {}, nil }
	for i := 0; i < 2; i++ {
		result, err := e.ExecuteMasterBondCreate(context.Background(), command, admit)
		if err != nil || result.Status != "succeeded" || result.Bond == nil || result.Bond.Bond.ID != bond.ID {
			t.Fatalf("desired command: %+v %v", result, err)
		}
	}
	got, err := e.AppliedBonds()
	if err != nil || len(got) != 1 || got[0].Bond.ID != bond.ID {
		t.Fatalf("desired projection: %+v %v", got, err)
	}
}

func TestBondCreateRecoversVerifiedAppliedState(t *testing.T) {
	testBondCreateRecovery(t, "create", 1)
}

func TestBondUpdateAddsUnusedHostAndRecovers(t *testing.T) {
	testBondCreateRecovery(t, "update", 2)
}

func TestBondUpdateReaddsRetiredHostAndRecovers(t *testing.T) {
	testBondCreateRecovery(t, "readd", 3)
}

func TestBondUpdateReaddsRetiredRehomedHostAndRecovers(t *testing.T) {
	testBondCreateRecovery(t, "readd-rehome", 22)
}

func testBondCreateRecovery(t *testing.T, action string, generation uint64) {
	if runtime.GOOS != "linux" {
		t.Skip("requires a shell command seam")
	}
	root := t.TempDir()
	sys := filepath.Join(root, "sys")
	if err := os.MkdirAll(sys, 0755); err != nil {
		t.Fatal(err)
	}
	restoreSys := NetworkSysfsRootsForTests(sys+string(os.PathSeparator), t.TempDir())
	defer restoreSys()
	restoreEtc := ManagementEtcRootForTests(root)
	defer restoreEtc()
	hook := filepath.Join(root, "etc/network/if-pre-up.d/ifenslave")
	if err := os.MkdirAll(filepath.Dir(hook), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hook, nil, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "etc/network/interfaces.d"), 0755); err != nil {
		t.Fatal(err)
	}
	fakeCommand(t, "ip", `if [ "$2" = add ]; then mkdir -p "$BOND_TEST_SYS/bond0"; fi
if [ "$5" = alias ]; then printf '%s' "$6" > "$BOND_TEST_SYS/bond0/ifalias"; fi
exit 0`)
	fakeCommand(t, "modprobe", `exit 0`)
	t.Setenv("BOND_TEST_SYS", sys)
	setForTest(t, &inspectBondMembers, func(_ context.Context, _ protocol.Bond, b protocol.BondBinding, _ string) ([]bondMemberBefore, error) {
		return []bondMemberBefore{{Name: b.Members[0].Name, PermanentMAC: b.Members[0].PermanentMAC, MAC: b.Members[0].PermanentMAC, MTU: 1500}, {Name: b.Members[1].Name, PermanentMAC: b.Members[1].PermanentMAC, MAC: b.Members[1].PermanentMAC, MTU: 1500}}, nil
	})
	setForTest(t, &observeBond, func(_ context.Context, b protocol.Bond, binding protocol.BondBinding) (protocol.BondStatus, error) {
		return protocol.BondStatus{BondID: b.ID, HostID: binding.HostID, Device: binding.Device, Generation: b.Generation, Health: "degraded", Usable: true}, nil
	})
	binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: generation, Bindings: []protocol.BondBinding{binding}}
	request := &protocol.BondRequest{OperationID: "create-1", HostID: "host-1", Action: action, ExpectedGeneration: generation - 1, Bond: bond}
	state := filepath.Join(root, JournalDir)
	if err := os.MkdirAll(state, 0700); err != nil {
		t.Fatal(err)
	}
	e := &ManagedEngine{stateDir: state, networkDir: filepath.Join(root, "etc/network")}
	var history []managedJournal
	if action == "readd" || action == "readd-rehome" {
		rehomed := action == "readd-rehome"
		action, request.Action = "update", "update"
		created := *request
		created.OperationID, created.Action, created.ExpectedGeneration, created.Bond.Generation = "old-create", "create", 0, 1
		removed := *request
		removed.OperationID, removed.Action, removed.ExpectedGeneration, removed.Bond.Generation = "old-remove", "remove", 1, 2
		if rehomed {
			created.Bond.ClusterID, created.Bond.Generation = "source-cluster", 20
			removed.ExpectedGeneration, removed.Bond.Generation = 20, 21
			target := created.Bond
			target.ClusterID = bond.ClusterID
			if err := e.saveRetainedBondRehome(retainedBondRehome{OldCluster: created.Bond.ClusterID, NewCluster: target.ClusterID, HostID: binding.HostID, Pairs: []retainedBondPair{{Old: created.Bond, New: target}}}); err != nil {
				t.Fatal(err)
			}
			previous := managedJournal{Command: protocol.Command{OperationID: created.OperationID, Kind: "bond-local-create", Bond: &created}, Result: protocol.Result{Status: "succeeded"}, BondRecord: &managedBondRecord{Local: true, Stage: "applied", Binding: binding}}
			if !e.localBondOwned([]managedJournal{previous}, bond, binding.HostID) {
				t.Fatal("retained source ownership was lost before retirement")
			}
		}
		history = []managedJournal{
			{Command: protocol.Command{OperationID: created.OperationID, Kind: "bond-local-create", Bond: &created}, Result: protocol.Result{Status: "succeeded"}, BondRecord: &managedBondRecord{Local: true, Stage: "applied", Binding: binding}},
			{Command: protocol.Command{OperationID: removed.OperationID, Kind: "bond-local-remove", Bond: &removed}, Result: protocol.Result{Status: "succeeded"}, BondRecord: &managedBondRecord{Local: true, Stage: "removed", Binding: binding}},
		}
	}
	j := managedJournal{Command: protocol.Command{OperationID: request.OperationID, Kind: "bond-local-" + action, Bond: request}, Result: protocol.Result{Status: "pending"}}
	if err := e.apply(context.WithValue(context.Background(), localBondExecutionKey{}, true), &j, history, nil); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(state, "create-1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var saved managedJournal
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	result, err := e.reconcileUnusedBond(context.Background(), saved)
	if err != nil || result.Status != "succeeded" || result.Bond == nil || result.Bond.MemberAccess[0].AppliedRevision != generation {
		t.Fatalf("applied creation not recovered: %+v %v", result, err)
	}
}

func TestBondMemberInspectionRejectsUnknownConfigIncludes(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "interfaces"), []byte("source /opt/site-network/*\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "interfaces.d"), 0755); err != nil {
		t.Fatal(err)
	}
	sys := t.TempDir()
	restore := NetworkSysfsRootsForTests(sys, t.TempDir())
	defer restore()
	binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	if _, err := inspectUnusedBondMembers(context.Background(), bond, binding, root); err == nil {
		t.Fatal("unknown include accepted")
	}
}

func TestBondMemberInspectionRejectsExistingBondMAC(t *testing.T) {
	sys := t.TempDir()
	if err := os.WriteFile(filepath.Join(sys, "bonding_masters"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(sys, "other0")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sys, "other0", "address"), []byte("02:00:00:00:00:01\n"), 0644); err != nil {
		t.Fatal(err)
	}
	restore := NetworkSysfsRootsForTests(sys+string(os.PathSeparator), t.TempDir())
	defer restore()
	binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	if _, err := inspectUnusedBondMembers(context.Background(), bond, binding, t.TempDir()); err == nil || !strings.Contains(err.Error(), "already in use") {
		t.Fatalf("duplicate MAC not refused: %v", err)
	}
}

func TestBondMemberChoicesRepeatNativeAdmissionChecks(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires a shell command seam")
	}
	root := t.TempDir()
	sys := filepath.Join(root, "sys")
	if err := os.MkdirAll(filepath.Join(sys, "nex0", "device"), 0755); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"type": "1", "mtu": "1500", "address": "52:54:00:00:00:01"} {
		if err := os.WriteFile(filepath.Join(sys, "nex0", name), []byte(value), 0644); err != nil {
			t.Fatal(err)
		}
	}
	restoreSys := NetworkSysfsRootsForTests(sys+string(os.PathSeparator), t.TempDir())
	defer restoreSys()
	restoreEtc := ManagementEtcRootForTests(root)
	defer restoreEtc()
	network := filepath.Join(root, "etc/network")
	if err := os.MkdirAll(filepath.Join(network, "interfaces.d"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(network, "if-pre-up.d"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(network, "if-pre-up.d", "ifenslave"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(network, "interfaces"), []byte("source /etc/network/interfaces.d/*\n"), 0644); err != nil {
		t.Fatal(err)
	}
	fakeCommand(t, "ip", `printf '%s\n' "$BOND_TEST_ROUTES"`)
	fakeCommand(t, "ethtool", `echo 'Permanent address: 52:54:00:00:00:01'`)
	fakeCommand(t, "modprobe", `exit 1`)
	t.Setenv("BOND_TEST_ROUTES", "[]")
	setForTest(t, &bondInterfaceByName, func(name string) (*net.Interface, error) {
		mac, _ := net.ParseMAC("52:54:00:00:00:01")
		return &net.Interface{Name: name, MTU: 1500, HardwareAddr: mac}, nil
	})
	setForTest(t, &bondInterfaceAddrs, func(*net.Interface) ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)}}, nil
	})
	state := filepath.Join(root, JournalDir)
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	e := &ManagedEngine{stateDir: state, networkDir: network}
	choices, err := e.BondMemberChoices(context.Background(), "host-1")
	if err != nil || len(choices) != 1 || !choices[0].Eligible || choices[0].PermanentMAC != "52:54:00:00:00:01" {
		t.Fatalf("eligible choice: %+v %v", choices, err)
	}
	t.Setenv("BOND_TEST_ROUTES", `[{"dst":"default","dev":"nex0"}]`)
	choices, err = e.BondMemberChoices(context.Background(), "host-1")
	if err != nil || len(choices) != 1 || choices[0].Eligible || !strings.Contains(choices[0].Reason, "route") {
		t.Fatalf("routed member not refused: %+v %v", choices, err)
	}
	t.Setenv("BOND_TEST_ROUTES", "[]")
	if err := os.MkdirAll(filepath.Join(sys, "br0", "bridge"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(sys, "br0"), filepath.Join(sys, "nex0", "master")); err != nil {
		t.Fatal(err)
	}
	management := managementHeader + "\nsource /etc/network/interfaces.d/*\n\nauto lo\niface lo inet loopback\n\n# enp1s0 (52:54:00:12:34:56) -> nex0\niface nex0 inet manual\nauto br0\niface br0 inet dhcp\n    bridge_ports nex0\n    bridge_stp off\n    bridge_fd 0\n    bridge_hw 52:54:00:12:34:56\n"
	if err := os.WriteFile(filepath.Join(network, "interfaces"), []byte(management), 0644); err != nil {
		t.Fatal(err)
	}
	choices, err = e.BondMemberChoices(context.Background(), "host-1")
	if err != nil || len(choices) != 1 || !choices[0].Eligible || !choices[0].RequiresStage {
		t.Fatalf("management uplink was not offered as staged: %+v %v", choices, err)
	}
	binding := protocol.BondBinding{HostID: "host-1", Device: "nb12345678", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	desired := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	if required, err := e.ManagementBondRequired(context.Background(), desired, binding.HostID); err != nil || !required {
		t.Fatalf("live management uplink was not detected: %v %v", required, err)
	}
	if err := os.Remove(filepath.Join(sys, "nex0", "master")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ManagementBondRequired(context.Background(), desired, binding.HostID); err == nil {
		t.Fatal("unverified management topology accepted")
	}
}

func TestObserveManagedBondRefusesOwnershipDriftAndUnresolvedWork(t *testing.T) {
	root := t.TempDir()
	sys := filepath.Join(root, "sys")
	if err := os.MkdirAll(filepath.Join(sys, "bond0"), 0755); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(sys, "bond0", "ifalias")
	if err := os.WriteFile(alias, []byte("nex-bond:bond-1"), 0644); err != nil {
		t.Fatal(err)
	}
	restore := NetworkSysfsRootsForTests(sys+string(os.PathSeparator), t.TempDir())
	defer restore()
	binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	request := &protocol.BondRequest{OperationID: "local-1", HostID: "host-1", Action: "create", Bond: bond}
	config := bondConfig(bond, binding)
	network := filepath.Join(root, "network")
	if err := os.MkdirAll(filepath.Join(network, "interfaces.d"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(network, "interfaces.d", "nex-bond-bond0"), []byte(config), 0644); err != nil {
		t.Fatal(err)
	}
	before := []bondMemberBefore{{Name: "nex0", PermanentMAC: binding.Members[0].PermanentMAC, MAC: binding.Members[0].PermanentMAC, MTU: 1500}, {Name: "nex1", PermanentMAC: binding.Members[1].PermanentMAC, MAC: binding.Members[1].PermanentMAC, MTU: 1500}}
	j := managedJournal{Command: protocol.Command{OperationID: request.OperationID, Kind: "bond-local-create", Bond: request}, Result: protocol.Result{OperationID: request.OperationID, Status: "succeeded"}, BondRecord: &managedBondRecord{Local: true, Binding: binding, Members: before, Touched: 2, Stage: "applied", Config: config}}
	old := observeBond
	observeBond = func(_ context.Context, b protocol.Bond, binding protocol.BondBinding) (protocol.BondStatus, error) {
		return protocol.BondStatus{BondID: b.ID, HostID: binding.HostID, Device: binding.Device, Generation: b.Generation, Health: "degraded", Usable: true}, nil
	}
	defer func() { observeBond = old }()
	state := filepath.Join(root, JournalDir)
	if err := os.MkdirAll(state, 0700); err != nil {
		t.Fatal(err)
	}
	e := &ManagedEngine{stateDir: state, networkDir: network}
	status, err := e.observeManagedBondLocked(context.Background(), []managedJournal{j}, bond.ID, binding.HostID)
	if err != nil || !status.Usable || status.Health != "degraded" {
		t.Fatalf("healthy ownership rejected: %+v %v", status, err)
	}
	foreignBond := bond
	foreignBond.ClusterID, foreignBond.Generation = "old-cluster", 2
	foreignRequest := &protocol.BondRequest{OperationID: "old-remove", HostID: binding.HostID, Action: "remove", ExpectedGeneration: 1, Bond: foreignBond}
	foreign := managedJournal{Command: protocol.Command{OperationID: foreignRequest.OperationID, Kind: "bond-local-remove", Bond: foreignRequest}, Result: protocol.Result{OperationID: foreignRequest.OperationID, Status: "succeeded"}}
	if status, err := e.observeManagedBondDesiredLocked(context.Background(), []managedJournal{j, foreign}, bond, binding.HostID); err != nil || !status.Usable {
		t.Fatalf("foreign-cluster retirement masked current ownership: %+v %v", status, err)
	}
	if err := e.save(j); err != nil {
		t.Fatal(err)
	}
	desired := bond
	desired.Generation = 2
	desired.Name = "Renamed uplink"
	if status, err := e.ObserveManagedBondDesired(context.Background(), desired, binding.HostID); err != nil || !status.Usable || status.AppliedRevision != 1 {
		t.Fatalf("metadata revision rejected: %+v %v", status, err)
	}
	if _, err := e.ObserveManagedBondCurrent(context.Background(), desired, binding.HostID); err == nil {
		t.Fatal("unacknowledged generation appeared current")
	}
	update := &protocol.BondRequest{OperationID: "metadata-1", HostID: binding.HostID, Action: "update", ExpectedGeneration: 1, Bond: desired}
	metadata, err := e.ExecuteLocalBond(context.Background(), protocol.Command{OperationID: update.OperationID, Kind: "bond-local-update", Bond: update}, func() (func(), error) { return func() {}, nil })
	if err != nil || metadata.Status != "succeeded" || metadata.Bond == nil || len(metadata.Bond.MemberAccess) != 1 || metadata.Bond.MemberAccess[0].AppliedRevision != 2 {
		t.Fatalf("metadata-only receipt: %+v %v", metadata, err)
	}
	if outcomes, err := e.LocalBondOutcomes(); err != nil || len(outcomes) != 2 {
		t.Fatalf("metadata receipt was not durable: %+v %v", outcomes, err)
	}
	if status, err := e.ObserveManagedBondCurrent(context.Background(), desired, binding.HostID); err != nil || !status.Usable || status.AppliedRevision != 2 {
		t.Fatalf("acknowledged generation is not current: %+v %v", status, err)
	}
	desired.Bindings = append([]protocol.BondBinding(nil), desired.Bindings...)
	desired.Bindings[0].MTU = 1400
	if _, err := e.ObserveManagedBondDesired(context.Background(), desired, binding.HostID); err == nil {
		t.Fatal("changed local binding accepted as metadata-only")
	}
	if err := os.WriteFile(alias, []byte("external"), 0644); err != nil {
		t.Fatal(err)
	}
	if status, err := e.observeManagedBondLocked(context.Background(), []managedJournal{j}, bond.ID, binding.HostID); err == nil || status.Usable {
		t.Fatal("foreign bond accepted")
	}
	if err := os.WriteFile(alias, []byte("nex-bond:bond-1"), 0644); err != nil {
		t.Fatal(err)
	}
	pending := j
	pending.Result.Status = "needs_attention"
	if status, err := e.observeManagedBondLocked(context.Background(), []managedJournal{j, pending}, bond.ID, binding.HostID); err == nil || status.Usable {
		t.Fatal("unresolved operation accepted")
	}
}
func TestBondRetirementPreservesOtherBindingsAndTombstonesLast(t *testing.T) {
	b1 := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	b2 := b1
	b2.HostID = "host-2"
	b2.Device = "bond1"
	b2.MAC = "02:00:00:00:00:02"
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{b1, b2}}
	request := &protocol.BondRequest{OperationID: "create-1", HostID: "host-1", Action: "create", Bond: bond}
	engine := NewManaged(filepath.Join(t.TempDir(), JournalDir))
	admit := func() (func(), error) { return func() {}, nil }
	result, err := engine.ExecuteMasterBondCreate(context.Background(), protocol.Command{OperationID: request.OperationID, Kind: "bond-create", Bond: request}, admit)
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("create: %+v %v", result, err)
	}
	if err := engine.RetireBondBinding(context.Background(), bond.ClusterID, bond.ID, "host-2", "host-1", "retire-1", 1, admit); err != nil {
		t.Fatal(err)
	}
	records, err := engine.AppliedBonds()
	if err != nil || len(records) != 1 || records[0].Bond.Generation != 2 || len(records[0].Bond.Bindings) != 1 || records[0].Bond.Bindings[0].HostID != "host-1" || records[0].Tombstone {
		t.Fatalf("retirement: %+v %v", records, err)
	}
	if err := engine.RetireBondBinding(context.Background(), bond.ClusterID, bond.ID, "host-1", "host-1", "retire-2", 2, admit); err != nil {
		t.Fatal(err)
	}
	records, err = engine.AppliedBonds()
	if err != nil || len(records) != 1 || !records[0].Tombstone || records[0].Bond.Generation != 3 || len(records[0].Bond.Bindings) != 1 {
		t.Fatalf("tombstone: %+v %v", records, err)
	}
}
func TestBondRetirementRequiresCurrentGenerationAndAdmission(t *testing.T) {
	binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	request := &protocol.BondRequest{OperationID: "create-1", HostID: "host-1", Action: "create", Bond: bond}
	e := NewManaged(filepath.Join(t.TempDir(), JournalDir))
	admit := func() (func(), error) { return func() {}, nil }
	if r, err := e.ExecuteMasterBondCreate(context.Background(), protocol.Command{OperationID: request.OperationID, Kind: "bond-create", Bond: request}, admit); err != nil || r.Status != "succeeded" {
		t.Fatalf("create %+v %v", r, err)
	}
	denied := func() (func(), error) { return nil, errors.New("pending child") }
	if err := e.RetireBondBinding(context.Background(), bond.ClusterID, bond.ID, "host-1", "host-1", "retire-1", 1, denied); err == nil {
		t.Fatal("denied retirement succeeded")
	}
	parent := filepath.Join(filepath.Dir(e.stateDir), "network/bond-network-operations.json")
	os.MkdirAll(filepath.Dir(parent), 0700)
	if err := os.WriteFile(parent, []byte(`[{"operation":{"status":"needs_attention"}}]`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := e.RetireBondBinding(context.Background(), bond.ClusterID, bond.ID, "host-1", "host-1", "retire-parent", 1, admit); !errors.Is(err, ErrHostUplinkRetirementDeferred) {
		t.Fatal("retirement bypassed active compound parent")
	}
	if err := os.Remove(parent); err != nil {
		t.Fatal(err)
	}
	if err := e.RetireBondBinding(context.Background(), bond.ClusterID, bond.ID, "host-1", "host-1", "retire-2", 2, admit); !errors.Is(err, ErrHostUplinkRetirementDeferred) {
		t.Fatal("stale generation succeeded")
	}
	got, err := e.AppliedBonds()
	if err != nil || got[0].Bond.Generation != 1 || got[0].Tombstone {
		t.Fatalf("authority changed: %+v %v", got, err)
	}
}

func TestBondInterruptedCreateRestoresMembersAfterDeviceDisappears(t *testing.T) {
	root := t.TempDir()
	sys, network, state := filepath.Join(root, "sys"), filepath.Join(root, "network"), filepath.Join(root, JournalDir)
	for _, dir := range []string{sys, filepath.Join(network, "interfaces.d"), state} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(network, "interfaces"), []byte("source /etc/network/interfaces.d/*\n"), 0644); err != nil {
		t.Fatal(err)
	}
	restore := NetworkSysfsRootsForTests(sys+string(os.PathSeparator), t.TempDir())
	defer restore()
	binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	before := []bondMemberBefore{}
	for _, m := range binding.Members {
		if err := os.MkdirAll(filepath.Join(sys, m.Name), 0755); err != nil {
			t.Fatal(err)
		}
		before = append(before, bondMemberBefore{Name: m.Name, PermanentMAC: m.PermanentMAC, MAC: m.PermanentMAC, MTU: 1500})
	}
	bin := t.TempDir()
	for name, script := range map[string]string{"ip": "#!/bin/sh\nif [ \"$1\" = -j ]; then echo \"${BOND_TEST_ROUTES:-[]}\"; fi\n", "ethtool": "#!/bin/sh\necho 'Permanent address: 52:54:00:00:00:01'\n"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	oldInterface, oldAddrs := bondInterfaceByName, bondInterfaceAddrs
	defer func() { bondInterfaceByName, bondInterfaceAddrs = oldInterface, oldAddrs }()
	bondInterfaceByName = func(name string) (*net.Interface, error) {
		hw, _ := net.ParseMAC(before[0].MAC)
		return &net.Interface{Name: name, MTU: 1500, HardwareAddr: hw}, nil
	}
	bondInterfaceAddrs = func(*net.Interface) ([]net.Addr, error) { return nil, nil }
	request := &protocol.BondRequest{OperationID: "interrupted-1", HostID: "host-1", Action: "create", Bond: bond}
	makeJournal := func() managedJournal {
		return managedJournal{Command: protocol.Command{OperationID: request.OperationID, Kind: "bond-local-create", Bond: request}, Result: protocol.Result{Status: "needs_attention"}, BondRecord: &managedBondRecord{Local: true, Binding: binding, Members: before, Touched: 1, Stage: "creating", Config: bondConfig(bond, binding)}}
	}
	engine := &ManagedEngine{stateDir: state, networkDir: network}
	t.Setenv("BOND_TEST_ROUTES", `[{"dev":"nex0","dst":"default"}]`)
	result, err := engine.reconcileUnusedBond(context.Background(), makeJournal())
	if err != nil || result.Status != "needs_attention" {
		t.Fatalf("routed member lost fence: %+v %v", result, err)
	}
	t.Setenv("BOND_TEST_ROUTES", "[]")
	result, err = engine.reconcileUnusedBond(context.Background(), makeJournal())
	if err != nil || result.Status != "failed" {
		t.Fatalf("restored interrupted create did not settle: %+v %v", result, err)
	}
	bondInterfaceByName = func(string) (*net.Interface, error) { return nil, errors.New("member missing") }
	result, err = engine.reconcileUnusedBond(context.Background(), makeJournal())
	if err != nil || result.Status != "needs_attention" {
		t.Fatalf("missing identity lost fence: %+v %v", result, err)
	}
}

func TestBondAutomaticIPv6RoutesRemainNarrow(t *testing.T) {
	for _, tc := range []struct {
		route     map[string]any
		automatic bool
	}{
		{map[string]any{"dst": "fe80::/64", "protocol": "kernel"}, true},
		{map[string]any{"dst": "fe80::1", "type": "local", "table": "local", "protocol": "kernel"}, true},
		{map[string]any{"dst": "ff00::/8", "type": "multicast", "table": "local", "protocol": "kernel"}, true},
		{map[string]any{"dst": "2001:db8::1", "type": "local", "table": "local", "protocol": "kernel"}, false},
		{map[string]any{"dst": "fe80::/64", "protocol": "static"}, false},
		{map[string]any{"dst": "fe80::/64", "protocol": "kernel", "gateway": "fe80::1"}, false},
		{map[string]any{"dst": "fe80::/8", "protocol": "kernel"}, false},
		{map[string]any{"dst": "default", "protocol": "kernel"}, false},
		{map[string]any{"dst": "192.0.2.0/24", "protocol": "kernel"}, false},
	} {
		if got := bondAutomaticIPv6Route(tc.route); got != tc.automatic {
			t.Errorf("route %+v: got %v", tc.route, got)
		}
	}
}

func TestBondNetworkVLANRefusesLostAuthorityBeforeJournal(t *testing.T) {
	dir := t.TempDir()
	e := NewManaged(dir)
	network := protocol.NetworkRegistration{ID: "network-1", ClusterID: "cluster-1", HostID: "host-1", Name: "Guests", Kind: "vlan", Uplink: "nb12345678", VLAN: 10, Source: protocol.GuestBridge("nb12345678", 10), OperationID: "child-1"}
	result, err := e.ExecuteBondNetworkVLAN(context.Background(), protocol.Command{OperationID: "child-1", Kind: "network-register", Network: &network}, func() (func(), error) { return nil, errors.New("authority changed") })
	if err != nil || result.Status != "needs_attention" {
		t.Fatalf("stale authority accepted: %+v %v", result, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "child-1.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale authority wrote a child journal: %v", err)
	}
}

func TestObserveBondActiveBackup(t *testing.T) {
	root := t.TempDir()
	restore := NetworkSysfsRootsForTests(root, t.TempDir())
	defer restore()
	write := func(path, value string) {
		t.Helper()
		path = filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(value), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write("bond0/bonding/mode", "active-backup 1")
	write("bond0/bonding/miimon", "100")
	write("bond0/bonding/primary_reselect", "failure 2")
	write("bond0/bonding/slaves", "nex0 nex1")
	write("bond0/bonding/active_slave", "nex0")
	write("bond0/mtu", "1500")
	write("bond0/address", "02:00:00:00:00:01")
	write("bond0/flags", "0x1003")
	write("bond0/carrier", "1")
	write("nex0/flags", "0x1003")
	write("nex1/flags", "0x1003")
	write("nex0/carrier", "1")
	write("nex1/carrier", "0")
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "ethtool"), []byte("#!/bin/sh\ncase \"$2\" in nex0) echo 'Permanent address: 52:54:00:00:00:01';; nex1) echo 'Permanent address: 52:54:00:00:00:02';; esac\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	status, err := ObserveBond(context.Background(), bond, binding)
	if err != nil || !status.Usable || status.Health != "degraded" {
		t.Fatalf("status %+v: %v", status, err)
	}
	write("bond0/flags", "0x1002")
	if err := os.Remove(filepath.Join(root, "bond0/carrier")); err != nil {
		t.Fatal(err)
	}
	status, err = ObserveBond(context.Background(), bond, binding)
	if err != nil || status.Usable || status.Health != "unavailable" {
		t.Fatalf("administratively down %+v: %v", status, err)
	}
	write("bond0/flags", "0x1003")
	write("bond0/carrier", "1")
	write("nex1/flags", "0x1002")
	if err := os.Remove(filepath.Join(root, "nex1/carrier")); err != nil {
		t.Fatal(err)
	}
	status, err = ObserveBond(context.Background(), bond, binding)
	if err != nil || !status.Usable || status.Health != "degraded" {
		t.Fatalf("down member: %+v %v", status, err)
	}
	write("nex1/flags", "0x1003")
	write("nex1/carrier", "0")
	drifted := binding
	drifted.Members = append([]protocol.BondMember(nil), binding.Members...)
	drifted.Members[0].PermanentMAC = "52:54:00:00:00:09"
	driftedBond := bond
	driftedBond.Bindings = []protocol.BondBinding{drifted}
	if _, err := ObserveBond(context.Background(), driftedBond, drifted); err == nil {
		t.Fatal("changed permanent member identity accepted")
	}
	write("nex0/carrier", "0")
	status, err = ObserveBond(context.Background(), bond, binding)
	if err != nil || status.Usable || status.Health != "unavailable" {
		t.Fatalf("status %+v: %v", status, err)
	}
	write("bond0/bonding/mode", "")
	if _, err := ObserveBond(context.Background(), bond, binding); err == nil {
		t.Fatal("empty mode accepted")
	}
	bond.Mode = "802.3ad"
	write("bond0/bonding/mode", "802.3ad 4")
	write("bond0/bonding/lacp_active", "on 1")
	write("bond0/bonding/lacp_rate", "fast 1")
	write("bond0/bonding/xmit_hash_policy", "layer2+3 1")
	write("bond0/bonding/min_links", "1")
	write("bond0/bonding/ad_partner_mac", "02:00:00:00:00:02")
	write("bond0/bonding/ad_aggregator", "7")
	write("nex0/carrier", "1")
	write("nex1/carrier", "1")
	for _, name := range []string{"nex0", "nex1"} {
		write(name+"/bonding_slave/ad_aggregator_id", "7")
		write(name+"/bonding_slave/ad_actor_oper_port_state", "60")
		write(name+"/bonding_slave/ad_partner_oper_port_state", "60")
	}
	status, err = ObserveBond(context.Background(), bond, binding)
	if err != nil || !status.Usable || status.Health != "healthy" {
		t.Fatalf("LACP status %+v: %v", status, err)
	}
	write("nex1/bonding_slave/ad_aggregator_id", "8")
	status, err = ObserveBond(context.Background(), bond, binding)
	if err != nil || !status.Usable || status.Health != "degraded" {
		t.Fatalf("different aggregator %+v: %v", status, err)
	}
	write("nex0/bonding_slave/ad_partner_oper_port_state", "0")
	status, err = ObserveBond(context.Background(), bond, binding)
	if err != nil || status.Usable || status.Health != "unavailable" {
		t.Fatalf("unsynchronized partner %+v: %v", status, err)
	}
	write("bond0/bonding/ad_aggregator", "0")
	write("bond0/bonding/ad_partner_mac", "")
	status, err = ObserveBond(context.Background(), bond, binding)
	if err != nil || status.Usable || status.Health != "unavailable" {
		t.Fatalf("no negotiation %+v: %v", status, err)
	}
}

func TestUnusedBondUpdateAppliesOrRestoresPredecessor(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires native command seam")
	}
	for _, scenario := range []struct {
		name             string
		fail, changeMode bool
	}{{"members-apply", false, false}, {"members-rollback", true, false}, {"mode-apply", false, true}, {"mode-rollback", true, true}} {
		t.Run(scenario.name, func(t *testing.T) {
			root := t.TempDir()
			sys, network, state := filepath.Join(root, "sys"), filepath.Join(root, "etc/network"), filepath.Join(root, JournalDir)
			for _, path := range []string{filepath.Join(sys, "bond0", "bonding"), filepath.Join(network, "interfaces.d"), state} {
				if err := os.MkdirAll(path, 0755); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range []string{"nic0", "nic1", "nic2"} {
				if err := os.MkdirAll(filepath.Join(sys, name, "device"), 0755); err != nil {
					t.Fatal(err)
				}
				for field, value := range map[string]string{"type": "1", "mtu": "1500"} {
					if err := os.WriteFile(filepath.Join(sys, name, field), []byte(value), 0644); err != nil {
						t.Fatal(err)
					}
				}
			}
			for _, name := range []string{"nic0", "nic1"} {
				if err := os.Symlink(filepath.Join(sys, "bond0"), filepath.Join(sys, name, "master")); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(sys, "bond0", "ifalias"), []byte("nex-bond:bond-1"), 0644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(sys, "bond0", "bonding", "slaves"), []byte("nic0 nic1"), 0644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(network, "interfaces"), []byte("source /etc/network/interfaces.d/*\n# nic0 (52:54:00:00:00:01)\niface nic0 inet manual\n# nic1 (52:54:00:00:00:02)\niface nic1 inet manual\n"), 0644); err != nil {
				t.Fatal(err)
			}
			restoreSys := NetworkSysfsRootsForTests(sys+string(os.PathSeparator), t.TempDir())
			defer restoreSys()
			restoreEtc := ManagementEtcRootForTests(root)
			defer restoreEtc()
			fakeCommand(t, "ip", `echo "${BOND_TEST_ROUTES:-[]}"`)
			fakeCommand(t, "ethtool", `case "$2" in nic1) echo 'Permanent address: 52:54:00:00:00:02';; nic2) echo 'Permanent address: 52:54:00:00:00:03';; esac`)
			t.Setenv("BOND_TEST_ROUTES", "[]")
			setForTest(t, &managementBondRun, managementBondRun)
			setForTest(t, &observeBond, observeBond)
			setForTest(t, &bondInterfaceByName, bondInterfaceByName)
			setForTest(t, &bondInterfaceAddrs, bondInterfaceAddrs)
			injectFailure := scenario.fail
			currentMode := "active-backup"
			writeSlaves := func() error {
				var names []string
				for _, name := range []string{"nic0", "nic1", "nic2"} {
					if master(name) == "bond0" {
						names = append(names, name)
					}
				}
				return os.WriteFile(filepath.Join(sys, "bond0", "bonding", "slaves"), []byte(strings.Join(names, " ")), 0644)
			}
			managementBondRun = func(_ context.Context, command string, args ...string) ([]byte, error) {
				if command == "ethtool" {
					mac := map[string]string{"nic0": "52:54:00:00:00:01", "nic1": "52:54:00:00:00:02", "nic2": "52:54:00:00:00:03"}[args[1]]
					return []byte("Permanent address: " + mac), nil
				}
				if command != "ip" {
					return nil, errors.New("unexpected command")
				}
				if len(args) >= 8 && args[0] == "link" && args[1] == "set" && args[2] == "dev" && args[3] == "bond0" && args[4] == "type" && args[5] == "bond" && args[6] == "mode" {
					if args[7] != currentMode && strings.TrimSpace(string(mustReadTestFile(t, filepath.Join(sys, "bond0", "bonding", "slaves")))) != "" {
						return nil, errors.New("cannot change bonding mode with slaves")
					}
					currentMode = args[7]
				}
				if len(args) >= 6 && args[0] == "link" && args[1] == "set" && args[2] == "dev" && args[4] == "master" {
					if injectFailure && args[3] == "nic2" {
						return nil, errors.New("simulated attach failure")
					}
					path := filepath.Join(sys, args[3], "master")
					_ = os.Remove(path)
					if err := os.Symlink(filepath.Join(sys, args[5]), path); err != nil {
						return nil, err
					}
					return nil, writeSlaves()
				}
				if len(args) >= 5 && args[0] == "link" && args[1] == "set" && args[2] == "dev" && args[4] == "nomaster" {
					if err := os.Remove(filepath.Join(sys, args[3], "master")); err != nil {
						return nil, err
					}
					return nil, writeSlaves()
				}
				return nil, nil
			}
			observeBond = func(_ context.Context, b protocol.Bond, binding protocol.BondBinding) (protocol.BondStatus, error) {
				members := make([]protocol.BondMemberStatus, 0, len(binding.Members))
				for _, m := range binding.Members {
					members = append(members, protocol.BondMemberStatus{Name: m.Name, PermanentMAC: m.PermanentMAC, Carrier: true, Collecting: true, Distributing: true})
				}
				return protocol.BondStatus{BondID: b.ID, HostID: binding.HostID, Device: binding.Device, Generation: b.Generation, Health: "healthy", Usable: true, Members: members}, nil
			}
			bondInterfaceByName = func(name string) (*net.Interface, error) {
				mac := map[string]string{"bond0": "02:00:00:00:00:01", "nic0": "52:54:00:00:00:01", "nic1": "52:54:00:00:00:02", "nic2": "52:54:00:00:00:03"}[name]
				hw, err := net.ParseMAC(mac)
				if err != nil {
					return nil, err
				}
				return &net.Interface{Name: name, MTU: 1500, HardwareAddr: hw}, nil
			}
			bondInterfaceAddrs = func(*net.Interface) ([]net.Addr, error) { return nil, nil }
			oldBinding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
			oldBond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{oldBinding}}
			oldConfig := bondConfig(oldBond, oldBinding)
			file := filepath.Join(network, "interfaces.d", "nex-bond-bond0")
			if err := os.WriteFile(file, []byte(oldConfig), 0644); err != nil {
				t.Fatal(err)
			}
			before := []bondMemberBefore{{Name: "nic0", PermanentMAC: oldBinding.Members[0].PermanentMAC, MAC: oldBinding.Members[0].PermanentMAC, MTU: 1500}, {Name: "nic1", PermanentMAC: oldBinding.Members[1].PermanentMAC, MAC: oldBinding.Members[1].PermanentMAC, MTU: 1500}}
			oldRequest := &protocol.BondRequest{OperationID: "old-1", HostID: "host-1", Action: "create", Bond: oldBond}
			oldStatus := protocol.BondStatus{BondID: oldBond.ID, HostID: "host-1", Device: "bond0", Generation: 1, AppliedRevision: 1, Status: "succeeded", Health: "healthy", Usable: true, ObservedAt: time.Now().UTC()}
			oldReceipt := protocol.BondRegistration{Bond: oldBond, OperationID: oldRequest.OperationID, Status: "succeeded", MemberAccess: []protocol.BondStatus{oldStatus}}
			prior := managedJournal{Command: protocol.Command{OperationID: oldRequest.OperationID, Kind: "bond-local-create", Bond: oldRequest}, Result: protocol.Result{OperationID: oldRequest.OperationID, Status: "succeeded", Bond: &oldReceipt}, BondRecord: &managedBondRecord{Local: true, Binding: oldBinding, Members: before, Touched: 2, Stage: "applied", Config: oldConfig}}
			engine := &ManagedEngine{stateDir: state, networkDir: network}
			if err := engine.save(prior); err != nil {
				t.Fatal(err)
			}
			newBond := oldBond
			newBond.Generation = 2
			if scenario.changeMode {
				newBond.Mode = "802.3ad"
			}
			newBinding := oldBinding
			newBinding.Members = []protocol.BondMember{oldBinding.Members[0], {Name: "nic2", PermanentMAC: "52:54:00:00:00:03"}}
			newBond.Bindings = []protocol.BondBinding{newBinding}
			request := &protocol.BondRequest{OperationID: "update-1", HostID: "host-1", Action: "update", ExpectedGeneration: 1, Bond: newBond}
			j := managedJournal{Command: protocol.Command{OperationID: request.OperationID, Kind: "bond-local-update", Bond: request}, Result: protocol.Result{OperationID: request.OperationID, Status: "pending"}}
			t.Setenv("BOND_TEST_ROUTES", `[{"dst":"default","dev":"bond0"}]`)
			blocked := j
			if err := engine.updateUnusedBond(context.Background(), &blocked, []managedJournal{prior}); err == nil || blocked.BondRecord != nil {
				t.Fatal("routed bond update was not refused before effects")
			}
			t.Setenv("BOND_TEST_ROUTES", `[{"dst":"fe80::/64","dev":"bond0","protocol":"kernel"},{"type":"local","dst":"fe80::1","table":"local","dev":"bond0","protocol":"kernel"},{"type":"multicast","dst":"ff00::/8","table":"local","dev":"bond0","protocol":"kernel"}]`)
			forwarding := observeBond
			observeBond = func(ctx context.Context, b protocol.Bond, binding protocol.BondBinding) (protocol.BondStatus, error) {
				status, err := forwarding(ctx, b, binding)
				status.Usable = false
				return status, err
			}
			idle := j
			if err := engine.updateUnusedBond(context.Background(), &idle, []managedJournal{prior}); err == nil || idle.BondRecord != nil || master("nic1") != "bond0" {
				t.Fatalf("update of a non-forwarding bond was journaled: %+v %v", idle.BondRecord, err)
			}
			observeBond = forwarding
			err := engine.updateUnusedBond(context.Background(), &j, []managedJournal{prior})
			if scenario.fail {
				if err == nil || errors.Is(err, ErrBondUncertain) || j.BondRecord == nil || j.BondRecord.Stage != "rolled-back" {
					t.Fatalf("failed update did not restore predecessor: %+v %v", j.BondRecord, err)
				}
				if got, _ := os.ReadFile(file); string(got) != oldConfig || master("nic0") != "bond0" || master("nic1") != "bond0" || master("nic2") != "" {
					t.Fatal("rollback did not preserve prior owned bond")
				}
				if currentMode != oldBond.Mode {
					t.Fatal("rollback did not restore bonding mode")
				}
				j.Result.Status = "failed"
				if err := engine.save(j); err != nil {
					t.Fatal(err)
				}
				native := 0
				run := managementBondRun
				managementBondRun = func(ctx context.Context, command string, args ...string) ([]byte, error) {
					native++
					return run(ctx, command, args...)
				}
				replayed, replayErr := engine.reconcileUnusedBond(context.Background(), j)
				managementBondRun = run
				if replayErr != nil || replayed.Status != "failed" || native != 0 {
					t.Fatalf("replay of a rolled-back update touched the host: %+v %v native=%d", replayed, replayErr, native)
				}
				injectFailure = false
				repairBond := newBond
				repairBond.Generation = 3
				repairRequest := &protocol.BondRequest{OperationID: "repair-1", HostID: "host-1", Action: "update", ExpectedGeneration: 2, Bond: repairBond}
				repair := managedJournal{Command: protocol.Command{OperationID: repairRequest.OperationID, Kind: "bond-local-update", Bond: repairRequest}, Result: protocol.Result{OperationID: repairRequest.OperationID, Status: "pending"}}
				if err := engine.updateUnusedBond(context.Background(), &repair, []managedJournal{prior, j}); err != nil || repair.BondRecord == nil || repair.BondRecord.Stage != "applied" {
					t.Fatalf("explicit repair after rollback failed: %+v %v", repair.BondRecord, err)
				}
				repair.Result.Status = "succeeded"
				if err := engine.save(repair); err != nil {
					t.Fatal(err)
				}
				failedDesired := repairBond
				failedDesired.Generation = 4
				failedRequest := &protocol.BondRequest{OperationID: "before-effects-1", HostID: "host-1", Action: "update", ExpectedGeneration: 3, Bond: failedDesired}
				failedBeforeEffects := managedJournal{Command: protocol.Command{OperationID: failedRequest.OperationID, Kind: "bond-local-update", Bond: failedRequest}, Result: protocol.Result{Status: "failed"}, Stage: "validating"}
				nextBond := oldBond
				nextBond.Generation = 5
				nextRequest := &protocol.BondRequest{OperationID: "repair-2", HostID: "host-1", Action: "update", ExpectedGeneration: 4, Bond: nextBond}
				next := managedJournal{Command: protocol.Command{OperationID: nextRequest.OperationID, Kind: "bond-local-update", Bond: nextRequest}, Result: protocol.Result{Status: "pending"}}
				if err := engine.updateUnusedBond(context.Background(), &next, []managedJournal{prior, j, repair, failedBeforeEffects}); err != nil || next.BondRecord == nil || next.BondRecord.Stage != "applied" {
					t.Fatalf("explicit repair after pre-effect failure failed: %+v %v", next.BondRecord, err)
				}
			} else {
				if err != nil || j.BondRecord == nil || j.BondRecord.Stage != "applied" || j.Result.Bond == nil || j.Result.Bond.MemberAccess[0].AppliedRevision != 2 {
					t.Fatalf("bond update: %+v %v", j.BondRecord, err)
				}
				if got, _ := os.ReadFile(file); string(got) != bondConfig(newBond, newBinding) || master("nic0") != "bond0" || master("nic1") != "" || master("nic2") != "bond0" {
					t.Fatal("updated bond config or membership mismatch")
				}
				if currentMode != newBond.Mode {
					t.Fatal("bonding mode did not change")
				}
			}
			if _, err := engine.readJournal("update-1.json"); err != nil {
				t.Fatalf("update predecessor journal cannot reload: %v", err)
			}
			if !scenario.fail {
				interrupted := j
				record := *j.BondRecord
				record.Stage = "updating"
				interrupted.BondRecord, interrupted.Result.Status = &record, "pending"
				if err := engine.save(interrupted); err != nil {
					t.Fatal(err)
				}
				recovered, err := engine.reconcileUnusedBond(context.Background(), interrupted)
				if err != nil || recovered.Status != "failed" || master("nic1") != "bond0" || master("nic2") != "" {
					t.Fatalf("interrupted update was not rolled back: %+v %v", recovered, err)
				}
				if got, _ := os.ReadFile(file); string(got) != oldConfig {
					t.Fatal("interrupted update did not restore prior configuration")
				}
			}
			if !reflect.DeepEqual(before, prior.BondRecord.Members) || strings.TrimSpace(string(mustReadTestFile(t, filepath.Join(state, "old-1.json")))) == "" {
				t.Fatal("previous ownership was altered")
			}
		})
	}
}

func mustReadTestFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestAwaitBondUsablePollsUntilForwardingWithinBound(t *testing.T) {
	oldObserve, oldTimeout, oldInterval := observeBond, bondSettleTimeout, bondSettleInterval
	defer func() { observeBond, bondSettleTimeout, bondSettleInterval = oldObserve, oldTimeout, oldInterval }()
	bondSettleTimeout, bondSettleInterval = time.Second, time.Millisecond
	calls := 0
	observeBond = func(context.Context, protocol.Bond, protocol.BondBinding) (protocol.BondStatus, error) {
		calls++
		return protocol.BondStatus{Usable: calls >= 3}, nil
	}
	if _, err := awaitBondUsable(context.Background(), protocol.Bond{}, protocol.BondBinding{}); err != nil || calls != 3 {
		t.Fatalf("settling bond was not awaited: calls=%d %v", calls, err)
	}
	bondSettleTimeout = 20 * time.Millisecond
	observeBond = func(context.Context, protocol.Bond, protocol.BondBinding) (protocol.BondStatus, error) {
		return protocol.BondStatus{}, nil
	}
	if _, err := awaitBondUsable(context.Background(), protocol.Bond{}, protocol.BondBinding{}); err == nil {
		t.Fatal("a bond that never forwards was accepted")
	}
}
