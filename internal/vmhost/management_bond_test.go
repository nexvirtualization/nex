// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestManagementBondIPv4UsesSingleOwnedStanza(t *testing.T) {
	spec := ManagementNetworkSpec{Interfaces: []ManagementNIC{{Name: "nex0", MAC: "52:54:00:00:00:01", Mode: "dhcp", Management: true}, {Name: "nb12345678", MAC: "52:54:00:00:00:02", BondID: "bond-1", Mode: "static", Address: "192.0.2.10/24", IPv6Address: "2001:db8::10/64"}}}
	files, err := RenderManagementNetwork(spec)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(*files.Interfaces, "iface nb12345678 inet ") || !strings.Contains(*files.Interfaces, "# nex-bond-ipv4 192.0.2.10/24") {
		t.Fatalf("competing inet stanza: %s", *files.Interfaces)
	}
	parsed, ok := ParseManagementNetworkSpec(*files.Interfaces, nil)
	if !ok || !reflect.DeepEqual(parsed.Interfaces, []ManagementNIC{spec.Interfaces[1], spec.Interfaces[0]}) {
		t.Fatalf("bond address not recovered: %+v %v", parsed, ok)
	}
	engine := NewManaged(t.TempDir())
	engine.networkDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(engine.networkDir, "interfaces"), []byte(*files.Interfaces), 0600); err != nil {
		t.Fatal(err)
	}
	base := "# owned\niface nb12345678 inet manual\n    bond-mode active-backup\n"
	record := managedJournal{Command: protocol.Command{Bond: &protocol.BondRequest{Bond: protocol.Bond{ID: "bond-1"}}}, BondRecord: &managedBondRecord{Config: base, Binding: protocol.BondBinding{Device: "nb12345678"}}}
	configured := managementBondAddressConfig(base, "nb12345678", "192.0.2.10/24")
	if !managementBondConfigMatches(engine, record, configured) || managementBondConfigMatches(engine, record, base) || managementBondConfigMatches(engine, record, configured+"# foreign\n") {
		t.Fatal("owned address configuration did not match exactly")
	}
}

func TestManagementBondAddressInterruptedApplyAndRollback(t *testing.T) {
	previousSys, previousRun := sysNet, managementBondRun
	sysNet = t.TempDir() + string(os.PathSeparator)
	t.Cleanup(func() { sysNet, managementBondRun = previousSys, previousRun })
	if err := os.Mkdir(filepath.Join(sysNet, "nb12345678"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sysNet, "nb12345678", "ifalias"), []byte("nex-bond:bond-1"), 0600); err != nil {
		t.Fatal(err)
	}
	engine := NewManaged(t.TempDir())
	engine.networkDir = t.TempDir()
	if err := os.Mkdir(filepath.Join(engine.networkDir, "interfaces.d"), 0700); err != nil {
		t.Fatal(err)
	}
	change := managementBondFile{Device: "nb12345678", BondID: "bond-1", Before: "before", After: "after", BeforeAddress: "192.0.2.10/24", AfterAddress: "192.0.2.11/24"}
	path := filepath.Join(engine.networkDir, "interfaces.d", "nex-bond-nb12345678")
	if err := os.WriteFile(path, []byte(change.After), 0600); err != nil {
		t.Fatal(err)
	}
	address := "192.0.2.10"
	ignoreReplace := false
	managementBondRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name != "ip" || args[len(args)-1] != "nb12345678" {
			return nil, errors.New("unexpected device changed")
		}
		if args[0] == "-j" {
			if address == "" {
				return []byte("[]"), nil
			}
			addresses := []map[string]any{}
			if address != "" {
				addresses = append(addresses, map[string]any{"family": "inet", "local": address, "prefixlen": 24})
			}
			return json.Marshal([]any{map[string]any{"addr_info": addresses}})
		}
		if args[2] == "del" {
			address = ""
		} else if args[2] == "replace" && !ignoreReplace {
			address = strings.Split(args[3], "/")[0]
		}
		return nil, nil
	}
	for range 2 {
		if err := applyManagementBondFiles(context.Background(), engine, []managementBondFile{change}, false); err != nil {
			t.Fatal(err)
		}
	}
	if address != "192.0.2.11" {
		t.Fatal("interrupted apply did not resume")
	}
	if err := applyManagementBondFiles(context.Background(), engine, []managementBondFile{change}, true); err != nil || address != "192.0.2.10" {
		t.Fatalf("rollback did not restore address: %s %v", address, err)
	}
	firstAddress := change
	firstAddress.BeforeAddress = ""
	address = ""
	if err := os.WriteFile(path, []byte(change.Before), 0600); err != nil {
		t.Fatal(err)
	}
	if err := applyManagementBondFiles(context.Background(), engine, []managementBondFile{firstAddress}, false); err != nil {
		t.Fatal(err)
	}
	if err := applyManagementBondFiles(context.Background(), engine, []managementBondFile{firstAddress}, true); err != nil || address != "" {
		t.Fatalf("rollback of first bond IPv4 address: %q %v", address, err)
	}
	address = "192.0.2.10"
	ignoreReplace = true
	if err := applyManagementBondFiles(context.Background(), engine, []managementBondFile{change}, false); err == nil {
		t.Fatal("successful command without observed address was accepted")
	}
	if err := os.WriteFile(path, []byte("foreign"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := applyManagementBondFiles(context.Background(), engine, []managementBondFile{change}, true); err == nil {
		t.Fatal("foreign configuration was overwritten")
	}
}

func TestManagementBondStorageRequiresExactFinishedScope(t *testing.T) {
	old := ManagementNetworkSpec{Interfaces: []ManagementNIC{{Name: "nex0", MAC: "52:54:00:00:00:01", Mode: "dhcp", Management: true}}}
	files, err := RenderManagementNetwork(old)
	if err != nil {
		t.Fatal(err)
	}
	rec := &ManagementNetworkRecord{OperationID: "change-1", Previous: &files, Spec: old, StorageGuard: "change-1"}
	names, err := managementBondStorageInterfaces(rec)
	if err != nil {
		t.Fatal(err)
	}
	rec.StorageScope = &BondStorageScope{Interfaces: names, AuthorityReleased: true, NFS: []BondStorageNFS{{Stage: "left"}}, VolumeGroups: []BondStorageVolumeGroup{{Stage: "left"}}}
	if err := managementBondStoragePrepared(rec); err != nil {
		t.Fatal(err)
	}
	rec.StorageScope.NFS[0].Stage = "leaving"
	if managementBondStoragePrepared(rec) == nil {
		t.Fatal("accepted incomplete NFS leave")
	}
	rec.StorageScope.NFS[0].Stage = "left"
	rec.StorageScope.Interfaces = []string{"br0"}
	if managementBondStoragePrepared(rec) == nil {
		t.Fatal("accepted different interface scope")
	}
	rec.StorageScope.Interfaces = names
	rec.StorageScope.AuthorityReleased = false
	if managementBondStoragePrepared(rec) == nil {
		t.Fatal("accepted an unreleased authority")
	}
}

func TestManagementBondPendingAndRollbackChildReceipt(t *testing.T) {
	binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	request := protocol.BondRequest{OperationID: "op-1", HostID: "host-1", Action: "create", Bond: bond}
	m := &managementBondMutation{Request: request, Binding: binding, CandidatePort: "bond0", Bridge: managementBridgeConfig{Port: "nex0"}, Config: bondConfig(bond, binding), Members: []bondMemberBefore{{Name: "nex0", PermanentMAC: binding.Members[0].PermanentMAC, MAC: binding.Members[0].PermanentMAC, MTU: 1500}, {Name: "nex1", PermanentMAC: binding.Members[1].PermanentMAC, MAC: binding.Members[1].PermanentMAC, MTU: 1500}}}
	e := NewManaged(t.TempDir())
	rec := &ManagementNetworkRecord{BondMutation: m, Stage: protocol.ManagementNetworkApplied}
	if err := finalizeManagementBond(e, rec); err != nil {
		t.Fatal(err)
	}
	outcomes, err := e.LocalBondOutcomes()
	if err != nil || len(outcomes) != 1 || outcomes[0].Status != "needs_attention" || outcomes[0].Error != "Management network confirmation required" {
		t.Fatalf("pending outcome: %+v %v", outcomes, err)
	}
	rec.Stage = protocol.ManagementNetworkRolledBack
	if err := finalizeManagementBond(e, rec); err != nil {
		t.Fatal(err)
	}
	outcomes, err = e.LocalBondOutcomes()
	if err != nil || len(outcomes) != 1 || outcomes[0].Status != "failed" {
		t.Fatalf("rollback outcome: %+v %v", outcomes, err)
	}
}

func TestManagementBondUpdateRollbackRestoresExactMembers(t *testing.T) {
	root := t.TempDir()
	previousSys, previousRun, previousObserve := sysNet, managementBondRun, observeBond
	sysNet = root + string(os.PathSeparator)
	t.Cleanup(func() { sysNet, managementBondRun, observeBond = previousSys, previousRun, previousObserve })
	for _, name := range []string{"bond0", "nex0", "nex1", "nex2"} {
		if err := os.Mkdir(filepath.Join(root, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("../bond0", filepath.Join(root, "nex0", "master")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../bond0", filepath.Join(root, "nex2", "master")); err != nil {
		t.Fatal(err)
	}
	macs := map[string]string{"nex0": "52:54:00:00:00:01", "nex1": "52:54:00:00:00:02", "nex2": "52:54:00:00:00:03"}
	var commands []string
	managementBondRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "ethtool" {
			return []byte("Permanent address: " + macs[args[1]]), nil
		}
		if name != "ip" {
			return nil, errors.New("unexpected program")
		}
		commands = append(commands, strings.Join(args, " "))
		if len(args) >= 6 && args[0] == "link" && args[1] == "set" && args[2] == "dev" {
			target := filepath.Join(root, args[3], "master")
			switch args[4] {
			case "master":
				if err := os.Symlink("../"+args[5], target); err != nil {
					return nil, err
				}
			case "nomaster":
				if err := os.Remove(target); err != nil {
					return nil, err
				}
			}
		} else if len(args) == 5 && args[4] == "nomaster" {
			if err := os.Remove(filepath.Join(root, args[3], "master")); err != nil {
				return nil, err
			}
		}
		return nil, nil
	}
	oldBinding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: macs["nex0"]}, {Name: "nex1", PermanentMAC: macs["nex1"]}}}
	old := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{oldBinding}}
	candidate := oldBinding
	candidate.Members = []protocol.BondMember{oldBinding.Members[0], {Name: "nex2", PermanentMAC: macs["nex2"]}}
	saved := func(name string) bondMemberBefore {
		return bondMemberBefore{Name: name, PermanentMAC: macs[name], MAC: macs[name], MTU: 1500, Up: true}
	}
	m := &managementBondMutation{Binding: candidate, Before: &old, BeforeBinding: &oldBinding, Members: []bondMemberBefore{saved("nex0"), saved("nex2")}, BeforeMembers: []bondMemberBefore{saved("nex0"), saved("nex1")}}
	observeBond = func(_ context.Context, b protocol.Bond, binding protocol.BondBinding) (protocol.BondStatus, error) {
		if !reflect.DeepEqual(b, old) || !reflect.DeepEqual(binding, oldBinding) {
			t.Fatal("wrong predecessor observed")
		}
		return protocol.BondStatus{Usable: true}, nil
	}
	if err := restorePreviousManagementBond(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	if master("nex0") != "bond0" || master("nex1") != "bond0" || master("nex2") != "" {
		t.Fatal("predecessor membership not restored")
	}
	if !strings.Contains(strings.Join(commands, "\n"), "dev nex2 address 52:54:00:00:00:03 mtu 1500 up") {
		t.Fatalf("candidate MAC was not restored: %v", commands)
	}
	macs["nex1"] = "52:54:00:00:00:ff"
	if restorePreviousManagementBond(context.Background(), m) == nil {
		t.Fatal("changed permanent identity was accepted")
	}
}

func fakeManagementBondSlaves(root string) error {
	dir := filepath.Join(root, "bond0", "bonding")
	if _, err := os.Stat(dir); err != nil {
		return nil
	}
	var names []string
	for _, name := range []string{"nex0", "nex1", "nex2", "foreign0"} {
		target, err := os.Readlink(filepath.Join(root, name, "master"))
		if err == nil && filepath.Base(target) == "bond0" {
			names = append(names, name)
		}
	}
	return os.WriteFile(filepath.Join(dir, "slaves"), []byte(strings.Join(names, " ")), 0600)
}

func TestManagementBondCreateApplyConfirmAndRollbackSimulation(t *testing.T) {
	root := t.TempDir()
	previousSys, previousRun, previousObserve := sysNet, managementBondRun, observeBond
	sysNet = root + string(os.PathSeparator)
	t.Cleanup(func() { sysNet, managementBondRun, observeBond = previousSys, previousRun, previousObserve })
	for _, name := range []string{"br0", "nex0", "nex1"} {
		if err := os.Mkdir(filepath.Join(root, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "br0", "address"), []byte("52:54:00:00:00:aa"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../br0", filepath.Join(root, "nex0", "master")); err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{"nex0": "52:54:00:00:00:01", "nex1": "52:54:00:00:00:02"}
	injectOldVLANUpper := false
	managementBondRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "ethtool" {
			return []byte("Permanent address: " + ids[args[1]]), nil
		}
		if name != "ip" {
			return nil, errors.New("unexpected program")
		}
		if len(args) >= 5 && args[0] == "link" && args[1] == "add" {
			if err := os.MkdirAll(filepath.Join(root, args[3], "bonding"), 0700); err != nil {
				return nil, err
			}
			return nil, fakeManagementBondSlaves(root)
		}
		if len(args) >= 4 && args[0] == "link" && args[1] == "delete" {
			return nil, os.RemoveAll(filepath.Join(root, args[3]))
		}
		if len(args) >= 5 && args[0] == "link" && args[1] == "set" {
			n := args[3]
			switch args[4] {
			case "alias":
				return nil, os.WriteFile(filepath.Join(root, n, "ifalias"), []byte(args[5]), 0600)
			case "nomaster":
				if err := os.Remove(filepath.Join(root, n, "master")); err != nil {
					return nil, err
				}
				if injectOldVLANUpper && n == "nex0.100" {
					return nil, os.WriteFile(filepath.Join(root, n, "upper_foreign0"), nil, 0600)
				}
				return nil, fakeManagementBondSlaves(root)
			case "master":
				if err := os.Symlink("../"+args[5], filepath.Join(root, n, "master")); err != nil {
					return nil, err
				}
				return nil, fakeManagementBondSlaves(root)
			}
		}
		return nil, nil
	}
	binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: ids["nex0"]}, {Name: "nex1", PermanentMAC: ids["nex1"]}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	request := protocol.BondRequest{OperationID: "op-1", HostID: "host-1", Action: "create", Bond: bond}
	m := &managementBondMutation{Request: request, Binding: binding, CandidatePort: "bond0", Bridge: managementBridgeConfig{Port: "nex0"}, Config: bondConfig(bond, binding), Members: []bondMemberBefore{{Name: "nex0", PermanentMAC: ids["nex0"], MAC: ids["nex0"], MTU: 1500, Up: true}, {Name: "nex1", PermanentMAC: ids["nex1"], MAC: ids["nex1"], MTU: 1500, Up: true}}}
	engine := NewManaged(t.TempDir())
	engine.networkDir = t.TempDir()
	if err := os.Mkdir(filepath.Join(engine.networkDir, "interfaces.d"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "nex0.100"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "nex0.100", "upper_br0"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyOldManagementVLAN("nex0.100"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "nex0.100", "upper_foreign0"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	tagged := *m
	tagged.Bridge.Port = "nex0.100"
	if err := verifyManagementBondApplyOwnership(context.Background(), engine, &tagged); err == nil {
		t.Fatal("foreign old VLAN dependency accepted")
	}
	if exists(filepath.Join(root, "bond0")) {
		t.Fatal("foreign VLAN check changed native topology")
	}
	if err := os.Remove(filepath.Join(root, "nex0.100", "upper_foreign0")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "nex0", "master")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../br0", filepath.Join(root, "nex0.100", "master")); err != nil {
		t.Fatal(err)
	}
	injectOldVLANUpper = true
	if err := createManagementBondCandidate(context.Background(), &tagged); err != nil {
		t.Fatal(err)
	}
	if err := applyManagementBondMutation(context.Background(), engine, &tagged); err == nil {
		t.Fatal("new foreign VLAN dependency accepted before deletion")
	}
	injectOldVLANUpper = false
	if !exists(filepath.Join(root, "nex0.100", "upper_foreign0")) {
		t.Fatal("new foreign VLAN dependency was deleted")
	}
	if err := rollbackManagementBondMutation(context.Background(), engine, &tagged); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../br0", filepath.Join(root, "nex0", "master")); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(root, "nex0.100")); err != nil {
		t.Fatal(err)
	}
	healthy := true
	observeBond = func(_ context.Context, b protocol.Bond, binding protocol.BondBinding) (protocol.BondStatus, error) {
		return protocol.BondStatus{BondID: b.ID, HostID: binding.HostID, Device: binding.Device, Generation: b.Generation, Usable: healthy}, nil
	}
	if err := createManagementBondCandidate(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	if err := applyManagementBondMutation(context.Background(), engine, m); err != nil {
		t.Fatal(err)
	}
	if master("nex0") != "bond0" || master("nex1") != "bond0" {
		t.Fatal("candidate members not attached")
	}
	if err := os.Symlink("../br0", filepath.Join(root, "bond0", "master")); err != nil {
		t.Fatal(err)
	}
	rec := &ManagementNetworkRecord{BondMutation: m, Stage: protocol.ManagementNetworkApplied, Spec: ManagementNetworkSpec{Interfaces: []ManagementNIC{{Name: "bond0", MAC: binding.MAC, BondID: bond.ID, Mode: "dhcp", Management: true, BridgeMAC: "52:54:00:00:00:aa"}}}}
	if err := finalizeManagementBond(engine, rec); err != nil {
		t.Fatal(err)
	}
	healthy = false
	if verifyManagementBondReady(context.Background(), engine, rec) == nil {
		t.Fatal("unhealthy confirmation accepted")
	}
	healthy = true
	if err := verifyManagementBondReady(context.Background(), engine, rec); err != nil {
		t.Fatal(err)
	}
	confirmedEngine := NewManaged(t.TempDir())
	if err := finalizeManagementBond(confirmedEngine, rec); err != nil {
		t.Fatal(err)
	}
	confirmed := *rec
	confirmed.Stage = protocol.ManagementNetworkConfirmed
	if err := finalizeManagementBond(confirmedEngine, &confirmed); err != nil {
		t.Fatal(err)
	}
	outcomes, err := confirmedEngine.LocalBondOutcomes()
	if err != nil || len(outcomes) != 1 || outcomes[0].Status != "succeeded" || outcomes[0].AppliedRevision != bond.Generation {
		t.Fatalf("confirmation receipt: %+v %v", outcomes, err)
	}
	// A separate rollback simulation exercises the same applied topology without confirming it.
	ids["nex1"] = "52:54:00:00:00:ff"
	if verifyManagementBondRollbackOwnership(context.Background(), engine, m) == nil {
		t.Fatal("identity drift accepted")
	}
	ids["nex1"] = binding.Members[1].PermanentMAC
	if err := rollbackManagementBondMutation(context.Background(), engine, m); err != nil {
		t.Fatal(err)
	}
	if exists(filepath.Join(root, "bond0")) || master("nex0") != "" || master("nex1") != "" {
		t.Fatal("rollback left candidate topology")
	}
	rec.Stage = protocol.ManagementNetworkRolledBack
	if err := finalizeManagementBond(engine, rec); err != nil {
		t.Fatal(err)
	}
}

func TestManagementBondTransactionStageApplyConfirmSimulated(t *testing.T) {
	for _, outcome := range []string{"confirm", "reboot", "interrupted", "crash-bond-create", "drift", "update-confirm", "update-rollback", "update-rollback-retry", "update-mode", "update-mode-no-ssh", "update-after-metadata", "update-mode-ssh-lost", "vlan-confirm", "vlan-reboot", "vlan-interrupted", "vlan-crash-create", "vlan-foreign", "vlan-drift", "foreign-slave-apply", "foreign-upper-apply", "foreign-slave-rollback", "foreign-upper-rollback", "update-vlan-confirm", "update-vlan-rollback", "update-vlan-foreign"} {
		t.Run(outcome, func(t *testing.T) {
			root, dir, _ := managementRoot(t)
			if err := os.MkdirAll(filepath.Join(sysNet, "tap0"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("../br0", filepath.Join(sysNet, "tap0", "master")); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(sysNet, "br0", "brif", "tap0"), nil, 0600); err != nil {
				t.Fatal(err)
			}
			restoreDir := HostNetworkDirForTests(filepath.Join(root, "etc/network"))
			defer restoreDir()
			for _, n := range []string{"nex0", "nex1", "nex2"} {
				if err := os.MkdirAll(filepath.Join(sysNet, n, "device"), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(sysNet, n, "type"), []byte("1"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.MkdirAll(filepath.Join(root, "etc/network/if-pre-up.d"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "etc/network/if-pre-up.d/ifenslave"), nil, 0600); err != nil {
				t.Fatal(err)
			}
			bin := t.TempDir()
			script := `#!/bin/sh
if [ "$1" = "-j" ]; then echo '[]'; exit 0; fi
if [ "$1" = "link" ] && [ "$2" = "set" ] && [ "$4" = "master" ]; then ln -s "../$5" "$FAKE_SYS/$3/master"; fi
if [ "$1" = "link" ] && [ "$2" = "set" ] && [ "$4" = "nomaster" ]; then rm -f "$FAKE_SYS/$3/master"; fi
exit 0
`
			if err := os.WriteFile(filepath.Join(bin, "ip"), []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
			t.Setenv("FAKE_SYS", sysNet)
			oldRun, oldObserve, oldIface, oldAddrs, oldSSH := managementBondRun, observeBond, bondInterfaceByName, bondInterfaceAddrs, managementRecoverySSH
			t.Cleanup(func() {
				managementBondRun, observeBond, bondInterfaceByName, bondInterfaceAddrs, managementRecoverySSH = oldRun, oldObserve, oldIface, oldAddrs, oldSSH
			})
			failRestore := false
			bondMode, bondMTU, bondMAC := "", "", ""
			ids := map[string]string{"nex0": "52:54:00:12:34:56", "nex1": "52:54:00:12:34:57", "nex2": "52:54:00:12:34:58", "nex3": "52:54:00:12:34:59"}
			bondInterfaceByName = func(name string) (*net.Interface, error) {
				mac, err := net.ParseMAC(ids[name])
				return &net.Interface{Name: name, HardwareAddr: mac, MTU: 1500, Flags: net.FlagUp}, err
			}
			bondInterfaceAddrs = func(iface *net.Interface) ([]net.Addr, error) {
				if iface.Name == "nex3" {
					_, subnet, _ := net.ParseCIDR("198.51.100.2/24")
					subnet.IP = net.ParseIP("198.51.100.2")
					return []net.Addr{subnet}, nil
				}
				return nil, nil
			}
			managementRecoverySSH = func() []sshConnection {
				return []sshConnection{{local: netip.MustParseAddr("198.51.100.2"), peer: netip.MustParseAddr("198.51.100.10")}}
			}
			managementBondRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name == "modprobe" {
					return nil, errors.New("module metadata hidden by service sandbox")
				}
				if name == "ethtool" {
					return []byte("Permanent address: " + ids[args[1]]), nil
				}
				if name != "ip" {
					return nil, errors.New("unexpected command")
				}
				if len(args) > 1 && args[0] == "-d" && args[1] == "-j" {
					return []byte(`[{"linkinfo":{"info_kind":"vlan","info_data":{"id":100}}}]`), nil
				}
				if len(args) > 0 && args[0] == "-j" {
					return []byte(`[{"dev":"nex3","prefsrc":"198.51.100.2"}]`), nil
				}
				if failRestore && len(args) >= 5 && args[0] == "link" && args[1] == "set" && args[3] == "nex1" && args[4] == "address" {
					failRestore = false
					return nil, errors.New("interrupted restore")
				}
				if len(args) >= 6 && args[0] == "link" && args[1] == "add" && args[2] == "link" {
					if err := os.Mkdir(filepath.Join(sysNet, args[5]), 0700); err != nil {
						return nil, err
					}
					if err := os.WriteFile(filepath.Join(sysNet, args[5], "lower_"+args[3]), nil, 0600); err != nil {
						return nil, err
					}
					if outcome == "vlan-crash-create" {
						panic("interrupted after VLAN creation")
					}
					return nil, nil
				}
				if len(args) >= 5 && args[0] == "link" && args[1] == "add" {
					if err := os.MkdirAll(filepath.Join(sysNet, args[3], "bonding"), 0700); err != nil {
						return nil, err
					}
					if err := fakeManagementBondSlaves(sysNet); err != nil {
						return nil, err
					}
					if outcome == "crash-bond-create" {
						panic("interrupted after bond creation")
					}
					return nil, nil
				}
				if len(args) >= 4 && args[0] == "link" && args[1] == "delete" {
					return nil, os.RemoveAll(filepath.Join(sysNet, args[3]))
				}
				if len(args) >= 5 && args[0] == "link" && args[1] == "set" {
					n := args[3]
					if n == "bond0" && args[4] == "type" && len(args) >= 8 {
						data, err := os.ReadFile(filepath.Join(sysNet, "bond0", "bonding", "slaves"))
						if err != nil {
							return nil, err
						}
						if strings.TrimSpace(string(data)) != "" {
							return nil, errors.New("kernel refuses bond mode change with slaves")
						}
						bondMode = args[7]
					}
					if n == "bond0" && args[4] == "address" && len(args) >= 8 {
						bondMAC, bondMTU = args[5], args[7]
					}
					switch args[4] {
					case "alias":
						return nil, os.WriteFile(filepath.Join(sysNet, n, "ifalias"), []byte(args[5]), 0600)
					case "nomaster":
						if err := os.Remove(filepath.Join(sysNet, n, "master")); err != nil {
							return nil, err
						}
						return nil, fakeManagementBondSlaves(sysNet)
					case "master":
						if err := os.Symlink("../"+args[5], filepath.Join(sysNet, n, "master")); err != nil {
							return nil, err
						}
						return nil, fakeManagementBondSlaves(sysNet)
					}
				}
				return nil, nil
			}
			observeBond = func(_ context.Context, b protocol.Bond, binding protocol.BondBinding) (protocol.BondStatus, error) {
				if bondMode != b.Mode || bondMAC != binding.MAC || bondMTU != strconv.Itoa(binding.MTU) {
					return protocol.BondStatus{}, errors.New("native bond attributes differ")
				}
				for _, member := range binding.Members {
					if master(member.Name) != binding.Device {
						return protocol.BondStatus{}, errors.New("native bond membership differs")
					}
				}
				status := protocol.BondStatus{BondID: b.ID, HostID: binding.HostID, Device: binding.Device, Generation: b.Generation, Usable: true}
				for _, member := range binding.Members {
					status.Members = append(status.Members, protocol.BondMemberStatus{Name: member.Name, Carrier: true, Collecting: true, Distributing: true})
				}
				return status, nil
			}
			binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: ids["nex0"]}, {Name: "nex1", PermanentMAC: ids["nex1"]}}}
			bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
			req := protocol.BondRequest{OperationID: "child-1", HostID: "host-1", Action: "create", Bond: bond}
			spec := ManagementNetworkSpec{Bond: &req, Interfaces: []ManagementNIC{{Name: "bond0", MAC: binding.MAC, BondID: bond.ID, Mode: "dhcp", Management: true, BridgeMAC: ids["nex0"]}}}
			if outcome == "update-mode" || outcome == "update-mode-no-ssh" || outcome == "update-mode-ssh-lost" {
				if err := os.MkdirAll(filepath.Join(sysNet, "nex3"), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(sysNet, "nex3", "address"), []byte(ids["nex3"]), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(sysNet, "nex3", "carrier"), []byte("1"), 0600); err != nil {
					t.Fatal(err)
				}
				spec.Interfaces = append(spec.Interfaces, ManagementNIC{Name: "nex3", MAC: ids["nex3"], Mode: "static", Address: "198.51.100.2/24"})
			}
			if strings.HasPrefix(outcome, "vlan-") {
				spec.Interfaces[0].VLAN = 100
			}
			if outcome == "vlan-foreign" {
				if err := os.Mkdir(filepath.Join(sysNet, "bond0.100"), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(sysNet, "bond0.100", "ifalias"), []byte("foreign"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			admit := func(ManagementNetworkSpec) ([]protocol.Bond, func(), error) {
				return []protocol.Bond{bond}, func() {}, nil
			}
			rec, err := StageManagementNetworkAdmitted(context.Background(), dir, spec, "change-1", 0, 0, admit)
			if outcome == "vlan-foreign" {
				if err == nil {
					t.Fatal("foreign candidate VLAN was accepted")
				}
				if netAttr("bond0.100", "ifalias") != "foreign" {
					t.Fatal("foreign VLAN changed")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if rec.Stage != protocol.ManagementNetworkStaged {
				t.Fatal("not staged")
			}
			if staged, err := RecoverManagementNetwork(context.Background(), dir); err != nil || staged.BondFinalized {
				t.Fatalf("staged bond was prematurely finalized: %+v %v", staged, err)
			}
			if _, err := ApplyManagementNetworkAdmitted(context.Background(), dir, "change-1", admit); err == nil {
				t.Fatal("unprepared storage accepted")
			}
			if err := BeginBondStorageGuard(context.Background(), dir, "change-1"); err != nil {
				t.Fatal(err)
			}
			names, err := ManagementBondStorageInterfaces(dir, "change-1")
			if err != nil {
				t.Fatal(err)
			}
			scope := BondStorageScope{ClusterID: "cluster-1", HostID: "host-1", MasterHostID: "host-1", MembershipGeneration: 1, Interfaces: names}
			if err := QuiesceBondStorage(context.Background(), dir, "change-1", scope, func(context.Context) error { return nil }); err != nil {
				t.Fatal(err)
			}
			if outcome == "crash-bond-create" || outcome == "vlan-crash-create" {
				interrupted := false
				func() {
					defer func() { interrupted = recover() != nil }()
					_, _ = ApplyManagementNetworkAdmitted(context.Background(), dir, "change-1", admit)
				}()
				if !interrupted || master("nex0") != "br0" {
					t.Fatal("interrupted creation disturbed the old uplink")
				}
				files, err := snapshotManagementFiles()
				if err != nil || !sameManagementFiles(files, rec.Previous) || exists(filepath.Join(root, "etc/network/interfaces.d/nex-bond-bond0")) {
					t.Fatal("candidate management configuration was written before link ownership")
				}
				fakeBootID = "boot-2222"
				if _, err := RecoverManagementNetwork(context.Background(), dir); err == nil {
					t.Fatal("unidentified link was silently claimed")
				}
				recovered, err := loadManagementRecord(dir)
				if err != nil || recovered.Stage != protocol.ManagementNetworkApplied || recovered.StorageGuard != "change-1" || !strings.Contains(recovered.Error, "cannot tell whether it made the new bond") {
					t.Fatalf("recovery did not retain guarded attention: %+v %v", recovered, err)
				}
				candidate := "bond0"
				if outcome == "vlan-crash-create" {
					candidate = "bond0.100"
				}
				if !exists(filepath.Join(sysNet, candidate)) || netAttr(candidate, "ifalias") != "" || master("nex0") != "br0" || readFile(t, filepath.Join(root, "etc/network/interfaces")) != *rec.Previous.Interfaces {
					t.Fatal("recovery changed unidentified link or failed to restore previous management configuration")
				}
				return
			}
			if _, err := ApplyManagementNetworkAdmitted(context.Background(), dir, "change-1", admit); err != nil {
				t.Fatal(err)
			}
			if master(managementPort(managementNIC(spec))) != "br0" {
				t.Fatal("candidate not attached to bridge")
			}
			if strings.HasPrefix(outcome, "vlan-") && netAttr("bond0.100", "ifalias") != managementCandidateAlias(rec.BondMutation) {
				t.Fatal("candidate VLAN ownership was not recorded")
			}
			if outcome == "foreign-slave-rollback" || outcome == "foreign-upper-rollback" {
				if outcome == "foreign-slave-rollback" {
					if err := os.Mkdir(filepath.Join(sysNet, "foreign0"), 0700); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink("../bond0", filepath.Join(sysNet, "foreign0", "master")); err != nil {
						t.Fatal(err)
					}
					if err := fakeManagementBondSlaves(sysNet); err != nil {
						t.Fatal(err)
					}
				} else {
					if err := os.WriteFile(filepath.Join(sysNet, "bond0", "upper_foreign0"), nil, 0600); err != nil {
						t.Fatal(err)
					}
				}
				fakeBootID = "boot-2222"
				if _, err := RecoverManagementNetwork(context.Background(), dir); err == nil {
					t.Fatal("foreign native dependency accepted for rollback")
				}
				if !exists(filepath.Join(sysNet, "bond0")) || outcome == "foreign-slave-rollback" && master("foreign0") != "bond0" {
					t.Fatal("foreign dependency was disturbed")
				}
				return
			}
			if outcome == "vlan-drift" {
				if err := os.WriteFile(filepath.Join(sysNet, "bond0.100", "ifalias"), []byte("foreign"), 0600); err != nil {
					t.Fatal(err)
				}
				fakeBootID = "boot-2222"
				if _, err := RecoverManagementNetwork(context.Background(), dir); err == nil {
					t.Fatal("foreign VLAN was accepted for deletion")
				}
				if netAttr("bond0.100", "ifalias") != "foreign" {
					t.Fatal("foreign VLAN changed")
				}
				return
			}
			if outcome == "drift" {
				path := filepath.Join(root, "etc/network/interfaces.d/nex-bond-bond0")
				if err := os.WriteFile(path, []byte("foreign"), 0600); err != nil {
					t.Fatal(err)
				}
				fakeBootID = "boot-2222"
				if _, err := RecoverManagementNetwork(context.Background(), dir); err == nil {
					t.Fatal("foreign bond configuration was overwritten")
				}
				if got := readFile(t, path); got != "foreign" {
					t.Fatalf("foreign configuration changed: %q", got)
				}
				status, err := ReadManagementNetworkStatus(dir)
				if err != nil || status.Stage != protocol.ManagementNetworkApplied {
					t.Fatalf("drift did not retain recovery: %+v %v", status, err)
				}
				return
			}
			if outcome == "reboot" || outcome == "interrupted" || outcome == "vlan-reboot" || outcome == "vlan-interrupted" {
				fakeBootID = "boot-2222"
				if outcome == "vlan-reboot" {
					if err := os.WriteFile(filepath.Join(sysNet, "bond0.100", "ifalias"), nil, 0600); err != nil {
						t.Fatal(err)
					}
				}
				if outcome == "interrupted" || outcome == "vlan-interrupted" {
					failRestore = true
					if _, err := RecoverManagementNetwork(context.Background(), dir); err == nil {
						t.Fatal("interrupted restore reported success")
					}
				}
				recovered, err := RecoverManagementNetwork(context.Background(), dir)
				if err != nil || recovered.Stage != protocol.ManagementNetworkRolledBack {
					t.Fatalf("reboot recovery: %+v %v", recovered, err)
				}
				if master("nex0") != "br0" || exists(filepath.Join(sysNet, "bond0")) {
					t.Fatal("reboot did not restore the original bridge")
				}
				outcomes, err := NewManaged(filepath.Join(dir, JournalDir)).LocalBondOutcomes()
				if err != nil || len(outcomes) != 1 || outcomes[0].Status != "failed" {
					t.Fatalf("rollback outcome: %+v %v", outcomes, err)
				}
				return
			}
			if err := ManagementConnectivityForTests(dir); err != nil {
				t.Fatal(err)
			}
			rec, err = ConfirmManagementNetwork(dir, "change-1")
			if err != nil || rec.Stage != protocol.ManagementNetworkConfirmed {
				t.Fatalf("confirm: %+v %v", rec, err)
			}
			engine := NewManaged(filepath.Join(dir, JournalDir))
			lock, err := (&Engine{config: Config{StateDir: engine.stateDir}}).lock(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			probeCtx, probeCancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			_, probeErr := RecoverManagementNetwork(probeCtx, dir)
			probeCancel()
			unlock(lock)
			if probeErr != nil {
				t.Fatalf("confirmed bond recovery waited for operations lock: %v", probeErr)
			}
			outcomes, err := NewManaged(filepath.Join(dir, JournalDir)).LocalBondOutcomes()
			if err != nil || len(outcomes) != 1 || outcomes[0].Status != "succeeded" {
				t.Fatalf("outcomes: %+v %v", outcomes, err)
			}
			terminal := readFile(t, filepath.Join(dir, JournalDir, "child-1.json"))
			if _, err := ConfirmManagementNetwork(dir, "change-1"); err != nil {
				t.Fatal(err)
			}
			if _, err := RecoverManagementNetwork(context.Background(), dir); err != nil {
				t.Fatal(err)
			}
			if readFile(t, filepath.Join(dir, JournalDir, "child-1.json")) != terminal {
				t.Fatal("terminal management bond receipt changed during confirmation replay or recovery")
			}
			if strings.HasPrefix(outcome, "update-") || outcome == "foreign-slave-apply" || outcome == "foreign-upper-apply" {
				if err := RejoinBondStorage(context.Background(), dir, "change-1", func(context.Context) error { return nil }, func(context.Context) error { return nil }); err != nil {
					t.Fatal(err)
				}
				if outcome == "update-after-metadata" {
					bond.Generation = 2
					bond.Name = "Renamed uplink"
					metadata := protocol.BondRequest{OperationID: "metadata-2", HostID: "host-1", Action: "update", ExpectedGeneration: 1, Bond: bond}
					status := protocol.BondStatus{BondID: bond.ID, HostID: "host-1", Device: binding.Device, Generation: 2, AppliedRevision: 2, OperationID: metadata.OperationID, Action: "update", Status: "succeeded", ObservedAt: time.Now().UTC()}
					journal := managedJournal{Command: protocol.Command{OperationID: metadata.OperationID, Kind: "bond-local-update", Bond: &metadata}, Stage: "complete", Result: protocol.Result{OperationID: metadata.OperationID, Status: "succeeded", ObservedAt: status.ObservedAt, Bond: &protocol.BondRegistration{Bond: bond, OperationID: metadata.OperationID, Status: "succeeded", MemberAccess: []protocol.BondStatus{status}}}}
					if err := NewManaged(filepath.Join(dir, JournalDir)).save(journal); err != nil {
						t.Fatal(err)
					}
				}
				updated := bond
				updated.Generation = bond.Generation + 1
				if outcome == "update-mode" || outcome == "update-mode-no-ssh" || outcome == "update-mode-ssh-lost" {
					updated.Mode = "802.3ad"
				}
				changed := binding
				changed.MTU = 1600
				changed.Members = []protocol.BondMember{binding.Members[0], {Name: "nex2", PermanentMAC: ids["nex2"]}}
				updated.Bindings = []protocol.BondBinding{changed}
				update := protocol.BondRequest{OperationID: "child-2", HostID: "host-1", Action: "update", ExpectedGeneration: bond.Generation, Bond: updated}
				next := spec
				next.Interfaces = slices.Clone(spec.Interfaces)
				if strings.HasPrefix(outcome, "update-vlan-") {
					next.Interfaces[0].VLAN = 100
				}
				if outcome == "update-vlan-foreign" {
					if err := os.Mkdir(filepath.Join(sysNet, "bond0.100"), 0700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(sysNet, "bond0.100", "ifalias"), []byte("foreign"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				next.Bond = &update
				admitUpdate := func(ManagementNetworkSpec) ([]protocol.Bond, func(), error) {
					return []protocol.Bond{updated}, func() {}, nil
				}
				if outcome == "update-mode-no-ssh" {
					managementRecoverySSH = func() []sshConnection { return nil }
				}
				_, stageErr := StageManagementNetworkAdmitted(context.Background(), dir, next, "change-2", 0, 0, admitUpdate)
				if outcome == "update-vlan-foreign" {
					if stageErr == nil {
						t.Fatal("foreign update VLAN accepted")
					}
					if netAttr("bond0.100", "ifalias") != "foreign" {
						t.Fatal("foreign VLAN changed")
					}
					return
				}
				if outcome == "update-mode-no-ssh" {
					if stageErr == nil {
						t.Fatal("LACP accepted without independent recovery")
					}
					if master("nex0") != "bond0" || master("nex1") != "bond0" {
						t.Fatal("refused update changed existing members")
					}
					return
				}
				if stageErr != nil {
					t.Fatal(stageErr)
				}
				if err := BeginBondStorageGuard(context.Background(), dir, "change-2"); err != nil {
					t.Fatal(err)
				}
				names, err := ManagementBondStorageInterfaces(dir, "change-2")
				if err != nil {
					t.Fatal(err)
				}
				scope.Interfaces = names
				if err := QuiesceBondStorage(context.Background(), dir, "change-2", scope, func(context.Context) error { return nil }); err != nil {
					t.Fatal(err)
				}
				if outcome == "foreign-slave-apply" || outcome == "foreign-upper-apply" {
					if outcome == "foreign-slave-apply" {
						if err := os.Mkdir(filepath.Join(sysNet, "foreign0"), 0700); err != nil {
							t.Fatal(err)
						}
						if err := os.Symlink("../bond0", filepath.Join(sysNet, "foreign0", "master")); err != nil {
							t.Fatal(err)
						}
						if err := fakeManagementBondSlaves(sysNet); err != nil {
							t.Fatal(err)
						}
					} else {
						if err := os.WriteFile(filepath.Join(sysNet, "bond0", "upper_foreign0"), nil, 0600); err != nil {
							t.Fatal(err)
						}
					}
					beforeFiles := readFile(t, filepath.Join(root, "etc/network/interfaces"))
					if _, err := ApplyManagementNetworkAdmitted(context.Background(), dir, "change-2", admitUpdate); err == nil {
						t.Fatal("foreign native dependency accepted for apply")
					}
					current, err := ReadManagementNetworkStatus(dir)
					if err != nil || current.Stage != protocol.ManagementNetworkStaged || readFile(t, filepath.Join(root, "etc/network/interfaces")) != beforeFiles {
						t.Fatal("foreign dependency changed files or staged state")
					}
					if !exists(filepath.Join(sysNet, "bond0")) || outcome == "foreign-slave-apply" && master("foreign0") != "bond0" {
						t.Fatal("foreign dependency was disturbed")
					}
					return
				}
				if outcome == "update-mode-ssh-lost" {
					managementRecoverySSH = func() []sshConnection { return nil }
					if _, err := ApplyManagementNetworkAdmitted(context.Background(), dir, "change-2", admitUpdate); err == nil {
						t.Fatal("lost recovery path accepted")
					}
					if bondMode != "active-backup" || master("nex1") != "bond0" {
						t.Fatal("refused apply changed bond")
					}
					return
				}
				if _, err := ApplyManagementNetworkAdmitted(context.Background(), dir, "change-2", admitUpdate); err != nil {
					t.Fatal(err)
				}
				if master("nex0") != "bond0" || master("nex2") != "bond0" || master("nex1") != "" {
					t.Fatal("updated membership not applied")
				}
				if netAttr("br0", "address") != ids["nex0"] || master(managementPort(managementNIC(next))) != "br0" || master("tap0") != "br0" || bondMTU != "1600" {
					t.Fatal("bridge identity or uplink changed")
				}
				if outcome == "update-rollback" || outcome == "update-rollback-retry" || outcome == "update-vlan-rollback" {
					fakeBootID = "boot-3333"
					recovered, err := RecoverManagementNetwork(context.Background(), dir)
					if err != nil || recovered.Stage != protocol.ManagementNetworkRolledBack {
						t.Fatalf("update rollback: %+v %v", recovered, err)
					}
					if outcome == "update-vlan-rollback" && exists(filepath.Join(sysNet, "bond0.100")) {
						t.Fatal("rollback left the candidate VLAN behind")
					}
					if master("nex0") != "bond0" || master("nex1") != "bond0" || master("nex2") != "" || master("tap0") != "br0" || bondMTU != "1500" {
						t.Fatal("previous membership not restored")
					}
					if outcome == "update-rollback-retry" {
						failed := readFile(t, filepath.Join(dir, JournalDir, "child-2.json"))
						if err := RejoinBondStorage(context.Background(), dir, "change-2", func(context.Context) error { return nil }, func(context.Context) error { return nil }); err != nil {
							t.Fatal(err)
						}
						retry := update
						retry.OperationID, retry.ExpectedGeneration, retry.Bond.Generation = "child-3", 2, 3
						next.Bond = &retry
						if _, err := StageManagementNetworkAdmitted(context.Background(), dir, next, "change-3", 0, 0, admitUpdate); err != nil {
							t.Fatal(err)
						}
						if err := BeginBondStorageGuard(context.Background(), dir, "change-3"); err != nil {
							t.Fatal(err)
						}
						names, err := ManagementBondStorageInterfaces(dir, "change-3")
						if err != nil {
							t.Fatal(err)
						}
						scope.Interfaces = names
						if err := QuiesceBondStorage(context.Background(), dir, "change-3", scope, func(context.Context) error { return nil }); err != nil {
							t.Fatal(err)
						}
						if _, err := ApplyManagementNetworkAdmitted(context.Background(), dir, "change-3", admitUpdate); err != nil {
							t.Fatal(err)
						}
						if err := ManagementConnectivityForTests(dir); err != nil {
							t.Fatal(err)
						}
						if _, err := ConfirmManagementNetwork(dir, "change-3"); err != nil {
							t.Fatal(err)
						}
						if readFile(t, filepath.Join(dir, JournalDir, "child-2.json")) != failed {
							t.Fatal("explicit retry changed the failed predecessor")
						}
					}
				} else {
					if err := ManagementConnectivityForTests(dir); err != nil {
						t.Fatal(err)
					}
					if _, err := ConfirmManagementNetwork(dir, "change-2"); err != nil {
						t.Fatal(err)
					}
				}
			}
		})
	}
}
