// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import "testing"

func TestValidateSharedNetwork(t *testing.T) {
	base := func() NetworkRegistration {
		return NetworkRegistration{ID: "n", ClusterID: "c", HostID: "a", Name: "VLAN1", Kind: "shared", Source: "br0",
			Bridges: []HostBridge{{HostID: "a", Bridge: "br0"}, {HostID: "b", Bridge: "lan.1"}}}
	}
	if err := ValidateSharedNetwork(base()); err != nil {
		t.Fatal(err)
	}
	// A host the network leaves out still holds it, with no bridge of its own.
	excluded := base()
	excluded.HostID, excluded.Source = "c", ""
	if err := ValidateSharedNetwork(excluded); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*NetworkRegistration){
		"no hosts":        func(n *NetworkRegistration) { n.Bridges, n.Source = nil, "" },
		"two on one host": func(n *NetworkRegistration) { n.Bridges = append(n.Bridges, HostBridge{HostID: "a", Bridge: "br1"}) },
		"path bridge":     func(n *NetworkRegistration) { n.Bridges[1].Bridge = "../br0" },
		"long bridge":     func(n *NetworkRegistration) { n.Bridges[1].Bridge = "bridge0123456789" },
		"no host":         func(n *NetworkRegistration) { n.Bridges[1].HostID = "" },
		"other source":    func(n *NetworkRegistration) { n.Source = "br1" },
		"vlan":            func(n *NetworkRegistration) { n.VLAN = 1 },
		"mtu":             func(n *NetworkRegistration) { n.MTU = 9000 },
		"uplink":          func(n *NetworkRegistration) { n.Uplink = "eth0" },
	} {
		n := base()
		change(&n)
		if ValidateSharedNetwork(n) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestValidateSharedNetworkLifecycle(t *testing.T) {
	rows, mtu := []HostBridge{{HostID: "a", Bridge: "br0"}}, 9000
	base := ResourceLifecycleRequest{Resource: "network", Action: "update", ResourceID: "n", ClusterID: "c", HostID: "a", ExpectedGeneration: 1, Bridges: rows}
	if err := ValidateResourceLifecycle(base); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*ResourceLifecycleRequest){
		"empty list": func(v *ResourceLifecycleRequest) { v.Bridges = []HostBridge{} },
		"with mtu":   func(v *ResourceLifecycleRequest) { v.MTU = &mtu },
		"remove":     func(v *ResourceLifecycleRequest) { v.Action = "remove" },
		"map": func(v *ResourceLifecycleRequest) {
			v.Action, v.HostUplink = "map", &HostUplink{HostID: "b", Uplink: "eth0", Method: "manual"}
		},
		"media": func(v *ResourceLifecycleRequest) { v.Resource = "media" },
	} {
		v := base
		change(&v)
		if ValidateResourceLifecycle(v) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestBridgeObserved(t *testing.T) {
	var nics []NIC
	for bridge, ports := range map[string][]NIC{
		"br0": {{Name: "eth0", Kind: "physical"}}, "br1": {{Name: "vnet0", Kind: "virtual"}}, "br2": {{Name: "eth1.20", Kind: "vlan", Parent: "eth1"}}, "br-lab": {{Name: "bond0", Kind: "bond"}},
		"docker_gwbridge": {{Name: "eth2", Kind: "physical"}}, "br-0123456789ab": nil, "npb0123456789": {{Name: "eth3", Kind: "physical"}},
		"eth4v0": {{Name: "eth4", Kind: "physical"}}, "eth5v30": {{Name: "eth5.30", Kind: "vlan", Parent: "eth5"}}, "eth5v31": {{Name: "eth5.32", Kind: "vlan", Parent: "eth5"}},
	} {
		nics = append(nics, NIC{Name: bridge, Kind: "bridge"})
		for _, port := range ports {
			port.Master = bridge
			nics = append(nics, port)
		}
	}
	for bridge, want := range map[string]string{
		"br0": "", "br2": "", "br-lab": "", "eth5v31": "",
		"br1":             "bridge br1 on host node3 has no network card in it; choose another bridge",
		"eth0":            "host node3 has no bridge named eth0; choose a bridge it reports",
		"br9":             "host node3 has no bridge named br9; choose a bridge it reports",
		"docker_gwbridge": "bridge docker_gwbridge on host node3 belongs to Docker; choose another bridge",
		"br-0123456789ab": "bridge br-0123456789ab on host node3 belongs to Docker; choose another bridge",
		"npb0123456789":   "bridge npb0123456789 on host node3 was made by Nex for another network; choose another bridge",
		"eth4v0":          "bridge eth4v0 on host node3 was made by Nex for another network; choose another bridge",
		"eth5v30":         "bridge eth5v30 on host node3 was made by Nex for another network; choose another bridge",
	} {
		got := ""
		if err := BridgeObserved(nics, "node3", bridge); err != nil {
			got = err.Error()
		}
		if got != want {
			t.Errorf("%s: %q, want %q", bridge, got, want)
		}
	}
}
