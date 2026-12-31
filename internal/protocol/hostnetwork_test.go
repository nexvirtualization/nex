// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestManagementNetworkRequestValid(t *testing.T) {
	nic := ManagementNIC{Name: "nex0", MAC: "52:54:00:12:34:56", Mode: "static", Address: "192.0.2.10/24", Gateway: "192.0.2.1", Management: true}
	stage := ManagementNetworkRequest{OperationID: "op-1", HostID: "host-1", Action: "stage", Spec: ManagementNetworkSpec{Interfaces: []ManagementNIC{nic}}, WindowSeconds: 600}
	if err := stage.Valid(); err != nil {
		t.Fatalf("a well-formed stage was refused: %v", err)
	}
	// Staging may repeat its own id, which is the change it creates, and nothing else.
	stage.ChangeID = stage.OperationID
	if err := stage.Valid(); err != nil {
		t.Fatalf("a stage naming its own change was refused: %v", err)
	}
	apply := ManagementNetworkRequest{OperationID: "op-1", HostID: "host-1", Action: "apply", ChangeID: "staged-2", Confirmation: "core1.example.test"}
	if err := apply.Valid(); err != nil {
		t.Fatalf("a well-formed apply was refused: %v", err)
	}
	for _, action := range []string{"confirm", "cancel"} {
		if err := (ManagementNetworkRequest{OperationID: "op-1", HostID: "host-1", Action: action, ChangeID: "staged-2"}).Valid(); err != nil {
			t.Fatalf("%s was refused: %v", action, err)
		}
	}
	for name, bad := range map[string]ManagementNetworkRequest{
		"no operation":      {HostID: "host-1", Action: "confirm", ChangeID: "staged-2"},
		"long operation":    {OperationID: strings.Repeat("o", 129), HostID: "host-1", Action: "confirm", ChangeID: "staged-2"},
		"no host":           {OperationID: "op-1", Action: "confirm", ChangeID: "staged-2"},
		"unknown action":    {OperationID: "op-1", HostID: "host-1", Action: "restart"},
		"empty action":      {OperationID: "op-1", HostID: "host-1"},
		"stage without NIC": {OperationID: "op-1", HostID: "host-1", Action: "stage"},
		"stage with too many NICs": {OperationID: "op-1", HostID: "host-1", Action: "stage",
			Spec: ManagementNetworkSpec{Interfaces: make([]ManagementNIC, 65)}},
		"stage with too much DNS": {OperationID: "op-1", HostID: "host-1", Action: "stage",
			Spec: ManagementNetworkSpec{Interfaces: []ManagementNIC{nic}, DNS: make([]string, 9)}},
		"apply without confirmation": {OperationID: "op-1", HostID: "host-1", Action: "apply", ChangeID: "staged-2"},
		"negative window":            {OperationID: "op-1", HostID: "host-1", Action: "confirm", ChangeID: "staged-2", WindowSeconds: -1},
		"absurd window":              {OperationID: "op-1", HostID: "host-1", Action: "confirm", ChangeID: "staged-2", WindowSeconds: 3601},
		// Every step after staging must name the change it acts on: Core matches it against
		// the staged record, and the command's own id is a different, per-command identity.
		"apply naming no change":   {OperationID: "op-1", HostID: "host-1", Action: "apply", Confirmation: "core1.example.test"},
		"confirm naming no change": {OperationID: "op-1", HostID: "host-1", Action: "confirm"},
		"cancel naming no change":  {OperationID: "op-1", HostID: "host-1", Action: "cancel"},
		"long change":              {OperationID: "op-1", HostID: "host-1", Action: "cancel", ChangeID: strings.Repeat("c", 129)},
		"stage naming another change": {OperationID: "op-1", HostID: "host-1", Action: "stage", ChangeID: "staged-2",
			Spec: ManagementNetworkSpec{Interfaces: []ManagementNIC{nic}}},
	} {
		if err := bad.Valid(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestNetworkAuthoritySectionsCannotBeDroppedOrRewritten(t *testing.T) {
	r := replicaFixture(t)
	r.Bonds = []BondRegistration{{Bond: Bond{ID: "bond-1"}}}
	r.PrivateVNIReservations = []PrivateVNIReservation{{NetworkID: "network-1", OperationID: "operation-1", VNI: 42}}
	r.BondNetworkOperations = json.RawMessage(`[{"operation_id":"parent-1"}]`)
	var err error
	r.Sections, err = r.SectionDigests()
	if err != nil {
		t.Fatal(err)
	}
	if err := r.VerifySections(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*ClusterAuthorityReplica){
		"dropped bonds":       func(r *ClusterAuthorityReplica) { r.Bonds = nil },
		"dropped allocations": func(r *ClusterAuthorityReplica) { r.PrivateVNIReservations = nil },
		"dropped parents":     func(r *ClusterAuthorityReplica) { r.BondNetworkOperations = nil },
		"rewritten parent": func(r *ClusterAuthorityReplica) {
			r.BondNetworkOperations = json.RawMessage(`[{"operation_id":"parent-2"}]`)
		},
		"rewritten allocation": func(r *ClusterAuthorityReplica) {
			r.PrivateVNIReservations = []PrivateVNIReservation{{NetworkID: "network-1", OperationID: "operation-1", VNI: 43}}
		},
		"rewritten bond": func(r *ClusterAuthorityReplica) {
			r.Bonds = []BondRegistration{{Bond: Bond{ID: "bond-2"}}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := r
			mutate(&changed)
			if err := changed.VerifySections(); err == nil {
				t.Fatal("accepted incomplete or changed network authority")
			}
		})
	}
}

func TestBondNetworkAuthoritySectionRoundTrip(t *testing.T) {
	for _, raw := range []json.RawMessage{nil, json.RawMessage(`[]`), json.RawMessage(`[{"operation_id":"parent-1"}]`)} {
		r := replicaFixture(t)
		r.BondNetworkOperations = raw
		var err error
		r.Sections, err = r.SectionDigests()
		if err != nil {
			t.Fatal(err)
		}
		before, err := r.ContentDigest()
		if err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var decoded ClusterAuthorityReplica
		if err := json.Unmarshal(body, &decoded); err != nil {
			t.Fatal(err)
		}
		after, err := decoded.ContentDigest()
		if err != nil || before != after || decoded.VerifySections() != nil {
			t.Fatalf("parent authority changed on wire: %v", err)
		}
	}
}

func TestNetworkAuthorityOptionalSectionsRoundTrip(t *testing.T) {
	for _, test := range []struct {
		name         string
		bonds        []BondRegistration
		reservations []PrivateVNIReservation
	}{
		{"nil", nil, nil},
		{"empty", []BondRegistration{}, []PrivateVNIReservation{}},
		{"nonempty", []BondRegistration{{Bond: Bond{ID: "bond-1"}}}, []PrivateVNIReservation{{NetworkID: "net-1", OperationID: "op-1", VNI: 7}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			original := replicaFixture(t)
			original.Bonds, original.PrivateVNIReservations = test.bonds, test.reservations
			var err error
			original.Sections, err = original.SectionDigests()
			if err != nil {
				t.Fatal(err)
			}
			before, err := original.ContentDigest()
			if err != nil {
				t.Fatal(err)
			}
			wire, err := json.Marshal(original)
			if err != nil {
				t.Fatal(err)
			}
			var decoded ClusterAuthorityReplica
			if err := json.Unmarshal(wire, &decoded); err != nil {
				t.Fatal(err)
			}
			if err := decoded.VerifySections(); err != nil {
				t.Fatal(err)
			}
			after, err := decoded.ContentDigest()
			if err != nil || before != after {
				t.Fatalf("digest changed on wire: %v", err)
			}
		})
	}
}

func TestVMNICClaimsEqual(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		previous := validSpec()
		previous.NICs = []VMNIC{
			{ID: "nic-a", NetworkID: "network-a", Model: "virtio"},
			{ID: "nic-b", NetworkID: "network-b", Model: "virtio", MAC: "52:54:00:12:34:56"},
		}
		if legacy {
			for index := range previous.NICs {
				previous.NICs[index].ID = ""
			}
		}
		for name, test := range map[string]struct {
			mutate func(*VMCreateSpec)
			equal  bool
		}{
			"unchanged": {func(next *VMCreateSpec) {}, true},
			"checksum enabled": {func(next *VMCreateSpec) {
				next.NICs[0].DisableRXChecksumOffload = true
			}, true},
			"adapter settings": {func(next *VMCreateSpec) {
				next.NICs[0].Model, next.NICs[0].MTU = "e1000", 9000
			}, true},
			"other VM settings": {func(next *VMCreateSpec) {
				next.Name, next.Revision, next.CPU.Count = "renamed", 2, 8
			}, true},
			"explicit derived MAC": {func(next *VMCreateSpec) {
				next.NICs[0].MAC = NICMAC(previous.ID, 0, previous.NICs[0])
			}, true},
			"VM identity": {func(next *VMCreateSpec) { next.ID = "other-vm" }, false},
			"cluster":     {func(next *VMCreateSpec) { next.ClusterID = "other-cluster" }, false},
			"owner":       {func(next *VMCreateSpec) { next.HostID = "other-host" }, false},
			"NIC identity": {func(next *VMCreateSpec) {
				next.NICs[0].ID = "new-nic"
			}, false},
			"network": {func(next *VMCreateSpec) { next.NICs[0].NetworkID = "other-network" }, false},
			"MAC":     {func(next *VMCreateSpec) { next.NICs[0].MAC = "52:54:00:65:43:21" }, false},
			"remove":  {func(next *VMCreateSpec) { next.NICs = next.NICs[:1] }, false},
			"add":     {func(next *VMCreateSpec) { next.NICs = append(next.NICs, VMNIC{}) }, false},
			"reorder": {func(next *VMCreateSpec) { next.NICs[0], next.NICs[1] = next.NICs[1], next.NICs[0] }, false},
		} {
			t.Run(name+map[bool]string{false: "/identified", true: "/legacy"}[legacy], func(t *testing.T) {
				next := previous
				next.NICs = append([]VMNIC(nil), previous.NICs...)
				test.mutate(&next)
				if VMNICClaimsEqual(previous, next) != test.equal || VMNICClaimsEqual(next, previous) != test.equal {
					t.Fatalf("legacy=%v: claim equality should be %v", legacy, test.equal)
				}
				if legacy && (previous.NICs[0].ID != "" || previous.NICs[1].ID != "") {
					t.Fatal("claim comparison initialized legacy identities")
				}
			})
		}
	}
	empty := validSpec()
	empty.NICs = nil
	next := empty
	next.NICs = []VMNIC{}
	if !VMNICClaimsEqual(empty, next) {
		t.Fatal("nil and empty NIC lists should have equal claims")
	}
}

func TestNICChecksumValidationAndDefaults(t *testing.T) {
	for _, model := range NICModels {
		for _, disabled := range []bool{false, true} {
			v := validSpec()
			v.NICs[0].Model, v.NICs[0].DisableRXChecksumOffload = model, disabled
			if err := ValidateVMSpec(v); (err == nil) != (!disabled || model == "virtio") {
				t.Fatalf("%s disabled=%v: %v", model, disabled, err)
			}
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), "disable_rx_checksum_offload") != disabled {
				t.Fatalf("default not omitted: %s", b)
			}
			var restored VMCreateSpec
			if err := json.Unmarshal(b, &restored); err != nil {
				t.Fatal(err)
			}
			if restored.NICs[0].DisableRXChecksumOffload != disabled {
				t.Fatal("policy lost in round trip")
			}
		}
	}
	var legacy VMNIC
	if err := json.Unmarshal([]byte(`{"network_id":"n","model":"virtio"}`), &legacy); err != nil || legacy.DisableRXChecksumOffload {
		t.Fatalf("legacy default: %+v %v", legacy, err)
	}
}

func TestNICChecksumNeedsStopBothDirections(t *testing.T) {
	for _, identity := range []bool{false, true} {
		for _, disabled := range []bool{false, true} {
			cur := validSpec()
			cur.NICs[0].MAC = "52:54:00:12:34:56"
			if identity {
				cur.NICs[0].ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
			}
			cur.NICs[0].DisableRXChecksumOffload = disabled
			next := cur
			next.NICs = append([]VMNIC(nil), cur.NICs...)
			if changes, err := NeedsStop(cur, next); err != nil || len(changes) != 0 {
				t.Fatalf("unchanged policy: %v %v", changes, err)
			}
			next.NICs[0].DisableRXChecksumOffload = !disabled
			if changes, err := NeedsStop(cur, next); err != nil || len(changes) != 1 {
				t.Fatalf("identity=%v disabled=%v: %v %v", identity, disabled, changes, err)
			}
		}
	}
}

func TestNICChecksumHotAddRequiresStopOnlyForDisabledPolicy(t *testing.T) {
	cur := validSpec()
	for _, disabled := range []bool{false, true} {
		next := cur
		next.NICs = append(append([]VMNIC(nil), cur.NICs...), VMNIC{NetworkID: "n", Model: "virtio", MAC: "52:54:00:12:34:56", DisableRXChecksumOffload: disabled})
		changes, err := NeedsStop(cur, next)
		if err != nil || (len(changes) > 0) != disabled {
			t.Fatalf("hot add disabled=%v: %v %v", disabled, changes, err)
		}
	}
}

func TestNeedsStopMatchesNICByID(t *testing.T) {
	cur := VMCreateSpec{NICs: []VMNIC{{ID: "one", MAC: "52:54:00:00:00:01", NetworkID: "n", Model: "virtio"}, {ID: "two", MAC: "52:54:00:00:00:02", NetworkID: "n", Model: "virtio"}}}
	next := cur
	next.NICs = []VMNIC{cur.NICs[1], cur.NICs[0]}
	if stops, err := NeedsStop(cur, next); err != nil || len(stops) != 0 {
		t.Fatalf("reorder requires stop: %v, %v", stops, err)
	}
	next.NICs[0].MAC = "52:54:00:00:00:03"
	if stops, err := NeedsStop(cur, next); err != nil || len(stops) != 1 {
		t.Fatalf("MAC change did not require stop: %v, %v", stops, err)
	}
	next.NICs[1].ID = next.NICs[0].ID
	if _, err := NeedsStop(cur, next); err == nil {
		t.Fatal("accepted duplicate identity")
	}
}

func TestValidatePrivateNetwork(t *testing.T) {
	valid := PrivateNetwork{VNI: 1, MTU: 1450, Bindings: []PrivateBinding{
		{HostID: "host-a", Interface: "eth0", Address: "192.0.2.1"},
		{HostID: "host-b", Interface: "bond0.10", Address: "192.0.2.2"},
	}}
	if err := ValidatePrivateNetwork(valid); err != nil {
		t.Fatal(err)
	}
	tests := map[string]func(*PrivateNetwork){
		"zero VNI":        func(n *PrivateNetwork) { n.VNI = 0 },
		"oversize VNI":    func(n *PrivateNetwork) { n.VNI = 1 << 24 },
		"invalid MTU":     func(n *PrivateNetwork) { n.MTU = 1279 },
		"duplicate host":  func(n *PrivateNetwork) { n.Bindings[1].HostID = n.Bindings[0].HostID },
		"duplicate IP":    func(n *PrivateNetwork) { n.Bindings[1].Address = n.Bindings[0].Address },
		"mixed family":    func(n *PrivateNetwork) { n.Bindings[1].Address = "2001:db8::1" },
		"invalid address": func(n *PrivateNetwork) { n.Bindings[0].Address = "example.com" },
		"bad interface":   func(n *PrivateNetwork) { n.Bindings[0].Interface = "bad interface" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			n := valid
			n.Bindings = append([]PrivateBinding(nil), valid.Bindings...)
			mutate(&n)
			if ValidatePrivateNetwork(n) == nil {
				t.Fatal("invalid private network accepted")
			}
		})
	}
	valid.Bindings = nil
	if err := ValidatePrivateNetwork(valid); err != nil {
		t.Fatalf("empty peer set: %v", err)
	}
}

func TestPrivateNetworkMapShape(t *testing.T) {
	request := ResourceLifecycleRequest{Resource: "network", Action: "map", ResourceID: "net-1", ClusterID: "cluster-1", HostID: "host-1", ExpectedGeneration: 1, PrivateBinding: &PrivateBinding{HostID: "host-1", Interface: "eth0", Address: "192.0.2.1"}}
	if err := ValidateResourceLifecycle(request); err != nil {
		t.Fatal(err)
	}
	request.HostUplink = &HostUplink{HostID: "host-1", Uplink: "eth0", Method: "manual"}
	if err := ValidateResourceLifecycle(request); err == nil {
		t.Fatal("mixed map accepted")
	}
	request.HostUplink = nil
	request.PrivateBinding = &PrivateBinding{HostID: "host-1"}
	if err := ValidateResourceLifecycle(request); err != nil {
		t.Fatal(err)
	}
	request.PrivateBinding.BondID = "bond-1"
	if err := ValidateResourceLifecycle(request); err == nil {
		t.Fatal("incomplete clear accepted")
	}
}
