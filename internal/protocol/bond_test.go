// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import "testing"

func TestBondValid(t *testing.T) {
	b := Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []BondBinding{{
		HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500,
		Members: []BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}},
	}}}
	if err := b.Valid(); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		mutate func(*Bond)
	}{
		{"mode", func(b *Bond) { b.Mode = "balance-rr" }},
		{"resource name", func(b *Bond) { b.Name = "wrong/name" }},
		{"long interface", func(b *Bond) { b.Bindings[0].Device = "abcdefghijklmnop" }},
		{"one member", func(b *Bond) { b.Bindings[0].Members = b.Bindings[0].Members[:1] }},
		{"duplicate member", func(b *Bond) { b.Bindings[0].Members[1].Name = "nex0" }},
		{"duplicate identity", func(b *Bond) { b.Bindings[0].Members[1].PermanentMAC = "52:54:00:00:00:01" }},
		{"multicast MAC", func(b *Bond) { b.Bindings[0].MAC = "01:00:00:00:00:01" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			copy := b
			copy.Bindings = append([]BondBinding(nil), b.Bindings...)
			copy.Bindings[0].Members = append([]BondMember(nil), b.Bindings[0].Members...)
			tt.mutate(&copy)
			if err := copy.Valid(); err == nil {
				t.Fatal("invalid bond accepted")
			}
		})
	}
}

func TestBondRequestGeneration(t *testing.T) {
	b := Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "802.3ad", Generation: 1, Bindings: []BondBinding{{
		HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500,
		Members: []BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}},
	}}}
	r := BondRequest{OperationID: "op-1", HostID: "host-1", Action: "create", Bond: b}
	if err := r.Valid(); err != nil {
		t.Fatal(err)
	}
	r.Action, r.ExpectedGeneration, r.Bond.Generation = "update", 1, 2
	if err := r.Valid(); err != nil {
		t.Fatal(err)
	}
	r.Bond.Generation = 3
	if err := r.Valid(); err == nil {
		t.Fatal("stale generation accepted")
	}
}

func TestBondCreateIntentRequiresUnallocatedValidBindings(t *testing.T) {
	b := Bond{ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Bindings: []BondBinding{{
		HostID: "host-1", MTU: 1500, Members: []BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}},
	}}}
	if err := ValidateBondCreateIntent(b); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Bond){
		func(b *Bond) { b.ID = "forged" },
		func(b *Bond) { b.Bindings[0].Device = "bond0" },
		func(b *Bond) { b.Bindings[0].MAC = "02:00:00:00:00:01" },
		func(b *Bond) { b.Bindings[0].Members[1].PermanentMAC = b.Bindings[0].Members[0].PermanentMAC },
	} {
		copy := b
		copy.Bindings = append([]BondBinding(nil), b.Bindings...)
		copy.Bindings[0].Members = append([]BondMember(nil), b.Bindings[0].Members...)
		mutate(&copy)
		if err := ValidateBondCreateIntent(copy); err == nil {
			t.Fatal("invalid intent accepted")
		}
	}
}

func TestBondNetworkParentRequiresExplicitTransportResume(t *testing.T) {
	bond := Bond{ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Bindings: []BondBinding{{HostID: "host-1", MTU: 1500, Members: []BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}}}
	parent := BondNetworkRequest{OperationID: "parent-1", ClusterID: "cluster-1", HostID: "host-1", Bond: bond, Network: NetworkRegistration{ClusterID: "cluster-1", HostID: "host-1", Name: "Private", Kind: "private", Private: &PrivateNetwork{MTU: 1450, Bindings: []PrivateBinding{{HostID: "host-1"}}}}}
	if err := parent.Valid(); err != nil {
		t.Fatal(err)
	}
	resume := BondNetworkResumeRequest{OperationID: "resume-1", ParentOperationID: parent.OperationID, ClusterID: parent.ClusterID, ExpectedRevision: 1, Bindings: []PrivateBinding{{HostID: "host-1", Interface: "bond0", Address: "192.0.2.10", BondID: "bond-1"}}}
	if err := resume.Valid(); err != nil {
		t.Fatal(err)
	}
	resume.Bindings[0].Address = ""
	if err := resume.Valid(); err == nil {
		t.Fatal("missing endpoint accepted")
	}
}
