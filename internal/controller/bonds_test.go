// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestBondCreateForwardsUnallocatedIntentAndReplaysExactly(t *testing.T) {
	l := newManagedLab(t)
	request := bondCreateAPIRequest{RequestID: "bond-1", ClusterID: l.cluster, Name: "Guest uplink", Mode: "active-backup", Bindings: []protocol.BondBinding{{HostID: l.host.HostID, MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}}}
	l.a.call("POST", "/api/v1/bonds", request, nil, 202)
	l.a.call("POST", "/api/v1/bonds", request, nil, 200)
	changed := request
	changed.Mode = "802.3ad"
	l.a.call("POST", "/api/v1/bonds", changed, nil, 409)
	commands := l.report().Commands
	if len(commands) != 1 || commands[0].Kind != "bond-create" || commands[0].Bond == nil {
		t.Fatalf("bond command not queued exactly once: %+v", commands)
	}
	command := commands[0]
	if command.Bond.Bond.ID != "" || command.Bond.Bond.Generation != 0 || command.Bond.Bond.Bindings[0].Device != "" || command.Bond.Bond.Bindings[0].MAC != "" || command.Bond.OperationID != command.OperationID || command.Bond.HostID != l.host.HostID {
		t.Fatalf("Controller allocated a Core-owned identity: %+v", command.Bond)
	}
	var pending []protocol.BondRegistration
	read(t, l.a.call("GET", "/api/v1/bonds", nil, nil, 200), &pending)
	if len(pending) != 1 || pending[0].OperationID != command.OperationID {
		t.Fatalf("missing request history: %+v", pending)
	}
	for _, mutate := range []func(*bondCreateAPIRequest){
		func(r *bondCreateAPIRequest) { r.Bindings[0].Device = "bond0" },
		func(r *bondCreateAPIRequest) { r.Bindings[0].MAC = "52:54:00:00:00:03" },
		func(r *bondCreateAPIRequest) { r.Bindings[0].Members[1] = r.Bindings[0].Members[0] },
		func(r *bondCreateAPIRequest) { r.Mode = "balance-rr" },
	} {
		invalid := request
		invalid.RequestID = "invalid-bond"
		invalid.Bindings = append([]protocol.BondBinding(nil), request.Bindings...)
		invalid.Bindings[0].Members = append([]protocol.BondMember(nil), request.Bindings[0].Members...)
		mutate(&invalid)
		l.a.call("POST", "/api/v1/bonds", invalid, nil, 400)
	}
}

func TestBondsAdoptCompleteMasterInventoryWithoutControllerRegistry(t *testing.T) {
	l := newManagedLab(t)
	bond := protocol.Bond{ID: "core-bond-1", ClusterID: l.cluster, Name: "Guest uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{{HostID: l.host.HostID, Device: "nb12345678", MAC: "52:54:00:00:00:03", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}}}
	managed := hostDefaults(l.host.HostID)
	managed.Bonds = []protocol.BondRegistration{{Bond: bond, OperationID: "core-create", Status: "succeeded", MemberAccess: []protocol.BondStatus{{BondID: bond.ID, HostID: l.host.HostID, Status: "succeeded", Health: "degraded", Usable: true}}}}
	l.seq++
	l.a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Capabilities: l.caps, Inventory: &protocol.Inventory{Hostname: "core", Managed: managed}})
	var adopted []protocol.BondRegistration
	read(t, l.a.call("GET", "/api/v1/bonds", nil, nil, 200), &adopted)
	if len(adopted) != 1 || adopted[0].Bond.ID != bond.ID || len(adopted[0].MemberAccess) != 1 || !adopted[0].MemberAccess[0].Usable || adopted[0].MemberAccess[0].Health != "degraded" {
		t.Fatalf("lost Core desired state or observation: %+v", adopted)
	}
	managed.Bonds[0].Tombstone = true
	managed.Bonds[0].Status = "needs_attention"
	l.seq++
	l.a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Capabilities: l.caps, Inventory: &protocol.Inventory{Hostname: "core", Managed: managed}})
	read(t, l.a.call("GET", "/api/v1/bonds", nil, nil, 200), &adopted)
	if len(adopted) != 1 || !adopted[0].Tombstone || adopted[0].Status != "needs_attention" {
		t.Fatalf("pending native removal was hidden: %+v", adopted)
	}
	managed.Bonds[0].Status = "succeeded"
	l.seq++
	l.a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Capabilities: l.caps, Inventory: &protocol.Inventory{Hostname: "core", Managed: managed}})
	read(t, l.a.call("GET", "/api/v1/bonds", nil, nil, 200), &adopted)
	if len(adopted) != 0 {
		t.Fatalf("completed removal remains active: %+v", adopted)
	}
}

func TestInlineBondNetworkIsOneUnallocatedCoreParent(t *testing.T) {
	l := newManagedLab(t)
	bond := protocol.Bond{Name: "Transport", Mode: "active-backup", Bindings: []protocol.BondBinding{{HostID: l.host.HostID, MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}}}
	body := registrationRequest{RequestID: "inline-1", ClusterID: l.cluster, HostID: l.host.HostID, Name: "Private segment", Kind: "private", Bond: &bond, Private: &protocol.PrivateNetwork{MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: l.host.HostID}}}}
	l.a.call("POST", "/api/v1/networks", body, nil, 202)
	l.a.call("POST", "/api/v1/networks", body, nil, 200)
	commands := l.report().Commands
	if len(commands) != 1 || commands[0].Kind != "bond-network-create" || commands[0].BondNetwork == nil || commands[0].Bond != nil || commands[0].Network != nil {
		t.Fatalf("compound intent was split into Controller orchestration: %+v", commands)
	}
	parent := commands[0].BondNetwork
	if parent.Bond.ID != "" || parent.Network.ID != "" || parent.Network.Private.VNI != 0 || parent.Bond.Bindings[0].Device != "" {
		t.Fatalf("Controller assigned Core identities: %+v", parent)
	}
	changed := body
	changed.Name = "Other network"
	l.a.call("POST", "/api/v1/networks", changed, nil, 409)
}

func TestInlineBondNetworkRejectsInvalidPrivateBindings(t *testing.T) {
	l := newManagedLab(t)
	bond := protocol.Bond{Name: "Transport", Mode: "active-backup", Bindings: []protocol.BondBinding{{HostID: l.host.HostID, MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}}}
	body := registrationRequest{RequestID: "inline-bad", ClusterID: l.cluster, HostID: l.host.HostID, Name: "Private segment", Kind: "private", Bond: &bond, Private: &protocol.PrivateNetwork{MTU: 1450}}
	l.a.call("POST", "/api/v1/networks", body, nil, 400)
}

func TestBondNetworkCancelUsesCurrentMastersAdoptedParent(t *testing.T) {
	l := newManagedLab(t)
	managed := hostDefaults(l.host.HostID)
	managed.BondNetworkOperations = []protocol.BondNetworkOperation{{OperationID: "parent-1", ClusterID: l.cluster, HostID: "former-master", Revision: 4, Stage: "waiting-for-transport-address", Status: "needs_attention", BondID: "retained-bond"}}
	l.seq++
	l.a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Capabilities: l.caps, Inventory: &protocol.Inventory{Hostname: "core", Managed: managed}})
	body := bondNetworkCancelAPIRequest{RequestID: "cancel-1", ClusterID: l.cluster, ExpectedRevision: 4}
	l.a.call("POST", "/api/v1/network-operations/parent-1/cancel", body, nil, 202)
	l.a.call("POST", "/api/v1/network-operations/parent-1/cancel", body, nil, 200)
	changed := body
	changed.ExpectedRevision = 5
	l.a.call("POST", "/api/v1/network-operations/parent-1/cancel", changed, nil, 409)
	l.a.call("POST", "/api/v1/network-operations/parent-2/cancel", body, nil, 409)
	commands := l.report().Commands
	if len(commands) != 1 || commands[0].Kind != "bond-network-cancel" || commands[0].BondNetworkCancel == nil || commands[0].BondNetworkCancel.ParentOperationID != "parent-1" || commands[0].BondNetworkCancel.ExpectedRevision != 4 || commands[0].OperationID != commands[0].BondNetworkCancel.OperationID {
		t.Fatalf("lost current parent cancellation identity: %+v", commands)
	}
}
