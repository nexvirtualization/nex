// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"fmt"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestPrivateNetworkAttentionRemovalRelaysToCore(t *testing.T) {
	for _, status := range []string{"needs_attention", "failed"} {
		t.Run(status, func(t *testing.T) {
			l := newManagedLab(t)
			var network protocol.NetworkRegistration
			request := registrationRequest{RequestID: "private-create", ClusterID: l.cluster, HostID: l.host.HostID, Name: "Private segment", Kind: "private", Private: &protocol.PrivateNetwork{MTU: 1450}}
			read(t, l.a.call("POST", "/api/v1/networks", request, nil, 201), &network)
			l.report()
			l.report(protocol.Result{OperationID: network.OperationID, Status: status, Error: "authority confirmation unavailable"})
			body := resourceLifecycleAPIRequest{RequestID: "private-remove", ClusterID: l.cluster, ExpectedGeneration: 1}
			l.a.call("DELETE", "/api/v1/networks/"+network.ID, body, nil, 202)
			found := false
			for _, command := range l.report().Commands {
				found = found || command.Kind == "network-remove" && command.ResourceLifecycle != nil && command.ResourceLifecycle.ResourceID == network.ID
			}
			if !found || len(networks(l)) == 0 {
				t.Fatal("Controller must retain the network and relay cleanup to Core")
			}
		})
	}
}

func TestPrivateTransportMappingIsTypedAndAllowsMaster(t *testing.T) {
	l := newManagedLab(t)
	settings := protocol.PrivateNetwork{VNI: 100, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: l.host.HostID, Interface: "br0", Address: "192.0.2.10"}}}
	network := protocol.NetworkRegistration{ID: "core-private", ClusterID: l.cluster, HostID: l.host.HostID, Name: "Private segment", Kind: "private", Source: "npb1234567890", Private: &settings, Generation: 1, OperationID: "core-network-create", Status: "succeeded"}
	managed := hostDefaults(l.host.HostID)
	managed.Networks = append(managed.Networks, network)
	l.seq++
	l.a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Capabilities: l.caps, Inventory: &protocol.Inventory{Hostname: "core", Managed: managed}})
	var adopted []protocol.NetworkRegistration
	read(t, l.a.call("GET", "/api/v1/networks", nil, nil, 200), &adopted)
	found := false
	for _, entry := range adopted {
		if entry.ID == network.ID {
			found = entry.Private != nil && entry.Private.VNI == 100 && entry.Private.Bindings[0].Address == "192.0.2.10"
		}
	}
	if !found {
		t.Fatal("fresh Controller did not adopt the Core-owned private network and exact transport")
	}
	body := resourceLifecycleAPIRequest{RequestID: "map-private-master", ClusterID: l.cluster, ExpectedGeneration: 1, PrivateBinding: &protocol.PrivateBinding{Interface: "br0", Address: "192.0.2.11"}}
	path := fmt.Sprintf("/api/v1/networks/%s/host-transports/%s", network.ID, l.host.HostID)
	l.a.call("PUT", path, body, nil, 202)
	l.a.call("PUT", path, body, nil, 200)
	l.a.call("PUT", "/api/v1/networks/"+network.ID+"/host-transports/another-host", body, nil, 409)
	l.a.call("PUT", "/api/v1/networks/"+network.ID+"/host-uplinks/"+l.host.HostID, body, nil, 400)
	forged := body
	forged.RequestID = "forged-private-map"
	forged.PrivateBinding = &protocol.PrivateBinding{HostID: "another-host", Interface: "br0", Address: "192.0.2.11"}
	l.a.call("PUT", path, forged, nil, 400)
	commands := l.report().Commands
	found = false
	for _, command := range commands {
		if command.Kind == "network-map" {
			binding := command.ResourceLifecycle.PrivateBinding
			found = binding != nil && binding.HostID == l.host.HostID && binding.Address == "192.0.2.11" && command.ResourceLifecycle.HostUplink == nil
		}
	}
	if !found {
		t.Fatal("Controller did not forward the typed, explicitly targeted transport map")
	}
}

func TestPrivateNetworkRegistrationForwardsUnallocatedRequest(t *testing.T) {
	l := newManagedLab(t)
	request := registrationRequest{RequestID: "private-1", ClusterID: l.cluster, HostID: l.host.HostID, Name: "Private segment", Kind: "private", Private: &protocol.PrivateNetwork{MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: l.host.HostID, Interface: "br0", Address: "192.0.2.10"}}}}
	var created, retry protocol.NetworkRegistration
	read(t, l.a.call("POST", "/api/v1/networks", request, nil, 201), &created)
	read(t, l.a.call("POST", "/api/v1/networks", request, nil, 200), &retry)
	if created.ID == "" || created.ID != retry.ID || created.OperationID != retry.OperationID || created.Source != "" || created.Private == nil || created.Private.VNI != 0 || created.Generation != 1 {
		t.Fatalf("request was allocated in Controller or replay changed identity: %+v %+v", created, retry)
	}
	changed := request
	changed.Name = "Changed segment"
	l.a.call("POST", "/api/v1/networks", changed, nil, 409)
	for _, mutate := range []func(*registrationRequest){
		func(r *registrationRequest) { r.Private.VNI = 10 },
		func(r *registrationRequest) { r.Uplink = "nex0" },
		func(r *registrationRequest) { r.Source = "br0" },
		func(r *registrationRequest) { r.Kind = "vlan" },
	} {
		invalid := request
		settings := *request.Private
		invalid.Private = &settings
		mutate(&invalid)
		l.a.call("POST", "/api/v1/networks", invalid, nil, 400)
	}
}

func TestPrivateNetworkReadinessIncludesMasterAndFreshGenerations(t *testing.T) {
	now := time.Now().UTC()
	expires := now.Add(time.Minute)
	access := protocol.ClusterNetworkAccess{NetworkID: "net-1", HostID: "master", Generation: 2, MembershipGeneration: 3, State: "ready", PolicyVerified: true, EndpointDigest: "digest", EffectiveMTU: 1450, ObservedAt: now, ExpiresAt: &expires}
	network := protocol.NetworkRegistration{ID: "net-1", HostID: "master", Kind: "private", Generation: 2, Private: &protocol.PrivateNetwork{MTU: 1450}, MemberAccess: []protocol.ClusterNetworkAccess{access}}
	if !privateNetworkReady(network, "master", 3, 0, time.Minute) {
		t.Fatal("master's verified private access refused")
	}
	for name, mutate := range map[string]func(*protocol.ClusterNetworkAccess){
		"missing policy": func(a *protocol.ClusterNetworkAccess) { a.PolicyVerified = false },
		"old desired":    func(a *protocol.ClusterNetworkAccess) { a.Generation-- },
		"old membership": func(a *protocol.ClusterNetworkAccess) { a.MembershipGeneration-- },
		"no observation": func(a *protocol.ClusterNetworkAccess) { a.ObservedAt = time.Time{} },
		"unknown":        func(a *protocol.ClusterNetworkAccess) { a.State = "unknown" },
		"no expiry":      func(a *protocol.ClusterNetworkAccess) { a.ExpiresAt = nil },
		"expired":        func(a *protocol.ClusterNetworkAccess) { a.ExpiresAt = &now },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := access
			mutate(&invalid)
			network.MemberAccess = []protocol.ClusterNetworkAccess{invalid}
			if privateNetworkReady(network, "master", 3, 0, time.Minute) {
				t.Fatal("private readiness accepted without current Core evidence")
			}
		})
	}
}
