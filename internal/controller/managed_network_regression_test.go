// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestPrivateNetworkVMAdoptionWithoutPathVerification(t *testing.T) {
	for _, target := range []string{"master", "member"} {
		t.Run(target, func(t *testing.T) {
			l := newManagedLab(t)
			host, cert := l.host.HostID, l.cert
			if target == "member" {
				member := l.a.enroll(l.a.token(l.a.site(), ""), csr(t))
				host, cert = member.HostID, certificate(t, member.CertificatePEM)
				if _, err := l.a.c.db.Exec("UPDATE hosts SET cluster_id=? WHERE id=?", l.cluster, host); err != nil {
					t.Fatal(err)
				}
			}
			network := protocol.NetworkRegistration{ID: "private-existing", Name: "Private segment", Kind: "private", Source: "npb1234567890", Generation: 1, Private: &protocol.PrivateNetwork{VNI: 100, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: l.host.HostID, Interface: "br0", Address: "192.0.2.10"}, {HostID: host, Interface: "br0", Address: "192.0.2.11"}}}}
			if target == "master" {
				network.Private.Bindings = network.Private.Bindings[:1]
			}
			managed := hostDefaults(l.host.HostID)
			managed.Networks = append(managed.Networks, network)
			l.seq++
			l.a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Capabilities: l.caps, Inventory: &protocol.Inventory{Hostname: "core", Managed: managed}})
			spec := vmSpec(l.cluster, host, "existing guest", "host-iso", network.ID, "")
			spec.ID = "existing-guest"
			applied := hostDefaults(host)
			applied.VMs = []protocol.VMCreateSpec{spec}
			seq := uint64(1)
			if target == "master" {
				applied.Networks = managed.Networks
				l.seq++
				seq = l.seq
			}
			response := l.a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: seq, Capabilities: l.caps, Inventory: &protocol.Inventory{Hostname: "core", Managed: applied}})
			if len(response.Commands) != 0 {
				t.Fatalf("adoption dispatched commands: %+v", response.Commands)
			}
			var vms []managedAppliance
			read(t, l.a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
			if len(vms) != 1 || vms[0].ID != spec.ID || vms[0].HostID != host {
				t.Fatalf("existing VM not adopted: %+v", vms)
			}
			tx, err := l.a.c.db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err := l.a.c.readyNetworkForHost(tx, network.ID, l.cluster, host); err == nil {
				t.Fatal("adoption allowed placement without verified paths")
			}
		})
	}
}

func TestPrivateNetworkReadinessUsesLocalReportAge(t *testing.T) {
	for _, skew := range []time.Duration{-time.Hour, time.Hour} {
		t.Run(skew.String(), func(t *testing.T) {
			l := newManagedLab(t)
			observed := time.Now().UTC().Add(skew)
			expires := observed.Add(time.Minute)
			network := protocol.NetworkRegistration{ID: "private-skew", Name: "Private segment", Kind: "private", Source: "npb1234567890", Generation: 1, Private: &protocol.PrivateNetwork{VNI: 100, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: l.host.HostID, Interface: "br0", Address: "192.0.2.10"}}}, MemberAccess: []protocol.ClusterNetworkAccess{{NetworkID: "private-skew", HostID: l.host.HostID, Generation: 1, MembershipGeneration: 1, State: "ready", PolicyVerified: true, EndpointDigest: "digest", EffectiveMTU: 1450, ObservedAt: observed, ExpiresAt: &expires}}}
			managed := hostDefaults(l.host.HostID)
			managed.Membership = selfMembership(l.host.HostID, l.cluster)
			managed.Networks = append(managed.Networks, network)
			l.seq++
			l.a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Capabilities: l.caps, Inventory: &protocol.Inventory{ObservedAt: observed, Hostname: "core", Managed: managed}})
			tx, err := l.a.c.db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err := l.a.c.readyNetworkForHost(tx, network.ID, l.cluster, l.host.HostID); err != nil {
				t.Fatalf("fresh Core readiness rejected under clock skew: %v", err)
			}
			l.a.c.mu.Lock()
			l.a.c.membershipSeen[l.host.HostID] = time.Now().Add(-2 * l.a.c.cfg.StaleAfter)
			l.a.c.mu.Unlock()
			if _, err := l.a.c.readyNetworkForHost(tx, network.ID, l.cluster, l.host.HostID); err == nil {
				t.Fatal("stale local report admitted placement")
			}
			tx.Rollback()
			for _, state := range []string{"missing", "unknown", "invalid"} {
				managed.Networks = hostDefaults(l.host.HostID).Networks
				current := network
				current.MemberAccess = append([]protocol.ClusterNetworkAccess(nil), network.MemberAccess...)
				if state == "unknown" {
					current.MemberAccess[0].State = "unknown"
				} else if state == "invalid" {
					current.Source = "invalid source"
				}
				if state != "missing" {
					managed.Networks = append(managed.Networks, current)
				}
				l.seq++
				l.a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Capabilities: l.caps, Inventory: &protocol.Inventory{Hostname: "core", Managed: managed}})
				tx, err = l.a.c.db.Begin()
				if err != nil {
					t.Fatal(err)
				}
				_, err = l.a.c.readyNetworkForHost(tx, network.ID, l.cluster, l.host.HostID)
				tx.Rollback()
				if err == nil {
					t.Fatalf("fresh membership renewed %s network proof", state)
				}
			}
		})
	}
}

func TestVLANCanonicalPayloadReplayAndAdoptionConflict(t *testing.T) {
	for _, payloadKind := range []string{"raw", "canonical"} {
		t.Run(payloadKind, func(t *testing.T) {
			l := newManagedLab(t)
			request := registrationRequest{RequestID: "vlan-canonical", ClusterID: l.cluster, HostID: l.host.HostID, Name: " Servers ", Kind: "vlan", Uplink: "nex0", VLAN: 100}
			var network protocol.NetworkRegistration
			read(t, l.a.call("POST", "/api/v1/networks", request, nil, 201), &network)
			var saved string
			if err := l.a.c.db.QueryRow("SELECT payload FROM managed_resources WHERE id=?", network.ID).Scan(&saved); err != nil {
				t.Fatal(err)
			}
			var payload registrationRequest
			if json.Unmarshal([]byte(saved), &payload) != nil || payload.Source != network.Source || payload.Name != network.Name {
				t.Fatalf("stored VLAN lost its canonical source or name: %s", saved)
			}
			stored := request
			if payloadKind == "canonical" {
				stored.Source, stored.Name = network.Source, strings.TrimSpace(stored.Name)
			}
			raw, err := json.Marshal(stored)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := l.a.c.db.Exec("UPDATE managed_resources SET payload=? WHERE id=?", string(raw), network.ID); err != nil {
				t.Fatal(err)
			}
			var replay protocol.NetworkRegistration
			read(t, l.a.call("POST", "/api/v1/networks", request, nil, 200), &replay)
			if replay.ID != network.ID || replay.OperationID != network.OperationID {
				t.Fatal("replay changed resource identity")
			}
			changed := request
			changed.VLAN++
			l.a.call("POST", "/api/v1/networks", changed, nil, 409)
			managed := hostDefaults(l.host.HostID)
			duplicate := network
			duplicate.ID, duplicate.Kind, duplicate.Uplink, duplicate.VLAN = "duplicate-bridge", "bridge", "", 0
			managed.Networks = append(managed.Networks, duplicate)
			l.seq++
			l.a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Capabilities: l.caps, Inventory: &protocol.Inventory{Hostname: "core", Managed: managed}})
			var rows int
			if err := l.a.c.db.QueryRow("SELECT count(*) FROM managed_resources WHERE id=?", duplicate.ID).Scan(&rows); err != nil {
				t.Fatal(err)
			}
			if rows != 0 {
				t.Fatal("adoption ignored the registered VLAN bridge source")
			}
			var ops []protocol.Operation
			read(t, l.a.call("GET", "/api/v1/operations", nil, nil, 200), &ops)
			found := false
			for _, op := range ops {
				found = found || op.Status == "needs_attention" && strings.Contains(op.Error, "network ID or source already registered")
			}
			if !found {
				t.Fatalf("missing actionable adoption conflict: %+v", ops)
			}
		})
	}
}

func TestNICAdmissionRefusalIsPresentedAndReplayed(t *testing.T) {
	for _, kind := range []string{"create", "update"} {
		t.Run(kind, func(t *testing.T) {
			l := newManagedLab(t)
			spec := l.spec("guest")
			var created createdVM
			read(t, l.create("nic-refusal-create", spec, 202), &created)
			command := l.report().Commands[0]
			replay := func() protocol.Operation {
				var result createdVM
				read(t, l.create("nic-refusal-create", spec, 200), &result)
				return result.Operation
			}
			if kind == "update" {
				applied := *command.VM
				applied.NICs = append([]protocol.VMNIC(nil), applied.NICs...)
				applied.NICs[0].ID, applied.NICs[0].MAC = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "52:54:00:aa:bb:cc"
				l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: command.OperationID, Status: "succeeded"})
				next := applied
				next.NICs = append([]protocol.VMNIC(nil), applied.NICs...)
				next.NICs[0].MAC = "52:54:00:aa:bb:dd"
				l.update("nic-refusal-update", created.VMID, next, 202)
				commands := l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}).Commands
				if len(commands) != 1 {
					t.Fatalf("missing update: %+v", commands)
				}
				command = commands[0]
				replay = func() protocol.Operation {
					var result struct {
						Operation protocol.Operation `json:"operation"`
					}
					read(t, l.a.call("PUT", "/api/v1/vms/"+created.VMID, updateVMRequest{RequestID: "nic-refusal-update", VMCreateSpec: next}, nil, 200), &result)
					return result.Operation
				}
			}
			if !command.NormalizeNICs {
				t.Fatal("test did not request Core NIC admission")
			}
			reason := "network interface admission requires ready cluster members with interface identity support; upgrade Nex Core and retry with a new request_id"
			if response := l.report(protocol.Result{OperationID: command.OperationID, Status: "failed", Error: reason}); len(response.Commands) != 0 {
				t.Fatalf("refusal was redelivered: %+v", response.Commands)
			}
			op := replay()
			if op.ID != command.OperationID || op.Status != "failed" || op.Error != reason {
				t.Fatalf("replay lost Core refusal: %+v", op)
			}
			var operations []protocol.Operation
			read(t, l.a.call("GET", "/api/v1/operations", nil, nil, 200), &operations)
			found := false
			for _, operation := range operations {
				if operation.ID == command.OperationID {
					found = operation.Status == "failed" && operation.Error == reason
				}
			}
			if !found {
				t.Fatalf("operator could not see Core refusal: %+v", operations)
			}
			if response := l.report(); len(response.Commands) != 0 {
				t.Fatalf("failed request was retried: %+v", response.Commands)
			}
		})
	}
}
