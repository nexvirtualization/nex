// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestClusterHostPowerRelayAndProjection(t *testing.T) {
	l := newDrainLab(t)
	memberPath := "/api/v1/clusters/" + l.master.cluster + "/members"
	path := memberPath + "/" + l.member.id + "/power"
	l.a.call("POST", path, map[string]any{"request_id": "power-0001", "action": "force-reboot", "confirmed_host_id": l.master.id}, nil, 400)
	body := map[string]any{"request_id": "power-0001", "action": "force-reboot", "confirmed_host_id": l.member.id}
	l.send(&l.master, nil)
	l.send(&l.member, nil)
	resp := httptest.NewRecorder()
	l.a.c.Handler().ServeHTTP(resp, httptest.NewRequest("POST", path, nil))
	if resp.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated power = %d", resp.Code)
	}
	noCSRF := *l.a
	noCSRF.csrf = ""
	noCSRF.call("POST", path, body, nil, 403)
	var accepted struct {
		Operation protocol.Operation `json:"operation"`
	}
	body["power_expires_at"] = "2099-01-01T00:00:00Z"
	l.a.call("POST", path, body, nil, 400)
	delete(body, "power_expires_at")
	before := time.Now()
	read(t, l.a.call("POST", path, body, nil, 202), &accepted)
	after := time.Now()
	if commands := l.send(&l.member, nil).Commands; len(commands) != 0 {
		t.Fatalf("target received a Controller command: %+v", commands)
	}
	commands := l.send(&l.master, nil).Commands
	if len(commands) != 1 || commands[0].Kind != "cluster-host-power" || commands[0].Cluster.Valid() != nil ||
		commands[0].Cluster.Power.ConfirmedHostID != l.member.id {
		t.Fatalf("unbound master command: %+v", commands)
	}
	expiresAt := commands[0].Cluster.PowerExpiresAt
	if expiresAt.Before(before.Add(protocol.HostPowerAdmissionWindow)) || expiresAt.After(after.Add(protocol.HostPowerAdmissionWindow)) {
		t.Fatalf("admission expiry %v was not set at original request time", expiresAt)
	}
	var replay struct {
		Operation protocol.Operation `json:"operation"`
	}
	read(t, l.a.call("POST", path, body, nil, 200), &replay)
	if replay.Operation.ID != accepted.Operation.ID {
		t.Fatal("retry did not return the original command")
	}
	commands = l.send(&l.master, nil).Commands
	if len(commands) != 1 || commands[0].OperationID != accepted.Operation.ID || !commands[0].Cluster.PowerExpiresAt.Equal(expiresAt) {
		t.Fatalf("retry or redelivery changed the stored command: %+v", commands)
	}
	body["action"] = "shutdown"
	l.a.call("POST", path, body, nil, 409)
	l.send(&l.master, func(r *protocol.ReportRequest) {
		for i := range r.Inventory.Managed.Membership.Members {
			m := &r.Inventory.Managed.Membership.Members[i]
			if m.HostID == l.member.id {
				m.Power = &protocol.HostPower{ID: "imported-001", RequestID: "another-controller", Stage: "waiting", BootID: "boot-1",
					Request: protocol.HostPowerRequest{Action: "shutdown", ConfirmedHostID: m.HostID}}
			}
		}
	})
	var report clusterMembersView
	read(t, l.a.call("GET", memberPath, nil, nil, 200), &report)
	for _, member := range report.Members {
		if member.HostID == l.member.id {
			if member.Power == nil || member.Power.ID != "imported-001" {
				t.Fatalf("the master's durable request was not projected: %+v", member)
			}
			return
		}
	}
	t.Fatal("missing cluster member")
}
