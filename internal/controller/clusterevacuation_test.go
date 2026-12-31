// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func newEvacuationLab(t *testing.T) *joinLab {
	t.Helper()
	l := newDrainLab(t)
	l.send(&l.master, nil)
	return l
}

func (l *joinLab) evacuationPath(suffix string) string {
	return "/api/v1/clusters/" + l.master.cluster + "/members/" + l.member.id + "/evacuation" + suffix
}

func (l *joinLab) brokered(path string, answer func(protocol.ClusterRequest) protocol.ClusterResult) *httptest.ResponseRecorder {
	l.t.Helper()
	return l.broker(l.a, &l.master, "POST", path, nil, answer)
}

// The command goes to the master, names the evacuated host, carries no membership, and replays.
func TestClusterEvacuationCommandGoesToTheMaster(t *testing.T) {
	l := newEvacuationLab(t)
	var accepted struct {
		HostID    string             `json:"host_id"`
		Action    string             `json:"action"`
		Operation protocol.Operation `json:"operation"`
	}
	read(t, l.a.call("POST", l.evacuationPath(""), map[string]any{"request_id": "evac-1", "action": "evacuate"}, nil, 202), &accepted)
	if accepted.HostID != l.member.id || accepted.Action != "evacuate" || accepted.Operation.Kind != "cluster-evacuate" || accepted.Operation.HostID != l.master.id {
		t.Fatalf("unexpected acceptance: %+v", accepted)
	}
	if commands := l.send(&l.member, nil).Commands; len(commands) != 0 {
		t.Fatalf("the evacuated host was sent the command: %+v", commands)
	}
	commands := l.send(&l.master, nil).Commands
	if len(commands) != 1 || commands[0].Kind != "cluster-evacuate" || commands[0].Cluster == nil {
		t.Fatalf("master did not receive the command: %+v", commands)
	}
	cmd := commands[0].Cluster
	if cmd.Action != "evacuate" || cmd.MemberHostID != l.member.id || cmd.Evacuation == nil || cmd.Evacuation.Action != "evacuate" || cmd.Evacuation.ExitMaintenance {
		t.Fatalf("unexpected command: %+v", cmd)
	}
	if cmd.Membership.MasterHostID != l.master.id || cmd.Membership.ClusterID != "" || cmd.Membership.Members != nil {
		t.Fatalf("Controller composed a membership: %+v", cmd.Membership)
	}
	if err := cmd.Valid(); err != nil {
		t.Fatalf("delivered command is invalid: %v", err)
	}
	var replay struct {
		Operation protocol.Operation `json:"operation"`
	}
	read(t, l.a.call("POST", l.evacuationPath(""), map[string]any{"request_id": "evac-1", "action": "evacuate"}, nil, 200), &replay)
	if replay.Operation.ID != accepted.Operation.ID {
		t.Fatalf("exact retry did not replay: %+v", replay)
	}
	l.a.call("POST", l.evacuationPath(""), map[string]any{"request_id": "evac-1", "action": "return"}, nil, 409)
	// An unacknowledged command is delivered again, but only the one operation: a replay or a conflict queued nothing new.
	for _, redelivered := range l.send(&l.master, nil).Commands {
		if redelivered.OperationID != accepted.Operation.ID {
			t.Fatalf("a replay or a conflict queued another command: %+v", redelivered)
		}
	}
}

// return carries exit_maintenance verbatim; cancel is a command of its own.
func TestClusterEvacuationReturnAndCancel(t *testing.T) {
	l := newEvacuationLab(t)
	l.a.call("POST", l.evacuationPath(""), map[string]any{"request_id": "ret-1", "action": "return", "exit_maintenance": true}, nil, 202)
	l.a.call("POST", l.evacuationPath(""), map[string]any{"request_id": "cancel-1", "action": "cancel"}, nil, 202)
	commands := l.send(&l.master, nil).Commands
	if len(commands) != 2 || commands[0].Cluster.Evacuation.Action != "return" || !commands[0].Cluster.Evacuation.ExitMaintenance || commands[1].Cluster.Evacuation.Action != "cancel" {
		t.Fatalf("commands = %+v", commands)
	}
}

func TestClusterEvacuationRefusals(t *testing.T) {
	l := newEvacuationLab(t)
	for _, body := range []map[string]any{
		{"action": "evacuate"},
		{"request_id": "r", "action": "reboot"},
		{"request_id": "r", "action": "evacuate", "exit_maintenance": true},
		{"request_id": "r", "action": "evacuate", "surprise": true},
	} {
		l.a.call("POST", l.evacuationPath(""), body, nil, http.StatusBadRequest)
	}
	base := "/api/v1/clusters/" + l.master.cluster + "/members/"
	l.a.call("POST", base+"unknown-host/evacuation", map[string]any{"request_id": "r1", "action": "evacuate"}, nil, http.StatusNotFound)
	l.a.call("POST", "/api/v1/clusters/unknown/members/"+l.member.id+"/evacuation", map[string]any{"request_id": "r2", "action": "evacuate"}, nil, http.StatusNotFound)
	// A host outside the cluster's membership is refused where the Controller can already see it.
	l.master.inv.Managed.Membership = &protocol.ClusterMembership{ClusterID: l.master.cluster, MasterHostID: l.master.id, Generation: 2, Members: l.joinedMembership(false, time.Time{}).Members[:1]}
	l.send(&l.master, nil)
	w := l.a.call("POST", l.evacuationPath(""), map[string]any{"request_id": "r3", "action": "evacuate"}, nil, http.StatusConflict)
	if !strings.Contains(w.Body.String(), "not a member") {
		t.Fatalf("refusal = %s", w.Body)
	}
	// A master that is not reporting cannot be asked.
	l.master.inv.Managed.Membership = l.joinedMembership(false, time.Time{})
	l.send(&l.master, nil)
	l.forget(&l.master)
	l.a.call("POST", l.evacuationPath(""), map[string]any{"request_id": "r4", "action": "evacuate"}, nil, http.StatusConflict)
	l.a.call("POST", l.evacuationPath("/preview"), nil, nil, http.StatusConflict)
}

// The members view shows what the master reports about the host.
func TestClusterMembersShowTheMastersEvacuation(t *testing.T) {
	l := newEvacuationLab(t)
	l.master.inv.Managed.Evacuations = []protocol.ClusterEvacuation{{HostID: l.member.id, State: protocol.ClusterEvacuationNeedsAttention, Message: "Nothing was shut down. db: No other host can run this VM.",
		VMs: []protocol.ClusterEvacuationVM{{VMID: "vm-2", Name: "db", State: protocol.ClusterEvacuationVMBlocked, Reason: "No other host can run this VM."}}}}
	l.send(&l.master, nil)
	l.a.call("POST", l.evacuationPath(""), map[string]any{"request_id": "evac-view", "action": "evacuate"}, nil, 202)
	got := l.memberView(t, l.member.id)
	if got.Evacuation == nil || got.Evacuation.State != protocol.ClusterEvacuationNeedsAttention || len(got.Evacuation.VMs) != 1 || got.LastEvacuation == nil {
		t.Fatalf("member view = %+v", got)
	}
	if other := l.memberView(t, l.master.id); other.Evacuation != nil {
		t.Fatalf("another host shows an evacuation: %+v", other.Evacuation)
	}
	// A master that is not fresh is not an authority: nothing it last reported is shown as current.
	l.forget(&l.master)
	if stale := l.memberView(t, l.member.id); stale.Evacuation != nil {
		t.Fatalf("a stale master's evacuation was shown: %+v", stale.Evacuation)
	}
}

// The preview is one brokered round trip to the master; its plan is relayed, nothing is stored.
func TestClusterEvacuationPreviewIsBrokered(t *testing.T) {
	l := newEvacuationLab(t)
	plan := &protocol.ClusterEvacuationPreview{HostID: l.member.id, VMs: []protocol.ClusterEvacuationVM{{VMID: "vm-1", Name: "build", State: protocol.ClusterEvacuationVMPending, WasRunning: true, TargetHostID: l.master.id}}}
	w := l.brokered(l.evacuationPath("/preview"), func(request protocol.ClusterRequest) protocol.ClusterResult {
		if request.Action != protocol.ClusterEvacuationPreviewAction || request.HostID != l.master.id || request.MemberHostID != l.member.id || request.ClusterID != l.master.cluster {
			t.Errorf("unexpected request: %+v", request)
		}
		return protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "succeeded", ObservedAt: time.Now().UTC(), Evacuation: plan}
	})
	var got protocol.ClusterEvacuationPreview
	read(t, w, &got)
	if got.HostID != l.member.id || len(got.VMs) != 1 || got.VMs[0].TargetHostID != l.master.id {
		t.Fatalf("plan = %+v", got)
	}
	// Core's own refusal is relayed as a conflict in its words.
	w = l.brokered(l.evacuationPath("/preview"), func(request protocol.ClusterRequest) protocol.ClusterResult {
		return protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "failed", Error: "host " + l.member.id + " is not ready", ObservedAt: time.Now().UTC()}
	})
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "is not ready") {
		t.Fatalf("refusal = %d %s", w.Code, w.Body)
	}
	// A success without a plan is not accepted as an answer.
	if clusterResultValid(protocol.ClusterEvacuationPreviewAction, protocol.ClusterResult{Status: "succeeded", ObservedAt: time.Now()}) {
		t.Fatal("a success without a plan was accepted")
	}
	if !clusterResultValid(protocol.ClusterEvacuationPreviewAction, protocol.ClusterResult{Status: "succeeded", ObservedAt: time.Now(), Evacuation: plan}) {
		t.Fatal("a plan was refused")
	}
}
