// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func tagColourPath(cluster, tag string) string {
	return "/api/v1/clusters/" + cluster + "/tag-colours/" + tag
}

// newTagColourLab is a transfer lab whose master reports cluster-tag-colours-v1.
func newTagColourLab(t *testing.T) *joinLab {
	t.Helper()
	l := newTransferLab(t)
	l.send(&l.master, nil)
	return l
}

func TestSetTagColourQueuesMasterCommand(t *testing.T) {
	l := newTagColourLab(t)
	var op protocol.Operation
	read(t, l.a.call("PUT", tagColourPath(l.master.cluster, "arr"), map[string]any{"request_id": "colour-one", "colour": "#8e4ec6"}, nil, 202), &op)
	cmds := l.send(&l.master, nil).Commands
	want := protocol.ClusterTagColourRequest{ClusterID: l.master.cluster, Tag: "arr", Colour: "#8e4ec6"}
	if len(cmds) != 1 || cmds[0].Kind != "cluster-tag-colour" || cmds[0].OperationID != op.ID || cmds[0].ClusterTagColour == nil || *cmds[0].ClusterTagColour != want {
		t.Fatalf("commands: %+v", cmds)
	}
	var kind string
	if err := l.a.c.db.QueryRow("SELECT kind FROM managed_resources WHERE id=?", "cluster-tag-colour:"+op.ID).Scan(&kind); err != nil || kind != "cluster-tag-colour" {
		t.Fatalf("saved resource kind %q: %v", kind, err)
	}
	l.send(&l.master, func(r *protocol.ReportRequest) {
		r.Results = []protocol.Result{{OperationID: op.ID, Status: "succeeded"}}
	})
	read(t, l.a.call("PUT", tagColourPath(l.master.cluster, "arr"), map[string]any{"request_id": "colour-clear", "colour": ""}, nil, 202), &op)
	cmds = l.send(&l.master, nil).Commands
	if len(cmds) != 1 || cmds[0].OperationID != op.ID || cmds[0].ClusterTagColour == nil || cmds[0].ClusterTagColour.Colour != "" {
		t.Fatalf("clear commands: %+v", cmds)
	}
}

func TestSetTagColourReplay(t *testing.T) {
	l := newTagColourLab(t)
	path := tagColourPath(l.master.cluster, "arr")
	body := map[string]any{"request_id": "colour-one", "colour": "#8e4ec6"}
	var op, replay protocol.Operation
	read(t, l.a.call("PUT", path, body, nil, 202), &op)
	read(t, l.a.call("PUT", path, body, nil, 200), &replay)
	if replay.ID != op.ID {
		t.Fatal("retry created a new operation")
	}
	l.a.call("PUT", path, map[string]any{"request_id": "colour-one", "colour": "#30a46c"}, nil, 409)
}

func TestSetTagColourRefusals(t *testing.T) {
	l := newTransferLab(t)
	queued := func() (n int) {
		if err := l.a.c.db.QueryRow("SELECT count(*) FROM managed_resources WHERE kind='cluster-tag-colour'").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	path := tagColourPath(l.master.cluster, "arr")
	for _, tc := range []struct {
		path string
		body map[string]any
	}{
		{tagColourPath(l.master.cluster, "Bad_Tag"), map[string]any{"request_id": "bad-tag", "colour": "#8e4ec6"}},
		{path, map[string]any{"request_id": "bad-colour", "colour": "#8E4EC6"}},
		{path, map[string]any{"request_id": "bad-colour", "colour": "purple"}},
		{path, map[string]any{"colour": "#8e4ec6"}},
		{path, map[string]any{"request_id": "no-colour"}},
	} {
		l.a.call("PUT", tc.path, tc.body, nil, 400)
	}
	l.a.call("PUT", tagColourPath("missing", "arr"), map[string]any{"request_id": "missing", "colour": "#8e4ec6"}, nil, 404)
	l.send(&l.master, nil)
	l.a.c.mu.Lock()
	delete(l.a.c.seen, l.master.id)
	l.a.c.mu.Unlock()
	l.a.call("PUT", path, map[string]any{"request_id": "stale-master", "colour": "#8e4ec6"}, nil, 409)
	if queued() != 0 {
		t.Fatal("a colour was queued for a stale master")
	}
}

func TestSetTagColourPermissions(t *testing.T) {
	l := newTagColourLab(t)
	var site string
	if err := l.a.c.db.QueryRow("SELECT site_id FROM clusters WHERE id=?", l.master.cluster).Scan(&site); err != nil {
		t.Fatal(err)
	}
	other := l.a.clusterOf(l.a.enroll(l.a.token(site, ""), csr(t)).HostID)
	scope := accessScope{ClusterID: l.master.cluster}
	holder := scopedAccessClient(t, l.a, "colourer", false, accessEntry{Scope: scope, Permissions: withRequirements("tag.colour")})
	without := scopedAccessClient(t, l.a, "viewer", false, accessEntry{Scope: scope, Permissions: withRequirements("config.read")})
	body := map[string]any{"request_id": "colour-scoped", "colour": "#8e4ec6"}
	without.call("PUT", tagColourPath(l.master.cluster, "arr"), body, nil, 403)
	holder.call("PUT", tagColourPath(other, "arr"), body, nil, 404)
	holder.call("PUT", tagColourPath(l.master.cluster, "arr"), body, nil, 202)
}

func TestClustersReportTagColours(t *testing.T) {
	l := newTagColourLab(t)
	var site string
	if err := l.a.c.db.QueryRow("SELECT site_id FROM clusters WHERE id=?", l.master.cluster).Scan(&site); err != nil {
		t.Fatal(err)
	}
	other := l.a.clusterOf(l.a.enroll(l.a.token(site, ""), csr(t)).HostID)
	l.master.inv.Managed.Membership.TagColours = map[string]string{"arr": "#8e4ec6"}
	l.send(&l.master, nil)
	check := func(source string, clusters []map[string]json.RawMessage) {
		t.Helper()
		seen := 0
		for _, cluster := range clusters {
			var id string
			json.Unmarshal(cluster["id"], &id)
			switch id {
			case l.master.cluster:
				seen++
				if string(cluster["tag_colours"]) != `{"arr":"#8e4ec6"}` {
					t.Errorf("%s: master cluster tag_colours = %s", source, cluster["tag_colours"])
				}
			case other:
				seen++
				if _, ok := cluster["tag_colours"]; ok {
					t.Errorf("%s: cluster without colours reports %s", source, cluster["tag_colours"])
				}
			}
		}
		if seen != 2 {
			t.Errorf("%s: saw %d of the two clusters", source, seen)
		}
	}
	var clusters []map[string]json.RawMessage
	read(t, l.a.call("GET", "/api/v1/clusters", nil, nil, 200), &clusters)
	check("clusters", clusters)
	var state struct {
		Clusters []map[string]json.RawMessage `json:"clusters"`
	}
	read(t, l.a.call("GET", "/api/v1/state", nil, nil, 200), &state)
	check("state", state.Clusters)
	// A membership naming another cluster is not this cluster's colours.
	membership := *l.master.inv.Managed.Membership
	membership.ClusterID = other
	l.master.inv.Managed.Membership = &membership
	l.send(&l.master, nil)
	var raw []protocol.Cluster
	read(t, l.a.call("GET", "/api/v1/clusters", nil, nil, 200), &raw)
	for _, cluster := range raw {
		if len(cluster.TagColours) != 0 {
			t.Fatalf("cluster %s took colours from a membership naming another cluster", cluster.ID)
		}
	}
}
