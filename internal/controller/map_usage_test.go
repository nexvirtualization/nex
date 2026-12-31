// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestMapUsageScope(t *testing.T) {
	l := newEnforcementLab(t)
	scope := accessScope{ClusterID: l.cluster}
	allowed := scopedAccessClient(t, l.a, "reader", false, accessEntry{Scope: scope, Permissions: []string{"inventory.read"}})
	denied := scopedAccessClient(t, l.a, "other", false, accessEntry{Scope: scope, Permissions: []string{"config.read"}})
	path := "/api/v1/clusters/" + l.cluster + "/apps/usage"
	denied.call("GET", path, nil, nil, 403)
	allowed.call("GET", "/api/v1/clusters/"+l.otherCluster+"/apps/usage", nil, nil, 404)
	allowed.call("GET", path+"?bad=1", nil, nil, 400)
	l.report()
	relay, done := startStatsRelay(t, allowed, l.host.HostID, func() protocol.ReportResponse { return l.report() }, path)
	req := relay.answer(200, fmt.Sprintf(`{"cluster_id":%q,"applications":{"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa":{"observed_at":"2026-01-01T00:00:00Z","valid_until":"2026-01-01T00:01:00Z","cpu_percent":1,"private":"secret"}}}`, l.cluster))
	body := relay.result(done, 200).Body.String()
	if req.URL.Path != "/cluster-app-usage" || req.URL.Query().Get("cluster") != l.cluster || strings.Contains(body, "secret") || !strings.Contains(body, "cpu_percent") {
		t.Fatal(req.URL, body)
	}
	for _, tc := range []struct {
		id, row string
		status  int
	}{
		{"bad", "{}", 502},
		{"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "{}", 200},
		{"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", `{"cpu_percent":-1,"observed_at":"2026-01-01T00:00:00Z","valid_until":"2026-01-01T00:01:00Z"}`, 502},
		{"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", `{"memory_used_bytes":-1}`, 502},
		{"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", `{"observed_at":"2026-01-01T00:00:00Z","valid_until":"2026-01-01T00:02:00Z"}`, 502},
	} {
		done = relay.query(path)
		relay.answer(200, fmt.Sprintf(`{"cluster_id":%q,"applications":{%q:%s}}`, l.cluster, tc.id, tc.row))
		relay.result(done, tc.status)
	}
	done = relay.query(path)
	relay.answer(200, `{"cluster_id":"foreign","applications":{}}`)
	relay.result(done, 502)
	done = relay.query(path)
	relay.answer(409, "master changed")
	relay.result(done, 409)
}

func TestMapUsageHostInventoryProjection(t *testing.T) {
	l := newEnforcementLab(t)
	reader := scopedAccessClient(t, l.a, "usage-reader", false, accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: []string{"inventory.read"}})
	usage := protocol.CurrentUsage{ObservedAt: time.Now().UTC().Add(-time.Hour), CPUPercent: new(float64), MemoryUsedBytes: new(uint64)}
	usage.ValidUntil = usage.ObservedAt.Add(time.Minute)
	*usage.MemoryUsedBytes = 1234567
	l.seq++
	l.a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Capabilities: l.caps, Inventory: &protocol.Inventory{CurrentUsage: &usage, Managed: hostDefaults(l.host.HostID)}})
	var stored string
	if err := l.a.c.db.QueryRow("SELECT inventory FROM hosts WHERE id=?", l.host.HostID).Scan(&stored); err != nil || strings.Contains(stored, "current_usage") {
		t.Fatal("unexpected stored usage", err)
	}
	for _, client := range []*testClient{reader, l.a} {
		body := client.call("GET", "/api/v1/hosts", nil, nil, 200).Body.String()
		if !strings.Contains(body, `"memory_used_bytes":1234567`) || !strings.Contains(body, `"cpu_percent":0`) {
			t.Fatal(body)
		}
	}
	*usage.CPUPercent = 101
	l.seq++
	l.a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Capabilities: l.caps, Inventory: &protocol.Inventory{CurrentUsage: &usage}})
	if body := reader.call("GET", "/api/v1/hosts", nil, nil, 200).Body.String(); strings.Contains(body, "current_usage") {
		t.Fatal("invalid host-wide CPU percentage reached the inventory", body)
	}
	l.report()
	if body := reader.call("GET", "/api/v1/hosts", nil, nil, 200).Body.String(); strings.Contains(body, "current_usage") {
		t.Fatal("retained old sample after capability withdrawal", body)
	}
}
