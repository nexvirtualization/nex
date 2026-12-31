// SPDX-License-Identifier: AGPL-3.0-only
package demo

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestStatsCPUStacksMatchResourceCounts(t *testing.T) {
	s := testServer(t)
	cookie, _ := login(t, s)
	for _, kind := range []string{"hosts", "vms"} {
		for _, item := range s.fixtures.lists[kind] {
			id := item["id"].(string)
			t.Run(kind+"/"+id, func(t *testing.T) {
				count := 0
				prefix := "cpu.core."
				running := true
				if kind == "hosts" {
					count = item["inventory"].(row)["cpu_count"].(int)
				} else {
					count = item["spec"].(row)["cpu"].(row)["count"].(int)
					prefix = "cpu.vcpu."
					running = item["state"] == "running"
				}
				w := request(s, "GET", "/api/v1/"+kind+"/"+id+"/stats?range=live", "", cookie, nil)
				if w.Code != 200 {
					t.Fatalf("stats: %d %s", w.Code, w.Body.String())
				}
				var history protocol.StatsHistory
				if err := json.Unmarshal(w.Body.Bytes(), &history); err != nil {
					t.Fatal(err)
				}
				cpu := map[string]protocol.StatsSeries{}
				for _, series := range history.Series {
					if series.Group == "cpu" {
						if series.Unit != "percent" {
							t.Fatalf("CPU unit: %s", series.Unit)
						}
						cpu[series.Key] = series
					}
				}
				total, ok := cpu["cpu.total"]
				if !ok || len(cpu) != count+1 || len(total.Values) != 120 {
					t.Fatalf("CPU stack shape: count=%d series=%d samples=%d", count, len(cpu), len(total.Values))
				}
				for i, aggregate := range total.Values {
					sum := 0.0
					for core := range count {
						key := fmt.Sprintf("%s%d", prefix, core)
						series, exists := cpu[key]
						if !exists || len(series.Values) != len(total.Values) {
							t.Fatalf("missing or misaligned CPU series %s", key)
						}
						value := series.Values[i]
						if !running {
							if value != nil || aggregate != nil {
								t.Fatalf("stopped VM has CPU sample at %d", i)
							}
							continue
						}
						if value == nil || *value < 0 || *value > 100 {
							t.Fatalf("invalid per-CPU sample at %s[%d]: %v", key, i, value)
						}
						sum += *value
					}
					if running && (aggregate == nil || math.Abs(sum/float64(count)-*aggregate) > 1e-9) {
						t.Fatalf("aggregate is not normalized per-CPU sum at %d: sum=%v total=%v", i, sum, aggregate)
					}
				}
			})
		}
	}
}

func TestHAReportIsAValidSetting(t *testing.T) {
	s := testServer(t)
	cookie, _ := login(t, s)
	w := request(s, "GET", "/api/v1/clusters/cluster-lab/ha", "", cookie, nil)
	if w.Code != 200 {
		t.Fatalf("ha: %d %s", w.Code, w.Body.String())
	}
	var report struct {
		HA        protocol.ClusterHA    `json:"ha"`
		Approvals []protocol.HAApproval `json:"approvals"`
		Status    []protocol.HAVMStatus `json:"status"`
		Events    []protocol.HAEvent    `json:"events"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if err := report.HA.Valid(); err != nil {
		t.Fatal(err)
	}
	if len(report.HA.Policies) != 3 || len(report.Approvals) != 2 || len(report.Status) != 12 || len(report.Events) != 6 {
		t.Fatalf("fixture shape: %d policies, %d approvals, %d VMs, %d events", len(report.HA.Policies), len(report.Approvals), len(report.Status), len(report.Events))
	}
}

func TestStateSnapshotAndEventsStream(t *testing.T) {
	s := testServer(t)
	for _, path := range []string{"/api/v1/state", "/api/v1/events"} {
		if w := request(s, "GET", path, "", nil, nil); w.Code != 401 {
			t.Fatalf("anonymous GET %s: %d", path, w.Code)
		}
	}
	cookie, _ := login(t, s)
	if w := request(s, "HEAD", "/api/v1/events", "", cookie, nil); w.Code != 405 {
		t.Fatalf("HEAD /api/v1/events: %d", w.Code)
	}
	w := request(s, "GET", "/api/v1/state?operations_limit=5", "", cookie, nil)
	if w.Code != 200 || w.Header().Get("X-Operations-Has-More") != "true" {
		t.Fatalf("state limit=5: %d has_more=%q %s", w.Code, w.Header().Get("X-Operations-Has-More"), w.Body.String())
	}
	var snap struct {
		Sites      []row `json:"sites"`
		Clusters   []row `json:"clusters"`
		Hosts      []row `json:"hosts"`
		VMs        []row `json:"vms"`
		Operations []row `json:"operations"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	if len(snap.Sites) == 0 || len(snap.Clusters) == 0 || len(snap.Hosts) == 0 || len(snap.VMs) == 0 || len(snap.Operations) != 5 {
		t.Fatalf("unexpected state snapshot counts: sites=%d clusters=%d hosts=%d vms=%d ops=%d", len(snap.Sites), len(snap.Clusters), len(snap.Hosts), len(snap.VMs), len(snap.Operations))
	}
	if w := request(s, "GET", "/api/v1/state?operations_limit=0", "", cookie, nil); w.Code != 200 || w.Header().Get("X-Operations-Has-More") != "" {
		t.Fatalf("state limit=0: %d has_more=%q", w.Code, w.Header().Get("X-Operations-Has-More"))
	}
	if w := request(s, "GET", "/api/v1/state?operations_limit=1000", "", cookie, nil); w.Code != 200 || w.Header().Get("X-Operations-Has-More") != "false" {
		t.Fatalf("state limit=1000: %d has_more=%q", w.Code, w.Header().Get("X-Operations-Has-More"))
	}
	for _, bad := range []string{"-1", "1001", "abc"} {
		if w := request(s, "GET", "/api/v1/state?operations_limit="+bad, "", cookie, nil); w.Code != 400 {
			t.Fatalf("invalid operations_limit=%s: %d", bad, w.Code)
		}
	}
	// Closing the server unblocks an open SSE stream cleanly.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/events", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		s.ServeHTTP(rec, req)
		close(done)
	}()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	<-done
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "text/event-stream" || !strings.Contains(rec.Body.String(), "event: ready\n") {
		t.Fatalf("events stream: %d %q %q", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
}

func TestStorageAndRecoveryDiscovery(t *testing.T) {
	s := testServer(t)
	cookie, csrf := login(t, s)
	headers := map[string]string{"Origin": "https://demo.example.com", "X-CSRF-Token": csrf}
	scan := func(kind string) protocol.StorageDiscoveryResult {
		t.Helper()
		w := request(s, "POST", "/api/v1/storage/discover", `{"request_id":"demo-scan","cluster_id":"cluster-harbor","host_id":"cluster-harbor-host-2","kind":"`+kind+`","import":true}`, cookie, headers)
		var out protocol.StorageDiscoveryResult
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("%s scan: %d %s", kind, w.Code, w.Body.String())
		}
		return out
	}
	local := scan("local")
	if len(local.Candidates) != 3 || !local.Candidates[0].RecoveryRecord || local.Candidates[2].Filesystem == nil {
		t.Fatalf("local import candidates: %+v", local.Candidates)
	}
	zfs := scan("zfs")
	if len(zfs.Candidates) != 3 || zfs.Candidates[1].ZFSPool == nil || !zfs.Candidates[2].ZFSPool.Foreign || zfs.Candidates[2].ZFSPool.LastHostname == "" {
		t.Fatalf("zfs import candidates: %+v", zfs.Candidates)
	}
	if w := request(s, "POST", "/api/v1/storage/discover", `{"request_id":"demo-scan","cluster_id":"cluster-harbor","host_id":"cluster-harbor-host-1","kind":"nfs","server":"storage.example.test"}`, cookie, headers); w.Code != 403 {
		t.Fatalf("other scans stay read-only: %d", w.Code)
	}
	if w := request(s, "POST", "/api/v1/storage/discover", `{"request_id":"demo-scan","cluster_id":"cluster-lab","host_id":"cluster-harbor-host-1","kind":"local"}`, cookie, headers); w.Code != 404 {
		t.Fatalf("host outside the cluster: %d", w.Code)
	}

	const recovery = "/api/v1/clusters/cluster-harbor/recovery/discover"
	var found struct{ Discovery protocol.RecoveryDiscovery }
	w := request(s, "POST", recovery, "{}", cookie, headers)
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &found) != nil || len(found.Discovery.Repositories) != 3 || found.Discovery.Repositories[1].HostName != "cluster-harbor-02.example.test" || len(found.Discovery.VMs) != 0 {
		t.Fatalf("recovery repositories: %d %s", w.Code, w.Body.String())
	}
	// One ZFS repository on two hosts, each with its own record.
	if pool, other := found.Discovery.Repositories[1], found.Discovery.Repositories[2]; pool.ID != other.ID || pool.HostID == other.HostID || pool.Record != "ok" || other.Record != "missing" {
		t.Fatalf("shared repository: %+v / %+v", pool, other)
	}
	w = request(s, "POST", recovery, `{"storage_ids":["cluster-harbor-zfs-member"]}`, cookie, headers)
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &found) != nil || len(found.Discovery.VMs) != 1 || found.Discovery.VMs[0].Name != "lost-database" {
		t.Fatalf("recovery VMs: %d %s", w.Code, w.Body.String())
	}
	if request(s, "POST", recovery, `{"vms":[{"vm_id":"x"}]}`, cookie, headers).Code != 400 || request(s, "POST", recovery, "{}", nil, headers).Code != 401 || request(s, "POST", strings.TrimSuffix(recovery, "/discover"), "{}", cookie, headers).Code != 403 {
		t.Fatal("recovery discovery admission")
	}
}
