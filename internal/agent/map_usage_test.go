// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestMapUsageAggregation(t *testing.T) {
	now := time.Now().UTC()
	app := protocol.Application{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}
	m := protocol.ClusterMembership{ClusterID: "cluster", MasterHostID: "one", Members: []protocol.ClusterMember{{HostID: "one"}, {HostID: "two"}}, Apps: &protocol.ClusterApps{Applications: []protocol.Application{app}}}
	cpu, mem := 1.5, uint64(11)
	sample := protocol.AppsUsage{ObservedAt: now.Add(-2 * time.Minute), Containers: []protocol.AppContainerUsage{{Stack: app.StackName(), CPUPercent: &cpu, MemoryUsedBytes: &mem}}}
	seen := appsObservation{ClusterID: m.ClusterID, Hosts: map[string]protocol.AppsHostEngine{"one": {Usage: stackUsage(sample, nil)}, "two": {Usage: stackUsage(sample, nil)}}}
	get := func() protocol.CurrentUsage { return clusterUsage(m, seen, now).Applications[app.ID] }
	u := get()
	if u.CPUPercent == nil || *u.CPUPercent != 3 || *u.MemoryUsedBytes != 22 || !u.ValidUntil.Before(now) {
		t.Fatal(u)
	}
	sample.Containers[0].CPUPercent = nil
	seen.Hosts["two"] = protocol.AppsHostEngine{Usage: stackUsage(sample, nil)}
	if u = get(); u.CPUPercent != nil || *u.MemoryUsedBytes != 22 {
		t.Fatal(u)
	}
	sample.Omitted = 1
	seen.Hosts["two"] = protocol.AppsHostEngine{Usage: stackUsage(sample, nil)}
	if u = get(); !u.ObservedAt.IsZero() || u.MemoryUsedBytes != nil {
		t.Fatal(u)
	}
	delete(seen.Hosts, "two")
	if u = get(); u.CPUPercent != nil {
		t.Fatal(u)
	}
}
func TestMapUsageHostSample(t *testing.T) {
	h := newUsageHistory(t.TempDir(), "host")
	now := time.Now()
	h.record("host", now, []historyPoint{point("cpu.total", 0), point("memory.used", 321)})
	u := h.currentUsage
	if *u.CPUPercent != 0 || *u.MemoryUsedBytes != 321 || !u.ObservedAt.Equal(now) || !u.ValidUntil.After(now) {
		t.Fatal(u)
	}
	h.record("host", now.Add(time.Minute), []historyPoint{point("cpu.total", math.NaN())})
	if h.currentUsage.CPUPercent != nil || h.currentUsage.MemoryUsedBytes != nil {
		t.Fatal(h.currentUsage)
	}
}

func TestMapUsageStatsChannelMaster(t *testing.T) {
	lab := newTransferLab(t, 1)
	for _, tc := range []struct {
		host    int
		cluster string
		want    int
	}{{0, "cluster-1", 200}, {0, "cluster-1", 200}, {0, "foreign", 409}, {1, "cluster-1", 409}} {
		w := httptest.NewRecorder()
		h := statsChannelHandler(http.NotFoundHandler(), lab.hosts[tc.host])
		h.ServeHTTP(w, httptest.NewRequest("GET", "/cluster-app-usage?cluster="+tc.cluster, nil))
		if w.Code != tc.want {
			t.Fatalf("%s: %d %s", tc.cluster, w.Code, w.Body)
		}
		if tc.want == 200 {
			var got protocol.ApplicationUsageSummary
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.ClusterID != tc.cluster || got.Applications == nil {
				t.Fatal(got, err)
			}
		}
	}
}

func TestMapUsageCopyCoverage(t *testing.T) {
	now := time.Now().UTC()
	app := protocol.Application{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}
	m := protocol.ClusterMembership{ClusterID: "cluster", Members: []protocol.ClusterMember{{HostID: "host"}}, Apps: &protocol.ClusterApps{Applications: []protocol.Application{app}}}
	for _, tc := range []struct {
		name              string
		expected, sampled []string
		known             bool
	}{
		{"empty", nil, nil, true}, {"new copy", []string{"a"}, nil, false}, {"missing second", []string{"a", "b"}, []string{"a"}, false}, {"replaced", []string{"b"}, []string{"a"}, false}, {"complete", []string{"a", "b"}, []string{"b", "a"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observed := appsSeenApp{Running: len(tc.expected)}
			for _, task := range tc.expected {
				observed.Copies = append(observed.Copies, protocol.AppCopy{HostID: "host", Task: task})
			}
			sample := protocol.AppsUsage{ObservedAt: now.Add(-2 * time.Minute)}
			for range tc.sampled {
				sample.Containers = append(sample.Containers, protocol.AppContainerUsage{Stack: app.StackName(), CPUPercent: new(float64)})
			}
			engine := protocol.AppsHostEngine{Usage: stackUsage(sample, map[string][]string{app.StackName(): tc.sampled})}
			seen := appsObservation{ClusterID: m.ClusterID, Apps: map[string]appsSeenApp{app.ID: observed}, Hosts: map[string]protocol.AppsHostEngine{"host": engine}}
			u := clusterUsage(m, seen, now).Applications[app.ID]
			if (u.CPUPercent != nil) != tc.known || tc.known && !u.ValidUntil.Equal(sample.ObservedAt.Add(time.Minute)) {
				t.Fatal(u)
			}
		})
	}
}

func TestMapUsageReadRetryPreservesExpiredSample(t *testing.T) {
	master, _ := appsLab(t)
	r := ExecuteApps(t.Context(), master, appsCommand("usage-read", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: appsSettings("Notes")}))
	if r.Status != "succeeded" {
		t.Fatal(r)
	}
	app := appsRecord(t, master).Applications[0]
	at := time.Now().UTC().Add(-2 * time.Minute)
	mem := uint64(123)
	sample := protocol.AppsUsage{ObservedAt: at, Containers: []protocol.AppContainerUsage{{Stack: app.StackName(), MemoryUsedBytes: &mem}}}
	seen := appsObservation{ClusterID: "cluster-1", ObservedAt: at, Hosts: map[string]protocol.AppsHostEngine{"master-1": {Usage: stackUsage(sample, map[string][]string{app.StackName(): {"task"}})}, "member-1": {Usage: stackUsage(protocol.AppsUsage{ObservedAt: at}, nil)}}, Apps: map[string]appsSeenApp{app.ID: {Running: 1, Copies: []protocol.AppCopy{{HostID: "master-1", Task: "task"}}}}}
	appsSeenMu.Lock()
	previous := appsSeen
	appsSeen = seen
	appsSeenMu.Unlock()
	t.Cleanup(func() { appsSeenMu.Lock(); appsSeen = previous; appsSeenMu.Unlock() })
	handler := statsChannelHandler(http.NotFoundHandler(), master)
	for range 2 {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", "/cluster-app-usage?cluster=cluster-1", nil))
		var got protocol.ApplicationUsageSummary
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 {
			t.Fatal(w.Code, err)
		}
		u := got.Applications[app.ID]
		if u.MemoryUsedBytes == nil || *u.MemoryUsedBytes != mem || !u.ObservedAt.Equal(at) || !u.ValidUntil.Equal(at.Add(time.Minute)) {
			t.Fatal(u)
		}
	}
}

func TestMapUsagePeerReadAndRecovery(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.hosts[0], lab.hosts[1]
	id := member.State.HostID
	app := protocol.Application{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}
	stack := app.StackName()
	m, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	m.Apps = &protocol.ClusterApps{Applications: []protocol.Application{app}}
	at := time.Now().UTC().Truncate(time.Second)
	mem := uint64(13)
	sample := func(at time.Time) *appsUsage {
		return &appsUsage{latest: protocol.AppsUsage{ObservedAt: at, Containers: []protocol.AppContainerUsage{{Stack: stack, MemoryUsedBytes: &mem}}}, tasks: map[string][]string{stack: {"member-task"}}}
	}
	member.mapApps.Store(sample(at))
	seen := appsObservation{ClusterID: m.ClusterID, Hosts: map[string]protocol.AppsHostEngine{}, Apps: map[string]appsSeenApp{app.ID: {Running: 2, Copies: []protocol.AppCopy{{HostID: master.State.HostID, Task: "master-task"}, {HostID: id, Task: "member-task"}}}}}
	lab.intercept.Store(func(_ string, r *http.Request) {
		// Skip host convergence while exercising the authenticated HTTP handler.
		ctx, cancel := context.WithCancel(r.Context())
		cancel()
		*r = *r.WithContext(ctx)
	})
	read := func() (protocol.AppsHostEngine, error) {
		return (hostEnsurer{}).EnsureHost(t.Context(), master, id, protocol.AppsHostRequest{})
	}
	var engine protocol.AppsHostEngine
	total := func(now time.Time) protocol.CurrentUsage {
		seen.Hosts[master.State.HostID] = protocol.AppsHostEngine{Usage: stackUsage(sample(now).latest, map[string][]string{stack: {"master-task"}})}
		seen.Hosts[id] = engine
		return clusterUsage(m, seen, now).Applications[app.ID]
	}
	check := func(now time.Time) {
		t.Helper()
		engine, err = read()
		if err != nil || engine.Usage == nil {
			t.Fatalf("member usage: %+v, %v", engine, err)
		}
		if tasks := engine.Usage.Tasks[stack]; len(tasks) != 1 || tasks[0] != "member-task" {
			t.Fatal(tasks)
		}
		u := total(now)
		if u.MemoryUsedBytes == nil || *u.MemoryUsedBytes != 2*mem || !u.ObservedAt.Equal(now) || !u.ValidUntil.Equal(now.Add(time.Minute)) {
			t.Fatal(u)
		}
	}
	check(at)
	lab.drop(id, labPoweredOff)
	engine, err = read()
	if err == nil {
		t.Fatal("powered-off member answered")
	}
	back := at.Add(2 * time.Minute)
	if u := total(back); u.MemoryUsedBytes != nil || !u.ObservedAt.IsZero() {
		t.Fatal(u)
	}
	lab.drop(id, "")
	member.mapApps.Store(sample(back))
	check(back)
}
