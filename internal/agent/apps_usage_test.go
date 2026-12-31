// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const (
	appsTestStack = "nex-0123456789ab"
	appsTestWeb1  = "1111111111111111111111111111111111111111111111111111111111111111"
	appsTestWeb2  = "2222222222222222222222222222222222222222222222222222222222222222"
	appsTestOther = "3333333333333333333333333333333333333333333333333333333333333333"
)

func appsTestStats(at time.Time, cpuNS, rx, read, memory uint64) dockerStats {
	var s dockerStats
	s.Read = at
	s.CPUStats.CPUUsage.TotalUsage = cpuNS
	s.MemoryStats.Usage, s.MemoryStats.Limit = memory, 1<<30
	s.MemoryStats.Stats = map[string]uint64{"inactive_file": 1 << 20}
	s.Networks = map[string]struct {
		RxBytes uint64 `json:"rx_bytes"`
		TxBytes uint64 `json:"tx_bytes"`
	}{"eth0": {RxBytes: rx, TxBytes: rx / 2}, "eth1": {RxBytes: rx, TxBytes: 0}}
	s.BlkioStats.IOServiceBytesRecursive = []struct {
		Op    string `json:"op"`
		Value uint64 `json:"value"`
	}{{"read", read}, {"write", read * 2}, {"Total", read * 3}}
	return s
}

func appsTestLabels(stack, service, task string) map[string]string {
	return map[string]string{"com.docker.stack.namespace": stack, "com.docker.swarm.service.name": stack + "_" + service, "com.docker.swarm.task.name": task}
}

func appsTestTask(stack, service, slot, task string) map[string]string {
	labels := appsTestLabels(stack, service, stack+"_"+service+"."+slot+"."+task)
	labels["com.docker.swarm.task.id"] = task
	return labels
}

// fakeAppsDocker answers Docker container list, inspect, top, statistics and volumes calls,
// filtering the list by label and state as Docker does, and records what it was asked.
type fakeAppsDocker struct {
	mu                 sync.Mutex
	list               []dockerContainer
	inspect            map[string]string // container ID -> inspect answer
	top                any
	volumes            string
	tick               int
	at                 [2]time.Time
	statsByTick        bool
	requireStackFilter bool
	forbidID           string
	asked              []string
}

func (d *fakeAppsDocker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.asked = append(d.asked, r.URL.Path+"?"+r.URL.RawQuery)
	id, call, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/containers/"), "/")
	switch {
	case r.URL.Path == "/containers/json":
		if d.requireStackFilter && !strings.Contains(r.URL.Query().Get("filters"), "com.docker.stack.namespace") {
			http.Error(w, "unfiltered", 400)
			return
		}
		var filters struct{ Label []string }
		json.Unmarshal([]byte(r.URL.Query().Get("filters")), &filters)
		out := []dockerContainer{}
		for _, c := range d.list {
			keep := r.URL.Query().Get("all") == "1" || c.State == "running"
			for _, term := range filters.Label {
				key, value, exact := strings.Cut(term, "=")
				if got, ok := c.Labels[key]; !ok || exact && got != value {
					keep = false
				}
			}
			if keep {
				out = append(out, c)
			}
		}
		json.NewEncoder(w).Encode(out)
	case d.forbidID != "" && id == d.forbidID:
		http.Error(w, "a container outside Nex was sampled", 500)
	case call == "top":
		json.NewEncoder(w).Encode(d.top)
	case call == "json" && d.inspect[id] != "":
		w.Write([]byte(d.inspect[id]))
	case call == "stats":
		if d.statsByTick {
			cpu := uint64(1e9 + d.tick*1e9) // a fifth of a core in each copy over 5 s
			json.NewEncoder(w).Encode(appsTestStats(d.at[d.tick], cpu, 0, 0, 101<<20))
		} else {
			json.NewEncoder(w).Encode(appsTestStats(time.Now(), 1e9, 0, 0, 1<<20))
		}
	case r.URL.Path == "/volumes":
		w.Write([]byte(d.volumes))
	default:
		http.NotFound(w, r)
	}
}

func (d *fakeAppsDocker) calls(part string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, p := range d.asked {
		if strings.Contains(p, part) {
			n++
		}
	}
	return n
}

func newFakeAppsDocker(t *testing.T, enabled bool, list ...dockerContainer) (*appsUsage, *fakeAppsDocker, *usageHistory) {
	t.Helper()
	d := &fakeAppsDocker{list: list, inspect: map[string]string{}, volumes: `{"Volumes":[]}`}
	server := httptest.NewServer(d)
	t.Cleanup(server.Close)
	h := newUsageHistory(t.TempDir(), "host-1")
	a := newAppsUsage(h)
	a.enabled = func() bool { return enabled }
	a.base, a.client = server.URL, server.Client()
	return a, d, h
}

func newUsageTestDocker(t *testing.T, enabled bool) (*appsUsage, *fakeAppsDocker, *usageHistory) {
	t.Helper()
	a, d, h := newFakeAppsDocker(t, enabled,
		dockerContainer{ID: appsTestWeb1, State: "running", Labels: appsTestLabels(appsTestStack, "web", appsTestStack+"_web.1.x")},
		dockerContainer{ID: appsTestWeb2, State: "running", Labels: appsTestLabels(appsTestStack, "web", appsTestStack+"_web.2.x")},
		dockerContainer{ID: appsTestOther, State: "running", Labels: appsTestLabels("homelab", "web", "homelab_web.1.x")},
	)
	d.statsByTick = true
	d.requireStackFilter = true
	d.forbidID = appsTestOther
	return a, d, h
}

func appsUsageReply(t *testing.T, h *usageHistory) protocol.AppsUsage {
	t.Helper()
	w := httptest.NewRecorder()
	statsChannelHandler(h, nil).ServeHTTP(w, httptest.NewRequest("GET", "/app-usage", nil))
	var usage protocol.AppsUsage
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &usage) != nil {
		t.Fatalf("app usage %d %s", w.Code, w.Body.String())
	}
	return usage
}

func TestContainerUsageRates(t *testing.T) {
	t0 := time.Date(2026, 11, 14, 10, 0, 0, 0, time.UTC)
	var first protocol.AppContainerUsage
	prev := containerUsage(&first, appsTestStats(t0, 1e9, 1000, 4096, 9<<20), counters{})
	if first.CPUPercent != nil || first.NetRxBytesPerSecond != nil || first.DiskReadBytesPerSecond != nil {
		t.Fatalf("a first sample has no rates: %+v", first)
	}
	if first.MemoryUsedBytes == nil || *first.MemoryUsedBytes != 8<<20 || *first.MemoryLimitBytes != 1<<30 {
		t.Fatalf("memory leaves out the inactive file cache: %+v", first)
	}

	var second protocol.AppContainerUsage
	prev = containerUsage(&second, appsTestStats(t0.Add(5*time.Second), 3.5e9, 6000, 14336, 9<<20), prev)
	for name, got := range map[string]*float64{"cpu": second.CPUPercent, "rx": second.NetRxBytesPerSecond, "tx": second.NetTxBytesPerSecond, "read": second.DiskReadBytesPerSecond, "write": second.DiskWriteBytesPerSecond} {
		want := map[string]float64{"cpu": 50, "rx": 2000, "tx": 500, "read": 2048, "write": 4096}[name]
		if got == nil || *got != want {
			t.Fatalf("%s rate = %v, want %v", name, got, want)
		}
	}

	// The same container restarted in place: its counters start again, so no rate this tick.
	var restarted protocol.AppContainerUsage
	containerUsage(&restarted, appsTestStats(t0.Add(10*time.Second), 1e8, 10, 0, 9<<20), prev)
	if restarted.CPUPercent != nil || restarted.NetRxBytesPerSecond != nil || restarted.DiskWriteBytesPerSecond != nil {
		t.Fatalf("a counter reset is unknown, never a rate: %+v", restarted)
	}
	// A sample older than the usable window is not the base of a rate.
	var late protocol.AppContainerUsage
	containerUsage(&late, appsTestStats(t0.Add(time.Hour), 9e9, 9000, 20000, 9<<20), prev)
	if late.CPUPercent != nil {
		t.Fatalf("a stale previous sample made a rate: %+v", late)
	}
}

func TestAppsContainersKeepsOnlyNexApplications(t *testing.T) {
	got := appsContainers([]dockerContainer{
		{ID: appsTestWeb2, Labels: appsTestLabels(appsTestStack, "web", appsTestStack+"_web.2.abc")},
		{ID: appsTestWeb1, Labels: appsTestLabels(appsTestStack, "web", appsTestStack+"_web.1.abc")},
		{ID: appsTestOther, Labels: appsTestLabels("homelab", "web", "homelab_web.1.abc")},                 // someone else's stack
		{ID: appsTestOther, Labels: appsTestLabels("nex-NOTHEX00000", "web", "nex-NOTHEX00000_web.1.abc")}, // not a Nex stack name
		{ID: appsTestOther, Labels: map[string]string{"com.docker.stack.namespace": appsTestStack}},        // no service
		{ID: "not-an-id", Labels: appsTestLabels(appsTestStack, "db", appsTestStack+"_db.1.abc")},
		{ID: appsTestOther, Labels: appsTestLabels(appsTestStack, "agent", appsTestStack+"_agent.k2v0n3.abc")}, // one per host
	})
	var summary []string
	for _, c := range got {
		summary = append(summary, fmt.Sprintf("%s/%d", c.service, c.slot))
	}
	if strings.Join(summary, " ") != "agent/0 web/1 web/2" {
		t.Fatalf("containers %v", summary)
	}
}

func TestAppsUsageSamplesIntoHistory(t *testing.T) {
	a, d, h := newUsageTestDocker(t, true)
	t0 := time.Now().Truncate(usageSampleInterval).Add(-2 * usageSampleInterval)
	d.at = [2]time.Time{t0, t0.Add(usageSampleInterval)}
	a.sample(context.Background(), t0)
	d.mu.Lock()
	d.tick = 1
	d.mu.Unlock()
	a.sample(context.Background(), t0.Add(usageSampleInterval))
	a.walks.Wait()

	usage := appsUsageReply(t, h)
	if len(usage.Containers) != 2 || usage.Error != "" || usage.Containers[1].Slot != 2 || *usage.Containers[0].CPUPercent != 20 {
		t.Fatalf("usage %+v", usage)
	}
	if calls := d.calls("/containers/"); calls != 6 {
		t.Fatalf("%d container calls: want a list and two copies per tick, nothing outside Nex", calls)
	}
	// Both copies add up in the application's history on this host.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/stats?object=app&id="+appsTestStack+"&range=10m", nil))
	var history protocol.StatsHistory
	if err := json.Unmarshal(w.Body.Bytes(), &history); err != nil || w.Code != 200 || history.ID != appsTestStack {
		t.Fatalf("history %d %s", w.Code, w.Body.String())
	}
	if cpu := lastKnown(seriesByKey(t, history.Series, "cpu.total")); cpu != 40 {
		t.Fatalf("summed CPU %v", cpu)
	}
	if memory := lastKnown(seriesByKey(t, history.Series, "memory.used")); memory != 200<<20 {
		t.Fatalf("summed memory %v", memory)
	}
	for query, want := range map[string]int{
		"object=app&id=" + appsTestStack + "&range=live": 400, // no realtime for applications
		"object=app&id=../etc&range=10m":                 400,
		"object=app&id=nex-ffffffffffff&range=10m":       404,
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/stats?"+query, nil))
		if w.Code != want {
			t.Fatalf("%s: %d %s", query, w.Code, w.Body.String())
		}
	}
}

func lastKnown(values []*float64) float64 {
	for i := len(values) - 1; i >= 0; i-- {
		if values[i] != nil {
			return *values[i]
		}
	}
	return -1
}

func TestAppsUsageLeavesDockerAloneWhenOff(t *testing.T) {
	a, d, h := newUsageTestDocker(t, false)
	a.sample(context.Background(), time.Now())
	if d.calls("/") != 0 {
		t.Fatalf("a host that runs no applications asked Docker: %v", d.asked)
	}
	if usage := appsUsageReply(t, h); len(usage.Containers) != 0 || usage.Error != "" || !usage.ObservedAt.IsZero() {
		t.Fatalf("usage %+v", usage)
	}

	// Switched on, but Docker is not answering yet: said plainly, and nothing is recorded.
	a.enabled = func() bool { return true }
	closed := httptest.NewServer(http.NotFoundHandler())
	a.base = closed.URL
	closed.Close()
	a.sample(context.Background(), time.Now())
	if usage := appsUsageReply(t, h); usage.Error == "" || len(usage.Containers) != 0 || strings.Contains(usage.Error, "Docker") {
		t.Fatalf("usage %+v", usage)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.objects) != 0 {
		t.Fatalf("history recorded without a sample: %v", h.objects)
	}
}

func TestAppsVolumeSizesAreMeasuredRarelyAndWithinADeadline(t *testing.T) {
	a, d, h := newUsageTestDocker(t, true)
	dir := filepath.Join(t.TempDir(), "nex-0123456789ab-config", "_data")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "settings.db"), make([]byte, 64<<10), 0600); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{"Volumes": []map[string]string{
		{"Name": "nex-0123456789ab-config", "Driver": "local", "Mountpoint": dir},
		{"Name": "someone-elses", "Driver": "local", "Mountpoint": dir},
		{"Name": "nex-0123456789ab-remote", "Driver": "nfs", "Mountpoint": dir},
	}})
	d.volumes = string(b)
	t0 := time.Now().Truncate(usageSampleInterval)
	d.at = [2]time.Time{t0, t0}
	for _, offset := range []time.Duration{0, time.Minute, 4 * time.Minute, appsVolumeInterval + time.Second} {
		a.sample(context.Background(), t0.Add(offset))
		a.walks.Wait()
	}
	if walks := d.calls("/volumes"); walks != 2 {
		t.Fatalf("folders were listed %d times over two intervals; want once per %s", walks, appsVolumeInterval)
	}
	usage := appsUsageReply(t, h)
	if len(usage.Volumes) != 1 || usage.Volumes[0].Name != "config" || usage.Volumes[0].Stack != appsTestStack || usage.Volumes[0].UsedBytes < 64<<10 {
		t.Fatalf("volumes %+v", usage.Volumes)
	}
	// A size is shown only while it is recent.
	if got := freshVolumes(usage.Volumes, usage.Volumes[0].MeasuredAt.Add(appsVolumeMaxAge+time.Second)); len(got) != 0 {
		t.Fatalf("an old size is still shown: %+v", got)
	}

	// A walk that runs out of time reports no size rather than part of one.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if size, ok := dirSize(ctx, dir); ok {
		t.Fatalf("a walk past its deadline reported %d bytes", size)
	}
	if size, ok := dirSize(context.Background(), dir); !ok || size < 64<<10 {
		t.Fatalf("size %d %v", size, ok)
	}
}

func TestAppProcessesAnswerOnlyForAnApplicationCopy(t *testing.T) {
	a, d, h := newFakeAppsDocker(t, true,
		dockerContainer{ID: appsTestWeb1, State: "running", Labels: appsTestTask(appsTestStack, "web", "1", "task1")},
		dockerContainer{ID: appsTestOther, State: "running", Labels: appsTestTask("homelab", "web", "1", "othertask")},
	)
	ask := func(query string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		statsChannelHandler(h, nil).ServeHTTP(w, httptest.NewRequest("GET", "/app-processes"+query, nil))
		return w
	}
	for _, query := range []string{"", "?task=", "?task=../etc", "?task=TASK1", "?task=" + strings.Repeat("a", 65), "?task=a%20b"} {
		if w := ask(query); w.Code != 400 {
			t.Fatalf("%q: %d %s", query, w.Code, w.Body.String())
		}
	}
	// A container outside Nex, or a task not running here, is refused before Docker is asked for processes.
	for _, task := range []string{"othertask", "gone"} {
		if w := ask("?task=" + task); w.Code != 404 {
			t.Fatalf("%s: %d %s", task, w.Code, w.Body.String())
		}
	}
	if n := d.calls("/top"); n != 0 {
		t.Fatalf("processes were listed %d times for a container that is not an application copy", n)
	}

	rows := [][]string{
		{"4021", "0", "1.5", "2048", "3725", "nginx: master process \x1b[31mnginx\n-g daemon off;"},
		{"4090", "33", "bad", "", "", strings.Repeat("x", 3000)},
	}
	for i := 0; i < protocol.AppProcessesMax; i++ {
		rows = append(rows, []string{fmt.Sprint(5000 + i), "33", "0.0", "1024", "60", "worker"})
	}
	d.top = map[string]any{"Titles": appsProcessTitles, "Processes": rows}
	w := ask("?task=task1")
	var got protocol.AppProcesses
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if d.calls("/containers/"+appsTestWeb1+"/top?ps_args=-o+pid%2Cuid%2Cpcpu%2Crss%2Cetimes%2Cargs") != 1 {
		t.Fatalf("asked %v", d.asked)
	}
	first, second := got.Processes[0], got.Processes[1]
	if got.Task != "task1" || len(got.Processes) != protocol.AppProcessesMax || got.Omitted != 2 {
		t.Fatalf("%d processes, %d omitted", len(got.Processes), got.Omitted)
	}
	if first.PID != 4021 || first.UID != 0 || second.UID != 33 || *first.CPUPercent != 1.5 || *first.MemoryBytes != 2<<20 || *first.ElapsedSeconds != 3725 ||
		first.Command != "nginx: master process [31mnginx -g daemon off;" {
		t.Fatalf("first %+v", first)
	}
	// What ps could not give is unknown, and a long command line is cut.
	if second.CPUPercent != nil || second.MemoryBytes != nil || second.ElapsedSeconds != nil || len(second.Command) != protocol.AppProcessCommandMax {
		t.Fatalf("second %+v", second)
	}

	// An answer in other columns than those asked for, or with user names, is not passed on.
	for _, top := range []map[string]any{
		{"Titles": []string{"UID", "PID", "CMD"}, "Processes": [][]string{{"0", "1", "sh"}}},
		{"Titles": appsProcessTitles, "Processes": [][]string{{"1", "root", "0.0", "1024", "60", "sh"}}},
	} {
		d.top = top
		if w := ask("?task=task1"); w.Code != 502 {
			t.Fatalf("%v: %d %s", top, w.Code, w.Body.String())
		}
	}
	a.enabled = func() bool { return false }
	if w := ask("?task=task1"); w.Code != 404 {
		t.Fatalf("applications off: %d %s", w.Code, w.Body.String())
	}
}

func TestAppsUsageReportsFailedHealthChecks(t *testing.T) {
	stopped := strings.Repeat("4", 64)
	passed := strings.Repeat("5", 64)
	healthy := strings.Repeat("6", 64)
	paused, created := strings.Repeat("7", 64), strings.Repeat("8", 64)
	a, d, h := newFakeAppsDocker(t, true,
		dockerContainer{ID: appsTestWeb1, State: "running", Status: "Up 2 minutes (unhealthy)", Labels: appsTestTask(appsTestStack, "web", "1", "failing")},
		dockerContainer{ID: healthy, State: "running", Status: "Up 2 minutes (healthy)", Labels: appsTestTask(appsTestStack, "web", "2", "fine")},
		dockerContainer{ID: stopped, State: "exited", Status: "Exited (137) 1 minute ago", Labels: appsTestTask(appsTestStack, "web", "1", "replaced")},
		dockerContainer{ID: passed, State: "exited", Status: "Exited (0) 1 hour ago", Labels: appsTestTask(appsTestStack, "web", "2", "stopped")},
		dockerContainer{ID: appsTestOther, State: "exited", Labels: appsTestTask("homelab", "web", "1", "other")},
		// A paused copy is sampled, as Docker's own list of running containers has it; one not yet started is not.
		dockerContainer{ID: paused, State: "paused", Status: "Up 3 minutes (Paused)", Labels: appsTestTask(appsTestStack, "web", "3", "paused")},
		dockerContainer{ID: created, State: "created", Status: "Created", Labels: appsTestTask(appsTestStack, "web", "4", "new")},
	)
	health := func(exit int, output string) string {
		b, _ := json.Marshal(map[string]any{"State": map[string]any{"Health": map[string]any{"Status": "unhealthy", "Log": []map[string]any{
			{"End": "2026-11-18T10:00:00Z", "ExitCode": 0, "Output": "ok"},
			{"End": "2026-11-18T10:00:30Z", "ExitCode": exit, "Output": output},
		}}}})
		return string(b)
	}
	d.inspect[appsTestWeb1] = health(1, "curl: (7) Failed to connect\r\n\x07to port 80")
	d.inspect[stopped] = health(-1, "Health check exceeded timeout "+strings.Repeat("é", 400))
	d.inspect[passed] = health(0, "ok")
	d.inspect[appsTestOther] = health(1, "someone else's")
	for range 2 {
		a.sample(context.Background(), time.Now())
		a.walks.Wait()
	}
	usage := appsUsageReply(t, h)
	if len(usage.Containers) != 3 || usage.Containers[2].Slot != 3 || len(usage.Checks) != 2 {
		t.Fatalf("usage %+v", usage)
	}
	running, replaced := usage.Checks[0], usage.Checks[1]
	if running.Task != "failing" || running.Stack != appsTestStack || running.ExitCode != 1 || running.Output != "curl: (7) Failed to connect to port 80" || !running.At.Equal(time.Date(2026, 11, 18, 10, 0, 30, 0, time.UTC)) {
		t.Fatalf("running %+v", running)
	}
	if replaced.Task != "replaced" || replaced.ExitCode != -1 || len(replaced.Output) > protocol.AppCheckOutputMax || !strings.HasSuffix(replaced.Output, "é") {
		t.Fatalf("replaced %+v (%d bytes)", replaced, len(replaced.Output))
	}
	// A running copy is read every tick, a stopped one once; a healthy one and others' never.
	for id, want := range map[string]int{appsTestWeb1: 2, stopped: 1, passed: 1, healthy: 0, appsTestOther: 0} {
		if n := d.calls("/containers/" + id + "/json"); n != want {
			t.Fatalf("%s read %d times, want %d", id[:1], n, want)
		}
	}
}
