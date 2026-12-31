// SPDX-License-Identifier: AGPL-3.0-only
package agent

// Docker exposes statistics only on the local socket. Every five seconds each host
// records its Nex stack totals (app-<stack>) in the same history rings as VM usage.
// GET /app-usage reads per-copy samples and failed health checks, including those
// of stopped copies, from memory. The host pushes nothing to the Controller.
//
// A separate goroutine, per-tick and per-call deadlines and a 64-container limit
// keep slow Docker calls from delaying VM sampling or reports.

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const (
	appsUsageCallTimeout = 2 * time.Second
	appsUsageWorkers     = 4
	// Folder sizes need a walk of every file, so they are measured rarely and within a deadline. A
	// folder the walk did not finish keeps its previous size; it is never given a partial one.
	appsVolumeInterval = 5 * time.Minute
	appsVolumeTimeout  = 30 * time.Second
	appsVolumeMaxAge   = 3 * appsVolumeInterval
)

var (
	appsStackName   = regexp.MustCompile(`^nex-[0-9a-f]{12}$`)
	appsVolumeName  = regexp.MustCompile(`^(nex-[0-9a-f]{12})-([a-z0-9_]{1,64})$`)
	appsContainerID = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type appsUsage struct {
	history *usageHistory
	enabled func() bool // whether this host serves applications; tests replace it
	client  *http.Client
	base    string // Docker's API; tests point it at a fake

	// Only the sampler goroutine uses these.
	prev       map[string]counters                 // container ID → its counters at the previous tick
	checked    map[string]*protocol.AppCheckOutput // stopped container ID → its failed last check, or nil
	measuredAt time.Time                           // when the last folder walk started

	measuring atomic.Bool
	walks     sync.WaitGroup
	mu        sync.Mutex
	latest    protocol.AppsUsage
	tasks     map[string][]string
	volumes   []protocol.AppVolumeUsage
}

func newAppsUsage(history *usageHistory) *appsUsage {
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) { return dialDocker(ctx) }
	a := &appsUsage{history: history, enabled: vmhost.AppsHostEnabled, base: "http://docker", prev: map[string]counters{}, checked: map[string]*protocol.AppCheckOutput{},
		client: &http.Client{Transport: &http.Transport{DialContext: dial, MaxIdleConnsPerHost: appsUsageWorkers}}}
	history.apps = a
	return a
}

// run samples on the same wall-clock 5 s boundaries as the VM sampler until ctx ends.
func (a *appsUsage) run(ctx context.Context) {
	defer a.walks.Wait()
	for {
		a.sample(ctx, time.Now())
		timer := time.NewTimer(time.Until(time.Now().Truncate(usageSampleInterval).Add(usageSampleInterval)))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// get reads one Docker API answer into out, within its own deadline.
func (a *appsUsage) get(ctx context.Context, path string, out any) error {
	ctx, cancel := context.WithTimeout(ctx, appsUsageCallTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.base+path, nil)
	if err != nil {
		return err
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out)
}

type dockerContainer struct {
	ID     string `json:"Id"`
	State  string // running, exited, …
	Status string // in words, with the health check's state while it runs: "Up 2 minutes (unhealthy)"
	Labels map[string]string
}

type appsContainer struct {
	id, stack, service, task string
	slot                     int
}

// appsContainerOf reports whether c is a container of a Nex application, and which.
func appsContainerOf(c dockerContainer) (appsContainer, bool) {
	stack := c.Labels["com.docker.stack.namespace"]
	service, ok := strings.CutPrefix(c.Labels["com.docker.swarm.service.name"], stack+"_")
	if !appsStackName.MatchString(stack) || !ok || service == "" || !appsContainerID.MatchString(c.ID) {
		return appsContainer{}, false
	}
	// A task is named <service>.<slot>.<task>; a one-per-host service has a node ID for a slot.
	var slot int
	if rest, ok := strings.CutPrefix(c.Labels["com.docker.swarm.task.name"], stack+"_"+service+"."); ok {
		n, _, _ := strings.Cut(rest, ".")
		slot, _ = strconv.Atoi(n)
	}
	return appsContainer{c.ID, stack, appspec.PackageServiceName(stack, service), c.Labels["com.docker.swarm.task.id"], slot}, true
}

// appsContainers keeps the containers of Nex applications, in a stable order so the same ones are
// sampled every tick when there are more than the cap. Anything else on the host is ignored.
func appsContainers(list []dockerContainer) []appsContainer {
	var out []appsContainer
	for _, c := range list {
		if app, ok := appsContainerOf(c); ok {
			out = append(out, app)
		}
	}
	slices.SortFunc(out, func(x, y appsContainer) int {
		return cmp.Or(strings.Compare(x.stack, y.stack), strings.Compare(x.service, y.service), cmp.Compare(x.slot, y.slot), strings.Compare(x.id, y.id))
	})
	return out
}

// dockerStats is the part of a one-shot /containers/{id}/stats answer that is used.
type dockerStats struct {
	Read     time.Time `json:"read"`
	CPUStats struct {
		CPUUsage struct {
			TotalUsage uint64 `json:"total_usage"`
		} `json:"cpu_usage"`
	} `json:"cpu_stats"`
	MemoryStats struct {
		Usage uint64            `json:"usage"`
		Limit uint64            `json:"limit"`
		Stats map[string]uint64 `json:"stats"`
	} `json:"memory_stats"`
	Networks map[string]struct {
		RxBytes uint64 `json:"rx_bytes"`
		TxBytes uint64 `json:"tx_bytes"`
	} `json:"networks"`
	BlkioStats struct {
		IOServiceBytesRecursive []struct {
			Op    string `json:"op"`
			Value uint64 `json:"value"`
		} `json:"io_service_bytes_recursive"`
	} `json:"blkio_stats"`
}

// containerUsage fills one copy's usage from its statistics and its counters at the previous tick,
// and returns its counters for the next. A copy with no previous counters, or whose counters went
// backwards because it restarted, has no rates this tick: unknown, never zero.
func containerUsage(u *protocol.AppContainerUsage, s dockerStats, previous counters) counters {
	current := counters{at: s.Read, values: map[string]float64{"cpu": float64(s.CPUStats.CPUUsage.TotalUsage)}}
	if s.Networks != nil {
		var rx, tx float64
		for _, n := range s.Networks {
			rx, tx = rx+float64(n.RxBytes), tx+float64(n.TxBytes)
		}
		current.values["net.rx"], current.values["net.tx"] = rx, tx
	}
	if s.BlkioStats.IOServiceBytesRecursive != nil {
		var read, write float64
		for _, e := range s.BlkioStats.IOServiceBytesRecursive {
			switch strings.ToLower(e.Op) {
			case "read":
				read += float64(e.Value)
			case "write":
				write += float64(e.Value)
			}
		}
		current.values["disk.read"], current.values["disk.write"] = read, write
	}
	rate := func(key string, scale float64) *float64 {
		if v := current.rate(previous, key, scale); !math.IsNaN(v) {
			return &v
		}
		return nil
	}
	u.CPUPercent = rate("cpu", 100/1e9)
	u.NetRxBytesPerSecond, u.NetTxBytesPerSecond = rate("net.rx", 1), rate("net.tx", 1)
	u.DiskReadBytesPerSecond, u.DiskWriteBytesPerSecond = rate("disk.read", 1), rate("disk.write", 1)
	if used := s.MemoryStats.Usage; used > 0 {
		// As Docker's own figure: without the inactive file cache the kernel can reclaim
		// (cgroup v2 names it inactive_file, v1 total_inactive_file).
		inactive, ok := s.MemoryStats.Stats["inactive_file"]
		if !ok {
			inactive = s.MemoryStats.Stats["total_inactive_file"]
		}
		if inactive < used {
			used -= inactive
		}
		u.MemoryUsedBytes = &used
	}
	if limit := s.MemoryStats.Limit; limit > 0 {
		u.MemoryLimitBytes = &limit
	}
	return current
}

var errAppsUsageOff = errors.New("applications are off on this host")

func (a *appsUsage) sample(ctx context.Context, at time.Time) {
	usage, tasks, err := a.read(ctx, at)
	if err != nil {
		clear(a.prev)
		if !errors.Is(err, errAppsUsageOff) {
			usage.Error = "This host could not read its applications' usage; it may still be starting them."
		}
	} else {
		a.measure(ctx, at)
	}
	a.mu.Lock()
	if err == nil {
		usage.Volumes = freshVolumes(a.volumes, at)
	}
	a.latest, a.tasks = usage, tasks
	a.mu.Unlock()
	for stack, points := range appsHistoryPoints(usage) {
		a.history.record("app-"+stack, at, points)
	}
}

func (a *appsUsage) read(ctx context.Context, at time.Time) (protocol.AppsUsage, map[string][]string, error) {
	// Opening the socket could start Docker on a host with applications disabled.
	if !a.enabled() {
		return protocol.AppsUsage{}, nil, errAppsUsageOff
	}
	ctx, cancel := context.WithTimeout(ctx, usageSampleDeadline)
	defer cancel()
	var list []dockerContainer
	// Include stopped containers for health checks. Only running, paused or restarting
	// containers in Nex stacks (nex-<12 hex>) contribute usage samples.
	filter := url.QueryEscape(`{"label":["com.docker.stack.namespace"]}`)
	if err := a.get(ctx, "/containers/json?all=1&filters="+filter, &list); err != nil {
		return protocol.AppsUsage{}, nil, err
	}
	containers := appsContainers(slices.DeleteFunc(slices.Clone(list), func(c dockerContainer) bool {
		return slices.Contains([]string{"created", "exited", "dead", "removing"}, c.State)
	}))
	usage := protocol.AppsUsage{ObservedAt: at.UTC(), Containers: []protocol.AppContainerUsage{}}
	if extra := len(containers) - protocol.AppsUsageMaxContainers; extra > 0 {
		usage.Omitted, containers = extra, containers[:protocol.AppsUsageMaxContainers]
	}
	stats := make([]*dockerStats, len(containers))
	var wg sync.WaitGroup
	turns := make(chan struct{}, appsUsageWorkers)
	for i, c := range containers {
		wg.Add(1)
		turns <- struct{}{}
		go func() {
			defer func() { <-turns; wg.Done() }()
			var s dockerStats
			// A stopped container answers with a zero read time and zero counters.
			if a.get(ctx, "/containers/"+c.id+"/stats?stream=false&one-shot=true", &s) == nil && !s.Read.IsZero() {
				stats[i] = &s
			}
		}()
	}
	wg.Wait()
	tasks := map[string][]string{}
	next := map[string]counters{}
	for i, c := range containers {
		tasks[c.stack] = append(tasks[c.stack], c.task)
		u := protocol.AppContainerUsage{Stack: c.stack, Service: c.service, Slot: c.slot}
		if stats[i] != nil {
			next[c.id] = containerUsage(&u, *stats[i], a.prev[c.id])
		}
		usage.Containers = append(usage.Containers, u)
	}
	a.prev = next // a container that is gone, or not answering, starts its rates again
	usage.Checks = a.checks(ctx, list)
	return usage, tasks, nil
}

// appsChecksPerTick bounds the health checks read in one tick; the rest are read in later ones.
const appsChecksPerTick = 8

// checks reads the last health check of each application copy on this host whose check may have
// failed: a running copy Docker says is unhealthy or still starting, every tick, and a stopped one
// once, since its check cannot change. Docker lists the newest first, so those are read first.
func (a *appsUsage) checks(ctx context.Context, list []dockerContainer) []protocol.AppCheckOutput {
	var out []protocol.AppCheckOutput
	checked, reads := map[string]*protocol.AppCheckOutput{}, 0
	for _, c := range list {
		app, ok := appsContainerOf(c)
		task := c.Labels["com.docker.swarm.task.id"]
		stopped := c.State == "exited" || c.State == "dead"
		// The list has the health state only in Status's words; a list filtered by health would be a
		// second Docker call every tick.
		failing := strings.Contains(c.Status, "(unhealthy)") || strings.Contains(c.Status, "(health: starting)")
		if !ok || !protocol.ValidAppTask(task) || !stopped && !failing {
			continue
		}
		check, known := a.checked[c.ID]
		if !known || !stopped {
			if reads == appsChecksPerTick {
				continue
			}
			reads++
			var err error
			if check, err = a.lastCheck(ctx, app, task); err != nil {
				continue
			}
		}
		if stopped {
			checked[c.ID] = check
		}
		if check != nil && len(out) < protocol.AppsUsageMaxChecks {
			out = append(out, *check)
		}
	}
	a.checked = checked
	return out
}

// lastCheck reads a container's last health check, and returns it when it failed.
func (a *appsUsage) lastCheck(ctx context.Context, c appsContainer, task string) (*protocol.AppCheckOutput, error) {
	var inspect struct {
		State struct {
			Health *struct {
				Log []struct {
					End      time.Time
					ExitCode int
					Output   string
				}
			}
		}
	}
	if err := a.get(ctx, "/containers/"+c.id+"/json", &inspect); err != nil {
		return nil, err
	}
	if h := inspect.State.Health; h != nil && len(h.Log) > 0 {
		if last := h.Log[len(h.Log)-1]; last.ExitCode != 0 {
			return &protocol.AppCheckOutput{Stack: c.stack, Task: task, At: last.End.UTC(), ExitCode: last.ExitCode, Output: protocol.AppPlainText(last.Output, protocol.AppCheckOutputMax)}, nil
		}
	}
	return nil, nil
}

// appsHistoryPoints sums each application's copies on this host into its history points. A sum
// is unknown only when no copy had the value, and an application with no copy running here records
// nothing, so a stopped application leaves a gap as a stopped VM does.
func appsHistoryPoints(usage protocol.AppsUsage) map[string][]historyPoint {
	type sum struct {
		v float64
		n int
	}
	sums := map[string]map[string]*sum{}
	add := func(stack, key string, v float64) {
		if sums[stack][key] == nil {
			sums[stack][key] = &sum{}
		}
		sums[stack][key].v += v
		sums[stack][key].n++
	}
	for _, c := range usage.Containers {
		if sums[c.Stack] == nil {
			sums[c.Stack] = map[string]*sum{}
		}
		for key, v := range map[string]*float64{"cpu": c.CPUPercent, "rx": c.NetRxBytesPerSecond, "tx": c.NetTxBytesPerSecond, "read": c.DiskReadBytesPerSecond, "write": c.DiskWriteBytesPerSecond} {
			if v != nil {
				add(c.Stack, key, *v)
			}
		}
		if c.MemoryUsedBytes != nil {
			add(c.Stack, "memory", float64(*c.MemoryUsedBytes))
		}
	}
	for _, v := range usage.Volumes {
		if sums[v.Stack] != nil {
			add(v.Stack, "storage", float64(v.UsedBytes))
		}
	}
	out := map[string][]historyPoint{}
	for stack, s := range sums {
		point := func(key, group, label, unit, from string) historyPoint {
			v := math.NaN()
			if s[from] != nil {
				v = s[from].v
			}
			return historyPoint{seriesMeta{key, group, label, unit}, v}
		}
		out[stack] = []historyPoint{
			point("cpu.total", "cpu", "CPU", "percent", "cpu"),
			point("memory.used", "memory", "Used", "bytes", "memory"),
			point("net.rx", "network", "Received", "bytes_per_second", "rx"),
			point("net.tx", "network", "Sent", "bytes_per_second", "tx"),
			point("disk.read_bytes", "disk", "Read", "bytes_per_second", "read"),
			point("disk.write_bytes", "disk", "Write", "bytes_per_second", "write"),
			point("storage.used", "storage", "On this host", "bytes", "storage"),
		}
	}
	return out
}

// measure starts a walk of the applications' folders on this host when one is due and none runs.
func (a *appsUsage) measure(ctx context.Context, now time.Time) {
	if now.Sub(a.measuredAt) < appsVolumeInterval || !a.measuring.CompareAndSwap(false, true) {
		return
	}
	a.measuredAt = now
	a.walks.Add(1)
	go func() {
		defer a.walks.Done()
		defer a.measuring.Store(false)
		ctx, cancel := context.WithTimeout(ctx, appsVolumeTimeout)
		defer cancel()
		var list struct {
			Volumes []struct{ Name, Driver, Mountpoint string }
		}
		if a.get(ctx, "/volumes?filters="+url.QueryEscape(`{"name":["nex-"]}`), &list) != nil {
			return
		}
		a.mu.Lock()
		previous := a.volumes
		a.mu.Unlock()
		var out []protocol.AppVolumeUsage
		for _, v := range list.Volumes {
			m := appsVolumeName.FindStringSubmatch(v.Name)
			if m == nil || v.Driver != "local" || !filepath.IsAbs(v.Mountpoint) || len(out) >= protocol.AppsUsageMaxVolumes {
				continue
			}
			if size, ok := dirSize(ctx, v.Mountpoint); ok {
				out = append(out, protocol.AppVolumeUsage{Stack: m[1], Name: m[2], UsedBytes: size, MeasuredAt: time.Now().UTC()})
			} else if i := slices.IndexFunc(previous, func(p protocol.AppVolumeUsage) bool { return p.Stack == m[1] && p.Name == m[2] }); i >= 0 {
				out = append(out, previous[i])
			}
		}
		a.mu.Lock()
		a.volumes = out
		a.mu.Unlock()
	}()
}

// freshVolumes leaves out sizes too old to show.
func freshVolumes(volumes []protocol.AppVolumeUsage, now time.Time) []protocol.AppVolumeUsage {
	out := []protocol.AppVolumeUsage{}
	for _, v := range volumes {
		if now.Sub(v.MeasuredAt) <= appsVolumeMaxAge {
			out = append(out, v)
		}
	}
	return out
}

// dirSize adds up the disk space the files under dir take, or reports false when ctx ends first.
// Links are not followed.
func dirSize(ctx context.Context, dir string) (uint64, bool) {
	var total uint64
	err := filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return nil // an entry that vanished or cannot be read adds nothing
		}
		if info, err := d.Info(); err == nil {
			if st, ok := info.Sys().(*syscall.Stat_t); ok {
				total += uint64(st.Blocks) * 512
			}
		}
		return nil
	})
	return total, err == nil
}

// ServeHTTP answers GET /app-usage with the latest sample.
func (a *appsUsage) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	usage := a.latest
	a.mu.Unlock()
	if usage.Containers == nil {
		usage.Containers = []protocol.AppContainerUsage{}
	}
	if usage.Volumes == nil {
		usage.Volumes = []protocol.AppVolumeUsage{}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(usage)
}
