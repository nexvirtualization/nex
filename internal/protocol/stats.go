// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"strings"
	"time"
	"unicode"
)

// StatsChannelRequest asks the agent to dial POST /api/v1/agent/stats/{Token} with
// "Upgrade: nex-stats". After 101 Switching Protocols the Controller writes HTTP/1.1
// requests on the connection and the agent answers each in order:
//
//	GET /stats?object=vm&id=<uuid>&range=24h
//	GET /stats?object=host&range=10m
//
// A 200 carries a StatsHistory; any other status carries {"error": "..."}. Either side
// closes the connection when it is idle, on restart, or on any protocol error.
type StatsChannelRequest struct {
	Token string `json:"token"`
}

// StatsRanges maps each queryable range to the resolution tier that serves it. "live" is not a
// stored tier: a query for it starts, or renews for StatsLiveLease, one-second sampling of that
// object into a memory-only buffer on the host, and returns what the buffer holds so far.
var StatsRanges = map[string]StatsTier{
	"live": {Step: time.Second, Points: 120},
	"10m":  {Step: 5 * time.Second, Points: 120},
	"24h":  {Step: time.Minute, Points: 1440},
	"30d":  {Step: time.Hour, Points: 720},
	"1y":   {Step: 24 * time.Hour, Points: 365},
}

// StatsLiveLease is how long one-second sampling continues after the last live query. The host
// owns the lease; nothing is scheduled or remembered by the Controller.
const StatsLiveLease = 2 * time.Minute

// StatsLiveObjects caps how many objects one host samples every second at once. A live query
// beyond the cap is refused with 429 rather than slowing every other sample.
const StatsLiveObjects = 8

type StatsTier struct {
	Step   time.Duration
	Points int
}

// StatsHistory is one object's history for one range. Values has exactly one entry per
// step from Start; nil is unknown or not running, never zero. Series and points are
// bounded by the host (128 series, 1440 points).
type StatsHistory struct {
	Object      string        `json:"object"` // "vm", "host" or "app"
	ID          string        `json:"id"`
	HostID      string        `json:"host_id,omitempty"` // set by the Controller relay
	Range       string        `json:"range"`
	StepSeconds int           `json:"step_seconds"`
	Start       time.Time     `json:"start"`
	Series      []StatsSeries `json:"series"`
}

type StatsSeries struct {
	Key    string     `json:"key"`   // stable, e.g. "cpu.vcpu.0", "net.vnet3.rx", "disk.vda.read_bytes"
	Group  string     `json:"group"` // cpu, memory, network, disk, load, temperature, storage
	Label  string     `json:"label"` // operator-facing, e.g. "vCPU 0", "vnet3 rx"
	Unit   string     `json:"unit"`  // percent, bytes, bytes_per_second, iops, load
	Values []*float64 `json:"values"`
}

// Bounds a host keeps to in an AppsUsage reply; the Controller relay checks them again.
const (
	AppsUsageMaxContainers = 64
	AppsUsageMaxVolumes    = 128
)

// AppsUsage is what one host last measured of the application containers running on it, sampled
// every 5 seconds and kept in memory only. A value that could not be measured is absent, which is
// a different fact from zero.
type AppsUsage struct {
	HostID string `json:"host_id,omitempty"` // set by the Controller relay
	// ObservedAt is when the containers were sampled; zero when this host runs no applications.
	ObservedAt time.Time           `json:"observed_at"`
	Containers []AppContainerUsage `json:"containers"`
	// Omitted counts running application containers beyond AppsUsageMaxContainers, not sampled.
	Omitted int              `json:"omitted,omitempty"`
	Volumes []AppVolumeUsage `json:"volumes"`
	// Error says why nothing was sampled although this host runs applications.
	Error string `json:"error,omitempty"`
	// Checks are the failed last health checks of application copies on this host, running or
	// stopped, at most AppsUsageMaxChecks.
	Checks []AppCheckOutput `json:"checks,omitempty"`
}

// Bounds of what a host reports of its copies' health checks and processes; the relay checks them again.
const (
	AppsUsageMaxChecks   = 64
	AppCheckOutputMax    = 512
	AppProcessesMax      = 256
	AppProcessCommandMax = 1024
)

// AppCheckOutput is what the last health check of one copy printed, reported while that check had
// failed: a running copy failing it, or a stopped copy, which Swarm may have replaced for it.
type AppCheckOutput struct {
	Stack    string    `json:"stack"`
	Task     string    `json:"task"`
	At       time.Time `json:"at"`        // when the check ended
	ExitCode int       `json:"exit_code"` // never 0
	Output   string    `json:"output"`    // AppPlainText, at most AppCheckOutputMax bytes
}

// AppProcesses is what ran in one application copy when its host was asked. Nothing keeps it.
type AppProcesses struct {
	HostID     string       `json:"host_id,omitempty"` // set by the Controller relay
	Task       string       `json:"task"`
	ObservedAt time.Time    `json:"observed_at"`
	Processes  []AppProcess `json:"processes"`
	Omitted    int          `json:"omitted,omitempty"` // processes beyond AppProcessesMax, not listed
}

// AppProcess is one process in an application copy, as the host's process list shows it.
type AppProcess struct {
	PID int    `json:"pid"` // as the host numbers it
	UID uint32 `json:"uid"` // the user it runs as
	// CPUPercent is its CPU time over its run time, percent of one core.
	CPUPercent     *float64 `json:"cpu_percent,omitempty"`
	MemoryBytes    *uint64  `json:"memory_bytes,omitempty"` // resident
	ElapsedSeconds *int64   `json:"elapsed_seconds,omitempty"`
	Command        string   `json:"command"` // AppPlainText, at most AppProcessCommandMax bytes
}

// ValidAppTask accepts the form of a Swarm task ID.
func ValidAppTask(task string) bool { return appTaskID.MatchString(task) }

// AppPlainText is s on one line: invalid UTF-8 and other characters that do not print, such as
// U+202E, which reverses the text after it, are dropped, control characters and runs of space
// become one space, and it is cut to at most limit bytes on a character boundary.
func AppPlainText(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r) || unicode.IsControl(r):
			return ' '
		case !unicode.IsPrint(r):
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > limit {
		s = strings.TrimRight(strings.ToValidUTF8(s[:limit], ""), " ")
	}
	return s
}

// AppContainerUsage is one running copy of one service of an application. Rates are averages since
// the previous sample, so they are absent for a copy's first sample and after its counters reset.
type AppContainerUsage struct {
	Stack   string `json:"stack"`          // Application.StackName()
	Service string `json:"service"`        // the service's name in the application's file
	Slot    int    `json:"slot,omitempty"` // the copy's number; absent for a one-per-host service
	// CPUPercent is percent of one host core: 250 is two and a half cores busy.
	CPUPercent *float64 `json:"cpu_percent,omitempty"`
	// MemoryUsedBytes leaves out reclaimable file cache. MemoryLimitBytes is the copy's own limit,
	// or the host's memory when it has none.
	MemoryUsedBytes         *uint64  `json:"memory_used_bytes,omitempty"`
	MemoryLimitBytes        *uint64  `json:"memory_limit_bytes,omitempty"`
	NetRxBytesPerSecond     *float64 `json:"net_rx_bytes_per_second,omitempty"`
	NetTxBytesPerSecond     *float64 `json:"net_tx_bytes_per_second,omitempty"`
	DiskReadBytesPerSecond  *float64 `json:"disk_read_bytes_per_second,omitempty"`
	DiskWriteBytesPerSecond *float64 `json:"disk_write_bytes_per_second,omitempty"`
}

// AppVolumeUsage is the disk space one of an application's folders kept on this host takes, as
// measured at MeasuredAt. These folders are measured every few minutes; share folders are not.
type AppVolumeUsage struct {
	Stack      string    `json:"stack"`
	Name       string    `json:"name"` // the folder's variable, lowercase
	UsedBytes  uint64    `json:"used_bytes"`
	MeasuredAt time.Time `json:"measured_at"`
}
