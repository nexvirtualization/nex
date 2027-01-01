// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Probe func(context.Context) (any, error)

type ProbeResult struct {
	Name, Status, Message   string
	ObservedAt, LastSuccess time.Time
	Data                    any
}

// publicProbeError is an intentionally operator-safe probe reason. Probe errors otherwise
// stay local: OS and command errors may disclose private paths, endpoints or credentials.
type publicProbeError string

func (e publicProbeError) Error() string { return string(e) }

type probeWorker struct {
	probe    Probe
	busy     bool
	deadline time.Time
	started  time.Time
	cancel   context.CancelFunc
	result   ProbeResult
}

// Monitor retains at most one worker per probe, including probes that ignore
// cancellation. A stuck filesystem call cannot consume workers on later ticks.
type Monitor struct {
	mu      sync.Mutex
	timeout time.Duration
	workers map[string]*probeWorker
}

func NewMonitor(timeout time.Duration, probes map[string]Probe) *Monitor {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	m := &Monitor{timeout: timeout, workers: make(map[string]*probeWorker)}
	for name, p := range probes {
		m.workers[name] = &probeWorker{probe: p, result: ProbeResult{Name: name, Status: "unknown", Message: "Not checked yet."}}
	}
	return m
}

// Tick never waits for a probe. Call regularly independently of heartbeat I/O.
func (m *Monitor) Tick(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for _, w := range m.workers {
		if w.busy {
			if !now.Before(w.deadline) {
				w.cancel()
				w.result.Status, w.result.Message = "unknown", "probe deadline exceeded; previous observation retained"
			}
			continue
		}
		if ctx.Err() != nil {
			continue
		}
		w.busy = true
		w.started = now
		timeout := m.timeout
		if w.result.Name == "cpu-baseline" {
			timeout = max(timeout, 30*time.Second)
		}
		w.deadline = now.Add(timeout)
		probeCtx, cancel := context.WithDeadline(ctx, w.deadline)
		w.cancel = cancel
		go m.run(probeCtx, w)
	}
}

func (m *Monitor) run(ctx context.Context, w *probeWorker) {
	data, err := w.probe(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	defer w.cancel()
	w.busy = false
	// Discard late observations even if an uncooperative probe reports success.
	if ctx.Err() != nil || !time.Now().Before(w.deadline) {
		w.result.Status, w.result.Message = "unknown", "probe deadline exceeded; previous observation retained"
		return
	}
	// Timestamp sampling start so a pre-command in-flight probe cannot
	// satisfy a request for fresh post-command inventory.
	w.result.ObservedAt = w.started
	if err != nil {
		w.result.Status, w.result.Message = "failed", probeReason(w.result.Name, err)
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, exec.ErrNotFound) {
			w.result.Status = "unsupported"
		}
		return
	}
	w.result.Data, w.result.Status, w.result.Message = data, "healthy", ""
	w.result.LastSuccess = w.result.ObservedAt
}

func probeReason(name string, err error) string {
	var safe publicProbeError
	if errors.As(err, &safe) {
		return safe.Error()
	}
	switch name {
	case "inventory":
		return "Could not read this host's details."
	case "cpu-models":
		return "Could not read the CPU models this host supports."
	case "block-disks":
		return "Could not list this host's disks."
	case "disk":
		return "Could not read this host's free disk space."
	case "kvm":
		if reason := vmhost.KVMBlocker(); reason != "" {
			return reason
		}
		return "KVM is unavailable"
	case "guest":
		return "Could not read details from the VMs' guest agents."
	case "usage":
		return "Could not read VM usage."
	case "libvirt":
		return "The VM service (libvirt) on this host is not responding."
	default:
		return "This check could not run."
	}
}

func (m *Monitor) Results() []ProbeResult {
	m.mu.Lock()
	defer m.mu.Unlock()
	results := make([]ProbeResult, 0, len(m.workers))
	for _, w := range m.workers {
		if w.busy && !time.Now().Before(w.deadline) {
			w.cancel()
			w.result.Status, w.result.Message = "unknown", "probe deadline exceeded; previous observation retained"
		}
		results = append(results, w.result)
	}
	sort.Slice(results, func(i, j int) bool { return results[i].Name < results[j].Name })
	return results
}

type NativeInventory struct {
	Hostname, OS, AgentVersion, Architecture, CPUModel string
	CPUs                                               int
	UptimeSeconds                                      uint64
	MemoryBytes                                        uint64
	CPUFlags                                           []string
	NICs                                               []NativeNIC
}

type NativeNIC struct {
	Name, MAC, State, Kind, Master, Parent string
	SpeedMbps                              uint32
	Addresses                              []string
}

// nicSpeed reads a sysfs speed file. Virtual and link-down interfaces report -1 or fail
// the read; both mean unknown, reported as 0 so the field is omitted.
func nicSpeed(path string) uint32 {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	speed, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 32)
	if err != nil {
		return 0
	}
	return uint32(speed)
}

// uptimeSeconds reads the whole seconds from /proc/uptime; 0 (omitted) when unreadable.
func uptimeSeconds(path string) uint64 {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	field, _, _ := strings.Cut(string(b), ".")
	seconds, _ := strconv.ParseUint(field, 10, 64)
	return seconds
}

// nicTopology reports the bridge/bond a device is enslaved to and, for VLAN devices, the
// raw device they sit on, so clients can present networks instead of plumbing.
func nicTopology(name string) (master, parent string) {
	if target, err := os.Readlink("/sys/class/net/" + name + "/master"); err == nil {
		master = filepath.Base(target)
	}
	if b, err := os.ReadFile("/proc/net/vlan/" + name); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "Device:") {
				parent = strings.TrimSpace(strings.TrimPrefix(line, "Device:"))
			}
		}
	}
	return master, parent
}

// nicKind classifies a host interface for uplink selection: physical NICs and bonds
// can carry guest VLANs; bridges, VLAN devices, loopback and taps cannot.
func nicKind(name string, flags net.Flags) string {
	sys := "/sys/class/net/" + name
	switch {
	case flags&net.FlagLoopback != 0:
		return "loopback"
	case exists(sys + "/bridge"):
		return "bridge"
	case exists(sys + "/bonding"):
		return "bond"
	case exists("/proc/net/vlan/" + name):
		return "vlan"
	case exists(sys + "/device"):
		return "physical"
	}
	return "virtual"
}
func exists(path string) bool { _, err := os.Stat(path); return err == nil }

type DiskCapacity struct {
	Path                       string
	TotalBytes, AvailableBytes uint64
}

// NativeProbes only observes the local machine; it never changes VM or host state.
// usage may be nil, which omits the usage probe.
func NativeProbes(version string, usage *usageSampler) map[string]Probe {
	probes := map[string]Probe{
		"inventory": func(ctx context.Context) (any, error) { return readInventory(version) },
		"cpu-models": func(ctx context.Context) (any, error) {
			// Domain capabilities mark which named models can actually run here;
			// virsh cpu-models lists every QEMU name, including unusable baselines.
			caps, err := virsh(ctx, "domcapabilities", "--virttype", "kvm", "--arch", "x86_64", "--machine", "q35")
			if err != nil {
				return nil, err
			}
			models, err := vmhost.UsableCPUModels([]byte(caps))
			if err != nil {
				return nil, err
			}
			// max is a CPU mode, not a custom model.
			models = slices.DeleteFunc(models, func(model string) bool { return model == "max" })
			if vmhost.SupportsCPUMode([]byte(caps), "maximum") {
				models = append(models, "max")
				sort.Strings(models)
			}
			return models, nil
		},
		"block-disks": func(ctx context.Context) (any, error) { return readBlockDisks(ctx, "/sys/block") },
		"disk": func(ctx context.Context) (any, error) {
			var stat syscall.Statfs_t
			if err := syscall.Statfs("/", &stat); err != nil {
				return nil, err
			}
			return DiskCapacity{"/", stat.Blocks * uint64(stat.Bsize), stat.Bavail * uint64(stat.Bsize)}, nil
		},
		"kvm": func(ctx context.Context) (any, error) {
			f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
			if err != nil {
				return nil, err
			}
			return nil, f.Close()
		},
		"guest": guestProbe(),
		"libvirt": func(ctx context.Context) (any, error) {
			ids, err := virsh(ctx, "list", "--all", "--uuid")
			if err != nil {
				return nil, err
			}
			names := strings.Fields(ids)
			if len(names) > 256 {
				return nil, publicProbeError("This host has more than 256 VMs, which is more than Nex can show.")
			}
			vms := make([]protocol.VM, 0, len(names))
			for _, id := range names {
				// domstate/domname answer from the domain object only; dominfo can block on
				// libvirt 11 (Debian 13) querying the security model, stalling the probe.
				var name string
				state, err := virsh(ctx, "domstate", id)
				if err == nil {
					name, err = virsh(ctx, "domname", id)
				}
				if err != nil {
					// A migration can remove a domain between list and lookup.
					// Only a successful second list can confirm it is gone.
					current, listErr := virsh(ctx, "list", "--all", "--uuid")
					if listErr != nil || slices.Contains(strings.Fields(current), id) {
						return nil, err
					}
					continue
				}
				vm := protocol.VM{ID: id, Name: strings.TrimSpace(name), State: strings.TrimSpace(state)}
				if vm.State == "" {
					vm.State = "unknown"
				}
				vms = append(vms, vm)
			}
			return vms, nil
		},
	}
	if usage != nil {
		probes["usage"] = usageProbe(usage)
	}
	return probes
}

// Guest facts are refreshed per running VM once a minute while the agent answers, and
// every ten seconds while its channel is attached but unanswered; channel states are
// read from libvirt on every probe. Agent questions run after every VM was observed,
// oldest cache first, and stop when the probe deadline is closer than one question could
// take, so a hung guest delays other guests' facts by a tick instead of losing them.
const (
	guestFactsTTL    = time.Minute
	guestFactsRetry  = 10 * time.Second
	guestAgentBudget = 1500 * time.Millisecond
)

type guestObservation struct {
	VMID  string
	Guest *protocol.GuestInfo
}

// guestProbe observes the console channels and guest agent of every running VM. It is
// separate from the libvirt probe so a slow guest never hides VM power states.
func guestProbe() Probe { return recordingGuestProbe(nil) }

func recordingGuestProbe(record func(context.Context, map[string]protocol.DetectedOS)) Probe {
	// Facts are cached per VM in memory; a VM that leaves the running list is dropped.
	type cached struct {
		at    time.Time
		facts *protocol.GuestInfo
	}
	cache := map[string]cached{}
	return func(ctx context.Context) (any, error) {
		ids, err := virsh(ctx, "list", "--uuid")
		if err != nil {
			return nil, err
		}
		running := strings.Fields(ids)
		if len(running) > 256 {
			return nil, publicProbeError("This host has more than 256 VMs, which is more than Nex can show.")
		}
		seen := map[string]bool{}
		out := make([]guestObservation, 0, len(running))
		var due []int // indexes into out whose agent should be asked this tick
		for _, id := range running {
			seen[id] = true
			g, err := vmhost.ObserveGuest(ctx, id)
			if err != nil {
				if ctx.Err() != nil {
					return nil, err
				}
				continue // the VM stopped between list and dumpxml; the libvirt probe reports its state
			}
			out = append(out, guestObservation{id, g})
			if g.Agent != "unresponsive" { // channel not attached: nothing to ask
				delete(cache, id)
				continue
			}
			c, ok := cache[id]
			ttl := guestFactsTTL
			if !ok || c.facts.Agent != "connected" {
				ttl = guestFactsRetry
			}
			if ok && time.Since(c.at) < ttl {
				if c.facts.Agent == "connected" {
					g.Agent, g.OS, g.OSID, g.Hostname, g.Addresses = c.facts.Agent, c.facts.OS, c.facts.OSID, c.facts.Hostname, c.facts.Addresses
				}
				continue
			}
			due = append(due, len(out)-1)
		}
		sort.SliceStable(due, func(i, j int) bool { return cache[out[due[i]].VMID].at.Before(cache[out[due[j]].VMID].at) })
		detected := map[string]protocol.DetectedOS{}
		for _, i := range due {
			if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < guestAgentBudget {
				break // asked on a later tick; the VM stays unresponsive until then
			}
			vmhost.GuestFacts(ctx, out[i].VMID, out[i].Guest)
			cache[out[i].VMID] = cached{time.Now(), out[i].Guest}
			g := out[i].Guest
			facts := protocol.DetectedOS{OS: g.OS, OSID: g.OSID, ObservedAt: time.Now().UTC()}
			if g.Agent == "connected" && facts.Valid() == nil {
				detected[out[i].VMID] = facts
			}
		}
		if record != nil && len(detected) != 0 {
			record(ctx, detected)
		}
		for id := range cache {
			if !seen[id] {
				delete(cache, id)
			}
		}
		return out, nil
	}
}

// The sampler uses domstats --raw --nowait because dominfo or a blocking monitor
// query can wait minutes for a shutdown job. CPU time, balloon allocation and vCPU
// count remain available. A busy monitor can leave host RSS and block sizes unknown
// (nil in protocol.VMUsage), so callers must distinguish missing values from zero.
const (
	// A sample this old is dropped rather than re-reported, and is never used as the base of
	// a rate. It bounds how wrong a wedged sampler can make the display.
	usageMaxAge = 2 * time.Minute
	// Above this the arithmetic is reporting a broken counter, not a busy VM.
	usageMaxPercent = 1000
	// A denominator beyond this is a misparse, not a machine. It also keeps delta*100 inside
	// uint64 for every value that survives the clamp below.
	usageMaxVCPUs = 1024
)

type usageObservation struct {
	VMID  string
	Usage *protocol.VMUsage
}

// usageSample is the previous raw counter (for the next rate) and the last usage reported for
// this VM (so a VM libvirt could not answer for re-reports it unchanged instead of disappearing).
type usageSample struct {
	at    time.Time
	cpuNS uint64
	usage protocol.VMUsage
}

// usageProbe reads cached samples so slow queries don't delay power reports.
// Only a failed domain listing fails the probe because the UI treats a failed
// check as a host problem even if just one VM lacks counters.
func usageProbe(sampler *usageSampler) Probe {
	return func(ctx context.Context) (any, error) { return sampler.observations() }
}

// usageRate calculates whole-percent vCPU use on the host from two counters.
// A restart or stale interval leaves the rate unknown for one sample. Round windows
// up to at least 1 ms because a zero window invalidates the entire Controller report.
func usageRate(previous usageSample, at time.Time, cpuNS, vcpus uint64) (uint16, uint32, bool) {
	window := at.Sub(previous.at)
	if window <= 0 || window > usageMaxAge || vcpus == 0 || vcpus > usageMaxVCPUs || cpuNS < previous.cpuNS {
		return 0, 0, false
	}
	ms := window.Milliseconds()
	if ms < 1 {
		ms = 1
	}
	delta := cpuNS - previous.cpuNS
	denominator := uint64(window.Nanoseconds()) * vcpus
	// Compare before multiplying. delta*100 wraps uint64 once delta passes ~1.8e17ns,
	// and a wrapped product can land on a plausible small number instead of an obvious one.
	if delta/100 > denominator/10 {
		return usageMaxPercent, uint32(ms), true
	}
	percent := (delta*100 + denominator/2) / denominator
	if percent > usageMaxPercent {
		percent = usageMaxPercent
	}
	return uint16(percent), uint32(ms), true
}

type domainStats struct {
	cpuNS             uint64
	vcpus             uint64
	balloonCurrentKiB uint64
	balloonMaximumKiB uint64
	balloonRSSKiB     *uint64
	diskUsedBytes     *uint64
	diskCapacityBytes *uint64
}

// parseDomainStats requires cpu.time to compute the next rate. Other counters may be absent.
// Checking the image directory excludes mounted installers in nex/iso and unrecognized
// paths without another libvirt call.
func parseDomainStats(vmID, out string) (domainStats, bool) {
	fields := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if key, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			fields[key] = value
		}
	}
	number := func(key string) (uint64, bool) {
		v, err := strconv.ParseUint(fields[key], 10, 64)
		return v, err == nil
	}
	var s domainStats
	var ok bool
	if s.cpuNS, ok = number("cpu.time"); !ok {
		return s, false
	}
	s.vcpus, _ = number("vcpu.current")
	s.balloonCurrentKiB, _ = number("balloon.current")
	s.balloonMaximumKiB, _ = number("balloon.maximum")
	if rss, present := number("balloon.rss"); present {
		s.balloonRSSKiB = &rss
	}
	count, _ := number("block.count")
	if count > 64 {
		count = 64
	}
	var used, capacity uint64
	counted := false
	for i := uint64(0); i < count; i++ {
		prefix := "block." + strconv.FormatUint(i, 10) + "."
		path := fields[prefix+"path"]
		if path == "" || !vmImageDir(filepath.Dir(path), vmID) {
			continue // a CD drive, or an image outside the layout Nex owns
		}
		physical, havePhysical := number(prefix + "physical")
		size, haveCapacity := number(prefix + "capacity")
		if !havePhysical || !haveCapacity {
			continue // libvirt answered this domain without the monitor
		}
		used, capacity, counted = used+physical, capacity+size, true
	}
	if counted {
		s.diskUsedBytes, s.diskCapacityBytes = &used, &capacity
	}
	return s, true
}

// vmImageDir reports that dir is vmID's folder: <name>-<id> under nex/vms, or the Controller
// appliance's nex/controller/<id>, the only folder named by a bare ID.
func vmImageDir(dir, vmID string) bool {
	return protocol.StorageFolderOf(filepath.Base(dir), vmID) ||
		strings.HasSuffix(strings.ToLower(dir), "/"+protocol.NexShareControllerDir+"/"+strings.ToLower(vmID))
}

func kiBToBytes(v *uint64) *uint64 {
	if v == nil {
		return nil
	}
	bytes := *v * 1024
	return &bytes
}

func readInventory(version string) (NativeInventory, error) {
	v := NativeInventory{AgentVersion: version, Architecture: runtime.GOARCH, CPUs: runtime.NumCPU()}
	var err error
	v.Hostname, err = os.Hostname()
	if err != nil {
		return v, err
	}
	cpu, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return v, err
	}
	for _, line := range strings.Split(string(cpu), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "model name":
			if v.CPUModel == "" {
				v.CPUModel = strings.TrimSpace(value)
			}
		case "flags", "Features":
			if v.CPUFlags == nil {
				v.CPUFlags = strings.Fields(value)
			}
		}
	}
	mem, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return v, err
	}
	for _, line := range strings.Split(string(mem), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "MemTotal:" {
			kb, e := strconv.ParseUint(fields[1], 10, 64)
			if e != nil {
				return v, e
			}
			v.MemoryBytes = kb * 1024
		}
	}
	osRelease, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return v, err
	}
	for _, line := range strings.Split(string(osRelease), "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			v.OS = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"'")
		}
	}
	v.UptimeSeconds = uptimeSeconds("/proc/uptime")
	v.NICs, err = readNICs()
	return v, err
}

func cpuModels(output string) ([]string, error) {
	seen := map[string]bool{}
	for _, model := range strings.Fields(output) {
		if !protocol.ValidCPUModel(model) {
			return nil, publicProbeError("libvirt reported a CPU model name Nex cannot read.")
		}
		seen[model] = true
	}
	if len(seen) > 256 {
		return nil, publicProbeError("libvirt reported more CPU models than Nex can show.")
	}
	models := make([]string, 0, len(seen))
	for model := range seen {
		models = append(models, model)
	}
	sort.Strings(models)
	return models, nil
}

// readNICs observes every host interface with its kind, topology, state and addresses.
func readNICs() ([]NativeNIC, error) {
	nics, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []NativeNIC
	for _, nic := range nics {
		n := NativeNIC{Name: nic.Name, MAC: nic.HardwareAddr.String(), State: "unknown", Kind: nicKind(nic.Name, nic.Flags)}
		n.Master, n.Parent = nicTopology(nic.Name)
		if state, e := os.ReadFile("/sys/class/net/" + nic.Name + "/operstate"); e == nil {
			n.State = strings.TrimSpace(string(state))
		}
		n.SpeedMbps = nicSpeed("/sys/class/net/" + nic.Name + "/speed")
		addresses, e := nic.Addrs()
		if e != nil {
			return nil, e
		}
		for _, address := range addresses {
			n.Addresses = append(n.Addresses, address.String())
		}
		out = append(out, n)
	}
	return out, nil
}

// reported is the NIC as the Controller and the managed engine see it.
func (n NativeNIC) reported() protocol.NIC {
	return protocol.NIC{Name: n.Name, MAC: n.MAC, Kind: n.Kind, Master: n.Master, Parent: n.Parent, State: n.State, SpeedMbps: n.SpeedMbps, Addresses: append([]string(nil), n.Addresses...)}
}

// HostNICs is the same interface observation the inventory probe reports, for callers that
// need the host's bridges and their physical ports outside the probe cycle.
func HostNICs() ([]protocol.NIC, error) {
	nics, err := readNICs()
	if err != nil {
		return nil, err
	}
	out := make([]protocol.NIC, len(nics))
	for i, n := range nics {
		out[i] = n.reported()
	}
	return out, nil
}

func permanentNICMACs(ctx context.Context, nics []protocol.NIC) {
	for i := range nics {
		if nics[i].Kind != "physical" || ctx.Err() != nil {
			continue
		}
		cmd := exec.CommandContext(ctx, "ethtool", "-P", nics[i].Name)
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		cmd.WaitDelay = time.Second
		var output cappedOutput
		cmd.Stdout = &output
		cmd.Stderr = io.Discard
		if cmd.Run() == nil {
			nics[i].PermanentMAC = parsePermanentNICMAC(output.String())
		}
	}
}

func parsePermanentNICMAC(output string) string {
	const prefix = "Permanent address: "
	value, ok := strings.CutPrefix(strings.TrimSpace(output), prefix)
	if !ok {
		return ""
	}
	hw, err := net.ParseMAC(value)
	if err != nil || len(hw) != 6 || hw[0]&1 != 0 || (hw[0]|hw[1]|hw[2]|hw[3]|hw[4]|hw[5]) == 0 {
		return ""
	}
	return hw.String()
}

// cappedOutput bounds subprocess memory as well as its execution time.
type cappedOutput struct{ bytes.Buffer }

func (b *cappedOutput) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 1024*1024 {
		return 0, publicProbeError("libvirt response exceeded 1 MiB")
	}
	return b.Buffer.Write(p)
}
func virsh(ctx context.Context, args ...string) (string, error) {
	// libvirt rejects virConnectGetDomainCapabilities on a readonly connection,
	// even though virsh domcapabilities only observes host capabilities. Keep
	// every other inventory query readonly.
	prefix := []string{"--readonly", "--connect", "qemu:///system"}
	if len(args) > 0 && args[0] == "domcapabilities" {
		prefix = []string{"--connect", "qemu:///system"}
	}
	cmd := exec.CommandContext(ctx, "virsh", append(prefix, args...)...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.WaitDelay = time.Second
	var output cappedOutput
	cmd.Stdout = &output
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("libvirt query: %w", err)
	}
	return output.String(), nil
}

func (m *Monitor) Snapshot() *protocol.Inventory {
	out := &protocol.Inventory{}
	var guests []guestObservation
	var usage []usageObservation
	for _, r := range m.Results() {
		check := protocol.Check{Name: r.Name, Status: r.Status, ObservedAt: r.ObservedAt, Error: r.Message}
		if !r.LastSuccess.IsZero() {
			t := r.LastSuccess
			check.LastSuccess = &t
		}
		out.Checks = append(out.Checks, check)
		switch data := r.Data.(type) {
		case NativeInventory:
			out.ObservedAt = r.LastSuccess
			out.Hostname = data.Hostname
			out.CPUModel = data.CPUModel
			out.CPUCount = data.CPUs
			out.MemoryBytes = data.MemoryBytes
			for _, flag := range data.CPUFlags {
				switch flag {
				case "vmx", "svm", "tpr_shadow", "vnmi", "flexpriority", "ept", "ept_ad", "vpid",
					"npt", "lbrv", "svm_lock", "nrip_save", "tsc_scale", "vmcb_clean", "flushbyasid",
					"decodeassists", "pausefilter", "pfthreshold", "avic", "v_vmsave_vmload", "vgif", "x2avic", "v_spec_ctrl":
					out.Virtualization = append(out.Virtualization, flag)
				}
			}
			out.OSVersion = data.OS
			out.AgentVersion = data.AgentVersion
			out.UptimeSeconds = data.UptimeSeconds
			for _, n := range data.NICs {
				out.NICs = append(out.NICs, n.reported())
			}
		case DiskCapacity:
			out.Disks = append(out.Disks, protocol.Disk{Name: data.Path, SizeBytes: data.TotalBytes, AvailableBytes: &data.AvailableBytes})
		case []protocol.Disk:
			out.Disks = append(out.Disks, data...)
		case protocol.ImageStatus:
			// Retained data from a failed probe is not attached: the record must be current.
			if r.Status == "healthy" {
				image := data
				out.Image = &image
			}
		case []protocol.VM:
			out.VMs = append([]protocol.VM(nil), data...)
		case []string:
			if r.Status == "healthy" {
				out.CPUModels = append([]string(nil), data...)
			}
		case protocol.CPUBaseline:
			if r.Status == "healthy" {
				copy := data
				copy.Features = append([]protocol.CPUFeature(nil), data.Features...)
				out.CPUBaseline = &copy
			}
		case []guestObservation:
			// Retained data from a failed or overdue guest probe is not attached: facts must be current.
			if r.Status == "healthy" {
				guests = data
			}
		case []usageObservation:
			// Retained data from a failed or overdue usage probe is not attached: a rate
			// must describe the window it claims.
			if r.Status == "healthy" {
				usage = data
			}
		}
	}
	// Guest facts and usage describe running VMs only; a VM the libvirt probe no longer sees
	// running keeps neither.
	for i := range out.VMs {
		for _, g := range guests {
			if strings.EqualFold(g.VMID, out.VMs[i].ID) && out.VMs[i].State == "running" {
				out.VMs[i].Guest = g.Guest
			}
		}
		for _, u := range usage {
			if strings.EqualFold(u.VMID, out.VMs[i].ID) && out.VMs[i].State == "running" {
				out.VMs[i].Usage = u.Usage
			}
		}
	}
	return out
}

func readBlockDisks(ctx context.Context, root string) ([]protocol.Disk, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	disks := []protocol.Disk{}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !physicalDisk(entry.Name()) {
			continue
		}
		size, e := os.ReadFile(root + "/" + entry.Name() + "/size")
		if e != nil {
			return nil, e
		}
		sectors, e := strconv.ParseUint(strings.TrimSpace(string(size)), 10, 64)
		if e != nil {
			return nil, e
		}
		if sectors > ^uint64(0)/512 {
			return nil, publicProbeError("A disk reported a size too large to read.")
		}
		if sectors == 0 {
			continue // no media, such as an empty card reader
		}
		if len(disks) == 256 {
			return nil, publicProbeError("This host has more than 256 disks, which is more than Nex can show.")
		}
		disks = append(disks, protocol.Disk{Name: "/dev/" + entry.Name(), SizeBytes: sectors * 512})
	}
	return disks, nil
}

// WatchLibvirt supplements periodic reconciliation with read-only libvirt events.
// Missing virsh or interrupted event streams leave periodic probes authoritative.
func (m *Monitor) WatchLibvirt(ctx context.Context) {
	for ctx.Err() == nil {
		cmd := exec.CommandContext(ctx, "virsh", "--readonly", "--connect", "qemu:///system", "event", "--all", "--loop")
		cmd.WaitDelay = time.Second
		cmd.Stderr = io.Discard
		cmd.Stdout = &eventOutput{ctx: ctx, monitor: m}
		_ = cmd.Run()
		timer := time.NewTimer(5 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// Event payloads are discarded, so neither a long line nor an event storm grows
// memory. Reconciliation is coalesced to at most once per second.
type eventOutput struct {
	ctx     context.Context
	monitor *Monitor
	last    time.Time
}

func (w *eventOutput) Write(p []byte) (int, error) {
	if bytes.IndexByte(p, '\n') >= 0 && time.Since(w.last) >= time.Second {
		w.last = time.Now()
		w.monitor.Tick(w.ctx)
	}
	return len(p), nil
}
