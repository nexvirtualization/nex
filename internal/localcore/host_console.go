// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/nexupdate"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/version"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// The routes in this file serve the host console: what an operator needs at the machine's own
// screen to run the hypervisor without a Controller. They observe or ask; the work stays in
// the engines they call.

// hostStatus is the host-local view of this machine, merged into GET /host.
func (s *Service) hostStatus(hostID string, preflight vmhost.Preflight) map[string]any {
	inv, _ := agent.HostInventory()
	out := map[string]any{
		"version":                version.Version,
		"uptime_seconds":         inv.UptimeSeconds,
		"cpu_model":              inv.CPUModel,
		"cpu_count":              inv.CPUs,
		"memory_total_bytes":     inv.MemoryBytes,
		"memory_available_bytes": memoryAvailableBytes(),
		"disk":                   diskUsageOf(s.cfg.Engine.StorageDir),
		"controller_status":      controllerStatus(hostID),
		"management":             nil,
		"web_url":                "",
	}
	checks := []map[string]string{}
	for _, blocker := range preflight.Blockers {
		checks = append(checks, map[string]string{"name": "preflight", "status": "failed", "detail": blocker})
	}
	mgmtAddr := ""
	if st, err := vmhost.ReadManagementNetworkStatus(s.cfg.AgentStateDir); err == nil && st != nil {
		view := managementView(st, inv.NICs)
		out["management"] = view
		mgmtAddr, _ = view["address"].(string)
		if check, ok := managementCheck(st); ok {
			checks = append(checks, check)
		}
	}
	out["web_url"] = s.webURL(mgmtAddr)
	out["checks"] = checks
	return out
}

type diskUsage struct {
	TotalBytes uint64 `json:"total_bytes"`
	FreeBytes  uint64 `json:"free_bytes"`
}

// diskUsageOf is the drive that holds path: the size of the whole disk when path's file system is
// on a partition of it, else of the file system, and the file system's free space, the only free
// space on the drive Core can use. The rest of the drive (system image slots, boot partitions)
// counts as used. It is nil for an unset or unreadable path.
func diskUsageOf(path string) *diskUsage {
	var fs syscall.Statfs_t
	var st syscall.Stat_t
	if path == "" || syscall.Statfs(path, &fs) != nil || syscall.Stat(path, &st) != nil {
		return nil
	}
	u := &diskUsage{TotalBytes: uint64(fs.Blocks) * uint64(fs.Bsize), FreeBytes: uint64(fs.Bavail) * uint64(fs.Bsize)}
	major, minor := (st.Dev>>8)&0xfff|(st.Dev>>32)&^0xfff, st.Dev&0xff|(st.Dev>>12)&^0xff
	u.TotalBytes = max(u.TotalBytes, driveBytes(fmt.Sprintf("/sys/dev/block/%d:%d", major, minor)))
	return u
}

// driveBytes is the size of the disk a partition's sysfs directory belongs to, or 0 when dev is
// not a partition (a whole disk, LVM or an encrypted volume).
func driveBytes(dev string) uint64 {
	if _, err := os.Stat(filepath.Join(dev, "partition")); err != nil {
		return 0
	}
	b, err := os.ReadFile(dev + "/../size") // the kernel resolves .. from the symlink's target
	if err != nil {
		return 0
	}
	sectors, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return sectors * 512
}

func memoryAvailableBytes() uint64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if fields := strings.Fields(line); len(fields) >= 2 && fields[0] == "MemAvailable:" {
			kb, _ := strconv.ParseUint(fields[1], 10, 64)
			return kb * 1024
		}
	}
	return 0
}

// controllerStatus is the embedded agent's process-scoped observation of its Controller.
func controllerStatus(hostID string) map[string]any {
	if hostID == "" {
		return map[string]any{"state": "not_enrolled", "last_report_at": nil}
	}
	connected, last := agent.ControllerLink()
	state, at := "disconnected", any(nil)
	if connected {
		state = "connected"
	}
	if !last.IsZero() {
		at = last.UTC().Format(time.RFC3339)
	}
	return map[string]any{"state": state, "last_report_at": at}
}

// managementView is the management NIC's live configuration. The address is the one br0
// holds now (a DHCP lease included), falling back to the configured one.
func managementView(st *protocol.ManagementNetworkStatus, nics []agent.NativeNIC) map[string]any {
	view := map[string]any{"mode": "", "address": "", "gateway": st.ObservedGateway, "dns": []string{}, "stage": st.Stage}
	spec := st.Current
	if spec == nil {
		spec = st.Spec
	}
	if spec == nil {
		return view
	}
	view["dns"] = append([]string{}, spec.DNS...)
	for _, nic := range spec.Interfaces {
		if !nic.Management {
			continue
		}
		view["mode"], view["address"] = nic.Mode, nic.Address
		if nic.Gateway != "" && st.ObservedGateway == "" {
			view["gateway"] = nic.Gateway
		}
	}
	for _, nic := range nics {
		if nic.Name != "br0" {
			continue
		}
		for _, a := range nic.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is4() {
				view["address"] = a
				return view
			}
		}
	}
	return view
}

// managementCheck reports a network change that is not settled: the operator has something
// to confirm, or the host undid a change it was not asked to keep.
func managementCheck(st *protocol.ManagementNetworkStatus) (map[string]string, bool) {
	switch st.Stage {
	case protocol.ManagementNetworkStaged:
		return map[string]string{"name": "management-network", "status": "warning", "detail": "a change is staged and not applied"}, true
	case protocol.ManagementNetworkApplied:
		return map[string]string{"name": "management-network", "status": "warning", "detail": "a change is applied and rolls back in " + strconv.Itoa(st.SecondsRemaining) + " s unless confirmed"}, true
	case protocol.ManagementNetworkRolledBack:
		if !st.RequestedRollback {
			return map[string]string{"name": "management-network", "status": "failed", "detail": "the last change was rolled back: " + st.LastError}, true
		}
	}
	return nil, false
}

// webURL is where this host's own web page answers: the configured listen port on the listen
// address, or on the management address when the listener is bound to every address.
func (s *Service) webURL(managementAddress string) string {
	if s.cfg.ListenAddr == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(s.cfg.ListenAddr)
	if err != nil {
		return ""
	}
	if ip, err := netip.ParseAddr(host); host == "" || err == nil && ip.IsUnspecified() {
		host = managementAddress
		if p, err := netip.ParsePrefix(managementAddress); err == nil {
			host = p.Addr().String()
		}
	}
	if host == "" {
		host, _ = os.Hostname()
	}
	if port != "443" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return "https://" + host
}

// consoleVM is a VM row plus whether the cluster's applied configuration owns it, so the
// console knows to power it through the cluster route.
type consoleVM struct {
	vmhost.VM
	ClusterManaged bool `json:"cluster_managed"`
}

// clusterManagedVMs is the set of VM IDs in this host's applied cluster configuration.
func (s *Service) clusterManagedVMs(ctx context.Context) map[string]bool {
	ids := map[string]bool{}
	applied, _ := vmhost.NewManaged(filepath.Join(s.cfg.AgentStateDir, vmhost.JournalDir)).Applied(ctx)
	for _, vm := range applied.VMs {
		ids[vm.ID] = true
	}
	return ids
}

// clusterVMPower is POST /cluster/vms/{id}/power: the same vm-power command a Controller sends,
// journaled on the VM's owner host and judged by the same admission.
func (s *Service) clusterVMPower(w http.ResponseWriter, r *http.Request) {
	var v struct {
		RequestID string `json:"request_id"`
		Action    string `json:"action"`
	}
	if !decode(w, r, &v) {
		return
	}
	id := r.PathValue("id")
	if !clusterRequestID.MatchString(v.RequestID) || !clusterRequestID.MatchString(id) || !protocol.ValidPowerAction(v.Action) {
		fail(w, http.StatusBadRequest, "request_id, VM id and action (start, shutdown, reboot, force-stop or force-reboot) are required")
		return
	}
	a := s.clusterAgent(w)
	if a == nil {
		return
	}
	targetHostID := a.store.State.HostID
	if membership, err := agent.Membership(a.store); err == nil && membership.MasterHostID == a.store.State.HostID {
		if rec, found, err := agent.ClusterVMRecordByID(a.store, id); err == nil && found {
			if rec.HostID != "" {
				targetHostID = rec.HostID
			}
			known := false
			if targetHostID == a.store.State.HostID {
				known = s.clusterCommandKnown(r.Context(), v.RequestID)
			} else if _, status, err := agent.PeerGetHostCommand(r.Context(), a.store, targetHostID, v.RequestID); err == nil && status == http.StatusOK {
				known = true
			}
			if !known {
				if pendingMigrationBlocks(rec.PendingMigration) {
					fail(w, http.StatusConflict, "the VM is moving to another host; power requests wait until the move ends")
					return
				}
				if v.Action == "start" && agent.ClusterHostMaintenance(a.store, targetHostID) {
					fail(w, http.StatusConflict, "the VM's host is in maintenance; the cluster master refuses starts there")
					return
				}
			}
		}
	}
	s.queueHostCommand(w, r, targetHostID, protocol.Command{OperationID: v.RequestID, Kind: "vm-power", Power: &protocol.VMPowerRequest{
		VMID: id, ClusterID: a.store.State.ClusterID, HostID: targetHostID, Action: v.Action}})
}

// clusterVMWait bounds how long a host power request waits for cluster VM shutdowns to be
// admitted and issued before the host acts; libvirt-guests then stops whatever is left.
const clusterVMWait = 60 * time.Second

type runningVM struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// hostPower is POST /host/power. Once accepted, work belongs to the Core service.
func (s *Service) hostPower(w http.ResponseWriter, r *http.Request) {
	var v struct {
		RequestID  string `json:"request_id"`
		Action     string `json:"action"`
		RunningVMs string `json:"running_vms"`
	}
	if !decode(w, r, &v) {
		return
	}
	if !clusterRequestID.MatchString(v.RequestID) || (v.Action != "reboot" && v.Action != "poweroff") || (v.RunningVMs != "refuse" && v.RunningVMs != "shutdown") {
		fail(w, http.StatusBadRequest, "request_id, action (reboot or poweroff) and running_vms (refuse or shutdown) are required")
		return
	}
	s.mu.Lock()
	if s.ctx.Err() != nil {
		s.mu.Unlock()
		fail(w, http.StatusServiceUnavailable, "Nex Core is stopping on this host; try again shortly")
		return
	}
	s.wg.Add(1)
	s.mu.Unlock()
	defer s.wg.Done()
	handoffAgents.Lock()
	a, err := getHandoffAgent(s.cfg.AgentStateDir)
	handoffAgents.Unlock()
	if err != nil {
		log.Printf("host power: %v", err)
		fail(w, http.StatusServiceUnavailable, "host power state unavailable")
		return
	}
	var running []runningVM
	var inventoryErr error
	blocked := errors.New("running virtual machines block the " + v.Action)
	reservation, err := agent.ReserveLocalHostPower(a.store, v.RequestID, v.Action+"/"+v.RunningVMs, func() error {
		if v.RunningVMs == "refuse" {
			running, inventoryErr = s.runningVMs(s.ctx)
			if inventoryErr != nil {
				return inventoryErr
			}
			if len(running) > 0 {
				return blocked
			}
		}
		return s.ctx.Err()
	})
	if err != nil {
		var pending *agent.LocalHostPowerConflict
		switch {
		case errors.As(err, &pending):
			reply(w, http.StatusConflict, map[string]any{"error": err.Error(), "pending_request": pending})
		case errors.Is(err, agent.ErrHostPowerInProgress):
			fail(w, http.StatusConflict, err.Error())
		case err == blocked:
			reply(w, http.StatusConflict, map[string]any{"error": err.Error(), "running_vms": running})
		case inventoryErr != nil:
			fail(w, http.StatusServiceUnavailable, "VM inventory unavailable")
		default:
			log.Printf("host power: %v", err)
			fail(w, http.StatusServiceUnavailable, "host power state unavailable")
		}
		return
	}
	accepted := map[string]string{"request_id": v.RequestID, "action": v.Action, "status": "accepted"}
	if reservation == nil {
		reply(w, http.StatusOK, accepted)
		return
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		err := reservation.Run(s.ctx, func(ctx context.Context) {
			if v.RunningVMs == "shutdown" {
				running, _ := s.runningVMs(ctx)
				ops := s.shutdownClusterVMs(ctx, v.RequestID, running)
				s.waitClusterOperations(ctx, ops)
			}
		}, func(ctx context.Context) error {
			return s.cfg.HostPower(ctx, v.Action)
		})
		if err != nil && s.ctx.Err() == nil {
			log.Printf("host %s: %v", v.Action, err)
		}
	}()
	reply(w, http.StatusAccepted, accepted)
}

func (s *Service) runningVMs(ctx context.Context) ([]runningVM, error) {
	vms, err := s.engine.List(ctx)
	var running []runningVM
	for _, vm := range vms {
		if vm.State != "shut off" {
			running = append(running, runningVM{vm.ID, vm.Name})
		}
	}
	return running, err
}

// shutdownClusterVMs journals a vm-power shutdown for every running cluster VM, so the cluster's own
// admission records the stop. Anything it cannot journal is still stopped by libvirt-guests.
func (s *Service) shutdownClusterVMs(ctx context.Context, requestID string, running []runningVM) []string {
	if len(running) == 0 || ctx.Err() != nil {
		return nil
	}
	store := s.agentStore()
	if store == nil {
		return nil
	}
	managed := s.clusterManagedVMs(ctx)
	var ops []string
	for _, vm := range running {
		if ctx.Err() != nil {
			break
		}
		if !managed[vm.ID] {
			continue
		}
		sum := sha256.Sum256([]byte(requestID + "\x00" + vm.ID))
		op := hex.EncodeToString(sum[:16])
		_, err := s.requestCluster(ctx, agent.ClusterCommandRequest{Command: &protocol.Command{OperationID: op, Kind: "vm-power", Power: &protocol.VMPowerRequest{
			VMID: vm.ID, ClusterID: store.State.ClusterID, HostID: store.State.HostID, Action: "shutdown"}}})
		if err != nil {
			log.Printf("host power: cluster VM %s shutdown not journaled: %v", vm.ID, err)
			continue
		}
		ops = append(ops, op)
	}
	return ops
}

func (s *Service) waitClusterOperations(ctx context.Context, ops []string) {
	ctx, cancel := context.WithTimeout(ctx, clusterVMWait)
	defer cancel()
	for _, op := range ops {
		for ctx.Err() == nil {
			response, err := s.requestCluster(ctx, agent.ClusterCommandRequest{OperationID: op})
			if err != nil || response.Operation.Status != "pending" {
				break
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
	}
}

// systemPower is the production Config.HostPower.
func systemPower(ctx context.Context, action string) error {
	if action == "reboot" {
		return nexupdate.SystemReboot(ctx)
	}
	return nexupdate.SystemPowerOff(ctx)
}

// logUnits are the only journals the host-local API serves, by the name the console asks for.
var logUnits = map[string][]string{
	"nex-core-local":       {"-u", "nex-core-local.service"},
	"libvirtd":             {"-u", "libvirtd.service"},
	"ssh":                  {"-u", "ssh.service"},
	"nex-update-reconcile": {"-u", "nex-update-reconcile.service"},
	"nex-boot-check":       {"-u", "nex-boot-check.service"},
	"nex-firstboot":        {"-u", "nex-firstboot.service"},
	"kernel":               {"-k"},
}

const (
	logLinesDefault = 200
	logLinesMax     = 2000
	logBytesMax     = 1 << 20
	logTimeout      = 10 * time.Second
)

// logs is GET /logs?unit=&lines=: the newest lines of one allowlisted journal, never a stream.
func (s *Service) logs(w http.ResponseWriter, r *http.Request) {
	unit := r.URL.Query().Get("unit")
	args, ok := logUnits[unit]
	if !ok {
		fail(w, http.StatusBadRequest, "unknown log unit")
		return
	}
	lines := logLinesDefault
	if v := r.URL.Query().Get("lines"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > logLinesMax {
			fail(w, http.StatusBadRequest, "lines must be between 1 and "+strconv.Itoa(logLinesMax))
			return
		}
		lines = n
	}
	ctx, cancel := context.WithTimeout(r.Context(), logTimeout)
	defer cancel()
	out, err := s.cfg.Journal(ctx, append(append([]string{}, args...), "-n", strconv.Itoa(lines), "--no-pager", "-o", "short-iso")...)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "logs unavailable")
		return
	}
	text := strings.ToValidUTF8(string(out), "")
	if len(out) >= logBytesMax {
		// The cap may have cut the last line in half.
		text = text[:strings.LastIndex(text, "\n")+1]
	}
	entries := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if text == "" {
		entries = []string{}
	}
	reply(w, http.StatusOK, map[string]any{"unit": unit, "lines": entries})
}

// runJournalctl is the production Config.Journal. Output past logBytesMax is dropped.
func runJournalctl(ctx context.Context, args ...string) ([]byte, error) {
	out := &cappedBuffer{limit: logBytesMax}
	cmd := exec.CommandContext(ctx, "journalctl", args...)
	cmd.Stdout = out
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	return out.buf.Bytes(), nil
}

type cappedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if room := c.limit - c.buf.Len(); room > 0 {
		c.buf.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

// consoleUnlock is POST /console/unlock: the host console proves root's password before it
// offers actions on its own screen. It exists only on the root socket and shares the web
// sign-in's rate limit, so the screen is no easier to guess at than the page.
func (s *Service) consoleUnlock(w http.ResponseWriter, r *http.Request) {
	if !viaRootSocket(r) {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	var v struct {
		Password string `json:"password"`
	}
	if !decode(w, r, &v) {
		return
	}
	if len(v.Password) == 0 || len(v.Password) > 1024 || strings.ContainsRune(v.Password, '\x00') {
		fail(w, http.StatusBadRequest, "invalid credential length")
		return
	}
	if !s.loginGate.Acquire(r.RemoteAddr, time.Now()) {
		reply(w, http.StatusTooManyRequests, map[string]any{"error": "too many attempts; retry shortly", "retry_after_seconds": 60})
		return
	}
	defer s.loginGate.Release()
	if s.cfg.Authenticate(r.Context(), v.Password) != nil {
		fail(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	reply(w, http.StatusOK, map[string]bool{"unlocked": true})
}
