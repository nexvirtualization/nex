// SPDX-License-Identifier: AGPL-3.0-only
package agent

// The master's durable HA record, cluster/ha.json: the actions held for an operator, the newest
// events, when HA last acted on each VM (what the limits count) and the HA moves whose return
// obligation is not recorded yet. A fresh Controller reads the first two from master inventory.
// The file is not replicated: after a promotion the new master starts it empty. The failure counts
// of the checks are not kept: a master that restarts counts again, which only delays an action.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const (
	clusterHAMaxEvents = 100
	// Per VM, the action times kept: the cooldown is at most a day and the per-hour limit at most 60.
	clusterHAMaxActionAge   = 24 * time.Hour
	clusterHAMaxActionTimes = 60
)

type clusterHAState struct {
	Approvals []protocol.HAApproval `json:"approvals,omitempty"`
	Events    []protocol.HAEvent    `json:"events,omitempty"` // newest first
	// Actions are, by VM, when HA acted on it, newest first. They outlive the display events.
	Actions map[string][]time.Time `json:"actions,omitempty"`
	Moves   []clusterHAMove        `json:"moves,omitempty"`
}

// clusterHAMove is a live move HA began, which owes a return once it has succeeded.
type clusterHAMove struct {
	VMID         string `json:"vm_id"`
	OperationID  string `json:"operation_id"`
	OriginHostID string `json:"origin_host_id"`
}

var clusterHAFileMu sync.Mutex

func loadClusterHAState(s *Store) (clusterHAState, error) {
	var state clusterHAState
	b, err := os.ReadFile(filepath.Join(s.dir, "cluster/ha.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return state, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &state)
	}
	return state, err
}

// changeClusterHAState applies change to the stored record and saves it.
func changeClusterHAState(s *Store, change func(*clusterHAState)) error {
	clusterHAFileMu.Lock()
	defer clusterHAFileMu.Unlock()
	state, err := loadClusterHAState(s)
	if err != nil {
		return err
	}
	change(&state)
	b, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return vmhost.AtomicWrite(filepath.Join(s.dir, "cluster/ha.json"), b, 0600)
}

func addClusterHAEvent(state *clusterHAState, e protocol.HAEvent) {
	e.At = clusterHANow().UTC()
	state.Events = append([]protocol.HAEvent{e}, state.Events...)
	state.Events = state.Events[:min(len(state.Events), clusterHAMaxEvents)]
	// A notification, a held action and a decision are not actions.
	if e.VMID == "" || !slices.Contains([]string{"done", "failed", "started", "needs_attention"}, e.Result) || e.Action == protocol.HAActionNotify || e.Action == "return" {
		return
	}
	if state.Actions == nil {
		state.Actions = map[string][]time.Time{}
	}
	state.Actions[e.VMID] = append([]time.Time{e.At}, state.Actions[e.VMID]...)
	for vm, times := range state.Actions {
		times = slices.DeleteFunc(times, func(t time.Time) bool { return e.At.Sub(t) > clusterHAMaxActionAge })
		if len(times) == 0 {
			delete(state.Actions, vm)
		} else {
			state.Actions[vm] = times[:min(len(times), clusterHAMaxActionTimes)]
		}
	}
}

func recordClusterHAEvent(s *Store, e protocol.HAEvent) {
	if err := changeClusterHAState(s, func(state *clusterHAState) { addClusterHAEvent(state, e) }); err != nil {
		log.Printf("HA could not record an event for VM %s: %v", e.VMID, err)
	}
}

// holdClusterHAAction keeps an action for the operator, once: the same VM, trigger, action and
// target are not asked again while the approval waits. The target is part of the ID, and a new one
// replaces the held action for another, so an approval never moves a VM to a target it was not shown.
func holdClusterHAAction(s *Store, a protocol.HAApproval) {
	sum := sha256.Sum256([]byte(a.PolicyID + "\x00" + a.TriggerID + "\x00" + a.VMID + "\x00" + a.Action + "\x00" + a.TargetHostID))
	a.ID, a.CreatedAt = hex.EncodeToString(sum[:8]), clusterHANow().UTC()
	if err := changeClusterHAState(s, func(state *clusterHAState) {
		if !slices.ContainsFunc(state.Approvals, func(x protocol.HAApproval) bool { return x.ID == a.ID }) {
			state.Approvals = slices.DeleteFunc(state.Approvals, func(x protocol.HAApproval) bool {
				return x.PolicyID == a.PolicyID && x.TriggerID == a.TriggerID && x.VMID == a.VMID && x.Action == a.Action
			})
			state.Approvals = append(state.Approvals, a)
			addClusterHAEvent(state, protocol.HAEvent{VMID: a.VMID, PolicyID: a.PolicyID, TriggerID: a.TriggerID, Action: a.Action, Result: "held", HostID: a.TargetHostID, Detail: a.Reason})
		}
	}); err != nil {
		log.Printf("HA could not hold an action for VM %s: %v", a.VMID, err)
	}
}

// clusterHAActionTimes are when HA last acted on the VM, newest first.
func clusterHAActionTimes(s *Store, vmID string) ([]time.Time, error) {
	state, err := loadClusterHAState(s)
	return state.Actions[vmID], err
}

// In-memory checks

type clusterHACheck struct {
	state    string
	failures int
	detail   string
	since    time.Time
	next     time.Time // when the check is next due
	fired    bool
	firedAt  time.Time
}

type clusterHAMemory struct {
	checks map[string]*clusterHACheck // by VM ID and trigger ID
	// hotSince is when each host went over the balancing threshold; balanced is when balancing
	// last acted for a host.
	hotSince, balanced map[string]time.Time
	usage              map[string]clusterHAUsage // the last host-usage sample of each host
	leases             map[string]clusterHALease // by VM ID
}

// clusterHALease is the last answer of a VM's host on whether the running VM holds its disk
// leases, for the instance and keys the record named then: a start or a move changes its host or
// epoch, and a disk added to the running VM changes its keys.
type clusterHALease struct {
	hostID string
	epoch  uint64
	keys   []string
	held   bool
	at     time.Time
}

func (l clusterHALease) applies(record clusterVMRecord, keys []string) bool {
	return l.hostID == record.HostID && l.epoch == record.Epoch && slices.Equal(l.keys, keys)
}

type clusterHAUsage struct {
	at  time.Time
	res protocol.HAProbeResult
	err error
}

var (
	clusterHAMemoryMu sync.Mutex
	clusterHAMem      = map[string]*clusterHAMemory{}
)

// clusterHAMemoryOf is the store's memory; the caller holds clusterHAMemoryMu.
func clusterHAMemoryOf(s *Store) *clusterHAMemory {
	m := clusterHAMem[s.dir]
	if m == nil {
		m = &clusterHAMemory{checks: map[string]*clusterHACheck{}, hotSince: map[string]time.Time{}, balanced: map[string]time.Time{}, usage: map[string]clusterHAUsage{}, leases: map[string]clusterHALease{}}
		clusterHAMem[s.dir] = m
	}
	return m
}

func (m *clusterHAMemory) check(vmID, triggerID string) *clusterHACheck {
	key := vmID + "/" + triggerID
	if m.checks[key] == nil {
		m.checks[key] = &clusterHACheck{}
	}
	return m.checks[key]
}

func (c *clusterHACheck) set(now time.Time, state, detail string) {
	if c.state != state {
		c.state, c.since = state, now
	}
	c.detail = detail
}

// observe records one answer and says whether the trigger fires now: at need failures in a row,
// then not again until it has passed or hold has elapsed. An unanswered check holds the count.
func (c *clusterHACheck) observe(now time.Time, failed bool, detail string, need int, hold time.Duration) bool {
	if !failed {
		c.failures, c.fired = 0, false
		c.set(now, protocol.HACheckOK, detail)
		return false
	}
	c.failures++
	if c.failures < need {
		c.set(now, protocol.HACheckFailing, detail)
		return false
	}
	c.set(now, protocol.HACheckFired, detail)
	if c.fired && (hold == 0 || now.Sub(c.firedAt) < hold) {
		return false
	}
	c.fired, c.firedAt = true, now
	return true
}

func (c *clusterHACheck) unknown(now time.Time, detail string) {
	c.set(now, protocol.HACheckUnknown, detail)
}

// ClusterHAReport is, on the master, each VM's effective policy and checks, the actions waiting
// for an operator and the newest events. The membership has HA set.
func ClusterHAReport(s *Store, membership protocol.ClusterMembership, vms map[string]clusterVMRecord) ([]protocol.HAVMStatus, []protocol.HAApproval, []protocol.HAEvent) {
	state, _ := loadClusterHAState(s)
	now := clusterHANow()
	clusterHAMemoryMu.Lock()
	defer clusterHAMemoryMu.Unlock()
	mem := clusterHAMemoryOf(s)
	var status []protocol.HAVMStatus
	for _, id := range slices.Sorted(maps.Keys(vms)) {
		cover, ok := effectiveClusterHAPolicy(*membership.HA, vms[id])
		if !ok || vms[id].ClusterID != membership.ClusterID {
			continue
		}
		v := protocol.HAVMStatus{VMID: id, PolicyID: cover.Policy.ID, Source: cover.Source}
		_, quietErr := clusterHAQuiet(cover.Policy.Limits.QuietHours, now)
		for _, t := range cover.Policy.Triggers {
			if c := mem.checks[id+"/"+t.ID]; c != nil {
				detail := c.detail
				if quietErr != nil {
					detail += " (actions only notify: " + quietErr.Error() + ")"
				}
				v.Checks = append(v.Checks, protocol.HACheckStatus{TriggerID: t.ID, State: c.state, Failures: c.failures, Detail: detail, Since: c.since})
			}
		}
		status = append(status, v)
	}
	return status, state.Approvals, state.Events
}
