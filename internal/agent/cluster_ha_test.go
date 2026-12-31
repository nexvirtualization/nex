// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// haCommand sets the HA setting; expected is the setting the caller loaded, none for the unset one.
func haCommand(id, cluster string, ha protocol.ClusterHA, expected ...protocol.ClusterHA) protocol.Command {
	request := protocol.ClusterHARequest{ClusterID: cluster, HA: ha}
	if len(expected) > 0 {
		request.Expected = expected[0]
	}
	return protocol.Command{OperationID: id, Kind: "cluster-ha", ClusterHA: &request}
}

// The setting is the master's alone, validated, durable, idempotent, and travels in the signed
// replica, so a promoted master and a fresh Controller get its policies.
func TestClusterHACommandIsMasterOnlyDurableAndReplicated(t *testing.T) {
	ctx := context.Background()
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	record := clusterVMRecord{ClusterID: "cluster-1", VMID: labVMA, HostID: "master-1", State: "running", Epoch: 1, Spec: labSpec(labVMA, "master-1")}
	writeClusterVMRecord(t, master, record)
	want := haOn
	cmd := haCommand("ha-1", "cluster-1", want)

	if !managedCommand(cmd.Kind) || !clusterAddressedCommand(cmd.Kind) {
		t.Fatal("cluster-ha is missing from managed dispatch")
	}
	if result := ExecuteClusterHA(ctx, member, cmd); result.Status != "failed" || result.Error != "only the cluster master may change this cluster's HA setting" {
		t.Fatalf("a member changed the setting: %+v", result)
	}
	for name, bad := range map[string]protocol.Command{
		"unsorted VMs":                haCommand("ha-bad-5", "cluster-1", protocol.ClusterHA{Policies: []protocol.HAPolicy{haPolicy("p", haDirect(labVMB, labVMA))}}),
		"restart elsewhere on a ping": haCommand("ha-bad-6", "cluster-1", protocol.ClusterHA{Policies: []protocol.HAPolicy{haPolicy("p", haCheck("t", protocol.HATriggerPing, protocol.HAActionRestartElsewhere, 1, false))}}),
		"other cluster":               haCommand("ha-bad-3", "cluster-2", want),
		"bad operation ID":            haCommand("../ha", "cluster-1", want),
		"wrong kind":                  {OperationID: "ha-bad-4", Kind: "cluster-rename", ClusterHA: cmd.ClusterHA},
	} {
		if result := ExecuteClusterHA(ctx, master, bad); result.Status != "failed" {
			t.Fatalf("%s: %+v", name, result)
		}
	}
	if m, _ := Membership(master); m.HA != nil {
		t.Fatalf("a refused command changed the setting: %+v", m.HA)
	}

	if result := ExecuteClusterHA(ctx, master, cmd); result.Status != "succeeded" {
		t.Fatal(result)
	}
	before, _ := Membership(master)
	if before.HA == nil || !reflect.DeepEqual(*before.HA, want) {
		t.Fatalf("membership HA = %+v", before.HA)
	}
	// A restarted worker reads it back, and the same request again is a success that changes nothing.
	reopened := &Store{dir: master.dir, State: master.State}
	if result := ExecuteClusterHA(ctx, reopened, cmd); result.Status != "succeeded" {
		t.Fatal(result)
	}
	if after, _ := Membership(reopened); after.Generation != before.Generation || after.HA == nil || !reflect.DeepEqual(*after.HA, want) {
		t.Fatalf("a repeated command changed membership: %+v", after)
	}
	replica := storedReplica(t, member)
	if replica == nil || replica.Replica.Membership.HA == nil || !reflect.DeepEqual(*replica.Replica.Membership.HA, want) {
		t.Fatal("the member's signed replica lost the HA setting")
	}
	// Adding a policy is a change: it is stored and replicated.
	next := want
	next.Policies = append([]protocol.HAPolicy{haPolicy("q", haDirect(labVMB))}, want.Policies...)
	// A setting changed since the administrator loaded it is refused, whatever else is asked.
	if result := ExecuteClusterHA(ctx, master, haCommand("ha-stale", "cluster-1", next, protocol.ClusterHA{Enabled: true})); result.Status != "failed" || !strings.Contains(result.Error, "changed since you loaded it") {
		t.Fatalf("a stale change was not refused: %+v", result)
	}
	if m, _ := Membership(master); m.HA == nil || !reflect.DeepEqual(*m.HA, want) {
		t.Fatalf("a refused change was stored: %+v", m.HA)
	}
	// Expected survives the wire, where empty and absent lists look alike.
	var loaded protocol.ClusterHA
	if b, _ := json.Marshal(want); json.Unmarshal(b, &loaded) != nil {
		t.Fatal("round trip")
	}
	if result := ExecuteClusterHA(ctx, master, haCommand("ha-1b", "cluster-1", next, loaded)); result.Status != "succeeded" {
		t.Fatal(result)
	}
	if m, _ := Membership(master); m.HA == nil || !reflect.DeepEqual(*m.HA, next) {
		t.Fatalf("a changed setting was not stored: %+v", m.HA)
	}
	if replica = storedReplica(t, member); replica == nil || replica.Replica.Membership.HA == nil || !reflect.DeepEqual(*replica.Replica.Membership.HA, next) {
		t.Fatal("the member's signed replica lost the added policy")
	}

	off := protocol.ClusterHA{}
	if result := ExecuteClusterHA(ctx, master, haCommand("ha-2", "cluster-1", off, next)); result.Status != "succeeded" {
		t.Fatal(result)
	}
	if m, _ := Membership(master); m.HA == nil || m.HA.Enabled {
		t.Fatalf("turning HA off = %+v", m.HA)
	}
	editPeerState(t, master, func(state *clusterPeerState) { state.Transfer = &clusterTransferRecord{Frozen: true} })
	if result := ExecuteClusterHA(ctx, master, haCommand("ha-3", "cluster-1", want, off)); result.Status != "failed" {
		t.Fatalf("the setting changed under an authority freeze: %+v", result)
	}
}

// A setting the authority replica could not carry to every member is refused, not saved.
func TestClusterHARefusesASettingTooLargeToReplicate(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	var big protocol.ClusterHA
	for p := range 3 {
		var ids []string
		for i := range 4096 {
			ids = append(ids, fmt.Sprintf("%0126d", p*4096+i))
		}
		big.Policies = append(big.Policies, haPolicy(fmt.Sprintf("p%d", p), haDirect(ids...)))
	}
	if result := ExecuteClusterHA(context.Background(), master, haCommand("ha-big", "cluster-1", big)); result.Status != "failed" || !strings.Contains(result.Error, "too large") {
		t.Fatalf("an oversized setting was not refused: %+v", result)
	}
	if m, _ := Membership(master); m.HA != nil {
		t.Fatal("an oversized setting was saved")
	}
	// Only the master is asked to size it.
	if result := ExecuteClusterHA(context.Background(), member, haCommand("ha-big-m", "cluster-1", big)); result.Error != "only the cluster master may change this cluster's HA setting" {
		t.Fatalf("a member was told %+v", result)
	}
}

// haLab is a master, a member that fails (member-1, running labVMA) and a
// member that stays up, over the move lab's real peer listeners and fake native layer.
type haLab struct {
	*migrateLab
	mu     sync.Mutex
	starts []string
	now    time.Time // the engine's clock: tick moves it, so intervals and limits need no sleeping
	vmActs []string  // restarts HA asked a host for, "host vm action"
	probe  func(host string, req protocol.HAProbeRequest) (protocol.HAProbeResult, error)
	// The disk-lease questions of the master are answered apart from probe: by leaseAnswer, or by
	// a running VM that holds its leases. leaseAsks are the hosts asked, in order.
	leaseAnswer func(host string, req protocol.HAProbeRequest) (protocol.HAProbeResult, error)
	leaseAsks   []string
}

func newHALab(t *testing.T, ha protocol.ClusterHA) *haLab {
	t.Helper()
	fakeLibvirtTLSHost(t)
	l := &haLab{migrateLab: newMigrateLabOf(t, 2, "member-1", "running"), now: time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)}
	l.reportLayout("member-1")
	l.setHA(ha)
	previousLocked, previousStart := clusterRecoveryImageLocked, clusterRecoveryStartGuest
	previousNow, previousProbe, previousAction := clusterHANow, clusterHAProbe, clusterHAVMAction
	clusterHANow = func() time.Time { return l.now }
	clusterHAProbe = func(_ context.Context, _ *Store, host string, req protocol.HAProbeRequest) (protocol.HAProbeResult, error) {
		l.mu.Lock()
		probe, leaseAnswer := l.probe, l.leaseAnswer
		if req.Kind == protocol.HAProbeVM && len(req.LeaseKeys) > 0 {
			l.leaseAsks = append(l.leaseAsks, host)
			if leaseAnswer == nil {
				leaseAnswer = func(string, protocol.HAProbeRequest) (protocol.HAProbeResult, error) {
					return protocol.HAProbeResult{OK: true, VMState: "running", LeasesHeld: true}, nil
				}
			}
			l.mu.Unlock()
			return leaseAnswer(host, req)
		}
		l.mu.Unlock()
		if probe == nil {
			return protocol.HAProbeResult{}, errors.New("no probe")
		}
		return probe(host, req)
	}
	clusterHAVMAction = func(_ context.Context, _ *Store, host string, req protocol.HAVMActionRequest) error {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.vmActs = append(l.vmActs, host+" "+req.VMID+" "+req.Action)
		return nil
	}
	clusterRecoveryImageLocked = func(context.Context, string) (bool, error) { return false, nil }
	clusterRecoveryStartGuest = func(_ context.Context, _ *Store, _, vmID string) error {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.starts = append(l.starts, vmID)
		l.libvirt.set(clusterVMRecords(t, l.master)[vmID].HostID, vmID, "running")
		return nil
	}
	t.Cleanup(func() {
		clusterRecoveryImageLocked, clusterRecoveryStartGuest = previousLocked, previousStart
		clusterHANow, clusterHAProbe, clusterHAVMAction = previousNow, previousProbe, previousAction
		ClearClusterReplicaStateForTest(l.master)
		resetClusterHAMemory(l.master)
		clusterHAReadyMu.Lock()
		delete(clusterHAReadySince, l.master.dir)
		clusterHAReadyMu.Unlock()
	})
	return l
}

// haVMs are the cluster VM records the HA report reads.
func haVMs(s *Store) map[string]clusterVMRecord {
	vms, err := loadClusterEvacuationVMs(s)
	if err != nil {
		panic(err)
	}
	return vms
}

// resetClusterHAMemory forgets the store's checks.
func resetClusterHAMemory(s *Store) {
	clusterHAMemoryMu.Lock()
	delete(clusterHAMem, s.dir)
	clusterHAMemoryMu.Unlock()
}

// answers makes every probe answer with fn.
func (l *haLab) answers(fn func(host string, req protocol.HAProbeRequest) (protocol.HAProbeResult, error)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.probe = fn
}

// ticks runs n passes of the engine, 10 seconds apart.
func (l *haLab) ticks(n int) {
	for range n {
		l.now = l.now.Add(10 * time.Second)
		l.tick()
	}
}

func (l *haLab) acts() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.vmActs...)
}

func (l *haLab) state() clusterHAState {
	l.t.Helper()
	state, err := loadClusterHAState(l.master)
	if err != nil {
		l.t.Fatal(err)
	}
	return state
}

// results are the results of the VM's events, oldest first.
func (l *haLab) results() []string {
	var out []string
	events := l.state().Events
	for i := len(events) - 1; i >= 0; i-- {
		out = append(out, events[i].Action+" "+events[i].Result)
	}
	return out
}

func (l *haLab) checkState(trigger string) string {
	l.t.Helper()
	membership, err := Membership(l.master)
	if err != nil {
		l.t.Fatal(err)
	}
	status, _, _ := ClusterHAReport(l.master, membership, haVMs(l.master))
	for _, v := range status {
		if v.VMID == labVMA {
			for _, c := range v.Checks {
				if c.TriggerID == trigger {
					return c.State
				}
			}
		}
	}
	return ""
}

func (l *haLab) decide(approvalID string, approve bool) protocol.Result {
	return ExecuteClusterHAApproval(context.Background(), l.master, protocol.Command{OperationID: "approval-" + approvalID, Kind: "cluster-ha-approval",
		ClusterHAApproval: &protocol.ClusterHAApprovalRequest{ClusterID: "cluster-1", ApprovalID: approvalID, Approve: approve}})
}

func (l *haLab) setHA(ha protocol.ClusterHA) {
	l.t.Helper()
	editPeerState(l.t, l.master, func(state *clusterPeerState) { state.Membership.HA = &ha })
}

// fail is a member that stops answering: the master's pushes to it have failed for d. A pass
// before that has confirmed what its VM holds.
func (l *haLab) fail(host string, d time.Duration) {
	l.tick()
	l.powerOff(host)
	l.libvirt.set(host, labVMA, "shut off")
	l.silence(host, d)
}

func (l *haLab) silence(host string, d time.Duration) {
	l.changeSilence(func(silent map[string]clusterMemberSilence) {
		silent[host] = clusterMemberSilence{Since: time.Now().Add(-d), Last: time.Now()}
	})
}

func (l *haLab) answer(host string) {
	l.powerOn(host)
	l.changeSilence(func(silent map[string]clusterMemberSilence) { delete(silent, host) })
}

// changeSilence edits the master's durable record of which members' pushes go unanswered.
func (l *haLab) changeSilence(change func(map[string]clusterMemberSilence)) {
	l.t.Helper()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(l.master)
	if err != nil {
		l.t.Fatal(err)
	}
	if state.SilentSince == nil {
		state.SilentSince = map[string]clusterMemberSilence{}
	}
	change(state.SilentSince)
	delete(clusterReplicaAnswering, l.master.dir)
	if err = saveClusterPeer(l.master, state); err != nil {
		l.t.Fatal(err)
	}
}

func (l *haLab) tick() { advanceClusterHA(context.Background(), l.master) }

func (l *haLab) job() *protocol.RecoveryJob {
	l.t.Helper()
	job, err := LoadClusterRecovery(l.master)
	if err != nil {
		l.t.Fatal(err)
	}
	return job
}

// finish runs the recovery coordinator until the job ends.
func (l *haLab) finish() *protocol.RecoveryJob {
	l.t.Helper()
	for range 10 {
		advanceClusterRecovery(context.Background(), l.master)
		if job := l.job(); job.State != protocol.RecoveryJobRunning {
			return job
		}
	}
	l.t.Fatalf("the recovery did not end: %+v", l.job())
	return nil
}

func (l *haLab) started() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.starts...)
}

// Policy builders. haOn covers labVMA with a host-down trigger that restarts it elsewhere.
func haDirect(ids ...string) func(*protocol.HAPolicy) {
	return func(p *protocol.HAPolicy) { p.VMIDs = ids }
}

func haCheck(id, kind, action string, failures int, ask bool) protocol.HATrigger {
	t := protocol.HATrigger{ID: id, Kind: kind, IntervalSeconds: 10, TimeoutSeconds: 5, Failures: failures, Action: protocol.HAAction{Kind: action, Ask: ask}}
	switch kind {
	case protocol.HATriggerHostDown:
		t.IntervalSeconds, t.TimeoutSeconds, t.Failures = 0, 0, 0
	case protocol.HATriggerPing:
		t.Target = "192.0.2.1"
	case protocol.HATriggerDNS:
		t.Target = "app.example.test"
	case protocol.HATriggerTCP:
		t.Target = "192.0.2.1:80"
	case protocol.HATriggerHTTP:
		t.Target = "http://192.0.2.1/"
	}
	return t
}

// haPolicy is a policy that returns nothing and allows six actions an hour. Its arguments are
// triggers or functions that adjust it.
func haPolicy(id string, with ...any) protocol.HAPolicy {
	p := protocol.HAPolicy{ID: id, Name: id, Return: protocol.HAReturn{Mode: protocol.HAReturnStay}, Limits: protocol.HALimits{MaxActionsPerHour: 6}}
	for _, w := range with {
		switch w := w.(type) {
		case protocol.HATrigger:
			p.Triggers = append(p.Triggers, w)
		case func(*protocol.HAPolicy):
			w(&p)
		}
	}
	return p
}

// haDefault is an HA setting whose one policy covers every VM.
func haDefault(with ...any) protocol.ClusterHA {
	return protocol.ClusterHA{Enabled: true, Policies: []protocol.HAPolicy{haPolicy("p", with...)}, DefaultPolicyID: "p"}
}

func haReturn(mode string, minutes int) func(*protocol.HAPolicy) {
	return func(p *protocol.HAPolicy) { p.Return = protocol.HAReturn{Mode: mode, AfterMinutes: minutes} }
}

var haDown = haCheck("down", protocol.HATriggerHostDown, protocol.HAActionRestartElsewhere, 0, false)

var haOn = protocol.ClusterHA{Enabled: true, Policies: []protocol.HAPolicy{haPolicy("p", haDirect(labVMA), haDown)}}

// The master restarts a failed member's VM once, only when HA is on, a policy covers the VM
// and the member has been silent for the whole threshold; the start goes through the recovery
// engine's own relocation and permitted start.
func TestClusterHARestartsTheVMsOfASilentMember(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ha      protocol.ClusterHA
		silence time.Duration
		restart bool
	}{
		{"silent past the threshold", haOn, clusterReplicaUnreachableGrace + time.Second, true},
		{"not silent long enough", haOn, clusterReplicaUnreachableGrace - 30*time.Second, false},
		{"HA off", protocol.ClusterHA{Policies: haOn.Policies}, time.Hour, false},
		{"VM not covered", protocol.ClusterHA{Enabled: true}, time.Hour, false},
		{"another VM covered", protocol.ClusterHA{Enabled: true, Policies: []protocol.HAPolicy{haPolicy("p", haDirect(labVMB), haDown)}}, time.Hour, false},
		{"covered VM that no longer exists is ignored", protocol.ClusterHA{Enabled: true, Policies: []protocol.HAPolicy{haPolicy("p", haDirect("00000000-0000-4000-8000-000000000000"), haDown)}}, time.Hour, false},
		{"a policy without a host-down trigger", haDefault(), time.Hour, false},
		{"covered through the default policy", haDefault(haDown), time.Hour, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newHALab(t, tc.ha)
			l.fail("member-1", tc.silence)
			l.tick()
			l.tick()
			job := l.job()
			if !tc.restart {
				if job != nil || len(l.started()) != 0 || l.record().HostID != "member-1" {
					t.Fatalf("restarted without cause: %+v %v", job, l.started())
				}
				return
			}
			if job == nil || job.State != protocol.RecoveryJobRunning || !strings.HasPrefix(job.ID, clusterHAPrefix) || len(job.VMs) != 1 || job.VMs[0].OwnerHostID != "member-1" || !job.Plan.Start {
				t.Fatalf("job = %+v", job)
			}
			id := job.ID
			if job = l.finish(); job.ID != id || job.VMs[0].Stage != protocol.RecoveryStageStarted {
				t.Fatalf("finished job = %+v", job)
			}
			if got := l.record(); got.HostID == "member-1" || got.RecoveryStart != "" {
				t.Fatalf("record after the restart = %+v", got)
			}
			// Later ticks and a repeated tick with the host still silent change nothing and start nothing again.
			l.silence("member-1", time.Hour)
			l.tick()
			l.tick()
			if again := l.job(); again.ID != id || !again.UpdatedAt.Equal(job.UpdatedAt) || len(l.started()) != 1 {
				t.Fatalf("a later tick changed the job or started again: %+v %v", again, l.started())
			}
		})
	}
}

// A lease that does not read dead or free is a wait with Core's reason, never a start; once it
// reads dead the same tick restarts the VM.
func TestClusterHAWaitsWhileTheLeaseIsNotDead(t *testing.T) {
	l := newHALab(t, haOn)
	l.fail("member-1", time.Hour)
	stubClusterSanlockHostState(t, func(string, uint64) (string, error) { return "HOST_LIVE", nil })
	l.tick()
	job := l.job()
	if job == nil || job.State != protocol.RecoveryJobFinished || len(job.VMs) != 1 || job.VMs[0].Stage != protocol.RecoveryStageFailed || !strings.Contains(job.VMs[0].Error, "live storage lease") {
		t.Fatalf("a live lease was not reported: %+v", job)
	}
	l.tick()
	if again := l.job(); again.ID != job.ID || !again.UpdatedAt.Equal(job.UpdatedAt) {
		t.Fatalf("the same refusal was recorded again: %+v", again)
	}
	if l.record().HostID != "member-1" || len(l.started()) != 0 {
		t.Fatal("a VM moved or started while its lease was live")
	}
	stubClusterSanlockHostState(t, func(string, uint64) (string, error) { return "HOST_DEAD", nil })
	l.tick()
	if running := l.job(); running.State != protocol.RecoveryJobRunning || running.ID == job.ID {
		t.Fatalf("the restart did not begin once the lease read dead: %+v", running)
	}
	if finished := l.finish(); finished.VMs[0].Stage != protocol.RecoveryStageStarted || len(l.started()) != 1 {
		t.Fatalf("finished = %+v", finished)
	}
}

// Disks that no lease protects and devices that bind a VM to its host are refused with a reason
// the job shows, and nothing is moved.
func TestClusterHARefusesVMsItCannotProtect(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(*clusterVMRecord)
		want   string
	}{
		"local disk or storage without a lease": {func(r *clusterVMRecord) { r.Spec.Disks[0].StorageID = "repo-smb" }, "without disk leases"},
		"physical device": {func(r *clusterVMRecord) {
			r.Spec.Devices = []protocol.VMDevice{{Address: "0000:0a:00.0", VendorID: "10de", DeviceID: "2204"}}
		}, clusterHADeviceRefusal},
		"being moved": {func(r *clusterVMRecord) {
			r.PendingMigration = &clusterVMPendingMigration{OperationID: "other-move", SourceHostID: "member-1", TargetHostID: "member-2", Stage: clusterVMMigratePrepare}
		}, "is being moved"},
		"no disk": {func(r *clusterVMRecord) { r.Spec.Disks = nil }, "Has no disk"},
	} {
		t.Run(name, func(t *testing.T) {
			l := newHALab(t, haOn)
			record := l.record()
			tc.mutate(&record)
			writeClusterVMRecord(t, l.master, record)
			l.fail("member-1", time.Hour)
			l.tick()
			job := l.job()
			if job == nil || job.State != protocol.RecoveryJobFinished || len(job.VMs) != 1 || job.VMs[0].Stage != protocol.RecoveryStageFailed || !strings.Contains(job.VMs[0].Error, tc.want) {
				t.Fatalf("refusal = %+v, want %q", job, tc.want)
			}
			if got := l.record(); got.HostID != "member-1" || len(l.started()) != 0 {
				t.Fatalf("a refused VM moved or started: %+v", got)
			}
		})
	}
}

// Before the cluster's lease is prepared, VMs may run without disk leases, so HA refuses them.
func TestClusterHARefusesBeforeTheLeaseIsPrepared(t *testing.T) {
	l := newHALab(t, haOn)
	editPeerState(t, l.master, func(state *clusterPeerState) {
		if state.Membership.StorageLease == nil {
			t.Fatal("the lab has no storage lease")
		}
		state.Membership.StorageLease.PreparedGeneration = 0
	})
	l.fail("member-1", time.Hour)
	l.tick()
	if job := l.job(); job == nil || job.VMs[0].Stage != protocol.RecoveryStageFailed || !strings.Contains(job.VMs[0].Error, "without disk leases") || len(l.started()) != 0 {
		t.Fatalf("restarted on an unprepared lease: %+v %v", job, l.started())
	}
}

// A refusal for another silent member never replaces a finished restart: that job is what
// the return obligation is armed from.
func TestClusterHARefusalKeepsAFinishedRestart(t *testing.T) {
	l := newHALab(t, haOn)
	l.fail("member-1", time.Hour)
	l.tick()
	restart := l.finish()
	recordClusterHARefusals(l.master, restart.ClusterID, []protocol.RecoveryJobVM{{VMID: "other-vm", Stage: protocol.RecoveryStageFailed, Error: "refused"}})
	if job := l.job(); job.ID != restart.ID {
		t.Fatalf("a refusal replaced the finished restart: %+v", job)
	}
}

// A master that restarts mid-recovery goes on with the durable job once: its in-memory silence is
// gone, so it neither starts a second job nor starts the VM twice.
func TestClusterHAResumesAfterTheMasterRestarts(t *testing.T) {
	l := newHALab(t, haOn)
	l.fail("member-1", time.Hour)
	l.tick()
	running := l.job()
	if running == nil || running.State != protocol.RecoveryJobRunning {
		t.Fatalf("job = %+v", running)
	}
	ClearClusterReplicaStateForTest(l.master)
	l.master = &Store{dir: l.master.dir, State: l.master.State}
	l.tick()
	if l.job().ID != running.ID {
		t.Fatal("a restarted master started another recovery")
	}
	if job := l.finish(); job.ID != running.ID || job.VMs[0].Stage != protocol.RecoveryStageStarted || len(l.started()) != 1 {
		t.Fatalf("finished = %+v starts %v", job, l.started())
	}
}

// With move back, the restart leaves a return obligation whose origin is the failed host. It
// arms only after the host has answered without a break for the delay, and the count starts again
// if the host goes silent. With stay nothing is recorded, and switching to stay drops it.
func TestClusterHAReturnObligation(t *testing.T) {
	policy := func(mode string, minutes int) protocol.ClusterHA {
		return protocol.ClusterHA{Enabled: true, Policies: []protocol.HAPolicy{haPolicy("p", haDirect(labVMA), haDown, haReturn(mode, minutes))}}
	}
	back := policy(protocol.HAReturnMoveBack, 10)
	restarted := func(t *testing.T, ha protocol.ClusterHA) *haLab {
		l := newHALab(t, ha)
		l.fail("member-1", time.Hour)
		l.tick()
		l.finish()
		return l
	}
	obligation := func(l *haLab) *clusterVMEvacuation { return l.record().Evacuation }
	readyFor := func(l *haLab, d time.Duration) {
		clusterHAReadyMu.Lock()
		clusterHAReadySince[l.master.dir]["member-1"] = l.now.Add(-d)
		clusterHAReadyMu.Unlock()
	}

	t.Run("move back", func(t *testing.T) {
		l := restarted(t, back)
		// The obligation is recorded as soon as the VM has moved, with the failed host as origin.
		l.tick()
		ob := obligation(l)
		if ob == nil || ob.OriginHostID != "member-1" || ob.Returning || !strings.HasPrefix(ob.ID, clusterHAPrefix) || ob.ToHostID != l.record().HostID {
			t.Fatalf("obligation = %+v", ob)
		}
		// The host comes back: it releases its stale copy through the master's own move record.
		l.answer("member-1")
		l.reconcile()
		if got := l.record(); got.PendingMigration != nil || l.libvirt.state("member-1", labVMA) != "absent" {
			t.Fatalf("the returning host kept its stale copy: %+v %s", got.PendingMigration, l.libvirt.state("member-1", labVMA))
		}
		l.tick()
		readyFor(l, 9*time.Minute)
		l.tick()
		if obligation(l).Returning {
			t.Fatal("the return armed before the delay")
		}
		// Going silent again starts the count over, even when the old count was long enough.
		readyFor(l, 11*time.Minute)
		l.silence("member-1", time.Minute)
		l.tick()
		l.answer("member-1")
		l.tick()
		if obligation(l).Returning {
			t.Fatal("a break in readiness did not reset the delay")
		}
		readyFor(l, 11*time.Minute)
		l.tick()
		if ob = obligation(l); !ob.Returning || ob.OriginHostID != "member-1" || ob.Attempt != 0 {
			t.Fatalf("the return did not arm after the delay: %+v", ob)
		}
		// Back to stay: an obligation HA made is dropped, an operator's would not be.
		l.setHA(policy(protocol.HAReturnStay, 0))
		l.tick()
		if ob = obligation(l); ob != nil {
			t.Fatalf("a stay setting kept the HA obligation: %+v", ob)
		}
	})

	t.Run("a VM an operator moved back is not evacuated again", func(t *testing.T) {
		l := restarted(t, back)
		l.tick()
		l.answer("member-1")
		l.reconcile()
		record := l.record()
		l.libvirt.set(record.HostID, labVMA, "absent")
		record.HostID = "member-1"
		writeClusterVMRecord(t, l.master, record)
		l.libvirt.set("member-1", labVMA, "running")
		AdvanceClusterEvacuations(context.Background(), l.master)
		if got := l.record(); got.PendingMigration != nil || got.HostID != "member-1" {
			t.Fatalf("the engine moved the VM off its origin: %+v", got)
		}
	})

	t.Run("turning HA off keeps the obligation", func(t *testing.T) {
		l := restarted(t, back)
		l.tick()
		recorded := obligation(l)
		if recorded == nil {
			t.Fatal("no obligation recorded")
		}
		off := back
		off.Enabled = false
		l.setHA(off)
		l.ticks(3)
		if ob := obligation(l); ob == nil || ob.ID != recorded.ID {
			t.Fatalf("HA off dropped the obligation: %+v", ob)
		}
		// An operator moving the VM back to its origin settles what was owed, so the origin is
		// not reported as still moving.
		l.answer("member-1")
		l.reconcile()
		record := l.record()
		l.libvirt.set(record.HostID, labVMA, "absent")
		record.HostID = "member-1"
		writeClusterVMRecord(t, l.master, record)
		l.libvirt.set("member-1", labVMA, "running")
		l.ticks(2)
		if ob := obligation(l); ob != nil {
			t.Fatalf("HA off kept the obligation of a VM back on its origin: %+v", ob)
		}
	})

	t.Run("stay records nothing", func(t *testing.T) {
		l := restarted(t, policy(protocol.HAReturnStay, 0))
		l.answer("member-1")
		l.tick()
		if ob := obligation(l); ob != nil {
			t.Fatalf("stay recorded %+v", ob)
		}
	})

	t.Run("operator evacuation is left alone", func(t *testing.T) {
		l := restarted(t, policy(protocol.HAReturnStay, 0))
		record := l.record()
		record.Evacuation = &clusterVMEvacuation{ID: "operator-request", OriginHostID: "member-1", ToHostID: record.HostID}
		writeClusterVMRecord(t, l.master, record)
		l.tick()
		if ob := obligation(l); ob == nil || ob.ID != "operator-request" {
			t.Fatalf("an operator's evacuation was changed: %+v", ob)
		}
	})
}

// The master reports exactly the covered VMs HA could never restart, with Core's reason; restartable VMs
// uncovered ones, ones whose policy only notifies and VMs of no cluster of this master are absent, and a move in progress is not a reason. Only the
// master reports because run.go calls it in the master branch of the inventory.
func TestClusterHARefusalsReportUnprotectableVMs(t *testing.T) {
	// Only VMs a host-down restart-elsewhere trigger covers are reported: the default policy covers
	// all of them but the tagged VM, whose policy only notifies.
	notify := haPolicy("notify", func(p *protocol.HAPolicy) { p.Tags = []string{"quiet"} }, haCheck("down", protocol.HATriggerHostDown, protocol.HAActionNotify, 0, false))
	ha := haDefault(haDown)
	ha.Policies = append(ha.Policies, notify)
	l := newHALab(t, ha)
	base := l.record()
	other := func(id string, mutate func(*clusterVMRecord)) {
		r := base
		r.VMID = id
		r.Spec.Disks = append([]protocol.VMDisk(nil), base.Spec.Disks...)
		mutate(&r)
		writeClusterVMRecord(t, l.master, r)
	}
	other("vm-local", func(r *clusterVMRecord) { r.Spec.Disks[0].StorageID = "repo-smb" })
	other("vm-device", func(r *clusterVMRecord) {
		r.Spec.Devices = []protocol.VMDevice{{Address: "0000:0a:00.0", VendorID: "10de", DeviceID: "2204"}}
	})
	other("vm-usb", func(r *clusterVMRecord) { r.Spec.USBDevices = []protocol.VMUSBDevice{{}} })
	other("vm-diskless", func(r *clusterVMRecord) { r.Spec.Disks = nil })
	other("vm-moving", func(r *clusterVMRecord) {
		r.PendingMigration = &clusterVMPendingMigration{OperationID: "other-move", SourceHostID: "member-1", TargetHostID: "member-2", Stage: clusterVMMigratePrepare}
	})
	other("vm-notify", func(r *clusterVMRecord) { r.Spec.Tags = []string{"quiet"}; r.Spec.Disks[0].StorageID = "repo-smb" })
	other("vm-elsewhere", func(r *clusterVMRecord) { r.ClusterID = "cluster-2"; r.Spec.Disks[0].StorageID = "repo-smb" })

	membership, err := Membership(l.master)
	if err != nil {
		t.Fatal(err)
	}
	got := ClusterHARefusalsForCluster(l.master, membership, haVMs(l.master))
	want := map[string]string{"vm-local": "without disk leases", "vm-device": clusterHADeviceRefusal, "vm-usb": clusterHADeviceRefusal, "vm-diskless": "Has no disk"}
	if len(got) != len(want) {
		t.Fatalf("refusals = %v", got)
	}
	for id, reason := range want {
		if !strings.Contains(got[id], reason) {
			t.Errorf("%s: %q, want %q", id, got[id], reason)
		}
	}
	if _, ok := got[labVMA]; ok {
		t.Errorf("a protectable VM was reported: %q", got[labVMA])
	}
}
