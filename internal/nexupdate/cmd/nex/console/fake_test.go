// SPDX-License-Identifier: AGPL-3.0-only
package console

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
)

// fakeAPI answers like Core and records every call, so tests assert on what the console asked.
type fakeAPI struct {
	mu    sync.Mutex
	calls []string
	args  map[string][]any
	errs  map[string]error

	host       Host
	vms        []VM
	cluster    ClusterStatus
	verdict    ClusterVerdict
	updates    UpdateStatus
	net        NetStatus
	netAfter   map[string]NetStatus // by action: the status Core answers with
	ssh        SSHState
	logs       []string
	clusterOps []Operation // answers of successive ClusterOperation calls; the last repeats
}

func newFake() *fakeAPI {
	return &fakeAPI{
		args: map[string][]any{},
		errs: map[string]error{},
		host: Host{
			Hostname: "lab1", Version: "0.4.1", UptimeSeconds: 93784, CPUModel: "Example CPU", CPUCount: 8,
			MemoryTotal: 16 << 30, MemoryAvailable: 10 << 30,
			Disk:       Disk{Total: 500 << 30, Free: 100 << 30},
			Management: Management{Mode: "dhcp", Address: "192.0.2.10/24", Gateway: "192.0.2.1", DNS: []string{"192.0.2.53"}},
			WebURL:     "https://192.0.2.10:9443",
			Controller: Controller{State: "connected"},
			Checks:     []Check{{Name: "storage", Status: "ok", Detail: "all mounted"}, {Name: "clock", Status: "warning", Detail: "drifting"}},
		},
		netAfter: map[string]NetStatus{},
		ssh:      SSHState{Enabled: true, Active: true},
		logs:     []string{"line one of the log", "line two of the log"},
	}
}

func (f *fakeAPI) rec(name string, arg any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, name)
	f.args[name] = append(f.args[name], arg)
	return f.errs[name]
}

// called returns the arguments of every call to name.
func (f *fakeAPI) called(name string) []any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]any(nil), f.args[name]...)
}

func (f *fakeAPI) setErr(name string, err error) {
	f.mu.Lock()
	f.errs[name] = err
	f.mu.Unlock()
}

func (f *fakeAPI) Host(context.Context) (Host, error) { return f.host, f.rec("Host", nil) }
func (f *fakeAPI) VMs(context.Context) ([]VM, error)  { return f.vms, f.rec("VMs", nil) }
func (f *fakeAPI) BulkPower(_ context.Context, req BulkPowerRequest) (BulkPower, error) {
	items := make([]BulkPowerItem, 0, len(req.VMIDs))
	for _, id := range req.VMIDs {
		items = append(items, BulkPowerItem{ID: id, Name: id, Status: "succeeded"})
	}
	return BulkPower{RequestID: req.RequestID, Action: req.Action, Status: "completed", Items: items}, f.rec("BulkPower", req)
}
func (f *fakeAPI) BulkPowerHistory(context.Context) ([]BulkPower, error) {
	return nil, f.rec("BulkPowerHistory", nil)
}
func (f *fakeAPI) BulkPowerStatus(_ context.Context, id string) (BulkPower, error) {
	return BulkPower{RequestID: id, Status: "completed"}, f.rec("BulkPowerStatus", id)
}
func (f *fakeAPI) ApplianceAction(_ context.Context, id, req, action string) (Operation, error) {
	return Operation{ID: req, Status: "completed"}, f.rec("ApplianceAction", id+" "+action)
}
func (f *fakeAPI) Deployment(_ context.Context, id string) (Operation, error) {
	return Operation{ID: id, Status: "completed"}, f.rec("Deployment", id)
}
func (f *fakeAPI) ClusterVMPower(_ context.Context, id, req, action string) (Operation, error) {
	return Operation{OperationID: req, Status: "pending"}, f.rec("ClusterVMPower", id+" "+action)
}
func (f *fakeAPI) Cluster(context.Context) (ClusterStatus, error) {
	return f.cluster, f.rec("Cluster", nil)
}
func (f *fakeAPI) ClusterPreflight(context.Context) (ClusterVerdict, error) {
	return f.verdict, f.rec("ClusterPreflight", nil)
}
func (f *fakeAPI) ClusterInvite(_ context.Context, id string) (ClusterOffer, error) {
	return ClusterOffer{MasterURL: "https://192.0.2.10:9443", Invitation: "secret-invite", ExpiresAt: time.Now().Add(10 * time.Minute)}, f.rec("ClusterInvite", id)
}
func (f *fakeAPI) ClusterSubmit(_ context.Context, route string, body any) (Operation, error) {
	return Operation{OperationID: "op-1", Status: "pending"}, f.rec("ClusterSubmit", fmt.Sprintf("%s %v", route, body))
}
func (f *fakeAPI) ClusterOperation(_ context.Context, id string) (Operation, error) {
	f.mu.Lock()
	op := Operation{OperationID: id, Status: "succeeded"}
	if len(f.clusterOps) > 0 {
		op = f.clusterOps[0]
		if len(f.clusterOps) > 1 {
			f.clusterOps = f.clusterOps[1:]
		}
	}
	f.mu.Unlock()
	return op, f.rec("ClusterOperation", id)
}
func (f *fakeAPI) Updates(context.Context) (UpdateStatus, error) {
	return f.updates, f.rec("Updates", nil)
}
func (f *fakeAPI) UpdateCheck(context.Context) (UpdateStatus, error) {
	return f.updates, f.rec("UpdateCheck", nil)
}
func (f *fakeAPI) UpdateStep(_ context.Context, step string, b UpdateAction) (Operation, error) {
	finished := time.Now()
	return Operation{ID: b.RequestID, FinishedAt: &finished}, f.rec("UpdateStep", fmt.Sprintf("%s %s vms=%s seq=%d", step, b.Activate, b.RunningVMs, b.ExpectedSequence))
}
func (f *fakeAPI) UpdateOperation(_ context.Context, id string) (Operation, error) {
	finished := time.Now()
	return Operation{ID: id, FinishedAt: &finished}, f.rec("UpdateOperation", id)
}
func (f *fakeAPI) UpdateChannel(_ context.Context, channel, base string) error {
	return f.rec("UpdateChannel", channel+" "+base)
}
func (f *fakeAPI) NetworkStatus(context.Context) (NetStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "NetworkStatus")
	return f.net, f.errs["NetworkStatus"]
}
func (f *fakeAPI) NetworkStep(_ context.Context, r NetRequest) (NetStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "NetworkStep")
	f.args["NetworkStep"] = append(f.args["NetworkStep"], r)
	if err := f.errs["NetworkStep "+r.Action]; err != nil {
		return NetStatus{}, err
	}
	st := f.netAfter[r.Action]
	f.net = st
	return st, nil
}
func (f *fakeAPI) SetHostname(_ context.Context, name string) error {
	return f.rec("SetHostname", name)
}
func (f *fakeAPI) HostPower(_ context.Context, r HostPower) error {
	return f.rec("HostPower", r)
}
func (f *fakeAPI) ChangePassword(_ context.Context, cur, next string) error {
	return f.rec("ChangePassword", cur+"/"+next)
}
func (f *fakeAPI) SSH(context.Context) (SSHState, error) { return f.ssh, f.rec("SSH", nil) }
func (f *fakeAPI) SetSSH(_ context.Context, enabled, via, confirm bool) (SSHState, error) {
	return SSHState{Enabled: enabled}, f.rec("SetSSH", fmt.Sprintf("enabled=%v via=%v confirm=%v", enabled, via, confirm))
}
func (f *fakeAPI) Logs(_ context.Context, unit string, lines int) ([]string, error) {
	return f.logs, f.rec("Logs", fmt.Sprintf("%s %d", unit, lines))
}
func (f *fakeAPI) Unlock(_ context.Context, password string) error {
	return f.rec("Unlock", password)
}

// harness runs the console on a simulated terminal.
type harness struct {
	t    *testing.T
	app  *App
	sim  tcell.SimulationScreen
	done chan struct{}
}

func start(t *testing.T, api API, edit func(*Options)) *harness {
	t.Helper()
	sim := tcell.NewSimulationScreen("UTF-8")
	opt := Options{API: api, Screen: sim, Socket: "/run/test.sock", Poll: time.Hour, OpPoll: 5 * time.Millisecond}
	if edit != nil {
		edit(&opt)
	}
	app := New(opt)
	sim.SetSize(110, 32)
	h := &harness{t: t, app: app, sim: sim, done: make(chan struct{})}
	go func() { _ = app.Run(); close(h.done) }()
	t.Cleanup(func() {
		app.Stop()
		<-h.done
	})
	return h
}

// read runs f on the interface goroutine, so it never overlaps a draw of the simulated screen.
func (h *harness) read(f func(cells []tcell.SimCell, width int)) {
	done := make(chan struct{})
	h.app.tv.QueueUpdate(func() {
		cells, w, _ := h.sim.GetContents()
		f(cells, w)
		close(done)
	})
	select {
	case <-done:
	case <-time.After(harnessDeadline):
		h.t.Fatal("the console stopped responding")
	}
}

func (h *harness) text() string {
	var b strings.Builder
	h.read(func(cells []tcell.SimCell, w int) {
		for i, c := range cells {
			if len(c.Runes) > 0 {
				b.WriteRune(c.Runes[0])
			} else {
				b.WriteByte(' ')
			}
			if (i+1)%w == 0 {
				b.WriteByte('\n')
			}
		}
	})
	return b.String()
}

func (h *harness) waitFor(want string) {
	h.t.Helper()
	h.eventually(func() bool { return strings.Contains(h.text(), want) }, "screen to show %q", want)
}

// harnessDeadline bounds only a failing wait. Under -race on a loaded CI runner, typing a pasted
// offer redraws the screen for every key and has taken longer than three seconds.
const harnessDeadline = 20 * time.Second

func (h *harness) eventually(cond func() bool, what string, args ...any) {
	h.t.Helper()
	deadline := time.Now().Add(harnessDeadline)
	for !cond() {
		if time.Now().After(deadline) {
			h.t.Fatalf("timed out waiting for "+what+"; screen:\n%s", append(args, h.text())...)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (h *harness) key(k tcell.Key, n int) {
	for range n {
		h.sim.InjectKey(k, 0, tcell.ModNone)
	}
}

func (h *harness) enter()     { h.key(tcell.KeyEnter, 1) }
func (h *harness) tab(n int)  { h.key(tcell.KeyTab, n) }
func (h *harness) down(n int) { h.key(tcell.KeyDown, n) }
func (h *harness) esc()       { h.key(tcell.KeyEscape, 1) }

func (h *harness) typeText(s string) {
	for _, r := range s {
		h.sim.InjectKey(tcell.KeyRune, r, tcell.ModNone)
	}
}

// screenNumber opens menu entry n (1 is Status) and steps into it.
func (h *harness) screenNumber(n int) { h.typeText(fmt.Sprint(n)) }

func (h *harness) notShown(text string) {
	h.t.Helper()
	time.Sleep(60 * time.Millisecond)
	if strings.Contains(h.text(), text) {
		h.t.Fatalf("screen shows %q:\n%s", text, h.text())
	}
}
