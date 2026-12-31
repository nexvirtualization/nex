// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func registerPowerTestNetworks(t *testing.T, e *ManagedEngine, vm protocol.VMCreateSpec) {
	t.Helper()
	for i, nic := range vm.NICs {
		op := fmt.Sprintf("power-test-network-%d", i)
		network := protocol.NetworkRegistration{ID: nic.NetworkID, ClusterID: vm.ClusterID, HostID: vm.HostID, Name: "Test network", Kind: "bridge", Source: "br-test"}
		if err := e.save(managedJournal{Command: protocol.Command{OperationID: op, Kind: "network-register", Network: &network}, Result: protocol.Result{OperationID: op, Status: "succeeded"}}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestManagedPowerStartRejectsUnregisteredNetwork(t *testing.T) {
	e := startEngine(t)
	calls := startLibvirt(t)
	vm := managedTestVM()
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, Result: protocol.Result{OperationID: "create", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VMHOST_STATE", "shut off")
	result, err := e.Execute(context.Background(), protocol.Command{OperationID: "start", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Action: "start"}}, nil)
	if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "network is not registered") || strings.Contains(calls(), "start ") {
		t.Fatalf("start with missing network: %+v, %v; calls %q", result, err, calls())
	}
}

func TestManagedPowerDependencies(t *testing.T) {
	for _, tc := range []struct{ name, kind, status string }{
		{"create", "vm-create", "succeeded"},
		{"edit", "vm-update", "succeeded"},
		{"power", "vm-power", "succeeded"},
		{"media", "vm-media", "succeeded"},
		{"failed", "vm-update", "failed"},
		{"uncertain", "vm-update", "needs_attention"},
		{"pending", "vm-update", "pending"},
		{"missing", "vm-update", "succeeded"},
		{"wrong-vm", "vm-update", "succeeded"},
		{"not-vm", "storage-register", "succeeded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := managedTestEngine(t.TempDir())
			log := filepath.Join(t.TempDir(), "calls")
			t.Setenv("VMHOST_LOG", log)
			fakeCommand(t, "virsh", `echo "$3" >> "$VMHOST_LOG"; case "$3" in domstate) echo 'shut off';; start) exit 0;; *) exit 1;; esac`)
			v := managedTestVM()
			registerPowerTestNetworks(t, e, v)
			v.Revision = 1
			p := protocol.VMPowerRequest{VMID: v.ID, ClusterID: v.ClusterID, HostID: v.HostID, Action: "start", AfterOperationID: "before"}
			before := protocol.Command{OperationID: "before", Kind: tc.kind}
			switch tc.kind {
			case "vm-create":
				v.Revision = 0
				before.VM = &v
			case "vm-update":
				before.VM = &v
			case "vm-power":
				before.Power = &protocol.VMPowerRequest{VMID: v.ID, ClusterID: v.ClusterID, HostID: v.HostID, Action: "shutdown"}
			case "vm-media":
				before.VMMedia = &protocol.VMMediaRequest{VMID: v.ID, ClusterID: v.ClusterID, HostID: v.HostID, Action: "eject"}
			case "storage-register":
				before.Storage = &protocol.StorageRegistration{ID: v.ID, ClusterID: v.ClusterID, HostID: v.HostID, Name: "Storage", Path: "/srv/vms"}
			}
			if tc.name == "wrong-vm" {
				v.ID = "11111111-2222-4333-a444-555555555555"
				v.Folder = testVMFolder(v)
			}
			if tc.name != "missing" {
				if err := e.save(managedJournal{Command: before, Result: protocol.Result{OperationID: before.OperationID, Status: tc.status}}); err != nil {
					t.Fatal(err)
				}
			}
			c := protocol.Command{OperationID: "after", Kind: "vm-power", Power: &p}
			want := "failed"
			if tc.name == "create" || tc.name == "edit" || tc.name == "power" || tc.name == "media" {
				want = "succeeded"
			}
			for i := 0; i < 2; i++ {
				r, err := managedTestEngine(e.stateDir).Execute(context.Background(), c, nil)
				if err != nil || r.Status != want || (want == "failed" && r.Error == "") {
					t.Fatalf("attempt %d: %+v %v", i, r, err)
				}
			}
			calls, err := os.ReadFile(log)
			if want == "succeeded" {
				if err != nil || string(calls) != "domstate\nstart\n" {
					t.Fatalf("power must execute exactly once: %q %v", calls, err)
				}
			} else if len(calls) != 0 {
				t.Fatalf("failed dependency caused host effects: %q", calls)
			}
		})
	}
	for _, dependency := range []string{"../escape", strings.Repeat("x", 65), "self"} {
		c := protocol.Command{OperationID: "self", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: managedTestVM().ID, ClusterID: "p", HostID: "h", Action: "start", AfterOperationID: dependency}}
		if validateManaged(c) == nil {
			t.Fatalf("invalid dependency accepted: %q", dependency)
		}
	}
}

func TestManagedPowerRequests(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	log := filepath.Join(t.TempDir(), "virsh.log")
	fakeCommand(t, "virsh", `echo "$3 $4" >> "$VMHOST_LOG"; case "$3" in domstate) printf '%s\n' "$VMHOST_STATE";; start|shutdown|reboot|destroy|reset) [ "$VMHOST_FAIL" = "$3" ] && exit 1; exit 0;; *) exit 2;; esac`)
	t.Setenv("VMHOST_LOG", log)
	e := managedTestEngine(dir)
	vm := "11111111-2222-4333-a444-555555555555"
	command := func(op, action string) protocol.Command {
		return protocol.Command{OperationID: op, Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm, ClusterID: "cluster1", HostID: "host1", Action: action}}
	}
	calls := func() string { b, _ := os.ReadFile(log); os.Remove(log); return string(b) }
	t.Setenv("VMHOST_STATE", "shut off")
	if r, err := e.Execute(context.Background(), command("p1", "start"), nil); err != nil || r.Status != "succeeded" {
		t.Fatalf("start: %v %+v", err, r)
	}
	if got := calls(); got != "domstate "+vm+"\nstart "+vm+"\n" {
		t.Fatalf("start calls %q", got)
	}
	t.Setenv("VMHOST_STATE", "running")
	if r, _ := e.Execute(context.Background(), command("p2", "start"), nil); r.Status != "succeeded" || calls() != "domstate "+vm+"\n" {
		t.Fatalf("start of a running VM must not call start: %+v", r)
	}
	if r, _ := e.Execute(context.Background(), command("p3", "reboot"), nil); r.Status != "succeeded" || calls() != "domstate "+vm+"\nreboot "+vm+"\n" {
		t.Fatalf("reboot %+v", r)
	}
	if r, _ := e.Execute(context.Background(), command("p3b", "force-reboot"), nil); r.Status != "succeeded" || calls() != "domstate "+vm+"\nreset "+vm+"\n" {
		t.Fatalf("force-reboot %+v", r)
	}
	t.Setenv("VMHOST_STATE", "shut off")
	if r, _ := e.Execute(context.Background(), command("p3c", "force-reboot"), nil); r.Status != "failed" || !strings.Contains(r.Error, "not running") {
		t.Fatalf("force-reboot when not running must refuse: %+v", r)
	}
	if got := calls(); got != "domstate "+vm+"\n" {
		t.Fatalf("refused force-reboot must not call reset: %q", got)
	}
	t.Setenv("VMHOST_STATE", "running")
	t.Setenv("VMHOST_FAIL", "shutdown")
	if r, _ := e.Execute(context.Background(), command("p4", "shutdown"), nil); r.Status != "needs_attention" || r.Error == "" {
		t.Fatalf("unconfirmed shutdown must remain uncertain: %+v", r)
	}
	t.Setenv("VMHOST_FAIL", "")
	if r, _ := e.Execute(context.Background(), command("p5", "explode"), nil); r.Status != "failed" {
		t.Fatalf("invalid action %+v", r)
	}
	t.Setenv("VMHOST_STATE", "paused")
	if r, _ := e.Execute(context.Background(), command("p6", "shutdown"), nil); r.Status != "failed" || r.Error != "VM is paused; if it does not resume, force stop it, then start it again" {
		t.Fatalf("a shutdown of a paused VM must be refused: %+v", r)
	}
	// Interrupted after the request was issued: reconcile by observation only.
	j := managedJournal{Command: command("p7", "force-stop"), Result: protocol.Result{OperationID: "p7", Status: "pending"}, Stage: "powering"}
	b, _ := json.Marshal(j)
	os.WriteFile(filepath.Join(dir, "p7.json"), b, 0600)
	t.Setenv("VMHOST_STATE", "running")
	calls()
	if r, _ := e.Execute(context.Background(), command("p7", "force-stop"), nil); r.Status != "needs_attention" || calls() != "domstate "+vm+"\n" {
		t.Fatalf("interrupted force-stop with a running VM: %+v", r)
	}
	t.Setenv("VMHOST_STATE", "shut off")
	if r, _ := e.Execute(context.Background(), command("p7", "force-stop"), nil); r.Status != "succeeded" {
		t.Fatalf("interrupted force-stop with a stopped VM: %+v", r)
	}
	for _, tc := range []struct{ action, state, want string }{{"shutdown", "running", "needs_attention"}, {"shutdown", "shut off", "succeeded"}, {"reboot", "running", "needs_attention"}, {"force-reboot", "running", "needs_attention"}} {
		j := managedJournal{Command: command("p9-"+tc.action+tc.state[:3], tc.action), Result: protocol.Result{OperationID: "p9-" + tc.action + tc.state[:3], Status: "pending"}, Stage: "powering"}
		b, _ := json.Marshal(j)
		os.WriteFile(filepath.Join(dir, j.Command.OperationID+".json"), b, 0600)
		t.Setenv("VMHOST_STATE", tc.state)
		calls()
		if r, _ := e.Execute(context.Background(), j.Command, nil); r.Status != tc.want || calls() != "domstate "+vm+"\n" {
			t.Fatalf("interrupted %s with %s: %+v", tc.action, tc.state, r)
		}
	}
	// Interrupted before anything was issued: run once now.
	t.Setenv("VMHOST_STATE", "shut off")
	j = managedJournal{Command: command("p8", "start"), Result: protocol.Result{OperationID: "p8", Status: "pending"}, Stage: "validating"}
	b, _ = json.Marshal(j)
	os.WriteFile(filepath.Join(dir, "p8.json"), b, 0600)
	calls()
	if r, _ := e.Execute(context.Background(), command("p8", "start"), nil); r.Status != "succeeded" || calls() != "domstate "+vm+"\nstart "+vm+"\n" {
		t.Fatalf("interrupted-before-issue start: %+v", r)
	}
	if applied, _ := e.Applied(context.Background()); len(applied.VMs) != 0 {
		t.Fatal("power requests must not appear as applied settings")
	}
}

func TestManagedPowerRequestCancellationSettlesFromObservation(t *testing.T) {
	for _, fromStage := range []string{"initial", "validating"} {
		t.Run(fromStage, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			state := filepath.Join(t.TempDir(), "state")
			log := filepath.Join(t.TempDir(), "virsh.log")
			if err := os.WriteFile(state, []byte("shut off\n"), 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("VMHOST_POWER_STATE", state)
			t.Setenv("VMHOST_POWER_LOG", log)
			fakeCommand(t, "virsh", `case "$3" in
domstate) cat "$VMHOST_POWER_STATE";;
start) echo running > "$VMHOST_POWER_STATE"; echo start >> "$VMHOST_POWER_LOG"; sleep 2;;
esac`)
			e := managedTestEngine(dir)
			lowMemoryHost(t, 16384)
			vm := managedTestVM()
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			registerPowerTestNetworks(t, e, vm)
			if err := e.save(managedJournal{Command: protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, Result: protocol.Result{OperationID: "create", Status: "succeeded"}, Stage: "defined"}); err != nil {
				t.Fatal(err)
			}
			c := protocol.Command{OperationID: "start-deadline", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Action: "start"}}
			if fromStage == "validating" {
				if err := e.save(managedJournal{Command: c, Result: protocol.Result{OperationID: c.OperationID, Status: "pending"}, Stage: "validating"}); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			result := make(chan struct {
				r   protocol.Result
				err error
			}, 1)
			go func() {
				r, err := e.Execute(ctx, c, nil)
				result <- struct {
					r   protocol.Result
					err error
				}{r, err}
			}()
			until := time.After(time.Minute)
			for {
				if calls, _ := os.ReadFile(log); string(calls) == "start\n" {
					break
				}
				select {
				case <-until:
					t.Fatal("start request did not reach libvirt before cancellation")
				case <-time.After(5 * time.Millisecond):
				}
			}
			cancel()
			firstResult := <-result
			first, err := firstResult.r, firstResult.err
			if err != nil || first.Status != "needs_attention" || first.Error == "" {
				t.Fatalf("deadline start = %+v, %v", first, err)
			}
			second, err := managedTestEngine(dir).Execute(context.Background(), c, nil)
			if err != nil || second.Status != "succeeded" {
				t.Fatalf("replayed observed start = %+v, %v", second, err)
			}
			calls, err := os.ReadFile(log)
			if err != nil || string(calls) != "start\n" {
				t.Fatalf("start must be issued once, calls=%q err=%v", calls, err)
			}
		})
	}
}

// After virsh fails, "shut off" confirms a shutdown or force-stop. A guest
// can be running whether or not it rebooted, so a reboot needs reconciliation.
func TestManagedPowerPostEffectFailureIsUncertain(t *testing.T) {
	for _, tc := range []struct {
		action, before, after, wantFirst, wantReplay string
	}{
		{"shutdown", "running", "shut off", "succeeded", "succeeded"},
		{"reboot", "running", "running", "needs_attention", "needs_attention"},
		{"force-reboot", "running", "running", "needs_attention", "needs_attention"},
		{"force-stop", "running", "shut off", "succeeded", "succeeded"},
	} {
		t.Run(tc.action, func(t *testing.T) {
			state := filepath.Join(t.TempDir(), "state")
			if err := os.WriteFile(state, []byte(tc.before+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("VMHOST_POWER_STATE", state)
			log := filepath.Join(t.TempDir(), "virsh.log")
			t.Setenv("VMHOST_POWER_LOG", log)
			fakeCommand(t, "virsh", `case "$3" in domstate) cat "$VMHOST_POWER_STATE";; *) echo "$3" >> "$VMHOST_POWER_LOG"; echo "$VMHOST_POWER_AFTER" > "$VMHOST_POWER_STATE"; exit 1;; esac`)
			t.Setenv("VMHOST_POWER_AFTER", tc.after)
			c := protocol.Command{OperationID: "uncertain-" + tc.action, Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: "11111111-2222-4333-a444-555555555555", ClusterID: "cluster1", HostID: "host1", Action: tc.action}}
			e := managedTestEngine(filepath.Join(t.TempDir(), "managed"))
			r, err := e.Execute(context.Background(), c, nil)
			if err != nil || r.Status != tc.wantFirst {
				t.Fatalf("post-effect %s = %+v, %v", tc.action, r, err)
			}
			replayed, err := e.Execute(context.Background(), c, nil)
			if err != nil || replayed.Status != tc.wantReplay {
				t.Fatalf("replayed %s = %+v, %v", tc.action, replayed, err)
			}
			calls, err := os.ReadFile(log)
			if err != nil || strings.Count(string(calls), "\n") != 1 {
				t.Fatalf("replayed %s issued a second action: %q, %v", tc.action, calls, err)
			}
		})
	}
}

// Force stop can end QEMU even after a crash or a pause due to storage I/O
// errors. Other power actions must direct the operator to Force stop.
func TestManagedPowerForceStopsPausedOrCrashedGuest(t *testing.T) {
	vm := "11111111-2222-4333-a444-555555555555"
	for _, current := range []string{"paused", "crashed"} {
		t.Run(current, func(t *testing.T) {
			state := filepath.Join(t.TempDir(), "state")
			log := filepath.Join(t.TempDir(), "virsh.log")
			t.Setenv("VMHOST_POWER_STATE", state)
			t.Setenv("VMHOST_POWER_LOG", log)
			fakeCommand(t, "virsh", `case "$3" in domstate) cat "$VMHOST_POWER_STATE";; destroy) echo "$3" >> "$VMHOST_POWER_LOG"; echo "shut off" > "$VMHOST_POWER_STATE";; *) echo "$3" >> "$VMHOST_POWER_LOG";; esac`)
			e := managedTestEngine(filepath.Join(t.TempDir(), "managed"))
			command := func(action string) protocol.Command {
				return protocol.Command{OperationID: current + "-" + action, Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm, ClusterID: "cluster1", HostID: "host1", Action: action}}
			}
			if err := os.WriteFile(state, []byte(current+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := ManagedVMState(context.Background(), vm); !errors.Is(err, ErrVMForceStopOnly) || err.Error() != "cannot confirm the VM's state" {
				t.Fatalf("state of a %s VM = %v, want ErrVMForceStopOnly with the shared text", current, err)
			}
			for _, action := range []string{"start", "shutdown"} {
				r, err := e.Execute(context.Background(), command(action), nil)
				want := "VM is crashed; force stop it, then start it again"
				if current == "paused" {
					want = "VM is paused; if it does not resume, force stop it, then start it again"
				}
				if err != nil || r.Status != "failed" || r.Error != want {
					t.Fatalf("%s of a %s VM = %+v, %v, want refused with %q", action, current, r, err, want)
				}
			}
			if calls, _ := os.ReadFile(log); len(calls) != 0 {
				t.Fatalf("a refused action reached libvirt: %q", calls)
			}
			if r, err := e.Execute(context.Background(), command("force-stop"), nil); err != nil || r.Status != "succeeded" {
				t.Fatalf("force stop of a %s VM = %+v, %v", current, r, err)
			}
			if calls, _ := os.ReadFile(log); string(calls) != "destroy\n" {
				t.Fatalf("force stop of a %s VM ran %q, want one destroy", current, calls)
			}
		})
	}
}

// An ACPI S3 guest (pmsuspended) remains active but cannot process requests.
// Start wakes it, as do shutdown and reboot before sending their requests.
// Forced actions act directly on QEMU.
func TestManagedPowerWakesSleepingGuest(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	log := filepath.Join(t.TempDir(), "virsh.log")
	fakeCommand(t, "virsh", `echo "$3 $4" >> "$VMHOST_LOG"; case "$3" in domstate) printf '%s\n' "$VMHOST_STATE";; start|shutdown|reboot|destroy|reset|dompmwakeup) [ "$VMHOST_FAIL" = "$3" ] && exit 1; exit 0;; *) exit 2;; esac`)
	t.Setenv("VMHOST_LOG", log)
	t.Setenv("VMHOST_STATE", "pmsuspended")
	e := managedTestEngine(dir)
	vm := "11111111-2222-4333-a444-555555555555"
	command := func(op, action string) protocol.Command {
		return protocol.Command{OperationID: op, Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm, ClusterID: "cluster1", HostID: "host1", Action: action}}
	}
	calls := func() string { b, _ := os.ReadFile(log); os.Remove(log); return string(b) }
	if state, err := ManagedVMState(context.Background(), vm); err != nil || state != "running" {
		t.Fatalf("a sleeping domain must be observed as a running owner: %q %v", state, err)
	}
	if asleep, err := ManagedVMAsleep(context.Background(), vm); err != nil || !asleep {
		t.Fatalf("ManagedVMAsleep = %v %v", asleep, err)
	}
	calls()
	for _, tc := range []struct{ action, want string }{
		{"start", "dompmwakeup"},
		{"shutdown", "dompmwakeup\nshutdown"},
		{"reboot", "dompmwakeup\nreboot"},
		{"force-reboot", "reset"},
		{"force-stop", "destroy"},
	} {
		want := "domstate " + vm + "\n"
		for _, c := range strings.Split(tc.want, "\n") {
			want += c + " " + vm + "\n"
		}
		// The fake guest never changes state, so Core looks once after the request and leaves a
		// shutdown waiting for the guest.
		wantStatus := "succeeded"
		if tc.action == "shutdown" {
			wantStatus, want = "needs_attention", want+"domstate "+vm+"\n"
		}
		if r, err := e.Execute(context.Background(), command("s-"+tc.action, tc.action), nil); err != nil || r.Status != wantStatus {
			t.Fatalf("%s of a sleeping guest: %v %+v", tc.action, err, r)
		}
		if got := calls(); got != want {
			t.Fatalf("%s calls %q, want %q", tc.action, got, want)
		}
	}
	t.Setenv("VMHOST_FAIL", "dompmwakeup")
	if r, _ := e.Execute(context.Background(), command("s-fail", "shutdown"), nil); r.Status != "needs_attention" || !strings.Contains(calls(), "dompmwakeup") || strings.Contains(r.Error, "resolve that state") {
		t.Fatalf("a failed wake before an ACPI request must stay uncertain, not refused: %+v", r)
	}
	t.Setenv("VMHOST_STATE", "running")
	if r, _ := e.Execute(context.Background(), command("s-awake", "start"), nil); r.Status != "succeeded" || calls() != "domstate "+vm+"\n" {
		t.Fatalf("start of an awake VM must not wake it: %+v", r)
	}
}

// Every Nex definition removes ACPI S3/S4 from the guest firmware tables, so a guest never
// offers Sleep or Hibernate in the first place.
func TestManagedDomainXMLDisablesGuestSleep(t *testing.T) {
	v := managedTestVM()
	v.NICs = nil
	b, err := managedDomainXML(v, nil, []string{"/vm/disk-0.qcow2"}, []string{"vda"}, "sda", "", "sdb", "", firmwareVariablesPath(v.ID))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `<suspend-to-mem enabled="no">`) || !strings.Contains(string(b), `<suspend-to-disk enabled="no">`) {
		t.Fatalf("definition does not disable guest sleep:\n%s", b)
	}
}

// A graceful shutdown must not report success while the guest still runs: the guest may ignore
// ACPI. Core says it is waiting, then that the guest did not respond (naming Force stop), and
// settles the task only when the VM is observed stopped. The request returns at once and holds
// nothing, so Force stop and another VM's shutdown are not queued behind an ignoring guest. A
// caller that watches the guest itself keeps the report-on-accept behaviour.
func TestManagedShutdownIgnoredByGuestIsNotSuccess(t *testing.T) {
	prevGuest := shutdownGuestWait
	t.Cleanup(func() { shutdownGuestWait = prevGuest })
	shutdownGuestWait = time.Hour

	state := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(state, []byte("running\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VMHOST_POWER_STATE", state)
	log := filepath.Join(t.TempDir(), "virsh.log")
	t.Setenv("VMHOST_POWER_LOG", log)
	// virsh shutdown is accepted and the guest ignores it, so the state never changes.
	fakeCommand(t, "virsh", `case "$3" in domstate) cat "$VMHOST_POWER_STATE";; *) echo "$3" >> "$VMHOST_POWER_LOG";; esac`)
	vm := "11111111-2222-4333-a444-555555555555"
	other := "66666666-2222-4333-a444-555555555555"
	command := func(op, id, action string) protocol.Command {
		return protocol.Command{OperationID: op, Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: id, ClusterID: "cluster1", HostID: "host1", Action: action}}
	}
	e := managedTestEngine(filepath.Join(t.TempDir(), "managed"))

	started := time.Now()
	result, err := e.Execute(context.Background(), command("shutdown-ignored", vm, "shutdown"), nil)
	if err != nil || result.Status != "needs_attention" || !strings.Contains(result.Error, "Waiting for the guest") {
		t.Fatalf("an ignored shutdown = %+v, %v; want needs_attention while waiting", result, err)
	}
	// Nothing waited on the guest, and a second VM's shutdown and Force stop run straight away.
	for _, c := range []protocol.Command{command("shutdown-other", other, "shutdown"), command("force", vm, "force-stop")} {
		if r, err := e.Execute(context.Background(), c, nil); err != nil || (c.Power.Action == "force-stop") != (r.Status == "succeeded") {
			t.Fatalf("%s behind an ignored shutdown = %+v, %v", c.OperationID, r, err)
		}
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("an ignored shutdown held the host for %v", elapsed)
	}

	// The guest takes its time to leave "running": it is still waiting, not "submit a new request".
	if err := os.WriteFile(state, []byte("in shutdown\n"), 0600); err != nil {
		t.Fatal(err)
	}
	result, err = e.Execute(context.Background(), command("shutdown-ignored", vm, "shutdown"), nil)
	if err != nil || result.Status != "needs_attention" || !strings.Contains(result.Error, "Waiting for the guest") || !ShutdownStillWaiting(result.Error) {
		t.Fatalf("a guest in shutdown = %+v, %v", result, err)
	}

	// Core's later observation, once the guest has had its time, says it did not respond.
	shutdownGuestWait = time.Millisecond
	time.Sleep(5 * time.Millisecond)
	result, err = e.Execute(context.Background(), command("shutdown-ignored", vm, "shutdown"), nil)
	if err != nil || result.Status != "needs_attention" || !strings.Contains(result.Error, "did not shut down") || !strings.Contains(result.Error, "Force stop") || !ShutdownStillWaiting(result.Error) {
		t.Fatalf("a guest that never stopped = %+v, %v", result, err)
	}

	// The guest stops on its own: observation settles the same task, with no second request.
	if err := os.WriteFile(state, []byte("shut off\n"), 0600); err != nil {
		t.Fatal(err)
	}
	result, err = e.Execute(context.Background(), command("shutdown-ignored", vm, "shutdown"), nil)
	if err != nil || result.Status != "succeeded" || result.Error != "" {
		t.Fatalf("a guest observed stopped = %+v, %v", result, err)
	}
	if calls, _ := os.ReadFile(log); strings.Count(string(calls), "shutdown") != 2 {
		t.Fatalf("each VM should be asked once (two requests): %q", calls)
	}

	// A caller that watches the guest itself gets the answer once libvirt accepts the request.
	if err := os.WriteFile(state, []byte("running\n"), 0600); err != nil {
		t.Fatal(err)
	}
	result, err = e.Execute(WithPowerRequestOnly(context.Background()), command("shutdown-watched", vm, "shutdown"), nil)
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("request-only shutdown = %+v, %v", result, err)
	}
}

// A shutdown libvirt did not accept never claims the request was sent: the task keeps the real
// error, and replaying it does not turn a still-running guest into "Waiting for the guest".
func TestManagedShutdownRefusedKeepsItsError(t *testing.T) {
	fakeCommand(t, "virsh", `case "$3" in domstate) echo running;; shutdown) echo "error: Timed out during operation" >&2; exit 1;; esac`)
	vm := "11111111-2222-4333-a444-555555555555"
	command := protocol.Command{OperationID: "shutdown-refused", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm, ClusterID: "cluster1", HostID: "host1", Action: "shutdown"}}
	e := managedTestEngine(filepath.Join(t.TempDir(), "managed"))
	for attempt := 1; attempt <= 2; attempt++ {
		result, err := e.Execute(context.Background(), command, nil)
		if err != nil || result.Status == "succeeded" || ShutdownStillWaiting(result.Error) {
			t.Fatalf("attempt %d of a refused shutdown = %+v, %v", attempt, result, err)
		}
	}
}

func TestVMStartReadinessRefusalRequiresExactPreEffectJournal(t *testing.T) {
	for _, test := range []struct {
		name, stage, status            string
		absent, changed, corrupt, want bool
	}{
		{name: "readiness-refusal", stage: "validating", status: "failed", want: true},
		{name: "native-boundary-crossed", stage: "powering", status: "failed"},
		{name: "uncertain-preflight", stage: "validating", status: "needs_attention"},
		{name: "pending-preflight", stage: "validating", status: "pending"},
		{name: "succeeded", stage: "validating", status: "succeeded"},
		{name: "missing", absent: true},
		{name: "different-vm", stage: "validating", status: "failed", changed: true},
		{name: "unreadable-evidence", corrupt: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			e := NewManaged(t.TempDir())
			power := protocol.VMPowerRequest{VMID: "12345678-1234-4234-8234-123456789012", ClusterID: "cluster", HostID: "host", Action: "start"}
			command := protocol.Command{OperationID: "start", Kind: "vm-power", Power: &power}
			if test.corrupt {
				if err := os.WriteFile(filepath.Join(e.stateDir, "start.json"), []byte("{"), 0600); err != nil {
					t.Fatal(err)
				}
			} else if !test.absent {
				if err := e.save(managedJournal{Command: command, Stage: test.stage, Result: protocol.Result{OperationID: command.OperationID, Status: test.status}}); err != nil {
					t.Fatal(err)
				}
			}
			if test.changed {
				changed := power
				changed.VMID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
				command.Power = &changed
			}
			got, err := e.VMStartReadinessRefused(command)
			if got != test.want || (err != nil) != test.corrupt {
				t.Fatalf("evidence = %t, %v; want %t, corrupt=%t", got, err, test.want, test.corrupt)
			}
			if test.want {
				restarted := NewManaged(e.stateDir)
				if got, err := restarted.VMStartReadinessRefused(command); err != nil || !got {
					t.Fatalf("restart lost exact refusal: %t, %v", got, err)
				}
			}
		})
	}
}

func TestVMStartReadinessRefusalRejectsInvalidRequests(t *testing.T) {
	e := NewManaged(t.TempDir())
	for _, command := range []protocol.Command{
		{},
		{OperationID: "../start", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: "12345678-1234-4234-8234-123456789012", ClusterID: "cluster", HostID: "host", Action: "start"}},
		{OperationID: "stop", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: "12345678-1234-4234-8234-123456789012", ClusterID: "cluster", HostID: "host", Action: "force-stop"}},
	} {
		if got, err := e.VMStartReadinessRefused(command); err == nil || got {
			t.Fatalf("invalid request accepted: %+v: %t, %v", command, got, err)
		}
	}
}

// A lease attached to the persistent definition after the VM started is not held by the running
// guest: only the live definition counts.
func TestHALeasesHeldReadsTheLiveDefinition(t *testing.T) {
	const vm = "11111111-2222-4333-a444-555555555555"
	const key = "nexvm-" + "0123456789abcdef0123456789abcdef01234567"
	lease := `<lease><lockspace>l</lockspace><key>` + key + `</key><target path="/p" offset="0"/></lease>`
	t.Setenv("VMHOST_LEASE", lease)
	fakeCommand(t, "virsh", `shift 2 # --connect qemu:///system
case "$1" in
dumpxml) if [ "$3" = "--inactive" ]; then live="$VMHOST_LEASE"; else live="$VMHOST_LIVE"; fi
	printf "<domain type='kvm' $VMHOST_ID><devices>%s</devices></domain>" "$live";;
*) exit 1;;
esac`)
	held := func(live string, keys ...string) bool {
		t.Helper()
		t.Setenv("VMHOST_LIVE", live)
		t.Setenv("VMHOST_ID", "id='7'")
		got, err := HALeasesHeld(context.Background(), vm, keys)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if held("", key) {
		t.Fatal("a lease only in the persistent definition was held")
	}
	if !held(lease, key) {
		t.Fatal("a lease in the live definition was not held")
	}
	if held(lease, key, "nexvm-other") {
		t.Fatal("a missing second lease was ignored")
	}
	// The domain stopped between the state check and the dump: libvirt answers with the persistent
	// definition, which has no id.
	t.Setenv("VMHOST_LIVE", lease)
	t.Setenv("VMHOST_ID", "")
	if got, err := HALeasesHeld(context.Background(), vm, []string{key}); err != nil || got {
		t.Fatalf("a stopped domain's persistent definition held a lease: %v, %v", got, err)
	}
	if !held("") {
		t.Fatal("a VM that needs no lease did not hold it")
	}
}
