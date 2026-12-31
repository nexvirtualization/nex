// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func usbNativeFixture(t *testing.T) (*ManagedEngine, string, string, protocol.VMCreateSpec) {
	t.Helper()
	root, device, assignment := usbFixture(t)
	engine := NewManaged(t.TempDir())
	vm := managedTestVM()
	vm.USBDevices = []protocol.VMUSBDevice{assignment}
	if err := engine.save(managedJournal{Command: protocol.Command{OperationID: "usb-create", Kind: "vm-create", VM: &vm}, Result: protocol.Result{OperationID: "usb-create", Status: "succeeded"}, Stage: "defined"}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	t.Setenv("USB_VM", vm.ID)
	t.Setenv("USB_ATTACHED", filepath.Join(dir, "attached.xml"))
	t.Setenv("USB_NATIVE_LOG", filepath.Join(dir, "calls"))
	t.Setenv("USB_DEVNUM", filepath.Join(device, "devnum"))
	t.Setenv("USB_PERSISTENT", filepath.Join(dir, "persistent.xml"))
	t.Setenv("USB_STATE_FILE", filepath.Join(dir, "state"))
	fakeCommand(t, "virsh", `case "$3" in
domstate) if [ -f "$USB_STATE_FILE" ]; then cat "$USB_STATE_FILE"; else printf '%s\n' "${USB_VM_STATE:-running}"; fi;;
list) [ "$USB_VM_STATE" = "shut off" ] || printf '%s\n' "$USB_VM";;
dumpxml) if [ "$5" = "--inactive" ] && [ -f "$USB_PERSISTENT" ]; then cat "$USB_PERSISTENT"; else printf '<domain><devices>'; [ ! -f "$USB_ATTACHED" ] || cat "$USB_ATTACHED"; printf '</devices></domain>'; fi;;
attach-device) echo attach >> "$USB_NATIVE_LOG"; cp "$5" "$USB_ATTACHED"; [ "$USB_SWAP" != 1 ] || printf 19 > "$USB_DEVNUM"; [ "$USB_TIMEOUT" != 1 ] || exit 1;;
detach-device) echo detach >> "$USB_NATIVE_LOG"; [ "$USB_DETACH_FAIL" != 1 ] || exit 1; rm -f "$USB_ATTACHED";;
dompmwakeup) echo wake >> "$USB_NATIVE_LOG";;
define) echo define >> "$USB_NATIVE_LOG"; cp "$4" "$USB_PERSISTENT";;
start) echo start >> "$USB_NATIVE_LOG"; sed -n 's/.*\(<hostdev.*<\/hostdev>\).*/\1/p' "$USB_PERSISTENT" > "$USB_ATTACHED"; echo running > "$USB_STATE_FILE"; [ "$USB_START_SWAP" != 1 ] || printf 19 > "$USB_DEVNUM";;
*) echo "$3" >> "$USB_NATIVE_LOG"; exit 1;;
esac`)
	return engine, root, device, vm
}

func usbNativeCalls(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(os.Getenv("USB_NATIVE_LOG"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(raw)
}

func TestUSBDisappearsBeforeCreateAutoStart(t *testing.T) {
	ctx := context.Background()
	root, _, assignment := usbFixture(t)
	engine := startEngine(t)
	calls := startLibvirt(t)
	t.Setenv("VMHOST_STATE", "shut off")
	vm := managedTestVM()
	vm.StartAfterCreate = true
	vm.USBDevices = []protocol.VMUSBDevice{assignment}
	command := protocol.Command{OperationID: "usb-create", Kind: "vm-create", VM: &vm}
	if err := checkUSBClaims(ctx, vm, nil, true); err != nil {
		t.Fatalf("initial USB admission: %v", err)
	}
	journal := managedJournal{Command: command, Result: protocol.Result{OperationID: command.OperationID, Status: "pending"}, Stage: "defined"}
	if err := engine.save(journal); err != nil {
		t.Fatal(err)
	}
	observed := 0
	engine.observe = func(_ context.Context, got managedJournal, state string) error {
		if got.Stage != "defined" || got.Command.VM.ID != vm.ID || state != "shut off" {
			t.Fatalf("unexpected definition observation: %+v, %s", got, state)
		}
		observed++
		return nil
	}
	if err := os.Remove(filepath.Join(root, "sys/bus/usb/devices/1-2")); err != nil {
		t.Fatal(err)
	}
	refusal := checkUSBClaims(ctx, vm, []managedJournal{journal}, true)
	if refusal == nil || !strings.Contains(refusal.Error(), "USB Radio") {
		t.Fatalf("missing-device refusal: %v", refusal)
	}
	result, err := engine.Execute(ctx, command, nil)
	if err != nil || result.Status != "succeeded" || result.Error != "" || observed != 1 {
		t.Fatalf("defined VM creation: %+v, %v; observations %d", result, err, observed)
	}
	saved, err := engine.readJournal(command.OperationID + ".json")
	if err != nil || saved.Stage != "started" || saved.StartOutcome != startOutcomeFailedBeforeRequest || saved.Start != refusal.Error() {
		t.Fatalf("automatic start refusal: %+v, %v", saved, err)
	}
	restarted := NewManaged(engine.stateDir)
	outcome, found, err := restarted.CreateStartOutcome(ctx, command.OperationID)
	if err != nil || !found || outcome.Status != "failed" || outcome.Error != "VM created but not started: "+refusal.Error() {
		t.Fatalf("separate automatic start outcome: %+v, found %t, %v", outcome, found, err)
	}
	if replay, err := restarted.Execute(ctx, command, nil); err != nil || replay.Status != "succeeded" || replay.Error != "" {
		t.Fatalf("creation replay: %+v, %v", replay, err)
	}
	if got := calls(); got != "domstate "+vm.ID+"\n" {
		t.Fatalf("preflight refusal must only observe state, never request native start: %q", got)
	}
}

func TestUSBReconcileRestartTimeoutAndUnplug(t *testing.T) {
	engine, root, _, vm := usbNativeFixture(t)
	ctx := context.Background()
	t.Setenv("USB_TIMEOUT", "1")
	if err := engine.ReconcileUSB(ctx); err != nil {
		t.Fatal(err)
	}
	if got := engine.USBHardware(root).Assignments[0].Status; got != "unknown" {
		t.Fatalf("timeout reported %s", got)
	}
	t.Setenv("USB_TIMEOUT", "0")
	if err := engine.ReconcileUSB(ctx); err != nil {
		t.Fatal(err)
	}
	if got := usbNativeCalls(t); got != "attach\ndetach\nattach\n" {
		t.Fatalf("uncertain attach retried without detach: %q", got)
	}
	if got := engine.USBHardware(root).Assignments[0].Status; got != "connected" {
		t.Fatalf("resolved attachment: %s", got)
	}
	if err := engine.ReconcileUSB(ctx); err != nil {
		t.Fatal(err)
	}
	if strings.Count(usbNativeCalls(t), "attach\n") != 2 {
		t.Fatal("connected device reattached")
	}
	restarted := NewManaged(engine.stateDir)
	if err := restarted.ReconcileUSB(ctx); err != nil {
		t.Fatal(err)
	}
	if got := usbNativeCalls(t); got != "attach\ndetach\nattach\ndetach\nattach\n" {
		t.Fatalf("restart trusted stale address: %q", got)
	}
	if err := os.Remove(filepath.Join(root, "sys/bus/usb/devices/1-2")); err != nil {
		t.Fatal(err)
	}
	if err := restarted.ReconcileUSB(ctx); err != nil {
		t.Fatal(err)
	}
	if got := restarted.USBHardware(root).Assignments[0]; got.Status != "missing" || got.VMID != vm.ID {
		t.Fatalf("unplug: %+v", got)
	}
	if calls := usbNativeCalls(t); strings.Contains(calls, "start") || strings.Contains(calls, "destroy") {
		t.Fatalf("USB reconciliation controlled guest lifecycle: %q", calls)
	}
}

func TestUSBReconcileDetachesObservedMismatch(t *testing.T) {
	engine, root, _, _ := usbNativeFixture(t)
	t.Setenv("USB_SWAP", "1")
	if err := engine.ReconcileUSB(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := engine.USBHardware(root).Assignments[0].Status; got != "blocked" {
		t.Fatalf("swapped identity reported %s", got)
	}
	if got := usbNativeCalls(t); got != "attach\ndetach\n" {
		t.Fatalf("mismatch not removed: %q", got)
	}
}

func TestUSBReconcileSkipsPendingLifecycle(t *testing.T) {
	engine, _, _, vm := usbNativeFixture(t)
	vm.Revision++
	if err := engine.save(managedJournal{Command: protocol.Command{OperationID: "usb-update", Kind: "vm-update", VM: &vm}, Result: protocol.Result{OperationID: "usb-update", Status: "pending"}}); err != nil {
		t.Fatal(err)
	}
	if err := engine.ReconcileUSB(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls := usbNativeCalls(t); calls != "" {
		t.Fatalf("pending VM modified: %q", calls)
	}
}

func TestUSBStartRefreshPreservesDiskAndNICProjection(t *testing.T) {
	_, _, device, vm := usbNativeFixture(t)
	t.Setenv("USB_VM_STATE", "shut off")
	original := `<domain><devices><disk type="file"><source file="/example/disk.qcow2"/><alias name="stable-disk"/></disk><interface type="bridge"><mac address="52:54:00:12:34:56"/><alias name="stable-nic"/><address type="pci" bus="0x02" slot="0x00" function="0x0"/></interface></devices></domain>`
	if err := os.WriteFile(os.Getenv("USB_PERSISTENT"), []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	usbFixtureWrite(t, device, "devnum", "12")
	before, err := refreshUSBProjection(context.Background(), vm)
	if err != nil || len(before) != 1 || before[0].Address != 12 {
		t.Fatalf("refresh: %v %+v", err, before)
	}
	raw, err := os.ReadFile(os.Getenv("USB_PERSISTENT"))
	if err != nil {
		t.Fatal(err)
	}
	withoutUSB, err := editElements(string(raw), "hostdev", func(string) (string, error) { return "", nil })
	if err != nil || withoutUSB != original {
		t.Fatal("start changed disk or NIC identities")
	}
	if !strings.Contains(string(raw), `device="12"`) || !strings.Contains(string(raw), `startupPolicy="mandatory"`) {
		t.Fatal("start did not project exact current USB address")
	}
}

func TestUSBStartRecoveryRequiresConfirmedCleanup(t *testing.T) {
	engine, root, dir, vm := usbNativeFixture(t)
	ctx := context.Background()
	before, err := observeUSB(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := usbLiveDevice(ctx, "attach-device", vm.ID, newUSBHostdev(vm.USBDevices[0].ID, before[0])); err != nil {
		t.Fatal(err)
	}
	usbFixtureWrite(t, dir, "devnum", "19")
	t.Setenv("USB_DETACH_FAIL", "1")
	if err := verifyStartedUSB(ctx, &vm, before); err == nil || !strings.Contains(err.Error(), "cleanup is not confirmed") {
		t.Fatalf("unsafe start: %v", err)
	}
	journal := managedJournal{Command: protocol.Command{OperationID: "usb-start-uncertain", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Action: "start"}}, Stage: "powering", Result: protocol.Result{Status: "needs_attention", OperationID: "usb-start-uncertain"}}
	result, err := engine.reconcile(ctx, journal)
	if err != nil || result.Status == "succeeded" || !strings.Contains(result.Error, "cleanup") {
		t.Fatalf("unconfirmed cleanup settled: %+v %v", result, err)
	}
	t.Setenv("USB_DETACH_FAIL", "0")
	result, err = engine.reconcile(ctx, journal)
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("confirmed cleanup not settled: %+v %v", result, err)
	}
}

func TestUSBReconcileOtherAssignmentMissing(t *testing.T) {
	engine, root, _, vm := usbNativeFixture(t)
	vm.USBDevices = append(vm.USBDevices, protocol.VMUSBDevice{ID: "missing", Name: "Missing radio", Device: &protocol.USBDeviceSelector{VendorID: "1234", ProductID: "abcd", Serial: "other-radio"}})
	if err := engine.save(managedJournal{Command: protocol.Command{OperationID: "usb-create", Kind: "vm-create", VM: &vm}, Result: protocol.Result{OperationID: "usb-create", Status: "succeeded"}, Stage: "defined"}); err != nil {
		t.Fatal(err)
	}
	for _, current := range []*ManagedEngine{engine, NewManaged(engine.stateDir)} {
		if err := current.ReconcileUSB(context.Background()); err != nil {
			t.Fatal(err)
		}
		statuses := map[string]string{}
		for _, observed := range current.USBHardware(root).Assignments {
			statuses[observed.ID] = observed.Status
		}
		if statuses["radio"] != "connected" || statuses["missing"] != "missing" {
			t.Fatalf("independent reconnect: %+v", statuses)
		}
	}
}

func TestUSBMissingDoesNotBlockWakeOrRunningStart(t *testing.T) {
	engine, root, _, vm := usbNativeFixture(t)
	if err := os.Remove(filepath.Join(root, "sys/bus/usb/devices/1-2")); err != nil {
		t.Fatal(err)
	}
	js, err := engine.journals()
	if err != nil {
		t.Fatal(err)
	}
	if err := checkUSBClaims(context.Background(), vm, js, false); err != nil {
		t.Fatalf("retained reservation: %v", err)
	}
	for _, state := range []string{"running", domainAsleep} {
		t.Setenv("USB_VM_STATE", state)
		if err := powerVM(context.Background(), protocol.VMPowerRequest{VMID: vm.ID, Action: "start"}, &vm); err != nil {
			t.Fatalf("%s: %v", state, err)
		}
	}
	if !strings.Contains(usbNativeCalls(t), "wake") {
		t.Fatal("sleeping guest was not woken")
	}
	if _, err := refreshUSBProjection(context.Background(), vm); err == nil {
		t.Fatal("missing USB accepted for cold start")
	}
}

func TestUSBRecoveryUsesUnresolvedStartDefinition(t *testing.T) {
	engine, root, _, vm := usbNativeFixture(t)
	older := vm
	older.USBDevices = nil
	if err := engine.save(managedJournal{Command: protocol.Command{OperationID: "usb-create", Kind: "vm-create", VM: &older}, Result: protocol.Result{OperationID: "usb-create", Status: "succeeded"}, Stage: "defined"}); err != nil {
		t.Fatal(err)
	}
	vm.Revision++
	if err := engine.save(managedJournal{Command: protocol.Command{OperationID: "usb-newer", Kind: "vm-update", VM: &vm}, Result: protocol.Result{OperationID: "usb-newer", Status: "needs_attention"}, Stage: "defining"}); err != nil {
		t.Fatal(err)
	}
	devices, err := observeUSB(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := usbLiveDevice(context.Background(), "attach-device", vm.ID, newUSBHostdev(vm.USBDevices[0].ID, devices[0])); err != nil {
		t.Fatal(err)
	}
	t.Setenv("USB_DETACH_FAIL", "1")
	if err := engine.observeRecoveredPower(context.Background(), protocol.VMPowerRequest{VMID: vm.ID, Action: "start"}); err == nil || !strings.Contains(err.Error(), "cleanup") {
		t.Fatalf("newer USB definition ignored: %v", err)
	}
	empty := NewManaged(t.TempDir())
	if err := empty.observeRecoveredPower(context.Background(), protocol.VMPowerRequest{VMID: vm.ID, Action: "start"}); err == nil || !strings.Contains(err.Error(), "VM definition cannot be established") {
		t.Fatalf("unknown definition recovery: %v", err)
	}
}

func TestUSBVerifiedCreateStartDoesNotReconnect(t *testing.T) {
	for _, uncertain := range []bool{false, true} {
		t.Run(fmt.Sprint(uncertain), func(t *testing.T) {
			engine, _, _, vm := usbNativeFixture(t)
			lowMemoryHost(t, 16384)
			t.Setenv("USB_VM_STATE", "shut off")
			if uncertain {
				t.Setenv("USB_START_SWAP", "1")
				t.Setenv("USB_DETACH_FAIL", "1")
			}
			if err := os.WriteFile(os.Getenv("USB_PERSISTENT"), []byte("<domain><devices></devices></domain>"), 0600); err != nil {
				t.Fatal(err)
			}
			vm.StartAfterCreate = true
			journal := managedJournal{Command: protocol.Command{OperationID: "usb-create", Kind: "vm-create", VM: &vm}, Result: protocol.Result{OperationID: "usb-create", Status: "succeeded"}, Stage: "defined"}
			if err := engine.startCreated(context.Background(), &journal); err != nil {
				t.Fatal(err)
			}
			if uncertain {
				if journal.StartOutcome != startOutcomeUncertainRequest {
					t.Fatalf("start incorrectly confirmed: %+v", journal)
				}
				if len(engine.usbConnected) != 0 {
					t.Fatal("uncertain incarnation cached")
				}
				if err := settleStart(context.Background(), &journal); err == nil {
					t.Fatal("unconfirmed create cleanup settled")
				}
				return
			}
			if journal.Start != "started" || len(engine.usbConnected) != 1 {
				t.Fatalf("verified start not retained: %+v", journal)
			}
			if err := engine.save(journal); err != nil {
				t.Fatal(err)
			}
			if err := engine.ReconcileUSB(context.Background()); err != nil {
				t.Fatal(err)
			}
			if calls := usbNativeCalls(t); strings.Contains(calls, "detach") || strings.Contains(calls, "attach") {
				t.Fatalf("verified start disrupted: %s", calls)
			}
		})
	}
}
