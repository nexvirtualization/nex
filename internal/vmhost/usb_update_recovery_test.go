// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// usbUpdateReplay runs a recovery on virtual time: slow fixture I/O must not consume the native cleanup deadline.
func usbUpdateReplay(t *testing.T, e *ManagedEngine, command protocol.Command) (result protocol.Result, err error) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		result, err = e.Execute(context.Background(), command, nil)
	})
	return result, err
}

func TestUSBUpdateExecuteClassifiesUncertainNativeReply(t *testing.T) {
	e, cur, assignment, _ := usbUpdateFixture(t, false)
	j := usbUpdateIntent(t, e, cur, []protocol.VMUSBDevice{assignment})
	// Execute must create the intent itself, rather than treating fixture setup as a retry.
	if err := os.Remove(filepath.Join(e.stateDir, "usb-edit.json")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("USB_UPDATE_TIMEOUT", "1")
	result, err := e.Execute(context.Background(), j.Command, nil)
	if err != nil || result.Status != "needs_attention" {
		t.Fatalf("native uncertainty released the USB reservation: %+v, %v", result, err)
	}
	saved, err := e.readJournal("usb-edit.json")
	if err != nil || saved.Stage != usbUpdateStage {
		t.Fatalf("native work has no resumable USB intent: %+v, %v", saved, err)
	}
	t.Setenv("USB_UPDATE_TIMEOUT", "0")
	result, err = NewManaged(e.stateDir).Execute(context.Background(), j.Command, nil)
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("same-operation recovery: %+v, %v", result, err)
	}
}

func TestUSBUpdateRecoveryUsesNativeProofWithoutController(t *testing.T) {
	for _, mode := range []string{"exact retry", "local background", "remote background"} {
		t.Run(mode, func(t *testing.T) {
			e, cur, assignment, _ := usbUpdateFixture(t, false)
			j := usbUpdateIntent(t, e, cur, []protocol.VMUSBDevice{assignment})
			t.Setenv("USB_UPDATE_TIMEOUT", "1")
			if err := e.updateUSB(context.Background(), &j, cur, usbUpdateJournals(t, e)); err == nil {
				t.Fatal("lost native reply was reported successful")
			}
			j.Result.Status = "needs_attention"
			j.Result.ObservedAt = time.Now().Add(-2 * time.Minute)
			if err := e.save(j); err != nil {
				t.Fatal(err)
			}
			t.Setenv("USB_UPDATE_TIMEOUT", "0")
			restarted := NewManaged(e.stateDir)
			switch mode {
			case "exact retry":
				result, err := restarted.Execute(context.Background(), j.Command, nil)
				if err != nil || result.Status != "succeeded" {
					t.Fatalf("retry: %+v, %v", result, err)
				}
			case "local background":
				restarted.promote(context.Background(), usbUpdateJournals(t, restarted), nil)
			case "remote background":
				storage := protocol.StorageRegistration{ID: cur.Command.VM.Disks[0].StorageID, ClusterID: cur.Command.VM.ClusterID, HostID: cur.Command.VM.HostID, Name: "Example NFS", Kind: "nfs", Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/vms"}}}
				applied := storage
				applied.Path, applied.Generation = "/example/nfs", 1
				if err := restarted.save(managedJournal{Command: protocol.Command{OperationID: "usb-storage", Kind: "storage-register", Storage: &storage}, AppliedStorage: &applied, Result: protocol.Result{OperationID: "usb-storage", Status: "succeeded"}}); err != nil {
					t.Fatal(err)
				}
				before := usbUpdateCalls(t)
				if err := restarted.ReconcileRemoteVMUpdate(context.Background(), func(context.Context, protocol.VMCreateSpec) error { return errors.New("execution context unavailable") }); err != nil {
					t.Fatal(err)
				}
				if usbUpdateCalls(t) != before {
					t.Fatal("remote recovery mutated native state before authority validation")
				}
				j, _ = restarted.readJournal("usb-edit.json")
				j.Result.ObservedAt = time.Now().Add(-2 * time.Minute)
				if err := restarted.save(j); err != nil {
					t.Fatal(err)
				}
				if err := restarted.ReconcileRemoteVMUpdate(context.Background(), func(context.Context, protocol.VMCreateSpec) error { return nil }); err != nil {
					t.Fatal(err)
				}
			}
			saved, err := restarted.readJournal("usb-edit.json")
			if err != nil || saved.Stage != "defined" || saved.Result.Status != "succeeded" {
				t.Fatalf("recovery failed to settle USB transaction: %+v, %v", saved, err)
			}
			calls := usbUpdateCalls(t)
			if strings.Count(calls, "attach-device") != 2 || strings.Count(calls, "detach-device") != 1 {
				t.Fatalf("unknown incarnation was not detached before one replacement attach: %s", calls)
			}
			if result, err := restarted.Execute(context.Background(), j.Command, nil); err != nil || result.Status != "succeeded" || usbUpdateCalls(t) != calls {
				t.Fatalf("settled replay repeated native work: %+v, %v", result, err)
			}
		})
	}
}

func TestUSBUpdateRecoveryCleansUnresolvableSelector(t *testing.T) {
	for _, state := range []string{"running", "shut off"} {
		for _, fault := range []string{"missing", "replacement", "ambiguous", "blocked", "topology"} {
			t.Run(state+"/"+fault, func(t *testing.T) {
				e, cur, assignment, root := usbUpdateFixture(t, false)
				j := usbUpdateIntent(t, e, cur, []protocol.VMUSBDevice{assignment})
				t.Setenv("USB_UPDATE_TIMEOUT", "1")
				if err := e.updateUSB(context.Background(), &j, cur, usbUpdateJournals(t, e)); err == nil {
					t.Fatal("lost attachment reply was reported successful")
				}
				device := filepath.Dir(os.Getenv("USB_DEVNUM"))
				switch fault {
				case "missing":
					if err := os.Remove(filepath.Join(root, "sys/bus/usb/devices/1-2")); err != nil {
						t.Fatal(err)
					}
				case "replacement":
					usbFixtureWrite(t, device, "serial", "replacement-radio")
				case "ambiguous":
					usbUpdateSecondDevice(t, root)
					usbFixtureWrite(t, filepath.Join(filepath.Dir(device), "1-3"), "serial", assignment.Device.Serial)
				case "blocked":
					usbFixtureWrite(t, device, "authorized", "0")
				case "topology":
					if err := os.Symlink(filepath.Join(root, "missing-usb-device"), filepath.Join(root, "sys/bus/usb/devices/1-9")); err != nil {
						t.Fatal(err)
					}
				}
				t.Setenv("USB_UPDATE_TIMEOUT", "0")
				t.Setenv("USB_UPDATE_STATE", state)
				if state == "shut off" {
					if err := os.Remove(filepath.Join(os.Getenv("USB_UPDATE_DIR"), "live", "ua-nex-usb-"+assignment.ID)); err != nil {
						t.Fatal(err)
					}
				}
				before := usbUpdateCalls(t)
				restarted := NewManaged(e.stateDir)
				result, err := usbUpdateReplay(t, restarted, j.Command)
				if err != nil || result.Status != "needs_attention" {
					t.Fatalf("uncompleted desired attachment settled: %+v, %v", result, err)
				}
				for _, live := range []bool{false, true} {
					domain, err := dumpManagedDomain(context.Background(), cur.Command.VM.ID, live)
					if err != nil || len(domain.Devices.Hostdev) != 0 {
						t.Errorf("unproven USB attachment survived recovery (live=%v): %+v, %v", live, domain.Devices.Hostdev, err)
					}
				}
				saved, err := restarted.readJournal("usb-edit.json")
				if err != nil || saved.Stage != usbUpdateStage || !protocol.SameUSBDevices(saved.Command.VM.USBDevices, j.Command.VM.USBDevices) || strings.Contains(string(saved.Domain), "ua-nex-usb-"+assignment.ID) {
					t.Errorf("cleanup did not retain a safe unresolved intent: stage=%s, %v", saved.Stage, err)
				}
				if calls := strings.TrimPrefix(usbUpdateCalls(t), before); strings.Contains(calls, "attach-device") || state == "shut off" && strings.Contains(calls, "detach-device") {
					t.Fatalf("unresolvable selector triggered new live work: %s", calls)
				}
				if err := restarted.ReconcileUSB(context.Background()); err != nil {
					t.Fatal(err)
				}
				if _, err := managedCurrent(usbUpdateJournals(t, restarted), cur.Command.VM.ID); err != nil || !unresolvedVMChange(usbUpdateJournals(t, restarted), "another-operation", cur.Command.VM.ID) {
					t.Fatalf("cleanup released the unresolved VM reservation: %v", err)
				}
			})
		}
	}
}

func TestUSBUpdateRecoveryAttemptsBothCleanupSides(t *testing.T) {
	for _, scenario := range []struct{ state, failure string }{{"running", "detach"}, {"running", "detach-timeout"}, {"running", "persistent"}, {"shut off", "persistent"}} {
		t.Run(scenario.state+"/"+scenario.failure, func(t *testing.T) {
			e, cur, assignment, root := usbUpdateFixture(t, false)
			j := usbUpdateIntent(t, e, cur, []protocol.VMUSBDevice{assignment})
			t.Setenv("USB_UPDATE_TIMEOUT", "1")
			if err := e.updateUSB(context.Background(), &j, cur, usbUpdateJournals(t, e)); err == nil {
				t.Fatal("lost reply settled")
			}
			if err := os.Remove(filepath.Join(root, "sys/bus/usb/devices/1-2")); err != nil {
				t.Fatal(err)
			}
			t.Setenv("USB_UPDATE_TIMEOUT", "0")
			t.Setenv("USB_UPDATE_STATE", scenario.state)
			if scenario.state == "shut off" {
				if err := os.Remove(filepath.Join(os.Getenv("USB_UPDATE_DIR"), "live", "ua-nex-usb-"+assignment.ID)); err != nil {
					t.Fatal(err)
				}
			}
			if scenario.failure == "detach" {
				t.Setenv("USB_UPDATE_DETACH_FAIL", "1")
			} else if scenario.failure == "detach-timeout" {
				t.Setenv("USB_UPDATE_DETACH_TIMEOUT", "1")
			} else {
				t.Setenv("USB_UPDATE_DEFINE_NOOP", "1")
			}
			restarted := NewManaged(e.stateDir)
			var result protocol.Result
			var err error
			if scenario.failure == "detach-timeout" {
				// Virtual time stands still while virsh runs, so only real time can expire the detach.
				result, err = restarted.Execute(context.Background(), j.Command, nil)
			} else {
				result, err = usbUpdateReplay(t, restarted, j.Command)
			}
			if err != nil || result.Status != "needs_attention" || result.Error == "" {
				t.Errorf("cleanup uncertainty was not reported: %+v, %v", result, err)
			}
			for _, live := range []bool{false, true} {
				domain, err := dumpManagedDomain(context.Background(), cur.Command.VM.ID, live)
				remains := live && (scenario.failure == "detach" || scenario.failure == "detach-timeout") || !live && scenario.failure == "persistent"
				if err != nil || (len(domain.Devices.Hostdev) > 0) != remains {
					t.Errorf("independent cleanup was not attempted (live=%v): %+v, %v", live, domain.Devices.Hostdev, err)
				}
			}
			t.Setenv("USB_UPDATE_DETACH_FAIL", "0")
			t.Setenv("USB_UPDATE_DETACH_TIMEOUT", "0")
			t.Setenv("USB_UPDATE_DEFINE_NOOP", "0")
			result, err = usbUpdateReplay(t, restarted, j.Command)
			if err != nil || result.Status != "needs_attention" {
				t.Fatalf("cleanup retry completed a missing attachment: %+v, %v", result, err)
			}
			for _, live := range []bool{false, true} {
				domain, err := dumpManagedDomain(context.Background(), cur.Command.VM.ID, live)
				if err != nil || len(domain.Devices.Hostdev) != 0 {
					t.Errorf("cleanup retry left native USB (live=%v): %+v, %v", live, domain.Devices.Hostdev, err)
				}
			}
		})
	}
}

func TestUSBUpdateRecoveryPreservesRetainedAssignmentAndNativeXML(t *testing.T) {
	for _, state := range []string{"running", "shut off"} {
		t.Run(state, func(t *testing.T) {
			e, cur, retained, root := usbUpdateFixture(t, true)
			added := usbUpdateSecondDevice(t, root)
			observed, err := observeUSB(root)
			if err != nil {
				t.Fatal(err)
			}
			device, _, err := resolveUSB(retained, observed)
			if err != nil {
				t.Fatal(err)
			}
			e.usbConnected = map[string]usbObservation{cur.Command.VM.ID + "/" + retained.ID: device}
			j := usbUpdateIntent(t, e, cur, []protocol.VMUSBDevice{retained, added})
			t.Setenv("USB_UPDATE_TIMEOUT", "1")
			if err := e.updateUSB(context.Background(), &j, cur, usbUpdateJournals(t, e)); err == nil || !strings.Contains(err.Error(), "USB attachment outcome remains unconfirmed") {
				t.Fatalf("expected a lost new attachment reply: %v", err)
			}
			path := filepath.Join(os.Getenv("USB_UPDATE_DIR"), "persistent")
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			raw = []byte(strings.Replace(string(raw), "</devices>", `<channel type="unix"><target type="virtio" name="example.test.extra"/></channel></devices>`, 1))
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			before, err := usbUpdateXML(raw, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(root, "sys/bus/usb/devices/1-3")); err != nil {
				t.Fatal(err)
			}
			t.Setenv("USB_UPDATE_TIMEOUT", "0")
			t.Setenv("USB_UPDATE_STATE", state)
			calls := usbUpdateCalls(t)
			restarted := NewManaged(e.stateDir)
			result, err := usbUpdateReplay(t, restarted, j.Command)
			if err != nil || result.Status != "needs_attention" {
				t.Fatalf("missing new selector settled: %+v, %v", result, err)
			}
			persistent, err := dumpManagedDomain(context.Background(), cur.Command.VM.ID, false)
			if err != nil || len(persistent.Devices.Hostdev) != 1 || persistent.Devices.Hostdev[0].Alias.Name != "ua-nex-usb-"+retained.ID {
				t.Errorf("cleanup did not preserve the valid retained assignment: %+v, %v; recovery: %s", persistent.Devices.Hostdev, err, result.Error)
			}
			if state == "running" {
				live, err := dumpManagedDomain(context.Background(), cur.Command.VM.ID, true)
				if err != nil || len(live.Devices.Hostdev) != 1 || live.Devices.Hostdev[0].Alias.Name != "ua-nex-usb-"+retained.ID {
					t.Errorf("cleanup changed the valid retained live assignment: %+v, %v; recovery: %s", live.Devices.Hostdev, err, result.Error)
				}
			}
			raw, err = os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			after, err := usbUpdateXML(raw, nil)
			if err != nil || string(after) != string(before) {
				t.Fatalf("cleanup changed unrelated native XML: %v", err)
			}
			if delta := strings.TrimPrefix(usbUpdateCalls(t), calls); strings.Contains(delta, "detach-device ua-nex-usb-"+retained.ID) || strings.Contains(delta, "attach-device") || state == "shut off" && strings.Contains(delta, "detach-device") {
				t.Fatalf("cleanup performed unrelated live work: %s", delta)
			}
		})
	}
}
