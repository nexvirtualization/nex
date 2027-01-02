// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// reportState is a host report with an observed VM state and the host's applied definitions.
func (l *managedLab) reportState(state string, managed *protocol.ManagedState, results ...protocol.Result) protocol.ReportResponse {
	l.t.Helper()
	l.seq++
	nics := []protocol.NIC{{Name: "nex0", Kind: "physical", Master: "br0"}, {Name: "br0", Kind: "bridge"}}
	now := time.Now().UTC()
	defaults := hostDefaults(l.host.HostID)
	if managed != nil {
		defaults.VMs = managed.VMs
		defaults.DeletedVMs = managed.DeletedVMs
		defaults.MissingVMs, defaults.RetainedOriginals = managed.MissingVMs, managed.RetainedOriginals
		defaults.Membership, defaults.ClusterVMSnapshots, defaults.ClusterVMSnapshotsReported = managed.Membership, managed.ClusterVMSnapshots, managed.ClusterVMSnapshotsReported
		defaults.ClusterVMOwners, defaults.ClusterVMOwnersReported = managed.ClusterVMOwners, managed.ClusterVMOwnersReported
	}
	inv := &protocol.Inventory{ObservedAt: now, Hostname: "core", CPUCount: 8, CPUModels: []string{"Skylake-Server"}, MemoryBytes: 16 << 30, NICs: nics, Managed: defaults, Checks: []protocol.Check{{Name: "libvirt", Status: "healthy", ObservedAt: now}}}
	for _, v := range defaults.VMs {
		inv.VMs = append(inv.VMs, protocol.VM{ID: v.ID, Name: v.Name, State: state})
	}
	return l.a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Capabilities: l.caps, Inventory: inv, Results: results})
}

func (l *managedLab) update(request, id string, v protocol.VMCreateSpec, want int) map[string]any {
	l.t.Helper()
	var out map[string]any
	w := l.a.call("PUT", "/api/v1/vms/"+id, updateVMRequest{RequestID: request, VMCreateSpec: v}, nil, want)
	if want == 202 || want == 200 {
		read(l.t, w, &out)
	} else {
		out = map[string]any{"error": w.Body.String()}
	}
	return out
}

func TestUpdateVMExpectedRevisionConflict(t *testing.T) {
	l := newManagedLab(t)
	spec := l.spec("guest")
	var created createdVM
	read(t, l.create("rev-create", spec, 202), &created)
	id := created.VMID
	cmd := l.report().Commands[0]
	applied := *cmd.VM // Revision 0
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: cmd.OperationID, Status: "succeeded"})

	// Negative expected_revision is refused with 400.
	neg := -1
	l.a.call("PUT", "/api/v1/vms/"+id, updateVMRequest{RequestID: "rev-neg", ExpectedRevision: &neg, VMCreateSpec: applied}, nil, 400)

	// Matching expected_revision == 0 succeeds and advances the definition to Revision 1.
	rev0 := 0
	first := applied
	first.Description = "hardware-edit"
	l.a.call("PUT", "/api/v1/vms/"+id, updateVMRequest{RequestID: "rev-0-ok", ExpectedRevision: &rev0, VMCreateSpec: first}, nil, 202)
	cmds := l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}).Commands
	if len(cmds) != 1 || cmds[0].VM == nil || cmds[0].VM.Revision != 1 {
		t.Fatalf("expected revision 1 dispatch, got: %+v", cmds)
	}
	applied = *cmds[0].VM
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: cmds[0].OperationID, Status: "succeeded"})

	// A stale concurrent rename that read Revision 0 is rejected with 409 instead of overwriting Revision 1.
	staleRename := spec
	staleRename.Name = "stale-rename"
	w := l.a.call("PUT", "/api/v1/vms/"+id, updateVMRequest{RequestID: "rev-0-stale", ExpectedRevision: &rev0, VMCreateSpec: staleRename}, nil, 409)
	if !strings.Contains(w.Body.String(), "definition changed") {
		t.Fatalf("expected revision conflict error, got: %s", w.Body.String())
	}

	// Reloading and submitting with expected_revision == 1 succeeds.
	rev1 := 1
	freshRename := applied
	freshRename.Name = "fresh-rename"
	l.a.call("PUT", "/api/v1/vms/"+id, updateVMRequest{RequestID: "rev-1-ok", ExpectedRevision: &rev1, VMCreateSpec: freshRename}, nil, 202)
}

func TestUpdateVMForwardsNICIdentitiesAndAutomaticMAC(t *testing.T) {
	l := newManagedLab(t)
	spec := l.spec("guest")
	var created createdVM
	read(t, l.create("identity-create", spec, 202), &created)
	command := l.report().Commands[0]
	applied := *command.VM
	applied.NICs = []protocol.VMNIC{{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", NetworkID: l.network, Model: "virtio", MAC: "52:54:00:aa:bb:cc"}}
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: command.OperationID, Status: "succeeded"})
	next := applied
	next.NICs = []protocol.VMNIC{{ID: applied.NICs[0].ID, NetworkID: l.network, Model: "virtio", MAC: "52:54:00:aa:bb:dd"}, {NetworkID: l.network, Model: "virtio"}}
	l.update("identity-edit", created.VMID, next, 202)
	commands := l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}).Commands
	if len(commands) != 1 || !commands[0].NormalizeNICs || commands[0].VM == nil || len(commands[0].VM.NICs) != 2 || commands[0].VM.NICs[0].ID != applied.NICs[0].ID || commands[0].VM.NICs[0].MAC != "52:54:00:aa:bb:dd" || commands[0].VM.NICs[1].MAC != "" {
		t.Fatalf("controller changed NIC identities or allocated a MAC: %+v", commands)
	}
	result := *commands[0].VM
	result.NICs = append([]protocol.VMNIC(nil), result.NICs...)
	result.NICs[1].ID, result.NICs[1].MAC = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "52:54:00:aa:bb:ee"
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{result}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})
	var vms []managedAppliance
	read(t, l.a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
	if len(vms) != 1 || vms[0].Spec == nil || len(vms[0].Spec.NICs) != 2 || vms[0].Spec.NICs[1].ID != result.NICs[1].ID || vms[0].Spec.NICs[1].MAC != result.NICs[1].MAC {
		t.Fatalf("controller did not adopt the normalized definition: %+v", vms)
	}
}

func TestUpdateVMValidatesDispatchesAndRefreshes(t *testing.T) {
	l := newManagedLab(t)
	spec := l.spec(" QA Web.example – 東京 ")
	var created createdVM
	read(t, l.create("create-1", spec, 202), &created)
	id := created.VMID
	commands := l.report().Commands
	if len(commands) != 1 || commands[0].Kind != "vm-create" {
		t.Fatalf("dispatch %+v", commands)
	}
	applied := *commands[0].VM
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})

	next := spec
	next.Description = "edited"
	next.Name = "--QA Web.example & 東京 (renamed)"
	next.NICs = []protocol.VMNIC{{NetworkID: l.network, Model: "virtio", MAC: protocol.DerivedMAC(id, 0)}, {NetworkID: l.network, Model: "e1000e"}}
	l.update("edit-0", "0f3f7a86-1d0e-4e3c-a1a4-7c5d3f1e2b91", next, 404)
	moved := next
	moved.ClusterID = "other"
	if r := l.update("edit-0", id, moved, 400); !strings.Contains(r["error"].(string), "does not move") {
		t.Fatal(r)
	}
	started := next
	started.StartAfterCreate = true
	l.update("edit-0", id, started, 400)
	resized := next
	resized.Disks = []protocol.VMDisk{{StorageID: l.storage, Name: "system", SizeGiB: 1, Bus: "virtio", Thin: true, BootOrder: 1}}
	if r := l.update("edit-0", id, resized, 400); !strings.Contains(r["error"].(string), "only be grown") {
		t.Fatal(r)
	}
	first := l.update("edit-1", id, next, 202)
	op := first["operation"].(map[string]any)
	if first["vm_id"] != id || op["kind"] != "vm-update" || op["status"] != "queued" {
		t.Fatalf("update response %v", first)
	}
	if replay := l.update("edit-1", id, next, 200); replay["operation"].(map[string]any)["id"] != op["id"] {
		t.Fatal("replay created a second operation")
	}
	if r := l.update("edit-2", id, next, 409); !strings.Contains(r["error"].(string), "still pending") {
		t.Fatal(r)
	}
	commands = l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}).Commands
	if len(commands) != 1 || commands[0].Kind != "vm-update" || commands[0].VM == nil {
		t.Fatalf("dispatch %+v", commands)
	}
	sent := *commands[0].VM
	if sent.ID != id || sent.Name != next.Name || sent.Revision != 1 || sent.Description != "edited" || len(sent.NICs) != 2 || sent.NICs[0].MAC != protocol.DerivedMAC(id, 0) || sent.NICs[1].MAC != "" || sent.StartAfterCreate || !commands[0].NormalizeNICs {
		t.Fatalf("dispatched definition %+v", sent)
	}
	// The host applies it and reports the new definition as current; the mirror follows.
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{sent}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})
	var vms []managedAppliance
	read(t, l.a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
	if len(vms) != 1 || vms[0].Spec == nil || vms[0].Name != next.Name || vms[0].Spec.Name != next.Name || vms[0].Spec.Revision != 1 || vms[0].Spec.Description != "edited" || len(vms[0].Spec.NICs) != 2 || vms[0].Spec.NICs[1].MAC != protocol.DerivedMAC(id, 1) {
		t.Fatalf("mirror after report %+v", vms)
	}
	// The next edit builds on revision 1.
	again := sent
	again.Description = "third"
	again.NICs = []protocol.VMNIC{{NetworkID: l.network, Model: "e1000e", MAC: protocol.DerivedMAC(id, 1)}}
	if r := l.update("edit-3", id, again, 202); r["vm_id"] != id {
		t.Fatal(r)
	}
	commands = l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{sent}}).Commands
	if len(commands) != 1 || commands[0].VM.Revision != 2 || len(commands[0].VM.NICs) != 1 {
		t.Fatalf("second edit %+v", commands)
	}
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{sent}}, protocol.Result{OperationID: commands[0].OperationID, Status: "failed", Error: "libvirt refused"})
	read(t, l.a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
	if vms[0].Spec.Revision != 1 || vms[0].Spec.Description != "edited" {
		t.Fatalf("a failed edit must not move the mirror: %+v", vms[0].Spec)
	}
	// Operations list carries the edits; the VM list does not grow.
	kinds := map[string]int{}
	for _, op := range l.operations() {
		kinds[op.Kind]++
	}
	if kinds["vm-update"] != 2 || len(vms) != 1 {
		t.Fatalf("operations %v vms %d", kinds, len(vms))
	}
}

func TestUpdateVMRunningStateAndGates(t *testing.T) {
	l := newManagedLab(t)
	spec := l.spec("guest")
	var created createdVM
	read(t, l.create("create-1", spec, 202), &created)
	id := created.VMID
	commands := l.report().Commands
	applied := *commands[0].VM
	state := &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}
	l.reportState("running", state, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})

	more := spec
	more.CPU.Count = 4
	if r := l.update("edit-cpu", id, more, 409); !strings.Contains(r["error"].(string), "stop the VM first to change the CPU configuration") {
		t.Fatal(r)
	}
	hot := spec
	hot.NICs = append(hot.NICs, protocol.VMNIC{NetworkID: l.network, Model: "virtio"})
	l.update("edit-nic", id, hot, 202)
	commands = l.reportState("running", state).Commands
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{*commands[0].VM}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})

	// The appliance is never edited here.
	l.a.c.db.Exec("INSERT INTO appliances VALUES(?,?,?,?,?)", "0f3f7a86-1d0e-4e3c-a1a4-7c5d3f1e2b91", l.cluster, l.host.HostID, "controller", "adopt-2")
	if r := l.update("edit-appliance", "0f3f7a86-1d0e-4e3c-a1a4-7c5d3f1e2b91", spec, 409); !strings.Contains(r["error"].(string), "appliance") {
		t.Fatal(r)
	}
}

// TestUpdateVMEditorRoundTripOnNeverEditedVM sends the edit the bundled editor builds from the VM
// listing on a VM created with automatic MACs and never edited: removing the first interface, and
// changing an existing interface's model, must be accepted and keep each interface's address.
func TestUpdateVMEditorRoundTripOnNeverEditedVM(t *testing.T) {
	l := newManagedLab(t)
	spec := l.spec("fresh-nics")
	spec.NICs = []protocol.VMNIC{{NetworkID: l.network, Model: "virtio"}, {NetworkID: l.network, Model: "e1000e"}}
	var created createdVM
	read(t, l.create("create-1", spec, 202), &created)
	id := created.VMID
	commands := l.report().Commands
	applied := *commands[0].VM
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})
	listed := func() protocol.VMCreateSpec {
		var vms []managedAppliance
		read(t, l.a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
		for _, v := range vms {
			if v.ID == id && v.Spec != nil {
				return *v.Spec
			}
		}
		t.Fatalf("VM %s not listed: %+v", id, vms)
		return protocol.VMCreateSpec{}
	}
	first, second := protocol.DerivedMAC(id, 0), protocol.DerivedMAC(id, 1)
	editor := listed()
	if len(editor.NICs) != 2 || editor.NICs[0].MAC != first || editor.NICs[1].MAC != second {
		t.Fatalf("listing must report effective MACs: %+v", editor.NICs)
	}
	// The editor copies the listed definition and sends it back without the first interface.
	drop := editor
	drop.NICs = editor.NICs[1:]
	l.update("editor-drop-first", id, drop, 202)
	commands = l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}).Commands
	if len(commands) != 1 || len(commands[0].VM.NICs) != 1 || commands[0].VM.NICs[0].MAC != second {
		t.Fatalf("dispatch %+v", commands)
	}
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{*commands[0].VM}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})

	// A second never-edited VM: change the first interface's adapter model only.
	spec = l.spec("fresh-model")
	spec.NICs = []protocol.VMNIC{{NetworkID: l.network, Model: "virtio"}, {NetworkID: l.network, Model: "e1000e"}}
	read(t, l.create("create-2", spec, 202), &created)
	id, dropped := created.VMID, *commands[0].VM
	commands = l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{dropped}}).Commands
	fresh := *commands[0].VM
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{dropped, fresh}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})
	editor = listed()
	model := editor
	model.NICs = append([]protocol.VMNIC{}, editor.NICs...)
	model.NICs[0].Model = "e1000e"
	l.update("editor-model", id, model, 202)
	commands = l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{dropped, fresh}}).Commands
	if len(commands) != 1 || len(commands[0].VM.NICs) != 2 || commands[0].VM.NICs[0].MAC != protocol.DerivedMAC(id, 0) || commands[0].VM.NICs[0].Model != "e1000e" || commands[0].VM.NICs[1].MAC != protocol.DerivedMAC(id, 1) {
		t.Fatalf("dispatch %+v", commands)
	}
	if stops, err := protocol.NeedsStop(fresh, *commands[0].VM); err != nil || len(stops) != 1 {
		t.Fatalf("only the changed interface needs a stop: %v %v", stops, err)
	}
}

func TestNICChecksumControllerAdoption(t *testing.T) {
	l := newManagedLab(t)
	spec := l.spec("guest")
	spec.NICs[0].DisableRXChecksumOffload = true
	var created createdVM
	read(t, l.create("checksum-create", spec, 202), &created)
	commands := l.report().Commands
	if len(commands) != 1 || !commands[0].VM.NICs[0].DisableRXChecksumOffload {
		t.Fatalf("dispatch lost policy: %+v", commands)
	}
	applied := *commands[0].VM
	applied.NICs = slices.Clone(applied.NICs)
	applied.NICs[0].ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	applied.NICs[0].MAC = protocol.NICMAC(applied.ID, 0, applied.NICs[0])
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})
	var vms []managedAppliance
	read(t, l.a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
	if len(vms) != 1 || vms[0].Spec == nil || !vms[0].Spec.NICs[0].DisableRXChecksumOffload {
		t.Fatalf("adoption lost policy: %+v", vms)
	}
	next := applied
	next.NICs = slices.Clone(applied.NICs)
	next.NICs[0].DisableRXChecksumOffload = false
	l.reportState("running", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}})
	l.update("checksum-running", created.VMID, next, 409)
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}})
	l.update("checksum-stopped", created.VMID, next, 202)
	commands = l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}).Commands
	if len(commands) != 1 || commands[0].VM.NICs[0].DisableRXChecksumOffload || commands[0].NormalizeNICs {
		t.Fatalf("clear policy not forwarded: %+v", commands)
	}
}

var labDevices = []protocol.VMDevice{
	{Address: "0000:01:00.0", VendorID: "10de", DeviceID: "1b80", Name: "Example GPU"},
	{Address: "0000:01:00.1", VendorID: "10de", DeviceID: "10f0", Name: "Example GPU audio"},
}

func TestUpdateVMDevicesValidateGateAndRoundTrip(t *testing.T) {
	l := newManagedLab(t)
	id, applied := createdTaggedLabVM(t, l)
	next := applied
	next.Devices = []protocol.VMDevice{{Address: "01:00.0", VendorID: "10de", DeviceID: "1b80"}}
	if r := l.update("devices-bad", id, next, 400); !strings.Contains(r["error"].(string), "PCI address") {
		t.Fatal(r)
	}
	next.Devices = labDevices
	l.update("devices-1", id, next, 202)
	commands := l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}).Commands
	sent := *commands[0].VM
	if len(sent.Devices) != 2 || sent.Devices[0] != labDevices[0] {
		t.Fatalf("dispatched devices %v", sent.Devices)
	}
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{sent}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})
	var vms []managedAppliance
	read(t, l.a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
	if len(vms) != 1 || len(vms[0].Spec.Devices) != 2 {
		t.Fatalf("listed %+v", vms)
	}
	// Removing them is an ordinary edit without them.
	cleared := sent
	cleared.Devices = nil
	l.update("devices-2", id, cleared, 202)
}

// A fresh Controller learns devices only from the host's report of its definition.
func TestFreshControllerAdoptsReportedVMDevices(t *testing.T) {
	l := newManagedLab(t)
	reported := l.spec("adopted")
	reported.ID, reported.Devices = "3d1c3b1e-6a55-4d4c-9f3e-2b7f1d0c9a12", labDevices
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{reported}})
	var vms []managedAppliance
	read(t, l.a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
	if len(vms) != 1 || len(vms[0].Spec.Devices) != 2 || vms[0].Spec.Devices[1] != labDevices[1] {
		t.Fatalf("adopted %+v", vms)
	}
}

func controllerUSBFixture() []protocol.VMUSBDevice {
	return []protocol.VMUSBDevice{{ID: "radio", Name: "Radio", Device: &protocol.USBDeviceSelector{VendorID: "1234", ProductID: "abcd", Serial: "radio-serial"}}}
}

func TestUSBLiveUpdatePreservesOtherSettings(t *testing.T) {
	lab := newManagedLab(t)
	id, applied := createdTaggedLabVM(t, lab)
	lab.reportState("running", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}})
	next := applied
	next.USBDevices = controllerUSBFixture()
	lab.update("usb-live-add", id, next, 202)
	commands := lab.reportState("running", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}).Commands
	if len(commands) != 1 || commands[0].NormalizeNICs || !protocol.USBOnlyUpdate(applied, *commands[0].VM) {
		t.Fatalf("live USB update changed another guest setting: %+v", commands)
	}
}

func TestUSBUpdateAndAdoption(t *testing.T) {
	lab := newManagedLab(t)
	id, applied := createdTaggedLabVM(t, lab)
	next := applied
	next.USBDevices = controllerUSBFixture()
	lab.update("usb-update", id, next, 202)
	commands := lab.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}).Commands
	if len(commands) != 1 || !reflect.DeepEqual(commands[0].VM.USBDevices, next.USBDevices) {
		t.Fatal("Controller changed host selectors")
	}
	fresh := newManagedLab(t)
	reported := fresh.spec("adopted-usb")
	reported.ID, reported.USBDevices = "3d1c3b1e-6a55-4d4c-9f3e-2b7f1d0c9a12", controllerUSBFixture()
	fresh.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{reported}})
	var vms []managedAppliance
	read(t, fresh.a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
	if len(vms) != 1 || !reflect.DeepEqual(vms[0].Spec.USBDevices, reported.USBDevices) {
		t.Fatal("fresh Controller failed USB adoption")
	}
}

func TestUSBHardwareIsBounded(t *testing.T) {
	hardware := protocol.HostHardware{ObservedAt: time.Now().UTC(), USB: protocol.HardwareUSB{Devices: make([]protocol.USBDevice, protocol.HardwareMaxUSBDevices)}}
	if !validHardware(hardware) {
		t.Fatal("valid bounded USB inventory rejected")
	}
	hardware.USB.Devices = append(hardware.USB.Devices, protocol.USBDevice{})
	if validHardware(hardware) {
		t.Fatal("unbounded USB inventory accepted")
	}
}

// createdTaggedLabVM creates a VM on a lab host and reports it applied.
func createdTaggedLabVM(t *testing.T, l *managedLab) (string, protocol.VMCreateSpec) {
	t.Helper()
	var created createdVM
	read(t, l.create("create-tags", l.spec("tagged"), 202), &created)
	commands := l.report().Commands
	applied := *commands[0].VM
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})
	return created.VMID, applied
}

func TestUpdateVMTagsValidateDedupeReplayAndRoundTrip(t *testing.T) {
	l := newManagedLab(t)
	id, applied := createdTaggedLabVM(t, l)
	next := applied
	for tags, want := range map[string]string{
		"Prod":                              `tag \"Prod\"`,
		"web_1":                             `tag \"web_1\"`,
		strings.Repeat("a", 33):             "1 to 32",
		"":                                  `tag \"\"`,
		"a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q": "at most 16 tags",
	} {
		next.Tags = strings.Split(tags, ",")
		if r := l.update("tags-bad", id, next, 400); !strings.Contains(r["error"].(string), want) {
			t.Fatalf("tags %q: %v", tags, r)
		}
	}
	// Seventeen entries that are sixteen distinct tags pass once de-duplicated.
	next.Tags = strings.Split("web,prod,web,a,b,c,d,e,f,g,h,i,j,k,l,m,n", ",")
	first := l.update("tags-1", id, next, 202)
	if replay := l.update("tags-1", id, next, 200); replay["operation"].(map[string]any)["id"] != first["operation"].(map[string]any)["id"] {
		t.Fatal("replay created a second operation")
	}
	commands := l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}).Commands
	sent := *commands[0].VM
	if want := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "prod", "web"}; !slices.Equal(sent.Tags, want) {
		t.Fatalf("dispatched tags %v", sent.Tags)
	}
	// The host reports the definition it applied; the VM list is that report.
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{sent}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})
	var vms []managedAppliance
	read(t, l.a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
	if len(vms) != 1 || !slices.Equal(vms[0].Spec.Tags, sent.Tags) {
		t.Fatalf("listed %+v", vms)
	}
	// Tags are part of the complete definition: an edit without them clears them.
	cleared := sent
	cleared.Tags = nil
	l.update("tags-2", id, cleared, 202)
	if commands = l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{sent}}).Commands; len(commands[0].VM.Tags) != 0 {
		t.Fatalf("cleared tags dispatched %v", commands[0].VM.Tags)
	}
}

// A fresh Controller learns tags only from the host's report of its definition.
func TestFreshControllerAdoptsReportedVMTags(t *testing.T) {
	l := newManagedLab(t)
	reported := l.spec("adopted")
	reported.ID, reported.Tags = "3d1c3b1e-6a55-4d4c-9f3e-2b7f1d0c9a11", []string{"db", "prod"}
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{reported}})
	var vms []managedAppliance
	read(t, l.a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
	if len(vms) != 1 || vms[0].ID != reported.ID || !slices.Equal(vms[0].Spec.Tags, reported.Tags) {
		t.Fatalf("adopted %+v", vms)
	}
}

func TestUpdateVMNestedVirtualization(t *testing.T) {
	l := newManagedLab(t)
	spec := l.spec("nested-guest")
	spec.CPU.Model = "host-passthrough"
	spec.CPU.Nested = new(true)
	var created createdVM
	read(t, l.create("nested-create", spec, 202), &created)
	id := created.VMID
	commands := l.report().Commands
	if len(commands) != 1 || commands[0].VM == nil || commands[0].VM.CPU.Nested == nil || !*commands[0].VM.CPU.Nested {
		t.Fatalf("create dispatch lost nested setting: %+v", commands)
	}
	applied := *commands[0].VM
	l.reportState("running", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})

	// Omitting cpu.nested inherits saved Nested: true, so an unrelated edit on host-passthrough
	// succeeds without requiring a stop even while the VM is running.
	omitted := applied
	omitted.CPU.Nested = nil
	omitted.Description = "kept nesting"
	l.update("nested-omit-desc", id, omitted, 202)
	commands = l.reportState("running", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}).Commands
	if len(commands) != 1 || commands[0].Kind != "vm-update" || commands[0].VM == nil || commands[0].VM.CPU.Nested != nil {
		t.Fatalf("omitted-nested dispatch = %+v", commands)
	}
	applied.Revision = commands[0].VM.Revision
	applied.Description = omitted.Description
	l.reportState("running", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})

	// Omitting cpu.nested while switching CPU model away from host-passthrough inherits Nested: true
	// and is rejected with 400.
	modelSwitch := applied
	modelSwitch.CPU.Model = "host-model"
	modelSwitch.CPU.Nested = nil
	if r := l.update("nested-omit-model", id, modelSwitch, 400); !strings.Contains(r["error"].(string), "Nested virtualization needs the Host passthrough CPU model.") {
		t.Fatalf("expected nested model error, got %v", r)
	}

	// Changing cpu.nested on a running VM is rejected with 409.
	disable := applied
	disable.CPU.Nested = new(false)
	if r := l.update("nested-running-off", id, disable, 409); !strings.Contains(r["error"].(string), "stop the VM first to change the CPU configuration") {
		t.Fatalf("expected running stop refusal, got %v", r)
	}

	// Changing cpu.nested on a stopped VM succeeds and dispatches vm-update.
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}})
	l.update("nested-stopped-off", id, disable, 202)
	commands = l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}).Commands
	if len(commands) != 1 || commands[0].Kind != "vm-update" || commands[0].VM == nil || commands[0].VM.CPU.Nested == nil || *commands[0].VM.CPU.Nested {
		t.Fatalf("stopped disable dispatch = %+v", commands)
	}
	applied = *commands[0].VM
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})

	// Re-enabling cpu.nested on a stopped VM also succeeds and dispatches vm-update.
	enable := applied
	enable.CPU.Nested = new(true)
	l.update("nested-stopped-on", id, enable, 202)
	commands = l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}).Commands
	if len(commands) != 1 || commands[0].Kind != "vm-update" || commands[0].VM == nil || commands[0].VM.CPU.Nested == nil || !*commands[0].VM.CPU.Nested {
		t.Fatalf("stopped enable dispatch = %+v", commands)
	}
}
