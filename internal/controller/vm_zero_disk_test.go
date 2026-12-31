// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestVMZeroDiskCreate(t *testing.T) {
	l := newManagedLab(t)

	// Create with empty slice and media_boot_order=0: auto-normalizes media_boot_order to 1.
	emptyReq := l.spec("zero-empty")
	emptyReq.Disks = []protocol.VMDisk{}
	emptyReq.Boot.MediaBootOrder = 0
	var createdEmpty createdVM
	read(t, l.create("create-zero-empty", emptyReq, 202), &createdEmpty)
	// Exact replay returns 200.
	var replayEmpty createdVM
	read(t, l.create("create-zero-empty", emptyReq, 200), &replayEmpty)
	if replayEmpty.VMID != createdEmpty.VMID || replayEmpty.Operation.ID != createdEmpty.Operation.ID {
		t.Fatalf("replay mismatch: %+v vs %+v", replayEmpty, createdEmpty)
	}

	cmds := l.report().Commands
	if len(cmds) != 1 || cmds[0].VM == nil {
		t.Fatalf("expected 1 vm-create command, got %+v", cmds)
	}
	sentEmpty := *cmds[0].VM
	if sentEmpty.Disks == nil || len(sentEmpty.Disks) != 0 {
		t.Fatalf("expected non-nil empty disks slice, got %#v", sentEmpty.Disks)
	}
	if sentEmpty.Boot.MediaBootOrder != 1 {
		t.Fatalf("expected media_boot_order normalized to 1, got %d", sentEmpty.Boot.MediaBootOrder)
	}
	rawVM, err := json.Marshal(sentEmpty)
	if err != nil || !strings.Contains(string(rawVM), `"disks":[]`) {
		t.Fatalf("expected disks serialized as [], got %s (err=%v)", string(rawVM), err)
	}
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{sentEmpty}}, protocol.Result{OperationID: cmds[0].OperationID, Status: "succeeded"})

	// Create with disks: null and media_boot_order=0: normalized to [] and 1.
	nullPayload := map[string]any{
		"request_id":  "create-zero-null",
		"cluster_id":  l.cluster,
		"host_id":     l.host.HostID,
		"name":        "zero-null",
		"description": "null disks test",
		"guest_os":    "linux",
		"cpu":         map[string]any{"count": 2, "model": "host-passthrough"},
		"memory":      map[string]any{"mode": "dedicated", "size_mib": 1024},
		"disks":       nil,
		"nics":        []map[string]any{{"network_id": l.network, "model": "virtio"}},
		"boot":        map[string]any{"firmware": "uefi", "machine": "q35", "media_boot_order": 0},
	}
	var createdNull createdVM
	read(t, l.a.call("POST", "/api/v1/vms", nullPayload, nil, 202), &createdNull)
	cmds = l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{sentEmpty}}).Commands
	if len(cmds) != 1 || cmds[0].VM == nil {
		t.Fatalf("expected 1 vm-create command for null disks, got %+v", cmds)
	}
	sentNull := *cmds[0].VM
	if sentNull.Disks == nil || len(sentNull.Disks) != 0 || sentNull.Boot.MediaBootOrder != 1 {
		t.Fatalf("null disks not normalized: disks=%#v media_boot_order=%d", sentNull.Disks, sentNull.Boot.MediaBootOrder)
	}
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{sentEmpty, sentNull}}, protocol.Result{OperationID: cmds[0].OperationID, Status: "succeeded"})

	// A member host takes a VM without disks too.
	memberID := "member-zero-create"
	addClusterMemberForTest(t, l.a, l.cluster, memberID)

	memberSpec := l.spec("zero-member")
	memberSpec.HostID = memberID
	memberSpec.Disks = []protocol.VMDisk{}
	memberSpec.Boot.MediaBootOrder = 0
	l.create("create-zero-member-ok", memberSpec, 202)
}

func TestVMZeroDiskUpdate(t *testing.T) {
	l := newManagedLab(t)

	// Create a 1-disk VM on a member host.
	memberID := "member-zero-update"
	addClusterMemberForTest(t, l.a, l.cluster, memberID)

	initial := l.spec("update-zero-vm")
	initial.HostID = memberID
	var created createdVM
	read(t, l.create("create-for-zero-update", initial, 202), &created)
	var cmdRaw string
	if err := l.a.c.db.QueryRow("SELECT command FROM managed_resources WHERE id=? AND kind='vm-create'", created.VMID).Scan(&cmdRaw); err != nil {
		t.Fatal(err)
	}
	var createCmd protocol.Command
	if err := json.Unmarshal([]byte(cmdRaw), &createCmd); err != nil || createCmd.VM == nil {
		t.Fatalf("unmarshal vm-create command: %v", err)
	}
	applied := *createCmd.VM
	if _, err := l.a.c.db.Exec("UPDATE operations SET status='succeeded' WHERE id=?", created.Operation.ID); err != nil {
		t.Fatal(err)
	}

	downToZero := applied
	downToZero.Disks = nil
	downToZero.Boot.MediaBootOrder = 0

	// Removing the last disk is accepted and normalized.
	resp := l.update("upd-zero-ok", created.VMID, downToZero, 202)
	opID := resp["operation"].(map[string]any)["id"].(string)
	var updRaw string
	if err := l.a.c.db.QueryRow("SELECT command FROM managed_resources WHERE operation_id=?", opID).Scan(&updRaw); err != nil {
		t.Fatal(err)
	}
	var updCmd protocol.Command
	if err := json.Unmarshal([]byte(updRaw), &updCmd); err != nil || updCmd.VM == nil {
		t.Fatalf("unmarshal vm-update command: %v", err)
	}
	if updCmd.VM.Disks == nil || len(updCmd.VM.Disks) != 0 || updCmd.VM.Boot.MediaBootOrder != 1 {
		t.Fatalf("dispatched vm-update not normalized: disks=%#v media_boot_order=%d", updCmd.VM.Disks, updCmd.VM.Boot.MediaBootOrder)
	}

	// Settle VM as 0-disk revision 1 on the master itself to test running/stopped 0 -> 1 disk edit.
	l2 := newManagedLab(t)
	zeroSpec := l2.spec("zero-to-one")
	zeroSpec.Disks = []protocol.VMDisk{}
	zeroSpec.Boot.MediaBootOrder = 1
	var zeroCreated createdVM
	read(t, l2.create("create-zero-to-one", zeroSpec, 202), &zeroCreated)
	cmds := l2.report().Commands
	zeroApplied := *cmds[0].VM
	l2.reportState("running", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{zeroApplied}}, protocol.Result{OperationID: cmds[0].OperationID, Status: "succeeded"})

	// Adding a disk to a running UEFI 0-disk VM requires stopping it first (firmware and TPM storage).
	addDisk := zeroApplied
	addDisk.Disks = []protocol.VMDisk{{StorageID: l2.storage, Name: "system", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 2}}
	if r := l2.update("add-disk-running", zeroCreated.VMID, addDisk, 409); !strings.Contains(r["error"].(string), "firmware and TPM storage") {
		t.Fatalf("running UEFI 0->1 edit should require stop: %v", r)
	}

	// Stopping the VM lets the 0 -> 1 disk edit proceed cleanly.
	l2.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{zeroApplied}})
	l2.update("add-disk-stopped", zeroCreated.VMID, addDisk, 202)
	cmds = l2.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{zeroApplied}}).Commands
	if len(cmds) != 1 || cmds[0].Kind != "vm-update" || cmds[0].VM == nil || len(cmds[0].VM.Disks) != 1 {
		t.Fatalf("expected 1-disk vm-update command, got %+v", cmds)
	}
}

func TestVMZeroDiskDetachOnlyDiskAndAttachFirstDisk(t *testing.T) {
	l := newManagedLab(t)
	memberID := "member-zero-detach"
	addClusterMemberForTest(t, l.a, l.cluster, memberID)

	// Create a 1-disk VM on member with MediaBootOrder == 0 and disk BootOrder == 1.
	spec := l.spec("only-disk-member")
	spec.HostID = memberID
	spec.Boot.MediaBootOrder = 0
	spec.Disks = []protocol.VMDisk{{StorageID: l.storage, Name: "os", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 1}}
	var created createdVM
	read(t, l.create("create-only-disk-member", spec, 202), &created)
	if _, err := l.a.c.db.Exec("UPDATE operations SET status='succeeded' WHERE id=?", created.Operation.ID); err != nil {
		t.Fatal(err)
	}
	detachPath := "/api/v1/vms/" + created.VMID + "/disks/detach"

	// The only disk detaches even with MediaBootOrder == 0.
	var detachMemberResp struct {
		VMID       string             `json:"vm_id"`
		DetachedID string             `json:"detached_id"`
		Operation  protocol.Operation `json:"operation"`
	}
	read(t, l.a.call("POST", detachPath, map[string]any{"request_id": "det-only-member-ok", "disk_name": "os"}, nil, 202), &detachMemberResp)
	if detachMemberResp.VMID != created.VMID || !protocol.ValidDetachedDiskID(detachMemberResp.DetachedID) {
		t.Fatalf("unexpected member only-disk detach response: %+v", detachMemberResp)
	}

	// Full detach-to-zero -> attach-first-disk round-trip on master lab.
	l2 := newManagedLab(t)
	singleSpec := l2.spec("single-disk-vm")
	singleSpec.Boot.MediaBootOrder = 0
	singleSpec.Disks = []protocol.VMDisk{{StorageID: l2.storage, Name: "os", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 1}}
	var vm createdVM
	read(t, l2.create("create-single-disk", singleSpec, 202), &vm)
	cmds := l2.report().Commands
	applied := *cmds[0].VM
	l2.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: cmds[0].OperationID, Status: "succeeded"})

	detachURL := "/api/v1/vms/" + vm.VMID + "/disks/detach"
	attachURL := "/api/v1/vms/" + vm.VMID + "/disks/attach"

	l2.a.call("POST", detachURL, map[string]any{"request_id": "detach-last-failed", "disk_name": "os", "expected_revision": 0}, nil, 202)
	current := &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}
	cmds = l2.reportState("shut off", current).Commands
	if len(cmds) != 1 || cmds[0].Kind != "vm-disk-detach" {
		t.Fatalf("unexpected detach cmd: %+v", cmds)
	}
	l2.reportState("shut off", current, protocol.Result{
		OperationID: cmds[0].OperationID, Status: "failed", Error: "VM has retained snapshots",
	})
	var state dashboardState
	read(t, l2.a.call("GET", "/api/v1/state", nil, nil, 200), &state)
	if len(state.VMs) != 1 || state.VMs[0].Spec == nil || len(state.VMs[0].Spec.Disks) != 1 || state.VMs[0].Spec.Disks[0].Name != "os" {
		t.Fatalf("failed detach changed VM inventory: %+v", state.VMs)
	}

	var detResp struct {
		VMID       string             `json:"vm_id"`
		DetachedID string             `json:"detached_id"`
		Operation  protocol.Operation `json:"operation"`
	}
	read(t, l2.a.call("POST", detachURL, map[string]any{"request_id": "detach-last-1", "disk_name": "os", "expected_revision": 0}, nil, 202), &detResp)
	cmds = l2.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}).Commands
	if len(cmds) != 1 || cmds[0].Kind != "vm-disk-detach" || cmds[0].DiskDetach == nil || cmds[0].DiskDetach.DiskName != "os" {
		t.Fatalf("unexpected detach cmd: %+v", cmds)
	}

	// Task completion can arrive before the updated VM definition.
	l2.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: cmds[0].OperationID, Status: "succeeded"})
	access := accountAccess{FullAccess: true}
	sub, _ := l2.a.c.eventsHub.subscribe(access)
	defer l2.a.c.eventsHub.unsubscribe(sub)

	// The later definition-only report must wake an open Hardware drawer.
	zeroVM := applied
	zeroVM.Revision = 1
	zeroVM.Disks = []protocol.VMDisk{}
	zeroVM.Boot.MediaBootOrder = 1
	updated := &protocol.ManagedState{VMs: []protocol.VMCreateSpec{zeroVM}}
	l2.reportState("shut off", updated)
	_, topics := l2.a.c.eventsHub.drain(sub, access)
	if !slices.Contains(topics, "vms") {
		t.Fatalf("definition-only report did not invalidate VM inventory: %v", topics)
	}
	state = dashboardState{}
	read(t, l2.a.call("GET", "/api/v1/state", nil, nil, 200), &state)
	i := slices.IndexFunc(state.VMs, func(v managedAppliance) bool { return v.ID == vm.VMID })
	if i < 0 || state.VMs[i].Spec == nil || state.VMs[i].Spec.Revision != 1 || len(state.VMs[i].Spec.Disks) != 0 {
		t.Fatalf("VM inventory did not reflect the detach: %+v", state.VMs)
	}
	l2.reportState("shut off", updated)
	if _, topics := l2.a.c.eventsHub.drain(sub, access); slices.Contains(topics, "vms") {
		t.Fatalf("unchanged definition invalidated VM inventory: %v", topics)
	}

	// Attach detached disk onto the 0-disk VM (boot_order 1 collides with MediaBootOrder 1 -> 409; boot_order 2 -> 202).
	l2.a.call("POST", attachURL, map[string]any{
		"request_id": "attach-first-boot-clash", "storage_id": l2.storage, "detached_id": detResp.DetachedID,
		"name": "os", "bus": "virtio", "boot_order": 1, "expected_revision": 1,
	}, nil, 409)
	var attResp struct {
		VMID      string             `json:"vm_id"`
		Operation protocol.Operation `json:"operation"`
	}
	read(t, l2.a.call("POST", attachURL, map[string]any{
		"request_id": "attach-first-ok", "storage_id": l2.storage, "detached_id": detResp.DetachedID,
		"name": "os", "bus": "virtio", "boot_order": 2, "expected_revision": 1,
	}, nil, 202), &attResp)
	cmds = l2.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{zeroVM}}).Commands
	if len(cmds) != 1 || cmds[0].Kind != "vm-disk-attach" || cmds[0].DiskAttach == nil || cmds[0].DiskAttach.DetachedID != detResp.DetachedID || cmds[0].DiskAttach.BootOrder != 2 {
		t.Fatalf("unexpected attach cmd on 0-disk VM: %+v", cmds)
	}

	// On a 2-disk VM, detaching the only boot-ordered disk without media boot order is still refused.
	twoSpec := l2.spec("two-disk-vm")
	twoSpec.Boot.MediaBootOrder = 0
	twoSpec.Disks = []protocol.VMDisk{
		{StorageID: l2.storage, Name: "os", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 1},
		{StorageID: l2.storage, Name: "data", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 0},
	}
	var twoVM createdVM
	read(t, l2.create("create-two-disk", twoSpec, 202), &twoVM)
	cmds = l2.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{zeroVM}}, protocol.Result{OperationID: cmds[0].OperationID, Status: "succeeded"}).Commands
	twoApplied := *cmds[0].VM
	l2.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{zeroVM, twoApplied}}, protocol.Result{OperationID: cmds[0].OperationID, Status: "succeeded"})
	if w := l2.a.call("POST", "/api/v1/vms/"+twoVM.VMID+"/disks/detach", map[string]any{"request_id": "det-two-no-boot", "disk_name": "os"}, nil, 409); !strings.Contains(w.Body.String(), "assign a boot order to another disk or the install media before detaching this disk") {
		t.Fatalf("expected boot-order refusal on 2-disk VM: %s", w.Body.String())
	}
}

func TestVMZeroDiskSnapshotCloneAndBackupFastFail(t *testing.T) {
	l := newManagedLab(t)
	spec := l.spec("zero-fast-fail")
	spec.Disks = []protocol.VMDisk{}
	spec.Boot.MediaBootOrder = 1
	var created createdVM
	read(t, l.create("create-zero-fast-fail", spec, 202), &created)
	cmds := l.report().Commands
	applied := *cmds[0].VM
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: cmds[0].OperationID, Status: "succeeded"})

	// Snapshot create on 0-disk VM returns 409.
	if w := l.a.call("POST", "/api/v1/vms/"+created.VMID+"/snapshots", map[string]any{
		"request_id": "snap-zero-1", "name": "before-upgrade",
	}, nil, 409); !strings.Contains(w.Body.String(), "cannot take a snapshot of a VM with no disks") {
		t.Fatalf("snapshot create on 0-disk VM: %s", w.Body.String())
	}

	// Clone from current on 0-disk VM returns 409.
	if w := l.a.call("POST", "/api/v1/vms/"+created.VMID+"/clone", map[string]any{
		"request_id": "clone-zero-1", "new_vm_name": "copy-of-zero", "storage_id": l.storage,
	}, nil, 409); !strings.Contains(w.Body.String(), "cannot clone a VM with no disks") {
		t.Fatalf("clone from current on 0-disk VM: %s", w.Body.String())
	}

	// Backup now on 0-disk VM returns 409.
	if w := l.a.call("POST", "/api/v1/vms/"+created.VMID+"/backup", map[string]any{
		"request_id": "backup-zero-1", "repository_id": "repo-1",
	}, nil, 409); !strings.Contains(w.Body.String(), "cannot back up a VM with no disks") {
		t.Fatalf("backup-now on 0-disk VM: %s", w.Body.String())
	}

	// Cloning an existing historical snapshot (FromCurrent == false) is not blocked by the 0-disk fast-fail.
	l.a.call("POST", "/api/v1/vms/"+created.VMID+"/snapshots/snap-historical/clone", map[string]any{
		"request_id": "clone-hist-1", "new_vm_name": "copy-of-hist", "storage_id": l.storage,
	}, nil, 202)
}
