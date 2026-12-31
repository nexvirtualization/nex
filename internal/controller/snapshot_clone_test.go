// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestControllerSnapshotCloneIsOneOwnerCommandWithAStableNewVM(t *testing.T) {
	l := newManagedLab(t)
	var created createdVM
	read(t, l.create("create-clone-src", l.spec("clone-source"), 202), &created)
	commands := l.report().Commands
	applied := *commands[0].VM
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})
	path := "/api/v1/vms/" + created.VMID + "/snapshots/point-1/clone"
	good := map[string]string{"request_id": "ctrl-clone-1", "new_vm_name": "Copy of source", "storage_id": l.storage}

	for name, body := range map[string]map[string]string{
		"unknown field":        {"request_id": "ctrl-clone-1", "new_vm_name": "copy", "storage_id": l.storage, "new_vm_id": "22222222-2222-4222-8222-222222222222"},
		"no request":           {"new_vm_name": "copy", "storage_id": l.storage},
		"request is the point": {"request_id": "point-1", "new_vm_name": "copy", "storage_id": l.storage},
		"no name":              {"request_id": "ctrl-clone-1", "storage_id": l.storage},
		"blank name":           {"request_id": "ctrl-clone-1", "new_vm_name": "  ", "storage_id": l.storage},
		"slash in name":        {"request_id": "ctrl-clone-1", "new_vm_name": "a/b", "storage_id": l.storage},
		"no storage":           {"request_id": "ctrl-clone-1", "new_vm_name": "copy"},
	} {
		if w := l.a.call("POST", path, body, nil, 400); w.Code != 400 {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	// Storage the cluster does not know, or not verified on the owner host, is refused with no
	// operation queued.
	l.a.call("POST", path, map[string]string{"request_id": "ctrl-clone-1", "new_vm_name": "copy", "storage_id": "no-such-storage"}, nil, 409)
	l.a.call("POST", "/api/v1/vms/33333333-3333-4333-8333-333333333333/snapshots/point-1/clone", good, nil, 404)
	for _, op := range l.operations() {
		if op.Kind == "snapshot-clone" {
			t.Fatalf("a refused clone queued an operation: %+v", op)
		}
	}

	var queued map[string]any
	read(t, l.a.call("POST", path, good, nil, 202), &queued)
	if op := queued["operation"].(map[string]any); op["id"] != "ctrl-clone-1" || op["kind"] != "snapshot-clone" || op["status"] != "queued" {
		t.Fatalf("queued clone %#v", queued)
	}
	// The caller is told which VM will appear, so it can follow it without searching by name.
	if queued["new_vm_id"] != cloneVMID("ctrl-clone-1") || queued["new_vm_name"] != "Copy of source" || queued["snapshot_id"] != "point-1" ||
		queued["storage_id"] != l.storage || queued["vm_id"] != created.VMID {
		t.Fatalf("queued clone response %#v", queued)
	}
	var replayed map[string]any
	read(t, l.a.call("POST", path, good, nil, 200), &replayed)
	if replayed["new_vm_id"] != cloneVMID("ctrl-clone-1") || replayed["new_vm_name"] != "Copy of source" {
		t.Fatalf("replayed clone response %#v", replayed)
	}
	// An exact retry replays the queued request (above); a changed one under the same request_id is a conflict.
	changed := map[string]string{"request_id": "ctrl-clone-1", "new_vm_name": "Another name", "storage_id": l.storage}
	if w := l.a.call("POST", path, changed, nil, 409); !strings.Contains(w.Body.String(), "request") {
		t.Fatalf("changed retry: %s", w.Body)
	}
	// The same request_id and body aimed at another snapshot point is a changed request, not a replay
	// of the clone of point-1.
	l.a.call("POST", "/api/v1/vms/"+created.VMID+"/snapshots/point-2/clone", good, nil, 409)
	// While the clone is pending the source takes no other snapshot request.
	l.a.call("POST", "/api/v1/vms/"+created.VMID+"/snapshots/point-1/delete", map[string]string{"request_id": "ctrl-del-1"}, nil, 409)
	l.a.call("POST", "/api/v1/vms/"+created.VMID+"/snapshots/point-1/revert", map[string]string{"request_id": "ctrl-rev-1"}, nil, 409)
	l.a.call("POST", path, map[string]string{"request_id": "ctrl-clone-2", "new_vm_name": "Second", "storage_id": l.storage}, nil, 409)

	dispatched := l.report().Commands
	if len(dispatched) != 1 || dispatched[0].Kind != "snapshot-clone" || dispatched[0].VM == nil || dispatched[0].VM.ID != created.VMID ||
		dispatched[0].Snapshot == nil || dispatched[0].Snapshot.SnapshotID != "point-1" || dispatched[0].Snapshot.Target != nil ||
		dispatched[0].Snapshot.Clone == nil || dispatched[0].Snapshot.Clone.NewVMID != cloneVMID("ctrl-clone-1") ||
		dispatched[0].Snapshot.Clone.NewVMName != "Copy of source" || dispatched[0].Snapshot.Clone.StorageID != l.storage {
		t.Fatalf("dispatched %#v", dispatched)
	}
	if cloneVMID("ctrl-clone-1") == cloneVMID("ctrl-clone-2") || (protocol.SnapshotCloneRequest{NewVMID: cloneVMID("x"), NewVMName: "n", StorageID: "s"}).Valid() != nil {
		t.Fatal("clone VM identities are not stable, distinct UUIDs")
	}
}

// Adoption refuses a VM whose name the cluster holds, so a clone under a held name would run in
// Core and then never become manageable, and a VM ID a restore as new holds would make two VMs
// with one ID. Each is refused before anything is queued.
func TestControllerSnapshotCloneRefusesANameTheClusterHolds(t *testing.T) {
	l := newManagedLab(t)
	var created createdVM
	read(t, l.create("create-clone-held", l.spec("held-name"), 202), &created)
	commands := l.report().Commands
	applied := *commands[0].VM
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})
	path := "/api/v1/vms/" + created.VMID + "/snapshots/point-1/clone"
	l.a.call("POST", path, map[string]string{"request_id": "ctrl-clone-held", "new_vm_name": " held-name ", "storage_id": l.storage}, nil, 409)
	// A restore as new that has not settled holds its VM ID and name as well, before its VM is adopted.
	restore := &protocol.RestoreAsNewRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1", NewVMID: cloneVMID("ctrl-clone-taken"),
		NewVMName: "Restored copy", StorageID: l.storage, HostID: applied.HostID}
	tx, err := l.a.c.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = l.a.c.saveResourceStatus(tx, "root", "", "restore-1", applied.ClusterID, applied.HostID, restore.NewVMID, "backup:restore-1", "needs_attention",
		protocol.Command{OperationID: "restore-1", Kind: "backup-restore-as-new", Restore: restore}, restore); err != nil || tx.Commit() != nil {
		t.Fatal(err)
	}
	if w := l.a.call("POST", path, map[string]string{"request_id": "ctrl-clone-taken", "new_vm_name": "Clone", "storage_id": l.storage}, nil, 409); !strings.Contains(w.Body.String(), "new_vm_id is already used") {
		t.Fatalf("a clone onto a restore's VM ID: %s", w.Body)
	}
	if w := l.a.call("POST", path, map[string]string{"request_id": "ctrl-clone-named", "new_vm_name": "Restored copy", "storage_id": l.storage}, nil, 409); !strings.Contains(w.Body.String(), "new_vm_name is already used in the cluster") {
		t.Fatalf("a clone under a restore's name: %s", w.Body)
	}
	for _, op := range l.operations() {
		if op.Kind == "snapshot-clone" {
			t.Fatalf("a refused clone queued an operation: %+v", op)
		}
	}
}

// A clone of the VM's current state is one command: Core takes, uses and removes the point.
func TestControllerCloneVMQueuesOneOwnerCommandWithoutChainingSteps(t *testing.T) {
	l := newManagedLab(t)
	var created createdVM
	read(t, l.create("create-clone-now", l.spec("clone-now"), 202), &created)
	commands := l.report().Commands
	applied := *commands[0].VM
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})
	path := "/api/v1/vms/" + created.VMID + "/clone"
	body := map[string]any{"request_id": "ctrl-now-1", "new_vm_name": "Copy now", "storage_id": l.storage, "network_ids": []string{"net-a", ""}}
	l.a.call("POST", path, map[string]any{"request_id": "ctrl-now-1", "storage_id": l.storage}, nil, 400)
	w := l.a.call("POST", path, map[string]any{"request_id": "ctrl+now", "new_vm_name": "Copy now", "storage_id": l.storage}, nil, 400)
	if got := decodeErrorField(t, w.Body.Bytes()); got != "request_id must be 1 to 64 letters, digits, - or _, and start with a letter or digit" {
		t.Fatalf("request_id with + = %q", got)
	}
	l.a.call("POST", "/api/v1/vms/33333333-3333-4333-8333-333333333333/clone", body, nil, 404)

	var queued map[string]any
	read(t, l.a.call("POST", path, body, nil, 202), &queued)
	if op := queued["operation"].(map[string]any); op["id"] != "ctrl-now-1" || op["kind"] != "snapshot-clone" || queued["new_vm_id"] != cloneVMID("ctrl-now-1") {
		t.Fatalf("queued clone %#v", queued)
	}
	l.a.call("POST", path, body, nil, 200)
	dispatched := l.report().Commands
	if len(dispatched) != 1 || dispatched[0].Kind != "snapshot-clone" || dispatched[0].Snapshot == nil || dispatched[0].Snapshot.Clone == nil ||
		!dispatched[0].Snapshot.Clone.FromCurrent || dispatched[0].Snapshot.SnapshotID != "clone-"+cloneVMID("ctrl-now-1") || dispatched[0].Snapshot.Target != nil ||
		len(dispatched[0].Snapshot.Clone.NetworkIDs) != 2 || dispatched[0].Snapshot.Clone.NetworkIDs[0] != "net-a" {
		t.Fatalf("dispatched %#v: the Controller must send one command that Core runs end to end", dispatched)
	}
}

// The Controller relays the target host and refuses one that is not an online managed host of the
// VM's cluster before queueing anything; the Core of the VM's host does the rest.
func TestControllerCloneRelaysItsTargetHost(t *testing.T) {
	l := newManagedLab(t)
	var created createdVM
	read(t, l.create("create-clone-to", l.spec("clone-to"), 202), &created)
	commands := l.report().Commands
	applied := *commands[0].VM
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})
	path := "/api/v1/vms/" + created.VMID + "/clone"
	elsewhere := map[string]any{"request_id": "ctrl-to-1", "new_vm_name": "Copy elsewhere", "storage_id": l.storage, "host_id": "no-such-host"}
	if w := l.a.call("POST", path, elsewhere, nil, 409); !strings.Contains(w.Body.String(), "target host") {
		t.Fatalf("a clone to an unknown host: %s", w.Body)
	}
	for _, op := range l.operations() {
		if op.Kind == "snapshot-clone" {
			t.Fatalf("a refused clone queued an operation: %+v", op)
		}
	}
	here := map[string]any{"request_id": "ctrl-to-2", "new_vm_name": "Copy here", "storage_id": l.storage, "host_id": l.host.HostID}
	l.a.call("POST", path, here, nil, 202)
	dispatched := l.report().Commands
	if len(dispatched) != 1 || dispatched[0].VM == nil || dispatched[0].VM.HostID != l.host.HostID || dispatched[0].Snapshot.Clone.HostID != l.host.HostID {
		t.Fatalf("dispatched %#v: the clone goes to the VM's host with its target host", dispatched)
	}
}

// A clone onto storage the target host cannot use is refused naming the storage and the host.
func TestControllerSnapshotCloneRefusalNamesTheStorageAndHost(t *testing.T) {
	l := newManagedLab(t)
	var created createdVM
	read(t, l.create("create-clone-elsewhere", l.spec("clone-elsewhere"), 202), &created)
	commands := l.report().Commands
	applied := *commands[0].VM
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})
	var raw string
	var original protocol.Command
	if err := l.a.c.db.QueryRow("SELECT command FROM managed_resources WHERE id=?", l.storage).Scan(&raw); err != nil || json.Unmarshal([]byte(raw), &original) != nil || original.Storage == nil {
		t.Fatalf("lab storage command %q: %v", raw, err)
	}
	path := "/api/v1/vms/" + created.VMID + "/snapshots/point-1/clone"
	refused := func(request, storage, want string, change func(*protocol.StorageRegistration)) {
		t.Helper()
		cmd := original
		registration := *original.Storage
		registration.HostID, registration.Name = "another-host", "node3 local"
		change(&registration)
		cmd.Storage = &registration
		encoded, _ := json.Marshal(cmd)
		if _, err := l.a.c.db.Exec("UPDATE managed_resources SET command=? WHERE id=?", string(encoded), l.storage); err != nil {
			t.Fatal(err)
		}
		w := l.a.call("POST", path, map[string]string{"request_id": request, "new_vm_name": "copy", "storage_id": storage}, nil, 409)
		if !strings.Contains(w.Body.String(), want) {
			t.Fatalf("%s refusal: %s", request, w.Body)
		}
	}
	// Another host's local storage.
	refused("clone-local", l.storage, "storage node3 local is not available on host core; pick one that host can use", func(*protocol.StorageRegistration) {})
	// Shared storage this host last checked too long ago.
	refused("clone-stale", l.storage, "storage node3 local is not verified on host core yet; wait for its next report", func(s *protocol.StorageRegistration) {
		s.Kind = protocol.StorageKindNFS
		s.MemberAccess = []protocol.ClusterStorageAccess{{RepositoryID: s.ID, HostID: l.host.HostID, Generation: s.Generation, Identity: "share-1",
			Readable: true, Writable: true, QEMUWritable: true, Locking: true, ObservedAt: time.Now().Add(-time.Hour)}}
	})
	// Storage the cluster does not know is named by its ID; a registration that has not finished, by its name.
	refused("clone-unknown", "no-such-storage", "storage no-such-storage is not available on host core; pick one that host can use", func(*protocol.StorageRegistration) {})
	if _, err := l.a.c.db.Exec("UPDATE operations SET status='failed' WHERE id=(SELECT operation_id FROM managed_resources WHERE id=?)", l.storage); err != nil {
		t.Fatal(err)
	}
	refused("clone-unfinished", l.storage, "storage node3 local is not available on host core; pick one that host can use", func(*protocol.StorageRegistration) {})
}
