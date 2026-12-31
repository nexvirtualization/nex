// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func insertRegisteredStorageForTest(t *testing.T, a *testClient, cluster, host string, reg protocol.StorageRegistration) {
	t.Helper()
	opID := "op-" + reg.ID
	reqID := "req-" + reg.ID
	reg.ClusterID, reg.Status, reg.OperationID = cluster, "succeeded", opID
	cmdRaw, err := json.Marshal(protocol.Command{OperationID: opID, Kind: "storage-register", Storage: &reg})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.c.db.Exec(`INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?)`, opID, host, "storage-register", reqID, "succeeded", "", stamp(), stamp(), "root"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.c.db.Exec(`INSERT INTO managed_resources VALUES(?,?,?,?,?,?,?,?,?)`, reg.ID, "storage-register", cluster, host, reg.Name, reqID, "{}", string(cmdRaw), opID); err != nil {
		t.Fatal(err)
	}
}

func addClusterMemberForTest(t *testing.T, a *testClient, cluster, hostID string) {
	t.Helper()
	now := stamp()
	if _, err := a.c.db.Exec(`INSERT INTO hosts(id,cluster_id,hostname,revoked,last_seen,inventory,sequence) VALUES(?,?,?,0,?,?,1)`, hostID, cluster, hostID, now, `{"hostname":"`+hostID+`"}`); err != nil {
		t.Fatal(err)
	}
	a.c.mu.Lock()
	a.c.seen[hostID] = time.Now()
	a.c.mu.Unlock()
}

func relayStorageFilesRequest(t *testing.T, a *testClient, targetHost, cluster, path string, body storageFilesAPIRequest, result *protocol.StorageFilesResult) *httptest.ResponseRecorder {
	t.Helper()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- callRaw(a, http.MethodPost, path, body) }()
	req := waitClusterRequest(t, a.c, targetHost)
	if req.Action != "storage-files" || req.StorageFiles == nil {
		t.Fatalf("storage-files request was not relayed to %s: %+v", targetHost, req)
	}
	a.c.completeClusterResults(targetHost, []protocol.ClusterResult{{
		RequestID:    req.RequestID,
		ClusterID:    cluster,
		HostID:       targetHost,
		Status:       "succeeded",
		ObservedAt:   time.Now().UTC(),
		StorageFiles: result,
	}})
	return <-done
}

func TestDetachedDisksStorageFilesRouting(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	// Deliberately omit iSCSI sysext capabilities to prove NFS/SMB detached-disks does not use iscsiStorageHost.
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1})

	memberID := "member-1"
	addClusterMemberForTest(t, a, cluster, memberID)

	insertRegisteredStorageForTest(t, a, cluster, master.HostID, protocol.StorageRegistration{
		ID: "nfs-repo", HostID: master.HostID, Name: "NFS", Kind: protocol.StorageKindNFS,
	})
	insertRegisteredStorageForTest(t, a, cluster, master.HostID, protocol.StorageRegistration{
		ID: "smb-repo", HostID: master.HostID, Name: "SMB", Kind: protocol.StorageKindSMB,
	})
	insertRegisteredStorageForTest(t, a, cluster, master.HostID, protocol.StorageRegistration{
		ID: "iscsi-repo", HostID: master.HostID, Name: "iSCSI", Kind: protocol.StorageKindISCSI,
		Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Mode: protocol.ISCSIModeSharedLVM}},
	})
	insertRegisteredStorageForTest(t, a, cluster, memberID, protocol.StorageRegistration{
		ID: "local-repo", HostID: memberID, Name: "Local", Kind: protocol.StorageKindLocal, Path: "/var/lib/nex/local",
	})
	insertRegisteredStorageForTest(t, a, cluster, master.HostID, protocol.StorageRegistration{
		ID: "zfs-repo", HostID: master.HostID, Name: "ZFS", Kind: protocol.StorageKindLocal, Path: "/tank/nex",
		ZFSProvisioned: true,
		ZFSHostAccess:  []protocol.ZFSHostAccess{{HostID: memberID, Path: "/tank/nex", Readable: true, Writable: true, ObservedAt: time.Now().UTC()}},
	})

	var w *httptest.ResponseRecorder
	// Shared NFS/SMB/iSCSI: member rejected, master accepted (even without iSCSI sysext caps!).
	for _, repoID := range []string{"nfs-repo", "smb-repo", "iscsi-repo"} {
		path := "/api/v1/storage/" + repoID + "/files"
		if w = callRaw(a, http.MethodPost, path, storageFilesAPIRequest{HostID: memberID, Action: "detached-disks"}); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "cluster master") {
			t.Fatalf("%s member expected 409 cluster master, got %d: %s", repoID, w.Code, w.Body.String())
		}
		w = relayStorageFilesRequest(t, a, master.HostID, cluster, path,
			storageFilesAPIRequest{HostID: master.HostID, Action: "detached-disks"},
			&protocol.StorageFilesResult{DetachedDisks: []protocol.StorageDetachedDisk{{
				ID: "0123456789abcdef", Kind: "file", Format: "qcow2", SizeBytes: 10 << 30, SizeGiB: 10, Thin: true, Identity: "id-1", Attachable: true,
			}}})
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "0123456789abcdef") {
			t.Fatalf("%s master relay got %d: %s", repoID, w.Code, w.Body.String())
		}
	}

	// Local repository: wrong host refused, owning host accepted.
	if w = callRaw(a, http.MethodPost, "/api/v1/storage/local-repo/files", storageFilesAPIRequest{HostID: master.HostID, Action: "detached-disks"}); w.Code != http.StatusConflict {
		t.Fatalf("local wrong host expected 409, got %d: %s", w.Code, w.Body.String())
	}
	w = relayStorageFilesRequest(t, a, memberID, cluster, "/api/v1/storage/local-repo/files",
		storageFilesAPIRequest{HostID: memberID, Action: "detached-disks"},
		&protocol.StorageFilesResult{DetachedDisks: []protocol.StorageDetachedDisk{}})
	if w.Code != http.StatusOK {
		t.Fatalf("local owning host got %d: %s", w.Code, w.Body.String())
	}

	// Cluster-scoped ZFS: host in ZFSHostAccess accepted; third host without ZFS access refused.
	otherMember := "member-2"
	addClusterMemberForTest(t, a, cluster, otherMember)
	if w = callRaw(a, http.MethodPost, "/api/v1/storage/zfs-repo/files", storageFilesAPIRequest{HostID: otherMember, Action: "detached-disks"}); w.Code != http.StatusConflict {
		t.Fatalf("zfs non-member host expected 409, got %d: %s", w.Code, w.Body.String())
	}
	w = relayStorageFilesRequest(t, a, memberID, cluster, "/api/v1/storage/zfs-repo/files",
		storageFilesAPIRequest{HostID: memberID, Action: "detached-disks"},
		&protocol.StorageFilesResult{DetachedDisks: []protocol.StorageDetachedDisk{}})
	if w.Code != http.StatusOK {
		t.Fatalf("zfs host with access got %d: %s", w.Code, w.Body.String())
	}

	// Shared delete on nex/detached or nex/detached/<id>.qcow2 requires cluster master.
	for _, target := range []string{"nex/detached", "nex/detached/0123456789abcdef.qcow2"} {
		delReq := storageFilesAPIRequest{HostID: memberID, Action: "delete", Path: target, Confirm: target, Identity: "123:456"}
		if w = callRaw(a, http.MethodPost, "/api/v1/storage/nfs-repo/files", delReq); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "cluster master") {
			t.Fatalf("shared delete %s on member expected 409 cluster master, got %d: %s", target, w.Code, w.Body.String())
		}
		delReq.HostID = master.HostID
		w = relayStorageFilesRequest(t, a, master.HostID, cluster, "/api/v1/storage/nfs-repo/files", delReq, &protocol.StorageFilesResult{Status: "succeeded"})
		if w.Code != http.StatusOK {
			t.Fatalf("shared delete %s on master got %d: %s", target, w.Code, w.Body.String())
		}
	}
}

func TestVMDiskDetachAndAttachLifecycleAndGuards(t *testing.T) {
	l := newManagedLab(t)
	spec := l.spec("guest-disks")
	spec.Disks = []protocol.VMDisk{
		{Name: "os", StorageID: l.storage, SizeGiB: 10, Bus: "virtio", BootOrder: 1, Thin: true},
		{Name: "data", StorageID: l.storage, SizeGiB: 20, Bus: "virtio", BootOrder: 0, Thin: true},
	}
	var created createdVM
	read(t, l.create("create-disks-vm", spec, 202), &created)
	cmds := l.report().Commands
	applied := *cmds[0].VM
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: cmds[0].OperationID, Status: "succeeded"})

	detachPath := "/api/v1/vms/" + created.VMID + "/disks/detach"
	attachPath := "/api/v1/vms/" + created.VMID + "/disks/attach"

	// Validation errors.
	l.a.call("POST", detachPath, map[string]any{"request_id": "", "disk_name": "data"}, nil, 400)
	l.a.call("POST", detachPath, map[string]any{"request_id": "bad-disk", "disk_name": "../bad"}, nil, 400)
	l.a.call("POST", detachPath, map[string]any{"request_id": "neg-rev", "disk_name": "data", "expected_revision": -1}, nil, 400)
	l.a.call("POST", detachPath, map[string]any{"request_id": "missing-disk", "disk_name": "nope"}, nil, 404)
	l.a.call("POST", "/api/v1/vms/missing-vm/disks/detach", map[string]any{"request_id": "missing-vm", "disk_name": "data"}, nil, 404)

	// Boot order guard: detaching the only boot-ordered disk without media boot order fails with exact message.
	if w := l.a.call("POST", detachPath, map[string]any{"request_id": "detach-only-boot", "disk_name": "os"}, nil, 409); !strings.Contains(w.Body.String(), "assign a boot order to another disk or the install media before detaching this disk") {
		t.Fatalf("only boot disk refusal: %s", w.Body.String())
	}

	// ExpectedRevision mismatch (revision is 0; sending 1 fails).
	l.a.call("POST", detachPath, map[string]any{"request_id": "rev-mismatch", "disk_name": "data", "expected_revision": 1}, nil, 409)

	// Running VM refused.
	l.reportState("running", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}})
	if w := l.a.call("POST", detachPath, map[string]any{"request_id": "while-running", "disk_name": "data"}, nil, 409); !strings.Contains(w.Body.String(), "stop the VM") {
		t.Fatalf("running VM refusal: %s", w.Body.String())
	}
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}})

	// Happy path detach with expected_revision: 0.
	detachBody := map[string]any{"request_id": "detach-data-1", "disk_name": "data", "expected_revision": 0}
	var detachResp struct {
		VMID       string             `json:"vm_id"`
		DetachedID string             `json:"detached_id"`
		Operation  protocol.Operation `json:"operation"`
	}
	read(t, l.a.call("POST", detachPath, detachBody, nil, 202), &detachResp)
	if detachResp.VMID != created.VMID || !protocol.ValidDetachedDiskID(detachResp.DetachedID) || detachResp.Operation.Kind != "vm-disk-detach" {
		t.Fatalf("unexpected detach response: %+v", detachResp)
	}

	// Exact replay returns 200 with same operation and detached_id; changed payload returns 409.
	var detachReplay struct {
		VMID       string             `json:"vm_id"`
		DetachedID string             `json:"detached_id"`
		Operation  protocol.Operation `json:"operation"`
	}
	read(t, l.a.call("POST", detachPath, detachBody, nil, 200), &detachReplay)
	if detachReplay.Operation.ID != detachResp.Operation.ID || detachReplay.DetachedID != detachResp.DetachedID {
		t.Fatalf("detach replay mismatch: %+v vs %+v", detachReplay, detachResp)
	}
	l.a.call("POST", detachPath, map[string]any{"request_id": "detach-data-1", "disk_name": "data"}, nil, 409)

	// Pending vm-disk-detach blocks concurrent detach, attach, update, delete, media, release-retained, snapshot, backup.
	l.a.call("POST", detachPath, map[string]any{"request_id": "detach-concurrent", "disk_name": "data"}, nil, 409)
	l.a.call("POST", attachPath, map[string]any{
		"request_id": "attach-concurrent", "storage_id": l.storage, "detached_id": detachResp.DetachedID, "name": "extra", "bus": "virtio", "boot_order": 0,
	}, nil, 409)
	l.a.call("DELETE", "/api/v1/vms/"+created.VMID, map[string]any{"request_id": "del-pending", "delete_disks": false}, nil, 409)
	l.a.call("POST", "/api/v1/vms/"+created.VMID+"/release-retained", map[string]any{"request_id": "rel-pending", "confirmation": "guest-disks"}, nil, 409)
	l.a.call("POST", "/api/v1/vms/"+created.VMID+"/snapshots", map[string]any{"request_id": "snap-pending", "name": "s1"}, nil, 409)

	// Host receives vm-disk-detach command and settles it; VM now has revision 1 and 1 disk.
	cmds = l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}).Commands
	if len(cmds) != 1 || cmds[0].Kind != "vm-disk-detach" || cmds[0].DiskDetach == nil || cmds[0].DiskDetach.DetachedID != detachResp.DetachedID || cmds[0].DiskDetach.ExpectedRevision == nil || *cmds[0].DiskDetach.ExpectedRevision != 0 {
		t.Fatalf("unexpected dispatched detach cmd: %+v", cmds)
	}
	afterDetach := applied
	afterDetach.Revision = 1
	afterDetach.Disks = afterDetach.Disks[:1]
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{afterDetach}}, protocol.Result{OperationID: cmds[0].OperationID, Status: "succeeded"})

	// Replay still returns 200 after the VM changes.
	read(t, l.a.call("POST", detachPath, detachBody, nil, 200), &detachReplay)
	if detachReplay.Operation.Status != "succeeded" || detachReplay.DetachedID != detachResp.DetachedID {
		t.Fatalf("settled detach replay: %+v", detachReplay)
	}

	// Attach validations: bad detached_id, bad bus, duplicate name, duplicate boot_order, expected_revision 0 mismatch (VM is now rev 1).
	l.a.call("POST", attachPath, map[string]any{
		"request_id": "att-bad-id", "storage_id": l.storage, "detached_id": "not-hex", "name": "data2", "bus": "virtio", "boot_order": 0,
	}, nil, 400)
	l.a.call("POST", attachPath, map[string]any{
		"request_id": "att-dup-name", "storage_id": l.storage, "detached_id": detachResp.DetachedID, "name": "os", "bus": "virtio", "boot_order": 0,
	}, nil, 409)
	l.a.call("POST", attachPath, map[string]any{
		"request_id": "att-dup-boot", "storage_id": l.storage, "detached_id": detachResp.DetachedID, "name": "data2", "bus": "virtio", "boot_order": 1,
	}, nil, 409)
	l.a.call("POST", attachPath, map[string]any{
		"request_id": "att-rev0-stale", "storage_id": l.storage, "detached_id": detachResp.DetachedID, "name": "data2", "bus": "virtio", "boot_order": 0, "expected_revision": 0,
	}, nil, 409)

	// Cross-cluster storage refusal.
	other := l.a.enroll(l.a.token(l.a.site(), ""), csr(t))
	otherCluster := l.a.clusterOf(other.HostID)
	insertRegisteredStorageForTest(t, l.a, otherCluster, other.HostID, protocol.StorageRegistration{
		ID: "other-cluster-storage", HostID: other.HostID, Name: "Other", Kind: protocol.StorageKindLocal, Path: "/var/lib/nex/other",
	})
	l.a.call("POST", attachPath, map[string]any{
		"request_id": "att-cross-cluster", "storage_id": "other-cluster-storage", "detached_id": detachResp.DetachedID, "name": "data2", "bus": "virtio", "boot_order": 0,
	}, nil, 409)

	// Pending snapshot or backup op blocks attach.
	for _, pendingKind := range []string{"snapshot-create", "backup-now"} {
		now := stamp()
		opID := "pend-" + pendingKind
		l.a.c.db.Exec("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?)", opID, l.host.HostID, pendingKind, "req-"+opID, "queued", "", now, now, "root")
		l.a.c.db.Exec("INSERT INTO managed_resources VALUES(?,?,?,?,?,?,?,?,?)", "res-"+opID, pendingKind, l.cluster, l.host.HostID, created.VMID, "req-"+opID, "{}", "{}", opID)
		l.a.call("POST", attachPath, map[string]any{
			"request_id": "att-blocked-" + pendingKind, "storage_id": l.storage, "detached_id": detachResp.DetachedID, "name": "data2", "bus": "virtio", "boot_order": 0,
		}, nil, 409)
		l.a.c.db.Exec("DELETE FROM managed_resources WHERE id=?", "res-"+opID)
		l.a.c.db.Exec("DELETE FROM operations WHERE id=?", opID)
	}

	// Happy path attach (omitted expected_revision).
	attachBody := map[string]any{
		"request_id":      "attach-data-1",
		"storage_id":      l.storage,
		"detached_id":     detachResp.DetachedID,
		"source_identity": "1:2:3",
		"name":            "data2",
		"bus":             "scsi",
		"boot_order":      2,
	}
	var attachResp struct {
		VMID      string             `json:"vm_id"`
		Operation protocol.Operation `json:"operation"`
	}
	read(t, l.a.call("POST", attachPath, attachBody, nil, 202), &attachResp)
	if attachResp.VMID != created.VMID || attachResp.Operation.Kind != "vm-disk-attach" {
		t.Fatalf("unexpected attach response: %+v", attachResp)
	}
	// Exact replay returns 200; changed payload returns 409.
	var attachReplay struct {
		VMID      string             `json:"vm_id"`
		Operation protocol.Operation `json:"operation"`
	}
	read(t, l.a.call("POST", attachPath, attachBody, nil, 200), &attachReplay)
	if attachReplay.Operation.ID != attachResp.Operation.ID {
		t.Fatalf("attach replay mismatch: %+v vs %+v", attachReplay, attachResp)
	}
	l.a.call("POST", attachPath, map[string]any{
		"request_id": "attach-data-1", "storage_id": l.storage, "detached_id": detachResp.DetachedID, "name": "other", "bus": "scsi", "boot_order": 2,
	}, nil, 409)

	cmds = l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{afterDetach}}).Commands
	if len(cmds) != 1 || cmds[0].Kind != "vm-disk-attach" || cmds[0].DiskAttach == nil || cmds[0].DiskAttach.DetachedID != detachResp.DetachedID || cmds[0].DiskAttach.SourceIdentity != "1:2:3" || cmds[0].DiskAttach.ExpectedRevision != nil {
		t.Fatalf("unexpected dispatched attach cmd: %+v", cmds)
	}
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{afterDetach}}, protocol.Result{OperationID: cmds[0].OperationID, Status: "succeeded"})

	// Protected appliance refusal.
	applianceID := "33333333-3333-4333-8333-333333333333"
	if _, err := l.a.c.db.Exec("INSERT INTO appliances VALUES(?,?,?,?,?)", applianceID, l.cluster, l.host.HostID, "controller", "app-req"); err != nil {
		t.Fatal(err)
	}
	l.a.call("POST", "/api/v1/vms/"+applianceID+"/disks/detach", map[string]any{"request_id": "app-det", "disk_name": "os"}, nil, 409)
	l.a.call("POST", "/api/v1/vms/"+applianceID+"/disks/attach", map[string]any{
		"request_id": "app-att", "storage_id": l.storage, "detached_id": detachResp.DetachedID, "name": "data2", "bus": "virtio", "boot_order": 0,
	}, nil, 409)

	// Outcome adoption for Core-local vm-disk-detach and vm-disk-attach.
	l.seq++
	defaults := hostDefaults(l.host.HostID)
	defaults.VMs = []protocol.VMCreateSpec{afterDetach}
	defaults.Outcomes = []protocol.ManagedOutcome{
		{OperationID: "core-detach-1", Kind: "vm-disk-detach", ID: created.VMID, Status: "succeeded"},
		{OperationID: "core-attach-1", Kind: "vm-disk-attach", ID: created.VMID, Status: "succeeded"},
	}
	l.a.report(l.cert, protocol.ReportRequest{
		Version: protocol.Version, Sequence: l.seq, Capabilities: l.caps,
		Inventory: &protocol.Inventory{Hostname: "core", Managed: defaults},
	})
	for _, opID := range []string{"core-detach-1", "core-attach-1"} {
		var status string
		if err := l.a.c.db.QueryRow("SELECT status FROM operations WHERE id=?", opID).Scan(&status); err != nil || status != "succeeded" {
			t.Fatalf("adopted outcome %s status=%q err=%v", opID, status, err)
		}
	}
}

func TestVMDiskAttachPermissions(t *testing.T) {
	caps := []string{}
	l := newManagedLab(t, caps...)
	spec := l.spec("guest-perms")
	spec.Disks = []protocol.VMDisk{
		{Name: "os", StorageID: l.storage, SizeGiB: 10, Bus: "virtio", BootOrder: 1, Thin: true},
		{Name: "data", StorageID: l.storage, SizeGiB: 20, Bus: "virtio", BootOrder: 0, Thin: true},
	}
	var created createdVM
	read(t, l.create("create-perm-vm", spec, 202), &created)
	cmds := l.report().Commands
	applied := *cmds[0].VM
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: cmds[0].OperationID, Status: "succeeded"})

	// Second cluster for out-of-scope 404 tests.
	other := l.a.enroll(l.a.token(l.a.site(), ""), csr(t))
	otherCluster := l.a.clusterOf(other.HostID)

	viewer := scopedAccessClient(t, l.a, "viewer-disk", false, accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: []string{"inventory.read"}})
	vmEditor := scopedAccessClient(t, l.a, "editor-disk", false, accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: []string{"inventory.read", "config.read", "vm.edit"}})
	storageMgr := scopedAccessClient(t, l.a, "storage-disk", false, accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: []string{"inventory.read", "config.read", "storage.manage"}})
	both := scopedAccessClient(t, l.a, "both-disk", false, accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: []string{"inventory.read", "config.read", "vm.edit", "storage.manage"}})
	outsider := scopedAccessClient(t, l.a, "outside-disk", false, accessEntry{Scope: accessScope{ClusterID: otherCluster}, Permissions: []string{"inventory.read", "config.read", "vm.edit", "storage.manage"}})

	detachPath := "/api/v1/vms/" + created.VMID + "/disks/detach"
	attachPath := "/api/v1/vms/" + created.VMID + "/disks/attach"
	filesPath := "/api/v1/storage/" + l.storage + "/files"

	// detached-disks: viewer -> 403, outsider -> 404, storage.manage -> allowed (relayed).
	viewer.call("POST", filesPath, storageFilesAPIRequest{HostID: l.host.HostID, Action: "detached-disks"}, nil, 403)
	outsider.call("POST", filesPath, storageFilesAPIRequest{HostID: l.host.HostID, Action: "detached-disks"}, nil, 404)
	w := relayStorageFilesRequest(t, storageMgr, l.host.HostID, l.cluster, filesPath,
		storageFilesAPIRequest{HostID: l.host.HostID, Action: "detached-disks"},
		&protocol.StorageFilesResult{DetachedDisks: []protocol.StorageDetachedDisk{}})
	if w.Code != http.StatusOK {
		t.Fatalf("storage.manage detached-disks got %d: %s", w.Code, w.Body.String())
	}

	// detach: viewer -> 403, outsider -> 404, vm.edit -> 202.
	viewer.call("POST", detachPath, map[string]any{"request_id": "p-det-v", "disk_name": "data"}, nil, 403)
	outsider.call("POST", detachPath, map[string]any{"request_id": "p-det-o", "disk_name": "data"}, nil, 404)
	var det struct {
		DetachedID string             `json:"detached_id"`
		Operation  protocol.Operation `json:"operation"`
	}
	read(t, vmEditor.call("POST", detachPath, map[string]any{"request_id": "p-det-ok", "disk_name": "data"}, nil, 202), &det)
	cmds = l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}).Commands
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: cmds[0].OperationID, Status: "succeeded"})

	// attach: vm.edit WITHOUT storage.manage -> 403; storage.manage WITHOUT vm.edit -> 403; outsider -> 404; both -> 202.
	attachBody := func(reqID string) map[string]any {
		return map[string]any{
			"request_id": reqID, "storage_id": l.storage, "detached_id": det.DetachedID, "name": "extra", "bus": "virtio", "boot_order": 0,
		}
	}
	vmEditor.call("POST", attachPath, attachBody("p-att-vmedit-only"), nil, 403)
	storageMgr.call("POST", attachPath, attachBody("p-att-storage-only"), nil, 403)
	outsider.call("POST", attachPath, attachBody("p-att-outside"), nil, 404)
	both.call("POST", attachPath, attachBody("p-att-ok"), nil, 202)
}

func TestVMDiskMigrate(t *testing.T) {
	l := newManagedLab(t)
	var created createdVM
	read(t, l.create("create-migration-vm", l.spec("guest-migrate"), 202), &created)
	cmd := l.report().Commands[0]
	state := &protocol.ManagedState{VMs: []protocol.VMCreateSpec{*cmd.VM}}
	l.reportState("running", state, protocol.Result{OperationID: cmd.OperationID, Status: "succeeded"})
	dest := protocol.StorageRegistration{ID: "dest", Name: "Destination", HostID: l.host.HostID, Path: "/mnt/destination"}
	insertRegisteredStorageForTest(t, l.a, l.cluster, l.host.HostID, dest)

	path := "/api/v1/vms/" + created.VMID + "/disks/"
	body := map[string]any{"request_id": "copy-os", "disk_name": "system", "storage_id": dest.ID}
	l.a.call("POST", path+"migrate", body, nil, 400)
	body["expected_revision"] = 0
	l.a.call("POST", path+"detach", body, nil, 400)
	if w := l.a.call("POST", path+"migrate", body, nil, 409); !strings.Contains(w.Body.String(), "stop the VM") {
		t.Fatalf("running VM: %s", w.Body.String())
	}
	l.reportState("shut off", state)
	body["expected_revision"] = 1
	l.a.call("POST", path+"migrate", body, nil, 409)
	body["expected_revision"] = 0
	body["storage_id"] = l.storage
	l.a.call("POST", path+"migrate", body, nil, 409)
	body["storage_id"] = dest.ID

	other := l.a.enroll(l.a.token(l.a.site(), ""), csr(t))
	otherCluster := l.a.clusterOf(other.HostID)
	insertRegisteredStorageForTest(t, l.a, otherCluster, other.HostID, protocol.StorageRegistration{ID: "other", Name: "Other", HostID: other.HostID, Path: "/mnt/other"})
	client := func(name, cluster string, rights ...string) *testClient {
		return scopedAccessClient(t, l.a, name, false, accessEntry{Scope: accessScope{ClusterID: cluster}, Permissions: append([]string{"inventory.read", "config.read"}, rights...)})
	}
	client("edit-vm", l.cluster, "vm.edit").call("POST", path+"migrate", body, nil, 403)
	client("edit-storage", l.cluster, "storage.manage").call("POST", path+"migrate", body, nil, 403)
	client("other-cluster", otherCluster, "vm.edit", "storage.manage").call("POST", path+"migrate", body, nil, 404)
	both := client("migrate-disk", l.cluster, "vm.edit", "storage.manage")
	body["storage_id"] = "other"
	both.call("POST", path+"migrate", body, nil, 404)
	body["storage_id"] = dest.ID
	var first, replay struct {
		VMID       string             `json:"vm_id"`
		DetachedID string             `json:"detached_id"`
		Operation  protocol.Operation `json:"operation"`
	}
	read(t, both.call("POST", path+"migrate", body, nil, 202), &first)
	read(t, both.call("POST", path+"migrate", body, nil, 200), &replay)
	if first.VMID != created.VMID || !protocol.ValidDetachedDiskID(first.DetachedID) || first.Operation.Kind != "vm-disk-migrate" || replay.Operation.ID != first.Operation.ID || replay.DetachedID != first.DetachedID {
		t.Fatalf("unexpected migration responses: %+v %+v", first, replay)
	}
	body["disk_name"] = "different"
	both.call("POST", path+"migrate", body, nil, 409)
	l.a.call("POST", path+"detach", map[string]any{"request_id": "race", "disk_name": "system"}, nil, 409)
	cmds := l.reportState("shut off", state).Commands
	if len(cmds) != 1 || cmds[0].Kind != "vm-disk-migrate" || cmds[0].OperationID != first.Operation.ID {
		t.Fatalf("migration command: %+v", cmds)
	}
	req := cmds[0].DiskDetach
	if req == nil || req.DiskName != "system" || req.DestinationStorageID != dest.ID || req.DetachedID != first.DetachedID || req.ExpectedRevision == nil || *req.ExpectedRevision != 0 {
		t.Fatalf("migration payload: %+v", req)
	}

	report := hostDefaults(l.host.HostID)
	report.VMs = state.VMs
	report.Outcomes = []protocol.ManagedOutcome{{OperationID: first.Operation.ID, Kind: "vm-disk-migrate", ID: created.VMID, Status: "queued"}}
	report.DiskMigrations = []protocol.DiskMigrationProgress{{VMID: created.VMID, OperationID: first.Operation.ID, Phase: "copy", TotalBytes: 100, DoneBytes: 55, ObservedAt: time.Now().UTC()}}
	l.seq++
	l.a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Inventory: &protocol.Inventory{Hostname: "core", Managed: report}})
	for _, reader := range []*testClient{both, client("watch-disk", l.cluster)} {
		m := reader.hosts()[0].Inventory.Managed
		if m == nil || len(m.DiskMigrations) != 1 || m.DiskMigrations[0].DoneBytes != 55 || len(m.Outcomes) != 0 || len(m.VMs) != 0 {
			t.Fatalf("scoped disk progress: %+v", m)
		}
	}
}

// The detached disk an operation names is the one its host reports, so a Controller installed later
// shows the same.
func TestOperationsNameTheDetachedDiskTheHostReports(t *testing.T) {
	l := newManagedLab(t)
	var created createdVM
	read(t, l.create("create-kept-disk-vm", l.spec("guest-kept"), 202), &created)
	cmd := l.report().Commands[0]
	state := &protocol.ManagedState{VMs: []protocol.VMCreateSpec{*cmd.VM}}
	l.reportState("shut off", state, protocol.Result{OperationID: cmd.OperationID, Status: "succeeded"})
	insertRegisteredStorageForTest(t, l.a, l.cluster, l.host.HostID, protocol.StorageRegistration{ID: "dest", Name: "Destination", HostID: l.host.HostID, Path: "/mnt/destination"})
	var migrate struct {
		DetachedID string             `json:"detached_id"`
		Operation  protocol.Operation `json:"operation"`
	}
	read(t, l.a.call("POST", "/api/v1/vms/"+created.VMID+"/disks/migrate", map[string]any{"request_id": "migrate-os", "disk_name": "system", "storage_id": "dest", "expected_revision": 0}, nil, 202), &migrate)
	shown := func(c *testClient, id string) string {
		t.Helper()
		var operations []protocol.Operation
		read(t, c.call("GET", "/api/v1/operations", nil, nil, 200), &operations)
		for _, operation := range operations {
			if operation.ID == id || strings.HasSuffix(operation.RequestID, ":"+id) {
				return operation.DetachedID
			}
		}
		t.Fatalf("operation %s is not listed", id)
		return ""
	}
	if got := shown(l.a, migrate.Operation.ID); got != "" {
		t.Fatalf("detached_id %q before the host reported one", got)
	}
	const kept = "fedcba9876543210"
	outcomes := []protocol.ManagedOutcome{
		{OperationID: migrate.Operation.ID, Kind: "vm-disk-migrate", ID: created.VMID, Status: "succeeded", DetachedID: kept},
		{OperationID: "detach-elsewhere", Kind: "vm-disk-detach", ID: created.VMID, Status: "succeeded", DetachedID: "0123456789abcdef"},
	}
	report := hostDefaults(l.host.HostID)
	report.VMs, report.Outcomes = state.VMs, outcomes
	l.seq++
	l.a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Inventory: &protocol.Inventory{Hostname: "core", Managed: report},
		Results: []protocol.Result{{OperationID: migrate.Operation.ID, Status: "succeeded"}}})
	scoped := func(name string, rights ...string) *testClient {
		return scopedAccessClient(t, l.a, name, false, accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: append([]string{"inventory.read"}, rights...)})
	}
	for _, c := range []*testClient{l.a, scoped("reader"), scoped("config-reader", "config.read")} {
		if got := shown(c, migrate.Operation.ID); got != kept {
			t.Fatalf("detached_id %q, want the host's %s", got, kept)
		}
	}

	fresh := newClient(t)
	host := fresh.enroll(fresh.token(fresh.site(), ""), csr(t))
	fresh.report(certificate(t, host.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{Outcomes: outcomes}}})
	for _, outcome := range outcomes {
		if got := shown(fresh, outcome.OperationID); got != outcome.DetachedID {
			t.Fatalf("a new Controller shows detached_id %q for %s, want %s", got, outcome.OperationID, outcome.DetachedID)
		}
	}
}
