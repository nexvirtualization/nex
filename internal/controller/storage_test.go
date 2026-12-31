// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestStorageRepositoryIsCoreAllocatedAndAdopted(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(host.HostID)
	cert := certificate(t, host.CertificatePEM)
	report := func(sequence uint64, storage []protocol.StorageRegistration, outcomes []protocol.ManagedOutcome, results ...protocol.Result) protocol.ReportResponse {
		return a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: sequence,
			Inventory: &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{Storage: storage, Outcomes: outcomes}}, Results: results})
	}
	report(1, nil, nil)
	req := storageRegisterRequest{RequestID: "nfs-register", ClusterID: cluster, HostID: host.HostID, Name: "NFS", Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/vms"}}}
	var pending protocol.StorageRegistration
	read(t, a.call("POST", "/api/v1/storage", req, nil, http.StatusCreated), &pending)
	if pending.ID != "" || pending.OperationID == "" || pending.Status != "queued" {
		t.Fatalf("Controller allocated repository identity: %+v", pending)
	}
	commands := report(2, nil, nil)
	if len(commands.Commands) != 1 || commands.Commands[0].Storage == nil || commands.Commands[0].Storage.ID != "" {
		t.Fatalf("register command %#v", commands.Commands)
	}
	// Applied storage deliberately clears its operation fields; Core's retained outcome binds
	// the allocated repository ID to the pending Controller operation.
	repository := protocol.StorageRegistration{ID: "repository-1", Name: "NFS", Path: "/var/lib/nex/storage/repository-1", Kind: protocol.StorageKindNFS, Source: req.Source, Identity: protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/vms"}}, Generation: 1, Capabilities: protocol.StorageCapabilities{VMDisk: true, ISO: true}, Access: protocol.StorageAccess{Status: "ready", Readable: true, Writable: true}}
	report(3, []protocol.StorageRegistration{repository}, []protocol.ManagedOutcome{{OperationID: pending.OperationID, Kind: "storage-register", ID: repository.ID, Name: repository.Name, Status: "succeeded"}}, protocol.Result{OperationID: pending.OperationID, Status: "succeeded"})
	var replay protocol.StorageRegistration
	read(t, a.call("POST", "/api/v1/storage", req, nil, http.StatusOK), &replay)
	if replay.ID != repository.ID || replay.OperationID != pending.OperationID {
		t.Fatalf("original registration did not replay after adoption: %+v", replay)
	}
	var repositories []protocol.StorageRegistration
	read(t, a.call("GET", "/api/v1/storage", nil, nil, http.StatusOK), &repositories)
	if len(repositories) != 1 || repositories[0].ID != repository.ID || repositories[0].Path != repository.Path || repositories[0].Generation != 1 || repositories[0].Identity.NFS == nil || !repositories[0].Access.Writable {
		t.Fatalf("Core storage projection %+v", repositories)
	}
	if err := storageReadyForWrite(protocol.Command{Storage: &repositories[0]}); err != nil {
		t.Fatalf("ready repository rejected: %v", err)
	}
	repositories[0].Access.Writable = false
	if err := storageReadyForWrite(protocol.Command{Storage: &repositories[0]}); err == nil {
		t.Fatal("unwritable repository accepted for VM disks")
	}

	// The Controller cannot choose a repository ID, even if a client tries to supply one.
	a.call("POST", "/api/v1/storage", map[string]any{"request_id": "caller-id", "cluster_id": cluster, "host_id": host.HostID, "name": "bad", "id": "caller-owned", "kind": "nfs", "source": req.Source}, nil, http.StatusBadRequest)

	var lifecycle map[string]any
	read(t, a.call("POST", "/api/v1/storage/"+repository.ID+"/recheck", storageLifecycleAPIRequest{RequestID: "nfs-recheck", ClusterID: cluster, HostID: host.HostID, ExpectedGeneration: 1}, nil, http.StatusAccepted), &lifecycle)
	if lifecycle["repository_id"] != repository.ID || lifecycle["action"] != "recheck" {
		t.Fatalf("lifecycle response %#v", lifecycle)
	}
}

func TestCredentialRetirementQueuesOnlyCoreCleanup(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(host.HostID)
	cert := certificate(t, host.CertificatePEM)
	a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1})
	body := storageCredentialRetireAPIRequest{RequestID: "retire-credential", ClusterID: cluster, HostID: host.HostID}
	var response map[string]any
	read(t, a.call("POST", "/api/v1/storage/credentials/receipt-1/retire", body, nil, http.StatusAccepted), &response)
	if response["receipt"] != "receipt-1" || response["action"] != "retire" {
		t.Fatalf("retire response %#v", response)
	}
	commands := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 2})
	if len(commands.Commands) != 1 || commands.Commands[0].CredentialRetire == nil || commands.Commands[0].CredentialRetire.Receipt != "receipt-1" {
		t.Fatalf("credential cleanup command %#v", commands.Commands)
	}
	// Retrying the same request replays its operation instead of creating another cleanup.
	a.call("POST", "/api/v1/storage/credentials/receipt-1/retire", body, nil, http.StatusOK)
	// The URL receipt is part of the durable intent: a reused request ID cannot retarget it.
	a.call("POST", "/api/v1/storage/credentials/receipt-2/retire", body, nil, http.StatusConflict)
}

func TestStorageDiscoveryResultMustMatchOriginalHostAndCluster(t *testing.T) {
	c := &Controller{}
	b := c.discoveryBroker()
	request := protocol.StorageDiscoveryRequest{RequestID: "discover-1", ClusterID: "cluster-1", HostID: "host-1", Kind: protocol.StorageKindLocal, Credentials: &protocol.StorageCredentials{Username: "operator", Secret: "not-retained"}}
	ch := make(chan protocol.StorageDiscoveryResult, 1)
	b.pending[request.RequestID] = storageDiscoveryPending{request: request, result: ch}
	if got := c.takeStorageDiscoveries("host-1"); len(got) != 1 || got[0].RequestID != request.RequestID {
		t.Fatalf("request was not scoped for its host: %+v", got)
	} else if got[0].Credentials == nil {
		t.Fatal("outbound discovery lost credential handoff")
	}
	if retained := b.pending[request.RequestID].request.Credentials; retained != nil {
		t.Fatalf("controller retained discovery credentials after dispatch: %+v", retained)
	}
	c.completeStorageDiscoveries("host-2", []protocol.StorageDiscoveryResult{{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: "host-2"}})
	c.completeStorageDiscoveries("host-1", []protocol.StorageDiscoveryResult{{RequestID: request.RequestID, ClusterID: "other-cluster", HostID: "host-1"}})
	select {
	case <-ch:
		t.Fatal("cross-scope result accepted")
	default:
	}
	c.completeStorageDiscoveries("host-1", []protocol.StorageDiscoveryResult{{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: "host-1", Status: "succeeded"}})
	select {
	case got := <-ch:
		if got.Status != "succeeded" {
			t.Fatalf("valid result lost: %+v", got)
		}
	default:
		t.Fatal("valid scoped result was not delivered")
	}
}

func TestZFSProvisionUsesMasterCommandAndReplays(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	cert := certificate(t, master.CertificatePEM)
	caps := []string{}
	a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Capabilities: caps})
	body := zfsProvisionAPIRequest{RequestID: "zfs-create-1", Name: "Fast disks", ClusterID: cluster, Scope: "host", Hosts: []protocol.ZFSProvisionHost{{HostID: master.HostID, Layout: "single", Devices: []protocol.ZFSProvisionDevice{{ByID: "/dev/disk/by-id/scsi-test", Serial: "test-serial", Fingerprint: strings.Repeat("a", 64), SizeBytes: 1 << 30}}}}}
	var queued map[string]any
	read(t, a.call(http.MethodPost, "/api/v1/storage/zfs/provision", body, nil, http.StatusAccepted), &queued)
	if queued["repository_id"] != nil || queued["name"] != body.Name {
		t.Fatalf("Controller exposed or allocated a repository ID: %#v", queued)
	}
	commands := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 2, Capabilities: caps})
	if len(commands.Commands) != 1 || commands.Commands[0].Kind != "storage-zfs-provision" || commands.Commands[0].ZFSProvision == nil || commands.Commands[0].ZFSProvision.ClusterID != cluster || commands.Commands[0].ZFSProvision.Hosts[0].HostID != master.HostID {
		t.Fatalf("ZFS provision was not sent as a master command: %#v", commands.Commands)
	}
	firstOperationID := commands.Commands[0].OperationID
	a.call(http.MethodPost, "/api/v1/storage/zfs/provision", body, nil, http.StatusOK)
	configure := body
	configure.RequestID, configure.RepositoryID = "zfs-configure-host", "core-repository-1"
	var configureQueued map[string]any
	read(t, a.call(http.MethodPost, "/api/v1/storage/zfs/provision", configure, nil, http.StatusAccepted), &configureQueued)
	if configureQueued["repository_id"] != configure.RepositoryID {
		t.Fatalf("Core-owned repository ID was not retained for host configuration: %#v", configureQueued)
	}
	commands = a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 3, Capabilities: caps, Results: []protocol.Result{{OperationID: firstOperationID, Status: "succeeded"}}})
	if len(commands.Commands) != 1 || commands.Commands[0].ZFSProvision == nil || commands.Commands[0].ZFSProvision.RepositoryID != configure.RepositoryID {
		t.Fatalf("host configuration lost Core repository ID: %#v", commands.Commands)
	}
	bad := body
	bad.RequestID = "zfs-bad"
	bad.Hosts[0].Devices[0].SizeBytes = 0
	a.call(http.MethodPost, "/api/v1/storage/zfs/provision", bad, nil, http.StatusBadRequest)
}

func TestZFSProvisionRecoveryCompletesOriginalAttentionOperation(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	cert := certificate(t, master.CertificatePEM)
	caps := []string{}
	a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Capabilities: caps})
	body := zfsProvisionAPIRequest{RequestID: "zfs-recover-original", Name: "Recovered disks", ClusterID: cluster, Scope: "host", Hosts: []protocol.ZFSProvisionHost{{HostID: master.HostID, Layout: "single", Devices: []protocol.ZFSProvisionDevice{{ByID: "/dev/disk/by-id/scsi-recover", Serial: "recover-serial", Fingerprint: strings.Repeat("c", 64), SizeBytes: 1 << 30}}}}}
	a.call(http.MethodPost, "/api/v1/storage/zfs/provision", body, nil, http.StatusAccepted)
	first := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 2, Capabilities: caps})
	if len(first.Commands) != 1 {
		t.Fatalf("ZFS command was not dispatched: %#v", first.Commands)
	}
	opID := first.Commands[0].OperationID
	attention := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 3, Capabilities: caps, Results: []protocol.Result{{OperationID: opID, Status: "needs_attention", Error: "interrupted before registration"}}})
	if len(attention.AcknowledgedResults) != 1 || attention.AcknowledgedResults[0] != opID {
		t.Fatalf("attention result was not acknowledged: %#v", attention)
	}
	// The later report represents Core's durable recovery after the Controller was
	// disconnected. It supplies the original operation result; no storage inventory
	// is used to infer success.
	recovered := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 4, Capabilities: caps, Results: []protocol.Result{{OperationID: opID, Status: "succeeded"}}})
	if len(recovered.AcknowledgedResults) != 1 || recovered.AcknowledgedResults[0] != opID {
		t.Fatalf("recovered result was not acknowledged: %#v", recovered)
	}
	var operations []protocol.Operation
	read(t, a.call(http.MethodGet, "/api/v1/operations", nil, nil, http.StatusOK), &operations)
	for _, operation := range operations {
		if operation.ID == opID {
			if operation.Status != "succeeded" || operation.Error != "" {
				t.Fatalf("Core recovery did not settle original operation: %#v", operation)
			}
			return
		}
	}
	t.Fatalf("original ZFS operation %q was not retained", opID)
}

func TestZFSProvisionInventoryRemainsCoreOwnedPerHostReadModel(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	cert := certificate(t, master.CertificatePEM)
	results := []protocol.ZFSProvisionHostResult{
		{RepositoryID: "core-repository-1", ClusterID: cluster, Name: "Fast disks", Scope: "cluster", HostID: master.HostID, Layout: "mirror", Devices: []protocol.ZFSProvisionDevice{{ByID: "/dev/disk/by-id/master-a", Serial: "master-a", Fingerprint: strings.Repeat("a", 64), SizeBytes: 1 << 30}}, Status: "succeeded", PoolGUID: "pool-guid-a", DatasetGUID: "dataset-guid-a"},
		{RepositoryID: "core-repository-1", ClusterID: cluster, Name: "Fast disks", Scope: "cluster", HostID: "member-core-1", Layout: "single", Devices: []protocol.ZFSProvisionDevice{{ByID: "/dev/disk/by-id/member-a", Serial: "member-a", Fingerprint: strings.Repeat("b", 64), SizeBytes: 1 << 30}}, Status: "needs_attention", Error: "member unreachable"},
	}
	a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{ZFSProvisions: results}}})
	for _, host := range a.hosts() {
		if host.ID != master.HostID {
			continue
		}
		if host.Inventory.Managed == nil || len(host.Inventory.Managed.ZFSProvisions) != len(results) || host.Inventory.Managed.ZFSProvisions[0].HostID != master.HostID || host.Inventory.Managed.ZFSProvisions[1].HostID != "member-core-1" {
			t.Fatalf("Controller did not preserve Core's per-host ZFS read model: %+v", host.Inventory.Managed)
		}
		return
	}
	t.Fatal("master host missing")
}

func TestMemberClusterLocalZFSReportCannotOverwriteMasterRepository(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	const member = "zfs-member-1"
	if _, err := a.c.db.Exec("INSERT INTO hosts(id,cluster_id,hostname) VALUES(?,?,?)", member, cluster, "member"); err != nil {
		t.Fatal(err)
	}
	membership := protocol.ClusterMembership{ClusterID: cluster, MasterHostID: master.HostID, Generation: 1, Members: []protocol.ClusterMember{{HostID: master.HostID, Hostname: master.HostID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"}, {HostID: member, Hostname: member, CertificateSHA256: strings.Repeat("b", 64), Generation: 1, Status: "ready"}}}
	observed := time.Now().UTC()
	masterStorage := protocol.StorageRegistration{ID: "core-zfs-pool", ClusterID: cluster, HostID: master.HostID, Name: "Cluster local ZFS", Path: "/var/lib/nex/storage/core-zfs-pool", Kind: protocol.StorageKindZFS, Source: protocol.StorageSource{ZFS: &protocol.ZFSStorageSource{Pool: "nex-core-zfs-pool", Dataset: "vms", MountPath: "/var/lib/nex/storage/core-zfs-pool"}}, ZFSProvisioned: true, ZFSScope: "cluster", Capabilities: protocol.StorageCapabilities{VMDisk: true, Shared: false}, Access: protocol.StorageAccess{Status: "healthy", Readable: true, Writable: true}, ZFSHostAccess: []protocol.ZFSHostAccess{{HostID: master.HostID, Path: "/var/lib/nex/storage/core-zfs-pool", Readable: true, Writable: true, TotalBytes: 1 << 30, ObservedAt: observed}, {HostID: member, Path: "/var/lib/nex/storage/member-local", Readable: true, Writable: true, TotalBytes: 2 << 30, ObservedAt: observed}}}
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &membership, Storage: []protocol.StorageRegistration{masterStorage}}}})
	memberStorage := masterStorage
	memberStorage.HostID, memberStorage.Path = member, "/var/lib/nex/storage/member-local"
	memberStorage.Access.TotalBytes = 9 << 30
	tx, err := a.c.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err = a.c.adoptManaged(tx, member, &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &membership, Storage: []protocol.StorageRegistration{memberStorage}}}, new(bool)); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var repositories []protocol.StorageRegistration
	read(t, a.call(http.MethodGet, "/api/v1/storage", nil, nil, http.StatusOK), &repositories)
	if len(repositories) != 1 || repositories[0].HostID != master.HostID || repositories[0].Path != masterStorage.Path || len(repositories[0].ZFSHostAccess) != 2 || repositories[0].Capabilities.Shared {
		t.Fatalf("member ZFS report overwrote the master projection: %+v", repositories)
	}
	tx, err = a.c.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = a.c.readyStorageForHost(tx, masterStorage.ID, cluster, member); err != nil {
		t.Fatalf("fresh master-reported local ZFS access was unusable on member: %v", err)
	}
}

func TestHostScopeZFSUsesMasterProjectionAndTargetAccess(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	const member = "zfs-member-host-scope"
	if _, err := a.c.db.Exec("INSERT INTO hosts(id,cluster_id,hostname) VALUES(?,?,?)", member, cluster, "member"); err != nil {
		t.Fatal(err)
	}
	membership := protocol.ClusterMembership{ClusterID: cluster, MasterHostID: master.HostID, Generation: 1, Members: []protocol.ClusterMember{{HostID: master.HostID, Hostname: master.HostID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"}, {HostID: member, Hostname: member, CertificateSHA256: strings.Repeat("b", 64), Generation: 1, Status: "ready"}}}
	storage := protocol.StorageRegistration{ID: "core-zfs-host", ClusterID: cluster, HostID: master.HostID, Name: "Member ZFS", Path: "/var/lib/nex/storage/core-zfs-host", Kind: protocol.StorageKindZFS, Source: protocol.StorageSource{ZFS: &protocol.ZFSStorageSource{Pool: "nex-core-zfs-host", Dataset: "vms", MountPath: "/var/lib/nex/storage/core-zfs-host"}}, ZFSProvisioned: true, ZFSScope: "host", Capabilities: protocol.StorageCapabilities{VMDisk: true}, ZFSHostAccess: []protocol.ZFSHostAccess{{HostID: master.HostID, Error: "local ZFS repository is not observed", ObservedAt: time.Now().UTC()}, {HostID: member, Path: "/var/lib/nex/storage/member-zfs", Readable: true, Writable: true, ObservedAt: time.Now().UTC()}}}
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &membership, Storage: []protocol.StorageRegistration{storage}}}})
	memberStorage := storage
	memberStorage.HostID, memberStorage.Path = member, "/var/lib/nex/storage/member-zfs"
	tx, err := a.c.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err = a.c.adoptManaged(tx, member, &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &membership, Storage: []protocol.StorageRegistration{memberStorage}}}, new(bool)); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var repositories []protocol.StorageRegistration
	read(t, a.call(http.MethodGet, "/api/v1/storage", nil, nil, http.StatusOK), &repositories)
	if len(repositories) != 1 || repositories[0].HostID != master.HostID || repositories[0].Path != storage.Path {
		t.Fatalf("member host-scope report overwrote master projection: %+v", repositories)
	}
	tx, err = a.c.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = a.c.readyStorageForHost(tx, storage.ID, cluster, master.HostID); err == nil {
		t.Fatal("master without a native ZFS access observation was accepted")
	}
	if _, err = a.c.readyStorageForHost(tx, storage.ID, cluster, member); err != nil {
		t.Fatalf("member with a fresh native ZFS access observation was rejected: %v", err)
	}
}

func TestCoreStorageReportRepairsOrphanAdoptionProjection(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	membership := protocol.ClusterMembership{ClusterID: cluster, MasterHostID: master.HostID, Generation: 1, Members: []protocol.ClusterMember{{HostID: master.HostID, Hostname: master.HostID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"}}}
	storage := protocol.StorageRegistration{ID: "zfs-orphan-repair", ClusterID: cluster, HostID: master.HostID, Name: "Repair ZFS", Path: "/var/lib/nex/storage/zfs-orphan-repair", Kind: protocol.StorageKindZFS, Source: protocol.StorageSource{ZFS: &protocol.ZFSStorageSource{Pool: "nex-orphan-repair", Dataset: "vms", MountPath: "/var/lib/nex/storage/zfs-orphan-repair"}}, ZFSProvisioned: true, ZFSScope: "cluster", Capabilities: protocol.StorageCapabilities{VMDisk: true}, ZFSHostAccess: []protocol.ZFSHostAccess{{HostID: master.HostID, Path: "/var/lib/nex/storage/zfs-orphan-repair", Readable: true, Writable: true, ObservedAt: time.Now().UTC()}}}
	report := func(sequence uint64) {
		a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: sequence, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &membership, Storage: []protocol.StorageRegistration{storage}}, Checks: []protocol.Check{{Name: "managed-journal", Status: "healthy", ObservedAt: time.Now().UTC()}}}})
	}
	report(1)
	var originalOperation string
	if err := a.c.db.QueryRow("SELECT operation_id FROM managed_resources WHERE id=?", storage.ID).Scan(&originalOperation); err != nil || originalOperation == "" {
		t.Fatalf("initial Core adoption missing: %q %v", originalOperation, err)
	}
	if _, err := a.c.db.Exec("DELETE FROM managed_resources WHERE id=?", storage.ID); err != nil {
		t.Fatal(err)
	}
	report(2)
	var restoredOperation string
	if err := a.c.db.QueryRow("SELECT operation_id FROM managed_resources WHERE id=?", storage.ID).Scan(&restoredOperation); err != nil || restoredOperation != originalOperation {
		t.Fatalf("orphan adoption was not reconnected to its original operation: got=%q want=%q err=%v", restoredOperation, originalOperation, err)
	}
}

func TestMasterReportMarksStaleZFSProjectionUnusableUntilCoreReregisters(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	membership := protocol.ClusterMembership{ClusterID: cluster, MasterHostID: master.HostID, Generation: 1, Members: []protocol.ClusterMember{{HostID: master.HostID, Hostname: master.HostID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"}}}
	storage := protocol.StorageRegistration{ID: "zfs-failed-create", ClusterID: cluster, HostID: master.HostID, Name: "Failed ZFS", Path: "/var/lib/nex/storage/zfs-failed-create", Kind: protocol.StorageKindZFS, Source: protocol.StorageSource{ZFS: &protocol.ZFSStorageSource{Pool: "nex-failed", Dataset: "vms", MountPath: "/var/lib/nex/storage/zfs-failed-create"}}, ZFSProvisioned: true, ZFSScope: "cluster", Capabilities: protocol.StorageCapabilities{VMDisk: true}}
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &membership, Storage: []protocol.StorageRegistration{storage}}}})
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 2, Inventory: &protocol.Inventory{
		Managed: &protocol.ManagedState{Membership: &membership, ZFSProvisions: []protocol.ZFSProvisionHostResult{{RepositoryID: storage.ID, ClusterID: cluster, Name: storage.Name, Scope: "cluster", HostID: master.HostID, Status: "needs_attention", Error: "managed journal is unavailable"}}},
		Checks:  []protocol.Check{{Name: "managed-journal", Status: "failed", ObservedAt: time.Now().UTC(), Error: "managed journal is unreadable"}},
	}})
	var repositories []protocol.StorageRegistration
	read(t, a.call(http.MethodGet, "/api/v1/storage", nil, nil, http.StatusOK), &repositories)
	if len(repositories) != 1 {
		t.Fatalf("unreadable Core journal erased a prior ZFS projection: %+v", repositories)
	}
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 3, Inventory: &protocol.Inventory{
		Managed: &protocol.ManagedState{Membership: &membership, ZFSProvisions: []protocol.ZFSProvisionHostResult{{RepositoryID: storage.ID, ClusterID: cluster, Name: storage.Name, Scope: "cluster", HostID: master.HostID, Status: "needs_attention", Error: "registration unavailable"}}},
		Checks:  []protocol.Check{{Name: "managed-journal", Status: "healthy", ObservedAt: time.Now().UTC()}},
	}})
	read(t, a.call(http.MethodGet, "/api/v1/storage", nil, nil, http.StatusOK), &repositories)
	if len(repositories) != 1 || repositories[0].Status != "needs_attention" || repositories[0].Capabilities.VMDisk || repositories[0].Access.Writable || len(repositories[0].ZFSHostAccess) != 0 {
		t.Fatalf("stale ZFS mirror remained eligible after Core stopped reporting storage: %+v", repositories)
	}
	priorOperation := repositories[0].OperationID
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 4, Inventory: &protocol.Inventory{
		Managed: &protocol.ManagedState{Membership: &membership, Storage: []protocol.StorageRegistration{storage}},
		Checks:  []protocol.Check{{Name: "managed-journal", Status: "healthy", ObservedAt: time.Now().UTC()}},
	}})
	read(t, a.call(http.MethodGet, "/api/v1/storage", nil, nil, http.StatusOK), &repositories)
	if len(repositories) != 1 || repositories[0].Status != "succeeded" || !repositories[0].Capabilities.VMDisk || repositories[0].OperationID != priorOperation {
		t.Fatalf("Core re-registration did not restore the retained ZFS projection: %+v", repositories)
	}
}

func TestFreshControllerAdoptsCoreResolvedRemoteStorage(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(host.HostID)
	storages := []protocol.StorageRegistration{
		{ID: "nfs-repository", Name: "NFS", Kind: protocol.StorageKindNFS, Path: "/var/lib/nex/storage/nfs-repository", Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/vms"}}, Identity: protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/vms", FilesystemID: "nfs-fsid"}}, Generation: 1, Capabilities: protocol.StorageCapabilities{VMDisk: true}, Access: protocol.StorageAccess{Status: "ready", Readable: true, Writable: true}},
		{ID: "smb-repository", Name: "SMB", Kind: protocol.StorageKindSMB, Path: "/var/lib/nex/storage/smb-repository", Source: protocol.StorageSource{SMB: &protocol.SMBStorageSource{Server: "smb.example.test", Share: "vms"}}, Identity: protocol.StorageIdentity{SMB: &protocol.SMBStorageIdentity{Server: "smb.example.test", Share: "vms", FilesystemID: "smb-fsid"}}, Generation: 1, Capabilities: protocol.StorageCapabilities{VMDisk: true}, Access: protocol.StorageAccess{Status: "ready", Readable: true, Writable: true}},
		{ID: "iscsi-repository", Name: "iSCSI", Kind: protocol.StorageKindISCSI, Path: "/dev/nex_0123456789abcdef0123456789abcdef", Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: "iscsi.example.test", TargetIQN: "iqn.2026-01.example:vm", WWID: "3600508b400105e210000900000490000", Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: "nex_0123456789abcdef0123456789abcdef"}}, Identity: protocol.StorageIdentity{ISCSI: &protocol.ISCSIStorageIdentity{TargetIQN: "iqn.2026-01.example:vm", WWID: "3600508b400105e210000900000490000", VolumeGroupUUID: "observed-vg-uuid"}}, Generation: 1, Capabilities: protocol.StorageCapabilities{VMDisk: true, Thick: true}, Access: protocol.StorageAccess{Status: "ready", Readable: true, Writable: true}},
	}
	a.report(certificate(t, host.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Storage: storages}}})
	var got []protocol.StorageRegistration
	read(t, a.call("GET", "/api/v1/storage", nil, nil, http.StatusOK), &got)
	if len(got) != len(storages) {
		t.Fatalf("fresh adoption lost remote repositories: %+v", got)
	}
	for _, storage := range got {
		if storage.ClusterID != cluster || storage.HostID != host.HostID || storage.ID == "" || storage.Path == "" || storage.Generation != 1 || !storage.Access.Writable {
			t.Fatalf("invalid adopted repository %+v", storage)
		}
	}
}

// ZFS provisioning is an administrator mutation over selected disks: it needs a session and
// CSRF token, and every selected host must be one Core can actually do the work on.
func TestZFSProvisionRefusesUnauthorizedAndUnusableSelectedHosts(t *testing.T) {
	a := newClient(t)
	site := a.site()
	master := a.enroll(a.token(site, ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	caps := []string{}
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Capabilities: caps})
	host := func(id string) protocol.ZFSProvisionHost {
		return protocol.ZFSProvisionHost{HostID: id, Layout: "single", Devices: []protocol.ZFSProvisionDevice{{ByID: "/dev/disk/by-id/scsi-auth", Serial: "auth-serial", Fingerprint: strings.Repeat("d", 64), SizeBytes: 1 << 30}}}
	}
	body := zfsProvisionAPIRequest{RequestID: "zfs-auth", Name: "Fast disks", ClusterID: cluster, Scope: "host", Hosts: []protocol.ZFSProvisionHost{host(master.HostID)}}
	cookie, csrf := a.cookie, a.csrf
	a.cookie = nil
	a.call(http.MethodPost, "/api/v1/storage/zfs/provision", body, nil, http.StatusUnauthorized)
	a.cookie, a.csrf = cookie, ""
	a.call(http.MethodPost, "/api/v1/storage/zfs/provision", body, nil, http.StatusForbidden)
	a.csrf = csrf
	// A member of this cluster that Core has not reported is neither fresh nor known to
	// support provisioning: refuse the request instead of queueing work for it.
	const member = "zfs-unreported-member"
	if _, err := a.c.db.Exec("INSERT INTO hosts(id,cluster_id,hostname) VALUES(?,?,?)", member, cluster, "member"); err != nil {
		t.Fatal(err)
	}
	stale := body
	stale.RequestID, stale.Scope, stale.Hosts = "zfs-stale-member", "cluster", []protocol.ZFSProvisionHost{host(master.HostID), host(member)}
	a.call(http.MethodPost, "/api/v1/storage/zfs/provision", stale, nil, http.StatusConflict)
	// A host of another cluster is never a selectable target of this cluster's request.
	foreign := a.enroll(a.token(site, ""), csr(t))
	a.report(certificate(t, foreign.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Capabilities: caps})
	crossCluster := body
	crossCluster.RequestID, crossCluster.Scope, crossCluster.Hosts = "zfs-cross-cluster", "cluster", []protocol.ZFSProvisionHost{host(master.HostID), host(foreign.HostID)}
	a.call(http.MethodPost, "/api/v1/storage/zfs/provision", crossCluster, nil, http.StatusConflict)
	// The request that names only usable hosts still reaches Core.
	a.call(http.MethodPost, "/api/v1/storage/zfs/provision", body, nil, http.StatusAccepted)
}

func TestISCSIInitializationIsForwardedOnlyToCapableCore(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(host.HostID)
	cert := certificate(t, host.CertificatePEM)
	report := func(sequence uint64, capabilities ...string) protocol.ReportResponse {
		return a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: sequence,
			Capabilities: append([]string{}, capabilities...),
			Inventory:    &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{}}})
	}
	report(1)
	wwid := "3600508b400105e210000900000490000"
	req := storageRegisterRequest{RequestID: "iscsi-initialize", ClusterID: cluster, HostID: host.HostID, Name: "SAN", Kind: protocol.StorageKindISCSI,
		Source:         protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: "san.example.test", TargetIQN: "iqn.2026-01.example:vm", LUN: 1, WWID: wwid, Mode: protocol.ISCSIModeSharedLVM}},
		Initialization: &protocol.StorageInitializationRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "INITIALIZE " + wwid}}
	(&testClient{t: t, c: a.c}).call("POST", "/api/v1/storage", req, nil, http.StatusUnauthorized)
	csrf := a.csrf
	a.csrf = ""
	a.call("POST", "/api/v1/storage", req, nil, http.StatusForbidden)
	a.csrf = csrf
	a.call("POST", "/api/v1/storage", req, nil, http.StatusConflict)
	report(2, protocol.ISCSIInitializeCapability, protocol.ISCSISharedLVMCapability)
	for name, change := range map[string]func(*storageRegisterRequest){
		"wrong-confirmation": func(r *storageRegisterRequest) { r.Initialization.Confirmation = "INITIALIZE other" },
		"no-size":            func(r *storageRegisterRequest) { r.Initialization.ExpectedSizeBytes = 0 },
		"caller-vg": func(r *storageRegisterRequest) {
			r.Source.ISCSI.VolumeGroup = "nex_0123456789abcdef0123456789abcdef"
		},
		"missing-mode":   func(r *storageRegisterRequest) { r.Source.ISCSI.Mode = "" },
		"exclusive-mode": func(r *storageRegisterRequest) { r.Source.ISCSI.Mode = "exclusive" },
		"credentials": func(r *storageRegisterRequest) {
			r.CredentialReceipt, r.CredentialRequestID = "receipt-1", r.RequestID
		},
	} {
		bad := req
		source, initialization := *req.Source.ISCSI, *req.Initialization
		bad.RequestID, bad.Source.ISCSI, bad.Initialization = "bad-"+name, &source, &initialization
		change(&bad)
		a.call("POST", "/api/v1/storage", bad, nil, http.StatusBadRequest)
	}
	// Initialization is mandatory; this request cannot become a nondestructive filesystem registration.
	plain := req
	plain.RequestID, plain.Initialization = "iscsi-plain", nil
	a.call("POST", "/api/v1/storage", plain, nil, http.StatusBadRequest)

	var pending protocol.StorageRegistration
	read(t, a.call("POST", "/api/v1/storage", req, nil, http.StatusCreated), &pending)
	commands := report(3, protocol.ISCSIInitializeCapability, protocol.ISCSISharedLVMCapability)
	if len(commands.Commands) != 1 || commands.Commands[0].StorageInitialization == nil || *commands.Commands[0].StorageInitialization != *req.Initialization || commands.Commands[0].Storage.Source.ISCSI.VolumeGroup != "" {
		t.Fatalf("initialization was not forwarded unchanged: %#v", commands.Commands)
	}
	var replay protocol.StorageRegistration
	read(t, a.call("POST", "/api/v1/storage", req, nil, http.StatusOK), &replay)
	if replay.OperationID != pending.OperationID {
		t.Fatalf("retried initialization was not the same operation: %+v", replay)
	}
	// The same request_id with a different initialization is a conflict, never a second format.
	changed := req
	initialization := *req.Initialization
	initialization.ExpectedSizeBytes++
	changed.Initialization = &initialization
	a.call("POST", "/api/v1/storage", changed, nil, http.StatusConflict)
	// A definitive Core refusal remains terminal for this request. Replaying it cannot format again.
	a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 4,
		Capabilities: []string{protocol.ISCSIInitializeCapability, protocol.ISCSISharedLVMCapability},
		Results:      []protocol.Result{{OperationID: pending.OperationID, Status: "failed", Error: "selected LUN is in use"}}})
	read(t, a.call("POST", "/api/v1/storage", req, nil, http.StatusOK), &replay)
	if replay.Status != "failed" || replay.OperationID != pending.OperationID || replay.Error != "selected LUN is in use" {
		t.Fatalf("definitive initialization refusal was not retained: %+v", replay)
	}
	if next := report(5, protocol.ISCSIInitializeCapability, protocol.ISCSISharedLVMCapability); len(next.Commands) != 0 {
		t.Fatalf("replay redelivered a refused initialization: %+v", next.Commands)
	}
}

func TestMediaRejectsRepositoryWithoutCoreISOWriteAccess(t *testing.T) {
	l := newManagedLab(t)
	var raw string
	if err := l.a.c.db.QueryRow("SELECT command FROM managed_resources WHERE id=?", l.storage).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var cmd protocol.Command
	if err := json.Unmarshal([]byte(raw), &cmd); err != nil {
		t.Fatal(err)
	}
	cmd.Storage.Kind = "local"
	cmd.Storage.Capabilities = protocol.StorageCapabilities{VMDisk: true, ISO: true}
	cmd.Storage.Access = protocol.StorageAccess{Readable: true, Writable: true}
	iso := make([]byte, 32774)
	copy(iso[32769:], "CD001")
	upload := "/api/v1/media?storage_id=" + l.storage + "&name=guest.iso&request_id=storage-iso-upload"
	download := mediaDownloadRequest{RequestID: "storage-iso-download", StorageID: l.storage, Name: "guest.iso", URL: "https://example.com/guest.iso"}
	for _, field := range []string{"readable", "writable", "iso", "detached"} {
		s := *cmd.Storage
		switch field {
		case "readable":
			s.Access.Readable = false
		case "writable":
			s.Access.Writable = false
		case "iso":
			s.Capabilities.ISO = false
		case "detached":
			s.Tombstone = true
		}
		changed := cmd
		changed.Storage = &s
		b, err := json.Marshal(changed)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := l.a.c.db.Exec("UPDATE managed_resources SET command=? WHERE id=?", string(b), l.storage); err != nil {
			t.Fatal(err)
		}
		l.a.call("POST", upload, string(iso), nil, 409)
		l.a.call("POST", "/api/v1/media/download", download, nil, 409)
	}
	b, _ := json.Marshal(cmd)
	if _, err := l.a.c.db.Exec("UPDATE managed_resources SET command=? WHERE id=?", string(b), l.storage); err != nil {
		t.Fatal(err)
	}
	l.a.call("POST", upload, string(iso), nil, 201)
	l.a.call("POST", "/api/v1/media/download", download, nil, 201)
}

func TestReportOffersCredentialsToTheirHost(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	if _, err := a.c.credentials.offer(storageCredentialRequest{RequestID: "credential-1", RegistrationRequestID: "register-1", ClusterID: host.ClusterID, HostID: host.HostID, Credentials: protocol.StorageCredentials{Secret: "test-secret"}}); err != nil {
		t.Fatal(err)
	}
	report := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 2})
	if len(report.CredentialOffers) != 1 || report.CredentialOffers[0].RequestID != "credential-1" {
		t.Fatalf("credential offer missing from the host's report: %+v", report.CredentialOffers)
	}
}

func TestReportAcceptsNamelessStorageTombstone(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	a.report(certificate(t, host.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Storage: []protocol.StorageRegistration{{ID: "repo-1", ClusterID: host.ClusterID, HostID: host.HostID, Generation: 2, Tombstone: true}}}}})
}
