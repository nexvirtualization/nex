// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const importWWID = "3600508b400105e210000900000490000"
const importVolumeGroup = "nex_0123456789abcdef0123456789abcdef"

func importCapabilities() []string {
	return []string{protocol.ISCSISharedLVMCapability}
}

// Import attaches the volume group already on the LUN, so the Controller relays it only to a
// cluster master that understands it, never alongside an initialization, and only as confirmed.
func TestISCSIImportIsRelayedUnchangedToACapableClusterMaster(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(host.HostID)
	cert := certificate(t, host.CertificatePEM)
	report := func(sequence uint64, capabilities []string) protocol.ReportResponse {
		return a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: sequence, Capabilities: capabilities,
			Inventory: &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{}}})
	}
	report(1, importCapabilities())
	req := storageRegisterRequest{RequestID: "import-lun", ClusterID: cluster, HostID: host.HostID, Name: "SAN", Kind: protocol.StorageKindISCSI,
		Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: "san.example.test", TargetIQN: "iqn.2026-01.test:shared", LUN: 1,
			WWID: importWWID, Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: importVolumeGroup}},
		Import: &protocol.StorageImportRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "IMPORT " + importWWID}}

	wrong := req
	wrong.RequestID, wrong.Import = "import-wrong-confirmation", &protocol.StorageImportRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "INITIALIZE " + importWWID}
	a.call(http.MethodPost, "/api/v1/storage", wrong, nil, http.StatusBadRequest)
	both := req
	both.RequestID, both.Initialization = "import-and-initialize", &protocol.StorageInitializationRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "INITIALIZE " + importWWID}
	a.call(http.MethodPost, "/api/v1/storage", both, nil, http.StatusBadRequest)

	report(2, importCapabilities())

	if _, err := a.c.db.Exec("UPDATE clusters SET master_host_id='another-host' WHERE id=?", cluster); err != nil {
		t.Fatal(err)
	}
	member := req
	member.RequestID = "import-on-member"
	a.call(http.MethodPost, "/api/v1/storage", member, nil, http.StatusConflict)
	if _, err := a.c.db.Exec("UPDATE clusters SET master_host_id=? WHERE id=?", host.HostID, cluster); err != nil {
		t.Fatal(err)
	}

	var created, replayed protocol.StorageRegistration
	read(t, a.call(http.MethodPost, "/api/v1/storage", req, nil, http.StatusCreated), &created)
	read(t, a.call(http.MethodPost, "/api/v1/storage", req, nil, http.StatusOK), &replayed)
	if created.OperationID == "" || replayed.OperationID != created.OperationID {
		t.Fatalf("replay did not return the same operation: %+v, %+v", created, replayed)
	}
	changed := req
	changed.Import = &protocol.StorageImportRequest{ExpectedSizeBytes: 2 << 40, Confirmation: "IMPORT " + importWWID}
	a.call(http.MethodPost, "/api/v1/storage", changed, nil, http.StatusConflict)

	commands := report(3, importCapabilities()).Commands
	if len(commands) != 1 || commands[0].OperationID != created.OperationID || commands[0].StorageInitialization != nil ||
		commands[0].StorageImport == nil || *commands[0].StorageImport != *req.Import ||
		commands[0].Storage == nil || !reflect.DeepEqual(*commands[0].Storage.Source.ISCSI, *req.Source.ISCSI) {
		t.Fatalf("import was not forwarded unchanged: %#v", commands)
	}
}

func TestStorageImportVMsTargetsTheClusterMasterRepository(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(host.HostID)
	cert := certificate(t, host.CertificatePEM)
	manifest := &protocol.StorageRecoveryManifest{WrittenAt: time.Date(2026, 10, 21, 9, 30, 0, 0, time.UTC), VMs: 2,
		Pending: []protocol.StorageImportPendingVM{{VMID: "vm-1", Name: "web", Error: "network Guests has no match in this cluster",
			Networks: []protocol.StorageImportNetwork{{ID: "old-net", Name: "Guests", Kind: "vlan", VLAN: 20}}}}}
	shared := protocol.StorageRegistration{ID: "shared-repo", ClusterID: cluster, HostID: host.HostID, Name: "SAN", Kind: protocol.StorageKindISCSI, Generation: 1,
		Path: "/dev/" + importVolumeGroup, RecoveryManifest: manifest,
		Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: "san.example.test", TargetIQN: "iqn.2026-01.test:shared",
			LUN: 1, WWID: importWWID, Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: importVolumeGroup}}}
	nfs := protocol.StorageRegistration{ID: "cluster-nfs", ClusterID: cluster, HostID: host.HostID, Name: "Cluster NFS", Kind: protocol.StorageKindNFS, Generation: 1,
		Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/guests"}}}
	report := func(sequence uint64, capabilities []string) protocol.ReportResponse {
		return a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: sequence, Capabilities: capabilities,
			Inventory: &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{Storage: []protocol.StorageRegistration{shared, nfs}}}})
	}
	report(1, importCapabilities())

	// The master's manifest observation reaches the listing as reported.
	var listed []protocol.StorageRegistration
	read(t, a.call(http.MethodGet, "/api/v1/storage", nil, nil, http.StatusOK), &listed)
	found := false
	for _, s := range listed {
		if s.ID == shared.ID {
			found = true
			if !reflect.DeepEqual(s.RecoveryManifest, manifest) {
				t.Fatalf("recovery manifest changed on its way to the listing: %+v", s.RecoveryManifest)
			}
		}
	}
	if !found {
		t.Fatalf("shared repository not listed: %+v", listed)
	}

	body := storageImportVMsAPIRequest{RequestID: "import-vms", ClusterID: cluster, NetworkMap: map[string]string{"old-net": "new-net"}}
	path := "/api/v1/storage/" + shared.ID + "/import-vms"
	report(2, importCapabilities())

	unknown := body
	unknown.RequestID = "import-vms-unknown"
	a.call(http.MethodPost, "/api/v1/storage/missing-repo/import-vms", unknown, nil, http.StatusNotFound)
	invalid := body
	invalid.RequestID, invalid.NetworkMap = "import-vms-invalid", map[string]string{"old-net": "not a network"}
	a.call(http.MethodPost, path, invalid, nil, http.StatusBadRequest)

	anonymous := &testClient{t: t, c: a.c}
	anonymous.call(http.MethodPost, path, body, nil, http.StatusUnauthorized)
	forged := &testClient{t: t, c: a.c, cookie: a.cookie}
	forged.call(http.MethodPost, path, body, nil, http.StatusForbidden)

	var accepted, replayed struct {
		Operation protocol.Operation `json:"operation"`
	}
	read(t, a.call(http.MethodPost, path, body, nil, http.StatusAccepted), &accepted)
	read(t, a.call(http.MethodPost, path, body, nil, http.StatusOK), &replayed)
	if accepted.Operation.ID == "" || replayed.Operation.ID != accepted.Operation.ID || accepted.Operation.HostID != host.HostID {
		t.Fatalf("import-vms replay or target changed: %+v, %+v", accepted, replayed)
	}
	// The same request ID for another repository or map is a conflict, not a replay.
	a.call(http.MethodPost, "/api/v1/storage/"+nfs.ID+"/import-vms", body, nil, http.StatusConflict)
	remapped := body
	remapped.NetworkMap = map[string]string{"old-net": "other-net"}
	a.call(http.MethodPost, path, remapped, nil, http.StatusConflict)

	commands := report(3, importCapabilities()).Commands
	if len(commands) != 1 || commands[0].Kind != "storage-import-vms" || commands[0].OperationID != accepted.Operation.ID ||
		commands[0].StorageImportVMs == nil || commands[0].StorageImportVMs.StorageID != shared.ID ||
		!reflect.DeepEqual(commands[0].StorageImportVMs.NetworkMap, body.NetworkMap) {
		raw, _ := json.Marshal(commands)
		t.Fatalf("import-vms was not queued to the master with its map: %s", raw)
	}
}

// Placement, accepted unrecorded volumes and snapshot settlements reach the master unchanged
// and belong to the request's replay fingerprint. The master's
// recovery report reaches the listing as reported.
func TestStorageImportVMsRelaysPlacementToARecoveryCapableMaster(t *testing.T) {
	const vm = "11111111-1111-4111-8111-111111111111"
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(host.HostID)
	cert := certificate(t, host.CertificatePEM)
	manifest := &protocol.StorageRecoveryManifest{VMs: 1, Pending: []protocol.StorageImportPendingVM{{VMID: vm, Name: "db",
		LastHostHostname: "core-2", SameHostnameHostID: host.HostID, UnrecordedVolumes: []string{"nex-" + vm + "-scratch"}, NeedsSnapshotSettlement: true,
		MissingRepositories: []protocol.StorageImportRepository{{ID: "logs-repo", Name: "Logs LUN", VolumeGroup: importVolumeGroup}}}}}
	shared := protocol.StorageRegistration{ID: "shared-repo", ClusterID: cluster, HostID: host.HostID, Name: "SAN", Kind: protocol.StorageKindISCSI, Generation: 1,
		Path: "/dev/" + importVolumeGroup, RecoveryManifest: manifest,
		Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: "san.example.test", TargetIQN: "iqn.2026-01.test:shared",
			LUN: 1, WWID: importWWID, Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: importVolumeGroup}}}
	report := func(sequence uint64, capabilities []string) protocol.ReportResponse {
		return a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: sequence, Capabilities: capabilities,
			Inventory: &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{Storage: []protocol.StorageRegistration{shared}}}})
	}
	report(1, importCapabilities())

	var listed []protocol.StorageRegistration
	read(t, a.call(http.MethodGet, "/api/v1/storage", nil, nil, http.StatusOK), &listed)
	if !slices.ContainsFunc(listed, func(s protocol.StorageRegistration) bool { return reflect.DeepEqual(s.RecoveryManifest, manifest) }) {
		t.Fatalf("recovery report changed on its way to the listing: %+v", listed)
	}
	// This record was never written: the zero time is left out, not sent as year 1.
	if body := a.call(http.MethodGet, "/api/v1/storage", nil, nil, http.StatusOK).Body.String(); !strings.Contains(body, `"recovery_manifest"`) || strings.Contains(body, "written_at") {
		t.Fatalf("unwritten record: %s", body)
	}

	path := "/api/v1/storage/" + shared.ID + "/import-vms"
	body := storageImportVMsAPIRequest{RequestID: "import-vms-manual", ClusterID: cluster, Placement: protocol.StorageImportManual,
		HostMap: map[string]string{vm: host.HostID}, AllowUnrecordedVolumes: []string{vm}, SnapshotSettlements: map[string]string{vm: protocol.SnapshotSettlePivoted}}
	for _, invalid := range []storageImportVMsAPIRequest{
		{RequestID: "import-vms-no-hosts", ClusterID: cluster, Placement: protocol.StorageImportManual},
		{RequestID: "import-vms-unknown-mode", ClusterID: cluster, Placement: "pack"},
		{RequestID: "import-vms-bad-vm", ClusterID: cluster, AllowUnrecordedVolumes: []string{"db"}},
		{RequestID: "import-vms-bad-settlement", ClusterID: cluster, SnapshotSettlements: map[string]string{vm: "discard"}},
	} {
		a.call(http.MethodPost, path, invalid, nil, http.StatusBadRequest)
	}
	report(2, importCapabilities())

	var accepted, replayed struct {
		Operation protocol.Operation `json:"operation"`
	}
	read(t, a.call(http.MethodPost, path, body, nil, http.StatusAccepted), &accepted)
	read(t, a.call(http.MethodPost, path, body, nil, http.StatusOK), &replayed)
	if accepted.Operation.ID == "" || replayed.Operation.ID != accepted.Operation.ID {
		t.Fatalf("import-vms replay changed: %+v, %+v", accepted, replayed)
	}
	moved := body
	moved.HostMap = map[string]string{vm: "another-host"}
	a.call(http.MethodPost, path, moved, nil, http.StatusConflict)
	refused := body
	refused.AllowUnrecordedVolumes = nil
	a.call(http.MethodPost, path, refused, nil, http.StatusConflict)
	spread := body
	spread.Placement = protocol.StorageImportSpread
	a.call(http.MethodPost, path, spread, nil, http.StatusConflict)
	resettled := body
	resettled.SnapshotSettlements = map[string]string{vm: protocol.SnapshotSettleNotPivoted}
	a.call(http.MethodPost, path, resettled, nil, http.StatusConflict)

	commands := report(3, importCapabilities()).Commands
	want := protocol.StorageImportVMsRequest{StorageID: shared.ID, Placement: body.Placement, HostMap: body.HostMap, AllowUnrecordedVolumes: body.AllowUnrecordedVolumes, SnapshotSettlements: body.SnapshotSettlements}
	if len(commands) != 1 || commands[0].OperationID != accepted.Operation.ID || commands[0].StorageImportVMs == nil || !reflect.DeepEqual(*commands[0].StorageImportVMs, want) {
		raw, _ := json.Marshal(commands)
		t.Fatalf("placement was not relayed unchanged: %s", raw)
	}
}

// An imported repository keeps the ID its recovery manifest recorded, so a second cluster can
// import a LUN this Controller still projects under the cluster that held it first. The first
// cluster's projection stays with it, however often either cluster reports, and the importing
// cluster's operation says why it did not complete.
func TestImportedStorageIDHeldByAnotherClusterIsNotReHomed(t *testing.T) {
	a := newClient(t)
	site := a.site()
	first := a.enroll(a.token(site, ""), csr(t))
	second := a.enroll(a.token(site, ""), csr(t))
	firstCluster, secondCluster := a.clusterOf(first.HostID), a.clusterOf(second.HostID)
	if firstCluster == secondCluster {
		t.Fatal("hosts share a cluster")
	}
	repository := func(cluster, host, operation string) protocol.StorageRegistration {
		return protocol.StorageRegistration{ID: "shared-repo", ClusterID: cluster, HostID: host, Name: "SAN", Kind: protocol.StorageKindISCSI, Generation: 1,
			Path: "/dev/" + importVolumeGroup, OperationID: operation,
			Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: "san.example.test", TargetIQN: "iqn.2026-01.test:shared",
				LUN: 1, WWID: importWWID, Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: importVolumeGroup}}}
	}
	sequence := map[string]uint64{}
	var results []protocol.Result
	var outcomes []protocol.ManagedOutcome
	report := func(host protocol.EnrollResponse, storage ...protocol.StorageRegistration) {
		sequence[host.HostID]++
		var reportedResults []protocol.Result
		var reportedOutcomes []protocol.ManagedOutcome
		if host.HostID == second.HostID {
			reportedResults, reportedOutcomes = results, outcomes
		}
		a.report(certificate(t, host.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: sequence[host.HostID],
			Capabilities: importCapabilities(),
			Inventory:    &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{Storage: storage, Outcomes: reportedOutcomes}}, Results: reportedResults})
	}
	owner := func() string {
		var cluster string
		if err := a.c.db.QueryRow("SELECT cluster_id FROM managed_resources WHERE id='shared-repo' AND kind='storage-register'").Scan(&cluster); err != nil {
			t.Fatal(err)
		}
		return cluster
	}
	report(first, repository(firstCluster, first.HostID, ""))
	if owner() != firstCluster {
		t.Fatalf("first cluster's repository is projected under %q", owner())
	}

	report(second)
	var created protocol.StorageRegistration
	read(t, a.call(http.MethodPost, "/api/v1/storage", storageRegisterRequest{RequestID: "import-lun", ClusterID: secondCluster, HostID: second.HostID, Name: "SAN",
		Kind:   protocol.StorageKindISCSI,
		Source: repository(secondCluster, second.HostID, "").Source,
		Import: &protocol.StorageImportRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "IMPORT " + importWWID}}, nil, http.StatusCreated), &created)
	report(second) // Deliver the queued command before Core reports success.
	results = []protocol.Result{{OperationID: created.OperationID, Status: "succeeded"}}
	for _, retainedOutcome := range []bool{false, true, true} {
		if retainedOutcome {
			outcomes = []protocol.ManagedOutcome{{OperationID: created.OperationID, Kind: "storage-register", ID: "shared-repo", Status: "succeeded"}}
		}
		report(second, repository(secondCluster, second.HostID, created.OperationID))
		results = nil // Later reports retain only Core journal outcomes.
		if err := a.c.db.QueryRow("SELECT status,error FROM operations WHERE id=?", created.OperationID).Scan(&created.Status, &created.Error); err != nil {
			t.Fatal(err)
		}
		if created.Status != "needs_attention" || !strings.Contains(created.Error, "already registered in another cluster") {
			t.Fatalf("collision was lost after Core success: %+v", created)
		}
		report(first, repository(firstCluster, first.HostID, ""))
		if owner() != firstCluster {
			t.Fatalf("repository was re-homed to cluster %q", owner())
		}
	}
	// Command-journal fallback outcomes can omit the allocated repository ID.
	outcomes[0].ID = ""
	report(second)
	var status, message string
	if err := a.c.db.QueryRow("SELECT status,error FROM operations WHERE id=?", created.OperationID).Scan(&status, &message); err != nil {
		t.Fatal(err)
	}
	if status != "needs_attention" || message == "" {
		t.Fatalf("importing cluster's operation = %q %q", status, message)
	}
	if _, err := a.c.db.Exec("DELETE FROM managed_resources WHERE id='shared-repo' AND cluster_id=?", firstCluster); err != nil {
		t.Fatal(err)
	}
	report(second, repository(secondCluster, second.HostID, created.OperationID))
	if err := a.c.db.QueryRow("SELECT status,error FROM operations WHERE id=?", created.OperationID).Scan(&status, &message); err != nil {
		t.Fatal(err)
	}
	if owner() != secondCluster || status != "succeeded" || message != "" {
		t.Fatalf("resolved collision: owner=%q status=%q error=%q", owner(), status, message)
	}
}

// Importing an existing NFS export or SMB share is relayed unchanged to a cluster master that
// understands it, only with the typed server:export or //server/share confirmation, never with a
// LUN size or an initialization, and never to a member.
func TestFileStorageImportIsRelayedUnchangedToACapableClusterMaster(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(host.HostID)
	cert := certificate(t, host.CertificatePEM)
	report := func(sequence uint64, capabilities []string) protocol.ReportResponse {
		return a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: sequence, Capabilities: capabilities,
			Inventory: &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{}}})
	}
	report(1, importCapabilities())
	requests := []storageRegisterRequest{
		{RequestID: "import-nfs", ClusterID: cluster, HostID: host.HostID, Name: "NAS", Kind: protocol.StorageKindNFS,
			Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nas.example.test", Export: "/vms"}},
			Import: &protocol.StorageImportRequest{Confirmation: "IMPORT nas.example.test:/vms"}},
		{RequestID: "import-smb", ClusterID: cluster, HostID: host.HostID, Name: "Files", Kind: protocol.StorageKindSMB,
			Source: protocol.StorageSource{SMB: &protocol.SMBStorageSource{Server: "files.example.test", Share: "vms"}},
			Import: &protocol.StorageImportRequest{Confirmation: "IMPORT //files.example.test/vms"}},
	}
	for _, req := range requests {
		wrong := req
		wrong.RequestID, wrong.Import = req.RequestID+"-wrong", &protocol.StorageImportRequest{Confirmation: "IMPORT elsewhere.example.test:/other"}
		a.call(http.MethodPost, "/api/v1/storage", wrong, nil, http.StatusBadRequest)
		sized := req
		sized.RequestID, sized.Import = req.RequestID+"-sized", &protocol.StorageImportRequest{ExpectedSizeBytes: 1 << 40, Confirmation: req.Import.Confirmation}
		a.call(http.MethodPost, "/api/v1/storage", sized, nil, http.StatusBadRequest)
		both := req
		both.RequestID, both.Initialization = req.RequestID+"-both", &protocol.StorageInitializationRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "INITIALIZE x"}
		a.call(http.MethodPost, "/api/v1/storage", both, nil, http.StatusBadRequest)
	}
	report(2, importCapabilities())

	if _, err := a.c.db.Exec("UPDATE clusters SET master_host_id='another-host' WHERE id=?", cluster); err != nil {
		t.Fatal(err)
	}
	member := requests[0]
	member.RequestID = "import-on-member"
	a.call(http.MethodPost, "/api/v1/storage", member, nil, http.StatusConflict)
	if _, err := a.c.db.Exec("UPDATE clusters SET master_host_id=? WHERE id=?", host.HostID, cluster); err != nil {
		t.Fatal(err)
	}

	created := map[string]protocol.StorageRegistration{}
	for _, req := range requests {
		var first, replayed protocol.StorageRegistration
		read(t, a.call(http.MethodPost, "/api/v1/storage", req, nil, http.StatusCreated), &first)
		read(t, a.call(http.MethodPost, "/api/v1/storage", req, nil, http.StatusOK), &replayed)
		if first.OperationID == "" || replayed.OperationID != first.OperationID {
			t.Fatalf("replay did not return the same operation: %+v, %+v", first, replayed)
		}
		created[req.RequestID] = first
	}
	changed := requests[0]
	changed.Import = &protocol.StorageImportRequest{Confirmation: "IMPORT nas.example.test:/vms "}
	a.call(http.MethodPost, "/api/v1/storage", changed, nil, http.StatusBadRequest)

	commands := report(4, importCapabilities()).Commands
	if len(commands) != len(requests) {
		t.Fatalf("commands = %#v", commands)
	}
	for _, req := range requests {
		i := slices.IndexFunc(commands, func(c protocol.Command) bool { return c.OperationID == created[req.RequestID].OperationID })
		if i < 0 || commands[i].StorageInitialization != nil || commands[i].StorageImport == nil || *commands[i].StorageImport != *req.Import ||
			commands[i].Storage == nil || !reflect.DeepEqual(commands[i].Storage.Source, req.Source) || commands[i].Storage.Kind != req.Kind {
			t.Fatalf("%s was not forwarded unchanged: %#v", req.RequestID, commands)
		}
	}
}

// The VMs a share's recovery record lists are imported by the cluster master like those on a LUN:
// only a master that offers storage-file-recovery-v1 is asked, and its report reaches the listing.
func TestStorageImportVMsTargetsAnNFSRepositoryOfAFileRecoveryMaster(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(host.HostID)
	cert := certificate(t, host.CertificatePEM)
	manifest := &protocol.StorageRecoveryManifest{WrittenAt: time.Date(2026, 10, 29, 9, 30, 0, 0, time.UTC), VMs: 1,
		Pending: []protocol.StorageImportPendingVM{{VMID: "vm-1", Name: "web", LastHostHostname: "alpha",
			MissingRepositories: []protocol.StorageImportRepository{{ID: "other-share", Name: "Backups", Kind: protocol.StorageKindSMB, Location: "//files.example.test/vms"}}}}}
	nfs := protocol.StorageRegistration{ID: "cluster-nfs", ClusterID: cluster, HostID: host.HostID, Name: "NAS", Kind: protocol.StorageKindNFS, Generation: 1,
		Path: "/var/lib/nex/storage/cluster-nfs", RecoveryManifest: manifest,
		Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nas.example.test", Export: "/vms"}}}
	report := func(sequence uint64, capabilities []string) protocol.ReportResponse {
		return a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: sequence, Capabilities: capabilities,
			Inventory: &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{Storage: []protocol.StorageRegistration{nfs}}}})
	}
	report(1, importCapabilities())
	var listed []protocol.StorageRegistration
	read(t, a.call(http.MethodGet, "/api/v1/storage", nil, nil, http.StatusOK), &listed)
	if i := slices.IndexFunc(listed, func(s protocol.StorageRegistration) bool { return s.ID == nfs.ID }); i < 0 || !reflect.DeepEqual(listed[i].RecoveryManifest, manifest) {
		t.Fatalf("recovery record changed on its way to the listing: %+v", listed)
	}

	body := storageImportVMsAPIRequest{RequestID: "import-nfs-vms", ClusterID: cluster, NetworkMap: map[string]string{"old-net": "new-net"}}
	path := "/api/v1/storage/" + nfs.ID + "/import-vms"
	report(2, importCapabilities())

	var accepted, replayed struct {
		Operation protocol.Operation `json:"operation"`
	}
	read(t, a.call(http.MethodPost, path, body, nil, http.StatusAccepted), &accepted)
	read(t, a.call(http.MethodPost, path, body, nil, http.StatusOK), &replayed)
	if accepted.Operation.ID == "" || replayed.Operation.ID != accepted.Operation.ID || accepted.Operation.HostID != host.HostID {
		t.Fatalf("import-vms replay or target changed: %+v, %+v", accepted, replayed)
	}
	placed := body
	placed.RequestID, placed.Placement = "import-nfs-vms-placed", protocol.StorageImportSameHostname
	read(t, a.call(http.MethodPost, path, placed, nil, http.StatusAccepted), &accepted)

	commands := report(4, importCapabilities()).Commands
	if len(commands) != 2 || commands[0].Kind != "storage-import-vms" || commands[0].StorageImportVMs == nil || commands[0].StorageImportVMs.StorageID != nfs.ID ||
		!reflect.DeepEqual(commands[0].StorageImportVMs.NetworkMap, body.NetworkMap) || commands[1].StorageImportVMs == nil || commands[1].StorageImportVMs.Placement != protocol.StorageImportSameHostname {
		raw, _ := json.Marshal(commands)
		t.Fatalf("import-vms was not queued to the master with its request: %s", raw)
	}
}

// A share imported again keeps its recorded repository ID, so Core reports two succeeded
// registrations of that ID and a projection without an operation ID. The Controller lists the
// repository under its ID, detaches it, and keeps no row once Core stops reporting it.
func TestReimportedRepositoryIsListedUnderItsID(t *testing.T) {
	l := newManagedLab(t)
	const id = "reimported-nfs"
	source := protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/again"}}
	register := func(request string) string {
		body := storageRegisterRequest{RequestID: request, ClusterID: l.cluster, HostID: l.host.HostID, Name: "Again", Kind: protocol.StorageKindNFS, Source: source}
		l.a.call("POST", "/api/v1/storage", body, nil, 201)
		cmds := reportCurrent(l, nil).Commands
		if len(cmds) != 1 || cmds[0].Storage == nil {
			t.Fatalf("registration not dispatched: %+v", cmds)
		}
		return cmds[0].OperationID
	}
	repository := protocol.StorageRegistration{ID: id, ClusterID: l.cluster, HostID: l.host.HostID, Name: "Again", Kind: protocol.StorageKindNFS, Generation: 1, Source: source}
	tombstone := protocol.StorageRegistration{ID: id, ClusterID: l.cluster, HostID: l.host.HostID, Tombstone: true}
	report := func(storage []protocol.StorageRegistration, registrations []string, results ...protocol.Result) {
		reportCurrent(l, func(m *protocol.ManagedState) {
			m.Storage = append(m.Storage, storage...)
			for _, op := range registrations {
				m.Outcomes = append(m.Outcomes, protocol.ManagedOutcome{OperationID: op, Kind: "storage-register", ID: id, Name: "Again", Status: "succeeded"})
			}
		}, results...)
	}
	first := register("again-1")
	report([]protocol.StorageRegistration{repository}, []string{first}, protocol.Result{OperationID: first, Status: "succeeded"})
	if !hasStorage(l, id) {
		t.Fatalf("the first registration is not listed: %+v", storageRows(l))
	}
	report([]protocol.StorageRegistration{tombstone}, []string{first})
	second := register("again-2")
	// Core's projection carries no operation ID and may still list the earlier detach after the
	// live repository, and its journal may list the earlier registration of the same ID last.
	report([]protocol.StorageRegistration{repository, tombstone}, []string{second, first}, protocol.Result{OperationID: second, Status: "succeeded"})
	rows := 0
	for _, row := range storageRows(l) {
		if row.Name == "Again" {
			rows++
			if row.ID != id {
				t.Fatalf("listed without its repository ID: %+v", row)
			}
		}
	}
	if rows != 1 {
		t.Fatalf("%d rows for the repository: %+v", rows, storageRows(l))
	}
	l.a.call("POST", "/api/v1/storage/"+id+"/detach", storageLifecycleAPIRequest{RequestID: "again-detach", ClusterID: l.cluster, HostID: l.host.HostID, ExpectedGeneration: 1}, nil, http.StatusAccepted)
	report([]protocol.StorageRegistration{tombstone}, []string{second, first})
	for _, row := range storageRows(l) {
		if row.Name == "Again" {
			t.Fatalf("a repository Core no longer reports is listed: %+v", row)
		}
	}
}

// A local filesystem or ZFS pool is imported on the host its disks are attached to, which may be a
// member: the Controller relays the confirmed form unchanged to that host.
func TestLocalAndZFSStorageImportsRunOnTheirOwnHost(t *testing.T) {
	const uuid = "3f1c2b4a-8d7e-4f6a-9b5c-1e2d3c4b5a69"
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(host.HostID)
	cert := certificate(t, host.CertificatePEM)
	report := func(sequence uint64) protocol.ReportResponse {
		return a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: sequence, Inventory: &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{}}})
	}
	report(1)
	if _, err := a.c.db.Exec("UPDATE clusters SET master_host_id='another-host' WHERE id=?", cluster); err != nil {
		t.Fatal(err)
	}
	requests := []storageRegisterRequest{
		{RequestID: "import-pool", ClusterID: cluster, HostID: host.HostID, Name: "Tank", Kind: protocol.StorageKindZFS,
			Source: protocol.StorageSource{ZFS: &protocol.ZFSStorageSource{Pool: "tank"}},
			Import: &protocol.StorageImportRequest{Confirmation: "IMPORT tank", FormerHostPoweredOff: true}},
		{RequestID: "import-filesystem", ClusterID: cluster, HostID: host.HostID, Name: "Data disk", Kind: protocol.StorageKindLocal,
			Import: &protocol.StorageImportRequest{Confirmation: "IMPORT " + uuid, FilesystemUUID: uuid}},
		{RequestID: "import-directory", ClusterID: cluster, HostID: host.HostID, Name: "Data", Kind: protocol.StorageKindLocal, Path: "/srv/vms",
			Import: &protocol.StorageImportRequest{Confirmation: "IMPORT /srv/vms"}},
	}
	wrong := requests[1]
	wrong.RequestID, wrong.Import = "import-filesystem-wrong", &protocol.StorageImportRequest{Confirmation: "IMPORT /srv/vms", FilesystemUUID: uuid}
	a.call(http.MethodPost, "/api/v1/storage", wrong, nil, http.StatusBadRequest)
	created := map[string]string{}
	for _, req := range requests {
		var registered protocol.StorageRegistration
		read(t, a.call(http.MethodPost, "/api/v1/storage", req, nil, http.StatusCreated), &registered)
		created[registered.OperationID] = req.RequestID
	}
	commands := report(2).Commands
	if len(commands) != len(requests) {
		t.Fatalf("commands = %#v", commands)
	}
	for _, c := range commands {
		i := slices.IndexFunc(requests, func(r storageRegisterRequest) bool { return r.RequestID == created[c.OperationID] })
		if i < 0 || c.StorageImport == nil || *c.StorageImport != *requests[i].Import || c.Storage == nil || c.Storage.HostID != host.HostID ||
			!reflect.DeepEqual(c.Storage.Source, requests[i].Source) || c.Storage.Path != requests[i].Path {
			t.Fatalf("import was not relayed unchanged to its host: %#v", c)
		}
	}
}

// VMs are imported from any repository that keeps a recovery record, a local one among them.
func TestStorageImportVMsAcceptsALocalRepository(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(host.HostID)
	cert := certificate(t, host.CertificatePEM)
	local := protocol.StorageRegistration{ID: "repo-local", ClusterID: cluster, HostID: host.HostID, Name: "Data disk", Kind: protocol.StorageKindLocal, Generation: 1,
		Path: "/var/lib/nex/storage/repo-local", RecoveryManifest: &protocol.StorageRecoveryManifest{VMs: 1}}
	report := func(sequence uint64) protocol.ReportResponse {
		return a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: sequence,
			Inventory: &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{Storage: []protocol.StorageRegistration{local}}}})
	}
	report(1)
	body := storageImportVMsAPIRequest{RequestID: "import-local-vms", ClusterID: cluster}
	var accepted struct {
		Operation protocol.Operation `json:"operation"`
	}
	read(t, a.call(http.MethodPost, "/api/v1/storage/"+local.ID+"/import-vms", body, nil, http.StatusAccepted), &accepted)
	commands := report(2).Commands
	if len(commands) != 1 || commands[0].Kind != "storage-import-vms" || commands[0].StorageImportVMs == nil || commands[0].StorageImportVMs.StorageID != local.ID || accepted.Operation.HostID != host.HostID {
		raw, _ := json.Marshal(commands)
		t.Fatalf("import-vms of a local repository was not queued to the master: %s", raw)
	}
}
