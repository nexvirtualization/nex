// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// Shared LVM is created only by initializing a LUN, only on a host with the LVM lock tools, and
// only by the cluster master, which keeps the cluster's storage record.
func TestSharedLVMRegistrationIsMasterOnlyAndNeedsTheCapability(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(host.HostID)
	cert := certificate(t, host.CertificatePEM)
	report := func(sequence uint64, capabilities ...string) protocol.ReportResponse {
		return a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: sequence,
			Capabilities: append([]string{protocol.ISCSIInitializeCapability}, capabilities...),
			Inventory:    &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{}}})
	}
	report(1)
	wwid := "3600508b400105e210000900000490000"
	req := storageRegisterRequest{RequestID: "shared-lvm", ClusterID: cluster, HostID: host.HostID, Name: "SAN", Kind: protocol.StorageKindISCSI,
		Source:         protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: "san.example.test", TargetIQN: "iqn.2026-10.example:shared", LUN: 1, WWID: wwid, Mode: protocol.ISCSIModeSharedLVM}},
		Initialization: &protocol.StorageInitializationRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "INITIALIZE " + wwid}}

	plain := req
	plain.RequestID, plain.Initialization = "shared-lvm-plain", nil
	a.call(http.MethodPost, "/api/v1/storage", plain, nil, http.StatusBadRequest)
	named := req
	source := *req.Source.ISCSI
	source.VolumeGroup = "nex_0123456789abcdef0123456789abcdef"
	named.RequestID, named.Source.ISCSI = "shared-lvm-named", &source
	a.call(http.MethodPost, "/api/v1/storage", named, nil, http.StatusBadRequest)

	// A Core without the nex-cluster LVM tools never receives the request.
	a.call(http.MethodPost, "/api/v1/storage", req, nil, http.StatusConflict)
	report(2, protocol.ISCSISharedLVMCapability)

	// A cluster member never registers it, even when it has the tools.
	if _, err := a.c.db.Exec("UPDATE clusters SET master_host_id='another-host' WHERE id=?", cluster); err != nil {
		t.Fatal(err)
	}
	member := req
	member.RequestID = "shared-lvm-member"
	a.call(http.MethodPost, "/api/v1/storage", member, nil, http.StatusConflict)
	if _, err := a.c.db.Exec("UPDATE clusters SET master_host_id=? WHERE id=?", host.HostID, cluster); err != nil {
		t.Fatal(err)
	}

	a.call(http.MethodPost, "/api/v1/storage", req, nil, http.StatusCreated)
	commands := report(3, protocol.ISCSISharedLVMCapability)
	if len(commands.Commands) != 1 || commands.Commands[0].StorageInitialization == nil || !protocol.IsSharedLVM(*commands.Commands[0].Storage) || commands.Commands[0].Storage.Source.ISCSI.VolumeGroup != "" {
		t.Fatalf("shared LVM initialization was not forwarded unchanged: %#v", commands.Commands)
	}
}

// A multipath source reaches only a cluster master that can use it, and its portals are relayed unchanged.
func TestISCSIMultipathRegistrationNeedsTheCapability(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(host.HostID)
	cert := certificate(t, host.CertificatePEM)
	report := func(sequence uint64, capabilities ...string) protocol.ReportResponse {
		return a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: sequence,
			Capabilities: append([]string{protocol.ISCSIInitializeCapability, protocol.ISCSISharedLVMCapability}, capabilities...),
			Inventory:    &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{}}})
	}
	report(1)
	wwid := "3600508b400105e210000900000490000"
	portals := []string{"192.0.2.20:3260", "198.51.100.20:3260"}
	source := protocol.ISCSIStorageSource{Portal: "san.example.test", AdditionalPortals: portals, TargetIQN: "iqn.2026-10.example:shared", LUN: 1, WWID: wwid, Mode: protocol.ISCSIModeSharedLVM}
	initialize := storageRegisterRequest{RequestID: "multipath-init", ClusterID: cluster, HostID: host.HostID, Name: "SAN", Kind: protocol.StorageKindISCSI,
		Source:         protocol.StorageSource{ISCSI: &source},
		Initialization: &protocol.StorageInitializationRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "INITIALIZE " + wwid}}
	imported := source
	imported.VolumeGroup = "nex_0123456789abcdef0123456789abcdef"
	importReq := storageRegisterRequest{RequestID: "multipath-import", ClusterID: cluster, HostID: host.HostID, Name: "SAN", Kind: protocol.StorageKindISCSI,
		Source: protocol.StorageSource{ISCSI: &imported},
		Import: &protocol.StorageImportRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "IMPORT " + wwid}}

	if body := a.call(http.MethodPost, "/api/v1/storage", initialize, nil, http.StatusConflict).Body.String(); !strings.Contains(body, "multipath tools are unavailable") {
		t.Fatalf("multipath refusal = %s", body)
	}
	a.call(http.MethodPost, "/api/v1/storage", importReq, nil, http.StatusConflict)
	if commands := report(2, protocol.ISCSIMultipathCapability); len(commands.Commands) != 0 {
		t.Fatalf("refused multipath request was dispatched: %#v", commands.Commands)
	}

	a.call(http.MethodPost, "/api/v1/storage", initialize, nil, http.StatusCreated)
	commands := report(3, protocol.ISCSIMultipathCapability)
	if len(commands.Commands) != 1 || !reflect.DeepEqual(commands.Commands[0].Storage.Source.ISCSI.AdditionalPortals, portals) {
		t.Fatalf("multipath initialization was not forwarded unchanged: %#v", commands.Commands)
	}
}

func TestISCSIInitializationRejectsMalformedTargetsBeforeDispatch(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target string
	}{
		{"224-bytes", "iqn." + strings.Repeat("a", 220)},
		{"oversized-journal-regression", "iqn." + strings.Repeat("a", 224)},
		{"non-ascii", "iqn.2026-10.example:sharéd"},
		{"control-character", "iqn.2026-10.example:shared\x7f"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newClient(t)
			host := a.enroll(a.token(a.site(), ""), csr(t))
			cluster := a.clusterOf(host.HostID)
			cert := certificate(t, host.CertificatePEM)
			caps := []string{protocol.ISCSIInitializeCapability,
				protocol.ISCSISharedLVMCapability}
			observedAt := time.Now().UTC().Add(-time.Minute)
			a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Capabilities: caps,
				Inventory: &protocol.Inventory{Hostname: "before-refusal", ObservedAt: observedAt, Managed: &protocol.ManagedState{}}})
			wwid := "3600508b400105e210000900000490000"
			request := storageRegisterRequest{RequestID: "invalid-initialization", ClusterID: cluster, HostID: host.HostID,
				Name: "SAN", Kind: protocol.StorageKindISCSI,
				Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: "san.example.test",
					TargetIQN: tc.target, LUN: 1, WWID: wwid, Mode: protocol.ISCSIModeSharedLVM}},
				Initialization: &protocol.StorageInitializationRequest{ExpectedSizeBytes: 1 << 40,
					Confirmation: "INITIALIZE " + wwid}}
			a.call(http.MethodPost, "/api/v1/storage", request, nil, http.StatusBadRequest)
			for _, query := range []string{
				"SELECT count(*) FROM operations WHERE request_id=?",
				"SELECT count(*) FROM managed_resources WHERE request_id=?",
			} {
				var count int
				if err := a.c.db.QueryRow(query, request.RequestID).Scan(&count); err != nil || count != 0 {
					t.Fatalf("refused initialization left a persisted operation or command: count=%d error=%v", count, err)
				}
			}
			report := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 2, Capabilities: caps,
				Inventory: &protocol.Inventory{Hostname: "after-refusal", ObservedAt: observedAt.Add(time.Minute), Managed: &protocol.ManagedState{}}})
			if len(report.Commands) != 0 {
				t.Fatalf("refused initialization reached Core: %+v", report.Commands)
			}
			hosts := a.hosts()
			if len(hosts) != 1 || hosts[0].Inventory.Hostname != "after-refusal" {
				t.Fatalf("valid inventory after initialization refusal was not retained: %+v", hosts)
			}
			var repositories []protocol.StorageRegistration
			read(t, a.call(http.MethodGet, "/api/v1/storage", nil, nil, http.StatusOK), &repositories)
			if len(repositories) != 0 {
				t.Fatalf("refused initialization appeared as usable storage: %+v", repositories)
			}
		})
	}
}

func TestISCSIInitializationAccepts223ByteTargetUnchanged(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(host.HostID)
	cert := certificate(t, host.CertificatePEM)
	caps := []string{protocol.ISCSIInitializeCapability,
		protocol.ISCSISharedLVMCapability}
	a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Capabilities: caps,
		Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{}}})
	wwid := "3600508b400105e210000900000490000"
	target := "iqn." + strings.Repeat("a", 219)
	request := storageRegisterRequest{RequestID: "boundary-initialization", ClusterID: cluster, HostID: host.HostID,
		Name: "SAN", Kind: protocol.StorageKindISCSI,
		Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: "san.example.test",
			TargetIQN: target, LUN: 1, WWID: wwid, Mode: protocol.ISCSIModeSharedLVM}},
		Initialization: &protocol.StorageInitializationRequest{ExpectedSizeBytes: 1 << 40,
			Confirmation: "INITIALIZE " + wwid}}
	a.call(http.MethodPost, "/api/v1/storage", request, nil, http.StatusCreated)
	report := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 2, Capabilities: caps})
	if len(report.Commands) != 1 {
		t.Fatalf("223-byte target did not queue exactly one initialization: %+v", report.Commands)
	}
	command := report.Commands[0]
	if command.Storage == nil || command.Storage.Source.ISCSI == nil || command.Storage.Source.ISCSI.TargetIQN != target ||
		command.StorageInitialization == nil || *command.StorageInitialization != *request.Initialization {
		t.Fatalf("223-byte initialization target or confirmation was changed: %+v", command)
	}
}

func TestControllerRetainsLegacyPrewriteISCSIInitializationFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target string
	}{
		{"oversized", "iqn." + strings.Repeat("a", 224)},
		{"non-ascii", "iqn.2026-10.example:sharéd"},
		{"control-character", "iqn.2026-10.example:shared\x7f"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newClient(t)
			host := a.enroll(a.token(a.site(), ""), csr(t))
			cluster := a.clusterOf(host.HostID)
			cert := certificate(t, host.CertificatePEM)
			caps := []string{protocol.ISCSIInitializeCapability,
				protocol.ISCSISharedLVMCapability}
			failed := protocol.StorageInitializationResult{OperationID: "legacy-initialization", ClusterID: cluster, HostID: host.HostID,
				Name: "Failed SAN", Status: "failed", Stage: "validating", Error: "invalid iSCSI target",
				Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: "san.example.test",
					TargetIQN: tc.target, LUN: 1, WWID: "3600508b400105e210000900000490000",
					Mode: protocol.ISCSIModeSharedLVM}}, ExpectedSizeBytes: 1 << 40}
			for _, state := range []struct {
				status string
				stage  string
			}{
				{"pending", "validating"},
				{"needs_attention", "validating"},
				{"failed", "initializing"},
				{"failed", ""},
			} {
				invalid := failed
				invalid.Status, invalid.Stage = state.status, state.stage
				a.call(http.MethodPost, "/api/v1/agent/report", protocol.ReportRequest{Version: protocol.Version, Sequence: 1,
					Capabilities: caps, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{
						StorageInitializations: []protocol.StorageInitializationResult{invalid}}}}, cert, http.StatusBadRequest)
			}
			for sequence := uint64(1); sequence <= 2; sequence++ {
				response := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: sequence, Capabilities: caps,
					Inventory: &protocol.Inventory{Hostname: "healthy-core", Managed: &protocol.ManagedState{
						StorageInitializations: []protocol.StorageInitializationResult{failed}}}})
				if len(response.Commands) != 0 {
					t.Fatalf("observing a failed initialization authorized work: %+v", response.Commands)
				}
				hosts := a.hosts()
				if len(hosts) != 1 || hosts[0].Inventory.Hostname != "healthy-core" || hosts[0].Inventory.Managed == nil ||
					!reflect.DeepEqual(hosts[0].Inventory.Managed.StorageInitializations, []protocol.StorageInitializationResult{failed}) {
					t.Fatalf("legacy failure blocked inventory or changed the original target identity: %+v", hosts)
				}
			}
			var repositories []protocol.StorageRegistration
			read(t, a.call(http.MethodGet, "/api/v1/storage", nil, nil, http.StatusOK), &repositories)
			if len(repositories) != 0 {
				t.Fatalf("legacy failed initialization appeared as usable storage: %+v", repositories)
			}
			var count int
			if err := a.c.db.QueryRow("SELECT count(*) FROM operations WHERE id=?", failed.OperationID).Scan(&count); err != nil || count != 0 {
				t.Fatalf("observed failure became a Controller-owned operation: count=%d error=%v", count, err)
			}
		})
	}
}

func TestSharedLVMUpdatesCannotBypassInitializationOrChangeTheVolumeGroup(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(host.HostID)
	shared := protocol.StorageRegistration{ID: "shared-repo", ClusterID: cluster, HostID: host.HostID, Name: "SAN", Kind: protocol.StorageKindISCSI, Generation: 1,
		Path: "/dev/nex_0123456789abcdef0123456789abcdef",
		Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: "san.example.test", TargetIQN: "iqn.2026-10.example:shared",
			LUN: 1, WWID: "3600508b400105e210000900000490000", Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: "nex_0123456789abcdef0123456789abcdef"}}}
	report := func(sequence uint64, capable bool) {
		caps := []string{}
		if capable {
			caps = append(caps, protocol.ISCSISharedLVMCapability)
		}
		a.report(certificate(t, host.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: sequence, Capabilities: caps,
			Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Storage: []protocol.StorageRegistration{shared}}}})
	}
	report(1, true)
	rename := shared
	rename.ID, rename.Path, rename.Name = "", "", "Renamed SAN"
	for _, change := range []string{"volume-group", "missing-mode", "exclusive-mode", "portal", "target", "lun", "wwid", "credentials"} {
		next := rename
		source := *rename.Source.ISCSI
		next.Source.ISCSI = &source
		repository := shared.ID
		switch change {
		case "volume-group":
			source.VolumeGroup = "nex_ffffffffffffffffffffffffffffffff"
		case "missing-mode":
			source.Mode = ""
		case "exclusive-mode":
			source.Mode = "exclusive"
		case "portal":
			source.Portal = "changed-san.example.test"
		case "target":
			source.TargetIQN = "iqn.2026-10.example:other"
		case "lun":
			source.LUN++
		case "wwid":
			source.WWID = "3600508b400105e210000900000490001"
		case "credentials":
			next.CredentialReceipt = "receipt-1"
		}
		a.call(http.MethodPost, "/api/v1/storage/"+repository+"/update",
			storageLifecycleAPIRequest{RequestID: "update-" + change, ClusterID: cluster, HostID: host.HostID, ExpectedGeneration: 1, Registration: &next}, nil, http.StatusBadRequest)
	}
	report(2, false)
	body := storageLifecycleAPIRequest{RequestID: "rename-incapable", ClusterID: cluster, HostID: host.HostID, ExpectedGeneration: 1, Registration: &rename}
	a.call(http.MethodPost, "/api/v1/storage/"+shared.ID+"/update", body, nil, http.StatusConflict)
	report(3, true)
	if _, err := a.c.db.Exec("UPDATE clusters SET master_host_id='another-host' WHERE id=?", cluster); err != nil {
		t.Fatal(err)
	}
	body.RequestID = "rename-member"
	a.call(http.MethodPost, "/api/v1/storage/"+shared.ID+"/update", body, nil, http.StatusConflict)
	if _, err := a.c.db.Exec("UPDATE clusters SET master_host_id=? WHERE id=?", host.HostID, cluster); err != nil {
		t.Fatal(err)
	}
	body.RequestID = "rename-master"
	a.call(http.MethodPost, "/api/v1/storage/"+shared.ID+"/update", body, nil, http.StatusAccepted)
	// Replaying a rename keeps its original source and generation, never a caller replacement.
	a.call(http.MethodPost, "/api/v1/storage/"+shared.ID+"/update", body, nil, http.StatusOK)
	commands := a.report(certificate(t, host.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 4,
		Capabilities: []string{protocol.ISCSISharedLVMCapability}})
	if len(commands.Commands) != 1 || commands.Commands[0].StorageLifecycle == nil {
		t.Fatalf("rename command missing: %+v", commands.Commands)
	}
	request := commands.Commands[0].StorageLifecycle
	if request.ExpectedGeneration != shared.Generation || request.Registration.Name != rename.Name || !request.Registration.Source.ISCSI.Equal(*shared.Source.ISCSI) {
		t.Fatalf("rename changed Core-owned source or generation: %+v", request)
	}
}

func TestISCSIRequestsRejectRemovedFieldsBeforeDispatch(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(host.HostID)
	cert := certificate(t, host.CertificatePEM)
	source := protocol.ISCSIStorageSource{Portal: "san.example.test", TargetIQN: "iqn.2026-10.example:shared", LUN: 1,
		WWID: "3600508b400105e210000900000490000", Mode: protocol.ISCSIModeSharedLVM}
	registered := protocol.StorageRegistration{ID: "shared-repository", ClusterID: cluster, HostID: host.HostID, Name: "SAN",
		Kind: protocol.StorageKindISCSI, Generation: 1, Path: "/dev/nex_0123456789abcdef0123456789abcdef"}
	stored := source
	stored.VolumeGroup = "nex_0123456789abcdef0123456789abcdef"
	registered.Source.ISCSI = &stored
	caps := []string{protocol.ISCSIInitializeCapability,
		protocol.ISCSISharedLVMCapability, protocol.ISCSIInspectCapability}
	a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Capabilities: caps,
		Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Storage: []protocol.StorageRegistration{registered}}}})
	for _, field := range []string{"filesystem_uuid", "mount_path", "exclusive_target"} {
		raw, err := json.Marshal(source)
		if err != nil {
			t.Fatal(err)
		}
		var obsolete map[string]any
		if err = json.Unmarshal(raw, &obsolete); err != nil {
			t.Fatal(err)
		}
		// Empty old fields also identify an obsolete request; never silently discard them.
		obsolete[field] = ""
		if field == "exclusive_target" {
			obsolete[field] = false
		}
		register := map[string]any{"request_id": "old-register-" + field, "cluster_id": cluster, "host_id": host.HostID,
			"name": "Old request", "kind": protocol.StorageKindISCSI, "source": map[string]any{"iscsi": obsolete},
			"initialization": protocol.StorageInitializationRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "INITIALIZE " + source.WWID}}
		a.call(http.MethodPost, "/api/v1/storage", register, nil, http.StatusBadRequest)
		obsolete["volume_group"] = stored.VolumeGroup
		update := map[string]any{"request_id": "old-update-" + field, "cluster_id": cluster, "host_id": host.HostID,
			"expected_generation": 1, "registration": map[string]any{"name": "Old rename", "kind": protocol.StorageKindISCSI,
				"source": map[string]any{"iscsi": obsolete}}}
		a.call(http.MethodPost, "/api/v1/storage/"+registered.ID+"/update", update, nil, http.StatusBadRequest)
	}
	for _, target := range []string{"", source.TargetIQN} {
		discovery := protocol.StorageDiscoveryRequest{RequestID: "credential-discovery", ClusterID: cluster, HostID: host.HostID,
			Kind: protocol.StorageKindISCSI, Server: source.Portal, TargetIQN: target, Credentials: &protocol.StorageCredentials{}}
		a.call(http.MethodPost, "/api/v1/storage/discover", discovery, nil, http.StatusBadRequest)
	}
	rename := registered
	rename.ID, rename.Path, rename.Name = "", "", "Renamed SAN"
	a.call(http.MethodPost, "/api/v1/storage/"+registered.ID+"/update",
		storageLifecycleAPIRequest{RequestID: "credential-update", ClusterID: cluster, HostID: host.HostID, ExpectedGeneration: 1,
			Registration: &rename, CredentialReceipt: "receipt-1"}, nil, http.StatusBadRequest)
	if got := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 2, Capabilities: caps}); len(got.Commands) != 0 || len(got.StorageDiscoveries) != 0 {
		t.Fatalf("obsolete or credential-bearing iSCSI request reached Core: %+v", got)
	}
}

func TestFreshControllerObservesAndAbandonsIDLessISCSIInitialization(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(host.HostID)
	cert := certificate(t, host.CertificatePEM)
	caps := []string{protocol.ISCSIInitializeCapability,
		protocol.ISCSISharedLVMCapability}
	pending := protocol.StorageInitializationResult{OperationID: "former-initialization", ClusterID: cluster, HostID: host.HostID,
		Name: "Unfinished SAN", Status: "needs_attention", Error: "write outcome requires inspection", Stage: "initializing",
		Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: "san.example.test", TargetIQN: "iqn.2026-10.example:shared",
			LUN: 1, WWID: "3600508b400105e210000900000490000", Mode: protocol.ISCSIModeSharedLVM}}, ExpectedSizeBytes: 1 << 40}
	for _, invalid := range []string{"foreign-cluster", "foreign-host", "duplicate"} {
		observation := pending
		if invalid == "foreign-cluster" {
			observation.ClusterID = "other-cluster"
		}
		if invalid == "foreign-host" {
			observation.HostID = "other-host"
		}
		initializations := []protocol.StorageInitializationResult{observation}
		if invalid == "duplicate" {
			initializations = append(initializations, observation)
		}
		a.call(http.MethodPost, "/api/v1/agent/report", protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Capabilities: caps,
			Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{StorageInitializations: initializations}}}, cert, http.StatusBadRequest)
	}
	a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Capabilities: caps,
		Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{StorageInitializations: []protocol.StorageInitializationResult{pending}}}})
	hosts := a.hosts()
	if len(hosts) != 1 || hosts[0].Inventory.Managed == nil || !reflect.DeepEqual(hosts[0].Inventory.Managed.StorageInitializations, []protocol.StorageInitializationResult{pending}) {
		t.Fatalf("fresh Controller lost Core's ID-less initialization: %+v", hosts)
	}
	var repositories []protocol.StorageRegistration
	read(t, a.call(http.MethodGet, "/api/v1/storage", nil, nil, http.StatusOK), &repositories)
	if len(repositories) != 0 {
		t.Fatalf("pending initialization was exposed as usable storage: %+v", repositories)
	}
	var count int
	if err := a.c.db.QueryRow("SELECT count(*) FROM operations WHERE id=?", pending.OperationID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("test requires no old Controller operation row: count=%d error=%v", count, err)
	}
	abandon := map[string]any{"request_id": pending.OperationID, "cluster_id": cluster, "host_id": host.HostID}
	(&testClient{t: t, c: a.c}).call(http.MethodPost, "/api/v1/storage/abandon-initialization", abandon, nil, http.StatusUnauthorized)
	csrf := a.csrf
	a.csrf = ""
	a.call(http.MethodPost, "/api/v1/storage/abandon-initialization", abandon, nil, http.StatusForbidden)
	a.csrf = csrf
	for i, outcome := range []protocol.ClusterResult{
		{RequestID: pending.OperationID, ClusterID: cluster, HostID: host.HostID, Status: "succeeded", ObservedAt: time.Now().UTC()},
		{RequestID: "unknown-initialization", ClusterID: cluster, HostID: host.HostID, Status: "failed", Error: "initialization not found", ObservedAt: time.Now().UTC()},
	} {
		abandon["request_id"] = outcome.RequestID
		raw, err := json.Marshal(abandon)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		r := httptest.NewRequest(http.MethodPost, "https://nex.test/api/v1/storage/abandon-initialization", bytes.NewReader(raw)).WithContext(ctx)
		r.AddCookie(a.cookie)
		r.Header.Set("X-CSRF-Token", a.csrf)
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() { w := httptest.NewRecorder(); a.c.Handler().ServeHTTP(w, r); done <- w }()
		var relayed []protocol.ClusterRequest
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			relayed = a.c.takeClusterRequests(host.HostID, protocol.ReportResponse{})
			if len(relayed) != 0 {
				break
			}
			time.Sleep(time.Millisecond)
		}
		if len(relayed) != 1 || relayed[0].RequestID != outcome.RequestID || relayed[0].Action != "storage-abandon-initialization" || relayed[0].HostID != host.HostID {
			cancel()
			t.Fatalf("Core did not receive recovered initialization abandon: %+v", relayed)
		}
		a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: uint64(i + 2), Capabilities: caps, ClusterResults: []protocol.ClusterResult{outcome}})
		w := <-done
		cancel()
		var answered protocol.ClusterResult
		if err = json.Unmarshal(w.Body.Bytes(), &answered); err != nil || w.Code != http.StatusOK || answered.Status != outcome.Status || answered.Error != outcome.Error {
			t.Fatalf("Controller changed Core's abandonment proof result: %d %s error=%v", w.Code, w.Body.String(), err)
		}
	}
	a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 4, Capabilities: caps,
		Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{}}})
	hosts = a.hosts()
	if hosts[0].Inventory.Managed != nil && len(hosts[0].Inventory.Managed.StorageInitializations) != 0 {
		t.Fatalf("Controller retained an initialization Core no longer reports: %+v", hosts[0].Inventory.Managed)
	}
}
