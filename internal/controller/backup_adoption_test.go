// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestFreshControllerRetainsMasterBackupInventory(t *testing.T) {
	a := newClient(t)
	site := a.site()
	master := a.enroll(a.token(site, ""), csr(t))
	member := a.enroll(a.token(site, ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	membership := &protocol.ClusterMembership{ClusterID: cluster, MasterHostID: master.HostID, Generation: 1, Members: []protocol.ClusterMember{
		{HostID: master.HostID, Hostname: master.HostID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
	}}
	repo := protocol.BackupRepository{
		ID: "repo-1", ClusterID: cluster, Name: "Primary NFS", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"},
	}
	inv := &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{
		Membership:         membership,
		BackupRepositories: []protocol.BackupRepository{repo}, BackupRepositoriesReported: true,
	}}
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: inv})

	var repos []protocol.BackupRepository
	read(t, a.call("GET", "/api/v1/clusters/"+cluster+"/backup-repositories", nil, nil, 200), &repos)
	if len(repos) != 1 || repos[0].ID != "repo-1" || repos[0].Name != "Primary NFS" {
		t.Fatalf("retained repositories %#v", repos)
	}

	// Member cannot report master backup authority under its own certificate.
	a.call("POST", "/api/v1/agent/report", protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: inv}, certificate(t, member.CertificatePEM), 400)
}

func TestBackupInventoryMissingReportedIsUnavailable(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	membership := &protocol.ClusterMembership{ClusterID: cluster, MasterHostID: master.HostID, Generation: 1, Members: []protocol.ClusterMember{
		{HostID: master.HostID, Hostname: master.HostID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
	}}
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{
		Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{Membership: membership}},
	})
	if body := a.call("GET", "/api/v1/clusters/"+cluster+"/backup-repositories", nil, nil, 503).Body.String(); !strings.Contains(body, "unavailable") {
		t.Fatalf("missing reported flag: %s", body)
	}

	inv := &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{
		Membership: membership,
		BackupRepositories: []protocol.BackupRepository{{
			ID: "repo-1", ClusterID: cluster, Name: "Primary NFS", Kind: protocol.BackupRepoKindNFS,
			Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"},
		}},
	}}
	if validateInventory(inv) == nil {
		t.Fatal("accepted nonempty backup repositories without reported flag")
	}
}

func TestControllerBackupNowRelayAndConflict(t *testing.T) {
	l := newManagedLab(t)
	var created createdVM
	read(t, l.create("create-backup-vm", l.spec("backup-guest"), 202), &created)
	commands := l.report().Commands
	applied := *commands[0].VM
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})

	var queued map[string]any
	read(t, l.a.call("POST", "/api/v1/vms/"+created.VMID+"/backup", map[string]string{
		"request_id": "ctrl-backup-1", "repository_id": "repo-1",
	}, nil, 202), &queued)
	op := queued["operation"].(map[string]any)
	if op["id"] != "ctrl-backup-1" || op["kind"] != "backup-now" || op["status"] != "queued" {
		t.Fatalf("queued backup %#v", queued)
	}
	if queued["repository_id"] != "repo-1" || queued["vm_id"] != created.VMID {
		t.Fatalf("backup response payload %#v", queued)
	}
	var tasks []protocol.Operation
	read(t, l.a.call("GET", "/api/v1/operations", nil, nil, 200), &tasks)
	var target string
	for _, task := range tasks {
		if task.ID == "ctrl-backup-1" {
			target = task.VMID
			break
		}
	}
	if target != created.VMID {
		t.Fatalf("queued backup target = %q, want %q", target, created.VMID)
	}

	if w := l.a.call("POST", "/api/v1/vms/"+created.VMID+"/backup", map[string]string{
		"request_id": "ctrl-backup-2", "repository_id": "repo-1",
	}, nil, 409); !strings.Contains(w.Body.String(), "still pending") {
		t.Fatalf("pending backup gate: %s", w.Body.String())
	}

	l.seq++
	defaults := hostDefaults(l.host.HostID)
	defaults.VMs = []protocol.VMCreateSpec{applied}
	defaults.Outcomes = []protocol.ManagedOutcome{{
		OperationID: "ctrl-backup-1", Kind: "backup-now", ID: created.VMID, Status: "queued",
	}}
	inv := &protocol.Inventory{Hostname: "core", CPUCount: 8, MemoryBytes: 16 << 30,
		NICs:    []protocol.NIC{{Name: "nex0", Kind: "physical", Master: "br0"}, {Name: "br0", Kind: "bridge"}},
		Managed: defaults, Checks: []protocol.Check{{Name: "libvirt", Status: "healthy", ObservedAt: time.Now().UTC()}},
		VMs: []protocol.VM{{ID: created.VMID, Name: "backup-guest", State: "shut off"}}}
	response := l.a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Capabilities: l.caps, Inventory: inv})
	if len(response.Commands) != 1 || response.Commands[0].OperationID != "ctrl-backup-1" || response.Commands[0].Kind != "backup-now" {
		t.Fatalf("report commands %#v", response.Commands)
	}
	if response.Commands[0].Backup == nil || response.Commands[0].Backup.RepositoryID != "repo-1" || response.Commands[0].VM == nil {
		t.Fatalf("backup command payload %#v", response.Commands[0])
	}
}

func TestBackupResultRecoversControllerAttention(t *testing.T) {
	l := newManagedLab(t)
	var created createdVM
	read(t, l.create("create-recovery-vm", l.spec("recovery-guest"), 202), &created)
	command := l.report().Commands[0]
	vm := *command.VM
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{vm}}, protocol.Result{OperationID: command.OperationID, Status: "succeeded"})

	other := l.a.enroll(l.a.token(l.a.site(), ""), csr(t))
	otherCert := certificate(t, other.CertificatePEM)
	for _, final := range []string{"succeeded", "failed"} {
		id := "backup-recover-" + final
		l.a.call("POST", "/api/v1/vms/"+created.VMID+"/backup", map[string]string{
			"request_id": id, "repository_id": "repo-1",
		}, nil, 202)
		if commands := l.report().Commands; len(commands) != 1 || commands[0].OperationID != id {
			t.Fatalf("backup %s was not dispatched: %+v", id, commands)
		}
		l.report(protocol.Result{OperationID: id, Status: "needs_attention", Error: "outcome uncertain"})
		if got := backupOperationStatus(t, l, id); got != "needs_attention" {
			t.Fatalf("backup %s attention: %q", id, got)
		}
		l.a.call("POST", "/api/v1/agent/report", protocol.ReportRequest{Version: protocol.Version, Sequence: 1,
			Results: []protocol.Result{{OperationID: id, Status: final}}}, otherCert, 400)
		if got := backupOperationStatus(t, l, id); got != "needs_attention" {
			t.Fatalf("other host changed backup %s: %q", id, got)
		}
		if ack := l.report(protocol.Result{OperationID: id, Status: final}); len(ack.AcknowledgedResults) != 1 || ack.AcknowledgedResults[0] != id {
			t.Fatalf("backup %s final result was not acknowledged: %+v", id, ack)
		}
		if got := backupOperationStatus(t, l, id); got != final {
			t.Fatalf("backup %s recovered as %q, want %q", id, got, final)
		}
	}
}

func TestReplacementSettlesAfterUncertainResult(t *testing.T) {
	l := newManagedLab(t)
	var created createdVM
	read(t, l.create("create-resumable-replace", l.spec("restore-guest"), 202), &created)
	create := l.report().Commands[0]
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{*create.VM}},
		protocol.Result{OperationID: create.OperationID, Status: "succeeded"})

	id := "replace-resume"
	l.a.call("POST", "/api/v1/clusters/"+l.cluster+"/backup-restore-replace", map[string]any{
		"request_id": id, "host_id": l.host.HostID, "repository_id": "repo-1",
		"recovery_point_id": "point-1", "original_vm_id": created.VMID,
		"storage_id": l.storage, "confirm_replace": true,
	}, nil, 202)
	if commands := l.report().Commands; len(commands) != 1 || commands[0].OperationID != id {
		t.Fatalf("replacement was not dispatched: %+v", commands)
	}
	l.report(protocol.Result{OperationID: id, Status: "needs_attention", Error: "source retirement outcome uncertain"})
	// Core never reports a restore as running, so only its outcome settles it.
	for _, step := range [][2]string{{"running", "needs_attention"}, {"succeeded", "succeeded"}} {
		l.report(protocol.Result{OperationID: id, Status: step[0]})
		if got := backupOperationStatus(t, l, id); got != step[1] {
			t.Fatalf("replacement after %q is %q, want %q", step[0], got, step[1])
		}
	}
}

func backupOperationStatus(t *testing.T, l *managedLab, id string) string {
	t.Helper()
	for _, op := range l.operations() {
		if op.ID == id {
			return op.Status
		}
	}
	return ""
}

func TestBackupOutcomeRecoversAcknowledgedControllerAttention(t *testing.T) {
	l := newManagedLab(t)
	id := "restore-recover-from-outcome"
	targetID := "22222222-2222-4222-8222-222222222222"
	l.a.call("POST", "/api/v1/clusters/"+l.cluster+"/backup-restore", map[string]string{
		"request_id": id, "repository_id": "repo-1", "recovery_point_id": "point-1",
		"new_vm_id": targetID, "new_vm_name": "Recovered", "storage_id": l.storage, "host_id": l.host.HostID,
	}, nil, 202)
	if commands := l.report().Commands; len(commands) != 1 || commands[0].OperationID != id {
		t.Fatalf("restore was not dispatched: %+v", commands)
	}
	l.report(protocol.Result{OperationID: id, Status: "needs_attention", Error: "outcome uncertain"})
	if got := backupOperationStatus(t, l, id); got != "needs_attention" {
		t.Fatalf("restore attention: %q", got)
	}
	l.seq++
	managed := hostDefaults(l.host.HostID)
	managed.Outcomes = []protocol.ManagedOutcome{{OperationID: id, Kind: "backup-restore-as-new", ID: targetID, Name: "Recovered", Status: "succeeded"}}
	l.a.report(l.cert, protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Capabilities: l.caps,
		Inventory: &protocol.Inventory{Hostname: "core", Managed: managed}})
	if got := backupOperationStatus(t, l, id); got != "succeeded" {
		t.Fatalf("durable Core outcome did not recover acknowledged restore: %q", got)
	}
}

func TestBackupOutcomeAdoptionSurvivesOperationIDCollisions(t *testing.T) {
	a := newClient(t)
	site := a.site()
	first := a.enroll(a.token(site, ""), csr(t))
	second := a.enroll(a.token(site, ""), csr(t))
	for _, row := range []struct {
		id, host, cluster string
	}{
		{"shared-with-other-host", first.HostID, a.clusterOf(first.HostID)},
		{"shared-with-other-kind", second.HostID, a.clusterOf(second.HostID)},
	} {
		tx, err := a.c.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		command := protocol.Command{OperationID: row.id, Kind: "backup-now"}
		if _, err := a.c.saveResourceStatus(tx, "operator", "", row.id, row.cluster, row.host,
			"source-vm", "backup:"+row.id, "needs_attention", command, map[string]string{"request_id": row.id}); err != nil {
			tx.Rollback()
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	a.report(certificate(t, second.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1,
		Inventory: &protocol.Inventory{Hostname: "second", Managed: &protocol.ManagedState{
			Outcomes: []protocol.ManagedOutcome{
				{OperationID: "shared-with-other-host", Kind: "backup-now", ID: "other-vm", Status: "succeeded"},
				{OperationID: "shared-with-other-kind", Kind: "backup-policy-upsert", ID: "policy-1", Status: "succeeded"},
			},
		}}})
	for _, id := range []string{"shared-with-other-host", "shared-with-other-kind"} {
		var kind, status string
		if err := a.c.db.QueryRow("SELECT kind,status FROM operations WHERE request_id=?", "adopt-outcome:"+second.HostID+":"+id).Scan(&kind, &status); err != nil || status != "succeeded" {
			t.Fatalf("colliding outcome %s was suppressed: %q %q %v", id, kind, status, err)
		}
	}
}

// Back up now, a one-VM run-now, a restore as new and a replacing restore go to the host that
// runs them, and keep working with the master offline; whole-job runs go through the master.
func TestBackupMemberOperationsRouting(t *testing.T) {
	a := newClient(t)
	site := a.site()
	master := a.enroll(a.token(site, ""), csr(t))
	member := a.enroll(a.token(site, ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	if _, err := a.c.db.Exec("UPDATE hosts SET cluster_id=? WHERE id=?", cluster, member.HostID); err != nil {
		t.Fatal(err)
	}
	caps := []string{}
	membership := &protocol.ClusterMembership{ClusterID: cluster, MasterHostID: master.HostID, Generation: 1, Members: []protocol.ClusterMember{
		{HostID: master.HostID, Hostname: master.HostID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
		{HostID: member.HostID, Hostname: member.HostID, CertificateSHA256: strings.Repeat("b", 64), Generation: 1, Status: "ready"},
	}}
	masterCert, memberCert := certificate(t, master.CertificatePEM), certificate(t, member.CertificatePEM)
	masterState := hostDefaults(master.HostID)
	masterState.Membership = membership
	a.report(masterCert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Capabilities: caps,
		Inventory: &protocol.Inventory{Hostname: "master", Managed: masterState}})
	vmID := "11111111-1111-4111-8111-111111111111"
	vm := vmSpec(cluster, member.HostID, "member-guest", "member-storage", "member-network", "")
	vm.ID = vmID
	memberState := hostDefaults(member.HostID)
	memberState.Storage[0].ID = "member-storage"
	memberState.Storage[0].ClusterID = cluster
	memberState.Networks[0].ID = "member-network"
	memberState.Networks[0].ClusterID = cluster
	replacedVMID := "44444444-4444-4444-8444-444444444444"
	replaced := vmSpec(cluster, member.HostID, "replace-source", "member-storage", "member-network", "")
	replaced.ID = replacedVMID
	memberState.VMs = []protocol.VMCreateSpec{vm, replaced}
	a.report(memberCert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Capabilities: caps,
		Inventory: &protocol.Inventory{Hostname: "member", Managed: memberState}})

	backupPath := "/api/v1/vms/" + vmID + "/backup"
	backupBody := map[string]string{"request_id": "member-backup", "repository_id": "repo-1"}
	a.call("POST", backupPath, backupBody, nil, 202)
	a.call("POST", backupPath, backupBody, nil, 200)
	var addressed string
	if err := a.c.db.QueryRow("SELECT host_id FROM operations WHERE id='member-backup'").Scan(&addressed); err != nil || addressed != member.HostID {
		t.Fatalf("member backup addressed to %q: %v", addressed, err)
	}
	backupCommands := a.report(memberCert, protocol.ReportRequest{Version: protocol.Version, Sequence: 2, Capabilities: caps,
		Inventory: &protocol.Inventory{Hostname: "member", Managed: memberState}}).Commands
	if len(backupCommands) != 1 || backupCommands[0].Kind != "backup-now" || backupCommands[0].VM == nil || backupCommands[0].VM.HostID != member.HostID {
		t.Fatalf("member backup command: %+v", backupCommands)
	}
	if _, err := a.c.db.Exec("UPDATE operations SET status='succeeded' WHERE id='member-backup'"); err != nil {
		t.Fatal(err)
	}

	base := "/api/v1/clusters/" + cluster
	for _, route := range []string{"backup-test-restore", "backup-test-verify", "backup-test-cleanup"} {
		a.call("POST", base+"/"+route, map[string]any{}, nil, 404)
	}
	// A replace runs on the VM's own host: the body names no host, and a host_id an older client
	// sends is ignored.
	for _, tc := range []struct {
		name    string
		vm      string
		storage string
		status  int
	}{
		{"unknown-vm", "99999999-9999-4999-8999-999999999999", "member-storage", 404},
		{"wrong-storage", replacedVMID, "missing-storage", 409},
	} {
		a.call("POST", base+"/backup-restore-replace", map[string]any{
			"request_id": tc.name, "repository_id": "repo-1", "recovery_point_id": "point-1",
			"original_vm_id": tc.vm, "storage_id": tc.storage, "confirm_replace": true,
		}, nil, tc.status)
	}
	a.c.mu.Lock()
	a.c.seen[member.HostID] = time.Now().Add(-2 * a.c.cfg.StaleAfter)
	a.c.mu.Unlock()
	a.call("POST", base+"/backup-restore-replace", map[string]any{
		"request_id": "stale-vm-host", "repository_id": "repo-1", "recovery_point_id": "point-1",
		"original_vm_id": replacedVMID, "storage_id": "member-storage", "confirm_replace": true,
	}, nil, 409)
	a.c.mu.Lock()
	a.c.seen[member.HostID] = time.Now()
	a.c.seen[master.HostID] = time.Now().Add(-2 * a.c.cfg.StaleAfter)
	a.c.mu.Unlock()
	for _, tc := range []struct {
		path      string
		body      map[string]any
		kind      string
		addressed string
	}{
		{base + "/backup-restore", map[string]any{"request_id": "member-restore-new", "host_id": member.HostID, "repository_id": "repo-1", "recovery_point_id": "point-1", "new_vm_id": "22222222-2222-4222-8222-222222222222", "new_vm_name": "Recovered", "network_map": map[string]any{"old": map[string]any{"network_id": "new"}}, "storage_id": "member-storage"}, "backup-restore-as-new", member.HostID},
		{base + "/backup-restore-replace", map[string]any{"request_id": "member-restore-replace", "host_id": master.HostID, "repository_id": "repo-1", "recovery_point_id": "point-1", "original_vm_id": replacedVMID, "storage_id": "member-storage", "confirm_replace": true}, protocol.BackupKindRestoreReplace, member.HostID},
	} {
		a.call("POST", tc.path, tc.body, nil, 202)
		a.call("POST", tc.path, tc.body, nil, 200)
		var raw string
		if err := a.c.db.QueryRow("SELECT host_id,command FROM managed_resources WHERE request_id=?", tc.body["request_id"]).Scan(&addressed, &raw); err != nil || addressed != tc.addressed {
			t.Fatalf("%s addressed to %q: %v", tc.kind, addressed, err)
		}
		var command protocol.Command
		if err := json.Unmarshal([]byte(raw), &command); err != nil || command.Kind != tc.kind {
			t.Fatalf("%s command: %+v, %v", tc.kind, command, err)
		}
		if tc.kind == "backup-restore-as-new" {
			// During the rollout a host may require both fields and ignore network choices.
			var wire struct {
				Restore struct {
					ID   string `json:"new_vm_id"`
					Name string `json:"new_vm_name"`
				} `json:"restore"`
			}
			if err := json.Unmarshal([]byte(raw), &wire); err != nil || wire.Restore.ID != tc.body["new_vm_id"] || wire.Restore.Name != "Recovered" {
				t.Fatalf("restore identity on wire: %+v, %v", wire, err)
			}
			var name string
			err := a.c.db.QueryRow("SELECT name FROM managed_resources WHERE request_id=?", tc.body["request_id"]).Scan(&name)
			if err != nil || name != command.OperationID || command.Restore.HostID != member.HostID || command.Restore.NetworkMap["old"].NetworkID != "new" {
				t.Fatalf("restore row %q, command %+v: %v", name, command.Restore, err)
			}
		}
		var listed []protocol.Operation
		read(t, a.call("GET", "/api/v1/operations", nil, nil, 200), &listed)
		for _, op := range listed {
			if op.RequestID == tc.body["request_id"] && op.HostID != member.HostID {
				t.Fatalf("%s task history shows host %q, want executing host %q", tc.kind, op.HostID, member.HostID)
			}
		}
	}
	if commands := a.report(masterCert, protocol.ReportRequest{Version: protocol.Version, Sequence: 3, Capabilities: caps,
		Inventory: &protocol.Inventory{Hostname: "master", Managed: masterState}}).Commands; len(commands) != 0 {
		t.Fatalf("master commands: %+v", commands)
	}
	if got := a.report(memberCert, protocol.ReportRequest{Version: protocol.Version, Sequence: 3, Capabilities: caps,
		Inventory: &protocol.Inventory{Hostname: "member", Managed: memberState}}).Commands; len(got) != 2 ||
		!slices.ContainsFunc(got, func(c protocol.Command) bool { return c.Kind == protocol.BackupKindRestoreReplace }) {
		t.Fatalf("member commands: %+v", got)
	}

	// With the master offline the VM's host still takes Back up now and a one-VM run-now.
	a.c.mu.Lock()
	a.c.seen[master.HostID] = time.Now().Add(-2 * a.c.cfg.StaleAfter)
	a.c.mu.Unlock()
	a.call("POST", backupPath, backupBody, nil, 200)
	a.call("POST", backupPath, map[string]string{"request_id": "master-offline", "repository_id": "repo-1"}, nil, 202)
	runNow := base + "/backup-policies/pol-1/run-now"
	var queuedRun map[string]any
	read(t, a.call("POST", runNow, map[string]string{"request_id": "vm-run-1", "vm_id": vmID}, nil, 202), &queuedRun)
	if _, named := queuedRun["name"]; named || queuedRun["policy_id"] != "pol-1" || queuedRun["vm_id"] != vmID {
		t.Fatalf("one-VM run-now reply: %v", queuedRun)
	}
	a.call("POST", runNow, map[string]string{"request_id": "vm-run-1", "vm_id": vmID}, nil, 200)
	restore := map[string]any{"request_id": "restore-master-offline", "host_id": member.HostID, "repository_id": "repo-1", "recovery_point_id": "point-1",
		"new_vm_id": "33333333-3333-4333-8333-333333333333", "new_vm_name": "Recovered offline", "storage_id": "member-storage"}
	a.call("POST", base+"/backup-restore", restore, nil, 202)
	a.call("POST", runNow, map[string]string{"request_id": "vm-run-missing", "vm_id": "99999999-9999-4999-8999-999999999999"}, nil, 404)
	if w := a.call("POST", runNow, map[string]string{"request_id": "job-run-1"}, nil, 409); !strings.Contains(w.Body.String(), "cluster master is offline") {
		t.Fatalf("whole-job run-now refusal: %s", w.Body.String())
	}
	for _, id := range []string{"master-offline", "vm-run-1", "restore-master-offline"} {
		if err := a.c.db.QueryRow("SELECT host_id FROM operations WHERE id=?", id).Scan(&addressed); err != nil || addressed != member.HostID {
			t.Fatalf("%s addressed to %q: %v", id, addressed, err)
		}
	}
	got := a.report(memberCert, protocol.ReportRequest{Version: protocol.Version, Sequence: 4, Capabilities: caps,
		Inventory: &protocol.Inventory{Hostname: "member", Managed: memberState}}).Commands
	if !slices.ContainsFunc(got, func(c protocol.Command) bool { return c.OperationID == "master-offline" }) ||
		!slices.ContainsFunc(got, func(c protocol.Command) bool { return c.OperationID == "restore-master-offline" }) {
		t.Fatalf("member commands with the master offline: %+v", got)
	}
	// The VM's host must itself be online.
	a.c.mu.Lock()
	a.c.seen[member.HostID] = time.Now().Add(-2 * a.c.cfg.StaleAfter)
	a.c.mu.Unlock()
	a.call("POST", runNow, map[string]string{"request_id": "vm-run-2", "vm_id": vmID}, nil, 409)
	// A revoked master is not called offline, whether or not it still reports.
	if _, err := a.c.db.Exec("UPDATE hosts SET revoked=1 WHERE id=?", master.HostID); err != nil {
		t.Fatal(err)
	}
	for i, seen := range []time.Time{time.Now(), time.Now().Add(-2 * a.c.cfg.StaleAfter)} {
		a.c.mu.Lock()
		a.c.seen[master.HostID] = seen
		a.c.mu.Unlock()
		if w := a.call("POST", runNow, map[string]string{"request_id": "job-run-revoked-" + strconv.Itoa(i)}, nil, 409); strings.Contains(w.Body.String(), "offline or not reporting;") {
			t.Fatalf("revoked master refusal %d: %s", i, w.Body.String())
		}
	}
}

func TestControllerBackupNowPendingIncludesReplace(t *testing.T) {
	l := newManagedLab(t)
	var created createdVM
	read(t, l.create("create-backup-replace-gate", l.spec("backup-replace-gate"), 202), &created)
	commands := l.report().Commands
	applied := *commands[0].VM
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})

	cluster := l.a.clusterOf(l.host.HostID)
	var queued map[string]any
	read(t, l.a.call("POST", "/api/v1/clusters/"+cluster+"/backup-restore-replace", map[string]any{
		"request_id": "ctrl-replace-1", "host_id": l.host.HostID, "repository_id": "repo-1",
		"recovery_point_id": "point-1", "original_vm_id": created.VMID, "storage_id": l.storage,
		"confirm_replace": true,
	}, nil, 202), &queued)
	if queued["operation"].(map[string]any)["kind"] != "backup-restore-replace" {
		t.Fatalf("queued replace %#v", queued)
	}
	if w := l.a.call("POST", "/api/v1/vms/"+created.VMID+"/backup", map[string]string{
		"request_id": "ctrl-backup-after-replace", "repository_id": "repo-1",
	}, nil, 409); !strings.Contains(w.Body.String(), "still pending") {
		t.Fatalf("pending replace must block backup-now: %s", w.Body.String())
	}
}

// A retried replace answers with the original request's result even once its VM is gone.
func TestControllerReplaceRetryAfterTheVMIsGoneReplays(t *testing.T) {
	l := newManagedLab(t)
	var created createdVM
	read(t, l.create("create-replace-replay", l.spec("replace-replay"), 202), &created)
	commands := l.report().Commands
	applied := *commands[0].VM
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})
	path := "/api/v1/clusters/" + l.a.clusterOf(l.host.HostID) + "/backup-restore-replace"
	body := map[string]any{"request_id": "replace-replay-1", "repository_id": "repo-1", "recovery_point_id": "point-1",
		"original_vm_id": created.VMID, "storage_id": l.storage, "confirm_replace": true}
	l.a.call("POST", path, body, nil, 202)
	for _, query := range []string{"DELETE FROM appliances WHERE id=?", "DELETE FROM managed_resources WHERE kind='vm-create' AND id=?"} {
		if _, err := l.a.c.db.Exec(query, created.VMID); err != nil {
			t.Fatal(err)
		}
	}
	l.a.call("POST", path, body, nil, 200)
	body["request_id"] = "replace-replay-2"
	l.a.call("POST", path, body, nil, 404)
}

func TestControllerBackupRepositoryRelay(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	cert := certificate(t, master.CertificatePEM)
	a.report(cert, protocol.ReportRequest{
		Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Hostname: "core", Managed: hostDefaults(master.HostID)},
	})

	var queued map[string]any
	read(t, a.call("POST", "/api/v1/clusters/"+cluster+"/backup-repositories", map[string]any{
		"request_id": "repo-reg-1", "id": "repo-1", "name": "Primary NFS", "kind": "nfs",
		"source": map[string]string{"server": "nfs.example.test", "export": "/export/backups"},
	}, nil, 202), &queued)
	op := queued["operation"].(map[string]any)
	if op["kind"] != "backup-repository-register" || queued["repository_id"] != "repo-1" {
		t.Fatalf("queued repository %#v", queued)
	}
	a.call("POST", "/api/v1/clusters/"+cluster+"/backup-repositories", map[string]any{
		"request_id": "repo-reg-1", "id": "repo-1", "name": "Primary NFS", "kind": "nfs",
		"source": map[string]string{"server": "nfs.example.test", "export": "/export/backups"},
	}, nil, 200)

	read(t, a.call("POST", "/api/v1/clusters/"+cluster+"/backup-repositories/repo-1/test", map[string]string{
		"request_id": "repo-test-1",
	}, nil, 202), &queued)
	op = queued["operation"].(map[string]any)
	if op["kind"] != "backup-repository-test" {
		t.Fatalf("queued test %#v", queued)
	}
	// Core names new points' top folder from the cluster's site; the browser never supplies it.
	a.call("POST", "/api/v1/clusters/"+cluster+"/backup-repositories", map[string]any{
		"request_id": "repo-reg-2", "id": "repo-2", "name": "Spoofed", "kind": "nfs", "site_name": "Elsewhere",
		"source": map[string]string{"server": "nfs.example.test", "export": "/export/backups"},
	}, nil, 400)
	var site string
	if err := a.c.db.QueryRow("SELECT s.name FROM sites s JOIN clusters p ON p.site_id=s.id WHERE p.id=?", cluster).Scan(&site); err != nil || site == "" {
		t.Fatalf("site lookup %q %v", site, err)
	}
	sites := map[string]string{}
	for _, command := range a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 2}).Commands {
		if command.BackupRepository != nil {
			sites[command.Kind] = command.BackupRepository.SiteName
		}
	}
	if sites["backup-repository-register"] != site || sites["backup-repository-test"] != "" {
		t.Fatalf("register must carry the cluster's site %q only: %#v", site, sites)
	}
}

func TestControllerBackupRepositoryReplaceConfirmation(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	cert := certificate(t, master.CertificatePEM)
	a.report(cert, protocol.ReportRequest{
		Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Hostname: "core", Managed: hostDefaults(master.HostID)},
	})
	path := "/api/v1/clusters/" + cluster + "/backup-repositories"
	body := func(request, confirmation string) map[string]any {
		return map[string]any{"request_id": request, "id": "repo-1", "name": "Primary NFS", "kind": "nfs",
			"source": map[string]string{"server": "nfs.example.test", "export": "/export/backups"}, "replace_confirmation": confirmation}
	}
	if rec := a.call("POST", path, body("replace-wrong", "repo-2"), nil, 400); !strings.Contains(rec.Body.String(), "replace_confirmation must be the repository ID") {
		t.Fatalf("wrong confirmation was not named: %s", rec.Body.String())
	}
	a.call("POST", path, body("replace-1", "repo-1"), nil, 202)
	for _, command := range a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 2}).Commands {
		if command.Kind == "backup-repository-register" && command.ReplaceRepository == "repo-1" {
			return
		}
	}
	t.Fatal("replace confirmation was not delivered to the cluster master")
}

func TestControllerForgetBackupRepositoryRoute(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{
		Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Hostname: "core", Managed: hostDefaults(master.HostID)},
	})
	path := "/api/v1/clusters/" + cluster + "/backup-repositories/repo-1/forget"
	body := map[string]any{"request_id": "forget-1", "confirmation": "Primary NFS", "recovery_points": 3, "protected_points": 1}
	csrf, cookie := a.csrf, a.cookie
	a.csrf = ""
	a.call("POST", path, body, nil, 403)
	a.csrf, a.cookie = csrf, nil
	a.call("POST", path, body, nil, 401)
	a.cookie = cookie
	a.call("POST", path, map[string]any{"request_id": "repo-1", "confirmation": "Primary NFS"}, nil, 400)
	a.call("POST", path, map[string]any{"request_id": "forget-neg", "recovery_points": -1}, nil, 400)

	var queued struct {
		Operation protocol.Operation `json:"operation"`
	}
	read(t, a.call("POST", path, body, nil, 202), &queued)
	if queued.Operation.ID != "forget-1" || queued.Operation.Kind != "backup-repository-forget" {
		t.Fatalf("queued forget %+v", queued.Operation)
	}
	a.call("POST", path, body, nil, 200)
	body["recovery_points"] = 4
	a.call("POST", path, body, nil, 409)
	for _, command := range a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 2}).Commands {
		if command.Kind == "backup-repository-forget" && command.ForgetRepository != nil && command.ForgetRepository.RepositoryID == "repo-1" &&
			command.ForgetRepository.Confirmation == "Primary NFS" && command.ForgetRepository.RecoveryPoints == 3 && command.ForgetRepository.ProtectedPoints == 1 {
			return
		}
	}
	t.Fatal("forget command was not delivered to the cluster master")
}

func TestControllerOrphanedBackupCleanupRoute(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{
		Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Hostname: "core", Managed: hostDefaults(master.HostID)},
	})
	base := "/api/v1/clusters/" + cluster + "/backup-repositories/repo-1/"
	path := base + "orphan-cleanups"
	confirmation := protocol.OrphanCleanupConfirmation(3, 1, true)
	body := map[string]any{"request_id": "orphans-1", "vm_ids": []string{"vm-gone"}, "include_protected": true,
		"confirmation": confirmation, "recovery_points": 3, "protected_points": 1}
	csrf, cookie := a.csrf, a.cookie
	a.csrf = ""
	a.call("POST", path, body, nil, 403)
	a.csrf, a.cookie = csrf, nil
	a.call("POST", path, body, nil, 401)
	a.call("GET", base+"orphans", nil, nil, 401)
	a.call("GET", base+"orphan-cleanups/orphans-1", nil, nil, 401)
	a.cookie = cookie
	a.call("GET", "/api/v1/clusters/"+cluster+"/backup-repositories/bad%20id/orphans", nil, nil, 400)
	for name, bad := range map[string]map[string]any{
		"request id is the repository": {"request_id": "repo-1", "vm_ids": []string{"vm-gone"}, "recovery_points": 3},
		"no VMs":                       {"request_id": "orphans-2", "recovery_points": 3},
		"repeated VM":                  {"request_id": "orphans-3", "vm_ids": []string{"a", "a"}, "recovery_points": 3},
		"no points":                    {"request_id": "orphans-4", "vm_ids": []string{"a"}},
		"protected above points":       {"request_id": "orphans-5", "vm_ids": []string{"a"}, "recovery_points": 1, "protected_points": 2},
		"VMs and points":               {"request_id": "orphans-6", "vm_ids": []string{"a"}, "recovery_point_ids": []string{"point-1"}, "recovery_points": 1},
		"point count differs":          {"request_id": "orphans-7", "recovery_point_ids": []string{"point-1", "point-2"}, "recovery_points": 3},
		"invalid point id":             {"request_id": "orphans-8", "recovery_point_ids": []string{"../point"}, "recovery_points": 1},
	} {
		t.Run(name, func(t *testing.T) { a.call("POST", path, bad, nil, 400) })
	}

	var queued struct {
		Operation protocol.Operation `json:"operation"`
	}
	read(t, a.call("POST", path, body, nil, 202), &queued)
	if queued.Operation.ID != "orphans-1" || queued.Operation.Kind != "backup-orphan-cleanup" {
		t.Fatalf("queued cleanup %+v", queued.Operation)
	}
	a.call("POST", path, body, nil, 200)
	body["include_protected"] = false
	a.call("POST", path, body, nil, 409)
	points := map[string]any{"request_id": "points-1", "recovery_point_ids": []string{"point-1", "point-2"},
		"confirmation": protocol.OrphanCleanupConfirmation(2, 0, false), "recovery_points": 2, "protected_points": 0}
	a.call("POST", path, points, nil, 202)
	orphans, chosen := false, false
	for _, command := range a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 2}).Commands {
		req := command.OrphanCleanup
		if command.Kind != "backup-orphan-cleanup" || req == nil || req.RepositoryID != "repo-1" {
			continue
		}
		orphans = orphans || req.IncludeProtected && req.Confirmation == confirmation && req.RecoveryPoints == 3 && req.ProtectedPoints == 1 &&
			len(req.VMIDs) == 1 && req.VMIDs[0] == "vm-gone" && len(req.RecoveryPointIDs) == 0
		chosen = chosen || command.OperationID == "points-1" && len(req.VMIDs) == 0 && slices.Equal(req.RecoveryPointIDs, []string{"point-1", "point-2"}) &&
			req.RecoveryPoints == 2 && req.ProtectedPoints == 0
	}
	if !orphans || !chosen {
		t.Fatalf("cleanup commands were not delivered to the cluster master: orphans %v, chosen points %v", orphans, chosen)
	}
}

func TestBackupMasterActionsReturnOperationAndReplay(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{
		Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Hostname: "core", Managed: hostDefaults(master.HostID)},
	})
	protectPath := "/api/v1/clusters/" + cluster + "/backup-protect"
	csrf := a.csrf
	a.csrf = ""
	a.call("POST", protectPath, map[string]any{"request_id": "auth-op", "repository_id": "repo-1", "recovery_point_id": "point-1", "protected": true}, nil, 403)
	a.csrf = csrf
	a.call("POST", protectPath, map[string]any{"request_id": "invalid-op", "repository_id": ""}, nil, 400)
	for _, tc := range []struct {
		path string
		body map[string]any
	}{
		{"backup-protect", map[string]any{"repository_id": "repo-1", "recovery_point_id": "point-1", "protected": true}},
		{"backup-repositories/repo-1/refresh", map[string]any{}},
	} {
		body := tc.body
		body["request_id"] = "op-" + strings.ReplaceAll(tc.path, "/", "-")
		path := "/api/v1/clusters/" + cluster + "/" + tc.path
		for _, want := range []int{202, 200} {
			var reply struct {
				Operation protocol.Operation `json:"operation"`
			}
			read(t, a.call("POST", path, body, nil, want), &reply)
			if reply.Operation.ID != body["request_id"] {
				t.Fatalf("%s operation: %+v", tc.path, reply.Operation)
			}
		}
	}
	a.call("POST", protectPath, map[string]any{
		"request_id": "op-backup-protect", "repository_id": "repo-1", "recovery_point_id": "point-1", "protected": false,
	}, nil, 409)
	other := a.enroll(a.token(a.site(), ""), csr(t))
	otherCluster := a.clusterOf(other.HostID)
	a.call("POST", "/api/v1/clusters/"+otherCluster+"/backup-protect", map[string]any{
		"request_id": "op-backup-protect", "repository_id": "repo-1", "recovery_point_id": "point-1", "protected": true,
	}, nil, 409)
}

func TestBackupRestoreRejectsUnsafeVMID(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	a.call("POST", "/api/v1/clusters/"+a.clusterOf(master.HostID)+"/backup-restore", map[string]any{
		"request_id": "restore-unsafe", "host_id": master.HostID,
		"repository_id": "repo-1", "recovery_point_id": "point-1", "new_vm_id": "../../outside",
		"new_vm_name": "Restored", "storage_id": "storage-1",
	}, nil, 400)
}

func TestBackupPolicyCreateAndUpdatePreserveScheduleID(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	membership := &protocol.ClusterMembership{ClusterID: cluster, MasterHostID: master.HostID, Generation: 1, Members: []protocol.ClusterMember{{HostID: master.HostID, Hostname: master.HostID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"}}}
	existing := protocol.BackupPolicy{
		ID: "existing-policy", ScheduleID: "existing-schedule", ClusterID: cluster, Name: "Existing", Enabled: true,
		RepositoryID: "repo-1", CaptureMode: protocol.BackupCaptureStopped, TimeZone: "UTC",
		Rule:  protocol.BackupScheduleRule{Frequency: protocol.BackupScheduleDaily, Hour: 3},
		VMIDs: []string{"vm-1"}, Retention: protocol.BackupRetention{KeepLatest: 2}, Revision: 1,
	}
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{
		Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{
			Membership: membership, BackupPoliciesReported: true, BackupPolicies: []protocol.BackupPolicy{existing},
		}},
	})
	body := map[string]any{
		"name": "Policy", "enabled": true, "repository_id": "repo-1", "capture_mode": "stopped",
		"time_zone": "UTC", "rule": map[string]any{"frequency": "daily", "hour": 3},
		"vm_ids": []string{}, "retention": map[string]any{"keep_latest": 2},
		"apps": []protocol.BackupPolicyApp{{AppID: labAppID, CaptureMode: protocol.BackupCaptureOnline, Folders: map[string]bool{"DATA": true, "MEDIA": false}}},
	}
	for _, tc := range []struct{ method, path, requestID, wantSchedule string }{
		{"POST", "/api/v1/clusters/" + cluster + "/backup-policies", "create-policy", "new-policy"},
		{"PUT", "/api/v1/clusters/" + cluster + "/backup-policies/existing-policy", "update-policy", "existing-schedule"},
	} {
		body["request_id"] = tc.requestID
		if tc.method == "POST" {
			body["id"] = "new-policy"
			delete(body, "expected_revision")
		} else {
			delete(body, "id")
			body["vm_ids"] = []string{"vm-1"}
			body["expected_revision"] = 1
		}
		a.call(tc.method, tc.path, body, nil, 202)
		var raw string
		if err := a.c.db.QueryRow("SELECT command FROM managed_resources WHERE request_id=?", tc.requestID).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var command protocol.Command
		if err := json.Unmarshal([]byte(raw), &command); err != nil || command.BackupPolicy == nil || command.BackupPolicy.ScheduleID != tc.wantSchedule {
			t.Fatalf("%s schedule: %+v, %v", tc.requestID, command.BackupPolicy, err)
		}
		if !slices.Equal(command.BackupPolicy.VMIDs, body["vm_ids"].([]string)) || len(command.BackupPolicy.Apps) != 1 {
			t.Fatalf("%s workload targets: %+v", tc.requestID, command.BackupPolicy)
		}
		app := command.BackupPolicy.Apps[0]
		if media, explicit := app.Folders["MEDIA"]; app.AppID != labAppID || app.CaptureMode != protocol.BackupCaptureOnline || !app.Folders["DATA"] || !explicit || media {
			t.Fatalf("%s application capture: %+v", tc.requestID, app)
		}
	}
	// Core's reason for an invalid job reaches the caller.
	invalid := map[string]any{"request_id": "create-invalid", "name": "Hourly", "repository_id": "repo-1", "time_zone": "UTC",
		"rule": map[string]any{"frequency": "hourly", "minute": 25}, "vm_ids": []string{"vm-1"}, "retention": map[string]any{"keep_latest": 3}}
	if w := a.call("POST", "/api/v1/clusters/"+cluster+"/backup-policies", invalid, nil, 400); !strings.Contains(w.Body.String(), "interval must be every 1, 2, 3, 4, 6, 8 or 12 hours") {
		t.Fatalf("invalid job refusal: %s", w.Body.String())
	}
	delete(body, "expected_revision")
	body["request_id"] = "missing-revision"
	a.call("PUT", "/api/v1/clusters/"+cluster+"/backup-policies/existing-policy", body, nil, 400)
	body["expected_revision"] = 0
	body["request_id"] = "zero-revision"
	a.call("PUT", "/api/v1/clusters/"+cluster+"/backup-policies/existing-policy", body, nil, 400)
	body["expected_revision"] = 1
	body["request_id"] = "update-policy"
	a.call("PUT", "/api/v1/clusters/"+cluster+"/backup-policies/other-policy", body, nil, 409)
	if _, err := a.c.db.Exec("UPDATE hosts SET inventory='{}' WHERE id=?", master.HostID); err != nil {
		t.Fatal(err)
	}
	body["request_id"] = "update-policy"
	a.call("PUT", "/api/v1/clusters/"+cluster+"/backup-policies/existing-policy", body, nil, 200)
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{
		Version: protocol.Version, Sequence: 2, Inventory: &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{
			Membership: membership, BackupPoliciesReported: true, BackupPolicies: []protocol.BackupPolicy{existing},
			Outcomes: []protocol.ManagedOutcome{{OperationID: "create-policy", Kind: "backup-policy-upsert", ID: "new-policy", Status: "succeeded"}},
		}},
	})
	var status string
	if err := a.c.db.QueryRow("SELECT status FROM operations WHERE id='create-policy'").Scan(&status); err != nil || status != "succeeded" {
		t.Fatalf("policy outcome without direct result: %q, %v", status, err)
	}
}

func TestBackupPolicyOutcomeAdoption(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	for i, status := range []string{"needs_attention", "succeeded"} {
		outcomes := []protocol.ManagedOutcome{{OperationID: "policy-core-1", Kind: "backup-policy-upsert", ID: "policy-1", Status: status}}
		response := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: uint64(i + 1), Inventory: &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{Outcomes: outcomes}}})
		if len(response.Commands) != 0 {
			t.Fatal("adopted policy outcome was dispatched")
		}
		var op protocol.Operation
		if err := a.c.db.QueryRow("SELECT id,kind,request_id,status FROM operations WHERE request_id=?", "adopt-outcome:"+host.HostID+":policy-core-1").Scan(&op.ID, &op.Kind, &op.RequestID, &op.Status); err != nil {
			t.Fatal(err)
		}
		if op.ID != adoptedBackupOperationID(host.HostID, "policy-core-1") || op.Kind != "backup-policy-upsert" || op.Status != status {
			t.Fatalf("policy outcome %+v", op)
		}
	}
}

func TestBackupInventoryRejectsForeignClusterRecords(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	membership := &protocol.ClusterMembership{ClusterID: cluster, MasterHostID: master.HostID, Generation: 1, Members: []protocol.ClusterMember{{HostID: master.HostID, Hostname: master.HostID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"}}}
	foreign := "other-cluster"
	for _, managed := range []*protocol.ManagedState{
		{BackupRepositoriesReported: true, BackupRepositories: []protocol.BackupRepository{{ID: "repo-1", ClusterID: foreign, Name: "Other", Kind: "nfs", Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}}}},
		{BackupPoliciesReported: true, BackupPolicies: []protocol.BackupPolicy{{ID: "policy-1", ScheduleID: "schedule-1", ClusterID: foreign, Name: "Other", RepositoryID: "repo-1", CaptureMode: "stopped", TimeZone: "UTC", Rule: protocol.BackupScheduleRule{Frequency: "daily"}, VMIDs: []string{"vm-1"}, Retention: protocol.BackupRetention{KeepLatest: 1}, Revision: 1}}},
	} {
		managed.Membership = membership
		a.call("POST", "/api/v1/agent/report", protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Hostname: "core", Managed: managed}}, certificate(t, master.CertificatePEM), 400)
	}
}

func TestCoreBackupOutcomeAdoptionRequiresExplicitSettlement(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	inv := &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{}}
	for i, status := range []string{"needs_attention", "", "succeeded", "needs_attention"} {
		inv.Managed.Outcomes = nil
		if status != "" {
			inv.Managed.Outcomes = []protocol.ManagedOutcome{{
				OperationID: "backup-1", Kind: "backup-now", ID: "11111111-1111-4111-8111-111111111111", Status: status,
			}}
		}
		response := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: uint64(i + 1), Inventory: inv})
		if len(response.Commands) != 0 {
			t.Fatal("Controller redispatched a Core-owned backup")
		}
		var operations []protocol.Operation
		read(t, a.call("GET", "/api/v1/operations", nil, nil, 200), &operations)
		want := "needs_attention"
		if i >= 2 {
			want = "succeeded"
		}
		found := false
		for _, operation := range operations {
			if operation.RequestID == "adopt-outcome:"+host.HostID+":backup-1" {
				found = true
				if operation.ID != adoptedBackupOperationID(host.HostID, "backup-1") || operation.Kind != "backup-now" || operation.Status != want {
					t.Fatalf("step %d backup adoption: %#v; want %s", i, operation, want)
				}
			}
		}
		if !found {
			t.Fatal("Core backup history was not adopted")
		}
	}
}

// A capture Core ran for a job belongs to that job, even without a Controller request.
func TestAdoptedBackupJobCaptureNamesItsJob(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(host.HostID)
	membership := &protocol.ClusterMembership{ClusterID: cluster, MasterHostID: host.HostID, Generation: 1, Members: []protocol.ClusterMember{{HostID: host.HostID, Hostname: host.HostID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"}}}
	policy := protocol.BackupPolicy{ID: "pol-1", ScheduleID: "pol-1", ClusterID: cluster, Name: "Nightly", Enabled: true, RepositoryID: "repo-1", CaptureMode: "auto", TimeZone: "UTC",
		Rule: protocol.BackupScheduleRule{Frequency: "daily", Hour: 3}, VMIDs: []string{"vm-1"}, Retention: protocol.BackupRetention{KeepLatest: 2}, Revision: 1}
	vm := "11111111-1111-4111-8111-111111111111"
	a.report(certificate(t, host.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{Membership: membership, BackupPoliciesReported: true, BackupPolicies: []protocol.BackupPolicy{policy},
		Outcomes: []protocol.ManagedOutcome{
			{OperationID: "bso-1", Kind: "backup-now", ID: vm, Action: "pol-1", Status: "succeeded"},
			{OperationID: "bso-2", Kind: "backup-now", ID: vm, Action: "deleted-job", Status: "succeeded"},
			{OperationID: "manual-1", Kind: "backup-now", ID: vm, Status: "succeeded"},
		}}}})
	var operations []protocol.Operation
	read(t, a.call("GET", "/api/v1/operations", nil, nil, 200), &operations)
	want := map[string]string{"bso-1": "Nightly", "bso-2": "deleted-job", "manual-1": ""}
	for _, operation := range operations {
		if id, ok := strings.CutPrefix(operation.RequestID, "adopt-outcome:"+host.HostID+":"); ok {
			if operation.BackupJob != want[id] || operation.VMID != vm {
				t.Fatalf("%s: backup_job %q, vm_id %q; want %q", id, operation.BackupJob, operation.VMID, want[id])
			}
			delete(want, id)
		}
	}
	if len(want) != 0 {
		t.Fatalf("not adopted: %v", want)
	}
}

func TestQueuedAdoptedBackupOutcomesAreNotDispatched(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	inv := &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{Outcomes: []protocol.ManagedOutcome{{
		OperationID: "core-queued-backup", Kind: "backup-now", ID: "11111111-1111-4111-8111-111111111111", Status: "queued",
	}}}}
	response := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: inv})
	if len(response.Commands) != 0 {
		t.Fatalf("adopted queued backup was dispatched: %#v", response.Commands)
	}
	var operations []protocol.Operation
	read(t, a.call("GET", "/api/v1/operations", nil, nil, 200), &operations)
	found := false
	for _, operation := range operations {
		if operation.RequestID == "adopt-outcome:"+host.HostID+":core-queued-backup" {
			found = true
			if operation.Status != "dispatched" || operation.ID != adoptedBackupOperationID(host.HostID, "core-queued-backup") || operation.VMID != inv.Managed.Outcomes[0].ID {
				t.Fatalf("adopted queued backup %#v", operation)
			}
		}
	}
	if !found {
		t.Fatal("queued Core backup was not adopted")
	}
}

func TestBackupAuthorityObservationIsRetainedInInventory(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	membership := &protocol.ClusterMembership{ClusterID: cluster, MasterHostID: master.HostID, Generation: 1, Members: []protocol.ClusterMember{
		{HostID: master.HostID, Hostname: master.HostID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
	}}
	repo := protocol.BackupRepository{
		ID: "repo-1", ClusterID: cluster, Name: "Primary NFS", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"},
	}
	inv := &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{
		Membership: membership, BackupRepositories: []protocol.BackupRepository{repo}, BackupRepositoriesReported: true,
	}}
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: inv})
	var raw string
	if err := a.c.db.QueryRow("SELECT inventory FROM hosts WHERE id=?", master.HostID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var saved protocol.Inventory
	if err := json.Unmarshal([]byte(raw), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Managed == nil || !saved.Managed.BackupRepositoriesReported || len(saved.Managed.BackupRepositories) != 1 || saved.Managed.BackupRepositories[0].ID != "repo-1" {
		t.Fatalf("fresh Controller lost Core backup repository observation: %#v", saved.Managed)
	}
}

func TestControllerDeleteBackupPolicyRoute(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{
		Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Hostname: "core", Managed: hostDefaults(master.HostID)},
	})
	path := "/api/v1/clusters/" + cluster + "/backup-policies/pol-1/delete"
	body := map[string]any{"request_id": "delete-1", "confirmation": "Nightly"}
	csrf, cookie := a.csrf, a.cookie
	a.csrf = ""
	a.call("POST", path, body, nil, 403)
	a.csrf, a.cookie = csrf, nil
	a.call("POST", path, body, nil, 401)
	a.cookie = cookie
	a.call("POST", path, map[string]any{"request_id": "pol-1", "confirmation": "Nightly"}, nil, 400)
	a.call("POST", path, map[string]any{"request_id": "delete-empty"}, nil, 400)
	a.call("POST", "/api/v1/clusters/no-such-cluster/backup-policies/pol-1/delete", map[string]any{"request_id": "delete-none", "confirmation": "Nightly"}, nil, 404)

	var queued struct {
		Operation protocol.Operation `json:"operation"`
	}
	read(t, a.call("POST", path, body, nil, 202), &queued)
	if queued.Operation.ID != "delete-1" || queued.Operation.Kind != "backup-policy-delete" {
		t.Fatalf("queued delete %+v", queued.Operation)
	}
	a.call("POST", path, body, nil, 200)
	a.call("POST", "/api/v1/clusters/"+cluster+"/backup-policies/pol-2/delete", body, nil, 409)
	body["confirmation"] = "Other"
	a.call("POST", path, body, nil, 409)
	for _, command := range a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 2}).Commands {
		if command.Kind == "backup-policy-delete" && command.PolicyDelete != nil && command.PolicyDelete.PolicyID == "pol-1" && command.PolicyDelete.Confirmation == "Nightly" {
			return
		}
	}
	t.Fatal("delete command was not delivered to the cluster master")
}

func TestSilentQueuedAdoptedOutcomeNeedsAttention(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	queued := func(id string) protocol.ManagedOutcome {
		return protocol.ManagedOutcome{OperationID: id, Kind: "backup-now", ID: "11111111-1111-4111-8111-111111111111", Status: "queued"}
	}
	report := func(seq uint64, outcomes ...protocol.ManagedOutcome) {
		inv := &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{Outcomes: outcomes}}
		a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: seq, Inventory: inv})
	}
	status := func(id string) string {
		var s string
		if err := a.c.db.QueryRow("SELECT status FROM operations WHERE request_id=?", "adopt-outcome:"+host.HostID+":"+id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	report(1, queued("old"), queued("new"))
	old := time.Now().UTC().Add(-adoptedQueuedGrace - time.Minute).Format(time.RFC3339Nano)
	if _, err := a.c.db.Exec("UPDATE operations SET updated_at=? WHERE request_id=?", old, "adopt-outcome:"+host.HostID+":old"); err != nil {
		t.Fatal(err)
	}
	report(2, queued("new"))
	if got := status("old"); got != "needs_attention" {
		t.Fatalf("silent queued mirror is %s", got)
	}
	if got := status("new"); got != "dispatched" {
		t.Fatalf("reported queued mirror is %s", got)
	}
}

// Requests the former master took and never answered must not stay dispatched once the
// cluster's current master reports.
func TestFormerMasterDispatchedOperationsSettleFromCurrentMaster(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	var cluster string
	if err := a.c.db.QueryRow("SELECT cluster_id FROM hosts WHERE id=?", master.HostID).Scan(&cluster); err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-adoptedQueuedGrace - time.Minute).Format(time.RFC3339Nano)
	now := stamp()
	for _, h := range []struct{ id, seen string }{{"former", old}, {"live-member", now}} {
		if _, err := a.c.db.Exec("INSERT INTO hosts(id,cluster_id,hostname,last_seen) VALUES(?,?,?,?)", h.id, cluster, h.id, h.seen); err != nil {
			t.Fatal(err)
		}
	}
	for _, op := range [][2]string{{"reported", "former"}, {"unreported", "former"}, {"member-op", "live-member"}} {
		if _, err := a.c.db.Exec("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?)", op[0], op[1], "backup-now", "req-"+op[0], "dispatched", "", old, old, "admin"); err != nil {
			t.Fatal(err)
		}
		if _, err := a.c.db.Exec("INSERT INTO managed_resources VALUES(?,?,?,?,?,?,?,?,?)", "res-"+op[0], "backup-now", cluster, op[1], "vm", "req-"+op[0], "{}", "{}", op[0]); err != nil {
			t.Fatal(err)
		}
	}
	inv := &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{Outcomes: []protocol.ManagedOutcome{{OperationID: "reported", Kind: "backup-now", ID: "11111111-1111-4111-8111-111111111111", Status: "succeeded"}}}}
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: inv})
	for id, want := range map[string]string{"reported": "succeeded", "unreported": "needs_attention", "member-op": "dispatched"} {
		var got string
		if err := a.c.db.QueryRow("SELECT status FROM operations WHERE id=?", id).Scan(&got); err != nil || got != want {
			t.Fatalf("%s is %q (%v), want %q", id, got, err, want)
		}
	}
	var reason string
	if err := a.c.db.QueryRow("SELECT error FROM operations WHERE id='unreported'").Scan(&reason); err != nil || !strings.Contains(reason, "has not reported for a while") || !strings.Contains(reason, "check the host's history") {
		t.Fatalf("unreported operation reason %q (%v) must fit any silent host, not only a former master", reason, err)
	}
}

// A cluster-migrate holds running while Core moves the VM; if its master stops reporting mid-move,
// the current master settles it instead of leaving the task Running forever.
func TestFormerMasterRunningMoveSettlesFromCurrentMaster(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	var cluster string
	if err := a.c.db.QueryRow("SELECT cluster_id FROM hosts WHERE id=?", master.HostID).Scan(&cluster); err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-adoptedQueuedGrace - time.Minute).Format(time.RFC3339Nano)
	for _, h := range []struct{ id, seen string }{{"former", old}, {"live-member", stamp()}} {
		if _, err := a.c.db.Exec("INSERT INTO hosts(id,cluster_id,hostname,last_seen) VALUES(?,?,?,?)", h.id, cluster, h.id, h.seen); err != nil {
			t.Fatal(err)
		}
	}
	for _, op := range [][2]string{{"move", "former"}, {"member-move", "live-member"}} {
		if _, err := a.c.db.Exec("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?)", op[0], op[1], "cluster-migrate", "req-"+op[0], "running", "", old, old, "admin"); err != nil {
			t.Fatal(err)
		}
	}
	inv := &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{}}
	a.report(certificate(t, master.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: inv})
	for id, want := range map[string]string{"move": "needs_attention", "member-move": "running"} {
		var got, reason string
		if err := a.c.db.QueryRow("SELECT status,error FROM operations WHERE id=?", id).Scan(&got, &reason); err != nil || got != want {
			t.Fatalf("%s is %q (%v), want %q", id, got, err, want)
		}
		if want == "needs_attention" && !strings.Contains(reason, "outcome unknown") {
			t.Fatalf("reason %q", reason)
		}
	}
}

// A demoted master still believes it is master, so its report carries master-only catalogs. The
// report must still be accepted for its own outcomes: a returned host settles its own rows.
func TestDemotedMasterReportSettlesItsOwnDispatchedOperation(t *testing.T) {
	a := newClient(t)
	old := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(old.HostID)
	member := func(id string, generation uint64) *protocol.ClusterMembership {
		return &protocol.ClusterMembership{ClusterID: cluster, MasterHostID: id, Generation: generation, Members: []protocol.ClusterMember{{HostID: id, Hostname: id, CertificateSHA256: strings.Repeat("a", 64), Generation: generation, Status: "ready"}}}
	}
	stored, _ := json.Marshal(&protocol.Inventory{Hostname: "new", Managed: &protocol.ManagedState{Membership: member("new-master", 2)}})
	if _, err := a.c.db.Exec("INSERT INTO hosts(id,cluster_id,hostname,last_seen,inventory) VALUES('new-master',?,'new-master',?,?)", cluster, stamp(), string(stored)); err != nil {
		t.Fatal(err)
	}
	if _, err := a.c.db.Exec("UPDATE clusters SET master_host_id='new-master' WHERE id=?", cluster); err != nil {
		t.Fatal(err)
	}
	if _, err := a.c.db.Exec("INSERT INTO operations VALUES('op','"+old.HostID+"','backup-now','req-op','dispatched','',?,?,'admin')", stamp(), stamp()); err != nil {
		t.Fatal(err)
	}
	if _, err := a.c.db.Exec("INSERT INTO managed_resources VALUES(?,?,?,?,?,?,?,?,?)", "res-op", "backup-now", cluster, old.HostID, "vm", "req-op", "{}", "{}", "op"); err != nil {
		t.Fatal(err)
	}
	managed := &protocol.ManagedState{Membership: member(old.HostID, 1), BackupRepositoriesReported: true,
		Outcomes: []protocol.ManagedOutcome{{OperationID: "op", Kind: "backup-now", ID: "11111111-1111-4111-8111-111111111111", Status: "failed", Error: "the new cluster master has no record of this run"}}}
	a.report(certificate(t, old.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Hostname: "core", Managed: managed}})
	var got string
	if err := a.c.db.QueryRow("SELECT status FROM operations WHERE id='op'").Scan(&got); err != nil || got != "failed" {
		t.Fatalf("operation is %q (%v), want failed", got, err)
	}
}

// A run-now without a VM asks the master to run the whole job.
func TestControllerRunWholeBackupJobRoute(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, master.CertificatePEM)
	cluster := a.clusterOf(master.HostID)
	report := func(seq uint64) []protocol.Command {
		return a.report(cert, protocol.ReportRequest{
			Version: protocol.Version, Sequence: seq, Inventory: &protocol.Inventory{Hostname: "core", Managed: hostDefaults(master.HostID)},
		}).Commands
	}
	report(1)
	path := "/api/v1/clusters/" + cluster + "/backup-policies/pol-1/run-now"
	body := map[string]any{"request_id": "run-job-1"}
	a.call("POST", path, map[string]any{"request_id": "pol-1"}, nil, 400)
	csrf := a.csrf
	a.csrf = ""
	a.call("POST", path, body, nil, 403)
	a.csrf = csrf
	var queued struct {
		Operation protocol.Operation `json:"operation"`
	}
	read(t, a.call("POST", path, body, nil, 202), &queued)
	if queued.Operation.ID != "run-job-1" || queued.Operation.Kind != "backup-policy-run-now" {
		t.Fatalf("queued run %+v", queued.Operation)
	}
	a.call("POST", path, body, nil, 200)
	a.call("POST", path, map[string]any{"request_id": "run-job-1", "vm_id": "vm-1"}, nil, 409)
	for _, command := range report(2) {
		if command.Kind == "backup-policy-run-now" && command.OperationID == "run-job-1" {
			if command.VM != nil || command.BackupPolicy == nil || command.BackupPolicy.ID != "pol-1" {
				t.Fatalf("whole-job command names a VM or lost its job: %+v", command)
			}
			return
		}
	}
	t.Fatal("run command was not delivered to the cluster master")
}

func TestBackupRepositoryRefreshRoute(t *testing.T) {
	l := newTransferLab(t)
	var site string
	if err := l.a.c.db.QueryRow("SELECT site_id FROM clusters WHERE id=?", l.master.cluster).Scan(&site); err != nil {
		t.Fatal(err)
	}
	other := l.a.clusterOf(l.a.enroll(l.a.token(site, ""), csr(t)).HostID)
	path := func(cluster string) string {
		return "/api/v1/clusters/" + cluster + "/backup-repositories/repo-1/refresh"
	}
	l.a.call("POST", path(l.master.cluster), map[string]any{"request_id": "repo-1"}, nil, 400)
	scope := accessScope{ClusterID: l.master.cluster}
	holder := scopedAccessClient(t, l.a, "configurer", false, accessEntry{Scope: scope, Permissions: withRequirements("backup.configure")})
	without := scopedAccessClient(t, l.a, "viewer", false, accessEntry{Scope: scope, Permissions: withRequirements("inventory.read")})
	body := map[string]any{"request_id": "refresh-1"}
	without.call("POST", path(l.master.cluster), body, nil, 403)
	holder.call("POST", path(other), body, nil, 404)
	var reply struct {
		Operation protocol.Operation `json:"operation"`
	}
	read(t, holder.call("POST", path(l.master.cluster), body, nil, 202), &reply)
	if reply.Operation.ID != "refresh-1" {
		t.Fatalf("refresh operation: %+v", reply.Operation)
	}
	cmds := l.send(&l.master, nil).Commands
	if len(cmds) != 1 || cmds[0].Kind != "backup-repository-refresh" || cmds[0].BackupRefresh == nil || cmds[0].BackupRefresh.RepositoryID != "repo-1" {
		t.Fatalf("commands: %+v", cmds)
	}
	l.a.call("POST", "/api/v1/clusters/"+l.master.cluster+"/backup-catalog/import", map[string]any{"request_id": "import-1", "repository_id": "repo-1"}, nil, 404)
}

func TestRestoreReportsIDHeldByAnotherCluster(t *testing.T) {
	l := newEnforcementLab(t)
	const vm = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	execSQL(t, l.a, "INSERT INTO operations VALUES('other-create',?,'vm-create','other-create','queued','','','','root')", l.otherHost)
	execSQL(t, l.a, "INSERT INTO managed_resources VALUES(?,'vm-create',?,?,'Other','other-create','{}','{}','other-create')", vm, l.otherCluster, l.otherHost)
	path := "/api/v1/clusters/" + l.cluster + "/backup-restore"
	body := map[string]string{"host_id": l.host.HostID, "repository_id": "repo-1", "recovery_point_id": "point-1", "storage_id": l.storage}
	for _, tc := range []struct{ status, id, held string }{
		{"queued", vm, vm}, {"succeeded", vm, vm}, {"failed", vm, ""}, {"succeeded", l.vm, ""},
	} {
		execSQL(t, l.a, "UPDATE operations SET status=? WHERE id='other-create'", tc.status)
		id := tc.status + "-" + tc.id
		body["request_id"], body["new_vm_id"] = id, tc.id
		l.a.call("POST", path, body, nil, 202)
		var held string
		if err := l.a.c.db.QueryRow("SELECT COALESCE(json_extract(command,'$.restore.held_vm_id'),'') FROM managed_resources WHERE request_id=?", id).Scan(&held); err != nil || held != tc.held {
			t.Errorf("%s held ID %q want %q: %v", id, held, tc.held, err)
		}
	}
	body["request_id"], body["held_vm_id"] = "forged", l.vm
	l.a.call("POST", path, body, nil, 400)
}
