// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func wantAnswer(t *testing.T, what string, w *httptest.ResponseRecorder, status int, message string) {
	t.Helper()
	if w.Code != status || !strings.Contains(w.Body.String(), message) {
		t.Errorf("%s: %d %s, want %d %q", what, w.Code, strings.TrimSpace(w.Body.String()), status, message)
	}
}

// A listed VM whose creation has not succeeded answered 404 "VM not found" on every route but power.
func TestUnfinishedVMAnswersWithItsCreation(t *testing.T) {
	l := newEnforcementLab(t)
	var created createdVM
	read(t, l.create("create-unfinished", l.spec("unfinished-guest"), 202), &created)
	var create protocol.Command
	for _, cmd := range l.report().Commands {
		if cmd.Kind == "vm-create" {
			create = cmd
		}
	}
	vm, snapshot := "/api/v1/vms/"+created.VMID, "/snapshots/11111111-1111-4111-8111-111111111111"
	runNow := "/backup-policies/pol-1/run-now"
	replace := func(cluster, host string) (string, string) {
		return "/api/v1/clusters/" + cluster + "/backup-restore-replace",
			fmt.Sprintf(`{"request_id":"r-replace","host_id":%q,"repository_id":"repo-1","recovery_point_id":"point-1","original_vm_id":%q,"storage_id":%q,"confirm_replace":true}`, host, created.VMID, l.storage)
	}
	replacePath, replaceBody := replace(l.cluster, l.host.HostID)
	routes := []struct{ method, path, body string }{
		{"GET", vm + "/snapshots", ""},
		{"POST", vm + "/snapshots", `{"request_id":"r-snapshot","name":"before"}`},
		{"PATCH", vm + snapshot, `{"request_id":"r-rename","name":"after"}`},
		{"POST", vm + snapshot + "/revert", `{"request_id":"r-revert"}`},
		{"POST", vm + snapshot + "/delete", `{"request_id":"r-snapshot-delete"}`},
		{"POST", vm + "/clone", `{"request_id":"r-clone","new_vm_name":"copy","storage_id":"` + l.storage + `"}`},
		{"POST", vm + "/snapshot-recovery/settle", `{"request_id":"r-settle","outcome":"pivoted"}`},
		{"POST", vm + "/power", `{"request_id":"r-power","action":"start"}`},
		{"POST", vm + "/media", `{"request_id":"r-media","action":"eject"}`},
		{"POST", vm + "/console", `{}`},
		{"GET", vm + "/stats?range=live", ""},
		{"GET", vm + "/backup-capacity", ""},
		{"POST", vm + "/backup", `{"request_id":"r-backup","repository_id":"repo-1"}`},
		{"POST", vm + "/release-retained", `{"request_id":"r-release","confirmation":"unfinished-guest"}`},
		{"POST", vm + "/disks/detach", `{"request_id":"r-detach","disk_name":"disk-0"}`},
		{"POST", vm + "/disks/migrate", `{"request_id":"r-disk-move","disk_name":"disk-0","storage_id":"` + l.storage + `","expected_revision":0}`},
		{"POST", vm + "/disks/attach", `{"request_id":"r-attach","storage_id":"` + l.storage + `","detached_id":"0123456789abcdef","name":"data","bus":"virtio","boot_order":0}`},
		{"POST", vm + "/migrate", `{"request_id":"r-move","target_host_id":"` + l.host.HostID + `"}`},
		{"POST", vm + "/migrate-preview", `{"target_host_id":"` + l.host.HostID + `"}`},
		{"POST", vm + "/migrate-preflight", `{}`},
		{"POST", vm + "/cross-site/preflight", `{"destination_host_id":"` + l.otherHost + `"}`},
		{"POST", vm + "/cross-site/migrate", `{"request_id":"r-cross","destination_host_id":"` + l.otherHost + `"}`},
		{"POST", replacePath, replaceBody},
		{"POST", "/api/v1/clusters/" + l.cluster + runNow, `{"request_id":"r-run","vm_id":"` + created.VMID + `"}`},
	}
	for _, route := range routes {
		wantAnswer(t, route.method+" "+route.path, serve(l.a, route.method, route.path, route.body), 409, "This VM is still being created.")
	}
	if w := l.update("r-update", created.VMID, l.spec("unfinished-guest"), 409); !strings.Contains(w["error"].(string), "This VM is still being created.") {
		t.Errorf("edit: %v", w)
	}

	remove := `{"request_id":"r-delete","delete_disks":true}`
	wantAnswer(t, "delete while creating", serve(l.a, "DELETE", vm, remove), 409, "This VM is still being created.")
	l.report(protocol.Result{OperationID: create.OperationID, Status: "needs_attention", Error: "disk allocation interrupted"})
	for _, route := range routes {
		wantAnswer(t, route.method+" "+route.path, serve(l.a, route.method, route.path, route.body), 409, "This VM was not fully created. Open its create task to see why.")
		unknown := func(text string) string {
			return strings.ReplaceAll(text, created.VMID, "22222222-2222-4222-8222-222222222222")
		}
		wantAnswer(t, "unknown VM: "+route.method+" "+route.path, serve(l.a, route.method, unknown(route.path), unknown(route.body)), 404, "VM not found")
	}
	if commands := l.report().Commands; len(commands) != 0 {
		t.Fatalf("an unfinished VM was given work: %+v", commands)
	}

	// Scoped accounts: the reason in scope, 403 without the permission, and no sign of the VM outside it.
	list, take := routes[0], routes[1]
	here := accessScope{ClusterID: l.cluster}
	operator := scopedAccessClient(t, l.a, "unfinished-operator", false, accessEntry{Scope: here, Permissions: withRequirements("config.read", "snapshot.create")})
	wantAnswer(t, "operator lists", serve(operator, list.method, list.path, list.body), 409, "This VM was not fully created.")
	wantAnswer(t, "operator takes", serve(operator, take.method, take.path, take.body), 409, "This VM was not fully created.")
	viewer := scopedAccessClient(t, l.a, "unfinished-viewer", false, accessEntry{Scope: here, Permissions: withRequirements("config.read")})
	wantAnswer(t, "viewer takes", serve(viewer, take.method, take.path, take.body), 403, "snapshot.create permission required")
	blind := scopedAccessClient(t, l.a, "unfinished-blind", false, accessEntry{Scope: here, Permissions: []string{"config.read"}})
	wantAnswer(t, "no inventory.read lists", serve(blind, list.method, list.path, list.body), 403, "inventory.read permission required")
	outsider := scopedAccessClient(t, l.a, "unfinished-outsider", false, accessEntry{Scope: accessScope{ClusterID: l.otherCluster},
		Permissions: withRequirements("config.read", "snapshot.create", "restore.overwrite", "backup.configure")})
	wantAnswer(t, "outsider lists", serve(outsider, list.method, list.path, list.body), 404, "resource not found")
	wantAnswer(t, "outsider takes", serve(outsider, take.method, take.path, take.body), 404, "resource not found")
	// A VM named in the body of a route on the outsider's own cluster is not disclosed either.
	replacePath, replaceBody = replace(l.otherCluster, l.otherHost)
	wantAnswer(t, "outsider replaces", serve(outsider, "POST", replacePath, replaceBody), 404, "VM not found")
	wantAnswer(t, "outsider backs up", serve(outsider, "POST", "/api/v1/clusters/"+l.otherCluster+runNow, `{"request_id":"r-run-other","vm_id":"`+created.VMID+`"}`), 404, "VM not found")

	// A failed creation is no longer listed, so it is unknown again.
	execSQL(t, l.a, "UPDATE operations SET status='failed' WHERE id=?", create.OperationID)
	wantAnswer(t, "failed create", serve(operator, list.method, list.path, list.body), 404, "resource not found")
	wantAnswer(t, "failed create, full access", serve(l.a, "DELETE", vm, `{"request_id":"r-delete-failed"}`), 404, "VM not found")
}

// A VM whose creation needs attention is deleted by its host like any other, and its task stays readable.
func TestUnfinishedVMCanBeDeleted(t *testing.T) {
	l := newEnforcementLab(t)
	var created createdVM
	read(t, l.create("create-stuck", l.spec("stuck-guest"), 202), &created)
	l.report()
	l.report(protocol.Result{OperationID: created.Operation.ID, Status: "needs_attention", Error: "disk allocation interrupted"})
	vm, body := "/api/v1/vms/"+created.VMID, `{"request_id":"r-delete","delete_disks":true}`

	here := accessScope{ClusterID: l.cluster}
	viewer := scopedAccessClient(t, l.a, "stuck-viewer", false, accessEntry{Scope: here, Permissions: withRequirements("config.read")})
	wantAnswer(t, "viewer deletes", serve(viewer, "DELETE", vm, body), 403, "vm.delete permission required")
	outsider := scopedAccessClient(t, l.a, "stuck-outsider", false, accessEntry{Scope: accessScope{ClusterID: l.otherCluster}, Permissions: withRequirements("config.read", "vm.delete")})
	wantAnswer(t, "outsider deletes", serve(outsider, "DELETE", vm, body), 404, "resource not found")

	task := "/api/v1/operations?id=" + created.Operation.ID
	for name, want := range map[*testClient]int{l.a: 1, viewer: 1, outsider: 0} {
		var found []protocol.Operation
		read(t, serve(name, "GET", task, ""), &found)
		if len(found) != want || want == 1 && (found[0].ID != created.Operation.ID || found[0].Error != "disk allocation interrupted") {
			t.Fatalf("task by ID: %+v, want %d", found, want)
		}
	}

	wantAnswer(t, "delete", serve(l.a, "DELETE", vm, body), 202, `"kind":"vm-delete"`)
	wantAnswer(t, "same delete again", serve(l.a, "DELETE", vm, body), 200, `"kind":"vm-delete"`)
	wantAnswer(t, "second delete", serve(l.a, "DELETE", vm, `{"request_id":"r-delete-2"}`), 409, "still pending")
	commands := l.report().Commands
	if len(commands) != 1 || commands[0].Delete == nil || commands[0].Delete.VMID != created.VMID || commands[0].Delete.HostID != l.host.HostID || !commands[0].Delete.DeleteDisks {
		t.Fatalf("dispatched %+v", commands)
	}
	l.reportState("", &protocol.ManagedState{DeletedVMs: []protocol.VMTombstone{{ID: created.VMID, ClusterID: l.cluster, HostID: l.host.HostID, Tombstone: true}}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})
	var vms []managedAppliance
	read(t, l.a.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
	if slices.ContainsFunc(vms, func(v managedAppliance) bool { return v.ID == created.VMID }) {
		t.Fatalf("deleted VM still listed: %+v", vms)
	}
}
