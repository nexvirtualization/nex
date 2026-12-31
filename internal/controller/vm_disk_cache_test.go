// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

var diskCacheCaps = []string{}

// appliedWithCache creates a VM and reports it back the way Core stores it: every disk with a cache mode.
func appliedWithCache(t *testing.T, l *managedLab, name, state string) (string, protocol.VMCreateSpec) {
	t.Helper()
	var created createdVM
	read(t, l.create("create-"+name, l.spec(name), 202), &created)
	cmd := l.report().Commands[0]
	applied := *cmd.VM
	applied.Disks = append([]protocol.VMDisk(nil), applied.Disks...)
	for i := range applied.Disks {
		applied.Disks[i].Cache = "none"
	}
	l.reportState(state, &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}, protocol.Result{OperationID: cmd.OperationID, Status: "succeeded"})
	return created.VMID, applied
}

func TestVMUpdateWithoutCacheOnARunningVMNeedsNoStop(t *testing.T) {
	l := newManagedLab(t, diskCacheCaps...)
	id, applied := appliedWithCache(t, l, "guest", "running")

	edit := l.spec("guest")
	edit.Description = "renamed by an older client"
	if edit.Disks[0].Cache != "" {
		t.Fatalf("the request must leave the cache mode empty: %+v", edit.Disks)
	}
	l.update("edit-description", id, edit, 202)
	cmds := l.reportState("running", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}).Commands
	if len(cmds) != 1 || cmds[0].VM == nil || cmds[0].VM.Disks[0].Cache != "" {
		t.Fatalf("the Controller must forward the request unchanged and leave the default to Core: %+v", cmds)
	}
}

func TestVMCacheChangeOnARunningVMIsRefused(t *testing.T) {
	l := newManagedLab(t, diskCacheCaps...)
	id, applied := appliedWithCache(t, l, "guest", "running")

	edit := l.spec("guest")
	edit.Disks[0].Cache = "writeback"
	if r := l.update("cache-running", id, edit, 409); !strings.Contains(r["error"].(string), "stop the VM first to change disk system's cache mode") {
		t.Fatal(r)
	}
	// Restating the stored mode is not a change.
	same := l.spec("guest")
	same.Disks[0].Cache = "none"
	l.update("cache-same", id, same, 202)
	l.reportState("shut off", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}})
}

func TestVMDiskCachePermissions(t *testing.T) {
	l := newManagedLab(t, diskCacheCaps...)
	id, _ := appliedWithCache(t, l, "guest", "shut off")
	other := l.a.enroll(l.a.token(l.a.site(), ""), csr(t))
	otherCluster := l.a.clusterOf(other.HostID)

	scope := accessScope{ClusterID: l.cluster}
	viewer := scopedAccessClient(t, l.a, "viewer-cache", false, accessEntry{Scope: scope, Permissions: []string{"inventory.read"}})
	creator := scopedAccessClient(t, l.a, "creator-cache", false, accessEntry{Scope: scope, Permissions: []string{"inventory.read", "config.read", "vm.create"}})
	editor := scopedAccessClient(t, l.a, "editor-cache", false, accessEntry{Scope: scope, Permissions: []string{"inventory.read", "config.read", "vm.edit"}})
	outsider := scopedAccessClient(t, l.a, "outside-cache", false, accessEntry{Scope: accessScope{ClusterID: otherCluster}, Permissions: []string{"inventory.read", "config.read", "vm.create", "vm.edit"}})

	create := func(request string) createVMRequest {
		v := l.spec("cached-" + request)
		v.Disks[0].Cache = "writeback"
		return createVMRequest{RequestID: request, VMCreateSpec: v}
	}
	edit := l.spec("guest")
	edit.Disks[0].Cache = "writeback"
	update := func(request string) updateVMRequest {
		return updateVMRequest{RequestID: request, VMCreateSpec: edit}
	}

	viewer.call("POST", "/api/v1/vms", create("p-create-viewer"), nil, 403)
	editor.call("POST", "/api/v1/vms", create("p-create-editor"), nil, 403)
	outsider.call("POST", "/api/v1/vms", create("p-create-outside"), nil, 404)
	creator.call("POST", "/api/v1/vms", create("p-create-ok"), nil, 202)

	viewer.call("PUT", "/api/v1/vms/"+id, update("p-edit-viewer"), nil, 403)
	creator.call("PUT", "/api/v1/vms/"+id, update("p-edit-creator"), nil, 403)
	outsider.call("PUT", "/api/v1/vms/"+id, update("p-edit-outside"), nil, 404)
	editor.call("PUT", "/api/v1/vms/"+id, update("p-edit-ok"), nil, 202)
}

// An older client leaves cache empty. Its USB-only edit of a running VM whose NICs have no ID
// yet must still go out as USB-only, not as a NIC renumbering the engine refuses while running.
func TestUSBOnlyEditWithoutCacheStaysLive(t *testing.T) {
	l := newManagedLab(t, diskCacheCaps...)
	id, applied := appliedWithCache(t, l, "guest", "running")
	if applied.NICs[0].ID != "" {
		t.Fatalf("the VM needs a NIC without an ID: %+v", applied.NICs)
	}
	edit := applied
	edit.Disks = []protocol.VMDisk{applied.Disks[0]}
	edit.Disks[0].Cache = ""
	edit.USBDevices = controllerUSBFixture()
	l.update("usb-older-client", id, edit, 202)
	cmds := l.reportState("running", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{applied}}).Commands
	if len(cmds) != 1 || cmds[0].NormalizeNICs {
		t.Fatalf("a USB-only edit asked Core to renumber NICs: %+v", cmds)
	}
}
