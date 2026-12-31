// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func zfsReplaceBody(l *joinLab, requestID string) map[string]any {
	return map[string]any{"request_id": requestID, "repository_id": "zfs-1", "cluster_id": l.master.cluster, "host_id": l.master.id,
		"old_device": "/dev/disk/by-id/disk-old", "device": map[string]any{
			"by_id": "/dev/disk/by-id/disk-new", "serial": "new-serial", "size_bytes": 1 << 30, "fingerprint": strings.Repeat("a", 64),
		}}
}

// newZFSReplaceLab is one enrolled cluster master that provisions and repairs ZFS storage.
func newZFSReplaceLab(t *testing.T) *joinLab {
	t.Helper()
	l := newJoinLab(t)
	l.send(&l.master, nil)
	return l
}

const zfsReplacePath = "/api/v1/storage/zfs/replace"

// The cluster master owns the repository record, so the command goes to it even when a member
// holds the pool; only Core decides whether the disks are what it was told.
func TestZFSReplaceReachesTheClusterMaster(t *testing.T) {
	l := newZFSReplaceLab(t)
	var accepted struct {
		Operation protocol.Operation `json:"operation"`
	}
	read(t, l.a.call("POST", zfsReplacePath, zfsReplaceBody(l, "replace-1"), nil, 202), &accepted)
	if accepted.Operation.Kind != "storage-zfs-replace" {
		t.Fatalf("unexpected acceptance: %+v", accepted)
	}
	if commands := l.send(&l.member, nil).Commands; len(commands) != 0 {
		t.Fatalf("another host was sent the command: %+v", commands)
	}
	commands := l.send(&l.master, nil).Commands
	if len(commands) != 1 || commands[0].ZFSReplace == nil || commands[0].Kind != "storage-zfs-replace" {
		t.Fatalf("the cluster master did not receive the command: %+v", commands)
	}
	request := commands[0].ZFSReplace
	if request.RepositoryID != "zfs-1" || request.HostID != l.master.id || request.OldDevice != "/dev/disk/by-id/disk-old" || request.Device.ByID != "/dev/disk/by-id/disk-new" || request.OperationID != commands[0].OperationID {
		t.Fatalf("unexpected command: %+v", request)
	}
	if err := request.Valid(); err != nil {
		t.Fatalf("delivered request is invalid: %v", err)
	}
	var replay struct {
		Operation protocol.Operation `json:"operation"`
	}
	read(t, l.a.call("POST", zfsReplacePath, zfsReplaceBody(l, "replace-1"), nil, 200), &replay)
	if replay.Operation.ID != accepted.Operation.ID {
		t.Fatalf("exact retry did not replay: %+v", replay)
	}
	changed := zfsReplaceBody(l, "replace-1")
	changed["old_device"] = "/dev/disk/by-id/disk-other"
	l.a.call("POST", zfsReplacePath, changed, nil, 409)
}

func TestZFSReplaceRefusesInvalidInput(t *testing.T) {
	l := newZFSReplaceLab(t)
	for name, mutate := range map[string]func(map[string]any){
		"no repository":       func(body map[string]any) { delete(body, "repository_id") },
		"no host":             func(body map[string]any) { delete(body, "host_id") },
		"unstable old device": func(body map[string]any) { body["old_device"] = "/dev/sdb" },
		"same disk":           func(body map[string]any) { body["old_device"] = "/dev/disk/by-id/disk-new" },
		"no fingerprint":      func(body map[string]any) { body["device"].(map[string]any)["fingerprint"] = "" },
		"wrong confirmation": func(body map[string]any) {
			body["device"].(map[string]any)["erase_confirmation"] = "/dev/disk/by-id/other"
		},
	} {
		body := zfsReplaceBody(l, "replace-"+strings.ReplaceAll(name, " ", "-"))
		mutate(body)
		if code := l.a.call("POST", zfsReplacePath, body, nil, 400).Code; code != 400 {
			t.Fatalf("%s was accepted with %d", name, code)
		}
	}
}

// Only fresh, unrevoked members of the selected cluster qualify.
func TestZFSReplaceChecksSelectedHostMembership(t *testing.T) {
	l := newZFSReplaceLab(t)
	l.send(&l.member, nil)
	foreign := zfsReplaceBody(l, "replace-foreign-host")
	foreign["host_id"] = l.member.id
	if body := l.a.call("POST", zfsReplacePath, foreign, nil, 409).Body.String(); !strings.Contains(body, "online and in the selected cluster") {
		t.Fatalf("a foreign-cluster host was refused for another reason: %s", body)
	}

	l = newZFSReplaceLab(t)
	membership := l.transferMembership(2, l.master.id)
	l.master.inv.Managed.Membership, l.member.inv.Managed.Membership = membership, membership
	l.master.inv.Managed.Authority = labAuthority(9)
	l.send(&l.master, nil)
	l.send(&l.member, nil)
	l.a.call("POST", "/api/v1/hosts/"+l.member.id+"/revoke", nil, nil, 200)
	revoked := zfsReplaceBody(l, "replace-revoked-host")
	revoked["host_id"] = l.member.id
	if body := l.a.call("POST", zfsReplacePath, revoked, nil, 409).Body.String(); !strings.Contains(body, "online and in the selected cluster") {
		t.Fatalf("a revoked host was refused for another reason: %s", body)
	}
}
