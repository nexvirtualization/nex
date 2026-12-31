// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"testing"
)

func TestRestorePolicyGrantsFollowTargetCluster(t *testing.T) {
	l := newEnforcementLab(t)
	user := scopedAccessClient(t, l.a, "restorer", false,
		accessEntry{Scope: accessScope{SiteID: l.site}, Permissions: withRequirements("restore.overwrite", "snapshot.policy")},
		accessEntry{Scope: accessScope{ClusterID: l.otherCluster}, Permissions: withRequirements("cluster.configure", "backup.configure")})
	for _, kind := range []string{"backup-restore", "backup-restore-replace"} {
		path := "/api/v1/clusters/" + l.cluster + "/" + kind
		body := map[string]any{"request_id": kind, "host_id": l.host.HostID, "repository_id": "repo-1", "recovery_point_id": "point-1", "storage_id": l.storage}
		key := "restore"
		if kind == "backup-restore" {
			body["new_vm_id"] = l.vm
			body["new_vm_name"] = "Restored"
		} else {
			body["original_vm_id"], body["confirm_replace"] = l.vm, true
			key = "restore_replace"
		}
		body["policy_grants"] = map[string]bool{"ha": true}
		user.call("POST", path, body, nil, 400)
		delete(body, "policy_grants")
		user.call("POST", path, body, nil, 202)
		var raw string
		if err := l.a.c.db.QueryRow("SELECT command FROM managed_resources WHERE request_id=?", kind).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var cmd map[string]json.RawMessage
		if err := json.Unmarshal([]byte(raw), &cmd); err != nil {
			t.Fatal(err)
		}
		var req struct {
			Grants map[string]bool `json:"policy_grants"`
		}
		if err := json.Unmarshal(cmd[key], &req); err != nil || !req.Grants["snapshot"] || req.Grants["backup"] || req.Grants["ha"] {
			t.Fatalf("%s grants: %s (%v)", kind, raw, err)
		}
	}
}
