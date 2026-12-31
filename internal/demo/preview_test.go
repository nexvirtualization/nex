// SPDX-License-Identifier: AGPL-3.0-only
package demo

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestReadOnlyPreviews(t *testing.T) {
	s := testServer(t)
	stamp := s.now().UTC()
	s.fixtures = newFixtures(stamp)
	before := newFixtures(stamp)
	cookie, csrf := login(t, s)
	headers := map[string]string{"Origin": "https://demo.example.com", "X-CSRF-Token": csrf}
	const move = "/api/v1/vms/demo-vm-01/migrate-preview"
	const preflight = "/api/v1/vms/demo-vm-01/migrate-preflight"
	const evacuation = "/api/v1/clusters/cluster-harbor/members/cluster-harbor-host-1/evacuation/preview"
	const restore = "/api/v1/clusters/cluster-harbor/backup-restore/preview"
	const restoreBody = `{"request_id":"demo","repository_id":"cluster-harbor-backup-1","host_id":"cluster-harbor-host-1","recovery_point_id":"demo-vm-01-point-0","network_map":{"dmz":{"network_id":"cluster-harbor-network-1"}}}`
	const target = `{"target_host_id":"cluster-harbor-host-2"}`
	for _, tc := range []struct {
		path, body string
		status     int
	}{
		{restore, restoreBody, 200}, {restore, "{}", 400},
		{preflight, "{}", 200}, {preflight, target, 400}, {preflight, "null", 400}, {move, target, 200}, {evacuation, "{}", 200}, {move, "{}", 400}, {move, `{"all_hosts":true}`, 400}, {move, target + "{}", 400},
		{move, `{"target_host_id":"absent"}`, 404}, {strings.Replace(move, "demo-vm-01", "absent", 1), target, 404}, {move, `{"target_host_id":"cluster-lab-host-1"}`, 409},
		{evacuation, `{"action":"evacuate"}`, 400}, {strings.Replace(evacuation, "cluster-harbor-host-1", "absent", 1), "", 404}, {strings.Replace(evacuation, "cluster-harbor-host-1", "cluster-lab-host-1", 1), "", 409},
		{strings.TrimSuffix(move, "-preview"), target, 403}, {strings.TrimSuffix(evacuation, "/preview"), "{}", 403}, {evacuation + "/execute", "{}", 403},
	} {
		w := request(s, "POST", tc.path, tc.body, cookie, headers)
		if w.Code != tc.status {
			t.Fatalf("%s %s: %d %s", tc.path, tc.body, w.Code, w.Body.String())
		}
		if tc.status != 200 {
			continue
		}
		if request(s, "POST", tc.path, tc.body, cookie, headers).Body.String() != w.Body.String() {
			t.Fatal("unstable preview")
		}
		if request(s, "POST", tc.path, tc.body, nil, headers).Code != 401 || request(s, "POST", tc.path, tc.body, cookie, nil).Code != 403 || request(s, "POST", tc.path, tc.body, cookie, map[string]string{"Origin": "https://other.example", "X-CSRF-Token": csrf}).Code != 403 {
			t.Fatal("preview admission", tc.path)
		}
		if tc.path == restore {
			var p protocol.RestorePreview
			if json.Unmarshal(w.Body.Bytes(), &p) != nil || len(p.Adapters) != 2 || p.Adapters[1].TargetName != "Workloads" || len(p.Advisories) == 0 {
				t.Fatal(w.Body.String())
			}
		} else if tc.path == preflight {
			var p protocol.ClusterVMMovePreview
			if json.Unmarshal(w.Body.Bytes(), &p) != nil || len(p.Targets) != 5 || p.Targets[0].Blocker == "" {
				t.Fatal(w.Body.String())
			}
		} else if tc.path == move {
			var p protocol.ClusterVMMovePreview
			if json.Unmarshal(w.Body.Bytes(), &p) != nil || p.VMID != "demo-vm-01" || p.TargetHostID != "cluster-harbor-host-2" || !p.Live || p.Blocker != "" {
				t.Fatal(w.Body.String())
			}
		} else {
			var p protocol.ClusterEvacuationPreview
			if json.Unmarshal(w.Body.Bytes(), &p) != nil || p.HostID != "cluster-harbor-host-1" || len(p.VMs) != 4 || p.VMs[0].VMID != "demo-vm-01" || p.VMs[0].TargetHostID != "cluster-harbor-host-2" {
				t.Fatal(w.Body.String())
			}
		}
	}
	if !reflect.DeepEqual(before.lists["vms"], s.fixtures.lists["vms"]) {
		t.Fatal("preview changed VM fixtures")
	}
}
