// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// The previous release's name for "backups at once" is still read, and never sent on.
func TestBackupPolicyAcceptsTheOldLimitName(t *testing.T) {
	const oldName = "max_concurrent_per_host"
	l := newManagedLab(t)
	report := func(managed string) protocol.ReportResponse {
		l.seq++
		body := fmt.Sprintf(`{"version":%d,"sequence":%d,"inventory":{"hostname":"core","managed":%s}}`, protocol.Version, l.seq, managed)
		w := l.a.call(http.MethodPost, "/api/v1/agent/report", body, l.cert, http.StatusOK)
		if strings.Contains(w.Body.String(), oldName) {
			t.Fatalf("Core was sent the old name: %s", w.Body)
		}
		var out protocol.ReportResponse
		read(t, w, &out)
		return out
	}

	// An older Core reports its policy under the old name.
	managed, err := json.Marshal(protocol.ManagedState{Membership: &protocol.ClusterMembership{ClusterID: l.cluster, MasterHostID: l.host.HostID, Generation: 1, Members: []protocol.ClusterMember{
		{HostID: l.host.HostID, Hostname: "core", CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"}}}, BackupPoliciesReported: true, BackupPolicies: []protocol.BackupPolicy{{
		ID: "pol-1", ScheduleID: "sch-1", ClusterID: l.cluster, Name: "Nightly", RepositoryID: "repo-1", Revision: 1,
		CaptureMode: protocol.BackupCaptureStopped, TimeZone: "UTC", Rule: protocol.BackupScheduleRule{Frequency: protocol.BackupScheduleDaily},
		VMIDs: []string{"vm-1"}, Retention: protocol.BackupRetention{KeepLatest: 2},
		Limits: protocol.BackupPolicyLimits{MaxConcurrent: 1},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	older := strings.Replace(string(managed), `"max_concurrent":1`, `"`+oldName+`":1`, 1)
	if older == string(managed) {
		t.Fatalf("no limit to rename in %s", managed)
	}
	report(older)
	base := "/api/v1/clusters/" + l.cluster + "/backup-policies"
	if got := l.a.call(http.MethodGet, base, nil, nil, 200).Body.String(); strings.Contains(got, oldName) || !strings.Contains(got, `"max_concurrent":1`) {
		t.Fatalf("policies: %s", got)
	}

	body := func(requestID, limits string) string {
		return `{"request_id":"` + requestID + `","expected_revision":1,"name":"Nightly","repository_id":"repo-1","time_zone":"UTC",` +
			`"rule":{"frequency":"daily"},"vm_ids":["vm-1"],"retention":{"keep_latest":2},"limits":` + limits + `}`
	}
	for _, tc := range []struct {
		name, method, path string
	}{{"create", http.MethodPost, base}, {"update", http.MethodPut, base + "/pol-1"}} {
		request := func(id, limits string) string {
			raw := body(tc.name+id, limits)
			if tc.method == http.MethodPost {
				raw = strings.Replace(raw, `"expected_revision":1,`, "", 1)
			}
			return raw
		}
		l.a.call(tc.method, tc.path, request("-old", `{"`+oldName+`":1}`), nil, 202)
		l.a.call(tc.method, tc.path, request("-both", `{"max_concurrent":4,"`+oldName+`":1}`), nil, 202)
		// The previous release queued the command, and saved the request, under the old name.
		if _, err := l.a.c.db.Exec("UPDATE managed_resources SET command=replace(command,'max_concurrent\"','"+oldName+"\"') WHERE request_id=?", tc.name+"-old"); err != nil {
			t.Fatal(err)
		}
		l.a.call(tc.method, tc.path, request("-old", `{"`+oldName+`":1}`), nil, 200)

		for _, limits := range []string{`{"max_concurrent":33}`, `{"` + oldName + `":33}`} {
			if got := l.a.call(tc.method, tc.path, request("-big", limits), nil, 400).Body.String(); !strings.Contains(got, "choose 1 to 32 backups at once") {
				t.Fatalf("%s %s: %s", tc.name, limits, got)
			}
		}
		if got := decodeErrorField(t, l.a.call(tc.method, tc.path, request("-unknown", `{"surprise":1}`), nil, 400).Body.Bytes()); got != `invalid JSON request: unknown field "surprise"` {
			t.Fatalf("%s unknown limit: %s", tc.name, got)
		}
	}

	sent := map[string]int{}
	for _, cmd := range report(older).Commands {
		if cmd.BackupPolicy != nil {
			sent[cmd.OperationID] = cmd.BackupPolicy.Limits.MaxConcurrent
		}
	}
	want := map[string]int{"create-old": 1, "create-both": 4, "update-old": 1, "update-both": 4}
	if fmt.Sprint(sent) != fmt.Sprint(want) {
		t.Fatalf("Core was sent %v, want %v", sent, want)
	}
}
