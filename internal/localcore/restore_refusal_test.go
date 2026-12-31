// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

// The local page must show Core's reason for refusing a restore, including a damaged backup.
func TestLocalRestoreShowsCoresRefusal(t *testing.T) {
	s, a, m := openParityMaster(t)
	_, refusal := agent.UpsertClusterSnapshotPolicy(a.store, protocol.SnapshotPolicy{ID: "pol-1", ClusterID: m.ClusterID, Name: "Nightly", Enabled: true,
		TimeZone: "UTC", Rule: protocol.BackupScheduleRule{Frequency: protocol.BackupScheduleDaily, Hour: 2}, VMIDs: []string{"vm-gone"}, Keep: 7, Revision: 1})
	reason := agent.BackupRefusalReason(refusal)
	if reason == "" {
		t.Fatalf("not a refusal: %v", refusal)
	}
	requests := backupIngressChannel(t, s)
	cookie, csrf := loginLocal(t, s)
	for _, tc := range []struct {
		err    error
		status int
		text   string
	}{
		{refusal, http.StatusConflict, reason},
		{errors.New("open /srv/private: input/output error"), http.StatusServiceUnavailable, "backup operation unavailable"},
	} {
		go func() { (<-requests).Reply <- agent.BackupResponse{Err: tc.err} }()
		w := callLocal(s, http.MethodPost, "/api/local/v1/cluster/backup-restore", map[string]any{"operation_id": "restore-1", "repository_id": "repo-1",
			"recovery_point_id": "point-1", "new_vm_id": "11111111-1111-4111-8111-111111111111", "new_vm_name": "Restored", "storage_id": "storage-1"}, cookie, csrf, "https://core.test")
		if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.text) || strings.Contains(w.Body.String(), "/srv") {
			t.Errorf("%v = %d %s", tc.err, w.Code, w.Body)
		}
		// An application restore first asks whether the operation is known, then sends it.
		go func() {
			for range 2 {
				(<-requests).Reply <- agent.BackupResponse{Err: tc.err}
			}
		}()
		w = callLocal(s, http.MethodPost, "/api/local/v1/cluster/app-restore-replace", map[string]any{"request_id": "app-restore-1", "app_id": testAppsID, "repository_id": "repo-1",
			"recovery_point_id": "point-1", "confirm_replace": true}, cookie, csrf, "https://core.test")
		if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.text) || strings.Contains(w.Body.String(), "/srv") {
			t.Errorf("application: %v = %d %s", tc.err, w.Code, w.Body)
		}
	}
}
