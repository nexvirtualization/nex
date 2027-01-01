// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestProtectionSummaryDurableRetry(t *testing.T) {
	s := seedBackupMaster(t)
	now := time.Now().UTC()
	app := "11111111-1111-4111-8111-111111111111"
	for i, row := range []struct{ kind, vm, app, status string }{
		{protocol.BackupKindBackupNow, "vm-1", "", "succeeded"},
		{protocol.BackupKindBackupNow, "vm-1", "", "failed"},
		{protocol.BackupKindRestoreNew, "vm-1", "", "succeeded"},
		{protocol.BackupKindBackupNow, "vm-1", "", "pending"},
		{protocol.BackupKindAppBackupNow, "", app, "needs_attention"},
	} {
		at := now.Add(time.Duration(i) * time.Minute)
		run := protocol.BackupRun{OperationID: "run-" + string(rune('a'+i)), Kind: row.kind, ClusterID: s.State.ClusterID, VMID: row.vm, AppID: row.app, RepositoryID: "private-repository", Error: "private-error", Status: row.status, Stage: "done", CreatedAt: at, UpdatedAt: at}
		if err := saveClusterBackupRun(s, run); err != nil {
			t.Fatal(err)
		}
	}
	cancelled := protocol.BackupRun{OperationID: "stopped", Kind: protocol.BackupKindScheduled, ClusterID: s.State.ClusterID, VMID: "vm-1", RepositoryID: "private-repository", Status: "failed", Stage: "cancelled", Error: protocol.BackupCancelledMessage, CreatedAt: now.Add(time.Hour), UpdatedAt: now.Add(time.Hour)}
	if err := saveClusterBackupRun(s, cancelled); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(statsChannelHandler(http.NotFoundHandler(), s))
	defer server.Close()
	get := func(status int) string {
		resp, err := http.Get(server.URL + "/protection-summary")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != status {
			t.Fatal(resp.StatusCode, err, string(body))
		}
		return string(body)
	}
	body := get(200)
	var out protocol.ProtectionSummary
	if json.Unmarshal([]byte(body), &out) != nil || !out.ValidFor(s.State.ClusterID) || out.VMs["vm-1"].Result != "failed" || !out.VMs["vm-1"].Time.Equal(now.Add(time.Minute)) || out.Apps[app].Result != "unknown" || strings.Contains(body, "private") {
		t.Fatal(body)
	}
	path := filepath.Join(clusterBackupRunsPath(s), "invalid.json")
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	get(503)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if get(200) != body {
		t.Fatal("retry changed result")
	}
}
