// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"encoding/json"
	"net/http"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func serveProtectionSummary(w http.ResponseWriter, r *http.Request, s *Store) {
	if r.URL.RawQuery != "" && r.URL.RawQuery != protocol.BackupMemberFallbackQuery+"=1" {
		http.Error(w, "unexpected query", 400)
		return
	}
	if _, _, ok := authorizePage(w, r, s); !ok {
		return
	}
	runs, _, err := clusterBackupHistory(s)
	out := protocol.ProtectionSummary{ClusterID: s.State.ClusterID, VMs: map[string]protocol.ProtectionResult{}, Apps: map[string]protocol.ProtectionResult{}, AnsweredBy: s.State.HostID}
	if err != nil || !ownedDistinct(runs, out.ClusterID, func(r protocol.BackupRun) (string, string) { return r.ClusterID, r.OperationID }) {
		http.Error(w, "backup history unavailable", 503)
		return
	}
	// Runs arrive newest attempt first. A pending attempt has no outcome yet.
	for _, run := range runs {
		switch run.Kind {
		case protocol.BackupKindBackupNow, protocol.BackupKindScheduled, protocol.BackupKindPolicyRunNow, protocol.BackupKindAppBackupNow:
		default:
			continue
		}
		group, id := out.VMs, run.VMID
		if run.AppID != "" {
			group, id = out.Apps, run.AppID
		}
		if _, seen := group[id]; seen || id == "" || run.Status == "pending" {
			continue
		}
		row := protocol.ProtectionResult{Result: run.Status}
		if run.Status == "needs_attention" {
			row.Result = "unknown"
		}
		if !run.UpdatedAt.IsZero() {
			row.Time = &run.UpdatedAt
		}
		group[id] = row
	}
	if !out.ValidFor(out.ClusterID) {
		http.Error(w, "backup history invalid", 503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}
