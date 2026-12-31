// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// Core names the disk a detach or disk migration kept from its own journal, once the task succeeded.
func TestFinishedDetachNamesItsDisk(t *testing.T) {
	const kept = "0123456789abcdef"
	s := testStore(t)
	for _, kind := range []string{"vm-disk-detach", "vm-disk-migrate"} {
		s.State.Journal[kind] = JournalEntry{Command: &protocol.Command{OperationID: kind, Kind: kind, DiskDetach: &protocol.VMDiskDetachRequest{VMID: powerTestVM, DetachedID: kept}}}
	}
	s.State.Journal["vm-disk-attach"] = JournalEntry{Command: &protocol.Command{OperationID: "vm-disk-attach", Kind: "vm-disk-attach", DiskAttach: &protocol.VMDiskAttachRequest{VMID: powerTestVM, DetachedID: kept}}}
	for _, status := range []string{"succeeded", "queued", "failed", "needs_attention"} {
		got := detachedDiskOutcomes(s, []protocol.ManagedOutcome{
			{OperationID: "vm-disk-detach", Kind: "vm-disk-detach", Status: status},
			{OperationID: "vm-disk-migrate", Kind: "vm-disk-migrate", Status: status},
			{OperationID: "vm-disk-attach", Kind: "vm-disk-attach", Status: status},
			{OperationID: "forgotten", Kind: "vm-disk-detach", Status: status},
		})
		want := ""
		if status == "succeeded" {
			want = kept
		}
		if got[0].DetachedID != want || got[1].DetachedID != want || got[2].DetachedID != "" || got[3].DetachedID != "" {
			t.Errorf("%s: %+v, want %q for the detach and the migration", status, got, want)
		}
	}
}

func TestHostReportsTheDetachedDisk(t *testing.T) {
	reports := make(chan protocol.ReportRequest, 1)
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request protocol.ReportRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		reports <- request
		_ = json.NewEncoder(w).Encode(protocol.ReportResponse{})
	}))
	s := testStore(t)
	s.State = identity
	s.State.ClusterID = "cluster-1"
	s.State.Journal["detach-1"] = JournalEntry{Status: "succeeded", Command: &protocol.Command{OperationID: "detach-1", Kind: "vm-disk-detach", DiskDetach: &protocol.VMDiskDetachRequest{VMID: powerTestVM, DetachedID: "0123456789abcdef"}}}
	if err := report(context.Background(), s, NewMonitor(time.Second, nil), RunConfig{ProbeInterval: time.Second, ProbeTimeout: time.Second}); err != nil {
		t.Fatal(err)
	}
	request := <-reports
	for _, outcome := range request.Inventory.Managed.Outcomes {
		if outcome.OperationID == "detach-1" && outcome.DetachedID == "0123456789abcdef" {
			return
		}
	}
	t.Fatalf("reported %+v", request.Inventory.Managed.Outcomes)
}
