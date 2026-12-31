// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"fmt"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestImportGapPassiveOutcomeFamilies(t *testing.T) {
	kinds := []string{"apps-host", "app-install", "app-update", "app-power", "app-remove", "app-move", "cluster-join", "cluster-maintenance", "cluster-update", "cluster-transfer", "cluster-promote", "cluster-migrate", "cluster-migrate-site", "cluster-migrate-site-cancel", "cluster-migrate-site-cleanup", "cluster-evacuate", "cluster-recover", "cluster-snapshot-settle", "cluster-controller-handover", "cluster-rename", "cluster-ha", "cluster-ha-approval", "snapshot-policy-upsert", "snapshot-policy-pause", "snapshot-policy-delete", "storage-zfs-provision", "storage-zfs-replace", "storage-import-vms", "host-image-update", "host-system-disk-replace", "bond-create", "bond-update", "bond-remove", "bond-network-create", "bond-network-resume", "bond-network-cancel", "management-network"}
	a := newClient(t)
	site := a.site()
	for hostIndex := 0; hostIndex < 2; hostIndex++ {
		host := a.enroll(a.token(site, ""), csr(t))
		for step, status := range []string{"queued", "running", "needs_attention", "running", "succeeded", "queued", "running", "failed"} {
			outcomes := make([]protocol.ManagedOutcome, 0, len(kinds))
			for i, kind := range kinds {
				outcomes = append(outcomes, protocol.ManagedOutcome{OperationID: fmt.Sprintf("core-family-%d", i), Kind: kind, Status: status, Error: "Core detail"})
			}
			inv := &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{Outcomes: outcomes}}
			response := a.report(certificate(t, host.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: uint64(step + 1), Inventory: inv})
			if len(response.Commands) != 0 {
				t.Fatalf("history redispatched: %+v", response.Commands)
			}
			for _, outcome := range outcomes {
				var id, gotStatus, detail string
				request := "adopt-outcome:" + host.HostID + ":" + outcome.OperationID
				err := a.c.db.QueryRow("SELECT id,status,error FROM operations WHERE request_id=?", request).Scan(&id, &gotStatus, &detail)
				want := status
				if step >= 4 {
					want = "succeeded"
				}
				if want == "queued" {
					want = "dispatched"
				}
				if err != nil || gotStatus != want || detail != "Core detail" {
					t.Fatalf("host %d step %d %s: %s %s %v", hostIndex, step, outcome.Kind, gotStatus, detail, err)
				}
				var count int
				if err := a.c.db.QueryRow("SELECT count(*) FROM managed_resources WHERE operation_id=?", id).Scan(&count); err != nil || count != 0 {
					t.Fatalf("history acquired executable payload: %d %v", count, err)
				}
			}
		}
	}
	var count int
	if err := a.c.db.QueryRow("SELECT count(*) FROM operations WHERE request_id LIKE 'adopt-outcome:%'").Scan(&count); err != nil || count != 2*len(kinds) {
		t.Fatalf("lost or duplicated host-scoped history: %d %v", count, err)
	}
}

func TestImportGapOwnAsyncOutcomeAndInternalExclusions(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	foreign := a.enroll(a.token(a.site(), ""), csr(t))
	for _, tc := range []struct{ id, host string }{{"own-async", host.HostID}, {"foreign-async", foreign.HostID}} {
		if _, err := a.c.db.Exec("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?)", tc.id, tc.host, "host-image-update", "original-"+tc.id, "running", "", stamp(), stamp(), "system"); err != nil {
			t.Fatal(err)
		}
	}
	for step, status := range []string{"running", "needs_attention", "running", "failed", "succeeded"} {
		outcomes := []protocol.ManagedOutcome{
			{OperationID: "own-async", Kind: "host-image-update", Status: status, Error: "engine detail"},
			{OperationID: "foreign-async", Kind: "host-image-update", Status: status, Error: "engine detail"},
		}
		for _, kind := range []string{"cluster-member-join", "cluster-storage-reconcile", "refresh-inventory", "unknown-command"} {
			outcomes = append(outcomes, protocol.ManagedOutcome{OperationID: "exclude-" + kind, Kind: kind, Status: "succeeded"})
		}
		response := a.report(certificate(t, host.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: uint64(step + 1), Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Outcomes: outcomes}}})
		if len(response.Commands) != 0 {
			t.Fatalf("redispatched history: %+v", response.Commands)
		}
		var own, other, adoptedID, adoptedStatus string
		if err := a.c.db.QueryRow("SELECT status FROM operations WHERE id='own-async'").Scan(&own); err != nil {
			t.Fatal(err)
		}
		if err := a.c.db.QueryRow("SELECT status FROM operations WHERE id='foreign-async'").Scan(&other); err != nil {
			t.Fatal(err)
		}
		if err := a.c.db.QueryRow("SELECT id,status FROM operations WHERE request_id=?", "adopt-outcome:"+host.HostID+":foreign-async").Scan(&adoptedID, &adoptedStatus); err != nil {
			t.Fatal(err)
		}
		want := status
		if step >= 3 {
			want = "failed"
		}
		if own != want || other != "running" || adoptedStatus != want || adoptedID != adoptedOutcomeOperationID(host.HostID, "host-image-update", "foreign-async") {
			t.Fatalf("incorrect immutable ownership or settlement: %s %s %s %s", own, other, adoptedID, adoptedStatus)
		}
	}
	var count int
	if err := a.c.db.QueryRow("SELECT count(*) FROM operations WHERE request_id LIKE 'adopt-outcome:%'").Scan(&count); err != nil || count != 1 {
		t.Fatalf("duplicate own operation or internal history leaked: %d %v", count, err)
	}
}

func TestImportGapMissingRunningOutcomeNeedsAttention(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	inv := &protocol.Inventory{Managed: &protocol.ManagedState{Outcomes: []protocol.ManagedOutcome{{OperationID: "async-core", Kind: "cluster-migrate", Status: "running"}}}}
	report := func(sequence uint64) {
		response := a.report(certificate(t, host.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: sequence, Inventory: inv})
		if len(response.Commands) != 0 {
			t.Fatalf("redispatched: %+v", response.Commands)
		}
	}
	report(1)
	request := "adopt-outcome:" + host.HostID + ":async-core"
	if _, err := a.c.db.Exec("UPDATE operations SET updated_at=? WHERE request_id=?", time.Now().UTC().Add(-2*adoptedQueuedGrace).Format(time.RFC3339Nano), request); err != nil {
		t.Fatal(err)
	}
	inv.Managed.Outcomes = nil
	report(2)
	var status string
	if err := a.c.db.QueryRow("SELECT status FROM operations WHERE request_id=?", request).Scan(&status); err != nil || status != "needs_attention" {
		t.Fatalf("missing running outcome silently settled: %s %v", status, err)
	}
	inv.Managed.Outcomes = []protocol.ManagedOutcome{{OperationID: "async-core", Kind: "cluster-migrate", Status: "running"}}
	report(3)
	if err := a.c.db.QueryRow("SELECT status FROM operations WHERE request_id=?", request).Scan(&status); err != nil || status != "running" {
		t.Fatalf("Core cannot resume mirror: %s %v", status, err)
	}
}

func TestImportGapHistoricalFailureDatesSurviveImportAndReplay(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	requested := time.Date(2026, 11, 13, 1, 2, 3, 0, time.UTC)
	observed := requested.Add(time.Minute)
	inv := &protocol.Inventory{Managed: &protocol.ManagedState{Outcomes: []protocol.ManagedOutcome{{OperationID: "historical-network", Kind: "network-register", Status: "failed", Error: "original failure", RequestedAt: requested, ObservedAt: observed}}}}
	inv.Managed.Outcomes = append(inv.Managed.Outcomes, protocol.ManagedOutcome{OperationID: "later-network", Kind: "network-register", Status: "failed", RequestedAt: requested.Add(24 * time.Hour), ObservedAt: observed.Add(24 * time.Hour)})
	for step := 1; step <= 2; step++ {
		response := a.report(certificate(t, host.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: uint64(step), Inventory: inv})
		if len(response.Commands) != 0 {
			t.Fatalf("redispatched history: %+v", response.Commands)
		}
		var created, updated, status, detail string
		if err := a.c.db.QueryRow("SELECT created_at,updated_at,status,error FROM operations WHERE request_id=?", "adopt-outcome:"+host.HostID+":historical-network").Scan(&created, &updated, &status, &detail); err != nil {
			t.Fatal(err)
		}
		if created != requested.Format(time.RFC3339Nano) || updated != observed.Format(time.RFC3339Nano) || status != "failed" || detail != "original failure" {
			t.Fatalf("step %d historical failure resurfaced: %s %s %s %s", step, created, updated, status, detail)
		}
	}
	var operations []protocol.Operation
	read(t, a.call("GET", "/api/v1/operations", nil, nil, 200), &operations)
	var history []string
	for _, op := range operations {
		if op.RequestID == "adopt-outcome:"+host.HostID+":historical-network" || op.RequestID == "adopt-outcome:"+host.HostID+":later-network" {
			history = append(history, op.RequestID)
		}
	}
	if len(history) != 2 || history[0] != "adopt-outcome:"+host.HostID+":later-network" {
		t.Fatalf("history sorted by import time: %+v", history)
	}

}

func TestImportGapOutcomeDatesRepairEarlierPassiveImport(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	created := time.Date(2026, 11, 13, 1, 2, 3, 0, time.UTC)
	updated := created.Add(time.Minute)
	outcome := protocol.ManagedOutcome{OperationID: "old-import", Kind: "network-register", Status: "failed", Error: "original failure"}
	report := func(sequence uint64) {
		a.report(certificate(t, host.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: sequence, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Outcomes: []protocol.ManagedOutcome{outcome}}}})
	}
	report(1)
	outcome.RequestedAt, outcome.ObservedAt = created, updated
	report(2)
	report(3)
	var gotCreated, gotUpdated string
	if err := a.c.db.QueryRow("SELECT created_at,updated_at FROM operations WHERE request_id=?", "adopt-outcome:"+host.HostID+":old-import").Scan(&gotCreated, &gotUpdated); err != nil {
		t.Fatal(err)
	}
	if gotCreated != created.Format(time.RFC3339Nano) || gotUpdated != updated.Format(time.RFC3339Nano) {
		t.Fatalf("earlier import not repaired: %s %s", gotCreated, gotUpdated)
	}
}
