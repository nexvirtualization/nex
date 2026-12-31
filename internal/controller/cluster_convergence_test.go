// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestClusterConvergenceReportAcknowledgementValidationAndProjection(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	for i, offered := range []bool{false, true, false} {
		request := protocol.ReportRequest{Version: protocol.Version, Sequence: uint64(i + 1)}
		if offered {
			request.Capabilities = []string{}
		}
		a.report(cert, request)
	}
	now := time.Now().UTC()
	v := protocol.ClusterConvergence{OperationID: "converge-1", Status: "running", Phase: "storage", CurrentItem: "repo-1", TotalItems: 2, StartedAt: now, ObservedAt: now}
	sequence := uint64(4)
	report := func(sample protocol.ClusterConvergence, want int) {
		t.Helper()
		a.call("POST", "/api/v1/agent/report", protocol.ReportRequest{Version: protocol.Version, Sequence: sequence, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{ClusterConvergence: &sample}}}, cert, want)
		sequence++
	}
	report(v, 200)
	var raw string
	if err := a.c.db.QueryRow("SELECT inventory FROM hosts WHERE id=?", host.HostID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var inv protocol.Inventory
	if json.Unmarshal([]byte(raw), &inv) != nil || inv.Managed == nil || inv.Managed.ClusterConvergence == nil || *inv.Managed.ClusterConvergence != v {
		t.Fatalf("Core sample was not retained unchanged: %s", raw)
	}
	for _, mutate := range []func(*protocol.ClusterConvergence){
		func(v *protocol.ClusterConvergence) { v.OperationID = "" },
		func(v *protocol.ClusterConvergence) { v.OperationID = strings.Repeat("a", 65) },
		func(v *protocol.ClusterConvergence) { v.OperationID = "converge/1" },
		func(v *protocol.ClusterConvergence) { v.Status = "healthy" },
		func(v *protocol.ClusterConvergence) { v.Phase = "copying" },
		func(v *protocol.ClusterConvergence) { v.CompletedItems = -1 },
		func(v *protocol.ClusterConvergence) { v.CompletedItems = 3 },
		func(v *protocol.ClusterConvergence) { v.TotalItems = 20001 },
		func(v *protocol.ClusterConvergence) { v.StartedAt = time.Time{} },
		func(v *protocol.ClusterConvergence) { v.ObservedAt = now.Add(-time.Second) },
		func(v *protocol.ClusterConvergence) { v.CurrentItem = strings.Repeat("x", 201) },
		func(v *protocol.ClusterConvergence) { v.Status = "failed" },
		func(v *protocol.ClusterConvergence) { v.Phase = "complete" },
		func(v *protocol.ClusterConvergence) { v.Status = "succeeded" },
	} {
		bad := v
		mutate(&bad)
		report(bad, 400)
	}
	boundary := v
	boundary.OperationID = strings.Repeat("a", 64)
	report(boundary, 200)
	failed := v
	failed.Status, failed.Error = "failed", "cluster storage reconciliation failed"
	report(failed, 200)
	complete := v
	complete.Status, complete.Phase, complete.CurrentItem, complete.CompletedItems = "succeeded", "complete", "", 2
	report(complete, 200)
	// Zero total is valid discovery, but never an invented complete percentage.
	v.CurrentItem, v.TotalItems = "", 0
	report(v, 200)
}
