// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"slices"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestDiskMigrationProgressAdoptedAndCleared(t *testing.T) {
	l := newManagedLab(t)
	l.report()
	p := protocol.DiskMigrationProgress{VMID: "11111111-1111-4111-8111-111111111111",
		OperationID: "op-migration", Phase: "copy",
		DoneBytes: 1024, TotalBytes: 2048, BytesPerSecond: 512, ObservedAt: time.Now().UTC()}
	state := hostDefaults(l.host.HostID)
	state.DiskMigrations = []protocol.DiskMigrationProgress{p}
	report := func(status int) {
		t.Helper()
		l.seq++
		l.a.call("POST", "/api/v1/agent/report", protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq,
			Capabilities: l.caps, Inventory: &protocol.Inventory{Hostname: "core", Managed: state}}, l.cert, status)
	}
	report(400) // no matching migration
	state.Outcomes = []protocol.ManagedOutcome{{OperationID: p.OperationID, Kind: "vm-disk-migrate", ID: p.VMID, Status: "queued"}}
	state.DiskMigrations[0].DoneBytes = 4096
	report(400)
	state.DiskMigrations[0] = p
	report(200)
	var operations []protocol.Operation
	read(t, l.a.call("GET", "/api/v1/operations", nil, nil, 200), &operations)
	if !slices.ContainsFunc(operations, func(op protocol.Operation) bool {
		return op.ID == p.OperationID && op.VMID == p.VMID && op.Kind == "vm-disk-migrate" && op.Status == "dispatched"
	}) {
		t.Fatalf("adopted disk migration missing its VM: %+v", operations)
	}
	host := l.a.hosts()[0]
	for _, inventory := range []*protocol.Inventory{host.Inventory, summarizeInventory(host.Inventory)} {
		if inventory == nil || inventory.Managed == nil || len(inventory.Managed.DiskMigrations) != 1 || inventory.Managed.DiskMigrations[0] != p {
			t.Fatalf("migration missing from adopted host inventory: %+v", inventory)
		}
	}
	state.Outcomes[0].Status = "succeeded"
	state.DiskMigrations = nil
	report(200)
	if m := l.a.hosts()[0].Inventory.Managed; m != nil && len(m.DiskMigrations) > 0 {
		t.Fatalf("retained progress after completion: %+v", m.DiskMigrations)
	}
}
