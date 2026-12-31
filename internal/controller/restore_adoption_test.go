// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"github.com/nexvirtualization/nex/internal/protocol"
	"testing"
)

func TestFreshControllerAdoptsInFlightRestoreOnce(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	result := protocol.ManagedOutcome{OperationID: "restore-in-flight", Kind: protocol.BackupKindRestoreNew, ID: "11111111-1111-4111-8111-111111111111"}
	for i, status := range []string{"queued", "succeeded", "succeeded"} {
		result.Status = status
		inv := &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{Outcomes: []protocol.ManagedOutcome{result}}}
		response := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: uint64(i + 1), Inventory: inv})
		if len(response.Commands) != 0 {
			t.Fatal("replacement Controller dispatched the restore again")
		}
		var ops []protocol.Operation
		read(t, a.call("GET", "/api/v1/operations", nil, nil, 200), &ops)
		count := 0
		for _, op := range ops {
			if op.Kind == result.Kind {
				count++
				if op.ID != adoptedBackupOperationID(host.HostID, result.OperationID) || i > 0 && op.Status != "succeeded" {
					t.Fatalf("restore outcome: %+v", op)
				}
			}
		}
		if count != 1 {
			t.Fatalf("got %d restores after report %d", count, i)
		}
	}
}
