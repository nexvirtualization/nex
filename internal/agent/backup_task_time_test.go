// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// Using capture start as the task end would make a long backup appear to finish immediately.
func TestBackupTaskEndsWithItsRun(t *testing.T) {
	s := seedBackupMaster(t)
	_, backend := testNFSCBTBackend(t, s)
	c := newChainVM(t, s, backend)
	run, err := buildOccurrenceRun(c.policy, c.vm.ID, c.policy.NextDispatchAt, "reserved", "pending", "")
	if err != nil {
		t.Fatal(err)
	}
	run, cmd, err := prepareScheduledBackupRun(s, run, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReserveClusterBackupRun(s, run); err != nil {
		t.Fatal(err)
	}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{cmd}}); err != nil {
		t.Fatal(err)
	}
	result, err := executeBackupCommand(t.Context(), s.dir, s.State, cmd)
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("backup: %+v, %v", result, err)
	}
	if run, err = loadClusterBackupRun(s, cmd.OperationID); err != nil {
		t.Fatal(err)
	}
	if result.ObservedAt.Before(run.UpdatedAt) {
		t.Fatalf("task ended %s before its run did at %s", run.UpdatedAt.Sub(result.ObservedAt), run.UpdatedAt)
	}
}
