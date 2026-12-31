// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestAbortPreReservationSnapshotRefusesWhenSnapshotLockHeldOrInFlight(t *testing.T) {
	ctx := context.Background()
	e := migrationEngine(t)
	vm := managedTestVM()
	disk := filepath.Join(t.TempDir(), "disk-0.qcow2")
	targets, media, drivers := managedTargets(vm)
	saveMigrationJournal(t, e, managedJournal{
		Command: protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: &vm}, Stage: "defined",
		Disks: []string{disk}, Targets: targets, MediaTarget: media, DriversTarget: drivers,
	})
	fakeCommand(t, "virsh", `shift 2
case "$1" in
snapshot-list) exit 0 ;;
*) exit 2 ;;
esac`)
	snapCmd, snapRec, _ := managedRecoveryEntryForTest(vm, "bsn-lock001")
	saveMigrationJournal(t, e, managedJournal{
		Command:       snapCmd,
		Result:        protocol.Result{OperationID: snapCmd.OperationID, Status: "needs_attention", Error: "unconfirmed"},
		Stage:         "snapshot-local-intent",
		RecoveryStage: "local-intent",
		Snapshot:      &snapRec,
	})
	journalPath := filepath.Join(e.stateDir, snapCmd.OperationID+".json")

	confirmed := false
	confirm := func(PreReservationSnapshotInfo) error {
		confirmed = true
		return nil
	}
	// While the per-VM snapshot operation lock is held, AbortPreReservationSnapshot must fail closed.
	vmLock, err := managedSnapshotOperationLock(ctx, e.stateDir, vm.ID)
	if err != nil {
		t.Fatal(err)
	}
	err = e.AbortPreReservationSnapshot(ctx, vm.ID, snapCmd.OperationID, confirm)
	managedSnapshotUnlock(vmLock)
	if err == nil || !strings.Contains(err.Error(), "snapshot operation of the VM is in progress") {
		t.Fatalf("AbortPreReservationSnapshot while vmLock held = %v, want in-progress refusal", err)
	}
	if _, statErr := os.Stat(journalPath); statErr != nil {
		t.Fatalf("journal removed while vmLock held: %v", statErr)
	}

	// While operationID is marked inFlight, AbortPreReservationSnapshot must fail closed.
	inFlight.Lock()
	inFlight.ids[snapCmd.OperationID] = true
	inFlight.Unlock()
	err = e.AbortPreReservationSnapshot(ctx, vm.ID, snapCmd.OperationID, confirm)
	inFlight.Lock()
	delete(inFlight.ids, snapCmd.OperationID)
	inFlight.Unlock()
	if err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("AbortPreReservationSnapshot while inFlight = %v, want already-running refusal", err)
	}
	if _, statErr := os.Stat(journalPath); statErr != nil {
		t.Fatalf("journal removed while inFlight: %v", statErr)
	}

	if confirmed {
		t.Fatal("cancelled an active snapshot on the master")
	}
	// Once neither lock nor inFlight holds the operation, AbortPreReservationSnapshot removes the journal.
	if err := e.AbortPreReservationSnapshot(ctx, vm.ID, snapCmd.OperationID, confirm); err != nil {
		t.Fatalf("AbortPreReservationSnapshot after release = %v", err)
	}
	if !confirmed {
		t.Fatal("removed the journal without confirming cancellation")
	}
	if _, statErr := os.Stat(journalPath); !os.IsNotExist(statErr) {
		t.Fatalf("journal still exists after abort: %v", statErr)
	}
}
