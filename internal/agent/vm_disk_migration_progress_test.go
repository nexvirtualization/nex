// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestDiskMigrationProgress(t *testing.T) {
	cmd := protocol.Command{OperationID: "op-migration", Kind: "vm-disk-migrate",
		DiskDetach: &protocol.VMDiskDetachRequest{VMID: "vm", HostID: "host"}}
	journal := map[string]JournalEntry{cmd.OperationID: {Command: &cmd, Status: "pending"}}
	if commandHost(cmd) != "host" || powerPredecessor(journal, &protocol.VMPowerRequest{VMID: "vm", Action: "start"}) != cmd.OperationID {
		t.Fatal("disk migration lost its host or VM definition fence")
	}
	outcomes := commandOutcomes(journal, nil)
	ctx, stop := withBackupProgress(t.Context(), cmd.OperationID)
	defer stop()
	p := vmhost.TransferProgressFrom(ctx)
	if progress := diskMigrationProgress(outcomes); len(progress) != 0 {
		t.Fatalf("reported progress before copy: %+v", progress)
	}
	for _, phase := range []string{"copy", "verify"} {
		p.Begin(phase, 0, 1024)
		p.Add(512)
		progress := diskMigrationProgress(outcomes)
		if len(progress) != 1 || progress[0].OperationID != cmd.OperationID || progress[0].VMID != "vm" ||
			progress[0].Phase != phase || progress[0].TotalBytes != 1024 || progress[0].DoneBytes != 512 {
			t.Fatalf("bad %s progress: %+v", phase, progress)
		}
	}
	stop()
	if progress := diskMigrationProgress(outcomes); len(progress) != 0 {
		t.Fatalf("reported progress after completion: %+v", progress)
	}
}
