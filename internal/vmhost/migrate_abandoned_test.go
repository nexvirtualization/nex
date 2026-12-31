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

func TestAbandonedClusterImportCannotArriveAfterCleanupAndRehome(t *testing.T) {
	for _, adopted := range []bool{false, true} {
		t.Run(map[bool]string{false: "queued arrival", true: "adopted arrival"}[adopted], func(t *testing.T) {
			ctx := context.Background()
			domains, e := migrationVirsh(t), migrationEngine(t)
			vm := managedTestVM()
			vm.Revision = 1
			op := "storage-import-" + vm.ID + "-012345abcdef"
			layout := MigrationLayout{Spec: vm, Disks: []string{"/dev/repo/owned"}, DiskChains: [][]string{{"/dev/repo/owned"}}, Targets: []string{"vda"}, MediaTarget: "sda", DriversTarget: "sdb"}
			if adopted {
				if _, err := e.AdoptMigratedVM(ctx, op, vm, layout, []byte("<domain/>"), nil); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(domains, vm.ID), []byte("shut off"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			local := vm
			local.ID, local.Name = "22222222-2222-4222-8222-222222222222", "unrelated-local"
			local.Folder = testVMFolder(local)
			local.Revision = 0
			saveMigrationJournal(t, e, managedJournal{Command: protocol.Command{OperationID: "local-create", Kind: "vm-create", VM: &local}, Stage: "defined"})
			// This request was queued before the eject but has not acquired the native lock.
			release, done := make(chan struct{}), make(chan error, 1)
			t.Cleanup(func() {
				select {
				case <-release:
				default:
					close(release)
				}
			})
			go func() {
				<-release
				_, err := e.AdoptMigratedVM(ctx, op, vm, layout, nil, nil)
				done <- err
			}()
			if err := e.FenceAbandonedClusterImport(ctx, op, vm); err != nil {
				t.Fatal(err)
			}
			if err := e.AbortMigratedVM(ctx, op, vm.ID); err != nil {
				t.Fatal(err)
			}
			if err := RehomeLeavingClusterScope(e.stateDir, "new-cluster", vm.HostID); err != nil {
				t.Fatal(err)
			}
			close(release)
			if err := <-done; err == nil || !strings.Contains(err.Error(), "abandoned") {
				t.Fatalf("delayed arrival after leave = %v", err)
			}
			if _, err := e.VMDefinition(vm.ID); err == nil {
				t.Fatal("abandoned arrival became a definition in the new cluster")
			}
			if _, err := os.Stat(filepath.Join(domains, vm.ID)); !os.IsNotExist(err) {
				t.Fatalf("abandoned native definition survived: %v", err)
			}
			if kept, err := e.VMDefinition(local.ID); err != nil || kept.ClusterID != "new-cluster" {
				t.Fatalf("unrelated local VM did not survive leave: %+v, %v", kept, err)
			}
			archive := NewManaged(migrationArchiveDir(e.stateDir, op))
			receipt, err := archive.readJournal(MigrationJournalID(op) + ".json")
			if err != nil || receipt.Stage != migrationAbandonedStage || receipt.Result.Status != "failed" || receipt.Command.VM.ClusterID != vm.ClusterID {
				t.Fatalf("exact old-cluster cancellation receipt = %+v, %v", receipt, err)
			}
		})
	}
}

func TestAbandonedClusterImportRefusesDifferentCurrentDefinitionAndActivity(t *testing.T) {
	for _, conflict := range []string{"authority spec", "later owner", "running", "unmanaged native"} {
		t.Run(conflict, func(t *testing.T) {
			domains, e := migrationVirsh(t), migrationEngine(t)
			vm := managedTestVM()
			vm.Revision = 1
			op := "storage-import-" + vm.ID + "-012345abcdef"
			if conflict != "unmanaged native" {
				saveMigrationJournal(t, e, managedJournal{Command: protocol.Command{OperationID: MigrationJournalID(op), Kind: "vm-update", VM: &vm}, Stage: "defined"})
			}
			requested := vm
			switch conflict {
			case "authority spec":
				requested.Name = "different"
			case "later owner":
				later := vm
				later.Revision++
				saveMigrationJournal(t, e, managedJournal{Command: protocol.Command{OperationID: "later-update", Kind: "vm-update", VM: &later}, Stage: "defined"})
			case "running", "unmanaged native":
				state := "shut off"
				if conflict == "running" {
					state = "running"
				}
				if err := os.WriteFile(filepath.Join(domains, vm.ID), []byte(state), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := e.FenceAbandonedClusterImport(context.Background(), op, requested); err == nil {
				t.Fatal("unsafe provisional import cleanup was admitted")
			}
			if cancelled, err := e.clusterImportAbandoned(op); err != nil || cancelled {
				t.Fatalf("refusal wrote a cancellation: %v, %v", cancelled, err)
			}
		})
	}
}

func TestAbandonedClusterImportCancellationSurvivesInterruptedCleanupAndNewCluster(t *testing.T) {
	ctx := context.Background()
	domains, e := migrationVirsh(t), migrationEngine(t)
	vm := managedTestVM()
	vm.Revision = 1
	oldOp := "storage-import-" + vm.ID + "-000000000001"
	nextOp := "storage-import-" + vm.ID + "-000000000002" // destination cluster is part of the producer's digest
	layout := MigrationLayout{Spec: vm, Disks: []string{"/dev/repo/owned"}, DiskChains: [][]string{{"/dev/repo/owned"}}, Targets: []string{"vda"}, MediaTarget: "sda", DriversTarget: "sdb"}
	if _, err := e.AdoptMigratedVM(ctx, oldOp, vm, layout, []byte("<domain/>"), nil); err != nil {
		t.Fatal(err)
	}
	if err := e.CheckClusterImportLeaveAuthority(ctx); err == nil {
		t.Fatal("current import could be rehomed without verified cleanup authority")
	}
	if err := os.WriteFile(filepath.Join(domains, vm.ID), []byte("shut off"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := e.FenceAbandonedClusterImport(ctx, oldOp, vm); err != nil {
		t.Fatal(err)
	}
	// Native cleanup refuses actual activity; restart must retain the cancellation even
	// though no successful abort/archive receipt was produced.
	if err := os.WriteFile(filepath.Join(domains, vm.ID), []byte("running"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := e.AbortMigratedVM(ctx, oldOp, vm.ID); err == nil {
		t.Fatal("cleanup removed an active guest")
	}
	restarted := NewManaged(e.stateDir)
	if _, err := restarted.AdoptMigratedVM(ctx, oldOp, vm, layout, nil, nil); err == nil || !strings.Contains(err.Error(), "abandoned") {
		t.Fatalf("late arrival ignored durable cancellation after restart: %v", err)
	}
	if err := restarted.CheckClusterImportLeaveAuthority(ctx); err == nil {
		t.Fatal("interrupted native cleanup allowed identity reset")
	}
	if err := os.WriteFile(filepath.Join(domains, vm.ID), []byte("shut off"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := restarted.FenceAbandonedClusterImport(ctx, oldOp, vm); err != nil {
		t.Fatal(err)
	}
	if err := restarted.AbortMigratedVM(ctx, oldOp, vm.ID); err != nil {
		t.Fatal(err)
	}
	if err := restarted.CheckClusterImportLeaveAuthority(ctx); err != nil {
		t.Fatal(err)
	}
	if err := RehomeLeavingClusterScope(e.stateDir, "next-cluster", vm.HostID); err != nil {
		t.Fatal(err)
	}
	next := vm
	next.ClusterID = "next-cluster"
	layout.Spec = next
	if _, err := restarted.AdoptMigratedVM(ctx, nextOp, next, layout, []byte("<new-cluster-domain/>"), nil); err != nil {
		t.Fatalf("old cancellation poisoned legitimate new-cluster import: %v", err)
	}
	if _, err := restarted.AdoptMigratedVM(ctx, oldOp, vm, layout, nil, nil); err == nil || !strings.Contains(err.Error(), "abandoned") {
		t.Fatalf("new import reopened the old cluster's cancelled operation: %v", err)
	}
	if current, err := restarted.VMDefinition(vm.ID); err != nil || current.ClusterID != next.ClusterID {
		t.Fatalf("late old import changed the new cluster's definition: %+v, %v", current, err)
	}
}
