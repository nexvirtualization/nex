// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// reportedStorage is repo as the master reports it, with its record's outcome.
func reportedStorage(s *Store, repo protocol.StorageRegistration) protocol.StorageRegistration {
	return ClusterStorageRecoveryManifests(s, []protocol.StorageRegistration{repo})[0]
}

// A record that is the repository's own but cannot be used, damaged or in an older format, is
// written again from the master's state by the next VM change, which completes.
func TestFileRecordReplacesItsOwnUnusableRecord(t *testing.T) {
	l := newFileRecordLab(t, false)
	spec := fileSpec(manifestVMA, "cluster-1", "master-1", "net-lan")
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{spec.ID: settledFileRecord(spec)}})
	l.records.unusable = fmt.Errorf("%w: unsupported record format", vmhost.ErrFileRecoveryInvalid)

	if err := clusterRecoveryRecordRefusal(context.Background(), l.s, []string{fileRepoID}); err != nil {
		t.Fatalf("new VM data refused over a record Core replaces: %v", err)
	}
	if err := confirmClusterStorageManifest(context.Background(), l.s, spec.ID, true); err != nil {
		t.Fatalf("the VM change = %v", err)
	}
	if got := manifestVMIDs(l.stored()); !slices.Equal(got, []string{spec.ID}) {
		t.Fatalf("the new record holds %v", got)
	}
	if got := reportedStorage(l.s, l.repo); got.Access.Status != "healthy" || got.RecoveryManifest.Error != "" || got.RecoveryManifest.VMs != 1 {
		t.Fatalf("reported storage = %+v, record %+v", got.Access, got.RecoveryManifest)
	}
}

// Guided recovery says that a damaged record was replaced, so its VMs are not looked for there.
func TestRecoveryDiscoverSaysADamagedRecordWasReplaced(t *testing.T) {
	l := newFileRecordLab(t, false)
	l.records.unusable = fmt.Errorf("%w: unsupported record format", vmhost.ErrFileRecoveryInvalid)
	discovery, err := clusterRecoveryDiscover(context.Background(), l.s, protocol.RecoveryPlan{})
	if err != nil || len(discovery.Repositories) != 1 {
		t.Fatalf("discovery = %+v, %v", discovery, err)
	}
	if repo := discovery.Repositories[0]; repo.Record != protocol.RecoveryRecordCorrupt || repo.OwnRecord || !strings.Contains(repo.Detail, "so Core wrote a new one") {
		t.Fatalf("repository = %+v", repo)
	}
}

// A record Core must never write over, or cannot read at all, is reported on the repository, and
// every way to put new VM data there is refused before anything is journaled or copied.
func TestFileRecordCoreCannotKeepRefusesNewVMData(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		says string
		// deletes says the deletion of a VM that was on it completes: the record lists none of
		// this cluster's VMs.
		deletes bool
	}{
		{"another repository's", vmhost.ErrFileRecoveryForeign, "Storage NAS holds the recovery record of other storage, so Core does not write to it. Detach it, then add it again with Import existing data.", true},
		{"a newer Core's", vmhost.ErrFileRecoveryIncompatible, "The recovery record on storage NAS was written by a newer Nex Core. Update Nex Core on every host, then try again.", false},
		{"nobody's for certain", vmhost.ErrFileRecoveryUnproven, "Core cannot use the recovery record on storage NAS and cannot tell whether it is its own. Update Nex Core on every host first. If that does not help and no other cluster uses this storage, remove its .nex-recovery folder; VMs waiting to be recovered on it are then lost.", false},
		{"unreadable", errors.New("input/output error"), "Core cannot read the recovery record on storage NAS. Check that the storage is connected, then try again.", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			l := newFileRecordLab(t, false)
			held := settledFileRecord(fileSpec(manifestVMA, "cluster-1", "master-1", "net-lan"))
			l.save(clusterVMState{VMs: map[string]clusterVMRecord{manifestVMA: held}})
			l.records.unusable = test.err

			writeClusterStorageManifests(ctx, l.s)
			got := reportedStorage(l.s, l.repo)
			if got.Access.Status != "degraded" || got.Access.Error != test.says || got.RecoveryManifest.Error != test.says {
				t.Fatalf("reported storage = %+v, record %+v", got.Access, got.RecoveryManifest)
			}

			engine := vmhost.NewManaged(filepath.Join(l.s.dir, vmhost.JournalDir))
			create := fileSpec(manifestVMB, "cluster-1", "master-1", "net-lan")
			result, err := runManagedCommand(ctx, engine, l.s, protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: &create})
			if err != nil || result.Status != "failed" || result.Error != test.says {
				t.Fatalf("create = %+v, %v", result, err)
			}
			if _, err := engine.VMDefinition(manifestVMB); err == nil {
				t.Fatal("the refused VM was created")
			}
			moved := create
			moved.Revision = 1
			if err := clusterVMChangeRecordRefusal(ctx, l.s, engine, protocol.Command{OperationID: "move-1", Kind: "vm-update", VM: &moved}); err == nil || err.Error() != test.says {
				t.Fatalf("disk move = %v", err)
			}
			restored := create
			restored.NICs = nil
			if _, err := admitRestoredVM(ctx, l.s, restored, "restore-1", ""); err == nil || err.Error() != test.says {
				t.Fatalf("restore = %v", err)
			}
			step := clusterVMMigrateStep{Spec: &create, Layout: &vmhost.MigrationLayout{Spec: protocol.VMCreateSpec{Disks: []protocol.VMDisk{{StorageID: "elsewhere"}}}}}
			if err := clusterVMMoveRecordRefusal(ctx, l.s, step); err == nil || err.Error() != test.says {
				t.Fatalf("move to this host = %v", err)
			}
			step.Layout.Spec = create
			if err := clusterVMMoveRecordRefusal(ctx, l.s, step); err != nil {
				t.Fatalf("a move that leaves the disk in place = %v", err)
			}
			// Every host can have a repository of its own under one ID, as a cluster-wide ZFS dataset does.
			step.Copy = &clusterVMCopy{Disks: []clusterVMCopyDisk{{SourceStorageID: create.Disks[0].StorageID, TargetStorageID: create.Disks[0].StorageID}}}
			if err := clusterVMMoveRecordRefusal(ctx, l.s, step); err == nil || err.Error() != test.says {
				t.Fatalf("move to this host's repository of the same ID = %v", err)
			}

			// A change of the VM already there is not recorded, so it does not complete.
			if err := confirmClusterStorageManifest(ctx, l.s, manifestVMA, true); err == nil || err.Error() != test.says {
				t.Fatalf("a change of the VM already on it = %v", err)
			}
			state := loadClusterVMStateForTest(t, l.s)
			delete(state.VMs, manifestVMA)
			state.Inventory["master-1"] = clusterVMInventory{HostID: "master-1", Deleted: []string{manifestVMA}}
			l.save(state)
			if err := confirmClusterStorageManifest(ctx, l.s, manifestVMA, true); (err == nil) != test.deletes {
				t.Fatalf("its deletion = %v, want completed %v", err, test.deletes)
			}
			if l.records.count() != 0 {
				t.Fatal("Core wrote over the record")
			}
		})
	}
}

// A repository attached to a member keeps the same rule through that member: a damaged record of
// its own is replaced, one nothing proves to be its own is left and reported by both hosts until the
// operator removes it.
func TestOwnedRecordReplacedOrReportedThroughItsHost(t *testing.T) {
	for _, unproven := range []bool{false, true} {
		t.Run(fmt.Sprintf("unproven=%v", unproven), func(t *testing.T) {
			ctx := context.Background()
			root := t.TempDir()
			lab := newOwnerRecordLab(t, 1, func(string) string { return root })
			member, repo := lab.host("member-1"), lab.repos["member-1"]
			lab.save(lab.vm(manifestVMA, "member-1"))
			writeClusterStorageManifests(ctx, lab.master)
			dir := filepath.Join(root, vmhost.FileRecoveryDirectory)
			slot := filepath.Join(dir, "record-0.nexrec")
			if err := os.WriteFile(slot, []byte("damaged"), 0600); err != nil {
				t.Fatal(err)
			}
			if unproven {
				if err := os.RemoveAll(filepath.Join(member.dir, "cluster/recovery-markers")); err != nil {
					t.Fatal(err)
				}
			}
			for _, host := range lab.hosts {
				clusterStorageManifestRuntimes.Delete(host.dir) // both restarted
			}
			writeClusterStorageManifests(ctx, lab.master)
			raw, err := os.ReadFile(slot)
			if err != nil {
				t.Fatal(err)
			}
			onMember, onMaster := reportedStorage(member, repo), reportedStorage(lab.master, repo)
			if !unproven {
				if string(raw) == "damaged" || onMember.Access.Status != "healthy" || onMaster.Access.Status != "healthy" || onMaster.RecoveryManifest.VMs != 1 {
					t.Fatalf("damaged record not replaced: member %+v, master %+v", onMember, onMaster)
				}
				return
			}
			if string(raw) != "damaged" {
				t.Fatal("a record nothing proves to be this repository's was written over")
			}
			for name, got := range map[string]protocol.StorageRegistration{"member": onMember, "master": onMaster} {
				if got.Access.Status != "degraded" || !strings.Contains(got.Access.Error, "cannot tell whether it is its own") {
					t.Fatalf("%s reports %+v", name, got.Access)
				}
			}
			if err := os.RemoveAll(dir); err != nil {
				t.Fatal(err)
			}
			writeClusterStorageManifests(ctx, lab.master)
			for name, got := range map[string]protocol.StorageRegistration{"member": reportedStorage(member, repo), "master": reportedStorage(lab.master, repo)} {
				if got.Access.Status != "healthy" || got.RecoveryManifest.VMs != 1 {
					t.Fatalf("after the removal %s reports %+v, record %+v", name, got.Access, got.RecoveryManifest)
				}
			}
		})
	}
}
