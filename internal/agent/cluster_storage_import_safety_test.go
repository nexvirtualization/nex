// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func importPendingDelete(t *testing.T, vm vmhost.SharedLVMManifestVM, disks int) vmhost.SharedLVMManifestVM {
	t.Helper()
	if disks == 2 {
		disk := vm.Spec.Disks[0]
		disk.Name, disk.BootOrder = "data", 0
		vm.Spec.Disks = append(slices.Clone(vm.Spec.Disks), disk)
		path := vm.Layout.Disks[0] + "1"
		vm.Layout.Disks = append(slices.Clone(vm.Layout.Disks), path)
		vm.Layout.DiskChains = append(slices.Clone(vm.Layout.DiskChains), []string{path})
		vm.Layout.Targets = append(slices.Clone(vm.Layout.Targets), "vdb")
		vm.Layout.Spec = vm.Spec
	}
	history, items := recoveryHistory(t, vm.Spec, "point-a")
	owner := clusterVMRecord{ClusterID: vm.Spec.ClusterID, VMID: vm.Spec.ID, HostID: vm.Spec.HostID, Epoch: 4, Spec: vm.Spec}
	point := labSnapshotDescriptor(t, owner, "point-a")
	vm.Snapshots, vm.SnapshotHistory, vm.SnapshotHistoryItems = []protocol.ClusterVMSnapshot{point}, &history, items
	var overlays []map[string]string
	for i, path := range vm.Layout.Disks {
		overlays = append(overlays, map[string]string{"target": vm.Layout.Targets[i], "path": path, "parent": path + "-parent", "merge": "active"})
	}
	intent, err := json.Marshal(map[string]any{
		"stage": "local-intent", "command": map[string]any{"operation_id": "del-1", "kind": "snapshot-delete", "vm": map[string]any{"id": vm.Spec.ID}},
		"snapshot_delete": map[string]any{"before": map[string]any{"domain_state": "running"}, "target_overlays": overlays},
	})
	if err != nil {
		t.Fatal(err)
	}
	reservation, err := clusterVMRecoveryReservationFor(owner, "del-1", "snapshot-delete", clusterBackupHash(intent), 3)
	if err != nil {
		t.Fatal(err)
	}
	reservation.TargetSnapshotID = point.ID
	if reservation.TargetSnapshotSHA256, err = protocol.ClusterVMSnapshotDescriptorSHA256(point); err != nil {
		t.Fatal(err)
	}
	vm.PendingOperation = &vmhost.SharedLVMManifestPending{Reservation: reservation, Intent: intent}
	return vm
}

func importDeleteResolution(step clusterVMMigrateStep) vmhost.OrphanSnapshotResolution {
	journal := []byte(`{"command":{"operation_id":"del-1","kind":"snapshot-delete"}}`)
	return vmhost.OrphanSnapshotResolution{Outcome: "completed", Journal: journal, Layout: *step.Layout,
		Evidence: protocol.ClusterVMRecoveryEvidence{Reservation: *step.Reservation, Outcome: "completed", JournalSHA256: clusterBackupHash(journal)}}
}

type interruptedImportResolver struct {
	recoveryLibvirt
	after func() error
}

func (f interruptedImportResolver) resolve(ctx context.Context, s *Store, step clusterVMMigrateStep) (vmhost.OrphanSnapshotResolution, error) {
	resolution, err := f.recoveryLibvirt.resolve(ctx, s, step)
	if err == nil && f.after != nil {
		err = f.after()
	}
	return resolution, err
}

func TestStorageImportSnapshotResolutionKeepsItsHostFenceAfterErrors(t *testing.T) {
	for _, phase := range []string{"lost resolve reply", "invalid evidence", "import failure"} {
		t.Run(phase, func(t *testing.T) {
			l := newRecoveryLab(t)
			vm := importPendingDelete(t, recoveryVM(manifestVMA, ""), 1)
			l.attach(vm)
			l.libvirt.onResolve = importDeleteResolution
			l.libvirt.during = func(host, step string) {
				if step == "resolve" {
					record := clusterVMRecords(t, l.master)[manifestVMA]
					if record.PendingMigration == nil || !record.PendingMigration.Resolving || record.HostID != host {
						t.Errorf("resolve ran before its durable host fence: %+v", record)
					}
				}
			}
			interrupted := true
			if phase == "lost resolve reply" {
				clusterVMMigrateNative = interruptedImportResolver{recoveryLibvirt{l.libvirt}, func() error {
					if interrupted {
						return context.DeadlineExceeded
					}
					return nil
				}}
			} else if phase == "invalid evidence" {
				l.libvirt.onResolve = func(step clusterVMMigrateStep) vmhost.OrphanSnapshotResolution {
					out := importDeleteResolution(step)
					if interrupted {
						out.Evidence.JournalSHA256 = strings.Repeat("0", 64)
					}
					return out
				}
			} else {
				l.libvirt.fail["member-1:import"] = errors.New("target definition failed after resolution")
			}
			request := protocol.StorageImportVMsRequest{Placement: protocol.StorageImportManual, HostMap: map[string]string{manifestVMA: "member-1"}, SnapshotSettlements: map[string]string{manifestVMA: protocol.SnapshotSettlePivoted}}
			l.importVMs(request)
			fenced := clusterVMRecords(t, l.master)[manifestVMA]
			if fenced.PendingMigration == nil || !fenced.PendingMigration.Resolving || fenced.HostID != "member-1" || l.libvirt.called("member-1:abort") != 0 {
				t.Fatalf("resolution failure released its fence: %+v; calls %v", fenced, l.libvirt.calls)
			}
			interrupted = false
			delete(l.libvirt.fail, "member-1:import")
			clusterStorageManifestRuntimes.Delete(l.master.dir)
			request.HostMap[manifestVMA] = "member-2"
			request.SnapshotSettlements = nil
			l.importVMs(request)
			l.requireImported(vm, "member-1")
			if l.libvirt.called("member-1:resolve") != 2 || l.libvirt.called("member-1:abort") != 0 || l.libvirt.called("member-2:import") != 0 {
				t.Fatalf("retry moved or aborted resolution: %v", l.libvirt.calls)
			}
		})
	}
}

func TestStorageImportRecordsSnapshotSettlementBeforeEffectsAndRejectsConflict(t *testing.T) {
	l := newRecoveryLab(t)
	vm := importPendingDelete(t, recoveryVM(manifestVMA, ""), 1)
	vm.Sequence = 7
	l.attach(vm)
	l.libvirt.fail["member-1:resolve"] = context.DeadlineExceeded
	l.libvirt.during = func(_, step string) {
		if step == "resolve" {
			stored := l.volumes.get(t, l.repo.Source.ISCSI.VolumeGroup).VMs[0]
			if stored.PendingOperation.Settlement != protocol.SnapshotSettleNotPivoted || stored.Sequence != 8 {
				t.Errorf("resolve preceded the durable operator answer: %+v", stored)
			}
		}
	}
	request := protocol.StorageImportVMsRequest{Placement: protocol.StorageImportManual, HostMap: map[string]string{manifestVMA: "member-1"}, SnapshotSettlements: map[string]string{manifestVMA: protocol.SnapshotSettleNotPivoted}}
	l.importVMs(request)
	clusterStorageManifestRuntimes.Delete(l.master.dir)
	request.SnapshotSettlements[manifestVMA] = protocol.SnapshotSettlePivoted
	l.importVMs(request)
	stored := l.volumes.get(t, l.repo.Source.ISCSI.VolumeGroup).VMs[0]
	if l.libvirt.called("member-1:resolve") != 1 || l.libvirt.called("member-1:abort") != 0 ||
		stored.PendingOperation.Settlement != protocol.SnapshotSettleNotPivoted || stored.Sequence != 8 || l.pending()[manifestVMA].Error == "" {
		t.Fatalf("a conflicting answer changed the resolution: %+v, calls %v", l.pending(), l.libvirt.calls)
	}
}

func TestStorageImportSettlementWriteFailurePreventsEffectsAndRetries(t *testing.T) {
	l := newRecoveryLab(t)
	vm := importPendingDelete(t, recoveryVM(manifestVMA, ""), 1)
	l.attach(vm)
	_, writes := l.volumes.count()
	l.volumes.failWrite = writes + 1
	l.libvirt.onResolve = importDeleteResolution
	request := protocol.StorageImportVMsRequest{SnapshotSettlements: map[string]string{manifestVMA: protocol.SnapshotSettlePivoted}}
	l.importVMs(request)
	if l.libvirt.called("master-1:resolve") != 0 || len(clusterVMRecords(t, l.master)) != 0 {
		t.Fatal("failed settlement write reached a host effect")
	}
	l.importVMs(request)
	l.requireImported(vm, "master-1")
}

func TestStorageImportDiscoversNewerDependenciesAcrossAllAttachedCopies(t *testing.T) {
	for _, missingNewDependency := range []bool{false, true} {
		t.Run(map[bool]string{false: "new disk", true: "missing dependency"}[missingNewDependency], func(t *testing.T) {
			l := newManifestLab(t)
			second := secondManifestRepository()
			l.attach(second)
			old := formerClusterVM(manifestVMA, "net-stale")
			old.Sequence = 2
			newer := multiLUNVM(l, second)
			newer.Sequence = 3
			if missingNewDependency {
				third := clusterStorageManifestRepository(second)
				third.ID, third.Name, third.VolumeGroup = "repo-third", "Third SAN", "nex_00000000000000000000000000000000"
				newer.Repositories = append(newer.Repositories, third)
			}
			l.volumes.put(t, multiLUNManifest(l.repo, old))
			l.volumes.put(t, multiLUNManifest(second, newer))
			lists := 0
			list := listClusterStorageImportVolumes
			listClusterStorageImportVolumes = func(ctx context.Context, vg string) ([]string, error) {
				lists++
				return list(ctx, vg)
			}
			if result := ExecuteStorageImportVMs(context.Background(), l.s, importVMsCommand(nil)); result.Status != "succeeded" {
				t.Fatalf("import = %+v", result)
			}
			if missingNewDependency {
				pending := l.reported().Pending
				if lists != 0 || l.host.imports != 0 || len(pending) != 1 || len(pending[0].MissingRepositories) != 1 || pending[0].MissingRepositories[0].ID != "repo-third" {
					t.Fatalf("used stale dependencies: lists %d, imports %d, pending %+v", lists, l.host.imports, pending)
				}
			} else if record := l.records()[manifestVMA]; l.host.imports != 1 || len(record.Spec.Disks) != 2 || record.Spec.NICs[0].NetworkID != "net-lan" {
				t.Fatalf("newer disk/network definition was not imported: %+v", record)
			}
		})
	}
}

func TestStorageImportSpreadCountsResumedVMOnlyOnce(t *testing.T) {
	l := newRecoveryLab(t)
	resumed, next := recoveryVM(manifestVMA, ""), recoveryVM(manifestVMD, "")
	for id, host := range map[string]string{manifestVMB: "member-1", manifestVMC: "member-2"} {
		writeClusterVMRecord(t, l.master, settledManifestRecord(manifestSpec(id, "cluster-1", host, "net-lan")))
	}
	spec := resumed.Spec
	spec.ClusterID, spec.HostID, spec.MediaID, spec.DriversMediaID = "cluster-1", "master-1", "", ""
	spec.NICs = []protocol.VMNIC{{NetworkID: "net-lan", Model: "virtio"}}
	if _, err := fenceClusterStorageImport(l.master, clusterStorageImportOperation(resumed, l.master.State.ClusterID), spec, 1); err != nil {
		t.Fatal(err)
	}
	l.attach(resumed, next)
	l.importVMs(protocol.StorageImportVMsRequest{})
	l.requireImported(resumed, "master-1")
	l.requireImported(next, "master-1")
}

func TestStorageImportRefreshPreservesRealErrorBesideUnrecordedVolumes(t *testing.T) {
	l := newManifestLab(t)
	vm := formerClusterVM(manifestVMA, "net-old-lan")
	extra := vm.Layout.Disks[0] + "-extra"
	l.lvs.add(vm.Layout.Disks[0], extra)
	vm.Pending, vm.ImportError = true, "target rejected the VM because its network is unavailable"
	manifest := multiLUNManifest(l.repo, vm)
	manifest.ClusterID = l.s.State.ClusterID
	l.volumes.put(t, manifest)
	writeClusterStorageManifests(context.Background(), l.s)
	if pending := l.reported().Pending; len(pending) != 1 || pending[0].Error != vm.ImportError || !slices.Equal(pending[0].UnrecordedVolumes, []string{extra}) || l.host.imports != 0 {
		t.Fatalf("refresh replaced the actual import failure: %+v", pending)
	}
}

func TestStorageImportManualOmissionsAreNotImportedByRefreshOrRestart(t *testing.T) {
	l := newRecoveryLab(t)
	a, b := recoveryVM(manifestVMA, ""), recoveryVM(manifestVMB, "")
	l.attach(a, b)
	l.importVMs(protocol.StorageImportVMsRequest{Placement: protocol.StorageImportManual, HostMap: map[string]string{manifestVMA: "member-1"}})
	writeClusterStorageManifests(context.Background(), l.master)
	clusterStorageManifestRuntimes.Delete(l.master.dir)
	writeClusterStorageManifests(context.Background(), l.master)
	if _, imported := clusterVMRecords(t, l.master)[manifestVMB]; imported || l.pending()[manifestVMB].VMID == "" {
		t.Fatal("a manual omission was imported by a later manifest pass")
	}
}

func TestStorageImportMultiDiskSettlementRefusalLeavesVMWaiting(t *testing.T) {
	l := newRecoveryLab(t)
	vm := importPendingDelete(t, recoveryVM(manifestVMA, ""), 2)
	l.attach(vm)
	l.importVMs(protocol.StorageImportVMsRequest{SnapshotSettlements: map[string]string{manifestVMA: protocol.SnapshotSettleNotPivoted}})
	if len(clusterVMRecords(t, l.master)) != 0 || l.libvirt.called("master-1:resolve") != 0 || !l.pending()[manifestVMA].NeedsSnapshotSettlement {
		t.Fatal("a two-disk not-pivoted answer reached shared-storage resolution")
	}
	l.libvirt.onResolve = importDeleteResolution
	l.importVMs(protocol.StorageImportVMsRequest{SnapshotSettlements: map[string]string{manifestVMA: protocol.SnapshotSettlePivoted}})
	l.requireImported(vm, "master-1")
}

func TestClusterStorageManifestNonSharedVMDoesNotWaitForImportWork(t *testing.T) {
	for _, mixed := range []bool{false, true} {
		t.Run(map[bool]string{false: "local", true: "mixed storage"}[mixed], func(t *testing.T) {
			l := newManifestLab(t)
			record := settledManifestRecord(manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan"))
			if mixed {
				data := record.Spec.Disks[0]
				data.Name, data.BootOrder = "data", 0
				record.Spec.Disks = append(slices.Clone(record.Spec.Disks), data)
			}
			record.Spec.Disks[0].StorageID = "local-repository"
			record.Layout.Spec = record.Spec
			l.save(clusterVMState{VMs: map[string]clusterVMRecord{manifestVMA: record}})
			runtime := clusterStorageManifestRuntimeFor(l.s)
			runtime.work.Lock()
			done := make(chan error, 1)
			go func() { done <- confirmClusterStorageManifest(context.Background(), l.s, manifestVMA, false) }()
			select {
			case err := <-done:
				runtime.work.Unlock()
				if !errors.Is(err, errClusterStorageManifestNotApplicable) {
					t.Fatalf("non-shared completion = %v", err)
				}
			case <-time.After(5 * time.Second):
				runtime.work.Unlock()
				<-done
				t.Fatal("a non-shared VM waited for shared-storage import work")
			}
		})
	}
}

func TestStorageImportAttachAutomaticallySpreadsVMs(t *testing.T) {
	l := newRecoveryLab(t)
	vms := []vmhost.SharedLVMManifestVM{recoveryVM(manifestVMA, "charlie"), recoveryVM(manifestVMB, "charlie"), recoveryVM(manifestVMC, "charlie")}
	manifest := multiLUNManifest(l.repo, vms[0])
	manifest.VMs = vms
	l.volumes.put(t, manifest)
	writeClusterStorageManifests(context.Background(), l.master)
	for i, host := range []string{"master-1", "member-1", "member-2"} {
		l.requireImported(vms[i], host)
	}
	writeClusterStorageManifests(context.Background(), l.master)
	for _, host := range []string{"master-1", "member-1", "member-2"} {
		if l.libvirt.called(host+":import") != 1 {
			t.Fatalf("a later manifest pass repeated automatic import: %v", l.libvirt.calls)
		}
	}
}

func TestStorageImportResolvingFenceSurvivesTargetLeavingCluster(t *testing.T) {
	l := newRecoveryLab(t)
	vm := recoveryVM(manifestVMA, "")
	spec := vm.Spec
	spec.ClusterID, spec.HostID, spec.MediaID = "cluster-1", "member-9", ""
	spec.NICs = []protocol.VMNIC{{NetworkID: "net-lan", Model: "virtio"}}
	fence := clusterVMRecord{ClusterID: "cluster-1", VMID: manifestVMA, HostID: "member-9", State: "stopped", Epoch: 1, Spec: spec,
		PendingMigration: &clusterVMPendingMigration{OperationID: clusterStorageImportOperation(vm, l.master.State.ClusterID), TargetHostID: "member-9", Stage: clusterVMMigrateImport, Next: spec, Resolving: true}}
	writeClusterVMRecord(t, l.master, fence)
	l.attach(vm)
	l.importVMs(protocol.StorageImportVMsRequest{})
	if record := clusterVMRecords(t, l.master)[manifestVMA]; record.HostID != "member-9" || record.PendingMigration == nil || !record.PendingMigration.Resolving || l.libvirt.called("master-1:import") != 0 {
		t.Fatalf("a departed resolving target lost its fence: %+v, calls %v", record, l.libvirt.calls)
	}
}

type refusingImportAdmission struct{ *manifestImportHost }

func (h refusingImportAdmission) admit(context.Context, *Store, clusterVMMigrateStep) ([]protocol.StorageRegistration, error) {
	return nil, errors.New("target unavailable for this check")
}

func TestStorageImportPartialSettlementWriteConvergesAtOneSequence(t *testing.T) {
	l := newManifestLab(t)
	second := secondManifestRepository()
	l.attach(second)
	vm := importPendingDelete(t, multiLUNVM(l, second), 1)
	vm.Sequence = 4
	l.volumes.put(t, multiLUNManifest(l.repo, vm))
	l.volumes.put(t, multiLUNManifest(second, vm))
	repos, err := clusterStorageManifestRepositories(l.s)
	if err != nil {
		t.Fatal(err)
	}
	runtime := clusterStorageManifestRuntimeFor(l.s)
	for _, err := range recordClusterStorageManifests(context.Background(), l.s, runtime, repos, nil) {
		if err != nil {
			t.Fatal(err)
		}
	}
	_, writes := l.volumes.count()
	l.volumes.failWrite = writes + 2
	request := protocol.StorageImportVMsRequest{StorageID: l.repo.ID, SnapshotSettlements: map[string]string{manifestVMA: protocol.SnapshotSettlePivoted}}
	if result := ExecuteStorageImportVMs(context.Background(), l.s, importRequestCommand(request)); result.Status != "succeeded" {
		t.Fatalf("partial settlement request = %+v", result)
	}
	if len(l.records()) != 0 || l.host.imports != 0 {
		t.Fatal("a partial settlement write reached target effects")
	}
	clusterStorageManifestRuntimes.Delete(l.s.dir)
	clusterVMMigrateNative = refusingImportAdmission{l.host}
	if result := ExecuteStorageImportVMs(context.Background(), l.s, importRequestCommand(request)); result.Status != "succeeded" {
		t.Fatalf("settlement retry = %+v", result)
	}
	for _, repo := range []protocol.StorageRegistration{l.repo, second} {
		entry := l.volumes.get(t, repo.Source.ISCSI.VolumeGroup).VMs[0]
		if entry.Sequence != 5 || entry.PendingOperation.Settlement != protocol.SnapshotSettlePivoted {
			t.Fatalf("settlement retry disagrees across LUNs: %+v", entry)
		}
	}
	if len(l.records()) != 0 || l.host.imports != 0 {
		t.Fatal("a refused target acquired the VM")
	}
}

func TestStorageImportRetriesWhileDetachedSnapshotResolutionStillRuns(t *testing.T) {
	l := newRecoveryLab(t)
	vm := importPendingDelete(t, recoveryVM(manifestVMA, ""), 1)
	l.attach(vm)
	previous := clusterVMResolveWait
	clusterVMResolveWait = 10 * time.Millisecond
	release, resolved := make(chan struct{}), make(chan struct{})
	l.libvirt.onResolve = func(step clusterVMMigrateStep) vmhost.OrphanSnapshotResolution {
		<-release
		defer close(resolved)
		return importDeleteResolution(step)
	}
	t.Cleanup(func() {
		clusterVMResolveWait = previous
		select {
		case <-release:
		default:
			close(release)
		}
		select {
		case <-resolved:
		case <-time.After(5 * time.Second):
			t.Error("detached snapshot resolver did not finish")
		}
		clusterVMResolveMu.Lock()
		delete(clusterVMResolves, clusterStorageImportOperation(vm, l.master.State.ClusterID))
		clusterVMResolveMu.Unlock()
	})
	request := protocol.StorageImportVMsRequest{Placement: protocol.StorageImportManual, HostMap: map[string]string{manifestVMA: "member-1"}, SnapshotSettlements: map[string]string{manifestVMA: protocol.SnapshotSettlePivoted}}
	l.importVMs(request)
	record := clusterVMRecords(t, l.master)[manifestVMA]
	if record.PendingMigration == nil || !record.PendingMigration.Resolving || l.libvirt.called("member-1:abort") != 0 {
		t.Fatalf("running resolver lost its durable fence: %+v, calls %v", record, l.libvirt.calls)
	}
	close(release)
	<-resolved
	request.HostMap[manifestVMA] = "member-2"
	request.SnapshotSettlements = nil
	l.importVMs(request)
	l.requireImported(vm, "member-1")
	if l.libvirt.called("member-1:resolve") != 1 || l.libvirt.called("member-2:resolve") != 0 || l.libvirt.called("member-1:abort") != 0 {
		t.Fatalf("a retry restarted or moved the detached resolver: %v", l.libvirt.calls)
	}
}

type importStateLibvirt struct {
	recoveryLibvirt
	onImport func(*Store, clusterVMMigrateStep)
}

func (f importStateLibvirt) importVM(ctx context.Context, s *Store, step clusterVMMigrateStep) ([]protocol.StorageRegistration, []byte, string, error) {
	f.onImport(s, step)
	return f.recoveryLibvirt.importVM(ctx, s, step)
}

func TestStorageImportRetainsNewOwnerEpochAcrossResolvedPendingDeleteRetry(t *testing.T) {
	l := newRecoveryLab(t)
	vm := importPendingDelete(t, recoveryVM(manifestVMA, ""), 1)
	vm.PendingOperation.Reservation.Epoch = 9
	l.attach(vm)
	l.libvirt.onResolve = importDeleteResolution
	l.libvirt.fail["member-1:import"] = errors.New("interrupted import")
	var epochs []uint64
	clusterVMMigrateNative = importStateLibvirt{recoveryLibvirt{l.libvirt}, func(_ *Store, step clusterVMMigrateStep) {
		epochs = append(epochs, step.Epoch)
		record := clusterVMRecords(t, l.master)[vm.Spec.ID]
		if step.Epoch != 10 || record.Epoch != step.Epoch || record.PendingMigration == nil || step.Spec.Revision <= vm.Spec.Revision {
			t.Errorf("import step/fence did not outrank the old pending owner: step=%+v master=%+v", step, record)
		}
		if err := clusterVMMigrationReplicaAcknowledged(l.master, vm.Spec.ID, step.OperationID); err != nil {
			t.Errorf("import ran without the current fence's replica acknowledgements: %v", err)
		}
		// Members retain signed authority in cluster-replica; cluster-vms becomes authoritative
		// only after promotion. Read the actual durable copy each member acknowledged.
		for _, member := range l.hosts {
			if member.State.HostID == l.master.State.HostID {
				continue
			}
			replica, err := loadClusterReplica(member)
			if err != nil || replica == nil {
				t.Errorf("member %s has no durable import fence: %v", member.State.HostID, err)
				continue
			}
			var copied map[string]clusterVMRecord
			if err := json.Unmarshal(replica.Replica.VMs, &copied); err != nil {
				t.Errorf("member %s has unreadable VM authority: %v", member.State.HostID, err)
				continue
			}
			fence := copied[vm.Spec.ID]
			if fence.Epoch != step.Epoch || fence.HostID != step.Spec.HostID || !clusterStorageImportFenced(fence, step.OperationID) {
				t.Errorf("member %s acknowledged a different import fence: step=%+v replica=%+v", member.State.HostID, step, fence)
			}
		}
	}}
	request := protocol.StorageImportVMsRequest{Placement: protocol.StorageImportManual, HostMap: map[string]string{vm.Spec.ID: "member-1"},
		SnapshotSettlements: map[string]string{vm.Spec.ID: protocol.SnapshotSettlePivoted}}
	l.importVMs(request)
	if record := clusterVMRecords(t, l.master)[vm.Spec.ID]; record.Epoch != 10 || record.PendingMigration == nil || !record.PendingMigration.Resolving {
		t.Fatalf("failed import dropped the new owner epoch: %+v", record)
	}
	delete(l.libvirt.fail, "member-1:import")
	clusterStorageManifestRuntimes.Delete(l.master.dir)
	request.SnapshotSettlements = nil
	l.importVMs(request)
	if record := l.requireImported(vm, "member-1"); record.Epoch != 10 || record.Layout.Spec.Revision != record.Spec.Revision {
		t.Fatalf("retry changed the owner epoch or lost its revision: %+v", record)
	}
	if !slices.Equal(epochs, []uint64{10, 10}) {
		t.Fatalf("retry used different import fences: %v", epochs)
	}
}

func TestStorageImportUsesEpochAboveCarriedSnapshotReservations(t *testing.T) {
	l := newRecoveryLab(t)
	vm := recoveryVM(manifestVMA, "")
	history, items := recoveryHistory(t, vm.Spec, "point-a")
	owner := clusterVMRecord{ClusterID: vm.Spec.ClusterID, VMID: vm.Spec.ID, HostID: vm.Spec.HostID, Epoch: 4, Spec: vm.Spec}
	point := labSnapshotDescriptor(t, owner, "point-a")
	vm.Snapshots, vm.SnapshotHistory, vm.SnapshotHistoryItems = []protocol.ClusterVMSnapshot{point}, &history, items
	l.attach(vm)
	seen := false
	clusterVMMigrateNative = importStateLibvirt{recoveryLibvirt{l.libvirt}, func(_ *Store, step clusterVMMigrateStep) {
		seen = true
		record := clusterVMRecords(t, l.master)[vm.Spec.ID]
		if step.Epoch != 5 || record.Epoch != 5 || step.Spec.Revision <= vm.Spec.Revision {
			t.Errorf("carried history won over import state: step=%+v record=%+v", step, record)
		}
	}}
	l.importVMs(protocol.StorageImportVMsRequest{})
	if record := l.requireImported(vm, "master-1"); record.Epoch != 5 || !seen {
		t.Fatalf("import did not retain the peer's owner epoch: %+v", record)
	}
}

func TestStorageImportRejectsExhaustedOwnerStateBeforeNativeEffects(t *testing.T) {
	for _, counter := range []string{"epoch", "revision"} {
		t.Run(counter, func(t *testing.T) {
			l := newRecoveryLab(t)
			vm := importPendingDelete(t, recoveryVM(manifestVMA, ""), 1)
			if counter == "epoch" {
				vm.PendingOperation.Reservation.Epoch = math.MaxUint64
			} else {
				vm.Spec.Revision = math.MaxInt
				vm.Layout.Spec = vm.Spec
				vm.PendingOperation = nil
			}
			l.attach(vm)
			request := protocol.StorageImportVMsRequest{}
			if counter == "epoch" {
				request.SnapshotSettlements = map[string]string{vm.Spec.ID: protocol.SnapshotSettlePivoted}
			}
			l.importVMs(request)
			if record := clusterVMRecords(t, l.master)[vm.Spec.ID]; record.VMID != "" || l.libvirt.called("master-1:resolve") != 0 ||
				l.libvirt.called("master-1:import") != 0 || !strings.Contains(l.pending()[vm.Spec.ID].Error, "exhausted") {
				t.Fatalf("exhausted owner counter reached native effects: record=%+v pending=%+v calls=%v", record, l.pending(), l.libvirt.calls)
			}
		})
	}
}

// The real import and peer handlers must retain the fence with a simulated resolver.
// The vmhost tests inject failures during image inspection.
func TestStorageImportRevertInspectionFailureRetainsResolvingFence(t *testing.T) {
	l := newRecoveryLab(t)
	vm := recoveryVM(manifestVMA, "")
	// The manifest's observed setting and the reserved/current definition must agree.
	vm.Spec.Autostart = vm.Autostart
	vm.Layout.Spec = vm.Spec
	owner := clusterVMRecord{ClusterID: vm.Spec.ClusterID, VMID: vm.Spec.ID, HostID: vm.Spec.HostID, Epoch: 4, Spec: vm.Spec}
	reservation, result, target := snapshotRevertReservationForTest(t, owner, "revert-inspection", 3)
	intent, err := json.Marshal(map[string]any{"command": protocol.Command{OperationID: reservation.OperationID, Kind: reservation.Kind, VM: &vm.Spec}})
	if err != nil {
		t.Fatal(err)
	}
	reservation.IntentSHA256 = clusterBackupHash(intent)
	vm.PendingOperation = &vmhost.SharedLVMManifestPending{Reservation: reservation, ResultSpec: &result, Intent: intent}
	vm.Snapshots = []protocol.ClusterVMSnapshot{target}
	history, blobs := recoveryHistory(t, vm.Spec, target.ID)
	vm.SnapshotHistory, vm.SnapshotHistoryItems = &history, blobs
	l.lvs.add(vm.Layout.Disks...)
	l.attach(vm)
	inspectionFailure := "qcow2 parent inspection failed; disk and firmware retained"
	l.libvirt.mu.Lock()
	l.libvirt.fail["member-1:resolve"] = errors.New(inspectionFailure)
	l.libvirt.mu.Unlock()
	request := protocol.StorageImportVMsRequest{Placement: protocol.StorageImportManual, HostMap: map[string]string{manifestVMA: "member-1"}}
	l.importVMs(request)

	fenced, ok := clusterVMRecords(t, l.master)[manifestVMA]
	if !ok || fenced.PendingMigration == nil || fenced.PendingMigration.Stage != clusterVMMigrateImport || !fenced.PendingMigration.Resolving || fenced.PendingMigration.Resolved ||
		fenced.HostID != "member-1" || fenced.PendingMigration.TargetHostID != "member-1" {
		t.Fatalf("inspection failure released or settled the durable import fence: %+v", fenced)
	}
	if pending := l.pending()[manifestVMA]; !strings.Contains(pending.Error, inspectionFailure) || !strings.Contains(pending.Error, "remains fenced") {
		t.Fatalf("inspection failure was not reported as fenced recovery: %+v", pending)
	}
	if l.libvirt.called("member-1:resolve") != 1 {
		t.Fatalf("the import did not reach the failing resolver: %v", l.libvirt.calls)
	}
	for _, host := range []string{"master-1", "member-1", "member-2"} {
		if l.libvirt.called(host+":import") != 0 || l.libvirt.called(host+":adopt") != 0 || l.libvirt.called(host+":abort") != 0 || l.libvirt.state(host, manifestVMA) != "absent" {
			t.Fatalf("uncertain resolution defined or aborted the VM on %s: %v", host, l.libvirt.calls)
		}
	}

	journal, err := json.Marshal(map[string]any{
		"command": protocol.Command{OperationID: reservation.OperationID, Kind: reservation.Kind, VM: &vm.Spec}, "recovery_reservation": reservation,
		"snapshot_revert": map[string]any{"result_spec": result}, "current_projection": map[string]any{"spec": result},
	})
	if err != nil {
		t.Fatal(err)
	}
	resolvedHistory := history
	resolvedHistory.Journals = append(slices.Clone(history.Journals), protocol.ClusterVMSnapshotHistoryItem{ID: reservation.OperationID, SHA256: clusterBackupHash(journal)})
	slices.SortFunc(resolvedHistory.Journals, func(a, b protocol.ClusterVMSnapshotHistoryItem) int { return strings.Compare(a.ID, b.ID) })
	resolvedItems := append(slices.Clone(blobs), protocol.ClusterVMSnapshotHistoryBlob{SHA256: clusterBackupHash(journal), Data: journal})
	type fenceObservation struct {
		operation, host string
		epoch           uint64
	}
	observed := make(chan fenceObservation, 1)
	l.libvirt.onResolve = func(step clusterVMMigrateStep) vmhost.OrphanSnapshotResolution {
		record := clusterVMRecords(t, l.master)[manifestVMA]
		observation := fenceObservation{host: record.HostID, epoch: record.Epoch}
		if record.PendingMigration != nil {
			observation.operation = record.PendingMigration.OperationID
		}
		observed <- observation
		layout := *step.Layout
		layout.Spec = result
		return vmhost.OrphanSnapshotResolution{Outcome: "completed", Journal: journal, Layout: layout, History: &resolvedHistory, Items: resolvedItems,
			Evidence: protocol.ClusterVMRecoveryEvidence{Reservation: reservation, Outcome: "completed", JournalSHA256: clusterBackupHash(journal), ResultSpec: &result}}
	}
	l.libvirt.mu.Lock()
	delete(l.libvirt.fail, "member-1:resolve")
	l.libvirt.mu.Unlock()
	l.importVMs(request)
	var seen fenceObservation
	select {
	case seen = <-observed:
	default:
		t.Fatalf("repaired retry never reached its fenced resolver: %+v", l.pending())
	}
	if seen.operation != fenced.PendingMigration.OperationID || seen.host != fenced.HostID || seen.epoch != fenced.Epoch {
		t.Fatalf("repaired retry replaced its existing fence: before=%+v, retry=%+v", fenced.PendingMigration, seen)
	}
	imported := l.requireImported(vm, "member-1")
	if imported.PendingMigration != nil || l.libvirt.called("member-1:resolve") != 2 || l.libvirt.called("member-1:import") != 1 ||
		l.libvirt.called("member-2:resolve") != 0 || l.libvirt.called("member-2:import") != 0 || l.libvirt.called("member-1:abort") != 0 {
		t.Fatalf("repaired retry did not settle on the same fenced target: %+v, calls=%v", imported, l.libvirt.calls)
	}
}

// The manifest must preserve the definition bound by the lost owner's reservation until
// settlement, while admission and the final stopped import must never assign its hardware.
func TestStorageImportWithDevicesSettlesPendingSnapshots(t *testing.T) {
	for _, kind := range []string{"snapshot-create", "snapshot-delete", "snapshot-revert"} {
		for _, outcome := range []string{"completed", "failed-before-effects"} {
			t.Run(kind+"/"+outcome, func(t *testing.T) {
				l := newRecoveryLab(t)
				spec := recoveryVM(manifestVMA, "").Spec
				spec.Devices = []protocol.VMDevice{{Address: "0000:0a:00.0", VendorID: "10de", DeviceID: "2204"}}
				spec.USBDevices = []protocol.VMUSBDevice{{ID: "radio", Name: "Radio", Device: &protocol.USBDeviceSelector{VendorID: "1234", ProductID: "abcd", Serial: "radio-serial"}}}
				record := settledManifestRecord(spec)
				const op = "pending-devices"
				intent, err := json.Marshal(map[string]any{"command": protocol.Command{OperationID: op, Kind: kind, VM: &spec}, "stage": "local-intent"})
				if err != nil {
					t.Fatal(err)
				}
				var history *protocol.ClusterVMSnapshotHistory
				var items []protocol.ClusterVMSnapshotHistoryBlob
				point := labSnapshotDescriptor(t, record, "point-a")
				if kind != "snapshot-create" {
					record.Snapshots = []protocol.ClusterVMSnapshot{point}
					h, blobs := recoveryHistory(t, spec, point.ID)
					history, items = &h, blobs
					binding, err := storeClusterStorageImportHistory(l.master, h, blobs)
					if err != nil {
						t.Fatal(err)
					}
					record.SnapshotHistory = &binding
				}
				var reservation protocol.ClusterVMRecoveryReservation
				switch kind {
				case "snapshot-create":
					reservation, err = clusterVMRecoveryReservationFor(record, op, kind, clusterBackupHash(intent), 3)
					descriptor := labSnapshotDescriptor(t, record, op)
					record.PendingSnapshot = &descriptor
				case "snapshot-delete":
					reservation, err = clusterVMDeleteReservationFor(record, op, clusterBackupHash(intent), 3, point)
				case "snapshot-revert":
					var result protocol.VMCreateSpec
					reservation, result, err = clusterVMRevertReservationFor(record, op, clusterBackupHash(intent), 3, point, spec)
					record.PendingRecoveryResultSpec = &result
				}
				if err != nil {
					t.Fatal(err)
				}
				record.PendingRecovery, record.PendingSnapshotIntent = &reservation, clusterBackupHash(intent)
				if err := writeClusterVMSnapshotHistoryItem(l.master, protocol.ClusterVMSnapshotHistoryBlob{SHA256: record.PendingSnapshotIntent, Data: intent}); err != nil {
					t.Fatal(err)
				}
				entry, ok := clusterStorageManifestEntry(l.master, record, []protocol.StorageRegistration{l.repo}, nil, "")
				if !ok {
					t.Fatal("the reserved VM has no recovery manifest entry")
				}
				l.lvs.add(entry.Layout.Disks...)
				l.libvirt.onResolve = func(step clusterVMMigrateStep) vmhost.OrphanSnapshotResolution {
					if !reflect.DeepEqual(*step.Spec, spec) || !reflect.DeepEqual(step.Layout.Spec, spec) || *step.Reservation != reservation {
						t.Error("resolution lost the original device-bearing definition or reservation")
					}
					journal := recoveryCaptureJournal(t, spec, op)
					resolved := vmhost.OrphanSnapshotResolution{Outcome: outcome, Journal: journal, Layout: *step.Layout, History: history, Items: items,
						Evidence: protocol.ClusterVMRecoveryEvidence{Reservation: reservation, Outcome: outcome, JournalSHA256: clusterBackupHash(journal)}}
					if outcome == "completed" {
						switch kind {
						case "snapshot-create":
							resolved.Evidence.Snapshot = record.PendingSnapshot
							h, blobs := recoveryHistory(t, spec, op)
							resolved.History, resolved.Items = &h, blobs
						case "snapshot-delete":
							resolved.History, resolved.Items = nil, nil
						case "snapshot-revert":
							resolved.Evidence.ResultSpec = record.PendingRecoveryResultSpec
							resolved.Layout.Spec = *record.PendingRecoveryResultSpec
						}
					}
					return resolved
				}
				l.attach(entry)
				l.importVMs(protocol.StorageImportVMsRequest{Placement: protocol.StorageImportManual, HostMap: map[string]string{spec.ID: "member-1"}})
				if pending := l.pending(); len(pending) != 0 {
					t.Fatalf("device-bearing snapshot recovery did not settle: %+v", pending)
				}
				imported := l.requireImported(entry, "member-1")
				if len(imported.Spec.Devices) != 0 || len(imported.Layout.Spec.Devices) != 0 || len(imported.Spec.USBDevices) != 0 || len(imported.Layout.Spec.USBDevices) != 0 {
					t.Fatal("the imported definition assigns the lost host's physical devices")
				}
				wantPoints := 1
				if kind == "snapshot-create" && outcome != "completed" || kind == "snapshot-delete" && outcome == "completed" {
					wantPoints = 0
				}
				if len(imported.Snapshots) != wantPoints || l.libvirt.called("member-1:resolve") != 1 || l.libvirt.called("member-1:import") != 1 {
					t.Fatalf("unexpected settled catalog or import: %+v, calls %v", imported.Snapshots, l.libvirt.calls)
				}
				if !slices.Equal(record.Spec.Devices, spec.Devices) || !reflect.DeepEqual(record.Spec.USBDevices, spec.USBDevices) {
					t.Fatal("import mutated the original reservation's devices")
				}
			})
		}
	}
}

func TestStorageImportPreparationNeverAssignsManifestDevices(t *testing.T) {
	l := newManifestLab(t)
	vm := formerClusterVM(manifestVMA, "net-old-lan")
	vm.Spec.Devices = []protocol.VMDevice{{Address: "0000:0a:00.0", VendorID: "10de", DeviceID: "2204"}}
	vm.Spec.USBDevices = []protocol.VMUSBDevice{{ID: "radio", Name: "Radio", Device: &protocol.USBDeviceSelector{VendorID: "1234", ProductID: "abcd"}}}
	vm.Layout.Spec = vm.Spec
	run, err := newClusterStorageImport(l.s, clusterStorageManifestRuntimeFor(l.s), []protocol.StorageRegistration{l.repo})
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := run.prepare(vm, map[string]string{"net-old-lan": "net-lan"})
	if err != nil {
		t.Fatal(err)
	}
	if len(prepared.spec.Devices) != 0 || len(prepared.layout.Spec.Devices) != 0 || len(prepared.spec.USBDevices) != 0 || len(prepared.layout.Spec.USBDevices) != 0 {
		t.Fatal("admission/import carries physical devices")
	}
	if len(vm.Spec.Devices) != 1 || len(vm.Layout.Spec.Devices) != 1 || len(vm.Spec.USBDevices) != 1 || len(vm.Layout.Spec.USBDevices) != 1 {
		t.Fatal("import preparation mutated the manifest needed for settlement")
	}
	vm.Layout.Disks[0] = "/host/unrelated-disk"
	if err := vmhost.ValidateSharedLVMManifestImport(vm); err == nil || !strings.Contains(err.Error(), "outside its own volumes") {
		t.Fatalf("device-bearing manifest bypassed path confinement: %v", err)
	}
}

func TestStorageImportRejectsSnapshotPathsBeforeAnyNativeEffects(t *testing.T) {
	for _, field := range []string{"discarded_overlays", "target_overlays", "parent_sources", "media_overlays", "unlinked_paths", "capture firmware history", "saved point definition"} {
		t.Run(field, func(t *testing.T) {
			l := newRecoveryLab(t)
			vm := importPendingDelete(t, recoveryVM(manifestVMA, ""), 1)
			vm.PendingOperation.Settlement = protocol.SnapshotSettlePivoted
			l.attach(vm)
			sentinel := filepath.Join(t.TempDir(), "untouched")
			if err := os.WriteFile(sentinel, []byte("untouched"), 0600); err != nil {
				t.Fatal(err)
			}
			if field == "capture firmware history" || field == "saved point definition" {
				history := vm.SnapshotHistory
				item := &history.Journals[0]
				if field == "saved point definition" {
					item = &history.Points[0]
				}
				for i := range vm.SnapshotHistoryItems {
					blob := &vm.SnapshotHistoryItems[i]
					if blob.SHA256 != item.SHA256 {
						continue
					}
					if field == "saved point definition" {
						blob.Data = []byte(`<domainsnapshot><disks><disk name="vda"><source file="` + sentinel + `"/></disk></disks></domainsnapshot>`)
					} else {
						var journal map[string]any
						if err := json.Unmarshal(blob.Data, &journal); err != nil {
							t.Fatal(err)
						}
						journal["snapshot"] = map[string]any{"firmware": []map[string]string{{"kind": "nvram", "source_path": vm.Layout.Disks[0], "snapshot_path": sentinel}}}
						var err error
						if blob.Data, err = json.Marshal(journal); err != nil {
							t.Fatal(err)
						}
					}
					blob.SHA256 = clusterBackupHash(blob.Data)
					item.SHA256 = blob.SHA256
					break
				}
				history.NativeSHA256 = protocol.ClusterVMSnapshotHistoryNativeSHA256(history.Current, history.Points)
			} else {
				var journal map[string]any
				if err := json.Unmarshal(vm.PendingOperation.Intent, &journal); err != nil {
					t.Fatal(err)
				}
				deletion := journal["snapshot_delete"].(map[string]any)
				if field == "unlinked_paths" {
					deletion[field] = []string{sentinel}
				} else {
					deletion[field] = []map[string]any{{"target": "vda", "path": sentinel, "parent": vm.Layout.Disks[0], "children": []string{vm.Layout.Disks[0]}}}
				}
				var err error
				if vm.PendingOperation.Intent, err = json.Marshal(journal); err != nil {
					t.Fatal(err)
				}
				vm.PendingOperation.Reservation.IntentSHA256 = clusterBackupHash(vm.PendingOperation.Intent)
			}
			run, err := newClusterStorageImport(l.master, clusterStorageManifestRuntimeFor(l.master), []protocol.StorageRegistration{l.repo})
			if err != nil {
				t.Fatal(err)
			}
			run.copies[l.repo.ID].VMs = []vmhost.SharedLVMManifestVM{vm}
			if err := run.copies[l.repo.ID].Valid(); err == nil {
				t.Fatal("manifest validation accepted a snapshot path outside this VM's volumes")
			}
			l.libvirt.onResolve = func(step clusterVMMigrateStep) vmhost.OrphanSnapshotResolution {
				if err := os.Remove(sentinel); err != nil {
					t.Fatal(err)
				}
				return importDeleteResolution(step)
			}
			rebindClusterStorageImportHistory = func(protocol.ClusterVMSnapshotHistory, []protocol.ClusterVMSnapshotHistoryBlob, vmhost.SnapshotRebind) (protocol.ClusterVMSnapshotHistory, []protocol.ClusterVMSnapshotHistoryBlob, map[string]protocol.VMCreateSpec, error) {
				t.Fatal("untrusted snapshot history reached rebind before confinement validation")
				return protocol.ClusterVMSnapshotHistory{}, nil, nil, nil
			}
			if _, err := run.importVM(context.Background(), vm); err == nil {
				t.Fatal("import accepted a snapshot path outside this VM's volumes")
			}
			if len(l.libvirt.calls) != 0 || len(clusterVMRecords(t, l.master)) != 0 {
				t.Fatalf("unsafe import performed native work or acquired an ownership fence: %v", l.libvirt.calls)
			}
			if data, err := os.ReadFile(sentinel); err != nil || string(data) != "untouched" {
				t.Fatalf("snapshot recovery changed an unrelated file: %q, %v", data, err)
			}
		})
	}
}

func TestStorageImportRequiresExactAttachedRepositoryDescriptors(t *testing.T) {
	for _, field := range []string{"id", "generation", "volume group", "volume group UUID"} {
		t.Run(field, func(t *testing.T) {
			l := newRecoveryLab(t)
			vm := recoveryVM(manifestVMA, "")
			l.attach(vm)
			run, err := newClusterStorageImport(l.master, clusterStorageManifestRuntimeFor(l.master), []protocol.StorageRegistration{l.repo})
			if err != nil {
				t.Fatal(err)
			}
			if missing := run.missing(vm); len(missing) != 0 {
				t.Fatalf("matching attached repository is unavailable: %v", missing)
			}
			switch field {
			case "id":
				vm.Repositories[0].ID = "other-repo"
			case "generation":
				vm.Repositories[0].Generation++
			case "volume group":
				vm.Repositories[0].VolumeGroup += "_other"
			case "volume group UUID":
				vm.Repositories[0].VolumeGroupUUID = "different-volume-group"
			}
			if missing := run.missing(vm); len(missing) != 1 {
				t.Fatalf("import trusted a mismatched %s: %v", field, missing)
			}
		})
	}
}

func TestStorageImportSpreadTransfersAReplacedFenceContribution(t *testing.T) {
	l := newRecoveryLab(t)
	resumed, next := recoveryVM(manifestVMA, ""), recoveryVM(manifestVMB, "")
	spec := resumed.Spec
	spec.ClusterID, spec.HostID, spec.MediaID, spec.DriversMediaID = "cluster-1", "departed-1", "", ""
	spec.NICs = []protocol.VMNIC{{NetworkID: "net-lan", Model: "virtio"}}
	if _, err := fenceClusterStorageImport(l.master, clusterStorageImportOperation(resumed, l.master.State.ClusterID), spec, 1); err != nil {
		t.Fatal(err)
	}
	l.attach(resumed, next)
	l.importVMs(protocol.StorageImportVMsRequest{})
	l.requireImported(resumed, "master-1")
	l.requireImported(next, "member-1")
}

func TestStorageImportCountReplacesHostAndDedicatedMemory(t *testing.T) {
	run := &clusterStorageImport{vms: map[string]int{}, dedicated: map[string]int{}, counted: map[string]clusterStorageImportCount{}}
	spec := recoveryVM(manifestVMA, "").Spec
	spec.Memory.Mode, spec.Memory.SizeMiB = "dedicated", 2048
	run.count("departed-1", spec)
	spec.Memory.SizeMiB = 4096
	run.count("master-1", spec)
	run.count("master-1", spec)
	if run.vms["departed-1"] != 0 || run.dedicated["departed-1"] != 0 || run.vms["master-1"] != 1 || run.dedicated["master-1"] != 4096 {
		t.Fatalf("replacement was omitted or counted twice: VMs=%v memory=%v", run.vms, run.dedicated)
	}
}
