// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestClusterVMCompletionPersistsRecoveryManifestBeforeSuccess(t *testing.T) {
	l := newManifestLab(t)
	record := settledManifestRecord(manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan"))
	state := clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}, Inventory: map[string]clusterVMInventory{}}
	clusterVMMu.Lock()
	err := saveClusterVMs(l.s, state)
	clusterVMMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := confirmClusterStorageManifest(context.Background(), l.s, record.VMID, true); err != nil {
		t.Fatal(err)
	}
	if got := l.stored(); len(got.VMs) != 1 || got.VMs[0].Spec.ID != record.VMID {
		t.Fatalf("successful save left no VM recovery record: %+v", got)
	}

	history, items := labHistory(record.VMID, "point-a")
	var blobs []protocol.ClusterVMSnapshotHistoryBlob
	for digest, data := range items {
		blobs = append(blobs, protocol.ClusterVMSnapshotHistoryBlob{SHA256: digest, Data: data})
	}
	binding, err := storeClusterStorageImportHistory(l.s, history, blobs)
	if err != nil {
		t.Fatal(err)
	}
	record.SnapshotHistory = &binding
	record.Snapshots = []protocol.ClusterVMSnapshot{labSnapshotDescriptor(t, record, "point-a")}
	state.VMs[record.VMID] = record
	l.volumes.failWrite = 2
	clusterVMMu.Lock()
	err = saveClusterVMs(l.s, state)
	clusterVMMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := confirmClusterStorageManifest(context.Background(), l.s, record.VMID, true); err == nil {
		t.Fatal("snapshot completion succeeded after its recovery manifest write failed")
	}
	if got := l.records()[record.VMID]; len(got.Snapshots) != 1 {
		t.Fatal("lost the durable settlement required for retry")
	}
	if got := l.stored(); len(got.VMs[0].Snapshots) != 0 {
		t.Fatal("failed write replaced the previous manifest")
	}
	clusterVMMu.Lock()
	err = saveClusterVMs(l.s, state)
	clusterVMMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := confirmClusterStorageManifest(context.Background(), l.s, record.VMID, true); err != nil {
		t.Fatal(err)
	}
	got := l.stored().VMs[0]
	if len(got.Snapshots) != 1 || got.SnapshotHistory == nil || len(got.SnapshotHistoryItems) != len(items) {
		t.Fatalf("retry did not durably record snapshot recovery: %+v", got)
	}
}

func TestClusterVMRecoveryInventoryWaitsForManifestAndRetries(t *testing.T) {
	l := newManifestLab(t)
	spec := manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan")
	record := settledManifestRecord(spec)
	record.Layout = nil
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{spec.ID: record}})
	membership, err := Membership(l.s)
	if err != nil {
		t.Fatal(err)
	}
	inv := clusterVMInventory{RecoveryVMID: spec.ID, HostID: spec.HostID, Generation: membership.Generation,
		VMs: []protocol.VMCreateSpec{spec}, Observed: map[string]string{spec.ID: "shut off"},
		Layouts: map[string]vmhost.MigrationLayout{spec.ID: manifestLayout(spec)}, LayoutHistories: map[string]string{spec.ID: ""}}
	l.volumes.failWrite = 1
	if err := recordClusterVMInventory(l.s, membership, inv); err == nil {
		t.Fatal("required inventory acknowledged a failed manifest write")
	}
	if got := l.records()[spec.ID]; got.Layout == nil {
		t.Fatal("failed publication lost its durable retry record")
	}
	if err := recordClusterVMInventory(l.s, membership, inv); err != nil {
		t.Fatal(err)
	}
	if got := l.stored(); len(got.VMs) != 1 || got.VMs[0].Spec.ID != spec.ID {
		t.Fatalf("retry omitted created VM: %+v", got)
	}
	inv.HostID = "another-host"
	if err := recordClusterVMInventory(l.s, membership, inv); err == nil {
		t.Fatal("accepted another host's recovery receipt request")
	}
}

func TestClusterVMRecoveryManifestWritesOutsideVMLockAndRejectsConcurrentChange(t *testing.T) {
	l := newManifestLab(t)
	record := settledManifestRecord(manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan"))
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})
	write := writeClusterStorageManifest
	writeClusterStorageManifest = func(ctx context.Context, vg string, manifest vmhost.SharedLVMManifest) error {
		if !clusterVMMu.TryLock() {
			t.Fatal("manifest I/O held the cluster VM lock")
		}
		state, err := loadClusterVMs(l.s)
		if err == nil {
			r := state.VMs[record.VMID]
			r.Autostart = !r.Autostart
			state.VMs[record.VMID] = r
			err = saveClusterVMs(l.s, state)
		}
		clusterVMMu.Unlock()
		if err != nil {
			return err
		}
		return write(ctx, vg, manifest)
	}
	if err := confirmClusterStorageManifest(context.Background(), l.s, record.VMID, true); err == nil {
		t.Fatal("acknowledged a VM record that changed during manifest I/O")
	}
}

func TestClusterVMRequiredRecoveryManifestCannotLoseItsLayoutOrRepository(t *testing.T) {
	l := newManifestLab(t)
	record := settledManifestRecord(manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan"))
	record.Spec.Disks[0].StorageID = "missing-repository"
	record.Layout.Spec = record.Spec
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})
	if err := confirmClusterStorageManifest(context.Background(), l.s, record.VMID, true); err == nil {
		t.Fatal("acknowledged recovery without a matching repository")
	}
	inv := clusterVMInventory{RecoveryVMID: record.VMID, Layouts: map[string]vmhost.MigrationLayout{
		record.VMID: {Disks: []string{strings.Repeat("x", protocol.ClusterReplicaLimit)}},
	}}
	if _, err := marshalClusterVMInventory(inv); err == nil {
		t.Fatal("required recovery inventory silently dropped its layout to fit")
	}
}

func TestClusterVMDeletedRecoveryInventoryWaitsForManifestAndRetries(t *testing.T) {
	l := newManifestLab(t)
	record := settledManifestRecord(manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan"))
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})
	if err := confirmClusterStorageManifest(context.Background(), l.s, record.VMID, true); err != nil {
		t.Fatal(err)
	}
	membership, err := Membership(l.s)
	if err != nil {
		t.Fatal(err)
	}
	inv := clusterVMInventory{HostID: record.HostID, Generation: membership.Generation, RecoveryVMID: record.VMID, Deleted: []string{record.VMID}}
	l.volumes.failWrite = 2
	if err := recordClusterVMInventory(l.s, membership, inv); err == nil {
		t.Fatal("delete acknowledged a failed manifest write")
	}
	if got := l.stored(); len(got.VMs) != 1 {
		t.Fatal("failed delete write lost the prior manifest")
	}
	if err := recordClusterVMInventory(l.s, membership, inv); err != nil {
		t.Fatal(err)
	}
	if got := l.stored(); len(got.VMs) != 0 {
		t.Fatalf("deleted VM remains recoverable: %+v", got.VMs)
	}
}

func TestSharedLVMSnapshotSettlementRequiresManifestReceiptFromPeer(t *testing.T) {
	_, member, server, _ := cpuPeerPair(t)
	repo := sharedClusterStorage()
	repo.ClusterID, repo.HostID = member.State.ClusterID, member.State.HostID
	writeAppliedClusterStorage(t, member, repo)
	spec := manifestSpec(manifestVMA, member.State.ClusterID, member.State.HostID, "net-lan")
	layout := manifestLayout(spec)
	evidence := protocol.ClusterVMRecoveryEvidence{Reservation: protocol.ClusterVMRecoveryReservation{VMID: spec.ID}}
	receipt := ""
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if receipt != "" {
			w.Header().Set(clusterVMRecoveryManifestHeader, receipt)
		}
		_ = json.NewEncoder(w).Encode(clusterVMRequest{VMID: spec.ID, Action: "snapshot-settle", SnapshotSettled: true, RecoveryEvidence: &evidence})
	})
	if err := clusterVMSnapshotSettlementPeer(context.Background(), member, evidence, nil, &layout); err == nil {
		t.Fatal("old peer's successful settlement body falsely acknowledged a manifest")
	}
	receipt = manifestVMB
	if err := clusterVMSnapshotSettlementPeer(context.Background(), member, evidence, nil, &layout); err == nil {
		t.Fatal("accepted a receipt for another VM")
	}
	receipt = spec.ID
	if err := clusterVMSnapshotSettlementPeer(context.Background(), member, evidence, nil, &layout); err != nil {
		t.Fatal(err)
	}
	receipt = clusterVMRecoveryNotApplicable + manifestVMB
	if err := clusterVMSnapshotSettlementPeer(context.Background(), member, evidence, nil, &layout); err == nil {
		t.Fatal("accepted non-applicability for another VM")
	}
	receipt = clusterVMRecoveryNotApplicable + spec.ID
	if err := clusterVMSnapshotSettlementPeer(context.Background(), member, evidence, nil, &layout); err != nil {
		t.Fatal(err)
	}
}

func TestOptionalSnapshotReceiptCannotSkipSharedLVMRecovery(t *testing.T) {
	for _, broken := range []string{"missing-repository", "detached-repository", "missing-dependencies", "foreign-dependencies"} {
		t.Run(broken, func(t *testing.T) {
			l := newManifestLab(t)
			record := settledManifestRecord(manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan"))
			switch broken {
			case "missing-repository":
				if err := os.Remove(filepath.Join(l.s.dir, vmhost.JournalDir, "storage-"+l.repo.ID+".json")); err != nil {
					t.Fatal(err)
				}
			case "detached-repository":
				repo := l.repo
				repo.Tombstone = true
				writeAppliedClusterStorage(t, l.s, repo)
			default:
				point := labSnapshotDescriptor(t, record, "point-a")
				if broken == "missing-dependencies" {
					point.Dependencies = nil
				} else {
					point.Dependencies.StorageIDs = []string{"another-repository"}
				}
				record.Snapshots = []protocol.ClusterVMSnapshot{point}
			}
			l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})
			if err := confirmClusterStorageManifest(context.Background(), l.s, record.VMID, false); err == nil {
				t.Fatal("snapshot receipt succeeded without a complete shared LVM recovery entry")
			}
		})
	}
}

func TestLocalSnapshotWithoutLayoutDoesNotRequireUnrelatedLVMReceipt(t *testing.T) {
	_, member, server, _ := cpuPeerPair(t)
	repo := sharedClusterStorage()
	repo.ClusterID, repo.HostID = member.State.ClusterID, member.State.HostID
	writeAppliedClusterStorage(t, member, repo)
	spec := manifestSpec(manifestVMA, member.State.ClusterID, member.State.HostID, "net-lan")
	spec.Disks[0].StorageID = "repo-local"
	writeManagedJournal(t, filepath.Join(member.dir, vmhost.JournalDir), "storage-local", protocol.Command{OperationID: "storage-local", Kind: "storage-register",
		Storage: &protocol.StorageRegistration{ID: "repo-local", ClusterID: spec.ClusterID, HostID: spec.HostID, Name: "Local", Kind: protocol.StorageKindLocal, Path: "/srv/vms", Generation: 1}})
	writeManagedJournal(t, filepath.Join(member.dir, vmhost.JournalDir), "local-create", protocol.Command{OperationID: "local-create", Kind: "vm-create", VM: &spec})
	evidence := protocol.ClusterVMRecoveryEvidence{Reservation: protocol.ClusterVMRecoveryReservation{VMID: spec.ID}}
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(clusterVMRequest{VMID: spec.ID, Action: "snapshot-settle", SnapshotSettled: true, RecoveryEvidence: &evidence})
	})
	if err := clusterVMSnapshotSettlementPeer(context.Background(), member, evidence, nil, nil); err != nil {
		t.Fatalf("unrelated shared repository stranded a local snapshot: %v", err)
	}
}

func TestKnownCrossRepositoryPointsAllowDeleteWithoutClaimingManifest(t *testing.T) {
	l := newManifestLab(t)
	// A local directory with no filesystem identity keeps no record.
	foreign := protocol.StorageRegistration{ID: "other-repository", ClusterID: "cluster-1", HostID: "master-1", Name: "local", Kind: protocol.StorageKindLocal, Generation: 1, Path: t.TempDir()}
	writeAppliedClusterStorage(t, l.s, foreign)
	record := settledManifestRecord(manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan"))
	for _, id := range []string{"point-a", "point-b"} {
		point := labSnapshotDescriptor(t, record, id)
		point.Dependencies.StorageIDs = []string{foreign.ID}
		record.Snapshots = append(record.Snapshots, point)
	}
	reservation, err := clusterVMDeleteReservationFor(record, "delete-point-a", strings.Repeat("a", 64), 1, record.Snapshots[0])
	if err != nil {
		t.Fatal(err)
	}
	record.PendingRecovery = &reservation
	if err := settleClusterVMRecovery(&record, record.HostID, protocol.ClusterVMRecoveryEvidence{Reservation: reservation, Outcome: "completed", JournalSHA256: strings.Repeat("b", 64)}); err != nil {
		t.Fatal(err)
	}
	if record.PendingRecovery != nil || len(record.Snapshots) != 1 {
		t.Fatal("delete did not settle while another cross-repository point remained")
	}
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})
	if err := confirmClusterStorageManifest(context.Background(), l.s, record.VMID, false); !errors.Is(err, errClusterStorageManifestNotApplicable) {
		t.Fatalf("known cross-repository record receipt = %v", err)
	}
	if _, writes := l.volumes.count(); writes != 0 {
		t.Fatal("claimed a LUN manifest for a cross-repository VM")
	}
	record.Snapshots[0].Dependencies = nil
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})
	if err := confirmClusterStorageManifest(context.Background(), l.s, record.VMID, false); err == nil || errors.Is(err, errClusterStorageManifestNotApplicable) {
		t.Fatal("unknown dependencies received a non-applicability receipt")
	}
}

func TestRequiredRecoveryReceiptRejectsDisklessVM(t *testing.T) {
	l := newManifestLab(t)
	record := settledManifestRecord(manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan"))
	record.Spec.Disks = nil
	record.Layout.Spec = record.Spec
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})
	if err := confirmClusterStorageManifest(context.Background(), l.s, record.VMID, true); err == nil {
		t.Fatal("diskless VM received a strict recovery repository receipt")
	}
}

func TestCurrentDiskSpreadHasExplicitNonApplicableReceipt(t *testing.T) {
	l := newManifestLab(t)
	// The VM spreads onto a repository that keeps no record of it.
	keepNoFileRecoveryRecords(t)
	foreign := labSharedStorage(t)
	foreign.ID = "other-repository"
	writeAppliedClusterStorage(t, l.s, foreign)
	record := settledManifestRecord(manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan"))
	record.Spec.Disks = append(record.Spec.Disks, protocol.VMDisk{StorageID: foreign.ID, Name: "data", SizeGiB: 1, Bus: "virtio"})
	record.Layout.Spec = record.Spec
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})
	if err := confirmClusterStorageManifest(context.Background(), l.s, record.VMID, false); !errors.Is(err, errClusterStorageManifestNotApplicable) {
		t.Fatalf("current disk spread receipt = %v", err)
	}
	point := labSnapshotDescriptor(t, record, "point-a")
	point.Dependencies = nil
	record.Snapshots = []protocol.ClusterVMSnapshot{point}
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})
	if err := confirmClusterStorageManifest(context.Background(), l.s, record.VMID, false); err == nil || errors.Is(err, errClusterStorageManifestNotApplicable) {
		t.Fatal("current disk spread hid unknown snapshot dependencies")
	}
}

// A VM with a disk on a member's own storage is in no manifest, and the gate says so on
// every call. It compared every repository registered on the master, listed in map order, so with
// two of them it refused at random and a snapshot reservation stayed unconfirmed.
func TestMixedDiskSpreadReceiptIsStableWithSeveralRepositories(t *testing.T) {
	l := newManifestLab(t)
	l.secondRepository()
	record := settledManifestRecord(manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan"))
	record.Spec.Disks = append(record.Spec.Disks, protocol.VMDisk{StorageID: "member-local", Name: "data", SizeGiB: 1, Bus: "virtio"})
	record.Layout.Spec = record.Spec
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})
	for range 40 {
		if err := confirmClusterStorageManifest(context.Background(), l.s, record.VMID, false); !errors.Is(err, errClusterStorageManifestNotApplicable) {
			t.Fatalf("mixed disk spread receipt = %v", err)
		}
	}
}

// secondRepository registers another shared LVM LUN on the lab's master.
func (l *manifestLab) secondRepository() protocol.StorageRegistration {
	l.t.Helper()
	repo := sharedClusterStorage()
	repo.ID, repo.Name, repo.Access = "repo-lvm-2", "SAN 2", l.repo.Access
	repo.Source.ISCSI.LUN, repo.Source.ISCSI.WWID = 2, "3600508b400105e210000900000490002"
	repo.Source.ISCSI.VolumeGroup = "nex_fedcba9876543210fedcba9876543210"
	repo.Path = "/dev/" + repo.Source.ISCSI.VolumeGroup
	repo.Identity.ISCSI.LUN, repo.Identity.ISCSI.WWID, repo.Identity.ISCSI.VolumeGroupUUID = 2, repo.Source.ISCSI.WWID, "Second-uuid"
	writeAppliedClusterStorage(l.t, l.s, repo)
	return repo
}

// A VM with volumes on two LUNs is recorded in both. Its completion waits until both hold the
// entry: a LUN that cannot be written fails it until a retry writes that LUN too.
func TestClusterVMRecoveryManifestRecordsAVMInEveryLUNItUses(t *testing.T) {
	l := newManifestLab(t)
	second := l.secondRepository()
	record := settledManifestRecord(manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan"))
	record.Spec.Disks = append(record.Spec.Disks, protocol.VMDisk{StorageID: second.ID, Name: "data", SizeGiB: 1, Bus: "virtio"})
	disk := "/dev/" + second.Source.ISCSI.VolumeGroup + "/nex-" + record.VMID + "-disk1"
	layout := manifestLayout(record.Spec)
	layout.Disks, layout.DiskChains, layout.Targets = append(layout.Disks, disk), append(layout.DiskChains, []string{disk}), append(layout.Targets, "vdb")
	record.Layout = &layout
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})
	l.volumes.failWrite = 2
	if err := confirmClusterStorageManifest(context.Background(), l.s, record.VMID, false); err == nil {
		t.Fatal("completion succeeded while one of the VM's LUNs could not be written")
	}
	if err := confirmClusterStorageManifest(context.Background(), l.s, record.VMID, false); err != nil {
		t.Fatal(err)
	}
	first, other := l.stored(), l.volumes.get(t, second.Source.ISCSI.VolumeGroup)
	if len(first.VMs) != 1 || len(other.VMs) != 1 || !sameJSON(t, first.VMs[0], other.VMs[0]) || !sameJSON(t, first.VMs[0].Layout, layout) {
		t.Fatalf("LUN entries %+v and %+v", first.VMs, other.VMs)
	}
	if got := first.VMs[0].Repositories; len(got) != 2 || got[0] != l.repository() || got[1].ID != second.ID || got[1].VolumeGroupUUID != "Second-uuid" {
		t.Fatalf("recorded repositories %+v", got)
	}
	membership, err := Membership(l.s)
	if err != nil {
		t.Fatal(err)
	}
	if got := first.VMs[0].LastHostHostname; got == "" || got != membership.Members[0].Hostname {
		t.Fatalf("recorded host name %q, members %+v", got, membership.Members)
	}
}

// A snapshot reservation is recorded before any native effect: the entry keeps the layout and
// history from before it, plus the reservation and the owner's intent journal. A reservation
// without its intent cannot be recorded, and one the master refused changes nothing.
func TestClusterVMRecoveryManifestRecordsAReservedSnapshotWithItsIntent(t *testing.T) {
	l := newManifestLab(t)
	ctx := context.Background()
	record := settledManifestRecord(manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan"))
	settled := record
	reservation, err := clusterVMRecoveryReservationFor(record, "snap-1", "snapshot-create", strings.Repeat("a", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := labSnapshotDescriptor(t, record, "snap-1")
	record.PendingRecovery, record.PendingSnapshot = &reservation, &descriptor
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})
	if err := confirmClusterStorageManifest(ctx, l.s, record.VMID, false); err == nil {
		t.Fatal("a reservation without its intent journal was confirmed")
	}
	intent := []byte(`{"stage":"local-intent"}`)
	if err := admitClusterVMSnapshotHistory(l.s, clusterVMRequest{IntentJournal: intent}); err != nil {
		t.Fatal(err)
	}
	record.PendingSnapshotIntent = clusterBackupHash(intent)
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})
	if err := confirmClusterStorageManifest(ctx, l.s, record.VMID, false); err != nil {
		t.Fatal(err)
	}
	got := l.stored().VMs[0]
	if p := got.PendingOperation; p == nil || p.Reservation != reservation || !bytes.Equal(p.Intent, intent) || p.Snapshot == nil || p.Snapshot.ID != descriptor.ID ||
		p.ResultSpec != nil || p.Settlement != "" || !sameJSON(t, got.Spec, settled.Spec) || !sameJSON(t, got.Layout, *settled.Layout) || len(got.Snapshots) != 0 {
		t.Fatalf("reserved entry %+v", got)
	}
	refused := reservation
	refused.AdmissionRefusal = "name-in-use"
	record.PendingRecovery = &refused
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})
	if err := confirmClusterStorageManifest(ctx, l.s, record.VMID, false); err != nil {
		t.Fatal(err)
	}
	if got := l.stored().VMs[0]; got.PendingOperation != nil || !sameJSON(t, got.Layout, *settled.Layout) {
		t.Fatalf("refused reservation entry %+v", got)
	}
}

// A move that cut over and only releases its source is settled, so its completion records the
// VM as the move left it. A move before cutover is not settled.
func TestClusterVMRecoveryManifestTreatsAMoveReleasingItsSourceAsSettled(t *testing.T) {
	l := newManifestLab(t)
	record := settledManifestRecord(manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan"))
	move := &clusterVMPendingMigration{OperationID: "move-1", SourceHostID: "member-1", TargetHostID: "master-1", Stage: clusterVMMigrateMigrating, Next: record.Spec, Layout: record.Layout}
	record.PendingMigration = move
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})
	if err := confirmClusterStorageManifest(context.Background(), l.s, record.VMID, false); err == nil {
		t.Fatal("a move before cutover was confirmed as settled")
	}
	move.Stage, move.Adopted, move.Activated = clusterVMMigrateReleaseSource, true, true
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})
	if err := confirmClusterStorageManifest(context.Background(), l.s, record.VMID, false); err != nil {
		t.Fatal(err)
	}
	if got := l.stored(); len(got.VMs) != 1 || !sameJSON(t, got.VMs[0].Spec, record.Spec) || !sameJSON(t, got.VMs[0].Layout, *record.Layout) {
		t.Fatalf("recorded entries %+v", got.VMs)
	}
}
