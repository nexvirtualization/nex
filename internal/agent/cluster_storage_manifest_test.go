// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const (
	manifestVMA = "11111111-1111-4111-8111-00000000000a"
	manifestVMB = "11111111-1111-4111-8111-00000000000b"
	manifestVMC = "11111111-1111-4111-8111-00000000000c"
	manifestVMD = "11111111-1111-4111-8111-00000000000d"
	manifestVME = "11111111-1111-4111-8111-00000000000e"
	manifestVMF = "11111111-1111-4111-8111-00000000000f"
)

// manifestVolumes stands in for the manifest volume of each volume group: what a read returns
// is what the last write stored, through JSON as on the LUN.
type manifestVolumes struct {
	mu            sync.Mutex
	byVG          map[string][]byte
	reads, writes int
	// failWrite is the write, counting from 1, that fails as an unreachable LUN does.
	failWrite int
}

func stubManifestVolumes(t *testing.T) *manifestVolumes {
	t.Helper()
	v := &manifestVolumes{byVG: map[string][]byte{}}
	previousRead, previousWrite := readClusterStorageManifest, writeClusterStorageManifest
	readClusterStorageManifest = func(_ context.Context, vg string) (*vmhost.SharedLVMManifest, error) {
		v.mu.Lock()
		defer v.mu.Unlock()
		v.reads++
		raw, ok := v.byVG[vg]
		if !ok {
			return nil, nil
		}
		var m vmhost.SharedLVMManifest
		return &m, json.Unmarshal(raw, &m)
	}
	writeClusterStorageManifest = func(_ context.Context, vg string, m vmhost.SharedLVMManifest) error {
		if err := m.Valid(); err != nil {
			return err
		}
		v.mu.Lock()
		defer v.mu.Unlock()
		v.writes++
		if v.writes == v.failWrite {
			return errors.New("the manifest volume could not be written")
		}
		raw, err := json.Marshal(m)
		v.byVG[vg] = raw
		return err
	}
	t.Cleanup(func() { readClusterStorageManifest, writeClusterStorageManifest = previousRead, previousWrite })
	return v
}

func (v *manifestVolumes) put(t *testing.T, m vmhost.SharedLVMManifest) {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.byVG[m.Repository.VolumeGroup] = raw
}

func (v *manifestVolumes) get(t *testing.T, vg string) vmhost.SharedLVMManifest {
	t.Helper()
	v.mu.Lock()
	defer v.mu.Unlock()
	var m vmhost.SharedLVMManifest
	if err := json.Unmarshal(v.byVG[vg], &m); err != nil {
		t.Fatalf("no manifest stored on %s: %v", vg, err)
	}
	return m
}

func (v *manifestVolumes) count() (int, int) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.reads, v.writes
}

// manifestImportHost is the master's libvirt and managed journal for an import: the VM each
// operation defined. interrupt, when set, ends the first definition as a Core stopping after it,
// before it can undo anything.
type manifestImportHost struct {
	clusterVMMigrateHost
	storage   []protocol.StorageRegistration
	defined   map[string]protocol.VMCreateSpec
	ops       map[string]string
	staged    map[string]int
	adoptions int
	imports   int
	aborts    int
	interrupt func(*Store, protocol.VMCreateSpec) error
	stopped   bool
}

func (h *manifestImportHost) admit(context.Context, *Store, clusterVMMigrateStep) ([]protocol.StorageRegistration, error) {
	return h.storage, nil
}

func (h *manifestImportHost) history(_ context.Context, _ *Store, step clusterVMMigrateStep) error {
	h.staged[step.OperationID] += len(step.HistoryItems)
	return nil
}

func (h *manifestImportHost) importVM(_ context.Context, s *Store, step clusterVMMigrateStep) ([]protocol.StorageRegistration, []byte, string, error) {
	h.imports++
	storage := h.storage
	if op, ok := h.ops[step.VMID]; ok {
		if op != step.OperationID || !reflect.DeepEqual(h.defined[step.VMID], *step.Spec) {
			return nil, nil, "", errors.New("VM " + step.VMID + " is already defined on this host")
		}
		return storage, nil, "", nil // The operation confirms its own definition.
	}
	h.defined[step.VMID], h.ops[step.VMID] = *step.Spec, step.OperationID
	h.adoptions++
	if interrupt := h.interrupt; interrupt != nil {
		h.interrupt, h.stopped = nil, true
		return nil, nil, "", interrupt(s, *step.Spec)
	}
	return storage, nil, "", nil
}

// abort undoes the operation's definition, unless Core stopped before it could.
func (h *manifestImportHost) abort(_ context.Context, _ *Store, step clusterVMMigrateStep) error {
	if h.stopped {
		h.stopped = false
		return errors.New("Core stopped before the import was undone")
	}
	h.aborts++
	if h.ops[step.VMID] == step.OperationID {
		delete(h.ops, step.VMID)
		delete(h.defined, step.VMID)
	}
	return nil
}

type manifestLab struct {
	t       *testing.T
	s       *Store
	repo    protocol.StorageRegistration
	volumes *manifestVolumes
	lvs     *recoveryVolumes
	host    *manifestImportHost
}

func newManifestLab(t *testing.T) *manifestLab {
	t.Helper()
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clusterStorageManifestRuntimes.Delete(s.dir) })
	repo := sharedClusterStorage()
	repo.Access = protocol.StorageAccess{Status: "healthy", Readable: true, Writable: true}
	writeAppliedClusterStorage(t, s, repo)
	writeManagedJournal(t, filepath.Join(s.dir, vmhost.JournalDir), "net-lan-op", protocol.Command{OperationID: "net-lan-op", Kind: "network-register",
		Network: &protocol.NetworkRegistration{ID: "net-lan", ClusterID: "cluster-1", HostID: "master-1", Name: "LAN", Kind: "bridge", Source: "br0"}})
	host := &manifestImportHost{storage: []protocol.StorageRegistration{repo}, defined: map[string]protocol.VMCreateSpec{}, ops: map[string]string{}, staged: map[string]int{}}
	setAgentSeam(t, &clusterVMMigrateNative, clusterVMMigrateHost(host))
	return &manifestLab{t: t, s: s, repo: repo, volumes: stubManifestVolumes(t), lvs: stubClusterStorageImport(t), host: host}
}

func manifestSpec(id, cluster, host, network string) protocol.VMCreateSpec {
	spec := *clusterVMTestSpec(id, host)
	spec.ClusterID = cluster
	spec.Disks[0].StorageID = "repo-lvm"
	spec.NICs = []protocol.VMNIC{{NetworkID: network, Model: "virtio"}}
	return spec
}

func manifestLayout(spec protocol.VMCreateSpec) vmhost.MigrationLayout {
	disk := "/dev/nex_0123456789abcdef0123456789abcdef/nex-" + spec.ID + "-disk"
	return vmhost.MigrationLayout{Spec: spec, Disks: []string{disk}, DiskChains: [][]string{{disk}}, Targets: []string{"vda"}, MediaTarget: "sda", DriversTarget: "sdb"}
}

func settledManifestRecord(spec protocol.VMCreateSpec) clusterVMRecord {
	layout := manifestLayout(spec)
	return clusterVMRecord{ClusterID: spec.ClusterID, VMID: spec.ID, HostID: spec.HostID, State: "stopped", Epoch: 1, Spec: spec, Layout: &layout}
}

// formerClusterVM is a VM as the cluster that wrote a manifest recorded it.
func formerClusterVM(id, network string) vmhost.SharedLVMManifestVM {
	spec := manifestSpec(id, "old-cluster", "old-host", network)
	spec.MediaID = "iso-old"
	return vmhost.SharedLVMManifestVM{Spec: spec, Layout: manifestLayout(spec), Repositories: []vmhost.SharedLVMManifestRepository{clusterStorageManifestRepository(sharedClusterStorage())}}
}

func (l *manifestLab) repository() vmhost.SharedLVMManifestRepository {
	return vmhost.SharedLVMManifestRepository{ID: l.repo.ID, Name: l.repo.Name, Generation: l.repo.Generation,
		VolumeGroup: l.repo.Source.ISCSI.VolumeGroup, VolumeGroupUUID: l.repo.Identity.ISCSI.VolumeGroupUUID}
}

func (l *manifestLab) save(state clusterVMState) {
	l.t.Helper()
	saveClusterVMState(l.t, l.s, state)
}

func (l *manifestLab) records() map[string]clusterVMRecord {
	l.t.Helper()
	return clusterVMRecords(l.t, l.s)
}

func (l *manifestLab) stored() vmhost.SharedLVMManifest {
	l.t.Helper()
	return l.volumes.get(l.t, l.repo.Source.ISCSI.VolumeGroup)
}

func (l *manifestLab) reported() protocol.StorageRecoveryManifest {
	l.t.Helper()
	return reportedRecoveryManifest(l.t, l.s, l.repo)
}

// sameJSON compares values as Core stores them.
func sameJSON(t *testing.T, a, b any) bool {
	t.Helper()
	x, errA := json.Marshal(a)
	y, errB := json.Marshal(b)
	if errA != nil || errB != nil {
		t.Fatal(errA, errB)
	}
	return string(x) == string(y)
}

func manifestVMIDs(m vmhost.SharedLVMManifest) []string {
	var ids []string
	for _, vm := range m.VMs {
		ids = append(ids, vm.Spec.ID)
	}
	return ids
}

func importVMsCommand(networkMap map[string]string) protocol.Command {
	return importRequestCommand(protocol.StorageImportVMsRequest{StorageID: "repo-lvm", NetworkMap: networkMap})
}

func importRequestCommand(request protocol.StorageImportVMsRequest) protocol.Command {
	return protocol.Command{OperationID: "import-vms-1", Kind: "storage-import-vms", StorageImportVMs: &request}
}

// The master records each VM wholly on the repository from its settled record, keeps the last
// entry of a VM whose record is unsettled and the VMs still awaiting import, and drops a VM
// that no longer has a record.
func TestClusterStorageManifestRecordsSettledVMsWhollyOnTheRepository(t *testing.T) {
	l := newManifestLab(t)
	ctx := context.Background()
	recorded := settledManifestRecord(manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan"))
	otherDisk := settledManifestRecord(manifestSpec(manifestVMB, "cluster-1", "master-1", "net-lan"))
	otherDisk.Spec.Disks[0].StorageID = "repo-1"
	otherDisk.Layout.Spec = otherDisk.Spec
	otherPoint := settledManifestRecord(manifestSpec(manifestVMC, "cluster-1", "master-1", "net-lan"))
	point := labSnapshotDescriptor(t, otherPoint, "point-a")
	point.Dependencies.StorageIDs = []string{"repo-1"}
	otherPoint.Snapshots = []protocol.ClusterVMSnapshot{point}
	updating := settledManifestRecord(manifestSpec(manifestVMD, "cluster-1", "master-1", "net-lan"))
	updating.PendingUpdate = &clusterVMPendingUpdate{OperationID: "update-1", Next: updating.Spec}
	unreported := settledManifestRecord(manifestSpec(manifestVME, "cluster-1", "master-1", "net-lan"))
	unreported.Layout = nil
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{manifestVMA: recorded, manifestVMB: otherDisk, manifestVMC: otherPoint, manifestVMD: updating, manifestVME: unreported}})

	lastUpdating := vmhost.SharedLVMManifestVM{Spec: updating.Spec, Layout: *updating.Layout, Repositories: []vmhost.SharedLVMManifestRepository{l.repository()}, Autostart: true}
	deleted := formerClusterVM(manifestVMF, "net-lan")
	deleted.Spec.ClusterID, deleted.Layout.Spec.ClusterID = "cluster-1", "cluster-1"
	// It waits for the operator: no network of this cluster is called DMZ.
	awaiting := formerClusterVM("11111111-1111-4111-8111-000000000010", "net-old-dmz")
	awaiting.Pending = true
	dmz := vmhost.SharedLVMManifestNetwork{ID: "net-old-dmz", Name: "DMZ", Kind: "vlan", Source: "nex1v20", Uplink: "nex1", VLAN: 20}
	l.volumes.put(t, vmhost.SharedLVMManifest{Format: vmhost.SharedLVMManifestFormatCompact, ClusterID: "cluster-1", Repository: l.repository(),
		Networks: []vmhost.SharedLVMManifestNetwork{dmz}, VMs: []vmhost.SharedLVMManifestVM{lastUpdating, deleted, awaiting}})

	writeClusterStorageManifests(ctx, l.s)
	stored := l.stored()
	if got, want := manifestVMIDs(stored), []string{manifestVMA, manifestVMD, awaiting.Spec.ID}; !slices.Equal(got, want) {
		t.Fatalf("recorded VMs %v, want %v", got, want)
	}
	if vm := stored.VMs[0]; vm.Pending || !sameJSON(t, vm.Spec, recorded.Spec) || !sameJSON(t, vm.Layout, *recorded.Layout) {
		t.Fatalf("settled VM entry = %+v", vm)
	}
	if !sameJSON(t, stored.VMs[1], lastUpdating) || !stored.VMs[2].Pending {
		t.Fatalf("unsettled or awaiting entries changed: %+v", stored.VMs[1:])
	}
	if !slices.EqualFunc(stored.Networks, []vmhost.SharedLVMManifestNetwork{{ID: "net-lan", Name: "LAN", Kind: "bridge", Source: "br0"}, dmz}, sameClusterStorageManifestNetwork) {
		t.Fatalf("recorded networks %+v", stored.Networks)
	}
	report := l.reported()
	if report.VMs != 3 || report.Error != "" || report.WrittenAt.IsZero() || len(report.Pending) != 1 || report.Pending[0].VMID != awaiting.Spec.ID ||
		!slices.Equal(report.Pending[0].Networks, []protocol.StorageImportNetwork{{ID: "net-old-dmz", Name: "DMZ", Kind: "vlan", VLAN: 20}}) {
		t.Fatalf("reported manifest %+v", report)
	}

	// Unchanged records leave the manifest alone.
	_, writes := l.volumes.count()
	writeClusterStorageManifests(ctx, l.s)
	if _, again := l.volumes.count(); again != writes {
		t.Fatalf("an unchanged manifest was written again (%d writes, then %d)", writes, again)
	}

	// A VM whose record is gone, deleted, leaves the manifest at the next write.
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{manifestVMD: updating}})
	writeClusterStorageManifests(ctx, l.s)
	if got, want := manifestVMIDs(l.stored()), []string{manifestVMD, awaiting.Spec.ID}; !slices.Equal(got, want) {
		t.Fatalf("after the delete the manifest records %v, want %v", got, want)
	}
}

func TestClusterStorageManifestRecordsFreshProvenanceOnlyForCurrentNetworks(t *testing.T) {
	l := newManifestLab(t)
	record := settledManifestRecord(manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan"))
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{manifestVMA: record}})
	at := time.Date(2026, 10, 24, 8, 0, 0, 0, time.UTC)
	waiting := formerClusterVM(manifestVMB, "net-old-dmz")
	waiting.Pending = true
	l.volumes.put(t, vmhost.SharedLVMManifest{Format: vmhost.SharedLVMManifestFormatCompact, ClusterID: l.s.State.ClusterID, Repository: l.repository(),
		Networks: []vmhost.SharedLVMManifestNetwork{{ID: "net-old-dmz", Name: "Remote", Kind: "bridge", Source: "br1", RecordedAt: &at}},
		VMs:      []vmhost.SharedLVMManifestVM{waiting}})
	writeClusterStorageManifests(context.Background(), l.s)
	first := l.stored().Networks[0]
	if first.RecordedAt == nil || first.RecordedAt.IsZero() {
		t.Fatal("a current network descriptor has no provenance")
	}
	record = l.records()[manifestVMA]
	record.Autostart = true
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{manifestVMA: record}})
	writeClusterStorageManifests(context.Background(), l.s)
	next := l.stored().Networks[0]
	if next.RecordedAt == nil || !next.RecordedAt.After(*first.RecordedAt) {
		t.Fatalf("a source write did not record its current network observation: %+v", next)
	}
	writeManagedJournal(t, filepath.Join(l.s.dir, vmhost.JournalDir), "net-lan-rename", protocol.Command{
		OperationID: "net-lan-rename", Kind: "network-update", ResourceLifecycle: &protocol.ResourceLifecycleRequest{
			Resource: "network", Action: "update", ResourceID: "net-lan", ClusterID: "cluster-1", HostID: "master-1", ExpectedGeneration: 1, Name: "Renamed LAN"}})
	writeClusterStorageManifests(context.Background(), l.s)
	networks := l.stored().Networks
	if renamed := networks[0]; renamed.Name != "Renamed LAN" || renamed.RecordedAt == nil || !renamed.RecordedAt.After(*next.RecordedAt) {
		t.Fatalf("a network rename kept the old descriptor provenance: %+v", renamed)
	}
	if inherited := networks[1]; inherited.RecordedAt == nil || !inherited.RecordedAt.Equal(at) {
		t.Fatalf("a source write refreshed an inherited descriptor: %+v", inherited)
	}
}

// Only the cluster master keeps manifests and imports their VMs.
func TestClusterStorageManifestIsLeftAloneByAMember(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	t.Cleanup(func() { clusterStorageManifestRuntimes.Delete(member.dir) })
	volumes := stubManifestVolumes(t)
	repo := sharedClusterStorage()
	repo.HostID = member.State.HostID
	repo.Access = protocol.StorageAccess{Status: "healthy", Readable: true, Writable: true}
	writeAppliedClusterStorage(t, member, repo)
	writeClusterStorageManifests(context.Background(), member)
	if reads, writes := volumes.count(); reads != 0 || writes != 0 {
		t.Fatalf("a member touched the manifest: %d reads, %d writes", reads, writes)
	}
	if result := ExecuteStorageImportVMs(context.Background(), member, importVMsCommand(nil)); result.Status != "failed" || !strings.Contains(result.Error, "cluster master") {
		t.Fatalf("member VM import = %+v", result)
	}
}

// Attaching a foreign manifest automatically imports VMs whose networks, and their points'
// networks, resolve by name, stopped with points rebound to this cluster. One whose ID was deleted
// here is left to the operator but keeps its entry. The rest wait for an
// explicit import with the operator's network map.
func TestClusterStorageManifestImportBringsBackVMsWhoseNetworksResolve(t *testing.T) {
	l := newManifestLab(t)
	ctx := context.Background()
	withPoints := formerClusterVM(manifestVMA, "net-old-lan")
	withPoints.Autostart = true
	descriptor := labSnapshotDescriptor(t, clusterVMRecord{VMID: manifestVMA, Spec: withPoints.Spec}, "point-a")
	history, items := recoveryHistory(t, withPoints.Spec, "point-a")
	withPoints.Snapshots, withPoints.SnapshotHistory, withPoints.SnapshotHistoryItems = []protocol.ClusterVMSnapshot{descriptor}, &history, items
	unmapped := formerClusterVM(manifestVMB, "net-old-dmz")
	taken := formerClusterVM(manifestVMC, "net-old-lan")
	deletedHere := formerClusterVM(manifestVMD, "net-old-lan")
	existing := settledManifestRecord(manifestSpec(manifestVMC, "cluster-1", "master-1", "net-lan"))
	existing.Spec.Disks[0].StorageID = "repo-1"
	existing.Layout.Spec = existing.Spec
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{manifestVMC: existing},
		Inventory: map[string]clusterVMInventory{"master-1": {HostID: "master-1", Deleted: []string{manifestVMD}}}})
	l.volumes.put(t, vmhost.SharedLVMManifest{Format: vmhost.SharedLVMManifestFormatCompact, ClusterID: "old-cluster", Repository: l.repository(),
		Networks: []vmhost.SharedLVMManifestNetwork{{ID: "net-old-dmz", Name: "DMZ", Kind: "vlan", Source: "nex1v20", Uplink: "nex1", VLAN: 20}, {ID: "net-old-lan", Name: "LAN", Kind: "bridge", Source: "br0"}},
		VMs:      []vmhost.SharedLVMManifestVM{withPoints, unmapped, taken, deletedHere}})

	// Attaching the repository automatically imports the recoverable VM.
	writeClusterStorageManifests(ctx, l.s)
	if _, ok := l.records()[manifestVMA]; !ok || l.host.imports != 1 {
		t.Fatalf("attaching the repository imported the wrong VMs (%d native imports)", l.host.imports)
	}
	if got, want := manifestVMIDs(l.stored()), []string{manifestVMA, manifestVMB, manifestVMC, manifestVMD}; !slices.Equal(got, want) {
		t.Fatalf("manifest VMs %v, want %v", got, want)
	}
	if result := ExecuteStorageImportVMs(ctx, l.s, importVMsCommand(nil)); result.Status != "succeeded" {
		t.Fatalf("import = %+v", result)
	}

	want := withPoints.Spec
	want.NICs = []protocol.VMNIC{{NetworkID: "net-lan", Model: "virtio"}}
	want.ClusterID, want.HostID, want.MediaID = "cluster-1", "master-1", ""
	captured := want
	captured.HostID = withPoints.Spec.HostID
	rebound := labSnapshotDescriptor(t, clusterVMRecord{VMID: manifestVMA, Spec: captured}, "point-a")
	record, ok := l.records()[manifestVMA]
	want.Revision = record.Spec.Revision
	if !ok || record.HostID != "master-1" || record.State != "stopped" || record.Spec.Revision <= withPoints.Spec.Revision || !record.Autostart || record.PendingMigration != nil ||
		!sameJSON(t, record.Spec, want) || !sameJSON(t, record.Snapshots, []protocol.ClusterVMSnapshot{rebound}) || record.SnapshotHistory == nil ||
		record.Layout == nil || !sameJSON(t, record.Layout.Spec, want) {
		t.Fatalf("imported record = %+v", record)
	}
	op := clusterStorageImportOperation(withPoints, l.s.State.ClusterID)
	if !sameJSON(t, l.host.defined[manifestVMA], want) || l.host.ops[manifestVMA] != op || l.host.staged[op] != len(items) {
		t.Fatalf("native import defined %+v under %q, staged %v", l.host.defined[manifestVMA], l.host.ops[manifestVMA], l.host.staged)
	}
	if _, ok := l.host.defined[manifestVMB]; ok {
		t.Fatal("a VM with an unresolved network was imported")
	}
	stored := l.stored()
	if stored.ClusterID != "cluster-1" {
		t.Fatalf("the manifest still names cluster %q", stored.ClusterID)
	}
	if got, want := manifestVMIDs(stored), []string{manifestVMA, manifestVMB, manifestVMC, manifestVMD}; !slices.Equal(got, want) {
		t.Fatalf("manifest VMs %v, want %v", got, want)
	}
	if stored.VMs[0].Pending || !stored.VMs[1].Pending || stored.VMs[1].ImportError != "" || !stored.VMs[2].Pending || !strings.Contains(stored.VMs[2].ImportError, "already has a record") {
		t.Fatalf("manifest entries %+v", stored.VMs)
	}
	pending := l.reported().Pending
	if len(pending) != 3 || pending[0].VMID != manifestVMB || pending[1].VMID != manifestVMC || pending[1].Error == "" ||
		pending[2].VMID != manifestVMD || !strings.Contains(pending[2].Error, "once deleted a VM with this ID") ||
		!reflect.DeepEqual(pending[0].Networks, []protocol.StorageImportNetwork{{ID: "net-old-dmz", Name: "DMZ", Kind: "vlan", VLAN: 20}}) {
		t.Fatalf("reported awaiting VMs %+v", pending)
	}

	if result := ExecuteStorageImportVMs(ctx, l.s, importVMsCommand(map[string]string{"net-old-dmz": "net-absent"})); result.Status != "failed" || !strings.Contains(result.Error, "net-absent") {
		t.Fatalf("map to an unknown network = %+v", result)
	}
	if result := ExecuteStorageImportVMs(ctx, l.s, importVMsCommand(map[string]string{"net-old-dmz": "net-lan"})); result.Status != "succeeded" {
		t.Fatalf("mapped import = %+v", result)
	}
	if record := l.records()[manifestVMB]; record.HostID != "master-1" || record.Spec.NICs[0].NetworkID != "net-lan" {
		t.Fatalf("mapped VM record = %+v", record)
	}
	if pending := l.reported().Pending; len(pending) != 2 || pending[0].VMID != manifestVMC || !strings.Contains(pending[0].Error, "already has a record") || pending[1].VMID != manifestVMD {
		t.Fatalf("awaiting after the mapped import %+v", pending)
	}
	if record := l.records()[manifestVMC]; !sameJSON(t, record, existing) {
		t.Fatalf("the existing VM's record changed: %+v", record)
	}
}

func TestStorageImportFenceProtectsRemappedBridge(t *testing.T) {
	l := newManifestLab(t)
	fakeBridge(t, useClusterNetworkSysfs(t), "br7")
	writeAppliedClusterNetwork(t, l.s, sharedLAN("master-1", 1, "master-1", "br7"))
	for _, network := range []string{"net-lan", "shared-1"} {
		spec := manifestSpec(manifestVMA, "cluster-1", "master-1", network)
		if _, err := fenceClusterStorageImport(l.s, "import", spec, 1); err != nil {
			t.Fatal(err)
		}
	}
	membership, err := Membership(l.s)
	if err != nil {
		t.Fatal(err)
	}
	if err := clusterNetworkBridgesRefusal(l.s, membership, *sharedLANEdit(l.s, 1, nil)); err == nil || !strings.Contains(err.Error(), "uses this network") {
		t.Fatalf("removing a bridge reserved by the import = %v", err)
	}
}

func TestStorageImportSharedNetwork(t *testing.T) {
	l := newRecoveryWorkflowLab(t)
	vm := recoveryManifestVM(manifestVMA, "delta")
	l.stage(vm)
	sys := useClusterNetworkSysfs(t)
	fakeBridge(t, sys, "br7")
	writeAppliedClusterNetwork(t, l.s, sharedLAN("master-1", 1, "master-1", "br7", "member-1", "br1"))
	plan := recoveryPlan(false, manifestVMA)
	plan.NetworkMap = map[string]string{"net-old-lan": "shared-1"}
	fakeLink(t, sys, "br7", "0")
	if v := preflightVM(t, l.preflight(plan), manifestVMA); v.Ready || !strings.Contains(failedCheck(v, "Host"), "br7 has no link") {
		t.Errorf("recovery with a failed bridge = %+v", v)
	}
	fakeLink(t, sys, "br7", "1")
	if v := preflightVM(t, l.preflight(plan), manifestVMA); !v.Ready {
		t.Fatalf("recovery after reconnect = %+v", v)
	}

	// The link may fail between target selection and taking the import fence.
	fakeLink(t, sys, "br7", "0")
	op := clusterStorageImportOperation(vm, l.s.State.ClusterID)
	spec := manifestSpec(manifestVMA, "cluster-1", "master-1", "shared-1")
	if _, err := fenceClusterStorageImport(l.s, op, spec, 1); err == nil || !strings.Contains(err.Error(), "br7 has no link") || len(l.records()) != 0 {
		t.Fatalf("fencing on a failed bridge = %v, records = %+v", err, l.records())
	}

	importVM := func() {
		t.Helper()
		if result := ExecuteStorageImportVMs(t.Context(), l.s, importVMsCommand(plan.NetworkMap)); result.Status != "succeeded" {
			t.Fatalf("import = %+v", result)
		}
	}
	fakeLink(t, sys, "br7", "1")
	l.host.interrupt = func(*Store, protocol.VMCreateSpec) error { return errors.New("Core stopped") }
	importVM()
	fakeLink(t, sys, "br7", "0")
	importVM()
	if !clusterStorageImportFenced(l.records()[manifestVMA], op) || l.host.imports != 1 {
		t.Fatalf("retry with a failed bridge lost the fence or repeated the import")
	}
	fakeLink(t, sys, "br7", "1")
	importVM()
	if record := l.records()[manifestVMA]; record.PendingMigration != nil || record.Layout == nil || l.host.adoptions != 1 {
		t.Fatalf("retry after reconnect left %+v after %d definitions", record, l.host.adoptions)
	}
}

// A Core that stopped after the target defined an imported VM, before it recorded the VM or
// undid the definition, leaves the import's fence: the VM is no cluster VM yet, and the retry
// resumes on the same host under the same operation, which confirms its own definition.
func TestClusterStorageManifestImportConvergesAfterAnInterruption(t *testing.T) {
	l := newManifestLab(t)
	ctx := context.Background()
	vm := formerClusterVM(manifestVMA, "net-old-lan")
	vm.Autostart = true
	l.volumes.put(t, vmhost.SharedLVMManifest{Format: vmhost.SharedLVMManifestFormatCompact, ClusterID: "old-cluster", Repository: l.repository(),
		Networks: []vmhost.SharedLVMManifestNetwork{{ID: "net-old-lan", Name: "LAN", Kind: "bridge", Source: "br0"}}, VMs: []vmhost.SharedLVMManifestVM{vm}})
	l.host.interrupt = func(*Store, protocol.VMCreateSpec) error {
		return errors.New("Core stopped before the VM was recorded")
	}

	if result := ExecuteStorageImportVMs(ctx, l.s, importVMsCommand(nil)); result.Status != "succeeded" {
		t.Fatalf("interrupted import = %+v", result)
	}
	op := clusterStorageImportOperation(vm, l.s.State.ClusterID)
	fence := l.records()[manifestVMA]
	if p := fence.PendingMigration; p == nil || p.Stage != clusterVMMigrateImport || p.OperationID != op || p.TargetHostID != "master-1" || fence.Layout != nil {
		t.Fatalf("the interrupted import left %+v", fence)
	}
	if err := clusterVMMigrationBusy(fence); err == nil || !strings.Contains(err.Error(), "being imported") {
		t.Fatalf("a fenced VM admits other work: %v", err)
	}
	if owners, _, _, err := ClusterVMOwnerInventory(l.s); err != nil || len(owners) != 0 {
		t.Fatalf("a fenced VM has a cluster owner: %+v, %v", owners, err)
	}
	if stored := l.stored(); !stored.VMs[0].Pending || !strings.Contains(stored.VMs[0].ImportError, "resumes there") {
		t.Fatalf("an interrupted import left %+v", stored.VMs)
	}

	if result := ExecuteStorageImportVMs(ctx, l.s, importVMsCommand(nil)); result.Status != "succeeded" {
		t.Fatalf("retry = %+v", result)
	}
	record := l.records()[manifestVMA]
	if l.host.adoptions != 1 || l.host.imports != 2 || l.host.ops[manifestVMA] != op || record.Layout == nil || !record.Autostart || record.PendingMigration != nil ||
		!sameJSON(t, record.Spec, l.host.defined[manifestVMA]) {
		t.Fatalf("retry after %d definitions and %d imports left record %+v", l.host.adoptions, l.host.imports, record)
	}
	if stored := l.stored(); stored.VMs[0].Pending || stored.VMs[0].ImportError != "" {
		t.Fatalf("the imported VM still awaits import: %+v", stored.VMs)
	}
	if pending := l.reported().Pending; len(pending) != 0 {
		t.Fatalf("reported awaiting VMs %+v", pending)
	}
}

// When the import could not restore the repository's original ID or generation, the manifest's
// VMs name a repository this registration is not: none is imported, and the manifest is kept.
func TestClusterStorageManifestImportsNothingWithoutTheOriginalRepositoryIdentity(t *testing.T) {
	for name, change := range map[string]func(*vmhost.SharedLVMManifestRepository){
		"provisional ID":     func(r *vmhost.SharedLVMManifestRepository) { r.ID = "repo-original" },
		"other generation":   func(r *vmhost.SharedLVMManifestRepository) { r.Generation = 3 },
		"other volume group": func(r *vmhost.SharedLVMManifestRepository) { r.VolumeGroupUUID = "Other-uuid" },
	} {
		t.Run(name, func(t *testing.T) {
			l := newManifestLab(t)
			ctx := context.Background()
			vm := formerClusterVM(manifestVMA, "net-old-lan")
			repository := l.repository()
			change(&repository)
			for _, disk := range [][]protocol.VMDisk{vm.Spec.Disks, vm.Layout.Spec.Disks} {
				disk[0].StorageID = repository.ID
			}
			vm.Repositories = []vmhost.SharedLVMManifestRepository{repository}
			l.volumes.put(t, vmhost.SharedLVMManifest{Format: vmhost.SharedLVMManifestFormatCompact, ClusterID: "old-cluster", Repository: repository,
				Networks: []vmhost.SharedLVMManifestNetwork{{ID: "net-old-lan", Name: "LAN", Kind: "bridge", Source: "br0"}}, VMs: []vmhost.SharedLVMManifestVM{vm}})

			writeClusterStorageManifests(ctx, l.s)
			result := ExecuteStorageImportVMs(ctx, l.s, importVMsCommand(nil))
			if result.Status != "failed" || result.Error != errClusterStorageManifestUnrestored.Error() {
				t.Fatalf("VM import = %+v", result)
			}
			if _, writes := l.volumes.count(); writes != 0 || l.host.adoptions != 0 || len(l.records()) != 0 {
				t.Fatalf("%d manifest writes, %d definitions, records %v", writes, l.host.adoptions, l.records())
			}
			report := l.reported()
			if report.Error != errClusterStorageManifestUnrestored.Error() || len(report.Pending) != 1 || report.Pending[0].VMID != manifestVMA ||
				report.Pending[0].Error != errClusterStorageManifestUnrestored.Error() {
				t.Fatalf("reported manifest %+v", report)
			}
		})
	}
}

// A VM imported while the manifest write that recorded it failed still reads as awaiting in the
// copy the master holds. Once its record is in use it is not imported again, which would
// redefine it under a start and drop the points taken since.
func TestClusterStorageManifestDoesNotImportAVMThisClusterAlreadyHolds(t *testing.T) {
	l := newManifestLab(t)
	ctx := context.Background()
	vm := formerClusterVM(manifestVMA, "net-old-lan")
	l.volumes.put(t, vmhost.SharedLVMManifest{Format: vmhost.SharedLVMManifestFormatCompact, ClusterID: "old-cluster", Repository: l.repository(),
		Networks: []vmhost.SharedLVMManifestNetwork{{ID: "net-old-lan", Name: "LAN", Kind: "bridge", Source: "br0"}}, VMs: []vmhost.SharedLVMManifestVM{vm}})
	l.volumes.failWrite = 2 // The write after the import.

	if result := ExecuteStorageImportVMs(ctx, l.s, importVMsCommand(nil)); result.Status != "failed" || !strings.Contains(result.Error, "could not be written") {
		t.Fatalf("import with a failed manifest write = %+v", result)
	}
	record, ok := l.records()[manifestVMA]
	if !ok || record.Layout == nil || l.host.imports != 1 {
		t.Fatalf("import = %+v after %d native imports", record, l.host.imports)
	}
	if stored := l.stored(); !stored.VMs[0].Pending {
		t.Fatalf("the failed write changed the manifest: %+v", stored.VMs)
	}
	// The VM is being started and has a point the master has not bound history for yet.
	record.State, record.PendingStartOperationID = "starting", "start-1"
	record.Snapshots = []protocol.ClusterVMSnapshot{labSnapshotDescriptor(t, record, "point-a")}
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{manifestVMA: record}})

	if result := ExecuteStorageImportVMs(ctx, l.s, importVMsCommand(nil)); result.Status != "succeeded" {
		t.Fatalf("import again = %+v", result)
	}
	if l.host.imports != 1 {
		t.Fatalf("a VM this cluster holds was imported again (%d native imports)", l.host.imports)
	}
	if got := l.records()[manifestVMA]; !sameJSON(t, got, record) {
		t.Fatalf("the VM's record changed: %+v", got)
	}
	if stored := l.stored(); stored.VMs[0].Pending || stored.VMs[0].ImportError != "" {
		t.Fatalf("the VM still awaits import on the LUN: %+v", stored.VMs)
	}
	if pending := l.reported().Pending; len(pending) != 0 {
		t.Fatalf("reported awaiting VMs %+v", pending)
	}
}

// Every member's inventory report rewrites the master's VM records. The passes those changes
// prompt run at most once per gap, with one trailing pass for the changes made meanwhile.
func TestClusterStorageManifestPassesCoalesceRecordChanges(t *testing.T) {
	l := newManifestLab(t)
	setAgentSeam(t, &clusterStorageManifestGap, 300*time.Millisecond)
	// Each pass reads the manifest again while the read fails.
	passes := make(chan time.Time, 16)
	readClusterStorageManifest = func(context.Context, string) (*vmhost.SharedLVMManifest, error) {
		passes <- time.Now()
		return nil, errors.New("the manifest volume could not be read")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); RunClusterStorageManifests(ctx, l.s) }()
	t.Cleanup(func() { cancel(); <-done })
	next := func() time.Time {
		t.Helper()
		select {
		case at := <-passes:
			return at
		case <-time.After(5 * time.Second):
			t.Fatal("no manifest pass ran")
			return time.Time{}
		}
	}
	first := next()
	for range 5 {
		requestClusterStorageManifests(l.s)
	}
	if trailing := next(); trailing.Sub(first) < clusterStorageManifestGap-20*time.Millisecond {
		t.Fatalf("a requested pass ran %v after the previous one", trailing.Sub(first))
	}
	select {
	case at := <-passes:
		t.Fatalf("requests already served ran another pass %v later", at.Sub(first))
	case <-time.After(2 * clusterStorageManifestGap):
	}
	if status := l.reported(); status.Error == "" {
		t.Fatalf("the failed read was not reported: %+v", status)
	}
}

func TestClusterStorageManifestAdoptsForeignCompactManifest(t *testing.T) {
	l := newManifestLab(t)
	m := vmhost.SharedLVMManifest{
		Format: vmhost.SharedLVMManifestFormatCompact, ClusterID: "old-cluster", Repository: l.repository(),
		VMs:      []vmhost.SharedLVMManifestVM{formerClusterVM(manifestVMA, "net-old-lan")},
		Networks: []vmhost.SharedLVMManifestNetwork{{ID: "net-old-lan", Name: "LAN"}},
	}
	l.volumes.put(t, m)
	writeClusterStorageManifests(context.Background(), l.s)
	stored := l.stored()
	if stored.ClusterID != l.s.State.ClusterID || stored.Format != m.Format || l.host.imports != 1 {
		t.Fatalf("adopted cluster %s, format %d, imports %d", stored.ClusterID, stored.Format, l.host.imports)
	}
}

func TestClusterStorageManifestRecordsSharedLVMInCompactFormat(t *testing.T) {
	l := newManifestLab(t)
	vm := manifestSpec(manifestVMA, l.s.State.ClusterID, l.s.State.HostID, "net-lan")
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: settledManifestRecord(vm)}})
	l.lvs.add(manifestLayout(vm).Disks[0])
	writeClusterStorageManifests(context.Background(), l.s)
	if stored := l.stored(); stored.Format != vmhost.SharedLVMManifestFormatCompact || len(stored.VMs) != 1 {
		t.Fatalf("manifest of a VG holding a VM = format %d, VMs %d", stored.Format, len(stored.VMs))
	}
}

func TestStorageImportRefusesNetworkRemoval(t *testing.T) {
	l := newManifestLab(t)
	fakeBridge(t, useClusterNetworkSysfs(t), "br7")
	n := sharedLAN("master-1", 1, "master-1", "br7")
	writeAppliedClusterNetwork(t, l.s, n)
	spec := manifestSpec(manifestVMA, "cluster-1", "master-1", n.ID)
	membership, err := Membership(l.s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reserveClusterResourceMutation(l.s, membership, "network", n.ID, "remove"); err != nil {
		t.Fatal(err)
	}
	if _, err := fenceClusterStorageImport(l.s, "import", spec, 1); err == nil || len(l.records()) != 0 {
		t.Errorf("import during removal = %v, records = %d", err, len(l.records()))
	}
	remove := sharedLANEdit(l.s, 1, nil)
	remove.Action = "remove"
	writeJournalEntry(t, l.s, protocol.Command{OperationID: "remove", Kind: "network-remove", ResourceLifecycle: remove})
	clearClusterStorageMutation(l.s, clusterResourceMutationKey("network", n.ID), "remove")
	if _, err := fenceClusterStorageImport(l.s, "import", spec, 1); err == nil || len(l.records()) != 0 {
		t.Errorf("import after removal = %v, records = %d", err, len(l.records()))
	}
}

func TestStorageImportDropsStaleMemberNetwork(t *testing.T) {
	master, member := joinedPair(t)
	m, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	a, b := master.State.HostID, member.State.HostID
	n := sharedLAN(a, 1, b, "br1")
	inv := clusterVMInventory{HostID: b, Generation: m.Generation, ObservedAt: time.Now(),
		Networks: []protocol.NetworkRegistration{
			clusterNetworkFor(n, b, a),
			{ID: "local", HostID: b, ClusterID: m.ClusterID, Kind: "bridge", Name: "Local", Source: "br0"},
		}}
	saveClusterVMState(t, master, clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{b: inv}})
	check := func(shared bool) {
		t.Helper()
		networks, err := clusterStorageManifestNetworks(master)
		if err != nil || (clusterNetworkNamed(networks, n.Name) == n.ID) != shared || clusterNetworkNamed(networks, "Local") != "local" {
			t.Fatalf("want shared=%t and local, got %+v, %v", shared, networks, err)
		}
	}
	check(false)
	renamed := n
	renamed.Name = "Other LAN"
	writeAppliedClusterNetwork(t, master, renamed)
	check(false)
	if _, _, err := clusterNetworkRenameSteps(n, renamed); err == nil {
		t.Fatal("accepted a conflicting name at the same generation")
	}
	writeAppliedClusterNetwork(t, master, n)
	check(true)
	remove := sharedLANEdit(master, 1, nil)
	remove.Action = "remove"
	writeJournalEntry(t, master, protocol.Command{OperationID: "remove", Kind: "network-remove", ResourceLifecycle: remove})
	check(false)
}
