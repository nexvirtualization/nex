// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const (
	fileRepoID       = "repo-nfs"
	fileRepoRoot     = "/var/lib/nex/storage/" + fileRepoID
	fileRecordMarker = "00112233445566778899aabbccddeeff"
)

// fileRecordStorage is the NFS repository the cluster master registered.
func fileRecordStorage() protocol.StorageRegistration {
	return protocol.StorageRegistration{ID: fileRepoID, ClusterID: "cluster-1", HostID: "master-1", Name: "NAS", Kind: protocol.StorageKindNFS, Generation: 1, Path: fileRepoRoot,
		Source:       protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nas.example.test", Export: "/vms"}},
		Identity:     protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "nas.example.test", Export: "/vms", FilesystemID: "nfs-fs-1"}},
		Capabilities: protocol.StorageCapabilities{VMDisk: true, Thick: true, EligibleHostIDs: []string{"master-1"}},
		Access:       protocol.StorageAccess{Status: "healthy", Readable: true, Writable: true}}
}

// fileRecords stands in for the share: what a read returns is what the last write stored, through
// JSON as on the share. A stalled share answers nothing until the caller gives up.
type fileRecords struct {
	mu     sync.Mutex
	byRoot map[string][]byte
	writes int
	// failWrite is the write, counting from 1, that fails as an unreachable share does.
	failWrite int
	stall     bool
	// unusable is why the record on every share cannot be used, until a write replaces it.
	unusable error
}

func stubFileRecords(t *testing.T) *fileRecords {
	t.Helper()
	v := &fileRecords{byRoot: map[string][]byte{}}
	previousRead, previousWrite := readClusterFileRecord, writeClusterFileRecord
	readClusterFileRecord = func(ctx context.Context, loc vmhost.FileRecoveryLocation) (*vmhost.SharedLVMManifest, error) {
		v.mu.Lock()
		stall, raw, unusable := v.stall, v.byRoot[loc.Root], v.unusable
		v.mu.Unlock()
		if unusable != nil {
			return nil, unusable
		}
		if stall {
			<-ctx.Done()
			return nil, vmhost.ErrFileRecoveryStalled
		}
		if raw == nil {
			return nil, nil
		}
		var m vmhost.SharedLVMManifest
		return &m, json.Unmarshal(raw, &m)
	}
	writeClusterFileRecord = func(ctx context.Context, loc vmhost.FileRecoveryLocation, m vmhost.SharedLVMManifest) error {
		v.mu.Lock()
		stall := v.stall
		v.mu.Unlock()
		if stall {
			<-ctx.Done()
			return vmhost.ErrFileRecoveryStalled
		}
		// The store names the share's marker before it checks and writes the record.
		m.Repository.MarkerID = fileRecordMarker
		if m.Format != vmhost.SharedLVMManifestFormatFiles || m.Repository.Kind != loc.Kind {
			return errors.New("the record is not for this repository")
		}
		if err := m.Valid(); err != nil {
			return err
		}
		v.mu.Lock()
		defer v.mu.Unlock()
		if v.unusable != nil && !clusterRecoveryRecordReplaceable(v.unusable) {
			return v.unusable
		}
		if loc.Fresh && v.unusable == nil && v.byRoot[loc.Root] != nil {
			return vmhost.ErrFileRecoveryChanged
		}
		v.unusable = nil
		v.writes++
		if v.writes == v.failWrite {
			return errors.New("the share could not be written")
		}
		raw, err := json.Marshal(m)
		v.byRoot[loc.Root] = raw
		return err
	}
	t.Cleanup(func() { readClusterFileRecord, writeClusterFileRecord = previousRead, previousWrite })
	return v
}

func (v *fileRecords) put(t *testing.T, root string, m vmhost.SharedLVMManifest) {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.byRoot[root] = raw
}

func (v *fileRecords) get(t *testing.T, root string) vmhost.SharedLVMManifest {
	t.Helper()
	v.mu.Lock()
	defer v.mu.Unlock()
	var m vmhost.SharedLVMManifest
	if err := json.Unmarshal(v.byRoot[root], &m); err != nil {
		t.Fatalf("no record stored on %s: %v", root, err)
	}
	return m
}

func (v *fileRecords) count() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.writes
}

func fileSpec(id, cluster, host, network string) protocol.VMCreateSpec {
	spec := manifestSpec(id, cluster, host, network)
	spec.Disks[0].StorageID = fileRepoID
	return spec
}

func fileLayout(spec protocol.VMCreateSpec) vmhost.MigrationLayout {
	return fileLayoutUnder(fileRepoRoot, spec)
}

// recordedFileLayout is fileLayout as a record names it, under the repository rather than a host's root.
func recordedFileLayout(spec protocol.VMCreateSpec) vmhost.MigrationLayout {
	return fileLayoutUnder(fileRepoID, spec)
}

func fileLayoutUnder(root string, spec protocol.VMCreateSpec) vmhost.MigrationLayout {
	disk := root + "/nex/vms/" + spec.Folder + "/disk-0.qcow2"
	return vmhost.MigrationLayout{Spec: spec, Disks: []string{disk}, DiskChains: [][]string{{disk}}, Targets: []string{"vda"}, MediaTarget: "sda", DriversTarget: "sdb"}
}

func settledFileRecord(spec protocol.VMCreateSpec) clusterVMRecord {
	layout := fileLayout(spec)
	return clusterVMRecord{ClusterID: spec.ClusterID, VMID: spec.ID, HostID: spec.HostID, State: "stopped", Epoch: 1, Spec: spec, Layout: &layout}
}

// formerFileVM is a VM as the cluster that wrote a share's record recorded it.
func formerFileVM(id, network string) vmhost.SharedLVMManifestVM {
	spec := fileSpec(id, "old-cluster", "old-host", network)
	spec.MediaID = "iso-old"
	return vmhost.SharedLVMManifestVM{Spec: spec, Layout: recordedFileLayout(spec), Repositories: []vmhost.SharedLVMManifestRepository{clusterStorageManifestRepository(fileRecordStorage())}}
}

// fileRecordLab is a cluster master with an NFS repository, and a shared LVM one when mixed.
type fileRecordLab struct {
	t       *testing.T
	s       *Store
	repo    protocol.StorageRegistration
	records *fileRecords
	volumes *manifestVolumes
	host    *manifestImportHost
}

func newFileRecordLab(t *testing.T, mixed bool) *fileRecordLab {
	t.Helper()
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clusterStorageManifestRuntimes.Delete(s.dir) })
	repo := fileRecordStorage()
	storage := []protocol.StorageRegistration{repo}
	writeAppliedClusterStorage(t, s, repo)
	if mixed {
		lvm := sharedClusterStorage()
		lvm.Access = protocol.StorageAccess{Status: "healthy", Readable: true, Writable: true}
		writeAppliedClusterStorage(t, s, lvm)
		storage = append(storage, lvm)
	}
	writeManagedJournal(t, filepath.Join(s.dir, vmhost.JournalDir), "net-lan-op", protocol.Command{OperationID: "net-lan-op", Kind: "network-register",
		Network: &protocol.NetworkRegistration{ID: "net-lan", ClusterID: "cluster-1", HostID: "master-1", Name: "LAN", Kind: "bridge", Source: "br0"}})
	host := &manifestImportHost{storage: storage, defined: map[string]protocol.VMCreateSpec{}, ops: map[string]string{}, staged: map[string]int{}}
	setAgentSeam(t, &clusterVMMigrateNative, clusterVMMigrateHost(host))
	stubFileAbsent(t, func(string) bool { return false })
	return &fileRecordLab{t: t, s: s, repo: repo, records: stubFileRecords(t), volumes: stubManifestVolumes(t), host: host}
}

func (l *fileRecordLab) save(state clusterVMState) {
	l.t.Helper()
	saveClusterVMState(l.t, l.s, state)
}

func (l *fileRecordLab) vmRecords() map[string]clusterVMRecord {
	l.t.Helper()
	return clusterVMRecords(l.t, l.s)
}

func (l *fileRecordLab) stored() vmhost.SharedLVMManifest {
	l.t.Helper()
	return l.records.get(l.t, fileRepoRoot)
}

func (l *fileRecordLab) reported() protocol.StorageRecoveryManifest {
	l.t.Helper()
	return reportedRecoveryManifest(l.t, l.s, l.repo)
}

func fileImportCommand(networkMap map[string]string) protocol.Command {
	return importRequestCommand(protocol.StorageImportVMsRequest{StorageID: fileRepoID, NetworkMap: networkMap})
}

// The master records every VM wholly on cluster-shared repositories on the NFS share too, in the
// shared manifest model, and leaves an unchanged record alone, even after it restarts and reads
// its own record back.
// A ZFS dataset that is not mounted still keeps its record: the record is unreadable, so its VMs'
// changes wait for it rather than going unrecorded.
func TestFileRecordOfAnUnmountedDatasetIsUnavailableNotAbsent(t *testing.T) {
	repo := protocol.StorageRegistration{ID: "repo-zfs", ClusterID: "cluster-1", HostID: "master-1", Name: "Tank", Kind: protocol.StorageKindZFS, Generation: 1,
		Path: filepath.Join(t.TempDir(), "not-mounted"), Identity: protocol.StorageIdentity{ZFS: &protocol.ZFSStorageIdentity{PoolGUID: "1111", DatasetGUID: "2222"}}}
	if !clusterRecoveryRecorded(repo) {
		t.Fatal("an unmounted dataset keeps no record")
	}
	if m, err := readClusterRecoveryRecord(context.Background(), &Store{dir: t.TempDir()}, repo); clusterRecoveryRecordStatus(m, err) != clusterRecoveryRecordUnreadable {
		t.Fatalf("the record of an unmounted dataset = %v, %v", m, err)
	}
}

func TestFileRecordRecordsSettledVMsOnTheShare(t *testing.T) {
	l := newFileRecordLab(t, false)
	ctx := context.Background()
	recorded := settledFileRecord(fileSpec(manifestVMA, "cluster-1", "master-1", "net-lan"))
	local := settledFileRecord(fileSpec(manifestVMB, "cluster-1", "master-1", "net-lan"))
	local.Spec.Disks[0].StorageID = "repo-local"
	local.Layout.Spec = local.Spec
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{manifestVMA: recorded, manifestVMB: local}})

	writeClusterStorageManifests(ctx, l.s)
	stored := l.stored()
	if stored.Format != vmhost.SharedLVMManifestFormatFiles || stored.ClusterID != "cluster-1" || stored.Repository.Kind != protocol.StorageKindNFS || stored.Repository.ID != fileRepoID ||
		stored.Repository.NFS == nil || stored.Repository.NFS.Server != "nas.example.test" || stored.Repository.MarkerID != fileRecordMarker {
		t.Fatalf("stored record = %+v", stored)
	}
	if got := manifestVMIDs(stored); !slices.Equal(got, []string{manifestVMA}) {
		t.Fatalf("recorded VMs %v, want only the VM wholly on the share", got)
	}
	if vm := stored.VMs[0]; vm.Pending || !sameJSON(t, vm.Spec, recorded.Spec) || !sameJSON(t, vm.Layout, recordedFileLayout(recorded.Spec)) || vm.Sequence == 0 ||
		len(vm.Repositories) != 1 || vm.Repositories[0].Kind != protocol.StorageKindNFS {
		t.Fatalf("recorded VM entry = %+v", vm)
	}
	if report := l.reported(); report.VMs != 1 || report.Error != "" || report.WrittenAt.IsZero() || len(report.Pending) != 0 {
		t.Fatalf("reported record %+v", report)
	}
	// No credential or secret of the share is in the record.
	if raw, _ := json.Marshal(stored); strings.Contains(string(raw), "secret") || strings.Contains(string(raw), "credential") {
		t.Fatalf("the record names a credential: %s", raw)
	}

	writes := l.records.count()
	writeClusterStorageManifests(ctx, l.s)
	clusterStorageManifestRuntimes.Delete(l.s.dir) // a restarted Core reads its own record back
	writeClusterStorageManifests(ctx, l.s)
	if again := l.records.count(); again != writes {
		t.Fatalf("an unchanged record was written again (%d writes, then %d)", writes, again)
	}
}

// A VM on shared LVM and NFS is recorded in both repositories, under one sequence: the share in
// the file format, the LUN in the compact format.
func TestFileRecordRecordsAMixedVMOnEveryRepository(t *testing.T) {
	l := newFileRecordLab(t, true)
	spec := manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan")
	spec.Disks = append(spec.Disks, protocol.VMDisk{StorageID: fileRepoID, Name: "data", SizeGiB: 10, Bus: "virtio"})
	layout := manifestLayout(spec)
	data := fileRepoRoot + "/nex/vms/" + spec.Folder + "/disk-1.qcow2"
	layout.Disks, layout.DiskChains, layout.Targets = append(layout.Disks, data), append(layout.DiskChains, []string{data}), []string{"vda", "vdb"}
	record := clusterVMRecord{ClusterID: "cluster-1", VMID: spec.ID, HostID: "master-1", State: "stopped", Epoch: 1, Spec: spec, Layout: &layout}
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{spec.ID: record}})

	writeClusterStorageManifests(context.Background(), l.s)
	onShare, onLUN := l.stored(), l.volumes.get(t, sharedClusterStorage().Source.ISCSI.VolumeGroup)
	for name, m := range map[string]vmhost.SharedLVMManifest{"NFS record": onShare, "LUN manifest": onLUN} {
		if m.Format != m.RequiredFormat() || len(m.VMs) != 1 || len(m.VMs[0].Repositories) != 2 {
			t.Fatalf("%s = %+v", name, m)
		}
	}
	if onShare.Format != vmhost.SharedLVMManifestFormatFiles || onLUN.Format != vmhost.SharedLVMManifestFormatCompact {
		t.Fatalf("formats: share %d, LUN %d", onShare.Format, onLUN.Format)
	}
	if !sameJSON(t, onShare.VMs[0], onLUN.VMs[0]) || onShare.VMs[0].Sequence == 0 {
		t.Fatalf("the two repositories record the VM differently: %+v / %+v", onShare.VMs[0], onLUN.VMs[0])
	}
}

// A VM change is complete only once its record is durable on the share: a failed write fails the
// change, a retry completes it, and a share that stops answering fails it within the caller's time.
func TestFileRecordGateWaitsForTheRecord(t *testing.T) {
	l := newFileRecordLab(t, false)
	ctx := context.Background()
	spec := fileSpec(manifestVMA, "cluster-1", "master-1", "net-lan")
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{spec.ID: settledFileRecord(spec)}})
	if required, err := clusterVMRecoveryRequired(l.s, &spec); err != nil || !required {
		t.Fatalf("a VM on an NFS repository needs its record (%v, %v)", required, err)
	}
	local := spec
	local.Disks = []protocol.VMDisk{{StorageID: "repo-local", Name: "system", SizeGiB: 20, Bus: "virtio"}}
	if required, err := clusterVMRecoveryRequired(l.s, &local); err != nil || required {
		t.Fatalf("a VM on local storage waits for no record (%v, %v)", required, err)
	}

	if err := confirmClusterStorageManifest(ctx, l.s, spec.ID, true); err != nil {
		t.Fatal(err)
	}
	if got := manifestVMIDs(l.stored()); !slices.Equal(got, []string{spec.ID}) {
		t.Fatalf("the VM is not on the share after its change completed: %v", got)
	}

	// The change toggles autostart; the record cannot be written.
	changed := l.vmRecords()[spec.ID]
	changed.Autostart = true
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{spec.ID: changed}})
	l.records.failWrite = l.records.count() + 1
	if err := confirmClusterStorageManifest(ctx, l.s, spec.ID, true); err == nil || !strings.Contains(err.Error(), "could not be written") {
		t.Fatalf("a change whose record could not be written completed: %v", err)
	}
	if l.stored().VMs[0].Autostart {
		t.Fatal("the failed write left the change on the share")
	}
	if err := confirmClusterStorageManifest(ctx, l.s, spec.ID, true); err != nil {
		t.Fatalf("the retry = %v", err)
	}
	if !l.stored().VMs[0].Autostart {
		t.Fatal("the completed change is not on the share")
	}

	// A stalled share fails the change at the caller's deadline; the share's own bound is vmhost's.
	changed.Autostart = false
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{spec.ID: changed}})
	l.records.stall = true
	bounded, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	begin := time.Now()
	if err := confirmClusterStorageManifest(bounded, l.s, spec.ID, true); !errors.Is(err, vmhost.ErrFileRecoveryStalled) || time.Since(begin) > 5*time.Second {
		t.Fatalf("a stalled share = %v after %v", err, time.Since(begin))
	}
	l.records.stall = false

	// A deleted VM leaves the share's record before the deletion completes.
	state, err := loadClusterVMs(l.s)
	if err != nil {
		t.Fatal(err)
	}
	delete(state.VMs, spec.ID)
	if state.Inventory == nil {
		state.Inventory = map[string]clusterVMInventory{}
	}
	state.Inventory["master-1"] = clusterVMInventory{HostID: "master-1", Deleted: []string{spec.ID}}
	l.save(state)
	if err := confirmClusterStorageManifest(ctx, l.s, spec.ID, true); err != nil {
		t.Fatalf("deleted VM = %v", err)
	}
	if got := manifestVMIDs(l.stored()); len(got) != 0 {
		t.Fatalf("a deleted VM is still recorded on the share: %v", got)
	}
}

// Attaching a share another cluster recorded never imports its VMs on its own: only the operator
// can say the hosts that ran them are off. They are listed, pending, with what each waits for.
func TestFileRecordAttachKeepsTheVMsWaitingForTheOperator(t *testing.T) {
	l := newFileRecordLab(t, false)
	ctx := context.Background()
	// Its network matches one of this cluster's by name, so a shared LVM manifest would import it at once.
	vm := formerFileVM(manifestVMA, "net-old-lan")
	l.records.put(t, fileRepoRoot, vmhost.SharedLVMManifest{Format: vmhost.SharedLVMManifestFormatFiles, ClusterID: "old-cluster", Repository: clusterStorageManifestRepository(l.repo),
		Networks: []vmhost.SharedLVMManifestNetwork{{ID: "net-old-lan", Name: "LAN", Kind: "bridge", Source: "br0"}}, VMs: []vmhost.SharedLVMManifestVM{vm}})

	writeClusterStorageManifests(ctx, l.s)
	if len(l.vmRecords()) != 0 || l.host.imports != 0 || l.host.adoptions != 0 {
		t.Fatalf("attaching the share imported its VMs: records %v, %d native imports", l.vmRecords(), l.host.imports)
	}
	stored := l.stored()
	if stored.ClusterID != "cluster-1" || len(stored.VMs) != 1 || !stored.VMs[0].Pending {
		t.Fatalf("the record does not keep the VM pending: %+v", stored)
	}
	report := l.reported()
	if report.Error != "" || len(report.Pending) != 1 || report.Pending[0].VMID != manifestVMA || len(report.Pending[0].MissingRepositories) != 0 ||
		len(report.Pending[0].Networks) != 1 || report.Pending[0].Networks[0].MappedTo != "net-lan" {
		t.Fatalf("reported record %+v", report)
	}
	// Later passes still import nothing.
	writeClusterStorageManifests(ctx, l.s)
	if len(l.vmRecords()) != 0 || l.host.imports != 0 {
		t.Fatalf("a later pass imported the VMs: %v", l.vmRecords())
	}
}

// The explicit import brings the recorded VMs back, stopped, onto the master here, under their
// own identities, and the record then names this cluster with nothing waiting.
func TestFileRecordVMsImportThroughStorageImportVMs(t *testing.T) {
	l := newFileRecordLab(t, false)
	ctx := context.Background()
	vm := formerFileVM(manifestVMA, "net-old-lan")
	vm.Autostart = true
	l.records.put(t, fileRepoRoot, vmhost.SharedLVMManifest{Format: vmhost.SharedLVMManifestFormatFiles, ClusterID: "old-cluster", Repository: clusterStorageManifestRepository(l.repo),
		Networks: []vmhost.SharedLVMManifestNetwork{{ID: "net-old-lan", Name: "LAN", Kind: "bridge", Source: "br0"}}, VMs: []vmhost.SharedLVMManifestVM{vm}})
	writeClusterStorageManifests(ctx, l.s)
	if len(l.vmRecords()) != 0 {
		t.Fatalf("the VM was imported before the operator asked: %v", l.vmRecords())
	}

	if result := ExecuteStorageImportVMs(ctx, l.s, fileImportCommand(nil)); result.Status != "succeeded" {
		t.Fatalf("import = %+v", result)
	}
	record, ok := l.vmRecords()[manifestVMA]
	if !ok || record.HostID != "master-1" || record.State != "stopped" || !record.Autostart || record.PendingMigration != nil || record.Layout == nil ||
		record.Spec.ClusterID != "cluster-1" || record.SourceClusterID != "old-cluster" {
		t.Fatalf("imported record = %+v", record)
	}
	if got, want := record.Layout.Disks, fileLayout(vm.Spec).Disks; !slices.Equal(got, want) {
		t.Fatalf("the VM's disks are %v, want them where they are on the share, %v", got, want)
	}
	if defined := l.host.defined[manifestVMA]; defined.ID != manifestVMA || defined.Name != vm.Spec.Name || defined.NICs[0].NetworkID != "net-lan" {
		t.Fatalf("native import defined %+v", defined)
	}
	stored := l.stored()
	if stored.ClusterID != "cluster-1" || len(stored.VMs) != 1 || stored.VMs[0].Pending || stored.VMs[0].ImportError != "" {
		t.Fatalf("the record after the import = %+v", stored)
	}
	if report := l.reported(); len(report.Pending) != 0 || report.Error != "" {
		t.Fatalf("reported record %+v", report)
	}
	// A retried request converges on the same import.
	if result := ExecuteStorageImportVMs(ctx, l.s, fileImportCommand(nil)); result.Status != "succeeded" || l.host.adoptions != 1 {
		t.Fatalf("repeated import = %+v after %d native definitions", result, l.host.adoptions)
	}
	// The master keeps the record current for the imported VM like any of its own.
	writeClusterStorageManifests(ctx, l.s)
	if got := manifestVMIDs(l.stored()); !slices.Equal(got, []string{manifestVMA}) {
		t.Fatalf("recorded VMs %v", got)
	}
}

func stubFileAbsent(t *testing.T, absent func(string) bool) {
	setAgentSeam(t, &clusterStorageImportFileAbsent, absent)
}

// A recorded VM whose disk is gone from the share is neither offered nor imported; the record
// keeps it, so it comes back if the file does.
func TestFileRecordVMWithAMissingDiskIsNotOffered(t *testing.T) {
	l := newFileRecordLab(t, false)
	ctx := context.Background()
	vm := formerFileVM(manifestVMA, "net-old-lan")
	l.records.put(t, fileRepoRoot, vmhost.SharedLVMManifest{Format: vmhost.SharedLVMManifestFormatFiles, ClusterID: "old-cluster", Repository: clusterStorageManifestRepository(l.repo),
		Networks: []vmhost.SharedLVMManifestNetwork{{ID: "net-old-lan", Name: "LAN", Kind: "bridge", Source: "br0"}}, VMs: []vmhost.SharedLVMManifestVM{vm}})
	stubFileAbsent(t, func(path string) bool { return path == fileLayout(vm.Spec).Disks[0] })

	writeClusterStorageManifests(ctx, l.s)
	if report := l.reported(); len(report.Pending) != 0 {
		t.Fatalf("a VM without its disk is offered: %+v", report.Pending)
	}
	if result := ExecuteStorageImportVMs(ctx, l.s, fileImportCommand(nil)); result.Status != "succeeded" || l.host.adoptions != 0 || len(l.vmRecords()) != 0 {
		t.Fatalf("import = %+v, %d definitions, records %v", result, l.host.adoptions, l.vmRecords())
	}
	if stored := l.stored(); len(stored.VMs) != 1 || !stored.VMs[0].Pending {
		t.Fatalf("the record dropped the VM: %+v", stored)
	}

	stubFileAbsent(t, func(string) bool { return false })
	if report := l.reported(); len(report.Pending) != 1 || report.Pending[0].VMID != manifestVMA {
		t.Fatalf("the VM is not offered once its disk is back: %+v", report.Pending)
	}
}

// A record that names another repository than the one registered is kept as it is and imports
// nothing: its VMs' disk references and generation checks would not hold.
func TestFileRecordImportsNothingWithoutTheOriginalRepositoryIdentity(t *testing.T) {
	for name, change := range map[string]func(*vmhost.SharedLVMManifestRepository){
		"provisional ID":   func(r *vmhost.SharedLVMManifestRepository) { r.ID = "repo-original" },
		"other generation": func(r *vmhost.SharedLVMManifestRepository) { r.Generation = 3 },
		"other kind": func(r *vmhost.SharedLVMManifestRepository) {
			r.Kind, r.NFS = protocol.StorageKindSMB, nil
			r.SMB = &protocol.SMBStorageSource{Server: "nas.example.test", Share: "vms"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			l := newFileRecordLab(t, false)
			ctx := context.Background()
			vm := formerFileVM(manifestVMA, "net-old-lan")
			repository := clusterStorageManifestRepository(l.repo)
			change(&repository)
			for _, disk := range [][]protocol.VMDisk{vm.Spec.Disks, vm.Layout.Spec.Disks} {
				disk[0].StorageID = repository.ID
			}
			vm.Repositories = []vmhost.SharedLVMManifestRepository{repository}
			// Its paths lie under the repository's original ID.
			vm.Layout.Disks = []string{repository.ID + "/nex/vms/" + vm.Spec.Folder + "/disk-0.qcow2"}
			vm.Layout.DiskChains = [][]string{vm.Layout.Disks}
			l.records.put(t, fileRepoRoot, vmhost.SharedLVMManifest{Format: vmhost.SharedLVMManifestFormatFiles, ClusterID: "old-cluster", Repository: repository,
				Networks: []vmhost.SharedLVMManifestNetwork{{ID: "net-old-lan", Name: "LAN", Kind: "bridge", Source: "br0"}}, VMs: []vmhost.SharedLVMManifestVM{vm}})

			writeClusterStorageManifests(ctx, l.s)
			result := ExecuteStorageImportVMs(ctx, l.s, fileImportCommand(nil))
			if result.Status != "failed" || result.Error != errClusterStorageManifestUnrestored.Error() {
				t.Fatalf("VM import = %+v", result)
			}
			if writes := l.records.count(); writes != 0 || l.host.adoptions != 0 || len(l.vmRecords()) != 0 {
				t.Fatalf("%d record writes, %d definitions, records %v", writes, l.host.adoptions, l.vmRecords())
			}
			if report := l.reported(); report.Error != errClusterStorageManifestUnrestored.Error() || len(report.Pending) != 1 || report.Pending[0].VMID != manifestVMA {
				t.Fatalf("reported record %+v", report)
			}
		})
	}
}

// What a guided recovery reads is the share itself, whatever kind of repository holds the record,
// and what it found is classified for the operator.
func TestReadClusterRecoveryRecordReadsTheRepositoryItself(t *testing.T) {
	l := newFileRecordLab(t, true)
	ctx := context.Background()
	if m, err := readClusterRecoveryRecord(ctx, l.s, l.repo); m != nil || err != nil || clusterRecoveryRecordStatus(m, err) != clusterRecoveryRecordMissing {
		t.Fatalf("a share without a record = %v, %v", m, err)
	}
	vm := formerFileVM(manifestVMA, "net-old-lan")
	l.records.put(t, fileRepoRoot, vmhost.SharedLVMManifest{Format: vmhost.SharedLVMManifestFormatFiles, ClusterID: "old-cluster", Repository: clusterStorageManifestRepository(l.repo), VMs: []vmhost.SharedLVMManifestVM{vm}})
	m, err := readClusterRecoveryRecord(ctx, l.s, l.repo)
	if err != nil || m == nil || manifestVMIDs(*m)[0] != manifestVMA || clusterRecoveryRecordStatus(m, err) != clusterRecoveryRecordOK {
		t.Fatalf("read = %v, %v", m, err)
	}
	// A shared LVM repository is read through its manifest volume.
	lvm := sharedClusterStorage()
	l.volumes.put(t, vmhost.SharedLVMManifest{Format: vmhost.SharedLVMManifestFormatCompact, ClusterID: "old-cluster", Repository: clusterStorageManifestRepository(lvm)})
	if m, err = readClusterRecoveryRecord(ctx, l.s, lvm); err != nil || m == nil || m.Repository.VolumeGroup != lvm.Source.ISCSI.VolumeGroup {
		t.Fatalf("shared LVM read = %v, %v", m, err)
	}
	// The outcomes an operator is told apart by.
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"corrupt":      {fileWrapped(vmhost.ErrFileRecoveryInvalid), clusterRecoveryRecordCorrupt},
		"corrupt LUN":  {fileWrapped(vmhost.ErrSharedLVMManifestInvalid), clusterRecoveryRecordCorrupt},
		"newer":        {fileWrapped(vmhost.ErrFileRecoveryIncompatible), clusterRecoveryRecordIncompatible},
		"newer LUN":    {fmt.Errorf("%w: %w: vg", vmhost.ErrSharedLVMManifestInvalid, vmhost.ErrFileRecoveryIncompatible), clusterRecoveryRecordIncompatible},
		"bad schema":   {fmt.Errorf("%w: unsupported recovery manifest format", vmhost.ErrFileRecoveryInvalid), clusterRecoveryRecordCorrupt},
		"earlier LUN":  {fmt.Errorf("%w: vg holds a recovery record in format 2 from an earlier Nex release", vmhost.ErrSharedLVMManifestInvalid), clusterRecoveryRecordCorrupt},
		"stalled":      {vmhost.ErrFileRecoveryStalled, clusterRecoveryRecordUnreadable},
		"not mounted":  {fmt.Errorf("%w: something else is at /srv/data", vmhost.ErrFileRecoveryUnmounted), clusterRecoveryRecordUnreadable},
		"other access": {errors.New("input/output error"), clusterRecoveryRecordUnreadable},
	} {
		if got := clusterRecoveryRecordStatus(nil, tc.err); got != tc.want {
			t.Errorf("%s: status %q, want %q", name, got, tc.want)
		}
	}
}

func fileWrapped(err error) error { return errors.Join(errors.New("share"), err) }

// A share another cluster's record names is told apart from the repository it would be
// registered as: a missing repository is described for the operator by where it lives.
func TestClusterImportRepositoryDescribesWhereAShareLives(t *testing.T) {
	nfs := clusterImportRepository(clusterStorageManifestRepository(fileRecordStorage()))
	if nfs.Kind != protocol.StorageKindNFS || nfs.Location != "nas.example.test:/vms" || nfs.VolumeGroup != "" || nfs.ID != fileRepoID {
		t.Fatalf("NFS repository = %+v", nfs)
	}
	smb := fileRecordStorage()
	smb.Kind, smb.Source = protocol.StorageKindSMB, protocol.StorageSource{SMB: &protocol.SMBStorageSource{Server: "files.example.test", Share: "nex"}}
	if got := clusterImportRepository(clusterStorageManifestRepository(smb)); got.Kind != protocol.StorageKindSMB || got.Location != "//files.example.test/nex" {
		t.Fatalf("SMB repository = %+v", got)
	}
	lvm := clusterImportRepository(clusterStorageManifestRepository(sharedClusterStorage()))
	if lvm.Kind != "" || lvm.Location != "" || lvm.VolumeGroup == "" {
		t.Fatalf("shared LVM repository = %+v", lvm)
	}
}

// reserveFileSnapshot reserves snapshot snap-1 of spec on the lab's master, as its owner does and,
// with the same request, as the owner's re-drive of an unconfirmed reservation does.
func reserveFileSnapshot(l *fileRecordLab, spec protocol.VMCreateSpec, intent []byte) (protocol.ClusterVMRecoveryReservation, error) {
	command := protocol.Command{OperationID: "snap-1", Kind: "snapshot-create", VM: &spec, Snapshot: &protocol.VMSnapshotRequest{Name: "backup-point"}}
	return ReserveClusterVMSnapshot(context.Background(), l.s, command, 1, clusterBackupHash(intent), time.Date(2026, 12, 10, 4, 0, 0, 0, time.UTC), intent)
}

// A VM on NFS storage with prepared leases saves Core's storage lease in its definition. Its
// snapshot reservation is recorded on the share with that intent, and a reservation the master
// saved but could not confirm is confirmed when the owner drives it again.
func TestFileRecordConfirmsTheSnapshotOfAVMWithAStorageLease(t *testing.T) {
	l := newFileRecordLab(t, false)
	spec := fileSpec(manifestVMA, "cluster-1", "master-1", "net-lan")
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{spec.ID: settledFileRecord(spec)}})
	key, err := vmhost.SanlockVMResourceKey(spec.ID, fileRepoID)
	if err != nil {
		t.Fatal(err)
	}
	path, err := vmhost.SanlockVMResourcePath(fileRepoRoot, spec.ID, fileRepoID)
	if err != nil {
		t.Fatal(err)
	}
	disk := fileLayout(spec).Disks[0]
	domain := `<domain type="kvm"><uuid>` + spec.ID + `</uuid><devices><lease><lockspace>` + protocol.ClusterStorageLeaseLockspaceName("cluster-1", fileRepoID) +
		`</lockspace><key>` + key + `</key><target path="` + path + `" offset="0"/></lease><disk type="file" device="disk"><source file="` + disk + `"/></disk></devices></domain>`
	intent, err := json.Marshal(struct {
		Command protocol.Command `json:"command"`
		Stage   string           `json:"stage"`
		Disks   []string         `json:"disks"`
		Domain  []byte           `json:"domain"`
	}{protocol.Command{OperationID: "snap-1", Kind: "snapshot-create", VM: &spec}, "local-intent", []string{disk}, []byte(domain)})
	if err != nil {
		t.Fatal(err)
	}
	l.records.failWrite = l.records.count() + 1
	if _, err := reserveFileSnapshot(l, spec, intent); err == nil {
		t.Fatal("a reservation whose record could not be written was confirmed")
	}
	records := l.vmRecords()
	if records[spec.ID].PendingRecovery == nil {
		t.Fatal("the master did not keep the unconfirmed reservation")
	}
	// A VM restored as new onto the same share completes only once the share's record, which
	// also holds the reserved snapshot's intent, is written.
	restored := fileSpec(manifestVMB, "cluster-1", "master-1", "net-lan")
	records[restored.ID] = settledFileRecord(restored)
	l.save(clusterVMState{VMs: records})
	if err := confirmClusterStorageManifest(context.Background(), l.s, restored.ID, true); err != nil {
		t.Fatalf("the restored VM's record = %v", err)
	}
	reservation, err := reserveFileSnapshot(l, spec, intent)
	if err != nil {
		t.Fatalf("the re-drive of the reservation = %v", err)
	}
	stored := l.stored()
	if len(stored.VMs) != 2 || stored.VMs[1].Spec.ID != restored.ID || stored.VMs[0].PendingOperation == nil || stored.VMs[0].PendingOperation.Reservation != reservation {
		t.Fatalf("the share's record = %+v", stored.VMs)
	}
	// The record names the intent's paths under the share, and resolves to the owner's intent.
	type intentPaths struct {
		Disks  []string `json:"disks"`
		Domain []byte   `json:"domain"`
	}
	var recordedIntent, resolvedIntent intentPaths
	resolved, err := vmhost.ResolveRecoveryVM(stored.VMs[0], map[string]protocol.StorageRegistration{fileRepoID: fileRecordStorage()})
	if err == nil {
		err = errors.Join(json.Unmarshal(stored.VMs[0].PendingOperation.Intent, &recordedIntent), json.Unmarshal(resolved.PendingOperation.Intent, &resolvedIntent))
	}
	if err != nil || !slices.Equal(recordedIntent.Disks, recordedFileLayout(spec).Disks) || bytes.Contains(recordedIntent.Domain, []byte(fileRepoRoot)) ||
		!slices.Equal(resolvedIntent.Disks, []string{disk}) || string(resolvedIntent.Domain) != domain {
		t.Fatalf("the recorded intent = %+v, resolved %+v, %v", recordedIntent, resolvedIntent, err)
	}
}

// A UEFI VM with a TPM whose first disk, and with it the firmware state, is on local storage and
// whose other disk is on the share lies wholly on no repository, like a VM with any local disk:
// its snapshot needs no record. A reservation an earlier Core saved and never confirmed is
// confirmed when the owner drives it again.
func TestFileRecordConfirmsTheSnapshotOfAVMWithLocalFirmware(t *testing.T) {
	l := newFileRecordLab(t, false)
	spec := fileSpec(manifestVMA, "cluster-1", "master-1", "net-lan")
	spec.Boot = protocol.VMBoot{Firmware: "uefi", Machine: "q35", TPM: protocol.TPM20}
	spec.Disks = []protocol.VMDisk{{StorageID: "repo-local", Name: "data", SizeGiB: 2, Bus: "virtio"}, {StorageID: fileRepoID, Name: "system", SizeGiB: 3, Bus: "virtio", BootOrder: 1}}
	local := "/srv/vms/nex/vms/" + spec.Folder
	shared := fileRepoRoot + "/nex/vms/" + spec.Folder + "/disk-1.qcow2"
	layout := vmhost.MigrationLayout{Spec: spec, Disks: []string{local + "/disk-0.qcow2", shared}, DiskChains: [][]string{{local + "/disk-0.qcow2"}, {shared}},
		Targets: []string{"vda", "vdb"}, MediaTarget: "sda", DriversTarget: "sdb", NVRAM: local + "/nvram.fd", TPM: local + "/tpm.img"}
	record := clusterVMRecord{ClusterID: "cluster-1", VMID: spec.ID, HostID: "master-1", State: "stopped", Epoch: 1, Spec: spec, Layout: &layout}
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{spec.ID: record}})
	intent := []byte(`{"stage":"local-intent"}`)
	if err := admitClusterVMSnapshotHistory(l.s, clusterVMRequest{IntentJournal: intent}); err != nil {
		t.Fatal(err)
	}
	// The reservation as an earlier Core left it: saved, never confirmed.
	clusterVMMu.Lock()
	_, err := reserveClusterVMSnapshotLocked(l.s, "master-1", clusterVMRequest{VMID: spec.ID, Action: "snapshot-reserve", OperationID: "snap-1", VM: &spec,
		Snapshot: &protocol.VMSnapshotRequest{Name: "backup-point"}, SnapshotCreatedAt: time.Date(2026, 12, 10, 4, 0, 0, 0, time.UTC),
		IntentSHA256: clusterBackupHash(intent), OwnerOperationOrder: 1, IntentJournal: intent})
	clusterVMMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := confirmClusterStorageManifest(context.Background(), l.s, spec.ID, false); !errors.Is(err, errClusterStorageManifestNotApplicable) {
		t.Fatalf("the snapshot gate = %v, want no record needed", err)
	}
	if _, err := reserveFileSnapshot(l, spec, intent); err != nil {
		t.Fatalf("the re-drive of the reservation = %v", err)
	}
	writeClusterStorageManifests(context.Background(), l.s)
	if got := manifestVMIDs(l.stored()); len(got) != 0 {
		t.Fatalf("a VM partly on local storage was recorded on the share: %v", got)
	}
}

// With every disk on the share, firmware state outside it means the registration and the layout
// disagree, not that the VM is partly local: the gate still refuses rather than skip the record.
func TestFileRecordRefusesAVMWhollyOnTheShareWithFirmwareElsewhere(t *testing.T) {
	l := newFileRecordLab(t, false)
	spec := fileSpec(manifestVMA, "cluster-1", "master-1", "net-lan")
	spec.Boot = protocol.VMBoot{Firmware: "uefi", Machine: "q35", TPM: protocol.TPM20}
	disk := fileRepoRoot + "/nex/vms/" + spec.Folder + "/disk-0.qcow2"
	layout := vmhost.MigrationLayout{Spec: spec, Disks: []string{disk}, DiskChains: [][]string{{disk}}, Targets: []string{"vda"},
		MediaTarget: "sda", DriversTarget: "sdb", NVRAM: "/srv/elsewhere/nvram.fd", TPM: "/srv/elsewhere/tpm.img"}
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{spec.ID: {ClusterID: "cluster-1", VMID: spec.ID, HostID: "master-1", State: "stopped", Epoch: 1, Spec: spec, Layout: &layout}}})
	err := confirmClusterStorageManifest(context.Background(), l.s, spec.ID, false)
	if err == nil || errors.Is(err, errClusterStorageManifestNotApplicable) {
		t.Fatalf("the snapshot gate = %v, want a refusal", err)
	}
}
