// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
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

// recoveryVolumes stands in for lvs on each volume group: the VM volumes it holds.
type recoveryVolumes struct {
	mu   sync.Mutex
	byVG map[string][]string
}

func (v *recoveryVolumes) add(paths ...string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, path := range paths {
		vg := strings.Split(path, "/")[2]
		v.byVG[vg] = append(v.byVG[vg], path)
	}
}

// stubClusterStorageImport replaces an import's native seams: lvs answers from the returned
// volumes, and the snapshot history rebind is rebindForTest.
func stubClusterStorageImport(t *testing.T) *recoveryVolumes {
	t.Helper()
	v := &recoveryVolumes{byVG: map[string][]string{}}
	previousList, previousRebind := listClusterStorageImportVolumes, rebindClusterStorageImportHistory
	listClusterStorageImportVolumes = func(_ context.Context, vg string) ([]string, error) {
		v.mu.Lock()
		defer v.mu.Unlock()
		return slices.Sorted(slices.Values(v.byVG[vg])), nil
	}
	rebindClusterStorageImportHistory = rebindForTest
	t.Cleanup(func() {
		listClusterStorageImportVolumes, rebindClusterStorageImportHistory = previousList, previousRebind
	})
	return v
}

// recoveryCaptureJournal is the part of a point's capture journal these tests read: the VM it
// captured.
func recoveryCaptureJournal(t *testing.T, spec protocol.VMCreateSpec, id string) []byte {
	t.Helper()
	reservation := protocol.ClusterVMRecoveryReservation{
		OperationID: id, Kind: "snapshot-create", OwnerOperationOrder: 1, ClusterID: spec.ClusterID, VMID: spec.ID, OwnerHostID: spec.HostID,
		Epoch: 4, SpecRevision: spec.Revision, SpecSHA256: strings.Repeat("a", 64), DiskIdentitySHA256: strings.Repeat("b", 64), IntentSHA256: strings.Repeat("c", 64),
	}
	b, err := json.Marshal(map[string]any{"command": protocol.Command{OperationID: id, Kind: "snapshot-create", VM: &spec}, "recovery_reservation": reservation})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// recoveryHistory is the snapshot history of points captured from spec, the last current.
func recoveryHistory(t *testing.T, spec protocol.VMCreateSpec, points ...string) (protocol.ClusterVMSnapshotHistory, []protocol.ClusterVMSnapshotHistoryBlob) {
	t.Helper()
	history := protocol.ClusterVMSnapshotHistory{VMID: spec.ID, Points: []protocol.ClusterVMSnapshotHistoryItem{}, Journals: []protocol.ClusterVMSnapshotHistoryItem{}}
	items := map[string][]byte{}
	for _, id := range points {
		point, journal := labPointXML(id), recoveryCaptureJournal(t, spec, id)
		point = []byte(strings.Replace(string(point), "</domainsnapshot>", `<domain type="kvm"><uuid>`+spec.ID+`</uuid><devices/></domain></domainsnapshot>`, 1))
		items[clusterBackupHash(point)], items[clusterBackupHash(journal)] = point, journal
		history.Points = append(history.Points, protocol.ClusterVMSnapshotHistoryItem{ID: id, SHA256: clusterBackupHash(point)})
		history.Journals = append(history.Journals, protocol.ClusterVMSnapshotHistoryItem{ID: id, SHA256: clusterBackupHash(journal)})
		history.Current = id
	}
	byID := func(a, b protocol.ClusterVMSnapshotHistoryItem) int { return strings.Compare(a.ID, b.ID) }
	slices.SortFunc(history.Points, byID)
	slices.SortFunc(history.Journals, byID)
	history.NativeSHA256 = protocol.ClusterVMSnapshotHistoryNativeSHA256(history.Current, history.Points)
	return history, recoveryBlobs(items)
}

func recoveryBlobs(items map[string][]byte) []protocol.ClusterVMSnapshotHistoryBlob {
	var blobs []protocol.ClusterVMSnapshotHistoryBlob
	for _, digest := range slices.Sorted(maps.Keys(items)) {
		blobs = append(blobs, protocol.ClusterVMSnapshotHistoryBlob{SHA256: digest, Data: items[digest]})
	}
	return blobs
}

// rebindForTest rebinds as vmhost.RebindSnapshotHistory does what these tests observe: each
// capture journal's VM moves to the new cluster, its NICs on the mapped networks and no ISO
// inserted. Point definitions keep their bytes.
func rebindForTest(history protocol.ClusterVMSnapshotHistory, items []protocol.ClusterVMSnapshotHistoryBlob, r vmhost.SnapshotRebind) (protocol.ClusterVMSnapshotHistory, []protocol.ClusterVMSnapshotHistoryBlob, map[string]protocol.VMCreateSpec, error) {
	blobs := map[string][]byte{}
	for _, item := range items {
		blobs[item.SHA256] = item.Data
	}
	out := protocol.ClusterVMSnapshotHistory{VMID: history.VMID, Current: history.Current, Points: history.Points}
	data, specs := map[string][]byte{}, map[string]protocol.VMCreateSpec{}
	for _, point := range history.Points {
		data[point.SHA256] = blobs[point.SHA256]
	}
	for _, it := range history.Journals {
		raw := blobs[it.SHA256]
		if slices.ContainsFunc(history.Points, func(p protocol.ClusterVMSnapshotHistoryItem) bool { return p.ID == it.ID }) {
			var journal struct {
				Command protocol.Command `json:"command"`
			}
			if json.Unmarshal(raw, &journal) != nil || journal.Command.VM == nil {
				return protocol.ClusterVMSnapshotHistory{}, nil, nil, errors.New("snapshot point " + it.ID + " has no valid capture journal")
			}
			vm := *journal.Command.VM
			vm.NICs = slices.Clone(vm.NICs)
			for i, nic := range vm.NICs {
				to, ok := r.NetworkMap[nic.NetworkID]
				if vm.ClusterID == r.ClusterID || !ok {
					continue
				}
				if _, exists := r.Networks[to]; !exists {
					return protocol.ClusterVMSnapshotHistory{}, nil, nil, errors.New("snapshot point " + it.ID + " maps to unavailable network " + to)
				}
				vm.NICs[i].NetworkID = to
			}
			vm.ClusterID, vm.MediaID, vm.DriversMediaID = r.ClusterID, "", ""
			journal.Command.VM = &vm
			raw, _ = json.Marshal(journal)
			specs[it.ID] = vm
		}
		data[clusterBackupHash(raw)] = raw
		out.Journals = append(out.Journals, protocol.ClusterVMSnapshotHistoryItem{ID: it.ID, SHA256: clusterBackupHash(raw)})
	}
	out.NativeSHA256 = protocol.ClusterVMSnapshotHistoryNativeSHA256(out.Current, out.Points)
	return out, recoveryBlobs(data), specs, nil
}

// recoveryLab is a cluster of hosts alpha (master-1), bravo (member-1) and charlie (member-2) over
// real peer listeners, all reaching the shared LVM repository whose LUN a lost cluster left.
type recoveryLab struct {
	*migrateLab
	repo    protocol.StorageRegistration
	volumes *manifestVolumes
	lvs     *recoveryVolumes
}

// recoveryLibvirt is the lab's libvirt, whose VMs lie in the shared LVM volume group.
type recoveryLibvirt struct{ *fakeMigrateLibvirt }

func (f recoveryLibvirt) export(ctx context.Context, s *Store, step clusterVMMigrateStep) (vmhost.MigrationLayout, error) {
	if _, err := f.fakeMigrateLibvirt.export(ctx, s, step); err != nil {
		return vmhost.MigrationLayout{}, err
	}
	return manifestLayout(*step.Spec), nil
}

var recoveryHostnames = map[string]string{"master-1": "alpha", "member-1": "bravo", "member-2": "charlie"}

func newRecoveryLab(t *testing.T) *recoveryLab {
	t.Helper()
	l := newMigrateLabOf(t, 2, "master-1", "stopped")
	clusterVMMu.Lock()
	state, err := loadClusterVMs(l.master)
	if err == nil {
		delete(state.VMs, labVMA) // No VM of this cluster yet.
		err = saveClusterVMs(l.master, state)
	}
	clusterVMMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clusterStorageManifestRuntimes.Delete(l.master.dir) })
	repo := sharedClusterStorage()
	repo.Access = protocol.StorageAccess{Status: "healthy", Readable: true, Writable: true}
	for _, host := range l.hosts {
		local := repo
		local.HostID = host.State.HostID
		writeAppliedClusterStorage(t, host, local)
		clusterPeerMu.Lock()
		peer, err := loadClusterPeer(host)
		if err == nil {
			for i := range peer.Membership.Members {
				peer.Membership.Members[i].Hostname = recoveryHostnames[peer.Membership.Members[i].HostID]
			}
			err = saveClusterPeer(host, peer)
		}
		clusterPeerMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	}
	clusterStorageMu.Lock()
	accesses := clusterStorageAccess(l.master)
	accesses[repo.ID] = map[string]protocol.ClusterStorageAccess{}
	for _, host := range l.hosts[1:] {
		accesses[repo.ID][host.State.HostID] = protocol.ClusterStorageAccess{RepositoryID: repo.ID, HostID: host.State.HostID, Generation: repo.Generation,
			Identity: repo.Identity.String(), Readable: true, Writable: true, QEMUWritable: true, Locking: true, ObservedAt: time.Now().UTC()}
	}
	clusterStorageMu.Unlock()
	writeManagedJournal(t, filepath.Join(l.master.dir, vmhost.JournalDir), "net-lan-op", protocol.Command{OperationID: "net-lan-op", Kind: "network-register",
		Network: &protocol.NetworkRegistration{ID: "net-lan", ClusterID: "cluster-1", HostID: "master-1", Name: "LAN", Kind: "bridge", Source: "br0"}})
	clusterVMMu.Lock()
	state, err = loadClusterVMs(l.master)
	if err == nil {
		for _, host := range l.hosts[1:] {
			inv := state.Inventory[host.State.HostID]
			membership, membershipErr := Membership(l.master)
			if membershipErr != nil {
				t.Fatal(membershipErr)
			}
			inv.HostID, inv.Generation, inv.ObservedAt = host.State.HostID, membership.Generation, time.Now().UTC()
			inv.Networks = []protocol.NetworkRegistration{{ID: "net-lan", ClusterID: "cluster-1", HostID: host.State.HostID, Name: "LAN", Kind: "bridge", Source: "br0"}}
			state.Inventory[host.State.HostID] = inv
		}
		err = saveClusterVMs(l.master, state)
	}
	clusterVMMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	l.libvirt.storage = repo
	setAgentSeam(t, &clusterVMMigrateNative, clusterVMMigrateHost(recoveryLibvirt{l.libvirt}))
	// The lab's NFS repository keeps a record too. The master reaches it, so it reads that record,
	// empty here, and no unread repository can hide a recorded network name from an import.
	applied, _ := vmhost.NewManaged(filepath.Join(l.master.dir, vmhost.JournalDir)).AppliedStorage()
	for _, nfs := range applied {
		if nfs.StorageKind() == protocol.StorageKindNFS {
			nfs.Access = protocol.StorageAccess{Status: "healthy", Readable: true, Writable: true}
			writeAppliedClusterStorage(t, l.master, nfs)
		}
	}
	return &recoveryLab{migrateLab: l, repo: repo, volumes: stubManifestVolumes(t), lvs: stubClusterStorageImport(t)}
}

// attach stages an adopted manifest without the automatic attach pass, for explicit-import tests.
func (l *recoveryLab) attach(vms ...vmhost.SharedLVMManifestVM) {
	l.t.Helper()
	l.volumes.put(l.t, vmhost.SharedLVMManifest{Format: vmhost.SharedLVMManifestFormatCompact, ClusterID: "old-cluster", Repository: clusterStorageManifestRepository(l.repo),
		Networks: []vmhost.SharedLVMManifestNetwork{{ID: "net-old-lan", Name: "LAN", Kind: "bridge", Source: "br0"}}, VMs: vms})
	repos, err := clusterStorageManifestRepositories(l.master)
	if err != nil {
		l.t.Fatal(err)
	}
	if err := recordClusterStorageManifests(context.Background(), l.master, clusterStorageManifestRuntimeFor(l.master), repos, nil)[l.repo.ID]; err != nil {
		l.t.Fatal(err)
	}
}

func (l *recoveryLab) importVMs(request protocol.StorageImportVMsRequest) {
	l.t.Helper()
	request.StorageID = l.repo.ID
	if result := ExecuteStorageImportVMs(context.Background(), l.master, importRequestCommand(request)); result.Status != "succeeded" {
		l.t.Fatalf("import = %+v", result)
	}
}

func (l *recoveryLab) pending() map[string]protocol.StorageImportPendingVM {
	l.t.Helper()
	report := ClusterStorageRecoveryManifests(l.master, []protocol.StorageRegistration{l.repo})[0].RecoveryManifest
	if report == nil {
		l.t.Fatal("the master reported no recovery manifest")
	}
	pending := map[string]protocol.StorageImportPendingVM{}
	for _, vm := range report.Pending {
		pending[vm.VMID] = vm
	}
	return pending
}

// requireImported checks vm is recorded stopped on host, with its autostart, and defined there.
func (l *recoveryLab) requireImported(vm vmhost.SharedLVMManifestVM, host string) clusterVMRecord {
	l.t.Helper()
	record, ok := clusterVMRecords(l.t, l.master)[vm.Spec.ID]
	if !ok || record.HostID != host || record.Spec.HostID != host || record.Spec.ClusterID != "cluster-1" || record.State != "stopped" ||
		record.Autostart != vm.Autostart || record.PendingMigration != nil || record.Layout == nil {
		l.t.Fatalf("VM %s record = %+v, want it imported onto %s", vm.Spec.ID, record, host)
	}
	if state := l.libvirt.state(host, vm.Spec.ID); state != "shut off" {
		l.t.Fatalf("VM %s is %s on %s", vm.Spec.ID, state, host)
	}
	return record
}

func recoveryVM(id, lastHost string) vmhost.SharedLVMManifestVM {
	vm := formerClusterVM(id, "net-old-lan")
	vm.LastHostHostname, vm.Autostart = lastHost, true
	return vm
}

// Each placement mode places the VMs on the master and on members, stopped. Spread takes the
// hosts with the fewest VMs first, same-hostname the host named like the VM's last host (a VM
// without one is spread), and manual exactly the operator's hosts.
func TestStorageImportPlacesVMsInEachMode(t *testing.T) {
	for _, tc := range []struct {
		placement string
		lastHosts []string
		hostMap   map[string]string
		want      []string // the host of A, B and C, "" for a VM left waiting
	}{
		{placement: protocol.StorageImportSpread, lastHosts: []string{"charlie", "bravo", "alpha"}, want: []string{"master-1", "member-1", "member-2"}},
		{placement: protocol.StorageImportSameHostname, lastHosts: []string{"charlie", "delta", "BRAVO"}, want: []string{"member-2", "master-1", "member-1"}},
		{placement: protocol.StorageImportManual, hostMap: map[string]string{manifestVMA: "member-2", manifestVMB: "master-1"}, want: []string{"member-2", "master-1", ""}},
	} {
		t.Run(tc.placement, func(t *testing.T) {
			l := newRecoveryLab(t)
			var vms []vmhost.SharedLVMManifestVM
			for i, id := range []string{manifestVMA, manifestVMB, manifestVMC} {
				last := ""
				if tc.lastHosts != nil {
					last = tc.lastHosts[i]
				}
				vms = append(vms, recoveryVM(id, last))
			}
			l.attach(vms...)
			if pending := l.pending(); len(pending) != 3 || pending[manifestVMA].LastHostHostname != vms[0].LastHostHostname ||
				tc.placement == protocol.StorageImportSameHostname && (pending[manifestVMA].SameHostnameHostID != "member-2" || pending[manifestVMB].SameHostnameHostID != "") {
				t.Fatalf("awaiting before the import %+v", pending)
			}
			l.importVMs(protocol.StorageImportVMsRequest{Placement: tc.placement, HostMap: tc.hostMap})
			for i, vm := range vms {
				if tc.want[i] == "" {
					if _, ok := clusterVMRecords(t, l.master)[vm.Spec.ID]; ok || l.pending()[vm.Spec.ID].VMID == "" {
						t.Fatalf("VM %s was imported, or no longer waits", vm.Spec.ID)
					}
					continue
				}
				l.requireImported(vm, tc.want[i])
			}
		})
	}
}

// A manual target that refuses the VM, or is no host of the cluster, leaves the VM waiting with the
// reason; Core picks no other host. In same-hostname placement a refusing matching host gives
// way to the spread order.
func TestStorageImportRefusedTargetLeavesTheVMWaiting(t *testing.T) {
	l := newRecoveryLab(t)
	a, b, c := recoveryVM(manifestVMA, ""), recoveryVM(manifestVMB, ""), recoveryVM(manifestVMC, "bravo")
	l.attach(a, b, c)
	l.libvirt.fail["member-1:admit"] = errors.New("target placement refused: the host cannot keep the VM's dedicated memory")

	l.importVMs(protocol.StorageImportVMsRequest{Placement: protocol.StorageImportManual, HostMap: map[string]string{manifestVMA: "member-1", manifestVMB: "member-9"}})
	pending := l.pending()
	if !strings.Contains(pending[manifestVMA].Error, "host member-1 refused VM "+manifestVMA) || !strings.Contains(pending[manifestVMA].Error, "dedicated memory") ||
		pending[manifestVMB].Error != "host member-9 is not a member of this cluster" || pending[manifestVMC].Error != "" {
		t.Fatalf("awaiting after refusals %+v", pending)
	}
	if records := clusterVMRecords(t, l.master); len(records) != 0 || l.libvirt.called("master-1:admit") != 0 || l.libvirt.called("member-2:admit") != 0 {
		t.Fatalf("a refused manual import went elsewhere: records %v, calls %v", records, l.libvirt.calls)
	}

	l.importVMs(protocol.StorageImportVMsRequest{Placement: protocol.StorageImportSameHostname, HostMap: map[string]string{manifestVMA: "member-2", manifestVMB: "member-2"}})
	l.requireImported(a, "member-2")
	l.requireImported(b, "member-2")
	l.requireImported(c, "master-1")
}

// secondManifestRepository is a second shared LVM LUN of the lost cluster, not attached yet.
func secondManifestRepository() protocol.StorageRegistration {
	second := sharedClusterStorage()
	second.ID, second.Name, second.Source.ISCSI.LUN, second.Source.ISCSI.WWID = "repo-lvm2", "SAN 2", 2, "3600508b400105e210000900000490001"
	second.Source.ISCSI.VolumeGroup = "nex_fedcba9876543210fedcba9876543210"
	second.Path = "/dev/" + second.Source.ISCSI.VolumeGroup
	second.Identity.ISCSI = &protocol.ISCSIStorageIdentity{TargetIQN: second.Source.ISCSI.TargetIQN, LUN: 2, WWID: second.Source.ISCSI.WWID, VolumeGroupUUID: "Zz9xyz-5678"}
	second.Access = protocol.StorageAccess{Status: "healthy", Readable: true, Writable: true}
	return second
}

// attach registers repo on the master, which then observes it.
func (l *manifestLab) attach(repo protocol.StorageRegistration) {
	writeAppliedClusterStorage(l.t, l.s, repo)
	l.host.storage = append(l.host.storage, repo)
}

// multiLUNVM is a VM of the lost cluster with its system disk on the lab's LUN and a data disk on
// second.
func multiLUNVM(l *manifestLab, second protocol.StorageRegistration) vmhost.SharedLVMManifestVM {
	vm := formerClusterVM(manifestVMA, "net-old-lan")
	data := vm.Spec.Disks[0]
	data.Name, data.StorageID, data.BootOrder = "data", second.ID, 0
	vm.Spec.Disks = append(vm.Spec.Disks, data)
	dataPath := "/dev/" + second.Source.ISCSI.VolumeGroup + "/nex-" + manifestVMA + "-disk1"
	vm.Layout = manifestLayout(vm.Spec)
	vm.Layout.Disks, vm.Layout.DiskChains, vm.Layout.Targets = append(vm.Layout.Disks, dataPath), append(vm.Layout.DiskChains, []string{dataPath}), append(vm.Layout.Targets, "vdb")
	vm.Repositories = append(vm.Repositories, clusterStorageManifestRepository(second))
	l.lvs.add(vm.Layout.Disks...)
	return vm
}

func multiLUNManifest(repo protocol.StorageRegistration, vm vmhost.SharedLVMManifestVM) vmhost.SharedLVMManifest {
	return vmhost.SharedLVMManifest{Format: vmhost.SharedLVMManifestFormatCompact, ClusterID: "old-cluster", Repository: clusterStorageManifestRepository(repo),
		Networks: []vmhost.SharedLVMManifestNetwork{{ID: "net-old-lan", Name: "LAN", Kind: "bridge", Source: "br0"}}, VMs: []vmhost.SharedLVMManifestVM{vm}}
}

// A VM on two LUNs waits, naming the missing one, until both are attached, and is imported once.
func TestStorageImportMultiLUNVMWaitsForEveryRepository(t *testing.T) {
	l := newManifestLab(t)
	ctx := context.Background()
	second := secondManifestRepository()
	vm := multiLUNVM(l, second)
	l.volumes.put(t, multiLUNManifest(l.repo, vm))
	writeClusterStorageManifests(ctx, l.s)
	if pending := l.reported().Pending; len(pending) != 1 ||
		!slices.Equal(pending[0].MissingRepositories, []protocol.StorageImportRepository{{ID: second.ID, Name: second.Name, VolumeGroup: second.Source.ISCSI.VolumeGroup}}) {
		t.Fatalf("awaiting with one LUN %+v", pending)
	}
	if result := ExecuteStorageImportVMs(ctx, l.s, importVMsCommand(nil)); result.Status != "succeeded" {
		t.Fatalf("import with one LUN = %+v", result)
	}
	if pending := l.reported().Pending; len(pending) != 1 || pending[0].Error != "" || len(l.records()) != 0 || l.host.imports != 0 {
		t.Fatalf("a VM missing a LUN was imported: awaiting %+v, records %v", pending, l.records())
	}

	l.attach(second)
	l.volumes.put(t, multiLUNManifest(second, vm))
	writeClusterStorageManifests(ctx, l.s)
	if pending := l.reported().Pending; len(pending) != 0 {
		t.Fatalf("attaching the final LUN did not automatically import the VM: %+v", pending)
	}
	if result := ExecuteStorageImportVMs(ctx, l.s, importRequestCommand(protocol.StorageImportVMsRequest{StorageID: second.ID})); result.Status != "succeeded" {
		t.Fatalf("import with both LUNs = %+v", result)
	}
	if result := ExecuteStorageImportVMs(ctx, l.s, importVMsCommand(nil)); result.Status != "succeeded" {
		t.Fatalf("import again from the other LUN = %+v", result)
	}
	record := l.records()[manifestVMA]
	if l.host.adoptions != 1 || l.host.ops[manifestVMA] != clusterStorageImportOperation(vm, l.s.State.ClusterID) || record.Layout == nil || len(record.Spec.Disks) != 2 {
		t.Fatalf("after %d definitions the record is %+v", l.host.adoptions, record)
	}
	for _, vg := range []string{l.repo.Source.ISCSI.VolumeGroup, second.Source.ISCSI.VolumeGroup} {
		if stored := l.volumes.get(t, vg); len(stored.VMs) != 1 || stored.VMs[0].Pending || len(stored.VMs[0].Repositories) != 2 {
			t.Fatalf("the manifest on %s records %+v", vg, stored.VMs)
		}
	}
}

// Volumes of the VM its entry does not name are found by the master's pass, before any import,
// and kept on the LUN, so they are reported after the master restarts too. They keep the VM
// waiting, with the reason, until the operator accepts them; the import leaves them in place.
func TestStorageImportUnrecordedVolumesWaitForTheOperator(t *testing.T) {
	l := newManifestLab(t)
	ctx := context.Background()
	vm := formerClusterVM(manifestVMA, "net-old-lan")
	extra := "/dev/" + l.repo.Source.ISCSI.VolumeGroup + "/nex-" + manifestVMA + "-disk7"
	l.lvs.add(vm.Layout.Disks[0], extra, "/dev/"+l.repo.Source.ISCSI.VolumeGroup+"/nex-"+manifestVMB+"-disk0")
	l.volumes.put(t, vmhost.SharedLVMManifest{Format: vmhost.SharedLVMManifestFormatCompact, ClusterID: "old-cluster", Repository: l.repository(),
		Networks: []vmhost.SharedLVMManifestNetwork{{ID: "net-old-lan", Name: "LAN", Kind: "bridge", Source: "br0"}}, VMs: []vmhost.SharedLVMManifestVM{vm}})
	writeClusterStorageManifests(ctx, l.s)
	if stored := l.stored().VMs[0]; !slices.Equal(stored.UnrecordedVolumes, []string{extra}) || stored.ImportError != clusterStorageImportUnrecorded {
		t.Fatalf("the pass recorded %+v", stored)
	}
	clusterStorageManifestRuntimes.Delete(l.s.dir) // The master restarts.
	writeClusterStorageManifests(ctx, l.s)
	if pending := l.reported().Pending; len(pending) != 1 || !slices.Equal(pending[0].UnrecordedVolumes, []string{extra}) || pending[0].Error != clusterStorageImportUnrecorded {
		t.Fatalf("awaiting after a restart %+v", pending)
	}

	if result := ExecuteStorageImportVMs(ctx, l.s, importVMsCommand(nil)); result.Status != "succeeded" {
		t.Fatalf("import = %+v", result)
	}
	if pending := l.reported().Pending; len(pending) != 1 || !slices.Equal(pending[0].UnrecordedVolumes, []string{extra}) || len(l.records()) != 0 || l.host.imports != 0 {
		t.Fatalf("a VM with unrecorded volumes was imported: awaiting %+v, records %v", pending, l.records())
	}
	if result := ExecuteStorageImportVMs(ctx, l.s, importRequestCommand(protocol.StorageImportVMsRequest{StorageID: l.repo.ID, AllowUnrecordedVolumes: []string{manifestVMA}})); result.Status != "succeeded" {
		t.Fatalf("accepted import = %+v", result)
	}
	if record := l.records()[manifestVMA]; record.Layout == nil || !slices.Equal(record.Layout.Disks, vm.Layout.Disks) || l.host.aborts != 0 {
		t.Fatalf("accepted import left %+v", record)
	}
	if pending := l.reported().Pending; len(pending) != 0 {
		t.Fatalf("awaiting after the accepted import %+v", pending)
	}
	if stored := l.stored().VMs[0]; stored.Pending || stored.UnrecordedVolumes != nil {
		t.Fatalf("the imported VM's entry %+v", stored)
	}
}

// The master raises a VM's entry sequence when the entry changes, and writes the same sequence
// to every LUN. An imported VM's next entry outranks the copies the old cluster left.
func TestClusterStorageManifestSequenceOrdersEntries(t *testing.T) {
	l := newManifestLab(t)
	ctx := context.Background()
	record := settledManifestRecord(manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan"))
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{manifestVMA: record}})
	sequence := func() uint64 {
		t.Helper()
		entry, saved := l.stored().VMs[0], l.records()[manifestVMA]
		if entry.Sequence != saved.ManifestSequence {
			t.Fatalf("the entry has sequence %d, the record %d", entry.Sequence, saved.ManifestSequence)
		}
		return entry.Sequence
	}
	writeClusterStorageManifests(ctx, l.s)
	writeClusterStorageManifests(ctx, l.s)
	if got := sequence(); got != 1 {
		t.Fatalf("first entry sequence %d", got)
	}
	record = l.records()[manifestVMA]
	record.Autostart = true
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{manifestVMA: record}})
	writeClusterStorageManifests(ctx, l.s)
	if got := sequence(); got != 2 {
		t.Fatalf("changed entry sequence %d", got)
	}

	imported := newManifestLab(t)
	vm := formerClusterVM(manifestVMB, "net-old-lan")
	vm.Sequence = 40
	imported.volumes.put(t, vmhost.SharedLVMManifest{Format: vmhost.SharedLVMManifestFormatCompact, ClusterID: "old-cluster", Repository: imported.repository(),
		Networks: []vmhost.SharedLVMManifestNetwork{{ID: "net-old-lan", Name: "LAN", Kind: "bridge", Source: "br0"}}, VMs: []vmhost.SharedLVMManifestVM{vm}})
	if result := ExecuteStorageImportVMs(ctx, imported.s, importVMsCommand(nil)); result.Status != "succeeded" {
		t.Fatalf("import = %+v", result)
	}
	if entry := imported.stored().VMs[0]; entry.Pending || entry.Sequence != 41 {
		t.Fatalf("the imported VM's entry has sequence %d", entry.Sequence)
	}
}

// When a change reached only one of a VM's LUNs, the import takes the newer entry even though
// both name the same volumes; two different entries of one sequence are refused.
func TestStorageImportTakesTheNewestEntryOfAMultiLUNVM(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		older, newer          uint64
		wantHost, wantRefusal string
	}{
		{name: "newer entry", older: 3, newer: 4, wantHost: "member-1"},
		{name: "same sequence", older: 4, newer: 4, wantRefusal: "different entries of the same sequence"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newManifestLab(t)
			ctx := context.Background()
			second := secondManifestRepository()
			l.attach(second)
			vm := multiLUNVM(l, second)
			old, moved := vm, vm
			old.Sequence, moved.Sequence = tc.older, tc.newer
			moved.Spec.HostID, moved.LastHostHostname = "member-1", "bravo"
			moved.Layout.Spec = moved.Spec
			l.volumes.put(t, multiLUNManifest(l.repo, old))
			l.volumes.put(t, multiLUNManifest(second, moved))
			if result := ExecuteStorageImportVMs(ctx, l.s, importVMsCommand(nil)); result.Status != "succeeded" {
				t.Fatalf("import = %+v", result)
			}
			if tc.wantRefusal != "" {
				if pending := l.reported().Pending; len(pending) != 1 || !strings.Contains(pending[0].Error, tc.wantRefusal) || l.host.imports != 0 {
					t.Fatalf("awaiting %+v after %d imports", pending, l.host.imports)
				}
				return
			}
			if l.host.imports != 1 || l.stored().VMs[0].Pending {
				t.Fatalf("the VM was not imported: %+v", l.stored().VMs)
			}
			if entry := l.volumes.get(t, second.Source.ISCSI.VolumeGroup).VMs[0]; entry.Pending || entry.Sequence != tc.newer+1 {
				t.Fatalf("the newer LUN's entry %+v", entry)
			}
		})
	}
}

// A snapshot create the lost cluster left pending is resolved on the import's target from shared
// storage: the guest's writes in the new overlay are kept, the VM is defined on it, and the point
// joins the rebound catalog. Its overlay is the operation's own volume, not an unrecorded one.
func TestStorageImportResolvesAPendingSnapshotCreate(t *testing.T) {
	l := newRecoveryLab(t)
	vm := recoveryVM(manifestVMA, "")
	owner := clusterVMRecord{ClusterID: "old-cluster", VMID: manifestVMA, HostID: "old-host", Epoch: 4, Spec: vm.Spec}
	intent := []byte(`{"command":{"operation_id":"snap-1","kind":"snapshot-create"}}`)
	reservation, err := clusterVMRecoveryReservationFor(owner, "snap-1", "snapshot-create", clusterBackupHash(intent), 3)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := labSnapshotDescriptor(t, owner, "snap-1")
	vm.PendingOperation = &vmhost.SharedLVMManifestPending{Reservation: reservation, Snapshot: &descriptor, Intent: intent}
	base := vm.Layout.Disks[0]
	tag := sha256.Sum256([]byte("snap-1"))
	overlay := "/dev/" + l.repo.Source.ISCSI.VolumeGroup + "/nex-" + manifestVMA + "-snap-" + hex.EncodeToString(tag[:6]) + "-vda"
	l.lvs.add(base, overlay)
	journal := recoveryCaptureJournal(t, vm.Spec, "snap-1")
	point := labPointXML("snap-1")
	l.libvirt.onResolve = func(step clusterVMMigrateStep) vmhost.OrphanSnapshotResolution {
		layout := *step.Layout
		layout.Disks, layout.DiskChains = []string{overlay}, [][]string{{overlay, base}}
		history := &protocol.ClusterVMSnapshotHistory{VMID: manifestVMA, Current: "snap-1",
			Points: []protocol.ClusterVMSnapshotHistoryItem{{ID: "snap-1", SHA256: clusterBackupHash(point)}}, Journals: []protocol.ClusterVMSnapshotHistoryItem{{ID: "snap-1", SHA256: clusterBackupHash(journal)}}}
		history.NativeSHA256 = protocol.ClusterVMSnapshotHistoryNativeSHA256(history.Current, history.Points)
		return vmhost.OrphanSnapshotResolution{Outcome: "completed", Journal: journal, Layout: layout, History: history,
			Items:    recoveryBlobs(map[string][]byte{clusterBackupHash(point): point, clusterBackupHash(journal): journal}),
			Evidence: protocol.ClusterVMRecoveryEvidence{Reservation: *step.Reservation, Outcome: "completed", JournalSHA256: clusterBackupHash(journal), Snapshot: &descriptor}}
	}
	l.attach(vm)

	l.importVMs(protocol.StorageImportVMsRequest{Placement: protocol.StorageImportManual, HostMap: map[string]string{manifestVMA: "member-1"}})
	record := l.requireImported(vm, "member-1")
	if !slices.Equal(record.Layout.Disks, []string{overlay}) || !slices.Equal(record.Layout.DiskChains[0], []string{overlay, base}) {
		t.Fatalf("the VM was defined on %v, not on the new overlay", record.Layout.DiskChains)
	}
	if len(record.Snapshots) != 1 || record.Snapshots[0].ID != "snap-1" || !slices.Equal(record.Snapshots[0].Dependencies.NetworkIDs, []string{"net-lan"}) || record.SnapshotHistory == nil {
		t.Fatalf("the resolved point is not in the rebound catalog: %+v", record)
	}
	if l.libvirt.called("member-1:resolve") != 1 || l.libvirt.called("member-1:import") != 1 {
		t.Fatalf("calls %v", l.libvirt.calls)
	}
}

// Points imported with their VM are rebound to this cluster: they can be restored here, and the VM
// can move with them.
func TestStorageImportReboundPointsRevertAndMove(t *testing.T) {
	l := newRecoveryLab(t)
	vm := recoveryVM(manifestVMA, "")
	captured := vm.Spec
	captured.NICs = []protocol.VMNIC{{NetworkID: "retired-network", Model: "virtio"}}
	captured.MediaID = "retired-iso"
	history, items := recoveryHistory(t, captured, "point-a")
	vm.Snapshots = []protocol.ClusterVMSnapshot{labSnapshotDescriptor(t, clusterVMRecord{VMID: manifestVMA, Spec: captured}, "point-a")}
	vm.SnapshotHistory, vm.SnapshotHistoryItems = &history, items
	l.attach(vm)
	l.importVMs(protocol.StorageImportVMsRequest{Placement: protocol.StorageImportManual, HostMap: map[string]string{manifestVMA: "member-1"}})
	record := l.requireImported(vm, "member-1")

	captured.ClusterID, captured.MediaID = "cluster-1", ""
	_, bundle, err := clusterVMSnapshotHistoryBundle(l.master, *record.SnapshotHistory)
	if err != nil {
		t.Fatal(err)
	}
	var journal struct {
		Command protocol.Command `json:"command"`
	}
	for _, data := range bundle {
		if json.Unmarshal(data, &journal) == nil && journal.Command.VM != nil {
			break
		}
	}
	if journal.Command.VM == nil || !sameJSON(t, *journal.Command.VM, captured) {
		t.Fatalf("the stored capture journal names %+v", journal.Command.VM)
	}
	if _, result, err := clusterVMRevertReservationFor(record, "revert-1", strings.Repeat("a", 64), 1, record.Snapshots[0], captured); err != nil ||
		result.ClusterID != "cluster-1" || !reflect.DeepEqual(result.NICs, record.Spec.NICs) || result.MediaID != record.Spec.MediaID {
		t.Fatalf("a rebound point did not preserve current attachments: %+v, %v", result, err)
	}

	move := protocol.Command{OperationID: "move-1", Kind: "cluster-migrate", Cluster: &protocol.ClusterCommand{RequestID: "request-move-1", Action: "migrate",
		Membership: protocol.ClusterMembership{MasterHostID: "master-1"}, Migrate: &protocol.ClusterVMMigrateRequest{VMID: manifestVMA, TargetHostID: "member-2"}}}
	if result := l.run(move); result.Status != "succeeded" {
		t.Fatalf("move of an imported VM with points = %+v", result)
	}
	if moved := clusterVMRecords(t, l.master)[manifestVMA]; moved.HostID != "member-2" || len(moved.Snapshots) != 1 || l.libvirt.state("member-2", manifestVMA) != "shut off" {
		t.Fatalf("moved record = %+v", moved)
	}
}

// The fence of an import whose host has since left the cluster holds nothing there any more: the
// next import releases it and places the VM again.
func TestStorageImportReleasesTheFenceOfAHostThatLeftTheCluster(t *testing.T) {
	l := newRecoveryLab(t)
	vm := recoveryVM(manifestVMA, "")
	spec := vm.Spec
	spec.NICs = []protocol.VMNIC{{NetworkID: "net-lan", Model: "virtio"}}
	spec.ClusterID, spec.HostID, spec.MediaID = "cluster-1", "member-9", ""
	writeClusterVMRecord(t, l.master, clusterVMRecord{ClusterID: "cluster-1", VMID: manifestVMA, HostID: "member-9", State: "stopped", Epoch: 1, Spec: spec,
		PendingMigration: &clusterVMPendingMigration{OperationID: clusterStorageImportOperation(vm, l.master.State.ClusterID), TargetHostID: "member-9", Stage: clusterVMMigrateImport, Next: spec}})
	l.attach(vm)
	if pending := l.pending(); len(pending) != 1 {
		t.Fatalf("the fenced VM does not wait: %+v", pending)
	}
	l.importVMs(protocol.StorageImportVMsRequest{Placement: protocol.StorageImportSpread})
	l.requireImported(vm, "master-1")
}

// A live snapshot delete the lost cluster left unfinished waits for the operator's settlement, which
// the import request carries to the target's resolve step.
func TestStorageImportSettlesAnInterruptedLiveSnapshotDelete(t *testing.T) {
	for _, outcome := range []string{protocol.SnapshotSettlePivoted, protocol.SnapshotSettleNotPivoted} {
		t.Run(outcome, func(t *testing.T) {
			l := newRecoveryLab(t)
			vm := recoveryVM(manifestVMA, "")
			history, items := recoveryHistory(t, vm.Spec, "point-a")
			point := labSnapshotDescriptor(t, clusterVMRecord{VMID: manifestVMA, Spec: vm.Spec}, "point-a")
			vm.Snapshots, vm.SnapshotHistory, vm.SnapshotHistoryItems = []protocol.ClusterVMSnapshot{point}, &history, items
			intent, err := json.Marshal(map[string]any{
				"stage":   "local-intent",
				"command": map[string]any{"kind": "snapshot-delete", "vm": map[string]any{"id": manifestVMA}},
				"snapshot_delete": map[string]any{
					"before":          map[string]any{"domain_state": "running"},
					"target_overlays": []map[string]any{{"target": "vda", "path": vm.Layout.Disks[0], "parent": vm.Layout.Disks[0] + "-parent", "merge": "active"}},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			owner := clusterVMRecord{ClusterID: "old-cluster", VMID: manifestVMA, HostID: "old-host", Epoch: 4, Spec: vm.Spec}
			reservation, err := clusterVMRecoveryReservationFor(owner, "del-1", "snapshot-delete", clusterBackupHash(intent), 3)
			if err != nil {
				t.Fatal(err)
			}
			reservation.TargetSnapshotID = "point-a"
			if reservation.TargetSnapshotSHA256, err = protocol.ClusterVMSnapshotDescriptorSHA256(point); err != nil {
				t.Fatal(err)
			}
			vm.PendingOperation = &vmhost.SharedLVMManifestPending{Reservation: reservation, Intent: intent}
			journal := []byte(`{"command":{"operation_id":"del-1","kind":"snapshot-delete"}}`)
			settled := ""
			l.libvirt.onResolve = func(step clusterVMMigrateStep) vmhost.OrphanSnapshotResolution {
				settled = step.SnapshotSettlement
				return vmhost.OrphanSnapshotResolution{Outcome: "completed", Journal: journal, Layout: *step.Layout,
					Evidence: protocol.ClusterVMRecoveryEvidence{Reservation: *step.Reservation, Outcome: "completed", JournalSHA256: clusterBackupHash(journal)}}
			}
			l.attach(vm)
			if pending := l.pending()[manifestVMA]; !pending.NeedsSnapshotSettlement {
				t.Fatalf("awaiting %+v", pending)
			}
			manual := map[string]string{manifestVMA: "member-1"}

			l.importVMs(protocol.StorageImportVMsRequest{Placement: protocol.StorageImportManual, HostMap: manual})
			if pending := l.pending()[manifestVMA]; !pending.NeedsSnapshotSettlement || !strings.Contains(pending.Error, "only the operator can tell whether it pivoted") ||
				l.libvirt.called("member-1:resolve") != 0 || len(clusterVMRecords(t, l.master)) != 0 {
				t.Fatalf("an unsettled delete was resolved: awaiting %+v, calls %v", pending, l.libvirt.calls)
			}

			l.importVMs(protocol.StorageImportVMsRequest{Placement: protocol.StorageImportManual, HostMap: manual, SnapshotSettlements: map[string]string{manifestVMA: outcome}})
			record := l.requireImported(vm, "member-1")
			if settled != outcome || len(record.Snapshots) != 0 || record.SnapshotHistory != nil {
				t.Fatalf("resolved with settlement %q into %+v", settled, record)
			}
		})
	}
}

func TestRecoveryFirmwareRepositories(t *testing.T) {
	repo := sharedClusterStorage()
	firmware := repo
	firmware.ID = "repo-firmware"
	source := *repo.Source.ISCSI
	source.VolumeGroup = "nex_1123456789abcdef0123456789abcdef"
	firmware.Source.ISCSI = &source
	record := settledManifestRecord(manifestSpec(labVMA, "cluster-1", "master-1", "net-lan"))
	for _, field := range []string{"nvram", "tpm"} {
		t.Run(field, func(t *testing.T) {
			layout := *record.Layout
			if field == "nvram" {
				layout.NVRAM = "/dev/" + source.VolumeGroup + "/nex-" + labVMA + "-nvram"
			} else {
				layout.TPM = "/dev/" + source.VolumeGroup + "/nex-" + labVMA + "-tpm"
			}
			current := record
			current.Layout = &layout
			if got := clusterVMRecordedRepositories(current, []protocol.StorageRegistration{repo, firmware}); len(got) != 2 {
				t.Fatalf("firmware repository omitted: %+v", got)
			}
			if got := clusterVMRecordedRepositories(current, []protocol.StorageRegistration{repo}); len(got) != 0 {
				t.Fatalf("missing firmware repository accepted: %+v", got)
			}
		})
	}
}

func recoveryNetworkManifests(l *manifestLab, second protocol.StorageRegistration, vm vmhost.SharedLVMManifestVM, newestFirst bool) (vmhost.SharedLVMManifest, vmhost.SharedLVMManifest) {
	first, other := multiLUNManifest(l.repo, vm), multiLUNManifest(second, vm)
	first.WrittenAt = time.Date(2026, 10, 24, 8, 0, 0, 0, time.UTC)
	other.WrittenAt = first.WrittenAt.Add(time.Hour)
	first.Networks[0].Name = "Obsolete"
	if newestFirst {
		first.WrittenAt, other.WrittenAt = other.WrittenAt, first.WrittenAt
		first.Networks, other.Networks = other.Networks, first.Networks
	}
	return first, other
}

func (l *manifestLab) requireRecoveryNetworkImported() {
	l.t.Helper()
	record, ok := l.records()[manifestVMA]
	defined := l.host.defined[manifestVMA]
	if !ok || record.Layout == nil || record.PendingMigration != nil || len(record.Spec.NICs) != 1 || record.Spec.NICs[0].NetworkID != "net-lan" ||
		len(defined.NICs) != 1 || defined.NICs[0].NetworkID != "net-lan" || l.host.adoptions != 1 {
		l.t.Fatalf("recovery adopted %d VMs, record %+v, definition %+v", l.host.adoptions, record, defined)
	}
}

func TestRecoveryNetworksUseNewestManifestAtImportEntrypoints(t *testing.T) {
	for _, automatic := range []bool{false, true} {
		for _, newestFirst := range []bool{false, true} {
			for _, collision := range []bool{false, true} {
				name := map[bool]string{false: "explicit", true: "automatic"}[automatic] + "/" +
					map[bool]string{false: "newest last", true: "newest first"}[newestFirst] + "/" +
					map[bool]string{false: "unmapped stale name", true: "stale name collision"}[collision]
				t.Run(name, func(t *testing.T) {
					l := newManifestLab(t)
					second := secondManifestRepository()
					l.attach(second)
					vm := multiLUNVM(l, second)
					first, other := recoveryNetworkManifests(l, second, vm, newestFirst)
					l.volumes.put(t, first)
					l.volumes.put(t, other)
					if collision {
						writeManagedJournal(t, filepath.Join(l.s.dir, vmhost.JournalDir), "net-obsolete-op", protocol.Command{
							OperationID: "net-obsolete-op", Kind: "network-register",
							Network: &protocol.NetworkRegistration{ID: "net-obsolete", ClusterID: "cluster-1", HostID: "master-1", Name: "Obsolete", Kind: "bridge", Source: "br1"}})
					}
					if automatic {
						writeClusterStorageManifests(context.Background(), l.s)
					} else if result := ExecuteStorageImportVMs(context.Background(), l.s, importVMsCommand(nil)); result.Status != "succeeded" {
						t.Fatalf("import = %+v", result)
					}
					l.requireRecoveryNetworkImported()
				})
			}
		}
	}
}

func TestRecoveryNetworkFreshnessSurvivesPartialAdoptionAndRestart(t *testing.T) {
	for _, newestFirst := range []bool{false, true} {
		for _, failedWrite := range []int{1, 2} {
			name := map[bool]string{false: "newest last", true: "newest first"}[newestFirst] + "/" +
				map[int]string{1: "first write fails", 2: "second write fails"}[failedWrite]
			t.Run(name, func(t *testing.T) {
				l := newManifestLab(t)
				second := secondManifestRepository()
				l.attach(second)
				vm := multiLUNVM(l, second)
				first, other := recoveryNetworkManifests(l, second, vm, newestFirst)
				l.volumes.put(t, first)
				l.volumes.put(t, other)
				extra := vm.Layout.Disks[0] + "-extra"
				l.lvs.add(extra)
				write := writeClusterStorageManifest
				attempts, failedVG := 0, ""
				writeClusterStorageManifest = func(ctx context.Context, vg string, manifest vmhost.SharedLVMManifest) error {
					attempts++
					if attempts == failedWrite {
						failedVG = vg
					}
					if vg == failedVG {
						return errors.New("the manifest volume could not be written")
					}
					return write(ctx, vg, manifest)
				}
				t.Cleanup(func() { writeClusterStorageManifest = write })
				result := ExecuteStorageImportVMs(context.Background(), l.s, importVMsCommand(nil))
				adopted := 0
				for _, original := range []vmhost.SharedLVMManifest{first, other} {
					stored := l.volumes.get(t, original.Repository.VolumeGroup)
					if stored.ClusterID == l.s.State.ClusterID {
						adopted++
						if len(stored.Networks) != 1 || stored.Networks[0].RecordedAt == nil || !stored.Networks[0].RecordedAt.Equal(original.WrittenAt) {
							t.Fatalf("partial adoption rewrote descriptor provenance: %+v", stored.Networks)
						}
					}
				}
				// The overall result reports the selected repository, not every LUN's write.
				if adopted != 1 || failedVG == "" || l.host.imports != 0 {
					t.Fatalf("partial adoption = %+v, adopted %d LUNs, failed VG %q, imports %d", result, adopted, failedVG, l.host.imports)
				}
				writeClusterStorageManifest = write
				for range 2 {
					clusterStorageManifestRuntimes.Delete(l.s.dir)
					l.s = &Store{dir: l.s.dir, State: l.s.State}
					if result := ExecuteStorageImportVMs(context.Background(), l.s, importVMsCommand(nil)); result.Status != "succeeded" {
						t.Fatalf("retry = %+v", result)
					}
					pending := l.reported().Pending
					if len(pending) != 1 || len(pending[0].Networks) != 1 || pending[0].Networks[0].Name != "LAN" ||
						pending[0].Networks[0].MappedTo != "net-lan" || !slices.Equal(pending[0].UnrecordedVolumes, []string{extra}) || l.host.imports != 0 {
						t.Fatalf("retry lost descriptor provenance: %+v after %d imports", pending, l.host.imports)
					}
				}
				if result := ExecuteStorageImportVMs(context.Background(), l.s, importRequestCommand(protocol.StorageImportVMsRequest{
					StorageID: l.repo.ID, AllowUnrecordedVolumes: []string{manifestVMA}})); result.Status != "succeeded" {
					t.Fatalf("accepted-volume import = %+v", result)
				}
				l.requireRecoveryNetworkImported()
			})
		}
	}
}

func TestRecoveryNetworkFreshnessSurvivesLaterLUNAttachment(t *testing.T) {
	for _, newestFirst := range []bool{false, true} {
		t.Run(map[bool]string{false: "newest attached later", true: "oldest attached later"}[newestFirst], func(t *testing.T) {
			l := newManifestLab(t)
			second := secondManifestRepository()
			vm := multiLUNVM(l, second)
			first, other := recoveryNetworkManifests(l, second, vm, newestFirst)
			l.volumes.put(t, first)
			writeClusterStorageManifests(context.Background(), l.s)
			if len(l.reported().Pending) != 1 || l.host.imports != 0 {
				t.Fatal("the VM did not wait for its second LUN")
			}
			clusterStorageManifestRuntimes.Delete(l.s.dir)
			l.s = &Store{dir: l.s.dir, State: l.s.State}
			l.attach(second)
			l.volumes.put(t, other)
			writeClusterStorageManifests(context.Background(), l.s)
			l.requireRecoveryNetworkImported()
		})
	}
}

func TestRecoveryAmbiguousNetworkDescriptorsRequireExplicitMap(t *testing.T) {
	for _, provenance := range []string{"equal timestamps", "unknown timestamp", "legacy adopted"} {
		for _, sameDescriptor := range []bool{false, true} {
			t.Run(provenance+"/"+map[bool]string{false: "conflicting", true: "identical"}[sameDescriptor], func(t *testing.T) {
				l := newManifestLab(t)
				second := secondManifestRepository()
				l.attach(second)
				vm := multiLUNVM(l, second)
				first, other := recoveryNetworkManifests(l, second, vm, false)
				switch provenance {
				case "equal timestamps":
					first.WrittenAt = other.WrittenAt
				case "unknown timestamp":
					first.WrittenAt = time.Time{}
				case "legacy adopted":
					first.ClusterID, other.ClusterID = l.s.State.ClusterID, l.s.State.ClusterID
					first.VMs[0].Pending, other.VMs[0].Pending = true, true
				}
				if sameDescriptor {
					first.Networks[0].Name = "LAN"
				}
				if !sameDescriptor {
					waiting := formerClusterVM(manifestVMB, "net-old-lan")
					waiting.Pending = true
					first.VMs = append(first.VMs, waiting)
					l.lvs.add(waiting.Layout.Disks...)
				}
				l.volumes.put(t, first)
				l.volumes.put(t, other)
				if result := ExecuteStorageImportVMs(context.Background(), l.s, importVMsCommand(nil)); result.Status != "succeeded" {
					t.Fatalf("initial import = %+v", result)
				}
				if sameDescriptor {
					l.requireRecoveryNetworkImported()
					return
				}
				for range 2 {
					clusterStorageManifestRuntimes.Delete(l.s.dir)
					l.s = &Store{dir: l.s.dir, State: l.s.State}
					if result := ExecuteStorageImportVMs(context.Background(), l.s, importVMsCommand(nil)); result.Status != "succeeded" {
						t.Fatalf("ambiguous retry = %+v", result)
					}
					pending := l.reported().Pending
					if len(pending) != 2 || l.host.imports != 0 {
						t.Fatalf("ambiguous network imported a VM: %+v after %d imports", pending, l.host.imports)
					}
					for _, p := range pending {
						if len(p.Networks) != 1 || p.Networks[0].MappedTo != "" {
							t.Fatalf("ambiguous network offered an automatic mapping: %+v", p.Networks)
						}
					}
				}
				if result := ExecuteStorageImportVMs(context.Background(), l.s, importRequestCommand(protocol.StorageImportVMsRequest{
					StorageID: l.repo.ID, Placement: protocol.StorageImportManual, HostMap: map[string]string{manifestVMA: l.s.State.HostID},
					NetworkMap: map[string]string{"net-old-lan": "net-lan"}})); result.Status != "succeeded" {
					t.Fatalf("explicit mapped import = %+v", result)
				}
				l.requireRecoveryNetworkImported()
				clusterStorageManifestRuntimes.Delete(l.s.dir)
				l.s = &Store{dir: l.s.dir, State: l.s.State}
				if result := ExecuteStorageImportVMs(context.Background(), l.s, importVMsCommand(nil)); result.Status != "succeeded" {
					t.Fatalf("remaining VM retry = %+v", result)
				}
				if _, imported := l.records()[manifestVMB]; imported || l.host.adoptions != 1 {
					t.Fatal("mapping one VM silently resolved another pending VM's ambiguous descriptors")
				}
			})
		}
	}
}

func TestRecoveryImportKeepsNewestDescriptorForOtherWaitingVMs(t *testing.T) {
	for _, unreadable := range []string{"none", "consumer", "authoritative"} {
		t.Run(unreadable+" LUN unreadable", func(t *testing.T) {
			l := newManifestLab(t)
			second := secondManifestRepository()
			l.attach(second)
			repos, err := clusterStorageManifestRepositories(l.s)
			if err != nil || len(repos) != 2 {
				t.Fatalf("recovery repositories = %+v, %v", repos, err)
			}
			// Put the newest descriptor on the first processed LUN, but its sole waiting
			// consumer on the second. The first must see that consumer before pruning.
			authoritative, consumer := repos[0], repos[1]
			vm := multiLUNVM(l, second)
			first, other := recoveryNetworkManifests(l, second, vm, authoritative.ID == l.repo.ID)
			waiting := formerClusterVM(manifestVMB, "net-old-lan")
			waiting.Spec.Disks[0].StorageID = consumer.ID
			waiting.Layout = manifestLayout(waiting.Spec)
			disk := consumer.Path + "/nex-" + manifestVMB + "-disk"
			waiting.Layout.Disks, waiting.Layout.DiskChains = []string{disk}, [][]string{{disk}}
			waiting.Repositories = []vmhost.SharedLVMManifestRepository{clusterStorageManifestRepository(consumer)}
			if consumer.ID == l.repo.ID {
				first.VMs = append(first.VMs, waiting)
			} else {
				other.VMs = append(other.VMs, waiting)
			}
			l.lvs.add(waiting.Layout.Disks...)
			l.volumes.put(t, first)
			l.volumes.put(t, other)
			writeManagedJournal(t, filepath.Join(l.s.dir, vmhost.JournalDir), "net-obsolete-op", protocol.Command{
				OperationID: "net-obsolete-op", Kind: "network-register",
				Network: &protocol.NetworkRegistration{ID: "net-obsolete", ClusterID: "cluster-1", HostID: "master-1", Name: "Obsolete", Kind: "bridge", Source: "br1"}})
			if result := ExecuteStorageImportVMs(context.Background(), l.s, importRequestCommand(protocol.StorageImportVMsRequest{
				StorageID: l.repo.ID, Placement: protocol.StorageImportManual, HostMap: map[string]string{manifestVMA: l.s.State.HostID},
				NetworkMap: map[string]string{"net-old-lan": "net-lan"}})); result.Status != "succeeded" {
				t.Fatalf("manual mapped import = %+v", result)
			}
			l.requireRecoveryNetworkImported()
			if _, imported := l.records()[manifestVMB]; imported {
				t.Fatal("manual import included the omitted VM")
			}
			clusterStorageManifestRuntimes.Delete(l.s.dir)
			l.s = &Store{dir: l.s.dir, State: l.s.State}
			if unreadable != "none" {
				blocked, selected := consumer, authoritative
				if unreadable == "authoritative" {
					blocked, selected = authoritative, consumer
				}
				read := readClusterStorageManifest
				readClusterStorageManifest = func(ctx context.Context, vg string) (*vmhost.SharedLVMManifest, error) {
					if vg == blocked.Source.ISCSI.VolumeGroup {
						return nil, errors.New("the recovery manifest could not be read")
					}
					return read(ctx, vg)
				}
				t.Cleanup(func() { readClusterStorageManifest = read })
				if result := ExecuteStorageImportVMs(context.Background(), l.s, importRequestCommand(protocol.StorageImportVMsRequest{StorageID: selected.ID})); result.Status != "succeeded" {
					t.Fatalf("import with another LUN unreadable = %+v", result)
				}
				stored := l.volumes.get(t, authoritative.Source.ISCSI.VolumeGroup)
				i := slices.IndexFunc(stored.Networks, func(n vmhost.SharedLVMManifestNetwork) bool { return n.ID == "net-old-lan" })
				if i < 0 || stored.Networks[i].Name != "LAN" || l.host.adoptions != 1 {
					t.Fatalf("an unread LUN lost the authoritative descriptor or used the stale name: %+v", stored.Networks)
				}
				if unreadable == "authoritative" {
					report := ClusterStorageRecoveryManifests(l.s, []protocol.StorageRegistration{consumer})[0].RecoveryManifest
					if report == nil || len(report.Pending) != 1 || len(report.Pending[0].Networks) != 1 || report.Pending[0].Networks[0].MappedTo != "" {
						t.Fatalf("an unread authority allowed a guessed network map: %+v", report)
					}
					if result := ExecuteStorageImportVMs(context.Background(), l.s, importRequestCommand(protocol.StorageImportVMsRequest{
						StorageID: consumer.ID, NetworkMap: map[string]string{"net-old-lan": "net-lan"}})); result.Status != "succeeded" {
						t.Fatalf("explicit map with unread authority = %+v", result)
					}
					if _, imported := l.records()[manifestVMB]; !imported || l.host.adoptions != 2 {
						t.Fatal("an explicit map could not resolve an unread network authority")
					}
				}
				readClusterStorageManifest = read
				clusterStorageManifestRuntimes.Delete(l.s.dir)
				l.s = &Store{dir: l.s.dir, State: l.s.State}
			}
			// Call the explicit entrypoint directly after restart, without the automatic
			// worker's preload pass. The stale name collides with a real current network.
			if result := ExecuteStorageImportVMs(context.Background(), l.s, importRequestCommand(protocol.StorageImportVMsRequest{StorageID: consumer.ID})); result.Status != "succeeded" {
				t.Fatalf("remaining VM import = %+v", result)
			}
			record, ok := l.records()[manifestVMB]
			defined := l.host.defined[manifestVMB]
			if !ok || record.Layout == nil || len(record.Spec.NICs) != 1 || record.Spec.NICs[0].NetworkID != "net-lan" ||
				len(defined.NICs) != 1 || defined.NICs[0].NetworkID != "net-lan" || l.host.adoptions != 2 {
				t.Fatalf("cold explicit import lost the newer descriptor: record %+v, definition %+v after %d definitions", record, defined, l.host.adoptions)
			}
		})
	}
}

func TestRecoveryMemberOnlyNetwork(t *testing.T) {
	l := newRecoveryLab(t)
	clusterVMMu.Lock()
	state, err := loadClusterVMs(l.master)
	if err == nil {
		inv := state.Inventory["member-1"]
		inv.Networks = []protocol.NetworkRegistration{{ID: "member-network", Name: "Member LAN", ClusterID: "cluster-1", HostID: "member-1", Kind: "bridge", Source: "br1"}}
		state.Inventory["member-1"] = inv
		err = saveClusterVMs(l.master, state)
	}
	clusterVMMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	networks, err := clusterStorageManifestNetworks(l.master)
	if err != nil {
		t.Fatal(err)
	}
	if got := clusterNetworkNamed(networks, "Member LAN"); got != "member-network" {
		t.Fatalf("member-only mapping = %q", got)
	}
	clusterVMMu.Lock()
	state, err = loadClusterVMs(l.master)
	if err == nil {
		inv := state.Inventory["member-1"]
		inv.Generation++
		state.Inventory["member-1"] = inv
		err = saveClusterVMs(l.master, state)
	}
	clusterVMMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	networks, err = clusterStorageManifestNetworks(l.master)
	if err != nil {
		t.Fatal(err)
	}
	if got := clusterNetworkNamed(networks, "Member LAN"); got != "" {
		t.Fatalf("stale member mapping = %q", got)
	}
}

func TestRecoveryMemberOnlyNetworkImport(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		t.Run(map[bool]string{false: "same-name", true: "explicit"}[explicit], func(t *testing.T) {
			l := newRecoveryLab(t)
			clusterVMMu.Lock()
			state, err := loadClusterVMs(l.master)
			if err == nil {
				inv := state.Inventory["member-1"]
				inv.Networks = []protocol.NetworkRegistration{{ID: "member-network", Name: "Recovered LAN", ClusterID: "cluster-1", HostID: "member-1", Kind: "bridge", Source: "br1"}}
				state.Inventory["member-1"] = inv
				err = saveClusterVMs(l.master, state)
			}
			clusterVMMu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			vm := recoveryVM(manifestVMA, "bravo")
			l.attach(vm)
			runtime := clusterStorageManifestRuntimeFor(l.master)
			copy, _ := runtime.copy(l.repo.ID)
			copy.Networks[0].Name = "Recovered LAN"
			request := protocol.StorageImportVMsRequest{Placement: protocol.StorageImportManual, HostMap: map[string]string{manifestVMA: "member-1"}}
			if explicit {
				request.NetworkMap = map[string]string{"net-old-lan": "member-network"}
			}
			l.importVMs(request)
			record := l.requireImported(vm, "member-1")
			if record.Spec.NICs[0].NetworkID != "member-network" {
				t.Fatalf("network = %+v", record.Spec.NICs)
			}
		})
	}
}

func TestRecoveryNetworkInventoryRejectsForeignScope(t *testing.T) {
	l := newRecoveryLab(t)
	membership, err := Membership(l.master)
	if err != nil {
		t.Fatal(err)
	}
	for _, foreign := range []string{"host", "cluster"} {
		network := protocol.NetworkRegistration{ID: "net-foreign", Name: "LAN", ClusterID: membership.ClusterID, HostID: "member-1", Kind: "bridge", Source: "br0"}
		if foreign == "host" {
			network.HostID = "master-1"
		} else {
			network.ClusterID = "foreign-cluster"
		}
		if err := recordClusterVMInventory(l.master, membership, clusterVMInventory{HostID: "member-1", Generation: membership.Generation, Networks: []protocol.NetworkRegistration{network}}); err == nil {
			t.Fatalf("accepted foreign %s", foreign)
		}
	}
}

func TestRecoveryNetworkInventorySizeFallback(t *testing.T) {
	inv := clusterVMInventory{HostID: "member-1", RecoveryVMID: manifestVMA, Networks: []protocol.NetworkRegistration{{Name: strings.Repeat("n", protocol.ClusterReplicaLimit)}}}
	body, err := marshalClusterVMInventory(inv)
	if err != nil {
		t.Fatal(err)
	}
	var got clusterVMInventory
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Networks) != 0 || got.HostID != inv.HostID || got.RecoveryVMID != inv.RecoveryVMID {
		t.Fatalf("lost required facts or retained optional networks: %+v", got)
	}
}

func TestRecoveryMemberNetworkObservationRequired(t *testing.T) {
	for _, stale := range []bool{false, true} {
		t.Run(map[bool]string{false: "older-core", true: "stale"}[stale], func(t *testing.T) {
			l := newRecoveryLab(t)
			clusterVMMu.Lock()
			state, err := loadClusterVMs(l.master)
			if err == nil {
				inv := state.Inventory["member-1"]
				if stale {
					inv.ObservedAt = time.Now().Add(-2 * clusterStorageManifestInterval)
				} else {
					inv.Networks = nil
				}
				state.Inventory["member-1"] = inv
				err = saveClusterVMs(l.master, state)
			}
			clusterVMMu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			vm := recoveryVM(manifestVMA, "bravo")
			l.attach(vm)
			l.importVMs(protocol.StorageImportVMsRequest{Placement: protocol.StorageImportManual, HostMap: map[string]string{manifestVMA: "member-1"}})
			if _, exists := clusterVMRecords(t, l.master)[manifestVMA]; exists {
				t.Fatal("imported without a current member network observation")
			}
			if l.pending()[manifestVMA].VMID == "" {
				t.Fatal("VM no longer waits")
			}
		})
	}
}

func TestRecoveryNetworkMappingKeepsUnresolvedSourceAndResultRequirements(t *testing.T) {
	vm := recoveryVM(manifestVMA, "")
	point := protocol.ClusterVMSnapshot{Dependencies: &protocol.ClusterVMSnapshotDependencies{NetworkIDs: []string{"old-source"}}}
	vm.Snapshots = []protocol.ClusterVMSnapshot{point}
	run := clusterStorageImport{request: protocol.StorageImportVMsRequest{
		NetworkMap: map[string]string{"net-old-lan": "net-lan"},
	}}
	if mapping, ok := run.mapping(vm); !ok || len(mapping) != 1 {
		t.Fatalf("settled history required an old network: %v, %v", mapping, ok)
	}
	result := vm.Spec
	result.NICs = []protocol.VMNIC{{NetworkID: "reserved-result", Model: "virtio"}}
	vm.PendingOperation = &vmhost.SharedLVMManifestPending{ResultSpec: &result, Snapshot: &point}
	if _, ok := run.mapping(vm); ok {
		t.Fatal("unresolved source and result networks were ignored")
	}
	run.request.NetworkMap["old-source"] = "net-lan"
	if _, ok := run.mapping(vm); ok {
		t.Fatal("unresolved result network was ignored")
	}
	run.request.NetworkMap["reserved-result"] = "net-lan"
	if mapping, ok := run.mapping(vm); !ok || len(mapping) != 3 {
		t.Fatalf("fully mapped unresolved work could not import: %v, %v", mapping, ok)
	}
	delete(run.request.NetworkMap, "net-old-lan")
	if _, ok := run.mapping(vm); ok {
		t.Fatal("unresolved mapping bypassed the current VM's network")
	}
}
