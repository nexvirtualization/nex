// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const (
	volumesOwnedVM    = "11111111-1111-4111-8111-111111111111"
	volumesCloneVM    = "22222222-2222-4222-8222-222222222222"
	volumesRetainedVM = "33333333-3333-4333-8333-333333333333"
	volumesBusyVM     = "44444444-4444-4444-8444-444444444444"
	volumesManifestVM = "55555555-5555-4555-8555-555555555555"
	volumesUnknownVM  = "66666666-6666-4666-8666-666666666666"
	volumesReportedVM = "77777777-7777-4777-8777-777777777777"
	volumesArrivingVM = "88888888-8888-4888-8888-888888888888"
)

func TestClassifySharedVolumes(t *testing.T) {
	vms := clusterVMState{VMs: map[string]clusterVMRecord{
		volumesOwnedVM: {VMID: volumesOwnedVM, HostID: "member-1", Spec: protocol.VMCreateSpec{ID: volumesOwnedVM, Name: "web"}},
	}, Inventory: map[string]clusterVMInventory{
		// A host has reported this VM, but the master has not seeded its owner record yet.
		"member-2": {HostID: "member-2", VMs: []protocol.VMCreateSpec{{ID: volumesReportedVM, Name: "cache"}}},
	}}
	manifest := &vmhost.SharedLVMManifest{VMs: []vmhost.SharedLVMManifestVM{{Spec: protocol.VMCreateSpec{ID: volumesManifestVM, Name: "db"}}}}
	// The VMs of a clone's claim, two reserved restores and an incoming cross-site move.
	held := func() map[string]bool {
		return map[string]bool{volumesCloneVM: true, volumesRetainedVM: true, volumesBusyVM: true, volumesArrivingVM: true}
	}
	volumes := []vmhost.SharedLVMVolume{
		{Name: "nex-" + volumesOwnedVM + "-disk0", Size: 10, VMID: volumesOwnedVM, Kind: "disk"},
		{Name: "nex-" + volumesCloneVM + "-disk0", VMID: volumesCloneVM},
		{Name: "nex-" + volumesRetainedVM + "-disk0", VMID: volumesRetainedVM},
		{Name: "nex-" + volumesBusyVM + "-disk0", VMID: volumesBusyVM},
		{Name: "nex-" + volumesArrivingVM + "-disk0", VMID: volumesArrivingVM},
		{Name: "nex-" + volumesManifestVM + "-nvram", VMID: volumesManifestVM},
		{Name: "nex-" + volumesUnknownVM + "-disk0", Size: 20, VMID: volumesUnknownVM},
		{Name: "nex-" + volumesUnknownVM + "-disk1", VMID: volumesUnknownVM, ActiveLocal: true},
		{Name: "old_data", Size: 30},
		{Name: "nex_manifest"},
		{Name: "lvmlock"},
		{Name: "nex-" + volumesReportedVM + "-disk0", VMID: volumesReportedVM},
	}
	type want struct {
		owner, vmName, hostID string
		deletable             bool
	}
	check := func(got []protocol.StorageVolume, wants []want) {
		t.Helper()
		if len(got) != len(wants) {
			t.Fatalf("got %d volumes, want %d: %+v", len(got), len(wants), got)
		}
		for i, w := range wants {
			g := got[i]
			if g.Name != volumes[i].Name || g.Size != volumes[i].Size || g.VMID != volumes[i].VMID || g.ActiveLocal != volumes[i].ActiveLocal || g.Kind != volumes[i].Kind {
				t.Errorf("%s: volume facts not carried: %+v", volumes[i].Name, g)
			}
			if g.Owner != w.owner || g.VMName != w.vmName || g.HostID != w.hostID || g.Deletable != w.deletable {
				t.Errorf("%s: got %+v, want %+v", g.Name, g, w)
			}
			if !g.Deletable && g.Reason == "" {
				t.Errorf("%s: refused without a reason", g.Name)
			}
		}
	}
	got := classifySharedVolumes(volumes, vms, held(), manifest, nil, "")
	check(got, []want{
		{"vm", "web", "member-1", false},
		{"operation", "", "", false},
		{"operation", "", "", false},
		{"operation", "", "", false},
		{"operation", "", "", false},
		{"awaiting_import", "db", "", false},
		{"none", "", "", true},
		{"none", "", "", false},
		{"foreign", "", "", true},
		{"metadata", "", "", false},
		{"metadata", "", "", false},
		{"vm", "cache", "member-2", false},
	})
	if got[7].Reason != "active on the cluster master" || got[1].Reason != "an unfinished clone, restore, replacement or incoming move uses this volume" ||
		got[5].Reason != "this VM can be imported from the recovery record" || got[9].Reason != "Nex recovery metadata" ||
		got[10].Reason != "the volume group's lock leases" {
		t.Errorf("reasons: %+v", got)
	}

	// Without the recovery record no Nex volume can be proven unowned; a foreign one still can.
	got = classifySharedVolumes(volumes, vms, held(), nil, errors.New("unreadable"), "")
	if got[5].Owner != "none" || got[5].Deletable || got[5].Reason != "the recovery record cannot be read" ||
		got[6].Deletable || got[6].Reason != "the recovery record cannot be read" || !got[8].Deletable {
		t.Errorf("unreadable manifest: %+v", got)
	}

	// While a member is not answering, nothing is deletable: its VMs may be newer than its report.
	got = classifySharedVolumes(volumes, vms, held(), manifest, nil, "cluster member node2 is not answering")
	for _, i := range []int{6, 8} {
		if got[i].Deletable || got[i].Reason != "cluster member node2 is not answering" {
			t.Errorf("silent member: %+v", got[i])
		}
	}
}

func TestUnansweredMember(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	peer := clusterPeerState{Membership: protocol.ClusterMembership{MasterHostID: "master-1", Members: []protocol.ClusterMember{
		{HostID: "master-1", Status: "ready"}, {HostID: "member-1", Hostname: "node1", Status: "ready"}, {HostID: "member-2", Status: "ready"},
		{HostID: "joining", Status: "joining"}}}}
	if got := unansweredMember(s, peer, clusterVMState{}); got != "" {
		t.Fatalf("every member answers: %q", got)
	}
	peer.SilentSince = map[string]clusterMemberSilence{"member-1": {Since: time.Now()}, "joining": {Since: time.Now()}, "master-1": {Since: time.Now()}}
	if got := unansweredMember(s, peer, clusterVMState{}); got != "node1" {
		t.Fatalf("silent member: %q", got)
	}
	if got := unansweredMember(s, peer, clusterVMState{PoweredOff: map[string]time.Time{"member-1": time.Now()}}); got != "" {
		t.Fatalf("a member confirmed powered off holds nothing: %q", got)
	}
	// A confirmation the member's answer invalidated, though clearing its record failed, no longer excuses it.
	clusterVMMu.Lock()
	observeClusterHostLivenessLocked(s, "member-1")
	clusterVMMu.Unlock()
	if got := unansweredMember(s, peer, clusterVMState{PoweredOff: map[string]time.Time{"member-1": time.Now()}}); got != "node1" {
		t.Fatalf("an invalidated power-off confirmation: %q", got)
	}
	peer.SilentSince = nil
	peer.Membership.Members[2].ReplicaAckExcluded = true
	if got := unansweredMember(s, peer, clusterVMState{}); got != "member-2" {
		t.Fatalf("a member whose report is behind: %q", got)
	}
}

func TestStorageVolumesRequest(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := saveClusterPeer(s, clusterPeerState{Membership: protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "master-1", Generation: 1,
		Members: []protocol.ClusterMember{{HostID: "master-1", Status: "ready"}}}}); err != nil {
		t.Fatal(err)
	}
	const vg = "nex_0123456789abcdef0123456789abcdef"
	storage := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", Kind: protocol.StorageKindISCSI,
		Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: vg}}}
	unowned, other := "nex-"+volumesUnknownVM+"-disk0", "nex-"+volumesOwnedVM+"-disk0"
	volumes := []vmhost.SharedLVMVolume{{Name: unowned, Size: 20, VMID: volumesUnknownVM}, {Name: other, Size: 10, VMID: volumesOwnedVM}}
	var removed []string
	listed := 0
	removeAbsent := false
	var removeErr error
	var duringManifestRead func()
	oldList, oldRemove, oldManifest := listSharedLVMVolumeDetails, removeSharedLVMVolume, readClusterStorageManifest
	t.Cleanup(func() {
		listSharedLVMVolumeDetails, removeSharedLVMVolume, readClusterStorageManifest = oldList, oldRemove, oldManifest
	})
	listSharedLVMVolumeDetails = func(_ context.Context, got protocol.StorageRegistration) ([]vmhost.SharedLVMVolume, protocol.StorageVolumeGroup, error) {
		if got.ID != storage.ID {
			t.Errorf("listed %s", got.ID)
		}
		listed++
		return volumes, protocol.StorageVolumeGroup{Size: 100, Free: 70}, nil
	}
	removeSharedLVMVolume = func(_ context.Context, _ protocol.StorageRegistration, name string) (bool, error) {
		// The verdict and the master's authority both hold until lvremove has run.
		for lock, mu := range map[string]*sync.Mutex{"cluster VM": &clusterVMMu, "cluster peer": &clusterPeerMu} {
			if mu.TryLock() {
				mu.Unlock()
				t.Errorf("removed %s without the %s lock", name, lock)
			}
		}
		removed = append(removed, name)
		return removeAbsent, removeErr
	}
	readClusterStorageManifest = func(_ context.Context, got string) (*vmhost.SharedLVMManifest, error) {
		if got != vg {
			t.Errorf("manifest of %s", got)
		}
		if duringManifestRead != nil {
			duringManifestRead()
		}
		return nil, nil
	}
	run := func(action, name string) (protocol.StorageFilesResult, error) {
		return executeStorageVolumes(context.Background(), s, storage, protocol.StorageFilesRequest{StorageID: storage.ID, Action: action, Path: name, Confirm: name})
	}

	// A master that has no cluster VM inventory cannot prove any volume unowned.
	if _, err := run("volumes", ""); err == nil {
		t.Fatal("listed without a cluster VM inventory")
	}
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{}}); err != nil {
		t.Fatal(err)
	}

	list, err := run("volumes", "")
	if err != nil || len(list.Volumes) != 2 || list.VolumeGroup == nil || *list.VolumeGroup != (protocol.StorageVolumeGroup{Size: 100, Free: 70}) ||
		list.Volumes[0].Owner != "none" || !list.Volumes[0].Deletable {
		t.Fatalf("list: %+v %v", list, err)
	}
	if len(removed) != 0 {
		t.Fatalf("listing removed %v", removed)
	}

	// The removal lists the volume group itself; the verdict needs only the name.
	listed = 0
	result, err := run("delete-volume", unowned)
	if err != nil || result.Status != "succeeded" || len(removed) != 1 || removed[0] != unowned || listed != 0 {
		t.Fatalf("delete: %+v %v %v, listed %d times", result, err, removed, listed)
	}
	removeAbsent = true
	if result, err = run("delete-volume", unowned); err != nil || result.Status != "absent" {
		t.Fatalf("repeated delete: %+v %v", result, err)
	}
	removeAbsent, removed = false, nil

	// The verdict is taken again at deletion, so a VM recorded after the listing keeps its disk.
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{volumesOwnedVM: {ClusterID: "cluster-1", VMID: volumesOwnedVM, HostID: "master-1",
		State: "stopped", Spec: protocol.VMCreateSpec{ID: volumesOwnedVM, ClusterID: "cluster-1", HostID: "master-1", Name: "web"}}}}); err != nil {
		t.Fatal(err)
	}
	if _, err = run("delete-volume", other); err == nil || !strings.Contains(err.Error(), "owned by VM") || len(removed) != 0 {
		t.Fatalf("owned volume delete: %v %v", err, removed)
	}

	// A VM a host reports keeps its disk before the master seeds its owner record.
	reported := "nex-" + volumesReportedVM + "-disk0"
	volumes = append(volumes, vmhost.SharedLVMVolume{Name: reported, VMID: volumesReportedVM})
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{
		"master-1": {HostID: "master-1", Generation: 1, VMs: []protocol.VMCreateSpec{{ID: volumesReportedVM, ClusterID: "cluster-1", HostID: "master-1", Name: "cache"}}}}}); err != nil {
		t.Fatal(err)
	}
	if _, err = run("delete-volume", reported); err == nil || !strings.Contains(err.Error(), "owned by VM cache") || len(removed) != 0 {
		t.Fatalf("reported VM volume delete: %v %v", err, removed)
	}

	// A restore that has reserved its run, and a move arriving from another cluster, write volumes
	// before their VM is recorded.
	restoring, arriving := "nex-"+volumesBusyVM+"-disk0", "nex-"+volumesArrivingVM+"-disk0-layer1"
	volumes = append(volumes, vmhost.SharedLVMVolume{Name: restoring, VMID: volumesBusyVM}, vmhost.SharedLVMVolume{Name: arriving, VMID: volumesArrivingVM})
	if err := saveClusterBackupRun(s, protocol.BackupRun{OperationID: "restore-1", Kind: protocol.BackupKindRestoreNew, ClusterID: "cluster-1", RepositoryID: "backups-1",
		NewVMID: volumesBusyVM, HostID: "master-1", Stage: "reserved", Status: "pending", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := saveCrossSiteIncomingLocked(s, crossSiteIncomingState{Transfers: map[string]crossSiteIncoming{
		"transfer-1": {TransferID: "transfer-1", VMID: volumesArrivingVM, Stage: crossSiteCommitting}}}); err != nil {
		t.Fatal(err)
	}
	// The request runs beside the agent's main loop, which alone owns the in-memory journal.
	journalWritten := make(chan struct{})
	go func() { s.State.Journal["main-loop"] = JournalEntry{}; close(journalWritten) }()
	for _, name := range []string{restoring, arriving} {
		if _, err = run("delete-volume", name); err == nil || !strings.Contains(err.Error(), "an unfinished") || len(removed) != 0 {
			t.Fatalf("%s delete: %v %v", name, err, removed)
		}
	}
	<-journalWritten
	// Without the record of incoming moves no Nex volume can be proven unowned.
	if err := os.WriteFile(crossSiteIncomingFile(s), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = run("volumes", ""); err == nil {
		t.Fatal("listed with an unreadable record of incoming moves")
	}
	if err := os.Remove(crossSiteIncomingFile(s)); err != nil {
		t.Fatal(err)
	}

	// A member that stops answering may hold a VM newer than its report: deletion waits for it.
	peerWith := func(silent bool) {
		state := clusterPeerState{Membership: protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "master-1", Generation: 1,
			Members: []protocol.ClusterMember{{HostID: "master-1", Status: "ready"}, {HostID: "member-1", Hostname: "node1", Status: "ready"}}}}
		if silent {
			state.SilentSince = map[string]clusterMemberSilence{"member-1": {Since: time.Now(), Last: time.Now()}}
		}
		if err := saveClusterPeer(s, state); err != nil {
			t.Fatal(err)
		}
	}
	peerWith(true)
	if list, err = run("volumes", ""); err != nil || list.Volumes[0].Deletable || list.Volumes[0].Reason != "cluster member node1 is not answering" {
		t.Fatalf("list with a silent member: %+v %v", list, err)
	}
	if _, err = run("delete-volume", unowned); err == nil || !strings.Contains(err.Error(), "cluster member node1 is not answering") || len(removed) != 0 {
		t.Fatalf("delete with a silent member: %v %v", err, removed)
	}
	// A member that answers again may be writing a clone the master does not know yet.
	peerWith(false)
	if _, err = run("delete-volume", unowned); err == nil || !strings.Contains(err.Error(), "host node1 has not reported its VMs yet") || len(removed) != 0 {
		t.Fatalf("delete before a member's report: %v %v", err, removed)
	}
	startTestCore(t, s, "member-1")
	vms := clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{"member-1": {HostID: "member-1", Generation: 1, CloneVMs: []string{volumesUnknownVM}}}}
	if err := saveClusterVMs(s, vms); err != nil {
		t.Fatal(err)
	}
	if _, err = run("delete-volume", unowned); err == nil || !strings.Contains(err.Error(), "an unfinished clone") || len(removed) != 0 {
		t.Fatalf("delete of a volume a member's clone writes: %v %v", err, removed)
	}
	vms.Inventory = reportedInventory("member-1")
	if err := saveClusterVMs(s, vms); err != nil {
		t.Fatal(err)
	}

	removeErr = vmhost.ErrSharedLVMVolumeActiveElsewhere
	if _, err = run("delete-volume", unowned); err == nil || err.Error() != vmhost.ErrSharedLVMVolumeActiveElsewhere.Error() {
		t.Fatalf("active elsewhere: %v", err)
	}
	removeErr, removed = nil, nil

	// Authority handed to another host after the first check is caught before lvremove.
	handOff := func() {
		if err := saveClusterPeer(s, clusterPeerState{Membership: protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "other-master", Generation: 2,
			Members: []protocol.ClusterMember{{HostID: "other-master", Status: "ready"}, {HostID: "master-1", Status: "ready"}}}}); err != nil {
			t.Fatal(err)
		}
	}
	duringManifestRead = handOff
	if _, err = run("delete-volume", unowned); err == nil || !strings.Contains(err.Error(), "volume operations require the cluster master") || len(removed) != 0 {
		t.Fatalf("delete across a handoff: %v %v", err, removed)
	}
	duringManifestRead = nil
	for _, action := range []string{"volumes", "delete-volume"} {
		name := ""
		if action == "delete-volume" {
			name = unowned
		}
		if _, err = run(action, name); err == nil || !strings.Contains(err.Error(), "volume operations require the cluster master") {
			t.Fatalf("%s on a member: %v", action, err)
		}
	}

	nfs := protocol.StorageRegistration{ID: "repo-2", ClusterID: "cluster-1", Kind: protocol.StorageKindNFS}
	if _, err = executeStorageVolumes(context.Background(), s, nfs, protocol.StorageFilesRequest{StorageID: nfs.ID, Action: "volumes"}); err == nil ||
		!strings.Contains(err.Error(), "only shared iSCSI storage has volumes") {
		t.Fatalf("NFS volumes: %v", err)
	}
	if len(removed) != 0 {
		t.Fatalf("refused requests removed %v", removed)
	}
}
