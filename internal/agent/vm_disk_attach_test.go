// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"fmt"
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

func seedAgentStorageAndVM(t *testing.T, s *Store, storage protocol.StorageRegistration, vm protocol.VMCreateSpec, disks []string) {
	t.Helper()
	managedDir := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(managedDir, 0700); err != nil {
		t.Fatal(err)
	}
	writeJournal := func(opID string, entry map[string]any) {
		b, err := json.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(managedDir, opID+".json"), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeJournal("seed-storage-"+storage.ID, map[string]any{
		"command":         protocol.Command{OperationID: "seed-storage-" + storage.ID, Kind: "storage-register", Storage: &storage},
		"applied_storage": &storage,
		"result":          protocol.Result{OperationID: "seed-storage-" + storage.ID, Status: "succeeded", ObservedAt: time.Now().UTC()},
		"stage":           "registered",
	})
	if vm.ID != "" {
		targets := make([]string, len(disks))
		chains := make([][]string, len(disks))
		for i, d := range disks {
			targets[i] = "vd" + string(rune('a'+i))
			chains[i] = []string{d}
		}
		writeJournal("seed-vm-"+vm.ID[:8], map[string]any{
			"command":        protocol.Command{OperationID: "seed-vm-" + vm.ID[:8], Kind: "vm-create", VM: &vm},
			"result":         protocol.Result{OperationID: "seed-vm-" + vm.ID[:8], Status: "succeeded", ObservedAt: time.Now().UTC()},
			"stage":          "defined",
			"disks":          disks,
			"disk_chains":    chains,
			"targets":        targets,
			"media_target":   "sda",
			"drivers_target": "sdb",
		})
	}
}

func TestClusterVMDiskCommandTranslationAndOutcomeKind(t *testing.T) {
	const vmID = "11111111-1111-4111-8111-111111111111"
	const detachedID = "0123456789abcdef"

	s := peerStore(t, "host-1", "cluster-1")
	repoDir := t.TempDir()
	localRepo := protocol.StorageRegistration{ID: "repo-local", ClusterID: "cluster-1", HostID: "host-1", Name: "Local", Path: repoDir, Kind: protocol.StorageKindLocal}
	vm := protocol.VMCreateSpec{
		ID: vmID, ClusterID: "cluster-1", HostID: "host-1", Name: "vm1", GuestOS: "linux",
		CPU: protocol.VMCPU{Count: 2, Model: "host-model"}, Memory: protocol.VMMemory{Mode: "maximum", SizeMiB: 1024},
		Disks: []protocol.VMDisk{
			{StorageID: localRepo.ID, Name: "os", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 1},
			{StorageID: localRepo.ID, Name: "data", SizeGiB: 20, Bus: "virtio", Thin: true, BootOrder: 0},
		},
		Boot: protocol.VMBoot{Firmware: "bios", Machine: "q35"},
	}
	seedAgentStorageAndVM(t, s, localRepo, vm, []string{
		filepath.Join(repoDir, "nex/vms", vmID, "disk-0.qcow2"),
		filepath.Join(repoDir, "nex/vms", vmID, "disk-1.qcow2"),
	})

	rev := vm.Revision
	migration := protocol.Command{Kind: "vm-disk-migrate", OperationID: "migrate-boot", DiskDetach: &protocol.VMDiskDetachRequest{VMID: vmID, ClusterID: vm.ClusterID, HostID: vm.HostID, DiskName: "os", DetachedID: detachedID, ExpectedRevision: &rev, DestinationStorageID: "repo-shared"}}
	update, err := ClusterVMDiskCommand(t.Context(), s, migration)
	if err != nil || update.VM == nil || update.VM.Disks[0].StorageID != "repo-shared" || update.VM.Disks[0].BootOrder != 1 || update.VM.Disks[1] != vm.Disks[1] {
		t.Fatalf("migration changed other disk settings: %+v %v", update, err)
	}
	migration.Kind = "vm-disk-detach"
	if _, err := ClusterVMDiskCommand(t.Context(), s, migration); err == nil {
		t.Fatal("ordinary detach accepted a migration destination")
	}
	rev0 := 0
	detachCmd := protocol.Command{
		OperationID: "op-detach-local",
		Kind:        "vm-disk-detach",
		DiskDetach: &protocol.VMDiskDetachRequest{
			VMID: vmID, ClusterID: "cluster-1", HostID: "host-1",
			DiskName: "data", DetachedID: detachedID, ExpectedRevision: &rev0,
		},
	}
	translated, err := ClusterVMDiskCommand(context.Background(), s, detachCmd)
	if err != nil {
		t.Fatalf("ClusterVMDiskCommand detach failed: %v", err)
	}
	if translated.Kind != "vm-update" || translated.OperationID != detachCmd.OperationID || translated.DiskDetach == nil || translated.VM == nil || translated.VM.Revision != 1 || len(translated.VM.Disks) != 1 {
		t.Fatalf("unexpected translated detach: %+v", translated)
	}
	// The operation still needs the detached disk's repository even though nextSpec.Disks omits it.
	ids := clusterStorageCommandIDs(context.Background(), s, translated, true)
	if !slices.Contains(ids, localRepo.ID) {
		t.Fatalf("clusterStorageCommandIDs omitted detached disk repository: %v", ids)
	}

	badBoot := detachCmd
	badBoot.OperationID = "op-detach-boot"
	badBoot.DiskDetach = &protocol.VMDiskDetachRequest{
		VMID: vmID, ClusterID: "cluster-1", HostID: "host-1", DiskName: "os", DetachedID: detachedID,
	}
	if _, err := ClusterVMDiskCommand(context.Background(), s, badBoot); err == nil || err.Error() != "assign a boot order to another disk or the install media before detaching this disk" {
		t.Fatalf("expected exact boot-order refusal, got: %v", err)
	}

	// Attached disks default to thin provisioning except on shared LVM.
	prevInspect := inspectDetachedDiskForStorage
	t.Cleanup(func() { inspectDetachedDiskForStorage = prevInspect })
	inspectDetachedDiskForStorage = func(_ context.Context, st protocol.StorageRegistration, id, srcID string) (vmhost.DetachedDiskInspection, error) {
		return vmhost.DetachedDiskInspection{
			Path:    vmhost.DetachedDiskFilePath(st.Path, id),
			SizeGiB: 30,
			Thin:    !protocol.IsSharedLVM(st),
		}, nil
	}
	attachCmd := protocol.Command{
		OperationID: "op-attach-local",
		Kind:        "vm-disk-attach",
		DiskAttach: &protocol.VMDiskAttachRequest{
			VMID: vmID, ClusterID: "cluster-1", HostID: "host-1", StorageID: localRepo.ID,
			DetachedID: detachedID, Name: "extra", Bus: "scsi", BootOrder: 2, ExpectedRevision: &rev0,
		},
	}
	translatedAttach, err := ClusterVMDiskCommand(context.Background(), s, attachCmd)
	if err != nil {
		t.Fatalf("ClusterVMDiskCommand attach failed: %v", err)
	}
	if translatedAttach.Kind != "vm-update" || translatedAttach.DiskAttach == nil || len(translatedAttach.VM.Disks) != 3 || translatedAttach.VM.Disks[2].SizeGiB != 30 || !translatedAttach.VM.Disks[2].Thin {
		t.Fatalf("unexpected translated attach: %+v", translatedAttach)
	}

	// Redelivery must use the journal even if the source can no longer be inspected.
	inspectDetachedDiskForStorage = func(context.Context, protocol.StorageRegistration, string, string) (vmhost.DetachedDiskInspection, error) {
		t.Fatal("redelivered command should not re-inspect detached disk")
		return vmhost.DetachedDiskInspection{}, nil
	}
	journaledEntry, _ := json.Marshal(map[string]any{
		"command": translatedAttach,
		"result":  protocol.Result{OperationID: translatedAttach.OperationID, Status: "succeeded", ObservedAt: time.Now().UTC()},
		"stage":   "defined",
	})
	if err := os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, translatedAttach.OperationID+".json"), journaledEntry, 0600); err != nil {
		t.Fatal(err)
	}
	replayed, err := ClusterVMDiskCommand(context.Background(), s, attachCmd)
	if err != nil || !reflect.DeepEqual(replayed, translatedAttach) {
		t.Fatalf("redelivery did not reuse journaled command: %+v err=%v", replayed, err)
	}

	// The caller expects the original disk operation kind even though the engine runs vm-update.
	s.State.Journal = map[string]JournalEntry{
		attachCmd.OperationID: {Command: &attachCmd, Status: "pending"},
	}
	outcomes := confirmClusterVMUpdateOutcomes(context.Background(), s, []protocol.ManagedOutcome{
		{OperationID: attachCmd.OperationID, Kind: "vm-update", ID: vmID, Status: "succeeded"},
	}, []protocol.StorageRegistration{localRepo})
	if len(outcomes) != 1 || outcomes[0].Kind != "vm-disk-attach" || outcomes[0].Status != "succeeded" {
		t.Fatalf("outcome kind was not rewritten/settled: %+v", outcomes)
	}
}

func TestDetachedDiskConcurrentClaimAndDiscoveryAndDeletion(t *testing.T) {
	const vg = "nex_0123456789abcdef0123456789abcdef"
	const vmA = "11111111-1111-4111-8111-111111111111"
	const vmB = "22222222-2222-4222-8222-222222222222"
	const detachedID = "0123456789abcdef"

	s := peerStore(t, "master-1", "cluster-1")
	membership := protocol.ClusterMembership{
		ClusterID: "cluster-1", MasterHostID: "master-1", Generation: 1,
		Members: []protocol.ClusterMember{
			{HostID: "master-1", Hostname: "m1", Status: "ready", Generation: 1},
			{HostID: "member-1", Hostname: "n1", Status: "ready", Generation: 1},
		},
	}
	if err := saveClusterPeer(s, clusterPeerState{Membership: membership}); err != nil {
		t.Fatal(err)
	}

	lvmRepo := protocol.StorageRegistration{
		ID: "repo-lvm", ClusterID: "cluster-1", HostID: "master-1", Name: "iSCSI", Kind: protocol.StorageKindISCSI, Generation: 1,
		Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{
			Portal: "192.0.2.10:3260", TargetIQN: "iqn.2026-01.example:target", LUN: 0,
			WWID: "36001405000000000000000000000001", Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: vg,
		}},
	}
	seedAgentStorageAndVM(t, s, lvmRepo, protocol.VMCreateSpec{}, nil)

	specA := protocol.VMCreateSpec{
		ID: vmA, ClusterID: "cluster-1", HostID: "master-1", Name: "vmA", GuestOS: "linux",
		CPU: protocol.VMCPU{Count: 1, Model: "host-model"}, Memory: protocol.VMMemory{Mode: "maximum", SizeMiB: 512},
		Disks: []protocol.VMDisk{{StorageID: lvmRepo.ID, Name: "os", SizeGiB: 10, Bus: "virtio", Thin: false, BootOrder: 1}},
		Boot:  protocol.VMBoot{Firmware: "bios", Machine: "q35"},
	}
	specB := specA
	specB.ID, specB.Name = vmB, "vmB"
	nextA := specA
	nextA.Revision = 1
	nextA.Disks = append(slices.Clone(specA.Disks), protocol.VMDisk{StorageID: lvmRepo.ID, Name: "d", SizeGiB: 20, Bus: "virtio", Thin: false, BootOrder: 2})
	nextB := specB
	nextB.Revision = 1
	nextB.Disks = append(slices.Clone(specB.Disks), protocol.VMDisk{StorageID: lvmRepo.ID, Name: "d", SizeGiB: 20, Bus: "virtio", Thin: false, BootOrder: 2})

	vmState := clusterVMState{VMs: map[string]clusterVMRecord{
		vmA: {ClusterID: "cluster-1", VMID: vmA, HostID: "master-1", State: "stopped", Epoch: 1, Spec: specA},
		vmB: {ClusterID: "cluster-1", VMID: vmB, HostID: "master-1", State: "stopped", Epoch: 1, Spec: specB},
	}, Inventory: reportedInventory("member-1")}
	if err := saveClusterVMs(s, vmState); err != nil {
		t.Fatal(err)
	}
	startTestCore(t, s, "member-1")

	attachA := &protocol.VMDiskAttachRequest{VMID: vmA, ClusterID: "cluster-1", HostID: "master-1", StorageID: lvmRepo.ID, DetachedID: detachedID, Name: "d", Bus: "virtio", BootOrder: 2}
	if err := clusterVMLocalUpdatePlacementWithDisk(s, vmA, "update-reserve", "op-attach-a", &specA, &nextA, nil, nil, nil, attachA); err != nil {
		t.Fatalf("first attach reserve failed: %v", err)
	}

	// A reservation excludes other VMs from the same (StorageID, DetachedID) pair.
	attachB := &protocol.VMDiskAttachRequest{VMID: vmB, ClusterID: "cluster-1", HostID: "master-1", StorageID: lvmRepo.ID, DetachedID: detachedID, Name: "d", Bus: "virtio", BootOrder: 2}
	if err := clusterVMLocalUpdatePlacementWithDisk(s, vmB, "update-reserve", "op-attach-b", &specB, &nextB, nil, nil, nil, attachB); err == nil || !strings.Contains(err.Error(), "reserved by a pending operation") {
		t.Fatalf("concurrent double-attach was not refused: %v", err)
	}

	// Detach must reserve its destination before it appears in the repository.
	recordA := vmState.VMs[vmA]
	recordA.Spec = nextA
	vmState.VMs[vmA] = recordA
	if err := saveClusterVMs(s, vmState); err != nil {
		t.Fatal(err)
	}
	detachA := &protocol.VMDiskDetachRequest{VMID: vmA, ClusterID: "cluster-1", HostID: "master-1", DiskName: "d", DetachedID: detachedID}
	detachedA := specA
	detachedA.Revision = 2
	if err := clusterVMLocalUpdatePlacementWithDisk(s, vmA, "update-reserve", "op-detach-a", &nextA, &detachedA, nil, nil, detachA, nil); err != nil {
		t.Fatalf("detach reserve failed: %v", err)
	}
	if err := clusterVMLocalUpdatePlacementWithDisk(s, vmB, "update-reserve", "op-attach-b", &specB, &nextB, nil, nil, nil, attachB); err == nil || !strings.Contains(err.Error(), "reserved by a pending operation") {
		t.Fatalf("attach during detach was not refused: %v", err)
	}

	prevListLVM := listDetachedSharedLVMDisks
	prevVolDetails := listSharedLVMVolumeDetails
	prevRemoveLVM := removeSharedLVMVolume
	t.Cleanup(func() {
		listDetachedSharedLVMDisks = prevListLVM
		listSharedLVMVolumeDetails = prevVolDetails
		removeSharedLVMVolume = prevRemoveLVM
	})
	listDetachedSharedLVMDisks = func(context.Context, protocol.StorageRegistration) ([]protocol.StorageDetachedDisk, error) {
		return []protocol.StorageDetachedDisk{{
			ID: detachedID, Kind: "volume", Format: "qcow2", SizeBytes: 20 << 30, SizeGiB: 20, Thin: false, Identity: "lv-uuid-1", Attachable: true,
		}}, nil
	}
	res := ExecuteStorageFilesRequest(context.Background(), s, protocol.ClusterRequest{
		RequestID: "req-disc-1", ClusterID: "cluster-1", HostID: "master-1", Action: "storage-files",
		StorageFiles: &protocol.StorageFilesRequest{StorageID: lvmRepo.ID, Action: "detached-disks"},
	})
	if res.Status != "succeeded" || res.StorageFiles == nil || len(res.StorageFiles.DetachedDisks) != 1 || res.StorageFiles.DetachedDisks[0].Attachable {
		t.Fatalf("claimed detached disk should be attachable=false: %+v", res)
	}

	// Shared LVM deletion needs the volume kind to recognize a claimed detached disk.
	removeCalled := false
	removeSharedLVMVolume = func(context.Context, protocol.StorageRegistration, string) (bool, error) {
		removeCalled = true
		return false, nil
	}
	delRes := ExecuteStorageFilesRequest(context.Background(), s, protocol.ClusterRequest{
		RequestID: "req-del-vol-claimed", ClusterID: "cluster-1", HostID: "master-1", Action: "storage-files",
		StorageFiles: &protocol.StorageFilesRequest{StorageID: lvmRepo.ID, Action: "delete-volume", Path: "nex-detached-" + detachedID, Confirm: "nex-detached-" + detachedID},
	})
	if delRes.Status != "failed" || removeCalled || !strings.Contains(delRes.Error, "reserved by a pending disk operation") {
		t.Fatalf("claimed detached LV delete not refused: %+v removeCalled=%v", delRes, removeCalled)
	}

	// Releasing the claim makes the detached volume eligible for deletion.
	vmState.VMs[vmA] = clusterVMRecord{ClusterID: "cluster-1", VMID: vmA, HostID: "master-1", State: "stopped", Epoch: 1, Spec: specA}
	if err := saveClusterVMs(s, vmState); err != nil {
		t.Fatal(err)
	}
	gotVols := classifySharedVolumes([]vmhost.SharedLVMVolume{{Name: "nex-detached-" + detachedID, Kind: "detached_disk", Size: 20 << 30}}, vmState, map[string]bool{}, nil, nil, "", lvmRepo.ID)
	if len(gotVols) != 1 || gotVols[0].Owner != "detached" || !gotVols[0].Deletable {
		t.Fatalf("unclaimed detached LV classification wrong: %+v", gotVols)
	}
	// A silent member blocks both attachment and deletion even without a known claim.
	if err := saveClusterPeer(s, clusterPeerState{
		Membership:  membership,
		SilentSince: map[string]clusterMemberSilence{"member-1": {Since: time.Now()}},
	}); err != nil {
		t.Fatal(err)
	}
	res = ExecuteStorageFilesRequest(context.Background(), s, protocol.ClusterRequest{
		RequestID: "req-disc-silent", ClusterID: "cluster-1", HostID: "master-1", Action: "storage-files",
		StorageFiles: &protocol.StorageFilesRequest{StorageID: lvmRepo.ID, Action: "detached-disks"},
	})
	if res.Status != "succeeded" || res.StorageFiles.DetachedDisks[0].Attachable || !strings.Contains(res.StorageFiles.DetachedDisks[0].Reason, "not answering") {
		t.Fatalf("silent member did not mark detached disk unattachable: %+v", res)
	}
	delRes = ExecuteStorageFilesRequest(context.Background(), s, protocol.ClusterRequest{
		RequestID: "req-del-vol-silent", ClusterID: "cluster-1", HostID: "master-1", Action: "storage-files",
		StorageFiles: &protocol.StorageFilesRequest{StorageID: lvmRepo.ID, Action: "delete-volume", Path: "nex-detached-" + detachedID, Confirm: "nex-detached-" + detachedID},
	})
	if delRes.Status != "failed" || removeCalled || !strings.Contains(delRes.Error, "not answering") {
		t.Fatalf("silent member did not block delete-volume: %+v", delRes)
	}

	if err := saveClusterPeer(s, clusterPeerState{Membership: membership}); err != nil {
		t.Fatal(err)
	}
	delRes = ExecuteStorageFilesRequest(context.Background(), s, protocol.ClusterRequest{
		RequestID: "req-del-vol-ok", ClusterID: "cluster-1", HostID: "master-1", Action: "storage-files",
		StorageFiles: &protocol.StorageFilesRequest{StorageID: lvmRepo.ID, Action: "delete-volume", Path: "nex-detached-" + detachedID, Confirm: "nex-detached-" + detachedID},
	})
	if delRes.Status != "succeeded" || !removeCalled {
		t.Fatalf("safe detached LV delete failed: %+v removeCalled=%v", delRes, removeCalled)
	}
}

func TestStorageFilesDeleteProtectsNexDetached(t *testing.T) {
	const detachedID = "0123456789abcdef"
	s := peerStore(t, "master-1", "cluster-1")
	membership := protocol.ClusterMembership{
		ClusterID: "cluster-1", MasterHostID: "master-1", Generation: 1,
		Members: []protocol.ClusterMember{{HostID: "master-1", Hostname: "m1", Status: "ready", Generation: 1}},
	}
	if err := saveClusterPeer(s, clusterPeerState{Membership: membership}); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	nfsRepo := protocol.StorageRegistration{
		ID: "repo-nfs", ClusterID: "cluster-1", HostID: "master-1", Name: "NFS", Kind: protocol.StorageKindNFS, Generation: 1,
		Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "192.0.2.20", Export: "/srv/nfs"}},
	}
	seedAgentStorageAndVM(t, s, nfsRepo, protocol.VMCreateSpec{}, nil)
	restoreReady := vmhost.ManagedStorageReadyForTests()
	t.Cleanup(restoreReady)
	if err := os.MkdirAll(filepath.Join(root, "nex/detached"), 0700); err != nil {
		t.Fatal(err)
	}
	diskPath := filepath.Join(root, "nex/detached", detachedID+".qcow2")
	if err := os.WriteFile(diskPath, []byte("qcow2"), 0600); err != nil {
		t.Fatal(err)
	}

	insp, err := storageFilesAt(t.Context(), root, protocol.StorageFilesRequest{StorageID: nfsRepo.ID, Action: "inspect", Path: "nex/detached/" + detachedID + ".qcow2"}, nfsRepo.Generation)
	if err != nil || len(insp.Entries) != 1 {
		t.Fatalf("inspect failed: %+v %v", insp, err)
	}
	fileIdent := insp.Entries[0].Identity

	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{
		"11111111-1111-4111-8111-111111111111": {
			VMID: "11111111-1111-4111-8111-111111111111", HostID: "master-1",
			PendingUpdate: &clusterVMPendingUpdate{
				OperationID:   "op-1",
				DetachedClaim: &ClusterDetachedDiskClaim{StorageID: nfsRepo.ID, DetachedID: detachedID},
			},
		},
	}}); err != nil {
		t.Fatal(err)
	}
	delReq := protocol.StorageFilesRequest{
		StorageID: nfsRepo.ID, Action: "delete",
		Path: "nex/detached/" + detachedID + ".qcow2", Confirm: "nex/detached/" + detachedID + ".qcow2", Identity: fileIdent,
	}
	if _, err := deleteDetachedDiskFile(context.Background(), s, nfsRepo, root, diskPath, delReq); err == nil || !strings.Contains(err.Error(), "reserved by a pending disk operation") {
		t.Fatalf("expected claimed shared file delete refusal, got: %v", err)
	}

	// Deleting an unclaimed disk also removes the firmware stored with it.
	firmware := []string{diskPath + ".nvram.fd", diskPath + ".tpm.img"}
	for _, path := range firmware {
		if err := os.WriteFile(path, []byte("firmware"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{}}); err != nil {
		t.Fatal(err)
	}
	if res, err := deleteDetachedDiskFile(context.Background(), s, nfsRepo, root, diskPath, delReq); err != nil || res.Status != "succeeded" {
		t.Fatalf("unclaimed shared file delete failed: %+v %v", res, err)
	}
	if _, err := os.Stat(diskPath); !os.IsNotExist(err) {
		t.Fatalf("deleted detached file still exists: %v", err)
	}
	for _, path := range firmware {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("firmware kept with the deleted disk still exists: %v", err)
		}
	}

	// On local storage a pending journal entry protects the path from deletion.
	localRoot := t.TempDir()
	localRepo := protocol.StorageRegistration{ID: "repo-loc", ClusterID: "cluster-1", HostID: "master-1", Name: "Local", Path: localRoot, Kind: protocol.StorageKindLocal}
	seedAgentStorageAndVM(t, s, localRepo, protocol.VMCreateSpec{}, nil)
	if err := os.MkdirAll(filepath.Join(localRoot, "nex/detached"), 0700); err != nil {
		t.Fatal(err)
	}
	localDisk := filepath.Join(localRoot, "nex/detached", detachedID+".qcow2")
	if err := os.WriteFile(localDisk, []byte("qcow2"), 0600); err != nil {
		t.Fatal(err)
	}
	localInsp, err := storageFilesAt(t.Context(), localRoot, protocol.StorageFilesRequest{StorageID: localRepo.ID, Action: "inspect", Path: "nex/detached/" + detachedID + ".qcow2"}, localRepo.Generation)
	if err != nil {
		t.Fatal(err)
	}
	pendingAttach := protocol.VMCreateSpec{
		ID: "33333333-3333-4333-8333-333333333333", ClusterID: "cluster-1", HostID: "master-1", Name: "vm3", GuestOS: "linux",
		CPU: protocol.VMCPU{Count: 1, Model: "host-model"}, Memory: protocol.VMMemory{Mode: "maximum", SizeMiB: 512},
		Disks: []protocol.VMDisk{
			{StorageID: localRepo.ID, Name: "os", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 1},
			{StorageID: localRepo.ID, Name: "extra", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 2},
		},
		Boot: protocol.VMBoot{Firmware: "bios", Machine: "q35"}, Revision: 1,
	}
	pendingEntry, _ := json.Marshal(map[string]any{
		"command": protocol.Command{
			OperationID: "op-local-attach-pending", Kind: "vm-update", VM: &pendingAttach,
			DiskAttach: &protocol.VMDiskAttachRequest{VMID: pendingAttach.ID, ClusterID: "cluster-1", HostID: "master-1", StorageID: localRepo.ID, DetachedID: detachedID, Name: "extra", Bus: "virtio", BootOrder: 2},
		},
		"result": protocol.Result{OperationID: "op-local-attach-pending", Status: "pending", ObservedAt: time.Now().UTC()},
		"stage":  "allocating",
	})
	if err := os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, "op-local-attach-pending.json"), pendingEntry, 0600); err != nil {
		t.Fatal(err)
	}
	localDelReq := protocol.StorageFilesRequest{
		StorageID: localRepo.ID, Action: "delete",
		Path: "nex/detached/" + detachedID + ".qcow2", Confirm: "nex/detached/" + detachedID + ".qcow2", Identity: localInsp.Entries[0].Identity,
	}
	if _, err := deleteDetachedDiskFile(context.Background(), s, localRepo, localRoot, localDisk, localDelReq); err == nil || !strings.Contains(err.Error(), "claimed") {
		t.Fatalf("local in-flight attach did not block delete: %v", err)
	}

	// Recursive deletion through a parent folder or path alias would bypass the disk claim.
	t.Cleanup(vmhost.StorageFilesAccessForTests())
	for _, path := range []string{"nex", "NEX", "nex/detached", "Nex/Detached", "NEX/detached/" + detachedID + ".qcow2"} {
		real := strings.ToLower(path)
		inspected, err := storageFilesAt(t.Context(), localRoot, protocol.StorageFilesRequest{StorageID: localRepo.ID, Action: "inspect", Path: real}, localRepo.Generation)
		if err != nil || len(inspected.Entries) != 1 {
			t.Fatalf("inspect %s: %+v %v", real, inspected, err)
		}
		res := ExecuteStorageFilesRequest(context.Background(), s, protocol.ClusterRequest{
			RequestID: "req-del-" + strings.ReplaceAll(path, "/", "-"), ClusterID: "cluster-1", HostID: "master-1", Action: "storage-files",
			StorageFiles: &protocol.StorageFilesRequest{StorageID: localRepo.ID, Action: "delete", Path: path, Confirm: path, Identity: inspected.Entries[0].Identity},
		})
		if res.Status != "failed" || !strings.Contains(res.Error, "protected") && !strings.Contains(res.Error, "exact path") {
			t.Fatalf("delete of %s was not refused: %+v", path, res)
		}
	}
	if _, err := os.Stat(localDisk); err != nil {
		t.Fatalf("a refused delete removed the detached disk: %v", err)
	}
}

// A VM's ISO keeps its repository attached as the VM's disks keep theirs: a create or update
// reserves the repository its ISO is on, so the master refuses to detach it while the VM uses it.
func TestVMCommandReservesTheRepositoryOfItsISO(t *testing.T) {
	s := peerStore(t, "host-1", "cluster-1")
	diskRepo := protocol.StorageRegistration{ID: "repo-disks", ClusterID: "cluster-1", HostID: "host-1", Name: "Disks", Path: t.TempDir(), Kind: protocol.StorageKindLocal}
	isoDir := t.TempDir()
	isoRepo := protocol.StorageRegistration{ID: "repo-isos", ClusterID: "cluster-1", HostID: "host-1", Name: "ISOs", Path: isoDir, Kind: protocol.StorageKindLocal}
	seedAgentStorageAndVM(t, s, diskRepo, protocol.VMCreateSpec{}, nil)
	seedAgentStorageAndVM(t, s, isoRepo, protocol.VMCreateSpec{}, nil)
	body := make([]byte, 40<<10)
	copy(body[32769:], "CD001")
	if err := os.WriteFile(filepath.Join(isoDir, "disc.iso"), body, 0644); err != nil {
		t.Fatal(err)
	}
	vm := protocol.VMCreateSpec{ID: "11111111-1111-4111-8111-111111111111", ClusterID: "cluster-1", HostID: "host-1", Name: "vm1",
		MediaID: protocol.MediaIDForFile(isoRepo.ID, "disc.iso"),
		Disks:   []protocol.VMDisk{{StorageID: diskRepo.ID, Name: "os", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 1}}}
	ids := clusterStorageCommandIDs(context.Background(), s, protocol.Command{OperationID: "op-create", Kind: "vm-create", VM: &vm}, true)
	if !slices.Contains(ids, diskRepo.ID) || !slices.Contains(ids, isoRepo.ID) {
		t.Fatalf("a VM command did not reserve its ISO's repository: %v", ids)
	}
	// A media change whose ISO the last scans have not found reserves every repository that can
	// hold one, rather than none.
	unseen := protocol.Command{OperationID: "op-media", Kind: "vm-media", VMMedia: &protocol.VMMediaRequest{VMID: vm.ID, MediaID: protocol.MediaIDForFile(isoRepo.ID, "not-yet-scanned.iso")}}
	if ids := clusterStorageCommandIDs(context.Background(), s, unseen, true); !slices.Contains(ids, isoRepo.ID) || !slices.Contains(ids, diskRepo.ID) {
		t.Fatalf("an unscanned ISO reserved %v, not every repository that can hold it", ids)
	}
}

// The managed command worker answers ISO lookups from the host's storage monitor, so a VM command
// never walks every repository itself and a hung share cannot stall the worker.
func TestWorkerStoreUsesTheHostStorageMonitor(t *testing.T) {
	monitor := vmhost.NewStorageMonitor(time.Second, filepath.Join(t.TempDir(), vmhost.JournalDir))
	if got := workerStore(t.TempDir(), State{}).storageMonitor.Load(); got != monitor {
		t.Fatalf("the worker's Store has monitor %p, want the host's %p", got, monitor)
	}
}

// Imports of one file share its media ID. The published ISO names the import that succeeded, so a
// retry of that request finds it, and a discard takes the failure the library shows.
func TestMediaImportsSharingAFileIDResolveDeterministically(t *testing.T) {
	s := peerStore(t, "host-1", "cluster-1")
	t.Cleanup(AllowDirectPeerCommandsForTests(s.dir))
	dir := t.TempDir()
	repo := protocol.StorageRegistration{ID: "repo-isos", ClusterID: "cluster-1", HostID: "host-1", Name: "ISOs", Path: dir, Kind: protocol.StorageKindLocal}
	seedAgentStorageAndVM(t, s, repo, protocol.VMCreateSpec{}, nil)
	body := make([]byte, 40<<10)
	copy(body[32769:], "CD001")
	if err := os.MkdirAll(filepath.Join(dir, "nex", "iso"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nex", "iso", "x.iso"), body, 0644); err != nil {
		t.Fatal(err)
	}
	media := protocol.Media{ID: protocol.MediaIDForFile(repo.ID, "nex/iso/x.iso"), StorageID: repo.ID, Name: "x.iso", File: "nex/iso/x.iso"}
	entry := func(op, status string, at time.Time) JournalEntry {
		m := media
		m.OperationID = op
		return JournalEntry{Command: &protocol.Command{OperationID: op, Kind: "iso-import", Media: &m}, Status: status, ObservedAt: at}
	}
	now := time.Now().UTC()
	s.State.Journal = map[string]JournalEntry{}
	for i := range 8 {
		s.State.Journal[fmt.Sprintf("old-failure-%d", i)] = entry(fmt.Sprintf("old-failure-%d", i), "failed", now.Add(-time.Duration(i+2)*time.Hour))
	}
	s.State.Journal["published"] = entry("published", "succeeded", now.Add(-time.Hour))
	snap := LocalMediaSnapshot(context.Background(), s)
	if i := slices.IndexFunc(snap.Media, func(m LocalMediaItem) bool { return m.ID == media.ID }); i < 0 || snap.Media[i].OperationID != "published" {
		t.Fatalf("the published ISO names %+v, not the import that succeeded", snap.Media)
	}
	delete(s.State.Journal, "published")
	if got, _, err := DiscardFailedMediaImport(context.Background(), s, media.ID, ""); err != nil || got.OperationID != "old-failure-0" {
		t.Fatalf("discard took %+v (%v), not the newest failure", got, err)
	}
}

// An operator's own file named virtio-win.iso is not labelled as the bundled drivers image.
func TestAnOperatorsVirtIOFileIsNotLabelledBundled(t *testing.T) {
	s := peerStore(t, "host-1", "cluster-1")
	t.Cleanup(AllowDirectPeerCommandsForTests(s.dir))
	dir := t.TempDir()
	repo := protocol.StorageRegistration{ID: "repo-isos", ClusterID: "cluster-1", HostID: "host-1", Name: "ISOs", Path: dir, Kind: protocol.StorageKindLocal}
	seedAgentStorageAndVM(t, s, repo, protocol.VMCreateSpec{}, nil)
	body := make([]byte, 40<<10)
	copy(body[32769:], "CD001")
	if err := os.MkdirAll(filepath.Join(dir, "nex", "iso"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nex", "iso", vmhost.BundledVirtIOWinName), body, 0644); err != nil {
		t.Fatal(err)
	}
	snap := LocalMediaSnapshot(context.Background(), s)
	if len(snap.Media) != 1 || snap.Media[0].Bundled {
		t.Fatalf("an operator's virtio-win.iso was labelled bundled: %+v", snap.Media)
	}
}
