// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestRestorePreviewMatchesAdmissionWithoutReserving(t *testing.T) {
	stubRestoreNativeNetwork(t)
	h := newAsNewTestHost(t)
	req := h.cmd.Restore
	writeAppliedClusterNetwork(t, h.s, protocol.NetworkRegistration{ID: "lan", Name: "LAN", ClusterID: h.s.State.ClusterID, HostID: h.s.State.HostID, Kind: "bridge", Source: "br0"})
	editPointManifest(t, h.s, req.RepositoryID, req.RecoveryPointID, func(m *protocol.BackupManifest) {
		captured, err := m.Spec()
		if err != nil {
			t.Fatal(err)
		}
		captured.NICs = []protocol.VMNIC{{Model: "virtio", NetworkID: "omitted", MAC: "52:54:00:01:02:04"}, {ID: "11111111-aaaa-4111-8111-111111111111", Model: "virtio", NetworkID: "old", MAC: "52:54:00:01:02:03"}}
		m.CapturedSpec, _ = json.Marshal(captured)
		m.SpecSHA256 = sha256Hex(m.CapturedSpec)
	})
	held := clusterVMTestSpec("33333333-3333-4333-8333-333333333333", "host-b")
	held.NICs = []protocol.VMNIC{{ID: "33333333-aaaa-4111-8111-111111111111", Model: "virtio", NetworkID: "lan", MAC: "52:54:00:01:02:03"}}
	if err := saveClusterVMs(h.s, clusterVMState{VMs: map[string]clusterVMRecord{held.ID: {ClusterID: held.ClusterID, HostID: held.HostID, VMID: held.ID, Spec: *held}}}); err != nil {
		t.Fatal(err)
	}
	req.NetworkMap = protocol.RestoreNetworkMap{"old": {NetworkID: "lan"}, "omitted": {Skip: true}}
	query := protocol.RestorePreviewQuery{Request: protocol.RestorePreviewRequest{RequestID: h.cmd.OperationID, HostID: h.s.State.HostID, RepositoryID: req.RepositoryID, RecoveryPointID: req.RecoveryPointID, NewVMID: req.NewVMID, NewVMName: req.NewVMName, NetworkMap: req.NetworkMap}}
	dropListedPoint(h.s, req.RepositoryID, testListing(h.s).Points[0].Path)
	p, err := PreviewRestore(t.Context(), h.s, query)
	if err != nil || p.LatestBackupAt == nil || len(p.Adapters) != 2 || p.Adapters[0].TargetMAC != "" || p.Adapters[1].Match != "mapped" || p.Adapters[1].TargetMAC == "" || p.Adapters[1].TargetMAC == p.Adapters[1].Recorded.MAC || len(p.Advisories) == 0 {
		t.Fatalf("preview %+v: %v", p, err)
	}
	if _, err := loadClusterBackupRun(h.s, h.cmd.OperationID); err == nil || h.writes != 0 || len(testListing(h.s).Points) != 0 {
		t.Fatal("preview reserved or wrote a restore")
	}
	result, err := executeRestoreAsNew(t.Context(), h.s, h.cmd, time.Now().UTC())
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("restore %+v: %v", result, err)
	}
	run, err := loadClusterBackupRun(h.s, h.cmd.OperationID)
	if err != nil || run.NewVMID != p.VMID || p.Name != req.NewVMName || !slices.Equal(run.Advisories, p.Advisories) {
		t.Fatalf("run %+v differs from preview %+v: %v", run, p, err)
	}
	var admitted protocol.VMCreateSpec
	want := p.Adapters[1].Recorded
	want.NetworkID, want.MAC = p.Adapters[1].Network.MappedTo, p.Adapters[1].TargetMAC
	if json.Unmarshal(run.AdmittedSpec, &admitted) != nil || len(admitted.NICs) != 1 || admitted.NICs[0] != want {
		t.Fatalf("admitted adapters %+v, preview %+v", admitted.NICs, p.Adapters)
	}
	run.PendingPolicies = &protocol.BackupPolicyReferences{Snapshot: []string{"Nightly"}}
	if err := saveClusterBackupRun(h.s, run); err != nil {
		t.Fatal(err)
	}
	page := backupRunPageFor(t, h.s, "?vm_id="+p.VMID)
	if len(page.Items) != 1 || page.Items[0].PendingPolicies != nil || !slices.Equal(page.Items[0].Advisories, p.Advisories) {
		t.Fatalf("restore page: %+v", page)
	}
}

func TestRestorePreviewReplace(t *testing.T) {
	h := newReplaceTestHost(t, "shut off")
	r := h.cmd.RestoreReplace
	q := protocol.RestorePreviewQuery{Request: protocol.RestorePreviewRequest{RequestID: h.cmd.OperationID, HostID: h.s.State.HostID, RepositoryID: r.RepositoryID, RecoveryPointID: r.RecoveryPointID, OriginalVMID: r.OriginalVMID, StorageID: r.StorageID}}
	p, err := PreviewRestore(t.Context(), h.s, q)
	if err != nil || p.Mode != "replace" || p.VMID != h.vm.ID || p.Name != h.vm.Name || h.writes != 0 {
		t.Fatalf("preview %+v: %v", p, err)
	}
	q.Request.HostID = "wrong"
	if _, err := PreviewRestore(t.Context(), h.s, q); err == nil {
		t.Fatal("accepted another host's preview")
	}
}

// The selected member may have the registration only in its verified replica.
// Preview must still work while the master is down, without adopting it.
func TestRestorePreviewFromReplicaWithMasterOffline(t *testing.T) {
	stubRestoreSettings(t)
	t.Cleanup(vmhost.ManagedStorageReadyForTests())
	lab := promotionLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	mount := backupSeedNFSRepo(t, master)
	seedPublishedPoint(t, mount, "repo-1", "cluster-1", "point-1")
	shared := labSharedStorage(t)
	shared.ID = "nfs-1"
	writeAppliedClusterStorage(t, master, shared)
	shared.HostID = member.State.HostID
	writeAppliedClusterStorage(t, member, shared)
	pushReplicas(t, master)
	lab.powerOff("master-1")
	const id = "22222222-2222-4222-8222-222222222222"
	autostartVirsh(t, id)
	q := protocol.RestorePreviewQuery{Request: protocol.RestorePreviewRequest{RequestID: "preview-master-off", RepositoryID: "repo-1", RecoveryPointID: "point-1", HostID: member.State.HostID, NewVMID: id, StorageID: shared.ID}}
	assertUnchanged := func() {
		t.Helper()
		if _, err := GetClusterBackupRepository(member, "repo-1"); !errors.Is(err, ErrBackupRepoNotFound) {
			t.Fatalf("member already adopted repository: %v", err)
		}
		if _, ok := member.backupListing("repo-1"); ok {
			t.Fatal("member persisted a repository listing")
		}
		if _, err := loadClusterBackupRun(member, q.Request.RequestID); err == nil {
			t.Fatal("preview reserved a run")
		}
	}
	assertUnchanged()
	repo, err := backupRepositoryRecord(member, "repo-1")
	if err != nil {
		t.Fatal(err)
	}
	// The durable replica names a repository the target has never mounted.
	// Move the fixture away from the master's recorded mount path to model it.
	temporaryMount := filepath.Join(t.TempDir(), "readonly-mount")
	if err := os.Rename(mount, temporaryMount); err != nil {
		t.Fatal(err)
	}
	mounted, released := false, false
	setAgentSeam(t, &mountBackupRepositoryForPreview, func(_ context.Context, got protocol.BackupRepository, credentials protocol.StorageCredentials) (string, func(), error) {
		mounted = true
		if got.ID != repo.ID || got.Identity == nil || *got.Identity != *repo.Identity || credentials != (protocol.StorageCredentials{}) {
			t.Fatalf("temporary mount received %+v", got)
		}
		return temporaryMount, func() { released = true }, nil
	})
	p, err := PreviewRestore(t.Context(), member, q)
	if err != nil || !mounted || !released || p.VMID != id || p.SourceClusterID != "cluster-1" || p.LatestBackupAt == nil {
		t.Fatalf("preview: %+v, error %v, has mount: %t", p, err, repo.MountPath != "")
	}
	assertUnchanged()
}

func TestRestorePreviewReplaceRequiresStoppedVM(t *testing.T) {
	h := newReplaceTestHost(t, "running")
	r := h.cmd.RestoreReplace
	q := protocol.RestorePreviewQuery{Request: protocol.RestorePreviewRequest{RequestID: h.cmd.OperationID, HostID: h.s.State.HostID, RepositoryID: r.RepositoryID, RecoveryPointID: r.RecoveryPointID, OriginalVMID: r.OriginalVMID, StorageID: r.StorageID}}
	if _, err := PreviewRestore(t.Context(), h.s, q); err == nil || err.Error() != protocol.PreflightRestoreReplaceReason("running", true) || h.writes != 0 {
		t.Fatalf("running target: %v", err)
	}
}

func TestRestorePreviewSkipsHungRepository(t *testing.T) {
	h := newAsNewTestHost(t)
	r := h.cmd.Restore
	q := protocol.RestorePreviewQuery{Request: protocol.RestorePreviewRequest{RequestID: h.cmd.OperationID, HostID: h.s.State.HostID, RepositoryID: r.RepositoryID, RecoveryPointID: r.RecoveryPointID, StorageID: r.StorageID, NewVMID: r.NewVMID}}
	previous, timeout := backupMountProbe, backupMountProbeTimeout
	t.Cleanup(func() { backupMountProbe, backupMountProbeTimeout = previous, timeout })
	backupMountProbe = func(string) *exec.Cmd { return exec.Command("sleep", "60") }
	backupMountProbeTimeout = 50 * time.Millisecond
	// Both a direct manifest read and a listing walk can hang on the same mount.
	for _, point := range []string{r.RecoveryPointID, "unlisted"} {
		q.Request.RecoveryPointID = point
		if preview, err := PreviewRestore(t.Context(), h.s, q); preview != nil || err == nil || err.Error() != "the backup repository does not answer" {
			t.Errorf("preview for %s: %v", point, err)
		}
	}
}
