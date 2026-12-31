// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestRestoreRecordedFixtureOnFreshCluster(t *testing.T) {
	for _, tc := range []struct{ fixture, point string }{
		{"v098", "pt-fixture-bios-full"}, {"v1", "pt-v1-bios-full"}, {"references", "pt-references"},
	} {
		t.Run(tc.fixture, func(t *testing.T) {
			h := newAsNewTestHost(t)
			repo, err := GetClusterBackupRepository(h.s, h.cmd.Restore.RepositoryID)
			if err != nil {
				t.Fatal(err)
			}
			copyFixtureTree(t, filepath.Join("testdata", "backup-repository", tc.fixture), repo.MountPath)
			refreshTestBackupListing(t, h.s)
			point, err := listedRestorePoint(h.s, repo.ID, tc.point)
			if err != nil {
				t.Fatal(err)
			}
			h.cmd.Restore.RecoveryPointID = point.ID
			if tc.fixture == "references" {
				h.cmd.Restore.NewVMID = point.SourceVMID
			}
			h.cmd.Restore.NewVMName = ""
			result, err := executeRestoreAsNew(t.Context(), h.s, h.cmd, time.Now().UTC())
			if err != nil || result.Status != "succeeded" || result.Error != "" {
				t.Fatalf("restore %+v %v", result, err)
			}
			run, err := loadClusterBackupRun(h.s, h.cmd.OperationID)
			var vm protocol.VMCreateSpec
			if err != nil || json.Unmarshal(run.AdmittedSpec, &vm) != nil || vm.ID != h.cmd.Restore.NewVMID || vm.Name != point.SourceVMName || run.Error != "" {
				t.Fatalf("run %+v %v", run, err)
			}
			if slices.ContainsFunc(run.Advisories, func(a protocol.BackupAdvisory) bool { return a.Code == "references_missing" }) != (tc.fixture != "references") {
				t.Fatalf("heads-ups %+v", run.Advisories)
			}
			if slices.ContainsFunc(run.Advisories, func(a protocol.BackupAdvisory) bool {
				return a.Code == "id_unavailable" && a.Recorded == point.SourceVMID
			}) != (tc.fixture != "references") {
				t.Fatalf("wrong reason for restored identity: %+v", run.Advisories)
			}
			next := protocol.BackupRun{VMID: vm.ID, RepositoryID: repo.ID, PointPath: newBackupPointPath(h.s, repo, protocol.BackupLayoutVMs, vm.Name, vm.ID, "next", time.Now().UTC())}
			if requireOwnBackupPath(h.s, repo, next.PointPath) != nil || filepath.Dir(next.PointPath) == filepath.Dir(point.Path) {
				t.Fatalf("new point %s, original %s", next.PointPath, point.Path)
			}
			if parent, _, err := latestCBTRun(h.s, next, vm.ID); err != nil || parent.OperationID != "" {
				t.Fatalf("expected a full backup, parent %+v %v", parent, err)
			}
		})
	}
}

func TestRestoreRecordedHardwareAndAutostart(t *testing.T) {
	h := newAsNewTestHost(t)
	engine := vmhost.NewManaged(filepath.Join(h.s.dir, vmhost.JournalDir))
	captured := restoreCapturedSpec()
	captured.Autostart = true
	captured.Devices = []protocol.VMDevice{{Name: "GPU", Address: "0000:01:00.0"}}
	captured.USBDevices = []protocol.VMUSBDevice{{Name: "Token", ID: "key"}}
	for _, tc := range []struct {
		name, id, cluster string
		keep              bool
	}{
		{"original", captured.ID, h.s.State.ClusterID, true},
		{"copy", restoreCopyID("copy"), h.s.State.ClusterID, false},
		{"different cluster", captured.ID, "remote", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := captured
			spec.ID, spec.Devices, spec.USBDevices = tc.id, nil, nil
			manifest := protocol.BackupManifest{ClusterID: tc.cluster, References: &protocol.BackupReferences{}}
			_, notes, err := restoreRecordedSettings(t.Context(), h.s, engine, manifest, captured, &spec)
			if err != nil || spec.Autostart != tc.keep || (len(spec.Devices) == 1) != tc.keep || (len(spec.USBDevices) == 1) != tc.keep {
				t.Fatalf("spec %+v %v", spec, err)
			}
			count := map[string]int{}
			for _, note := range notes {
				count[note.Code]++
			}
			if !tc.keep && (count["autostart_off"] != 1 || count["device_missing"] != 2) {
				t.Fatalf("heads-ups %+v", notes)
			}
		})
	}
}

func TestRestoreRecordedIDStartsNewBackupChain(t *testing.T) {
	backupRequireTools(t, "qemu-img")
	s := seedBackupMaster(t)
	repo, backend := testNFSCBTBackend(t, s)
	root, _ := publishTestCBTPoint(t, s, backend, repo, "root", nil, "", 3)
	original, err := loadClusterBackupRun(s, "op-root")
	if err != nil {
		t.Fatal(err)
	}
	restore := protocol.BackupRun{OperationID: "restore-kept", ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: repo.ID, Kind: protocol.BackupKindRestoreNew, NewVMID: original.VMID, SourceVMID: original.VMID, Status: "succeeded", Stage: restoreCommitting, CreatedAt: original.CreatedAt.Add(time.Second)}
	if err := saveClusterBackupRun(s, restore); err != nil {
		t.Fatal(err)
	}
	if parent, _, err := backupCBTParent(t.Context(), s, backend, testCBTRun(repo.ID), protocol.VMCreateSpec{ID: original.VMID}, root.DiskIdentitySHA256, 3); err != nil || parent.CBT != nil {
		t.Fatal("first backup continued the pre-restore chain")
	}
}
