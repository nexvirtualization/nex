// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// Incremental restores need every disk in the chain. Preview and restore must
// report the same error for damage to the selected point or its base.
func TestRestorePreviewRefusesDamagedChain(t *testing.T) {
	for _, damaged := range []string{"point-1", "point-0"} {
		t.Run(damaged, func(t *testing.T) {
			h := newAsNewTestHost(t)
			req := h.cmd.Restore
			repo, err := GetClusterBackupRepository(h.s, req.RepositoryID)
			if err != nil {
				t.Fatal(err)
			}
			point := testListing(h.s).Points[0]
			folder := filepath.Join(repo.MountPath, filepath.FromSlash(path.Dir(point.Path)))
			root, _, err := vmhost.ReadBackupManifest(filepath.Join(folder, "point-1"))
			if err != nil {
				t.Fatal(err)
			}
			root.RecoveryPointID, root.CBT = "point-0", &protocol.BackupCBT{Checkpoint: "checkpoint-0", RootID: "point-0", DiskGeneration: 1}
			digest, err := vmhost.PublishBackupRecoveryPoint(t.Context(), repo.MountPath, path.Dir(point.Path)+"/point-0", root,
				map[string]string{"vda.qcow2": filepath.Join(folder, "point-1", "vda.qcow2")})
			if err != nil {
				t.Fatal(err)
			}
			editPointManifest(t, h.s, req.RepositoryID, "point-1", func(m *protocol.BackupManifest) {
				m.CBT = &protocol.BackupCBT{Checkpoint: "checkpoint-1", ParentID: "point-0", ParentSHA256: digest, RootID: "point-0", Depth: 1, DiskGeneration: 1}
			})
			query := protocol.RestorePreviewQuery{Request: protocol.RestorePreviewRequest{RequestID: h.cmd.OperationID, HostID: h.s.State.HostID,
				RepositoryID: req.RepositoryID, RecoveryPointID: req.RecoveryPointID, NewVMID: req.NewVMID, StorageID: req.StorageID}}
			if _, err := PreviewRestore(t.Context(), h.s, query); err != nil {
				t.Fatalf("preview of a complete chain: %v", err)
			}
			// A chain too long to check in time never holds up the restore, which checks it itself.
			limit := previewChainLimit
			previewChainLimit = 0
			slow, err := PreviewRestore(t.Context(), h.s, query)
			previewChainLimit = limit
			if err != nil || !slices.ContainsFunc(slow.Advisories, func(a protocol.BackupAdvisory) bool { return a.Code == "chain_unchecked" }) {
				t.Fatalf("preview of a slow chain: %+v, %v", slow, err)
			}
			expired, cancel := context.WithTimeout(t.Context(), 0)
			if _, err := PreviewRestore(expired, h.s, query); err == nil || err.Error() != "Could not check this backup in time. Try again." {
				t.Fatalf("preview out of time: %v", err)
			}
			cancel()
			// The host's listing still shows the point as restorable.
			if err := os.Remove(filepath.Join(folder, damaged, "vda.qcow2")); err != nil {
				t.Fatal(err)
			}
			if _, err := PreviewRestore(t.Context(), h.s, query); err != errRestorePointDamaged {
				t.Fatalf("preview of a damaged backup: %v", err)
			}
			result, err := executeRestoreAsNew(t.Context(), h.s, h.cmd, time.Now().UTC())
			if err != nil || result.Status != "failed" || result.Error != errRestorePointDamaged.Error() || h.writes != 0 {
				t.Fatalf("restore of a damaged backup: %+v, %v", result, err)
			}
			refreshTestBackupListing(t, h.s)
			if _, err := PreviewRestore(t.Context(), h.s, query); err == nil || err.Error() != errRestorePointDamaged.Error() {
				t.Fatalf("preview of a backup listed as damaged: %v", err)
			}
		})
	}
}
