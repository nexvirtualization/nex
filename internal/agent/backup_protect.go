// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// SetClusterBackupPointProtected writes or removes the protection marker of a listed point.
// The point is held against a delete while the marker changes.
func SetClusterBackupPointProtected(s *Store, req protocol.ProtectRecoveryPointRequest) (protocol.BackupRecoveryPoint, error) {
	if err := req.Valid(); err != nil {
		return protocol.BackupRecoveryPoint{}, ErrBackupInvalid
	}
	if err := masterBackupCluster(s, s.State.ClusterID); err != nil {
		return protocol.BackupRecoveryPoint{}, err
	}
	repo, err := GetClusterBackupRepository(s, req.RepositoryID)
	if err != nil {
		return protocol.BackupRecoveryPoint{}, err
	}
	backend, err := openBackupRepositoryStorage(s, repo)
	if err != nil {
		return protocol.BackupRecoveryPoint{}, err
	}
	timeout := 30 * time.Second
	if repo.Kind == protocol.BackupRepoKindGDrive && req.Protected {
		timeout += driveListingDelay
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	point, err := listedBackupPoint(s, req.RepositoryID, req.RecoveryPointID)
	if err != nil {
		return protocol.BackupRecoveryPoint{}, err
	}
	clusterBackupAuthorityMu.Lock()
	if clusterBackupPruning[point.ID] != "" {
		clusterBackupAuthorityMu.Unlock()
		return protocol.BackupRecoveryPoint{}, ErrBackupConflict
	}
	clusterBackupPruning[point.ID] = "protect" // holds the point only, not its source
	clusterBackupAuthorityMu.Unlock()
	defer func() {
		clusterBackupAuthorityMu.Lock()
		delete(clusterBackupPruning, point.ID)
		clusterBackupAuthorityMu.Unlock()
	}()
	ctx = context.WithValue(ctx, selectedBackupPoint{}, point)
	if err := backend.SetProtected(ctx, point.Path, req.Protected); err != nil {
		return protocol.BackupRecoveryPoint{}, err
	}
	point.Protected = req.Protected
	editListedPoints(s, req.RepositoryID, func(points []protocol.BackupRecoveryPoint) []protocol.BackupRecoveryPoint {
		for i := range points {
			if points[i].Path == point.Path {
				points[i].Protected = req.Protected
			}
		}
		return points
	})
	return point, nil
}
