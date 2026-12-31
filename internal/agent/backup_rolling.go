// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"os"
	"path"
	"path/filepath"
	"slices"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// Descendants bind the original manifest by digest. Keep it and publish
// a complete image beneath it, so deleting the point also deletes its base.
func rollingManifest(original protocol.BackupManifest) protocol.BackupManifest {
	link := *original.CBT
	link.Depth, link.RootID, link.ParentID, link.ParentSHA256 = 0, original.RecoveryPointID, "", ""
	original.CBT = &link
	original.Disks = slices.Clone(original.Disks)
	return original
}

func readRollingBase(ctx context.Context, backend backupRepositoryStorage, pointPath string, original protocol.BackupManifest, digest string) (backupChainPoint, string, error) {
	if original.CBT == nil || original.CBT.Depth == 0 {
		return backupChainPoint{}, "", ErrBackupConflict
	}
	location := path.Join(pointPath, digest, original.RecoveryPointID)
	base, baseDigest, err := backend.StatPoint(ctx, location)
	if err != nil {
		return backupChainPoint{}, "", err
	}
	expected := rollingManifest(original)
	if len(base.Disks) != len(expected.Disks) {
		return backupChainPoint{}, "", backupPointDamaged("consolidated backup disk set differs")
	}
	for i, disk := range base.Disks {
		expected.Disks[i].Size, expected.Disks[i].SHA256 = disk.Size, disk.SHA256
	}
	if requireSameManifest(base, expected) != nil {
		return backupChainPoint{}, "", backupPointDamaged("consolidated backup differs from the original point")
	}
	return backupChainPoint{base, location}, baseDigest, nil
}

func checkBaseSeal(ctx context.Context, backend backupRepositoryStorage, location, digest string) error {
	raw, err := backend.Read(ctx, path.Join(location, backupBaseSealName), 64)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if len(raw) != 64 || string(raw) != digest {
		return backupPointDamaged("consolidated backup does not match its verification record")
	}
	return nil
}

func verifiedRollingBase(ctx context.Context, backend backupRepositoryStorage, pointPath string, original protocol.BackupManifest, originalDigest string) (backupChainPoint, error) {
	// A caller starting at the consolidated point has no descendant
	// link supplying its digest. Bind the leaf to the stored bytes.
	if originalDigest == "" {
		stored, digest, _, err := statListedPoint(ctx, backend, pointPath)
		if err != nil {
			return backupChainPoint{}, err
		}
		if requireSameManifest(stored, original) != nil {
			return backupChainPoint{}, ErrBackupConflict
		}
		originalDigest = digest
	}
	base, digest, err := readRollingBase(ctx, backend, pointPath, original, originalDigest)
	if err != nil {
		return backupChainPoint{}, err
	}
	return base, checkBaseSeal(ctx, backend, base.location, digest)
}

// errBackupMergeSpace leaves a merge for a later retention pass (runBackupRetentionPass).
var errBackupMergeSpace = errors.New("this host has too little free space to merge older backups now")

// mergeSpace is what consolidating chain may write under root: a copy of it, the images
// inspectStagedChain flattens on the way and the full base.
func mergeSpace(root string, chain []backupChainPoint) backupSpaceNeed {
	need := backupSpaceNeed{root: root}
	for _, point := range chain {
		for _, artifact := range vmhost.BackupArtifacts(point.BackupManifest) {
			need.bytes += uint64(max(artifact.Size, 0))
		}
	}
	spec, err := chain[0].Spec()
	if err != nil {
		need.unknown = true
		return need
	}
	full := uint64(0)
	for _, disk := range spec.Disks {
		size := uint64(max(disk.SizeGiB, 0)) << 30
		full += size + size/16
	}
	need.bytes += full * uint64(1+(len(chain)-1)/backupFlattenInterval)
	for _, firmware := range chain[0].Firmware {
		need.bytes += uint64(max(firmware.Size, 0))
	}
	return need
}

// rollBackupBase runs under the master's retention lock. The old chain remains
// readable throughout. A lost publish reply takes the same readback path on retry.
func rollBackupBase(ctx context.Context, s *Store, backend backupRepositoryStorage, point protocol.BackupRecoveryPoint) (string, error) {
	if err := masterBackupCluster(s, point.ClusterID); err != nil {
		return "", err
	}
	if err := requireClusterAuthorityWritable(s); err != nil {
		return "", err
	}
	clusterBackupAuthorityMu.Lock()
	if clusterBackupPruning[point.ID] != "" {
		clusterBackupAuthorityMu.Unlock()
		return "", errBackupPointBusy
	}
	clusterBackupPruning[point.ID] = "merge"
	clusterBackupAuthorityMu.Unlock()
	defer func() {
		clusterBackupAuthorityMu.Lock()
		delete(clusterBackupPruning, point.ID)
		clusterBackupAuthorityMu.Unlock()
	}()
	original, digest, err := backend.StatPoint(ctx, point.Path)
	if err != nil {
		return "", err
	}
	if digest != point.ManifestSHA256 || original.CBT == nil || original.CBT.Depth == 0 || original.ClusterID != s.State.ClusterID {
		return "", ErrBackupConflict
	}
	// Retention is serialized. Reclaim scratch left by an interrupted pass.
	root := filepath.Join(s.dir, backupMergeDir)
	if err := os.RemoveAll(root); err != nil {
		return "", err
	}
	chain, err := resolveBackupCBT(ctx, backend, point.Path, original)
	if err != nil {
		return "", err
	}
	// Without room beside the backups running now, the merge is left for a later pass.
	need := mergeSpace(root, chain)
	free, err := backupSpaceFree(root)
	if err != nil {
		return "", err
	}
	giveBack, fits := claimSpareBackupSpace(backupOperationKey{s.dir, backupMergeDir}, []backupSpaceNeed{need})
	if !fits {
		return "", errBackupMergeSpace
	}
	defer giveBack()
	if need.bytes > free {
		return "", errBackupMergeSpace
	}
	if err := os.Mkdir(root, 0700); err != nil {
		return "", err
	}
	defer os.RemoveAll(root)
	sizes, err := stageBackupCBTImages(ctx, backend, point.Path, original, root)
	if err != nil {
		return "", err
	}
	var required uint64
	for _, size := range sizes {
		required += uint64(size)
	}
	for _, fw := range original.Firmware {
		required += uint64(fw.Size)
	}
	if err := checkBackupCBTStagingSpace(root, nil, required+required/16); err != nil {
		return "", err
	}
	source := filepath.Join(root, point.ID)
	dir, err := os.MkdirTemp(root, ".base-")
	if err != nil {
		return "", err
	}
	base, baseDigest, err := readRollingBase(ctx, backend, point.Path, original, digest)
	if errors.Is(err, os.ErrNotExist) {
		full := rollingManifest(original)
		files := map[string]string{}
		for i, disk := range full.Disks {
			dest := filepath.Join(dir, disk.Filename)
			vmhost.TransferProgressFrom(ctx).Begin(protocol.BackupProgressCapture, 0, sizes[disk.Target])
			if err := vmhost.CaptureBackupDisk(ctx, filepath.Join(source, disk.Filename), dest, sizes[disk.Target]); err != nil {
				return "", err
			}
			full.Disks[i].SHA256, full.Disks[i].Size, err = backupFileDigest(ctx, dest)
			if err != nil {
				return "", err
			}
			files[disk.Filename] = dest
		}
		for _, fw := range full.Firmware {
			files[fw.Filename] = filepath.Join(source, fw.Filename)
		}
		if err := requireClusterAuthorityWritable(s); err != nil {
			return "", err
		}
		if _, current, err := backend.StatPoint(ctx, point.Path); err != nil || current != digest {
			return "", ErrBackupConflict
		}
		if _, err := backend.Publish(ctx, path.Join(point.Path, digest, point.ID), full, files); err != nil {
			return "", err
		}
		if err := os.RemoveAll(dir); err != nil {
			return "", err
		}
		if err := os.Mkdir(dir, 0700); err != nil {
			return "", err
		}
		base, baseDigest, err = readRollingBase(ctx, backend, point.Path, original, digest)
	}
	if err != nil {
		return "", err
	}
	if err := backend.CopyPoint(ctx, base.location, dir, base.BackupManifest); err != nil {
		return "", err
	}
	for _, disk := range base.Disks {
		image := filepath.Join(dir, disk.Filename)
		size, err := inspectBackupCBTImage(image, "")
		if err != nil || size != sizes[disk.Target] {
			return "", backupPointDamaged("invalid consolidated backup image")
		}
		vmhost.TransferProgressFrom(ctx).Begin(protocol.BackupProgressCapture, 0, size)
		if err := vmhost.CompareBackupDisk(ctx, filepath.Join(source, disk.Filename), image, size); err != nil {
			return "", err
		}
	}
	if err := backend.SealBase(ctx, base.location, baseDigest); err != nil {
		return "", err
	}
	return baseDigest, checkBaseSeal(ctx, backend, base.location, baseDigest)
}
