// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// BackupVolumesFolder is the point subfolder holding an application point's folder archives.
const BackupVolumesFolder = "volumes"

// BackupArtifacts lists the files a manifest names, by point-relative filename, size and
// digest: disks, firmware and an application point's folder archives under volumes/.
func BackupArtifacts(manifest protocol.BackupManifest) []protocol.BackupDiskArtifact {
	artifacts := slices.Clone(manifest.Disks)
	for _, fw := range manifest.Firmware {
		artifacts = append(artifacts, protocol.BackupDiskArtifact{Filename: fw.Filename, Size: fw.Size, SHA256: fw.SHA256})
	}
	for _, volume := range manifest.Volumes {
		artifacts = append(artifacts, protocol.BackupDiskArtifact{Filename: volume.Filename, Size: volume.Size, SHA256: volume.SHA256})
	}
	return artifacts
}

// ErrBackupArtifactChanged reports a published point whose volumes folder or one of whose
// artifacts is missing, not what the manifest names, or not its recorded size.
var ErrBackupArtifactChanged = errors.New("a published backup file is missing or changed")

// checkBackupVolumesFolder refuses an application point whose volumes entry is not a real
// folder, so its archives are never read through a symlink.
func checkBackupVolumesFolder(pointDir string, manifest protocol.BackupManifest) error {
	if len(manifest.Volumes) == 0 {
		return nil
	}
	info, err := os.Lstat(filepath.Join(pointDir, BackupVolumesFolder))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err != nil || !info.IsDir() {
		return ErrBackupArtifactChanged
	}
	return nil
}

func validatePublishedBackupPoint(ctx context.Context, pointDir string, manifest protocol.BackupManifest) error {
	if err := checkBackupVolumesFolder(pointDir, manifest); err != nil {
		return err
	}
	for _, artifact := range BackupArtifacts(manifest) {
		if same, err := fileHolds(ctx, filepath.Join(pointDir, artifact.Filename), artifact.SHA256, artifact.Size); err != nil {
			return err
		} else if !same {
			return errors.New("published backup artifact digest mismatch")
		}
	}
	return nil
}

// CheckPublishedBackupArtifactSizes cheaply confirms every artifact named by the
// manifest is a regular file of the recorded size. Only a published manifest,
// written after its artifacts were verified, may rely on it; restore still hashes.
// A file it cannot look at, as on an I/O error, is returned as that error.
func CheckPublishedBackupArtifactSizes(pointDir string, manifest protocol.BackupManifest) error {
	if err := checkBackupVolumesFolder(pointDir, manifest); err != nil {
		return err
	}
	for _, artifact := range BackupArtifacts(manifest) {
		info, err := os.Lstat(filepath.Join(pointDir, artifact.Filename))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err != nil || !info.Mode().IsRegular() || info.Size() != artifact.Size {
			return ErrBackupArtifactChanged
		}
	}
	return nil
}
