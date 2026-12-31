// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// A consolidated point keeps its original ID and local backing filename.
// Only its physical repository location and disk digests change.
type backupChainPoint struct {
	protocol.BackupManifest
	location string
}

// Descendants still bind the original manifest after consolidation. Only a
// sealed replacement with the old parent gone can supersede damaged artifacts.
func statBackupRestoreManifest(ctx context.Context, backend backupRepositoryStorage, pointPath string) (protocol.BackupManifest, string, error) {
	m, digest, damaged, err := statListedPoint(ctx, backend, pointPath)
	if err != nil || !damaged {
		return m, digest, err
	}
	if m.CBT != nil && m.CBT.Depth > 0 {
		chain, err := resolveBackupCBT(ctx, backend, pointPath, m)
		if err != nil {
			return protocol.BackupManifest{}, "", err
		}
		if len(chain) == 1 {
			return m, digest, nil
		}
	}
	return protocol.BackupManifest{}, "", backupPointDamaged("backup " + pointPath + " is missing an artifact or one changed size")
}

// resolveBackupCBT returns the validated chain in leaf-to-root order. It reads the repository afresh, once,
// unless backend is a session already.
func resolveBackupCBT(ctx context.Context, backend backupRepositoryStorage, pointPath string, leaf protocol.BackupManifest) ([]backupChainPoint, error) {
	if leaf.CBT == nil || leaf.Valid() != nil || !protocol.ValidBackupPointPath(pointPath, leaf.RecoveryPointID) {
		return nil, ErrBackupInvalid
	}
	if sessioner, ok := backend.(backupRepositorySessioner); ok && leaf.CBT.Depth > 0 {
		session, done, err := sessioner.session(ctx)
		if err != nil {
			return nil, err
		}
		defer done()
		backend = session
	}
	chain := []backupChainPoint{{leaf, pointPath}}
	seen := map[string]bool{leaf.RecoveryPointID: true}
	var childDamaged bool
	var childDigest string
	for child := leaf; child.CBT != nil && child.CBT.Depth > 0; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		link := child.CBT
		if seen[link.ParentID] {
			return nil, backupPointDamaged("backup checkpoint chain contains a cycle")
		}
		parentPath := path.Join(path.Dir(pointPath), link.ParentID)
		parent, digest, damaged, err := statListedPoint(ctx, backend, parentPath)
		if errors.Is(err, os.ErrNotExist) {
			// Until the old parent is removed the original chain is authoritative,
			// even if a merge was interrupted after publishing its replacement.
			i := len(chain) - 1
			base, baseErr := verifiedRollingBase(ctx, backend, chain[i].location, child, childDigest)
			if baseErr == nil {
				chain[i] = base
				break
			}
			if !errors.Is(baseErr, os.ErrNotExist) {
				return nil, baseErr
			}
			return nil, backupPointDamaged("the backup " + link.ParentID + " that this one builds on is missing")
		}
		if err != nil {
			return nil, fmt.Errorf("read backup checkpoint %s: %w", link.ParentID, err)
		}
		if childDamaged || damaged && parent.CBT != nil && parent.CBT.Depth == 0 {
			return nil, backupPointDamaged("backup checkpoint is missing an artifact or one changed size")
		}
		if digest != link.ParentSHA256 || parent.Valid() != nil || parent.RecoveryPointID != link.ParentID ||
			parent.RepositoryID != leaf.RepositoryID || parent.ClusterID != leaf.ClusterID ||
			parent.SourceVMID != leaf.SourceVMID || parent.PolicyID != leaf.PolicyID || parent.DiskIdentitySHA256 != leaf.DiskIdentitySHA256 ||
			parent.CBT == nil || parent.CBT.RootID != link.RootID || parent.CBT.Depth != link.Depth-1 ||
			len(parent.Disks) != len(child.Disks) {
			return nil, backupPointDamaged("backup checkpoint parent does not match its manifest link")
		}
		for _, disk := range child.Disks {
			if backupCBTDisk(parent, disk.Target).Target == "" {
				return nil, backupPointDamaged("backup checkpoint parent disk set differs")
			}
		}
		seen[parent.RecoveryPointID] = true
		chain = append(chain, backupChainPoint{parent, parentPath})
		child, childDigest, childDamaged = parent, digest, damaged
	}
	return chain, nil
}

func backupCBTDisk(m protocol.BackupManifest, target string) protocol.BackupDiskArtifact {
	for _, disk := range m.Disks {
		if disk.Target == target {
			return disk
		}
	}
	return protocol.BackupDiskArtifact{}
}

// stageBackupCBTImages copies and inspects a chain in a private scratch directory owned by the
// caller, each point in its own sibling directory, and returns each disk's virtual size.
func stageBackupCBTImages(ctx context.Context, backend backupRepositoryStorage, repositoryPointPath string, manifest protocol.BackupManifest, workRoot string) (map[string]int64, error) {
	if !filepath.IsAbs(workRoot) {
		return nil, ErrBackupInvalid
	}
	chain, err := resolveBackupCBT(ctx, backend, repositoryPointPath, manifest)
	if err != nil {
		return nil, err
	}
	if err := checkBackupCBTStagingSpace(workRoot, chain, 0); err != nil {
		return nil, err
	}
	for _, point := range chain {
		localDir := filepath.Join(workRoot, point.RecoveryPointID)
		if err := os.Mkdir(localDir, 0700); err != nil {
			return nil, err
		}
		if err := backend.CopyPoint(ctx, point.location, localDir, point.BackupManifest); err != nil {
			return nil, err
		}
	}
	return inspectStagedChain(ctx, workRoot, chain)
}

// Verify each backing reference before passing a disk to QEMU. On long
// histories flatten intermediate scratch images so QEMU never has to open
// the entire retained history at once. The repository is untouched.
func inspectStagedChain(ctx context.Context, workRoot string, chain []backupChainPoint) (map[string]int64, error) {
	sizes := map[string]int64{}
	for i := len(chain) - 1; i >= 0; i-- {
		point := chain[i]
		for _, disk := range point.Disks {
			var backing string
			if i+1 < len(chain) {
				parent := chain[i+1]
				backing = "../" + parent.RecoveryPointID + "/" + backupCBTDisk(parent.BackupManifest, disk.Target).Filename
			}
			size, err := inspectBackupCBTImage(filepath.Join(workRoot, point.RecoveryPointID, disk.Filename), backing)
			if err != nil {
				return nil, fmt.Errorf("inspect backup checkpoint %s disk %s: %w", point.RecoveryPointID, disk.Target, err)
			}
			if expected, ok := sizes[disk.Target]; ok && expected != size {
				return nil, backupPointDamaged("backup checkpoint disk virtual size changed")
			}
			sizes[disk.Target] = size
			if i > 0 && (len(chain)-i)%backupFlattenInterval == 0 {
				src := filepath.Join(workRoot, point.RecoveryPointID, disk.Filename)
				dest := src + ".flat"
				if err := os.Remove(dest); err != nil && !errors.Is(err, os.ErrNotExist) {
					return nil, err
				}
				if err := checkBackupCBTStagingSpace(workRoot, nil, uint64(size)+uint64(size)/16); err != nil {
					return nil, err
				}
				if err := vmhost.CaptureBackupDisk(ctx, src, dest, size); err != nil {
					return nil, err
				}
				if err := vmhost.CompareBackupDisk(ctx, src, dest, size); err != nil {
					return nil, err
				}
				if err := os.Rename(dest, src); err != nil {
					return nil, err
				}
			}
		}
	}

	return sizes, nil
}

// stageRestorePoint copies the point at pointPath, and for an incremental every parent of its
// chain, into staging: each point in its own folder, every artifact's SHA-256 checked as it is
// copied and every disk image's header checked so a layer names only its own parent. A point
// staged whole by an earlier attempt is kept; one that does not verify is copied again. It returns
// the leaf's disks and firmware for the restore to write from.
func stageRestorePoint(ctx context.Context, backend backupRepositoryStorage, pointPath, staging string, manifest protocol.BackupManifest) (vmhost.RestoreSource, error) {
	if !filepath.IsAbs(staging) {
		return vmhost.RestoreSource{}, ErrBackupInvalid
	}
	chain := []backupChainPoint{{manifest, pointPath}}
	if manifest.CBT != nil {
		var err error
		if chain, err = resolveBackupCBT(ctx, backend, pointPath, manifest); err != nil {
			return vmhost.RestoreSource{}, err
		}
	}
	if err := os.MkdirAll(staging, 0700); err != nil {
		return vmhost.RestoreSource{}, err
	}
	for i := len(chain) - 1; i >= 0; i-- {
		point := chain[i]
		dir := filepath.Join(staging, point.RecoveryPointID)
		if verifyStagedPoint(ctx, dir, point.BackupManifest) != nil {
			if err := os.RemoveAll(dir); err != nil {
				return vmhost.RestoreSource{}, err
			}
			if err := os.Mkdir(dir, 0700); err != nil {
				return vmhost.RestoreSource{}, err
			}
			if err := backend.CopyPoint(ctx, point.location, dir, point.BackupManifest); err != nil {
				// A member can start staging before the master sees its run.
				// Retry only when retention actually shortened the chain.
				if i == 0 || ctx.Err() != nil {
					return vmhost.RestoreSource{}, err
				}
				fresh, resolveErr := resolveBackupCBT(ctx, backend, pointPath, manifest)
				if resolveErr != nil || len(fresh) >= len(chain) {
					return vmhost.RestoreSource{}, err
				}
				for _, obsolete := range chain[len(fresh):] {
					if err := os.RemoveAll(filepath.Join(staging, obsolete.RecoveryPointID)); err != nil {
						return vmhost.RestoreSource{}, err
					}
				}
				chain = fresh
				i = len(chain)
			}
		}
	}
	if _, err := inspectStagedChain(ctx, staging, chain); err != nil {
		return vmhost.RestoreSource{}, err
	}
	manifest = chain[0].BackupManifest
	src := vmhost.RestoreSource{Dir: staging}
	for _, disk := range manifest.Disks {
		disk.Filename = path.Join(manifest.RecoveryPointID, disk.Filename)
		src.Disks = append(src.Disks, disk)
	}
	for _, firmware := range manifest.Firmware {
		firmware.Filename = path.Join(manifest.RecoveryPointID, firmware.Filename)
		src.Firmware = append(src.Firmware, firmware)
	}
	return src, syncClusterBackupDirectory(staging)
}

// verifyStagedPoint checks that dir holds every artifact of point with its recorded digest.
func verifyStagedPoint(ctx context.Context, dir string, point protocol.BackupManifest) error {
	for _, artifact := range vmhost.BackupArtifacts(point) {
		digest, size, err := backupFileDigest(ctx, filepath.Join(dir, artifact.Filename))
		if err != nil || digest != artifact.SHA256 || size != artifact.Size {
			return errors.New("staged backup file differs from its manifest")
		}
	}
	return nil
}

// Read the image header directly so QEMU cannot follow an external reference
// before the complete staged chain has been checked.
func inspectBackupCBTImage(filename, backing string) (int64, error) {
	f, err := os.Open(filename)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	invalid := backupPointDamaged("qcow2 header or external reference is invalid")
	var header [104]byte
	if _, err := f.ReadAt(header[:], 0); errors.Is(err, io.EOF) {
		return 0, invalid
	} else if err != nil {
		return 0, err
	}
	u32 := binary.BigEndian.Uint32
	u64 := binary.BigEndian.Uint64
	version, clusterBits := u32(header[4:]), u32(header[20:])
	size := int64(u64(header[24:]))
	if u32(header[:]) != 0x514649fb || (version != 2 && version != 3) || clusterBits < 9 || clusterBits > 21 || size <= 0 {
		return 0, invalid
	}
	clusterSize := 1 << clusterBits
	start := 72
	if version == 3 {
		// The external data file feature must be rejected even if its filename is absent.
		if u64(header[72:])&(1<<2) != 0 {
			return 0, invalid
		}
		start = int(u32(header[100:]))
		if start < len(header) || start%8 != 0 {
			return 0, invalid
		}
	}
	offset, length := u64(header[8:]), u32(header[16:])
	end := clusterSize
	if backing == "" {
		if offset != 0 || length != 0 {
			return 0, invalid
		}
	} else {
		if offset > uint64(clusterSize) || length != uint32(len(backing)) || offset+uint64(length) > uint64(clusterSize) {
			return 0, invalid
		}
		end = int(offset)
		raw := make([]byte, length)
		if _, err := f.ReadAt(raw, int64(offset)); err != nil || string(raw) != backing {
			return 0, invalid
		}
	}
	if start > end {
		return 0, invalid
	}
	for pos := start; pos+8 <= end; {
		var extension [8]byte
		if _, err := f.ReadAt(extension[:], int64(pos)); err != nil {
			return 0, invalid
		}
		kind, length := u32(extension[:]), int(u32(extension[4:]))
		if kind == 0 {
			break
		}
		pos += len(extension)
		if length > end-pos || kind == 0x44415441 { // external data filename
			return 0, invalid
		}
		if kind == 0xe2792aca { // backing format
			var format [5]byte
			if backing == "" || length != len(format) {
				return 0, invalid
			}
			if _, err := f.ReadAt(format[:], int64(pos)); err != nil || string(format[:]) != "qcow2" {
				return 0, invalid
			}
		}
		pos += (length + 7) &^ 7
	}
	return size, nil
}
