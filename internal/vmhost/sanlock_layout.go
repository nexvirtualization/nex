// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
)

// SanlockLockspacePath returns the legacy canonical lockspace file for one applied repository.
// The caller must first verify that repoPath is the matching, active shared NFS mount.
func SanlockLockspacePath(repoPath string) (string, error) {
	if !filepath.IsAbs(repoPath) || filepath.Clean(repoPath) != repoPath || repoPath == "/" {
		return "", errors.New("invalid sanlock repository path")
	}
	return filepath.Join(repoPath, ".nex-sanlock", "lockspace"), nil
}

// SanlockScopedLockspacePath returns the lockspace-specific lease file inside .nex-sanlock,
// used when the legacy .nex-sanlock/lockspace file already belongs to a different lockspace
// (for example a previous cluster, a detached registration, or an imported NFS repository).
func SanlockScopedLockspacePath(repoPath, lockspace string) (string, error) {
	legacy, err := SanlockLockspacePath(repoPath)
	if err != nil {
		return "", err
	}
	if !sanlockName(lockspace) {
		return "", errors.New("invalid sanlock lockspace name")
	}
	return filepath.Join(filepath.Dir(legacy), "lockspace-"+lockspace), nil
}

func validSanlockLockspacePath(path, lockspace string) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Base(filepath.Dir(path)) != ".nex-sanlock" {
		return false
	}
	base := filepath.Base(path)
	return base == "lockspace" || (sanlockName(lockspace) && base == "lockspace-"+lockspace)
}

// ResolveSanlockLockspacePath picks the deterministic lease file for lockspace on repoPath.
// Once a lockspace-scoped file exists it stays pinned to it; on a fresh export or when the
// legacy .nex-sanlock/lockspace already matches lockspace it uses the legacy path for
// compatibility; when legacy holds another valid lockspace it falls back to the scoped file
// without modifying the foreign file, and fails closed if legacy is unreadable.
func ResolveSanlockLockspacePath(ctx context.Context, repoPath, lockspace string) (string, error) {
	legacy, err := SanlockLockspacePath(repoPath)
	if err != nil {
		return "", err
	}
	scoped, err := SanlockScopedLockspacePath(repoPath, lockspace)
	if err != nil {
		return "", err
	}
	if _, err := os.Lstat(scoped); err == nil {
		return scoped, nil
	} else if !os.IsNotExist(err) {
		return "", errors.New("cluster lease file state is unavailable")
	}
	info, err := os.Lstat(legacy)
	if os.IsNotExist(err) {
		return legacy, nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("cluster lease file state is unavailable")
	}
	existing, err := readSanlockLockspaceName(ctx, legacy)
	if err != nil || !sanlockName(existing) {
		return "", errors.New("existing sanlock lockspace file could not be read")
	}
	if existing == lockspace {
		return legacy, nil
	}
	return scoped, nil
}

func SanlockAuthorityResourcePath(repoPath, clusterID string) (string, error) {
	if !storageID.MatchString(clusterID) {
		return "", errors.New("invalid sanlock cluster identity")
	}
	lockspace, err := SanlockLockspacePath(repoPath)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte("nex-cluster-authority-lease-v1\x00" + clusterID))
	return filepath.Join(filepath.Dir(lockspace), "authority-"+hex.EncodeToString(digest[:16])), nil
}

func SanlockAuthorityResourceKey(clusterID string) (string, error) {
	if !storageID.MatchString(clusterID) {
		return "", errors.New("invalid sanlock cluster identity")
	}
	digest := sha256.Sum256([]byte("nex-cluster-authority-lease-v1\x00" + clusterID))
	return "nex-authority-" + hex.EncodeToString(digest[:16]), nil
}

func SanlockAuthorityLease(clusterID, lockspace, repoPath string) (SanlockResource, error) {
	path, err := SanlockAuthorityResourcePath(repoPath, clusterID)
	if err != nil {
		return SanlockResource{}, err
	}
	key, err := SanlockAuthorityResourceKey(clusterID)
	if err != nil || !sanlockName(lockspace) {
		return SanlockResource{}, errors.New("invalid sanlock authority lockspace")
	}
	return SanlockResource{Lockspace: lockspace, Key: key, Path: path}, nil
}

// SanlockVMResourcePath is stable across cluster members and unique to the VM/repository pair.
func SanlockVMResourcePath(repoPath, vmID, repositoryID string) (string, error) {
	if !uuidPattern.MatchString(vmID) || !storageID.MatchString(repositoryID) {
		return "", errors.New("invalid sanlock VM resource identity")
	}
	lockspace, err := SanlockLockspacePath(repoPath)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte("nex-vm-repo-lease-v1\x00" + vmID + "\x00" + repositoryID))
	return filepath.Join(filepath.Dir(lockspace), "vm-"+hex.EncodeToString(digest[:16])), nil
}
