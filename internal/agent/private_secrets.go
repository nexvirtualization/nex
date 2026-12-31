// SPDX-License-Identifier: AGPL-3.0-only
package agent

// Root-private local secrets (backup repository credentials) live outside the managed-storage
// journal and inventory, under the directory the removed storage-cluster feature introduced.

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/nexvirtualization/nex/internal/vmhost"
)

const clusterSecretDirectory = "storage-cluster/secrets"

var clusterSecretMu sync.Mutex

func clusterSecretDir(s *Store) (string, error) {
	if s == nil || !filepath.IsAbs(s.dir) || filepath.Clean(s.dir) != s.dir {
		return "", errors.New("invalid cluster secret directory")
	}
	dir := filepath.Join(s.dir, clusterSecretDirectory)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return "", errors.New("cluster secret directory must be private")
	}
	return dir, nil
}

func readClusterSecret(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return nil, errors.New("cluster secret receipt is unsafe")
	}
	return os.ReadFile(path)
}

func privateReference() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func writePrivate(path string, data []byte, mode os.FileMode) error {
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm() != mode {
			return errors.New("cluster secret path is unsafe")
		}
		if old, readErr := os.ReadFile(path); readErr == nil && string(old) == string(data) {
			return nil
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return vmhost.AtomicWrite(path, data, mode)
}
