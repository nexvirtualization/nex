// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupStagingAvailableBytesFallbackAndNonDir(t *testing.T) {
	dir := t.TempDir()
	existing, err := BackupStagingAvailableBytes(dir)
	if err != nil || existing == 0 {
		t.Fatalf("existing dir: %d, %v", existing, err)
	}
	missing := filepath.Join(dir, "not-created-yet")
	fallback, err := BackupStagingAvailableBytes(missing)
	if err != nil || fallback == 0 {
		t.Fatalf("missing child fallback: %d, %v", fallback, err)
	}
	if _, err := os.Lstat(missing); !os.IsNotExist(err) {
		t.Fatalf("BackupStagingAvailableBytes created %s: %v", missing, err)
	}
	file := filepath.Join(dir, "regular-file")
	if err := os.WriteFile(file, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := BackupStagingAvailableBytes(file); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("regular file accepted or unexpected error: %v", err)
	}
}
