// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// setForTest replaces a package test seam for the duration of t.
func setForTest[T any](t testing.TB, p *T, v T) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

// fakeCommand prepends a temporary directory containing an executable shell script for name to PATH.
func fakeCommand(t *testing.T, name, body string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// stubStorageReady installs a fixed storageAccess response on managedStorageReadyFn for t.
// If access.Path is empty, the requested registration's Path is returned.
func stubStorageReady(t testing.TB, access storageAccess) {
	t.Helper()
	setForTest(t, &managedStorageReadyFn, func(_ context.Context, s protocol.StorageRegistration, _ uint64) (storageAccess, error) {
		out := access
		if out.Path == "" {
			out.Path = s.Path
		}
		return out, nil
	})
}

// testISOBytes returns a minimal valid ISO-9660 byte slice of size bytes (default 40 KiB).
func testISOBytes(size int) []byte {
	if size < 32774 {
		size = 40 << 10
	}
	b := make([]byte, size)
	copy(b[32769:], "CD001")
	return b
}

// writeTestISO writes a minimal valid ISO-9660 image to path (creating parent directories) and returns its bytes.
func writeTestISO(t testing.TB, path string, size ...int) []byte {
	t.Helper()
	n := 40 << 10
	if len(size) > 0 {
		n = size[0]
	}
	b := testISOBytes(n)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0644); err != nil {
		t.Fatal(err)
	}
	return b
}

// testFirmwareTemplates stands in for the UEFI variable templates and the owner of a VM's copy.
func testFirmwareTemplates(t testing.TB) {
	t.Helper()
	setForTest(t, &restoreOVMFDir, t.TempDir())
	setForTest(t, &backupNVRAMOwner, func(context.Context) (int, int, error) { return os.Getuid(), os.Getgid(), nil })
	for name, content := range map[string]string{"OVMF_VARS_4M.fd": "plain template", "OVMF_VARS_4M.ms.fd": "secure template"} {
		if err := os.WriteFile(filepath.Join(restoreOVMFDir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
}
