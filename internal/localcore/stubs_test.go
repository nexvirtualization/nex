// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/nexvirtualization/nex/internal/vmhost"
	"github.com/nexvirtualization/nex/internal/vmhost/vmhosttest"
)

// TestMain puts a failing virsh stub first on PATH to match CI and keep tests
// off qemu:///system. Retrying event listeners can trigger repeated polkit prompts.
// Tests using fakeCommand prepend their own directory and override this stub.
func TestMain(m *testing.M) {
	code, err := runWithStubbedHostTools(m)
	if err != nil {
		fmt.Fprintln(os.Stderr, "test stub setup:", err)
		os.Exit(1)
	}
	os.Exit(code)
}

func runWithStubbedHostTools(m *testing.M) (int, error) {
	dir, err := os.MkdirTemp("", "nex-test-stubs")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(dir)
	const refuse = "#!/bin/sh\necho \"refusing to run the host's $(basename $0) from a test\" >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "virsh"), []byte(refuse), 0o700); err != nil {
		return 0, err
	}
	if err := os.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH")); err != nil {
		return 0, err
	}
	vmhost.SetSystemdCredsRunner(vmhosttest.FakeSystemdCreds)
	// Temporary directories stand in for mounted NFS and SMB shares.
	vmhost.SetStorageRootMounted(func(string) bool { return true })
	return m.Run(), nil
}
