// SPDX-License-Identifier: AGPL-3.0-only
package nexupdate

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// TestMain stubs virsh so HostRunningVMs and the layer store fail consistently
// without touching the real hypervisor or triggering polkit. A missing source
// file keeps default engine settings from reading the host image's update source.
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
	ImageUpdatesConfig = filepath.Join(dir, "no-image-updates.conf")
	const refuse = "#!/bin/sh\necho \"refusing to run the host's $(basename $0) from a test\" >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "virsh"), []byte(refuse), 0o700); err != nil {
		return 0, err
	}
	if err := os.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH")); err != nil {
		return 0, err
	}
	return m.Run(), nil
}
