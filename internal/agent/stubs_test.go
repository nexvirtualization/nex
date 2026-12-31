// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/nexvirtualization/nex/internal/vmhost"
	"github.com/nexvirtualization/nex/internal/vmhost/vmhosttest"
)

// TestMain stubs virsh on PATH so unstubbed calls fail as they do in CI. Otherwise
// virsh event --all --loop can repeatedly contact qemu:///system and trigger polkit
// prompts. Tests using fakeCommand prepend their own directory and take precedence.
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
	// Docker's API is a socket that is not there unless a test serves a fake one: a check for newer
	// application images must never reach the workstation's Docker and, through it, a registry.
	appsDockerSocket = filepath.Join(dir, "docker.sock")
	// An ejected host leaves its swarm; the workstation's Docker is not that host's.
	appsLeaveSwarm = func(context.Context) error { return nil }
	// SMB credentials are sealed with systemd-creds, which prompts the desktop user for
	// authentication; vmhost refuses the real tool inside any test binary.
	vmhost.SetSystemdCredsRunner(vmhosttest.FakeSystemdCreds)
	// Temporary directories stand in for mounted NFS and SMB shares.
	vmhost.SetStorageRootMounted(func(string) bool { return true })
	// Guest bridge stanzas go to an empty scratch directory, never to the host's /etc/network:
	// as root a native apply there leaves a stanza behind that later runs read as foreign.
	network, err := os.MkdirTemp("", "nex-test-network")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(network)
	defer vmhost.HostNetworkDirForTests(network)()
	return m.Run(), nil
}
