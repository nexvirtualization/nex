// SPDX-License-Identifier: AGPL-3.0-only
package nexupdate

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/nexvirtualization/nex/internal/vmhost"
)

// ApplicationHardwareStateFormat is the state_format that reads application-owned devices, their
// HA fallback and USB device claims.
const ApplicationHardwareStateFormat = 7

// AppNetworkPolicyStateFormat is the lowest state_format that enforces application network policy.
const AppNetworkPolicyStateFormat = 8

// AppNetworkPolicyStateMarker is written before a host runs policy-bearing applications, and is never removed.
const AppNetworkPolicyStateMarker = "app-network-policy.active"

// HostPowerStateFormat reads retained host power intents and dispatch receipts.
const HostPowerStateFormat = 9

// HostPowerStateMarker is written before Core keeps host power state and is never removed.
const HostPowerStateMarker = "host-power.active"

// BuiltInZFSStateFormat is the first image with OpenZFS in the base image.
const BuiltInZFSStateFormat = 12

// BuiltInZFSStateMarker is written before Core provisions a ZFS pool, and is never removed.
const BuiltInZFSStateMarker = "builtin-zfs.active"

// AppSwarmNetworksStateFormat is the lowest state_format that reads and verifies custom Docker
// Swarm overlay networks in ClusterMembership.Apps.
const AppSwarmNetworksStateFormat = 13

// AppSwarmNetworksStateMarker is written before Core persists or replicates custom Docker Swarm
// network records, and is never removed.
const AppSwarmNetworksStateMarker = "app-swarm-networks.active"

// StorageLayoutStateFormat is the first state_format that keeps Core state under
// vmhost.AgentStateDir.
const StorageLayoutStateFormat = 14

// BackupRewriteStateFormat is the first state_format of the backup and restore rewrite. Every
// format below it reads state from the same directory, so it is the floor of any host with state.
const BackupRewriteStateFormat = 15

// preLayoutAgentStateDir is where images before StorageLayoutStateFormat kept Core state.
const preLayoutAgentStateDir = "/var/lib/nex-core-agent"

// RequiredStateFormat is the lowest state_format an image must have to read this host's retained
// state: BackupRewriteStateFormat once the agent state directory holds anything, and 0 when it is
// missing or empty. Anything else there, including a symlink or an unreadable directory, counts as
// holding state. root is "/" on a host.
func RequiredStateFormat(root string) int {
	dir := filepath.Join(root, vmhost.AgentStateDir)
	st, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return 0
	}
	if err == nil && st.IsDir() {
		if entries, err := os.ReadDir(dir); err == nil && len(entries) == 0 {
			return 0
		}
	}
	return BackupRewriteStateFormat
}

// HasPreLayoutState reports whether root holds Core state from an image before
// StorageLayoutStateFormat. Nothing reads that layout, so such a host must be reinstalled.
func HasPreLayoutState(root string) bool {
	_, err := os.Lstat(filepath.Join(root, preLayoutAgentStateDir))
	return !errors.Is(err, fs.ErrNotExist)
}
