// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// memberRow is one host's row of the membership a store currently holds.
func memberRow(t *testing.T, s *Store, hostID string) protocol.ClusterMember {
	t.Helper()
	for _, member := range peerState(t, s).Membership.Members {
		if member.HostID == hostID {
			return member
		}
	}
	t.Fatalf("no row for %s", hostID)
	return protocol.ClusterMember{}
}

// labStorageLease is a prepared storage-lease configuration over the given NFS repositories
// (sorted IDs), the first being the authority repository. Every repository carries the identity
// labSharedStorage registers, at generation 1.
func labStorageLease(clusterID string, repositoryIDs ...string) *protocol.ClusterStorageLeaseConfig {
	lease := &protocol.ClusterStorageLeaseConfig{
		AuthorityRepositoryID: repositoryIDs[0], IOTimeoutSeconds: 10, HostDeadSeconds: 80, FenceTimeoutSeconds: 120,
		PreparedGeneration: 1,
	}
	for _, id := range repositoryIDs {
		lease.Repositories = append(lease.Repositories, protocol.ClusterStorageLeaseRepository{
			RepositoryID: id, RepositoryGeneration: 1, Lockspace: protocol.ClusterStorageLeaseLockspaceName(clusterID, id),
			RepositoryIdentity: protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/exports", FilesystemID: "nfs-fs-1"}},
		})
	}
	return lease
}

// setLabStorageLease records lease in the membership this store holds, as the master's
// durable storage-lease selection would.
func setLabStorageLease(t *testing.T, s *Store, lease *protocol.ClusterStorageLeaseConfig) {
	t.Helper()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil {
		t.Fatal(err)
	}
	state.Membership.StorageLease = lease
	if err = state.Membership.Valid(); err != nil {
		t.Fatalf("lab storage lease: %v", err)
	}
	if err = saveClusterPeer(s, state); err != nil {
		t.Fatal(err)
	}
}

// stubClusterSanlockHostState answers every sanlock host-lease read for one test.
func stubClusterSanlockHostState(t *testing.T, answer func(lockspace string, hostID uint64) (string, error)) {
	t.Helper()
	previous := clusterSanlockHostState
	clusterSanlockHostState = func(_ context.Context, lockspace string, hostID uint64) (string, error) {
		return answer(lockspace, hostID)
	}
	t.Cleanup(func() { clusterSanlockHostState = previous })
}
