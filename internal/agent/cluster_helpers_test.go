// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func setAgentSeam[T any](t *testing.T, p *T, v T) {
	t.Helper()
	prev := *p
	*p = v
	t.Cleanup(func() { *p = prev })
}

func servePeerTLS(t *testing.T, s *Store, handler http.Handler) *httptest.Server {
	t.Helper()
	config, err := ClusterPeerTLSConfig(s)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

// serveMemberPeer starts the member's own peer listener and records it on the master as
// that member's advertised origin, which is the only endpoint a master will contact.
func serveMemberPeer(t *testing.T, master, member *Store) *httptest.Server {
	t.Helper()
	server := servePeerTLS(t, member, ClusterPeerHandler(member))
	setMemberPeerOrigin(t, master, member.State.HostID, server.URL)
	t.Cleanup(func() { ClearClusterReplicaStateForTest(master); ClearClusterReplicaStateForTest(member) })
	return server
}

func setMemberPeerOrigin(t *testing.T, master *Store, hostID, origin string) {
	t.Helper()
	editPeerState(t, master, func(state *clusterPeerState) {
		for i := range state.Membership.Members {
			if state.Membership.Members[i].HostID == hostID {
				state.Membership.Members[i].PeerOrigin = origin
			}
		}
	})
}

func setMemberStatus(t *testing.T, master *Store, hostID, status string) {
	t.Helper()
	editPeerState(t, master, func(state *clusterPeerState) {
		for i := range state.Membership.Members {
			if state.Membership.Members[i].HostID == hostID {
				state.Membership.Members[i].Status = status
			}
		}
	})
}

func loadClusterVMStateForTest(t *testing.T, s *Store) clusterVMState {
	t.Helper()
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func clusterVMRecords(t *testing.T, s *Store) map[string]clusterVMRecord {
	t.Helper()
	return loadClusterVMStateForTest(t, s).VMs
}

func clusterVMInventoryOf(t *testing.T, s *Store, host string) clusterVMInventory {
	t.Helper()
	return loadClusterVMStateForTest(t, s).Inventory[host]
}

func saveClusterVMState(t *testing.T, s *Store, state clusterVMState) {
	t.Helper()
	if state.Inventory == nil {
		state.Inventory = map[string]clusterVMInventory{}
	}
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
}

func reportedRecoveryManifest(t *testing.T, s *Store, repo protocol.StorageRegistration) protocol.StorageRecoveryManifest {
	t.Helper()
	reported := ClusterStorageRecoveryManifests(s, []protocol.StorageRegistration{repo})[0].RecoveryManifest
	if reported == nil {
		t.Fatal("the master reported no recovery manifest")
	}
	return *reported
}

func countCall(mu *sync.Mutex, calls *[]string, call string) int {
	mu.Lock()
	defer mu.Unlock()
	n := 0
	for _, c := range *calls {
		if c == call {
			n++
		}
	}
	return n
}

func requireOFDLocks(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Skipf("kernel/filesystem does not support OFD locks: %v", err)
	}
}
