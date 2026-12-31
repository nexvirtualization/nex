// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"os"
	"testing"
	"time"
)

func TestClusterCAIsDurableAndPrivate(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	member := peerStore(t, "member-1", "cluster-2")
	csr, err := ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = CreateClusterJoinOffer(s, "https://master.example.test", member.State.HostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	state, err := loadClusterPeer(s)
	if err != nil || state.CAKeyPEM == "" || state.Membership.MasterHostID != "master-1" {
		t.Fatalf("cluster CA state = %#v, %v", state, err)
	}
	info, err := os.Stat(clusterStatePath(s))
	if err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatalf("cluster peer state is not private: %v %v", info, err)
	}
}

// A peer TLS handshake must not wait for clusterPeerMu: its holders can be stuck on a stalled
// storage mount or a libvirt call.
func TestClusterTLSConfigDoesNotWaitForClusterPeerLock(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	done := make(chan error, 1)
	go func() { _, err := clusterTLSConfig(s); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("clusterTLSConfig blocked on clusterPeerMu")
	}
}
