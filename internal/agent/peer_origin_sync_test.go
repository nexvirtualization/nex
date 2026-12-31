// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func startStorePeerTLS(t *testing.T, s *Store) *httptest.Server {
	t.Helper()
	cfg, err := ClusterPeerTLSConfig(s)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(ClusterPeerHandler(s))
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestSyncClusterPeerOriginMasterMovesAndRevertsAndMemberFollows(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	prevListen := ClusterPeerListen
	t.Cleanup(func() { ClusterPeerListen = prevListen })

	ctx := context.Background()
	if err := PushClusterAuthorityReplicas(ctx, master, 5*time.Second); err != nil {
		t.Fatal(err)
	}

	// Simulate master moving to a new IP (e.g. management-network change or rollback)
	// while the old IP stops answering.
	masterB := startStorePeerTLS(t, master)
	lab.drop("master-1", "*")
	ClusterPeerListen = masterB.Listener.Addr().String()

	if err := SyncClusterPeerOrigin(ctx, master); err != nil {
		t.Fatalf("master SyncClusterPeerOrigin(B): %v", err)
	}
	if got, err := ClusterMasterURL(master); err != nil || got != masterB.URL {
		t.Fatalf("master ClusterMasterURL = %q (%v), want %q", got, err, masterB.URL)
	}
	if row := clusterMember(t, master, "master-1"); row.PeerOrigin != masterB.URL {
		t.Fatalf("master peer_origin = %q, want %q", row.PeerOrigin, masterB.URL)
	}

	if err := PushClusterAuthorityReplicas(ctx, master, 5*time.Second); err != nil {
		t.Fatalf("PushClusterAuthorityReplicas(B): %v", err)
	}
	if got, err := ClusterMasterURL(member); err != nil || got != masterB.URL {
		t.Fatalf("member ClusterMasterURL after master moved = %q (%v), want %q", got, err, masterB.URL)
	}
	if row := clusterMember(t, member, "master-1"); row.PeerOrigin != masterB.URL {
		t.Fatalf("member copy of master peer_origin = %q, want %q", row.PeerOrigin, masterB.URL)
	}

	// Prove the member can reach the master at the new origin over mTLS.
	if err := AdvertiseClusterPeerOrigin(ctx, member, lab.origin["member-1"]); err != nil {
		t.Fatalf("member cannot reach master at new origin %s: %v", masterB.URL, err)
	}

	// Simulate master moving again (e.g. reverting to another address) and verify member follows.
	masterC := startStorePeerTLS(t, master)
	masterB.Close()
	ClusterPeerListen = masterC.Listener.Addr().String()

	if err := SyncClusterPeerOrigin(ctx, master); err != nil {
		t.Fatalf("master SyncClusterPeerOrigin(C): %v", err)
	}
	if err := PushClusterAuthorityReplicas(ctx, master, 5*time.Second); err != nil {
		t.Fatalf("PushClusterAuthorityReplicas(C): %v", err)
	}
	if got, err := ClusterMasterURL(member); err != nil || got != masterC.URL {
		t.Fatalf("member ClusterMasterURL after second move = %q (%v), want %q", got, err, masterC.URL)
	}
}

func TestSyncClusterPeerOriginMemberReAdvertisesOnAddressChange(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	prevListen := ClusterPeerListen
	t.Cleanup(func() { ClusterPeerListen = prevListen })

	memberB := startStorePeerTLS(t, member)
	ClusterPeerListen = memberB.Listener.Addr().String()

	if err := SyncClusterPeerOrigin(context.Background(), member); err != nil {
		t.Fatalf("member SyncClusterPeerOrigin: %v", err)
	}
	if row := clusterMember(t, master, "member-1"); row.PeerOrigin != memberB.URL {
		t.Fatalf("master recorded member peer_origin = %q, want %q", row.PeerOrigin, memberB.URL)
	}
	if row := clusterMember(t, member, "member-1"); row.PeerOrigin != memberB.URL {
		t.Fatalf("member recorded own peer_origin = %q, want %q", row.PeerOrigin, memberB.URL)
	}

	// Simulate an unreachable IP leaving PendingPeerOrigin set, then rolling back to memberC:
	// RetryClusterPeerOrigin must advertise the live origin instead of the dead rolled-back IP.
	memberC := startStorePeerTLS(t, member)
	clusterPeerMu.Lock()
	st, err := loadClusterPeer(member)
	if err != nil {
		clusterPeerMu.Unlock()
		t.Fatal(err)
	}
	st.PendingPeerOrigin = "https://192.0.2.250:9444"
	if err := saveClusterPeer(member, st); err != nil {
		clusterPeerMu.Unlock()
		t.Fatal(err)
	}
	clusterPeerMu.Unlock()
	ClusterPeerListen = memberC.Listener.Addr().String()

	if err := RetryClusterPeerOrigin(context.Background(), member); err != nil {
		t.Fatalf("RetryClusterPeerOrigin after rollback: %v", err)
	}
	if row := clusterMember(t, master, "member-1"); row.PeerOrigin != memberC.URL {
		t.Fatalf("master recorded rolled-back member peer_origin = %q, want %q", row.PeerOrigin, memberC.URL)
	}
}

func TestSyncClusterPeerOriginPreservesFirstJoinAndOrder(t *testing.T) {
	prevListen := ClusterPeerListen
	t.Cleanup(func() { ClusterPeerListen = prevListen })

	// A fresh standalone master with no recorded peer origin must stay unset until first join
	// so an explicit master_url on the first invitation is still honored.
	standalone := peerStore(t, "master-fresh", "cluster-fresh")
	if err := EnsureClusterMembership(standalone); err != nil {
		t.Fatal(err)
	}
	ClusterPeerListen = "192.0.2.50:9444"
	if err := SyncClusterPeerOrigin(context.Background(), standalone); err != nil {
		t.Fatalf("standalone SyncClusterPeerOrigin: %v", err)
	}
	if row := clusterMember(t, standalone, "master-fresh"); row.PeerOrigin != "" {
		t.Fatalf("standalone master peer_origin = %q, want empty before first join", row.PeerOrigin)
	}

	// An out-of-order older replica generation must not overwrite a newer MasterURL.
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	if err := PushClusterAuthorityReplicas(context.Background(), master, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	want, err := ClusterMasterURL(member)
	if err != nil {
		t.Fatal(err)
	}
	if err := syncMemberMasterOrigin(member, "master-1", "https://192.0.2.99:9444", 0); err != nil {
		t.Fatalf("older syncMemberMasterOrigin: %v", err)
	}
	if got, err := ClusterMasterURL(member); err != nil || got != want {
		t.Fatalf("stale generation overwrote MasterURL: got %q (%v), want %q", got, err, want)
	}
}

func TestPeerOriginShouldFollowOwn(t *testing.T) {
	prevListen := ClusterPeerListen
	t.Cleanup(func() { ClusterPeerListen = prevListen })

	mustURL := func(raw string) *url.URL {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}

	ClusterPeerListen = ":9444"
	if !peerOriginShouldFollowOwn(mustURL("https://192.0.2.30:9444"), mustURL("https://192.0.2.165:9444")) {
		t.Fatal("expected wildcard listener on default port to follow non-loopback IP change")
	}
	if peerOriginShouldFollowOwn(mustURL("https://127.0.0.1:45123"), mustURL("https://192.0.2.165:9444")) {
		t.Fatal("wildcard default listener must not clobber loopback test server origin")
	}
	if peerOriginShouldFollowOwn(mustURL("https://master.example.test:9444"), mustURL("https://192.0.2.165:9444")) {
		t.Fatal("wildcard default listener must not replace a DNS hostname origin with a raw IP")
	}

	ClusterPeerListen = "127.0.0.1:9500"
	if !peerOriginShouldFollowOwn(mustURL("https://127.0.0.1:45123"), mustURL("https://127.0.0.1:9500")) {
		t.Fatal("explicit non-wildcard listen address should always update recorded origin")
	}
}
