// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// A host may be renamed only while no other live member of its cluster records the old name; its
// own membership row follows the new name.
func TestRenameClusterHost(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	renamed := 0
	rename := func() error { renamed++; return nil }
	row := func() string {
		membership, err := Membership(s)
		if err != nil {
			t.Fatal(err)
		}
		return membership.Members[0].Hostname
	}

	if err := RenameClusterHost(s, "lab-two", rename); err != nil || renamed != 1 || row() != "lab-two" {
		t.Fatalf("single-host cluster: err=%v renamed=%d row=%q", err, renamed, row())
	}
	if err := RenameClusterHost(s, "lab-three", func() error { return errors.New("disk full") }); err == nil || row() != "lab-two" {
		t.Fatalf("a failed rename must leave the record alone: err=%v row=%q", err, row())
	}

	setOther := func(status string) {
		t.Helper()
		clusterPeerMu.Lock()
		defer clusterPeerMu.Unlock()
		state, err := loadClusterPeer(s)
		if err != nil {
			t.Fatal(err)
		}
		state.Membership.Members = append(state.Membership.Members[:1], protocol.ClusterMember{HostID: "member-1", Hostname: "member-1", CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: status})
		if err = saveClusterPeer(s, state); err != nil {
			t.Fatal(err)
		}
	}
	setOther("ready")
	if err := RenameClusterHost(s, "lab-four", rename); !errors.Is(err, ErrClusterHostnameLocked) || renamed != 1 || row() != "lab-two" {
		t.Fatalf("multi-host cluster: err=%v renamed=%d row=%q", err, renamed, row())
	}
	// An ejected row is history, not a member that records this host's name.
	setOther("ejected")
	if err := RenameClusterHost(s, "lab-four", rename); err != nil || renamed != 2 || row() != "lab-four" {
		t.Fatalf("after eject: err=%v renamed=%d row=%q", err, renamed, row())
	}
}

// A host that is not enrolled has no cluster and can be renamed freely.
func TestRenameClusterHostWithoutACluster(t *testing.T) {
	s := peerStore(t, "", "")
	renamed := false
	if err := RenameClusterHost(s, "lab-one", func() error { renamed = true; return nil }); err != nil || !renamed {
		t.Fatalf("err=%v renamed=%v", err, renamed)
	}
}

// A rename that arrives while a join is waiting on the master is refused: the master records
// the name the join sent, and a join the master admitted must not end with another name.
func TestRenameDuringJoinIsRefused(t *testing.T) {
	osHostname = func() (string, error) { return "member-a.example.test", nil }
	t.Cleanup(func() { osHostname = os.Hostname })
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	for _, s := range []*Store{master, member} {
		if err := EnsureClusterMembership(s); err != nil {
			t.Fatal(err)
		}
	}
	csr, err := ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	joinHandler := ClusterPeerHandler(master)
	// Rehoming calls the master again after the join exchange; only the first request renames.
	var first atomic.Bool
	renameErr, renamed := make(chan error, 1), make(chan struct{}, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !first.Swap(true) {
			renameErr <- RenameClusterHost(member, "member-b.example.test", func() error { renamed <- struct{}{}; return nil })
		}
		joinHandler.ServeHTTP(w, r)
	}))
	config, err := ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	server.TLS = config
	server.StartTLS()
	defer server.Close()
	ca, offer, err := CreateClusterJoinOffer(master, server.URL, member.State.HostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	if err = JoinClusterPeer(context.Background(), member, server.URL, ca, offer); err != nil {
		t.Fatalf("join: %v", err)
	}
	if err = <-renameErr; !errors.Is(err, ErrClusterJoinInFlight) || len(renamed) != 0 {
		t.Fatalf("rename during the join: err=%v renamed=%d", err, len(renamed))
	}
	for name, s := range map[string]*Store{"master": master, "member": member} {
		if got := clusterMember(t, s, member.State.HostID).Hostname; got != "member-a.example.test" {
			t.Fatalf("%s records the member as %q", name, got)
		}
	}
	// The join is over, so the guard is released: the cluster, not the join, now decides.
	if err = RenameClusterHost(member, "member-b.example.test", func() error { return nil }); !errors.Is(err, ErrClusterHostnameLocked) {
		t.Fatalf("rename after the join: %v", err)
	}
}

func TestClusterMembershipRetainsHostnamesAcrossJoin(t *testing.T) {
	hostname := "master.example.test"
	osHostname = func() (string, error) { return hostname, nil }
	t.Cleanup(func() { osHostname = os.Hostname })
	master, member, _, invitation := clusterJoinLab(t)
	if got := clusterMember(t, master, master.State.HostID).Hostname; got != hostname {
		t.Fatalf("master hostname = %q", got)
	}
	hostname = "member.example.test"
	result, _ := ExecuteClusterJoin(context.Background(), member, clusterJoinCommand("join-hostname", member, invitation))
	if result.Status != "succeeded" {
		t.Fatalf("join result = %+v", result)
	}
	if got := clusterMember(t, master, member.State.HostID).Hostname; got != hostname {
		t.Fatalf("member hostname = %q", got)
	}
	if got := clusterMember(t, member, member.State.HostID).Hostname; got != hostname {
		t.Fatalf("member copy hostname = %q", got)
	}
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	membership.Members[1].Hostname = "bad\nname"
	if err := membership.Valid(); err == nil {
		t.Fatal("invalid durable hostname accepted")
	}
	if _, err := acceptPeerJoin(master, peerJoinRequest{Hostname: "bad\nname"}); err == nil {
		t.Fatal("invalid join hostname accepted")
	}
}

func TestJoinWithoutHostnameIsRefused(t *testing.T) {
	master, member, _, invitation := clusterJoinLab(t)
	csr, err := ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	offer, err := decodePeerOffer(invitation.Invitation)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acceptPeerJoin(master, peerJoinRequest{Offer: offer.Token, HostID: member.State.HostID, CSRPEM: csr}); err == nil {
		t.Fatal("Core joined without a hostname")
	}
	if got := len(peerState(t, master).Membership.Members); got != 1 {
		t.Fatalf("refused join changed membership: %d rows", got)
	}
}

func TestEveryJoiningMemberRecordsItsHostname(t *testing.T) {
	osHostname = func() (string, error) { return "core.example.test", nil }
	t.Cleanup(func() { osHostname = os.Hostname })
	master := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"member-1", "member-2"} {
		joinPeerMember(t, master, peerStore(t, id, "solo-"+id))
		if got := clusterMember(t, master, id).Hostname; got != "core.example.test" {
			t.Fatalf("%s hostname = %q", id, got)
		}
	}
}
