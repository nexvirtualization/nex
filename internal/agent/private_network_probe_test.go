// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestPrivateNetworkProbeRequiresFullSizeAndFreshToken(t *testing.T) {
	token := bytes.Repeat([]byte{1}, 32)
	frame, err := privateProbeFrame([]byte{2, 0, 0, 0, 0, 1}, token, 1450)
	if err != nil || !validPrivateProbeFrame(frame, token, 1450) {
		t.Fatalf("valid frame: %v", err)
	}
	if validPrivateProbeFrame(frame[:len(frame)-1], token, 1450) {
		t.Fatal("short frame accepted")
	}
	if validPrivateProbeFrame(frame, bytes.Repeat([]byte{2}, 32), 1450) {
		t.Fatal("different challenge accepted")
	}
	frame[len(frame)-1] ^= 1
	if validPrivateProbeFrame(frame, token, 1450) {
		t.Fatal("modified frame accepted")
	}
}

func TestPrivateNetworkCoordinatorRequiresEveryPairBothDirections(t *testing.T) {
	master := peerStore(t, "master-1", "cluster-1")
	a := peerStore(t, "member-a", "other-a")
	b := peerStore(t, "member-b", "other-b")
	c := peerStore(t, "member-c", "other-c")
	joinPeerMember(t, master, a)
	joinPeerMember(t, master, b)
	joinPeerMember(t, master, c)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	bridge, _ := vmhost.PrivateNetworkDevices("net-1")
	network := protocol.NetworkRegistration{ID: "net-1", ClusterID: "cluster-1", HostID: "master-1", Kind: "private", Source: bridge, Generation: 1, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "master-1", Interface: "eth0", Address: "192.0.2.1"}, {HostID: "member-a", Interface: "eth0", Address: "192.0.2.2"}, {HostID: "member-b", Interface: "eth0", Address: "192.0.2.3"}, {HostID: "member-c", Interface: "eth0", Address: "192.0.2.4"}}}}
	writeAppliedClusterNetwork(t, master, network)
	oldCall, oldWait := privateProbeCall, privateProbeWait
	t.Cleanup(func() {
		privateProbeCall, privateProbeWait = oldCall, oldWait
		ClearClusterNetworkAccessForTest(master)
	})
	privateProbeWait = func(context.Context) error { return nil }
	var paths []string
	var pathsMu sync.Mutex
	var running, peak atomic.Int32
	twoRunning := make(chan struct{})
	var sawTwo sync.Once
	privateProbeCall = func(_ context.Context, _ *Store, member protocol.ClusterMember, req privateProbeRequest) (privateProbeReply, error) {
		switch req.Action {
		case "observe":
			health := "healthy"
			if member.HostID == "member-a" {
				health = "degraded"
			}
			return privateProbeReply{PolicyVerified: true, Health: health}, nil
		case "arm":
			return privateProbeReply{ProbeID: "probe", Token: strings.Repeat("01", 32)}, nil
		case "send":
			now := running.Add(1)
			for old := peak.Load(); now > old && !peak.CompareAndSwap(old, now); old = peak.Load() {
			}
			if now >= 2 {
				sawTwo.Do(func() { close(twoRunning) })
			} else {
				select {
				case <-twoRunning:
				case <-time.After(time.Second):
				}
			}
			running.Add(-1)
			pathsMu.Lock()
			paths = append(paths, member.HostID+">"+req.PeerHostID)
			pathsMu.Unlock()
			return privateProbeReply{}, nil
		case "finish":
			return privateProbeReply{Heard: true}, nil
		}
		return privateProbeReply{}, errors.New("unexpected action")
	}
	if err := observePrivateNetwork(context.Background(), master, membership, network); err != nil {
		t.Fatal(err)
	}
	if peak.Load() < 2 {
		t.Fatal("independent pairs did not probe concurrently")
	}
	if len(paths) != 12 || !slices.Contains(paths, "member-a>member-b") || !slices.Contains(paths, "member-b>member-a") {
		t.Fatalf("missing peer paths: %v", paths)
	}
	rows := ClusterNetworkMemberAccess(master, []protocol.NetworkRegistration{network})[0].MemberAccess
	if len(rows) != 4 {
		t.Fatalf("missing host rows: %+v", rows)
	}
	for _, row := range rows {
		expected := "ready"
		if row.HostID == "member-a" {
			expected = "degraded"
		}
		if row.State != expected || row.ExpiresAt == nil || len(row.Peers) != 3 {
			t.Fatalf("unverified host row: %+v", row)
		}
	}
	changed := network
	changed.Generation++
	for _, row := range ClusterNetworkMemberAccess(master, []protocol.NetworkRegistration{changed})[0].MemberAccess {
		if row.State == "ready" {
			t.Fatal("old generation remained ready")
		}
	}
	clusterNetworkMu.Lock()
	expired := time.Now().Add(-time.Second)
	access := clusterNetworkAccessFor(master)[network.ID][master.State.HostID]
	access.ExpiresAt = &expired
	clusterNetworkAccessFor(master)[network.ID][master.State.HostID] = access
	clusterNetworkMu.Unlock()
	for _, row := range ClusterNetworkMemberAccess(master, []protocol.NetworkRegistration{network})[0].MemberAccess {
		if row.HostID == master.State.HostID && row.State == "ready" {
			t.Fatal("expired observation remained ready")
		}
	}
	previous := privateProbeCall
	privateProbeCall = func(ctx context.Context, s *Store, member protocol.ClusterMember, req privateProbeRequest) (privateProbeReply, error) {
		if req.Action == "send" && member.HostID == "member-a" && req.PeerHostID == "member-b" {
			return privateProbeReply{}, errors.New("path failed")
		}
		return previous(ctx, s, member, req)
	}
	if err := observePrivateNetwork(context.Background(), master, membership, network); err == nil {
		t.Fatal("failed pair was accepted")
	}
	for _, row := range ClusterNetworkMemberAccess(master, []protocol.NetworkRegistration{network})[0].MemberAccess {
		if row.State == "ready" {
			t.Fatal("failed pair produced a ready host")
		}
	}
}

func TestObservePrivateNetworksRefreshesConcurrentlyWithinBound(t *testing.T) {
	var networks []protocol.NetworkRegistration
	for i := range 12 {
		networks = append(networks, protocol.NetworkRegistration{ID: fmt.Sprintf("net-%d", i), Kind: "private"})
	}
	networks = append(networks, protocol.NetworkRegistration{ID: "vlan", Kind: "vlan"}, protocol.NetworkRegistration{ID: "gone", Kind: "private", Tombstone: true})
	var running, peak, seen atomic.Int32
	twoRunning := make(chan struct{})
	var sawTwo sync.Once
	observePrivateNetworks(context.Background(), networks, func(ctx context.Context, n protocol.NetworkRegistration) {
		seen.Add(1)
		now := running.Add(1)
		for {
			old := peak.Load()
			if now <= old || peak.CompareAndSwap(old, now) {
				break
			}
		}
		if now >= 2 {
			sawTwo.Do(func() { close(twoRunning) })
		} else {
			select {
			case <-twoRunning:
			case <-time.After(time.Second):
			}
		}
		running.Add(-1)
	})
	if seen.Load() != 12 {
		t.Fatalf("observed %d networks, want 12 live private networks", seen.Load())
	}
	if peak.Load() < 2 || peak.Load() > privateObservationWorkers {
		t.Fatalf("peak concurrency %d, want within 2..%d", peak.Load(), privateObservationWorkers)
	}
}

func TestPrivateNetworkEndpointDigestTracksGenerationAndBindings(t *testing.T) {
	network := protocol.PrivateNetwork{VNI: 1, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "b", Interface: "eth0", Address: "192.0.2.2"}, {HostID: "a", Interface: "eth0", Address: "192.0.2.1"}}}
	first, err := privateEndpointDigest(network, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	network.Bindings[0], network.Bindings[1] = network.Bindings[1], network.Bindings[0]
	reordered, err := privateEndpointDigest(network, 2, 3)
	if err != nil || first != reordered {
		t.Fatal("binding order changed digest")
	}
	changed, _ := privateEndpointDigest(network, 2, 4)
	if first == changed {
		t.Fatal("membership generation did not change digest")
	}
	network.Bindings[0].Address = "192.0.2.3"
	changed, _ = privateEndpointDigest(network, 2, 3)
	if first == changed {
		t.Fatal("endpoint change did not change digest")
	}
}

func TestPrivateNetworkCoordinatorAllPairsAtParticipantLimit(t *testing.T) {
	for _, count := range []int{15, 16} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			master := peerStore(t, "master-1", "cluster-1")
			bindings := []protocol.PrivateBinding{{HostID: master.State.HostID, Interface: "eth0", Address: "192.0.2.1"}}
			for i := 1; i < count; i++ {
				id := fmt.Sprintf("member-%02d", i)
				member := peerStore(t, id, fmt.Sprintf("other-%d", i))
				joinPeerMember(t, master, member)
				bindings = append(bindings, protocol.PrivateBinding{HostID: id, Interface: "eth0", Address: fmt.Sprintf("192.0.2.%d", i+1)})
			}
			membership, err := Membership(master)
			if err != nil {
				t.Fatal(err)
			}
			bridge, _ := vmhost.PrivateNetworkDevices("net-1")
			network := protocol.NetworkRegistration{ID: "net-1", ClusterID: "cluster-1", HostID: master.State.HostID, Kind: "private", Source: bridge, Generation: 1, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: bindings}}
			writeAppliedClusterNetwork(t, master, network)
			oldCall, oldWait := privateProbeCall, privateProbeWait
			t.Cleanup(func() {
				privateProbeCall, privateProbeWait = oldCall, oldWait
				ClearClusterNetworkAccessForTest(master)
			})
			privateProbeWait = func(context.Context) error { return nil }
			var mu sync.Mutex
			active := map[string]int{}
			paths := map[string]int{}
			var exceeded bool
			privateProbeCall = func(_ context.Context, _ *Store, member protocol.ClusterMember, req privateProbeRequest) (privateProbeReply, error) {
				mu.Lock()
				defer mu.Unlock()
				switch req.Action {
				case "observe":
					return privateProbeReply{PolicyVerified: true, Health: "healthy"}, nil
				case "arm":
					active[member.HostID]++
					if active[member.HostID] > 1 {
						exceeded = true
					}
					return privateProbeReply{ProbeID: req.OperationID, Token: strings.Repeat("01", 32)}, nil
				case "send":
					paths[member.HostID+">"+req.PeerHostID]++
					return privateProbeReply{}, nil
				case "finish":
					active[member.HostID]--
					return privateProbeReply{Heard: true}, nil
				}
				return privateProbeReply{}, errors.New("unexpected action")
			}
			started := time.Now()
			if err := observePrivateNetwork(context.Background(), master, membership, network); err != nil {
				t.Fatal(err)
			}
			if exceeded {
				t.Fatal("multiple listeners on a participant in one network")
			}
			for _, a := range bindings {
				for _, b := range bindings {
					if a.HostID != b.HostID && paths[a.HostID+">"+b.HostID] != 1 {
						t.Fatalf("missing or duplicate path %s > %s", a.HostID, b.HostID)
					}
				}
			}
			rows := ClusterNetworkMemberAccess(master, []protocol.NetworkRegistration{network})[0].MemberAccess
			if len(rows) != count {
				t.Fatalf("got %d rows", len(rows))
			}
			for _, row := range rows {
				if row.State != "ready" || len(row.Peers) != count-1 || row.ExpiresAt == nil || row.ExpiresAt.After(started.Add(privateObservationLifetime+time.Second)) || !row.ExpiresAt.After(started) {
					t.Fatalf("bad proof: %+v", row)
				}
			}
		})
	}
}
