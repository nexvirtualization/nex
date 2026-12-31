// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/nexupdate"
	"github.com/nexvirtualization/nex/internal/protocol"
)

func swarmShutdownMaster(t *testing.T, hostID, clusterID string, extraMembers ...protocol.ClusterMember) (*Store, protocol.ClusterMembership) {
	t.Helper()
	s := peerStore(t, hostID, clusterID)
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	if len(extraMembers) > 0 {
		clusterPeerMu.Lock()
		st, err := loadClusterPeer(s)
		if err != nil {
			clusterPeerMu.Unlock()
			t.Fatal(err)
		}
		st.Membership.Members = append(st.Membership.Members, extraMembers...)
		if err := saveClusterPeer(s, st); err != nil {
			clusterPeerMu.Unlock()
			t.Fatal(err)
		}
		clusterPeerMu.Unlock()
	}
	m, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	return s, m
}

func resetAppsSeen(obs appsObservation) {
	appsSeenMu.Lock()
	appsSeen = obs
	appsSeenMu.Unlock()
}

type emptySweepHarness struct {
	diskEnabled bool
	diskSwept   bool
	pushFail    bool
}

func setupEmptySweepHarness(t *testing.T) *emptySweepHarness {
	t.Helper()
	h := &emptySweepHarness{
		diskEnabled: true,
	}
	setAgentSeam(t, &appsLocalDockerEnabled, func() bool { return h.diskEnabled })
	setAgentSeam(t, &appsLocalSwarmSwept, func() bool { return h.diskEnabled && h.diskSwept })
	setAgentSeam(t, &appsMarkLocalSwarmSwept, func() error { h.diskSwept = true; return nil })
	setAgentSeam(t, &appsNetworkPolicyStatus, func(_ context.Context, _ *Store, m protocol.ClusterMember) (protocol.ClusterUpdateHostStatus, error) {
		return protocol.ClusterUpdateHostStatus{HostID: m.HostID}, nil
	})
	setAgentSeam(t, &reserveMemberAppSwarmNetworks, func(context.Context, *Store, protocol.ClusterMember) error { return nil })
	setAgentSeam(t, &pushRequiredAppsAuthorityReplicas, func(context.Context, *Store, time.Duration) error {
		if h.pushFail {
			return errors.New("replica push busy")
		}
		return nil
	})
	setAgentSeam(t, &appsEmptySwarmSwept, false)
	t.Cleanup(func() { resetAppsSeen(appsObservation{}) })
	return h
}

func emptySweepMembers() []protocol.ClusterMember {
	return []protocol.ClusterMember{
		{HostID: "member-1", Hostname: "node-1", Status: "ready", PeerOrigin: "https://127.0.0.1:1", CertificateSHA256: strings.Repeat("b", 64), Generation: 1},
		{HostID: "member-2", Hostname: "node-2", Status: "ready", PeerOrigin: "https://127.0.0.1:1", CertificateSHA256: strings.Repeat("c", 64), Generation: 1},
		{HostID: "member-ejected", Hostname: "node-ejected", Status: "ejected", PeerOrigin: "https://127.0.0.1:1", CertificateSHA256: strings.Repeat("d", 64), Generation: 1},
	}
}

func activeEmptySweepDocker() func(context.Context, []byte, ...string) ([]byte, error) {
	probe := ""
	return func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		switch {
		case args[0] == "info":
			return []byte(`{"NodeID":"node-master-1","LocalNodeState":"active","ControlAvailable":true,"Cluster":{"ID":"swarm-1"}}`), nil
		case args[0] == "node" && args[1] == "ls":
			return []byte(`{"ID":"node-master-1","ManagerStatus":"Leader"}` + "\n"), nil
		case args[0] == "network" && args[1] == "create":
			probe = args[len(args)-1]
			return []byte("did-" + probe + "\n"), nil
		case args[0] == "network" && args[1] == "ls":
			out := "did-ingress\tingress\t\t\t\n"
			if probe != "" {
				out += "did-" + probe + "\t" + probe + "\t\t\t1\n"
			}
			return []byte(out), nil
		case args[0] == "network" && args[1] == "rm":
			if args[2] == "did-"+probe {
				probe = ""
			}
			return nil, nil
		default:
			return nil, nil
		}
	}
}

func TestSwarmNetworkRemovalFencingAndEmptyClusterSweep(t *testing.T) {
	rem := protocol.AppSwarmNetwork{ID: "99999999-9999-4999-8999-999999999999", Name: "fenced-net"}

	t.Run("candidate-404-fails-closed", func(t *testing.T) {
		master, membership := swarmShutdownMaster(t, "master-1", "cluster-1")
		fence := appsMoveFence{ctx: context.Background(), store: master, membership: membership}
		probe := ""
		setAgentSeam(t, &appsDocker, func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
			switch {
			case args[0] == "node" && args[1] == "ls":
				return []byte("node-master-1\n"), nil
			case args[0] == "network" && args[1] == "create":
				probe = args[len(args)-1]
				return []byte("did-" + probe + "\n"), nil
			case args[0] == "network" && args[1] == "ls":
				if probe != "" {
					return []byte("did-ingress\tingress\t\t\t\ndid-" + probe + "\t" + probe + "\t\t\t1\ndid-candidate\tfenced-net\t\t\t\n"), nil
				}
				return nil, nil
			case args[0] == "network" && args[1] == "inspect":
				return nil, errors.New("Error response from daemon: network did-candidate not found")
			default:
				return nil, nil
			}
		})
		_, _, errs, removed := appsEnsureSwarmNetworks(fence, nil, []protocol.AppSwarmNetwork{rem})
		if len(removed) != 0 || errs[rem.ID] == "" {
			t.Fatalf("candidate 404 must fail closed: removed=%v errs=%v", removed, errs)
		}
	})

	t.Run("foreign-owner-requires-trailing-node-ls", func(t *testing.T) {
		master, membership := swarmShutdownMaster(t, "master-1", "cluster-1")
		fence := appsMoveFence{ctx: context.Background(), store: master, membership: membership}
		nodeCalls := 0
		probe := ""
		setAgentSeam(t, &appsDocker, func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
			switch {
			case args[0] == "node" && args[1] == "ls":
				nodeCalls++
				if nodeCalls == 2 {
					return nil, errors.New("raft leader lost")
				}
				return []byte("node-master-1\n"), nil
			case args[0] == "network" && args[1] == "create":
				probe = args[len(args)-1]
				return []byte("did-" + probe + "\n"), nil
			case args[0] == "network" && args[1] == "ls":
				if probe != "" {
					return []byte("did-ingress\tingress\t\t\t\ndid-" + probe + "\t" + probe + "\t\t\t1\ndid-foreign\tfenced-net\t\t\t\n"), nil
				}
				return nil, nil
			case args[0] == "network" && args[1] == "inspect":
				return json.Marshal(appsSwarmNetworkInspect{ID: "did-foreign", Name: "fenced-net", Scope: "swarm", Labels: map[string]string{}})
			default:
				return nil, nil
			}
		})
		_, _, errs, removed := appsEnsureSwarmNetworks(fence, nil, []protocol.AppSwarmNetwork{rem})
		if len(removed) != 0 || nodeCalls != 2 || !strings.Contains(errs[rem.ID], "manager control is unavailable") {
			t.Fatalf("foreign-owner exactIDs must require trailing node ls: nodeCalls=%d removed=%v errs=%v", nodeCalls, removed, errs)
		}
	})

	t.Run("network-rm-404-does-not-retire", func(t *testing.T) {
		master, membership := swarmShutdownMaster(t, "master-1", "cluster-1")
		fence := appsMoveFence{ctx: context.Background(), store: master, membership: membership}
		setAgentSeam(t, &appsDocker, func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
			switch {
			case args[0] == "network" && args[1] == "ls":
				return []byte("did-404\tfenced-net\t" + rem.ID + "\n"), nil
			case args[0] == "network" && args[1] == "rm":
				return nil, errors.New("Error response from daemon: network did-404 not found")
			default:
				return nil, nil
			}
		})
		_, _, errs, removed := appsEnsureSwarmNetworks(fence, nil, []protocol.AppSwarmNetwork{rem})
		if len(removed) != 0 || errs[rem.ID] == "" {
			t.Fatalf("404 from network rm must not retire removal: removed=%v errs=%v", removed, errs)
		}
	})

	t.Run("authority-loss-blocks-network-rm", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			removals []protocol.AppSwarmNetwork
		}{
			{name: "labelled-removal", removals: []protocol.AppSwarmNetwork{rem}},
			{name: "orphan-cleanup", removals: nil},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s, m := swarmShutdownMaster(t, "master-1", "cluster-1")
				rmCalled := false
				setAgentSeam(t, &appsDocker, func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
					switch {
					case args[0] == "network" && args[1] == "ls":
						return []byte("did-race\tfenced-net\t" + rem.ID + "\n"), nil
					case args[0] == "service" && args[1] == "ls":
						clusterPeerMu.Lock()
						st, loadErr := loadClusterPeer(s)
						if loadErr == nil {
							st.Membership.Generation++
							_ = saveClusterPeer(s, st)
						}
						clusterPeerMu.Unlock()
						return nil, nil
					case args[0] == "network" && args[1] == "rm":
						rmCalled = true
						return nil, nil
					default:
						return nil, nil
					}
				})
				_, _, _, removed := appsEnsureSwarmNetworks(appsMoveFence{ctx: context.Background(), store: s, membership: m}, nil, tc.removals)
				if rmCalled || len(removed) != 0 {
					t.Fatalf("%s must not call network rm after authority loss: rmCalled=%v removed=%v", tc.name, rmCalled, removed)
				}
			})
		}
	})

	t.Run("stack-owned-spoof-ignored", func(t *testing.T) {
		master, membership := swarmShutdownMaster(t, "master-1", "cluster-1")
		fence := appsMoveFence{ctx: context.Background(), store: master, membership: membership}
		stackSpoofRm := false
		spoofProbe := ""
		setAgentSeam(t, &appsDocker, func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
			switch {
			case args[0] == "node" && args[1] == "ls":
				return []byte("node-master-1\n"), nil
			case args[0] == "network" && args[1] == "create":
				spoofProbe = args[len(args)-1]
				return []byte("did-" + spoofProbe + "\n"), nil
			case args[0] == "network" && args[1] == "ls":
				out := "did-ingress\tingress\t\t\t\ndid-stack-spoof\tnex-app_priv\t" + rem.ID + "\tnex-app\t\n"
				if spoofProbe != "" {
					out += "did-" + spoofProbe + "\t" + spoofProbe + "\t\t\t1\n"
				}
				return []byte(out), nil
			case args[0] == "network" && args[1] == "rm":
				if args[2] == "did-stack-spoof" {
					stackSpoofRm = true
				}
				return nil, nil
			default:
				return nil, nil
			}
		})
		appsEnsureSwarmNetworks(fence, nil, nil)
		if err := appsSweepOrphanSwarmNetworks(fence); err != nil {
			t.Fatalf("appsSweepOrphanSwarmNetworks with stack-owned spoof: %v", err)
		}
		if stackSpoofRm {
			t.Fatal("stack-owned network with spoofed nex.swarm_network must not be deleted as custom overlay")
		}
	})

	t.Run("empty-cluster-sweep-before-stop", func(t *testing.T) {
		h := setupEmptySweepHarness(t)
		sEmpty, _ := swarmShutdownMaster(t, "master-1", "cluster-1", emptySweepMembers()...)
		resetAppsSeen(appsObservation{
			ClusterID: "cluster-1",
			Hosts:     map[string]protocol.AppsHostEngine{"member-ejected": {State: protocol.AppNodeUnknown, Error: "ejected"}},
		})
		infoFail, sweepFail, orphanDeleted := true, true, false
		emptyProbe := ""
		setAgentSeam(t, &appsDocker, func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
			switch {
			case args[0] == "info":
				if infoFail {
					return nil, errors.New("docker info transient error")
				}
				return []byte(`{"NodeID":"node-master-1","LocalNodeState":"active","ControlAvailable":true,"Cluster":{"ID":"swarm-1"}}`), nil
			case args[0] == "node" && args[1] == "ls":
				return []byte(`{"ID":"node-master-1","ManagerStatus":"Leader"}` + "\n"), nil
			case args[0] == "network" && args[1] == "create":
				emptyProbe = args[len(args)-1]
				return []byte("did-" + emptyProbe + "\n"), nil
			case args[0] == "network" && args[1] == "ls":
				out := "did-ingress\tingress\t\t\t\n"
				if emptyProbe != "" {
					out += "did-" + emptyProbe + "\t" + emptyProbe + "\t\t\t1\n"
				}
				if !orphanDeleted {
					out += "did-orphan\tleftover\t" + rem.ID + "\t\t\n"
				}
				return []byte(out), nil
			case args[0] == "network" && args[1] == "rm":
				if args[2] == "did-orphan" {
					if sweepFail {
						return nil, errors.New("temporary raft error")
					}
					orphanDeleted = true
				}
				if args[2] == "did-"+emptyProbe {
					emptyProbe = ""
				}
				return nil, nil
			default:
				return nil, nil
			}
		})
		ensurer := &trackingAppsHostEnsurer{failHost: "member-2"}
		appsPass(context.Background(), sEmpty, ensurer)
		if ensurer.disableCalls != 0 {
			t.Fatalf("transient docker info error must defer Docker shutdown: disableCalls=%d", ensurer.disableCalls)
		}
		if prev := appsPrevious(); prev.Hosts["master-1"].State != protocol.AppNodeUnknown {
			t.Fatalf("expected honest AppNodeUnknown on docker info failure after restart, got %+v", prev.Hosts["master-1"])
		}
		// Once Docker answers, the sweep error should replace the connection error.
		infoFail = false
		appsPass(context.Background(), sEmpty, ensurer)
		if ensurer.disableCalls != 0 {
			t.Fatalf("empty-cluster pass must not stop Docker while orphan sweep failed: disableCalls=%d", ensurer.disableCalls)
		}
		if prev := appsPrevious(); !strings.Contains(prev.Hosts["master-1"].Error, "temporary raft error") {
			t.Fatalf("expected updated sweep error on AppNodeUnknown master, got %+v", prev.Hosts["master-1"])
		}
		// A local EmptySwarmSwept record alone cannot authorize peer stops.
		sweepFail = false
		h.pushFail = true
		appsPass(context.Background(), sEmpty, ensurer)
		if !orphanDeleted || len(ensurer.stoppedHosts) != 0 {
			t.Fatalf("failed EmptySwarmSwept replica push must defer stopping peer managers: orphan=%v stopped=%v", orphanDeleted, ensurer.stoppedHosts)
		}
		// Replication succeeds, but member-2 fails its first stop.
		h.pushFail = false
		appsPass(context.Background(), sEmpty, ensurer)
		_, afterSweepApps, err := clusterApps(sEmpty)
		if err != nil {
			t.Fatal(err)
		}
		if !orphanDeleted || !h.diskSwept || !afterSweepApps.EmptySwarmSwept || !slices.Equal(ensurer.stoppedHosts, []string{"member-1", "member-2"}) {
			t.Fatalf("expected sweep+persist then member-1,member-2 stop attempts (ignoring ejected): orphan=%v diskSwept=%v replicatedSwept=%v stopped=%v", orphanDeleted, h.diskSwept, afterSweepApps.EmptySwarmSwept, ensurer.stoppedHosts)
		}
		if wire := appsSettingForController(&afterSweepApps); wire.EmptySwarmSwept {
			t.Fatalf("EmptySwarmSwept leaked into appsSettingForController: %+v", wire)
		}
		// Losing the in-memory sweep flag must not repeat member-1's successful stop.
		ensurer.stoppedHosts = nil
		ensurer.failHost = ""
		appsEmptySwarmSwept = false
		appsPass(context.Background(), sEmpty, ensurer)
		if !slices.Equal(ensurer.stoppedHosts, []string{"member-2", "master-1"}) {
			t.Fatalf("expected member-2 retry then master-1 stop without re-stopping member-1: %v", ensurer.stoppedHosts)
		}
		if _, finalApps, err := clusterApps(sEmpty); err != nil || finalApps.EmptySwarmSwept {
			t.Fatalf("expected EmptySwarmSwept cleared after all hosts stopped: err=%v swept=%v", err, finalApps.EmptySwarmSwept)
		}
	})

	t.Run("mixed-version-and-reserve-fallback", func(t *testing.T) {
		t.Run("transient-reserve-transport-error-defers", func(t *testing.T) {
			setupEmptySweepHarness(t)
			sEmpty, _ := swarmShutdownMaster(t, "master-1", "cluster-1", emptySweepMembers()...)
			setAgentSeam(t, &appsDocker, activeEmptySweepDocker())
			setAgentSeam(t, &reserveMemberAppSwarmNetworks, func(context.Context, *Store, protocol.ClusterMember) error {
				return errors.New("tcp connection reset")
			})
			resetAppsSeen(appsObservation{})
			ensurer := &trackingAppsHostEnsurer{}
			appsPass(context.Background(), sEmpty, ensurer)
			if len(ensurer.stoppedHosts) != 0 {
				t.Fatalf("transient /reserve transport error must defer empty-cluster shutdown, not fall back: stopped=%v", ensurer.stoppedHosts)
			}
		})

		t.Run("master-v12-fallback-slot", func(t *testing.T) {
			h := setupEmptySweepHarness(t)
			sEmpty, _ := swarmShutdownMaster(t, "master-1", "cluster-1", emptySweepMembers()...)
			setAgentSeam(t, &appsDocker, activeEmptySweepDocker())
			setAgentSeam(t, &reserveLocalAppSwarmNetworks, func(context.Context) error {
				return &nexupdate.Error{Status: 409, Code: "app_swarm_networks_image_incompatible", Message: "v12 fallback slot"}
			})
			resetAppsSeen(appsObservation{})
			ensurer := &trackingAppsHostEnsurer{}
			appsPass(context.Background(), sEmpty, ensurer)
			if !h.diskSwept || !slices.Equal(ensurer.stoppedHosts, []string{"member-1", "member-2", "master-1"}) {
				t.Fatalf("master v12 fallback slot empty-cluster shutdown should fall back cleanly: diskSwept=%v stopped=%v", h.diskSwept, ensurer.stoppedHosts)
			}
		})

		t.Run("unreserved-default-only-cluster", func(t *testing.T) {
			h := setupEmptySweepHarness(t)
			sEmpty, _ := swarmShutdownMaster(t, "master-1", "cluster-1", emptySweepMembers()...)
			setAgentSeam(t, &appsDocker, activeEmptySweepDocker())
			setAgentSeam(t, &localAppSwarmNetworksReserved, func() bool { return false })
			resetAppsSeen(appsObservation{})
			ensurer := &trackingAppsHostEnsurer{}
			appsPass(context.Background(), sEmpty, ensurer)
			if !h.diskSwept || !slices.Equal(ensurer.stoppedHosts, []string{"member-1", "member-2", "master-1"}) {
				t.Fatalf("unreserved default-only cluster shutdown should use local SwarmSwept: diskSwept=%v stopped=%v", h.diskSwept, ensurer.stoppedHosts)
			}
			if _, unresApps, err := clusterApps(sEmpty); err != nil || unresApps.EmptySwarmSwept {
				t.Fatalf("unreserved default-only cluster must NOT write EmptySwarmSwept to replica: err=%v swept=%v", err, unresApps.EmptySwarmSwept)
			}
		})
	})

	t.Run("powered-off-member-does-not-block-stop", func(t *testing.T) {
		setupEmptySweepHarness(t)
		sEmpty, _ := swarmShutdownMaster(t, "master-1", "cluster-1", emptySweepMembers()...)
		setAgentSeam(t, &appsDocker, activeEmptySweepDocker())
		clusterVMMu.Lock()
		vmPO, err := loadClusterVMs(sEmpty)
		if err != nil {
			clusterVMMu.Unlock()
			t.Fatal(err)
		}
		if vmPO.PoweredOff == nil {
			vmPO.PoweredOff = map[string]time.Time{}
		}
		vmPO.PoweredOff["member-2"] = time.Now().UTC()
		if err := saveClusterVMs(sEmpty, vmPO); err != nil {
			clusterVMMu.Unlock()
			t.Fatal(err)
		}
		clusterVMMu.Unlock()
		setAgentSeam(t, &appsNetworkPolicyStatus, func(_ context.Context, _ *Store, m protocol.ClusterMember) (protocol.ClusterUpdateHostStatus, error) {
			if m.HostID == "member-2" {
				return protocol.ClusterUpdateHostStatus{}, errors.New("dial tcp 127.0.0.1:1: connection refused")
			}
			return protocol.ClusterUpdateHostStatus{HostID: m.HostID}, nil
		})
		setAgentSeam(t, &reserveMemberAppSwarmNetworks, func(_ context.Context, _ *Store, m protocol.ClusterMember) error {
			if m.HostID == "member-2" {
				return errors.New("dial tcp 127.0.0.1:1: connection refused")
			}
			return nil
		})
		resetAppsSeen(appsObservation{})
		ensurer := &trackingAppsHostEnsurer{failHost: "member-2"}
		appsPass(context.Background(), sEmpty, ensurer)
		if !slices.Contains(ensurer.stoppedHosts, "master-1") {
			t.Fatalf("master must still stop Docker when powered-off member-2 fails status/reserve/stop: stopped=%v", ensurer.stoppedHosts)
		}
	})

	t.Run("demote-peer-managers-order-and-fail-closed", func(t *testing.T) {
		sEmpty, mEmpty := swarmShutdownMaster(t, "master-1", "cluster-1", emptySweepMembers()...)
		var demoteOrder []string
		nodeLsState := `{"ID":"node-master-1","ManagerStatus":"Reachable"}` + "\n" +
			`{"ID":"node-a-reach","ManagerStatus":"Leader"}` + "\n" +
			`{"ID":"node-z-unreach","ManagerStatus":"Unreachable"}` + "\n"
		setAgentSeam(t, &appsDocker, func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
			switch {
			case args[0] == "node" && args[1] == "ls":
				return []byte(nodeLsState), nil
			case args[0] == "node" && args[1] == "demote":
				demoteOrder = append(demoteOrder, args[2])
				return nil, nil
			default:
				return nil, nil
			}
		})
		demoteFence := appsMoveFence{ctx: context.Background(), store: sEmpty, membership: mEmpty}
		if err := appsDemotePeerManagersForShutdown(demoteFence, "node-master-1"); err == nil || !slices.Equal(demoteOrder, []string{"node-z-unreach"}) {
			t.Fatalf("Pass 1 must demote unreachable peer first and wait for async voter removal: err=%v order=%v", err, demoteOrder)
		}
		nodeLsState = `{"ID":"node-master-1","ManagerStatus":"Reachable"}` + "\n" +
			`{"ID":"node-a-reach","ManagerStatus":"Leader"}` + "\n"
		if err := appsDemotePeerManagersForShutdown(demoteFence, "node-master-1"); err == nil || !slices.Equal(demoteOrder, []string{"node-z-unreach", "node-a-reach"}) {
			t.Fatalf("Pass 2 must demote Leader peer next and wait for async voter removal: err=%v order=%v", err, demoteOrder)
		}
		nodeLsState = `{"ID":"node-master-1","ManagerStatus":"Leader"}` + "\n"
		if err := appsDemotePeerManagersForShutdown(demoteFence, "node-master-1"); err != nil {
			t.Fatalf("Pass 3 should succeed once local node is confirmed sole Swarm manager: %v", err)
		}
		badNodeLs := []string{
			"",
			"not-json\n",
			`{"ID":"node-master-1","ManagerStatus":""}` + "\n",
			`{"ID":"node-master-1","ManagerStatus":"Unreachable"}` + "\n",
			`{"ID":"node-master-1","ManagerStatus":"Unknown"}` + "\n",
		}
		for _, badOut := range badNodeLs {
			nodeLsState = badOut
			if err := appsDemotePeerManagersForShutdown(demoteFence, "node-master-1"); err == nil {
				t.Fatalf("appsDemotePeerManagersForShutdown must fail closed on initial node ls %q", badOut)
			}
		}
		for _, badAfter := range badNodeLs {
			lsCalls := 0
			appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
				switch {
				case args[0] == "node" && args[1] == "ls":
					lsCalls++
					if lsCalls == 1 {
						return []byte(`{"ID":"node-master-1","ManagerStatus":"Reachable"}` + "\n" +
							`{"ID":"node-a-reach","ManagerStatus":"Leader"}` + "\n"), nil
					}
					return []byte(badAfter), nil
				case args[0] == "node" && args[1] == "demote":
					return nil, nil
				default:
					return nil, nil
				}
			}
			if err := appsDemotePeerManagersForShutdown(demoteFence, "node-master-1"); err == nil {
				t.Fatalf("appsDemotePeerManagersForShutdown must fail closed on post-demote node ls %q", badAfter)
			}
		}
	})

	t.Run("reserve-handler-returns-500-for-internal-errors", func(t *testing.T) {
		setAgentSeam(t, &reserveLocalAppSwarmNetworks, func(context.Context) error { return errors.New("disk I/O failure") })
		masterRes, memberRes := peerStore(t, "master-res", "cluster-res"), peerStore(t, "member-res", "other-res")
		joinPeerMember(t, masterRes, memberRes)
		serveMemberPeer(t, masterRes, memberRes)
		mRes, err := Membership(masterRes)
		if err != nil {
			t.Fatal(err)
		}
		var memberRec protocol.ClusterMember
		for _, mem := range mRes.Members {
			if mem.HostID == "member-res" {
				memberRec = mem
			}
		}
		resErr := reserveMemberAppSwarmNetworks(context.Background(), masterRes, memberRec)
		var typedResErr appSwarmReserveError
		if !errors.As(resErr, &typedResErr) || typedResErr.status != http.StatusInternalServerError {
			t.Fatalf("unclassified reserve error must return HTTP 500 (not 409), got %v", resErr)
		}
	})

	t.Run("interrupted-final-stop-retries-when-units-inactive", func(t *testing.T) {
		h := setupEmptySweepHarness(t)
		h.diskSwept = true
		sEmpty, _ := swarmShutdownMaster(t, "master-1", "cluster-1", emptySweepMembers()...)
		unitsInactive := false
		setAgentSeam(t, &appsLocalDockerUnitsInactive, func(context.Context) bool { return unitsInactive })
		setAgentSeam(t, &appsDocker, func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
			if args[0] == "info" {
				return nil, errors.New("Cannot connect to the Docker daemon")
			}
			return nil, nil
		})
		resetAppsSeen(appsObservation{})
		ensurer := &trackingAppsHostEnsurer{}
		appsPass(context.Background(), sEmpty, ensurer)
		if len(ensurer.stoppedHosts) != 0 {
			t.Fatalf("docker info failure with active/unknown units must still defer shutdown: stopped=%v", ensurer.stoppedHosts)
		}
		unitsInactive = true
		appsPass(context.Background(), sEmpty, ensurer)
		if !slices.Contains(ensurer.stoppedHosts, "master-1") {
			t.Fatalf("interrupted final stop with local SwarmSwept and inactive Docker units must retry master stop: stopped=%v", ensurer.stoppedHosts)
		}
	})

	t.Run("fail-closed-without-swarm-control", func(t *testing.T) {
		setupEmptySweepHarness(t)
		sFailClosed, _ := swarmShutdownMaster(t, "member-1", "cluster-fc",
			protocol.ClusterMember{HostID: "member-2", Hostname: "node-2", Status: "ready", PeerOrigin: "https://127.0.0.2:1", CertificateSHA256: strings.Repeat("b", 64), Generation: 1},
		)
		for _, tc := range []struct {
			name     string
			infoJSON string
		}{
			{name: "worker-no-control", infoJSON: `{"LocalNodeState":"active","ControlAvailable":false,"NodeID":"node-member-1"}`},
			{name: "inactive-with-peers", infoJSON: `{"LocalNodeState":"inactive"}`},
			{name: "pending-swarm", infoJSON: `{"LocalNodeState":"pending","ControlAvailable":false}`},
		} {
			resetAppsSeen(appsObservation{})
			forgedSwarm := false
			setAgentSeam(t, &appsDocker, func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
				if args[0] == "info" {
					return []byte(tc.infoJSON), nil
				}
				if args[0] == "swarm" && (args[1] == "leave" || args[1] == "init") {
					forgedSwarm = true
				}
				return nil, nil
			})
			ensFC := &trackingAppsHostEnsurer{}
			appsPass(context.Background(), sFailClosed, ensFC)
			if forgedSwarm || len(ensFC.stoppedHosts) != 0 {
				t.Fatalf("case %s: empty-cluster shutdown must fail closed without stopping peers or forging Swarm: forged=%v stopped=%v", tc.name, forgedSwarm, ensFC.stoppedHosts)
			}
			if prev := appsPrevious(); !strings.Contains(prev.Detail, "Waiting for Docker Swarm control before stopping Docker") {
				t.Fatalf("case %s: expected fail-closed wait detail, got %q", tc.name, prev.Detail)
			}
		}
		// An inactive Swarm is safe to shut down when there are no peers to stop.
		sSoloInactive, _ := swarmShutdownMaster(t, "master-solo", "cluster-solo")
		resetAppsSeen(appsObservation{})
		setAgentSeam(t, &appsDocker, func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
			if args[0] == "info" {
				return []byte(`{"LocalNodeState":"inactive"}`), nil
			}
			return nil, nil
		})
		ensSolo := &trackingAppsHostEnsurer{}
		appsPass(context.Background(), sSoloInactive, ensSolo)
		if !slices.Equal(ensSolo.stoppedHosts, []string{"master-solo"}) {
			t.Fatalf("single-host inactive Docker with no peer stops should stop cleanly: stopped=%v", ensSolo.stoppedHosts)
		}
	})

	t.Run("orphan-sweep-requires-probe-and-clears-target", func(t *testing.T) {
		sSweepClear, _ := swarmShutdownMaster(t, "master-sc", "cluster-sc")
		clusterPeerMu.Lock()
		stSC, err := loadClusterPeer(sSweepClear)
		if err != nil {
			clusterPeerMu.Unlock()
			t.Fatal(err)
		}
		stSC.Membership.Apps = &protocol.ClusterApps{
			Generation: 3,
			SwarmNetworkRemovals: []protocol.AppSwarmNetwork{
				{ID: "net-clearing", Name: "clearing-net"},
				{ID: "net-other", Name: "other-net"},
			},
		}
		if err := saveClusterPeer(sSweepClear, stSC); err != nil {
			clusterPeerMu.Unlock()
			t.Fatal(err)
		}
		clusterPeerMu.Unlock()
		mSC, err := Membership(sSweepClear)
		if err != nil {
			t.Fatal(err)
		}
		var sweptDockerIDs []string
		daemonOnlyIngressFallback := true
		scProbe := ""
		setAgentSeam(t, &appsDocker, func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
			switch {
			case args[0] == "node" && args[1] == "ls":
				return []byte("node-sc\n"), nil
			case args[0] == "network" && args[1] == "create":
				scProbe = args[len(args)-1]
				return []byte("did-" + scProbe + "\n"), nil
			case args[0] == "network" && args[1] == "ls":
				if daemonOnlyIngressFallback {
					return []byte("did-ingress\tingress\t\t\t\n"), nil
				}
				return []byte("did-ingress\tingress\t\t\t\n" +
					"did-" + scProbe + "\t" + scProbe + "\t\t\t1\n" +
					"did-stale-probe\tnex-sweep-probe-old\t\t\t1\n" +
					"did-clearing\tclearing-net\tnet-clearing\t\t\n" +
					"did-other\tother-net\tnet-other\t\t\n"), nil
			case args[0] == "service" && args[1] == "ls":
				return nil, nil
			case args[0] == "network" && args[1] == "rm":
				sweptDockerIDs = append(sweptDockerIDs, args[2])
				return nil, nil
			default:
				return nil, nil
			}
		})
		if err := appsSweepOrphanSwarmNetworks(appsMoveFence{ctx: context.Background(), store: sSweepClear, membership: mSC}, "net-clearing"); err == nil || !strings.Contains(err.Error(), "omitted the Swarm inventory probe") {
			t.Fatalf("Moby 26.1.5 daemon-only fallback with local ingress must fail closed even when node ls succeeds, got %v", err)
		}
		sweptDockerIDs = nil
		daemonOnlyIngressFallback = false
		if err := appsSweepOrphanSwarmNetworks(appsMoveFence{ctx: context.Background(), store: sSweepClear, membership: mSC}, "net-clearing"); err != nil {
			t.Fatalf("appsSweepOrphanSwarmNetworks with clearingRemovalIDs failed: %v", err)
		}
		if !slices.Contains(sweptDockerIDs, "did-clearing") || !slices.Contains(sweptDockerIDs, "did-stale-probe") || !slices.Contains(sweptDockerIDs, "did-"+scProbe) || slices.Contains(sweptDockerIDs, "did-other") {
			t.Fatalf("expected clearing overlay + stale probe + current probe removed (not net-other), got %v", sweptDockerIDs)
		}
	})

	t.Run("failed-pre-clear-sweep-keeps-network-removal-durable", func(t *testing.T) {
		setupEmptySweepHarness(t)
		sSweepFailNet, _ := swarmShutdownMaster(t, "master-sfn", "cluster-sfn")
		clusterPeerMu.Lock()
		stSFN, err := loadClusterPeer(sSweepFailNet)
		if err != nil {
			clusterPeerMu.Unlock()
			t.Fatal(err)
		}
		stSFN.Membership.Members[0].PeerOrigin = "https://127.0.0.1:1"
		stSFN.Membership.Apps = &protocol.ClusterApps{
			Generation:           3,
			SwarmNetworkRemovals: []protocol.AppSwarmNetwork{{ID: "33333333-3333-4333-8333-333333333333", Name: "last-net"}},
		}
		if err := saveClusterPeer(sSweepFailNet, stSFN); err != nil {
			clusterPeerMu.Unlock()
			t.Fatal(err)
		}
		clusterPeerMu.Unlock()
		netLsCallSFN := 0
		setAgentSeam(t, &appsDocker, func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
			switch {
			case args[0] == "info":
				return []byte(`{"NodeID":"node-sfn","LocalNodeState":"active","ControlAvailable":true,"Cluster":{"ID":"swarm-sfn"}}`), nil
			case args[0] == "swarm" && args[1] == "join-token":
				return []byte("token-worker\n"), nil
			case args[0] == "node" && args[1] == "ls":
				return []byte(`{"ID":"node-sfn","Hostname":"node-0","Status":"Ready","Availability":"Active","ManagerStatus":"Leader"}` + "\n"), nil
			case args[0] == "node" && args[1] == "inspect":
				return []byte(`{"ID":"node-sfn","Spec":{"Labels":{"nex.host":"master-sfn"}},"Description":{"Resources":{"MemoryBytes":8589934592}}}` + "\n"), nil
			case args[0] == "network" && args[1] == "create":
				return []byte("did-" + args[len(args)-1] + "\n"), nil
			case args[0] == "network" && args[1] == "ls":
				netLsCallSFN++
				if netLsCallSFN == 1 {
					return []byte("did-last\tlast-net\t33333333-3333-4333-8333-333333333333\t\n"), nil
				}
				return []byte("did-ingress\tingress\t\t\t\n"), nil
			case args[0] == "network" && args[1] == "rm":
				return nil, nil
			case args[0] == "service" && args[1] == "ls":
				return nil, nil
			default:
				return nil, nil
			}
		})
		resetAppsSeen(appsObservation{})
		appsPass(context.Background(), sSweepFailNet, &trackingAppsHostEnsurer{})
		if _, afterSFN, err := clusterApps(sSweepFailNet); err != nil || len(afterSFN.SwarmNetworkRemovals) != 1 {
			t.Fatalf("failed pre-clear sweep must keep SwarmNetworkRemovals durable: err=%v removals=%+v", err, afterSFN.SwarmNetworkRemovals)
		}
		if prev := appsPrevious(); !strings.Contains(prev.Detail, "omitted the Swarm inventory probe") {
			t.Fatalf("failed pre-clear sweep must populate seen.Detail, got %q", prev.Detail)
		}
		if repSFN, err := ClusterAppsReport(sSweepFailNet); err != nil || len(repSFN.SwarmNetworks) != 1 || !strings.Contains(repSFN.SwarmNetworks[0].Error, "omitted the Swarm inventory probe") {
			t.Fatalf("failed pre-clear sweep must surface error on removing network report: err=%v nets=%+v", err, repSFN.SwarmNetworks)
		}
	})

	t.Run("multiple-app-removals-pre-clear-sweep", func(t *testing.T) {
		setupEmptySweepHarness(t)
		sMultiRem, _ := swarmShutdownMaster(t, "master-mr", "cluster-mr")
		clusterPeerMu.Lock()
		stMR, err := loadClusterPeer(sMultiRem)
		if err != nil {
			clusterPeerMu.Unlock()
			t.Fatal(err)
		}
		stMR.Membership.Members[0].PeerOrigin = "https://127.0.0.1:1"
		stMR.Membership.Apps = &protocol.ClusterApps{
			Generation: 4,
			Removals: []protocol.AppRemoval{
				{Application: protocol.Application{ID: "11111111-1111-4111-8111-111111111111", Settings: protocol.AppSettings{Name: "One"}}},
				{Application: protocol.Application{ID: "22222222-2222-4222-8222-222222222222", Settings: protocol.AppSettings{Name: "Two"}}},
			},
		}
		if err := saveClusterPeer(sMultiRem, stMR); err != nil {
			clusterPeerMu.Unlock()
			t.Fatal(err)
		}
		clusterPeerMu.Unlock()
		failFinalAppSweep := true
		mrProbe := ""
		setAgentSeam(t, &appsDocker, func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
			switch {
			case args[0] == "info":
				return []byte(`{"NodeID":"node-mr","LocalNodeState":"active","ControlAvailable":true,"Cluster":{"ID":"swarm-mr"}}`), nil
			case args[0] == "swarm" && args[1] == "join-token":
				return []byte("token-worker\n"), nil
			case args[0] == "node" && args[1] == "ls":
				return []byte(`{"ID":"node-mr","Hostname":"node-0","Status":"Ready","Availability":"Active","ManagerStatus":"Leader"}` + "\n"), nil
			case args[0] == "node" && args[1] == "inspect":
				return []byte(`{"ID":"node-mr","Spec":{"Labels":{"nex.host":"master-mr"}},"Description":{"Resources":{"MemoryBytes":8589934592}}}` + "\n"), nil
			case args[0] == "network" && args[1] == "create":
				mrProbe = args[len(args)-1]
				return []byte("did-" + mrProbe + "\n"), nil
			case args[0] == "network" && args[1] == "ls":
				if failFinalAppSweep {
					return []byte("did-ingress\tingress\t\t\t\n"), nil
				}
				return []byte("did-ingress\tingress\t\t\t\ndid-" + mrProbe + "\t" + mrProbe + "\t\t\t1\n"), nil
			case args[0] == "network" && args[1] == "inspect":
				return []byte(`{"Driver":"overlay","Scope":"swarm","Options":{"encrypted":""}}`), nil
			case args[0] == "service" && args[1] == "ls":
				return nil, nil
			default:
				return nil, nil
			}
		})
		resetAppsSeen(appsObservation{})
		ensurerMR := &trackingAppsHostEnsurer{}
		appsPass(context.Background(), sMultiRem, ensurerMR)
		if _, midMR, err := clusterApps(sMultiRem); err != nil || len(midMR.Removals) != 1 || midMR.EmptySwarmSwept {
			t.Fatalf("failed pre-clear sweep on final app removal must keep removal durable: err=%v removals=%d swept=%v", err, len(midMR.Removals), midMR.EmptySwarmSwept)
		}
		failFinalAppSweep = false
		appsPass(context.Background(), sMultiRem, ensurerMR)
		if _, afterMR, err := clusterApps(sMultiRem); err != nil || len(afterMR.Removals) != 0 || !afterMR.EmptySwarmSwept {
			t.Fatalf("two final app removals in one pass must clear both and atomically set EmptySwarmSwept: err=%v removals=%d swept=%v", err, len(afterMR.Removals), afterMR.EmptySwarmSwept)
		}
	})
}

type trackingAppsHostEnsurer struct {
	disableCalls int
	failHost     string
	stoppedHosts []string
	enabledHosts []string
}

func (e *trackingAppsHostEnsurer) EnsureHost(_ context.Context, _ *Store, hostID string, req protocol.AppsHostRequest) (protocol.AppsHostEngine, error) {
	if !req.Enabled {
		e.disableCalls++
		e.stoppedHosts = append(e.stoppedHosts, hostID)
		if e.failHost == hostID {
			return protocol.AppsHostEngine{State: protocol.AppNodeUnknown, Error: "member unreachable"}, errors.New("member unreachable")
		}
		return protocol.AppsHostEngine{State: protocol.AppNodeStopped}, nil
	}
	e.enabledHosts = append(e.enabledHosts, hostID)
	if e.failHost == hostID {
		return protocol.AppsHostEngine{State: protocol.AppNodeUnknown, Error: "member unreachable"}, errors.New("member unreachable")
	}
	return protocol.AppsHostEngine{State: protocol.AppNodeReady, SwarmID: "swarm-1", Manager: true}, nil
}
