// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/nexupdate"
	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestSwarmNetworkCreateRemoveAndValidation(t *testing.T) {
	a := &protocol.ClusterApps{Generation: 3}
	netID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	cmd := protocol.AppsCommand{
		ClusterID:          "c1",
		ExpectedGeneration: 3,
		SwarmNetwork: &protocol.AppSwarmNetwork{
			ID:         netID,
			Name:       "media-net",
			Internal:   true,
			Attachable: true,
			MTU:        1400,
			Subnet:     "10.50.0.0/24",
			Gateway:    "10.50.0.1",
			IPRange:    "10.50.0.128/25",
			Labels:     map[string]string{"env": "prod"},
		},
	}
	if err := cmd.Valid(protocol.AppsSwarmNetworkCreateKind); err != nil {
		t.Fatalf("valid create command: %v", err)
	}
	if err := appsCreateSwarmNetwork(context.Background(), nil, a, cmd); err != nil {
		t.Fatalf("create swarm network: %v", err)
	}
	if len(a.SwarmNetworks) != 1 || a.SwarmNetworks[0].ID != netID {
		t.Fatalf("unexpected networks: %+v", a.SwarmNetworks)
	}

	// Non-unicast subnets are rejected at validation.
	for _, badSub := range []string{"127.0.0.0/24", "0.0.0.0/24", "169.254.1.0/24", "224.0.0.0/24", "240.0.0.0/24"} {
		bad := protocol.AppSwarmNetwork{Name: "bad-net", Subnet: badSub}
		if err := bad.Valid(false); err == nil || !strings.Contains(err.Error(), "reserved range") {
			t.Fatalf("expected non-unicast subnet %s rejection, got %v", badSub, err)
		}
	}

	dup := cmd
	dupNet := *cmd.SwarmNetwork
	dupNet.ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	dupNet.Subnet = "10.51.0.0/24"
	dupNet.Gateway, dupNet.IPRange = "", ""
	dup.SwarmNetwork = &dupNet
	if err := appsCreateSwarmNetwork(context.Background(), nil, a, dup); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected duplicate name error, got %v", err)
	}

	// Overlapping subnet refused (existing Swarm, local Docker pool, Swarm pool, cluster LAN).
	overlap := dup
	ovNet := dupNet
	ovNet.Name = "media-net-2"
	ovNet.Subnet = "10.50.0.0/25"
	overlap.SwarmNetwork = &ovNet
	if err := appsCreateSwarmNetwork(context.Background(), nil, a, overlap); err == nil || !strings.Contains(err.Error(), "overlaps") {
		t.Fatalf("expected subnet overlap error, got %v", err)
	}
	if err := appsSwarmSubnetConflicts(protocol.AppSwarmNetwork{Name: "lan-ov", Subnet: "192.168.20.0/24"}, nil, nil, []appspec.LANFacts{{AppFormNetwork: protocol.AppFormNetwork{Name: "VLAN 20", Prefix: "192.168.20.0/24"}}}); err == nil || !strings.Contains(err.Error(), "VLAN 20") {
		t.Fatalf("expected cluster network overlap error, got %v", err)
	}
	if err := appsSwarmSubnetConflicts(protocol.AppSwarmNetwork{Name: "lan-used-ov", Subnet: "192.168.30.0/24"}, nil, nil, []appspec.LANFacts{{AppFormNetwork: protocol.AppFormNetwork{Name: "VLAN 30"}, Used: []string{"192.168.30.15/24"}}}); err == nil || !strings.Contains(err.Error(), "VLAN 30") {
		t.Fatalf("expected cluster network observed-lease overlap error, got %v", err)
	}

	localOv := overlap
	localNet := ovNet
	localNet.Subnet = "172.30.10.0/24"
	localOv.SwarmNetwork = &localNet
	if err := appsCreateSwarmNetwork(context.Background(), nil, a, localOv); err == nil || !strings.Contains(err.Error(), "172.30.0.0/16") {
		t.Fatalf("expected local pool overlap error, got %v", err)
	}

	swarmOv := overlap
	swarmNet := ovNet
	swarmNet.Subnet = "172.31.20.0/24"
	swarmOv.SwarmNetwork = &swarmNet
	if err := appsCreateSwarmNetwork(context.Background(), nil, a, swarmOv); err == nil || !strings.Contains(err.Error(), "172.31.0.0/16") {
		t.Fatalf("expected swarm pool overlap error, got %v", err)
	}

	// Remove refused while attached to an installed app.
	app := protocol.Application{
		ID: "11111111-1111-4111-8111-111111111111",
		Settings: protocol.AppSettings{
			Name:           "Media",
			Copies:         1,
			PrimaryNetwork: netID,
			SwarmNetworks:  []protocol.AppSwarmAttachment{{NetworkID: netID}},
		},
	}
	a.Applications = []protocol.Application{app}
	rmCmd := protocol.AppsCommand{ClusterID: "c1", ExpectedGeneration: 3, SwarmNetworkID: netID}
	if err := appsRemoveSwarmNetwork(a, rmCmd); err == nil || !strings.Contains(err.Error(), "Media") {
		t.Fatalf("expected in-use refusal, got %v", err)
	}

	// Remove refused while referenced by a kept app (prevents stranding reinstall).
	a.Applications = nil
	a.Kept = []protocol.AppKept{{Application: app}}
	if err := appsRemoveSwarmNetwork(a, rmCmd); err == nil || !strings.Contains(err.Error(), "kept application Media") {
		t.Fatalf("expected kept-app refusal, got %v", err)
	}
	if !appsHasSwarmNetworks(a) {
		t.Fatal("expected appsHasSwarmNetworks to detect kept-app references")
	}

	// Detach and remove moves the network to SwarmNetworkRemovals; second remove is idempotent;
	// creating a same-named network while removal is pending is refused.
	a.Kept = nil
	if err := appsRemoveSwarmNetwork(a, rmCmd); err != nil {
		t.Fatalf("remove unused network: %v", err)
	}
	if len(a.SwarmNetworks) != 0 || len(a.SwarmNetworkRemovals) != 1 || a.SwarmNetworkRemovals[0].ID != netID {
		t.Fatalf("expected network queued in SwarmNetworkRemovals, got active=%+v removals=%+v", a.SwarmNetworks, a.SwarmNetworkRemovals)
	}
	if err := appsRemoveSwarmNetwork(a, rmCmd); !errors.Is(err, errAppsUnchanged) {
		t.Fatalf("expected idempotent unchanged error, got %v", err)
	}
	if err := appsCreateSwarmNetwork(context.Background(), nil, a, dup); err == nil || !strings.Contains(err.Error(), "still being removed") {
		t.Fatalf("expected pending removal refusal, got %v", err)
	}
}

func TestSwarmNetworkCreateArgsReconcileAndHonestReadiness(t *testing.T) {
	net := protocol.AppSwarmNetwork{
		ID:         "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		Name:       "media-net",
		Internal:   true,
		Attachable: true,
		MTU:        1400,
		Subnet:     "10.50.0.0/24",
		Gateway:    "10.50.0.1",
		IPRange:    "10.50.0.128/25",
		Labels:     map[string]string{"tier": "media"},
	}
	args := appsSwarmNetworkCreateArgs(net)
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--driver overlay --scope swarm --opt encrypted",
		"--label nex.swarm_network=" + net.ID,
		"--internal",
		"--attachable",
		"--opt com.docker.network.driver.mtu=1400",
		"--subnet 10.50.0.0/24",
		"--gateway 10.50.0.1",
		"--ip-range 10.50.0.128/25",
		"--label tier=media",
		"media-net",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in args: %s", want, joined)
		}
	}

	origDocker := appsDocker
	t.Cleanup(func() { appsDocker = origDocker })

	type fakeDockerNet struct {
		dockerID string
		info     appsSwarmNetworkInspect
	}
	created := map[string]fakeDockerNet{
		"stale-net": {
			dockerID: "docker-stale-id",
			info: appsSwarmNetworkInspect{
				ID:      "docker-stale-id",
				Name:    "stale-net",
				Driver:  "overlay",
				Scope:   "swarm",
				Options: map[string]string{"encrypted": ""},
				Labels:  map[string]string{appSwarmNetworkLabel: "99999999-9999-4999-8999-999999999999"},
			},
		},
		"removing-net": {
			dockerID: "docker-removing-id",
			info: appsSwarmNetworkInspect{
				ID:      "docker-removing-id",
				Name:    "removing-net",
				Driver:  "overlay",
				Scope:   "swarm",
				Options: map[string]string{"encrypted": ""},
				Labels:  map[string]string{appSwarmNetworkLabel: "77777777-7777-4777-8777-777777777777"},
			},
		},
		"media-net": {
			dockerID: "docker-old-media-id",
			info: appsSwarmNetworkInspect{
				ID:      "docker-old-media-id",
				Name:    "media-net",
				Driver:  "overlay",
				Scope:   "swarm",
				Options: map[string]string{"encrypted": ""},
				Labels:  map[string]string{appSwarmNetworkLabel: "88888888-8888-4888-8888-888888888888"},
			},
		},
	}
	var removed []string
	appsDocker = func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
		switch {
		case len(args) >= 4 && args[0] == "network" && args[1] == "inspect":
			target := args[len(args)-1]
			if entry, ok := created[target]; ok {
				return json.Marshal(entry.info)
			}
			for _, entry := range created {
				if entry.dockerID == target {
					return json.Marshal(entry.info)
				}
			}
			return nil, errors.New("Error response from daemon: network " + target + " not found")
		case len(args) >= 3 && args[0] == "network" && args[1] == "create":
			name := args[len(args)-1]
			info := appsSwarmNetworkInspect{
				ID:         "docker-new-" + name,
				Name:       name,
				Driver:     "overlay",
				Scope:      "swarm",
				Internal:   slices.Contains(args, "--internal"),
				Attachable: slices.Contains(args, "--attachable"),
				Options:    map[string]string{"encrypted": "", "com.docker.network.driver.mtu": "1400"},
				Labels:     map[string]string{appSwarmNetworkLabel: net.ID, "tier": "media"},
			}
			info.IPAM.Config = []appsSwarmNetworkIPAMConfig{{Subnet: "10.50.0.0/24", Gateway: "10.50.0.1", IPRange: "10.50.0.128/25"}}
			created[name] = fakeDockerNet{dockerID: "docker-new-" + name, info: info}
			return []byte("docker-new-" + name + "\n"), nil
		case len(args) >= 2 && args[0] == "network" && args[1] == "ls":
			var lines []string
			for name, entry := range created {
				if slices.Contains(args, "name="+name) {
					lines = append(lines, entry.dockerID+" "+name)
					continue
				}
				if id := entry.info.Labels[appSwarmNetworkLabel]; id != "" && !slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "name=") }) {
					lines = append(lines, entry.dockerID+" "+name+" "+id)
				}
			}
			return []byte(strings.Join(lines, "\n")), nil
		case len(args) >= 2 && args[0] == "service" && args[1] == "ls":
			return nil, nil
		case len(args) == 3 && args[0] == "network" && args[1] == "rm":
			removed = append(removed, args[2])
			for name, entry := range created {
				if entry.dockerID == args[2] || name == args[2] {
					delete(created, name)
				}
			}
			return nil, nil
		default:
			return nil, errors.New("unexpected docker call: " + strings.Join(args, " "))
		}
	}

	// A prior pass's Orchestration flag cannot establish readiness for a new network.
	priorSeen := appsObservation{Orchestration: true}
	preReport := appsSwarmNetworksReported([]protocol.AppSwarmNetwork{net}, nil, priorSeen)
	if len(preReport) != 1 || preReport[0].State != protocol.AppSwarmNetworkPending {
		t.Fatalf("expected unverified network to report pending, got %+v", preReport)
	}

	master := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	fence := appsMoveFence{ctx: context.Background(), store: master, membership: membership}
	removingNet := protocol.AppSwarmNetwork{ID: "77777777-7777-4777-8777-777777777777", Name: "removing-net"}
	ready, dockerIDs, errs, removedIDs := appsEnsureSwarmNetworks(fence, []protocol.AppSwarmNetwork{net}, []protocol.AppSwarmNetwork{removingNet})
	if len(errs) != 0 || !ready[net.ID] || dockerIDs[net.ID] != "docker-new-media-net" || !slices.Equal(removedIDs, []string{removingNet.ID}) {
		t.Fatalf("unexpected ensure result: ready=%v dockerIDs=%v errs=%v removed=%v", ready, dockerIDs, errs, removedIDs)
	}
	if !slices.Contains(removed, "docker-stale-id") || !slices.Contains(removed, "docker-old-media-id") || !slices.Contains(removed, "docker-removing-id") {
		t.Fatalf("expected orphaned and removing networks removed by Docker ID, got %v", removed)
	}
	postReport := appsSwarmNetworksReported([]protocol.AppSwarmNetwork{net}, nil, appsObservation{Orchestration: true, SwarmNetworksReady: ready, SwarmNetworkErrors: errs})
	if len(postReport) != 1 || postReport[0].State != protocol.AppSwarmNetworkReady {
		t.Fatalf("expected verified network to report ready, got %+v", postReport)
	}

	// Drift detection: unencrypted, encrypted=false, wrong IPAM, wrong label, or unexpected MTU are refused.
	entry := created["media-net"]
	entry.info.IPAM.Config = []appsSwarmNetworkIPAMConfig{{Subnet: "10.99.0.0/24"}}
	created["media-net"] = entry
	_, _, errs, _ = appsEnsureSwarmNetworks(fence, []protocol.AppSwarmNetwork{net}, nil)
	if !strings.Contains(errs[net.ID], "IPAM does not match") {
		t.Fatalf("expected IPAM drift refusal, got %v", errs)
	}

	entry.info.IPAM.Config = []appsSwarmNetworkIPAMConfig{{Subnet: "10.50.0.0/24", Gateway: "10.50.0.1", IPRange: "10.50.0.128/25"}}
	entry.info.Labels["tier"] = "wrong"
	created["media-net"] = entry
	_, _, errs, _ = appsEnsureSwarmNetworks(fence, []protocol.AppSwarmNetwork{net}, nil)
	if !strings.Contains(errs[net.ID], "label tier does not match") {
		t.Fatalf("expected label drift refusal, got %v", errs)
	}

	entry.info.Labels["tier"] = "media"
	entry.info.Options["encrypted"] = "false"
	created["media-net"] = entry
	_, _, errs, _ = appsEnsureSwarmNetworks(fence, []protocol.AppSwarmNetwork{net}, nil)
	if !strings.Contains(errs[net.ID], "not an encrypted Swarm overlay") {
		t.Fatalf("expected encrypted=false refusal, got %v", errs)
	}

	delete(entry.info.Options, "encrypted")
	created["media-net"] = entry
	_, _, errs, _ = appsEnsureSwarmNetworks(fence, []protocol.AppSwarmNetwork{net}, nil)
	if !strings.Contains(errs[net.ID], "not an encrypted Swarm overlay") {
		t.Fatalf("expected unencrypted refusal, got %v", errs)
	}
}

func TestSwarmNetworkStaleMasterFenceBlocksDeleteAndCreate(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Simulates authority fence failure (context cancelled / master demoted).

	origDocker := appsDocker
	t.Cleanup(func() { appsDocker = origDocker })
	mutated := false
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		if len(args) >= 2 && args[0] == "network" && args[1] == "ls" {
			return []byte("docker-new-master-net other-net bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb\n"), nil
		}
		if len(args) >= 2 && args[0] == "network" && (args[1] == "rm" || args[1] == "create") {
			mutated = true
		}
		return nil, errors.New("network not found")
	}

	net := protocol.AppSwarmNetwork{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Name: "media-net"}
	ready, _, errs, _ := appsEnsureSwarmNetworks(appsMoveFence{ctx: ctx}, []protocol.AppSwarmNetwork{net}, nil)
	if mutated {
		t.Fatal("fenced outgoing master must never create or delete Docker networks")
	}
	if ready[net.ID] || errs[net.ID] == "" {
		t.Fatalf("expected fenced network to report error, ready=%v errs=%v", ready, errs)
	}
}

func TestSwarmNetworkOfflineMemberAndAliasCollisions(t *testing.T) {
	// An offline member is refused before Swarm networks are written into ClusterMembership.Apps.
	master := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(master)
	if err != nil {
		clusterPeerMu.Unlock()
		t.Fatal(err)
	}
	state.Membership.Members = append(state.Membership.Members, protocol.ClusterMember{
		HostID: "member-old", Hostname: "node-old", Status: "ready", PeerOrigin: "https://127.0.0.1:1", CertificateSHA256: strings.Repeat("a", 64), Generation: 1,
	})
	if err := saveClusterPeer(master, state); err != nil {
		clusterPeerMu.Unlock()
		t.Fatal(err)
	}
	clusterPeerMu.Unlock()

	origStatus := appsNetworkPolicyStatus
	origMemberReserve := reserveMemberAppSwarmNetworks
	t.Cleanup(func() {
		appsNetworkPolicyStatus = origStatus
		reserveMemberAppSwarmNetworks = origMemberReserve
	})
	reserveMemberAppSwarmNetworks = func(context.Context, *Store, protocol.ClusterMember) error { return nil }
	createCmd := appsCommand("op-create-1", protocol.AppsSwarmNetworkCreateKind, protocol.AppsCommand{
		ExpectedGeneration: 0,
		SwarmNetwork: &protocol.AppSwarmNetwork{
			ID:   "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
			Name: "media-net",
		},
	})
	appsNetworkPolicyStatus = func(_ context.Context, _ *Store, m protocol.ClusterMember) (protocol.ClusterUpdateHostStatus, error) {
		return protocol.ClusterUpdateHostStatus{}, errors.New("connection refused")
	}
	if r := ExecuteApps(context.Background(), master, createCmd); r.Status != "failed" || !strings.Contains(r.Error, "reconnect node-old") {
		t.Fatalf("expected offline member reconnect refusal, got %+v", r)
	}
	appsNetworkPolicyStatus = func(_ context.Context, _ *Store, m protocol.ClusterMember) (protocol.ClusterUpdateHostStatus, error) {
		return protocol.ClusterUpdateHostStatus{HostID: m.HostID}, nil
	}
	if r := ExecuteApps(context.Background(), master, createCmd); r.Status != "succeeded" {
		t.Fatalf("expected create to succeed once the member answers, got %+v", r)
	}
	a := appsRecord(t, master)

	// DNS alias collision on shared custom Swarm overlay is refused (including PreviousDNSName).
	netID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	compose := "services:\n  web:\n    image: nginx:1.27\n"
	existingApp := protocol.Application{
		ID:              "11111111-1111-4111-8111-111111111111",
		Compose:         compose,
		PreviousDNSName: "legacy-api",
		Settings: protocol.AppSettings{
			Name:          "Alpha App",
			SwarmNetworks: []protocol.AppSwarmAttachment{{NetworkID: netID, Aliases: []string{"proxy"}}},
		},
	}
	for _, badAlias := range []string{"alpha-app", "legacy-api", "proxy"} {
		candidate := protocol.Application{
			ID:      "22222222-2222-4222-8222-222222222222",
			Compose: compose,
			Settings: protocol.AppSettings{
				Name:          "Beta App",
				SwarmNetworks: []protocol.AppSwarmAttachment{{NetworkID: netID, Aliases: []string{badAlias}}},
			},
		}
		problems := appsSwarmAliasProblems(candidate, "web", []protocol.Application{existingApp}, a.SwarmNetworks)
		if len(problems) == 0 || !strings.Contains(problems[0], badAlias) {
			t.Fatalf("expected alias collision for %q, got %v", badAlias, problems)
		}
	}
}

func TestSwarmNetworkZeroAppsReconcileAndStackVerify(t *testing.T) {
	// Standalone networks still need reconciliation when no applications are installed.
	master := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	clusterPeerMu.Lock()
	st, err := loadClusterPeer(master)
	if err != nil {
		clusterPeerMu.Unlock()
		t.Fatal(err)
	}
	st.Membership.Members[0].PeerOrigin = "https://192.0.2.10:7443"
	if err := saveClusterPeer(master, st); err != nil {
		clusterPeerMu.Unlock()
		t.Fatal(err)
	}
	clusterPeerMu.Unlock()
	net := protocol.AppSwarmNetwork{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Name: "standalone-net", Internal: true}
	if err := changeClusterApps(context.Background(), master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.SwarmNetworks = []protocol.AppSwarmNetwork{net}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	origDocker := appsDocker
	t.Cleanup(func() { appsDocker = origDocker })
	nets := map[string]appsSwarmNetworkInspect{}
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		switch {
		case args[0] == "info":
			return []byte(`{"NodeID":"node-master-1","LocalNodeState":"active","ControlAvailable":true,"Cluster":{"ID":"swarm-1"}}`), nil
		case args[0] == "swarm" && args[1] == "join-token":
			return []byte("SWMTKN-worker\n"), nil
		case args[0] == "node" && args[1] == "ls":
			return []byte(`{"ID":"node-master-1","Hostname":"master-1","Status":"Ready","Availability":"Active","ManagerStatus":"Leader"}`), nil
		case args[0] == "node" && args[1] == "inspect":
			return []byte(`{"ID":"node-master-1","Spec":{"Labels":{"nex.host":"master-1"}},"Description":{"Resources":{"MemoryBytes":8589934592}}}`), nil
		case args[0] == "network" && args[1] == "ls":
			lines := []string{"did-ingress\tingress\t\t\t"}
			for name, info := range nets {
				if info.Labels[appSwarmSweepProbeLabel] != "" {
					lines = append(lines, "did-"+name+"\t"+name+"\t\t\t1")
					continue
				}
				if id := info.Labels[appSwarmNetworkLabel]; id != "" {
					lines = append(lines, "did-"+name+"\t"+name+"\t"+id+"\t\t")
				}
			}
			return []byte(strings.Join(lines, "\n")), nil
		case args[0] == "network" && args[1] == "inspect":
			target := args[len(args)-1]
			if info, ok := nets[target]; ok {
				return json.Marshal(info)
			}
			for name, info := range nets {
				if "did-"+name == target {
					return json.Marshal(info)
				}
			}
			return nil, errors.New("network " + target + " not found")
		case args[0] == "network" && args[1] == "create":
			name := args[len(args)-1]
			labels := map[string]string{appSwarmNetworkLabel: net.ID}
			if strings.HasPrefix(name, "nex-sweep-probe-") {
				labels = map[string]string{appSwarmSweepProbeLabel: "1"}
			}
			nets[name] = appsSwarmNetworkInspect{
				ID: "did-" + name, Name: name,
				Driver: "overlay", Scope: "swarm", Internal: slices.Contains(args, "--internal"),
				Options: map[string]string{"encrypted": ""},
				Labels:  labels,
			}
			return []byte("did-" + name + "\n"), nil
		case args[0] == "network" && args[1] == "rm":
			for name := range nets {
				if "did-"+name == args[2] || name == args[2] {
					delete(nets, name)
				}
			}
			return nil, nil
		default:
			return nil, nil
		}
	}
	ensurer := hostEnsurerFunc(func(_ context.Context, _ *Store, hostID string, req protocol.AppsHostRequest) (protocol.AppsHostEngine, error) {
		if !req.Enabled {
			return protocol.AppsHostEngine{State: protocol.AppNodeStopped}, nil
		}
		return protocol.AppsHostEngine{State: protocol.AppNodeReady, NodeID: "node-" + hostID, SwarmID: "swarm-1"}, nil
	})
	appsPass(context.Background(), master, ensurer)
	report, err := ClusterAppsReport(master)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.SwarmNetworks) != 1 || report.SwarmNetworks[0].State != protocol.AppSwarmNetworkReady {
		t.Fatalf("expected standalone network ready with zero apps, got %+v", report.SwarmNetworks)
	}
	if report.SharedNetworkReady {
		t.Fatalf("expected SharedNetworkReady=false when standalone custom overlay ran without apps")
	}

	if err := changeClusterApps(context.Background(), master, "cluster-1", func(a *protocol.ClusterApps) error {
		return appsRemoveSwarmNetwork(a, protocol.AppsCommand{ClusterID: "cluster-1", ExpectedGeneration: a.Generation, SwarmNetworkID: net.ID})
	}); err != nil {
		t.Fatal(err)
	}
	appsPass(context.Background(), master, ensurer)
	if _, stillThere := nets["standalone-net"]; stillThere {
		t.Fatal("expected standalone-net to be removed from Docker")
	}
	report, err = ClusterAppsReport(master)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.SwarmNetworks) != 0 {
		t.Fatalf("expected no remaining Swarm networks after removal, got %+v", report.SwarmNetworks)
	}
	if _, afterStandalone, err := clusterApps(master); err != nil || !afterStandalone.EmptySwarmSwept {
		t.Fatalf("clearing last standalone SwarmNetworkRemovals must atomically record EmptySwarmSwept so a disabled successor cannot strand Docker: err=%v swept=%v", err, afterStandalone.EmptySwarmSwept)
	}

	// Docker reports an external network despite the requested isolation.
	stack := "nex-111111111111"
	renderedIso := "services:\n  nex-111111111111_web:\n    image: nginx:1.27\n    networks:\n      default_internal: {}\nnetworks:\n  default_internal:\n    driver_opts:\n      encrypted: \"true\"\n    internal: true\n"
	nets[stack+"_default_internal"] = appsSwarmNetworkInspect{
		ID: "did-iso", Name: stack + "_default_internal",
		Driver: "overlay", Scope: "swarm", Internal: false,
		Options: map[string]string{"encrypted": ""},
	}
	membershipVerify, _ := Membership(master)
	verifyFence := appsMoveFence{ctx: context.Background(), store: master, membership: membershipVerify}
	if _, err := appsVerifyStackNetworks(verifyFence, stack, renderedIso); err == nil || !strings.Contains(err.Error(), "isolation") {
		t.Fatalf("expected isolation mismatch error, got %v", err)
	}
	nets[stack+"_default_internal"] = appsSwarmNetworkInspect{
		ID: "did-iso", Name: stack + "_default_internal",
		Driver: "overlay", Scope: "swarm", Internal: true,
		Options: map[string]string{"encrypted": ""},
	}
	if _, err := appsVerifyStackNetworks(verifyFence, stack, renderedIso); err != nil {
		t.Fatalf("expected matching internal stack network to pass, got %v", err)
	}
}

func TestSwarmNetworkOmittedAttachmentsArePreserved(t *testing.T) {
	netID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	prev := protocol.AppSettings{
		Name:           "App",
		Copies:         1,
		PrimaryNetwork: netID,
		SwarmNetworks:  []protocol.AppSwarmAttachment{{NetworkID: netID}},
	}
	// A client that omits swarm_networks (explicit=false) keeps the previous attachments.
	kept := appsKeepSwarmNetworks(false, "", protocol.AppSettings{Name: "App", Copies: 1, PrimaryNetwork: "host"}, prev)
	if kept.PrimaryNetwork != netID || len(kept.SwarmNetworks) != 1 {
		t.Fatalf("expected omitted swarm_networks to preserve previous attachments, got %+v", kept)
	}
	// Capable client explicitly sends swarm_networks: [] (explicit=true) while omitting
	// primary_network (rawPrimary==""): appsKeepNetworkPolicy copied previous.PrimaryNetwork, and
	// appsKeepSwarmNetworks must reset it to "host" rather than leaving a dangling Swarm primary.
	withInheritedPrimary := appsKeepNetworkPolicy(protocol.AppSettings{Name: "App", Copies: 1}, prev)
	detached := appsKeepSwarmNetworks(true, "", withInheritedPrimary, prev)
	if detached.PrimaryNetwork != "host" || len(detached.SwarmNetworks) != 0 {
		t.Fatalf("expected explicit empty swarm_networks with omitted primary to reset primary to host, got %+v", detached)
	}
	// Contradictory explicit request (rawPrimary==netID with swarm_networks:[]) is kept so admission refuses it.
	contradictory := appsKeepSwarmNetworks(true, netID, withInheritedPrimary, prev)
	if contradictory.PrimaryNetwork != netID || len(contradictory.SwarmNetworks) != 0 {
		t.Fatalf("expected explicit contradictory primary to be preserved for admission rejection, got %+v", contradictory)
	}
}

func TestSwarmNetworkLegacyPrimaryOnUpdateAndReinstall(t *testing.T) {
	ctx := context.Background()
	const networkID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	const unattachedID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	const primaryProblem = "the primary network must be host or an attached network"
	for _, kind := range []string{protocol.AppUpdateKind, protocol.AppReinstallKind} {
		t.Run(kind, func(t *testing.T) {
			master := peerStore(t, "master-1", "cluster-1")
			if err := EnsureClusterMembership(master); err != nil {
				t.Fatal(err)
			}
			if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
				a.SwarmNetworks = []protocol.AppSwarmNetwork{{ID: networkID, Name: "media-net"}}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			settings := appsSettings("Notes")
			settings.PrimaryNetwork = networkID
			settings.SwarmNetworks = []protocol.AppSwarmAttachment{{NetworkID: networkID}}
			install := appsCommand("install", protocol.AppInstallKind, protocol.AppsCommand{
				Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: settings, SwarmNetworksSet: true,
			})
			if result := ExecuteApps(ctx, master, install); result.Status != "succeeded" {
				t.Fatal(result)
			}
			app := appsRecord(t, master).Applications[0]
			if kind == protocol.AppReinstallKind {
				if result := ExecuteApps(ctx, master, appsCommand("remove", protocol.AppRemoveKind, protocol.AppsCommand{AppID: app.ID})); result.Status != "succeeded" {
					t.Fatal(result)
				}
				appsRemovalFinished(t, master)
			}

			legacy := *settings
			legacy.SwarmNetworks = nil
			legacy.Tags = []string{"edited"}
			mutation := protocol.AppsCommand{AppID: app.ID, ExpectedRevision: app.Revision, Settings: &legacy}
			legacy.PrimaryNetwork = unattachedID
			bad := appsCommand("unattached-primary", kind, mutation)
			if err := bad.Apps.Valid(kind); err != nil {
				t.Errorf("request validation should leave attachment checks to Core: %v", err)
			}
			if result := ExecuteApps(ctx, master, bad); result.Status != "failed" || !strings.Contains(result.Error, primaryProblem) {
				t.Errorf("Core accepted an unattached primary: %+v", result)
			}
			legacy.PrimaryNetwork = networkID
			if result := ExecuteApps(ctx, master, appsCommand("preserve-primary", kind, mutation)); result.Status != "succeeded" {
				t.Fatal(result)
			}
			got, ok := appsRecord(t, master).Application(app.ID)
			if !ok || got.Settings.PrimaryNetwork != networkID || len(got.Settings.SwarmNetworks) != 1 || got.Settings.SwarmNetworks[0].NetworkID != networkID || !slices.Equal(got.Settings.Tags, legacy.Tags) {
				t.Fatalf("expected the edit to preserve the primary attachment: %+v", got.Settings)
			}
		})
	}
}

func TestSwarmNetworkZeroAppsPreservesManagerQuorum(t *testing.T) {
	// A 3-host cluster with 0 apps and a standalone custom Swarm network must keep all enabled
	// managers running (preserving Swarm Raft quorum) rather than stopping non-master engines.
	master := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	clusterPeerMu.Lock()
	st, err := loadClusterPeer(master)
	if err != nil {
		clusterPeerMu.Unlock()
		t.Fatal(err)
	}
	st.Membership.Members[0].PeerOrigin = "https://192.0.2.10:7443"
	st.Membership.Members = append(st.Membership.Members,
		protocol.ClusterMember{HostID: "member-1", Hostname: "node-1", Status: "ready", PeerOrigin: "https://192.0.2.11:7443", CertificateSHA256: strings.Repeat("a", 64), Generation: 1},
		protocol.ClusterMember{HostID: "member-2", Hostname: "node-2", Status: "ready", PeerOrigin: "https://192.0.2.12:7443", CertificateSHA256: strings.Repeat("b", 64), Generation: 1},
	)
	if err := saveClusterPeer(master, st); err != nil {
		clusterPeerMu.Unlock()
		t.Fatal(err)
	}
	clusterPeerMu.Unlock()

	origStatus := appsNetworkPolicyStatus
	origMemberReserve := reserveMemberAppSwarmNetworks
	t.Cleanup(func() {
		appsNetworkPolicyStatus = origStatus
		reserveMemberAppSwarmNetworks = origMemberReserve
	})
	reserveMemberAppSwarmNetworks = func(context.Context, *Store, protocol.ClusterMember) error { return nil }
	appsNetworkPolicyStatus = func(_ context.Context, _ *Store, m protocol.ClusterMember) (protocol.ClusterUpdateHostStatus, error) {
		return protocol.ClusterUpdateHostStatus{HostID: m.HostID}, nil
	}
	net := protocol.AppSwarmNetwork{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Name: "quorum-net"}
	if err := changeClusterApps(context.Background(), master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.SwarmNetworks = []protocol.AppSwarmNetwork{net}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	origDocker := appsDocker
	t.Cleanup(func() { appsDocker = origDocker })
	nets := map[string]appsSwarmNetworkInspect{}
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		switch {
		case args[0] == "info":
			return []byte(`{"NodeID":"node-master-1","LocalNodeState":"active","ControlAvailable":true,"Cluster":{"ID":"swarm-1"}}`), nil
		case args[0] == "swarm" && args[1] == "join-token":
			return []byte("SWMTKN-worker\n"), nil
		case args[0] == "node" && args[1] == "ls":
			return []byte(strings.Join([]string{
				`{"ID":"node-master-1","Hostname":"master-1","Status":"Ready","Availability":"Active","ManagerStatus":"Leader"}`,
				`{"ID":"node-member-1","Hostname":"node-1","Status":"Ready","Availability":"Active","ManagerStatus":"Reachable"}`,
				`{"ID":"node-member-2","Hostname":"node-2","Status":"Ready","Availability":"Active","ManagerStatus":"Reachable"}`,
			}, "\n")), nil
		case args[0] == "node" && args[1] == "inspect":
			return []byte(strings.Join([]string{
				`{"ID":"node-master-1","Spec":{"Labels":{"nex.host":"master-1"}},"Description":{"Resources":{"MemoryBytes":8589934592}}}`,
				`{"ID":"node-member-1","Spec":{"Labels":{"nex.host":"member-1"}},"Description":{"Resources":{"MemoryBytes":8589934592}}}`,
				`{"ID":"node-member-2","Spec":{"Labels":{"nex.host":"member-2"}},"Description":{"Resources":{"MemoryBytes":8589934592}}}`,
			}, "\n")), nil
		case args[0] == "network" && args[1] == "ls":
			var lines []string
			for name, info := range nets {
				lines = append(lines, info.ID+" "+name+" "+info.Labels[appSwarmNetworkLabel])
			}
			return []byte(strings.Join(lines, "\n")), nil
		case args[0] == "network" && args[1] == "inspect":
			target := args[len(args)-1]
			if info, ok := nets[target]; ok {
				return json.Marshal(info)
			}
			for _, info := range nets {
				if info.ID == target {
					return json.Marshal(info)
				}
			}
			return nil, errors.New("network " + target + " not found")
		case args[0] == "network" && args[1] == "create":
			name := args[len(args)-1]
			nets[name] = appsSwarmNetworkInspect{
				ID: "did-" + name, Name: name, Driver: "overlay", Scope: "swarm",
				Options: map[string]string{"encrypted": ""},
				Labels:  map[string]string{appSwarmNetworkLabel: net.ID},
			}
			return []byte("did-" + name + "\n"), nil
		default:
			return nil, nil
		}
	}

	var stopped []string
	ensurer := recordingHostEnsurer(func(hostID string, req protocol.AppsHostRequest) {
		if !req.Enabled {
			stopped = append(stopped, hostID)
		}
	})
	appsPass(context.Background(), master, ensurer)
	if len(stopped) > 0 {
		t.Fatalf("zero-app standalone Swarm network pass stopped manager hosts %v, breaking quorum", stopped)
	}
	report, err := ClusterAppsReport(master)
	if err != nil {
		t.Fatal(err)
	}
	if report.Managers != 3 || len(report.SwarmNetworks) != 1 || report.SwarmNetworks[0].State != protocol.AppSwarmNetworkReady {
		t.Fatalf("expected 3 managers and ready standalone network, got managers=%d nets=%+v", report.Managers, report.SwarmNetworks)
	}
}

func recordingHostEnsurer(onEnsure func(hostID string, req protocol.AppsHostRequest)) HostEnsurer {
	return hostEnsurerFunc(func(_ context.Context, _ *Store, hostID string, req protocol.AppsHostRequest) (protocol.AppsHostEngine, error) {
		if onEnsure != nil {
			onEnsure(hostID, req)
		}
		if !req.Enabled {
			return protocol.AppsHostEngine{State: protocol.AppNodeStopped}, nil
		}
		return protocol.AppsHostEngine{State: protocol.AppNodeReady, NodeID: "node-" + hostID, SwarmID: "swarm-1", Manager: true}, nil
	})
}

func TestSwarmNetworkSafeRemovalAndPrefixCollision(t *testing.T) {
	// isDockerNetworkMissing must reject non-network "not found" errors (e.g. missing binary).
	if isDockerNetworkMissing(errors.New(`exec: "docker": executable file not found in $PATH`)) {
		t.Fatal("isDockerNetworkMissing matched executable-not-found error")
	}
	if !isDockerNetworkMissing(errors.New("Error response from daemon: network foo not found")) {
		t.Fatal("isDockerNetworkMissing missed daemon network-not-found error")
	}

	origDocker := appsDocker
	t.Cleanup(func() { appsDocker = origDocker })

	master := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	fence := appsMoveFence{ctx: context.Background(), store: master, membership: membership}

	// A failed listing must leave the removal pending without deleting by name.
	rmCalled := false
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		if args[0] == "network" && args[1] == "ls" {
			return nil, errors.New("daemon unavailable")
		}
		if args[0] == "network" && args[1] == "rm" {
			rmCalled = true
		}
		return nil, errors.New("daemon unavailable")
	}
	rem := protocol.AppSwarmNetwork{ID: "77777777-7777-4777-8777-777777777777", Name: "user-owned-name"}
	_, _, errs, removedIDs := appsEnsureSwarmNetworks(fence, nil, []protocol.AppSwarmNetwork{rem})
	if rmCalled || len(removedIDs) != 0 || errs[rem.ID] == "" {
		t.Fatalf("failed network ls must not delete by name or retire removal: rmCalled=%v removed=%v errs=%v", rmCalled, removedIDs, errs)
	}

	// An empty listing during a manager outage may be Moby 26.1.5's local inventory.
	// Keep the removal pending if node ls fails.
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		switch {
		case args[0] == "network" && args[1] == "ls":
			return nil, nil
		case args[0] == "node" && args[1] == "ls":
			return nil, errors.New("Error response from daemon: rpc error: code = Unknown desc = raft leader unavailable")
		default:
			return nil, nil
		}
	}
	_, _, errs, removedIDs = appsEnsureSwarmNetworks(fence, nil, []protocol.AppSwarmNetwork{rem})
	if len(removedIDs) != 0 || !strings.Contains(errs[rem.ID], "manager control is unavailable") {
		t.Fatalf("manager RPC failure must keep pending removal, removed=%v errs=%v", removedIDs, errs)
	}

	// Even if node ls succeeds, the local inventory can show ingress without the probe.
	// Only a listing that includes the probe and omits rem confirms removal.
	keptNet := protocol.AppSwarmNetwork{ID: "88888888-8888-4888-8888-888888888888", Name: "kept-net"}
	remProbe := ""
	includeRemProbe := false
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		switch {
		case args[0] == "network" && args[1] == "create":
			name := args[len(args)-1]
			if strings.HasPrefix(name, "nex-sweep-probe-") {
				remProbe = name
				return []byte("did-" + name + "\n"), nil
			}
			return []byte("did-" + name + "\n"), nil
		case args[0] == "network" && args[1] == "ls":
			out := "did-ingress\tingress\t\t\t\ndid-kept\tkept-net\t" + keptNet.ID + "\t\t\n"
			if includeRemProbe && remProbe != "" {
				out += "did-" + remProbe + "\t" + remProbe + "\t\t\t1\n"
			}
			return []byte(out), nil
		case args[0] == "node" && args[1] == "ls":
			return []byte("node-master-1\n"), nil
		case args[0] == "network" && args[1] == "inspect":
			if args[len(args)-1] == "did-kept" || args[len(args)-1] == "kept-net" {
				return []byte(`{"ID":"did-kept","Name":"kept-net","Driver":"overlay","Scope":"swarm","Options":{"encrypted":""},"Labels":{"` + appSwarmNetworkLabel + `":"` + keptNet.ID + `"}}`), nil
			}
			return nil, errors.New("Error response from daemon: network user-owned-name not found")
		case args[0] == "service" && args[1] == "ls":
			return nil, nil
		case args[0] == "network" && args[1] == "rm":
			return nil, nil
		default:
			return nil, nil
		}
	}
	_, _, errs, removedIDs = appsEnsureSwarmNetworks(fence, []protocol.AppSwarmNetwork{keptNet}, []protocol.AppSwarmNetwork{rem})
	if len(removedIDs) != 0 || !strings.Contains(errs[rem.ID], "omitted the Swarm inventory probe") {
		t.Fatalf("non-final removal must not retire on Moby daemon-only ingress fallback: removed=%v errs=%v", removedIDs, errs)
	}
	includeRemProbe = true
	_, _, errs, removedIDs = appsEnsureSwarmNetworks(fence, []protocol.AppSwarmNetwork{keptNet}, []protocol.AppSwarmNetwork{rem})
	if !slices.Equal(removedIDs, []string{rem.ID}) || errs[rem.ID] != "" {
		t.Fatalf("non-final removal should retire once probe-verified Raft inventory confirms absence: removed=%v errs=%v", removedIDs, errs)
	}

	// A rollback reference in any service's PreviousSpec blocks explicit overlay deletion.
	prevHoldsCustom := true
	var customRemoved []string
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		switch {
		case args[0] == "network" && args[1] == "ls":
			return []byte("did-custom-rem user-owned-name " + rem.ID + "\n"), nil
		case args[0] == "service" && args[1] == "ls":
			return []byte("svc-1\n"), nil
		case args[0] == "service" && args[1] == "inspect":
			if prevHoldsCustom {
				return []byte(`{"Spec":[{"Target":"did-other"}],"Prev":[{"Target":"did-custom-rem"}]}`), nil
			}
			return []byte(`{"Spec":[{"Target":"did-other"}],"Prev":null}`), nil
		case args[0] == "network" && args[1] == "rm":
			customRemoved = append(customRemoved, args[2])
			return nil, nil
		default:
			return nil, nil
		}
	}
	_, _, errs, removedIDs = appsEnsureSwarmNetworks(fence, nil, []protocol.AppSwarmNetwork{rem})
	if len(removedIDs) != 0 || len(customRemoved) != 0 || !strings.Contains(errs[rem.ID], "rollback history") {
		t.Fatalf("custom removal must wait for PreviousSpec rollback reference: removed=%v dockerRm=%v errs=%v", removedIDs, customRemoved, errs)
	}
	prevHoldsCustom = false
	_, _, errs, removedIDs = appsEnsureSwarmNetworks(fence, nil, []protocol.AppSwarmNetwork{rem})
	if !slices.Equal(removedIDs, []string{rem.ID}) || !slices.Equal(customRemoved, []string{"did-custom-rem"}) || len(errs) != 0 {
		t.Fatalf("expected custom removal once PreviousSpec released it: removed=%v dockerRm=%v errs=%v", removedIDs, customRemoved, errs)
	}

	// Short hex names can match ID prefixes. If the listing confirms absence,
	// create directly and verify using the returned Docker ID.
	createdHex := false
	inspectedByName := false
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		switch {
		case args[0] == "network" && args[1] == "ls":
			return nil, nil
		case args[0] == "network" && args[1] == "create":
			createdHex = true
			return []byte("did-hex-a-full-id\n"), nil
		case args[0] == "network" && args[1] == "inspect":
			target := args[len(args)-1]
			if target == "a" {
				inspectedByName = true
				return nil, errors.New("Error response from daemon: 3 matches found based on ID prefix: network a is ambiguous")
			}
			return json.Marshal(appsSwarmNetworkInspect{
				ID: "did-hex-a-full-id", Name: "a", Driver: "overlay", Scope: "swarm",
				Options: map[string]string{"encrypted": ""},
				Labels:  map[string]string{appSwarmNetworkLabel: "cccccccc-cccc-4ccc-8ccc-cccccccccccc"},
			})
		default:
			return nil, nil
		}
	}
	hexNet := protocol.AppSwarmNetwork{ID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", Name: "a"}
	ready, dockerIDs, errs, _ := appsEnsureSwarmNetworks(fence, []protocol.AppSwarmNetwork{hexNet}, nil)
	if !createdHex || inspectedByName || !ready[hexNet.ID] || dockerIDs[hexNet.ID] != "did-hex-a-full-id" || len(errs) != 0 {
		t.Fatalf("short hex name must create and verify by returned Docker ID: created=%v inspectedByName=%v ready=%v ids=%v errs=%v", createdHex, inspectedByName, ready, dockerIDs, errs)
	}
}

func TestSwarmNetworkCreateRefusesConcurrentMemberJoinAndRollbackGuard(t *testing.T) {
	master := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	// Add a member so appsSwarmNetworksMembersFor runs its hook.
	clusterPeerMu.Lock()
	st, err := loadClusterPeer(master)
	if err != nil {
		clusterPeerMu.Unlock()
		t.Fatal(err)
	}
	st.Membership.Members = append(st.Membership.Members, protocol.ClusterMember{
		HostID: "member-1", Hostname: "node-1", Status: "ready", PeerOrigin: "https://192.0.2.11:7443", CertificateSHA256: strings.Repeat("a", 64), Generation: 1,
	})
	if err := saveClusterPeer(master, st); err != nil {
		clusterPeerMu.Unlock()
		t.Fatal(err)
	}
	clusterPeerMu.Unlock()

	origStatus := appsNetworkPolicyStatus
	origReserve := reserveLocalAppSwarmNetworks
	origMemberReserve := reserveMemberAppSwarmNetworks
	t.Cleanup(func() {
		appsNetworkPolicyStatus = origStatus
		reserveLocalAppSwarmNetworks = origReserve
		reserveMemberAppSwarmNetworks = origMemberReserve
	})
	reserveMemberAppSwarmNetworks = func(context.Context, *Store, protocol.ClusterMember) error { return nil }

	// A join during the capability probe changes Membership.Generation and invalidates
	// the commit because the new member hasn't been checked.
	appsNetworkPolicyStatus = func(_ context.Context, s *Store, m protocol.ClusterMember) (protocol.ClusterUpdateHostStatus, error) {
		clusterPeerMu.Lock()
		cur, loadErr := loadClusterPeer(s)
		if loadErr == nil {
			cur.Membership.Generation++
			for i := range cur.Membership.Members {
				cur.Membership.Members[i].Generation = cur.Membership.Generation
			}
			cur.Membership.Members = append(cur.Membership.Members, protocol.ClusterMember{
				HostID: "member-late", Hostname: "node-late", Status: "ready", PeerOrigin: "https://192.0.2.12:7443", CertificateSHA256: strings.Repeat("b", 64), Generation: cur.Membership.Generation,
			})
			_ = saveClusterPeer(s, cur)
		}
		clusterPeerMu.Unlock()
		return protocol.ClusterUpdateHostStatus{HostID: m.HostID}, nil
	}
	cmd := appsCommand("op-race", protocol.AppsSwarmNetworkCreateKind, protocol.AppsCommand{
		SwarmNetwork: &protocol.AppSwarmNetwork{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Name: "race-net"},
	})
	if r := ExecuteApps(context.Background(), master, cmd); r.Status != "failed" || !strings.Contains(r.Error, "cluster membership changed") {
		t.Fatalf("expected concurrent membership join conflict, got %+v", r)
	}

	// The master's rollback guard blocks custom Swarm networks below state_format 13.
	appsNetworkPolicyStatus = func(_ context.Context, _ *Store, m protocol.ClusterMember) (protocol.ClusterUpdateHostStatus, error) {
		return protocol.ClusterUpdateHostStatus{HostID: m.HostID}, nil
	}
	reserveLocalAppSwarmNetworks = func(context.Context) error {
		return errors.New("update the fallback image before creating custom Docker Swarm networks")
	}
	if r := ExecuteApps(context.Background(), master, cmd); r.Status != "failed" || !strings.Contains(r.Error, "fallback image") {
		t.Fatalf("expected local state_format reservation refusal, got %+v", r)
	}
}

func TestSwarmNetworkMemberBootSlotReserveOverPeerAPI(t *testing.T) {
	ctx := context.Background()
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)

	origStatus := appsNetworkPolicyStatus
	origReserve := reserveLocalAppSwarmNetworks
	t.Cleanup(func() {
		appsNetworkPolicyStatus = origStatus
		reserveLocalAppSwarmNetworks = origReserve
	})
	appsNetworkPolicyStatus = func(_ context.Context, _ *Store, m protocol.ClusterMember) (protocol.ClusterUpdateHostStatus, error) {
		return protocol.ClusterUpdateHostStatus{HostID: m.HostID}, nil
	}
	// When member is busy with an update/check (503 update_busy), master surfaces "retry shortly"
	// rather than misleadingly telling the operator to upgrade the member.
	reserveLocalAppSwarmNetworks = func(context.Context) error {
		return &nexupdate.Error{Status: 503, Code: "update_busy", Message: "an image update or check is in progress on this host; retry shortly"}
	}
	if r := ExecuteApps(ctx, master, appsCommand("op-reserve-busy", protocol.AppsSwarmNetworkCreateKind, protocol.AppsCommand{
		SwarmNetwork: &protocol.AppSwarmNetwork{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Name: "gated-net"},
	})); r.Status != "failed" || !strings.Contains(r.Error, "retry shortly") {
		t.Fatalf("expected retry-shortly error for busy member, got %+v", r)
	}
	// When member's fallback slot is incompatible (format 12), member returns 409 on /reserve
	// and master refuses to commit before mutating ClusterMembership.Apps.
	reserveCalls := 0
	reserveLocalAppSwarmNetworks = func(context.Context) error {
		reserveCalls++
		return &nexupdate.Error{Status: 409, Code: "app_swarm_networks_image_incompatible", Message: "fallback boot slot is state_format 12"}
	}
	cmd := appsCommand("op-reserve-fail", protocol.AppsSwarmNetworkCreateKind, protocol.AppsCommand{
		SwarmNetwork: &protocol.AppSwarmNetwork{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Name: "gated-net"},
	})
	if r := ExecuteApps(ctx, master, cmd); r.Status != "failed" || !strings.Contains(r.Error, "fallback image") {
		t.Fatalf("expected member fallback reservation refusal, got %+v", r)
	}
	if reserveCalls == 0 || len(appsRecord(t, master).SwarmNetworks) != 0 {
		t.Fatalf("expected peer /reserve call and no committed network, calls=%d nets=%+v", reserveCalls, appsRecord(t, master).SwarmNetworks)
	}

	// Once member's boot slots support format 13, /reserve returns 204 and master commits cleanly.
	reserveLocalAppSwarmNetworks = func(context.Context) error { return nil }
	if r := ExecuteApps(ctx, master, appsCommand("op-reserve-ok", protocol.AppsSwarmNetworkCreateKind, protocol.AppsCommand{
		SwarmNetwork: &protocol.AppSwarmNetwork{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Name: "gated-net"},
	})); r.Status != "succeeded" {
		t.Fatalf("expected create to succeed after member reservation, got %+v", r)
	}
}

func TestSwarmNetworkPreviousAttachmentsReserveAliasesUntilDrained(t *testing.T) {
	ctx := context.Background()
	master, f := appsLab(t)
	origStatus := appsNetworkPolicyStatus
	origMemberReserve := reserveMemberAppSwarmNetworks
	t.Cleanup(func() {
		appsNetworkPolicyStatus = origStatus
		reserveMemberAppSwarmNetworks = origMemberReserve
	})
	reserveMemberAppSwarmNetworks = func(context.Context, *Store, protocol.ClusterMember) error { return nil }
	appsNetworkPolicyStatus = func(_ context.Context, _ *Store, m protocol.ClusterMember) (protocol.ClusterUpdateHostStatus, error) {
		return protocol.ClusterUpdateHostStatus{HostID: m.HostID}, nil
	}
	netID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	netID2 := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.SwarmNetworks = []protocol.AppSwarmNetwork{
			{ID: netID, Name: "shared-net"},
			{ID: netID2, Name: "broken-net"},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	compose := "services:\n  web:\n    image: nginx:1.27\n"
	s1 := &protocol.AppSettings{
		Name: "Alpha", Copies: 1, HostIDs: []string{"master-1"},
		PrimaryNetwork: "host",
		SwarmNetworks:  []protocol.AppSwarmAttachment{{NetworkID: netID, Aliases: []string{"api-alias"}}},
	}
	if r := ExecuteApps(ctx, master, appsCommand("inst-1", protocol.AppInstallKind, protocol.AppsCommand{
		Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: compose, Settings: s1,
	})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	// Docker may accept the stack before Core saves DeployedRevision.
	// A detach must reserve the old attachments even after an interrupted first deploy.
	app := appsRecord(t, master).Applications[0]
	_ = f

	// Adding a second network, adding an alias, or changing Service "" <-> primary "web" releases
	// nothing: PreviousSwarmNetworks stays nil so running services do not get scaled to 0.
	sAdditive := *s1
	sAdditive.SwarmNetworks = []protocol.AppSwarmAttachment{
		{NetworkID: netID, Service: "web", Aliases: []string{"api-alias", "extra-alias"}},
		{NetworkID: netID2, Aliases: []string{"second-alias"}},
	}
	if r := ExecuteApps(ctx, master, appsCommand("add-net", protocol.AppUpdateKind, protocol.AppsCommand{
		AppID: app.ID, ExpectedRevision: app.Revision, Settings: &sAdditive, SwarmNetworksSet: true,
	})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if got := appsRecord(t, master).Applications[0]; len(got.PreviousSwarmNetworks) != 0 {
		t.Fatalf("additive Swarm network edit must not set PreviousSwarmNetworks, got %+v", got.PreviousSwarmNetworks)
	}
	app = appsRecord(t, master).Applications[0]

	// Only the released attachment and its aliases need a reservation.
	sMoved := *s1
	sMoved.SwarmNetworks = []protocol.AppSwarmAttachment{{NetworkID: netID2, Aliases: []string{"second-alias"}}}
	if r := ExecuteApps(ctx, master, appsCommand("move-to-b", protocol.AppUpdateKind, protocol.AppsCommand{
		AppID: app.ID, ExpectedRevision: app.Revision, Settings: &sMoved, SwarmNetworksSet: true,
	})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	rec := appsRecord(t, master)
	if len(rec.Applications[0].PreviousSwarmNetworks) != 1 || rec.Applications[0].PreviousSwarmNetworks[0].NetworkID != netID {
		t.Fatalf("expected interrupted first deploy edit to reserve only released netID, got %+v", rec.Applications[0].PreviousSwarmNetworks)
	}
	// If Docker fails on the second network, the operator must still be able to detach
	// it while PreviousSwarmNetworks keeps both sets of aliases reserved.
	sDetached := *s1
	sDetached.SwarmNetworks = nil
	if r := ExecuteApps(ctx, master, appsCommand("detach-2", protocol.AppUpdateKind, protocol.AppsCommand{
		AppID: app.ID, ExpectedRevision: rec.Applications[0].Revision, Settings: &sDetached, SwarmNetworksSet: true,
	})); r.Status != "succeeded" {
		t.Fatalf("re-editing while PreviousSwarmNetworks pending must not deadlock, got %+v", r)
	}
	rec = appsRecord(t, master)
	if len(rec.Applications[0].PreviousSwarmNetworks) != 2 {
		t.Fatalf("expected merged PreviousSwarmNetworks for both A and B, got %+v", rec.Applications[0].PreviousSwarmNetworks)
	}
	// While draining, another app cannot steal "api-alias" and the network cannot be deleted.
	s2 := &protocol.AppSettings{
		Name: "Beta", Copies: 1, HostIDs: []string{"master-1"},
		PrimaryNetwork: "host",
		SwarmNetworks:  []protocol.AppSwarmAttachment{{NetworkID: netID, Aliases: []string{"api-alias"}}},
	}
	if r := ExecuteApps(ctx, master, appsCommand("inst-2", protocol.AppInstallKind, protocol.AppsCommand{
		Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: compose, Settings: s2,
	})); r.Status != "failed" || !strings.Contains(r.Error, "api-alias") {
		t.Fatalf("expected draining PreviousSwarmNetworks to reserve api-alias, got %+v", r)
	}
	if r := ExecuteApps(ctx, master, appsCommand("rm-net", protocol.AppsSwarmNetworkRemoveKind, protocol.AppsCommand{
		ExpectedGeneration: rec.Generation, SwarmNetworkID: netID,
	})); r.Status != "failed" || !strings.Contains(r.Error, "Alpha") {
		t.Fatalf("expected draining PreviousSwarmNetworks to block network removal, got %+v", r)
	}
	// Both Controller wire projection and BackupAppRecord strip PreviousSwarmNetworks.
	wire := appsSettingForController(&rec)
	if len(wire.Applications[0].PreviousSwarmNetworks) != 0 {
		t.Fatalf("PreviousSwarmNetworks leaked into Controller wire projection: %+v", wire.Applications[0])
	}
	rawBackup, _ := protocol.BackupAppRecord(rec.Applications[0])
	if strings.Contains(string(rawBackup), "previous_swarm_networks") {
		t.Fatalf("PreviousSwarmNetworks leaked into BackupAppRecord: %s", rawBackup)
	}
}

func TestSwarmNetworkBackupRecreateMapping(t *testing.T) {
	oldIso := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	oldExtra := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	newIso := "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	newExt := "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
	compose := "services:\n  web:\n    image: nginx:1.27\n  worker:\n    image: busybox:1.36\n"
	rec := protocol.Application{
		ID:      "11111111-1111-4111-8111-111111111111",
		Source:  protocol.AppSource{Kind: protocol.AppSourceCustom},
		Compose: compose,
		Folder:  "IsoApp-11111111-1111-4111-8111-111111111111",
		Settings: protocol.AppSettings{
			Name:           "IsoApp",
			Copies:         1,
			HostIDs:        []string{"master-1"},
			PrimaryNetwork: oldIso,
			SwarmNetworks: []protocol.AppSwarmAttachment{
				{NetworkID: oldIso, Aliases: []string{"api"}},
				{NetworkID: oldExtra, Service: "worker"},
			},
		},
	}
	facts := appspec.ClusterFacts{
		Hosts: []protocol.AppFormHost{{ID: "master-1", Name: "master-1", Enabled: true}},
		SwarmNetworks: []protocol.AppSwarmNetwork{
			{ID: newIso, Name: "dst-iso", Internal: true},
			{ID: newExt, Name: "dst-ext", Internal: false},
		},
	}
	pkg, err := appsParse(compose)
	if err != nil {
		t.Fatal(err)
	}
	// Without mapping, admission refuses the missing source cluster UUIDs.
	unmapped, err := appRecreateRecord(rec, protocol.AppRestoreRecreateRequest{RepositoryID: "repo-1", RecoveryPointID: "pt-1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := appsAdmit(pkg, &unmapped, facts, nil, nil); err == nil || !strings.Contains(err.Error(), "not in this cluster") {
		t.Fatalf("expected unmapped recreate to fail admission, got %v", err)
	}
	// Mapping internal primary to dst-iso and worker attachment to non-internal dst-ext is rejected
	// by isolation validation.
	badMap, err := appRecreateRecord(rec, protocol.AppRestoreRecreateRequest{
		RepositoryID: "repo-1", RecoveryPointID: "pt-1",
		SwarmNetworks: map[string]string{oldIso: newIso, oldExtra: newExt},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := appsAdmit(pkg, &badMap, facts, nil, nil); err == nil || !strings.Contains(err.Error(), "not internal") {
		t.Fatalf("expected isolation violation on mixed internal+external mapping, got %v", err)
	}
	// Detaching oldExtra lets the primary move to newIso without exposing the worker.
	goodMap, err := appRecreateRecord(rec, protocol.AppRestoreRecreateRequest{
		RepositoryID: "repo-1", RecoveryPointID: "pt-1",
		SwarmNetworks: map[string]string{oldIso: newIso, oldExtra: "host"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := appsAdmit(pkg, &goodMap, facts, nil, nil); err != nil {
		t.Fatalf("expected valid mapped recreate to pass admission, got %v", err)
	}
	if goodMap.Settings.PrimaryNetwork != newIso || len(goodMap.Settings.SwarmNetworks) != 1 || goodMap.Settings.SwarmNetworks[0].NetworkID != newIso {
		t.Fatalf("unexpected remapped settings: %+v", goodMap.Settings)
	}

	// Mapping two source networks on the primary service (one with Service:"" and one with
	// Service:"web") onto the same destination network merges their aliases cleanly.
	recDupPrimary := rec
	recDupPrimary.Settings.SwarmNetworks = []protocol.AppSwarmAttachment{
		{NetworkID: oldIso, Service: "", Aliases: []string{"api"}},
		{NetworkID: oldExtra, Service: "web", Aliases: []string{"web-alias"}},
	}
	mergedMap, err := appRecreateRecord(recDupPrimary, protocol.AppRestoreRecreateRequest{
		RepositoryID: "repo-1", RecoveryPointID: "pt-1",
		SwarmNetworks: map[string]string{oldIso: newIso, oldExtra: newIso},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := appsAdmit(pkg, &mergedMap, facts, nil, nil); err != nil {
		t.Fatalf("expected merged primary-service mapping to pass admission, got %v", err)
	}
	if len(mergedMap.Settings.SwarmNetworks) != 1 || !slices.Equal(mergedMap.Settings.SwarmNetworks[0].Aliases, []string{"api", "web-alias"}) {
		t.Fatalf("expected merged aliases on single attachment, got %+v", mergedMap.Settings.SwarmNetworks)
	}

	// swarm_networks must refuse targeting a cluster LAN primary network that is not in SwarmNetworks.
	lanID := "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
	recLAN := rec
	recLAN.Settings.PrimaryNetwork = lanID
	recLAN.Settings.SwarmNetworks = nil
	if _, err := appRecreateRecord(recLAN, protocol.AppRestoreRecreateRequest{
		RepositoryID: "repo-1", RecoveryPointID: "pt-1",
		SwarmNetworks: map[string]string{lanID: "host"},
	}); err == nil || !strings.Contains(err.Error(), "does not reference Docker Swarm network") {
		t.Fatalf("expected LAN primary to be refused by swarm_networks mapping, got %v", err)
	}
}
