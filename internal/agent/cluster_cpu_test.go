// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func mockClusterCPU(t *testing.T) *atomic.Int64 {
	t.Helper()
	oldHost, oldBaseline, oldCrossVendor, oldCompare := clusterHostCPU, clusterNativeBaseline, clusterNativeCrossVendorBaseline, clusterNativeCompare
	t.Cleanup(func() {
		clusterHostCPU, clusterNativeBaseline, clusterNativeCrossVendorBaseline, clusterNativeCompare = oldHost, oldBaseline, oldCrossVendor, oldCompare
	})
	calls := new(atomic.Int64)
	clusterHostCPU = func(context.Context, string) (string, error) {
		return `<cpu><model>ExampleCPU-v1</model><vendor>Intel</vendor></cpu>`, nil
	}
	clusterNativeBaseline = func(_ context.Context, cpus []string, machine string) (protocol.CPUBaseline, error) {
		calls.Add(1)
		return protocol.CPUBaseline{Model: "ExampleCPU-v1", Features: []protocol.CPUFeature{{Name: "sse4.2", Policy: "require"}}}, nil
	}
	clusterNativeCrossVendorBaseline = func(context.Context, []string, string) (protocol.CPUBaseline, error) {
		return protocol.CPUBaseline{}, errors.New("hosts of one vendor need no cross-vendor baseline")
	}
	clusterNativeCompare = func(context.Context, string, []protocol.CPUFeature, string) error { return nil }
	return calls
}

func TestClusterCPUProbeCachesOnlySuccessfulCurrentMembership(t *testing.T) {
	calls := mockClusterCPU(t)
	master := peerStore(t, "cpu-master", "cpu-cluster")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	probe := ClusterCPUProbe(master)
	first, err := probe(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	baseline := first.(protocol.CPUBaseline)
	if baseline.Error != "" || baseline.MemberCount != 1 || baseline.Generation != 1 || baseline.ObservedAt.IsZero() {
		t.Fatalf("baseline: %+v", baseline)
	}
	baseline.Features[0].Name = "changed"
	second, _ := probe(context.Background())
	if calls.Load() != 1 || second.(protocol.CPUBaseline).Features[0].Name != "sse4.2" {
		t.Fatal("cache was not isolated")
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(master)
	if err == nil {
		state.Membership.Generation++
		for i := range state.Membership.Members {
			state.Membership.Members[i].Generation = state.Membership.Generation
		}
		err = saveClusterPeer(master, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	clusterNativeCompare = func(context.Context, string, []protocol.CPUFeature, string) error {
		return errors.New("runtime changed")
	}
	third, _ := probe(context.Background())
	if calls.Load() != 2 || !strings.Contains(third.(protocol.CPUBaseline).Error, "runtime changed") {
		t.Fatal("stale CPU observation survived generation change")
	}
	clusterNativeCompare = func(context.Context, string, []protocol.CPUFeature, string) error { return nil }
	fourth, _ := probe(context.Background())
	if calls.Load() != 3 || fourth.(protocol.CPUBaseline).Error != "" {
		t.Fatal("failed observations were cached")
	}
}

func cpuPeerPair(t *testing.T) (*Store, *Store, *httptest.Server, *httptest.Server) {
	t.Helper()
	master, member := peerStore(t, "cpu-master", "cpu-cluster"), peerStore(t, "cpu-member", "other-cluster")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	if err := EnsureClusterMembership(member); err != nil {
		t.Fatal(err)
	}
	csr, err := ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(ClusterPeerHandler(master))
	server.TLS, err = ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	ca, offer, err := CreateClusterJoinOffer(master, server.URL, member.State.HostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	if err = JoinClusterPeer(context.Background(), member, server.URL, ca, offer); err != nil {
		t.Fatal(err)
	}
	memberServer := httptest.NewUnstartedServer(ClusterPeerHandler(member))
	memberServer.TLS, err = ClusterPeerTLSConfig(member)
	if err != nil {
		t.Fatal(err)
	}
	memberServer.StartTLS()
	t.Cleanup(memberServer.Close)
	if err = AdvertiseClusterPeerOrigin(context.Background(), member, memberServer.URL); err != nil {
		t.Fatal(err)
	}
	return master, member, server, memberServer
}

func TestClusterCPUBaselineAuthenticatedPeersAndRuntimeChecks(t *testing.T) {
	mockClusterCPU(t)
	master, member, server, memberServer := cpuPeerPair(t)
	baseline, err := clusterCPUBaseline(context.Background(), master, "q35")
	if err != nil || baseline.MemberCount != 2 {
		t.Fatalf("baseline: %+v, %v", baseline, err)
	}
	// A move reads the member's vendor over the peer route.
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	if vendor, err := clusterHostCPUVendor(context.Background(), master, membership, member.State.HostID); err != nil || vendor != "Intel" {
		t.Fatalf("member CPU vendor = %q, %v", vendor, err)
	}
	probe := ClusterCPUProbe(member)
	observed, err := probe(context.Background())
	if err != nil || observed.(protocol.CPUBaseline).Error != "" || observed.(protocol.CPUBaseline).MemberCount != 2 {
		t.Fatalf("member result: %+v, %v", observed, err)
	}
	// Both endpoint directions require authenticated certificate-bound identities.
	anonymous := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	defer anonymous.CloseIdleConnections()
	for _, endpoint := range []string{server.URL + clusterCPUPath + "baseline", memberServer.URL + clusterCPUPath + "capabilities"} {
		response, err := anonymous.Get(endpoint)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated CPU endpoint: %d", response.StatusCode)
		}
	}
	membership, _ = Membership(master)
	request := clusterCPUComparison{Generation: membership.Generation - 1, Machine: "q35", Model: "ExampleCPU-v1"}
	var response clusterCPUComparison
	if err := clusterCPURequest(context.Background(), master, memberServer.URL, member.State.HostID, http.MethodPost, "compare", request, &response); err == nil {
		t.Fatal("stale comparison accepted")
	}
	request.Generation = membership.Generation
	request.Features = []protocol.CPUFeature{{Name: "sse4.2", Policy: "force"}}
	if err := clusterCPURequest(context.Background(), master, memberServer.URL, member.State.HostID, http.MethodPost, "compare", request, &response); err == nil {
		t.Fatal("unbounded or unsupported feature policy accepted")
	}
	if err := clusterCPURequest(context.Background(), master, memberServer.URL, member.State.HostID, http.MethodGet, "compare", nil, &response); err == nil {
		t.Fatal("incorrect comparison method accepted")
	}
	checks := 0
	clusterNativeCompare = func(context.Context, string, []protocol.CPUFeature, string) error {
		checks++
		if checks == 2 {
			return errors.New("member runtime rejects CPU")
		}
		return nil
	}
	if _, err := clusterCPUBaseline(context.Background(), master, "q35"); err == nil {
		t.Fatal("member runtime rejection ignored")
	}
}

// A member the master regards as not ready is left out and named: one powered-off host does
// not leave the cluster without a baseline.
func TestClusterCPUBaselineNamesNotReadyMembers(t *testing.T) {
	mockClusterCPU(t)
	master, _, _, _ := cpuPeerPair(t)
	setClusterCPUMemberOrigin(t, master, "pending", "")
	baseline, err := clusterCPUBaseline(context.Background(), master, "q35")
	if err != nil || baseline.MemberCount != 1 || len(baseline.ExcludedMembers) != 1 {
		t.Fatalf("%+v %v", baseline, err)
	}
}

// A ready member that does not answer (powered off) is left out and named; one that answers badly
// still fails discovery, so a real error never yields a looser baseline.
func TestClusterCPUBaselineExcludesUnreachableReadyMember(t *testing.T) {
	mockClusterCPU(t)
	master, _, _, _ := cpuPeerPair(t)
	setClusterCPUMemberOrigin(t, master, "ready", "https://127.0.0.1:1")
	baseline, err := clusterCPUBaseline(context.Background(), master, "q35")
	if err != nil || baseline.MemberCount != 1 || len(baseline.ExcludedMembers) != 1 {
		t.Fatalf("%+v %v", baseline, err)
	}
}

func TestClusterCPUBaselineFailsWhenReadyMemberAnswersBadly(t *testing.T) {
	mockClusterCPU(t)
	master, member, _, memberServer := cpuPeerPair(t)
	setClusterCPUMemberOrigin(t, master, "ready", "")
	if baseline, err := clusterCPUBaseline(context.Background(), master, "q35"); err == nil {
		t.Fatalf("ready member without an endpoint omitted: %+v", baseline)
	}
	// The member answers, but with a membership generation the master does not share.
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(member)
	if err == nil {
		state.Membership.Generation += 5
		err = saveClusterPeer(member, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	setClusterCPUMemberOrigin(t, master, "ready", memberServer.URL)
	if baseline, err := clusterCPUBaseline(context.Background(), master, "q35"); err == nil {
		t.Fatalf("member answering with an error omitted: %+v", baseline)
	}
}

// A member that fails TLS verification is not "off", and a cancelled request is not a set of off
// members: both fail the baseline rather than leave members out.
func TestClusterCPUBaselineFailsOnTLSFailureAndCancellation(t *testing.T) {
	mockClusterCPU(t)
	master, _, _, _ := cpuPeerPair(t)
	foreign := httptest.NewTLSServer(http.NotFoundHandler())
	defer foreign.Close()
	setClusterCPUMemberOrigin(t, master, "ready", foreign.URL)
	if baseline, err := clusterCPUBaseline(context.Background(), master, "q35"); err == nil {
		t.Fatalf("member failing TLS verification omitted: %+v", baseline)
	}
	setClusterCPUMemberOrigin(t, master, "ready", "https://127.0.0.1:1")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if baseline, err := clusterCPUBaseline(ctx, master, "q35"); err == nil {
		t.Fatalf("cancelled request produced a partial baseline: %+v", baseline)
	}
}

func setClusterCPUMemberOrigin(t *testing.T, master *Store, status, origin string) {
	t.Helper()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(master)
	if err != nil {
		t.Fatal(err)
	}
	for i := range state.Membership.Members {
		if state.Membership.Members[i].HostID != master.State.HostID {
			state.Membership.Members[i].Status, state.Membership.Members[i].PeerOrigin = status, origin
		}
	}
	if err := saveClusterPeer(master, state); err != nil {
		t.Fatal(err)
	}
}

func TestClusterCPUBaselineNeedsThisHostsOwnCPU(t *testing.T) {
	mockClusterCPU(t)
	master, _, _, _ := cpuPeerPair(t)
	clusterHostCPU = func(context.Context, string) (string, error) { return "", errors.New("libvirt down") }
	if _, err := clusterCPUBaseline(context.Background(), master, "q35"); err == nil {
		t.Fatal("baseline computed without this host's own CPU")
	}
}

// Hosts of different CPU vendors get the cross-vendor definition, with the fixed guest vendor
// it depends on; hosts of one vendor keep the native baseline without one.
func TestClusterCPUBaselineAcrossVendorsAndMembershipChange(t *testing.T) {
	mockClusterCPU(t)
	master, _, _, _ := cpuPeerPair(t)
	calls := 0
	clusterHostCPU = func(context.Context, string) (string, error) {
		calls++
		vendor := "Intel"
		if calls%2 == 0 {
			vendor = "AMD"
		}
		return `<cpu><model>ExampleCPU-v1</model><vendor>` + vendor + `</vendor></cpu>`, nil
	}
	clusterNativeCrossVendorBaseline = func(_ context.Context, cpus []string, _ string) (protocol.CPUBaseline, error) {
		if len(cpus) != 2 || !strings.Contains(cpus[0], "Intel") || !strings.Contains(cpus[1], "AMD") {
			return protocol.CPUBaseline{}, errors.New("cross-vendor baseline lost a member CPU")
		}
		return protocol.CPUBaseline{Model: "qemu64-v1", Features: []protocol.CPUFeature{{Name: "sse4.2", Policy: "require"}}, VendorID: protocol.GuestCPUVendorIntel}, nil
	}
	compared := 0
	clusterNativeCompare = func(context.Context, string, []protocol.CPUFeature, string) error {
		compared++
		return nil
	}
	baseline, err := clusterCPUBaseline(context.Background(), master, "q35")
	if err != nil || baseline.Model != "qemu64-v1" || baseline.VendorID != protocol.GuestCPUVendorIntel || baseline.MemberCount != 2 || compared != 2 {
		t.Fatalf("mixed vendor result: %+v, %v, %d comparisons", baseline, err, compared)
	}
	clusterHostCPU = func(context.Context, string) (string, error) {
		return `<cpu><model>ExampleCPU-v1</model><vendor>Intel</vendor></cpu>`, nil
	}
	clusterNativeCompare = func(context.Context, string, []protocol.CPUFeature, string) error {
		clusterPeerMu.Lock()
		defer clusterPeerMu.Unlock()
		state, err := loadClusterPeer(master)
		if err != nil {
			return err
		}
		state.Membership.Generation++
		for i := range state.Membership.Members {
			state.Membership.Members[i].Generation = state.Membership.Generation
		}
		return saveClusterPeer(master, state)
	}
	if baseline, err := clusterCPUBaseline(context.Background(), master, "q35"); err == nil {
		t.Fatalf("changed membership accepted: %+v", baseline)
	}
}

func TestClusterCPUSharedCacheCoalescesPeerAndMonitorDiscovery(t *testing.T) {
	mockClusterCPU(t)
	master, member, server, _ := cpuPeerPair(t)
	started, release := make(chan struct{}), make(chan struct{})
	calls := 0
	clusterNativeBaseline = func(_ context.Context, _ []string, _ string) (protocol.CPUBaseline, error) {
		calls++
		if calls == 1 {
			close(started)
		}
		<-release
		return protocol.CPUBaseline{Model: "ExampleCPU-v1", Features: []protocol.CPUFeature{{Name: "aes", Policy: "require"}}}, nil
	}
	results := make(chan error, 6)
	go func() { _, err := cachedClusterCPUBaseline(context.Background(), master, "q35"); results <- err }()
	<-started
	membership, _ := Membership(member)
	for i := 0; i < 5; i++ {
		go func() {
			var result protocol.CPUBaseline
			err := clusterCPURequest(context.Background(), member, server.URL, "", http.MethodGet, "baseline?machine=q35&generation="+strconv.FormatUint(membership.Generation, 10), nil, &result)
			if err == nil && result.MemberCount != 2 {
				err = errors.New("missing verified members")
			}
			results <- err
		}()
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := cachedClusterCPUBaseline(canceled, master, "q35"); err == nil {
		t.Fatal("canceled waiter succeeded")
	}
	close(release)
	for i := 0; i < 6; i++ {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Fatalf("discovery repeated %d times", calls)
	}
}

func TestClusterCPUNeverPublishesEmptyOrHostModeBaseline(t *testing.T) {
	mockClusterCPU(t)
	master := peerStore(t, "cpu-master", "cpu-cluster")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	for _, model := range []string{"ExampleCPU-v1", "host-model", "host-passthrough", "max"} {
		clusterNativeBaseline = func(context.Context, []string, string) (protocol.CPUBaseline, error) {
			return protocol.CPUBaseline{Model: model}, nil
		}
		result, _ := ClusterCPUProbe(master)(context.Background())
		if result.(protocol.CPUBaseline).Error == "" {
			t.Fatalf("empty %s baseline published", model)
		}
	}
}

func TestClusterCPUCancelledDiscoveryDoesNotPopulateCache(t *testing.T) {
	mockClusterCPU(t)
	master := peerStore(t, "cpu-master", "cpu-cluster")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	clusterNativeBaseline = func(context.Context, []string, string) (protocol.CPUBaseline, error) {
		cancel()
		return protocol.CPUBaseline{Model: "ExampleCPU-v1", Features: []protocol.CPUFeature{{Name: "aes", Policy: "require"}}}, nil
	}
	if _, err := cachedClusterCPUBaseline(ctx, master, "q35"); err == nil {
		t.Fatal("canceled discovery succeeded")
	}
	cache := clusterCPUCacheOf(master)
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.baseline.Model != "" {
		t.Fatal("canceled discovery populated cache")
	}
}

// A start from off in a cluster with both Intel and AMD hosts first becomes the stopped edit that
// gives a generic qemu64 VM the cluster baseline's fixed CPU vendor: read from the baseline the
// monitor discovered through its own Store for the host, the same update for a redelivered
// start, one the master reserves like an operator's edit. Anything else starts unchanged.
func TestStartFromOffPinsTheCPUVendorInAMixedCluster(t *testing.T) {
	ctx := context.Background()
	discovered := func(t *testing.T, s *Store, baseline protocol.CPUBaseline, generation uint64) {
		t.Helper()
		membership, err := Membership(s)
		if err != nil {
			t.Fatal(err)
		}
		membership.Generation += generation
		cache := clusterCPUCacheOf(&Store{dir: s.dir, State: s.State})
		cache.mu.Lock()
		cache.membership, cache.baseline = membership, baseline
		cache.mu.Unlock()
	}
	store := func(t *testing.T, model, vendor, domstate string) (*Store, protocol.VMCreateSpec) {
		t.Helper()
		s, vm := sharedMediaVMStore(t)
		vm.CPU.Model, vm.CPU.VendorID = model, vendor
		b, err := json.Marshal(map[string]any{"command": protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: vm}, "result": protocol.Result{OperationID: "create-1", Status: "succeeded"}})
		if err == nil {
			err = os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, "create-1.json"), b, 0600)
		}
		state, loadErr := loadClusterVMs(s)
		if err != nil || loadErr != nil {
			t.Fatal(err, loadErr)
		}
		record := state.VMs[vm.ID]
		record.Spec = *vm
		state.VMs[vm.ID] = record
		if err = saveClusterVMs(s, state); err != nil {
			t.Fatal(err)
		}
		virsh := t.TempDir()
		if err = os.WriteFile(filepath.Join(virsh, "virsh"), []byte("#!/bin/sh\ncase \"$*\" in\n  *domstate*) printf '%s\\n' '"+domstate+"' ;;\n  *) printf '%s\\n' '"+vm.ID+"' ;;\nesac\n"), 0700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", virsh+string(os.PathListSeparator)+os.Getenv("PATH"))
		return s, *vm
	}
	power := func(vm protocol.VMCreateSpec, op, action string) protocol.Command {
		return protocol.Command{OperationID: op, Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Action: action}}
	}
	mixed := protocol.CPUBaseline{Model: "qemu64-v1", VendorID: protocol.GuestCPUVendorIntel, ObservedAt: time.Now()}

	s, vm := store(t, "qemu64", "", "shut off")
	discovered(t, s, mixed, 0)
	pin, ok := ClusterVMCPUPin(ctx, s, power(vm, "start-1", "start"))
	want := vm
	want.Revision, want.CPU.VendorID = vm.Revision+1, protocol.GuestCPUVendorIntel
	if !ok || pin.Kind != "vm-update" || pin.VM == nil || !reflect.DeepEqual(*pin.VM, want) {
		t.Fatalf("start from off in a mixed cluster = %+v, %t", pin, ok)
	}
	if again, _ := ClusterVMCPUPin(ctx, s, power(vm, "start-1", "start")); !reflect.DeepEqual(again, pin) {
		t.Fatalf("a redelivered start derived another update: %+v", again)
	}
	if other, _ := ClusterVMCPUPin(ctx, s, power(vm, "start-2", "start")); other.OperationID == pin.OperationID {
		t.Fatal("two starts derived one update operation")
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	record := state.VMs[vm.ID]
	if err = reserveClusterVMUpdate(&record, vm.HostID, pin.OperationID, *pin.VM); err != nil {
		t.Fatalf("master refused the pin as an update of the recorded definition: %v", err)
	}

	for _, tc := range []struct {
		name, model, vendor, domstate, action string
		baseline                              protocol.CPUBaseline
		generation                            uint64
	}{
		{name: "cluster of one vendor", model: "qemu64", domstate: "shut off", action: "start", baseline: protocol.CPUBaseline{Model: "qemu64-v1", ObservedAt: time.Now()}},
		{name: "cluster vendors not discovered", model: "qemu64", domstate: "shut off", action: "start"},
		{name: "membership changed since discovery", model: "qemu64", domstate: "shut off", action: "start", baseline: mixed, generation: 1},
		{name: "host CPU model", model: "host-passthrough", domstate: "shut off", action: "start", baseline: mixed},
		{name: "AMD named CPU", model: "EPYC-Genoa", domstate: "shut off", action: "start", baseline: mixed},
		{name: "Intel named CPU", model: "Haswell", domstate: "shut off", action: "start", baseline: mixed},
		{name: "unknown named CPU", model: "FutureCPU-v7", domstate: "shut off", action: "start", baseline: mixed},
		{name: "failed baseline", model: "qemu64", domstate: "shut off", action: "start", baseline: protocol.CPUBaseline{VendorID: protocol.GuestCPUVendorIntel, Error: "unavailable", ObservedAt: time.Now()}},
		{name: "already pinned", model: "qemu64", vendor: protocol.GuestCPUVendorIntel, domstate: "shut off", action: "start", baseline: mixed},
		{name: "guest already running", model: "qemu64", domstate: "running", action: "start", baseline: mixed},
		{name: "wake from sleep", model: "qemu64", domstate: "shut off", action: "wake", baseline: mixed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, vm := store(t, tc.model, tc.vendor, tc.domstate)
			discovered(t, s, tc.baseline, tc.generation)
			cmd := power(vm, "start-1", tc.action)
			if got, ok := ClusterVMCPUPin(ctx, s, cmd); ok || !reflect.DeepEqual(got, cmd) {
				t.Fatalf("pinned = %+v, %t", got, ok)
			}
		})
	}
}

func TestAutomaticCPUResolutionPersistsForReplay(t *testing.T) {
	mockClusterCPU(t)
	s := peerStore(t, "cpu-master", "cpu-cluster")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	old := clusterExpandedGuestCPU
	t.Cleanup(func() { clusterExpandedGuestCPU = old })
	calls := 0
	clusterExpandedGuestCPU = func(_ context.Context, model string, baseline protocol.CPUBaseline) (protocol.CPUBaseline, error) {
		calls++
		baseline.Model = model
		return baseline, nil
	}
	cmd := protocol.Command{OperationID: "cpu-create", Kind: "vm-create", VM: &protocol.VMCreateSpec{CPU: protocol.VMCPU{Model: "qemu64", VendorID: protocol.GuestCPUVendorIntel}}}
	s.State.Journal[cmd.OperationID] = JournalEntry{Command: &cmd, Status: "pending", ResolveCPU: true}
	resolved, err := resolveAutomaticVMCPU(context.Background(), s, cmd)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || len(resolved.VM.CPU.Features) == 0 || resolved.VM.CPU.VendorID != protocol.GuestCPUVendorIntel {
		t.Fatalf("resolution lost CPU identity: %+v", resolved.VM.CPU)
	}
	entry := s.State.Journal[cmd.OperationID]
	cpu := resolved.VM.CPU
	entry.ResolvedCPU = &cpu
	s.State.Journal[cmd.OperationID] = entry
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var state State
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatal(err)
	}
	s.State = state
	clusterExpandedGuestCPU = func(context.Context, string, protocol.CPUBaseline) (protocol.CPUBaseline, error) {
		t.Fatal("replay recomputed CPU")
		return protocol.CPUBaseline{}, nil
	}
	again, err := resolveAutomaticVMCPU(context.Background(), s, cmd)
	if err != nil || !reflect.DeepEqual(resolved, again) {
		t.Fatalf("replay changed definition: %+v %v", again, err)
	}
	changed := cmd
	vm := *cmd.VM
	vm.CPU.Count++
	changed.VM = &vm
	if _, err := resolveAutomaticVMCPU(context.Background(), s, changed); err == nil {
		t.Fatal("reused operation accepted different request")
	}
}

func TestAutomaticCPUResolutionOnMemberUsesLocalComparison(t *testing.T) {
	mockClusterCPU(t)
	master, member, masterServer, memberServer := cpuPeerPair(t)
	for _, store := range []*Store{master, member} {
		setMemberPeerOrigin(t, store, master.State.HostID, masterServer.URL)
		setMemberPeerOrigin(t, store, member.State.HostID, memberServer.URL)
	}
	old := clusterExpandedGuestCPU
	t.Cleanup(func() { clusterExpandedGuestCPU = old })
	clusterExpandedGuestCPU = func(_ context.Context, model string, baseline protocol.CPUBaseline) (protocol.CPUBaseline, error) {
		baseline.Model = model
		return baseline, nil
	}
	checks := 0
	clusterNativeCompare = func(_ context.Context, model string, _ []protocol.CPUFeature, _ string) error {
		if model == "qemu64" {
			checks++
		}
		return nil
	}
	cmd := protocol.Command{OperationID: "member-cpu-create", Kind: "vm-create", VM: &protocol.VMCreateSpec{CPU: protocol.VMCPU{Model: "qemu64", VendorID: protocol.GuestCPUVendorIntel}}}
	member.State.Journal[cmd.OperationID] = JournalEntry{Command: &cmd, Status: "pending", ResolveCPU: true}
	resolved, err := resolveAutomaticVMCPU(context.Background(), member, cmd)
	want := protocol.VMCPU{Model: "qemu64", VendorID: protocol.GuestCPUVendorIntel, Features: []protocol.CPUFeature{{Name: "sse4.2", Policy: "require"}}}
	if err != nil || !reflect.DeepEqual(resolved.VM.CPU, want) || checks != 1 {
		t.Fatalf("member resolution = %+v, %v (%d comparisons)", resolved.VM.CPU, err, checks)
	}
	entry := member.State.Journal[cmd.OperationID]
	entry.ResolvedCPU = &resolved.VM.CPU
	member.State.Journal[cmd.OperationID] = entry
	clusterExpandedGuestCPU = func(context.Context, string, protocol.CPUBaseline) (protocol.CPUBaseline, error) {
		t.Fatal("replay recomputed CPU")
		return protocol.CPUBaseline{}, nil
	}
	again, err := resolveAutomaticVMCPU(context.Background(), member, cmd)
	if err != nil || !reflect.DeepEqual(again, resolved) {
		t.Fatalf("member replay = %+v, %v", again, err)
	}
}

func TestClusterCPUClusterComparisonAuthorizationAndFailure(t *testing.T) {
	mockClusterCPU(t)
	master, member, masterServer, memberServer := cpuPeerPair(t)
	membership, err := Membership(member)
	if err != nil {
		t.Fatal(err)
	}
	request := clusterCPUComparison{Generation: membership.Generation, Machine: "q35", Model: "qemu64", Features: []protocol.CPUFeature{{Name: "sse4.2", Policy: "require"}}}
	var confirmed clusterCPUComparison
	if err := clusterCPURequest(context.Background(), master, memberServer.URL, member.State.HostID, http.MethodPost, "cluster-compare", request, &confirmed); err == nil {
		t.Fatal("member accepted a master-owned cluster comparison")
	}
	anonymous := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	defer anonymous.CloseIdleConnections()
	response, err := anonymous.Post(masterServer.URL+clusterCPUPath+"cluster-compare", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous comparison status = %d", response.StatusCode)
	}
	request.Generation--
	if err := clusterCPURequest(context.Background(), member, masterServer.URL, "", http.MethodPost, "cluster-compare", request, &confirmed); err == nil {
		t.Fatal("stale cluster comparison accepted")
	}
	request.Generation++
	request.Features[0].Policy = "force"
	if err := clusterCPURequest(context.Background(), member, masterServer.URL, "", http.MethodPost, "cluster-compare", request, &confirmed); err == nil {
		t.Fatal("invalid cluster comparison accepted")
	}
	request.Features[0].Policy = "require"
	checks := 0
	clusterNativeCompare = func(context.Context, string, []protocol.CPUFeature, string) error {
		checks++
		if checks == 2 {
			return errors.New("member refused CPU")
		}
		return nil
	}
	if err := clusterCPURequest(context.Background(), member, masterServer.URL, "", http.MethodPost, "cluster-compare", request, &confirmed); err == nil || checks != 2 {
		t.Fatalf("member refusal accepted: %v (%d comparisons)", err, checks)
	}
}

func TestGeneric64CPUDetection(t *testing.T) {
	for name, want := range map[string]bool{"qemu64": true, "qemu64-v2": true, "kvm64": true, "kvm64-v4": true, "qemu32": false, "kvm32": false, "Skylake-Server": false, "qemu64-v0": false, "qemu64-v2-extra": false} {
		if got := generic64CPU(name); got != want {
			t.Errorf("%s = %v", name, got)
		}
	}
}

func TestAutomaticCPUResolutionLeavesOlderPendingOperationsUnchanged(t *testing.T) {
	s := peerStore(t, "cpu-master", "cpu-cluster")
	cmd := protocol.Command{OperationID: "old-create", Kind: "vm-create", VM: &protocol.VMCreateSpec{CPU: protocol.VMCPU{Model: "qemu64"}}}
	s.State.Journal[cmd.OperationID] = JournalEntry{Command: &cmd, Status: "pending"}
	got, err := resolveAutomaticVMCPU(context.Background(), s, cmd)
	if err != nil || !reflect.DeepEqual(got, cmd) {
		t.Fatalf("old operation changed: %+v %v", got, err)
	}
}

func TestResolvedJournalCommandUsesFrozenCPU(t *testing.T) {
	cmd := protocol.Command{OperationID: "create", Kind: "vm-create", VM: &protocol.VMCreateSpec{CPU: protocol.VMCPU{Model: "qemu64"}}}
	cpu := cmd.VM.CPU
	cpu.Features = []protocol.CPUFeature{{Name: "sse4.2", Policy: "require"}}
	got := resolvedJournalCommand(JournalEntry{Command: &cmd, ResolvedCPU: &cpu})
	if got == nil || !reflect.DeepEqual(got.VM.CPU, cpu) || len(cmd.VM.CPU.Features) != 0 {
		t.Fatal("resolved command did not preserve original and executed definition")
	}
}

func TestAutomaticCPUResolutionHonorsCancellation(t *testing.T) {
	mockClusterCPU(t)
	s := peerStore(t, "cpu-master", "cpu-cluster")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	cmd := protocol.Command{OperationID: "cpu-cancel", Kind: "vm-create", VM: &protocol.VMCreateSpec{CPU: protocol.VMCPU{Model: "qemu64"}}}
	s.State.Journal[cmd.OperationID] = JournalEntry{Command: &cmd, Status: "pending", ResolveCPU: true}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := resolveAutomaticVMCPU(ctx, s, cmd); err == nil {
		t.Fatal("cancelled resolution succeeded")
	}
	if s.State.Journal[cmd.OperationID].ResolvedCPU != nil {
		t.Fatal("cancelled resolution persisted a CPU")
	}
}

func TestAutomaticCPUResolutionRejectsRuntimeRefusal(t *testing.T) {
	mockClusterCPU(t)
	s := peerStore(t, "cpu-master", "cpu-cluster")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	if _, err := cachedClusterCPUBaseline(context.Background(), s, "q35"); err != nil {
		t.Fatal(err)
	}
	old := clusterExpandedGuestCPU
	t.Cleanup(func() { clusterExpandedGuestCPU = old })
	clusterExpandedGuestCPU = func(_ context.Context, model string, b protocol.CPUBaseline) (protocol.CPUBaseline, error) {
		b.Model = model
		return b, nil
	}
	clusterNativeCompare = func(context.Context, string, []protocol.CPUFeature, string) error {
		return errors.New("runtime refused CPU")
	}
	cmd := protocol.Command{OperationID: "cpu-refusal", Kind: "vm-create", VM: &protocol.VMCreateSpec{CPU: protocol.VMCPU{Model: "qemu64"}}}
	s.State.Journal[cmd.OperationID] = JournalEntry{Command: &cmd, Status: "pending", ResolveCPU: true}
	if _, err := resolveAutomaticVMCPU(context.Background(), s, cmd); err == nil || !strings.Contains(err.Error(), "runtime refused") {
		t.Fatalf("runtime refusal ignored: %v", err)
	}
	if s.State.Journal[cmd.OperationID].ResolvedCPU != nil {
		t.Fatal("refused CPU was persisted")
	}
}

func TestCPUPreparationDoesNotBlockHeartbeatsAndPersistsBeforeDispatch(t *testing.T) {
	mockClusterCPU(t)
	old := clusterExpandedGuestCPU
	t.Cleanup(func() { clusterExpandedGuestCPU = old })
	clusterExpandedGuestCPU = func(_ context.Context, model string, b protocol.CPUBaseline) (protocol.CPUBaseline, error) {
		b.Model = model
		return b, nil
	}
	started, release := make(chan struct{}), make(chan struct{})
	var began atomic.Bool
	clusterHostCPU = func(ctx context.Context, _ string) (string, error) {
		if began.CompareAndSwap(false, true) {
			close(started)
		}
		select {
		case <-release:
			return `<cpu><model>ExampleCPU-v1</model><vendor>Intel</vendor></cpu>`, nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	var reports, during atomic.Int32
	cmd := protocol.Command{OperationID: "cpu-create", Kind: "vm-create", VM: &protocol.VMCreateSpec{ID: "vm-1", ClusterID: "cluster-1", HostID: "host-1", CPU: protocol.VMCPU{Model: "qemu64"}}}
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request protocol.ReportRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		n := reports.Add(1)
		select {
		case <-started:
			// Keep preparation blocked past the former eight-report cancellation.
			if during.Add(1) == 9 {
				close(release)
			}
		default:
		}
		response := protocol.ReportResponse{}
		if n == 1 {
			response.Commands = []protocol.Command{cmd}
		}
		for _, result := range request.Results {
			if result.OperationID == cmd.OperationID {
				cancel()
			}
		}
		_ = json.NewEncoder(w).Encode(response)
	}))
	s := testStore(t)
	s.State = identity
	s.State.ClusterID = "cluster-1"
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	if err := Run(ctx, s, RunConfig{Heartbeat: 100 * time.Millisecond, ProbeInterval: time.Second, ProbeTimeout: 20 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	if during.Load() < 9 {
		t.Fatalf("CPU preparation blocked reports: during=%d reports=%d entry=%+v", during.Load(), reports.Load(), s.State.Journal[cmd.OperationID])
	}
	entry := s.State.Journal[cmd.OperationID]
	if entry.ResolvedCPU == nil || len(entry.ResolvedCPU.Features) == 0 {
		t.Fatalf("resolved CPU not persisted: %+v", entry)
	}
}

func TestAutomaticCPUResolutionPreservesSameModelEdit(t *testing.T) {
	s, vm := sharedMediaVMStore(t)
	vm.CPU.Model = "qemu64"
	vm.CPU.Features = []protocol.CPUFeature{{Name: "sse4.2", Policy: "require"}}
	raw, err := json.Marshal(map[string]any{"command": protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: vm}, "result": protocol.Result{OperationID: "create-1", Status: "succeeded"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, "create-1.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	next := *vm
	next.CPU.Features = nil
	next.Name += " edited"
	cmd := protocol.Command{OperationID: "cpu-edit", Kind: "vm-update", VM: &next}
	s.State.Journal[cmd.OperationID] = JournalEntry{Command: &cmd, Status: "pending", ResolveCPU: true}
	resolved, err := resolveAutomaticVMCPU(context.Background(), s, cmd)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(resolved.VM.CPU.Features, vm.CPU.Features) {
		t.Fatalf("same-model edit lost CPU features: %+v", resolved.VM.CPU)
	}
}

func TestAutomaticCPUResolutionDoesNotContactOtherHosts(t *testing.T) {
	mockClusterCPU(t)
	master, member, masterServer, memberServer := cpuPeerPair(t)
	masterServer.Close()
	memberServer.Close()
	old := clusterExpandedGuestCPU
	t.Cleanup(func() { clusterExpandedGuestCPU = old })
	clusterExpandedGuestCPU = func(_ context.Context, model string, b protocol.CPUBaseline) (protocol.CPUBaseline, error) {
		b.Model = model
		return b, nil
	}
	for _, store := range []*Store{master, member} {
		for _, model := range []string{"qemu64", "kvm64-v2"} {
			cmd := protocol.Command{OperationID: "cpu-offline-" + model, Kind: "vm-create", VM: &protocol.VMCreateSpec{CPU: protocol.VMCPU{Model: model}}}
			store.State.Journal[cmd.OperationID] = JournalEntry{Command: &cmd, Status: "pending", ResolveCPU: true}
			resolved, err := resolveAutomaticVMCPU(context.Background(), store, cmd)
			if err != nil || resolved.VM.CPU.Model != model || len(resolved.VM.CPU.Features) == 0 {
				t.Fatalf("host %s resolution with offline peer = %+v, %v", store.State.HostID, resolved.VM.CPU, err)
			}
		}
	}
}

func TestAutomaticCPUResolutionUsesHostFeaturesAndObservedVendor(t *testing.T) {
	mockClusterCPU(t)
	s := peerStore(t, "cpu-master", "cpu-cluster")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	membership, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	cache := clusterCPUCacheOf(s)
	cache.membership = membership
	cache.baseline = protocol.CPUBaseline{Model: "OldCPU-v1", VendorID: protocol.GuestCPUVendorIntel, Features: []protocol.CPUFeature{{Name: "sse2", Policy: "require"}}, ObservedAt: time.Now()}
	want := []protocol.CPUFeature{{Name: "avx2", Policy: "require"}}
	clusterNativeBaseline = func(_ context.Context, cpus []string, machine string) (protocol.CPUBaseline, error) {
		if len(cpus) != 1 || !strings.Contains(cpus[0], "ExampleCPU-v1") || machine != "pc" {
			t.Fatalf("not the executing host CPU: %v, %s", cpus, machine)
		}
		return protocol.CPUBaseline{Model: "ExampleCPU-v1", Features: want}, nil
	}
	old := clusterExpandedGuestCPU
	t.Cleanup(func() { clusterExpandedGuestCPU = old })
	clusterExpandedGuestCPU = func(_ context.Context, model string, baseline protocol.CPUBaseline) (protocol.CPUBaseline, error) {
		if !reflect.DeepEqual(baseline.Features, want) || baseline.Machine != "pc" || baseline.VendorID != protocol.GuestCPUVendorIntel {
			t.Fatalf("local features or observed vendor lost: %+v", baseline)
		}
		baseline.Model = model
		return baseline, nil
	}
	cmd := protocol.Command{OperationID: "cpu-local-features", Kind: "vm-create", VM: &protocol.VMCreateSpec{CPU: protocol.VMCPU{Model: "qemu64"}, Boot: protocol.VMBoot{Machine: "pc"}}}
	s.State.Journal[cmd.OperationID] = JournalEntry{Command: &cmd, Status: "pending", ResolveCPU: true}
	resolved, err := resolveAutomaticVMCPU(context.Background(), s, cmd)
	if err != nil || !reflect.DeepEqual(resolved.VM.CPU.Features, want) || resolved.VM.CPU.VendorID != protocol.GuestCPUVendorIntel {
		t.Fatalf("host-local resolution = %+v, %v", resolved.VM.CPU, err)
	}
}

func TestAutomaticCPUResolutionRejectsMembershipChange(t *testing.T) {
	mockClusterCPU(t)
	s := peerStore(t, "cpu-master", "cpu-cluster")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	if _, err := cachedClusterCPUBaseline(context.Background(), s, "q35"); err != nil {
		t.Fatal(err)
	}
	old := clusterExpandedGuestCPU
	t.Cleanup(func() { clusterExpandedGuestCPU = old })
	clusterExpandedGuestCPU = func(_ context.Context, model string, b protocol.CPUBaseline) (protocol.CPUBaseline, error) {
		state, err := loadClusterPeer(s)
		if err != nil {
			return b, err
		}
		state.Membership.Generation++
		for i := range state.Membership.Members {
			state.Membership.Members[i].Generation = state.Membership.Generation
		}
		if err := saveClusterPeer(s, state); err != nil {
			return b, err
		}
		b.Model = model
		return b, nil
	}
	cmd := protocol.Command{OperationID: "cpu-generation", Kind: "vm-create", VM: &protocol.VMCreateSpec{CPU: protocol.VMCPU{Model: "qemu64"}}}
	s.State.Journal[cmd.OperationID] = JournalEntry{Command: &cmd, Status: "pending", ResolveCPU: true}
	if _, err := resolveAutomaticVMCPU(context.Background(), s, cmd); err == nil || !strings.Contains(err.Error(), "membership changed") {
		t.Fatalf("membership change accepted: %v", err)
	}
}

func cpuFeatures(pairs ...string) []protocol.CPUFeature {
	var out []protocol.CPUFeature
	for i := 0; i < len(pairs); i += 2 {
		out = append(out, protocol.CPUFeature{Name: pairs[i], Policy: pairs[i+1]})
	}
	return out
}

// A fixed CPU loses only the features some host lacks, keeps its own as the limit, and gets them
// back, never more, once every host has them again.
func TestClusterFitCPU(t *testing.T) {
	own := protocol.VMCPU{Model: "qemu64", Features: cpuFeatures("sse2", "require", "avx512f", "require", "svm", "disable")}
	weak := protocol.CPUBaseline{Model: "Skylake-Client-v2", Features: cpuFeatures("sse2", "require", "svm", "require", "mpx", "disable")}
	fitted, changed := clusterFitCPU(own, weak)
	if !changed || !reflect.DeepEqual(fitted.Features, cpuFeatures("sse2", "require", "avx512f", "disable", "svm", "disable")) || !reflect.DeepEqual(fitted.Limit, own.Features) {
		t.Fatalf("fitted = %+v %v", fitted, changed)
	}
	if again, changed := clusterFitCPU(fitted, weak); changed || !reflect.DeepEqual(again, fitted) {
		t.Fatalf("a fitted CPU changed again: %+v", again)
	}
	strong := protocol.CPUBaseline{Model: "Skylake-Client-v2", Features: cpuFeatures("sse2", "require", "avx512f", "require", "svm", "require")}
	if restored, changed := clusterFitCPU(fitted, strong); !changed || !reflect.DeepEqual(restored, own) {
		t.Fatalf("restored = %+v %v", restored, changed)
	}
	for name, c := range map[string]struct {
		cpu      protocol.VMCPU
		baseline protocol.CPUBaseline
	}{
		"kept":            {protocol.VMCPU{Model: "qemu64", Features: own.Features, Keep: true}, weak},
		"named model":     {protocol.VMCPU{Model: "Skylake-Client-v2"}, weak},
		"host left out":   {own, protocol.CPUBaseline{Features: weak.Features, ExcludedMembers: []string{"node3"}}},
		"no baseline yet": {own, protocol.CPUBaseline{Error: "not ready"}},
	} {
		if got, changed := clusterFitCPU(c.cpu, c.baseline); changed || !reflect.DeepEqual(got, c.cpu) {
			t.Fatalf("%s: changed to %+v", name, got)
		}
	}
	bad := fitted
	bad.Limit = cpuFeatures("sse2", "require")
	if err := protocol.ValidateVMSpec(protocol.VMCreateSpec{CPU: bad}); err == nil || err.Error() != "a CPU feature limit must name the CPU's features" {
		t.Fatalf("mismatched limit: %v", err)
	}
}

// Only a running VM that still requires a feature some host lacks is named; a stopped one is
// fitted at its next start.
func TestClusterCPUUnfitted(t *testing.T) {
	baseline := protocol.CPUBaseline{Features: cpuFeatures("sse2", "require")}
	wide := protocol.VMCPU{Model: "qemu64", Features: cpuFeatures("sse2", "require", "avx512f", "require")}
	narrow := protocol.VMCPU{Model: "qemu64", Features: cpuFeatures("sse2", "require")}
	specs := []protocol.VMCreateSpec{{ID: "a", Name: "web", CPU: wide}, {ID: "b", Name: "db", CPU: wide}, {ID: "c", Name: "dns", CPU: narrow}}
	vms := []protocol.VM{{ID: "a", State: "running"}, {ID: "b", State: "shut off"}, {ID: "c", State: "running"}}
	if got := clusterCPUUnfitted(specs, vms, baseline); !reflect.DeepEqual(got, []string{"web"}) {
		t.Fatalf("unfitted = %v", got)
	}
}

func TestClusterCPUUnfittedIgnoresDisabledNestingFeatures(t *testing.T) {
	baseline := protocol.CPUBaseline{Features: cpuFeatures("sse2", "require")}
	nestingOnly := cpuFeatures("sse2", "require", "vmx", "require", "vmx-ept", "require", "svm", "require", "npt", "require")
	withAVX2 := cpuFeatures("sse2", "require", "vmx", "require", "avx2", "require")
	specs := []protocol.VMCreateSpec{
		{ID: "off-nesting", Name: "off-nesting", CPU: protocol.VMCPU{Model: "qemu64", Features: nestingOnly, Nested: new(false)}},
		{ID: "off-avx2", Name: "off-avx2", CPU: protocol.VMCPU{Model: "qemu64", Features: withAVX2, Nested: new(false)}},
		{ID: "nil-nesting", Name: "nil-nesting", CPU: protocol.VMCPU{Model: "qemu64", Features: nestingOnly}},
		{ID: "on-nesting", Name: "on-nesting", CPU: protocol.VMCPU{Model: "qemu64", Features: nestingOnly, Nested: new(true)}},
	}
	vms := []protocol.VM{
		{ID: "off-nesting", State: "running"},
		{ID: "off-avx2", State: "running"},
		{ID: "nil-nesting", State: "running"},
		{ID: "on-nesting", State: "running"},
	}
	want := []string{"nil-nesting", "off-avx2", "on-nesting"}
	if got := clusterCPUUnfitted(specs, vms, baseline); !reflect.DeepEqual(got, want) {
		t.Fatalf("unfitted = %v, want %v", got, want)
	}
}

// A start from off fits the stopped VM's CPU before it boots, through the same durable update
// as the cross-vendor pin.
func TestClusterVMCPUPinFitsFeatures(t *testing.T) {
	s, vm := sharedMediaVMStore(t)
	vm.CPU.Model, vm.CPU.Features = "qemu64", cpuFeatures("sse2", "require", "avx512f", "require")
	vm.MediaID, vm.Boot.MediaBootOrder, vm.Disks[0].BootOrder = "", 0, 1
	if err := os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, vm.ID+"-disk.qcow2"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	writeCPUVendorPinJournal(t, s, protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: vm}, "succeeded", "defined")
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	record := state.VMs[vm.ID]
	record.Spec = *vm
	state.VMs[vm.ID] = record
	if err = saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	membership, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	cache := clusterCPUCacheOf(s)
	cache.mu.Lock()
	cache.membership = membership
	cache.baseline = protocol.CPUBaseline{Model: "Skylake-Client-v2", Features: cpuFeatures("sse2", "require"), ObservedAt: time.Now()}
	cache.mu.Unlock()
	start := protocol.Command{OperationID: "start-cpu-fit", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Action: "start"}}
	pin, ok := ClusterVMCPUPin(context.Background(), s, start)
	if !ok || pin.Kind != "vm-update" || pin.OperationID != clusterCPUVendorPinOperationID(start.OperationID) {
		t.Fatalf("pin = %+v %v", pin, ok)
	}
	if !reflect.DeepEqual(pin.VM.CPU.Features, cpuFeatures("sse2", "require", "avx512f", "disable")) || !reflect.DeepEqual(pin.VM.CPU.Limit, vm.CPU.Features) || pin.VM.CPU.VendorID != "" || pin.VM.Revision != vm.Revision+1 {
		t.Fatalf("pinned CPU = %+v", pin.VM.CPU)
	}
}

func TestSameModelEditRetainsOriginalCPUFeatureLimit(t *testing.T) {
	s, vm := sharedMediaVMStore(t)
	vm.CPU.Model = "qemu64"
	vm.CPU.Features = cpuFeatures("sse2", "require", "avx512f", "disable")
	vm.CPU.Limit = cpuFeatures("sse2", "require", "avx512f", "require")
	writeCPUVendorPinJournal(t, s, protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: vm}, "succeeded", "defined")
	next := *vm
	next.CPU.Features, next.CPU.Limit = nil, nil
	next.Revision++
	cmd := protocol.Command{OperationID: "edit-cpu-limit", Kind: "vm-update", VM: &next}
	s.State.Journal[cmd.OperationID] = JournalEntry{Command: &cmd, Status: "pending", ResolveCPU: true}
	resolved, err := resolveAutomaticVMCPU(context.Background(), s, cmd)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(resolved.VM.CPU.Limit, vm.CPU.Limit) {
		t.Fatalf("same-model edit lost original CPU feature limit: %+v", resolved.VM.CPU)
	}
}

func TestInventoryRestoresOnlyJournalProvenCPULimit(t *testing.T) {
	previous := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	previous.Revision = 6
	previous.CPU.Model = "qemu64"
	previous.CPU.Features = cpuFeatures("sse2", "require", "avx512f", "require")
	current := *previous
	current.Revision = 7
	current.CPU.Features = cpuFeatures("sse2", "require", "avx512f", "disable")
	current.CPU.Limit = previous.CPU.Features
	evidence := vmhost.VMUpdateEvidence{OperationID: "update-example", Status: "succeeded", Current: current}
	record := clusterVMRecord{ClusterID: current.ClusterID, VMID: current.ID, HostID: current.HostID, State: "stopped", Epoch: 2, Spec: current}
	record.Spec.CPU.Limit = nil
	original := record
	if err := settleClusterVMInventoryDefinition(&record, current.HostID, current, &evidence); err != nil {
		t.Fatalf("proven missing limit not recovered: %v", err)
	}
	if !reflect.DeepEqual(record.Spec, current) || record.Epoch != original.Epoch {
		t.Fatal("recovery did not retain exact definition and owner epoch")
	}
	for _, name := range []string{"no evidence", "failed", "other owner", "revision", "other field", "pending", "recovery", "migration", "cross-site", "starting", "invalid limit", "matching invalid limit", "replace limit"} {
		t.Run(name, func(t *testing.T) {
			r, e, owner := original, evidence, current.HostID
			observed := current
			proof := &e
			switch name {
			case "no evidence":
				proof = nil
			case "failed":
				e.Status = "failed"
			case "other owner":
				owner = "host-b"
			case "revision":
				r.Spec.Revision--
			case "other field":
				r.Spec.Name += " changed"
			case "pending":
				r.PendingUpdate = &clusterVMPendingUpdate{OperationID: "other-update", Next: current}
			case "recovery":
				r.PendingRecovery = &protocol.ClusterVMRecoveryReservation{}
			case "migration":
				r.PendingMigration = &clusterVMPendingMigration{}
			case "cross-site":
				r.PendingCrossSite = &clusterVMPendingCrossSite{}
			case "starting":
				r.PendingStartOperationID = "pending-start"
				r.State = "starting"
			case "invalid limit":
				e.Current.CPU.Limit = cpuFeatures("sse2", "require")
			case "matching invalid limit":
				observed.CPU.Limit = cpuFeatures("sse2", "require")
				e.Current = observed
			case "replace limit":
				r.Spec.CPU.Limit = current.CPU.Features
			}
			before := r
			if err := settleClusterVMInventoryDefinition(&r, owner, observed, proof); err == nil {
				t.Fatal("unproven repair admitted")
			}
			if !reflect.DeepEqual(r, before) {
				t.Fatal("refused repair mutated authority")
			}
		})
	}
}

func TestNativeInventoryRestoresCurrentUpdateLimitWithoutPredecessor(t *testing.T) {
	ctx := context.Background()
	s, router := sharedMediaVMStore(t)
	affected := *clusterVMTestSpec("22222222-2222-4222-8222-222222222222", router.HostID)
	virshDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(virshDir, "virsh"), []byte("#!/bin/sh\ncase \"$*\" in\n *domstate*) echo 'shut off' ;;\n *) printf '%s\\n' '"+router.ID+"' '"+affected.ID+"' ;;\nesac\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", virshDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	affected.Revision = 7
	affected.CPU.Model = "qemu64"
	affected.CPU.Features = cpuFeatures("sse2", "require", "avx512f", "disable")
	affected.CPU.Limit = cpuFeatures("sse2", "require", "avx512f", "require")
	writeCPUVendorPinJournal(t, s, protocol.Command{OperationID: "retained-update", Kind: "vm-update", VM: &affected}, "succeeded", "defined")
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	if _, err := engine.SuccessfulVMUpdateEvidence(ctx, affected.ID); err == nil {
		t.Fatal("fixture unexpectedly has predecessor evidence")
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	incomplete := affected
	incomplete.CPU.Limit = nil
	state.VMs[affected.ID] = clusterVMRecord{ClusterID: affected.ClusterID, VMID: affected.ID, HostID: affected.HostID, State: "stopped", Epoch: 1, Spec: incomplete}
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	if err := PublishClusterVMInventory(ctx, s); err != nil {
		t.Fatalf("native inventory recovery failed: %v", err)
	}
	state, err = loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(state.VMs[affected.ID].Spec, affected) {
		t.Fatal("master did not durably retain the original CPU limit")
	}
	start := protocol.Command{OperationID: "start-router", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: router.ID, ClusterID: router.ClusterID, HostID: router.HostID, Action: "start"}}
	if _, err := AdmitClusterVMExecution(ctx, s, start); err != nil {
		t.Fatalf("unrelated router admission remains blocked: %v", err)
	}
	if err := PublishClusterVMInventory(ctx, s); err != nil {
		t.Fatalf("replay failed: %v", err)
	}
}
