// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func zfsPoolCommand(hosts ...string) protocol.Command {
	selected := make([]protocol.ZFSProvisionHost, 0, len(hosts))
	for _, host := range hosts {
		selected = append(selected, protocol.ZFSProvisionHost{HostID: host, Layout: "single", Devices: []protocol.ZFSProvisionDevice{{ByID: "/dev/disk/by-id/" + host, Serial: host, SizeBytes: 1, Fingerprint: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}}})
	}
	return protocol.Command{OperationID: "zfs-pool-op", Kind: "storage-zfs-provision", ZFSProvision: &protocol.ZFSProvisionRequest{ClusterID: "zfs-pool", Name: "fast", Scope: "cluster", Hosts: selected}}
}

// The selected hosts' OpenZFS runtime is checked through this seam; tests have no zfs module.
func init() {
	checkLocalZFSRuntime = func(context.Context) error { return nil }
}

func TestClusterZFSJournalRetriesExactSelectionAndSerializes(t *testing.T) {
	s := peerStore(t, "zfs-master", "zfs-pool")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	old := clusterZFSExecuteLocal
	defer func() { clusterZFSExecuteLocal = old }()
	var mu sync.Mutex
	calls, active, peak := 0, 0, 0
	inExec, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	clusterZFSExecuteLocal = func(_ context.Context, _ *Store, _ string, repositoryID string, request protocol.ZFSProvisionRequest, host protocol.ZFSProvisionHost) protocol.ZFSProvisionHostResult {
		mu.Lock()
		calls++
		active++
		if active > peak {
			peak = active
		}
		mu.Unlock()
		once.Do(func() { close(inExec) })
		<-release
		mu.Lock()
		active--
		mu.Unlock()
		return protocol.ZFSProvisionHostResult{RepositoryID: repositoryID, ClusterID: request.ClusterID, Name: request.Name, Scope: request.Scope, HostID: host.HostID, Status: "succeeded"}
	}
	cmd := zfsPoolCommand(s.State.HostID)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if result, err := ExecuteClusterZFSProvision(context.Background(), s, cmd); err != nil || result.Status != "succeeded" {
			t.Errorf("result: %+v %v", result, err)
		}
	}()
	<-inExec
	secondStarted := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		close(secondStarted)
		if result, err := ExecuteClusterZFSProvision(context.Background(), s, cmd); err != nil || result.Status != "succeeded" {
			t.Errorf("result: %+v %v", result, err)
		}
	}()
	<-secondStarted
	runtime.Gosched()
	close(release)
	wg.Wait()
	if peak != 1 || calls != 1 {
		t.Fatalf("concurrent dispatch peak=%d calls=%d", peak, calls)
	}
	clusterZFSMu.Lock()
	journal, err := loadClusterZFS(s)
	clusterZFSMu.Unlock()
	if err != nil || journal.Operations[cmd.OperationID].RepositoryID != zfsRepositoryID(cmd.OperationID) || len(journal.Operations[cmd.OperationID].Outcomes) != 1 {
		t.Fatalf("journal: %#v %v", journal, err)
	}
	if id := zfsRepositoryID(cmd.OperationID); id != zfsRepositoryID(cmd.OperationID) || id == zfsRepositoryID("provision-other") {
		t.Fatal("repository allocation is not stable and unique per operation")
	}
	unknown := zfsPoolCommand(s.State.HostID)
	unknown.OperationID, unknown.ZFSProvision.RepositoryID = "zfs-pool-unknown", "zfs-not-owned"
	if result, err := ExecuteClusterZFSProvision(context.Background(), s, unknown); err != nil || result.Status != "failed" || calls != 1 {
		t.Fatalf("unowned repository result: %+v %v calls=%d", result, err, calls)
	}
	configure := zfsPoolCommand("member-2")
	configure.OperationID, configure.ZFSProvision.RepositoryID = "zfs-configure", zfsRepositoryID(cmd.OperationID)
	configure.ZFSProvision.Name = "renamed"
	if result, err := ExecuteClusterZFSProvision(context.Background(), s, configure); err != nil || result.Status != "failed" || calls != 1 {
		t.Fatalf("configure renamed durable repository: %+v %v calls=%d", result, err, calls)
	}
	configure.ZFSProvision.Name = cmd.ZFSProvision.Name
	configure.ZFSProvision.Hosts = cmd.ZFSProvision.Hosts
	if result, err := ExecuteClusterZFSProvision(context.Background(), s, configure); err != nil || result.Status != "failed" || calls != 1 {
		t.Fatalf("configure replaced existing host: %+v %v calls=%d", result, err, calls)
	}
}

func TestClusterZFSMemberPeerRequiresMasterAndCanRetryAfterUnreachable(t *testing.T) {
	master, member, _, memberServer := cpuPeerPair(t)
	old := clusterZFSExecuteLocal
	defer func() { clusterZFSExecuteLocal = old }()
	calls := 0
	clusterZFSExecuteLocal = func(_ context.Context, _ *Store, _ string, repositoryID string, request protocol.ZFSProvisionRequest, host protocol.ZFSProvisionHost) protocol.ZFSProvisionHostResult {
		calls++
		return protocol.ZFSProvisionHostResult{RepositoryID: repositoryID, ClusterID: request.ClusterID, Name: request.Name, Scope: request.Scope, HostID: host.HostID, Status: "succeeded"}
	}
	cmd := zfsPoolCommand(member.State.HostID)
	cmd.ZFSProvision.ClusterID = master.State.ClusterID
	// A member with no advertised endpoint fails the readiness check before anything is journaled.
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(master)
	if err == nil {
		for i := range state.Membership.Members {
			if state.Membership.Members[i].HostID == member.State.HostID {
				state.Membership.Members[i].PeerOrigin = ""
			}
		}
		err = saveClusterPeer(master, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if result, err := ExecuteClusterZFSProvision(context.Background(), master, cmd); err != nil || result.Status != "failed" || calls != 0 {
		t.Fatalf("unreachable result: %+v %v calls=%d", result, err, calls)
	}
	if err = AdvertiseClusterPeerOrigin(context.Background(), member, memberServer.URL); err != nil {
		t.Fatal(err)
	}
	if result, err := ExecuteClusterZFSProvision(context.Background(), master, cmd); err != nil || result.Status != "succeeded" || calls != 1 {
		t.Fatalf("retry result: %+v %v calls=%d", result, err, calls)
	}
	// The member endpoint is mTLS master-only.
	anonymous := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	defer anonymous.CloseIdleConnections()
	body, _ := json.Marshal(zfsPoolPeerRequest{OperationID: cmd.OperationID, RepositoryID: zfsRepositoryID(cmd.OperationID), Request: protocol.ZFSProvisionRequest{RepositoryID: zfsRepositoryID(cmd.OperationID), ClusterID: cmd.ZFSProvision.ClusterID, Name: cmd.ZFSProvision.Name, Scope: cmd.ZFSProvision.Scope, Hosts: cmd.ZFSProvision.Hosts}, Host: cmd.ZFSProvision.Hosts[0]})
	req, _ := http.NewRequest(http.MethodPost, memberServer.URL+clusterZFSPath, bytes.NewReader(body))
	response, err := anonymous.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous peer status=%d", response.StatusCode)
	}
}

func TestClusterZFSProjectionMergesConfigureHostOperations(t *testing.T) {
	s := peerStore(t, "zfs-master", "zfs-pool")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	repositoryID := "zfs-owned"
	device := func(host string) protocol.ZFSProvisionHost {
		return protocol.ZFSProvisionHost{HostID: host, Layout: "single", Devices: []protocol.ZFSProvisionDevice{{ByID: "/dev/disk/by-id/" + host, Serial: host, SizeBytes: 1, Fingerprint: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}}}
	}
	result := func(host string) protocol.ZFSProvisionHostResult {
		return protocol.ZFSProvisionHostResult{RepositoryID: repositoryID, ClusterID: s.State.ClusterID, Name: "fast", Scope: "cluster", HostID: host, Status: "succeeded"}
	}
	state := zfsPoolState{Operations: map[string]zfsPoolOperation{
		"first":  {RepositoryID: repositoryID, Request: protocol.ZFSProvisionRequest{RepositoryID: repositoryID, ClusterID: s.State.ClusterID, Name: "fast", Scope: "cluster", Hosts: []protocol.ZFSProvisionHost{device(s.State.HostID)}}, Outcomes: map[string]protocol.ZFSProvisionHostResult{s.State.HostID: result(s.State.HostID)}},
		"second": {RepositoryID: repositoryID, Request: protocol.ZFSProvisionRequest{RepositoryID: repositoryID, ClusterID: s.State.ClusterID, Name: "fast", Scope: "cluster", Hosts: []protocol.ZFSProvisionHost{device("member-2")}}, Outcomes: map[string]protocol.ZFSProvisionHostResult{"member-2": result("member-2")}},
	}}
	if err := saveClusterZFS(s, state); err != nil {
		t.Fatal(err)
	}
	// The projection must publish the durable lifecycle generation, not a default.
	if err := os.WriteFile(zfsLifecycleStateFile(s), []byte(`{"generations":{"`+repositoryID+`":3}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if inventory := ClusterZFSInventory(s); len(inventory) != 2 || inventory[0].HostID != "member-2" || inventory[1].HostID != s.State.HostID {
		t.Fatalf("inventory lost or duplicated configured hosts: %#v", inventory)
	}
	for range 3 {
		projected := ClusterZFSStorageProjection(context.Background(), s, nil)
		if len(projected) != 1 || len(projected[0].ZFSHostAccess) != 2 || !projected[0].ZFSProvisioned || projected[0].Generation != 3 {
			t.Fatalf("projection lost configured hosts: %#v", projected)
		}
		// An unobservable host reports its error, never a borrowed mount path.
		for _, access := range projected[0].ZFSHostAccess {
			if access.Error == "" || access.Path != "" {
				t.Fatalf("unobservable host access = %#v", access)
			}
		}
	}
}

// TestClusterZFSAccessProbeFencesMembersAndReleasesConnections covers the member
// /access endpoint: it is master-only, answers 409 for a repository this host
// does not hold, and the master's probe must not leave the peer connection
// open. A member that is not a ready current member is never probed at all.
func TestClusterZFSAccessProbeFencesMembersAndReleasesConnections(t *testing.T) {
	master, member, _, _ := cpuPeerPair(t)
	// The member must hold the repository, so the probe reads a real response
	// body: an unread body closes its connection regardless.
	dir := filepath.Join(member.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	registration := vmhost.ZFSProvisionStorage("zfs-1", member.State.ClusterID, member.State.HostID, "fast")
	registration.Generation, registration.Path = 1, registration.Source.ZFS.MountPath
	registration.Identity.ZFS = &protocol.ZFSStorageIdentity{PoolGUID: "pool-guid", DatasetGUID: "dataset-guid"}
	registration.Access = protocol.StorageAccess{Readable: true, Writable: true}
	request := registration
	request.Identity, request.Path, request.Access = protocol.StorageIdentity{}, "", protocol.StorageAccess{}
	b, err := json.Marshal(struct {
		Command        protocol.Command              `json:"command"`
		Result         protocol.Result               `json:"result"`
		Stage          string                        `json:"stage"`
		AppliedStorage *protocol.StorageRegistration `json:"applied_storage,omitempty"`
	}{Command: protocol.Command{OperationID: "register-1", Kind: "storage-register", Storage: &request}, Result: protocol.Result{OperationID: "register-1", Status: "succeeded"}, Stage: "verified", AppliedStorage: &registration})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "register-1.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	open, probes := 0, 0
	peer := ClusterPeerHandler(member)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		probes++
		mu.Unlock()
		peer.ServeHTTP(w, r)
	}))
	tlsConfig, err := ClusterPeerTLSConfig(member)
	if err != nil {
		t.Fatal(err)
	}
	server.TLS = tlsConfig
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		mu.Lock()
		defer mu.Unlock()
		switch state {
		case http.StateNew:
			open++
		case http.StateClosed, http.StateHijacked:
			open--
		}
	}
	server.StartTLS()
	defer server.Close()
	if err := AdvertiseClusterPeerOrigin(context.Background(), member, server.URL); err != nil {
		t.Fatal(err)
	}
	access := observeClusterZFSAccess(context.Background(), master, member.State.HostID, registration.ID, nil)
	if access.HostID != member.State.HostID || access.Error != "" || access.PoolGUID != "pool-guid" || !access.Writable {
		t.Fatalf("member repository access = %#v", access)
	}
	deadline := time.Now().Add(time.Minute)
	for {
		mu.Lock()
		remaining := open
		mu.Unlock()
		if remaining == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("probe left %d peer connection(s) open", remaining)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// With Run's monitor present the member answers with its live observation, never the
	// access frozen in the journal at registration: unobserved means unknown, not writable.
	member.storageMonitor.Store(vmhost.NewStorageMonitor(time.Second, filepath.Join(member.dir, vmhost.JournalDir)))
	if live := observeClusterZFSAccess(context.Background(), master, member.State.HostID, registration.ID, nil); live.Writable || live.Error == "" {
		t.Fatalf("member served journalled access instead of its live observation: %#v", live)
	}
	member.storageMonitor.Store(nil)
	// The endpoint itself is mTLS master-only.
	anonymous := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	defer anonymous.CloseIdleConnections()
	response, err := anonymous.Get(server.URL + clusterZFSPath + "/zfs-absent/access")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous access status = %d", response.StatusCode)
	}
	client, err := ClusterMemberPeerClient(master, server.URL, member.State.HostID)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	response, err = client.Get(server.URL + clusterZFSPath + "/zfs-absent/access")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusConflict {
		t.Fatalf("absent repository status = %d", response.StatusCode)
	}
	// One projection pass probes each configured host once, not once per check.
	if err := saveClusterZFS(master, zfsPoolState{Operations: map[string]zfsPoolOperation{"provision-1": {
		RepositoryID: registration.ID,
		Request:      protocol.ZFSProvisionRequest{RepositoryID: registration.ID, ClusterID: master.State.ClusterID, Name: "fast", Scope: "cluster", Hosts: []protocol.ZFSProvisionHost{{HostID: member.State.HostID}}},
		Outcomes:     map[string]protocol.ZFSProvisionHostResult{member.State.HostID: {RepositoryID: registration.ID, HostID: member.State.HostID, Status: "needs_attention"}},
	}}}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	probes = 0
	mu.Unlock()
	if projected := ClusterZFSStorageProjection(context.Background(), master, nil); len(projected) != 1 || projected[0].ID != registration.ID {
		t.Fatalf("member-observed projection = %#v", projected)
	}
	mu.Lock()
	passProbes := probes
	mu.Unlock()
	if passProbes != 1 {
		t.Fatalf("projection pass probed the member %d times", passProbes)
	}
	// A member that is no longer a ready current member is not an authority on
	// this repository, so it must not be probed at all.
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(master)
	if err == nil {
		for i := range state.Membership.Members {
			if state.Membership.Members[i].HostID == member.State.HostID {
				state.Membership.Members[i].Status = "ejected"
			}
		}
		err = saveClusterPeer(master, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if access := observeClusterZFSAccess(context.Background(), master, member.State.HostID, "zfs-absent", nil); access.Error != "This host is not ready in the cluster, so its access is unknown." {
		t.Fatalf("ejected member access = %#v", access)
	}
}

func TestResumeClusterZFSOperationsCompletesDurableAttentionWithoutControllerReplay(t *testing.T) {
	s := peerStore(t, "zfs-master", "zfs-pool")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	cmd := zfsPoolCommand(s.State.HostID)
	cmd.ZFSProvision.RepositoryID = "zfs-resume"
	operation := zfsPoolOperation{Request: *cmd.ZFSProvision, RepositoryID: "zfs-resume", Outcomes: map[string]protocol.ZFSProvisionHostResult{s.State.HostID: {RepositoryID: "zfs-resume", HostID: s.State.HostID, Status: "needs_attention", Error: "registration unavailable"}}}
	if err := saveClusterZFS(s, zfsPoolState{Operations: map[string]zfsPoolOperation{cmd.OperationID: operation}}); err != nil {
		t.Fatal(err)
	}
	s.State.Journal[cmd.OperationID] = JournalEntry{Command: &cmd, Status: "needs_attention"}
	old := clusterZFSExecuteLocal
	defer func() { clusterZFSExecuteLocal = old }()
	oldReceipt := clusterZFSSucceededReceipt
	defer func() { clusterZFSSucceededReceipt = oldReceipt }()
	clusterZFSSucceededReceipt = func(context.Context, *Store, string, string, protocol.ZFSProvisionRequest, protocol.ZFSProvisionHost) bool {
		return true
	}
	calls := 0
	clusterZFSExecuteLocal = func(_ context.Context, _ *Store, _ string, repositoryID string, request protocol.ZFSProvisionRequest, host protocol.ZFSProvisionHost) protocol.ZFSProvisionHostResult {
		calls++
		return protocol.ZFSProvisionHostResult{RepositoryID: repositoryID, ClusterID: request.ClusterID, Name: request.Name, Scope: request.Scope, HostID: host.HostID, Status: "succeeded"}
	}
	resumed, err := ResumeClusterZFSOperations(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || len(resumed) != 1 || resumed[0].Status != "succeeded" {
		t.Fatalf("Core did not resume durable ZFS operation: calls=%d results=%#v", calls, resumed)
	}
}

func TestClusterZFSProjectionRequiresSucceededHostAndSupportsMemberOnlyRepository(t *testing.T) {
	s := peerStore(t, "zfs-master", "zfs-pool")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	request := protocol.ZFSProvisionRequest{RepositoryID: "member-only", ClusterID: s.State.ClusterID, Name: "fast", Scope: "cluster", Hosts: []protocol.ZFSProvisionHost{{HostID: "member-1"}}}
	failed := zfsPoolOperation{Request: request, RepositoryID: "failed-intent", Outcomes: map[string]protocol.ZFSProvisionHostResult{s.State.HostID: {RepositoryID: "failed-intent", HostID: s.State.HostID, Status: "needs_attention"}}}
	succeeded := zfsPoolOperation{Request: request, RepositoryID: "member-only", Outcomes: map[string]protocol.ZFSProvisionHostResult{"member-1": {RepositoryID: "member-only", ClusterID: s.State.ClusterID, Name: "fast", Scope: "cluster", HostID: "member-1", Status: "succeeded"}}}
	if err := saveClusterZFS(s, zfsPoolState{Operations: map[string]zfsPoolOperation{"failed": failed, "member": succeeded}}); err != nil {
		t.Fatal(err)
	}
	projected := ClusterZFSStorageProjection(context.Background(), s, nil)
	if len(projected) != 1 || projected[0].ID != "member-only" || projected[0].Status != "unknown" || projected[0].Capabilities.ISO || len(projected[0].ZFSHostAccess) != 1 || projected[0].ZFSHostAccess[0].HostID != "member-1" {
		t.Fatalf("member-only projection = %#v", projected)
	}
}

func TestClusterZFSProjectionPublishesCompletedDetachTombstoneWithoutMasterDataset(t *testing.T) {
	s := peerStore(t, "zfs-master", "zfs-pool")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	lifecycle := zfsLifecycleState{Generations: map[string]uint64{}, Operations: map[string]zfsLifecycleOperationCompletion{
		"detach-1": {RepositoryID: "member-only", ClusterID: s.State.ClusterID, HostID: s.State.HostID, Generation: 3, DetachReady: true, Completed: true, Outcomes: map[string]protocol.Result{"member-1": {OperationID: "detach-1", Status: "succeeded"}}},
	}}
	b, err := json.Marshal(lifecycle)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(zfsLifecycleStateFile(s), b, 0600); err != nil {
		t.Fatal(err)
	}
	projected := ClusterZFSStorageProjection(context.Background(), s, nil)
	if len(projected) != 1 || projected[0].ID != "member-only" || !projected[0].Tombstone || !projected[0].ZFSProvisioned || projected[0].Generation != 3 {
		t.Fatalf("completed cluster detach tombstone = %#v", projected)
	}
	newer := protocol.StorageRegistration{ID: "member-only", ClusterID: s.State.ClusterID, HostID: s.State.HostID, Name: "replacement", Kind: protocol.StorageKindZFS, Generation: 4, Path: "/var/lib/nex/storage/replacement"}
	projected = ClusterZFSStorageProjection(context.Background(), s, []protocol.StorageRegistration{newer})
	if len(projected) != 1 || projected[0].Tombstone || projected[0].Generation != 4 {
		t.Fatalf("completed detach hid newer registration: %#v", projected)
	}
}

func TestResumeClusterZFSOperationsDoesNotRetryUnprovenFailedCreate(t *testing.T) {
	s := peerStore(t, "zfs-master", "zfs-pool")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	cmd := zfsPoolCommand(s.State.HostID)
	cmd.ZFSProvision.RepositoryID = "failed-create"
	if err := saveClusterZFS(s, zfsPoolState{Operations: map[string]zfsPoolOperation{cmd.OperationID: {Request: *cmd.ZFSProvision, RepositoryID: "failed-create", Outcomes: map[string]protocol.ZFSProvisionHostResult{s.State.HostID: {RepositoryID: "failed-create", HostID: s.State.HostID, Status: "needs_attention"}}}}}); err != nil {
		t.Fatal(err)
	}
	oldReceipt, oldExecute := clusterZFSSucceededReceipt, clusterZFSExecuteLocal
	defer func() { clusterZFSSucceededReceipt, clusterZFSExecuteLocal = oldReceipt, oldExecute }()
	clusterZFSSucceededReceipt = func(context.Context, *Store, string, string, protocol.ZFSProvisionRequest, protocol.ZFSProvisionHost) bool {
		return false
	}
	calls := 0
	clusterZFSExecuteLocal = func(context.Context, *Store, string, string, protocol.ZFSProvisionRequest, protocol.ZFSProvisionHost) protocol.ZFSProvisionHostResult {
		calls++
		return protocol.ZFSProvisionHostResult{}
	}
	resumed, err := ResumeClusterZFSOperations(context.Background(), s)
	if err != nil || calls != 0 || len(resumed) != 0 {
		t.Fatalf("unproven failed create resumed: calls=%d results=%#v err=%v", calls, resumed, err)
	}
}

func TestResumeClusterZFSOperationsRepublishesCompletedAggregateWithoutDispatch(t *testing.T) {
	s := peerStore(t, "zfs-master", "zfs-pool")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	cmd := zfsPoolCommand(s.State.HostID)
	if err := saveClusterZFS(s, zfsPoolState{Operations: map[string]zfsPoolOperation{cmd.OperationID: {Request: *cmd.ZFSProvision, RepositoryID: "zfs-complete", Outcomes: map[string]protocol.ZFSProvisionHostResult{s.State.HostID: {RepositoryID: "zfs-complete", HostID: s.State.HostID, Status: "succeeded"}}}}}); err != nil {
		t.Fatal(err)
	}
	s.State.Journal[cmd.OperationID] = JournalEntry{Command: &cmd, Status: "needs_attention", Acknowledged: true}
	old := clusterZFSExecuteLocal
	defer func() { clusterZFSExecuteLocal = old }()
	clusterZFSExecuteLocal = func(context.Context, *Store, string, string, protocol.ZFSProvisionRequest, protocol.ZFSProvisionHost) protocol.ZFSProvisionHostResult {
		t.Fatal("completed aggregate dispatched")
		return protocol.ZFSProvisionHostResult{}
	}
	results, err := ResumeClusterZFSOperations(context.Background(), s)
	if err != nil || len(results) != 1 || results[0].OperationID != cmd.OperationID || results[0].Status != "succeeded" {
		t.Fatalf("completed aggregate result = %#v, %v", results, err)
	}
}

// zfsPoolOperationRecorded reports whether the master journaled operationID.
func zfsPoolOperationRecorded(t *testing.T, s *Store, operationID string) (zfsPoolOperation, bool) {
	t.Helper()
	clusterZFSMu.Lock()
	state, err := loadClusterZFS(s)
	clusterZFSMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	op, ok := state.Operations[operationID]
	return op, ok
}

// The exact selection is durable before the marker is reserved and before any host is touched.
func TestClusterZFSJournalsTheSelectionBeforeTouchingAHost(t *testing.T) {
	s := peerStore(t, "zfs-master", "zfs-pool")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	oldExecute, oldReserve := clusterZFSExecuteLocal, reserveLocalBuiltInZFS
	t.Cleanup(func() { clusterZFSExecuteLocal, reserveLocalBuiltInZFS = oldExecute, oldReserve })
	cmd := zfsPoolCommand(s.State.HostID)
	reserved := 0
	reserveLocalBuiltInZFS = func(context.Context) error {
		if _, recorded := zfsPoolOperationRecorded(t, s, cmd.OperationID); recorded {
			t.Error("the operation was journaled before the built-in OpenZFS marker was reserved")
		}
		reserved++
		return nil
	}
	clusterZFSExecuteLocal = func(_ context.Context, _ *Store, operationID, repositoryID string, request protocol.ZFSProvisionRequest, host protocol.ZFSProvisionHost) protocol.ZFSProvisionHostResult {
		if op, recorded := zfsPoolOperationRecorded(t, s, operationID); !recorded || !reflect.DeepEqual(op.Request.Hosts, request.Hosts) {
			t.Errorf("host was touched before its selection was journaled: %#v", op)
		}
		return protocol.ZFSProvisionHostResult{RepositoryID: repositoryID, ClusterID: request.ClusterID, HostID: host.HostID, Status: "succeeded"}
	}
	if result, err := ExecuteClusterZFSProvision(context.Background(), s, cmd); err != nil || result.Status != "succeeded" || reserved != 1 {
		t.Fatalf("provision = %+v, %v, reserved=%d", result, err, reserved)
	}
}

// A refused marker or a failed host readiness check refuses cleanly: nothing is journaled,
// no host is touched, and the operator sees which host and why.
func TestClusterZFSPreflightRefusalJournalsNothing(t *testing.T) {
	master, member, _, memberServer := cpuPeerPair(t)
	oldExecute, oldReserve, oldCheck := clusterZFSExecuteLocal, reserveLocalBuiltInZFS, checkLocalBuiltInZFS
	t.Cleanup(func() {
		clusterZFSExecuteLocal, reserveLocalBuiltInZFS, checkLocalBuiltInZFS = oldExecute, oldReserve, oldCheck
	})
	clusterZFSExecuteLocal = func(context.Context, *Store, string, string, protocol.ZFSProvisionRequest, protocol.ZFSProvisionHost) protocol.ZFSProvisionHostResult {
		t.Error("a refused preflight touched a host")
		return protocol.ZFSProvisionHostResult{}
	}
	cmd := zfsPoolCommand(member.State.HostID)
	cmd.ZFSProvision.ClusterID = master.State.ClusterID

	reserveLocalBuiltInZFS = func(context.Context) error { return errors.New("an image update is in progress") }
	if result, err := ExecuteClusterZFSProvision(context.Background(), master, cmd); err != nil || result.Status != "failed" || !strings.Contains(result.Error, "image update is in progress") {
		t.Fatalf("refused marker = %+v, %v", result, err)
	}
	if _, recorded := zfsPoolOperationRecorded(t, master, cmd.OperationID); recorded {
		t.Fatal("a refused marker journaled the operation")
	}

	reserveCalls := 0
	reserveLocalBuiltInZFS = func(context.Context) error { reserveCalls++; return nil }
	checkLocalBuiltInZFS = func(context.Context) error { return errors.New("the fallback boot slot cannot import ZFS") }
	result, err := ExecuteClusterZFSProvision(context.Background(), master, cmd)
	if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "fallback boot slot") || !strings.Contains(result.Error, member.State.HostID) || reserveCalls != 0 {
		t.Fatalf("refused member check = %+v, %v, reserved=%d", result, err, reserveCalls)
	}
	if _, recorded := zfsPoolOperationRecorded(t, master, cmd.OperationID); recorded {
		t.Fatal("a refused member check journaled the operation")
	}

	client, err := ClusterMemberPeerClient(master, memberServer.URL, member.State.HostID)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	response, err := client.Post(memberServer.URL+clusterZFSPath+"/check", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST to the read-only check = %d", response.StatusCode)
	}
}

// This host validates its selection before raising its rollback floor.
func TestClusterZFSLocalValidatesBeforeReservingTheMarker(t *testing.T) {
	s := peerStore(t, "zfs-master", "zfs-pool")
	oldReserve, oldValidate := reserveLocalBuiltInZFS, zfsValidateLocalDevices
	t.Cleanup(func() { reserveLocalBuiltInZFS, zfsValidateLocalDevices = oldReserve, oldValidate })
	reserveCalls := 0
	reserveLocalBuiltInZFS = func(context.Context) error {
		reserveCalls++
		return errors.New("creating a ZFS pool requires built-in OpenZFS in every boot slot")
	}
	zfsValidateLocalDevices = func(context.Context, *vmhost.ZFSProvisioner, string, string, protocol.ZFSProvisionHost) error {
		return errors.New("selected device changed or is in use")
	}
	cmd := zfsPoolCommand(s.State.HostID)
	outcome := executeClusterZFSLocal(context.Background(), s, cmd.OperationID, "repo-zfs-1", *cmd.ZFSProvision, cmd.ZFSProvision.Hosts[0])
	if outcome.Status != "needs_attention" || reserveCalls != 0 {
		t.Fatalf("invalid selection = %+v, reserved=%d", outcome, reserveCalls)
	}
	zfsValidateLocalDevices = func(context.Context, *vmhost.ZFSProvisioner, string, string, protocol.ZFSProvisionHost) error {
		return nil
	}
	outcome = executeClusterZFSLocal(context.Background(), s, cmd.OperationID, "repo-zfs-1", *cmd.ZFSProvision, cmd.ZFSProvision.Hosts[0])
	if outcome.Status != "needs_attention" || !strings.Contains(outcome.Error, "built-in OpenZFS") || reserveCalls != 1 {
		t.Fatalf("refused marker = %+v, reserved=%d", outcome, reserveCalls)
	}
}

func TestDiscoverZFSDevicesCarriesPathAndSanitizedErrors(t *testing.T) {
	old := discoverZFSDeviceList
	t.Cleanup(func() { discoverZFSDeviceList = old })

	req := protocol.StorageDiscoveryRequest{RequestID: "req-1", ClusterID: "cluster-1", HostID: "host-1", Kind: "zfs-device"}
	discoverZFSDeviceList = func(context.Context) ([]vmhost.ZFSDeviceCandidate, error) {
		return []vmhost.ZFSDeviceCandidate{{
			Path: "/dev/sdd", ByID: "/dev/disk/by-id/wwn-0x1", Model: "Fast SSD", Serial: "S4",
			SizeBytes: 1 << 40, Eligible: true, Fingerprint: strings.Repeat("a", 64),
		}}, nil
	}
	got := discoverZFSDevices(context.Background(), req)
	if got.Status != "succeeded" || len(got.Candidates) != 1 || got.Candidates[0].Path != "/dev/sdd" || got.Candidates[0].Device == nil || got.Candidates[0].Device.Eligibility != "blank" {
		t.Fatalf("succeeded result = %+v", got)
	}
	if err := protocol.ValidateStorageDiscoveryResult(got); err != nil {
		t.Fatalf("result failed validation: %v", err)
	}

	discoverZFSDeviceList = func(context.Context) ([]vmhost.ZFSDeviceCandidate, error) {
		return nil, errors.New("zpool failed:\npermission denied\t\x00")
	}
	failed := discoverZFSDevices(context.Background(), req)
	if failed.Status != "failed" || !strings.Contains(failed.Error, "permission denied") || strings.ContainsAny(failed.Error, "\n\t\x00") {
		t.Fatalf("failed result = %+v", failed)
	}
	if err := protocol.ValidateStorageDiscoveryResult(failed); err != nil {
		t.Fatalf("failed result rejected by validator: %v", err)
	}

	// Raw native command stderr never reaches API discovery errors.
	discoverZFSDeviceList = func(context.Context) ([]vmhost.ZFSDeviceCandidate, error) {
		return nil, errors.New("lsblk failed: /dev/sda: raw-native-stderr-token")
	}
	nativeFailed := discoverZFSDevices(context.Background(), req)
	if nativeFailed.Status != "failed" || strings.Contains(nativeFailed.Error, "raw-native-stderr-token") || strings.Contains(nativeFailed.Error, "/dev/sda") {
		t.Fatalf("native stderr leaked into discovery error: %+v", nativeFailed)
	}
	if err := protocol.ValidateStorageDiscoveryResult(nativeFailed); err != nil {
		t.Fatalf("native-failed result rejected by validator: %v", err)
	}
}

func TestDiscoverZFSDevicesReportsTimeoutFromRealCommandRunner(t *testing.T) {
	binDir := t.TempDir()
	fakeLsblk := filepath.Join(binDir, "lsblk")
	if err := os.WriteFile(fakeLsblk, []byte("#!/bin/sh\nsleep 5\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	req := protocol.StorageDiscoveryRequest{RequestID: "req-timeout", ClusterID: "cluster-1", HostID: "host-1", Kind: "zfs-device"}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	got := discoverZFSDevices(ctx, req)
	if got.Status != "failed" || got.Error != "ZFS device discovery timed out" {
		t.Fatalf("real command runner timeout result = %+v, want timeout error", got)
	}
}
