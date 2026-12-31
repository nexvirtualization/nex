// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestOperationsSourceRecordsAndReverseChannel(t *testing.T) {
	store := seedBackupMaster(t)
	_, err := upsertTestBackupRepository(store, protocol.BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Name: "Example backups", Kind: protocol.BackupRepoKindNFS, Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/backups"}, MountPath: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	spec := clusterVMTestSpec("vm-1", "host-a")
	if err := saveClusterVMs(store, clusterVMState{VMs: map[string]clusterVMRecord{spec.ID: {ClusterID: spec.ClusterID, VMID: spec.ID, HostID: spec.HostID, State: "stopped", Spec: *spec}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := UpsertClusterBackupPolicy(store, testPolicy()); err != nil {
		t.Fatal(err)
	}
	store.State.Journal["task-example"] = JournalEntry{Status: "failed", Error: "never-copy-storage-password", ObservedAt: time.Now().UTC()}
	stop, err := startOperations(store)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	available := uint64(1)
	now := time.Now().UTC()
	inventory := &protocol.Inventory{Checks: []protocol.Check{{Name: "disk", Status: "healthy", ObservedAt: now}}, Disks: []protocol.Disk{{Name: "/private-system-path", SizeBytes: 1000, AvailableBytes: &available}}, Managed: &protocol.ManagedState{Storage: []protocol.StorageRegistration{{ID: "storage-example", Access: protocol.StorageAccess{ObservedAt: now, Readable: false}}}}}
	observeOperations(store, inventory, []ProbeResult{{Name: "operations-members", Status: "healthy", ObservedAt: now, Data: operationsPeerSample{Facts: []operationsFact{{Code: "host-unreachable", ResourceID: "member-example", Status: "unknown"}}}}})
	mux := statsChannelHandler(http.NotFoundHandler(), store)
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/operations", nil))
	var view protocol.OperationsView
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &view) != nil || !view.Master || view.Freshness != "fresh" {
		t.Fatal("Core source view unavailable", response.Code, response.Body.String())
	}
	classes := map[string]bool{}
	for _, signal := range view.Signals {
		classes[signal.Code] = true
		if strings.Contains(signal.ResourceID, "/private-system-path") || signal.ResourceID == "/private-system-path" {
			t.Fatal("live signals leaked host path resource ids", signal)
		}
	}
	for _, code := range []string{"task-failed", "backup-old", "capacity-low", "storage-degraded", "host-unreachable", "certificate-expiring"} {
		if !classes[code] {
			t.Fatal("source record did not produce signal", code, view.Signals)
		}
	}
	if strings.Contains(response.Body.String(), "/private-system-path") {
		t.Fatal("operations view leaked host path resource ids", response.Body.String())
	}
	response = httptest.NewRecorder()
	mux.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/operations/diagnostics", strings.NewReader(`{"request_id":"diagnostics-test-1"}`)))
	if response.Code != 201 || strings.Contains(response.Body.String(), "never-copy-storage-password") || strings.Contains(response.Body.String(), "/private-system-path") {
		t.Fatal("unsafe or unavailable reverse-channel diagnostics", response.Code, response.Body.String())
	}
}

// A pool stays ONLINE when a scrub finds damage, so the signal follows what Core says about the
// pool, for the master's own pool and for one on a member.
func TestDamagedPoolRaisesTheStorageSignalOnEveryHost(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	for _, store := range []*Store{master, member} {
		stop, err := startOperations(store)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stop)
	}
	free := uint64(1)
	for _, tc := range []struct {
		name    string
		damaged *Store
		pool    protocol.ZFSPoolStatus
		signals int
	}{
		{name: "clean pools", pool: protocol.ZFSPoolStatus{State: "ONLINE"}},
		{name: "damage on the master", damaged: master, pool: protocol.ZFSPoolStatus{State: "ONLINE", NeedsAttention: true}, signals: 1},
		{name: "damage on a member", damaged: member, pool: protocol.ZFSPoolStatus{State: "ONLINE", NeedsAttention: true}, signals: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observe := func(store *Store, results []ProbeResult) {
				pool := &protocol.ZFSPoolStatus{State: "ONLINE"}
				if store == tc.damaged {
					pool = &tc.pool
				}
				registration := vmhost.ZFSProvisionStorage("zfs-1", store.State.ClusterID, store.State.HostID, "fast")
				registration.Access = protocol.StorageAccess{Status: "healthy", Readable: true, Writable: true, TotalBytes: 100, AvailableBytes: &free, ObservedAt: time.Now().UTC(), ZFSPool: pool}
				observeOperations(store, &protocol.Inventory{Managed: &protocol.ManagedState{Storage: []protocol.StorageRegistration{registration}}}, results)
			}
			observe(member, nil)
			observe(master, nil)
			sample, err := operationsMemberProbe(master)(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			observe(master, []ProbeResult{{Name: "operations-members", Status: "healthy", ObservedAt: time.Now().UTC(), Data: sample}})
			response := httptest.NewRecorder()
			OperationsHandler(master.dir).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/operations", nil))
			var view protocol.OperationsView
			if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &view) != nil {
				t.Fatal("operations view", response.Code, response.Body.String())
			}
			counts := map[string]int{}
			for _, signal := range view.Signals {
				counts[signal.Code]++
			}
			// A damaged pool that is also nearly full still reports both.
			if counts["storage-degraded"] != tc.signals || counts["capacity-low"] != 2 {
				t.Fatalf("signals = %v, want %d storage-degraded and 2 capacity-low", counts, tc.signals)
			}
		})
	}
}

func TestOperationsMemberObservationsUsePinnedPeerAPI(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	for _, store := range []*Store{master, member} {
		stop, err := startOperations(store)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stop)
		value, _ := operationsEngines.Load(store.dir)
		value.(*operationsEngine).observe(operationsObservation{HostID: store.State.HostID, ClusterID: store.State.ClusterID, Master: store == master, At: time.Now().UTC(), Facts: []operationsFact{{Code: "task-failed", ResourceID: "task-example", Status: "failed"}}})
	}
	anonymous := httptest.NewRecorder()
	operationsPeerHandler(member).ServeHTTP(anonymous, httptest.NewRequest(http.MethodGet, operationsPeerPath, nil))
	if anonymous.Code != 403 {
		t.Fatal("anonymous member observations accepted", anonymous.Code)
	}
	probe := operationsMemberProbe(master)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	data, err := probe(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, fact := range data.(operationsPeerSample).Facts {
		found = found || (fact.Code == "task-failed" && fact.ResourceID == member.State.HostID+"/task-example")
	}
	if !found {
		t.Fatal("master did not receive member's own observation", data)
	}
	lab.drop(member.State.HostID, "!"+operationsPeerPath)
	data, err = probe(ctx)
	if err != nil || len(data.(operationsPeerSample).Facts) != 1 || data.(operationsPeerSample).Facts[0].Code != "observation-unknown" {
		t.Fatal("authenticated refusal was misreported as host loss", data, err)
	}
	lab.drop(member.State.HostID, labPoweredOff)
	data, err = probe(ctx)
	if err != nil || len(data.(operationsPeerSample).Facts) != 1 || data.(operationsPeerSample).Facts[0].Code != "host-unreachable" {
		t.Fatal("transport loss did not produce Core host-unreachable", data, err)
	}
}

func TestOperationsMemberProbeStalledMemberDoesNotExceedProbeDeadline(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	stop, err := startOperations(master)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	value, _ := operationsEngines.Load(master.dir)
	value.(*operationsEngine).observe(operationsObservation{HostID: master.State.HostID, ClusterID: master.State.ClusterID, Master: true, At: time.Now().UTC()})

	config, err := ClusterPeerTLSConfig(member)
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	stalled := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	stalled.TLS = config
	stalled.StartTLS()
	t.Cleanup(stalled.Close)
	setMemberPeerOrigin(t, master, member.State.HostID, stalled.URL)

	monitor := NewMonitor(160*time.Millisecond, map[string]Probe{"operations-members": operationsMemberProbe(master)})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	monitor.Tick(ctx)

	deadline := time.Now().Add(2 * time.Second)
	var got ProbeResult
	for time.Now().Before(deadline) {
		results := monitor.Results()
		got = results[0]
		if got.Status == "healthy" || strings.Contains(got.Message, "probe deadline exceeded") {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got.Status != "healthy" {
		t.Fatalf("operations-members probe with stalled member = %+v, want healthy", got)
	}
	sample, ok := got.Data.(operationsPeerSample)
	if !ok || len(sample.Facts) != 1 || sample.Facts[0].Code != "host-unreachable" || sample.Facts[0].ResourceID != member.State.HostID {
		t.Fatalf("operations-members facts = %#v, want host-unreachable for %s", got.Data, member.State.HostID)
	}
}

func TestOperationsMemberProbeBodyStallAndQueuedReachablePeers(t *testing.T) {
	lab := newTransferLab(t, 10)
	master := lab.host("master-1")
	stop, err := startOperations(master)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	value, _ := operationsEngines.Load(master.dir)
	value.(*operationsEngine).observe(operationsObservation{HostID: master.State.HostID, ClusterID: master.State.ClusterID, Master: true, At: time.Now().UTC()})

	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	var stalledDone atomic.Int32
	var queuedSawRelease atomic.Int32

	// Members 1..7 stall before headers (shortened batch budget -> observation-unknown, not false
	// host-unreachable); member 8 stalls after HTTP 200 headers (-> observation-unknown);
	// member 9 is queued behind the 8-slot semaphore and answers with a real observation after a
	// stalled peer releases its slot; member 10 is powered off (immediate transport refusal ->
	// host-unreachable even under a shortened batch budget).
	stalledIDs := []string{"member-1", "member-2", "member-3", "member-4", "member-5", "member-6", "member-7"}
	for _, id := range stalledIDs {
		member := lab.host(id)
		cfg, err := ClusterPeerTLSConfig(member)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
				stalledDone.Add(1)
			case <-release:
			}
		}))
		srv.TLS = cfg
		srv.StartTLS()
		t.Cleanup(srv.Close)
		setMemberPeerOrigin(t, master, id, srv.URL)
	}

	bodyStallMember := lab.host("member-8")
	bodyCfg, err := ClusterPeerTLSConfig(bodyStallMember)
	if err != nil {
		t.Fatal(err)
	}
	bodySrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		select {
		case <-r.Context().Done():
			stalledDone.Add(1)
		case <-release:
		}
	}))
	bodySrv.TLS = bodyCfg
	bodySrv.StartTLS()
	t.Cleanup(bodySrv.Close)
	setMemberPeerOrigin(t, master, "member-8", bodySrv.URL)

	queuedMember := lab.host("member-9")
	stopQueued, err := startOperations(queuedMember)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stopQueued)
	v, _ := operationsEngines.Load(queuedMember.dir)
	v.(*operationsEngine).observe(operationsObservation{
		HostID:    queuedMember.State.HostID,
		ClusterID: queuedMember.State.ClusterID,
		At:        time.Now().UTC(),
		Facts:     []operationsFact{{Code: "task-failed", ResourceID: "queued-task", Status: "failed"}},
	})
	queuedCfg, err := ClusterPeerTLSConfig(queuedMember)
	if err != nil {
		t.Fatal(err)
	}
	queuedInner := operationsPeerHandler(queuedMember)
	queuedSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if stalledDone.Load() > 0 {
			queuedSawRelease.Add(1)
		}
		queuedInner.ServeHTTP(w, r)
	}))
	queuedSrv.TLS = queuedCfg
	queuedSrv.StartTLS()
	t.Cleanup(queuedSrv.Close)
	setMemberPeerOrigin(t, master, "member-9", queuedSrv.URL)

	lab.drop("member-10", labPoweredOff)

	// Use the normal probe budget for two batches of authenticated TLS requests under -race.
	monitor := NewMonitor(0, map[string]Probe{"operations-members": operationsMemberProbe(master)})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	monitor.Tick(ctx)

	deadline := time.Now().Add(monitor.timeout + time.Second)
	var got ProbeResult
	for time.Now().Before(deadline) {
		got = monitor.Results()[0]
		if got.Status == "healthy" || strings.Contains(got.Message, "probe deadline exceeded") {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got.Status != "healthy" {
		t.Fatalf("queued 10-member probe = %+v, want healthy", got)
	}
	sample, ok := got.Data.(operationsPeerSample)
	if !ok {
		t.Fatalf("queued 10-member sample missing: %#v", got.Data)
	}
	byResource := map[string]string{}
	for _, f := range sample.Facts {
		byResource[f.ResourceID] = f.Code
	}
	for _, id := range stalledIDs {
		if byResource[id] != "observation-unknown" {
			t.Errorf("shortened-batch stalled %s got %q, want observation-unknown (facts=%#v)", id, byResource[id], sample.Facts)
		}
	}
	if byResource["member-8"] != "observation-unknown" {
		t.Errorf("body-stalled member-8 got %q, want observation-unknown (facts=%#v)", byResource["member-8"], sample.Facts)
	}
	if byResource["member-9/queued-task"] != "task-failed" {
		t.Errorf("queued reachable member-9 missed task-failed fact (facts=%#v)", sample.Facts)
	}
	if queuedSawRelease.Load() == 0 {
		t.Errorf("member-9 did not wait for a stalled slot to release before starting")
	}
	if byResource["member-10"] != "host-unreachable" {
		t.Errorf("powered-off member-10 got %q, want host-unreachable (facts=%#v)", byResource["member-10"], sample.Facts)
	}
}

// The master also lists a repository whose only pool is on another host. That host reports its own
// pool, so the master's row, which has no access to report, is not a storage problem.
func TestPoolOnAnotherHostRaisesNoStorageSignal(t *testing.T) {
	master := newTransferLab(t, 1).host("master-1")
	stop, err := startOperations(master)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	pool := protocol.ZFSProvisionHostResult{RepositoryID: "zfs-1", ClusterID: master.State.ClusterID, Name: "fast", Scope: "cluster", HostID: "member-1", Status: "succeeded"}
	request := protocol.ZFSProvisionRequest{RepositoryID: pool.RepositoryID, ClusterID: pool.ClusterID, Name: pool.Name, Scope: pool.Scope, Hosts: []protocol.ZFSProvisionHost{{HostID: pool.HostID}}}
	if err := saveClusterZFS(master, zfsPoolState{Operations: map[string]zfsPoolOperation{"create": {Request: request, RepositoryID: pool.RepositoryID, Outcomes: map[string]protocol.ZFSProvisionHostResult{pool.HostID: pool}}}}); err != nil {
		t.Fatal(err)
	}
	storage := ClusterZFSStorageProjection(context.Background(), master, nil)
	if len(storage) != 1 || len(storage[0].ZFSHostAccess) != 1 {
		t.Fatalf("projection = %#v", storage)
	}
	observeOperations(master, &protocol.Inventory{Managed: &protocol.ManagedState{Storage: storage}}, nil)
	response := httptest.NewRecorder()
	OperationsHandler(master.dir).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/operations", nil))
	var view protocol.OperationsView
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &view) != nil {
		t.Fatal("operations view", response.Code, response.Body.String())
	}
	for _, signal := range view.Signals {
		if signal.Code == "storage-degraded" {
			t.Fatalf("a pool on another host raised %#v", signal)
		}
	}
}

// When a cluster-scoped ZFS repository has pools on both master and member, ZFSHostAccess lists
// both hosts and neither host's degraded pool is suppressed.
func TestClusterWideZFSPoolRaisesStorageSignalOnEveryHost(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	for _, store := range []*Store{master, member} {
		stop, err := startOperations(store)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stop)
	}
	free := uint64(1)
	for _, tc := range []struct {
		name                         string
		masterDamaged, memberDamaged bool
		signals                      int
	}{
		{name: "both clean", signals: 0},
		{name: "master damaged", masterDamaged: true, signals: 1},
		{name: "member damaged", memberDamaged: true, signals: 1},
		{name: "both damaged", masterDamaged: true, memberDamaged: true, signals: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().UTC()
			memberPool := &protocol.ZFSPoolStatus{State: "ONLINE", NeedsAttention: tc.memberDamaged}
			memberReg := vmhost.ZFSProvisionStorage("zfs-1", member.State.ClusterID, member.State.HostID, "fast")
			memberReg.Access = protocol.StorageAccess{Status: "healthy", Readable: true, Writable: true, TotalBytes: 100, AvailableBytes: &free, ObservedAt: now, ZFSPool: memberPool}
			observeOperations(member, &protocol.Inventory{Managed: &protocol.ManagedState{Storage: []protocol.StorageRegistration{memberReg}}}, nil)

			masterPool := &protocol.ZFSPoolStatus{State: "ONLINE", NeedsAttention: tc.masterDamaged}
			masterReg := vmhost.ZFSProvisionStorage("zfs-1", master.State.ClusterID, master.State.HostID, "fast")
			masterReg.ZFSScope = "cluster"
			masterReg.ZFSHostAccess = []protocol.ZFSHostAccess{
				{HostID: master.State.HostID, Readable: true, Writable: true, ObservedAt: now, Pool: masterPool},
				{HostID: member.State.HostID, Readable: true, Writable: true, ObservedAt: now, Pool: memberPool},
			}
			masterReg.Access = protocol.StorageAccess{Status: "healthy", Readable: true, Writable: true, TotalBytes: 100, AvailableBytes: &free, ObservedAt: now, ZFSPool: masterPool}
			observeOperations(master, &protocol.Inventory{Managed: &protocol.ManagedState{Storage: []protocol.StorageRegistration{masterReg}}}, nil)

			sample, err := operationsMemberProbe(master)(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			observeOperations(master, &protocol.Inventory{Managed: &protocol.ManagedState{Storage: []protocol.StorageRegistration{masterReg}}}, []ProbeResult{{Name: "operations-members", Status: "healthy", ObservedAt: now, Data: sample}})

			response := httptest.NewRecorder()
			OperationsHandler(master.dir).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/operations", nil))
			var view protocol.OperationsView
			if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &view) != nil {
				t.Fatal("operations view", response.Code, response.Body.String())
			}
			counts := map[string]int{}
			for _, signal := range view.Signals {
				counts[signal.Code]++
			}
			if counts["storage-degraded"] != tc.signals || counts["capacity-low"] != 2 {
				t.Fatalf("signals = %v, want %d storage-degraded and 2 capacity-low", counts, tc.signals)
			}
		})
	}
}

func TestAddOperationsStorageFactDegradedFallback(t *testing.T) {
	now := time.Now().UTC()
	free := uint64(1)
	for _, tc := range []struct {
		name       string
		access     protocol.StorageAccess
		wantStatus string
	}{
		{
			name:       "degraded status without ZFSPool",
			access:     protocol.StorageAccess{Status: "degraded", Readable: true, Writable: true, TotalBytes: 100, AvailableBytes: &free, ObservedAt: now},
			wantStatus: "unknown",
		},
		{
			name:       "non-ONLINE ZFSPool with NeedsAttention false",
			access:     protocol.StorageAccess{Status: "healthy", Readable: true, Writable: true, TotalBytes: 100, AvailableBytes: &free, ObservedAt: now, ZFSPool: &protocol.ZFSPoolStatus{State: "DEGRADED", NeedsAttention: false}},
			wantStatus: "unknown",
		},
		{
			name:       "healthy status",
			access:     protocol.StorageAccess{Status: "healthy", Readable: true, Writable: true, TotalBytes: 100, AvailableBytes: &free, ObservedAt: now},
			wantStatus: "healthy",
		},
		{
			name:       "empty status",
			access:     protocol.StorageAccess{Status: "", Readable: true, Writable: true, TotalBytes: 100, AvailableBytes: &free, ObservedAt: now},
			wantStatus: "healthy",
		},
		{
			name:       "ok backup repository status",
			access:     protocol.StorageAccess{Status: "ok", Readable: true, Writable: true, TotalBytes: 100, AvailableBytes: &free, ObservedAt: now},
			wantStatus: "healthy",
		},
		{
			name:       "accessible status",
			access:     protocol.StorageAccess{Status: "accessible", Readable: true, Writable: true, TotalBytes: 100, AvailableBytes: &free, ObservedAt: now},
			wantStatus: "healthy",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var facts []operationsFact
			addOperationsStorageFact(func(f operationsFact) { facts = append(facts, f) }, "repo-1", tc.access, now)
			var storageFact *operationsFact
			var sawCapacity bool
			for i := range facts {
				switch facts[i].Code {
				case "storage-degraded":
					storageFact = &facts[i]
				case "capacity-low":
					sawCapacity = true
				}
			}
			if storageFact == nil || storageFact.Status != tc.wantStatus || !sawCapacity {
				t.Fatalf("facts = %#v, want storage-degraded status %q and capacity-low", facts, tc.wantStatus)
			}
		})
	}
}
