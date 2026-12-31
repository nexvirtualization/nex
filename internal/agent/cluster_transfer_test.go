// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// A transfer lab is a cluster of in-process hosts, each serving its own cluster peer listener, so
// every step of a master change runs over the real mTLS peer transport with real
// certificates, real membership pinning and real signatures.
type transferLab struct {
	t             *testing.T
	hosts         []*Store
	origin        map[string]string
	fail          map[string]*atomic.Value
	pageDataBytes atomic.Int64
	// intercept, when set to a func(hostID string, r *http.Request), runs before each peer request.
	intercept atomic.Value
	// powerOffDial, when set to a func(hostID string), runs when a peer dials a powered-off host
	// before TLS rejects the connection with io.EOF.
	powerOffDial atomic.Value
	// off are the hosts this lab has powered off. A fenced host is not executing, so it
	// neither writes authority nor starts a guest, and the invariant counters below must
	// not count its on-disk state as a running writer.
	off map[string]bool
}

func TestSignedEjectCleanupProvenanceBindsTheLeavingMember(t *testing.T) {
	s := peerStore(t, "member-1", "cluster-1")
	base := &clusterTransferRecord{Action: "eject", Role: "ejected", MembershipGeneration: 7, Notice: &protocol.ClusterAuthorityNotice{ClusterID: "cluster-1", TargetHostID: "member-1", Membership: protocol.ClusterMembership{Generation: 7}}}
	clusterID, hostID, generation, ok := signedEjectCleanupProvenance(s, base)
	if !ok || clusterID != s.State.ClusterID || hostID != s.State.HostID || generation != 7 {
		t.Fatalf("signed eject provenance = %q %q %d %v", clusterID, hostID, generation, ok)
	}
	for _, mutate := range []func(*clusterTransferRecord){
		func(r *clusterTransferRecord) { r.Notice.Membership.Generation = 6 },
		func(r *clusterTransferRecord) { r.Notice.ClusterID = "other-cluster" },
		func(r *clusterTransferRecord) { r.Notice.TargetHostID = "other-host" },
	} {
		copy := *base
		notice := *base.Notice
		copy.Notice = &notice
		mutate(&copy)
		if _, _, _, ok := signedEjectCleanupProvenance(s, &copy); ok {
			t.Fatal("mismatched leave received cleanup provenance")
		}
	}
}

// drop interrupts peer requests. An empty path clears the fault and "*" matches all paths.
// A "!" prefix refuses before handling. Otherwise only the reply is lost, which looks
// identical to the caller. labPoweredOff cuts all connections before any reply.
func (l *transferLab) drop(hostID, path string) {
	l.t.Helper()
	l.fail[hostID].Store(path)
}

const labPoweredOff = "powered-off"

func newTransferLab(t *testing.T, members int) *transferLab {
	t.Helper()
	lab := &transferLab{t: t, origin: map[string]string{}, fail: map[string]*atomic.Value{}, off: map[string]bool{}}
	master := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	lab.hosts = append(lab.hosts, master)
	for i := 1; i <= members; i++ {
		member := peerStore(t, fmt.Sprintf("member-%d", i), fmt.Sprintf("solo-%d", i))
		joinPeerMember(t, master, member)
		lab.hosts = append(lab.hosts, member)
	}
	for _, host := range lab.hosts {
		lab.serve(host)
	}
	// Every host's advertised origin is recorded on the master, including the master's own:
	// a new master must be able to reach its predecessor.
	for _, host := range lab.hosts {
		setMemberPeerOrigin(t, master, host.State.HostID, lab.origin[host.State.HostID])
	}
	masterURL := lab.origin[master.State.HostID]
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(master)
	if err == nil {
		state.MasterURL = masterURL
		err = saveClusterPeer(master, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range lab.hosts[1:] {
		clusterPeerMu.Lock()
		state, err := loadClusterPeer(host)
		if err == nil {
			state.MasterURL = masterURL
			err = saveClusterPeer(host, state)
		}
		clusterPeerMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ClearClusterReplicaStateForTest(host) })
	}
	for _, host := range lab.hosts {
		writeClusterVMInventory(t, master, host.State.HostID, nil)
	}
	t.Cleanup(func() { ClearClusterReplicaStateForTest(master) })
	return lab
}

// serve starts one host's peer listener behind a switch that can swallow the reply of an
// otherwise completed request: that is how an interruption between "the peer did the work"
// and "the caller learned about it" is injected at any stage.
func (l *transferLab) serve(host *Store) {
	l.t.Helper()
	config, err := ClusterPeerTLSConfig(host)
	if err != nil {
		l.t.Fatal(err)
	}
	drop := &atomic.Value{}
	drop.Store("")
	config.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		if drop.Load() == labPoweredOff {
			if hook, ok := l.powerOffDial.Load().(func(string)); ok {
				hook(host.State.HostID)
			}
			return nil, io.EOF
		}
		return nil, nil
	}
	l.fail[host.State.HostID] = drop
	handler := ClusterPeerHandler(host)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == clusterBackupPagePath {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "invalid page request", http.StatusBadRequest)
				return
			}
			var upload struct {
				Data []byte `json:"data"`
			}
			if json.Unmarshal(body, &upload) == nil {
				l.pageDataBytes.Add(int64(len(upload.Data)))
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		if hook, ok := l.intercept.Load().(func(string, *http.Request)); ok {
			hook(host.State.HostID, r)
		}
		path, _ := drop.Load().(string)
		if path == labPoweredOff {
			panic(http.ErrAbortHandler)
		}
		onlyMethod := ""
		if strings.HasPrefix(path, "POST:") {
			onlyMethod, path = http.MethodPost, strings.TrimPrefix(path, "POST:")
		}
		refuse := strings.HasPrefix(path, "!")
		match := path != "" && (onlyMethod == "" || onlyMethod == r.Method) && (strings.TrimPrefix(path, "!") == "*" || strings.Contains(r.URL.Path, strings.TrimPrefix(path, "!")))
		if match && refuse {
			http.Error(w, "peer unavailable", http.StatusServiceUnavailable)
			return
		}
		if match {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			handler.ServeHTTP(httptest.NewRecorder(), r)
			http.Error(w, "reply lost", http.StatusBadGateway)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	server.TLS = config
	server.StartTLS()
	l.t.Cleanup(server.Close)
	l.origin[host.State.HostID] = server.URL
}

func (l *transferLab) host(id string) *Store {
	l.t.Helper()
	for _, host := range l.hosts {
		if host.State.HostID == id {
			return host
		}
	}
	l.t.Fatalf("no such host in this lab: %s", id)
	return nil
}

// masters counts the hosts that would accept an authority write right now. It is asserted
// after every step of every test: the cluster may never have two, and after a completed
// transfer it may never have none.
func (l *transferLab) masters() []string {
	l.t.Helper()
	out := []string{}
	for _, host := range l.hosts {
		if l.off[host.State.HostID] {
			continue
		}
		clusterPeerMu.Lock()
		state, err := loadClusterPeer(host)
		clusterPeerMu.Unlock()
		if err != nil || state.Membership.Valid() != nil {
			continue
		}
		if state.Membership.MasterHostID == host.State.HostID && clusterAuthorityWritable(state) == nil {
			out = append(out, host.State.HostID)
		}
	}
	return out
}

func (l *transferLab) requireSingleMaster(step, expected string) {
	l.t.Helper()
	masters := l.masters()
	if len(masters) != 1 || masters[0] != expected {
		l.t.Fatalf("%s: hosts accepting authority writes = %v, want exactly [%s]", step, masters, expected)
	}
}

func (l *transferLab) requireNoWriter(step string) {
	l.t.Helper()
	if masters := l.masters(); len(masters) != 0 {
		l.t.Fatalf("%s: hosts accepting authority writes = %v, want none", step, masters)
	}
}

func transferCommand(id, action, target, master string) protocol.Command {
	return protocol.Command{OperationID: id, Kind: "cluster-transfer", Cluster: &protocol.ClusterCommand{
		RequestID: "request-" + id, Action: action, MemberHostID: target,
		Membership: protocol.ClusterMembership{MasterHostID: master},
	}}
}

func writeClusterVMRecord(t *testing.T, s *Store, record clusterVMRecord) {
	t.Helper()
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	if state.VMs == nil {
		state.VMs = map[string]clusterVMRecord{}
	}
	state.VMs[record.VMID] = record
	if err = saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
}

func labVM(cluster, id, host string) clusterVMRecord {
	spec := *clusterVMTestSpec(id, host)
	spec.ClusterID, spec.Revision = cluster, 3
	return clusterVMRecord{ClusterID: cluster, VMID: id, HostID: host, State: "stopped", Epoch: 7, Spec: spec}
}

func peerState(t *testing.T, s *Store) clusterPeerState {
	t.Helper()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

// peerVMRequest is a member asking its recorded master for a durable VM execution decision.
// It is how the tests prove which host is actually serving authority, and what a member
// sees while that authority is frozen.
func peerVMRequest(t *testing.T, member *Store, request clusterVMRequest) (int, string) {
	t.Helper()
	master, err := ClusterMasterURL(member)
	if err != nil {
		t.Fatal(err)
	}
	client, err := ClusterPeerClient(member, master)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	body, _ := json.Marshal(request)
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(master, "/")+clusterVMPath+request.VMID, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(req)
	if err != nil {
		t.Fatalf("peer VM request: %v", err)
	}
	defer response.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(response.Body, 1<<16))
	return response.StatusCode, string(out)
}

// The whole planned master change, on a three-host cluster, over the real peer transport:
// every identity survives, every host ends up following the new master, and at no point do
// two hosts accept an authority write.
func TestClusterMasterChangeMovesAuthorityOnce(t *testing.T) {
	lab := newTransferLab(t, 2)
	master, target, bystander := lab.host("master-1"), lab.host("member-1"), lab.host("member-2")
	before := peerState(t, master).Membership
	writeClusterVMRecord(t, master, labVM("cluster-1", "11111111-1111-4111-8111-111111111111", "member-1"))
	writeClusterVMRecord(t, master, labVM("cluster-1", "22222222-2222-4222-8222-222222222222", "member-2"))
	vlan := protocol.NetworkRegistration{ID: "vlan-100", ClusterID: "cluster-1", HostID: master.State.HostID, Name: "Servers", Kind: "vlan", Source: protocol.GuestBridge("nex1", 100), Uplink: "nex1", VLAN: 100, Generation: 4}
	writeAppliedClusterNetwork(t, master, vlan)
	vms := clusterVMRecords(t, master)
	lab.requireSingleMaster("before the transfer", "master-1")

	result := ExecuteClusterTransfer(context.Background(), master, transferCommand("op-1", "master-change", "member-1", "master-1"))
	if result.Status != "succeeded" {
		t.Fatalf("master change = %#v", result)
	}
	lab.requireSingleMaster("after the hand-off and demotion", "member-1")

	// The new master re-points every remaining host; until it has, the bystander still
	// follows the old master, which refuses to write anything.
	AdvanceClusterAuthorityTransfer(context.Background(), target, 20*time.Second)
	lab.requireSingleMaster("after the re-point", "member-1")

	// Identity: the cluster, its VM records, epochs, specs, names and the VLAN registration
	// are what they were, on the new master, byte for byte.
	after := peerState(t, target).Membership
	if after.ClusterID != before.ClusterID || target.State.ClusterID != "cluster-1" || master.State.ClusterID != "cluster-1" {
		t.Fatalf("cluster identity changed: %q then %q", before.ClusterID, after.ClusterID)
	}
	if after.Generation != before.Generation+1 {
		t.Fatalf("membership generation = %d, want %d", after.Generation, before.Generation+1)
	}
	if len(after.Members) != len(before.Members) {
		t.Fatalf("membership lost a host: %#v", after.Members)
	}
	for _, was := range before.Members {
		is, ok := clusterMemberByID(after, was.HostID)
		if !ok || is.CertificateSHA256 != was.CertificateSHA256 || is.PeerOrigin != was.PeerOrigin {
			t.Fatalf("member %s identity changed: %#v then %#v", was.HostID, was, is)
		}
	}
	adopted := clusterVMRecords(t, target)
	if len(adopted) != len(vms) {
		t.Fatalf("new master adopted %d VM records, want %d", len(adopted), len(vms))
	}
	for id, was := range vms {
		is, ok := adopted[id]
		if !ok {
			t.Fatalf("VM %s was lost by the master change", id)
		}
		if was.HostID != is.HostID || was.Epoch != is.Epoch || was.State != is.State {
			t.Fatalf("VM %s ownership changed: %#v then %#v", id, was, is)
		}
		wasJSON, _ := json.Marshal(was)
		isJSON, _ := json.Marshal(is)
		if string(wasJSON) != string(isJSON) {
			t.Fatalf("VM %s record is not byte-identical:\n%s\n%s", id, wasJSON, isJSON)
		}
	}

	// The demoted master kept its identity, its certificate and its membership row, and
	// gave up exactly one thing: the key that signs this cluster's authority.
	demoted := peerState(t, master)
	if demoted.CAKeyPEM != "" {
		t.Fatal("the demoted master kept the cluster CA key")
	}
	if demoted.Membership.MasterHostID != "member-1" || demoted.MasterURL != lab.origin["member-1"] {
		t.Fatalf("the demoted master follows %q at %q", demoted.Membership.MasterHostID, demoted.MasterURL)
	}
	if demoted.CertificatePEM == "" || demoted.AuthorityGeneration != 0 {
		t.Fatalf("the demoted master's own identity changed: %#v", demoted.AuthorityGeneration)
	}
	if peerState(t, bystander).Membership.MasterHostID != "member-1" {
		t.Fatal("the bystander still follows the old master")
	}

	// Master-owned work now happens on the new master: it admits a start for a VM it owns,
	// records maintenance, pushes the replica and serves the member pull.
	status, body := peerVMRequest(t, bystander, clusterVMRequest{
		VMID: "22222222-2222-4222-8222-222222222222", Action: "start", OperationID: "op-transfer-start",
	})
	if status != http.StatusOK || !strings.Contains(body, "\"permit\"") {
		t.Fatalf("new master refused a start permit: %d %s", status, body)
	}
	drain := ExecuteClusterMaintenance(target, protocol.Command{OperationID: "op-drain", Kind: "cluster-maintenance", Cluster: &protocol.ClusterCommand{
		RequestID: "r", Action: "maintenance", MemberHostID: "member-2", Enabled: true,
		Membership: protocol.ClusterMembership{MasterHostID: "member-1"},
	}})
	if drain.Status != "succeeded" {
		t.Fatalf("maintenance on the new master = %#v", drain)
	}
	if err := PushClusterAuthorityReplicas(context.Background(), target, 20*time.Second); err != nil {
		t.Fatalf("replica push from the new master: %v", err)
	}
	masterVMs, err := loadClusterVMs(target)
	if err != nil {
		t.Fatal(err)
	}
	admitted := masterVMs.VMs["22222222-2222-4222-8222-222222222222"]
	if admitted.State != "starting" || admitted.Epoch == 0 || admitted.PendingStartOperationID != "op-transfer-start" {
		t.Fatalf("new master did not retain the exact start admission: %+v", admitted)
	}
	for _, host := range []*Store{master, bystander} {
		record := storedReplica(t, host)
		if record == nil || !record.Verified || record.Replica.MasterHostID != "member-1" {
			t.Fatalf("%s holds no replica from the new master: %#v", host.State.HostID, record)
		}
		var replicated map[string]clusterVMRecord
		if err := json.Unmarshal(record.Replica.VMs, &replicated); err != nil {
			t.Fatalf("%s start admission replica is unreadable: %v", host.State.HostID, err)
		}
		start := replicated["22222222-2222-4222-8222-222222222222"]
		if start.State != admitted.State || start.Epoch != admitted.Epoch || start.PendingStartOperationID != admitted.PendingStartOperationID {
			t.Fatalf("%s lost durable start binding in authority replica: %+v", host.State.HostID, start)
		}
	}
	if origin, err := ClusterMasterURL(bystander); err != nil || origin != lab.origin["member-1"] {
		t.Fatalf("member pull still points at %q (%v)", origin, err)
	}
	// And the old master serves nothing: its peer authority is refused by its own record.
	if _, err := CreateClusterJoinInvitation(master, lab.origin["master-1"], "new-host"); err == nil {
		t.Fatal("the demoted master still issues cluster join invitations")
	}
	lab.requireSingleMaster("at the end", "member-1")
}

// Authority writes are refused as soon as the transfer record exists at the freeze stage,
// before replicate begins, so there is no writable window between recording and freeze.
func TestFrozenAuthorityAtTransferRecordCreation(t *testing.T) {
	lab := newTransferLab(t, 1)
	master := lab.host("master-1")
	record := &clusterTransferRecord{
		OperationID: "op-gap", Action: "promote", Role: "source", TargetHostID: "member-1",
		Stage: "freeze", Status: "pending", Frozen: true,
	}
	if err := saveClusterTransfer(master, record); err != nil {
		t.Fatal(err)
	}
	lab.requireNoWriter("at freeze stage before replicate")
	if err := clusterRegistryCommandWritable(master, protocol.Command{Kind: "network-register"}); err == nil || err.Error() != clusterAuthorityFrozenRefusal {
		t.Fatalf("freeze stage write = %v", err)
	}
}

// Every authority write is refused while the authority is frozen, with the one sentence a
// Controller maps to a retryable conflict; a stop is never refused by the freeze.
func TestFrozenClusterAuthorityRefusesEveryAuthorityWrite(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, target := lab.host("master-1"), lab.host("member-1")
	vmID := "33333333-3333-4333-8333-333333333333"
	writeClusterVMRecord(t, master, labVM("cluster-1", vmID, "member-1"))
	// Freeze by driving the machine with the target unreachable: the freeze is durable,
	// the replicate step is not reached, and the cluster has no second writer.
	lab.drop("member-1", "!*")
	result := ExecuteClusterTransfer(context.Background(), master, transferCommand("op-frozen", "master-change", "member-1", "master-1"))
	if result.Status != "needs_attention" {
		t.Fatalf("interrupted master change = %#v", result)
	}
	record := peerState(t, master).Transfer
	if record == nil || !record.Frozen || record.HandedOff || record.Stage != "replicate" {
		t.Fatalf("freeze record = %#v", record)
	}
	lab.requireNoWriter("while frozen")

	if status, body := peerVMRequest(t, target, clusterVMRequest{VMID: vmID, Action: "start"}); status != http.StatusConflict || !strings.Contains(body, clusterAuthorityFrozenRefusal) {
		t.Fatalf("frozen start = %d %s", status, body)
	}
	if status, _ := peerVMRequest(t, target, clusterVMRequest{VMID: vmID, Action: "stopped"}); status != http.StatusOK {
		t.Fatalf("a frozen cluster refused a stop: %d", status)
	}
	drain := ExecuteClusterMaintenance(master, protocol.Command{OperationID: "op-drain", Kind: "cluster-maintenance", Cluster: &protocol.ClusterCommand{
		RequestID: "r", Action: "maintenance", MemberHostID: "member-1", Enabled: true,
		Membership: protocol.ClusterMembership{MasterHostID: "master-1"},
	}})
	if drain.Status != "failed" || drain.Error != clusterAuthorityFrozenRefusal {
		t.Fatalf("frozen maintenance = %#v", drain)
	}
	if _, err := CreateClusterJoinInvitation(master, lab.origin["master-1"], "member-2"); err == nil || err.Error() != clusterAuthorityFrozenRefusal {
		t.Fatalf("frozen join invitation = %v", err)
	}
	if err := clusterRegistryCommandWritable(master, protocol.Command{Kind: "network-register"}); err == nil || err.Error() != clusterAuthorityFrozenRefusal {
		t.Fatalf("frozen network registration = %v", err)
	}
	if err := clusterRegistryCommandWritable(master, protocol.Command{Kind: "vm-power"}); err != nil {
		t.Fatalf("the freeze blocked a power command: %v", err)
	}

	// Reachable again, the same operation completes from the durable record alone.
	lab.drop("member-1", "")
	AdvanceClusterAuthorityTransfer(context.Background(), master, 20*time.Second)
	AdvanceClusterAuthorityTransfer(context.Background(), target, 20*time.Second)
	lab.requireSingleMaster("after the interrupted transfer resumed", "member-1")
}

// An interruption at every stage, on each side, converges to exactly one master from the
// durable records alone, with no Controller in the loop.
func TestClusterMasterChangeResumesFromEveryStage(t *testing.T) {
	for _, stage := range []string{"freeze", "replicate", "activate", "repoint"} {
		t.Run(stage, func(t *testing.T) {
			lab := newTransferLab(t, 2)
			master := lab.host("master-1")
			writeClusterVMRecord(t, master, labVM("cluster-1", "44444444-4444-4444-8444-444444444444", "member-2"))
			switch stage {
			case "freeze", "replicate":
				// The target never answers, so the machine stops with a durable freeze.
				lab.drop("member-1", "!*")
			case "activate":
				// The target does the work and the reply is lost: the outgoing master has
				// signed the hand-off and does not know the outcome.
				lab.drop("member-1", clusterTransferPath)
			case "repoint":
				// The transfer completes; the third host is unreachable for the re-point.
				lab.drop("member-2", "!*")
			}
			if stage == "activate" {
				// Push the replica first, so the target can activate when it is asked.
				if err := PushClusterAuthorityReplicas(context.Background(), master, 20*time.Second); err != nil {
					t.Fatalf("replica push: %v", err)
				}
			}
			result := ExecuteClusterTransfer(context.Background(), master, transferCommand("op-"+stage, "master-change", "member-1", "master-1"))
			if stage == "repoint" && result.Status != "succeeded" {
				t.Fatalf("%s: master change = %#v", stage, result)
			}
			if stage != "repoint" && result.Status == "succeeded" {
				t.Fatalf("%s: interrupted master change reported success: %#v", stage, result)
			}
			if masters := lab.masters(); len(masters) > 1 {
				t.Fatalf("%s: two hosts accept authority writes: %v", stage, masters)
			}
			// Recover: the peers answer again, and every host resumes its own record.
			for id := range lab.fail {
				lab.drop(id, "")
			}
			for pass := 0; pass < 4; pass++ {
				for _, host := range lab.hosts {
					AdvanceClusterAuthorityTransfer(context.Background(), host, 20*time.Second)
					ConvergeClusterAuthority(context.Background(), host, 20*time.Second)
					if masters := lab.masters(); len(masters) > 1 {
						t.Fatalf("%s: two hosts accept authority writes during recovery: %v", stage, masters)
					}
				}
			}
			expected := "member-1"
			if stage == "freeze" || stage == "replicate" {
				// Nothing was handed over: the outgoing master is still the master. It
				// resumes the transfer instead, and finishes it.
				expected = "member-1"
			}
			lab.requireSingleMaster(stage+": after recovery", expected)
			for _, host := range lab.hosts {
				if got := peerState(t, host).Membership.MasterHostID; got != expected {
					t.Fatalf("%s: host %s follows %q, want %q", stage, host.State.HostID, got, expected)
				}
			}
		})
	}
}

// A host that handed its authority over and then restarted refuses to act as a master
// before it knows the outcome, and converges to a member from the new master's signed
// evidence. It never starts a guest or grants a placement meanwhile.
func TestHandedOverMasterRefusesAuthorityAndConverges(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, target := lab.host("master-1"), lab.host("member-1")
	vmID := "55555555-5555-4555-8555-555555555555"
	writeClusterVMRecord(t, master, labVM("cluster-1", vmID, "member-1"))
	if err := PushClusterAuthorityReplicas(context.Background(), master, 20*time.Second); err != nil {
		t.Fatalf("replica push: %v", err)
	}
	lab.drop("member-1", clusterTransferPath) // the activation lands; its reply does not.
	result := ExecuteClusterTransfer(context.Background(), master, transferCommand("op-lost", "master-change", "member-1", "master-1"))
	if result.Status == "succeeded" {
		t.Fatalf("a lost activation reply reported success: %#v", result)
	}
	record := peerState(t, master).Transfer
	if record == nil || !record.HandedOff {
		t.Fatalf("hand-off record = %#v", record)
	}
	if peerState(t, target).Membership.MasterHostID != "member-1" {
		t.Fatal("the target did not activate")
	}
	lab.requireSingleMaster("after a lost activation reply", "member-1")

	// The old master is restarted: nothing is in memory, and it still refuses. A start
	// permit, a placement and a membership write are all refused for good, not retryably.
	if err := requireClusterVMAuthorityWritable(master, "start", false); err == nil || err.Error() != clusterAuthorityHandedOffRefusal {
		t.Fatalf("handed-over start = %v", err)
	}
	if err := requireClusterVMAuthorityWritable(master, "stopped", false); err == nil || err.Error() != clusterAuthorityHandedOffRefusal {
		t.Fatalf("a handed-over master still records execution transitions: %v", err)
	}
	if _, _, err := ClusterAuthorityGeneration(master); err != nil {
		t.Fatalf("authority generation is unreadable: %v", err)
	}
	if _, err := advanceClusterAuthorityGeneration(master, "anything"); err == nil {
		t.Fatal("a handed-over master still numbers a new authority generation")
	}

	lab.drop("member-1", "")
	AdvanceClusterAuthorityTransfer(context.Background(), master, 20*time.Second)
	if state := peerState(t, master); state.Membership.MasterHostID != "member-1" || state.CAKeyPEM != "" || state.Transfer.Stage != "done" {
		t.Fatalf("the returning master did not converge: %#v", state.Transfer)
	}
	lab.requireSingleMaster("after the returning master converged", "member-1")
}

// A member that was unreachable for the re-point catches up later by asking the host it
// still believes is its master, which sends it on to the host that is master now. Nothing
// is adopted without a signature at a higher generation.
func TestUnreachableMemberCatchesUpFromEitherHost(t *testing.T) {
	lab := newTransferLab(t, 2)
	master, target, late := lab.host("master-1"), lab.host("member-1"), lab.host("member-2")
	lab.drop("member-2", "!*")
	if result := ExecuteClusterTransfer(context.Background(), master, transferCommand("op-late", "master-change", "member-1", "master-1")); result.Status != "succeeded" {
		t.Fatalf("master change = %#v", result)
	}
	AdvanceClusterAuthorityTransfer(context.Background(), target, 20*time.Second)
	if peerState(t, late).Membership.MasterHostID != "master-1" {
		t.Fatal("the unreachable member was re-pointed anyway")
	}
	lab.requireSingleMaster("while a member is behind", "member-1")

	lab.drop("member-2", "")
	ConvergeClusterAuthority(context.Background(), late, 20*time.Second)
	state := peerState(t, late)
	if state.Membership.MasterHostID != "member-1" || state.MasterURL != lab.origin["member-1"] {
		t.Fatalf("the returning member follows %q at %q", state.Membership.MasterHostID, state.MasterURL)
	}
	lab.requireSingleMaster("after the late member caught up", "member-1")
}

// A stale master can never call a host back: a re-point at an older or equal membership
// generation is refused, and so is one that is not signed by the cluster CA.
func TestRepointRefusesStaleAndUnsignedNotices(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	state := peerState(t, master)
	good := protocol.ClusterAuthorityNotice{
		ClusterID: "cluster-1", OperationID: "op-stale", Action: "promote", FromHostID: "master-1",
		ToHostID: "member-1", TargetHostID: "master-1", AuthorityGeneration: 1,
		Membership: state.Membership, IssuedAt: time.Now().UTC(),
	}
	if err := signClusterAuthorityNotice(state.CAKeyPEM, &good); err != nil {
		t.Fatal(err)
	}
	caller, _ := clusterMemberByID(state.Membership, "master-1")
	if _, err := applyClusterRepoint(member, caller, protocol.ClusterTransferRequest{OperationID: "op-stale", Action: "repoint", Notice: good}); err != nil {
		t.Fatalf("a notice naming the current master at the current generation must be a no-op, got %v", err)
	}
	stale := good
	stale.Membership.Generation = state.Membership.Generation - 1
	if err := signClusterAuthorityNotice(state.CAKeyPEM, &stale); err != nil {
		t.Fatal(err)
	}
	if _, err := applyClusterRepoint(member, caller, protocol.ClusterTransferRequest{OperationID: "op-stale", Action: "repoint", Notice: stale}); err == nil {
		t.Fatal("a re-point at a lower membership generation was accepted")
	}
	forged := good
	forged.Membership.Generation = state.Membership.Generation + 5
	forged.Signature = good.Signature
	if _, err := applyClusterRepoint(member, caller, protocol.ClusterTransferRequest{OperationID: "op-stale", Action: "repoint", Notice: forged}); err == nil {
		t.Fatal("an unsigned re-point was accepted")
	}
	if peerState(t, member).Membership.Generation != state.Membership.Generation {
		t.Fatal("a refused re-point changed the membership anyway")
	}
}

// Cancelling before the hand-off unfreezes the cluster and keeps the current master; after the
// hand-off it is allowed only because the target proves it never activated, and that
// decision is durable, so the same activation can never be completed later.
func TestClusterTransferAbortRule(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, target := lab.host("master-1"), lab.host("member-1")

	lab.drop("member-1", "!*")
	if result := ExecuteClusterTransfer(context.Background(), master, transferCommand("op-abort", "master-change", "member-1", "master-1")); result.Status == "succeeded" {
		t.Fatalf("interrupted master change = %#v", result)
	}
	lab.requireNoWriter("while frozen before the hand-off")
	lab.drop("member-1", "")
	if result := ExecuteClusterTransfer(context.Background(), master, transferCommand("op-abort", "transfer-cancel", "member-1", "master-1")); result.Status != "succeeded" {
		t.Fatalf("cancel = %#v", result)
	}
	lab.requireSingleMaster("after cancelling before the hand-off", "master-1")

	// Now a hand-off the target never receives: the replica is pushed and acknowledged, the
	// master signs its authority away, and the activation itself never arrives.
	lab.drop("member-1", "!"+clusterTransferPath)
	if result := ExecuteClusterTransfer(context.Background(), master, transferCommand("op-abort-2", "master-change", "member-1", "master-1")); result.Status == "succeeded" {
		t.Fatalf("a master change whose activation never arrived succeeded: %#v", result)
	}
	lab.drop("member-1", "")
	record := peerState(t, master).Transfer
	if record == nil || !record.HandedOff {
		t.Fatalf("hand-off record = %#v", record)
	}
	lab.requireNoWriter("after a hand-off the target could not activate")

	if result := ExecuteClusterTransfer(context.Background(), master, transferCommand("op-abort-2", "transfer-cancel", "member-1", "master-1")); result.Status != "succeeded" {
		t.Fatalf("cancel after the hand-off = %#v", result)
	}
	lab.requireSingleMaster("after cancelling a hand-off the target never activated", "master-1")
	// The target durably refuses that operation for good, so the abort and an activation
	// can never both succeed.
	if targetRecord := peerState(t, target).Transfer; targetRecord == nil || targetRecord.Stage != "aborted" {
		t.Fatalf("the target did not record the abort: %#v", targetRecord)
	}
	if err := PushClusterAuthorityReplicas(context.Background(), master, 20*time.Second); err != nil {
		t.Fatalf("replica push after the abort: %v", err)
	}
	notice := protocol.ClusterAuthorityNotice{
		ClusterID: "cluster-1", OperationID: "op-abort-2", Action: "promote", FromHostID: "master-1",
		ToHostID: "member-1", TargetHostID: "member-1", AuthorityGeneration: storedReplica(t, target).Replica.Generation,
		IssuedAt: time.Now().UTC(),
	}
	if err := signClusterAuthorityNotice(peerState(t, master).CAKeyPEM, &notice); err != nil {
		t.Fatal(err)
	}
	caller, _ := clusterMemberByID(peerState(t, target).Membership, "master-1")
	if _, err := activateClusterAuthority(context.Background(), target, caller, protocol.ClusterTransferRequest{OperationID: "op-abort-2", Action: "activate", Notice: notice}); err == nil {
		t.Fatal("an aborted activation was performed later")
	}
	lab.requireSingleMaster("at the end", "master-1")
}

func TestForwardOnlyMasterChangeNamesTheMasterChange(t *testing.T) {
	record := &clusterTransferRecord{Action: "promote", Role: "source", TargetHostID: "member-1", HandedOff: true}
	if got := clusterTransferForwardOnly(record); !strings.Contains(got, "master change") || strings.Contains(got, "eject") {
		t.Fatalf("forward-only master-change message = %q", got)
	}
}

// A cancel can arrive after the target has activated or after the source has learned its
// demotion. Both participants retain the completed transfer, so both must return the same
// forward-only result instead of pretending no transfer exists or that the old source may
// start another transfer.
func TestExecuteClusterTransferReportsForwardOnlyAfterActivationOnBothParticipants(t *testing.T) {
	lab := newTransferLab(t, 1)
	source, target := lab.host("master-1"), lab.host("member-1")
	if result := ExecuteClusterTransfer(context.Background(), source, transferCommand("op-forward-only", "master-change", target.State.HostID, source.State.HostID)); result.Status != "succeeded" {
		t.Fatalf("master change = %#v", result)
	}
	for _, host := range []*Store{source, target} {
		cmd := transferCommand("cancel-forward-only-"+host.State.HostID, "transfer-cancel", target.State.HostID, target.State.HostID)
		cmd.Cluster.ExpectedVersion = 1 // A Controller can retain the pre-handoff generation.
		result := ExecuteClusterTransfer(context.Background(), host, cmd)
		if result.Status != "failed" || !strings.Contains(result.Error, "target has already activated") || !strings.Contains(result.Error, "can only go forward") {
			t.Fatalf("cancel through %s = %#v transfer=%#v", host.State.HostID, result, peerState(t, host).Transfer)
		}
	}
	wrongTarget := transferCommand("cancel-forward-only-wrong-target", "transfer-cancel", "another-member", target.State.HostID)
	wrongTarget.Cluster.ExpectedVersion = peerState(t, target).Membership.Generation
	if result := ExecuteClusterTransfer(context.Background(), target, wrongTarget); result.Status != "failed" || !strings.Contains(result.Error, "another target") {
		t.Fatalf("irreversible wrong-target cancel = %#v", result)
	}
}

func TestCancelKeepsAuthorityAndVersionGuardsUntilTheTransferIsIrreversible(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, target := lab.host("master-1"), lab.host("member-1")
	lab.drop(target.State.HostID, "!*")
	if result := ExecuteClusterTransfer(context.Background(), master, transferCommand("op-stale-cancel", "master-change", target.State.HostID, master.State.HostID)); result.Status == "succeeded" {
		t.Fatalf("interrupted master change = %#v", result)
	}
	stale := transferCommand("cancel-stale", "transfer-cancel", target.State.HostID, master.State.HostID)
	stale.Cluster.ExpectedVersion = peerState(t, master).Membership.Generation - 1
	if result := ExecuteClusterTransfer(context.Background(), master, stale); result.Status != "failed" || !strings.Contains(result.Error, "membership changed") {
		t.Fatalf("cancellable stale cancel = %#v", result)
	}
	wrongTarget := transferCommand("cancel-wrong-target", "transfer-cancel", "another-member", master.State.HostID)
	wrongTarget.Cluster.ExpectedVersion = peerState(t, master).Membership.Generation
	if result := ExecuteClusterTransfer(context.Background(), master, wrongTarget); result.Status != "failed" || !strings.Contains(result.Error, "another target") {
		t.Fatalf("cancellable wrong-target cancel = %#v", result)
	}
}

func TestIrreversibleMasterChangeReceiptExcludesUnactivatedPromotionCandidate(t *testing.T) {
	if irreversibleMasterChangeReceipt(&clusterTransferRecord{Action: "promote", Role: "candidate", TargetHostID: "member-1", Stage: "preflight"}, "member-1") {
		t.Fatal("an unactivated promotion candidate was treated as an activated master-change target")
	}
	if !irreversibleMasterChangeReceipt(&clusterTransferRecord{Action: "promote", Role: "target", TargetHostID: "member-1", Stage: "repoint"}, "member-1") {
		t.Fatal("activated master-change target was not recognized")
	}
}

// Ejecting a member removes it at the next membership generation, tells it to leave, and
// leaves it the master of a new single-host cluster of its own with the same host ID.
func TestClusterEjectReinitializesTheEjectedHost(t *testing.T) {
	lab := newTransferLab(t, 2)
	master, ejected, kept := lab.host("master-1"), lab.host("member-1"), lab.host("member-2")
	writeClusterVMRecord(t, master, labVM("cluster-1", "66666666-6666-4666-8666-666666666666", "member-2"))
	before := peerState(t, master).Membership.Generation

	result := ExecuteClusterTransfer(context.Background(), master, transferCommand("op-eject", "eject", "member-1", "master-1"))
	if result.Status != "succeeded" {
		t.Fatalf("eject = %#v", result)
	}
	lab.requireSingleMaster("after the eject", "master-1")
	membership := peerState(t, master).Membership
	if membership.Generation != before+1 {
		t.Fatalf("membership generation = %d, want %d", membership.Generation, before+1)
	}
	if member, _ := clusterMemberByID(membership, "member-1"); member.Status != "ejected" {
		t.Fatalf("ejected member row = %#v", member)
	}
	if peerState(t, kept).Membership.Generation != before+1 {
		t.Fatal("the remaining member was not re-pointed at the new membership")
	}
	// The ejected host recorded the eject but performs it on the goroutine that owns its
	// Store, exactly as a completed join does.
	if record := peerState(t, ejected).Transfer; record == nil || record.Role != "ejected" || record.Stage != "leave" {
		t.Fatalf("ejected host record = %#v", peerState(t, ejected).Transfer)
	}
	// Its certificate is no longer admitted by the cluster it left: membership pinning, not a
	// revocation list, is what rejects it.
	if status, _ := peerVMRequest(t, ejected, clusterVMRequest{VMID: "66666666-6666-4666-8666-666666666666", Action: "stopped"}); status != http.StatusUnauthorized {
		t.Fatalf("the cluster still admits the ejected host's certificate: %d", status)
	}
	oldCluster := ejected.State.ClusterID
	if !ResumeClusterLeave(context.Background(), ejected) {
		t.Fatal("the ejected host did not re-initialize")
	}
	state := peerState(t, ejected)
	if ejected.State.ClusterID == oldCluster || ejected.State.ClusterID == "" {
		t.Fatalf("the ejected host kept its old cluster ID %q", ejected.State.ClusterID)
	}
	if ejected.State.HostID != "member-1" {
		t.Fatal("the ejected host changed its host ID")
	}
	if state.Membership.MasterHostID != "member-1" || state.Membership.ClusterID != ejected.State.ClusterID || len(state.Membership.Members) != 1 {
		t.Fatalf("the ejected host is not the master of its own new cluster: %#v", state.Membership)
	}
	if state.CAKeyPEM == "" || state.CAPEM == "" {
		t.Fatal("the ejected host has no cluster CA of its own")
	}
	if loaded, err := loadClusterReplica(ejected); err != nil || loaded != nil {
		t.Fatalf("the ejected host kept the old cluster's authority replica: %#v (%v)", loaded, err)
	}
	if vms := clusterVMRecords(t, ejected); len(vms) != 0 {
		t.Fatalf("the ejected host kept the old cluster's VM ownership records: %#v", vms)
	}
}

// An eject is refused while the cluster still expects that host to run or hold something.
func TestClusterEjectRefusesAHostThatStillOwnsSomething(t *testing.T) {
	lab := newTransferLab(t, 1)
	master := lab.host("master-1")
	vmID := "77777777-7777-4777-8777-777777777777"
	writeClusterVMRecord(t, master, labVM("cluster-1", vmID, "member-1"))
	result := ExecuteClusterTransfer(context.Background(), master, transferCommand("op-refuse", "eject", "member-1", "master-1"))
	if result.Status != "failed" || !strings.Contains(result.Error, "still owns cluster VM records") {
		t.Fatalf("eject with a guest = %#v", result)
	}
	lab.requireSingleMaster("after a refused eject", "master-1")
	if record := peerState(t, master).Transfer; record == nil || record.Frozen {
		t.Fatalf("a refused eject left the authority frozen: %#v", record)
	}
}

// A host ejected while it was unreachable does not keep acting as a member when it returns:
// the cluster it followed tells it, over its own pinned connection, that its certificate is no
// longer admitted at a newer membership generation.
func TestEjectedHostLearnsOnReturn(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, ejected := lab.host("master-1"), lab.host("member-1")
	lab.drop("member-1", "!*")
	if result := ExecuteClusterTransfer(context.Background(), master, transferCommand("op-gone", "eject", "member-1", "master-1")); result.Status != "succeeded" {
		t.Fatalf("eject = %#v", result)
	}
	if record := peerState(t, ejected).Transfer; record != nil {
		t.Fatalf("the unreachable host was told anyway: %#v", record)
	}
	lab.drop("member-1", "")
	ConvergeClusterAuthority(context.Background(), ejected, 20*time.Second)
	record := peerState(t, ejected).Transfer
	if record == nil || record.Role != "ejected" || record.Stage != "leave" {
		t.Fatalf("the returning host did not learn it was ejected: %#v", record)
	}
	if !ResumeClusterLeave(context.Background(), ejected) {
		t.Fatal("the returning host did not re-initialize")
	}
	if peerState(t, ejected).Membership.MasterHostID != "member-1" {
		t.Fatal("the returning host is not the master of its own cluster")
	}
}

// A terminal eject receipt is historical after this host has rejoined the cluster. It must not
// hide a later eject that was missed because the master's direct leave notice could not
// reach this host; the authenticated authority probe is the recovery path in that case.
func TestRejoinedHostLearnsLaterMissedEjectDespiteHistoricalTerminalReceipt(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(member)
	if err == nil {
		state.Transfer = &clusterTransferRecord{
			OperationID: "historical-eject", Action: "eject", Role: "ejected", TargetHostID: member.State.HostID,
			Stage: "done", Status: "succeeded", MembershipGeneration: state.Membership.Generation - 1,
		}
		err = saveClusterPeer(member, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	// The stale peer endpoint/missed packet affects the optional direct notice only; the
	// master membership change remains durable and the returning member must learn it later.
	lab.drop("member-1", "!*")
	if result := ExecuteClusterTransfer(context.Background(), master, transferCommand("later-eject", "eject", "member-1", "master-1")); result.Status != "succeeded" {
		t.Fatalf("eject = %#v", result)
	}
	lab.drop("member-1", "")
	ConvergeClusterAuthority(context.Background(), member, 20*time.Second)
	record := peerState(t, member).Transfer
	if record == nil || record.OperationID != "master-1-eject-member-1" || record.Role != "ejected" || record.Stage != "leave" {
		t.Fatalf("later missed eject did not replace historical receipt: %#v", record)
	}
	if !ResumeClusterLeave(context.Background(), member) {
		t.Fatal("member did not re-initialize after the later missed eject")
	}
	if peerState(t, member).Membership.MasterHostID != "member-1" {
		t.Fatal("member was not re-initialized as its own cluster master")
	}
}

func TestClusterTransferCheckPublishesFreshHealthyAfterSuccess(t *testing.T) {
	lab := newTransferLab(t, 1)
	host := lab.host("master-1")
	record := &clusterTransferRecord{OperationID: "transfer-clear", Action: "eject", Role: "source", TargetHostID: "member-1", Stage: "freeze", LastError: "transfer refused"}
	if err := saveClusterTransfer(host, record); err != nil {
		t.Fatal(err)
	}
	failed := ClusterTransferCheck(host)
	if len(failed) != 1 || failed[0].Status != "failed" || failed[0].Freshness != "fresh" {
		t.Fatalf("failed transfer check = %#v", failed)
	}
	record.Stage, record.LastError = "done", ""
	if err := saveClusterTransfer(host, record); err != nil {
		t.Fatal(err)
	}
	cleared := ClusterTransferCheck(host)
	if len(cleared) != 1 || cleared[0].Name != clusterTransferCheck || cleared[0].Status != "healthy" || cleared[0].Freshness != "fresh" || cleared[0].ObservedAt.IsZero() || cleared[0].Error != "" {
		t.Fatalf("successful transfer check = %#v", cleared)
	}
}

func TestClusterTransferCheckPublishesFreshHealthyWhenNoTransferRemains(t *testing.T) {
	lab := newTransferLab(t, 1)
	host := lab.host("master-1")
	if err := saveClusterTransfer(host, &clusterTransferRecord{OperationID: "transfer-old", Action: "promote", Role: "candidate", TargetHostID: "member-1", Stage: "activate"}); err != nil {
		t.Fatal(err)
	}
	if check := ClusterTransferCheck(host); len(check) != 1 || check[0].Status != "unknown" {
		t.Fatalf("active transfer check = %#v", check)
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(host)
	if err == nil {
		state.Transfer = nil
		err = saveClusterPeer(host, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	cleared := ClusterTransferCheck(host)
	if len(cleared) != 1 || cleared[0].Name != clusterTransferCheck || cleared[0].Status != "healthy" || cleared[0].Freshness != "fresh" || cleared[0].ObservedAt.IsZero() || cleared[0].Error != "" {
		t.Fatalf("absent transfer check = %#v", cleared)
	}
}

func TestClusterOperationChecksOmitUnreadablePeerState(t *testing.T) {
	lab := newTransferLab(t, 1)
	host := lab.host("master-1")
	if err := os.WriteFile(clusterStatePath(host), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if check := ClusterTransferCheck(host); check != nil {
		t.Fatalf("unreadable transfer check = %#v", check)
	}
	if check := ClusterPromotionCheck(host); check != nil {
		t.Fatalf("unreadable promotion check = %#v", check)
	}
	if check := ClusterStorageReconcileCheck(host); check != nil {
		t.Fatalf("unreadable storage reconciliation check = %#v", check)
	}
	if checks := ClusterConvergeChecks(host); checks != nil {
		t.Fatalf("unreadable converge checks = %#v", checks)
	}
	if checks := ClusterReplicaChecks(host, time.Minute); checks != nil {
		t.Fatalf("unreadable replica checks = %#v", checks)
	}
}

// A transfer is refused outright when another one is in flight, when the caller is not the
// master, or when the target is not a ready member with a peer endpoint.
func TestClusterTransferRefusals(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	if result := ExecuteClusterTransfer(context.Background(), member, transferCommand("op-x", "master-change", "master-1", "member-1")); result.Status != "failed" || !strings.Contains(result.Error, "only the cluster master") {
		t.Fatalf("a member started a master change: %#v", result)
	}
	if result := ExecuteClusterTransfer(context.Background(), master, transferCommand("op-y", "master-change", "nobody", "master-1")); result.Status != "failed" || !strings.Contains(result.Error, "no such member") {
		t.Fatalf("unknown target = %#v", result)
	}
	setMemberStatus(t, master, "member-1", "pending")
	if result := ExecuteClusterTransfer(context.Background(), master, transferCommand("op-z", "master-change", "member-1", "master-1")); result.Status != "failed" || !strings.Contains(result.Error, "ready member") {
		t.Fatalf("pending target = %#v", result)
	}
	lab.requireSingleMaster("after every refusal", "master-1")
	setMemberStatus(t, master, "member-1", "ready")
	lab.drop("member-1", "!*")
	if result := ExecuteClusterTransfer(context.Background(), master, transferCommand("op-1", "master-change", "member-1", "master-1")); result.Status == "succeeded" {
		t.Fatalf("interrupted transfer = %#v", result)
	}
	if result := ExecuteClusterTransfer(context.Background(), master, transferCommand("op-2", "eject", "member-1", "master-1")); result.Status != "failed" || !strings.Contains(result.Error, "already in progress") {
		t.Fatalf("a second transfer started: %#v", result)
	}
}

// Authority writes attempted concurrently with a freeze are all refused with the one
// retryable sentence, and none of them slips into the frozen authority: the guard is read
// inside the same lock section that would perform the write.
func TestConcurrentAuthorityWritesDuringAFreezeAreRefused(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, target := lab.host("master-1"), lab.host("member-1")
	vmID := "88888888-8888-4888-8888-888888888888"
	writeClusterVMRecord(t, master, labVM("cluster-1", vmID, "member-1"))
	lab.drop("member-1", "!*")
	if result := ExecuteClusterTransfer(context.Background(), master, transferCommand("op-race", "master-change", "member-1", "master-1")); result.Status == "succeeded" {
		t.Fatalf("the transfer completed with an unreachable target: %#v", result)
	}
	lab.requireNoWriter("while frozen")

	var wg sync.WaitGroup
	refusals := make(chan string, 24)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, body := peerVMRequest(t, target, clusterVMRequest{VMID: vmID, Action: "start"})
			refusals <- fmt.Sprintf("%d:%s", status, strings.TrimSpace(body))
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := CreateClusterJoinInvitation(master, lab.origin["master-1"], "member-9")
			refusals <- fmt.Sprintf("invite:%v", err)
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			refusals <- fmt.Sprintf("registry:%v", clusterRegistryCommandWritable(master, protocol.Command{Kind: "network-register"}))
		}()
	}
	wg.Wait()
	close(refusals)
	for refusal := range refusals {
		if !strings.Contains(refusal, clusterAuthorityFrozenRefusal) {
			t.Fatalf("an authority write was not refused with the retryable sentence: %s", refusal)
		}
	}
	// The frozen authority is unchanged: no epoch moved, no member was admitted.
	record := clusterVMRecords(t, master)[vmID]
	if record.Epoch != 7 || record.State != "stopped" {
		t.Fatalf("a frozen cluster changed a VM record: %#v", record)
	}
	membership := peerState(t, master).Membership
	if len(membership.Members) != 2 {
		t.Fatalf("a frozen cluster admitted a member: %#v", membership.Members)
	}
	lab.requireNoWriter("after every refused write")
	lab.drop("member-1", "")
	AdvanceClusterAuthorityTransfer(context.Background(), master, 20*time.Second)
	AdvanceClusterAuthorityTransfer(context.Background(), target, 20*time.Second)
	lab.requireSingleMaster("after the freeze was lifted by completing the transfer", "member-1")
}

// The membership write makes eject irreversible. Refuse cancellation so the next tick
// still tells the ejected host to leave and updates the remaining members.
func TestClusterEjectCannotBeCancelledOnceTheMembershipIsWritten(t *testing.T) {
	lab := newTransferLab(t, 2)
	master, ejected, kept := lab.host("master-1"), lab.host("member-1"), lab.host("member-2")
	before := peerState(t, master).Membership.Generation

	// The remaining member is unreachable, so the eject stalls at the re-point with the
	// membership removal already written at the next generation.
	lab.drop("member-2", "!*")
	if result := ExecuteClusterTransfer(context.Background(), master, transferCommand("op-eject-cancel", "eject", "member-1", "master-1")); result.Status == "succeeded" {
		t.Fatalf("interrupted eject = %#v", result)
	}
	if generation := peerState(t, master).Membership.Generation; generation != before+1 {
		t.Fatalf("membership generation = %d, want %d", generation, before+1)
	}
	if record := peerState(t, master).Transfer; record == nil || record.Stage != "repoint" {
		t.Fatalf("eject record = %#v", record)
	}

	result := ExecuteClusterTransfer(context.Background(), master, transferCommand("op-eject-cancel", "transfer-cancel", "member-1", "master-1"))
	if !strings.Contains(result.Error, "can only go forward") {
		t.Fatalf("cancel after the membership removal = %#v", result)
	}
	// Nothing the cancel touched: the eject is still in progress and the membership still
	// excludes the ejected host, so the cluster is not left with an aborted record and a
	// removed member at once.
	record := peerState(t, master).Transfer
	if record == nil || record.Stage != "repoint" {
		t.Fatalf("the cancel changed a durable eject: %#v", record)
	}
	if member, _ := clusterMemberByID(peerState(t, master).Membership, "member-1"); member.Status != "ejected" {
		t.Fatalf("membership row after the cancel = %#v", member)
	}
	lab.requireSingleMaster("after the refused cancel", "master-1")

	lab.drop("member-2", "")
	AdvanceClusterAuthorityTransfer(context.Background(), master, 20*time.Second)
	if record = peerState(t, master).Transfer; record == nil || record.Stage != "done" {
		t.Fatalf("the eject did not complete on the next tick: %#v", record)
	}
	lab.requireSingleMaster("after the eject completed", "master-1")
	if peerState(t, kept).Membership.Generation != before+1 {
		t.Fatal("the remaining member was not re-pointed at the new membership")
	}
	if record = peerState(t, ejected).Transfer; record == nil || record.Role != "ejected" || record.Stage != "leave" {
		t.Fatalf("the ejected host was not told to leave: %#v", record)
	}
}

// Cancellability is one predicate, reported on the wire and enforced by the cancel itself,
// so no caller has to infer it from stage names and the two can never disagree.
func TestClusterTransferCancellableMatchesTheCancelAtEveryStage(t *testing.T) {
	lab := newTransferLab(t, 1)
	master := lab.host("master-1")
	cases := []struct {
		name        string
		record      clusterTransferRecord
		cancellable bool
	}{
		{"master-change freeze", clusterTransferRecord{Action: "promote", Role: "source", Stage: "freeze", Frozen: true}, true},
		{"master-change replicate", clusterTransferRecord{Action: "promote", Role: "source", Stage: "replicate", Frozen: true}, true},
		{"master-change activate", clusterTransferRecord{Action: "promote", Role: "source", Stage: "activate", Frozen: true}, true},
		{"master-change handed off", clusterTransferRecord{Action: "promote", Role: "source", Stage: "activate", Frozen: true, HandedOff: true}, true},
		{"master-change done", clusterTransferRecord{Action: "promote", Role: "source", Stage: "done"}, false},
		{"master-change aborted", clusterTransferRecord{Action: "promote", Role: "source", Stage: "aborted"}, false},
		{"eject freeze", clusterTransferRecord{Action: "eject", Role: "source", Stage: "freeze", Frozen: true}, true},
		{"eject remove", clusterTransferRecord{Action: "eject", Role: "source", Stage: "remove", Frozen: true}, true},
		{"eject repoint", clusterTransferRecord{Action: "eject", Role: "source", Stage: "repoint"}, false},
		{"eject leave", clusterTransferRecord{Action: "eject", Role: "source", Stage: "leave"}, false},
		{"eject done", clusterTransferRecord{Action: "eject", Role: "source", Stage: "done"}, false},
		{"promotion preflight", clusterTransferRecord{Action: "promote", Role: "candidate", Stage: "preflight"}, false},
		{"promotion activate", clusterTransferRecord{Action: "promote", Role: "candidate", Stage: "activate"}, false},
		{"promotion repoint", clusterTransferRecord{Action: "promote", Role: "candidate", Stage: "repoint"}, false},
	}
	for _, c := range cases {
		record := c.record
		record.OperationID, record.TargetHostID = "op-"+c.name, "member-1"
		status := clusterTransferStatus(&record)
		if status.Cancellable != c.cancellable {
			t.Fatalf("%s: reported cancellable = %v, want %v", c.name, status.Cancellable, c.cancellable)
		}
		// The irreversible step is reported too, so a caller reads it instead of inferring
		// it from the stage or from a refusal sentence.
		if status.HandedOff != c.record.HandedOff {
			t.Fatalf("%s: reported handed_off = %v, want %v", c.name, status.HandedOff, c.record.HandedOff)
		}
		if err := saveClusterTransfer(master, &record); err != nil {
			t.Fatal(err)
		}
		_, err := cancelClusterTransfer(context.Background(), master, record.OperationID, "member-1", nil)
		if (err == nil) != c.cancellable {
			t.Fatalf("%s: cancel error = %v, reported cancellable = %v", c.name, err, c.cancellable)
		}
		if err != nil && !c.record.HandedOff && !clusterTransferTerminal(c.record.Stage) && !strings.Contains(err.Error(), "can only go forward") {
			t.Fatalf("%s: cancel refusal = %v", c.name, err)
		}
	}
}

// If the peer-state write that completes activation fails after VM adoption, the target
// must not remain half-adopted without the master role.
func TestAdoptClusterAuthorityRollsBackVMsWhenPeerSaveFails(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, target := lab.host("master-1"), lab.host("member-1")
	localID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	replicatedID := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	writeClusterVMRecord(t, target, labVM("cluster-1", localID, "member-1"))
	writeClusterVMRecord(t, master, labVM("cluster-1", replicatedID, "member-1"))
	pushReplicas(t, master)
	replica := storedReplica(t, target)
	record := &clusterTransferRecord{
		OperationID: "op-adopt-rollback", Action: "promote", Role: "target",
		TargetHostID: "member-1", Stage: "activate", AuthorityGeneration: replica.Replica.Generation,
	}
	state := peerState(t, target)
	state.Transfer = record
	if err := saveClusterPeer(target, state); err != nil {
		t.Fatal(err)
	}
	reachedCommit := false
	clusterTransferFailSavePeerAfterVMAdopt = func() error {
		reachedCommit = true
		return errors.New("test injected save failure")
	}
	t.Cleanup(func() { clusterTransferFailSavePeerAfterVMAdopt = nil })
	if _, err := adoptClusterAuthorityFromReplica(context.Background(), target, replica.Replica, record); err == nil {
		t.Fatal("activation should fail when the peer-state write fails")
	}
	if !reachedCommit {
		t.Fatal("activation did not reach the injected durable-write failure")
	}
	after := clusterVMRecords(t, target)
	if _, ok := after[localID]; !ok {
		t.Fatal("the pre-adopt VM record was not restored")
	}
	if _, ok := after[replicatedID]; ok {
		t.Fatal("the adopted VM record was not rolled back")
	}
	if peerState(t, target).Membership.MasterHostID != "master-1" {
		t.Fatal("the target recorded itself master without a durable peer write")
	}
}

// After the hand-off is durable, a failed activation must say authority was handed off and
// name the only recovery paths: wait for the target, or cancel or resume after a lost target.
func TestHandedOffActivateFailureNamesRecovery(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, target := lab.host("master-1"), lab.host("member-1")
	pushReplicas(t, master)
	lab.drop(target.State.HostID, "!"+clusterTransferPath)
	result := ExecuteClusterTransfer(context.Background(), master, transferCommand("op-activate-msg", "master-change", "member-1", "master-1"))
	if result.Status == "succeeded" {
		t.Fatalf("activation refused = %#v", result)
	}
	record := peerState(t, master).Transfer
	if record == nil || !record.HandedOff {
		t.Fatalf("hand-off record = %#v", record)
	}
	if record.LastError == "" || !strings.Contains(record.LastError, "handed to member-1") || !strings.Contains(record.LastError, "wait") || !strings.Contains(record.LastError, "do not power off") {
		t.Fatalf("handed-off activation error = %q", record.LastError)
	}
}

// TestNextClusterMembershipKeepsJoinTimes: the Controller reports a member's observed_at as
// when it joined, which holds only while a master change or eject leaves it alone.
func TestNextClusterMembershipKeepsJoinTimes(t *testing.T) {
	joined := time.Date(2026, 9, 1, 10, 30, 0, 0, time.UTC)
	current := protocol.ClusterMembership{ClusterID: "cluster-a", MasterHostID: "a", Generation: 4, Members: []protocol.ClusterMember{
		{HostID: "a", Status: "ready", ObservedAt: joined}, {HostID: "b", Status: "ready", ObservedAt: joined.Add(time.Hour)}}}
	next := nextClusterMembership(current, "b", "a")
	if !next.Members[0].ObservedAt.Equal(joined) || !next.Members[1].ObservedAt.Equal(joined.Add(time.Hour)) {
		t.Fatalf("join times moved: %+v", next.Members)
	}
}

func TestAuthorityFreezeRefusesUnresolvedResourceRemoval(t *testing.T) {
	lab := newTransferLab(t, 1)
	master := lab.host("master-1")
	if err := saveClusterStorage(master, clusterStorageState{
		Access:    map[string]map[string]protocol.ClusterStorageAccess{},
		Mutations: map[string]string{clusterResourceMutationKey("network", "vlan-1"): "remove-vlan-1"},
	}); err != nil {
		t.Fatal(err)
	}
	record := &clusterTransferRecord{OperationID: "op-freeze-resource", Action: "promote", Role: "source", TargetHostID: "member-1"}
	if err := freezeClusterAuthority(master, record); err == nil || !strings.Contains(err.Error(), "cluster resource removal has not finished") {
		t.Fatalf("authority freeze with unresolved resource removal = %v", err)
	}
	if record.Frozen || peerState(t, master).Transfer != nil {
		t.Fatalf("unresolved removal partially froze authority: record=%#v peer=%#v", record, peerState(t, master).Transfer)
	}
}

func TestAuthorityFreezeRefusesUnresolvedBackup(t *testing.T) {
	for _, state := range []string{"run", "receipt", "journal"} {
		t.Run(state, func(t *testing.T) {
			lab := newTransferLab(t, 1)
			master := lab.host("master-1")
			now := time.Now().UTC()
			switch state {
			case "run":
				if err := saveClusterBackupRun(master, protocol.BackupRun{OperationID: "pending-backup", Kind: protocol.BackupKindBackupNow,
					ClusterID: master.State.ClusterID, RepositoryID: "repo-1", Stage: "reserved", Status: "pending", CreatedAt: now}); err != nil {
					t.Fatal(err)
				}
			case "receipt":
				if err := saveClusterBackupMetadataReceipt(master, protocol.BackupMetadataReceipt{OperationID: "pending-receipt",
					Kind: "backup-policy-upsert", IntentSHA256: strings.Repeat("a", 64), Status: "pending", ObservedAt: now}); err != nil {
					t.Fatal(err)
				}
			case "journal":
				master.State.Journal["pending-restore"] = JournalEntry{Command: &protocol.Command{OperationID: "pending-restore", Kind: protocol.BackupKindRestoreNew}, Status: "pending"}
			}
			record := &clusterTransferRecord{OperationID: "op-freeze-backup", Action: "promote", Role: "source", TargetHostID: "member-1"}
			if err := freezeClusterAuthority(master, record); err == nil || !strings.Contains(err.Error(), "backup or restore") {
				t.Fatalf("authority freeze with %s = %v", state, err)
			}
			if record.Frozen || peerState(t, master).Transfer != nil {
				t.Fatalf("unresolved backup partially froze authority: record=%#v peer=%#v", record, peerState(t, master).Transfer)
			}
		})
	}
}

func TestClusterTransferRefusesPendingBackupBeforeFreeze(t *testing.T) {
	lab := newTransferLab(t, 1)
	master := lab.host("master-1")
	if err := saveClusterBackupRun(master, protocol.BackupRun{OperationID: "pending-backup", Kind: protocol.BackupKindBackupNow,
		ClusterID: master.State.ClusterID, RepositoryID: "repo-1", Stage: "reserved", Status: "pending", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	result := ExecuteClusterTransfer(context.Background(), master, transferCommand("change-with-backup", "master-change", "member-1", "master-1"))
	if result.Status != "failed" || !strings.Contains(result.Error, "backup or restore") {
		t.Fatalf("pending backup transfer result = %+v", result)
	}
	if peerState(t, master).Transfer != nil {
		t.Fatal("refused transfer froze cluster authority")
	}
}

func TestInheritedPendingBackupNeedsAttentionAndKeepsPointInUse(t *testing.T) {
	s := seedBackupMaster(t)
	now := time.Now().UTC()
	authority := &protocol.ClusterBackupAuthority{
		History: []protocol.BackupRun{{OperationID: "pending-restore", Kind: protocol.BackupKindRestoreNew,
			ClusterID: s.State.ClusterID, RepositoryID: "repo-1", RecoveryPointID: "point-1", NewVMID: "11111111-1111-4111-8111-111111111111",
			Stage: "reserved", Status: "pending", CreatedAt: now}},
		MetadataReceipts: []protocol.BackupMetadataReceipt{{OperationID: "pending-metadata", Kind: "backup-protect",
			IntentSHA256: strings.Repeat("a", 64), Status: "pending", ObservedAt: now}},
	}
	root, _, release, err := stageClusterBackupAuthorityActivation(s, authority, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	peer := peerState(t, s)
	peer.BackupActiveRoot = root
	if err := saveClusterPeer(s, peer); err != nil {
		t.Fatal(err)
	}
	run, err := loadClusterBackupRun(s, "pending-restore")
	if err != nil || run.Status != "needs_attention" || run.Stage != "reserved" {
		t.Fatalf("inherited run = %+v, %v", run, err)
	}
	receipt, err := loadClusterBackupMetadataReceipt(s, "pending-metadata")
	if err != nil || receipt.Status != "needs_attention" {
		t.Fatalf("inherited metadata receipt = %+v, %v", receipt, err)
	}
	pins := s.pointsInUse()
	if !pins["point-1"] {
		t.Fatalf("inherited restore no longer holds its point: %+v", pins)
	}
	if authority.History[0].Status != "pending" || authority.MetadataReceipts[0].Status != "pending" {
		t.Fatal("signed source authority was changed")
	}
	if err := unsettledBackupTransferRefusal(s, "promote", "member-1"); err != nil {
		t.Fatalf("retained uncertain history blocked a later planned transfer: %v", err)
	}
}

func TestResourceRemovalMarkerIsAdoptedFromAuthorityReplica(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	marker := protocol.ClusterResourceMutation{Resource: "media", ResourceID: "iso-1", OperationID: "remove-iso-1"}
	mutations := []protocol.ClusterResourceMutation{marker}
	if rollback, err := adoptClusterResourceMutations(member, mutations); err != nil {
		t.Fatal(err)
	} else {
		state, err := loadClusterStorage(member)
		if err != nil || state.Mutations[clusterResourceMutationKey(marker.Resource, marker.ResourceID)] != marker.OperationID {
			t.Fatalf("replicated resource mutation was not adopted: %#v (%v)", state.Mutations, err)
		}
		rollback()
	}
	state, err := loadClusterStorage(member)
	if err != nil || clusterResourceMutationPending(state) {
		t.Fatalf("failed authority activation rollback retained an uncommitted mutation: %#v (%v)", state.Mutations, err)
	}

	// The current master also refuses ejection while any durable marker is present.
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	target, ok := clusterMemberByID(membership, "member-1")
	if !ok {
		t.Fatal("member missing from fixture")
	}
	owners, err := loadClusterVMs(master)
	if err != nil {
		t.Fatal(err)
	}
	owners.Inventory[target.HostID] = clusterVMInventory{HostID: target.HostID, Generation: membership.Generation}
	if err := saveClusterVMs(master, owners); err != nil {
		t.Fatal(err)
	}
	if err := saveClusterStorage(master, clusterStorageState{
		Access:    map[string]map[string]protocol.ClusterStorageAccess{},
		Mutations: map[string]string{clusterResourceMutationKey(marker.Resource, marker.ResourceID): marker.OperationID},
	}); err != nil {
		t.Fatal(err)
	}
	if err := clusterEjectRefusal(master, membership, target, "eject-1"); err == nil || !strings.Contains(err.Error(), "cluster resource removal has not finished") {
		t.Fatalf("ejection with unresolved resource removal = %v", err)
	}
}

func TestCleanupEjectedClusterImportsAbortsPendingMoveCopy(t *testing.T) {
	stubDiskTransferHost(t)
	bin := t.TempDir()
	script := "#!/bin/sh\nshift 2\ncase \"$1\" in\n list) exit 0 ;;\n domstate) echo 'error: failed to get domain' >&2; exit 1 ;;\nesac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	localRoot := t.TempDir()
	journal := filepath.Join(member.dir, vmhost.JournalDir)
	if err := os.MkdirAll(journal, 0700); err != nil {
		t.Fatal(err)
	}
	writeManagedJournal(t, journal, "storage-local", protocol.Command{
		OperationID: "storage-local", Kind: "storage-register",
		Storage: &protocol.StorageRegistration{ID: "local-t1", ClusterID: member.State.ClusterID, HostID: member.State.HostID, Name: "Local", Path: localRoot},
	})

	const vmID = "7f1c2e3a-4b5d-4e6f-8a9b-1c2d3e4f5a6b"
	opID := "move-copy-eject-1"
	transferID := clusterVMCopyTransferID(opID)
	diskPath := filepath.Join(localRoot, "nex/vms", "guest-"+vmID, "disk-0.qcow2")
	if _, err := createDiskTransferReservation(member, diskTransferReservation{
		TransferID: transferID,
		Files:      []diskTransferFile{{Index: 0, Source: "/src/disk-0.qcow2", Target: diskPath, Size: 64, Format: "raw"}},
		ExpiresAt:  diskTransferNow().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	// Leave must preserve the reservation once the member owns the VM after cutover.
	const ownedVMID = "8a2d3f4b-5c6e-4f7a-9b0c-2d3e4f5a6b7c"
	ownedTransferID := clusterVMCopyTransferID("move-already-owned")
	ownedDiskPath := filepath.Join(localRoot, "nex/vms", "guest-"+ownedVMID, "disk-0.qcow2")
	if _, err := createDiskTransferReservation(member, diskTransferReservation{
		TransferID: ownedTransferID,
		Files:      []diskTransferFile{{Index: 0, Source: "/src/owned.qcow2", Target: ownedDiskPath, Size: 64, Format: "raw"}},
		ExpiresAt:  diskTransferNow().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	next := protocol.VMCreateSpec{
		ID: vmID, ClusterID: master.State.ClusterID, HostID: member.State.HostID, Name: "guest", Revision: 2,
		CPU: protocol.VMCPU{Count: 1, Sockets: 1, Cores: 1, Threads: 1}, Memory: protocol.VMMemory{Mode: "fixed", SizeMiB: 512},
		Disks: []protocol.VMDisk{{Name: "disk0", StorageID: "local-t1", SizeGiB: 1}},
	}
	sourceSpec := next
	sourceSpec.HostID, sourceSpec.Revision = master.State.HostID, 1
	ownedSpec := next
	ownedSpec.ID = ownedVMID
	writeClusterVMRecord(t, master, clusterVMRecord{
		VMID: vmID, ClusterID: master.State.ClusterID, HostID: master.State.HostID, Epoch: 1, State: "stopped", Spec: sourceSpec,
		PendingMigration: &clusterVMPendingMigration{
			OperationID: opID, SourceHostID: master.State.HostID, TargetHostID: member.State.HostID,
			Stage: clusterVMMigrateAbortTarget, Next: next,
			Copy: &clusterVMCopy{
				TransferID: transferID,
				Disks:      []clusterVMCopyDisk{{Index: 0, SourceStorageID: "local-src", TargetStorageID: "local-t1", TargetChain: []string{diskPath}}},
			},
		},
	})
	writeClusterVMRecord(t, master, clusterVMRecord{
		VMID: ownedVMID, ClusterID: master.State.ClusterID, HostID: member.State.HostID, Epoch: 2, State: "stopped", Spec: ownedSpec,
		PendingMigration: &clusterVMPendingMigration{
			OperationID: "move-already-owned", SourceHostID: master.State.HostID, TargetHostID: member.State.HostID,
			Stage: clusterVMMigrateReleaseSource, Next: ownedSpec,
			Copy: &clusterVMCopy{TransferID: ownedTransferID},
		},
	})
	if err := PushClusterAuthorityReplicas(context.Background(), master, 5*time.Second); err != nil {
		t.Fatal(err)
	}

	engine := vmhost.NewManaged(journal)
	// First: a removal failure must block leave cleanup and keep the replica + reservation intact.
	origRemove := diskTransferRemoveOwned
	setAgentSeam(t, &diskTransferRemoveOwned, func(context.Context, vmhost.OwnedArtifact) error { return errors.New("disk I/O error") })
	if err := cleanupEjectedClusterImports(context.Background(), member, engine); err == nil || !strings.Contains(err.Error(), "disk I/O error") {
		t.Fatalf("failed copy abort did not block leave cleanup: %v", err)
	}
	if _, err := loadDiskTransferReservation(member, transferID); err != nil {
		t.Fatalf("failed cleanup deleted the reservation: %v", err)
	}

	// Once removal succeeds, leave cleanup removes the pending move's reservation and copied files,
	// while leaving the cutover-owned VM's transfer untouched.
	diskTransferRemoveOwned = origRemove
	if err := cleanupEjectedClusterImports(context.Background(), member, engine); err != nil {
		t.Fatalf("cleanupEjectedClusterImports failed: %v", err)
	}
	if _, err := loadDiskTransferReservation(member, transferID); !errors.Is(err, errDiskTransferUnknown) {
		t.Fatalf("pending move reservation remained after leave cleanup: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(diskPath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pending move target folder remained after leave cleanup: %v", err)
	}
	if _, err := loadDiskTransferReservation(member, ownedTransferID); err != nil {
		t.Fatalf("leave cleanup aborted a release-source transfer owned by this host: %v", err)
	}
}

func TestClusterEjectRefusesOwnedVMAtReleaseSourceAndSkipsFinishedStaleTargetDefined(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	target, ok := clusterMemberByID(membership, member.State.HostID)
	if !ok {
		t.Fatal("member missing from membership")
	}
	vmID := "11111111-2222-4333-8444-555555555566"
	spec := protocol.VMCreateSpec{
		ID: vmID, ClusterID: master.State.ClusterID, HostID: member.State.HostID, Name: "local-guest", Revision: 2,
		CPU: protocol.VMCPU{Count: 1, Sockets: 1, Cores: 1, Threads: 1}, Memory: protocol.VMMemory{Mode: "fixed", SizeMiB: 512},
		Disks: []protocol.VMDisk{{Name: "disk0", StorageID: "local-t1", SizeGiB: 1}},
	}
	vmState := clusterVMState{
		VMs: map[string]clusterVMRecord{
			vmID: {
				VMID: vmID, ClusterID: master.State.ClusterID, HostID: member.State.HostID, Epoch: 2, State: "stopped", Spec: spec,
				PendingMigration: &clusterVMPendingMigration{
					OperationID: "move-release", SourceHostID: master.State.HostID, TargetHostID: member.State.HostID,
					Stage: clusterVMMigrateReleaseSource, Next: spec,
				},
			},
		},
		Inventory: map[string]clusterVMInventory{
			member.State.HostID: {HostID: member.State.HostID, Generation: membership.Generation, VMs: []protocol.VMCreateSpec{spec}},
		},
	}
	if err := clusterEjectOwnerRefusal(vmState, membership, target, false); err == nil || !strings.Contains(err.Error(), vmID) {
		t.Fatalf("expected eject refusal for owned VM at release-source, got %v", err)
	}

	// A stale target-defined replica on the ejected host after disk-finish already deleted the
	// transfer reservation must not abort the local VM that cut over to this host.
	aborted := false
	origNative := clusterVMMigrateNative
	clusterVMMigrateNative = abortSpyMigrateNative{clusterVMMigrateHost: origNative, onAbort: func(clusterVMMigrateStep) { aborted = true }}
	t.Cleanup(func() { clusterVMMigrateNative = origNative })

	sourceSpec := spec
	sourceSpec.HostID, sourceSpec.Revision = master.State.HostID, 1
	writeClusterVMRecord(t, master, clusterVMRecord{
		VMID: vmID, ClusterID: master.State.ClusterID, HostID: master.State.HostID, Epoch: 1, State: "stopped", Spec: sourceSpec,
		PendingMigration: &clusterVMPendingMigration{
			OperationID: "move-stale-defined", SourceHostID: master.State.HostID, TargetHostID: member.State.HostID,
			Stage: clusterVMMigrateTargetDefined, Next: spec,
			Copy: &clusterVMCopy{TransferID: "xfer-already-finished-1"},
		},
	})
	if err := PushClusterAuthorityReplicas(context.Background(), master, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	engine := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir))
	if err := cleanupEjectedClusterImports(context.Background(), member, engine); err != nil {
		t.Fatalf("cleanupEjectedClusterImports failed: %v", err)
	}
	if aborted {
		t.Fatal("leave cleanup aborted a local VM from a stale target-defined replica after disk-finish")
	}
}

type abortSpyMigrateNative struct {
	clusterVMMigrateHost
	onAbort func(clusterVMMigrateStep)
}

func (a abortSpyMigrateNative) abort(ctx context.Context, s *Store, step clusterVMMigrateStep) error {
	if a.onAbort != nil {
		a.onAbort(step)
	}
	return a.clusterVMMigrateHost.abort(ctx, s, step)
}

func usbAuthorityLab(t *testing.T) *transferLab {
	t.Helper()
	lab := promotionLab(t, 1)
	serveMemberPeer(t, lab.host("master-1"), lab.host("member-1"))
	return lab
}

func writeUSBAuthorityRecord(t *testing.T, master *Store, pending bool) clusterVMRecord {
	t.Helper()
	record := labVM("cluster-1", "11111111-1111-4111-8111-111111111111", "member-1")
	spec := record.Spec
	spec.USBDevices = []protocol.VMUSBDevice{{ID: "radio", Name: "Radio", Device: &protocol.USBDeviceSelector{VendorID: "1234", ProductID: "abcd"}}}
	if pending {
		spec.Revision++
		if err := reserveClusterVMUpdate(&record, record.HostID, "usb-update", spec); err != nil {
			t.Fatal(err)
		}
	} else {
		record.Spec = spec
	}
	writeClusterVMRecord(t, master, record)
	return record
}

func TestUSBTransferPreservesAuthority(t *testing.T) {
	for _, pending := range []bool{false, true} {
		lab := usbAuthorityLab(t)
		vm := writeUSBAuthorityRecord(t, lab.host("master-1"), pending)
		result := ExecuteClusterTransfer(context.Background(), lab.host("master-1"), transferCommand("usb-transfer", "master-change", "member-1", "master-1"))
		if result.Status != "succeeded" {
			t.Fatalf("authority transfer with pending=%v = %#v", pending, result)
		}
		lab.requireSingleMaster("after authority transfer", "member-1")
		adopted := clusterVMRecords(t, lab.host("member-1"))[vm.VMID]
		if !reflect.DeepEqual(adopted.Spec, vm.Spec) || !reflect.DeepEqual(adopted.PendingUpdate, vm.PendingUpdate) {
			t.Fatalf("pending=%v: transfer did not preserve USB authority", pending)
		}
	}
}

// The master's recovery job is not replicated, so a planned master change while it runs would
// strand it. The change is refused before any transfer record exists, and goes ahead once the
// recovery has finished.
func TestClusterMasterChangeRefusedWhileRecoveryRuns(t *testing.T) {
	lab := newTransferLab(t, 1)
	master := lab.host("master-1")
	job := protocol.RecoveryJob{ID: "job-1", ClusterID: "cluster-1", State: protocol.RecoveryJobRunning, Plan: protocol.RecoveryPlan{VMs: []protocol.RecoveryVMChoice{{VMID: "vm-1"}}},
		VMs: []protocol.RecoveryJobVM{{VMID: "vm-1", Name: "vm-1", Stage: protocol.RecoveryStagePending}}, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if err := saveClusterRecovery(master, &job); err != nil {
		t.Fatal(err)
	}
	result := ExecuteClusterTransfer(context.Background(), master, transferCommand("op-recovering", "master-change", "member-1", "master-1"))
	if result.Status != "failed" || !strings.Contains(result.Error, "recovery is still running") || !strings.Contains(result.Error, "cancel its VMs that have not begun") {
		t.Fatalf("master change during recovery = %#v", result)
	}
	if record := peerState(t, master).Transfer; record != nil {
		t.Fatalf("a refused master change left a transfer record: %#v", record)
	}
	lab.requireSingleMaster("after the refusal", "master-1")
	job.State = protocol.RecoveryJobFinished
	if err := saveClusterRecovery(master, &job); err != nil {
		t.Fatal(err)
	}
	if result = ExecuteClusterTransfer(context.Background(), master, transferCommand("op-after", "master-change", "member-1", "master-1")); result.Status != "succeeded" {
		t.Fatalf("master change after recovery = %#v", result)
	}
}

// A master change can freeze the authority while a recovery start is still in its preflight. The
// start must then be refused, not save a job the new master would never finish.
func TestClusterRecoveryStartRefusedWhenAuthorityFreezesDuringPreflight(t *testing.T) {
	l := newRecoveryWorkflowLab(t)
	l.stage(recoveryManifestVM(manifestVMA, "delta"))
	probing, release := make(chan struct{}), make(chan struct{})
	answers := clusterRecoveryHostAnswers
	var once sync.Once
	clusterRecoveryHostAnswers = func(ctx context.Context, host string) (bool, error) {
		once.Do(func() { close(probing) })
		<-release
		return answers(ctx, host)
	}
	done := make(chan protocol.Result)
	go func() { done <- l.recover("job-1", recoveryRequest(recoveryPlan(false, manifestVMA), "delta")) }()
	<-probing
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(l.s)
	if err == nil {
		state.Transfer = &clusterTransferRecord{OperationID: "op-freeze", Action: "promote", Role: "source", Stage: "freeze", Status: "pending", Frozen: true}
		err = saveClusterPeer(l.s, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	close(release)
	if result := <-done; result.Status != "failed" || !strings.Contains(result.Error, clusterAuthorityFrozenRefusal) {
		t.Fatalf("recovery started across a freeze = %+v", result)
	}
	if job, err := LoadClusterRecovery(l.s); err != nil || job != nil {
		t.Fatalf("a refused recovery left a job: %+v, %v", job, err)
	}
}

// After handoff, blocking source writes prevents a second writer but can leave a two-host
// cluster without a master if the target dies before repoint. Recovery requires operator
// confirmation of power-off, which Core rejects while the target is visibly running.

// handedOffLab drives a master change until the source has durably handed its authority over
// and the target is unreachable. interrupt selects which interleaving: "transfer" lets the
// target handle the activation and loses the reply, "!transfer" refuses the request before the
// handler runs, so the target never activated at all. Both look identical to the source.
func handedOffLab(t *testing.T, interrupt string) (*transferLab, *Store, *Store) {
	t.Helper()
	lab := promotionLab(t, 1)
	master, target := lab.host("master-1"), lab.host("member-1")
	pushReplicas(t, master)
	lab.drop("member-1", interrupt)
	ExecuteClusterTransfer(context.Background(), master, transferCommand("op-lost", "master-change", "member-1", "master-1"))
	record, err := loadClusterTransfer(master)
	if err != nil || record == nil || !record.HandedOff {
		t.Fatalf("the source did not hand its authority over: %#v (%v)", record, err)
	}
	// The target is destroyed: it answers nothing, ever again.
	lab.powerOff("member-1")
	return lab, master, target
}

func cancelCommand(operationID, master, target string, fenceHosts []string) protocol.Command {
	command := transferCommand(operationID, "transfer-cancel", target, master)
	command.Cluster.FenceConfirmed = len(fenceHosts) != 0
	command.Cluster.FenceHostIDs = fenceHosts
	return command
}

// Without the operator's confirmation, the source stays handed-off: an unanswered RPC is not
// evidence that the target never activated.
func TestHandedOffMasterWithoutAConfirmationStaysHandedOff(t *testing.T) {
	lab, master, _ := handedOffLab(t, "transfer")
	result := ExecuteClusterTransfer(context.Background(), master, cancelCommand("op-lost", "master-1", "member-1", nil))
	if result.Status == "succeeded" || !strings.Contains(result.Error, "confirm powering off member-1") {
		t.Fatalf("a cancel succeeded with no confirmation about the target: %#v", result)
	}
	if err := requireClusterAuthorityWritable(master); err == nil {
		t.Fatal("the source resumed writing authority with no confirmation")
	}
	lab.requireNoWriter("a handed-off source with no confirmation")
}

// After confirmed power-off, resume above any generation the target could have issued,
// whether or not it activated.
func TestHandedOffMasterResumesOnAConfirmedPowerOffOfTheTarget(t *testing.T) {
	for _, interrupt := range []string{"transfer", "!transfer"} {
		name := "target activated then died"
		if strings.HasPrefix(interrupt, "!") {
			name = "target never activated"
		}
		t.Run(name, func(t *testing.T) {
			lab, master, target := handedOffLab(t, interrupt)
			activated := peerState(t, target).Membership.MasterHostID == "member-1"
			if strings.HasPrefix(interrupt, "!") == activated {
				t.Fatalf("the interleaving did not produce the intended case: activated=%v", activated)
			}
			result := ExecuteClusterTransfer(context.Background(), master, cancelCommand("op-lost", "master-1", "member-1", []string{"member-1"}))
			if result.Status != "succeeded" || !strings.Contains(result.Error, "this host is the cluster master again") {
				t.Fatalf("the confirmed cancel = %#v", result)
			}
			lab.requireSingleMaster("after the confirmed resume", "master-1")

			// Whatever the target minted is superseded: it comes back, finds a higher
			// authority naming another master, and takes the superseded path.
			// An activated target first finishes its own re-point, so it learns it was superseded
			// on a later probe tick, which runs both passes in this order.
			lab.powerOn("member-1")
			for pass := 0; pass < 3; pass++ {
				ReconcileClusterRestriction(context.Background(), target, 5*time.Second)
				AdvanceClusterAuthorityTransfer(context.Background(), target, 5*time.Second)
			}
			lab.requireSingleMaster("after the target reconciles", "master-1")
			if peerState(t, target).Membership.MasterHostID != "master-1" {
				t.Fatalf("the returning target follows %q", peerState(t, target).Membership.MasterHostID)
			}
			if activated && requireClusterStartPath(target) == nil {
				// A target that took the authority and then died must come back
				// restricted; one that never took it was only ever a member.
				t.Fatal("the returning target started guests before reconciling")
			}
			// And the resumed master is a working master again.
			if err := requireClusterAuthorityWritable(master); err != nil {
				t.Fatalf("the resumed master still refuses authority writes: %v", err)
			}
			if err := PushClusterAuthorityReplicas(context.Background(), master, time.Minute); err != nil {
				t.Fatalf("the resumed master could not replicate: %v", err)
			}
		})
	}
}

// The confirmation must name exactly the target, and Core refuses it whenever it can see the
// target still running: a live or unreadable storage lease.
func TestConfirmedCancelRefusesWhatContradictsThePowerOff(t *testing.T) {
	cases := []struct {
		name  string
		hosts []string
		lease func(string, uint64) (string, error)
		want  string
	}{
		{"a host list naming somebody else", []string{"master-1"}, nil, "confirm powering off member-1"},
		{"a host list naming more than the target", []string{"master-1", "member-1"}, nil, "confirm powering off member-1"},
		{"a target still holding a live storage lease", []string{"member-1"}, func(string, uint64) (string, error) { return "HOST_LIVE", nil }, "still holds a live storage lease"},
		{"a storage lease that cannot be read", []string{"member-1"}, func(string, uint64) (string, error) { return "", errors.New("sanlock is not running") }, "cannot read the storage lease of cluster host member-1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lab, master, _ := handedOffLab(t, "transfer")
			if tc.lease != nil {
				setLabStorageLease(t, master, labStorageLease("cluster-1", "repo-1"))
				stubClusterSanlockHostState(t, tc.lease)
			}
			result := ExecuteClusterTransfer(context.Background(), master, cancelCommand("op-lost", "master-1", "member-1", tc.hosts))
			if result.Status == "succeeded" || !strings.Contains(result.Error, tc.want) {
				t.Fatalf("the cancel on %s = %#v", tc.name, result)
			}
			if err := requireClusterAuthorityWritable(master); err == nil {
				t.Fatalf("the source resumed on %s", tc.name)
			}
			lab.requireNoWriter("after " + tc.name)
		})
	}
}

// A target that answers over the peer route is not powered off, whatever the operator says.
func TestConfirmedCancelRefusesATargetThatAnswers(t *testing.T) {
	lab, master, _ := handedOffLab(t, "transfer")
	// The target is back on the network but still refuses the abort itself.
	lab.off["member-1"] = false
	lab.drop("member-1", "!"+clusterTransferPath)
	result := ExecuteClusterTransfer(context.Background(), master, cancelCommand("op-lost", "master-1", "member-1", []string{"member-1"}))
	if result.Status == "succeeded" {
		t.Fatalf("a cancel resumed over a target that answers: %#v", result)
	}
	if err := requireClusterAuthorityWritable(master); err == nil {
		t.Fatal("the source resumed while its target answered")
	}
}
