// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestBondJoinPreparationCommitAndLostReply(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "source-1")
	for _, s := range []*Store{master, member} {
		if err := EnsureClusterMembership(s); err != nil {
			t.Fatal(err)
		}
	}
	existing := peerStore(t, "existing-1", "prior-1")
	joinPeerMember(t, master, existing)
	serveMemberPeer(t, master, existing)

	csr, err := ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	_, encoded, err := CreateClusterJoinOffer(master, "https://master.example.test", member.State.HostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	offer, err := decodePeerOffer(encoded)
	if err != nil {
		t.Fatal(err)
	}
	binding := protocol.BondBinding{HostID: "member-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "source-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	status := protocol.BondStatus{ClusterID: "source-1", BondID: bond.ID, HostID: binding.HostID, OperationID: "child-1", Action: "create", Device: binding.Device, Generation: 1, AppliedRevision: 1, Status: "succeeded", ObservedAt: time.Now().UTC()}
	record := protocol.BondRegistration{Bond: bond, OperationID: "source-op", Status: "succeeded", MemberAccess: []protocol.BondStatus{status}}
	req := peerJoinRequest{Offer: offer.Token, HostID: member.State.HostID, Hostname: "member-1", CSRPEM: csr, BondJoinSource: "source-1", RetainedBonds: []protocol.BondRegistration{record}}
	ready, err := prepareBondJoin(master, &req)
	if err != nil || ready {
		t.Fatalf("initial preparation: %v %v", ready, err)
	}
	omitted := req
	omitted.RetainedBonds = nil
	omitted.BondJoinSource = ""
	if _, err := acceptPeerJoin(master, omitted); err == nil {
		t.Fatal("prepared bond inventory could be omitted on retry")
	}

	membership, _ := Membership(master)
	if len(membership.Members) != 2 {
		t.Fatal("membership changed before replicated preparation")
	}
	replica, _, err := buildClusterAuthorityReplica(master)
	if err != nil || len(replica.BondJoinAdmissions) == 0 {
		t.Fatalf("admission not in signed authority: %v", err)
	}
	if replicatedBondJoinRefusal(replica) == nil {
		t.Fatal("promotion accepted an uncommitted retained join")
	}
	if ready, err = prepareBondJoin(master, &req); err != nil || ready {
		t.Fatalf("missing peer acknowledgement accepted: %v %v", ready, err)
	}
	if err := PushClusterAuthorityReplicas(context.Background(), master, 2*time.Second); err != nil {
		t.Fatalf("replicate preparation: %v", err)
	}
	ready, err = prepareBondJoin(master, &req)
	if err != nil || !ready {
		t.Fatalf("prepared authority: %v %v", ready, err)
	}
	response, err := acceptPeerJoin(master, req)
	if err != nil {
		t.Fatal(err)
	}
	state, err := loadClusterPeer(master)
	if err != nil || state.PendingBondJoin == nil || clusterAuthorityWritable(state) == nil {
		t.Fatal("membership did not retain adoption fence")
	}
	peers := clusterConfirmationPeersForState(master, state)
	if len(peers) != 1 || peers[0].HostID != existing.State.HostID {
		t.Fatalf("supersession probe did not keep the old peer and skip the joining host: %+v", peers)
	}
	ReconcileClusterRestriction(context.Background(), master, 2*time.Second)
	state, err = loadClusterPeer(master)
	if err != nil || state.Restricted != nil {
		t.Fatalf("existing peer superseded the master during a pending bond join: %+v %v", state.Restricted, err)
	}
	if err = resumePendingBondJoin(context.Background(), master); err != errBondPermitPending {
		t.Fatalf("adoption escaped before committed authority replication: %v", err)
	}
	committedReplica, _, err := buildClusterAuthorityReplica(master)
	if err != nil {
		t.Fatal(err)
	}
	if err := replicatedBondJoinRefusal(committedReplica); err != nil {
		t.Fatalf("committed public certificate did not permit promotion: %v", err)
	}
	if err := PushClusterAuthorityReplicas(context.Background(), master, 2*time.Second); err != nil {
		t.Fatalf("replicate committed membership: %v", err)
	}
	if err = resumePendingBondJoin(context.Background(), master); err != nil {
		t.Fatal(err)
	}
	state, _ = loadClusterPeer(master)
	if state.PendingBondJoin != nil {
		t.Fatal("committed adoption remained fenced")
	}
	records, err := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir)).AppliedBonds()
	if err != nil || len(records) != 1 || records[0].Bond.ID != bond.ID || records[0].Bond.ClusterID != "cluster-1" {
		t.Fatalf("adoption: %+v %v", records, err)
	}
	replay := req
	replay.bondJoinGeneration = 0
	replay.bondJoinDigest = ""
	ready, err = prepareBondJoin(master, &replay)
	if err != nil || !ready {
		t.Fatalf("lost-reply prepare: %v %v", ready, err)
	}
	again, err := acceptPeerJoin(master, replay)
	if err != nil || again.CertificatePEM != response.CertificatePEM || again.Membership.Generation != response.Membership.Generation {
		t.Fatalf("lost-reply replay: %+v %v", again, err)
	}
	changed := replay
	changed.RetainedBonds = append([]protocol.BondRegistration(nil), replay.RetainedBonds...)
	changed.RetainedBonds[0].Bond.Name = "Different"
	if _, err = prepareBondJoin(master, &changed); err == nil {
		t.Fatal("changed retained inventory accepted")
	}
}

// The joining host is still master of its own cluster, so it is never asked whether this
// master was superseded.
func TestPendingBondJoinHostIsNotAConfirmationPeer(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "source-1")
	for _, s := range []*Store{master, member} {
		if err := EnsureClusterMembership(s); err != nil {
			t.Fatal(err)
		}
	}
	csr, err := ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	_, encoded, err := CreateClusterJoinOffer(master, "https://master.example.test", member.State.HostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	offer, err := decodePeerOffer(encoded)
	if err != nil {
		t.Fatal(err)
	}
	binding := protocol.BondBinding{HostID: "member-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "source-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	status := protocol.BondStatus{ClusterID: "source-1", BondID: bond.ID, HostID: binding.HostID, OperationID: "child-1", Action: "create", Device: binding.Device, Generation: 1, AppliedRevision: 1, Status: "succeeded", ObservedAt: time.Now().UTC()}
	record := protocol.BondRegistration{Bond: bond, OperationID: "source-op", Status: "succeeded", MemberAccess: []protocol.BondStatus{status}}
	req := peerJoinRequest{Offer: offer.Token, HostID: member.State.HostID, Hostname: "member-1", CSRPEM: csr, BondJoinSource: "source-1", RetainedBonds: []protocol.BondRegistration{record}}
	if ready, err := prepareBondJoin(master, &req); err != nil || ready {
		t.Fatalf("initial preparation: %v %v", ready, err)
	}
	if err := PushClusterAuthorityReplicas(context.Background(), master, 2*time.Second); err != nil {
		t.Fatalf("replicate preparation: %v", err)
	}
	if ready, err := prepareBondJoin(master, &req); err != nil || !ready {
		t.Fatalf("prepared authority: %v %v", ready, err)
	}
	if _, err := acceptPeerJoin(master, req); err != nil {
		t.Fatal(err)
	}
	state, err := loadClusterPeer(master)
	if err != nil || state.PendingBondJoin == nil {
		t.Fatal("membership did not retain adoption fence")
	}
	if peers := clusterConfirmationPeersForState(master, state); len(peers) != 0 {
		t.Fatalf("two-host pending bond join left confirmation peers: %+v", peers)
	}
}

func TestBondJoinAdmissionRejectsMalformedAndPrivateSource(t *testing.T) {
	if _, err := decodeBondJoinAdmissions([]byte(`[{"offer_digest":"bad","unexpected":true}]`)); err == nil {
		t.Fatal("malformed admission accepted")
	}
	s := peerStore(t, "source-1", "source-cluster")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	if err := vmhost.AtomicWrite(privateVNIFile(s), []byte(`invalid`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ClusterJoinPrecheck(context.Background(), s, nil); err == nil || !strings.Contains(err.Error(), "private network") {
		t.Fatalf("unknown private allocations accepted: %v", err)
	}
}

func TestRetainedBondJoinEndToEndLostReplySimulated(t *testing.T) {
	master, source := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "source-1")
	for _, store := range []*Store{master, source} {
		if err := EnsureClusterMembership(store); err != nil {
			t.Fatal(err)
		}
	}
	binding := protocol.BondBinding{HostID: "member-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "source-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	status := protocol.BondStatus{ClusterID: "source-1", BondID: bond.ID, HostID: binding.HostID, OperationID: "child-1", Action: "create", Device: binding.Device, Generation: 1, AppliedRevision: 1, Status: "succeeded", ObservedAt: time.Now().UTC()}
	record := protocol.BondRegistration{Bond: bond, OperationID: "source-op", Status: "succeeded", MemberAccess: []protocol.BondStatus{status}}
	engine := vmhost.NewManaged(filepath.Join(source.dir, vmhost.JournalDir))
	if err := engine.AdoptBondAuthority(context.Background(), "source-1", "member-1", []protocol.BondRegistration{record}); err != nil {
		t.Fatal(err)
	}
	oldExport, oldAdopt := exportRetainedBondJoin, adoptRetainedBondJoin
	defer func() { exportRetainedBondJoin, adoptRetainedBondJoin = oldExport, oldAdopt }()
	exportRetainedBondJoin = func(_ context.Context, _ *vmhost.ManagedEngine, cluster, host string) ([]protocol.BondRegistration, error) {
		if cluster != "source-1" || host != "member-1" {
			t.Fatal("wrong source identity")
		}
		return []protocol.BondRegistration{record}, nil
	}
	adopted := false
	adoptRetainedBondJoin = func(_ context.Context, _ *vmhost.ManagedEngine, old, new, host string, records []protocol.BondRegistration) error {
		if old != "source-1" || new != "cluster-1" || host != "member-1" || len(records) != 1 || records[0].Bond.ID != bond.ID || records[0].Bond.ClusterID != new {
			t.Fatal("wrong rehome identity")
		}
		adopted = true
		return nil
	}
	csr, err := ClusterJoinCSR(source)
	if err != nil {
		t.Fatal(err)
	}
	handler := ClusterPeerHandler(master)
	var lost atomic.Bool
	server := serveMasterPeer(t, master, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == clusterJoinPath {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"cluster_id": "cluster-1", "master_host_id": "master-1"})
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == clusterJoinPath {
			capture := httptest.NewRecorder()
			handler.ServeHTTP(capture, r)
			if capture.Code == http.StatusOK && !lost.Swap(true) {
				return
			}
			for name, values := range capture.Header() {
				for _, v := range values {
					w.Header().Add(name, v)
				}
			}
			w.WriteHeader(capture.Code)
			_, _ = w.Write(capture.Body.Bytes())
			return
		}
		handler.ServeHTTP(w, r)
	}))
	ca, offer, err := CreateClusterJoinOffer(master, server.URL, source.State.HostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 6; attempt++ {
		err = JoinClusterPeer(context.Background(), source, server.URL, ca, offer)
		if err == nil {
			break
		}
		if pushErr := PushClusterAuthorityReplicas(context.Background(), master, time.Second); pushErr != nil {
			t.Fatalf("push: %v", pushErr)
		}
	}
	if err != nil || !lost.Load() || !adopted {
		t.Fatalf("join/replay: %v lost=%v adopted=%v", err, lost.Load(), adopted)
	}
	sourceRecords, err := engine.AppliedBonds()
	if err != nil || len(sourceRecords) != 1 || sourceRecords[0].Bond.ClusterID != "source-1" {
		t.Fatalf("historical source changed: %+v %v", sourceRecords, err)
	}
	destRecords, err := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir)).AppliedBonds()
	if err != nil || len(destRecords) != 1 || destRecords[0].Bond.ClusterID != "cluster-1" || destRecords[0].Bond.ID != bond.ID {
		t.Fatalf("destination bond: %+v %v", destRecords, err)
	}
}

func TestBondJoinConflictingIdentityRefusesBeforeMembership(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "source-1")
	for _, store := range []*Store{master, member} {
		if err := EnsureClusterMembership(store); err != nil {
			t.Fatal(err)
		}
	}
	csr, err := ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	_, encoded, err := CreateClusterJoinOffer(master, "https://master.example.test", member.State.HostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	offer, err := decodePeerOffer(encoded)
	if err != nil {
		t.Fatal(err)
	}
	binding := protocol.BondBinding{HostID: "member-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	source := protocol.Bond{ID: "bond-1", ClusterID: "source-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	status := protocol.BondStatus{ClusterID: "source-1", BondID: source.ID, HostID: binding.HostID, OperationID: "child-1", Action: "create", Device: binding.Device, Generation: 1, AppliedRevision: 1, Status: "succeeded", ObservedAt: time.Now().UTC()}
	request := peerJoinRequest{Offer: offer.Token, HostID: "member-1", Hostname: "member-1", CSRPEM: csr, BondJoinSource: "source-1", RetainedBonds: []protocol.BondRegistration{{Bond: source, OperationID: "source-op", Status: "succeeded", MemberAccess: []protocol.BondStatus{status}}}}
	target := source
	target.ClusterID = "cluster-1"
	target.Bindings = []protocol.BondBinding{{HostID: "master-1", Device: "bond1", MAC: "02:00:00:00:00:02", MTU: 1500, Members: []protocol.BondMember{{Name: "nic2", PermanentMAC: "52:54:00:00:00:03"}, {Name: "nic3", PermanentMAC: "52:54:00:00:00:04"}}}}
	engine := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir))
	if err := engine.AdoptBondAuthority(context.Background(), "cluster-1", "master-1", []protocol.BondRegistration{{Bond: target, OperationID: "other-op", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareBondJoin(master, &request); err == nil {
		t.Fatal("conflicting retained bond identity was accepted")
	}
	if _, err := acceptPeerJoin(master, request); err == nil {
		t.Fatal("public join accepted conflicting retained identity")
	}
	if member.State.ClusterID != "source-1" {
		t.Fatal("refusal changed the source identity")
	}

	membership, err := Membership(master)
	if err != nil || len(membership.Members) != 1 {
		t.Fatal("refusal changed membership")
	}
	raw, err := loadBondJoinAuthority(master)
	if err != nil || len(raw) != 0 {
		t.Fatal("refusal saved provisional authority")
	}
}

func TestBondJoinTombstonedIdentityRefusesBeforeMembership(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "source-1")
	for _, store := range []*Store{master, member} {
		if err := EnsureClusterMembership(store); err != nil {
			t.Fatal(err)
		}
	}
	csr, err := ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	_, encoded, err := CreateClusterJoinOffer(master, "https://master.example.test", member.State.HostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	offer, err := decodePeerOffer(encoded)
	if err != nil {
		t.Fatal(err)
	}
	binding := protocol.BondBinding{HostID: "member-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	source := protocol.Bond{ID: "bond-1", ClusterID: "source-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	status := protocol.BondStatus{ClusterID: "source-1", BondID: source.ID, HostID: binding.HostID, OperationID: "child-1", Action: "create", Device: binding.Device, Generation: 1, AppliedRevision: 1, Status: "succeeded", ObservedAt: time.Now().UTC()}
	request := peerJoinRequest{Offer: offer.Token, HostID: "member-1", Hostname: "member-1", CSRPEM: csr, BondJoinSource: "source-1", RetainedBonds: []protocol.BondRegistration{{Bond: source, OperationID: "source-op", Status: "succeeded", MemberAccess: []protocol.BondStatus{status}}}}
	target := source
	target.ClusterID = "cluster-1"
	target.Bindings = []protocol.BondBinding{{HostID: "master-1", Device: "bond1", MAC: "02:00:00:00:00:02", MTU: 1500, Members: []protocol.BondMember{{Name: "nic2", PermanentMAC: "52:54:00:00:00:03"}, {Name: "nic3", PermanentMAC: "52:54:00:00:00:04"}}}}
	target.Generation = 2
	engine := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir))
	if err := engine.AdoptBondAuthority(context.Background(), "cluster-1", "master-1", []protocol.BondRegistration{{Bond: target, OperationID: "other-op", Status: "succeeded", Tombstone: true}}); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareBondJoin(master, &request); err == nil {
		t.Fatal("conflicting retained bond identity was accepted")
	}
	if _, err := acceptPeerJoin(master, request); err == nil {
		t.Fatal("public join accepted conflicting retained identity")
	}
	if member.State.ClusterID != "source-1" {
		t.Fatal("refusal changed the source identity")
	}

	membership, err := Membership(master)
	if err != nil || len(membership.Members) != 1 {
		t.Fatal("refusal changed membership")
	}
	raw, err := loadBondJoinAuthority(master)
	if err != nil || len(raw) != 0 {
		t.Fatal("refusal saved provisional authority")
	}
}

// retainedJoinLab is a cluster whose master has been asked to admit host join-1 together with
// the bond that host created while it was a single-host cluster.
type retainedJoinLab struct {
	lab             *transferLab
	master, source  *Store
	csr, invitation string
	offer           peerOffer
	records         []protocol.BondRegistration
	request         peerJoinRequest
}

func newRetainedJoinLab(t *testing.T) *retainedJoinLab {
	t.Helper()
	lab := promotionLab(t, 1)
	master := lab.host("master-1")
	source := peerStore(t, "join-1", "source-1")
	if err := EnsureClusterMembership(source); err != nil {
		t.Fatal(err)
	}
	csr, err := ClusterJoinCSR(source)
	if err != nil {
		t.Fatal(err)
	}
	_, invitation, err := CreateClusterJoinOffer(master, lab.origin[master.State.HostID], source.State.HostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	offer, err := decodePeerOffer(invitation)
	if err != nil {
		t.Fatal(err)
	}
	binding := protocol.BondBinding{HostID: source.State.HostID, Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "source-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	status := protocol.BondStatus{ClusterID: "source-1", BondID: bond.ID, HostID: binding.HostID, OperationID: "child-1", Action: "create", Device: binding.Device, Generation: 1, AppliedRevision: 1, Status: "succeeded", ObservedAt: time.Now().UTC()}
	records := []protocol.BondRegistration{{Bond: bond, OperationID: "source-op", Status: "succeeded", MemberAccess: []protocol.BondStatus{status}}}
	request := peerJoinRequest{Offer: offer.Token, HostID: source.State.HostID, Hostname: "join-1", CSRPEM: csr, BondJoinSource: "source-1", RetainedBonds: records}
	return &retainedJoinLab{lab, master, source, csr, invitation, offer, records, request}
}

// commit takes the join through preparation, replication, membership and adoption.
func (j *retainedJoinLab) commit(t *testing.T) peerJoinResponse {
	t.Helper()
	if ready, err := prepareBondJoin(j.master, &j.request); err != nil || ready {
		t.Fatalf("prepare: %v %v", ready, err)
	}
	pushReplicas(t, j.master)
	if ready, err := prepareBondJoin(j.master, &j.request); err != nil || !ready {
		t.Fatalf("prepared replica: %v %v", ready, err)
	}
	issued, err := acceptPeerJoin(j.master, j.request)
	if err != nil {
		t.Fatal(err)
	}
	if err := resumePendingBondJoin(context.Background(), j.master); err != errBondPermitPending {
		t.Fatalf("commit fence: %v", err)
	}
	pushReplicas(t, j.master)
	if err := resumePendingBondJoin(context.Background(), j.master); err != nil {
		t.Fatal(err)
	}
	return issued
}

// eject marks join-1 ejected the way the master's eject does, after it reported its inventory.
func (j *retainedJoinLab) eject(t *testing.T) {
	t.Helper()
	membership, err := Membership(j.master)
	if err != nil {
		t.Fatal(err)
	}
	clusterVMMu.Lock()
	vms, err := loadClusterVMs(j.master)
	if err == nil {
		vms.Inventory["join-1"] = clusterVMInventory{HostID: "join-1", Generation: membership.Generation}
		err = saveClusterVMs(j.master, vms)
	}
	clusterVMMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	record := &clusterTransferRecord{OperationID: "eject-join-1", Action: "eject", Role: "source", TargetHostID: "join-1", Stage: "freeze", Frozen: true, Status: "pending"}
	if err := saveClusterTransfer(j.master, record); err != nil {
		t.Fatal(err)
	}
	if err := removeClusterMembership(j.master, record); err != nil {
		t.Fatal(err)
	}
}

func TestBondJoinPreparationSurvivesUnrelatedMembershipChange(t *testing.T) {
	j := newRetainedJoinLab(t)
	if ready, err := prepareBondJoin(j.master, &j.request); err != nil || ready {
		t.Fatalf("prepare: %v %v", ready, err)
	}
	before, err := readBondJoinAdmissions(j.master)
	if err != nil || len(before) != 1 {
		t.Fatalf("prepared admission: %+v %v", before, err)
	}
	// Another host's admission lands before the joining host retries.
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(j.master)
	if err == nil {
		state.Membership = nextClusterMembership(state.Membership, state.Membership.MasterHostID, "")
		err = saveClusterPeer(j.master, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if ready, err := prepareBondJoin(j.master, &j.request); err != nil || ready {
		t.Fatalf("retry after unrelated membership change: %v %v", ready, err)
	}
	after, err := readBondJoinAdmissions(j.master)
	if err != nil || len(after) != 1 || after[0].MembershipGeneration != before[0].MembershipGeneration+1 {
		t.Fatalf("admission was not prepared again at the current generation: %+v %v", after, err)
	}
	pushReplicas(t, j.master)
	if ready, err := prepareBondJoin(j.master, &j.request); err != nil || !ready {
		t.Fatalf("re-prepared admission: %v %v", ready, err)
	}
	if _, err := acceptPeerJoin(j.master, j.request); err != nil {
		t.Fatalf("join after re-preparation: %v", err)
	}
}

func TestEjectRetiresRetainedBondJoin(t *testing.T) {
	j := newRetainedJoinLab(t)
	j.commit(t)
	if raw, err := loadBondJoinAuthority(j.master); err != nil || len(raw) == 0 {
		t.Fatalf("committed join has no admission: %s %v", raw, err)
	}
	if err := ClusterJoinPrecheck(context.Background(), j.master, nil); err == nil || !strings.Contains(err.Error(), "retained bond join authority") {
		t.Fatalf("admission of this cluster did not refuse a join: %v", err)
	}
	j.eject(t)
	if raw, err := loadBondJoinAuthority(j.master); err != nil || len(raw) != 0 {
		t.Fatalf("ejected host kept its admission: %s %v", raw, err)
	}
	for _, offer := range peerState(t, j.master).Offers {
		if offer.HostID == "join-1" && offer.CertificatePEM != "" {
			t.Fatal("ejected host kept its retained offer")
		}
	}
	// The next master change must not be refused for the host that is gone.
	next := &clusterTransferRecord{OperationID: "change-master", Action: "change-master", Role: "source", TargetHostID: "member-1", Stage: "freeze", Frozen: true, Status: "pending"}
	if err := saveClusterTransfer(j.master, next); err != nil {
		t.Fatalf("ejected host's retained join refuses the next transfer: %v", err)
	}
}

func TestEjectedHostRejoinsAfterRetainedBondJoin(t *testing.T) {
	j := newRetainedJoinLab(t)
	j.commit(t)
	j.eject(t)
	_, invitation, err := CreateClusterJoinOffer(j.master, j.lab.origin[j.master.State.HostID], "join-1", j.csr)
	if err != nil {
		t.Fatal(err)
	}
	offer, err := decodePeerOffer(invitation)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acceptPeerJoin(j.master, peerJoinRequest{Offer: offer.Token, HostID: "join-1", Hostname: "join-1", CSRPEM: j.csr}); err != nil {
		t.Fatal(err)
	}
	// A stale admission would carry the old certificate and make every member refuse the replica.
	pushReplicas(t, j.master)
}

func TestAdoptBondJoinAuthorityAcceptsRetirementOfEjectedHost(t *testing.T) {
	j := newRetainedJoinLab(t)
	j.commit(t)
	membership, err := Membership(j.master)
	if err != nil {
		t.Fatal(err)
	}
	if err := adoptBondJoinAuthority(j.master, nil, membership); err == nil {
		t.Fatal("signed authority dropped the retained join of a ready member")
	}
	// The intervening master ejected the host and dropped its record.
	if err := adoptBondJoinAuthority(j.master, nil, nextClusterMembership(membership, membership.MasterHostID, "join-1")); err != nil {
		t.Fatalf("retirement of an ejected host was refused: %v", err)
	}
	if raw, err := loadBondJoinAuthority(j.master); err != nil || len(raw) != 0 {
		t.Fatalf("retired admission survived adoption: %s %v", raw, err)
	}
}

func TestJoinPrecheckIgnoresRetainedJoinsOfOtherClusters(t *testing.T) {
	j := newRetainedJoinLab(t)
	j.commit(t)
	records, err := readBondJoinAdmissions(j.master)
	if err != nil || len(records) != 1 {
		t.Fatalf("admission: %+v %v", records, err)
	}
	// A former master keeps the file of the cluster it left; the host is a fresh solo cluster now.
	solo := peerStore(t, "solo-1", "solo-cluster")
	if err := EnsureClusterMembership(solo); err != nil {
		t.Fatal(err)
	}
	if err := saveBondJoinAdmissions(solo, records); err != nil {
		t.Fatal(err)
	}
	if err := ClusterJoinPrecheck(context.Background(), solo, nil); err != nil {
		t.Fatalf("admission of another cluster refused a join: %v", err)
	}
}

func TestDiscardForeignBondAuthorityKeepsOnlyTheNewCluster(t *testing.T) {
	j := newRetainedJoinLab(t)
	j.commit(t)
	master := j.master
	status := protocol.BondStatus{ClusterID: master.State.ClusterID, BondID: "bond-1", HostID: "join-1", OperationID: "child-1", Action: "create", Device: "bond0", Generation: 1, AppliedRevision: 1, Status: "succeeded", ObservedAt: time.Now().UTC()}
	if err := saveClusterBondOutcomes(master, clusterBondOutcomeState{ClusterID: master.State.ClusterID, Outcomes: map[string]protocol.BondStatus{"join-1:child-1": status}}); err != nil {
		t.Fatal(err)
	}
	// What already names the cluster being joined is never discarded.
	if err := discardForeignBondAuthority(master, master.State.ClusterID); err != nil {
		t.Fatal(err)
	}
	if state, err := loadClusterBondOutcomes(master); err != nil || len(state.Outcomes) != 1 {
		t.Fatalf("outcomes of the new cluster were discarded: %+v %v", state, err)
	}
	if raw, err := loadBondJoinAuthority(master); err != nil || len(raw) == 0 {
		t.Fatalf("retained joins of the new cluster were discarded: %s %v", raw, err)
	}
	// Everything else is, and a repeat after a crash is harmless.
	for range 2 {
		if err := discardForeignBondAuthority(master, "another-cluster"); err != nil {
			t.Fatal(err)
		}
	}
	if state, err := loadClusterBondOutcomes(master); err != nil || len(state.Outcomes) != 0 {
		t.Fatalf("outcomes of the cluster that was left survived: %+v %v", state, err)
	}
	if raw, err := loadBondJoinAuthority(master); err != nil || len(raw) != 0 {
		t.Fatalf("retained joins of the cluster that was left survived: %s %v", raw, err)
	}
}

func TestRetainedBondJoinRecoversAfterMasterPromotionSimulated(t *testing.T) {
	j := newRetainedJoinLab(t)
	lab, master, candidate, source := j.lab, j.master, j.lab.host("member-1"), j.source
	csr, original, offer, records, request := j.csr, j.invitation, j.offer, j.records, j.request
	issued := j.commit(t)
	// The response was lost. A signed replica now contains membership, bonds and
	// the public certificate, and the operator confirms the unreachable hosts off.
	lab.powerOff(master.State.HostID)
	promotion := promoteCommand("promote-retained-join", candidate.State.HostID)
	promotion.Cluster.FenceHostIDs = []string{master.State.HostID, source.State.HostID}
	result := ExecuteClusterPromotion(context.Background(), candidate, promotion)
	if result.Status != "succeeded" {
		t.Fatalf("promotion: %+v", result)
	}
	invite, err := CreateClusterJoinInvitation(candidate, lab.origin[candidate.State.HostID], source.State.HostID)
	if err != nil {
		t.Fatal(err)
	}
	clusterPeerMu.Lock()
	sourceState, err := loadClusterPeer(source)
	if err == nil {
		sourceState.SourceBondJoin = &sourceBondJoin{OfferHash: "original-offer", SourceClusterID: "source-1", DestinationClusterID: "cluster-1", BoundAdmission: offerDigest(offer.Token, offer.ClusterID, offer.MasterHostID, source.State.HostID, offer.CSRHash), UnboundAdmission: offerDigest(offer.Token, offer.ClusterID, offer.MasterHostID, source.State.HostID, ""), CSRHash: offer.CSRHash, Bonds: records}
		sourceState.PendingJoin = &clusterPendingJoin{OperationID: "original-join", MasterURL: offer.URL, CAPEM: offer.CAPEM, Invitation: original, Stage: "joined", Status: "needs_attention"}
		err = saveClusterPeer(source, sourceState)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	tampered, err := decodePeerOffer(invite.Invitation)
	if err != nil {
		t.Fatal(err)
	}
	tampered.Token += "changed"
	tamperedBytes, err := json.Marshal(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if err := ReplacePendingJoinInvitation(source, "original-join", base64.RawURLEncoding.EncodeToString(tamperedBytes), invite.MasterURL, invite.ClusterCAPEM); err == nil {
		t.Fatal("unsigned invitation mutation accepted")
	}
	bound, err := bindClusterJoinInvitation(invite.Invitation, csr)
	if err != nil {
		t.Fatal(err)
	}
	boundOffer, err := decodePeerOffer(bound)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyRetainedJoinRecoveryOffer(boundOffer, sourceState.SourceBondJoin); err != nil {
		t.Fatalf("binding the same CSR invalidated recovery signature: %v", err)
	}
	if err := ReplacePendingJoinInvitation(source, "other-operation", invite.Invitation, invite.MasterURL, invite.ClusterCAPEM); err == nil {
		t.Fatal("wrong operation accepted")
	}
	if err := ReplacePendingJoinInvitation(source, "original-join", invite.Invitation, invite.MasterURL, invite.ClusterCAPEM); err != nil {
		t.Fatal(err)
	}
	if err := ReplacePendingJoinInvitation(source, "original-join", invite.Invitation, invite.MasterURL, invite.ClusterCAPEM); err != nil {
		t.Fatalf("exact retry failed: %v", err)
	}
	pending, err := loadPendingJoin(source)
	if err != nil || pending.OperationID != "original-join" || pending.Invitation != invite.Invitation || pending.Stage != "joined" {
		t.Fatalf("recovery replaced the original operation: %+v %v", pending, err)
	}
	fresh, err := decodePeerOffer(invite.Invitation)
	if err != nil {
		t.Fatal(err)
	}
	request.Offer = fresh.Token
	request.bondJoinGeneration = 0
	request.bondJoinDigest = ""
	if ready, err := prepareBondJoin(candidate, &request); err != nil || !ready {
		t.Fatalf("recovery admission: %v %v", ready, err)
	}
	recovered, err := acceptPeerJoin(candidate, request)
	if err != nil || recovered.CertificatePEM != issued.CertificatePEM || recovered.Membership.MasterHostID != candidate.State.HostID {
		t.Fatalf("recovered certificate: %+v %v", recovered, err)
	}
}

func TestRetainedBondDestinationPreservesPreviousRevision(t *testing.T) {
	binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	prior := protocol.Bond{ID: "bond-1", ClusterID: "source-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	current := prior
	current.Generation = 2
	source := protocol.BondRegistration{Bond: current, Previous: &prior, OperationID: "update-1", Status: "succeeded"}
	target := destinationRetainedBond(source, "cluster-1")
	if target.Previous == nil || target.Previous.ClusterID != "cluster-1" || target.Bond.ClusterID != "cluster-1" || target.Previous.Generation != 1 || target.Bond.Generation != 2 || source.Previous.ClusterID != "source-1" {
		t.Fatalf("previous revision rehome changed source or lost identity: %+v", target)
	}
}
