// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestRetainedBondRehomePreservesNativePredecessor(t *testing.T) {
	root := t.TempDir()
	sys := filepath.Join(root, "sys")
	if err := os.MkdirAll(filepath.Join(sys, "bond0"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sys, "bond0", "ifalias"), []byte("nex-bond:bond-1"), 0644); err != nil {
		t.Fatal(err)
	}
	restore := NetworkSysfsRootsForTests(sys+string(os.PathSeparator), t.TempDir())
	defer restore()
	state, network := filepath.Join(root, JournalDir), filepath.Join(root, "network")
	if err := os.MkdirAll(state, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(network, "interfaces.d"), 0755); err != nil {
		t.Fatal(err)
	}
	binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "old-cluster", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	config := bondConfig(bond, binding)
	if err := os.WriteFile(filepath.Join(network, "interfaces.d", "nex-bond-bond0"), []byte(config), 0644); err != nil {
		t.Fatal(err)
	}
	engine := &ManagedEngine{stateDir: state, networkDir: network}
	desired := &protocol.BondRequest{OperationID: "desired-1", HostID: binding.HostID, Action: "create", Bond: bond}
	registration := protocol.BondRegistration{Bond: bond, OperationID: desired.OperationID, Status: "succeeded"}
	if err := engine.save(managedJournal{Command: protocol.Command{OperationID: desired.OperationID, Kind: "bond-create", Bond: desired}, Result: protocol.Result{OperationID: desired.OperationID, Status: "succeeded", Bond: &registration}}); err != nil {
		t.Fatal(err)
	}
	local := &protocol.BondRequest{OperationID: "local-1", HostID: binding.HostID, Action: "create", Bond: bond}
	status := protocol.BondStatus{BondID: bond.ID, HostID: binding.HostID, Device: binding.Device, OperationID: local.OperationID, Action: "create", Status: "succeeded", Generation: 1, AppliedRevision: 1, Health: "healthy", Usable: true, ObservedAt: time.Now().UTC()}
	before := []bondMemberBefore{{Name: "nic0", PermanentMAC: binding.Members[0].PermanentMAC, MAC: binding.Members[0].PermanentMAC, MTU: 1500}, {Name: "nic1", PermanentMAC: binding.Members[1].PermanentMAC, MAC: binding.Members[1].PermanentMAC, MTU: 1500}}
	receipt := protocol.BondRegistration{Bond: bond, OperationID: local.OperationID, Status: "succeeded", MemberAccess: []protocol.BondStatus{status}}
	journal := managedJournal{Command: protocol.Command{OperationID: local.OperationID, Kind: "bond-local-create", Bond: local}, Result: protocol.Result{OperationID: local.OperationID, Status: "succeeded", Bond: &receipt}, BondRecord: &managedBondRecord{Local: true, Binding: binding, Members: before, Touched: 2, Stage: "applied", Config: config}}
	if err := engine.save(journal); err != nil {
		t.Fatal(err)
	}
	journalPath := filepath.Join(state, "local-1.json")
	original, err := os.ReadFile(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	oldObserve := observeBond
	observeBond = func(_ context.Context, b protocol.Bond, binding protocol.BondBinding) (protocol.BondStatus, error) {
		return protocol.BondStatus{BondID: b.ID, HostID: binding.HostID, Device: binding.Device, Generation: b.Generation, Health: "healthy", Usable: true}, nil
	}
	defer func() { observeBond = oldObserve }()
	exported, err := engine.ExportRetainedLocalBonds(context.Background(), "old-cluster", binding.HostID)
	if err != nil || len(exported) != 1 {
		t.Fatalf("source export: %+v %v", exported, err)
	}
	if exported[0].MemberAccess[0].ClusterID != bond.ClusterID {
		t.Fatalf("exported receipt lost source authority: %+v", exported[0].MemberAccess[0])
	}
	target := append([]protocol.BondRegistration(nil), exported...)
	target[0].Bond.ClusterID = "new-cluster"
	if err := engine.AdoptRetainedLocalBonds(context.Background(), "old-cluster", "new-cluster", binding.HostID, target); err != nil {
		t.Fatal(err)
	}
	if err := engine.AdoptRetainedLocalBonds(context.Background(), "old-cluster", "new-cluster", binding.HostID, target); err != nil {
		t.Fatalf("exact replay: %v", err)
	}
	if _, err := engine.ObserveManagedBondCurrent(context.Background(), target[0].Bond, binding.HostID); err != nil {
		t.Fatalf("accepted target identity is not observed: %v", err)
	}
	if _, err := engine.ObserveManagedBondCurrent(context.Background(), bond, binding.HostID); err != nil {
		t.Fatalf("source ownership lost before join: %v", err)
	}
	targetChild := &protocol.BondRequest{OperationID: "target-child", HostID: binding.HostID, Action: "create", Bond: target[0].Bond}
	result, err := engine.ExecuteLocalBond(context.Background(), protocol.Command{OperationID: targetChild.OperationID, Kind: "bond-local-rehome", Bond: targetChild}, func() (func(), error) { return func() {}, nil })
	if err != nil || result.Status != "succeeded" || result.Bond == nil || result.Bond.MemberAccess[0].ClusterID != "new-cluster" {
		t.Fatalf("target receipt: %+v %v", result, err)
	}
	if current, err := engine.ObserveManagedBondCurrent(context.Background(), target[0].Bond, binding.HostID); err != nil || current.OperationID != targetChild.OperationID {
		t.Fatalf("target receipt not preferred: %+v %v", current, err)
	}
	source := target[0]
	source.MemberAccess = result.Bond.MemberAccess
	reservationBinding := binding
	reservationBinding.HostID = "host-2"
	digest, err := protocol.BondBindingDigest(reservationBinding)
	if err != nil {
		t.Fatal(err)
	}
	source.Reservations = []protocol.BondChildReservation{{BondID: source.Bond.ID, HostID: reservationBinding.HostID, OperationID: "other-child", Action: "create", Generation: source.Bond.Generation, MembershipGeneration: 1, BindingSHA256: digest, Binding: reservationBinding, ReservedResultBytes: protocol.BondChildResultReservation, Status: "pending"}}
	if err := engine.AdoptEjectedLocalBonds(context.Background(), "new-cluster", "standalone", binding.HostID, "eject-1", []protocol.BondRegistration{source}); err != nil {
		t.Fatalf("eject retain: %v", err)
	}
	if done, err := engine.EjectedBondRehomeComplete("new-cluster", "standalone", binding.HostID, "eject-1"); err != nil || !done {
		t.Fatalf("eject retry: %v %v", done, err)
	}
	if err := engine.AdoptEjectedLocalBonds(context.Background(), "new-cluster", "standalone", binding.HostID, "eject-1", []protocol.BondRegistration{source}); err != nil {
		t.Fatalf("eject replay: %v", err)
	}
	standalone := source.Bond
	standalone.ClusterID = "standalone"
	soloChild := &protocol.BondRequest{OperationID: "standalone-child", HostID: binding.HostID, Action: "create", Bond: standalone}
	if result, err := engine.ExecuteLocalBond(context.Background(), protocol.Command{OperationID: soloChild.OperationID, Kind: "bond-local-rehome", Bond: soloChild}, func() (func(), error) { return func() {}, nil }); err != nil || result.Status != "succeeded" {
		t.Fatalf("standalone receipt: %+v %v", result, err)
	}
	solo, err := engine.ExportRetainedLocalBonds(context.Background(), "standalone", binding.HostID)
	if err != nil || len(solo) != 1 {
		t.Fatalf("standalone export: %+v %v", solo, err)
	}
	returning := append([]protocol.BondRegistration(nil), solo...)
	returning[0].Bond.ClusterID = "old-cluster"
	if err := engine.AdoptRetainedLocalBonds(context.Background(), "standalone", "old-cluster", binding.HostID, returning); err != nil {
		t.Fatalf("return rehome: %v", err)
	}
	chain, err := loadRetainedBondRehomeChain(engine)
	if err != nil || len(chain) != 3 {
		t.Fatalf("return chain: %+v %v", chain, err)
	}

	outcomes, err := engine.LocalBondOutcomes()
	clusters := map[string]bool{}
	for _, outcome := range outcomes {
		clusters[outcome.ClusterID] = true
	}
	if err != nil || len(outcomes) != 3 || !clusters["old-cluster"] || !clusters["new-cluster"] || !clusters["standalone"] {
		t.Fatalf("source and target receipts not separated: %+v %v", outcomes, err)
	}
	after, err := os.ReadFile(journalPath)
	if err != nil || !reflect.DeepEqual(original, after) {
		t.Fatal("native predecessor journal changed during rehome")
	}
	tampered := append([]protocol.BondRegistration(nil), target...)
	tampered[0].Bond.Bindings = append([]protocol.BondBinding(nil), tampered[0].Bond.Bindings...)
	tampered[0].Bond.Bindings[0].MAC = "02:00:00:00:00:02"
	if err := engine.AdoptRetainedLocalBonds(context.Background(), "old-cluster", "new-cluster", binding.HostID, tampered); err == nil {
		t.Fatal("changed bond identity accepted")
	}
}

func TestEjectedBondRehomeRefusesLocalPendingReservation(t *testing.T) {
	e := &ManagedEngine{stateDir: t.TempDir()}
	binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-a", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	digest, err := protocol.BondBindingDigest(binding)
	if err != nil {
		t.Fatal(err)
	}
	record := protocol.BondRegistration{Bond: bond, Status: "succeeded", Reservations: []protocol.BondChildReservation{{BondID: bond.ID, HostID: binding.HostID, OperationID: "local-child", Action: "create", Generation: bond.Generation, MembershipGeneration: 1, BindingSHA256: digest, Binding: binding, ReservedResultBytes: protocol.BondChildResultReservation, Status: "pending"}}}
	if err := e.AdoptEjectedLocalBonds(context.Background(), "cluster-a", "cluster-b", binding.HostID, "eject-1", []protocol.BondRegistration{record}); err == nil || err.Error() != "ejected bond has unresolved child reservation" {
		t.Fatalf("pending local work was not refused: %v", err)
	}
}

func TestRetainedBondRehomeAdvancesWithoutBonds(t *testing.T) {
	for _, eject := range []bool{false, true} {
		t.Run(map[bool]string{false: "join", true: "eject"}[eject], func(t *testing.T) {
			state := filepath.Join(t.TempDir(), JournalDir)
			if err := os.MkdirAll(state, 0700); err != nil {
				t.Fatal(err)
			}
			e := &ManagedEngine{stateDir: state}
			binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
			old := protocol.Bond{ID: "bond-1", ClusterID: "cluster-a", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
			next := old
			next.ClusterID = "cluster-b"
			if err := e.saveRetainedBondRehome(retainedBondRehome{OldCluster: old.ClusterID, NewCluster: next.ClusterID, HostID: binding.HostID, Pairs: []retainedBondPair{{Old: old, New: next}}}); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				var err error
				if eject {
					err = e.AdoptEjectedLocalBonds(context.Background(), "cluster-b", "cluster-c", binding.HostID, "eject-1", nil)
				} else {
					err = e.AdoptRetainedLocalBonds(context.Background(), "cluster-b", "cluster-c", binding.HostID, nil)
				}
				if err != nil {
					t.Fatal(err)
				}
				e = &ManagedEngine{stateDir: state}
			}
			chain, err := loadRetainedBondRehomeChain(e)
			if err != nil || len(chain) != 2 || chain[1].Marker.NewCluster != "cluster-c" || len(chain[1].Marker.Pairs) != 0 {
				t.Fatalf("no-bond boundary after restart: %+v %v", chain, err)
			}
			if eject {
				if complete, err := e.EjectedBondRehomeComplete("cluster-b", "cluster-c", binding.HostID, "eject-1"); err != nil || !complete {
					t.Fatalf("empty eject completion lost: %v %v", complete, err)
				}
			}
			current := next
			current.ClusterID = "cluster-c"
			later := current
			later.ClusterID = "cluster-d"
			if err := e.saveRetainedBondRehome(retainedBondRehome{OldCluster: current.ClusterID, NewCluster: later.ClusterID, HostID: binding.HostID, Pairs: []retainedBondPair{{Old: current, New: later}}}); err != nil {
				t.Fatalf("retained transition after empty boundary: %v", err)
			}
			if retainedBondRehomeMatches(e, old, later, binding.HostID) {
				t.Fatal("empty boundary resurrected an earlier native predecessor")
			}
		})
	}
}

func TestEjectedBondRehomeWithoutBondsPersistsCompletion(t *testing.T) {
	e := &ManagedEngine{stateDir: filepath.Join(t.TempDir(), JournalDir)}
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := e.AdoptEjectedLocalBonds(context.Background(), "cluster-a", "cluster-b", "host-1", "eject-1", nil); err != nil {
		t.Fatal(err)
	}
	e = &ManagedEngine{stateDir: e.stateDir}
	if complete, err := e.EjectedBondRehomeComplete("cluster-a", "cluster-b", "host-1", "eject-1"); err != nil || !complete {
		t.Fatalf("no-target eject was not durable: %v %v", complete, err)
	}
}

func TestRetainedBondRehomeChainReturnsToPriorCluster(t *testing.T) {
	root := t.TempDir()
	e := &ManagedEngine{stateDir: filepath.Join(root, JournalDir)}
	binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	old := protocol.Bond{ID: "bond-1", ClusterID: "cluster-a", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	current := old
	prev := ""
	for i, dest := range []string{"cluster-b", "standalone", "cluster-a"} {
		next := current
		next.ClusterID = dest
		marker := retainedBondRehome{OldCluster: current.ClusterID, NewCluster: dest, HostID: "host-1", PreviousHash: prev, Pairs: []retainedBondPair{{Old: current, New: next}}}
		b, err := json.Marshal(marker)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		hash := hex.EncodeToString(sum[:])
		path := retainedBondRehomePath(e)
		if i > 0 {
			path = filepath.Join(root, "network/bond-rehome-hops", hash+".json")
		}
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		prev = hash
		current = next
	}
	chain, err := loadRetainedBondRehomeChain(e)
	if err != nil || len(chain) != 3 {
		t.Fatalf("chain: %v %v", chain, err)
	}
	if !retainedBondRehomeMatches(e, old, current, "host-1") {
		t.Fatal("returned identity did not trace to original native predecessor")
	}
	changed := old
	changed.Bindings = append([]protocol.BondBinding(nil), old.Bindings...)
	changed.Bindings[0].MAC = "02:00:00:00:00:02"
	if retainedBondRehomeMatches(e, changed, current, "host-1") || retainedBondRehomeRank(e, changed, current, "host-1") >= 0 {
		t.Fatal("changed predecessor binding was accepted")
	}

	bad := retainedBondRehome{OldCluster: "cluster-a", NewCluster: "other", HostID: "host-1", PreviousHash: chain[0].Hash, Pairs: []retainedBondPair{{Old: old, New: func() protocol.Bond { b := old; b.ClusterID = "other"; return b }()}}}
	b, _ := json.Marshal(bad)
	sum := sha256.Sum256(b)
	path := filepath.Join(root, "network/bond-rehome-hops", hex.EncodeToString(sum[:])+".json")
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRetainedBondRehomeChain(e); err == nil {
		t.Fatal("branched authority accepted")
	}
}
