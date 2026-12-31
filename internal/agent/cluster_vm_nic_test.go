// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestNativeMACObservationBindsGenerationAndRejectsMixedRequest(t *testing.T) {
	master, member, _, _ := cpuPeerPair(t)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	var selected protocol.ClusterMember
	for _, candidate := range membership.Members {
		if candidate.HostID == member.State.HostID {
			selected = candidate
		}
	}
	previous := checkNativeMACClaims
	t.Cleanup(func() { checkNativeMACClaims = previous })
	calls := 0
	checkNativeMACClaims = func(_ context.Context, exclude string, macs []string) error {
		calls++
		if exclude != "" || !reflect.DeepEqual(macs, []string{"52:54:00:00:00:01"}) {
			return errors.New("mismatched MAC observation")
		}
		return nil
	}
	request := clusterPlacementRequest{Generation: membership.Generation, OperationID: "mac-probe-1", MACClaims: &clusterMACClaims{MACs: []string{"52:54:00:00:00:01"}}}
	if err := requestClusterMACClaims(context.Background(), master, selected, request); err != nil || calls != 1 {
		t.Fatalf("authenticated MAC observation: %v, calls %d", err, calls)
	}
	request.Generation++
	if err := requestClusterMACClaims(context.Background(), master, selected, request); err == nil || calls != 1 {
		t.Fatalf("stale generation reached native inventory: %v, calls %d", err, calls)
	}
	request.Generation = membership.Generation
	request.Command.Kind = "vm-create"
	if err := requestClusterMACClaims(context.Background(), master, selected, request); err == nil || calls != 1 {
		t.Fatalf("mixed request reached native inventory: %v, calls %d", err, calls)
	}
	request.Command.Kind = ""
	checkNativeMACClaims = func(context.Context, string, []string) error { return errors.New("unreadable native inventory") }
	if err := requestClusterMACClaims(context.Background(), master, selected, request); err == nil {
		t.Fatal("unreadable native inventory admitted a MAC claim")
	}
}

func TestConcurrentMasterMACClaimsHaveOneWinner(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	membership := placementMembership(t, s, 1)
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for _, id := range []string{"11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"} {
		vm := clusterVMTestSpec(id, s.State.HostID)
		vm.NICs = []protocol.VMNIC{{NetworkID: "net-1", Model: "virtio", MAC: "52:54:00:00:00:01"}}
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- clusterVMLocalPlacementBound(s, vm.ID, "define", "create-"+id, 0, nil, true, vm, nil, &clusterPlacementReply{Generation: membership.Generation})
		}()
	}
	wg.Wait()
	close(results)
	winners := 0
	for err := range results {
		if err == nil {
			winners++
		}
	}
	if winners != 1 {
		t.Fatalf("concurrent MAC admissions: %d winners", winners)
	}
	state, err := loadClusterVMs(s)
	if err != nil || len(state.VMs) != 1 {
		t.Fatalf("durable claim count %d, %v", len(state.VMs), err)
	}
}

func TestNICNormalizationExactRetryAndRetainedIdentity(t *testing.T) {
	raw := protocol.VMCreateSpec{ID: "vm-1", NICs: []protocol.VMNIC{{NetworkID: "net-1", Model: "virtio"}, {NetworkID: "net-2", Model: "virtio"}}}
	first, err := normalizeVMNICs(raw, nil, "op-1")
	if err != nil || first.NICs[0].ID == "" || first.NICs[0].MAC == "" || first.NICs[1].ID == first.NICs[0].ID || first.NICs[1].MAC == first.NICs[0].MAC {
		t.Fatalf("normalization: %+v, %v", first.NICs, err)
	}
	retry, err := normalizeVMNICs(raw, nil, "op-1")
	if err != nil || !reflect.DeepEqual(first, retry) || raw.NICs[0].ID != "" || raw.NICs[0].MAC != "" {
		t.Fatal("normalization changed the raw request or reallocated an exact retry")
	}
	next := first
	next.NICs = []protocol.VMNIC{first.NICs[1], first.NICs[0]}
	next.NICs[1].MAC = "52:54:00:00:00:99"
	normalized, err := normalizeVMNICs(next, &first, "op-2")
	if err != nil || !reflect.DeepEqual(next, normalized) {
		t.Fatalf("retained identity: %+v, %v", normalized.NICs, err)
	}
	next.NICs[0].ID = "unknown"
	if _, err := normalizeVMNICs(next, &first, "op-2"); err == nil {
		t.Fatal("unknown NIC identity accepted")
	}
}

func TestNICReservationBindsRawRequestAcrossReload(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	membership := placementMembership(t, s, 1)
	raw := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", s.State.HostID)
	raw.NICs = []protocol.VMNIC{{NetworkID: "net-1", Model: "virtio"}}
	normalized, err := normalizeClusterVMRequest(s, *raw, nil, "normalize-create", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := clusterVMLocalPlacementBound(s, raw.ID, "define", "normalize-create", 0, nil, true, &normalized, nil, &clusterPlacementReply{Generation: membership.Generation}, raw); err != nil {
		t.Fatal(err)
	}
	retry, err := normalizeClusterVMRequest(s, *raw, nil, "normalize-create", true)
	if err != nil || !reflect.DeepEqual(retry, normalized) {
		t.Fatalf("durable normalized retry: %+v, %v", retry, err)
	}
	changed := *raw
	changed.NICs = []protocol.VMNIC{normalized.NICs[0]}
	if _, err := normalizeClusterVMRequest(s, changed, nil, "normalize-create", true); err == nil {
		t.Fatal("changing automatic allocation into an explicit address bypassed exact input binding")
	}
	state, err := loadClusterVMs(s)
	if err != nil || len(state.VMs[raw.ID].NICAdmissions) != 1 || !reflect.DeepEqual(state.VMs[raw.ID].Spec, normalized) {
		t.Fatalf("normalized owner state was lost: %+v, %v", state.VMs[raw.ID], err)
	}
	corrupt := state.VMs[raw.ID]
	corrupt.NICAdmissions[0].Normalized.NICs[0].MAC = "52:54:00:ff:ff:ff"
	if err := validateNICAdmissions(corrupt); err == nil {
		t.Fatal("accepted a receipt with a changed automatic allocation")
	}
}

func TestNICNormalizationAdmissionRefusalIsFinalAfterRestart(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", s.State.HostID)
	vm.NICs = []protocol.VMNIC{{NetworkID: "missing-network", Model: "virtio"}}
	command := protocol.Command{OperationID: "normalize-restart", Kind: "vm-create", VM: vm, NormalizeNICs: true}
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	engine := vmhost.NewManaged(dir)
	if _, err := engine.ReserveVMNormalization(context.Background(), command); err != nil {
		t.Fatal(err)
	}
	result, err := runManagedCommand(context.Background(), engine, s, command)
	if err != nil || result.Status != "failed" || engine.VMNormalizationPending(command.OperationID) {
		t.Fatalf("definite admission refusal = %+v, %v", result, err)
	}
	if state, err := loadClusterVMs(s); err != nil || state.NICRefusals[command.OperationID].OperationID != command.OperationID {
		t.Fatalf("missing network refusal was not durably fenced: %+v, %v", state, err)
	}
	restarted := vmhost.NewManaged(dir)
	completion, resumed, err := resumePendingVMNormalization(context.Background(), s, restarted)
	if err != nil || resumed || restarted.VMNormalizationPending(command.OperationID) {
		t.Fatalf("restart retried a definite refusal: %+v, resumed=%v, err=%v", completion, resumed, err)
	}
	request, found := restarted.JournaledRequest(command.OperationID)
	if !found || !reflect.DeepEqual(request, command) {
		t.Fatal("restart lost the exact raw request")
	}
	if result, err := runManagedCommand(context.Background(), restarted, s, command); err != nil || result.Status != "failed" {
		t.Fatalf("refused operation was retried after restart: %+v, %v", result, err)
	}
}

// A member's refusal of a local VM's create settles on the member: nothing of it reached the
// master, which is down, so no master receipt can be waited for. The NIC is on the member's own
// bridge; a network the member does not know could be a cluster network, so only the master
// could refuse that one.
func TestMemberRefusesALocalVMCreateWithoutItsMaster(t *testing.T) {
	lab, _, member, local := localVMLab(t)
	writeAppliedClusterNetwork(t, member, protocol.NetworkRegistration{ID: "local-br", ClusterID: "cluster-1", HostID: member.State.HostID, Name: "nex0 untagged", Kind: "bridge", Source: "br0", Uplink: "nex0"})
	lab.powerOff("master-1")
	vm := local
	vm.ID, vm.Name = labVMB, "Refused local guest"
	vm.Folder = protocol.StorageFolder(vm.Name, vm.ID)
	vm.NICs = []protocol.VMNIC{{ID: "nic-from-another-vm", NetworkID: "local-br", Model: "virtio", MAC: "52:54:00:12:34:56"}}
	command := protocol.Command{OperationID: "local-create-refused", Kind: "vm-create", VM: &vm, NormalizeNICs: true}
	engine := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir))
	if _, err := engine.ReserveVMNormalization(context.Background(), command); err != nil {
		t.Fatal(err)
	}
	result, err := runManagedCommand(context.Background(), engine, member, command)
	if err != nil || result.Status != "failed" || engine.VMNormalizationPending(command.OperationID) {
		t.Fatalf("local refusal without the master = %+v, %v", result, err)
	}
}

func TestNICNormalizationLostMasterReplyRetainsExactReservation(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	membership := placementMembership(t, s, 1)
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", s.State.HostID)
	vm.NICs = []protocol.VMNIC{{NetworkID: "net-1", Model: "virtio"}}
	raw := protocol.Command{OperationID: "normalize-lost-reply", Kind: "vm-create", VM: vm, NormalizeNICs: true}
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if _, err := vmhost.NewManaged(dir).ReserveVMNormalization(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	normalized, err := normalizeClusterVMRequest(s, *vm, nil, raw.OperationID, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := clusterVMLocalPlacementBound(s, vm.ID, "define", raw.OperationID, 0, nil, true, &normalized, nil, &clusterPlacementReply{Generation: membership.Generation}, vm); err != nil {
		t.Fatal(err)
	}
	// The master's durable save happened, but its acknowledgement never reached the owner.
	restarted := vmhost.NewManaged(dir)
	if !restarted.VMNormalizationPending(raw.OperationID) {
		t.Fatal("owner lost its raw request")
	}
	retry, err := normalizeClusterVMRequest(s, *vm, nil, raw.OperationID, true)
	if err != nil || !reflect.DeepEqual(retry, normalized) {
		t.Fatalf("master did not return its exact prior allocation: %+v, %v", retry, err)
	}
}

func TestNICRefusalFencesPositiveReservationAndFinalizesOwner(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	membership, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", s.State.HostID)
	vm.NICs = []protocol.VMNIC{{NetworkID: "net-1", Model: "virtio"}}
	command := protocol.Command{OperationID: "nic-refused", Kind: "vm-create", VM: vm, NormalizeNICs: true}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	if _, err := engine.ReserveVMNormalization(context.Background(), command); err != nil {
		t.Fatal(err)
	}
	failure := localNICInputRefusal(context.Background(), s, command.OperationID, command.Kind, *vm, nicInputRefusal("address is already claimed"))
	var refusal nicAdmissionRefusal
	if !errors.As(failure, &refusal) {
		t.Fatalf("refusal did not receive replica confirmation: %v", failure)
	}
	body, err := json.Marshal(clusterVMRequest{VMID: vm.ID, Action: "define", OperationID: command.OperationID, NICRefusal: &refusal.receipt, NICRefusalReplicated: true})
	if err != nil || decodeNICInputRefusal(body, s.State.HostID, vm.ID, command.OperationID, command.Kind, *vm) == nil {
		t.Fatalf("exact master refusal was not accepted: %v", err)
	}
	if decodeNICInputRefusal(body, s.State.HostID, vm.ID, command.OperationID, "vm-update", *vm) != nil {
		t.Fatal("accepted a refusal for a different operation kind")
	}
	normalized, err := normalizeVMNICs(*vm, nil, command.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if err := clusterVMLocalPlacementBound(s, vm.ID, "define", command.OperationID, 0, nil, true, &normalized, nil, &clusterPlacementReply{Generation: membership.Generation}, vm); err == nil {
		t.Fatal("a positive reservation bypassed the durable refusal")
	}
	result, err := engine.RejectVMNormalization(context.Background(), command, refusal.receipt.Reason)
	if err != nil || result.Status != "failed" || engine.VMNormalizationPending(command.OperationID) {
		t.Fatalf("owner refusal result = %+v, %v", result, err)
	}
	restarted := &Store{dir: s.dir, State: s.State}
	if _, err := normalizeClusterVMRequest(restarted, *vm, nil, command.OperationID, true); err == nil {
		t.Fatal("restart forgot the rejection fence")
	}
}

func TestNICRefusalPeerAcknowledgementFinalizesExactOwnerIntent(t *testing.T) {
	master, member, _, _ := cpuPeerPair(t)
	vm := clusterVMTestSpec(labVMA, member.State.HostID)
	vm.ClusterID = master.State.ClusterID
	vm.NICs = []protocol.VMNIC{{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", NetworkID: "net-1", Model: "virtio", MAC: "52:54:00:aa:bb:cc"}}
	command := protocol.Command{OperationID: "peer-nic-refusal", Kind: "vm-create", VM: vm, NormalizeNICs: true}
	engine := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir))
	if _, err := engine.ReserveVMNormalization(context.Background(), command); err != nil {
		t.Fatal(err)
	}
	var normalized protocol.VMCreateSpec
	err := clusterVMDefineNormalizedRequestPeer(context.Background(), member, *vm, command.OperationID, &normalized)
	var refusal nicAdmissionRefusal
	if !errors.As(err, &refusal) {
		t.Fatalf("missing acknowledged refusal: %v", err)
	}
	result, err := engine.RejectVMNormalization(context.Background(), command, refusal.receipt.Reason)
	if err != nil || result.Status != "failed" {
		t.Fatalf("owner refusal = %+v, %v", result, err)
	}
	if err = clusterVMDefineNormalizedRequestPeer(context.Background(), member, *vm, command.OperationID, &normalized); !errors.As(err, &refusal) {
		t.Fatalf("exact retry lost its refusal: %v", err)
	}
}

func TestLegacyNICNormalizationRequiresUnchangedExplicitMACs(t *testing.T) {
	previous := protocol.VMCreateSpec{ID: "vm-1", NICs: []protocol.VMNIC{{NetworkID: "net-1", Model: "virtio"}}}
	request := previous
	request.NICs = []protocol.VMNIC{previous.NICs[0]}
	request.NICs[0].MAC = protocol.NICMAC(previous.ID, 0, previous.NICs[0])
	if _, err := normalizeVMNICs(request, &previous, "op-1"); err != nil {
		t.Fatal(err)
	}
	request.NICs[0].NetworkID = "net-2"
	if _, err := normalizeVMNICs(request, &previous, "op-1"); err == nil {
		t.Fatal("combined legacy normalization and network edit accepted")
	}
}

func TestClusterMACClaimsIncludePendingUpdateAndRecovery(t *testing.T) {
	for _, stage := range []string{"committed", "pending update", "pending recovery"} {
		t.Run(stage, func(t *testing.T) {
			spec := protocol.VMCreateSpec{ID: "other", NICs: []protocol.VMNIC{{MAC: "52:54:00:00:00:01"}}}
			record := clusterVMRecord{}
			switch stage {
			case "committed":
				record.Spec = spec
			case "pending update":
				record.PendingUpdate = &clusterVMPendingUpdate{Next: spec}
			case "pending recovery":
				record.PendingRecoveryResultSpec = &spec
			}
			state := clusterVMState{VMs: map[string]clusterVMRecord{"other": record}}
			if err := clusterNICClaimsRefusal(state, protocol.VMCreateSpec{ID: "new", NICs: spec.NICs}); err == nil {
				t.Fatal("conflicting MAC admitted")
			}
			if err := clusterNICClaimsRefusal(state, spec); err != nil {
				t.Fatal("VM's own retained address refused")
			}
		})
	}
}

// nicIdentityVM stores a VM created through NIC admission, as the Controller creates every VM.
func nicIdentityVM(t *testing.T, s *Store, membership protocol.ClusterMembership) protocol.VMCreateSpec {
	t.Helper()
	raw := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", s.State.HostID)
	raw.NICs = []protocol.VMNIC{{NetworkID: "net-1", Model: "virtio"}}
	created, err := normalizeClusterVMRequest(s, *raw, nil, "create-op", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := clusterVMLocalPlacementBound(s, raw.ID, "define", "create-op", 0, nil, true, &created, nil, &clusterPlacementReply{Generation: membership.Generation}, raw); err != nil {
		t.Fatal(err)
	}
	return created
}

// Core derives some vm-updates itself (an ISO change, the CPU vendor pin) from the current
// definition, without NIC normalization. Their NICs are the VM's own, so the master accepts
// them; one that changes an interface still needs admission.
func TestCoreDerivedUpdateKeepsNICIdentityWithoutAdmission(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	membership := placementMembership(t, s, 1)
	created := nicIdentityVM(t, s, membership)
	placement := &clusterPlacementReply{Generation: membership.Generation}
	changed := created
	changed.Revision++
	changed.NICs = []protocol.VMNIC{created.NICs[0]}
	changed.NICs[0].MAC = "52:54:00:aa:bb:cc"
	if err := clusterVMLocalUpdatePlacement(s, created.ID, "update-reserve", "changed-nic", &created, &changed, nil, placement); err == nil {
		t.Fatal("unadmitted NIC change accepted")
	}
	derived := created
	derived.Revision++
	derived.Description = "ejected"
	if err := clusterVMLocalUpdatePlacement(s, created.ID, "update-reserve", "derived-op", &created, &derived, nil, placement); err != nil {
		t.Fatalf("derived update refused: %v", err)
	}
	state, err := loadClusterVMs(s)
	if err != nil || state.VMs[created.ID].PendingUpdate == nil || len(state.VMs[created.ID].NICAdmissions) != 1 {
		t.Fatalf("derived update state: %+v, %v", state.VMs[created.ID], err)
	}
}

// A VM whose address another VM already holds, on a host the per-host check never sees, keeps
// working: only a claim the VM does not hold yet is refused, and an owner confirmation claims nothing.
func TestClusterMACClaimRefusalIgnoresAddressesAVMAlreadyHolds(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	membership := placementMembership(t, s, 1)
	mine := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", s.State.HostID)
	other := clusterVMTestSpec("22222222-2222-4222-8222-222222222222", "host-b")
	mine.NICs = []protocol.VMNIC{{NetworkID: "net-1", Model: "virtio", MAC: "52:54:00:00:00:01"}}
	other.NICs = mine.NICs
	state := clusterVMState{VMs: map[string]clusterVMRecord{
		mine.ID:  {ClusterID: mine.ClusterID, VMID: mine.ID, HostID: mine.HostID, State: "stopped", Spec: *mine},
		other.ID: {ClusterID: other.ClusterID, VMID: other.ID, HostID: other.HostID, State: "stopped", Spec: *other},
	}}
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	edited := *mine
	edited.Description = "edited"
	if err := clusterNICClaimsRefusal(state, edited); err != nil {
		t.Fatalf("unchanged address refused: %v", err)
	}
	added := edited
	added.NICs = append(slices.Clone(mine.NICs), protocol.VMNIC{NetworkID: "net-1", Model: "virtio", MAC: "52:54:00:00:00:02"})
	other.NICs = added.NICs[1:]
	state.VMs[other.ID] = clusterVMRecord{ClusterID: other.ClusterID, VMID: other.ID, HostID: other.HostID, State: "stopped", Spec: *other}
	if err := clusterNICClaimsRefusal(state, added); err == nil {
		t.Fatal("a newly added address another VM holds was admitted")
	}
	if err := clusterVMLocalPlacementBound(s, mine.ID, "define", "", 0, nil, false, mine, nil, &clusterPlacementReply{Generation: membership.Generation}); err != nil {
		t.Fatalf("owner confirmation refused: %v", err)
	}
}

// Only the create and a pending update keep a receipt: once an update commits or aborts, its
// retry is answered by the owner's journal, so the replicated record stops growing with every edit.
func TestNICAdmissionsAreDroppedOnceTheirUpdateSettles(t *testing.T) {
	for _, outcome := range []string{"update-commit", "update-abort"} {
		t.Run(outcome, func(t *testing.T) {
			s := peerStore(t, "host-a", "cluster-1")
			membership := placementMembership(t, s, 1)
			created := nicIdentityVM(t, s, membership)
			request := created
			request.Revision++
			request.Description = "edited"
			next, err := normalizeClusterVMRequest(s, request, &created, "edit-op", false)
			if err != nil {
				t.Fatal(err)
			}
			if err := clusterVMLocalUpdatePlacement(s, created.ID, "update-reserve", "edit-op", &created, &next, nil, &clusterPlacementReply{Generation: membership.Generation}, &request); err != nil {
				t.Fatal(err)
			}
			if state, err := loadClusterVMs(s); err != nil || len(state.VMs[created.ID].NICAdmissions) != 2 {
				t.Fatalf("pending update lost its receipt: %+v, %v", state.VMs[created.ID], err)
			}
			evidence := vmhost.VMUpdateEvidence{OperationID: "edit-op", Status: "succeeded", Previous: created, Current: next}
			if outcome == "update-abort" {
				evidence.Status = "failed"
			}
			if err := clusterVMLocalUpdate(s, created.ID, outcome, "edit-op", nil, nil, &evidence); err != nil {
				t.Fatal(err)
			}
			state, err := loadClusterVMs(s)
			if admissions := state.VMs[created.ID].NICAdmissions; err != nil || len(admissions) != 1 || admissions[0].OperationID != "create-op" {
				t.Fatalf("settled update kept its receipt: %+v, %v", admissions, err)
			}
		})
	}
}

// A receipt is only recorded if the replicated authority can still hold it; otherwise the
// definition is refused before any state is saved, as a refusal receipt is.
func TestNICAdmissionRefusedWhenReplicaWouldNotFit(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	membership := placementMembership(t, s, 1)
	state := clusterVMState{VMs: map[string]clusterVMRecord{}}
	for i := range 400 {
		filler := clusterVMTestSpec(fmt.Sprintf("00000000-0000-4000-8000-%012d", i), "host-b")
		filler.Description = strings.Repeat("x", 4096)
		state.VMs[filler.ID] = clusterVMRecord{ClusterID: filler.ClusterID, VMID: filler.ID, HostID: filler.HostID, State: "stopped", Spec: *filler}
	}
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	raw := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", s.State.HostID)
	raw.NICs = []protocol.VMNIC{{NetworkID: "net-1", Model: "virtio"}}
	created, err := normalizeClusterVMRequest(s, *raw, nil, "create-op", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := clusterVMLocalPlacementBound(s, raw.ID, "define", "create-op", 0, nil, true, &created, nil, &clusterPlacementReply{Generation: membership.Generation}, raw); err == nil {
		t.Fatal("receipt recorded beyond the replica limit")
	}
	if after, err := loadClusterVMs(s); err != nil || len(after.VMs) != 400 {
		t.Fatalf("refused admission was saved: %d VMs, %v", len(after.VMs), err)
	}
}

func TestPendingNICNormalizationsDoNotStarve(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	placementMembership(t, s, 1)
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	for i, id := range []string{"11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"} {
		vm := clusterVMTestSpec(id, s.State.HostID)
		vm.NICs = []protocol.VMNIC{{NetworkID: "missing-network", Model: "virtio"}}
		cmd := protocol.Command{OperationID: fmt.Sprintf("normalize-pending-%d", i), Kind: "vm-create", VM: vm, NormalizeNICs: true}
		if _, err := engine.ReserveVMNormalization(context.Background(), cmd); err != nil {
			t.Fatal(err)
		}
	}
	seen := map[string]bool{}
	for i := 0; i < 2; i++ {
		completion, resumed, err := resumePendingVMNormalization(context.Background(), s, engine)
		if err != nil || !resumed {
			t.Fatalf("resume: %v %v", resumed, err)
		}
		seen[completion.result.OperationID] = true
	}
	if len(seen) != 2 {
		t.Fatalf("pending operations starved: %v", seen)
	}
}

// A receipt whose MAC differs from the one requested is refused: a create keeps the MAC the
// operator chose.
func TestNICReceiptKeepsTheRequestedMAC(t *testing.T) {
	raw := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-1")
	raw.NICs = []protocol.VMNIC{{NetworkID: "net-1", Model: "virtio", MAC: "52:54:00:00:00:01"}}
	normalized := *raw
	id, seedMAC := nicSeed(raw.ID, "create-op", 0)
	normalized.NICs = []protocol.VMNIC{{ID: id, NetworkID: "net-1", Model: "virtio", MAC: seedMAC}}
	record := clusterVMRecord{VMID: raw.ID, NICAdmissions: []clusterVMNICAdmission{{OperationID: "create-op", Request: *raw, Normalized: normalized}}}
	if err := validateNICAdmissions(record); err == nil {
		t.Fatal("a create accepted a receipt with a different MAC")
	}
}

// Physical devices ride in the definition the master commits, so a replacement Controller re-adopts them.
func TestClusterVMUpdateCommitKeepsDevicesInMasterRecord(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	const vm = "11111111-1111-4111-8111-111111111112"
	previous := clusterVMTestSpec(vm, "host-a")
	if err := clusterVMLocal(s, vm, "define", nil, true, previous, nil); err != nil {
		t.Fatal(err)
	}
	next := *previous
	next.Revision, next.Devices = 1, []protocol.VMDevice{{Address: "0000:0a:00.0", VendorID: "10de", DeviceID: "2204", Name: "graphics"}}
	if err := clusterVMLocalUpdate(s, vm, "update-reserve", "update-devices", previous, &next, nil); err != nil {
		t.Fatal(err)
	}
	evidence := vmhost.VMUpdateEvidence{OperationID: "update-devices", Status: "succeeded", Previous: *previous, Current: next}
	if err := clusterVMLocalUpdate(s, vm, "update-commit", "update-devices", nil, nil, &evidence); err != nil {
		t.Fatal(err)
	}
	if got := mustLoadClusterVMs(t, s).VMs[vm].Spec.Devices; !reflect.DeepEqual(got, next.Devices) {
		t.Fatalf("master record devices = %v", got)
	}
}

// A VM that holds devices is host-bound: no move, live migration or relocation after host loss is admitted.
func TestClusterVMWithDevicesIsRefusedEveryMove(t *testing.T) {
	record := clusterVMRecord{Spec: protocol.VMCreateSpec{Devices: []protocol.VMDevice{{Address: "0000:0a:00.0", VendorID: "10de", DeviceID: "2204"}}}}
	for _, sourceOff := range []bool{false, true} {
		if err := clusterVMMigrationRefusal(record, protocol.ClusterMembership{}, nil, "host-b", sourceOff); err == nil || err.Error() != protocol.VMHostBoundRefusal {
			t.Fatalf("move with sourceOff=%t = %v", sourceOff, err)
		}
	}
}

func TestNativeMACObservationReturnsPeerRefusalReason(t *testing.T) {
	master, member, _, _ := cpuPeerPair(t)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	selected, ok := clusterMemberByID(membership, member.State.HostID)
	if !ok {
		t.Fatal("member missing")
	}
	status, reason := http.StatusBadRequest, "invalid native MAC observation"
	peerHandler := ClusterPeerHandler(member)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != clusterPlacementPath {
			peerHandler.ServeHTTP(w, r)
			return
		}
		if _, err := AuthenticateClusterMaster(member, r); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(clusterPlacementReply{Error: reason})
	}))
	server.TLS, err = ClusterPeerTLSConfig(member)
	if err != nil {
		t.Fatal(err)
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	if err := AdvertiseClusterPeerOrigin(context.Background(), member, server.URL); err != nil {
		t.Fatal(err)
	}
	membership, err = Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	selected, _ = clusterMemberByID(membership, member.State.HostID)
	request := clusterPlacementRequest{Generation: membership.Generation, OperationID: "mac-refusal", MACClaims: &clusterMACClaims{MACs: []string{"52:54:00:00:00:01"}}}
	for _, code := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusConflict} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			status = code
			err := requestClusterMACClaims(context.Background(), master, selected, request)
			if err == nil || !strings.Contains(err.Error(), reason) {
				t.Fatalf("lost peer refusal reason: %v", err)
			}
		})
	}
	status, reason = http.StatusConflict, "MAC address 52:54:00:00:00:01 is already used by VM another-guest"
	var refused nicInputRefusal
	if err := requestClusterMACClaims(context.Background(), master, selected, request); !errors.As(err, &refused) {
		t.Fatalf("MAC conflict lost definite refusal: %v", err)
	}
	status, reason = http.StatusUnauthorized, "peer rejected\nprivate diagnostic"
	if err := requestClusterMACClaims(context.Background(), master, selected, request); err == nil || strings.Contains(err.Error(), "private diagnostic") {
		t.Fatalf("unsafe peer refusal was exposed: %v", err)
	}
}
