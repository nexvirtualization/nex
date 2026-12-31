// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestLegacyNICMetadataUpdatePreservesInterfaces(t *testing.T) {
	for _, state := range []string{"running", "stopped"} {
		for _, mac := range []string{"", "52:54:00:00:00:01"} {
			t.Run(state, func(t *testing.T) {
				s := peerStore(t, "host-a", "cluster-1")
				membership := placementMembership(t, s, 1)
				previous := clusterVMTestSpec(labVMA, s.State.HostID)
				previous.NICs = []protocol.VMNIC{{NetworkID: "net-1", Model: "virtio", MAC: mac}}
				record := clusterVMRecord{ClusterID: previous.ClusterID, VMID: previous.ID, HostID: previous.HostID, Spec: *previous, State: state}
				if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{previous.ID: record}}); err != nil {
					t.Fatal(err)
				}
				request := *previous
				request.Revision++
				request.Description = "metadata edited"
				normalized, err := normalizeClusterVMRequest(s, request, previous, "legacy-metadata", false)
				if err != nil || !reflect.DeepEqual(normalized.NICs, previous.NICs) {
					t.Fatalf("metadata changed legacy NIC identities: %+v, %v", normalized.NICs, err)
				}
				if err := clusterVMLocalUpdatePlacement(s, previous.ID, "update-reserve", "legacy-metadata", previous, &normalized, nil, &clusterPlacementReply{Generation: membership.Generation}, &request); err != nil {
					t.Fatal(err)
				}
				if _, err := loadClusterVMs(s); err != nil {
					t.Fatalf("legacy-preserving admission could not reload: %v", err)
				}
			})
		}
	}
}

func TestNICAdmissionRejectsNoncanonicalRawBeforePersistence(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	placementMembership(t, s, 1)
	for _, mac := range []string{"52-54-00-aa-bb-cc", "52:54:00:AA:BB:CC"} {
		raw := clusterVMTestSpec(labVMA, s.State.HostID)
		raw.NICs = []protocol.VMNIC{{NetworkID: "net-1", Model: "virtio", MAC: mac}}
		if _, err := normalizeClusterVMRequest(s, *raw, nil, "malformed-request", true); err == nil {
			t.Fatalf("noncanonical raw input was accepted: %q", mac)
		}
		if state, err := loadClusterVMs(s); err != nil || len(state.VMs) != 0 {
			t.Fatalf("invalid input poisoned VM authority: %v, %+v", err, state)
		}
	}
	raw := clusterVMTestSpec(labVMA, s.State.HostID)
	raw.NICs = []protocol.VMNIC{{NetworkID: "net-1", Model: "virtio", MAC: "52:54:00:aa:bb:cc"}}
	if _, err := normalizeClusterVMRequest(s, *raw, nil, "valid-request", true); err != nil {
		t.Fatalf("subsequent valid input refused: %v", err)
	}
}

func TestNICAdmissionRejectsMalformedAuthenticatedMember(t *testing.T) {
	master, member, server, _ := cpuPeerPair(t)
	client, err := ClusterPeerClient(member, server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	for i, mac := range []string{"52-54-00-aa-bb-cc", "52:54:00:AA:BB:CC"} {
		raw := clusterVMTestSpec(labVMA, member.State.HostID)
		raw.ClusterID = master.State.ClusterID
		raw.NICs = []protocol.VMNIC{{NetworkID: "net-1", Model: "virtio", MAC: mac}}
		body, _ := json.Marshal(clusterVMRequest{VMID: raw.ID, Action: "define", Create: true, OperationID: []string{"hyphenated-member", "uppercase-member"}[i], VM: raw, NormalizeNICs: true})
		response, err := client.Post(server.URL+clusterVMPath+raw.ID, "application/json", strings.NewReader(string(body)))
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusConflict {
			t.Fatalf("invalid member request status = %d", response.StatusCode)
		}
		state, err := loadClusterVMs(master)
		if err != nil || len(state.VMs) != 0 {
			t.Fatalf("member poisoned durable VM authority: %+v, %v", state, err)
		}
	}
}

func TestMemberNICMaintenanceRefusalSettlesReservedIntent(t *testing.T) {
	master, member, _, _ := cpuPeerPair(t)
	drainOnMaster(t, master, member)
	if err := PushClusterAuthorityReplicas(context.Background(), master, time.Second); err != nil {
		t.Fatal(err)
	}
	if err := clusterHostInMaintenance(member, member.State.HostID); err == nil {
		t.Fatal("member did not receive the maintenance refusal")
	}
	raw := clusterVMTestSpec(labVMA, member.State.HostID)
	raw.ClusterID = master.State.ClusterID
	raw.NICs = []protocol.VMNIC{{NetworkID: "net-1", Model: "virtio"}}
	command := protocol.Command{OperationID: "member-maintenance-refusal", Kind: "vm-create", VM: raw, NormalizeNICs: true}
	engine := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir))
	if _, err := engine.ReserveVMNormalization(context.Background(), command); err != nil {
		t.Fatal(err)
	}
	result, err := runManagedCommand(context.Background(), engine, member, command)
	if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "maintenance") || engine.VMNormalizationPending(command.OperationID) {
		t.Fatalf("member's definite early refusal was not settled: %+v, %v", result, err)
	}
	state, err := loadClusterVMs(master)
	if err != nil || len(state.VMs) != 0 || state.NICRefusals[command.OperationID].OperationID != command.OperationID {
		t.Fatalf("master did not durably fence refused member operation: %+v, %v", state, err)
	}
	restarted := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir))
	if _, resumed, err := resumePendingVMNormalization(context.Background(), member, restarted); err != nil || resumed {
		t.Fatalf("member refusal resumed after restart: %v, %v", resumed, err)
	}
}

// Recording a first-attempt refusal would trigger an authority push and possibly
// a lockspace join for a new NFS lease, which can outlast the member's timeout.
func TestMasterRefusesAMembersFirstAttemptWithoutRecordingIt(t *testing.T) {
	master, member, _, _ := cpuPeerPair(t)
	// Only the master knows of the drain, so the member asks and the master refuses.
	drainOnMaster(t, master, member)
	setAgentSeam(t, &prepareClusterStorageLeaseForPush, func(context.Context, *Store) error {
		t.Error("the refusal waited on an authority push")
		return errors.New("lease preparation is not expected")
	})
	raw := clusterVMTestSpec(labVMA, member.State.HostID)
	raw.ClusterID = master.State.ClusterID
	raw.NICs = []protocol.VMNIC{{NetworkID: "net-1", Model: "virtio"}}
	command := protocol.Command{OperationID: "member-first-attempt", Kind: "vm-create", VM: raw, NormalizeNICs: true}
	engine := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir))
	result, err := runManagedCommand(context.Background(), engine, member, command)
	if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "maintenance") || engine.VMNormalizationPending(command.OperationID) {
		t.Fatalf("the master's refusal of a first attempt = %+v, %v", result, err)
	}
	previous := *raw
	previous.NICs = []protocol.VMNIC{}
	var normalized protocol.VMCreateSpec
	err = clusterVMUpdateRequestPeer(withClusterVMFirstAttempt(context.Background()), member, raw.ID, "update-reserve", "member-first-edit", &previous, raw, nil, &normalized)
	var refusal nicAdmissionRefusal
	if !errors.As(err, &refusal) || !strings.Contains(refusal.receipt.Reason, "maintenance") {
		t.Fatalf("the master's refusal of a first edit = %v", err)
	}
	if state, err := loadClusterVMs(master); err != nil || len(state.VMs) != 0 || len(state.NICRefusals) != 0 {
		t.Fatalf("the master recorded its refusal of a first attempt: %+v, %v", state, err)
	}
}

// drainOnMaster puts member in maintenance in the master's membership only.
func drainOnMaster(t *testing.T, master, member *Store) {
	t.Helper()
	peer, err := loadClusterPeer(master)
	if err != nil {
		t.Fatal(err)
	}
	for i := range peer.Membership.Members {
		if peer.Membership.Members[i].HostID == member.State.HostID {
			peer.Membership.Members[i].Maintenance = true
			peer.Membership.Members[i].MaintenanceSince = time.Now().UTC()
		}
	}
	if err := saveClusterPeer(master, peer); err != nil {
		t.Fatal(err)
	}
}

// A refusal is final unrecorded only where no other master can still hold the request.
// A host that asked another master before it was promoted, or that admitted the request itself
// while it was the master, takes the recorded path.
func TestFirstAttemptRefusalIsUnrecordedOnlyWhenNoOtherMasterWasAsked(t *testing.T) {
	master, member, _, _ := cpuPeerPair(t)
	// The master's own create with an explicit MAC address is refused as it is normalized.
	create := func(operationID string, askedFirst ...string) (*clusterVMFirstAttempt, error) {
		ctx := withClusterVMFirstAttempt(context.Background())
		attempt := clusterVMFirstAttemptOf(ctx)
		for _, host := range askedFirst {
			attempt.ask(host)
		}
		vm := clusterVMTestSpec(labVMB, master.State.HostID)
		vm.ClusterID = master.State.ClusterID
		vm.NICs = []protocol.VMNIC{{ID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", NetworkID: "net-1", Model: "virtio", MAC: "52:54:00:aa:bb:cd"}}
		var normalized protocol.VMCreateSpec
		return attempt, clusterVMDefineNormalizedRequestPeer(ctx, master, *vm, operationID, &normalized)
	}
	var refusal nicAdmissionRefusal
	attempt, err := create("master-first-create")
	if !errors.As(err, &refusal) || refusal.receipt.OwnerHostID != "" || !reflect.DeepEqual(attempt.asked, []string{master.State.HostID}) {
		t.Fatalf("the master's refusal of its own first attempt = %v, asked %v", err, attempt.asked)
	}
	// A: this host asked the old master before it was promoted.
	if _, err = create("master-after-promotion", member.State.HostID); !errors.As(err, &refusal) || refusal.receipt.OwnerHostID != master.State.HostID {
		t.Fatalf("a promoted host's refusal after asking another master = %v", err)
	}
	state, err := loadClusterVMs(master)
	if _, recorded := state.NICRefusals["master-after-promotion"]; err != nil || !recorded || len(state.NICRefusals) != 1 {
		t.Fatalf("refusals on the master = %+v, %v", state.NICRefusals, err)
	}
	// B: this host admitted the request itself while it was the master.
	vm := clusterVMTestSpec(labVMA, member.State.HostID)
	vm.ClusterID = master.State.ClusterID
	vm.NICs = []protocol.VMNIC{{NetworkID: "net-1", Model: "virtio"}}
	ctx := withClusterVMFirstAttempt(context.Background())
	clusterVMFirstAttemptOf(ctx).ask(member.State.HostID)
	command := protocol.Command{OperationID: "member-after-demotion", Kind: "vm-create", VM: vm, NormalizeNICs: true}
	if err = confirmNICAdmissionRefusal(ctx, member, command, errors.New("leases are being prepared")); !errors.As(err, &refusal) || refusal.receipt.OwnerHostID != member.State.HostID {
		t.Fatalf("a demoted host's refusal after admitting as master = %v", err)
	}
	if state, err = loadClusterVMs(master); err != nil || state.NICRefusals[command.OperationID].OwnerHostID != member.State.HostID {
		t.Fatalf("refusals on the master = %+v, %v", state.NICRefusals, err)
	}
	// Nothing asked: the owner settles alone, in plain words when the master cannot be reached.
	command.OperationID = "member-unasked"
	unreachable := &url.Error{Op: "Post", URL: "https://master.example.invalid", Err: errors.New("connection refused")}
	if err = confirmNICAdmissionRefusal(withClusterVMFirstAttempt(context.Background()), member, command, unreachable); !errors.As(err, &refusal) ||
		refusal.receipt.Reason != "The cluster master cannot be reached; try again once it is back." {
		t.Fatalf("an unasked refusal = %v", err)
	}
	if state, err = loadClusterVMs(master); err != nil || len(state.NICRefusals) != 2 {
		t.Fatalf("refusals on the master = %+v, %v", state.NICRefusals, err)
	}
}

func TestMemberNICRefusalCannotRejectAcceptedReservation(t *testing.T) {
	master, member, _, _ := cpuPeerPair(t)
	raw := clusterVMTestSpec(labVMA, member.State.HostID)
	raw.ClusterID = master.State.ClusterID
	raw.NICs = []protocol.VMNIC{{NetworkID: "net-1", Model: "virtio"}}
	command := protocol.Command{OperationID: "accepted-member-create", Kind: "vm-create", VM: raw, NormalizeNICs: true}
	normalized, err := normalizeVMNICs(*raw, nil, command.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	state := clusterVMState{VMs: map[string]clusterVMRecord{raw.ID: {ClusterID: raw.ClusterID, VMID: raw.ID, HostID: raw.HostID, CreateOperationID: command.OperationID, State: "defined", Spec: normalized, NICAdmissions: []clusterVMNICAdmission{{OperationID: command.OperationID, Request: *raw, Normalized: normalized}}}}}
	if err := saveClusterVMs(master, state); err != nil {
		t.Fatal(err)
	}
	failure := confirmNICAdmissionRefusal(context.Background(), member, command, errors.New("local admission is unavailable"))
	var refused nicAdmissionRefusal
	if failure == nil || errors.As(failure, &refused) {
		t.Fatalf("accepted operation was negatively fenced: %v", failure)
	}
	state, err = loadClusterVMs(master)
	if err != nil || len(state.NICRefusals) != 0 || state.VMs[raw.ID].CreateOperationID != command.OperationID {
		t.Fatalf("accepted reservation was replaced: %+v, %v", state, err)
	}
	// Nor is it refused unrecorded when the owner calls the request a first attempt.
	drainOnMaster(t, master, member)
	var again protocol.VMCreateSpec
	err = clusterVMDefineNormalizedRequestPeer(withClusterVMFirstAttempt(context.Background()), member, *raw, command.OperationID, &again)
	if err == nil || errors.As(err, &refused) {
		t.Fatalf("a first attempt of an accepted operation was refused unrecorded: %v", err)
	}
	state, err = loadClusterVMs(master)
	if err != nil || len(state.NICRefusals) != 0 || state.VMs[raw.ID].CreateOperationID != command.OperationID {
		t.Fatalf("accepted reservation was replaced: %+v, %v", state, err)
	}
}
