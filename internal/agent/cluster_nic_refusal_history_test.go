// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func nicHistoryReceipt(t *testing.T, s *Store, operationID string) clusterNICRefusal {
	t.Helper()
	spec := clusterVMTestSpec(labVMA, s.State.HostID)
	spec.ClusterID = s.State.ClusterID
	return clusterNICRefusal{OperationID: operationID, OwnerHostID: s.State.HostID, Kind: "vm-create", Request: *spec, Reason: "MAC is already reserved"}
}

func TestNICRefusalHistoryGrowthKeepsBoundedRootAndDelayedReplayFence(t *testing.T) {
	s := seedBackupMaster(t)
	first := nicHistoryReceipt(t, s, "refused-00000")
	state := clusterVMState{VMs: map[string]clusterVMRecord{}, NICRefusals: map[string]clusterNICRefusal{first.OperationID: first}}
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	before, _, err := buildClusterAuthorityReplica(s)
	if err != nil {
		t.Fatal(err)
	}
	beforeWire, err := json.Marshal(before)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 10000; i++ {
		receipt := first
		receipt.OperationID = fmt.Sprintf("refused-%05d", i)
		state.NICRefusals[receipt.OperationID] = receipt
	}
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	last := nicHistoryReceipt(t, s, "refused-after-old-cap")
	if _, err := recordNICRefusal(s, last.OwnerHostID, last.OperationID, last.Kind, last.Request, last.Reason); err != nil {
		t.Fatalf("retained history prevented a subsequent durable refusal: %v", err)
	}
	if err := confirmNICRefusalReplica(context.Background(), s, last); err != nil {
		t.Fatalf("retained history prevented acknowledgement: %v", err)
	}
	after, _, err := buildClusterAuthorityReplica(s)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(after)
	if err != nil || len(wire) > protocol.ClusterReplicaLimit || len(wire)-len(beforeWire) > 128 {
		t.Fatalf("history grew signed root: before=%d after=%d err=%v", len(beforeWire), len(wire), err)
	}
	if len(after.NICRefusals) > 160 || after.BackupManifest == nil || after.BackupManifest.NICRefusals != 10002 || after.BackupManifest.TotalBytes <= protocol.ClusterReplicaLimit {
		t.Fatalf("history was not retained outside bounded root: binding=%s manifest=%+v", after.NICRefusals, after.BackupManifest)
	}
	if err := validateClusterNICRefusalAuthority(s, after); err != nil {
		t.Fatal(err)
	}
	reopened := &Store{dir: s.dir, State: s.State}
	if _, err := normalizeClusterVMRequest(reopened, first.Request, nil, first.OperationID, true); err == nil || !strings.Contains(err.Error(), first.Reason) {
		t.Fatalf("delayed original RPC was no longer refused after history growth/restart: %v", err)
	}
	membership, err := Membership(reopened)
	if err != nil {
		t.Fatal(err)
	}
	placement := &clusterPlacementReply{Generation: membership.Generation}
	if err := clusterVMLocalPlacementBound(reopened, first.Request.ID, "define", first.OperationID, 0, nil, true, &first.Request, nil, placement); err == nil || !strings.Contains(err.Error(), "durably refused") {
		t.Fatalf("delayed reservation RPC bypassed the retained fence: %v", err)
	}
	changed := first.Request
	changed.Name = "different input"
	if _, err := recordNICRefusal(reopened, first.OwnerHostID, first.OperationID, first.Kind, changed, first.Reason); err == nil || !strings.Contains(err.Error(), "different input") {
		t.Fatalf("old operation lost its request binding: %v", err)
	}
	nextOperation := "admission-after-retained-history"
	normalized, err := normalizeVMNICs(first.Request, nil, nextOperation)
	if err != nil {
		t.Fatal(err)
	}
	if err := clusterVMLocalPlacementBound(reopened, first.Request.ID, "define", nextOperation, 0, nil, true, &normalized, nil, placement, &first.Request); err != nil {
		t.Fatalf("retained refusal history prevented a new NIC admission: %v", err)
	}
}

func TestNICRefusalHistoryAdoptionRequiresCompleteUntamperedBinding(t *testing.T) {
	master, member, _, _ := cpuPeerPair(t)
	first := nicHistoryReceipt(t, master, "refused-adoption")
	if _, err := recordNICRefusal(master, first.OwnerHostID, first.OperationID, first.Kind, first.Request, first.Reason); err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)
	stored, err := loadClusterReplica(member)
	if err != nil || stored == nil || stored.Replica.BackupManifest == nil {
		t.Fatalf("missing signed history: %+v %v", stored, err)
	}
	replica := stored.Replica
	path := clusterBackupPageFile(member, replica.BackupManifest.SHA256, 0)
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	caller, ok := clusterMemberByID(replica.Membership, master.State.HostID)
	if !ok {
		t.Fatal("replica has no authenticated master")
	}
	for _, fault := range []string{"missing", "tampered", "oversized"} {
		switch fault {
		case "missing":
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		case "tampered":
			broken := bytes.Clone(original)
			broken[len(broken)-1] ^= 1
			if err := os.WriteFile(path, broken, 0600); err != nil {
				t.Fatal(err)
			}
		case "oversized":
			if err := os.WriteFile(path, bytes.Repeat([]byte{'x'}, protocol.ClusterBackupPageLimit+1), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := acceptClusterAuthorityReplica(member, caller, replica); err == nil {
			t.Fatalf("%s history was acknowledged", fault)
		}
		if err := adoptClusterVMAuthority(member, replica); err == nil {
			t.Fatal("incomplete/corrupt history became VM authority")
		}
		state, err := loadClusterVMs(member)
		if err != nil || len(state.NICRefusals) != 0 {
			t.Fatalf("failed adoption changed local fences: %+v %v", state.NICRefusals, err)
		}
		if err := os.WriteFile(path, original, 0600); err != nil {
			t.Fatal(err)
		}
	}
	wrong := replica
	wrong.NICRefusals = bytes.Replace(replica.NICRefusals, []byte(`"count":1`), []byte(`"count":2`), 1)
	if bytes.Equal(wrong.NICRefusals, replica.NICRefusals) || adoptClusterVMAuthority(member, wrong) == nil {
		t.Fatal("descriptor with incomplete signed count was adopted")
	}
	other := first
	other.Reason = "a different authenticated outcome"
	manifest, err := stageClusterBackupAuthority(member, &protocol.ClusterBackupAuthority{NICRefusals: []protocol.ClusterNICRefusal{other}})
	if err != nil {
		t.Fatal(err)
	}
	wrong = replica
	wrong.BackupManifest = manifest
	if err := adoptClusterVMAuthority(member, wrong); err == nil {
		t.Fatal("valid pages not matching the signed refusal binding were adopted")
	}
	for range 2 {
		if err := adoptClusterVMAuthority(member, replica); err != nil {
			t.Fatal(err)
		}
	}
	state, err := loadClusterVMs(member)
	if err != nil || !reflect.DeepEqual(state.NICRefusals[first.OperationID], first) {
		t.Fatalf("adoption lost original request and outcome: %+v %v", state.NICRefusals, err)
	}
}

func TestNICRefusalHistoryPromotionRetainsDelayedRequestFence(t *testing.T) {
	lab := promotionLab(t, 1)
	master, candidate := lab.host("master-1"), lab.host("member-1")
	receipt := nicHistoryReceipt(t, master, "refused-before-promotion")
	if _, err := recordNICRefusal(master, receipt.OwnerHostID, receipt.OperationID, receipt.Kind, receipt.Request, receipt.Reason); err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)
	lab.powerOff("master-1")
	result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("promote-nic-history", "member-1"))
	if result.Status != "succeeded" {
		t.Fatalf("promotion failed: %+v", result)
	}
	state, err := loadClusterVMs(candidate)
	if err != nil || !reflect.DeepEqual(state.NICRefusals[receipt.OperationID], receipt) {
		t.Fatalf("promoted master lost the refusal: %+v %v", state.NICRefusals, err)
	}
	if _, err := normalizeClusterVMRequest(candidate, receipt.Request, nil, receipt.OperationID, true); err == nil || !strings.Contains(err.Error(), receipt.Reason) {
		t.Fatalf("promoted master admitted delayed refused request: %v", err)
	}
}

func TestNICRefusalHistoryMissingPageCannotPromote(t *testing.T) {
	lab := promotionLab(t, 1)
	master, candidate := lab.host("master-1"), lab.host("member-1")
	receipt := nicHistoryReceipt(t, master, "refused-before-incomplete-promotion")
	if _, err := recordNICRefusal(master, receipt.OwnerHostID, receipt.OperationID, receipt.Kind, receipt.Request, receipt.Reason); err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)
	stored, err := loadClusterReplica(candidate)
	if err != nil || stored == nil || stored.Replica.BackupManifest == nil {
		t.Fatalf("missing history fixture: %+v %v", stored, err)
	}
	if err := os.Remove(clusterBackupPageFile(candidate, stored.Replica.BackupManifest.SHA256, 0)); err != nil {
		t.Fatal(err)
	}
	lab.powerOff("master-1")
	result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("promote-incomplete-nic-history", "member-1"))
	if result.Status == "succeeded" || peerState(t, candidate).Membership.MasterHostID == candidate.State.HostID {
		t.Fatalf("incomplete refusal history granted master authority: %+v", result)
	}
}

func TestNICRefusalHistoryCapacityIsAdmittedBeforeSavingReceipt(t *testing.T) {
	s := seedBackupMaster(t)
	receipt := nicHistoryReceipt(t, s, "oversized-refusal")
	receipt.Request.Name = strings.Repeat("x", protocol.ClusterBackupPageLimit)
	if _, err := recordNICRefusal(s, receipt.OwnerHostID, receipt.OperationID, receipt.Kind, receipt.Request, receipt.Reason); err == nil {
		t.Fatal("receipt exceeding one authenticated page was admitted")
	}
	state, err := loadClusterVMs(s)
	if err != nil || len(state.NICRefusals) != 0 {
		t.Fatalf("capacity failure persisted an unreplicable receipt: %+v %v", state.NICRefusals, err)
	}
}

func TestNICRefusalHistoryRefusesInlineReceiptsAndKeepsBackupOnlyAuthority(t *testing.T) {
	s := seedBackupMaster(t)
	receipt := nicHistoryReceipt(t, s, "version")
	raw, err := encodeNICRefusals(map[string]clusterNICRefusal{receipt.OperationID: receipt})
	if err != nil {
		t.Fatal(err)
	}
	state := clusterVMState{VMs: map[string]clusterVMRecord{}}
	replica := protocol.ClusterAuthorityReplica{ClusterID: s.State.ClusterID, NICRefusals: raw}
	if err := mergeNICRefusalAuthority(s, &state, replica); err == nil || len(state.NICRefusals) != 0 {
		t.Fatalf("inline receipts were accepted in place of the history binding: %+v %v", state.NICRefusals, err)
	}
	run := protocol.BackupRun{OperationID: "backup-without-nic-history", Kind: protocol.BackupKindBackupNow, ClusterID: s.State.ClusterID,
		RepositoryID: "repo-1", Status: "failed", Stage: "failed", CreatedAt: time.Now().UTC()}
	if err := saveClusterBackupRun(s, run); err != nil {
		t.Fatal(err)
	}
	before, err := encodeClusterBackupAuthorityFromStore(s, nil)
	if err != nil {
		t.Fatal(err)
	}
	after, err := encodeClusterBackupAuthorityFromStoreWithNICRefusals(s, nil, nil)
	if err != nil || !reflect.DeepEqual(before, after) || after.NICRefusals != 0 || after.NICRefusalHistoryVersion != 0 || after.History != 1 {
		t.Fatalf("backup-only paging changed: before=%+v after=%+v err=%v", before, after, err)
	}
	manifest, err := stageClusterBackupAuthorityFromStore(s)
	if err != nil {
		t.Fatal(err)
	}
	replica.NICRefusals, replica.BackupManifest = nil, manifest
	if err := validateClusterNICRefusalAuthority(s, replica); err != nil {
		t.Fatalf("unrelated backup-only authority acquired an NIC prerequisite: %v", err)
	}
}

func TestNICRefusalHistoryAcknowledgementWaitsForEverySurvivorPage(t *testing.T) {
	master, member, _, _ := cpuPeerPair(t)
	config, err := ClusterPeerTLSConfig(member)
	if err != nil {
		t.Fatal(err)
	}
	var reject atomic.Bool
	reject.Store(true)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reject.Load() && r.URL.Path == clusterBackupPagePath {
			http.Error(w, "history page unavailable", http.StatusServiceUnavailable)
			return
		}
		ClusterPeerHandler(member).ServeHTTP(w, r)
	}))
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	setMemberPeerOrigin(t, master, member.State.HostID, server.URL)
	receipt := nicHistoryReceipt(t, master, "refusal-awaiting-history")
	if _, err := recordNICRefusal(master, receipt.OwnerHostID, receipt.OperationID, receipt.Kind, receipt.Request, receipt.Reason); err != nil {
		t.Fatal(err)
	}
	work, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	err = confirmNICRefusalReplica(work, master, receipt)
	cancel()
	if err == nil {
		t.Fatal("owner could settle a refusal before a ready survivor received history")
	}
	state, err := loadClusterVMs(master)
	if err != nil || !reflect.DeepEqual(state.NICRefusals[receipt.OperationID], receipt) {
		t.Fatalf("unacknowledged refusal fence was discarded: %+v %v", state.NICRefusals, err)
	}
	reject.Store(false)
	if err := confirmNICRefusalReplica(context.Background(), master, receipt); err != nil {
		t.Fatalf("exact refusal did not settle after history transfer recovered: %v", err)
	}
	stored, err := loadClusterReplica(member)
	if err != nil || stored == nil || validateClusterNICRefusalAuthority(member, stored.Replica) != nil {
		t.Fatalf("acknowledgement lacks complete authenticated history: %+v %v", stored, err)
	}
}

func TestNICRefusalAuthorityRoundTripAdoptionAndConflict(t *testing.T) {
	master, member, _, _ := cpuPeerPair(t)
	spec := clusterVMTestSpec(labVMA, member.State.HostID)
	spec.ClusterID = master.State.ClusterID
	receipt, err := recordNICRefusal(master, member.State.HostID, "refused-1", "vm-create", *spec, "MAC already in use")
	if err != nil {
		t.Fatal(err)
	}
	if err := confirmNICRefusalReplica(context.Background(), master, receipt); err != nil {
		t.Fatal(err)
	}
	replica, digest, err := buildClusterAuthorityReplica(master)
	if err != nil || len(replica.NICRefusals) == 0 {
		t.Fatalf("missing refusal section: %s %v", replica.NICRefusals, err)
	}
	wire, err := json.Marshal(replica)
	if err != nil {
		t.Fatal(err)
	}
	var decoded protocol.ClusterAuthorityReplica
	if err := json.Unmarshal(wire, &decoded); err != nil || decoded.VerifySections() != nil {
		t.Fatalf("wire sections: %v", err)
	}
	if after, err := decoded.ContentDigest(); err != nil || after != digest {
		t.Fatalf("wire digest: %s %v", after, err)
	}
	for range 2 {
		if err := adoptClusterVMAuthority(member, decoded); err != nil {
			t.Fatal(err)
		}
	}
	state, err := loadClusterVMs(member)
	if err != nil || !reflect.DeepEqual(state.NICRefusals[receipt.OperationID], receipt) {
		t.Fatalf("lost refusal after adoption: %+v %v", state.NICRefusals, err)
	}
	conflict := receipt
	conflict.Reason = "different result"
	raw, err := encodeNICRefusals(map[string]clusterNICRefusal{receipt.OperationID: conflict})
	if err != nil {
		t.Fatal(err)
	}
	decoded.NICRefusals, err = encodeNICRefusalHistory(raw)
	if err != nil {
		t.Fatal(err)
	}
	decoded.BackupManifest, err = stageClusterBackupAuthority(member, &protocol.ClusterBackupAuthority{NICRefusals: []protocol.ClusterNICRefusal{conflict}})
	if err != nil || adoptClusterVMAuthority(member, decoded) == nil {
		t.Fatal("conflicting refusal replaced the durable fence")
	}
	changed := replica
	changed.NICRefusals = nil
	if changed.VerifySections() == nil {
		t.Fatal("refusal section could be dropped")
	}
}

func TestNICRefusalMergeRejectsAcceptedOperation(t *testing.T) {
	spec := clusterVMTestSpec(labVMA, "host-1")
	receipt := clusterNICRefusal{OperationID: "refused-1", Kind: "vm-create", OwnerHostID: "host-1", Request: *spec, Reason: "in use"}
	state := clusterVMState{VMs: map[string]clusterVMRecord{spec.ID: {NICAdmissions: []clusterVMNICAdmission{{OperationID: receipt.OperationID}}}}}
	if mergeNICRefusalReceipts(&state, map[string]clusterNICRefusal{receipt.OperationID: receipt}) == nil {
		t.Fatal("refusal merged over an accepted reservation")
	}
	if raw, err := encodeNICRefusals(map[string]clusterNICRefusal{}); err != nil || raw != nil {
		t.Fatalf("empty section must be omitted: %q %v", raw, err)
	}
}
