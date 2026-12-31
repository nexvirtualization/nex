// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestStorageInitializationBlocksAuthorityChangeUntilOriginalCoreSettles(t *testing.T) {
	for _, stage := range []string{"before-native-journal", "validating", "initializing"} {
		t.Run(stage, func(t *testing.T) {
			lab := promotionLab(t, 1)
			master, candidate := lab.host("master-1"), lab.host("member-1")
			command := managedSharedLVMCommand()
			finish, err := BeginClusterResourceRemoval(context.Background(), master, command)
			if err != nil {
				t.Fatal(err)
			}
			marker := protocol.ClusterResourceMutation{Resource: protocol.ClusterResourceStorageInitialization, ResourceID: command.OperationID, OperationID: command.OperationID}
			if replica := storedReplica(t, candidate); replica == nil || !slices.Contains(replica.Replica.ResourceMutations, marker) {
				t.Fatalf("native admission preceded durable member reservation: %+v", replica)
			}
			if stage != "before-native-journal" {
				status := "pending"
				if stage == "initializing" {
					status = "needs_attention"
				}
				writeSharedInitializationJournal(t, master, command, stage, status)
			}
			finish(true, false)
			change := transferCommand("initialization-master-change", "master-change", candidate.State.HostID, master.State.HostID)
			result := ExecuteClusterTransfer(context.Background(), master, change)
			if result.Status == "succeeded" || !strings.Contains(result.Error, command.OperationID) || !strings.Contains(result.Error, "original cluster master") {
				t.Fatalf("unresolved initialization did not refuse live handoff actionably: %+v", result)
			}
			if state := peerState(t, master); state.Membership.MasterHostID != master.State.HostID || (state.Transfer != nil && state.Transfer.Frozen) {
				t.Fatalf("refused transfer changed or froze authority: %+v", state.Transfer)
			}
			lab.powerOff(master.State.HostID)
			verdict := evaluateClusterPromotion(context.Background(), candidate, "initialization-promotion", []string{master.State.HostID}, time.Second)
			check := verdictCheck(t, verdict, "storage-initialization")
			if verdict.CanPromote || verdict.ReadyToFence || check.Status != "blocked" || !strings.Contains(check.Reason, command.OperationID) {
				t.Fatalf("confirmed power-off lost the initialization reservation: %+v", verdict)
			}
			stored := storedReplica(t, candidate)
			if _, err := adoptClusterAuthorityFromReplica(context.Background(), candidate, stored.Replica, &clusterTransferRecord{Action: "promote", Role: "candidate"}); err == nil {
				t.Fatal("activation bypassed the unresolved-initialization preflight")
			}
			// Only the original Core's safely abandoned journal retires the fence;
			// an offline operator confirmation and the stale replica cannot do it.
			lab.powerOn(master.State.HostID)
			writeSharedInitializationJournal(t, master, command, "abandoned", "failed")
			pushReplicas(t, master)
			if replica := storedReplica(t, candidate); slices.Contains(replica.Replica.ResourceMutations, marker) {
				t.Fatal("settled original-Core evidence left the member's reservation stranded")
			}
			lab.powerOff(master.State.HostID)
			verdict = evaluateClusterPromotion(context.Background(), candidate, "initialization-promotion", []string{master.State.HostID}, time.Second)
			if !verdict.CanPromote {
				t.Fatalf("safe settlement did not unblock failed-master recovery: %+v", verdict)
			}
		})
	}
}

func TestStorageInitializationRequiresExactFreshReplicaAck(t *testing.T) {
	lab := promotionLab(t, 1)
	master, candidate := lab.host("master-1"), lab.host("member-1")
	command := managedSharedLVMCommand()
	pushReplicas(t, master)
	clusterReplicaMu.Lock()
	clusterReplicaPushing[master.dir] = true
	clusterReplicaMu.Unlock()
	t.Cleanup(func() {
		clusterReplicaMu.Lock()
		delete(clusterReplicaPushing, master.dir)
		clusterReplicaMu.Unlock()
	})
	if _, err := BeginClusterResourceRemoval(context.Background(), master, command); err == nil {
		t.Fatal("an older ACK authorized a new destructive initialization")
	}
	clusterReplicaMu.Lock()
	delete(clusterReplicaPushing, master.dir)
	clusterReplicaMu.Unlock()
	state, err := loadClusterStorage(master)
	key := clusterResourceMutationKey(protocol.ClusterResourceStorageInitialization, command.OperationID)
	if err != nil || state.Mutations[key] != "" {
		t.Fatalf("pre-native refusal left an unstarted reservation: %+v, %v", state.Mutations, err)
	}
	lab.drop(candidate.State.HostID, "POST:"+clusterReplicaPath)
	if _, err := BeginClusterResourceRemoval(context.Background(), master, command); err == nil {
		t.Fatal("a lost POST acknowledgement authorized native initialization")
	}
	marker := protocol.ClusterResourceMutation{Resource: protocol.ClusterResourceStorageInitialization, ResourceID: command.OperationID, OperationID: command.OperationID}
	if replica := storedReplica(t, candidate); replica == nil || !slices.Contains(replica.Replica.ResourceMutations, marker) {
		t.Fatalf("lost reply did not leave conservative member evidence: %+v", replica)
	}
	ClearClusterReplicaPostAcksForTest(master)
	lab.drop(candidate.State.HostID, "")
	finish, err := BeginClusterResourceRemoval(context.Background(), master, command)
	if err != nil {
		t.Fatalf("exact retry could not obtain fresh durable acknowledgement: %v", err)
	}
	finish(true, false)
	ClearClusterReplicaPostAcksForTest(master)
	lab.drop(candidate.State.HostID, "!*")
	if _, err := BeginClusterResourceRemoval(context.Background(), master, command); err == nil {
		t.Fatal("a member that no longer acknowledges authorized a retry")
	}
	state, err = loadClusterStorage(master)
	if err != nil || state.Mutations[key] != command.OperationID {
		t.Fatalf("failed retry dropped the earlier ambiguous reservation: %+v, %v", state.Mutations, err)
	}
}

func TestAcceptedInitializationCannotStartAfterAuthorityFreeze(t *testing.T) {
	lab := promotionLab(t, 1)
	master := lab.host("master-1")
	command := managedSharedLVMCommand()
	if err := applyResponse(master, protocol.ReportResponse{Commands: []protocol.Command{command}}); err != nil {
		t.Fatal(err)
	}
	if master.State.Journal[command.OperationID].Status != "pending" {
		t.Fatal("initialization was not durably accepted before the transfer")
	}
	freezeLabAuthority(t, lab, "freeze-before-initialization-dispatch")
	resetISCSIInspectionProbe(t, func(context.Context) bool { return true })
	setAgentSeam(t, &sharedLVMAvailable, func() bool { return true })
	ctx, cancel := context.WithCancel(context.Background())
	commands, completed := make(chan protocol.Command, 1), make(chan managedCompletion, 1)
	done := make(chan struct{})
	go func() { defer close(done); managedWorker(ctx, master.dir, master.State, commands, completed) }()
	defer func() { cancel(); <-done }()
	commands <- command
	select {
	case result := <-completed:
		if result.err != nil || result.result.Status != "failed" {
			t.Fatalf("queued initialization did not refuse frozen authority: %+v", result)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("queued initialization did not settle its admission refusal")
	}
	if _, err := os.Stat(filepath.Join(master.dir, vmhost.JournalDir, command.OperationID+".json")); !os.IsNotExist(err) {
		t.Fatalf("already queued initialization entered the native journal after freeze: %v", err)
	}
}

func TestStorageInitializationSettlementUnblocksLiveTransfer(t *testing.T) {
	lab := promotionLab(t, 1)
	master := lab.host("master-1")
	command := managedSharedLVMCommand()
	if _, err := BeginClusterResourceRemoval(context.Background(), master, command); err != nil {
		t.Fatal(err)
	}
	writeSharedInitializationJournal(t, master, command, "initializing", "needs_attention")
	change := transferCommand("settled-initialization-transfer", "master-change", "member-1", "master-1")
	if result := ExecuteClusterTransfer(context.Background(), master, change); result.Status == "succeeded" {
		t.Fatal("unresolved initialization was transferred")
	}
	writeSharedInitializationJournal(t, master, command, "abandoned", "failed")
	if replay := ExecuteClusterTransfer(context.Background(), master, change); replay.Status != "failed" {
		t.Fatalf("terminal pre-freeze refusal changed on replay: %+v", replay)
	}
	// Freeze refusals are terminal, not resumable transfers. Settlement permits
	// a new request; replay of the original ID must keep its original refusal.
	change = transferCommand("settled-initialization-new-transfer", "master-change", "member-1", "master-1")
	if result := ExecuteClusterTransfer(context.Background(), master, change); result.Status != "succeeded" {
		t.Fatalf("safe original-Core settlement did not unblock live transfer: %+v", result)
	}
}

func TestCompletedStorageInitializationRetiresFenceWithRepositorySnapshot(t *testing.T) {
	lab := promotionLab(t, 1)
	// The imported repository's volume group lease of the powered-off master reads dead.
	stubClusterSanlockHostState(t, func(string, uint64) (string, error) { return "HOST_DEAD", nil })
	master, candidate := lab.host("master-1"), lab.host("member-1")
	command := managedSharedLVMCommand()
	if _, err := BeginClusterResourceRemoval(context.Background(), master, command); err != nil {
		t.Fatal(err)
	}
	storage := sharedClusterStorage()
	dir := filepath.Join(master.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{
		"command": command, "stage": "initializing", "applied_storage": storage,
		"result": protocol.Result{OperationID: command.OperationID, Status: "succeeded", ObservedAt: time.Now().UTC()},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, command.OperationID+".json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	clusterStorageMu.Lock()
	state, err := loadClusterStorage(master)
	if err == nil {
		// Model a replica build whose storage read preceded the successful
		// journal write. The newer terminal result alone cannot clear its fence.
		var changed bool
		changed, err = settleClusterStorageInitializations(master, &state, nil)
		if changed {
			t.Error("a stale storage snapshot retired the completed initialization fence")
		}
	}
	clusterStorageMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	replica, _, err := buildClusterAuthorityReplica(master)
	if err != nil || !slices.ContainsFunc(replica.Storage, func(entry protocol.StorageRegistration) bool {
		return entry.ID == storage.ID && entry.Identity.String() == storage.Identity.String()
	}) || unresolvedStorageInitializationRefusal(replica.ResourceMutations) != nil {
		t.Fatalf("completed initialization lost its repository or kept its reservation: %+v, %v", replica, err)
	}
	// Native attachment is simulated here; VMHost's import tests exercise the
	// real journal/expectation/retry path below this boundary.
	available := false
	setAgentSeam(t, &importClusterAuthoritySharedLVM, func(_ context.Context, host *Store, _ string, desired protocol.StorageRegistration) error {
		if !available {
			return errors.New("native attachment unavailable")
		}
		if peerState(t, host).Membership.MasterHostID == host.State.HostID {
			t.Fatal("candidate activated before persisting the signed repository")
		}
		writeAppliedClusterStorage(t, host, desired)
		return nil
	})
	pushReplicas(t, master)
	lab.powerOff(master.State.HostID)
	promote := promoteCommand("completed-initialization-promotion", candidate.State.HostID)
	if result := ExecuteClusterPromotion(context.Background(), candidate, promote); result.Status == "succeeded" {
		t.Fatal("candidate activated with a completed but unimported signed repository")
	}
	if peerState(t, candidate).Membership.MasterHostID != master.State.HostID {
		t.Fatal("failed native import changed cluster authority")
	}
	available = true
	if result := ExecuteClusterPromotion(context.Background(), candidate, promote); result.Status != "succeeded" {
		t.Fatalf("restored attachment could not adopt the completed signed repository: %+v", result)
	}
	recovered, err := clusterPeerStorageList(candidate)
	if err != nil || !slices.ContainsFunc(recovered, func(entry protocol.StorageRegistration) bool {
		return entry.ID == storage.ID && entry.Name == storage.Name && entry.Identity.String() == storage.Identity.String()
	}) {
		t.Fatalf("completed signed storage was lost on promotion: %+v, %v", recovered, err)
	}
}

func TestAuthoritySharedLVMImportRejectsPausedOldMemberList(t *testing.T) {
	for _, transition := range []string{"activated", "interrupted-after-import", "cancelled-after-import"} {
		t.Run(transition, func(t *testing.T) {
			lab := promotionLab(t, 1)
			master, candidate := lab.host("master-1"), lab.host("member-1")
			captured, release := make(chan struct{}), make(chan struct{})
			handler := ClusterPeerHandler(master)
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && r.URL.Path == strings.TrimSuffix(clusterStoragePath, "/") {
					old := httptest.NewRecorder()
					handler.ServeHTTP(old, r)
					close(captured)
					<-release
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(old.Code)
					_, _ = w.Write(old.Body.Bytes())
					return
				}
				handler.ServeHTTP(w, r)
			}))
			var err error
			server.TLS, err = ClusterPeerTLSConfig(master)
			if err != nil {
				t.Fatal(err)
			}
			server.StartTLS()
			t.Cleanup(server.Close)
			t.Cleanup(func() {
				select {
				case <-release:
				default:
					close(release)
				}
			})
			clusterPeerMu.Lock()
			state, err := loadClusterPeer(candidate)
			if err == nil {
				state.MasterURL = server.URL
				err = saveClusterPeer(candidate, state)
			}
			clusterPeerMu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			reconciled := make(chan error, 1)
			go func() {
				reconciled <- reconcileClusterStorageFromMaster(ctx, candidate, 30*time.Second)
			}()
			select {
			case <-captured:
			case <-ctx.Done():
				t.Fatal("member did not fetch the old empty master list")
			}
			storage := sharedClusterStorage()
			writeAppliedClusterStorage(t, master, storage)
			pushReplicas(t, master)
			setAgentSeam(t, &importClusterAuthoritySharedLVM, func(_ context.Context, host *Store, _ string, desired protocol.StorageRegistration) error {
				writeAppliedClusterStorage(t, host, desired)
				if transition != "activated" {
					return errors.New("activation interrupted after native import")
				}
				return nil
			})
			result := ExecuteClusterTransfer(ctx, master, transferCommand("paused-list-transfer", "master-change", candidate.State.HostID, master.State.HostID))
			if (result.Status == "succeeded") != (transition == "activated") {
				t.Fatalf("unexpected authority transition: %+v", result)
			}
			if transition == "cancelled-after-import" {
				cancel := transferCommand("cancel-paused-list", "transfer-cancel", candidate.State.HostID, master.State.HostID)
				if result := ExecuteClusterTransfer(ctx, master, cancel); result.Status != "succeeded" {
					t.Fatalf("interrupted activation could not be safely cancelled: %+v", result)
				}
				lab.requireSingleMaster("after interrupted activation cancellation", master.State.HostID)
			}
			// Keep native tools off PATH. Even journaling a detach from a stale list is unsafe.
			t.Setenv("PATH", t.TempDir())
			close(release)
			select {
			case err := <-reconciled:
				if err == nil && transition != "cancelled-after-import" {
					t.Fatal("the old master's empty list remained authoritative after native adoption")
				}
			case <-ctx.Done():
				t.Fatal("stale member reconciliation did not leave the authority fence")
			}
			engine := vmhost.NewManaged(filepath.Join(candidate.dir, vmhost.JournalDir))
			local, _ := engine.AppliedStorage()
			if !slices.ContainsFunc(local, func(entry protocol.StorageRegistration) bool {
				return entry.ID == storage.ID && !entry.Tombstone && entry.Name == storage.Name &&
					entry.Generation == storage.Generation && entry.Identity.String() == storage.Identity.String()
			}) {
				t.Fatalf("the paused empty list removed the adopted signed repository: %+v", local)
			}
			managed, _ := engine.Applied(ctx)
			for _, outcome := range managed.Outcomes {
				command, _ := engine.JournaledCommand(outcome.OperationID)
				if command.StorageLifecycle != nil && command.StorageLifecycle.RepositoryID == storage.ID && command.StorageLifecycle.Action == "detach" {
					t.Fatalf("stale member work journaled a detach after native authority adoption: %+v", command)
				}
			}
		})
	}
}

func TestAuthoritySharedLVMImportCannotReviveAbortedTarget(t *testing.T) {
	for _, receipt := range []string{"same-abort", "superseded-abort", "missing-permit", "stale-positive-permit"} {
		t.Run(receipt, func(t *testing.T) {
			lab := promotionLab(t, 1)
			master, candidate := lab.host("master-1"), lab.host("member-1")
			writeAppliedClusterStorage(t, master, sharedClusterStorage())
			pushReplicas(t, master)
			stored, err := loadClusterReplica(candidate)
			if err != nil || stored == nil {
				t.Fatalf("signed authority replica is unavailable: %v", err)
			}
			// This is the activation's already-validated local intent, paused
			// before cancellation and a possible later receipt replace its permit.
			record := &clusterTransferRecord{OperationID: "aborted-storage-activation", Action: "promote", Role: "target",
				TargetHostID: candidate.State.HostID, Stage: "activate", AuthorityGeneration: stored.Replica.Generation}
			if err := saveClusterTransfer(candidate, record); err != nil {
				t.Fatal(err)
			}
			request := protocol.ClusterTransferRequest{OperationID: record.OperationID, Action: "abort"}
			expectedStage := "activate"
			if receipt != "stale-positive-permit" {
				if reply, err := abortClusterAuthorityTarget(candidate, request); err != nil || reply.Activated {
					t.Fatalf("target could not acknowledge cancellation before activation: %+v, %v", reply, err)
				}
				expectedStage = "aborted"
			}
			if receipt == "superseded-abort" {
				request.OperationID = "later-aborted-storage-activation"
				if reply, err := abortClusterAuthorityTarget(candidate, request); err != nil || reply.Activated {
					t.Fatalf("target could not acknowledge the later cancellation: %+v, %v", reply, err)
				}
			}
			if receipt == "missing-permit" {
				state := peerState(t, candidate)
				state.Transfer = nil
				if err := saveClusterPeer(candidate, state); err != nil {
					t.Fatal(err)
				}
			}
			setAgentSeam(t, &importClusterAuthoritySharedLVM, func(context.Context, *Store, string, protocol.StorageRegistration) error {
				t.Fatal("cancelled activation reached native repository adoption")
				return nil
			})
			if receipt != "stale-positive-permit" {
				if _, err := adoptClusterAuthorityFromReplica(context.Background(), candidate, stored.Replica, record); err == nil {
					t.Fatal("stale activation revived an acknowledged target cancellation")
				}
			}
			notice := protocol.ClusterAuthorityNotice{ClusterID: stored.Replica.ClusterID, OperationID: record.OperationID, Action: "promote",
				FromHostID: master.State.HostID, ToHostID: candidate.State.HostID, TargetHostID: candidate.State.HostID,
				AuthorityGeneration: stored.Replica.Generation, IssuedAt: time.Now().UTC()}
			source := peerState(t, master)
			if err := signClusterAuthorityNotice(source.CAKeyPEM, &notice); err != nil {
				t.Fatal(err)
			}
			masterMember, _ := clusterMemberByID(source.Membership, master.State.HostID)
			if _, err := activateClusterAuthority(context.Background(), candidate, masterMember,
				protocol.ClusterTransferRequest{OperationID: record.OperationID, Action: "activate", Notice: notice}); err == nil {
				t.Fatal("a delayed wire notice recreated its permit on a resumed source")
			}
			state := peerState(t, candidate)
			if state.Membership.MasterHostID != master.State.HostID ||
				(receipt == "missing-permit" && state.Transfer != nil) ||
				(receipt != "missing-permit" && (state.Transfer == nil || state.Transfer.Stage != expectedStage || state.Transfer.OperationID != request.OperationID)) {
				t.Fatalf("stale activation changed the cancelled target's authority: %+v", state.Transfer)
			}
			lab.requireSingleMaster("after stale cancelled activation", master.State.HostID)
		})
	}
}

func TestAuthoritySharedLVMImportNativeFailureKeepsCandidateInactiveAndJournaled(t *testing.T) {
	lab := promotionLab(t, 1)
	master, candidate := lab.host("master-1"), lab.host("member-1")
	storage := sharedClusterStorage()
	writeAppliedClusterStorage(t, master, storage)
	pushReplicas(t, master)
	lab.powerOff(master.State.HostID)

	// Only the native session query is simulated. The agent, VMHost command
	// validation, authority guard and durable failed-import journal are real.
	bin := t.TempDir()
	script := "#!/bin/sh\nif [ \"$*\" != '-m session -P 1' ]; then exit 2; fi\nprintf 'authority attachment unavailable\\n' >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(bin, "iscsiadm"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	promote := promoteCommand("native-import-failure-promotion", candidate.State.HostID)
	if result := ExecuteClusterPromotion(context.Background(), candidate, promote); result.Status == "succeeded" {
		t.Fatal("candidate activated without native repository access")
	}
	engine := vmhost.NewManaged(filepath.Join(candidate.dir, vmhost.JournalDir))
	managed, _ := engine.Applied(context.Background())
	outcomes := managed.Outcomes
	if len(outcomes) != 1 || outcomes[0].Status != "failed" {
		t.Fatalf("native refusal was not durably journaled after actual command validation: %+v", outcomes)
	}
	nativeOperation := outcomes[0].OperationID
	command, ok := engine.JournaledCommand(nativeOperation)
	if !ok || vmhost.ValidateManagedCommand(command) != nil || command.StorageInitialization != nil || command.Storage == nil ||
		command.Storage.ID != storage.ID || command.Storage.Generation != storage.Generation ||
		command.Storage.Source.ISCSI == nil || command.Storage.Source.ISCSI.VolumeGroup != storage.Source.ISCSI.VolumeGroup {
		t.Fatalf("native import lost the signed identity or authorized formatting: %+v", command)
	}
	if result := ExecuteClusterPromotion(context.Background(), candidate, promote); result.Status == "succeeded" {
		t.Fatal("failed native import was treated as completed on retry")
	}
	managed, _ = engine.Applied(context.Background())
	retried := managed.Outcomes
	if len(retried) != 1 || retried[0].OperationID != nativeOperation || retried[0].Status != "failed" {
		t.Fatalf("same promotion spawned another native import instead of retrying its exact journal: %+v", retried)
	}
	if peerState(t, candidate).Membership.MasterHostID != master.State.HostID {
		t.Fatal("failed native import changed cluster authority")
	}
	if observed, err := clusterPeerStorageList(candidate); err != nil || len(observed) != 0 {
		t.Fatalf("failed native import fabricated a registered repository: %+v, %v", observed, err)
	}
}

func TestStorageInitializationHistoryDoesNotBreakDemotedHostHeartbeat(t *testing.T) {
	reports := make(chan protocol.ReportRequest, 2)
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request protocol.ReportRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.Inventory == nil || request.Inventory.Managed == nil {
			http.Error(w, "invalid inventory", http.StatusBadRequest)
			return
		}
		managed := request.Inventory.Managed
		for _, result := range managed.StorageInitializations {
			if result.Valid() != nil || managed.Membership == nil || result.HostID != managed.Membership.MasterHostID {
				http.Error(w, "invalid initialization inventory", http.StatusBadRequest)
				return
			}
		}
		reports <- request
		json.NewEncoder(w).Encode(protocol.ReportResponse{})
	}))
	lab := promotionLab(t, 1)
	master := lab.host("master-1")
	master.State.Controller, master.State.TrustPEM = identity.Controller, identity.TrustPEM
	master.State.CertificatePEM, master.State.KeyPEM = identity.CertificatePEM, identity.KeyPEM
	command := managedSharedLVMCommand()
	diagnostic := "iscsiadm failed: " + strings.Repeat("device detail ", 600)
	engine := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir))
	if err := engine.RecordRefusal(context.Background(), command, diagnostic); err != nil {
		t.Fatal(err)
	}
	cfg := RunConfig{ProbeInterval: time.Second, ProbeTimeout: time.Second}
	if err := report(context.Background(), master, NewMonitor(time.Second, nil), cfg); err != nil {
		t.Fatalf("long initialization failure invalidated the master heartbeat: %v", err)
	}
	current := (<-reports).Inventory.Managed.StorageInitializations
	if len(current) != 1 || current[0].Status != "failed" || !strings.HasPrefix(current[0].Error, "iscsiadm failed: ") {
		t.Fatalf("current master lost its failed initialization diagnostic: %+v", current)
	}
	change := transferCommand("failed-initialization-history-transfer", "master-change", "member-1", "master-1")
	if result := ExecuteClusterTransfer(context.Background(), master, change); result.Status != "succeeded" {
		t.Fatalf("settled failure blocked a safe master change: %+v", result)
	}
	if err := report(context.Background(), master, NewMonitor(time.Second, nil), cfg); err != nil {
		t.Fatalf("old master initialization history rejected its member heartbeat: %v", err)
	}
	if former := (<-reports).Inventory.Managed.StorageInitializations; len(former) != 0 {
		t.Fatalf("former master still published cluster recovery observations: %+v", former)
	}
	retained, _ := engine.Applied(context.Background())
	if len(retained.StorageInitializations) != 1 || retained.StorageInitializations[0].OperationID != command.OperationID {
		t.Fatal("safe demotion deleted the original Core initialization history")
	}
}
