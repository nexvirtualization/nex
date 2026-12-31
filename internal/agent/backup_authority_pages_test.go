// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestClusterBackupPagedAuthorityRetainsMoreThanFiveThousandRuns(t *testing.T) {
	lab := promotionLab(t, 1)
	master, candidate := lab.host("master-1"), lab.host("member-1")
	if err := os.MkdirAll(clusterBackupRunsPath(master), 0700); err != nil {
		t.Fatal(err)
	}
	stamp := time.Date(2026, 9, 27, 0, 0, 0, 0, time.UTC)
	const runCount = 160
	for i := 0; i < runCount; i++ {
		run := protocol.BackupRun{
			OperationID: fmt.Sprintf("run-%05d", i), Kind: protocol.BackupKindBackupNow,
			ClusterID: "cluster-1", RepositoryID: "repo-1", Stage: "failed", Status: "failed",
			Error: strings.Repeat("x", 8<<10), CreatedAt: stamp,
		}
		if run.Valid() != nil {
			t.Fatal("test run is invalid")
		}
		body, err := json.Marshal(run)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(clusterBackupRunsPath(master), run.OperationID+".json"), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	receipt := protocol.BackupMetadataReceipt{OperationID: "receipt-large", Kind: "backup-policy-upsert",
		IntentSHA256: fmt.Sprintf("%064x", 3), Status: "succeeded", ObservedAt: stamp}
	if err := saveClusterBackupMetadataReceipt(master, receipt); err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)
	stored, err := loadClusterReplica(candidate)
	if err != nil || stored == nil || stored.Replica.BackupManifest == nil {
		t.Fatalf("paged replica: %#v %v", stored, err)
	}
	if body, err := json.Marshal(stored.Replica); err != nil || len(body) > protocol.ClusterReplicaLimit {
		t.Fatalf("replica body length %d: %v", len(body), err)
	}
	if stored.Replica.BackupManifest.TotalBytes <= protocol.ClusterReplicaLimit {
		t.Fatalf("authority did not exceed replica body limit: %+v", stored.Replica.BackupManifest)
	}
	auth, err := loadClusterBackupAuthorityPages(candidate, stored.Replica.BackupManifest)
	if err != nil {
		t.Fatal(err)
	}
	if len(auth.History) != runCount || auth.History[0].OperationID != "run-00000" || auth.History[runCount-1].OperationID != fmt.Sprintf("run-%05d", runCount-1) ||
		len(auth.MetadataReceipts) != 1 || auth.MetadataReceipts[0].OperationID != receipt.OperationID {
		t.Fatalf("paged authority incomplete: runs=%d receipts=%d", len(auth.History), len(auth.MetadataReceipts))
	}
	manifest := stored.Replica.BackupManifest
	wrongCounts := *manifest
	wrongCounts.History--
	if _, err := loadClusterBackupAuthorityPages(candidate, &wrongCounts); err == nil {
		t.Fatal("mismatched manifest counts were accepted")
	}
	first := clusterBackupPageFile(candidate, manifest.SHA256, 0)
	page, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(first); err != nil {
		t.Fatal(err)
	}
	if _, err := loadClusterReplica(candidate); err == nil {
		t.Fatal("missing page left replica verified")
	}
	caller, ok := clusterMemberByID(peerState(t, candidate).Membership, master.State.HostID)
	if !ok {
		t.Fatal("master missing from membership")
	}
	if _, err := acceptClusterAuthorityReplica(candidate, caller, stored.Replica); err == nil {
		t.Fatal("missing page was acknowledged")
	}
	pushReplicas(t, master)
	if _, err := loadClusterReplica(candidate); err != nil {
		t.Fatalf("retry did not repair missing page: %v", err)
	}
	if manifest.PageCount < 2 {
		t.Fatal("expected multiple pages")
	}
	second := clusterBackupPageFile(candidate, manifest.SHA256, 1)
	other, err := os.ReadFile(second)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(second); err != nil {
		t.Fatal(err)
	}
	if err := PushClusterAuthorityReplicas(context.Background(), master, 20*time.Second); err != nil {
		t.Fatalf("resumed page push: %v", err)
	}
	if restored, err := os.ReadFile(second); err != nil || !bytes.Equal(restored, other) {
		t.Fatalf("missing middle page was not restored: %v", err)
	}
	if err := os.WriteFile(first, other, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadClusterReplica(candidate); err == nil {
		t.Fatal("out-of-order page left replica verified")
	}
	page[0] ^= 1
	if err := os.WriteFile(first, page, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadClusterReplica(candidate); err == nil {
		t.Fatal("tampered page left replica verified")
	}
}

func TestClusterBackupAuthorityPagesRetainRestoreManifestDigest(t *testing.T) {
	s := seedBackupMaster(t)
	run := protocol.BackupRun{OperationID: "restore-bound", Kind: protocol.BackupKindRestoreNew,
		ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1", RecoveryPointID: "point-1",
		NewVMID: "22222222-2222-4222-8222-222222222222", ManifestSHA256: strings.Repeat("a", 64),
		Stage: "placement", Status: "needs_attention", CreatedAt: time.Now().UTC()}
	if err := saveClusterBackupRun(s, run); err != nil {
		t.Fatal(err)
	}
	auth, err := ClusterBackupAuthorityRefs(s)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := stageClusterBackupAuthority(s, auth)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := loadClusterBackupAuthorityPages(s, manifest)
	if err != nil || len(recovered.History) != 1 || recovered.History[0].ManifestSHA256 != run.ManifestSHA256 {
		t.Fatalf("paged takeover lost immutable restore digest: %+v err=%v", recovered, err)
	}
}

func TestClusterBackupActivationSwitchesAllStoresWithPeerRecord(t *testing.T) {
	s := seedBackupMaster(t)
	old := testPolicy()
	old.ID = "old-policy"
	if err := saveClusterBackupPolicies(s, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{old.ID: old}}); err != nil {
		t.Fatal(err)
	}
	newPolicy := testPolicy()
	stamp := time.Now().UTC()
	run := protocol.BackupRun{OperationID: "run-new", Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1",
		RepositoryID: "repo-1", Stage: "failed", Status: "failed", CreatedAt: stamp}
	receipt := protocol.BackupMetadataReceipt{
		OperationID: "receipt-1", Kind: "backup-policy-upsert", IntentSHA256: fmt.Sprintf("%064x", 1),
		Status: "succeeded", ObservedAt: time.Now().UTC(),
	}
	auth := &protocol.ClusterBackupAuthority{Definitions: []protocol.BackupPolicy{newPolicy}, History: []protocol.BackupRun{run},
		MetadataReceipts: []protocol.BackupMetadataReceipt{receipt}}
	root, rollback, release, err := stageClusterBackupAuthorityActivation(s, auth, 7)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	before, err := loadClusterBackupPolicies(s)
	if err != nil || before.Policies[old.ID].ID != old.ID {
		t.Fatalf("old tree disappeared before peer commit: %#v %v", before, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	crashedBefore, err := OpenStore(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	s = crashedBefore
	beforeRestart, err := loadClusterBackupPolicies(s)
	if err != nil || beforeRestart.Policies[old.ID].ID != old.ID {
		t.Fatalf("restart before commit lost old tree: %#v %v", beforeRestart, err)
	}
	peer := peerState(t, s)
	peer.BackupActiveRoot = root
	if err := saveClusterPeer(s, peer); err != nil {
		t.Fatal(err)
	}
	after, err := loadClusterBackupPolicies(s)
	if err != nil || len(after.Policies) != 1 || after.Policies[newPolicy.ID].ID != newPolicy.ID {
		t.Fatalf("new tree unavailable after peer commit: %#v %v", after, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	crashedAfter, err := OpenStore(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	s = crashedAfter
	t.Cleanup(func() { _ = s.Close() })
	afterRestart, err := loadClusterBackupPolicies(s)
	if err != nil || afterRestart.Policies[newPolicy.ID].ID != newPolicy.ID {
		t.Fatalf("restart after commit lost new tree: %#v %v", afterRestart, err)
	}
	receipts, err := listClusterBackupMetadataReceipts(s)
	if err != nil || len(receipts) != 1 || receipts[0].OperationID != receipt.OperationID {
		t.Fatalf("receipt missing after commit: %#v %v", receipts, err)
	}
	if root != peer.BackupActiveRoot {
		t.Fatal("peer root changed")
	}
	if runs, err := listClusterBackupRuns(s); err != nil || len(runs) != 1 || runs[0].OperationID != run.OperationID {
		t.Fatalf("run missing after commit: %#v %v", runs, err)
	}
	rollback() // Simulates a late save error after the peer file was renamed.
	if _, err := os.Stat(filepath.Join(s.dir, root)); err != nil {
		t.Fatalf("active tree was deleted after late error: %v", err)
	}
	peer.BackupActiveRoot = ""
	if err := saveClusterPeer(s, peer); err != nil {
		t.Fatal(err)
	}
	rollback()
	restored, err := loadClusterBackupPolicies(s)
	if err != nil || restored.Policies[old.ID].ID != old.ID {
		t.Fatalf("old tree unavailable after rollback: %#v %v", restored, err)
	}
}

func TestClusterBackupAuthorityPageReadIsBounded(t *testing.T) {
	s := seedBackupMaster(t)
	run := protocol.BackupRun{OperationID: "run-page-bound", Kind: protocol.BackupKindBackupNow,
		ClusterID: "cluster-1", RepositoryID: "repo-1", Stage: "failed", Status: "failed", CreatedAt: time.Now().UTC()}
	manifest, err := stageClusterBackupAuthority(s, &protocol.ClusterBackupAuthority{History: []protocol.BackupRun{run}})
	if err != nil {
		t.Fatalf("v2 fixture failed: %+v %v", manifest, err)
	}
	if err := os.Truncate(clusterBackupPageFile(s, manifest.SHA256, 0), 1<<30); err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, err := readClusterBackupPage(s, manifest, 0); err == nil {
		t.Fatal("oversized sparse page was accepted")
	}
	runtime.ReadMemStats(&after)
	if after.TotalAlloc-before.TotalAlloc > 2<<20 {
		t.Fatalf("oversized page allocated %d bytes", after.TotalAlloc-before.TotalAlloc)
	}
}

// pushLargeHistory pushes a replica that carries tens of MiB of run history. A cluster push gets
// 20 seconds per member in production; with the race detector on a loaded runner this history
// alone takes longer, so these tests allow a budget that only a hang can use up.
func pushLargeHistory(t *testing.T, master *Store) {
	t.Helper()
	if err := PushClusterAuthorityReplicas(context.Background(), master, 5*time.Minute); err != nil {
		t.Fatalf("replica push: %v", err)
	}
}

func TestClusterBackupAuthorityV2PeerTransferAndCorruptRetry(t *testing.T) {
	lab := promotionLab(t, 1)
	master, candidate := lab.host("master-1"), lab.host("member-1")
	pushReplicas(t, master)
	if err := os.MkdirAll(clusterBackupRunsPath(master), 0700); err != nil {
		t.Fatal(err)
	}
	stamp := time.Date(2026, 9, 27, 0, 0, 0, 0, time.UTC)
	const initialRuns = 32
	for i := 0; i < initialRuns; i++ {
		run := protocol.BackupRun{OperationID: fmt.Sprintf("run-%05d", i), Kind: protocol.BackupKindBackupNow,
			ClusterID: "cluster-1", RepositoryID: "repo-1", Stage: "failed", Status: "failed",
			Error: strings.Repeat("x", 32<<10), CreatedAt: stamp}
		body, err := json.Marshal(run)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(clusterBackupRunsPath(master), run.OperationID+".json"), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	started := time.Now()
	pushLargeHistory(t, master)
	runtime.ReadMemStats(&after)
	t.Logf("v2 transfer elapsed=%s allocated=%d bytes", time.Since(started), after.TotalAlloc-before.TotalAlloc)
	record, err := loadClusterReplica(candidate)
	if err != nil || record == nil || record.Replica.BackupManifest == nil {
		t.Fatalf("candidate did not acknowledge v2 authority: %#v %v", record, err)
	}
	manifest := record.Replica.BackupManifest
	if manifest.TotalBytes <= protocol.ClusterReplicaLimit || manifest.PageCount < 4 {
		t.Fatalf("authority did not span multiple pages: %+v", manifest)
	}
	auth, err := loadClusterBackupAuthorityPages(candidate, manifest)
	if err != nil || auth == nil || len(auth.History) != initialRuns {
		t.Fatalf("candidate lost retained history: %#v %v", auth, err)
	}
	wrong := *manifest
	wrong.History--
	if _, err := loadClusterBackupAuthorityPages(candidate, &wrong); err == nil {
		t.Fatal("v2 mismatched record count was accepted")
	}
	wrong = *manifest
	wrong.TotalBytes--
	if _, err := loadClusterBackupAuthorityPages(candidate, &wrong); err == nil {
		t.Fatal("v2 mismatched byte count was accepted")
	}
	wrong = *manifest
	wrong.PageCount++
	if _, err := loadClusterBackupAuthorityPages(candidate, &wrong); err == nil {
		t.Fatal("v2 missing final page was accepted")
	}
	page := clusterBackupPageFile(candidate, manifest.SHA256, 0)
	original, err := os.ReadFile(page)
	if err != nil {
		t.Fatal(err)
	}
	corrupt := append([]byte(nil), original...)
	corrupt[0] ^= 1
	if err := os.WriteFile(page, corrupt, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadClusterReplica(candidate); err == nil {
		t.Fatal("corrupt v2 page remained promotable")
	}
	clusterBackupStagedMu.Lock()
	clusterBackupVerifiedAt[stagedReplicaSlot(candidate)] = time.Time{} // The hourly re-verification falls due.
	clusterBackupStagedMu.Unlock()
	if checks := ClusterReplicaChecks(candidate, time.Minute); len(checks) != 1 || checks[0].Status != "failed" {
		t.Fatalf("the member's probe did not report the corrupt page: %#v", checks)
	}
	if err := PushClusterAuthorityReplicas(context.Background(), master, 5*time.Minute); err != nil {
		t.Fatalf("corrupt staging retry failed: %v", err)
	}
	if repaired, err := os.ReadFile(page); err != nil || !bytes.Equal(repaired, original) {
		t.Fatalf("corrupt page was not repaired: %v", err)
	}
	beforeBytes := clusterBackupBlobBytes(t, candidate)
	for i := initialRuns; i < initialRuns+2; i++ {
		beforeWireBytes := lab.pageDataBytes.Load()
		run := protocol.BackupRun{OperationID: fmt.Sprintf("run-%05d", i), Kind: protocol.BackupKindBackupNow,
			ClusterID: "cluster-1", RepositoryID: "repo-1", Stage: "failed", Status: "failed",
			Error: strings.Repeat("x", 32<<10), CreatedAt: stamp}
		body, err := json.Marshal(run)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(clusterBackupRunsPath(master), run.OperationID+".json"), body, 0600); err != nil {
			t.Fatal(err)
		}
		pushLargeHistory(t, master)
		// Records are packed, so an append resends at most the final page.
		if sent := lab.pageDataBytes.Load() - beforeWireBytes; sent == 0 || sent > protocol.ClusterBackupPageLimit {
			t.Fatalf("one appended run transferred %d page bytes", sent)
		}
		nextBytes := clusterBackupBlobBytes(t, candidate)
		if nextBytes-beforeBytes <= 0 || nextBytes-beforeBytes > protocol.ClusterBackupPageLimit {
			t.Fatalf("one appended run stored %d new blob bytes", nextBytes-beforeBytes)
		}
		beforeBytes = nextBytes
	}
	latest, err := loadClusterReplica(candidate)
	if err != nil || latest == nil || latest.Replica.BackupManifest == nil || latest.Replica.BackupManifest.History != initialRuns+2 {
		t.Fatalf("incremental replica lost history: %#v %v", latest, err)
	}
	if dirs := clusterBackupBundleDirs(t, candidate); dirs > 2 {
		t.Fatalf("old authority bundles were not collected: %d", dirs)
	}
	beforeMembership := peerState(t, master).Membership
	lab.powerOff("master-1")
	result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("op-v2-large-promote", "member-1"))
	if result.Status != "succeeded" {
		t.Fatalf("incremental authority promotion = %#v", result)
	}
	requirePromoted(t, lab, candidate, beforeMembership)
	runs, err := listClusterBackupRuns(candidate)
	if err != nil || len(runs) != initialRuns+2 || runs[0].OperationID != "run-00000" || runs[len(runs)-1].OperationID != fmt.Sprintf("run-%05d", initialRuns+1) {
		t.Fatalf("promoted authority lost retained runs: %d %v", len(runs), err)
	}
}

func clusterBackupBlobBytes(t *testing.T, s *Store) int64 {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(s.dir, clusterBackupBlobDir))
	if err != nil {
		t.Fatal(err)
	}
	var total int64
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			t.Fatal(err)
		}
		total += info.Size()
	}
	return total
}

func clusterBackupBundleDirs(t *testing.T, s *Store) int {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(s.dir, clusterBackupPageDir))
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, entry := range entries {
		if entry.IsDir() && !strings.HasPrefix(entry.Name(), ".stage-") {
			count++
		}
	}
	return count
}

func TestBackupAuthorityAbandonedStageIsCollected(t *testing.T) {
	s := seedBackupMaster(t)
	first, err := newClusterBackupStage(s)
	if err != nil {
		t.Fatal(err)
	}
	page := []byte("abandoned page")
	clusterBackupBlobMu.Lock()
	hash, err := storeClusterBackupBlob(s, page)
	if err == nil {
		err = os.Link(clusterBackupBlobFile(s, hash), filepath.Join(first, "0000"))
	}
	clusterBackupBlobMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	// Model restart: the on-disk stage survives, but the active-process list does not.
	clusterBackupBlobMu.Lock()
	delete(activeClusterBackupStages, first)
	clusterBackupBlobMu.Unlock()
	second, err := newClusterBackupStage(s)
	if err != nil {
		t.Fatal(err)
	}
	defer releaseClusterBackupStage(second)
	if _, err := os.Stat(first); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("abandoned stage survived restart: %v", err)
	}
	if _, err := os.Stat(clusterBackupBlobFile(s, hash)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("abandoned blob survived restart: %v", err)
	}
	third, err := newClusterBackupStage(s)
	if err != nil {
		t.Fatal(err)
	}
	defer releaseClusterBackupStage(third)
	if _, err := os.Stat(second); err != nil {
		t.Fatalf("active stage was collected: %v", err)
	}
}

func TestSignedBackupAuthorityWaitsForReceiptRunTransaction(t *testing.T) {
	lab := promotionLab(t, 1)
	master, candidate := lab.host("master-1"), lab.host("member-1")
	pushReplicas(t, master)
	stamp := time.Date(2026, 9, 27, 0, 0, 0, 0, time.UTC)
	receipt := protocol.BackupMetadataReceipt{OperationID: "receipt-transaction", Kind: "backup-policy-upsert",
		IntentSHA256: fmt.Sprintf("%064x", 1), Status: "succeeded", ObservedAt: stamp}
	run := protocol.BackupRun{OperationID: "run-transaction", Kind: protocol.BackupKindBackupNow,
		ClusterID: "cluster-1", RepositoryID: "repo-1", Stage: "failed", Status: "failed", CreatedAt: stamp}
	if err := os.MkdirAll(clusterBackupReceiptsPath(master), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(clusterBackupRunsPath(master), 0700); err != nil {
		t.Fatal(err)
	}
	clusterBackupAuthorityMu.Lock()
	locked := true
	defer func() {
		if locked {
			clusterBackupAuthorityMu.Unlock()
		}
	}()
	body, _ := json.Marshal(receipt)
	if err := os.WriteFile(filepath.Join(clusterBackupReceiptsPath(master), receipt.OperationID+".json"), body, 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- PushClusterAuthorityReplicas(context.Background(), master, 20*time.Second) }()
	select {
	case err := <-done:
		t.Fatalf("signed push completed inside receipt/run transaction: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	body, _ = json.Marshal(run)
	if err := os.WriteFile(filepath.Join(clusterBackupRunsPath(master), run.OperationID+".json"), body, 0600); err != nil {
		t.Fatal(err)
	}
	clusterBackupAuthorityMu.Unlock()
	locked = false
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	replica, err := loadClusterReplica(candidate)
	if err != nil || replica == nil {
		t.Fatalf("replica after settlement: %v", err)
	}
	auth, err := loadClusterBackupAuthorityPages(candidate, replica.Replica.BackupManifest)
	if err != nil || auth == nil || len(auth.MetadataReceipts) != 1 || len(auth.History) != 1 {
		t.Fatalf("signed authority has a mixed receipt/run state: %#v %v", auth, err)
	}
}

func TestClusterBackupAuthorityV2PromotionStagesBeforeMasterFlip(t *testing.T) {
	s := seedBackupMaster(t)
	run := protocol.BackupRun{OperationID: "run-inherited", Kind: protocol.BackupKindBackupNow,
		ClusterID: "cluster-1", RepositoryID: "repo-1", Stage: "reserved", Status: "pending", CreatedAt: time.Now().UTC()}
	auth := &protocol.ClusterBackupAuthority{History: []protocol.BackupRun{run}}
	manifest, err := stageClusterBackupAuthority(s, auth)
	if err != nil {
		t.Fatalf("v2 staging: %+v %v", manifest, err)
	}
	oldRoot := peerState(t, s).BackupActiveRoot
	page := clusterBackupPageFile(s, manifest.SHA256, 0)
	original, err := os.ReadFile(page)
	if err != nil {
		t.Fatal(err)
	}
	corrupt := append([]byte(nil), original...)
	corrupt[len(corrupt)-1] ^= 1
	if err := os.WriteFile(page, corrupt, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := stageClusterBackupAuthorityActivationPages(s, manifest, 9); err == nil {
		t.Fatal("corrupt authority activated")
	}
	if peerState(t, s).BackupActiveRoot != oldRoot {
		t.Fatal("failed staging changed active backup root")
	}
	if err := os.WriteFile(page, original, 0600); err != nil {
		t.Fatal(err)
	}
	root, rollback, release, err := stageClusterBackupAuthorityActivationPages(s, manifest, 9)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if peerState(t, s).BackupActiveRoot != oldRoot {
		t.Fatal("staging activated before peer commit")
	}
	peer := peerState(t, s)
	peer.BackupActiveRoot = root
	if err := saveClusterPeer(s, peer); err != nil {
		t.Fatal(err)
	}
	rollback()
	retained, err := loadClusterBackupRun(s, run.OperationID)
	if err != nil || retained.Status != "needs_attention" {
		t.Fatalf("inherited run not retained safely: %#v %v", retained, err)
	}
}

func TestClusterBackupAuthorityV2PromotionRetainsHistory(t *testing.T) {
	lab := promotionLab(t, 1)
	master, candidate := lab.host("master-1"), lab.host("member-1")
	first := protocol.BackupRun{OperationID: "run-v1-seed", Kind: protocol.BackupKindBackupNow,
		ClusterID: "cluster-1", RepositoryID: "repo-1", Stage: "failed", Status: "failed", CreatedAt: time.Now().UTC()}
	if err := saveClusterBackupRun(master, first); err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)
	run := protocol.BackupRun{OperationID: "run-v2-promote", Kind: protocol.BackupKindBackupNow,
		ClusterID: "cluster-1", RepositoryID: "repo-1", Stage: "failed", Status: "failed", CreatedAt: time.Now().UTC()}
	if err := saveClusterBackupRun(master, run); err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)
	replica, err := loadClusterReplica(candidate)
	if err != nil || replica == nil || replica.Replica.BackupManifest == nil {
		t.Fatalf("candidate does not hold v2 authority: %#v %v", replica, err)
	}
	before := peerState(t, master).Membership
	lab.powerOff("master-1")
	result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("op-v2-promote", "member-1"))
	if result.Status != "succeeded" {
		t.Fatalf("v2 promotion = %#v", result)
	}
	requirePromoted(t, lab, candidate, before)
	retained, err := loadClusterBackupRun(candidate, run.OperationID)
	if err != nil || retained.OperationID != run.OperationID || retained.Status != run.Status {
		t.Fatalf("promoted master lost v2 run: %#v %v", retained, err)
	}
}

func TestBackupAuthorityV2AllowsOtherRunsBeforeSettlement(t *testing.T) {
	s := seedBackupMaster(t)
	stamp := time.Date(2026, 9, 27, 0, 0, 0, 0, time.UTC)
	run := protocol.BackupRun{OperationID: "run-reserved", Kind: protocol.BackupKindBackupNow,
		ClusterID: "cluster-1", RepositoryID: "repo-1", RecoveryPointID: "run-reserved", PointPath: testBackupPointPath("cluster-1", "run-reserved"), VMID: "vm-1",
		Stage: "reserved", Status: "pending", CreatedAt: stamp}
	if _, err := ReserveClusterBackupRun(s, run); err != nil {
		t.Fatalf("backup reservation: %v", err)
	}
	other := run
	other.OperationID, other.RecoveryPointID, other.PointPath = "run-consuming-headroom", "run-consuming-headroom", testBackupPointPath("cluster-1", "run-consuming-headroom")
	other.Stage, other.Status, other.Error = "failed", "failed", strings.Repeat("x", 100<<10)
	if err := saveClusterBackupRun(s, other); err != nil {
		t.Fatalf("v2 refused another retained run: %v", err)
	}
	point := protocol.BackupRecoveryPoint{ID: run.RecoveryPointID, Path: testBackupPointPath(run.ClusterID, run.RecoveryPointID), RepositoryID: run.RepositoryID,
		ClusterID: run.ClusterID, SourceVMID: run.VMID, CapturedAt: stamp,
		Consistency: protocol.BackupCaptureStopped, ManifestSHA256: strings.Repeat("a", 64)}
	run.Stage, run.Status, run.Error = "published", "succeeded", strings.Repeat("\x00", 4096)
	if err := SettleClusterBackupRun(s, run, &point); err != nil {
		t.Fatalf("reserved terminal backup did not fit: %v", err)
	}
	stored, err := loadClusterBackupRun(s, run.OperationID)
	if err != nil || stored.Status != "succeeded" {
		t.Fatalf("terminal backup was not durable: %#v %v", stored, err)
	}
	if stored.ManifestSHA256 != point.ManifestSHA256 {
		t.Fatalf("reserved point's digest was not durable: %#v", stored)
	}
}

func TestBackupAuthorityV2AllowsMetadataOutcomeAfterGrowth(t *testing.T) {
	s := seedBackupMaster(t)
	stamp := time.Date(2026, 9, 27, 0, 0, 0, 0, time.UTC)
	receipt := protocol.BackupMetadataReceipt{OperationID: "metadata-boundary", Kind: "backup-policy-upsert",
		IntentSHA256: strings.Repeat("a", 64), Status: "pending", ObservedAt: stamp}
	if err := saveClusterBackupMetadataReceipt(s, receipt); err != nil {
		t.Fatalf("pending outcome reservation: %v", err)
	}
	run := protocol.BackupRun{OperationID: "run-consuming-receipt-room", Kind: protocol.BackupKindBackupNow,
		ClusterID: "cluster-1", RepositoryID: "repo-1", Stage: "failed", Status: "failed",
		Error: strings.Repeat("x", 6<<10), CreatedAt: stamp}
	if err := saveClusterBackupRun(s, run); err != nil {
		t.Fatalf("v2 refused another retained run: %v", err)
	}
	receipt.Status, receipt.Error = "needs_attention", strings.Repeat("\x00", 4096)
	if err := saveClusterBackupMetadataReceipt(s, receipt); err != nil {
		t.Fatalf("maximum escaped terminal outcome did not fit: %v", err)
	}
	stored, err := loadClusterBackupMetadataReceipt(s, receipt.OperationID)
	if err != nil || stored.Status != receipt.Status || stored.Error != receipt.Error {
		t.Fatalf("terminal metadata outcome was not durable: %#v %v", stored, err)
	}
}

// stageClusterBackupAuthority writes an authority held in memory as staged pages.
func stageClusterBackupAuthority(s *Store, auth *protocol.ClusterBackupAuthority) (*protocol.ClusterBackupManifest, error) {
	manifest, err := encodeClusterBackupAuthority(auth, nil)
	if err != nil {
		return nil, err
	}
	index := 0
	_, err = encodeClusterBackupAuthority(auth, func(page []byte) error {
		path := clusterBackupPageFile(s, manifest.SHA256, index)
		index++
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		return vmhost.AtomicWrite(path, page, 0600)
	})
	return manifest, err
}

// stageClusterBackupAuthorityActivation stages an in-memory authority as pages,
// then prepares its activation like a promotion does; nil is an empty authority.
func stageClusterBackupAuthorityActivation(s *Store, auth *protocol.ClusterBackupAuthority, generation uint64) (string, func(), func(), error) {
	if auth == nil {
		return stageClusterBackupAuthorityActivationPages(s, nil, generation)
	}
	manifest, err := stageClusterBackupAuthority(s, auth)
	if err != nil {
		return "", nil, nil, err
	}
	return stageClusterBackupAuthorityActivationPages(s, manifest, generation)
}

func loadClusterBackupAuthorityPages(s *Store, m *protocol.ClusterBackupManifest) (*protocol.ClusterBackupAuthority, error) {
	auth := &protocol.ClusterBackupAuthority{}
	err := walkClusterBackupAuthorityPages(s, m, func(page *protocol.ClusterBackupAuthority) error {
		auth.Repositories = append(auth.Repositories, page.Repositories...)
		auth.Definitions = append(auth.Definitions, page.Definitions...)
		auth.History = append(auth.History, page.History...)
		auth.MetadataReceipts = append(auth.MetadataReceipts, page.MetadataReceipts...)
		auth.OrphanCleanups = append(auth.OrphanCleanups, page.OrphanCleanups...)
		auth.SnapshotHistories = append(auth.SnapshotHistories, page.SnapshotHistories...)
		auth.SnapshotHistoryItems = append(auth.SnapshotHistoryItems, page.SnapshotHistoryItems...)
		return nil
	})
	return auth, err
}

func TestBackupAuthorityStageRetainsRepositoryUntilPureCommitRelease(t *testing.T) {
	s := seedBackupMaster(t)
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: s.State.ClusterID, SiteName: "Site A", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source:   protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/backups"},
		Identity: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/backups", FilesystemID: "test-nfs"}, MountPath: t.TempDir()}
	testBackupMounts.Store(repo.MountPath, true) // registration imports the mount's points
	backupSaveRepos(t, s, repo)
	previousPrepare, previousVerify := prepareBackupRepositoryNative, verifyBackupRepository
	defer func() { prepareBackupRepositoryNative, verifyBackupRepository = previousPrepare, previousVerify }()
	calls := 0
	prepareBackupRepositoryNative = func(_ context.Context, requested protocol.BackupRepository) (protocol.BackupRepository, error) {
		calls++
		requested.MountPath, requested.Identity = repo.MountPath, repo.Identity
		return requested, nil
	}
	verifyBackupRepository = func(context.Context, protocol.BackupRepository) error { return nil }
	root, _, release, err := stageClusterBackupAuthorityActivation(s, &protocol.ClusterBackupAuthority{Repositories: []protocol.BackupRepository{repo}}, 7)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	requested := repo
	requested.Name, requested.MountPath, requested.Identity = "Renamed", "", nil
	command := protocol.Command{OperationID: "register-after-stage", Kind: "backup-repository-register", BackupRepository: &requested}
	if response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &command}); !errors.Is(response.Err, ErrBackupConflict) {
		t.Fatalf("uncommitted activation admitted competing registration: %+v", response)
	}
	if _, err := prepareBackupRepositoryForAdoption(context.Background(), s, portablePeerRepository(repo), nil); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("live-host adoption bypassed staging reservation: %v", err)
	}
	if calls != 1 {
		t.Fatalf("competing request reached native mount: calls=%d", calls)
	}
	// An ambiguous activation releases only admission, never the staged tree.
	release()
	if _, err := os.Stat(filepath.Join(s.dir, root)); err != nil {
		t.Fatalf("pure release destroyed staged authority: %v", err)
	}
	response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &command})
	if response.Err != nil || response.Result == nil || response.Result.Status != "succeeded" {
		t.Fatalf("released stage still excluded registration: %+v", response)
	}
	saved, err := GetClusterBackupRepository(s, repo.ID)
	if err != nil || saved.Name != requested.Name {
		t.Fatalf("registration did not commit after release: %+v %v", saved, err)
	}
}

// A promoted master that kept its old replica file holds two roots at once: the one it stages
// for pushing and the one its own replica report verifies. Reporting the replica must not make
// the next push re-read the master's root.
func TestClusterReplicaReportDoesNotEvictMasterStagedRoot(t *testing.T) {
	s := seedBackupMaster(t)
	seedLargeBackupRuns(t, s, 3)
	old, err := stageClusterBackupAuthorityFromStore(s) // the root the stored replica still names
	if err != nil || old == nil {
		t.Fatalf("old root = %#v %v", old, err)
	}
	seedLargeBackupRuns(t, s, 4)
	current, err := stageClusterBackupAuthorityFromStore(s)
	if err != nil || current == nil || current.SHA256 == old.SHA256 {
		t.Fatalf("current root = %#v %v", current, err)
	}
	page := clusterBackupPageFile(s, current.SHA256, 0)
	good, err := os.ReadFile(page)
	if err != nil {
		t.Fatal(err)
	}
	rotten := append([]byte(nil), good...)
	rotten[len(rotten)-1] ^= 1 // same size, so only a full read notices
	if err := os.WriteFile(page, rotten, 0600); err != nil {
		t.Fatal(err)
	}
	if !clusterBackupRootStaged(s, stagedReplicaSlot(s), old) { // what ClusterReplicaReport does with the stored replica
		t.Fatal("the stored replica's root was not accepted")
	}
	if err := stageClusterBackupReplicaPages(s, current); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(page); !bytes.Equal(after, rotten) {
		t.Fatal("reporting the replica evicted the master's staged root, so the push re-read and restaged it")
	}
}

func backupAuthorityCleanupFixture(count int) protocol.BackupOrphanCleanup {
	cleanup := protocol.BackupOrphanCleanup{
		OperationID: "cleanup-large", Status: "failed", Error: "some recovery points could not be removed",
		UpdatedAt: time.Date(2026, 9, 30, 0, 0, 0, 0, time.UTC),
		Repository: &protocol.BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Name: "Backups", Kind: protocol.BackupRepoKindNFS,
			Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/backups"}},
		Request: protocol.OrphanCleanupRequest{RepositoryID: "repo-1", VMIDs: []string{"vm-gone"},
			RecoveryPoints: count, ProtectedPoints: count / 3, IncludeProtected: true,
			Confirmation: protocol.OrphanCleanupConfirmation(count, count/3, true)},
		Points: make([]protocol.BackupOrphanPointResult, count),
	}
	for i := range cleanup.Points {
		cleanup.Points[i] = protocol.BackupOrphanPointResult{RecoveryPointID: fmt.Sprintf("point-%05d", i), Path: testBackupPointPath("cluster-1", fmt.Sprintf("point-%05d", i)), VMID: "vm-gone",
			ClusterID: "cluster-1", ManifestSHA256: strings.Repeat("a", 64)}
		switch i % 3 {
		case 0:
			cleanup.Points[i].Status = "deleted"
		case 1:
			cleanup.Points[i].Status, cleanup.Points[i].Reason = "skipped", "unfinished restore still pins this recovery point"
		case 2:
			cleanup.Points[i].Status, cleanup.Points[i].Reason = "failed", "repository could not remove the recovery point"
		}
	}
	return cleanup
}

func TestBackupAuthorityFiveThousandCleanupPointsTransferAndAdopt(t *testing.T) {
	lab := promotionLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	cleanup := backupAuthorityCleanupFixture(1400)
	if err := saveOrphanCleanup(master, cleanup); err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)
	stored, err := loadClusterReplica(member)
	if err != nil || stored == nil || stored.Replica.BackupManifest == nil {
		t.Fatalf("cleanup replica = %#v, %v", stored, err)
	}
	manifest := stored.Replica.BackupManifest
	if manifest.OrphanCleanups != 1 || manifest.PageCount < 2 {
		t.Fatalf("cleanup was not split across signed pages: %+v", manifest)
	}
	for index := range manifest.PageCount {
		if page, err := readClusterBackupPage(member, manifest, index); err != nil || len(page) > protocol.ClusterBackupPageLimit {
			t.Fatalf("cleanup page %d: size=%d err=%v", index, len(page), err)
		}
	}
	recovered, err := loadClusterBackupAuthorityPages(member, manifest)
	if err != nil || len(recovered.OrphanCleanups) != 1 || !reflect.DeepEqual(recovered.OrphanCleanups[0].Points, cleanup.Points) {
		t.Fatalf("member did not retain all point outcomes: %v", err)
	}
	wrong := *manifest
	wrong.OrphanCleanups++
	if err := walkClusterBackupAuthorityPages(member, &wrong, nil); err == nil {
		t.Fatal("mismatched cleanup record count was accepted")
	}
	run := protocol.BackupRun{OperationID: "run-after-cleanup", Kind: protocol.BackupKindBackupNow,
		ClusterID: "cluster-1", RepositoryID: "repo-1", Stage: "failed", Status: "failed", CreatedAt: time.Now().UTC()}
	if err := saveClusterBackupRun(master, run); err != nil {
		t.Fatalf("persisted cleanup blocked further admission: %v", err)
	}
	pushReplicas(t, master)
	lab.powerOff("master-1")
	result := ExecuteClusterPromotion(context.Background(), member, promoteCommand("op-large-cleanup-promote", "member-1"))
	if result.Status != "succeeded" {
		t.Fatalf("cleanup promotion = %+v", result)
	}
	adopted, err := loadOrphanCleanup(member, cleanup.OperationID)
	if err != nil || adopted.OperationID != cleanup.OperationID || adopted.Status != cleanup.Status || adopted.Error != cleanup.Error ||
		!reflect.DeepEqual(adopted.Request, cleanup.Request) || !reflect.DeepEqual(adopted.Points, cleanup.Points) {
		t.Fatalf("adoption changed cleanup outcomes: %v", err)
	}
	run.OperationID = "run-after-adoption"
	if err := saveClusterBackupRun(member, run); err != nil {
		t.Fatalf("adopted cleanup blocked further admission: %v", err)
	}
}

func TestBackupAuthorityCleanupRejectsInvalidFrames(t *testing.T) {
	cleanup := backupAuthorityCleanupFixture(1)
	point := cleanup.Points[0]
	cleanup.Points = nil
	header := clusterBackupOrphanCleanupHeader{Cleanup: cleanup, PointCount: 1}
	run := protocol.BackupRun{OperationID: "run-interleaved", Kind: protocol.BackupKindBackupNow,
		ClusterID: "cluster-1", RepositoryID: "repo-1", Stage: "failed", Status: "failed", CreatedAt: cleanup.UpdatedAt}
	type frame struct {
		kind byte
		body any
	}
	invalidPoint := point
	invalidPoint.Status = "unknown"
	inline := header
	inline.Cleanup.Points = []protocol.BackupOrphanPointResult{point}
	negative := header
	negative.PointCount = -1
	huge := header
	huge.PointCount = int(^uint(0) >> 1) // No preallocation may trust an unverified header count.
	for name, frames := range map[string][]frame{
		"missing point":        {{7, header}},
		"extra point":          {{7, header}, {8, point}, {8, point}},
		"point without header": {{8, point}},
		"interleaved record":   {{7, header}, {3, run}},
		"inline points":        {{7, inline}},
		"negative count":       {{7, negative}},
		"missing count":        {{7, map[string]any{"cleanup": cleanup}}},
		"untrusted huge count": {{7, huge}, {8, point}},
		"invalid point":        {{7, header}, {8, invalidPoint}},
		"duplicate cleanup":    {{7, header}, {8, point}, {7, header}, {8, point}},
		"old kind-7 format":    {{7, backupAuthorityCleanupFixture(1)}},
	} {
		t.Run(name, func(t *testing.T) {
			s := seedBackupMaster(t)
			var pages [][]byte
			encoder := &clusterBackupEncoder{whole: sha256.New(), emit: func(page []byte) error {
				pages = append(pages, append([]byte(nil), page...))
				return nil
			}}
			for _, frame := range frames {
				if err := encoder.frame(frame.kind, frame.body); err != nil {
					t.Fatal(err)
				}
			}
			manifest, err := encoder.finish()
			if err != nil {
				t.Fatal(err)
			}
			for index, page := range pages {
				path := clusterBackupPageFile(s, manifest.SHA256, index)
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := vmhost.AtomicWrite(path, page, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := walkClusterBackupAuthorityPages(s, manifest, nil); err == nil {
				t.Fatal("malformed cleanup with a matching hash and byte count was accepted")
			}
			if _, _, _, err := stageClusterBackupAuthorityActivationPages(s, manifest, 2); err == nil {
				t.Fatal("malformed cleanup was adopted")
			}
		})
	}
}

func TestBackupAuthorityCleanupPreservesEmptyAndMaximumPointOutcomes(t *testing.T) {
	s := seedBackupMaster(t)
	cleanup := backupAuthorityCleanupFixture(1)
	cleanup.Points[0].Reason = strings.Repeat("\x00", 4096)
	empty := cleanup
	empty.OperationID, empty.Points = "cleanup-empty", nil
	auth := &protocol.ClusterBackupAuthority{OrphanCleanups: []protocol.BackupOrphanCleanup{empty, cleanup}}
	manifest, err := stageClusterBackupAuthority(s, auth)
	if err != nil {
		t.Fatal(err)
	}
	got, err := loadClusterBackupAuthorityPages(s, manifest)
	if err != nil || !reflect.DeepEqual(got.OrphanCleanups, auth.OrphanCleanups) {
		t.Fatalf("cleanup boundary outcomes changed: %v", err)
	}
}

// The activation visitor reserves repositories and mounts native units from each page, so a
// root whose digest does not match must be refused before any page is acted on.
func TestActivationVerifiesWholeRootBeforeActingOnPages(t *testing.T) {
	s := seedBackupMaster(t)
	var prepared atomic.Int32
	previous := prepareBackupRepositoryNative
	t.Cleanup(func() { prepareBackupRepositoryNative = previous })
	prepareBackupRepositoryNative = func(_ context.Context, repo protocol.BackupRepository) (protocol.BackupRepository, error) {
		prepared.Add(1)
		return repo, nil
	}
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source:   protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"},
		Identity: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/export/backups", FilesystemID: "test-nfs"}}
	manifest, err := stageClusterBackupAuthority(s, &protocol.ClusterBackupAuthority{Repositories: []protocol.BackupRepository{repo}})
	if err != nil {
		t.Fatal(err)
	}
	// Change one letter of the repository's name: the page still decodes and validates, but the
	// root no longer matches its signed digest.
	page := clusterBackupPageFile(s, manifest.SHA256, 0)
	body, err := os.ReadFile(page)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(page, []byte(strings.Replace(string(body), "Primary", "Primarz", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := stageClusterBackupAuthorityActivationPages(s, manifest, 7); err == nil {
		t.Fatal("a root that does not match its digest was activated")
	}
	if prepared.Load() != 0 {
		t.Fatalf("repository preparation ran %d times on an unverified root", prepared.Load())
	}
}

// A page of a verified root is replaced in one step: the new content is in place, the old
// content is never missing in between, and no temporary link is left behind.
func TestLinkClusterBackupBlobReplacesPageAtomically(t *testing.T) {
	s := seedBackupMaster(t)
	oldPage, newPage := []byte("old page content"), []byte("new page content")
	path := filepath.Join(t.TempDir(), "0000")
	clusterBackupBlobMu.Lock()
	oldHash, err := storeClusterBackupBlob(s, oldPage)
	newHash, newErr := storeClusterBackupBlob(s, newPage)
	clusterBackupBlobMu.Unlock()
	if err != nil || newErr != nil {
		t.Fatal(err, newErr)
	}
	if err := linkClusterBackupBlob(s, oldHash, path); err != nil {
		t.Fatal(err)
	}
	if err := linkClusterBackupBlob(s, newHash, path); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != string(newPage) {
		t.Fatalf("page = %q", got)
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Fatalf("temporary link left beside the page: %v", entries)
	}
	// A stale temporary link from an interrupted install does not block the next one.
	if err := os.WriteFile(path+".link", []byte("interrupted"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := linkClusterBackupBlob(s, oldHash, path); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != string(oldPage) {
		t.Fatalf("page after interrupted install = %q", got)
	}
}

// Leave a completely uploaded newer root without accepting its final replica.
func prepareBackupAuthorityReplacement(t *testing.T, lab *transferLab) (*clusterReplicaRecord, protocol.ClusterAuthorityReplica) {
	t.Helper()
	master, member := lab.host("master-1"), lab.host("member-1")
	seedBackupRunFiles(t, master, 1)
	pushReplicas(t, master)
	old, err := loadClusterReplica(member)
	if err != nil || old == nil || old.Replica.BackupManifest == nil {
		t.Fatalf("initial replica = %#v, %v", old, err)
	}
	posts := recordPagePosts(lab)
	record := lab.intercept.Load().(func(string, *http.Request))
	lab.intercept.Store(func(hostID string, r *http.Request) {
		record(hostID, r)
		// The lab's drop matcher uses substrings; refusing /replica up front
		// would also refuse /replica/backup-page before any pages arrive.
		if hostID == "member-1" && r.Method == http.MethodPost && r.URL.Path == clusterReplicaPath {
			lab.fail[hostID].Store("POST:!" + clusterReplicaPath)
		}
	})
	seedBackupRunFiles(t, master, 2)
	if err := PushClusterAuthorityReplicas(context.Background(), master, 5*time.Second); err == nil {
		t.Fatal("interrupted final replica POST unexpectedly succeeded")
	}
	lab.drop("member-1", "")
	lab.intercept.Store(record)
	posts.mu.Lock()
	defer posts.mu.Unlock()
	if len(posts.opens) != 1 {
		t.Fatalf("expected one replacement push session, got %d", len(posts.opens))
	}
	var upload clusterBackupPageUpload
	if err := json.Unmarshal(posts.opens[0], &upload); err != nil || upload.Replica == nil {
		t.Fatalf("replacement session = %#v, %v", upload, err)
	}
	newer := *upload.Replica
	if newer.Generation <= old.Replica.Generation || newer.BackupManifest.SHA256 == old.Replica.BackupManifest.SHA256 {
		t.Fatal("replacement did not advance the signed authority")
	}
	if err := walkClusterBackupAuthorityPages(member, newer.BackupManifest, nil); err != nil {
		t.Fatalf("replacement pages were not uploaded: %v", err)
	}
	return old, newer
}

func TestBackupAuthorityCollectionKeepsLiveUploadRoot(t *testing.T) {
	lab := promotionLab(t, 1)
	old, newer := prepareBackupAuthorityReplacement(t, lab)
	member := lab.host("member-1")
	if err := gcClusterBackupPages(member, old.Replica.BackupManifest.SHA256); err != nil {
		t.Fatal(err)
	}
	if err := walkClusterBackupAuthorityPages(member, newer.BackupManifest, nil); err != nil {
		t.Fatalf("an older handler collected the live upload: %v", err)
	}
	clusterBackupPushSessionMu.Lock()
	session := clusterBackupPushSessions[member.dir]
	session.expires = time.Now().Add(-time.Second)
	clusterBackupPushSessions[member.dir] = session
	clusterBackupPushSessionMu.Unlock()
	if err := gcClusterBackupPages(member, old.Replica.BackupManifest.SHA256); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(clusterBackupPageFile(member, newer.BackupManifest.SHA256, 0)); !os.IsNotExist(err) {
		t.Fatalf("an expired unacknowledged upload was retained: %v", err)
	}
	stored, err := loadClusterReplica(member)
	if err != nil || stored == nil || !stored.Verified ||
		stored.Replica.Generation != old.Replica.Generation || stored.Digest != old.Digest {
		t.Fatalf("collection damaged the acknowledged replica: %#v, %v", stored, err)
	}
}

func TestBackupAuthorityCollectionSerializesWithReplicaReplacement(t *testing.T) {
	lab := promotionLab(t, 1)
	old, newer := prepareBackupAuthorityReplacement(t, lab)
	member := lab.host("member-1")
	obsolete := filepath.Join(member.dir, clusterBackupPageDir, "000-obsolete")
	if err := os.MkdirAll(obsolete, 0700); err != nil {
		t.Fatal(err)
	}
	paused, resume := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(resume) }) }
	previous := removeClusterBackupPageRoot
	removeClusterBackupPageRoot = func(path string) error {
		if path == obsolete {
			close(paused)
			<-resume
		}
		return previous(path)
	}
	collected := make(chan error, 1)
	finished := make(chan struct{})
	go func() {
		collected <- gcClusterBackupPages(member, old.Replica.BackupManifest.SHA256)
		close(finished)
	}()
	defer func() {
		release()
		<-finished
		removeClusterBackupPageRoot = previous
	}()
	select {
	case <-paused:
	case <-time.After(time.Minute):
		t.Fatal("old collector did not reach its paused removal")
	}
	master, ok := clusterMemberByID(peerState(t, member).Membership, "master-1")
	if !ok {
		t.Fatal("current master was not in member membership")
	}
	started, accepted := make(chan struct{}), make(chan error, 1)
	go func() {
		close(started)
		_, err := acceptClusterAuthorityReplica(member, master, newer)
		accepted <- err
	}()
	<-started
	var early error
	didAccept := false
	select {
	case early = <-accepted:
		didAccept = true
	case <-time.After(100 * time.Millisecond):
	}
	release()
	if err := <-collected; err != nil {
		t.Fatal(err)
	}
	if didAccept {
		t.Fatalf("new replica finished while an old collector could still delete its pages: %v", early)
	}
	if err := <-accepted; err != nil {
		t.Fatalf("replacement after collection was refused: %v", err)
	}
	stored, err := loadClusterReplica(member)
	if err != nil || stored == nil || stored.Replica.Generation != newer.Generation || !stored.Verified {
		t.Fatalf("acknowledged replacement was not intact: %#v, %v", stored, err)
	}
	if err := gcClusterBackupPages(member, old.Replica.BackupManifest.SHA256); err != nil {
		t.Fatal(err)
	}
	if err := walkClusterBackupAuthorityPages(member, newer.BackupManifest, nil); err != nil {
		t.Fatalf("late old-handler collection removed acknowledged pages: %v", err)
	}
}

// Backup jobs a build before the removal of last_dispatch_at and limits.max_concurrent_per_repo
// saved on the master, or wrote into replica pages, still load after the host updates.
func TestBackupJobsWrittenBeforeFieldRemovalStillLoad(t *testing.T) {
	policy := testPolicy()
	policy.Limits.MaxConcurrent = 2
	raw, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	const current = `"limits":{"max_concurrent":2}`
	old := strings.Replace(string(raw), current, `"limits":{"max_concurrent":2,"max_concurrent_per_host":2,"max_concurrent_per_repo":1},"last_dispatch_at":"2026-12-10T02:00:00Z"`, 1)
	if old == string(raw) {
		t.Fatalf("policy has no %s to replace: %s", current, raw)
	}

	s := seedBackupMaster(t)
	if err := os.MkdirAll(filepath.Dir(clusterBackupPoliciesPath(s)), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clusterBackupPoliciesPath(s), []byte(`{"policies":{"`+policy.ID+`":`+old+`}}`), 0600); err != nil {
		t.Fatal(err)
	}
	jobs, err := loadHostBackupJobs(s)
	if err != nil || len(jobs.policies) != 1 || !reflect.DeepEqual(jobs.policies[0], policy) {
		t.Fatalf("stored job did not load unchanged: %+v err=%v", jobs.policies, err)
	}

	frame := append([]byte{2, byte(len(old) >> 24), byte(len(old) >> 16), byte(len(old) >> 8), byte(len(old))}, old...)
	auth := &protocol.ClusterBackupAuthority{}
	if err := (&clusterBackupDecoder{}).decodePage(auth, frame); err != nil || auth.Valid() != nil ||
		len(auth.Definitions) != 1 || !reflect.DeepEqual(auth.Definitions[0], policy) {
		t.Fatalf("replica page job did not load unchanged: %+v err=%v", auth.Definitions, err)
	}
}
