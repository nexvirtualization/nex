// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func seedLargeBackupRuns(t *testing.T, s *Store, count int) {
	t.Helper()
	if err := os.MkdirAll(clusterBackupRunsPath(s), 0700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < count; i++ {
		run := protocol.BackupRun{OperationID: fmt.Sprintf("run-%05d", i), Kind: protocol.BackupKindBackupNow,
			ClusterID: "cluster-1", RepositoryID: "repo-1", Stage: "failed", Status: "failed",
			Error: strings.Repeat("x", 4<<10), CreatedAt: time.Date(2026, 9, 30, 0, 0, 0, 0, time.UTC)}
		body, err := json.Marshal(run)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(clusterBackupRunsPath(s), run.OperationID+".json"), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

// pagePosts records every backup-page request a member receives.
type pagePosts struct {
	mu     sync.Mutex
	opens  [][]byte
	pages  int
	excess int // request bytes beyond the page data itself
}

func recordPagePosts(lab *transferLab) *pagePosts {
	posts := &pagePosts{}
	lab.intercept.Store(func(_ string, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != clusterBackupPagePath {
			return
		}
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		var upload struct {
			Replica json.RawMessage `json:"replica"`
			Data    []byte          `json:"data"`
		}
		_ = json.Unmarshal(body, &upload)
		posts.mu.Lock()
		defer posts.mu.Unlock()
		if len(upload.Replica) != 0 {
			posts.opens = append(posts.opens, body)
			return
		}
		posts.pages++
		posts.excess += len(body) - base64.StdEncoding.EncodedLen(len(upload.Data))
	})
	return posts
}

func postPage(t *testing.T, master *Store, lab *transferLab, body any) int {
	t.Helper()
	client, err := ClusterMemberPeerClient(master, lab.origin["member-1"], "member-1")
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(body)
	response, err := client.Post(lab.origin["member-1"]+clusterBackupPagePath, "application/json", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	return response.StatusCode
}

// The signed replica crosses the wire once per push; every page request after
// it carries only the manifest root, so a large authority costs its page data.
func TestBackupAuthorityPushSendsSignedReplicaOncePerSession(t *testing.T) {
	lab := promotionLab(t, 1)
	master := lab.host("master-1")
	seedLargeBackupRuns(t, master, 300)
	posts := recordPagePosts(lab)
	pushReplicas(t, master)
	replica, _, err := buildClusterAuthorityReplica(master)
	if err != nil || replica.BackupManifest == nil || replica.BackupManifest.PageCount < 4 {
		t.Fatalf("manifest = %#v %v", replica.BackupManifest, err)
	}
	if len(posts.opens) != 1 || posts.pages < replica.BackupManifest.PageCount {
		t.Fatalf("session opens = %d, page requests = %d, pages = %d", len(posts.opens), posts.pages, replica.BackupManifest.PageCount)
	}
	if per := posts.excess / posts.pages; per > 400 {
		t.Fatalf("a page request carried %d bytes besides its data", per)
	}
}

func TestBackupAuthorityPushSessionRefusesForgedStaleAndExpired(t *testing.T) {
	lab := promotionLab(t, 1)
	master := lab.host("master-1")
	seedLargeBackupRuns(t, master, 300)
	posts := recordPagePosts(lab)
	pushReplicas(t, master)
	replica, _, err := buildClusterAuthorityReplica(master)
	manifest := replica.BackupManifest
	if err != nil || manifest == nil || len(posts.opens) != 1 {
		t.Fatalf("manifest = %#v opens = %d %v", manifest, len(posts.opens), err)
	}
	page, err := readClusterBackupPage(master, manifest, 0)
	if err != nil {
		t.Fatal(err)
	}
	send := func(sha string, data []byte) int {
		return postPage(t, master, lab, clusterBackupPageUpload{ManifestSHA256: sha, Index: 0, Data: data})
	}
	// The accepted replica ended its push: its stored pages are not writable through the session.
	if code := send(manifest.SHA256, page); code != http.StatusConflict {
		t.Fatalf("page of a session whose replica was accepted = %d", code)
	}
	if code := postPage(t, master, lab, json.RawMessage(posts.opens[0])); code != http.StatusOK {
		t.Fatalf("reopening the session for the stored replica = %d", code)
	}
	if code := send(manifest.SHA256, page); code != http.StatusNoContent {
		t.Fatalf("page of the open session = %d", code)
	}
	if code := postPage(t, master, lab, clusterBackupPageUpload{ManifestSHA256: manifest.SHA256, Index: 0, ReuseSHA256: "not-a-digest"}); code != http.StatusBadRequest {
		t.Fatalf("page reuse of an invalid digest = %d", code)
	}
	if code := send(strings.Repeat("a", 64), page); code != http.StatusConflict {
		t.Fatalf("page of a manifest that was never verified = %d", code)
	}
	var open map[string]any
	if err := json.Unmarshal(posts.opens[0], &open); err != nil {
		t.Fatal(err)
	}
	open["replica"].(map[string]any)["generation"] = replica.Generation + 100
	if code := postPage(t, master, lab, open); code != http.StatusConflict {
		t.Fatalf("session opened with a forged replica = %d", code)
	}
	clusterBackupPushSessionMu.Lock()
	member := lab.host("member-1")
	session := clusterBackupPushSessions[member.dir]
	session.expires = time.Now().Add(-time.Second)
	clusterBackupPushSessions[member.dir] = session
	clusterBackupPushSessionMu.Unlock()
	if code := send(manifest.SHA256, page); code != http.StatusConflict {
		t.Fatalf("page after the session expired = %d", code)
	}
}

func TestClusterBackupAuthorityCapacityWarnsAtEightyPercentOfHardLimits(t *testing.T) {
	if check := ClusterBackupAuthorityCapacityCheck(0, 799); check.Status != "healthy" || check.Error != "" {
		t.Fatalf("79.9%% of policies = %+v", check)
	}
	if check := ClusterBackupAuthorityCapacityCheck(0, 800); check.Status != "degraded" || !strings.Contains(check.Error, "policies 800 of 1000") {
		t.Fatalf("80%% of policies = %+v", check)
	}
	if check := ClusterBackupAuthorityCapacityCheck(205, 0); check.Status != "degraded" || !strings.Contains(check.Error, "repositories 205 of 256") {
		t.Fatalf("80%% of repositories = %+v", check)
	}
}

// The Controller marks unchanged samples stale after 30 seconds. Each master heartbeat
// needs a fresh capacity sample, and a demoted master must clear the check.
func TestClusterMasterReportsANewBackupCapacitySampleOnEveryHeartbeat(t *testing.T) {
	reports := make(chan protocol.ReportRequest, 1)
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request protocol.ReportRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		reports <- request
		_ = json.NewEncoder(w).Encode(protocol.ReportResponse{})
	}))
	s := testStore(t)
	s.State = identity
	s.State.ClusterID = "cluster-1"
	member := func(id string) protocol.ClusterMember {
		return protocol.ClusterMember{HostID: id, Hostname: id, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready", ObservedAt: time.Now().UTC()}
	}
	join := func(master string, members ...protocol.ClusterMember) {
		if err := saveClusterPeer(s, clusterPeerState{Membership: protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: master, Generation: 1, Members: members}}); err != nil {
			t.Fatal(err)
		}
	}
	capacity := func() *protocol.Check {
		if err := report(context.Background(), s, NewMonitor(time.Second, nil), RunConfig{ProbeInterval: time.Second, ProbeTimeout: time.Second}); err != nil {
			t.Fatal(err)
		}
		request := <-reports
		for _, check := range request.Inventory.Checks {
			if check.Name == clusterBackupCapacityCheck {
				return &check
			}
		}
		return nil
	}
	join(identity.HostID, member(identity.HostID))
	first := capacity()
	if first == nil || first.Status != "healthy" {
		t.Fatalf("cluster master reported no healthy capacity check: %+v", first)
	}
	time.Sleep(20 * time.Millisecond)
	if second := capacity(); second == nil || !second.ObservedAt.After(first.ObservedAt) {
		t.Fatalf("second heartbeat repeated the capacity sample: first %+v, second %+v", first, second)
	}
	for _, path := range []string{clusterBackupRepositoriesPath(s), clusterBackupPoliciesPath(s)} {
		if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
			t.Fatal(err)
		}
		if check := capacity(); check == nil || check.Status != "failed" || check.Error == "" {
			t.Fatalf("unreadable backup state retained healthy capacity: %+v", check)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if check := capacity(); check == nil || check.Status != "healthy" || check.Error != "" {
			t.Fatalf("repaired backup state did not recover: %+v", check)
		}
	}
	join("master-1", member("master-1"), member(identity.HostID))
	if err := os.WriteFile(clusterBackupPoliciesPath(s), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if check := capacity(); check == nil || check.Status != "healthy" || check.Freshness != "fresh" || !check.ObservedAt.After(first.ObservedAt) {
		t.Fatalf("member did not clear former capacity without reading backup state: %+v", check)
	}
}

// A report must replace the singleton master's sample when it joins.
func TestClusterBackupAuthorityCapacityReportAfterJoining(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	reports := make(chan protocol.ReportRequest, 2)
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request protocol.ReportRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		reports <- request
		_ = json.NewEncoder(w).Encode(protocol.ReportResponse{})
	}))
	master := peerStore(t, "master-1", "cluster-1")
	member := peerStore(t, "member-1", "cluster-2")
	member.State.Controller, member.State.TrustPEM = identity.Controller, identity.TrustPEM
	member.State.CertificatePEM, member.State.KeyPEM = identity.CertificatePEM, identity.KeyPEM
	if err := EnsureClusterMembership(member); err != nil {
		t.Fatal(err)
	}
	cfg := RunConfig{ProbeInterval: time.Second, ProbeTimeout: 100 * time.Millisecond}
	reportCapacity := func() protocol.Check {
		t.Helper()
		if err := report(context.Background(), member, NewMonitor(time.Second, nil), cfg); err != nil {
			t.Fatal(err)
		}
		request := <-reports
		for _, check := range request.Inventory.Checks {
			if check.Name == clusterBackupCapacityCheck {
				return check
			}
		}
		t.Fatal("capacity check omitted; the Controller would retain the previous sample")
		return protocol.Check{}
	}
	before := reportCapacity()
	if before.Status != "healthy" || before.ObservedAt.IsZero() {
		t.Fatalf("singleton master capacity = %+v", before)
	}
	joinPeerMember(t, master, member)
	after := reportCapacity()
	if after.Status != "healthy" || after.Freshness != "fresh" || !after.ObservedAt.After(before.ObservedAt) || after.Error != "" {
		t.Fatalf("joined member did not clear the former master's capacity observation: %+v", after)
	}
}

// Each accepted page extends the session so a slow push can finish.
func TestBackupAuthorityPushSessionSlidesOnAcceptedPages(t *testing.T) {
	lab := promotionLab(t, 1)
	master := lab.host("master-1")
	seedLargeBackupRuns(t, master, 300)
	posts := recordPagePosts(lab)
	pushReplicas(t, master)
	replica, _, err := buildClusterAuthorityReplica(master)
	manifest := replica.BackupManifest
	if err != nil || manifest == nil || len(posts.opens) != 1 {
		t.Fatalf("manifest = %#v opens = %d %v", manifest, len(posts.opens), err)
	}
	page, err := readClusterBackupPage(master, manifest, 0)
	if err != nil {
		t.Fatal(err)
	}
	if code := postPage(t, master, lab, json.RawMessage(posts.opens[0])); code != http.StatusOK {
		t.Fatalf("reopening the session = %d", code)
	}
	member := lab.host("member-1")
	soon := time.Now().Add(time.Minute)
	clusterBackupPushSessionMu.Lock()
	session := clusterBackupPushSessions[member.dir]
	session.expires = soon
	clusterBackupPushSessions[member.dir] = session
	clusterBackupPushSessionMu.Unlock()
	if code := postPage(t, master, lab, clusterBackupPageUpload{ManifestSHA256: manifest.SHA256, Index: 0, Data: page}); code != http.StatusNoContent {
		t.Fatalf("page = %d", code)
	}
	clusterBackupPushSessionMu.Lock()
	extended := clusterBackupPushSessions[member.dir].expires
	clusterBackupPushSessionMu.Unlock()
	if !extended.After(soon.Add(clusterBackupPushSessionTTL / 2)) {
		t.Fatalf("session expiry %v was not extended past %v", extended, soon)
	}
}

// A member that accepts the status read and never answers must cost one probe budget, not
// the two-minute page budget, before the next member is pushed.
func TestBackupAuthorityPushUnresponsiveMemberDoesNotDelayHealthyMember(t *testing.T) {
	lab := promotionLab(t, 2)
	master := lab.host("master-1")
	seedLargeBackupRuns(t, master, 300)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	lab.intercept.Store(func(hostID string, r *http.Request) {
		if hostID == "member-1" && r.URL.Path == clusterReplicaPath {
			<-release
		}
	})
	done := make(chan error, 1)
	go func() { done <- PushClusterAuthorityReplicas(context.Background(), master, 500*time.Millisecond) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("push reported success with an unresponsive member")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("an unresponsive member held the push for the page budget")
	}
	clusterReplicaMu.Lock()
	ack := clusterReplicaPostAcks[master.dir]["member-2"]
	clusterReplicaMu.Unlock()
	if ack.Error != "" || !ack.Verified {
		t.Fatalf("healthy member ack = %#v", ack)
	}
}

// A multi-page authority must follow a one-run edit to every member within the probe tick's
// budget: only the changed pages travel, a status read does not re-read the pages, and one
// unreachable member never refuses a backup write.
func TestBackupAuthorityPushOfLargeHistoryFitsProbeTick(t *testing.T) {
	lab := promotionLab(t, 2)
	master, member := lab.host("master-1"), lab.host("member-1")
	if err := os.MkdirAll(clusterBackupRunsPath(master), 0700); err != nil {
		t.Fatal(err)
	}
	stamp := time.Date(2026, 10, 22, 0, 0, 0, 0, time.UTC)
	const runCount = 64
	newRun := func(i int) protocol.BackupRun {
		return protocol.BackupRun{OperationID: fmt.Sprintf("run-%05d", i), Kind: protocol.BackupKindBackupNow,
			ClusterID: "cluster-1", RepositoryID: "repo-1", Stage: "failed", Status: "failed",
			Error: strings.Repeat("x", 16<<10), CreatedAt: stamp}
	}
	for i := range runCount {
		body, err := json.Marshal(newRun(i))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(clusterBackupRunsPath(master), newRun(i).OperationID+".json"), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	pushLargeHistory(t, master)
	record, err := loadClusterReplica(member)
	if err != nil || record == nil || record.Replica.BackupManifest == nil || record.Replica.BackupManifest.PageCount < 4 {
		t.Fatalf("member does not hold the multi-page authority: %#v %v", record, err)
	}

	// One more run, then a push on a tight budget. Each member answer that has to open a session
	// or report status incurs a delay, as a member verifying its pages does.
	if err := saveClusterBackupRun(master, newRun(runCount)); err != nil {
		t.Fatal(err)
	}
	var posted atomic.Int64
	lab.intercept.Store(func(hostID string, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == clusterBackupPagePath {
			posted.Add(r.ContentLength)
		}
		if hostID != "master-1" && (r.URL.Path == clusterReplicaPath || r.URL.Path == clusterBackupPagePath && r.ContentLength > 4<<10) {
			time.Sleep(50 * time.Millisecond)
		}
	})
	if err := PushClusterAuthorityReplicas(context.Background(), master, time.Second); err != nil {
		t.Fatalf("push of the changed authority within the probe budget: %v", err)
	}
	lab.intercept.Store(func(string, *http.Request) {})
	// Reuse requests are tiny; only the changed page travels to each of the two members.
	if posted.Load() > 2*protocol.ClusterBackupPageLimit {
		t.Fatalf("a one-run edit sent %d bytes to two members", posted.Load())
	}

	// A status read trusts the verified root and reads no page: a flipped byte stays unseen.
	if status := ClusterReplicaReport(member); status == nil || status.Error != "" || !status.Verified {
		t.Fatalf("member status = %#v", status)
	}
	stored, err := loadClusterReplica(member)
	if err != nil || stored == nil {
		t.Fatalf("member replica after push: %#v %v", stored, err)
	}
	page := clusterBackupPageFile(member, stored.Replica.BackupManifest.SHA256, 0)
	data, err := os.ReadFile(page)
	if err != nil {
		t.Fatal(err)
	}
	data[0] ^= 0xff
	if err := os.WriteFile(page, data, 0600); err != nil {
		t.Fatal(err)
	}
	if status := ClusterReplicaReport(member); status == nil || status.Error != "" {
		t.Fatalf("status read the pages again: %#v", status)
	}

	// One unreachable member does not stop a backup write.
	lab.powerOff("member-2")
	if err := saveClusterBackupRun(master, newRun(runCount+1)); err != nil {
		t.Fatalf("backup write refused while a member is unreachable: %v", err)
	}
}

func seedBackupRunFiles(t *testing.T, s *Store, count int) {
	t.Helper()
	if err := os.MkdirAll(clusterBackupRunsPath(s), 0700); err != nil {
		t.Fatal(err)
	}
	stamp := time.Date(2026, 9, 29, 0, 0, 0, 0, time.UTC)
	for i := 0; i < count; i++ {
		run := protocol.BackupRun{OperationID: fmt.Sprintf("run-%05d", i), Kind: protocol.BackupKindBackupNow,
			ClusterID: "cluster-1", RepositoryID: "repo-1", Stage: "failed", Status: "failed", CreatedAt: stamp}
		body, err := json.Marshal(run)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(clusterBackupRunsPath(s), run.OperationID+".json"), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

// Building a replica only numbers it; pages are written by the push and only
// when the signed root is not already staged.
func TestBackupAuthorityV2UnchangedRootIsNotRewritten(t *testing.T) {
	lab := promotionLab(t, 1)
	master := lab.host("master-1")
	seedBackupRunFiles(t, master, 200)
	if _, _, err := buildClusterAuthorityReplica(master); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(filepath.Join(master.dir, clusterBackupPageDir)); len(entries) != 0 {
		t.Fatalf("building a replica staged %d page entries", len(entries))
	}
	pushReplicas(t, master)
	replica, _, err := buildClusterAuthorityReplica(master)
	if err != nil || replica.BackupManifest == nil {
		t.Fatalf("v2 manifest = %#v %v", replica.BackupManifest, err)
	}
	if replica.BackupManifest.PageCount >= 50 {
		t.Fatalf("200 records used %d v2 pages; records are not packed", replica.BackupManifest.PageCount)
	}
	first, err := os.Stat(clusterBackupPageFile(master, replica.BackupManifest.SHA256, 0))
	if err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)
	second, err := os.Stat(clusterBackupPageFile(master, replica.BackupManifest.SHA256, 0))
	if err != nil || !os.SameFile(first, second) {
		t.Fatalf("unchanged authority page was rewritten: %v", err)
	}
}

// A member that holds no replica yet must still receive a v2 authority.
func TestBackupAuthorityV2ReachesMemberWithoutReplica(t *testing.T) {
	lab := promotionLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	seedBackupRunFiles(t, master, 3)
	if stored, err := loadClusterReplica(member); err != nil || stored != nil {
		t.Fatalf("precondition: member already holds a replica: %v", err)
	}
	pushReplicas(t, master)
	stored, err := loadClusterReplica(member)
	if err != nil || stored == nil || stored.Replica.BackupManifest == nil {
		t.Fatalf("fresh member replica = %#v %v", stored, err)
	}
}

// An unreachable member must neither strand a run as pending nor stop new runs.
func TestBackupAuthorityV2SettlementIgnoresUnavailableMember(t *testing.T) {
	lab := promotionLab(t, 2)
	master := lab.host("master-1")
	pushReplicas(t, master)
	now := time.Now().UTC()
	run := protocol.BackupRun{OperationID: "run-1", Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1",
		VMID: "vm-1", RepositoryID: "repo-1", Stage: "reserved", Status: "pending", CreatedAt: now}
	if err := saveClusterBackupRun(master, run); err != nil {
		t.Fatalf("reserve: %v", err)
	}
	pushReplicas(t, master)
	lab.drop("member-2", "!"+clusterReplicaPath)
	run.Stage, run.Status, run.Error, run.UpdatedAt = "failed", "failed", "disk read failed", now
	if err := SettleClusterBackupRun(master, run, nil); err != nil {
		t.Fatalf("terminal settlement with one member down: %v", err)
	}
	growth := run
	growth.OperationID, growth.Stage, growth.Status, growth.Error = "run-2", "reserved", "pending", ""
	if err := saveClusterBackupRun(master, growth); err != nil {
		t.Fatalf("new run refused while a member is unreachable: %v", err)
	}
}

// The adopting master imports an empty signed catalog before it re-points
// members, so no member can confirm the new master's authority yet.
func TestClusterPromotionV2ListsRepositoriesAfterPromotion(t *testing.T) {
	lab := promotionLab(t, 2)
	master, candidate := lab.host("master-1"), lab.host("member-1")
	mount := t.TempDir()
	setTestPromotionBackupMount(t, mount)
	seedPublishedPoint(t, mount, "repo-1", "cluster-1", "point-1")
	if _, err := upsertTestBackupRepository(master, protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	}); err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)
	pushReplicas(t, master)
	lab.powerOff("master-1")
	result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("op-v2-empty", "member-1"))
	if result.Status != "succeeded" {
		t.Fatalf("promotion = %#v transfer=%#v", result, ClusterTransferReport(candidate))
	}
	listing, err := candidate.refreshBackupListing(context.Background(), "repo-1")
	if err != nil || len(listing.Points) != 1 || listing.Points[0].ID != "point-1" {
		t.Fatalf("promoted listing = %#v %v", listing, err)
	}
}

// Page roots are collected after a failed member push and after a terminal
// failed transfer; only the pushed root and the stored replica root remain.
func TestBackupAuthorityPagesCollectedAfterFailures(t *testing.T) {
	lab := promotionLab(t, 2)
	master := lab.host("master-1")
	seedBackupRunFiles(t, master, 3)
	pushReplicas(t, master)
	record := &clusterTransferRecord{OperationID: "op-aborted", Action: "promote", Role: "source",
		Stage: "aborted", Status: "failed", TargetHostID: "member-1"}
	if err := saveClusterTransfer(master, record); err != nil {
		t.Fatal(err)
	}
	lab.drop("member-2", "!"+clusterReplicaPath)
	for i := 3; i < 6; i++ {
		seedBackupRunFiles(t, master, i+1)
		if err := PushClusterAuthorityReplicas(context.Background(), master, 5*time.Second); err == nil {
			t.Fatal("push to an unreachable member succeeded")
		}
	}
	if dirs := clusterBackupBundleDirs(t, master); dirs != 1 {
		t.Fatalf("master kept %d page roots after failed pushes", dirs)
	}
}

// Repairing a corrupt blob must repair every page already linked to it.
func TestBackupAuthorityBlobRepairFixesLinkedPages(t *testing.T) {
	s := seedBackupMaster(t)
	page := []byte("authority page")
	clusterBackupBlobMu.Lock()
	defer clusterBackupBlobMu.Unlock()
	hash, err := storeClusterBackupBlob(s, page)
	if err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(s.dir, clusterBackupPageDir, "root", "0000")
	if err := linkClusterBackupBlob(s, hash, linked); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clusterBackupBlobFile(s, hash), []byte("corrupted page"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := storeClusterBackupBlob(s, page); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(linked); err != nil || string(data) != string(page) {
		t.Fatalf("linked page after blob repair = %q %v", data, err)
	}
}
