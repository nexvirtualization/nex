// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// A replace runs on the VM's own host, so a member reports it with its inventory like a capture;
// another host's run or another cluster's never is.
func TestHostReportsItsRestoreReplaceRuns(t *testing.T) {
	run := protocol.BackupRun{ClusterID: "c1", HostID: "h1", VMID: "vm-1", Kind: protocol.BackupKindRestoreReplace, Status: "needs_attention"}
	if !hostBackupRun(run, "c1", "h1") {
		t.Fatal("a member's own replace run is not reported")
	}
	if hostBackupRun(run, "c1", "h2") || hostBackupRun(run, "c2", "h1") {
		t.Fatal("a replace run is reported for another host or cluster")
	}
}

// A member backs up its own VMs while the master is away. Its runs reach the master's history
// through its VM inventory post, only as its own runs and never over a settled record, and it
// stops reporting them once the master's replica shows them.
func TestMemberBackupRunsReachMasterHistory(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	backupSeedNFSRepo(t, master)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	run := func(id, host, status string) protocol.BackupRun {
		stage := "published"
		if status == "pending" {
			stage = "reserved"
		}
		return protocol.BackupRun{OperationID: id, Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1", VMID: "vm-1", HostID: host,
			RepositoryID: "repo-1", RecoveryPointID: id, PointPath: testBackupPointPath("cluster-1", id), Stage: stage, Status: status, CreatedAt: now}
	}
	// The master settled "fenced" failed (its host was confirmed powered off) before the member's
	// late report of the same run arrives.
	fenced := run("fenced", "member-1", "failed")
	if err := saveClusterBackupRun(master, fenced); err != nil {
		t.Fatal(err)
	}
	fenced.Status = "succeeded"
	for _, r := range []protocol.BackupRun{run("outage-1", "member-1", "succeeded"), run("outage-2", "member-1", "pending"), fenced} {
		if err := saveClusterBackupRun(member, r); err != nil {
			t.Fatal(err)
		}
	}

	reported := unreportedBackupRuns(member, membership)
	if len(reported) != 3 {
		t.Fatalf("member reports %+v, want its three runs", reported)
	}
	// Another host cannot report the member's runs, and the master ignores runs of other hosts.
	recordHostBackupRuns(master, membership, "master-1", reported)
	if _, err := loadClusterBackupRun(master, "outage-1"); err == nil {
		t.Fatal("master recorded a run the sender did not execute")
	}
	inv := clusterVMInventory{HostID: "member-1", Generation: membership.Generation, BackupRuns: reported}
	_ = recordClusterVMInventory(master, membership, inv) // owner adoption may wait; the history does not
	for id, want := range map[string]string{"outage-1": "succeeded", "outage-2": "pending", "fenced": "failed"} {
		got, err := loadClusterBackupRun(master, id)
		if err != nil || got.Status != want || got.HostID != "member-1" {
			t.Fatalf("master history %s = %+v, %v; want %s", id, got, err, want)
		}
	}
	state, err := loadClusterVMs(master)
	if err != nil || len(state.Inventory["member-1"].BackupRuns) != 0 {
		t.Fatalf("reported runs were kept with the inventory snapshot: %+v, %v", state.Inventory["member-1"], err)
	}

	if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if again := unreportedBackupRuns(member, membership); len(again) != 0 {
		t.Fatalf("member still reports runs its replica shows: %+v", again)
	}
	// The pending run settles on the member: it is reported again, once, with its outcome.
	settled := run("outage-2", "member-1", "succeeded")
	if err := saveClusterBackupRun(member, settled); err != nil {
		t.Fatal(err)
	}
	if again := unreportedBackupRuns(member, membership); len(again) != 1 || again[0].OperationID != "outage-2" {
		t.Fatalf("member reports %+v, want the settled outage-2", again)
	}
}

// A restarted master waits for member inventories so backup pages include runs from the outage.
// It answers immediately without a fallback, or after a timeout if a member never reports.
func TestRestartedMasterAnswersBackupPagesOnceMembersReport(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	backupSeedNFSRepo(t, master)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	outage := protocol.BackupRun{OperationID: "outage-1", Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1", VMID: "vm-1", HostID: "member-1",
		RepositoryID: "repo-1", RecoveryPointID: "outage-1", PointPath: testBackupPointPath("cluster-1", "outage-1"), Stage: "published", Status: "succeeded", CreatedAt: now}
	if err := saveClusterBackupRun(member, outage); err != nil {
		t.Fatal(err)
	}
	start := func(at time.Time) {
		stopped := make(chan struct{})
		close(stopped)
		reg := &storeRunnerRegistration{done: stopped, started: at}
		storeRunners.Store(master.dir, reg)
		t.Cleanup(func() { storeRunners.CompareAndDelete(master.dir, reg) })
	}
	start(time.Now())
	for _, path := range []string{"/backup-runs", "/backup-catalog", "/protection-summary"} {
		get := func(query string) *httptest.ResponseRecorder {
			w := httptest.NewRecorder()
			statsChannelHandler(http.NotFoundHandler(), master).ServeHTTP(w, httptest.NewRequest("GET", path+query, nil))
			return w
		}
		if w := get("?" + protocol.BackupMemberFallbackQuery + "=1"); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "catching up") {
			t.Fatalf("%s a member could answer, before the member reported: %d %s", path, w.Code, w.Body.String())
		}
		if w := get(""); w.Code != http.StatusOK {
			t.Fatalf("%s no one else can answer, before the member reported: %d %s", path, w.Code, w.Body.String())
		}
	}
	snapshotsReported := func() bool {
		t.Helper()
		_, reported, err := ClusterVMSnapshotInventory(master)
		if err != nil {
			t.Fatal(err)
		}
		return reported
	}
	if snapshotsReported() {
		t.Fatal("the master reported its snapshot list while catching up")
	}
	_ = recordClusterVMInventory(master, membership, clusterVMInventory{HostID: "member-1", Generation: membership.Generation, BackupRuns: unreportedBackupRuns(member, membership)})
	if !snapshotsReported() {
		t.Fatal("the master left its snapshot list out after the member reported")
	}
	fallback := "?" + protocol.BackupMemberFallbackQuery + "=1"
	if page := backupRunPageFor(t, master, fallback); len(page.Items) != 1 || page.Items[0].OperationID != "outage-1" {
		t.Fatalf("master's runs once the member reported: %+v", page.Items)
	}
	// A master started longer ago than the wait answers without the member's report.
	start(time.Now().Add(-masterCatchUpWait))
	backupRunPageFor(t, master, fallback)
}

// A member's failure report after a prolonged repository outage must settle legacy
// captures journaled or queued on the master so they can't block a master transfer.
func TestMasterBackupEntriesSettleOnceTheMemberFailsTheRun(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	backupSeedNFSRepo(t, master)
	vm := clusterVMTestSpec("vm-1", "member-1")
	vm.ClusterID = "cluster-1"
	if err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: {ClusterID: vm.ClusterID, VMID: vm.ID, HostID: vm.HostID, State: "running", Spec: *vm}}}); err != nil {
		t.Fatal(err)
	}
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	pointPath := testBackupPointPath("cluster-1", "old-capture")
	run := protocol.BackupRun{OperationID: "old-capture", Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1", VMID: vm.ID, HostID: "member-1",
		RepositoryID: "repo-1", RecoveryPointID: "old-capture", PointPath: pointPath, Stage: "publication", Status: "needs_attention",
		Error: "write: host is down", CreatedAt: time.Now().UTC()}
	if err := saveClusterBackupRun(master, run); err != nil {
		t.Fatal(err)
	}
	capture := protocol.Command{OperationID: "old-capture", Kind: protocol.BackupKindBackupNow, VM: vm, Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1"}}
	queued := protocol.Command{OperationID: "old-queued", Kind: protocol.BackupKindBackupNow, VM: vm, Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1"}}
	master.State.Journal[capture.OperationID] = JournalEntry{Status: "needs_attention", Error: run.Error, Command: &capture, PeerDispatched: true}
	master.State.Journal[queued.OperationID] = JournalEntry{Status: "pending", Command: &queued}
	refusal := func() error {
		clusterBackupAuthorityMu.Lock()
		defer clusterBackupAuthorityMu.Unlock()
		return unsettledBackupTransferRefusal(master, "promote", "member-1")
	}
	if refusal() == nil {
		t.Fatal("the unsettled capture did not hold a change of cluster master")
	}
	// The member kept the master's point path for a run the master reserved, so its report matches.
	failed := run
	failed.Stage, failed.Status, failed.Error = "failed", "failed", "The backup was cut off while saving."
	recordHostBackupRuns(master, membership, "member-1", []protocol.BackupRun{failed})
	settled, ok := journalBackupSettlement(master, master.State.Journal[capture.OperationID])
	if !ok || settled.Status != "failed" || settled.Error != failed.Error {
		t.Fatalf("master entry after the member's report = %+v, %v", settled, ok)
	}
	if err := completeBackgroundManagedCommand(master, managedCompletion{result: settled, background: true}, nil); err != nil {
		t.Fatal(err)
	}
	result, err := executeBackupNow(context.Background(), master, queued, time.Now().UTC())
	if err != nil || result.Status != "failed" {
		t.Fatalf("capture still queued on the master = %+v, %v", result, err)
	}
	if err := completeBackgroundManagedCommand(master, managedCompletion{result: result, background: true}, nil); err != nil {
		t.Fatal(err)
	}
	if err := refusal(); err != nil {
		t.Fatal("settled backups still hold a change of cluster master:", err)
	}
}

// A pending VM run of a host that left the cluster needs attention on the master; a member that
// is only silent keeps its run pending, as it settles and reports the run itself.
func TestPendingRunOfHostThatLeftNeedsAttention(t *testing.T) {
	lab := newTransferLab(t, 1)
	master := lab.host("master-1")
	lab.powerOff("member-1")
	now := time.Now().UTC()
	for _, host := range []string{"member-1", "member-gone"} {
		if err := saveClusterBackupRun(master, protocol.BackupRun{OperationID: "run-" + host, Kind: protocol.BackupKindBackupNow, ClusterID: master.State.ClusterID,
			VMID: "vm-" + host, HostID: host, RepositoryID: "repo-1", RecoveryPointID: "run-" + host, PointPath: testBackupPointPath(master.State.ClusterID, "run-"+host),
			Stage: "reserved", Status: "pending", CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := nextPendingPeerBackup(master, peerBackoff{}, now); ok {
		t.Fatal("the master dispatched a VM capture")
	}
	if run, err := loadClusterBackupRun(master, "run-member-gone"); err != nil || run.Status != "needs_attention" ||
		!strings.Contains(run.Error, "no longer in the cluster; its outcome is unknown") {
		t.Fatalf("run of a host that left = %+v, %v", run, err)
	}
	if run, err := loadClusterBackupRun(master, "run-member-1"); err != nil || run.Status != "pending" {
		t.Fatalf("run of a silent member = %+v, %v", run, err)
	}
}

// Runs the master will never take, here more than one report holds, do not hold back a newer run.
func TestRefusedBackupRunsDoNotStarveNewerOnes(t *testing.T) {
	_, master, member, slot := memberBackupJob(t)
	gone := testPolicy()
	gone.RepositoryID = "repo-forgotten"
	for i := range maxReportedBackupRuns + 1 {
		run, err := buildOccurrenceRun(gone, "vm-1", slot.Add(-time.Duration(i+1)*time.Hour), "failed", "failed", "the backup command could not be prepared")
		if err != nil {
			t.Fatal(err)
		}
		run.HostID, run.CreatedAt = member.State.HostID, run.OccurrenceAt
		if err := saveClusterBackupRun(member, run); err != nil {
			t.Fatal(err)
		}
	}
	latest, err := buildOccurrenceRun(testPolicy(), "vm-1", slot, "busy", "skipped_overlap", backupHostPowerReason)
	if err != nil {
		t.Fatal(err)
	}
	latest.HostID = member.State.HostID
	if err := saveClusterBackupRun(member, latest); err != nil {
		t.Fatal(err)
	}
	reportMemberBackupRuns(t, master, member)
	if run, err := loadClusterBackupRun(master, latest.OperationID); err != nil || run.Status != "skipped_overlap" {
		t.Fatalf("the newer run did not reach the master: %+v, %v", run, err)
	}
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)
	if runs := unreportedBackupRuns(member, membership); len(runs) != 0 {
		t.Fatalf("the member still reports runs the master refuses: %d", len(runs))
	}
}

// A member's own backup holds the first step of a move of the VM on that member. A stale run of
// another host, as a demoted master keeps, holds neither that step nor the member's own slot.
func TestMemberOwnBackupHoldsAMoveStep(t *testing.T) {
	_, _, member, slot := memberBackupJob(t)
	stale, err := buildOccurrenceRun(testPolicy(), "vm-1", slot.Add(-24*time.Hour), "reserved", "pending", "")
	if err != nil {
		t.Fatal(err)
	}
	stale.HostID = "master-1"
	if err := saveClusterBackupRun(member, stale); err != nil {
		t.Fatal(err)
	}
	if err := localClusterVMBackupRefusal(member, "vm-1"); err != nil {
		t.Fatalf("another host's stale run held a move: %v", err)
	}
	if _, err := ApplyBackupScheduleTick(member, slot.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if run, err := loadClusterBackupRun(member, protocol.BackupOccurrenceID("sch-1", "vm-1", slot)); err != nil || run.Status != "pending" {
		t.Fatalf("the member's slot = %+v, %v; want it running", run, err)
	}
	if err := localClusterVMBackupRefusal(member, "vm-1"); err == nil || !strings.Contains(err.Error(), "in progress") {
		t.Fatalf("a move step went ahead during the member's backup: %v", err)
	}
	// A run the member has reserved but not yet queued holds the step too.
	reserved := stale
	reserved.OperationID, reserved.VMID, reserved.HostID = "reserved-only", "vm-2", member.State.HostID
	if err := saveClusterBackupRun(member, reserved); err != nil {
		t.Fatal(err)
	}
	if err := localClusterVMBackupRefusal(member, "vm-2"); err == nil {
		t.Fatal("a move step went ahead during a backup reserved on the member")
	}
}

// A member's fullest progress report, every sample at its longest, fits the advertise limit.
func TestFullBackupProgressReportFitsTheAdvertiseLimit(t *testing.T) {
	sample := protocol.BackupProgress{OperationID: strings.Repeat("a", 64), Phase: protocol.BackupProgressUpload, Percent: 99,
		CancelHostID: strings.Repeat("h", 64), Cancelling: true,
		CaptureSeconds: 1 << 62, VerifySeconds: 1 << 62, UploadSeconds: 1 << 62, Verifying: true,
		DoneBytes: 1 << 50, TotalBytes: 1 << 50, BytesPerSecond: 1 << 50, ObservedAt: time.Date(2026, 12, 11, 10, 46, 22, 123456789, time.FixedZone("", -(13*3600+59*60)))}
	body, err := json.Marshal(map[string]any{"backup_progress": slices.Repeat([]protocol.BackupProgress{sample}, protocol.MaxBackupRunPageProgress)})
	if err != nil {
		t.Fatal(err)
	}
	if len(body) > clusterAdvertiseLimit {
		t.Fatalf("a full progress report is %d bytes; the limit is %d", len(body), clusterAdvertiseLimit)
	}
}

// An inventory too large with all its runs keeps the newest it can carry.
func TestOversizedInventoryKeepsTheNewestRuns(t *testing.T) {
	inv := clusterVMInventory{HostID: "member-1"}
	for i := range maxReportedBackupRuns {
		inv.BackupRuns = append(inv.BackupRuns, protocol.BackupRun{OperationID: fmt.Sprintf("run-%02d", i), Error: strings.Repeat("e", 20<<10)})
	}
	body, err := marshalClusterVMInventory(inv)
	if err != nil {
		t.Fatal(err)
	}
	var sent clusterVMInventory
	if err := json.Unmarshal(body, &sent); err != nil {
		t.Fatal(err)
	}
	if len(sent.BackupRuns) == 0 || len(sent.BackupRuns) == len(inv.BackupRuns) || sent.BackupRuns[0].OperationID != inv.BackupRuns[0].OperationID {
		t.Fatalf("an oversized inventory sent %d of %d runs", len(sent.BackupRuns), len(inv.BackupRuns))
	}
}

// With the master powered off a member answers the backup pages. Its run page is its replica of
// the master's history with its own newer runs laid over it, the master's settled record winning,
// and the protection summary reads the same history. Its catalogue answers from its own listing
// at once and lists a repository in the background when that listing is missing or over a
// minute old. A host outside a cluster answers none of them.
func TestMemberAnswersBackupPagesWithMasterOff(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	mount := t.TempDir()
	setTestPromotionBackupMount(t, mount)
	if _, err := upsertTestBackupRepository(master, protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	}); err != nil {
		t.Fatal(err)
	}
	// A member lists the jobs in its replica: none yet is an empty list.
	pushReplicas(t, master)
	listPolicies := func() BackupResponse {
		t.Helper()
		response := acceptBackupRequestUnrecorded(context.Background(), member, BackupRequest{List: "policies"})
		if response.Err != nil {
			t.Fatal(response.Err)
		}
		return response
	}
	if policies := listPolicies().Policies; policies == nil || len(policies) != 0 {
		t.Fatalf("member jobs before any job: %#v", policies)
	}
	if err := saveClusterBackupPolicies(master, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{"pol-1": testPolicy()}}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	run := func(id, vm, host, status string, minutesAgo int) protocol.BackupRun {
		at := now.Add(-time.Duration(minutesAgo) * time.Minute)
		return protocol.BackupRun{OperationID: id, Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1", VMID: vm, HostID: host,
			RepositoryID: "repo-1", RecoveryPointID: id, PointPath: testBackupPointPath("cluster-1", id), Stage: "published", Status: status, CreatedAt: at, UpdatedAt: at}
	}
	// A member's run whose point the master's retention later deleted, which only the master records.
	pruned := run("pruned", "vm-4", "member-1", "succeeded", 5)
	pruned.ManifestSHA256 = strings.Repeat("a", 64)
	deleted := pruned
	deleted.PointDeleted = true
	// The master holds its own run, a member run still pending, and one it settled failed.
	for _, r := range []protocol.BackupRun{run("master-run", "vm-1", "master-1", "succeeded", 4), run("pending-run", "vm-2", "member-1", "pending", 3),
		run("fenced", "vm-2", "member-1", "failed", 2), deleted} {
		if err := saveClusterBackupRun(master, r); err != nil {
			t.Fatal(err)
		}
	}
	pushReplicas(t, master)
	// The member settled the pending run, finished the fenced one late, and ran one in the outage.
	for _, r := range []protocol.BackupRun{run("pending-run", "vm-2", "member-1", "succeeded", 3), run("fenced", "vm-2", "member-1", "succeeded", 2),
		run("outage-run", "vm-3", "member-1", "succeeded", 1), pruned} {
		if err := saveClusterBackupRun(member, r); err != nil {
			t.Fatal(err)
		}
	}
	lab.powerOff("master-1")

	page := backupRunPageFor(t, member, "")
	var ids []string
	statuses := map[string]string{}
	for _, item := range page.Items {
		ids, statuses[item.OperationID] = append(ids, item.OperationID), item.Status
	}
	if page.AnsweredBy != "member-1" || !slices.Equal(ids, []string{"outage-run", "fenced", "pending-run", "master-run", "pruned"}) ||
		!maps.Equal(statuses, map[string]string{"outage-run": "succeeded", "fenced": "failed", "pending-run": "succeeded", "master-run": "succeeded", "pruned": "succeeded"}) {
		t.Fatalf("member run page: answered by %q, %v %v", page.AnsweredBy, ids, statuses)
	}
	if policies := listPolicies().Policies; len(policies) != 1 || !policies[0].NextDispatchAt.After(now) {
		t.Fatalf("member jobs: %#v", policies)
	}
	get := func(s *Store, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		statsChannelHandler(http.NotFoundHandler(), s).ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		return w
	}
	var summary protocol.ProtectionSummary
	if w := get(member, "/protection-summary"); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &summary) != nil ||
		summary.AnsweredBy != "member-1" || summary.VMs["vm-1"].Result != "succeeded" || summary.VMs["vm-2"].Result != "failed" || summary.VMs["vm-3"].Result != "succeeded" {
		t.Fatalf("member protection summary: %d %s", w.Code, w.Body.String())
	}

	seedPublishedPointAt(t, mount, testBackupPointPath("cluster-1", "outage-run"), "repo-1", "cluster-1", "vm-3")
	catalog := func() protocol.BackupCatalogPage {
		t.Helper()
		w := get(member, "/backup-catalog")
		var page protocol.BackupCatalogPage
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || page.AnsweredBy != "member-1" {
			t.Fatalf("member catalogue: %d %s", w.Code, w.Body.String())
		}
		return page
	}
	file := backupListingPath(member, "repo-1")
	// The first read waits for the member's own listing rather than answering without it.
	listing := catalog()
	if listing.Total != 1 || listing.Items[0].ID != "outage-run" || len(listing.Listings) != 1 {
		t.Fatalf("first catalogue read: %+v", listing)
	}
	// A listing under a minute old is not walked again.
	fresh := backupListing{RepositoryID: "repo-1", ListedAt: time.Now().UTC(), Points: []protocol.BackupRecoveryPoint{}}
	if err := writeBackupListing(member, fresh); err != nil {
		t.Fatal(err)
	}
	if page := catalog(); page.Total != 0 {
		t.Fatalf("catalogue did not answer from the fresh listing: %+v", page)
	}
	if _, running := memberListings.Load(file); running {
		t.Fatal("a fresh listing was walked again")
	}
	if listing, _ := member.backupListing("repo-1"); !listing.ListedAt.Equal(fresh.ListedAt) {
		t.Fatal("a fresh listing was walked again")
	}
	// One over a minute old, such as a member's cache from days ago, is walked again before the
	// read answers.
	stale := fresh
	stale.ListedAt = now.Add(-2 * backupHealthInterval)
	if err := writeBackupListing(member, stale); err != nil {
		t.Fatal(err)
	}
	if page := catalog(); page.Total != 1 || !page.Listings[0].ListedAt.After(stale.ListedAt) {
		t.Fatalf("catalogue answered from the stale listing: %+v", page)
	}

	lonely := &Store{dir: t.TempDir(), State: State{HostID: "host-lonely"}}
	for _, path := range []string{"/backup-runs", "/backup-catalog", "/protection-summary"} {
		if w := get(lonely, path); w.Code != http.StatusServiceUnavailable {
			t.Fatalf("host outside a cluster %s: %d %s", path, w.Code, w.Body.String())
		}
	}
}

// A member's run of an out-of-date copy of its job prunes by the job as the master holds it now,
// and a run of a job deleted since prunes nothing.
func TestReportedRunPrunesByTheJobsCurrentRetention(t *testing.T) {
	_, master, member, slot := memberBackupJob(t)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	queued := func() map[string]protocol.BackupRun {
		backupRetentionDue.Lock()
		defer backupRetentionDue.Unlock()
		due := backupRetentionDue.runs[master.dir]
		delete(backupRetentionDue.runs, master.dir)
		return due
	}
	t.Cleanup(func() { queued() })
	old := testPolicy()
	old.Retention = protocol.BackupRetention{KeepLatest: 1}
	report := func(at time.Time) {
		t.Helper()
		run, err := buildOccurrenceRun(old, "vm-1", at, "published", "succeeded", "")
		if err != nil {
			t.Fatal(err)
		}
		run.HostID, run.RecoveryPointID, run.PointPath = member.State.HostID, run.OperationID, testBackupPointPath("cluster-1", run.OperationID)
		recordHostBackupRuns(master, membership, member.State.HostID, []protocol.BackupRun{run})
	}
	report(slot)
	due := slices.Collect(maps.Values(queued()))
	if len(due) != 1 || due[0].Retention == nil || due[0].Retention.KeepLatest != 7 {
		t.Fatalf("queued retention = %+v, want the job's current keep 7", due)
	}
	if err := deleteClusterBackupPolicy(master, protocol.DeleteBackupPolicyRequest{PolicyID: "pol-1", Confirmation: "Nightly"}); err != nil {
		t.Fatal(err)
	}
	report(slot.Add(24 * time.Hour))
	if due := queued(); len(due) != 0 {
		t.Fatalf("a deleted job's run queued retention: %+v", due)
	}
}
