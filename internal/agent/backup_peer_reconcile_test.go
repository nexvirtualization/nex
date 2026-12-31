// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestPeerBackupObservationSettlesMissingOperationAsNotStarted(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != clusterBackupPeerPath+"/old-restore" {
			t.Errorf("unexpected peer request: %s %s", r.Method, r.URL.Path)
		}
		http.Error(w, "backup operation not found", http.StatusNotFound)
	}))
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	work := pendingPeerBackup{
		run:    protocol.BackupRun{OperationID: "old-restore"},
		member: protocol.ClusterMember{PeerOrigin: server.URL}, client: server.Client(), observe: true,
	}
	completion := callPeerBackup(ctx, work)
	if !peerBackupNotStarted(completion.err) || completion.run.OperationID != work.run.OperationID {
		t.Fatalf("missing exact operation must settle as never started without replay: %+v", completion)
	}
}

func TestPeerBackupMissingOperationReturnsNotFound(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	queue := make(chan BackupRequest)
	peerBackupRequests.Store(member, queue)
	defer peerBackupRequests.Delete(member)
	go func() {
		request := <-queue
		request.Reply <- acceptBackupRequest(context.Background(), member, request)
	}()
	client, err := clusterTransferClient(master, lab.origin[member.State.HostID], member.State.HostID)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	request, err := http.NewRequest(http.MethodGet, lab.origin[member.State.HostID]+clusterBackupPeerPath+"/old-restore", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, status, err := doPeerBackup(client, request)
	if status != http.StatusNotFound || err == nil {
		t.Fatalf("authenticated missing operation: status=%d err=%v", status, err)
	}
}

type reachableBackupStorage struct{ backupRepositoryStorage }

func (reachableBackupStorage) Verify(context.Context) error { return nil }

type unreachableBackupStorage struct{ backupRepositoryStorage }

func (unreachableBackupStorage) Verify(context.Context) error {
	return errors.New("repository offline")
}

func TestPeerBackupVerificationRetriesOnlyUnreachableRepository(t *testing.T) {
	content := errors.New("published backup disk digest mismatch")
	var permanent permanentPeerBackupError
	if err := peerBackupVerificationError(context.Background(), reachableBackupStorage{}, content, "failed"); !errors.As(err, &permanent) {
		t.Fatalf("content failure in a reachable repository was retryable: %v", err)
	}
	if err := peerBackupVerificationError(context.Background(), unreachableBackupStorage{}, content, "failed"); errors.As(err, &permanent) {
		t.Fatalf("unreachable repository was permanent: %v", err)
	}
}

func TestPeerPreflightRefusalBeforeAdmissionSettlesFailed(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	repo := testPeerS3Repository(t, master)
	backupSaveRepos(t, master, repo)
	vm := *clusterVMTestSpec("vm-1", member.State.HostID)
	cmd := protocol.Command{OperationID: "s3-refused-backup", Kind: protocol.BackupKindBackupNow, VM: &vm,
		Backup: &protocol.BackupNowRequest{RepositoryID: repo.ID, Consistency: protocol.BackupCaptureStopped}}
	intent, err := backupIntentSHA256(cmd)
	if err != nil {
		t.Fatal(err)
	}
	run := protocol.BackupRun{OperationID: cmd.OperationID, Kind: cmd.Kind, ClusterID: master.State.ClusterID,
		HostID: member.State.HostID, VMID: vm.ID, RepositoryID: repo.ID, RecoveryPointID: cmd.OperationID, PointPath: testBackupPointPath(master.State.ClusterID, cmd.OperationID),
		IntentSHA256: intent, Stage: "reserved", Status: "pending", CreatedAt: time.Now().UTC()}
	work, err := peerBackupWorkForCommand(master, cmd, run)
	if err != nil {
		t.Fatal(err)
	}
	// The registration changes after the work was built, so the preflight refuses it.
	changed := repo
	changed.CredentialRef = "other-receipt"
	if err := saveClusterBackupRepositories(master, clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{repo.ID: changed}}); err != nil {
		t.Fatal(err)
	}
	queue := make(chan BackupRequest)
	peerBackupRequests.Store(member, queue)
	defer peerBackupRequests.Delete(member)
	go func() {
		request := <-queue
		if request.Command != nil {
			t.Error("refused preflight still posted the backup")
		}
		request.Reply <- BackupResponse{Err: ErrBackupNotFound}
	}()
	if completion := callPeerBackup(context.Background(), work); !peerBackupNotStarted(completion.err) {
		t.Fatalf("preflight refusal after an absent member record must settle as not started: %v", completion.err)
	}
}

func TestCredentialPullSkipsOneUnexportableRepository(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	repo := testPeerS3Repository(t, master)
	broken := repo
	broken.ID, broken.CredentialRef = "repo-2", "credential-lost"
	if err := saveClusterBackupRepositories(master, clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{
		repo.ID: repo, broken.ID: broken}}); err != nil {
		t.Fatal(err)
	}
	if err := pullPeerBackupCredentials(context.Background(), member, lab.origin[master.State.HostID]); err != nil {
		t.Fatalf("one lost receipt blocked every credential: %v", err)
	}
	if _, err := localBackupCredential(member, repo); err != nil {
		t.Fatalf("exportable credential was not delivered: %v", err)
	}
}

func TestCredentialDeliveryDoesNotHoldBackupAuthority(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	repo := testPeerS3Repository(t, master)
	config, err := ClusterPeerTLSConfig(member)
	if err != nil {
		t.Fatal(err)
	}
	var delivered, heldAuthority atomic.Bool
	handler := ClusterPeerHandler(member)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == clusterBackupPeerPath+"/credential" {
			delivered.Store(true)
			if clusterBackupAuthorityMu.TryLock() {
				clusterBackupAuthorityMu.Unlock()
			} else {
				heldAuthority.Store(true)
			}
		}
		handler.ServeHTTP(w, r)
	}))
	server.TLS = config
	server.StartTLS()
	defer server.Close()
	setMemberPeerOrigin(t, master, member.State.HostID, server.URL)
	if _, err := upsertClusterBackupRepositoryPrepared(master, repo, repo, false, nil); err != nil {
		t.Fatal(err)
	}
	if delivered.Load() {
		t.Fatal("registration commit synchronously delivered a credential")
	}
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	if failed := projectBackupCredentialToMembers(context.Background(), master, membership, repo); len(failed) != 0 {
		t.Fatalf("background credential delivery: %v", failed)
	}
	if !delivered.Load() || heldAuthority.Load() {
		t.Fatalf("credential delivery: delivered=%v under authority lock=%v", delivered.Load(), heldAuthority.Load())
	}
}

func TestPeerBackoffDoublesToCapAndResetsWhenAnswerChanges(t *testing.T) {
	b, now := peerBackoff{}, time.Now()
	for _, want := range []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute} {
		b.observed("op", "refused", now)
		if got := b["op"].next.Sub(now); got != want {
			t.Fatalf("delay = %v, want %v", got, want)
		}
	}
	for range 10 {
		b.observed("op", "refused", now)
	}
	if got := b["op"].next.Sub(now); got != peerBackupRetryMax {
		t.Fatalf("delay = %v, want the cap", got)
	}
	b.observed("op", "different refusal", now)
	if got := b["op"].next.Sub(now); got != peerBackupRetry {
		t.Fatalf("changed answer kept the old delay: %v", got)
	}
	b.observed("op", "different refusal", now)
	b.observed("op", "", now)
	if got := b["op"].next.Sub(now); got != peerBackupRetry {
		t.Fatalf("a normal answer kept the old delay: %v", got)
	}
	if !b.skipping(nil, now)["op"] || b.skipping(nil, now.Add(peerBackupRetry))["op"] {
		t.Fatal("the direct path must skip a run only while it backs off")
	}
}

// Transport errors share one backoff because ports and timings vary between attempts.
func TestPeerBackoffTreatsUnreachableMemberAsOneShortCappedClass(t *testing.T) {
	first := peerBackupAnswer(peerBackupCompletion{err: errors.New("read tcp 192.0.2.1:43122->192.0.2.2:9443: i/o timeout")})
	second := peerBackupAnswer(peerBackupCompletion{err: errors.New("read tcp 192.0.2.1:50001->192.0.2.2:9443: i/o timeout")})
	if first != second || first != peerBackupUnreachable {
		t.Fatalf("transport errors are classified by their text: %q %q", first, second)
	}
	b, now := peerBackoff{}, time.Now()
	for range 12 {
		b.observed("op", first, now)
	}
	if got := b["op"].next.Sub(now); got != peerBackupRetryMax {
		t.Fatalf("unreachable delay = %v, want %v", got, peerBackupRetryMax)
	}
	permanent := peerBackupAnswer(peerBackupCompletion{err: permanentPeerBackupError{errors.New("member refused")}})
	if permanent != "member refused" {
		t.Fatalf("permanent answer = %q", permanent)
	}
}

// A member that refuses an application capture before journaling it must have its real reason
// reach the run, not just "never started".
func TestPeerBackupRefusalKeepsMemberReason(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			http.Error(w, "backup operation not found", http.StatusNotFound)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/space") {
			_ = json.NewEncoder(w).Encode(peerBackupSpaceReply{Reserved: true})
			return
		}
		http.Error(w, "invalid backup request: the application is not on this host", http.StatusBadRequest)
	}))
	defer server.Close()
	run := protocol.BackupRun{OperationID: "app-refused", Kind: protocol.BackupKindAppBackupNow, AppID: testPeerAppID, RepositoryID: "repo-1"}
	work := pendingPeerBackup{
		run: run, command: appBackupCommand(run),
		repo:   protocol.BackupRepository{Kind: protocol.BackupRepoKindNFS},
		store:  &Store{dir: t.TempDir()},
		member: protocol.ClusterMember{HostID: "member-1", PeerOrigin: server.URL}, client: server.Client(),
	}
	completion := callPeerBackup(context.Background(), work)
	if !peerBackupNotStarted(completion.err) || !strings.Contains(completion.err.Error(), "the application is not on this host") {
		t.Fatalf("member refusal reason was dropped: %v", completion.err)
	}
}

const testPeerAppID = "0b6f4a52-8c1d-4e5f-9a7b-3c2d1e0f9a8b"

// A member that can't serve a repository must release the cluster's single backup slot.
// Fail any unstarted run with the reason so it releases the repository too.
func TestUnservableMemberReleasesBackupSlotAndSettlesNeverStartedRun(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	repo := testPeerS3Repository(t, master)
	backupSaveRepos(t, master, repo)
	run := protocol.BackupRun{OperationID: "op-1", ClusterID: master.State.ClusterID, HostID: member.State.HostID,
		RepositoryID: repo.ID, Kind: protocol.BackupKindAppBackupNow, AppID: testPeerAppID, CreatedAt: time.Now()}
	work, err := peerBackupWorkForCommand(master, appBackupCommand(run), run)
	if err != nil {
		t.Fatal(err)
	}
	lab.drop(member.State.HostID, "POST:"+clusterBackupPeerPath+"/capability/s3")
	queue := make(chan BackupRequest)
	peerBackupRequests.Store(member, queue)
	defer peerBackupRequests.Delete(member)
	go func() {
		for request := range queue {
			request.Reply <- BackupResponse{Err: ErrBackupNotFound} // the member has no record of the run
		}
	}()
	defer close(queue)

	waited := make(chan peerBackupCompletion, 1)
	go func() { waited <- waitPeerBackupTerminal(context.Background(), work) }()
	select {
	case completion := <-waited:
		if completion.err == nil || peerBackupNotStarted(completion.err) {
			t.Fatalf("a fresh run must stay retryable: %v", completion.err)
		}
	case <-time.After(time.Minute):
		t.Fatal("the wait loop kept the backup slot while the member could not serve the repository")
	}

	work.run.CreatedAt = time.Now().Add(-peerBackupStartLimit - time.Minute)
	completion := callPeerBackup(context.Background(), work)
	if !peerBackupNotStarted(completion.err) || !strings.Contains(completion.err.Error(), "S3 backup capability") {
		t.Fatalf("stale never-started run did not settle with its reason: %v", completion.err)
	}
}

// After a repository power loss, the VM's host uses its own record and the repository to
// fence and fail publication and remove the partial upload without the master or Controller.
func TestMemberInterruptedPublicationFailsOnTheMember(t *testing.T) {
	lab := newTransferLab(t, 1)
	member := lab.host("member-1")
	mount := t.TempDir()
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: member.State.ClusterID, Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, Identity: &protocol.NFSStorageIdentity{}, MountPath: mount}
	testBackupMounts.Store(mount, true)
	backupSaveRepos(t, member, repo)
	cmd := protocol.Command{OperationID: "member-publication", Kind: protocol.BackupKindBackupNow,
		VM:     clusterVMTestSpec("vm-1", member.State.HostID),
		Backup: &protocol.BackupNowRequest{RepositoryID: repo.ID, Consistency: protocol.BackupCaptureStopped}}
	intent, err := backupIntentSHA256(cmd)
	if err != nil {
		t.Fatal(err)
	}
	pointPath := testBackupPointPath(member.State.ClusterID, protocol.BackupPointID(time.Now(), cmd.OperationID))
	if err := saveClusterBackupRun(member, protocol.BackupRun{OperationID: cmd.OperationID,
		Kind: protocol.BackupKindBackupNow, ClusterID: member.State.ClusterID, HostID: member.State.HostID,
		VMID: cmd.VM.ID, RepositoryID: repo.ID, RecoveryPointID: path.Base(pointPath), PointPath: pointPath, Error: "write: host is down",
		IntentSHA256: intent, Stage: "publication", Status: "needs_attention", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	staging := filepath.Join(mount, filepath.FromSlash(path.Dir(pointPath)), ".staging-"+path.Base(pointPath))
	if err := os.MkdirAll(staging, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staging, "vda.qcow2"), []byte("part of an upload"), 0600); err != nil {
		t.Fatal(err)
	}
	entry := JournalEntry{Status: "needs_attention", Error: "storage mountpoint is unavailable", Command: &cmd}
	if demotedBackupNeedsSettlement(member, entry) || !publishedLocalBackupNeedsReconcile(member, entry) {
		t.Fatal("the member does not settle its own capture")
	}
	result := reconcilePublishedBackupNow(context.Background(), member, cmd, entry.Error, time.Now().UTC())
	if result.Status != "failed" || result.Error != "write: host is down" {
		t.Fatalf("interrupted member publication = %+v", result)
	}
	if _, err := os.Stat(staging); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the interrupted upload was left on the repository:", err)
	}
}

func TestBackupMasterAccessFollowsPeriodicProbe(t *testing.T) {
	s := seedBackupMaster(t)
	mount := t.TempDir()
	_, err := upsertTestBackupRepository(s, protocol.BackupRepository{
		ID: "repo-1", ClusterID: s.State.ClusterID, Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	})
	if err != nil {
		t.Fatal(err)
	}
	probe := func() protocol.StorageAccess {
		t.Helper()
		if err := probeClusterBackupRepositories(context.Background(), s, time.Second); err != nil {
			t.Fatal(err)
		}
		repos, err := ListClusterBackupRepositories(s)
		if err != nil {
			t.Fatal(err)
		}
		return repos[0].Access
	}
	first := probe()
	if first.Status != "ok" || !first.Readable || !first.Writable || first.ObservedAt.IsZero() {
		t.Fatalf("initial master access = %+v", first)
	}
	// The destination goes away: the probe can neither read nor write.
	if err := os.Rename(mount, mount+".away"); err != nil {
		t.Fatal(err)
	}
	failed := probe()
	if failed.Status != "failed" || failed.Readable || failed.Writable || failed.Error == "" || failed.ObservedAt.Before(first.ObservedAt) {
		t.Fatalf("failed master access retained success: %+v", failed)
	}
	if err := os.Rename(mount+".away", mount); err != nil {
		t.Fatal(err)
	}
	recovered := probe()
	if recovered.Status != "ok" || !recovered.Readable || !recovered.Writable || recovered.Error != "" || recovered.ObservedAt.Before(failed.ObservedAt) {
		t.Fatalf("recovered master access = %+v", recovered)
	}
	state, err := loadClusterBackupRepositories(s)
	if err != nil {
		t.Fatal(err)
	}
	repo := state.Repositories["repo-1"]
	repo.Access.ObservedAt = time.Now().Add(-backupHealthFreshness - time.Second)
	state.Repositories[repo.ID] = repo
	if err := saveClusterBackupRepositories(s, state); err != nil {
		t.Fatal(err)
	}
	if fresh := probe(); fresh.Status != "ok" || time.Since(fresh.ObservedAt) > backupHealthFreshness {
		t.Fatalf("periodic probe left master access stale: %+v", fresh)
	}
}

func TestBackupMemberProbeAdoptsRemoteCredentialBeforeCheckingAccess(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	repo := testPeerS3Repository(t, master)
	projection, err := exportPeerBackupCredential(master, repo, member.State.HostID)
	if err != nil || importPeerBackupCredential(member, projection) != nil {
		t.Fatalf("member credential delivery: %v", err)
	}
	access := probePeerBackupRepository(context.Background(), member, repo)
	if access.Error != "" || !access.Readable || !access.Writable {
		t.Fatalf("new member S3 access = %+v", access)
	}
	local, err := GetClusterBackupRepository(member, repo.ID)
	if err != nil || !sameBackupProbeRepository(repo, local) {
		t.Fatalf("member repository adoption = %+v, %v", local, err)
	}
}

// Re-registering the same ID can leave a stale member record. The probe must
// refresh its name and credential reference from the master.
func TestBackupMemberProbeFollowsMastersReplacedRegistration(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	repo := testPeerS3Repository(t, master)
	projection, err := exportPeerBackupCredential(master, repo, member.State.HostID)
	if err != nil || importPeerBackupCredential(member, projection) != nil {
		t.Fatalf("member credential delivery: %v", err)
	}
	if access := probePeerBackupRepository(context.Background(), member, repo); !access.Readable {
		t.Fatalf("initial member access = %+v", access)
	}
	replaced := repo
	replaced.Name = "Renamed"
	replaced.CredentialRef = peerTestBackupCredential(t, master, "credential-2", "register-2", "new-example-secret")
	projection, err = exportPeerBackupCredential(master, replaced, member.State.HostID)
	if err != nil || importPeerBackupCredential(member, projection) != nil {
		t.Fatalf("replacement delivery: %v", err)
	}
	if access := probePeerBackupRepository(context.Background(), member, replaced); !access.Readable || !access.Writable {
		t.Fatalf("member did not follow the re-registration: %+v", access)
	}
	local, err := GetClusterBackupRepository(member, repo.ID)
	if err != nil || local.Name != replaced.Name || local.CredentialRef != replaced.CredentialRef {
		t.Fatalf("member record = %q %q, %v", local.Name, local.CredentialRef, err)
	}
	if _, err := ResolveBackupCredential(member, repo); err == nil {
		t.Fatal("superseded credential still readable on the member")
	}
}

func TestBackupMemberProbeUsesStableSMBIdentity(t *testing.T) {
	expected := protocol.BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Kind: protocol.BackupRepoKindSMB3,
		SMBSource:   &protocol.SMBStorageSource{Server: "smb.example.test", Share: "backups"},
		SMBIdentity: &protocol.SMBStorageIdentity{Server: "smb.example.test", Share: "backups", MarkerID: strings.Repeat("a", 32), FilesystemID: "master-client"}}
	local := expected
	identity := *expected.SMBIdentity
	identity.FilesystemID = "member-client"
	local.SMBIdentity = &identity
	if !sameBackupProbeRepository(expected, local) {
		t.Fatal("same SMB share marker was rejected across clients")
	}
	identity.MarkerID = strings.Repeat("b", 32)
	if sameBackupProbeRepository(expected, local) {
		t.Fatal("different SMB share marker was accepted")
	}
}

func TestBackupMemberAccessProbeOfflineExpiryAndRestart(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	mount := t.TempDir()
	_, err := upsertTestBackupRepository(master, protocol.BackupRepository{
		ID: "repo-1", ClusterID: master.State.ClusterID, Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	})
	if err != nil {
		t.Fatal(err)
	}
	repos, err := ListClusterBackupRepositories(master)
	if err != nil || len(repos) != 1 || len(repos[0].MemberAccess) != 1 || repos[0].MemberAccess[0].Error != "Waiting for this host to check the repository." {
		t.Fatalf("before actual member probe: %+v, %v", repos, err)
	}
	client, err := ClusterMemberPeerClient(master, lab.origin[member.State.HostID], member.State.HostID)
	if err != nil {
		t.Fatal(err)
	}
	unsupported := repos[0]
	unsupported.Kind = "unsupported"
	body, _ := json.Marshal(unsupported)
	request, err := http.NewRequest(http.MethodPost, lab.origin[member.State.HostID]+clusterBackupPeerPath+"/access", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil || response.StatusCode != http.StatusBadRequest {
		t.Fatalf("unsupported member probe: response=%v error=%v", response, err)
	}
	response.Body.Close()
	client.CloseIdleConnections()
	previousPrepare := prepareBackupRepositoryNative
	t.Cleanup(func() { prepareBackupRepositoryNative = previousPrepare })
	prepareBackupRepositoryNative = func(_ context.Context, portable protocol.BackupRepository) (protocol.BackupRepository, error) {
		portable.MountPath = mount
		portable.Identity = repos[0].Identity
		return portable, nil
	}
	probe := func() protocol.ClusterStorageAccess {
		t.Helper()
		if err := probeClusterBackupRepositories(context.Background(), master, time.Second); err != nil {
			t.Fatal(err)
		}
		listed, err := ListClusterBackupRepositories(master)
		if err != nil {
			t.Fatal(err)
		}
		return listed[0].MemberAccess[0]
	}
	if access := probe(); !access.Readable || !access.Writable || access.Error != "" || access.ObservedAt.IsZero() {
		t.Fatalf("member probe success: %+v", access)
	}
	stored, err := loadClusterBackupRepositories(master)
	if err != nil || len(stored.Repositories["repo-1"].MemberAccess) != 0 {
		t.Fatalf("transient member access became durable: %+v, %v", stored, err)
	}
	memberRepo := repos[0]
	memberRepo.Source.Export = "/export/other"
	backupSaveRepos(t, member, memberRepo)
	if access := probe(); access.Readable || access.Writable || access.Error == "" {
		t.Fatalf("mismatched member repository record retained success: %+v", access)
	}
	memberRepo = repos[0]
	backupSaveRepos(t, member, memberRepo)
	lab.drop(member.State.HostID, "!/access")
	if access := probe(); access.Readable || access.Writable || access.Error == "" || access.ObservedAt.IsZero() {
		t.Fatalf("offline member retained success: %+v", access)
	}
	lab.drop(member.State.HostID, "")
	if access := probe(); !access.Readable || !access.Writable {
		t.Fatalf("member recovery: %+v", access)
	}
	backupMemberAccessMu.Lock()
	access := backupMemberAccess[master.dir]["repo-1"][member.State.HostID]
	access.ObservedAt = time.Now().Add(-backupHealthFreshness - time.Second)
	backupMemberAccess[master.dir]["repo-1"][member.State.HostID] = access
	backupMemberAccessMu.Unlock()
	repos, err = ListClusterBackupRepositories(master)
	if err != nil || repos[0].MemberAccess[0].Readable || repos[0].MemberAccess[0].Error != "Waiting for this host to check the repository." {
		t.Fatalf("expired success: %+v, %v", repos, err)
	}
	backupMemberAccessMu.Lock()
	access.ObservedAt = time.Now().Add(time.Hour)
	backupMemberAccess[master.dir]["repo-1"][member.State.HostID] = access
	backupMemberAccessMu.Unlock()
	repos, err = ListClusterBackupRepositories(master)
	if err != nil || repos[0].MemberAccess[0].Readable || repos[0].MemberAccess[0].Error != "Waiting for this host to check the repository." {
		t.Fatalf("future member clock revived success: %+v, %v", repos, err)
	}
	restarted := &Store{dir: master.dir, State: master.State}
	repos, err = ListClusterBackupRepositories(restarted)
	if err != nil || repos[0].MemberAccess[0].Readable || repos[0].MemberAccess[0].Error != "Waiting for this host to check the repository." {
		t.Fatalf("restarted Core reused success: %+v, %v", repos, err)
	}
}
