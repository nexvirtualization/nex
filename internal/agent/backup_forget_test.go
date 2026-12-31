// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func forgetCommand(id, repo, name string, points, protected int) protocol.Command {
	return protocol.Command{OperationID: id, Kind: "backup-repository-forget", ForgetRepository: &protocol.ForgetRepositoryRequest{
		RepositoryID: repo, Confirmation: name, RecoveryPoints: points, ProtectedPoints: protected,
	}}
}

func startBackupForgetOwner(t *testing.T, s *Store) {
	t.Helper()
	queue := make(chan BackupRequest)
	done := make(chan struct{})
	peerBackupRequests.Store(s, queue)
	go func() {
		defer close(done)
		for request := range queue {
			request.Reply <- acceptBackupRequest(context.Background(), s, request)
		}
	}()
	t.Cleanup(func() {
		peerBackupRequests.Delete(s)
		close(queue)
		<-done
	})
}

func TestForgetBackupRepository(t *testing.T) {
	var detached []string
	previous := detachBackupRepositoryNative
	detachBackupRepositoryNative = func(_ context.Context, repo protocol.BackupRepository) error {
		detached = append(detached, repo.ID)
		return nil
	}
	t.Cleanup(func() { detachBackupRepositoryNative = previous })

	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	checkStorageWithoutRun(t, lab.hosts...)
	startBackupForgetOwner(t, member)
	mounts := map[string]string{"repo-1": t.TempDir(), "repo-2": t.TempDir()}
	for id, mount := range mounts {
		repo, err := upsertTestBackupRepository(master, protocol.BackupRepository{
			ID: id, ClusterID: "cluster-1", Name: "Repo " + id, Kind: protocol.BackupRepoKindNFS,
			Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/" + id}, MountPath: mount,
		})
		if err != nil {
			t.Fatal(err)
		}
		if id == "repo-1" {
			if err := saveClusterBackupRepositories(member, clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{id: repo}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	payload := filepath.Join(mounts["repo-1"], "payload")
	if err := os.WriteFile(payload, []byte("recovery data"), 0600); err != nil {
		t.Fatal(err)
	}
	for id, repo := range map[string]string{"point-1": "repo-1", "point-2": "repo-1", "point-3": "repo-2"} {
		seedPublishedPoint(t, mounts[repo], repo, "cluster-1", id)
	}
	for repo := range mounts {
		if _, err := master.refreshBackupListing(context.Background(), repo); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := SetClusterBackupPointProtected(master, protocol.ProtectRecoveryPointRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1", Protected: true}); err != nil {
		t.Fatal(err)
	}
	for id, repo := range map[string]string{"run-1": "repo-1", "run-3": "repo-2"} {
		if err := saveClusterBackupRun(master, protocol.BackupRun{OperationID: id, Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1",
			VMID: "vm-1", RepositoryID: repo, Stage: "settled", Status: "succeeded", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
	}
	forget := func(id, name string, points, protected int) protocol.Result {
		t.Helper()
		response := acceptBackupRequest(context.Background(), master, BackupRequest{Command: ptr(forgetCommand(id, "repo-1", name, points, protected))})
		if response.Err != nil || response.Result == nil {
			t.Fatalf("%s: %+v", id, response)
		}
		return *response.Result
	}
	refused := func(id, name string, points, protected int) {
		t.Helper()
		if result := forget(id, name, points, protected); result.Status != "failed" {
			t.Fatalf("%s: %+v, want refusal", id, result)
		}
		if _, err := GetClusterBackupRepository(master, "repo-1"); err != nil {
			t.Fatalf("%s refused but repository is gone: %v", id, err)
		}
	}

	refused("forget-name", "wrong", 2, 1)
	refused("forget-counts", "Repo repo-1", 1, 0)

	vm := clusterVMTestSpec("vm-1", "master-1")
	if err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: {ClusterID: vm.ClusterID, VMID: vm.ID, HostID: vm.HostID, State: "stopped", Spec: *vm}}}); err != nil {
		t.Fatal(err)
	}
	policy := testPolicy()
	if _, err := UpsertClusterBackupPolicy(master, policy); err != nil {
		t.Fatal(err)
	}
	refused("forget-policy", "Repo repo-1", 2, 1)
	state, _ := loadClusterBackupPolicies(master)
	delete(state.Policies, policy.ID)
	if err := saveClusterBackupPolicies(master, state); err != nil {
		t.Fatal(err)
	}

	if err := saveClusterBackupRun(master, protocol.BackupRun{OperationID: "run-2", Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1",
		VMID: "vm-1", RepositoryID: "repo-1", Stage: "reserved", Status: "pending", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	refused("forget-running", "Repo repo-1", 2, 1)
	if err := os.Remove(filepath.Join(clusterBackupRunsPath(master), "run-2.json")); err != nil {
		t.Fatal(err)
	}

	if len(detached) != 0 {
		t.Fatalf("refusals detached mounts: %v", detached)
	}

	if result := forget("forget-ok", "Repo repo-1", 2, 1); result.Status != "succeeded" {
		t.Fatalf("forget: %+v", result)
	}
	if _, err := GetClusterBackupRepository(master, "repo-1"); err == nil {
		t.Fatal("repository survived forget")
	}
	if _, err := GetClusterBackupRepository(member, "repo-1"); err == nil {
		t.Fatal("member kept the repository record")
	}
	if _, err := GetClusterBackupRepository(master, "repo-2"); err != nil {
		t.Fatalf("other repository forgotten: %v", err)
	}
	catalog, _ := listedTestPoints(master)
	runs, _ := listClusterBackupRuns(master)
	if len(catalog) != 1 || catalog[0].ID != "point-3" || len(runs) != 1 || runs[0].OperationID != "run-3" {
		t.Fatalf("records outside the repository changed: %+v %+v", catalog, runs)
	}
	if data, err := os.ReadFile(payload); err != nil || string(data) != "recovery data" {
		t.Fatalf("destination data touched: %q %v", data, err)
	}
	if len(detached) != 2 {
		t.Fatalf("mount detached on %v, want master and member", detached)
	}

	// The same request replays its recorded outcome without running again; a new request
	// for a repository that is already gone succeeds.
	if result := forget("forget-ok", "Repo repo-1", 2, 1); result.Status != "succeeded" {
		t.Fatalf("replay: %+v", result)
	}
	if result := forget("forget-again", "", 0, 0); result.Status != "succeeded" || len(detached) != 2 {
		t.Fatalf("already forgotten: %+v, detached %v", result, detached)
	}
	// The recorded refusal is replayed too, not re-evaluated.
	if result := forget("forget-name", "wrong", 2, 1); result.Status != "failed" {
		t.Fatalf("refusal replay: %+v", result)
	}
}

func TestMasterDropsMemberRecordsItNoLongerHolds(t *testing.T) {
	previous := detachBackupRepositoryNative
	detachBackupRepositoryNative = func(context.Context, protocol.BackupRepository) error { return nil }
	t.Cleanup(func() { detachBackupRepositoryNative = previous })

	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	startBackupForgetOwner(t, member)
	held := map[string]protocol.BackupRepository{}
	for _, id := range []string{"repo-kept", "repo-stale"} {
		repo := protocol.BackupRepository{ID: id, ClusterID: "cluster-1", Name: id, Kind: protocol.BackupRepoKindNFS,
			Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/" + id}, MountPath: t.TempDir()}
		held[id] = repo
		if id == "repo-kept" {
			if _, err := upsertTestBackupRepository(master, repo); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := saveClusterBackupRepositories(member, clusterBackupRepositoriesState{Repositories: held}); err != nil {
		t.Fatal(err)
	}
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	retainBackupRepositoryOnMembers(context.Background(), master, membership)
	if _, err := GetClusterBackupRepository(member, "repo-stale"); err == nil {
		t.Fatal("member kept a repository the master does not hold")
	}
	if _, err := GetClusterBackupRepository(member, "repo-kept"); err != nil {
		t.Fatalf("member lost a repository the master holds: %v", err)
	}
}

func ptr[T any](v T) *T { return &v }

func TestForgetBackupRepositoryRetiresSealedCredential(t *testing.T) {
	s := seedBackupMaster(t)
	checkStorageWithoutRun(t, s)
	handoff := protocol.StorageCredentialHandoff{Offer: protocol.StorageCredentialOffer{
		RequestID: "credential-1", RegistrationRequestID: "backup-credential:s3:register-1",
		ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute),
	}, Credentials: protocol.StorageCredentials{Username: "example-user", Secret: "private-example-secret"}}
	receipt, err := saveBackupCredential(s, handoff)
	if err != nil {
		t.Fatal(err)
	}
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: s.State.ClusterID, Name: "Cloud", Kind: protocol.BackupRepoKindS3,
		CredentialRef: receipt.Receipt, S3Source: &protocol.BackupS3Source{Endpoint: "https://s3.example.test", Bucket: "backups"},
		RemoteIdentity: &protocol.BackupRemoteIdentity{Fingerprint: strings.Repeat("a", 64)}}
	backupSaveRepos(t, s, repo)
	if err := forgetClusterBackupRepository(context.Background(), s, protocol.ForgetRepositoryRequest{RepositoryID: "repo-1", Confirmation: "Cloud"}); err != nil {
		t.Fatal(err)
	}
	path, err := backupCredentialPath(s, handoff.Offer.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || strings.Contains(string(data), handoff.Credentials.Secret) {
		t.Fatalf("forgotten repository kept its secret: %v", err)
	}
	if _, err := resolveBackupCredential(s, repo, ""); err == nil {
		t.Fatal("retired credential still resolves")
	}
}

// A crash after the repository record is gone must still retry detach from the pending record.
func TestForgetRetriesPendingDetachWhenRecordGone(t *testing.T) {
	var detached []string
	previous := detachBackupRepositoryNative
	detachBackupRepositoryNative = func(_ context.Context, repo protocol.BackupRepository) error {
		detached = append(detached, repo.ID)
		return nil
	}
	t.Cleanup(func() { detachBackupRepositoryNative = previous })

	s := seedBackupMaster(t)
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: s.State.ClusterID, Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: t.TempDir()}
	if err := rememberPendingBackupDetach(s, repo); err != nil {
		t.Fatal(err)
	}
	if err := forgetClusterBackupRepository(context.Background(), s, protocol.ForgetRepositoryRequest{RepositoryID: "repo-1"}); err != nil {
		t.Fatal(err)
	}
	if len(detached) != 1 || detached[0] != "repo-1" {
		t.Fatalf("pending detach was not retried: %v", detached)
	}
	if _, err := os.Lstat(pendingBackupDetachPath(s, "repo-1")); !os.IsNotExist(err) {
		t.Fatalf("pending detach left behind: %v", err)
	}
}

func TestRetainDoesNotDeleteNewlyAdoptedRegistration(t *testing.T) {
	previous := detachBackupRepositoryNative
	detached := false
	detachBackupRepositoryNative = func(context.Context, protocol.BackupRepository) error {
		detached = true
		return nil
	}
	t.Cleanup(func() { detachBackupRepositoryNative = previous })
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	startBackupForgetOwner(t, member)
	stale := protocol.BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Name: "stale", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/stale"}, MountPath: t.TempDir()}
	fresh := stale
	fresh.Name = "adopted"
	fresh.UpdatedAt = time.Now().UTC()
	backupSaveRepos(t, member, fresh)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	peer := clusterConfirmationPeers(membership, master.State.HostID)[0]
	if err := postPeerBackupRoute(context.Background(), master, peer, "/retain", peerRetainRepositories{Repositories: []protocol.BackupRepository{stale}}); err != nil {
		t.Fatal(err)
	}
	got, err := GetClusterBackupRepository(member, fresh.ID)
	if err != nil || !sameBackupRepositoryRegistration(got, fresh) || detached {
		t.Fatalf("stale snapshot changed adopted repository: %+v %v detached=%v", got, err, detached)
	}
	// Even the exact current member snapshot must not be swept once the master holds it.
	backupSaveRepos(t, master, fresh)
	if err := forgetStalePeerRepository(context.Background(), master, peer, fresh, "/retain"); err != nil {
		t.Fatal(err)
	}
	if _, err := GetClusterBackupRepository(member, fresh.ID); err != nil || detached {
		t.Fatalf("current master registration was swept: %v detached=%v", err, detached)
	}
}

func TestMemberForgetRefusesJournaledRegister(t *testing.T) {
	previous := detachBackupRepositoryNative
	detachBackupRepositoryNative = func(context.Context, protocol.BackupRepository) error { return nil }
	t.Cleanup(func() { detachBackupRepositoryNative = previous })
	member := newTransferLab(t, 1).host("member-1")
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: t.TempDir()}
	backupSaveRepos(t, member, repo)
	member.State.Journal = map[string]JournalEntry{"register-1": {Status: "pending", Command: &protocol.Command{
		OperationID: "register-1", Kind: "backup-repository-register", BackupRepository: &repo}}}
	if err := forgetMemberBackupRepository(context.Background(), member, "repo-1", &repo); err == nil {
		t.Fatal("member forgot a repository its journal still registers")
	}
	member.State.Journal["register-1"] = JournalEntry{Status: "failed", Command: member.State.Journal["register-1"].Command}
	if err := forgetMemberBackupRepository(context.Background(), member, "repo-1", &repo); err != nil {
		t.Fatal(err)
	}
}

func TestForgetRefusesNeedsAttentionRun(t *testing.T) {
	s := seedBackupMaster(t)
	repo, err := upsertTestBackupRepository(s, protocol.BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/backups"}, MountPath: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	run := protocol.BackupRun{OperationID: "backup-1", Kind: protocol.BackupKindBackupNow, ClusterID: repo.ClusterID, VMID: "vm-1", RepositoryID: repo.ID,
		Status: "needs_attention", Stage: "publishing", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if err := saveClusterBackupRun(s, run); err != nil {
		t.Fatal(err)
	}
	previous := detachBackupRepositoryNative
	detachBackupRepositoryNative = func(context.Context, protocol.BackupRepository) error {
		t.Error("unresolved publishing run detached")
		return nil
	}
	t.Cleanup(func() { detachBackupRepositoryNative = previous })
	response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: ptr(forgetCommand("forget-1", repo.ID, repo.Name, 0, 0))})
	if response.Err != nil || response.Result == nil || response.Result.Status != "failed" {
		t.Fatalf("forget unresolved run: %+v", response)
	}
	if _, err := GetClusterBackupRepository(s, repo.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := loadClusterBackupRun(s, run.OperationID); err != nil || got.Status != "needs_attention" {
		t.Fatalf("unresolved run removed or settled: %+v %v", got, err)
	}
}

func TestForgetExactRetryResumesDetachAndReceipt(t *testing.T) {
	for _, crashAfterDelete := range []bool{false, true} {
		t.Run(map[bool]string{false: "detach_failure", true: "receipt_failure"}[crashAfterDelete], func(t *testing.T) {
			s := seedBackupMaster(t)
			checkStorageWithoutRun(t, s)
			repo, err := upsertTestBackupRepository(s, protocol.BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
				Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/backups"}, MountPath: t.TempDir()})
			if err != nil {
				t.Fatal(err)
			}
			previousDetach, previousWrite := detachBackupRepositoryNative, writeBackupMetadataReceipt
			attempts := 0
			detachBackupRepositoryNative = func(context.Context, protocol.BackupRepository) error {
				attempts++
				if !crashAfterDelete && attempts == 1 {
					return errors.New("temporary detach failure")
				}
				return nil
			}
			t.Cleanup(func() { detachBackupRepositoryNative, writeBackupMetadataReceipt = previousDetach, previousWrite })
			writes := 0
			writeBackupMetadataReceipt = func(path string, data []byte, mode os.FileMode) error {
				writes++
				if crashAfterDelete && writes == 2 {
					return errors.New("receipt persistence interrupted")
				}
				return previousWrite(path, data, mode)
			}
			request := BackupRequest{Command: ptr(forgetCommand("forget-1", repo.ID, repo.Name, 0, 0))}
			first := acceptBackupRequest(context.Background(), s, request)
			if first.Err == nil {
				t.Fatalf("expected interrupted forget: %+v", first)
			}
			second := acceptBackupRequest(context.Background(), s, request)
			if second.Err != nil || second.Result == nil || second.Result.Status != "succeeded" {
				t.Fatalf("exact retry did not settle: %+v", second)
			}
			if _, err := GetClusterBackupRepository(s, repo.ID); !errors.Is(err, ErrBackupRepoNotFound) {
				t.Fatalf("repository survived retry: %v", err)
			}
			receipt, err := loadClusterBackupMetadataReceipt(s, "forget-1")
			if err != nil || receipt.Status != "succeeded" {
				t.Fatalf("receipt did not settle: %+v %v", receipt, err)
			}
		})
	}
}

func TestPeerForgetRequiresOwnerAndChecksJournal(t *testing.T) {
	member := newTransferLab(t, 1).host("member-1")
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/backups"}, MountPath: t.TempDir()}
	backupSaveRepos(t, member, repo)
	member.State.Journal = map[string]JournalEntry{"backup-1": {Status: "needs_attention", Command: &protocol.Command{OperationID: "backup-1",
		Kind: protocol.BackupKindBackupNow, Backup: &protocol.BackupNowRequest{RepositoryID: repo.ID}}}}
	body, err := json.Marshal(peerForgetRepository{Repository: repo})
	if err != nil {
		t.Fatal(err)
	}
	call := func() int {
		recorder := httptest.NewRecorder()
		handlePeerForgetRepository(member, recorder, httptest.NewRequest(http.MethodPost, "/forget", bytes.NewReader(body)))
		return recorder.Code
	}
	if status := call(); status != http.StatusServiceUnavailable {
		t.Fatalf("missing Store owner returned %d", status)
	}
	startBackupForgetOwner(t, member)
	if status := call(); status != http.StatusConflict {
		t.Fatalf("unresolved owner journal returned %d", status)
	}
	if _, err := GetClusterBackupRepository(member, repo.ID); err != nil {
		t.Fatal(err)
	}
}

func TestRetainResumesMemberPendingDetachWithoutRepositoryRecord(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	startBackupForgetOwner(t, member)
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: master.State.ClusterID, Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/backups"}, MountPath: t.TempDir()}
	if err := rememberPendingBackupDetach(member, repo); err != nil {
		t.Fatal(err)
	}
	previous := detachBackupRepositoryNative
	detached := 0
	detachBackupRepositoryNative = func(context.Context, protocol.BackupRepository) error {
		detached++
		return nil
	}
	t.Cleanup(func() { detachBackupRepositoryNative = previous })
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	retainBackupRepositoryOnMembers(context.Background(), master, membership)
	if detached != 1 {
		t.Fatalf("pending member detach was not resumed: %d", detached)
	}
	if _, err := os.Stat(pendingBackupDetachPath(member, repo.ID)); !os.IsNotExist(err) {
		t.Fatalf("pending member detach survived settlement: %v", err)
	}
}

func TestPeerRepositorySnapshotsPageStaleInventory(t *testing.T) {
	for _, healthBytes := range []int{0, 17 << 10} {
		t.Run(fmt.Sprintf("health-bytes-%d", healthBytes), func(t *testing.T) {
			lab := newTransferLab(t, 1)
			master, member := lab.host("master-1"), lab.host("member-1")
			startBackupForgetOwner(t, member)
			current := make(map[string]protocol.BackupRepository)
			mirrors := make(map[string]protocol.BackupRepository)
			for i := range 256 {
				id := fmt.Sprintf("repo-%03d", i)
				repo := protocol.BackupRepository{ID: id, ClusterID: "cluster-1", Name: id, Kind: protocol.BackupRepoKindNFS,
					Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/backups/" + id}}
				current[id] = repo
				repo.Health.Error = strings.Repeat("x", healthBytes)
				mirrors[id] = repo
			}
			for _, id := range []string{"z-stale", "z-targeted"} {
				mirrors[id] = protocol.BackupRepository{ID: id, ClusterID: "cluster-1", Name: id, Kind: protocol.BackupRepoKindNFS,
					Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/backups/" + id}}
			}
			pending := protocol.BackupRepository{ID: "z-pending", ClusterID: "cluster-1", Name: "pending", Kind: protocol.BackupRepoKindNFS,
				Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/backups/pending"}}
			if err := saveClusterBackupRepositories(master, clusterBackupRepositoriesState{Repositories: current}); err != nil {
				t.Fatal(err)
			}
			if err := saveClusterBackupRepositories(member, clusterBackupRepositoriesState{Repositories: mirrors}); err != nil {
				t.Fatal(err)
			}
			if err := rememberPendingBackupDetach(member, pending); err != nil {
				t.Fatal(err)
			}
			membership, err := Membership(master)
			if err != nil {
				t.Fatal(err)
			}
			peer := clusterConfirmationPeers(membership, master.State.HostID)[0]
			client, err := clusterTransferClient(master, peer.PeerOrigin, peer.HostID)
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseIdleConnections()
			seen := make(map[string]protocol.BackupRepository)
			after, pages, aggregateBytes := "", 0, 0
			for {
				endpoint := peer.PeerOrigin + clusterBackupPeerPath + "/retain"
				if after != "" {
					endpoint += "?after_id=" + after
				}
				response, err := client.Get(endpoint)
				if err != nil {
					t.Fatal(err)
				}
				raw, err := io.ReadAll(io.LimitReader(response.Body, (4<<20)+1))
				response.Body.Close()
				if err != nil || response.StatusCode != http.StatusOK || len(raw) > 4<<20 {
					t.Fatalf("unbounded/refused page: status=%d bytes=%d err=%v", response.StatusCode, len(raw), err)
				}
				var page peerRepositorySnapshots
				if err := json.Unmarshal(raw, &page); err != nil {
					t.Fatal(err)
				}
				if len(page.Repositories) > 256 || len(page.Repositories) == 0 {
					t.Fatalf("invalid page count: %d", len(page.Repositories))
				}
				if healthBytes != 0 && pages == 0 && len(page.Repositories) >= 256 {
					t.Fatal("page did not split at the byte boundary")
				}
				for _, repo := range page.Repositories {
					if repo.ID <= after {
						t.Fatalf("page did not advance: %q after %q", repo.ID, after)
					}
					after = repo.ID
					seen[repo.ID] = repo
				}
				pages++
				aggregateBytes += len(raw)
				if page.NextAfterID == "" {
					break
				}
				if string(page.NextAfterID) != after {
					t.Fatalf("cursor %q does not identify last row %q", page.NextAfterID, after)
				}
			}
			want := make(map[string]protocol.BackupRepository)
			for id, repo := range mirrors {
				want[id] = repo
			}
			want[pending.ID] = pending
			if !reflect.DeepEqual(seen, want) || pages < 2 || (healthBytes != 0 && aggregateBytes <= 4<<20) {
				t.Fatalf("incomplete inventory: pages=%d bytes=%d got=%d want=%d", pages, aggregateBytes, len(seen), len(want))
			}
			snapshots, _, err := getPeerBackupRepositorySnapshots(context.Background(), master, peer)
			if err != nil || len(snapshots) != len(want) {
				t.Fatalf("client rejected complete stale inventory: rows=%d err=%v", len(snapshots), err)
			}
			detached := make(map[string]int)
			previous := detachBackupRepositoryNative
			detachBackupRepositoryNative = func(_ context.Context, repo protocol.BackupRepository) error {
				detached[repo.ID]++
				return nil
			}
			t.Cleanup(func() { detachBackupRepositoryNative = previous })
			if err := deliverPeerForgetRepository(context.Background(), master, peer, "z-targeted"); err != nil {
				t.Fatal(err)
			}
			if _, err := GetClusterBackupRepository(member, "z-targeted"); !errors.Is(err, ErrBackupRepoNotFound) {
				t.Fatalf("targeted stale row survived: %v", err)
			}
			retainBackupRepositoryOnMembers(context.Background(), master, membership)
			remaining, err := loadClusterBackupRepositories(member)
			if err != nil || len(remaining.Repositories) != len(current) {
				t.Fatalf("sweep did not preserve current inventory: rows=%d err=%v", len(remaining.Repositories), err)
			}
			for id, repo := range current {
				if !sameBackupRepositoryRegistration(remaining.Repositories[id], repo) {
					t.Fatalf("current repository %s changed", id)
				}
			}
			if !reflect.DeepEqual(detached, map[string]int{"z-targeted": 1, "z-stale": 1, "z-pending": 1}) {
				t.Fatalf("wrong mounts detached: %v", detached)
			}
			if _, err := os.Stat(pendingBackupDetachPath(member, pending.ID)); !os.IsNotExist(err) {
				t.Fatalf("recordless pending detach survived: %v", err)
			}
		})
	}
}

func TestPeerRepositoryPagingPreservesConcurrentRegistration(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	startBackupForgetOwner(t, member)
	current := make(map[string]protocol.BackupRepository)
	mirrors := make(map[string]protocol.BackupRepository)
	for i := range 256 {
		id := fmt.Sprintf("c-current-%03d", i)
		repo := protocol.BackupRepository{ID: id, ClusterID: "cluster-1", Name: id, Kind: protocol.BackupRepoKindNFS,
			Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/backups/" + id}}
		current[id], mirrors[id] = repo, repo
	}
	old := protocol.BackupRepository{ID: "a-stale", ClusterID: "cluster-1", Name: "old", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/backups/old"}}
	mirrors[old.ID] = old
	if err := saveClusterBackupRepositories(master, clusterBackupRepositoriesState{Repositories: current}); err != nil {
		t.Fatal(err)
	}
	if err := saveClusterBackupRepositories(member, clusterBackupRepositoriesState{Repositories: mirrors}); err != nil {
		t.Fatal(err)
	}
	fresh := old
	fresh.Name = "new registration"
	inserted := protocol.BackupRepository{ID: "b-inserted", ClusterID: "cluster-1", Name: "inserted", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/backups/inserted"}}
	changed := false
	lab.intercept.Store(func(hostID string, r *http.Request) {
		if hostID != member.State.HostID || r.Method != http.MethodGet || r.URL.Path != clusterBackupPeerPath+"/retain" ||
			r.URL.Query().Get("after_id") == "" || changed {
			return
		}
		changed = true
		clusterBackupAuthorityMu.Lock()
		defer clusterBackupAuthorityMu.Unlock()
		mirrors[fresh.ID], mirrors[inserted.ID] = fresh, inserted
		if err := saveClusterBackupRepositories(member, clusterBackupRepositoriesState{Repositories: mirrors}); err != nil {
			t.Error(err)
		}
	})
	previous := detachBackupRepositoryNative
	detached := false
	detachBackupRepositoryNative = func(context.Context, protocol.BackupRepository) error {
		detached = true
		return nil
	}
	t.Cleanup(func() { detachBackupRepositoryNative = previous })
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	retainBackupRepositoryOnMembers(context.Background(), master, membership)
	remaining, err := loadClusterBackupRepositories(member)
	if err != nil || !changed || detached || len(remaining.Repositories) != 258 {
		t.Fatalf("concurrent adoption was swept: rows=%d changed=%v detached=%v err=%v", len(remaining.Repositories), changed, detached, err)
	}
	if !sameBackupRepositoryRegistration(remaining.Repositories[fresh.ID], fresh) ||
		!sameBackupRepositoryRegistration(remaining.Repositories[inserted.ID], inserted) {
		t.Fatal("changed or newly inserted registration was removed")
	}
	for id, repo := range current {
		if !sameBackupRepositoryRegistration(remaining.Repositories[id], repo) {
			t.Fatalf("current repository %s changed", id)
		}
	}
}

func TestPeerRepositorySnapshotClientRejectsBrokenPages(t *testing.T) {
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Name: "Primary"}
	row, err := json.Marshal(repo)
	if err != nil {
		t.Fatal(err)
	}
	first := `{"repositories":[` + string(row) + `],"next_after_id":"repo-1"}`
	tests := []struct {
		name   string
		pages  []string
		refuse bool
	}{
		{name: "trailing-json", pages: []string{`{"repositories":[]} {}`}},
		{name: "oversized-whitespace", pages: []string{`{"repositories":[]}` + strings.Repeat(" ", 4<<20)}},
		{name: "missing-inventory", pages: []string{`{}`}},
		{name: "null-inventory", pages: []string{`{"repositories":null}`}},
		{name: "over-count", pages: []string{`{"repositories":[` + strings.TrimSuffix(strings.Repeat(string(row)+",", 257), ",") + `]}`}},
		{name: "duplicate-id", pages: []string{`{"repositories":[` + string(row) + `,` + string(row) + `]}`}},
		{name: "unordered-id", pages: []string{`{"repositories":[{"id":"repo-2","cluster_id":"cluster-1"},` + string(row) + `]}`}},
		{name: "invalid-id", pages: []string{`{"repositories":[{"id":"../repo","cluster_id":"cluster-1"}]}`}},
		{name: "wrong-cluster", pages: []string{`{"repositories":[{"id":"repo-1","cluster_id":"other-cluster"}]}`}},
		{name: "empty-nonterminal-page", pages: []string{`{"repositories":[],"next_after_id":"repo-1"}`}},
		{name: "cursor-not-last-id", pages: []string{`{"repositories":[` + string(row) + `],"next_after_id":"repo-2"}`}},
		{name: "invalid-cursor", pages: []string{`{"repositories":[` + string(row) + `],"next_after_id":"../repo"}`}},
		{name: "null-cursor", pages: []string{`{"repositories":[` + string(row) + `],"next_after_id":null}`}},
		{name: "empty-cursor", pages: []string{`{"repositories":[` + string(row) + `],"next_after_id":""}`}},
		{name: "nonstring-cursor", pages: []string{`{"repositories":[` + string(row) + `],"next_after_id":123}`}},
		{name: "nonprogress-page", pages: []string{first, first}},
		{name: "backwards-page", pages: []string{first, `{"repositories":[{"id":"repo-0","cluster_id":"cluster-1"}]}`}},
		{name: "later-page-refused", pages: []string{first}, refuse: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lab := newTransferLab(t, 1)
			master, member := lab.host("master-1"), lab.host("member-1")
			config, err := ClusterPeerTLSConfig(member)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, err := AuthenticateClusterMaster(member, r); err != nil {
					http.Error(w, "master rejected", http.StatusUnauthorized)
					return
				}
				if calls > 0 && r.URL.Query().Get("after_id") != "repo-1" {
					t.Errorf("client did not send last observed cursor: %s", r.URL.RawQuery)
				}
				index := calls
				calls++
				if tt.refuse && index >= len(tt.pages) {
					http.Error(w, "inventory unavailable", http.StatusServiceUnavailable)
					return
				}
				if index >= len(tt.pages) {
					t.Error("client continued after a broken page")
					http.Error(w, "unexpected page", http.StatusBadRequest)
					return
				}
				_, _ = io.WriteString(w, tt.pages[index])
			}))
			server.TLS = config
			server.StartTLS()
			t.Cleanup(server.Close)
			peer := protocol.ClusterMember{HostID: member.State.HostID, PeerOrigin: server.URL}
			got, _, err := getPeerBackupRepositorySnapshots(context.Background(), master, peer)
			if err == nil || got != nil {
				t.Fatalf("partial/broken inventory accepted: rows=%d err=%v", len(got), err)
			}
			if !tt.refuse && !errors.Is(err, ErrBackupInvalid) {
				t.Fatalf("wrong malformed-page error: %v", err)
			}
			if calls != len(tt.pages) && !tt.refuse {
				t.Fatalf("unexpected page requests: got=%d want=%d", calls, len(tt.pages))
			}
			if tt.refuse && (calls != 2 || !strings.Contains(err.Error(), "status 503")) {
				t.Fatalf("refusal lost after a valid first page: calls=%d err=%v", calls, err)
			}
		})
	}
}

func TestPeerRepositorySnapshotGETValidatesCursorAndOwner(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	client, err := clusterTransferClient(master, lab.origin[member.State.HostID], member.State.HostID)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	endpoint := lab.origin[member.State.HostID] + clusterBackupPeerPath + "/retain"
	for _, query := range []string{"after_id=", "after_id=..", "after_id=%2Frepo", "after_id=repo-1&after_id=repo-2",
		"after_id=" + strings.Repeat("a", 65), "unknown=repo-1", "after_id=%zz", "after_id=repo-1;unknown=repo-2"} {
		response, err := client.Get(endpoint + "?" + query)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid query %q returned %d", query, response.StatusCode)
		}
	}
	response, err := client.Get(endpoint + "?after_id=repo-1")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("snapshot bypassed missing Store owner: %d", response.StatusCode)
	}
	recorder := httptest.NewRecorder()
	ClusterBackupPeerHandler(member).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, clusterBackupPeerPath+"/retain", nil))
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated inventory was exposed: %d", recorder.Code)
	}
	startBackupForgetOwner(t, member)
	response, err = client.Get(endpoint + "?after_id=repo-1")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var body peerRepositorySnapshots
	if err := decodePeerRepositoryBody(response.Body, 4<<20, &body); err != nil ||
		response.StatusCode != http.StatusOK || body.Repositories == nil || len(body.Repositories) != 0 || body.NextAfterID != "" {
		t.Fatalf("valid terminal cursor did not produce empty inventory: %+v status=%d err=%v", body, response.StatusCode, err)
	}
}

func TestPeerRepositorySnapshotOversizedRowFailsClosed(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	startBackupForgetOwner(t, member)
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Name: "Primary",
		Health: protocol.BackupRepositoryHealth{Error: strings.Repeat("x", 4<<20)}}
	backupSaveRepos(t, member, repo)
	peer := protocol.ClusterMember{HostID: member.State.HostID, PeerOrigin: lab.origin[member.State.HostID]}
	got, _, err := getPeerBackupRepositorySnapshots(context.Background(), master, peer)
	if err == nil || got != nil || !strings.Contains(err.Error(), "status 503") {
		t.Fatalf("oversized snapshot was omitted or accepted: rows=%d err=%v", len(got), err)
	}
	if _, err := GetClusterBackupRepository(member, repo.ID); err != nil {
		t.Fatalf("oversized snapshot modified registration: %v", err)
	}
}

func TestPeerRepositoryMutationBodiesRemainBounded(t *testing.T) {
	member := newTransferLab(t, 1).host("member-1")
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Name: "Primary"}
	forget, err := json.Marshal(peerForgetRepository{Repository: repo})
	if err != nil {
		t.Fatal(err)
	}
	repos := make([]protocol.BackupRepository, 257)
	for i := range repos {
		repos[i] = protocol.BackupRepository{ID: fmt.Sprintf("repo-%03d", i), ClusterID: "cluster-1", Name: "Primary"}
	}
	retain, err := json.Marshal(peerRetainRepositories{Repositories: repos})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name    string
		body    string
		handler func(*Store, http.ResponseWriter, *http.Request)
	}{
		{name: "forget-bytes", body: string(forget) + strings.Repeat(" ", 64<<10), handler: handlePeerForgetRepository},
		{name: "forget-trailing", body: string(forget) + `{}`, handler: handlePeerForgetRepository},
		{name: "retain-bytes", body: `{"repositories":[]}` + strings.Repeat(" ", 4<<20), handler: handlePeerRetainRepositories},
		{name: "retain-count", body: string(retain), handler: handlePeerRetainRepositories},
		{name: "retain-trailing", body: `{"repositories":[]} {}`, handler: handlePeerRetainRepositories},
	} {
		t.Run(tt.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			tt.handler(member, response, httptest.NewRequest(http.MethodPost, "/retain", strings.NewReader(tt.body)))
			if response.Code != http.StatusBadRequest {
				t.Fatalf("unbounded/non-exact body returned %d", response.Code)
			}
		})
	}
}

func TestPeerRepositoryTargetedForgetOversizedBodyFailsClosed(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	startBackupForgetOwner(t, member)
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Health: protocol.BackupRepositoryHealth{Error: strings.Repeat("x", 64<<10)}}
	backupSaveRepos(t, member, repo)
	previous := detachBackupRepositoryNative
	detached := 0
	detachBackupRepositoryNative = func(context.Context, protocol.BackupRepository) error {
		detached++
		return nil
	}
	t.Cleanup(func() { detachBackupRepositoryNative = previous })
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	peer := clusterConfirmationPeers(membership, master.State.HostID)[0]
	if err := deliverPeerForgetRepository(context.Background(), master, peer, repo.ID); !errors.Is(err, ErrBackupInvalid) {
		t.Fatalf("oversized targeted forget did not fail closed: %v", err)
	}
	if got, err := GetClusterBackupRepository(member, repo.ID); err != nil || !sameBackupRepositoryRegistration(got, repo) || detached != 0 {
		t.Fatalf("refused targeted forget modified repository: err=%v detached=%d", err, detached)
	}
	retainBackupRepositoryOnMembers(context.Background(), master, membership)
	if _, err := GetClusterBackupRepository(member, repo.ID); !errors.Is(err, ErrBackupRepoNotFound) || detached != 1 {
		t.Fatalf("bounded retain could not remove observed stale registration: err=%v detached=%d", err, detached)
	}
}

func forgetTestRun(id, status string) protocol.BackupRun {
	return protocol.BackupRun{OperationID: id, Kind: protocol.BackupKindScheduled, ClusterID: "cluster-1", VMID: "vm-1", RepositoryID: "repo-1",
		Stage: "settled", Status: status, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
}

func forgetDetachNothing(t *testing.T) {
	t.Helper()
	previous := detachBackupRepositoryNative
	detachBackupRepositoryNative = func(context.Context, protocol.BackupRepository) error { return nil }
	t.Cleanup(func() { detachBackupRepositoryNative = previous })
}

// Missed and skipped scheduler runs are history, so they never block forgetting.
func TestForgetTreatsMissedAndSkippedRunsAsHistory(t *testing.T) {
	forgetDetachNothing(t)
	master, _, _ := orphanSafetyLab(t)
	checkStorageWithoutRun(t, master)
	for id, status := range map[string]string{"run-missed": "missed", "run-skipped": "skipped_overlap", "run-done": "succeeded", "run-failed": "failed"} {
		if err := saveClusterBackupRun(master, forgetTestRun(id, status)); err != nil {
			t.Fatal(err)
		}
	}
	if err := forgetClusterBackupRepository(context.Background(), master, protocol.ForgetRepositoryRequest{RepositoryID: "repo-1", Confirmation: "Primary"}); err != nil {
		t.Fatalf("history blocked forgetting: %v", err)
	}
	if runs, err := listClusterBackupRuns(master); err != nil || len(runs) != 0 {
		t.Fatalf("history was kept for a forgotten repository: %+v %v", runs, err)
	}
}

// Jobs added while the mount is being removed are checked again before anything goes.
func TestForgetRechecksJobsAddedWhileUnmounting(t *testing.T) {
	master, _, _ := orphanSafetyLab(t)
	checkStorageWithoutRun(t, master)
	vm := clusterVMTestSpec("vm-1", "master-1")
	if err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: {ClusterID: vm.ClusterID, VMID: vm.ID, HostID: vm.HostID, State: "stopped", Spec: *vm}}}); err != nil {
		t.Fatal(err)
	}
	var upsertErr error
	previous := detachBackupRepositoryNative
	detachBackupRepositoryNative = func(context.Context, protocol.BackupRepository) error {
		// The normal route refuses while the repository is being forgotten...
		_, upsertErr = UpsertClusterBackupPolicy(master, testPolicy())
		// ...so reach past it, as an admission that raced the first check would.
		clusterBackupAuthorityMu.Lock()
		defer clusterBackupAuthorityMu.Unlock()
		policy := testPolicy()
		return saveClusterBackupPolicies(master, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{policy.ID: policy}})
	}
	t.Cleanup(func() { detachBackupRepositoryNative = previous })
	err := forgetClusterBackupRepository(context.Background(), master, protocol.ForgetRepositoryRequest{RepositoryID: "repo-1", Confirmation: "Primary"})
	var refusal backupRefusal
	if !errors.As(err, &refusal) {
		t.Fatalf("a job added during the unmount was ignored: %v", err)
	}
	if !errors.Is(upsertErr, ErrBackupConflict) {
		t.Fatalf("policy upsert was admitted while the repository was being forgotten: %v", upsertErr)
	}
	if _, err := GetClusterBackupRepository(master, "repo-1"); err != nil {
		t.Fatalf("repository dropped under a job that uses it: %v", err)
	}
}

// A forget interrupted after it started removing records finishes under the same
// operation, and nothing starts on the repository meanwhile.
func TestForgetResumesAfterPartialRemoval(t *testing.T) {
	forgetDetachNothing(t)
	master, _, _ := orphanSafetyLab(t, "point-1", "point-2")
	checkStorageWithoutRun(t, master)
	if err := saveClusterBackupRun(master, forgetTestRun("run-1", "succeeded")); err != nil {
		t.Fatal(err)
	}
	runs := clusterBackupRunsPath(master)
	previous := removeIfPresent
	removeIfPresent = func(path string) error {
		if filepath.Dir(path) == runs {
			return errors.New("run record removal interrupted")
		}
		return previous(path)
	}
	t.Cleanup(func() { removeIfPresent = previous })
	request := BackupRequest{Command: ptr(forgetCommand("forget-1", "repo-1", "Primary", 2, 0))}
	if first := acceptBackupRequest(context.Background(), master, request); first.Err == nil {
		t.Fatalf("expected the removal to be interrupted: %+v", first)
	}
	if _, ok := master.backupListing("repo-1"); ok {
		t.Fatal("interrupted forget did not reach the listing")
	}
	run := protocol.BackupRun{OperationID: "run-new", Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1", VMID: "vm-1", RepositoryID: "repo-1",
		Stage: "reserved", Status: "pending", CreatedAt: time.Now().UTC()}
	if _, err := ReserveClusterBackupRun(master, run); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("a run started on a repository being forgotten: %v", err)
	}
	removeIfPresent = previous
	second := acceptBackupRequest(context.Background(), master, request)
	if second.Err != nil || second.Result == nil || second.Result.Status != "succeeded" {
		t.Fatalf("the same operation did not resume: %+v", second)
	}
	if _, err := GetClusterBackupRepository(master, "repo-1"); !errors.Is(err, ErrBackupRepoNotFound) {
		t.Fatalf("repository survived the resumed forget: %v", err)
	}
	if left, _ := listClusterBackupRuns(master); len(left) != 0 {
		t.Fatalf("run history survived: %+v", left)
	}
	if backupForgetPending(master, "repo-1") {
		t.Fatal("the forget intent outlived the forget")
	}
}

// unusedCredentialRepos is one repository of every kind that has a credential.
func unusedCredentialRepos(t *testing.T, master *Store) []protocol.BackupRepository {
	t.Helper()
	password := protocol.StorageCredentials{Username: "example-user", Secret: "private-example-secret"}
	repos := []protocol.BackupRepository{
		{Kind: protocol.BackupRepoKindS3, S3Source: &protocol.BackupS3Source{Endpoint: "https://s3.example.test", Bucket: "backups"}},
		{Kind: protocol.BackupRepoKindSMB3, SMBSource: &protocol.SMBStorageSource{Server: "smb.example.test", Share: "backups"}},
		{Kind: protocol.BackupRepoKindSFTP, SFTPSource: &protocol.BackupSFTPSource{Host: "sftp.example.test", Root: "/backups", HostKeySHA256: "SHA256:" + strings.Repeat("A", 43)}},
		{Kind: protocol.BackupRepoKindGDrive, GDriveSource: &protocol.BackupGDriveSource{AccountID: "account-1", FolderID: "folder-1", FolderName: "Nex Backups"}},
	}
	for i := range repos {
		repo := &repos[i]
		repo.ID, repo.ClusterID, repo.Name = "repo-"+repo.Kind, master.State.ClusterID, "Repo "+repo.Kind
		credentials := password
		if repo.Kind == protocol.BackupRepoKindSFTP {
			credentials = protocol.StorageCredentials{Username: "example-user", SSHPrivateKey: "private-example-key"}
		}
		if repo.Kind != protocol.BackupRepoKindSMB3 {
			repo.RemoteIdentity = &protocol.BackupRemoteIdentity{Fingerprint: strings.Repeat("a", 64)}
		}
		repo.CredentialRef = backupTestCredHandoff(t, master, "credential-"+repo.Kind, "backup-credential:"+repo.Kind+":register-"+repo.Kind, repo.ID, credentials)
	}
	return repos
}

// A member holds the credential of every repository. One that never registered the repository
// keeps no sealed copy once the master has forgotten it.
func TestMemberForgetErasesAnUnusedCredential(t *testing.T) {
	ctx := t.Context()
	var unmounted []string
	setAgentSeam(t, &removeBackupSMBCredentialNative, func(reference string) error {
		unmounted = append(unmounted, reference)
		return nil
	})
	lab := promotionLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	startBackupForgetOwner(t, member)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	peer, _ := clusterMemberByID(membership, "member-1")
	stored := func(reference string) bool {
		t.Helper()
		clusterSecretMu.Lock()
		defer clusterSecretMu.Unlock()
		file, err := findBackupCredential(member, reference)
		if err != nil {
			t.Fatal(err)
		}
		return file != nil
	}
	deliver := func(repos ...protocol.BackupRepository) {
		t.Helper()
		for _, repo := range repos {
			if err := deliverPeerBackupCredential(ctx, master, peer, repo); err != nil {
				t.Fatal(err)
			}
		}
	}
	repos := unusedCredentialRepos(t, master)
	backupSaveRepos(t, master, repos...)
	deliver(repos...)

	sweep := func() {
		t.Helper()
		pushReplicas(t, master)
		retainBackupRepositoryOnMembers(ctx, master, membership)
	}

	// Registered on the master: every credential is needed, though this member uses none.
	sweep()
	for _, repo := range repos {
		if !stored(repo.CredentialRef) {
			t.Fatalf("the credential of a registered %s repository was erased", repo.Kind)
		}
	}

	// Forgetting one erases its credential and no other, at the next health pass.
	backupSaveRepos(t, master, repos[1:]...)
	sweep()
	for i, repo := range repos {
		if stored(repo.CredentialRef) != (i > 0) {
			t.Fatalf("after forgetting %s, %s is stored: %v", repos[0].Kind, repo.Kind, i == 0)
		}
	}
	backupSaveRepos(t, master)
	sweep()
	for _, repo := range repos {
		if stored(repo.CredentialRef) {
			t.Fatalf("the member kept the unused %s credential", repo.Kind)
		}
	}
	if !slices.Equal(unmounted, []string{repos[1].CredentialRef}) {
		t.Fatalf("mount credentials removed: %v", unmounted)
	}

	// The same repository registered again: the old credential goes by its reference, the new stays.
	repo := repos[0]
	deliver(repo) // an exact copy is accepted again
	again := repo
	again.CredentialRef = backupTestCredHandoff(t, master, "credential-again", "backup-credential:s3:register-again", repo.ID,
		protocol.StorageCredentials{Username: "example-user", Secret: "another-example-secret"})
	backupSaveRepos(t, master, again)
	deliver(again)
	sweep()
	if stored(repo.CredentialRef) || !stored(again.CredentialRef) {
		t.Fatalf("old stored %v, new stored %v", stored(repo.CredentialRef), stored(again.CredentialRef))
	}

	// The member checks for itself: a master that asks for a credential in use here is not obeyed.
	erase := func() {
		t.Helper()
		if err := postPeerBackupRoute(ctx, master, peer, "/retain", map[string]any{
			"repositories": []protocol.BackupRepository{}, "unused_credentials": []string{again.CredentialRef}}); err != nil {
			t.Fatal(err)
		}
	}
	backupSaveRepos(t, master)
	pushReplicas(t, master) // only the member's own checks are left to keep it
	clusterBackupAuthorityMu.Lock()
	mutation, err := reserveBackupRepositoryMutation(member, repo.ID)
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	erase()
	mutation.release()
	if !stored(again.CredentialRef) {
		t.Fatal("erased the credential of a repository being adopted")
	}
	member.State.Journal["restore-1"] = JournalEntry{Status: "pending", Command: &protocol.Command{OperationID: "restore-1", Kind: protocol.BackupKindRestoreNew,
		Restore: &protocol.RestoreAsNewRequest{RepositoryID: repo.ID}}}
	erase()
	delete(member.State.Journal, "restore-1")
	if !stored(again.CredentialRef) {
		t.Fatal("erased the credential of a restore that is waiting to run")
	}
	backupSaveRepos(t, member, again)
	erase()
	if !stored(again.CredentialRef) {
		t.Fatal("erased the credential of a repository registered here")
	}
}

// Signed in again, but the new credential has not reached the member and its replica still names
// the old one: a restore there still needs it.
func TestMemberKeepsTheCredentialItsReplicaNames(t *testing.T) {
	ctx := t.Context()
	lab := promotionLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	startBackupForgetOwner(t, member)
	r := newDriveTestRepository(t, master, "Site")
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	if failed := projectBackupCredentialToMembers(ctx, master, membership, r.repo); len(failed) != 0 {
		t.Fatal(failed)
	}
	pushReplicas(t, master)
	credentials, err := ResolveBackupCredential(master, r.repo)
	if err != nil {
		t.Fatal(err)
	}
	again := r.repo
	again.CredentialRef = backupTestCredHandoff(t, master, "credential-again", "backup-credential:gdrive:register-again", again.ID, credentials)
	backupSaveRepos(t, master, again)

	retainBackupRepositoryOnMembers(ctx, master, membership)
	if _, err := adoptBackupRepository(ctx, member, again.ID); err != nil {
		t.Fatalf("the member's first use after the sweep: %v", err)
	}
	backupSaveRepos(t, member) // unused again

	// The new one may also arrive before a replica that names it.
	if failed := projectBackupCredentialToMembers(ctx, master, membership, again); len(failed) != 0 {
		t.Fatal(failed)
	}
	retainBackupRepositoryOnMembers(ctx, master, membership)
	for _, repo := range []protocol.BackupRepository{r.repo, again} {
		if _, err := localBackupCredential(member, repo); err != nil {
			t.Fatalf("erased a credential that is still needed: %v", err)
		}
	}

	pushReplicas(t, master)
	replica, err := os.ReadFile(clusterReplicaFile(member))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clusterReplicaFile(member), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	retainBackupRepositoryOnMembers(ctx, master, membership)
	if _, err := localBackupCredential(member, r.repo); err != nil {
		t.Fatalf("erased while the replica cannot be read: %v", err)
	}
	if err := os.WriteFile(clusterReplicaFile(member), replica, 0600); err != nil {
		t.Fatal(err)
	}
	retainBackupRepositoryOnMembers(ctx, master, membership)
	if _, err := localBackupCredential(member, r.repo); err == nil {
		t.Fatal("the replaced credential is still stored")
	}
}

// The master may erase only what it sent: not what this host kept from another cluster or under
// another host ID, nor the record that a credential was retired.
func TestMemberReportsOnlyCredentialsItsMasterSent(t *testing.T) {
	lab := promotionLab(t, 1)
	member := lab.host("member-1")
	pushReplicas(t, lab.host("master-1"))
	save := func(name string) string {
		return backupTestCredHandoff(t, member, "credential-"+name, "backup-credential:s3:register-"+name, "repo-"+name,
			protocol.StorageCredentials{Username: "example-user", Secret: "example-secret"})
	}
	state := member.State
	sent, retired := save("sent"), save("retired")
	member.State.ClusterID = "cluster-before"
	save("cluster")
	member.State.ClusterID, member.State.HostID = state.ClusterID, "host-before"
	save("host")
	member.State.HostID = state.HostID
	clusterSecretMu.Lock()
	file, err := findBackupCredential(member, retired)
	if err == nil {
		err = retireBackupCredentialFile(member, file.path, file.stored)
	}
	clusterSecretMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	clusterBackupAuthorityMu.Lock()
	unused, err := unusedMemberCredentials(member, clusterBackupRepositoriesState{})
	clusterBackupAuthorityMu.Unlock()
	if err != nil || !slices.Equal(unused, []string{sent}) {
		t.Fatalf("unused = %v, %v, want only %s", unused, err, sent)
	}
}

// Without its sealing key a member cannot tell which credentials it holds. Repositories are still swept.
func TestMemberSweepWorksWithoutTheSealingKey(t *testing.T) {
	setAgentSeam(t, &detachBackupRepositoryNative, func(context.Context, protocol.BackupRepository) error { return nil })
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	startBackupForgetOwner(t, member)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	peer, _ := clusterMemberByID(membership, "member-1")
	repo := unusedCredentialRepos(t, master)[0]
	if err := deliverPeerBackupCredential(t.Context(), master, peer, repo); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(member.dir, "backup-credential-key")); err != nil {
		t.Fatal(err)
	}
	clusterSecretMu.Lock()
	_, _, err = loadBackupCredentials(member)
	clusterSecretMu.Unlock()
	if !errors.Is(err, errBackupCredentialKeyMissing) {
		t.Fatalf("the key is still there: %v", err)
	}
	stale := protocol.BackupRepository{ID: "repo-stale", ClusterID: "cluster-1", Name: "Stale", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/stale"}, MountPath: t.TempDir()}
	backupSaveRepos(t, member, stale)
	retainBackupRepositoryOnMembers(t.Context(), master, membership)
	if _, err := GetClusterBackupRepository(member, stale.ID); !errors.Is(err, ErrBackupRepoNotFound) {
		t.Fatalf("the stale repository was not swept: %v", err)
	}
}
