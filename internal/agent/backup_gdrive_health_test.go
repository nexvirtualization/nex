// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// healthPass runs one health pass, waits for the upkeep it started and returns the repository as the operator sees it.
func (r *driveTestRepository) healthPass(t *testing.T) protocol.BackupRepository {
	t.Helper()
	if err := probeClusterBackupRepositories(t.Context(), r.s, time.Second); err != nil {
		t.Fatal(err)
	}
	if done, ok := backupUpkeepActive.Load(backupRepoKey{r.s.dir, r.repo.ID}); ok {
		<-done.(chan struct{})
	}
	repos, err := ListClusterBackupRepositories(r.s)
	if err != nil || len(repos) != 1 {
		t.Fatalf("repositories %+v, %v", repos, err)
	}
	return repos[0]
}

// writes is how many uploads were started.
func (r *driveTestRepository) writes() int { return r.fake.count("start") }

func TestDriveHealthCodes(t *testing.T) {
	const unreachable = "This host could not reach the backup repository."
	for name, test := range map[string]struct {
		fault          func(*driveTestRepository, *testing.T)
		status, code   string
		text, onMember string // onMember when it differs
	}{
		"working": {func(*driveTestRepository, *testing.T) {}, "online", "", "", ""},
		"sign-in ended": {func(r *driveTestRepository, _ *testing.T) {
			defer r.lock()()
			clear(r.fake.refresh)
			clear(r.fake.access)
		},
			"offline", "sign_in", "Google sign-in has ended. Sign in again.", ""},
		"folder in the trash": {func(r *driveTestRepository, _ *testing.T) { defer r.lock()(); r.fake.files[r.root()].Trashed = true },
			"offline", "folder_missing", "Nex cannot see its Google Drive folder. Check that it was not deleted or put in the trash.", ""},
		"full": {(*driveTestRepository).driveFull,
			"online", "storage_full", "Google Drive is full. Free up space or buy more. Restores still work.", ""},
		"daily limit": {(*driveTestRepository).limitReached,
			"online", "upload_limit", "Google's daily upload limit is reached. Backups can run again within 24 hours. Restores still work.", ""},
		"daily limit met by the write proof": {func(r *driveTestRepository, _ *testing.T) { defer r.lock()(); r.fake.dailyLimit["account-1"] = true },
			"online", "upload_limit", "Google's daily upload limit is reached. Backups can run again within 24 hours. Restores still work.", ""},
		"wrong clock": {func(r *driveTestRepository, _ *testing.T) { r.fake.skew = 64 * 365 * 24 * time.Hour },
			"offline", "clock", "This host's clock is wrong. Correct the time, then test again.", ""},
		"anything else": {func(r *driveTestRepository, _ *testing.T) {
			r.fake.inject(&fakeDriveFault{on: "about", status: http.StatusTeapot, body: `{"error":{"message":"detail"}}`})
		}, "offline", "", "backup repository health probe failed", unreachable},
	} {
		t.Run(name, func(t *testing.T) {
			r := newDriveTest(t)
			test.fault(r, t)
			check := func(repo protocol.BackupRepository) {
				t.Helper()
				if repo.Health.Status != test.status || repo.Health.Code != test.code || repo.Health.Error != test.text {
					t.Fatalf("health %+v", repo.Health)
				}
				if repo.Access.Readable != (test.status == "online") || repo.Access.Writable != (test.text == "") || repo.Access.Error != test.text {
					t.Fatalf("access %+v", repo.Access)
				}
			}
			check(r.healthPass(t))
			tested, err := TestClusterBackupRepositoryAccess(r.s, r.repo.ID)
			if err != nil {
				t.Fatal(err)
			}
			check(tested)
			want := test.onMember
			if want == "" {
				want = test.text
			}
			member := probePeerBackupRepository(t.Context(), r.s, r.repo)
			if member.Readable != (test.status == "online") || member.Writable != (test.text == "") || member.Error != want {
				t.Fatalf("a member reports %+v", member)
			}
		})
	}
}

func TestDriveProbeReportsSpace(t *testing.T) {
	r := newDriveTest(t)
	if access := r.healthPass(t).Access; access.TotalBytes != 0 || access.AvailableBytes != nil {
		t.Fatalf("unlimited storage: %+v", access)
	}
	for _, test := range []struct{ limit, used, available int64 }{{1000, 400, 600}, {1000, 1500, 0}} {
		func() {
			defer r.lock()()
			r.fake.limit, r.fake.otherUsage = test.limit, test.used
		}()
		access := r.healthPass(t).Access
		if access.TotalBytes != uint64(test.limit) || access.AvailableBytes == nil || *access.AvailableBytes != uint64(test.available) {
			t.Fatalf("%+v: %+v", test, access)
		}
	}
}

func TestDriveProbeIsCheap(t *testing.T) {
	t.Run("one write an hour", func(t *testing.T) {
		r := newDriveTest(t)
		for range 60 {
			if repo := r.healthPass(t); repo.Health.Status != "online" || !repo.Access.Writable {
				t.Fatalf("%+v", repo.Health)
			}
			r.fake.advance(59 * time.Second)
		}
		if n := r.writes(); n != 1 {
			t.Fatalf("%d write proofs in an hour", n)
		}
		r.fake.advance(time.Minute)
		if r.healthPass(t); r.writes() != 2 {
			t.Fatalf("%d write proofs after an hour", r.writes())
		}
	})
	t.Run("a failed one is repeated", func(t *testing.T) {
		r := newDriveTest(t)
		r.fake.inject(&fakeDriveFault{on: "start", times: 1, status: http.StatusTeapot, body: "{}"})
		if repo := r.healthPass(t); repo.Health.Status != "offline" {
			t.Fatalf("%+v", repo.Health)
		}
		if repo := r.healthPass(t); repo.Health.Status != "online" || r.writes() != 2 {
			t.Fatalf("%+v after %d writes", repo.Health, r.writes())
		}
	})
	t.Run("the first one repeats no other check", func(t *testing.T) {
		r := newDriveTest(t)
		if r.healthPass(t); r.fake.count("about") != 1 || r.writes() != 1 {
			t.Fatalf("%d space checks and %d write proofs in one pass", r.fake.count("about"), r.writes())
		}
	})
	t.Run("one that runs out of time says nothing", func(t *testing.T) {
		previous := driveProbeTimeout
		driveProbeTimeout = time.Second
		t.Cleanup(func() { driveProbeTimeout = previous })
		r := newDriveTest(t)
		release := make(chan struct{})
		slow := &fakeDriveFault{on: "start", before: func() { <-release }}
		t.Cleanup(sync.OnceFunc(func() { close(release) }))
		r.fake.inject(slow)
		for range 3 {
			if repo := r.healthPass(t); repo.Health.Status != "online" || !repo.Access.Writable {
				t.Fatalf("%+v", repo.Health)
			}
		}
		if r.writes() != 1 {
			t.Fatalf("%d write proofs in three passes", r.writes())
		}
		// Google may have stored the file though its answer came too late.
		r.fake.advance(driveProofRetry)
		r.fake.inject(&fakeDriveFault{on: "chunk", lostReply: true}, &fakeDriveFault{on: "status", before: slow.before})
		r.healthPass(t)
		func() {
			defer r.lock()()
			for _, f := range r.fake.files {
				if strings.HasPrefix(f.Name, ".nex-probe-") && !r.fake.gone(f) {
					t.Fatalf("%s stays in the folder", f.Name)
				}
			}
			r.fake.faults = []*fakeDriveFault{slow}
		}()
		ctx, cancel := context.WithTimeout(t.Context(), driveProbeTimeout)
		defer cancel()
		if err := r.backend.Probe(ctx); err == nil {
			t.Fatal("a registration took a Drive that was not written to")
		}
		// One that was refused before is still the last that is known.
		r.fake.advance(driveProofRetry)
		refused := &fakeDriveFault{on: "start", times: 1, status: http.StatusTeapot, body: "{}"}
		func() {
			defer r.lock()()
			r.fake.faults = []*fakeDriveFault{refused, slow}
		}()
		for range 3 {
			if repo := r.healthPass(t); repo.Health.Status != "offline" {
				t.Fatalf("%+v", repo.Health)
			}
		}
		func() {
			defer r.lock()()
			r.fake.faults = nil
		}()
		r.fake.advance(driveProofRetry)
		if repo := r.healthPass(t); repo.Health.Status != "online" {
			t.Fatalf("%+v", repo.Health)
		}
	})
	t.Run("one that Google keeps refusing says so", func(t *testing.T) {
		previous := driveProbeTimeout
		driveProbeTimeout = 2 * time.Second
		t.Cleanup(func() { driveProbeTimeout = previous })
		r := newDriveTest(t)
		r.backend.client.env.sleep = driveSleep
		r.fake.inject(&fakeDriveFault{on: "start", status: http.StatusServiceUnavailable, body: "{}"})
		for range 2 {
			if repo := r.healthPass(t); repo.Health.Status != "offline" || strings.Contains(repo.Health.Error, "deadline") {
				t.Fatalf("%+v", repo.Health)
			}
		}
		// It answered with an error once, then took the upload, and only its line is slow.
		release := make(chan struct{})
		t.Cleanup(sync.OnceFunc(func() { close(release) }))
		r.fake.inject()
		if repo := r.healthPass(t); repo.Health.Status != "online" {
			t.Fatalf("%+v", repo.Health)
		}
		r.fake.advance(driveProofInterval)
		r.fake.inject(&fakeDriveFault{on: "start", times: 1, status: http.StatusServiceUnavailable, body: "{}"},
			&fakeDriveFault{on: "chunk", before: func() { <-release }})
		if repo := r.healthPass(t); repo.Health.Status != "online" || r.fake.count("chunk") != 2 {
			t.Fatalf("%+v after %d uploads", repo.Health, r.fake.count("chunk"))
		}
		// Here the next try is slow too. Its one error says nothing about the passes that follow.
		r.fake.advance(driveProofRetry)
		r.fake.inject(&fakeDriveFault{on: "start", times: 1, status: http.StatusServiceUnavailable, body: "{}"},
			&fakeDriveFault{on: "start", before: func() { <-release }})
		r.healthPass(t)
		if repo := r.healthPass(t); repo.Health.Status != "online" {
			t.Fatalf("%+v", repo.Health)
		}
	})
	t.Run("one whose caller left says nothing", func(t *testing.T) {
		previous := driveProbeTimeout
		driveProbeTimeout = time.Second
		t.Cleanup(func() { driveProbeTimeout = previous })
		r := newDriveTest(t)
		release, began := make(chan struct{}), make(chan struct{})
		t.Cleanup(sync.OnceFunc(func() { close(release) }))
		r.fake.inject(&fakeDriveFault{on: "start", times: 1, before: func() { close(began); <-release }},
			&fakeDriveFault{on: "start", before: func() { <-release }})
		ctx, cancel := context.WithCancel(t.Context())
		go func() { <-began; cancel() }()
		if _, err := r.backend.ProbeAccess(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("the cancelled probe = %v", err)
		}
		if repo := r.healthPass(t); repo.Health.Status != "online" || r.writes() != 2 {
			t.Fatalf("%+v after %d writes", repo.Health, r.writes())
		}
	})
	t.Run("new sign-in", func(t *testing.T) {
		r := newDriveTest(t)
		r.healthPass(t)
		credentials, err := ResolveBackupCredential(r.s, r.repo)
		if err != nil {
			t.Fatal(err)
		}
		r.repo.CredentialRef = backupTestCredHandoff(t, r.s, "credential-2", "backup-credential:gdrive:register-2", r.repo.ID, credentials)
		backupSaveRepos(t, r.s, r.repo)
		if r.healthPass(t); r.writes() != 2 {
			t.Fatalf("%d write proofs", r.writes())
		}
	})
	t.Run("slow reply", func(t *testing.T) {
		// The reply takes ten times as long as a pass gives the other kinds.
		r := newDriveTest(t)
		r.fake.inject(&fakeDriveFault{on: "about", times: 1, before: func() { time.Sleep(200 * time.Millisecond) }})
		if err := probeClusterBackupRepositories(t.Context(), r.s, 20*time.Millisecond); err != nil {
			t.Fatal(err)
		}
		repo, err := GetClusterBackupRepository(r.s, r.repo.ID)
		if err != nil || repo.Health.Status != "online" {
			t.Fatalf("%+v, %v", repo.Health, err)
		}
		if driveProbeTimeout < 15*time.Second {
			t.Fatalf("a 10-second reply does not fit in %s", driveProbeTimeout)
		}
	})
}

// Members are asked at the same time, so that several of them on a dead line do not take so long that
// the health of the other repositories gets old. Each has as long as a Drive may take.
func TestHealthPassAsksMembersTogether(t *testing.T) {
	previous := clusterPeerClientTimeout
	clusterPeerClientTimeout = 100 * time.Millisecond
	t.Cleanup(func() { clusterPeerClientTimeout = previous })
	lab, _, _, _ := appRecoveryLabOf(t, "member-1", 2)
	master := lab.host("master-1")
	old, err := GetClusterBackupRepository(master, "repo-1")
	if err != nil {
		t.Fatal(err)
	}
	r := newDriveTestRepository(t, master, old.SiteName)
	var asked sync.WaitGroup
	asked.Add(2)
	both := make(chan struct{})
	go func() { asked.Wait(); close(both) }()
	together := func() {
		asked.Done()
		select {
		case <-both:
			time.Sleep(2 * clusterPeerClientTimeout)
		case <-time.After(10 * time.Second):
			t.Error("the second member was asked only after the first")
		}
	}
	r.fake.inject(&fakeDriveFault{on: "about", times: 2, before: together})
	r.healthPass(t)
	backupMemberAccessMu.Lock()
	defer backupMemberAccessMu.Unlock()
	rows := backupMemberAccess[master.dir][r.repo.ID]
	for _, id := range []string{"member-1", "member-2"} {
		if !rows[id].Readable || !rows[id].Writable || rows[id].HostID != id {
			t.Fatalf("%s reports %+v", id, rows[id])
		}
	}
}

func TestDriveUpkeepIsHourly(t *testing.T) {
	r := newDriveTest(t)
	upkept := func(want int, when string) {
		t.Helper()
		before := r.listings()
		for range 3 {
			r.healthPass(t)
		}
		// The sweep and the listing after it each read the Drive once.
		if n := r.listings() - before; n != 2*want {
			t.Fatalf("%s: %d listings in three passes, not %d", when, n, 2*want)
		}
	}
	upkept(1, "at the start")
	upkept(0, "a minute later")
	r.fake.advance(driveUpkeepInterval)
	upkept(1, "an hour later")
	run := healthTestBackupRun(t, r.s, "backup-1", "")
	run.Stage, run.Status = "published", "succeeded"
	manifest, files := testSFTPPoint(t, "cluster-1", "backup-1")
	digest, err := r.backend.Publish(t.Context(), run.PointPath, manifest, files)
	if err != nil {
		t.Fatal(err)
	}
	point := backupPointFromManifest(manifest, r.repo.ID, run.PointPath, digest)
	if err := SettleClusterBackupRun(r.s, run, &point); err != nil {
		t.Fatal(err)
	}
	upkept(1, "after a backup")
	listing, ok := r.s.backupListing(r.repo.ID)
	if !ok || len(listing.Points) != 1 {
		t.Fatalf("listed %+v", listing)
	}
	if err := deleteListedPoint(t.Context(), r.s, r.backend, listing.Points[0], false); err != nil {
		t.Fatal(err)
	}
	upkept(1, "after a delete")
	requestBackupHealthPass(r.s)
	upkept(1, "when a pass is asked for")
	before := r.listings()
	if _, err := r.s.refreshBackupListing(t.Context(), r.repo.ID); err != nil || r.listings() != before+1 {
		t.Fatalf("Refresh: %d listings, %v", r.listings()-before, err)
	}
	// One that failed is repeated by the next pass.
	r.fake.advance(driveUpkeepInterval)
	r.fake.inject(&fakeDriveFault{on: "list", times: 1, status: http.StatusTeapot, body: "{}"})
	r.healthPass(t)
	before = r.listings()
	if r.healthPass(t); r.listings() != before+2 {
		t.Fatal("a failed listing was not repeated")
	}
}

// The master finds out before it reads the VM's disk or stops the application, as a member does.
func TestDriveRefusesABackupBeforeItStarts(t *testing.T) {
	t.Run("VM", func(t *testing.T) {
		s := seedBackupMaster(t)
		r := newDriveTestRepository(t, s, "")
		c := newChainVM(t, s, r.backend)
		if err := os.WriteFile(c.disk, []byte("a capture would fail on this"), 0600); err != nil {
			t.Fatal(err)
		}
		for _, refusal := range driveRefusals {
			refusal.refuse(r, t)
			if _, run, result := c.attempt(t); result.Status != "failed" || run.Error != refusal.want.Error() {
				t.Fatalf("%s: %+v, run %+v", refusal.name, result, run)
			}
		}
	})
	t.Run("application", func(t *testing.T) {
		master, _, f, app := appBackupLab(t)
		old, err := GetClusterBackupRepository(master, "repo-1")
		if err != nil {
			t.Fatal(err)
		}
		r := newDriveTestRepository(t, master, old.SiteName)
		before, _ := appsRecord(t, master).Application(app.ID)
		for i, refusal := range driveRefusals {
			refusal.refuse(r, t)
			cmd := appBackupNow(fmt.Sprint("refused-", i), app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true})
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second) // held, it would wait for the hosts
			result, err := executeAppBackupNow(ctx, master, cmd, time.Now().UTC())
			cancel()
			if err != nil || result.Status != "failed" || result.Error != refusal.want.Error() {
				t.Fatalf("%s: %+v, %v", refusal.name, result, err)
			}
			if after, _ := appsRecord(t, master).Application(app.ID); after.BackupHold != nil || after.Revision != before.Revision {
				t.Fatalf("%s: the application was held: %+v", refusal.name, after.BackupHold)
			}
		}
		appsPass(t.Context(), master, f)
		if _, deployed := appHeld(t, master, f, app); !deployed {
			t.Fatal("the application was stopped")
		}
	})
}

// After losing every host, the operator registers the folder on a new cluster to get the backups back.
// A Drive that takes no more backups does not stand in the way.
func TestDriveThatTakesNoBackupsCanBeRegistered(t *testing.T) {
	register := func(t *testing.T, r *driveTestRepository, s *Store) (protocol.BackupRepository, error) {
		t.Helper()
		credentials, err := ResolveBackupCredential(r.s, r.repo)
		if err != nil {
			t.Fatal(err)
		}
		backupSaveRepos(t, s)
		requested := r.repo
		requested.ClusterID, requested.SiteName, requested.RemoteIdentity = s.State.ClusterID, "Site", nil
		requested.CredentialRef = backupTestCredHandoff(t, s, "credential-new", "backup-credential:gdrive:register-new", requested.ID, credentials)
		prepared, err := prepareBackupRepositoryForRegistration(t.Context(), s, requested, "register-new", "", nil)
		if err != nil {
			return prepared, err
		}
		cmd := protocol.Command{OperationID: "register-new", Kind: "backup-repository-register", BackupRepository: &requested}
		if response := acceptBackupRequest(t.Context(), s, BackupRequest{Command: &cmd, PreparedRepository: &prepared}); response.Err != nil {
			return prepared, response.Err
		}
		if err := listRegisteredBackupRepository(t.Context(), s, prepared); err != nil {
			t.Fatal(err)
		}
		return GetClusterBackupRepository(s, requested.ID)
	}
	for i, code := range []string{"upload_limit", "storage_full"} {
		refusal := driveRefusals[i]
		t.Run(refusal.name, func(t *testing.T) {
			lost := peerStore(t, "host-lost", "cluster-lost")
			if err := EnsureClusterMembership(lost); err != nil {
				t.Fatal(err)
			}
			// A real backup, as the lost cluster made it.
			source := seedBackupMaster(t)
			local, backend := testNFSCBTBackend(t, source)
			c := newChainVM(t, source, backend)
			made := c.backup(t, 0, "")
			dir := filepath.Join(local.MountPath, filepath.FromSlash(made.PointPath))
			m, _, err := vmhost.ReadBackupManifest(dir)
			if err != nil {
				t.Fatal(err)
			}
			m.ClusterID = lost.State.ClusterID
			files := map[string]string{}
			for _, a := range vmhost.BackupArtifacts(m) {
				files[a.Filename] = filepath.Join(dir, a.Filename)
			}
			r := newDriveTestRepository(t, lost, "")
			if _, err := r.backend.Publish(t.Context(), testBackupPointPath(m.ClusterID, m.RecoveryPointID), m, files); err != nil {
				t.Fatal(err)
			}

			h := newAsNewTestHost(t)
			refusal.refuse(r, t)
			repo, err := register(t, r, h.s)
			if err != nil {
				t.Fatal(err)
			}
			if repo.Health.Status != "online" || repo.Health.Code != code || repo.Health.Error != refusal.want.Error() ||
				!repo.Access.Readable || repo.Access.Writable || repo.Access.Error != refusal.want.Error() {
				t.Fatalf("health %+v, access %+v", repo.Health, repo.Access)
			}
			same := restoresDisk(t, c.disk)
			h.cmd.Restore.RecoveryPointID = m.RecoveryPointID
			r.requireOnlyRead(t, func() {
				result, err := executeRestoreAsNew(t.Context(), h.s, h.cmd, time.Now().UTC())
				if err != nil || result.Status != "succeeded" || *same != 1 {
					t.Fatalf("%+v %v, compared %d", result, err, *same)
				}
			})
		})
	}
	t.Run("other faults", func(t *testing.T) {
		for name, fault := range map[string]func(r *driveTestRepository){
			"folder gone": func(r *driveTestRepository) { r.driveFull(t); defer r.lock()(); r.fake.files[r.root()].Trashed = true },
			"no write": func(r *driveTestRepository) {
				r.fake.inject(&fakeDriveFault{on: "start", status: http.StatusTeapot, body: "{}"})
			},
		} {
			r := newDriveTest(t)
			fault(r)
			if repo, err := register(t, r, r.s); err == nil {
				t.Fatalf("%s: registered %+v", name, repo)
			}
		}
	})
}

// A backup that is not whole fails for good on a full Drive too; the master does not keep asking for it.
func TestFullDriveStillAnswersReads(t *testing.T) {
	r := newDriveTest(t)
	for _, refusal := range driveRefusals {
		refusal.refuse(r, t)
		if err := peerBackupVerificationError(t.Context(), r.backend, os.ErrNotExist, "not whole"); !errors.As(err, new(permanentPeerBackupError)) {
			t.Fatalf("%s: %v", refusal.name, err)
		}
	}
	r.takesBackups()
	r.fake.inject(&fakeDriveFault{on: "get", status: http.StatusTeapot, body: "{}"})
	if err := peerBackupVerificationError(t.Context(), r.backend, os.ErrNotExist, "not whole"); errors.As(err, new(permanentPeerBackupError)) {
		t.Fatalf("an unreachable Drive: %v", err)
	}
}
