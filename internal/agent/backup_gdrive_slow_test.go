// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// silentDownloads blocks downloads until the
// returned func is called.
func (r *driveTestRepository) silentDownloads(t *testing.T, names ...string) (answer func()) {
	t.Helper()
	release := make(chan struct{})
	answer = sync.OnceFunc(func() { close(release) })
	t.Cleanup(answer)
	defer r.lock()()
	r.fake.noChecksum = true
	if len(names) == 0 {
		names = []string{""}
	}
	for _, name := range names {
		r.fake.faults = append(r.fake.faults, &fakeDriveFault{on: "download", file: name, before: func() { <-release }})
	}
	return answer
}

// memberBackupOnDrive is a stopped backup member-1 published to a Drive, which the master has not
// settled.
func memberBackupOnDrive(t *testing.T, members int) (lab *transferLab, r *driveTestRepository, work pendingPeerBackup) {
	t.Helper()
	lab, _, _, r, work = memberUploadsToDrive(t, members)
	if result := executeOnMember(t, lab.host("member-1"), "slow"); result.Status != "succeeded" {
		t.Fatalf("member capture = %+v", result)
	}
	return lab, r, work
}

// memberUploadsToDrive is a stopped backup member-1 was sent, whose repository is a Drive.
func memberUploadsToDrive(t *testing.T, members int) (lab *transferLab, f *fakeCluster, app protocol.Application, r *driveTestRepository, work pendingPeerBackup) {
	t.Helper()
	lab, f, app, _ = appRecoveryLabOf(t, "member-1", members)
	master := lab.host("master-1")
	old, err := GetClusterBackupRepository(master, "repo-1")
	if err != nil {
		t.Fatal(err)
	}
	r = newDriveTestRepository(t, master, old.SiteName)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	if failed := projectBackupCredentialToMembers(t.Context(), master, membership, r.repo); len(failed) != 0 {
		t.Fatal(failed)
	}
	work = dispatchToMember(t, lab, f, appBackupNow("slow", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true}))
	return lab, f, app, r, work
}

// A master that saw nothing of the upload still starts the application before it reads the point back.
func TestStoppedAppStartsBeforeVerification(t *testing.T) {
	// settling is a member whose journal has not caught up with its run, or that restarted then.
	for name, answer := range map[string]func(*JournalEntry){
		"finished":  func(*JournalEntry) {},
		"settling":  func(entry *JournalEntry) { entry.Status = "pending" },
		"restarted": func(entry *JournalEntry) { entry.Status, entry.Error = "pending", "Waiting for free space." },
	} {
		t.Run(name, func(t *testing.T) {
			lab, f, app, r, work := memberUploadsToDrive(t, 1)
			master, member := lab.host("master-1"), lab.host("member-1")
			if result := executeOnMember(t, member, "slow"); result.Status != "succeeded" {
				t.Fatalf("member capture = %+v", result)
			}
			entry := member.State.Journal["slow"]
			answer(&entry)
			member.State.Journal["slow"] = entry
			before := r.reads("manifest.json")
			finish := r.silentDownloads(t)
			done := make(chan struct{})
			go func() {
				defer close(done)
				callPeerBackup(t.Context(), work)
			}()
			waitFor(t, "the reply", func() bool {
				select {
				case <-done:
					return true
				default:
					return r.reads("manifest.json") > before
				}
			})
			appsPass(t.Context(), master, f)
			if hold, running := appHeld(t, master, f, app); hold != nil || !running {
				t.Fatalf("the application stays stopped: %+v", hold)
			}
			finish()
			<-done
		})
	}
	t.Run("another run's reply releases nothing", func(t *testing.T) {
		lab, f, app, _, work := memberUploadsToDrive(t, 1)
		if result := executeOnMember(t, lab.host("member-1"), "slow"); result.Status != "succeeded" {
			t.Fatalf("member capture = %+v", result)
		}
		run, err := loadClusterBackupRun(lab.host("member-1"), "slow")
		if err != nil {
			t.Fatal(err)
		}
		run.IntentSHA256 = strings.Repeat("0", 64)
		raw, err := json.Marshal(run)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(clusterBackupRunsPath(lab.host("member-1")), "slow.json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
		if got := callPeerBackup(t.Context(), work); got.err == nil {
			t.Fatal("a mismatched reply was accepted")
		}
		appsPass(t.Context(), lab.host("master-1"), f)
		if hold, _ := appHeld(t, lab.host("master-1"), f, app); hold == nil {
			t.Fatal("a mismatched reply started the application")
		}
	})
}

// A member that lost its record of a backup says nothing about it, so the repository does.
func TestBackupAMemberLostSettlesFromTheRepository(t *testing.T) {
	for name, test := range map[string]struct {
		saved         bool
		status, stage string // on the master
	}{
		"saved":                     {true, "pending", "publication"},
		"saved, master gave up":     {true, "needs_attention", "run_deadline"},
		"not saved":                 {false, "pending", "publication"},
		"not saved, master gave up": {false, "needs_attention", "run_deadline"},
	} {
		t.Run(name, func(t *testing.T) {
			lab, _, _, r, work := memberUploadsToDrive(t, 1)
			master, member := lab.host("master-1"), lab.host("member-1")
			if test.saved {
				if result := executeOnMember(t, member, "slow"); result.Status != "succeeded" {
					t.Fatalf("member capture = %+v", result)
				}
			}
			delete(member.State.Journal, "slow")
			if err := os.Remove(filepath.Join(clusterBackupRunsPath(member), "slow.json")); err != nil {
				t.Fatal(err)
			}
			work.run.Status, work.run.Stage, work.observe = test.status, test.stage, test.status == "needs_attention"
			if err := saveClusterBackupRun(master, work.run); err != nil {
				t.Fatal(err)
			}
			settlePeerBackupCompletion(t.Context(), master, callPeerBackup(t.Context(), work))
			run, err := loadClusterBackupRun(master, "slow")
			if err != nil {
				t.Fatal(err)
			}
			if test.saved && (run.Status != "succeeded" || run.Stage != "published") ||
				!test.saved && (run.Status != "failed" || run.Stage != "failed" || run.Error != "The backup was not saved, and its host has no record of it.") {
				t.Fatalf("run = %+v", run)
			}
			if _, sent := member.State.Journal["slow"]; sent {
				t.Fatal("the member was sent the backup again")
			}
			m, files := (&driveChainVM{r: r}).manifest(t, run.RecoveryPointID)
			if _, err := r.backend.Publish(t.Context(), run.PointPath, m, files); err == nil {
				t.Fatal("an upload that was still going could save the backup after all")
			}
			if listing, err := master.refreshBackupListing(t.Context(), r.repo.ID); err != nil || len(listing.Points) != map[bool]int{true: 1}[test.saved] {
				t.Fatalf("listed %+v, %v", listing, err)
			}
		})
	}
}

// lostByMember has the member forget the backup it was sent, whose upload had begun.
func lostByMember(t *testing.T, master, member *Store, work *pendingPeerBackup) {
	t.Helper()
	delete(member.State.Journal, "slow")
	if err := os.Remove(filepath.Join(clusterBackupRunsPath(member), "slow.json")); err != nil {
		t.Fatal(err)
	}
	work.run.Stage = "publication"
	if err := saveClusterBackupRun(master, work.run); err != nil {
		t.Fatal(err)
	}
}

// A lost backup is a success only when its whole point is good, and a failure only when there is none.
func TestLostBackupIsNotSettledUnchecked(t *testing.T) {
	settle := func(t *testing.T, master *Store, work pendingPeerBackup) protocol.BackupRun {
		t.Helper()
		settlePeerBackupCompletion(t.Context(), master, callPeerBackup(t.Context(), work))
		run, err := loadClusterBackupRun(master, "slow")
		if err != nil {
			t.Fatal(err)
		}
		return run
	}
	t.Run("damaged", func(t *testing.T) {
		lab, r, work := memberBackupOnDrive(t, 1)
		lostByMember(t, lab.host("master-1"), lab.host("member-1"), &work)
		func() {
			defer r.lock()()
			for _, f := range r.fake.files {
				if f.Name == "config.tar" {
					r.fake.change(f, func() { f.content = append(f.content, 0) })
				}
			}
		}()
		r.fake.advance(time.Hour)
		if run := settle(t, lab.host("master-1"), work); run.Status != "needs_attention" || run.Error != peerBackupUnverified {
			t.Fatalf("a damaged point settled as %s: %s", run.Status, run.Error)
		}
	})
	t.Run("unreadable", func(t *testing.T) {
		lab, _, _, r, work := memberUploadsToDrive(t, 1)
		lostByMember(t, lab.host("master-1"), lab.host("member-1"), &work)
		r.fake.inject(&fakeDriveFault{on: "list", times: 2, status: http.StatusTeapot, body: "{}"})
		if run := settle(t, lab.host("master-1"), work); run.Status == "failed" {
			t.Fatalf("a read error counted as no backup: %s", run.Error)
		}
		if run := settle(t, lab.host("master-1"), work); run.Status != "failed" {
			t.Fatalf("no backup settled as %s: %s", run.Status, run.Error)
		}
	})
}

// A point on a mount that does not answer is not read, because that read could not be cancelled.
func TestMemberPointOnAHungMountIsNotRead(t *testing.T) {
	for name, lost := range map[string]bool{"finished": false, "lost": true} {
		t.Run(name, func(t *testing.T) {
			lab, f, app, _ := appRecoveryLab(t, "member-1")
			master, member := lab.host("master-1"), lab.host("member-1")
			work := dispatchToMember(t, lab, f, appBackupNow("slow", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true}))
			if lost {
				lostByMember(t, master, member, &work)
			} else if result := executeOnMember(t, member, "slow"); result.Status != "succeeded" {
				t.Fatalf("member capture = %+v", result)
			}
			previous, timeout := backupMountProbe, backupMountProbeTimeout
			t.Cleanup(func() { backupMountProbe, backupMountProbeTimeout = previous, timeout })
			backupMountProbe = func(string) *exec.Cmd { return exec.Command("sleep", "60") }
			backupMountProbeTimeout = 50 * time.Millisecond
			if got := callPeerBackup(t.Context(), work); got.err == nil || got.err.Error() != "the backup repository does not answer" {
				t.Fatalf("%+v", got)
			}
		})
	}
}
