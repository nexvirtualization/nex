// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"testing"
	"time"

	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// uploadUntil makes the next upload report that it began and then last until the returned func is called.
func uploadUntil(t *testing.T) (began chan struct{}, finish func()) {
	t.Helper()
	began, release := make(chan struct{}), make(chan struct{})
	previous := publishFilesystemBackupPoint
	publishFilesystemBackupPoint = func(ctx context.Context, root, pointPath string, m protocol.BackupManifest, files map[string]string, streams ...vmhost.BackupStream) (string, error) {
		close(began)
		<-release
		return vmhost.PublishBackupRecoveryPoint(ctx, root, pointPath, m, files, streams...)
	}
	done := false
	finish = func() {
		if !done {
			done = true
			close(release)
		}
	}
	t.Cleanup(func() {
		finish()
		publishFilesystemBackupPoint = previous
	})
	return began, finish
}

// heldFor dates the application's hold back, so its run reports a stop of at least that long.
func heldFor(t *testing.T, master *Store, by time.Duration) {
	t.Helper()
	if err := changeClusterApps(t.Context(), master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications[0].BackupHold.Since = time.Now().UTC().Add(-by)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// A stopped application starts again once its folders are copied, while the point still uploads,
// and the run reports only that time as stopped.
func TestStoppedAppStartsBeforeUpload(t *testing.T) {
	cmd := func(app protocol.Application) protocol.Command {
		return appBackupNow("early", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true})
	}
	// startsAgain runs applications passes beside the upload until the application runs, and
	// returns how long its run then says it was stopped.
	startsAgain := func(t *testing.T, master *Store, f *fakeCluster, app protocol.Application, observe func()) int64 {
		t.Helper()
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			observe()
			appsPass(t.Context(), master, f)
			if hold, running := appHeld(t, master, f, app); hold == nil && running {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the application stayed stopped during the upload")
			}
		}
		run, err := loadClusterBackupRun(master, "early")
		if err != nil || run.Status != "pending" || run.Stage != "publication" || run.AppStoppedSeconds < 90 {
			t.Fatalf("run during the upload = %+v, %v", run, err)
		}
		return run.AppStoppedSeconds
	}
	settled := func(t *testing.T, master *Store, stopped int64) {
		t.Helper()
		if run, err := loadClusterBackupRun(master, "early"); err != nil || run.Status != "succeeded" || run.AppStoppedSeconds != stopped {
			t.Fatalf("run = %+v, %v; stopped %d s before the upload", run, err, stopped)
		}
	}

	t.Run("on the master", func(t *testing.T) {
		master, _, f, app := appBackupLab(t)
		fakeAppFolders(t, map[string]string{appspec.VolumeName(app.ID, "CONFIG"): "settings"})
		if err := ensureBackupRunReserved(master, cmd(app)); err != nil {
			t.Fatal(err)
		}
		if err := placeAppBackupHold(t.Context(), master, app.ID, "early"); err != nil {
			t.Fatal(err)
		}
		heldFor(t, master, 90*time.Second)
		appsPass(t.Context(), master, f)
		began, finish := uploadUntil(t)
		done := make(chan protocol.Result, 1)
		identity := copyState(master.State)
		select {
		case <-appsWakeCh:
		default:
		}
		go func() {
			result, _ := executeBackupCommand(context.Background(), master.dir, identity, cmd(app))
			done <- result
		}()
		select {
		case <-began:
		case result := <-done:
			t.Fatalf("capture = %+v", result)
		}
		select {
		case <-appsWakeCh:
		default:
			t.Fatal("nothing asked for the pass that starts the application")
		}
		stopped := startsAgain(t, master, f, app, func() {})
		finish()
		if result := <-done; result.Status != "succeeded" {
			t.Fatalf("capture = %+v", result)
		}
		settled(t, master, stopped)
	})

	for name, scheduled := range map[string]bool{"on a member": false, "on a member, scheduled": true} {
		t.Run(name, func(t *testing.T) {
			lab, f, app, _ := appRecoveryLab(t, "member-1")
			master, member := lab.host("master-1"), lab.host("member-1")
			work := dispatchToMember(t, lab, f, cmd(app))
			heldFor(t, master, 90*time.Second)
			appsPass(t.Context(), master, f) // sends the member the record its capture reads
			began, finish := uploadUntil(t)
			done := make(chan protocol.Result, 1)
			go func() { done <- executeOnMember(t, member, "early") }()
			select {
			case <-began:
			case result := <-done:
				t.Fatalf("capture = %+v", result)
			}
			var stopped int64
			if scheduled {
				observe := func() { settlePeerBackupCompletion(t.Context(), master, callPeerBackup(t.Context(), work)) }
				stopped = startsAgain(t, master, f, app, observe)
				observe()
				appsPass(t.Context(), master, f)
				if hold, running := appHeld(t, master, f, app); hold != nil || !running {
					t.Fatalf("observing the upload stopped the application again: %+v", hold)
				}
			} else {
				ctx, cancel := context.WithCancel(t.Context())
				waited := make(chan struct{})
				go func() {
					defer close(waited)
					waitPeerBackupTerminal(ctx, work)
				}()
				stopped = startsAgain(t, master, f, app, func() {})
				cancel()
				<-waited
			}
			finish()
			if result := <-done; result.Status != "succeeded" {
				t.Fatalf("capture = %+v", result)
			}
			settlePeerBackupCompletion(t.Context(), master, callPeerBackup(t.Context(), work))
			settled(t, master, stopped)
		})
	}

	t.Run("a member that lost the run is not sent it again", func(t *testing.T) {
		lab, f, app, _ := appRecoveryLab(t, "member-1")
		master := lab.host("master-1")
		request := cmd(app)
		if response := acceptBackupRequest(t.Context(), master, BackupRequest{Command: &request}); response.Err != nil {
			t.Fatal(response.Err)
		}
		run, err := loadClusterBackupRun(master, "early")
		if err != nil {
			t.Fatal(err)
		}
		run.Stage = "publication"
		if err := saveClusterBackupRun(master, run); err != nil {
			t.Fatal(err)
		}
		work, err := peerBackupWorkForCommand(master, request, run)
		if err != nil {
			t.Fatal(err)
		}
		callPeerBackup(t.Context(), work)
		if hold, _ := appHeld(t, master, f, app); hold != nil {
			t.Fatalf("the application was stopped again: %+v", hold)
		}
		if _, err := loadClusterBackupRun(lab.host("member-1"), "early"); err == nil {
			t.Fatal("the member was sent a backup whose folders were already read")
		}
	})

	t.Run("a restore keeps it stopped", func(t *testing.T) {
		for _, kind := range []string{protocol.BackupKindAppRestoreReplace, protocol.BackupKindAppRestoreRecreate} {
			for _, stage := range []string{"staging", "writing", "committing", "publication"} {
				if appBackupHoldSettled(protocol.BackupRun{Kind: kind, Status: "pending", Stage: stage}, nil) {
					t.Fatalf("%s at %s released its application", kind, stage)
				}
			}
		}
	})
}
