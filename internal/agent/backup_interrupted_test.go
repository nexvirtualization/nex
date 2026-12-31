// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// Keep an abort marker while a publisher can still claim its name.
// Once released, remove it so the empty workload folder can go too.
func TestReleasedAbortMarkerLeavesNothing(t *testing.T) {
	for kind, open := range backendCases {
		t.Run(kind, func(t *testing.T) {
			c, ctx := open(t), t.Context()
			point := testBackupPointPath("cluster-1", "point-late")
			staging := testBackupFolder + "/.staging-point-late"
			abort := func() {
				t.Helper()
				if err := c.backend.Abort(ctx, point); err != nil {
					t.Fatal(err)
				}
			}
			release := func() {
				t.Helper()
				if err := c.backend.ReleaseAbort(ctx, point); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "s3" || kind == "gdrive" {
				abort()
				release()
				manifest, files := testSFTPPoint(t, "cluster-1", "point-late")
				if _, err := c.backend.Publish(ctx, point, manifest, files); err == nil {
					t.Fatal("a late manifest replaced the marker")
				}
				return
			}

			c.put(t, staging+"/disk.qcow2", []byte("di"))
			abort()
			c.put(t, staging+"/disk.qcow2", []byte("disk"))
			if err := c.backend.ReleaseAbort(ctx, point); !errors.Is(err, ErrBackupConflict) || !c.has(t, point) {
				t.Fatalf("the marker was released while a publish holds its staging folder: %v", err)
			}
			abort()
			release()
			release()
			if c.has(t, testBackupFolder) {
				t.Fatal("the marker or its folder was left behind")
			}

			publishBackendPoint(t, c, "cluster-1", "point-kept")
			abort()
			release()
			if c.has(t, point) || !c.has(t, testBackupPointPath("cluster-1", "point-kept")+"/manifest.json") {
				t.Fatal("want only the marker removed")
			}
			if err := c.backend.ReleaseAbort(ctx, testBackupPointPath("cluster-1", "point-kept")); !errors.Is(err, ErrBackupConflict) {
				t.Fatalf("release of a published point: %v", err)
			}
			c.put(t, point, []byte("someone's file"))
			if err := c.backend.ReleaseAbort(ctx, point); !errors.Is(err, ErrBackupConflict) || !c.has(t, point) {
				t.Fatalf("release of another file: %v", err)
			}
		})
	}
}

// A failed publication must clear its abort marker even if Core exits mid-upload.
func TestInterruptedPublicationLeavesNothingInTheRepository(t *testing.T) {
	s, cmd, mount := interruptedPublication(t, protocol.BackupCaptureOnline)
	testBackupMounts.Store(mount, true)
	run, err := loadClusterBackupRun(s, cmd.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if got := reconcilePublishedBackupNow(t.Context(), s, cmd, "", time.Now().UTC()); got.Status != "failed" {
		t.Fatalf("interrupted publication = %+v", got)
	}
	if _, err := os.Lstat(filepath.Dir(filepath.Join(mount, filepath.FromSlash(run.PointPath)))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the workload's folder was left behind: %v", err)
	}
}

// Only the host that runs a backup knows its publish has ended, so no other releases its marker.
func TestAnotherHostsAbortMarkerStays(t *testing.T) {
	s, cmd, mount := interruptedPublication(t, protocol.BackupCaptureStopped)
	testBackupMounts.Store(mount, true)
	run, err := loadClusterBackupRun(s, cmd.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	run.HostID = "host-b"
	if err := saveClusterBackupRun(s, run); err != nil {
		t.Fatal(err)
	}
	reconcilePublishedBackupNow(t.Context(), s, cmd, "", time.Now().UTC())
	raw, err := os.ReadFile(filepath.Join(mount, filepath.FromSlash(run.PointPath)))
	if err != nil || string(raw) != backupAbortMarker(run.RecoveryPointID) {
		t.Fatalf("another host's marker: %q, %v", raw, err)
	}
}

func TestCaptureStopReason(t *testing.T) {
	const generic = "the backup stopped before it was captured; start it again"
	for reason, want := range map[string]string{"": generic, "context canceled": generic, "the disk is full": "the disk is full"} {
		if got := captureStopReason(reason); got != want {
			t.Errorf("captureStopReason(%q) = %q, want %q", reason, got, want)
		}
	}
}
