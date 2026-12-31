// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestDriveProtectionSurvivesMasterChange(t *testing.T) {
	for _, tc := range []struct {
		name   string
		refuse func(*driveTestRepository, *testing.T)
	}{
		{"ordinary", nil},
		{"full", (*driveTestRepository).driveFull},
		{"daily limit", (*driveTestRepository).limitReached},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newDriveTest(t)
			ctx := t.Context()
			m, _ := r.mustPublish(t, "point-1")
			r.fake.advance(time.Hour)
			_, digest, err := r.backend.StatPoint(ctx, driveTestPoint)
			if err != nil {
				t.Fatal(err)
			}
			point := backupPointFromManifest(m, r.repo.ID, driveTestPoint, digest)
			if tc.refuse != nil {
				tc.refuse(r, t)
			}
			r.fake.listDelay = driveListingDelay - time.Second
			writeTestListing(t, r.s, point)
			req := protocol.ProtectRecoveryPointRequest{RepositoryID: r.repo.ID, RecoveryPointID: point.ID, Protected: true}
			if _, err := SetClusterBackupPointProtected(r.s, req); err != nil {
				t.Fatal(err)
			}
			other := r.otherHost()
			if err := deleteListedPoint(ctx, r.s, other, point, false); !errors.Is(err, errBackupPointBusy) {
				t.Fatalf("delete after protect: %v", err)
			}
			if r.stored(driveTestPoint+"/disk.qcow2") != 1 {
				t.Fatal("lost protected disk")
			}
			if err := other.SetProtected(ctx, driveTestPoint, false); err != nil {
				t.Fatal(err)
			}
			if protected, err := backupPointProtected(ctx, other, driveTestPoint); err != nil || protected {
				t.Fatalf("after unprotect: %t %v", protected, err)
			}
		})
	}
}

func TestDriveRenameStopsPublish(t *testing.T) {
	for _, name := range []string{"disk.qcow2", drivePendingManifest} {
		t.Run(name, func(t *testing.T) {
			r := newDriveTest(t)
			b := r.otherHost()
			onDriveSleep(&b, time.Second, func() {
				defer r.lock()()
				f := r.at(driveTestPoint + "/" + name)[0]
				r.fake.change(f, func() { f.Name = "renamed" })
			})
			if _, _, err := r.publish(t, b, "point-1"); !errors.Is(err, ErrBackupConflict) {
				t.Fatalf("publish after rename: %v", err)
			}
			requireNoDriveCommit(t, r)
		})
	}
}

func TestDriveChangedDiskWithoutChecksum(t *testing.T) {
	r := newDriveTest(t)
	r.fake.noChecksum = true
	b := r.otherHost()
	onDriveSleep(&b, time.Second, func() {
		defer r.lock()()
		// Drive clients can preserve modifiedTime when replacing a file.
		r.at(driveTestPoint + "/disk.qcow2")[0].content[0] ^= 1
	})
	if _, _, err := r.publish(t, b, "point-1"); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("publish after disk replacement: %v", err)
	}
	requireNoDriveCommit(t, r)
	if r.stored(driveTestPoint+"/disk.qcow2") != 0 {
		t.Fatal("failed verification left the disk behind")
	}
}

func TestDriveFailedUploadLeavesMovedDisk(t *testing.T) {
	r := newDriveTest(t)
	r.fake.inject(&fakeDriveFault{on: "get", file: "disk.qcow2", times: 1, before: func() {
		defer r.lock()()
		f := r.at(driveTestPoint + "/disk.qcow2")[0]
		r.fake.change(f, func() { f.Parents = []string{r.root()} })
	}})
	if _, _, err := r.publish(t, r.backend, "point-1"); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("publish after disk move: %v", err)
	}
	requireNoDriveCommit(t, r)
	if r.stored("disk.qcow2") != 1 {
		t.Fatal("cleanup deleted a disk outside the aborted folder")
	}
}

func TestDriveFailedManifestReleasesDisk(t *testing.T) {
	for interrupt, file := range map[string]string{"none": "", "create": "", "delete": "vda.qcow2"} {
		t.Run(interrupt, func(t *testing.T) {
			r := newDriveTest(t)
			vm := newChainVM(t, r.s, r.backend)
			r.fake.noChecksum = true
			r.fake.inject(&fakeDriveFault{on: "download", file: drivePendingManifest, times: 1, before: func() {
				if interrupt != "none" {
					r.fake.inject(&fakeDriveFault{on: interrupt, file: file, times: 1, status: http.StatusBadRequest, body: badDriveRequest()})
				}
				defer r.lock()()
				for _, f := range r.fake.files {
					if f.Name == drivePendingManifest {
						f.content[0] ^= 1
					}
				}
			}})
			_, run, result := vm.attempt(t)
			if result.Status != "failed" {
				t.Fatalf("corrupt manifest: %+v", result)
			}
			requireNoDriveCommit(t, r)
			if interrupt == "delete" {
				if r.stored(run.PointPath+"/vda.qcow2") != 1 {
					t.Fatal("expected interrupted disk deletion")
				}
				r.fake.advance(time.Hour)
				if err := r.otherHost().Sweep(t.Context(), path.Dir(run.PointPath)); err != nil {
					t.Fatal(err)
				}
			}
			if r.stored(run.PointPath+"/vda.qcow2") != 0 || r.stored(run.PointPath+"/"+driveStateName) != 1 {
				t.Fatal("failed publication must drop the uploaded disk and keep the abort decision")
			}
		})
	}
}

func TestDriveSweepClearsLateUploadsAfterAbort(t *testing.T) {
	r := newDriveTest(t)
	ctx := t.Context()
	if err := r.backend.Abort(ctx, driveTestPoint); err != nil {
		t.Fatal(err)
	}
	r.put(driveTestPoint+"/disk.qcow2", []byte("late"))
	r.fake.advance(time.Hour)
	if err := r.otherHost().Sweep(ctx, testBackupFolder); err != nil {
		t.Fatal(err)
	}
	if r.stored(driveTestPoint+"/disk.qcow2") != 0 || r.stored(driveTestPoint+"/"+driveStateName) != 1 {
		t.Fatal("sweep must remove the late disk and keep the abort decision")
	}
}

func TestDriveReplacedMarkerStillProtects(t *testing.T) {
	r := newDriveTest(t)
	ctx := t.Context()
	r.mustPublish(t, "point-1")
	r.fake.advance(time.Hour)
	if err := r.backend.SetProtected(ctx, driveTestPoint, true); err != nil {
		t.Fatal(err)
	}
	other := r.otherHost()
	for _, protected := range []bool{false, true} {
		if err := other.SetProtected(ctx, driveTestPoint, protected); err != nil {
			t.Fatal(err)
		}
	}
	if protected, err := backupPointProtected(ctx, r.backend, driveTestPoint); err != nil || !protected {
		t.Fatalf("replacement marker: %t %v", protected, err)
	}
}

func TestDriveProtectionWaitsForListingOnRetry(t *testing.T) {
	r := newDriveTest(t)
	r.mustPublish(t, "point-1")
	r.fake.advance(time.Hour)
	r.fake.listDelay = 3 * driveListingDelay
	for range 2 {
		if err := r.backend.SetProtected(t.Context(), driveTestPoint, true); !errors.Is(err, ErrBackupConflict) {
			t.Fatalf("protection without a visible marker: %v", err)
		}
	}
}

func TestDriveSweepRequiresOwnAbortDecision(t *testing.T) {
	for _, change := range []string{"other owner", "different state ID", "published manifest"} {
		t.Run(change, func(t *testing.T) {
			r := newDriveTest(t)
			if err := r.backend.Abort(t.Context(), driveTestPoint); err != nil {
				t.Fatal(err)
			}
			r.put(driveTestPoint+"/disk.qcow2", []byte("keep"))
			unlock := r.lock()
			folder := r.at(driveTestPoint)[0]
			switch change {
			case "other owner":
				r.at(driveTestPoint + "/" + driveStateName)[0].Properties[driveClusterProperty] = "cluster-2"
			case "different state ID":
				folder.Properties[driveStateProperty] = r.fake.newID()
			case "published manifest":
				r.newFile(folder.ID, driveFile{Name: "manifest.json"}, []byte("{}"))
			}
			unlock()
			r.fake.advance(time.Hour)
			if err := r.otherHost().Sweep(t.Context(), testBackupFolder); err != nil {
				t.Fatal(err)
			}
			if r.stored(driveTestPoint+"/disk.qcow2") != 1 {
				t.Fatal("sweep removed a disk without a matching abort")
			}
		})
	}
}

func TestDriveProtectionLeavesCoreResponsive(t *testing.T) {
	r := newDriveTest(t)
	r.mustPublish(t, "point-1")
	r.fake.advance(time.Hour)
	if _, err := refreshedPoint(t.Context(), r.s, r.repo.ID, "point-1"); err != nil {
		t.Fatal(err)
	}
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		_ = json.NewEncoder(w).Encode(protocol.ReportResponse{})
	}))
	s := r.s
	s.State.Controller, s.State.TrustPEM = identity.Controller, identity.TrustPEM
	s.State.CertificatePEM, s.State.KeyPEM = identity.CertificatePEM, identity.KeyPEM
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	r.fake.listDelay = driveListingDelay - time.Second
	waiting, release := make(chan time.Duration, 1), make(chan struct{})
	r.backend.client.env.sleep = func(work context.Context, delay time.Duration) error {
		deadline, _ := work.Deadline()
		select {
		case waiting <- time.Until(deadline):
		default:
		}
		select {
		case <-release:
			return r.fake.sleep(work, delay)
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	requests := make(chan BackupRequest)
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, s, RunConfig{Heartbeat: 100 * time.Millisecond, ProbeInterval: time.Hour, ProbeTimeout: 20 * time.Millisecond, BackupRequests: requests})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run: %v", err)
		}
	}()
	cmd := protocol.Command{OperationID: "protect-1", Kind: "backup-protect", BackupProtect: &protocol.ProtectRecoveryPointRequest{
		RepositoryID: r.repo.ID, RecoveryPointID: "point-1", Protected: true,
	}}
	reply := make(chan BackupResponse, 1)
	select {
	case requests <- BackupRequest{Command: &cmd, Reply: reply}:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case budget := <-waiting:
		if budget <= driveListingDelay {
			t.Errorf("only %v left for marker visibility", budget)
		}
	case response := <-reply:
		t.Fatalf("did not wait for marker: %+v", response)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case requests <- BackupRequest{List: "runs", Reply: make(chan BackupResponse, 1)}:
		close(release)
	case <-ctx.Done():
		t.Fatal("Core blocked on Drive")
	}
	select {
	case response := <-reply:
		if response.Err != nil || len(response.Catalog) != 1 || !response.Catalog[0].Protected {
			t.Fatalf("protection result: %+v", response)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
