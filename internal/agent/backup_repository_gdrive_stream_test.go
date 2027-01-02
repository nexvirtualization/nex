// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/nexvirtualization/nex/internal/vmhost"
)

type driveTestImage []byte

func (d driveTestImage) Size() int64 { return int64(len(d)) }
func (d driveTestImage) ReadAt(p []byte, off int64) (int, error) {
	return bytes.NewReader(d).ReadAt(p, off)
}
func (d driveTestImage) Digest(context.Context) (string, error) { return sha256Hex(d), nil }
func (d driveTestImage) Close() error                           { return nil }

func TestDriveStreamPublishesOnlyVerifiedDisk(t *testing.T) {
	const header = 64 << 10
	payload := make([]byte, 8<<20+header)
	payload[0], payload[len(payload)-1] = 1, 2
	for _, fault := range []string{"resume", "no checksum", "capture", "duplicate", "collision", "manifest", "disk changed"} {
		t.Run(fault, func(t *testing.T) {
			r := newDriveTest(t)
			b := r.backend
			m := testS3Manifest(nil)
			m.Disks[0].Filename, m.Disks[0].SHA256 = "vda.qcow2", ""
			captures := 0
			stream := vmhost.BackupStream{Target: "vda", MaxBytes: int64(len(payload)), Open: func(context.Context) (vmhost.BackupImage, error) {
				captures++
				if fault == "capture" {
					return nil, io.ErrUnexpectedEOF
				}
				return driveTestImage(payload), nil
			}}
			var staged map[string]string
			switch fault {
			case "resume":
				r.fake.inject(&fakeDriveFault{on: "chunk", times: 1, drop: true, dropAfter: header})
			case "no checksum":
				r.fake.noChecksum = true
			case "duplicate":
				staged = map[string]string{"vda.qcow2": writeS3Stage(t, payload)}
			case "collision":
				r.mustPublish(t, "point-1")
			case "disk changed":
				// Replace the uploaded image just as Core starts the manifest.
				r.fake.inject(&fakeDriveFault{on: "start", skip: 1, times: 1, before: func() {
					r.put(driveTestPoint+"/vda.qcow2", make([]byte, len(payload)))
				}})
			case "manifest":
				r.fake.inject(&fakeDriveFault{on: "start", skip: 1, status: 400, body: badDriveRequest()})
			}
			digest, err := b.Publish(t.Context(), driveTestPoint, m, staged, stream)
			switch fault {
			case "resume", "no checksum":
				if err != nil || digest == "" || captures != 1 {
					t.Fatalf("publish: %q, %v, %d captures", digest, err, captures)
				}
				stored, got, err := r.otherHost().StatPoint(t.Context(), driveTestPoint)
				if err != nil || got != digest || stored.Disks[0].SHA256 != sha256Hex(payload) || stored.Disks[0].Size != int64(len(payload)) {
					t.Fatalf("stored: %+v, %q, %v", stored.Disks, got, err)
				}
				disk, err := os.ReadFile(filepath.Join(r.export(t), driveTestPoint, "vda.qcow2"))
				if err != nil || !bytes.Equal(disk, payload) {
					t.Fatalf("exported disk differs from capture: %v", err)
				}
			case "collision":
				if !errors.Is(err, ErrBackupConflict) || captures != 0 {
					t.Fatalf("collision: %v, %d captures", err, captures)
				}
				requireDrivePoint(t, r.otherHost(), "point-1", true)
			default:
				if err == nil || digest != "" || fault == "duplicate" && captures != 0 {
					t.Fatalf("publish: %q, %v, %d captures", digest, err, captures)
				}
				requireNoDriveCommit(t, r)
			}
		})
	}
}

func TestDriveConcurrentStreamsNeedNoStagingSpace(t *testing.T) {
	r := newDriveTest(t)
	previous := backupSpaceFree
	backupSpaceFree = func(string) (uint64, error) { return 0, nil }
	t.Cleanup(func() { backupSpaceFree = previous })

	payload := make(driveTestImage, 128<<10)
	stream := vmhost.BackupStream{Target: "vda", MaxBytes: payload.Size(), Open: func(context.Context) (vmhost.BackupImage, error) {
		backupSpace.Lock()
		defer backupSpace.Unlock()
		for key := range backupSpace.held {
			if key.dir == r.s.dir {
				t.Error("Drive claimed local staging space")
			}
		}
		return payload, nil
	}}
	publish := func(id string) error {
		m := testS3Manifest(nil)
		m.RecoveryPointID = id
		m.Disks[0].Filename, m.Disks[0].SHA256 = "vda.qcow2", ""
		_, err := r.backend.Publish(t.Context(), testBackupPointPath(m.ClusterID, id), m, nil, stream)
		return err
	}
	// Keep the first disk uploading while the second point is published.
	started, resume := make(chan struct{}), make(chan struct{})
	r.fake.inject(&fakeDriveFault{on: "chunk", times: 1, before: func() {
		close(started)
		<-resume
	}})
	first := make(chan error, 1)
	go func() { first <- publish("point-1") }()
	select {
	case err := <-first:
		t.Fatalf("first publish ended before upload: %v", err)
	case <-started:
	}
	err := publish("point-2")
	close(resume)
	if err := errors.Join(err, <-first); err != nil {
		t.Fatal(err)
	}
	requireDrivePoint(t, r.otherHost(), "point-1", true)
	requireDrivePoint(t, r.otherHost(), "point-2", true)
}

// The first upload must be complete and the point still private when the second capture starts.
func TestDriveStreamUploadsOneDiskAtATime(t *testing.T) {
	r := newDriveTest(t)
	b := r.backend
	const header = 64 << 10
	m := testS3Manifest(nil)
	m.Disks[0].Filename, m.Disks[0].SHA256 = "vda.qcow2", ""
	m.Disks = append(m.Disks, m.Disks[0])
	m.Disks[1].Target, m.Disks[1].Filename = "vdb", "vdb.qcow2"
	streams := make([]vmhost.BackupStream, 2)
	for i, disk := range m.Disks {
		payload := bytes.Repeat([]byte{byte(i + 1)}, (i+2)*header)
		streams[i] = vmhost.BackupStream{Target: disk.Target, MaxBytes: int64(len(payload)), Open: func(context.Context) (vmhost.BackupImage, error) {
			if i == 1 && (r.stored(driveTestPoint+"/vda.qcow2") != 1 || r.stored(driveTestPoint+"/"+driveStateName) != 0) {
				t.Fatal("first disk missing or committed too early")
			}
			return driveTestImage(payload), nil
		}}
	}
	if _, err := b.Publish(t.Context(), driveTestPoint, m, nil, streams...); err != nil {
		t.Fatal(err)
	}
	if err := r.otherHost().CopyPoint(t.Context(), driveTestPoint, t.TempDir(), m); err != nil {
		t.Fatal(err)
	}
}

func TestDriveProgressLeavesRoomForUpload(t *testing.T) {
	r := newDriveTest(t)
	vm := newChainVM(t, r.s, r.backend)
	progress := vmhost.NewTransferProgress("drive")
	start := make(chan int, 1)
	r.fake.inject(&fakeDriveFault{on: "start", times: 1, before: func() {
		got, _ := progress.Snapshot()
		start <- got.Percent
	}})
	if _, _, result := vm.attemptWith(t, vmhost.WithTransferProgress(t.Context(), progress)); result.Status != "succeeded" {
		t.Fatalf("backup: %+v", result)
	}
	select {
	case percent := <-start:
		if percent < 1 || percent >= 99 {
			t.Fatalf("progress before upload: %d%%", percent)
		}
	default:
		t.Fatal("no upload")
	}
}
