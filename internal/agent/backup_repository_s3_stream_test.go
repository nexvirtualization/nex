// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestS3StreamPublishesOnlyVerifiedDisk(t *testing.T) {
	const header = 64 << 10
	payload := make([]byte, 8<<20+header)
	payload[0], payload[len(payload)-1] = 1, 2
	for _, fault := range []string{"none", "corrupt", "collision", "upload", "interrupted", "duplicate"} {
		t.Run(fault, func(t *testing.T) {
			b, fake := testS3Storage(t)
			ctx := t.Context()
			m := testS3Manifest(payload)
			m.Disks[0].Filename, m.Disks[0].Size, m.Disks[0].SHA256 = "vda.qcow2", 0, ""
			point := testBackupPointPath(m.ClusterID, m.RecoveryPointID)
			disk := b.pointKey(point, m.Disks[0].Filename)
			manifest := b.pointKey(point, "manifest.json")
			var events []string
			fake.onRequest = func(r *http.Request) {
				if !strings.HasSuffix(r.URL.Path, "/"+disk) && !strings.HasSuffix(r.URL.Path, "/"+manifest) {
					return
				}
				fake.mu.Lock()
				defer fake.mu.Unlock()
				switch {
				case r.Method == http.MethodPut && r.URL.Query().Has("partNumber"):
					events = append(events, r.URL.Query().Get("partNumber"))
				case r.Method == http.MethodPost && r.URL.Query().Has("uploadId") && fault == "collision":
					fake.objects[disk] = []byte("other")
				case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/"+disk):
					events = append(events, "read")
					if fault == "corrupt" {
						fake.objects[disk][len(payload)-1]++
					}
				case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/"+manifest):
					events = append(events, "publish")
				}
			}
			if err := b.ensureMultipartProfile(ctx); err != nil {
				t.Fatal(err)
			}
			fake.mu.Lock()
			fake.failPart = fault == "upload"
			fake.mu.Unlock()

			stream := vmhost.BackupStream{Target: m.Disks[0].Target, MaxBytes: int64(len(payload)), Capture: func(_ context.Context, w io.WriterAt) error {
				if _, err := w.WriteAt(payload[header:], header); err != nil {
					return err
				}
				if fault == "interrupted" {
					return io.ErrUnexpectedEOF
				}
				_, err := w.WriteAt(payload[:header], 0)
				return err
			}}
			var staged map[string]string
			if fault == "duplicate" {
				staged = map[string]string{m.Disks[0].Filename: writeS3Stage(t, payload)}
			}
			digest, err := b.Publish(ctx, point, m, staged, stream)
			fake.mu.Lock()
			defer fake.mu.Unlock()
			if len(fake.uploads) != 0 {
				t.Fatal("pending S3 parts after publication")
			}
			if fault != "none" {
				if err == nil || digest != "" || fake.objects[manifest] != nil || slices.Contains(events, "publish") {
					t.Fatalf("published after %s: %v %v", fault, events, err)
				}
				if fault == "collision" && (!errors.Is(err, ErrBackupConflict) || string(fake.objects[disk]) != "other") {
					t.Fatalf("collision: %v", err)
				}
				if fault == "interrupted" && !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatalf("interrupted capture: %v", err)
				}
				return
			}
			if err != nil || digest == "" || !bytes.Equal(fake.objects[disk], payload) || !slices.Equal(events, []string{"2", "1", "read", "publish"}) {
				t.Fatalf("S3 stream: %v, %v", events, err)
			}
			if m.Valid() != nil || m.Disks[0].Size != int64(len(payload)) || m.Disks[0].SHA256 != sha256Hex(payload) {
				t.Fatalf("manifest did not record the verified file: %+v", m.Disks)
			}
		})
	}
}

func TestS3StreamPartListGrowth(t *testing.T) {
	var numbers [1024]int32
	allocs := testing.AllocsPerRun(3, func() {
		var parts []types.CompletedPart
		for i := range numbers {
			numbers[i] = int32(i + 1)
			parts = recordS3Part(parts, types.CompletedPart{PartNumber: &numbers[i]})
		}
	})
	if allocs > 64 {
		t.Fatalf("recording %d parts allocated %.0f times", len(numbers), allocs)
	}
}

func TestS3StreamConcurrentPartsAndVerifyProgressStage(t *testing.T) {
	const header = 64 << 10
	payload := make([]byte, 5*(8<<20)+header)
	for i := range payload {
		payload[i] = byte(i*17 + 3)
	}
	b, fake := testS3Storage(t)
	progress := vmhost.NewTransferProgress("s3-concurrent")
	ctx := vmhost.WithTransferProgress(t.Context(), progress)
	m := testS3Manifest(payload)
	m.Disks[0].Filename, m.Disks[0].Size, m.Disks[0].SHA256 = "vda.qcow2", 0, ""
	point := testBackupPointPath(m.ClusterID, m.RecoveryPointID)
	disk := b.pointKey(point, m.Disks[0].Filename)
	var mu sync.Mutex
	var phases []string
	fake.onRequest = func(r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/"+disk) {
			return
		}
		if snap, ok := progress.Snapshot(); ok {
			mu.Lock()
			phases = append(phases, snap.Phase+"/"+snap.Stage)
			mu.Unlock()
		}
	}
	if err := b.ensureMultipartProfile(ctx); err != nil {
		t.Fatal(err)
	}
	stream := vmhost.BackupStream{Target: m.Disks[0].Target, MaxBytes: int64(len(payload)), Capture: func(_ context.Context, w io.WriterAt) error {
		if _, err := w.WriteAt(payload[header:], header); err != nil {
			return err
		}
		_, err := w.WriteAt(payload[:header], 0)
		return err
	}}
	digest, err := b.Publish(ctx, point, m, nil, stream)
	if err != nil || digest == "" {
		t.Fatalf("concurrent S3 stream publish: %q, %v", digest, err)
	}
	fake.mu.Lock()
	got := fake.objects[disk]
	fake.mu.Unlock()
	if !bytes.Equal(got, payload) {
		t.Fatal("reassembled S3 multipart payload differs from input")
	}
	// Verify must not precede S3 finalize, and S3 read-back stage must be preserved.
	snap, ok := progress.Snapshot()
	if !ok || snap.Phase != protocol.BackupProgressVerify || snap.Stage != protocol.BackupProgressS3Readback {
		t.Fatalf("final verify progress = %+v (ok=%v)", snap, ok)
	}
	seenVerify := false
	for _, p := range phases {
		if strings.HasPrefix(p, protocol.BackupProgressVerify+"/") {
			seenVerify = true
		} else if seenVerify && strings.HasPrefix(p, protocol.BackupProgressUpload+"/"+protocol.BackupProgressS3Finalize) {
			t.Fatalf("progress regressed from verify to finalize: %v", phases)
		}
	}
}

func TestS3PutArtifactPostUploadMismatchIsNotConflict(t *testing.T) {
	b, fake := testS3Storage(t)
	ctx := t.Context()
	payload := []byte("freshly uploaded artifact")
	manifest := testS3Manifest(payload)
	stage := writeS3Stage(t, payload)
	point := testBackupPointPath(manifest.ClusterID, manifest.RecoveryPointID)
	disk := b.pointKey(point, "disk.qcow2")
	fake.onRequest = func(r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/"+disk) {
			fake.mu.Lock()
			if obj, ok := fake.objects[disk]; ok && len(obj) > 0 {
				obj[0] ^= 0xff
			}
			fake.mu.Unlock()
		}
	}
	_, err := b.Publish(ctx, point, manifest, map[string]string{"disk.qcow2": stage})
	if err == nil {
		t.Fatal("corrupt read-back succeeded")
	}
	if errors.Is(err, ErrBackupConflict) {
		t.Fatalf("post-upload read-back mismatch misclassified as ErrBackupConflict: %v", err)
	}
}
