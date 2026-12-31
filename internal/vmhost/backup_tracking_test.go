// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// Verification, merging and settlement can continue after the last byte moves.
func TestAFinishedPhaseReportsNoTotalWhileTheRunWorksOn(t *testing.T) {
	p, now := clockedProgress(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
	p.Begin(protocol.BackupProgressVerify, 0, 1000)
	*now = now.Add(time.Minute)
	if got, _ := p.Snapshot(); got.TotalBytes != 1000 {
		t.Fatalf("an unfinished phase lost its total: %+v", got)
	}
	p.Add(1000)
	if got, _ := p.Snapshot(); got.TotalBytes != 1000 || got.DoneBytes != 1000 {
		t.Fatalf("a phase that just finished = %+v", got)
	}
	*now = now.Add(fullPhaseGrace + time.Millisecond)
	p.alive()
	if got, _ := p.Snapshot(); got.TotalBytes != 0 || got.BytesPerSecond != 0 || got.Valid() != nil {
		t.Fatalf("a finished phase the run still works in = %+v (%v)", got, got.Valid())
	}
}

// The page cache can accept an entire upload long before network storage flushes it.
func TestCopyCountsAChunkOnceItIsFlushed(t *testing.T) {
	dir := t.TempDir()
	in, err := os.Create(filepath.Join(dir, "in"))
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	const size = 64<<20 + 5
	if err := in.Truncate(size); err != nil {
		t.Fatal(err)
	}
	out, err := os.Create(filepath.Join(dir, "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	p := NewTransferProgress("backup-1")
	p.Begin(protocol.BackupProgressUpload, 0, size)
	var seen []int64
	setForTest(t, &syncCopiedFile, func(f *os.File) error {
		got, _ := p.Snapshot()
		seen = append(seen, got.DoneBytes)
		return f.Sync()
	})
	if err := copyFileCounted(WithTransferProgress(t.Context(), p), out, in); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2 || seen[0] != 0 || seen[1] != 64<<20 {
		t.Fatalf("counted before each flush: %v", seen)
	}
	if got, _ := p.Snapshot(); got.DoneBytes != size {
		t.Fatalf("counted %d of %d", got.DoneBytes, int64(size))
	}
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if err := copyFileCounted(stopped, out, in); err != context.Canceled {
		t.Fatalf("a stopped copy went on: %v", err)
	}
}

// A mostly empty disk must only count the bytes actually read.
func TestFrozenCaptureCountsOnlyData(t *testing.T) {
	requireQemuNBD(t)
	dir := t.TempDir()
	disk := filepath.Join(dir, "disk.qcow2")
	qemuTool(t, "", "qemu-img", "create", "-q", "-f", "qcow2", disk, "64M")
	qemuTool(t, "", "qemu-io", "-c", "write -P 7 8M 4M", "-c", "write -P 4 24M 4k", disk)
	e := NewManaged(filepath.Join(dir, "state"))
	p := NewTransferProgress("backup-1")
	c := IndexedCapture{VMID: "vm", Scope: "scope", Point: "p", Disk: BackupDiskSource{Target: "vda", Source: disk, Bytes: 64 << 20},
		Dest: testBackupStream(t, filepath.Join(dir, "backup.qcow2"))}
	const want = 4<<20 + backupIndexBlock
	if n, err := c.CaptureBytes(t.Context()); err != nil || n != want {
		t.Fatalf("capture estimate = %d, %v", n, err)
	}
	// Only the metadata check should still need qemu-img.
	tool, err := exec.LookPath("qemu-img")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("REAL_IMG", tool)
	fakeCommand(t, "qemu-img", "test \"$1\" = check || exit 1\nexec \"$REAL_IMG\" \"$@\"")
	if err := e.CaptureIndexedDisk(WithTransferProgress(t.Context(), p), c); err != nil {
		t.Fatal(err)
	}
	if got, _ := p.Snapshot(); got.Phase != protocol.BackupProgressCapture || got.DoneBytes != want || got.TotalBytes != want {
		t.Fatalf("frozen capture = %+v", got)
	}
}

// Deleting the last backup can remove the folder between creation and publication.
func TestPublishOutlastsDeletesOfItsFolder(t *testing.T) {
	root := t.TempDir()
	removed := 0
	setForTest(t, &mkdirBackupFolder, func(name string, mode fs.FileMode) error {
		err := os.Mkdir(name, mode)
		if filepath.Base(name) == "web" && removed < 2 { // between making the folder and looking at it
			removed++
			_ = os.Remove(name)
			if removed == 2 {
				return fs.ErrExist // another host had made it
			}
		}
		return err
	})
	parent, err := MkdirBackupPointParent(root, "site/cluster/vms/web/point-1")
	if err != nil || removed != 2 {
		t.Fatalf("folder after %d removals: %v", removed, err)
	}
	if info, err := os.Stat(parent); err != nil || !info.IsDir() {
		t.Fatalf("no folder: %v", err)
	}

	stagings := 0
	setForTest(t, &mkdirBackupFolder, func(name string, mode fs.FileMode) error {
		if strings.HasPrefix(filepath.Base(name), backupStagingPrefix) {
			if stagings++; stagings < 4 { // between looking at the folder and staging in it
				if err := os.Remove(filepath.Dir(name)); err != nil {
					t.Fatal(err)
				}
			}
		}
		return os.Mkdir(name, mode)
	})
	manifest, files := testAppBackupManifest(t, "point-1")
	pointPath := "site/cluster/vms/web/" + manifest.RecoveryPointID
	if _, err := PublishBackupRecoveryPoint(t.Context(), root, pointPath, manifest, files); err != nil || stagings != 4 {
		t.Fatalf("publish after %d stagings: %v", stagings, err)
	}
	if _, _, err := ReadBackupManifest(filepath.Join(root, pointPath)); err != nil {
		t.Fatal(err)
	}
}
