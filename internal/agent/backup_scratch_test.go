// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// Reading every artifact again at settlement can take longer than the backup itself.
func TestSettlingASavedBackupReadsNoArtifact(t *testing.T) {
	ctx := context.Background()
	b, fake := testS3Storage(t)
	payload := []byte("disk")
	m := testS3Manifest(payload)
	m.CBT = &protocol.BackupCBT{Checkpoint: m.RecoveryPointID, RootID: m.RecoveryPointID, DiskGeneration: 1}
	point := testBackupPointPath(m.ClusterID, m.RecoveryPointID)
	var reads atomic.Int32
	fake.onRequest = func(r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/disk.qcow2") {
			reads.Add(1)
		}
	}
	if _, err := b.Publish(ctx, point, m, map[string]string{"disk.qcow2": writeS3Stage(t, payload)}); err != nil {
		t.Fatal(err)
	}
	const operationID = "stopped-full"
	cmd := protocol.Command{OperationID: operationID, VM: &protocol.VMCreateSpec{ID: m.SourceVMID}, Backup: &protocol.BackupNowRequest{RepositoryID: m.RepositoryID}}
	run := protocol.BackupRun{OperationID: operationID, PointPath: point, RecoveryPointID: m.RecoveryPointID}
	if result := settlePublishedBackupNow(ctx, b.s, b, b.repo, run, cmd, time.Now()); result == nil {
		t.Fatal("the saved backup was not found")
	}
	if got := reads.Load(); got != 1 {
		t.Fatalf("the artifact was read back %d times, want once while it was saved", got)
	}

}

func TestBackupWorkerReclaimsInterruptedMerge(t *testing.T) {
	s := seedBackupMaster(t)
	scratch := filepath.Join(s.dir, ".backup-merge")
	if err := os.MkdirAll(filepath.Join(scratch, ".base-abandoned"), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Run(ctx, s, RunConfig{Heartbeat: time.Second, ProbeInterval: time.Second, ProbeTimeout: time.Second}); err != nil && !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := os.Stat(scratch); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("merge scratch remains: %v", err)
	}
}
