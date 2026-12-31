// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestPeerBackupKeepsItsFullReason(t *testing.T) {
	s := seedBackupMaster(t)
	manifest, _ := testSFTPPoint(t, "cluster-1", "point-1")
	run := protocol.BackupRun{OperationID: "peer-full", Kind: protocol.BackupKindBackupNow, ClusterID: s.State.ClusterID, VMID: manifest.SourceVMID,
		HostID: "host-b", RepositoryID: "repo-1", RecoveryPointID: "point-1", PointPath: testBackupPointPath("cluster-1", "point-1"), Stage: "reserved", Status: "pending", CreatedAt: time.Now().UTC()}
	if err := saveClusterBackupRun(s, run); err != nil {
		t.Fatal(err)
	}
	point := backupPointFromManifest(manifest, "repo-1", run.PointPath, strings.Repeat("a", 64))
	reported := run
	reported.Stage, reported.Status, reported.FullReason = "published", "succeeded", backupFullFirst
	settlePeerBackupCompletion(t.Context(), s, peerBackupCompletion{run: run, reply: clusterBackupPeerResponse{
		Result: protocol.Result{OperationID: run.OperationID, Status: "succeeded"}, Run: &reported,
		Point: &point,
	}})
	got, err := loadClusterBackupRun(s, run.OperationID)
	if err != nil || got.Status != "succeeded" || got.FullReason != backupFullFirst {
		t.Fatalf("master's run: %+v, %v", got, err)
	}
}

// The first backup has no previous changes to track, even when tracking is unavailable.
func TestFirstUntrackedBackupSaysThereWasNoneBefore(t *testing.T) {
	s := seedBackupMaster(t)
	backupSeedNFSRepo(t, s)
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", s.State.HostID)
	stoppedBackupSource(t, s, vm)
	if err := os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, vm.ID+".disk-generation"), []byte("unreadable"), 0600); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{backupFullFirst, backupFullUntracked} {
		cmd := protocol.Command{OperationID: []string{"first", "second"}[i], Kind: protocol.BackupKindBackupNow, VM: vm,
			Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1", Consistency: protocol.BackupCaptureStopped}}
		if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{cmd}}); err != nil {
			t.Fatal(err)
		}
		result, err := executeBackupCommand(t.Context(), s.dir, s.State, cmd)
		if err != nil || result.Status != "succeeded" {
			t.Fatalf("%s backup: %+v, %v", cmd.OperationID, result, err)
		}
		run, err := loadClusterBackupRun(s, cmd.OperationID)
		if err != nil || run.FullReason != want {
			t.Fatalf("%s backup's reason %q, want %q (%v)", cmd.OperationID, run.FullReason, want, err)
		}
	}
}

// The real peer route must return 409 with the damage reason but hide private I/O details.
// Only the owner's reply is stubbed.
func TestListedDamagedPointKeepsItsPeerStatus(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	queue := make(chan BackupRequest)
	peerBackupRequests.Store(member, queue)
	defer peerBackupRequests.Delete(member)
	client, err := clusterTransferClient(master, lab.origin[member.State.HostID], member.State.HostID)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	_, damaged := checkRestorePoint(protocol.BackupRecoveryPoint{ID: "point-1", Unrestorable: "a file is missing"}, nil)
	for _, tc := range []struct {
		err    error
		status int
		reason string
	}{
		{damaged, http.StatusConflict, errRestorePointDamaged.Error()},
		{errors.New("open /srv/private: input/output error"), http.StatusConflict, "backup request unavailable"},
	} {
		go func() { (<-queue).Reply <- BackupResponse{Err: tc.err} }()
		request, err := http.NewRequest(http.MethodGet, lab.origin[member.State.HostID]+clusterBackupPeerPath+"/restore-1", nil)
		if err != nil {
			t.Fatal(err)
		}
		_, status, err := doPeerBackup(client, request)
		if status != tc.status || err == nil || err.Error() != "member backup peer refused the request: "+tc.reason {
			t.Errorf("%v reached the master as %d %v", tc.err, status, err)
		}
	}
}

// Another host's delete of the last backup in a folder can remove it between a publish's check
// of the folder and its staging. The publish makes the folder again.
func TestPublishRecreatesAFolderRemovedBeforeStaging(t *testing.T) {
	t.Run("sftp", func(t *testing.T) {
		stubSFTPSync(t, true)
		handlers := sftp.InMemHandler()
		race := &folderRace{FileCmder: handlers.FileCmd}
		handlers.FileCmd = race
		serverConn, clientConn := net.Pipe()
		server := sftp.NewRequestServer(serverConn, handlers)
		go server.Serve()
		client, err := sftp.NewClientPipe(clientConn, clientConn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { client.Close(); server.Close() })
		if err := client.Mkdir("/backup"); err != nil {
			t.Fatal(err)
		}
		b := sftpBackupStorage{repo: protocol.BackupRepository{ID: "repo-1", ClusterID: "cluster-1", SFTPSource: &protocol.BackupSFTPSource{Root: "/backup"}}}
		manifest, files := testSFTPPoint(t, "cluster-1", "point-a")
		raw, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := b.publishOnClient(t.Context(), client, testBackupPointPath("cluster-1", "point-a"), manifest, files, raw); err != nil {
			t.Fatal(err)
		}
		if n := race.removed.Load(); n != 3 {
			t.Fatalf("the folder was removed %d times", n)
		}
	})
}

// folderRace removes the parent of the staging folder just before it is created, three times over.
type folderRace struct {
	sftp.FileCmder
	removed atomic.Int32
}

func (f *folderRace) Filecmd(r *sftp.Request) error {
	if r.Method == "Mkdir" && strings.HasPrefix(path.Base(r.Filepath), ".staging-") && f.removed.Load() < 3 {
		f.removed.Add(1)
		if err := f.FileCmder.Filecmd(sftp.NewRequest("Rmdir", path.Dir(r.Filepath))); err != nil {
			return err
		}
	}
	return f.FileCmder.Filecmd(r)
}
