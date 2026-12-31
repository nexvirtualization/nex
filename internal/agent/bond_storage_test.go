// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func stubBondStorageEnv(t *testing.T, netDir, procDir string) {
	t.Helper()
	if netDir == "" {
		netDir = t.TempDir()
	}
	if procDir == "" {
		procDir = t.TempDir()
	}
	setAgentSeam(t, &bondStorageNetDir, netDir)
	setAgentSeam(t, &bondStorageProcDir, procDir)
	setAgentSeam(t, &bondStorageMountInfo, func() ([]byte, error) { return []byte("1 0 0:1 / / rw - rootfs rootfs rw\n"), nil })
	setAgentSeam(t, &bondStorageSanlockList, func(context.Context) ([]byte, error) { return []byte(`[]`), nil })
	setAgentSeam(t, &bondStorageSameMountNS, func(string) (bool, error) { return true, nil })
	setAgentSeam(t, &bondStorageLookup, bondStorageLookup)
	setAgentSeam(t, &bondStorageRun, bondStorageRun)
	setAgentSeam(t, &bondStorageVerifyBackup, bondStorageVerifyBackup)
}

func TestBondStorageBackupAuthorityAuthenticatesCurrentMaster(t *testing.T) {
	master := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	member := peerStore(t, "member-1", "solo-1")
	joinPeerMember(t, master, member)
	server := serveMasterPeer(t, master, member, BondStorageAuthorityPeerHandler(master))
	membership, err := Membership(member)
	if err != nil {
		t.Fatal(err)
	}
	empty, err := currentBondStorageBackupAuthority(context.Background(), member, membership)
	if err != nil || len(empty.Repositories) != 0 || empty.Digest == "" {
		t.Fatalf("empty authority = %+v %v", empty, err)
	}
	unauthorized := httptest.NewRecorder()
	BondStorageAuthorityPeerHandler(master).ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, clusterBondStorageAuthorityPeerPath, nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d", unauthorized.Code)
	}
	if err := member.Save(); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(member.dir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(member.dir, "network/management-network.json"), []byte(`{"operation_id":"member-op"}`), 0600); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := PrepareBondStorageChange(context.Background(), member, "member-op", []string{"eth0"}); err != nil {
		t.Fatalf("member prepare: %v", err)
	}
	saved, err := vmhost.ReadBondStorageScope(member.dir, "member-op")
	if err != nil || saved.BackupAuthorityDigest != empty.Digest || saved.MasterHostID != master.State.HostID {
		t.Fatalf("member scope = %+v %v", saved, err)
	}
	repo := protocol.BackupRepository{ID: "backup-1", ClusterID: "cluster-1", Name: "Backup", Kind: protocol.BackupRepoKindNFS, Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/backup"}, Identity: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/backup", FilesystemID: "backup-fs"}, MountPath: t.TempDir()}
	clusterBackupAuthorityMu.Lock()
	err = saveClusterBackupRepositories(master, clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{repo.ID: repo}})
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	changed, err := currentBondStorageBackupAuthority(context.Background(), member, membership)
	if err != nil || len(changed.Repositories) != 1 || changed.Repositories[0].ID != repo.ID || changed.Repositories[0].MountPath != "" || changed.Digest == empty.Digest {
		t.Fatalf("changed authority = %+v %v", changed, err)
	}
	if err := RecoverBondStorageChange(context.Background(), member, "member-op"); err == nil {
		t.Fatal("changed authority cleared member fence")
	}
	clusterBackupAuthorityMu.Lock()
	err = saveClusterBackupRepositories(master, clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{}})
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := RecoverBondStorageChange(context.Background(), member, "member-op"); err != nil {
		t.Fatalf("member recovery retry: %v", err)
	}
	clusterBackupAuthorityMu.Lock()
	err = saveClusterBackupRepositories(master, clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{repo.ID: repo}})
	local := repo
	local.MountPath = t.TempDir()
	if err == nil {
		err = saveClusterBackupRepositories(member, clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{local.ID: local}})
	}
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(member.dir, "network/management-network.json"), []byte(`{"operation_id":"member-backup"}`), 0600); err != nil {
		t.Fatal(err)
	}
	netDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(netDir, "eth0", "device"), 0700); err != nil {
		t.Fatal(err)
	}
	stubBondStorageEnv(t, netDir, "")
	bondStorageLookup = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.30")}, nil
	}
	bondStorageRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch {
		case name == "findmnt":
			return []byte(`{"filesystems":[{"fstype":"nfs4","options":"rw,addr=192.0.2.30"}]}`), nil
		case name == "ip" && strings.Contains(strings.Join(args, " "), "rule show"):
			return []byte(`[{"priority":0,"src":"all","table":"local"},{"priority":32766,"src":"all","table":"main"}]`), nil
		case name == "ip" && strings.Contains(strings.Join(args, " "), "route show"):
			return []byte(`[]`), nil
		case name == "ip" && strings.Contains(strings.Join(args, " "), "route get"):
			return []byte(`[{"dev":"eth0","prefsrc":"192.0.2.1"}]`), nil
		}
		return nil, errors.New("unexpected backup path probe")
	}
	backupsVerified := 0
	bondStorageVerifyBackup = func(_ context.Context, _ *Store, got protocol.BackupRepository) error {
		if got.ID != local.ID || got.MountPath != local.MountPath {
			return errors.New("backup identity changed")
		}
		backupsVerified++
		return nil
	}
	if err := PrepareBondStorageChange(context.Background(), member, "member-backup", []string{"eth0"}); err != nil {
		t.Fatalf("member backup prepare: %v", err)
	}
	saved, err = vmhost.ReadBondStorageScope(member.dir, "member-backup")
	if err != nil || len(saved.BackupRepositories) != 1 || !saved.BackupRepositories[0].Affected || saved.BackupRepositories[0].LocalPath != local.MountPath {
		t.Fatalf("member backup scope = %+v %v", saved, err)
	}
	changedRepo := repo
	changedIdentity := *repo.Identity
	changedIdentity.FilesystemID = "changed-fs"
	changedRepo.Identity = &changedIdentity
	clusterBackupAuthorityMu.Lock()
	err = saveClusterBackupRepositories(master, clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{changedRepo.ID: changedRepo}})
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := RecoverBondStorageChange(context.Background(), member, "member-backup"); err == nil {
		t.Fatal("changed member backup authority accepted")
	}
	clusterBackupAuthorityMu.Lock()
	err = saveClusterBackupRepositories(master, clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{repo.ID: repo}})
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := RecoverBondStorageChange(context.Background(), member, "member-backup"); err != nil {
		t.Fatalf("member backup recovery retry: %v", err)
	}
	if backupsVerified < 2 {
		t.Fatalf("backup native identity checks = %d", backupsVerified)
	}
	run := protocol.BackupRun{OperationID: "run-1", Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1", RepositoryID: repo.ID, HostID: member.State.HostID, Stage: "running", Status: "pending", CreatedAt: time.Now().UTC()}
	clusterBackupAuthorityMu.Lock()
	err = saveClusterBackupRun(master, run)
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := currentBondStorageBackupAuthority(context.Background(), member, membership); err == nil {
		t.Fatal("pending master backup accepted")
	}
	run.Status = "succeeded"
	clusterBackupAuthorityMu.Lock()
	err = saveClusterBackupRun(master, run)
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := currentBondStorageBackupAuthority(context.Background(), member, membership); err != nil {
		t.Fatalf("settled backup authority: %v", err)
	}
	stale := membership
	stale.Generation++
	if _, err := currentBondStorageBackupAuthority(context.Background(), member, stale); err == nil {
		t.Fatal("stale membership accepted")
	}
	server.Close()
	if _, err := currentBondStorageBackupAuthority(context.Background(), member, membership); err == nil {
		t.Fatal("unreachable master accepted")
	}
}

func TestPrepareAndRecoverBackupDestinationsSimulated(t *testing.T) {
	for _, kind := range []string{protocol.BackupRepoKindSMB3, protocol.BackupRepoKindSFTP, protocol.BackupRepoKindS3} {
		t.Run(kind, func(t *testing.T) {
			s := seedBackupMaster(t)
			if err := s.Save(); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(s.dir, vmhost.JournalDir), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(s.dir, "network/management-network.json"), []byte(`{"operation_id":"op"}`), 0600); err != nil {
				t.Fatal(err)
			}
			repo := protocol.BackupRepository{ID: "backup-1", ClusterID: "cluster-1", Name: "Backup", Kind: kind, CredentialRef: "receipt-1"}
			switch kind {
			case protocol.BackupRepoKindSMB3:
				repo.SMBSource = &protocol.SMBStorageSource{Server: "smb.example.test", Share: "backups"}
				repo.SMBIdentity = &protocol.SMBStorageIdentity{Server: "smb.example.test", Share: "backups", MarkerID: strings.Repeat("a", 32)}
				repo.MountPath = t.TempDir()
			case protocol.BackupRepoKindSFTP:
				repo.SFTPSource = &protocol.BackupSFTPSource{Host: "sftp.example.test", Root: "/backups", HostKeySHA256: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
				repo.RemoteIdentity = &protocol.BackupRemoteIdentity{Fingerprint: strings.Repeat("b", 64)}
			case protocol.BackupRepoKindS3:
				repo.S3Source = &protocol.BackupS3Source{Endpoint: "https://127.0.0.1", Bucket: "backups"}
				repo.RemoteIdentity = &protocol.BackupRemoteIdentity{Fingerprint: strings.Repeat("c", 64)}
			}
			clusterBackupAuthorityMu.Lock()
			err := saveClusterBackupRepositories(s, clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{repo.ID: repo}})
			clusterBackupAuthorityMu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			bin, netDir := t.TempDir(), t.TempDir()
			if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			if err := os.MkdirAll(filepath.Join(netDir, "eth0", "device"), 0700); err != nil {
				t.Fatal(err)
			}
			stubBondStorageEnv(t, netDir, "")
			rotated := false
			bondStorageLookup = func(context.Context, string, string) ([]netip.Addr, error) {
				if rotated && kind == protocol.BackupRepoKindSFTP {
					return []netip.Addr{netip.MustParseAddr("192.0.2.34"), netip.MustParseAddr("2001:db8::34")}, nil
				}
				return []netip.Addr{netip.MustParseAddr("192.0.2.33"), netip.MustParseAddr("2001:db8::33")}, nil
			}
			bondStorageRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
				switch {
				case name == "findmnt":
					return []byte(`{"filesystems":[{"fstype":"cifs","options":"rw,ip=192.0.2.33"}]}`), nil
				case name == "ip" && strings.Contains(strings.Join(args, " "), "rule show"):
					return []byte(`[{"priority":0,"src":"all","table":"local"},{"priority":32766,"src":"all","table":"main"}]`), nil
				case name == "ip" && strings.Contains(strings.Join(args, " "), "route show"):
					return []byte(`[]`), nil
				case name == "ip" && strings.Contains(strings.Join(args, " "), "route get"):
					if strings.Contains(args[len(args)-1], ":") {
						return []byte(`[{"dev":"eth0","prefsrc":"2001:db8::1"}]`), nil
					}
					return []byte(`[{"dev":"eth0","prefsrc":"192.0.2.1"}]`), nil
				}
				return nil, errors.New("unexpected backup path probe")
			}
			deny, checks := false, 0
			bondStorageVerifyBackup = func(_ context.Context, _ *Store, got protocol.BackupRepository) error {
				if got.ID != repo.ID || got.Kind != repo.Kind || deny {
					return errors.New("backup native identity unavailable")
				}
				checks++
				return nil
			}
			if err := PrepareBondStorageChange(context.Background(), s, "op", []string{"eth0"}); err != nil {
				t.Fatalf("prepare: %v", err)
			}
			scope, err := vmhost.ReadBondStorageScope(s.dir, "op")
			if err != nil || len(scope.BackupRepositories) != 1 || !scope.BackupRepositories[0].Affected || scope.BackupRepositories[0].Repository.Kind != kind {
				t.Fatalf("saved scope = %+v %v", scope, err)
			}
			repo.Name = "Renamed backup"
			clusterBackupAuthorityMu.Lock()
			err = saveClusterBackupRepositories(s, clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{repo.ID: repo}})
			clusterBackupAuthorityMu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			deny = true
			if err := RecoverBondStorageChange(context.Background(), s, "op"); err == nil {
				t.Fatal("unverified backup path accepted")
			}
			if _, err := vmhost.ReadBondStorageScope(s.dir, "op"); err != nil {
				t.Fatalf("failed recovery lost fence: %v", err)
			}
			deny = false
			rotated = true
			if err := RecoverBondStorageChange(context.Background(), s, "op"); err != nil {
				t.Fatalf("recovery retry: %v", err)
			}
			if checks < 2 {
				t.Fatalf("backup identity checks = %d", checks)
			}
		})
	}
}

func TestBondStorageGuardBlocksLeaseRejoinEntrypoints(t *testing.T) {
	s := testStore(t)
	if err := os.WriteFile(filepath.Join(s.dir, "network/management-network.json"), []byte(`{"operation_id":"op","storage_guard":"op"}`), 0600); err != nil {
		t.Fatal(err)
	}
	checks := []struct {
		name string
		call func() error
	}{
		{"runtime", func() error { return ReconcileClusterLeaseRuntime(context.Background(), s) }},
		{"authority preparation", func() error {
			_, err := prepareClusterStorageLeaseHost(context.Background(), s, protocol.ClusterMembership{}, false)
			return err
		}},
		{"VM lease", func() error {
			_, err := clusterVMExecutionContextWithLeaseResources(context.Background(), s, protocol.VMCreateSpec{}, false)
			return err
		}},
	}
	for _, check := range checks {
		t.Run(check.name, func(t *testing.T) {
			if err := check.call(); err == nil || !strings.Contains(err.Error(), "fenced") {
				t.Fatalf("guard did not block rejoin: %v", err)
			}
		})
	}
}

func TestBondStorageGuardBlocksManagedAndBackupConsumers(t *testing.T) {
	s := testStore(t)
	if err := os.WriteFile(filepath.Join(s.dir, "network/management-network.json"), []byte(`{"operation_id":"op","storage_guard":"op"}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"vm-create", "storage-register", "snapshot-create", "vm-media", "cluster-migrate"} {
		result, err := runManagedCommand(context.Background(), nil, s, protocol.Command{OperationID: "test", Kind: kind})
		if err != nil || result.Status != "needs_attention" || !strings.Contains(result.Error, "fenced") {
			t.Fatalf("%s admitted: %+v %v", kind, result, err)
		}
	}
	result, err := executeBackupCommand(context.Background(), s.dir, s.State, protocol.Command{OperationID: "backup", Kind: "backup-now"})
	if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "fenced") {
		t.Fatalf("backup admitted: %+v %v", result, err)
	}
	response := acceptBackupRequest(context.Background(), s, BackupRequest{List: "orphans"})
	if response.Err == nil || !strings.Contains(response.Err.Error(), "fenced") {
		t.Fatalf("backup metadata admitted: %+v", response)
	}
	access := probePeerBackupRepository(context.Background(), s, protocol.BackupRepository{ID: "repo"})
	if access.Error == "" || access.Readable || access.Writable {
		t.Fatalf("peer backup probe admitted: %+v", access)
	}
}

func TestBondStorageGuardBlocksPeerMigration(t *testing.T) {
	s := testStore(t)
	if err := os.WriteFile(filepath.Join(s.dir, "network/management-network.json"), []byte(`{"operation_id":"op","storage_guard":"op"}`), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := clusterVMMigrateLocal(context.Background(), s, clusterVMMigrateStep{Step: "import"})
	if err == nil || !strings.Contains(err.Error(), "fenced") {
		t.Fatalf("migration admitted: %v", err)
	}
}

func TestBondStorageGuardDrainsPeerProbeLease(t *testing.T) {
	s := testStore(t)
	if err := os.WriteFile(filepath.Join(s.dir, "network/management-network.json"), []byte(`{"operation_id":"op"}`), 0600); err != nil {
		t.Fatal(err)
	}
	_, release, err := vmhost.WithBondStorageConsumer(context.Background(), s.dir)
	if err != nil {
		t.Fatal(err)
	}
	key := "bond-guard-probe"
	if err := holdClusterProbeLock(key, t.TempDir(), 0, release); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { releaseClusterProbeLock(key) })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := vmhost.BeginBondStorageGuard(ctx, s.dir, "op"); err == nil {
		t.Fatal("guard passed active probe")
	}
	releaseClusterProbeLock(key)
	if err := vmhost.BeginBondStorageGuard(context.Background(), s.dir, "op"); err != nil {
		t.Fatal(err)
	}
}

func TestFencedReservedBackupSettlesInsteadOfWedging(t *testing.T) {
	lab := promotionLab(t, 1)
	master := lab.host("master-1")
	mount := t.TempDir()
	setTestPromotionBackupMount(t, mount)
	if _, err := upsertTestBackupRepository(master, protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	}); err != nil {
		t.Fatal(err)
	}
	cmd := protocol.Command{OperationID: "fenced-backup", Kind: protocol.BackupKindBackupNow,
		VM:     &protocol.VMCreateSpec{ID: "vm-1", ClusterID: "cluster-1", HostID: master.State.HostID},
		Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1"}}
	if err := applyResponse(master, protocol.ReportResponse{Commands: []protocol.Command{cmd}}); err != nil {
		t.Fatal(err)
	}
	seedCoreVM(t, master, "vm-1", "app")
	if err := ensureBackupRunReserved(master, cmd); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(master.dir, "network/management-network.json"), []byte(`{"operation_id":"op","storage_guard":"op"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if !bondStorageFenced(master.dir) {
		t.Fatal("fence not observed")
	}
	result, err := executeBackupCommand(context.Background(), master.dir, master.State, cmd)
	if err != nil || result.Status != "failed" {
		t.Fatalf("fenced backup result: %+v %v", result, err)
	}
	if run, err := loadClusterBackupRun(master, cmd.OperationID); err != nil || run.Status != "failed" {
		t.Fatalf("reserved run left unsettled: %+v %v", run, err)
	}
}

// The fake lookup retains the production uid/gid checks against temporary files.
func TestPrepareAndRecoverNFSSimulated(t *testing.T) {
	oldSanlockLookup := vmhost.SanlockUserLookup
	vmhost.SanlockUserLookup = func(string) (*user.User, error) {
		return &user.User{Uid: strconv.Itoa(os.Getuid()), Gid: strconv.Itoa(os.Getgid())}, nil
	}
	t.Cleanup(func() { vmhost.SanlockUserLookup = oldSanlockLookup })
	const vmID = "11111111-1111-4111-8111-111111111111"
	s := seedBackupMaster(t)
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	peer, err := loadClusterPeer(s)
	if err != nil {
		t.Fatal(err)
	}
	for i := range peer.Membership.Members {
		if peer.Membership.Members[i].HostID == s.State.HostID {
			peer.Membership.Members[i].SanlockHostID = 1
			peer.Membership.Members[i].Watchdog = &protocol.ClusterHostWatchdog{Kind: protocol.ClusterWatchdogSoftware, Device: "watchdog0", TimeoutSeconds: 30}
		}
	}
	if err := saveClusterPeer(s, peer); err != nil {
		t.Fatal(err)
	}
	repo := labSharedStorage(t)
	repo.HostID = s.State.HostID
	writeAppliedClusterStorage(t, s, repo)
	setLabStorageLease(t, s, labStorageLease("cluster-1", repo.ID))
	backup := protocol.BackupRepository{ID: "backup-1", ClusterID: "cluster-1", Name: "Backup", Kind: protocol.BackupRepoKindNFS, Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/backup"}, Identity: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/backup", FilesystemID: "backup-fs"}, MountPath: t.TempDir()}
	clusterBackupAuthorityMu.Lock()
	err = saveClusterBackupRepositories(s, clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{backup.ID: backup}})
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	spec := labSpec(vmID, s.State.HostID)
	writeAppliedClusterVMSpec(t, s, spec)
	journalPath := filepath.Join(s.dir, vmhost.JournalDir, "vm-"+vmID+".json")
	data, err := os.ReadFile(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	var journal map[string]any
	if err := json.Unmarshal(data, &journal); err != nil {
		t.Fatal(err)
	}
	imagePath := filepath.Join(repo.Path, "nex/vms", vmID, "disk.qcow2")
	journal["disks"] = []string{imagePath}
	data, err = json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(journalPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, "network/management-network.json"), []byte(`{"operation_id":"op"}`), 0600); err != nil {
		t.Fatal(err)
	}
	leaseDir := filepath.Join(repo.Path, ".nex-sanlock")
	if err := os.Mkdir(leaseDir, 0770); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(leaseDir, 0770); err != nil {
		t.Fatal(err)
	}
	leasePath := filepath.Join(leaseDir, "lockspace")
	if err := os.WriteFile(leasePath, make([]byte, 1<<20), 0600); err != nil {
		t.Fatal(err)
	}
	control, bin, module := t.TempDir(), t.TempDir(), t.TempDir()
	for _, item := range []struct{ name, value string }{{"lockspace", "joined"}, {"authority", "active"}} {
		if err := os.WriteFile(filepath.Join(control, item.name), []byte(item.value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("BOND_TEST_CONTROL", control)
	t.Setenv("BOND_TEST_AGENT", s.dir)
	t.Setenv("BOND_TEST_LOCKSPACE", protocol.ClusterStorageLeaseLockspaceName("cluster-1", repo.ID))
	t.Setenv("BOND_TEST_LEASE", leasePath)
	t.Setenv("PYTHONPATH", module)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	python := `import os
c=os.environ["BOND_TEST_CONTROL"]
def state(): return open(os.path.join(c,"lockspace")).read().strip()
def write(v): open(os.path.join(c,"lockspace"),"w").write(v)
HOST_UNKNOWN,HOST_FREE,HOST_LIVE,HOST_FAIL,HOST_DEAD=0,1,2,3,4
def read_lockspace(path,offset=0): return {"lockspace":os.environ["BOND_TEST_LOCKSPACE"].encode()}
def inq_lockspace(name,host,path,**kw): return state()=="joined"
def rem_lockspace(name,host,path,**kw):
    text=open(os.path.join(os.environ["BOND_TEST_AGENT"],"network/management-network.json")).read()
    if '"leaving"' not in text or '"storage_scope"' not in text or os.path.exists(os.path.join(c,"fail-remove")): raise RuntimeError("leave")
    write("left")
def add_lockspace(name,host,path,**kw):
    if os.path.exists(os.path.join(c,"fail-join")): raise RuntimeError("join")
    write("joined")
def get_hosts(name,host): return [{"host_id":host,"generation":1,"timestamp":1,"io_timeout":10,"flags":HOST_LIVE}]
def get_lockspaces():
    return [{"path":os.environ["BOND_TEST_LEASE"],"host_id":1,"flags":0}] if state()=="joined" else []
`
	if err := os.WriteFile(filepath.Join(module, "sanlock.py"), []byte(python), 0600); err != nil {
		t.Fatal(err)
	}
	writeCommand := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	writeCommand("virsh", fmt.Sprintf(`case "$3" in
list) echo "%s";;
domstate) echo "shut off";;
dumpxml) echo '<domain><uuid>%s</uuid><devices><disk type="file" device="disk"><source file="%s"/></disk></devices></domain>';;
domjobinfo) echo 'error: Requested operation is not valid: domain is not running' >&2; exit 1;;
*) exit 1;; esac`, vmID, vmID, imagePath))
	writeCommand("systemctl", `case "$1" in
show) printf 'LoadState=loaded\nActiveState=%s\nMainPID=1\n' "$(cat "$BOND_TEST_CONTROL/authority")";;
stop) case "$2" in nex-storage-authority-*.service) ;; *) exit 4;; esac
  grep -q '"storage_scope"' "$BOND_TEST_AGENT/network/management-network.json" || exit 2
  echo inactive > "$BOND_TEST_CONTROL/authority"
  printf 'stop %s\n' "$2" >> "$BOND_TEST_CONTROL/actions";;
*) exit 1;; esac`)
	netDir, proc := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(netDir, "eth0", "device"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(proc, "42", "fd"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proc, "42", "maps"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/sbin/sanlock", filepath.Join(proc, "42", "exe")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(leasePath, filepath.Join(proc, "42", "fd", "1")); err != nil {
		t.Fatal(err)
	}
	stubBondStorageEnv(t, netDir, proc)
	setAgentSeam(t, &validateClusterLeaseStorageAccess, validateClusterLeaseStorageAccess)
	setAgentSeam(t, &checkSanlockWatchdogReady, checkSanlockWatchdogReady)
	setAgentSeam(t, &holdClusterStorageAuthorityLease, holdClusterStorageAuthorityLease)
	bondStorageLookup = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
	}
	bondStorageRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch {
		case name == "findmnt":
			return []byte(`{"filesystems":[{"fstype":"nfs4","options":"rw,addr=192.0.2.10"}]}`), nil
		case name == "ip" && strings.Contains(strings.Join(args, " "), "rule show"):
			return []byte(`[{"priority":0,"src":"all","table":"local"},{"priority":32766,"src":"all","table":"main"}]`), nil
		case name == "ip" && strings.Contains(strings.Join(args, " "), "route show"):
			return []byte(`[]`), nil
		case name == "ip" && strings.Contains(strings.Join(args, " "), "route get"):
			return []byte(`[{"dev":"eth0","prefsrc":"192.0.2.1"}]`), nil
		}
		return nil, errors.New("unexpected path probe")
	}
	badIdentity := false
	backupChecks := 0
	bondStorageVerifyBackup = func(_ context.Context, _ *Store, got protocol.BackupRepository) error {
		if got.ID != backup.ID || got.MountPath != backup.MountPath || got.Identity == nil || got.Identity.FilesystemID != backup.Identity.FilesystemID {
			return errors.New("backup identity changed")
		}
		backupChecks++
		return nil
	}
	validateClusterLeaseStorageAccess = func(_ context.Context, item protocol.StorageRegistration) (protocol.StorageRegistration, error) {
		if badIdentity {
			identity := *item.Identity.NFS
			identity.FilesystemID = "changed"
			item.Identity.NFS = &identity
		}
		return item, nil
	}
	watchdogChecks, holds := 0, 0
	checkSanlockWatchdogReady = func(_ context.Context, w protocol.ClusterHostWatchdog) (vmhost.SanlockWatchdogStatus, error) {
		watchdogChecks++
		return vmhost.SanlockWatchdogStatus{Device: w.Device, Kind: w.Kind, DeviceOpen: true}, nil
	}
	holdClusterStorageAuthorityLease = func(context.Context, *Store) error {
		holds++
		return os.WriteFile(filepath.Join(control, "authority"), []byte("active"), 0600)
	}
	if err := PrepareBondStorageChange(context.Background(), s, "op", []string{"eth0"}); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	scope, err := vmhost.ReadBondStorageScope(s.dir, "op")
	if err != nil || len(scope.NFS) != 1 || scope.NFS[0].RepositoryID != repo.ID || scope.NFS[0].Stage != "left" || !scope.AuthorityReleased || len(scope.BackupRepositories) != 1 || !scope.BackupRepositories[0].Affected || scope.BackupRepositories[0].LocalPath != backup.MountPath {
		t.Fatalf("saved scope = %+v %v", scope, err)
	}
	changedBackup := backup
	changedBackup.Source.Export = "/changed-backup"
	changedIdentity := *backup.Identity
	changedIdentity.Export = changedBackup.Source.Export
	changedBackup.Identity = &changedIdentity
	clusterBackupAuthorityMu.Lock()
	err = saveClusterBackupRepositories(s, clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{changedBackup.ID: changedBackup}})
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := RecoverBondStorageChange(context.Background(), s, "op"); err == nil {
		t.Fatal("changed backup authority accepted")
	}
	clusterBackupAuthorityMu.Lock()
	err = saveClusterBackupRepositories(s, clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{backup.ID: backup}})
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	badIdentity = true
	if err := RecoverBondStorageChange(context.Background(), s, "op"); err == nil {
		t.Fatal("changed NFS identity accepted")
	}
	badIdentity = false
	if err := os.WriteFile(filepath.Join(control, "fail-join"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := RecoverBondStorageChange(context.Background(), s, "op"); err == nil {
		t.Fatal("interrupted join succeeded")
	}
	if _, err := vmhost.ReadBondStorageScope(s.dir, "op"); err != nil {
		t.Fatalf("failed rejoin lost scope: %v", err)
	}
	if err := os.Remove(filepath.Join(control, "fail-join")); err != nil {
		t.Fatal(err)
	}
	if err := RecoverBondStorageChange(context.Background(), s, "op"); err != nil {
		t.Fatalf("retry recovery: %v", err)
	}
	if holds == 0 || watchdogChecks < 2 || backupChecks < 2 {
		t.Fatalf("authority/watchdog/backup not restored: holds=%d checks=%d backups=%d", holds, watchdogChecks, backupChecks)
	}
	if err := os.WriteFile(filepath.Join(control, "fail-remove"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := PrepareBondStorageChange(context.Background(), s, "op", []string{"eth0"}); err == nil {
		t.Fatal("interrupted leave succeeded")
	}
	scope, err = vmhost.ReadBondStorageScope(s.dir, "op")
	if err != nil || len(scope.NFS) != 1 || scope.NFS[0].Stage != "leaving" || scope.NFS[0].RepositoryID != repo.ID {
		t.Fatalf("interrupted leave lost scope: %+v %v", scope, err)
	}
	if err := os.Remove(filepath.Join(control, "fail-remove")); err != nil {
		t.Fatal(err)
	}
	if err := PrepareBondStorageChange(context.Background(), s, "op", []string{"eth9"}); err == nil {
		t.Fatal("same operation accepted a different affected scope")
	}
	scope, err = vmhost.ReadBondStorageScope(s.dir, "op")
	if err != nil || len(scope.NFS) != 1 || scope.NFS[0].RepositoryID != repo.ID {
		t.Fatalf("different retry changed saved scope: %+v %v", scope, err)
	}
	if err := PrepareBondStorageChange(context.Background(), s, "op", []string{"eth0"}); err != nil {
		t.Fatalf("interrupted leave exact retry: %v", err)
	}
	if err := RecoverBondStorageChange(context.Background(), s, "op"); err != nil {
		t.Fatalf("retry recovery: %v", err)
	}
	actions, err := os.ReadFile(filepath.Join(control, "actions"))
	if err != nil {
		t.Fatal(err)
	}
	resource, err := vmhost.SanlockAuthorityLease("cluster-1", protocol.ClusterStorageLeaseLockspaceName("cluster-1", repo.ID), repo.Path)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(resource.Lockspace + "\x00" + resource.Key + "\x00" + resource.Path + "\x00" + strconv.FormatUint(resource.Offset, 10)))
	want := fmt.Sprintf("stop nex-storage-authority-%x.service", digest[:12])
	for _, line := range strings.Split(strings.TrimSpace(string(actions)), "\n") {
		if line != want {
			t.Fatalf("unrelated native service: %s", line)
		}
	}
	clusterPeerMu.Lock()
	peer, err = loadClusterPeer(s)
	if err == nil {
		peer.Membership.StorageLease = nil
		err = saveClusterPeer(s, peer)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, "network/management-network.json"), []byte(`{"operation_id":"op-unleased"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := PrepareBondStorageChange(context.Background(), s, "op-unleased", []string{"eth0"}); err == nil {
		t.Fatal("unleased NFS with a live lockspace was accepted")
	}
	_, release, err := vmhost.WithBondStorageConsumer(context.Background(), s.dir)
	if err != nil {
		t.Fatalf("unleased refusal retained fence: %v", err)
	}
	release()
	if err := os.WriteFile(filepath.Join(control, "lockspace"), []byte("left"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(proc, "42", "fd", "1")); err != nil {
		t.Fatal(err)
	}
	if err := PrepareBondStorageChange(context.Background(), s, "op-unleased", []string{"eth0"}); err != nil {
		t.Fatalf("unleased NFS prepare: %v", err)
	}
	unleased, err := vmhost.ReadBondStorageScope(s.dir, "op-unleased")
	if err != nil || len(unleased.NFS) != 0 || len(unleased.FileRepositories) != 1 || unleased.FileRepositories[0].Kind != protocol.StorageKindNFS {
		t.Fatalf("unleased saved scope = %+v %v", unleased, err)
	}
	if err := RecoverBondStorageChange(context.Background(), s, "op-unleased"); err != nil {
		t.Fatalf("unleased NFS recovery: %v", err)
	}
	after, err := os.ReadFile(filepath.Join(control, "actions"))
	if err != nil || string(after) != string(actions) {
		t.Fatalf("unleased NFS disturbed authority: %s %v", after, err)
	}
}

func TestPrepareAndRecoverSharedLVMSimulated(t *testing.T) {
	const vg = "nex_0123456789abcdef0123456789abcdef"
	const vgUUID = "Xy3abc-1234-5678-9abc-def0-1234-567890"
	const wwid = "3600508b400105e210000900000490000"
	const vmID = "11111111-1111-4111-8111-111111111111"
	const lvName = "nex-11111111-1111-4111-8111-111111111111-disk0"
	s := seedBackupMaster(t)
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	peer, err := loadClusterPeer(s)
	if err != nil {
		t.Fatal(err)
	}
	for i := range peer.Membership.Members {
		if peer.Membership.Members[i].HostID == s.State.HostID {
			peer.Membership.Members[i].Watchdog = &protocol.ClusterHostWatchdog{Kind: protocol.ClusterWatchdogSoftware, Device: "watchdog0", TimeoutSeconds: 30}
		}
	}
	if err := saveClusterPeer(s, peer); err != nil {
		t.Fatal(err)
	}
	registration := protocol.StorageRegistration{
		ID: "repo-1", ClusterID: "cluster-1", HostID: s.State.HostID, Name: "shared", Path: "/dev/" + vg, Kind: protocol.StorageKindISCSI, Generation: 1,
		Source:   protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: "192.0.2.20", TargetIQN: "iqn.2026-01.test:shared", LUN: 1, WWID: wwid, Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: vg}},
		Identity: protocol.StorageIdentity{ISCSI: &protocol.ISCSIStorageIdentity{TargetIQN: "iqn.2026-01.test:shared", LUN: 1, WWID: wwid, VolumeGroupUUID: vgUUID}},
	}
	writeAppliedClusterStorage(t, s, registration)
	spec := labSpec(vmID, s.State.HostID)
	writeAppliedClusterVMSpec(t, s, spec)
	vmJournal := filepath.Join(s.dir, vmhost.JournalDir, "vm-"+vmID+".json")
	data, err := os.ReadFile(vmJournal)
	if err != nil {
		t.Fatal(err)
	}
	var journal map[string]any
	if err := json.Unmarshal(data, &journal); err != nil {
		t.Fatal(err)
	}
	journal["disks"] = []string{"/dev/" + vg + "/" + lvName}
	data, err = json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vmJournal, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, "network/management-network.json"), []byte(`{"operation_id":"op"}`), 0600); err != nil {
		t.Fatal(err)
	}

	control, bin := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(control, "lockspace"), []byte("joined"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(control, "lv"), []byte("ey"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(control, "vg-uuid"), []byte(vgUUID), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BOND_TEST_CONTROL", control)
	t.Setenv("BOND_TEST_AGENT", s.dir)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	writeCommand := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	session := "Target: iqn.2026-01.test:shared (non-flash)\nCurrent Portal: 192.0.2.20:3260,1\nPersistent Portal: 192.0.2.20:3260,1\nIface Transport: tcp\nSID: 7\niSCSI Connection State: LOGGED IN\niSCSI Session State: LOGGED_IN\nInternal iscsid Session State: NO CHANGE\n"
	writeCommand("iscsiadm", "cat <<'EOF'\n"+session+"EOF")
	writeCommand("virsh", fmt.Sprintf(`case "$3" in
list) echo "%s";;
domstate) echo "shut off";;
dumpxml) echo '<domain><uuid>%s</uuid><devices><disk type="block" device="disk"><source dev="/dev/%s/%s"/></disk></devices></domain>';;
domjobinfo) echo 'error: Requested operation is not valid: domain is not running' >&2; exit 1;;
*) exit 1;; esac`, vmID, vmID, vg, lvName))
	writeCommand("lsblk", `echo '{"blockdevices":[{"path":"/dev/sdz","type":"disk","uuid":"012345-6789-abcd-ef01-2345-6789-abcdef","wwn":"`+wwid+`","fstype":"LVM2_member","hctl":"4:0:0:1"}]}'`)
	writeCommand("vgs", `printf '%s|sanlock|1000|500|/dev/sdz\n' "$(cat "$BOND_TEST_CONTROL/vg-uuid")"`)
	writeCommand("lvs", fmt.Sprintf(`mode=$(cat "$BOND_TEST_CONTROL/lv")
if [ "$mode" = n ]; then active=0; else active=1; fi
printf '%%s|lv-uuid|%%s||0\n' '%s' "$active"`, lvName))
	writeCommand("lvmlockctl", fmt.Sprintf(`[ "$(cat "$BOND_TEST_CONTROL/lockspace")" = joined ] || exit 0
echo 'info=ls vg_name=%s vg_uuid=%s lm_type=sanlock create_done=1 create_fail=0'
mode=$(cat "$BOND_TEST_CONTROL/lv")
[ "$mode" = n ] || echo 'info=r name=lv-uuid type=lv mode=ex'`, vg, vgUUID))
	writeCommand("lvchange", fmt.Sprintf(`[ "$1" = --activate ] || exit 1
if [ "$2" = n ]; then
  grep -q '"storage_scope"' "$BOND_TEST_AGENT/network/management-network.json" || exit 2
  grep -q '"lv-uuid"' "$BOND_TEST_AGENT/network/management-network.json" || exit 3
fi
printf '%%s' "$2" > "$BOND_TEST_CONTROL/lv"
printf 'lvchange %%s %%s\n' "$2" "$3" >> "$BOND_TEST_CONTROL/actions"`))
	writeCommand("vgchange", `case "$1" in
--lockstop) grep -q '"leaving"' "$BOND_TEST_AGENT/network/management-network.json" || exit 2; [ ! -e "$BOND_TEST_CONTROL/fail-stop" ] || exit 3; echo left > "$BOND_TEST_CONTROL/lockspace";;
--lockstart) [ ! -e "$BOND_TEST_CONTROL/fail-start" ] || exit 3; echo joined > "$BOND_TEST_CONTROL/lockspace";;
*) exit 1;; esac
printf 'vgchange %s %s\n' "$1" "$2" >> "$BOND_TEST_CONTROL/actions"`)

	netDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(netDir, "eth0", "device"), 0700); err != nil {
		t.Fatal(err)
	}
	stubBondStorageEnv(t, netDir, "")
	setAgentSeam(t, &validateClusterLeaseStorageAccess, validateClusterLeaseStorageAccess)
	setAgentSeam(t, &checkSanlockWatchdogReady, checkSanlockWatchdogReady)
	bondStorageRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch {
		case name == "iscsiadm":
			return []byte(session), nil
		case name == "ip" && strings.Contains(strings.Join(args, " "), "rule show"):
			return []byte(`[{"priority":0,"src":"all","table":"local"},{"priority":32766,"src":"all","table":"main"}]`), nil
		case name == "ip" && strings.Contains(strings.Join(args, " "), "route show"):
			return []byte(`[]`), nil
		case name == "ip" && strings.Contains(strings.Join(args, " "), "route get"):
			return []byte(`[{"dev":"eth0","prefsrc":"192.0.2.1"}]`), nil
		}
		return nil, errors.New("unexpected path probe")
	}
	validateClusterLeaseStorageAccess = func(_ context.Context, item protocol.StorageRegistration) (protocol.StorageRegistration, error) {
		return item, nil
	}
	watchdogChecks := 0
	checkSanlockWatchdogReady = func(_ context.Context, w protocol.ClusterHostWatchdog) (vmhost.SanlockWatchdogStatus, error) {
		watchdogChecks++
		return vmhost.SanlockWatchdogStatus{Device: w.Device, Kind: w.Kind, DeviceOpen: true}, nil
	}
	if err := PrepareBondStorageChange(context.Background(), s, "op", []string{"eth0"}); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	scope, err := vmhost.ReadBondStorageScope(s.dir, "op")
	if err != nil || len(scope.VolumeGroups) != 1 || len(scope.VolumeGroups[0].Volumes) != 1 || scope.VolumeGroups[0].Volumes[0].UUID != "lv-uuid" || scope.VolumeGroups[0].Stage != "left" {
		t.Fatalf("saved scope = %+v, %v", scope, err)
	}
	if err := os.WriteFile(filepath.Join(control, "vg-uuid"), []byte("wrong-uuid"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := RecoverBondStorageChange(context.Background(), s, "op"); err == nil {
		t.Fatal("changed LUN identity accepted")
	}
	if err := os.WriteFile(filepath.Join(control, "vg-uuid"), []byte(vgUUID), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(control, "fail-start"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := RecoverBondStorageChange(context.Background(), s, "op"); err == nil {
		t.Fatal("interrupted rejoin succeeded")
	}
	if _, err := vmhost.ReadBondStorageScope(s.dir, "op"); err != nil {
		t.Fatalf("failed rejoin lost scope: %v", err)
	}
	if err := os.Remove(filepath.Join(control, "fail-start")); err != nil {
		t.Fatal(err)
	}
	if err := RecoverBondStorageChange(context.Background(), s, "op"); err != nil {
		t.Fatalf("retry recovery: %v", err)
	}
	mode, err := os.ReadFile(filepath.Join(control, "lv"))
	if err != nil || string(mode) != "ey" || watchdogChecks < 2 {
		t.Fatalf("LV/watchdog not restored: mode=%s checks=%d err=%v", mode, watchdogChecks, err)
	}
	if err := os.WriteFile(filepath.Join(control, "fail-stop"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := PrepareBondStorageChange(context.Background(), s, "op", []string{"eth0"}); err == nil {
		t.Fatal("interrupted leave succeeded")
	}
	scope, err = vmhost.ReadBondStorageScope(s.dir, "op")
	if err != nil || scope.VolumeGroups[0].Stage != "leaving" || scope.VolumeGroups[0].Volumes[0].UUID != "lv-uuid" {
		t.Fatalf("interrupted leave lost exact scope: %+v %v", scope, err)
	}
	if err := os.Remove(filepath.Join(control, "fail-stop")); err != nil {
		t.Fatal(err)
	}
	if err := PrepareBondStorageChange(context.Background(), s, "op", []string{"eth0"}); err != nil {
		t.Fatalf("interrupted leave exact retry: %v", err)
	}
	if err := RecoverBondStorageChange(context.Background(), s, "op"); err != nil {
		t.Fatalf("retry recovery: %v", err)
	}
	mode, err = os.ReadFile(filepath.Join(control, "lv"))
	if err != nil || string(mode) != "ey" {
		t.Fatalf("interrupted leave lost activation: %s %v", mode, err)
	}
	actions, err := os.ReadFile(filepath.Join(control, "actions"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(actions)), "\n") {
		if !strings.HasSuffix(line, vg) && !strings.HasSuffix(line, vg+"/"+lvName) {
			t.Fatalf("unrelated native target: %s", line)
		}
	}
}

func TestBondStorageOpenFiles(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "affected")
	other := filepath.Join(base, "other")
	proc := filepath.Join(base, "proc")
	for _, dir := range []string{root, other, filepath.Join(proc, "42", "fd")} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	stubBondStorageEnv(t, "", proc)
	maps := filepath.Join(proc, "42", "maps")
	if err := os.WriteFile(maps, nil, 0600); err != nil {
		t.Fatal(err)
	}
	fd := filepath.Join(proc, "42", "fd", "1")
	if err := os.Symlink(filepath.Join(other, "image"), fd); err != nil {
		t.Fatal(err)
	}
	check := func(leases map[string]bool) error {
		return checkBondStorageOpenFiles(context.Background(), []string{root}, leases)
	}
	if err := check(nil); err != nil {
		t.Fatalf("unrelated descriptor: %v", err)
	}
	bondStorageSameMountNS = func(string) (bool, error) { return false, nil }
	if err := check(nil); err == nil {
		t.Fatal("unknown mount namespace accepted")
	}
	bondStorageSameMountNS = func(string) (bool, error) { return true, nil }
	alias := filepath.Join(base, "alias")
	bondStorageMountInfo = func() ([]byte, error) {
		return []byte("1 0 0:1 / / rw - rootfs rootfs rw\n2 1 0:1 " + root + " " + alias + " rw - rootfs rootfs rw\n"), nil
	}
	if err := os.Remove(fd); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(alias, "image"), fd); err != nil {
		t.Fatal(err)
	}
	if err := check(nil); err == nil {
		t.Fatal("affected bind mount descriptor accepted")
	}
	bondStorageMountInfo = func() ([]byte, error) { return []byte("1 0 0:1 / / rw - rootfs rootfs rw\n"), nil }
	if err := os.Remove(fd); err != nil {
		t.Fatal(err)
	}
	image := filepath.Join(root, "image")
	if err := os.Symlink(image, fd); err != nil {
		t.Fatal(err)
	}
	if err := check(nil); err == nil {
		t.Fatal("affected descriptor accepted")
	}
	if err := os.Remove(fd); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(maps, []byte("1000-2000 r--p 0000 00:00 1 "+image+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := check(nil); err == nil {
		t.Fatal("affected mapping accepted")
	}
	if err := os.WriteFile(maps, nil, 0600); err != nil {
		t.Fatal(err)
	}
	lease := filepath.Join(root, ".nex-sanlock", "lockspace")
	if err := os.Symlink(lease, fd); err != nil {
		t.Fatal(err)
	}
	if err := check(map[string]bool{lease: true}); err == nil {
		t.Fatal("unidentified lease holder accepted")
	}
	if err := os.Symlink("/usr/sbin/sanlock", filepath.Join(proc, "42", "exe")); err != nil {
		t.Fatal(err)
	}
	if err := check(map[string]bool{lease: true}); err != nil {
		t.Fatalf("known sanlock lease holder: %v", err)
	}
}

func TestBondStorageNoLockspaces(t *testing.T) {
	base := t.TempDir()
	root, other := filepath.Join(base, "affected"), filepath.Join(base, "other")
	for _, dir := range []string{root, other} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "lease"), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	stubBondStorageEnv(t, "", "")
	output := `[]`
	bondStorageSanlockList = func(context.Context) ([]byte, error) { return []byte(output), nil }
	check := func() error { return bondStorageNoLockspaces(context.Background(), []string{root}) }
	if err := check(); err != nil {
		t.Fatalf("empty lockspace inventory: %v", err)
	}
	output = fmt.Sprintf(`[{"path":%q,"host_id":1,"flags":0}]`, filepath.Join(other, "lease"))
	if err := check(); err != nil {
		t.Fatalf("unrelated lockspace: %v", err)
	}
	output = fmt.Sprintf(`[{"path":%q,"host_id":1,"flags":0}]`, filepath.Join(root, "lease"))
	if err := check(); err == nil {
		t.Fatal("affected lockspace accepted")
	}
	alias := filepath.Join(base, "alias")
	if err := os.Mkdir(alias, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(alias, "lease"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	bondStorageMountInfo = func() ([]byte, error) {
		return []byte("1 0 0:1 / / rw - rootfs rootfs rw\n2 1 0:1 " + root + " " + alias + " rw - rootfs rootfs rw\n"), nil
	}
	output = fmt.Sprintf(`[{"path":%q,"host_id":1,"flags":1}]`, filepath.Join(alias, "lease"))
	if err := check(); err == nil {
		t.Fatal("affected alias lockspace accepted")
	}
	output = `null`
	if err := check(); err == nil {
		t.Fatal("unknown lockspace inventory accepted")
	}
}

func TestBondAgentStorageIdle(t *testing.T) {
	s := testStore(t)
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	check := func() error { return checkBondAgentStorageIdle(context.Background(), s, "management-op", nil, nil) }
	if err := check(); err != nil {
		t.Fatalf("idle agent: %v", err)
	}
	s.State.Journal["backup-op"] = JournalEntry{Status: "pending", Command: &protocol.Command{Kind: "backup-now", OperationID: "backup-op"}}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if err := check(); err == nil {
		t.Fatal("pending work accepted")
	}
	s.State.Journal["backup-op"] = JournalEntry{Status: "running", Command: &protocol.Command{Kind: "backup-now", OperationID: "backup-op"}}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if err := check(); err == nil {
		t.Fatal("unknown work status accepted")
	}
	delete(s.State.Journal, "backup-op")
	s.State.Journal["apply-op"] = JournalEntry{Status: "pending", Command: &protocol.Command{Kind: "management-network", OperationID: "apply-op", ManagementNetwork: &protocol.ManagementNetworkRequest{OperationID: "apply-op", Action: "apply", ChangeID: "management-op"}}}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if err := check(); err != nil {
		t.Fatalf("executing apply counted as unsettled work: %v", err)
	}
	s.State.Journal["large-op"] = JournalEntry{Status: "succeeded", Error: strings.Repeat("x", 16<<20+4096)}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if err := check(); err != nil {
		t.Fatalf("large settled journal rejected: %v", err)
	}
	delete(s.State.Journal, "large-op")
	if err := os.WriteFile(filepath.Join(s.dir, "state.json"), []byte(`{"journal":{}}garbage`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := check(); err == nil {
		t.Fatal("trailing data after journal accepted")
	}
	if err := os.WriteFile(filepath.Join(s.dir, "state.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := check(); err == nil {
		t.Fatal("unreadable journal accepted")
	}
}

func TestRecoverBondStorageChangeRejectsUnknownMembership(t *testing.T) {
	s := testStore(t)
	record := `{"operation_id":"op","storage_guard":"op","storage_scope":{"cluster_id":"cluster","host_id":"host","membership_generation":1}}`
	if err := os.WriteFile(filepath.Join(s.dir, "network/management-network.json"), []byte(record), 0600); err != nil {
		t.Fatal(err)
	}
	if err := RecoverBondStorageChange(context.Background(), s, "op"); err == nil {
		t.Fatal("recovered without current membership")
	}
	if _, err := vmhost.ReadBondStorageScope(s.dir, "op"); err != nil {
		t.Fatalf("failed recovery lost fence: %v", err)
	}
}

func TestPrepareBondStorageChangeClearsUnpreparedFenceOnRefusal(t *testing.T) {
	s := testStore(t)
	if err := os.WriteFile(filepath.Join(s.dir, "network/management-network.json"), []byte(`{"operation_id":"op"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := PrepareBondStorageChange(context.Background(), s, "op", []string{"eth0"}); err == nil {
		t.Fatal("missing membership accepted")
	}
	_, release, err := vmhost.WithBondStorageConsumer(context.Background(), s.dir)
	if err != nil {
		t.Fatalf("unprepared refusal retained fence: %v", err)
	}
	release()
}

func TestReconcileBondStorageChangeWaitsForTerminalNetwork(t *testing.T) {
	for _, stage := range []string{protocol.ManagementNetworkStaged, protocol.ManagementNetworkApplied, protocol.ManagementNetworkCancelled, "unknown"} {
		t.Run(stage, func(t *testing.T) {
			s := testStore(t)
			record := fmt.Sprintf(`{"operation_id":"op","storage_guard":"op","stage":%q}`, stage)
			if err := os.WriteFile(filepath.Join(s.dir, "network/management-network.json"), []byte(record), 0600); err != nil {
				t.Fatal(err)
			}
			err := ReconcileBondStorageChange(context.Background(), s)
			if stage == "unknown" && err == nil {
				t.Fatal("unknown stage accepted")
			}
			if stage != "unknown" && err != nil {
				t.Fatal(err)
			}
			_, release, admissionErr := vmhost.WithBondStorageConsumer(context.Background(), s.dir)
			if stage == protocol.ManagementNetworkCancelled || stage == protocol.ManagementNetworkStaged {
				if admissionErr != nil {
					t.Fatalf("terminal pre-scope fence remained: %v", admissionErr)
				}
				release()
			} else if admissionErr == nil {
				release()
				t.Fatal("nonterminal or unknown fence cleared")
			}
		})
	}
}

func TestPrepareBondStorageChangeEmptyScopeAndRecover(t *testing.T) {
	s := seedBackupMaster(t)
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(s.dir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, "network/management-network.json"), []byte(`{"operation_id":"op"}`), 0600); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := PrepareBondStorageChange(context.Background(), s, "op", []string{"eth0"}); err != nil {
		t.Fatalf("prepare empty scope: %v", err)
	}
	if _, _, err := vmhost.WithBondStorageConsumer(context.Background(), s.dir); err == nil {
		t.Fatal("prepared guard was not held")
	}
	if err := RecoverBondStorageChange(context.Background(), s, "op"); err != nil {
		t.Fatalf("recover empty scope: %v", err)
	}
	_, release, err := vmhost.WithBondStorageConsumer(context.Background(), s.dir)
	if err != nil {
		t.Fatalf("verified recovery retained fence: %v", err)
	}
	release()
}

// A bond carries no Google Drive path of its own: Drive is reached over the internet, so a change
// needs neither DNS nor Google, and does not wait for this host to have used the repository.
func TestBondChangeIgnoresDriveRepository(t *testing.T) {
	drive := protocol.BackupRepository{ID: "drive-1", ClusterID: "cluster-1", Name: "Drive", Kind: protocol.BackupRepoKindGDrive, CredentialRef: "receipt-1",
		RemoteIdentity: &protocol.BackupRemoteIdentity{Fingerprint: strings.Repeat("a", 64)},
		GDriveSource:   &protocol.BackupGDriveSource{AccountID: "account-1", FolderID: "folder-1", FolderName: "Nex Backups"}}
	sftp := protocol.BackupRepository{ID: "sftp-1", ClusterID: "cluster-1", Name: "Backup", Kind: protocol.BackupRepoKindSFTP, CredentialRef: "receipt-2",
		RemoteIdentity: &protocol.BackupRemoteIdentity{Fingerprint: strings.Repeat("b", 64)},
		SFTPSource:     &protocol.BackupSFTPSource{Host: "sftp.example.test", Root: "/backups", HostKeySHA256: "SHA256:" + strings.Repeat("A", 43)}}
	noDNS := func(context.Context, string, string) ([]netip.Addr, error) { return nil, errors.New("no DNS") }
	host := func(t *testing.T, s *Store) {
		t.Helper()
		if err := s.Save(); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(s.dir, vmhost.JournalDir), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(s.dir, "network/management-network.json"), []byte(`{"operation_id":"op"}`), 0600); err != nil {
			t.Fatal(err)
		}
		bin := t.TempDir()
		if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		stubBondStorageEnv(t, "", "")
		bondStorageLookup = noDNS
		bondStorageVerifyBackup = func(_ context.Context, _ *Store, repo protocol.BackupRepository) error {
			return fmt.Errorf("checked %s", repo.Kind)
		}
	}
	change := func(t *testing.T, s *Store) {
		t.Helper()
		if err := PrepareBondStorageChange(t.Context(), s, "op", []string{"eth0"}); err != nil {
			t.Fatalf("prepare: %v", err)
		}
		scope, err := vmhost.ReadBondStorageScope(s.dir, "op")
		if err != nil || len(scope.BackupRepositories) != 0 {
			t.Fatalf("scope %+v, %v", scope, err)
		}
		if err := RecoverBondStorageChange(t.Context(), s, "op"); err != nil {
			t.Fatalf("recover: %v", err)
		}
	}
	t.Run("master", func(t *testing.T) {
		s := seedBackupMaster(t)
		backupSaveRepos(t, s, drive)
		host(t, s)
		change(t, s)
	})
	member := func(t *testing.T) (master, member *Store) {
		master = peerStore(t, "master-1", "cluster-1")
		if err := EnsureClusterMembership(master); err != nil {
			t.Fatal(err)
		}
		member = peerStore(t, "member-1", "solo-1")
		joinPeerMember(t, master, member)
		serveMasterPeer(t, master, member, BondStorageAuthorityPeerHandler(master))
		host(t, member)
		return master, member
	}
	t.Run("member that has not used it", func(t *testing.T) {
		master, member := member(t)
		backupSaveRepos(t, master, drive)
		change(t, member)
	})
	t.Run("member that still holds a forgotten one", func(t *testing.T) {
		_, member := member(t)
		backupSaveRepos(t, member, drive)
		change(t, member)
	})
	t.Run("another kind still needs its address", func(t *testing.T) {
		s := seedBackupMaster(t)
		backupSaveRepos(t, s, drive, sftp)
		host(t, s)
		if err := PrepareBondStorageChange(t.Context(), s, "op", []string{"eth0"}); err == nil {
			t.Fatal("a bond change was allowed without resolving the SFTP server")
		}
	})
}

func TestAffectedBondStoragePaths(t *testing.T) {
	netDir := t.TempDir()
	stubBondStorageEnv(t, netDir, "")
	for _, name := range []string{"eth0", "eth1", "bond0", "vlan10"} {
		if err := os.Mkdir(filepath.Join(netDir, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"eth0/device", "eth1/device", "bond0/lower_eth0", "vlan10/lower_bond0"} {
		if err := os.Mkdir(filepath.Join(netDir, filepath.FromSlash(path)), 0700); err != nil {
			t.Fatal(err)
		}
	}
	bondStorageLookup = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		switch host {
		case "nfs.example.test":
			return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
		case "iscsi.example.test":
			return []netip.Addr{netip.MustParseAddr("192.0.2.20")}, nil
		default:
			return nil, errors.New("unknown host")
		}
	}
	sessions := `Target: iqn.example:test (non-flash)
 Current Portal: 192.0.2.20:3260,1
 Persistent Portal: 192.0.2.20:3260,1
 Iface Transport: tcp
 SID: 1
 iSCSI Connection State: LOGGED IN
 iSCSI Session State: LOGGED_IN
 Internal iscsid Session State: NO CHANGE
Target: iqn.example:test (non-flash)
 Current Portal: 192.0.2.21:3260,1
 Persistent Portal: 192.0.2.21:3260,1
 Iface Transport: tcp
 SID: 2
 iSCSI Connection State: LOGGED IN
 iSCSI Session State: LOGGED_IN
 Internal iscsid Session State: NO CHANGE
`
	routeFailure, multipath, missingSource := false, false, false
	bondStorageRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch {
		case name == "findmnt" && args[2] == "/mnt/share":
			return []byte(`{"filesystems":[{"fstype":"cifs","options":"rw,ip=192.0.2.10"}]}`), nil
		case name == "findmnt":
			return []byte(`{"filesystems":[{"fstype":"nfs4","options":"rw,addr=192.0.2.10"}]}`), nil
		case name == "iscsiadm":
			return []byte(sessions), nil
		case name == "ip" && strings.Contains(strings.Join(args, " "), "rule show"):
			return []byte(`[{"priority":0,"src":"all","table":"local"},{"priority":32766,"src":"all","table":"main"}]`), nil
		case name == "ip" && strings.Contains(strings.Join(args, " "), "route show"):
			if multipath {
				return []byte(`[{"nexthops":[{"dev":"eth0"},{"dev":"eth1"}]}]`), nil
			}
			return []byte(`[]`), nil
		case name == "ip" && strings.Contains(strings.Join(args, " "), "route get"):
			if routeFailure {
				return nil, errors.New("no route")
			}
			dev := "eth1"
			if args[len(args)-1] == "192.0.2.10" || args[len(args)-1] == "192.0.2.21" {
				dev = "vlan10"
			}
			src := `,"prefsrc":"192.0.2.1"`
			if missingSource {
				src = ""
			}
			return []byte(`[{"dev":"` + dev + `"` + src + `}]`), nil
		}
		return nil, errors.New("unexpected command")
	}
	nfs := protocol.StorageRegistration{ID: "nfs", Kind: protocol.StorageKindNFS, Path: "/mnt/storage", Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export"}}, Identity: protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/export", FilesystemID: "fs"}}}
	smb := protocol.StorageRegistration{ID: "smb", Kind: protocol.StorageKindSMB, Path: "/mnt/share", Source: protocol.StorageSource{SMB: &protocol.SMBStorageSource{Server: "nfs.example.test", Share: "share"}}, Identity: protocol.StorageIdentity{SMB: &protocol.SMBStorageIdentity{Server: "nfs.example.test", Share: "share", FilesystemID: "fs"}}}
	iscsi := protocol.StorageRegistration{ID: "iscsi", Kind: protocol.StorageKindISCSI, Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: "iscsi.example.test", TargetIQN: "iqn.example:test", WWID: "wwid"}}, Identity: protocol.StorageIdentity{ISCSI: &protocol.ISCSIStorageIdentity{TargetIQN: "iqn.example:test", WWID: "wwid"}}}
	got, err := affectedBondStorage(context.Background(), []protocol.StorageRegistration{nfs, smb, iscsi}, []string{"eth0"})
	if err != nil || !reflect.DeepEqual(got, []string{"iscsi", "nfs", "smb"}) {
		t.Fatalf("affected paths = %v, %v", got, err)
	}
	got, err = affectedBondStorage(context.Background(), []protocol.StorageRegistration{nfs}, []string{"eth1"})
	if err != nil || len(got) != 0 {
		t.Fatalf("unrelated path = %v, %v", got, err)
	}
	got, err = affectedBondStorage(context.Background(), []protocol.StorageRegistration{nfs}, []string{"bond0"})
	if err != nil || !reflect.DeepEqual(got, []string{"nfs"}) {
		t.Fatalf("bond path = %v, %v", got, err)
	}
	for _, failure := range []struct {
		name string
		set  func()
	}{
		{"missing route", func() { routeFailure = true }},
		{"multipath", func() { multipath = true }},
		{"missing source", func() { missingSource = true }},
	} {
		t.Run(failure.name, func(t *testing.T) {
			failure.set()
			defer func() { routeFailure, multipath, missingSource = false, false, false }()
			if _, err := affectedBondStorage(context.Background(), []protocol.StorageRegistration{nfs}, []string{"eth0"}); err == nil {
				t.Fatal("ambiguous path accepted")
			}
		})
	}
	t.Run("multiple DNS addresses", func(t *testing.T) {
		old := bondStorageLookup
		defer func() { bondStorageLookup = old }()
		bondStorageLookup = func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.11")}, nil
		}
		if _, err := affectedBondStorage(context.Background(), []protocol.StorageRegistration{nfs}, []string{"eth0"}); err != nil {
			t.Fatalf("mounted DNS answer refused: %v", err)
		}
	})
	t.Run("changed DNS", func(t *testing.T) {
		old := bondStorageLookup
		defer func() { bondStorageLookup = old }()
		bondStorageLookup = func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.11")}, nil
		}
		if _, err := affectedBondStorage(context.Background(), []protocol.StorageRegistration{nfs}, []string{"eth0"}); err == nil {
			t.Fatal("changed mount endpoint accepted")
		}
	})
	t.Run("unknown topology", func(t *testing.T) {
		if err := os.Remove(filepath.Join(netDir, "bond0", "lower_eth0")); err != nil {
			t.Fatal(err)
		}
		defer os.Mkdir(filepath.Join(netDir, "bond0", "lower_eth0"), 0700)
		if _, err := affectedBondStorage(context.Background(), []protocol.StorageRegistration{nfs}, []string{"eth0"}); err == nil {
			t.Fatal("unknown topology accepted")
		}
	})
	t.Run("multipath keeps a surviving path", func(t *testing.T) {
		paths := iscsi
		source := *iscsi.Source.ISCSI
		source.Portal, source.AdditionalPortals = "192.0.2.20:3260", []string{"192.0.2.21:3260"}
		paths.Source.ISCSI = &source
		// 192.0.2.21 routes through eth0 and 192.0.2.20 through eth1.
		got, err := affectedBondStorage(context.Background(), []protocol.StorageRegistration{paths}, []string{"eth0"})
		if err != nil || len(got) != 0 {
			t.Fatalf("change leaving one path = %v, %v", got, err)
		}
		got, err = affectedBondStorage(context.Background(), []protocol.StorageRegistration{paths}, []string{"eth0", "eth1"})
		if err != nil || !reflect.DeepEqual(got, []string{"iscsi"}) {
			t.Fatalf("change cutting every path = %v, %v", got, err)
		}
		// A session to another repository's portal of the same target is not this one's path.
		source.AdditionalPortals = []string{"192.0.2.22:3260"}
		got, err = affectedBondStorage(context.Background(), []protocol.StorageRegistration{paths}, []string{"eth0"})
		if err != nil || len(got) != 0 {
			t.Fatalf("foreign session counted as a path: %v, %v", got, err)
		}
		got, err = affectedBondStorage(context.Background(), []protocol.StorageRegistration{paths}, []string{"eth1"})
		if err != nil || !reflect.DeepEqual(got, []string{"iscsi"}) {
			t.Fatalf("change cutting the only logged-in path = %v, %v", got, err)
		}
	})
	t.Run("malformed alternate session", func(t *testing.T) {
		old := sessions
		defer func() { sessions = old }()
		sessions = strings.Replace(sessions, " SID: 2", " SID: invalid", 1)
		if _, err := affectedBondStorage(context.Background(), []protocol.StorageRegistration{iscsi}, []string{"eth0"}); err == nil {
			t.Fatal("ambiguous alternate path accepted")
		}
	})
}

func TestRecoverBondStorageChangeRejectsChangedMaster(t *testing.T) {
	s := seedBackupMaster(t)
	membership, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	record, err := json.Marshal(vmhost.ManagementNetworkRecord{
		OperationID: "op", StorageGuard: "op",
		StorageScope: &vmhost.BondStorageScope{ClusterID: membership.ClusterID, HostID: s.State.HostID, MasterHostID: "other-master", MembershipGeneration: membership.Generation},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(s.dir, "network/management-network.json"), record, 0600); err != nil {
		t.Fatal(err)
	}
	if err = RecoverBondStorageChange(context.Background(), s, "op"); err == nil {
		t.Fatal("recovered with a different master")
	}
	if _, err = vmhost.ReadBondStorageScope(s.dir, "op"); err != nil {
		t.Fatalf("failed recovery lost fence: %v", err)
	}
}
