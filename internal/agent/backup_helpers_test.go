// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// backupSeedNFSRepo registers the standard test NFS repository on s and returns its mount path.
func backupSeedNFSRepo(t *testing.T, s *Store) string {
	t.Helper()
	mount := t.TempDir()
	if _, err := upsertTestBackupRepository(s, protocol.BackupRepository{
		ID: "repo-1", ClusterID: s.State.ClusterID, Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	}); err != nil {
		t.Fatal(err)
	}
	return mount
}

// backupSaveRepos writes repos directly to the cluster backup repository store.
func backupSaveRepos(t *testing.T, s *Store, repos ...protocol.BackupRepository) {
	t.Helper()
	byID := make(map[string]protocol.BackupRepository, len(repos))
	for _, r := range repos {
		byID[r.ID] = r
	}
	if err := saveClusterBackupRepositories(s, clusterBackupRepositoriesState{Repositories: byID}); err != nil {
		t.Fatal(err)
	}
}

// backupSeedVM records a single cluster VM on s and returns its spec.
func backupSeedVM(t *testing.T, s *Store, vmID, hostID, state string) *protocol.VMCreateSpec {
	t.Helper()
	vm := clusterVMTestSpec(vmID, hostID)
	vms, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	if vms.VMs == nil {
		vms.VMs = map[string]clusterVMRecord{}
	}
	vms.VMs[vm.ID] = clusterVMRecord{
		ClusterID: vm.ClusterID, VMID: vm.ID, HostID: vm.HostID,
		State: state, Epoch: 1, Spec: *vm,
	}
	if err := saveClusterVMs(s, vms); err != nil {
		t.Fatal(err)
	}
	return vm
}

// backupTestCredHandoff stores a scoped backup credential receipt on s and returns its receipt ID.
func backupTestCredHandoff(t *testing.T, s *Store, reqID, regReqID, repoID string, creds protocol.StorageCredentials) string {
	t.Helper()
	receipt, err := saveBackupCredential(s, protocol.StorageCredentialHandoff{
		Offer: protocol.StorageCredentialOffer{
			RequestID: reqID, RegistrationRequestID: regReqID,
			ClusterID: s.State.ClusterID, HostID: s.State.HostID,
			RepositoryID: repoID, ExpiresAt: time.Now().Add(time.Minute),
		},
		Credentials: creds,
	})
	if err != nil {
		t.Fatal(err)
	}
	return receipt.Receipt
}

// backupStubTool puts a shell script named name ahead of the real tool in PATH.
func backupStubTool(t *testing.T, name, script string) {
	t.Helper()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script+"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// backupRequireTools skips the test if any named binary is absent from PATH.
func backupRequireTools(t *testing.T, tools ...string) {
	t.Helper()
	for _, name := range tools {
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("%s unavailable: %v", name, err)
		}
	}
}

// backupRunCmd runs name with args in dir and fails the test with combined output on error.
func backupRunCmd(t *testing.T, dir, name string, args ...string) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, output)
	}
}
