// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// chainVM stages each published chain and compares it with the source using
// qemu-img. The shares are local fixtures and the SSH server stubs fsync.
func TestStreamedBackupRestore(t *testing.T) {
	for _, kind := range []string{protocol.BackupRepoKindNFS, protocol.BackupRepoKindSMB3, protocol.BackupRepoKindSFTP, protocol.BackupRepoKindS3} {
		t.Run(kind, func(t *testing.T) {
			s := seedBackupMaster(t)
			switch kind {
			case protocol.BackupRepoKindNFS:
				backupSeedNFSRepo(t, s)
			case protocol.BackupRepoKindSMB3:
				testSMBFilesystemBackend(t, s, t.TempDir())
			case protocol.BackupRepoKindSFTP:
				registerTestSFTPRepository(t, s, t.TempDir())
			case protocol.BackupRepoKindS3:
				backupSaveRepos(t, s, testPeerS3Repository(t, s))
			}
			repo, err := GetClusterBackupRepository(s, "repo-1")
			if err != nil {
				t.Fatal(err)
			}
			backend, err := openBackupRepositoryStorage(s, repo)
			if err != nil {
				t.Fatal(err)
			}
			c := newChainVM(t, s, backend)
			c.write(t, "write -P 99 4M 5M") // Cross the first multipart boundary.
			full := c.backup(t, 0, "")
			c.write(t, "write -z 0 64k")
			c.write(t, "write -P 7 10M 64k")
			c.backup(t, 1, full.RecoveryPointID)
		})
	}
}
