// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// BackupRepositoryMountMissing distinguishes a repository that has yet to be
// mounted from one that is mounted but no longer matches its registration.
func BackupRepositoryMountMissing(err error) bool {
	return errors.Is(err, errStorageNotMounted) || errors.Is(err, os.ErrNotExist)
}

// MountBackupRepositoryForPreview opens a private read-only mount for one
// metadata read. It creates no managed unit and never probes publication.
func MountBackupRepositoryForPreview(ctx context.Context, repo protocol.BackupRepository, credential protocol.StorageCredentials) (string, func(), error) {
	if repo.Valid() != nil {
		return "", nil, errors.New("backup repository registration is invalid")
	}
	dir, err := os.MkdirTemp(storageMountRoot, ".preview-")
	if err != nil {
		return "", nil, err
	}
	if err := os.Chmod(dir, 0711); err != nil {
		_ = os.Remove(dir)
		return "", nil, err
	}
	mount := filepath.Join(dir, "repository")
	release := func() {
		_ = syscall.Unmount(mount, syscall.MNT_DETACH)
		_ = os.Remove(mount)
		_ = os.Remove(dir)
	}
	path, err := previewBackupMount(ctx, repo, credential, mount)
	if err != nil {
		release()
		return "", nil, err
	}
	return path, release, nil
}

func previewBackupMount(ctx context.Context, repo protocol.BackupRepository, credential protocol.StorageCredentials, mount string) (string, error) {
	registration := backupStorageRegistration(repo)
	if protocol.ValidateStoredStorageRegistration(registration, false) != nil {
		return "", errors.New("backup repository storage is invalid")
	}
	var source, fstype, options string
	required := []string{"ro", "nosuid", "nodev", "noexec"}
	switch repo.Kind {
	case protocol.BackupRepoKindNFS:
		if repo.Identity == nil || repo.Identity.Server != repo.Source.Server || repo.Identity.Export != repo.Source.Export {
			return "", errors.New("backup repository NFS identity is incomplete")
		}
		source, fstype = repo.Source.Server+":"+repo.Source.Export, "nfs4"
		// A failed read aborts preview. Isolate this short-lived, soft mount
		// from Core's hard mounts, which still handle all repository writes.
		options = "vers=4,soft,timeo=15,retrans=1,retry=0,nosharecache,ro" + backupNFSHardeningOpts
		required = append(required, "soft", "timeo=15", "retrans=1", "nosharecache")
	case protocol.BackupRepoKindSMB3:
		v := repo.SMBSource
		if repo.SMBIdentity == nil || repo.SMBIdentity.MarkerID == "" || repo.SMBIdentity.Server != v.Server || repo.SMBIdentity.Share != v.Share {
			return "", errors.New("backup repository SMB identity is incomplete")
		}
		if credential.Username == "" || credential.Secret == "" || !protocol.ValidSMBDomain(credential.Domain) ||
			strings.ContainsAny(credential.Username+credential.Secret, "\x00\r\n") {
			return "", errors.New("backup repository SMB credentials are unavailable")
		}
		body, err := smbAuthFileBody(credential.Username, credential.Secret, credential.Domain)
		if err != nil {
			return "", err
		}
		// The mount helper opens this private file while Core holds it. The
		// credential disappears when the descriptor closes, even after a crash.
		fd, err := unix.MemfdCreate("nex-backup-preview-credential", unix.MFD_CLOEXEC)
		if err != nil {
			return "", err
		}
		file := os.NewFile(uintptr(fd), "credential")
		defer file.Close()
		if err := file.Chmod(0600); err != nil {
			return "", err
		}
		if _, err := file.WriteString(body); err != nil {
			return "", err
		}
		auth := fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), fd)
		source, fstype = "//"+v.Server+"/"+v.Share, "cifs"
		options = smbMountOptions("0", "0", auth) + ",ro" + backupNFSHardeningOpts + "," + backupSMBCoherencyOptions
		required = append(required, smbRequiredMountOptions("0", "0")...)
	default:
		return "", errors.New("backup repository mount is unsupported")
	}
	if err := os.Mkdir(mount, 0700); err != nil {
		return "", err
	}
	if _, err := nativeRun(ctx, "mount", "-t", fstype, "-o", options, "--", source, mount); err != nil {
		return "", err
	}
	if err := verifyRemoteMount(ctx, mount, source, fstype, required); err != nil {
		return "", err
	}
	if fstype == "nfs4" {
		access, err := nfsAccess(registration, &repo.Source, mount, source)
		return access.Path, err
	}
	access, err := smbPathAccess(mount, source)
	if err != nil {
		return "", err
	}
	access, err = smbIdentity(registration, repo.SMBSource, mount, source, access)
	if err != nil || repo.SMBSource.Directory == "" {
		return access.Path, err
	}
	access, err = remoteSubpathAccess(mount, repo.SMBSource.Directory, access)
	return access.Path, err
}
