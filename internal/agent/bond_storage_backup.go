// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

var bondStorageVerifyBackup = func(ctx context.Context, s *Store, repo protocol.BackupRepository) error {
	backend, err := openBackupRepositoryStorage(s, repo)
	if err != nil {
		return err
	}
	if err := backend.Verify(ctx); err != nil {
		return err
	}
	if remote, ok := backend.(*s3BackupStorage); ok {
		_, err = remote.client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String(repo.S3Source.Bucket), Prefix: aws.String(remote.root), MaxKeys: aws.Int32(1)})
		return err
	}
	return nil
}

func bondStorageBackupHost(repo protocol.BackupRepository) (string, error) {
	switch repo.Kind {
	case protocol.BackupRepoKindNFS:
		return repo.Source.Server, nil
	case protocol.BackupRepoKindSMB3:
		if repo.SMBSource != nil {
			return repo.SMBSource.Server, nil
		}
	case protocol.BackupRepoKindSFTP:
		if repo.SFTPSource != nil {
			return repo.SFTPSource.Host, nil
		}
	case protocol.BackupRepoKindS3:
		if repo.S3Source != nil {
			u, err := url.Parse(repo.S3Source.Endpoint)
			if err == nil && u.Hostname() != "" && u.User == nil {
				request, reqErr := http.NewRequest(http.MethodGet, u.String(), nil)
				if reqErr != nil {
					return "", errors.New("backup S3 endpoint is invalid")
				}
				proxy, proxyErr := http.ProxyFromEnvironment(request)
				if proxyErr != nil || proxy != nil {
					return "", errors.New("backup S3 proxy route is unavailable")
				}
				return u.Hostname(), nil
			}
		}
	}
	return "", errors.New("backup repository endpoint is unavailable")
}

func bondStorageBackupFileRegistration(repo protocol.BackupRepository) (protocol.StorageRegistration, error) {
	out := protocol.StorageRegistration{ID: "backup:" + repo.ID, ClusterID: repo.ClusterID, Path: repo.MountPath}
	switch repo.Kind {
	case protocol.BackupRepoKindNFS:
		if repo.Identity == nil {
			return out, errors.New("backup NFS identity is unavailable")
		}
		out.Kind = protocol.StorageKindNFS
		out.Source.NFS = &repo.Source
		out.Identity.NFS = repo.Identity
	case protocol.BackupRepoKindSMB3:
		if repo.SMBSource == nil || repo.SMBIdentity == nil || repo.SMBIdentity.MarkerID == "" {
			return out, errors.New("backup SMB identity is unavailable")
		}
		out.Kind = protocol.StorageKindSMB
		out.Source.SMB = repo.SMBSource
		out.Identity.SMB = repo.SMBIdentity
	default:
		return out, errors.New("backup repository has no file mount")
	}
	if !filepath.IsAbs(out.Path) || filepath.Clean(out.Path) != out.Path {
		return out, errors.New("backup repository mount path is unavailable")
	}
	return out, nil
}

// bondStorageLocalBackups is this host's record of every repository in authority. A bond change
// ignores Google Drive: it is on the internet, not at an address behind one of this host's
// bonds, and a host with no DNS or no internet must still be able to change its network.
func bondStorageLocalBackups(s *Store, authority bondStorageBackupAuthority) (map[string]protocol.BackupRepository, error) {
	clusterBackupAuthorityMu.Lock()
	state, err := loadClusterBackupRepositories(s)
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		return nil, errors.New("local backup repository inventory is unavailable")
	}
	out := make(map[string]protocol.BackupRepository, len(authority.Repositories))
	for _, expected := range authority.Repositories {
		if expected.Kind == protocol.BackupRepoKindGDrive {
			continue
		}
		local, ok := state.Repositories[expected.ID]
		if !ok || !sameBackupProbeRepository(expected, local) {
			return nil, errors.New("local backup repository identity is unavailable or changed")
		}
		out[expected.ID] = local
	}
	for id, repo := range state.Repositories {
		if _, ok := out[id]; !ok && repo.Kind != protocol.BackupRepoKindGDrive {
			return nil, errors.New("local backup repository is absent from current authority")
		}
	}
	return out, nil
}

// prepareBondStorageBackups freezes the authority and resolves every registered
// destination before selecting affected paths.
func prepareBondStorageBackups(ctx context.Context, s *Store, authority bondStorageBackupAuthority, interfaces []string, leaseFiles map[string]bool) ([]vmhost.BondStorageBackupRepository, []string, error) {
	local, err := bondStorageLocalBackups(s, authority)
	if err != nil {
		return nil, nil, err
	}
	selected := map[string]bool{}
	for _, name := range interfaces {
		selected[name] = true
	}
	var snapshots []vmhost.BondStorageBackupRepository
	var roots []string
	for _, expected := range authority.Repositories {
		if expected.Kind == protocol.BackupRepoKindGDrive {
			continue
		}
		repo := local[expected.ID]
		host, err := bondStorageBackupHost(expected)
		if err != nil {
			return nil, nil, err
		}
		addresses, err := bondStorageResolve(ctx, host)
		if err != nil {
			return nil, nil, err
		}
		affected := false
		for _, address := range addresses {
			device, err := bondStorageRoute(ctx, address)
			if err != nil {
				return nil, nil, err
			}
			uses, err := bondStorageDeviceUses(device, selected, map[string]bool{})
			if err != nil {
				return nil, nil, err
			}
			affected = affected || uses
		}
		address := addresses[0]
		item := vmhost.BondStorageBackupRepository{Repository: expected, Address: address.String(), Affected: affected}
		if repo.Kind == protocol.BackupRepoKindNFS || repo.Kind == protocol.BackupRepoKindSMB3 {
			registration, err := bondStorageBackupFileRegistration(repo)
			if err != nil {
				return nil, nil, err
			}
			mounted, err := bondStorageMountAddress(ctx, registration)
			if err != nil || !slices.Contains(addresses, mounted) {
				return nil, nil, errors.New("backup mount address is unavailable or changed")
			}
			item.Address = mounted.String()
			item.LocalPath = repo.MountPath
			if affected {
				if repo.Kind == protocol.BackupRepoKindNFS {
					if err := bondStorageNoUnknownLockspaces(ctx, []string{repo.MountPath}, leaseFiles); err != nil {
						return nil, nil, err
					}
				}
				roots = append(roots, repo.MountPath)
			}
		}
		if affected {
			work, cancel := context.WithTimeout(ctx, 10*time.Second)
			err = bondStorageVerifyBackup(work, s, repo)
			cancel()
			if err != nil {
				return nil, nil, errors.New("backup repository native identity is unavailable")
			}
		}
		snapshots = append(snapshots, item)
	}
	return snapshots, roots, nil
}

func verifyBondStorageBackups(ctx context.Context, s *Store, membership protocol.ClusterMembership, scope *vmhost.BondStorageScope) error {
	authority, err := readBondStorageBackupAuthority(ctx, s, membership, true)
	if err != nil {
		return errors.New("backup authority changed during storage recovery")
	}
	local, err := bondStorageLocalBackups(s, authority)
	if err != nil {
		return err
	}
	leaseFiles := map[string]bool{}
	for _, nfs := range scope.NFS {
		leaseFiles[nfs.Config.LeasePath] = true
	}
	selectedInterfaces := map[string]bool{}
	for _, name := range scope.Interfaces {
		selectedInterfaces[name] = true
	}
	savedByID := make(map[string]vmhost.BondStorageBackupRepository, len(scope.BackupRepositories))
	for _, saved := range scope.BackupRepositories {
		savedByID[saved.Repository.ID] = saved
		if saved.Affected {
			if _, ok := local[saved.Repository.ID]; !ok {
				return errors.New("scoped backup repository was removed")
			}
		}
	}
	for _, expected := range authority.Repositories {
		if expected.Kind == protocol.BackupRepoKindGDrive {
			continue
		}
		saved := savedByID[expected.ID]
		repo := local[expected.ID]
		if saved.Affected && (!sameBackupProbeRepository(saved.Repository, expected) || saved.LocalPath != repo.MountPath) {
			return errors.New("backup repository authority changed")
		}
		host, err := bondStorageBackupHost(expected)
		if err != nil {
			return err
		}
		addresses, err := bondStorageResolve(ctx, host)
		if err != nil {
			return errors.New("backup repository address changed")
		}
		fileRepo := repo.Kind == protocol.BackupRepoKindNFS || repo.Kind == protocol.BackupRepoKindSMB3
		if fileRepo && saved.Affected {
			if !slices.ContainsFunc(addresses, func(address netip.Addr) bool { return address.String() == saved.Address }) {
				return errors.New("backup repository address changed")
			}
		} else {
			for _, address := range addresses {
				device, err := bondStorageRoute(ctx, address)
				if err != nil {
					return err
				}
				uses, err := bondStorageDeviceUses(device, selectedInterfaces, map[string]bool{})
				if err != nil || uses && !saved.Affected {
					return errors.New("backup repository address changed")
				}
			}
		}
		if fileRepo {
			registration, err := bondStorageBackupFileRegistration(repo)
			if err != nil {
				return err
			}
			mounted, err := bondStorageMountAddress(ctx, registration)
			if err != nil || !slices.Contains(addresses, mounted) || saved.Affected && mounted.String() != saved.Address {
				return errors.New("backup mount address changed")
			}
			if saved.Affected && repo.Kind == protocol.BackupRepoKindNFS {
				if err := bondStorageNoUnknownLockspaces(ctx, []string{repo.MountPath}, leaseFiles); err != nil {
					return err
				}
			}
		}
		if saved.Affected {
			work, cancel := context.WithTimeout(ctx, 10*time.Second)
			err = bondStorageVerifyBackup(work, s, repo)
			cancel()
			if err != nil {
				return errors.New("backup repository path is unavailable")
			}
		}
	}
	return nil
}
