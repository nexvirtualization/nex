// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// BondStorageScope freezes the exact local obligations selected by the authority
// before a guarded host-network change. Progress is written before native effects.
type BondStorageScope struct {
	ClusterID             string                        `json:"cluster_id"`
	HostID                string                        `json:"host_id"`
	MasterHostID          string                        `json:"master_host_id"`
	MembershipGeneration  uint64                        `json:"membership_generation"`
	Interfaces            []string                      `json:"interfaces,omitempty"`
	Watchdog              *protocol.ClusterHostWatchdog `json:"watchdog,omitempty"`
	BackupAuthorityDigest string                        `json:"backup_authority_digest,omitempty"`
	BackupRepositories    []BondStorageBackupRepository `json:"backup_repositories,omitempty"`
	FileRepositories      []BondStorageFileRepository   `json:"file_repositories,omitempty"`
	NFS                   []BondStorageNFS              `json:"nfs,omitempty"`
	VolumeGroups          []BondStorageVolumeGroup      `json:"volume_groups,omitempty"`
	AuthorityReleased     bool                          `json:"authority_released,omitempty"`
}

type BondStorageBackupRepository struct {
	Repository protocol.BackupRepository `json:"repository"`
	LocalPath  string                    `json:"local_path,omitempty"`
	Address    string                    `json:"address"`
	Affected   bool                      `json:"affected"`
}

type BondStorageFileRepository struct {
	RepositoryID         string                   `json:"repository_id"`
	RepositoryGeneration uint64                   `json:"repository_generation"`
	Kind                 string                   `json:"kind"`
	Identity             protocol.StorageIdentity `json:"identity"`
	Path                 string                   `json:"path"`
}
type BondStorageNFS struct {
	RepositoryID         string                   `json:"repository_id"`
	RepositoryGeneration uint64                   `json:"repository_generation"`
	Identity             protocol.StorageIdentity `json:"identity"`
	Config               SanlockLockspaceConfig   `json:"config"`
	Stage                string                   `json:"stage,omitempty"`
}
type BondStorageVolumeGroup struct {
	RepositoryID         string                   `json:"repository_id"`
	RepositoryGeneration uint64                   `json:"repository_generation"`
	Identity             protocol.StorageIdentity `json:"identity"`
	Name                 string                   `json:"name"`
	Volumes              []BondStorageVolume      `json:"volumes,omitempty"`
	Stage                string                   `json:"stage,omitempty"`
}

type BondStorageVolume struct {
	Name string `json:"name"`
	UUID string `json:"uuid"`
	Mode string `json:"mode"`
}

// QuiesceBondStorage persists the exact scope before leaving anything. The
// authority callback must first verify active users and release the affected
// authority holder; unused-only native leave remains the final holder fence.
func QuiesceBondStorage(ctx context.Context, dir, operationID string, scope BondStorageScope, releaseAuthority func(context.Context) error) error {
	if releaseAuthority == nil {
		return errors.New("storage quiescence needs authority and user verification")
	}
	dir = filepath.Clean(dir)
	if scope.ClusterID == "" || scope.HostID == "" || scope.MasterHostID == "" || scope.MembershipGeneration == 0 {
		return errors.New("storage scope needs cluster membership identity")
	}
	if len(scope.NFS)+len(scope.VolumeGroups) != 0 && (scope.Watchdog == nil || (scope.Watchdog.Kind != protocol.ClusterWatchdogHardware && scope.Watchdog.Kind != protocol.ClusterWatchdogSoftware) || scope.Watchdog.Device == "" || scope.Watchdog.TimeoutSeconds <= 0) {
		return errors.New("storage scope needs the recorded watchdog identity")
	}
	seen := map[string]bool{}
	for _, name := range scope.Interfaces {
		if !managementNamePattern.MatchString(name) || len(name) > 15 || seen["interface:"+name] {
			return errors.New("invalid scoped network interface")
		}
		seen["interface:"+name] = true
	}
	if scope.BackupAuthorityDigest != "" && (len(scope.BackupAuthorityDigest) != 64 || strings.Trim(scope.BackupAuthorityDigest, "0123456789abcdef") != "") {
		return errors.New("invalid scoped backup authority digest")
	}
	for _, item := range scope.BackupRepositories {
		repo := item.Repository
		addr, err := netip.ParseAddr(item.Address)
		if scope.BackupAuthorityDigest == "" || repo.ID == "" || repo.ClusterID != scope.ClusterID || repo.MountPath != "" || repo.Valid() != nil || err != nil || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() || seen["backup:"+repo.ID] {
			return errors.New("invalid scoped backup repository")
		}
		switch repo.Kind {
		case protocol.BackupRepoKindNFS, protocol.BackupRepoKindSMB3:
			if !filepath.IsAbs(item.LocalPath) || filepath.Clean(item.LocalPath) != item.LocalPath {
				return errors.New("invalid scoped backup repository path")
			}
		case protocol.BackupRepoKindS3, protocol.BackupRepoKindSFTP:
			if item.LocalPath != "" {
				return errors.New("invalid scoped remote backup path")
			}
		default:
			return errors.New("unsupported scoped backup repository")
		}
		seen["backup:"+repo.ID] = true
	}
	for _, repo := range scope.FileRepositories {
		smb := repo.Kind == protocol.StorageKindSMB && repo.Identity.SMB != nil && repo.Identity.SMB.Server != "" && repo.Identity.SMB.Share != "" && repo.Identity.SMB.FilesystemID != ""
		nfs := repo.Kind == protocol.StorageKindNFS && repo.Identity.NFS != nil && repo.Identity.NFS.Server != "" && repo.Identity.NFS.Export != "" && repo.Identity.NFS.FilesystemID != ""
		if repo.RepositoryID == "" || repo.RepositoryGeneration == 0 || !smb && !nfs || !filepath.IsAbs(repo.Path) || filepath.Clean(repo.Path) != repo.Path || seen["repo:"+repo.RepositoryID] {
			return errors.New("invalid scoped file repository")
		}
		seen["repo:"+repo.RepositoryID] = true
	}
	for _, n := range scope.NFS {
		c := n.Config
		if n.RepositoryID == "" || n.RepositoryGeneration == 0 || n.Identity.NFS == nil || n.Identity.NFS.Server == "" || n.Identity.NFS.Export == "" || n.Identity.NFS.FilesystemID == "" || seen["repo:"+n.RepositoryID] || seen["lockspace:"+c.Lockspace] || n.Stage != "" || !sanlockName(c.Lockspace) || c.LocalHostID == 0 || c.LocalHostID > 2000 || c.Initialize || c.IOTimeout == 0 || c.IOTimeout > 600 || !validSanlockLockspacePath(c.LeasePath, c.Lockspace) || seen[c.LeasePath] {
			return errors.New("invalid scoped NFS lockspace")
		}
		local := false
		ids := map[uint64]bool{}
		for _, id := range c.HostIDs {
			if id == 0 || id > 2000 || ids[id] {
				return errors.New("invalid scoped sanlock host IDs")
			}
			ids[id] = true
			local = local || id == c.LocalHostID
		}
		if !local {
			return errors.New("scoped sanlock host IDs omit this host")
		}
		seen[c.LeasePath] = true
		seen["repo:"+n.RepositoryID] = true
		seen["lockspace:"+c.Lockspace] = true
	}
	for _, vg := range scope.VolumeGroups {
		if vg.RepositoryID == "" || vg.RepositoryGeneration == 0 || vg.Identity.ISCSI == nil || vg.Identity.ISCSI.TargetIQN == "" || vg.Identity.ISCSI.WWID == "" || vg.Identity.ISCSI.VolumeGroupUUID == "" || seen["repo:"+vg.RepositoryID] || vg.Stage != "" || !sharedVolumeGroupName.MatchString(vg.Name) || seen[vg.Name] {
			return errors.New("invalid scoped shared volume group")
		}
		seen[vg.Name] = true
		seen["repo:"+vg.RepositoryID] = true
		for _, volume := range vg.Volumes {
			if !lvmVolumeNamePattern.MatchString(volume.Name) || volume.UUID == "" || len(volume.UUID) > 128 || len(strings.Fields(volume.UUID)) != 1 || (volume.Mode != "ey" && volume.Mode != "sy") || seen[vg.Name+"/"+volume.Name] {
				return errors.New("invalid scoped logical volume")
			}
			seen[vg.Name+"/"+volume.Name] = true
		}
	}
	if scope.AuthorityReleased {
		return errors.New("unverified storage scope")
	}
	if err := beginBondStorageGuard(ctx, dir, operationID, false); err != nil {
		return err
	}
	bondStorageConsumers.Lock()
	if bondStorageConsumers.recovering[dir] || bondStorageConsumers.counts[dir] != 0 {
		bondStorageConsumers.Unlock()
		return errors.New("storage guard is busy")
	}
	bondStorageConsumers.recovering[dir] = true
	bondStorageConsumers.Unlock()
	defer func() {
		bondStorageConsumers.Lock()
		delete(bondStorageConsumers.recovering, dir)
		close(bondStorageConsumers.changed)
		bondStorageConsumers.changed = make(chan struct{})
		bondStorageConsumers.Unlock()
	}()
	managementMu.Lock()
	rec, err := loadManagementRecord(dir)
	if err == nil && (rec == nil || rec.StorageGuard != operationID || rec.OperationID != operationID) {
		err = errors.New("storage guard changed")
	}
	if err == nil && rec.StorageScope == nil {
		rec.StorageScope = &scope
		err = saveManagementRecord(dir, rec)
	}
	if err == nil {
		saved := *rec.StorageScope
		saved.AuthorityReleased = false
		for i := range saved.NFS {
			saved.NFS[i].Stage = ""
		}
		for i := range saved.VolumeGroups {
			saved.VolumeGroups[i].Stage = ""
		}
		if !reflect.DeepEqual(saved, scope) {
			err = errors.New("storage guard has a different scope")
		}
	}
	managementMu.Unlock()
	if err != nil {
		return err
	}
	for _, vg := range scope.VolumeGroups {
		if err = changeBondStorageVolumes(ctx, vg, false); err != nil {
			return err
		}
	}
	if err = releaseAuthority(ctx); err != nil {
		return err
	}
	if err = updateBondStorageScope(dir, operationID, func(v *BondStorageScope) { v.AuthorityReleased = true }); err != nil {
		return err
	}
	for i, n := range scope.NFS {
		if err = updateBondStorageScope(dir, operationID, func(v *BondStorageScope) { v.NFS[i].Stage = "leaving" }); err != nil {
			return err
		}
		if err = LeaveBondNFSSanlock(ctx, n.Config); err != nil {
			return err
		}
		if err = updateBondStorageScope(dir, operationID, func(v *BondStorageScope) { v.NFS[i].Stage = "left" }); err != nil {
			return err
		}
	}
	for i, vg := range scope.VolumeGroups {
		if err = updateBondStorageScope(dir, operationID, func(v *BondStorageScope) { v.VolumeGroups[i].Stage = "leaving" }); err != nil {
			return err
		}
		if err = LeaveBondSharedLVM(ctx, vg.Name); err != nil {
			return err
		}
		if err = updateBondStorageScope(dir, operationID, func(v *BondStorageScope) { v.VolumeGroups[i].Stage = "left" }); err != nil {
			return err
		}
	}
	return nil
}

func updateBondStorageScope(dir, operationID string, update func(*BondStorageScope)) error {
	managementMu.Lock()
	defer managementMu.Unlock()
	rec, err := loadManagementRecord(dir)
	if err != nil {
		return err
	}
	if rec == nil || rec.OperationID != operationID || rec.StorageGuard != operationID || rec.StorageScope == nil {
		return errors.New("storage guard scope is unavailable")
	}
	update(rec.StorageScope)
	return saveManagementRecord(dir, rec)
}

// RejoinBondStorage verifies paths before rejoining the saved exact obligations.
// verifyAuthority must restore and verify the authority holder and watchdog.
func RejoinBondStorage(ctx context.Context, dir, operationID string, verifyPaths, verifyAuthority func(context.Context) error) error {
	if verifyPaths == nil || verifyAuthority == nil {
		return errors.New("storage recovery requires path and authority verification")
	}
	dir = filepath.Clean(dir)
	return recoverBondStorageGuard(ctx, dir, operationID, func(ctx context.Context) error {
		managementMu.Lock()
		rec, err := loadManagementRecord(dir)
		if err == nil && (rec == nil || rec.StorageGuard != operationID || rec.StorageScope == nil) {
			err = errors.New("storage recovery scope is unavailable")
		}
		var scope BondStorageScope
		if err == nil {
			scope = *rec.StorageScope
		}
		managementMu.Unlock()
		if err != nil {
			return err
		}
		if err = verifyPaths(ctx); err != nil {
			return err
		}
		for i, n := range scope.NFS {
			if err = updateBondStorageScope(dir, operationID, func(v *BondStorageScope) { v.NFS[i].Stage = "rejoining" }); err != nil {
				return err
			}
			status, joinErr := EnsureSanlockLockspace(ctx, n.Config)
			if joinErr != nil || status.HostID != n.Config.LocalHostID || status.HostState != "HOST_LIVE" {
				return errors.New("NFS lockspace rejoin is not confirmed")
			}
			if err = updateBondStorageScope(dir, operationID, func(v *BondStorageScope) { v.NFS[i].Stage = "rejoined" }); err != nil {
				return err
			}
		}
		for i, vg := range scope.VolumeGroups {
			if err = updateBondStorageScope(dir, operationID, func(v *BondStorageScope) { v.VolumeGroups[i].Stage = "rejoining" }); err != nil {
				return err
			}
			if err = StartSharedLVMLockspace(ctx, vg.Name); err != nil {
				return err
			}
			status, statusErr := sharedLVMLockspace(ctx, vg.Name)
			if statusErr != nil || !status.Started || vg.Identity.ISCSI == nil || strings.ReplaceAll(status.UUID, "-", "") != strings.ReplaceAll(vg.Identity.ISCSI.VolumeGroupUUID, "-", "") {
				return errors.New("shared LVM lockspace rejoin is not confirmed")
			}
			if err = updateBondStorageScope(dir, operationID, func(v *BondStorageScope) { v.VolumeGroups[i].Stage = "rejoined" }); err != nil {
				return err
			}
		}
		for _, vg := range scope.VolumeGroups {
			if err = changeBondStorageVolumes(ctx, vg, true); err != nil {
				return err
			}
		}
		return verifyAuthority(ctx)
	})
}

// ReadBondStorageScope returns the persisted operation scope for restart recovery.
func ReadBondStorageScope(dir, operationID string) (*BondStorageScope, error) {
	managementMu.Lock()
	defer managementMu.Unlock()
	rec, err := loadManagementRecord(filepath.Clean(dir))
	if err != nil {
		return nil, err
	}
	if rec == nil || rec.OperationID != operationID || rec.StorageGuard != operationID || rec.StorageScope == nil {
		return nil, errors.New("storage guard scope is unavailable")
	}
	data, err := json.Marshal(rec.StorageScope)
	if err != nil {
		return nil, err
	}
	var scope BondStorageScope
	if err := json.Unmarshal(data, &scope); err != nil {
		return nil, err
	}
	return &scope, nil
}
