// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// restoreImportedFileStorage settles the identity of an NFS, SMB, local or ZFS repository
// registered with an import. A Core mount is named by the repository's ID, and the ID is only
// known from the recovery record on the storage, so the storage is first attached under the ID
// Core allocated and read. When the record restores another ID, that attachment is dropped and
// the storage attached again under it. A local or ZFS repository's restored ID must also not be
// one another host that still answers reports (the claim check). It returns the registration and
// access of the attachment that stays.
func (e *ManagedEngine) restoreImportedFileStorage(ctx context.Context, js []managedJournal, c protocol.Command, requested protocol.StorageRegistration, access storageAccess) (protocol.StorageRegistration, storageAccess, error) {
	mounted := requested
	mounted.Path, mounted.Identity = access.Path, access.Observed
	recorded := withRecordIdentity(mounted, access)
	id, _, restored, err := importedStorageIdentity(ctx, js, c.OperationID, recorded)
	if kind := requested.StorageKind(); err == nil && restored && (kind == protocol.StorageKindLocal || kind == protocol.StorageKindZFS) {
		if check, _ := ctx.Value(storageImportClaimKey{}).(StorageImportClaim); check != nil {
			err = check(ctx, id, recorded.Identity)
		}
	}
	if err == nil && (!restored || id == requested.ID) {
		return requested, access, nil
	}
	credentialRoot := filepath.Join(filepath.Dir(e.stateDir), credentialDirectory)
	if cleanupErr := storageDetachAt(context.Background(), mounted, credentialRoot); cleanupErr != nil {
		err = errors.Join(err, fmt.Errorf("%w: clean up the first mount of the existing repository: %v", ErrStorageRollbackUncertain, cleanupErr))
	}
	if err != nil {
		return requested, storageAccess{}, err
	}
	uuid := c.StorageImport.FilesystemUUID
	if uuid != "" {
		if err := localFilesystemImportable(ctx, js, uuid, filepath.Join(storageMountRoot, id)); err != nil {
			return requested, storageAccess{}, err
		}
	}
	requested.ID = id
	if uuid != "" {
		// Core's own mount of the filesystem moves with the ID, keeping the folder it found.
		folder := strings.TrimPrefix(requested.Path, remoteMountPath(mounted))
		requested.Path = remoteMountPath(requested) + folder
		if err := mountLocalFilesystem(ctx, uuid, remoteMountPath(requested)); err != nil {
			return requested, storageAccess{}, err
		}
	}
	if requested.CredentialReceipt != "" {
		if err := bindCredentialReceiptAs(filepath.Dir(e.stateDir), requested.CredentialReceipt, id, requested.ClusterID, requested.HostID, requested.CredentialRequestID, true); err != nil {
			return requested, storageAccess{}, err
		}
	}
	access, err = e.managedStoragePrepare(ctx, requested, 1<<30)
	return requested, access, err
}

// withRecordIdentity is s with the identity its recovery record is keyed by: a local directory's
// filesystem UUID is read from its mount, which its access does not report.
func withRecordIdentity(s protocol.StorageRegistration, access storageAccess) protocol.StorageRegistration {
	if s.StorageKind() == protocol.StorageKindLocal {
		s.Identity.Local, _ = observedLocalFilesIdentity(access)
	}
	return s
}

// fileRecordLocation is where s keeps its recovery record, and whether it keeps one. A
// record that may exist but cannot be placed, because its filesystem is not mounted or its
// identity could not be read, is an error, never a repository without a record.
func fileRecordLocation(s protocol.StorageRegistration) (FileRecoveryLocation, bool, error) {
	loc, err := FileRecoveryLocationOf(s)
	if err == nil {
		return loc, true, nil
	}
	if errors.Is(err, ErrFileRecoveryUnmounted) || !errors.Is(err, ErrFileRecoverySystemVolume) && fileRecoveryDirectoryIn(s.Path) {
		return loc, false, err
	}
	return loc, false, nil
}

// refuseUnclaimedFileRecord refuses to register an NFS, SMB, local or ZFS repository over storage
// whose recovery record is not the registration's own: one the registration did not restore (an
// existing share, directory or dataset registered as new, or detached and registered again), or
// one Core cannot use. Core could neither write that record nor complete any VM change on the
// repository, so the registration fails here, where the operator can act, rather than leaving
// every VM change on it failing later. A member preparing the master's repository (it carries the
// master's expectation) finds the master's own record and is not refused.
func refuseUnclaimedFileRecord(ctx context.Context, s protocol.StorageRegistration) error {
	if _, member := ctx.Value(expectedStorageIdentityContextKey{}).(clusterStorageExpectation); member {
		return nil
	}
	loc, keeps, err := fileRecordLocation(s)
	if err == nil && !keeps {
		return nil
	}
	var m *SharedLVMManifest
	if err == nil {
		m, err = ReadFileRecovery(ctx, loc)
	}
	switch {
	case err == nil && (m == nil || m.Repository.ID == s.ID):
		return nil
	case err != nil && !errors.Is(err, ErrFileRecoveryInvalid) && !errors.Is(err, ErrFileRecoveryIncompatible):
		return fmt.Errorf("the storage's recovery record could not be read: %w; nothing was changed on it; retry", err)
	}
	holder := "share"
	switch s.StorageKind() {
	case protocol.StorageKindLocal:
		holder = "directory"
	case protocol.StorageKindZFS:
		holder = "dataset"
	}
	found, next := " that belongs to storage added earlier", "Use Import existing data to bring its VMs back, or"
	switch {
	case errors.Is(err, ErrFileRecoveryIncompatible):
		return errors.New("this " + holder + " holds a Nex recovery record written by a newer Nex Core. Update Nex Core on this host, then try again.")
	case errors.Is(err, ErrFileRecoveryForeign):
		found, next = " that belongs to other storage", "Core cannot import VMs from it. Check that you chose the right "+holder+", or"
	case err != nil:
		found, next = " that is damaged or out of date", "Core cannot import VMs from it. Restore them from a backup, or"
	}
	return errors.New("this " + holder + " holds a Nex recovery record" + found + ". " + next + ", only if its VMs are no longer needed, remove its " + FileRecoveryDirectory + " folder and add the storage again.")
}

// storageImportFound is what the import of s found on it, before Core writes its own record there.
func storageImportFound(ctx context.Context, s protocol.StorageRegistration) *protocol.StorageImportFound {
	var m *SharedLVMManifest
	var err error
	if protocol.IsSharedLVM(s) {
		m, err = ReadSharedLVMManifest(ctx, s.Source.ISCSI.VolumeGroup)
	} else if loc, keeps, locErr := fileRecordLocation(s); locErr != nil {
		err = locErr
	} else if keeps {
		m, err = ReadFileRecovery(ctx, loc)
	}
	switch {
	case err != nil:
		return &protocol.StorageImportFound{Record: protocol.StorageImportRecordUnusable}
	case m == nil:
		return &protocol.StorageImportFound{Record: protocol.StorageImportRecordNone}
	}
	return &protocol.StorageImportFound{Record: protocol.StorageImportRecordFound, VMs: len(m.VMs)}
}

// localFilesystemImportable looks at this host's disks again, right before an import mounts the
// filesystem with this UUID at path, and refuses one discovery would not list. Mounts an
// interrupted import left behind do not count, so its retry goes on.
func localFilesystemImportable(ctx context.Context, js []managedJournal, uuid, path string) error {
	unit, err := os.ReadFile(filepath.Join(storageUnitRoot, systemdMountUnit(path)))
	if err == nil && string(unit) != string(localMountUnit(uuid, path)) || err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("another mount unit already uses " + path + "; nothing was mounted")
	}
	found, err := localFilesystems(ctx, func(on, mount string) bool { return on == uuid && localImportLeftover(js, uuid, mount) })
	if err != nil {
		return fmt.Errorf("this host's disks could not be checked: %w; nothing was mounted; retry the import", err)
	}
	i := slices.IndexFunc(found, func(f localFilesystem) bool { return f.UUID == uuid })
	if i < 0 {
		return errors.New("this host finds no filesystem " + uuid + "; check that its disk is attached, then import again")
	}
	if found[i].refusal != "" {
		return errors.New("the filesystem " + uuid + " cannot be imported: " + found[i].refusal)
	}
	return nil
}

// localImportLeftover reports whether mount is one an interrupted import made for the filesystem
// with this UUID: a Core mount point, under Core's exact unit for it, of no registered repository.
func localImportLeftover(js []managedJournal, uuid, mount string) bool {
	if _, registered := storageProjection(js)[filepath.Base(mount)]; registered || filepath.Dir(mount) != storageMountRoot {
		return false
	}
	unit, err := os.ReadFile(filepath.Join(storageUnitRoot, systemdMountUnit(mount)))
	return err == nil && string(unit) == string(localMountUnit(uuid, mount))
}

func localMountUnit(uuid, path string) []byte {
	return []byte(nexMountMarker + "[Unit]\nBefore=libvirtd.service\n\n[Mount]\nWhat=/dev/disk/by-uuid/" + uuid + "\nWhere=" + path + "\n\n[Install]\nWantedBy=multi-user.target\n")
}

// mountLocalFilesystem mounts the filesystem with this UUID at path under a Core mount unit keyed
// by the UUID, enabled so the filesystem is mounted again at every boot. Detaching the repository
// removes the unit. The caller checks localFilesystemImportable first.
func mountLocalFilesystem(ctx context.Context, uuid, path string) error {
	if err := ensureStorageMountRoot(); err != nil {
		return err
	}
	return enableManagedMount(ctx, path, localMountUnit(uuid, path), func() error {
		out, err := nativeRun(ctx, "findmnt", "--noheadings", "--output", "UUID,TARGET", "--mountpoint", path)
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if err != nil || strings.Join(strings.Fields(line), " ") != uuid+" "+path {
				return errors.New("the filesystem " + uuid + " is not mounted where the host mounted it")
			}
		}
		return nil
	})
}

// localImportFolder is the folder, relative to a filesystem mounted at root, that an import by
// UUID registers: the root when it holds a recovery record directory, else the one folder down to
// three levels below it that does, else the root. It only reads, never follows a link or enters
// another mount, and refuses a filesystem holding several such folders.
func localImportFolder(root string) (string, error) {
	var top syscall.Stat_t
	if fileRecoveryDirectoryIn(root) || syscall.Stat(root, &top) != nil {
		return "", nil
	}
	var found []string
	var walk func(folder string, depth int)
	walk = func(folder string, depth int) {
		entries, _ := os.ReadDir(filepath.Join(root, folder))
		for _, entry := range entries {
			name := filepath.Join(folder, entry.Name())
			var st syscall.Stat_t
			if !entry.IsDir() || entry.Name() == "lost+found" || entry.Name() == FileRecoveryDirectory || syscall.Lstat(filepath.Join(root, name), &st) != nil || st.Dev != top.Dev {
				continue
			}
			if fileRecoveryDirectoryIn(filepath.Join(root, name)) {
				found = append(found, name)
			} else if depth < 3 {
				walk(name, depth+1)
			}
		}
	}
	walk("", 1)
	switch len(found) {
	case 0:
		return "", nil
	case 1:
		return found[0], nil
	}
	return "", errors.New("This filesystem holds more than one Nex storage folder: " + strings.Join(found, ", ") + ". Mount it yourself and import the folder you want by its path.")
}

func fileRecoveryDirectoryIn(folder string) bool {
	info, err := os.Lstat(filepath.Join(folder, FileRecoveryDirectory))
	return err == nil && info.IsDir()
}

// coreLocalMount reports that a local repository lies on Core's mount of an imported filesystem:
// at its mount point, or in a folder of it.
func coreLocalMount(s protocol.StorageRegistration) bool {
	mount := remoteMountPath(s)
	return s.ID != "" && (s.Path == mount || strings.HasPrefix(s.Path, mount+"/"))
}

// coreMountMissing reports that nothing is mounted on a local repository's Core mount point. The
// empty directory left there lies on the system volume and must never pass for the repository.
func coreMountMissing(s protocol.StorageRegistration) bool {
	if !coreLocalMount(s) {
		return false
	}
	var here, parent syscall.Stat_t
	mount := remoteMountPath(s)
	return syscall.Stat(mount, &here) != nil || syscall.Stat(filepath.Dir(mount), &parent) != nil || here.Dev == parent.Dev
}

type storageImportClaimKey struct{}

// StorageImportClaim checks whether another host that still answers reports the repository ID an
// import restores over the same backing identity (pool, dataset or filesystem).
type StorageImportClaim func(ctx context.Context, repositoryID string, identity protocol.StorageIdentity) error

// WithStorageImportClaim gives a storage import its claim check; the import refuses on its error.
func WithStorageImportClaim(ctx context.Context, check StorageImportClaim) context.Context {
	return context.WithValue(ctx, storageImportClaimKey{}, check)
}
