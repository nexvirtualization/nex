// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
	"golang.org/x/sys/unix"
)

// Only the dedicated operation may change a disk's repository. Ordinary edits
// still pass through NeedsStop with their original storage IDs.
func validateDiskUpdate(cur, next protocol.VMCreateSpec, req *protocol.VMDiskDetachRequest) ([]protocol.VMChange, error) {
	if req != nil && req.DestinationStorageID != "" {
		i := slices.IndexFunc(cur.Disks, func(d protocol.VMDisk) bool { return d.Name == req.DiskName })
		if i < 0 || req.ExpectedRevision == nil || *req.ExpectedRevision != cur.Revision || cur.Disks[i].StorageID == req.DestinationStorageID {
			return nil, errors.New("refresh the VM and choose a different storage repository")
		}
		expected := cur
		expected.Disks = slices.Clone(cur.Disks)
		expected.Disks[i].StorageID = req.DestinationStorageID
		expected.Revision++
		expected.StartAfterCreate = false
		if !reflect.DeepEqual(expected, next) {
			return nil, errors.New("disk migration cannot change other VM settings")
		}
		return []protocol.VMChange{"disk storage"}, nil
	}
	stops, err := protocol.NeedsStop(cur, next)
	if err != nil {
		return nil, err
	}
	return stops, validateFirmwareDiskEdit(cur, next)
}

// errNoFirmwareVariables refuses a UEFI VM whose variable store is missing. A start makes a new one.
var errNoFirmwareVariables = errors.New("this VM has no saved UEFI settings; start it once, shut it down, then try again")

// diskSnapshotsRefusal refuses to take a disk away from a VM that has snapshots.
func diskSnapshotsRefusal(req *protocol.VMDiskDetachRequest) error {
	if req.DestinationStorageID != "" {
		return errors.New("this VM's disks have snapshots; delete them before migrating a disk")
	}
	return errors.New("this VM's disks have snapshots; delete them before detaching a disk")
}

var (
	errMigrationSourceFile    = errors.New("its file cannot be read as expected; check the VM on its host")
	errMigrationSourceChanged = errors.New("it changed during the copy; keep the VM off, then try again")
	errMigrationCopyDiffers   = errors.New("the copy does not match the original; check the destination storage, then try again")
)

// migrationCopyError tells the operator which part of the VM was not copied. Native causes go to
// the log.
func migrationCopyError(vmID, part string, err error) error {
	log.Printf("disk migration of VM %s: copy %s: %v", vmID, part, err)
	reason := errors.New("check that both storages are healthy and the destination has space, then try again")
	for _, known := range []error{errMigrationSourceFile, errMigrationSourceChanged, errMigrationCopyDiffers} {
		if errors.Is(err, known) {
			reason = known
		}
	}
	return fmt.Errorf("%s could not be copied: %w", part, reason)
}

// migrationFlushBytes bounds what one flush has to write. A flush cannot be interrupted, so flushing
// a whole disk at the end would hold up a stop of Core until slow storage took it all.
const migrationFlushBytes = 64 << 20

var migrationFlush = (*os.File).Sync

type migrationWriter struct {
	out       *os.File
	unflushed int
}

func (w *migrationWriter) Write(p []byte) (int, error) {
	n, err := w.out.Write(p)
	if w.unflushed += n; err == nil && w.unflushed >= migrationFlushBytes {
		w.unflushed, err = 0, migrationFlush(w.out)
	}
	return n, err
}

// Hash as we write to the file the run created. Read the synced file back before
// permitting a redefine, including for the first disk's firmware files.
func copyMigrationFile(ctx context.Context, src string, out *os.File) error {
	in, err := openRegularNoFollow(src)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil || !singleLinkRegularFile(src, info) || info.Size() == 0 {
		return errMigrationSourceFile
	}
	progress := TransferProgressFrom(ctx)
	progress.Begin("copy", 0, info.Size())
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(&migrationWriter{out: out}, hash), progress.Reader(&managedContextReader{ctx, in}))
	if err != nil {
		return err
	}
	after, err := os.Lstat(src)
	if err != nil || !os.SameFile(info, after) || !after.ModTime().Equal(info.ModTime()) || n != info.Size() || after.Size() != n {
		return errMigrationSourceChanged
	}
	if err = migrationFlush(out); err != nil {
		return err
	}
	if err = out.Close(); err != nil {
		return err
	}
	sum, size, err := fileSHA256Context(ctx, out.Name())
	if err != nil {
		return err
	}
	if size != n || sum != hex.EncodeToString(hash.Sum(nil)) {
		return errMigrationCopyDiffers
	}
	return nil
}

// migrationCopyID identifies the file now at path: its inode with its birth time or its file handle,
// which holds the inode's generation, because a new file may get the inode number of a deleted one.
// It is empty when the filesystem offers neither.
func migrationCopyID(path string) (string, error) {
	return migrationCopyIDAt(unix.AT_FDCWD, path)
}

// migrationCopyIDAt is migrationCopyID of path in dir, or of the open file dir when path is empty.
func migrationCopyIDAt(dir int, path string) (string, error) {
	var st unix.Statx_t
	if err := unix.Statx(dir, path, unix.AT_SYMLINK_NOFOLLOW|unix.AT_EMPTY_PATH, unix.STATX_INO|unix.STATX_BTIME, &st); err != nil {
		return "", err
	}
	id := ""
	if st.Mask&unix.STATX_BTIME != 0 {
		id += fmt.Sprintf(" born %d.%d", st.Btime.Sec, st.Btime.Nsec)
	}
	if handle, _, err := unix.NameToHandleAt(dir, path, unix.AT_EMPTY_PATH); err == nil {
		id += fmt.Sprintf(" handle %d:%x", handle.Type(), handle.Bytes())
	}
	if id == "" {
		return "", nil
	}
	return fmt.Sprintf("inode %d%s", st.Ino, id), nil
}

// migrationStagingPath is where a migration creates a destination file. Its name holds the
// operation's own ID, so the file is this run's even when Core died before recording it.
func migrationStagingPath(target, operationID string) string {
	return target + ".migrating-" + operationID
}

func migrationTargetTaken(part, target string) error {
	// Files refuses to delete in the folder of a VM that exists.
	return fmt.Errorf("the destination already has a file for %s (%s); choose another storage, or remove that file from the storage itself first", part, vmFolderFile(target))
}

// vmFolderFile names a VM's file with its folder, as the storage's file list shows it.
func vmFolderFile(path string) string {
	return filepath.Join(filepath.Base(filepath.Dir(path)), filepath.Base(path))
}

func (e *ManagedEngine) prepareDiskMigration(ctx context.Context, js []managedJournal, cur managedJournal, j *managedJournal, i int) (err error) {
	defer func() {
		if err != nil && ctx.Err() == nil {
			j.MigrationFailure = err.Error()
		}
	}()
	v := j.Command.VM
	d := v.Disks[i]
	src, dst := cur.Disks[i], j.Disks[i]
	if err = confirmMigrationDefinition(ctx, cur); err != nil {
		return err
	}
	if err = exclusiveManagedDisks(ctx, v.ID, []string{src}); err != nil {
		return err
	}
	size, err := inspectFlatQcow2(ctx, src)
	if err != nil {
		return err
	}
	if size != uint64(d.SizeGiB)<<30 {
		return errors.New("disk size does not match the VM definition")
	}
	// Copies on storage Core cannot identify again could never be cleaned up.
	destination, err := managedStorage(js, d.StorageID)
	if err != nil {
		return err
	}
	if err = storageHoldsItsFiles(ctx, destination); err != nil {
		log.Printf("disk migration of VM %s: destination storage: %v", v.ID, err)
		return errors.New("the destination storage is not available as it was added; check that its disk is attached and mounted, then try again")
	}
	if err = managedRepositorySubdir(ctx, js, d.StorageID, filepath.Dir(dst)); err != nil {
		return err
	}
	type artifact struct{ source, target, part string }
	files := []artifact{{src, dst, "disk " + d.Name}}
	if i == 0 && v.Boot.Firmware == "uefi" {
		domain, readErr := dumpManagedDomain(ctx, v.ID, false)
		if readErr != nil {
			return readErr
		}
		old := managedNVRAMPath(*cur.Command.VM, cur.Disks)
		if path := domain.OS.NVRAM.location(); path != "" && path != old {
			return errors.New("unexpected firmware variable store location")
		}
		if _, statErr := os.Lstat(old); statErr == nil {
			files = append(files, artifact{old, managedNVRAMPath(*v, j.Disks), "the VM's UEFI settings"})
		} else if !os.IsNotExist(statErr) {
			return migrationCopyError(v.ID, "the VM's UEFI settings", statErr)
		} else if domain.OS.NVRAM.location() != "" {
			return errNoFirmwareVariables
		}
	}
	if i == 0 && v.Boot.TPMEnabled() {
		old := vmTPMContainer(js, v.ID)
		if err = unmountTPMContainerPath(ctx, old); err != nil {
			return err
		}
		files = append(files, artifact{old, j.TPMContainer, "the VM's TPM state"})
	}
	for k, file := range files {
		if k != 0 {
			// Keep firmware with the original without leaving an active nvram.fd
			// or tpm.img that a future move back to this repository could reuse.
			parked := parkedFirmwarePath(j.RehomedDisks[0].Dest, filepath.Base(file.source))
			if _, statErr := os.Lstat(parked); !os.IsNotExist(statErr) {
				return errors.New("cannot reserve detached firmware path")
			}
			j.RehomedDisks = append(j.RehomedDisks, managedDiskMove{Source: file.source, Dest: parked, Kind: "detach"})
		}
		if _, statErr := os.Lstat(file.target); statErr == nil {
			return migrationTargetTaken(file.part, file.target)
		} else if !os.IsNotExist(statErr) {
			return migrationCopyError(v.ID, file.part, statErr)
		}
	}
	// Record the names, create each file under the run's own name, record which files those are,
	// and only then give them their names. Core can so tell its files from others' wherever it stops.
	for _, file := range files {
		j.MigrationCopies = append(j.MigrationCopies, file.target)
	}
	if err = e.save(*j); err != nil {
		return err
	}
	for _, file := range files {
		staged := migrationStagingPath(file.target, j.Command.OperationID)
		out, err := os.OpenFile(staged, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			err = out.Close()
		}
		var id string
		if err == nil {
			id, err = migrationCopyID(staged)
		}
		if err != nil {
			return migrationCopyError(v.ID, file.part, err)
		}
		j.MigrationCopyIDs = append(j.MigrationCopyIDs, id)
	}
	if err = e.save(*j); err != nil {
		return err
	}
	for _, file := range files {
		err := renameNoReplaceAt(unix.AT_FDCWD, migrationStagingPath(file.target, j.Command.OperationID), unix.AT_FDCWD, file.target)
		if errors.Is(err, os.ErrExist) {
			return migrationTargetTaken(file.part, file.target)
		} else if err != nil {
			return migrationCopyError(v.ID, file.part, err)
		}
	}
	for k, file := range files {
		copyCtx := ctx
		if k != 0 {
			copyCtx = WithTransferProgress(ctx, nil)
		}
		out, err := os.OpenFile(file.target, os.O_WRONLY|unix.O_NOFOLLOW, 0)
		if err == nil {
			var id string
			if id, err = migrationCopyIDAt(int(out.Fd()), ""); err == nil && id != j.MigrationCopyIDs[k] {
				out.Close()
				return migrationTargetTaken(file.part, file.target)
			}
			if err == nil {
				err = copyMigrationFile(copyCtx, file.source, out)
			}
			out.Close()
		}
		if err != nil {
			return migrationCopyError(v.ID, file.part, err)
		}
	}
	if err = syncManagedDir(filepath.Dir(dst)); err != nil {
		return err
	}
	if _, err = run(ctx, "qemu-img", "check", "-f", "qcow2", dst); err != nil {
		return migrationCopyError(v.ID, files[0].part, errors.Join(errMigrationCopyDiffers, err))
	}
	state, err := managedVirsh(ctx, "domstate", v.ID)
	if err != nil || strings.TrimSpace(string(state)) != "shut off" {
		return errors.New("cannot confirm the VM stayed stopped during migration")
	}
	return confirmMigrationDefinition(ctx, cur)
}

func isDiskMigration(j managedJournal) bool {
	return j.Command.DiskDetach != nil && j.Command.DiskDetach.DestinationStorageID != ""
}

const (
	diskNotMoved    = "The disk was not moved. The VM still uses its original disk."
	errDiskNotMoved = diskNotMoved + " Try the migration again."
)

// logInterruptedMigration logs how a disk migration that Core did not finish in one go stands.
func logInterruptedMigration(j managedJournal) {
	outcome := map[string]string{
		"pending":   "interrupted; Core will finish it or undo it after the restart",
		"failed":    "interrupted and undone, because the VM was not switched to the copy; the VM still uses its original disk",
		"succeeded": "finished after an interruption, because the VM was already switched to the copy; the VM uses the moved disk",
	}[j.Result.Status]
	if isDiskMigration(j) && outcome != "" {
		log.Printf("disk migration task %s of VM %s: %s", j.Command.OperationID, j.Command.VM.ID, outcome)
	}
}

// settleUnappliedMigration fails an unfinished disk migration once the VM is proven to still
// use its original disk and the destination copies are gone. Anything less leaves it unsettled:
// after a possible switch the destination copy may be the VM's only current disk.
func settleUnappliedMigration(ctx context.Context, js []managedJournal, j *managedJournal) {
	if !isDiskMigration(*j) || !updateProvenUnapplied(ctx, js, *j) {
		return
	}
	// A later completed edit may have reused the paths.
	cur, err := managedCurrent(js, j.Command.VM.ID)
	if err != nil || cur.Command.VM.Revision+1 != j.Command.VM.Revision {
		return
	}
	unknown, err := removeMigrationCopies(ctx, js, *j)
	if err != nil {
		log.Printf("disk migration task %s of VM %s: not switched to the copy, but the unused copy cannot be removed yet: %v", j.Command.OperationID, j.Command.VM.ID, err)
		j.Result.Error = "The disk was not moved and the VM still uses its original disk. Core will retry removing the unused copy from the destination."
		return
	}
	j.Result.Status, j.UnappliedObserved = "failed", true
	j.Result.Error = errDiskNotMoved
	if len(unknown) != 0 {
		j.Result.Error = diskNotMoved + " " + unknownCopies(unknown)
	} else if j.MigrationFailure != "" {
		j.Result.Error = diskNotMoved
	}
	if j.MigrationFailure != "" {
		j.Result.Error = j.MigrationFailure + ". " + j.Result.Error
	}
}

// unknownCopies names the files Core left on the destination because it cannot prove it made them.
func unknownCopies(files []string) string {
	return "Core left " + strings.Join(files, " and ") + " on the destination because it may not be its own copy. Check it, remove it from the storage itself if you do not need it, then try again."
}

// removeMigrationCopies removes what the migration created on the destination. A file at one of its
// names that is not proven to be the one it created stays, and is returned.
func removeMigrationCopies(ctx context.Context, js []managedJournal, j managedJournal) (unknown []string, err error) {
	moved := slices.IndexFunc(j.Command.VM.Disks, func(d protocol.VMDisk) bool { return d.Name == j.Command.DiskDetach.DiskName })
	dir := filepath.Dir(j.Disks[moved])
	if len(j.MigrationCopies) != 0 {
		storage, err := managedStorage(js, j.Command.DiskDetach.DestinationStorageID)
		if err != nil {
			return nil, err
		}
		// Without the storage there, before and after, the copies would look already removed.
		if err := storageHoldsItsFiles(ctx, storage); err != nil {
			return nil, err
		}
		if err := managedRepositorySubdir(ctx, js, storage.ID, dir); err != nil {
			return nil, err
		}
		for k, path := range j.MigrationCopies {
			if err := os.Remove(migrationStagingPath(path, j.Command.OperationID)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
			id, err := migrationCopyID(path)
			if errors.Is(err, os.ErrNotExist) {
				continue
			} else if err != nil {
				return nil, err
			}
			if id == "" || k >= len(j.MigrationCopyIDs) || j.MigrationCopyIDs[k] != id {
				log.Printf("disk migration task %s of VM %s: left %s: it is not proven to be this task's copy", j.Command.OperationID, j.Command.VM.ID, path)
				unknown = append(unknown, vmFolderFile(path))
				continue
			}
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
		}
		if err := syncManagedDir(dir); err != nil {
			return nil, err
		}
		if err := storageHoldsItsFiles(ctx, storage); err != nil {
			return nil, err
		}
	}
	// Nothing of this run is left: a folder that stays must not keep the migration unsettled.
	if diskTransferDirShape(dir) {
		if err := removeEmptyVMFolder(dir); err != nil {
			log.Printf("disk migration of VM %s: folder %s: %v", j.Command.VM.ID, dir, err)
		}
	}
	return unknown, nil
}

func confirmMigrationDefinition(ctx context.Context, j managedJournal) error {
	b, err := managedVirsh(ctx, "dumpxml", j.Command.VM.ID, "--inactive")
	if err != nil {
		return err
	}
	return validateManagedDefinition(b, j.Domain, j.Command.VM.USBDevices)
}
