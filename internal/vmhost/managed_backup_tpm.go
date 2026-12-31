// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"archive/tar"
	"context"
	"errors"
	"io"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/nexvirtualization/nex/internal/protocol"
)

var backupTPMOwner = func() (int, int, error) {
	account, err := user.Lookup("tss")
	if err != nil {
		return 0, 0, errors.New("host swtpm account is unavailable")
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		return 0, 0, err
	}
	gid, err := strconv.Atoi(account.Gid)
	return uid, gid, err
}

// Libvirt's AppArmor profile grants swtpm access only to this root's UUID directory.
var backupTPMStateRoot = "/var/lib/libvirt/swtpm"

func managedTPMStateSource(domain managedDomain, vmID string) (string, error) {
	if !uuidPattern.MatchString(vmID) || domain.Devices.TPM == nil || domain.Devices.TPM.Backend.Type != "emulator" {
		return "", errors.New("VM TPM definition is invalid")
	}
	source := domain.Devices.TPM.Backend.Source
	if source == nil {
		return filepath.Join(backupTPMStateRoot, vmID), nil
	}
	if source.Type != "dir" || filepath.Clean(source.Path) != source.Path || !filepath.IsAbs(source.Path) || filepath.Base(source.Path) != "tpm2" {
		return "", errors.New("VM TPM source is not a managed restore state directory")
	}
	base := filepath.Dir(source.Path)
	if base != filepath.Join(backupTPMStateRoot, vmID) {
		return "", errors.New("VM TPM source differs from libvirt's UUID state directory")
	}
	return base, nil
}

// installMigrationTPM unpacks the captured state of a stopped move into libvirt's UUID path for a
// VM without a TPM container, or into a new container mounted there. A retry accepts the state an
// earlier attempt completed.
func installMigrationTPM(ctx context.Context, spec protocol.VMCreateSpec, operationID, localDir string, firmware []protocol.BackupFirmwareArtifact, retry bool, container string) error {
	var artifact *protocol.BackupFirmwareArtifact
	for i := range firmware {
		if firmware[i].Kind == "swtpm" {
			artifact = &firmware[i]
		}
	}
	if !spec.Boot.TPMEnabled() {
		if artifact != nil {
			return errors.New("the VM move has unexpected TPM state")
		}
		return nil
	}
	if artifact == nil || artifact.Valid() != nil || !uuidPattern.MatchString(spec.ID) || !protocol.ValidSnapshotOperationID(operationID) {
		return errors.New("the VM move's TPM placement is invalid")
	}
	source := filepath.Join(localDir, artifact.Filename)
	sum, size, err := fileSHA256(source)
	if err != nil || sum != artifact.SHA256 || size != artifact.Size {
		return errors.New("the VM move's TPM archive digest mismatch")
	}
	uid, gid, err := backupTPMOwner()
	if err != nil {
		return err
	}
	if err := backupTPMRootAccessible(uid, gid); err != nil {
		return err
	}
	base := filepath.Join(backupTPMStateRoot, spec.ID)
	staging, err := os.MkdirTemp(backupTPMStateRoot, ".nex-tpm-"+spec.ID+"-"+operationID+"-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	if err := unpackRestoreTPM(ctx, source, staging, uid, gid); err != nil {
		return err
	}
	want, err := managedSnapshotManifest(ctx, staging)
	if err != nil || !want.Exists {
		return errors.New("the moved TPM staging tree cannot be verified")
	}
	if container != "" {
		exists, err := tpmContainerExists(ctx, container)
		switch {
		case err != nil:
			return err
		case exists && !retry:
			return errors.New("the VM move's TPM placement already exists")
		case exists:
			if manifest, err := managedSnapshotManifest(ctx, container); err != nil || !manifest.Exists || !snapshotManifestsEqual(manifest, want) {
				return errors.Join(errors.New("the moved TPM container differs from the captured state; inspect it before retry"), err)
			}
		default:
			if _, err = copyTPMContainer(ctx, staging, container); err != nil {
				return err
			}
		}
		return mountTPMContainer(ctx, container, spec.ID)
	}
	if info, err := os.Lstat(base); err == nil {
		if !retry || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("the VM move's TPM placement already exists")
		}
		if existing, err := managedSnapshotManifest(ctx, base); err != nil || !snapshotManifestsEqual(existing, want) {
			return errors.New("the moved TPM tree differs from the captured state; inspect it before retry")
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(staging, base); err != nil {
		return err
	}
	return syncManagedDir(backupTPMStateRoot)
}

func backupTPMRootAccessible(uid, gid int) error {
	if !filepath.IsAbs(backupTPMStateRoot) || filepath.Clean(backupTPMStateRoot) != backupTPMStateRoot {
		return errors.New("libvirt TPM state root is invalid")
	}
	for dir := filepath.Dir(backupTPMStateRoot); ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("libvirt TPM state path is unavailable or unsafe")
		}
		if dir == "/" {
			break
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !(stat.Uid == uint32(uid) && info.Mode().Perm()&0100 != 0 ||
			stat.Gid == uint32(gid) && info.Mode().Perm()&0010 != 0 || info.Mode().Perm()&0001 != 0) {
			return errors.New("libvirt TPM state path is not traversable by swtpm")
		}
	}
	// libvirt creates this directory lazily on a host's first TPM VM. A restore
	// may be the first such VM, so establish only this exact native state root.
	if _, err := os.Lstat(backupTPMStateRoot); errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(backupTPMStateRoot, 0711); err != nil {
			return err
		}
		if err := os.Chmod(backupTPMStateRoot, 0711); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	for dir := backupTPMStateRoot; ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("libvirt TPM state path is unavailable or unsafe")
		}
		if dir == "/" {
			break
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !(stat.Uid == uint32(uid) && info.Mode().Perm()&0100 != 0 ||
			stat.Gid == uint32(gid) && info.Mode().Perm()&0010 != 0 || info.Mode().Perm()&0001 != 0) {
			return errors.New("libvirt TPM state path is not traversable by swtpm")
		}
	}
	return nil
}

func unpackRestoreTPM(ctx context.Context, archivePath, destination string, uid, gid int) error {
	f, err := openRegularNoFollow(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	reader := tar.NewReader(f)
	files, bytes := 0, int64(0)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		name := strings.TrimSuffix(hdr.Name, "/")
		if name != path.Clean(name) || (name != "swtpm-tree" && name != "swtpm-tree/tpm2" && !strings.HasPrefix(name, "swtpm-tree/tpm2/")) {
			return errors.New("restore TPM archive path is unsafe")
		}
		if hdr.Typeflag != tar.TypeDir && hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			return errors.New("restore TPM archive contains unsupported file type")
		}
		if name == "swtpm-tree" && hdr.Typeflag != tar.TypeDir {
			return errors.New("restore TPM archive root is not a directory")
		}
		files++
		bytes += hdr.Size
		if files > maxManagedSnapshotFirmwareFiles || bytes > maxManagedSnapshotFirmwareBytes || hdr.Size < 0 {
			return errors.New("restore TPM archive exceeds limits")
		}
		relative := strings.TrimPrefix(name, "swtpm-tree/")
		if name == "swtpm-tree" {
			continue
		}
		target := filepath.Join(destination, filepath.FromSlash(relative))
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(target, 0700); err != nil {
				return err
			}
			continue
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		_, copyErr := io.CopyN(out, reader, hdr.Size)
		syncErr := out.Sync()
		closeErr := out.Close()
		if copyErr != nil || syncErr != nil || closeErr != nil {
			return errors.Join(copyErr, syncErr, closeErr)
		}
	}
	stateDir := filepath.Join(destination, "tpm2")
	state, err := os.Lstat(stateDir)
	if err != nil || !state.IsDir() {
		return errors.New("restore TPM archive lacks tpm2 state")
	}
	entries, err := os.ReadDir(stateDir)
	if err != nil || len(entries) == 0 {
		return errors.New("restore TPM archive has empty tpm2 state")
	}
	directories := []string{}
	if err := filepath.Walk(destination, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if path == destination {
			directories = append(directories, path)
			return os.Chmod(path, 0711)
		}
		if err := os.Chown(path, uid, gid); err != nil {
			return err
		}
		if info.IsDir() {
			directories = append(directories, path)
			return os.Chmod(path, 0700)
		}
		if err := os.Chmod(path, 0600); err != nil {
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		err = f.Sync()
		return errors.Join(err, f.Close())
	}); err != nil {
		return err
	}
	for i := len(directories) - 1; i >= 0; i-- {
		if err := syncManagedDir(directories[i]); err != nil {
			return err
		}
	}
	return nil
}
