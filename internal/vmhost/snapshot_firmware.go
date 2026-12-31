// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

// A snapshot point's firmware copy changes form when its VM's disks move between file storage and
// shared LVM: a file or tree becomes a volume (or the other way around). The data plane carries the
// copy in a neutral form, raw UEFI variables or a tar of the TPM tree, and these helpers are the
// host side of it: they write that form from a copy, and build a copy in its new place from it.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

var (
	// snapshotFirmwareVolumeName matches what follows nex-<vm>- in a capture's copy volume.
	snapshotFirmwareVolumeName = regexp.MustCompile(`^snap-[0-9a-f]{12}-(nvram|swtpm)$`)
	snapshotFirmwareFileName   = regexp.MustCompile(`^snapshot-[A-Za-z0-9._-]+-(nvram|swtpm)$`)
)

// snapshotFirmwareCopy requires path to be a snapshot copy of vmID holding kind state ("nvram" or
// "tpm"), as its name says: a Nex-named volume of the VM in a registered shared LVM volume group, or
// a canonical name directly inside the VM's directory of a registered file repository, below no
// symlink.
func (e *ManagedEngine) snapshotFirmwareCopy(ctx context.Context, vmID, kind, path string) error {
	if kind != "nvram" && kind != "tpm" {
		return errors.New("unknown firmware kind " + kind)
	}
	if !uuidPattern.MatchString(vmID) {
		return errors.New("invalid VM identity")
	}
	js, err := e.migrationJournals(ctx)
	if err != nil {
		return err
	}
	var groups, roots []string
	for _, s := range storageProjection(js) {
		if s.Tombstone {
			continue
		}
		if vg := sharedLVMVolumeGroup(s); vg != "" {
			groups = append(groups, vg)
		} else if migrationFileStorage(s) {
			roots = append(roots, filepath.Join(storageRegistrationPath(s), protocol.NexShareVMsDir))
		}
	}
	var match []string
	if vg, name, ok := lvmVolumeOf(path); ok {
		rest, _ := strings.CutPrefix(name, lvmVolumeName(vmID, ""))
		if match = snapshotFirmwareVolumeName.FindStringSubmatch(rest); match == nil || !lvmGuestVolumeNameFits(vg, name) || !slices.Contains(groups, vg) {
			return errors.New(path + " is not a snapshot copy of VM " + vmID + " in a shared LVM volume group registered on this host")
		}
	} else {
		if match = snapshotFirmwareFileName.FindStringSubmatch(filepath.Base(path)); match == nil {
			return errors.New(path + " of VM " + vmID + " is not named like a snapshot firmware copy")
		}
		if err := migrationInVMDir(roots, vmID, path); err != nil {
			return err
		}
	}
	got := "nvram"
	if match[1] == "swtpm" {
		got = "tpm"
	}
	if got != kind {
		return errors.New(path + " of VM " + vmID + " holds " + got + " state, not " + kind + " state")
	}
	return nil
}

// ExportSnapshotFirmware writes the state of the firmware copy at path in the neutral form the
// data plane sends: raw UEFI variables as dir/<name> (an NVRAM volume's qcow2 image is converted),
// TPM state as dir/<name>.tar (a TPM container is mounted read-only and its tree archived). path
// must be a snapshot copy of vmID on this host's registered storage and kind, "nvram" or "tpm",
// must be what its name says. It returns the size written. The file is rewritten by every call.
func (e *ManagedEngine) ExportSnapshotFirmware(ctx context.Context, vmID, kind, path, dir, name string) (int64, error) {
	if err := migrationTreeName(dir, name); err != nil {
		return 0, err
	}
	if err := e.snapshotFirmwareCopy(ctx, vmID, kind, path); err != nil {
		return 0, err
	}
	_, _, volume := lvmVolumeOf(path)
	switch {
	case kind == "nvram" && volume:
		return exportNVRAMVolume(ctx, path, dir, name)
	case kind == "nvram":
		return exportNVRAMFile(path, dir, name)
	case volume:
		return exportTPMContainer(ctx, path, dir, name)
	}
	return e.ExportMigrationTree(ctx, vmID, path, dir, name)
}

func exportNVRAMVolume(ctx context.Context, path, dir, name string) (int64, error) {
	if err := activateSnapshotVolume(ctx, path); err != nil {
		return 0, err
	}
	return stageSnapshotFirmware(dir, name, func(part string) error {
		if _, err := run(ctx, "qemu-img", "convert", "-f", "qcow2", "-O", "raw", path, part); err != nil {
			return fmt.Errorf("cannot read NVRAM volume %s: %w", path, err)
		}
		return nil
	})
}

func exportNVRAMFile(path, dir, name string) (int64, error) {
	return stageSnapshotFirmware(dir, name, func(part string) error {
		in, err := openRegularNoFollow(path)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(out, in)
		return errors.Join(copyErr, out.Sync(), out.Close())
	})
}

func exportTPMContainer(ctx context.Context, path, dir, name string) (size int64, err error) {
	if err = activateSnapshotVolume(ctx, path); err != nil {
		return 0, err
	}
	err = withTPMContainerMounted(ctx, path, true, func(root string) error {
		var archiveErr error
		size, archiveErr = archiveMigrationTree(ctx, root, dir, name)
		return archiveErr
	})
	return size, err
}

// activateSnapshotVolume gives this host exclusive access to an existing copy volume, which a
// restart of the host deactivated.
func activateSnapshotVolume(ctx context.Context, path string) error {
	exists, err := lvmVolumeExists(ctx, path)
	if err != nil {
		return err
	}
	if !exists {
		return errors.New("volume " + path + " does not exist on this host")
	}
	vg, name, _ := lvmVolumeOf(path)
	_, err = nativeRun(ctx, "lvchange", "--activate", "ey", vg+"/"+name)
	return err
}

// stageSnapshotFirmware has build write dir/<name>.part and gives the file its name only once
// complete, so a retry or an interrupted export never leaves a partial one. It returns the size.
func stageSnapshotFirmware(dir, name string, build func(part string) error) (int64, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return 0, err
	}
	staged := filepath.Join(dir, name)
	part := staged + ".part"
	if err := os.Remove(part); err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	defer os.Remove(part)
	if err := build(part); err != nil {
		return 0, err
	}
	if err := os.Rename(part, staged); err != nil {
		return 0, err
	}
	if err := syncManagedDir(dir); err != nil {
		return 0, err
	}
	info, err := os.Stat(staged)
	if err != nil {
		return 0, err
	}
	return info.Size(), nil
}

// InstallSnapshotFirmware builds the firmware copy at dst from what the data plane staged in dir
// (raw UEFI variables as <name>, or for "tpm" the tree archive <name>.tar), in the form dst
// names, and returns the manifest of the copy it wrote. dst must be a snapshot copy of vmID: a
// Nex-named volume in a registered shared LVM volume group, made here (an NVRAM volume holding a
// qcow2 image of the store, a TPM container holding the tree), or a file (owned and moded as a
// capture's copy) or tree directly inside the VM's directory of a registered file repository.
// The copy is built under another name and takes dst's only once complete, so an interrupted
// install leaves no dst; a dst that already holds exactly this state is a completed retry, and any
// other existing dst is refused. A copy this call made is recorded in acquire; one it found is not.
func (e *ManagedEngine) InstallSnapshotFirmware(ctx context.Context, vmID, kind, dir, name, dst string, acquire Acquisition) (SnapshotFirmwareManifest, error) {
	if err := migrationTreeName(dir, name); err != nil {
		return SnapshotFirmwareManifest{}, err
	}
	if err := e.snapshotFirmwareCopy(ctx, vmID, kind, dst); err != nil {
		return SnapshotFirmwareManifest{}, err
	}
	_, _, volume := lvmVolumeOf(dst)
	var manifest SnapshotFirmwareManifest
	var created bool
	var err error
	switch {
	case kind == "nvram" && volume:
		manifest, created, err = installNVRAMVolume(ctx, filepath.Join(dir, name), dst)
	case kind == "nvram":
		manifest, created, err = installNVRAMFile(ctx, filepath.Join(dir, name), dst)
	case volume:
		manifest, created, err = installTPMContainer(ctx, dir, name, dst)
	default:
		if created, err = e.InstallMigrationTree(ctx, vmID, dir, name, dst); err == nil {
			manifest, err = managedSnapshotManifest(ctx, dst)
		}
	}
	if err != nil || !created {
		return manifest, err
	}
	_, err = acquire.Record(ctx, dst, kind == "tpm" && !volume)
	return manifest, err
}

// installNVRAMVolume, installNVRAMFile and installTPMContainer report whether they made dst.
func installNVRAMVolume(ctx context.Context, staged, dst string) (managedSnapshotFileManifest, bool, error) {
	want, size, err := fileSHA256(staged)
	if err != nil {
		return managedSnapshotFileManifest{}, false, err
	}
	if size > maxManagedSnapshotFirmwareBytes {
		return managedSnapshotFileManifest{}, false, errors.New("the NVRAM store is larger than a firmware copy can be")
	}
	exists, err := lvmVolumeExists(ctx, dst)
	if err != nil {
		return managedSnapshotFileManifest{}, false, err
	}
	if exists {
		if err = activateSnapshotVolume(ctx, dst); err != nil {
			return managedSnapshotFileManifest{}, false, err
		}
		have, _, err := nvramVolumeRawDigest(ctx, dst)
		if err != nil {
			return managedSnapshotFileManifest{}, false, err
		}
		if have != want {
			return managedSnapshotFileManifest{}, false, errors.New("volume " + dst + " already exists with other content; inspect it before moving the VM")
		}
		manifest, err := nvramVolumeManifest(ctx, dst)
		return manifest, false, err
	}
	scratch, err := os.MkdirTemp("", "nex-nvram-")
	if err != nil {
		return managedSnapshotFileManifest{}, false, err
	}
	defer os.RemoveAll(scratch)
	image := filepath.Join(scratch, "nvram.qcow2")
	if _, err = run(ctx, "qemu-img", "convert", "-f", "raw", "-O", "qcow2", staged, image); err != nil {
		return managedSnapshotFileManifest{}, false, fmt.Errorf("cannot convert the NVRAM store to a volume image: %w", err)
	}
	info, err := os.Stat(image)
	if err != nil {
		return managedSnapshotFileManifest{}, false, err
	}
	vg, name, _ := lvmVolumeOf(dst)
	partial := nvramCopyPartial(dst)
	// An existing partial volume is an interrupted install, never a verified one.
	if err = lvmRemoveVolume(ctx, partial); err != nil {
		return managedSnapshotFileManifest{}, false, err
	}
	if err = lvmCreateVolume(ctx, vg, nvramCopyPartial(name), uint64(info.Size())); err != nil {
		return managedSnapshotFileManifest{}, false, err
	}
	in, err := os.Open(image)
	if err != nil {
		return managedSnapshotFileManifest{}, false, err
	}
	defer in.Close()
	out, err := openVolume(partial, os.O_WRONLY)
	if err != nil {
		return managedSnapshotFileManifest{}, false, err
	}
	_, copyErr := io.Copy(out, in)
	if err = errors.Join(copyErr, out.Sync(), out.Close()); err != nil {
		return managedSnapshotFileManifest{}, false, err
	}
	have, _, err := nvramVolumeRawDigest(ctx, partial)
	if err != nil {
		return managedSnapshotFileManifest{}, false, err
	}
	if have != want {
		return managedSnapshotFileManifest{}, false, errors.New("the NVRAM volume does not show the store it was written from")
	}
	manifest, err := nvramVolumeManifest(ctx, partial)
	if err != nil {
		return managedSnapshotFileManifest{}, false, err
	}
	if err = renameFirmwareState(ctx, partial, dst); err != nil {
		return managedSnapshotFileManifest{}, false, err
	}
	return manifest, true, nil
}

// installNVRAMFile writes the UEFI variable store as a capture's copy of one is: a regular file
// of the owner and mode libvirt gives the live store.
func installNVRAMFile(ctx context.Context, staged, dst string) (managedSnapshotFileManifest, bool, error) {
	parent := filepath.Dir(dst)
	if info, err := os.Lstat(parent); err != nil || !info.IsDir() {
		return managedSnapshotFileManifest{}, false, errors.New("the VM directory " + parent + " does not exist on this host")
	}
	uid, gid, err := backupNVRAMOwner(ctx)
	if err != nil {
		return managedSnapshotFileManifest{}, false, err
	}
	in, err := openRegularNoFollow(staged)
	if err != nil {
		return managedSnapshotFileManifest{}, false, err
	}
	defer in.Close()
	if info, err := in.Stat(); err != nil || info.Size() > maxManagedSnapshotFirmwareBytes {
		return managedSnapshotFileManifest{}, false, errors.New("the NVRAM store is unreadable or larger than a firmware copy can be")
	}
	temp, err := os.CreateTemp(parent, ".nex-nvram-")
	if err != nil {
		return managedSnapshotFileManifest{}, false, err
	}
	defer os.Remove(temp.Name())
	_, copyErr := io.Copy(temp, in)
	if err = errors.Join(copyErr, temp.Chown(uid, gid), temp.Chmod(0600), temp.Sync(), temp.Close()); err != nil {
		return managedSnapshotFileManifest{}, false, err
	}
	want, err := managedSnapshotManifest(ctx, temp.Name())
	if err != nil {
		return managedSnapshotFileManifest{}, false, err
	}
	if _, err = os.Lstat(dst); err == nil {
		have, err := managedSnapshotManifest(ctx, dst)
		if err != nil {
			return managedSnapshotFileManifest{}, false, err
		}
		if !snapshotManifestsEqual(have, want) {
			return managedSnapshotFileManifest{}, false, errors.New(dst + " already exists with other content; inspect it before moving the VM")
		}
		return have, false, syncManagedDir(parent)
	} else if !errors.Is(err, os.ErrNotExist) {
		return managedSnapshotFileManifest{}, false, err
	}
	if err = os.Rename(temp.Name(), dst); err != nil {
		return managedSnapshotFileManifest{}, false, err
	}
	return want, true, syncManagedDir(parent)
}

// installTPMContainer unpacks dir/<name>.tar beside the staged archive and copies the tree into a
// new container volume, which takes dst's name only once verified.
func installTPMContainer(ctx context.Context, dir, name, dst string) (managedSnapshotFileManifest, bool, error) {
	tree, err := os.MkdirTemp(dir, ".nex-tree-")
	if err != nil {
		return managedSnapshotFileManifest{}, false, err
	}
	defer os.RemoveAll(tree)
	if err = extractMigrationTree(ctx, filepath.Join(dir, name+".tar"), tree); err != nil {
		return managedSnapshotFileManifest{}, false, fmt.Errorf("cannot install %s: %w", dst, err)
	}
	want, err := managedSnapshotManifest(ctx, tree)
	if err != nil {
		return managedSnapshotFileManifest{}, false, err
	}
	exists, err := lvmVolumeExists(ctx, dst)
	if err != nil {
		return managedSnapshotFileManifest{}, false, err
	}
	if !exists {
		manifest, err := copyTPMContainer(ctx, tree, dst)
		return manifest, err == nil, err
	}
	have, err := tpmContainerManifest(ctx, dst)
	if err != nil {
		return managedSnapshotFileManifest{}, false, err
	}
	if !snapshotManifestsEqual(have, want) {
		return managedSnapshotFileManifest{}, false, errors.New("container " + dst + " already exists with other content; inspect it before moving the VM")
	}
	return have, false, nil
}
