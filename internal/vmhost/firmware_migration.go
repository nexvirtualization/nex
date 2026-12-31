// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

const (
	firmwareMovingStage   = "moving-firmware"
	firmwareCleaningStage = "cleaning-firmware"
)

func hasFirmwareMove(j managedJournal) bool {
	return j.FirmwareMoveOldNVRAM != "" || j.FirmwareMoveNewNVRAM != "" ||
		j.FirmwareMoveOldTPM != "" || j.FirmwareMoveNewTPM != ""
}

func exportAnyTPMContainer(ctx context.Context, path, dir, name string) (int64, error) {
	if _, _, isVol := lvmVolumeOf(path); isVol {
		return exportTPMContainer(ctx, path, dir, name)
	}
	var size int64
	err := withTPMContainerMounted(ctx, path, true, func(root string) error {
		var archiveErr error
		size, archiveErr = archiveMigrationTree(ctx, root, dir, name)
		return archiveErr
	})
	return size, err
}

// installLocalTPMTree extracts dir/<name>.tar into the host's swtpm state directory dst.
// An empty leftover mountpoint directory at dst is replaced; an existing non-empty dst is
// accepted only if its manifest matches the extracted tree (idempotent retry).
func installLocalTPMTree(ctx context.Context, dir, name, dst string) error {
	source, err := tpmMountSource(dst)
	if err != nil {
		return err
	}
	if source != "" {
		return errors.New("a TPM container is mounted at " + dst + "; unmount it before installing local TPM state")
	}
	parent := filepath.Dir(dst)
	if err := os.MkdirAll(parent, 0711); err != nil {
		return err
	}
	if err := os.Chmod(parent, 0711); err != nil {
		return err
	}
	temp, err := os.MkdirTemp(parent, ".nex-tpm-move-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)
	if err := extractMigrationTree(ctx, filepath.Join(dir, name+".tar"), temp); err != nil {
		return err
	}
	want, err := managedSnapshotManifest(ctx, temp)
	if err != nil {
		return err
	}
	if info, err := os.Lstat(dst); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errors.New("local TPM state path " + dst + " is not a directory")
		}
		entries, readErr := os.ReadDir(dst)
		if readErr != nil {
			return readErr
		}
		if len(entries) == 0 {
			if err := os.Remove(dst); err != nil {
				return err
			}
		} else {
			have, err := managedSnapshotManifest(ctx, dst)
			if err != nil {
				return err
			}
			if !snapshotManifestsEqual(have, want) {
				return errors.New("local TPM state directory " + dst + " already exists with other content; inspect it before editing the VM")
			}
			return syncManagedDir(parent)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(temp, dst); err != nil {
		return err
	}
	return syncManagedDir(parent)
}

func migrateFirmwareStorageToHost(ctx context.Context, j managedJournal) error {
	if j.Command.VM == nil {
		return errors.New("firmware migration lacks VM identity")
	}
	tmpDir, err := os.MkdirTemp("", "nex-fw-move-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)
	if j.FirmwareMoveOldNVRAM != "" && j.FirmwareMoveNewNVRAM != "" {
		if nvramVolume(j.FirmwareMoveOldNVRAM) {
			if _, err := exportNVRAMVolume(ctx, j.FirmwareMoveOldNVRAM, tmpDir, "nvram"); err != nil {
				return err
			}
		} else {
			if _, err := exportNVRAMFile(j.FirmwareMoveOldNVRAM, tmpDir, "nvram"); err != nil {
				return err
			}
		}
		if err := os.MkdirAll(filepath.Dir(j.FirmwareMoveNewNVRAM), 0755); err != nil {
			return err
		}
		if _, _, err := installNVRAMFile(ctx, filepath.Join(tmpDir, "nvram"), j.FirmwareMoveNewNVRAM); err != nil {
			return err
		}
	}
	if j.FirmwareMoveOldTPM != "" && j.FirmwareMoveNewTPM != "" {
		if err := unmountTPMContainer(ctx, j.Command.VM.ID); err != nil {
			return err
		}
		if _, err := exportAnyTPMContainer(ctx, j.FirmwareMoveOldTPM, tmpDir, "swtpm"); err != nil {
			return err
		}
		if err := installLocalTPMTree(ctx, tmpDir, "swtpm", j.FirmwareMoveNewTPM); err != nil {
			return err
		}
	}
	return nil
}

func migrateFirmwareHostToStorage(ctx context.Context, j managedJournal) error {
	if j.Command.VM == nil {
		return errors.New("firmware migration lacks VM identity")
	}
	tmpDir, err := os.MkdirTemp("", "nex-fw-move-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)
	if j.FirmwareMoveOldNVRAM != "" && j.FirmwareMoveNewNVRAM != "" {
		if _, err := exportNVRAMFile(j.FirmwareMoveOldNVRAM, tmpDir, "nvram"); err != nil {
			return err
		}
		staged := filepath.Join(tmpDir, "nvram")
		if nvramVolume(j.FirmwareMoveNewNVRAM) {
			if _, _, err := installNVRAMVolume(ctx, staged, j.FirmwareMoveNewNVRAM); err != nil {
				return err
			}
		} else {
			if _, _, err := installNVRAMFile(ctx, staged, j.FirmwareMoveNewNVRAM); err != nil {
				return err
			}
		}
	}
	if j.FirmwareMoveOldTPM != "" && j.FirmwareMoveNewTPM != "" {
		exists, err := tpmContainerExists(ctx, j.FirmwareMoveNewTPM)
		if err != nil {
			return err
		}
		if exists {
			want, err := managedSnapshotManifest(ctx, j.FirmwareMoveOldTPM)
			if err != nil {
				return err
			}
			have, err := tpmContainerManifest(ctx, j.FirmwareMoveNewTPM)
			if err != nil {
				return err
			}
			if !snapshotManifestsEqual(have, want) {
				return errors.New("TPM container " + j.FirmwareMoveNewTPM + " already exists with other content; inspect it before editing the VM")
			}
		} else {
			if _, err := copyTPMContainer(ctx, j.FirmwareMoveOldTPM, j.FirmwareMoveNewTPM); err != nil {
				return err
			}
		}
		if _, _, volume := lvmVolumeOf(j.FirmwareMoveNewTPM); !volume {
			if err := syncManagedDir(filepath.Dir(j.FirmwareMoveNewTPM)); err != nil {
				return err
			}
		}
	}
	return nil
}

// settleFirmwareMigration removes the old store after the stopped definition
// and the migrated state are confirmed in place.
func (e *ManagedEngine) settleFirmwareMigration(ctx context.Context, j *managedJournal, js []managedJournal) error {
	if !hasFirmwareMove(*j) {
		return nil
	}
	if j.Stage != firmwareCleaningStage {
		j.Stage = firmwareCleaningStage
		if err := e.save(*j); err != nil {
			return err
		}
	}
	b, err := managedVirsh(ctx, "dumpxml", j.Command.VM.ID, "--inactive")
	if err != nil {
		return errors.New("cannot read persistent VM definition before firmware cleanup")
	}
	if err := validateManagedDefinition(b, j.Domain, j.Command.VM.USBDevices); err != nil {
		return errors.New("VM definition does not match expected firmware migration target before cleanup")
	}
	if _, err := firmwareMigrationPredecessor(ctx, js, *j); err != nil {
		return err
	}
	if j.FirmwareMoveNewNVRAM != "" {
		if exists, err := managedDiskPathExists(ctx, j.FirmwareMoveNewNVRAM); err != nil || !exists {
			return errors.New("migrated NVRAM target is missing before old firmware cleanup")
		}
	}
	if j.FirmwareMoveNewTPM != "" {
		if tpmContainer(j.FirmwareMoveNewTPM) {
			if exists, err := tpmContainerExists(ctx, j.FirmwareMoveNewTPM); err != nil || !exists {
				return errors.New("migrated TPM container target is missing before old firmware cleanup")
			}
		} else {
			if info, err := os.Lstat(j.FirmwareMoveNewTPM); err != nil || !info.IsDir() {
				return errors.New("migrated local TPM state directory is missing before old firmware cleanup")
			}
		}
	}
	if j.FirmwareMoveOldNVRAM != "" && j.FirmwareMoveOldNVRAM != j.FirmwareMoveNewNVRAM {
		if err := removeFirmwareVariables(ctx, j.FirmwareMoveOldNVRAM); err != nil {
			return err
		}
	}
	if j.FirmwareMoveOldTPM != "" && j.FirmwareMoveOldTPM != j.FirmwareMoveNewTPM {
		if tpmContainer(j.FirmwareMoveOldTPM) {
			if err := removeTPMContainer(ctx, j.FirmwareMoveOldTPM); err != nil {
				return err
			}
		} else {
			wantLocal := tpmStateDir(j.Command.VM.ID)
			if j.FirmwareMoveOldTPM != wantLocal {
				return errors.New("unexpected local TPM state path for firmware cleanup")
			}
			source, err := tpmMountSource(wantLocal)
			if err != nil {
				return err
			}
			if source != "" {
				return errors.New("a TPM container is mounted at " + wantLocal + "; inspect it before removing local TPM state")
			}
			if info, err := os.Lstat(wantLocal); err == nil {
				if info.Mode()&os.ModeSymlink != 0 {
					return errors.New("local TPM state path is a symlink")
				}
				if err := os.RemoveAll(wantLocal); err != nil {
					return err
				}
				if err := syncManagedDir(filepath.Dir(wantLocal)); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	releaseStoppedVMVolumes(ctx, append(js, *j), j.Command.VM.ID)
	return nil
}

func firmwareMigrationPredecessor(ctx context.Context, js []managedJournal, j managedJournal) (managedJournal, error) {
	if (j.FirmwareMoveOldNVRAM == "") != (j.FirmwareMoveNewNVRAM == "") ||
		(j.FirmwareMoveOldTPM == "") != (j.FirmwareMoveNewTPM == "") {
		return managedJournal{}, errors.New("firmware migration lacks a source or destination")
	}
	prev, err := managedCurrent(js, j.Command.VM.ID)
	if err != nil || prev.Command.VM.Revision+1 != j.Command.VM.Revision {
		return managedJournal{}, errors.New("VM predecessor revision is unavailable")
	}
	// Only one side has disks. Check that repository even when the new
	// definition has no disks to check during placement validation.
	withDisks := j.Command.VM
	paths := []string{j.FirmwareMoveNewNVRAM, j.FirmwareMoveNewTPM}
	if len(withDisks.Disks) == 0 {
		withDisks = prev.Command.VM
		paths = []string{j.FirmwareMoveOldNVRAM, j.FirmwareMoveOldTPM}
	}
	if len(withDisks.Disks) == 0 {
		return managedJournal{}, errors.New("firmware migration lacks a repository")
	}
	storage, access, err := managedStorageByID(ctx, js, withDisks.Disks[0].StorageID, 0)
	if err != nil {
		return managedJournal{}, err
	}
	for _, path := range paths {
		if path != "" && !managedVMOwns(storage, access.Path, withDisks.ID, path) {
			return managedJournal{}, errors.New("firmware migration path is outside the VM's storage")
		}
	}
	return prev, nil
}

func firmwareMovePending(j managedJournal) bool {
	return len(j.RehomedDisks) == 0 && hasFirmwareMove(j) &&
		(j.Stage == firmwareMovingStage || j.Stage == "defining")
}

// finishFirmwareMigrationUpdate resumes a stopped edit after disk allocation
// and directory sync, and before the persistent definition is confirmed.
func (e *ManagedEngine) finishFirmwareMigrationUpdate(ctx context.Context, j *managedJournal, js []managedJournal) error {
	if j.Command.VM == nil || len(j.Domain) == 0 {
		return errors.New("Core has no record of the interrupted firmware move")
	}
	state, err := managedVirsh(ctx, "domstate", j.Command.VM.ID)
	if err != nil || strings.TrimSpace(string(state)) != "shut off" {
		return errors.New("shut the VM off to finish the interrupted firmware move")
	}
	prev, err := firmwareMigrationPredecessor(ctx, js, *j)
	if err != nil {
		return err
	}
	b, readErr := managedVirsh(ctx, "dumpxml", j.Command.VM.ID, "--inactive")
	if readErr != nil {
		return errors.New("cannot read persistent VM definition before resuming firmware migration")
	}
	if validateManagedDefinition(b, j.Domain, j.Command.VM.USBDevices) != nil {
		var current managedDomain
		if err := xml.Unmarshal(b, &current); err != nil {
			return err
		}
		before := *prev.Command.VM
		if current.Name == j.Command.VM.Name {
			before.Name = current.Name
		}
		if err := moveFirmwareForUpdate(ctx, js, *j, prev); err != nil {
			return err
		}
		if err := e.applyStopped(ctx, j, before); err != nil {
			return err
		}
	}
	if err := e.finishNVRAMInitialization(ctx, j); err != nil {
		return err
	}
	return setAutostart(ctx, j.Command.VM.ID)
}

func moveFirmwareForUpdate(ctx context.Context, js []managedJournal, j, prev managedJournal) error {
	if len(j.Command.VM.Disks) != 0 {
		return migrateFirmwareHostToStorage(ctx, j)
	}
	if err := activateVMVolumes(ctx, js, *prev.Command.VM, "ey"); err != nil {
		return err
	}
	return migrateFirmwareStorageToHost(ctx, j)
}
