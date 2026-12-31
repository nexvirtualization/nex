// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// managedRetainedReleaseResource is one retained file a release removed, with the operation
// that kept it.
type managedRetainedReleaseResource struct {
	Producer string
	Path     string
}

func releasedRetainedResources(js []managedJournal, vmID string) map[managedRetainedReleaseResource]bool {
	return releasedRetainedResourcesShared(sharedJournalsOf(js), vmID)
}

func releasedRetainedResourcesShared(js []*managedJournal, vmID string) map[managedRetainedReleaseResource]bool {
	var released map[managedRetainedReleaseResource]bool
	for _, j := range js {
		if j.Command.Kind != "vm-release-retained" || j.Command.ReleaseRetained == nil ||
			j.Command.ReleaseRetained.VMID != vmID || j.Result.Status != "succeeded" || len(j.RetainedReleaseProducers) == 0 {
			continue
		}
		if released == nil {
			released = make(map[managedRetainedReleaseResource]bool)
		}
		for _, producer := range j.RetainedReleaseProducers {
			for _, path := range j.Retained {
				released[managedRetainedReleaseResource{Producer: producer, Path: path}] = true
			}
		}
	}
	return released
}

// storageHoldsItsFiles proves s is there with the filesystem it was registered on. An operator's
// disk that is not mounted leaves an empty folder every other check accepts.
func storageHoldsItsFiles(ctx context.Context, s protocol.StorageRegistration) error {
	if s.StorageKind() == protocol.StorageKindLocal {
		if err := verifyLocalFilesIdentity(s); err != nil {
			return err
		}
	}
	_, err := managedStorageReadyFn(ctx, s, 0)
	return err
}

// retainedFilesPresent returns which of paths still hold storage s: not those whose file is gone,
// as after the operator deleted a kept disk. Storage that is unavailable or does not answer in time
// proves nothing, so every path stays. The caller may hold the operations lock, so it asks once for
// all the paths of a storage.
func retainedFilesPresent(s protocol.StorageRegistration, paths []string) []string {
	if len(paths) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), vmFolderLookupTimeout)
	defer cancel()
	found := make(chan []string, 1)
	go func() {
		// There before and after the look, so the look was at the mounted storage, never at the
		// empty mount point beneath it.
		present := paths
		if storageHoldsItsFiles(ctx, s) == nil {
			left := slices.DeleteFunc(slices.Clone(paths), func(path string) bool {
				exists, err := managedDiskPathExists(ctx, path)
				return err == nil && !exists
			})
			if storageHoldsItsFiles(ctx, s) == nil {
				present = left
			}
		}
		found <- present
	}()
	select {
	case present := <-found:
		return present
	case <-ctx.Done():
		return paths
	}
}

// keptDisksOfDeletedVM names the disks a delete kept and how the operator removes them. Names are
// as the storage's file or volume list shows them.
func keptDisksOfDeletedVM(js []*managedJournal, vmID string, paths []string) string {
	name, revision := "a deleted VM", 0
	for _, j := range js {
		if j.Command.VM != nil && j.Command.VM.ID == vmID && j.Command.VM.Revision >= revision {
			name, revision = "deleted VM "+j.Command.VM.Name, j.Command.VM.Revision
		}
	}
	var items []string
	list := "Volumes" // shared LVM has no Files
	for _, path := range paths {
		item := filepath.Base(path)
		if _, _, volume := lvmVolumeOf(path); !volume {
			list = "Files"
			item = filepath.Join(filepath.Base(filepath.Dir(path)), item)
		}
		items = append(items, item)
	}
	return "disks kept from " + name + " (" + strings.Join(items, ", ") + "); delete them in the storage's " + list + " first"
}

// hasRetainedOriginals reports whether an edit, snapshot revert or restore replace kept files of
// the VM that no release has removed. It reads only the journal, the way the
// host reports the VM; the release itself observes the files before removing anything.
func hasRetainedOriginals(js []managedJournal, vmID string) bool {
	return hasRetainedOriginalsShared(sharedJournalsOf(js), vmID)
}

func hasRetainedOriginalsShared(js []*managedJournal, vmID string) bool {
	var live [][]string
	if cur, err := managedCurrentShared(js, vmID); err == nil {
		live, _ = managedDiskChains(cur)
	}
	released := releasedRetainedResourcesShared(js, vmID)
	for _, old := range js {
		if old.Command.Kind != "vm-update" && !(old.Command.Kind == "snapshot-revert" && snapshotSettledCompleted(*old)) || old.Command.VM == nil || old.Command.VM.ID != vmID || old.Result.Status != "succeeded" {
			continue
		}
		producer := old.Command.OperationID
		for _, path := range old.Retained {
			if !released[managedRetainedReleaseResource{Producer: producer, Path: path}] &&
				!slices.ContainsFunc(live, func(chain []string) bool { return slices.Contains(chain, path) }) {
				return true
			}
		}
	}
	return false
}

// releaseRetainedOriginals deletes the files that restore replace (its retained set), VM edits and
// snapshot reverts kept beside a stopped VM. It only removes files no live disk chain uses, verified the
// way a VM delete verifies them, and is safe to run again after an interruption.
func (e *ManagedEngine) releaseRetainedOriginals(ctx context.Context, j *managedJournal, js []managedJournal) error {
	req := *j.Command.ReleaseRetained
	cur, err := managedCurrent(js, req.VMID)
	if err != nil {
		return errors.New("VM not found on this host")
	}
	if cur.Command.VM.Name != req.Confirmation {
		return errors.New("confirmation must be the VM's name")
	}
	if cur.Command.VM.ClusterID != req.ClusterID || cur.Command.VM.HostID != req.HostID {
		return errors.New("VM cluster or host does not match this host's record")
	}
	if unresolvedVMChange(js, j.Command.OperationID, req.VMID) {
		return errors.New("an earlier change, power, media or delete task for this VM is unfinished")
	}
	if state, err := ManagedVMState(ctx, req.VMID); err != nil || state != "shut off" {
		return errors.New("stop the VM before releasing its retained originals")
	}
	if retainedSnapshotDeleteRefusal(js, req.VMID) != nil {
		return errors.New("VM has retained snapshots; delete them before releasing retained originals")
	}
	chains, err := e.diskChains(ctx, js, cur)
	if err != nil {
		return err
	}
	admitted := j.Stage == "wiping"
	previousFiles, previousStage, previousProducers := j.Retained, j.Stage, j.RetainedReleaseProducers
	defer func() {
		if !admitted {
			j.Retained, j.Stage, j.RetainedReleaseProducers = previousFiles, previousStage, previousProducers
		}
	}()
	if j.Stage != "wiping" {
		// Files already gone are listed too, so the release records them released.
		var files []string
		j.RetainedReleaseProducers = []string{}
		released := releasedRetainedResources(js, req.VMID)
		for _, old := range js {
			if old.Command.Kind != "vm-update" && !(old.Command.Kind == "snapshot-revert" && snapshotSettledCompleted(old)) || old.Command.VM == nil || old.Command.VM.ID != req.VMID || old.Result.Status != "succeeded" {
				continue
			}
			ownsAdmitted := false
			for _, path := range old.Retained {
				if released[managedRetainedReleaseResource{Producer: old.Command.OperationID, Path: path}] || slices.ContainsFunc(chains, func(chain []string) bool { return slices.Contains(chain, path) }) {
					continue
				}
				if !slices.Contains(files, path) {
					files = append(files, path)
				}
				ownsAdmitted = true
			}
			if ownsAdmitted {
				j.RetainedReleaseProducers = append(j.RetainedReleaseProducers, old.Command.OperationID)
			}
		}
		if len(files) == 0 {
			return nil
		}
		j.Retained = files
	}
	// Never widen an admitted wiping intent by rediscovering retained targets.
	files := j.Retained
	if slices.ContainsFunc(chains, func(chain []string) bool {
		return slices.ContainsFunc(files, func(path string) bool { return slices.Contains(chain, path) })
	}) {
		return errors.New("retained original disk is now used by the VM")
	}
	check := managedJournal{Command: protocol.Command{Delete: &protocol.VMDeleteRequest{VMID: req.VMID, DeleteDisks: true}}, Retained: files, Stage: "wiping"}
	if err := e.verifyManagedDeleteFiles(ctx, js, check); err != nil {
		return err
	}
	j.Stage = "wiping"
	if err := e.save(*j); err != nil {
		return err
	}
	admitted = true
	return wipeManagedDisks(ctx, files)
}
