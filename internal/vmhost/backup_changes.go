// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
)

// The encoded list, including its checksum, must fit the 16 MiB read limit.
const maxBackupRegions = 1 << 18

// Changes since one point, up to but excluding Head. The next snapshot freezes
// Head. Only a cursor still present in that frozen chain can advance the list.
type backupChanges struct {
	Head    string         `json:"head"`
	Size    int64          `json:"size"`
	Regions []BackupRegion `json:"regions"`
}

// Include the index path to bind the list to its VM, scope, point and disk.
func changesDigest(path string, data []byte) []byte {
	h := sha256.New()
	h.Write([]byte(path))
	h.Write(data)
	return h.Sum(nil)
}

func (c backupChanges) save(path string) bool {
	if len(c.Regions) > maxBackupRegions {
		return false
	}
	data, err := json.Marshal(c)
	return err == nil && atomicWrite(path, append(data, changesDigest(path, data)...)) == nil
}

func loadChanges(path string, size int64) (backupChanges, bool) {
	raw, err := readSmall(path, 16<<20)
	n := len(raw) - sha256.Size
	if err != nil || n <= 0 || !bytes.Equal(raw[n:], changesDigest(path, raw[:n])) {
		return backupChanges{}, false
	}
	var c backupChanges
	if json.Unmarshal(raw[:n], &c) != nil || c.Size != size || c.Regions == nil || len(c.Regions) > maxBackupRegions {
		return backupChanges{}, false
	}
	for _, r := range c.Regions {
		if r.Offset < 0 || r.Length <= 0 || r.Offset > size-r.Length {
			return backupChanges{}, false
		}
	}
	return c, true
}

// AdvanceBackupChanges runs under the snapshot lock before any merge. A nil
// result for a disk means compare all its blocks. An empty list proves no writes.
func (e *ManagedEngine) AdvanceBackupChanges(ctx context.Context, snap BackupSnapshot, scope, parent, point string) [][]BackupRegion {
	changed := make([][]BackupRegion, len(snap.Disks))
	if len(snap.Layers) != len(snap.Disks) || len(snap.Heads) != len(snap.Disks) {
		return changed
	}
	for i, disk := range snap.Disks {
		layers, next := snap.Layers[i], snap.Heads[i]
		if len(layers) == 0 || layers[0] != disk.Source || next == "" || slices.Contains(layers, next) {
			continue
		}
		target := disk.Target + ".changes"
		want := e.backupIndexPath(snap.VM.ID, scope, parent, target)
		changed[i], _ = e.advanceDiskChanges(ctx, snap.VM.ID, disk, layers, next, want)
		path := e.backupIndexPath(snap.VM.ID, scope, point, target)
		if os.MkdirAll(filepath.Dir(path), 0700) == nil {
			backupChanges{Head: next, Size: disk.Bytes, Regions: []BackupRegion{}}.save(path)
		}
	}
	return changed
}

// A full catalog can force a merge before the next snapshot. While the
// verified chain is locked, advance every scope to the still-writable head.
// An active commit can accept writes until pivot, so invalidate those lists
// durably and let the next capture compare all blocks against their indexes.
func (e *ManagedEngine) accountBackupMerge(ctx context.Context, j managedJournal, lock *os.File) error {
	record := j.SnapshotDelete
	for _, overlay := range record.TargetOverlays {
		i := snapshotTargetIndex(record.Before, overlay.Target)
		if i < 0 || snapshotDeleteMergeKind(record, overlay) == "" {
			continue
		}
		before := record.Before.Disks[i]
		if !slices.Contains(before.Layers, overlay.Path) {
			continue
		}
		vm := j.Command.VM
		if vm == nil || i >= len(vm.Disks) {
			continue
		}
		disk := BackupDiskSource{Target: overlay.Target, Bytes: int64(vm.Disks[i].SizeGiB) << 30, lock: lock}
		layers, next := before.Layers[1:], before.Source
		if overlay.Path == next {
			layers, next = nil, ""
		}
		if _, err := e.advanceDiskChanges(ctx, vm.ID, disk, layers, next, ""); err != nil {
			return err
		}
	}
	return nil
}

func (e *ManagedEngine) advanceDiskChanges(ctx context.Context, vmID string, disk BackupDiskSource, layers []string, next, want string) ([]BackupRegion, error) {
	var changed []BackupRegion
	// Map each layer once across policies. A nil entry records a failed map.
	held := make(map[string][]BackupRegion)
	err := filepath.WalkDir(e.backupIndexDir(vmID), func(path string, entry os.DirEntry, err error) error {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil || entry.Name() != disk.Target+".changes" {
			return err
		}
		c, ok := loadChanges(path, disk.Bytes)
		if ok && next != "" && c.Head == next {
			if path == want {
				changed = c.Regions
			}
			return nil
		}
		at := slices.Index(layers, c.Head)
		if !ok || at < 0 {
			return forgetChanges(path)
		}
		for _, layer := range layers[:at+1] {
			regions, mapped := held[layer]
			if !mapped {
				regions, err = heldRegions(ctx, layer, disk)
				if err != nil {
					regions = nil
				}
				held[layer] = regions
			}
			if regions == nil {
				return forgetChanges(path)
			}
			c.Regions = alignBackupRegions(append(c.Regions, regions...), disk.Bytes)
			if len(c.Regions) > maxBackupRegions {
				return forgetChanges(path)
			}
		}
		c.Head = next
		if !c.save(path) {
			return forgetChanges(path)
		}
		if path == want {
			changed = c.Regions
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return changed, nil
}

func forgetChanges(path string) error {
	if err := os.Remove(path); err != nil {
		return err
	}
	return syncManagedDir(filepath.Dir(path))
}
