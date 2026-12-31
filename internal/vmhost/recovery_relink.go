// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// relinkImportedLayers points the qcow2 layers of an imported VM at their backing files under this
// host's data roots. A layer names its backing file by absolute path, so a repository attached at
// another root still names the root it was written under. Only a reference to the same file of the
// VM's own folder is changed, and only when that file is here and a recorded chain has it beneath
// the layer; a recorded layer that names any other file here refuses the import. With chains, the
// layout's, the result must also be exactly those chains. All of that is checked before the first
// write. qemu-img takes each layer's write lock, and a repeat changes only what is left. journals
// are the VM's staged snapshot journals, whose points can lie on other repositories, and pending
// is the journal of its unfinished snapshot operation, if any. A file no chain names is left alone,
// except a retained file over another recorded file, and the new layer an unfinished revert put
// directly over its point.
func relinkImportedLayers(ctx context.Context, js []managedJournal, spec protocol.VMCreateSpec, journals map[string][]byte, pending *managedJournal, retained []MigrationRetained, chains [][]string) error {
	var storages []string
	below := map[string]map[string]bool{} // recorded layer -> every layer a recorded chain has beneath it
	record := func(chain []string) {
		for i, path := range chain {
			if below[path] == nil {
				below[path] = map[string]bool{}
			}
			for _, lower := range chain[i+1:] {
				below[path][lower] = true
			}
		}
	}
	for _, chain := range chains {
		record(chain)
	}
	observe := func(j *managedJournal) {
		for _, o := range journalRecordRefs(j).observations {
			for _, disk := range o.Disks {
				storages = append(storages, disk.StorageID)
				record(disk.Layers)
			}
		}
	}
	kept := map[string]bool{}
	for _, file := range retained {
		kept[file.Path] = true
		storages = append(storages, file.StorageID)
	}
	points := map[string]bool{} // the layers an unfinished revert puts its new ones over
	if pending != nil {
		observe(pending)
		if pending.SnapshotRevert != nil {
			for _, disk := range pending.SnapshotRevert.Target.Disks {
				points[disk.Source] = true
			}
		}
	}
	for _, disk := range spec.Disks {
		storages = append(storages, disk.StorageID)
	}
	for _, raw := range journals {
		var j managedJournal
		if err := json.Unmarshal(raw, &j); err != nil {
			return errors.New("a snapshot journal cannot be read")
		}
		observe(&j)
	}
	slices.Sort(storages)
	backing := map[string]string{}
	var stale []string
	for _, id := range slices.Compact(storages) {
		registered, err := managedStorage(js, id)
		if err != nil {
			continue // ensureVMStorage and the snapshot's own checks answer for a missing storage.
		}
		root, files := diskTransferFileRoot(registered)
		if !files {
			continue
		}
		if _, _, err = managedStorageByID(ctx, js, id, 0); err != nil {
			return err
		}
		dir := filepath.Join(root, protocol.NexShareVMsDir, spec.Folder)
		err = filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || !entry.Type().IsRegular() || !qcow2File(path) {
				return err
			}
			layer, err := inspectManagedLayer(ctx, path)
			if err != nil {
				if below[path] != nil || kept[path] || ctx.Err() != nil {
					return err
				}
				return nil
			}
			backing[path] = layer.Backing
			_, name, found := strings.Cut(layer.Backing, "/"+protocol.NexShareVMsDir+"/"+spec.Folder+"/")
			here := filepath.Join(dir, name)
			if !found || here == layer.Backing || here == path || !qcow2File(here) {
				return nil
			}
			switch {
			case below[path][here], below[path] == nil && (points[here] || kept[path] && (kept[here] || below[here] != nil)):
				backing[path] = here
				stale = append(stale, path)
			case below[path] != nil:
				return errRelinkChain(spec.ID)
			}
			return nil
		})
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if len(stale) == 0 {
		return nil
	}
	for _, chain := range chains {
		for i, path := range chain {
			below := ""
			if i+1 < len(chain) {
				below = chain[i+1]
			}
			if _, _, volume := lvmVolumeOf(path); !volume && backing[path] != below {
				return errRelinkChain(spec.ID)
			}
		}
	}
	for _, path := range stale {
		if err := DiskTransferRebase(ctx, path, backing[path]); err != nil {
			return err
		}
	}
	return nil
}

func errRelinkChain(vmID string) error {
	return errors.New("the disk files of VM " + vmID + " do not form the disk chain its recovery record names; nothing was changed")
}

// qcow2File reports whether path is a regular file, not a link, that starts as a qcow2 image does.
func qcow2File(path string) bool {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	magic := make([]byte, 4)
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	_, err = io.ReadFull(f, magic)
	return err == nil && string(magic) == "QFI\xfb"
}
