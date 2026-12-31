// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// managedDeleteSnapshots is what a VM delete removes because snapshot points made it: the
// points' native metadata, the layers only they use, and the firmware and TPM copies their
// captures made. Deleting the whole VM needs no merge: nothing is left that a layer could serve.
// The plan is read from libvirt and the journals once, frozen in the delete's journal before the
// first effect, and every step of it observes what it finds, so an interrupted delete is driven
// to the same end and removes nothing twice.
type managedDeleteSnapshots struct {
	// Points are the native point names libvirt holds for the VM.
	Points []string `json:"points"`
	// Layers are the images and volumes the VM owns that only the points keep: not part of the
	// VM's current disks and, when the disks are kept, not part of any kept file's chain.
	Layers []string `json:"layers,omitempty"`
	// Firmware are the points' NVRAM and TPM copies.
	Firmware []string `json:"firmware,omitempty"`
}

const managedDeleteSnapshotLimit = 1024

// paths lists every image, volume and firmware copy the plan removes.
func (p *managedDeleteSnapshots) paths() []string {
	if p == nil {
		return nil
	}
	return slices.Concat(p.Layers, p.Firmware)
}

// vmOwnedFiles reports whether a path is an image, overlay or firmware copy of vmID on a
// repository any journaled revision of it used (managedVMOwns). A storage this host can no longer
// verify is left out, so nothing there is ever recognised as the VM's own and deleted.
func vmOwnedFiles(ctx context.Context, js []managedJournal, vmID string) func(path string) bool {
	var ids []string
	for _, j := range js {
		if j.Command.VM == nil || j.Command.VM.ID != vmID {
			continue
		}
		for _, disk := range j.Command.VM.Disks {
			if !slices.Contains(ids, disk.StorageID) {
				ids = append(ids, disk.StorageID)
			}
		}
	}
	type home struct {
		storage protocol.StorageRegistration
		root    string
	}
	var homes []home
	for _, id := range ids {
		if storage, access, err := managedStorageByID(ctx, js, id, 0); err == nil {
			homes = append(homes, home{storage, access.Path})
		}
	}
	return func(path string) bool {
		return slices.ContainsFunc(homes, func(h home) bool { return managedVMOwns(h.storage, h.root, vmID, path) })
	}
}

// planDeleteSnapshots reads what deleting the VM takes with it besides its disks. cur carries the
// VM's observed current chains and paths the files its delete lists (managedDeleteDiskPaths).
// It returns the plan, nil for a VM with no retained snapshot, and the files left to the delete's
// own disk choice: paths without the layers only the points keep.
func (e *ManagedEngine) planDeleteSnapshots(ctx context.Context, js []managedJournal, cur managedJournal, paths []string, deleteDisks bool) (*managedDeleteSnapshots, []string, error) {
	vmID := cur.Command.VM.ID
	ids := retainedSnapshotIDs(js, vmID)
	// A point Nex did not make blocks libvirt's undefine whether or not the VM has retained
	// snapshots, so it is refused here, before any effect.
	names, err := nativeSnapshotNames(ctx, vmID)
	if err != nil {
		return nil, nil, err
	}
	plan := &managedDeleteSnapshots{}
	for name := range names {
		if id, ok := strings.CutPrefix(name, managedSnapshotNativeName("")); !ok || !slices.Contains(ids, id) {
			return nil, nil, errors.New("the VM has a snapshot point " + name + " that Nex did not make or no longer tracks; remove it with libvirt before deleting the VM")
		}
		plan.Points = append(plan.Points, name)
	}
	if len(ids) == 0 {
		return nil, paths, nil
	}
	slices.Sort(plan.Points)
	owned := vmOwnedFiles(ctx, js, vmID)
	// Every image a point keeps and the layers under each. A read-only disk or an ISO has no layer of
	// its own to follow, and the ISO under a media overlay lies outside the VM's directory.
	var candidates []string
	keep := func(path string) error {
		exists, err := snapshotLayerExists(ctx, path)
		if err != nil || !exists {
			return err
		}
		chain, err := observeManagedDiskChain(ctx, path)
		if err != nil {
			return err
		}
		for _, layer := range chain {
			if !slices.Contains(candidates, layer) {
				candidates = append(candidates, layer)
			}
		}
		return nil
	}
	for _, name := range plan.Points {
		point, _, err := readManagedNativeSnapshotXML(ctx, vmID, name)
		if err != nil {
			return nil, nil, err
		}
		files, err := snapshotPointFiles(point)
		if err != nil {
			return nil, nil, err
		}
		for _, file := range files {
			if file.Media {
				continue
			}
			if err := keep(file.Path); err != nil {
				return nil, nil, err
			}
		}
	}
	left, err := revertLayersLeft(ctx, js, vmID)
	if err != nil {
		return nil, nil, err
	}
	for _, tip := range left {
		if err := keep(tip.Path); err != nil {
			return nil, nil, err
		}
	}
	// protected files are never removed as point-only layers: the current chains, and, when the
	// disks are kept, the files an edit detached (a point may still name one) with their chains.
	protected := map[string]bool{}
	for _, chain := range cur.DiskChains {
		for _, layer := range chain {
			protected[layer] = true
		}
	}
	if !deleteDisks {
		for _, j := range js {
			if j.Result.Status != "succeeded" || (j.Command.VM == nil || j.Command.VM.ID != vmID) && (j.Command.Delete == nil || j.Command.Delete.VMID != vmID) {
				continue
			}
			for _, path := range j.Retained {
				exists, err := snapshotLayerExists(ctx, path)
				if err != nil {
					return nil, nil, err
				}
				if !exists {
					continue
				}
				chain, err := observeManagedDiskChain(ctx, path)
				if err != nil {
					return nil, nil, err
				}
				for _, layer := range chain {
					protected[layer] = true
				}
			}
		}
	}
	for _, layer := range candidates {
		if owned(layer) && !protected[layer] {
			plan.Layers = append(plan.Layers, layer)
		}
	}
	kept := slices.DeleteFunc(slices.Clone(paths), func(path string) bool { return slices.Contains(plan.Layers, path) })
	if !deleteDisks {
		// A file the delete keeps still reads through its own chain; a layer under it stays, and
		// stays listed with the kept files so storage detach still sees it.
		var spared []string
		for _, path := range kept {
			if protected[path] {
				continue
			}
			exists, err := snapshotLayerExists(ctx, path)
			if err != nil {
				return nil, nil, err
			}
			if !exists {
				continue
			}
			chain, err := observeManagedDiskChain(ctx, path)
			if err != nil {
				return nil, nil, err
			}
			for _, layer := range plan.Layers {
				if slices.Contains(chain, layer) && !slices.Contains(spared, layer) {
					spared = append(spared, layer)
				}
			}
		}
		plan.Layers = slices.DeleteFunc(plan.Layers, func(layer string) bool { return slices.Contains(spared, layer) })
		kept = append(kept, spared...)
	}
	for _, j := range js {
		if j.Command.Kind != "snapshot-create" || j.Command.VM == nil || j.Command.VM.ID != vmID || j.Snapshot == nil || !slices.Contains(ids, j.Command.OperationID) {
			continue
		}
		for _, artifact := range j.Snapshot.Firmware {
			if !owned(artifact.SnapshotPath) {
				return nil, nil, errors.New("a snapshot's firmware copy " + artifact.SnapshotPath + " is outside the VM's registered storage; inspect the VM on its host")
			}
			if !slices.Contains(plan.Firmware, artifact.SnapshotPath) {
				plan.Firmware = append(plan.Firmware, artifact.SnapshotPath)
			}
		}
	}
	slices.Sort(plan.Layers)
	slices.Sort(plan.Firmware)
	if len(plan.Layers)+len(plan.Firmware) > managedDeleteSnapshotLimit {
		return nil, nil, errors.New("the VM's snapshot layers exceed the ownership-check limit; inspect the VM on its host")
	}
	return plan, kept, nil
}

// verifyDeleteSnapshotLayers proves, before each run of the delete's effects, that every layer and
// copy it is about to remove is the VM's own: inside the VM's directory or volume name on a
// repository it used, a regular single-link file or one of its logical volumes, and in no other
// domain's disks. One that is already gone is skipped.
func (e *ManagedEngine) verifyDeleteSnapshotLayers(ctx context.Context, js []managedJournal, vmID string, plan *managedDeleteSnapshots) error {
	if plan == nil {
		return nil
	}
	owned := vmOwnedFiles(ctx, js, vmID)
	for _, path := range plan.Firmware {
		if !owned(path) {
			return errors.New("a snapshot's firmware copy is outside the VM's registered storage directory")
		}
	}
	var existing []string
	for _, path := range plan.Layers {
		clean, err := cleanImagePath(path)
		if err != nil || clean != path {
			return errors.New("a snapshot layer path is invalid")
		}
		if !owned(path) {
			return errors.New("a snapshot layer is outside the VM's registered storage directory")
		}
		if _, _, volume := lvmVolumeOf(path); volume {
			present, err := lvmVolumeExists(ctx, path)
			if err != nil {
				return err
			}
			if present {
				existing = append(existing, path)
			}
			continue
		}
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("a snapshot layer cannot be inspected: %w", err)
		}
		if !singleLinkRegularFile(path, info) {
			return errors.New("a snapshot layer is aliased or is not a regular file")
		}
		existing = append(existing, path)
	}
	if len(existing) == 0 {
		return nil
	}
	return proveLayersExclusive(ctx, vmID, existing)
}

// proveLayersExclusive checks that each existing volume is its active device node and that no
// other domain's disks include any of the layers. A test replaces it where no device exists.
var proveLayersExclusive = func(ctx context.Context, vmID string, existing []string) error {
	for _, path := range existing {
		if _, _, volume := lvmVolumeOf(path); volume {
			if err := checkManagedVolume(path); err != nil {
				return err
			}
		}
	}
	return exclusiveManagedDisks(ctx, vmID, existing)
}

// deleteNativeSnapshotPoints removes the metadata of each planned point that libvirt still holds,
// so libvirt will undefine the domain, and proves none is left.
func deleteNativeSnapshotPoints(ctx context.Context, vmID string, plan *managedDeleteSnapshots) error {
	if plan == nil {
		return nil
	}
	names, err := nativeSnapshotNames(ctx, vmID)
	if err != nil {
		return err
	}
	for _, name := range plan.Points {
		if !names[name] {
			continue
		}
		if _, err := managedVirsh(ctx, "snapshot-delete", vmID, name, "--metadata"); err != nil {
			return err
		}
	}
	after, err := nativeSnapshotNames(ctx, vmID)
	if err != nil {
		return err
	}
	if len(after) != 0 {
		return errors.New("the VM still has snapshot points after the delete removed its own; inspect the VM on its host")
	}
	return nil
}

// removeDeleteSnapshotState removes the planned firmware copies and layers once the domain is
// undefined, so nothing references them. State that is already gone is skipped.
func removeDeleteSnapshotState(ctx context.Context, plan *managedDeleteSnapshots) error {
	if plan == nil {
		return nil
	}
	for _, path := range plan.Firmware {
		if err := removeFirmwareState(ctx, path); err != nil {
			return err
		}
	}
	return wipeManagedDisks(ctx, plan.Layers)
}
