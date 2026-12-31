// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

// An entry of a recovery manifest is the settled state of its VM. After an update or snapshot
// operation the cluster did not finish, the volume groups can hold volumes of the VM the entry does
// not name; an import defines the VM without them and must not let it go unnoticed.

// ListSharedLVMVolumes lists the paths of every VM volume in vg, active or not.
func ListSharedLVMVolumes(ctx context.Context, vg string) ([]string, error) {
	volumes, err := lvmVolumes(ctx, vg)
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, volume := range volumes {
		if lvmVolumeNamePattern.MatchString(volume.Name) {
			paths = append(paths, lvmVolumePath(vg, volume.Name))
		}
	}
	slices.Sort(paths)
	return paths, nil
}

var sharedLVMVolumePathPattern = regexp.MustCompile(`/dev/[A-Za-z0-9_.+-]+/nex-[0-9a-f-]{36}-[A-Za-z0-9_.+-]{1,86}`)

// Unrecorded lists the volumes of the VM among listed, volumes of any VM in the volume groups of
// its repositories, that the entry does not account for: every volume its layout, its snapshot
// history and its pending operation name, and every volume that operation adds
// (nex-<vm>-snap-<operation tag>-*), which resolving it settles.
func (v SharedLVMManifestVM) Unrecorded(listed []string) []string {
	var named [][]byte
	if layout, err := json.Marshal(v.Layout); err == nil {
		named = append(named, layout)
	}
	for _, item := range v.SnapshotHistoryItems {
		named = append(named, item.Data)
	}
	operation := ""
	if p := v.PendingOperation; p != nil {
		named = append(named, p.Intent)
		operation = lvmVolumeName(v.Spec.ID, "snap-"+lvmOperationTag(p.Reservation.OperationID)+"-")
	}
	known := map[string]bool{}
	for _, b := range named {
		for _, path := range sharedLVMVolumePathPattern.FindAll(b, -1) {
			known[string(path)] = true
		}
	}
	var unrecorded []string
	for _, path := range listed {
		vg, name, ok := lvmVolumeOf(path)
		if !ok || lvmVolumeVM(name) != v.Spec.ID || known[path] || operation != "" && strings.HasPrefix(name, operation) ||
			!slices.ContainsFunc(v.Repositories, func(r SharedLVMManifestRepository) bool { return r.VolumeGroup == vg }) {
			continue
		}
		unrecorded = append(unrecorded, path)
	}
	slices.Sort(unrecorded)
	return slices.Compact(unrecorded)
}

// SameSharedLVMManifestVM reports whether two repositories record the VM alike, apart from the
// cluster's own marks of its import.
func SameSharedLVMManifestVM(a, b SharedLVMManifestVM) bool {
	a.Pending, a.ImportError, a.UnrecordedVolumes = false, "", nil
	b.Pending, b.ImportError, b.UnrecordedVolumes = false, "", nil
	x, errA := json.Marshal(a)
	y, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(x, y)
}
