// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// crossSitePoints is the VM's snapshot points as the destination cluster holds them, with the
// definition that goes with them and the ISO artifacts their captures still need.
type crossSitePoints struct {
	spec      protocol.VMCreateSpec
	snapshots []protocol.ClusterVMSnapshot
	history   *protocol.ClusterVMSnapshotHistory
	items     []protocol.ClusterVMSnapshotHistoryBlob
	media     []string
}

// crossSitePointsFor rebinds the VM's snapshot points to this cluster and to where the copied disks
// now are: the cluster and networks first, then every storage, disk image path and digest. The
// points stay restorable here, and the VM can move on. recheck repeats the commit's admission before
// the target builds anything.
func crossSitePointsFor(ctx context.Context, s *Store, membership protocol.ClusterMembership, in crossSiteIncoming, req crossSiteCommitRequest, layout vmhost.MigrationLayout, recheck func() error) (crossSitePoints, error) {
	out := crossSitePoints{spec: in.Spec, media: []string{}}
	if len(req.Snapshots) == 0 && req.History == nil {
		return out, nil
	}
	if req.History == nil || len(req.Snapshots) == 0 {
		return out, errors.New("the VM's snapshot points arrived without their history")
	}
	if _, _, _, err := clusterVMHistoryFiles(*req.History, req.HistoryItems); err != nil {
		return out, err
	}
	reply, err := crossSiteHostCall(ctx, s, membership, in.TargetHostID, crossSiteStep{Step: "plan", OperationID: crossSiteProbeOperation(in.VMID), VMID: in.VMID})
	if err != nil {
		return out, err
	}
	registrations := map[string]protocol.StorageRegistration{}
	for _, candidate := range reply.Storage {
		registrations[candidate.Registration.ID] = candidate.Registration
	}
	networks := map[string]protocol.NetworkRegistration{}
	for _, network := range reply.Networks {
		networks[network.ID] = network
	}
	history, items, _, err := rebindClusterStorageImportHistory(*req.History, req.HistoryItems, vmhost.SnapshotRebind{ClusterID: in.Spec.ClusterID, NetworkMap: in.NetworkMap, Networks: networks})
	if err != nil {
		return out, err
	}
	files, storageIDs, _, err := clusterVMHistoryFiles(history, items)
	if err != nil {
		return out, err
	}
	installs, byTarget, err := crossSiteSnapshotInstalls(in, layout, files, registrations)
	if err != nil {
		return out, err
	}
	rehome := vmhost.SnapshotRehome{Storage: map[string]protocol.StorageRegistration{}, Paths: map[string]string{}}
	for _, id := range storageIDs {
		registration, ok := registrations[in.StorageMap[id]]
		if !ok {
			return out, errors.New("the VM's snapshot points name storage " + id + ", which has no destination storage")
		}
		rehome.Storage[id] = registration
	}
	for i, chain := range req.Layout.DiskChains {
		for j, old := range chain {
			rehome.Paths[old] = layout.DiskChains[i][j]
		}
		// Whatever else lies in the disk's directory moves with it.
		rehome.Paths[filepath.Dir(chain[0])] = filepath.Dir(layout.DiskChains[i][0])
	}
	if len(installs) != 0 {
		// The target builds the copies before the history is rewritten, which binds their manifests,
		// and records each copy it makes in the transfer's reservation, whose discard removes it.
		if err = recheck(); err != nil {
			return out, err
		}
		installed, installErr := crossSiteHostCall(ctx, s, membership, in.TargetHostID, crossSiteStep{Step: "install-snapshots", OperationID: crossSiteProbeOperation(in.VMID), TransferID: in.TransferID,
			VMID: in.VMID, Spec: &in.Spec, Layout: &layout, Installs: installs})
		if installErr != nil {
			return out, installErr
		}
		rehome.Manifests = installed.Manifests
		for _, install := range installs {
			file := byTarget[install.Target]
			rehome.Paths[file.Path] = install.Target
			// The store the point was taken from is now where the VM keeps its own.
			if live := map[string]string{"nvram": installed.LiveNVRAM, "tpm": installed.LiveTPM}[file.Kind]; file.Source != "" && live != "" {
				rehome.Paths[file.Source] = live
			}
		}
	}
	history, items, captured, err := clusterVMRehomeHistory(history, items, rehome)
	if err != nil {
		return out, err
	}
	out.history, out.items = &history, items
	revision := in.Spec.Revision
	for _, snapshot := range req.Snapshots {
		spec, ok := captured[snapshot.ID]
		if !ok {
			return out, errors.New("snapshot " + snapshot.Name + " has no capture journal in its history")
		}
		point, descriptorErr := clusterVMRehomedDescriptor(snapshot, spec)
		if descriptorErr != nil {
			return out, errors.New("snapshot " + snapshot.Name + " cannot be rebound: " + descriptorErr.Error())
		}
		out.snapshots = append(out.snapshots, point)
		revision = max(revision, spec.Revision+1)
	}
	out.spec.Revision = revision
	blobs := map[string][]byte{}
	for _, item := range items {
		blobs[item.SHA256] = item.Data
	}
	if out.media, err = clusterVMSnapshotHistoryMediaArtifactIDs(out.snapshots, history, blobs, ""); err != nil {
		return out, err
	}
	return out, nil
}

// crossSiteSnapshotFiles are the firmware copies (the UEFI variables and TPM state) the VM's snapshot
// points keep, in whatever form the source keeps them, or the reason the points cannot move: a
// history Core cannot read or carry.
func crossSiteSnapshotFiles(s *Store, record clusterVMRecord) (extras []crossSiteExtra, blocker string) {
	if record.SnapshotHistory == nil {
		if len(record.Snapshots) != 0 {
			return nil, "VM " + record.Spec.Name + " has snapshot points whose history is not portable, so they cannot move with it."
		}
		return nil, ""
	}
	history, items, err := clusterVMSnapshotHistoryBundle(s, *record.SnapshotHistory)
	if err != nil {
		return nil, "VM " + record.Spec.Name + " has a snapshot history Core cannot read: " + placementError(err)
	}
	files, _, _, err := clusterVMHistoryFiles(history, clusterVMHistoryBlobs(items))
	if err != nil {
		return nil, "VM " + record.Spec.Name + " has snapshot points that cannot move: " + placementError(err)
	}
	for _, file := range files {
		if !protocol.ValidSnapshotOperationID(file.Point) || file.Kind != "nvram" && file.Kind != "tpm" {
			return nil, "VM " + record.Spec.Name + " has a snapshot point whose firmware copy " + file.Path + " Core cannot identify, so the points cannot move with it."
		}
		extras = append(extras, crossSiteExtra{Path: file.Path, Kind: file.Kind, Point: file.Point})
	}
	return extras, ""
}

// crossSiteStepExtras are the firmware copies crossSiteSnapshotFiles lists, as a step asks the
// source host to read them.
func crossSiteStepExtras(s *Store, vmID string) ([]crossSiteExtra, error) {
	record, err := loadClusterVMMigration(s, vmID)
	if err != nil || record.VMID == "" {
		return nil, errors.New("the VM's record is not readable")
	}
	extras, blocker := crossSiteSnapshotFiles(s, record)
	if blocker != "" {
		return nil, errors.New(blocker)
	}
	return extras, nil
}

// crossSiteExtraPaths are where the source host keeps the copies of extras.
func crossSiteExtraPaths(extras []crossSiteExtra) []string {
	paths := make([]string, len(extras))
	for i, extra := range extras {
		paths[i] = extra.Path
	}
	return paths
}

// crossSiteSnapshotInstalls says where the target host builds each firmware copy of the VM's
// snapshot points: in the form its storage keeps it in, beside the disk it followed, from the file
// the data plane staged for it. It also answers which history file each target is.
func crossSiteSnapshotInstalls(in crossSiteIncoming, layout vmhost.MigrationLayout, files []vmhost.SnapshotHistoryFile, registrations map[string]protocol.StorageRegistration) ([]crossSiteInstall, map[string]vmhost.SnapshotHistoryFile, error) {
	var installs []crossSiteInstall
	byTarget := map[string]vmhost.SnapshotHistoryFile{}
	for _, file := range files {
		sent := slices.IndexFunc(in.SourceFiles, func(f protocol.CrossSiteFile) bool { return f.Kind == "snapshot-"+file.Kind && f.Point == file.Point })
		if sent < 0 || in.SourceFiles[sent].Index >= len(in.Files) || in.SourceFiles[sent].Disk >= len(layout.DiskChains) {
			return nil, nil, errors.New("the firmware copy of snapshot point " + file.Point + " was not sent")
		}
		registration, ok := registrations[in.Spec.Disks[in.SourceFiles[sent].Disk].StorageID]
		if !ok {
			return nil, nil, errors.New("the firmware copy of snapshot point " + file.Point + " follows a disk that has no destination storage")
		}
		target, err := vmhost.SnapshotFirmwareTarget(registration, in.VMID, file, filepath.Dir(layout.DiskChains[in.SourceFiles[sent].Disk][0]))
		if err != nil {
			return nil, nil, err
		}
		staged := filepath.Base(in.Files[in.SourceFiles[sent].Index].Target)
		installs = append(installs, crossSiteInstall{Kind: file.Kind, Name: strings.TrimSuffix(staged, ".tar"), Target: target})
		byTarget[target] = file
	}
	return installs, byTarget, nil
}

// crossSiteCopiedStorage are the destination storages the copied disks and their snapshot points
// live on: the target's own, not shared storage the move keeps using.
func crossSiteCopiedStorage(spec protocol.VMCreateSpec, snapshots []protocol.ClusterVMSnapshot) []string {
	var ids []string
	for _, disk := range spec.Disks {
		ids = append(ids, disk.StorageID)
	}
	for _, snapshot := range snapshots {
		if snapshot.Dependencies != nil {
			ids = append(ids, snapshot.Dependencies.StorageIDs...)
		}
	}
	return ids
}
