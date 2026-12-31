// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// The master keeps the recovery record of an NFS, SMB, local or ZFS repository in a versioned,
// checksummed file set on its data root (vmhost.WriteFileRecovery), the way it keeps a shared LVM
// repository's manifest on the LUN, under the same rule: a VM change completes only once its
// record is durable. A local or ZFS repository is attached to one host, which writes the record
// the master builds for it (protocol.RecoveryRecordWrite); the master writes every other one
// itself. Core never imports such a record on its own. The VMs a replacement cluster finds in one
// wait, pending, until the operator imports them (storage-import-vms), because only the operator
// can say the hosts that ran them are off.

// The repository's record and where it lives; tests replace them.
var (
	readClusterFileRecord     = vmhost.ReadFileRecovery
	writeClusterFileRecord    = vmhost.WriteFileRecovery
	clusterFileRecordLocation = vmhost.FileRecoveryLocationOf
)

// clusterRecoveryRecorded reports whether repo, registered on this host, keeps a recovery record:
// a shared LVM repository, or a file repository attached at a data root that is not on the
// system data volume. A dataset or Core mount that is not mounted still keeps one.
func clusterRecoveryRecorded(repo protocol.StorageRegistration) bool {
	if !clusterRecoveryFileRepository(repo) {
		return protocol.IsSharedLVM(repo)
	}
	_, err := clusterFileRecordLocation(repo)
	return err == nil || errors.Is(err, vmhost.ErrFileRecoveryUnmounted)
}

// clusterRecoveryFileRepository reports whether repo keeps its recovery record as files on its
// data root, rather than as a manifest volume.
func clusterRecoveryFileRepository(repo protocol.StorageRegistration) bool {
	switch repo.StorageKind() {
	case protocol.StorageKindNFS, protocol.StorageKindSMB, protocol.StorageKindLocal, protocol.StorageKindZFS:
		return true
	}
	return false
}

// clusterRecoveryHostRepository reports whether repo is attached to its own host only, a local
// directory or a ZFS dataset, so that host writes its record.
func clusterRecoveryHostRepository(repo protocol.StorageRegistration) bool {
	kind := repo.StorageKind()
	return kind == protocol.StorageKindLocal || kind == protocol.StorageKindZFS
}

// clusterRecoveryKey names repo's record among the master's: its ID and, for a host's own
// repository, its host, because a cluster-scoped ZFS repository has a pool, and a record, on
// each host under one ID.
func clusterRecoveryKey(repo protocol.StorageRegistration) string {
	if clusterRecoveryHostRepository(repo) {
		return repo.HostID + "/" + repo.ID
	}
	return repo.ID
}

// clusterRecoveryReposOn are the repositories of repos a VM on host can lie on: the shared ones
// and host's own.
func clusterRecoveryReposOn(host string, repos []protocol.StorageRegistration) []protocol.StorageRegistration {
	return slices.DeleteFunc(slices.Clone(repos), func(repo protocol.StorageRegistration) bool {
		return clusterRecoveryHostRepository(repo) && repo.HostID != host
	})
}

// clusterRecoveryOwnedElsewhere reports whether repo is another host's local or ZFS repository,
// whose record only that host reads and writes.
func clusterRecoveryOwnedElsewhere(s *Store, repo protocol.StorageRegistration) bool {
	return clusterRecoveryHostRepository(repo) && repo.HostID != s.State.HostID
}

// clusterRecoveryRecordLocation is where this host finds the record of the file repository repo, and
// where it keeps the marker of that record. Only this host's own reads and writes teach it the
// marker, so a new master or a rebuilt host learns it from the first record it can read.
func clusterRecoveryRecordLocation(s *Store, repo protocol.StorageRegistration) (vmhost.FileRecoveryLocation, error) {
	loc, err := clusterFileRecordLocation(repo)
	loc.MarkerStore = filepath.Join(s.dir, "cluster/recovery-markers", repo.ID)
	return loc, err
}

// readClusterRecoveryRecord reads repo's recovery record from the repository itself, whatever
// its kind: nil when it holds none. It never uses a copy this process holds. Any error means the
// result must not be used; clusterRecoveryRecordStatus classifies it. Another host's local or ZFS
// repository is read through its owner (readClusterRecoveryRecordOf).
func readClusterRecoveryRecord(ctx context.Context, s *Store, repo protocol.StorageRegistration) (*vmhost.SharedLVMManifest, error) {
	if !clusterRecoveryFileRepository(repo) {
		return readClusterStorageManifest(ctx, repo.Source.ISCSI.VolumeGroup)
	}
	loc, err := clusterRecoveryRecordLocation(s, repo)
	if err != nil {
		return nil, err
	}
	return readClusterFileRecord(ctx, loc)
}

// readClusterRecoveryRecordOf reads repo's record where it lives: a member's local or ZFS
// repository through that member (protocol.RecoveryRecordRead), any other here.
func readClusterRecoveryRecordOf(ctx context.Context, s *Store, repo protocol.StorageRegistration) (*vmhost.SharedLVMManifest, error) {
	if !clusterRecoveryOwnedElsewhere(s, repo) {
		return readClusterRecoveryRecord(ctx, s, repo)
	}
	raw, err := clusterRecoveryRecordCall(ctx, s, repo.HostID, protocol.RecoveryRecordStep{Step: protocol.RecoveryRecordRead, ClusterID: s.State.ClusterID, StorageID: repo.ID, Generation: repo.Generation})
	if err != nil {
		return nil, clusterRecoveryOwnerError(s, repo, err)
	}
	var reply protocol.RecoveryRecordReadReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		return nil, errors.New("host " + memberHostName(s, repo.HostID) + " sent an unreadable answer for the recovery record of storage " + repo.Name)
	}
	switch reply.Status {
	case protocol.RecoveryRecordOK:
		var m vmhost.SharedLVMManifest
		decoder := json.NewDecoder(bytes.NewReader(reply.Record))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&m); err != nil || decoder.More() {
			// Its host read it, so that host runs a newer Core than this one.
			return nil, vmhost.ErrFileRecoveryIncompatible
		}
		return &m, nil
	case protocol.RecoveryRecordMissing:
		return nil, nil
	case protocol.RecoveryRecordCorrupt:
		switch {
		case reply.Foreign:
			return nil, vmhost.ErrFileRecoveryForeign
		case !reply.Replaceable:
			return nil, vmhost.ErrFileRecoveryUnproven
		}
		return nil, fmt.Errorf("%w: %s", vmhost.ErrFileRecoveryInvalid, reply.Detail)
	case protocol.RecoveryRecordIncompatible:
		return nil, vmhost.ErrFileRecoveryIncompatible
	}
	return nil, errors.New("host " + memberHostName(s, repo.HostID) + " could not read storage " + repo.Name + ": " + reply.Detail)
}

// writeClusterRecoveryRecord records m on repo itself, through its owner for another host's local
// or ZFS repository. Only the owner's receipt of exactly these bytes counts as written. fresh says m
// was built without a record to start from, so a record that can be read now refuses it with
// vmhost.ErrFileRecoveryChanged.
func writeClusterRecoveryRecord(ctx context.Context, s *Store, repo protocol.StorageRegistration, m vmhost.SharedLVMManifest, fresh bool) error {
	if !clusterRecoveryFileRepository(repo) {
		return writeClusterStorageManifest(ctx, repo.Source.ISCSI.VolumeGroup, m)
	}
	if clusterRecoveryOwnedElsewhere(s, repo) {
		raw, err := json.Marshal(m)
		if err != nil {
			return err
		}
		reply, err := clusterRecoveryRecordCall(ctx, s, repo.HostID, protocol.RecoveryRecordStep{Step: protocol.RecoveryRecordWrite, ClusterID: s.State.ClusterID, StorageID: repo.ID, Generation: repo.Generation, Record: raw, Fresh: fresh})
		var refusal clusterRecoveryStepRefusal
		if errors.As(err, &refusal) {
			if fresh && refusal.status == http.StatusConflict {
				return vmhost.ErrFileRecoveryChanged
			}
			// The owner's reading of its record says whether Core may ever write over it.
			if m, read := readClusterRecoveryRecordOf(ctx, s, repo); clusterRecoveryRecordStatus(m, read) == clusterRecoveryRecordIncompatible || errors.Is(read, vmhost.ErrFileRecoveryForeign) || errors.Is(read, vmhost.ErrFileRecoveryUnproven) {
				return read
			}
		}
		if err != nil {
			return clusterRecoveryOwnerError(s, repo, err)
		}
		var receipt protocol.RecoveryRecordReceipt
		if sum := sha256.Sum256(raw); json.Unmarshal(reply, &receipt) != nil || receipt.SHA256 != hex.EncodeToString(sum[:]) {
			return errors.New("host " + memberHostName(s, repo.HostID) + " did not confirm the recovery record of storage " + repo.Name + " it was sent")
		}
		return nil
	}
	loc, err := clusterRecoveryRecordLocation(s, repo)
	if err != nil {
		return err
	}
	loc.Fresh = fresh
	err = writeClusterFileRecord(ctx, loc, m)
	if clusterRecoveryHostRepository(repo) {
		clusterStorageManifestRuntimeFor(s).own(repo.ID, m, err)
	}
	return err
}

// clusterRecoveryStepRefusal is a peer's answer to a recovery record step other than success:
// it answered, and said why not.
type clusterRecoveryStepRefusal struct {
	status int
	reason string
}

func (e clusterRecoveryStepRefusal) Error() string { return e.reason }

// clusterRecoveryOwnerError names the host that keeps repo's record in a failed step: one that
// refused, or one that did not answer and must, before the change completes.
func clusterRecoveryOwnerError(s *Store, repo protocol.StorageRegistration, err error) error {
	name := memberHostName(s, repo.HostID)
	if errors.As(err, new(clusterRecoveryStepRefusal)) {
		return errors.New("host " + name + " refused the recovery record of storage " + repo.Name + ": " + err.Error())
	}
	return clusterRecoveryOwnerSilent{errors.New("host " + name + " keeps the recovery record of storage " + repo.Name + " and did not answer (" + placementError(err) + "); the change completes once " + name + " answers")}
}

// clusterRecoveryOwnerSilent is a recovery record step its owner did not answer.
type clusterRecoveryOwnerSilent struct{ error }

// clusterRecoveryRecordCall sends step to host over the cluster's pinned mutual TLS and returns
// its reply; tests replace it.
var clusterRecoveryRecordCall = postClusterRecoveryRecordStep

func postClusterRecoveryRecordStep(ctx context.Context, s *Store, host string, step protocol.RecoveryRecordStep) ([]byte, error) {
	membership, err := Membership(s)
	if err != nil {
		return nil, err
	}
	member, ok := clusterMemberByID(membership, host)
	origin := member.PeerOrigin
	if host == membership.MasterHostID {
		origin, err = ClusterMasterURL(s)
	}
	if err != nil || !ok || origin == "" {
		return nil, errors.New("host " + host + " has no cluster address")
	}
	client, err := clusterTransferClient(s, origin, host)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	body, err := json.Marshal(step)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(origin, "/")+clusterRecoveryRecordPath, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, protocol.RecoveryRecordStepLimit))
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		return nil, clusterRecoveryStepRefusal{status: response.StatusCode, reason: strings.TrimSpace(string(raw))}
	}
	return raw, nil
}

// The outcomes of reading a recovery record.
const (
	clusterRecoveryRecordMissing      = "missing"
	clusterRecoveryRecordOK           = "ok"
	clusterRecoveryRecordCorrupt      = "corrupt"
	clusterRecoveryRecordIncompatible = "incompatible"
	clusterRecoveryRecordUnreadable   = "unreadable"
)

// clusterRecoveryRecordStatus classifies what readClusterRecoveryRecord returned: no record, a
// record, a damaged or foreign one, one a newer Core wrote, or a repository that could not be
// read at all (a stalled share, a failed mount).
func clusterRecoveryRecordStatus(m *vmhost.SharedLVMManifest, err error) string {
	switch {
	case errors.Is(err, vmhost.ErrFileRecoveryIncompatible):
		return clusterRecoveryRecordIncompatible
	case errors.Is(err, vmhost.ErrFileRecoveryInvalid), errors.Is(err, vmhost.ErrSharedLVMManifestInvalid):
		return clusterRecoveryRecordCorrupt
	case err != nil:
		return clusterRecoveryRecordUnreadable
	case m == nil:
		return clusterRecoveryRecordMissing
	}
	return clusterRecoveryRecordOK
}

// clusterRecoveryRecordReplaceable reports whether err is a file record Core may replace with a
// fresh one: proven the repository's own, only damaged or in a format this Core does not read. A shared
// LVM manifest is never one: its writer refuses an unusable manifest, whose LUN is added again.
func clusterRecoveryRecordReplaceable(err error) bool {
	return errors.Is(err, vmhost.ErrFileRecoveryInvalid) && !errors.Is(err, vmhost.ErrFileRecoveryForeign) && !errors.Is(err, vmhost.ErrFileRecoveryUnproven)
}

// clusterRecoveryRecordForeign reports whether err is that repo holds the file record of another
// repository, which lists no VM of this cluster.
func clusterRecoveryRecordForeign(repo protocol.StorageRegistration, err error) bool {
	return errors.Is(err, vmhost.ErrFileRecoveryForeign) || clusterRecoveryFileRepository(repo) && errors.Is(err, errClusterStorageManifestUnrestored)
}

// clusterRecoveryRecordBlocked is why Core cannot keep the recovery record of a repository until
// the operator acts, in Core's words for them.
type clusterRecoveryRecordBlocked struct {
	reason string
	err    error
}

func (e clusterRecoveryRecordBlocked) Error() string { return e.reason }
func (e clusterRecoveryRecordBlocked) Unwrap() error { return e.err }

// clusterRecoveryRecordProblem words err, from reading or writing repo's record, for the operator.
func clusterRecoveryRecordProblem(repo protocol.StorageRegistration, err error) error {
	reason := "Core cannot read the recovery record on storage " + repo.Name + ". Check that the storage is connected, then try again."
	switch {
	case err == nil || errors.As(err, new(clusterRecoveryRecordBlocked)):
		return err
	case errors.Is(err, vmhost.ErrFileRecoveryIncompatible):
		reason = "The recovery record on storage " + repo.Name + " was written by a newer Nex Core. Update Nex Core on every host, then try again."
	case errors.Is(err, vmhost.ErrFileRecoveryForeign), errors.Is(err, errClusterStorageManifestUnrestored):
		reason = "Storage " + repo.Name + " holds the recovery record of other storage, so Core does not write to it. Detach it, then add it again with Import existing data."
	case errors.Is(err, vmhost.ErrFileRecoveryUnproven):
		reason = "Core cannot use the recovery record on storage " + repo.Name + " and cannot tell whether it is its own. Update Nex Core on every host first. If that does not help and no other cluster uses this storage, remove its .nex-recovery folder; VMs waiting to be recovered on it are then lost."
	case errors.Is(err, vmhost.ErrSharedLVMManifestInvalid):
		reason = "The recovery record on storage " + repo.Name + " is damaged or out of date. Move or back up its VMs, detach it, then add the LUN again as new storage."
	}
	return clusterRecoveryRecordBlocked{reason: reason, err: err}
}

// clusterRecoveryRecordRefusal refuses new VM data on the repositories ids of this host while the
// record of one cannot be kept, before anything is created or copied: the VM's change could never
// complete. A damaged record proven the repository's own passes, because the next write replaces it.
// A shared LVM manifest another host holds at this moment is no reason to refuse.
func clusterRecoveryRecordRefusal(ctx context.Context, s *Store, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	storage, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		return nil // The change itself is refused on this, in its own words.
	}
	for _, repo := range storage {
		if repo.Tombstone || !slices.Contains(ids, repo.ID) || !clusterRecoveryRecorded(repo) || !clusterStorageManifestIdentified(repo) {
			continue
		}
		m, err := readClusterRecoveryRecord(ctx, s, repo)
		switch {
		case err == nil && m != nil && !clusterStorageManifestRestored(s, repo, *m):
			err = errClusterStorageManifestUnrestored
		case err == nil, clusterRecoveryRecordReplaceable(err), !clusterRecoveryFileRepository(repo) && !errors.Is(err, vmhost.ErrSharedLVMManifestInvalid):
			continue
		}
		return clusterVMPlacementRefusal(clusterRecoveryRecordProblem(repo, err).Error())
	}
	return nil
}

func vmDiskStorageIDs(spec protocol.VMCreateSpec) []string {
	ids := make([]string, 0, len(spec.Disks))
	for _, disk := range spec.Disks {
		ids = append(ids, disk.StorageID)
	}
	return ids
}

// clusterVMChangeRecordRefusal is clusterRecoveryRecordRefusal for the repositories a VM create, or
// an update that adds or moves a disk, starts to use. A change already begun goes on.
func clusterVMChangeRecordRefusal(ctx context.Context, s *Store, engine *vmhost.ManagedEngine, cmd protocol.Command) error {
	if cmd.VM == nil || cmd.Kind != "vm-create" && cmd.Kind != "vm-update" {
		return nil
	}
	if _, begun := engine.JournaledRequest(cmd.OperationID); begun {
		return nil
	}
	ids := vmDiskStorageIDs(*cmd.VM)
	if cmd.Kind == "vm-update" {
		current, _ := engine.VMDefinition(cmd.VM.ID)
		used := vmDiskStorageIDs(current)
		ids = slices.DeleteFunc(ids, func(id string) bool { return slices.Contains(used, id) })
	}
	return clusterRecoveryRecordRefusal(ctx, s, ids)
}

// clusterVMMoveRecordRefusal is clusterRecoveryRecordRefusal for the repositories of this host, the
// target of a VM move, that the VM's disks are copied to. A disk moved in place adds nothing there. A
// repository of each host under one ID, such as a cluster-wide ZFS dataset, is still copied to.
func clusterVMMoveRecordRefusal(ctx context.Context, s *Store, step clusterVMMigrateStep) error {
	ids := vmDiskStorageIDs(*step.Spec)
	if step.Layout != nil {
		used, copied := vmDiskStorageIDs(step.Layout.Spec), clusterVMCopyTargetIDs(step.Copy)
		ids = slices.DeleteFunc(ids, func(id string) bool { return slices.Contains(used, id) && !slices.Contains(copied, id) })
	}
	return clusterRecoveryRecordRefusal(ctx, s, ids)
}

// clusterFileManifestRepository is the identity a recovery record holds of a file repository:
// an NFS or SMB source without credentials, a local directory's filesystem UUID, a ZFS dataset's
// pool and dataset GUIDs. The marker joins it only on the repository.
func clusterFileManifestRepository(repo protocol.StorageRegistration) vmhost.SharedLVMManifestRepository {
	recorded := vmhost.SharedLVMManifestRepository{ID: repo.ID, Name: repo.Name, Generation: repo.Generation, Kind: repo.StorageKind()}
	if repo.Source.NFS != nil {
		source := *repo.Source.NFS
		recorded.NFS = &source
	}
	if repo.Source.SMB != nil {
		source := *repo.Source.SMB
		recorded.SMB = &source
	}
	if repo.Identity.Local != nil {
		recorded.FilesystemUUID = repo.Identity.Local.FilesystemUUID
	}
	if repo.Identity.ZFS != nil {
		recorded.PoolGUID, recorded.DatasetGUID = repo.Identity.ZFS.PoolGUID, repo.Identity.ZFS.DatasetGUID
	}
	return recorded
}

// clusterFileRepositoryRestored reports whether the registered file repository is the one the
// recorded identity names: its kind and the directory of its data root, filesystem or dataset.
func clusterFileRepositoryRestored(repo protocol.StorageRegistration, recorded vmhost.SharedLVMManifestRepository) bool {
	want := clusterFileManifestRepository(repo)
	return recorded.Kind == want.Kind && (recorded.NFS == nil) == (want.NFS == nil) && (recorded.SMB == nil) == (want.SMB == nil) &&
		(want.NFS == nil || recorded.NFS.Directory == want.NFS.Directory) && (want.SMB == nil || recorded.SMB.Directory == want.SMB.Directory) &&
		recorded.FilesystemUUID == want.FilesystemUUID && recorded.PoolGUID == want.PoolGUID && recorded.DatasetGUID == want.DatasetGUID
}

// clusterImportRepository describes a recorded repository this cluster has not registered, for
// the operator: the volume group of a LUN, or the server and export or share of a file repository.
func clusterImportRepository(listed vmhost.SharedLVMManifestRepository) protocol.StorageImportRepository {
	missing := protocol.StorageImportRepository{ID: listed.ID, Name: listed.Name, VolumeGroup: listed.VolumeGroup, Kind: listed.Kind}
	switch {
	case listed.NFS != nil:
		missing.Location = listed.NFS.Server + ":" + listed.NFS.Export
	case listed.SMB != nil:
		missing.Location = "//" + listed.SMB.Server + "/" + listed.SMB.Share
	}
	return missing
}

// clusterStorageManifestIdentified reports whether repo carries what its record is keyed by: the
// volume group and its UUID on shared LVM, a data root for a file repository, and the filesystem
// UUID of a local directory or the pool and dataset GUIDs of a ZFS dataset.
func clusterStorageManifestIdentified(repo protocol.StorageRegistration) bool {
	switch {
	case !clusterRecoveryFileRepository(repo):
		return repo.Identity.ISCSI != nil && repo.Identity.ISCSI.VolumeGroupUUID != ""
	case repo.Path == "":
		return false
	case repo.StorageKind() == protocol.StorageKindLocal:
		return repo.Identity.Local != nil && repo.Identity.Local.FilesystemUUID != ""
	case repo.StorageKind() == protocol.StorageKindZFS:
		return repo.Identity.ZFS != nil && repo.Identity.ZFS.PoolGUID != "" && repo.Identity.ZFS.DatasetGUID != ""
	}
	return true
}

// clusterStorageManifestSameRepository reports whether the registered repo is the one a record
// lists: the volume group and its UUID on shared LVM, the kind and directory on a share.
func clusterStorageManifestSameRepository(repo protocol.StorageRegistration, listed vmhost.SharedLVMManifestRepository) bool {
	if clusterRecoveryFileRepository(repo) {
		return clusterFileRepositoryRestored(repo, listed)
	}
	return listed.Kind == "" && repo.Identity.ISCSI != nil && repo.Identity.ISCSI.VolumeGroupUUID == listed.VolumeGroupUUID &&
		repo.Source.ISCSI.VolumeGroup == listed.VolumeGroup
}

// recoveryStepRepository is the registration on this host, its owner, of the local or ZFS
// repository a step names, and where its record lives. A repository this host does not hold, or
// one that keeps no record here, is errRecoveryStepNotOwned; another generation is
// errRecoveryStepChanged; one whose filesystem is not mounted is vmhost.ErrFileRecoveryUnmounted.
func recoveryStepRepository(s *Store, step protocol.RecoveryRecordStep) (protocol.StorageRegistration, vmhost.FileRecoveryLocation, error) {
	storage, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		return protocol.StorageRegistration{}, vmhost.FileRecoveryLocation{}, errors.New("this host's storage state is unavailable; try again")
	}
	i := slices.IndexFunc(storage, func(repo protocol.StorageRegistration) bool { return repo.ID == step.StorageID && !repo.Tombstone })
	if i < 0 || !clusterRecoveryHostRepository(storage[i]) || storage[i].HostID != s.State.HostID || storage[i].ClusterID != step.ClusterID {
		return protocol.StorageRegistration{}, vmhost.FileRecoveryLocation{}, errRecoveryStepNotOwned
	}
	loc, err := clusterRecoveryRecordLocation(s, storage[i])
	if errors.Is(err, vmhost.ErrFileRecoveryUnmounted) {
		return protocol.StorageRegistration{}, vmhost.FileRecoveryLocation{}, err
	}
	if err != nil {
		return protocol.StorageRegistration{}, vmhost.FileRecoveryLocation{}, fmt.Errorf("%w: %v", errRecoveryStepNotOwned, err)
	}
	if storage[i].Generation != step.Generation {
		return protocol.StorageRegistration{}, vmhost.FileRecoveryLocation{}, errRecoveryStepChanged
	}
	return storage[i], loc, nil
}

// recoveryRecordWrite writes the master's record of a local or ZFS repository on this host, its
// owner (protocol.RecoveryRecordWrite), under the record's slot rules, and keeps the outcome this
// host reports for the repository.
func recoveryRecordWrite(ctx context.Context, s *Store, step protocol.RecoveryRecordStep) (protocol.RecoveryRecordReceipt, error) {
	repo, loc, err := recoveryStepRepository(s, step)
	if err != nil {
		return protocol.RecoveryRecordReceipt{}, err
	}
	var m vmhost.SharedLVMManifest
	decoder := json.NewDecoder(bytes.NewReader(step.Record))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&m); err != nil || decoder.More() {
		return protocol.RecoveryRecordReceipt{}, fmt.Errorf("%w: the recovery record sent does not match its schema", errRecoveryStepInvalid)
	}
	if m.Repository.ID != repo.ID || m.Repository.Generation != repo.Generation || !clusterFileRepositoryRestored(repo, m.Repository) {
		return protocol.RecoveryRecordReceipt{}, errRecoveryStepChanged
	}
	// The write names the repository's own marker before it checks the record; so does this check.
	marked := m
	marked.Repository.MarkerID = loc.MarkerID
	if err := marked.Valid(); err != nil {
		return protocol.RecoveryRecordReceipt{}, fmt.Errorf("%w: %v", errRecoveryStepInvalid, err)
	}
	loc.Fresh = step.Fresh
	err = writeClusterFileRecord(ctx, loc, m)
	clusterStorageManifestRuntimeFor(s).own(repo.ID, m, err)
	if err != nil {
		return protocol.RecoveryRecordReceipt{}, err
	}
	sum := sha256.Sum256(step.Record)
	return protocol.RecoveryRecordReceipt{WrittenAt: m.WrittenAt, VMs: len(m.VMs), SHA256: hex.EncodeToString(sum[:])}, nil
}

// readOwnRecoveryRecord reads the record of repo, a local or ZFS repository of this host, and keeps
// what it means for the health this host reports of it.
func readOwnRecoveryRecord(ctx context.Context, s *Store, repo protocol.StorageRegistration) (*vmhost.SharedLVMManifest, error) {
	m, err := readClusterRecoveryRecord(ctx, s, repo)
	var problem error
	if err != nil && !clusterRecoveryRecordReplaceable(err) {
		problem = clusterRecoveryRecordProblem(repo, err)
	}
	clusterStorageManifestRuntimeFor(s).ownRead(repo.ID, problem)
	return m, err
}

// rereadBlockedRecoveryRecords reads again each record of this host's own repositories it reports a
// problem with. The master asks for a record it has read only once, so a share that failed for a
// moment, or one the operator put right, would stay reported.
func rereadBlockedRecoveryRecords(ctx context.Context, s *Store, runtime *clusterStorageManifestRuntime) {
	storage, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		return
	}
	for _, repo := range storage {
		runtime.mu.Lock()
		blocked := runtime.owned[repo.ID].blocked
		runtime.mu.Unlock()
		if blocked && !repo.Tombstone && clusterRecoveryHostRepository(repo) && repo.HostID == s.State.HostID {
			_, _ = readOwnRecoveryRecord(ctx, s, repo)
		}
	}
}

// findLostRecoveryRecords reads again each file record the master holds a copy of, and marks those
// the repository no longer holds: removed, damaged, or back at an older copy. The pass then writes them
// from the master's copy, which may be the only list of VMs waiting to be recovered. A record that
// names another cluster is never written over, whatever its time. It holds no lock while it reads, so a host or share that does not answer delays no VM change.
func findLostRecoveryRecords(ctx context.Context, s *Store, runtime *clusterStorageManifestRuntime) {
	repos, err := clusterStorageManifestRepositories(s)
	if err != nil {
		return
	}
	var wg sync.WaitGroup
	for _, repo := range repos {
		key := clusterRecoveryKey(repo)
		held, _ := runtime.copy(key)
		if held == nil || !clusterRecoveryFileRepository(repo) || !clusterStorageManifestReachable(repo) {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			readCtx, cancel := context.WithTimeout(ctx, clusterRecoveryLeaseTimeout)
			defer cancel()
			m, err := readClusterRecoveryRecordOf(readCtx, s, repo)
			if err != nil && !clusterRecoveryRecordReplaceable(err) || m != nil && (m.ClusterID != s.State.ClusterID || !m.WrittenAt.Before(held.WrittenAt)) {
				return
			}
			runtime.markLost(key, held)
		}()
	}
	wg.Wait()
}

// discardWaitingVM drops the VM id, waiting to be recovered, from the record of storage storageID on
// host, on the master: the operator deletes its files there for good. It returns nil only once the
// repository holds the record without it. A VM this cluster has on that storage, one a recovery is
// taking and any record that is not certainly this cluster's own are refused.
func discardWaitingVM(ctx context.Context, s *Store, storageID, host string, generation uint64, id string) error {
	runtime := clusterStorageManifestRuntimeFor(s)
	runtime.work.Lock()
	defer runtime.work.Unlock()
	repos, err := clusterStorageManifestRepositories(s)
	if errors.Is(err, errClusterStorageManifestNotMaster) {
		return errors.New("This cluster cannot be changed right now, so the VM was not deleted. Check the cluster master, then try again.")
	}
	if err != nil {
		return err
	}
	i := slices.IndexFunc(repos, func(repo protocol.StorageRegistration) bool { return repo.ID == storageID && repo.HostID == host })
	if i < 0 || repos[i].Generation != generation || !clusterRecoveryFileRepository(repos[i]) {
		return errors.New("The cluster master does not know this storage as it is now, so the VM was not deleted. Try again in a minute.")
	}
	repo, key := repos[i], clusterRecoveryKey(repos[i])
	read, err := readClusterRecoveryRecordOf(ctx, s, repo)
	if err != nil {
		return errVMFilesUnlisted
	}
	if read != nil && read.ClusterID != s.State.ClusterID {
		return errVMFilesForeign
	}
	held, err := loadClusterStorageManifest(ctx, s, runtime, repo)
	if err != nil {
		return clusterRecoveryRecordProblem(repo, err)
	}
	if held != nil && held.ClusterID != s.State.ClusterID {
		return errVMFilesForeign
	}
	membership, err := Membership(s)
	if err != nil {
		return err
	}
	job, err := LoadClusterRecovery(s)
	if err != nil {
		return err
	}
	if job != nil && job.State == protocol.RecoveryJobRunning && slices.ContainsFunc(job.VMs, func(vm protocol.RecoveryJobVM) bool {
		return vm.VMID == id && !clusterRecoveryTerminal(vm.Stage)
	}) {
		return errVMFilesRecovering
	}
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return err
	}
	if err := clusterVMOnStorage(membership, state, id, repo); err != nil {
		return err
	}
	// Written even when the copy lists the VM no more: what the repository holds is what counts.
	if held != nil {
		runtime.markLost(key, held)
	}
	written, err := recordClusterStorageManifest(ctx, s, runtime, repo, map[string]clusterStorageImportMark{id: {Discard: true}})
	runtime.record(key, written, err)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(written.VMs, func(vm vmhost.SharedLVMManifestVM) bool { return vm.Spec.ID == id }) {
		return errVMFilesInUse
	}
	return nil
}

// clusterVMOnStorage refuses when this cluster has a VM id with anything on repo, an unfinished task,
// or a record that does not say where all its files are. A VM of that ID elsewhere is another one.
func clusterVMOnStorage(membership protocol.ClusterMembership, state clusterVMState, id string, repo protocol.StorageRegistration) error {
	on := func(host string, specs ...protocol.VMCreateSpec) bool {
		return (!clusterRecoveryHostRepository(repo) || host == repo.HostID) && slices.ContainsFunc(specs, func(spec protocol.VMCreateSpec) bool {
			return slices.Contains(vmDiskStorageIDs(spec), repo.ID)
		})
	}
	for host, inventory := range state.Inventory {
		if slices.ContainsFunc(inventory.VMs, func(spec protocol.VMCreateSpec) bool { return spec.ID == id && on(host, spec) }) {
			return errVMFilesInUse
		}
	}
	record, ok := state.VMs[id]
	switch err := unfinishedImportRefusal(record, membership); {
	case err != nil:
		return err
	case !ok:
		return nil
	case on(record.HostID, record.Spec):
		return errVMFilesInUse
	case record.PendingUpdate != nil || record.PendingRecovery != nil || record.PendingMigration != nil || record.PendingCrossSite != nil || record.PendingSnapshot != nil:
		return errVMFilesUnfinished
	case clusterRecoveryHostRepository(repo) && record.HostID != repo.HostID:
		return nil
	case record.Layout == nil || record.LayoutBlocked != "":
		return errVMFilesUnknown
	}
	for _, retained := range record.Layout.Retained {
		if retained.StorageID == repo.ID {
			return errVMFilesInUse
		}
	}
	for _, point := range record.Snapshots {
		if point.Dependencies == nil || point.Dependencies.Valid() != nil {
			return errVMFilesUnknown
		}
		if slices.Contains(point.Dependencies.StorageIDs, repo.ID) {
			return errVMFilesInUse
		}
	}
	return nil
}

// readOwnedRecoveryRecord is this host's reading, as the owner, of the record of a local or ZFS
// repository it holds, as protocol.RecoveryRecordRead answers it.
func readOwnedRecoveryRecord(ctx context.Context, s *Store, step protocol.RecoveryRecordStep) (protocol.RecoveryRecordReadReply, error) {
	repo, _, err := recoveryStepRepository(s, step)
	if err != nil {
		return protocol.RecoveryRecordReadReply{}, err
	}
	m, err := readOwnRecoveryRecord(ctx, s, repo)
	reply := protocol.RecoveryRecordReadReply{Status: protocol.RecoveryRecordOK}
	switch clusterRecoveryRecordStatus(m, err) {
	case clusterRecoveryRecordMissing:
		reply.Status = protocol.RecoveryRecordMissing
	case clusterRecoveryRecordCorrupt:
		reply.Status, reply.Detail, reply.Replaceable = protocol.RecoveryRecordCorrupt, placementError(err), clusterRecoveryRecordReplaceable(err)
		reply.Foreign = errors.Is(err, vmhost.ErrFileRecoveryForeign)
	case clusterRecoveryRecordIncompatible:
		reply.Status, reply.Detail = protocol.RecoveryRecordIncompatible, placementError(err)
	case clusterRecoveryRecordUnreadable:
		reply.Status, reply.Detail = protocol.RecoveryRecordUnreachable, placementError(err)
	default:
		if reply.Record, err = json.Marshal(m); err != nil {
			return protocol.RecoveryRecordReadReply{}, err
		}
	}
	return reply, nil
}

// clusterRecoverySameBacking reports whether repo lies on identity: the same filesystem for a
// local repository, the same pool and dataset for a ZFS one. The other hosts of a cluster-scoped
// ZFS repository share its ID but not its pool.
func clusterRecoverySameBacking(repo protocol.StorageRegistration, identity protocol.StorageIdentity) bool {
	switch local, zfs := identity.Local, identity.ZFS; {
	case local != nil:
		return local.FilesystemUUID != "" && repo.Identity.Local != nil && repo.Identity.Local.FilesystemUUID == local.FilesystemUUID
	case zfs != nil:
		return zfs.PoolGUID != "" && zfs.DatasetGUID != "" && repo.Identity.ZFS != nil &&
			repo.Identity.ZFS.PoolGUID == zfs.PoolGUID && repo.Identity.ZFS.DatasetGUID == zfs.DatasetGUID
	}
	return false
}

// clusterRecoveryClaim is the host other than caller that reports repository id over identity,
// on the master: the master itself when its journal holds it, else a member whose last inventory
// lists it among its recorded storage, preferring one that answers on the cluster port. An empty
// id, sent before a pool is imported with -f, matches any ZFS repository on identity's pool.
func clusterRecoveryClaim(ctx context.Context, s *Store, caller, id string, identity protocol.StorageIdentity) (protocol.RecoveryClaimReply, error) {
	claims := func(repo protocol.StorageRegistration) bool {
		if id == "" {
			return identity.ZFS != nil && identity.ZFS.PoolGUID != "" && repo.Identity.ZFS != nil && repo.Identity.ZFS.PoolGUID == identity.ZFS.PoolGUID
		}
		return repo.ID == id && clusterRecoverySameBacking(repo, identity)
	}
	membership, err := Membership(s)
	if err != nil {
		return protocol.RecoveryClaimReply{}, err
	}
	if membership.MasterHostID != s.State.HostID {
		return protocol.RecoveryClaimReply{}, errors.New("only the cluster master answers a claim check")
	}
	if caller != s.State.HostID {
		storage, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
		if !managedVMChecksReady(checks) {
			return protocol.RecoveryClaimReply{}, errors.New("the cluster master's storage state is unavailable; try again")
		}
		if slices.ContainsFunc(storage, func(repo protocol.StorageRegistration) bool {
			return !repo.Tombstone && claims(repo)
		}) {
			return protocol.RecoveryClaimReply{HostID: s.State.HostID, HostName: memberHostName(s, s.State.HostID), Answers: true}, nil
		}
	}
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return protocol.RecoveryClaimReply{}, err
	}
	var claim protocol.RecoveryClaimReply
	machine := clusterHostMachine(state, caller)
	for _, member := range membership.Members {
		// An earlier installation on the caller's own machine is gone, though its address may answer.
		if machine != "" && state.Inventory[member.HostID].Machine == machine {
			continue
		}
		if member.HostID == caller || member.HostID == s.State.HostID || !clusterVMInventoryMember(member) ||
			!slices.ContainsFunc(state.Inventory[member.HostID].RecordedStorage, claims) {
			continue
		}
		answers, err := clusterRecoveryMemberAnswers(ctx, member)
		if errors.Is(err, errClusterRecoveryProbeCut) {
			return protocol.RecoveryClaimReply{}, errors.New("host " + clusterMemberName(member) + " still lists it and Core ran out of time checking whether that host is running")
		}
		if answers {
			return protocol.RecoveryClaimReply{HostID: member.HostID, HostName: clusterMemberName(member), Answers: true}, nil
		}
		// A host Core cannot look for may be running: only the operator's confirmation that it is
		// powered off, recorded or given in the import, lets the import go ahead.
		if unchecked := err != nil && !clusterHostPoweredOff(s, member.HostID); unchecked || !claim.Unchecked {
			claim = protocol.RecoveryClaimReply{HostID: member.HostID, HostName: clusterMemberName(member), Answers: unchecked, Unchecked: unchecked}
		}
	}
	return claim, nil
}

// clusterHostMachine is the machine a host's latest report came from, "" when that report is too old
// to say the same installation still runs there. Two hosts reporting one machine at the same time are
// two machines with a cloned identity, which then proves nothing about either.
func clusterHostMachine(state clusterVMState, hostID string) string {
	recent := func(inventory clusterVMInventory) bool {
		return time.Since(inventory.ObservedAt) <= clusterStorageManifestInterval
	}
	inventory := state.Inventory[hostID]
	if !recent(inventory) {
		return ""
	}
	for id, other := range state.Inventory {
		if id != hostID && other.Machine == inventory.Machine && recent(other) {
			return ""
		}
	}
	return inventory.Machine
}

// clusterRecoveryMemberAnswers probes member on the cluster port.
func clusterRecoveryMemberAnswers(ctx context.Context, member protocol.ClusterMember) (bool, error) {
	origin, err := url.Parse(member.PeerOrigin)
	if err != nil || origin.Hostname() == "" {
		return false, errors.New("it has no cluster address")
	}
	return clusterRecoveryProbeHost(ctx, origin.Hostname())
}

// storageImportClaim is the check a local or ZFS storage import on this host runs once its record
// restored the repository ID (vmhost.WithStorageImportClaim): the master's answer, or its own on
// the master, refusing while another host that answers reports the ID over the same backing
// identity. A host the master has no way to look for passes only when the operator confirmed in the
// import that it is powered off. A master that cannot be asked refuses too.
func storageImportClaim(s *Store, formerHostPoweredOff bool) vmhost.StorageImportClaim {
	return func(ctx context.Context, id string, identity protocol.StorageIdentity) error {
		membership, err := Membership(s)
		var claim protocol.RecoveryClaimReply
		switch {
		case err != nil:
		case membership.MasterHostID == s.State.HostID:
			claim, err = clusterRecoveryClaim(ctx, s, s.State.HostID, id, identity)
		default:
			var raw []byte
			raw, err = clusterRecoveryRecordCall(ctx, s, membership.MasterHostID, protocol.RecoveryRecordStep{Step: protocol.RecoveryClaimCheck, ClusterID: s.State.ClusterID, StorageID: id, Identity: &identity})
			if err == nil {
				err = json.Unmarshal(raw, &claim)
			}
		}
		if err != nil {
			return errors.New("Core could not check with the cluster master that no other host still uses this storage (" + placementError(err) + "); try again")
		}
		if claim.Unchecked {
			if formerHostPoweredOff {
				return nil
			}
			return errors.New("This storage was last used by host " + cmp.Or(claim.HostName, claim.HostID) + ". Confirm that host is powered off, then import again.")
		}
		if claim.HostID != "" && claim.Answers {
			return errors.New("host " + cmp.Or(claim.HostName, claim.HostID) + " still reports this storage and answers; power it off or remove it, then try again")
		}
		return nil
	}
}
