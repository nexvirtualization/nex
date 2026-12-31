// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// A shared LVM repository carries its own recovery manifest: the cluster master records each VM
// with a volume in the volume group whose volumes all lie on shared LVM repositories, in every
// one of them, so a fresh cluster importing the LUNs can define them again. The manifest volume
// sits outside the nex-<vm>- namespace, so no VM volume code sees it.

// SharedLVMManifestVolume is the logical volume holding a volume group's recovery manifest.
const SharedLVMManifestVolume = "nex_manifest"

// SharedLVMManifestFormatFiles is the format of every recovery record on a file repository (NFS,
// SMB, local directory or ZFS dataset), whose file paths are root-relative.
const SharedLVMManifestFormatFiles = 5

// SharedLVMManifestFormatCompact is the format of every shared LVM manifest. It permits compact
// QCOW2 snapshot layers.
const SharedLVMManifestFormatCompact = 4

// The volume holds two slots. A slot is a header sector naming its copy (sequence, length and
// SHA-256 of the payload) followed by the gzip-compressed JSON. A write fills the slot that does
// not hold the newest valid copy, payload first, so a torn write leaves the previous copy.
const (
	sharedLVMManifestBytes      = 64 << 20
	sharedLVMManifestSlot       = 32 << 20
	sharedLVMManifestHeader     = 4 << 10
	sharedLVMManifestSlotFormat = 1
	// sharedLVMManifestJSONLimit bounds the decompressed payload a read accepts.
	sharedLVMManifestJSONLimit = 512 << 20
)

var sharedLVMManifestMagic = []byte("NEXMANI1")

// ErrSharedLVMManifestInvalid marks a manifest volume that was read but holds no usable copy for
// its volume group. Every other read error is a failed native access.
var ErrSharedLVMManifestInvalid = errors.New("unusable recovery manifest")

// SharedLVMManifest is a repository's recovery record, written by the cluster master.
type SharedLVMManifest struct {
	Format     int                         `json:"format"`
	ClusterID  string                      `json:"cluster_id"`
	Repository SharedLVMManifestRepository `json:"repository"`
	WrittenAt  time.Time                   `json:"written_at"`
	Networks   []SharedLVMManifestNetwork  `json:"networks,omitempty"`
	VMs        []SharedLVMManifestVM       `json:"vms"`
}

// SharedLVMManifestRepository is the identity the repository had in the cluster that wrote it.
// Kind is empty for a shared LVM repository (VolumeGroup and VolumeGroupUUID), "nfs" (NFS),
// "smb" (SMB), "local" (FilesystemUUID) or "zfs" (PoolGUID and DatasetGUID); the connection fields
// never carry credentials. MarkerID is the Core-created marker of the repository (an SMB share's
// own), kept only in the repository holding the record.
type SharedLVMManifestRepository struct {
	ID              string                     `json:"id"`
	Name            string                     `json:"name"`
	Generation      uint64                     `json:"generation"`
	Kind            string                     `json:"kind,omitempty"`
	VolumeGroup     string                     `json:"volume_group,omitempty"`
	VolumeGroupUUID string                     `json:"volume_group_uuid,omitempty"`
	NFS             *protocol.NFSStorageSource `json:"nfs,omitempty"`
	SMB             *protocol.SMBStorageSource `json:"smb,omitempty"`
	MarkerID        string                     `json:"marker_id,omitempty"`
	// FilesystemUUID identifies a local repository's filesystem; PoolGUID and DatasetGUID a
	// ZFS repository's pool and dataset.
	FilesystemUUID string `json:"filesystem_uuid,omitempty"`
	PoolGUID       string `json:"pool_guid,omitempty"`
	DatasetGUID    string `json:"dataset_guid,omitempty"`
}

// SharedLVMManifestNetwork is a network of the writing cluster that a recorded VM uses.
type SharedLVMManifestNetwork struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Source string `json:"source"`
	Uplink string `json:"uplink"`
	VLAN   int    `json:"vlan"`
	// RecordedAt is when this descriptor was recorded, not when its containing manifest
	// was rewritten. Nil is a legacy copy; an explicit zero means its freshness is unknown.
	RecordedAt *time.Time `json:"recorded_at,omitempty"`
}

// SharedLVMManifestVM is one recorded VM. SnapshotHistory is the VM's history manifest and
// SnapshotHistoryItems carry the exact bytes of every item it names (point definitions and
// journals), the map StageSnapshotHistory takes keyed by SHA256. Repositories lists every
// repository holding a volume of the VM; LastHostHostname is its owner's host name when the
// entry was written, and LastHostMachine that host's hardware (MachineIdentity). Sequence orders the VM's entries: the cluster master raises it whenever the
// entry changes and writes it to every repository, so the highest is the newest when a write
// reached only some of them.
type SharedLVMManifestVM struct {
	Spec                 protocol.VMCreateSpec                   `json:"spec"`
	Layout               MigrationLayout                         `json:"layout"`
	Repositories         []SharedLVMManifestRepository           `json:"repositories,omitempty"`
	LastHostHostname     string                                  `json:"last_host_hostname,omitempty"`
	LastHostMachine      string                                  `json:"last_host_machine,omitempty"`
	Sequence             uint64                                  `json:"sequence,omitempty"`
	Autostart            bool                                    `json:"autostart,omitempty"`
	DetectedOS           *protocol.DetectedOS                    `json:"detected_os,omitempty"`
	Snapshots            []protocol.ClusterVMSnapshot            `json:"snapshots,omitempty"`
	SnapshotHistory      *protocol.ClusterVMSnapshotHistory      `json:"snapshot_history,omitempty"`
	SnapshotHistoryItems []protocol.ClusterVMSnapshotHistoryBlob `json:"snapshot_history_items,omitempty"`
	PendingOperation     *SharedLVMManifestPending               `json:"pending_operation,omitempty"`
	// Pending marks a VM awaiting import into the cluster that now holds the repository;
	// ImportError is why it still waits, and UnrecordedVolumes the volumes of the VM its entry
	// does not name, which keep it waiting until the operator accepts them.
	Pending           bool     `json:"pending,omitempty"`
	ImportError       string   `json:"import_error,omitempty"`
	UnrecordedVolumes []string `json:"unrecorded_volumes,omitempty"`
}

// SharedLVMManifestPending is the snapshot operation the VM's owner had reserved, and may have
// started, when the entry was written; the entry's layout and history are those before it.
// Snapshot is a create's catalog descriptor, ResultSpec a revert's reserved definition, Intent
// the owner's intent journal and Settlement the operator's outcome for an interrupted delete.
type SharedLVMManifestPending struct {
	Reservation protocol.ClusterVMRecoveryReservation `json:"reservation"`
	Snapshot    *protocol.ClusterVMSnapshot           `json:"snapshot,omitempty"`
	ResultSpec  *protocol.VMCreateSpec                `json:"result_spec,omitempty"`
	Intent      []byte                                `json:"intent"`
	Settlement  string                                `json:"settlement,omitempty"`
}

func (r SharedLVMManifestRepository) valid() bool {
	if !identifier.MatchString(r.ID) || r.Name == "" || r.Generation == 0 || r.MarkerID != "" && !fileMarkerID.MatchString(r.MarkerID) {
		return false
	}
	// Each kind carries its own identity and none of another kind's.
	lvm, share := r.VolumeGroup != "" || r.VolumeGroupUUID != "", r.NFS != nil || r.SMB != nil
	local, zfs := r.FilesystemUUID != "", r.PoolGUID != "" || r.DatasetGUID != ""
	switch r.Kind {
	case "":
		return sharedVolumeGroupName.MatchString(r.VolumeGroup) && r.VolumeGroupUUID != "" && !share && r.MarkerID == "" && !local && !zfs
	case protocol.StorageKindNFS:
		return r.NFS != nil && protocol.ValidNFSStorageSource(*r.NFS) && r.SMB == nil && !lvm && !local && !zfs
	case protocol.StorageKindSMB:
		return r.SMB != nil && protocol.ValidSMBStorageSource(*r.SMB) && r.NFS == nil && !lvm && !local && !zfs
	case protocol.StorageKindLocal:
		return repositoryIdentity.MatchString(r.FilesystemUUID) && !share && !lvm && !zfs
	case protocol.StorageKindZFS:
		return repositoryIdentity.MatchString(r.PoolGUID) && repositoryIdentity.MatchString(r.DatasetGUID) && !share && !lvm && !local
	}
	return false
}

// repositoryIdentity is a filesystem UUID or a ZFS pool or dataset GUID as a record holds it.
var repositoryIdentity = regexp.MustCompile(`^[0-9A-Za-z-]{1,64}$`)

func (m SharedLVMManifest) Valid() error {
	r := m.Repository
	if m.Format != m.RequiredFormat() {
		return errors.New("unsupported recovery manifest format")
	}
	if m.ClusterID == "" || len(m.ClusterID) > 128 || !r.valid() {
		return errors.New("recovery manifest has an invalid cluster or repository identity")
	}
	networks := map[string]bool{}
	for _, n := range m.Networks {
		if !identifier.MatchString(n.ID) || networks[n.ID] {
			return errors.New("recovery manifest has an invalid or repeated network")
		}
		networks[n.ID] = true
	}
	vms := map[string]bool{}
	for _, v := range m.VMs {
		if !uuidPattern.MatchString(v.Spec.ID) || vms[v.Spec.ID] || v.Layout.Spec.ID != v.Spec.ID {
			return errors.New("recovery manifest has an invalid or repeated VM identity")
		}
		vms[v.Spec.ID] = true
		if err := protocol.ValidateVMSpec(v.Spec); err != nil {
			return fmt.Errorf("recovery manifest VM %s: %w", v.Spec.ID, err)
		}
		if v.Spec.Folder == "" || v.Layout.Spec.Folder != v.Spec.Folder {
			return errors.New("recovery manifest VM " + v.Spec.ID + " has no storage folder, or its layout names another")
		}
		if v.LastHostHostname != "" && !protocol.ValidClusterHostname(v.LastHostHostname) {
			return errors.New("recovery manifest VM " + v.Spec.ID + " has an invalid host name")
		}
		for _, check := range []func() error{func() error { return v.validRepositories(r) }, func() error { return ValidateSharedLVMManifestImport(v) }} {
			if err := check(); err != nil {
				return err
			}
		}
	}
	return nil
}

// validRepositories requires the VM's repositories to include own, the repository holding the
// manifest, and every repository a disk, retained file or snapshot point of the VM lies on.
func (v SharedLVMManifestVM) validRepositories(own SharedLVMManifestRepository) error {
	ids, vgs := map[string]bool{}, map[string]bool{}
	for _, r := range v.Repositories {
		if !r.valid() || ids[r.ID] || r.VolumeGroup != "" && vgs[r.VolumeGroup] {
			return errors.New("recovery manifest VM " + v.Spec.ID + " has an invalid or repeated repository")
		}
		ids[r.ID], vgs[r.VolumeGroup] = true, true
	}
	if !slices.ContainsFunc(v.Repositories, func(r SharedLVMManifestRepository) bool {
		return r.ID == own.ID && r.Kind == own.Kind && r.VolumeGroup == own.VolumeGroup &&
			r.FilesystemUUID == own.FilesystemUUID && r.PoolGUID == own.PoolGUID && r.DatasetGUID == own.DatasetGUID
	}) {
		return errors.New("recovery manifest VM " + v.Spec.ID + " does not list the repository holding the manifest")
	}
	var storage []string
	specs := []protocol.VMCreateSpec{v.Spec}
	points := slices.Clone(v.Snapshots)
	if p := v.PendingOperation; p != nil {
		if p.ResultSpec != nil {
			specs = append(specs, *p.ResultSpec)
		}
		if p.Snapshot != nil {
			points = append(points, *p.Snapshot)
		}
	}
	for _, spec := range specs {
		for _, d := range spec.Disks {
			storage = append(storage, d.StorageID)
		}
	}
	for _, r := range v.Layout.Retained {
		storage = append(storage, r.StorageID)
	}
	for _, point := range points {
		if point.Dependencies == nil {
			return errors.New("recovery manifest VM " + v.Spec.ID + " has a snapshot without storage dependencies")
		}
		storage = append(storage, point.Dependencies.StorageIDs...)
	}
	for _, id := range storage {
		if !ids[id] {
			return errors.New("recovery manifest VM " + v.Spec.ID + " has a volume on a repository it does not list")
		}
	}
	return nil
}

// validPendingOperation requires a recorded snapshot operation to be one exact reservation of
// this VM with the owner's intent, carrying what its kind settles with.
func (v SharedLVMManifestVM) validPendingOperation() error {
	p := v.PendingOperation
	if p == nil {
		return nil
	}
	r := p.Reservation
	bad := r.Valid() != nil || r.VMID != v.Spec.ID || r.AdmissionRefusal != "" || len(p.Intent) == 0 ||
		(p.Snapshot != nil) != (r.Kind == "snapshot-create") || (p.ResultSpec != nil) != (r.Kind == "snapshot-revert") ||
		p.Settlement != "" && (r.Kind != "snapshot-delete" || p.Settlement != protocol.SnapshotSettlePivoted && p.Settlement != protocol.SnapshotSettleNotPivoted)
	if !bad && p.Snapshot != nil {
		bad = p.Snapshot.Valid() != nil || p.Snapshot.ID != r.OperationID || p.Snapshot.VMID != v.Spec.ID
	}
	if !bad && p.ResultSpec != nil {
		bad = p.ResultSpec.ID != v.Spec.ID || protocol.ValidateVMSpec(*p.ResultSpec) != nil
	}
	if bad {
		return errors.New("recovery manifest VM " + v.Spec.ID + " has an invalid pending snapshot operation")
	}
	return nil
}

func (v SharedLVMManifestVM) validHistory() error {
	h := v.SnapshotHistory
	if h == nil {
		if len(v.SnapshotHistoryItems) != 0 {
			return errors.New("recovery manifest VM " + v.Spec.ID + " has snapshot history items without a history")
		}
		return nil
	}
	if h.Valid() != nil || h.VMID != v.Spec.ID {
		return errors.New("recovery manifest VM " + v.Spec.ID + " has an invalid snapshot history")
	}
	items := map[string]bool{}
	for _, b := range v.SnapshotHistoryItems {
		if b.Valid() != nil {
			return errors.New("recovery manifest VM " + v.Spec.ID + " has an invalid snapshot history item")
		}
		items[b.SHA256] = true
	}
	for _, item := range append(append([]protocol.ClusterVMSnapshotHistoryItem{}, h.Points...), h.Journals...) {
		if !items[item.SHA256] {
			return errors.New("recovery manifest VM " + v.Spec.ID + " lacks a snapshot history item")
		}
	}
	return nil
}

// validLayoutPaths requires every path the layout names, and every unrecorded volume, to be a
// volume of this VM on a repository it lists: in its volume group, or root-relative in its folder
// on a file repository. The record's bytes are untrusted, and an import defines the domain over
// these paths and later deletes them with the VM.
func (v SharedLVMManifestVM) validLayoutPaths() error {
	l := v.Layout
	paths := slices.Concat(l.Disks, v.UnrecordedVolumes)
	for _, p := range []string{l.NVRAM, l.TPM} {
		if p != "" {
			paths = append(paths, p)
		}
	}
	for _, chain := range l.DiskChains {
		paths = append(paths, chain...)
	}
	for _, r := range l.Retained {
		paths = append(paths, r.Path)
	}
	for _, p := range paths {
		if !slices.ContainsFunc(v.Repositories, func(r SharedLVMManifestRepository) bool { return r.ownsVolume(p, v.Spec) }) {
			return errors.New("recovery manifest VM " + v.Spec.ID + " names a path outside its own volumes")
		}
	}
	return nil
}

// sharedLVMManifestLocks serializes this process's access to each volume group's manifest:
// the activations of two accesses must not interleave.
var sharedLVMManifestLocks sync.Map

func lockSharedLVMManifest(vg string) func() {
	mu, _ := sharedLVMManifestLocks.LoadOrStore(vg, &sync.Mutex{})
	mu.(*sync.Mutex).Lock()
	return mu.(*sync.Mutex).Unlock
}

// ReadSharedLVMManifest reads the newest valid copy of vg's manifest, or nil when vg has no
// manifest volume. It activates the volume shared and deactivates it again. A volume without a
// usable copy fails with ErrSharedLVMManifestInvalid; a failed deactivation adds
// ErrStorageRollbackUncertain. Any error means the result must not be used.
func ReadSharedLVMManifest(ctx context.Context, vg string) (m *SharedLVMManifest, err error) {
	if !sharedVolumeGroupName.MatchString(vg) {
		return nil, errors.New("invalid shared volume group name")
	}
	defer lockSharedLVMManifest(vg)()
	exists, err := sharedLVMManifestExists(ctx, vg)
	if err != nil || !exists {
		return nil, err
	}
	defer deactivateSharedLVMManifest(ctx, vg, &err)
	if _, err = nativeRun(ctx, "lvchange", "--activate", "sy", vg+"/"+SharedLVMManifestVolume); err != nil {
		return nil, fmt.Errorf("%w of %s: %w", errSharedLVMManifestActivation, vg, err)
	}
	f, err := openVolume(lvmVolumePath(vg, SharedLVMManifestVolume), os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	_, _, payload, err := newestSharedLVMManifestSlot(f)
	if err != nil {
		return nil, err
	}
	if payload == nil {
		marked, markErr := sharedLVMManifestMarked(f)
		if markErr != nil {
			return nil, markErr
		}
		if !marked {
			// A first write that stopped before its header sync left a volume with nothing
			// recorded; the master may write it again.
			return nil, nil
		}
		return nil, fmt.Errorf("%w: %s has no valid copy", ErrSharedLVMManifestInvalid, vg)
	}
	return decodeSharedLVMManifest(vg, payload)
}

// SharedLVMCompactionRefusal returns a log-safe reason without native command output.
func SharedLVMCompactionRefusal(err error) string {
	switch {
	case err == nil:
		return ""
	case err == errCompactManifestMissing, err == errCompactManifestMismatch, err == errCompactRepository:
		return err.Error()
	case errors.Is(err, ErrStorageRollbackUncertain):
		return "manifest deactivation failed"
	case errors.Is(err, errSharedLVMManifestActivation):
		return "shared manifest activation failed"
	case errors.Is(err, ErrSharedLVMManifestInvalid):
		return "manifest is invalid or unsupported"
	default:
		return "manifest read failed"
	}
}

var (
	errSharedLVMManifestActivation = errors.New("cannot activate the recovery manifest")
	errCompactRepository           = errors.New("invalid shared-LVM repository identity")
	errCompactManifestMissing      = errors.New("compact recovery manifest absent")
	errCompactManifestMismatch     = errors.New("compact recovery manifest identity mismatch")
)

// RequireSharedLVMCompactionReady checks the durable format and repository identity on this
// host. Call it for every SAN repository of the VM before creating any compact layer.
func RequireSharedLVMCompactionReady(ctx context.Context, repo SharedLVMManifestRepository) error {
	if repo.Kind != "" || !repo.valid() {
		return errCompactRepository
	}
	m, err := ReadSharedLVMManifest(ctx, repo.VolumeGroup)
	if err != nil {
		return err
	}
	if m == nil || m.Format != SharedLVMManifestFormatCompact {
		return errCompactManifestMissing
	}
	if m.Repository.ID != repo.ID || m.Repository.Generation != repo.Generation ||
		m.Repository.VolumeGroupUUID != repo.VolumeGroupUUID {
		return errCompactManifestMismatch
	}
	return nil
}

func decodeSharedLVMManifest(vg string, payload []byte) (*SharedLVMManifest, error) {
	z, err := gzip.NewReader(bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("%w: %s is not compressed", ErrSharedLVMManifestInvalid, vg)
	}
	defer z.Close()
	raw, err := io.ReadAll(io.LimitReader(z, sharedLVMManifestJSONLimit+1))
	if err != nil || len(raw) > sharedLVMManifestJSONLimit {
		return nil, fmt.Errorf("%w: %s does not decompress", ErrSharedLVMManifestInvalid, vg)
	}
	var out SharedLVMManifest
	if err = json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("%w: %s is not JSON", ErrSharedLVMManifestInvalid, vg)
	}
	switch {
	case out.Format > SharedLVMManifestFormatCompact:
		return nil, fmt.Errorf("%w: %w: %s", ErrSharedLVMManifestInvalid, ErrFileRecoveryIncompatible, vg)
	case out.Format < SharedLVMManifestFormatCompact:
		return nil, fmt.Errorf("%w: %s holds a recovery record from an earlier Nex release. Move or back up its VMs, then detach the storage and add the LUN again as new storage with Initialize (erase); or reinstall", ErrSharedLVMManifestInvalid, vg)
	}
	if err = out.Valid(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSharedLVMManifestInvalid, err)
	}
	if out.Repository.VolumeGroup != vg {
		return nil, fmt.Errorf("%w: %s names another volume group", ErrSharedLVMManifestInvalid, vg)
	}
	return &out, nil
}

// WriteSharedLVMManifest records m in vg, creating the manifest volume when missing. It
// activates the volume exclusively and always deactivates it again: lvmlockd refuses to stop a
// lockspace while a volume is active, and a manifest write must never block a detach.
func WriteSharedLVMManifest(ctx context.Context, vg string, m SharedLVMManifest) (err error) {
	if err = m.Valid(); err != nil {
		return err
	}
	if m.Repository.VolumeGroup != vg {
		return errors.New("the recovery manifest names another volume group")
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	var payload bytes.Buffer
	z := gzip.NewWriter(&payload)
	if _, err = z.Write(raw); err != nil {
		return err
	}
	if err = z.Close(); err != nil {
		return err
	}
	if payload.Len() > sharedLVMManifestSlot-sharedLVMManifestHeader {
		return errors.New("the recovery manifest does not fit its volume")
	}
	defer lockSharedLVMManifest(vg)()
	volumes, err := lvmVolumes(ctx, vg)
	if err != nil {
		return err
	}
	exists := slices.ContainsFunc(volumes, func(v lvmVolume) bool { return v.Name == SharedLVMManifestVolume })
	defer deactivateSharedLVMManifest(ctx, vg, &err)
	if !exists {
		if err = lvmCreateVolume(ctx, vg, SharedLVMManifestVolume, sharedLVMManifestBytes); err != nil {
			return err
		}
	} else if _, err = nativeRun(ctx, "lvchange", "--activate", "ey", vg+"/"+SharedLVMManifestVolume); err != nil {
		return fmt.Errorf("cannot activate the recovery manifest of %s: %w", vg, err)
	}
	f, err := openVolume(lvmVolumePath(vg, SharedLVMManifestVolume), os.O_RDWR|os.O_SYNC)
	if err != nil {
		return err
	}
	defer f.Close()
	if !exists {
		// A new volume holds whatever the extents held before; no stale header may pass as a copy.
		zero := make([]byte, sharedLVMManifestHeader)
		for slot := range 2 {
			if _, err = f.WriteAt(zero, int64(slot)*sharedLVMManifestSlot); err != nil {
				return err
			}
		}
	}
	slot, sequence, previous, err := newestSharedLVMManifestSlot(f)
	if err != nil {
		return err
	}
	if previous != nil {
		if _, err := decodeSharedLVMManifest(vg, previous); err != nil {
			return err
		}
	} else if exists {
		marked, err := sharedLVMManifestMarked(f)
		if err != nil {
			return err
		}
		if marked {
			return fmt.Errorf("%w: %s has no valid copy", ErrSharedLVMManifestInvalid, vg)
		}
	}
	// The newest copy keeps its slot; with none, slot 0 is written.
	next := int64(0)
	if slot == 0 {
		next = 1
	}
	sum := sha256.Sum256(payload.Bytes())
	writeSlot := func(target int64, seq uint64) error {
		header := make([]byte, sharedLVMManifestHeader)
		copy(header, sharedLVMManifestMagic)
		binary.BigEndian.PutUint32(header[8:], sharedLVMManifestSlotFormat)
		binary.BigEndian.PutUint64(header[12:], seq)
		binary.BigEndian.PutUint64(header[20:], uint64(payload.Len()))
		copy(header[28:], sum[:])
		if _, err := f.WriteAt(payload.Bytes(), target*sharedLVMManifestSlot+sharedLVMManifestHeader); err != nil {
			return err
		}
		if err := f.Sync(); err != nil {
			return err
		}
		if _, err := f.WriteAt(header, target*sharedLVMManifestSlot); err != nil {
			return err
		}
		return f.Sync()
	}
	return writeSlot(next, sequence+1)
}

// newestSharedLVMManifestSlot returns the slot holding the highest valid sequence, that
// sequence and its payload, or slot -1 when neither slot holds a valid copy.
func newestSharedLVMManifestSlot(f *os.File) (slot int, sequence uint64, payload []byte, err error) {
	slot = -1
	for i := range 2 {
		header := make([]byte, sharedLVMManifestHeader)
		if _, err = f.ReadAt(header, int64(i)*sharedLVMManifestSlot); err != nil && !errors.Is(err, io.EOF) {
			return -1, 0, nil, err
		}
		if !bytes.Equal(header[:8], sharedLVMManifestMagic) || binary.BigEndian.Uint32(header[8:]) != sharedLVMManifestSlotFormat {
			continue
		}
		seq, length := binary.BigEndian.Uint64(header[12:]), binary.BigEndian.Uint64(header[20:])
		if seq == 0 || length == 0 || length > sharedLVMManifestSlot-sharedLVMManifestHeader || slot >= 0 && seq <= sequence {
			continue
		}
		data := make([]byte, length)
		if _, err = f.ReadAt(data, int64(i)*sharedLVMManifestSlot+sharedLVMManifestHeader); err != nil && !errors.Is(err, io.EOF) {
			return -1, 0, nil, err
		}
		if sum := sha256.Sum256(data); !bytes.Equal(sum[:], header[28:60]) {
			continue
		}
		slot, sequence, payload = i, seq, data
	}
	return slot, sequence, payload, nil
}

// sharedLVMManifestMarked reports whether either slot's header carries the manifest magic, so
// a volume that was written, however damaged, is told from one never written.
func sharedLVMManifestMarked(f *os.File) (bool, error) {
	for i := range 2 {
		magic := make([]byte, len(sharedLVMManifestMagic))
		if _, err := f.ReadAt(magic, int64(i)*sharedLVMManifestSlot); err != nil && !errors.Is(err, io.EOF) {
			return false, err
		}
		if bytes.Equal(magic, sharedLVMManifestMagic) {
			return true, nil
		}
	}
	return false, nil
}

// sharedLVMManifestExists reports whether vg holds the manifest volume, active or not.
func sharedLVMManifestExists(ctx context.Context, vg string) (bool, error) {
	volumes, err := lvmVolumes(ctx, vg)
	if err != nil {
		return false, err
	}
	for _, volume := range volumes {
		if volume.Name == SharedLVMManifestVolume {
			return true, nil
		}
	}
	return false, nil
}

// deactivateSharedLVMManifest runs after every manifest access, failed or not. A volume it may
// have left active blocks the lockspace stop of a detach, so its failure is always reported, as
// an uncertain outcome.
func deactivateSharedLVMManifest(ctx context.Context, vg string, err *error) {
	if _, deactivateErr := nativeRun(context.WithoutCancel(ctx), "lvchange", "--activate", "n", vg+"/"+SharedLVMManifestVolume); deactivateErr != nil {
		*err = errors.Join(*err, fmt.Errorf("%w: cannot deactivate the recovery manifest of %s: %v", ErrStorageRollbackUncertain, vg, deactivateErr))
	}
}
