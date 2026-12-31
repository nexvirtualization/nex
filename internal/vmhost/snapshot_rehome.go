// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

// A VM's snapshot history names the storage its disks lived on: absolute disk, layer and overlay
// paths, storage IDs with their generation and identity digests, the snapshot firmware copies, and
// the digests every one of those feeds (definition, native metadata, the reservation's intent).
// When the VM's disks are copied to other storage registrations the points must move with it.
// RehomeSnapshotHistory rewrites the history for the storage the disks now live on, modeled on
// RebindSnapshotHistory, so the VM's next host adopts points that name its own storage.

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// SnapshotFirmwareManifest is a firmware copy's manifest as the snapshot journals record it.
type SnapshotFirmwareManifest = managedSnapshotFileManifest

// SnapshotRehome says where a VM's storage went. Storage maps each old storage registration ID to
// the registration that now holds those disks on the VM's new host: its ID, Generation and
// Identity are what the history then binds. A storage absent from the map did not move. Paths maps
// every absolute path the history names on a moved storage (disk heads and layers, snapshot
// overlays, firmware copies, the snapshot directory) to its new path; a directory entry also moves
// whatever lies beneath it. A path may change between a file and a Nex logical volume: the disks
// of a VM that moves between file storage and shared LVM, a snapshot firmware copy (by its exact
// old path) and the VM's live firmware store (SnapshotHistoryFile.Source). The domain and
// snapshot documents, the journals' paths and their firmware artifacts follow Paths, and the
// documents change their disk, backing store and NVRAM elements to the new form with the path.
type SnapshotRehome struct {
	Storage map[string]protocol.StorageRegistration
	Paths   map[string]string
	// Identities optionally gives, by new registration ID, the identity digest the new host's Core
	// binds to that storage (what it derives from the registration and the filesystem it observes).
	// Without an entry the digest is derived from the registration alone, which a local
	// registration without a typed filesystem identity cannot supply.
	Identities map[string]string
	// Manifests gives, by new path, the manifest of each snapshot firmware copy whose form changes
	// between file and volume. Only the host that holds the converted copy can compute it.
	Manifests map[string]SnapshotFirmwareManifest
	// Check validates only: a converted copy with no Manifests entry is not an error, since its
	// manifest is not known yet, and the result keeps the old manifest there.
	Check bool
}

// SnapshotHistoryFile is a file, directory tree or volume on the old host's storage that the
// history needs on the new host besides the disk chains: a snapshot's firmware copy.
type SnapshotHistoryFile struct {
	Path   string // absolute path on the old host
	Kind   string // "nvram" or "tpm"
	Tree   bool   // a directory tree (swtpm state) rather than one file; a TPM container is a file
	Bytes  int64  // recorded size when the capture journal knows it, else 0
	Point  string // operation ID of the point that owns the copy
	Source string // the VM's live firmware store when the point was taken
	Volume bool   // the copy is an NVRAM volume or TPM container volume rather than a file or tree
}

// rehomedStorage is what a history binds of a registration.
type rehomedStorage struct {
	id         string
	generation uint64
	identity   string
}

// snapshotRehomer rewrites, or with no mapping only lists, what a history's journals and points
// name. It is pure.
type snapshotRehomer struct {
	storage map[string]rehomedStorage // by old storage ID
	paths   map[string]string
	roots   []string // the keys of paths, longest first
	moved   []string // the new paths, so a rehomed path is never moved twice
	// owned are the paths of moved storage the history itself names, and dirs the snapshot
	// directories of moved storage: each must have a new location.
	owned       map[string]string
	dirs        map[string]string
	digests     map[string]string // old definition digest -> new, for a definition whose paths moved
	seenPaths   map[string]bool
	seenStorage map[string]bool
	manifests   map[string]SnapshotFirmwareManifest
	check       bool
}

func newSnapshotRehomer(r SnapshotRehome) (*snapshotRehomer, error) {
	h := &snapshotRehomer{
		storage: map[string]rehomedStorage{}, paths: map[string]string{}, owned: map[string]string{}, dirs: map[string]string{},
		digests: map[string]string{}, seenPaths: map[string]bool{}, seenStorage: map[string]bool{}, manifests: r.Manifests, check: r.Check,
	}
	for old, registration := range r.Storage {
		if old == "" || registration.ID == "" {
			return nil, errors.New("a storage mapping names no storage")
		}
		identity, ok := r.Identities[registration.ID]
		if !ok {
			var err error
			if identity, err = rehomedStorageIdentity(registration); err != nil {
				return nil, fmt.Errorf("storage %s: %w", registration.ID, err)
			}
		}
		if !lowerSnapshotHash(identity) {
			return nil, errors.New("storage " + registration.ID + " has an invalid identity digest")
		}
		h.storage[old] = rehomedStorage{id: registration.ID, generation: effectiveStorageGeneration(registration), identity: identity}
	}
	for from, to := range r.Paths {
		if !filepath.IsAbs(from) || filepath.Clean(from) != from || from == "/" || !filepath.IsAbs(to) || filepath.Clean(to) != to {
			return nil, errors.New("the new location of " + from + " is not an absolute path")
		}
		h.paths[from] = to
		h.roots = append(h.roots, from)
		if to != from {
			h.moved = append(h.moved, to)
		}
	}
	slices.SortFunc(h.roots, func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) })
	return h, nil
}

// rehomedStorageIdentity is the identity digest of registration as snapshotStorageIdentityDigest
// derives it from the registration and the storage a host observes.
func rehomedStorageIdentity(registration protocol.StorageRegistration) (string, error) {
	var identity any
	if registration.StorageKind() == protocol.StorageKindLocal {
		local := registration.Identity.Local
		if local == nil || local.FilesystemID == "" || !filepath.IsAbs(registration.Path) || filepath.Clean(registration.Path) != registration.Path {
			return "", errors.New("its local filesystem identity is not recorded, so the snapshot history cannot be bound to it")
		}
		identity = "local:" + registration.Path + ":fsid=" + local.FilesystemID
	} else {
		observed := registration.Identity
		if observed == (protocol.StorageIdentity{}) {
			return "", errors.New("its storage identity is not recorded, so the snapshot history cannot be bound to it")
		}
		if observed.SMB != nil && observed.SMB.MarkerID != "" {
			stable := *observed.SMB
			stable.FilesystemID = ""
			observed.SMB = &stable
		}
		identity = observed
	}
	b, err := json.Marshal(identity)
	if err != nil {
		return "", err
	}
	return snapshotRehomeSHA256(b), nil
}

func snapshotRehomeSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// rehomedSpecDigests are the reservation's bindings of a captured VM: its definition and disks.
func rehomedSpecDigests(vm protocol.VMCreateSpec) (string, string, error) {
	spec, err := json.Marshal(vm)
	if err != nil {
		return "", "", err
	}
	disks, err := json.Marshal(vm.Disks)
	if err != nil {
		return "", "", err
	}
	return snapshotRehomeSHA256(spec), snapshotRehomeSHA256(disks), nil
}

func pathUnder(p, dir string) bool { return strings.HasPrefix(p, dir+"/") }

// path is p after the move. A path that already lies where the move put things is kept; a path of
// moved storage nothing maps is refused.
func (h *snapshotRehomer) path(p string) (string, error) {
	if filepath.IsAbs(p) {
		h.seenPaths[p] = true
	}
	if to, ok := h.paths[p]; ok {
		return to, nil
	}
	for _, to := range h.moved {
		if pathUnder(p, to) {
			return p, nil
		}
	}
	for _, from := range h.roots {
		if pathUnder(p, from) {
			return h.paths[from] + strings.TrimPrefix(p, from), nil
		}
	}
	if id, ok := h.owned[p]; ok {
		return "", fmt.Errorf("%s on storage %s has no new location", p, id)
	}
	for dir, id := range h.dirs {
		if pathUnder(p, dir) {
			return "", fmt.Errorf("%s in the snapshot directory %s of storage %s has no new location", p, dir, id)
		}
	}
	return p, nil
}

func (h *snapshotRehomer) each(list []string) error {
	for i := range list {
		var err error
		if list[i], err = h.path(list[i]); err != nil {
			return err
		}
	}
	return nil
}

// domain moves a saved definition and remembers the new digest of its definition, which the
// observations of the journal that holds it carry.
func (h *snapshotRehomer) domain(raw []byte) ([]byte, error) {
	moved, err := h.xml(raw)
	if err != nil || bytes.Equal(moved, raw) {
		return raw, err
	}
	before, beforeErr := snapshotDefinitionDigest(raw)
	after, afterErr := snapshotDefinitionDigest(moved)
	if beforeErr == nil && afterErr == nil {
		h.digests[before] = after
	}
	return moved, nil
}

// spec is vm with its disks on the new storage IDs.
func (h *snapshotRehomer) spec(vm protocol.VMCreateSpec) protocol.VMCreateSpec {
	vm.Disks = slices.Clone(vm.Disks)
	for i := range vm.Disks {
		h.seenStorage[vm.Disks[i].StorageID] = true
		if s, ok := h.storage[vm.Disks[i].StorageID]; ok {
			vm.Disks[i].StorageID = s.id
		}
	}
	return vm
}

// observation moves each disk of o to its new storage and paths. A disk whose paths moved
// while its storage has no new registration is refused: the history would bind it to the old one.
func (h *snapshotRehomer) observation(o *managedSnapshotObservation) error {
	for i := range o.Disks {
		d := &o.Disks[i]
		h.seenStorage[d.StorageID] = true
		s, mapped := h.storage[d.StorageID]
		source, err := h.path(d.Source)
		if err != nil {
			return err
		}
		moved := source != d.Source
		d.Source = source
		for j := range d.Layers {
			layer, err := h.path(d.Layers[j])
			if err != nil {
				return err
			}
			moved = moved || layer != d.Layers[j]
			d.Layers[j] = layer
		}
		switch {
		case mapped:
			d.StorageID, d.StorageGeneration, d.StorageIdentitySHA256 = s.id, s.generation, s.identity
		case moved:
			return fmt.Errorf("disk %s moved but its storage %s has no new registration", d.Target, d.StorageID)
		}
	}
	if digest, ok := h.digests[o.DefinitionSHA256]; ok {
		o.DefinitionSHA256 = digest
	}
	return nil
}

// dependencies are list moved to the new storage, in storage ID order, one per registration.
func (h *snapshotRehomer) dependencies(list []managedSnapshotStorageDependency) ([]managedSnapshotStorageDependency, error) {
	for i := range list {
		d := &list[i]
		h.seenStorage[d.StorageID] = true
		s, mapped := h.storage[d.StorageID]
		dir, err := h.path(d.SnapshotArtifactPath)
		if err != nil {
			return nil, err
		}
		switch {
		case mapped:
			d.StorageID, d.Generation, d.IdentitySHA256 = s.id, s.generation, s.identity
		case dir != d.SnapshotArtifactPath:
			return nil, fmt.Errorf("the snapshot directory of storage %s moved but the storage has no new registration", d.StorageID)
		}
		d.SnapshotArtifactPath = dir
	}
	slices.SortFunc(list, func(a, b managedSnapshotStorageDependency) int { return strings.Compare(a.StorageID, b.StorageID) })
	list = slices.Compact(list)
	for i := 1; i < len(list); i++ {
		if list[i].StorageID == list[i-1].StorageID {
			return nil, errors.New("two storages of the VM move onto " + list[i].StorageID + " but disagree about it")
		}
	}
	return list, nil
}

// journalObservations are the disk observations a journal records.
func journalObservations(j *managedJournal) []*managedSnapshotObservation {
	var out []*managedSnapshotObservation
	add := func(o *managedSnapshotObservation) {
		if o != nil {
			out = append(out, o)
		}
	}
	if r := j.Snapshot; r != nil {
		add(&r.Before)
		add(&r.ExpectedAfter)
		add(r.ObservedAfter)
	}
	if r := j.SnapshotRevert; r != nil {
		add(&r.Before)
		add(&r.TargetBefore)
		add(&r.Target)
		add(r.ObservedAfter)
	}
	return out
}

// own records what j names on a storage that moves, before anything is rewritten.
func (h *snapshotRehomer) own(j *managedJournal) {
	for _, o := range journalObservations(j) {
		for _, d := range o.Disks {
			if _, ok := h.storage[d.StorageID]; !ok {
				continue
			}
			h.owned[d.Source] = d.StorageID
			for _, layer := range d.Layers {
				h.owned[layer] = d.StorageID
			}
		}
	}
	if j.Snapshot != nil {
		for _, d := range j.Snapshot.StorageDependencies {
			if _, ok := h.storage[d.StorageID]; ok {
				h.owned[d.SnapshotArtifactPath], h.dirs[d.SnapshotArtifactPath] = d.StorageID, d.StorageID
			}
		}
	}
}

// journalState moves what every snapshot journal records of the VM's disk layout.
func (h *snapshotRehomer) journalState(j *managedJournal) error {
	var err error
	if j.Domain, err = h.domain(j.Domain); err != nil {
		return err
	}
	if err = h.each(j.Disks); err != nil {
		return err
	}
	for _, chain := range j.DiskChains {
		if err = h.each(chain); err != nil {
			return err
		}
	}
	for _, p := range []*string{&j.TPMContainer, &j.NVRAMPath, &j.MediaPath, &j.DriversPath} {
		if *p, err = h.path(*p); err != nil {
			return err
		}
	}
	if err = h.each(j.Retained); err != nil {
		return err
	}
	if j.RetainedStorage != nil {
		retained := make(map[string]string, len(j.RetainedStorage))
		for p, id := range j.RetainedStorage {
			if p, err = h.path(p); err != nil {
				return err
			}
			h.seenStorage[id] = true
			if s, ok := h.storage[id]; ok {
				id = s.id
			}
			retained[p] = id
		}
		j.RetainedStorage = retained
	}
	vm := h.spec(*j.Command.VM)
	j.Command.VM = &vm
	return nil
}

// captureState moves a capture journal's paths, storage and VM, leaving its digests to the caller.
func (h *snapshotRehomer) captureState(j *managedJournal) error {
	record := j.Snapshot
	var err error
	if record.BeforeDomain, err = h.domain(record.BeforeDomain); err != nil {
		return err
	}
	// The definitions come first: the observations carry their new digests.
	if err = h.journalState(j); err != nil {
		return err
	}
	for _, o := range journalObservations(j) {
		if err = h.observation(o); err != nil {
			return err
		}
	}
	for i := range record.Firmware {
		if err = h.captureFirmware(j.Command.OperationID, &record.Firmware[i]); err != nil {
			return err
		}
	}
	record.StorageDependencies, err = h.dependencies(record.StorageDependencies)
	return err
}

// revertState moves a revert journal's paths, storage and VMs, leaving its digests to the caller.
func (h *snapshotRehomer) revertState(j *managedJournal) error {
	record := j.SnapshotRevert
	var err error
	for _, doc := range []*[]byte{&record.BeforeDomain, &record.TargetDomain, &record.ObservedDomain} {
		if *doc, err = h.domain(*doc); err != nil {
			return err
		}
	}
	if err = h.journalState(j); err != nil {
		return err
	}
	if p := j.CurrentProjection; p != nil {
		if p.Domain, err = h.domain(p.Domain); err != nil {
			return err
		}
		if err = h.each(p.Disks); err != nil {
			return err
		}
		for _, chain := range p.DiskChains {
			if err = h.each(chain); err != nil {
				return err
			}
		}
		p.Spec = h.spec(p.Spec)
	}
	for _, o := range journalObservations(j) {
		if err = h.observation(o); err != nil {
			return err
		}
	}
	for i := range record.Firmware {
		if err = h.revertFirmware(record.TargetSnapshotID, &record.Firmware[i]); err != nil {
			return err
		}
	}
	if err = h.each(record.ReplacedHeads); err != nil {
		return err
	}
	record.CapturedSpec, record.ResultSpec = h.spec(record.CapturedSpec), h.spec(record.ResultSpec)
	return nil
}

// rehomedCapture is a point's capture after the move, and what the revert journals that name the
// point need of how it was before.
type rehomedCapture struct {
	spec                       protocol.VMCreateSpec
	journal, point             []byte
	oldJournal, oldPoint       string
	before, after              protocol.ClusterVMRecoveryReservation
	dependencies               *protocol.ClusterVMSnapshotDependencies
	newJournalSHA, newPointSHA string
}

// capture rehomes point pointID's capture journal j (raw as stored) and its metadata.
func (h *snapshotRehomer) capture(vmID, pointID string, j managedJournal, raw, point []byte) (rehomedCapture, error) {
	if j.Command.Kind != "snapshot-create" || j.Command.OperationID != pointID || j.Command.VM == nil || j.Command.VM.ID != vmID ||
		j.Snapshot == nil || j.RecoveryReservation == nil {
		return rehomedCapture{}, errors.New("snapshot point " + pointID + " of VM " + vmID + " has no valid capture journal")
	}
	fail := func(err error) (rehomedCapture, error) {
		return rehomedCapture{}, fmt.Errorf("snapshot point %s of VM %s cannot move: %w", pointID, vmID, err)
	}
	c := rehomedCapture{before: *j.RecoveryReservation, oldJournal: snapshotRehomeSHA256(raw), oldPoint: snapshotRehomeSHA256(point)}
	record := j.Snapshot
	var err error
	if err = h.captureState(&j); err != nil {
		return fail(err)
	}
	vm := *j.Command.VM
	if c.point, err = h.xml(point); err != nil {
		return fail(err)
	}
	if record.Dependencies != nil {
		dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(vm)
		if err != nil {
			return fail(err)
		}
		record.Dependencies = &dependencies
	}
	if record.NativeXMLSHA256 != "" {
		record.NativeXMLSHA256 = snapshotRehomeSHA256(c.point)
	}
	reservation := j.RecoveryReservation
	if reservation.SpecSHA256, reservation.DiskIdentitySHA256, err = rehomedSpecDigests(vm); err != nil {
		return fail(err)
	}
	if reservation.IntentSHA256, err = managedSnapshotIntentDigest(j.Command, *record); err != nil {
		return fail(err)
	}
	if err = validateManagedSnapshotRecord(pointID, *record); err != nil {
		return fail(err)
	}
	if err = validateManagedSnapshotReservation(j.Command, *record, *reservation); err != nil {
		return fail(err)
	}
	if c.journal, err = json.Marshal(j); err != nil {
		return fail(err)
	}
	c.spec, c.after, c.dependencies = vm, *reservation, record.Dependencies
	c.newJournalSHA, c.newPointSHA = snapshotRehomeSHA256(c.journal), snapshotRehomeSHA256(c.point)
	return c, nil
}

// revert rehomes a revert journal j. What it binds of the point it reverted to follows the point's
// rehomed capture: the catalog descriptor, the capture journal's digest and, when it is the
// metadata the revert observed, the point's metadata digest. A digest of any earlier rendering the
// history cannot recompute stays as it was; the adoption on the next host binds the points afresh.
func (h *snapshotRehomer) revert(vmID, opID string, j managedJournal, captures map[string]rehomedCapture) ([]byte, error) {
	if j.Command.Kind != "snapshot-revert" || j.Command.OperationID != opID || j.Command.VM == nil || j.Command.VM.ID != vmID ||
		j.SnapshotRevert == nil || j.RecoveryReservation == nil || j.Command.Snapshot == nil || j.Command.Snapshot.Target == nil {
		return nil, errors.New("snapshot journal " + opID + " of VM " + vmID + " is neither a capture nor a valid revert")
	}
	fail := func(err error) ([]byte, error) {
		return nil, fmt.Errorf("snapshot revert %s of VM %s cannot move: %w", opID, vmID, err)
	}
	target, ok := captures[j.Command.Snapshot.SnapshotID]
	if !ok {
		return fail(errors.New("it reverted to point " + j.Command.Snapshot.SnapshotID + ", which the history does not hold"))
	}
	if err := h.revertState(&j); err != nil {
		return fail(err)
	}
	record, reservation := j.SnapshotRevert, j.RecoveryReservation
	snapshot := *j.Command.Snapshot
	descriptor := *snapshot.Target
	if descriptor.SpecSHA256 == target.before.SpecSHA256 && descriptor.DiskIdentitySHA256 == target.before.DiskIdentitySHA256 {
		descriptor.SpecSHA256, descriptor.DiskIdentitySHA256 = target.after.SpecSHA256, target.after.DiskIdentitySHA256
		if descriptor.Dependencies != nil && target.dependencies != nil {
			descriptor.Dependencies = target.dependencies
		}
	}
	snapshot.Target = &descriptor
	j.Command.Snapshot = &snapshot
	if record.TargetSnapshotSHA256 = managedSnapshotDescriptorDigest(descriptor); record.TargetSnapshotSHA256 == "" {
		return fail(errors.New("its target descriptor is invalid"))
	}
	if record.TargetJournalSHA256 == target.oldJournal {
		record.TargetJournalSHA256 = target.newJournalSHA
	}
	for _, digest := range []*string{&record.TargetNativeXMLSHA256, &record.ObservedTargetNativeXMLSHA256} {
		if *digest == target.oldPoint {
			*digest = target.newPointSHA
		}
	}
	var err error
	if len(record.ResultDomain) != 0 {
		if record.ResultDomain, err = snapshotRevertResultDomain(*record); err != nil {
			return fail(err)
		}
	}
	vm := *j.Command.VM
	if reservation.SpecSHA256, reservation.DiskIdentitySHA256, err = rehomedSpecDigests(vm); err != nil {
		return fail(err)
	}
	result, err := json.Marshal(record.ResultSpec)
	if err != nil {
		return fail(err)
	}
	reservation.TargetSnapshotSHA256, reservation.ResultSpecSHA256 = record.TargetSnapshotSHA256, snapshotRehomeSHA256(result)
	if reservation.IntentSHA256, err = managedSnapshotRevertIntentDigest(j.Command, *record); err != nil {
		return fail(err)
	}
	if err = validateManagedSnapshotRevertReservation(j.Command, *record, *reservation); err != nil {
		return fail(err)
	}
	if p := j.CurrentProjection; p != nil {
		if _, err = managedDiskChains(managedJournal{Disks: p.Disks, DiskChains: p.DiskChains}); err != nil || !validSettledSnapshotProjection(j) {
			return fail(errors.New("its current disk layout no longer matches what the revert observed"))
		}
	}
	b, err := json.Marshal(j)
	if err != nil {
		return fail(err)
	}
	return b, nil
}

// snapshotHistoryReader looks up the items of history by their digest.
func snapshotHistoryReader(history protocol.ClusterVMSnapshotHistory, items []protocol.ClusterVMSnapshotHistoryBlob) (func(protocol.ClusterVMSnapshotHistoryItem) ([]byte, error), error) {
	blobs := make(map[string][]byte, len(items))
	for _, item := range items {
		if item.Valid() != nil {
			return nil, errors.New("VM " + history.VMID + " snapshot history item is invalid")
		}
		blobs[item.SHA256] = item.Data
	}
	return func(it protocol.ClusterVMSnapshotHistoryItem) ([]byte, error) {
		if b, ok := blobs[it.SHA256]; ok {
			return b, nil
		}
		return nil, errors.New("snapshot history item " + it.ID + " of VM " + history.VMID + " is missing")
	}, nil
}

// RehomeSnapshotHistory rewrites history and its items for the new storage r describes: every
// storage ID, generation and identity digest of a moved storage, every path on it, and the
// digests derived from them. The storage may be of the other kind: a path can change between a
// file and a logical volume, and the documents then change type with it. A snapshot firmware
// copy that changes form takes the manifest r.Manifests holds for its new path, in both the
// capture and the revert journals that name it (without r.Check a missing manifest is refused,
// and so is a copy that differs from the state it was taken from). The captured VM of each point
// has its disks' StorageIDs mapped; its reservation takes the new definition, disk and intent
// digests (the master keeps them: read them from the returned capture journals, and see
// RehomedSnapshotDescriptor for the catalog entries). A revert journal follows the capture it
// reverted to. The result is the rehomed history (its native digest recomputed), its items
// ordered by digest, and each point's captured VM. It is pure, so the cluster master can run it,
// and idempotent: a rehomed history rehomes to itself. It refuses what it cannot rebind without
// loss: a path or storage it has no new location for, or a storage it cannot bind.
func RehomeSnapshotHistory(history protocol.ClusterVMSnapshotHistory, items []protocol.ClusterVMSnapshotHistoryBlob, r SnapshotRehome) (protocol.ClusterVMSnapshotHistory, []protocol.ClusterVMSnapshotHistoryBlob, map[string]protocol.VMCreateSpec, error) {
	var none protocol.ClusterVMSnapshotHistory
	if history.Valid() != nil {
		return none, nil, nil, errors.New("snapshot history is invalid")
	}
	h, err := newSnapshotRehomer(r)
	if err != nil {
		return none, nil, nil, fmt.Errorf("VM %s snapshot history cannot move: %w", history.VMID, err)
	}
	item, err := snapshotHistoryReader(history, items)
	if err != nil {
		return none, nil, nil, err
	}
	raws := make(map[string][]byte, len(history.Journals))
	journals := make(map[string]managedJournal, len(history.Journals))
	for _, it := range history.Journals {
		raw, err := item(it)
		if err != nil {
			return none, nil, nil, err
		}
		var j managedJournal
		if err = json.Unmarshal(raw, &j); err != nil || j.Command.VM == nil {
			return none, nil, nil, errors.New("snapshot journal " + it.ID + " of VM " + history.VMID + " cannot be read")
		}
		h.own(&j)
		raws[it.ID], journals[it.ID] = raw, j
	}
	out := protocol.ClusterVMSnapshotHistory{VMID: history.VMID, Current: history.Current,
		Points: make([]protocol.ClusterVMSnapshotHistoryItem, 0, len(history.Points)), Journals: make([]protocol.ClusterVMSnapshotHistoryItem, 0, len(history.Journals))}
	data := map[string][]byte{}
	add := func(list *[]protocol.ClusterVMSnapshotHistoryItem, id string, b []byte) error {
		if len(b) == 0 || len(b) > protocol.ClusterVMSnapshotHistoryItemLimit {
			return fmt.Errorf("rehomed snapshot history item %s of VM %s exceeds its size limit", id, history.VMID)
		}
		digest := snapshotRehomeSHA256(b)
		*list = append(*list, protocol.ClusterVMSnapshotHistoryItem{ID: id, SHA256: digest})
		data[digest] = b
		return nil
	}
	captures := make(map[string]rehomedCapture, len(history.Points))
	specs := make(map[string]protocol.VMCreateSpec, len(history.Points))
	for _, it := range history.Points {
		j, ok := journals[it.ID]
		if !ok {
			return none, nil, nil, errors.New("snapshot point " + it.ID + " of VM " + history.VMID + " has no capture journal")
		}
		point, err := item(it)
		if err != nil {
			return none, nil, nil, err
		}
		c, err := h.capture(history.VMID, it.ID, j, raws[it.ID], point)
		if err != nil {
			return none, nil, nil, err
		}
		if err = add(&out.Points, it.ID, c.point); err != nil {
			return none, nil, nil, err
		}
		captures[it.ID], specs[it.ID] = c, c.spec
	}
	for _, it := range history.Journals {
		b := captures[it.ID].journal
		if _, isCapture := captures[it.ID]; !isCapture {
			if b, err = h.revert(history.VMID, it.ID, journals[it.ID], captures); err != nil {
				return none, nil, nil, err
			}
		}
		if err = add(&out.Journals, it.ID, b); err != nil {
			return none, nil, nil, err
		}
	}
	out.NativeSHA256 = protocol.ClusterVMSnapshotHistoryNativeSHA256(out.Current, out.Points)
	if err = out.Valid(); err != nil {
		return none, nil, nil, fmt.Errorf("VM %s snapshot history cannot move: %w", history.VMID, err)
	}
	rehomed := make([]protocol.ClusterVMSnapshotHistoryBlob, 0, len(data))
	for _, digest := range slices.Sorted(maps.Keys(data)) {
		rehomed = append(rehomed, protocol.ClusterVMSnapshotHistoryBlob{SHA256: digest, Data: data[digest]})
	}
	return out, rehomed, specs, nil
}

// RehomedSnapshotDescriptor is a master catalog entry for a point whose capture was rehomed, bound
// to the point's captured VM as RehomeSnapshotHistory returned it. Only the bindings of the
// capture change; name, description, capture and origin stay as the catalog has them.
func RehomedSnapshotDescriptor(descriptor protocol.ClusterVMSnapshot, captured protocol.VMCreateSpec) (protocol.ClusterVMSnapshot, error) {
	var err error
	if descriptor.SpecSHA256, descriptor.DiskIdentitySHA256, err = rehomedSpecDigests(captured); err != nil {
		return descriptor, err
	}
	if descriptor.Dependencies != nil {
		dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(captured)
		if err != nil {
			return descriptor, err
		}
		descriptor.Dependencies = &dependencies
	}
	return descriptor, descriptor.Valid()
}

// SnapshotHistoryFiles lists what the history needs on the new host besides the disk chains (the
// firmware copies its captures hold), every storage ID it names and every absolute path, so the
// caller can build a SnapshotRehome and knows what else to copy. Both lists are sorted.
func SnapshotHistoryFiles(history protocol.ClusterVMSnapshotHistory, items []protocol.ClusterVMSnapshotHistoryBlob) (files []SnapshotHistoryFile, storageIDs []string, paths []string, err error) {
	if history.Valid() != nil {
		return nil, nil, nil, errors.New("snapshot history is invalid")
	}
	h, err := newSnapshotRehomer(SnapshotRehome{})
	if err != nil {
		return nil, nil, nil, err
	}
	item, err := snapshotHistoryReader(history, items)
	if err != nil {
		return nil, nil, nil, err
	}
	for _, it := range history.Points {
		point, err := item(it)
		if err != nil {
			return nil, nil, nil, err
		}
		if _, err = h.xml(point); err != nil {
			return nil, nil, nil, err
		}
	}
	listed := map[string]bool{}
	for _, it := range history.Journals {
		raw, err := item(it)
		if err != nil {
			return nil, nil, nil, err
		}
		var j managedJournal
		if err = json.Unmarshal(raw, &j); err != nil || j.Command.VM == nil {
			return nil, nil, nil, errors.New("snapshot journal " + it.ID + " of VM " + history.VMID + " cannot be read")
		}
		switch {
		case j.Command.Kind == "snapshot-create" && j.Snapshot != nil:
			if err = h.captureState(&j); err != nil {
				return nil, nil, nil, err
			}
			for _, f := range j.Snapshot.Firmware {
				manifest := f.SnapshotManifest
				if !manifest.Exists {
					manifest = f.SourceManifest
				}
				if !manifest.Exists || listed[f.SnapshotPath] {
					continue
				}
				listed[f.SnapshotPath] = true
				file := SnapshotHistoryFile{Path: f.SnapshotPath, Kind: "nvram", Tree: f.Kind == "swtpm" && !tpmContainer(f.SnapshotPath),
					Point: j.Command.OperationID, Source: f.SourcePath, Volume: isVolumePath(f.SnapshotPath)}
				if f.Kind == "swtpm" {
					file.Kind = "tpm"
				}
				for _, m := range manifest.Files {
					file.Bytes += m.Size
				}
				files = append(files, file)
			}
		case j.Command.Kind == "snapshot-revert" && j.SnapshotRevert != nil:
			if err = h.revertState(&j); err != nil {
				return nil, nil, nil, err
			}
		default:
			return nil, nil, nil, errors.New("snapshot journal " + it.ID + " of VM " + history.VMID + " is neither a capture nor a revert")
		}
	}
	slices.SortFunc(files, func(a, b SnapshotHistoryFile) int { return strings.Compare(a.Path, b.Path) })
	delete(h.seenStorage, "")
	return files, slices.Sorted(maps.Keys(h.seenStorage)), slices.Sorted(maps.Keys(h.seenPaths)), nil
}
