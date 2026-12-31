// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// A file repository (NFS, SMB, a local directory or a ZFS dataset) carries its own recovery
// record, like a shared LVM repository's manifest: each VM whose volumes all lie on repositories
// that keep a record is recorded (the same SharedLVMManifest model, format
// SharedLVMManifestFormatFiles), so a fresh cluster registering the existing storage can define
// them again. The record lives in <data root>/.nex-recovery/, outside every VM directory. Two slot
// files alternate, each written to a temporary file, synced, renamed over the slot that does not
// hold the newest valid copy, and the directory synced, so a torn write leaves the previous copy.
// VMs waiting to be imported are listed nowhere else, so a record is replaced only when it is proven
// to be the repository's own and no Core can use it, and its slot files are then kept beside it.
// Nothing in it is secret and nothing authenticates it: anyone able to write the storage can forge
// it, which is why every path it names is root-relative and confined to the VM's own folder on a
// repository it lists (RelativeRecoveryVM, ResolveRecoveryVM).

// FileRecoveryDirectory is the directory of a repository's recovery record, beside the VM
// directories of its data root.
const FileRecoveryDirectory = ".nex-recovery"

const (
	fileRecoverySlotFormat = 1
	fileRecoveryHeader     = 8 + 4 + 8 + 8 + sha256.Size
	// The compressed record must fit what a shared LVM manifest slot holds.
	fileRecoveryPayloadLimit = sharedLVMManifestSlot - sharedLVMManifestHeader
	fileRecoveryMarkerName   = "marker"
	fileRecoveryKeptPrefix   = "replaced-"
	fileRecoverySlotCount    = 2
)

var fileRecoveryMagic = []byte("NEXFREC1")

// fileMarkerID is a Core-created repository marker: 32 lowercase hex digits.
var fileMarkerID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// fileRecoveryTimeout bounds one access to a share's record, so a share that stops answering
// cannot hold the cluster master's passes, completion gates or peer port. Tests shorten it.
var fileRecoveryTimeout = 20 * time.Second

var (
	// ErrFileRecoveryInvalid marks a record that was read but cannot be used. On its own it is
	// this repository's, damaged or in a format older than this Core reads, and the next write
	// replaces it. It is never used for a failed access.
	ErrFileRecoveryInvalid = errors.New("unusable recovery record")
	// ErrFileRecoveryForeign is an ErrFileRecoveryInvalid record that names another repository: Core
	// never writes over it.
	ErrFileRecoveryForeign = fmt.Errorf("%w: the record belongs to another repository", ErrFileRecoveryInvalid)
	// ErrFileRecoveryUnproven is an ErrFileRecoveryInvalid record that nothing proves to be this
	// repository's: Core never writes over it.
	ErrFileRecoveryUnproven = fmt.Errorf("%w: nothing proves whose record it is", ErrFileRecoveryInvalid)
	// ErrFileRecoveryIncompatible marks a record a newer Nex Core wrote: Core never writes over it.
	ErrFileRecoveryIncompatible = errors.New("recovery record written by a newer Nex Core")
	// ErrFileRecoveryChanged refuses a FileRecoveryLocation.Fresh write because the repository has
	// a readable record, which may list VMs the write leaves out.
	ErrFileRecoveryChanged = errors.New("Core must read the recovery record on this storage again before it writes it; it tries again by itself")
	// ErrFileRecoveryStalled marks a share that did not answer within the time allowed.
	ErrFileRecoveryStalled = errors.New("the share did not answer in time")
	// ErrFileRecoverySystemVolume marks a repository on the system data volume, the filesystem
	// holding /var: it keeps no recovery record, because Erase and install destroys it.
	ErrFileRecoverySystemVolume = errors.New("storage on the system data volume keeps no recovery record")
	// ErrFileRecoveryUnmounted marks a local or ZFS repository whose own filesystem or dataset is
	// not the one mounted at its data root: its record is unavailable, not absent.
	ErrFileRecoveryUnmounted = errors.New("the repository's filesystem is not mounted")
)

// FileRecoveryLocation names where a repository's record lives: its data root (the registration's
// Path), its kind, and the identity a record must match there: the directory of an NFS or SMB
// source, the filesystem UUID of a local directory, or the pool and dataset GUIDs of a ZFS
// dataset. A local directory also names the mount its registration found it on, MountPoint and
// MountRoot. MarkerID is the share marker an SMB repository already has; the other kinds have none,
// and Core keeps one in the record directory. ID is the repository's, which tells its own record
// from another's when the record cannot be read whole. MarkerStore is the file on this host that
// keeps the marker under which Core last read or wrote the repository's own record; a damaged record
// under that marker is proven its own. Fresh says a write was built without a record to start from.
type FileRecoveryLocation struct {
	ID             string
	Root           string
	Kind           string
	Directory      string
	MarkerID       string
	FilesystemUUID string
	MountPoint     string
	MountRoot      string
	PoolGUID       string
	DatasetGUID    string
	MarkerStore    string
	Fresh          bool
}

// FileRecoveryLocationOf is the record location of a registered file repository. A local directory
// on the system data volume keeps none (ErrFileRecoverySystemVolume). A ZFS dataset, a filesystem
// Core mounts or one registered on another filesystem is never that volume, so found on it, or
// not found, it is not mounted (ErrFileRecoveryUnmounted).
func FileRecoveryLocationOf(s protocol.StorageRegistration) (FileRecoveryLocation, error) {
	loc := FileRecoveryLocation{ID: s.ID, Root: s.Path, Kind: s.StorageKind()}
	switch {
	case s.Source.NFS != nil && loc.Kind == protocol.StorageKindNFS:
		loc.Directory = s.Source.NFS.Directory
	case s.Source.SMB != nil && loc.Kind == protocol.StorageKindSMB:
		loc.Directory = s.Source.SMB.Directory
		if s.Identity.SMB == nil || !fileMarkerID.MatchString(s.Identity.SMB.MarkerID) {
			return loc, errors.New("the SMB repository's marker is not recorded")
		}
		loc.MarkerID = s.Identity.SMB.MarkerID
	case loc.Kind == protocol.StorageKindLocal:
		if s.Identity.Local == nil || !repositoryIdentity.MatchString(s.Identity.Local.FilesystemUUID) {
			return loc, errors.New("the local repository's filesystem UUID is not recorded")
		}
		loc.FilesystemUUID, loc.MountPoint, loc.MountRoot = s.Identity.Local.FilesystemUUID, s.Identity.Local.MountPoint, s.Identity.Local.MountRoot
	case loc.Kind == protocol.StorageKindZFS:
		if s.Identity.ZFS == nil || !repositoryIdentity.MatchString(s.Identity.ZFS.PoolGUID) || !repositoryIdentity.MatchString(s.Identity.ZFS.DatasetGUID) {
			return loc, errors.New("the ZFS repository's pool and dataset GUIDs are not recorded")
		}
		loc.PoolGUID, loc.DatasetGUID = s.Identity.ZFS.PoolGUID, s.Identity.ZFS.DatasetGUID
	default:
		return loc, errors.New("only NFS, SMB, local and ZFS repositories keep a recovery record on their storage")
	}
	if !filepath.IsAbs(s.Path) || filepath.Clean(s.Path) != s.Path || s.Path == "/" {
		return loc, errors.New("the repository is not attached at a data root")
	}
	if loc.Kind == protocol.StorageKindLocal || loc.Kind == protocol.StorageKindZFS {
		system, err := fileRecoverySystemVolume(s.Path)
		switch {
		case err != nil || system && (loc.Kind == protocol.StorageKindZFS || coreLocalMount(s) || localFilesystemGone(s)):
			return loc, ErrFileRecoveryUnmounted
		case system:
			return loc, ErrFileRecoverySystemVolume
		}
	}
	return loc, nil
}

// fileRecoverySystemVolume reports whether path lies on the filesystem holding /var. Tests replace it.
var fileRecoverySystemVolume = func(path string) (bool, error) {
	var root, system syscall.Stat_t
	if err := syscall.Stat(path, &root); err != nil {
		return false, err
	}
	if err := syscall.Stat("/var", &system); err != nil {
		return false, err
	}
	return root.Dev == system.Dev, nil
}

// localFilesystemGone reports whether local repository s lies on another filesystem than its
// registration recorded.
func localFilesystemGone(s protocol.StorageRegistration) bool {
	mountinfo, err := localFilesMountInfo()
	if err != nil {
		return true
	}
	m, err := coveringMount(s.Path, mountinfo)
	recorded := s.Identity.Local
	return err != nil || (m.point != recorded.MountPoint || m.root != recorded.MountRoot) && m.filesystemUUID() != recorded.FilesystemUUID
}

// onFileRecoveryRoot runs op on the record at loc. A local or ZFS repository is only its own
// filesystem or dataset, so op works through the opened data root, once that is proven to lie on
// it: whatever is mounted or unmounted at the path meanwhile is never read or written.
func onFileRecoveryRoot[T any](ctx context.Context, loc FileRecoveryLocation, op func(FileRecoveryLocation) (T, error)) (T, error) {
	var zero T
	if loc.Kind != protocol.StorageKindLocal && loc.Kind != protocol.StorageKindZFS {
		return op(loc)
	}
	root, err := os.OpenFile(loc.Root, os.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return zero, fmt.Errorf("%w: %v", ErrFileRecoveryUnmounted, err)
	}
	defer root.Close()
	if err := fileRecoveryBacking(ctx, root, loc); err != nil {
		return zero, err
	}
	held := loc
	held.Root = fmt.Sprintf("/proc/self/fd/%d", root.Fd())
	value, err := op(held)
	if err != nil {
		return zero, err
	}
	// A record counts only while the repository still is what it was read from or written to.
	return value, fileRecoveryBacking(ctx, root, loc)
}

// fileRecoveryBacking is checkFileRecoveryBacking; tests replace it.
var fileRecoveryBacking = checkFileRecoveryBacking

// FileRecoveryBackingForTests lets a temporary directory stand in for the filesystem or dataset of
// a local or ZFS repository, until the returned function is called.
func FileRecoveryBackingForTests() func() {
	previous := fileRecoveryBacking
	fileRecoveryBacking = func(context.Context, *os.File, FileRecoveryLocation) error { return nil }
	return func() { fileRecoveryBacking = previous }
}

// checkFileRecoveryBacking checks that root, opened at loc.Root, is still the directory there and
// lies on the mount, and the filesystem UUID or the pool and dataset GUIDs, loc names.
func checkFileRecoveryBacking(ctx context.Context, root *os.File, loc FileRecoveryLocation) error {
	other := fmt.Errorf("%w: something else is at %s", ErrFileRecoveryUnmounted, loc.Root)
	held, err := root.Stat()
	if err != nil {
		return err
	}
	if named, err := os.Stat(loc.Root); err != nil || !os.SameFile(held, named) {
		return other
	}
	id, err := qemuProbeMountIDFile(root)
	if err != nil {
		return errors.New("the repository's mount cannot be read")
	}
	mountinfo, err := localFilesMountInfo()
	if err != nil {
		return err
	}
	mounts, err := hostMounts(mountinfo)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(mounts, func(m hostMount) bool { return m.id == id })
	if i < 0 {
		return ErrFileRecoveryUnmounted
	}
	m := mounts[i]
	if loc.Kind == protocol.StorageKindLocal {
		if m.point != loc.MountPoint || m.root != loc.MountRoot || m.filesystemUUID() != loc.FilesystemUUID {
			return other
		}
		return nil
	}
	if m.fstype != "zfs" || m.root != "/" {
		return other
	}
	pool, _, _ := strings.Cut(m.source, "/")
	poolGUID, datasetGUID, _, _, _, _, err := zfsProbe(ctx, pool, m.source)
	if err != nil {
		return err
	}
	if poolGUID != loc.PoolGUID || datasetGUID != loc.DatasetGUID {
		return other
	}
	return nil
}

func (l FileRecoveryLocation) directory() string { return filepath.Join(l.Root, FileRecoveryDirectory) }

// matches reports whether r is the repository record of this location: its kind and identity.
func (l FileRecoveryLocation) matches(r SharedLVMManifestRepository) bool {
	return r.Kind == l.Kind && r.fileDirectory() == l.Directory && r.FilesystemUUID == l.FilesystemUUID &&
		r.PoolGUID == l.PoolGUID && r.DatasetGUID == l.DatasetGUID
}

// RequiredFormat is the manifest format m must be written in: the repository holding it decides.
func (m SharedLVMManifest) RequiredFormat() int {
	if m.Repository.Kind != "" {
		return SharedLVMManifestFormatFiles
	}
	return SharedLVMManifestFormatCompact
}

func (r SharedLVMManifestRepository) fileDirectory() string {
	switch {
	case r.NFS != nil:
		return r.NFS.Directory
	case r.SMB != nil:
		return r.SMB.Directory
	}
	return ""
}

// vmDirectory is where a record names the directory of v's files on the repository, relative to
// any host's data root of it: <repository ID>/nex/vms/<the VM's folder>; "" without a valid folder.
func (r SharedLVMManifestRepository) vmDirectory(v protocol.VMCreateSpec) string {
	if !protocol.StorageFolderOf(v.Folder, v.ID) {
		return ""
	}
	return filepath.Join(r.ID, protocol.NexShareVMsDir, v.Folder)
}

// artifactDirectory is where a snapshot point of v keeps its files on the repository.
func (r SharedLVMManifestRepository) artifactDirectory(v protocol.VMCreateSpec) string {
	if r.Kind == "" {
		return "/dev/" + r.VolumeGroup
	}
	return r.vmDirectory(v)
}

// ownsVolume reports whether path is a volume of v on this repository: a logical volume
// named for the VM in its volume group, or a root-relative file under the VM's directory.
func (r SharedLVMManifestRepository) ownsVolume(path string, v protocol.VMCreateSpec) bool {
	if r.Kind == "" {
		vg, name, ok := lvmVolumeOf(path)
		return ok && vg == r.VolumeGroup && lvmVolumeVM(name) == v.ID
	}
	dir := r.vmDirectory(v)
	return dir != "" && filepath.Clean(path) == path && strings.HasPrefix(path, dir+"/")
}

type fileRecoverySlot struct {
	sequence uint64
	payload  []byte
	exists   bool
	// newer is a slot a newer Core framed.
	newer bool
	// older is a copy that names this repository in a format older than this Core reads.
	older bool
	// record is what this Core reads in the slot, nil when it cannot use it.
	record *SharedLVMManifest
}

func (s fileRecoverySlot) valid() bool { return s.payload != nil }

func fileRecoverySlotName(slot int) string { return fmt.Sprintf("record-%d.nexrec", slot) }

func fileRecoverySlotPath(dir string, slot int) string {
	return filepath.Join(dir, fileRecoverySlotName(slot))
}

// readFileRecoverySlot reads one slot file. A damaged file is a slot without a copy; only a
// failed access is an error. The whole file is read whatever size its name reports, because an NFS
// client may still hold the size it had before another host's last write.
func readFileRecoverySlot(path string) (fileRecoverySlot, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return fileRecoverySlot{}, nil
	}
	slot := fileRecoverySlot{exists: true}
	if errors.Is(err, syscall.ELOOP) {
		return slot, nil
	}
	if err != nil {
		return slot, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return slot, err
	}
	if !info.Mode().IsRegular() {
		return slot, nil
	}
	data, err := io.ReadAll(io.LimitReader(f, fileRecoveryHeader+fileRecoveryPayloadLimit+1))
	if err != nil {
		return slot, err
	}
	family := len(fileRecoveryMagic) - 1 // The last byte is the framing's own version.
	if len(data) < fileRecoveryHeader || !bytes.Equal(data[:family], fileRecoveryMagic[:family]) {
		return slot, nil
	}
	if data[family] != fileRecoveryMagic[family] || binary.BigEndian.Uint32(data[8:]) != fileRecoverySlotFormat || len(data) > fileRecoveryHeader+fileRecoveryPayloadLimit {
		slot.newer = true
		return slot, nil
	}
	length := binary.BigEndian.Uint64(data[20:])
	payload := data[fileRecoveryHeader:]
	if length != uint64(len(payload)) || length == 0 {
		return slot, nil
	}
	if sum := sha256.Sum256(payload); !bytes.Equal(sum[:], data[28:fileRecoveryHeader]) {
		return slot, nil
	}
	slot.sequence, slot.payload = binary.BigEndian.Uint64(data[12:]), payload
	return slot, nil
}

// ReadFileRecovery reads the newest copy of a repository's record this Core can use, or nil when it
// has none. A record that is the repository's own but damaged or outdated fails with
// ErrFileRecoveryInvalid, one that is another repository's with ErrFileRecoveryForeign, one nothing
// proves to be this one's with ErrFileRecoveryUnproven, one a newer Core wrote with
// ErrFileRecoveryIncompatible, and a share that
// does not answer with ErrFileRecoveryStalled. Any error means the result must not be used.
func ReadFileRecovery(ctx context.Context, loc FileRecoveryLocation) (*SharedLVMManifest, error) {
	return fileRecoveryIO(ctx, loc.Root, func(ctx context.Context) (*SharedLVMManifest, error) {
		return onFileRecoveryRoot(ctx, loc, readFileRecovery)
	})
}

func readFileRecovery(loc FileRecoveryLocation) (*SharedLVMManifest, error) {
	state, err := inspectFileRecovery(loc)
	if err != nil || state.newest < 0 {
		return nil, err
	}
	record := state.slots[state.newest].record
	if record.Repository.ID == loc.ID {
		keepFileRecoveryMarker(loc, state.marker)
	}
	return record, nil
}

// fileRecoveryState is what the record directory holds: its marker, both slots, and the slot with
// the newest copy this Core can use, or -1.
type fileRecoveryState struct {
	marker string
	slots  [fileRecoverySlotCount]fileRecoverySlot
	newest int
}

// inspectFileRecovery reads every slot and decides whether the record may be used or written over.
// One slot a newer Core or another repository wrote rules out both, even beside a usable copy,
// because the next write would land on it.
func inspectFileRecovery(loc FileRecoveryLocation) (fileRecoveryState, error) {
	state := fileRecoveryState{newest: -1}
	dir := loc.directory()
	if info, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return state, nil
	} else if err != nil {
		return state, err
	} else if !info.IsDir() {
		return state, ErrFileRecoveryUnproven
	}
	var err error
	if state.marker = loc.MarkerID; state.marker == "" {
		if state.marker, err = readFileRecoveryMarker(dir); err != nil {
			return state, err
		}
	}
	var problems []error
	exists, own := false, state.marker != "" && state.marker == keptFileRecoveryMarker(loc)
	for i := range state.slots {
		if state.slots[i], err = readFileRecoverySlot(fileRecoverySlotPath(dir, i)); err != nil {
			return state, err
		}
		slot := &state.slots[i]
		if !slot.exists {
			continue
		}
		exists = true
		if err := slot.decode(loc, state.marker); err != nil {
			problems = append(problems, err)
		} else if state.newest < 0 || slot.sequence > state.slots[state.newest].sequence {
			state.newest = i
		}
		own = own || slot.older
	}
	for _, refused := range []error{ErrFileRecoveryIncompatible, ErrFileRecoveryForeign} {
		if slices.ContainsFunc(problems, func(err error) bool { return errors.Is(err, refused) }) {
			return state, refused
		}
	}
	switch {
	case !exists || state.newest >= 0 && state.marker != "":
		return state, nil
	case state.marker == "" && state.newest >= 0 || !own:
		return state, ErrFileRecoveryUnproven
	}
	return state, problems[0]
}

// decode reads the slot's copy into record. A copy with a good checksum is what some Core wrote, so
// one this Core cannot read in its own format is a newer Core's, never a damaged one.
func (s *fileRecoverySlot) decode(loc FileRecoveryLocation, marker string) error {
	switch {
	case s.newer:
		return ErrFileRecoveryIncompatible
	case !s.valid():
		return fmt.Errorf("%w: the storage has no valid copy", ErrFileRecoveryInvalid)
	}
	z, err := gzip.NewReader(bytes.NewReader(s.payload))
	if err != nil {
		return fmt.Errorf("%w: the record is not compressed", ErrFileRecoveryInvalid)
	}
	raw, err := io.ReadAll(io.LimitReader(z, sharedLVMManifestJSONLimit+1))
	switch {
	case err != nil:
		return fmt.Errorf("%w: the record does not decompress", ErrFileRecoveryInvalid)
	case len(raw) > sharedLVMManifestJSONLimit:
		return ErrFileRecoveryIncompatible
	case !json.Valid(raw):
		return fmt.Errorf("%w: the record is not JSON", ErrFileRecoveryInvalid)
	}
	// Which Core wrote it, and whose it is, is all that is read of another format.
	var probe struct {
		Format     int `json:"format"`
		Repository struct {
			ID       string `json:"id"`
			MarkerID string `json:"marker_id"`
		} `json:"repository"`
	}
	_ = json.Unmarshal(raw, &probe)
	if probe.Format > SharedLVMManifestFormatFiles {
		return ErrFileRecoveryIncompatible
	}
	if probe.Format < SharedLVMManifestFormatFiles {
		if probe.Repository.ID != "" && (probe.Repository.ID != loc.ID || marker != "" && probe.Repository.MarkerID != "" && probe.Repository.MarkerID != marker) {
			return ErrFileRecoveryForeign
		}
		s.older = probe.Repository.ID != ""
		return fmt.Errorf("%w: unsupported record format", ErrFileRecoveryInvalid)
	}
	var out SharedLVMManifest
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&out) != nil {
		return ErrFileRecoveryIncompatible
	}
	if !loc.matches(out.Repository) || marker != "" && out.Repository.MarkerID != marker {
		return ErrFileRecoveryForeign
	}
	// Core checks every record before it writes one, so a value refused here is one a newer Core allows.
	if out.Valid() != nil {
		if out.Repository.ID != loc.ID {
			return ErrFileRecoveryForeign
		}
		return ErrFileRecoveryIncompatible
	}
	s.record = &out
	return nil
}

// keptFileRecoveryMarker is the marker of the repository's own record this host last used, or "".
func keptFileRecoveryMarker(loc FileRecoveryLocation) string {
	if loc.MarkerStore == "" {
		return ""
	}
	kept, _ := os.ReadFile(loc.MarkerStore)
	if !fileMarkerID.Match(kept) {
		return ""
	}
	return string(kept)
}

// keepFileRecoveryMarker keeps marker as that of the repository's own record. Without it a later
// damaged record waits for the operator, so a failure to keep it fails nothing now.
func keepFileRecoveryMarker(loc FileRecoveryLocation, marker string) {
	if loc.MarkerStore == "" || keptFileRecoveryMarker(loc) == marker {
		return
	}
	err := os.MkdirAll(filepath.Dir(loc.MarkerStore), 0700)
	if err == nil {
		err = atomicWrite(loc.MarkerStore, []byte(marker))
	}
	if err != nil {
		log.Printf("Core could not keep the recovery record marker of storage %s: %v", loc.ID, err)
	}
}

// readFileRecoveryMarker reads the marker Core keeps in the record directory, or "" without one.
func readFileRecoveryMarker(dir string) (string, error) {
	path := filepath.Join(dir, fileRecoveryMarkerName)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() != 32 {
		return "", ErrFileRecoveryUnproven
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 33))
	if err != nil {
		return "", err
	}
	if !fileMarkerID.Match(data) {
		return "", ErrFileRecoveryUnproven
	}
	return string(data), nil
}

// createFileRecoveryMarker creates the repository marker beside the record: written whole to a
// temporary file, synced, then renamed into place, so a reader never sees a partial marker.
func createFileRecoveryMarker(dir string) (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	marker := hex.EncodeToString(random[:])
	if err := writeFileRecoveryFile(dir, fileRecoveryMarkerName, []byte(marker)); err != nil {
		return "", err
	}
	return marker, nil
}

// writeFileRecoveryFile replaces dir/name with data through a synced temporary file and a
// synced directory entry.
func writeFileRecoveryFile(dir, name string, data []byte) error {
	temporary := filepath.Join(dir, name+".tmp")
	f, err := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(temporary, filepath.Join(dir, name))
	}
	if err != nil {
		_ = os.Remove(temporary)
		return err
	}
	// A share that cannot sync a directory is not refused for it; the file itself is synced.
	if err := syncFileRecoveryDirectory(dir); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.EOPNOTSUPP) {
		return err
	}
	return nil
}

var syncFileRecoveryDirectory = func(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// WriteFileRecovery records m, a record of format SharedLVMManifestFormatFiles for the repository
// at loc, in the slot not holding the newest valid copy, creating the record directory and the
// Core-created marker (of every kind but SMB) when missing. This repository's own record that no
// longer can be used is moved aside first; one that is another repository's, a newer Core's or that
// nothing proves to be this one's is left alone and refuses the write, as does a readable one when
// loc is Fresh. It returns only once the copy is durable.
func WriteFileRecovery(ctx context.Context, loc FileRecoveryLocation, m SharedLVMManifest) error {
	if m.Format != SharedLVMManifestFormatFiles || !loc.matches(m.Repository) {
		return errors.New("the recovery record is not for this repository")
	}
	_, err := fileRecoveryIO(ctx, loc.Root, func(ctx context.Context) (struct{}, error) {
		_, err := onFileRecoveryRoot(ctx, loc, func(held FileRecoveryLocation) (struct{}, error) { return struct{}{}, writeFileRecovery(held, m) })
		if err == nil && loc.Kind == protocol.StorageKindZFS {
			markZFSPoolMachine(ctx, loc.Root)
		}
		return struct{}{}, err
	})
	return err
}

func writeFileRecovery(loc FileRecoveryLocation, m SharedLVMManifest) error {
	dir := loc.directory()
	if _, _, err := managedDirectory(dir); err != nil {
		return err
	}
	state, unusable := inspectFileRecovery(loc)
	if unusable != nil && (!errors.Is(unusable, ErrFileRecoveryInvalid) || errors.Is(unusable, ErrFileRecoveryForeign) || errors.Is(unusable, ErrFileRecoveryUnproven)) {
		return unusable
	}
	if slices.ContainsFunc(state.slots[:], func(s fileRecoverySlot) bool { return s.record != nil && s.record.Repository.ID != m.Repository.ID }) {
		return ErrFileRecoveryForeign
	}
	if loc.Fresh && state.newest >= 0 {
		return ErrFileRecoveryChanged
	}
	marker := state.marker
	if marker == "" {
		var err error
		if marker, err = createFileRecoveryMarker(dir); err != nil {
			return err
		}
	}
	m.Repository.MarkerID = marker
	if err := m.Valid(); err != nil {
		return err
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
	if payload.Len() > fileRecoveryPayloadLimit {
		return errors.New("the recovery record does not fit its limit")
	}
	slot, sequence := 0, uint64(0)
	if state.newest >= 0 {
		slot, sequence = 1-state.newest, state.slots[state.newest].sequence
	}
	if unusable != nil {
		log.Printf("the recovery record on storage %s cannot be used (%v); Core keeps its files as %s* and writes a new one", m.Repository.Name, unusable, fileRecoveryKeptPrefix)
	}
	for i := range state.slots {
		if state.slots[i].exists && (unusable != nil || state.slots[i].older) {
			if err := os.Rename(fileRecoverySlotPath(dir, i), filepath.Join(dir, fileRecoveryKeptPrefix+fileRecoverySlotName(i))); err != nil {
				return err
			}
		}
	}
	sum := sha256.Sum256(payload.Bytes())
	header := make([]byte, fileRecoveryHeader, fileRecoveryHeader+payload.Len())
	copy(header, fileRecoveryMagic)
	binary.BigEndian.PutUint32(header[8:], fileRecoverySlotFormat)
	binary.BigEndian.PutUint64(header[12:], sequence+1)
	binary.BigEndian.PutUint64(header[20:], uint64(payload.Len()))
	copy(header[28:], sum[:])
	if err := writeFileRecoveryFile(dir, fileRecoverySlotName(slot), append(header, payload.Bytes()...)); err != nil {
		return err
	}
	if m.Repository.ID == loc.ID {
		keepFileRecoveryMarker(loc, marker)
	}
	return nil
}

// fileRecoveryLocks serializes this process's access to each share's record, one at a time.
var fileRecoveryLocks sync.Map // data root -> chan struct{}

// fileRecoveryIO runs op, one access per share at a time, on a context that ends with the time
// allowed. It returns ErrFileRecoveryStalled when ctx ends or fileRecoveryTimeout passes first. An
// access that is stuck on a share that stopped answering keeps running in the background and keeps
// the share's turn, so later accesses fail at once instead of piling up behind it.
func fileRecoveryIO[T any](ctx context.Context, root string, op func(context.Context) (T, error)) (T, error) {
	var zero T
	value, _ := fileRecoveryLocks.LoadOrStore(root, make(chan struct{}, 1))
	turn := value.(chan struct{})
	ctx, cancel := context.WithTimeout(ctx, fileRecoveryTimeout)
	defer cancel()
	select {
	case turn <- struct{}{}:
	case <-ctx.Done():
		return zero, ErrFileRecoveryStalled
	}
	type outcome struct {
		value T
		err   error
	}
	done := make(chan outcome, 1)
	go func() {
		defer func() { <-turn }()
		value, err := op(ctx)
		done <- outcome{value, err}
	}()
	select {
	case o := <-done:
		return o.value, o.err
	case <-ctx.Done():
		return zero, ErrFileRecoveryStalled
	}
}

// RelativeRecoveryVM returns vm as a recovery record holds it: every path on a file repository the
// VM lists written <repository ID>/nex/vms/<folder>/<name>, where roots maps each such repository
// ID to its data root on the host that holds the VM's files (and an NFS storage lease's resource
// file likewise). Shared LVM paths stay as they are. A path of the VM on a file repository outside
// its own folder there is refused, as is anything the result's import check refuses.
func RelativeRecoveryVM(vm SharedLVMManifestVM, roots map[string]string) (SharedLVMManifestVM, error) {
	paths, err := recordPathMap(vm, roots, true)
	if err != nil {
		return vm, err
	}
	out, err := moveRecordVM(vm, paths)
	if err != nil {
		return vm, err
	}
	if err := ValidateSharedLVMManifestImport(out); err != nil {
		return vm, err
	}
	return out, nil
}

// ResolveRecoveryVM is the inverse of RelativeRecoveryVM for the host whose registrations of the
// VM's file repositories are repos, by ID: it checks vm as a record holds it, then names every
// root-relative path under that repository's data root and binds the snapshot history and a pending
// snapshot operation to the registration: its paths, generation and identity, and the digests
// that cover them. On the registrations the record was written for, the result is the VM as it was.
func ResolveRecoveryVM(vm SharedLVMManifestVM, repos map[string]protocol.StorageRegistration) (SharedLVMManifestVM, error) {
	if err := ValidateSharedLVMManifestImport(vm); err != nil {
		return vm, err
	}
	roots := map[string]string{}
	for id, repo := range repos {
		roots[id] = repo.Path
	}
	paths, err := recordPathMap(vm, roots, false)
	if err != nil {
		return vm, err
	}
	out, err := moveRecordVM(vm, paths)
	if err != nil || out.SnapshotHistory == nil && out.PendingOperation == nil {
		return out, err
	}
	// The paths are this host's now; only what the history binds of each storage changes.
	rehome := SnapshotRehome{Storage: map[string]protocol.StorageRegistration{}, Paths: map[string]string{}}
	for _, listed := range vm.Repositories {
		if listed.Kind == "" {
			continue
		}
		dir := filepath.Join(roots[listed.ID], protocol.NexShareVMsDir, vm.Spec.Folder)
		rehome.Storage[listed.ID], rehome.Paths[dir] = repos[listed.ID], dir
	}
	renamed := map[string]string{}
	if before := out.SnapshotHistory; before != nil {
		history, items, _, err := RehomeSnapshotHistory(*before, out.SnapshotHistoryItems, rehome)
		if err != nil {
			return vm, err
		}
		for i := range before.Points {
			renamed[before.Points[i].SHA256] = history.Points[i].SHA256
		}
		for i := range before.Journals {
			renamed[before.Journals[i].SHA256] = history.Journals[i].SHA256
		}
		out.SnapshotHistory, out.SnapshotHistoryItems = &history, items
	}
	if out.PendingOperation != nil {
		pending, err := rebindPendingOperation(*out.PendingOperation, rehome, renamed)
		if err != nil {
			return vm, fmt.Errorf("VM %s pending snapshot operation: %w", vm.Spec.ID, err)
		}
		out.PendingOperation = &pending
	}
	return out, nil
}

// rebindPendingOperation binds a pending snapshot operation's intent to the storage rehome maps
// and to the history items renamed gives new digests, and its reservation to that intent.
func rebindPendingOperation(p SharedLVMManifestPending, rehome SnapshotRehome, renamed map[string]string) (SharedLVMManifestPending, error) {
	h, err := newSnapshotRehomer(rehome)
	if err != nil {
		return p, err
	}
	var j managedJournal
	if err = json.Unmarshal(p.Intent, &j); err != nil {
		return p, errors.New("its intent cannot be read")
	}
	for _, o := range journalRecordRefs(&j).observations {
		if err = h.observation(o); err != nil {
			return p, err
		}
	}
	if j.Snapshot != nil {
		if j.Snapshot.StorageDependencies, err = h.dependencies(j.Snapshot.StorageDependencies); err != nil {
			return p, err
		}
	}
	if p.Intent, err = h.recordJournalBytes(&j, p.Intent, renamed); err != nil {
		return p, err
	}
	switch {
	case j.Snapshot != nil:
		p.Reservation.IntentSHA256, err = managedSnapshotIntentDigest(j.Command, *j.Snapshot)
	case j.SnapshotRevert != nil:
		p.Reservation.IntentSHA256, err = managedSnapshotRevertIntentDigest(j.Command, *j.SnapshotRevert)
	case j.SnapshotDelete != nil:
		p.Reservation.IntentSHA256, err = managedSnapshotDeleteIntentDigest(j.Command, *j.SnapshotDelete)
	}
	return p, err
}

// recordPathMap maps, for every file repository vm lists, the VM's directory under its data root
// in roots to the directory a record names (relative), or the reverse; an NFS repository's
// storage lease file likewise.
func recordPathMap(vm SharedLVMManifestVM, roots map[string]string, relative bool) (map[string]string, error) {
	paths, used := map[string]string{}, map[string]bool{}
	for _, repo := range vm.Repositories {
		if repo.Kind == "" {
			continue
		}
		root, dir := roots[repo.ID], repo.vmDirectory(vm.Spec)
		if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" || used[root] || dir == "" {
			return nil, fmt.Errorf("VM %s has no data root of its own on repository %s", vm.Spec.ID, repo.ID)
		}
		used[root] = true
		host := map[string]string{dir: filepath.Join(root, protocol.NexShareVMsDir, vm.Spec.Folder)}
		if repo.Kind == protocol.StorageKindNFS {
			named, err := recordLeasePath(repo.ID, vm.Spec.ID)
			if err != nil {
				return nil, err
			}
			if host[named], err = SanlockVMResourcePath(root, vm.Spec.ID, repo.ID); err != nil {
				return nil, err
			}
		}
		for named, onHost := range host {
			if relative {
				paths[onHost] = named
			} else {
				paths[named] = onHost
			}
		}
	}
	return paths, nil
}

// recordPathMover moves the paths of paths' keys, and whatever lies beneath one, to its value:
// the path and document rewriting of a snapshot rehome, with no storage rebound and relative
// paths allowed on either side.
func recordPathMover(paths map[string]string) *snapshotRehomer {
	h := &snapshotRehomer{storage: map[string]rehomedStorage{}, paths: paths, owned: map[string]string{}, dirs: map[string]string{},
		digests: map[string]string{}, seenPaths: map[string]bool{}, seenStorage: map[string]bool{}}
	h.roots = slices.Collect(maps.Keys(paths))
	slices.SortFunc(h.roots, func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) })
	return h
}

// moveRecordVM is vm with every path paths moves moved: its layout, unrecorded volumes, snapshot
// history items and pending operation's intent. vm itself is not changed.
func moveRecordVM(vm SharedLVMManifestVM, paths map[string]string) (SharedLVMManifestVM, error) {
	h := recordPathMover(paths)
	out := vm
	layout := &out.Layout
	layout.Disks, layout.DiskChains, layout.Retained = slices.Clone(layout.Disks), slices.Clone(layout.DiskChains), slices.Clone(layout.Retained)
	for i := range layout.DiskChains {
		layout.DiskChains[i] = slices.Clone(layout.DiskChains[i])
	}
	out.UnrecordedVolumes = slices.Clone(out.UnrecordedVolumes)
	moving := []*string{&layout.NVRAM, &layout.TPM}
	for _, list := range append([][]string{layout.Disks, out.UnrecordedVolumes}, layout.DiskChains...) {
		for i := range list {
			moving = append(moving, &list[i])
		}
	}
	for i := range layout.Retained {
		moving = append(moving, &layout.Retained[i].Path)
	}
	for _, p := range moving {
		var err error
		if *p, err = h.path(*p); err != nil {
			return vm, err
		}
	}
	renamed := map[string]string{}
	if out.SnapshotHistory != nil {
		history, items, err := h.recordHistory(*out.SnapshotHistory, out.SnapshotHistoryItems, renamed)
		if err != nil {
			return vm, fmt.Errorf("VM %s snapshot history: %w", vm.Spec.ID, err)
		}
		out.SnapshotHistory, out.SnapshotHistoryItems = &history, items
	}
	if p := out.PendingOperation; p != nil {
		j, err := h.recordJournal(p.Intent)
		if err == nil {
			pending := *p
			pending.Intent, err = h.recordJournalBytes(j, p.Intent, renamed)
			out.PendingOperation = &pending
		}
		if err != nil {
			return vm, fmt.Errorf("VM %s pending snapshot operation: %w", vm.Spec.ID, err)
		}
	}
	return out, nil
}

// recordHistory moves the paths of a snapshot history's items, and the digests that name an item
// it changed: each observation's definition digest, a revert's capture journal and metadata
// digests, and the history's item and native digests. renamed gains each changed item's old and
// new digest. Nothing else is bound afresh.
func (h *snapshotRehomer) recordHistory(history protocol.ClusterVMSnapshotHistory, items []protocol.ClusterVMSnapshotHistoryBlob, renamed map[string]string) (protocol.ClusterVMSnapshotHistory, []protocol.ClusterVMSnapshotHistoryBlob, error) {
	var none protocol.ClusterVMSnapshotHistory
	item, err := snapshotHistoryReader(history, items)
	if err != nil {
		return none, nil, err
	}
	out := history
	out.Points, out.Journals = slices.Clone(history.Points), slices.Clone(history.Journals)
	data := map[string][]byte{}
	keep := func(it *protocol.ClusterVMSnapshotHistoryItem, b []byte) error {
		if len(b) == 0 || len(b) > protocol.ClusterVMSnapshotHistoryItemLimit {
			return errors.New("snapshot history item " + it.ID + " exceeds its size limit")
		}
		digest := snapshotRehomeSHA256(b)
		if digest != it.SHA256 {
			renamed[it.SHA256] = digest
		}
		it.SHA256, data[digest] = digest, b
		return nil
	}
	// Every definition moves before any observation takes its new digest.
	raws := make([][]byte, len(out.Journals))
	journals := make([]*managedJournal, len(out.Journals))
	for i, it := range out.Journals {
		if raws[i], err = item(it); err == nil {
			journals[i], err = h.recordJournal(raws[i])
		}
		if err != nil {
			return none, nil, err
		}
	}
	for i := range out.Points {
		point, err := item(out.Points[i])
		if err == nil {
			point, err = h.xml(point)
		}
		if err == nil {
			err = keep(&out.Points[i], point)
		}
		if err != nil {
			return none, nil, err
		}
	}
	// A revert names the digest of the capture journal it reverted to, so captures go first.
	for _, reverts := range []bool{false, true} {
		for i, j := range journals {
			if (j.SnapshotRevert != nil || j.SnapshotDelete != nil) != reverts {
				continue
			}
			b, err := h.recordJournalBytes(j, raws[i], renamed)
			if err == nil {
				err = keep(&out.Journals[i], b)
			}
			if err != nil {
				return none, nil, err
			}
		}
	}
	out.NativeSHA256 = protocol.ClusterVMSnapshotHistoryNativeSHA256(out.Current, out.Points)
	if err := out.Valid(); err != nil {
		return none, nil, err
	}
	moved := make([]protocol.ClusterVMSnapshotHistoryBlob, 0, len(data))
	for _, digest := range slices.Sorted(maps.Keys(data)) {
		moved = append(moved, protocol.ClusterVMSnapshotHistoryBlob{SHA256: digest, Data: data[digest]})
	}
	return out, moved, nil
}

// recordJournal reads a snapshot journal and moves every path and definition an import acts on.
func (h *snapshotRehomer) recordJournal(raw []byte) (*managedJournal, error) {
	var j managedJournal
	if err := json.Unmarshal(raw, &j); err != nil {
		return nil, errors.New("a snapshot journal cannot be read")
	}
	refs := journalRecordRefs(&j)
	var err error
	for _, p := range refs.paths {
		if *p, err = h.path(*p); err != nil {
			return nil, err
		}
	}
	for _, d := range refs.domains {
		if *d, err = h.domain(*d); err != nil {
			return nil, err
		}
	}
	if capture := j.Snapshot; capture != nil {
		for i := range capture.StorageDependencies {
			if capture.StorageDependencies[i].SnapshotArtifactPath, err = h.path(capture.StorageDependencies[i].SnapshotArtifactPath); err != nil {
				return nil, err
			}
		}
	}
	if revert := j.SnapshotRevert; revert != nil && len(revert.ResultDomain) != 0 {
		if revert.ResultDomain, err = h.xml(revert.ResultDomain); err != nil {
			return nil, err
		}
	}
	return &j, nil
}

// recordJournalBytes settles a moved journal: each observation takes the new digest of the
// definition it observes, and each digest of a history item renamed holds its new one. A journal
// nothing moved keeps raw, its exact bytes.
func (h *snapshotRehomer) recordJournalBytes(j *managedJournal, raw []byte, renamed map[string]string) ([]byte, error) {
	for _, o := range journalRecordRefs(j).observations {
		if digest, ok := h.digests[o.DefinitionSHA256]; ok {
			o.DefinitionSHA256 = digest
		}
	}
	var digests []*string
	if revert := j.SnapshotRevert; revert != nil {
		digests = append(digests, &revert.TargetJournalSHA256, &revert.TargetNativeXMLSHA256, &revert.ObservedTargetNativeXMLSHA256)
	}
	if deletion := j.SnapshotDelete; deletion != nil {
		digests = append(digests, &deletion.TargetNativeXMLSHA256)
	}
	for _, digest := range digests {
		if to, ok := renamed[*digest]; ok {
			*digest = to
		}
	}
	var original managedJournal
	if json.Unmarshal(raw, &original) == nil && reflect.DeepEqual(original, *j) {
		return raw, nil
	}
	return json.Marshal(j)
}
