// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"hash/fnv"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// Host-to-host disk transfer. The destination host reserves exactly the files a transfer may
// write and hands out a bearer token; the source host streams each file to the destination's
// peer listener in chunks, resumable from the destination's own durable byte count, and the
// destination re-hashes what it wrote before it records a receipt. Both sides keep their state
// under <state dir>/disk-transfer/, so a Core restart on either side resumes the transfer.
// The Controller never carries the data.

const (
	diskTransferPath            = "/api/v1/disk-transfer/"
	diskTransferDefaultLifetime = 24 * time.Hour
	diskTransferMaxLifetime     = 72 * time.Hour
	// diskTransferMaxChunk bounds one PUT on the destination, whatever chunk size a sender uses.
	diskTransferMaxChunk = 64 << 20
	// diskTransferRateWindow is how far back the throughput looks; a transfer that has not
	// moved for diskTransferStall reports 0 bytes per second.
	diskTransferRateWindow = 10 * time.Second
	diskTransferStall      = 5 * time.Second
)

var (
	diskTransferIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,80}$`)
	diskTransferHexSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)

	errDiskTransferUnknown  = errors.New("no such disk transfer on this host")
	errDiskTransferChecksum = errors.New("the destination's checksum differs from the source's")
	errDiskTransferPin      = errors.New("the destination host's certificate is not the pinned one")
	// errDiskTransferImporting refuses to abort a reservation whose files an import may hold.
	errDiskTransferImporting = errors.New("an import of this transfer's files began on this host; they may be a VM's disks, so they are kept")
	// errDiskTransferGone refuses a renewal of a reservation this host no longer holds or ended.
	errDiskTransferGone = errors.New("this host no longer holds the reservation")
	// errDiskTransferExpired refuses a reservation whose caller deadline passed before it completed.
	errDiskTransferExpired = errors.New("the disk transfer reservation deadline has passed")

	// diskTransferChunk is how much of a file one PUT carries. Tests shrink it.
	diskTransferChunk int64 = 8 << 20
	// diskTransferChunkTimeout bounds one chunk request on either side.
	diskTransferChunkTimeout = 5 * time.Minute
	// diskTransferNow is the receiver's clock for reservation expiry.
	diskTransferNow = time.Now
	// diskTransferCreateDir makes a VM's directory on a repository. Tests replace it because
	// the real one insists on root-owned ancestors.
	diskTransferCreateDir = func(ctx context.Context, s *Store, storageID, dir string) (bool, error) {
		return vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).CreateDiskTransferDir(ctx, storageID, dir)
	}
	// diskTransferTakeVolume makes, or holds again, a logical volume of a reservation and
	// diskTransferRemoveOwned removes what a transfer owns. Tests replace them, because the real
	// ones drive lvm.
	diskTransferTakeVolume  = vmhost.TakeDiskTransferVolume
	diskTransferRemoveOwned = vmhost.RemoveOwned
	// diskTransferReserveSpace checks a repository has bytes free. Tests replace it to count charges.
	diskTransferReserveSpace = func(ctx context.Context, s *Store, storageID string, bytes uint64) error {
		return vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).ReserveDiskTransferSpace(ctx, storageID, bytes)
	}
	// diskTransferWrite saves a reservation record. Tests replace it to fail after the rename.
	diskTransferWrite = vmhost.AtomicWrite
	// diskTransferSyncDir makes a directory's entries durable. Tests replace it to see each sync.
	diskTransferSyncDir = syncBackupDirectory
)

type diskTransferFile struct {
	Index         int    `json:"index"`
	Source        string `json:"source"`                   // absolute path or block device on the sender
	Target        string `json:"target"`                   // absolute path or block device on the receiver
	Size          int64  `json:"size"`                     // bytes to copy (virtual size for block targets)
	Format        string `json:"format"`                   // qcow2 | raw
	BackingTarget string `json:"backing_target,omitempty"` // receiver-side backing file to rebase onto
	// VirtualBytes, for a target logical volume that does not exist yet, asks the receiver to create it
	// as a new VM disk's volume is: sized for a fully allocated qcow2 image of this virtual size, and
	// held exclusively by the receiver. Without it the volume must exist and be active.
	VirtualBytes int64 `json:"virtual_bytes,omitempty"`
}

type diskTransferReservation struct {
	TransferID string             `json:"transfer_id"`
	Files      []diskTransferFile `json:"files"`
	// Folders are VM folders the transfer needs beside its files' own: those of a live move's heads.
	// Kept are VM folders that already hold disks of the VM the move leaves in place: the transfer
	// writes beside them and never takes or removes them.
	Folders   []string  `json:"folders,omitempty"`
	Kept      []string  `json:"kept,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
	// Renew, never saved, refuses to make a reservation this host does not hold.
	Renew bool `json:"-"`
}

type diskTransferSendJob struct {
	TransferID string             `json:"transfer_id"`
	Endpoint   string             `json:"endpoint"`   // https://host:port of the receiver's peer listener
	PinSHA256  string             `json:"pin_sha256"` // receiver TLS leaf certificate SHA-256
	Token      string             `json:"token"`      // bearer token from the reservation
	Files      []diskTransferFile `json:"files"`
}

// diskTransferProgress is what either side reports. Retryable marks a failed sender job whose
// cause is transient, so starting it again may succeed.
type diskTransferProgress struct {
	State          string `json:"state"` // running | verifying | done | failed
	Bytes          int64  `json:"bytes"`
	Total          int64  `json:"total"`
	BytesPerSecond int64  `json:"bytes_per_second,omitempty"`
	Error          string `json:"error,omitempty"`
	Retryable      bool   `json:"retryable,omitempty"`
}

// diskTransferFileProgress is the wire answer for one file.
type diskTransferFileProgress struct {
	Received int64  `json:"received"`
	Size     int64  `json:"size"`
	Complete bool   `json:"complete"`
	SHA256   string `json:"sha256,omitempty"`
	Error    string `json:"error,omitempty"`
}

// Receiver state, under <state dir>/disk-transfer/<transfer>/: reservation.json, file-<i>.json
// (bytes received so far), receipt-<i>.json (verified) and stage/.
type diskTransferStored struct {
	Reservation diskTransferReservation `json:"reservation"`
	TokenSHA256 string                  `json:"token_sha256,omitempty"`
	// Owned is everything the transfer made with its own exclusive create, each with its identity:
	// VM folders, volumes, the partial file of each received file (which becomes the file), a live
	// move's heads and the firmware its import installed. Abort removes only these, and only while
	// their identity holds; a folder it found empty and took is not among them.
	Owned []vmhost.OwnedArtifact `json:"owned,omitempty"`
	// ImportAttempt names the import of what the transfer received that may hold its files as a VM's
	// disks (markDiskTransferImport): no abort removes them while it is set.
	ImportAttempt string `json:"import_attempt,omitempty"`
	// RetiredAttempts are the latest import attempts an undo named, newest last: a mark of one is
	// refused, so a delayed import-begun never replaces a later attempt's mark.
	RetiredAttempts []string `json:"retired_attempts,omitempty"`
}

// diskTransferRetiredAttempts bounds RetiredAttempts.
const diskTransferRetiredAttempts = 16

type diskTransferFileState struct {
	Received int64 `json:"received"`
	// Verified is the checksum the destination confirmed; once set the file is only waiting
	// to be finished and renamed.
	Verified string `json:"verified,omitempty"`
	Error    string `json:"error,omitempty"`
}

type diskTransferReceipt struct {
	Index  int       `json:"index"`
	SHA256 string    `json:"sha256"`
	Size   int64     `json:"size"`
	At     time.Time `json:"at"`
}

func diskTransferRoot(s *Store) string { return filepath.Join(s.dir, "disk-transfer") }

func diskTransferReceiverDir(s *Store, id string) string {
	return filepath.Join(diskTransferRoot(s), id)
}

// diskTransferStageDir is where a reservation may name small host-local files (firmware state)
// that belong to no repository.
func diskTransferStageDir(s *Store, id string) string {
	return filepath.Join(diskTransferReceiverDir(s, id), "stage")
}

func diskTransferSendPath(s *Store, id string) string {
	return filepath.Join(diskTransferRoot(s), "send-"+id+".json")
}

func diskTransferBlock(path string) bool { return strings.HasPrefix(path, "/dev/") }

func readDiskTransferJSON(path string, v any) (bool, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal(b, v)
}

func writeDiskTransferJSON(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return diskTransferWrite(path, b, 0600)
}

func diskTransferKey(s *Store, id string) string { return s.dir + "\x00" + id }

var diskTransferLocks [64]sync.Mutex

// diskTransferLockFor serializes every change to one transfer's receiver state. A transfer always
// gets the same lock, chosen by a hash of its key, so a waiter from before a finish or abort still
// excludes everyone after. No caller holds two transfers' locks, so transfers sharing one only wait.
func diskTransferLockFor(s *Store, id string) *sync.Mutex {
	h := fnv.New32a()
	h.Write([]byte(diskTransferKey(s, id)))
	return &diskTransferLocks[h.Sum32()%uint32(len(diskTransferLocks))]
}

// diskTransferVerifying holds the cancel of each receiver verification in progress, so an
// abort does not wait for a long re-hash.
var diskTransferVerifying sync.Map

// checkDiskTransferFileList checks a file list. The sender's job names the Source it reads; the
// receiver's reservation never needs it, so only the sender's list requires one.
func checkDiskTransferFileList(files []diskTransferFile, sender bool) error {
	if len(files) == 0 && sender {
		return errors.New("a disk transfer needs at least one file")
	}
	targets := map[string]bool{}
	for i, f := range files {
		switch {
		case f.Index != i:
			return errors.New("disk transfer files must be numbered 0, 1, 2 in order")
		case f.Size <= 0:
			return fmt.Errorf("disk transfer file %d has no size", i)
		case f.Format != "qcow2" && f.Format != "raw":
			return fmt.Errorf("disk transfer file %d is not qcow2 or raw", i)
		case !filepath.IsAbs(f.Target) || sender && !filepath.IsAbs(f.Source):
			return fmt.Errorf("disk transfer file %d needs an absolute target, and an absolute source for the sender", i)
		case f.BackingTarget != "" && (f.Format != "qcow2" || !filepath.IsAbs(f.BackingTarget)):
			return fmt.Errorf("disk transfer file %d names a backing file that cannot apply", i)
		case f.VirtualBytes < 0 || f.VirtualBytes > 0 && (f.Format != "qcow2" || !diskTransferBlock(f.Target)):
			return fmt.Errorf("disk transfer file %d asks for a volume that cannot apply", i)
		case targets[f.Target]:
			return fmt.Errorf("disk transfer file %d repeats target %s", i, f.Target)
		}
		targets[f.Target] = true
	}
	return nil
}

func loadDiskTransferReservation(s *Store, id string) (diskTransferStored, error) {
	var rec diskTransferStored
	found, err := readDiskTransferJSON(filepath.Join(diskTransferReceiverDir(s, id), "reservation.json"), &rec)
	if err == nil && !found {
		err = errDiskTransferUnknown
	}
	return rec, err
}

func diskTransferStatePath(s *Store, id string, index int) string {
	return filepath.Join(diskTransferReceiverDir(s, id), fmt.Sprintf("file-%d.json", index))
}

func diskTransferReceiptPath(s *Store, id string, index int) string {
	return filepath.Join(diskTransferReceiverDir(s, id), fmt.Sprintf("receipt-%d.json", index))
}

func diskTransferFileProgressOf(s *Store, id string, f diskTransferFile) (diskTransferFileProgress, error) {
	var receipt diskTransferReceipt
	if found, err := readDiskTransferJSON(diskTransferReceiptPath(s, id, f.Index), &receipt); err != nil {
		return diskTransferFileProgress{}, err
	} else if found {
		return diskTransferFileProgress{Received: f.Size, Size: f.Size, Complete: true, SHA256: receipt.SHA256}, nil
	}
	var state diskTransferFileState
	if _, err := readDiskTransferJSON(diskTransferStatePath(s, id, f.Index), &state); err != nil {
		return diskTransferFileProgress{}, err
	}
	return diskTransferFileProgress{Received: state.Received, Size: f.Size, Error: state.Error}, nil
}

// diskTransferStarted reports whether any byte of the reservation has arrived.
func diskTransferStarted(s *Store, rec diskTransferStored) (bool, error) {
	for _, f := range rec.Reservation.Files {
		p, err := diskTransferFileProgressOf(s, rec.Reservation.TransferID, f)
		if err != nil || p.Received > 0 || p.Complete {
			return true, err
		}
	}
	return false, nil
}

// checkDiskTransferTargets validates every target, backing file and folder against this host's own
// storage registrations. It returns the repository of each target (none for a staged file) and of
// each VM folder the transfer needs.
func checkDiskTransferTargets(s *Store, r diskTransferReservation, registrations []protocol.StorageRegistration) (repositories, dirs map[string]string, err error) {
	stage := diskTransferStageDir(s, r.TransferID)
	repositories, dirs = map[string]string{}, map[string]string{}
	for _, f := range r.Files {
		if strings.HasPrefix(f.Target, stage+"/") {
			if filepath.Dir(f.Target) != stage || filepath.Clean(f.Target) != f.Target || f.Format != "raw" || f.BackingTarget != "" || strings.HasSuffix(f.Target, ".part") {
				return nil, nil, fmt.Errorf("staged file %s must be a raw file directly in the staging directory", f.Target)
			}
			continue
		}
		newVolume := f.VirtualBytes > 0
		var repository protocol.StorageRegistration
		if newVolume {
			repository, err = vmhost.DiskTransferNewVolumeAllowed(registrations, f.Target)
		} else {
			repository, err = vmhost.DiskTransferTargetAllowed(registrations, f.Target)
		}
		if err != nil {
			return nil, nil, err
		}
		if f.BackingTarget != "" {
			// A backing volume the same reservation makes does not exist yet.
			if slices.ContainsFunc(r.Files, func(other diskTransferFile) bool { return other.Target == f.BackingTarget && other.VirtualBytes > 0 }) {
				_, err = vmhost.DiskTransferNewVolumeAllowed(registrations, f.BackingTarget)
			} else {
				_, err = vmhost.DiskTransferTargetAllowed(registrations, f.BackingTarget)
			}
			if err != nil {
				return nil, nil, err
			}
		}
		repositories[f.Target] = repository.ID
		if !diskTransferBlock(f.Target) {
			dirs[filepath.Dir(f.Target)] = repository.ID
		}
	}
	for _, dir := range r.Folders {
		repository, err := vmhost.DiskTransferTargetAllowed(registrations, filepath.Join(dir, "disk-0.qcow2"))
		if err != nil {
			return nil, nil, err
		}
		dirs[dir] = repository.ID
	}
	for _, dir := range r.Kept {
		delete(dirs, dir)
	}
	return repositories, dirs, nil
}

// diskTransferSpace is the room files take on each repository: a new volume's virtual size, a
// file's size.
func diskTransferSpace(files []diskTransferFile, repositories map[string]string) map[string]uint64 {
	space := map[string]uint64{}
	for _, f := range files {
		switch id := repositories[f.Target]; {
		case id == "":
		case f.VirtualBytes > 0:
			space[id] += uint64(f.VirtualBytes)
		case !diskTransferBlock(f.Target):
			space[id] += uint64(f.Size)
		}
	}
	return space
}

// diskTransferAppended checks that files only extends recorded, as reserving a transfer again may:
// each recorded entry keeps its target, format, backing file and volume size, and changes its size
// only while no byte has arrived; new entries may follow. It returns what is still to be charged:
// the new entries and the growth of resized ones.
func diskTransferAppended(id string, recorded, files []diskTransferFile, started bool) ([]diskTransferFile, error) {
	if len(files) < len(recorded) {
		return nil, errors.New("disk transfer " + id + " cannot drop files; abort it and reserve again")
	}
	var charge []diskTransferFile
	for i, old := range recorded {
		f, same := files[i], files[i]
		if same.Size = old.Size; same != old {
			return nil, fmt.Errorf("disk transfer %s cannot change file %d; abort it and reserve again", id, i)
		}
		if f.Size != old.Size && started {
			return nil, errors.New("disk transfer " + id + " has already received data, so its files cannot change")
		}
		if f.Size > old.Size {
			f.Size, f.VirtualBytes = f.Size-old.Size, 0
			charge = append(charge, f)
		}
	}
	return append(charge, files[len(recorded):]...), nil
}

// diskTransferAcquisition records what the transfer makes in its reservation record rec, which the
// caller read while holding the transfer's lock.
func diskTransferAcquisition(s *Store, rec *diskTransferStored) vmhost.Acquisition {
	record := filepath.Join(diskTransferReceiverDir(s, rec.Reservation.TransferID), "reservation.json")
	return vmhost.Acquisition{Owned: &rec.Owned, Save: func() error { return writeDiskTransferJSON(record, *rec) }}
}

// withDiskTransferAcquisition runs install under the transfer's lock with an acquisition that
// records what it makes in the reservation of transfer id.
func withDiskTransferAcquisition(s *Store, id string, install func(vmhost.Acquisition) error) error {
	lock := diskTransferLockFor(s, id)
	lock.Lock()
	defer lock.Unlock()
	rec, err := loadDiskTransferReservation(s, id)
	if err != nil {
		return errors.New("the transfer's reservation is not on this host: " + err.Error())
	}
	return install(diskTransferAcquisition(s, &rec))
}

// createDiskTransferReservation reserves the files of one transfer on this host and returns the
// bearer token the sender must present. Only the token's SHA-256 is kept, so a lost token is
// replaced by calling this again; that also renews an expired reservation. The file list may only
// grow (diskTransferAppended). Everything the reservation makes is recorded, with its identity,
// before anything depends on it, while the record keeps its published list and token; the new list
// is published with the new token only once all of it is prepared, and a retry resumes what an
// earlier attempt prepared. A reservation no sender holds a token for that fails is undone by abort;
// one reserved again keeps what it owns.
func createDiskTransferReservation(s *Store, r diskTransferReservation) (_ string, err error) {
	if !diskTransferIDPattern.MatchString(r.TransferID) {
		return "", errors.New("the disk transfer ID is invalid")
	}
	now := diskTransferNow()
	if r.ExpiresAt.IsZero() {
		r.ExpiresAt = now.Add(diskTransferDefaultLifetime)
	}
	if !r.ExpiresAt.After(now) || r.ExpiresAt.After(now.Add(diskTransferMaxLifetime)) {
		return "", errors.New("a disk transfer reservation must expire within the next 72 hours")
	}
	r.ExpiresAt = r.ExpiresAt.UTC()
	if err := checkDiskTransferFileList(r.Files, false); err != nil {
		return "", err
	}
	lock := diskTransferLockFor(s, r.TransferID)
	lock.Lock()
	defer lock.Unlock()
	if !r.ExpiresAt.After(diskTransferNow()) {
		return "", errDiskTransferExpired
	}

	// A transfer that finished or was aborted here is never reserved again: a delayed request
	// would make a reservation no owner ends. This holds whatever the storage's state.
	if _, err := os.Lstat(diskTransferEndedPath(s, r.TransferID)); err == nil {
		return "", fmt.Errorf("disk transfer %s has already ended on this host: %w", r.TransferID, errDiskTransferGone)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	existing, err := loadDiskTransferReservation(s, r.TransferID)
	if err != nil && !errors.Is(err, errDiskTransferUnknown) {
		return "", err
	}
	fresh := existing.TokenSHA256 == ""
	if fresh && r.Renew {
		return "", fmt.Errorf("disk transfer %s is not reserved on this host: %w", r.TransferID, errDiskTransferGone)
	}
	registrations, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		return "", errors.New("this host's storage records are unavailable")
	}
	repositories, dirs, err := checkDiskTransferTargets(s, r, registrations)
	if err != nil {
		return "", err
	}
	existing.Reservation.TransferID = r.TransferID
	stored := existing
	acquire := diskTransferAcquisition(s, &stored)
	charge := r.Files
	if !fresh {
		started, err := diskTransferStarted(s, existing)
		if err != nil {
			return "", err
		}
		if charge, err = diskTransferAppended(r.TransferID, existing.Reservation.Files, r.Files, started); err != nil {
			return "", err
		}
		// The folders the recorded files and folders need were taken by the reservation's first call.
		for _, f := range existing.Reservation.Files {
			delete(dirs, filepath.Dir(f.Target))
		}
		for _, dir := range existing.Reservation.Folders {
			delete(dirs, dir)
		}
	}
	// A new file must not be there yet, also in a folder the move keeps: the finished file is
	// published only where nothing is.
	for _, f := range r.Files[len(existing.Reservation.Files):] {
		if _, err := os.Lstat(f.Target); !diskTransferBlock(f.Target) && !errors.Is(err, os.ErrNotExist) {
			return "", errors.Join(errors.New("file "+f.Target+" already exists on the target storage; remove it in Files and try again"), err)
		}
	}
	defer func() {
		if err != nil && fresh {
			_ = abortDiskTransferReceiveLocked(s, r.TransferID)
		}
	}()
	ctx := context.Background()
	// A volume an earlier attempt made already takes its room. The clone keeps r.Files, which is
	// published below, intact.
	charge = slices.DeleteFunc(slices.Clone(charge), func(f diskTransferFile) bool {
		_, made := acquire.Recorded(f.Target)
		return f.VirtualBytes > 0 && made
	})
	for storageID, bytes := range diskTransferSpace(charge, repositories) {
		if err = diskTransferReserveSpace(ctx, s, storageID, bytes); err != nil {
			return "", err
		}
	}
	if !r.ExpiresAt.After(diskTransferNow()) {
		err = errDiskTransferExpired
		return "", err
	}
	if err = mkdirDiskTransferState(s, diskTransferStageDir(s, r.TransferID)); err != nil {
		return "", err
	}
	if err = acquire.Save(); err != nil {
		return "", err
	}
	for dir, storageID := range dirs {
		if _, made := acquire.Recorded(dir); made {
			continue
		}
		var made bool
		if made, err = diskTransferCreateDir(ctx, s, storageID, dir); err != nil {
			return "", err
		}
		if made {
			_, err = acquire.Record(ctx, dir, false)
		} else {
			// A folder found there is used only while it holds nothing, and is never this transfer's.
			var entries []os.DirEntry
			if entries, err = os.ReadDir(dir); err == nil && len(entries) > 0 {
				err = errors.New("folder " + dir + " already exists on the target storage and holds other files; remove it in Files and try again")
			}
		}
		if err != nil {
			return "", err
		}
	}
	for _, f := range r.Files {
		if f.VirtualBytes > 0 {
			if err = diskTransferTakeVolume(ctx, acquire, f.Target, uint64(f.VirtualBytes)); err != nil {
				return "", err
			}
		}
	}
	if !r.ExpiresAt.After(diskTransferNow()) {
		err = errDiskTransferExpired
		return "", err
	}
	raw := make([]byte, 32)
	if _, err = rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	stored.Reservation, stored.TokenSHA256 = r, hex.EncodeToString(sum[:])
	if err = acquire.Save(); err != nil && !fresh {
		// The rename may have published the new token, or not: the record keeps everything the
		// transfer owns either way, and the master reserves again for a token it holds.
		return "", fmt.Errorf("%w: the reservation may be saved: %v", errClusterVMMigrateRetry, err)
	}
	if err != nil {
		return "", err
	}
	return token, nil
}

// mkdirDiskTransferState makes dir and any missing parents below this host's state directory and
// syncs the parent of each level, also when another request made it first without a sync, so a
// reservation acknowledged survives a power loss.
func mkdirDiskTransferState(s *Store, dir string) error {
	if !strings.HasPrefix(dir, s.dir+"/") {
		return nil
	}
	if err := mkdirDiskTransferState(s, filepath.Dir(dir)); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0700); errors.Is(err, os.ErrExist) {
		if info, statErr := os.Lstat(dir); statErr != nil || !info.IsDir() {
			return errors.Join(err, statErr)
		}
	} else if err != nil {
		return err
	}
	return diskTransferSyncDir(filepath.Dir(dir))
}

// diskTransferEndedPath marks transfer id as finished or aborted on this host.
func diskTransferEndedPath(s *Store, id string) string {
	return filepath.Join(diskTransferRoot(s), id+".ended")
}

// endDiskTransfer removes the receiver state of transfer id, leaving the mark that refuses a later
// reservation of it, and makes both durable. A mark outlives any reservation request already sent,
// which expires within diskTransferMaxLifetime, and is then forgotten.
func endDiskTransfer(s *Store, id string) error {
	root := diskTransferRoot(s)
	if err := mkdirDiskTransferState(s, root); err != nil {
		return err
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if info, infoErr := entry.Info(); strings.HasSuffix(entry.Name(), ".ended") && infoErr == nil && diskTransferNow().Sub(info.ModTime()) > diskTransferMaxLifetime {
			_ = os.Remove(filepath.Join(root, entry.Name()))
		}
	}
	if err = os.WriteFile(diskTransferEndedPath(s, id), nil, 0600); err != nil {
		return err
	}
	if err = os.RemoveAll(diskTransferReceiverDir(s, id)); err != nil {
		return err
	}
	return diskTransferSyncDir(root)
}

// diskTransferReceiveStatus reports the destination's durable progress on a reservation.
func diskTransferReceiveStatus(s *Store, id string) (diskTransferProgress, error) {
	lock := diskTransferLockFor(s, id)
	lock.Lock()
	defer lock.Unlock()
	rec, err := loadDiskTransferReservation(s, id)
	if err != nil {
		return diskTransferProgress{}, err
	}
	p := diskTransferProgress{State: "running"}
	complete := 0
	for _, f := range rec.Reservation.Files {
		fp, err := diskTransferFileProgressOf(s, id, f)
		if err != nil {
			return diskTransferProgress{}, err
		}
		p.Total += f.Size
		p.Bytes += fp.Received
		if fp.Complete {
			if err := checkDiskTransferPublishedTarget(context.Background(), rec, f); err != nil {
				return diskTransferProgress{}, err
			}
			complete++
		} else if fp.Error != "" && p.Error == "" {
			p.Error = fp.Error
		}
	}
	switch {
	case complete == len(rec.Reservation.Files):
		p.State, p.Error = "done", ""
	case p.Error != "":
		p.State = "failed"
	case !diskTransferNow().Before(rec.Reservation.ExpiresAt):
		p.State, p.Error = "failed", "The destination stopped waiting before the copy finished."
	}
	return p, nil
}

// diskTransferReceipts returns the verified SHA-256 of every file the destination has received
// whose published target still holds its recorded identity.
func diskTransferReceipts(s *Store, id string) (map[int]string, error) {
	lock := diskTransferLockFor(s, id)
	lock.Lock()
	defer lock.Unlock()
	rec, err := loadDiskTransferReservation(s, id)
	if err != nil {
		return nil, err
	}
	out := map[int]string{}
	for _, f := range rec.Reservation.Files {
		var receipt diskTransferReceipt
		found, err := readDiskTransferJSON(diskTransferReceiptPath(s, id, f.Index), &receipt)
		if err != nil {
			return nil, err
		}
		if found {
			if err = checkDiskTransferPublishedTarget(context.Background(), rec, f); err != nil {
				return nil, err
			}
			out[f.Index] = receipt.SHA256
		}
	}
	return out, nil
}

// checkDiskTransferPublishedTarget verifies that a completed non-block target file still exists
// with the device and inode recorded when its partial file was created.
func checkDiskTransferPublishedTarget(ctx context.Context, rec diskTransferStored, f diskTransferFile) error {
	if diskTransferBlock(f.Target) {
		return nil
	}
	part, recorded := (vmhost.Acquisition{Owned: &rec.Owned}).Recorded(f.Target + ".part")
	if !recorded {
		return errors.New("the transfer has no record of the partial file of " + f.Target)
	}
	renamed := part
	renamed.Path = f.Target
	if holds, err := renamed.Holds(ctx); err != nil || !holds {
		return errors.Join(errors.New(f.Target+" is not the file this transfer received; inspect it on the host"), err)
	}
	return nil
}

// finishDiskTransfer forgets a reservation once the move has adopted its files, which stay with
// the VM. It is safe to call twice.
func finishDiskTransfer(s *Store, id string) error {
	if !diskTransferIDPattern.MatchString(id) {
		return errors.New("the disk transfer ID is invalid")
	}
	lock := diskTransferLockFor(s, id)
	lock.Lock()
	defer lock.Unlock()
	return endDiskTransfer(s, id)
}

// abortDiskTransfer ends a transfer on this host, whichever side it is: the sender's job is
// cancelled and forgotten; the receiver removes what its reservation owns, then the reservation.
// Nothing present is not an error.
func abortDiskTransfer(ctx context.Context, s *Store, id string) error {
	if !diskTransferIDPattern.MatchString(id) {
		return errors.New("the disk transfer ID is invalid")
	}
	if err := abortDiskTransferSend(ctx, s, id); err != nil {
		return err
	}
	return abortDiskTransferReceive(s, id)
}

// abortDiskTransferSend cancels the sender and answers once it exited, or with an error when ctx
// ends first. The sender stays registered until it exits and removes its own record then, so a
// repeated abort waits for the same exit and no start is admitted beside it. With no sender, the
// abort registers one that only removes the record, outside the registry lock.
func abortDiskTransferSend(ctx context.Context, s *Store, id string) error {
	diskTransferSenders.Lock()
	key := diskTransferKey(s, id)
	d := diskTransferSenders.m[key]
	if d == nil {
		d = &diskTransferSender{job: diskTransferSendJob{TransferID: id}, cancel: func() {}, done: make(chan struct{}), progress: diskTransferProgress{State: "running"}}
		diskTransferSenders.m[key] = d
		go d.exit(s, func(bool) { diskTransferSettle(d, s, true, nil) })
	}
	d.aborted = true
	d.cancel()
	diskTransferSenders.Unlock()
	select {
	case <-d.done:
		return d.removeErr
	case <-ctx.Done():
		return errors.New("the sender of disk transfer " + id + " has not stopped yet; ask again")
	}
}

func abortDiskTransferReceive(s *Store, id string) error {
	if cancel, ok := diskTransferVerifying.Load(diskTransferKey(s, id)); ok {
		cancel.(context.CancelFunc)()
	}
	lock := diskTransferLockFor(s, id)
	lock.Lock()
	defer lock.Unlock()
	if rec, err := loadDiskTransferReservation(s, id); err == nil && rec.ImportAttempt != "" {
		return errDiskTransferImporting
	}
	if err := removeDiskTransferOwned(s, id); err != nil {
		return err
	}
	return endDiskTransfer(s, id)
}

// abortExpiredDiskTransfer is the receiver's abort when its owner expires a reservation: it aborts
// only once the reservation has expired here, or when there is none. A reservation still valid,
// which a renewal may have extended, is kept and its deadline returned with the refusal.
func abortExpiredDiskTransfer(s *Store, id string) (time.Time, error) {
	if !diskTransferIDPattern.MatchString(id) {
		return time.Time{}, errors.New("the disk transfer ID is invalid")
	}
	lock := diskTransferLockFor(s, id)
	lock.Lock()
	defer lock.Unlock()
	rec, err := loadDiskTransferReservation(s, id)
	switch {
	case err == nil && rec.ImportAttempt != "":
		return time.Time{}, errDiskTransferImporting
	case err == nil && diskTransferNow().Before(rec.Reservation.ExpiresAt):
		return rec.Reservation.ExpiresAt, errors.New("the reservation of disk transfer " + id + " is valid on this host until " + rec.Reservation.ExpiresAt.Format(time.RFC3339))
	case err != nil && !errors.Is(err, errDiskTransferUnknown):
		return time.Time{}, err
	}
	if err = removeDiskTransferOwned(s, id); err != nil {
		return time.Time{}, err
	}
	return time.Time{}, endDiskTransfer(s, id)
}

// markDiskTransferImport records, under the transfer's lock, that import attempt of what transfer id
// received began on this host (begun) or was undone. While one is recorded no abort removes the
// reservation's files: an imported VM may use them, whatever a master that lost track of the
// import asks. A later attempt replaces the mark, and only the attempt recorded clears it: an undo
// naming another attempt is refused, so an earlier master's undo never clears a later master's
// import and keeps its own fence. An attempt an undo named is retired, and marking it is refused,
// so a delayed import-begun never replaces a later attempt's mark. Marking needs the reservation;
// clearing one that is gone does nothing.
func markDiskTransferImport(s *Store, id, attempt string, begun bool) error {
	if !diskTransferIDPattern.MatchString(id) || !diskTransferIDPattern.MatchString(attempt) {
		return errors.New("the disk transfer ID or import attempt is invalid")
	}
	lock := diskTransferLockFor(s, id)
	lock.Lock()
	defer lock.Unlock()
	rec, err := loadDiskTransferReservation(s, id)
	switch {
	case errors.Is(err, errDiskTransferUnknown) && !begun:
		return nil
	case err != nil:
		return err
	case begun && slices.Contains(rec.RetiredAttempts, attempt):
		return fmt.Errorf("import attempt %s of disk transfer %s was undone on this host", attempt, id)
	case begun && rec.ImportAttempt == attempt:
		return nil
	case begun:
		rec.ImportAttempt = attempt
		return diskTransferAcquisition(s, &rec).Save()
	}
	var refused error
	if rec.ImportAttempt == attempt {
		rec.ImportAttempt = ""
	} else if rec.ImportAttempt != "" {
		refused = fmt.Errorf("another import attempt of disk transfer %s is marked on this host: %w", id, errDiskTransferImporting)
	}
	if !slices.Contains(rec.RetiredAttempts, attempt) {
		rec.RetiredAttempts = append(rec.RetiredAttempts, attempt)
		rec.RetiredAttempts = rec.RetiredAttempts[max(0, len(rec.RetiredAttempts)-diskTransferRetiredAttempts):]
	}
	if err = diskTransferAcquisition(s, &rec).Save(); err != nil {
		return err
	}
	return refused
}

// abortDiskTransferReceiveLocked undoes a first reservation that failed: what it owns goes, and the
// transfer may be reserved again. The caller holds the transfer's lock.
func abortDiskTransferReceiveLocked(s *Store, id string) error {
	if err := removeDiskTransferOwned(s, id); err != nil {
		return err
	}
	return os.RemoveAll(diskTransferReceiverDir(s, id))
}

// removeDiskTransferOwned removes, newest first, every artifact the reservation owns that still has
// its recorded identity (a folder once empty), then syncs each affected existing parent repository
// directory before the caller deletes the reservation. Anything else, even under a name the
// transfer used, is left. The caller holds the transfer's lock.
func removeDiskTransferOwned(s *Store, id string) error {
	rec, err := loadDiskTransferReservation(s, id)
	if err != nil && !errors.Is(err, errDiskTransferUnknown) {
		return err
	}
	stage := diskTransferStageDir(s, id)
	var errs []error
	var syncDirs []string
	recordSyncDir := func(path string) {
		if diskTransferBlock(path) {
			return
		}
		dir := filepath.Dir(path)
		if dir == stage || slices.Contains(syncDirs, dir) {
			return
		}
		syncDirs = append(syncDirs, dir)
	}
	for _, owned := range slices.Backward(rec.Owned) {
		errs = append(errs, diskTransferRemoveOwned(context.Background(), owned))
		recordSyncDir(owned.Path)
		// A received file keeps its partial file's identity under its own name.
		if target, part := strings.CutSuffix(owned.Path, ".part"); part {
			owned.Path = target
			errs = append(errs, diskTransferRemoveOwned(context.Background(), owned))
			recordSyncDir(owned.Path)
		}
	}
	for _, dir := range syncDirs {
		if _, statErr := os.Lstat(dir); errors.Is(statErr, os.ErrNotExist) {
			continue
		}
		if syncErr := diskTransferSyncDir(dir); syncErr != nil && !errors.Is(syncErr, os.ErrNotExist) {
			errs = append(errs, syncErr)
		}
	}
	return errors.Join(errs...)
}

// DiskTransferHandler serves the data plane on the peer listener. It authenticates only by the
// reservation's bearer token; a request for a transfer without a reservation, with a wrong
// token or past the expiry gets the same refusal.
func DiskTransferHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, index, complete, ok := parseDiskTransferPath(r.URL.Path)
		if !ok {
			http.NotFound(w, r)
			return
		}
		rec, err := loadDiskTransferReservation(s, id)
		if err != nil || !diskTransferAuthorized(rec, r.Header.Get("Authorization")) || !diskTransferNow().Before(rec.Reservation.ExpiresAt) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if index >= len(rec.Reservation.Files) {
			http.NotFound(w, r)
			return
		}
		f := rec.Reservation.Files[index]
		switch {
		case complete && r.Method == http.MethodPost:
			completeDiskTransferRequest(s, w, r, rec, f)
		case !complete && r.Method == http.MethodPut:
			putDiskTransferChunk(s, w, r, rec, f)
		case !complete && r.Method == http.MethodGet:
			lock := diskTransferLockFor(s, id)
			lock.Lock()
			cur, curFile, curErr := currentDiskTransfer(s, rec, f.Index)
			if curErr != nil {
				lock.Unlock()
				writeDiskTransferResponse(w, http.StatusConflict, diskTransferFileProgress{Size: f.Size, Error: curErr.Error()})
				return
			}
			p, err := diskTransferFileProgressOf(s, id, curFile)
			if err == nil && p.Complete {
				if idErr := checkDiskTransferPublishedTarget(r.Context(), cur, curFile); idErr != nil {
					lock.Unlock()
					writeDiskTransferResponse(w, http.StatusPreconditionFailed, diskTransferFileProgress{Size: curFile.Size, Error: idErr.Error()})
					return
				}
			}
			lock.Unlock()
			if err != nil {
				p.Error = "The destination host could not read the copy's progress."
				writeDiskTransferResponse(w, http.StatusInternalServerError, p)
				return
			}
			writeDiskTransferResponse(w, http.StatusOK, p)
		default:
			w.Header().Set("Allow", "GET, PUT, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
}

func parseDiskTransferPath(path string) (id string, index int, complete, ok bool) {
	rest, found := strings.CutPrefix(path, diskTransferPath)
	if !found {
		return "", 0, false, false
	}
	parts := strings.Split(rest, "/")
	if len(parts) == 3 && parts[2] == "complete" {
		complete, parts = true, parts[:2]
	}
	if len(parts) != 2 || !diskTransferIDPattern.MatchString(parts[0]) {
		return "", 0, false, false
	}
	n, err := strconv.Atoi(parts[1])
	if err != nil || n < 0 || strconv.Itoa(n) != parts[1] {
		return "", 0, false, false
	}
	return parts[0], n, complete, true
}

func diskTransferAuthorized(rec diskTransferStored, header string) bool {
	token, ok := strings.CutPrefix(header, "Bearer ")
	if !ok {
		return false
	}
	sum := sha256.Sum256([]byte(token))
	want, err := hex.DecodeString(rec.TokenSHA256)
	return err == nil && subtle.ConstantTimeCompare(sum[:], want) == 1
}

func writeDiskTransferResponse(w http.ResponseWriter, status int, p diskTransferFileProgress) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(p)
}

// extendDiskTransferDeadlines lets one request outlive the peer server's own read and write
// timeouts, which suit small control calls, not multi-gigabyte files.
func extendDiskTransferDeadlines(w http.ResponseWriter, d time.Duration) {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(d))
	_ = rc.SetWriteDeadline(time.Now().Add(d))
}

func putDiskTransferChunk(s *Store, w http.ResponseWriter, r *http.Request, rec diskTransferStored, f diskTransferFile) {
	id := rec.Reservation.TransferID
	fail := func(status int, p diskTransferFileProgress, message string) {
		p.Error = message
		writeDiskTransferResponse(w, status, p)
	}
	offset, err := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
	n := r.ContentLength
	if err != nil || offset < 0 || n <= 0 || n > diskTransferMaxChunk || offset+n > f.Size {
		fail(http.StatusBadRequest, diskTransferFileProgress{Size: f.Size}, "the chunk lies outside the file")
		return
	}
	extendDiskTransferDeadlines(w, diskTransferChunkTimeout)
	chunk := make([]byte, n)
	if _, err = io.ReadFull(r.Body, chunk); err != nil {
		fail(http.StatusBadRequest, diskTransferFileProgress{Size: f.Size}, "the chunk was not received whole")
		return
	}
	lock := diskTransferLockFor(s, id)
	lock.Lock()
	defer lock.Unlock()
	if rec, f, err = currentDiskTransfer(s, rec, f.Index); err != nil || offset+n > f.Size {
		fail(http.StatusConflict, diskTransferFileProgress{Size: f.Size}, "the reservation changed during the request")
		return
	}
	p, err := diskTransferFileProgressOf(s, id, f)
	if err != nil {
		fail(http.StatusInternalServerError, p, "The destination host could not read the copy's progress.")
		return
	}
	if p.Complete || p.Received != offset {
		fail(http.StatusConflict, p, "the chunk does not continue the bytes the destination holds")
		return
	}
	if !diskTransferBlock(f.Target) {
		// The partial file is made exclusively by the first chunk and recorded before it is written.
		part := f.Target + ".part"
		if _, err = diskTransferAcquisition(s, &rec).Take(r.Context(), part, func() error {
			if offset != 0 {
				return errors.New("the partial file is missing")
			}
			if err := vmhost.CreateEmptyFile(part); err != nil {
				return err
			}
			// Bytes are synced per chunk; the new entry must be too, or a power loss leaves the next
			// chunk with no partial file to continue.
			return diskTransferSyncDir(filepath.Dir(part))
		}); err != nil {
			fail(http.StatusPreconditionFailed, p, err.Error())
			return
		}
	}
	if err = writeDiskTransferChunk(f, offset, chunk); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, syscall.ENOSPC) {
			status = http.StatusInsufficientStorage
		}
		fail(status, p, "the destination host cannot write the file: "+err.Error())
		return
	}
	p.Received = offset + n
	p.Error = ""
	if err = writeDiskTransferJSON(diskTransferStatePath(s, id, f.Index), diskTransferFileState{Received: p.Received}); err != nil {
		fail(http.StatusInternalServerError, p, "the destination host cannot record its progress")
		return
	}
	slideDiskTransferExpiry(s, rec)
	writeDiskTransferResponse(w, http.StatusOK, p)
}

// currentDiskTransfer reloads, under the transfer's lock, the reservation a request was authorized
// by: it must still carry the same token, be unexpired and list file index, which it returns.
func currentDiskTransfer(s *Store, seen diskTransferStored, index int) (diskTransferStored, diskTransferFile, error) {
	cur, err := loadDiskTransferReservation(s, seen.Reservation.TransferID)
	if err == nil && (cur.TokenSHA256 != seen.TokenSHA256 || !diskTransferNow().Before(cur.Reservation.ExpiresAt) || index >= len(cur.Reservation.Files)) {
		err = errors.New("the reservation changed during the request")
	}
	if err != nil {
		return cur, diskTransferFile{}, err
	}
	return cur, cur.Reservation.Files[index], nil
}

// slideDiskTransferExpiry keeps a reservation alive while bytes keep arriving, so a copy longer
// than one lifetime is not cut off; one that stops receiving still expires. The caller holds the
// transfer's lock. A failure to record the later expiry only leaves the old one in force: the
// sender then retries with a renewed reservation.
func slideDiskTransferExpiry(s *Store, seen diskTransferStored) {
	now := diskTransferNow()
	cur, err := loadDiskTransferReservation(s, seen.Reservation.TransferID)
	if err != nil || cur.TokenSHA256 != seen.TokenSHA256 || cur.Reservation.ExpiresAt.Sub(now) > diskTransferDefaultLifetime/2 {
		return
	}
	cur.Reservation.ExpiresAt = now.Add(diskTransferDefaultLifetime).UTC()
	_ = diskTransferAcquisition(s, &cur).Save()
}

// openDiskTransferData opens where a file's bytes go: the .part file beside its target, or the
// reserved volume itself.
func openDiskTransferData(f diskTransferFile, write bool) (*os.File, error) {
	if diskTransferBlock(f.Target) {
		file, err := vmhost.DiskTransferOpenBlock(f.Target, write)
		if err != nil {
			return nil, err
		}
		end, err := file.Seek(0, io.SeekEnd)
		if err != nil || end < f.Size {
			file.Close()
			return nil, errors.New("the destination volume is smaller than the data sent to it")
		}
		return file, nil
	}
	flag := os.O_RDONLY
	if write {
		flag = os.O_RDWR
	}
	return os.OpenFile(f.Target+".part", flag|syscall.O_NOFOLLOW, 0)
}

func writeDiskTransferChunk(f diskTransferFile, offset int64, chunk []byte) error {
	file, err := openDiskTransferData(f, true)
	if err != nil {
		return err
	}
	if _, err = file.WriteAt(chunk, offset); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	return err
}

// diskTransferVerifyTimeout is how long the destination may take to re-read a file of size bytes.
func diskTransferVerifyTimeout(size int64) time.Duration {
	return 10*time.Minute + time.Duration(size/(20<<20))*time.Second
}

func completeDiskTransferRequest(s *Store, w http.ResponseWriter, r *http.Request, rec diskTransferStored, f diskTransferFile) {
	var body struct {
		SHA256 string `json:"sha256"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body) != nil || !diskTransferHexSHA256.MatchString(body.SHA256) {
		writeDiskTransferResponse(w, http.StatusBadRequest, diskTransferFileProgress{Size: f.Size, Error: "the request needs the file's SHA-256"})
		return
	}
	extendDiskTransferDeadlines(w, diskTransferVerifyTimeout(f.Size))
	id := rec.Reservation.TransferID
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	diskTransferVerifying.Store(diskTransferKey(s, id), context.CancelFunc(cancel))
	defer diskTransferVerifying.Delete(diskTransferKey(s, id))
	lock := diskTransferLockFor(s, id)
	lock.Lock()
	defer lock.Unlock()
	rec, f, err := currentDiskTransfer(s, rec, f.Index)
	if err != nil {
		writeDiskTransferResponse(w, http.StatusConflict, diskTransferFileProgress{Size: f.Size, Error: err.Error()})
		return
	}
	p, status, err := completeDiskTransferFile(ctx, s, rec, f, body.SHA256)
	if err != nil {
		p.Error = err.Error()
	}
	writeDiskTransferResponse(w, status, p)
}

// completeDiskTransferFile re-reads what the destination wrote, compares it with the sender's
// checksum, then finishes the file (backing file, flush, rename) and records the receipt.
// A repeated call after any crash resumes where the last one stopped.
func completeDiskTransferFile(ctx context.Context, s *Store, rec diskTransferStored, f diskTransferFile, sum string) (diskTransferFileProgress, int, error) {
	id := rec.Reservation.TransferID
	p, err := diskTransferFileProgressOf(s, id, f)
	if err != nil {
		return p, http.StatusInternalServerError, errors.New("The destination host could not read the copy's progress.")
	}
	if p.Complete {
		if p.SHA256 != sum {
			return p, http.StatusConflict, errors.New("the destination already holds this file with a different checksum")
		}
		if err = checkDiskTransferPublishedTarget(ctx, rec, f); err != nil {
			return diskTransferFileProgress{Size: f.Size}, http.StatusPreconditionFailed, err
		}
		return p, http.StatusOK, nil
	}
	if p.Received != f.Size {
		return p, http.StatusConflict, errors.New("the destination has not received the whole file")
	}
	var state diskTransferFileState
	if _, err = readDiskTransferJSON(diskTransferStatePath(s, id, f.Index), &state); err != nil {
		return p, http.StatusInternalServerError, errors.New("The destination host could not read the copy's progress.")
	}
	if state.Verified == "" {
		got, err := hashDiskTransferData(ctx, f)
		if err != nil {
			return p, http.StatusInternalServerError, fmt.Errorf("the destination host cannot read the file back: %w", err)
		}
		state.Verified = got
	}
	if state.Verified != sum {
		// Start the file over: the sender resends it whole.
		message := fmt.Sprintf("the destination's copy of file %d does not match the source's checksum", f.Index)
		if !diskTransferBlock(f.Target) {
			if err = dropDiskTransferPart(ctx, s, id, f.Target+".part"); err != nil {
				return p, http.StatusInternalServerError, err
			}
		}
		if err = writeDiskTransferJSON(diskTransferStatePath(s, id, f.Index), diskTransferFileState{Error: message}); err != nil {
			return p, http.StatusInternalServerError, err
		}
		return diskTransferFileProgress{Size: f.Size, Error: message}, http.StatusUnprocessableEntity, errors.New(message)
	}
	if err = writeDiskTransferJSON(diskTransferStatePath(s, id, f.Index), state); err != nil {
		return p, http.StatusInternalServerError, err
	}
	part, _ := diskTransferAcquisition(s, &rec).Recorded(f.Target + ".part")
	if err = finishDiskTransferFile(ctx, f, part); err != nil {
		return p, http.StatusInternalServerError, err
	}
	receipt := diskTransferReceipt{Index: f.Index, SHA256: sum, Size: f.Size, At: diskTransferNow().UTC()}
	if err = writeDiskTransferJSON(diskTransferReceiptPath(s, id, f.Index), receipt); err != nil {
		return p, http.StatusInternalServerError, err
	}
	return diskTransferFileProgress{Received: f.Size, Size: f.Size, Complete: true, SHA256: sum}, http.StatusOK, nil
}

// dropDiskTransferPart removes a partial file the transfer owns and its record, so the file starts
// over with a new one. The caller holds the transfer's lock.
func dropDiskTransferPart(ctx context.Context, s *Store, id, part string) error {
	rec, err := loadDiskTransferReservation(s, id)
	if err != nil {
		return err
	}
	acquire := diskTransferAcquisition(s, &rec)
	if owned, recorded := acquire.Recorded(part); recorded {
		if err = diskTransferRemoveOwned(ctx, owned); err != nil {
			return err
		}
		rec.Owned = slices.DeleteFunc(rec.Owned, func(o vmhost.OwnedArtifact) bool { return o.Path == part })
		return acquire.Save()
	}
	return nil
}

// finishDiskTransferFile points a verified qcow2 image at its backing file, flushes it and, for
// a file, renames its partial file, recorded as part, to its target where nothing is. A target
// with part's identity is therefore always complete.
func finishDiskTransferFile(ctx context.Context, f diskTransferFile, part vmhost.OwnedArtifact) error {
	rebase := f.Format == "qcow2" && f.BackingTarget != ""
	if diskTransferBlock(f.Target) {
		if rebase {
			if err := vmhost.DiskTransferRebase(ctx, f.Target, f.BackingTarget); err != nil {
				return err
			}
		}
		file, err := vmhost.DiskTransferOpenBlock(f.Target, true)
		if err != nil {
			return err
		}
		defer file.Close()
		return file.Sync()
	}
	if part.Path != f.Target+".part" {
		return errors.New("the transfer has no record of the partial file of " + f.Target)
	}
	if _, err := os.Lstat(part.Path); errors.Is(err, os.ErrNotExist) {
		// Renamed before the receipt was written; the rename may not be durable yet.
		renamed := part
		renamed.Path = f.Target
		if holds, err := renamed.Holds(ctx); err != nil || !holds {
			return errors.Join(errors.New(f.Target+" is not the file this transfer received; inspect it on the host"), err)
		}
		return diskTransferSyncDir(filepath.Dir(f.Target))
	}
	if rebase {
		if err := vmhost.DiskTransferRebase(ctx, part.Path, f.BackingTarget); err != nil {
			return err
		}
	}
	file, err := os.OpenFile(part.Path, os.O_RDWR|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	err = file.Chmod(0600)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = vmhost.RenameNoReplace(part.Path, f.Target); err != nil {
		return fmt.Errorf("the received file cannot take the name %s, which may already be taken: %w", f.Target, err)
	}
	return diskTransferSyncDir(filepath.Dir(f.Target))
}

func hashDiskTransferData(ctx context.Context, f diskTransferFile) (string, error) {
	file, err := openDiskTransferData(f, false)
	if err != nil {
		return "", err
	}
	defer file.Close()
	h := sha256.New()
	if err = hashDiskTransferInto(ctx, h, io.NewSectionReader(file, 0, f.Size), f.Size); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// hashDiskTransferInto feeds exactly size bytes of r into h, stopping when ctx ends.
func hashDiskTransferInto(ctx context.Context, h hash.Hash, r io.Reader, size int64) error {
	buf := make([]byte, 1<<20)
	for size > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := io.ReadFull(r, buf[:min(int64(len(buf)), size)])
		h.Write(buf[:n])
		if err != nil {
			return err
		}
		size -= int64(n)
	}
	return nil
}

// Sender side.

// diskTransferSendRecord is the sender's durable job. The bearer token is never written: only its
// SHA-256 is, to tell a job redelivered with the same token from one given a renewed reservation.
type diskTransferSendRecord struct {
	Job         diskTransferSendJob  `json:"job"`
	TokenSHA256 string               `json:"token_sha256"`
	Progress    diskTransferProgress `json:"progress"`
}

func diskTransferTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

type diskTransferSender struct {
	job    diskTransferSendJob
	cancel context.CancelFunc
	done   chan struct{}
	// started closes once a start has read and written the job's record, outside the registry lock;
	// another start of the job waits for it. An abort that finds no sender registers one without it.
	started chan struct{}
	// aborted is an abort that cancelled the sender, set under diskTransferSenders. removeErr is the
	// sender's failure to remove its record when it exits aborted, read once done is closed.
	aborted   bool
	removeErr error

	mu       sync.Mutex
	progress diskTransferProgress
	samples  []diskTransferSample
}

type diskTransferSample struct {
	at    time.Time
	bytes int64
}

var diskTransferSenders = struct {
	sync.Mutex
	m map[string]*diskTransferSender
}{m: map[string]*diskTransferSender{}}

// diskTransferFailure is a sender error that says whether starting the job again may help.
type diskTransferFailure struct {
	error
	retryable bool
}

func (e *diskTransferFailure) Unwrap() error { return e.error }

func diskTransferTransient(format string, args ...any) error {
	return &diskTransferFailure{fmt.Errorf(format, args...), true}
}

func diskTransferPermanent(format string, args ...any) error {
	return &diskTransferFailure{fmt.Errorf(format, args...), false}
}

func validateDiskTransferJob(job diskTransferSendJob) error {
	if !diskTransferIDPattern.MatchString(job.TransferID) {
		return errors.New("the disk transfer ID is invalid")
	}
	if _, err := peerOrigin(job.Endpoint); err != nil {
		return errors.New("the destination endpoint must be an HTTPS origin")
	}
	if !diskTransferHexSHA256.MatchString(strings.ToLower(job.PinSHA256)) {
		return errors.New("the destination certificate pin must be a SHA-256")
	}
	if job.Token == "" || len(job.Token) > 256 {
		return errors.New("the disk transfer needs the destination's token")
	}
	return checkDiskTransferFileList(job.Files, true)
}

func diskTransferJobTotal(files []diskTransferFile) (total int64) {
	for _, f := range files {
		total += f.Size
	}
	return total
}

// sameDiskTransferJob compares what a job moves, not the token that authorizes it: a token
// replaced after a lost reservation is still the same transfer.
func sameDiskTransferJob(a, b diskTransferSendJob) bool {
	a.Token, b.Token = "", ""
	return reflect.DeepEqual(a, b)
}

// diskTransferOpenSource is the sender's open of a source; a test holds it as a read the kernel
// never returns would.
var diskTransferOpenSource = openDiskTransferSource

// openDiskTransferSource opens a source file or volume and reports its size.
func openDiskTransferSource(f diskTransferFile) (*os.File, int64, error) {
	if diskTransferBlock(f.Source) {
		file, err := vmhost.DiskTransferOpenBlock(f.Source, false)
		if err != nil {
			return nil, 0, err
		}
		size, err := file.Seek(0, io.SeekEnd)
		if err != nil {
			file.Close()
			return nil, 0, err
		}
		return file, size, nil
	}
	file, err := os.OpenFile(f.Source, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, 0, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		file.Close()
		return nil, 0, errors.New("it is not a regular file")
	}
	return file, info.Size(), nil
}

// validateDiskTransferSources refuses a source that is not a VM file or volume of a repository
// registered on this host, nor a file Core staged under its own state directory.
func validateDiskTransferSources(s *Store, files []diskTransferFile) error {
	registrations, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		return errors.New("this host's storage records are unavailable")
	}
	staged := filepath.Join(s.dir, "disk-transfer-source")
	for _, f := range files {
		var err error
		if strings.HasPrefix(f.Source, staged+"/") && filepath.Clean(f.Source) == f.Source {
			if err = vmhost.NoSymlinksBelow(staged, f.Source); err == nil {
				if info, statErr := os.Lstat(f.Source); statErr != nil || !info.Mode().IsRegular() {
					err = errors.New("source " + f.Source + " is not a file")
				}
			}
		} else {
			err = vmhost.DiskTransferSourceAllowed(registrations, f.Source)
		}
		if err != nil {
			return err
		}
		file, size, err := openDiskTransferSource(f)
		if err != nil {
			return fmt.Errorf("cannot read source %s: %w", f.Source, err)
		}
		file.Close()
		if size != f.Size {
			return fmt.Errorf("source %s is %d bytes, not the %d bytes planned; it changed", f.Source, size, f.Size)
		}
	}
	return nil
}

// startDiskTransferSend starts, or after a failure or restart resumes, sending the job's
// files. Calling it again for the same job while it runs or after it finished changes nothing.
func startDiskTransferSend(s *Store, job diskTransferSendJob) error {
	if err := validateDiskTransferJob(job); err != nil {
		return err
	}
	key := diskTransferKey(s, job.TransferID)
	ctx, cancel := context.WithCancel(context.Background())
	d := &diskTransferSender{job: job, cancel: cancel, done: make(chan struct{}), started: make(chan struct{}),
		progress: diskTransferProgress{State: "running", Total: diskTransferJobTotal(job.Files)}}
	for {
		diskTransferSenders.Lock()
		live := diskTransferSenders.m[key]
		if live == nil {
			diskTransferSenders.m[key] = d
			diskTransferSenders.Unlock()
			break
		}
		if live.aborted {
			diskTransferSenders.Unlock()
			cancel()
			return errors.New("disk transfer " + job.TransferID + " is still draining after an abort; start it again once it has stopped")
		}
		select {
		case <-live.started:
			diskTransferSenders.Unlock()
			cancel()
			if live.job.Token != job.Token || !sameDiskTransferJob(live.job, job) {
				return errors.New("disk transfer " + job.TransferID + " is already running with different details")
			}
			return nil
		default:
		}
		diskTransferSenders.Unlock()
		<-live.started
	}
	run, err := d.prepare(s)
	if !run {
		cancel()
		// An abort that arrived meanwhile has the record removed, as a sender's exit would.
		d.exit(s, func(aborted bool) {
			if aborted {
				diskTransferSettle(d, s, true, nil)
			}
		})
		close(d.started)
		return err
	}
	close(d.started)
	go d.run(ctx, s)
	return nil
}

// prepare checks the job against its record and its sources and records it as running. run is
// false for a job that finished or failed for good, or on an error.
func (d *diskTransferSender) prepare(s *Store) (run bool, err error) {
	job := d.job
	if err = mkdirDiskTransferState(s, diskTransferRoot(s)); err != nil {
		return false, err
	}
	var rec diskTransferSendRecord
	found, err := readDiskTransferJSON(diskTransferSendPath(s, job.TransferID), &rec)
	if err != nil {
		return false, err
	}
	if found {
		if !sameDiskTransferJob(rec.Job, job) {
			return false, errors.New("disk transfer " + job.TransferID + " already exists with different details")
		}
		switch p := rec.Progress; {
		case p.State == "done":
			return false, nil
		case p.State == "failed" && !p.Retryable && rec.TokenSHA256 == diskTransferTokenHash(job.Token):
			return false, errors.New(p.Error)
		}
	}
	if err = validateDiskTransferSources(s, job.Files); err != nil {
		return false, err
	}
	if err = d.persist(s); err != nil {
		return false, err
	}
	return true, nil
}

// diskTransferSendStatus reports a sender job. A job recorded as running with nothing running
// it was interrupted by a restart; it is reported retryable so the move can start it again.
func diskTransferSendStatus(s *Store, id string) (diskTransferProgress, error) {
	if !diskTransferIDPattern.MatchString(id) {
		return diskTransferProgress{}, errors.New("the disk transfer ID is invalid")
	}
	diskTransferSenders.Lock()
	live := diskTransferSenders.m[diskTransferKey(s, id)]
	diskTransferSenders.Unlock()
	if live != nil {
		return live.snapshot(time.Now()), nil
	}
	var rec diskTransferSendRecord
	found, err := readDiskTransferJSON(diskTransferSendPath(s, id), &rec)
	if err != nil {
		return diskTransferProgress{}, err
	}
	if !found {
		return diskTransferProgress{}, errDiskTransferUnknown
	}
	p := rec.Progress
	p.BytesPerSecond = 0
	if p.State == "running" || p.State == "verifying" {
		p.State, p.Error, p.Retryable = "failed", "interrupted", true
	}
	return p, nil
}

func (d *diskTransferSender) persist(s *Store) error {
	return d.persistProgress(s, d.snapshot(time.Time{}))
}

func (d *diskTransferSender) persistProgress(s *Store, p diskTransferProgress) error {
	p.BytesPerSecond = 0
	record := diskTransferSendRecord{Job: d.job, TokenSHA256: diskTransferTokenHash(d.job.Token), Progress: p}
	record.Job.Token = ""
	return writeDiskTransferJSON(diskTransferSendPath(s, d.job.TransferID), record)
}

func (d *diskTransferSender) snapshot(now time.Time) diskTransferProgress {
	d.mu.Lock()
	defer d.mu.Unlock()
	p := d.progress
	if p.State == "running" {
		p.BytesPerSecond = diskTransferRate(d.samples, now)
	}
	return p
}

func (d *diskTransferSender) setState(state string) {
	d.mu.Lock()
	d.progress.State = state
	d.mu.Unlock()
}

// setBytes records the bytes done and keeps the samples of the last few seconds.
func (d *diskTransferSender) setBytes(bytes int64, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.progress.Bytes = bytes
	d.samples = append(d.samples, diskTransferSample{now, bytes})
	for len(d.samples) > 1 && now.Sub(d.samples[0].at) > diskTransferRateWindow {
		d.samples = d.samples[1:]
	}
}

// diskTransferRate is the bytes per second over the samples, 0 when nothing moved lately.
func diskTransferRate(samples []diskTransferSample, now time.Time) int64 {
	if len(samples) < 2 || now.Sub(samples[len(samples)-1].at) > diskTransferStall {
		return 0
	}
	first, last := samples[0], samples[len(samples)-1]
	elapsed := last.at.Sub(first.at)
	if elapsed <= 0 {
		return 0
	}
	return int64(float64(last.bytes-first.bytes) / elapsed.Seconds())
}

func (d *diskTransferSender) run(ctx context.Context, s *Store) {
	err := d.transfer(ctx, s)
	d.exit(s, func(aborted bool) { diskTransferSettle(d, s, aborted, err) })
}

// exit settles the job's record before the job leaves the registry: an aborted job's is removed, so no
// start is admitted beside it, and a caller that sees a final state can start the job again at once.
// settle runs outside the registry lock, so a stalled write holds up no other transfer, and again
// when an abort arrived during it.
func (d *diskTransferSender) exit(s *Store, settle func(aborted bool)) {
	defer close(d.done)
	settled, aborted := false, false
	for {
		diskTransferSenders.Lock()
		if settled && aborted == d.aborted {
			key := diskTransferKey(s, d.job.TransferID)
			if diskTransferSenders.m[key] == d {
				delete(diskTransferSenders.m, key)
			}
			diskTransferSenders.Unlock()
			return
		}
		aborted = d.aborted
		diskTransferSenders.Unlock()
		settle(aborted)
		settled = true
	}
}

// diskTransferSettle is a variable so tests can stall the final write.
var diskTransferSettle = (*diskTransferSender).settle

// settle writes the record a sender leaves when it exits: none after an abort, else its final state.
func (d *diskTransferSender) settle(s *Store, aborted bool, err error) {
	if aborted {
		if removeErr := os.Remove(diskTransferSendPath(s, d.job.TransferID)); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			d.removeErr = removeErr
		}
		return
	}
	final := d.snapshot(time.Time{})
	if err == nil {
		final.State, final.Bytes, final.Error = "done", final.Total, ""
	} else {
		var failure *diskTransferFailure
		final.State, final.Error, final.Retryable = "failed", err.Error(), errors.As(err, &failure) && failure.retryable
	}
	_ = d.persistProgress(s, final) // a lost record reads as interrupted, which is retryable
}

func (d *diskTransferSender) transfer(ctx context.Context, s *Store) error {
	client, err := newDiskTransferClient(d.job)
	if err != nil {
		return err
	}
	defer client.http.CloseIdleConnections()
	var before int64
	for _, f := range d.job.Files {
		if err = d.sendFile(ctx, client, f, before); err != nil {
			return err
		}
		before += f.Size
		_ = d.persist(s)
	}
	return nil
}

// sendFile sends one file. The destination checking it against the source's checksum and
// finding a difference gets the file once more from the start; a second difference is final.
func (d *diskTransferSender) sendFile(ctx context.Context, c *diskTransferClient, f diskTransferFile, before int64) error {
	err := d.sendFileOnce(ctx, c, f, before)
	if errors.Is(err, errDiskTransferChecksum) {
		err = d.sendFileOnce(ctx, c, f, before)
	}
	if errors.Is(err, errDiskTransferChecksum) {
		return diskTransferPermanent("the destination's copy of file %d differs from the source's even after sending it again", f.Index)
	}
	return err
}

func (d *diskTransferSender) sendFileOnce(ctx context.Context, c *diskTransferClient, f diskTransferFile, before int64) error {
	d.setState("running")
	p, err := c.call(ctx, http.MethodGet, f.Index, "", "", nil, diskTransferChunkTimeout)
	if err != nil {
		return err
	}
	if p.Complete {
		d.setBytes(before+f.Size, time.Now())
		return nil
	}
	if p.Received < 0 || p.Received > f.Size {
		return diskTransferPermanent("the destination reports %d bytes of a %d byte file", p.Received, f.Size)
	}
	src, size, err := diskTransferOpenSource(f)
	if err != nil {
		return diskTransferPermanent("cannot read source %s: %v", f.Source, err)
	}
	defer src.Close()
	if size != f.Size {
		return diskTransferPermanent("source %s is %d bytes, not the %d bytes planned; it changed", f.Source, size, f.Size)
	}
	h := sha256.New()
	offset := p.Received
	if err = hashDiskTransferInto(ctx, h, io.NewSectionReader(src, 0, offset), offset); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return diskTransferPermanent("cannot read source %s: %v", f.Source, err)
	}
	d.setBytes(before+offset, time.Now())
	buf := make([]byte, min(diskTransferChunk, f.Size))
	for offset < f.Size {
		if err = ctx.Err(); err != nil {
			return err
		}
		chunk := buf[:min(int64(len(buf)), f.Size-offset)]
		if n, readErr := src.ReadAt(chunk, offset); n != len(chunk) {
			return diskTransferPermanent("cannot read source %s: %v", f.Source, readErr)
		}
		h.Write(chunk)
		if _, err = c.call(ctx, http.MethodPut, f.Index, "", "?offset="+strconv.FormatInt(offset, 10), chunk, diskTransferChunkTimeout); err != nil {
			return err
		}
		offset += int64(len(chunk))
		d.setBytes(before+offset, time.Now())
	}
	d.setState("verifying")
	body, err := json.Marshal(map[string]string{"sha256": hex.EncodeToString(h.Sum(nil))})
	if err != nil {
		return err
	}
	_, err = c.call(ctx, http.MethodPost, f.Index, "/complete", "", body, diskTransferVerifyTimeout(f.Size))
	return err
}

type diskTransferClient struct {
	http  *http.Client
	base  string
	token string
	id    string
}

// newDiskTransferClient pins the destination's leaf certificate. It presents no client
// certificate: the destination may be in another cluster, and the token authorizes the request.
func newDiskTransferClient(job diskTransferSendJob) (*diskTransferClient, error) {
	u, err := peerOrigin(job.Endpoint)
	if err != nil {
		return nil, diskTransferPermanent("the destination endpoint must be an HTTPS origin")
	}
	pin := strings.ToLower(job.PinSHA256)
	config := &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, VerifyConnection: func(c tls.ConnectionState) error {
		if len(c.PeerCertificates) == 0 || fmt.Sprintf("%x", sha256.Sum256(c.PeerCertificates[0].Raw)) != pin {
			return errDiskTransferPin
		}
		return nil
	}}
	transport := &http.Transport{TLSClientConfig: config, TLSHandshakeTimeout: 30 * time.Second, DialContext: (&net.Dialer{Timeout: 30 * time.Second}).DialContext}
	return &diskTransferClient{
		http:  &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirects refused") }},
		base:  strings.TrimSuffix(u.String(), "/"),
		token: job.Token,
		id:    job.TransferID,
	}, nil
}

// call makes one request for a file and turns a refusal into a classified error.
func (c *diskTransferClient) call(ctx context.Context, method string, index int, suffix, query string, body []byte, timeout time.Duration) (diskTransferFileProgress, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, fmt.Sprintf("%s%s%s/%d%s%s", c.base, diskTransferPath, c.id, index, suffix, query), reader)
	if err != nil {
		return diskTransferFileProgress{}, diskTransferPermanent("cannot address the destination host: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, errDiskTransferPin) {
			return diskTransferFileProgress{}, diskTransferPermanent("%v", errDiskTransferPin)
		}
		return diskTransferFileProgress{}, diskTransferTransient("cannot reach the destination host: %v", err)
	}
	defer resp.Body.Close()
	var p diskTransferFileProgress
	_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&p)
	return p, diskTransferStatusError(resp.StatusCode, p)
}

func diskTransferStatusError(status int, p diskTransferFileProgress) error {
	detail := p.Error
	if detail == "" {
		detail = http.StatusText(status)
	}
	switch {
	case status < 300:
		return nil
	case status == http.StatusUnauthorized:
		return diskTransferPermanent("the destination host refused the transfer: its token is wrong or its reservation expired")
	case status == http.StatusNotFound:
		return diskTransferPermanent("the destination host has no such file in the transfer")
	case status == http.StatusConflict:
		return diskTransferTransient("the destination host holds %d bytes, not where the sender continued: %s", p.Received, detail)
	case status == http.StatusUnprocessableEntity:
		return errDiskTransferChecksum
	case status >= 500 && status != http.StatusInsufficientStorage:
		return diskTransferTransient("the destination host failed: %s", detail)
	default:
		return diskTransferPermanent("the destination host refused the request: %s", detail)
	}
}
