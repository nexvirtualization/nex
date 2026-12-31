// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// A backup index holds a digest of every 64 KiB block of one disk as a published backup point
// holds it. The next capture compares the disk with it and writes only the blocks that changed,
// without reading the point back from its repository. It lives on the VM's host, so a VM that
// moved, or a host that lost it, takes a full backup next.
const backupIndexBlock = 64 << 10

const backupIndexSum = 16

var backupIndexMagic = []byte("NEXBIDX1")

// BackupRegion is a byte range of a disk.
type BackupRegion struct {
	Offset int64 `json:"start"`
	Length int64 `json:"length"`
}

// Keep the header and checksum in the same allocation as the digests. Saving
// an index for a 2 TiB disk must not allocate a second 512 MiB copy.
type backupIndex []byte

func backupIndexBlocks(size int64) int64 { return (size + backupIndexBlock - 1) / backupIndexBlock }

func (x backupIndex) sum(block int64) []byte {
	offset := int64(len(backupIndexMagic)+8) + block*backupIndexSum
	return x[offset : offset+backupIndexSum]
}

func backupIndexFileSize(size int64) int64 {
	return int64(len(backupIndexMagic)+8+sha256.Size) + backupIndexBlocks(size)*backupIndexSum
}

func newBackupIndex(size int64) backupIndex {
	raw := make(backupIndex, backupIndexFileSize(size))
	copy(raw, backupIndexMagic)
	binary.BigEndian.PutUint64(raw[len(backupIndexMagic):], uint64(size))
	return raw
}

// loadBackupIndex reads the index of a disk of size bytes; one torn or of another size fails.
func loadBackupIndex(path string, size int64) (backupIndex, error) {
	if size <= 0 {
		return nil, errors.New("backup index does not match the disk")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	body := len(raw) - sha256.Size
	if int64(len(raw)) != backupIndexFileSize(size) || !bytes.HasPrefix(raw, backupIndexMagic) ||
		int64(binary.BigEndian.Uint64(raw[len(backupIndexMagic):])) != size {
		return nil, errors.New("backup index does not match the disk")
	}
	if sum := sha256.Sum256(raw[:body]); !bytes.Equal(sum[:], raw[body:]) {
		return nil, errors.New("backup index is damaged")
	}
	return raw, nil
}

// verifyBackupIndex streams an index file through buf to check its header, size, and trailing
// SHA-256 without loading a multi-hundred-MiB index onto the heap.
func verifyBackupIndex(path string, size int64, buf []byte) error {
	if size <= 0 {
		return errors.New("backup index does not match the disk")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	wantSize := backupIndexFileSize(size)
	if !info.Mode().IsRegular() || info.Size() != wantSize {
		return errors.New("backup index does not match the disk")
	}
	headerLen := len(backupIndexMagic) + 8
	var hdr [16]byte
	if _, err := io.ReadFull(f, hdr[:headerLen]); err != nil {
		return errors.New("backup index does not match the disk")
	}
	if !bytes.HasPrefix(hdr[:headerLen], backupIndexMagic) ||
		int64(binary.BigEndian.Uint64(hdr[len(backupIndexMagic):headerLen])) != size {
		return errors.New("backup index does not match the disk")
	}
	h := sha256.New()
	h.Write(hdr[:headerLen])
	remaining := wantSize - sha256.Size - int64(headerLen)
	for remaining > 0 {
		chunk := buf[:min(int64(len(buf)), remaining)]
		if _, err := io.ReadFull(f, chunk); err != nil {
			return errors.New("backup index is damaged")
		}
		h.Write(chunk)
		remaining -= int64(len(chunk))
	}
	var tail [sha256.Size]byte
	if _, err := io.ReadFull(f, tail[:]); err != nil {
		return errors.New("backup index is damaged")
	}
	var extra [1]byte
	if n, err := f.Read(extra[:]); n != 0 || err != io.EOF {
		return errors.New("backup index does not match the disk")
	}
	if !bytes.Equal(h.Sum(nil), tail[:]) {
		return errors.New("backup index is damaged")
	}
	return nil
}

func (x backupIndex) save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	body := len(x) - sha256.Size
	sum := sha256.Sum256(x[:body])
	copy(x[body:], sum[:])
	return AtomicWrite(path, x, 0600)
}

func (e *ManagedEngine) backupIndexDir(vmID string) string {
	return filepath.Join(e.stateDir, vmID+".backup-index")
}

// backupIndexScope names a scope's folder: the scope text holds spaces and slashes.
func backupIndexScope(scope string) string {
	sum := sha256.Sum256([]byte(scope))
	return hex.EncodeToString(sum[:8])
}

func (e *ManagedEngine) backupIndexPath(vmID, scope, pointID, target string) string {
	return filepath.Join(e.backupIndexDir(vmID), backupIndexScope(scope), pointID, target)
}

// HasBackupIndex reports whether this host holds an intact index of point for every disk.
func (e *ManagedEngine) HasBackupIndex(vmID, scope, pointID string, disks []BackupDiskSource) bool {
	if len(disks) == 0 {
		return false
	}
	buf := make([]byte, 256<<10)
	for _, disk := range disks {
		if err := verifyBackupIndex(e.backupIndexPath(vmID, scope, pointID, disk.Target), disk.Bytes, buf); err != nil {
			return false
		}
	}
	return true
}

// RetireBackupIndexes runs once point keep of scope settles: of scope it keeps only keep's index,
// and it deletes the indexes of scopes not in live (nil when unknown).
func (e *ManagedEngine) RetireBackupIndexes(vmID, scope, keep string, live []string) error {
	dir := e.backupIndexDir(vmID)
	scopes, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs error
	for _, entry := range scopes {
		name := entry.Name()
		if name != backupIndexScope(scope) {
			if live != nil && !slices.ContainsFunc(live, func(s string) bool { return backupIndexScope(s) == name }) {
				errs = errors.Join(errs, os.RemoveAll(filepath.Join(dir, name)))
			}
			continue
		}
		points, err := os.ReadDir(filepath.Join(dir, name))
		errs = errors.Join(errs, err)
		for _, point := range points {
			if point.Name() != keep {
				errs = errors.Join(errs, os.RemoveAll(filepath.Join(dir, name, point.Name())))
			}
		}
	}
	return errs
}

// RemoveBackupIndex forgets the block indexes and change records of one point.
func (e *ManagedEngine) RemoveBackupIndex(vmID, scope, pointID string) error {
	return os.RemoveAll(e.backupIndexPath(vmID, scope, pointID, ""))
}

// removeBackupIndexes forgets a VM's backup indexes once it leaves this host; their points
// are never parents of its captures anywhere else.
func (e *ManagedEngine) removeBackupIndexes(vmID string) error {
	return os.RemoveAll(e.backupIndexDir(vmID))
}

// IndexedCapture reads the frozen disk and its backing chain. The caller holds
// the snapshot and its volumes until CaptureIndexedDisk returns.
type IndexedCapture struct {
	VMID, Scope, Point string
	Disk               BackupDiskSource
	// Dest receives all clusters in order starting at 64 KiB, then the header at 0.
	Dest io.WriterAt
	// A delta needs both the parent image reference and its local block index.
	Backing, Index string
	// A nil changed list compares the entire disk with the parent.
	Changed []BackupRegion
	read    []BackupRegion // aligned reads shared by estimation and capture
}

func (e *ManagedEngine) CaptureIndexedDisk(ctx context.Context, c IndexedCapture) error {
	size := c.Disk.Bytes
	if size <= 0 || size > int64(qcowEntries)*qcowEntries*backupIndexBlock || c.Point == "" || c.Dest == nil ||
		len(c.Backing) > 1023 || (c.Backing == "") != (c.Index == "") || c.Index == "" && c.Changed != nil {
		return errors.New("invalid indexed backup capture")
	}
	var index backupIndex
	if c.Index != "" {
		var err error
		if index, err = loadBackupIndex(e.backupIndexPath(c.VMID, c.Scope, c.Index, c.Disk.Target), size); err != nil {
			return err
		}
	} else {
		index = newBackupIndex(size)
	}
	if err := writeBackupImage(ctx, e.stateDir, c, index); err != nil {
		return err
	}
	return index.save(e.backupIndexPath(c.VMID, c.Scope, c.Point, c.Disk.Target))
}

// CaptureBytes plans the reads once while the source is frozen. An incremental
// with a change list already knows which blocks to read, including trims.
func (c *IndexedCapture) CaptureBytes(ctx context.Context) (int64, error) {
	if c.read == nil {
		regions := c.Changed
		if regions == nil {
			var err error
			regions, err = diskMap(ctx, c.Disk, "")
			if err != nil {
				return 0, err
			}
		}
		c.read = alignBackupRegions(regions, c.Disk.Bytes)
	}
	var total int64
	for _, r := range c.read {
		total += r.Length
	}
	return total, nil
}

func copyChangedBlocks(ctx context.Context, c IndexedCapture, index backupIndex, image *backupImage) (err error) {
	total, err := c.CaptureBytes(ctx)
	if err != nil {
		return err
	}
	readCtx, cancelRead := context.WithCancel(ctx)
	defer cancelRead()
	src, err := openNBDExport(readCtx, c.Disk)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, src.close()) }()
	if src.size != c.Disk.Bytes {
		return errors.New("backup source disk size differs from the VM")
	}
	progress := TransferProgressFrom(ctx)
	progress.Begin(protocol.BackupProgressCapture, 0, total)
	var empty [backupIndexBlock]byte
	zero := sha256.Sum256(empty[:])

	// Overlap NBD reads into one 4 MiB buffer with 64 KiB SHA-256 hashing and
	// destination writes on the previous buffer.
	const copyChunkSize = 4 << 20
	type readChunk struct {
		offset int64
		data   []byte
		err    error
	}
	free := make(chan []byte, 2)
	ready := make(chan readChunk, 2)
	stop := make(chan struct{})
	free <- make([]byte, copyChunkSize)
	free <- make([]byte, copyChunkSize)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for _, r := range c.read {
			for offset, end := r.Offset, r.Offset+r.Length; offset < end; {
				var buf []byte
				select {
				case <-stop:
					return
				case buf = <-free:
				}
				if err := readCtx.Err(); err != nil {
					select {
					case ready <- readChunk{err: err}:
					case <-stop:
					}
					return
				}
				chunk := buf[:min(int64(len(buf)), end-offset)]
				if err := src.ReadAt(chunk, offset); err != nil {
					select {
					case ready <- readChunk{err: err}:
					case <-stop:
					}
					return
				}
				select {
				case ready <- readChunk{offset: offset, data: chunk}:
				case <-stop:
					return
				}
				offset += int64(len(chunk))
			}
		}
		close(ready)
	}()
	stopped := false
	stopReader := func(abort bool) {
		if !stopped {
			stopped = true
			close(stop)
		}
		if abort {
			cancelRead()
		}
		<-readerDone
	}
	defer func() { stopReader(false) }()

	// Regions start on a block boundary and chunks are whole blocks, so every index entry is
	// computed from one whole block (the disk's last block may be short).
	writeZeroRange := func(offset, end int64) error {
		for offset < end {
			if err := ctx.Err(); err != nil {
				return err
			}
			blockLen := int(min(int64(backupIndexBlock), end-offset))
			digest := zero
			if blockLen != backupIndexBlock {
				digest = sha256.Sum256(empty[:blockLen])
			}
			number := offset / backupIndexBlock
			stored := index.sum(number)
			changed := false
			if c.Index != "" {
				changed = !bytes.Equal(stored, digest[:backupIndexSum])
			}
			copy(stored, digest[:backupIndexSum])
			if changed {
				if err := image.block(number, empty[:blockLen], true); err != nil {
					return err
				}
			}
			offset += int64(blockLen)
		}
		return nil
	}
	processChunk := func(offset int64, chunk []byte) error {
		for at := 0; at < len(chunk); at += backupIndexBlock {
			if err := ctx.Err(); err != nil {
				return err
			}
			block := chunk[at:min(at+backupIndexBlock, len(chunk))]
			digest := zero
			isZero := bytes.Equal(block, empty[:len(block)])
			if !isZero {
				digest = sha256.Sum256(block)
			} else if len(block) != backupIndexBlock {
				digest = sha256.Sum256(empty[:len(block)])
			}
			number := (offset + int64(at)) / backupIndexBlock
			stored := index.sum(number)
			changed := !isZero
			if c.Index != "" {
				changed = !bytes.Equal(stored, digest[:backupIndexSum])
			}
			copy(stored, digest[:backupIndexSum])
			if changed {
				if err := image.block(number, block, isZero); err != nil {
					return err
				}
			}
		}
		progress.Add(int64(len(chunk)))
		return nil
	}
	// In a full scan, gaps in the map are zeroes. With an explicit change
	// list they are inherited and must keep their parent digest.
	var cursor int64
	for _, r := range c.read {
		if c.Changed == nil {
			if err := writeZeroRange(cursor, r.Offset); err != nil {
				stopReader(true)
				return err
			}
		}
		cursor = r.Offset + r.Length
		for at := r.Offset; at < cursor; {
			if err := ctx.Err(); err != nil {
				stopReader(true)
				return err
			}
			item, ok := <-ready
			if !ok {
				return io.ErrUnexpectedEOF
			}
			if item.err != nil {
				stopReader(true)
				return item.err
			}
			if err := processChunk(item.offset, item.data); err != nil {
				stopReader(true)
				return err
			}
			at += int64(len(item.data))
			free <- item.data[:cap(item.data)]
		}
	}
	if c.Changed == nil {
		if err := writeZeroRange(cursor, c.Disk.Bytes); err != nil {
			stopReader(true)
			return err
		}
	}
	return nil
}

// alignBackupRegions widens regions to whole index blocks within size, sorted and merged.
func alignBackupRegions(regions []BackupRegion, size int64) []BackupRegion {
	out := make([]BackupRegion, 0, len(regions))
	for _, r := range regions {
		start := r.Offset / backupIndexBlock * backupIndexBlock
		end := min((r.Offset+r.Length+backupIndexBlock-1)/backupIndexBlock*backupIndexBlock, size)
		if r.Length > 0 && start < end {
			out = append(out, BackupRegion{start, end - start})
		}
	}
	slices.SortFunc(out, func(a, b BackupRegion) int {
		switch {
		case a.Offset < b.Offset:
			return -1
		case a.Offset > b.Offset:
			return 1
		}
		return 0
	})
	merged := out[:0]
	for _, r := range out {
		if n := len(merged); n > 0 && merged[n-1].Offset+merged[n-1].Length >= r.Offset {
			merged[n-1].Length = max(merged[n-1].Length, r.Offset+r.Length-merged[n-1].Offset)
			continue
		}
		merged = append(merged, r)
	}
	return merged
}
