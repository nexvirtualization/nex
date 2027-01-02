// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"hash/maphash"
	"io"
	"os"
	"runtime"
	"slices"
	"sort"
	"sync"
)

// One qcow2 cluster per index block. With 64 KiB clusters one L1 cluster
// addresses 4 TiB, enough for every managed disk. Only the current L2 table
// is held in memory. The stream is packed, so every cluster has refcount 1.
const (
	qcowEntries = backupIndexBlock / 8
	qcowCopied  = uint64(1) << 63
	qcowRefs    = backupIndexBlock / 2

	// QCOW2 v3 header fields and byte offsets (big-endian).
	qcowMagic                = 0x514649fb
	qcowVersion              = 3
	qcowClusterBits          = 16 // 64 KiB clusters
	qcowRefcountOrder        = 4  // 16-bit refcounts (2^4 bits)
	qcowHeaderLength         = 104
	qcowExtBackingFormat     = 0xe2792aca
	qcowHeaderOffMagic       = 0
	qcowHeaderOffVersion     = 4
	qcowHeaderOffBacking     = 8
	qcowHeaderOffBackingSize = 16
	qcowHeaderOffClusterBits = 20
	qcowHeaderOffSize        = 24
	qcowHeaderOffL1Size      = 36
	qcowHeaderOffL1Table     = 40
	qcowHeaderOffRefTable    = 48
	qcowHeaderOffRefClusters = 56
	qcowHeaderOffRefOrder    = 96
	qcowHeaderOffHeaderLen   = 100
	qcowHeaderOffExt         = 104
	qcowHeaderOffBackingName = 128 // after 16-byte backing-format extension and 8-byte end marker
)

func qcowL1Size(size int64) int64 {
	return (backupIndexBlocks(size) + qcowEntries - 1) / qcowEntries
}

// Count the refcount blocks themselves, too. Each one adds qcowRefs-1 slots.
func qcowRefBlocks(clusters int64) int64 {
	return (clusters + qcowRefs - 2) / (qcowRefs - 1)
}

// BackupImageMaxBytes bounds the packed qcow2 including a short last block,
// the header, both levels of tables, and the refcount table and blocks.
func BackupImageMaxBytes(size int64) int64 {
	clusters := backupIndexBlocks(size) + qcowL1Size(size) + 3
	return (clusters + qcowRefBlocks(clusters)) * backupIndexBlock
}

// BackupCaptureMaxBytes bounds one packed qcow2 capture whose non-zero reads total
// captureBytes on a disk of virtual size diskBytes. When scanGaps is true (an
// incremental without a change list), zeroed blocks outside captureBytes may still
// emit L2 tables up to qcowL1Size(diskBytes).
func BackupCaptureMaxBytes(diskBytes, captureBytes int64, scanGaps bool) int64 {
	data := min(backupIndexBlocks(max(captureBytes, 0)), backupIndexBlocks(diskBytes))
	l2 := qcowL1Size(diskBytes)
	if !scanGaps {
		l2 = min(l2, data)
	}
	clusters := data + l2 + 3
	return min(BackupImageMaxBytes(diskBytes), (clusters+qcowRefBlocks(clusters))*backupIndexBlock)
}

// A run maps adjacent packed data clusters to adjacent blocks on the snapshot.
type qcowRun struct {
	imageCluster, guestBlock, count uint32
}

const (
	qcowRunBytes      = 12
	qcowRunSpillBatch = 4096
	defaultMaxMemRuns = 256 << 10
)

var maxMemRuns = defaultMaxMemRuns

// qcowRunStore keeps runs in memory for typical disks and spills fixed-size
// records to an unlinked file in stateDir when fragmentation exceeds maxMemRuns.
type qcowRunStore struct {
	stateDir string
	mem      []qcowRun
	file     *os.File
	count    int
}

func (s *qcowRunStore) Len() int {
	return s.count + len(s.mem)
}

func (s *qcowRunStore) add(cluster, block uint32) error {
	if n := len(s.mem); n > 0 {
		last := &s.mem[n-1]
		if last.imageCluster+last.count == cluster && last.guestBlock+last.count == block {
			last.count++
			return nil
		}
	}
	limit := max(1, maxMemRuns)
	if s.file != nil {
		limit = max(1, min(maxMemRuns, qcowRunSpillBatch))
	}
	if len(s.mem) >= limit {
		if err := s.flush(); err != nil {
			return err
		}
	}
	s.mem = append(s.mem, qcowRun{cluster, block, 1})
	return nil
}

func (s *qcowRunStore) flush() error {
	if len(s.mem) == 0 {
		return nil
	}
	if s.file == nil {
		f, err := os.CreateTemp(s.stateDir, "nex-backup-runs-")
		if err != nil {
			return err
		}
		if err := os.Remove(f.Name()); err != nil {
			_ = f.Close()
			return err
		}
		s.file = f
	}
	var buf [qcowRunSpillBatch * qcowRunBytes]byte
	for off := 0; off < len(s.mem); {
		batch := min(len(s.mem)-off, qcowRunSpillBatch)
		for i := range batch {
			r := s.mem[off+i]
			p := buf[i*qcowRunBytes:]
			binary.LittleEndian.PutUint32(p[0:], r.imageCluster)
			binary.LittleEndian.PutUint32(p[4:], r.guestBlock)
			binary.LittleEndian.PutUint32(p[8:], r.count)
		}
		pos := int64(s.count) * qcowRunBytes
		if _, err := s.file.WriteAt(buf[:batch*qcowRunBytes], pos); err != nil {
			return err
		}
		s.count += batch
		off += batch
	}
	s.mem = nil
	return nil
}

func (s *qcowRunStore) finish() error {
	if s.file != nil {
		return s.flush()
	}
	s.mem = slices.Clip(s.mem)
	return nil
}

func (s *qcowRunStore) close() error {
	if s.file == nil {
		return nil
	}
	err := s.file.Close()
	s.file = nil
	return err
}

func (s *qcowRunStore) at(i int) (qcowRun, error) {
	if s.file == nil {
		return s.mem[i], nil
	}
	var raw [qcowRunBytes]byte
	if _, err := s.file.ReadAt(raw[:], int64(i)*qcowRunBytes); err != nil {
		return qcowRun{}, err
	}
	return qcowRun{
		imageCluster: binary.LittleEndian.Uint32(raw[0:]),
		guestBlock:   binary.LittleEndian.Uint32(raw[4:]),
		count:        binary.LittleEndian.Uint32(raw[8:]),
	}, nil
}

// lookup returns the first run whose end (imageCluster+count) is greater than cluster.
func (s *qcowRunStore) lookup(cluster uint32) (qcowRun, bool, error) {
	n := s.Len()
	if s.file == nil {
		i := sort.Search(n, func(i int) bool {
			r := s.mem[i]
			return r.imageCluster+r.count > cluster
		})
		if i == n {
			return qcowRun{}, false, nil
		}
		return s.mem[i], true, nil
	}
	lo, hi := 0, n
	var found qcowRun
	hasFound := false
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		r, err := s.at(mid)
		if err != nil {
			return qcowRun{}, false, err
		}
		if r.imageCluster+r.count > cluster {
			found = r
			hasFound = true
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return found, hasFound, nil
}

type backupImage struct {
	runs          qcowRunStore
	headerHash    [sha256.Size]byte
	pass1BodyHash maphash.Hash
	dst           io.WriterAt
	metadata      *os.File
	next          int64
	l1, l2        [backupIndexBlock]byte
	current       int64
}

func (w *backupImage) append(p []byte) error {
	if w.dst == nil {
		_, _ = w.pass1BodyHash.Write(p)
		w.next += int64(len(p))
		return nil
	}
	n, err := w.dst.WriteAt(p, w.next)
	if err == nil && n != len(p) {
		return io.ErrShortWrite
	}
	w.next += int64(n)
	return err
}

// The sparse file for qemu-img check contains only the original metadata at
// the same offsets as on the repository. Guest data never passes through it.
func (w *backupImage) table(p []byte) error {
	if _, err := w.metadata.WriteAt(p, w.next); err != nil {
		return err
	}
	return w.append(p)
}

func (w *backupImage) finishL2() error {
	if w.current < 0 {
		return nil
	}
	binary.BigEndian.PutUint64(w.l1[w.current*8:], uint64(w.next)|qcowCopied)
	return w.table(w.l2[:])
}

func (w *backupImage) block(number int64, data []byte, zero bool) error {
	if group := number / qcowEntries; group != w.current {
		if err := w.finishL2(); err != nil {
			return err
		}
		w.current = group
		clear(w.l2[:])
	}
	entry := w.l2[(number%qcowEntries)*8:]
	if zero {
		// A missing entry would expose stale data in the parent.
		binary.BigEndian.PutUint64(entry, 1)
		return nil
	}
	binary.BigEndian.PutUint64(entry, uint64(w.next)|qcowCopied)
	if len(data) < backupIndexBlock {
		data = append(data, make([]byte, backupIndexBlock-len(data))...)
	}
	if w.dst == nil {
		if err := w.runs.add(uint32(w.next/backupIndexBlock), uint32(number)); err != nil {
			return err
		}
	}
	return w.append(data)
}

func (w *backupImage) finish(ctx context.Context, size int64, backing string) error {
	if err := w.finishL2(); err != nil {
		return err
	}
	l1 := w.next
	if err := w.table(w.l1[:]); err != nil {
		return err
	}
	refTable := w.next
	before := refTable/backupIndexBlock + 1
	blocks := qcowRefBlocks(before)
	// Reuse w.l1 as the refcount table buffer now that the L1 table is flushed.
	clear(w.l1[:])
	for i := range blocks {
		binary.BigEndian.PutUint64(w.l1[i*8:], uint64(before+i)*backupIndexBlock)
	}
	if err := w.table(w.l1[:]); err != nil {
		return err
	}
	// Reuse w.l2 as the refcount block template (every packed cluster has refcount 1).
	for i := range qcowRefs {
		binary.BigEndian.PutUint16(w.l2[i*2:], 1)
	}
	for left := before + blocks; left > 0; left -= qcowRefs {
		if left < qcowRefs {
			clear(w.l2[left*2:])
		}
		if err := w.table(w.l2[:]); err != nil {
			return err
		}
	}

	// QCOW2 v3, standard L2 entries, 16-bit refcounts, no optional features.
	header := make([]byte, backupIndexBlock)
	put32, put64 := binary.BigEndian.PutUint32, binary.BigEndian.PutUint64
	put32(header[qcowHeaderOffMagic:], qcowMagic)
	put32(header[qcowHeaderOffVersion:], qcowVersion)
	put32(header[qcowHeaderOffClusterBits:], qcowClusterBits)
	put64(header[qcowHeaderOffSize:], uint64(size))
	put32(header[qcowHeaderOffL1Size:], uint32(qcowL1Size(size)))
	put64(header[qcowHeaderOffL1Table:], uint64(l1))
	put64(header[qcowHeaderOffRefTable:], uint64(refTable))
	put32(header[qcowHeaderOffRefClusters:], 1)
	put32(header[qcowHeaderOffRefOrder:], qcowRefcountOrder)
	put32(header[qcowHeaderOffHeaderLen:], qcowHeaderLength)
	if backing != "" {
		put32(header[qcowHeaderOffExt:], qcowExtBackingFormat)
		put32(header[qcowHeaderOffExt+4:], 5)
		copy(header[qcowHeaderOffExt+8:], "qcow2")
		// Padding and an eight-byte end-of-extensions marker precede the name.
		put64(header[qcowHeaderOffBacking:], qcowHeaderOffBackingName)
		put32(header[qcowHeaderOffBackingSize:], uint32(len(backing)))
		copy(header[qcowHeaderOffBackingName:], backing)
	}
	if _, err := w.metadata.WriteAt(header, 0); err != nil {
		return err
	}
	// Keep the metadata descriptor valid for qemu-img through /proc.
	path := fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), w.metadata.Fd())
	_, err := run(ctx, "qemu-img", "check", "-q", "-f", "qcow2", detachedImage(path))
	runtime.KeepAlive(w.metadata)
	if err != nil {
		return fmt.Errorf("captured backup image failed qemu-img check: %w", err)
	}
	if w.dst != nil {
		w.next = 0
		return w.append(header)
	}
	// The header is generated last, outside the ordered body hash.
	w.headerHash = sha256.Sum256(header)
	return nil
}

func (e *ManagedEngine) writeBackupImage(ctx context.Context, c IndexedCapture, index backupIndex) (result BackupImage, err error) {
	total, err := c.CaptureBytes(ctx)
	if err != nil {
		return nil, err
	}
	if e.stateDir != "" {
		if err := os.MkdirAll(e.stateDir, 0700); err != nil {
			return nil, err
		}
	}
	// Keep the sparse metadata check file on disk-backed stateDir rather than /tmp (tmpfs).
	meta, err := os.CreateTemp(e.stateDir, "nex-backup-check-")
	if err != nil {
		return nil, err
	}
	var src *nbdExport
	var image *backupImage
	defer func() {
		if result == nil {
			if src != nil {
				err = errors.Join(err, src.close())
			}
			if image != nil {
				err = errors.Join(err, image.runs.close())
			}
			meta.Close()
		}
	}()
	// A crash must release this sparse file even during a long upload.
	if err := os.Remove(meta.Name()); err != nil {
		return nil, err
	}
	src, err = openNBDExport(ctx, c.Disk, total)
	if err != nil {
		return nil, err
	}
	image = &backupImage{
		dst:      c.Dest,
		metadata: meta,
		next:     backupIndexBlock,
		current:  -1,
		runs:     qcowRunStore{stateDir: e.stateDir},
	}
	var bodySeed maphash.Seed
	if c.Dest == nil {
		bodySeed = maphash.MakeSeed()
		image.pass1BodyHash.SetSeed(bodySeed)
	}
	if err := copyChangedBlocks(ctx, c, index, image, src, total); err != nil {
		return nil, err
	}
	if c.Dest != nil {
		err = src.close()
		src = nil
		if err != nil {
			return nil, err
		}
	} else if err := src.closeExtraClients(); err != nil {
		return nil, err
	}
	if err := image.finish(ctx, c.Disk.Bytes, c.Backing); err != nil {
		return nil, err
	}
	if err := index.save(e.backupIndexPath(c.VMID, c.Scope, c.Point, c.Disk.Target)); err != nil {
		return nil, err
	}
	if c.Dest != nil {
		return nil, nil
	}
	if err := image.runs.finish(); err != nil {
		return nil, err
	}
	d := &indexedDisk{
		src:          src,
		metadata:     meta,
		runs:         image.runs,
		size:         image.next,
		headerHash:   image.headerHash,
		pass1BodySum: image.pass1BodyHash.Sum64(),
		fullHash:     sha256.New(),
	}
	d.buf = &d.bufs[0]
	d.prefetchBuf = &d.bufs[1]
	d.pass2BodyHash.SetSeed(bodySeed)
	return d, nil
}

type indexedChunk struct {
	reqOff     int64
	start, end int64
	err        error
}

type indexedDisk struct {
	mu            sync.Mutex
	src           *nbdExport
	metadata      *os.File
	runs          qcowRunStore
	size          int64
	bufs          [2][nbdChunk]byte
	buf           *[nbdChunk]byte
	start, end    int64
	prefetchBuf   *[nbdChunk]byte
	prefetch      chan indexedChunk
	ready         indexedChunk
	hashed        int64
	headerHash    [sha256.Size]byte
	pass1BodySum  uint64
	pass2BodyHash maphash.Hash
	fullHash      hash.Hash
}

func (d *indexedDisk) Size() int64 { return d.size }

func (d *indexedDisk) waitPrefetch() {
	if d.prefetch != nil {
		d.ready = <-d.prefetch
		d.prefetch = nil
	}
}

func (d *indexedDisk) startPrefetch(off int64) {
	if off >= d.size || d.prefetch != nil {
		return
	}
	ch := make(chan indexedChunk, 1)
	buf := d.prefetchBuf
	d.prefetch = ch
	go func() {
		start, end, err := d.readChunk(buf, off)
		ch <- indexedChunk{reqOff: off, start: start, end: end, err: err}
	}()
}

func (d *indexedDisk) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.src == nil {
		return nil
	}
	d.waitPrefetch()
	d.ready = indexedChunk{}
	err := errors.Join(d.src.close(), d.metadata.Close(), d.runs.close())
	d.src = nil
	return err
}

// readChunk fills dst with the contiguous data or metadata chunk starting at
// the cluster containing off. Callers must serialize access to d.src.clients[0].
func (d *indexedDisk) readChunk(dst *[nbdChunk]byte, off int64) (start, end int64, err error) {
	cluster := uint32(off / backupIndexBlock)
	r, ok, err := d.runs.lookup(cluster)
	if err != nil {
		return 0, 0, err
	}
	start = int64(cluster) * backupIndexBlock
	end = min(start+nbdChunk, d.size)
	if ok && r.imageCluster <= cluster {
		end = min(end, int64(r.imageCluster+r.count)*backupIndexBlock)
		guest := int64(r.guestBlock+cluster-r.imageCluster) * backupIndexBlock
		client := &d.src.clients[0]
		n := min(end-start, client.size-guest)
		if err := client.request(nbdCmdRead, guest, dst[:n]); err != nil {
			return 0, 0, err
		}
		clear(dst[n : end-start])
	} else {
		if ok {
			end = min(end, int64(r.imageCluster)*backupIndexBlock)
		}
		if _, err := d.metadata.ReadAt(dst[:end-start], start); err != nil {
			return 0, 0, err
		}
		if start == 0 && sha256.Sum256(dst[:backupIndexBlock]) != d.headerHash {
			return 0, 0, errors.New("backup image header changed between capture and upload")
		}
	}
	return start, end, nil
}

// chunk returns the rest of a buffered range starting at off. HTTP reads are
// much smaller than an NBD request, and may restart anywhere in the image.
func (d *indexedDisk) chunk(off int64) ([]byte, error) {
	if off >= d.start && off < d.end {
		return d.buf[off-d.start : d.end-d.start], nil
	}
	d.waitPrefetch()
	if d.ready.end > 0 || d.ready.err != nil {
		ready := d.ready
		d.ready = indexedChunk{}
		if ready.err == nil && off >= ready.start && off < ready.end {
			d.buf, d.prefetchBuf = d.prefetchBuf, d.buf
			d.start, d.end = ready.start, ready.end
			d.startPrefetch(d.end)
			return d.buf[off-d.start : d.end-d.start], nil
		}
		if ready.err != nil && off/backupIndexBlock == ready.reqOff/backupIndexBlock {
			d.end = 0
			return nil, ready.err
		}
	}
	d.end = 0 // a failed fill also invalidates the previous range
	start, end, err := d.readChunk(d.buf, off)
	if err != nil {
		return nil, err
	}
	d.start, d.end = start, end
	d.startPrefetch(d.end)
	return d.buf[off-start : end-start], nil
}

func (d *indexedDisk) hash(p []byte) {
	d.fullHash.Write(p)
	if skip := max(0, backupIndexBlock-d.hashed); skip < int64(len(p)) {
		_, _ = d.pass2BodyHash.Write(p[skip:])
	}
	d.hashed += int64(len(p))
}

func (d *indexedDisk) ReadAt(p []byte, off int64) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.src == nil {
		return 0, os.ErrClosed
	}
	if off < 0 {
		return 0, os.ErrInvalid
	}
	n := 0
	for n < len(p) {
		if off >= d.size {
			return n, io.EOF
		}
		data, err := d.chunk(off)
		if err != nil {
			return n, err
		}
		count := copy(p[n:], data)
		// Count only new contiguous bytes, even on overlapping retries.
		if off <= d.hashed && d.hashed < off+int64(count) {
			d.hash(data[d.hashed-off : count])
		}
		n += count
		off += int64(count)
	}
	return n, nil
}

func (d *indexedDisk) Digest(ctx context.Context) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.src == nil {
		return "", os.ErrClosed
	}
	// A recovered upload may have succeeded before we sent the whole body.
	for d.hashed < d.size {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		data, err := d.chunk(d.hashed)
		if err != nil {
			return "", err
		}
		d.hash(data)
	}
	if d.pass2BodyHash.Sum64() != d.pass1BodySum {
		return "", errors.New("backup image changed between capture and upload")
	}
	return hex.EncodeToString(d.fullHash.Sum(nil)), ctx.Err()
}
