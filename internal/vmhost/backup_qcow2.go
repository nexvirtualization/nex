// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"runtime"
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

type backupImage struct {
	dst      io.WriterAt
	metadata *os.File
	next     int64
	l1, l2   [backupIndexBlock]byte
	current  int64
}

func (w *backupImage) append(p []byte) error {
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
	// w.metadata stays open until the caller's defer meta.Close() (and KeepAlive below),
	// keeping /proc/<pid>/fd/<fd> valid and unrecycled for qemu-img check.
	path := fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), w.metadata.Fd())
	_, err := run(ctx, "qemu-img", "check", "-q", "-f", "qcow2", detachedImage(path))
	runtime.KeepAlive(w.metadata)
	if err != nil {
		return fmt.Errorf("captured backup image failed qemu-img check: %w", err)
	}
	w.next = 0
	return w.append(header)
}

func writeBackupImage(ctx context.Context, stateDir string, c IndexedCapture, index backupIndex) error {
	if stateDir != "" {
		if err := os.MkdirAll(stateDir, 0700); err != nil {
			return err
		}
	}
	// Keep the sparse metadata check file on disk-backed stateDir rather than /tmp (tmpfs).
	meta, err := os.CreateTemp(stateDir, "nex-backup-check-")
	if err != nil {
		return err
	}
	defer meta.Close()
	// A crash must release this sparse file even during a long upload.
	if err := os.Remove(meta.Name()); err != nil {
		return err
	}
	image := &backupImage{dst: c.Dest, metadata: meta, next: backupIndexBlock, current: -1}
	if err := copyChangedBlocks(ctx, c, index, image); err != nil {
		return err
	}
	return image.finish(ctx, c.Disk.Bytes, c.Backing)
}
