// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestBackupPartSize(t *testing.T) {
	for _, limit := range []int64{firstPart, firstPart * 10000, firstPart*10000 + 1, BackupImageMaxBytes(2 << 40)} {
		part := backupPartSize(limit)
		if part < firstPart || part > 256<<20 || part%hashBlock != 0 || firstPart+9999*part < limit {
			t.Fatalf("part size %d for %d-byte image", part, limit)
		}
	}
	// Tiny incremental on a 2 TiB disk stays at firstPart instead of 216 MiB.
	if got := backupPartSize(BackupCaptureMaxBytes(2<<40, 10<<20, false)); got != firstPart {
		t.Fatalf("incremental part size = %d, want %d", got, firstPart)
	}
	// Large full 2 TiB disk scales above firstPart to stay within 10,000 parts.
	if got := backupPartSize(BackupImageMaxBytes(2 << 40)); got <= 128<<20 || got > 256<<20 {
		t.Fatalf("2 TiB part size = %d, want (128 MiB, 256 MiB]", got)
	}
}

func TestBackupStreamReadback(t *testing.T) {
	const size = 4*firstPart + backupIndexBlock
	data := make([]byte, size)
	data[0], data[firstPart], data[size-1] = 1, 2, 3
	want := sha256.Sum256(data)
	stream := BackupStream{Target: "vda", MaxBytes: size, Capture: func(_ context.Context, dst io.WriterAt) error {
		if _, err := dst.WriteAt(data[backupIndexBlock:], backupIndexBlock); err != nil {
			return err
		}
		_, err := dst.WriteAt(data[:backupIndexBlock], 0)
		return err
	}}
	for _, fault := range []string{"none", "header", "middle", "short", "long", "put", "read", "close"} {
		t.Run(fault, func(t *testing.T) {
			repo := make([]byte, size+1)
			var sent []int32
			put := func(number int32, offset int64, part []byte) error {
				sent = append(sent, number)
				if fault == "put" {
					return io.ErrClosedPipe
				}
				copy(repo[offset:], part)
				return nil
			}
			closeErr := errors.New("verify close failed")
			read := func(length int64) (io.ReadCloser, error) {
				if length != size || !slices.Equal(sent, []int32{2, 3, 4, 5, 1}) || !bytes.Equal(repo[:size], data) {
					t.Fatalf("read-back before complete upload: %d, %v", length, sent)
				}
				switch fault {
				case "header":
					repo[0]++
				case "middle":
					repo[firstPart]++
				case "short":
					length--
				case "long":
					length++
				case "read":
					return nil, io.ErrClosedPipe
				case "close":
					return errCloseReader{Reader: bytes.NewReader(repo[:length]), err: closeErr}, nil
				}
				return io.NopCloser(bytes.NewReader(repo[:length])), nil
			}
			p := NewTransferProgress("backup-1")
			n, sum, err := stream.Send(WithTransferProgress(t.Context(), p), put, read)
			if fault != "none" {
				if err == nil || n != 0 || sum != "" {
					t.Fatalf("accepted %s: %d %s %v", fault, n, sum, err)
				}
				if fault == "put" && (!errors.Is(err, io.ErrClosedPipe) || len(sent) != 1) {
					t.Fatalf("after write failure: %v %v", sent, err)
				}
				if fault == "close" && !errors.Is(err, closeErr) {
					t.Fatalf("close error lost: %v", err)
				}
				return
			}
			got, _ := p.Snapshot()
			if err != nil || n != size || sum != hex.EncodeToString(want[:]) || got.Phase != protocol.BackupProgressVerify || got.DoneBytes != size {
				t.Fatalf("result %d %s %v, progress %+v", n, sum, err, got)
			}
		})
	}
}

type errCloseReader struct {
	io.Reader
	err error
}

func (r errCloseReader) Close() error { return r.err }

type countingReadCloser struct {
	mu     sync.Mutex
	r      *bytes.Reader
	read   int64
	closed bool
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, io.ErrClosedPipe
	}
	n, err := c.r.Read(p)
	c.read += int64(n)
	return n, err
}

func (c *countingReadCloser) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return nil
}

func TestBackupStreamShortCircuitsOnPart1Mismatch(t *testing.T) {
	const size = 8 * firstPart
	data := make([]byte, size)
	data[0], data[size-1] = 1, 2
	stream := BackupStream{Target: "vda", MaxBytes: size, Capture: func(_ context.Context, dst io.WriterAt) error {
		if _, err := dst.WriteAt(data[backupIndexBlock:], backupIndexBlock); err != nil {
			return err
		}
		_, err := dst.WriteAt(data[:backupIndexBlock], 0)
		return err
	}}
	repo := make([]byte, size)
	var body *countingReadCloser
	_, _, err := stream.Send(t.Context(), func(_ int32, offset int64, part []byte) error {
		copy(repo[offset:], part)
		return nil
	}, func(length int64) (io.ReadCloser, error) {
		repo[0]++ // corrupt part 1
		body = &countingReadCloser{r: bytes.NewReader(repo[:length])}
		return body, nil
	})
	if err == nil {
		t.Fatal("corrupt part 1 accepted")
	}
	// Part 1 is 8 MiB and at most 1-2 prefetched 4 MiB blocks may have been read before stopping.
	if body.read >= size/2 {
		t.Fatalf("verify did not short-circuit on part 1 mismatch: read %d of %d bytes", body.read, size)
	}
}

func TestBackupStreamConcurrentMultipartAndCancellation(t *testing.T) {
	const size = 6*firstPart + backupIndexBlock
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i*31 + 7)
	}
	want := sha256.Sum256(data)

	t.Run("concurrent-multipart", func(t *testing.T) {
		repo := make([]byte, size)
		var mu sync.Mutex
		var inFlight, maxInFlight atomic.Int32
		release := make(chan struct{})
		var releaseOnce sync.Once
		stream := BackupStream{Target: "vda", MaxBytes: size, Capture: func(_ context.Context, dst io.WriterAt) error {
			if _, err := dst.WriteAt(data[backupIndexBlock:], backupIndexBlock); err != nil {
				return err
			}
			_, err := dst.WriteAt(data[:backupIndexBlock], 0)
			return err
		}}
		put := func(number int32, offset int64, part []byte) error {
			if number > 1 {
				cur := inFlight.Add(1)
				for {
					prev := maxInFlight.Load()
					if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
						break
					}
				}
				if cur >= 2 {
					releaseOnce.Do(func() { close(release) })
				}
				<-release
				inFlight.Add(-1)
			}
			mu.Lock()
			copy(repo[offset:], part)
			mu.Unlock()
			return nil
		}
		n, sum, err := stream.Send(t.Context(), put, func(length int64) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(repo[:length])), nil
		}, BackupStreamOptions{Multipart: true, Concurrency: 4})
		if err != nil || n != size || sum != hex.EncodeToString(want[:]) {
			t.Fatalf("concurrent send: %d %s %v", n, sum, err)
		}
		if maxInFlight.Load() < 2 {
			t.Fatalf("expected concurrent part uploads, max in-flight = %d", maxInFlight.Load())
		}
	})

	t.Run("cancel-mid-write", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		stream := BackupStream{Target: "vda", MaxBytes: size, Capture: func(cctx context.Context, dst io.WriterAt) error {
			if _, err := dst.WriteAt(data[backupIndexBlock:2*firstPart], backupIndexBlock); err != nil {
				return err
			}
			cancel()
			_, err := dst.WriteAt(data[2*firstPart:], 2*firstPart)
			return err
		}}
		_, _, err := stream.Send(ctx, func(int32, int64, []byte) error { return nil }, nil)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("mid-write cancel returned %v, want context.Canceled", err)
		}
	})

	t.Run("cancel-mid-verify", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		repo := make([]byte, size)
		stream := BackupStream{Target: "vda", MaxBytes: size, Capture: func(_ context.Context, dst io.WriterAt) error {
			if _, err := dst.WriteAt(data[backupIndexBlock:], backupIndexBlock); err != nil {
				return err
			}
			_, err := dst.WriteAt(data[:backupIndexBlock], 0)
			return err
		}}
		_, _, err := stream.Send(ctx, func(_ int32, offset int64, part []byte) error {
			copy(repo[offset:], part)
			return nil
		}, func(length int64) (io.ReadCloser, error) {
			return io.NopCloser(cancelAfterReader{r: bytes.NewReader(repo[:length]), limit: hashBlock, cancel: cancel}), nil
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("mid-verify cancel returned %v, want context.Canceled", err)
		}
	})
}

type cancelAfterReader struct {
	r      io.Reader
	read   int64
	limit  int64
	cancel context.CancelFunc
}

func (c cancelAfterReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.read += int64(n)
	if c.read >= c.limit {
		c.cancel()
	}
	return n, err
}

func TestBackupReadbackAtPartBoundary(t *testing.T) {
	part := make([]byte, firstPart)
	sum := sha256.Sum256(part)
	p := backupParts{ctx: t.Context(), partSize: firstPart, size: 2 * firstPart, first: make([]byte, firstPart), sums: [][sha256.Size]byte{sum, sum}}
	if _, err := p.verify(io.MultiReader(bytes.NewReader(part), bytes.NewReader(part)), nil); err != nil {
		t.Fatal(err)
	}
}

func TestBackupStreamRejectsIncompleteOrOversizedOutput(t *testing.T) {
	block := make([]byte, backupIndexBlock)
	for _, offsets := range [][]int64{{backupIndexBlock}, {0}, {2 * backupIndexBlock}, {backupIndexBlock, 2 * backupIndexBlock, 0}, {backupIndexBlock, 0, 0}} {
		stream := BackupStream{Target: "vda", MaxBytes: 2 * backupIndexBlock, Capture: func(_ context.Context, dst io.WriterAt) error {
			for _, offset := range offsets {
				if _, err := dst.WriteAt(block, offset); err != nil {
					return err
				}
			}
			return nil
		}}
		_, _, err := stream.Send(t.Context(), func(int32, int64, []byte) error { t.Fatal("sent invalid stream"); return nil }, nil)
		if err == nil {
			t.Fatalf("accepted invalid stream %v", offsets)
		}
	}
}

func TestBackupStreamOverlapsVerificationAndUpload(t *testing.T) {
	const size = 2 * backupIndexBlock
	data := bytes.Repeat([]byte{42}, size)
	stream := BackupStream{MaxBytes: size, Capture: func(ctx context.Context, w io.WriterAt) error {
		if _, err := w.WriteAt(data[backupIndexBlock:], backupIndexBlock); err != nil {
			return err
		}
		_, err := w.WriteAt(data[:backupIndexBlock], 0)
		return err
	}}
	for _, fault := range []string{"none", "verify", "upload", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			p := NewTransferProgress("backup-1")
			body, writer := io.Pipe()
			defer writer.Close()
			put := func(int32, int64, []byte) error { return nil }
			read := func(int64) (io.ReadCloser, error) { return body, nil }
			upload := func(uploadCtx context.Context, n int64) error {
				got, _ := p.Snapshot()
				if n != size || !got.Verifying || got.Phase != "upload" {
					t.Errorf("before verification: %+v", got)
				}
				if fault == "upload" {
					return io.ErrShortWrite
				}
				if fault == "cancel" {
					cancel()
					<-uploadCtx.Done()
					return uploadCtx.Err()
				}
				b := bytes.Clone(data)
				if fault == "verify" {
					b[0]++
				}
				if _, err := writer.Write(b); err != nil {
					return err
				}
				writer.Close()
				if fault == "verify" {
					<-uploadCtx.Done()
					return uploadCtx.Err()
				}
				return nil
			}
			n, digest, err := stream.Send(WithTransferProgress(ctx, p), put, read, BackupStreamOptions{Upload: upload})
			sum := sha256.Sum256(data)
			switch fault {
			case "none":
				if err != nil || n != size || digest != hex.EncodeToString(sum[:]) {
					t.Fatalf("upload: %d %q %v", n, digest, err)
				}
			case "cancel":
				if !errors.Is(err, context.Canceled) || n != 0 || digest != "" {
					t.Fatalf("cancel: %d %q %v", n, digest, err)
				}
			default:
				if ctx.Err() != nil || err == nil || n != 0 || digest != "" || fault == "upload" && !errors.Is(err, io.ErrShortWrite) || fault == "verify" && !strings.Contains(err.Error(), "different data") {
					t.Fatalf("%s: %d %q %v", fault, n, digest, err)
				}
			}
		})
	}
}
