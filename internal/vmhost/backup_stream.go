// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// BackupStream captures one frozen disk. The image size and digest are known
// only after the repository has returned every byte.
type BackupStream struct {
	Target   string
	MaxBytes int64
	Capture  func(context.Context, io.WriterAt) error
}

// BackupStreamOptions controls part size, upload concurrency and the verification stage.
// Files and SFTP use the default of one 8 MiB write at a time. S3 sets Multipart
// and Concurrency to pipeline uploads within its 10,000-part limit.
type BackupStreamOptions struct {
	Multipart   bool
	Concurrency int
	VerifyStage string
	// Upload sends the completed staging file while Send verifies it independently.
	// The caller may publish only after Send returns the verified digest.
	Upload func(context.Context, int64) error
}

// firstPart is 8 MiB (2*hashBlock) so p.first doubles as the pair of 4 MiB buffers passed to
// readHashBlocks during read-back verification. Both invariants (firstPart >= 2*hashBlock and
// firstPart%hashBlock == 0) are required for verify's part-boundary alignment.
const (
	firstPart             = 2 * hashBlock
	maxStreamBufferBudget = 256 << 20
)

// Compile-time guard for the coupling between firstPart and readHashBlocks.
var _ [firstPart % hashBlock]struct{}

// Keep the first part small while allowing the other 9,999 parts to cover
// even a fully allocated disk. Align each part to a read-back buffer.
func backupPartSize(limit int64) int64 {
	const unit = 9999 * hashBlock
	return max(firstPart, ((limit-firstPart+unit-1)/unit)*hashBlock)
}

type partResult struct {
	number int32
	sum    [sha256.Size]byte
	buf    []byte
	err    error
}

type backupParts struct {
	ctx                   context.Context
	cancelCapture         context.CancelFunc
	put                   func(part int32, offset int64, data []byte) error
	first, body           []byte
	free                  [][]byte
	done                  chan partResult
	inFlight              int
	inFlightLimit         int
	syncFlush             bool
	nextPart              int32
	size, limit, partSize int64
	sums                  [][sha256.Size]byte
	err                   error
	header                bool
}

func (p *backupParts) record(res partResult) {
	p.inFlight--
	p.sums[res.number-1] = res.sum
	if res.err != nil && p.err == nil {
		p.err = res.err
	}
	p.free = append(p.free, res.buf[:0])
}

func (p *backupParts) reapReady() {
	for p.inFlight > 0 {
		select {
		case res := <-p.done:
			p.record(res)
		default:
			return
		}
	}
}

func (p *backupParts) reapOne() {
	if p.inFlight == 0 {
		return
	}
	p.record(<-p.done)
}

func (p *backupParts) waitAll() error {
	for p.inFlight > 0 {
		p.reapOne()
	}
	return p.err
}

// Send body parts concurrently up to inFlightLimit while staying within
// maxStreamBufferBudget. The largest parts (>128 MiB) reuse one buffer synchronously.
func (p *backupParts) flush() error {
	p.reapReady()
	if p.err != nil || len(p.body) == 0 {
		return p.err
	}
	for p.inFlight >= p.inFlightLimit {
		p.reapOne()
		if p.err != nil {
			return p.err
		}
	}
	data, number, offset := p.body, p.nextPart, p.size-int64(len(p.body))
	p.body = nil
	p.nextPart++
	p.sums = append(p.sums, [sha256.Size]byte{})
	p.inFlight++
	go func() {
		sum := sha256.Sum256(data)
		err := p.put(number, offset, data)
		if err != nil && p.cancelCapture != nil {
			p.cancelCapture()
		}
		p.done <- partResult{number: number, sum: sum, buf: data[:0], err: err}
	}()
	if p.syncFlush {
		p.reapOne()
		return p.err
	}
	return nil
}

func (p *backupParts) WriteAt(data []byte, offset int64) (int, error) {
	if err := p.ctx.Err(); err != nil {
		return 0, err
	}
	if p.header {
		return 0, errors.New("backup wrote past its final header")
	}
	if offset == 0 && len(data) == backupIndexBlock {
		p.header = true
		return copy(p.first, data), nil
	}
	n := len(data)
	if offset != p.size || int64(n) > p.limit-offset {
		return 0, errors.New("unexpected backup disk offset or length")
	}
	if p.size < firstPart {
		count := min(n, firstPart-len(p.first))
		p.first = append(p.first, data[:count]...)
		p.size += int64(count)
		data = data[count:]
	}
	for len(data) > 0 {
		if p.body == nil {
			p.reapReady()
			if p.err != nil {
				return n - len(data), p.err
			}
			if len(p.free) > 0 {
				last := len(p.free) - 1
				p.body = p.free[last][:0]
				p.free = p.free[:last]
			} else {
				// Grow lazily from firstPart up to partSize so small incrementals on
				// large disks do not allocate full 128–256 MiB part buffers.
				p.body = make([]byte, 0, min(p.partSize, firstPart))
			}
		}
		if int64(len(p.body)) < p.partSize && len(p.body) == cap(p.body) {
			nextCap := min(p.partSize, int64(cap(p.body))*2)
			grown := make([]byte, len(p.body), nextCap)
			copy(grown, p.body)
			p.body = grown
		}
		room := min(int64(cap(p.body)), p.partSize) - int64(len(p.body))
		count := int(min(int64(len(data)), room))
		p.body = append(p.body, data[:count]...)
		p.size += int64(count)
		data = data[count:]
		if int64(len(p.body)) == p.partSize {
			if err := p.flush(); err != nil {
				return n - len(data), err
			}
		}
	}
	return n, nil
}

// Send holds the first part until the header is final. put must consume each
// slice before it returns and must be safe for concurrent calls when Concurrency > 1.
// read finishes the upload and opens the saved file.
func (s BackupStream) Send(ctx context.Context, put func(part int32, offset int64, data []byte) error,
	read func(size int64) (io.ReadCloser, error), opts ...BackupStreamOptions) (int64, string, error) {
	var opt BackupStreamOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	if s.MaxBytes < backupIndexBlock || (opt.Multipart && s.MaxBytes > firstPart+9999*int64(256<<20)) || s.Capture == nil {
		return 0, "", errors.New("invalid backup stream or disk too large")
	}
	partSize := int64(firstPart)
	if opt.Multipart {
		partSize = backupPartSize(s.MaxBytes)
	}
	concurrency := max(opt.Concurrency, 1)
	maxBufs := max(1, int(maxStreamBufferBudget/partSize))
	syncFlush := maxBufs == 1
	inFlightLimit := 1
	if !syncFlush {
		inFlightLimit = min(concurrency, maxBufs-1)
	}
	captureCtx, cancelCapture := context.WithCancel(ctx)
	defer cancelCapture()
	p := backupParts{
		ctx:           captureCtx,
		cancelCapture: cancelCapture,
		put:           put,
		first:         make([]byte, backupIndexBlock, firstPart),
		done:          make(chan partResult, inFlightLimit),
		inFlightLimit: inFlightLimit,
		syncFlush:     syncFlush,
		nextPart:      2,
		size:          backupIndexBlock,
		limit:         s.MaxBytes,
		partSize:      partSize,
		sums:          make([][sha256.Size]byte, 1),
	}
	captureErr := s.Capture(captureCtx, &p)
	waitErr := p.waitAll()
	cancelCapture()
	if waitErr != nil {
		if captureErr != nil && !errors.Is(captureErr, context.Canceled) {
			return 0, "", errors.Join(captureErr, waitErr)
		}
		return 0, "", waitErr
	}
	if captureErr != nil {
		return 0, "", captureErr
	}
	if !p.header || p.size == backupIndexBlock {
		return 0, "", errors.New("backup image is incomplete")
	}
	if err := ctx.Err(); err != nil {
		return 0, "", err
	}
	if err := errors.Join(p.flush(), p.waitAll()); err != nil {
		return 0, "", err
	}
	p.sums[0] = sha256.Sum256(p.first)
	if err := put(1, 0, p.first); err != nil {
		return 0, "", err
	}
	// Release body upload buffers before finalization and read-back verification.
	p.body = nil
	p.free = nil

	body, err := read(p.size)
	if err != nil {
		return 0, "", err
	}
	progress := TransferProgressFrom(ctx)
	var closeOnce sync.Once
	var closeErr error
	closeBody := func() error {
		closeOnce.Do(func() { closeErr = body.Close() })
		return closeErr
	}
	runCtx := ctx
	verify := progress
	var uploaded chan struct{}
	var cancel context.CancelCauseFunc
	if opt.Upload == nil {
		progress.BeginStage(protocol.BackupProgressVerify, opt.VerifyStage, p.size)
	} else {
		// The first failure (upload, verify, or parent cancellation) cancels the sibling and becomes context.Cause(runCtx).
		runCtx, cancel = context.WithCancelCause(ctx)
		defer cancel(nil)
		verify = progress.beginVerifiedUpload(p.size)
		uploaded = make(chan struct{})
		stop := context.AfterFunc(runCtx, func() { _ = closeBody() })
		defer stop()
		go func() {
			err := opt.Upload(runCtx, p.size)
			if err != nil {
				cancel(err)
			}
			close(uploaded)
		}()
	}
	p.ctx = runCtx
	digest, err := p.verify(&managedContextReader{runCtx, verify.Reader(body)}, func() { _ = closeBody() })
	p.first = nil
	p.sums = nil
	err = errors.Join(err, closeBody())
	if uploaded != nil {
		progress.finishVerification()
		if err != nil {
			cancel(err)
		}
		<-uploaded
		err = context.Cause(runCtx)
	}
	if err != nil {
		return 0, "", err
	}
	return p.size, digest, nil
}

func (p *backupParts) verify(r io.Reader, abort func()) (string, error) {
	full, part := sha256.New(), sha256.New()
	// The reader prefetches the next block while these two hashes run.
	// Part boundaries align with read blocks, except for the final short read.
	var index int
	var offset int64
	end := min(p.size, int64(firstPart))
	done := make(chan struct{})
	hash := func(data []byte) error {
		go func() { full.Write(data); done <- struct{}{} }()
		part.Write(data)
		offset += int64(len(data))
		var mismatch error
		if offset == end && index < len(p.sums) {
			if !bytes.Equal(part.Sum(nil), p.sums[index][:]) {
				mismatch = fmt.Errorf("the repository returned different data for backup part %d", index+1)
			}
			index++
			part.Reset()
			end = min(end+p.partSize, p.size)
		}
		<-done
		return mismatch
	}
	n, err := readHashBlocks(io.LimitReader(r, p.size), p.first[:2*hashBlock], abort, hash)
	if err != nil {
		return "", err
	}
	if n != p.size || index != len(p.sums) {
		return "", io.ErrUnexpectedEOF
	}

	if _, err := io.CopyN(io.Discard, r, 1); err != io.EOF {
		if err != nil {
			return "", err
		}
		return "", errors.New("the repository returned extra backup data")
	}
	return hex.EncodeToString(full.Sum(nil)), p.ctx.Err()
}
