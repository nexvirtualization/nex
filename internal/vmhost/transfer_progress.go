// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"io"
	"math"
	"os"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// TransferProgress observes the stages and bytes moved by one backup or restore run on this host. It is
// never persisted. A nil tracker ignores everything, so code run without one is unchanged.
type TransferProgress struct {
	mu           sync.Mutex
	now          func() time.Time
	operation    string
	phase        string
	stage        string
	done         int64
	total        int64
	updated      time.Time // last activity or start of the phase or stage
	counted      time.Time // last count change, independent of request activity
	sampled      int64     // done at the last rate sample
	sampledAt    time.Time
	rate         float64
	started      time.Time
	elapsed      map[string]time.Duration
	verification *TransferProgress // local read-back while the main counter follows Drive
	step         progressStep
	percent      float64 // of the whole run; never goes back
}

// progressStep is the part of a run's percentage its current work fills.
type progressStep struct {
	from, to     float64
	bytes, moved int64
}

func NewTransferProgress(operationID string) *TransferProgress {
	return &TransferProgress{operation: operationID, now: time.Now, elapsed: make(map[string]time.Duration)}
}

type transferProgressKey struct{}

func WithTransferProgress(ctx context.Context, p *TransferProgress) context.Context {
	return context.WithValue(ctx, transferProgressKey{}, p)
}

// TransferProgressFrom returns the run's tracker, or nil when ctx carries none.
func TransferProgressFrom(ctx context.Context) *TransferProgress {
	p, _ := ctx.Value(transferProgressKey{}).(*TransferProgress)
	return p
}

// Step maps bytes transferred across phases to the percentage range [from, to].
// Without a positive byte count, progress follows the current phase.
func (p *TransferProgress) Step(from, to float64, bytes int64) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.step = progressStep{from: from, to: to, bytes: bytes}
	p.percent = max(p.percent, from)
}

// Begin starts phase with done of total bytes already moved; a total of 0 is unknown.
// Repeating the current phase and total with a count that has not gone back continues it.
func (p *TransferProgress) Begin(phase string, done, total int64) {
	p.begin(phase, "", done, total)
}

// BeginStage starts a named step within a phase. Pass zero for a step with no byte total.
func (p *TransferProgress) BeginStage(phase, stage string, total int64) {
	p.begin(phase, stage, 0, total)
}

func (p *TransferProgress) begin(phase, stage string, done, total int64) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if total < 0 || total > 1<<50 {
		total = 0
	}
	if phase == p.phase && stage == p.stage && total == p.total && done >= p.done {
		p.set(done)
		return
	}
	done = max(done, 0)
	if total > 0 {
		done = min(done, total)
	}
	now := p.now()
	if p.phase != "" {
		p.elapsed[p.phase] = p.duration(p.phase, now)
	}
	p.started = now
	p.phase, p.stage, p.total, p.done = phase, stage, total, min(done, 1<<50)
	if total == 0 {
		p.rate = 0
	} // Otherwise the last rate stands until this phase has its own.
	p.updated = now
	p.counted = p.updated
	p.sampled, p.sampledAt = p.done, p.updated
}

func (p *TransferProgress) duration(phase string, now time.Time) time.Duration {
	d := p.elapsed[phase]
	if p.phase == phase {
		if p.total > 0 && p.done == p.total {
			now = p.counted
		}
		d += now.Sub(p.started)
	}
	return d
}

func (p *TransferProgress) beginVerifiedUpload(size int64) *TransferProgress {
	if p == nil {
		return nil
	}
	p.Begin(protocol.BackupProgressUpload, 0, size)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rate = 0
	v := NewTransferProgress(p.operation)
	v.now = p.now
	v.Begin(protocol.BackupProgressVerify, 0, size)
	p.verification = v
	return v
}

func (p *TransferProgress) finishVerification() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	v := p.verification
	if v == nil {
		return
	}
	v.mu.Lock()
	phase := v.phase
	elapsed := v.duration(phase, p.now())
	done := v.done
	updated := v.updated
	v.mu.Unlock()
	p.elapsed[phase] += elapsed
	p.step.moved += done
	p.updatePercent(0)
	if updated.After(p.updated) {
		p.updated = updated
	}
	p.verification = nil
}

// Add counts n more bytes of the current phase.
func (p *TransferProgress) Add(n int64) {
	if p == nil || n <= 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.set(p.done + n)
}

// set records done, which never goes back within a phase, and at most once a second
// smooths the rate over the interval since the last sample, as isoProgressReader does.
func (p *TransferProgress) set(done int64) {
	if p.total > 0 {
		done = min(done, p.total)
	}
	done = min(done, 1<<50)
	if done <= p.done {
		return
	}
	now := p.now()
	p.step.moved += done - p.done
	p.done, p.updated, p.counted = done, now, now
	p.updatePercent(0)
	elapsed := now.Sub(p.sampledAt)
	if elapsed < time.Second {
		return
	}
	instant := float64(p.done-p.sampled) / elapsed.Seconds()
	if p.rate == 0 {
		p.rate = instant
	} else {
		p.rate = p.rate*0.6 + instant*0.4
	}
	p.sampled, p.sampledAt = p.done, now
}

func (p *TransferProgress) updatePercent(extra int64) {
	moved, of := p.step.moved+extra, p.step.bytes
	if of <= 0 {
		moved, of = p.done, p.total
	}
	if of > 0 {
		p.percent = max(p.percent, p.step.from+(p.step.to-p.step.from)*min(1, float64(moved)/float64(of)))
	}
}

// span maps a percentage onto the next size bytes of the current phase.
func (p *TransferProgress) span(size int64) func(percent float64) {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	base := p.done
	p.mu.Unlock()
	return func(percent float64) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.set(base + int64(percent/100*float64(size)))
	}
}

// alive records that bytes are moving although the count has not changed, for a command that
// prints its count only in whole percent steps.
func (p *TransferProgress) alive() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.phase != "" {
		p.updated = p.now()
	}
}

func (p *TransferProgress) aliveAt(now time.Time) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.phase != "" && now.After(p.updated) {
		p.updated = now
	}
}

// fullPhaseGrace is how long a phase may show its whole total before it counts as unmeasured.
const fullPhaseGrace = 2 * time.Second

// Snapshot is the current sample, if a phase has begun. The rate reads 0 once no byte has
// moved for 10 s. A run still working after a phase moved all its bytes (a check or a merge it
// cannot measure) reports no total, so nobody sees a finished bar on unfinished work.
func (p *TransferProgress) Snapshot() (protocol.BackupProgress, bool) {
	if p == nil {
		return protocol.BackupProgress{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.phase == "" {
		return protocol.BackupProgress{}, false
	}
	now := p.now()
	rate := min(int64(p.rate), 1<<50)
	// A live request or a simultaneous verification need not mean Drive
	// confirmed any more bytes.
	last := p.updated
	if p.phase == protocol.BackupProgressUpload {
		last = p.counted
	}
	if now.Sub(last) > 10*time.Second {
		rate = 0
	}
	total := p.total
	if p.done == total && now.Sub(p.counted) > fullPhaseGrace {
		total, rate = 0, 0
	}
	sample := protocol.BackupProgress{OperationID: p.operation, Phase: p.phase, Stage: p.stage, DoneBytes: p.done, TotalBytes: total,
		BytesPerSecond: rate, ObservedAt: p.updated.UTC()}
	verify := p.duration(protocol.BackupProgressVerify, now)
	if v := p.verification; v != nil {
		other, _ := v.Snapshot()
		p.updatePercent(other.DoneBytes)
		verify += time.Duration(other.VerifySeconds) * time.Second
		if p.done == p.total {
			sample = other
		} else {
			sample.Verifying = true
			if other.ObservedAt.After(sample.ObservedAt) {
				sample.ObservedAt = other.ObservedAt
			}
		}
	}
	sample.CaptureSeconds = int64(p.duration(protocol.BackupProgressCapture, now) / time.Second)
	sample.VerifySeconds = int64(verify / time.Second)
	sample.UploadSeconds = int64(p.duration(protocol.BackupProgressUpload, now) / time.Second)
	percent := 0
	if p.step.to > 0 {
		percent = max(1, min(99, int(p.percent))) // an unfinished run is never at 100
	}
	sample.Percent = percent
	return sample, true
}

// Reader counts what is read through r as bytes of the current phase.
func (p *TransferProgress) Reader(r io.Reader) io.Reader {
	if p == nil {
		return r
	}
	return progressReader{r: r, p: p}
}

type progressReader struct {
	r io.Reader
	p *TransferProgress
}

func (r progressReader) Read(b []byte) (int, error) {
	n, err := r.r.Read(b)
	r.p.Add(int64(n))
	return n, err
}

const uploadAliveInterval = time.Second

// UploadReader keeps a long request active. Only the repository's acknowledgement advances done.
func (p *TransferProgress) UploadReader(r io.ReaderAt) io.ReaderAt {
	if p == nil {
		return r
	}
	u := &uploadReader{ReaderAt: r, p: p}
	u.lastAlive.Store(math.MinInt64)
	return u
}

type uploadReader struct {
	io.ReaderAt
	p         *TransferProgress
	lastAlive atomic.Int64 // UnixNano of the last alive update, or math.MinInt64 before the first read
}

func (r *uploadReader) ReadAt(b []byte, offset int64) (int, error) {
	n, err := r.ReaderAt.ReadAt(b, offset)
	if n > 0 {
		now := r.p.now()
		ns := now.UnixNano()
		last := r.lastAlive.Load()
		if last == math.MinInt64 || ns < last || ns-last >= int64(uploadAliveInterval) {
			if r.lastAlive.CompareAndSwap(last, ns) {
				r.p.aliveAt(now)
			}
		}
	}
	return n, err
}

// ProgressFile is what uploaders need of an artifact file: ReadAt and Seek to send parts in
// parallel, Stat to size concurrent writes.
type ProgressFile interface {
	io.ReadSeeker
	io.ReaderAt
	Stat() (os.FileInfo, error)
}

// File begins phase over f's size and counts every byte read from f.
func (p *TransferProgress) File(phase string, f *os.File) ProgressFile {
	if p == nil {
		return f
	}
	var size int64
	if info, err := f.Stat(); err == nil {
		size = info.Size()
	}
	p.Begin(phase, 0, size)
	return progressFile{f: f, p: p}
}

type progressFile struct {
	f *os.File
	p *TransferProgress
}

func (f progressFile) Read(b []byte) (int, error) {
	n, err := f.f.Read(b)
	f.p.Add(int64(n))
	return n, err
}

func (f progressFile) ReadAt(b []byte, off int64) (int, error) {
	n, err := f.f.ReadAt(b, off)
	f.p.Add(int64(n))
	return n, err
}

func (f progressFile) Seek(offset int64, whence int) (int64, error) { return f.f.Seek(offset, whence) }

func (f progressFile) Stat() (os.FileInfo, error) { return f.f.Stat() }

// syncCopiedFile flushes a copy's data to its storage. Tests replace it.
var syncCopiedFile = (*os.File).Sync

// copyFileCounted keeps the kernel copy path through os.File.ReadFrom.
// Count only flushed chunks because the page cache can accept a whole file
// in seconds while network storage is still writing it.
func copyFileCounted(ctx context.Context, out, in *os.File) error {
	progress := TransferProgressFrom(ctx)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := io.CopyN(out, in, 64<<20)
		if n > 0 {
			if syncErr := syncCopiedFile(out); syncErr != nil {
				return syncErr
			}
		}
		progress.Add(n)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

var qemuImgPercent = regexp.MustCompile(`^\s*\((\d+(?:\.\d+)?)/100%\)\s*$`)

// percentWriter keeps qemu-img's stdout as execCommand always does and reports every
// "(NN.NN/100%)" line it prints with -p; the lines end in \r, or \n when it finishes.
type percentWriter struct {
	out     *cappedOutput
	pending []byte
	report  func(percent float64)
}

func (w *percentWriter) Write(b []byte) (int, error) {
	n, err := w.out.Write(b)
	if err != nil {
		return n, err
	}
	w.pending = append(w.pending, b...)
	for {
		i := bytes.IndexAny(w.pending, "\r\n")
		if i < 0 {
			return n, nil
		}
		if match := qemuImgPercent.FindSubmatch(w.pending[:i]); match != nil {
			if percent, parseErr := strconv.ParseFloat(string(match[1]), 64); parseErr == nil && percent <= 100 {
				w.report(percent)
			}
		}
		w.pending = w.pending[i+1:]
	}
}

// commandWatch follows a qemu-img -p command: its percentages, and between them whether it is
// still reading or writing. On a large disk one percent step can take many minutes.
type commandWatch struct {
	percent func(float64)
	alive   func()
}

// commandIOPoll is how often a watched command's I/O counters are read.
var commandIOPoll = 5 * time.Second

// watchCommandIO calls alive after each poll in which the process read or wrote more bytes,
// until the returned stop is called.
func watchCommandIO(pid int, alive func()) (stop func()) {
	done := make(chan struct{})
	// Read once: stop does not wait for the goroutine, which may still be starting after it returns.
	poll := commandIOPoll
	go func() {
		ticker := time.NewTicker(poll)
		defer ticker.Stop()
		path := "/proc/" + strconv.Itoa(pid) + "/io"
		var last int64
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
			}
			if moved := processIOBytes(path); moved > last {
				last = moved
				alive()
			}
		}
	}()
	return func() { close(done) }
}

// processIOBytes is the rchar plus wchar a /proc/<pid>/io file reports, or 0 when unreadable.
func processIOBytes(path string) int64 {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	var moved int64
	for _, line := range bytes.Split(b, []byte("\n")) {
		if name, value, ok := bytes.Cut(line, []byte(": ")); ok && (string(name) == "rchar" || string(name) == "wchar") {
			n, _ := strconv.ParseInt(string(value), 10, 64)
			moved += n
		}
	}
	return moved
}

// runQemuImgProgress runs a qemu-img subcommand with -p, counting its progress as the next
// size bytes of the run's current phase. It moves a whole disk, so only ctx bounds it: a long
// copy is never cut short, and one that stops moving data is reported by the run's stall deadline.
func runQemuImgProgress(ctx context.Context, size int64, subcommand string, args ...string) ([]byte, error) {
	var watch *commandWatch
	if progress := TransferProgressFrom(ctx); progress != nil {
		watch = &commandWatch{percent: progress.span(size), alive: progress.alive}
	}
	return execCommand(ctx, "", append(os.Environ(), "LC_ALL=C"), nil, watch, "qemu-img", append([]string{subcommand, "-p"}, args...)...)
}
