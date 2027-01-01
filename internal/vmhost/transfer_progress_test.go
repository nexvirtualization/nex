// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func clockedProgress(start time.Time) (*TransferProgress, *time.Time) {
	now := start
	p := NewTransferProgress("backup-1")
	p.now = func() time.Time { return now }
	return p, &now
}

func TestTransferProgressSmoothsRateStallsAndResetsPerPhase(t *testing.T) {
	start := time.Date(2026, 10, 20, 12, 0, 0, 0, time.UTC)
	p, now := clockedProgress(start)
	if _, ok := p.Snapshot(); ok {
		t.Fatal("a sample before any phase began")
	}
	p.Begin(protocol.BackupProgressUpload, 0, 1000)
	*now = now.Add(500 * time.Millisecond)
	p.Add(50) // inside the first second: counted, not a rate sample
	if got, _ := p.Snapshot(); got.DoneBytes != 50 || got.BytesPerSecond != 0 || !got.ObservedAt.Equal(*now) {
		t.Fatalf("sub-second sample = %+v", got)
	}
	*now = start.Add(time.Second)
	p.Add(50) // 100 bytes in 1 s
	*now = now.Add(time.Second)
	p.Add(300) // 300 bytes in 1 s: 100*0.6 + 300*0.4
	got, ok := p.Snapshot()
	if !ok || got.Valid() != nil || got.DoneBytes != 400 || got.TotalBytes != 1000 || got.BytesPerSecond != 180 {
		t.Fatalf("smoothed sample = %+v (%v)", got, got.Valid())
	}
	// Stale after 10 s without a new byte.
	*now = now.Add(10 * time.Second)
	if got, _ := p.Snapshot(); got.BytesPerSecond == 0 {
		t.Fatalf("rate dropped inside the stall window: %+v", got)
	}
	*now = now.Add(time.Millisecond)
	if got, _ := p.Snapshot(); got.BytesPerSecond != 0 || got.DoneBytes != 400 {
		t.Fatalf("stalled sample = %+v", got)
	}
	p.Add(5000)
	if got, _ := p.Snapshot(); got.DoneBytes != 1000 {
		t.Fatalf("count passed its total: %+v", got)
	}

	// A qemu-img percent step can take minutes; bytes it is still moving keep the rate live.
	p.Begin(protocol.BackupProgressCapture, 0, 100<<20)
	*now = now.Add(20 * time.Second)
	p.span(100 << 20)(1)
	for range 10 {
		*now = now.Add(5 * time.Second)
		p.alive()
	}
	if got, _ := p.Snapshot(); got.Phase != protocol.BackupProgressCapture || got.DoneBytes != 1<<20 || got.BytesPerSecond == 0 || !got.ObservedAt.Equal(*now) {
		t.Fatalf("slow percent step read as stalled: %+v", got)
	}
	*now = now.Add(11 * time.Second)
	if got, _ := p.Snapshot(); got.BytesPerSecond != 0 {
		t.Fatalf("stalled step = %+v", got)
	}

	// A new phase starts its own count; repeating the phase and total continues it.
	p.Begin(protocol.BackupProgressCapture, 5<<20, 100<<20)
	if got, _ := p.Snapshot(); got.DoneBytes != 5<<20 {
		t.Fatalf("continued phase = %+v", got)
	}
	p.Begin(protocol.BackupProgressVerify, 0, 2000)
	if got, _ := p.Snapshot(); got.Phase != protocol.BackupProgressVerify || got.DoneBytes != 0 || got.TotalBytes != 2000 {
		t.Fatalf("new phase kept the old count: %+v", got)
	}
	p.Begin(protocol.BackupProgressVerify, 0, 2000)
	p.Add(10)
	p.Begin(protocol.BackupProgressVerify, 0, 2000)
	if got, _ := p.Snapshot(); got.DoneBytes != 0 {
		t.Fatalf("a second pass over an equal file continued the first: %+v", got)
	}

	var none *TransferProgress
	none.Begin(protocol.BackupProgressUpload, 0, 1)
	none.Add(1)
	if _, ok := none.Snapshot(); ok || TransferProgressFrom(context.Background()) != nil {
		t.Fatal("a missing tracker reported progress")
	}
}

// Progress and transfer rate span file and step boundaries within a backup.
func TestARunsPercentageNeverGoesBack(t *testing.T) {
	p, now := clockedProgress(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
	last := 0
	percent := func(want int) {
		t.Helper()
		got, _ := p.Snapshot()
		if got.Valid() != nil || got.Percent != want || got.Percent < last {
			t.Fatalf("after %d%% = %+v (%v), want %d%%", last, got, got.Valid(), want)
		}
		last = got.Percent
	}
	p.Step(0, 30, 0) // follows the phase
	p.Begin(protocol.BackupProgressCapture, 0, 1000)
	percent(1)
	*now = now.Add(time.Second)
	p.Begin(protocol.BackupProgressCapture, 500, 1000)
	percent(15)
	p.Step(50, 100, 2*400) // two files, each uploaded and read back
	for i := range 2 {
		for j, phase := range []string{protocol.BackupProgressUpload, protocol.BackupProgressVerify} {
			p.Begin(phase, 0, 200)
			if got, _ := p.Snapshot(); got.BytesPerSecond == 0 {
				t.Fatalf("the rate went away between steps: %+v", got)
			}
			*now = now.Add(time.Second)
			p.Add(200)
			percent(min(99, 50+25*i+12*(j+1)+j))
		}
	}
	*now = now.Add(time.Minute)
	percent(99) // still settling
}

func TestTransferProgressS3StagesKeepLegacyPhasesAndActivityTiming(t *testing.T) {
	start := time.Date(2026, 10, 20, 12, 0, 0, 0, time.UTC)
	p, now := clockedProgress(start)
	p.Begin(protocol.BackupProgressUpload, 0, 1000)
	*now = now.Add(time.Second)
	p.Add(1000)
	*now = now.Add(time.Second)
	p.BeginStage(protocol.BackupProgressUpload, protocol.BackupProgressS3Finalize, 0)
	finalizingAt := *now
	*now = now.Add(31 * time.Minute)
	p.BeginStage(protocol.BackupProgressUpload, protocol.BackupProgressS3Finalize, 0)
	finalize, _ := p.Snapshot()
	if finalize.Valid() != nil || finalize.DoneBytes != 0 || finalize.TotalBytes != 0 || finalize.BytesPerSecond != 0 || !finalize.ObservedAt.Equal(finalizingAt) {
		t.Fatalf("waiting for S3 changed progress or renewed the stall window: %+v", finalize)
	}
	p.BeginStage(protocol.BackupProgressVerify, protocol.BackupProgressS3Readback, 1000)
	*now = now.Add(time.Second)
	p.Add(300)
	readback, _ := p.Snapshot()
	if readback.Valid() != nil || readback.DoneBytes != 300 || readback.TotalBytes != 1000 || readback.BytesPerSecond != 300 || !readback.ObservedAt.Equal(*now) {
		t.Fatalf("readback did not measure bytes or activity: %+v", readback)
	}
	// An older peer ignores the optional field and still receives the phase and stall timestamp.
	for _, tc := range []struct {
		sample protocol.BackupProgress
		phase  string
	}{{finalize, "upload"}, {readback, "verify"}} {
		wire, err := json.Marshal(tc.sample)
		var legacy struct {
			Phase      string    `json:"phase"`
			ObservedAt time.Time `json:"observed_at"`
		}
		if err != nil || json.Unmarshal(wire, &legacy) != nil || legacy.Phase != tc.phase || !legacy.ObservedAt.Equal(tc.sample.ObservedAt) {
			t.Fatalf("legacy sample = %+v, want %s at %s", legacy, tc.phase, tc.sample.ObservedAt)
		}
	}
	for _, invalid := range []protocol.BackupProgress{
		{OperationID: "backup-1", Phase: "upload", Stage: "unknown", ObservedAt: start},
		{OperationID: "backup-1", Phase: "upload", Stage: protocol.BackupProgressS3Finalize, TotalBytes: 1000, ObservedAt: start},
		{OperationID: "backup-1", Phase: "upload", Stage: protocol.BackupProgressS3Readback, ObservedAt: start},
	} {
		if invalid.Valid() == nil {
			t.Fatalf("accepted inconsistent stage: %+v", invalid)
		}
	}
	p.Begin(protocol.BackupProgressVerify, 0, 1000)
	if local, _ := p.Snapshot(); local.Stage != "" || local.DoneBytes != 0 {
		t.Fatalf("local verification kept the previous readback sample: %+v", local)
	}
}

func TestPercentWriterParsesCarriageReturnStreamsAndKeepsTheCap(t *testing.T) {
	var reported []float64
	out := &cappedOutput{}
	w := &percentWriter{out: out, report: func(percent float64) { reported = append(reported, percent) }}
	stream := "    (0.00/100%)\r    (12.50/100%)\r    (100.00/100%)\nImages are identical.\n"
	for _, chunk := range []string{stream[:9], stream[9:24], stream[24:40], stream[40:]} {
		if _, err := w.Write([]byte(chunk)); err != nil {
			t.Fatal(err)
		}
	}
	if len(reported) != 3 || reported[0] != 0 || reported[1] != 12.5 || reported[2] != 100 {
		t.Fatalf("reported %v", reported)
	}
	if !strings.HasSuffix(out.String(), "Images are identical.\n") {
		t.Fatalf("stdout was not kept: %q", out.String())
	}
	if _, err := w.Write(make([]byte, 1<<20)); err == nil || err.Error() != "command output too large" {
		t.Fatalf("output cap = %v", err)
	}
}

func TestQemuImgProgressMapsPercentOntoTheDiskAndKeepsFailures(t *testing.T) {
	fakeCommand(t, "qemu-img", `[ "$2" = -p ] || exit 9
printf '    (0.00/100%%)\r    (50.00/100%%)\r    (100.00/100%%)\r\n'
if [ "$1" = compare ]; then echo 'qemu-img: Could not open source: No such file' >&2; exit 2; fi`)
	p := NewTransferProgress("backup-1")
	ctx := WithTransferProgress(context.Background(), p)
	p.Begin(protocol.BackupProgressCapture, 1000, 4000)
	if _, err := runQemuImgProgress(ctx, 2000, "convert", "-O", "qcow2", "/src", "/dst"); err != nil {
		t.Fatal(err)
	}
	if got, _ := p.Snapshot(); got.DoneBytes != 3000 || got.TotalBytes != 4000 {
		t.Fatalf("second disk of a two-disk capture = %+v", got)
	}
	_, want := run(context.Background(), "qemu-img", "compare", "-p", "/src", "/dst")
	_, err := runQemuImgProgress(ctx, 2000, "compare", "/src", "/dst")
	if err == nil || want == nil || err.Error() != want.Error() || !strings.Contains(err.Error(), "Could not open source") {
		t.Fatalf("failure = %v, plain run = %v", err, want)
	}
	if _, err := runQemuImgProgress(context.Background(), 2000, "convert", "/src", "/dst"); err != nil {
		t.Fatalf("convert without a tracker: %v", err)
	}
}

// A disk copy is bounded by its run, never by the native command cap, and while it moves data
// its progress stays observed between whole-percent steps; one that moves nothing does not.
func TestQemuImgProgressOutlivesTheCommandCapAndReportsLiveIO(t *testing.T) {
	previousCap, previousPoll := commandCap, commandIOPoll
	commandCap, commandIOPoll = 50*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { commandCap, commandIOPoll = previousCap, previousPoll })
	for _, tc := range []struct {
		name, script string
		live         bool
	}{
		{"moving", `printf '    (1.00/100%%)\r'; exec dd if=/dev/zero of=/dev/null bs=1 count=3000000 2>/dev/null`, true},
		{"silent", `printf '    (1.00/100%%)\r'; exec sleep 0.5`, false},
	} {
		fakeCommand(t, "qemu-img", tc.script)
		p := NewTransferProgress("backup-1")
		p.Begin(protocol.BackupProgressCapture, 0, 100<<20)
		begun, _ := p.Snapshot()
		started := time.Now()
		if _, err := runQemuImgProgress(WithTransferProgress(context.Background(), p), 100<<20, "convert", "/src", "/dst"); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		got, _ := p.Snapshot()
		if elapsed := time.Since(started); elapsed < 4*commandCap {
			t.Fatalf("%s: the copy took only %v; it does not show the cap was lifted", tc.name, elapsed)
		}
		// The 1 % step lands at once; only live I/O moves the observation later than that.
		if live := got.ObservedAt.Sub(begun.ObservedAt) > 4*commandIOPoll; live != tc.live || got.DoneBytes != 1<<20 {
			t.Fatalf("%s: observed %v after the start, sample %+v", tc.name, got.ObservedAt.Sub(begun.ObservedAt), got)
		}
	}
}

// The S3 uploader reads parts in parallel only from an io.ReaderAt and io.ReadSeeker, and an
// SFTP file writes concurrently only when its source reports a size.
func TestProgressFileKeepsUploaderInterfaces(t *testing.T) {
	path := filepath.Join(t.TempDir(), "disk.qcow2")
	if err := os.WriteFile(path, []byte("0123456789"), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	p := NewTransferProgress("backup-1")
	var body io.Reader = p.File(protocol.BackupProgressUpload, f)
	parts, ok := body.(interface {
		io.ReaderAt
		io.ReadSeeker
	})
	if !ok {
		t.Fatal("upload body lost io.ReaderAt or io.Seeker")
	}
	sized, ok := body.(interface{ Stat() (os.FileInfo, error) })
	if !ok {
		t.Fatal("upload body lost its size")
	}
	if info, err := sized.Stat(); err != nil || info.Size() != 10 {
		t.Fatalf("upload body size = %v", err)
	}
	if n, err := parts.ReadAt(make([]byte, 4), 6); n != 4 || err != nil {
		t.Fatalf("ReadAt = %d, %v", n, err)
	}
	if got, _ := p.Snapshot(); got.Phase != protocol.BackupProgressUpload || got.DoneBytes != 4 || got.TotalBytes != 10 {
		t.Fatalf("upload progress = %+v", got)
	}
}

func TestOverlappingBackupPhaseTimes(t *testing.T) {
	p, now := clockedProgress(time.Now())
	p.Step(0, 100, 300)
	p.Begin("capture", 0, 100)
	*now = now.Add(5 * time.Second)
	p.Add(100)
	verify := p.beginVerifiedUpload(100)
	*now = now.Add(2 * time.Second)
	verify.Add(50)
	p.Add(25)
	got, _ := p.Snapshot()
	if got.Valid() != nil || !got.Verifying || got.Phase != "upload" || got.DoneBytes != 25 || got.Percent != 58 || got.CaptureSeconds != 5 || got.VerifySeconds != 2 || got.UploadSeconds != 2 || got.BytesPerSecond != 12 {
		t.Fatalf("overlap: %+v", got)
	}
	*now = now.Add(time.Second)
	verify.Add(50)
	p.finishVerification()
	*now = now.Add(4 * time.Second)
	p.Add(75)
	got, _ = p.Snapshot()
	if got.Verifying || got.VerifySeconds != 3 || got.UploadSeconds != 7 || got.Percent != 99 {
		t.Fatalf("finished: %+v", got)
	}
	p.Begin("capture", 0, 100)
	*now = now.Add(2 * time.Second)
	p.Add(100)
	got, _ = p.Snapshot()
	if got.CaptureSeconds != 7 || got.UploadSeconds != 7 || got.VerifySeconds != 3 {
		t.Fatalf("second disk: %+v", got)
	}
}

func TestDriveReadsKeepUploadAliveWithoutCountingRetries(t *testing.T) {
	p, now := clockedProgress(time.Now())
	v := p.beginVerifiedUpload(100)
	r := p.UploadReader(strings.NewReader("abcdefgh"))
	p.Add(8)
	for range 3 {
		*now = now.Add(6 * time.Second)
		if _, err := r.ReadAt(make([]byte, 8), 0); err != nil {
			t.Fatal(err)
		}
		got, _ := p.Snapshot()
		if got.DoneBytes != 8 || !got.ObservedAt.Equal(*now) {
			t.Fatalf("request activity: %+v", got)
		}
	}
	p.Add(92)
	*now = now.Add(time.Second)
	v.Add(20)
	got, _ := p.Snapshot()
	if got.Phase != "verify" || got.Verifying || got.DoneBytes != 20 || got.UploadSeconds != 18 || got.VerifySeconds != 19 {
		t.Fatalf("verification outlasted upload: %+v", got)
	}
	v.Add(80)
	p.finishVerification()
}

func TestUploadRateRequiresNewConfirmedBytes(t *testing.T) {
	p, now := clockedProgress(time.Now())
	v := p.beginVerifiedUpload(100)
	*now = now.Add(time.Second)
	p.Add(10)
	if got, _ := p.Snapshot(); got.BytesPerSecond != 10 {
		t.Fatalf("confirmed rate: %+v", got)
	}
	*now = now.Add(11 * time.Second)
	v.Add(100)
	p.finishVerification()
	check := func() {
		t.Helper()
		got, _ := p.Snapshot()
		if got.DoneBytes != 10 || got.BytesPerSecond != 0 || !got.ObservedAt.Equal(*now) {
			t.Fatalf("stale upload: %+v", got)
		}
	}
	check()
	*now = now.Add(time.Second)
	_, _ = p.UploadReader(strings.NewReader("x")).ReadAt(make([]byte, 1), 0)
	check()
}

func TestTransferProgressNilUploadReaderAndFinishVerificationSafety(t *testing.T) {
	var none *TransferProgress
	src := strings.NewReader("hello")
	if got := none.UploadReader(src); got != src {
		t.Fatalf("nil UploadReader wrapped source reader")
	}
	none.finishVerification()

	p, now := clockedProgress(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
	p.Step(0, 100, 200)
	// No verification active: must be a safe no-op.
	p.finishVerification()

	v := p.beginVerifiedUpload(100)
	*now = now.Add(2 * time.Second)
	v.Add(100)
	p.finishVerification()
	first, _ := p.Snapshot()
	// Repeated finishVerification must be a no-op and not double-count time or bytes.
	*now = now.Add(3 * time.Second)
	p.finishVerification()
	second, _ := p.Snapshot()
	if first.VerifySeconds != 2 || second.VerifySeconds != 2 || second.Percent != first.Percent {
		t.Fatalf("repeated finishVerification changed state: first=%+v second=%+v", first, second)
	}
}

func TestFinishVerificationConcurrentWithVerificationUpdates(t *testing.T) {
	p := NewTransferProgress("backup-1")
	p.Step(0, 100, 200)
	v := p.beginVerifiedUpload(100)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 200 {
			v.Add(1)
			_, _ = v.Snapshot()
		}
	}()
	go func() {
		defer wg.Done()
		for range 50 {
			_, _ = p.Snapshot()
		}
		p.finishVerification()
		p.finishVerification()
	}()
	wg.Wait()
}

func TestUploadReaderThrottlesAliveUpdatesAndIsConcurrentSafe(t *testing.T) {
	start := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	p, now := clockedProgress(start)
	p.Begin(protocol.BackupProgressUpload, 0, 1<<20)
	src := bytes.NewReader(make([]byte, 64<<10))
	r := p.UploadReader(src)
	buf := make([]byte, 4096)

	// First read marks alive immediately.
	*now = start.Add(200 * time.Millisecond)
	firstAlive := *now
	if _, err := r.ReadAt(buf, 0); err != nil {
		t.Fatal(err)
	}
	if got, _ := p.Snapshot(); !got.ObservedAt.Equal(firstAlive) {
		t.Fatalf("first read did not mark alive: got %v, want %v", got.ObservedAt, firstAlive)
	}

	// Reads within uploadAliveInterval do not refresh ObservedAt.
	for i := 1; i <= 9; i++ {
		*now = firstAlive.Add(time.Duration(i) * 100 * time.Millisecond)
		if _, err := r.ReadAt(buf, 0); err != nil {
			t.Fatal(err)
		}
		if got, _ := p.Snapshot(); !got.ObservedAt.Equal(firstAlive) {
			t.Fatalf("read at +%dms refreshed alive early: got %v, want %v", i*100, got.ObservedAt, firstAlive)
		}
	}

	// Once uploadAliveInterval has elapsed, the next read refreshes ObservedAt.
	*now = firstAlive.Add(uploadAliveInterval)
	secondAlive := *now
	if _, err := r.ReadAt(buf, 0); err != nil {
		t.Fatal(err)
	}
	if got, _ := p.Snapshot(); !got.ObservedAt.Equal(secondAlive) {
		t.Fatalf("read after interval did not mark alive: got %v, want %v", got.ObservedAt, secondAlive)
	}

	// Concurrent ReadAt calls on a real-clock tracker must be race-free.
	live := NewTransferProgress("backup-live")
	live.Begin(protocol.BackupProgressUpload, 0, 1<<20)
	cr := live.UploadReader(src)
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			local := make([]byte, 4096)
			for range 100 {
				if _, err := cr.ReadAt(local, 0); err != nil {
					t.Errorf("ReadAt: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
}
