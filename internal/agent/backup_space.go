// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// Application backups and restores are staged on this host, and a full filesystem pauses its VMs. Each claims
// the space it may write before it starts. One that does not fit beside the others' claims gets
// nothing and takes a place in line: it asks again, and later ones do not pass it.

const (
	// backupSpaceLine is how long a place in line is kept for an operation that stops asking.
	backupSpaceLine = 2 * time.Minute
	// backupSpaceReservation is how long a member keeps space for an application its master is about
	// to have it capture. The master asks again on every attempt, so one that vanished holds none.
	backupSpaceReservation = peerBackupStartLimit
	// backupSpaceStep is what a capture that outgrows its claim adds to it at a time.
	backupSpaceStep = 64 << 20
)

// backupSpaceFree reads the free space of a staging root; tests replace it.
var backupSpaceFree = vmhost.BackupStagingAvailableBytes

var errBackupSpace = errors.New("this host has too little free space for the backup beside the others running now")

// backupMeasureLimit is how long an attempt waits for the size of a backup. One on a hung VM or
// share may never be read, and the command that reads it may not even die.
var backupMeasureLimit = 10 * time.Second

// backupSpaceNeed is what one operation may write under root.
type backupSpaceNeed struct {
	root  string
	bytes uint64
	// unknown is a size that cannot be read. The operation then has the filesystem to itself.
	unknown bool
	// staged is a restore that already wrote files here: it does not wait for those ahead in line.
	staged bool
}

type backupSpaceClaim struct {
	needs []backupSpaceNeed
	since time.Time // its place in line
	until time.Time // when the claim is dropped unless asked for again; zero while the operation runs
}

type backupOperationKey struct{ dir, operationID string }

var backupSpace = struct {
	sync.Mutex
	held, waiting map[backupOperationKey]backupSpaceClaim
	measured      map[backupOperationKey]backupSpaceClaim // sizes kept for one that waits for its turn
	measuring     map[backupOperationKey]*backupMeasurement
}{held: map[backupOperationKey]backupSpaceClaim{}, waiting: map[backupOperationKey]backupSpaceClaim{},
	measured: map[backupOperationKey]backupSpaceClaim{}, measuring: map[backupOperationKey]*backupMeasurement{}}

// backupMeasurement reads the size of one operation in the background. There is one at a time for
// each, so retries on a hung VM or share wait for the same one.
type backupMeasurement struct {
	since time.Time
	done  chan struct{}
	needs []backupSpaceNeed // once done
}

// lockBackupSpace locks the claims and drops those that are over. The caller unlocks them.
func lockBackupSpace() {
	backupSpace.Lock()
	now := time.Now()
	for _, claims := range []map[backupOperationKey]backupSpaceClaim{backupSpace.held, backupSpace.waiting, backupSpace.measured} {
		for key, claim := range claims {
			if len(claim.needs) == 0 || !claim.until.IsZero() && now.After(claim.until) {
				delete(claims, key)
			}
		}
	}
}

// backupSpaceDevice is the filesystem root is or will be on.
func backupSpaceDevice(root string) uint64 {
	for {
		var st syscall.Stat_t
		if err := syscall.Stat(root, &st); err == nil || root == filepath.Dir(root) {
			return st.Dev
		}
		root = filepath.Dir(root)
	}
}

func fileExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// backupSpaceOn adds up what claims need on one filesystem.
func backupSpaceOn(device uint64, needs []backupSpaceNeed) (bytes uint64, unknown, any bool) {
	for _, need := range needs {
		if backupSpaceDevice(need.root) == device {
			bytes, unknown, any = bytes+need.bytes, unknown || need.unknown, true
		}
	}
	return bytes, unknown, any
}

// backupSpaceFits reports whether needs fit beside what the other operations hold. One alone on a
// filesystem always fits: its own check then refuses it when it cannot. What the others have
// already written is counted twice, so the answer errs towards no. The caller holds the lock.
func backupSpaceFits(key backupOperationKey, needs []backupSpaceNeed) bool {
	for _, need := range needs {
		device := backupSpaceDevice(need.root)
		total, unknown, _ := backupSpaceOn(device, needs)
		shared := false
		for other, held := range backupSpace.held {
			if other.dir != key.dir || other == key {
				continue
			}
			if bytes, size, any := backupSpaceOn(device, held.needs); any {
				total, unknown, shared = total+bytes, unknown || size, true
			}
		}
		if !shared {
			continue
		}
		if free, err := backupSpaceFree(need.root); unknown || err != nil || free < total {
			return false
		}
	}
	return true
}

// backupSpaceBehind reports whether an operation that waits for one of the same filesystems is
// ahead of key in line. The caller holds the lock.
func backupSpaceBehind(key backupOperationKey, claim backupSpaceClaim) bool {
	for other, waiting := range backupSpace.waiting {
		if other.dir != key.dir || other == key || waiting.since.After(claim.since) ||
			waiting.since.Equal(claim.since) && other.operationID > key.operationID {
			continue
		}
		for _, need := range claim.needs {
			if _, _, any := backupSpaceOn(backupSpaceDevice(need.root), waiting.needs); any && !need.staged {
				return true
			}
		}
	}
	return false
}

// claimBackupSpace gives an operation all the space it needs, or none and its place in line.
func claimBackupSpace(key backupOperationKey, claim backupSpaceClaim) bool {
	if len(claim.needs) == 0 {
		return true
	}
	lockBackupSpace()
	defer backupSpace.Unlock()
	if held, ok := backupSpace.held[key]; ok {
		if !held.until.IsZero() {
			held.until = claim.until
			backupSpace.held[key] = held
		}
		return true
	}
	delete(backupSpace.measured, key)
	if waiting, ok := backupSpace.waiting[key]; ok {
		claim.since = waiting.since
	}
	if backupSpaceBehind(key, claim) || !backupSpaceFits(key, claim.needs) {
		claim.until = time.Now().Add(backupSpaceLine)
		backupSpace.waiting[key] = claim
		return false
	}
	delete(backupSpace.waiting, key)
	backupSpace.held[key] = claim
	return true
}

// releaseBackupSpace gives an operation's space back once its files are gone.
func releaseBackupSpace(key backupOperationKey) {
	lockBackupSpace()
	defer backupSpace.Unlock()
	delete(backupSpace.held, key)
}

// knownBackupSpace is what an operation was found to need when it claimed its space or took its
// place in line, so its folders are measured once and not on every attempt.
func knownBackupSpace(key backupOperationKey) (needs []backupSpaceNeed, waiting bool) {
	lockBackupSpace()
	defer backupSpace.Unlock()
	if claim, ok := backupSpace.held[key]; ok {
		return claim.needs, false
	}
	claim, waiting := backupSpace.waiting[key]
	return claim.needs, waiting
}

// dropBackupSpaceReservation gives back what a member keeps for a backup its master will not have
// it capture now. It leaves alone the claim of one that runs.
func dropBackupSpaceReservation(key backupOperationKey) {
	lockBackupSpace()
	defer backupSpace.Unlock()
	delete(backupSpace.waiting, key)
	if held, ok := backupSpace.held[key]; ok && !held.until.IsZero() {
		delete(backupSpace.held, key)
	}
}

// claimSpareBackupSpace claims needs for work that can be left for another time: it takes no place
// in line, and does not pass those in it.
func claimSpareBackupSpace(key backupOperationKey, needs []backupSpaceNeed) (giveBack func(), ok bool) {
	lockBackupSpace()
	defer backupSpace.Unlock()
	claim := backupSpaceClaim{needs: needs, since: time.Now()}
	if backupSpaceBehind(key, claim) || !backupSpaceFits(key, needs) {
		return nil, false
	}
	backupSpace.held[key] = claim
	return func() { releaseBackupSpace(key) }, true
}

// takeBackupSpace claims the space cmd needs and returns the func that gives it back, or reports
// that cmd waits in line for it.
func takeBackupSpace(s *Store, cmd protocol.Command, needs []backupSpaceNeed) (giveBack func(), ok bool) {
	since := time.Now()
	if run, err := loadClusterBackupRun(s, cmd.OperationID); err == nil {
		since = run.CreatedAt
	}
	key := backupOperationKey{s.dir, cmd.OperationID}
	if !claimBackupSpace(key, backupSpaceClaim{needs: needs, since: since}) {
		return nil, false
	}
	return func() { releaseBackupSpace(key) }, true
}

// confirmBackupSpace makes an operation's claim what it needs now, without a place in line, for
// one that is about to write or whose application is already down. One that holds just that keeps
// it. The returned func gives back what was not claimed before.
func confirmBackupSpace(s *Store, operationID string, needs []backupSpaceNeed) (giveBack func(), err error) {
	key := backupOperationKey{s.dir, operationID}
	lockBackupSpace()
	defer backupSpace.Unlock()
	held, claimed := backupSpace.held[key]
	if !(claimed && slices.Equal(held.needs, needs)) && !backupSpaceFits(key, needs) {
		return nil, errBackupSpace
	}
	delete(backupSpace.waiting, key)
	delete(backupSpace.measured, key)
	if len(needs) > 0 {
		backupSpace.held[key] = backupSpaceClaim{needs: needs}
	}
	if claimed && held.until.IsZero() {
		return func() {}, nil
	}
	return func() { releaseBackupSpace(key) }, nil
}

// checkBackupSpace refuses a capture that does not fit where it is staged.
func checkBackupSpace(needs []backupSpaceNeed) error {
	for _, need := range needs {
		free, err := backupSpaceFree(need.root)
		if err != nil {
			return err
		}
		if need.bytes > free {
			return fmt.Errorf("the backup needs %d MiB to stage on this host, which has %d MiB free", need.bytes>>20, free>>20)
		}
	}
	return nil
}

// backupSpaceWriter writes a capture whose size was only measured. One that outgrows its claim
// claims more, and stops when that does not fit.
type backupSpaceWriter struct {
	io.Writer
	key     backupOperationKey
	written uint64 // by the whole capture
	claimed uint64
}

func (w *backupSpaceWriter) Write(b []byte) (int, error) {
	if after := w.written + uint64(len(b)); after > w.claimed {
		if err := w.claim(after + backupSpaceStep); err != nil {
			return 0, err
		}
	}
	n, err := w.Writer.Write(b)
	w.written += uint64(n)
	return n, err
}

func (w *backupSpaceWriter) claim(bytes uint64) error {
	lockBackupSpace()
	defer backupSpace.Unlock()
	claim, ok := backupSpace.held[w.key]
	if !ok || len(claim.needs) != 1 {
		return errBackupSpace
	}
	need := claim.needs[0]
	left := need
	left.bytes = bytes - w.written
	// One of unknown size has the filesystem to itself: nothing else could claim there since.
	if !backupSpaceFits(w.key, []backupSpaceNeed{left}) {
		return errBackupSpace
	}
	if err := checkBackupSpace([]backupSpaceNeed{left}); err != nil {
		return err
	}
	need.bytes, w.claimed = bytes, bytes
	claim.needs = []backupSpaceNeed{need}
	backupSpace.held[w.key] = claim
	return nil
}

// backupSpaceNeeds is what cmd may write to this host's scratch space, as found when it first
// asked; none for one that writes nothing.
func backupSpaceNeeds(ctx context.Context, s *Store, cmd protocol.Command) []backupSpaceNeed {
	if cmd.Kind == protocol.BackupKindBackupNow {
		return nil
	}

	key := backupOperationKey{s.dir, cmd.OperationID}
	if needs, _ := knownBackupSpace(key); needs != nil {
		return needs
	}
	lockBackupSpace()
	measured, ok := backupSpace.measured[key]
	backupSpace.Unlock()
	if ok {
		return measured.needs
	}
	if needs, ok := awaitBackupMeasurement(ctx, s, cmd, backupMeasureLimit); ok {
		return needs
	}
	return []backupSpaceNeed{{root: backupCaptureWorkDir(s, ""), unknown: true}}
}

// keepBackupMeasurement keeps the size of a backup that waits for its turn, so it is not read again
// on every attempt.
func keepBackupMeasurement(key backupOperationKey, needs []backupSpaceNeed) {
	lockBackupSpace()
	defer backupSpace.Unlock()
	if _, ok := backupSpace.measured[key]; !ok {
		backupSpace.measured[key] = backupSpaceClaim{needs: needs, until: time.Now().Add(backupSpaceLine)}
	}
}

// awaitBackupMeasurement measures cmd, or joins the measurement still running, and reports whether
// it ended within limit of its start. Without a limit it waits for the end.
func awaitBackupMeasurement(ctx context.Context, s *Store, cmd protocol.Command, limit time.Duration) ([]backupSpaceNeed, bool) {
	key := backupOperationKey{s.dir, cmd.OperationID}
	backupSpace.Lock()
	m := backupSpace.measuring[key]
	if m == nil {
		m = &backupMeasurement{since: time.Now(), done: make(chan struct{})}
		backupSpace.measuring[key] = m
		go func() {
			m.needs = measureBackupSpace(ctx, s, cmd)
			backupSpace.Lock()
			delete(backupSpace.measuring, key)
			backupSpace.Unlock()
			close(m.done)
		}()
	}
	backupSpace.Unlock()
	if limit == 0 {
		<-m.done
		return m.needs, true
	}
	timer := time.NewTimer(time.Until(m.since.Add(limit)))
	defer timer.Stop()
	select {
	case <-m.done:
		return m.needs, true
	case <-timer.C:
		return nil, false
	}
}

func measureBackupSpace(ctx context.Context, s *Store, cmd protocol.Command) []backupSpaceNeed {
	var needs []backupSpaceNeed
	switch run, err := loadClusterBackupRun(s, cmd.OperationID); {
	case err == nil && (run.Status == "succeeded" || run.Status == "failed" || captureCommand(cmd.Kind) && run.Stage == "publication"):
		// It has ended, or only its published point is left to settle.
	case cmd.Kind == protocol.BackupKindAppBackupNow:
		needs = []backupSpaceNeed{appBackupSpace(ctx, s, cmd)}
	case restoreWritten(run):
		// Its files are written; they only have to be put in place.
	case !captureCommand(cmd.Kind) && backupCommand(cmd.Kind):
		if _, err := appBackupHeldSince(s, run.AppID, cmd.OperationID); err == nil {
			break // Its application is down, so it does not queue: appRestore.write claims the space.
		}
		needs = []backupSpaceNeed{restoreSpace(s, cmd.OperationID, run, err)}
	}
	return slices.DeleteFunc(needs, func(n backupSpaceNeed) bool { return n.bytes == 0 && !n.unknown })
}

// appBackupSpace is the folders the capture reads. The run says which; one a member has not been
// given yet has only the command the master will send.
func appBackupSpace(ctx context.Context, s *Store, cmd protocol.Command) backupSpaceNeed {
	need := backupSpaceNeed{root: backupCaptureWorkDir(s, ""), unknown: true}
	run, err := appBackupRun(s, cmd)
	if err != nil {
		return need
	}
	apps, err := appBackupApps(s)
	if err != nil {
		return need
	}
	app, ok := apps.Application(run.AppID)
	if !ok {
		return need
	}
	folders, err := appBackupSources(s, app, run.AppFolders)
	if err != nil {
		return need
	}
	need.bytes, need.unknown = appBackupStagingBytes(ctx, folders)
	return need
}

// stagedBytes is what an earlier attempt left under dir.
func stagedBytes(dir string) (bytes uint64) {
	_ = filepath.WalkDir(dir, func(_ string, entry os.DirEntry, err error) error {
		if err == nil && entry.Type().IsRegular() {
			if info, err := entry.Info(); err == nil {
				bytes += uint64(info.Size())
			}
		}
		return nil
	})
	return bytes
}

// restoreSpace is the staged copy of the point and its chain and, as much again, the disks or
// folders written from it.
func restoreSpace(s *Store, operationID string, run protocol.BackupRun, runErr error) backupSpaceNeed {
	staging := restoreStagingDir(s, operationID)
	need := backupSpaceNeed{root: filepath.Dir(staging), staged: fileExists(staging)}
	if runErr != nil {
		need.unknown = true
		return need
	}
	listing, _ := s.backupListing(run.RepositoryID)
	for id, depth := run.RecoveryPointID, 0; id != ""; depth++ {
		i := slices.IndexFunc(listing.Points, func(p protocol.BackupRecoveryPoint) bool { return p.ID == id })
		if i < 0 || listing.Points[i].SizeBytes <= 0 || depth > len(listing.Points) {
			need.unknown = true
			return need
		}
		need.bytes += 2 * uint64(listing.Points[i].SizeBytes)
		id = listing.Points[i].Chain.ParentID
	}
	need.bytes -= min(stagedBytes(staging), need.bytes)
	return need
}
