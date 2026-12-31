// SPDX-License-Identifier: AGPL-3.0-only
package agent

// The master advances Application.Move one phase per pass. A restart or master
// transfer can resume the move without the Controller. If all hosts support delta
// copies, the destination can pull images and pre-copy local folders while the app runs.
//
// After stack removal, every eligible host must confirm its containers stopped to
// prevent concurrent writers. The master relays and verifies local folders end to end,
// copying only changes after a successful pre-copy. Shared folders need no copy.
//
// Pin the application to the destination and keep the source data until it takes over.
// If the final copy fails or startup times out, stop the destination, discard its copy
// and restore the original placement.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// appsMoveWait bounds starting and cleaning. Stop confirmation has no timeout: an unreachable host
// may still run the application, so restoring its placement could create another writer.
var appsMoveWait = 10 * time.Minute

const (
	appsMoveCopyLimit = 2
	appsMoveCopyRetry = time.Second
)

var (
	appsMoveMu sync.Mutex
	// appsMoveJobs are the copies by application ID. A finished one is kept, so a pass that fails to
	// record its outcome reads it again rather than copying again; the next move's copy replaces it.
	appsMoveJobs = map[appsMoveKey]*appsMoveJob{}
	// appsMovePulled are the moves whose new host was already asked to pull the images.
	appsMovePulled = map[appsMovePull]bool{}
)

type appsMovePull struct {
	appsMoveKey
	from, to string
}

// The passes of a copy job: ahead while the application runs, or the catch-up after it stopped.
const (
	appsMovePrecopyPass = "precopy"
	appsMoveCatchUpPass = "catchup"
)

// errAppsMovePrecopyOff ends a pre-copy that a host cannot take part in.
var errAppsMovePrecopyOff = errors.New("a host cannot copy ahead")

type appsMoveKey struct {
	store *Store
	appID string
}

// appsMoveJob is one move's copy, which runs beside the passes because a large folder takes long.
// Only its outcome is kept, in memory: after a restart the copy starts again from the beginning.
type appsMoveJob struct {
	since       time.Time // the copy phase it belongs to
	generation  uint64    // membership of this master tenure
	pass        string
	from, to    string
	running     bool
	finished    bool
	interrupted bool
	queuedAt    time.Time
	retryAt     time.Time
	err         error
	// done counts the bytes copied or found already there, out of total (0 when unknown).
	done  atomic.Int64
	total int64
	// hashed are the new host's lists with contents hashed, by volume, taken after a pre-copy's
	// last write, so its catch-up need not ask while the application is down.
	hashed map[string][]protocol.AppVolumeEntry
}

// appsMoveFence belongs to the pass's captured master tenure, including across slow native and
// peer calls. A refusal preserves the durable phase for the current master to resume.
type appsMoveFence struct {
	ctx        context.Context
	store      *Store
	membership protocol.ClusterMembership
}

func (f appsMoveFence) check() error {
	if err := f.ctx.Err(); err != nil {
		return err
	}
	if !appsMoveAuthority(f.store, f.membership) {
		return errors.New("the cluster master's authority changed; move progress is retained")
	}
	return nil
}

func (f appsMoveFence) ensure(ensurer HostEnsurer, host string, req protocol.AppsHostRequest) (protocol.AppsHostEngine, error) {
	if err := f.check(); err != nil {
		return protocol.AppsHostEngine{}, err
	}
	engine, err := ensurer.EnsureHost(f.ctx, f.store, host, req)
	if authorityErr := f.check(); authorityErr != nil {
		return engine, authorityErr
	}
	return engine, err
}

// appsMoveContext cancels native commands and peer requests even while they wait inside a call.
func appsMoveContext(ctx context.Context, s *Store, membership protocol.ClusterMembership) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if !appsMoveAuthority(s, membership) {
					cancel()
					return
				}
			}
		}
	}()
	return ctx, cancel
}

// appsMove accepts a move: the application runs one copy and can run on the new host with its
// settings. Its record carries the move from then on.
func appsMove(s *Store, a *protocol.ClusterApps, v protocol.AppsCommand) error {
	membership, err := Membership(s)
	if err != nil {
		return err
	}
	return appsEdit(a, v.AppID, func(app *protocol.Application) error {
		if app.Revision != v.ExpectedRevision {
			return errors.New("the application changed since you loaded it; reload and try again")
		}
		if app.Settings.Copies != 1 {
			return fmt.Errorf("only an application that runs one copy can be moved; this one runs %d", app.Settings.Copies)
		}
		from := ""
		if len(app.Settings.HostIDs) == 1 {
			from = app.Settings.HostIDs[0]
		} else if seen := appsPrevious(); seen.ClusterID == membership.ClusterID && len(seen.Apps[app.ID].Hosts) == 1 {
			from = seen.Apps[app.ID].Hosts[0]
		}
		if from == v.HostID {
			return errors.New("it already runs on that host")
		}
		if from != "" && !a.HostEnabled(from) {
			return errors.New("the host it runs on has applications switched off; turn them on there to move it")
		}
		pkg, err := appsParseExisting(app.Compose)
		if err != nil {
			return err
		}
		moved := *app
		moved.Settings.HostIDs = []string{v.HostID}
		facts := appsFacts(s, membership, *a, app.ID)
		if err = appsAdmitExisting(pkg, &moved, facts, appsConnectionPeers(*a), moved.Settings.Answers, true); err != nil {
			return err
		}
		if err = appHardwareReachCheck(membership, moved, appspec.Reach(moved.Settings, facts)); err != nil {
			return err
		}
		app.Move = &protocol.AppMove{From: from, To: v.HostID, HostIDs: app.Settings.HostIDs, Phase: protocol.AppMoveStop, Since: time.Now().UTC()}
		// A stopped application has no downtime to save. Writing the new host's folders while it
		// runs is safe only because it is pinned to the old host.
		if len(appsHostVolumes(*app)) > 0 && app.Desired == protocol.AppRunning && len(app.Settings.HostIDs) == 1 && app.Settings.HostIDs[0] == from {
			app.Move.Phase = protocol.AppMovePrecopy
		}
		return nil
	})
}

// appsMoveHolds reports a move that keeps the application stopped: while it stops, copies or is undone.
func appsMoveHolds(app protocol.Application) bool {
	return app.Moving() && app.Move.Phase != protocol.AppMovePrecopy && app.Move.Phase != protocol.AppMoveStart && app.Move.Phase != protocol.AppMoveClean
}

// appsHostVolumes are the volumes that hold an application's "This host" folders.
func appsHostVolumes(app protocol.Application) []string {
	var out []string
	for _, st := range appsStorages(app) {
		if st.Target == protocol.AppStorageHost {
			out = append(out, appspec.VolumeName(app.ID, st.Variable))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// appsAdvanceMove carries an application's move one step further. A step that cannot finish yet says
// why in the report and is tried again on the next pass.
func appsAdvanceMove(ctx context.Context, s *Store, ensurer HostEnsurer, membership protocol.ClusterMembership, app protocol.Application, hosts []string, requests map[string]protocol.AppsHostRequest, seen *appsObservation) {
	moveCtx, cancel := appsMoveContext(ctx, s, membership)
	defer cancel()
	fence := appsMoveFence{moveCtx, s, membership}
	if err := fence.check(); err != nil {
		v := seen.Apps[app.ID]
		v.Error = err.Error()
		seen.Apps[app.ID] = v
		return
	}
	move := *app.Move
	late := time.Since(move.Since) > appsMoveWait
	volumes := appsHostVolumes(app)
	seeded := move.Seeded
	step := func(phase, reason string, pin ...string) error {
		if err := fence.check(); err != nil {
			return err
		}
		return appsMoveStep(moveCtx, s, membership.ClusterID, app, phase, reason, seeded, pin)
	}
	restore := move.HostIDs
	if restore == nil {
		restore = []string{} // any host, as before
	}
	var err error
	switch move.Phase {
	case protocol.AppMovePrecopy:
		// A failed pre-copy only loses its head start: nothing has stopped, so nothing is undone.
		if done, copyErr := appsMoveCopy(ctx, s, membership, app, volumes); !done {
			err = copyErr
		} else {
			reason := ""
			if copyErr != nil && !errors.Is(copyErr, errAppsMovePrecopyOff) {
				reason = "Copying ahead while it ran failed: " + strings.TrimSuffix(copyErr.Error(), ".") + ". It copies everything after it stops."
			}
			seeded = copyErr == nil
			err = step(protocol.AppMoveStop, reason)
		}
	case protocol.AppMoveStop:
		if len(volumes) == 0 {
			pullCtx, cancelPull := context.WithTimeout(moveCtx, clusterAppsHostTimeout)
			appsMovePrePull(pullCtx, s, app, appsPullImages)
			cancelPull()
		}
		switch err = appsMoveStopped(fence, ensurer, app, move.From, hosts, requests); {
		case err == nil && len(volumes) > 0:
			err = step(protocol.AppMoveCopy, "")
		case err == nil:
			err = step(protocol.AppMoveStart, "", move.To)
		}
	case protocol.AppMoveCopy:
		if done, copyErr := appsMoveCopy(ctx, s, membership, app, volumes); !done {
			err = copyErr
		} else if copyErr != nil {
			err = step(protocol.AppMoveUndo, copyErr.Error())
		} else if done {
			err = step(protocol.AppMoveStart, "", move.To)
		}
	case protocol.AppMoveStart:
		v := seen.Apps[app.ID]
		switch {
		case app.Desired != protocol.AppRunning || app.DeployedRevision == app.Revision && v.Running > 0 && slices.Contains(v.Hosts, move.To):
			if len(volumes) > 0 && move.From != "" {
				err = step(protocol.AppMoveClean, "")
			} else {
				err = step("", "")
			}
		case late:
			err = step(protocol.AppMoveUndo, "It did not start on the new host: "+cmp.Or(v.Error, "no copy runs there."))
		}
	case protocol.AppMoveClean:
		switch err = appsMoveClean(fence, ensurer, app, requests); {
		case err == nil:
			err = step("", "")
		case late:
			err = step(protocol.AppMoveDone, "Its old copy on host "+move.From+" could not be removed: "+err.Error()+" It is removed with the application's data.")
		}
	case protocol.AppMoveUndo:
		if err = appsMoveUndone(fence, ensurer, app, volumes, requests); err == nil {
			err = step(protocol.AppMoveFailed, move.Error, restore...)
		}
	}
	if err != nil {
		v := seen.Apps[app.ID]
		v.Error = err.Error()
		seen.Apps[app.ID] = v
	}
}

// appsMoveStep records the move's next phase, unless its record changed meanwhile, and wakes the
// pass that carries it on; phase "" ends the move. seeded says a pre-copy finished. pin, when not
// nil, sets the hosts the application may run on, as a new revision.
func appsMoveStep(ctx context.Context, s *Store, clusterID string, app protocol.Application, phase, reason string, seeded bool, pin []string) error {
	err := changeClusterApps(ctx, s, clusterID, func(a *protocol.ClusterApps) error {
		i := slices.IndexFunc(a.Applications, func(x protocol.Application) bool { return x.ID == app.ID })
		if i < 0 || !sameAppsJSON(a.Applications[i].Move, app.Move) {
			return errAppsUnchanged
		}
		current := &a.Applications[i]
		current.Move = nil
		if phase != "" {
			next := *app.Move
			next.Phase, next.Since, next.Error, next.Seeded = phase, time.Now().UTC(), reason, seeded
			current.Move = &next
		}
		// Once it starts on the new host, a stopped application is listed there too.
		if app.Move.Phase == protocol.AppMoveStart && phase != protocol.AppMoveUndo {
			current.LastHostIDs = []string{app.Move.To}
		}
		if pin != nil {
			current.Settings.HostIDs = pin
			current.Revision++
			current.UpdatedAt = time.Now().UTC()
		}
		return nil
	})
	if errors.Is(err, errAppsUnchanged) {
		return nil
	}
	if err == nil {
		appsWake()
	}
	return err
}

// appsMoveStopped removes the application's stack and answers nil once the hosts it may run on, and
// from, the host it ran on before a move, confirm none of its containers runs. Other hosts
// switched off are not asked: Swarm drained them before their Docker stopped.
func appsMoveStopped(fence appsMoveFence, ensurer HostEnsurer, app protocol.Application, from string, hosts []string, requests map[string]protocol.AppsHostRequest) error {
	if err := appsRemoveStack(fence, app); err != nil {
		return err
	}
	ask := app.Settings.HostIDs
	if len(ask) == 0 {
		ask = hosts
	}
	if from != "" && !slices.Contains(ask, from) {
		ask = append(slices.Clone(ask), from)
	}
	for _, h := range ask {
		if _, on := requests[h]; !on && h != from {
			continue
		}
		if _, err := appsConfirmStopped(fence, ensurer, h, app.StackName(), requests); err != nil {
			return err
		}
	}
	return nil
}

func appsRemoveStack(fence appsMoveFence, app protocol.Application) error {
	if err := fence.check(); err != nil {
		return err
	}
	err := appsStackRemove(fence.ctx, app.StackName())
	if authorityErr := fence.check(); authorityErr != nil {
		return authorityErr
	}
	if err != nil {
		return err
	}
	delete(appsRendered, app.ID)
	return nil
}

// appsConfirmStopped asks one host whether a container of stack still runs there. A fresh,
// successful answer that none does confirms it, and so does a host the operator confirmed powered
// off that does not answer; the request it asked with is returned for a follow-up. The master is
// asked even with its own switch off, as removal does.
func appsConfirmStopped(fence appsMoveFence, ensurer HostEnsurer, hostID, stack string, requests map[string]protocol.AppsHostRequest) (protocol.AppsHostRequest, error) {
	req, on := requests[hostID]
	if !on && hostID != fence.store.State.HostID {
		return req, fmt.Errorf("waiting for host %s, which has applications switched off, to confirm the application stopped", hostID)
	}
	req.Enabled = true
	e, err := fence.ensure(ensurer, hostID, req)
	if err != nil && fence.check() == nil && clusterHostPoweredOff(fence.store, hostID) {
		// As for its VMs, a host the operator confirmed powered off runs nothing while it does not answer.
		return req, nil
	}
	if err == nil && (e.State != protocol.AppNodeReady || e.Error != "" || slices.Contains(e.Running, stack)) {
		err = errors.New(cmp.Or(e.Error, "it still runs there"))
	}
	if err != nil {
		return req, fmt.Errorf("waiting for host %s to confirm the application stopped: %w", hostID, err)
	}
	return req, nil
}

// appsMoveCopy starts the copy job of the move's phase, the pre-copy or the catch-up, when none runs
// for it, and reports whether it finished, and how.
func appsMoveCopy(ctx context.Context, s *Store, membership protocol.ClusterMembership, app protocol.Application, volumes []string) (bool, error) {
	if err := (appsMoveFence{ctx, s, membership}).check(); err != nil {
		return false, err
	}
	key := appsMoveKey{s, app.ID}
	pass := appsMoveCatchUpPass
	if app.Move.Phase == protocol.AppMovePrecopy {
		pass = appsMovePrecopyPass
		// Every host must know the delta calls and this phase; asked once, before its job starts.
		appsMoveMu.Lock()
		job := appsMoveJobs[key]
		known := job != nil && job.since.Equal(app.Move.Since) && job.generation == membership.Generation
		appsMoveMu.Unlock()
		if !known && !appsMovePrecopyReady(ctx, s, membership) {
			return true, errAppsMovePrecopyOff
		}
	}
	appsMoveMu.Lock()
	defer appsMoveMu.Unlock()
	job := appsMoveJobs[key]
	var hashed map[string][]protocol.AppVolumeEntry
	if job != nil {
		if job.running {
			return false, nil // cancelled copies must unwind before their replacement starts
		}
		if !job.since.Equal(app.Move.Since) || job.generation != membership.Generation {
			// This move's finished pre-copy, in this master tenure, hands its lists to the catch-up.
			if pass == appsMoveCatchUpPass && job.pass == appsMovePrecopyPass && job.finished && !job.interrupted && job.err == nil &&
				job.from == app.Move.From && job.to == app.Move.To && job.generation == membership.Generation {
				hashed = job.hashed
			}
			job = nil
		} else if job.finished && !job.interrupted {
			if !errors.Is(job.err, vmhost.ErrAppVolumeBusy) {
				return true, job.err
			}
		}
	}
	if job == nil {
		job = &appsMoveJob{since: app.Move.Since, generation: membership.Generation, pass: pass, from: app.Move.From, to: app.Move.To, hashed: hashed, queuedAt: time.Now()}
		appsMoveJobs[key] = job
	}
	now := time.Now()
	if now.Before(job.retryAt) {
		return false, nil
	}
	active := 0
	for otherKey, other := range appsMoveJobs {
		if other.running {
			active++
			if pass == appsMovePrecopyPass && other.pass == appsMovePrecopyPass {
				return false, nil // one pre-copy at a time leaves a slot for catch-ups
			}
		}
		// Copies waiting longer take the next slot before this retry, and a catch-up, whose
		// application is down, before any pre-copy.
		queued := otherKey.store == s && !other.running && (!other.finished || other.interrupted || errors.Is(other.err, vmhost.ErrAppVolumeBusy)) && !now.Before(other.retryAt)
		if queued && (other.pass == pass && other.queuedAt.Before(job.queuedAt) || pass == appsMovePrecopyPass && other.pass == appsMoveCatchUpPass) {
			return false, nil
		}
	}
	if active >= appsMoveCopyLimit || ctx.Err() != nil {
		return false, nil // the durable copy phase stays queued for a later pass
	}
	job.running, job.finished, job.interrupted = true, false, false
	job.done.Store(0)
	// A retried catch-up lists the new host again, as an earlier attempt may have changed it.
	seed := job.hashed
	job.hashed = nil
	if pass == appsMovePrecopyPass {
		// The pull has its own bound, so a pre-copy that ends first neither cancels nor waits for
		// it; start pulls whatever is still missing.
		pullCtx, cancelPull := context.WithTimeout(ctx, appsMoveWait)
		pullCtx, cancelFence := appsMoveContext(pullCtx, s, membership)
		pull := appsPullImages
		go func() {
			defer cancelPull()
			defer cancelFence()
			appsMovePrePull(pullCtx, s, app, pull)
		}()
	}
	ctx, cancel := appsMoveContext(ctx, s, membership)
	copyVolume, copyDelta, listVolume, ready, measure := appsCopyVolume, appsCopyVolumeDelta, appsListVolume, appsMovePrecopyReady, appsMoveMeasure
	from, to := app.Move.From, app.Move.To
	job.total = 0
	// A folder takes long to measure, and a catch-up is downtime, so the copy does not wait for it.
	go func() {
		if total := measure(ctx, s, from, volumes); total > 0 {
			appsMoveMu.Lock()
			job.total = total
			appsMoveMu.Unlock()
		}
	}()
	go func() {
		// The catch-up sends only what differs by contents when both hosts know the delta calls.
		delta := pass == appsMovePrecopyPass || ready(ctx, s, membership, from, to)
		hashed := map[string][]protocol.AppVolumeEntry{}
		var err error
		for _, volume := range volumes {
			if ctx.Err() != nil || !appsMoveAuthority(s, membership) {
				cancel()
				break
			}
			var list []protocol.AppVolumeEntry
			switch {
			case pass == appsMovePrecopyPass:
				if list, err = listVolume(ctx, s, to, volume, false); err == nil {
					err = copyDelta(ctx, s, from, to, volume, protocol.AppVolumeCompareMetadata, list, true, &job.done)
				}
				// Nothing else writes the new host's volume, so this list holds until the catch-up.
				if err == nil {
					hashed[volume], err = listVolume(ctx, s, to, volume, true)
				}
			case delta:
				listed := false
				if list, listed = seed[volume]; !listed {
					list, err = listVolume(ctx, s, to, volume, true)
				}
				if errors.Is(err, vmhost.ErrAppVolumeTooManyFiles) {
					// Too many files to compare: copy all of it, as a move without a pre-copy does.
					err = copyVolume(ctx, s, from, to, volume, &job.done)
				} else if err == nil {
					err = copyDelta(ctx, s, from, to, volume, protocol.AppVolumeCompareContent, list, false, &job.done)
				}
			default:
				err = copyVolume(ctx, s, from, to, volume, &job.done)
			}
			if err != nil {
				if pass == appsMoveCatchUpPass {
					err = fmt.Errorf("Its data could not be copied to the new host: %w", err)
				}
				break
			}
		}
		interrupted := ctx.Err() != nil || !appsMoveAuthority(s, membership)
		cancel()
		appsMoveMu.Lock()
		job.running, job.finished, job.err, job.interrupted = false, true, err, interrupted
		if pass == appsMovePrecopyPass && err == nil {
			job.hashed = hashed
		}
		job.queuedAt = time.Now()
		if errors.Is(err, vmhost.ErrAppVolumeBusy) {
			job.retryAt = time.Now().Add(appsMoveCopyRetry)
		}
		appsMoveMu.Unlock()
		appsWake()
	}()
	return false, nil
}

// appsMoveProgress is how far the application's running copy has got, or nil when none runs.
func appsMoveProgress(s *Store, appID string) *protocol.AppMoveProgress {
	appsMoveMu.Lock()
	defer appsMoveMu.Unlock()
	job := appsMoveJobs[appsMoveKey{s, appID}]
	if job == nil || !job.running {
		return nil
	}
	return &protocol.AppMoveProgress{Pass: job.pass, DoneBytes: job.done.Load(), TotalBytes: job.total}
}

// appsMoveMeasure sizes the volumes on the host they are copied from, or answers 0 when it cannot.
// This host takes as long as a move may; a member's own answer is bounded by that member. Tests
// replace it.
var appsMoveMeasure = func(ctx context.Context, s *Store, host string, volumes []string) int64 {
	sources := make([]vmhost.AppFolderSource, len(volumes))
	for i, volume := range volumes {
		sources[i] = vmhost.AppFolderSource{Volume: volume}
	}
	var sizes []int64
	var err error
	if host == s.State.HostID {
		for _, source := range sources {
			var size int64
			if size, err = measureAppFolder(ctx, source, appsMoveWait); err != nil {
				break
			}
			sizes = append(sizes, size)
		}
	} else {
		sizes, err = appFolderSizesPeer(ctx, s, host, sources)
	}
	if err != nil || len(sizes) != len(volumes) {
		return 0
	}
	var total int64
	for _, size := range sizes {
		if size < 0 {
			return 0
		}
		total += size
	}
	return total
}

// appsMovePrePull has the new host pull the images the application runs, once per move, so its
// start there need not wait for them. It is best effort: a failure is only logged.
func appsMovePrePull(ctx context.Context, s *Store, app protocol.Application, pull func(context.Context, *Store, string, []string) error) {
	key := appsMovePull{appsMoveKey{s, app.ID}, app.Move.From, app.Move.To}
	appsMoveMu.Lock()
	asked := appsMovePulled[key]
	appsMovePulled[key] = true
	appsMoveMu.Unlock()
	if asked {
		return
	}
	images, err := appsServiceImages(ctx, app.StackName())
	if err == nil && len(images) > 0 {
		err = pull(ctx, s, app.Move.To, images)
	}
	if err != nil {
		log.Printf("applications: host %s did not pull the images of %s ahead of its move: %v", app.Move.To, app.ID, err)
	}
}

// Completed results remain available until their durable phase has advanced or disappeared; a
// finished pre-copy's lists, until its catch-up takes them.
func appsMovePrune(s *Store, apps protocol.ClusterApps) {
	appsMoveMu.Lock()
	defer appsMoveMu.Unlock()
	moveOf := func(appID string) *protocol.AppMove {
		i := slices.IndexFunc(apps.Applications, func(a protocol.Application) bool { return a.ID == appID })
		if i < 0 || !apps.Applications[i].Moving() {
			return nil
		}
		return apps.Applications[i].Move
	}
	for key, job := range appsMoveJobs {
		if key.store != s || job.running {
			continue
		}
		move := moveOf(key.appID)
		current := move != nil && (move.Phase == protocol.AppMovePrecopy || move.Phase == protocol.AppMoveCopy) && move.Since.Equal(job.since)
		handsOver := move != nil && job.pass == appsMovePrecopyPass && (move.Phase == protocol.AppMoveStop || move.Phase == protocol.AppMoveCopy) && move.From == job.from && move.To == job.to
		if !current && !handsOver {
			delete(appsMoveJobs, key)
		}
	}
	for key := range appsMovePulled {
		if move := moveOf(key.appID); key.store == s && (move == nil || move.From != key.from || move.To != key.to) {
			delete(appsMovePulled, key)
		}
	}
}

func appsMoveAuthority(s *Store, expected protocol.ClusterMembership) bool {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	return err == nil && state.Membership.Valid() == nil && state.Membership.ClusterID == expected.ClusterID && state.Membership.MasterHostID == s.State.HostID && state.Membership.Generation == expected.Generation && clusterAuthorityWritable(state) == nil
}

// appsMoveClean removes the application's volumes on the host it left, once that host confirms none
// of its containers runs there.
func appsMoveClean(fence appsMoveFence, ensurer HostEnsurer, app protocol.Application, requests map[string]protocol.AppsHostRequest) error {
	from := app.Move.From
	req, err := appsConfirmStopped(fence, ensurer, from, app.StackName(), requests)
	if err != nil {
		return err
	}
	req.RemoveVolumes = app.StackName() + "-"
	e, err := fence.ensure(ensurer, from, req)
	if err == nil && (e.State != protocol.AppNodeReady || e.Error != "") {
		err = errors.New(e.Error)
	}
	return err
}

// appsMoveUndone stops the application on the new host, when the move had started it there, and
// drops the new host's copy. Starting it again where it ran waits for the new host to confirm it
// stopped, however long that takes: a host that does not answer is never proof, unless the operator
// confirmed it powered off. A copy that cannot be dropped stays until a later move replaces it or
// the application's data is removed.
func appsMoveUndone(fence appsMoveFence, ensurer HostEnsurer, app protocol.Application, volumes []string, requests map[string]protocol.AppsHostRequest) error {
	to := app.Move.To
	started := slices.Equal(app.Settings.HostIDs, []string{to})
	if started {
		if err := appsRemoveStack(fence, app); err != nil {
			return err
		}
	}
	req, err := appsConfirmStopped(fence, ensurer, to, app.StackName(), requests)
	if err != nil {
		if started {
			return err
		}
		return nil
	}
	if len(volumes) > 0 {
		req.RemoveVolumes = app.StackName() + "-"
		_, _ = fence.ensure(ensurer, to, req)
	}
	return nil
}
