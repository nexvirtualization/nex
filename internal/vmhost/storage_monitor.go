// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// StorageMonitor keeps host observations separate from the Core journal. A stuck kernel
// filesystem call can outlive its context, so it consumes one of a small fixed set of slots
// until it returns instead of allowing each report to start another blocked goroutine.
const maxStorageProbeWorkers = 8

// storageMediaScanTimeout bounds the ISO directory scan that follows a successful probe.
const storageMediaScanTimeout = 30 * time.Second

type storageProbe func(context.Context, protocol.StorageRegistration) (storageAccess, error)
type storageAccessCheck func(context.Context, string) error

type storageProbeState struct {
	repository   protocol.StorageRegistration
	access       protocol.StorageAccess
	media        []protocol.Media
	mediaScanned bool
	mediaGen     uint64
	busy         bool
	deadline     time.Time
	cancel       context.CancelFunc
}

type StorageMonitor struct {
	mu      sync.Mutex
	timeout time.Duration
	probe   storageProbe
	// scan is the ISO scan after a probe; a field so a test can make it hang as a share can.
	scan func(context.Context, protocol.StorageRegistration) ([]protocol.Media, bool, error)
	// paths reads a multipath iSCSI repository's per-portal path health; nil reads none.
	paths   func(context.Context, protocol.StorageRegistration) []protocol.ISCSIPathStatus
	entries map[string]*storageProbeState
	running int
	next    int
}

// NewStorageMonitor observes the repositories of the Core engine whose journal is stateDir.
func NewStorageMonitor(timeout time.Duration, stateDir string) *StorageMonitor {
	m := newStorageMonitor(timeout, verifiedStorageProbe(storageInspect, qemuStorageAccess))
	credentialRoot := filepath.Join(filepath.Dir(stateDir), credentialDirectory)
	m.paths = func(ctx context.Context, s protocol.StorageRegistration) []protocol.ISCSIPathStatus {
		ctx, err := storageContextAt(ctx, credentialRoot)
		if err != nil {
			return nil
		}
		// Path health is detail: a failed read leaves it unknown and the repository's status as observed.
		paths, _ := ISCSIPathStatuses(ctx, s)
		return paths
	}
	mediaMonitor.Store(m)
	return m
}

func verifiedStorageProbe(inspect storageProbe, check storageAccessCheck) storageProbe {
	return func(ctx context.Context, s protocol.StorageRegistration) (storageAccess, error) {
		access, err := inspect(ctx, s)
		if err != nil {
			return storageAccess{}, err
		}
		if protocol.IsSharedLVM(s) {
			return access, nil
		}
		if err = check(ctx, access.Path); err != nil {
			return storageAccess{}, err
		}
		return access, nil
	}
}

func newStorageMonitor(timeout time.Duration, probe storageProbe) *StorageMonitor {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	return &StorageMonitor{timeout: timeout, probe: probe, scan: ScanStorageMedia, entries: map[string]*storageProbeState{}}
}

// Tick starts at most maxStorageProbeWorkers inspections, with a disposable QEMU-account access
// probe for file repositories. It never waits for native I/O and never mounts, logs in, repairs,
// or changes the durable repository projection.
func (m *StorageMonitor) Tick(ctx context.Context, repositories []protocol.StorageRegistration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	live := make(map[string]protocol.StorageRegistration, len(repositories))
	for _, s := range repositories {
		if s.ID != "" && !s.Tombstone {
			live[s.ID] = s
		}
	}
	for id := range m.entries {
		if _, ok := live[id]; !ok {
			delete(m.entries, id)
		}
	}
	ids := make([]string, 0, len(live))
	for id, s := range live {
		ids = append(ids, id)
		entry, ok := m.entries[id]
		if !ok || entry.repository.Generation != s.Generation || !reflect.DeepEqual(entry.repository, s) {
			if ok && entry.busy {
				entry.cancel()
			}
			m.entries[id] = &storageProbeState{repository: s, access: unknownStorageAccess("not yet observed")}
		}
	}
	sort.Strings(ids)
	for _, entry := range m.entries {
		if entry.busy && !now.Before(entry.deadline) {
			entry.cancel()
			entry.access.Status = "unknown"
			entry.access.Readable, entry.access.Writable = false, false
			entry.access.Error = "the storage check timed out; its status may be out of date"
			// Pool and path detail are transient: keep them and an operator reads a frozen
			// resilver or a failed path as live.
			entry.access.ZFSPool, entry.access.ISCSIPaths = nil, nil
			entry.access.ObservedAt = now.UTC()
			entry.mediaScanned = false
		}
	}
	if len(ids) == 0 || ctx.Err() != nil {
		return
	}
	for attempts := 0; attempts < len(ids) && m.running < maxStorageProbeWorkers; attempts++ {
		id := ids[(m.next+attempts)%len(ids)]
		entry := m.entries[id]
		if entry.busy {
			continue
		}
		entry.busy = true
		entry.deadline = now.Add(m.timeout)
		runCtx, cancel := context.WithCancel(ctx)
		entry.cancel = cancel
		mediaGen := entry.mediaGen
		m.running++
		go m.run(runCtx, entry, mediaGen)
	}
	m.next = (m.next + 1) % len(ids)
}

func (m *StorageMonitor) run(ctx context.Context, entry *storageProbeState, mediaGen uint64) {
	probeCtx, cancelProbe := context.WithDeadline(ctx, entry.deadline)
	got, err := m.probe(probeCtx, entry.repository)
	cancelProbe()
	now := time.Now().UTC()
	m.mu.Lock()
	finish := func() {
		entry.cancel()
		entry.busy = false
		m.running--
		m.mu.Unlock()
	}
	if ctx.Err() != nil || !now.Before(entry.deadline) {
		entry.access.Status = "unknown"
		entry.access.Readable, entry.access.Writable = false, false
		entry.access.Error = "the storage check timed out; its status may be out of date"
		entry.access.ZFSPool, entry.access.ISCSIPaths = nil, nil
		entry.access.ObservedAt = now
		entry.mediaScanned = false
		finish()
		return
	}
	if err != nil {
		entry.access = protocol.StorageAccess{Status: "unavailable", Error: err.Error(), ObservedAt: now}
		entry.mediaScanned = false
		finish()
		return
	}
	// The last path reading stands until this probe's own one replaces it.
	paths := entry.access.ISCSIPaths
	entry.access = observedStorageAccess(got, now)
	entry.access.ISCSIPaths = paths
	if m.paths != nil && entry.repository.Source.ISCSI.Multipath() {
		// Path health is read after the access result is recorded and under its own deadline,
		// so a slow or failed read leaves only the paths unknown.
		entry.deadline = now.Add(m.timeout)
		pathsDeadline := entry.deadline
		m.mu.Unlock()
		pathsCtx, cancelPaths := context.WithDeadline(ctx, pathsDeadline)
		paths = m.paths(pathsCtx, entry.repository)
		late := pathsCtx.Err() != nil
		cancelPaths()
		m.mu.Lock()
		if late || ctx.Err() != nil {
			paths = nil
		}
		entry.access.ISCSIPaths = paths
	}
	if !storageSupportsISOScan(entry.repository) {
		finish()
		return
	}
	// The access result is recorded before the ISO scan, which gets its own longer deadline: a
	// slow directory walk delays only the ISO list, while one that hangs past it still marks the
	// repository stale through Tick.
	entry.deadline = now.Add(storageMediaScanTimeout)
	scanDeadline := entry.deadline
	m.mu.Unlock()
	scanCtx, cancelScan := context.WithDeadline(ctx, scanDeadline)
	items, exhaustive, scanErr := m.scan(scanCtx, entry.repository)
	// A scan that ran past its deadline was already marked stale; it does not count.
	late := scanCtx.Err() != nil
	cancelScan()
	m.mu.Lock()
	// Tick may have expired the run while this one waited for the lock.
	late = late || ctx.Err() != nil
	if scanErr == nil && !late && entry.mediaGen == mediaGen {
		entry.media = items
		entry.mediaScanned = exhaustive
	} else {
		entry.mediaScanned = false
	}
	finish()
}

// InvalidateMedia clears the cached media-scanned flag and bumps mediaGen for storageID (or all
// monitored repositories when storageID is empty) so a newly completed iso-import or media-remove
// cannot race an in-flight or pre-operation scan and trigger false pruning before the next probe.
func (m *StorageMonitor) InvalidateMedia(storageID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if storageID != "" {
		if entry := m.entries[storageID]; entry != nil {
			entry.mediaGen++
			entry.mediaScanned = false
		}
		return
	}
	for _, entry := range m.entries {
		entry.mediaGen++
		entry.mediaScanned = false
	}
}

// forgetHostMedia drops the ISO at path from the host monitor's cached scans and invalidates
// every scan in flight, so an ISO Core just removed is not reported, and so re-adopted, before its
// repository is scanned again. The path, not an ID, names it: a pre-change ISO's alias ends with
// its removal.
func forgetHostMedia(path string) {
	m := mediaMonitor.Load()
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, entry := range m.entries {
		root := storageRegistrationPath(entry.repository)
		entry.media = slices.DeleteFunc(slices.Clone(entry.media), func(md protocol.Media) bool {
			return filepath.Join(root, filepath.FromSlash(md.File)) == path
		})
		entry.mediaGen++
		entry.mediaScanned = false
	}
}

// HostMonitor is the host's storage monitor for a caller that does not hold it, such as the
// managed command worker; nil until the agent starts one.
func HostMonitor() *StorageMonitor {
	return mediaMonitor.Load()
}

// InvalidateHostMedia invalidates the host storage monitor's ISO scans (see InvalidateMedia) for a
// caller that does not hold the monitor, such as the managed command worker.
func InvalidateHostMedia(storageID string) {
	if m := mediaMonitor.Load(); m != nil {
		m.InvalidateMedia(storageID)
	}
}

// Media returns the ISOs observed by the most recent completed storage probes alongside the
// repository IDs whose scan completed exhaustively without error. A repository whose probe has
// not completed, failed, or was truncated is omitted from scanned so callers never mistake an
// unreachable or capped share for an empty one.
func (m *StorageMonitor) Media(repositories []protocol.StorageRegistration) ([]protocol.Media, []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []protocol.Media
	var scanned []string
	for _, s := range repositories {
		if !storageSupportsISOScan(s) {
			continue
		}
		entry := m.entries[s.ID]
		if entry == nil || entry.repository.Generation != s.Generation {
			continue
		}
		if entry.mediaScanned {
			scanned = append(scanned, s.ID)
		}
		if len(entry.media) > 0 {
			out = append(out, entry.media...)
		}
	}
	slices.SortFunc(out, compareMedia)
	sort.Strings(scanned)
	return out, scanned
}

// Overlay copies durable repository records and replaces only their ephemeral access result.
// A caller must invoke Tick independently of its report/heartbeat exchange.
func (m *StorageMonitor) Overlay(repositories []protocol.StorageRegistration) []protocol.StorageRegistration {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]protocol.StorageRegistration, len(repositories))
	for i, s := range repositories {
		out[i] = s
		if entry := m.entries[s.ID]; entry != nil {
			if entry.repository.Generation == s.Generation {
				out[i].Access = entry.access
			} else {
				out[i].Access = unknownStorageAccess("storage configuration changed; awaiting observation")
			}
		} else if !s.Tombstone {
			out[i].Access = unknownStorageAccess("not yet observed")
		}
	}
	return out
}

func unknownStorageAccess(message string) protocol.StorageAccess {
	return protocol.StorageAccess{Status: "unknown", Error: message}
}
