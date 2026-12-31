// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func monitorStorage(id string) protocol.StorageRegistration {
	return protocol.StorageRegistration{ID: id, Generation: 1, Kind: protocol.StorageKindLocal, Path: "/srv/" + id}
}

func waitStorageStatus(t *testing.T, m *StorageMonitor, storage []protocol.StorageRegistration, want string) []protocol.StorageRegistration {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		got := m.Overlay(storage)
		if len(got) > 0 && got[0].Access.Status == want {
			return got
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("storage health did not become %q: %+v", want, m.Overlay(storage))
	return nil
}

func TestStorageMonitorOverlaysEphemeralHealth(t *testing.T) {
	m := newStorageMonitor(time.Second, func(context.Context, protocol.StorageRegistration) (storageAccess, error) {
		return storageAccess{Total: 100, Available: 40, Health: "healthy"}, nil
	})
	storage := []protocol.StorageRegistration{monitorStorage("repo-1")}
	m.Tick(context.Background(), storage)
	got := waitStorageStatus(t, m, storage, "healthy")[0]
	if got.Access.AvailableBytes == nil || *got.Access.AvailableBytes != 40 || !got.Access.Writable || storage[0].Access.Status != "" {
		t.Fatalf("health overlay is not an ephemeral copy: %+v", got)
	}
}

// waitStorageIdle waits for the monitor's probe of id, path reading included, to finish.
func waitStorageIdle(t *testing.T, m *StorageMonitor, id string) {
	t.Helper()
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		m.mu.Lock()
		idle := m.entries[id] != nil && !m.entries[id].busy
		m.mu.Unlock()
		if idle {
			return
		}
	}
	t.Fatalf("storage probe of %s did not finish", id)
}

// The host monitor reports each portal's path of a multipath repository from the engine's own
// multipath record. A failed path read leaves the paths unknown and the repository available;
// a single-path repository never reads path health.
func TestStorageMonitorReportsISCSIPaths(t *testing.T) {
	previous := mediaMonitor.Load()
	t.Cleanup(func() { mediaMonitor.Store(previous) })
	h := newMultipathHost(t)
	showFails := false
	setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if showFails && name == "multipathd" && args[0] == "show" {
			return nil, errors.New("multipathd is not running")
		}
		return h.run(ctx, name, args...)
	})
	stateDir := filepath.Join(t.TempDir(), JournalDir)
	ctx, err := storageContextAt(context.Background(), filepath.Join(filepath.Dir(stateDir), credentialDirectory))
	if err != nil {
		t.Fatal(err)
	}
	s := multipathTestRegistration()
	if _, err := prepareISCSI(WithSanlockHostID(ctx, 2), s); err != nil {
		t.Fatalf("prepare: %v\n%q", err, h.calls)
	}
	h.sessions[mpPortals[1]] = false
	observe := func(s protocol.StorageRegistration) protocol.StorageAccess {
		t.Helper()
		m := NewStorageMonitor(time.Second, stateDir)
		m.probe = func(context.Context, protocol.StorageRegistration) (storageAccess, error) {
			return storageAccess{Path: s.Path, Health: "healthy"}, nil
		}
		m.Tick(context.Background(), []protocol.StorageRegistration{s})
		waitStorageIdle(t, m, s.ID)
		return m.Overlay([]protocol.StorageRegistration{s})[0].Access
	}

	got := observe(s)
	if got.Status != "healthy" || !slices.Equal(got.ISCSIPaths, []protocol.ISCSIPathStatus{{Portal: mpPortals[0], State: "active"}, {Portal: mpPortals[1], State: "missing"}}) {
		t.Fatalf("multipath access = %+v", got)
	}
	showFails = true
	if got = observe(s); got.Status != "healthy" || !got.Writable || got.ISCSIPaths != nil {
		t.Fatalf("a failed path read changed the access: %+v", got)
	}
	showFails, h.calls = false, nil
	s.Source.ISCSI.AdditionalPortals = nil
	if got = observe(s); got.Status != "healthy" || got.ISCSIPaths != nil || len(h.calls) != 0 {
		t.Fatalf("single path read path health: %+v %q", got, h.calls)
	}
}

func TestStorageMonitorRefusesQEMUAccessFailure(t *testing.T) {
	m := newStorageMonitor(time.Second, verifiedStorageProbe(
		func(context.Context, protocol.StorageRegistration) (storageAccess, error) {
			return storageAccess{Path: "/srv/repo-1", Health: "healthy"}, nil
		},
		func(context.Context, string) error { return errors.New("libvirt-qemu denied") },
	))
	storage := []protocol.StorageRegistration{monitorStorage("repo-1")}
	m.Tick(context.Background(), storage)
	got := waitStorageStatus(t, m, storage, "unavailable")[0].Access
	if got.Readable || got.Writable || got.Error != "libvirt-qemu denied" {
		t.Fatalf("QEMU access failure was advertised as usable storage: %+v", got)
	}
}

func TestStorageMonitorSharedLVMUsesNativeAccessProof(t *testing.T) {
	for _, test := range []struct {
		name       string
		inspectErr error
		status     string
	}{
		{name: "healthy", status: "healthy"},
		{name: "native-refusal", inspectErr: errors.New("VG lockspace unavailable"), status: "unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			repository := authoritySharedLVMStorage()
			m := newStorageMonitor(time.Second, verifiedStorageProbe(
				func(context.Context, protocol.StorageRegistration) (storageAccess, error) {
					return storageAccess{Path: repository.Path, Health: "healthy"}, test.inspectErr
				},
				func(context.Context, string) error { return errors.New("volume group is not a directory") },
			))
			storage := []protocol.StorageRegistration{repository}
			m.Tick(context.Background(), storage)
			got := waitStorageStatus(t, m, storage, test.status)[0].Access
			if test.inspectErr != nil {
				if got.Readable || got.Writable {
					t.Fatalf("native refusal left shared storage eligible: %+v", got)
				}
			} else if !got.Readable || !got.Writable {
				t.Fatalf("native healthy volume group is not usable: %+v", got)
			}
		})
	}
}

func TestStorageMonitorCapsHungProbes(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	var started atomic.Int32
	m := newStorageMonitor(5*time.Millisecond, func(context.Context, protocol.StorageRegistration) (storageAccess, error) {
		started.Add(1)
		<-block // Models an uninterruptible kernel filesystem call.
		return storageAccess{}, nil
	})
	storage := make([]protocol.StorageRegistration, maxStorageProbeWorkers+4)
	for i := range storage {
		storage[i] = monitorStorage(string(rune('a' + i)))
	}
	m.Tick(context.Background(), storage)
	time.Sleep(10 * time.Millisecond)
	m.Tick(context.Background(), storage)
	if got := started.Load(); got != maxStorageProbeWorkers {
		t.Fatalf("started %d blocked probes, want fixed cap %d", got, maxStorageProbeWorkers)
	}
	if got := m.Overlay(storage)[0].Access; got.Status != "unknown" || got.Error == "" {
		t.Fatalf("expired probe did not report stale unknown access: %+v", got)
	}
}

func TestStorageMonitorDeadlineClearsPlacementAccess(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	var calls atomic.Int32
	pool := &protocol.ZFSPoolStatus{Name: "nex-repo-1", State: "DEGRADED", Devices: []protocol.ZFSPoolDevice{{Name: "disk-1", State: "OFFLINE"}}, Scan: &protocol.ZFSPoolScan{Function: "RESILVER", State: "SCANNING", Examined: "1G", ToExamine: "2G"}}
	m := newStorageMonitor(5*time.Millisecond, func(context.Context, protocol.StorageRegistration) (storageAccess, error) {
		if calls.Add(1) == 1 {
			return storageAccess{Total: 100, Available: 40, Health: "degraded", ZFSPool: pool}, nil
		}
		<-block
		return storageAccess{}, nil
	})
	storage := []protocol.StorageRegistration{monitorStorage("repo-1")}
	m.Tick(context.Background(), storage)
	if got := waitStorageStatus(t, m, storage, "degraded")[0].Access; !got.Readable || !got.Writable || got.ZFSPool == nil {
		t.Fatalf("initial probe lacks access or pool detail: %+v", got)
	}
	m.Tick(context.Background(), storage) // Starts the second, deliberately hung probe.
	time.Sleep(10 * time.Millisecond)
	m.Tick(context.Background(), storage)
	if got := m.Overlay(storage)[0].Access; got.Status != "unknown" || got.Readable || got.Writable || got.ZFSPool != nil || got.ObservedAt.IsZero() {
		t.Fatalf("expired storage probe left optimistic placement access or stale pool detail: %+v", got)
	}
}

func TestStorageMonitorDoesNotReusePriorGeneration(t *testing.T) {
	m := newStorageMonitor(time.Second, func(context.Context, protocol.StorageRegistration) (storageAccess, error) {
		return storageAccess{Health: "healthy"}, nil
	})
	storage := []protocol.StorageRegistration{monitorStorage("repo-1")}
	m.Tick(context.Background(), storage)
	waitStorageStatus(t, m, storage, "healthy")
	storage[0].Generation++
	if got := m.Overlay(storage)[0].Access; got.Status != "unknown" || got.Readable || got.Writable {
		t.Fatalf("new storage generation inherited prior health: %+v", got)
	}
}
