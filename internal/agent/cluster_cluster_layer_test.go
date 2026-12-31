// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/nexupdate"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// layerFetcher is an update engine whose fetch replays by request ID, as the real engine does.
type layerFetcher struct {
	fakeUpdater
	status nexupdate.ImageStatus
	ops    map[string]nexupdate.Operation
	ids    []string
}

func (f *layerFetcher) Status(context.Context) (nexupdate.ImageStatus, error) { return f.status, nil }

func (f *layerFetcher) FetchComponent(_ context.Context, id string, r nexupdate.FetchRequest) (nexupdate.Operation, bool, error) {
	f.component = id
	if op, ok := f.ops[r.RequestID]; ok {
		return op, true, nil
	}
	f.ids = append(f.ids, r.RequestID)
	op := nexupdate.Operation{ID: r.RequestID, Kind: "fetch", Phase: "checking"}
	f.ops[r.RequestID] = op
	return op, false, nil
}

func (f *layerFetcher) finish(id string, failure *nexupdate.Error) {
	op := f.ops[id]
	now := time.Now()
	op.FinishedAt, op.Phase, op.Error = &now, "fetched", failure
	if failure != nil {
		op.Phase = "failed"
	}
	f.ops[id] = op
}

// newLayerFetcher installs the engine and starts from no earlier attempt; other tests' run loops
// may have left a backoff behind.
func newLayerFetcher(t *testing.T) *layerFetcher {
	f := &layerFetcher{ops: map[string]nexupdate.Operation{}}
	reset := func() {
		a := &clusterLayerAttempt
		a.Lock()
		a.requestID, a.retryAt, a.backoff = "", time.Time{}, 0
		a.Unlock()
	}
	reset()
	SetImageUpdater(f)
	t.Cleanup(func() { SetImageUpdater(nil); reset() })
	return f
}

// A freshly installed host has no layer files. Core downloads its release's nex-cluster layer and
// enables it without an operator step. It waits for an update in progress, and a failed download
// is reported once and retried after a backoff instead of on every pass.
func TestReconcileClusterLeaseRuntimeDownloadsAndEnablesTheClusterLayer(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	fetcher := newLayerFetcher(t)
	stored, ensured, sanlock := false, 0, 0
	setAgentSeam(t, &clusterLayerMerged, func() bool { return ensured > 0 })
	setAgentSeam(t, &ensureLayer, func(_ context.Context, name string) error {
		if !stored {
			return &vmhost.LayerError{Layer: name, Reason: vmhost.LayerSignatureFailed, Detail: "signed release manifest unavailable"}
		}
		ensured++
		return nil
	})
	setAgentSeam(t, &ensureSanlockRuntime, func(context.Context) error { sanlock++; return nil })
	start := time.Date(2026, 10, 19, 3, 15, 0, 0, time.UTC)

	// An operator's update holds the engine: no download is started over it.
	fetcher.status = nexupdate.ImageStatus{Phase: nexupdate.PhaseStaged}
	if err := enableClusterLayer(context.Background(), start); err != nil || len(fetcher.ids) != 0 {
		t.Fatalf("download during a staged update: err=%v fetches=%v", err, fetcher.ids)
	}
	// An earlier download cut short by a Core restart stays unfinished in the engine's record; it
	// must not stop the next one, which the engine closes as interrupted.
	fetcher.status = nexupdate.ImageStatus{Phase: nexupdate.PhaseIdle, Operation: &nexupdate.Operation{ID: "nex-cluster-20261019020000", Kind: "fetch"}}
	for minute := range 3 {
		if err := enableClusterLayer(context.Background(), start.Add(time.Duration(minute)*time.Minute)); err != nil {
			t.Fatalf("pass %d while downloading = %v", minute, err)
		}
	}
	if len(fetcher.ids) != 1 || fetcher.component != clusterLayer || ensured != 0 {
		t.Fatalf("download requests = %v of %q, enabled %d", fetcher.ids, fetcher.component, ensured)
	}

	fetcher.finish(fetcher.ids[0], &nexupdate.Error{Code: "metadata_missing", Message: "update server unreachable"})
	err := enableClusterLayer(context.Background(), start.Add(5*time.Minute))
	if err == nil || !strings.Contains(err.Error(), "update server unreachable") {
		t.Fatalf("failed download = %v, want its reason", err)
	}
	if err := enableClusterLayer(context.Background(), start.Add(30*time.Minute)); err != nil || len(fetcher.ids) != 1 {
		t.Fatalf("a failed download was retried before its backoff: err=%v fetches=%v", err, fetcher.ids)
	}

	// After the backoff Core tries again; once the download has placed the layer, it enables it.
	if err := enableClusterLayer(context.Background(), start.Add(time.Hour+5*time.Minute)); err != nil || len(fetcher.ids) != 2 {
		t.Fatalf("retry after backoff: err=%v fetches=%v", err, fetcher.ids)
	}
	fetcher.finish(fetcher.ids[1], nil)
	stored = true
	if err := enableClusterLayer(context.Background(), start.Add(time.Hour+6*time.Minute)); err != nil || ensured != 1 {
		t.Fatalf("layer enabled %d times after its download: %v", ensured, err)
	}
	if err := ReconcileClusterLeaseRuntime(context.Background(), s); err != nil || ensured != 1 || len(fetcher.ids) != 2 {
		t.Fatalf("an enabled layer was handled again: err=%v ensured=%d fetches=%v", err, ensured, fetcher.ids)
	}
}

// A layer that is present but refused (for example tampered, or merged only at the next boot) is
// reported once, never downloaded over, and not retried on every pass.
func TestEnableClusterLayerReportsARefusedLayerOnce(t *testing.T) {
	fetcher := newLayerFetcher(t)
	calls := 0
	refused := &vmhost.LayerError{Layer: clusterLayer, Reason: vmhost.LayerRebootRequired}
	setAgentSeam(t, &ensureLayer, func(context.Context, string) error { calls++; return refused })
	now := time.Now()
	if err := enableClusterLayer(context.Background(), now); !errors.Is(err, refused) || len(fetcher.ids) != 0 {
		t.Fatalf("err=%v fetches=%v", err, fetcher.ids)
	}
	if err := enableClusterLayer(context.Background(), now.Add(time.Minute)); err != nil || calls != 1 {
		t.Fatalf("a refused layer was retried at once: err=%v calls=%d", err, calls)
	}
}
