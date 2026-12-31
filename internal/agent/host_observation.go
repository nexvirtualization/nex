// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

type storeRunRequest struct {
	fn   func(*Store)
	done chan struct{}
}

type peerCommandRegistration struct {
	ch   chan ClusterCommandRequest
	done chan struct{}
}

type storeRunnerRegistration struct {
	ch      chan storeRunRequest
	done    chan struct{}
	started time.Time
	// inventories are the hosts whose VM inventory this Run has recorded as master.
	inventories sync.Map
}

// ErrPeerAgentUnavailable reports that Run is not currently owning the host store.
var ErrPeerAgentUnavailable = errors.New("Core agent is not running")

var (
	lastInventories          sync.Map // stateDir -> []byte (JSON snapshot of *protocol.Inventory)
	statsHandlers            sync.Map // stateDir -> http.Handler
	peerClusterCommands      sync.Map // stateDir -> *peerCommandRegistration
	storeRunners             sync.Map // stateDir -> *storeRunnerRegistration
	hostLocalProxies         sync.Map // stateDir -> http.Handler
	directPeerCommandsForTst sync.Map // stateDir -> *sync.Mutex (unit tests without Run only)
)

// AllowDirectPeerCommandsForTests allows unit tests that exercise peer command forwarding
// without starting Run to admit commands serialized by a per-directory mutex.
func AllowDirectPeerCommandsForTests(stateDir string) func() {
	mu := &sync.Mutex{}
	directPeerCommandsForTst.Store(stateDir, mu)
	return func() {
		directPeerCommandsForTst.CompareAndDelete(stateDir, mu)
	}
}

func directPeerCommandsAllowed(stateDir string) bool {
	_, ok := directPeerCommandsForTst.Load(stateDir)
	return ok
}

func activeRunDone(stateDir string) <-chan struct{} {
	if v, ok := peerClusterCommands.Load(stateDir); ok {
		return v.(*peerCommandRegistration).done
	}
	return nil
}

func storeLastInventory(stateDir string, inv *protocol.Inventory) {
	if stateDir == "" || inv == nil {
		return
	}
	raw, err := json.Marshal(inv)
	if err != nil {
		return
	}
	lastInventories.Store(stateDir, raw)
}

// LastInventory returns a fresh copy of the latest inventory assembled by Run for stateDir,
// or nil when Run has not yet produced one.
func LastInventory(stateDir string) *protocol.Inventory {
	raw, ok := lastInventories.Load(stateDir)
	if !ok {
		return nil
	}
	var inv protocol.Inventory
	if json.Unmarshal(raw.([]byte), &inv) != nil {
		return nil
	}
	return &inv
}

// StatsHandler returns the host's live reverse-stats HTTP handler (/stats, /hardware,
// /app-usage, /app-processes, /cluster-app-usage, /protection-summary, /backup-runs,
// /backup-capacity, /backup-orphans, /backup-files, /backup-catalog, /operations).
// When Run is not active yet (such as direct tests), it builds a read-only handler against store.
func StatsHandler(stateDir string, store *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v, ok := statsHandlers.Load(stateDir); ok {
			v.(http.Handler).ServeHTTP(w, r)
			return
		}
		if store != nil {
			h := newUsageHistory(stateDir+"/usage", store.State.HostID)
			statsChannelHandler(h, store).ServeHTTP(w, r)
			return
		}
		http.Error(w, "host stats handler unavailable", http.StatusServiceUnavailable)
	})
}

// RegisterHostLocalProxy registers localcore's internal member proxy handler for stateDir
// so the cluster peer listener can relay authenticated master requests to it.
func RegisterHostLocalProxy(stateDir string, h http.Handler) {
	if stateDir == "" || h == nil {
		return
	}
	hostLocalProxies.Store(stateDir, h)
}

// UnregisterHostLocalProxy removes the handler for stateDir. An empty path has no effect.
func UnregisterHostLocalProxy(stateDir string) {
	if stateDir == "" {
		return
	}
	hostLocalProxies.Delete(stateDir)
}

func hostLocalProxy(stateDir string) http.Handler {
	if v, ok := hostLocalProxies.Load(stateDir); ok {
		return v.(http.Handler)
	}
	return nil
}

// RunOnStore executes fn on Run's Store-owning goroutine when Run is active for s.dir.
// Once Run accepts fn, RunOnStore always waits for fn to finish before returning so caller
// variables populated by fn cannot race with cancellation. When Run is not active in
// production, RunOnStore fails closed with ErrPeerAgentUnavailable.
func RunOnStore(ctx context.Context, s *Store, fn func(*Store)) error {
	if s == nil {
		return errors.New("agent store unavailable")
	}
	if v, ok := storeRunners.Load(s.dir); ok {
		reg := v.(*storeRunnerRegistration)
		req := storeRunRequest{fn: fn, done: make(chan struct{})}
		select {
		case reg.ch <- req:
		case <-reg.done:
			return ErrPeerAgentUnavailable
		case <-ctx.Done():
			return ctx.Err()
		}
		select {
		case <-req.done:
			return nil
		case <-reg.done:
			return ErrPeerAgentUnavailable
		}
	}
	if v, ok := directPeerCommandsForTst.Load(s.dir); ok {
		mu := v.(*sync.Mutex)
		mu.Lock()
		defer mu.Unlock()
		fn(s)
		return nil
	}
	return ErrPeerAgentUnavailable
}

// submitPeerClusterCommand admits or queries a host-local cluster command on Run's goroutine
// when Run is active. When Run is unavailable in production it returns ErrPeerAgentUnavailable
// so callers never mutate the store concurrently without its single writer.
func submitPeerClusterCommand(ctx context.Context, s *Store, req ClusterCommandRequest) ClusterCommandResponse {
	if v, ok := peerClusterCommands.Load(s.dir); ok {
		reg := v.(*peerCommandRegistration)
		req.Reply = make(chan ClusterCommandResponse, 1)
		select {
		case reg.ch <- req:
		case <-reg.done:
			return ClusterCommandResponse{Err: ErrPeerAgentUnavailable}
		case <-ctx.Done():
			return ClusterCommandResponse{Err: ctx.Err()}
		}
		select {
		case resp := <-req.Reply:
			return resp
		case <-reg.done:
			return ClusterCommandResponse{Err: ErrPeerAgentUnavailable}
		case <-ctx.Done():
			return ClusterCommandResponse{Err: ctx.Err()}
		}
	}
	if v, ok := directPeerCommandsForTst.Load(s.dir); ok {
		mu := v.(*sync.Mutex)
		mu.Lock()
		defer mu.Unlock()
		return acceptClusterCommand(s, req)
	}
	return ClusterCommandResponse{Err: ErrPeerAgentUnavailable}
}

// ServeHostTerminal runs a framed root login shell over tunnel.
func ServeHostTerminal(ctx context.Context, tunnel io.ReadWriteCloser) error {
	return serveHostTerminal(ctx, tunnel)
}

// ServeAppConsole relays a framed application container terminal or log follow over tunnel.
func ServeAppConsole(ctx context.Context, tunnel io.ReadWriteCloser, app protocol.AppConsole) error {
	return serveAppConsole(ctx, tunnel, app)
}
