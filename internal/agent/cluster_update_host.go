// SPDX-License-Identifier: AGPL-3.0-only
package agent

// The host side of a cluster rollout. The master's coordinator (cluster_update.go) asks; this file
// answers for the host it runs on: a read-only status, and one idempotent step at a time. Every
// piece of image work is the host engine's own (internal/nexupdate keeps /var/lib/nex/image/
// state.json); this code only maps a step onto the engine and onto the guests the host runs.
// The master reaches itself through the same two functions the peer routes call, so a master's
// own step is no different from a member's.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nexvirtualization/nex/internal/nexupdate"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const (
	clusterUpdateStepPath   = "/api/v1/cluster/updates/step"
	clusterUpdateStatusPath = "/api/v1/cluster/updates/status"
	clusterUpdateBlobPath   = "/api/v1/cluster/updates/blobs/"
	clusterUpdateImageDir   = "/var/lib/nex/image"
)

// ClusterUpdateGuests is what a rollout does to the guests of one host. The default goes through
// the same start/stop admission a Controller-sent power command takes; a lab replaces it.
type ClusterUpdateGuests interface {
	// Running lists the IDs of guests that are not shut off.
	Running(ctx context.Context) ([]string, error)
	// Shutdown asks one guest to shut down gracefully; it never forces.
	Shutdown(ctx context.Context, opID, vmID string) error
	// Start starts one guest through the master's start admission.
	Start(ctx context.Context, opID, vmID string) error
}

var (
	clusterUpdateGuestOps  = func(s *Store) ClusterUpdateGuests { return localClusterUpdateGuests{s} }
	clusterUpdateFreeBytes = func() uint64 {
		var st syscall.Statfs_t
		if syscall.Statfs(clusterUpdateImageDir, &st) != nil {
			return 0
		}
		return st.Bavail * uint64(st.Bsize)
	}
)

type localClusterUpdateGuests struct{ s *Store }

func (g localClusterUpdateGuests) engine() *vmhost.ManagedEngine {
	return vmhost.NewManaged(filepath.Join(g.s.dir, vmhost.JournalDir))
}

func (g localClusterUpdateGuests) Running(ctx context.Context) ([]string, error) {
	out, err := virsh(ctx, "list", "--uuid")
	if err != nil {
		return nil, err
	}
	return strings.Fields(out), nil
}

func (g localClusterUpdateGuests) power(ctx context.Context, opID, vmID, action string) error {
	cmd := protocol.Command{OperationID: opID, Kind: "vm-power", Power: &protocol.VMPowerRequest{
		VMID: vmID, ClusterID: g.s.State.ClusterID, HostID: g.s.State.HostID, Action: action}}
	if !isClusterVMStopOnly(cmd) {
		var release func()
		var err error
		ctx, release, err = vmhost.WithBondStorageConsumer(ctx, g.s.dir)
		if err != nil {
			return err
		}
		defer release()
	}
	// Callers watch the guest themselves, so a shutdown reports once libvirt accepts the request.
	ctx = vmhost.WithPowerRequestOnly(withMasterlessAdmission(ctx))
	finish, err := AdmitClusterVMExecution(ctx, g.s, cmd)
	if err != nil {
		return err
	}
	executionCtx, err := clusterVMCommandExecutionContext(ctx, g.s, cmd)
	if err != nil {
		if finish != nil {
			_ = finish(protocol.Result{}, err) // releases what the admission holds: a start permit, its recheck
		}
		return err
	}
	result, execErr := g.engine().Execute(executionCtx, cmd, mediaFetcher(g.s.State))
	if finish != nil {
		if finishErr := finish(result, execErr); finishErr != nil && execErr == nil {
			return finishErr
		}
	}
	if execErr != nil {
		return execErr
	}
	if result.Status != "succeeded" {
		return errors.New(result.Error)
	}
	return nil
}

func (g localClusterUpdateGuests) Shutdown(ctx context.Context, opID, vmID string) error {
	return g.power(ctx, opID, vmID, "shutdown")
}

func (g localClusterUpdateGuests) Start(ctx context.Context, opID, vmID string) error {
	return g.power(ctx, opID, vmID, "start")
}

// clusterUpdateOpID is the deterministic operation ID of one guest action inside one step, so a
// repeated step repeats the same journaled operation instead of starting a second one.
func clusterUpdateOpID(stepID, vmID string) string {
	sum := sha256.Sum256([]byte(stepID + "\x00" + vmID))
	return hex.EncodeToString(sum[:16])
}

func clusterUpdateEngineStatus(ctx context.Context) (nexupdate.ImageStatus, *protocol.ClusterUpdateStepResult) {
	engine := currentImageUpdater()
	if engine == nil {
		return nexupdate.ImageStatus{}, &protocol.ClusterUpdateStepResult{Code: "no_image_update_engine", Message: "this host has no image update engine"}
	}
	st, err := engine.Status(ctx)
	if err != nil {
		return st, clusterUpdateRefusal(err)
	}
	return st, nil
}

func clusterUpdateRefusal(err error) *protocol.ClusterUpdateStepResult {
	var refusal *nexupdate.Error
	if errors.As(err, &refusal) {
		return &protocol.ClusterUpdateStepResult{Code: refusal.Code, Message: refusal.Message}
	}
	return &protocol.ClusterUpdateStepResult{Code: "internal", Message: "the update engine failed"}
}

func clusterUpdateSlotSequence(st nexupdate.ImageStatus, roles ...string) uint64 {
	for _, slot := range st.Slots {
		for _, role := range roles {
			if slot.Role == role && slot.Sequence > 0 {
				return uint64(slot.Sequence)
			}
		}
	}
	return 0
}

// ClusterUpdateHostStatusFor is GET /api/v1/cluster/updates/status: this host's own observation of
// its image engine and its guests. It changes nothing.
func ClusterUpdateHostStatusFor(ctx context.Context, s *Store) (protocol.ClusterUpdateHostStatus, error) {
	out := protocol.ClusterUpdateHostStatus{HostID: s.State.HostID, ObservedAt: time.Now().UTC()}
	st, refusal := clusterUpdateEngineStatus(ctx)
	if refusal != nil {
		return out, errors.New(refusal.Code + ": " + refusal.Message)
	}
	out.Channel, out.Phase, out.StateFormat = st.Channel, st.Phase, st.StateFormat
	out.RunningSequence = clusterUpdateSlotSequence(st, "booted")
	out.StagedSequence = clusterUpdateSlotSequence(st, "armed", "staged")
	out.FreeBytes = clusterUpdateFreeBytes()
	out.Busy = st.Running
	if st.Failure != nil {
		out.Failure = st.Failure.Code
	}
	if a := st.Available; a != nil {
		target := &protocol.ClusterUpdateTarget{Sequence: uint64(a.Sequence), StateFormat: a.Compat.StateFormat,
			MinControllerAPIEpoch: a.Compat.MinControllerAPIEpoch, MixedCluster: a.Compat.MixedCluster}
		for _, c := range a.Components {
			if c.Required && !c.OnDemand && c.Bytes > 0 {
				target.RequiredBytes += uint64(c.Bytes)
			}
			if c.Kind == "vm-image" && c.ID == "controller" && a.Compat.ControllerFirst {
				target.ControllerImage = true
			}
		}
		out.Target = target
	}
	var err error
	if out.ControllerVM, err = vmhost.HasControllerProfile(ApplianceJournalDir); err != nil {
		return out, errors.New("controller_scan_unavailable: this host's Controller appliance record cannot be read")
	}
	running, err := clusterUpdateGuestOps(s).Running(ctx)
	if err != nil {
		return out, errors.New("vm_inventory_unavailable: the running virtual machines cannot be listed")
	}
	out.RunningVMs = running
	return out, nil
}

// ClusterUpdateHostStep runs one rollout step on this host. A step is a request to converge, so a
// repeat with the same StepID is answered from the host's current state and never runs twice.
func ClusterUpdateHostStep(ctx context.Context, s *Store, step protocol.ClusterUpdateStep) protocol.ClusterUpdateStepResult {
	if err := step.Valid(); err != nil {
		return protocol.ClusterUpdateStepResult{Code: "invalid_step", Message: err.Error()}
	}
	// The step ID is the engine's request ID for stage, activate and rollback; the engine would
	// refuse a malformed one only after the coordinator had already moved on.
	if !nexupdate.ValidRequestID(step.StepID) {
		return protocol.ClusterUpdateStepResult{Code: "invalid_step", Message: "step_id must be 8 to 64 letters, digits, - or _"}
	}
	engine := currentImageUpdater()
	if engine == nil {
		return protocol.ClusterUpdateStepResult{Code: "no_image_update_engine", Message: "this host has no image update engine"}
	}
	st, refusal := clusterUpdateEngineStatus(ctx)
	if refusal != nil {
		return *refusal
	}
	running := clusterUpdateSlotSequence(st, "booted")
	switch step.Action {
	case "check":
		// The engine offers no release a host already runs, so there is nothing left to verify.
		if running == step.Sequence {
			return protocol.ClusterUpdateStepResult{Done: true}
		}
		if st.Available == nil || uint64(st.Available.Sequence) != step.Sequence {
			if _, err := engine.Check(ctx); err != nil {
				return *clusterUpdateRefusal(err)
			}
			if st, refusal = clusterUpdateEngineStatus(ctx); refusal != nil {
				return *refusal
			}
		}
		if st.Available == nil || uint64(st.Available.Sequence) != step.Sequence {
			return protocol.ClusterUpdateStepResult{Code: "release_unavailable", Message: "this host's channel does not offer the release"}
		}
		return protocol.ClusterUpdateStepResult{Done: true}
	case "stage":
		if clusterUpdateSlotSequence(st, "armed", "staged") == step.Sequence || running == step.Sequence {
			return protocol.ClusterUpdateStepResult{Done: true}
		}
		if _, _, err := engine.Apply(ctx, nexupdate.ApplyRequest{RequestID: step.StepID, Sequence: int(step.Sequence), Activate: "stage_only"}); err != nil {
			return *clusterUpdateRefusal(err)
		}
		return clusterUpdateOperationResult(ctx, step)
	case "controller":
		// controller_first: this host owns the Controller VM and replaces its system image, under the
		// step ID as the swap's operation ID. A repeat resumes or replays the same journaled swap.
		op, _, err := engine.Apply(ctx, nexupdate.ApplyRequest{RequestID: step.StepID, Sequence: int(step.Sequence), Scope: "controller", Activate: "stage_only"})
		if err != nil {
			return *clusterUpdateRefusal(err)
		}
		switch {
		case op.Error != nil:
			return protocol.ClusterUpdateStepResult{Code: op.Error.Code, Message: op.Error.Message}
		case op.FinishedAt != nil:
			return protocol.ClusterUpdateStepResult{Done: true}
		}
		return protocol.ClusterUpdateStepResult{}
	case "activate":
		if st.Phase == nexupdate.PhaseArmed {
			if clusterUpdateSlotSequence(st, "armed") != step.Sequence {
				return protocol.ClusterUpdateStepResult{Code: "sequence_mismatch", Message: "the armed release does not match the rollout"}
			}
			return protocol.ClusterUpdateStepResult{Done: true}
		}
		if running == step.Sequence {
			return protocol.ClusterUpdateStepResult{Done: true}
		}
		if clusterUpdateSlotSequence(st, "staged") != step.Sequence {
			return protocol.ClusterUpdateStepResult{Code: "sequence_mismatch", Message: "the staged or armed release does not match the rollout"}
		}
		// Guests were shut down by the rollout before this step; the engine's own refuse policy
		// is the last guard, so a guest that appeared since blocks the reboot.
		if _, _, err := engine.Activate(ctx, nexupdate.ActionRequest{RequestID: step.StepID, RunningVMs: "refuse"}); err != nil {
			return *clusterUpdateRefusal(err)
		}
		return protocol.ClusterUpdateStepResult{Done: true}
	case "confirm":
		switch {
		case st.Phase == nexupdate.PhaseRolledBack:
			return protocol.ClusterUpdateStepResult{Code: "rolled_back", Message: "the host fell back to its previous release"}
		case running == step.Sequence && !clusterUpdateUnconfirmed(st.Phase):
			return protocol.ClusterUpdateStepResult{Done: true}
		}
		return protocol.ClusterUpdateStepResult{}
	case "rollback":
		if _, _, err := engine.Rollback(ctx, nexupdate.ActionRequest{RequestID: step.StepID, RunningVMs: "refuse"}); err != nil {
			return *clusterUpdateRefusal(err)
		}
		return protocol.ClusterUpdateStepResult{Done: true}
	case "drain", "undrain":
		return clusterUpdateGuestStep(ctx, s, step)
	}
	return protocol.ClusterUpdateStepResult{Code: "invalid_step", Message: "unknown step action"}
}

// clusterUpdateOperationResult reports an engine operation this step started: still running, done,
// or failed with the engine's own code.
func clusterUpdateOperationResult(ctx context.Context, step protocol.ClusterUpdateStep) protocol.ClusterUpdateStepResult {
	st, refusal := clusterUpdateEngineStatus(ctx)
	if refusal != nil {
		return *refusal
	}
	if clusterUpdateSlotSequence(st, "armed", "staged") == step.Sequence {
		return protocol.ClusterUpdateStepResult{Done: true}
	}
	if op := st.Operation; op != nil && op.ID == step.StepID && op.Error != nil {
		return protocol.ClusterUpdateStepResult{Code: op.Error.Code, Message: op.Error.Message}
	}
	return protocol.ClusterUpdateStepResult{}
}

// clusterUpdateGuestStep shuts down (drain) or starts (undrain) exactly the listed guests, so the
// list the master recorded before it asked is the whole of what a step may touch.
func clusterUpdateGuestStep(ctx context.Context, s *Store, step protocol.ClusterUpdateStep) protocol.ClusterUpdateStepResult {
	guests := clusterUpdateGuestOps(s)
	running, err := guests.Running(ctx)
	if err != nil {
		return protocol.ClusterUpdateStepResult{Code: "vm_inventory_unavailable", Message: "the running virtual machines cannot be listed"}
	}
	isRunning := map[string]bool{}
	for _, id := range running {
		isRunning[id] = true
	}
	done := true
	var last error
	for _, id := range step.VMIDs {
		switch {
		case step.Action == "drain" && isRunning[id]:
			done = false
			if err := guests.Shutdown(ctx, clusterUpdateOpID(step.StepID, id), id); err != nil {
				last = err
			}
		case step.Action == "undrain" && !isRunning[id]:
			done = false
			if err := guests.Start(ctx, clusterUpdateOpID(step.StepID, id), id); err != nil {
				last = err
			}
		}
	}
	result := protocol.ClusterUpdateStepResult{Done: done}
	if last != nil {
		// Not a refusal code: a guest that cannot start yet (the master is rebooting, admission
		// refuses) is retried by the coordinator until its step deadline, under a new step
		// identity because the engine journals a failed operation under its ID.
		result.Message = last.Error()
	}
	return result
}

// clusterUpdateVerified remembers which blob files already hashed to their name, keyed by the file's
// identity (path, size, modification time), so a ranged resume does not rehash a multi-gigabyte file.
var clusterUpdateVerified sync.Map

type clusterUpdateFileID struct {
	path string
	size int64
	mod  time.Time
}

// clusterUpdateBlobFile finds a staged, hash-named blob in the host engine's staging area. Only a
// file whose content hashes to its name is ever served.
func clusterUpdateBlobFile(dir, sha string) (string, bool) {
	if len(sha) != 64 || strings.Trim(sha, "0123456789abcdef") != "" {
		return "", false
	}
	matches, _ := filepath.Glob(filepath.Join(dir, "staging", "*", sha))
	for _, path := range matches {
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		info, err := f.Stat()
		if err != nil {
			f.Close()
			continue
		}
		id := clusterUpdateFileID{path, info.Size(), info.ModTime()}
		if _, ok := clusterUpdateVerified.Load(id); ok {
			f.Close()
			return path, true
		}
		h := sha256.New()
		_, err = io.Copy(h, f)
		f.Close()
		if err == nil && hex.EncodeToString(h.Sum(nil)) == sha {
			clusterUpdateVerified.Store(id, sha)
			return path, true
		}
	}
	return "", false
}

// ClusterUpdateHandler serves the three peer routes. step and status are the master's alone; a blob
// is the master's cache and any ready member may read it (it verifies the hash itself).
func ClusterUpdateHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		isBlob := strings.HasPrefix(r.URL.Path, clusterUpdateBlobPath)
		var err error
		if isBlob {
			_, err = AuthenticateClusterPeer(s, r)
		} else {
			_, err = AuthenticateClusterMaster(s, r)
		}
		if err != nil {
			http.Error(w, "update peer rejected", http.StatusUnauthorized)
			return
		}
		switch {
		case isBlob:
			sha := strings.TrimPrefix(r.URL.Path, clusterUpdateBlobPath)
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			path, ok := clusterUpdateBlobFile(clusterUpdateImageDir, sha)
			if !ok {
				http.NotFound(w, r)
				return
			}
			f, err := os.Open(path)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			defer f.Close()
			http.ServeContent(w, r, "", time.Time{}, f)
		case r.URL.Path == clusterUpdateStatusPath && r.Method == http.MethodGet:
			status, err := ClusterUpdateHostStatusFor(r.Context(), s)
			if err != nil {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
			writeClusterUpdateJSON(w, status)
		case r.URL.Path == clusterUpdateStepPath && r.Method == http.MethodPost:
			var step protocol.ClusterUpdateStep
			if decodeClusterUpdateJSON(r.Body, &step) != nil {
				http.Error(w, "invalid update step", http.StatusBadRequest)
				return
			}
			writeClusterUpdateJSON(w, ClusterUpdateHostStep(r.Context(), s, step))
		default:
			http.NotFound(w, r)
		}
	})
}

func clusterUpdatePeerPath(path string) bool {
	return path == clusterUpdateStepPath || path == clusterUpdateStatusPath || strings.HasPrefix(path, clusterUpdateBlobPath)
}

// clusterUpdatePeerSource is a member's view of its master's blob cache, as an update Source. It has
// no metadata (a member's metadata comes from its channel or an import) and fails closed on
// anything that is not a blob, so nexupdate.PeerFirstSource falls back to the origin.
type clusterUpdatePeerSource struct{ store func() *Store }

// ClusterUpdatePeerSource returns the member-side source for the master's blob cache. store is called
// per request because the agent store may not exist when the engine is built.
func ClusterUpdatePeerSource(store func() *Store) nexupdate.Source {
	return clusterUpdatePeerSource{store}
}

func (clusterUpdatePeerSource) Fetch(context.Context, string, int64) ([]byte, error) {
	return nil, errors.New("the master's update cache serves blobs only")
}

func (p clusterUpdatePeerSource) Blob(ctx context.Context, name string, offset int64, validator string) (io.ReadCloser, bool, string, error) {
	s := p.store()
	sha, ok := strings.CutPrefix(name, "blobs/sha256-")
	if s == nil || !ok || len(sha) != 64 {
		return nil, false, "", errors.New("not a blob of the master's update cache")
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || state.Membership.Valid() != nil || state.Membership.MasterHostID == s.State.HostID || state.MasterURL == "" {
		return nil, false, "", errors.New("this host has no cluster master to read a blob from")
	}
	client, err := ClusterPeerClient(s, state.MasterURL)
	if err != nil {
		return nil, false, "", err
	}
	// The client's 15 s timeout covers reading the body, which the engine streams for as long as the
	// transfer takes; the request context bounds it instead.
	client.Timeout = 0
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(state.MasterURL, "/")+clusterUpdateBlobPath+sha, nil)
	if err != nil {
		return nil, false, "", err
	}
	if offset > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
		if validator != "" {
			req.Header.Set("If-Range", validator)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, false, "", err
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		resp.Body.Close()
		return nil, false, "", errors.New("the master's cache does not have this blob")
	}
	return resp.Body, resp.StatusCode == http.StatusPartialContent, resp.Header.Get("ETag"), nil
}
