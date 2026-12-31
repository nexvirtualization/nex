// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

// clusterRolloutControlTimeout bounds a control request once it has been accepted: abort and
// rollback_host reach every host the rollout touched, so the bound covers a few unreachable ones.
const clusterRolloutControlTimeout = 10 * time.Minute

// clusterRolloutControlContext is the context a control runs under. An abort restarts the guests the
// rollout stopped and clears maintenance, and a rollback_host reboots a host: a client that
// disconnects or a proxy that gives up must not leave either half done, so the work is not tied
// to the request.
func clusterRolloutControlContext(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(r.Context()), clusterRolloutControlTimeout)
}

// The cluster rollout routes. They exist on the cluster master only: the rollout is the master's own
// durable job (cluster/update.json), driven by its coordinator with no Controller connected. Each
// route calls the same coordinator the relayed cluster-update command calls.

type clusterRolloutRequest struct {
	RequestID  string `json:"request_id"`
	Sequence   uint64 `json:"sequence"`
	RunningVMs string `json:"running_vms,omitempty"`
	DryRun     bool   `json:"dry_run,omitempty"`
}

type clusterRolloutControl struct {
	RequestID string `json:"request_id"`
	Action    string `json:"action"`
	HostID    string `json:"host_id,omitempty"`
	// Force ends an abort whose cleanup is still pending (abort_cleanup_pending).
	Force bool `json:"force,omitempty"`
}

func clusterUpdateRefused(w http.ResponseWriter, err error) {
	var refusal *agent.ClusterUpdateError
	if !errors.As(err, &refusal) {
		reply(w, http.StatusInternalServerError, map[string]string{"code": "internal", "error": "the rollout coordinator failed"})
		return
	}
	status := http.StatusConflict
	switch refusal.Code {
	case "invalid_request":
		status = http.StatusBadRequest
	case "rollout_not_found":
		status = http.StatusNotFound
	}
	reply(w, status, map[string]string{"code": refusal.Code, "error": refusal.Message})
}

// clusterMasterStore is the agent store of this host when it is enrolled and the cluster master, or a
// refusal has been written.
func (s *Service) clusterMasterStore(w http.ResponseWriter) *agent.Store {
	store := s.clusterUpdateCoordinator(w)
	if store == nil {
		return nil
	}
	membership, err := agent.Membership(store)
	if err != nil || membership.MasterHostID != store.State.HostID {
		clusterUpdateRefused(w, &agent.ClusterUpdateError{Code: "not_cluster_master", Message: "only the cluster master runs a rollout"})
		return nil
	}
	return store
}

func (s *Service) clusterUpdateCoordinator(w http.ResponseWriter) *agent.Store {
	handoffAgents.Lock()
	a, err := getHandoffAgent(s.cfg.AgentStateDir)
	handoffAgents.Unlock()
	if err != nil || a.store.State.HostID == "" {
		fail(w, http.StatusConflict, "enroll this Core before updating its cluster")
		return nil
	}
	return a.store
}

func (s *Service) clusterUpdates(w http.ResponseWriter, r *http.Request) {
	store := s.clusterMasterStore(w)
	if store == nil {
		return
	}
	rollout, err := agent.LoadClusterUpdate(store)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "the cluster update status is unavailable")
		return
	}
	reply(w, http.StatusOK, map[string]any{"rollout": rollout})
}

func (s *Service) clusterUpdateStart(w http.ResponseWriter, r *http.Request) {
	store := s.clusterUpdateCoordinator(w)
	if store == nil {
		return
	}
	var body clusterRolloutRequest
	if !decode(w, r, &body) {
		return
	}
	rollout, plan, err := agent.NewClusterUpdateCoordinator(store).Start(r.Context(), body.RequestID, protocol.ClusterUpdateRequest{
		Sequence: body.Sequence, RunningVMs: body.RunningVMs, DryRun: body.DryRun})
	if err != nil {
		clusterUpdateRefused(w, err)
		return
	}
	if body.DryRun {
		reply(w, http.StatusOK, map[string]any{"dry_run": true, "plan": plan})
		return
	}
	reply(w, http.StatusAccepted, map[string]any{"rollout": rollout})
}

func (s *Service) clusterUpdateRollout(w http.ResponseWriter, r *http.Request) {
	store := s.clusterMasterStore(w)
	if store == nil {
		return
	}
	rollout, err := agent.LoadClusterUpdate(store)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "the cluster update status is unavailable")
		return
	}
	if rollout == nil || rollout.ID != r.PathValue("id") {
		clusterUpdateRefused(w, &agent.ClusterUpdateError{Code: "rollout_not_found", Message: "no such rollout"})
		return
	}
	reply(w, http.StatusOK, map[string]any{"rollout": rollout})
}

func (s *Service) clusterUpdateControl(w http.ResponseWriter, r *http.Request) {
	store := s.clusterUpdateCoordinator(w)
	if store == nil {
		return
	}
	var body clusterRolloutControl
	if !decode(w, r, &body) {
		return
	}
	if body.RequestID == "" || len(body.RequestID) > 128 {
		clusterUpdateRefused(w, &agent.ClusterUpdateError{Code: "invalid_request", Message: "a rollout control needs a request_id of at most 128 characters"})
		return
	}
	ctx, cancel := clusterRolloutControlContext(r)
	defer cancel()
	rollout, err := agent.NewClusterUpdateCoordinator(store).Control(ctx, body.RequestID, protocol.ClusterUpdateRequest{
		RolloutID: r.PathValue("id"), Control: body.Action, HostID: body.HostID, Force: body.Force})
	if err != nil {
		clusterUpdateRefused(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"rollout": rollout})
}
