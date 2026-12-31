// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

const localRecoveryAskTimeout = 2 * time.Minute

func init() {
	registerRoutes(func(s *Service, m *http.ServeMux) {
		m.HandleFunc("GET /api/local/v1/cluster/recovery", s.auth(s.clusterRecoveryGet))
		m.HandleFunc("POST /api/local/v1/cluster/recovery", s.auth(s.clusterRecoveryRun))
		m.HandleFunc("POST /api/local/v1/cluster/recovery/discover", s.auth(s.clusterRecoveryDiscover))
		m.HandleFunc("POST /api/local/v1/cluster/recovery/preflight", s.auth(s.clusterRecoveryPreflight))
		m.HandleFunc("POST /api/local/v1/cluster/recovery/cancel", s.auth(s.clusterRecoveryCancel))
	})
}

// clusterRecoveryGet implements GET /api/local/v1/cluster/recovery on the cluster master.
func (s *Service) clusterRecoveryGet(w http.ResponseWriter, r *http.Request) {
	a, membership, ok := s.requireClusterMaster(w)
	if !ok {
		return
	}
	reply(w, http.StatusOK, map[string]any{
		"cluster_id": membership.ClusterID,
		"connection": "fresh",
		"supported":  true,
		"recovery":   agent.ClusterRecoveryForCluster(a.store),
	})
}

// clusterRecoveryDiscover implements POST /api/local/v1/cluster/recovery/discover.
func (s *Service) clusterRecoveryDiscover(w http.ResponseWriter, r *http.Request) {
	var plan protocol.RecoveryPlan
	if !decodeLimit(w, r, 256<<10, &plan) {
		return
	}
	if err := plan.ValidDiscovery(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	a, membership, ok := s.requireClusterMaster(w)
	if !ok {
		return
	}
	extendDeadlines(w, 0, localRecoveryAskTimeout+15*time.Second)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), localRecoveryAskTimeout)
	defer cancel()
	res := agent.ExecuteClusterRecoveryRequest(ctx, a.store, protocol.ClusterRequest{
		RequestID: randomID(),
		ClusterID: membership.ClusterID,
		HostID:    a.store.State.HostID,
		Action:    protocol.ClusterRequestRecoveryDiscover,
		Recovery:  &plan,
	})
	if res.Status != "succeeded" || res.RecoveryDiscovery == nil {
		msg := res.Error
		if msg == "" {
			msg = "the cluster master could not answer the recovery request"
		}
		fail(w, http.StatusConflict, msg)
		return
	}
	reply(w, http.StatusOK, map[string]any{
		"cluster_id": membership.ClusterID,
		"discovery":  res.RecoveryDiscovery,
	})
}

// clusterRecoveryPreflight implements POST /api/local/v1/cluster/recovery/preflight.
func (s *Service) clusterRecoveryPreflight(w http.ResponseWriter, r *http.Request) {
	var plan protocol.RecoveryPlan
	if !decodeLimit(w, r, 512<<10, &plan) {
		return
	}
	if err := plan.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	a, membership, ok := s.requireClusterMaster(w)
	if !ok {
		return
	}
	extendDeadlines(w, 0, localRecoveryAskTimeout+15*time.Second)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), localRecoveryAskTimeout)
	defer cancel()
	res := agent.ExecuteClusterRecoveryRequest(ctx, a.store, protocol.ClusterRequest{
		RequestID: randomID(),
		ClusterID: membership.ClusterID,
		HostID:    a.store.State.HostID,
		Action:    protocol.ClusterRequestRecoveryPreflight,
		Recovery:  &plan,
	})
	if res.Status != "succeeded" || res.RecoveryPreflight == nil {
		msg := res.Error
		if msg == "" {
			msg = "the cluster master could not answer the recovery request"
		}
		fail(w, http.StatusConflict, msg)
		return
	}
	reply(w, http.StatusOK, map[string]any{
		"cluster_id": membership.ClusterID,
		"preflight":  res.RecoveryPreflight,
	})
}

// clusterRecoveryRun implements POST /api/local/v1/cluster/recovery on the cluster master.
func (s *Service) clusterRecoveryRun(w http.ResponseWriter, r *http.Request) {
	var v struct {
		RequestID    string `json:"request_id"`
		Confirmation string `json:"confirmation"`
		protocol.RecoveryExecuteRequest
	}
	if !decodeLimit(w, r, 512<<10, &v) {
		return
	}
	// Normalise set-like slices so retries with reordered choices replay identically.
	slices.SortFunc(v.VMs, func(x, y protocol.RecoveryVMChoice) int { return strings.Compare(x.VMID, y.VMID) })
	slices.Sort(v.StorageIDs)
	slices.Sort(v.AllowUnrecordedVolumes)
	slices.Sort(v.PoweredOffHosts)
	v.PoweredOffHosts = slices.Compact(v.PoweredOffHosts)

	if !strictClusterRequestID.MatchString(v.RequestID) {
		fail(w, http.StatusBadRequest, "a stable request_id is required")
		return
	}
	if err := v.RecoveryExecuteRequest.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	a, _, ok := s.requireClusterMaster(w)
	if !ok {
		return
	}
	if !s.clusterCommandKnown(r.Context(), v.RequestID) {
		name := agent.ClusterName(a.store)
		if name == "" || !strings.EqualFold(strings.TrimSpace(v.Confirmation), strings.TrimSpace(name)) {
			fail(w, http.StatusBadRequest, fmt.Sprintf("the confirmation must be the cluster name %q", name))
			return
		}
	}
	req := v.RecoveryExecuteRequest
	s.submitClusterCommand(w, r, protocol.Command{
		OperationID: v.RequestID,
		Kind:        "cluster-recover",
		Cluster: &protocol.ClusterCommand{
			RequestID:  v.RequestID,
			Action:     protocol.ClusterCommandRecover,
			Membership: protocol.ClusterMembership{MasterHostID: a.store.State.HostID},
			Recovery:   &req,
		},
	})
}

// clusterRecoveryCancel implements POST /api/local/v1/cluster/recovery/cancel on the cluster master.
func (s *Service) clusterRecoveryCancel(w http.ResponseWriter, r *http.Request) {
	var v struct {
		RequestID  string `json:"request_id"`
		RecoveryID string `json:"recovery_id"`
	}
	if !decode(w, r, &v) {
		return
	}
	if !strictClusterRequestID.MatchString(v.RequestID) || !strictClusterRequestID.MatchString(v.RecoveryID) {
		fail(w, http.StatusBadRequest, "a stable request_id and the recovery to cancel are required")
		return
	}
	a, _, ok := s.requireClusterMaster(w)
	if !ok {
		return
	}
	s.submitClusterCommand(w, r, protocol.Command{
		OperationID: v.RequestID,
		Kind:        "cluster-recover",
		Cluster: &protocol.ClusterCommand{
			RequestID:  v.RequestID,
			Action:     protocol.ClusterCommandRecoverCancel,
			Membership: protocol.ClusterMembership{MasterHostID: a.store.State.HostID},
			RecoveryID: v.RecoveryID,
		},
	})
}
