// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

func init() {
	registerRoutes(func(s *Service, m *http.ServeMux) {
		m.HandleFunc("GET /api/local/v1/cluster/cross-site", s.auth(s.clusterCrossSiteList))
		m.HandleFunc("POST /api/local/v1/cluster/vms/{id}/cross-site/preflight", s.auth(s.clusterCrossSiteSourcePreflight))
		m.HandleFunc("POST /api/local/v1/cluster/vms/{id}/cross-site/migrate", s.auth(s.clusterCrossSiteMigrate))
		m.HandleFunc("POST /api/local/v1/cluster/vms/{id}/cross-site/cancel", s.auth(s.clusterCrossSiteCancel))
		m.HandleFunc("POST /api/local/v1/cluster/vms/{id}/cross-site/remove-source-copy", s.auth(s.clusterCrossSiteCleanup))
		m.HandleFunc("POST /api/local/v1/cluster/cross-site/destination/preflight", s.auth(s.clusterCrossSiteDestPreflight))
		m.HandleFunc("POST /api/local/v1/cluster/cross-site/destination/reserve", s.auth(s.clusterCrossSiteDestReserve))
	})
}

const crossSiteBodyLimit = 1 << 20
const crossSiteTimeout = 180 * time.Second

func validCrossSiteIDMap(m map[string]string) bool {
	if len(m) > 64 {
		return false
	}
	for k, v := range m {
		if k == "" || v == "" || len(k) > 128 || len(v) > 128 {
			return false
		}
	}
	return true
}

func (s *Service) clusterCrossSiteList(w http.ResponseWriter, r *http.Request) {
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	moves := agent.ClusterVMCrossSiteReport(a.store)
	if moves == nil {
		moves = []protocol.ClusterVMCrossSite{}
	}
	reply(w, http.StatusOK, map[string]any{
		"cluster_id": membership.ClusterID,
		"moves":      moves,
	})
}

func (s *Service) clusterCrossSiteSourcePreflight(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		DestinationHostID string            `json:"destination_host_id"`
		StorageMap        map[string]string `json:"storage_map,omitempty"`
		NetworkMap        map[string]string `json:"network_map,omitempty"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !validRequestID(id) || !validRequestID(body.DestinationHostID) || !validCrossSiteIDMap(body.StorageMap) || !validCrossSiteIDMap(body.NetworkMap) {
		fail(w, http.StatusBadRequest, "VM id, destination_host_id and valid maps are required")
		return
	}
	s.askMaster(w, r, crossSiteTimeout, func(ctx context.Context, st *agent.Store) (any, error) {
		membership, err := agent.Membership(st)
		if err != nil {
			return nil, httpStatusError{http.StatusConflict, "cluster membership is unavailable"}
		}
		if _, found, err := agent.ClusterVMOwnerHost(st, id); err != nil {
			return nil, httpStatusError{http.StatusServiceUnavailable, "cluster VM state unavailable"}
		} else if !found {
			return nil, httpStatusError{http.StatusNotFound, "VM not found"}
		}
		if hasActiveMember(membership, body.DestinationHostID) {
			return nil, httpStatusError{http.StatusConflict, "the destination host is in the VM's own cluster; use Migrate to move it within the cluster"}
		}
		res := agent.ExecuteClusterCrossSiteRequest(ctx, st, protocol.ClusterRequest{
			RequestID: randomLocalRequestID("cs-src"),
			ClusterID: membership.ClusterID,
			HostID:    st.State.HostID,
			Action:    protocol.CrossSiteActionSourcePreflight,
			CrossSite: &protocol.CrossSiteRequest{VMID: id},
		})
		if res.Status != "succeeded" || res.CrossSite == nil || res.CrossSite.Source == nil {
			msg := res.Error
			if msg == "" {
				msg = "cross-site source preflight failed"
			}
			return nil, httpStatusError{http.StatusConflict, msg}
		}
		return map[string]any{"source": res.CrossSite.Source}, nil
	})
}

type crossSiteDestRequest struct {
	RequestID         string                          `json:"request_id,omitempty"`
	DestinationHostID string                          `json:"destination_host_id"`
	StorageMap        map[string]string               `json:"storage_map,omitempty"`
	NetworkMap        map[string]string               `json:"network_map,omitempty"`
	Source            *protocol.CrossSiteSourceAnswer `json:"source"`
}

func (s *Service) clusterCrossSiteDestPreflight(w http.ResponseWriter, r *http.Request) {
	var body crossSiteDestRequest
	if !decodeLimit(w, r, crossSiteBodyLimit, &body) {
		return
	}
	if body.RequestID != "" || !validRequestID(body.DestinationHostID) ||
		!validCrossSiteIDMap(body.StorageMap) || !validCrossSiteIDMap(body.NetworkMap) ||
		body.Source == nil || body.Source.Valid() != nil {
		fail(w, http.StatusBadRequest, "destination_host_id, valid maps and source preflight answer are required")
		return
	}
	s.askMaster(w, r, crossSiteTimeout, func(ctx context.Context, st *agent.Store) (any, error) {
		membership, err := agent.Membership(st)
		if err != nil {
			return nil, httpStatusError{http.StatusConflict, "cluster membership is unavailable"}
		}
		if !hasActiveMember(membership, body.DestinationHostID) {
			return nil, httpStatusError{http.StatusNotFound, "destination host not found in this cluster"}
		}
		if body.Source.ClusterID == membership.ClusterID {
			return nil, httpStatusError{http.StatusConflict, "the destination host is in the VM's own cluster; use Migrate to move it within the cluster"}
		}
		res := agent.ExecuteClusterCrossSiteRequest(ctx, st, protocol.ClusterRequest{
			RequestID: randomLocalRequestID("cs-dst"),
			ClusterID: membership.ClusterID,
			HostID:    st.State.HostID,
			Action:    protocol.CrossSiteActionDestinationPreflight,
			CrossSite: &protocol.CrossSiteRequest{
				DestinationHostID: body.DestinationHostID,
				StorageMap:        body.StorageMap,
				NetworkMap:        body.NetworkMap,
				Source:            body.Source,
			},
		})
		if res.Status != "succeeded" || res.CrossSite == nil || res.CrossSite.Destination == nil {
			msg := res.Error
			if msg == "" {
				msg = "cross-site destination preflight failed"
			}
			return nil, httpStatusError{http.StatusConflict, msg}
		}
		return map[string]any{"destination": res.CrossSite.Destination}, nil
	})
}

func (s *Service) clusterCrossSiteDestReserve(w http.ResponseWriter, r *http.Request) {
	var body crossSiteDestRequest
	if !decodeLimit(w, r, crossSiteBodyLimit, &body) {
		return
	}
	if !validRequestID(body.RequestID) || !validRequestID(body.DestinationHostID) ||
		!validCrossSiteIDMap(body.StorageMap) || !validCrossSiteIDMap(body.NetworkMap) ||
		body.Source == nil || body.Source.Valid() != nil {
		fail(w, http.StatusBadRequest, "request_id, destination_host_id, valid maps and source preflight answer are required")
		return
	}
	s.askMaster(w, r, crossSiteTimeout, func(ctx context.Context, st *agent.Store) (any, error) {
		membership, err := agent.Membership(st)
		if err != nil {
			return nil, httpStatusError{http.StatusConflict, "cluster membership is unavailable"}
		}
		if !hasActiveMember(membership, body.DestinationHostID) {
			return nil, httpStatusError{http.StatusNotFound, "destination host not found in this cluster"}
		}
		if body.Source.ClusterID == membership.ClusterID {
			return nil, httpStatusError{http.StatusConflict, "the destination host is in the VM's own cluster; use Migrate to move it within the cluster"}
		}
		if len(body.Source.Blockers) > 0 {
			return nil, httpStatusError{http.StatusConflict, body.Source.Blockers[0]}
		}
		res := agent.ExecuteClusterCrossSiteRequest(ctx, st, protocol.ClusterRequest{
			RequestID: body.RequestID,
			ClusterID: membership.ClusterID,
			HostID:    st.State.HostID,
			Action:    protocol.CrossSiteActionAccept,
			CrossSite: &protocol.CrossSiteRequest{
				DestinationHostID: body.DestinationHostID,
				StorageMap:        body.StorageMap,
				NetworkMap:        body.NetworkMap,
				Source:            body.Source,
			},
		})
		if res.Status != "succeeded" || res.CrossSite == nil || res.CrossSite.Accept == nil {
			msg := res.Error
			if msg == "" {
				msg = "cross-site destination reservation failed"
			}
			return nil, httpStatusError{http.StatusConflict, msg}
		}
		return map[string]any{"accept": res.CrossSite.Accept}, nil
	})
}

func (s *Service) clusterCrossSiteMigrate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		RequestID         string                    `json:"request_id"`
		DestinationHostID string                    `json:"destination_host_id"`
		StorageMap        map[string]string         `json:"storage_map,omitempty"`
		NetworkMap        map[string]string         `json:"network_map,omitempty"`
		Accept            *protocol.CrossSiteAccept `json:"accept"`
	}
	if !decodeLimit(w, r, crossSiteBodyLimit, &body) {
		return
	}
	if !validRequestID(body.RequestID) || !validRequestID(id) || !validRequestID(body.DestinationHostID) ||
		!validCrossSiteIDMap(body.StorageMap) || !validCrossSiteIDMap(body.NetworkMap) ||
		body.Accept == nil || body.Accept.Valid() != nil || body.Accept.DestinationHostID != body.DestinationHostID {
		fail(w, http.StatusBadRequest, "request_id, VM id, destination_host_id and matching destination accept reservation are required")
		return
	}
	for k, v := range body.StorageMap {
		if body.Accept.StorageMap[k] != v {
			fail(w, http.StatusBadRequest, "storage_map does not match the destination reservation")
			return
		}
	}
	for k, v := range body.NetworkMap {
		if body.Accept.NetworkMap[k] != v {
			fail(w, http.StatusBadRequest, "network_map does not match the destination reservation")
			return
		}
	}
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	if body.Accept.DestinationClusterID == membership.ClusterID || hasActiveMember(membership, body.DestinationHostID) {
		fail(w, http.StatusConflict, "the destination host is in the VM's own cluster; use Migrate to move it within the cluster")
		return
	}
	if !s.clusterCommandKnown(r.Context(), body.RequestID) {
		if !body.Accept.ExpiresAt.After(time.Now()) {
			fail(w, http.StatusConflict, "the space held on the destination host has expired; check the move again")
			return
		}
		if _, found, err := agent.ClusterVMOwnerHost(a.store, id); err != nil {
			fail(w, http.StatusServiceUnavailable, "cluster VM state unavailable")
			return
		} else if !found {
			fail(w, http.StatusNotFound, "VM not found")
			return
		}
	}
	s.submitClusterCommand(w, r, protocol.Command{
		OperationID: body.RequestID,
		Kind:        protocol.CrossSiteKindMigrate,
		Cluster: &protocol.ClusterCommand{
			RequestID:  body.RequestID,
			Action:     protocol.CrossSiteActionMigrate,
			Membership: protocol.ClusterMembership{MasterHostID: a.store.State.HostID},
			CrossSite: &protocol.CrossSiteCommand{
				VMID:   id,
				Accept: body.Accept,
			},
		},
	})
}

func (s *Service) clusterCrossSiteCancel(w http.ResponseWriter, r *http.Request) {
	s.clusterCrossSiteFollowup(w, r, protocol.CrossSiteKindCancel, protocol.CrossSiteActionCancel)
}

func (s *Service) clusterCrossSiteCleanup(w http.ResponseWriter, r *http.Request) {
	s.clusterCrossSiteFollowup(w, r, protocol.CrossSiteKindCleanup, protocol.CrossSiteActionCleanup)
}

func (s *Service) clusterCrossSiteFollowup(w http.ResponseWriter, r *http.Request, kind, action string) {
	id := r.PathValue("id")
	var body struct {
		RequestID       string `json:"request_id"`
		SourceClusterID string `json:"source_cluster_id"`
		OperationID     string `json:"operation_id"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !validRequestID(body.RequestID) || !validRequestID(id) || !validRequestID(body.SourceClusterID) || !protocol.ValidSnapshotOperationID(body.OperationID) {
		fail(w, http.StatusBadRequest, "request_id, VM id, source_cluster_id and operation_id are required")
		return
	}
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	if body.SourceClusterID != membership.ClusterID {
		fail(w, http.StatusConflict, "the selected move is run by another cluster's master; connect to the master of cluster "+body.SourceClusterID)
		return
	}
	if !s.clusterCommandKnown(r.Context(), body.RequestID) {
		moves := agent.ClusterVMCrossSiteReport(a.store)
		found := slices.ContainsFunc(moves, func(m protocol.ClusterVMCrossSite) bool {
			return m.Direction == "outgoing" && m.VMID == id && m.OperationID == body.OperationID
		})
		if !found {
			fail(w, http.StatusConflict, "the selected cross-site move is no longer reported by its source cluster; refresh before trying again")
			return
		}
	}
	s.submitClusterCommand(w, r, protocol.Command{
		OperationID: body.RequestID,
		Kind:        kind,
		Cluster: &protocol.ClusterCommand{
			RequestID:  body.RequestID,
			Action:     action,
			Membership: protocol.ClusterMembership{MasterHostID: a.store.State.HostID},
			CrossSite: &protocol.CrossSiteCommand{
				VMID:        id,
				OperationID: body.OperationID,
			},
		},
	})
}
