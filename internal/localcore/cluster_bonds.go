// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"net/http"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

func init() {
	registerRoutes(func(s *Service, m *http.ServeMux) {
		m.HandleFunc("GET /api/local/v1/cluster/bonds", s.auth(s.listClusterBonds))
		m.HandleFunc("POST /api/local/v1/cluster/bonds", s.auth(s.createClusterBond))
		m.HandleFunc("PATCH /api/local/v1/cluster/bonds/{id}", s.auth(s.updateClusterBond))
		m.HandleFunc("DELETE /api/local/v1/cluster/bonds/{id}", s.auth(s.deleteClusterBond))
	})
}

type clusterBondCreateRequest struct {
	RequestID string                 `json:"request_id"`
	ClusterID string                 `json:"cluster_id"`
	Name      string                 `json:"name"`
	Mode      string                 `json:"mode"`
	Bindings  []protocol.BondBinding `json:"bindings"`
}

type clusterBondLifecycleRequest struct {
	RequestID          string                 `json:"request_id"`
	ClusterID          string                 `json:"cluster_id"`
	ExpectedGeneration uint64                 `json:"expected_generation"`
	Name               string                 `json:"name,omitempty"`
	Mode               string                 `json:"mode,omitempty"`
	Bindings           []protocol.BondBinding `json:"bindings,omitempty"`
}

func (s *Service) listClusterBonds(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		fail(w, http.StatusBadRequest, "unexpected query parameters")
		return
	}
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	reply(w, http.StatusOK, agent.BuildClusterBondsView(r.Context(), a.store, membership))
}

func (s *Service) createClusterBond(w http.ResponseWriter, r *http.Request) {
	var body clusterBondCreateRequest
	if !decode(w, r, &body) {
		return
	}
	desired := protocol.Bond{
		ClusterID: body.ClusterID,
		Name:      body.Name,
		Mode:      body.Mode,
		Bindings:  body.Bindings,
	}
	if !validRequestID(body.RequestID) || protocol.ValidateBondCreateIntent(desired) != nil {
		fail(w, http.StatusBadRequest, "bond name, mode, host bindings and distinct permanent member identities required; Core allocates bond identities")
		return
	}
	_, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	if body.ClusterID != membership.ClusterID {
		fail(w, http.StatusConflict, "cluster_id does not match this cluster")
		return
	}
	req := protocol.BondRequest{
		OperationID: body.RequestID,
		HostID:      membership.MasterHostID,
		Action:      "create",
		Bond:        desired,
	}
	cmd := protocol.Command{
		OperationID: body.RequestID,
		Kind:        "bond-create",
		Bond:        &req,
	}
	if s.clusterCommandKnown(r.Context(), body.RequestID) {
		s.submitClusterCommand(w, r, cmd)
		return
	}
	for _, binding := range body.Bindings {
		if _, ready := readyClusterMember(membership, binding.HostID); !ready {
			fail(w, http.StatusConflict, "bond member host is not a ready member of this cluster")
			return
		}
	}
	s.submitClusterCommand(w, r, cmd)
}

func (s *Service) updateClusterBond(w http.ResponseWriter, r *http.Request) {
	s.clusterBondLifecycle(w, r, false)
}

func (s *Service) deleteClusterBond(w http.ResponseWriter, r *http.Request) {
	s.clusterBondLifecycle(w, r, true)
}

func (s *Service) clusterBondLifecycle(w http.ResponseWriter, r *http.Request, remove bool) {
	var body clusterBondLifecycleRequest
	if !decode(w, r, &body) {
		return
	}
	id := r.PathValue("id")
	action, kind := "update", "bond-update"
	if remove {
		action, kind = "remove", "bond-remove"
	}
	if !validRequestID(body.RequestID) || !validRequestID(id) || body.ClusterID == "" ||
		body.ExpectedGeneration == 0 || body.ExpectedGeneration == ^uint64(0) {
		fail(w, http.StatusBadRequest, "request, cluster, bond and expected generation required")
		return
	}
	if remove {
		if body.Name != "" || body.Mode != "" || len(body.Bindings) != 0 {
			fail(w, http.StatusBadRequest, "bond removal takes only its identity and expected generation")
			return
		}
	} else {
		intent := protocol.Bond{ClusterID: body.ClusterID, Name: body.Name, Mode: body.Mode, Bindings: body.Bindings}
		if protocol.ValidateBondCreateIntent(intent) != nil {
			fail(w, http.StatusBadRequest, "bond name, mode and unallocated host member bindings required")
			return
		}
	}
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	if body.ClusterID != membership.ClusterID {
		fail(w, http.StatusConflict, "cluster_id does not match this cluster")
		return
	}
	req := protocol.BondRequest{
		OperationID:        body.RequestID,
		HostID:             membership.MasterHostID,
		Action:             action,
		ExpectedGeneration: body.ExpectedGeneration,
		Bond: protocol.Bond{
			ID:        id,
			ClusterID: membership.ClusterID,
			Name:      body.Name,
			Mode:      body.Mode,
			Bindings:  body.Bindings,
		},
	}
	cmd := protocol.Command{
		OperationID: body.RequestID,
		Kind:        kind,
		Bond:        &req,
	}
	if s.clusterCommandKnown(r.Context(), body.RequestID) {
		s.submitClusterCommand(w, r, cmd)
		return
	}
	for _, binding := range body.Bindings {
		if _, ready := readyClusterMember(membership, binding.HostID); !ready {
			fail(w, http.StatusConflict, "bond member host is not a ready member of this cluster")
			return
		}
	}
	inv, err := agent.ClusterBondInventory(a.store)
	if err != nil {
		fail(w, http.StatusConflict, "the bond list is unavailable")
		return
	}
	matched := false
	for _, b := range inv {
		if b.Bond.ID == id && !b.Tombstone && b.Bond.ClusterID == membership.ClusterID && b.Bond.Generation == body.ExpectedGeneration {
			matched = true
			break
		}
	}
	if !matched {
		fail(w, http.StatusConflict, "bond generation is unavailable or changed; refresh Core inventory")
		return
	}
	s.submitClusterCommand(w, r, cmd)
}
