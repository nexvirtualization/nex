// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"net/http"
	"slices"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

func init() {
	registerRoutes(func(s *Service, m *http.ServeMux) {
		m.HandleFunc("GET /api/local/v1/cluster/ha", s.auth(s.clusterHAGet))
		m.HandleFunc("PUT /api/local/v1/cluster/ha", s.auth(s.clusterHASet))
		m.HandleFunc("POST /api/local/v1/cluster/ha/approvals/{id}", s.auth(s.clusterHAApprovalDecide))
		m.HandleFunc("GET /api/local/v1/cluster/ha/app-hardware", s.auth(s.clusterHAAppHardware))
	})
}

// clusterHAGet implements GET /api/local/v1/cluster/ha on the cluster master.
func (s *Service) clusterHAGet(w http.ResponseWriter, r *http.Request) {
	a, membership, ok := s.requireClusterMaster(w)
	if !ok {
		return
	}
	ha, refusals, status, approvals, events, err := agent.ClusterHASnapshot(a.store)
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	reply(w, http.StatusOK, map[string]any{
		"cluster_id":    membership.ClusterID,
		"authoritative": true,
		"connection":    "fresh",
		"ha":            ha,
		"refusals":      refusals,
		"status":        status,
		"approvals":     approvals,
		"events":        events,
	})
}

// clusterHASet implements PUT /api/local/v1/cluster/ha on the cluster master.
func (s *Service) clusterHASet(w http.ResponseWriter, r *http.Request) {
	var v struct {
		RequestID string             `json:"request_id"`
		HA        protocol.ClusterHA `json:"ha"`
		Expected  protocol.ClusterHA `json:"expected"`
	}
	if !decodeLimit(w, r, 512<<10, &v) {
		return
	}
	_, membership, ok := s.requireClusterMaster(w)
	if !ok {
		return
	}
	if !strictClusterRequestID.MatchString(v.RequestID) {
		fail(w, http.StatusBadRequest, "a stable request_id is required")
		return
	}
	req := protocol.ClusterHARequest{
		ClusterID: membership.ClusterID,
		HA:        v.HA,
		Expected:  v.Expected,
	}
	if err := req.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	for _, p := range req.HA.Policies {
		if q := p.Limits.QuietHours; q != nil {
			if _, err := time.LoadLocation(q.TimeZone); err != nil {
				fail(w, http.StatusBadRequest, "policy "+p.Name+": the time zone "+q.TimeZone+" is not known to this host")
				return
			}
		}
	}
	if !s.clusterCommandKnown(r.Context(), v.RequestID) && (haUsesAppHardware(req.HA) || haUsesAppHardware(req.Expected)) {
		if available, _ := agent.AppHardwareStatus(); !available {
			fail(w, http.StatusConflict, "the cluster master needs application hardware runtime support")
			return
		}
	}
	s.submitClusterCommand(w, r, protocol.Command{
		OperationID: v.RequestID,
		Kind:        "cluster-ha",
		ClusterHA:   &req,
	})
}

func haUsesAppHardware(ha protocol.ClusterHA) bool {
	for _, p := range ha.Policies {
		if len(p.ApplicationHardware) > 0 {
			return true
		}
	}
	return false
}

// clusterHAApprovalDecide implements POST /api/local/v1/cluster/ha/approvals/{id} on the cluster master.
func (s *Service) clusterHAApprovalDecide(w http.ResponseWriter, r *http.Request) {
	var v struct {
		RequestID string `json:"request_id"`
		Approve   bool   `json:"approve"`
	}
	if !decode(w, r, &v) {
		return
	}
	a, membership, ok := s.requireClusterMaster(w)
	if !ok {
		return
	}
	approvalID := r.PathValue("id")
	req := protocol.ClusterHAApprovalRequest{
		ClusterID:  membership.ClusterID,
		ApprovalID: approvalID,
		Approve:    v.Approve,
	}
	if err := req.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if !strictClusterRequestID.MatchString(v.RequestID) {
		fail(w, http.StatusBadRequest, "a stable request_id is required")
		return
	}
	if !s.clusterCommandKnown(r.Context(), v.RequestID) {
		_, _, _, approvals, _, err := agent.ClusterHASnapshot(a.store)
		if err != nil {
			fail(w, http.StatusConflict, err.Error())
			return
		}
		if !slices.ContainsFunc(approvals, func(ap protocol.HAApproval) bool { return ap.ID == approvalID }) {
			fail(w, http.StatusNotFound, "the master holds no such approval")
			return
		}
	}
	s.submitClusterCommand(w, r, protocol.Command{
		OperationID:       v.RequestID,
		Kind:              "cluster-ha-approval",
		ClusterHAApproval: &req,
	})
}

// clusterHAAppHardware implements GET /api/local/v1/cluster/ha/app-hardware on the cluster master.
func (s *Service) clusterHAAppHardware(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.requireClusterMaster(w); !ok {
		return
	}
	available, reason := agent.AppHardwareStatus()
	reply(w, http.StatusOK, map[string]any{
		"available": available,
		"reason":    reason,
	})
}
