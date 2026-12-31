// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"slices"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

func init() {
	registerRoutes(func(s *Service, m *http.ServeMux) {
		m.HandleFunc("POST /api/local/v1/cluster/vms/{id}/migrate", s.auth(s.clusterVMMigrate))
		m.HandleFunc("POST /api/local/v1/cluster/vms/{id}/migrate-preview", s.auth(s.clusterVMMigratePreview))
		m.HandleFunc("POST /api/local/v1/cluster/vms/{id}/migrate-preflight", s.auth(s.clusterVMMigratePreflight))
	})
}

type httpStatusError struct {
	status int
	msg    string
}

func (e httpStatusError) Error() string   { return e.msg }
func (e httpStatusError) HTTPStatus() int { return e.status }

func randomLocalRequestID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return prefix + "-" + hex.EncodeToString(b[:])
}

func hasActiveMember(membership protocol.ClusterMembership, hostID string) bool {
	return slices.ContainsFunc(membership.Members, func(m protocol.ClusterMember) bool {
		return m.HostID == hostID && m.Status != "ejected"
	})
}

func (s *Service) clusterVMMigratePreview(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		TargetHostID string `json:"target_host_id"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !validRequestID(id) || !validRequestID(body.TargetHostID) {
		fail(w, http.StatusBadRequest, "VM id and target_host_id are required")
		return
	}
	s.askMaster(w, r, 45*time.Second, func(ctx context.Context, st *agent.Store) (any, error) {
		membership, err := agent.Membership(st)
		if err != nil {
			return nil, httpStatusError{http.StatusConflict, "cluster membership is unavailable"}
		}
		if _, found, err := agent.ClusterVMOwnerHost(st, id); err != nil {
			return nil, httpStatusError{http.StatusServiceUnavailable, "cluster VM state unavailable"}
		} else if !found {
			return nil, httpStatusError{http.StatusNotFound, "VM not found"}
		}
		if !hasActiveMember(membership, body.TargetHostID) {
			return nil, httpStatusError{http.StatusNotFound, "target host not found"}
		}
		res := agent.ExecuteClusterVMMovePreview(ctx, st, protocol.ClusterRequest{
			RequestID: randomLocalRequestID("preview"),
			ClusterID: membership.ClusterID,
			HostID:    st.State.HostID,
			Action:    protocol.ClusterVMMovePreviewAction,
			VMMove: &protocol.ClusterVMMovePreviewRequest{
				VMID:         id,
				TargetHostID: body.TargetHostID,
			},
		})
		if res.Status != "succeeded" || res.VMMove == nil {
			msg := res.Error
			if msg == "" {
				msg = "VM move preview failed"
			}
			return nil, httpStatusError{http.StatusConflict, msg}
		}
		return res.VMMove, nil
	})
}

func (s *Service) clusterVMMigratePreflight(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !decode(w, r, &struct{}{}) {
		return
	}
	if !validRequestID(id) {
		fail(w, http.StatusBadRequest, "invalid VM id")
		return
	}
	s.askMaster(w, r, 60*time.Second, func(ctx context.Context, st *agent.Store) (any, error) {
		membership, err := agent.Membership(st)
		if err != nil {
			return nil, httpStatusError{http.StatusConflict, "cluster membership is unavailable"}
		}
		if _, found, err := agent.ClusterVMOwnerHost(st, id); err != nil {
			return nil, httpStatusError{http.StatusServiceUnavailable, "cluster VM state unavailable"}
		} else if !found {
			return nil, httpStatusError{http.StatusNotFound, "VM not found"}
		}
		res := agent.ExecuteClusterVMMovePreview(ctx, st, protocol.ClusterRequest{
			RequestID: randomLocalRequestID("preflight"),
			ClusterID: membership.ClusterID,
			HostID:    st.State.HostID,
			Action:    protocol.ClusterVMMovePreviewAction,
			VMMove: &protocol.ClusterVMMovePreviewRequest{
				VMID:     id,
				AllHosts: true,
			},
		})
		if res.Status != "succeeded" || res.VMMove == nil {
			msg := res.Error
			if msg == "" {
				msg = "VM move preflight failed"
			}
			return nil, httpStatusError{http.StatusConflict, msg}
		}
		return res.VMMove, nil
	})
}

func (s *Service) clusterVMMigrate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		RequestID         string                               `json:"request_id"`
		TargetHostID      string                               `json:"target_host_id"`
		SourcePoweredOff  bool                                 `json:"source_powered_off,omitempty"`
		ConfirmPoweredOff protocol.ClusterVMMigrateAttestation `json:"confirm_powered_off,omitzero"`
		StorageMap        map[string]string                    `json:"storage_map,omitempty"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !validRequestID(body.RequestID) || !validRequestID(id) || !validRequestID(body.TargetHostID) || protocol.ValidClusterVMStorageMap(body.StorageMap) != nil {
		fail(w, http.StatusBadRequest, "request_id, VM id, target_host_id and valid storage_map are required")
		return
	}
	if err := body.ConfirmPoweredOff.Valid(body.SourcePoweredOff); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	if !s.clusterCommandKnown(r.Context(), body.RequestID) {
		if _, found, err := agent.ClusterVMOwnerHost(a.store, id); err != nil {
			fail(w, http.StatusServiceUnavailable, "cluster VM state unavailable")
			return
		} else if !found {
			fail(w, http.StatusNotFound, "VM not found")
			return
		}
		// Core matches a confirmation's target against the move it names, which may be ejected.
		if body.ConfirmPoweredOff.IsZero() && !hasActiveMember(membership, body.TargetHostID) {
			fail(w, http.StatusNotFound, "target host not found")
			return
		}
	}
	action := "migrate"
	if !body.ConfirmPoweredOff.IsZero() {
		action = protocol.ClusterVMMigrateConfirmAction
	}
	s.submitClusterCommand(w, r, protocol.Command{
		OperationID: body.RequestID,
		Kind:        "cluster-migrate",
		Cluster: &protocol.ClusterCommand{
			RequestID:  body.RequestID,
			Action:     action,
			Membership: protocol.ClusterMembership{MasterHostID: a.store.State.HostID},
			Migrate: &protocol.ClusterVMMigrateRequest{
				VMID:              id,
				TargetHostID:      body.TargetHostID,
				SourcePoweredOff:  body.SourcePoweredOff,
				ConfirmPoweredOff: body.ConfirmPoweredOff,
				StorageMap:        body.StorageMap,
			},
		},
	})
}
