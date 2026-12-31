// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"net/http"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func init() {
	registerRoutes(func(s *Service, m *http.ServeMux) {
		m.HandleFunc("POST /api/local/v1/host/system-disk", s.auth(s.replaceSystemDisk))
		m.HandleFunc("POST /api/local/v1/cluster/hosts/{host_id}/system-disk", s.auth(s.clusterReplaceSystemDisk))
	})
}

type localSystemDiskRequest struct {
	RequestID string                      `json:"request_id"`
	Device    protocol.ZFSProvisionDevice `json:"device"`
}

// replaceSystemDisk admits a system-disk replacement command onto this host's journal.
func (s *Service) replaceSystemDisk(w http.ResponseWriter, r *http.Request) {
	var v localSystemDiskRequest
	if !decode(w, r, &v) {
		return
	}
	a := s.clusterAgent(w)
	if a == nil {
		return
	}
	req := protocol.SystemDiskReplaceRequest{
		HostID:    a.store.State.HostID,
		RequestID: v.RequestID,
		Device:    v.Device,
	}
	if err := req.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	cmd := protocol.Command{
		OperationID:       v.RequestID,
		Kind:              protocol.SystemDiskReplaceCommandKind,
		SystemDiskReplace: &req,
	}
	s.submitClusterCommand(w, r, cmd)
}

// clusterReplaceSystemDisk admits a system-disk replacement command on any cluster member
// via the cluster master (locally when targeting self, else forwarded over mTLS).
func (s *Service) clusterReplaceSystemDisk(w http.ResponseWriter, r *http.Request) {
	var v localSystemDiskRequest
	if !decode(w, r, &v) {
		return
	}
	_, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	hostID := r.PathValue("host_id")
	if _, found := findClusterMember(membership, hostID); !found {
		fail(w, http.StatusNotFound, "host not found")
		return
	}
	req := protocol.SystemDiskReplaceRequest{
		HostID:    hostID,
		RequestID: v.RequestID,
		Device:    v.Device,
	}
	if err := req.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	cmd := protocol.Command{
		OperationID:       v.RequestID,
		Kind:              protocol.SystemDiskReplaceCommandKind,
		SystemDiskReplace: &req,
	}
	s.queueHostCommand(w, r, hostID, cmd)
}
