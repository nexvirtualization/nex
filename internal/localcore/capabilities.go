// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"net/http"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/version"
)

func init() {
	registerRoutes(func(s *Service, m *http.ServeMux) {
		m.HandleFunc("GET /api/local/v1/capabilities", s.auth(s.capabilities))
	})
}

type capabilitiesResponse struct {
	APIVersion   int    `json:"api_version"`
	HostID       string `json:"host_id"`
	ClusterID    string `json:"cluster_id"`
	Role         string `json:"role"`
	MasterHostID string `json:"master_host_id"`
	CoreVersion  string `json:"core_version"`
}

// capabilities reports the API version and cluster role of this host without blocking on
// any member or external network probes.
func (s *Service) capabilities(w http.ResponseWriter, r *http.Request) {
	resp := capabilitiesResponse{
		APIVersion:  1,
		Role:        "unenrolled",
		CoreVersion: version.Version,
	}
	handoffAgents.Lock()
	a, err := getHandoffAgent(s.cfg.AgentStateDir)
	handoffAgents.Unlock()
	if err == nil && a != nil && a.store != nil {
		hostID := a.store.State.HostID
		resp.HostID = hostID
		if hostID != "" {
			if m, mErr := agent.Membership(a.store); mErr == nil && m.ClusterID != "" {
				resp.ClusterID = m.ClusterID
				resp.MasterHostID = m.MasterHostID
				if m.MasterHostID == hostID {
					resp.Role = "master"
				} else {
					resp.Role = "member"
				}
			} else {
				resp.ClusterID = a.store.State.ClusterID
				resp.Role = "standalone"
			}
		}
	}
	reply(w, http.StatusOK, resp)
}
