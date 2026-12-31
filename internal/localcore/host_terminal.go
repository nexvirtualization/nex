// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"context"
	"net/http"
	"net/url"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/wsock"
)

// serveHostTerminal runs the framed host login shell; a variable so tests can substitute a stub.
var serveHostTerminal = agent.ServeHostTerminal

func init() {
	registerRoutes(func(s *Service, m *http.ServeMux) {
		m.HandleFunc("GET /api/local/v1/host/terminal", s.auth(s.hostTerminal))
		m.HandleFunc("GET /api/local/v1/cluster/hosts/{host_id}/terminal", s.auth(s.clusterHostTerminal))
		m.HandleFunc("GET /api/local/v1/cluster/vms/{id}/console", s.auth(s.clusterVMConsole))
	})
}

// hostTerminal upgrades an authenticated local administrator's WebSocket and attaches it to
// this host's framed root login shell (protocol.ConsoleFrame* framing).
func (s *Service) hostTerminal(w http.ResponseWriter, r *http.Request) {
	if !viaRootSocket(r) && r.Header.Get("Origin") != "https://"+r.Host {
		fail(w, http.StatusForbidden, "same-origin request required")
		return
	}
	ws, err := wsock.Accept(w, r)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.wg.Add(1)
	defer s.wg.Done()
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { ws.Close() })
	defer stop()
	_ = serveHostTerminal(ctx, ws)
}

// clusterHostTerminal opens a framed root shell on any cluster member via the cluster master.
func (s *Service) clusterHostTerminal(w http.ResponseWriter, r *http.Request) {
	if !viaRootSocket(r) && r.Header.Get("Origin") != "https://"+r.Host {
		fail(w, http.StatusForbidden, "same-origin request required")
		return
	}
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	hostID := r.PathValue("host_id")
	if _, found := findClusterMember(membership, hostID); !found {
		fail(w, http.StatusNotFound, "host not found")
		return
	}
	if hostID == a.store.State.HostID {
		s.hostTerminal(w, r)
		return
	}
	s.forwardPeerConsole(w, r, a, hostID, "kind=terminal")
}

// clusterVMConsole opens any cluster VM's VNC console through the cluster master, serving local
// VMs directly and relaying member-owned VMs over the authenticated mTLS peer console channel.
func (s *Service) clusterVMConsole(w http.ResponseWriter, r *http.Request) {
	if !viaRootSocket(r) && r.Header.Get("Origin") != "https://"+r.Host {
		fail(w, http.StatusForbidden, "same-origin request required")
		return
	}
	a, membership, ok := s.requireMaster(w)
	if !ok {
		return
	}
	vmID := r.PathValue("id")
	if vmID == "" {
		fail(w, http.StatusBadRequest, "VM id is required")
		return
	}
	ownerHostID, known, err := agent.ClusterVMOwnerHostID(a.store, vmID)
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "cluster VM state unavailable")
		return
	}
	if known {
		if ownerHostID == a.store.State.HostID {
			s.serveLocalVMConsole(w, r, vmID)
			return
		}
		if _, found := findClusterMember(membership, ownerHostID); !found {
			fail(w, http.StatusConflict, "VM owner host is not in this cluster")
			return
		}
		s.forwardPeerConsole(w, r, a, ownerHostID, "kind=vm&vm_id="+url.QueryEscape(vmID))
		return
	}
	// Fall back to a locally running guest (for example an appliance not in cluster/vms.json).
	socket, err := s.engine.ConsoleSocket(r.Context(), vmID)
	if err == nil {
		s.bridgeVMConsoleSocket(w, r, socket)
		return
	}
	if vms, listErr := s.engine.List(r.Context()); listErr == nil {
		for _, vm := range vms {
			if vm.ID == vmID {
				fail(w, http.StatusConflict, "console unavailable: "+err.Error())
				return
			}
		}
	}
	fail(w, http.StatusNotFound, "VM not found")
}
