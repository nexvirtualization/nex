// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/wsock"
)

// console bridges the signed-in local administrator's WebSocket to a running VM's
// local VNC socket. Root on this host already owns every local guest, so any
// running domain with a local VNC socket may be viewed; nothing listens on the network.
// On the cluster master, if the VM is owned by another cluster member, the console is
// relayed to that member over the authenticated mTLS peer console channel.
func (s *Service) console(w http.ResponseWriter, r *http.Request) {
	if !viaRootSocket(r) && r.Header.Get("Origin") != "https://"+r.Host {
		fail(w, 403, "same-origin request required")
		return
	}
	vmID := r.PathValue("id")
	socket, err := s.engine.ConsoleSocket(r.Context(), vmID)
	if err == nil {
		s.bridgeVMConsoleSocket(w, r, socket)
		return
	}
	if a, ownerHostID, ok := s.resolveRemoteVMOwner(vmID); ok {
		s.forwardPeerConsole(w, r, a, ownerHostID, "kind=vm&vm_id="+url.QueryEscape(vmID))
		return
	}
	fail(w, 409, "console unavailable: "+err.Error())
}

func (s *Service) serveLocalVMConsole(w http.ResponseWriter, r *http.Request, vmID string) {
	socket, err := s.engine.ConsoleSocket(r.Context(), vmID)
	if err != nil {
		fail(w, 409, "console unavailable: "+err.Error())
		return
	}
	s.bridgeVMConsoleSocket(w, r, socket)
}

func (s *Service) bridgeVMConsoleSocket(w http.ResponseWriter, r *http.Request, socket string) {
	dialer := net.Dialer{Timeout: 5 * time.Second}
	vnc, err := dialer.DialContext(r.Context(), "unix", socket)
	if err != nil {
		fail(w, 503, "the VM console did not accept the connection")
		return
	}
	ws, err := wsock.Accept(w, r)
	if err != nil {
		vnc.Close()
		fail(w, 400, err.Error())
		return
	}
	s.wg.Add(1)
	defer s.wg.Done()
	stop := context.AfterFunc(s.ctx, func() { ws.Close() })
	defer stop()
	wsock.Pipe(ws, vnc)
}

// resolveRemoteVMOwner returns the agent and owning member host ID when this host is the
// cluster master and vmID is owned by a different non-ejected cluster member.
func (s *Service) resolveRemoteVMOwner(vmID string) (*runningAgent, string, bool) {
	if vmID == "" {
		return nil, "", false
	}
	handoffAgents.Lock()
	a, err := getHandoffAgent(s.cfg.AgentStateDir)
	handoffAgents.Unlock()
	if err != nil || a == nil || a.store == nil || a.store.State.HostID == "" {
		return nil, "", false
	}
	membership, err := agent.Membership(a.store)
	if err != nil || membership.MasterHostID != a.store.State.HostID {
		return nil, "", false
	}
	ownerHostID, known, err := agent.ClusterVMOwnerHostID(a.store, vmID)
	if err != nil || !known || ownerHostID == "" || ownerHostID == a.store.State.HostID {
		return nil, "", false
	}
	if _, found := findClusterMember(membership, ownerHostID); !found {
		return nil, "", false
	}
	return a, ownerHostID, true
}
