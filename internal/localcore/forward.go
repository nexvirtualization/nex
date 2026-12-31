// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/wsock"
)

// forwardPeerObservation fetches a read-only observation from hostID over mTLS and copies its
// HTTP status, Content-Type, and body to w.
func (s *Service) forwardPeerObservation(w http.ResponseWriter, r *http.Request, a *runningAgent, hostID, what string) {
	extendDeadlines(w, 0, 45*time.Second)
	status, hdr, body, err := agent.PeerHostObservation(r.Context(), a.store, hostID, what, r.URL.RawQuery)
	if err != nil {
		if err == agent.ErrClusterCommandNotFound {
			fail(w, http.StatusNotFound, "cluster member not found")
			return
		}
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	if ct := hdr.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	if cd := hdr.Get("Content-Disposition"); cd != "" {
		w.Header().Set("Content-Disposition", cd)
	}
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// forwardPeerProxy forwards an HTTP request from the cluster master to a member's local proxy.
func (s *Service) forwardPeerProxy(w http.ResponseWriter, r *http.Request, a *runningAgent, hostID, subpath string, timeout time.Duration) {
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	extendDeadlines(w, timeout, timeout+15*time.Second)
	resp, err := agent.PeerHostProxy(r.Context(), a.store, hostID, r.Method, subpath, r.URL.RawQuery, r.Header, r.Body, timeout)
	if err != nil {
		if err == agent.ErrClusterCommandNotFound {
			fail(w, http.StatusNotFound, "cluster member not found")
			return
		}
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	defer resp.Body.Close()
	for _, h := range []string{"Content-Type", "Content-Disposition", "Cache-Control"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// forwardPeerConsole upgrades the client's WebSocket and pipes it to a member host's console
// stream (host terminal, VM VNC, or app container shell) over the mTLS peer listener.
func (s *Service) forwardPeerConsole(w http.ResponseWriter, r *http.Request, a *runningAgent, hostID, rawQuery string) {
	if !viaRootSocket(r) && r.Header.Get("Origin") != "https://"+r.Host {
		fail(w, http.StatusForbidden, "same-origin request required")
		return
	}
	if err := wsock.CheckUpgrade(w, r); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	tunnel, status, err := agent.PeerDialConsole(r.Context(), a.store, hostID, rawQuery)
	if err != nil {
		if status < 400 || status >= 600 {
			status = http.StatusBadGateway
		}
		fail(w, status, err.Error())
		return
	}
	ws, err := wsock.Accept(w, r)
	if err != nil {
		tunnel.Close()
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.wg.Add(1)
	defer s.wg.Done()
	stop := context.AfterFunc(s.ctx, func() {
		ws.Close()
		tunnel.Close()
	})
	defer stop()
	wsock.Pipe(ws, tunnel)
}
