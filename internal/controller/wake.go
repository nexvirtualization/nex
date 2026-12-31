// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"net/http"
	"sync"
	"time"
)

// agentWakeWait bounds one wake request, well inside the server's 45-second write timeout. It is
// a variable only so tests can shorten it.
var agentWakeWait = 25 * time.Second

// wakeHub tells a host's open wake request that work is waiting for it. A notification made
// while no request is open is kept for the next one. The hub holds no work: the host's next
// report delivers it exactly as before, so a lost notification only costs a heartbeat.
type wakeHub struct {
	mu    sync.Mutex
	hosts map[string]chan struct{} // closed once work is waiting for the host
}

// channel returns the host's current notification channel; the caller holds mu.
func (h *wakeHub) channel(host string) chan struct{} {
	if h.hosts == nil {
		h.hosts = map[string]chan struct{}{}
	}
	ch := h.hosts[host]
	if ch == nil {
		ch = make(chan struct{})
		h.hosts[host] = ch
	}
	return ch
}

func (h *wakeHub) notify(host string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ch := h.channel(host)
	select {
	case <-ch:
	default:
		close(ch)
	}
}

func (h *wakeHub) listen(host string) <-chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.channel(host)
}

// take consumes the notification ch carried, unless a newer channel already replaced it.
func (h *wakeHub) take(host string, ch <-chan struct{}) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.hosts[host] == ch {
		delete(h.hosts, host)
	}
}

// agentWake holds a host's request until work is queued for it or agentWakeWait passes: 200
// asks the host to report now, 204 says nothing is waiting. It only shortens the wait for the
// host's next report, which remains the one path that delivers work.
func (c *Controller) agentWake(w http.ResponseWriter, r *http.Request, host string) {
	// The server's read timeout would otherwise cancel this request part-way through the wait.
	_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
	ch := c.wakes.listen(host)
	timer := time.NewTimer(agentWakeWait)
	defer timer.Stop()
	select {
	case <-ch:
		c.wakes.take(host, ch)
		w.WriteHeader(http.StatusOK)
		return
	case <-timer.C:
	case <-c.stop:
	case <-r.Context().Done():
	}
	w.WriteHeader(http.StatusNoContent)
}
