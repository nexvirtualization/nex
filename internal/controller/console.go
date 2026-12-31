// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"fmt"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/wsock"
	"log"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// Console sessions are short-lived pairings between one browser WebSocket and one
// outbound host tunnel. They live in memory only: a Controller restart ends every
// console, which the browser reports, and the guest keeps running on its host.
const consoleTicketLifetime = 60 * time.Second

// consoleAgentWait is a variable so tests can shorten it.
var consoleAgentWait = 20 * time.Second

const (
	consoleSessionLimit = 32
	// consoleAdminReserve keeps slots free for full-access accounts so other accounts cannot
	// exhaust the process-wide cap and block host/VM console access for everyone.
	consoleAdminReserve = 4
	// consoleAccountLimit caps pending+live sessions per account so one operator
	// cannot monopolize the shared pool while sessions stay in the hub for revoke.
	consoleAccountLimit = 8
)

// consoleTicketRoutes issue console and log-stream tickets, which only a signed-in browser session pairs.
var consoleTicketRoutes = []string{"POST /api/v1/vms/{id}/console", "POST /api/v1/hosts/{id}/console",
	"POST /api/v1/clusters/{id}/apps/{app_id}/console", "POST /api/v1/clusters/{id}/apps/{app_id}/logs/follow"}

type consoleSession struct {
	vmID, hostID, user string
	credential         string               // the login that opened it: "session:" and the session token digest
	app                *protocol.AppConsole // a terminal in an application container on hostID
	terminal           bool                 // a framed terminal on hostID
	expires            time.Time
	delivered          bool // sent to the host in a report response
	claimed            bool // browser attached
	agentClaimed       bool // host tunnel admitted, even after the browser takes it
	dead               bool // browser gave up; a late host tunnel is closed
	agent              chan net.Conn
	done               chan struct{}
	tunnel             net.Conn
}

func (s *consoleSession) requiresBrowserClaim() bool { return s.app != nil || s.terminal }

type consoleHub struct {
	mu       sync.Mutex
	sessions map[string]*consoleSession // ticket → session; tickets never touch the database
}

func (h *consoleHub) sweep(now time.Time) {
	for key, s := range h.sessions {
		if now.After(s.expires) && s.tunnel == nil {
			s.dead = true
			select {
			case conn := <-s.agent:
				conn.Close()
			default:
			}
			delete(h.sessions, key)
		}
	}
}

func (h *consoleHub) retire(key string, s *consoleSession) {
	h.mu.Lock()
	s.dead = true
	delete(h.sessions, key)
	var parked net.Conn
	select {
	case parked = <-s.agent:
	default:
	}
	h.mu.Unlock()
	if parked != nil {
		parked.Close()
	}
}

// admitRefusal returns a 429 reason when this account may not take another session; only
// full-access accounts use the reserved headroom. Caller must hold h.mu and should have swept
// expired tickets first.
func (h *consoleHub) admitRefusal(user string, fullAccess bool) string {
	owned := 0
	for _, s := range h.sessions {
		if s.user == user {
			owned++
		}
	}
	if owned >= consoleAccountLimit {
		return "too many open console sessions for this account; close one and retry"
	}
	limit := consoleSessionLimit
	if !fullAccess {
		limit -= consoleAdminReserve
	}
	if len(h.sessions) >= limit {
		return "too many open console sessions; close one and retry"
	}
	return ""
}

// pending returns console requests not yet delivered to this host. Delivery is
// single-shot: a host that fails to connect leaves the browser to time out and retry.
func (h *consoleHub) pending(host string) []protocol.ConsoleRequest {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []protocol.ConsoleRequest
	for ticket, s := range h.sessions {
		if s.hostID == host && !s.delivered && !s.dead && (s.claimed || !s.requiresBrowserClaim()) {
			s.delivered = true
			out = append(out, protocol.ConsoleRequest{Token: ticket, VMID: s.vmID, App: s.app, Terminal: s.terminal})
		}
	}
	return out
}

// vmHost resolves a known VM (adopted appliance or created guest) to its assigned host.
func (c *Controller) vmHost(id string) (host string, revoked bool, inventory sql.NullString, err error) {
	host, _, revoked, inventory, err = c.vmPlacement(id)
	return
}

// vmPlacement resolves a known VM to its cluster, assigned host and that host's observation.
func (c *Controller) vmPlacement(id string) (host, cluster string, revoked bool, inventory sql.NullString, err error) {
	err = c.readDB.QueryRow("SELECT h.id,a.cluster_id,h.revoked,h.inventory FROM appliances a JOIN active_cluster_hosts h ON h.id=a.host_id AND h.cluster_id=a.cluster_id WHERE a.id=?", id).Scan(&host, &cluster, &revoked, &inventory)
	if err == sql.ErrNoRows {
		err = c.readDB.QueryRow("SELECT h.id,r.cluster_id,h.revoked,h.inventory FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id JOIN hosts h ON h.id=r.host_id WHERE r.kind='vm-create' AND r.id=? AND o.status='succeeded'", id).Scan(&host, &cluster, &revoked, &inventory)
	}
	return
}

// unfinishedVM resolves a VM whose creation has neither succeeded nor failed to its host, cluster and
// the status of its create task. The VM is listed, but vmPlacement does not place it.
func (c *Controller) unfinishedVM(id string) (host, cluster, status string, err error) {
	err = c.readDB.QueryRow("SELECT r.host_id,r.cluster_id,o.status FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id WHERE r.kind='vm-create' AND r.id=? AND o.status NOT IN ('failed','succeeded')", id).Scan(&host, &cluster, &status)
	return
}

// missingVM explains why vmPlacement does not place a VM.
func (c *Controller) missingVM(id string) (int, string) {
	_, _, status, err := c.unfinishedVM(id)
	switch {
	case err == sql.ErrNoRows:
		return 404, "VM not found"
	case err != nil:
		return 500, "the Controller database is unavailable"
	case status == "needs_attention":
		return 409, "This VM was not fully created. Open its create task to see why."
	}
	return 409, "This VM is still being created. Try again when its create task finishes."
}

func (c *Controller) failMissingVM(w http.ResponseWriter, id string) {
	status, message := c.missingVM(id)
	fail(w, status, message)
}

// openConsole issues a single-use console ticket for a running VM on a fresh host.
func (c *Controller) openConsole(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var v struct{}
	if !decode(w, r, &v) {
		return
	}
	id := r.PathValue("id")
	host, cluster, revoked, inventory, err := c.vmPlacement(id)
	if err != nil {
		c.failMissingVM(w, id)
		return
	}
	c.mu.Lock()
	fresh := time.Since(c.seen[host]) <= c.cfg.StaleAfter
	c.mu.Unlock()
	if revoked || !fresh {
		fail(w, 409, "the VM's host is offline or not reporting; its console cannot be opened now")
		return
	}
	if state, freshness := c.applianceObservation(host, id, revoked, inventory); freshness != "fresh" || state != "running" {
		fail(w, 409, "the VM is not running; start it to open its console")
		return
	}
	access, err := c.accountAccess(user)
	if err != nil || access.Disabled {
		fail(w, 401, "account disabled or unavailable")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	// Defense-in-depth with power/snapshots/backups: recheck scope in the same
	// transaction as the audit so a concurrent inventory/scope move fails closed
	// at issue time instead of waking the wrong host or burning a session slot.
	if !c.requireAccessTx(w, tx, user, cluster, "vm.console") {
		return
	}
	var currentHost, currentCluster string
	err = tx.QueryRow("SELECT h.id,a.cluster_id FROM appliances a JOIN active_cluster_hosts h ON h.id=a.host_id AND h.cluster_id=a.cluster_id WHERE a.id=?", id).Scan(&currentHost, &currentCluster)
	if err == sql.ErrNoRows {
		err = tx.QueryRow("SELECT h.id,r.cluster_id FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id JOIN hosts h ON h.id=r.host_id WHERE r.kind='vm-create' AND r.id=? AND o.status='succeeded'", id).Scan(&currentHost, &currentCluster)
	}
	if err == sql.ErrNoRows {
		fail(w, 404, "VM not found")
		return
	}
	if err != nil {
		fail(w, 500, "the Controller could not save the change")
		return
	}
	if currentHost != host || currentCluster != cluster {
		if !c.requireAccessTx(w, tx, user, currentCluster, "vm.console") {
			return
		}
		fail(w, 409, "the VM moved to another host; open the console again")
		return
	}
	if err = c.audit(tx, user, requestCredential(r), "console.open", id); err != nil || tx.Commit() != nil {
		fail(w, 500, "the Controller could not save the audit record")
		return
	}
	s := &consoleSession{vmID: id, hostID: host, user: user, credential: sessionCredential(r)}
	if ticket, ok := c.issueConsole(w, access.FullAccess, s); ok {
		write(w, 201, map[string]any{"ticket": ticket, "vm_id": id, "host_id": host, "expires_at": s.expires.UTC(), "websocket": "/api/v1/vms/" + id + "/console/" + ticket})
	}
}

// issueConsole admits one console session. Framed streams wait for a browser claim
// before delivery; VM consoles wake the host immediately.
func (c *Controller) issueConsole(w http.ResponseWriter, fullAccess bool, s *consoleSession) (string, bool) {
	ticket := random()
	now := time.Now()
	s.expires, s.agent, s.done = now.Add(consoleTicketLifetime), make(chan net.Conn, 1), make(chan struct{})
	c.consoles.mu.Lock()
	c.consoles.sweep(now)
	if msg := c.consoles.admitRefusal(s.user, fullAccess); msg != "" {
		c.consoles.mu.Unlock()
		fail(w, 429, msg)
		return "", false
	}
	if c.consoles.sessions == nil {
		c.consoles.sessions = map[string]*consoleSession{}
	}
	c.consoles.sessions[ticket] = s
	c.consoles.mu.Unlock()
	if !s.requiresBrowserClaim() {
		c.wakes.notify(s.hostID)
	}
	// A tunnel parked for a browser that never opens its stream is closed at expiry.
	time.AfterFunc(consoleTicketLifetime+time.Second, func() {
		c.consoles.mu.Lock()
		c.consoles.sweep(time.Now())
		c.consoles.mu.Unlock()
	})
	return ticket, true
}

// openHostConsole issues a single-use ticket for a terminal on a fresh host.
func (c *Controller) openHostConsole(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var v struct{}
	if !decode(w, r, &v) {
		return
	}
	id := r.PathValue("id")
	var revoked bool
	err := c.db.QueryRow("SELECT revoked FROM active_cluster_hosts WHERE id=?", id).Scan(&revoked)
	if err == sql.ErrNoRows {
		fail(w, 404, "host not found")
		return
	}
	if err != nil {
		fail(w, 500, "the Controller could not save the change")
		return
	}
	c.mu.Lock()
	fresh := time.Since(c.seen[id]) <= c.cfg.StaleAfter
	c.mu.Unlock()
	if revoked || !fresh {
		fail(w, 409, "the host is offline or not reporting; its console cannot be opened now")
		return
	}
	access, err := c.accountAccess(user)
	if err != nil || access.Disabled {
		fail(w, 401, "account disabled or unavailable")
		return
	}
	s := &consoleSession{hostID: id, user: user, credential: sessionCredential(r), terminal: true}
	ticket, ok := c.issueConsole(w, access.FullAccess, s)
	if !ok {
		return
	}
	tx, err := c.db.Begin()
	if err == nil {
		defer tx.Rollback()
		err = c.audit(tx, user, requestCredential(r), "host.console.open", id)
	}
	if err != nil || tx.Commit() != nil {
		fail(w, 500, "the Controller could not save the audit record")
		return
	}
	write(w, 201, map[string]any{"ticket": ticket, "host_id": id, "expires_at": s.expires.UTC(), "websocket": "/api/v1/hosts/" + id + "/console/" + ticket})
}

// openAppConsole issues a single-use ticket for a terminal in one running copy of an application.
// Docker runs commands only on the host that runs the container, so the ticket goes to the host
// the cluster master last reported that copy on; that host checks the container is the
// application's before anything runs. Containers run as root, so the route needs app.console
// (authorizeAccess) and each ticket is audited.
func (c *Controller) openAppConsole(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body struct {
		Task    string `json:"task"`
		Command string `json:"command"`
		User    string `json:"user"`
	}
	if !decode(w, r, &body) {
		return
	}
	app := protocol.AppConsole{AppID: r.PathValue("app_id"), Task: body.Task, Command: body.Command, User: body.User}
	if err := app.Valid(); err != nil {
		fail(w, 400, err.Error())
		return
	}
	access, err := c.accountAccess(user)
	if err != nil || access.Disabled {
		fail(w, 401, "account disabled or unavailable")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	cluster := r.PathValue("id")
	master, status, err := clusterMasterOf(tx, cluster)
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	inv, err := hostInventory(tx, master)
	if err != nil {
		fail(w, 500, "inventory unavailable")
		return
	}
	var report protocol.AppsReport
	if inv.Managed != nil && inv.Managed.Apps != nil {
		report = *inv.Managed.Apps
	}
	i := slices.IndexFunc(report.Applications, func(a protocol.AppStatus) bool { return a.Application.ID == app.AppID })
	if i < 0 {
		fail(w, 404, "the cluster master reports no such application")
		return
	}
	if report.Unobserved || report.Applications[i].State == protocol.AppStateUnknown {
		fail(w, 409, "Nex Core has not seen what this application runs yet; try again in a minute")
		return
	}
	copies := report.Applications[i].Copies
	j := slices.IndexFunc(copies, func(c protocol.AppCopy) bool { return c.Task == app.Task })
	if j < 0 {
		fail(w, 409, "that container is not running now; refresh and choose another")
		return
	}
	host := copies[j].HostID
	var revoked bool
	if err = tx.QueryRow("SELECT revoked FROM active_cluster_hosts WHERE id=? AND cluster_id=?", host, cluster).Scan(&revoked); err != nil {
		fail(w, 409, "the host running that container is not in this cluster")
		return
	}
	c.mu.Lock()
	fresh := time.Since(c.seen[host]) <= c.cfg.StaleAfter
	c.mu.Unlock()
	if revoked || !fresh {
		fail(w, 409, "the host running that container is offline or not reporting; its console cannot be opened now")
		return
	}
	detail := fmt.Sprintf("container %s (%s) on host %s", app.Task, copies[j].Service, host)
	if err = c.auditWithDetail(tx, user, requestCredential(r), "app.console.open", app.AppID, detail); err != nil || tx.Commit() != nil {
		fail(w, 500, "the Controller could not save the audit record")
		return
	}
	s := &consoleSession{hostID: host, user: user, credential: sessionCredential(r), app: &app}
	if ticket, ok := c.issueConsole(w, access.FullAccess, s); ok {
		write(w, 201, map[string]any{"ticket": ticket, "app_id": app.AppID, "host_id": host, "expires_at": s.expires.UTC(), "websocket": "/api/v1/clusters/" + cluster + "/apps/" + app.AppID + "/console/" + ticket})
	}
}

// browserConsole pairs an authenticated browser with the host tunnel. App commands may only
// start after a validated browser connects, so their WebSocket upgrade precedes host delivery.
func (c *Controller) browserConsole(w http.ResponseWriter, r *http.Request, user, csrf string) {
	if !sameOrigin(r) || r.Header.Get("Origin") == "" {
		fail(w, 403, "origin rejected")
		return
	}
	key := r.PathValue("ticket")
	id := r.PathValue("id")
	if app := r.PathValue("app_id"); app != "" {
		id = app
	}
	c.consoles.mu.Lock()
	s := c.consoles.sessions[key]
	c.consoles.mu.Unlock()
	var active bool
	if s != nil {
		c.db.QueryRow("SELECT EXISTS(SELECT 1 FROM active_cluster_hosts WHERE id=? AND revoked=0)", s.hostID).Scan(&active)
	}
	c.consoles.mu.Lock()
	var target string
	if s != nil {
		target = s.hostID
		if s.app != nil {
			target = s.app.AppID
		} else if s.vmID != "" {
			target = s.vmID
		}
	}
	// A log stream's ticket opens only its stream, and a terminal's only the terminal.
	logs := strings.HasSuffix(r.Pattern, "/logs/follow/{ticket}")
	match := active && c.consoles.sessions[key] == s && !s.dead && s.user == user && !time.Now().After(s.expires) && target == id && logs == (s.app != nil && s.app.Logs != nil)
	if !match || (s.terminal && s.credential != sessionCredential(r)) {
		c.consoles.mu.Unlock()
		fail(w, 404, "console ticket is unknown, expired or not yours; open the console again")
		return
	}
	if s.claimed {
		c.consoles.mu.Unlock()
		fail(w, 409, "console ticket already used")
		return
	}
	var ws *wsock.Conn
	if s.requiresBrowserClaim() {
		c.consoles.mu.Unlock()
		c.accessMu.RLock()
		if !c.consoleAccessValid(s) {
			c.accessMu.RUnlock()
			fail(w, 403, "console access revoked; sign in again")
			return
		}
		var err error
		if s.terminal {
			// Validate the browser before asking Core to start a shell. Keep the
			// request cancellable until a tunnel is ready to relay.
			err = wsock.CheckUpgrade(w, r)
		} else {
			ws, err = wsock.Accept(w, r)
		}
		if err != nil {
			c.accessMu.RUnlock()
			fail(w, 400, err.Error())
			return
		}
		if ws != nil {
			defer ws.Close()
		}
		c.consoles.mu.Lock()
		available := !s.dead && c.consoles.sessions[key] == s && !time.Now().After(s.expires)
		if !available || s.claimed {
			c.consoles.mu.Unlock()
			c.accessMu.RUnlock()
			if ws == nil {
				if available {
					fail(w, 409, "console ticket already used")
				} else {
					fail(w, 404, "console ticket is unknown, expired or not yours; open the console again")
				}
			}
			return
		}
		s.claimed = true
		c.consoles.mu.Unlock()
		c.accessMu.RUnlock()
		c.wakes.notify(s.hostID)
	} else {
		s.claimed = true
		c.consoles.mu.Unlock()
	}
	defer c.consoles.retire(key, s)
	refuse := func(status int, message string) {
		if ws == nil {
			fail(w, status, message)
		}
	}
	var tunnel net.Conn
	select {
	case tunnel = <-s.agent:
	case <-s.done:
		refuse(403, "console access revoked; sign in again")
		return
	case <-time.After(consoleAgentWait):
		refuse(504, "the host did not connect the console in time; check the host connection and retry")
		return
	case <-r.Context().Done():
		return
	}
	c.accessMu.RLock()
	valid := r.Context().Err() == nil && c.consoleAccessValid(s)
	c.consoles.mu.Lock()
	valid = valid && !s.dead && c.consoles.sessions[key] == s
	if valid {
		s.tunnel = tunnel
	}
	c.consoles.mu.Unlock()
	if !valid {
		c.accessMu.RUnlock()
		tunnel.Close()
		refuse(403, "console access revoked; sign in again")
		return
	}
	var err error
	if ws == nil {
		ws, err = wsock.Accept(w, r)
	}
	c.accessMu.RUnlock()
	if err != nil {
		tunnel.Close()
		fail(w, 400, err.Error())
		return
	}
	defer c.closeAtSessionExpiry(s.credential, tunnel)()
	wsock.Pipe(ws, tunnel)
	if logs {
		log.Printf("log stream closed: application %s on host %s user %s", s.app.AppID, s.hostID, user)
	} else if s.app != nil {
		log.Printf("console closed: application %s on host %s user %s", s.app.AppID, s.hostID, user)
	} else if s.vmID == "" {
		log.Printf("console closed: host %s user %s", s.hostID, user)
	} else {
		log.Printf("console closed: vm %s user %s", s.vmID, user)
	}
}

// sessionCredential names the login session a request came in on, as console tickets record it.
func sessionCredential(r *http.Request) string {
	cookie, err := r.Cookie("__Host-nex_session")
	if err != nil {
		return ""
	}
	return "session:" + digest(cookie.Value)
}

// consoleAccessValid revalidates the account, the login that opened the console and the console's
// own permission before pairing. The caller holds accessMu.
func (c *Controller) consoleAccessValid(s *consoleSession) bool {
	token, ok := strings.CutPrefix(s.credential, "session:")
	return ok && c.sessionCurrent(token, s.user) && c.consolePermitted(s)
}

// consolePermitted reports whether the console's account still holds its permission (vm.console,
// host.console, or app.console; app.read for a log stream) at the current place of its VM, host or
// application, and that the console's host still serves it.
func (c *Controller) consolePermitted(s *consoleSession) bool {
	access, err := c.accountAccess(s.user)
	var cluster string
	var revoked bool
	if err != nil || access.Disabled || c.db.QueryRow("SELECT cluster_id,revoked FROM active_cluster_hosts WHERE id=?", s.hostID).Scan(&cluster, &revoked) != nil || revoked {
		return false
	}
	permission := "host.console"
	switch {
	case s.vmID != "":
		host, vmCluster, _, _, err := c.vmPlacement(s.vmID)
		if err != nil || host != s.hostID {
			return false
		}
		cluster, permission = vmCluster, "vm.console"
		// A protected Controller VM's console also needs controller.appliance, as opening it did.
		var protected bool
		if !access.allows("controller.appliance", "", "") && (c.db.QueryRow("SELECT EXISTS(SELECT 1 FROM appliances WHERE id=?)", s.vmID).Scan(&protected) != nil || protected) {
			return false
		}
	case s.app != nil && s.app.Logs != nil:
		permission = "app.read"
	case s.app != nil:
		permission = "app.console" // the application runs in its host's cluster
	}
	return access.FullAccess || c.allowsInCluster(access, permission, cluster)
}

// closeAtSessionExpiry ends a console with the login session that opened it. The ticket's own
// expires field bounds only the 60-second pairing. A console sends no API traffic to refresh
// the idle timeout, so only the session's absolute lifetime applies.
func (c *Controller) closeAtSessionExpiry(credential string, tunnel net.Conn) func() bool {
	var expires int64
	token, ok := strings.CutPrefix(credential, "session:")
	if !ok || c.db.QueryRow("SELECT expires FROM sessions WHERE token=?", token).Scan(&expires) != nil {
		return func() bool { return false }
	}
	return time.AfterFunc(time.Until(time.Unix(expires, 0)), func() { tunnel.Close() }).Stop
}

// agentConsole receives the host's outbound tunnel and hands it to the waiting browser.
func (c *Controller) agentConsole(w http.ResponseWriter, r *http.Request, host string) {
	var active bool
	if err := c.db.QueryRow("SELECT EXISTS(SELECT 1 FROM active_cluster_hosts WHERE id=? AND revoked=0)", host).Scan(&active); err != nil || !active {
		fail(w, 404, "host not found")
		return
	}
	c.consoles.mu.Lock()
	s := c.consoles.sessions[r.PathValue("token")]
	if s == nil || s.hostID != host || s.dead || time.Now().After(s.expires) || s.agentClaimed || (s.requiresBrowserClaim() && !s.claimed) {
		c.consoles.mu.Unlock()
		fail(w, 404, "console session unknown")
		return
	}
	s.agentClaimed = true
	c.consoles.mu.Unlock()
	fall := func() {
		c.consoles.mu.Lock()
		s.agentClaimed = false
		c.consoles.mu.Unlock()
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		fall()
		fail(w, 500, "connection cannot carry a console")
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		fall()
		fail(w, 500, "connection cannot carry a console")
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if _, err = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: nex-console\r\n\r\n"); err == nil {
		err = rw.Flush()
	}
	if err != nil {
		fall()
		conn.Close()
		return
	}
	c.consoles.mu.Lock()
	defer c.consoles.mu.Unlock()
	if s.dead {
		conn.Close()
		return
	}
	select {
	case s.agent <- wsock.Hijacked{R: rw.Reader, Conn: conn}:
	default:
		conn.Close()
	}
}
