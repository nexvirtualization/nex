// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/nexvirtualization/nex/internal/protocol"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Usage history lives on the hosts. The Controller only relays a query over a stats
// channel the host dials on request, and keeps nothing: a Controller restart closes every
// channel and the next query opens a new one.
var (
	statsAgentWait = 20 * time.Second // variables so tests can shorten them
	statsQueryWait = 10 * time.Second
	statsIdle      = 5 * time.Minute
)

const (
	statsBodyLimit   = 4 << 20
	statsHeaderLimit = 64 << 10
	statsSeriesLimit = 128
)

type statsChannel struct {
	token     string
	opened    time.Time
	delivered bool          // sent to the host in a report response
	waiters   int           // browser queries still waiting for the host to dial
	query     chan struct{} // one token serializes requests on the shared connection
	ready     chan struct{} // closed once conn is attached or the channel dies
	readyOnce sync.Once
	dead      bool
	conn      net.Conn
	reader    *bufio.Reader
	idle      *time.Timer
}

type statsHub struct {
	mu       sync.Mutex
	channels map[string]*statsChannel // host → its one channel
}

// open returns the host's channel, creating a pending one when none is usable, and
// whether it was already attached. Every caller waits on it and then calls done.
func (h *statsHub) open(host string) (*statsChannel, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if ch := h.channels[host]; ch != nil && !ch.dead {
		ch.waiters++
		return ch, ch.conn != nil
	}
	if h.channels == nil {
		h.channels = map[string]*statsChannel{}
	}
	ch := &statsChannel{token: random(), opened: time.Now(), ready: make(chan struct{}), query: make(chan struct{}, 1), waiters: 1}
	ch.query <- struct{}{}
	h.channels[host] = ch
	return ch, false
}

// done ends one caller's wait. It reports whether the channel is attached; the last
// waiter on a channel the host never dialed closes it, so each waiter keeps its own
// full wait instead of being woken by an earlier one's timeout. A waiter that gave up
// early (backupMasterWait) leaves the channel open until statsAgentWait after it was
// opened, so a host that dials late still attaches for the next query.
func (h *statsHub) done(host string, ch *statsChannel) bool {
	h.mu.Lock()
	ch.waiters--
	attached := ch.conn != nil && !ch.dead
	last := ch.waiters == 0
	h.mu.Unlock()
	if !attached && last {
		if left := statsAgentWait - time.Since(ch.opened); left > 0 {
			time.AfterFunc(left, func() {
				h.mu.Lock()
				unused := ch.conn == nil && ch.waiters == 0
				h.mu.Unlock()
				if unused {
					h.close(host, ch)
				}
			})
		} else {
			h.close(host, ch)
		}
	}
	return attached
}

func (h *statsHub) close(host string, ch *statsChannel) {
	h.mu.Lock()
	if h.channels[host] == ch {
		delete(h.channels, host)
	}
	ch.dead = true
	conn := ch.conn
	if ch.idle != nil {
		ch.idle.Stop()
	}
	ch.readyOnce.Do(func() { close(ch.ready) })
	h.mu.Unlock()
	// Closing a TLS connection can block on close_notify; never hold the hub lock for it,
	// because pending() runs inside the report handler's database transaction.
	if conn != nil {
		conn.Close()
	}
}

// pending returns this host's channel request once, like console requests.
func (h *statsHub) pending(host string) []protocol.StatsChannelRequest {
	h.mu.Lock()
	defer h.mu.Unlock()
	ch := h.channels[host]
	if ch == nil || ch.delivered || ch.dead || ch.conn != nil {
		return nil
	}
	ch.delivered = true
	return []protocol.StatsChannelRequest{{Token: ch.token}}
}

func (c *Controller) vmStats(w http.ResponseWriter, r *http.Request, user, csrf string) {
	id := r.PathValue("id")
	host, revoked, _, err := c.vmHost(id)
	if err != nil {
		c.failMissingVM(w, id)
		return
	}
	c.relayStats(w, r, "vm", id, host, revoked)
}

func (c *Controller) hostStats(w http.ResponseWriter, r *http.Request, user, csrf string) {
	id := r.PathValue("id")
	if revoked, ok := c.activeHost(w, id); ok {
		c.relayStats(w, r, "host", id, id, revoked)
	}
}

// hostAppStats relays one host's part of an application's usage history: each host keeps the
// history of the copies that ran on it, so a client asks every host and adds them up.
func (c *Controller) hostAppStats(w http.ResponseWriter, r *http.Request, user, csrf string) {
	id, app := r.PathValue("id"), r.PathValue("app_id")
	if !protocol.ValidAppID(app) {
		fail(w, 404, "application not found")
		return
	}
	if revoked, ok := c.activeHost(w, id); ok {
		c.relayStats(w, r, "app", app, id, revoked)
	}
}

// activeHost reports whether an active cluster host exists, answering the browser when it does not.
func (c *Controller) activeHost(w http.ResponseWriter, id string) (revoked, ok bool) {
	switch err := c.db.QueryRow("SELECT revoked FROM active_cluster_hosts WHERE id=?", id).Scan(&revoked); {
	case err == sql.ErrNoRows:
		fail(w, 404, "host not found")
		return false, false
	case err != nil:
		fail(w, 500, "the Controller could not save the change")
		return false, false
	}
	return revoked, true
}

func (c *Controller) relayStats(w http.ResponseWriter, r *http.Request, object, id, host string, revoked bool) {
	rng := r.URL.Query().Get("range")
	tier, ok := protocol.StatsRanges[rng]
	if !ok {
		fail(w, 400, "range must be live, 10m, 24h, 30d or 1y")
		return
	}
	query := url.Values{"object": {object}, "range": {rng}}
	hostID := id // the id the host knows the object by
	switch object {
	case "vm":
		query.Set("id", id)
	case "app":
		if rng == "live" {
			fail(w, 400, "applications have no realtime history; use 10m, 24h, 30d or 1y")
			return
		}
		hostID = protocol.Application{ID: id}.StackName()
		query.Set("id", hostID)
	}
	if !c.hostFresh(host, revoked) {
		fail(w, 409, "the host is offline or not reporting; its usage history cannot be read now")
		return
	}
	status, body, refusal, ok := c.askAgent(w, r, host, "/stats", query, "usage history query")
	if !ok {
		return
	}
	var history protocol.StatsHistory
	switch {
	case status == 404:
		fail(w, 404, "the host has no usage history for this "+map[string]string{"vm": "VM", "host": "host", "app": "application"}[object])
		return
	case status == 429:
		// Live sampling is at the host's cap. The host's own message says so; it is shown
		// only when short and printable, otherwise a fixed one is.
		if refusal == "" || len(refusal) > 200 || strings.ContainsFunc(refusal, func(r rune) bool { return !unicode.IsPrint(r) }) {
			refusal = "the host is already sampling its maximum number of objects every second; retry later"
		}
		fail(w, 429, refusal)
		return
	case status != 200:
		fail(w, 502, "the host could not read its usage history")
		return
	}
	if json.Unmarshal(body, &history) != nil || !validHistory(history, object, hostID, rng, tier) {
		fail(w, 502, "the host returned malformed usage history")
		return
	}
	history.ID, history.HostID = id, host
	write(w, 200, history)
}

// hostAppsUsage relays what one host last measured of the application containers running on it.
// It is read on request and stored nowhere.
func (c *Controller) hostAppsUsage(w http.ResponseWriter, r *http.Request, user, csrf string) {
	id := r.PathValue("id")
	revoked, ok := c.activeHost(w, id)
	if !ok {
		return
	}
	if !c.hostFresh(id, revoked) {
		fail(w, 409, "the host is offline or not reporting; its application usage cannot be read now")
		return
	}
	status, body, _, ok := c.askAgent(w, r, id, "/app-usage", nil, "application usage query")
	if !ok {
		return
	}
	var usage protocol.AppsUsage
	if status != 200 {
		fail(w, 502, "the host could not read its application usage")
		return
	}
	if json.Unmarshal(body, &usage) != nil || !validAppsUsage(usage) {
		fail(w, 502, "the host returned malformed application usage")
		return
	}
	usage.HostID = id
	if usage.Containers == nil {
		usage.Containers = []protocol.AppContainerUsage{}
	}
	if usage.Volumes == nil {
		usage.Volumes = []protocol.AppVolumeUsage{}
	}
	write(w, 200, usage)
}

// validAppsUsage re-checks the bounds the host keeps to.
func validAppsUsage(u protocol.AppsUsage) bool {
	return len(u.Containers) <= protocol.AppsUsageMaxContainers && len(u.Volumes) <= protocol.AppsUsageMaxVolumes && len(u.Error) <= 512 &&
		len(u.Checks) <= protocol.AppsUsageMaxChecks &&
		!slices.ContainsFunc(u.Containers, func(c protocol.AppContainerUsage) bool { return len(c.Stack) > 64 || len(c.Service) > 128 }) &&
		!slices.ContainsFunc(u.Volumes, func(v protocol.AppVolumeUsage) bool { return len(v.Stack) > 64 || len(v.Name) > 64 }) &&
		!slices.ContainsFunc(u.Checks, func(c protocol.AppCheckOutput) bool {
			return len(c.Stack) > 64 || !protocol.ValidAppTask(c.Task) || c.Output != protocol.AppPlainText(c.Output, protocol.AppCheckOutputMax)
		})
}

// hostAppProcesses relays the processes of one application copy on one host, read on request and
// stored nowhere. Command lines can carry secrets, so like a console it is for administrators only.
func (c *Controller) hostAppProcesses(w http.ResponseWriter, r *http.Request, user, csrf string) {
	id, task := r.PathValue("id"), r.URL.Query().Get("task")
	if !protocol.ValidAppTask(task) {
		fail(w, 400, "task must be the task ID of an application copy")
		return
	}
	revoked, ok := c.activeHost(w, id)
	if !ok {
		return
	}
	if !c.hostFresh(id, revoked) {
		fail(w, 409, "the host is offline or not reporting; its application processes cannot be read now")
		return
	}
	status, body, _, ok := c.askAgent(w, r, id, "/app-processes", url.Values{"task": {task}}, "application processes query")
	if !ok {
		return
	}
	var list protocol.AppProcesses
	switch {
	case status == 404:
		fail(w, 404, "that copy is not running on this host now")
		return
	case status != 200:
		fail(w, 502, "the host could not list the copy's processes")
		return
	}
	if json.Unmarshal(body, &list) != nil || !validAppProcesses(list, task) {
		fail(w, 502, "the host returned a malformed process list")
		return
	}
	list.HostID = id
	if list.Processes == nil {
		list.Processes = []protocol.AppProcess{}
	}
	write(w, 200, list)
}

// validAppProcesses re-checks the bounds the host keeps to, and that it answered for the copy asked.
func validAppProcesses(p protocol.AppProcesses, task string) bool {
	return p.Task == task && len(p.Processes) <= protocol.AppProcessesMax && p.Omitted >= 0 &&
		!slices.ContainsFunc(p.Processes, func(x protocol.AppProcess) bool {
			return x.Command != protocol.AppPlainText(x.Command, protocol.AppProcessCommandMax)
		})
}

// hostFresh reports whether the host is freshly connected.
func (c *Controller) hostFresh(host string, revoked bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !revoked && time.Since(c.seen[host]) <= c.cfg.StaleAfter
}

// hostAgent reports whether the host is freshly connected and whether its agent offers the
// capability a relayed query needs.
func (c *Controller) hostAgent(host, capability string, revoked bool) (fresh, capable bool) {
	var raw string
	var caps []string
	c.db.QueryRow("SELECT capabilities FROM host_capabilities WHERE host_id=?", host).Scan(&raw)
	json.Unmarshal([]byte(raw), &caps)
	return c.hostFresh(host, revoked), slices.Contains(caps, capability)
}

// askAgent opens or reuses the host's stats channel and sends one read-only request on it,
// answering the browser itself and reporting false when it could not reach the host. what
// names the query in the timeout message.
func (c *Controller) askAgent(w http.ResponseWriter, r *http.Request, host, path string, query url.Values, what string) (int, []byte, string, bool) {
	// Queries are read-only, so a broken channel that was already open (the agent
	// restarted, or closed it while idle) is retried once on a fresh channel.
	for attempt := 0; ; attempt++ {
		ch, reused := c.stats.open(host)
		if !reused {
			c.wakes.notify(host)
		}
		timer := time.NewTimer(statsAgentWait)
		select {
		case <-ch.ready:
		case <-timer.C:
		case <-r.Context().Done():
		}
		timer.Stop()
		attached := c.stats.done(host, ch)
		if r.Context().Err() != nil {
			return 0, nil, "", false
		}
		if !attached {
			fail(w, 503, "the host did not open a stats connection in time; check the host connection and retry")
			return 0, nil, "", false
		}
		c.stats.mu.Lock()
		if !ch.dead {
			ch.idle.Reset(statsIdle) // before the query, so it cannot fire mid-query
		}
		c.stats.mu.Unlock()
		status, body, refusal, err := ch.ask(path, query)
		if err == nil {
			return status, body, refusal, true
		}
		c.stats.close(host, ch)
		var timeout net.Error
		timedOut := errors.As(err, &timeout) && timeout.Timeout()
		// A host that stopped answering would only stall a retry as well.
		if reused && attempt == 0 && !timedOut {
			continue
		}
		if timedOut {
			fail(w, 504, "the host did not answer the "+what+" in time; retry")
		} else {
			fail(w, 502, "the host stats connection failed; retry")
		}
		return 0, nil, "", false
	}
}

// ask sends one request on the channel; requests from concurrent browsers take turns.
// For a non-200 reply it also returns the host's error message.
func (ch *statsChannel) ask(path string, query url.Values) (status int, body []byte, refusal string, err error) {
	<-ch.query
	defer func() {
		if err != nil && ch.conn != nil {
			// A late reply must never become the next query's response.
			_ = ch.conn.Close()
		}
		ch.query <- struct{}{}
	}()
	if ch.conn == nil {
		return 0, nil, "", errors.New("stats channel closed")
	}
	target := "http://nex" + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		return 0, nil, "", err
	}
	_ = ch.conn.SetDeadline(time.Now().Add(statsQueryWait))
	if err = req.Write(ch.conn); err != nil {
		return 0, nil, "", err
	}
	// Headers and body together are bounded, so a misbehaving host cannot stream an
	// endless header. Responses are strictly one per request, so nothing is buffered
	// past this response.
	limited := &io.LimitedReader{R: ch.reader, N: statsBodyLimit + statsHeaderLimit}
	resp, err := http.ReadResponse(bufio.NewReader(limited), req)
	if err != nil {
		return 0, nil, "", err
	}
	defer resp.Body.Close()
	body, err = io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, "", err
	}
	if limited.N <= 0 {
		return 0, nil, "", errors.New("stats response too large")
	}
	_ = ch.conn.SetDeadline(time.Time{})
	if resp.StatusCode != 200 {
		var refused struct {
			Error string `json:"error"`
		}
		json.Unmarshal(body, &refused)
		return resp.StatusCode, nil, refused.Error, nil
	}
	return 200, body, "", nil
}

// hostHardware relays one live hardware observation from the host. It is read on request and
// stored nowhere: the host is the only record of the machine it runs on.
func (c *Controller) hostHardware(w http.ResponseWriter, r *http.Request, user, csrf string) {
	id := r.PathValue("id")
	revoked, ok := c.activeHost(w, id)
	if !ok {
		return
	}
	if !c.hostFresh(id, revoked) {
		fail(w, 409, "the host is offline or not reporting; its hardware cannot be read now")
		return
	}
	status, body, _, ok := c.askAgent(w, r, id, "/hardware", nil, "hardware query")
	if !ok {
		return
	}
	var hw protocol.HostHardware
	if status != 200 {
		fail(w, 502, "the host could not read its hardware")
		return
	}
	if json.Unmarshal(body, &hw) != nil || !validHardware(hw) {
		fail(w, 502, "the host returned a malformed hardware report")
		return
	}
	hw.HostID = id
	write(w, 200, hw)
}

// validHardware re-checks the bounds the host enforces, so a misbehaving host cannot hand a
// browser an unbounded document.
func validHardware(hw protocol.HostHardware) bool {
	return !hw.ObservedAt.IsZero() &&
		len(hw.Memory.Modules) <= protocol.HardwareMaxMemoryModules &&
		len(hw.Disks.Devices) <= protocol.HardwareMaxDisks &&
		len(hw.PCI.Devices) <= protocol.HardwareMaxPCIDevices &&
		len(hw.USB.Devices) <= protocol.HardwareMaxUSBDevices && len(hw.USB.Assignments) <= protocol.HardwareMaxUSBAssignments &&
		!slices.ContainsFunc(hw.USB.Devices, func(device protocol.USBDevice) bool {
			return len(device.Name) > 160 || len(device.Device.Serial) > 256 || len(device.Reason) > 512 || len(device.AssignedVMID) > 128 || len(device.AssignedID) > 64
		}) &&
		!slices.ContainsFunc(hw.USB.Assignments, func(observed protocol.USBAssignmentObservation) bool {
			return len(observed.ID) > 64 || len(observed.VMID) > 128 || len(observed.Reason) > 512 || observed.ObservedAt.IsZero() || !slices.Contains([]string{"missing", "ambiguous", "blocked", "reconnecting", "unknown", "connected"}, observed.Status)
		}) &&
		!slices.ContainsFunc(hw.PCI.Devices, func(d protocol.PCIDevice) bool { return len(d.Bundle) > protocol.HardwareMaxPCIBundle }) &&
		len(hw.Sensors.Temperatures) <= protocol.HardwareMaxSensors &&
		len(hw.MDArrays.Arrays) <= protocol.HardwareMaxMDArrays &&
		!slices.ContainsFunc(hw.MDArrays.Arrays, func(a protocol.MDArray) bool { return len(a.Members) > protocol.HardwareMaxMDMembers })
}

func validHistory(h protocol.StatsHistory, object, id, rng string, tier protocol.StatsTier) bool {
	// A host query carries no id; the host may name itself or leave it empty.
	if h.Object != object || h.Range != rng || h.StepSeconds != int(tier.Step/time.Second) || len(h.Series) > statsSeriesLimit {
		return false
	}
	if object != "host" && h.ID != id || object == "host" && h.ID != "" && h.ID != id {
		return false
	}
	for _, s := range h.Series {
		if len(s.Values) != tier.Points {
			return false
		}
	}
	return true
}

// agentStats receives the host's outbound stats connection for its pending channel.
func (c *Controller) agentStats(w http.ResponseWriter, r *http.Request, host string) {
	if r.Header.Get("Upgrade") != "nex-stats" {
		fail(w, 400, "stats connection must upgrade to nex-stats")
		return
	}
	var active bool
	if err := c.db.QueryRow("SELECT EXISTS(SELECT 1 FROM active_cluster_hosts WHERE id=? AND revoked=0)", host).Scan(&active); err != nil || !active {
		fail(w, 404, "host not found")
		return
	}
	c.stats.mu.Lock()
	ch := c.stats.channels[host]
	usable := ch != nil && ch.token == r.PathValue("token") && !ch.dead && ch.conn == nil
	c.stats.mu.Unlock()
	if !usable {
		fail(w, 404, "stats channel unknown")
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		fail(w, 500, "connection cannot carry a stats channel")
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		fail(w, 500, "connection cannot carry a stats channel")
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if _, err = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: nex-stats\r\n\r\n"); err == nil {
		err = rw.Flush()
	}
	if err != nil {
		conn.Close()
		return
	}
	c.stats.mu.Lock()
	if ch.dead || ch.conn != nil {
		c.stats.mu.Unlock()
		conn.Close()
		return
	}
	ch.conn = conn
	ch.reader = rw.Reader
	ch.idle = time.AfterFunc(statsIdle, func() { c.stats.close(host, ch) })
	ch.readyOnce.Do(func() { close(ch.ready) })
	c.stats.mu.Unlock()
}
