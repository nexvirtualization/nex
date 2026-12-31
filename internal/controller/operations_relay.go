// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

var operationsRelayTimeout = 80 * time.Second // variable so tests can shorten the whole request budget

var errOperationsNotSent = errors.New("operations request was not sent")

func (c *Controller) registerOperations(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/clusters/{id}/operations", c.admin(c.clusterOperations))
	mux.HandleFunc("GET /api/v1/hosts/{id}/operations", c.admin(c.hostOperations))
	mux.HandleFunc("POST /api/v1/hosts/{id}/diagnostics", c.admin(c.hostOperations))
	mux.HandleFunc("GET /api/v1/hosts/{id}/diagnostics/{diagnostic_id}", c.admin(c.hostOperations))
}

func (c *Controller) clusterOperations(w http.ResponseWriter, r *http.Request, user, csrf string) {
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 503, "cluster inventory is unavailable")
		return
	}
	defer tx.Rollback()
	host, status, err := clusterMasterOf(tx, r.PathValue("id"))
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	if err := tx.Rollback(); err != nil {
		fail(w, 503, "cluster inventory is unavailable")
		return
	}
	path := "/operations"
	c.relayOperations(w, r, host, path)
}

func (c *Controller) hostOperations(w http.ResponseWriter, r *http.Request, user, csrf string) {
	host := r.PathValue("id")
	var revoked int
	if err := c.db.QueryRow("SELECT revoked FROM active_cluster_hosts WHERE id=?", host).Scan(&revoked); err != nil {
		fail(w, 404, "host not found")
		return
	}
	if revoked != 0 {
		fail(w, 409, "host identity is revoked")
		return
	}
	path := "/operations"
	if strings.Contains(r.URL.Path, "/diagnostics") {
		path += "/diagnostics"
		if id := r.PathValue("diagnostic_id"); id != "" {
			if len(id) != 32 || strings.ContainsAny(id, "/\\?#% \r\n") {
				fail(w, 400, "invalid diagnostic bundle identity")
				return
			}
			path += "/" + id
		}
	}
	c.relayOperations(w, r, host, path)
}

func (c *Controller) relayOperations(w http.ResponseWriter, r *http.Request, host, path string) {
	ctx, cancel := context.WithTimeout(r.Context(), operationsRelayTimeout)
	defer cancel()
	fresh, capable := c.hostAgent(host, protocol.OperationsCapability, false)
	if !capable {
		fail(w, 409, "this host cannot report its diagnostics")
		return
	}
	if !fresh {
		fail(w, 503, "Nex Core is disconnected; the details shown may be out of date")
		return
	}
	var body []byte
	if r.Method != http.MethodGet {
		var err error
		body, err = io.ReadAll(io.LimitReader(r.Body, protocol.OperationsRequestBytes+1))
		if err != nil || len(body) > protocol.OperationsRequestBytes || !json.Valid(body) {
			fail(w, 400, "invalid or oversized operations request")
			return
		}
	}
	channel, reused := c.stats.open(host)
	if !reused {
		c.wakes.notify(host)
	}
	timer := time.NewTimer(statsAgentWait)
	select {
	case <-channel.ready:
	case <-timer.C:
	case <-ctx.Done():
	}
	timer.Stop()
	if !c.stats.done(host, channel) || ctx.Err() != nil {
		fail(w, 503, "cannot reach Nex Core; send the same request again")
		return
	}
	c.stats.mu.Lock()
	if !channel.dead {
		channel.idle.Reset(statsIdle)
	}
	c.stats.mu.Unlock()
	status, response, err := channel.operationsRequest(ctx, r.Method, path, body)
	if err != nil {
		if !errors.Is(err, errOperationsNotSent) {
			c.stats.close(host, channel)
		}
		fail(w, 503, "Nex Core did not reply; send the same request again to learn the outcome")
		return
	}
	if status >= 400 {
		if status != 400 && status != 404 && status != 409 && status != 503 {
			status = 502
		}
		fail(w, status, "Nex Core refused the request; refresh and try again")
		return
	}
	var result any
	switch {
	case path == "/operations":
		result = &protocol.OperationsView{}
	default:
		result = &protocol.DiagnosticsBundle{}
	}
	if (status != 200 && status != 201) || json.Unmarshal(response, result) != nil {
		fail(w, 502, "Nex Core returned an unreadable operations list")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	write(w, status, result)
}

func (channel *statsChannel) operationsRequest(ctx context.Context, method, path string, body []byte) (status int, data []byte, err error) {
	select {
	case <-ctx.Done():
		return 0, nil, errors.Join(errOperationsNotSent, ctx.Err())
	case <-channel.query:
	}
	defer func() { channel.query <- struct{}{} }()
	if err := ctx.Err(); err != nil {
		return 0, nil, errors.Join(errOperationsNotSent, err)
	}
	if channel.conn == nil {
		return 0, nil, errors.New("the connection to Nex Core is closed")
	}
	request, err := http.NewRequest(method, "http://nex"+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	deadline := time.Now().Add(time.Minute)
	if expires, ok := ctx.Deadline(); ok && expires.Before(deadline) {
		deadline = expires
	}
	if err := channel.conn.SetDeadline(deadline); err != nil {
		return 0, nil, err
	}
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = channel.conn.SetDeadline(time.Now())
		close(interrupted)
	})
	defer func() {
		if err != nil {
			// A partial request or response cannot be reused by the next queued query.
			_ = channel.conn.Close()
		}
		// Finish a racing cancellation callback before releasing the connection token.
		if !stop() {
			<-interrupted
		}
		_ = channel.conn.SetDeadline(time.Time{})
	}()
	if err := request.Write(channel.conn); err != nil {
		return 0, nil, err
	}
	limited := &io.LimitedReader{R: channel.reader, N: statsBodyLimit + statsHeaderLimit}
	response, err := http.ReadResponse(bufio.NewReader(limited), request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	data, err = io.ReadAll(io.LimitReader(response.Body, statsBodyLimit+1))
	if err != nil || len(data) > statsBodyLimit || limited.N <= 0 {
		return 0, nil, errors.New("invalid Core operations response")
	}
	return response.StatusCode, data, nil
}
