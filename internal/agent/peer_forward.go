// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/wsock"
)

const (
	hostObservationPeerPath = "/api/v1/cluster/host-observation/"
	hostCommandPeerPath     = "/api/v1/cluster/host-commands"
	hostProxyPeerPath       = "/api/v1/cluster/host-proxy/"
	hostConsolePeerPath     = "/api/v1/cluster/host-console"
)

// PeerMemberInfo looks up a non-ejected member in the cluster membership.
func PeerMemberInfo(s *Store, hostID string) (protocol.ClusterMember, error) {
	membership, err := Membership(s)
	if err != nil {
		return protocol.ClusterMember{}, err
	}
	if membership.MasterHostID != s.State.HostID {
		return protocol.ClusterMember{}, errors.New("only the cluster master can forward to members")
	}
	idx := slices.IndexFunc(membership.Members, func(m protocol.ClusterMember) bool {
		return m.HostID == hostID && m.Status != "ejected"
	})
	if idx < 0 {
		return protocol.ClusterMember{}, ErrClusterCommandNotFound
	}
	member := membership.Members[idx]
	if member.PeerOrigin == "" {
		return protocol.ClusterMember{}, errors.New("member peer address is unknown")
	}
	return member, nil
}

// hostObservationPeerHandler serves read-only host observations to the authenticated cluster master.
func hostObservationPeerHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := AuthenticateClusterMaster(s, r); err != nil {
			http.Error(w, "current authenticated cluster master required", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		what := strings.TrimPrefix(r.URL.Path, hostObservationPeerPath)
		w.Header().Set("Cache-Control", "no-store")
		if strings.Contains(what, "..") || strings.Contains(what, "\\") || strings.Contains(what, "//") {
			http.NotFound(w, r)
			return
		}
		validDiagnostics := strings.HasPrefix(what, "operations/diagnostics/") &&
			!strings.Contains(strings.TrimPrefix(what, "operations/diagnostics/"), "/") &&
			strings.TrimPrefix(what, "operations/diagnostics/") != ""
		switch {
		case what == "inventory":
			inv := LastInventory(s.dir)
			if inv == nil {
				// Fall back to a quick host inventory snapshot when Run has not ticked yet.
				base, err := HostInventory()
				if err != nil {
					http.Error(w, "host inventory unavailable", http.StatusServiceUnavailable)
					return
				}
				inv = &protocol.Inventory{
					Hostname:      base.Hostname,
					CPUModel:      base.CPUModel,
					CPUCount:      base.CPUs,
					MemoryBytes:   base.MemoryBytes,
					UptimeSeconds: base.UptimeSeconds,
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(inv)
		case what == "stats", what == "hardware", what == "app-usage", what == "app-processes",
			what == "backup-capacity", what == "operations", validDiagnostics:
			req := r.Clone(r.Context())
			u := *r.URL
			u.Path = "/" + what
			req.URL = &u
			StatsHandler(s.dir, s).ServeHTTP(w, req)
		default:
			http.NotFound(w, r)
		}
	})
}

// PeerHostObservation fetches a read-only observation from a cluster member over mTLS.
func PeerHostObservation(ctx context.Context, s *Store, hostID, what, rawQuery string) (int, http.Header, []byte, error) {
	member, err := PeerMemberInfo(s, hostID)
	if err != nil {
		return 0, nil, nil, err
	}
	c, err := ClusterMemberPeerClient(s, member.PeerOrigin, member.HostID)
	if err != nil {
		return 0, nil, nil, err
	}
	defer c.CloseIdleConnections()
	c.Timeout = 30 * time.Second
	endpoint := strings.TrimRight(member.PeerOrigin, "/") + hostObservationPeerPath + strings.TrimLeft(what, "/")
	if rawQuery != "" {
		endpoint += "?" + rawQuery
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, nil, nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return 0, nil, nil, err
	}
	return resp.StatusCode, resp.Header.Clone(), body, nil
}

// hostCommandPeerHandler lets the authenticated cluster master admit allowlisted commands
// onto this member's journal and inspect journal operations.
func hostCommandPeerHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := AuthenticateClusterMaster(s, r); err != nil {
			http.Error(w, "current authenticated cluster master required", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path == hostCommandPeerPath {
			switch r.Method {
			case http.MethodGet:
				ops, err := ListJournal(r.Context(), s)
				if err != nil {
					http.Error(w, err.Error(), http.StatusServiceUnavailable)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(ops)
				return
			case http.MethodPost:
				var cmd protocol.Command
				dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512<<10))
				if err := dec.Decode(&cmd); err != nil || cmd.OperationID == "" || cmd.Kind == "" {
					http.Error(w, "invalid command", http.StatusBadRequest)
					return
				}
				if r.URL.Query().Get("replay_only") == "1" {
					op, oldCmd, found, err := GetJournalCommand(r.Context(), s, cmd.OperationID)
					if err != nil {
						http.Error(w, err.Error(), http.StatusServiceUnavailable)
						return
					}
					if !found {
						w.Header().Set("X-Nex-Replay-Checked", "1")
						http.Error(w, "operation not found", http.StatusNotFound)
						return
					}
					if !commandsEqualForReplay(oldCmd, &cmd) {
						http.Error(w, ErrClusterCommandConflict.Error(), http.StatusConflict)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusOK)
					_ = json.NewEncoder(w).Encode(ClusterOperation{
						OperationID: op.OperationID,
						Kind:        op.Kind,
						Status:      op.Status,
						Error:       op.Error,
					})
					return
				}
				resp := submitPeerClusterCommand(r.Context(), s, ClusterCommandRequest{Command: &cmd})
				if resp.Err != nil {
					switch {
					case errors.Is(resp.Err, ErrClusterCommandInvalid):
						http.Error(w, resp.Err.Error(), http.StatusBadRequest)
					case errors.Is(resp.Err, ErrClusterCommandConflict):
						http.Error(w, resp.Err.Error(), http.StatusConflict)
					case errors.Is(resp.Err, ErrClusterCommandNotFound):
						http.Error(w, resp.Err.Error(), http.StatusNotFound)
					default:
						http.Error(w, resp.Err.Error(), http.StatusServiceUnavailable)
					}
					return
				}
				status := http.StatusAccepted
				if resp.Replayed {
					status = http.StatusOK
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				_ = json.NewEncoder(w).Encode(resp.Operation)
				return
			default:
				w.Header().Set("Allow", "GET, POST")
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
		}
		opID := strings.TrimPrefix(r.URL.Path, hostCommandPeerPath+"/")
		if r.Method != http.MethodGet || opID == "" || strings.Contains(opID, "/") {
			http.Error(w, "invalid operation request", http.StatusBadRequest)
			return
		}
		op, found, err := GetJournal(r.Context(), s, opID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		if !found {
			http.Error(w, "operation not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(op)
	})
}

// PeerForwardHostCommand forwards an allowlisted command to a cluster member's journal.
func PeerForwardHostCommand(ctx context.Context, s *Store, hostID string, cmd protocol.Command) (ClusterOperation, bool, int, error) {
	member, err := PeerMemberInfo(s, hostID)
	if err != nil {
		return ClusterOperation{}, false, http.StatusConflict, err
	}
	c, err := ClusterMemberPeerClient(s, member.PeerOrigin, member.HostID)
	if err != nil {
		return ClusterOperation{}, false, http.StatusServiceUnavailable, err
	}
	defer c.CloseIdleConnections()
	c.Timeout = 30 * time.Second
	raw, err := json.Marshal(cmd)
	if err != nil {
		return ClusterOperation{}, false, http.StatusBadRequest, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(member.PeerOrigin, "/")+hostCommandPeerPath, bytes.NewReader(raw))
	if err != nil {
		return ClusterOperation{}, false, http.StatusInternalServerError, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return ClusterOperation{}, false, http.StatusBadGateway, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(body))
		if msg == "" {
			msg = fmt.Sprintf("member rejected command (HTTP %d)", resp.StatusCode)
		}
		return ClusterOperation{}, false, resp.StatusCode, errors.New(msg)
	}
	var op ClusterOperation
	if err := json.Unmarshal(body, &op); err != nil {
		return ClusterOperation{}, false, http.StatusBadGateway, err
	}
	return op, resp.StatusCode == http.StatusOK, resp.StatusCode, nil
}

// PeerVerifyHostCommandReplay checks whether hostID's journal already recorded cmd.OperationID
// with matching parameters, returning 200 on exact replay, 409 on parameter conflict, or 404
// when not found without enqueuing a new command.
func PeerVerifyHostCommandReplay(ctx context.Context, s *Store, hostID string, cmd protocol.Command) (ClusterOperation, int, error) {
	member, err := PeerMemberInfo(s, hostID)
	if err != nil {
		// Unaddressable or unready member is not a journal parameter conflict; return 503 so
		// callers treat the member as unchecked/retryable instead of a terminal 409.
		return ClusterOperation{}, http.StatusServiceUnavailable, err
	}
	c, err := ClusterMemberPeerClient(s, member.PeerOrigin, member.HostID)
	if err != nil {
		return ClusterOperation{}, http.StatusServiceUnavailable, err
	}
	defer c.CloseIdleConnections()
	c.Timeout = 15 * time.Second
	raw, err := json.Marshal(cmd)
	if err != nil {
		return ClusterOperation{}, http.StatusBadRequest, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(member.PeerOrigin, "/")+hostCommandPeerPath+"?replay_only=1", bytes.NewReader(raw))
	if err != nil {
		return ClusterOperation{}, http.StatusInternalServerError, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return ClusterOperation{}, http.StatusBadGateway, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusNotFound && resp.Header.Get("X-Nex-Replay-Checked") != "1" {
		// A 404 without the replay marker did not come from a journal check.
		return ClusterOperation{}, http.StatusServiceUnavailable, errors.New("member peer does not support replay verification")
	}
	if resp.StatusCode != http.StatusOK {
		return ClusterOperation{}, resp.StatusCode, errors.New(strings.TrimSpace(string(body)))
	}
	var op ClusterOperation
	if err := json.Unmarshal(body, &op); err != nil {
		return ClusterOperation{}, http.StatusBadGateway, err
	}
	return op, http.StatusOK, nil
}

// PeerGetHostCommand reads one journal operation from a cluster member.
func PeerGetHostCommand(ctx context.Context, s *Store, hostID, opID string) (JournalOperation, int, error) {
	member, err := PeerMemberInfo(s, hostID)
	if err != nil {
		return JournalOperation{}, http.StatusConflict, err
	}
	c, err := ClusterMemberPeerClient(s, member.PeerOrigin, member.HostID)
	if err != nil {
		return JournalOperation{}, http.StatusServiceUnavailable, err
	}
	defer c.CloseIdleConnections()
	c.Timeout = 15 * time.Second
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(member.PeerOrigin, "/")+hostCommandPeerPath+"/"+url.PathEscape(opID), nil)
	if err != nil {
		return JournalOperation{}, http.StatusInternalServerError, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return JournalOperation{}, http.StatusBadGateway, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return JournalOperation{}, resp.StatusCode, errors.New(strings.TrimSpace(string(body)))
	}
	var op JournalOperation
	if err := json.Unmarshal(body, &op); err != nil {
		return JournalOperation{}, http.StatusBadGateway, err
	}
	return op, http.StatusOK, nil
}

// PeerListHostJournal lists a cluster member's journal operations.
func PeerListHostJournal(ctx context.Context, s *Store, hostID string) ([]JournalOperation, error) {
	member, err := PeerMemberInfo(s, hostID)
	if err != nil {
		return nil, err
	}
	c, err := ClusterMemberPeerClient(s, member.PeerOrigin, member.HostID)
	if err != nil {
		return nil, err
	}
	defer c.CloseIdleConnections()
	c.Timeout = 15 * time.Second
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(member.PeerOrigin, "/")+hostCommandPeerPath, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("member journal HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var ops []JournalOperation
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&ops); err != nil {
		return nil, err
	}
	return ops, nil
}

// hostProxyPeerHandler relays authenticated cluster-master requests to this host's registered
// localcore internal proxy handler.
func hostProxyPeerHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := AuthenticateClusterMaster(s, r); err != nil {
			http.Error(w, "current authenticated cluster master required", http.StatusForbidden)
			return
		}
		h := hostLocalProxy(s.dir)
		if h == nil {
			http.Error(w, "host proxy unavailable", http.StatusServiceUnavailable)
			return
		}
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Time{})
		_ = rc.SetWriteDeadline(time.Time{})
		req := r.Clone(r.Context())
		u := *r.URL
		u.Path = "/" + strings.TrimPrefix(r.URL.Path, hostProxyPeerPath)
		req.URL = &u
		h.ServeHTTP(w, req)
	})
}

// PeerHostProxy relays an HTTP request from the cluster master to a member's local proxy.
// The caller must close the returned response body.
func PeerHostProxy(ctx context.Context, s *Store, hostID, method, subpath, rawQuery string, headers http.Header, body io.Reader, timeout time.Duration) (*http.Response, error) {
	member, err := PeerMemberInfo(s, hostID)
	if err != nil {
		return nil, err
	}
	c, err := ClusterMemberPeerClient(s, member.PeerOrigin, member.HostID)
	if err != nil {
		return nil, err
	}
	if timeout > 0 {
		c.Timeout = timeout
	} else {
		c.Timeout = 0
	}
	endpoint := strings.TrimRight(member.PeerOrigin, "/") + hostProxyPeerPath + strings.TrimLeft(subpath, "/")
	if rawQuery != "" {
		endpoint += "?" + rawQuery
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		c.CloseIdleConnections()
		return nil, err
	}
	for k, vals := range headers {
		switch strings.ToLower(k) {
		case "content-type", "accept", "x-nex-filename", "x-nex-request-id", "x-nex-storage-id", "x-nex-name", "x-nex-os-family":
			for _, v := range vals {
				req.Header.Add(k, v)
			}
		}
	}
	resp, err := c.Do(req)
	if err != nil {
		c.CloseIdleConnections()
		return nil, err
	}
	resp.Body = &closeIdleBody{ReadCloser: resp.Body, client: c}
	return resp, nil
}

type closeIdleBody struct {
	io.ReadCloser
	client *http.Client
}

func (b *closeIdleBody) Close() error {
	err := b.ReadCloser.Close()
	if b.client != nil {
		b.client.CloseIdleConnections()
	}
	return err
}

// hostConsolePeerHandler upgrades an authenticated master connection into a raw console stream
// (host terminal, VM VNC socket, or app container shell).
func hostConsolePeerHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := AuthenticateClusterMaster(s, r); err != nil {
			http.Error(w, "current authenticated cluster master required", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPost || !strings.EqualFold(r.Header.Get("Upgrade"), "nex-peer-console") {
			http.Error(w, "peer console upgrade required", http.StatusBadRequest)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "connection cannot be hijacked", http.StatusInternalServerError)
			return
		}
		q := r.URL.Query()
		kind := q.Get("kind")
		var vnc net.Conn
		var app protocol.AppConsole
		switch kind {
		case "terminal":
		case "vm":
			vmID := q.Get("vm_id")
			if vmID == "" {
				http.Error(w, "vm_id required", http.StatusBadRequest)
				return
			}
			sock, err := consoleSocket(r.Context(), vmID)
			if err != nil {
				http.Error(w, "console unavailable: "+err.Error(), http.StatusConflict)
				return
			}
			dialer := net.Dialer{Timeout: 5 * time.Second}
			vnc, err = dialer.DialContext(r.Context(), "unix", sock)
			if err != nil {
				http.Error(w, "VM console socket refused", http.StatusServiceUnavailable)
				return
			}
		case "app":
			app = protocol.AppConsole{
				AppID:   q.Get("app_id"),
				Task:    q.Get("task"),
				Command: q.Get("command"),
				User:    q.Get("user"),
			}
			if err := app.Valid(); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		default:
			http.Error(w, "unknown console kind", http.StatusBadRequest)
			return
		}
		// Require an active Run lifecycle before upgrading so a stopped agent never accepts
		// new peer consoles (test fixtures without Run may explicitly opt in).
		runDone := activeRunDone(s.dir)
		if runDone == nil {
			if !directPeerCommandsAllowed(s.dir) {
				if vnc != nil {
					vnc.Close()
				}
				http.Error(w, ErrPeerAgentUnavailable.Error(), http.StatusServiceUnavailable)
				return
			}
		} else {
			select {
			case <-runDone:
				if vnc != nil {
					vnc.Close()
				}
				http.Error(w, ErrPeerAgentUnavailable.Error(), http.StatusServiceUnavailable)
				return
			default:
			}
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			if vnc != nil {
				vnc.Close()
			}
			return
		}
		_ = conn.SetDeadline(time.Time{})
		if _, err = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: nex-peer-console\r\n\r\n"); err == nil {
			err = rw.Flush()
		}
		if err != nil {
			conn.Close()
			if vnc != nil {
				vnc.Close()
			}
			return
		}
		tunnel := wsock.Hijacked{R: rw.Reader, Conn: conn}
		defer conn.Close()
		consoleCtx, consoleCancel := context.WithCancel(context.Background())
		defer consoleCancel()
		if runDone != nil {
			go func() {
				select {
				case <-runDone:
					consoleCancel()
					_ = conn.Close()
				case <-consoleCtx.Done():
				}
			}()
		}
		switch kind {
		case "terminal":
			_ = serveHostTerminal(consoleCtx, tunnel)
		case "vm":
			defer vnc.Close()
			wsock.Pipe(tunnel, vnc)
		case "app":
			_ = serveAppConsole(consoleCtx, tunnel, app)
		}
	})
}

// PeerDialConsole opens an upgraded mTLS console stream to a cluster member.
func PeerDialConsole(ctx context.Context, s *Store, hostID, rawQuery string) (io.ReadWriteCloser, int, error) {
	if strings.ContainsAny(rawQuery, "\r\n \t") {
		return nil, http.StatusBadRequest, errors.New("invalid console query")
	}
	member, err := PeerMemberInfo(s, hostID)
	if err != nil {
		return nil, http.StatusConflict, err
	}
	c, err := ClusterMemberPeerClient(s, member.PeerOrigin, member.HostID)
	if err != nil {
		return nil, http.StatusServiceUnavailable, err
	}
	var tr *http.Transport
	switch t := c.Transport.(type) {
	case *http.Transport:
		tr = t
	case *clusterLivenessTransport:
		tr = t.Transport
	}
	if tr == nil || tr.TLSClientConfig == nil {
		return nil, http.StatusInternalServerError, errors.New("peer TLS config unavailable")
	}
	tlsCfg := tr.TLSClientConfig.Clone()
	tlsCfg.NextProtos = []string{"http/1.1"}
	u, err := url.Parse(member.PeerOrigin)
	if err != nil || u.Host == "" {
		return nil, http.StatusBadGateway, errors.New("invalid member peer origin")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: tlsCfg}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return nil, http.StatusBadGateway, fmt.Errorf("member console dial failed: %w", err)
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	reqPath := hostConsolePeerPath
	if rawQuery != "" {
		reqPath += "?" + rawQuery
	}
	req := "POST " + reqPath + " HTTP/1.1\r\nHost: " + u.Host + "\r\nConnection: Upgrade\r\nUpgrade: nex-peer-console\r\nContent-Length: 0\r\n\r\n"
	if _, err = conn.Write([]byte(req)); err != nil {
		conn.Close()
		return nil, http.StatusBadGateway, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		conn.Close()
		return nil, http.StatusBadGateway, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		conn.Close()
		msg := strings.TrimSpace(string(body))
		if msg == "" {
			msg = fmt.Sprintf("member refused console (HTTP %d)", resp.StatusCode)
		}
		return nil, resp.StatusCode, errors.New(msg)
	}
	resp.Body.Close()
	_ = conn.SetDeadline(time.Time{})
	return wsock.Hijacked{R: br, Conn: conn}, http.StatusSwitchingProtocols, nil
}
