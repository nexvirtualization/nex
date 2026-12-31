// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// statsChannelIdle closes a channel the Controller stopped using; the Controller closes its
// side after five minutes, so this only catches a Controller that vanished without a FIN.
const statsChannelIdle = 6 * time.Minute

// serveStatsChannel dials the Controller over the enrolled mTLS identity, upgrades the
// connection, then answers the Controller's HTTP/1.1 stats queries on it until either side
// closes it. No listener is opened on the host.
func serveStatsChannel(ctx context.Context, s State, req protocol.StatsChannelRequest, history http.Handler) error {
	if req.Token == "" || len(req.Token) > 128 || strings.ContainsAny(req.Token, "/\\?#% \r\n") {
		return errors.New("invalid stats channel token")
	}
	config, err := tlsConfig(s, true)
	if err != nil {
		return err
	}
	config.NextProtos = []string{"http/1.1"}
	u, _ := url.Parse(s.Controller)
	port := u.Port()
	if port == "" {
		port = "443"
	}
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: config}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return fmt.Errorf("controller stats connection failed: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	request := "POST /api/v1/agent/stats/" + url.PathEscape(req.Token) + " HTTP/1.1\r\nHost: " + u.Host + "\r\nConnection: Upgrade\r\nUpgrade: nex-stats\r\nContent-Length: 0\r\n\r\n"
	if _, err = conn.Write([]byte(request)); err != nil {
		return err
	}
	r := bufio.NewReader(conn)
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		return fmt.Errorf("controller stats response: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return fmt.Errorf("controller refused stats channel (HTTP %d)", resp.StatusCode)
	}
	_ = conn.SetDeadline(time.Time{})
	serveStatsConn(ctx, bufferedConn{conn, r}, history)
	return nil
}

// statsChannelHandler answers the Controller's queries on the existing reverse channel: the
// host's usage history, its applications' latest usage and their processes, and its hardware, which is observed
// on request and kept nowhere.
func statsChannelHandler(history http.Handler, store *Store) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/stats", history)
	mux.Handle("/app-usage", history)
	mux.Handle("/app-processes", history)
	if store != nil {
		mux.HandleFunc("GET /cluster-app-usage", func(w http.ResponseWriter, r *http.Request) { serveClusterUsage(w, r, store) })
		mux.Handle("/operations", OperationsHandler(store.dir))
		mux.Handle("/operations/", OperationsHandler(store.dir))
		mux.HandleFunc("GET /vm-snapshots", func(w http.ResponseWriter, r *http.Request) { serveVMSnapshots(w, r, store) })
	}
	mux.HandleFunc("GET /protection-summary", func(w http.ResponseWriter, r *http.Request) { serveProtectionSummary(w, r, store) })
	mux.HandleFunc("GET /backup-runs", func(w http.ResponseWriter, r *http.Request) { serveBackupRunPage(w, r, store) })
	mux.HandleFunc("GET /backup-capacity", func(w http.ResponseWriter, r *http.Request) { serveBackupCapacity(w, r, store) })
	mux.HandleFunc("GET /backup-orphans", func(w http.ResponseWriter, r *http.Request) { serveBackupOrphans(w, r, store) })
	mux.HandleFunc("GET /backup-sign-in", func(w http.ResponseWriter, r *http.Request) { serveBackupSignIn(w, r, store) })
	mux.HandleFunc("GET /backup-files", func(w http.ResponseWriter, r *http.Request) { serveBackupFiles(w, r, store) })
	mux.HandleFunc("GET /backup-catalog", func(w http.ResponseWriter, r *http.Request) { serveBackupCatalogPage(w, r, store) })
	mux.HandleFunc("GET /backup-workloads", func(w http.ResponseWriter, r *http.Request) { serveBackupSummary(w, r, store, false) })
	mux.HandleFunc("GET /backup-activity", func(w http.ResponseWriter, r *http.Request) { serveBackupSummary(w, r, store, true) })
	mux.HandleFunc("GET /hardware", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), hardwareReportWait)
		defer cancel()
		w.Header().Set("Content-Type", "application/json")
		hw := readHardware(ctx, "/")
		if store != nil {
			hw.SystemDisk = systemDiskReport(store.dir, hw.MDArrays)
			markAssignedPCI(ctx, &hw.PCI, store.dir)
			hw.USB = vmhost.NewManaged(filepath.Join(store.dir, vmhost.JournalDir)).USBHardware("/")
		}
		_ = json.NewEncoder(w).Encode(hw)
	})
	return mux
}

// serveVMSnapshots lists a VM's snapshots on its own host (hostVMSnapshotCatalog). It runs off
// Run and never asks the cluster master, so it answers while the master is offline.
func serveVMSnapshots(w http.ResponseWriter, r *http.Request, s *Store) {
	fail := func(status int, message string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
	}
	vmID := r.URL.Query().Get("vm_id")
	if !uuidLike(vmID) {
		fail(http.StatusBadRequest, "invalid VM identity")
		return
	}
	snapshots, err := hostVMSnapshotCatalog(r.Context(), s, vmID)
	if err != nil {
		fail(http.StatusServiceUnavailable, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(snapshots)
}

// bufferedConn keeps bytes the upgrade response reader already buffered.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// serveStatsConn serves HTTP/1.1 on one already-open connection until it closes or ctx ends.
func serveStatsConn(ctx context.Context, conn net.Conn, handler http.Handler) {
	l := &oneConnListener{conn: conn, closed: make(chan struct{})}
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       statsChannelIdle,
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed || state == http.StateHijacked {
				l.Close()
			}
		},
	}
	stop := context.AfterFunc(ctx, func() { server.Close() })
	defer stop()
	_ = server.Serve(l) // returns once the connection has closed
}

// oneConnListener hands out one connection, then blocks until that connection is closed.
type oneConnListener struct {
	conn   net.Conn
	once   sync.Once
	close  sync.Once
	closed chan struct{}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	var conn net.Conn
	l.once.Do(func() { conn = l.conn })
	if conn != nil {
		return conn, nil
	}
	<-l.closed
	return nil, net.ErrClosed
}

func (l *oneConnListener) Close() error {
	l.close.Do(func() { close(l.closed) })
	return nil
}

func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }
