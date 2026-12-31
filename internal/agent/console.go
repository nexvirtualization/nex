// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
	"github.com/nexvirtualization/nex/internal/wsock"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// consoleSocket is replaced by tests; production resolves the VM on system libvirt.
var consoleSocket = vmhost.ConsoleSocket

// serveConsole attaches one local console to the Controller session over the
// enrolled mTLS identity. The agent only makes outbound connections.
func serveConsole(ctx context.Context, s State, req protocol.ConsoleRequest) error {
	if req.Token == "" || len(req.Token) > 128 || strings.ContainsAny(req.Token, "/\\?#% \r\n") {
		return errors.New("invalid console token")
	}
	if (req.Terminal && (req.VMID != "" || req.App != nil)) || (req.App != nil && req.VMID != "") {
		return errors.New("conflicting console targets")
	}
	var vnc net.Conn
	var err error
	switch {
	case req.Terminal:
		// Start the shell once the tunnel has paired.
	case req.App != nil:
		if err = req.App.Valid(); err != nil {
			return err
		}
	case req.VMID == "":
		return errors.New("invalid console target")
	default:
		var socket string
		socket, err = consoleSocket(ctx, req.VMID)
		if err != nil {
			return err
		}
		dialer := net.Dialer{Timeout: 5 * time.Second}
		vnc, err = dialer.DialContext(ctx, "unix", socket)
		if err != nil {
			return fmt.Errorf("console socket: %w", err)
		}
	}
	if vnc != nil {
		defer vnc.Close()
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
	tlsDialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: config}
	conn, err := tlsDialer.DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return fmt.Errorf("controller console connection failed: %w", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() {
		conn.Close()
		if vnc != nil {
			vnc.Close()
		}
	})
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	request := "POST /api/v1/agent/console/" + url.PathEscape(req.Token) + " HTTP/1.1\r\nHost: " + u.Host + "\r\nConnection: Upgrade\r\nUpgrade: nex-console\r\nContent-Length: 0\r\n\r\n"
	if _, err = conn.Write([]byte(request)); err != nil {
		return err
	}
	r := bufio.NewReader(conn)
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		return fmt.Errorf("controller console response: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return fmt.Errorf("controller refused console session (HTTP %d)", resp.StatusCode)
	}
	_ = conn.SetDeadline(time.Time{})
	tunnel := wsock.Hijacked{R: r, Conn: conn}
	if req.Terminal {
		return serveHostTerminal(ctx, tunnel)
	}
	if req.App != nil {
		return serveAppConsole(ctx, tunnel, *req.App)
	}
	wsock.Pipe(tunnel, vnc)
	return nil
}
