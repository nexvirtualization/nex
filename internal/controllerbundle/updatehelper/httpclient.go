// SPDX-License-Identifier: AGPL-3.0-only
package updatehelper

import (
	"context"
	"net"
	"net/http"
	"time"
)

const defaultStall = 60 * time.Second

// idleConn arms a fresh read deadline before every read, so a server that stops sending fails the read
// after the stall timeout while a slow but steady multi-hundred-megabyte download is never cut off.
type idleConn struct {
	net.Conn
	stall time.Duration
}

func (c idleConn) Read(p []byte) (int, error) {
	if err := c.SetReadDeadline(time.Now().Add(c.stall)); err != nil {
		return 0, err
	}
	return c.Conn.Read(p)
}

// newHTTPClient is the client for the update server. There is no overall deadline (the blob is large and the
// context bounds the run); instead connecting, the response headers and every read are each bounded.
func newHTTPClient(stall time.Duration) *http.Client {
	if stall <= 0 {
		stall = defaultStall
	}
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Client{Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return idleConn{Conn: conn, stall: stall}, nil
		},
		TLSHandshakeTimeout:   30 * time.Second,
		ResponseHeaderTimeout: max(stall, 30*time.Second),
		ExpectContinueTimeout: time.Second,
	}}
}
