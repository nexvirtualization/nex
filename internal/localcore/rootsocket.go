// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"context"
	"net"
	"net/http"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

type rootSocketKey struct{}

// viaRootSocket is true only for requests accepted on the host-console socket: the request
// context is set by that server's ConnContext, which no HTTPS client can reach.
func viaRootSocket(r *http.Request) bool {
	return r.Context().Value(rootSocketKey{}) != nil
}

// rootListener refuses every connection whose peer is not root (or the service's own user,
// which is root in production), so the socket's file mode is not the only guard.
type rootListener struct{ *net.UnixListener }

func (l rootListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.UnixListener.AcceptUnix()
		if err != nil {
			return nil, err
		}
		if peerIsRoot(conn) {
			return conn, nil
		}
		conn.Close()
	}
}

func peerIsRoot(conn *net.UnixConn) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var cred *unix.Ucred
	var credErr error
	if err = raw.Control(func(fd uintptr) { cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil || credErr != nil {
		return false
	}
	return cred.Uid == 0 || cred.Uid == uint32(os.Geteuid())
}

// ServeRootSocket serves the host-local API on a root-only Unix socket until ctx ends.
// Requests skip the session, CSRF and Origin checks: root on this host is the credential.
func (s *Service) ServeRootSocket(ctx context.Context, path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return err
	}
	if err = os.Chmod(path, 0600); err != nil {
		l.Close()
		return err
	}
	server := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384,
		ConnContext: func(ctx context.Context, _ net.Conn) context.Context {
			return context.WithValue(ctx, rootSocketKey{}, true)
		}}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	if err = server.Serve(rootListener{l}); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}
