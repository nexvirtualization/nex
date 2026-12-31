// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/wsock"
	"golang.org/x/sys/unix"
)

func openTestHostTerminal(t *testing.T) (net.Conn, context.CancelFunc, <-chan error) {
	t.Helper()
	attached := make(chan net.Conn, 1)
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: nex-console\r\n\r\n")
		if err := rw.Flush(); err != nil {
			t.Error(err)
			conn.Close()
			return
		}
		attached <- wsock.Hijacked{R: rw.Reader, Conn: conn}
	}))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	done := make(chan error, 1)
	go func() {
		done <- serveConsole(ctx, identity, protocol.ConsoleRequest{Token: "ticket", Terminal: true})
	}()
	select {
	case conn := <-attached:
		t.Cleanup(func() { conn.Close() })
		return conn, cancel, done
	case err := <-done:
		t.Fatalf("host terminal failed to attach: %v", err)
	case <-ctx.Done():
		t.Fatal("host terminal did not attach")
	}
	return nil, nil, nil
}

func sendHostTerminalFrame(t *testing.T, w io.Writer, kind byte, data []byte) {
	t.Helper()
	if err := writeConsoleFrame(w, kind, data); err != nil {
		t.Fatal(err)
	}
}

func TestHostTerminalLoginShellResizeAndExit(t *testing.T) {
	t.Setenv("TERM", "dumb")
	conn, _, done := openTestHostTerminal(t)
	sendHostTerminalFrame(t, conn, protocol.ConsoleFrameData, []byte("test -t 0 && test -t 1 && test -t 2 && shopt -q login_shell && printf 'NEX-%s:%s:' PTY \"$TERM\" && stty size\n"))
	reader := bufio.NewReader(conn)
	var output strings.Builder
	for !strings.Contains(output.String(), "NEX-PTY:xterm-256color:25 80\r\n") {
		kind, text := readTestFrame(t, reader)
		if kind != protocol.ConsoleFrameData {
			t.Fatalf("frame %d %q before PTY check. Output: %q", kind, text, output.String())
		}
		output.WriteString(text)
	}
	sendHostTerminalFrame(t, conn, protocol.ConsoleFrameResize, []byte{0, 123, 0, 41})
	sendHostTerminalFrame(t, conn, protocol.ConsoleFrameResize, []byte{3, 233, 0, 1}) // 1001 columns is ignored.
	sendHostTerminalFrame(t, conn, protocol.ConsoleFrameData, []byte("printf 'NEX-%s:' RESIZED; stty size; exit 7\n"))
	output.Reset()
	for {
		kind, text := readTestFrame(t, reader)
		if kind == protocol.ConsoleFrameExit {
			if len(text) != 4 || binary.BigEndian.Uint32([]byte(text)) != 7 {
				t.Fatalf("exit payload %x, want 7", text)
			}
			break
		}
		if kind != protocol.ConsoleFrameData {
			t.Fatalf("unexpected frame %d %q", kind, text)
		}
		output.WriteString(text)
	}
	if !strings.Contains(output.String(), "NEX-RESIZED:41 123\r\n") {
		t.Fatalf("resized output %q", output.String())
	}
	waitForHostTerminal(t, done)
	if _, err := reader.ReadByte(); err != io.EOF {
		t.Fatalf("tunnel after shell exit: %v", err)
	}
}

func TestHostTerminalDisconnectReapsShell(t *testing.T) {
	marker := regexp.MustCompile("NEX-PID:([0-9]+)\r\n")
	for _, name := range []string{"browser close", "agent context"} {
		t.Run(name, func(t *testing.T) {
			conn, cancel, done := openTestHostTerminal(t)
			sendHostTerminalFrame(t, conn, protocol.ConsoleFrameData, []byte("trap '' HUP; printf 'NEX-%s:%s\\n' PID \"$$\"; exec sleep 60\n"))
			var output strings.Builder
			var pid int
			for pid == 0 {
				kind, text := readTestFrame(t, conn)
				if kind != protocol.ConsoleFrameData {
					t.Fatalf("unexpected frame %d %q", kind, text)
				}
				output.WriteString(text)
				if match := marker.FindStringSubmatch(output.String()); match != nil {
					pid, _ = strconv.Atoi(match[1])
				}
			}
			if name == "browser close" {
				conn.Close()
			} else {
				cancel()
			}
			waitForHostTerminal(t, done)
			if err := unix.Kill(pid, 0); !errors.Is(err, unix.ESRCH) {
				t.Fatalf("terminal process %d was not reaped: %v", pid, err)
			}
		})
	}
}

func waitForHostTerminal(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("host terminal did not stop")
	}
}

func TestServeConsoleRejectsConflictingTargets(t *testing.T) {
	for _, req := range []protocol.ConsoleRequest{
		{Token: "ticket", VMID: "vm-1", Terminal: true},
		{Token: "ticket", App: &protocol.AppConsole{}, Terminal: true},
		{Token: "ticket", VMID: "vm-1", App: &protocol.AppConsole{}},
	} {
		if err := serveConsole(context.Background(), State{}, req); err == nil || err.Error() != "conflicting console targets" {
			t.Fatalf("request %+v: %v", req, err)
		}
	}
}
