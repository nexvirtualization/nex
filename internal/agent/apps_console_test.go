// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const (
	consoleAppID = "0b5f3c1e-6a2d-4f0e-9c1b-2d3e4f5a6b7c"
	consoleTask  = "x1y2z3a4b5c6d7e8f9g0h1i2j"
)

// fakeDocker is the part of the Docker Engine API a container console uses, served on a unix
// socket. Its one command echoes what it is sent and exits with code 3 on "exit".
type fakeDocker struct {
	mu        sync.Mutex
	namespace string // the stack label on the task's container
	state     string
	exec      map[string]any // the exec create body
	resizes   []string
	running   bool
	pid       int
	stream    chan struct{} // closed when the terminal stream ends
}

func newFakeDocker(t *testing.T) *fakeDocker {
	t.Helper()
	f := &fakeDocker{namespace: protocol.Application{ID: consoleAppID}.StackName(), state: "running", pid: 4242, stream: make(chan struct{})}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /containers/json", func(w http.ResponseWriter, r *http.Request) {
		var filters map[string][]string
		json.Unmarshal([]byte(r.URL.Query().Get("filters")), &filters)
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.URL.Query().Get("all") != "1" || !slices.Equal(filters["label"], []string{"com.docker.swarm.task.id=" + consoleTask}) {
			w.Write([]byte("[]"))
			return
		}
		json.NewEncoder(w).Encode([]map[string]any{{"Id": "c0ffee", "State": f.state, "Labels": map[string]string{"com.docker.swarm.task.id": consoleTask, "com.docker.stack.namespace": f.namespace}}})
	})
	mux.HandleFunc("POST /containers/c0ffee/exec", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		json.NewDecoder(r.Body).Decode(&f.exec)
		f.mu.Unlock()
		w.WriteHeader(201)
		w.Write([]byte(`{"Id":"e1"}`))
	})
	mux.HandleFunc("POST /exec/e1/start", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "tcp" {
			http.Error(w, `{"message":"upgrade required"}`, 400)
			return
		}
		io.Copy(io.Discard, r.Body)
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		f.mu.Lock()
		f.running = true
		f.mu.Unlock()
		rw.WriteString("HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n$ ")
		rw.Flush()
		go func() {
			defer close(f.stream)
			defer conn.Close()
			for {
				line, err := rw.ReadString('\n')
				if err != nil {
					return
				}
				if line == "exit\n" {
					f.mu.Lock()
					f.running = false
					f.mu.Unlock()
					conn.Write([]byte("bye\r\n"))
					return
				}
				conn.Write([]byte(line))
			}
		}()
	})
	mux.HandleFunc("POST /exec/e1/resize", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.resizes = append(f.resizes, r.URL.RawQuery)
		f.mu.Unlock()
	})
	mux.HandleFunc("GET /exec/e1/json", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		json.NewEncoder(w).Encode(map[string]any{"Running": f.running, "ExitCode": 3, "Pid": f.pid})
	})
	serveFakeDockerSocket(t, mux)
	return f
}

// openTestAppConsole serves one console on a pipe and returns the browser's end of it.
func openTestAppConsole(t *testing.T, app protocol.AppConsole) (net.Conn, chan error) {
	t.Helper()
	browser, host := net.Pipe()
	browser.SetDeadline(time.Now().Add(time.Minute))
	done := make(chan error, 1)
	go func() { done <- serveAppConsole(context.Background(), host, app) }()
	return browser, done
}

func readTestFrame(t *testing.T, r io.Reader) (byte, string) {
	t.Helper()
	kind, payload, err := readConsoleFrame(r)
	if err != nil {
		t.Fatal(err)
	}
	return kind, string(payload)
}

func TestAppConsoleRefusesContainersOutsideTheApplication(t *testing.T) {
	f := newFakeDocker(t)
	for _, c := range []struct{ namespace, state, refusal string }{
		{"nex-0123456789ab", "running", "not on this host now"},
		{"", "running", "not on this host now"},
		{f.namespace, "exited", "the container is not running"},
	} {
		f.mu.Lock()
		f.namespace, f.state = c.namespace, c.state
		f.mu.Unlock()
		browser, done := openTestAppConsole(t, protocol.AppConsole{AppID: consoleAppID, Task: consoleTask})
		if kind, text := readTestFrame(t, browser); kind != protocol.ConsoleFrameError || !strings.Contains(text, c.refusal) {
			t.Fatalf("%+v: frame %d %q", c, kind, text)
		}
		if err := <-done; err == nil {
			t.Fatal("refused console reported no error")
		}
		if _, err := browser.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("tunnel left open: %v", err)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.exec != nil {
		t.Fatalf("a command ran in a refused container: %v", f.exec)
	}
	// The request is checked again on the host before anything is asked of Docker.
	if err := serveConsole(context.Background(), State{}, protocol.ConsoleRequest{Token: "ticket", App: &protocol.AppConsole{AppID: consoleAppID, Task: consoleTask, User: "root;id"}}); err == nil || !strings.Contains(err.Error(), "name or number") {
		t.Fatalf("invalid user accepted: %v", err)
	}
}

func TestAppConsoleRelaysFramesResizesAndExitCode(t *testing.T) {
	f := newFakeDocker(t)
	browser, done := openTestAppConsole(t, protocol.AppConsole{AppID: consoleAppID, Task: consoleTask, User: "1000"})
	r := bufio.NewReader(browser)
	if kind, text := readTestFrame(t, r); kind != protocol.ConsoleFrameData || text != "$ " {
		t.Fatalf("prompt %d %q", kind, text)
	}
	size := make([]byte, 4)
	binary.BigEndian.PutUint16(size, 120)
	binary.BigEndian.PutUint16(size[2:], 40)
	writeConsoleFrame(browser, protocol.ConsoleFrameResize, size)
	writeConsoleFrame(browser, protocol.ConsoleFrameResize, make([]byte, 4)) // 0 × 0 is ignored
	writeConsoleFrame(browser, protocol.ConsoleFrameData, []byte("echo hi\n"))
	if kind, text := readTestFrame(t, r); kind != protocol.ConsoleFrameData || text != "echo hi\n" {
		t.Fatalf("echo %d %q", kind, text)
	}
	writeConsoleFrame(browser, protocol.ConsoleFrameData, []byte("exit\n"))
	var output string
	for {
		kind, text := readTestFrame(t, r)
		if kind == protocol.ConsoleFrameExit {
			if code := int32(binary.BigEndian.Uint32([]byte(text))); code != 3 {
				t.Fatalf("exit code %d", code)
			}
			break
		}
		output += text
	}
	if output != "bye\r\n" {
		t.Fatalf("output %q", output)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if cmd, _ := f.exec["Cmd"].([]any); len(cmd) != 3 || cmd[0] != "/bin/sh" || f.exec["User"] != "1000" || f.exec["Tty"] != true || f.exec["AttachStdin"] != true {
		t.Fatalf("exec %v", f.exec)
	}
	if !slices.Equal(f.resizes, []string{"h=40&w=120"}) {
		t.Fatalf("resizes %q", f.resizes)
	}
}

func TestAppConsoleDisconnectDoesNotSignalReportedHostProcess(t *testing.T) {
	f := newFakeDocker(t)
	// Docker can retain the old exec PID after its process exits and the host reuses
	// that number. Here it reports the PID of an unrelated disposable host process.
	command := exec.Command("sleep", "60")
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() { finished <- command.Wait() }()
	t.Cleanup(func() { command.Process.Kill() })
	f.pid = command.Process.Pid
	browser, done := openTestAppConsole(t, protocol.AppConsole{AppID: consoleAppID, Task: consoleTask, Command: "/bin/ash"})
	if kind, _ := readTestFrame(t, browser); kind != protocol.ConsoleFrameData {
		t.Fatalf("frame %d", kind)
	}
	browser.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	select {
	case <-f.stream:
	case <-time.After(time.Minute):
		t.Fatal("the terminal stream stayed open")
	}
	select {
	case err := <-finished:
		t.Fatalf("disconnect signaled an unrelated host process: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if code := appConsoleFinish(context.Background(), "e1", false); code != -1 {
		t.Fatalf("running command has known exit code %d", code)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if cmd, _ := f.exec["Cmd"].([]any); len(cmd) != 1 || cmd[0] != "/bin/ash" {
		t.Fatalf("exec %v", f.exec)
	}
}

func TestAppConsoleFrameLength(t *testing.T) {
	for _, size := range []int{0, 65535, 65536, 1 << 20} {
		for _, kind := range []byte{protocol.ConsoleFrameData, protocol.ConsoleFrameError} {
			var wire bytes.Buffer
			err := writeConsoleFrame(&wire, kind, bytes.Repeat([]byte{'x'}, size))
			if size > 65535 && kind != protocol.ConsoleFrameError {
				if err == nil || wire.Len() != 0 {
					t.Fatalf("oversized data: error %v, wrote %d bytes", err, wire.Len())
				}
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			gotKind, payload, err := readConsoleFrame(&wire)
			if err != nil || gotKind != kind || len(payload) != min(size, 65535) || wire.Len() != 0 {
				t.Fatalf("size %d kind %d: got %d bytes, %d trailing, %v", size, kind, len(payload), wire.Len(), err)
			}
		}
	}
}
