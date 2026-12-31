// SPDX-License-Identifier: AGPL-3.0-only
package agent

// A terminal in one application container (protocol.AppConsole) over the console tunnel. Docker
// listens only on this host's local socket, so the agent asks its
// own Docker for a command with a terminal, once it has checked the container is that task of
// that application's stack. Containers run as root, so the terminal is root in the
// container unless a user is chosen; the Controller opens it for administrators only and audits it.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/wsock"
)

// appsDockerSocket is this host's Docker API socket. Tests replace it.
var appsDockerSocket = "/run/docker.sock"

func dialDocker(ctx context.Context) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", appsDockerSocket)
}

var dockerHTTP = &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return dialDocker(ctx) }}}

type dockerError struct {
	status  int
	message string
}

func (e *dockerError) Error() string { return e.message }

// dockerAPI sends one request to this host's Docker Engine API and decodes its JSON answer into out.
func dockerAPI(ctx context.Context, method, path string, body, out any) error {
	return dockerAPIAuth(ctx, method, path, "", body, out)
}

// dockerAPIAuth is dockerAPI with a registry sign-in for Docker to use (X-Registry-Auth), when auth is set.
func dockerAPIAuth(ctx context.Context, method, path, auth string, body, out any) error {
	var payload io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		payload = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://docker"+path, payload)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if auth != "" {
		req.Header.Set("X-Registry-Auth", auth)
	}
	resp, err := dockerHTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var e struct{ Message string }
		json.Unmarshal(raw, &e)
		return &dockerError{resp.StatusCode, e.Message}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

// appConsoleContainer finds the running container of the requested task, and only if Docker
// labels it as part of the application's stack.
func appConsoleContainer(ctx context.Context, app protocol.AppConsole) (string, error) {
	stack := protocol.Application{ID: app.AppID}.StackName()
	filters, _ := json.Marshal(map[string][]string{"label": {"com.docker.swarm.task.id=" + app.Task}})
	var list []struct {
		ID     string `json:"Id"`
		State  string
		Labels map[string]string
	}
	if err := dockerAPI(ctx, "GET", "/containers/json?all=1&filters="+url.QueryEscape(string(filters)), nil, &list); err != nil {
		return "", fmt.Errorf("this host's applications are not answering: %w", err)
	}
	for _, c := range list {
		if c.Labels["com.docker.swarm.task.id"] != app.Task || c.Labels["com.docker.stack.namespace"] != stack {
			continue
		}
		if c.State != "running" {
			return "", errors.New("the container is not running")
		}
		return c.ID, nil
	}
	return "", errors.New("that container of the application is not on this host now; refresh and choose again")
}

// startAppConsole runs the command in the container with a terminal and returns the command's ID
// and its attached terminal stream.
func startAppConsole(ctx context.Context, app protocol.AppConsole) (string, wsock.Hijacked, error) {
	container, err := appConsoleContainer(ctx, app)
	if err != nil {
		return "", wsock.Hijacked{}, err
	}
	var exec struct {
		ID string `json:"Id"`
	}
	err = dockerAPI(ctx, "POST", "/containers/"+url.PathEscape(container)+"/exec", map[string]any{
		"AttachStdin": true, "AttachStdout": true, "AttachStderr": true, "Tty": true,
		"Cmd": app.Argv(), "User": app.User, "Env": []string{"TERM=xterm-256color"},
	}, &exec)
	var refused *dockerError
	if errors.As(err, &refused) && refused.status == http.StatusConflict {
		return "", wsock.Hijacked{}, errors.New("the container is not running")
	}
	if err != nil {
		return "", wsock.Hijacked{}, fmt.Errorf("the container refused the console: %w", err)
	}
	conn, err := dialDocker(ctx)
	if err != nil {
		return "", wsock.Hijacked{}, fmt.Errorf("this host's applications are not answering: %w", err)
	}
	// Starting it upgrades the connection to the raw terminal stream.
	body := `{"Detach":false,"Tty":true}`
	request := "POST /exec/" + url.PathEscape(exec.ID) + "/start HTTP/1.1\r\nHost: docker\r\nContent-Type: application/json\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err = conn.Write([]byte(request)); err != nil {
		conn.Close()
		return "", wsock.Hijacked{}, err
	}
	r := bufio.NewReader(conn)
	resp, err := http.ReadResponse(r, nil)
	if err == nil && resp.StatusCode != http.StatusSwitchingProtocols {
		err = fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if err != nil {
		conn.Close()
		return "", wsock.Hijacked{}, fmt.Errorf("the container refused the console: %w", err)
	}
	_ = conn.SetDeadline(time.Time{})
	return exec.ID, wsock.Hijacked{R: r, Conn: conn}, nil
}

// serveAppConsole relays one container terminal over the tunnel in console frames until the
// command ends or the browser leaves, then closes the tunnel. A request for logs follows them instead.
func serveAppConsole(ctx context.Context, tunnel io.ReadWriteCloser, app protocol.AppConsole) error {
	if app.Logs != nil {
		return serveAppLogs(ctx, tunnel, app)
	}
	defer tunnel.Close()
	id, stream, err := startAppConsole(ctx, app)
	if err != nil {
		writeConsoleFrame(tunnel, protocol.ConsoleFrameError, []byte(err.Error()))
		return err
	}
	output := make(chan struct{})
	go func() {
		defer close(output)
		consoleOutput(tunnel, stream)
	}()
	input := make(chan struct{})
	go func() {
		defer close(input)
		consoleInput(tunnel, stream.Write, func(cols, rows uint16) {
			// A resize that races the command's exit fails harmlessly.
			dockerAPI(ctx, "POST", fmt.Sprintf("/exec/%s/resize?h=%d&w=%d", url.PathEscape(id), rows, cols), nil, nil)
		})
	}()
	ended := false
	select {
	case <-output:
		ended = true
	case <-input:
	}
	stream.Close()
	<-output
	// Finishing must work while the agent shuts down, so it has its own short deadline.
	finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	writeConsoleExit(tunnel, appConsoleFinish(finish, id, ended))
	tunnel.Close()
	<-input
	return nil
}

// consoleOutput sends terminal bytes and returns any tunnel write error.
func consoleOutput(tunnel io.Writer, stream io.Reader) error {
	buf := make([]byte, 32<<10)
	for {
		n, err := stream.Read(buf)
		if n > 0 {
			if writeErr := writeConsoleFrame(tunnel, protocol.ConsoleFrameData, buf[:n]); writeErr != nil {
				return writeErr
			}
		}
		if err != nil {
			return nil
		}
	}
}

// consoleInput passes keystrokes and resizes to the terminal until the tunnel ends
// or carries an invalid frame.
func consoleInput(tunnel io.Reader, write func([]byte) (int, error), resize func(cols, rows uint16)) {
	for {
		kind, payload, err := readConsoleFrame(tunnel)
		if err != nil {
			return
		}
		switch kind {
		case protocol.ConsoleFrameData:
			if _, err := write(payload); err != nil {
				return
			}
		case protocol.ConsoleFrameResize:
			if len(payload) != 4 {
				return
			}
			cols, rows := binary.BigEndian.Uint16(payload), binary.BigEndian.Uint16(payload[2:])
			if cols == 0 || rows == 0 || cols > 1000 || rows > 1000 {
				continue
			}
			resize(cols, rows)
		default:
			return
		}
	}
}

func writeConsoleExit(w io.Writer, code int32) error {
	return writeConsoleFrame(w, protocol.ConsoleFrameExit, binary.BigEndian.AppendUint32(nil, uint32(code)))
}

// appConsoleFinish returns the command's exit code, or -1 when it is not known. Docker has no
// call that ends an exec; its reported PID may already be reused, so it cannot safely be
// signaled on the host. Closing the stream does not guarantee the command stops.
// ended says the command closed its terminal itself, so its exit is worth a moment's wait.
func appConsoleFinish(ctx context.Context, id string, ended bool) int32 {
	var state struct {
		Running  bool
		ExitCode int32
	}
	for try := 0; ; try++ {
		if dockerAPI(ctx, "GET", "/exec/"+url.PathEscape(id)+"/json", nil, &state) != nil {
			return -1
		}
		if !state.Running {
			return state.ExitCode
		}
		if !ended || try == 10 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	return -1
}

func writeConsoleFrame(w io.Writer, kind byte, payload []byte) error {
	if len(payload) > 65535 {
		if kind != protocol.ConsoleFrameError {
			return errors.New("console frame is too large")
		}
		payload = payload[:65535]
	}
	frame := make([]byte, 3, 3+len(payload))
	frame[0] = kind
	binary.BigEndian.PutUint16(frame[1:], uint16(len(payload)))
	_, err := w.Write(append(frame, payload...))
	return err
}

func readConsoleFrame(r io.Reader) (byte, []byte, error) {
	var head [3]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return 0, nil, err
	}
	payload := make([]byte, binary.BigEndian.Uint16(head[1:]))
	_, err := io.ReadFull(r, payload)
	return head[0], payload, err
}
