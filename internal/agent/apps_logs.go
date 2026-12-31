// SPDX-License-Identifier: AGPL-3.0-only
package agent

// An application's logs, read on the cluster master from the swarm: once for the apps-logs request,
// or followed over the console tunnel (protocol.AppLogFollow) until the logs end or the browser leaves.

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
)

// appsLogCommand prepares a docker command whose output is read as it runs. Tests replace it.
var appsLogCommand = func(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root"}
	cmd.WaitDelay = 5 * time.Second
	return cmd
}

// appsLogServices lists the swarm services whose logs are read: all of the application's, or only
// the one its package calls service.
func appsLogServices(ctx context.Context, appID, service string) ([]string, error) {
	stack := protocol.Application{ID: appID}.StackName()
	out, err := appsDocker(ctx, nil, "stack", "services", "--format", "{{.Name}}", stack)
	if err != nil {
		return nil, err
	}
	services := strings.Fields(string(out))
	if service == "" {
		return services, nil
	}
	for _, name := range services {
		if appspec.PackageServiceName(stack, strings.TrimPrefix(name, stack+"_")) == service {
			return []string{name}, nil
		}
	}
	return nil, fmt.Errorf("the application runs no service named %s now", service)
}

// appsLogArgs reads one swarm service's newest lines, from since on when it is set.
func appsLogArgs(service string, lines int, since time.Time, follow bool) []string {
	args := []string{"service", "logs", "--tail", strconv.Itoa(lines), "--timestamps", "--no-task-ids"}
	if !since.IsZero() {
		args = append(args, "--since", since.UTC().Format(time.RFC3339Nano))
	}
	if follow {
		args = append(args, "--follow")
	}
	return append(args, service)
}

// serveAppLogs follows the application's logs in console frames, one docker reader per service,
// and stops every reader and closes the tunnel when the browser leaves.
func serveAppLogs(ctx context.Context, tunnel io.ReadWriteCloser, app protocol.AppConsole) error {
	defer tunnel.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The browser sends nothing the logs need; its leaving ends them.
	go func() {
		io.Copy(io.Discard, tunnel)
		cancel()
	}()
	follow := *app.Logs
	var services []string
	err := errors.New("logs are not available while the applications control is not")
	if appsPrevious().Orchestration {
		services, err = appsLogServices(ctx, app.AppID, follow.Service)
	}
	if err == nil && len(services) == 0 {
		err = errors.New("the application runs no services now")
	}
	if err != nil {
		writeConsoleFrame(tunnel, protocol.ConsoleFrameError, []byte(err.Error()))
		return err
	}
	lines := follow.Lines / len(services)
	if follow.Lines > 0 {
		lines = max(lines, 1)
	}
	var mu sync.Mutex
	send := func(b []byte) error {
		mu.Lock()
		defer mu.Unlock()
		return writeConsoleFrame(tunnel, protocol.ConsoleFrameData, b)
	}
	var readers sync.WaitGroup
	var failed atomic.Int32
	for _, svc := range services {
		readers.Add(1)
		go func() {
			defer readers.Done()
			if err := appsFollowService(ctx, appsLogArgs(svc, lines, follow.Since, true), send); err != nil && ctx.Err() == nil {
				failed.Add(1)
				send([]byte(svc + ": " + err.Error() + "\n"))
			}
		}()
	}
	readers.Wait()
	switch {
	case ctx.Err() != nil:
	case int(failed.Load()) == len(services):
		// Not a clean end: no reader could follow its service, for example one removed meanwhile.
		writeConsoleFrame(tunnel, protocol.ConsoleFrameError, []byte("The logs could not be followed; the application's services may have changed."))
	default:
		writeConsoleFrame(tunnel, protocol.ConsoleFrameExit, binary.BigEndian.AppendUint32(nil, 0))
	}
	return nil
}

// appsFollowService passes one docker reader's output to send a line at a time; a line longer than
// the frame buffer goes in pieces. Docker writes what a container prints on stderr to its own stderr,
// so both are the log. The context or a failed send stops the reader.
func appsFollowService(ctx context.Context, args []string, send func([]byte) error) error {
	cmd := appsLogCommand(ctx, args...)
	out, in, err := os.Pipe()
	if err != nil {
		return err
	}
	defer out.Close()
	cmd.Stdout, cmd.Stderr = in, in
	err = cmd.Start()
	in.Close()
	if err != nil {
		return err
	}
	r := bufio.NewReaderSize(out, 32<<10)
	for {
		line, err := r.ReadSlice('\n')
		if len(line) > 0 {
			if sendErr := send(line); sendErr != nil {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				return sendErr
			}
		}
		if err != nil && err != bufio.ErrBufferFull {
			break
		}
	}
	return cmd.Wait()
}
