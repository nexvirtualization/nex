// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const (
	hostTerminalDrainTimeout = time.Second
	hostTerminalIOTimeout    = 5 * time.Second
)

func setTunnelWriteDeadline(tunnel io.ReadWriteCloser, deadline time.Time) {
	if d, ok := tunnel.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = d.SetWriteDeadline(deadline)
	}
}

// serveHostTerminal runs the login shell for one paired console tunnel.
func serveHostTerminal(ctx context.Context, tunnel io.ReadWriteCloser) error {
	cmd := exec.CommandContext(ctx, "/bin/bash", "-l")
	cmd.Env = append(os.Environ(), "TERM=xterm-256color")
	pty, err := vmhost.StartConsolePTY(cmd)
	if err != nil {
		err = fmt.Errorf("start host terminal: %w", err)
		writeConsoleFrame(tunnel, protocol.ConsoleFrameError, []byte(err.Error()))
		return err
	}

	waited := make(chan struct{})
	go func() {
		defer close(waited)
		_ = cmd.Wait()
		// Drain final output even if a descendant has kept the slave open.
		_ = pty.SetReadDeadline(time.Now().Add(hostTerminalDrainTimeout))
		setTunnelWriteDeadline(tunnel, time.Now().Add(hostTerminalIOTimeout))
	}()
	output := make(chan struct{})
	var outputErr error
	go func() {
		defer close(output)
		outputErr = consoleOutput(tunnel, pty)
	}()
	input := make(chan struct{})
	go func() {
		defer close(input)
		consoleInput(tunnel, func(data []byte) (int, error) {
			// A stalled foreground program must not keep us from noticing disconnects.
			_ = pty.SetWriteDeadline(time.Now().Add(hostTerminalIOTimeout))
			return pty.Write(data)
		}, func(cols, rows uint16) {
			_ = vmhost.ResizeConsolePTY(pty, cols, rows)
		})
	}()
	defer func() {
		tunnel.Close()
		pty.Close()
		_ = cmd.Process.Kill()
		<-input
		<-output
		<-waited
	}()

	select {
	case <-ctx.Done():
	case <-input:
	case <-output:
		if outputErr != nil {
			return nil
		}
		code := int32(-1)
		select {
		case <-waited:
			code = int32(cmd.ProcessState.ExitCode())
		case <-ctx.Done():
			return nil
		case <-input:
			return nil
		case <-time.After(hostTerminalDrainTimeout):
		}
		setTunnelWriteDeadline(tunnel, time.Now().Add(hostTerminalIOTimeout))
		writeConsoleExit(tunnel, code)
	}
	return nil
}
