// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// ConsoleRequest asks the enrolled host to connect a local console to the
// Controller: a VM's RFB socket, a host terminal when Terminal is set, an
// application terminal or log stream when App is set, or legacy host RFB when
// none of those targets is set. These targets are mutually exclusive. It is
// delivered once through the report response and is not a durable operation: the
// token is a single-use pairing secret that expires within a minute, and the host
// must reconnect only over its enrolled mTLS identity.
type ConsoleRequest struct {
	Token    string      `json:"token"`
	VMID     string      `json:"vm_id,omitempty"`
	Terminal bool        `json:"terminal,omitempty"`
	App      *AppConsole `json:"app,omitempty"`
}

// AppConsole names one running copy of an application, by its Swarm task, and what
// to run in it. The host refuses a container that is not that task of that
// application's stack.
type AppConsole struct {
	AppID string `json:"app_id"`
	Task  string `json:"task"`
	// Command is empty for a shell (/bin/bash when the container has it, else
	// /bin/sh), or a program and its arguments separated by spaces, run without a shell.
	Command string `json:"command,omitempty"`
	// User is the container's default when empty, else a name or ID, optionally :group.
	User string `json:"user,omitempty"`
	// Logs, in place of a terminal, follows the application's logs on the cluster master;
	// Task, Command and User are then empty.
	Logs *AppLogFollow `json:"logs,omitempty"`
}

// AppLogFollow follows an application's logs: the newest Lines lines (none when 0) from Since on,
// of one service or all, then each new line as it comes. The host sends them in ConsoleFrameData
// frames, ConsoleFrameExit when the logs end and ConsoleFrameError when they cannot be read, and
// ignores what the browser sends.
type AppLogFollow struct {
	Service string    `json:"service,omitempty"`
	Since   time.Time `json:"since,omitzero"`
	Lines   int       `json:"lines,omitempty"`
}

// Host and application terminals carry frames because the
// relay does not keep WebSocket message boundaries: one type byte, a big-endian
// uint16 payload length, then the payload.
const (
	ConsoleFrameData   = 0 // terminal bytes, either way
	ConsoleFrameResize = 1 // browser to host: uint16 columns, uint16 rows
	ConsoleFrameExit   = 2 // host to browser: int32 exit code, -1 when unknown; the host then closes
	ConsoleFrameError  = 3 // host to browser: why the terminal could not open; the host then closes
)

var (
	appTaskID      = regexp.MustCompile(`^[a-z0-9]{1,64}$`)
	appConsoleUser = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,31})?$`)
)

// Valid checks an application console request before anything acts on it.
func (a AppConsole) Valid() error {
	if !appUUID.MatchString(a.AppID) {
		return errors.New("invalid application ID")
	}
	if a.Logs != nil {
		if a.Task != "" || a.Command != "" || a.User != "" {
			return errors.New("following logs opens no terminal")
		}
		if a.Logs.Service != "" && !validAppService(a.Logs.Service) {
			return errors.New("invalid service name")
		}
		if a.Logs.Lines < 0 || a.Logs.Lines > AppLogLinesLimit {
			return fmt.Errorf("log lines must be 0 to %d", AppLogLinesLimit)
		}
		return nil
	}
	if !appTaskID.MatchString(a.Task) {
		return errors.New("choose a container")
	}
	if len(a.Command) > 256 {
		return errors.New("the command is longer than 256 characters")
	}
	for _, r := range a.Command {
		if r < 0x20 || r > 0x7e {
			return errors.New("the command may hold only printable ASCII characters")
		}
	}
	if a.Command != "" && len(a.Argv()) == 0 {
		return errors.New("the command is empty")
	}
	if a.User != "" && !appConsoleUser.MatchString(a.User) {
		return errors.New("the user must be a name or number, optionally followed by :group")
	}
	return nil
}

// Argv is the program and arguments to run in the container.
func (a AppConsole) Argv() []string {
	if a.Command == "" {
		return []string{"/bin/sh", "-c", "if [ -x /bin/bash ]; then exec /bin/bash; fi; exec /bin/sh"}
	}
	return strings.Fields(a.Command)
}
