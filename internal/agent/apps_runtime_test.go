// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/appruntime"
	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestAppRuntimeMetadataFailureNeverDelegates(t *testing.T) {
	prepare, command := appRuntimePrepare, appRuntimeCommand
	defer func() { appRuntimePrepare = prepare; appRuntimeCommand = command }()
	failure := errors.New("untrusted Docker metadata")
	appRuntimePrepare = func(string, string) (*appruntime.Grant, error) { return nil, failure }
	appRuntimeCommand = func(context.Context, []string, io.Reader, io.Writer, io.Writer) error {
		t.Fatal("metadata failure delegated to runc")
		return nil
	}
	args := []string{"create", "--bundle", t.TempDir(), strings.Repeat("a", 64)}
	if err := RunAppRuntime(context.Background(), t.TempDir(), args, nil, io.Discard, io.Discard); !errors.Is(err, failure) {
		t.Fatal(err)
	}
}

func TestAppRuntimeDeleteBeforeHardwareStateExists(t *testing.T) {
	command := appRuntimeCommand
	defer func() { appRuntimeCommand = command }()
	args := []string{"--root", "/run/example", "delete", "--force", strings.Repeat("a", 64)}
	called := false
	appRuntimeCommand = func(_ context.Context, got []string, _ io.Reader, _, _ io.Writer) error {
		called = true
		if !reflect.DeepEqual(got, args) {
			t.Fatal(got)
		}
		return nil
	}
	if err := RunAppRuntime(context.Background(), filepath.Join(t.TempDir(), "new-core"), args, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("ordinary deletion did not reach runc")
	}
}

func TestAppRuntimeNativeDenialLog(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("native runtime log paths require root ownership")
	}
	base, err := os.MkdirTemp("/run", "nex-runtime-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(base)
	prepare, command := appRuntimePrepare, appRuntimeCommand
	defer func() { appRuntimePrepare = prepare; appRuntimeCommand = command }()
	denial := errors.New("hardware grant requires a Docker-managed Swarm task")
	appRuntimePrepare = func(string, string) (*appruntime.Grant, error) { return nil, denial }
	appRuntimeCommand = func(context.Context, []string, io.Reader, io.Writer, io.Writer) error {
		t.Fatal("denial delegated")
		return nil
	}
	for _, equals := range []bool{false, true} {
		path := filepath.Join(base, "log.json")
		os.Remove(path)
		args := []string{"--log", path, "--log-format", "json"}
		if equals {
			args = []string{"--log=" + path, "--log-format=json"}
		}
		args = append(args, "create", strings.Repeat("a", 64))
		if err := RunAppRuntime(context.Background(), base, args, nil, io.Discard, io.Discard); !errors.Is(err, denial) {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var entry struct {
			Time       time.Time
			Level, Msg string
		}
		if err := json.Unmarshal(data, &entry); err != nil {
			t.Fatal(err)
		}
		if entry.Time.IsZero() || entry.Level != "error" || entry.Msg != denial.Error() {
			t.Fatalf("native log: %s", data)
		}
		// Existing records survive a second refusal, including parser errors.
		args[len(args)-1] = "invalid-id"
		if err := RunAppRuntime(context.Background(), base, args, nil, io.Discard, io.Discard); err == nil {
			t.Fatal("invalid ID accepted")
		}
		data, _ = os.ReadFile(path)
		if bytes.Count(data, []byte("\n")) != 2 {
			t.Fatalf("log was not appended: %s", data)
		}
	}
	// Debian runc already writes its own exit error; never replace its diagnosis.
	path := filepath.Join(base, "delegated.json")
	appRuntimePrepare = func(string, string) (*appruntime.Grant, error) { return nil, nil }
	exit := &exec.ExitError{}
	appRuntimeCommand = func(context.Context, []string, io.Reader, io.Writer, io.Writer) error { return exit }
	if err := RunAppRuntime(context.Background(), base, []string{"--log", path, "--log-format=json", "create", strings.Repeat("a", 64)}, nil, io.Discard, io.Discard); err != exit {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("duplicated delegated runtime log", err)
	}
	appRuntimePrepare = func(string, string) (*appruntime.Grant, error) { return nil, denial }
	target := filepath.Join(base, "target")
	os.WriteFile(target, []byte("preserve"), 0600)
	for _, kind := range []string{"symlink", "hardlink", "fifo", "writable", "parent-symlink"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(base, kind)
			switch kind {
			case "symlink":
				err = os.Symlink(target, path)
			case "hardlink":
				err = os.Link(target, path)
			case "fifo":
				err = syscall.Mkfifo(path, 0600)
			case "writable":
				err = os.WriteFile(path, []byte("preserve"), 0666)
				if err == nil {
					err = os.Chmod(path, 0666)
				}
			case "parent-symlink":
				err = os.Symlink(base, path)
				path = filepath.Join(path, "target")
			}
			if err != nil {
				t.Fatal(err)
			}
			got := RunAppRuntime(context.Background(), base, []string{"--log", path, "--log-format=json", "create", strings.Repeat("a", 64)}, nil, io.Discard, io.Discard)
			if !errors.Is(got, denial) {
				t.Fatal("lost denial", got)
			}
			data, _ := os.ReadFile(target)
			if string(data) != "preserve" {
				t.Fatalf("unsafe log modified target: %s", data)
			}
			if kind == "writable" {
				data, _ = os.ReadFile(path)
				if string(data) != "preserve" {
					t.Fatal("writable log changed")
				}
			}
		})
	}
}

// An extra host name cannot hide another application's connection name on the application network.
func TestAppsExtraHostNameIsNotAnotherApplicationsName(t *testing.T) {
	others := []protocol.Application{{ID: "photos", Settings: protocol.AppSettings{Name: "Photo Library"}}, {ID: "renamed", Settings: protocol.AppSettings{Name: "Wiki"}, PreviousDNSName: "notes-old"}}
	for name, want := range map[string]bool{"photo-library": true, "Photo-Library": true, "notes-old": true, "nas.example.com": false, "notes": false} {
		app := protocol.Application{ID: "notes", Settings: protocol.AppSettings{Name: "Notes",
			Advanced: protocol.AppAdvanced{ExtraHosts: []protocol.AppExtraHost{{Service: "web", Name: name, Address: "192.0.2.9"}}}}}
		problems := appsConnectionNameProblems(app, append(others, app))
		if got := len(problems) == 1 && strings.Contains(problems[0], "Extra host name "+name+" is another application's name"); got != want || !want && len(problems) != 0 {
			t.Errorf("%s: %v", name, problems)
		}
	}
}

// The name check runs both ways: an application cannot take a name another one resolves elsewhere.
func TestAppsNameIsNotAnotherApplicationsExtraHostName(t *testing.T) {
	others := []protocol.Application{{ID: "photos", Settings: protocol.AppSettings{Name: "Photos",
		Advanced: protocol.AppAdvanced{ExtraHosts: []protocol.AppExtraHost{{Service: "web", Name: "Team-Notes", Address: "192.0.2.9"}}}}}}
	for name, want := range map[string]bool{"Team notes": true, "team-notes": true, "Notes": false} {
		app := protocol.Application{ID: "notes", Settings: protocol.AppSettings{Name: name}}
		problems := appsConnectionNameProblems(app, append(others, app))
		if got := len(problems) == 1 && strings.Contains(problems[0], "as an extra host name"); got != want || !want && len(problems) != 0 {
			t.Errorf("%s: %v", name, problems)
		}
	}
	// An application's own extra host names do not refuse its name.
	own := others[0]
	own.Settings.Name = "Team notes"
	if problems := appsConnectionNameProblems(own, others); len(problems) != 0 {
		t.Errorf("own extra host name refused: %v", problems)
	}
}
