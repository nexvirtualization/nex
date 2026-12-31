// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
)

// fakeAppLogs lists a stack with a current and an older service name, and replaces each docker log
// reader with a shell that prints its arguments and then, for script, does what it says.
func fakeAppLogs(t *testing.T, orchestration bool, script string) (*sync.Mutex, *[]*exec.Cmd) {
	t.Helper()
	stack := protocol.Application{ID: consoleAppID}.StackName()
	oldSeen, oldDocker, oldCommand := appsPrevious(), appsDocker, appsLogCommand
	appsSeenMu.Lock()
	appsSeen = appsObservation{Orchestration: orchestration}
	appsSeenMu.Unlock()
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		if slices.Equal(args, []string{"stack", "services", "--format", "{{.Name}}", stack}) {
			return []byte(stack + "_" + appspec.RenderedServiceName(consoleAppID, "web") + "\n" + stack + "_db\n"), nil
		}
		return nil, errors.New("unexpected docker command")
	}
	var mu sync.Mutex
	var started []*exec.Cmd
	appsLogCommand = func(ctx context.Context, args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, "sh", append([]string{"-c", `echo "$*"; ` + script, "sh"}, args...)...)
		mu.Lock()
		started = append(started, cmd)
		mu.Unlock()
		return cmd
	}
	t.Cleanup(func() {
		appsSeenMu.Lock()
		appsSeen = oldSeen
		appsSeenMu.Unlock()
		appsDocker, appsLogCommand = oldDocker, oldCommand
	})
	return &mu, &started
}

func TestAppLogFollowStreamsTheChosenServiceUntilTheBrowserLeaves(t *testing.T) {
	mu, started := fakeAppLogs(t, true, "exec sleep 60")
	since := time.Date(2026, 11, 17, 8, 0, 0, 0, time.UTC)
	browser, done := openTestAppConsole(t, protocol.AppConsole{AppID: consoleAppID, Logs: &protocol.AppLogFollow{Service: "web", Since: since, Lines: 100}})
	stack := protocol.Application{ID: consoleAppID}.StackName()
	want := "service logs --tail 100 --timestamps --no-task-ids --since 2026-11-17T08:00:00Z --follow " + stack + "_" + appspec.RenderedServiceName(consoleAppID, "web") + "\n"
	if kind, text := readTestFrame(t, browser); kind != protocol.ConsoleFrameData || text != want {
		t.Fatalf("frame %d %q, want %q", kind, text, want)
	}
	browser.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the log reader outlived the browser")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(*started) != 1 || (*started)[0].ProcessState == nil {
		t.Fatalf("readers %d, the follower was not stopped", len(*started))
	}
}

func TestAppLogFollowReadsEveryServiceAndEndsWithTheLogs(t *testing.T) {
	// Each reader ends by itself; the older service fails, as a removed service's reader does. What a
	// container prints on stderr, docker prints on its own stderr.
	fakeAppLogs(t, true, `case "$*" in *_db) echo "no such service" >&2; exit 1;; *) echo "from stderr" >&2;; esac`)
	browser, done := openTestAppConsole(t, protocol.AppConsole{AppID: consoleAppID, Logs: &protocol.AppLogFollow{Lines: 10}})
	stack := protocol.Application{ID: consoleAppID}.StackName()
	var data []string
	for {
		kind, text := readTestFrame(t, browser)
		if kind == protocol.ConsoleFrameExit {
			if text != string(binary.BigEndian.AppendUint32(nil, 0)) {
				t.Fatalf("exit %q", text)
			}
			break
		}
		if kind != protocol.ConsoleFrameData {
			t.Fatalf("frame %d %q", kind, text)
		}
		data = append(data, text)
	}
	slices.Sort(data)
	want := []string{
		"service logs --tail 5 --timestamps --no-task-ids --follow " + stack + "_" + appspec.RenderedServiceName(consoleAppID, "web") + "\n",
		"service logs --tail 5 --timestamps --no-task-ids --follow " + stack + "_db\n",
		"from stderr\n",
		"no such service\n",
		stack + "_db: exit status 1\n",
	}
	slices.Sort(want)
	if !slices.Equal(data, want) {
		t.Fatalf("frames %q, want %q", data, want)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestAppLogFollowRefusesWhatItCannotRead(t *testing.T) {
	for _, c := range []struct {
		orchestration bool
		service       string
		refusal       string
	}{
		{false, "", "applications control is not"},
		{true, "cache", "no service named cache"},
	} {
		_, started := fakeAppLogs(t, c.orchestration, "")
		browser, done := openTestAppConsole(t, protocol.AppConsole{AppID: consoleAppID, Logs: &protocol.AppLogFollow{Service: c.service}})
		if kind, text := readTestFrame(t, browser); kind != protocol.ConsoleFrameError || !strings.Contains(text, c.refusal) {
			t.Fatalf("%+v: frame %d %q", c, kind, text)
		}
		if err := <-done; err == nil {
			t.Fatalf("%+v: no error", c)
		}
		if len(*started) != 0 {
			t.Fatalf("%+v: a reader started", c)
		}
	}
}

func TestAppLogArgsForOneRead(t *testing.T) {
	got := appsLogArgs("nex-x_nex-x_web", 50, time.Time{}, false)
	if want := []string{"service", "logs", "--tail", "50", "--timestamps", "--no-task-ids", "nex-x_nex-x_web"}; !slices.Equal(got, want) {
		t.Fatalf("args %q", got)
	}
	got = appsLogArgs("s", 1, time.Date(2026, 11, 17, 8, 0, 0, 5, time.FixedZone("x", 3600)), false)
	if !slices.Contains(got, "2026-11-17T07:00:00.000000005Z") {
		t.Fatalf("since %q", got)
	}
}

func TestAppLogsReadsTheChosenServiceSince(t *testing.T) {
	fakeAppLogs(t, true, `echo "startup failure" >&2`)
	stack := protocol.Application{ID: consoleAppID}.StackName()
	web := stack + "_" + appspec.RenderedServiceName(consoleAppID, "web")
	since := time.Date(2026, 11, 17, 8, 0, 0, 0, time.UTC)
	a := protocol.ClusterApps{Applications: []protocol.Application{{ID: consoleAppID}}}
	out, err := appsLogs(context.Background(), nil, a, protocol.AppsQuery{ApplicationID: consoleAppID, Lines: 20, Service: "web", Since: since})
	want := strings.Join(appsLogArgs(web, 20, since, false), " ") + "\nstartup failure\n"
	if err != nil || out != want {
		t.Fatalf("logs %q, %v, want %q", out, err, want)
	}
	if _, err := appsLogs(context.Background(), nil, a, protocol.AppsQuery{ApplicationID: consoleAppID, Lines: 20, Service: "cache"}); err == nil {
		t.Fatal("a service the application does not run was read")
	}
}

func TestAppLogsKeepsOutputWhenDockerFails(t *testing.T) {
	fakeAppLogs(t, true, `echo "partial output"; echo "service changed" >&2; exit 1`)
	a := protocol.ClusterApps{Applications: []protocol.Application{{ID: consoleAppID}}}
	out, err := appsLogs(context.Background(), nil, a, protocol.AppsQuery{ApplicationID: consoleAppID, Lines: 20, Service: "web"})
	if err != nil || !strings.Contains(out, "partial output\nservice changed\n") || !strings.Contains(out, "exit status 1") {
		t.Fatalf("logs %q, %v", out, err)
	}
}

func TestAppLogsCapsEncodedSnapshotAcrossServices(t *testing.T) {
	fakeAppLogs(t, true, `awk 'BEGIN { for (i = 0; i < 40; i++) { for (j = 0; j < 700; j++) printf "<"; print "" } }'`)
	a := protocol.ClusterApps{Applications: []protocol.Application{{ID: consoleAppID}}}
	out, err := appsLogs(context.Background(), nil, a, protocol.AppsQuery{ApplicationID: consoleAppID, Lines: 100})
	if err != nil || strings.Count(out, "service logs --tail") != 2 || !strings.HasSuffix(out, "\nLog output truncated.\n") {
		t.Fatalf("snapshot did not truncate while reading the second service: %d bytes, %v", len(out), err)
	}
	encoded, err := json.Marshal(out)
	if err != nil || len(encoded) > 256<<10 {
		t.Fatalf("encoded snapshot: %d bytes, %v", len(encoded), err)
	}
}

// When no reader can follow its service, the stream ends with an error, not as a clean end.
func TestAppLogFollowEndsWithAnErrorWhenEveryReaderFails(t *testing.T) {
	fakeAppLogs(t, true, `echo "no such service" >&2; exit 1`)
	browser, done := openTestAppConsole(t, protocol.AppConsole{AppID: consoleAppID, Logs: &protocol.AppLogFollow{Lines: 10}})
	for {
		kind, text := readTestFrame(t, browser)
		if kind == protocol.ConsoleFrameExit {
			t.Fatal("a clean end although every reader failed")
		}
		if kind == protocol.ConsoleFrameError {
			if !strings.Contains(text, "could not be followed") {
				t.Fatalf("error %q", text)
			}
			break
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
