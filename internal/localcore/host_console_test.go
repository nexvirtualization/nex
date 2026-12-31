// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/nexupdate"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// callRootSocket sends one JSON request the way the root-only socket delivers it: no TLS,
// no session, and the context marker only that listener sets.
func callRootSocket(s *Service, method, target string, in any) *httptest.ResponseRecorder {
	b, _ := json.Marshal(in)
	r := httptest.NewRequest(method, target, bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	r = r.WithContext(context.WithValue(r.Context(), rootSocketKey{}, true))
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

// fakeVirsh lists one running VM, which is all the power routes read.
func fakeVirsh(t *testing.T, state string) {
	t.Helper()
	bin := t.TempDir()
	script := "#!/bin/sh\ncase \"$3\" in list) echo 11111111-1111-4111-8111-111111111111;; domname) echo guest;; domstate) echo " + state + ";; *) exit 1;; esac\n"
	if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestHostReportsConsoleStatus(t *testing.T) {
	s, _ := testService(t)
	s.cfg.ListenAddr = "192.0.2.10:9443"
	if w := callLocal(s, "GET", "/api/local/v1/host", nil, "", "", ""); w.Code != 401 {
		t.Fatalf("host without a session = %d", w.Code)
	}
	cookie, _ := loginLocal(t, s)
	host := hostLocal(t, s, cookie)
	for _, key := range []string{"version", "uptime_seconds", "cpu_model", "cpu_count", "memory_total_bytes", "memory_available_bytes", "disk", "management", "web_url", "controller_status", "checks", "hostname", "preflight"} {
		if _, ok := host[key]; !ok {
			t.Errorf("host status lacks %q: %v", key, host)
		}
	}
	if got := host["web_url"]; got != "https://192.0.2.10:9443" {
		t.Errorf("web_url = %v", got)
	}
	if got := host["controller_status"].(map[string]any)["state"]; got != "not_enrolled" {
		t.Errorf("controller state = %v", got)
	}
	if _, ok := host["checks"].([]any); !ok {
		t.Errorf("checks must be a list: %v", host["checks"])
	}
}

// A partition reports the size of its whole disk; a disk or volume that is no partition, nothing.
func TestDriveBytesReadsTheDiskAPartitionIsOn(t *testing.T) {
	sys := t.TempDir()
	part := filepath.Join(sys, "devices", "sda", "sda3")
	lvm := filepath.Join(sys, "devices", "dm-0")
	for _, d := range []string{part, lvm, filepath.Join(sys, "dev")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(sys, "devices", "sda", "size"), []byte("1953525168\n"), 0o644)
	os.WriteFile(filepath.Join(part, "partition"), []byte("3\n"), 0o644)
	os.WriteFile(filepath.Join(part, "size"), []byte("1900000000\n"), 0o644)
	os.WriteFile(filepath.Join(lvm, "size"), []byte("100\n"), 0o644)
	os.Symlink("../devices/sda/sda3", filepath.Join(sys, "dev", "8:3"))
	os.Symlink("../devices/dm-0", filepath.Join(sys, "dev", "253:0"))
	if got := driveBytes(filepath.Join(sys, "dev", "8:3")); got != 1953525168*512 {
		t.Errorf("partition: %d, want the whole disk", got)
	}
	if got := driveBytes(filepath.Join(sys, "dev", "253:0")); got != 0 {
		t.Errorf("volume that is no partition: %d, want 0", got)
	}
}

func TestWebURLFollowsListenAddress(t *testing.T) {
	s, _ := testService(t)
	for listen, want := range map[string]string{
		"":                 "",
		":9443":            "https://192.0.2.10:9443",
		"0.0.0.0:443":      "https://192.0.2.10",
		"198.51.100.4:443": "https://198.51.100.4",
	} {
		s.cfg.ListenAddr = listen
		if got := s.webURL("192.0.2.10/24"); got != want {
			t.Errorf("webURL(%q) = %q, want %q", listen, got, want)
		}
	}
}

func TestVMListMarksClusterManaged(t *testing.T) {
	fakeVirsh(t, "running")
	s, _ := testService(t)
	cookie, _ := loginLocal(t, s)
	w := callLocal(s, "GET", "/api/local/v1/vms", nil, cookie, "", "")
	var rows []map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &rows) != nil || len(rows) != 1 {
		t.Fatalf("vms = %d %s", w.Code, w.Body)
	}
	if managed, ok := rows[0]["cluster_managed"]; !ok || managed != false || rows[0]["state"] != "running" {
		t.Fatalf("row = %v", rows[0])
	}
}

func TestClusterVMPowerJournalsVMPower(t *testing.T) {
	lab := newClusterCommandLab(t, "host-1")
	path := "/api/local/v1/cluster/vms/vm-aaaa-0001/power"
	lab.call("POST", path, map[string]string{"request_id": "power-1", "action": "suspend"}, 400)
	lab.call("POST", path, map[string]string{"request_id": "bad id!", "action": "start"}, 400)
	lab.call("POST", "/api/local/v1/cluster/vms/bad%20id/power", map[string]string{"request_id": "power-1", "action": "start"}, 400)
	if len(lab.sent) != 0 {
		t.Fatalf("refused requests were journaled: %+v", lab.sent)
	}
	for _, action := range []string{"start", "shutdown", "reboot", "force-stop", "force-reboot"} {
		id := "power-" + action
		body := map[string]string{"request_id": id, "action": action}
		lab.call("POST", path, body, 202)
		lab.call("POST", path, body, 200)
		want := protocol.Command{OperationID: id, Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: "vm-aaaa-0001", ClusterID: "cluster-1", HostID: "host-1", Action: action}}
		if got := lab.sent[len(lab.sent)-2]; !reflect.DeepEqual(got, want) {
			t.Fatalf("%s command = %+v, want %+v", action, got, want)
		}
	}
	lab.call("POST", path, map[string]string{"request_id": "power-start", "action": "shutdown"}, 409)
	var op struct{ OperationID, Kind, Status string }
	if err := json.Unmarshal(lab.call("GET", "/api/local/v1/cluster/operations/power-start", nil, 200).Body.Bytes(), &op); err != nil || op.Kind != "vm-power" {
		t.Fatalf("operation = %+v %v", op, err)
	}
}

func TestClusterVMPowerNeedsEnrollment(t *testing.T) {
	s, _ := testService(t)
	cookie, csrf := loginLocal(t, s)
	w := callLocal(s, "POST", "/api/local/v1/cluster/vms/vm-aaaa-0001/power", map[string]string{"request_id": "power-1", "action": "start"}, cookie, csrf, "https://core.test")
	if w.Code != 409 {
		t.Fatalf("power before enrollment = %d %s", w.Code, w.Body)
	}
}

func TestUpdateActivateIsBoundToTheConfirmedStage(t *testing.T) {
	tree := signedRelease(t, "2026.10.2", 2)
	platform := &flowPlatform{}
	dir := t.TempDir()
	eng := nexupdate.NewEngine(nexupdate.Config{
		Dir: filepath.Join(dir, "image"), TrustDir: filepath.Join(dir, "update"), PinnedTrust: tree.pinned, Root: t.TempDir(),
		Platform: platform, Settings: func() (string, string) { return "https://updates.example.test", "stable" },
		Source: func(string) nexupdate.Source { return nexupdate.DirSource{Root: tree.dir} },
	})
	cfg := Config{DataDir: filepath.Join(dir, "state"), AgentStateDir: filepath.Join(dir, "agent"), Authenticate: testRootAuth,
		Engine: vmhost.Config{StateDir: filepath.Join(dir, "vmstate"), StorageDir: filepath.Join(dir, "storage"), Bridge: "br0"}, ImageUpdate: eng}
	s, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	cookie, csrf := loginLocal(t, s)
	activate := func(body map[string]any) *httptest.ResponseRecorder {
		return callLocal(s, "POST", "/api/local/v1/updates/activate", body, cookie, csrf, "https://core.test")
	}
	if w := activate(map[string]any{"request_id": "activate-0001", "expected_sequence": "two"}); w.Code != 400 {
		t.Fatalf("non-numeric expected_sequence = %d %s", w.Code, w.Body)
	}
	if w := activate(map[string]any{"request_id": "activate-0001", "expected_sequence": -1}); w.Code != 400 {
		t.Fatalf("negative expected_sequence = %d %s", w.Code, w.Body)
	}
	if code, body := post(s, "/api/local/v1/updates/check", map[string]any{}, cookie, csrf); code != 200 {
		t.Fatalf("check: %d %v", code, body)
	}
	if code, body := post(s, "/api/local/v1/updates/apply", map[string]any{"request_id": "req-apply-0001", "activate": "stage_only"}, cookie, csrf); code != 202 {
		t.Fatalf("apply: %d %v", code, body)
	}
	var st nexupdate.ImageStatus
	for deadline := time.Now().Add(time.Minute); st.Phase != "staged" || st.Running; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the release was never staged: %+v", st)
		}
		st = nexupdate.ImageStatus{}
		json.Unmarshal(callLocal(s, "GET", "/api/local/v1/updates", nil, cookie, csrf, "https://core.test").Body.Bytes(), &st)
	}

	// The operator confirmed sequence 7; the staged release is sequence 2.
	w := activate(map[string]any{"request_id": "activate-0002", "expected_sequence": 7})
	var refused struct{ Code string }
	if w.Code != 409 || json.Unmarshal(w.Body.Bytes(), &refused) != nil || refused.Code != "stage_changed" {
		t.Fatalf("a stale confirmation = %d %s, want 409 stage_changed", w.Code, w.Body)
	}
	if len(platform.armed) != 0 {
		t.Fatalf("a stale confirmation armed the next boot: %v", platform.armed)
	}
}

func TestHostPowerRefusesRunningVMsAndReplays(t *testing.T) {
	fakeVirsh(t, "running")
	s, _ := testService(t)
	calls := make(chan string, 4)
	s.cfg.HostPower = func(_ context.Context, action string) error {
		calls <- action
		return nil
	}
	cookie, csrf := loginLocal(t, s)
	call := func(body map[string]any) *httptest.ResponseRecorder {
		return callLocal(s, "POST", "/api/local/v1/host/power", body, cookie, csrf, "https://core.test")
	}
	if w := callLocal(s, "POST", "/api/local/v1/host/power", map[string]any{}, "", "", "https://core.test"); w.Code != 401 {
		t.Fatalf("unauthenticated power = %d", w.Code)
	}
	for _, bad := range []map[string]any{
		{"request_id": "power-0001", "action": "halt", "running_vms": "refuse"},
		{"request_id": "power-0001", "action": "reboot", "running_vms": "maybe"},
		{"request_id": "bad id!", "action": "reboot", "running_vms": "refuse"},
		{"request_id": "power-0001", "action": "reboot"},
	} {
		if w := call(bad); w.Code != 400 {
			t.Fatalf("%v = %d %s", bad, w.Code, w.Body)
		}
	}
	w := call(map[string]any{"request_id": "power-0001", "action": "reboot", "running_vms": "refuse"})
	var refused struct {
		Error      string      `json:"error"`
		RunningVMs []runningVM `json:"running_vms"`
	}
	if w.Code != 409 || json.Unmarshal(w.Body.Bytes(), &refused) != nil || refused.Error == "" || len(refused.RunningVMs) != 1 || refused.RunningVMs[0].Name != "guest" {
		t.Fatalf("refusal = %d %s", w.Code, w.Body)
	}
	select {
	case action := <-calls:
		t.Fatalf("a refused request still did %s", action)
	default:
	}

	accept := map[string]any{"request_id": "power-0002", "action": "reboot", "running_vms": "shutdown"}
	if w = call(accept); w.Code != 202 {
		t.Fatalf("accepted request = %d %s", w.Code, w.Body)
	}
	if action := <-calls; action != "reboot" {
		t.Fatalf("host did %q", action)
	}
	if w = call(accept); w.Code != 200 {
		t.Fatalf("replay = %d %s", w.Code, w.Body)
	}
	accept["action"] = "poweroff"
	if w = call(accept); w.Code != 409 {
		t.Fatalf("changed input = %d %s", w.Code, w.Body)
	}
	if w = call(map[string]any{"request_id": "power-0003", "action": "poweroff", "running_vms": "shutdown"}); w.Code != 409 {
		t.Fatalf("overlapping request = %d %s", w.Code, w.Body)
	}
	if len(calls) != 0 {
		t.Fatal("a replay or refused request acted")
	}
}

func TestHostPowerWithNoRunningVMsActsAndRetriesAfterFailure(t *testing.T) {
	fakeVirsh(t, "shut off")
	s, _ := testService(t)
	calls := make(chan string, 4)
	var failing atomic.Bool
	failing.Store(true)
	s.cfg.HostPower = func(_ context.Context, action string) error {
		calls <- action
		if failing.Load() {
			return errors.New("systemctl failed")
		}
		return nil
	}
	cookie, csrf := loginLocal(t, s)
	call := func(id string) *httptest.ResponseRecorder {
		return callLocal(s, "POST", "/api/local/v1/host/power", map[string]any{"request_id": id, "action": "poweroff", "running_vms": "refuse"}, cookie, csrf, "https://core.test")
	}
	if w := call("power-0001"); w.Code != 202 {
		t.Fatalf("poweroff = %d %s", w.Code, w.Body)
	}
	if action := <-calls; action != "poweroff" {
		t.Fatalf("host did %q", action)
	}
	// The failed attempt released the slot, so the operator can ask again.
	s.wg.Wait()
	failing.Store(false)
	if w := call("power-0002"); w.Code != 202 {
		t.Fatalf("retry after failure = %d %s", w.Code, w.Body)
	}
	if action := <-calls; action != "poweroff" {
		t.Fatalf("retry did %q", action)
	}
}

func TestHostPowerReplaysAfterServiceRestart(t *testing.T) {
	fakeVirsh(t, "shut off")
	s, cfg := testService(t)
	var calls atomic.Int32
	cfg.HostPower = func(context.Context, string) error { calls.Add(1); return nil }
	s.cfg.HostPower = cfg.HostPower
	request := map[string]string{"request_id": "power-0001", "action": "reboot", "running_vms": "refuse"}
	call := func(service *Service) *httptest.ResponseRecorder {
		return callRootSocket(service, "POST", "/api/local/v1/host/power", request)
	}
	if w := call(s); w.Code != http.StatusAccepted {
		t.Fatalf("first request = %d %s", w.Code, w.Body)
	}
	s.wg.Wait()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { restarted.Close() })
	if w := call(restarted); w.Code != http.StatusOK {
		t.Fatalf("replay after restarting the service = %d %s", w.Code, w.Body)
	}
	request["request_id"] = "power-0002"
	if w := call(restarted); w.Code != http.StatusConflict {
		t.Fatalf("different request on the same boot = %d %s", w.Code, w.Body)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("expected one dispatch, got %d", n)
	}
}

func TestHostPowerResumesPreparationAfterServiceRestart(t *testing.T) {
	s, cfg := testService(t)
	bin := t.TempDir()
	block, started := filepath.Join(bin, "block"), filepath.Join(bin, "started")
	t.Setenv("NEX_TEST_POWER_BLOCK", block)
	t.Setenv("NEX_TEST_POWER_STARTED", started)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := os.WriteFile(block, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte(`#!/bin/sh
if [ -f "$NEX_TEST_POWER_BLOCK" ]; then
    : > "$NEX_TEST_POWER_STARTED"
    exec sleep 10
fi
`), 0700); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	cfg.HostPower = func(context.Context, string) error { calls.Add(1); return nil }
	s.cfg.HostPower = cfg.HostPower
	call := func(ctx context.Context, service *Service, action string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"request_id": "power-0001", "action": action, "running_vms": "shutdown"})
		r := httptest.NewRequestWithContext(context.WithValue(ctx, rootSocketKey{}, true), "POST", "/api/local/v1/host/power", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		service.Handler().ServeHTTP(w, r)
		return w
	}
	ctx, cancel := context.WithCancel(context.Background())
	w := call(ctx, s, "reboot")
	cancel()
	if w.Code != http.StatusAccepted {
		t.Fatalf("first request = %d %s", w.Code, w.Body)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if _, err := os.Stat(started); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("preparation did not outlive the HTTP request")
		}
	}
	if w := call(context.Background(), s, "reboot"); w.Code != http.StatusOK || calls.Load() != 0 {
		t.Fatalf("live preparation replay = %d %s, actuator calls = %d", w.Code, w.Body, calls.Load())
	}
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("closing the service did not cancel preparation")
	}
	if calls.Load() != 0 {
		t.Fatal("the actuator ran before preparation finished")
	}
	if err := os.Remove(block); err != nil {
		t.Fatal(err)
	}
	restarted, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { restarted.Close() })
	w = call(context.Background(), restarted, "poweroff")
	var refusal struct {
		Pending map[string]string `json:"pending_request"`
	}
	if w.Code != http.StatusConflict || json.Unmarshal(w.Body.Bytes(), &refusal) != nil ||
		!reflect.DeepEqual(refusal.Pending, map[string]string{"request_id": "power-0001", "action": "reboot", "running_vms": "shutdown"}) {
		t.Fatalf("conflict did not expose the original preparation = %d %s", w.Code, w.Body)
	}
	if w := callRootSocket(restarted, "POST", "/api/local/v1/host/power", refusal.Pending); w.Code != http.StatusAccepted {
		t.Fatalf("resumed preparation = %d %s", w.Code, w.Body)
	}
	restarted.wg.Wait()
	if w := call(context.Background(), restarted, "reboot"); w.Code != http.StatusOK || calls.Load() != 1 {
		t.Fatalf("dispatch replay = %d %s, actuator calls = %d", w.Code, w.Body, calls.Load())
	}
}

func TestLogsAreAllowlistedBoundedAndNeverFollow(t *testing.T) {
	s, _ := testService(t)
	var got []string
	output := "first\nsecond\n"
	var runErr error
	s.cfg.Journal = func(_ context.Context, args ...string) ([]byte, error) {
		got = args
		return []byte(output), runErr
	}
	cookie, _ := loginLocal(t, s)
	get := func(query string) *httptest.ResponseRecorder {
		return callLocal(s, "GET", "/api/local/v1/logs?"+query, nil, cookie, "", "")
	}
	if w := callLocal(s, "GET", "/api/local/v1/logs?unit=ssh", nil, "", "", ""); w.Code != 401 {
		t.Fatalf("logs without a session = %d", w.Code)
	}
	for _, query := range []string{"", "unit=sshd", "unit=ssh.service", "unit=../x", "unit=ssh&lines=0", "unit=ssh&lines=2001", "unit=ssh&lines=abc"} {
		if w := get(query); w.Code != 400 {
			t.Errorf("%q = %d %s", query, w.Code, w.Body)
		}
	}
	if got != nil {
		t.Fatalf("a refused request ran the journal: %v", got)
	}
	w := get("unit=nex-core-local")
	var body struct {
		Unit  string   `json:"unit"`
		Lines []string `json:"lines"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Unit != "nex-core-local" || !reflect.DeepEqual(body.Lines, []string{"first", "second"}) {
		t.Fatalf("logs = %d %s", w.Code, w.Body)
	}
	line := strings.Join(got, " ")
	if !strings.Contains(line, "-u nex-core-local.service") || !strings.Contains(line, "-n 200") || !strings.Contains(line, "--no-pager") {
		t.Fatalf("journal arguments = %v", got)
	}
	for _, arg := range got {
		if arg == "-f" || arg == "--follow" {
			t.Fatalf("a log request followed the journal: %v", got)
		}
	}
	if w = get("unit=kernel&lines=2000"); w.Code != 200 || !strings.Contains(strings.Join(got, " "), "-k -n 2000") {
		t.Fatalf("kernel logs = %d %v", w.Code, got)
	}
	// Output past the byte cap is cut on a line boundary.
	output = strings.Repeat("0123456789\n", logBytesMax/11+10)[:logBytesMax]
	w = get("unit=libvirtd")
	var capped struct{ Lines []string }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &capped) != nil || len(capped.Lines) == 0 {
		t.Fatalf("capped logs = %d", w.Code)
	}
	for _, l := range capped.Lines {
		if l != "0123456789" {
			t.Fatalf("a cut line was served: %q", l)
		}
	}
	runErr = errors.New("journalctl failed")
	if w = get("unit=ssh"); w.Code != 503 {
		t.Fatalf("journal failure = %d %s", w.Code, w.Body)
	}
}

func TestConsoleUnlockIsRootSocketOnlyAndRateLimited(t *testing.T) {
	s, _ := testService(t)
	cookie, csrf := loginLocal(t, s)
	// Over HTTPS the route does not exist, even with a valid session.
	if w := callLocal(s, "POST", "/api/local/v1/console/unlock", map[string]string{"password": "local-admin-password"}, cookie, csrf, "https://core.test"); w.Code != 404 {
		t.Fatalf("unlock over HTTPS = %d %s", w.Code, w.Body)
	}
	if w := callRootSocket(s, "POST", "/api/local/v1/console/unlock", map[string]string{}); w.Code != 400 {
		t.Fatalf("empty password = %d %s", w.Code, w.Body)
	}
	if w := callRootSocket(s, "POST", "/api/local/v1/console/unlock", map[string]string{"password": "wrong"}); w.Code != 401 {
		t.Fatalf("wrong password = %d %s", w.Code, w.Body)
	}
	if w := callRootSocket(s, "POST", "/api/local/v1/console/unlock", map[string]string{"password": "local-admin-password"}); w.Code != 200 {
		t.Fatalf("right password = %d %s", w.Code, w.Body)
	}
	// Three attempts are spent; the web sign-in's budget of five per minute is shared.
	var last *httptest.ResponseRecorder
	for range 4 {
		last = callRootSocket(s, "POST", "/api/local/v1/console/unlock", map[string]string{"password": "wrong"})
	}
	if last.Code != http.StatusTooManyRequests {
		t.Fatalf("attempt over the limit = %d %s", last.Code, last.Body)
	}
	var limited struct {
		Error             string `json:"error"`
		RetryAfterSeconds int    `json:"retry_after_seconds"`
	}
	if json.Unmarshal(last.Body.Bytes(), &limited) != nil || limited.Error == "" || limited.RetryAfterSeconds <= 0 {
		t.Fatalf("rate limit body = %s", last.Body)
	}
}
