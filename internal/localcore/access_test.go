// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// Management network

// managementFixture is a freshly installed host as far as the management network engine can
// tell: the installer's three files in a scratch /etc, the nex0 card in a scratch sysfs, and an
// ifup that does nothing. Nothing here can reach the real network configuration.
func managementFixture(t *testing.T) {
	t.Helper()
	root, sys := t.TempDir(), t.TempDir()+"/"
	t.Cleanup(vmhost.ManagementEtcRootForTests(root))
	t.Cleanup(vmhost.NetworkSysfsRootsForTests(sys, t.TempDir()+"/"))
	files := map[string]string{
		"etc/network/interfaces": "# Nex Core: interface identity is bound by MAC in /etc/systemd/network.\n# Nex Core agent adds guest VLAN bridges under interfaces.d.\n" +
			"source /etc/network/interfaces.d/*\n\nauto lo\niface lo inet loopback\n\n# enp1s0 (52:54:00:12:34:56) -> nex0\n" +
			"iface nex0 inet manual\nauto br0\niface br0 inet dhcp\n    bridge_ports nex0\n    bridge_stp off\n    bridge_fd 0\n    bridge_hw 52:54:00:12:34:56\n",
		"etc/dhcpcd.conf":                      "# Nex Core: only management DHCP owns routes and DNS.\n",
		"etc/resolv.conf":                      "# Nex Core installer DNS\nnameserver 192.0.2.53\n",
		"etc/network/interfaces.d/placeholder": "",
	}
	for rel, body := range files {
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(sys+"nex0", 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sys+"nex0/address", []byte("52:54:00:12:34:56\n"), 0644); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "ifup"), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// managementService is a service on that host, with the agent state directory systemd
// provides in production.
func managementService(t *testing.T) (*Service, Config) {
	t.Helper()
	managementFixture(t)
	s, cfg := testService(t)
	if err := os.MkdirAll(cfg.AgentStateDir, 0700); err != nil {
		t.Fatal(err)
	}
	return s, cfg
}

func stageBody(id string) map[string]any {
	return map[string]any{"request_id": id, "action": "stage", "window_seconds": 120,
		"spec": map[string]any{"mode": "static", "address": "192.0.2.10/24", "gateway": "192.0.2.1", "dns": []string{"192.0.2.53"}}}
}

// stepBody applies, confirms or cancels the change staged as id, naming this host for apply.
func stepBody(id, action string) map[string]any {
	body := map[string]any{"request_id": id, "action": action, "change_id": id}
	if action == "apply" {
		body["confirmation"], _ = managementHostname()
	}
	return body
}

func managementStageOf(t *testing.T, s *Service) string {
	t.Helper()
	w := callRootSocket(s, "GET", "/api/local/v1/management-network", nil)
	if w.Code != 200 {
		t.Fatalf("status %d %s", w.Code, w.Body)
	}
	var status protocol.ManagementNetworkStatus
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	return status.Stage
}

func TestManagementNetworkRoutesValidateAndRefuse(t *testing.T) {
	t.Cleanup(vmhost.ManagementEtcRootForTests(t.TempDir()))
	s, _ := testService(t)
	if w := callLocal(s, "GET", "/api/local/v1/management-network", nil, "", "", ""); w.Code != 401 {
		t.Fatalf("unauthenticated status = %d", w.Code)
	}
	// An unenrolled host with no Nex-written files still answers, and says there is nothing.
	if stage := managementStageOf(t, s); stage != protocol.ManagementNetworkNone {
		t.Fatalf("stage = %q", stage)
	}
	for name, body := range map[string]map[string]any{
		"short request id":     {"request_id": "x", "action": "confirm"},
		"unknown action":       {"request_id": "change-0001", "action": "reboot"},
		"stage without a spec": {"request_id": "change-0001", "action": "stage"},
		"unknown mode":         {"request_id": "change-0001", "action": "stage", "spec": map[string]any{"mode": "pppoe"}},
		"unknown field":        {"request_id": "change-0001", "action": "cancel", "change_id": "change-0001", "extra": 1},
		"apply without change": {"request_id": "change-0001", "action": "apply", "confirmation": "nex-lab"},
	} {
		if w := callRootSocket(s, "POST", "/api/local/v1/management-network", body); w.Code != 400 {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	// Files Nex did not write cannot be edited from here.
	if w := callRootSocket(s, "POST", "/api/local/v1/management-network", stageBody("change-0001")); w.Code != 400 || !strings.Contains(w.Body.String(), "not written by Nex") {
		t.Fatalf("stage on a foreign host: %d %s", w.Code, w.Body)
	}
	for _, action := range []string{"apply", "confirm", "cancel"} {
		if w := callRootSocket(s, "POST", "/api/local/v1/management-network", stepBody("change-0001", action)); w.Code != 409 {
			t.Errorf("%s of a change that does not exist: %d %s", action, w.Code, w.Body)
		}
	}
}

func TestManagementNetworkStageApplyConfirmAndCancelOverTheRootSocket(t *testing.T) {
	s, _ := managementService(t)
	post := func(id, action string) int {
		return callRootSocket(s, "POST", "/api/local/v1/management-network", stepBody(id, action)).Code
	}
	if w := callRootSocket(s, "POST", "/api/local/v1/management-network", stageBody("change-0001")); w.Code != 200 {
		t.Fatalf("stage: %d %s", w.Code, w.Body)
	} else {
		var status protocol.ManagementNetworkStatus
		if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil {
			t.Fatal(err)
		}
		nic := status.Spec.Interfaces[0]
		if status.Stage != "staged" || status.OperationID != "change-0001" || !nic.Management || nic.Mode != "static" || nic.Address != "192.0.2.10/24" || nic.Gateway != "192.0.2.1" || !reflect.DeepEqual(status.Spec.DNS, []string{"192.0.2.53"}) {
			t.Fatalf("staged status = %+v", status)
		}
	}
	// A repeated stage replays; a change that was never observed cannot be confirmed.
	if w := callRootSocket(s, "POST", "/api/local/v1/management-network", stageBody("change-0001")); w.Code != 200 {
		t.Fatalf("stage replay: %d %s", w.Code, w.Body)
	}
	if code := post("change-0001", "confirm"); code != 409 {
		t.Fatalf("confirm of a staged change = %d", code)
	}
	if code := post("change-0001", "apply"); code != 200 || managementStageOf(t, s) != protocol.ManagementNetworkApplied {
		t.Fatalf("apply = %d, stage %q", code, managementStageOf(t, s))
	}
	// Reached from nowhere yet, so the host refuses to keep it.
	if code := post("change-0001", "confirm"); code != 409 {
		t.Fatalf("confirm without evidence = %d", code)
	}
	if code := post("change-0001", "cancel"); code != 200 || managementStageOf(t, s) != protocol.ManagementNetworkRolledBack {
		t.Fatalf("cancel of an applied change = %d, stage %q", code, managementStageOf(t, s))
	}
}

// A host that is not enrolled runs no agent, so nothing else would ever roll its network back.
func TestManagementTickRollsBackAnExpiredChangeWithoutAnAgent(t *testing.T) {
	s, cfg := managementService(t)
	expireAppliedChange(t, s, cfg)
	s.managementTick(new(netip.Addr))
	if stage := managementStageOf(t, s); stage != protocol.ManagementNetworkRolledBack {
		t.Fatalf("stage after the tick = %q", stage)
	}
}

func TestResumeStartsTheManagementTimer(t *testing.T) {
	s, cfg := managementService(t)
	expireAppliedChange(t, s, cfg)
	if err := s.Resume(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for managementStageOf(t, s) != protocol.ManagementNetworkRolledBack {
		if time.Now().After(deadline) {
			t.Fatal("the expired change was not rolled back after Resume")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// expireAppliedChange applies a change through the route and spends its whole window.
func expireAppliedChange(t *testing.T, s *Service, cfg Config) {
	t.Helper()
	if w := callRootSocket(s, "POST", "/api/local/v1/management-network", stageBody("change-0001")); w.Code != 200 {
		t.Fatalf("stage: %d %s", w.Code, w.Body)
	}
	if w := callRootSocket(s, "POST", "/api/local/v1/management-network", stepBody("change-0001", "apply")); w.Code != 200 {
		t.Fatalf("apply: %d %s", w.Code, w.Body)
	}
	path := filepath.Join(cfg.AgentStateDir, "network/management-network.json")
	os.MkdirAll(filepath.Dir(path), 0700)
	rec := read(t, path)
	rec.AppliedUptime -= time.Hour
	rec.Deadline = time.Now().Add(-time.Hour)
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestManagementTickMovesTheWebPageWithTheManagementAddress(t *testing.T) {
	s, _ := testService(t)
	var rebinds int
	var rebindErr error
	current := netip.MustParseAddr("192.0.2.10")
	previousRebind, previousAddress := rebindWebPage, managementAddress
	t.Cleanup(func() { rebindWebPage, managementAddress = previousRebind, previousAddress })
	rebindWebPage = func(context.Context) error { rebinds++; return rebindErr }
	managementAddress = func() netip.Addr { return current }

	bound := netip.MustParseAddr("192.0.2.10")
	tick := func() { s.managementTick(&bound) }
	tick()
	if rebinds != 0 {
		t.Fatal("the page was moved though its address did not change")
	}
	current = netip.Addr{}
	tick()
	if rebinds != 0 {
		t.Fatal("the page was moved while the bridge had no address")
	}
	current = netip.MustParseAddr("192.0.2.77")
	rebindErr = errors.New("restart refused")
	tick()
	if rebinds != 1 || bound != netip.MustParseAddr("192.0.2.10") {
		t.Fatalf("a failed move must be retried: rebinds=%d bound=%v", rebinds, bound)
	}
	rebindErr = nil
	tick()
	tick()
	if rebinds != 2 || bound != current {
		t.Fatalf("rebinds=%d bound=%v", rebinds, bound)
	}
}

// Moving the web page restarts this service, and a restart can fail to come back on a host whose
// new configuration has no default route. While a change is applied this service is what rolls
// it back, so the page only moves once the change is confirmed.
func TestManagementTickDoesNotMoveTheWebPageWhileAChangeIsApplied(t *testing.T) {
	s, cfg := managementService(t)
	var rebinds int
	previousRebind, previousAddress := rebindWebPage, managementAddress
	t.Cleanup(func() { rebindWebPage, managementAddress = previousRebind, previousAddress })
	rebindWebPage = func(context.Context) error { rebinds++; return nil }
	managementAddress = func() netip.Addr { return netip.MustParseAddr("192.0.2.10") }
	bound := netip.MustParseAddr("192.0.2.77")

	callRootSocket(s, "POST", "/api/local/v1/management-network", stageBody("change-0001"))
	callRootSocket(s, "POST", "/api/local/v1/management-network", stepBody("change-0001", "apply"))
	s.managementTick(&bound)
	s.managementTick(&bound)
	if rebinds != 0 || bound != netip.MustParseAddr("192.0.2.77") {
		t.Fatalf("the page moved while the change was applied: rebinds=%d", rebinds)
	}
	if err := vmhost.ManagementConnectivityForTests(cfg.AgentStateDir); err != nil {
		t.Fatal(err)
	}
	if w := callRootSocket(s, "POST", "/api/local/v1/management-network", stepBody("change-0001", "confirm")); w.Code != 200 {
		t.Fatalf("confirm: %d %s", w.Code, w.Body)
	}
	s.managementTick(&bound)
	if rebinds != 1 {
		t.Fatalf("the page did not move after the change was confirmed: rebinds=%d", rebinds)
	}
}

// Hostname

func TestHostnameRoute(t *testing.T) {
	s, cfg := testService(t)
	var set []string
	previous := setHostname
	t.Cleanup(func() { setHostname = previous })
	setHostname = func(name string) error { set = append(set, name); return nil }
	put := func(name string) int {
		return callRootSocket(s, "PUT", "/api/local/v1/hostname", map[string]string{"name": name}).Code
	}

	for _, bad := range []string{"", "-core", "core-", "core one", "core.example.test", "core_1", strings.Repeat("a", 64)} {
		if code := put(bad); code != 400 {
			t.Errorf("hostname %q = %d", bad, code)
		}
	}
	if len(set) != 0 {
		t.Fatalf("an invalid name reached the host: %v", set)
	}
	if code := put("nex-lab-1"); code != 200 || !reflect.DeepEqual(set, []string{"nex-lab-1"}) {
		t.Fatalf("valid rename = %d, set %v", code, set)
	}
	if w := callLocal(s, "PUT", "/api/local/v1/hostname", map[string]string{"name": "nex-lab-2"}, "", "", "https://core.test"); w.Code != 401 {
		t.Fatalf("unauthenticated rename = %d", w.Code)
	}

	// Other hosts in the cluster record this host's name, so it cannot change under them.
	if err := os.MkdirAll(cfg.AgentStateDir, 0700); err != nil {
		t.Fatal(err)
	}
	members := func(status string) {
		state, err := json.Marshal(map[string]any{"Membership": protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "host-a", Generation: 1, Members: []protocol.ClusterMember{
			{HostID: "host-a", Hostname: "host-a", Status: "ready"}, {HostID: "host-b", Hostname: "host-b", Status: status}}}})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(cfg.AgentStateDir, "cluster/peer.json"), state, 0600); err != nil {
			t.Fatal(err)
		}
	}
	members("ready")
	if code := put("nex-lab-3"); code != 409 || len(set) != 1 {
		t.Fatalf("rename in a multi-host cluster = %d, set %v", code, set)
	}
}

func TestHostnameRefusedWhileAManagementChangeIsApplied(t *testing.T) {
	s, _ := managementService(t)
	var set []string
	previous := setHostname
	t.Cleanup(func() { setHostname = previous })
	setHostname = func(name string) error { set = append(set, name); return nil }
	callRootSocket(s, "POST", "/api/local/v1/management-network", stageBody("change-0001"))
	callRootSocket(s, "POST", "/api/local/v1/management-network", stepBody("change-0001", "apply"))
	if w := callRootSocket(s, "PUT", "/api/local/v1/hostname", map[string]string{"name": "nex-lab-1"}); w.Code != 409 || len(set) != 0 {
		t.Fatalf("rename during an applied change = %d %s, set %v", w.Code, w.Body, set)
	}
}

func TestApplyHostnameWritesBothFilesAndTheKernelName(t *testing.T) {
	etc := t.TempDir()
	hosts := "127.0.0.1\tlocalhost\n127.0.1.1\told-name\n::1\tlocalhost ip6-localhost\n"
	if err := os.WriteFile(filepath.Join(etc, "hosts"), []byte(hosts), 0644); err != nil {
		t.Fatal(err)
	}
	var kernel string
	if err := applyHostname(etc, "new-name", func(b []byte) error { kernel = string(b); return nil }); err != nil {
		t.Fatal(err)
	}
	slurp := func(name string) string {
		b, err := os.ReadFile(filepath.Join(etc, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if got := slurp("hostname"); got != "new-name\n" {
		t.Fatalf("/etc/hostname = %q", got)
	}
	if got, want := slurp("hosts"), "127.0.0.1\tlocalhost\n127.0.1.1\tnew-name\n::1\tlocalhost ip6-localhost\n"; got != want {
		t.Fatalf("/etc/hosts = %q", got)
	}
	if kernel != "new-name" {
		t.Fatalf("kernel name = %q", kernel)
	}
	// A hosts file with no 127.0.1.1 line, or none at all, gains one.
	if got := string(hostsWithName("127.0.0.1\tlocalhost\n", "a")); got != "127.0.0.1\tlocalhost\n127.0.1.1\ta\n" {
		t.Fatalf("appended = %q", got)
	}
	if got := string(hostsWithName("", "a")); got != "127.0.1.1\ta\n" {
		t.Fatalf("empty = %q", got)
	}
}

// Root password

// fakeChpasswd stands in for chpasswd, recording the arguments and the standard input it was
// given. With a message it fails the way a PAM refusal does.
func fakeChpasswd(t *testing.T, refusal string) (argv, stdin string) {
	t.Helper()
	dir := t.TempDir()
	argv, stdin = filepath.Join(dir, "argv"), filepath.Join(dir, "stdin")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argv + "\ncat > " + stdin + "\n"
	if refusal != "" {
		script += "echo '" + refusal + "' >&2\nexit 1\n"
	}
	bin := filepath.Join(dir, "chpasswd")
	if err := os.WriteFile(bin, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	previous := chpasswdPath
	t.Cleanup(func() { chpasswdPath = previous })
	chpasswdPath = bin
	return argv, stdin
}

func TestRootPasswordRoute(t *testing.T) {
	s, _ := testService(t)
	argv, stdin := fakeChpasswd(t, "")
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	change := func(current, next string) (int, string) {
		w := callRootSocket(s, "POST", "/api/local/v1/root-password", map[string]string{"current_password": current, "new_password": next})
		return w.Code, w.Body.String()
	}

	for name, next := range map[string]string{"empty": "", "too long": strings.Repeat("p", 513), "NUL": "pass\x00word", "newline": "pass\nroot:other", "carriage return": "pass\rword"} {
		if code, body := change("local-admin-password", next); code != 400 {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	if code, _ := change("", "new-secret"); code != 400 {
		t.Errorf("empty current password: %d", code)
	}
	if code, body := change("wrong-password", "new-secret"); code != 401 {
		t.Fatalf("wrong current password: %d %s", code, body)
	}
	if _, err := os.Stat(stdin); !os.IsNotExist(err) {
		t.Fatal("chpasswd ran although the current password was wrong or the request invalid")
	}

	// A colon is part of the password: chpasswd splits the line at the first one only.
	if code, body := change("local-admin-password", "new:secret: with colons"); code != 204 || body != "" {
		t.Fatalf("change = %d %q", code, body)
	}
	if b, _ := os.ReadFile(argv); strings.TrimSpace(string(b)) != "" {
		t.Fatalf("chpasswd was given arguments: %q", b)
	}
	if b, _ := os.ReadFile(stdin); string(b) != "root:new:secret: with colons\n" {
		t.Fatalf("chpasswd stdin = %q", b)
	}
	if strings.Contains(logs.String(), "secret") || strings.Contains(logs.String(), "local-admin-password") {
		t.Fatalf("a password reached the log: %q", logs.String())
	}
}

func TestRootPasswordChangeEndsEverySession(t *testing.T) {
	s, _ := testService(t)
	fakeChpasswd(t, "")
	first, _ := loginLocal(t, s)
	second, _ := loginLocal(t, s)
	session := func(cookie string) int {
		return callLocal(s, "GET", "/api/local/v1/session", nil, cookie, "", "https://core.test").Code
	}
	change := func(current string) int {
		return callRootSocket(s, "POST", "/api/local/v1/root-password", map[string]string{"current_password": current, "new_password": "new-secret"}).Code
	}
	if code := change("wrong-password"); code != 401 {
		t.Fatalf("wrong current password: %d", code)
	}
	if session(first) != 200 || session(second) != 200 {
		t.Fatal("a refused password change ended a session")
	}
	if code := change("local-admin-password"); code != 204 {
		t.Fatalf("change: %d", code)
	}
	if session(first) != 401 || session(second) != 401 {
		t.Fatal("a session signed in with the old password survived the change")
	}
	loginLocal(t, s)
}

func TestRootPasswordRefusalAndRateLimit(t *testing.T) {
	s, _ := testService(t)
	fakeChpasswd(t, "BAD PASSWORD: it is too simple")
	w := callRootSocket(s, "POST", "/api/local/v1/root-password", map[string]string{"current_password": "local-admin-password", "new_password": "abc"})
	if w.Code != 400 || !strings.Contains(w.Body.String(), "too simple") || strings.Contains(w.Body.String(), "abc") {
		t.Fatalf("a refused password = %d %s", w.Code, w.Body)
	}
	// Guessing the current password is limited like the web sign-in.
	var last int
	for range 8 {
		last = callRootSocket(s, "POST", "/api/local/v1/root-password", map[string]string{"current_password": "guess", "new_password": "abc"}).Code
	}
	if last != 429 {
		t.Fatalf("repeated guesses ended with %d", last)
	}
}

func TestRootPasswordNeedsASessionOverHTTPS(t *testing.T) {
	s, _ := testService(t)
	if w := callLocal(s, "POST", "/api/local/v1/root-password", map[string]string{"current_password": "local-admin-password", "new_password": "x"}, "", "", "https://core.test"); w.Code != 401 {
		t.Fatalf("unauthenticated change = %d", w.Code)
	}
}

// SSH

type fakeSystemctl struct {
	enabled, active string
	changes         []string
	fail            bool
}

func useFakeSystemctl(t *testing.T) *fakeSystemctl {
	t.Helper()
	f := &fakeSystemctl{enabled: "disabled", active: "inactive"}
	previous := systemctl
	t.Cleanup(func() { systemctl = previous })
	systemctl = func(_ context.Context, args ...string) (string, error) {
		switch args[0] {
		case "is-enabled":
			return f.enabled, errors.New("exit status 1")
		case "is-active":
			return f.active, errors.New("exit status 3")
		}
		if f.fail {
			return "", errors.New("exit status 1")
		}
		f.changes = append(f.changes, strings.Join(args, " "))
		f.enabled, f.active = map[string]string{"enable": "enabled", "disable": "disabled"}[args[0]], map[string]string{"enable": "active", "disable": "inactive"}[args[0]]
		return "", nil
	}
	return f
}

func TestSSHRoute(t *testing.T) {
	s, _ := testService(t)
	f := useFakeSystemctl(t)
	state := func(w *httptest.ResponseRecorder) map[string]any {
		t.Helper()
		var v map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	got := callRootSocket(s, "GET", "/api/local/v1/ssh", nil)
	if got.Code != 200 || !reflect.DeepEqual(state(got), map[string]any{"enabled": false, "active": false}) {
		t.Fatalf("GET = %d %s", got.Code, got.Body)
	}
	if w := callRootSocket(s, "PUT", "/api/local/v1/ssh", map[string]any{"confirm_disconnect": true}); w.Code != 400 {
		t.Fatalf("PUT without enabled = %d", w.Code)
	}
	w := callRootSocket(s, "PUT", "/api/local/v1/ssh", map[string]any{"enabled": true})
	if w.Code != 200 || !reflect.DeepEqual(state(w), map[string]any{"enabled": true, "active": true}) || !reflect.DeepEqual(f.changes, []string{"enable --now ssh"}) {
		t.Fatalf("enable = %d %s, changes %v", w.Code, w.Body, f.changes)
	}

	// From inside an SSH session, turning SSH off needs the operator to say they know.
	w = callRootSocket(s, "PUT", "/api/local/v1/ssh", map[string]any{"enabled": false, "via_ssh": true})
	if w.Code != 409 || state(w)["confirm_disconnect_required"] != true || len(f.changes) != 1 {
		t.Fatalf("disable from SSH without confirmation = %d %s, changes %v", w.Code, w.Body, f.changes)
	}
	w = callRootSocket(s, "PUT", "/api/local/v1/ssh", map[string]any{"enabled": false, "via_ssh": true, "confirm_disconnect": true})
	if w.Code != 200 || !reflect.DeepEqual(f.changes, []string{"enable --now ssh", "disable --now ssh"}) {
		t.Fatalf("confirmed disable = %d %s, changes %v", w.Code, w.Body, f.changes)
	}
	// Not in an SSH session, there is nothing to confirm.
	f.enabled = "enabled"
	if w = callRootSocket(s, "PUT", "/api/local/v1/ssh", map[string]any{"enabled": false}); w.Code != 200 || len(f.changes) != 3 {
		t.Fatalf("disable from the console = %d %s", w.Code, w.Body)
	}
	f.fail = true
	if w = callRootSocket(s, "PUT", "/api/local/v1/ssh", map[string]any{"enabled": true}); w.Code != 500 {
		t.Fatalf("a failing systemctl = %d", w.Code)
	}
}
