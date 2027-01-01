// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// fakeLinks plays ip(8) over a sysfs tree in a temporary directory.
type fakeLinks struct {
	root  string
	calls []string
}

func (f *fakeLinks) install(t *testing.T) {
	t.Helper()
	f.root = t.TempDir() + "/"
	restore := NetworkSysfsRootsForTests(f.root, t.TempDir())
	old := appsIP
	t.Cleanup(func() { restore(); appsIP = old })
	appsIP = func(_ context.Context, args ...string) error {
		f.calls = append(f.calls, strings.Join(args, " "))
		write := func(dev, attr, value string) { _ = os.WriteFile(f.root+dev+"/"+attr, []byte(value+"\n"), 0600) }
		switch {
		case args[1] == "add":
			for _, dev := range []string{args[2], args[9]} {
				_ = os.MkdirAll(f.root+dev, 0700)
				write(dev, "mtu", "1500")
			}
			write(args[2], "address", args[4])
		case args[1] == "del":
			_ = os.RemoveAll(f.root + args[3])
			_ = os.RemoveAll(f.root + "nxb" + strings.TrimPrefix(args[3], "nxa"))
		case args[4] == "master":
			_ = os.Remove(f.root + args[3] + "/master")
			_ = os.Symlink("../"+args[5], f.root+args[3]+"/master")
		case args[4] == "up":
			write(args[3], "operstate", "up")
		case args[4] == "address" || args[4] == "mtu":
			write(args[3], args[4], args[5])
		}
		return nil
	}
}

func (f *fakeLinks) bridge(t *testing.T, name, mtu string) {
	t.Helper()
	if err := os.MkdirAll(f.root+name+"/bridge", 0700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(f.root+name+"/mtu", []byte(mtu+"\n"), 0600)
}

const appsTestLink = "0123456789"

func appsTestLinkSpec(network string) protocol.AppsLink {
	l := protocol.AppsLink{Name: appsTestLink, Bridge: "br0", MAC: "06:11:22:33:44:55"}
	if network != "" {
		l.Network, l.Subnet, l.Gateway, l.Address = network, "192.0.2.0/24", "192.0.2.1", "192.0.2.10"
	}
	return l
}

// A link is made once, with its hardware address, the bridge's MTU, joined to the bridge and up; a
// second pass changes nothing; a rebuilt bridge gets the port back; a missing bridge is reported.
func TestApplyLinks(t *testing.T) {
	ctx := context.Background()
	f := &fakeLinks{}
	f.install(t)
	f.bridge(t, "br0", "9000")
	link := appsTestLinkSpec("")
	if problems := applyLinks(ctx, []protocol.AppsLink{link}); len(problems) != 0 {
		t.Fatal(problems)
	}
	want := []string{
		"link add nxa0123456789 address 06:11:22:33:44:55 type veth peer name nxb0123456789",
		"link set dev nxa0123456789 addrgenmode none", "link set dev nxb0123456789 addrgenmode none",
		"link set dev nxb0123456789 mtu 9000", "link set dev nxa0123456789 mtu 9000",
		"link set dev nxb0123456789 master br0",
		"link set dev nxb0123456789 up", "link set dev nxa0123456789 up",
	}
	if strings.Join(f.calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("calls\n%s", strings.Join(f.calls, "\n"))
	}
	f.calls = nil
	if problems := applyLinks(ctx, []protocol.AppsLink{link}); len(problems) != 0 || len(f.calls) != 0 {
		t.Fatalf("second pass: %v %q", problems, f.calls)
	}
	_ = os.Remove(f.root + "nxb0123456789/master")
	if applyLinks(ctx, []protocol.AppsLink{link}); strings.Join(f.calls, "\n") != "link set dev nxb0123456789 master br0" {
		t.Fatalf("rebuilt bridge: %q", f.calls)
	}
	link.Bridge, link.MTU = "eth1v20", 1400
	if problems := applyLinks(ctx, []protocol.AppsLink{link}); !strings.Contains(problems[appsTestLink], "eth1v20 is not on this host") {
		t.Fatalf("missing bridge: %v", problems)
	}
}

// After a reboot a private or VLAN network's bridge can come up after Docker, which loads an
// attachment's ipvlan network only if nxa<link> exists when it starts and never again.
// The link is made before Docker starts, and its port joins the bridge once the bridge is there.
func TestRestoreAppsHostMakesLinkBeforeItsBridge(t *testing.T) {
	ctx := context.Background()
	f := &fakeHostDocker{swarm: "swarm-1"}
	f.install(t)
	links := &fakeLinks{}
	links.install(t)
	link := appsTestLinkSpec("")
	link.Bridge, link.MTU = "npb0123456789", 1450
	if err := saveAppsHost(AppsHostRecord{Enabled: true, Links: []protocol.AppsLink{link}}); err != nil {
		t.Fatal(err)
	}
	started := systemctl
	parentAtStart := false
	systemctl = func(ctx context.Context, args ...string) error {
		parentAtStart = exists(sysNet + "nxa" + appsTestLink)
		return started(ctx, args...)
	}
	if err := RestoreAppsHost(ctx); err == nil || !strings.Contains(err.Error(), "npb0123456789 is not on this host") {
		t.Fatalf("a missing bridge was not reported: %v", err)
	}
	if !f.running || !parentAtStart {
		t.Fatalf("Docker started %v, with its attachment's link %v", f.running, parentAtStart)
	}
	links.bridge(t, link.Bridge, "1450")
	links.calls = nil
	if problems := applyLinks(ctx, []protocol.AppsLink{link}); len(problems) != 0 {
		t.Fatal(problems)
	}
	if want := "link set dev nxb0123456789 master npb0123456789\nlink set dev nxb0123456789 up\nlink set dev nxa0123456789 up"; strings.Join(links.calls, "\n") != want {
		t.Fatalf("late bridge: %q", links.calls)
	}
}

// Docker running without an attachment's parent, after Nex makes it, holds its ipvlan network in
// its store but not in memory and fails every task on it. Nex restarts Docker once,
// removing the overlay devices Docker left in the host's namespace while it is stopped.
func TestApplyLinksRestartsDockerThatStartedWithoutTheParent(t *testing.T) {
	ctx := context.Background()
	f := &fakeHostDocker{swarm: "swarm-1", running: true}
	f.install(t)
	links := &fakeLinks{}
	links.install(t)
	links.bridge(t, "br0", "1500")
	oldOwed := appsDockerRestartOwedPath
	appsDockerRestartOwedPath = filepath.Join(t.TempDir(), "docker-restart-owed")
	t.Cleanup(func() { appsDockerRestartOwedPath, appsDockerRestarted, appsDockerUnprobed = oldOwed, time.Time{}, nil })
	link := appsTestLinkSpec("nex-0123abcd4567-0-aaaaaaaa-c")
	known, probeFails := "", false
	base := Docker
	Docker = func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
		if args[0] == "network" && args[1] == "ls" {
			if probeFails {
				return nil, errors.New("context deadline exceeded")
			}
			return []byte("bridge\n" + known), nil
		}
		return base(ctx, stdin, args...)
	}
	for _, dev := range []string{"vx-001001-abcde", "vx-001002-fghij", "npv0123456789"} {
		_ = os.MkdirAll(links.root+dev, 0700)
	}
	_ = os.Symlink("../br0", links.root+"vx-001002-fghij/master")
	restarts := func() int {
		return strings.Count(strings.Join(f.calls, "\n"), "systemctl stop docker.socket docker.service")
	}

	// A new attachment: Docker has no settings of it yet, so it has nothing to load again.
	applyLinks(ctx, []protocol.AppsLink{link})
	if restarts() != 0 {
		t.Fatalf("restarted Docker for a new attachment: %q", f.calls)
	}

	// The parent was missing while Docker ran with its settings.
	_ = os.RemoveAll(links.root + "nxa" + appsTestLink)
	_ = os.RemoveAll(links.root + "nxb" + appsTestLink)
	known, links.calls = link.Network, nil
	// The parent cannot be made: Docker restarted now would still not find it.
	ipOK := appsIP
	appsIP = func(ctx context.Context, args ...string) error {
		if args[1] == "add" {
			return errors.New("no room")
		}
		return ipOK(ctx, args...)
	}
	applyLinks(ctx, []protocol.AppsLink{link})
	appsIP = ipOK
	if restarts() != 0 || exists(appsDockerRestartOwedPath) {
		t.Fatalf("restarted Docker without the parent: %q", f.calls)
	}
	// Docker does not answer the first time: the link exists afterwards, and the next pass asks again.
	probeFails = true
	applyLinks(ctx, []protocol.AppsLink{link})
	if restarts() != 0 {
		t.Fatalf("restarted Docker without its answer: %q", f.calls)
	}
	probeFails = false
	// The parent is gone again before Docker answers and cannot be made: nothing is owed yet.
	_ = os.RemoveAll(links.root + "nxa" + appsTestLink)
	_ = os.RemoveAll(links.root + "nxb" + appsTestLink)
	appsIP = func(ctx context.Context, args ...string) error {
		if args[1] == "add" {
			return errors.New("no room")
		}
		return ipOK(ctx, args...)
	}
	applyLinks(ctx, []protocol.AppsLink{link})
	appsIP = ipOK
	if restarts() != 0 || exists(appsDockerRestartOwedPath) {
		t.Fatalf("restarted Docker for a parent that is gone: %q", f.calls)
	}
	// The request ends before systemd says whether Docker runs: the made parent stays queued.
	sys := systemctl
	systemctl = func(ctx context.Context, args ...string) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return sys(ctx, args...)
	}
	t.Cleanup(func() { systemctl = sys })
	ended, cancel := context.WithCancel(ctx)
	cancel()
	applyLinks(ended, []protocol.AppsLink{link})
	if restarts() != 0 || len(appsDockerUnprobed) != 1 {
		t.Fatalf("an ended request: %d restarts, queued %+v", restarts(), appsDockerUnprobed)
	}
	// The owed restart cannot be recorded: the link stays queued for the next pass.
	owed := appsDockerRestartOwedPath
	blocker := filepath.Join(filepath.Dir(owed), "file-not-dir")
	_ = os.WriteFile(blocker, nil, 0600)
	appsDockerRestartOwedPath = filepath.Join(blocker, "owed")
	applyLinks(ctx, []protocol.AppsLink{link})
	if restarts() != 0 || len(appsDockerUnprobed) != 1 {
		t.Fatalf("an unrecorded restart: %d restarts, queued %+v", restarts(), appsDockerUnprobed)
	}
	appsDockerRestartOwedPath = owed
	applyLinks(ctx, []protocol.AppsLink{link})
	if restarts() != 1 || !f.running {
		t.Fatalf("Docker restarted %d times, running %v: %q", restarts(), f.running, f.calls)
	}
	if !slices.Contains(links.calls, "link del dev vx-001001-abcde") || slices.ContainsFunc(links.calls, func(c string) bool {
		return strings.Contains(c, "del dev vx-001002-fghij") || strings.Contains(c, "del dev npv")
	}) {
		t.Fatalf("devices removed: %q", links.calls)
	}

	// The next pass finds nothing to do, and a second loss within the gap waits.
	applyLinks(ctx, []protocol.AppsLink{link})
	_ = os.RemoveAll(links.root + "nxa" + appsTestLink)
	applyLinks(ctx, []protocol.AppsLink{link})
	if restarts() != 1 {
		t.Fatalf("Docker restarted %d times", restarts())
	}

	// After the gap the pending restart runs, but not while a folder is being written.
	appsDockerRestarted = time.Now().Add(-appsDockerRestartGap)
	appVolumeWriting.Store("nex-test", true)
	applyLinks(ctx, []protocol.AppsLink{link})
	if restarts() != 1 {
		t.Fatal("restarted Docker while a folder was being written")
	}
	// Core restarting while it waits still owes the restart: the link exists now, so no later pass
	// would find it again.
	appsDockerRestarted = time.Time{}
	if !exists(appsDockerRestartOwedPath) {
		t.Fatal("the owed restart is not recorded outside Core's memory")
	}
	appVolumeWriting.Delete("nex-test")
	applyLinks(ctx, []protocol.AppsLink{link})
	if restarts() != 2 || exists(appsDockerRestartOwedPath) {
		t.Fatalf("pending restart: %d, still owed %v", restarts(), exists(appsDockerRestartOwedPath))
	}

	// Docker that is not running is never asked, so the check cannot start it.
	f.running, f.calls = false, nil
	_ = os.RemoveAll(links.root + "nxa" + appsTestLink)
	applyLinks(ctx, []protocol.AppsLink{link})
	if strings.Contains(strings.Join(f.calls, "\n"), "docker ") || restarts() != 0 {
		t.Fatalf("calls %q", f.calls)
	}
}

func TestValidLinks(t *testing.T) {
	if err := validLinks([]protocol.AppsLink{appsTestLinkSpec("nex-0123abcd4567-0-89abcdef-c"), {Name: "abcdefabcd", Bridge: "npb0123456789", MAC: "06:00:00:00:00:01", MTU: 1450}, {Name: "0a1b2c3d4e", Bridge: "lan.5", MAC: "06:00:00:00:00:02"}}); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*protocol.AppsLink){
		"name":          func(l *protocol.AppsLink) { l.Name = "../x" },
		"bridge":        func(l *protocol.AppsLink) { l.Bridge = "docker0;" },
		"vm mac":        func(l *protocol.AppsLink) { l.MAC = "52:54:00:00:00:01" },
		"mtu":           func(l *protocol.AppsLink) { l.MTU = 100 },
		"network name":  func(l *protocol.AppsLink) { l.Network = "host" },
		"outside":       func(l *protocol.AppsLink) { l.Address = "198.51.100.1" },
		"gateway":       func(l *protocol.AppsLink) { l.Gateway = "198.51.100.1" },
		"loose setting": func(l *protocol.AppsLink) { l.Network, l.Address = "", "192.0.2.10" },
	} {
		l := appsTestLinkSpec("nex-0123abcd4567-0-89abcdef-c")
		change(&l)
		if err := validLinks([]protocol.AppsLink{l}); err == nil {
			t.Errorf("%s: accepted %+v", name, l)
		}
	}
}

// The host makes each link's address settings, and when they change removes the old ones once
// Docker lets it; the link itself goes only when nothing of it is left.
func TestEnsureAppsHostLinks(t *testing.T) {
	ctx := context.Background()
	f := &fakeHostDocker{swarm: "swarm-1"}
	f.install(t)
	links := &fakeLinks{}
	links.install(t)
	links.bridge(t, "br0", "1500")
	inUse := map[string]bool{}
	networks := map[string]bool{}
	base := Docker
	Docker = func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
		if args[0] == "network" {
			switch args[1] {
			case "ls":
				f.calls = append(f.calls, "docker "+strings.Join(args, " "))
				var names []string
				for name := range networks {
					names = append(names, name)
				}
				return []byte(strings.Join(names, "\n")), nil
			case "create":
				networks[args[len(args)-1]] = true
			}
		}
		if args[0] == "network" && args[1] == "rm" && inUse[args[2]] {
			f.calls = append(f.calls, "docker "+strings.Join(args, " "))
			return nil, errors.New("configuration network " + args[2] + " is in use")
		}
		return base(ctx, stdin, args...)
	}
	req := protocol.AppsHostRequest{Enabled: true, SwarmID: "swarm-1", LAN: true, Links: []protocol.AppsLink{appsTestLinkSpec("nex-0123abcd4567-0-aaaaaaaa-c")}}
	got := EnsureAppsHost(ctx, req)
	if len(got.Links) != 1 || !got.Links[0].Ready || got.Error != "" {
		t.Fatalf("got %+v", got)
	}
	create := "docker network create --config-only -o parent=nxa0123456789 -o ipvlan_mode=l2 --ipam-driver nex-lan --subnet 192.0.2.0/24 --ip-range 192.0.2.10/32 --gateway 192.0.2.1 nex-0123abcd4567-0-aaaaaaaa-c"
	if !strings.Contains(strings.Join(f.calls, "\n"), create) {
		t.Fatalf("calls %q", f.calls)
	}
	f.calls = nil
	if got = EnsureAppsHost(ctx, req); len(got.Links) != 1 || !got.Links[0].Ready {
		t.Fatalf("second ensure: %+v", got)
	}
	if calls := strings.Join(f.calls, "\n"); strings.Contains(calls, "docker network create") || strings.Count(calls, "docker network ls") != 1 {
		t.Fatalf("second ensure recreated address settings or did not list them once: %s", calls)
	}
	// A master that does not yet know this host keeps network attachments sends none; the host
	// keeps its own.
	if got := EnsureAppsHost(ctx, protocol.AppsHostRequest{Enabled: true, SwarmID: "swarm-1"}); len(got.Links) != 1 {
		t.Fatalf("a request without attachments dropped them: %+v", got)
	}
	// New address settings: the old ones are in use by the stopping copy, then free.
	inUse["nex-0123abcd4567-0-aaaaaaaa-c"] = true
	req.Links = []protocol.AppsLink{appsTestLinkSpec("nex-0123abcd4567-0-bbbbbbbb-c")}
	_ = EnsureAppsHost(ctx, req)
	if r, _ := loadAppsHost(); len(r.Retired) != 1 || r.Retired[0].Network != "nex-0123abcd4567-0-aaaaaaaa-c" {
		t.Fatalf("retired %+v", r.Retired)
	}
	delete(inUse, "nex-0123abcd4567-0-aaaaaaaa-c")
	_ = EnsureAppsHost(ctx, req)
	if r, _ := loadAppsHost(); len(r.Retired) != 0 || !exists(links.root+"nxa0123456789") {
		t.Fatalf("retired %+v; the link kept by the new settings went with the old ones", r.Retired)
	}
	// The attachment leaves this host: settings first, then the link.
	inUse["nex-0123abcd4567-0-bbbbbbbb-c"] = true
	req.Links = nil
	_ = EnsureAppsHost(ctx, req)
	if !exists(links.root + "nxa0123456789") {
		t.Fatal("removed a link whose settings Docker still uses")
	}
	delete(inUse, "nex-0123abcd4567-0-bbbbbbbb-c")
	_ = EnsureAppsHost(ctx, req)
	if r, _ := loadAppsHost(); len(r.Retired) != 0 || exists(links.root+"nxa0123456789") {
		t.Fatalf("retired %+v; link left behind", r.Retired)
	}
	// After a restart the links come back before Docker starts.
	req.Links = []protocol.AppsLink{appsTestLinkSpec("nex-0123abcd4567-0-bbbbbbbb-c")}
	_ = EnsureAppsHost(ctx, req)
	_ = os.RemoveAll(links.root + "nxa0123456789")
	_ = os.RemoveAll(links.root + "nxb0123456789")
	f.calls, f.running = nil, false
	if err := RestoreAppsHost(ctx); err != nil || !exists(links.root+"nxa0123456789") || !f.running {
		t.Fatalf("restore: %v", err)
	}
}

func TestEnsureLinkNetworksListFailure(t *testing.T) {
	old := Docker
	t.Cleanup(func() { Docker = old })
	Docker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		if args[0] != "network" || args[1] != "ls" {
			t.Fatalf("unexpected command after list failure: %q", args)
		}
		return nil, errors.New("daemon unavailable")
	}
	l := appsTestLinkSpec("nex-0123abcd4567-0-aaaaaaaa-c")
	problems := map[string]string{}
	ensureLinkNetworks(context.Background(), []protocol.AppsLink{l}, nil, problems)
	if !strings.Contains(problems[l.Name], "daemon unavailable") {
		t.Fatalf("list failure was not reported: %v", problems)
	}
}

// Docker asks nex-lan over its plugin socket; it hands back the one address and the gateway the
// settings name, refuses anything else, and answers the gateway request of an attachment without
// a gateway with the network's own address.
func TestAppsIPAMHandshake(t *testing.T) {
	dir, err := os.MkdirTemp("", "ipam")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	old := AppsIPAMSocket
	AppsIPAMSocket = filepath.Join(dir, "plugins", "nex-lan.sock")
	t.Cleanup(func() { AppsIPAMSocket = old })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ServeAppsIPAM(ctx); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", AppsIPAMSocket)
	}}}
	call := func(path string, body any) (map[string]any, int) {
		t.Helper()
		b, _ := json.Marshal(body)
		resp, err := client.Post("http://plugin"+path, "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.Header.Get("Content-Type") != "application/vnd.docker.plugins.v1.2+json" {
			t.Fatalf("%s: content type %q", path, resp.Header.Get("Content-Type"))
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out, resp.StatusCode
	}
	if out, _ := call("/Plugin.Activate", nil); out["Implements"].([]any)[0] != "IpamDriver" {
		t.Fatalf("activate %v", out)
	}
	if info, err := os.Stat(AppsIPAMSocket); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("socket %v %v", info, err)
	}
	if out, _ := call("/IpamDriver.GetDefaultAddressSpaces", nil); out["LocalDefaultAddressSpace"] != "nex-lan" {
		t.Fatalf("spaces %v", out)
	}
	pool, status := call("/IpamDriver.RequestPool", map[string]any{"AddressSpace": "nex-lan", "Pool": "192.0.2.0/24", "SubPool": "192.0.2.10/32", "V6": false})
	if status != 200 || pool["Pool"] != "192.0.2.0/24" {
		t.Fatalf("pool %v %d", pool, status)
	}
	id := pool["PoolID"]
	for _, c := range []struct {
		body map[string]any
		want string
	}{
		{map[string]any{"PoolID": id, "Address": "192.0.2.1", "Options": map[string]string{"RequestAddressType": "com.docker.network.gateway"}}, "192.0.2.1/24"},
		{map[string]any{"PoolID": id, "Options": map[string]string{"RequestAddressType": "com.docker.network.gateway"}}, "192.0.2.0/24"},
		{map[string]any{"PoolID": id}, "192.0.2.10/24"},
		{map[string]any{"PoolID": id}, "192.0.2.10/24"}, // a second endpoint, or a retry, gets the same
		{map[string]any{"PoolID": id, "Address": "192.0.2.10"}, "192.0.2.10/24"},
	} {
		if out, status := call("/IpamDriver.RequestAddress", c.body); status != 200 || out["Address"] != c.want {
			t.Errorf("%v: %v %d", c.body, out, status)
		}
	}
	for path, body := range map[string]map[string]any{
		"/IpamDriver.RequestPool":    {"Pool": "192.0.2.0/24", "SubPool": "192.0.2.0/25"},
		"/IpamDriver.RequestAddress": {"PoolID": id, "Address": "192.0.2.11"},
	} {
		if out, status := call(path, body); status != 400 || out["Err"] == "" {
			t.Errorf("%s %v: %v %d", path, body, out, status)
		}
	}
	if out, status := call("/IpamDriver.RequestPool", map[string]any{"Pool": "2001:db8::/64", "SubPool": "2001:db8::1/128", "V6": true}); status != 400 || out["Err"] == "" {
		t.Errorf("v6: %v", out)
	}
	if _, status := call("/IpamDriver.ReleaseAddress", map[string]any{"PoolID": id, "Address": "192.0.2.10"}); status != 200 {
		t.Error("release")
	}
}

func TestPrivateDomainTapsIncludesOnlyRecordedApplicationPeers(t *testing.T) {
	f := &fakeLinks{}
	f.install(t)
	oldDir, oldRun := AppsDir, privateNetworkRun
	AppsDir = t.TempDir()
	t.Cleanup(func() { AppsDir, privateNetworkRun = oldDir, oldRun })
	link := appsTestLinkSpec("")
	link.Bridge, link.MTU = "npb0123456789", 1450
	if err := saveAppsHost(AppsHostRecord{Enabled: true, Links: []protocol.AppsLink{link}}); err != nil {
		t.Fatal(err)
	}
	f.bridge(t, link.Bridge, "1450")
	if err := applyLink(context.Background(), link); err != nil {
		t.Fatal(err)
	}
	inside, port := "nxa"+link.Name, "nxb"+link.Name
	for dev, attrs := range map[string]map[string]string{
		inside: {"ifindex": "10", "iflink": "11"}, port: {"ifindex": "11", "iflink": "10"},
	} {
		for attr, value := range attrs {
			if err := os.WriteFile(f.root+dev+"/"+attr, []byte(value), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	privateNetworkRun = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if args[1] == "addr" {
			return []byte(`[{"ifname":"` + args[len(args)-1] + `","addr_info":[]}]`), nil
		}
		return []byte(`[]`), nil
	}
	fakeCommand(t, "virsh", `exit 0`)
	allowed, err := privateDomainTaps(context.Background(), link.Bridge)
	if err != nil || !allowed[port] {
		t.Fatalf("recorded application port refused: %v %v", allowed, err)
	}
	for _, record := range []AppsHostRecord{
		{Links: []protocol.AppsLink{link}},
		{Enabled: true, Retired: retireLinks([]protocol.AppsLink{link}, nil, nil)},
	} {
		if err := saveAppsHost(record); err != nil {
			t.Fatal(err)
		}
		allowed, err = privateDomainTaps(context.Background(), link.Bridge)
		if err != nil || !allowed[port] {
			t.Fatalf("retained application peer refused: %v %v", allowed, err)
		}
	}
	// Docker can release its network while veth deletion still needs a retry.
	oldDocker, oldIP := Docker, appsIP
	t.Cleanup(func() { Docker, appsIP = oldDocker, oldIP })
	Docker = func(context.Context, []byte, ...string) ([]byte, error) { return nil, nil }
	appsIP = func(context.Context, ...string) error { return errors.New("link still busy") }
	retiring := appsTestLinkSpec("nex-0123abcd4567-0-aaaaaaaa-c")
	retiring.Bridge, retiring.MTU = link.Bridge, link.MTU
	retained := ensureLinkNetworks(context.Background(), nil, []protocol.AppsLink{retiring}, map[string]string{})
	if len(retained) != 1 || retained[0].Network != "" || validLinks(retained) != nil {
		t.Fatalf("invalid retained topology after Docker cleanup: %+v", retained)
	}
	if err := saveAppsHost(AppsHostRecord{Retired: retained}); err != nil {
		t.Fatal(err)
	}
	allowed, err = privateDomainTaps(context.Background(), link.Bridge)
	if err != nil || !allowed[port] {
		t.Fatalf("partially cleaned application peer refused: %v %v", allowed, err)
	}
	if allowed["nxbabcdefabcd"] {
		t.Fatal("unrecorded port allowed")
	}
	for _, change := range []struct{ dev, attr, value string }{
		{port, "iflink", "12"}, {inside, "address", "06:00:00:00:00:02"}, {port, "mtu", "1500"},
	} {
		path := f.root + change.dev + "/" + change.attr
		before, _ := os.ReadFile(path)
		_ = os.WriteFile(path, []byte(change.value), 0600)
		allowed, err = privateDomainTaps(context.Background(), link.Bridge)
		if err == nil && allowed[port] {
			t.Errorf("changed %s/%s authorized", change.dev, change.attr)
		}
		_ = os.WriteFile(path, before, 0600)
	}
	allowed, err = privateDomainTaps(context.Background(), "npb9999999999")
	if err != nil || allowed[port] {
		t.Fatalf("wrong network: %v %v", allowed, err)
	}
}
