// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
	"go.yaml.in/yaml/v3"
)

const appsCompose = `x-nex:
  name: Notes
  summary: Notes
  category: productivity
  options:
    CONFIG: Settings storage
    PORT: Web port
services:
  web:
    image: example/notes:1.2.3
    ports: ["${PORT:-8080}:8080"]
    volumes: ["${CONFIG}:/config"]
`

type hostEnsurerFunc func(context.Context, *Store, string, protocol.AppsHostRequest) (protocol.AppsHostEngine, error)

func (f hostEnsurerFunc) EnsureHost(ctx context.Context, s *Store, hostID string, req protocol.AppsHostRequest) (protocol.AppsHostEngine, error) {
	return f(ctx, s, hostID, req)
}

func serveFakeDockerSocket(t *testing.T, handler http.Handler) {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "docker.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler}
	go server.Serve(listener)
	setAgentSeam(t, &appsDockerSocket, socket)
	t.Cleanup(func() { server.Close() })
}

func appsCommand(id, kind string, v protocol.AppsCommand) protocol.Command {
	v.ClusterID = "cluster-1"
	return protocol.Command{OperationID: id, Kind: kind, Apps: &v}
}

func appsSettings(name string) *protocol.AppSettings {
	return &protocol.AppSettings{Name: name, Copies: 1, HostIDs: []string{"master-1"}, Storage: []protocol.AppStorage{{Variable: "CONFIG", Target: protocol.AppStorageHost}}}
}

func appsRecord(t *testing.T, s *Store) protocol.ClusterApps {
	t.Helper()
	_, a, err := clusterApps(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// The setting is the master's alone, idempotent by operation, revision-guarded, and travels in the
// signed replica, so a promoted master and a fresh Controller recover every application.
func TestAppsCommandsAreMasterOnlyDurableAndReplicated(t *testing.T) {
	ctx := context.Background()
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)

	install := appsCommand("app-1", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: appsSettings("Notes")})
	if !managedCommand(install.Kind) || !clusterAddressedCommand(install.Kind) {
		t.Fatal("app-install is missing from managed dispatch")
	}
	if r := ExecuteApps(ctx, member, install); r.Status != "failed" || !strings.Contains(r.Error, "only the cluster master") {
		t.Fatalf("a member installed: %+v", r)
	}
	if r := ExecuteApps(ctx, master, install); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if r := ExecuteApps(ctx, master, install); r.Status != "succeeded" || len(appsRecord(t, master).Applications) != 1 {
		t.Fatalf("a retried install was applied twice: %+v", appsRecord(t, master).Applications)
	}
	app := appsRecord(t, master).Applications[0]
	if app.Revision != 1 || app.Desired != protocol.AppRunning || app.Compose != appsCompose {
		t.Fatalf("recorded %+v", app)
	}

	for name, bad := range map[string]protocol.Command{
		"same name": appsCommand("app-2", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: appsSettings("notes")}),
		"host storage on two hosts": appsCommand("app-3", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose,
			Settings: &protocol.AppSettings{Name: "Other", Copies: 1, HostIDs: []string{"master-1", "member-1"}, Storage: []protocol.AppStorage{{Variable: "CONFIG", Target: protocol.AppStorageHost}}}}),
		"stale revision": appsCommand("app-5", protocol.AppUpdateKind, protocol.AppsCommand{AppID: app.ID, ExpectedRevision: 7, Settings: appsSettings("Notes")}),
		"no catalogue":   appsCommand("app-6", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCatalogue, CatalogueID: "official", AppID: "radarr"}, Settings: appsSettings("Radarr")}),
	} {
		if r := ExecuteApps(ctx, master, bad); r.Status != "failed" {
			t.Fatalf("%s: %+v", name, r)
		}
	}

	samePort := appsCommand("app-4", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: appsSettings("Third")})
	if r := ExecuteApps(ctx, master, samePort); r.Status != "failed" || !strings.Contains(r.Error, "Port 8080 is already used") || len(appsRecord(t, master).Applications) != 1 {
		t.Fatalf("port conflict was not refused: %+v", r)
	}

	stop := appsCommand("app-7", protocol.AppPowerKind, protocol.AppsCommand{AppID: app.ID, Action: protocol.AppPowerStop})
	if r := ExecuteApps(ctx, master, stop); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if r := ExecuteApps(ctx, master, stop); r.Status != "succeeded" || appsRecord(t, master).Applications[0].Revision != 2 {
		t.Fatalf("a retried stop moved the revision: %+v", appsRecord(t, master).Applications[0])
	}
	if r := ExecuteApps(ctx, master, appsCommand("app-8", protocol.AppPowerKind, protocol.AppsCommand{AppID: app.ID, Action: protocol.AppPowerRestart})); r.Status != "failed" {
		t.Fatalf("restarted a stopped application: %+v", r)
	}
	_ = ExecuteApps(ctx, master, appsCommand("app-9", protocol.AppPowerKind, protocol.AppsCommand{AppID: app.ID, Action: protocol.AppPowerStart}))
	// A stop retried after the start that followed it changes nothing.
	if r := ExecuteApps(ctx, master, stop); r.Status != "succeeded" || appsRecord(t, master).Applications[0].Desired != protocol.AppRunning {
		t.Fatalf("a late retry was applied again: %+v", appsRecord(t, master).Applications[0])
	}
	if r := ExecuteApps(ctx, master, appsCommand("app-10", protocol.AppPowerKind, protocol.AppsCommand{AppID: app.ID, Action: protocol.AppPowerRestart})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if got := appsRecord(t, master).Applications[0]; got.Revision != 4 || got.RestartRevision != 4 {
		t.Fatalf("restart = %+v", got)
	}

	switchOff := appsCommand("app-11", protocol.AppsHostKind, protocol.AppsCommand{HostID: "member-1", Enabled: false, ExpectedGeneration: 1})
	if r := ExecuteApps(ctx, master, switchOff); r.Status != "failed" || !strings.Contains(r.Error, "changed since") {
		t.Fatalf("a stale switch was applied: %+v", r)
	}
	switchOff.Apps.ExpectedGeneration = appsRecord(t, master).Generation
	if r := ExecuteApps(ctx, master, switchOff); r.Status != "succeeded" || appsRecord(t, master).HostEnabled("member-1") {
		t.Fatalf("switch = %+v", r)
	}
	if r := ExecuteApps(ctx, master, appsCommand("app-12", protocol.AppsHostKind, protocol.AppsCommand{HostID: "nobody", ExpectedGeneration: appsRecord(t, master).Generation})); r.Status != "failed" {
		t.Fatal("switched a host outside the cluster")
	}

	remove := appsCommand("app-13", protocol.AppRemoveKind, protocol.AppsCommand{AppID: app.ID, DeleteData: true})
	if r := ExecuteApps(ctx, master, remove); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if r := ExecuteApps(ctx, master, remove); r.Status != "succeeded" {
		t.Fatalf("a retried removal failed: %+v", r)
	}
	if r := ExecuteApps(ctx, master, install); r.Status != "succeeded" || len(appsRecord(t, master).Applications) != 0 {
		t.Fatal("an install retried after its application was removed installed it again")
	}
	if a := appsRecord(t, master); len(a.Applications) != 0 || len(a.Removals) != 1 || !a.Removals[0].DeleteData {
		t.Fatalf("removal = %+v", a)
	}
	replica := storedReplica(t, member)
	if replica == nil || replica.Replica.Membership.Apps == nil || len(replica.Replica.Membership.Apps.Removals) != 1 || replica.Replica.Membership.Apps.HostEnabled("member-1") {
		t.Fatal("the member's signed replica lost the applications setting")
	}
}

func TestAppsConnectionNamesAreUnique(t *testing.T) {
	ctx := context.Background()
	master, f := appsLab(t)
	compose := "services:\n  web:\n    image: example/web:1\n"
	install := func(id, name string) protocol.Result {
		return ExecuteApps(ctx, master, appsCommand(id, protocol.AppInstallKind, protocol.AppsCommand{
			Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: compose,
			Settings: &protocol.AppSettings{Name: name, Copies: 1},
		}))
	}
	if r := install("app-1", "Media App"); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if r := install("app-2", "media-app"); r.Status != "failed" || !strings.Contains(r.Error, "same connection name media-app") {
		t.Fatalf("connection-name collision = %+v", r)
	}
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	preview, err := appsDescribe(context.Background(), master, membership, appsRecord(t, master), protocol.AppsQuery{Compose: compose, Settings: &protocol.AppSettings{Name: "media-app", Copies: 1}})
	if err != nil || !slices.ContainsFunc(preview.Problems, func(problem string) bool { return strings.Contains(problem, "same connection name media-app") }) {
		t.Fatalf("describe did not catch the collision: %+v, %v", preview, err)
	}

	app := appsRecord(t, master).Applications[0]
	renamed := *appsSettings("Media Hub")
	renamed.Storage = nil
	if r := ExecuteApps(ctx, master, appsCommand("rename", protocol.AppUpdateKind, protocol.AppsCommand{AppID: app.ID, ExpectedRevision: app.Revision, Settings: &renamed})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if got := appsRecord(t, master).Applications[0].PreviousDNSName; got != "media-app" {
		t.Fatalf("old runtime name was not reserved: %q", got)
	}
	// Its folder on shares was chosen at install from its name and ID; a rename keeps it.
	if got := appsRecord(t, master).Applications[0].Folder; got != protocol.StorageFolder(app.Settings.Name, app.ID) || got != app.Folder || app.Folder == "" {
		t.Fatalf("folder after a rename = %q, installed with %q", got, app.Folder)
	}
	if err := appsRecordDeploy(ctx, master, "cluster-1", app, nil); err != nil {
		t.Fatal(err)
	}
	if got := appsRecord(t, master).Applications[0].PreviousDNSName; got != "media-app" {
		t.Fatalf("a stale deployment acknowledgement released the old name: %q", got)
	}
	secondRename := renamed
	secondRename.Name = "Media Centre"
	preview, err = appsDescribe(context.Background(), master, membership, appsRecord(t, master), protocol.AppsQuery{ApplicationID: app.ID, Settings: &secondRename})
	if err != nil || !slices.ContainsFunc(preview.Problems, func(problem string) bool { return strings.Contains(problem, "still being changed") }) {
		t.Fatalf("describe did not catch an overlapping rename: %+v, %v", preview, err)
	}
	if r := ExecuteApps(ctx, master, appsCommand("second-rename", protocol.AppUpdateKind, protocol.AppsCommand{AppID: app.ID, ExpectedRevision: app.Revision + 1, Settings: &secondRename})); r.Status != "failed" || !strings.Contains(r.Error, "still being changed") {
		t.Fatalf("changed a connection name while its prior deploy was in flight: %+v", r)
	}
	f.deployErr = true
	for range 3 {
		appsPass(ctx, master, f)
	}
	if got := appsRecord(t, master).Applications[0].PreviousDNSName; got != "media-app" {
		t.Fatalf("failed deployment released the old name: %q", got)
	}
	if r := install("old-name-before-deploy", "Media App"); r.Status != "failed" || !strings.Contains(r.Error, "same connection name media-app") {
		t.Fatalf("reused a name still present in Swarm: %+v", r)
	}
	f.deployErr = false
	appsPass(ctx, master, f)
	if got := appsRecord(t, master).Applications[0].PreviousDNSName; got != "" {
		t.Fatalf("converged deployment kept the old name reserved: %q", got)
	}
	if r := install("old-name-after-convergence", "Media App"); r.Status != "succeeded" {
		t.Fatalf("old name was not released after convergence: %+v", r)
	}

	app = appsRecord(t, master).Applications[0]
	if r := ExecuteApps(ctx, master, appsCommand("remove", protocol.AppRemoveKind, protocol.AppsCommand{AppID: app.ID})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if r := install("removed-name", "Media Hub"); r.Status != "failed" || !strings.Contains(r.Error, "already has this name") {
		t.Fatalf("reused a name before removal finished: %+v", r)
	}
}

func TestAppsRefusesLegacyConnectionNameCollisions(t *testing.T) {
	ctx := context.Background()
	master, f := appsLab(t)
	compose := "services:\n  web:\n    image: example/web:1\n"
	for i, name := range []string{"Media App", "Library"} {
		result := ExecuteApps(ctx, master, appsCommand(fmt.Sprintf("install-%d", i), protocol.AppInstallKind, protocol.AppsCommand{
			Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: compose,
			Settings: &protocol.AppSettings{Name: name, Copies: 1},
		}))
		if result.Status != "succeeded" {
			t.Fatal(result)
		}
	}
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications[1].Settings.Name = "media-app"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	appsPass(ctx, master, f)
	if detail := appsPrevious().Detail; !strings.Contains(detail, "more than one application uses connection name media-app") {
		t.Fatalf("legacy collision was not reported: %q", detail)
	}
	if !slices.Equal(f.calls, []string{"info --format {{json .Swarm}}"}) || len(f.deployed) != 0 {
		t.Fatalf("Docker did more than inspect Swarm for port withdrawal: %q", f.calls)
	}
	apps := appsRecord(t, master)
	renamed := apps.Applications[0]
	settings := renamed.Settings
	settings.Name = "Cinema"
	if result := ExecuteApps(ctx, master, appsCommand("repair", protocol.AppUpdateKind, protocol.AppsCommand{AppID: renamed.ID, ExpectedRevision: renamed.Revision, Settings: &settings})); result.Status != "succeeded" {
		t.Fatalf("could not repair legacy collision: %+v", result)
	}
	if got := appsRecord(t, master).Applications[0].PreviousDNSName; got != "media-app" {
		t.Fatalf("repair did not reserve its possibly running old name: %q", got)
	}
	other := appsRecord(t, master).Applications[1]
	if result := ExecuteApps(ctx, master, appsCommand("remove-other", protocol.AppRemoveKind, protocol.AppsCommand{AppID: other.ID})); result.Status != "succeeded" {
		t.Fatal(result)
	}
	f.deployErr = true
	for range 3 {
		appsPass(ctx, master, f)
	}
	if detail := appsPrevious().Detail; strings.Contains(detail, "more than one application uses") {
		t.Fatalf("repaired legacy record remained blocked: %q", detail)
	}
	if record := appsRecord(t, master); len(record.Removals) != 0 || record.Applications[0].PreviousDNSName != "media-app" {
		t.Fatalf("failed repair deployment released the alias after its other holder was removed: %+v", record)
	}
	if result := ExecuteApps(ctx, master, appsCommand("old-name-during-repair", protocol.AppInstallKind, protocol.AppsCommand{
		Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: compose,
		Settings: &protocol.AppSettings{Name: "Media App", Copies: 1},
	})); result.Status != "failed" || !strings.Contains(result.Error, "same connection name media-app") {
		t.Fatalf("reused the repair's old runtime name: %+v", result)
	}
	f.deployErr = false
	for range 3 {
		appsPass(ctx, master, f)
	}
	if record := appsRecord(t, master); record.Applications[0].PreviousDNSName != "" || len(f.deployed) != 1 {
		t.Fatalf("repaired application did not settle: record %+v, deployed %v", record, f.deployed)
	}
}

// fakeCluster plays the master's Docker (appsDocker) and every host's applications engine
// (EnsureHost), sharing one swarm.
type fakeCluster struct {
	mu        sync.Mutex
	running   map[string][]string
	silent    map[string]bool // hosts that do not answer
	failing   map[string]bool // hosts where copies do not start
	calls     []string
	asks      map[string][]protocol.AppsHostRequest
	nodes     map[string]*fakeNode // by host ID, once in the swarm
	deployed  map[string]string
	probes    map[string]string // docker ID -> probe network name
	shared    bool
	deployErr bool
	noLeader  bool // the master manages a swarm whose majority of managers is gone
}

type fakeNode struct {
	manager, drained, docker bool
	label                    string
	labels                   map[string]string
}

func newFakeCluster(t *testing.T) *fakeCluster {
	f := &fakeCluster{running: map[string][]string{}, silent: map[string]bool{}, failing: map[string]bool{}, asks: map[string][]protocol.AppsHostRequest{}, nodes: map[string]*fakeNode{}, deployed: map[string]string{}, probes: map[string]string{}}
	restore := appsDocker
	appsDocker = f.docker
	forget := func() {
		clear(appsRendered)
		clear(appsRestarted)
		appsSwarmID = ""
		appsSeen = appsObservation{}
		appsMoveMu.Lock()
		clear(appsMoveJobs)
		appsMoveMu.Unlock()
	}
	forget() // A test with its own Docker stand-in leaves its last pass behind.
	t.Cleanup(func() {
		appsFetchWork.Wait() // a pass fetches the catalogue beside it, into the test's folder
		appsDocker = restore
		forget()
	})
	return f
}

func (f *fakeCluster) EnsureHost(_ context.Context, _ *Store, hostID string, req protocol.AppsHostRequest) (protocol.AppsHostEngine, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.silent[hostID] {
		return protocol.AppsHostEngine{}, fmt.Errorf("host %s does not answer", hostID)
	}
	f.asks[hostID] = append(f.asks[hostID], req)
	n := f.nodes[hostID]
	if !req.Enabled {
		if n != nil {
			n.docker = false
		}
		return protocol.AppsHostEngine{State: protocol.AppNodeStopped}, nil
	}
	if n == nil && req.Join != nil {
		n = &fakeNode{}
		f.nodes[hostID] = n
	}
	if n == nil {
		return protocol.AppsHostEngine{State: protocol.AppNodeCreating}, nil
	}
	n.docker = true
	e := protocol.AppsHostEngine{State: protocol.AppNodeReady, NodeID: "id-" + hostID, SwarmID: "swarm-1", Manager: n.manager, Running: f.running[hostID]}
	if req.ManagerToken && n.manager {
		e.ManagerToken = "token-manager"
	}
	for _, id := range req.Promote {
		if e.Manager {
			f.nodes[strings.TrimPrefix(id, "id-")].manager = true
		}
	}
	return e, nil
}

func (f *fakeCluster) docker(_ context.Context, stdin []byte, args ...string) ([]byte, error) {
	args = withoutRegistryConfig(args)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, strings.Join(args, " "))
	node := func(id string) *fakeNode { return f.nodes[strings.TrimPrefix(id, "id-")] }
	switch {
	case args[0] == "info":
		m := f.nodes["master-1"]
		if m == nil {
			return []byte(`{"LocalNodeState":"inactive"}`), nil
		}
		if f.noLeader {
			// Docker still calls a manager without a leader's majority ControlAvailable.
			return []byte(`{"NodeID":"id-master-1","LocalNodeState":"active","ControlAvailable":true,"Error":"The swarm does not have a leader.","Cluster":{"ID":""}}`), nil
		}
		return fmt.Appendf(nil, `{"NodeID":"id-master-1","LocalNodeState":"active","ControlAvailable":%v,"Cluster":{"ID":"swarm-1"}}`, m.manager), nil
	case f.noLeader && args[0] == "swarm" && args[1] == "join-token":
		return nil, errors.New("Error response from daemon: rpc error: code = Unknown desc = The swarm does not have a leader.")
	case args[0] == "swarm" && args[1] == "init":
		f.nodes["master-1"] = &fakeNode{manager: true, docker: true}
		f.noLeader = false
	case args[0] == "swarm" && args[1] == "join":
		f.nodes["master-1"] = &fakeNode{manager: args[3] == "token-manager", docker: true}
	case args[0] == "swarm" && args[1] == "join-token":
		return []byte("token-" + args[3] + "\n"), nil
	case args[0] == "node" && args[1] == "ls":
		var out []string
		for _, h := range slices.Sorted(maps.Keys(f.nodes)) {
			n := f.nodes[h]
			if n == nil {
				continue
			}
			status := map[bool]string{true: "Ready", false: "Down"}[n.docker]
			out = append(out, fmt.Sprintf(`{"ID":"id-%s","Hostname":"node-%s","Status":%q,"Availability":%q,"ManagerStatus":%q}`, h, h, status, map[bool]string{true: "Drain", false: "Active"}[n.drained], func() string {
				if !n.manager {
					return ""
				}
				if !n.docker {
					return "Unavailable"
				}
				return "Reachable"
			}()))
		}
		return []byte(strings.Join(out, "\n")), nil
	case args[0] == "node" && args[1] == "inspect":
		var out []string
		for _, id := range args[4:] {
			n := node(id)
			lbls := map[string]string{"nex.host": n.label}
			maps.Copy(lbls, n.labels)
			raw, _ := json.Marshal(lbls)
			out = append(out, fmt.Sprintf(`{"ID":%q,"Spec":{"Labels":%s},"Description":{"Resources":{"MemoryBytes":%d}}}`, id, raw, 8<<30))
		}
		return []byte(strings.Join(out, "\n")), nil
	case args[0] == "node" && args[1] == "update" && args[2] == "--label-add":
		n := node(args[4])
		k, v, _ := strings.Cut(args[3], "=")
		if n.labels == nil {
			n.labels = map[string]string{}
		}
		n.labels[k] = v
		if k == "nex.host" {
			n.label = v
		}
	case args[0] == "node" && args[1] == "update" && args[2] == "--label-rm":
		n := node(args[4])
		delete(n.labels, args[3])
		if args[3] == "nex.host" {
			n.label = ""
		}
	case args[0] == "node" && args[1] == "update" && args[2] == "--availability":
		node(args[4]).drained = args[3] == "drain"
	case args[0] == "node" && (args[1] == "promote" || args[1] == "demote"):
		node(args[2]).manager = args[1] == "promote"
	case args[0] == "network" && args[1] == "ls":
		lines := []string{"did-ingress\tingress\t\t\t"}
		for id, name := range f.probes {
			lines = append(lines, id+"\t"+name+"\t\t\t1")
		}
		return []byte(strings.Join(lines, "\n") + "\n"), nil
	case args[0] == "network" && args[1] == "inspect":
		target := args[len(args)-1]
		if target == appspec.SharedNetworkName && !f.shared {
			return nil, fmt.Errorf("network %s not found", appspec.SharedNetworkName)
		}
		return []byte(`{"Driver":"overlay","Scope":"swarm","Options":{"encrypted":""}}`), nil
	case args[0] == "network" && args[1] == "create":
		name := args[len(args)-1]
		if strings.HasPrefix(name, "nex-sweep-probe-") {
			id := "did-" + name
			f.probes[id] = name
			return []byte(id + "\n"), nil
		}
		f.shared = true
	case args[0] == "network" && args[1] == "rm":
		delete(f.probes, args[len(args)-1])
	case args[0] == "stack" && args[1] == "deploy":
		if f.deployErr {
			return nil, errors.New("deployment failed")
		}
		f.deployed[args[len(args)-1]] = string(stdin)
	case args[0] == "stack" && args[1] == "services":
		stack := args[len(args)-1]
		if _, ok := f.deployed[stack]; !ok {
			return nil, nil
		}
		return []byte(stack + "_" + stack + "_web\n"), nil
	case args[0] == "service" && args[1] == "inspect":
		var out []string
		for _, name := range args[4:] {
			out = append(out, `{"Name":"`+name+`","Image":"example/notes:1.2.3@sha256:`+strings.Repeat("a", 64)+`"}`)
		}
		return []byte(strings.Join(out, "\n") + "\n"), nil
	case args[0] == "service" && args[1] == "ls":
		var out []string
		for stack, rendered := range f.deployed {
			replicas := map[bool]string{false: "1/1", true: "0/1"}[f.failing[pinnedHost(rendered)]]
			out = append(out, `{"ID":"svc-`+stack+`","Name":"`+stack+`_`+stack+`_web","Replicas":"`+replicas+`"}`)
		}
		return []byte(strings.Join(out, "\n")), nil
	case args[0] == "service" && args[1] == "ps":
		var out []string
		for stack, rendered := range f.deployed {
			host := pinnedHost(rendered)
			state := `"CurrentState":"Running 1 minute ago"`
			if f.failing[host] {
				state = `"CurrentState":"Rejected 5 seconds ago","Error":"no such image"`
			}
			out = append(out, `{"ID":"task`+stack[4:]+`","Name":"`+stack+`_`+stack+`_web.1","Node":"node-`+host+`","DesiredState":"Running",`+state+`}`)
		}
		return []byte(strings.Join(out, "\n")), nil
	case args[0] == "stack" && args[1] == "rm":
		delete(f.deployed, args[2])
	}
	return nil, nil
}

// pinnedHost is the host a rendered application's copy runs on: the one it is pinned to.
func pinnedHost(rendered string) string {
	if _, pin, ok := strings.Cut(rendered, "node.labels.nex.host == "); ok {
		return strings.Fields(pin)[0]
	}
	return "master-1"
}

func (f *fakeCluster) saw(prefix string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.ContainsFunc(f.calls, func(c string) bool { return strings.HasPrefix(c, prefix) })
}

func appsLab(t *testing.T) (*Store, *fakeCluster) {
	t.Helper()
	origReserved := localAppSwarmNetworksReserved
	localAppSwarmNetworksReserved = func() bool { return false }
	t.Cleanup(func() { localAppSwarmNetworksReserved = origReserved })
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	setMemberPeerOrigin(t, master, "master-1", "https://192.0.2.10:7443")
	return master, newFakeCluster(t)
}

// Passes start the swarm on the master's own Docker (the overlay off UDP 4789), join and label the
// member, deploy the application with its storage pinned to its host, record what Swarm accepted
// and report it running. A quiet pass changes nothing.
func TestAppsPassFormsTheSwarmAndDeploys(t *testing.T) {
	ctx := context.Background()
	master, f := appsLab(t)
	appsPass(ctx, master, f)
	if len(f.asks) != 0 || len(f.calls) != 0 {
		t.Fatal("Docker was touched before anything was installed")
	}
	if r := ExecuteApps(ctx, master, appsCommand("app-1", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: appsSettings("Notes")})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	for range 3 {
		appsPass(ctx, master, f)
	}
	for _, want := range []string{"swarm init --advertise-addr 192.0.2.10 --listen-addr 192.0.2.10:2377 --data-path-port 4790 --default-addr-pool 172.31.0.0/16", "node update --label-add nex.host=master-1 id-master-1", "node update --label-add nex.host=member-1 id-member-1"} {
		if !f.saw(want) {
			t.Fatalf("missing %q in %q", want, f.calls)
		}
	}
	join := f.asks["member-1"][len(f.asks["member-1"])-1]
	if join.Join == nil || join.Join.Token != "token-worker" || join.Join.Manager != "192.0.2.10:2377" || join.SwarmID != "swarm-1" || join.Advertise != "127.0.0.1" {
		t.Fatalf("member asked %+v", join)
	}
	if f.saw("node promote") {
		t.Fatalf("promoted with two hosts: %q", f.calls)
	}
	app := appsRecord(t, master).Applications[0]
	rendered := f.deployed[app.StackName()]
	if !strings.Contains(rendered, "node.labels.nex.host == master-1") || !strings.Contains(rendered, "nex-"+strings.ReplaceAll(app.ID, "-", "")[:12]+"-config") || !strings.Contains(rendered, "encrypted") {
		t.Fatalf("rendered:\n%s", rendered)
	}
	if p := app.Settings.PublishPorts; p != nil && !*p || !strings.Contains(rendered, "ports:") {
		t.Fatalf("default primary did not publish host ports: %v\n%s", p, rendered)
	}
	if app.DeployedRevision != 1 || app.Digests["example/notes:1.2.3"] != "sha256:"+strings.Repeat("a", 64) {
		t.Fatalf("deployment not recorded: %+v", app)
	}
	membership, _ := Membership(master)
	report := appsReportFor(master, membership)
	if !report.Orchestration || report.Managers != 1 || len(report.Applications) != 1 || report.Applications[0].State != protocol.AppStateRunning || !slices.Equal(report.Applications[0].Hosts, []string{"master-1"}) {
		t.Fatalf("report = %+v", report)
	}
	if copies := report.Applications[0].Copies; !slices.Equal(copies, []protocol.AppCopy{{Task: "task" + app.StackName()[4:], Service: "web", HostID: "master-1"}}) {
		t.Fatalf("copies = %+v", copies)
	}
	// The pass keeps each host's memory for the install form's memory warning.
	if memory := appsPrevious().Memory; !maps.Equal(memory, map[string]int64{"master-1": 8 << 30, "member-1": 8 << 30}) {
		t.Fatalf("memory = %v", memory)
	}
	calls := len(f.calls)
	appsPass(ctx, master, f)
	for _, c := range f.calls[calls:] {
		if strings.Contains(c, "stack deploy") || strings.Contains(c, "swarm init") || strings.Contains(c, "label-add") {
			t.Fatalf("a quiet pass changed something: %q", c)
		}
	}
	// Core restarted: until its first pass, the report does not pass for a look at the applications.
	appsSeen = appsObservation{}
	report = appsReportFor(master, membership)
	if !report.Unobserved || len(report.Applications) != 1 || report.Applications[0].State != protocol.AppStateUnknown || slices.ContainsFunc(report.Hosts, func(h protocol.AppsHostStatus) bool { return h.Node != protocol.AppNodeUnknown }) {
		t.Fatalf("report before the first pass = %+v", report)
	}
	appsPass(ctx, master, f)
	if report = appsReportFor(master, membership); report.Unobserved || !slices.Equal(report.Applications[0].Hosts, []string{"master-1"}) {
		t.Fatalf("report after the first pass = %+v", report)
	}
	// Docker that does not answer the first look leaves the application's place unknown, not empty.
	for _, fails := range []string{"swarm join-token", "service ls", "service ps"} {
		appsSeen = appsObservation{}
		appsDocker = func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
			if strings.HasPrefix(strings.Join(args, " "), fails) {
				return nil, errors.New("docker does not answer")
			}
			return f.docker(ctx, stdin, args...)
		}
		appsPass(ctx, master, f)
		report = appsReportFor(master, membership)
		if report.Unobserved || report.Applications[0].State != protocol.AppStateUnknown || !strings.Contains(report.Detail, "docker does not answer") {
			t.Errorf("%s failed: unobserved %v, state %s, detail %q", fails, report.Unobserved, report.Applications[0].State, report.Detail)
		}
		if fails == "swarm join-token" && report.Hosts[1].Node != protocol.AppNodeUnknown {
			t.Errorf("a host the pass did not reach is %q", report.Hosts[1].Node)
		}
		if _, err := ClusterAppCopyHost(master, app.ID, "task"); err == nil || !strings.Contains(err.Error(), "has not seen what this application runs yet") {
			t.Errorf("%s failed: console answers %v", fails, err)
		}
	}
	appsDocker = f.docker
	appsPass(ctx, master, f)
	if _, err := ClusterAppCopyHost(master, app.ID, "gone"); err == nil || !strings.Contains(err.Error(), "not running now") {
		t.Errorf("console of a copy that ended answers %v", err)
	}
	// A new swarm gets every application again.
	appsSwarmID = "older-swarm"
	appsPass(ctx, master, f)
	if !strings.Contains(f.deployed[app.StackName()], "example/notes:1.2.3@sha256:") {
		t.Fatal("not deployed again, pinned to its digest, into a new swarm")
	}
}

func TestAppsSharedNetworkIsEncrypted(t *testing.T) {
	f := newFakeCluster(t)
	if err := appsEnsureSharedNetwork(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !f.saw("network create --driver overlay --opt encrypted " + appspec.SharedNetworkName) {
		t.Fatalf("network create calls: %q", f.calls)
	}
	creates := func() int {
		n := 0
		for _, call := range f.calls {
			if strings.HasPrefix(call, "network create") {
				n++
			}
		}
		return n
	}
	before := creates()
	if err := appsEnsureSharedNetwork(context.Background()); err != nil {
		t.Fatal(err)
	}
	if creates() != before {
		t.Fatal("recreated an existing shared network", f.calls)
	}
	appsDocker = func(context.Context, []byte, ...string) ([]byte, error) {
		return []byte(`{"Driver":"overlay","Scope":"swarm","Options":{}}`), nil
	}
	if err := appsEnsureSharedNetwork(context.Background()); err == nil || !strings.Contains(err.Error(), "not Core's encrypted swarm overlay") {
		t.Fatalf("accepted an unencrypted shared network: %v", err)
	}
	inspect := 0
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		switch args[0] {
		case "network":
			if args[1] == "inspect" {
				inspect++
				if inspect == 1 {
					return nil, errors.New("network nex-apps not found")
				}
				return []byte(`{"Driver":"bridge","Scope":"local","Options":{}}`), nil
			}
			return nil, errors.New("network with name nex-apps already exists")
		}
		return nil, nil
	}
	if err := appsEnsureSharedNetwork(context.Background()); err == nil || !strings.Contains(err.Error(), "not Core's encrypted swarm overlay") || inspect != 2 {
		t.Fatalf("accepted a raced incompatible network: %v (inspects %d)", err, inspect)
	}
}

// A host switched off hands on its manager role, is drained on one pass and stops Docker on a
// later one. The master never stops its Docker: switched off, it is drained and keeps the control.
func TestAppsSwitchOffDrainsBeforeStopping(t *testing.T) {
	ctx := context.Background()
	master, f := appsLab(t)
	settings := appsSettings("Notes")
	settings.HostIDs = []string{"member-1"}
	_ = ExecuteApps(ctx, master, appsCommand("app-1", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: settings}))
	for range 3 {
		appsPass(ctx, master, f)
	}
	f.nodes["member-1"].manager = true // as if it had been promoted in a larger cluster
	if r := ExecuteApps(ctx, master, appsCommand("app-2", protocol.AppsHostKind, protocol.AppsCommand{HostID: "member-1", ExpectedGeneration: appsRecord(t, master).Generation})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	stopped := func() bool {
		asks := f.asks["member-1"]
		return !asks[len(asks)-1].Enabled
	}
	appsPass(ctx, master, f)
	if f.nodes["member-1"].manager || stopped() {
		t.Fatalf("pass 1: demote first, keep running: %+v", f.nodes["member-1"])
	}
	appsPass(ctx, master, f)
	if !f.nodes["member-1"].drained || stopped() {
		t.Fatalf("pass 2: drain, keep running: %+v", f.nodes["member-1"])
	}
	appsPass(ctx, master, f)
	if !stopped() {
		t.Fatal("pass 3: a drained host that no longer manages must stop Docker")
	}
	if r := ExecuteApps(ctx, master, appsCommand("app-3", protocol.AppsHostKind, protocol.AppsCommand{HostID: "master-1", ExpectedGeneration: appsRecord(t, master).Generation})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	for range 3 {
		appsPass(ctx, master, f)
	}
	if m := f.nodes["master-1"]; !m.drained || !m.manager || !m.docker {
		t.Fatalf("the master must stay a running, drained manager: %+v", m)
	}
	for _, ask := range f.asks["master-1"] {
		if !ask.Enabled {
			t.Fatal("the master was asked to stop its Docker")
		}
	}
}

// A new master that is in no swarm joins the existing one as a manager, with a token from a host
// that manages it, rather than starting a second swarm.
func TestAppsNewMasterJoinsTheExistingSwarm(t *testing.T) {
	ctx := context.Background()
	master, f := appsLab(t)
	f.nodes["member-1"] = &fakeNode{manager: true, docker: true, label: "member-1"}
	_ = ExecuteApps(ctx, master, appsCommand("app-1", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: appsSettings("Notes")}))
	appsPass(ctx, master, f)
	if f.saw("swarm init") || !f.saw("swarm join --token token-manager --advertise-addr 192.0.2.10") {
		t.Fatalf("calls %q", f.calls)
	}
	appsPass(ctx, master, f)
	if len(f.deployed) != 1 {
		t.Fatal("the joined master did not deploy")
	}
}

// A master in no swarm does not start a new one while another host does not answer: that host may
// still run copies in the old swarm. It waits, then proceeds.
func TestAppsNewSwarmWaitsForSilentHosts(t *testing.T) {
	ctx := context.Background()
	master, f := appsLab(t)
	if err := appsMarkSwarmEver(master); err != nil {
		t.Fatal(err)
	}
	f.silent["member-1"] = true
	_ = ExecuteApps(ctx, master, appsCommand("app-1", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: appsSettings("Notes")}))
	for range appsNoControlPasses {
		appsPass(ctx, master, f)
	}
	if f.saw("swarm init") {
		t.Fatal("started a second swarm while a host was silent")
	}
	for range appsNoControlPasses * 4 {
		appsPass(ctx, master, f)
	}
	if !f.saw("swarm init") {
		t.Fatal("never proceeded")
	}
}

// A master that still manages a swarm whose other managers are gone has no leader. It reports
// the plain message, waits for the silent hosts, then rebuilds the swarm alone and deploys again.
func TestAppsMasterWithoutALeaderRebuildsTheSwarm(t *testing.T) {
	ctx := context.Background()
	master, f := appsLab(t)
	if err := appsMarkSwarmEver(master); err != nil {
		t.Fatal(err)
	}
	_ = ExecuteApps(ctx, master, appsCommand("app-1", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: appsSettings("Notes")}))
	f.nodes["master-1"] = &fakeNode{manager: true, docker: true, label: "master-1"}
	f.noLeader, f.silent["member-1"] = true, true
	appsPass(ctx, master, f)
	if detail := appsPrevious().Detail; !strings.Contains(detail, "too few of its manager hosts answer") {
		t.Fatalf("detail %q", detail)
	}
	for range appsNoControlPasses * 5 {
		appsPass(ctx, master, f)
	}
	if !f.saw("swarm init --force-new-cluster --advertise-addr 192.0.2.10 --listen-addr 192.0.2.10:2377") {
		t.Fatalf("never rebuilt the swarm: %q", f.calls)
	}
	appsPass(ctx, master, f)
	if len(f.deployed) != 1 {
		t.Fatal("the rebuilt swarm did not deploy the application")
	}
}

// When the last application is removed, Docker stops on every host, the master's included.
func TestAppsStopDockerWhenNothingIsInstalled(t *testing.T) {
	ctx := context.Background()
	master, f := appsLab(t)
	origStatus := appsNetworkPolicyStatus
	appsNetworkPolicyStatus = func(_ context.Context, _ *Store, m protocol.ClusterMember) (protocol.ClusterUpdateHostStatus, error) {
		return protocol.ClusterUpdateHostStatus{HostID: m.HostID}, nil
	}
	t.Cleanup(func() { appsNetworkPolicyStatus = origStatus })
	_ = ExecuteApps(ctx, master, appsCommand("app-1", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: appsSettings("Notes")}))
	for range 3 {
		appsPass(ctx, master, f)
	}
	app := appsRecord(t, master).Applications[0]
	_ = ExecuteApps(ctx, master, appsCommand("app-2", protocol.AppRemoveKind, protocol.AppsCommand{AppID: app.ID}))
	appsPass(ctx, master, f) // removes the stack
	appsPass(ctx, master, f) // nothing left
	for _, h := range []string{"master-1", "member-1"} {
		asks := f.asks[h]
		if asks[len(asks)-1].Enabled {
			t.Fatalf("%s still runs Docker", h)
		}
	}
	calls := len(f.calls)
	appsPass(ctx, master, f)
	if len(f.calls) != calls {
		t.Fatal("a cluster with nothing installed still used Docker")
	}
}

func TestAppsBinds(t *testing.T) {
	apps := protocol.ClusterApps{Applications: []protocol.Application{
		{ID: "11111111-1111-4111-8111-111111111111", Folder: "Notes-11111111-1111-4111-8111-111111111111", Settings: protocol.AppSettings{Storage: []protocol.AppStorage{{Variable: "DATA", Target: "nfs-1"}, {Variable: "CONFIG", Target: protocol.AppStorageHost}}, HostIDs: []string{"a"}}},
		{ID: "22222222-2222-4222-8222-222222222222", Settings: protocol.AppSettings{Storage: []protocol.AppStorage{{Variable: "MEDIA", Target: "smb-1", Path: "films"}}}},
	}}
	// Folders are beneath each share's registered directory, the folder Browse files lists.
	directories := map[string]string{"nfs-1": "", "smb-1": "team/media"}
	got := appsBindsFor(apps, directories, "b")
	if len(got) != 1 || got[0] != (protocol.AppsBind{Name: appspec.StorageBindName("22222222-2222-4222-8222-222222222222", protocol.AppStorage{Variable: "MEDIA", Target: "smb-1", Path: "films"}), StorageID: "smb-1", Directory: "team/media", Path: "films"}) {
		t.Fatalf("host b binds = %+v", got)
	}
	if got := appsBindsFor(apps, directories, "a"); len(got) != 2 || got[0].Path != "nex/apps/Notes-11111111-1111-4111-8111-111111111111/DATA" || got[0].Directory != "" {
		t.Fatalf("host a binds = %+v", got)
	}
	// A share the master does not know is never bound somewhere else.
	if got := appsBindsFor(apps, map[string]string{"nfs-1": ""}, "b"); len(got) != 0 {
		t.Fatalf("bound a folder on an unknown share: %+v", got)
	}
}

// An incomplete read of the master's storage registrations is not a removed share: hosts are not
// asked to drop their application folders.
func TestAppsKeepBindsWhileSharesUnreadable(t *testing.T) {
	ctx := context.Background()
	s, f := appsLab(t)
	r := ExecuteApps(ctx, s, appsCommand("install", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: appsSettings("Notes")}))
	if r.Status != "succeeded" {
		t.Fatal(r)
	}
	for range 3 {
		appsPass(ctx, s, f)
	}
	asked := len(f.asks["member-1"])
	if asked == 0 {
		t.Fatal("the member was never asked")
	}
	journal := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(journal, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(journal, "broken.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	appsPass(ctx, s, f)
	if len(f.asks["member-1"]) != asked {
		t.Fatal("asked a host to change its binds from an incomplete read of the master's shares")
	}
}

func TestAppsState(t *testing.T) {
	running := protocol.Application{Desired: protocol.AppRunning, Revision: 2, DeployedRevision: 2}
	for name, c := range map[string]struct {
		app  protocol.Application
		seen appsSeenApp
		orch bool
		want string
	}{
		"stopped":      {protocol.Application{Desired: protocol.AppStopped}, appsSeenApp{}, true, protocol.AppStateStopped},
		"running":      {running, appsSeenApp{Running: 2, Wanted: 2}, true, protocol.AppStateRunning},
		"degraded":     {running, appsSeenApp{Running: 1, Wanted: 2}, true, protocol.AppStateDegraded},
		"failed":       {running, appsSeenApp{Wanted: 1, Error: "no such image"}, true, protocol.AppStateFailed},
		"deploying":    {protocol.Application{Desired: protocol.AppRunning, Revision: 3, DeployedRevision: 2}, appsSeenApp{}, true, protocol.AppStateStarting},
		"deploy error": {protocol.Application{Desired: protocol.AppRunning, Revision: 3, DeployedRevision: 2}, appsSeenApp{Error: "refused"}, true, protocol.AppStateFailed},
		"no control":   {running, appsSeenApp{}, false, protocol.AppStateUnknown},
	} {
		if got := appsState(c.app, c.seen, c.orch); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

// Core builds the form from a pasted file, checks settings against the cluster and renders them
// with passwords hidden; a member does not answer.
func TestAppsDescribe(t *testing.T) {
	ctx := context.Background()
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	share, foreign := labSharedStorage(t), labSharedStorage(t)
	foreign.ID, foreign.ClusterID = "repo-2", "other-cluster"
	writeAppliedClusterStorage(t, master, share)
	writeAppliedClusterStorage(t, master, foreign)
	compose := appsCompose + "    environment:\n      SECRET: ${SECRET}\n      CONNECTION: 'prefix-${SECRET}-${SECRET}-suffix'\n      VISIBLE: ${VISIBLE}\n"
	compose = strings.Replace(compose, "    PORT: Web port\n", "    PORT: Web port\n    SECRET: {label: Secret, type: password}\n", 1)
	request := func(s *Store, settings *protocol.AppSettings) protocol.ClusterResult {
		return ExecuteAppsRequest(ctx, s, protocol.ClusterRequest{RequestID: "r-1", ClusterID: "cluster-1", HostID: s.State.HostID, Action: protocol.AppsRequestDescribe, Apps: &protocol.AppsQuery{Compose: compose, Settings: settings}})
	}
	if r := request(member, nil); r.Status != "failed" {
		t.Fatalf("a member answered: %+v", r)
	}
	r := request(master, nil)
	if r.Status != "succeeded" || r.Apps == nil || r.Apps.Form == nil {
		t.Fatal(r)
	}
	form := r.Apps.Form
	kinds := map[string]string{}
	for _, f := range form.Fields {
		kinds[f.Variable] = f.Kind
	}
	if kinds["CONFIG"] != protocol.AppFieldStorage || kinds["PORT"] != protocol.AppFieldPort || kinds["SECRET"] != protocol.AppFieldPassword || len(form.Hosts) != 2 || form.StorageTargets[0].ID != protocol.AppStorageHost {
		t.Fatalf("form = %+v", form)
	}
	// The master's registered shares are offered; another cluster's are not.
	if len(form.StorageTargets) != 2 || form.StorageTargets[1] != (protocol.AppStorageTarget{ID: "repo-1", Name: "shared", Kind: protocol.StorageKindNFS}) {
		t.Fatalf("storage targets = %+v", form.StorageTargets)
	}
	settings := appsSettings("Notes")
	for _, secret := range []string{"pw", "sample-answer", "test$\"quote\nback\\slash"} {
		settings.Answers = map[string]string{"SECRET": secret, "VISIBLE": "keep-" + secret}
		r := request(master, settings)
		if r.Status != "succeeded" || r.Apps == nil || r.Apps.Form == nil {
			t.Fatal("Describe failed")
		}
		form = r.Apps.Form
		if len(form.Problems) != 0 || form.Failover == "" {
			t.Fatal("valid settings were refused")
		}
		env := appsRenderedEnv(t, form.Rendered)
		if env["SECRET"] != "********" || env["CONNECTION"] != "prefix-********-********-suffix" || env["VISIBLE"] != strings.ReplaceAll(settings.Answers["VISIBLE"], "$", "$$") {
			t.Fatal("Describe did not mask only the password substitutions")
		}
	}
	settings.Copies = 3
	if form = request(master, settings).Apps.Form; len(form.Problems) == 0 || form.Rendered != "" {
		t.Fatal("copies on a single-copy app were accepted")
	}
}

func appsRenderedEnv(t *testing.T, rendered string) map[string]string {
	t.Helper()
	var doc struct {
		Services map[string]struct {
			Environment map[string]string
		}
	}
	if err := yaml.Unmarshal([]byte(rendered), &doc); err != nil || len(doc.Services) != 1 {
		t.Fatal("expected rendered Compose with one service")
	}
	for _, service := range doc.Services {
		return service.Environment
	}
	return nil
}

// An edit sends passwords back blank, because reports never carry them; Core keeps the recorded value.
func TestAppsEditKeepsBlankPasswords(t *testing.T) {
	ctx := context.Background()
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	compose := strings.Replace(appsCompose, "    PORT: Web port\n", "    PORT: Web port\n    SECRET: {label: Secret, type: password}\n", 1) + "    environment:\n      SECRET: ${SECRET}\n"
	settings := appsSettings("Notes")
	settings.Answers = map[string]string{"SECRET": "pw"}
	if r := ExecuteApps(ctx, master, appsCommand("app-1", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: compose, Settings: settings})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	app := appsRecord(t, master).Applications[0]
	if appsRedacted(app).Settings.Answers["SECRET"] != "" {
		t.Fatal("a report carries the password")
	}
	edited := appsRedacted(app).Settings
	edited.Tags = []string{"notes"}
	r := ExecuteAppsRequest(ctx, master, protocol.ClusterRequest{RequestID: "edit-preview", ClusterID: "cluster-1", HostID: master.State.HostID, Action: protocol.AppsRequestDescribe, Apps: &protocol.AppsQuery{ApplicationID: app.ID, Settings: &edited}})
	if r.Status != "succeeded" || r.Apps == nil || r.Apps.Form == nil {
		t.Fatal("Describe failed for the saved application")
	}
	form := r.Apps.Form
	if form.Current == nil || form.Current.Answers["SECRET"] != "" || len(form.Problems) != 0 || appsRenderedEnv(t, form.Rendered)["SECRET"] != "********" {
		t.Fatal("edit preview did not mask the saved password")
	}
	if r := ExecuteApps(ctx, master, appsCommand("app-2", protocol.AppUpdateKind, protocol.AppsCommand{AppID: app.ID, ExpectedRevision: 1, Settings: &edited})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	app = appsRecord(t, master).Applications[0]
	if app.Settings.Answers["SECRET"] != "pw" || len(app.Settings.Tags) != 1 {
		t.Fatal("the edit did not retain the saved password and apply the tag")
	}
	deploy, err := appsRender(app, appspec.RenderInput{})
	if err != nil || appsRenderedEnv(t, deploy)["SECRET"] != "pw" {
		t.Fatal("deploy did not use the saved password")
	}
}

func TestAppsWebAddress(t *testing.T) {
	for link, want := range map[string]string{"https://example.org/app": "https://example.org/app", "http://example.org": "http://example.org", "javascript:alert(1)": "", "data:text/html,x": "", "//example.org": "", "": ""} {
		if got := appsWebAddress(link); got != want {
			t.Errorf("%q: %q", link, got)
		}
	}
}

// Removal must collect fresh, successful observations even from switched-off hosts.
type removalHost struct {
	engine   protocol.AppsHostEngine
	err      error
	requests []protocol.AppsHostRequest
}

func (h *removalHost) EnsureHost(_ context.Context, _ *Store, _ string, req protocol.AppsHostRequest) (protocol.AppsHostEngine, error) {
	h.requests = append(h.requests, req)
	return h.engine, h.err
}
func TestAppsRemovalWaitsForPositiveStopProof(t *testing.T) {
	for _, mode := range []string{"unreachable", "running", "error", "unknown", "failed", "creating", "stopped", "disabled", "master-off"} {
		t.Run(mode, func(t *testing.T) {
			s, _ := appsLab(t)
			app := protocol.Application{ID: "11111111-1111-4111-8111-111111111111"}
			h := &removalHost{engine: protocol.AppsHostEngine{State: protocol.AppNodeReady}}
			switch mode {
			case "unreachable":
				h.err = fmt.Errorf("unreachable")
			case "running":
				h.engine.Running = []string{app.StackName()}
			case "error":
				h.engine.Error = "inspection failed"
			case "unknown":
				h.engine.State = protocol.AppNodeUnknown
			case "failed":
				h.engine.State = protocol.AppNodeFailed
			case "creating":
				h.engine.State = protocol.AppNodeCreating
			case "stopped", "disabled", "master-off":
				h.engine.State = protocol.AppNodeStopped
			}
			requests := map[string]protocol.AppsHostRequest{"master-1": {Enabled: true}}
			if mode == "disabled" || mode == "master-off" {
				clear(requests)
			}
			seen := appsObservation{Hosts: map[string]protocol.AppsHostEngine{"master-1": h.engine}}
			removal := protocol.AppRemoval{Application: app, DeleteData: true}
			finish := func() error {
				return appsFinishRemoval(context.Background(), s, h, []string{"master-1"}, requests, removal, &seen)
			}
			if err := finish(); err == nil {
				t.Fatal("removal completed without positive proof")
			}
			for _, req := range h.requests {
				if req.RemoveVolumes != "" {
					t.Fatal("deleted volumes before positive proof")
				}
			}
			// A retry after the host recovers must finish, regardless of the old observation.
			h.err = nil
			h.engine = protocol.AppsHostEngine{State: protocol.AppNodeReady}
			if err := finish(); err != nil {
				t.Fatal(err)
			}
			if len(h.requests) == 0 || h.requests[len(h.requests)-1].RemoveVolumes == "" {
				t.Fatal("retry did not remove volumes")
			}
		})
	}
}

func TestAppsStorageEditsChangeTaskSpec(t *testing.T) {
	app := protocol.Application{ID: "11111111-1111-4111-8111-111111111111", Compose: appsCompose, Settings: *appsSettings("Notes")}
	app.Settings.Storage[0] = protocol.AppStorage{Variable: "CONFIG", Target: "share-a", Path: "old"}
	render := func() string {
		out, err := appsRender(app, appspec.RenderInput{Hosts: []string{"master-1"}})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	mounts := func(out string) string {
		// The bind source is part of Swarm's task template.
		var doc struct {
			Services map[string]struct{ Volumes any }
		}
		if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(doc.Services[appspec.RenderedServiceName(app.ID, "web")].Volumes)
		return string(b)
	}
	old := mounts(render())
	app.Settings.Storage[0].Path = "new"
	moved := mounts(render())
	if moved == old {
		t.Fatal("folder edit did not change the container task spec")
	}
	app.Settings.Storage[0].Target = "share-b"
	rebound := mounts(render())
	if rebound == moved {
		t.Fatal("share edit did not change the container task spec")
	}
	app.Settings.Name = "Renamed"
	app.Settings.Tags = []string{"tag"}
	app.Revision++
	clear(appsRendered) // simulate restart before deployment acknowledgement
	if mounts(render()) != rebound {
		t.Fatal("metadata or retry changed storage task identity")
	}
}

func TestAppsManagersConvergeAfterSwitchOff(t *testing.T) {
	s, f := appsLab(t)
	hosts := []string{"master-1", "member-1", "member-2"}
	seen := appsObservation{Hosts: map[string]protocol.AppsHostEngine{}, Managers: map[string]bool{}, Hostnames: map[string]string{}}
	for _, h := range hosts {
		f.nodes[h] = &fakeNode{manager: true, docker: true, label: h}
		seen.Hosts[h] = protocol.AppsHostEngine{State: protocol.AppNodeReady, NodeID: "id-" + h, SwarmID: "swarm-1"}
	}
	a := protocol.ClusterApps{Hosts: map[string]protocol.AppsHost{"member-2": {Enabled: false}}}
	for range 3 {
		clear(seen.Managers)
		if err := appsTendSwarm(context.Background(), s, hosts, a, "swarm-1", map[string]bool{}, &seen); err != nil {
			t.Fatal(err)
		}
	}
	if !f.nodes["master-1"].manager || f.nodes["member-1"].manager || f.nodes["member-2"].manager {
		t.Fatalf("wrong managers: %+v", seen.Managers)
	}
	calls := len(f.calls)
	if err := appsTendSwarm(context.Background(), s, hosts, a, "swarm-1", map[string]bool{}, &seen); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.calls[calls:] {
		if strings.Contains(c, "demote") || strings.Contains(c, "promote") {
			t.Fatal("quiet pass changed managers", c)
		}
	}
}

func TestAppsRemovalRemainsDurableAcrossRetry(t *testing.T) {
	ctx := context.Background()
	s, f := appsLab(t)
	r := ExecuteApps(ctx, s, appsCommand("install", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: appsSettings("Notes")}))
	if r.Status != "succeeded" {
		t.Fatal(r)
	}
	for range 3 {
		appsPass(ctx, s, f)
	}
	app := appsRecord(t, s).Applications[0]
	r = ExecuteApps(ctx, s, appsCommand("remove", protocol.AppRemoveKind, protocol.AppsCommand{AppID: app.ID, DeleteData: true}))
	if r.Status != "succeeded" {
		t.Fatal(r)
	}
	f.silent["member-1"] = true
	for range 2 {
		appsPass(ctx, s, f)
	}
	if len(appsRecord(t, s).Removals) != 1 {
		t.Fatal("forgot removal while host unreachable")
	}
	for _, asks := range f.asks {
		for _, req := range asks {
			if req.RemoveVolumes != "" {
				t.Fatal("deleted before all hosts confirmed")
			}
		}
	}
	appsSeen = appsObservation{} // restart loses observations, not the durable pending removal
	clear(appsRendered)
	f.silent["member-1"] = false
	f.running["member-1"] = []string{app.StackName()}
	appsPass(ctx, s, f)
	if len(appsRecord(t, s).Removals) != 1 {
		t.Fatal("forgot removal while host still running")
	}
	f.running["member-1"] = nil
	appsPass(ctx, s, f)
	if len(appsRecord(t, s).Removals) != 0 {
		t.Fatal("recovery did not finish removal")
	}
}

// An ejected host that is a manager leaves its swarm only once it is a worker, so the
// master must demote a host that left the cluster and then remove its node.
func TestAppsDemotesThenRemovesAManagerThatLeftTheCluster(t *testing.T) {
	s, f := appsLab(t)
	hosts := []string{"master-1", "member-1"}
	seen := appsObservation{Hosts: map[string]protocol.AppsHostEngine{}, Managers: map[string]bool{}, Hostnames: map[string]string{}}
	for _, h := range hosts {
		f.nodes[h] = &fakeNode{manager: h == "master-1", docker: true, label: h}
		seen.Hosts[h] = protocol.AppsHostEngine{State: protocol.AppNodeReady, NodeID: "id-" + h, SwarmID: "swarm-1"}
	}
	f.nodes["gone-1"] = &fakeNode{manager: true, docker: true, label: "gone-1"}
	a := protocol.ClusterApps{Hosts: map[string]protocol.AppsHost{"member-1": {Enabled: true}}}
	for range 2 {
		clear(seen.Managers)
		if err := appsTendSwarm(context.Background(), s, hosts, a, "swarm-1", map[string]bool{}, &seen); err != nil {
			t.Fatal(err)
		}
	}
	if f.nodes["gone-1"].manager || !f.saw("node rm --force id-gone-1") {
		t.Fatalf("the departed manager was not demoted and removed: %q", f.calls)
	}
}

func TestAppsManagerChangesWaitForQuorum(t *testing.T) {
	for _, down := range []int{1, 2} {
		t.Run(fmt.Sprint(down), func(t *testing.T) {
			s, f := appsLab(t)
			hosts := []string{"master-1", "member-1", "member-2"}
			seen := appsObservation{Hosts: map[string]protocol.AppsHostEngine{}, Managers: map[string]bool{}, Hostnames: map[string]string{}}
			for i, h := range hosts {
				f.nodes[h] = &fakeNode{manager: true, docker: i < 3-down, label: h}
				seen.Hosts[h] = protocol.AppsHostEngine{State: protocol.AppNodeReady, NodeID: "id-" + h, SwarmID: "swarm-1"}
			}
			// The unavailable member remains enabled: dropping a reachable manager would lose quorum.
			a := protocol.ClusterApps{Hosts: map[string]protocol.AppsHost{"member-1": {Enabled: false}}}
			if err := appsTendSwarm(context.Background(), s, hosts, a, "swarm-1", map[string]bool{}, &seen); err != nil {
				t.Fatal(err)
			}
			if f.saw("node demote id-member-1") || down == 2 && f.saw("node demote") {
				t.Fatal("attempted unsafe demotion", f.calls)
			}
			for _, n := range f.nodes {
				n.docker = true
			}
			for range 2 {
				clear(seen.Managers)
				if err := appsTendSwarm(context.Background(), s, hosts, a, "swarm-1", map[string]bool{}, &seen); err != nil {
					t.Fatal(err)
				}
			}
			for h, n := range f.nodes {
				if n.manager != (h == "master-1") {
					t.Fatal("did not converge after quorum recovered", h)
				}
			}
		})
	}
}

func TestAppsStorageDeployWithReturningHost(t *testing.T) {
	ctx := context.Background()
	s, f := appsLab(t)
	r := ExecuteApps(ctx, s, appsCommand("install", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: appsSettings("Notes")}))
	if r.Status != "succeeded" {
		t.Fatal(r)
	}
	for range 3 {
		appsPass(ctx, s, f)
	}
	app := appsRecord(t, s).Applications[0]
	before := f.deployed[app.StackName()]
	if err := changeClusterApps(ctx, s, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications[0].Settings.HostIDs = nil
		a.Applications[0].Settings.Storage[0] = protocol.AppStorage{Variable: "CONFIG", Target: "share-a", Path: "new"}
		a.Applications[0].Revision++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.silent["member-1"] = true
	clear(appsRendered)
	appsPass(ctx, s, f)
	if f.deployed[app.StackName()] == before {
		t.Fatal("unreachable worker blocked Swarm deployment")
	}
	desired := appsRecord(t, s).Applications[0]
	bind := appsBindsFor(appsRecord(t, s), map[string]string{"share-a": ""}, "member-1")[0]
	if !strings.Contains(f.deployed[app.StackName()], "/var/lib/nex/apps/binds/"+bind.Name) {
		t.Fatal("task does not use returning host's new bind path")
	}
	expected := appspec.StorageBindName(desired.ID, desired.Settings.Storage[0])
	if bind.Name != expected {
		t.Fatal("host and task disagree on storage identity")
	}
	f.silent["member-1"] = false
	appsPass(ctx, s, f)
	if f.deployed[app.StackName()] == before {
		t.Fatal("did not deploy after host recovered")
	}
	calls := len(f.calls)
	appsPass(ctx, s, f)
	for _, c := range f.calls[calls:] {
		if strings.HasPrefix(c, "stack deploy") {
			t.Fatal("quiet pass redeployed")
		}
	}
}

func TestAppsManagerReplacementWaitsUntilReady(t *testing.T) {
	s, f := appsLab(t)
	hosts := []string{"master-1", "member-1", "member-2", "member-3"}
	seen := appsObservation{Hosts: map[string]protocol.AppsHostEngine{}, Managers: map[string]bool{}, Hostnames: map[string]string{}}
	for i, h := range hosts {
		f.nodes[h] = &fakeNode{manager: i < 3, docker: true, label: h}
		seen.Hosts[h] = protocol.AppsHostEngine{State: protocol.AppNodeReady, NodeID: "id-" + h, SwarmID: "swarm-1"}
	}
	a := protocol.ClusterApps{Hosts: map[string]protocol.AppsHost{"member-2": {Enabled: false}}}
	e := seen.Hosts["member-3"]
	e.Error = "engine failed"
	seen.Hosts["member-3"] = e
	tend := func() {
		clear(seen.Managers)
		if err := appsTendSwarm(context.Background(), s, hosts, a, "swarm-1", map[string]bool{}, &seen); err != nil {
			t.Fatal(err)
		}
	}
	tend()
	if f.saw("node promote") || f.saw("node demote") {
		t.Fatal("replaced a manager using an errored host")
	}
	e.Error = ""
	seen.Hosts["member-3"] = e
	tend()
	if !f.nodes["member-3"].manager || !f.nodes["member-2"].manager {
		t.Fatal("must promote before demoting")
	}
	tend()
	if f.nodes["member-2"].manager || !f.nodes["master-1"].manager || !f.nodes["member-1"].manager || !f.nodes["member-3"].manager {
		t.Fatal("did not converge to three enabled managers")
	}
}

func TestAppsRemovalDoesNotEnableDisabledMember(t *testing.T) {
	s, _ := appsLab(t)
	h := &removalHost{engine: protocol.AppsHostEngine{State: protocol.AppNodeReady}}
	removal := protocol.AppRemoval{Application: protocol.Application{ID: "11111111-1111-4111-8111-111111111111"}, DeleteData: true}
	for range 2 {
		seen := appsObservation{Hosts: map[string]protocol.AppsHostEngine{}}
		if err := appsFinishRemoval(context.Background(), s, h, []string{"member-1"}, nil, removal, &seen); err == nil {
			t.Fatal("disabled member incorrectly confirmed stopped")
		}
	}
	if len(h.requests) != 0 {
		t.Fatal("cleanup changed disabled host's durable switch", h.requests)
	}
}

func TestAppsRefuseExternalAndMalformedCatalogueInstalls(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	joinPeerMember(t, s, peerStore(t, "member-1", "other-cluster"))
	for _, source := range []protocol.AppSource{
		{Kind: protocol.AppSourceCatalogue, CatalogueID: "external", AppID: "notes"},
		{Kind: protocol.AppSourceCatalogue, CatalogueID: "../official", AppID: "notes"},
		{Kind: protocol.AppSourceCatalogue, CatalogueID: "official", AppID: "../notes"},
		{Kind: protocol.AppSourceCustom, CatalogueID: "external", AppID: "notes"},
	} {
		cmd := appsCommand("bad-source", protocol.AppInstallKind, protocol.AppsCommand{Source: source, Settings: appsSettings("Notes")})
		if r := ExecuteApps(context.Background(), s, cmd); r.Status != "failed" {
			t.Fatalf("installed %+v: %+v", source, r)
		}
	}
	if r := ExecuteApps(context.Background(), s, appsCommand("old-command", "apps-catalogues", protocol.AppsCommand{})); r.Status != "failed" {
		t.Fatalf("accepted removed command: %+v", r)
	}
	if a := appsRecord(t, s); len(a.Applications) != 0 || a.Generation != 0 {
		t.Fatalf("refused requests changed state: %+v", a)
	}
	if _, _, err := appsCataloguePackage(s, "external", "notes", ""); err == nil {
		t.Fatal("package lookup accepted an external catalogue")
	}
}

// A new application gets the first of its folder names that holds nothing on its shares, and none
// when all of them hold files. Before the fix the choice answered the busy name.
func TestAppsFreeFolderFailsWhenEveryNameHoldsFiles(t *testing.T) {
	if !appsMounted("/dev/shm") {
		t.Skip("needs a mounted /dev/shm to stand in for a share")
	}
	t.Cleanup(vmhost.ManagedStorageReadyForTests())
	s := testStore(t)
	share, err := os.MkdirTemp("/dev/shm", "nex-apps-folder-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(share) })
	journal := filepath.Join(s.dir, vmhost.JournalDir)
	if err = os.MkdirAll(journal, 0700); err != nil {
		t.Fatal(err)
	}
	writeManagedJournal(t, journal, "storage-1", protocol.Command{OperationID: "storage-1", Kind: "storage-register", Storage: &protocol.StorageRegistration{
		ID: "shm", ClusterID: "cluster-1", HostID: "host-1", Name: "Share", Kind: protocol.StorageKindNFS,
		Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export", Directory: filepath.Base(share)}}}})
	oldRoot := storageMountRoot
	storageMountRoot = "/dev"
	t.Cleanup(func() { storageMountRoot = oldRoot })
	id := "11111111-1111-4111-8111-111111111111"
	app := protocol.Application{ID: id, Settings: protocol.AppSettings{Name: "Notes", Storage: []protocol.AppStorage{{Variable: "DATA", Target: "shm"}}}}
	folder := protocol.StorageFolder("Notes", id)
	if got, err := appsFreeFolder(s, app, folder); err != nil || got != folder {
		t.Fatalf("an empty share answered %q, %v", got, err)
	}
	for n := 0; n <= protocol.MaxStorageFolderNumber; n++ {
		name := folder
		if n > 0 {
			name = protocol.NumberedStorageFolder(folder, n)
		}
		dir := filepath.Join(share, protocol.NexShareAppsDir, name)
		if err = os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, "left"), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := appsFreeFolder(s, app, folder); err == nil {
		t.Fatalf("every name holds files, yet the application got %q", got)
	}
}
