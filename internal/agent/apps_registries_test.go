// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const registrySecret = "hunter2-registry-token"

func registryCommand(id, kind string, generation uint64, r protocol.AppRegistry) protocol.Command {
	return appsCommand(id, kind, protocol.AppsCommand{Registry: &r, ExpectedGeneration: generation})
}

// The sign-ins are the master's record, applied once per operation under the generation, kept
// across an edit that leaves the password blank, carried in the replica and never reported.
func TestAppsRegistriesAreRecordedOnceAndNeverReported(t *testing.T) {
	ctx := context.Background()
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	gen := func() uint64 { return appsRecord(t, master).Generation }

	add := registryCommand("reg-1", protocol.AppsRegistryKind, gen(), protocol.AppRegistry{Server: "registry.example.com:5000", Username: "builder", Password: registrySecret})
	if r := ExecuteApps(ctx, master, add); r.Status != "succeeded" {
		t.Fatal(r)
	}
	after := gen()
	if r := ExecuteApps(ctx, master, add); r.Status != "succeeded" || gen() != after {
		t.Fatalf("a retried add was applied again: %+v, generation %d", r, gen())
	}
	if got := appsRecord(t, master).Registries; len(got) != 1 || got[0] != (protocol.AppRegistry{Server: "registry.example.com:5000", Username: "builder", Password: registrySecret}) {
		t.Fatalf("recorded %+v", got)
	}

	stale := registryCommand("reg-2", protocol.AppsRegistryKind, after-1, protocol.AppRegistry{Server: "registry.example.com:5000", Username: "other"})
	if r := ExecuteApps(ctx, master, stale); r.Status != "failed" || !strings.Contains(r.Error, "changed since") {
		t.Fatalf("a stale edit was applied: %+v", r)
	}
	// A blank password keeps the recorded one.
	rename := registryCommand("reg-3", protocol.AppsRegistryKind, gen(), protocol.AppRegistry{Server: "registry.example.com:5000", Username: "deployer"})
	if r := ExecuteApps(ctx, master, rename); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if got := appsRecord(t, master).Registries; len(got) != 1 || got[0].Username != "deployer" || got[0].Password != registrySecret {
		t.Fatalf("after an edit without a password: %+v", got)
	}
	if r := ExecuteApps(ctx, master, registryCommand("reg-4", protocol.AppsRegistryKind, gen(), protocol.AppRegistry{Server: "docker.io", Username: "hub"})); r.Status != "failed" || !strings.Contains(r.Error, "needs its password") {
		t.Fatalf("a new registry without a password: %+v", r)
	}
	hub := registryCommand("reg-5", protocol.AppsRegistryKind, gen(), protocol.AppRegistry{Server: "docker.io", Username: "hub", Password: "hub-" + registrySecret})
	if r := ExecuteApps(ctx, master, hub); r.Status != "succeeded" {
		t.Fatal(r)
	}
	// The same address again changes that registry; it is never listed twice.
	if r := ExecuteApps(ctx, master, registryCommand("reg-6", protocol.AppsRegistryKind, gen(), protocol.AppRegistry{Server: "docker.io", Username: "hub2"})); r.Status != "succeeded" || len(appsRecord(t, master).Registries) != 2 {
		t.Fatalf("a repeated address: %+v, %+v", r, appsRecord(t, master).Registries)
	}

	// Neither the report nor the record a Controller sees carries a password; the member's
	// replica does, so a promoted master can sign in.
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	report := appsReportFor(master, membership)
	if !slices.Equal(report.Registries, []protocol.AppRegistry{{Server: "registry.example.com:5000", Username: "deployer"}, {Server: "docker.io", Username: "hub2"}}) {
		t.Fatalf("reported %+v", report.Registries)
	}
	for name, v := range map[string]any{"report": report, "setting": appsSettingForController(membership.Apps)} {
		if b, _ := json.Marshal(v); strings.Contains(string(b), registrySecret) {
			t.Fatalf("the %s carries a registry password: %s", name, b)
		}
	}
	replica := storedReplica(t, member)
	if replica == nil || replica.Replica.Membership.Apps == nil || len(replica.Replica.Membership.Apps.Registries) != 2 || replica.Replica.Membership.Apps.Registries[0].Password != registrySecret {
		t.Fatal("the member's signed replica lost the sign-ins")
	}

	remove := registryCommand("reg-7", protocol.AppsRegistryRemoveKind, gen(), protocol.AppRegistry{Server: "docker.io"})
	if r := ExecuteApps(ctx, master, remove); r.Status != "succeeded" || len(appsRecord(t, master).Registries) != 1 {
		t.Fatalf("remove = %+v, %+v", r, appsRecord(t, master).Registries)
	}
	after = gen()
	if r := ExecuteApps(ctx, master, remove); r.Status != "succeeded" || gen() != after {
		t.Fatalf("a retried remove = %+v", r)
	}
	if r := ExecuteApps(ctx, master, registryCommand("reg-8", protocol.AppsRegistryRemoveKind, after-1, protocol.AppRegistry{Server: "registry.example.com:5000"})); r.Status != "failed" || len(appsRecord(t, master).Registries) != 1 {
		t.Fatalf("a stale remove = %+v", r)
	}
}

func TestAppsRegistryLimitsAndValidation(t *testing.T) {
	ctx := context.Background()
	master, _ := appsLab(t)
	for i := range protocol.AppMaxRegistries {
		r := protocol.AppRegistry{Server: "r" + strings.Repeat("x", i) + ".example.com", Username: "u", Password: "p"}
		if res := ExecuteApps(ctx, master, registryCommand(fmt.Sprint("fill-", i), protocol.AppsRegistryKind, appsRecord(t, master).Generation, r)); res.Status != "succeeded" {
			t.Fatal(res)
		}
	}
	if r := ExecuteApps(ctx, master, registryCommand("one-more", protocol.AppsRegistryKind, appsRecord(t, master).Generation, protocol.AppRegistry{Server: "docker.io", Username: "u", Password: "p"})); r.Status != "failed" || !strings.Contains(r.Error, "at most 16") {
		t.Fatalf("a 17th registry = %+v", r)
	}

	valid := func(r protocol.AppRegistry) error {
		return protocol.AppsCommand{ClusterID: "c", Registry: &r}.Valid(protocol.AppsRegistryKind)
	}
	for _, server := range []string{"docker.io", "registry.example.com:5000", "localhost:5000", "192.0.2.7", "192.0.2.7:443", "[2001:db8::1]:5000", "[2001:db8::1]", "registry"} {
		if err := valid(protocol.AppRegistry{Server: server, Username: "u", Password: "p"}); err != nil {
			t.Errorf("%q refused: %v", server, err)
		}
	}
	for _, server := range []string{"", "https://registry.example.com", "registry.example.com/team", "Registry.example.com", "index.docker.io", "registry.example.com:0", "registry.example.com:70000", "registry.example.com:05000",
		"2001:db8::1", "[192.0.2.7]:80", "[registry.example.com]:80", "-bad.example.com", "bad_name.example.com", "fe80::1%eth0", "a b"} {
		if err := valid(protocol.AppRegistry{Server: server, Username: "u", Password: "p"}); err == nil {
			t.Errorf("%q accepted", server)
		}
	}
	for name, r := range map[string]protocol.AppRegistry{
		"no user name":          {Server: "docker.io", Password: "p"},
		"long user name":        {Server: "docker.io", Username: strings.Repeat("u", 257), Password: "p"},
		"control in user name":  {Server: "docker.io", Username: "u\n", Password: "p"},
		"colon in user name":    {Server: "docker.io", Username: "team:robot", Password: "p"},
		"long password":         {Server: "docker.io", Username: "u", Password: strings.Repeat("p", 4097)},
		"control in password":   {Server: "docker.io", Username: "u", Password: registrySecret + "\x00"},
		"password on a removal": {Server: "docker.io", Password: registrySecret},
	} {
		kind := protocol.AppsRegistryKind
		if name == "password on a removal" {
			kind = protocol.AppsRegistryRemoveKind
		}
		err := protocol.AppsCommand{ClusterID: "c", Registry: &r}.Valid(kind)
		if err == nil {
			t.Errorf("%s accepted", name)
		} else if strings.Contains(err.Error(), registrySecret) {
			t.Errorf("%s: the refusal repeats the password: %v", name, err)
		}
	}
	if err := valid(protocol.AppRegistry{Server: "docker.io", Username: strings.Repeat("u", 256), Password: strings.Repeat("p", 4096)}); err != nil {
		t.Errorf("the longest user name and password: %v", err)
	}
	if got := protocol.AppRegistryServer("Index.Docker.IO"); got != "docker.io" {
		t.Errorf("Docker Hub's other name is recorded as %q", got)
	}
	// Docker reads only index.docker.io as Docker Hub; registry-1.docker.io is an address of its own.
	if got := protocol.AppRegistryServer("registry-1.docker.io"); got != "registry-1.docker.io" {
		t.Errorf("registry-1.docker.io is recorded as %q", got)
	}
}

// withoutRegistryConfig is a docker command without the client configuration and sign-in pass-through
// every deploy carries: what the simulated Docker matches on.
func withoutRegistryConfig(args []string) []string {
	if len(args) > 2 && args[0] == "--config" {
		return slices.DeleteFunc(slices.Clone(args[2:]), func(a string) bool { return a == "--with-registry-auth" })
	}
	return args
}

// signedDeploy is what the docker client saw for one deploy signed in to registries.
type signedDeploy struct {
	args    []string
	dir     string
	dirMode os.FileMode
	mode    os.FileMode
	auths   map[string]struct{ Auth string }
}

// Each deploy gives the docker client a private configuration holding the sign-ins and passes them
// to Swarm; it is gone afterwards. With none left the configuration is empty, so Swarm drops the
// sign-in a service was last deployed with instead of keeping it.
func TestAppsDeploySignsInToTheClustersRegistries(t *testing.T) {
	ctx := context.Background()
	master, f := appsLab(t)
	var mu sync.Mutex
	var seen []signedDeploy
	appsDocker = func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
		if args[0] == "--config" {
			d := signedDeploy{args: args, dir: args[1]}
			if info, err := os.Stat(d.dir); err == nil {
				d.dirMode = info.Mode().Perm()
			}
			if info, err := os.Stat(filepath.Join(d.dir, "config.json")); err == nil {
				d.mode = info.Mode().Perm()
			}
			var config struct {
				Auths map[string]struct{ Auth string }
			}
			b, _ := os.ReadFile(filepath.Join(d.dir, "config.json"))
			_ = json.Unmarshal(b, &config)
			d.auths = config.Auths
			mu.Lock()
			seen = append(seen, d)
			mu.Unlock()
		}
		return f.docker(ctx, stdin, args...)
	}
	for i, r := range []protocol.AppRegistry{{Server: "docker.io", Username: "hub", Password: "hub-" + registrySecret}, {Server: "registry.example.com:5000", Username: "builder", Password: registrySecret}} {
		if res := ExecuteApps(ctx, master, registryCommand(fmt.Sprint("reg-", i), protocol.AppsRegistryKind, appsRecord(t, master).Generation, r)); res.Status != "succeeded" {
			t.Fatal(res)
		}
	}
	if r := ExecuteApps(ctx, master, appsCommand("app-1", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: appsSettings("Notes")})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	for range 3 {
		appsPass(ctx, master, f)
	}
	if app := appsRecord(t, master).Applications[0]; app.DeployedRevision != app.Revision {
		t.Fatalf("not deployed: %+v, calls %q", app, f.calls)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) == 0 {
		t.Fatalf("no deploy was signed in: %q", f.calls)
	}
	stack := appsRecord(t, master).Applications[0].StackName()
	for _, d := range seen {
		if want := []string{"--config", d.dir, "stack", "deploy", "--with-registry-auth", "--prune", "--resolve-image", "always", "--detach=true", "--compose-file", "-", stack}; !slices.Equal(d.args, want) {
			t.Fatalf("deploy arguments %q", d.args)
		}
		if d.dirMode != 0o700 || d.mode != 0o600 {
			t.Fatalf("configuration modes %o and %o", d.dirMode, d.mode)
		}
		basic := func(user, password string) string {
			return base64.StdEncoding.EncodeToString([]byte(user + ":" + password))
		}
		if len(d.auths) != 2 || d.auths["https://index.docker.io/v1/"].Auth != basic("hub", "hub-"+registrySecret) || d.auths["registry.example.com:5000"].Auth != basic("builder", registrySecret) {
			t.Fatalf("auths %+v", d.auths)
		}
		if _, err := os.Stat(d.dir); !os.IsNotExist(err) {
			t.Fatalf("the configuration %s was left behind: %v", d.dir, err)
		}
	}
	for _, call := range f.calls {
		if strings.Contains(call, registrySecret) {
			t.Fatalf("a password reached the docker arguments: %q", call)
		}
	}

	var unsigned []string
	var config string
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		unsigned = args
		b, _ := os.ReadFile(filepath.Join(args[1], "config.json"))
		config = string(b)
		return nil, nil
	}
	if err := appsStackDeploy(ctx, nil, "services: {}", "nex-app"); err != nil {
		t.Fatal(err)
	}
	if len(unsigned) < 2 || !slices.Equal(unsigned, []string{"--config", unsigned[1], "stack", "deploy", "--with-registry-auth", "--prune", "--resolve-image", "always", "--detach=true", "--compose-file", "-", "nex-app"}) || config != `{"auths":{}}` {
		t.Fatalf("a deploy without sign-ins ran %q with %q", unsigned, config)
	}
	if _, err := os.Stat(unsigned[1]); !os.IsNotExist(err) {
		t.Fatalf("the empty configuration was left behind: %v", err)
	}
}

// A copy that could not download its image names the image's registry and where to sign in to it.
func TestAppsPullRefusedNamesTheRegistry(t *testing.T) {
	for message, registry := range map[string]string{
		"No such image: registry.example.com:5000/team/app:2@sha256:" + strings.Repeat("a", 64): "registry.example.com:5000",
		"No such image: example/notes:1": "docker.io",
		"No such image: redis:7":         "docker.io",
	} {
		if got := appsPullRefusedHint(message); got != message+". If "+registry+" needs a sign-in, sign in to it on the Application hosts page for this cluster, or check the one recorded there." {
			t.Errorf("%q: %q", message, got)
		}
	}
	if got := appsPullRefusedHint("task: non-zero exit (1)"); got != "task: non-zero exit (1)" {
		t.Errorf("another error was changed: %q", got)
	}

	// Through the applications pass: a copy that cannot start reports it as the application's error.
	ctx := context.Background()
	master, f := appsLab(t)
	if r := ExecuteApps(ctx, master, appsCommand("app-1", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: appsSettings("Notes")})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	for range 3 {
		appsPass(ctx, master, f)
	}
	f.failing["master-1"] = true
	appsDocker = func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
		out, err := f.docker(ctx, stdin, args...)
		return bytes.ReplaceAll(out, []byte(`"Error":"no such image"`), []byte(`"Error":"No such image: registry.example.com/team/app:2"`)), err
	}
	appsPass(ctx, master, f)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	if got := appsReportFor(master, membership).Applications[0].Error; !strings.Contains(got, "No such image: registry.example.com/team/app:2. If registry.example.com needs a sign-in, sign in to it on the Application hosts page") {
		t.Fatalf("the application's error is %q", got)
	}
}

// The image check sends Docker the sign-in for the image's own registry, and no other.
func TestAppsImageDigestSignsInForItsRegistry(t *testing.T) {
	var mu sync.Mutex
	auth := map[string]string{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /distribution/{ref...}", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auth[strings.TrimSuffix(r.PathValue("ref"), "/json")] = r.Header.Get("X-Registry-Auth")
		mu.Unlock()
		w.Write([]byte(`{"Descriptor":{"digest":"` + newerNotes + `"}}`))
	})
	serveFakeDockerSocket(t, mux)

	registries := []protocol.AppRegistry{{Server: "docker.io", Username: "hub", Password: "hub-" + registrySecret}, {Server: "registry.example.com:5000", Username: "builder", Password: registrySecret},
		{Server: "[2001:db8::10]:5000", Username: "lab", Password: "lab-" + registrySecret}}
	want := map[string]map[string]string{
		"example/notes:1":                      {"username": "hub", "password": "hub-" + registrySecret, "serveraddress": "https://index.docker.io/v1/"},
		"library/redis:7":                      {"username": "hub", "password": "hub-" + registrySecret, "serveraddress": "https://index.docker.io/v1/"},
		"registry.example.com:5000/team/app:2": {"username": "builder", "password": registrySecret, "serveraddress": "registry.example.com:5000"},
		"ghcr.example.com/team/app:2":          nil,
		"registry.example.com/team/app:2":      nil,
		"localhost:5000/team/app:2":            nil,
		"Hub/team/app:2":                       nil,
		"[2001:db8::10]:5000/team/app:2":       {"username": "lab", "password": "lab-" + registrySecret, "serveraddress": "[2001:db8::10]:5000"},
	}
	for ref := range want {
		if _, err := appsImageDigest(context.Background(), ref, registries); err != nil {
			t.Fatalf("%s: %v", ref, err)
		}
	}
	if _, err := appsImageDigest(context.Background(), "redis:7", nil); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	for ref, sent := range want {
		if sent == nil {
			if auth[ref] != "" {
				t.Errorf("%s was sent a sign-in for another registry", ref)
			}
			continue
		}
		raw, err := base64.URLEncoding.DecodeString(auth[ref])
		var got map[string]string
		if err != nil || json.Unmarshal(raw, &got) != nil || len(got) != 3 || got["username"] != sent["username"] || got["password"] != sent["password"] || got["serveraddress"] != sent["serveraddress"] {
			t.Errorf("%s: X-Registry-Auth %q", ref, raw)
		}
	}
	if auth["redis:7"] != "" {
		t.Error("a sign-in was sent without registries")
	}
}
