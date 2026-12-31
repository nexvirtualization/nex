// SPDX-License-Identifier: AGPL-3.0-only
package appruntime

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const testID = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
const nodeID = "nnnnnnnnnnnnnnnnnnnnnnnnn"
const serviceID = "sssssssssssssssssssssssss"
const taskID = "ttttttttttttttttttttttttt"
const specFixture = `{"ociVersion":"1.0.2","future":{"huge":9007199254740993},"process":{"noNewPrivileges":true,"env":["HOME=/"],"capabilities":{"bounding":["CAP_CHOWN"]}},"linux":{"namespaces":[{"type":"mount"},{"type":"network","path":"/run/netns/example"}],"seccomp":{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[{"names":["read"],"action":"SCMP_ACT_ALLOW"}]},"cgroupsPath":"/nex.slice/example","resources":{"memory":{"limit":123456},"devices":[{"allow":false,"access":"rwm"},{"allow":true,"type":"c","major":1,"minor":3,"access":"rwm"}]},"devices":[{"path":"/dev/null","type":"c","major":1,"minor":3,"fileMode":438}],"future":{"keep":true}},"annotations":{"example.org/unknown":"keep"}}`

type fixture struct {
	a    Authorizer
	read trustedReader
	m    metadata
	p    Projection
	base string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	base := t.TempDir()
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	g := Grant{AppID: "app-example", Service: "render", Revision: "revision-7", Digest: "opaque-digest", Token: "opaque-token", SwarmServiceName: "nex-example_render", SwarmServiceID: serviceID, Devices: []Device{{Path: "/dev/dri/renderD128", Major: 226, Minor: 128, PCIAddress: "0000:03:00.0", Driver: "amdgpu", Access: "rw"}}}
	f := &fixture{base: base, a: Authorizer{DockerRoot: filepath.Join(base, "docker"), ProjectionPath: filepath.Join(base, "projection.json")}, p: Projection{NodeID: nodeID, Grants: []Grant{g}}}
	f.m.ID = testID
	f.m.Managed = true
	f.m.Config.Labels = map[string]string{LabelApp: g.AppID, LabelService: g.Service, LabelRevision: g.Revision, LabelDigest: g.Digest, LabelToken: g.Token, "com.docker.swarm.task": "", "com.docker.swarm.task.id": taskID, "com.docker.swarm.task.name": g.SwarmServiceName + ".1." + taskID, "com.docker.swarm.service.id": serviceID, "com.docker.swarm.service.name": g.SwarmServiceName, "com.docker.swarm.node.id": nodeID}
	f.m.Name = "/" + f.m.Config.Labels["com.docker.swarm.task.name"]
	// Fixtures use the real inode/path validation rooted at a private directory;
	// production always starts at / with UID 0, without this test-only closure.
	f.read = func(path string, limit int64) ([]byte, error) {
		relative, err := filepath.Rel(base, path)
		if err != nil || strings.HasPrefix(relative, "..") {
			return nil, errors.New("outside fixture")
		}
		fd, err := unix.Open(base, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
		if err != nil {
			return nil, err
		}
		defer unix.Close(fd)
		return readAt(fd, relative, limit, uint32(os.Getuid()))
	}
	f.save(t)
	return f
}
func (f *fixture) metadataPath() string {
	return filepath.Join(f.a.DockerRoot, "containers", testID, "config.v2.json")
}
func (f *fixture) save(t *testing.T) {
	t.Helper()
	for path, v := range map[string]any{f.metadataPath(): f.m, f.a.ProjectionPath: f.p} {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		data, _ := json.Marshal(v)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
}
func (f *fixture) run(spec string, check func(Grant) error) ([]byte, error) {
	return f.a.authorizeAndPatch(testID, []byte(spec), check, f.read)
}
func allow(Grant) error { return nil }

func TestAuthenticatedGrantAndSecurityPreservation(t *testing.T) {
	f := newFixture(t)
	called := false
	out, err := f.run(specFixture, func(g Grant) error {
		called = true
		if !reflect.DeepEqual(g, f.p.Grants[0]) {
			t.Fatal("wrong identity delivered to inventory check")
		}
		g.Devices[0].Major = 999
		return nil
	})
	if err != nil || !called {
		t.Fatalf("authorization: %v", err)
	}
	var before, after map[string]json.RawMessage
	json.Unmarshal([]byte(specFixture), &before)
	json.Unmarshal(out, &after)
	for _, key := range []string{"future", "process", "annotations", "ociVersion"} {
		var x, y any
		json.Unmarshal(before[key], &x)
		json.Unmarshal(after[key], &y)
		if !reflect.DeepEqual(x, y) {
			t.Errorf("lost %s", key)
		}
	}
	var bl, al map[string]json.RawMessage
	json.Unmarshal(before["linux"], &bl)
	json.Unmarshal(after["linux"], &al)
	for _, key := range []string{"seccomp", "namespaces", "cgroupsPath", "future"} {
		if !bytes.Equal(bl[key], al[key]) {
			t.Errorf("altered security field %s", key)
		}
	}
	var parsed struct {
		Linux struct {
			Devices []struct {
				Path         string
				Major, Minor int64
			}
			Resources struct {
				Memory  json.RawMessage
				Devices []struct {
					Allow        bool
					Type, Access string
					Major, Minor *int64
				}
			}
		}
	}
	if err = json.Unmarshal(out, &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Linux.Devices) != 2 || parsed.Linux.Devices[1].Major != 226 || parsed.Linux.Devices[1].Minor != 128 {
		t.Fatal("missing exact authorized node")
	}
	rules := parsed.Linux.Resources.Devices
	r := rules[len(rules)-1]
	if !r.Allow || r.Type != "c" || r.Access != "rw" || r.Major == nil || *r.Major != 226 || r.Minor == nil || *r.Minor != 128 {
		t.Fatal("permission not exact")
	}
	if !bytes.Contains(out, []byte("9007199254740993")) {
		t.Fatal("unknown number lost precision")
	}
}

func TestGrantedDeviceUsesConfiguredCredentials(t *testing.T) {
	for _, user := range []struct {
		name     string
		uid, gid uint32
	}{
		{"root", 0, 0},
		{"package-user", 1000, 1000},
		{"image-user", 65532, 65532},
		{"distinct-group", 1000, 2000},
	} {
		t.Run(user.name, func(t *testing.T) {
			for _, existing := range []bool{false, true} {
				f := newFixture(t)
				root, err := decodeObject([]byte(specFixture))
				if err != nil {
					t.Fatal(err)
				}
				process, err := child(root, "process")
				if err != nil {
					t.Fatal(err)
				}
				put(process, "user", map[string]any{"uid": user.uid, "gid": user.gid, "additionalGids": []uint32{3000}})
				put(root, "process", process)
				linux, err := child(root, "linux")
				if err != nil {
					t.Fatal(err)
				}
				var nodes []json.RawMessage
				if err := json.Unmarshal(linux["devices"], &nodes); err != nil {
					t.Fatal(err)
				}
				baselineNode := nodes[0]
				if existing {
					node, _ := json.Marshal(map[string]any{"path": "/dev/dri/renderD128", "type": "c", "major": 226, "minor": 128, "fileMode": uint32(0666), "uid": 0, "gid": 0})
					nodes = append(nodes, node)
					put(linux, "devices", nodes)
					put(root, "linux", linux)
				}
				spec, err := json.Marshal(root)
				if err != nil {
					t.Fatal(err)
				}
				out, err := f.run(string(spec), allow)
				if err != nil {
					t.Fatal(err)
				}
				after, err := decodeObject(out)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(root["process"], after["process"]) {
					t.Fatal("changed process credentials, groups, capabilities or no-new-privileges")
				}
				afterLinux, err := child(after, "linux")
				if err != nil {
					t.Fatal(err)
				}
				for _, key := range []string{"seccomp", "namespaces", "cgroupsPath", "future"} {
					if !bytes.Equal(linux[key], afterLinux[key]) {
						t.Fatalf("changed %s", key)
					}
				}
				if err := json.Unmarshal(afterLinux["devices"], &nodes); err != nil {
					t.Fatal(err)
				}
				if len(nodes) != 2 || !bytes.Equal(nodes[0], baselineNode) {
					t.Fatal("changed baseline device or added another device")
				}
				var selected struct {
					Path         string
					Type         string
					Major, Minor int64
					FileMode     uint32
					UID, GID     uint32
				}
				if err := json.Unmarshal(nodes[1], &selected); err != nil {
					t.Fatal(err)
				}
				if selected.Path != "/dev/dri/renderD128" || selected.Type != "c" || selected.Major != 226 || selected.Minor != 128 || selected.FileMode != 0660 || selected.UID != user.uid || selected.GID != user.gid {
					t.Fatalf("wrong selected-device access (existing=%v): %+v", existing, selected)
				}
				resources, err := child(afterLinux, "resources")
				if err != nil {
					t.Fatal(err)
				}
				var rules []json.RawMessage
				if err := json.Unmarshal(resources["devices"], &rules); err != nil {
					t.Fatal(err)
				}
				beforeResources, err := child(linux, "resources")
				if err != nil {
					t.Fatal(err)
				}
				var beforeRules []json.RawMessage
				if err := json.Unmarshal(beforeResources["devices"], &beforeRules); err != nil {
					t.Fatal(err)
				}
				if len(rules) != len(beforeRules)+1 || !reflect.DeepEqual(rules[:len(beforeRules)], beforeRules) || !bytes.Equal(resources["memory"], beforeResources["memory"]) {
					t.Fatal("changed baseline cgroup permissions or memory limits")
				}
				var rule struct {
					Allow        bool
					Type, Access string
					Major, Minor int64
				}
				if err := json.Unmarshal(rules[len(rules)-1], &rule); err != nil {
					t.Fatal(err)
				}
				if !rule.Allow || rule.Type != "c" || rule.Major != 226 || rule.Minor != 128 || rule.Access != "rw" {
					t.Fatalf("broadened cgroup access: %+v", rule)
				}
				retry, err := f.run(string(out), allow)
				if err != nil || !bytes.Equal(out, retry) {
					t.Fatalf("retry changed access: %v", err)
				}
			}
		})
	}
}

func TestInvalidDeviceCredentialsDoNotReserveConsumer(t *testing.T) {
	for _, spec := range []string{
		`{"process":{"user":{"uid":-1,"gid":1000}}}`,
		`{"process":{"user":{"uid":1000,"gid":4294967296}}}`,
		`{"process":{"user":{"uid":"1000","gid":1000}}}`,
		`{"Process":{"user":{"uid":1000,"gid":1000}}}`,
		`{"process":{"User":{"uid":1000,"gid":1000}}}`,
	} {
		f := newFixture(t)
		reserved := false
		out, err := f.run(spec, func(Grant) error { reserved = true; return nil })
		if err == nil || out != nil || reserved {
			t.Fatalf("invalid credentials reserved a consumer: %s: %v", spec, err)
		}
	}
}

func TestIdentityFailuresDeny(t *testing.T) {
	cases := map[string]func(*fixture){
		"swapped metadata":      func(f *fixture) { f.m.ID = strings.Repeat("1", 64) },
		"ordinary forged grant": func(f *fixture) { f.m.Managed = false },
		"task name mismatch":    func(f *fixture) { f.m.Config.Labels["com.docker.swarm.task.name"] = "different-task" },
		"task missing":          func(f *fixture) { delete(f.m.Config.Labels, "com.docker.swarm.task.id") },
		"task marker missing":   func(f *fixture) { delete(f.m.Config.Labels, "com.docker.swarm.task") },
		"node mismatch":         func(f *fixture) { f.m.Config.Labels["com.docker.swarm.node.id"] = strings.Repeat("x", 25) },
		"service mismatch":      func(f *fixture) { f.m.Config.Labels["com.docker.swarm.service.id"] = strings.Repeat("x", 25) },
		"service name mismatch": func(f *fixture) { f.m.Config.Labels["com.docker.swarm.service.name"] = "another-service" },
		"revision stale":        func(f *fixture) { f.m.Config.Labels[LabelRevision] = "old" },
		"digest stale":          func(f *fixture) { f.m.Config.Labels[LabelDigest] = "old" },
		"application mismatch":  func(f *fixture) { f.m.Config.Labels[LabelApp] = "other" },
		"token absent":          func(f *fixture) { delete(f.m.Config.Labels, LabelToken) },
		"unknown token":         func(f *fixture) { f.m.Config.Labels[LabelToken] = "other" },
		"ambiguous grant":       func(f *fixture) { f.p.Grants = append(f.p.Grants, f.p.Grants[0]) },
		"wildcard major":        func(f *fixture) { f.p.Grants[0].Devices[0].Major = -1 },
		"mknod access":          func(f *fixture) { f.p.Grants[0].Devices[0].Access = "rwm" },
		"vfio driver":           func(f *fixture) { f.p.Grants[0].Devices[0].Driver = "vfio-pci" },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			change(f)
			f.save(t)
			called := false
			out, err := f.run(specFixture, func(Grant) error { called = true; return nil })
			if err == nil || out != nil || called {
				t.Fatalf("not denied before inventory: %v", err)
			}
		})
	}
}

func TestMissingAndUntrustedAuthorityDeny(t *testing.T) {
	for _, target := range []string{"metadata", "projection", "metadata-parent"} {
		for _, attack := range []string{"missing", "symlink", "writable"} {
			t.Run(target+"/"+attack, func(t *testing.T) {
				f := newFixture(t)
				path := f.metadataPath()
				if target == "projection" {
					path = f.a.ProjectionPath
				}
				if target == "metadata-parent" {
					path = filepath.Dir(path)
				}
				switch attack {
				case "missing":
					os.RemoveAll(path)
				case "symlink":
					os.Rename(path, path+".real")
					os.Symlink(path+".real", path)
				case "writable":
					os.Chmod(path, 0777)
				}
				if out, err := f.run(specFixture, allow); err == nil || out != nil {
					t.Fatal("untrusted authority allowed")
				}
			})
		}
	}
	f := newFixture(t)
	fd, err := unix.Open(f.base, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if _, err = readAt(fd, "projection.json", 4<<20, uint32(os.Getuid()+1)); err == nil {
		t.Fatal("wrong owner accepted")
	}
	if _, err = f.read(f.a.ProjectionPath, 2); err == nil {
		t.Fatal("oversized file accepted")
	}
	if _, err = f.a.Prepare(testID); err == nil {
		t.Fatal("production reader trusted non-root or writable /tmp ancestry")
	}
}

func TestOrdinaryContainersUnchangedAndOCIMarkersNeverAuthorize(t *testing.T) {
	f := newFixture(t)
	f.m.Managed = false
	f.m.Config.Labels = nil
	f.save(t)
	os.Remove(f.a.ProjectionPath)
	out, err := f.run(specFixture, nil)
	if err != nil || string(out) != specFixture {
		t.Fatalf("ordinary changed: %v", err)
	}
	for _, spec := range []string{`{"annotations":{"io.nex.hardware.grant":"opaque-token"}}`, `{"process":{"env":["NEX_HARDWARE_GRANT=opaque-token"]}}`} {
		if _, err = f.run(spec, nil); err == nil {
			t.Fatal("forged OCI marker accepted")
		}
	}
}

func TestNoneAndCurrentInventoryFailures(t *testing.T) {
	f := newFixture(t)
	f.p.Grants[0].Devices = nil
	f.save(t)
	out, err := f.run(specFixture, allow)
	if err != nil || string(out) != specFixture {
		t.Fatalf("explicit none: %v", err)
	}
	if _, err = f.run(specFixture, nil); err == nil {
		t.Fatal("missing recheck accepted")
	}
	if _, err = f.run(specFixture, func(Grant) error { return errors.New("native driver changed or VM claim conflicts") }); err == nil {
		t.Fatal("failed inventory accepted")
	}
	f = newFixture(t)
	if _, err = f.run(specFixture, func(Grant) error { return errors.New("device replaced") }); err == nil {
		t.Fatal("device identity failure accepted")
	}
}

func TestInvalidOCIDoesNotReserveAConsumer(t *testing.T) {
	f := newFixture(t)
	for _, hardwareFree := range []bool{false, true} {
		if hardwareFree {
			f.p.Grants[0].Devices = nil
			f.save(t)
		}
		reserved := false
		_, err := f.run(`{"linux":{"resources":{"devices":[{"allow":true,"type":"a","access":"m"}]}}}`, func(Grant) error { reserved = true; return nil })
		if err == nil {
			t.Fatal("invalid OCI accepted")
		}
		if reserved {
			t.Fatal("OCI rejection left a phantom consumer intent")
		}
	}
}

func TestUnauthorizedOCIDevicesDeny(t *testing.T) {
	for _, devices := range [][]Device{nil, {{Path: "/dev/dri/renderD128", Major: 226, Minor: 128, PCIAddress: "0000:03:00.0", Driver: "amdgpu", Access: "rw"}}} {
		for _, spec := range []string{
			`{"linux":{"devices":[{"path":"/dev/sda","type":"b","major":8,"minor":0}]}}`,
			`{"linux":{"devices":[{"path":"/dev/other","type":"c","major":226,"minor":129}]}}`,
			`{"linux":{"devices":[{"path":"/dev/dri/renderD128","type":"c","major":226,"minor":129}]}}`,
			`{"linux":{"resources":{"devices":[{"allow":true,"type":"a","access":"rwm"}]}}}`,
			`{"linux":{"resources":{"devices":[{"allow":true,"type":"a","access":"m"}]}}}`,
			`{"linux":{"resources":{"devices":[{"allow":true,"access":"m"}]}}}`,
			`{"linux":{"resources":{"devices":[{"allow":true,"type":"c","major":226,"access":"rw"}]}}}`,
		} {
			if _, err := patch([]byte(spec), devices); err == nil {
				t.Fatalf("unauthorized OCI accepted: %s", spec)
			}
		}
	}
}

func TestOCICaseAliasesCannotHideDeviceAccess(t *testing.T) {
	for _, spec := range []string{
		`{"Linux":{"devices":[{"path":"/dev/other","type":"c","major":226,"minor":129}]}}`,
		`{"linux":{"Resources":{"devices":[{"allow":true,"type":"a","access":"rwm"}]}}}`,
		`{"linux":{"Devices":[{"path":"/dev/other","type":"c","major":226,"minor":129}]}}`,
		`{"linux":{"resources":{"Devices":[{"allow":true,"type":"a","access":"rwm"}]}}}`,
		`{"linux":{},"Linux":{"resources":{"devices":[{"allow":true,"type":"a","access":"m"}]}}}`,
	} {
		for _, grant := range [][]Device{nil, {{Path: "/dev/dri/renderD128", Major: 226, Minor: 128, PCIAddress: "0000:03:00.0", Driver: "amdgpu", Access: "rw"}}} {
			if _, err := patch([]byte(spec), grant); err == nil {
				t.Fatalf("case alias bypassed grant validation: %s", spec)
			}
		}
	}
}

func TestOCIDuplicateObjectsCannotHideDeviceAccess(t *testing.T) {
	for _, spec := range []string{
		`{"linux":{"resources":{"devices":[{"allow":true,"type":"a","access":"m"}]}},"linux":{}}`,
		`{"linux":{"resources":{"devices":[{"allow":true,"type":"a","access":"m"}]},"resources":{}}}`,
	} {
		if _, err := patch([]byte(spec), nil); err == nil {
			t.Fatalf("duplicate OCI objects bypassed hardware-free validation: %s", spec)
		}
	}
}

func TestRuntimeArguments(t *testing.T) {
	for _, verb := range []string{"exec", "delete", "state", "start", "kill", "list"} {
		inv, err := ParseInvocation([]string{"--root", "/run/runc", verb, "--anything", "create"})
		if err != nil || inv.CreatesContainer() || inv.Verb != verb {
			t.Fatalf("delegation %s: %v", verb, err)
		}
	}
	for _, args := range [][]string{{"create", "--bundle", "/bundle", testID}, {"--log", "create", "--root=/run/runc", "run", "-b=/bundle", "--detach", testID}, {"create", testID, "--bundle=/bundle"}} {
		inv, err := ParseInvocation(args)
		if err != nil || !inv.CreatesContainer() || inv.Bundle != "/bundle" || inv.ContainerID != testID {
			t.Fatalf("create %v: %+v %v", args, inv, err)
		}
	}
	for _, args := range [][]string{{"create", "../escape"}, {"create", strings.ToUpper(testID)}, {"create", "--bundle"}, {"create", "--bundle=/a", "-b=/b", testID}, {"run", testID, testID}, {"create", "--unknown", testID}, {"--root"}} {
		if _, err := ParseInvocation(args); err == nil {
			t.Fatalf("ambiguous args accepted: %v", args)
		}
	}
}

func TestPatchRetryDoesNotAccumulateAccess(t *testing.T) {
	f := newFixture(t)
	first, err := f.run(specFixture, allow)
	if err != nil {
		t.Fatal(err)
	}
	second, err := f.run(string(first), allow)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("retry changed device permissions or nodes")
	}
}

func TestRuntimeLogArguments(t *testing.T) {
	for _, args := range [][]string{
		{"--log", "/run/example/log.json", "--log-format", "json", "create", testID},
		{"--log=/run/example/log.json", "--log-format=json", "create", "invalid-id"},
	} {
		inv, _ := ParseInvocation(args)
		if inv.Log != "/run/example/log.json" || inv.LogFormat != "json" {
			t.Fatalf("lost runtime logging options: %+v", inv)
		}
	}
	inv, err := ParseInvocation([]string{"--log", "/run/example/log", "start", testID})
	if err != nil || inv.LogFormat != "text" {
		t.Fatalf("default format: %+v %v", inv, err)
	}
}
