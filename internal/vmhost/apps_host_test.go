// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const appsTestApp = "11111111-1111-4111-8111-111111111111"

// An application folder can never reach what Nex keeps on a share, or leave the share.
func TestAppsBindsRefuseNexFoldersAndEscapes(t *testing.T) {
	ok := []protocol.AppsBind{{Name: appsTestApp + "/DATA", StorageID: "nfs-1", Path: "nex/apps/Media-server-" + appsTestApp + "/DATA"}, {Name: appsTestApp + "/MEDIA", StorageID: "nfs-1", Path: "films/hd"}, {Name: appsTestApp + "/MUSIC", StorageID: "smb-1", Directory: "team/media", Path: "music"}, {Name: appsTestApp + "/PHOTOS", StorageID: "nfs-1", Path: "nex-photos"}}
	if err := validBinds(ok); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string]protocol.AppsBind{
		"nex folder":                         {Name: appsTestApp + "/A", StorageID: "nfs-1", Path: "nex"},
		"vm disks":                           {Name: appsTestApp + "/A", StorageID: "nfs-1", Path: "nex/vms/x"},
		"media":                              {Name: appsTestApp + "/A", StorageID: "nfs-1", Path: "nex/iso"},
		"other case":                         {Name: appsTestApp + "/A", StorageID: "nfs-1", Path: "Nex/VMs/x"},
		"hidden nex":                         {Name: appsTestApp + "/A", StorageID: "nfs-1", Path: ".nex-recovery"},
		"parent":                             {Name: appsTestApp + "/A", StorageID: "nfs-1", Path: "films/../nex/vms"},
		"absolute":                           {Name: appsTestApp + "/A", StorageID: "nfs-1", Path: "/etc"},
		"bad name":                           {Name: "../A", StorageID: "nfs-1", Path: "films"},
		"nested name":                        {Name: appsTestApp + "/A/B", StorageID: "nfs-1", Path: "films"},
		"bad storage":                        {Name: appsTestApp + "/A", StorageID: "../x", Path: "films"},
		"other app":                          {Name: appsTestApp + "/A", StorageID: "nfs-1", Path: "nex/apps/Media-server-22222222-2222-4222-8222-222222222222/A"},
		"other app with the same prefix":     {Name: appsTestApp + "/A", StorageID: "nfs-1", Path: "nex/apps/Media-server-11111111-1111-4111-8111-111111111112/A"},
		"short ID folder":                    {Name: appsTestApp + "/A", StorageID: "nfs-1", Path: "nex/apps/Media-server-11111111/A"},
		"ID in another case":                 {Name: appsTestApp + "/A", StorageID: "nfs-1", Path: "nex/apps/Media-server-11111111-1111-4111-8111-11111111111A/A"},
		"the application folder itself":      {Name: appsTestApp + "/A", StorageID: "nfs-1", Path: "nex/apps/Media-server-" + appsTestApp},
		"folder by ID":                       {Name: appsTestApp + "/A", StorageID: "nfs-1", Path: "nex/apps/" + appsTestApp + "/A"},
		"folder without a name":              {Name: appsTestApp + "/A", StorageID: "nfs-1", Path: "nex/apps/11111111/A"},
		"all apps":                           {Name: appsTestApp + "/A", StorageID: "nfs-1", Path: "nex/apps"},
		"vm disks in a registered directory": {Name: appsTestApp + "/A", StorageID: "smb-1", Directory: "team/media", Path: "nex/vms/x"},
		"directory escape":                   {Name: appsTestApp + "/A", StorageID: "smb-1", Directory: "../x", Path: "films"},
		"absolute directory":                 {Name: appsTestApp + "/A", StorageID: "smb-1", Directory: "/etc", Path: "films"},
	} {
		if err := validBinds([]protocol.AppsBind{b}); err == nil {
			t.Errorf("%s: accepted %+v", name, b)
		}
	}
	if err := validBinds([]protocol.AppsBind{ok[0], ok[0]}); err == nil {
		t.Error("accepted a repeated application folder")
	}
}

// fakeHostDocker plays this host's Docker and systemd.
type fakeHostDocker struct {
	running bool
	swarm   string // swarm ID, "" when in none
	calls   []string
	worker  bool
	root    string
	// managers is the swarm's manager count a manager reports; 0 means only this host.
	managers int
}

func (f *fakeHostDocker) install(t *testing.T) {
	t.Helper()
	oldDocker, oldSystemctl, oldDir := Docker, systemctl, AppsDir
	AppsDir = t.TempDir()
	oldBindDir := AppsBindDir
	AppsBindDir = t.TempDir()
	t.Cleanup(func() { AppsBindDir = oldBindDir })
	f.root = t.TempDir()
	if f.worker && f.swarm != "" {
		writeAppsNodeCert(t, f.root, "n-1", f.swarm)
	}
	systemctl = func(_ context.Context, args ...string) error {
		f.calls = append(f.calls, "systemctl "+strings.Join(args, " "))
		if args[0] == "is-active" {
			if !f.running {
				return errors.New("inactive")
			}
			return nil
		}
		f.running = args[0] == "start"
		return nil
	}
	Docker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		f.calls = append(f.calls, "docker "+strings.Join(args, " "))
		switch {
		case args[0] == "info" && args[2] == "{{.DockerRootDir}}":
			return []byte(f.root), nil
		case args[0] == "info" && f.swarm == "":
			return []byte(`{"LocalNodeState":"inactive"}`), nil
		case args[0] == "info" && f.worker:
			return []byte(`{"NodeID":"n-1","LocalNodeState":"active","ControlAvailable":false}`), nil
		case args[0] == "info":
			return []byte(fmt.Sprintf(`{"NodeID":"n-1","LocalNodeState":"active","ControlAvailable":true,"Managers":%d,"Cluster":{"ID":%q}}`, max(f.managers, 1), f.swarm)), nil
		case args[0] == "swarm" && args[1] == "join":
			f.swarm = "swarm-1"
			if f.worker {
				writeAppsNodeCert(t, f.root, "n-1", f.swarm)
			}
		case args[0] == "swarm" && args[1] == "leave":
			f.swarm = ""
		case args[0] == "ps":
			return []byte("nex-aaaa\nnex-aaaa\n\n"), nil
		}
		return nil, nil
	}
	t.Cleanup(func() { Docker, systemctl, AppsDir = oldDocker, oldSystemctl, oldDir })
}

// A host starts Docker, leaves a swarm that is not the cluster's, joins the master's, and stops
// Docker when switched off; its record brings it back after a reboot.
func TestEnsureAppsHost(t *testing.T) {
	ctx := context.Background()
	f := &fakeHostDocker{swarm: "old-swarm"}
	f.install(t)
	join := protocol.AppsHostRequest{Enabled: true, Advertise: "192.0.2.11", SwarmID: "swarm-1", Join: &protocol.AppsJoin{Token: "t", Manager: "192.0.2.10:2377"}}
	got := EnsureAppsHost(ctx, join)
	if got.State != protocol.AppNodeReady || got.SwarmID != "swarm-1" || got.NodeID != "n-1" || len(got.Running) != 1 || got.Error != "" {
		t.Fatalf("got %+v; calls %q", got, f.calls)
	}
	want := []string{"systemctl start docker.service", "docker swarm leave --force", "docker swarm join --token t --advertise-addr 192.0.2.11 --listen-addr 192.0.2.11:2377 192.0.2.10:2377"}
	for _, w := range want {
		if !strings.Contains(strings.Join(f.calls, "\n"), w) {
			t.Fatalf("missing %q in %q", w, f.calls)
		}
	}
	if r, _ := loadAppsHost(); !r.Enabled {
		t.Fatal("the switch was not recorded")
	}
	if got = EnsureAppsHost(ctx, protocol.AppsHostRequest{}); got.State != protocol.AppNodeStopped || f.running {
		t.Fatalf("switched off: %+v", got)
	}
	if err := RestoreAppsHost(ctx); err != nil || f.running {
		t.Fatal("a host switched off started Docker after a reboot")
	}
	_ = EnsureAppsHost(ctx, join)
	f.running = false
	if err := RestoreAppsHost(ctx); err != nil || !f.running {
		t.Fatal("a host that serves applications did not start Docker after a reboot")
	}
	if err := removeVolumes(ctx, "nex-"); err == nil {
		t.Fatal("removed volumes by a prefix that is not one application's")
	}
}

// A folder that is not bound is never left as an empty directory a container could write into on
// the host's disk; what was written there while unbound is kept aside.
func TestApplyBindsClearsUnboundFolders(t *testing.T) {
	old := AppsBindDir
	AppsBindDir = t.TempDir()
	t.Cleanup(func() { AppsBindDir = old })
	empty := filepath.Join(AppsBindDir, appsTestApp, "CONFIG")
	written := filepath.Join(AppsBindDir, appsTestApp, "DATA")
	for _, dir := range []string{empty, written} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(written, "db"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	_, problems := applyBinds([]protocol.AppsBind{{Name: appsTestApp + "/CONFIG", StorageID: "nfs-missing", Path: "nex/apps/" + appsTestApp + "/CONFIG"}}, nil)
	if _, err := os.Stat(empty); !os.IsNotExist(err) {
		t.Fatal("an unbound folder was left for a container to write into")
	}
	if _, err := os.Stat(written); !os.IsNotExist(err) {
		t.Fatal("a folder written while unbound was left in place")
	}
	if len(problems) != 2 || !strings.Contains(strings.Join(problems, " "), "moved to") || !strings.Contains(strings.Join(problems, " "), "not mounted") {
		t.Fatalf("problems = %q", problems)
	}
}

func TestUnescapeMount(t *testing.T) {
	if got := unescapeMount(`/var/lib/nex/storage/a\040b`); got != "/var/lib/nex/storage/a b" {
		t.Fatal(got)
	}
}

func TestApplyBindsPreservesUnboundArchivesAcrossRetries(t *testing.T) {
	old := AppsBindDir
	AppsBindDir = t.TempDir()
	t.Cleanup(func() { AppsBindDir = old })
	appDir := filepath.Join(AppsBindDir, appsTestApp)
	// Include an archive already lengthened by older Core versions, near NAME_MAX.
	legacy := "CONFIG-" + strings.Repeat("a", 64) + strings.Repeat(".unbound-1700000000", 9)
	for _, name := range []string{"DATA", legacy, "EMPTY.unbound-1700000000"} {
		dir := filepath.Join(appDir, name)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(name, "EMPTY") {
			if err := os.WriteFile(filepath.Join(dir, "db"), []byte(name), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	_, problems := applyBinds(nil, nil)
	if len(problems) != 1 || !strings.Contains(problems[0], "Files written while") {
		t.Fatalf("first cleanup: %q", problems)
	}
	entries, err := os.ReadDir(appDir)
	if err != nil || len(entries) != 3 {
		t.Fatalf("retained folders: %v, %v", entries, err)
	}
	for i := 0; i < 20; i++ {
		if _, problems := applyBinds(nil, nil); len(problems) != 0 {
			t.Fatalf("retry %d: %q", i, problems)
		}
	}
	for _, entry := range entries {
		dir := filepath.Join(appDir, entry.Name())
		if strings.HasPrefix(entry.Name(), "EMPTY") {
			if _, err := os.Stat(dir); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want := "DATA"
		if entry.Name() == legacy {
			want = legacy
		}
		if data, err := os.ReadFile(filepath.Join(dir, "db")); err != nil || string(data) != want {
			t.Fatalf("retained data in %s: %q, %v", entry.Name(), data, err)
		}
	}
}

// SwarmKit records the node ID in CN and the swarm ID in O, even on workers.
func writeAppsNodeCert(t *testing.T, root, node, swarm string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: node, Organization: []string{swarm}, OrganizationalUnit: []string{"swarm-worker"}}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "swarm", "certificates")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "swarm-node.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestAppsWorkerMembershipSurvivesRequestsAndRestart(t *testing.T) {
	for _, initial := range []string{"", "swarm-1", "foreign-swarm"} {
		t.Run(initial, func(t *testing.T) {
			f := &fakeHostDocker{worker: true, swarm: initial}
			f.install(t)
			ctx := context.Background()
			req := protocol.AppsHostRequest{Enabled: true, SwarmID: "swarm-1", Advertise: "192.0.2.11", Join: &protocol.AppsJoin{Token: "t", Manager: "192.0.2.10:2377"}}
			for pass := 0; pass < 3; pass++ {
				f.calls = nil
				if pass == 2 {
					f.running = false
					if err := RestoreAppsHost(ctx); err != nil {
						t.Fatal(err)
					}
					// No request or in-memory membership survives a restarted agent's first observation.
					req.SwarmID, req.Join = "", nil
				}
				got := EnsureAppsHost(ctx, req)
				if got.State != protocol.AppNodeReady || got.Error != "" || got.SwarmID != "swarm-1" || got.NodeID != "n-1" || got.Manager {
					t.Errorf("pass %d: %+v", pass, got)
				}
				calls := strings.Join(f.calls, "\n")
				if want := pass == 0 && initial == "foreign-swarm"; strings.Contains(calls, "swarm leave") != want {
					t.Errorf("pass %d: wrong leave: %s", pass, calls)
				}
				if want := pass == 0 && initial != "swarm-1"; strings.Contains(calls, "swarm join") != want {
					t.Errorf("pass %d: wrong join: %s", pass, calls)
				}
			}
		})
	}
}

func TestAppsHostReportsBindAndDockerErrors(t *testing.T) {
	for _, failure := range []string{"bind", "info", "ps", "volume ls", "volume rm", "node promote", "swarm join-token"} {
		t.Run(failure, func(t *testing.T) {
			f := &fakeHostDocker{swarm: "swarm-1"}
			f.install(t)
			docker := Docker
			Docker = func(ctx context.Context, in []byte, args ...string) ([]byte, error) {
				if strings.HasPrefix(strings.Join(args, " "), failure) {
					return nil, errors.New("injected " + failure + " failure")
				}
				if args[0] == "volume" && args[1] == "ls" {
					return []byte("nex-aaaaaaaaaaaa-DATA"), nil
				}
				return docker(ctx, in, args...)
			}
			req := protocol.AppsHostRequest{Enabled: true}
			switch failure {
			case "bind":
				req.Binds = []protocol.AppsBind{{Name: appsTestApp + "/DATA", StorageID: "missing-share", Path: "data"}}
			case "ps":
				req.RemoveVolumes = "nex-aaaaaaaaaaaa-"
			case "volume ls", "volume rm":
				req.RemoveVolumes = "nex-aaaaaaaaaaaa-"
			case "node promote":
				req.Promote = []string{"n-2"}
			case "swarm join-token":
				req.ManagerToken = true
			}
			got := EnsureAppsHost(context.Background(), req)
			if got.State != protocol.AppNodeFailed || got.Error == "" {
				t.Fatalf("failure %s lost: %+v", failure, got)
			}
			if failure == "ps" && strings.Contains(strings.Join(f.calls, "\n"), "docker volume") {
				t.Fatal("removed volumes without enumerating containers")
			}
		})
	}
}

func TestAppsWorkerMembershipMustBeObserved(t *testing.T) {
	for _, failure := range []string{"missing", "malformed", "invalid DER", "other node", "no swarm", "data root"} {
		t.Run(failure, func(t *testing.T) {
			f := &fakeHostDocker{worker: true, swarm: "swarm-1"}
			f.install(t)
			path := filepath.Join(f.root, "swarm", "certificates", "swarm-node.crt")
			switch failure {
			case "missing":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			case "malformed":
				if err := os.WriteFile(path, []byte("broken certificate"), 0600); err != nil {
					t.Fatal(err)
				}
			case "invalid DER":
				if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("broken")}), 0600); err != nil {
					t.Fatal(err)
				}
			case "other node":
				writeAppsNodeCert(t, f.root, "old-node", "swarm-1")
			case "no swarm":
				writeAppsNodeCert(t, f.root, "n-1", "")
			case "data root":
				docker := Docker
				Docker = func(ctx context.Context, in []byte, args ...string) ([]byte, error) {
					if args[0] == "info" && args[2] == "{{.DockerRootDir}}" {
						return nil, errors.New("cannot read data root")
					}
					return docker(ctx, in, args...)
				}
			}
			got := EnsureAppsHost(context.Background(), protocol.AppsHostRequest{Enabled: true, SwarmID: "swarm-1", Advertise: "192.0.2.11", Join: &protocol.AppsJoin{Token: "t", Manager: "192.0.2.10:2377"}, RemoveVolumes: "nex-aaaaaaaaaaaa-"})
			if got.State != protocol.AppNodeFailed || got.Error == "" {
				t.Fatalf("unknown membership accepted: %+v", got)
			}
			calls := strings.Join(f.calls, "\n")
			if strings.Contains(calls, "swarm leave") || strings.Contains(calls, "swarm join") || strings.Contains(calls, "docker volume") {
				t.Fatalf("changed unverified membership/data: %s", calls)
			}
		})
	}
}

func TestAppsWorkerPromotionAndChangedMembership(t *testing.T) {
	f := &fakeHostDocker{worker: true, swarm: "swarm-1"}
	f.install(t)
	ctx := context.Background()
	req := protocol.AppsHostRequest{Enabled: true, SwarmID: "swarm-1"}
	if got := EnsureAppsHost(ctx, req); got.SwarmID != "swarm-1" || got.Manager {
		t.Fatalf("worker: %+v", got)
	}
	// A surviving manager promotes this worker; the next request must use manager info.
	f.worker = false
	req.Promote = []string{"n-2"}
	got := EnsureAppsHost(ctx, req)
	if !got.Manager || got.SwarmID != "swarm-1" || got.Error != "" || !strings.Contains(strings.Join(f.calls, "\n"), "docker node promote n-2") {
		t.Fatalf("promoted: %+v; %q", got, f.calls)
	}
	// An out-of-band leave/join must not be hidden by the previous successful request.
	f.worker, f.swarm = true, "foreign-swarm"
	writeAppsNodeCert(t, f.root, "n-1", f.swarm)
	f.calls = nil
	got = EnsureAppsHost(ctx, req)
	if got.SwarmID != "" || !strings.Contains(strings.Join(f.calls, "\n"), "docker swarm leave --force") {
		t.Fatalf("foreign membership kept: %+v; %q", got, f.calls)
	}
}

// A moving application's volume arrives whole and matching, replaces what was there, keeps links as
// links, and a stream that is damaged or tries to write outside the volume is refused.
func TestAppVolumeCopyMatchesAndStaysInside(t *testing.T) {
	ctx := context.Background()
	src, dst, outside := filepath.Join(t.TempDir(), "_data"), filepath.Join(t.TempDir(), "_data"), t.TempDir()
	for dir, mode := range map[string]os.FileMode{filepath.Join(src, "db"): 0750, dst: 0700} {
		if err := os.MkdirAll(dir, mode); err != nil {
			t.Fatal(err)
		}
	}
	secret := filepath.Join(outside, "secret")
	for file, text := range map[string]string{filepath.Join(src, "db", "notes.db"): "notes", secret: "host-only", filepath.Join(dst, "stale"): "old"} {
		if err := os.WriteFile(file, []byte(text), 0640); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(secret, filepath.Join(src, "link")); err != nil {
		t.Fatal(err)
	}
	restore := appVolumeDir
	appVolumeDir = func(_ context.Context, name string, create bool) (string, error) {
		if create {
			return dst, nil
		}
		return src, nil
	}
	t.Cleanup(func() { appVolumeDir = restore })
	const name = "nex-111111111111-config"

	var stream bytes.Buffer
	sent, err := ReadAppVolume(ctx, name, &stream)
	if err != nil || sent.Bytes != int64(stream.Len()) || strings.Contains(stream.String(), "host-only") {
		t.Fatalf("read %+v %v; a link was followed: %v", sent, err, strings.Contains(stream.String(), "host-only"))
	}
	got, err := WriteAppVolume(ctx, name, bytes.NewReader(stream.Bytes()))
	if err != nil || got != sent {
		t.Fatalf("wrote %+v %v, sent %+v", got, err, sent)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "db", "notes.db")); err != nil || string(b) != "notes" {
		t.Fatalf("copied file = %q %v", b, err)
	}
	if target, err := os.Readlink(filepath.Join(dst, "link")); err != nil || target != secret {
		t.Fatalf("link = %q %v", target, err)
	}
	for _, dir := range []string{dst, filepath.Join(dst, "db")} {
		if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0750 {
			t.Fatalf("%s mode = %v %v", dir, info, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dst, "stale")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the copy did not replace what an earlier one left")
	}

	archive := func(entries ...*tar.Header) []byte {
		var b bytes.Buffer
		tw := tar.NewWriter(&b)
		for _, h := range entries {
			if err := tw.WriteHeader(h); err != nil {
				t.Fatal(err)
			}
			if h.Size > 0 {
				tw.Write(bytes.Repeat([]byte("x"), int(h.Size)))
			}
		}
		tw.Close()
		return b.Bytes()
	}
	file := func(name string) *tar.Header {
		return &tar.Header{Typeflag: tar.TypeReg, Name: name, Size: 1, Mode: 0600, Uid: os.Getuid(), Gid: os.Getgid()}
	}
	for label, bad := range map[string][]byte{
		"parent":    archive(file("../escaped")),
		"absolute":  archive(file(filepath.Join(outside, "escaped"))),
		"via link":  archive(&tar.Header{Typeflag: tar.TypeSymlink, Name: "out", Linkname: outside, Uid: os.Getuid(), Gid: os.Getgid()}, file("out/escaped")),
		"device":    archive(&tar.Header{Typeflag: tar.TypeChar, Name: "tty", Devmajor: 5}),
		"truncated": stream.Bytes()[:512+100], // inside the second header
	} {
		if _, err := WriteAppVolume(ctx, name, bytes.NewReader(bad)); err == nil {
			t.Errorf("%s: accepted", label)
		}
	}
	// A stream cut between entries reads as a shorter archive; its sum differs, which the master refuses.
	if cut, err := WriteAppVolume(ctx, name, bytes.NewReader(stream.Bytes()[:1024])); err != nil || cut.SHA256 == sent.SHA256 {
		t.Fatalf("cut stream = %+v %v", cut, err)
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 1 {
		t.Fatalf("a stream wrote outside the volume: %v", entries)
	}
	if _, err := WriteAppVolume(ctx, "../../etc", bytes.NewReader(nil)); err == nil {
		t.Fatal("wrote a volume that is not an application's")
	}
}

func TestEnsureAppsHostQueuedCancellationDoesNotMutate(t *testing.T) {
	for _, req := range []protocol.AppsHostRequest{{Enabled: false}, {Enabled: true, RemoveVolumes: "nex-111111111111-"}} {
		t.Run(fmt.Sprint(req.Enabled), func(t *testing.T) {
			f := &fakeHostDocker{swarm: "swarm-1"}
			f.install(t)
			if err := saveAppsHost(AppsHostRecord{Enabled: true}); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(AppsDir, "host.json")
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			appsHostMu.Lock()
			started := make(chan struct{})
			finished := make(chan protocol.AppsHostEngine, 1)
			go func() {
				close(started)
				finished <- EnsureAppsHost(ctx, req)
			}()
			<-started
			cancel()
			appsHostMu.Unlock()
			select {
			case got := <-finished:
				if got.State != protocol.AppNodeFailed || got.Error != context.Canceled.Error() {
					t.Errorf("queued cancellation = %+v", got)
				}
			case <-time.After(time.Second):
				t.Fatal("cancelled host request did not return")
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) || len(f.calls) != 0 {
				t.Fatalf("cancelled request mutated host: record %s -> %s, calls %v, error %v", before, after, f.calls, err)
			}
		})
	}
}

func TestAppsHostDisablePreservesRetryRecordOnStopFailure(t *testing.T) {
	f := &fakeHostDocker{swarm: "swarm-1"}
	f.install(t)
	if err := saveAppsHost(AppsHostRecord{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := MarkAppsHostSwarmSwept(); err != nil {
		t.Fatal(err)
	}
	if !AppsHostEnabled() || !AppsHostSwarmSwept() {
		t.Fatalf("expected enabled and swept before stop: enabled=%v swept=%v", AppsHostEnabled(), AppsHostSwarmSwept())
	}
	origSystemctl := systemctl
	failStop := true
	systemctl = func(ctx context.Context, args ...string) error {
		if failStop && len(args) > 0 && args[0] == "stop" {
			return errors.New("systemctl stop failed")
		}
		return origSystemctl(ctx, args...)
	}
	got := EnsureAppsHost(context.Background(), protocol.AppsHostRequest{Enabled: false})
	if got.State != protocol.AppNodeFailed {
		t.Fatalf("expected AppNodeFailed when systemctl stop fails, got %+v", got)
	}
	if !AppsHostEnabled() || !AppsHostSwarmSwept() {
		t.Fatalf("failed systemctl stop must retain Enabled and SwarmSwept on disk for post-restart retry: enabled=%v swept=%v", AppsHostEnabled(), AppsHostSwarmSwept())
	}
	failStop = false
	got = EnsureAppsHost(context.Background(), protocol.AppsHostRequest{Enabled: false})
	if got.State != protocol.AppNodeStopped {
		t.Fatalf("expected AppNodeStopped once systemctl stop succeeds, got %+v", got)
	}
	if AppsHostEnabled() || AppsHostSwarmSwept() {
		t.Fatalf("successful stop must clear Enabled and SwarmSwept on disk: enabled=%v swept=%v", AppsHostEnabled(), AppsHostSwarmSwept())
	}
}

func TestAppsDockerUnitsInactive(t *testing.T) {
	orig := systemctlOutput
	t.Cleanup(func() { systemctlOutput = orig })

	states := map[string]string{"docker.socket": "inactive\n", "docker.service": "inactive\n"}
	var failUnit string
	systemctlOutput = func(_ context.Context, args ...string) ([]byte, error) {
		unit := args[len(args)-1]
		if failUnit == unit {
			return nil, errors.New("systemd unreachable")
		}
		return []byte(states[unit]), nil
	}
	if !AppsDockerUnitsInactive(context.Background()) {
		t.Fatal("expected true when both docker.socket and docker.service are inactive")
	}
	for _, state := range []string{"active", "activating", "deactivating", "reloading", "failed", ""} {
		states["docker.service"] = state + "\n"
		if AppsDockerUnitsInactive(context.Background()) {
			t.Fatalf("expected false when docker.service is %q", state)
		}
	}
	states["docker.service"] = "inactive\n"
	states["docker.socket"] = "active\n"
	if AppsDockerUnitsInactive(context.Background()) {
		t.Fatal("expected false when docker.socket is still active")
	}
	states["docker.socket"] = "inactive\n"
	failUnit = "docker.service"
	if AppsDockerUnitsInactive(context.Background()) {
		t.Fatal("expected false when systemctl fails")
	}
}

func TestAppFilesRootPinsVolumeAndRejectsLinks(t *testing.T) {
	old := appVolumeDir
	defer func() { appVolumeDir = old }()
	parent := t.TempDir()
	dir := filepath.Join(parent, "_data")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	appVolumeDir = func(context.Context, string, bool) (string, error) { return dir, nil }
	name := "nex-0123456789ab-config"
	f, e := openAppFilesRoot(context.Background(), name, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	before, _ := f.Stat()
	if e = os.Rename(dir, dir+"-old"); e != nil {
		t.Fatal(e)
	}
	os.Mkdir(dir, 0700)
	after, _ := f.Stat()
	replacement, _ := os.Stat(dir)
	if !os.SameFile(before, after) || os.SameFile(after, replacement) {
		t.Fatal("volume descriptor followed replacement")
	}
	os.Remove(dir)
	os.Symlink(dir+"-old", dir)
	if f, e := openAppFilesRoot(context.Background(), name, nil); e == nil {
		f.Close()
		t.Fatal("accepted symbolic volume root")
	}
	if _, e = openAppFilesRoot(context.Background(), "../../host", nil); e == nil {
		t.Fatal("accepted arbitrary host path")
	}
	if _, e = openAppFilesRoot(context.Background(), "", &protocol.AppsBind{Name: "bad", StorageID: "storage", Path: "data"}); e == nil {
		t.Fatal("accepted unchecked bind")
	}
}

func TestAppFilesOperationExcludesImports(t *testing.T) {
	oldDir := appVolumeDir
	defer func() { appVolumeDir = oldDir }()
	dir := t.TempDir()
	appVolumeDir = func(context.Context, string, bool) (string, error) { return dir, nil }
	name := "nex-0123456789ab-config"
	f, release, err := OpenAppFilesOperation(context.Background(), name, nil)
	if err != nil {
		t.Fatal(err)
	}
	if appsBinding.TryLock() {
		appsBinding.Unlock()
		t.Error("background bind changes are not excluded")
	}
	if appsHostMu.TryLock() {
		appsHostMu.Unlock()
		t.Error("native engine changes are not excluded")
	}
	if _, err = WriteAppVolume(context.Background(), name, strings.NewReader("")); !errors.Is(err, ErrAppVolumeBusy) {
		t.Errorf("concurrent import not fenced: %v", err)
	}
	if _, err = ReadAppVolume(context.Background(), name, io.Discard); !errors.Is(err, ErrAppVolumeBusy) {
		t.Errorf("concurrent export not fenced: %v", err)
	}
	f.Close()
	release()
	appVolumeWriting.Store(name, true)
	defer appVolumeWriting.Delete(name)
	if _, _, err = OpenAppFilesOperation(context.Background(), name, nil); !errors.Is(err, ErrAppVolumeBusy) {
		t.Fatalf("active import not fenced: %v", err)
	}
}

func TestStopAppsForHostPowerPreservesPlacementAndHoldsRestart(t *testing.T) {
	ctx := context.Background()
	host := &fakeHostDocker{swarm: "swarm-1"}
	host.install(t)
	setForTest(t, &appsHostPowerHold, filepath.Join(t.TempDir(), "power"))

	req := protocol.AppsHostRequest{Enabled: true, Advertise: "192.0.2.11"}
	EnsureAppsHost(ctx, req)
	releaseFolder, err := reserveAppFolder("folder")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := StopAppsForHostPower(ctx); !errors.Is(err, ErrAppVolumeBusy) || !host.running {
		t.Fatalf("app engine stopped with storage work active: %v", err)
	}
	releaseFolder()
	persist, release, err := StopAppsForHostPower(ctx)
	if err != nil || host.running {
		t.Fatalf("app engine stop = %v, Docker running = %t", err, host.running)
	}
	if !AppsHostEnabled() {
		t.Fatal("the desired host setting was lost during the drain")
	}
	if EnsureAppsHost(ctx, req).Error == "" || RestoreAppsHost(ctx) == nil || host.running {
		t.Fatal("a reconciliation restarted Docker under the power hold")
	}
	if releaseFolder, err := reserveAppFolder("folder"); err == nil {
		releaseFolder()
		t.Fatal("application storage work started under the power hold")
	}
	if _, err := os.Stat(appsHostPowerHold); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a transient hold survived on disk before dispatch: %v", err)
	}
	if err := persist(); err != nil {
		t.Fatal(err)
	}
	if err := RestoreAppsHost(ctx); err == nil || host.running {
		t.Fatal("reconciliation ignored the durable dispatch hold")
	}
	release()
	if err := RestoreAppsHost(ctx); err != nil || !host.running {
		t.Fatalf("releasing a failed power attempt did not permit restoration: %v", err)
	}
}

func TestStopAppsForHostPowerTimeoutPermitsRecovery(t *testing.T) {
	ctx := context.Background()
	host := &fakeHostDocker{swarm: "swarm-1"}
	host.install(t)
	setForTest(t, &appsHostPowerHold, filepath.Join(t.TempDir(), "power"))
	EnsureAppsHost(ctx, protocol.AppsHostRequest{Enabled: true, Advertise: "192.0.2.11"})
	stopCtx, cancel := context.WithCancel(ctx)
	func() {
		old := systemctl
		defer func() { systemctl = old }()
		systemctl = func(_ context.Context, _ ...string) error {
			host.running = false
			cancel()
			return stopCtx.Err()
		}
		_, _, err := StopAppsForHostPower(stopCtx)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("stop error = %v", err)
		}
	}()
	if err := RestoreAppsHost(ctx); err != nil || !host.running {
		t.Fatalf("interrupted drain left Docker held off: %v", err)
	}
}

// An ejected host's swarm node was removed by the master, but its Docker never left the
// swarm and so never took a later join. The host leaves itself, starting a stopped Docker to do it;
// a manager with other managers waits for the master to demote it, the only manager leaves, and
// nothing starts Docker during a power drain.
func TestLeaveAppsSwarm(t *testing.T) {
	ctx := context.Background()
	f := &fakeHostDocker{swarm: "swarm-1"}
	f.install(t)
	setForTest(t, &dockerSwarmState, filepath.Join(t.TempDir(), "docker-state.json"))
	setForTest(t, &appsHostPowerHold, filepath.Join(t.TempDir(), "power"))
	if err := LeaveAppsSwarm(ctx); err != nil || len(f.calls) != 0 {
		t.Fatalf("a host in no swarm touched Docker: %v %q", err, f.calls)
	}
	if err := os.WriteFile(dockerSwarmState, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(appsHostPowerHold, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := LeaveAppsSwarm(ctx); err == nil || len(f.calls) != 0 {
		t.Fatalf("Docker was touched during a power drain: %v %q", err, f.calls)
	}
	if err := os.Remove(appsHostPowerHold); err != nil {
		t.Fatal(err)
	}
	f.managers = 3
	if err := LeaveAppsSwarm(ctx); err == nil || !strings.Contains(err.Error(), "Waiting for the cluster master") || f.swarm == "" {
		t.Fatalf("a manager with other managers left before the master demoted it: %v swarm=%q %q", err, f.swarm, f.calls)
	}
	// No master can demote the swarm's only manager, so it leaves at once.
	f.managers = 1
	if err := LeaveAppsSwarm(ctx); err != nil || f.swarm != "" {
		t.Fatalf("the swarm's only manager did not leave: %v swarm=%q %q", err, f.swarm, f.calls)
	}
	// The master demoted it: a worker now, it leaves.
	f.calls, f.running, f.worker, f.swarm = nil, false, true, "swarm-1"
	writeAppsNodeCert(t, f.root, "n-1", f.swarm)
	if err := LeaveAppsSwarm(ctx); err != nil || f.swarm != "" || f.running {
		t.Fatalf("a stopped Docker did not leave and stop again: %v swarm=%q running=%v %q", err, f.swarm, f.running, f.calls)
	}
	f.calls, f.swarm = nil, "swarm-1"
	if err := saveAppsHost(AppsHostRecord{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := LeaveAppsSwarm(ctx); err != nil || f.swarm != "" || !f.running || strings.Contains(strings.Join(f.calls, "\n"), "stop") {
		t.Fatalf("a host serving applications did not leave and keep Docker running: %v swarm=%q %q", err, f.swarm, f.calls)
	}
	f.swarm = "swarm-1"
	leave := Docker
	Docker = func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
		if args[0] == "swarm" {
			return nil, errors.New("Docker is not answering")
		}
		return leave(ctx, stdin, args...)
	}
	if err := LeaveAppsSwarm(ctx); err == nil {
		t.Fatal("a failed leave was reported as done")
	}
}
