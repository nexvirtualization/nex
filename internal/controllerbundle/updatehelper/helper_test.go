// SPDX-License-Identifier: AGPL-3.0-only
package updatehelper

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/controllerbundle"
	"github.com/nexvirtualization/nex/internal/nexupdate"
)

const (
	oldVersion = "0.5.0"
	newVersion = "0.6.0"
	oldUnit    = "[Service]\nExecStart=/opt/nex-controller/current/bin/nex-controller old\n"
)

// lab is an installed bundle under a temporary root plus a signed update repository served from a directory.
type lab struct {
	t       *testing.T
	root    string
	repo    string
	h       *Helper
	calls   []string
	healthy atomic.Bool
	hook    func(call string) error
	rootKey ed25519.PrivateKey
	relKey  ed25519.PrivateKey
	trust   []byte
	data    string
}

func newLab(t *testing.T) *lab {
	t.Helper()
	l := &lab{t: t, root: t.TempDir(), repo: t.TempDir()}
	rootPub, rootKey, _ := ed25519.GenerateKey(rand.Reader)
	relPub, relKey, _ := ed25519.GenerateKey(rand.Reader)
	l.rootKey, l.relKey = rootKey, relKey
	l.trust, _ = json.Marshal(nexupdate.TrustDoc{Format: 1, Version: 1, Keys: []nexupdate.TrustKey{
		{ID: "root", Role: "root", PublicKey: base64.StdEncoding.EncodeToString(rootPub), NotAfter: time.Now().AddDate(10, 0, 0)},
		{ID: "release", Role: "release", PublicKey: base64.StdEncoding.EncodeToString(relPub), NotAfter: time.Now().AddDate(10, 0, 0), Channels: []string{"stable", "dev"}},
	}})
	l.write(l.repo, "trust.json", string(l.trust), 0o644)
	l.write(l.repo, "trust.sig", string(ed25519.Sign(rootKey, l.trust)), 0o644)

	// The installed release, its units, data and certificate.
	for name, content := range l.bundleFiles(oldVersion) {
		l.write(filepath.Join(l.root, "opt/nex-controller/releases", oldVersion), name, content, fileMode(name))
	}
	l.write(filepath.Join(l.root, "opt/nex-controller/releases", oldVersion), "lib/systemd/nex-controller.service", oldUnit, 0o644)
	if err := os.Symlink("releases/"+oldVersion, filepath.Join(l.root, "opt/nex-controller/current")); err != nil {
		t.Skip("symlinks unavailable: ", err)
	}
	for name, content := range l.bundleFiles(oldVersion) {
		if strings.HasPrefix(name, "lib/systemd/") {
			l.write(filepath.Join(l.root, "etc/systemd/system"), filepath.Base(name), content, 0o644)
		}
	}
	l.write(filepath.Join(l.root, "etc/systemd/system"), "nex-controller.service", oldUnit, 0o644)
	l.data = filepath.Join(l.root, "var/lib/nex-controller")
	l.write(l.data, "controller.db", "database-before-update", 0o600)
	l.write(l.data, "controller.db-wal", "wal-before-update", 0o600)
	l.write(filepath.Join(l.root, "opt/nex-controller/update-helper"), "nex-controller", "binary "+oldVersion, 0o755)
	l.write(filepath.Join(l.root, controllerbundle.UpdateDir), stateFile, `{"installed_sequence":1}`, 0o600)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !l.healthy.Load() {
			http.Error(w, "starting", http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(srv.Close)
	l.healthy.Store(true)
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	u, _ := url.Parse(srv.URL)
	l.write(filepath.Join(l.root, "etc/nex-controller"), "tls.crt", string(cert), 0o644)
	l.conf("method=bundle\nchannel=dev\nlisten=:" + u.Port() + "\n")

	l.h = &Helper{Root: l.root, Source: nexupdate.DirSource{Root: l.repo}, Now: time.Now, HealthTimeout: 300 * time.Millisecond, HealthInterval: 20 * time.Millisecond,
		Exec: func(_ context.Context, name string, args ...string) error {
			call := name + " " + strings.Join(args, " ")
			l.calls = append(l.calls, call)
			if l.hook != nil {
				return l.hook(call)
			}
			return nil
		}}
	return l
}

func fileMode(name string) os.FileMode {
	if name == "bin/nex-controller" {
		return 0o755
	}
	return 0o644
}

func (l *lab) write(dir, name, content string, mode os.FileMode) {
	l.t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		l.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		l.t.Fatal(err)
	}
}

func (l *lab) conf(text string) {
	l.write(filepath.Join(l.root, "etc/nex-controller"), "install.conf", text, 0o644)
}

// bundleFiles is a valid release payload; tests alter it before publishing.
func (l *lab) bundleFiles(version string) map[string]string {
	return map[string]string{
		"VERSION":                                   version + "\n",
		"bin/nex-controller":                        "binary " + version,
		"share/trust.json":                          string(l.trust),
		"lib/systemd/nex-controller.service":        "[Service]\nExecStart=/opt/nex-controller/current/bin/nex-controller " + version + "\n",
		"lib/systemd/nex-controller-update.path":    "[Path]\n",
		"lib/systemd/nex-controller-update.service": "[Service]\n",
	}
}

func tarball(t *testing.T, top string, entries []tar.Header, bodies map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, h := range entries {
		h := h
		body := bodies[h.Name]
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(body))
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			tw.Write([]byte(body))
		}
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func (l *lab) bundle(version string, files map[string]string) []byte {
	top := "nex-controller-" + version
	var entries []tar.Header
	bodies := map[string]string{}
	entries = append(entries, tar.Header{Name: top + "/", Typeflag: tar.TypeDir, Mode: 0o755})
	for name, content := range files {
		mode := int64(0o644)
		if name == "bin/nex-controller" {
			mode = 0o755
		}
		entries = append(entries, tar.Header{Name: top + "/" + name, Typeflag: tar.TypeReg, Mode: mode})
		bodies[top+"/"+name] = content
	}
	return tarball(l.t, top, entries, bodies)
}

// publish signs a release carrying blob as the controller-bundle payload and points the dev channel at it.
func (l *lab) publish(sequence, serial int, version string, blob []byte) {
	l.t.Helper()
	sum := sha256.Sum256(blob)
	hexSum := hex.EncodeToString(sum[:])
	l.write(l.repo, "blobs/sha256-"+hexSum, string(blob), 0o644)
	manifest, _ := json.Marshal(nexupdate.Manifest{Format: 1, Sequence: sequence, Label: "test", Architecture: "amd64", Created: time.Now().Add(-time.Hour),
		Components: []nexupdate.Component{{ID: "controller-bundle", Kind: "controller-bundle", SHA256: hexSum, Bytes: int64(len(blob)), OnDemand: true, Name: "nex-controller-" + version + "-linux-amd64.tar.gz"}}})
	dir := fmt.Sprintf("releases/%d", sequence)
	l.write(l.repo, dir+"/manifest.json", string(manifest), 0o644)
	l.write(l.repo, dir+"/manifest.sig", string(ed25519.Sign(l.relKey, manifest)), 0o644)
	mhash := sha256.Sum256(manifest)
	channel, _ := json.Marshal(nexupdate.Channel{Format: 1, Channel: "dev", ChannelSerial: serial, Sequence: sequence, ManifestSHA256: hex.EncodeToString(mhash[:]), Expires: time.Now().Add(24 * time.Hour)})
	l.write(l.repo, "dev/channel.json", string(channel), 0o644)
	l.write(l.repo, "dev/channel.sig", string(ed25519.Sign(l.relKey, channel)), 0o644)
}

func (l *lab) publishValid(sequence, serial int, version string) {
	l.publish(sequence, serial, version, l.bundle(version, l.bundleFiles(version)))
}

func (l *lab) request(id, action string) {
	l.t.Helper()
	l.write(l.data, controllerbundle.RequestFile, fmt.Sprintf(`{"id":%q,"action":%q}`, id, action), 0o600)
}

// process runs the helper on the pending request and returns the operation it recorded.
func (l *lab) process() controllerbundle.Status {
	l.t.Helper()
	if err := l.h.Process(context.Background()); err != nil {
		l.t.Fatal(err)
	}
	return l.status()
}

func (l *lab) status() controllerbundle.Status {
	l.t.Helper()
	s, err := controllerbundle.ReadStatus(filepath.Join(l.root, controllerbundle.UpdateDir, controllerbundle.StatusFile))
	if err != nil {
		l.t.Fatal(err)
	}
	return s
}

func (l *lab) current() string {
	target, err := os.Readlink(filepath.Join(l.root, "opt/nex-controller/current"))
	if err != nil {
		l.t.Fatal(err)
	}
	return target
}

func (l *lab) readData(name string) string {
	b, err := os.ReadFile(filepath.Join(l.data, name))
	if err != nil {
		return "<" + err.Error() + ">"
	}
	return string(b)
}

func (l *lab) requestGone() bool {
	_, err := os.Lstat(filepath.Join(l.data, controllerbundle.RequestFile))
	_, err2 := os.Lstat(filepath.Join(l.root, controllerbundle.UpdateDir, processingFile))
	return err != nil && err2 != nil
}

func TestCheckReportsAvailableThenApplySwitchesAndPrunes(t *testing.T) {
	l := newLab(t)
	l.publishValid(2, 1, newVersion)

	l.request("check-request-1", "check")
	s := l.process()
	if s.Operation.State != "succeeded" || s.Operation.ToVersion != newVersion || s.Operation.FromVersion != oldVersion || s.Available == nil || s.Available.Version != newVersion || s.Available.Sequence != 2 || s.CheckedAt == nil {
		t.Fatalf("check = %+v op=%+v", s, s.Operation)
	}
	if l.current() != "releases/"+oldVersion || len(l.calls) != 0 {
		t.Fatalf("a check changed the installation: %s %v", l.current(), l.calls)
	}
	if info, _ := os.Stat(filepath.Join(l.root, controllerbundle.UpdateDir, controllerbundle.StatusFile)); info.Mode().Perm() != 0o644 {
		t.Fatalf("status.json mode %v", info.Mode())
	}
	if !l.requestGone() {
		t.Fatal("the request was not consumed")
	}

	// A stale third release must be pruned, the previous one kept.
	l.write(filepath.Join(l.root, "opt/nex-controller/releases"), "0.4.0/VERSION", "0.4.0", 0o644)
	l.request("apply-request-1", "apply")
	s = l.process()
	if s.Operation.State != "succeeded" || s.Operation.Error != "" || s.Available != nil {
		t.Fatalf("apply = %+v", s.Operation)
	}
	if l.current() != "releases/"+newVersion {
		t.Fatalf("current = %s", l.current())
	}
	if b, err := os.ReadFile(filepath.Join(l.root, "opt/nex-controller/update-helper/nex-controller")); err != nil || string(b) != "binary "+newVersion {
		t.Fatalf("committed helper = %q, %v", b, err)
	}
	want := []string{"systemctl stop nex-controller.service", "systemctl daemon-reload", "systemctl start nex-controller.service"}
	if strings.Join(l.calls, "|") != strings.Join(want, "|") {
		t.Fatalf("systemctl calls = %v", l.calls)
	}
	unit, _ := os.ReadFile(filepath.Join(l.root, "etc/systemd/system/nex-controller.service"))
	if !strings.Contains(string(unit), newVersion) {
		t.Fatalf("the new unit was not installed: %s", unit)
	}
	releases, _ := os.ReadDir(filepath.Join(l.root, "opt/nex-controller/releases"))
	var names []string
	for _, e := range releases {
		names = append(names, e.Name())
	}
	if strings.Join(names, ",") != oldVersion+","+newVersion {
		t.Fatalf("releases after prune = %v", names)
	}
	if _, err := os.Stat(filepath.Join(l.root, controllerbundle.UpdateDir, "checkpoint")); err == nil {
		t.Fatal("the checkpoint outlived a successful update")
	}

	// The next check sees nothing newer, and an apply with nothing newer is refused.
	l.request("check-request-2", "check")
	if s = l.process(); s.Available != nil || s.Operation.State != "succeeded" {
		t.Fatalf("second check = %+v %+v", s, s.Operation)
	}
	l.request("apply-request-2", "apply")
	if s = l.process(); s.Operation.State != "failed" || !strings.Contains(s.Operation.Error, "no newer") {
		t.Fatalf("apply of nothing = %+v", s.Operation)
	}
}

func TestRequestIsConsumedEvenWhenTheOperationFails(t *testing.T) {
	l := newLab(t)
	os.Remove(filepath.Join(l.root, "etc/nex-controller/install.conf"))
	l.request("failing-request-1", "apply")
	s := l.process()
	if s.Operation == nil || s.Operation.State != "failed" || s.Operation.ID != "failing-request-1" || s.Operation.Error == "" || s.Operation.FinishedAt == nil {
		t.Fatalf("status = %+v", s.Operation)
	}
	if !l.requestGone() {
		t.Fatal("a failed request was left behind to retrigger the path unit")
	}
}

func TestMalformedLinkedAndOversizedRequestsAreRefusedAndConsumed(t *testing.T) {
	l := newLab(t)
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte(`{"id":"linked-request-1","action":"apply"}`), 0o600)
	request := filepath.Join(l.data, controllerbundle.RequestFile)
	cases := map[string]func(){
		"symlink": func() { os.Symlink(secret, request) },
		"oversized": func() {
			l.write(l.data, controllerbundle.RequestFile, `{"id":"big-request-1","action":"apply","pad":"`+strings.Repeat("x", 5000)+`"}`, 0o600)
		},
		"directory": func() { os.Mkdir(request, 0o700) },
		"bad id":    func() { l.request("x", "apply") },
		"bad json": func() {
			l.write(l.data, controllerbundle.RequestFile, `{"id":"bad-json-request","action":"apply"} trailing`, 0o600)
		},
		"action": func() { l.request("action-request-1", "rollback") },
	}
	for name, make := range cases {
		make()
		if err := l.h.Process(context.Background()); err == nil {
			t.Errorf("%s: no error", name)
		}
		if !l.requestGone() {
			t.Errorf("%s: request or processing.json still present", name)
			os.RemoveAll(request)
		}
		if s, _ := controllerbundle.ReadStatus(filepath.Join(l.root, controllerbundle.UpdateDir, controllerbundle.StatusFile)); s.Operation != nil {
			t.Errorf("%s: acted on a refused request: %+v", name, s.Operation)
		}
	}
	if b, _ := os.ReadFile(secret); !strings.Contains(string(b), "linked-request-1") {
		t.Fatal("the linked file was modified")
	}
	if len(l.calls) != 0 {
		t.Fatalf("refused requests ran %v", l.calls)
	}
	if err := l.h.Process(context.Background()); err != nil {
		t.Fatalf("no request must be a quiet no-op: %v", err)
	}
}

func TestUnpackRefusesUnsafeArchives(t *testing.T) {
	const top = "nex-controller-1.0.0"
	file := func(name string) tar.Header { return tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644} }
	cases := map[string][]tar.Header{
		"traversal":      {file(top + "/../evil")},
		"deep traversal": {file(top + "/a/../../evil")},
		"absolute":       {file("/etc/evil")},
		"other top":      {file("other/bin/x")},
		"no top":         {file("bin/x")},
		"backslash":      {file(top + `/a\..\evil`)},
		"symlink abs":    {{Name: top + "/l", Typeflag: tar.TypeSymlink, Linkname: "/etc"}},
		"symlink escape": {{Name: top + "/l", Typeflag: tar.TypeSymlink, Linkname: "../../etc"}},
		"nested escape":  {{Name: top + "/a/l", Typeflag: tar.TypeSymlink, Linkname: "../../x"}},
		"hardlink":       {{Name: top + "/h", Typeflag: tar.TypeLink, Linkname: top + "/x"}},
		"char device":    {{Name: top + "/dev", Typeflag: tar.TypeChar, Mode: 0o600}},
		"fifo":           {{Name: top + "/fifo", Typeflag: tar.TypeFifo, Mode: 0o600}},
		"write via link": {{Name: top + "/l", Typeflag: tar.TypeSymlink, Linkname: "."}, file(top + "/l/../x")},
		"duplicate":      {file(top + "/x"), file(top + "/x")},
	}
	for name, entries := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			archive := filepath.Join(dir, "bundle.tar.gz")
			os.WriteFile(archive, tarball(t, top, entries, nil), 0o644)
			dest := filepath.Join(dir, "releases", "1.0.0.partial")
			if err := unpack(archive, dest, top); err == nil {
				t.Fatal("unsafe archive accepted")
			}
			for _, escaped := range []string{"evil", "etc", "x"} {
				if _, err := os.Lstat(filepath.Join(dir, escaped)); err == nil {
					t.Fatalf("%s escaped the release", escaped)
				}
			}
		})
	}
	t.Run("valid", func(t *testing.T) {
		dir := t.TempDir()
		archive := filepath.Join(dir, "bundle.tar.gz")
		entries := []tar.Header{{Name: top + "/", Typeflag: tar.TypeDir, Mode: 0o755}, file(top + "/share/a"), {Name: top + "/bin/run", Typeflag: tar.TypeReg, Mode: 0o755}, {Name: top + "/share/link", Typeflag: tar.TypeSymlink, Linkname: "a"}}
		os.WriteFile(archive, tarball(t, top, entries, map[string]string{top + "/share/a": "data", top + "/bin/run": "#!"}), 0o644)
		dest := filepath.Join(dir, "out")
		if err := unpack(archive, dest, top); err != nil {
			t.Fatal(err)
		}
		if info, _ := os.Stat(filepath.Join(dest, "bin/run")); info.Mode().Perm() != 0o755 {
			t.Fatalf("mode %v", info.Mode())
		}
		if b, _ := os.ReadFile(filepath.Join(dest, "share/link")); string(b) != "data" {
			t.Fatalf("link = %q", b)
		}
	})
}

func TestDowngradeIsRefusedAndNothingChanges(t *testing.T) {
	l := newLab(t)
	l.write(filepath.Join(l.root, controllerbundle.UpdateDir), stateFile, `{"installed_sequence":5}`, 0o600)
	l.publishValid(3, 9, "0.4.0")
	for _, action := range []string{"check", "apply"} {
		l.request("downgrade-"+action, action)
		s := l.process()
		if s.Operation.State != "failed" || !strings.Contains(s.Operation.Error, "downgrade refused") || s.Available != nil {
			t.Fatalf("%s = %+v", action, s.Operation)
		}
	}
	if l.current() != "releases/"+oldVersion || len(l.calls) != 0 {
		t.Fatalf("installation changed: %s %v", l.current(), l.calls)
	}
}

func TestOlderChannelPointerIsReplayRefused(t *testing.T) {
	l := newLab(t)
	l.publishValid(2, 7, newVersion)
	l.request("replay-first-1", "check")
	if s := l.process(); s.Operation.State != "succeeded" {
		t.Fatalf("first check = %+v", s.Operation)
	}
	l.publishValid(2, 6, newVersion)
	l.request("replay-second-1", "check")
	if s := l.process(); s.Operation.State != "failed" || !strings.Contains(s.Operation.Error, "channel_replayed") {
		t.Fatalf("an older channel pointer was accepted: %+v", s.Operation)
	}
}

func TestForgedMetadataIsRefused(t *testing.T) {
	l := newLab(t)
	l.publishValid(2, 1, newVersion)
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	channel, _ := os.ReadFile(filepath.Join(l.repo, "dev/channel.json"))
	l.write(l.repo, "dev/channel.sig", string(ed25519.Sign(stranger, channel)), 0o644)
	l.request("forged-request-1", "apply")
	if s := l.process(); s.Operation.State != "failed" || !strings.Contains(s.Operation.Error, "bad_signature") {
		t.Fatalf("forged channel = %+v", s.Operation)
	}
	if len(l.calls) != 0 {
		t.Fatalf("ran %v", l.calls)
	}
}

func TestBlobThatDoesNotMatchTheManifestIsRefusedBeforeAnythingStops(t *testing.T) {
	l := newLab(t)
	blob := l.bundle(newVersion, l.bundleFiles(newVersion))
	l.publish(2, 1, newVersion, blob)
	sum := sha256.Sum256(blob)
	blob[len(blob)-9] ^= 0xff
	os.WriteFile(filepath.Join(l.repo, "blobs", "sha256-"+hex.EncodeToString(sum[:])), blob, 0o644)
	l.request("tampered-request-1", "apply")
	s := l.process()
	if s.Operation.State != "failed" || !strings.Contains(s.Operation.Error, "blob_mismatch") {
		t.Fatalf("tampered blob = %+v", s.Operation)
	}
	if len(l.calls) != 0 || l.current() != "releases/"+oldVersion {
		t.Fatalf("installation changed: %s %v", l.current(), l.calls)
	}
}

func TestBundlesThatDoNotMatchTheReleaseAreRefusedBeforeAnythingStops(t *testing.T) {
	foreign := func(l *lab) map[string]string {
		files := l.bundleFiles(newVersion)
		files["share/trust.json"] = `{"format":1,"version":1,"keys":[]}`
		return files
	}
	cases := map[string]func(l *lab) map[string]string{
		"foreign trust root": foreign,
		"wrong VERSION": func(l *lab) map[string]string {
			files := l.bundleFiles(newVersion)
			files["VERSION"] = "9.9.9\n"
			return files
		},
		"missing binary": func(l *lab) map[string]string {
			files := l.bundleFiles(newVersion)
			delete(files, "bin/nex-controller")
			return files
		},
	}
	for name, files := range cases {
		t.Run(name, func(t *testing.T) {
			l := newLab(t)
			l.publish(2, 1, newVersion, l.bundle(newVersion, files(l)))
			l.request("mismatch-request-1", "apply")
			if s := l.process(); s.Operation.State != "failed" || s.Operation.Error == "" {
				t.Fatalf("%+v", s.Operation)
			}
			if len(l.calls) != 0 || l.current() != "releases/"+oldVersion {
				t.Fatalf("installation changed: %s %v", l.current(), l.calls)
			}
			if _, err := os.Stat(filepath.Join(l.root, "opt/nex-controller/releases", newVersion)); err == nil {
				t.Fatal("a refused release was left installed")
			}
			if _, err := os.Stat(filepath.Join(l.root, "opt/nex-controller/releases", newVersion+".partial")); err == nil {
				t.Fatal("a partial unpack was left behind")
			}
		})
	}
}

func TestUnhealthyReleaseRollsBackDataAndCurrent(t *testing.T) {
	l := newLab(t)
	l.publishValid(2, 1, newVersion)
	// The new release migrates the database and then never answers.
	l.hook = func(call string) error {
		if call == "systemctl start nex-controller.service" && l.current() == "releases/"+newVersion {
			l.healthy.Store(false)
			os.WriteFile(filepath.Join(l.data, "controller.db"), []byte("migrated-by-new-release"), 0o600)
			os.Remove(filepath.Join(l.data, "controller.db-wal"))
			os.WriteFile(filepath.Join(l.data, "controller.db-shm"), []byte("stray"), 0o600)
		}
		if call == "systemctl start nex-controller.service" && l.current() == "releases/"+oldVersion {
			l.healthy.Store(true)
		}
		return nil
	}
	l.request("rollback-request-1", "apply")
	s := l.process()
	if s.Operation.State != "rolled_back" || !strings.Contains(s.Operation.Error, "did not become healthy") || s.Operation.FinishedAt == nil {
		t.Fatalf("outcome = %+v", s.Operation)
	}
	if l.current() != "releases/"+oldVersion {
		t.Fatalf("current = %s", l.current())
	}
	if l.readData("controller.db") != "database-before-update" || l.readData("controller.db-wal") != "wal-before-update" || strings.HasPrefix(l.readData("controller.db-shm"), "stray") {
		t.Fatalf("data not restored: %q %q %q", l.readData("controller.db"), l.readData("controller.db-wal"), l.readData("controller.db-shm"))
	}
	unit, _ := os.ReadFile(filepath.Join(l.root, "etc/systemd/system/nex-controller.service"))
	if string(unit) != oldUnit {
		t.Fatalf("the previous unit was not restored: %s", unit)
	}
	want := "stop|daemon-reload|start|stop|daemon-reload|start"
	var got []string
	for _, call := range l.calls {
		got = append(got, strings.TrimSuffix(strings.TrimPrefix(call, "systemctl "), " nex-controller.service"))
	}
	if strings.Join(got, "|") != want {
		t.Fatalf("systemctl calls = %v", l.calls)
	}
	if b, _ := os.ReadFile(filepath.Join(l.root, controllerbundle.UpdateDir, stateFile)); strings.Contains(string(b), `"installed_sequence":2`) {
		t.Fatalf("a rolled back release was recorded as installed: %s", b)
	}
	if _, err := os.Stat(filepath.Join(l.root, controllerbundle.UpdateDir, "checkpoint")); err == nil {
		t.Fatal("the checkpoint survived a successful rollback")
	}
	if _, err := os.Stat(filepath.Join(l.root, "opt/nex-controller/releases", newVersion)); err == nil {
		t.Fatal("the failed release survived a successful rollback")
	}
}

func TestFailedStartRollsBackAndAnUnrestorableRollbackIsReportedFailed(t *testing.T) {
	l := newLab(t)
	l.publishValid(2, 1, newVersion)
	l.hook = func(call string) error {
		if call == "systemctl start nex-controller.service" {
			return fmt.Errorf("unit failed")
		}
		return nil
	}
	l.request("start-failure-1", "apply")
	if err := l.h.Process(context.Background()); err == nil {
		t.Fatal("failed rollback must be retried")
	}
	s := l.status()
	if s.Operation.State != "failed" || !strings.Contains(s.Operation.Error, "unit failed") || !strings.Contains(s.Operation.Error, "rollback") {
		t.Fatalf("outcome = %+v", s.Operation)
	}
	if l.current() != "releases/"+oldVersion {
		t.Fatalf("current = %s", l.current())
	}
	if l.readData("controller.db") != "database-before-update" {
		t.Fatalf("data = %q", l.readData("controller.db"))
	}
	// The failed release and the checkpoint stay for diagnosis when the restore did not succeed.
	if _, err := os.Stat(filepath.Join(l.root, controllerbundle.UpdateDir, "checkpoint")); err != nil {
		t.Fatalf("the checkpoint was removed although the rollback failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(l.root, "opt/nex-controller/releases", newVersion)); err != nil {
		t.Fatalf("the failed release was removed although the rollback failed: %v", err)
	}
}

func TestSymlinkedDatabaseIsRefusedAndNeverCopied(t *testing.T) {
	l := newLab(t)
	l.publishValid(2, 1, newVersion)
	secret := filepath.Join(l.root, "root-only-secret")
	if err := os.WriteFile(secret, []byte("root secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(l.data, "controller.db")
	os.Remove(db)
	if err := os.Symlink(secret, db); err != nil {
		t.Skip("symlinks unavailable: ", err)
	}
	l.request("symlink-1", "apply")
	s := l.process()
	if s.Operation.State != "failed" || !strings.Contains(s.Operation.Error, "not a regular file") {
		t.Fatalf("outcome = %+v", s.Operation)
	}
	if l.current() != "releases/"+oldVersion || len(l.calls) != 0 {
		t.Fatalf("the installation changed: %s %v", l.current(), l.calls)
	}
	if _, err := os.Stat(filepath.Join(l.root, controllerbundle.UpdateDir, "checkpoint", "controller.db")); err == nil {
		t.Fatal("the linked file was copied into the checkpoint")
	}

	// The copy itself refuses a link too (the restore path).
	if err := copyFile(db, filepath.Join(t.TempDir(), "out"), nil); err == nil {
		t.Fatal("copyFile followed a link")
	}
}

func TestAStateWithoutAnInstalledSequenceRefusesEveryRelease(t *testing.T) {
	l := newLab(t)
	os.Remove(filepath.Join(l.root, controllerbundle.UpdateDir, stateFile))
	l.publishValid(1, 1, "0.4.0")
	for _, action := range []string{"check", "apply"} {
		l.request("no-sequence-"+action, action)
		s := l.process()
		if s.Operation.State != "failed" || !strings.Contains(s.Operation.Error, "not recorded") || s.Available != nil {
			t.Fatalf("%s = %+v", action, s.Operation)
		}
	}
	if l.current() != "releases/"+oldVersion || len(l.calls) != 0 {
		t.Fatalf("installation changed: %s %v", l.current(), l.calls)
	}
}

func TestServerThatStopsSendingFailsTheReadInsteadOfHangingForever(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000000")
		w.Write([]byte("first bytes"))
		w.(http.Flusher).Flush()
		<-release
	}))
	defer srv.Close()
	defer close(release)
	src := nexupdate.HTTPSource{Base: srv.URL, Client: newHTTPClient(200 * time.Millisecond)}
	done := make(chan error, 1)
	go func() {
		body, _, _, err := src.Blob(context.Background(), "blob", 0, "")
		if err == nil {
			_, err = io.ReadAll(body)
			body.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("the read of a stalled body succeeded")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a stalled server blocked the read past the stall deadline")
	}
}

func TestStopFailureChangesNothing(t *testing.T) {
	l := newLab(t)
	l.publishValid(2, 1, newVersion)
	l.hook = func(call string) error {
		if strings.HasPrefix(call, "systemctl stop") {
			return fmt.Errorf("cannot stop")
		}
		return nil
	}
	l.request("stop-failure-1", "apply")
	if err := l.h.Process(context.Background()); err == nil {
		t.Fatal("failed stop must be retried")
	}
	if s := l.status(); s.Operation.State != "failed" {
		t.Fatalf("outcome = %+v", s.Operation)
	}
	if l.current() != "releases/"+oldVersion || l.readData("controller.db") != "database-before-update" {
		t.Fatalf("installation changed: %s", l.current())
	}
}

func TestInstallConfigDrivesTheChannel(t *testing.T) {
	l := newLab(t)
	l.publishValid(2, 1, newVersion)
	l.conf("method=bundle\nchannel=stable\nlisten=:8443\n")
	l.request("channel-request-1", "check")
	if s := l.process(); s.Operation.State != "failed" || !strings.Contains(s.Operation.Error, "metadata") {
		t.Fatalf("the stable channel does not exist in the repository: %+v", s.Operation)
	}
}

func TestInterruptedSwitchRecoversBeforeNextRequest(t *testing.T) {
	for _, point := range []string{"stop", "start"} {
		t.Run(point, func(t *testing.T) {
			l := newLab(t)
			l.publishValid(2, 1, newVersion)
			l.request("interrupted-apply", "apply")
			l.hook = func(call string) error {
				if (point == "stop" && strings.HasPrefix(call, "systemctl stop")) ||
					(point == "start" && strings.HasPrefix(call, "systemctl start")) {
					if point == "start" {
						os.WriteFile(filepath.Join(l.data, "controller.db"), []byte("migrated"), 0o600)
					}
					panic("helper died")
				}
				return nil
			}
			func() {
				defer func() {
					if recover() == nil {
						t.Fatal("helper did not reach interruption")
					}
				}()
				_ = l.h.Process(context.Background())
			}()
			l.hook = nil
			l.request("next-check-01", "check")
			s := l.process()
			if s.Operation.ID != "next-check-01" || s.Operation.State != "succeeded" {
				t.Fatalf("next request: %+v", s.Operation)
			}
			if l.current() != "releases/"+oldVersion || l.readData("controller.db") != "database-before-update" {
				t.Fatalf("interrupted update not recovered: %s %q", l.current(), l.readData("controller.db"))
			}
		})
	}
}

func TestRollbackStopFailurePreservesRecoveryAndRetries(t *testing.T) {
	l := newLab(t)
	l.publishValid(2, 1, newVersion)
	stops := 0
	l.hook = func(call string) error {
		if strings.HasPrefix(call, "systemctl stop") {
			stops++
			if stops > 1 {
				return fmt.Errorf("stop refused")
			}
		}
		if strings.HasPrefix(call, "systemctl start") && l.current() == "releases/"+newVersion {
			os.WriteFile(filepath.Join(l.data, "controller.db"), []byte("migrated"), 0o600)
			return fmt.Errorf("new release failed")
		}
		return nil
	}
	l.request("rollback-stop-01", "apply")
	if err := l.h.Process(context.Background()); err == nil {
		t.Fatal("failed rollback must be retried")
	}
	dir := filepath.Join(l.root, controllerbundle.UpdateDir)
	for _, name := range []string{processingFile, recoveryFile, "checkpoint/complete"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("%s missing: %v", name, err)
		}
	}
	if l.current() != "releases/"+newVersion || l.readData("controller.db") != "migrated" {
		t.Fatal("rollback modified a running release")
	}
	l.request("waiting-check-01", "check")
	if err := l.h.Process(context.Background()); err == nil {
		t.Fatal("failed recovery accepted another request")
	}
	if _, err := os.Stat(filepath.Join(l.data, controllerbundle.RequestFile)); err != nil {
		t.Fatalf("waiting request was consumed: %v", err)
	}
	os.Remove(filepath.Join(l.data, controllerbundle.RequestFile))
	l.hook = nil
	if err := l.h.Process(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.status().Operation.State != "rolled_back" || l.current() != "releases/"+oldVersion || l.readData("controller.db") != "database-before-update" {
		t.Fatalf("retry did not restore: %+v", l.status().Operation)
	}
}

func TestRecoveryResumesAfterRestoreAndCommit(t *testing.T) {
	for _, phase := range []string{"restored", "committed", "switching-committed"} {
		t.Run(phase, func(t *testing.T) {
			l := newLab(t)
			l.request("recovery-apply-01", "apply")
			if _, found, err := l.h.consume(); err != nil || !found {
				t.Fatalf("consume: %v", err)
			}
			for name, content := range l.bundleFiles(newVersion) {
				l.write(filepath.Join(l.root, "opt/nex-controller/releases", newVersion), name, content, fileMode(name))
			}
			r := &run{h: l.h}
			if err := r.checkpoint(); err != nil {
				t.Fatal(err)
			}
			rec := recovery{Previous: "releases/" + oldVersion, Version: newVersion, Sequence: 2, Phase: phase}
			if phase == "switching-committed" {
				rec.Phase = "switching"
			}
			if phase != "restored" {
				l.write(filepath.Join(l.root, controllerbundle.UpdateDir), stateFile, `{"installed_sequence":2}`, 0o600)
				if err := l.h.switchCurrent("releases/" + newVersion); err != nil {
					t.Fatal(err)
				}
			} else {
				l.write(l.data, "controller.db", "writes-after-restore", 0o600)
			}
			if err := r.saveRecovery(rec); err != nil {
				t.Fatal(err)
			}
			if err := l.h.Process(context.Background()); err != nil {
				t.Fatal(err)
			}
			if phase == "restored" {
				if l.readData("controller.db") != "writes-after-restore" || l.status().Operation.State != "rolled_back" {
					t.Fatal("resumption restored data a second time")
				}
			} else if l.current() != "releases/"+newVersion || l.status().Operation.State != "succeeded" {
				t.Fatal("committed release was not retained")
			}
		})
	}
}

func TestHealthUsesConfiguredListener(t *testing.T) {
	for _, tc := range []struct{ network, listen, configured string }{
		{"tcp4", "127.0.0.2:0", "127.0.0.2"},
		{"tcp4", "127.0.0.1:0", ""},
		{"tcp4", "127.0.0.1:0", "0.0.0.0"},
		{"tcp6", "[::1]:0", "::1"},
		{"tcp6", "[::1]:0", "::"},
	} {
		t.Run(tc.configured+"-"+tc.network, func(t *testing.T) {
			listener, err := net.Listen(tc.network, tc.listen)
			if err != nil {
				t.Skipf("listener unavailable: %v", err)
			}
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			srv.Listener.Close()
			srv.Listener = listener
			srv.StartTLS()
			defer srv.Close()
			l := newLab(t)
			cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
			l.write(filepath.Join(l.root, "etc/nex-controller"), "tls.crt", string(cert), 0o644)
			_, port, _ := net.SplitHostPort(listener.Addr().String())
			r := &run{h: l.h, cfg: controllerbundle.InstallConfig{Listen: net.JoinHostPort(tc.configured, port)}}
			if err := r.waitHealthy(context.Background()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestInterruptedConsumeIsReportedBeforeNewWork(t *testing.T) {
	l := newLab(t)
	l.request("consumed-apply-01", "apply")
	if _, found, err := l.h.consume(); err != nil || !found {
		t.Fatalf("consume: %v", err)
	}
	if err := l.h.Process(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := l.status(); s.Operation == nil || s.Operation.ID != "consumed-apply-01" || s.Operation.State != "failed" {
		t.Fatalf("interrupted request: %+v", s.Operation)
	}
	if l.current() != "releases/"+oldVersion {
		t.Fatal("an interrupted pre-switch request changed the release")
	}
}

func TestStartupGateRestoresBeforeControllerStarts(t *testing.T) {
	l := newLab(t)
	l.publishValid(2, 1, newVersion)
	l.request("boot-recovery-01", "apply")
	l.hook = func(call string) error {
		if strings.HasPrefix(call, "systemctl start") {
			os.WriteFile(filepath.Join(l.data, "controller.db"), []byte("migrated"), 0o600)
			panic("power loss")
		}
		return nil
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("helper did not reach candidate start")
			}
		}()
		_ = l.h.Process(context.Background())
	}()
	helper := filepath.Join(l.root, "opt/nex-controller/update-helper/nex-controller")
	if b, err := os.ReadFile(helper); err != nil || string(b) != "binary "+oldVersion {
		t.Fatalf("uncommitted candidate replaced recovery helper: %q %v", b, err)
	}
	l.calls = nil
	l.hook = nil
	if err := l.h.RecoverBeforeStart(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.current() != "releases/"+oldVersion || l.readData("controller.db") != "database-before-update" {
		t.Fatal("startup gate did not restore before starting")
	}
	for _, call := range l.calls {
		if strings.HasPrefix(call, "systemctl stop") || strings.HasPrefix(call, "systemctl start") {
			t.Fatalf("offline recovery changed service state: %s", call)
		}
	}
}

func TestStartupGateBlocksSwitchingButAllowsUpdaterStart(t *testing.T) {
	l := newLab(t)
	lock, err := l.h.lock(false)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	r := &run{h: l.h}
	rec := recovery{Previous: "releases/" + oldVersion, Version: newVersion, Sequence: 2, Phase: "switching"}
	if err := r.saveRecovery(rec); err != nil {
		t.Fatal(err)
	}
	if err := l.h.RecoverBeforeStart(context.Background()); err == nil {
		t.Fatal("startup was allowed during a switch")
	}
	rec.Phase = "rolling-back"
	if err := r.saveRecovery(rec); err != nil {
		t.Fatal(err)
	}
	if err := l.h.RecoverBeforeStart(context.Background()); err == nil {
		t.Fatal("startup was allowed during rollback")
	}
	for _, phase := range []string{"starting", "restored"} {
		rec.Phase = phase
		if err := r.saveRecovery(rec); err != nil {
			t.Fatal(err)
		}
		if err := l.h.RecoverBeforeStart(context.Background()); err != nil {
			t.Fatalf("%s: %v", phase, err)
		}
	}
}

func TestStatusWriteFailureRetainsRequestForRecovery(t *testing.T) {
	for _, phase := range []string{"initial", "final"} {
		t.Run(phase, func(t *testing.T) {
			l := newLab(t)
			l.publishValid(2, 1, newVersion)
			if phase == "initial" {
				l.request("earlier-check-01", "check")
				l.process()
			}
			statusPath := filepath.Join(l.root, controllerbundle.UpdateDir, controllerbundle.StatusFile)
			blockStatus := func() {
				if err := os.Mkdir(statusPath+".tmp", 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if phase == "initial" {
				blockStatus()
			} else {
				l.hook = func(call string) error {
					if strings.HasPrefix(call, "systemctl start") && l.current() == "releases/"+newVersion {
						blockStatus()
					}
					return nil
				}
			}
			l.request("status-failure-01", "apply")
			if err := l.h.Process(context.Background()); err == nil {
				t.Fatal("status write unexpectedly succeeded")
			}
			if _, err := os.Stat(filepath.Join(l.root, controllerbundle.UpdateDir, processingFile)); err != nil {
				t.Fatalf("request evidence was lost: %v", err)
			}
			if err := os.Remove(statusPath + ".tmp"); err != nil {
				t.Fatal(err)
			}
			l.hook = nil
			if err := l.h.Process(context.Background()); err != nil {
				t.Fatal(err)
			}
			s := l.status()
			want := "failed"
			if phase == "final" {
				want = "succeeded"
			}
			if s.Operation == nil || s.Operation.ID != "status-failure-01" || s.Operation.State != want || s.Operation.FinishedAt == nil {
				t.Fatalf("recovered status = %+v", s.Operation)
			}
		})
	}
}
