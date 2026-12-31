// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/hostimage"
	"github.com/nexvirtualization/nex/internal/nexupdate"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// idlePlatform is a host that is up and has nothing staged.
type idlePlatform struct{}

func (idlePlatform) Booted(context.Context) (nexupdate.Booted, error) {
	return nexupdate.Booted{RootHash: strings.Repeat("0", 64), Label: "dev", Sequence: 4}, nil
}
func (idlePlatform) Verify(string) (*hostimage.Release, error) { return nil, nil }
func (idlePlatform) Stage(context.Context, *hostimage.Release, nexupdate.Booted) (string, error) {
	return "", nil
}
func (idlePlatform) Arm(context.Context, *hostimage.Release) error         { return nil }
func (idlePlatform) Disarm(context.Context, nexupdate.ReleaseRecord) error { return nil }
func (idlePlatform) Rollback(context.Context, nexupdate.ReleaseRecord, nexupdate.ReleaseRecord) error {
	return nil
}
func (idlePlatform) Entries(context.Context) ([]hostimage.UKIEntry, error) { return nil, nil }

// idleUpdateEngine is an update engine over a host that is up and has nothing staged, whose update
// source is not a valid URL, rooted in dir.
func idleUpdateEngine(t *testing.T, dir string) *nexupdate.Engine {
	t.Helper()
	return nexupdate.NewEngine(nexupdate.Config{
		Dir: filepath.Join(dir, "image"), TrustDir: filepath.Join(dir, "update"), Root: dir, PinnedTrust: signedRelease(t, "dev", 4).pinned,
		Platform: idlePlatform{},
		Settings: func() (string, string) { return "not a url", "stable" },
	})
}

func imageService(t *testing.T) (*Service, string, string) {
	t.Helper()
	dir := t.TempDir()
	cfg := Config{DataDir: filepath.Join(dir, "state"), AgentStateDir: filepath.Join(dir, "agent"), Authenticate: testRootAuth,
		Engine: vmhost.Config{StateDir: filepath.Join(dir, "vmstate"), StorageDir: filepath.Join(dir, "storage"), Bridge: "br0"}, ImageUpdate: idleUpdateEngine(t, dir)}
	s, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	cookie, csrf := loginLocal(t, s)
	return s, cookie, csrf
}

func post(s *Service, path string, body any, cookie, csrf string) (int, map[string]any) {
	w := callLocal(s, "POST", path, body, cookie, csrf, "https://core.test")
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func TestImageUpdateRoutes(t *testing.T) {
	s, cookie, csrf := imageService(t)
	for _, p := range []string{"check", "apply", "activate", "rollback", "cancel"} {
		if w := callLocal(s, "POST", "/api/local/v1/updates/"+p, map[string]any{}, "", "", "https://core.test"); w.Code != 401 {
			t.Fatalf("%s without a session: %d", p, w.Code)
		}
	}
	w := callLocal(s, "GET", "/api/local/v1/updates", nil, cookie, csrf, "https://core.test")
	var st nexupdate.ImageStatus
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &st) != nil || st.Phase != "idle" || st.Running || st.Channel != "stable" ||
		len(st.Slots) != 1 || st.Slots[0].Role != "booted" || st.Slots[0].Sequence != 4 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}

	code, body := post(s, "/api/local/v1/updates/check", map[string]any{}, cookie, csrf)
	if code != 503 || body["code"] != "source_unconfigured" || body["error"] == "" {
		t.Fatalf("%d %v", code, body)
	}
	for _, c := range []struct {
		path string
		body map[string]any
		code int
		why  string
	}{
		{"activate", map[string]any{"request_id": "req-activate-01"}, 409, "nothing_staged"},
		{"rollback", map[string]any{"request_id": "req-rollback-01"}, 409, "nothing_to_roll_back"},
		{"cancel", map[string]any{"request_id": "req-cancel-0001"}, 409, "nothing_to_cancel"},
		{"apply", map[string]any{"request_id": "x"}, 400, "invalid_request"},
		{"apply", map[string]any{"request_id": "req-apply-0001", "scope": "controller"}, 409, "scope_unavailable"},
		{"apply", map[string]any{"request_id": "req-apply-0001", "activate": "sometimes"}, 400, "invalid_request"},
	} {
		code, body = post(s, "/api/local/v1/updates/"+c.path, c.body, cookie, csrf)
		if code != c.code || body["code"] != c.why {
			t.Errorf("%s %v: %d %v, want %d %s", c.path, c.body, code, body, c.code, c.why)
		}
	}
	if code, _ = post(s, "/api/local/v1/updates/apply", map[string]any{"request_id": "req-apply-0001", "surprise": 1}, cookie, csrf); code != 400 {
		t.Errorf("unknown fields: %d", code)
	}

	// A valid apply is accepted, runs, and fails with the stable code in its operation; the host keeps running.
	code, body = post(s, "/api/local/v1/updates/apply", map[string]any{"request_id": "req-apply-0002"}, cookie, csrf)
	if code != 202 || body["id"] != "req-apply-0002" || body["kind"] != "apply" {
		t.Fatalf("%d %v", code, body)
	}
	deadline := time.Now().Add(time.Minute)
	for {
		w = callLocal(s, "GET", "/api/local/v1/updates", nil, cookie, csrf, "https://core.test")
		st = nexupdate.ImageStatus{}
		json.Unmarshal(w.Body.Bytes(), &st)
		if st.Operation != nil && st.Operation.FinishedAt != nil && !st.Running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("apply never finished: %s", w.Body)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if st.Operation.Error == nil || st.Operation.Error.Code != "source_unconfigured" || st.Phase != "idle" || st.Slots[0].Sequence != 4 {
		t.Fatalf("%+v", st)
	}
	// The exact replay is 200 with the original operation; a changed body is 409.
	code, body = post(s, "/api/local/v1/updates/apply", map[string]any{"request_id": "req-apply-0002"}, cookie, csrf)
	if code != 200 || body["id"] != "req-apply-0002" {
		t.Fatalf("%d %v", code, body)
	}
	code, body = post(s, "/api/local/v1/updates/apply", map[string]any{"request_id": "req-apply-0002", "activate": "reboot"}, cookie, csrf)
	if code != 409 || body["code"] != "request_conflict" {
		t.Fatalf("%d %v", code, body)
	}
}

// signedTree is a release tree in the online layout, signed the way the release job signs it.
type signedTree struct {
	dir, pinned string
}

func signedRelease(t *testing.T, label string, seq int) signedTree {
	t.Helper()
	root, rel := t.TempDir(), t.TempDir()
	rootPub, rootKey, _ := ed25519.GenerateKey(rand.Reader)
	relPub, relKey, _ := ed25519.GenerateKey(rand.Reader)
	key := func(pub ed25519.PublicKey) string {
		b, _ := json.Marshal([]byte(pub))
		return strings.Trim(string(b), `"`)
	}
	now := time.Now()
	trust := nexupdate.TrustDoc{Format: 1, Version: 1, Keys: []nexupdate.TrustKey{
		{ID: "root-1", Role: "root", PublicKey: key(rootPub), NotAfter: now.Add(365 * 24 * time.Hour)},
		{ID: "rel-1", Role: "release", PublicKey: key(relPub), NotAfter: now.Add(180 * 24 * time.Hour), Channels: []string{"stable"}},
	}}
	write := func(name string, b []byte) {
		full := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	signed := func(name, sig string, v any, k ed25519.PrivateKey) []byte {
		raw, _ := json.Marshal(v)
		write(name, raw)
		write(sig, ed25519.Sign(k, raw))
		return raw
	}
	trustRaw := signed("trust.json", "trust.sig", trust, rootKey)
	pinned := filepath.Join(t.TempDir(), "trust.json")
	if err := os.WriteFile(pinned, trustRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := hostimage.SyntheticRelease(rel, label, seq, int64(seq), 16); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	err := filepath.Walk(rel, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		name, _ := filepath.Rel(rel, p)
		b, _ := os.ReadFile(p)
		if err = tw.WriteHeader(&tar.Header{Name: filepath.ToSlash(name), Mode: 0o644, Size: int64(len(b)), Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		_, err = tw.Write(b)
		return err
	})
	if err != nil || tw.Close() != nil {
		t.Fatal(err)
	}
	rootHash, _ := os.ReadFile(filepath.Join(rel, "roothash"))
	var blob bytes.Buffer
	zw, zerr := zstd.NewWriter(&blob, zstd.WithEncoderConcurrency(1))
	if zerr != nil {
		t.Fatal(zerr)
	}
	if _, zerr = zw.Write(buf.Bytes()); zerr != nil || zw.Close() != nil {
		t.Fatal(zerr)
	}
	sum := sha256.Sum256(blob.Bytes())
	sha := hex.EncodeToString(sum[:])
	write("blobs/sha256-"+sha, blob.Bytes())
	n := strconv.Itoa(seq)
	m := nexupdate.Manifest{Format: 1, Sequence: seq, Label: label, Architecture: nexupdate.Architecture, Created: now,
		Compat: nexupdate.Compat{UpdateEngine: 1, StateFormat: 2},
		Components: []nexupdate.Component{{ID: "base", Kind: "slot-image", SHA256: sha, Bytes: int64(blob.Len()),
			Encoding: nexupdate.SlotEncoding,
			URL:      "blobs/sha256-" + sha, Required: true, VerityRootHash: strings.TrimSpace(string(rootHash))}}}
	mraw := signed("releases/"+n+"/manifest.json", "releases/"+n+"/manifest.sig", m, relKey)
	msum := sha256.Sum256(mraw)
	signed("stable/channel.json", "stable/channel.sig", nexupdate.Channel{Format: 1, Channel: "stable", ChannelSerial: 1, Sequence: seq,
		ManifestSHA256: hex.EncodeToString(msum[:]), Expires: now.Add(14 * 24 * time.Hour)}, relKey)
	return signedTree{dir: root, pinned: pinned}
}

// flowPlatform is a host with no disks: Verify is real, staging and arming are recorded.
type flowPlatform struct {
	mu      sync.Mutex
	armed   []int
	entries []hostimage.UKIEntry
}

func (*flowPlatform) Booted(context.Context) (nexupdate.Booted, error) {
	return nexupdate.Booted{RootHash: strings.Repeat("0", 64), Label: "2026.10.1", Sequence: 1}, nil
}
func (*flowPlatform) Verify(dir string) (*hostimage.Release, error) {
	return hostimage.ReadRelease(dir)
}
func (*flowPlatform) Stage(context.Context, *hostimage.Release, nexupdate.Booted) (string, error) {
	return "b", nil
}
func (p *flowPlatform) Arm(_ context.Context, rel *hostimage.Release) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.armed = append(p.armed, rel.Manifest.Sequence)
	p.entries = append(p.entries, hostimage.UKIEntry{Sequence: rel.Manifest.Sequence, Counted: true, Tries: 3})
	return nil
}
func (*flowPlatform) Disarm(context.Context, nexupdate.ReleaseRecord) error { return nil }
func (*flowPlatform) Rollback(context.Context, nexupdate.ReleaseRecord, nexupdate.ReleaseRecord) error {
	return nil
}
func (p *flowPlatform) Entries(context.Context) ([]hostimage.UKIEntry, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]hostimage.UKIEntry(nil), p.entries...), nil
}

// TestHostServesTheWholeUpdateFlow drives check, apply, activate and the operation lookup
// through nex-core-local's HTTP routes with a signed fake source, and runs the
// Controller's relayed command through the embedded agent into the same engine.
func TestHostServesTheWholeUpdateFlow(t *testing.T) {
	tree := signedRelease(t, "2026.10.2", 2)
	platform := &flowPlatform{}
	rebooted := make(chan struct{}, 1)
	dir := t.TempDir()
	eng := nexupdate.NewEngine(nexupdate.Config{
		Dir: filepath.Join(dir, "image"), TrustDir: filepath.Join(dir, "update"), PinnedTrust: tree.pinned, Root: t.TempDir(),
		Platform: platform, Settings: func() (string, string) { return "https://updates.example.test", "stable" },
		Source:      func(string) nexupdate.Source { return nexupdate.DirSource{Root: tree.dir} },
		Reboot:      func(context.Context) error { rebooted <- struct{}{}; return nil },
		RebootDelay: time.Millisecond,
	})
	cfg := Config{DataDir: filepath.Join(dir, "state"), AgentStateDir: filepath.Join(dir, "agent"), Authenticate: testRootAuth,
		Engine: vmhost.Config{StateDir: filepath.Join(dir, "vmstate"), StorageDir: filepath.Join(dir, "storage"), Bridge: "br0"}, ImageUpdate: eng}
	s, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	cookie, csrf := loginLocal(t, s)

	code, body := post(s, "/api/local/v1/updates/check", map[string]any{}, cookie, csrf)
	avail, _ := body["available"].(map[string]any)
	if code != 200 || avail["sequence"] != float64(2) || avail["label"] != "2026.10.2" {
		t.Fatalf("check: %d %v", code, body)
	}
	if w := callLocal(s, "GET", "/api/local/v1/updates/operations/nope-nope-1", nil, cookie, csrf, "https://core.test"); w.Code != 404 {
		t.Fatalf("unknown operation: %d %s", w.Code, w.Body)
	}
	if w := callLocal(s, "GET", "/api/local/v1/updates/operations/nope-nope-1", nil, "", "", "https://core.test"); w.Code != 401 {
		t.Fatalf("operations without a session: %d", w.Code)
	}

	code, body = post(s, "/api/local/v1/updates/apply", map[string]any{"request_id": "req-apply-0001", "activate": "stage_only"}, cookie, csrf)
	if code != 202 {
		t.Fatalf("apply: %d %v", code, body)
	}
	if op := opDone(t, s, "req-apply-0001", cookie, csrf); op["error"] != nil || op["phase"] != "staged" {
		t.Fatalf("apply finished %v", op)
	}
	if len(platform.armed) != 0 {
		t.Fatalf("stage armed the next boot: %v", platform.armed)
	}

	// The Controller's relayed activate arrives through the embedded agent, into the same engine.
	result := agent.ExecuteImageUpdate(context.Background(), protocol.Command{OperationID: "op-1", Kind: protocol.ImageUpdateCommandKind,
		ImageUpdate: &protocol.ImageUpdateRequest{HostID: "host-1", Action: "activate", RequestID: "req-activate-01"}})
	if result.Status != "succeeded" {
		t.Fatalf("relayed activate: %+v", result)
	}
	select {
	case <-rebooted:
	case <-time.After(time.Minute):
		t.Fatal("activate did not reboot the host")
	}
	if len(platform.armed) != 1 || platform.armed[0] != 2 {
		t.Fatalf("armed %v", platform.armed)
	}
	// A refusal is the engine's own stable code and message in a failed result.
	refused := agent.ExecuteImageUpdate(context.Background(), protocol.Command{OperationID: "op-2", Kind: protocol.ImageUpdateCommandKind,
		ImageUpdate: &protocol.ImageUpdateRequest{HostID: "host-1", Action: "cancel", RequestID: "req-cancel-0001"}})
	if refused.Status != "failed" || !strings.HasPrefix(refused.Error, "already_armed: ") {
		t.Fatalf("cancel after arming: %+v", refused)
	}
	w := callLocal(s, "GET", "/api/local/v1/updates", nil, cookie, csrf, "https://core.test")
	var st nexupdate.ImageStatus
	if json.Unmarshal(w.Body.Bytes(), &st) != nil || st.Phase != "armed" || st.Operation == nil || st.Operation.ID != "req-activate-01" {
		t.Fatalf("status after activate: %d %s", w.Code, w.Body)
	}
}

// offlineService is a host with a signed tree as its update server and an inbox, whose
// update.conf lives in the test directory.
func offlineService(t *testing.T) (s *Service, tree signedTree, inbox, conf, cookie, csrf string) {
	t.Helper()
	tree = signedRelease(t, "2026.10.2", 2)
	dir := t.TempDir()
	inbox, conf = filepath.Join(dir, "inbox"), filepath.Join(dir, "etc", "updates.conf")
	oldConf := nexupdate.UpdatesConfig
	nexupdate.UpdatesConfig = conf
	t.Cleanup(func() { nexupdate.UpdatesConfig = oldConf })
	t.Setenv("NEX_UPDATE_BASE_URL", "")
	t.Setenv("NEX_UPDATE_CHANNEL", "")
	eng := nexupdate.NewEngine(nexupdate.Config{
		Dir: filepath.Join(dir, "image"), TrustDir: filepath.Join(dir, "update"), PinnedTrust: tree.pinned, Root: t.TempDir(),
		Platform: &flowPlatform{}, InboxDir: inbox, PayloadDir: filepath.Join(dir, "payload"),
		Source: func(string) nexupdate.Source { return nexupdate.DirSource{Root: tree.dir} },
	})
	cfg := Config{DataDir: filepath.Join(dir, "state"), AgentStateDir: filepath.Join(dir, "agent"), Authenticate: testRootAuth,
		Engine: vmhost.Config{StateDir: filepath.Join(dir, "vmstate"), StorageDir: filepath.Join(dir, "storage"), Bridge: "br0"}, ImageUpdate: eng}
	s, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	cookie, csrf = loginLocal(t, s)
	return
}

func putJSON(s *Service, path string, body any, cookie, csrf string) (int, map[string]any) {
	w := callLocal(s, "PUT", path, body, cookie, csrf, "https://core.test")
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func opDone(t *testing.T, s *Service, id, cookie, csrf string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(time.Minute)
	for {
		w := callLocal(s, "GET", "/api/local/v1/updates/operations/"+id, nil, cookie, csrf, "https://core.test")
		var op map[string]any
		json.Unmarshal(w.Body.Bytes(), &op)
		if w.Code == 200 && op["finished_at"] != nil {
			return op
		}
		if time.Now().After(deadline) {
			t.Fatalf("operation %s never finished: %d %s", id, w.Code, w.Body)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestSettingsMediaImportAndFetchRoutes(t *testing.T) {
	s, tree, inbox, conf, cookie, csrf := offlineService(t)

	// Every route needs the root session; the mutating ones need the CSRF token too.
	for _, c := range []struct{ method, path string }{
		{"PUT", "/api/local/v1/updates/settings"}, {"GET", "/api/local/v1/updates/media"},
		{"POST", "/api/local/v1/updates/import"}, {"POST", "/api/local/v1/updates/components/base/fetch"},
	} {
		if w := callLocal(s, c.method, c.path, map[string]any{}, "", "", "https://core.test"); w.Code != 401 {
			t.Errorf("%s %s without a session: %d", c.method, c.path, w.Code)
		}
		if c.method != "GET" {
			if w := callLocal(s, c.method, c.path, map[string]any{}, cookie, "", "https://core.test"); w.Code != 403 {
				t.Errorf("%s %s without the CSRF token: %d", c.method, c.path, w.Code)
			}
		}
	}

	// Settings: validated, persisted on the host, reported in the status.
	code, body := putJSON(s, "/api/local/v1/updates/settings", map[string]any{"channel": "stable", "base_url": "https://user:pw@updates.example.test"}, cookie, csrf)
	if code != 400 || body["code"] != "invalid_base_url" {
		t.Fatalf("%d %v", code, body)
	}
	if code, _ = putJSON(s, "/api/local/v1/updates/settings", map[string]any{"channel": "stable", "surprise": 1}, cookie, csrf); code != 400 {
		t.Fatalf("unknown field: %d", code)
	}
	code, body = putJSON(s, "/api/local/v1/updates/settings", map[string]any{"channel": "dev", "base_url": "http://mirror.example.test:8080/"}, cookie, csrf)
	if code != 200 || body["channel"] != "dev" || body["base_url"] != "http://mirror.example.test:8080" {
		t.Fatalf("%d %v", code, body)
	}
	if b, _ := os.ReadFile(conf); string(b) != "channel=dev\nbase_url=http://mirror.example.test:8080\n" {
		t.Fatalf("updates.conf = %q", b)
	}
	w := callLocal(s, "GET", "/api/local/v1/updates", nil, cookie, csrf, "https://core.test")
	var st nexupdate.ImageStatus
	if json.Unmarshal(w.Body.Bytes(), &st) != nil || st.Channel != "dev" || st.BaseURL != "http://mirror.example.test:8080" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}

	// Media: nothing yet, then a bundle in the inbox.
	w = callLocal(s, "GET", "/api/local/v1/updates/media", nil, cookie, csrf, "https://core.test")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"media":[]`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if err := os.CopyFS(filepath.Join(inbox, "spring"), os.DirFS(tree.dir)); err != nil {
		t.Fatal(err)
	}
	w = callLocal(s, "GET", "/api/local/v1/updates/media", nil, cookie, csrf, "https://core.test")
	var listed struct{ Media []nexupdate.Media }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &listed) != nil || len(listed.Media) != 1 ||
		listed.Media[0].ID != "inbox/spring" || listed.Media[0].Channels[0].Name != "stable" || listed.Media[0].Channels[0].Sequence != 2 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}

	// Import stages through the apply pipeline; the settings above point nowhere useful, so the bundle is the source.
	code, body = post(s, "/api/local/v1/updates/import", map[string]any{"request_id": "req-import-0001", "media": "inbox/spring", "channel": "stable"}, cookie, csrf)
	if code != 202 || body["kind"] != "import" {
		t.Fatalf("%d %v", code, body)
	}
	if op := opDone(t, s, "req-import-0001", cookie, csrf); op["error"] != nil || op["phase"] != "staged" {
		t.Fatalf("%v", op)
	}
	if code, body = post(s, "/api/local/v1/updates/import", map[string]any{"request_id": "req-import-0001", "media": "inbox/spring", "channel": "stable"}, cookie, csrf); code != 200 || body["id"] != "req-import-0001" {
		t.Fatalf("replay: %d %v", code, body)
	}
	if code, body = post(s, "/api/local/v1/updates/import", map[string]any{"request_id": "req-import-0001", "media": "inbox"}, cookie, csrf); code != 409 || body["code"] != "request_conflict" {
		t.Fatalf("changed body: %d %v", code, body)
	}
	if code, body = post(s, "/api/local/v1/updates/import", map[string]any{"media": ""}, cookie, csrf); code != 400 {
		t.Fatalf("no media: %d %v", code, body)
	}

	// Fetch accepts only on_demand payloads: the slot image is not one.
	code, body = post(s, "/api/local/v1/updates/components/base/fetch", map[string]any{"request_id": "req-fetch-0001", "media": "inbox/spring", "channel": "stable"}, cookie, csrf)
	if code != 202 || body["kind"] != "fetch" {
		t.Fatalf("%d %v", code, body)
	}
	op := opDone(t, s, "req-fetch-0001", cookie, csrf)
	if e, _ := op["error"].(map[string]any); e == nil || e["code"] != "not_on_demand" {
		t.Fatalf("%v", op)
	}
}

// A lab image ships its own update source. The settings routes still report and persist only what was
// configured: an empty base_url is acknowledged as empty, writes no base_url line, and the status agrees.
func TestSettingsReportOnlyTheConfiguredSourceOnAnImageThatShipsOne(t *testing.T) {
	s, _, _, conf, cookie, csrf := offlineService(t)
	image := filepath.Join(t.TempDir(), "updates.conf")
	os.WriteFile(image, []byte("channel=lab\nbase_url=http://lab.example.test:8080\n"), 0o644)
	oldImage := nexupdate.ImageUpdatesConfig
	nexupdate.ImageUpdatesConfig = image
	t.Cleanup(func() { nexupdate.ImageUpdatesConfig = oldImage })

	code, body := putJSON(s, "/api/local/v1/updates/settings", map[string]any{"channel": "stable", "base_url": ""}, cookie, csrf)
	if code != 200 || body["channel"] != "stable" || body["base_url"] != "" {
		t.Fatalf("%d %v", code, body)
	}
	if b, _ := os.ReadFile(conf); string(b) != "channel=stable\n" {
		t.Fatalf("updates.conf = %q", b)
	}
	w := callLocal(s, "GET", "/api/local/v1/updates", nil, cookie, csrf, "https://core.test")
	var st nexupdate.ImageStatus
	if json.Unmarshal(w.Body.Bytes(), &st) != nil || st.Channel != "stable" || st.BaseURL != "" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}
