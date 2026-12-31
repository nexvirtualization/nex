// SPDX-License-Identifier: AGPL-3.0-only
package appcatalogue

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

var pngBytes = append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{7}, 40)...)

// server serves a mutable set of files over TLS.
type server struct {
	*httptest.Server
	mu    sync.Mutex
	files map[string][]byte
}

func newServer(t *testing.T) *server {
	s := &server{files: map[string][]byte{}}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		b, ok := s.files[r.URL.Path]
		s.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *server) put(path string, b []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files[path] = b
}

func app(id string, shots ...[]byte) RawApp {
	a := RawApp{ID: id, Manifest: "name: " + id + "\n", Logo: []byte("<svg/>"), LogoType: "image/svg+xml"}
	for i, b := range shots {
		sum := sha256.Sum256(b)
		a.Screenshots = append(a.Screenshots, Screenshot{Path: "screenshots/" + string(rune('a'+i)) + ".png", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(b))})
	}
	a.Digest = digest(a)
	return a
}

func indexJSON(t *testing.T, commit string, created time.Time, apps ...RawApp) []byte {
	b, err := json.Marshal(index{Format: 1, Commit: commit, Created: created, Apps: apps})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// publish serves an unsigned index over HTTPS.
func (s *server) publish(raw []byte) {
	s.put("/cat/index.json", raw)
}

func official(s *server) protocol.CatalogueSource {
	return protocol.CatalogueSource{ID: protocol.OfficialCatalogueID, Name: "Nex catalogue", URL: s.URL + "/cat", Official: true}
}

func openStore(t *testing.T) *Store {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

const (
	commitA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	commitB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

var day1 = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)

func TestFetchKeepsValidatedBundleAndSurvivesReopen(t *testing.T) {
	srv := newServer(t)
	srv.publish(indexJSON(t, commitA, day1, app("radarr"), app("sonarr")))
	dir := t.TempDir()
	st, _ := Open(dir)
	got := st.Fetch(context.Background(), srv.Client(), official(srv))
	if got.Error != "" || got.Commit != commitA || got.VerifiedAt.IsZero() || got.Name != "Nex catalogue" || !got.Official || got.IssuesURL != protocol.OfficialCatalogueIssuesURL {
		t.Fatalf("status %+v", got)
	}
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	apps, status := reopened.Apps(protocol.OfficialCatalogueID)
	if len(apps) != 2 || status.Commit != commitA || !status.VerifiedAt.Equal(got.VerifiedAt) {
		t.Fatalf("reopened %d apps, %+v", len(apps), status)
	}
	if a, ok := reopened.App(protocol.OfficialCatalogueID, "sonarr"); !ok || a.Manifest != "name: sonarr\n" {
		t.Fatalf("App = %+v %v", a, ok)
	}
	if _, ok := reopened.App(protocol.OfficialCatalogueID, "lidarr"); ok {
		t.Fatal("found an app that is not listed")
	}
}

func TestFailuresKeepPreviousValidatedCopy(t *testing.T) {
	good := func(t *testing.T) []byte { return indexJSON(t, commitA, day1, app("radarr")) }
	tampered := app("sonarr")
	tampered.Manifest += "privileged: true\n"
	big := app("big")
	big.Manifest = strings.Repeat("x", protocol.AppComposeLimit+1)
	big.Digest = digest(big)
	cases := []struct {
		name  string
		serve func(t *testing.T, s *server)
		want  string
	}{
		{"malformed JSON", func(t *testing.T, s *server) {
			s.publish([]byte("{"))
		}, "damaged or not valid"},
		{"network failure", func(t *testing.T, s *server) {
			s.Close()
		}, "Could not download"},
		{"digest mismatch", func(t *testing.T, s *server) {
			s.publish(indexJSON(t, commitB, day1.Add(time.Hour), tampered))
		}, "do not match its digest"},
		{"oversize manifest", func(t *testing.T, s *server) {
			s.publish(indexJSON(t, commitB, day1.Add(time.Hour), big))
		}, "nex.yaml is empty or over 32 KiB"},
		{"oversize index", func(t *testing.T, s *server) {
			s.put("/cat/index.json", bytes.Repeat([]byte(" "), indexLimit+1))
		}, "larger than the 16777216-byte limit"},
		{"rollback", func(t *testing.T, s *server) {
			s.publish(indexJSON(t, commitB, day1.Add(-time.Hour)))
		}, "older than the copy Nex already has"},
		{"missing", func(t *testing.T, s *server) {
			s.mu.Lock()
			delete(s.files, "/cat/index.json")
			s.mu.Unlock()
		}, "answered 404 Not Found"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := newServer(t)
			st := openStore(t)
			srv.publish(good(t))
			first := st.Fetch(context.Background(), srv.Client(), official(srv))
			if first.Error != "" {
				t.Fatal(first.Error)
			}
			c.serve(t, srv)
			got := st.Fetch(context.Background(), srv.Client(), official(srv))
			if !strings.Contains(got.Error, c.want) || !strings.Contains(got.Error, "still using the copy downloaded at") {
				t.Fatalf("error %q, want %q", got.Error, c.want)
			}
			// Reopening after a failed refresh must recover the same persisted valid copy.
			reopened, err := Open(st.dir)
			if err != nil {
				t.Fatal(err)
			}
			apps, status := reopened.Apps(protocol.OfficialCatalogueID)
			if len(apps) != 1 || apps[0].ID != "radarr" || status.Commit != commitA || !status.VerifiedAt.Equal(first.VerifiedAt) {
				t.Fatalf("previous copy not kept: %d apps, %+v", len(apps), status)
			}
		})
	}
}

func TestFailureWithoutValidatedCopy(t *testing.T) {
	srv := newServer(t)
	srv.publish([]byte("{"))
	got := openStore(t).Fetch(context.Background(), srv.Client(), official(srv))
	if !strings.Contains(got.Error, "there is no validated copy yet") || got.Commit != "" || !got.VerifiedAt.IsZero() {
		t.Fatalf("status %+v", got)
	}
}

func TestSameCommitAndNewerBundlesAreAccepted(t *testing.T) {
	srv := newServer(t)
	st := openStore(t)
	srv.publish(indexJSON(t, commitA, day1, app("radarr")))
	st.Fetch(context.Background(), srv.Client(), official(srv))
	// The same commit rebuilt with an earlier time is not a rollback.
	srv.publish(indexJSON(t, commitA, day1.Add(-time.Hour), app("radarr")))
	if got := st.Fetch(context.Background(), srv.Client(), official(srv)); got.Error != "" {
		t.Fatal(got.Error)
	}
	srv.publish(indexJSON(t, commitB, day1.Add(time.Hour), app("radarr"), app("sonarr")))
	got := st.Fetch(context.Background(), srv.Client(), official(srv))
	if apps, _ := st.Apps(protocol.OfficialCatalogueID); got.Error != "" || got.Commit != commitB || len(apps) != 2 {
		t.Fatalf("%+v, %d apps", got, len(apps))
	}
}

func TestRedirectToHTTPRefused(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("followed a redirect to http")
	}))
	defer plain.Close()
	srv := httptest.NewTLSServer(http.RedirectHandler(plain.URL+"/index.json", http.StatusFound))
	defer srv.Close()
	got := openStore(t).Fetch(context.Background(), srv.Client(), protocol.CatalogueSource{ID: protocol.OfficialCatalogueID, Name: "Nex catalogue", URL: srv.URL, Official: true})
	if !strings.Contains(got.Error, "not https") {
		t.Fatalf("%+v", got)
	}
}

func TestScreenshot(t *testing.T) {
	srv := newServer(t)
	st := openStore(t)
	other := append(append([]byte{}, pngBytes...), 1)
	srv.publish(indexJSON(t, commitA, day1, app("radarr", pngBytes, other)))
	src := official(srv)
	st.Fetch(context.Background(), srv.Client(), src)

	srv.put("/cat/apps/radarr/screenshots/a.png", pngBytes)
	b, kind, err := st.Screenshot(context.Background(), srv.Client(), src, "radarr", "screenshots/a.png")
	if err != nil || kind != "image/png" || !bytes.Equal(b, pngBytes) {
		t.Fatalf("%q %v", kind, err)
	}
	// Served from the cache once validated, even if the server changes.
	srv.put("/cat/apps/radarr/screenshots/a.png", []byte("changed"))
	if b, _, err := st.Screenshot(context.Background(), srv.Client(), src, "radarr", "screenshots/a.png"); err != nil || !bytes.Equal(b, pngBytes) {
		t.Fatalf("cache: %v", err)
	}
	// A file that does not match the index is never served.
	srv.put("/cat/apps/radarr/screenshots/b.png", pngBytes)
	if _, _, err := st.Screenshot(context.Background(), srv.Client(), src, "radarr", "screenshots/b.png"); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("mismatch served: %v", err)
	}
	if _, _, err := st.Screenshot(context.Background(), srv.Client(), src, "radarr", "screenshots/c.png"); err == nil {
		t.Fatal("unlisted screenshot served")
	}
	// A corrupted cache file is fetched again rather than served.
	file := filepath.Join(st.dir, src.ID, "screenshots", app("radarr", pngBytes).Screenshots[0].SHA256)
	os.WriteFile(file, []byte("corrupt"), 0600)
	srv.put("/cat/apps/radarr/screenshots/a.png", pngBytes)
	if b, _, err := st.Screenshot(context.Background(), srv.Client(), src, "radarr", "screenshots/a.png"); err != nil || !bytes.Equal(b, pngBytes) {
		t.Fatalf("corrupt cache: %v", err)
	}
}

func TestScreenshotWrongTypeAndCacheEviction(t *testing.T) {
	srv := newServer(t)
	st := openStore(t)
	st.cacheLimit = int64(len(pngBytes)) + 1
	notPNG := []byte("<html>not an image</html>")
	second := append(append([]byte{}, pngBytes...), 2)
	srv.publish(indexJSON(t, commitA, day1, app("radarr", pngBytes, notPNG, second)))
	src := official(srv)
	st.Fetch(context.Background(), srv.Client(), src)
	srv.put("/cat/apps/radarr/screenshots/a.png", pngBytes)
	srv.put("/cat/apps/radarr/screenshots/b.png", notPNG)
	srv.put("/cat/apps/radarr/screenshots/c.png", second)
	if _, _, err := st.Screenshot(context.Background(), srv.Client(), src, "radarr", "screenshots/b.png"); err == nil || !strings.Contains(err.Error(), "image type") {
		t.Fatalf("wrong type served: %v", err)
	}
	for _, name := range []string{"a.png", "c.png"} {
		if _, _, err := st.Screenshot(context.Background(), srv.Client(), src, "radarr", "screenshots/"+name); err != nil {
			t.Fatal(err)
		}
	}
	files, _ := filepath.Glob(filepath.Join(st.dir, "*", "screenshots", "*"))
	if len(files) != 1 {
		t.Fatalf("cache holds %d files, want 1", len(files))
	}
}

// The fixture bundle is built by scripts/catalogue-bundle.py; Go agrees with its digests.
func TestPythonBuiltFixture(t *testing.T) {
	srv := httptest.NewTLSServer(http.StripPrefix("/cat", http.FileServer(http.Dir("testdata/bundle"))))
	defer srv.Close()
	st := openStore(t)
	src := protocol.CatalogueSource{ID: protocol.OfficialCatalogueID, Name: "Nex catalogue", URL: srv.URL + "/cat/", Official: true}
	if got := st.Fetch(context.Background(), srv.Client(), src); got.Error != "" || got.Commit != "0123456789abcdef0123456789abcdef01234567" {
		t.Fatalf("%+v", got)
	}
	want := map[string]string{
		"demo-db":  "e80ceaf6e8a220f199e900fcb14dccda197b25b9f4f1e88ce936ec53551c2ef6",
		"demo-web": "9f46c83d5e7500a84e4e4e6427e5da8b29ffde57aaa3b1d0dec0f7f97c58c129",
	}
	apps, _ := st.Apps(protocol.OfficialCatalogueID)
	if len(apps) != len(want) {
		t.Fatalf("%d apps", len(apps))
	}
	for _, a := range apps {
		if digest(a) != want[a.ID] || a.Tested != (a.ID == "demo-web") {
			t.Errorf("%s: digest %s tested %v", a.ID, digest(a), a.Tested)
		}
	}
	if shelf, sets := st.Curation(protocol.OfficialCatalogueID); shelf == nil || shelf.Apps[0] != "demo-web" || len(sets) != 1 || sets[0].Folders[0].Apps["demo-db"] != "FILES" {
		t.Fatalf("curation %+v %+v", shelf, sets)
	}
	if _, kind, err := st.Screenshot(context.Background(), srv.Client(), src, "demo-web", "screenshots/1-home.png"); err != nil || kind != "image/png" {
		t.Fatalf("%q %v", kind, err)
	}
}

// A malformed saved index is never exposed, even when a refresh also fails.
func TestCorruptSavedIndexIsNotServed(t *testing.T) {
	srv := newServer(t)
	st := openStore(t)
	srv.publish(indexJSON(t, commitA, day1, app("demo")))
	if got := st.Fetch(context.Background(), srv.Client(), official(srv)); got.Error != "" {
		t.Fatal(got.Error)
	}
	raw := indexJSON(t, commitA, day1, app("demo"))
	raw = bytes.ReplaceAll(raw, []byte("name: demo"), []byte("name: altered"))
	if err := os.WriteFile(filepath.Join(st.dir, protocol.OfficialCatalogueID, "index.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(st.dir)
	if err != nil {
		t.Fatal(err)
	}
	if apps, status := reopened.Apps(protocol.OfficialCatalogueID); len(apps) != 0 || status.Error == "" || status.Commit != "" {
		t.Fatalf("corrupt index exposed: %v %+v", apps, status)
	}
	srv.publish([]byte("{"))
	got := reopened.Fetch(context.Background(), srv.Client(), official(srv))
	if !strings.Contains(got.Error, "there is no validated copy yet") {
		t.Fatal(got.Error)
	}
}

func TestInvalidSourceIsRefusedBeforeFetchOrScreenshot(t *testing.T) {
	srv := newServer(t)
	for _, source := range []protocol.CatalogueSource{
		{ID: protocol.OfficialCatalogueID, Name: "Nex catalogue", URL: "http://example.com", Official: true},
		{ID: "../escape", Name: "Nex catalogue", URL: srv.URL, Official: true},
		{ID: "external", Name: "Other", URL: srv.URL},
	} {
		st := openStore(t)
		if got := st.Fetch(context.Background(), srv.Client(), source); !strings.Contains(got.Error, "source is invalid") {
			t.Fatalf("invalid source accepted: %+v", got)
		}
		if _, _, err := st.Screenshot(context.Background(), srv.Client(), source, "demo", "screenshots/a.png"); err == nil {
			t.Fatal("invalid screenshot source accepted")
		}
	}
}

func TestFetchCatalogueWithMoreThanTwoThousandApps(t *testing.T) {
	apps := make([]RawApp, 2001)
	for i := range apps {
		apps[i] = app(fmt.Sprintf("demo-%d", i))
	}
	srv := newServer(t)
	srv.publish(indexJSON(t, commitA, day1, apps...))
	store := openStore(t)
	status := store.Fetch(context.Background(), srv.Client(), official(srv))
	if status.Error != "" {
		t.Fatal(status.Error)
	}
	got, _ := store.Apps(protocol.OfficialCatalogueID)
	if len(got) != len(apps) {
		t.Fatalf("got %d apps, want %d", len(got), len(apps))
	}
}

func TestParseIndexBounds(t *testing.T) {
	for name, raw := range map[string][]byte{
		"oversize":           bytes.Repeat([]byte(" "), indexLimit+1),
		"duplicate apps":     indexJSON(t, commitA, day1, app("demo"), app("demo")),
		"missing build time": indexJSON(t, commitA, time.Time{}, app("demo")),
		"bad commit":         indexJSON(t, "bad", day1, app("demo")),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseIndex(raw); err == nil {
				t.Fatal("invalid index accepted")
			}
		})
	}
}
