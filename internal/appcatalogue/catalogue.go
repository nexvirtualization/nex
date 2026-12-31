// SPDX-License-Identifier: AGPL-3.0-only

// Package appcatalogue fetches application catalogue bundles over HTTPS, validates them and keeps
// the last valid copy of the catalogue on the cluster master. It does not parse
// manifests.
//
// # Bundle format
//
// A catalogue source URL names a directory of static files:
//
//	<url>/index.json                    the index
//	<url>/apps/<id>/screenshots/<file>  each screenshot the index lists, fetched on demand
//
// index.json is at most 16 MiB of JSON:
//
//	{"format": 1,
//	 "commit": "<40 lowercase hex: the catalogue repository commit it was built from>",
//	 "created": "<RFC 3339 time it was built>",
//	 "apps": [{"id": "<package ID, ^[a-z0-9][a-z0-9-]{0,62}$, unique>",
//	           "digest": "<64 lowercase hex: the package digest below>",
//	           "manifest": "<nex.yaml text, 1 byte to protocol.AppComposeLimit>",
//	           "logo": "<standard base64 of the logo, 1 byte to protocol.AppLogoLimit>",
//	           "logo_type": "image/svg+xml" | "image/png",
//	           "screenshots": [{"path": "screenshots/<file>", "sha256": "<64 hex>", "size": <bytes>}],
//	           "tested": true | false,
//	           "added": "<optional RFC 3339 time the app was added>",
//	           "updated": "<optional RFC 3339 time its package last changed>"}],
//	 "shelf": {"title": "<1 to 64 characters>", "apps": ["<package ID>", ...]},
//	 "sets": [{"id": "<set ID, the package ID form, unique>", "name": "<1 to 64 characters>",
//	           "summary": "<up to 256 characters>", "apps": ["<package ID>", ...],
//	           "folders": [{"id": "<folder ID, the package ID form>", "label": "<1 to 64 characters>",
//	                        "apps": {"<package ID of the set>": "<its storage variable>"}}]}]}
//
// Each app has at most 5 screenshots. A screenshot file name matches
// ^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$ and ends in .png, .jpg, .jpeg or .webp; its file is 1 byte to
// protocol.AppAssetLimit and starts with that type's magic bytes. The shelf, the one curated list
// shown first, is optional and lists 1 to 24 different apps of the index. There are at most 32 sets,
// each of 2 to 12 different apps of the index with at most 8 shared folders. Unknown fields are ignored.
//
// The package digest is SHA-256 over these fields in order, each written as its length in bytes
// (8-byte big-endian unsigned) followed by its bytes: the manifest (UTF-8), the logo bytes, the
// logo type, then for each screenshot in index order its path and its sha256 hex text. The tested
// flag and the dates are not part of it, so marking an app tested is not a package update.
// scripts/catalogue-bundle.py builds bundles with the same definition.
//
// # Integrity
//
// HTTPS protects transport. Package and screenshot checksums detect inconsistent contents;
// they do not authenticate the publisher. A bundle older than the last valid copy is refused
// unless it names the same commit. On failure the previous valid copy stays in use and the
// failure is recorded.
package appcatalogue

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const (
	indexLimit     = 16 << 20
	maxScreenshots = 5
	cacheLimit     = 256 << 20
)

var (
	packageID      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	commitHash     = regexp.MustCompile(`^[0-9a-f]{40}$`)
	sha256Hex      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	screenshotPath = regexp.MustCompile(`^screenshots/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	variableName   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	imageTypes     = map[string]string{".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp"}
)

// RawApp is one package of a validated index, as the index carries it.
type RawApp struct {
	ID          string       `json:"id"`
	Digest      string       `json:"digest"`
	Manifest    string       `json:"manifest"`
	Logo        []byte       `json:"logo"`
	LogoType    string       `json:"logo_type"`
	Screenshots []Screenshot `json:"screenshots"`
	Tested      bool         `json:"tested"`
	Added       time.Time    `json:"added,omitzero"`
	Updated     time.Time    `json:"updated,omitzero"`
}

// Shelf is a bundle's curated list of apps, by package ID in its order.
type Shelf struct {
	Title string   `json:"title"`
	Apps  []string `json:"apps"`
}

// Set is a group of a bundle's apps installed together.
type Set struct {
	ID      string      `json:"id"`
	Name    string      `json:"name"`
	Summary string      `json:"summary,omitempty"`
	Apps    []string    `json:"apps"`
	Folders []SetFolder `json:"folders,omitempty"`
}

// SetFolder is one folder the apps of a set share: Apps maps package IDs to the storage variable
// of each that uses it.
type SetFolder struct {
	ID    string            `json:"id"`
	Label string            `json:"label"`
	Apps  map[string]string `json:"apps"`
}

// Screenshot is one screenshot an index lists.
type Screenshot struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type index struct {
	Format  int       `json:"format"`
	Commit  string    `json:"commit"`
	Created time.Time `json:"created"`
	Apps    []RawApp  `json:"apps"`
	Shelf   *Shelf    `json:"shelf,omitempty"`
	Sets    []Set     `json:"sets,omitempty"`
}

// status is a source's status.json. VerifiedAt records the last successful integrity check.
type status struct {
	Name       string    `json:"name"`
	Official   bool      `json:"official,omitempty"`
	VerifiedAt time.Time `json:"verified_at,omitempty"`
	Error      string    `json:"error,omitempty"`
}

type source struct {
	index  *index // nil until a bundle is validated
	status status
}

func (s *source) report(id string) protocol.CatalogueStatus {
	st := protocol.CatalogueStatus{ID: id, Name: s.status.Name, Official: s.status.Official, Error: s.status.Error}
	if s.status.Official {
		st.IssuesURL = protocol.OfficialCatalogueIssuesURL
	}
	if s.index != nil {
		st.VerifiedAt = s.status.VerifiedAt
		st.Commit = s.index.Commit
	}
	return st
}

// Store keeps each source's last validated bundle under <dir>/<source ID>/ (index.json,
// status.json, and checksum-validated screenshots in screenshots/<sha256>). It is safe for
// concurrent use. Callers must not modify the RawApp values it returns.
type Store struct {
	dir        string
	cacheLimit int64

	mu      sync.Mutex
	sources map[string]*source
}

// Open loads the copies kept under dir, creating dir if needed.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	s := &Store{dir: dir, cacheLimit: cacheLimit, sources: map[string]*source{}}
	for _, e := range entries {
		if !e.IsDir() || e.Name() != protocol.OfficialCatalogueID {
			continue
		}
		src := &source{}
		if b, err := os.ReadFile(filepath.Join(dir, e.Name(), "status.json")); err == nil {
			if err := json.Unmarshal(b, &src.status); err != nil {
				src.status = status{Error: "The saved catalogue status is unreadable."}
			}
		}
		if b, err := os.ReadFile(filepath.Join(dir, e.Name(), "index.json")); err == nil {
			if src.index, err = parseIndex(b); err != nil {
				src.status.Error = "The saved catalogue copy is unreadable; it will be fetched again."
			}
		}
		s.sources[e.Name()] = src
	}
	return s, nil
}

// validateSource checks the fixed source identity and transport before using its cache paths.
// The caller supplies the official URL; tests can use a local TLS server.
func validateSource(src protocol.CatalogueSource) error {
	if src.ID != protocol.OfficialCatalogueID || !src.Official || !protocol.ValidResourceName(src.Name) {
		return errors.New("only the official catalogue is supported")
	}
	u, err := url.Parse(src.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(src.URL) > 2048 {
		return errors.New("a catalogue URL must be https without credentials, query or fragment")
	}
	return nil
}

// Fetch downloads, validates and keeps src's bundle, and reports the source's status afterwards.
// ctx bounds the download.
func (s *Store) Fetch(ctx context.Context, client *http.Client, src protocol.CatalogueSource) protocol.CatalogueStatus {
	if err := validateSource(src); err != nil {
		return protocol.CatalogueStatus{ID: src.ID, Name: src.Name, Official: src.Official, Error: "The catalogue source is invalid: " + err.Error() + "."}
	}
	raw, err := get(ctx, httpsOnly(client), baseURL(src.URL)+"index.json", indexLimit)

	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.sources[src.ID]
	if cur == nil {
		cur = &source{}
		s.sources[src.ID] = cur
	}
	cur.status.Name, cur.status.Official = src.Name, src.Official
	dir := filepath.Join(s.dir, src.ID)
	if mkErr := os.MkdirAll(dir, 0700); mkErr != nil && err == nil {
		err = fmt.Errorf("Could not save the catalogue: %w", mkErr)
	}
	if err == nil {
		err = s.accept(dir, cur, raw)
	}
	if err == nil {
		cur.status.VerifiedAt = time.Now().UTC()
		cur.status.Error = ""
	} else if cur.index == nil {
		cur.status.Error = err.Error() + "; there is no validated copy yet."
	} else {
		cur.status.Error = fmt.Sprintf("%s; still using the copy downloaded at %s.", err, cur.status.VerifiedAt.UTC().Format("2006-01-02 15:04 UTC"))
	}
	if b, err := json.Marshal(cur.status); err == nil {
		if err := vmhost.AtomicWrite(filepath.Join(dir, "status.json"), b, 0600); err != nil && cur.status.Error == "" {
			cur.status.Error = "Could not save the catalogue status: " + err.Error() + "."
		}
	}
	return cur.report(src.ID)
}

func (s *Store) accept(dir string, cur *source, raw []byte) error {
	idx, err := parseIndex(raw)
	if err != nil {
		return fmt.Errorf("The catalogue is damaged or not valid: %w", err)
	}
	if cur.index != nil && idx.Created.Before(cur.index.Created) && idx.Commit != cur.index.Commit {
		return fmt.Errorf("The catalogue offered (commit %s, built %s) is older than the copy Nex already has",
			idx.Commit[:12], idx.Created.UTC().Format("2006-01-02 15:04 UTC"))
	}
	if err := vmhost.AtomicWrite(filepath.Join(dir, "index.json"), raw, 0600); err != nil {
		return fmt.Errorf("Could not save the catalogue: %w", err)
	}
	cur.index = idx
	return nil
}

func parseIndex(raw []byte) (*index, error) {
	if len(raw) > indexLimit {
		return nil, fmt.Errorf("index.json is larger than the %d-byte limit", indexLimit)
	}
	var idx index
	if err := json.Unmarshal(raw, &idx); err != nil {
		return nil, err
	}
	if idx.Format != 1 {
		return nil, fmt.Errorf("unsupported format %d", idx.Format)
	}
	if !commitHash.MatchString(idx.Commit) {
		return nil, errors.New("the commit is not a 40-character Git hash")
	}
	if idx.Created.IsZero() {
		return nil, errors.New("the build time is missing")
	}
	seen := map[string]bool{}
	for _, app := range idx.Apps {
		if err := app.valid(); err != nil {
			return nil, fmt.Errorf("app %q: %w", app.ID, err)
		}
		if seen[app.ID] {
			return nil, fmt.Errorf("app %q is listed twice", app.ID)
		}
		seen[app.ID] = true
	}
	if err := idx.validCuration(seen); err != nil {
		return nil, err
	}
	return &idx, nil
}

// validCuration checks the shelf and the sets against the index's apps.
func (idx *index) validCuration(apps map[string]bool) error {
	listed := func(ids []string, low, high int) bool {
		return len(ids) >= low && len(ids) <= high && !slices.ContainsFunc(ids, func(id string) bool { return !apps[id] }) &&
			len(slices.Compact(slices.Sorted(slices.Values(ids)))) == len(ids)
	}
	if sh := idx.Shelf; sh != nil && (!text(sh.Title, 64) || !listed(sh.Apps, 1, 24)) {
		return errors.New("the shelf needs a title of up to 64 characters and 1 to 24 different apps of the catalogue")
	}
	if len(idx.Sets) > 32 {
		return errors.New("more than 32 sets")
	}
	sets := map[string]bool{}
	for _, set := range idx.Sets {
		if !packageID.MatchString(set.ID) || sets[set.ID] || !text(set.Name, 64) || len(set.Summary) > 256 || !listed(set.Apps, 2, 12) || len(set.Folders) > 8 {
			return fmt.Errorf("set %q needs its own ID, a name of up to 64 characters, a summary of up to 256, 2 to 12 different apps of the catalogue and at most 8 folders", set.ID)
		}
		sets[set.ID] = true
		folders := map[string]bool{}
		for _, f := range set.Folders {
			if !packageID.MatchString(f.ID) || folders[f.ID] || !text(f.Label, 64) || len(f.Apps) == 0 {
				return fmt.Errorf("set %s: folder %q needs its own ID, a label of up to 64 characters and the apps that share it", set.ID, f.ID)
			}
			folders[f.ID] = true
			for app, variable := range f.Apps {
				if !slices.Contains(set.Apps, app) || !variableName.MatchString(variable) {
					return fmt.Errorf("set %s: folder %s names %s, which is not an app of the set with a storage variable", set.ID, f.ID, app)
				}
			}
		}
	}
	return nil
}

// text accepts 1 to max bytes without control characters.
func text(s string, max int) bool {
	return s != "" && len(s) <= max && strings.IndexFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f }) < 0
}

func (a RawApp) valid() error {
	if !packageID.MatchString(a.ID) {
		return errors.New("invalid package ID")
	}
	if a.Manifest == "" || len(a.Manifest) > protocol.AppComposeLimit {
		return fmt.Errorf("nex.yaml is empty or over %d KiB", protocol.AppComposeLimit>>10)
	}
	if len(a.Logo) == 0 || len(a.Logo) > protocol.AppLogoLimit {
		return fmt.Errorf("the logo is missing or over %d KiB", protocol.AppLogoLimit>>10)
	}
	if a.LogoType != "image/svg+xml" && a.LogoType != "image/png" {
		return errors.New("the logo must be SVG or PNG")
	}
	if len(a.Screenshots) > maxScreenshots {
		return fmt.Errorf("more than %d screenshots", maxScreenshots)
	}
	paths := map[string]bool{}
	for _, sc := range a.Screenshots {
		if !screenshotPath.MatchString(sc.Path) || imageType(sc.Path) == "" || paths[sc.Path] {
			return fmt.Errorf("invalid or repeated screenshot %q", sc.Path)
		}
		paths[sc.Path] = true
		if !sha256Hex.MatchString(sc.SHA256) || sc.Size < 1 || sc.Size > protocol.AppAssetLimit {
			return fmt.Errorf("screenshot %s has an invalid digest or a size over %d MiB", sc.Path, protocol.AppAssetLimit>>20)
		}
	}
	if a.Digest != digest(a) {
		return errors.New("its contents do not match its digest")
	}
	return nil
}

// digest is the package digest defined in the package documentation.
func digest(a RawApp) string {
	h := sha256.New()
	field := func(b []byte) {
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(b))))
		h.Write(b)
	}
	field([]byte(a.Manifest))
	field(a.Logo)
	field([]byte(a.LogoType))
	for _, sc := range a.Screenshots {
		field([]byte(sc.Path))
		field([]byte(sc.SHA256))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func imageType(name string) string { return imageTypes[strings.ToLower(path.Ext(name))] }

// Apps returns a source's validated apps, none before a bundle is validated, and its status.
func (s *Store) Apps(sourceID string) ([]RawApp, protocol.CatalogueStatus) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.sources[sourceID]
	if cur == nil {
		return nil, protocol.CatalogueStatus{ID: sourceID}
	}
	if cur.index == nil {
		return nil, cur.report(sourceID)
	}
	return cur.index.Apps, cur.report(sourceID)
}

// Curation returns a source's validated shelf, nil when it has none, and its sets.
func (s *Store) Curation(sourceID string) (*Shelf, []Set) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur := s.sources[sourceID]; cur != nil && cur.index != nil {
		return cur.index.Shelf, cur.index.Sets
	}
	return nil, nil
}

// App finds one app in a source's validated index.
func (s *Store) App(sourceID, appID string) (RawApp, bool) {
	apps, _ := s.Apps(sourceID)
	i := slices.IndexFunc(apps, func(a RawApp) bool { return a.ID == appID })
	if i < 0 {
		return RawApp{}, false
	}
	return apps[i], true
}

// Screenshot returns one screenshot the validated index lists and its content type, from the
// cache or fetched from src. It returns only bytes whose size and SHA-256 match the index.
func (s *Store) Screenshot(ctx context.Context, client *http.Client, src protocol.CatalogueSource, appID, name string) ([]byte, string, error) {
	if err := validateSource(src); err != nil {
		return nil, "", fmt.Errorf("The catalogue source is invalid: %w", err)
	}
	app, ok := s.App(src.ID, appID)
	if !ok {
		return nil, "", errors.New("The app is not in the downloaded catalogue")
	}
	i := slices.IndexFunc(app.Screenshots, func(sc Screenshot) bool { return sc.Path == name })
	if i < 0 {
		return nil, "", errors.New("The screenshot is not in the downloaded catalogue")
	}
	shot := app.Screenshots[i]
	file := filepath.Join(s.dir, src.ID, "screenshots", shot.SHA256)
	if b, err := os.ReadFile(file); err == nil && checkScreenshot(b, shot) == nil {
		now := time.Now()
		os.Chtimes(file, now, now)
		return b, imageType(shot.Path), nil
	}
	b, err := get(ctx, httpsOnly(client), baseURL(src.URL)+"apps/"+appID+"/"+shot.Path, shot.Size)
	if err != nil {
		return nil, "", err
	}
	if err := checkScreenshot(b, shot); err != nil {
		return nil, "", err
	}
	s.cache(file, b)
	return b, imageType(shot.Path), nil
}

func checkScreenshot(b []byte, shot Screenshot) error {
	sum := sha256.Sum256(b)
	if int64(len(b)) != shot.Size || hex.EncodeToString(sum[:]) != shot.SHA256 {
		return errors.New("The screenshot does not match the downloaded catalogue")
	}
	var ok bool
	switch imageType(shot.Path) {
	case "image/png":
		ok = bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n"))
	case "image/jpeg":
		ok = bytes.HasPrefix(b, []byte{0xff, 0xd8, 0xff})
	case "image/webp":
		ok = len(b) >= 12 && string(b[:4]) == "RIFF" && string(b[8:12]) == "WEBP"
	}
	if !ok {
		return errors.New("The screenshot is not the image type its name says")
	}
	return nil
}

// cache keeps a validated screenshot, then evicts the least recently used ones beyond the limit.
// A failure to cache only costs a later download.
func (s *Store) cache(file string, b []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if os.MkdirAll(filepath.Dir(file), 0700) != nil || vmhost.AtomicWrite(file, b, 0600) != nil {
		return
	}
	files, _ := filepath.Glob(filepath.Join(s.dir, "*", "screenshots", "*"))
	type cached struct {
		path string
		size int64
		used time.Time
	}
	var all []cached
	var total int64
	for _, f := range files {
		if info, err := os.Stat(f); err == nil && info.Mode().IsRegular() {
			all = append(all, cached{f, info.Size(), info.ModTime()})
			total += info.Size()
		}
	}
	slices.SortFunc(all, func(a, b cached) int { return a.used.Compare(b.used) })
	for _, c := range all {
		if total <= s.cacheLimit {
			break
		}
		if os.Remove(c.path) == nil {
			total -= c.size
		}
	}
}

func baseURL(u string) string { return strings.TrimSuffix(u, "/") + "/" }

// httpsOnly copies client (or the default one) so that it refuses to follow a redirect away
// from https.
func httpsOnly(client *http.Client) *http.Client {
	c := *http.DefaultClient
	if client != nil {
		c = *client
	}
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return errors.New("the catalogue redirected to an address that is not https")
		}
		if len(via) >= 10 {
			return errors.New("the catalogue redirected too many times")
		}
		return nil
	}
	return &c
}

func get(ctx context.Context, client *http.Client, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("Could not download the catalogue: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("The catalogue server answered %s for %s", resp.Status, url)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("Could not download the catalogue: %w", err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s is larger than the %d-byte limit", url, limit)
	}
	return b, nil
}
