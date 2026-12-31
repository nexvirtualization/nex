// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// seedExplorerExtras adds to the shared-repository fixture what only the explorer reads: a
// folder of more than one page, a root control file and a Nex file over the read limit.
func seedExplorerExtras(t *testing.T, mount string) {
	t.Helper()
	if err := os.Mkdir(filepath.Join(mount, "many"), 0755); err != nil {
		t.Fatal(err)
	}
	for i := range protocol.BackupExplorerPageSize + 1 {
		if err := os.WriteFile(filepath.Join(mount, "many", fmt.Sprintf("f%03d", i)), []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for name, size := range map[string]int{".nex-delete-point-gone": 2, ".nex-big": protocol.BackupExplorerReadLimit + 1} {
		if err := os.WriteFile(filepath.Join(mount, name), []byte(strings.Repeat("x", size)), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func explorerNames(page protocol.BackupFilesPage) []string {
	names := make([]string, 0, len(page.Entries))
	for _, entry := range page.Entries {
		names = append(names, entry.Name)
	}
	return names
}

// checkBackupExplorer asserts the explorer over the shared-repository fixture plus its extras,
// on whatever kind the registered repository is.
func checkBackupExplorer(t *testing.T, s *Store, repositoryID, kind string) {
	t.Helper()
	ctx := context.Background()
	query := func(path, after, read string) (protocol.BackupFilesPage, error) {
		return queryBackupFiles(ctx, s, repositoryID, path, after, read)
	}
	root, err := query("", "", "")
	if err != nil || root.RepositoryID != repositoryID || root.Path != "" || root.Kind != kind || root.Next != "" || root.Content != nil {
		t.Fatalf("root page %+v, %v", root, err)
	}
	names := explorerNames(root)
	if !slices.IsSorted(names) {
		t.Fatalf("root not sorted: %v", names)
	}
	for _, want := range []string{".nex-backup-work", ".nex-big", ".nex-delete-point-gone", "many", "notes.txt", "point-legacy", "site-a", "site-b"} {
		if !slices.Contains(names, want) {
			t.Fatalf("root lacks %s: %v", want, names)
		}
	}
	own := sharedTreeOwnPath(s, "point-own")
	if nested, err := query(own, "", ""); err != nil || !slices.Equal(explorerNames(nested), []string{protocol.BackupProtectMarkerName, "manifest.json", "vda.qcow2"}) {
		t.Fatalf("nested point %+v, %v", nested, err)
	}
	if foreign, err := query(sharedTreeForeignDir, "", ""); err != nil || !slices.Contains(explorerNames(foreign), ".staging-point-wip") {
		t.Fatalf("foreign folder hides its staging %+v, %v", foreign, err)
	}
	first, err := query("many", "", "")
	if err != nil || len(first.Entries) != protocol.BackupExplorerPageSize || first.Next != "f499" {
		t.Fatalf("first page: %d entries, next %q, %v", len(first.Entries), first.Next, err)
	}
	second, err := query("many", first.Next, "")
	if err != nil || !slices.Equal(explorerNames(second), []string{"f500"}) || second.Next != "" {
		t.Fatalf("second page %+v, %v", second, err)
	}
	manifest, err := query(own+"/manifest.json", "", "1")
	if err != nil || manifest.Content == nil || !json.Valid([]byte(*manifest.Content)) ||
		len(manifest.Entries) != 1 || manifest.Entries[0].Type != protocol.BackupFileFile || int64(len(*manifest.Content)) != manifest.Entries[0].Size {
		t.Fatalf("manifest read %+v, %v", manifest, err)
	}
	for path, size := range map[string]int64{"notes.txt": 5, ".nex-big": protocol.BackupExplorerReadLimit + 1, own + "/vda.qcow2": int64(len(seedDiskPayload))} {
		page, err := query(path, "", "1")
		if err != nil || page.Content != nil || len(page.Entries) != 1 || page.Entries[0].Size != size {
			t.Fatalf("%s read returned content or a wrong size: %+v, %v", path, page, err)
		}
	}
	for _, bad := range [][3]string{{"../etc", "", ""}, {"point-legacy/../site-a", "", ""}, {"/abs", "", ""}, {"many", "", "1"}, {"", "", "1"}, {"many", "../x", ""}, {"many", "", "yes"}} {
		if _, err := query(bad[0], bad[1], bad[2]); !errors.Is(err, ErrBackupInvalid) {
			t.Fatalf("query %q accepted: %v", bad, err)
		}
	}
	for _, missing := range [][3]string{{"nope", "", ""}, {"nope.txt", "", "1"}} {
		if _, err := query(missing[0], missing[1], missing[2]); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("missing %q: %v", missing, err)
		}
	}
	if _, err := queryBackupFiles(ctx, s, "repo-unknown", "", "", ""); !errors.Is(err, ErrBackupRepoNotFound) {
		t.Fatalf("unknown repository: %v", err)
	}
}

// The channel maps the explorer's refusals to the statuses the Controller relays.
func TestBackupFilesChannelMapsRefusalsToStatuses(t *testing.T) {
	s := seedBackupMaster(t)
	mount := t.TempDir()
	seedSharedBackupTree(t, s, mount)
	seedExplorerExtras(t, mount)
	restoreFilesystemTestBackend(t, s, mount)
	if err := os.Symlink(filepath.Join(mount, "site-a"), filepath.Join(mount, "link")); err != nil {
		t.Fatal(err)
	}
	for target, want := range map[string]int{
		"repository_id=repo-1":                  http.StatusOK,
		"repository_id=repo-1&path=..":          http.StatusBadRequest,
		"repository_id=repo-1&path=nope":        http.StatusNotFound,
		"repository_id=repo-unknown":            http.StatusNotFound,
		"repository_id=repo-1&path=link":        http.StatusConflict,
		"repository_id=repo-1&path=many&read=1": http.StatusBadRequest,
		"repository_id=repo-1&path=" + url.QueryEscape("point-legacy/manifest.json") + "&read=1": http.StatusOK,
	} {
		w := httptest.NewRecorder()
		serveBackupFiles(w, httptest.NewRequest(http.MethodGet, "/backup-files?"+target, nil), s)
		if w.Code != want {
			t.Fatalf("%s: status %d, want %d: %s", target, w.Code, want, w.Body)
		}
	}
}

// With the master powered off, a member browses a repository it has never used: it adopts the
// registration in its replica on first use.
func TestMemberBrowsesARepositoryItHasNotUsed(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	mount := t.TempDir()
	setTestPromotionBackupMount(t, mount)
	if _, err := upsertTestBackupRepository(master, protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mount, "notes.txt"), []byte("hello"), 0600); err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)
	lab.powerOff("master-1")
	if _, err := GetClusterBackupRepository(member, "repo-1"); !errors.Is(err, ErrBackupRepoNotFound) {
		t.Fatalf("the member has used the repository already: %v", err)
	}
	browse := func(repositoryID string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		serveBackupFiles(w, httptest.NewRequest(http.MethodGet, "/backup-files?repository_id="+repositoryID, nil), member)
		return w
	}
	// Another change of the repository holds the adoption back for a moment.
	clusterBackupAuthorityMu.Lock()
	mutation, err := reserveBackupRepositoryMutation(member, "repo-1")
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if w := browse("repo-1"); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "busy") {
		t.Fatalf("member browse while the repository is busy: %d %s", w.Code, w.Body.String())
	}
	mutation.release()
	var page protocol.BackupFilesPage
	if w := browse("repo-1"); w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &page) != nil || !slices.Equal(explorerNames(page), []string{"notes.txt"}) {
		t.Fatalf("member browse: %d %s", w.Code, w.Body.String())
	}
	if _, err := GetClusterBackupRepository(member, "repo-1"); err != nil {
		t.Fatalf("the member did not adopt the repository: %v", err)
	}
	if w := browse("repo-unknown"); w.Code != http.StatusNotFound {
		t.Fatalf("member browse of an unknown repository: %d %s", w.Code, w.Body.String())
	}
}

// The explorer lists an application point's volumes/ folder and folder files without returning
// their bytes, and returns its manifest, and the copies delete intents and abort tombstones
// keep, with password answers blank: passwords stay in the repository and in Core.
// leftoverDeleteIntent and leftoverAbortTombstone are records earlier builds left beside
// points; repositories still hold them, with a copy of the point's manifest.
type leftoverDeleteIntent struct {
	DeletingClusterID string `json:"deleting_cluster_id"`
	RepositoryID      string `json:"repository_id"`
	Manifest          []byte `json:"manifest"`
	Digest            string `json:"digest"`
}

type leftoverAbortTombstone struct {
	Repository  string          `json:"repository"`
	Cluster     string          `json:"cluster"`
	Point       string          `json:"point"`
	ManifestSHA string          `json:"manifest_sha256"`
	Manifest    json.RawMessage `json:"manifest"`
}

func TestBackupExplorerShowsApplicationPointWithoutPasswords(t *testing.T) {
	s := seedBackupMaster(t)
	mount := t.TempDir()
	restoreFilesystemTestBackend(t, s, mount)
	point := "site-a/cluster-1/apps/Radarr/point-app"
	seedAppPointAt(t, mount, point, "repo-1", s.State.ClusterID, backupTestApplication(backupTestRadarrID, "Radarr"), map[string]string{"CONFIG": "config-tar"})
	raw, err := os.ReadFile(filepath.Join(mount, point, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(mount, filepath.Dir(point))
	intent, _ := json.Marshal(leftoverDeleteIntent{DeletingClusterID: s.State.ClusterID, RepositoryID: "repo-1", Manifest: raw, Digest: sha256Hex(raw)})
	tombstone, _ := json.Marshal(leftoverAbortTombstone{Repository: "repo-1", Cluster: s.State.ClusterID, Point: "point-app", ManifestSHA: sha256Hex(raw), Manifest: raw})
	for name, body := range map[string][]byte{".nex-delete-point-app": intent, ".nex-abort-point-app": tombstone} {
		if err := os.WriteFile(filepath.Join(parent, name), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	query := func(path, read string) protocol.BackupFilesPage {
		t.Helper()
		page, err := queryBackupFiles(context.Background(), s, "repo-1", path, "", read)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		return page
	}
	if names := explorerNames(query(point, "")); !slices.Equal(names, []string{"manifest.json", "volumes"}) {
		t.Fatalf("point folder %v", names)
	}
	if names := explorerNames(query(point+"/volumes", "")); !slices.Equal(names, []string{"config.tar"}) {
		t.Fatalf("volumes folder %v", names)
	}
	if page := query(point+"/volumes/config.tar", "1"); page.Content != nil || len(page.Entries) != 1 || page.Entries[0].Size != int64(len("config-tar")) {
		t.Fatalf("folder file read %+v", page)
	}
	blanked := func(name string, content []byte) {
		t.Helper()
		var manifest protocol.BackupManifest
		if err := json.Unmarshal(content, &manifest); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		app, err := manifest.Application()
		if err != nil || app.ID != backupTestRadarrID || app.Settings.Answers["SECRET"] != "" || app.Settings.Answers["PORT"] != "8080" ||
			manifest.SourceAppName != "Radarr" || len(manifest.Volumes) != 1 {
			t.Fatalf("%s: %+v, %v", name, app, err)
		}
	}
	page := query(point+"/manifest.json", "1")
	if page.Content == nil || strings.Contains(*page.Content, "hunter2-long") {
		t.Fatalf("manifest read %+v", page)
	}
	blanked("manifest", []byte(*page.Content))
	page = query(filepath.Dir(point)+"/.nex-delete-point-app", "1")
	var readIntent leftoverDeleteIntent
	if page.Content == nil || json.Unmarshal([]byte(*page.Content), &readIntent) != nil || bytes.Contains(readIntent.Manifest, []byte("hunter2-long")) {
		t.Fatalf("delete intent read %+v", page)
	}
	blanked("delete intent", readIntent.Manifest)
	page = query(filepath.Dir(point)+"/.nex-abort-point-app", "1")
	var readTombstone leftoverAbortTombstone
	if page.Content == nil || strings.Contains(*page.Content, "hunter2-long") || json.Unmarshal([]byte(*page.Content), &readTombstone) != nil {
		t.Fatalf("abort tombstone read %+v", page)
	}
	blanked("abort tombstone", readTombstone.Manifest)

	// A cut-short manifest (an interrupted publish) cannot be redacted, so only its size is
	// served: inside an application tree, or as a control record's copy anywhere.
	truncated := raw[:bytes.Index(raw, []byte("hunter2-long"))+len("hunter2-long")]
	cut, _ := json.Marshal(leftoverDeleteIntent{DeletingClusterID: s.State.ClusterID, RepositoryID: "repo-1", Manifest: truncated})
	for name, body := range map[string][]byte{
		point + "/manifest.json":                         truncated,
		filepath.Dir(point) + "/point-wip/.nex-manifest": truncated,
		"site-a/cluster-1/vms/web/.nex-delete-point-vm":  cut,
		filepath.Dir(point) + "/.nex-delete-point-app":   cut,
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(mount, name)), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(mount, name), body, 0600); err != nil {
			t.Fatal(err)
		}
		if page := query(name, "1"); page.Content != nil || page.Withheld == "" || len(page.Entries) != 1 || page.Entries[0].Size != int64(len(body)) {
			t.Fatalf("%s: unreadable application content served %+v", name, page)
		}
	}
}

// A member whose repository mount hangs answers browse and the catalogue at once and never walks
// the mount; a walk stuck past its deadline does not hold back the next listing.
func TestMemberReadsSkipAHungRepository(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	mount := t.TempDir()
	setTestPromotionBackupMount(t, mount)
	if _, err := upsertTestBackupRepository(master, protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	}); err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)
	lab.powerOff("master-1")
	previous, timeout := backupMountProbe, backupMountProbeTimeout
	t.Cleanup(func() { backupMountProbe, backupMountProbeTimeout = previous, timeout })
	backupMountProbe = func(string) *exec.Cmd { return exec.Command("sleep", "60") }
	backupMountProbeTimeout = 50 * time.Millisecond

	w := httptest.NewRecorder()
	serveBackupFiles(w, httptest.NewRequest(http.MethodGet, "/backup-files?repository_id=repo-1", nil), member)
	var refusal struct{ Error string }
	if w.Code != http.StatusServiceUnavailable || json.Unmarshal(w.Body.Bytes(), &refusal) != nil || refusal.Error != "the host cannot reach the backup repository" {
		t.Fatalf("browse of a hung repository: %d %s", w.Code, w.Body.String())
	}
	file := backupListingPath(member, "repo-1")
	waitIdle := func() {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			if _, running := memberListings.Load(file); !running {
				return
			}
		}
		t.Fatal("the listing did not finish")
	}
	catalog := func() {
		t.Helper()
		w := httptest.NewRecorder()
		statsChannelHandler(http.NotFoundHandler(), member).ServeHTTP(w, httptest.NewRequest("GET", "/backup-catalog", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("catalogue: %d %s", w.Code, w.Body.String())
		}
	}
	catalog()
	waitIdle()
	if _, ok := member.backupListing("repo-1"); ok {
		t.Fatal("the member walked a hung repository")
	}

	// A walk started long ago that never returned gives way to a new one.
	backupMountProbe, backupMountProbeTimeout = previous, timeout
	memberListings.Store(file, time.Now().Add(-2*backupSweepTimeout))
	catalog()
	waitIdle()
	if _, ok := member.backupListing("repo-1"); !ok {
		t.Fatal("a stuck walk held back the listing")
	}
}
