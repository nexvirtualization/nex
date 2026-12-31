// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/appcatalogue"
	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestAppsCatalogueInstallJournal(t *testing.T) {
	for _, refreshed := range []bool{false, true} {
		name := "same-package"
		if refreshed {
			name = "refreshed-package"
		}
		t.Run(name, func(t *testing.T) {
			master, _ := appsLab(t)
			raw := appsTestCatalogue(t, []appcatalogue.RawApp{{ID: "reader", Manifest: catalogueManifest("Reader", "")}}, nil, nil)[0]
			settings := appsSettings("Reader")
			settings.Storage = []protocol.AppStorage{{Variable: "MEDIA", Target: protocol.AppStorageHost}}
			cmd := appsCommand("journal-install", protocol.AppInstallKind, protocol.AppsCommand{
				Source:   protocol.AppSource{Kind: "catalogue-exact", CatalogueID: protocol.OfficialCatalogueID, AppID: "reader"},
				Settings: settings, CatalogueDigest: raw.Digest,
			})
			if err := applyResponse(master, protocol.ReportResponse{Commands: []protocol.Command{cmd}}); err != nil {
				t.Fatal(err)
			}
			if err := master.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := OpenStore(master.dir)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			id := nextManagedCommand(reopened.State.Journal, "", nil)
			if id != cmd.OperationID {
				t.Fatalf("next journal command = %q", id)
			}
			command := dispatchCommand(reopened.State.Journal[id])
			if command.Apps.Source.Kind != cmd.Apps.Source.Kind || command.Apps.CatalogueDigest != raw.Digest {
				t.Fatalf("journal lost the guarded request: %+v", command.Apps)
			}

			// The older worker dispatches app-install through this source validation
			// without the new normalization in ExecuteApps. Prove that validation
			// refuses the marker on its own, even when the digest is ignored.
			legacy := *command.Apps
			legacy.CatalogueDigest = ""
			if err := legacy.Valid(command.Kind); err == nil || err.Error() != "source must be catalogue or custom" {
				t.Fatalf("legacy validation accepted the guarded source: %v", err)
			}
			legacy.Source.Kind = protocol.AppSourceCatalogue
			if err := legacy.Valid(command.Kind); err != nil {
				t.Fatalf("legacy validation refused an ordinary catalogue source: %v", err)
			}

			if refreshed {
				appsTestCatalogue(t, []appcatalogue.RawApp{{ID: "reader", Manifest: catalogueManifest("Reader", "  publisher: Example\n")}}, nil, nil)
			}
			before := appsRecord(t, reopened)
			ctx, cancel := context.WithCancel(context.Background())
			commands, completed, stopped := make(chan protocol.Command, 1), make(chan managedCompletion, 1), make(chan struct{})
			identity := reopened.State
			go func() {
				defer close(stopped)
				managedWorker(ctx, reopened.dir, identity, commands, completed)
			}()
			defer func() { cancel(); <-stopped }()
			commands <- command
			timer := time.NewTimer(30 * time.Second)
			defer timer.Stop()
			select {
			case done := <-completed:
				if _, err := completeManagedCommand(reopened, id, done, nil); err != nil {
					t.Fatal(err)
				}
			case <-timer.C:
				t.Fatal("worker did not settle the journal command")
			}
			entry := reopened.State.Journal[id]
			after := appsRecord(t, reopened)
			if refreshed {
				if entry.Status != "failed" || !strings.Contains(entry.Error, "offers a different version") || !sameAppsJSON(before, after) {
					t.Fatalf("stale journaled install: status %q, error %q, record %+v", entry.Status, entry.Error, after)
				}
			} else if entry.Status != "succeeded" || len(after.Applications) != 1 || after.Applications[0].Source.Kind != protocol.AppSourceCatalogue || after.Applications[0].Source.Digest != raw.Digest {
				t.Fatalf("matching journaled install: status %q, error %q, record %+v", entry.Status, entry.Error, after)
			}
		})
	}
}

type countingTransport struct {
	calls   atomic.Int32
	started chan struct{}
	release chan struct{}
}

func (c *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	if c.calls.Add(1) == 1 && c.started != nil {
		close(c.started)
		<-c.release
	}
	return nil, errors.New("catalogue host unreachable")
}

// A refresh downloads the catalogue again, at most once per appsCatalogueRefreshEvery however
// many operators ask at once, and reports a failed download without losing the answer.
func TestAppsCatalogueRefreshFetchesOnceAndReportsFailure(t *testing.T) {
	transport := &countingTransport{started: make(chan struct{}), release: make(chan struct{})}
	oldClient, oldStore, oldFetched := appsCatalogueClient, appsStoreOpen, appsFetchedAt
	appsCatalogueClient, appsStoreOpen, appsFetchedAt = &http.Client{Transport: transport}, nil, map[string]time.Time{}
	t.Cleanup(func() { appsCatalogueClient, appsStoreOpen, appsFetchedAt = oldClient, oldStore, oldFetched })

	s := peerStore(t, "master-1", "cluster-1")
	joinPeerMember(t, s, peerStore(t, "member-1", "other-cluster"))
	ask := func(q protocol.AppsQuery) protocol.ClusterResult {
		return ExecuteAppsRequest(context.Background(), s, protocol.ClusterRequest{RequestID: "r-1", ClusterID: "cluster-1", HostID: s.State.HostID, Action: protocol.AppsRequestCatalogue, Apps: &q})
	}
	if r := ask(protocol.AppsQuery{}); r.Status != "succeeded" || transport.calls.Load() != 0 {
		t.Fatalf("a plain read downloaded: %d calls, %+v", transport.calls.Load(), r)
	}

	var wg sync.WaitGroup
	results := make([]protocol.ClusterResult, 3)
	wg.Add(1)
	go func() { defer wg.Done(); results[0] = ask(protocol.AppsQuery{Refresh: true}) }()
	<-transport.started
	var peersReady sync.WaitGroup
	for i := 1; i < len(results); i++ {
		wg.Add(1)
		peersReady.Add(1)
		go func(idx int) {
			defer wg.Done()
			peersReady.Done()
			results[idx] = ask(protocol.AppsQuery{Refresh: true})
		}(i)
	}
	peersReady.Wait()
	runtime.Gosched()
	close(transport.release)
	wg.Wait()
	if n := transport.calls.Load(); n != 1 {
		t.Fatalf("concurrent refreshes downloaded %d times, want 1", n)
	}
	for _, r := range results {
		if r.Status != "succeeded" || r.Apps == nil || r.Apps.Catalogue == nil || len(r.Apps.Catalogue.Sources) != 1 ||
			!strings.Contains(r.Apps.Catalogue.Sources[0].Error, "unreachable") {
			t.Fatalf("refresh answer: %+v", r)
		}
	}

	if ask(protocol.AppsQuery{Refresh: true}); transport.calls.Load() != 1 {
		t.Fatal("a refresh inside the rate limit downloaded again")
	}
	appsFetchedAt[protocol.OfficialCatalogueID] = time.Now().Add(-appsCatalogueRefreshEvery)
	if ask(protocol.AppsQuery{Refresh: true}); transport.calls.Load() != 2 {
		t.Fatal("a refresh after the rate limit did not download")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Core stops only once a catalogue download under way has ended, so nothing writes to its
// store afterwards.
func TestStoppingCoreEndsTheCatalogueDownload(t *testing.T) {
	master, hosts := appsLab(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var ended atomic.Bool
	oldClient, oldStore, oldFetched := appsCatalogueClient, appsStoreOpen, appsFetchedAt
	appsCatalogueClient, appsStoreOpen, appsFetchedAt = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		cancel()
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
			t.Error("the download went on after Core was stopped")
		}
		time.Sleep(50 * time.Millisecond)
		ended.Store(true)
		return nil, r.Context().Err()
	})}, nil, map[string]time.Time{}
	t.Cleanup(func() { appsCatalogueClient, appsStoreOpen, appsFetchedAt = oldClient, oldStore, oldFetched })
	RunApps(ctx, master, hosts)
	if !ended.Load() {
		t.Fatal("Core stopped with a catalogue download still running")
	}
}

// A refresh waiting behind a slow background fetch gives up at its own deadline, so the
// Controller gets an answer before it stops waiting.
func TestAppsCatalogueRefreshStopsWaitingAtItsDeadline(t *testing.T) {
	oldStore := appsStoreOpen
	t.Cleanup(func() { appsStoreOpen = oldStore })
	s := peerStore(t, "master-1", "cluster-1")
	appsFetchSlot <- struct{}{} // a background fetch is running
	defer func() { <-appsFetchSlot }()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	appsRefreshCatalogues(ctx, s, 0)
	if waited := time.Since(start); waited > time.Second {
		t.Fatalf("refresh waited %v for another fetch", waited)
	}
}

// appsTestCatalogue opens a catalogue store holding a validated official index of apps, as a
// fetch would have left it.
func appsTestCatalogue(t *testing.T, apps []appcatalogue.RawApp, shelf *appcatalogue.Shelf, sets []appcatalogue.Set) []appcatalogue.RawApp {
	t.Helper()
	for i := range apps {
		if apps[i].Logo == nil {
			apps[i].Logo = []byte("<svg/>")
		}
		apps[i].LogoType = "image/svg+xml"
		h := sha256.New()
		for _, b := range [][]byte{[]byte(apps[i].Manifest), apps[i].Logo, []byte(apps[i].LogoType)} {
			h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(b))))
			h.Write(b)
		}
		apps[i].Digest = hex.EncodeToString(h.Sum(nil))
	}
	index, err := json.Marshal(map[string]any{"format": 1, "commit": strings.Repeat("a", 40), "created": time.Now().UTC(), "apps": apps, "shelf": shelf, "sets": sets})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, protocol.OfficialCatalogueID), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, protocol.OfficialCatalogueID, "index.json"), index, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := appcatalogue.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := store.Apps(protocol.OfficialCatalogueID); len(got) != len(apps) {
		t.Fatalf("the test index was not accepted: %d apps", len(got))
	}
	old := appsStoreOpen
	appsStoreOpen = store
	t.Cleanup(func() { appsStoreOpen = old })
	return apps
}

// otherArchitecture is a CPU architecture these tests do not run on.
func otherArchitecture() string {
	for _, a := range appspec.Architectures {
		if a != runtime.GOARCH {
			return a
		}
	}
	return ""
}

func catalogueManifest(name, extra string) string {
	return "x-nex:\n  name: " + name + "\n  summary: " + name + "\n  category: media\n  version: 3.1.6\n" + extra +
		"  options:\n    MEDIA: Media library\nservices:\n  app:\n    image: example/" + strings.ToLower(name) + ":latest\n    ports: [\"8686:8686\"]\n    volumes: [\"${MEDIA}:/media\"]\n"
}

func TestAppsInstallTakesTheProposedID(t *testing.T) {
	ctx := context.Background()
	master, _ := appsLab(t)
	const id, keptID = "0f0e0d0c-0b0a-4908-8706-050403020100", "1f0e0d0c-0b0a-4908-8706-050403020100"
	install := func(op, appID, name string) protocol.Result {
		return ExecuteApps(ctx, master, appsCommand(op, protocol.AppInstallKind, protocol.AppsCommand{AppID: appID,
			Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: appsSettings(name)}))
	}
	if r := install("install-1", id, "Notes"); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if a := appsRecord(t, master); len(a.Applications) != 1 || a.Applications[0].ID != id {
		t.Fatalf("installed %+v", a.Applications)
	}
	if r := install("install-1", id, "Notes"); r.Status != "succeeded" || len(appsRecord(t, master).Applications) != 1 {
		t.Fatalf("a retried install = %+v", r)
	}
	if r := install("install-2", id, "Other notes"); r.Status != "failed" || !strings.Contains(r.Error, "already has this ID") {
		t.Fatalf("a second install took an ID in use: %+v", r)
	}
	err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Kept = append(a.Kept, protocol.AppKept{Application: protocol.Application{ID: keptID, Compose: appsCompose, Settings: *appsSettings("Old notes")}, RemovedAt: time.Now().UTC()})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if r := install("install-3", keptID, "Old notes 2"); r.Status != "failed" || !strings.Contains(r.Error, "already has this ID") {
		t.Fatalf("an install took the ID of kept data: %+v", r)
	}
	// Another ID whose stack and volume names would be the same is refused too.
	if r := install("install-4", "0f0e0d0c-0b0a-4fff-8fff-ffffffffffff", "Notes 2"); r.Status != "failed" || !strings.Contains(r.Error, "already has this ID") {
		t.Fatalf("an install took the stack of another application: %+v", r)
	}
}

func TestAppsCatalogueInstallDigest(t *testing.T) {
	ctx := context.Background()
	master, _ := appsLab(t)
	original := appsTestCatalogue(t, []appcatalogue.RawApp{{ID: "reader", Manifest: catalogueManifest("Reader", "")}}, nil, nil)[0]
	settings := appsSettings("Reader")
	settings.Storage = []protocol.AppStorage{{Variable: "MEDIA", Target: protocol.AppStorageHost}}
	install := protocol.AppsCommand{
		Source:   protocol.AppSource{Kind: protocol.AppSourceCatalogueExact, CatalogueID: protocol.OfficialCatalogueID, AppID: "reader"},
		Settings: settings, CatalogueDigest: original.Digest,
	}
	describe := func(digest string) protocol.ClusterResult {
		return ExecuteAppsRequest(ctx, master, protocol.ClusterRequest{
			RequestID: "describe-reader", ClusterID: "cluster-1", HostID: "master-1", Action: protocol.AppsRequestDescribe,
			Apps: &protocol.AppsQuery{CatalogueID: protocol.OfficialCatalogueID, AppID: "reader", CatalogueDigest: digest, Settings: settings},
		})
	}
	if r := describe(original.Digest); r.Status != "succeeded" || r.Apps.Form.Rendered == "" {
		t.Fatalf("original preview = %+v", r)
	}
	updated := appsTestCatalogue(t, []appcatalogue.RawApp{{ID: "reader", Manifest: catalogueManifest("Reader", "  publisher: Example\n")}}, nil, nil)[0]
	before := appsRecord(t, master)
	if r := describe(original.Digest); r.Status != "failed" || !strings.Contains(r.Error, "offers a different version") || r.Apps != nil {
		t.Fatalf("stale preview = %+v", r)
	}
	if r := ExecuteApps(ctx, master, appsCommand("stale-install", protocol.AppInstallKind, install)); r.Status != "failed" || !strings.Contains(r.Error, "offers a different version") {
		t.Fatalf("stale install = %+v", r)
	}
	for _, invalid := range []protocol.AppsCommand{
		{Settings: settings, CatalogueDigest: original.Digest},
		{Settings: settings, Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, CatalogueDigest: original.Digest},
		{Settings: settings, Source: protocol.AppSource{Kind: protocol.AppSourceCatalogue, CatalogueID: protocol.OfficialCatalogueID, AppID: "reader"}, CatalogueDigest: original.Digest},
		{Settings: settings, Source: install.Source},
		{Settings: settings, Source: install.Source, Compose: appsCompose, CatalogueDigest: original.Digest},
		{Settings: settings, Source: install.Source, CatalogueDigest: "invalid"},
	} {
		if r := ExecuteApps(ctx, master, appsCommand("invalid-install", protocol.AppInstallKind, invalid)); r.Status != "failed" {
			t.Fatalf("invalid install = %+v", r)
		}
	}
	if after := appsRecord(t, master); !sameAppsJSON(before, after) {
		t.Fatalf("refused install changed the applications record: %+v", after)
	}
	if r := describe(updated.Digest); r.Status != "succeeded" || r.Apps.Form.Rendered == "" {
		t.Fatalf("updated preview = %+v", r)
	}
	install.CatalogueDigest = updated.Digest
	cmd := appsCommand("current-install", protocol.AppInstallKind, install)
	if r := ExecuteApps(ctx, master, cmd); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if installed := appsRecord(t, master).Applications; len(installed) != 1 || installed[0].Source.Kind != protocol.AppSourceCatalogue || installed[0].Source.Digest != updated.Digest || installed[0].Compose != updated.Manifest {
		t.Fatalf("installed %+v", installed)
	}
	appsTestCatalogue(t, []appcatalogue.RawApp{original}, nil, nil)
	before = appsRecord(t, master)
	if r := ExecuteApps(ctx, master, cmd); r.Status != "succeeded" || !sameAppsJSON(before, appsRecord(t, master)) {
		t.Fatalf("retry after another refresh = %+v", r)
	}
}

func TestAppsIgnoredUpdateIsNotOfferedOrDeployed(t *testing.T) {
	ctx := context.Background()
	master, _ := appsLab(t)
	raws := appsTestCatalogue(t, []appcatalogue.RawApp{{ID: "lidarr", Manifest: catalogueManifest("Lidarr", "")}}, nil, nil)
	settings := appsSettings("Lidarr")
	settings.Storage = []protocol.AppStorage{{Variable: "MEDIA", Target: protocol.AppStorageHost}}
	if r := ExecuteApps(ctx, master, appsCommand("install", protocol.AppInstallKind, protocol.AppsCommand{
		Source: protocol.AppSource{Kind: protocol.AppSourceCatalogue, CatalogueID: protocol.OfficialCatalogueID, AppID: "lidarr"}, Settings: settings})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	app := appsRecord(t, master).Applications[0]
	if app.Source.Version != "3.1.6" || app.Settings.Redundancy == nil {
		t.Fatalf("installed version %q, redundancy %v", app.Source.Version, app.Settings.Redundancy)
	}
	// A new logo alone changes the package but not what it runs, so it is not an update.
	appsTestCatalogue(t, []appcatalogue.RawApp{{ID: "lidarr", Manifest: catalogueManifest("Lidarr", ""), Logo: []byte("<svg><g/></svg>")}}, nil, nil)
	if digest, _, _ := appsUpdateFor("cluster-1", app); digest != "" {
		t.Fatalf("a new logo was offered as an update: %q", digest)
	}
	// The catalogue moves on, and the operator skips that version of an application that runs.
	newer := appsTestCatalogue(t, []appcatalogue.RawApp{{ID: "lidarr", Manifest: catalogueManifest("Lidarr", "  publisher: Example\n")}}, nil, nil)[0]
	if newer.Digest == raws[0].Digest {
		t.Fatal("the catalogue did not change")
	}
	if digest, version, _ := appsUpdateFor("cluster-1", app); digest != newer.Digest || version != "3.1.6" {
		t.Fatalf("update offered %q %q", digest, version)
	}
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications[0].DeployedRevision = a.Applications[0].Revision
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	skip := app.Settings
	skip.IgnoredUpdate = newer.Digest
	if r := ExecuteApps(ctx, master, appsCommand("skip", protocol.AppUpdateKind, protocol.AppsCommand{AppID: app.ID, ExpectedRevision: app.Revision, Settings: &skip})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	app = appsRecord(t, master).Applications[0]
	if app.Settings.IgnoredUpdate != newer.Digest || app.Revision != 2 || app.DeployedRevision != app.Revision {
		t.Fatalf("skipping a version: revision %d deployed %d ignored %q", app.Revision, app.DeployedRevision, app.Settings.IgnoredUpdate)
	}
	if digest, _, _ := appsUpdateFor("cluster-1", app); digest != "" {
		t.Fatalf("the skipped version is still offered: %q", digest)
	}
	renamed := app.Settings
	renamed.Name = "Music"
	if r := ExecuteApps(ctx, master, appsCommand("rename", protocol.AppUpdateKind, protocol.AppsCommand{AppID: app.ID, ExpectedRevision: app.Revision, Settings: &renamed})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if app = appsRecord(t, master).Applications[0]; app.DeployedRevision == app.Revision {
		t.Fatalf("a real change was not deployed: deployed %d of %d", app.DeployedRevision, app.Revision)
	}
	// A client that sends no redundancy and no skipped update; the application keeps both.
	if kept := appsKeepNetworkPolicy(protocol.AppSettings{Name: "Music"}, protocol.AppSettings{Redundancy: &protocol.AppRedundancy{MaxPerHost: 2}, IgnoredUpdate: newer.Digest}); kept.Redundancy == nil || kept.Redundancy.MaxPerHost != 2 || kept.IgnoredUpdate != newer.Digest {
		t.Fatalf("redundancy or skipped update lost: %+v %q", kept.Redundancy, kept.IgnoredUpdate)
	}
}

func TestAppsCatalogueAnswerCarriesMetadataAndCuration(t *testing.T) {
	master, _ := appsLab(t)
	appsTestCatalogue(t, []appcatalogue.RawApp{
		{ID: "lidarr", Manifest: catalogueManifest("Lidarr", "  web: {port: 8686}\n  docs: https://docs.example.com/lidarr\n  release_notes: \"javascript:alert(1)\"\n  works_with: [radarr, missing]\n  memory_mib: 256\n  first_sign_in: Sign in as admin.\n"), Tested: true,
			Added: time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)},
		{ID: "radarr", Manifest: catalogueManifest("Radarr", "  architectures: ["+otherArchitecture()+"]\n")},
		{ID: "bare", Manifest: strings.Replace(catalogueManifest("Bare", ""), "  version: 3.1.6\n", "", 1)},
	}, &appcatalogue.Shelf{Title: "Start here", Apps: []string{"bare", "radarr", "lidarr"}}, []appcatalogue.Set{
		{ID: "media", Name: "Media set", Apps: []string{"lidarr", "radarr"}, Folders: []appcatalogue.SetFolder{{ID: "library", Label: "Media library", Apps: map[string]string{"lidarr": "MEDIA", "radarr": "MEDIA"}}}},
		{ID: "wrong-folder", Name: "Wrong", Apps: []string{"lidarr", "radarr"}, Folders: []appcatalogue.SetFolder{{ID: "x", Label: "X", Apps: map[string]string{"lidarr": "PORT"}}}},
	})
	answer := appsCatalogueAnswer(master, appsRecord(t, master))
	// A package that says no version is listed with its version unknown.
	if len(answer.Entries) != 3 || answer.Entries[2].AppID != "bare" || answer.Entries[2].Version != "" {
		t.Fatalf("entries %+v", answer.Entries)
	}
	lidarr, radarr := answer.Entries[0], answer.Entries[1]
	if lidarr.Version != "3.1.6" || lidarr.Web == nil || lidarr.Web.Port != 8686 || lidarr.DocsURL != "https://docs.example.com/lidarr" || lidarr.ReleaseNotesURL != "" ||
		!slices.Equal(lidarr.WorksWith, []string{"radarr"}) || lidarr.MemoryMiB != 256 || lidarr.FirstSignIn != "Sign in as admin." || lidarr.AddedAt.IsZero() ||
		len(lidarr.Ports) != 1 || lidarr.Ports[0] != (protocol.CataloguePort{Port: 8686, Protocol: "tcp"}) || lidarr.Incompatible != "" {
		t.Fatalf("lidarr %+v", lidarr)
	}
	if !strings.Contains(radarr.Incompatible, "does not run on this cluster's hosts") {
		t.Fatalf("radarr incompatible %q", radarr.Incompatible)
	}
	if answer.Shelf == nil || answer.Shelf.Title != "Start here" || !slices.Equal(answer.Shelf.AppIDs, []string{"bare", "radarr", "lidarr"}) {
		t.Fatalf("shelf %+v", answer.Shelf)
	}
	if len(answer.Sets) != 1 || answer.Sets[0].ID != "media" || answer.Sets[0].Folders[0].Apps["radarr"] != "MEDIA" || answer.Sets[0].CatalogueID != protocol.OfficialCatalogueID {
		t.Fatalf("sets %+v", answer.Sets)
	}
	settings := appsSettings("Radarr")
	settings.Storage = []protocol.AppStorage{{Variable: "MEDIA", Target: protocol.AppStorageHost}}
	r := ExecuteApps(context.Background(), master, appsCommand("install", protocol.AppInstallKind, protocol.AppsCommand{
		Source: protocol.AppSource{Kind: protocol.AppSourceCatalogue, CatalogueID: protocol.OfficialCatalogueID, AppID: "radarr"}, Settings: settings}))
	if r.Status != "failed" || !strings.Contains(r.Error, "does not run on this cluster's hosts") {
		t.Fatalf("installed an app for another architecture: %+v", r)
	}
}

func TestAppsDescribeSaysWhatItRunsAndWhereItAnswers(t *testing.T) {
	ctx := context.Background()
	master, _ := appsLab(t)
	other := appsSettings("Notes")
	if r := ExecuteApps(ctx, master, appsCommand("install", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: other})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	oldSeen, oldDocker := appsSeen, appsDocker
	t.Cleanup(func() { appsSeen, appsDocker = oldSeen, oldDocker })
	// The memory warning reads each host's memory from the last pass, not from Docker.
	appsSeen = appsObservation{ClusterID: "cluster-1", Memory: map[string]int64{"master-1": 1 << 30}}
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		t.Fatalf("describe asked docker %q", args)
		return nil, nil
	}
	compose := "x-nex:\n  name: Board\n  version: 2.0.1\n  memory_mib: 2048\n  scale: [web]\n  post_install: Create the first board.\n  web: {port: 8080, path: /boards}\n" +
		"services:\n  web:\n    image: example/board:latest\n    ports: [\"${PORT:-8080}:8080\"]\n  db:\n    image: example/db:16\n    volumes: [\"data:/var/lib/db\"]\nvolumes:\n  data: {}\n"
	settings := &protocol.AppSettings{Name: "Board", Copies: 2, Storage: []protocol.AppStorage{{Variable: "DATA", Target: protocol.AppStorageHost}}}
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	for i := range membership.Members {
		membership.Members[i].Hostname = membership.Members[i].HostID + ".example.test"
	}
	form, err := appsDescribe(context.Background(), master, membership, appsRecord(t, master), protocol.AppsQuery{Compose: compose, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	if form.Version != "2.0.1" || form.Web == nil || form.Web.Path != "/boards" || form.PostInstall != "Create the first board." || len(form.Runs) != 2 || form.Runs[1].Folders[0].Variable != "DATA" {
		t.Fatalf("form %+v", form)
	}
	if len(form.Warnings) != 1 || !strings.Contains(form.Warnings[0], "at most 768 MiB") {
		t.Fatalf("memory warning %q", form.Warnings)
	}
	if !slices.ContainsFunc(form.CopiesBlockers, func(b protocol.AppCopiesBlocker) bool { return b.Code == protocol.AppCopiesHostStorage }) {
		t.Fatalf("copies blockers %+v", form.CopiesBlockers)
	}
	if len(form.PortConflicts) != 1 || form.PortConflicts[0].Published != 8080 || form.PortConflicts[0].AppName != "Notes" || !slices.Equal(form.UsedPorts, []int{8080}) {
		t.Fatalf("port conflicts %+v used %v", form.PortConflicts, form.UsedPorts)
	}
	settings.Copies = 1
	settings.Answers = map[string]string{"PORT": "8090"}
	if form, err = appsDescribe(context.Background(), master, membership, appsRecord(t, master), protocol.AppsQuery{Compose: compose, Settings: settings}); err != nil {
		t.Fatal(err)
	}
	if form.Rendered == "" || !strings.Contains(form.Rendered, "8090:8080") {
		t.Fatalf("preview did not publish port or failed to render: conflicts %+v problems %q\n%s", form.PortConflicts, form.Problems, form.Rendered)
	}
	if len(form.Addresses) != 2 || form.Addresses[0].URL != "http://master-1.example.test:8090/boards" || form.Addresses[1].URL != "http://member-1.example.test:8090/boards" {
		t.Fatalf("addresses %+v", form.Addresses)
	}
	// An edited file that moves the taken port away is checked as rendered, not as packaged.
	settings.Answers = nil
	settings.Overrides = "services:\n  web:\n    ports: [\"8091:8080\"]\n"
	if form, err = appsDescribe(context.Background(), master, membership, appsRecord(t, master), protocol.AppsQuery{Compose: compose, Settings: settings}); err != nil {
		t.Fatal(err)
	}
	if len(form.PortConflicts) != 0 || len(form.Problems) != 0 || !strings.Contains(form.Rendered, "8091:8080") {
		t.Fatalf("override's port refused: conflicts %+v problems %q", form.PortConflicts, form.Problems)
	}
	// So is the edited file's host-mode port when a start-first update has no host to start on.
	startFirst := protocol.AppSettings{Name: "Board", Copies: 2,
		Redundancy: &protocol.AppRedundancy{Update: protocol.AppUpdatePolicy{Order: protocol.AppUpdateStartFirst}},
		Overrides:  "services:\n  web:\n    ports: [{target: 8080, published: 8092, mode: host}]\n"}
	stateless := "x-nex:\n  scale: [web]\nservices:\n  web:\n    image: example/board:latest\n"
	if form, err = appsDescribe(context.Background(), master, membership, appsRecord(t, master), protocol.AppsQuery{Compose: stateless, Settings: &startFirst}); err != nil ||
		!slices.ContainsFunc(form.Problems, func(p string) bool { return strings.Contains(p, "each copy takes its port on its own host") }) {
		t.Fatalf("start-first host port admitted: %v %q", err, form.Problems)
	}
	settings.Overrides = ""
	if form, err = appsDescribe(context.Background(), master, membership, appsRecord(t, master), protocol.AppsQuery{Compose: "services:\n  web:\n    image: example/web\n    ports: [\"80:80\"]\n"}); err != nil || form.Web == nil || form.Web.Port != 80 || form.Version != "" {
		t.Fatalf("custom file form %+v %v", form, err)
	}
	form, err = appsDescribe(context.Background(), master, membership, appsRecord(t, master), protocol.AppsQuery{Compose: "x-nex:\n  architectures: [" + otherArchitecture() + "]\nservices:\n  web:\n    image: example/web:1\n"})
	if err != nil || !slices.ContainsFunc(form.Blockers, func(b string) bool { return strings.Contains(b, "does not run on this cluster's hosts") }) {
		t.Fatalf("architecture blockers %q %v", form.Blockers, err)
	}
}

// A catalogue version whose images do not run on the hosts is not offered, and an update to it is
// refused, as its install would be.
func TestAppsUpdateRefusesAnotherArchitecture(t *testing.T) {
	ctx := context.Background()
	master, _ := appsLab(t)
	appsTestCatalogue(t, []appcatalogue.RawApp{{ID: "lidarr", Manifest: catalogueManifest("Lidarr", "")}}, nil, nil)
	settings := appsSettings("Lidarr")
	settings.Storage = []protocol.AppStorage{{Variable: "MEDIA", Target: protocol.AppStorageHost}}
	if r := ExecuteApps(ctx, master, appsCommand("install", protocol.AppInstallKind, protocol.AppsCommand{
		Source: protocol.AppSource{Kind: protocol.AppSourceCatalogue, CatalogueID: protocol.OfficialCatalogueID, AppID: "lidarr"}, Settings: settings})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	// An update resolves its images afresh, even when the new version keeps the same tags.
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications[0].Digests = map[string]string{"example/lidarr:3.1.6": "sha256:" + strings.Repeat("a", 64)}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	app := appsRecord(t, master).Applications[0]
	newer := appsTestCatalogue(t, []appcatalogue.RawApp{{ID: "lidarr", Manifest: catalogueManifest("Lidarr", "  publisher: Example\n")}}, nil, nil)[0]
	if r := ExecuteApps(ctx, master, appsCommand("update-same-tags", protocol.AppUpdateKind, protocol.AppsCommand{AppID: app.ID, ExpectedRevision: app.Revision, CatalogueDigest: newer.Digest})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if app = appsRecord(t, master).Applications[0]; app.Digests != nil || app.Source.Digest != newer.Digest {
		t.Fatalf("after the update: digests %v, source %s", app.Digests, app.Source.Digest)
	}
	other := appsTestCatalogue(t, []appcatalogue.RawApp{{ID: "lidarr", Manifest: catalogueManifest("Lidarr", "  architectures: ["+otherArchitecture()+"]\n")}}, nil, nil)[0]
	if digest, _, _ := appsUpdateFor("cluster-1", app); digest != "" {
		t.Fatalf("offered an update for another architecture: %q", digest)
	}
	r := ExecuteApps(ctx, master, appsCommand("update", protocol.AppUpdateKind, protocol.AppsCommand{AppID: app.ID, ExpectedRevision: app.Revision, CatalogueDigest: other.Digest}))
	if r.Status != "failed" || !strings.Contains(r.Error, "does not run on this cluster's hosts") || appsRecord(t, master).Applications[0].Source.Digest != app.Source.Digest {
		t.Fatalf("update to another architecture = %+v", r)
	}
	// Installing it again onto its kept folders is refused the same way.
	if r := ExecuteApps(ctx, master, appsCommand("remove", protocol.AppRemoveKind, protocol.AppsCommand{AppID: app.ID})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	appsRemovalFinished(t, master)
	if r := ExecuteApps(ctx, master, appsCommand("reinstall", protocol.AppReinstallKind, protocol.AppsCommand{AppID: app.ID})); r.Status != "failed" || !strings.Contains(r.Error, "does not run on this cluster's hosts") {
		t.Fatalf("reinstall of another architecture = %+v", r)
	}
}

// Swarm records an image in Docker's short form; the file's own spelling still finds its pin.
func TestAppsImagePinFindsDockersShortForm(t *testing.T) {
	digests := map[string]string{"nginx:latest": "sha256:a", "nginx:1.27": "sha256:b", "team/app:2": "sha256:c", "registry.example.com/team/app:2": "sha256:d", "localhost:5000/app": "sha256:e", "redis": "sha256:f"}
	for image, want := range map[string]string{
		"nginx": "sha256:a", "library/nginx": "sha256:a", "docker.io/library/nginx": "sha256:a", "index.docker.io/library/nginx:1.27": "sha256:b",
		"docker.io/team/app:2": "sha256:c", "registry.example.com/team/app:2": "sha256:d", "localhost:5000/app": "sha256:e",
		"redis:latest": "sha256:f", "docker.io/library/redis:latest": "sha256:f",
		"registry.example.com/team/app": "", "nginx:1.26": "",
	} {
		if got, ok := appsImagePin(digests, image); got != want || ok != (want != "") {
			t.Errorf("%s: pin %q, %t; want %q", image, got, ok, want)
		}
	}
}
