// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"maps"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/appcatalogue"
	"github.com/nexvirtualization/nex/internal/protocol"
)

// fakeRegistry is Docker's distribution endpoint on a unix socket: the digest each reference
// names now, or a registry error for a reference it does not know.
type fakeRegistry struct {
	mu      sync.Mutex
	digests map[string]string
	asked   []string
	hold    chan struct{} // when set, each answer waits for it to close
}

func newFakeRegistry(t *testing.T, digests map[string]string) *fakeRegistry {
	t.Helper()
	f := &fakeRegistry{digests: digests}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /distribution/{ref...}", func(w http.ResponseWriter, r *http.Request) {
		ref := strings.TrimSuffix(r.PathValue("ref"), "/json")
		f.mu.Lock()
		f.asked = append(f.asked, ref)
		d, ok := f.digests[ref]
		hold := f.hold
		f.mu.Unlock()
		if hold != nil {
			select {
			case <-hold:
			case <-r.Context().Done():
				return
			}
		}
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte(`{"message":"Get \"https://registry.example/v2/\": dial tcp: lookup registry.example: no such host"}`))
			return
		}
		w.Write([]byte(`{"Descriptor":{"mediaType":"application/vnd.oci.image.index.v1+json","digest":"` + d + `","size":1609},"Platforms":[{"architecture":"amd64","os":"linux"}]}`))
	})
	waitImagesChecked(t) // a check an earlier pass started
	serveFakeDockerSocket(t, mux)
	oldSeen := appsImagesLast()
	appsImagesMu.Lock()
	appsImagesSeen = appsImagesCheck{}
	appsImagesMu.Unlock()
	t.Cleanup(func() {
		appsImagesMu.Lock()
		appsImagesSeen = oldSeen
		appsImagesMu.Unlock()
	})
	return f
}

// waitImagesChecked waits for a check started on the side to end.
func waitImagesChecked(t *testing.T) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); appsImagesChecking.Load(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the image check did not end")
		}
	}
}

func (f *fakeRegistry) questions() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.asked)
}

func (f *fakeRegistry) serve(ref, digest string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.digests[ref] = digest
}

var (
	pinnedNotes = "sha256:" + strings.Repeat("a", 64)
	newerNotes  = "sha256:" + strings.Repeat("b", 64)
)

// installPinnedNotes installs the custom Notes application as deployed with its image pinned.
func installPinnedNotes(t *testing.T, master *Store) protocol.Application {
	t.Helper()
	ctx := context.Background()
	if r := ExecuteApps(ctx, master, appsCommand("install", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: appsSettings("Notes")})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications[0].Digests = map[string]string{"example/notes:1.2.3": pinnedNotes}
		a.Applications[0].DeployedRevision = a.Applications[0].Revision
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return appsRecord(t, master).Applications[0]
}

func checkImagesNow(t *testing.T, master *Store) *protocol.AppsReport {
	t.Helper()
	appsCheckImages(context.Background(), "cluster-1", appsRecord(t, master), 0)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	return appsReportFor(master, membership)
}

func TestAppsNewerImageIsOfferedIgnoredAndApplied(t *testing.T) {
	ctx := context.Background()
	master, _ := appsLab(t)
	registry := newFakeRegistry(t, map[string]string{"example/notes:1.2.3": pinnedNotes})
	app := installPinnedNotes(t, master)

	// The registry serves what runs: nothing is offered, and the check is reported.
	report := checkImagesNow(t, master)
	if s := report.Applications[0]; s.UpdateDigest != "" || s.UpdateImages {
		t.Fatalf("offered an update for the image that runs: %+v", s)
	}
	if report.ImagesCheckedAt.IsZero() || report.ImagesError != "" {
		t.Fatalf("check reported at %v with error %q", report.ImagesCheckedAt, report.ImagesError)
	}

	// The tag moves upstream: a custom application is offered it, under the package version it runs.
	registry.serve("example/notes:1.2.3", newerNotes)
	status := checkImagesNow(t, master).Applications[0]
	if !status.UpdateImages || len(status.UpdateDigest) != 64 || status.UpdateVersion != "" {
		t.Fatalf("newer image not offered: %+v", status)
	}
	key := status.UpdateDigest

	// A check made within the interval does not ask the registry again.
	asked := registry.questions()
	appsCheckImages(ctx, "cluster-1", appsRecord(t, master), time.Hour)
	if registry.questions() != asked {
		t.Fatalf("asked the registry again within the interval: %q", registry.asked)
	}

	// Ignoring it, as the Updates page sends it, skips that image without deploying again.
	skip := app.Settings
	skip.IgnoredImages = key
	if r := ExecuteApps(ctx, master, appsCommand("ignore", protocol.AppUpdateKind, protocol.AppsCommand{AppID: app.ID, ExpectedRevision: app.Revision, Settings: &skip})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	app = appsRecord(t, master).Applications[0]
	if app.DeployedRevision != app.Revision || app.Settings.IgnoredImages != key || app.Settings.IgnoredUpdate != "" {
		t.Fatalf("ignoring an image: revision %d deployed %d ignored %q %q", app.Revision, app.DeployedRevision, app.Settings.IgnoredImages, app.Settings.IgnoredUpdate)
	}
	if s := checkImagesNow(t, master).Applications[0]; s.UpdateDigest != "" {
		t.Fatalf("the ignored image is still offered: %+v", s)
	}
	// A later image under the same tag is offered again.
	registry.serve("example/notes:1.2.3", "sha256:"+strings.Repeat("c", 64))
	if s := checkImagesNow(t, master).Applications[0]; !s.UpdateImages || s.UpdateDigest == key {
		t.Fatalf("a later image was not offered: %+v", s)
	}

	// An update made with what the operator loaded before the ignore is refused.
	stale := ExecuteApps(ctx, master, appsCommand("refresh-stale", protocol.AppUpdateKind, protocol.AppsCommand{AppID: app.ID, ExpectedRevision: app.Revision - 1, RefreshImages: true}))
	if stale.Status != "failed" || !strings.Contains(stale.Error, "changed since you loaded it") || appsRecord(t, master).Applications[0].Digests == nil {
		t.Fatalf("stale refresh = %+v", stale)
	}
	// After a restart the master offers nothing until it checks again: an update then is refused and
	// keeps the pins, rather than leaving the next deploy to resolve the tag.
	seen := appsImagesLast()
	appsImagesMu.Lock()
	appsImagesSeen = appsImagesCheck{}
	appsImagesMu.Unlock()
	unoffered := ExecuteApps(ctx, master, appsCommand("refresh-unoffered", protocol.AppUpdateKind, protocol.AppsCommand{AppID: app.ID, ExpectedRevision: app.Revision, RefreshImages: true}))
	if current := appsRecord(t, master).Applications[0]; unoffered.Status != "failed" || !strings.Contains(unoffered.Error, "no newer image is offered") || !maps.Equal(current.Digests, app.Digests) || current.Revision != app.Revision {
		t.Fatalf("refresh without an offer = %+v, digests %v", unoffered, current.Digests)
	}
	appsImagesMu.Lock()
	appsImagesSeen = seen
	appsImagesMu.Unlock()
	// Updating pins the newer image offered and moves to the next revision, so the next deploy runs
	// exactly that image, even if the registry cannot be reached then.
	refresh := appsCommand("refresh", protocol.AppUpdateKind, protocol.AppsCommand{AppID: app.ID, ExpectedRevision: app.Revision, RefreshImages: true})
	if r := ExecuteApps(ctx, master, refresh); r.Status != "succeeded" {
		t.Fatal(r)
	}
	updated := appsRecord(t, master).Applications[0]
	if !maps.Equal(updated.Digests, map[string]string{"example/notes:1.2.3": "sha256:" + strings.Repeat("c", 64)}) || updated.Revision != app.Revision+1 || updated.DeployedRevision == updated.Revision {
		t.Fatalf("after refreshing images: digests %v, revision %d deployed %d", updated.Digests, updated.Revision, updated.DeployedRevision)
	}
	membership, _ := Membership(master)
	if s := appsReportFor(master, membership).Applications[0]; s.UpdateDigest != "" {
		t.Fatalf("still offered once the newer image was pinned: %+v", s)
	}
	// A retry of the same operation is not applied twice.
	if r := ExecuteApps(ctx, master, refresh); r.Status != "succeeded" || appsRecord(t, master).Applications[0].Revision != updated.Revision {
		t.Fatalf("retried refresh = %+v, revision %d", r, appsRecord(t, master).Applications[0].Revision)
	}
}

// A registry that does not answer offers nothing and says why; an application deployed again
// since the check is not offered what the check compared with its old pins.
func TestAppsNewerImageCheckFailureAndRedeploy(t *testing.T) {
	ctx := context.Background()
	master, _ := appsLab(t)
	registry := newFakeRegistry(t, map[string]string{})
	installPinnedNotes(t, master)
	report := checkImagesNow(t, master)
	if s := report.Applications[0]; s.UpdateDigest != "" {
		t.Fatalf("a registry error was offered as an update: %+v", s)
	}
	if !strings.Contains(report.ImagesError, "Could not check example/notes:1.2.3") || !strings.Contains(report.ImagesError, "no such host") {
		t.Fatalf("check error = %q", report.ImagesError)
	}
	// When the master's own engine cannot be reached, the line says so instead of naming its socket.
	socket := appsDockerSocket
	appsDockerSocket = filepath.Join(t.TempDir(), "missing.sock")
	if got := checkImagesNow(t, master).ImagesError; got != "The cluster master could not run the check; applications may be off on it." {
		t.Fatalf("check error without the engine = %q", got)
	}
	appsDockerSocket = socket

	registry.serve("example/notes:1.2.3", newerNotes)
	checkImagesNow(t, master)
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications[0].Digests = map[string]string{"example/notes:1.2.3": "sha256:" + strings.Repeat("d", 64)}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	membership, _ := Membership(master)
	if s := appsReportFor(master, membership).Applications[0]; s.UpdateDigest != "" {
		t.Fatalf("offered a check made against older pins: %+v", s)
	}
}

func TestAppsImageDigestRefusesWhatIsNotAReference(t *testing.T) {
	registry := newFakeRegistry(t, map[string]string{"example/notes:1.2.3": "not-a-digest"})
	for _, ref := range []string{"../../containers/json?all=1", "example/notes:1.2.3#x", "", "example/../notes:1"} {
		if _, err := appsImageDigest(context.Background(), ref, nil); err == nil {
			t.Errorf("%q was asked about", ref)
		}
	}
	if _, err := appsImageDigest(context.Background(), "example/notes:2026..11", nil); err != nil && strings.Contains(err.Error(), "is not an image reference") {
		t.Errorf("a tag holding two dots was not asked about: %v", err)
	}
	if _, err := appsImageDigest(context.Background(), "example/notes:1.2.3", nil); err == nil || !strings.Contains(err.Error(), "without an image digest") {
		t.Errorf("an answer without a digest = %v", err)
	}
	if registry.questions() != 2 {
		t.Errorf("asked Docker about %q", registry.asked)
	}
}

// Ignoring a newer catalogue package does not hide newer images for the version the application
// runs, and ignoring those images keeps the package skipped; a newer package that is not ignored
// wins.
func TestAppsIgnoredPackageAndImagesAreKeptApart(t *testing.T) {
	ctx := context.Background()
	master, _ := appsLab(t)
	registry := newFakeRegistry(t, map[string]string{"example/lidarr:latest": newerNotes})
	appsTestCatalogue(t, []appcatalogue.RawApp{{ID: "lidarr", Manifest: catalogueManifest("Lidarr", "")}}, nil, nil)
	settings := appsSettings("Lidarr")
	settings.Storage = []protocol.AppStorage{{Variable: "MEDIA", Target: protocol.AppStorageHost}}
	if r := ExecuteApps(ctx, master, appsCommand("install", protocol.AppInstallKind, protocol.AppsCommand{
		Source: protocol.AppSource{Kind: protocol.AppSourceCatalogue, CatalogueID: protocol.OfficialCatalogueID, AppID: "lidarr"}, Settings: settings})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications[0].Digests = map[string]string{"example/lidarr:latest": pinnedNotes}
		a.Applications[0].DeployedRevision = a.Applications[0].Revision
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	newer := appsTestCatalogue(t, []appcatalogue.RawApp{{ID: "lidarr", Manifest: catalogueManifest("Lidarr", "  publisher: Example\n")}}, nil, nil)[0]
	if s := checkImagesNow(t, master).Applications[0]; s.UpdateImages || s.UpdateDigest != newer.Digest {
		t.Fatalf("the newer package did not win over newer images: %+v", s)
	}
	ignore := func(op string, change func(*protocol.AppSettings)) protocol.Application {
		t.Helper()
		app := appsRecord(t, master).Applications[0]
		skip := app.Settings
		change(&skip)
		if r := ExecuteApps(ctx, master, appsCommand(op, protocol.AppUpdateKind, protocol.AppsCommand{AppID: app.ID, ExpectedRevision: app.Revision, Settings: &skip})); r.Status != "succeeded" {
			t.Fatal(r)
		}
		if app = appsRecord(t, master).Applications[0]; app.DeployedRevision != app.Revision {
			t.Fatalf("%s deployed again: revision %d deployed %d", op, app.Revision, app.DeployedRevision)
		}
		return app
	}
	ignore("skip-package", func(s *protocol.AppSettings) { s.IgnoredUpdate = newer.Digest })
	status := checkImagesNow(t, master).Applications[0]
	if !status.UpdateImages || len(status.UpdateDigest) != 64 || status.UpdateDigest == newer.Digest {
		t.Fatalf("skipping the package hid the newer images: %+v", status)
	}
	app := ignore("skip-images", func(s *protocol.AppSettings) { s.IgnoredImages = status.UpdateDigest })
	if app.Settings.IgnoredUpdate != newer.Digest || app.Settings.IgnoredImages != status.UpdateDigest {
		t.Fatalf("ignored %q and %q", app.Settings.IgnoredUpdate, app.Settings.IgnoredImages)
	}
	if s := checkImagesNow(t, master).Applications[0]; s.UpdateDigest != "" {
		t.Fatalf("offered after skipping both: %+v", s)
	}
	// An edit from a client that sends neither keeps both.
	if kept := appsKeepNetworkPolicy(protocol.AppSettings{Name: "Lidarr"}, app.Settings); kept.IgnoredUpdate != newer.Digest || kept.IgnoredImages != status.UpdateDigest {
		t.Fatalf("an older client's edit lost the skipped updates: %+v", kept)
	}
	// The next package the catalogue offers wins again.
	next := appsTestCatalogue(t, []appcatalogue.RawApp{{ID: "lidarr", Manifest: catalogueManifest("Lidarr", "  publisher: Example 2\n")}}, nil, nil)[0]
	if s := checkImagesNow(t, master).Applications[0]; s.UpdateImages || s.UpdateDigest != next.Digest {
		t.Fatalf("the next package was not offered: %+v", s)
	}
	if registry.questions() == 0 {
		t.Fatal("the registry was never asked")
	}
	if (protocol.AppSettings{Name: "Lidarr", Copies: 1, IgnoredImages: "newer"}).Valid() == nil {
		t.Fatal("an ignored image set that is not a key was accepted")
	}
}

// Check now asks the registry on the side: the catalogue answer does not wait for it, a check cut
// short keeps the last one's offers, and the registry is asked at most every ten minutes.
func TestAppsCheckNowRunsOnTheSide(t *testing.T) {
	ctx := context.Background()
	master, _ := appsLab(t)
	registry := newFakeRegistry(t, map[string]string{"example/notes:1.2.3": newerNotes})
	installPinnedNotes(t, master)
	oldClient, oldFetched := appsCatalogueClient, appsFetchedAt
	appsCatalogueClient, appsFetchedAt = &http.Client{Transport: &countingTransport{}}, map[string]time.Time{}
	t.Cleanup(func() { appsCatalogueClient, appsFetchedAt = oldClient, oldFetched })
	refresh := func() {
		t.Helper()
		q := protocol.AppsQuery{Refresh: true}
		start := time.Now()
		if r := ExecuteAppsRequest(ctx, master, protocol.ClusterRequest{RequestID: "check-now", ClusterID: "cluster-1", HostID: master.State.HostID, Action: protocol.AppsRequestCatalogue, Apps: &q}); r.Status != "succeeded" || r.Apps.Catalogue == nil {
			t.Fatalf("refresh = %+v", r)
		}
		if waited := time.Since(start); waited > 5*time.Second {
			t.Fatalf("the catalogue answer waited %v", waited)
		}
	}
	membership, _ := Membership(master)

	// The registry does not answer yet: the catalogue still does, and nothing is offered meanwhile.
	registry.mu.Lock()
	registry.hold = make(chan struct{})
	registry.mu.Unlock()
	refresh()
	if !appsImagesChecking.Load() || !appsImagesLast().At.IsZero() {
		t.Fatal("the check did not run on the side")
	}
	close(registry.hold)
	waitImagesChecked(t)
	status := appsReportFor(master, membership).Applications[0]
	if !status.UpdateImages {
		t.Fatalf("Check now found no newer image: %+v", status)
	}
	checked := appsImagesLast()

	// Within ten minutes another Check now does not ask the registry again.
	asked := registry.questions()
	refresh()
	waitImagesChecked(t)
	if registry.questions() != asked || appsImagesLast().At != checked.At {
		t.Fatalf("asked the registry again within the interval: %q", registry.asked)
	}

	// A check cut short keeps the last offer, and puts off the next check like any other.
	registry.mu.Lock()
	registry.hold = make(chan struct{})
	registry.mu.Unlock()
	defer close(registry.hold)
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	appsCheckImages(short, "cluster-1", appsRecord(t, master), 0)
	last := appsImagesLast()
	if registry.questions() == asked || !last.At.After(checked.At) || last.Error != "The last check did not finish in time." || appsReportFor(master, membership).Applications[0].UpdateDigest != status.UpdateDigest {
		t.Fatalf("a check cut short replaced the last offer or was not recorded: %+v", last)
	}
	asked = registry.questions()
	appsCheckImages(ctx, "cluster-1", appsRecord(t, master), appsImagesCheckNowEvery)
	if registry.questions() != asked {
		t.Fatalf("a check cut short did not put off the next: %q", registry.asked)
	}
	if appsImagesCheckNowEvery != 10*time.Minute {
		t.Fatalf("Check now asks every %v", appsImagesCheckNowEvery)
	}
}

// A service whose image the Compose file pins to a digest itself records nothing, so its tag is
// never checked; another service following the same tag keeps the digest Swarm resolved for it,
// whichever order Swarm lists them in.
func TestAppsImagePinnedByTheFileIsNotRecorded(t *testing.T) {
	ctx := context.Background()
	fileDigest, resolved := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	compose := strings.Replace(appsCompose, "image: example/notes:1.2.3", "image: example/notes:1.2.3@"+fileDigest, 1) +
		"  worker:\n    image: example/notes:1.2.3\n"
	for _, workerFirst := range []bool{false, true} {
		master, f := appsLab(t)
		appsDocker = func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
			switch {
			case len(args) > 2 && args[0] == "stack" && args[1] == "services":
				stack := args[len(args)-1]
				names := []string{stack + "_" + stack + "_web", stack + "_" + stack + "_worker"}
				if workerFirst {
					slices.Reverse(names)
				}
				return []byte(strings.Join(names, "\n") + "\n"), nil
			case len(args) > 3 && args[0] == "service" && args[1] == "inspect" && args[3] == appsServiceImageFormat:
				var out []string
				for _, name := range args[4:] {
					digest := resolved
					if strings.HasSuffix(name, "_web") {
						digest = fileDigest
					}
					out = append(out, `{"Name":"`+name+`","Image":"example/notes:1.2.3@`+digest+`"}`)
				}
				return []byte(strings.Join(out, "\n") + "\n"), nil
			}
			return f.docker(ctx, stdin, args...)
		}
		if r := ExecuteApps(ctx, master, appsCommand("install", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: compose, Settings: appsSettings("Notes")})); r.Status != "succeeded" {
			t.Fatal(r)
		}
		for range 3 {
			appsPass(ctx, master, f)
		}
		if app := appsRecord(t, master).Applications[0]; app.DeployedRevision != app.Revision || !maps.Equal(app.Digests, map[string]string{"example/notes:1.2.3": resolved}) {
			t.Fatalf("worker first %t: deployed revision %d of %d, digests %v", workerFirst, app.DeployedRevision, app.Revision, app.Digests)
		}
	}
}
