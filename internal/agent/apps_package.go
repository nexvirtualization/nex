// SPDX-License-Identifier: AGPL-3.0-only
package agent

// What the master does with packages: it fetches and validates the catalogue (internal/appcatalogue),
// reads Compose files (internal/apps), installs and updates applications, builds the install form
// and answers the Controller's applications round trips.

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/nexvirtualization/nex/internal/appcatalogue"
	"github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

var (
	appsCatalogueEvery = 5 * time.Minute
	// An operator's refresh downloads again only when the last fetch is older than this.
	appsCatalogueRefreshEvery = 30 * time.Second
	appsCatalogueClient       = &http.Client{Timeout: 2 * time.Minute}

	appsFetching  atomic.Bool
	appsFetchWork sync.WaitGroup
	appsStoreMu   sync.Mutex
	appsStoreOpen *appcatalogue.Store
	appsFetchSlot = make(chan struct{}, 1) // one fetch at a time; a waiting refresh then finds it recent
	appsFetchedAt = map[string]time.Time{} // per source, this process's last fetch; guarded by appsFetchSlot

	appsParseMu          sync.Mutex
	appsParseCache       = map[[32]byte]appsParsed{}
	appsParseLegacyCache = map[[32]byte]appsParsed{}
)

type appsParsed struct {
	pkg apps.Package
	err error
}

func appsStore(s *Store) (*appcatalogue.Store, error) {
	appsStoreMu.Lock()
	defer appsStoreMu.Unlock()
	if appsStoreOpen != nil {
		return appsStoreOpen, nil
	}
	store, err := appcatalogue.Open(filepath.Join(s.dir, "apps-catalogue"))
	if err == nil {
		appsStoreOpen = store
	}
	return store, err
}

// appsRefreshCatalogues fetches the official catalogue when due: never fetched by this process,
// or not for every. A failed fetch keeps the last validated copy.
func appsRefreshCatalogues(ctx context.Context, s *Store, every time.Duration) {
	store, err := appsStore(s)
	if err != nil {
		log.Printf("applications: catalogue store: %v", err)
		return
	}
	// A refresh stops waiting for another fetch when its deadline passes and answers with the copy it has.
	select {
	case appsFetchSlot <- struct{}{}:
	case <-ctx.Done():
		return
	}
	defer func() { <-appsFetchSlot }()
	for _, src := range (protocol.ClusterApps{}).Sources() {
		if time.Since(appsFetchedAt[src.ID]) >= every {
			appsFetchedAt[src.ID] = time.Now()
			store.Fetch(ctx, appsCatalogueClient, src)
		}
	}
}

// appsRefreshCataloguesSoon fetches due catalogues without holding up the pass: a slow
// catalogue host must not delay the applications themselves. RunApps waits for it before it
// returns, because it writes to the store.
func appsRefreshCataloguesSoon(ctx context.Context, s *Store) {
	if !appsFetching.CompareAndSwap(false, true) {
		return
	}
	appsFetchWork.Add(1)
	go func() {
		defer appsFetchWork.Done()
		defer appsFetching.Store(false)
		appsRefreshCatalogues(ctx, s, appsCatalogueEvery)
	}()
}

// appsOpenStore is the catalogue store once a pass opened it; nil before.
func appsOpenStore() *appcatalogue.Store {
	appsStoreMu.Lock()
	defer appsStoreMu.Unlock()
	return appsStoreOpen
}

func appsFetches(a protocol.ClusterApps) []protocol.CatalogueStatus {
	store := appsOpenStore()
	if store == nil {
		return nil
	}
	var out []protocol.CatalogueStatus
	for _, src := range a.Sources() {
		_, st := store.Apps(src.ID)
		st.ID, st.Name, st.Official = src.ID, src.Name, src.Official
		out = append(out, st)
	}
	return out
}

// appsParse reads a Compose file once per content.
func appsParse(compose string) (apps.Package, error) {
	key := sha256.Sum256([]byte(compose))
	appsParseMu.Lock()
	defer appsParseMu.Unlock()
	if p, ok := appsParseCache[key]; ok {
		return p.pkg, p.err
	}
	if len(appsParseCache) > 2048 {
		clear(appsParseCache)
	}
	pkg, err := apps.Parse(compose)
	appsParseCache[key] = appsParsed{pkg, err}
	return pkg, err
}

// appsParseExisting reads an already-stored Compose file, stripping legacy reserved network labels
// so previously installed, kept, or backed-up applications remain deployable and recoverable.
func appsParseExisting(compose string) (apps.Package, error) {
	key := sha256.Sum256([]byte(compose))
	appsParseMu.Lock()
	defer appsParseMu.Unlock()
	if p, ok := appsParseLegacyCache[key]; ok {
		return p.pkg, p.err
	}
	if len(appsParseLegacyCache) > 2048 {
		clear(appsParseLegacyCache)
	}
	pkg, err := apps.ParseExisting(compose)
	appsParseLegacyCache[key] = appsParsed{pkg, err}
	return pkg, err
}

// appsCataloguePackage finds a package in the validated official catalogue and checks the digest
// against the same snapshot that supplies the manifest.
func appsCataloguePackage(s *Store, catalogueID, appID, expectedDigest string) (appcatalogue.RawApp, apps.Package, error) {
	if catalogueID != protocol.OfficialCatalogueID {
		return appcatalogue.RawApp{}, apps.Package{}, errors.New("only the official catalogue is supported")
	}
	store, err := appsStore(s)
	if err != nil {
		return appcatalogue.RawApp{}, apps.Package{}, err
	}
	raw, ok := store.App(catalogueID, appID)
	if !ok {
		return raw, apps.Package{}, errors.New("the catalogue no longer offers this app")
	}
	if expectedDigest != "" && raw.Digest != expectedDigest {
		return raw, apps.Package{}, errors.New("the catalogue now offers a different version; reload and try again")
	}
	pkg, err := appsParse(raw.Manifest)
	if err == nil {
		err = pkg.ValidateCatalogue()
	}
	return raw, pkg, err
}

// appsFacts is what the master knows about the cluster for checking settings. exceptID leaves one
// application's own ports and addresses out, for editing it.
func appsFacts(s *Store, membership protocol.ClusterMembership, a protocol.ClusterApps, exceptID string) apps.ClusterFacts {
	facts := apps.ClusterFacts{StorageTargets: []protocol.AppStorageTarget{{ID: protocol.AppStorageHost, Name: "This host", Kind: "host"}}}
	// The cluster's shares are the master's own storage registrations, as for HA and migration.
	storage, _ := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	var shares []protocol.AppStorageTarget
	for _, st := range storage {
		if (st.Kind == protocol.StorageKindNFS || st.Kind == protocol.StorageKindSMB) && st.ClusterID == membership.ClusterID {
			shares = append(shares, protocol.AppStorageTarget{ID: st.ID, Name: st.Name, Kind: st.Kind})
		}
	}
	slices.SortFunc(shares, func(x, y protocol.AppStorageTarget) int { return strings.Compare(x.Name, y.Name) })
	facts.StorageTargets = append(facts.StorageTargets, shares...)
	var enabled []string
	for _, m := range membership.Members {
		if m.Status == "ejected" {
			continue
		}
		name := m.Hostname
		if name == "" {
			name = m.HostID
		}
		facts.Hosts = append(facts.Hosts, protocol.AppFormHost{ID: m.HostID, Name: name, Enabled: a.HostEnabled(m.HostID)})
		if a.HostEnabled(m.HostID) {
			enabled = append(enabled, m.HostID)
		}
	}
	// An old observation only reserves a port too long; it never frees one Swarm holds.
	seen := appsPrevious()
	if seen.ClusterID != membership.ClusterID {
		seen = appsObservation{}
	}
	facts.UsedPorts = appsPublished(a, enabled, exceptID, seen)
	facts.Networks, _ = appsLANNetworks(s, membership)
	appsUsedAddresses(facts.Networks, a, exceptID)
	facts.SwarmNetworks = slices.Clone(a.SwarmNetworks)
	return facts
}

// appsPortHosts are the hosts an application's host-mode ports may bind on, empty for any: a move
// in progress also holds its destination and the hosts it returns to should it fail.
func appsPortHosts(app protocol.Application) []string {
	hosts := app.Settings.HostIDs
	if !app.Moving() || len(hosts) == 0 {
		return hosts
	}
	if len(app.Move.HostIDs) == 0 {
		return nil
	}
	hosts = append(append(slices.Clone(hosts), app.Move.HostIDs...), app.Move.To)
	slices.Sort(hosts)
	return slices.Compact(hosts)
}

// appsDesiredPorts are the ports an application's recorded file asks for.
func appsDesiredPorts(app protocol.Application, a protocol.ClusterApps, enabled []string) []apps.UsedPort {
	rendered, err := apps.Render(apps.RenderInput{
		Compose:                   app.Compose,
		AppID:                     app.ID,
		Settings:                  app.Settings,
		Hosts:                     enabled,
		SwarmNetworks:             a.SwarmNetworks,
		AllowLegacyNetworkLabels:  true,
		AllowLegacyOverrideLabels: true,
	})
	if err != nil {
		return nil
	}
	ports, _ := apps.PublishedPorts(rendered, app.ID, app.Settings.Name, appsPortHosts(app))
	return ports
}

// appsPublished lists the ports the cluster's applications other than exceptID publish: those
// their files ask for and, from Core's last observation seen, those Swarm last confirmed it
// publishes, as after an update that failed. A removed application counts until seen confirms its
// stack gone.
func appsPublished(a protocol.ClusterApps, enabled []string, exceptID string, seen appsObservation) []apps.UsedPort {
	var out []apps.UsedPort
	all := slices.Clone(a.Applications)
	for _, removal := range a.Removals {
		if !seen.StacksRemoved[removal.Application.ID] {
			all = append(all, removal.Application)
		}
	}
	for _, app := range all {
		if app.ID == exceptID {
			continue
		}
		out = append(out, appsDesiredPorts(app, a, enabled)...)
		for _, p := range seen.Reserved[app.ID] {
			u := apps.UsedPort{Published: p.Published, Protocol: strings.ToLower(cmp.Or(p.Protocol, "tcp")), AppID: app.ID, AppName: app.Settings.Name, Ingress: p.Mode != "host"}
			if !u.Ingress {
				u.HostIDs = []string{p.HostID}
			}
			out = append(out, u)
		}
	}
	return out
}

// appsProbeHostOnline reports which enabled cluster hosts currently answer the master so
// automatic host-local storage pinning chooses an online host over an offline one.
func appsProbeHostOnline(ctx context.Context, s *Store, membership protocol.ClusterMembership, a protocol.ClusterApps) map[string]bool {
	online := map[string]bool{s.State.HostID: true}
	var members []protocol.ClusterMember
	for _, m := range membership.Members {
		if m.Status != "ejected" && m.HostID != s.State.HostID && a.HostEnabled(m.HostID) {
			members = append(members, m)
		}
	}
	if len(members) == 0 {
		return online
	}
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, m := range members {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if appsMemberReachable(probeCtx, s, m) {
				mu.Lock()
				online[m.HostID] = true
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return online
}

func appsEnabledHosts(facts apps.ClusterFacts) []string {
	var out []string
	for _, h := range facts.Hosts {
		if h.Enabled {
			out = append(out, h.ID)
		}
	}
	return out
}

// appsAdmit checks one application's file and settings on the cluster, renders it, and returns
// every problem in one plain sentence each. An application with storage on a host and no host
// chosen is kept on one host that Core chooses. recorded holds the answers already accepted for
// it (nil for a new install): only new or changed secrets must have their package's format.
func appsAdmit(pkg apps.Package, app *protocol.Application, facts apps.ClusterFacts, others []protocol.Application, recorded map[string]string) error {
	return appsAdmitWithLegacy(pkg, app, facts, others, recorded, false, false)
}

func appsAdmitExisting(pkg apps.Package, app *protocol.Application, facts apps.ClusterFacts, others []protocol.Application, recorded map[string]string, allowLegacyOverrides bool) error {
	return appsAdmitWithLegacy(pkg, app, facts, others, recorded, true, allowLegacyOverrides)
}

func appsAdmitWithLegacy(pkg apps.Package, app *protocol.Application, facts apps.ClusterFacts, others []protocol.Application, recorded map[string]string, allowLegacyCompose, allowLegacyOverrides bool) error {
	app.Settings = appsPinSettings(pkg, app.Settings, facts)
	var problems []string
	if err := app.Settings.Valid(); err != nil {
		problems = append(problems, err.Error())
	}
	problems = append(problems, apps.Check(pkg, app.Settings, facts)...)
	problems = append(problems, apps.SecretProblems(pkg, app.Settings.Answers, recorded)...)
	problems = append(problems, appsConnectionNameProblems(*app, others)...)
	problems = append(problems, appsSwarmAliasProblems(*app, pkg.PrimaryService, others, facts.SwarmNetworks)...)
	if len(problems) == 0 {
		rendered, err := apps.Render(apps.RenderInput{
			Compose:                   app.Compose,
			AppID:                     app.ID,
			Settings:                  app.Settings,
			Hosts:                     appsEnabledHosts(facts),
			Reach:                     apps.Reach(app.Settings, facts),
			SwarmNetworks:             facts.SwarmNetworks,
			AllowLegacyNetworkLabels:  allowLegacyCompose,
			AllowLegacyOverrideLabels: allowLegacyOverrides,
		})
		if err != nil {
			problems = append(problems, err.Error())
		} else {
			problems = append(problems, appsRenderedPortProblems(rendered, *app, facts, problems)...)
		}
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, " "))
	}
	return nil
}

// appsRenderedPortProblems catches published port conflicts, duplicates and start-first updates
// that cannot roll, including those introduced by Compose overrides (which apps.Check does not
// parse before rendering).
func appsRenderedPortProblems(rendered string, app protocol.Application, facts apps.ClusterFacts, existing []string) []string {
	var out []string
	addOnce := func(msg string) {
		if !slices.Contains(existing, msg) && !slices.Contains(out, msg) {
			out = append(out, msg)
		}
	}
	if problem := apps.RoomProblem(rendered, app.Settings, facts); problem != "" {
		addOnce(problem)
	}
	if err := apps.PortProblem(rendered); err != nil {
		return append(out, err.Error())
	}
	mine, err := apps.PublishedPorts(rendered, app.ID, app.Settings.Name, app.Settings.HostIDs)
	if err != nil {
		// An override can publish a port Docker would refuse; say so rather than save it.
		return append(out, err.Error())
	}
	if len(mine) == 0 {
		return out
	}
	for _, c := range apps.PortConflicts(mine, facts.UsedPorts) {
		addOnce(fmt.Sprintf("Port %d is already used by another application.", c.Published))
	}
	type portKey struct {
		port  int
		proto string
	}
	seen := map[portKey]bool{}
	for _, u := range mine {
		key := portKey{u.Published, u.Protocol}
		if seen[key] {
			addOnce(fmt.Sprintf("Port %d is used twice.", u.Published))
		}
		seen[key] = true
	}
	if problem := apps.HostPortProblem(rendered, app.Settings, facts); problem != "" {
		addOnce(problem)
	}
	return out
}

func appsConnectionNameProblems(app protocol.Application, others []protocol.Application) []string {
	var problems []string
	sameName := slices.ContainsFunc(others, func(o protocol.Application) bool {
		return o.ID != app.ID && strings.EqualFold(o.Settings.Name, app.Settings.Name)
	})
	if sameName {
		problems = append(problems, "Another application already has this name.")
	}
	connectionName := protocol.AppDNSName(app.Settings.Name)
	if !sameName && appsConnectionNameHeld(connectionName, app.ID, others) {
		problems = append(problems, "Another application's name has the same connection name "+connectionName+".")
	}
	// An extra host name would hide that application from this one, either way round.
	for _, h := range app.Settings.Advanced.ExtraHosts {
		if appsConnectionNameHeld(strings.ToLower(h.Name), app.ID, others) {
			problems = append(problems, "Extra host name "+h.Name+" is another application's name; applications already find each other by name.")
		}
	}
	if slices.ContainsFunc(others, func(o protocol.Application) bool {
		return o.ID != app.ID && slices.ContainsFunc(o.Settings.Advanced.ExtraHosts, func(h protocol.AppExtraHost) bool { return strings.EqualFold(h.Name, connectionName) })
	}) {
		problems = append(problems, "Another application has "+connectionName+" as an extra host name; choose another name.")
	}
	return problems
}

func appsConnectionNameHeld(name, appID string, others []protocol.Application) bool {
	return slices.ContainsFunc(others, func(o protocol.Application) bool {
		return o.ID != appID && (protocol.AppDNSName(o.Settings.Name) == name || o.PreviousDNSName == name)
	})
}

func appsConnectionPeers(a protocol.ClusterApps) []protocol.Application {
	peers := slices.Clone(a.Applications)
	for _, removal := range a.Removals {
		peers = append(peers, removal.Application)
	}
	return peers
}

const appsRenamePending = "the previous connection name is still being changed in Swarm; try again when the rename has finished"

// appsStackTaken reports whether an installed, removing or kept application has the stack that
// application id would run as. The stack and its volumes are named from the ID's first digits, so
// those must be unique, not only the ID. ownKept allows the kept record of exactly this ID.
func appsStackTaken(a protocol.ClusterApps, id string, ownKept bool) bool {
	stack := protocol.Application{ID: id}.StackName()
	same := func(app protocol.Application) bool { return app.StackName() == stack }
	return slices.ContainsFunc(a.Applications, same) || slices.ContainsFunc(a.Removals, func(r protocol.AppRemoval) bool { return same(r.Application) }) ||
		slices.ContainsFunc(a.Kept, func(k protocol.AppKept) bool { return same(k.Application) && !(ownKept && k.Application.ID == id) })
}

func appsInstall(ctx context.Context, s *Store, a *protocol.ClusterApps, v protocol.AppsCommand) error {
	if len(a.Applications) >= protocol.AppMaxApplications {
		return fmt.Errorf("a cluster runs at most %d applications", protocol.AppMaxApplications)
	}
	membership, err := Membership(s)
	if err != nil {
		return err
	}
	// A proposed ID lets the task name its application from the start.
	id := cmp.Or(v.AppID, newUUID())
	if appsStackTaken(*a, id, false) {
		return errors.New("another application, or a removed one whose data was kept, already has this ID")
	}
	source, compose := v.Source, v.Compose
	var pkg apps.Package
	if source.Kind == protocol.AppSourceCatalogue {
		var raw appcatalogue.RawApp
		if raw, pkg, err = appsCataloguePackage(s, source.CatalogueID, source.AppID, v.CatalogueDigest); err != nil {
			return err
		}
		compose = raw.Manifest
		source.Digest, source.Version = raw.Digest, pkg.Version
	} else if pkg, err = appsParse(compose); err != nil {
		return err
	}
	if !pkg.RunsOn(runtime.GOARCH) {
		return errors.New(appsArchitectureProblem(pkg))
	}
	now := time.Now().UTC()
	app := protocol.Application{ID: id, Source: source, Compose: compose, Settings: appsInstallDefaults(*v.Settings, a.SwarmNetworks), Logo: v.Logo, LogoType: v.LogoType,
		Desired: protocol.AppRunning, Revision: 1, CreatedAt: now, UpdatedAt: now}
	if app.Folder, err = appsFreeFolder(s, app, protocol.StorageFolder(app.Settings.Name, id)); err != nil {
		return err
	}
	if problem := appsMainLANProblem(app.Settings, protocol.AppSettings{}); problem != "" {
		return errors.New(problem)
	}
	facts := appsFacts(s, membership, *a, "")
	if len(app.Settings.HostIDs) == 0 {
		facts.Online = appsProbeHostOnline(ctx, s, membership, *a)
	}
	if err = appsAdmit(pkg, &app, facts, appsConnectionPeers(*a), nil); err != nil {
		return err
	}
	a.Applications = append(a.Applications, app)
	return nil
}

func appsUpdate(ctx context.Context, s *Store, a *protocol.ClusterApps, v protocol.AppsCommand) error {
	membership, err := Membership(s)
	if err != nil {
		return err
	}
	ignoreOnly := false
	err = appsEdit(a, v.AppID, func(app *protocol.Application) error {
		currentDNSName := protocol.AppDNSName(app.Settings.Name)
		if app.Revision != v.ExpectedRevision {
			return errors.New("the application changed since you loaded it; reload and try again")
		}
		if v.RefreshImages {
			digests := appsOfferedDigests(v.ClusterID, *app)
			if digests == nil {
				return errors.New("no newer image is offered for this application now; reload and try again")
			}
			app.Digests = digests
		}
		if v.CatalogueDigest != "" {
			if app.Source.Kind != protocol.AppSourceCatalogue {
				return errors.New("a custom application has no catalogue version to update to")
			}
			raw, pkg, err := appsCataloguePackage(s, app.Source.CatalogueID, app.Source.AppID, v.CatalogueDigest)
			if err != nil {
				return err
			}
			if !pkg.RunsOn(runtime.GOARCH) {
				return errors.New(appsArchitectureProblem(pkg))
			}
			// The new version's images are resolved afresh, even under the same tags.
			app.Compose, app.Source.Digest, app.Source.Version, app.Digests = raw.Manifest, raw.Digest, pkg.Version, nil
		}
		previous := app.Settings
		if v.Settings != nil {
			// A client that leaves out network policy, custom Swarm networks or the runtime settings keeps them.
			settings := appsKeepSwarmNetworks(v.SwarmNetworksSet, v.Settings.PrimaryNetwork, appsKeepNetworkPolicy(*v.Settings, app.Settings), app.Settings)
			if pkg, err := appsParseExisting(app.Compose); err == nil {
				app.Settings = appsKeepPasswords(pkg, app.Settings.Answers, settings)
			} else {
				app.Settings = settings
			}
		}
		if v.Logo != nil {
			if app.Source.Kind != protocol.AppSourceCustom {
				return errors.New("a catalogue application uses the catalogue's logo")
			}
			app.Logo, app.LogoType = v.Logo, v.LogoType
		}
		pkg, err := appsParseExisting(app.Compose)
		if err != nil {
			return err
		}
		if !pkg.Scalable {
			app.Settings.Copies = 1
		}
		newDNSName := protocol.AppDNSName(app.Settings.Name)
		if app.PreviousDNSName != "" && newDNSName != currentDNSName {
			return errors.New(appsRenamePending)
		}
		if app.PreviousDNSName == "" && newDNSName != currentDNSName {
			app.PreviousDNSName = currentDNSName
		}
		if released := releasedAppSwarmAttachments(previous.SwarmNetworks, app.Settings.SwarmNetworks, pkg.PrimaryService); len(released) > 0 {
			app.PreviousSwarmNetworks = mergeAppSwarmAttachments(app.PreviousSwarmNetworks, released, pkg.PrimaryService)
		}
		// A lease belongs to an automatic attachment; one changed or detached gives it up.
		app.Leases = slices.DeleteFunc(app.Leases, func(l protocol.AppLease) bool {
			return !slices.ContainsFunc(app.Settings.Networks, func(n protocol.AppNetwork) bool {
				return n.NetworkID == l.NetworkID && n.Mode == protocol.AppNetworkDHCP
			})
		})
		if problem := appsMainLANProblem(app.Settings, previous); problem != "" {
			return errors.New(problem)
		}
		facts := appsFacts(s, membership, *a, app.ID)
		if len(app.Settings.HostIDs) == 0 {
			facts.Online = appsProbeHostOnline(ctx, s, membership, *a)
		}
		if err := appsAdmitExisting(pkg, app, facts, appsConnectionPeers(*a), previous.Answers, app.Settings.Overrides == previous.Overrides); err != nil {
			return err
		}
		unchanged := previous
		unchanged.IgnoredUpdate, unchanged.IgnoredImages = app.Settings.IgnoredUpdate, app.Settings.IgnoredImages
		ignoreOnly = v.CatalogueDigest == "" && !v.RefreshImages && v.Logo == nil && app.DeployedRevision == app.Revision && sameAppsJSON(unchanged, app.Settings)
		return nil
	})
	if err == nil && ignoreOnly {
		// Skipping a version changes nothing Swarm runs, so the application is not deployed again.
		i := slices.IndexFunc(a.Applications, func(x protocol.Application) bool { return x.ID == v.AppID })
		a.Applications[i].DeployedRevision = a.Applications[i].Revision
	}
	return err
}

// appsRender renders an application for deployment, in the hosts and attachment networks in,
// and pins each image to the digest Swarm resolved when it was last deployed, so a tag that moves
// upstream changes nothing until the operator updates.
func appsRender(app protocol.Application, in apps.RenderInput) (string, error) {
	in.Compose, in.AppID, in.Settings = app.Compose, app.ID, app.Settings
	in.AllowLegacyNetworkLabels, in.AllowLegacyOverrideLabels = true, true
	rendered, err := apps.Render(in)
	if err != nil || len(app.Digests) == 0 {
		return rendered, err
	}
	var root yaml.Node
	if err = yaml.Unmarshal([]byte(rendered), &root); err != nil || len(root.Content) == 0 {
		return "", errors.New("could not read the rendered file")
	}
	doc := root.Content[0]
	for i := 0; i+1 < len(doc.Content); i += 2 {
		if doc.Content[i].Value != "services" {
			continue
		}
		services := doc.Content[i+1]
		for j := 1; j < len(services.Content); j += 2 {
			svc := services.Content[j]
			for k := 0; k+1 < len(svc.Content); k += 2 {
				if image := svc.Content[k+1]; svc.Content[k].Value == "image" && !strings.Contains(image.Value, "@") {
					if d, ok := appsImagePin(app.Digests, image.Value); ok {
						image.Value += "@" + d
					}
				}
			}
		}
	}
	out, err := yaml.Marshal(&root)
	return string(out), err
}

// appsImagePin is the digest recorded for an image as the file names it. Swarm records the reference
// in Docker's short form: a Docker Hub image without docker.io/ and library/, and an image without a
// tag under :latest, or as written once it carries a digest, so :latest and no tag find each other.
func appsImagePin(digests map[string]string, image string) (string, bool) {
	short := image
	if appsImageRegistry(image) == "docker.io" {
		short = strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(image, "index.docker.io/"), "docker.io/"), "library/")
	}
	refs := []string{image, short}
	if name := short[strings.LastIndex(short, "/")+1:]; !strings.Contains(name, ":") {
		refs = append(refs, short+":latest")
	} else if bare, ok := strings.CutSuffix(short, ":latest"); ok {
		refs = append(refs, bare)
	}
	for _, ref := range refs {
		if d, ok := digests[ref]; ok {
			return d, true
		}
	}
	return "", false
}

// appsFilePinnedServices are the services of a rendered file whose image it pins to a digest itself.
func appsFilePinnedServices(rendered string) map[string]bool {
	var file struct {
		Services map[string]struct {
			Image string `yaml:"image"`
		} `yaml:"services"`
	}
	pinned := map[string]bool{}
	if yaml.Unmarshal([]byte(rendered), &file) == nil {
		for name, svc := range file.Services {
			pinned[name] = strings.Contains(svc.Image, "@")
		}
	}
	return pinned
}

// appsRedacted is an application as the master reports it: password answers are never sent.
func appsRedacted(app protocol.Application) protocol.Application {
	pkg, err := appsParseExisting(app.Compose)
	if len(app.Settings.Answers) == 0 {
		return app
	}
	answers := map[string]string{}
	for k, v := range app.Settings.Answers {
		answers[k] = v
		if err != nil || slices.ContainsFunc(pkg.Fields, func(f protocol.AppField) bool { return f.Variable == k && f.Kind == protocol.AppFieldPassword }) {
			answers[k] = ""
		}
	}
	app.Settings.Answers = answers
	return app
}

func appsFailover(app protocol.Application, facts apps.ClusterFacts) string {
	pkg, err := appsParseExisting(app.Compose)
	if err != nil {
		return ""
	}
	return apps.Failover(pkg, app.Settings, facts)
}

// appsUpdateFor reports the update Core offers, other than those the operator chose to skip: a
// newer package version in the catalogue, or else newer images under the same tags (images) for
// the version it runs.
func appsUpdateFor(clusterID string, app protocol.Application) (digest, version string, images bool) {
	if store := appsOpenStore(); store != nil && app.Source.Kind == protocol.AppSourceCatalogue && app.Source.CatalogueID == protocol.OfficialCatalogueID {
		raw, ok := store.App(app.Source.CatalogueID, app.Source.AppID)
		// A package whose file is unchanged, with only a new logo or screenshots, runs the same.
		if ok && raw.Digest != app.Source.Digest && raw.Manifest != app.Compose && raw.Digest != app.Settings.IgnoredUpdate {
			if pkg, err := appsParse(raw.Manifest); err == nil && pkg.ValidateCatalogue() == nil && pkg.RunsOn(runtime.GOARCH) {
				return raw.Digest, pkg.Version, false
			}
		}
	}
	if key := appsNewerImagesFor(clusterID, app); key != "" && key != app.Settings.IgnoredImages {
		return key, "", true
	}
	return "", "", false
}

// ExecuteAppsRequest answers one applications round trip on the master.
func ExecuteAppsRequest(ctx context.Context, s *Store, request protocol.ClusterRequest) protocol.ClusterResult {
	result := protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "failed", ObservedAt: time.Now().UTC()}
	if err := request.Valid(); err != nil || request.Apps == nil {
		result.Error = "invalid applications request"
		return result
	}
	membership, a, err := clusterApps(s)
	if err == nil && (membership.ClusterID != request.ClusterID || membership.MasterHostID != s.State.HostID) {
		err = errors.New("only the cluster master answers for its applications")
	}
	var answer protocol.AppsAnswer
	if err == nil {
		q := *request.Apps
		switch request.Action {
		case protocol.AppsRequestCatalogue:
			if q.Refresh {
				// A client that leaves must not record a cancelled download as the failed fetch, but
				// the download still ends before the Controller stops waiting for this answer. The
				// registry is asked about newer images on the side; the answer does not wait for it.
				appsCheckImagesSoon(membership.ClusterID, a, appsImagesCheckNowEvery)
				refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
				appsRefreshCatalogues(refreshCtx, s, appsCatalogueRefreshEvery)
				cancel()
			}
			answer.Catalogue = appsCatalogueAnswer(s, a)
		case protocol.AppsRequestDescribe:
			answer.Form, err = appsDescribe(ctx, s, membership, a, q)
		case protocol.AppsRequestAsset:
			answer.Asset, answer.AssetType, err = appsAsset(ctx, s, a, q)
		case protocol.AppsRequestFiles:
			answer.Files, err = appsFiles(ctx, s, membership, a, q)
		case protocol.AppsRequestLogs:
			answer.Logs, err = appsLogs(ctx, s, a, q)
		case protocol.AppsRequestBackupFolders:
			answer.BackupFolders, err = appsBackupFolders(ctx, s, a, q.ApplicationID)
		case protocol.AppsRequestBackupPoint:
			answer.BackupPoint, err = appsBackupPoint(ctx, s, membership, a, q)
		}
	}
	if err != nil {
		result.Error = err.Error()
		return result
	}
	result.Status, result.Apps = "succeeded", &answer
	return result
}

func appsCatalogueAnswer(s *Store, a protocol.ClusterApps) *protocol.AppsCatalogue {
	sources := appsFetches(a)
	for i := range sources {
		if sources[i].Official && sources[i].IssuesURL == "" {
			sources[i].IssuesURL = protocol.OfficialCatalogueIssuesURL
		}
	}
	out := &protocol.AppsCatalogue{Sources: sources, Entries: []protocol.CatalogueEntry{}}
	store, err := appsStore(s)
	if err != nil {
		return out
	}
	for _, src := range a.Sources() {
		raws, _ := store.Apps(src.ID)
		pkgs := map[string]apps.Package{}
		for _, raw := range raws {
			pkg, err := appsParse(raw.Manifest)
			if err == nil {
				err = pkg.ValidateCatalogue()
			}
			if err != nil {
				continue
			}
			pkgs[raw.ID] = pkg
			entry := protocol.CatalogueEntry{CatalogueID: src.ID, AppID: raw.ID, Name: pkg.Name, Summary: pkg.Summary, Description: pkg.Description,
				Category: pkg.Category, Version: pkg.Version, Website: appsWebAddress(pkg.Website), SourceURL: appsWebAddress(pkg.Source), License: pkg.License, Scalable: pkg.Scalable,
				Tested: raw.Tested, Tags: pkg.Tags, Logo: raw.Logo, LogoType: raw.LogoType, Digest: raw.Digest,
				Publisher: pkg.Publisher, DocsURL: appsWebAddress(pkg.Docs), ReleaseNotesURL: appsWebAddress(pkg.ReleaseNotes), Web: pkg.Web, Scale: pkg.Scale,
				Ports: pkg.Ports, Architectures: pkg.Architectures, MemoryMiB: pkg.MemoryMiB, WorksWith: pkg.WorksWith,
				PostInstall: pkg.PostInstall, FirstSignIn: pkg.FirstSignIn, AddedAt: raw.Added, UpdatedAt: raw.Updated}
			if !pkg.RunsOn(runtime.GOARCH) {
				entry.Incompatible = appsArchitectureProblem(pkg)
			}
			for _, shot := range raw.Screenshots {
				entry.Screenshots = append(entry.Screenshots, shot.Path)
			}
			out.Entries = append(out.Entries, entry)
		}
		// Links, the shelf and the sets name only apps this answer lists.
		for i := range out.Entries {
			out.Entries[i].WorksWith = slices.DeleteFunc(slices.Clone(out.Entries[i].WorksWith), func(id string) bool { _, ok := pkgs[id]; return !ok })
		}
		shelf, sets := store.Curation(src.ID)
		if shelf != nil {
			ids := slices.DeleteFunc(slices.Clone(shelf.Apps), func(id string) bool { _, ok := pkgs[id]; return !ok })
			if len(ids) > 0 {
				out.Shelf = &protocol.CatalogueShelf{CatalogueID: src.ID, Title: shelf.Title, AppIDs: ids}
			}
		}
		for _, set := range sets {
			if entry, ok := appsCatalogueSet(src.ID, set, pkgs); ok {
				out.Sets = append(out.Sets, entry)
			}
		}
	}
	return out
}

// appsCatalogueSet is a catalogue set as the answer lists it: only while every app of it is listed
// and every shared folder is one of each app's storage questions.
func appsCatalogueSet(catalogueID string, set appcatalogue.Set, pkgs map[string]apps.Package) (protocol.CatalogueSet, bool) {
	out := protocol.CatalogueSet{CatalogueID: catalogueID, ID: set.ID, Name: set.Name, Summary: set.Summary, AppIDs: set.Apps}
	for _, id := range set.Apps {
		if _, ok := pkgs[id]; !ok {
			return out, false
		}
	}
	for _, f := range set.Folders {
		for id, variable := range f.Apps {
			if !slices.ContainsFunc(pkgs[id].Fields, func(field protocol.AppField) bool {
				return field.Variable == variable && field.Kind == protocol.AppFieldStorage
			}) {
				return out, false
			}
		}
		out.Folders = append(out.Folders, protocol.CatalogueSetFolder{ID: f.ID, Label: f.Label, Apps: f.Apps})
	}
	return out, true
}

// appsArchitectureProblem says a package's images do not run on this cluster's hosts, which all
// run Nex Core built for the master's architecture.
func appsArchitectureProblem(pkg apps.Package) string {
	return fmt.Sprintf("%s does not run on this cluster's hosts: its images are for %s, and the hosts are %s.",
		cmp.Or(pkg.Name, "This application"), strings.Join(pkg.Architectures, ", "), runtime.GOARCH)
}

// appsMemoryWarning says when a package needs more memory than any application host lets
// applications use, three quarters of its memory (nex-apps.slice), as the last pass saw it. It is
// empty when the package fits or Core cannot tell.
func appsMemoryWarning(pkg apps.Package, facts apps.ClusterFacts) string {
	if pkg.MemoryMiB == 0 {
		return ""
	}
	seen := appsPrevious()
	var most int64
	for _, h := range appsEnabledHosts(facts) {
		most = max(most, seen.Memory[h])
	}
	allowed := most / 4 * 3 >> 20
	if most == 0 || int64(pkg.MemoryMiB) <= allowed {
		return ""
	}
	return fmt.Sprintf("%s needs about %d MiB of memory, more than any host lets applications use (at most %d MiB).", cmp.Or(pkg.Name, "This application"), pkg.MemoryMiB, allowed)
}

// appsWebAddress keeps a package's link only when it is an http or https address; anything else
// from a catalogue could run as script where the link is shown.
func appsWebAddress(link string) string {
	u, err := url.Parse(link)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	return link
}

// appsDescribe builds the install or edit form and, given settings, checks and renders them.
func appsDescribe(ctx context.Context, s *Store, membership protocol.ClusterMembership, a protocol.ClusterApps, q protocol.AppsQuery) (*protocol.AppForm, error) {
	app := protocol.Application{ID: "00000000-0000-4000-8000-000000000000", Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: q.Compose}
	var pkg apps.Package
	var err error
	form := &protocol.AppForm{}
	switch {
	case q.ApplicationID != "":
		installed, ok := a.Application(q.ApplicationID)
		if !ok {
			// Show the settings a reinstall would use for an application with retained data.
			i := slices.IndexFunc(a.Kept, func(k protocol.AppKept) bool { return k.Application.ID == q.ApplicationID })
			if i < 0 {
				return nil, errors.New("no such application")
			}
			installed = a.Kept[i].Application
		}
		app = installed
		current := appsRedacted(installed).Settings
		// An application recorded without a choice shows the one Core applies to it.
		if current.PublishPorts == nil {
			publish := apps.PublishesPorts(current, a.SwarmNetworks)
			current.PublishPorts = &publish
		}
		form.Current = &current
		if !ok && app.Source.Kind == protocol.AppSourceCatalogue {
			var raw appcatalogue.RawApp
			raw, pkg, err = appsCataloguePackage(s, app.Source.CatalogueID, app.Source.AppID, "")
			app.Compose = raw.Manifest
		} else {
			pkg, err = appsParseExisting(app.Compose)
		}
	case q.CatalogueID != "":
		var raw appcatalogue.RawApp
		raw, pkg, err = appsCataloguePackage(s, q.CatalogueID, q.AppID, q.CatalogueDigest)
		app.Compose = raw.Manifest
	default:
		pkg, err = appsParse(q.Compose)
	}
	if err != nil {
		return nil, err
	}
	facts := appsFacts(s, membership, a, app.ID)
	if q.Settings != nil && len(q.Settings.HostIDs) == 0 {
		facts.Online = appsProbeHostOnline(ctx, s, membership, a)
	}
	form.Name, form.Summary, form.Scalable, form.Services, form.Fields = pkg.Name, pkg.Summary, pkg.Scalable, pkg.Services, pkg.Fields
	form.PrimaryService = pkg.PrimaryService
	form.Version, form.Web, form.PostInstall, form.FirstSignIn, form.Runs = pkg.Version, pkg.Web, pkg.PostInstall, pkg.FirstSignIn, pkg.Runs
	form.ScaleServices = pkg.Scale
	if !pkg.RunsOn(runtime.GOARCH) {
		form.Blockers = append(form.Blockers, appsArchitectureProblem(pkg))
	}
	if warning := appsMemoryWarning(pkg, facts); warning != "" {
		form.Warnings = append(form.Warnings, warning)
	}
	form.StorageTargets, form.Hosts = facts.StorageTargets, facts.Hosts
	for _, port := range facts.UsedPorts {
		form.UsedPorts = append(form.UsedPorts, port.Published)
	}
	slices.Sort(form.UsedPorts)
	form.UsedPorts = slices.Compact(form.UsedPorts)
	for _, n := range facts.Networks {
		if n.ID != protocol.AppMainLAN || form.Current != nil && appsOnMainLAN(*form.Current) {
			form.Networks = append(form.Networks, n.AppFormNetwork)
		}
	}
	form.SwarmNetworks = slices.Clone(facts.SwarmNetworks)
	if len(appsEnabledHosts(facts)) == 0 {
		form.Blockers = append(form.Blockers, "No host in this cluster runs applications; turn a host on under Applications in the site settings.")
	}
	if q.Settings != nil {
		currentDNSName := protocol.AppDNSName(app.Settings.Name)
		settings := *q.Settings
		if q.ApplicationID != "" {
			settings = appsKeepPasswords(pkg, app.Settings.Answers, appsKeepSwarmNetworks(q.SwarmNetworksSet, q.Settings.PrimaryNetwork, appsKeepNetworkPolicy(settings, app.Settings), app.Settings))
		} else {
			settings = appsInstallDefaults(settings, facts.SwarmNetworks)
		}
		settings = appsPinSettings(pkg, settings, facts)
		previous := app.Settings
		app.Settings = settings
		form.Problems = apps.Check(pkg, settings, facts)
		if err := settings.Valid(); err != nil {
			form.Problems = append(form.Problems, err.Error())
		}
		var recorded map[string]string
		if q.ApplicationID != "" {
			recorded = previous.Answers
		}
		form.Problems = append(form.Problems, apps.SecretProblems(pkg, settings.Answers, recorded)...)
		if problem := appsMainLANProblem(settings, previous); problem != "" {
			form.Problems = append(form.Problems, problem)
		}
		if q.ApplicationID != "" && app.PreviousDNSName != "" && protocol.AppDNSName(settings.Name) != currentDNSName {
			form.Problems = append(form.Problems, appsRenamePending)
		}
		form.Problems = append(form.Problems, appsConnectionNameProblems(app, appsConnectionPeers(a))...)
		form.Problems = append(form.Problems, appsSwarmAliasProblems(app, pkg.PrimaryService, appsConnectionPeers(a), facts.SwarmNetworks)...)
		form.Failover = apps.Failover(pkg, settings, facts)
		form.CopiesBlockers = apps.CopiesBlockers(pkg, settings, facts)
		rendered, err := apps.RenderPreview(apps.RenderInput{
			Compose:                   app.Compose,
			AppID:                     app.ID,
			Settings:                  settings,
			Hosts:                     appsEnabledHosts(facts),
			Reach:                     apps.Reach(settings, facts),
			SwarmNetworks:             facts.SwarmNetworks,
			AllowLegacyNetworkLabels:  q.ApplicationID != "",
			AllowLegacyOverrideLabels: q.ApplicationID != "" && settings.Overrides == previous.Overrides,
		})
		if err == nil {
			mine, _ := apps.PublishedPorts(rendered, app.ID, settings.Name, settings.HostIDs)
			form.PortConflicts = apps.PortConflicts(mine, facts.UsedPorts)
			form.Problems = append(form.Problems, appsRenderedPortProblems(rendered, app, facts, form.Problems)...)
			if pkg.Web != nil {
				form.Addresses = apps.WebAddresses(*pkg.Web, app.ID, rendered, settings, facts, appsStaticAddresses(settings, pkg.Web.Service))
			}
		}
		if len(form.Problems) == 0 {
			if err != nil {
				form.Problems = append(form.Problems, err.Error())
			}
			form.Rendered = rendered
		}
	}
	return form, nil
}

// appsStaticAddresses are the fixed addresses settings give a service on its network attachments.
func appsStaticAddresses(settings protocol.AppSettings, service string) []string {
	var out []string
	for _, n := range settings.Networks {
		if n.Service == service && n.Mode == protocol.AppNetworkStatic {
			out = append(out, n.Address)
		}
	}
	return out
}

// appsKeepPasswords fills the passwords an edit left blank from the recorded answers: reports
// never carry passwords, so an edit sends them back blank.
func appsKeepPasswords(pkg apps.Package, recorded map[string]string, settings protocol.AppSettings) protocol.AppSettings {
	answers := map[string]string{}
	for k, v := range settings.Answers {
		answers[k] = v
	}
	for _, f := range pkg.Fields {
		if f.Kind == protocol.AppFieldPassword && answers[f.Variable] == "" && recorded[f.Variable] != "" {
			answers[f.Variable] = recorded[f.Variable]
		}
	}
	settings.Answers = answers
	return settings
}

func appsAsset(ctx context.Context, s *Store, a protocol.ClusterApps, q protocol.AppsQuery) ([]byte, string, error) {
	i := slices.IndexFunc(a.Sources(), func(c protocol.CatalogueSource) bool { return c.ID == q.CatalogueID })
	if i < 0 {
		return nil, "", errors.New("only the official catalogue is supported")
	}
	store, err := appsStore(s)
	if err != nil {
		return nil, "", err
	}
	return store.Screenshot(ctx, appsCatalogueClient, a.Sources()[i], q.AppID, q.Path)
}

func appsLogs(ctx context.Context, s *Store, a protocol.ClusterApps, q protocol.AppsQuery) (string, error) {
	app, ok := a.Application(q.ApplicationID)
	if !ok {
		return "", errors.New("no such application")
	}
	seen := appsPrevious()
	if !seen.Orchestration {
		return "", errors.New("logs are not available while the applications control is not")
	}
	services, err := appsLogServices(ctx, app.ID, q.Service)
	if err != nil {
		return "", err
	}
	if len(services) == 0 {
		return "", nil
	}
	lines := max(q.Lines/len(services), 1)
	// Up to 32 results share a 16 MiB Controller report. Budget encoded bytes
	// so log results leave space for the rest of the report, even with escaping.
	const truncatedLine = "\nLog output truncated.\n"
	remaining := 256<<10 - len(truncatedLine) - 4
	truncated := errors.New("log snapshot limit reached")
	var b strings.Builder
	appendLine := func(line []byte) error {
		encoded, _ := json.Marshal(string(line))
		if len(encoded)-2 > remaining {
			return truncated
		}
		remaining -= len(encoded) - 2
		b.Write(line)
		return nil
	}
	for _, svc := range services {
		err := appsFollowService(ctx, appsLogArgs(svc, lines, q.Since, false), appendLine)
		if err != nil && err != truncated {
			err = appendLine(fmt.Appendf(nil, "%s: %v\n", svc, err))
		}
		if err == truncated {
			b.WriteString(truncatedLine)
			break
		}
	}
	return b.String(), nil
}

// appsPinSettings pins host-local storage to one host when no host was chosen.
func appsPinSettings(pkg apps.Package, settings protocol.AppSettings, facts apps.ClusterFacts) protocol.AppSettings {
	return apps.PinHostStorage(pkg, settings, facts)
}

// appsInstallDefaults fills defaults for a new application install. A chosen primary network
// records the publish choice apps.PublishesPorts makes for it; a client that omits both
// PrimaryNetwork and PublishPorts leaves PublishPorts nil (published).
func appsInstallDefaults(settings protocol.AppSettings, swarmNetworks []protocol.AppSwarmNetwork) protocol.AppSettings {
	if settings.Redundancy == nil {
		settings.Redundancy = &protocol.AppRedundancy{}
	}
	if settings.PublishPorts == nil && settings.PrimaryNetwork != "" {
		publish := apps.PublishesPorts(settings, swarmNetworks)
		settings.PublishPorts = &publish
	}
	return settings
}

// appsKeepNetworkPolicy keeps the settings a client leaves out: network policy, the
// redundancy settings and the skipped updates. A skipped update stops mattering once a newer one
// is offered, so it is never cleared.
func appsKeepNetworkPolicy(settings, previous protocol.AppSettings) protocol.AppSettings {
	if settings.Redundancy == nil {
		settings.Redundancy = previous.Redundancy
	}
	if settings.IgnoredUpdate == "" {
		settings.IgnoredUpdate = previous.IgnoredUpdate
	}
	if settings.IgnoredImages == "" {
		settings.IgnoredImages = previous.IgnoredImages
	}
	if settings.PrimaryNetwork == "" {
		settings.PrimaryNetwork = previous.PrimaryNetwork
	}
	if settings.PublishPorts == nil {
		settings.PublishPorts = previous.PublishPorts
	}
	return settings
}

// appsFreeFolder is the folder a new application gets: folder, or the first numbered one that holds
// nothing on any share its storage uses that the master has mounted. It fails when all of them
// hold files.
func appsFreeFolder(s *Store, app protocol.Application, folder string) (string, error) {
	directories, err := appsShareDirectories(s)
	if err != nil {
		return folder, nil
	}
	var roots []string
	for _, st := range appsStorages(app) {
		share := filepath.Join(storageMountRoot, st.Target)
		if directory, known := directories[st.Target]; known && st.Target != protocol.AppStorageHost && st.Path == "" && appsMounted(share) {
			roots = append(roots, filepath.Join(share, directory, protocol.NexShareAppsDir))
		}
	}
	return vmhost.FreeVMFolder(roots, folder)
}
