// SPDX-License-Identifier: AGPL-3.0-only
package demo

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
)

// The demo's applications: Harbor production runs them, Harbor research's hosts could but have the
// switch off everywhere, and so do Meadow edge's. Everything is built from the protocol
// types a cluster master reports, so the demo cannot drift from the contract.

const appsCluster = "cluster-harbor"

// demoPackage is one fictional catalogue package.
type demoPackage struct {
	id, name, summary, category, version, publisher, color string
	services, scale                                        []string // the primary service first
	ports                                                  []protocol.CataloguePort
	web                                                    *protocol.AppWebInterface
	fields                                                 []protocol.AppField
	memory                                                 int
	works                                                  []string
	postInstall, firstSignIn                               string
	arm64Only                                              bool
	screenshots, addedDays, updatedDays                    int
}

func storageField(variable, label, service, path string) protocol.AppField {
	return protocol.AppField{Variable: variable, Label: label, Kind: protocol.AppFieldStorage, Required: true, Service: service, Path: path}
}
func portField(variable, label string, port int, service string, target int) protocol.AppField {
	return protocol.AppField{Variable: variable, Label: label, Kind: protocol.AppFieldPort, Default: strconv.Itoa(port), Service: service, Path: strconv.Itoa(target) + "/tcp"}
}
func tcp(port int, label string) protocol.CataloguePort {
	return protocol.CataloguePort{Port: port, Protocol: "tcp", Label: label}
}
func webAt(service string, port int) *protocol.AppWebInterface {
	return &protocol.AppWebInterface{Service: service, Port: port, Scheme: "http"}
}

var demoPackages = []demoPackage{
	{id: "atlas-wiki", name: "Atlas Wiki", summary: "A wiki for team notes, runbooks and how-tos.", category: "productivity", version: "3.8.2", publisher: "Atlas Wiki project (fictional)", color: "#2f6fdf",
		services: []string{"web", "db"}, scale: []string{"web"}, ports: []protocol.CataloguePort{tcp(8080, "Web interface")}, web: webAt("web", 3000),
		fields: []protocol.AppField{portField("WEB_PORT", "Web interface port", 8080, "web", 3000), {Variable: "SITE_TITLE", Label: "Site title", Kind: protocol.AppFieldText, Default: "Team wiki"},
			{Variable: "ADMIN_PASSWORD", Label: "Administrator password", Kind: protocol.AppFieldPassword, Required: true, Help: "Used for the first sign-in.",
				Generate: &protocol.AppSecretFormat{Format: protocol.AppSecretPassword, Length: 20, MinLength: 12}}, {Variable: "SESSION_KEY", Label: "Session signing key", Kind: protocol.AppFieldPassword, Required: true, Help: "Signs sign-in sessions.",
				Generate: &protocol.AppSecretFormat{Format: protocol.AppSecretHex, Length: 64}}, storageField("DATA", "Pages and uploads", "web", "/data"), storageField("DB_DATA", "Database", "db", "/var/lib/database")},
		memory: 768, works: []string{"quill-docs", "relay-chat"}, postInstall: "Open the web interface and finish the setup page, then invite people from Settings, People.",
		firstSignIn: "Sign in as admin with the administrator password you chose.", screenshots: 3, addedDays: 300, updatedDays: 12},
	{id: "lumen-media", name: "Lumen Media", summary: "Stream your films, series and music to any screen.", category: "media", version: "10.10.0", publisher: "Lumen project (fictional)", color: "#7b3fe4",
		services: []string{"server"}, ports: []protocol.CataloguePort{tcp(8096, "Web interface"), {Port: 1900, Protocol: "udp", Label: "Discovery"}}, web: webAt("server", 8096),
		fields: []protocol.AppField{portField("HTTP_PORT", "Web interface port", 8096, "server", 8096), storageField("CONFIG", "Settings and artwork", "server", "/config"), storageField("MEDIA", "Media library", "server", "/media")},
		memory: 2048, works: []string{"harbor-photos"}, postInstall: "Add your media library under Dashboard, Libraries.", firstSignIn: "The first visit creates the administrator account.", screenshots: 2, addedDays: 400, updatedDays: 3},
	{id: "harbor-photos", name: "Harbor Photos", summary: "Back up and browse photos and videos from your phones.", category: "photos", version: "1.121.0", publisher: "Harbor Photos project (fictional)", color: "#e0662d",
		services: []string{"server", "ml", "db"}, scale: []string{"server"}, ports: []protocol.CataloguePort{tcp(2283, "Web interface")}, web: webAt("server", 2283),
		fields: []protocol.AppField{portField("PHOTOS_PORT", "Web interface port", 2283, "server", 2283), {Variable: "DB_PASSWORD", Label: "Database password", Kind: protocol.AppFieldPassword, Required: true},
			storageField("LIBRARY", "Photo library", "server", "/library"), storageField("DB_DATA", "Database", "db", "/var/lib/database")},
		memory: 4096, works: []string{"lumen-media"}, screenshots: 2, addedDays: 200, updatedDays: 20},
	{id: "beacon-status", name: "Beacon Status", summary: "Watch websites and services and see when they go down.", category: "monitoring", version: "2.4.0", publisher: "Beacon project (fictional)", color: "#1f9d6b",
		services: []string{"app"}, scale: []string{"app"}, ports: []protocol.CataloguePort{tcp(3001, "Web interface")}, web: webAt("app", 3001),
		fields: []protocol.AppField{portField("STATUS_PORT", "Web interface port", 3001, "app", 3001), storageField("DATA", "Checks and history", "app", "/app/data")},
		memory: 256, firstSignIn: "The first visit asks you to create an account.", screenshots: 1, addedDays: 150, updatedDays: 40},
	{id: "ledger-books", name: "Ledger Books", summary: "Household budgets with envelopes and reports.", category: "finance", version: "0.42.1", publisher: "Ledger Books project (fictional)", color: "#0f8a8a",
		services: []string{"web"}, ports: []protocol.CataloguePort{tcp(5006, "Web interface")}, web: webAt("web", 5006),
		fields: []protocol.AppField{portField("BOOKS_PORT", "Web interface port", 5006, "web", 5006), storageField("DATA", "Budgets", "web", "/data")},
		memory: 256, screenshots: 1, addedDays: 90, updatedDays: 1},
	{id: "relay-chat", name: "Relay Chat", summary: "Team chat with channels, threads and file sharing.", category: "communication", version: "6.2.0", publisher: "Relay project (fictional)", color: "#d6336c",
		services: []string{"server", "db"}, scale: []string{"server"}, ports: []protocol.CataloguePort{tcp(8065, "Web interface")}, web: webAt("server", 8065),
		fields: []protocol.AppField{portField("CHAT_PORT", "Web interface port", 8065, "server", 8065), {Variable: "SITE_URL", Label: "Address people use", Kind: protocol.AppFieldText, Default: "https://chat.example.com"},
			storageField("DATA", "Messages and files", "server", "/data"), storageField("DB_DATA", "Database", "db", "/var/lib/database")},
		memory: 1024, works: []string{"atlas-wiki"}, postInstall: "Create your first team, then share the invite link.", screenshots: 2, addedDays: 250, updatedDays: 6},
	{id: "quill-docs", name: "Quill Docs", summary: "Write and share documents together in the browser.", category: "documents", version: "2.15.3", publisher: "Quill project (fictional)", color: "#3b5bdb",
		services: []string{"web"}, scale: []string{"web"}, ports: []protocol.CataloguePort{tcp(8080, "Web interface")}, web: webAt("web", 8080),
		fields: []protocol.AppField{portField("DOCS_PORT", "Web interface port", 8080, "web", 8080), storageField("DATA", "Documents", "web", "/data")},
		memory: 512, works: []string{"atlas-wiki"}, screenshots: 1, addedDays: 60, updatedDays: 10},
	{id: "signal-dns", name: "Signal DNS", summary: "Block ads and trackers for every device on your network.", category: "networking", version: "5.6.0", publisher: "Signal DNS project (fictional)", color: "#c92a2a",
		services: []string{"dns"}, ports: []protocol.CataloguePort{{Port: 53, Protocol: "udp", Label: "DNS"}, tcp(53, "DNS"), tcp(8053, "Web interface")},
		web:    &protocol.AppWebInterface{Service: "dns", Port: 80, Scheme: "http", Path: "/admin/"},
		fields: []protocol.AppField{portField("WEB_PORT", "Web interface port", 8053, "dns", 80), storageField("CONFIG", "Settings and lists", "dns", "/etc/signal")},
		memory: 128, postInstall: "Point your router's DNS setting at the application's address.", screenshots: 1, addedDays: 500, updatedDays: 25},
	{id: "keyring-vault", name: "Keyring Vault", summary: "A password manager for families and small teams.", category: "security", version: "1.31.0", publisher: "Keyring project (fictional)", color: "#495057",
		services: []string{"server"}, ports: []protocol.CataloguePort{tcp(8443, "Web interface")}, web: &protocol.AppWebInterface{Service: "server", Port: 8443, Scheme: "https"},
		fields: []protocol.AppField{portField("VAULT_PORT", "Web interface port", 8443, "server", 8443), storageField("DATA", "Vault", "server", "/data")},
		memory: 256, firstSignIn: "Create an account, then turn off sign-ups under the admin page.", addedDays: 350, updatedDays: 30},
	{id: "forge-git", name: "Forge Git", summary: "Host Git repositories with reviews and issues.", category: "development", version: "1.22.4", publisher: "Forge project (fictional)", color: "#5c940d",
		services: []string{"server", "db"}, ports: []protocol.CataloguePort{tcp(3000, "Web interface"), tcp(2222, "SSH")}, web: webAt("server", 3000),
		fields: []protocol.AppField{portField("FORGE_PORT", "Web interface port", 3000, "server", 3000), portField("SSH_PORT", "SSH port", 2222, "server", 22), storageField("DATA", "Repositories", "server", "/data"), storageField("DB_DATA", "Database", "db", "/var/lib/database")},
		memory: 512, screenshots: 1, addedDays: 220, updatedDays: 15},
	{id: "pantry-home", name: "Pantry Home", summary: "Control lights, sensors and routines around the house.", category: "home-automation", version: "2026.11.2", publisher: "Pantry project (fictional)", color: "#1c7ed6",
		services: []string{"core"}, ports: []protocol.CataloguePort{tcp(8123, "Web interface")}, web: webAt("core", 8123),
		fields: []protocol.AppField{portField("HOME_PORT", "Web interface port", 8123, "core", 8123), storageField("CONFIG", "Settings", "core", "/config")},
		memory: 1024, screenshots: 1, addedDays: 30, updatedDays: 2},
	{id: "lantern-read", name: "Lantern Read", summary: "Your e-book library, readable in any browser.", category: "reading", version: "0.18.0", publisher: "Lantern project (fictional)", color: "#e8590c",
		services: []string{"app"}, ports: []protocol.CataloguePort{tcp(8083, "Web interface")}, web: webAt("app", 8083),
		fields: []protocol.AppField{portField("READ_PORT", "Web interface port", 8083, "app", 8083), storageField("BOOKS", "Books", "app", "/books")},
		memory: 256, addedDays: 10, updatedDays: 10},
	{id: "canvas-assistant", name: "Canvas Assistant", summary: "Chat with a language model that runs on your own hosts.", category: "ai", version: "0.6.1", publisher: "Canvas project (fictional)", color: "#9c36b5",
		services: []string{"ui", "api"}, ports: []protocol.CataloguePort{tcp(3080, "Web interface")}, web: webAt("ui", 8080),
		fields: []protocol.AppField{portField("CHAT_UI_PORT", "Web interface port", 3080, "ui", 8080), storageField("MODELS", "Models", "api", "/models")},
		memory: 8192, screenshots: 1, addedDays: 20, updatedDays: 4},
	{id: "arcade-retro", name: "Arcade Retro", summary: "Play classic games you own from a browser.", category: "games", version: "1.4.0", publisher: "Arcade project (fictional)", color: "#f08c00",
		services: []string{"app"}, ports: []protocol.CataloguePort{tcp(8090, "Web interface")}, web: webAt("app", 80),
		fields: []protocol.AppField{portField("ARCADE_PORT", "Web interface port", 8090, "app", 80), storageField("ROMS", "Games", "app", "/roms")},
		memory: 256, arm64Only: true, addedDays: 5, updatedDays: 5},
}

// printRelay is the operator's own Compose file, installed as a custom application.
var printRelay = demoPackage{id: "print-relay", name: "Print relay", summary: "Shares the office printers.", version: "2.4.7", color: "#868e96",
	services: []string{"relay"}, web: webAt("relay", 631), fields: []protocol.AppField{portField("PRINT_PORT", "Printer port", 631, "relay", 631)}}

func demoPackageByID(id string) (demoPackage, bool) {
	i := slices.IndexFunc(demoPackages, func(p demoPackage) bool { return p.id == id })
	if i < 0 {
		return demoPackage{}, false
	}
	return demoPackages[i], true
}

func (p demoPackage) digest() string { return demoDigest(p.id + "@" + p.version) }
func (p demoPackage) image(service string) (string, string) {
	if service == "db" {
		return "registry.example.com/fictional/database:16.4", "16.4"
	}
	return "registry.example.com/" + p.id + "/" + service + ":" + p.version, p.version
}
func (p demoPackage) scales(service string) bool {
	return slices.Contains(p.scale, service)
}

// fixedPorts are the ports the package lists that no question asks for: the primary service
// publishes them as they are.
func (p demoPackage) fixedPorts(service string) []protocol.CataloguePort {
	if service != p.services[0] {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(p.ports), func(c protocol.CataloguePort) bool {
		return slices.ContainsFunc(p.fields, func(f protocol.AppField) bool {
			return f.Kind == protocol.AppFieldPort && f.Default == strconv.Itoa(c.Port)
		})
	})
}

// render is the package's Compose file, with its questions as variables, or, given settings, the
// file Core would deploy for them.
func (p demoPackage) render(s *protocol.AppSettings) string {
	var b strings.Builder
	b.WriteString("services:\n")
	for _, service := range p.services {
		image, _ := p.image(service)
		fmt.Fprintf(&b, "  %s:\n    image: %s\n", service, image)
		publish := s == nil || s.PublishPorts == nil || *s.PublishPorts
		if publish {
			var ports []string
			for _, f := range p.fields {
				if f.Service != service || f.Kind != protocol.AppFieldPort {
					continue
				}
				value := "${" + f.Variable + ":-" + f.Default + "}"
				if s != nil {
					value = answer(s, f)
				}
				ports = append(ports, value+":"+f.Path)
			}
			for _, c := range p.fixedPorts(service) {
				ports = append(ports, fmt.Sprintf("%d:%d/%s", c.Port, c.Port, c.Protocol))
			}
			if s != nil {
				for _, extra := range s.Advanced.Ports {
					if extra.Service == service {
						ports = append(ports, fmt.Sprintf("%d:%d/%s", extra.Published, extra.Target, orDefault(extra.Protocol, "tcp")))
					}
				}
			}
			if len(ports) > 0 {
				b.WriteString("    ports:\n")
				for _, port := range ports {
					fmt.Fprintf(&b, "      - \"%s\"\n", port)
				}
			}
		}
		for _, f := range p.fields {
			if f.Service == service && f.Kind == protocol.AppFieldStorage {
				fmt.Fprintf(&b, "    volumes:\n      - %s:%s\n", strings.ToLower(f.Variable), f.Path)
			}
		}
		if s != nil {
			copies := 1
			if s.Redundancy == nil || p.scales(service) {
				copies = s.Copies
			}
			fmt.Fprintf(&b, "    deploy:\n      replicas: %d\n", copies)
		}
	}
	return b.String()
}

func answer(s *protocol.AppSettings, f protocol.AppField) string {
	if v := s.Answers[f.Variable]; v != "" {
		return v
	}
	return f.Default
}

// logo is a fictional mark: the package's initials on its colour.
func (p demoPackage) logo() []byte {
	initials := ""
	for _, word := range strings.Fields(p.name)[:min(2, len(strings.Fields(p.name)))] {
		initials += word[:1]
	}
	return fmt.Appendf(nil, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="%s"/><text x="32" y="41" font-family="sans-serif" font-size="24" font-weight="700" text-anchor="middle" fill="#ffffff">%s</text></svg>`, p.color, initials)
}

func (p demoPackage) entry(now time.Time) protocol.CatalogueEntry {
	e := protocol.CatalogueEntry{CatalogueID: protocol.OfficialCatalogueID, AppID: p.id, Name: p.name, Summary: p.summary, Category: p.category, Version: p.version,
		Description: p.summary + " This is a fictional package in the public demo; nothing is downloaded or installed.",
		Website:     "https://" + p.id + ".example.org", SourceURL: "https://code.example.org/" + p.id, License: "AGPL-3.0-only", Scalable: len(p.scale) > 0, Tested: true,
		Tags: []string{p.category}, Logo: p.logo(), LogoType: "image/svg+xml", Digest: p.digest(), Publisher: p.publisher, DocsURL: "https://" + p.id + ".example.org/docs",
		ReleaseNotesURL: "https://" + p.id + ".example.org/releases/" + p.version, Web: p.web, Scale: p.scale, Ports: p.ports, Architectures: []string{"amd64", "arm64"},
		MemoryMiB: p.memory, WorksWith: p.works, PostInstall: p.postInstall, FirstSignIn: p.firstSignIn,
		AddedAt: now.AddDate(0, 0, -p.addedDays).Truncate(time.Hour), UpdatedAt: now.AddDate(0, 0, -p.updatedDays).Truncate(time.Hour)}
	for i := range p.screenshots {
		e.Screenshots = append(e.Screenshots, fmt.Sprintf("screenshots/%d.png", i+1))
	}
	if p.arm64Only {
		e.Architectures = []string{"arm64"}
		e.Incompatible = "Its images are built only for arm64; this cluster's application hosts are amd64."
	}
	return e
}

// demoHost is what the applications fixtures need of one host.
type demoHost struct{ id, name, address string }

// appsView is GET /clusters/{id}/apps as the Controller serves it.
type appsView struct {
	ClusterID  string `json:"cluster_id"`
	Connection string `json:"connection"`
	Stale      bool   `json:"stale"`
	ObservedAt string `json:"observed_at,omitempty"`
	protocol.AppsReport
}

type demoLog struct {
	at      time.Time
	service string
	text    string
}

type demoApps struct {
	now       time.Time
	hosts     map[string][]demoHost // by cluster
	networks  []protocol.AppFormNetwork
	views     map[string]appsView
	catalogue protocol.AppsCatalogue
	logs      map[string][]demoLog // by application ID
}

func demoUUID(seed string) string {
	x := demoDigest(seed)
	return x[:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:32]
}
func demoDigest(seed string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte("fictional:"+seed)))
}
func ptr[T any](v T) *T { return &v }

func newDemoApps(now time.Time, f *fixtures) *demoApps {
	d := &demoApps{now: now, hosts: map[string][]demoHost{}, views: map[string]appsView{}, logs: map[string][]demoLog{}}
	for _, h := range f.lists["hosts"] {
		nic := h["inventory"].(row)["nics"].([]row)[0]
		address, _, _ := strings.Cut(nic["addresses"].([]string)[0], "/")
		d.hosts[h["cluster_id"].(string)] = append(d.hosts[h["cluster_id"].(string)], demoHost{h["id"].(string), h["hostname"].(string), address})
	}
	harbor := d.hosts[appsCluster]
	for _, n := range f.lists["networks"] {
		if n["cluster_id"] == appsCluster {
			ids := []string{}
			for _, h := range harbor {
				ids = append(ids, h.id)
			}
			d.networks = append(d.networks, protocol.AppFormNetwork{ID: n["id"].(string), Name: n["name"].(string), Kind: "vlan", Hosts: ids})
		}
	}
	at := func(minutes int) time.Time {
		return now.Add(-time.Duration(minutes) * time.Minute).Truncate(time.Second)
	}
	fetched := protocol.CatalogueStatus{ID: protocol.OfficialCatalogueID, Name: "Nex catalogue", Official: true, VerifiedAt: at(130), Commit: demoDigest("catalogue")[:12], IssuesURL: protocol.OfficialCatalogueIssuesURL}
	d.catalogue = protocol.AppsCatalogue{Sources: []protocol.CatalogueStatus{fetched},
		Shelf: &protocol.CatalogueShelf{CatalogueID: protocol.OfficialCatalogueID, Title: "Good first apps", AppIDs: []string{"atlas-wiki", "lumen-media", "beacon-status", "signal-dns", "keyring-vault"}},
		Sets: []protocol.CatalogueSet{
			{CatalogueID: protocol.OfficialCatalogueID, ID: "home-media", Name: "Home media", Summary: "Stream your library and keep your photos, sharing one media folder.", AppIDs: []string{"lumen-media", "harbor-photos"},
				Folders: []protocol.CatalogueSetFolder{{ID: "media", Label: "Media folder", Apps: map[string]string{"lumen-media": "MEDIA", "harbor-photos": "LIBRARY"}}}},
			{CatalogueID: protocol.OfficialCatalogueID, ID: "team-workspace", Name: "Team workspace", Summary: "A wiki, documents and chat for a small team.", AppIDs: []string{"atlas-wiki", "quill-docs", "relay-chat"}},
		}}
	for _, p := range demoPackages {
		d.catalogue.Entries = append(d.catalogue.Entries, p.entry(now))
	}

	h := func(n int) string { return harbor[n-1].id }
	running := func(task, service string, host int, health string, minutes, restarts int) protocol.AppCopy {
		return protocol.AppCopy{Task: demoDigest(task)[:25], Service: service, HostID: h(host), Health: health, StartedAt: at(minutes), Restarts: restarts}
	}
	event := func(minutes int, kind, service string, host int, detail string) protocol.AppEvent {
		return protocol.AppEvent{At: at(minutes), Kind: kind, Service: service, HostID: h(host), Detail: detail}
	}
	nfs := appsCluster + "-nfs"
	share := func(variable, path string) protocol.AppStorage {
		return protocol.AppStorage{Variable: variable, Target: nfs, Path: path}
	}
	off := false
	type install struct {
		pkg        demoPackage
		settings   protocol.AppSettings
		desired    string
		state      string
		wanted     int
		copies     []protocol.AppCopy
		events     []protocol.AppEvent
		older      string // the version it runs while the catalogue offers the package's newer one
		rebalance  bool
		problem    string
		days       int
		attachment *protocol.AppNetworkState
	}
	atlas, _ := demoPackageByID("atlas-wiki")
	lumen, _ := demoPackageByID("lumen-media")
	photos, _ := demoPackageByID("harbor-photos")
	beacon, _ := demoPackageByID("beacon-status")
	ledger, _ := demoPackageByID("ledger-books")
	relay, _ := demoPackageByID("relay-chat")
	quill, _ := demoPackageByID("quill-docs")
	installs := []install{
		{pkg: atlas, days: 40, desired: protocol.AppRunning, state: protocol.AppStateRunning, wanted: 4,
			settings: protocol.AppSettings{Name: "Atlas Wiki", Answers: map[string]string{"WEB_PORT": "8080", "SITE_TITLE": "Harbor team wiki"}, Storage: []protocol.AppStorage{share("DATA", "atlas-wiki/data"), share("DB_DATA", "atlas-wiki/database")},
				Copies: 3, Group: "Team", Tags: []string{"team", "wiki"}, Redundancy: &protocol.AppRedundancy{MaxPerHost: 1,
					Update:    protocol.AppUpdatePolicy{Order: protocol.AppUpdateStartFirst, DelaySeconds: 10, MonitorSeconds: 30, FailureAction: protocol.AppUpdateRollback},
					Restart:   protocol.AppRestartPolicy{Condition: protocol.AppRestartOnFailure, DelaySeconds: 5, MaxAttempts: 5, WindowSeconds: 300},
					Health:    []protocol.AppHealthCheck{{Service: "web", HTTPPath: "/healthz", Port: 3000, IntervalSeconds: 30, TimeoutSeconds: 5, Retries: 3, StartPeriodSeconds: 60}},
					Resources: []protocol.AppResources{{Service: "web", CPUMillis: 1000, MemoryMiB: 512, ReserveMemoryMiB: 256}}}},
			copies: []protocol.AppCopy{running("atlas-web-1", "web", 1, protocol.AppHealthHealthy, 2900, 0), running("atlas-web-2", "web", 2, protocol.AppHealthHealthy, 2900, 0),
				running("atlas-web-3", "web", 3, protocol.AppHealthHealthy, 1560, 1), running("atlas-db", "db", 2, "", 2900, 0)},
			events: []protocol.AppEvent{event(1561, protocol.AppEventStarted, "web", 3, "Replaced the copy that stopped while its host restarted."), event(1559, protocol.AppEventHealthy, "web", 3, "")}},
		{pkg: lumen, days: 120, desired: protocol.AppRunning, state: protocol.AppStateRunning, wanted: 1, older: "10.9.1",
			settings: protocol.AppSettings{Name: "Lumen Media", Answers: map[string]string{"HTTP_PORT": "8096"}, Storage: []protocol.AppStorage{{Variable: "CONFIG", Target: protocol.AppStorageHost}, share("MEDIA", "media")},
				HostIDs: []string{h(2)}, Copies: 1, Group: "Media", Tags: []string{"media"}},
			copies: []protocol.AppCopy{running("lumen-server", "server", 2, "", 7200, 0)}},
		{pkg: photos, days: 75, desired: protocol.AppRunning, state: protocol.AppStateDegraded, wanted: 4, problem: "task: non-zero exit (137)",
			settings: protocol.AppSettings{Name: "Harbor Photos", Answers: map[string]string{"PHOTOS_PORT": "2283"}, Storage: []protocol.AppStorage{share("LIBRARY", "media/photos"), share("DB_DATA", "photos/database")},
				Copies: 2, Group: "Media", Tags: []string{"family", "photos"}, Redundancy: &protocol.AppRedundancy{
					Restart:   protocol.AppRestartPolicy{Condition: protocol.AppRestartOnFailure, DelaySeconds: 10, MaxAttempts: 3, WindowSeconds: 600},
					Resources: []protocol.AppResources{{Service: "ml", MemoryMiB: 2048, SharedMemoryMiB: 512, StopSeconds: 30}}}},
			copies: []protocol.AppCopy{running("photos-server-1", "server", 3, protocol.AppHealthHealthy, 4300, 0), running("photos-server-2", "server", 4, protocol.AppHealthStarting, 95, 2), running("photos-db", "db", 3, "", 4300, 0)},
			events: []protocol.AppEvent{event(48, protocol.AppEventOOM, "ml", 4, "task: non-zero exit (137)"), event(47, protocol.AppEventExited, "ml", 4, "task: non-zero exit (1)"),
				event(46, protocol.AppEventStarted, "ml", 1, ""), event(21, protocol.AppEventOOM, "ml", 1, "task: non-zero exit (137)"),
				event(20, protocol.AppEventRejected, "ml", 1, "No host has 2048 MiB of application memory free."), event(12, protocol.AppEventUnhealthy, "server", 4, "The health check failed 3 times: HTTP 503 from /api/server/ping.")}},
		{pkg: beacon, days: 20, desired: protocol.AppRunning, state: protocol.AppStateRunning, wanted: 2, rebalance: true,
			settings: protocol.AppSettings{Name: "Beacon Status", Answers: map[string]string{"STATUS_PORT": "3001"}, Storage: []protocol.AppStorage{share("DATA", "beacon")}, Copies: 2, Tags: []string{"monitoring"},
				Redundancy: &protocol.AppRedundancy{MaxPerHost: 2, Update: protocol.AppUpdatePolicy{Order: protocol.AppUpdateStartFirst}}},
			copies: []protocol.AppCopy{running("beacon-1", "app", 1, protocol.AppHealthHealthy, 9000, 0), running("beacon-2", "app", 1, protocol.AppHealthHealthy, 185, 0)},
			events: []protocol.AppEvent{event(186, protocol.AppEventStarted, "app", 1, "Replaced the copy that ran on "+harbor[1].name+" while that host restarted."), event(184, protocol.AppEventHealthy, "app", 1, "")}},
		{pkg: ledger, days: 50, desired: protocol.AppStopped, state: protocol.AppStateStopped,
			settings: protocol.AppSettings{Name: "Ledger Books", Answers: map[string]string{"BOOKS_PORT": "5006"}, Storage: []protocol.AppStorage{share("DATA", "ledger")}, Copies: 1, Tags: []string{"finance"},
				IgnoredUpdate: demoDigest("ledger-books@0.43.0")}},
		{pkg: relay, days: 33, desired: protocol.AppRunning, state: protocol.AppStateStarting, wanted: 3,
			settings: protocol.AppSettings{Name: "Relay Chat", Answers: map[string]string{"CHAT_PORT": "8065", "SITE_URL": "https://chat.example.com"}, Storage: []protocol.AppStorage{share("DATA", "relay/data"), share("DB_DATA", "relay/database")},
				Copies: 2, Group: "Team", Tags: []string{"chat", "team"}, Redundancy: &protocol.AppRedundancy{}},
			copies: []protocol.AppCopy{running("relay-server-1", "server", 1, protocol.AppHealthHealthy, 3, 0), running("relay-server-2", "server", 4, protocol.AppHealthStarting, 1, 0), running("relay-db", "db", 1, "", 6000, 0)},
			events: []protocol.AppEvent{event(3, protocol.AppEventHealthy, "server", 1, "")}},
		{pkg: printRelay, days: 200, desired: protocol.AppRunning, state: protocol.AppStateRunning, wanted: 1,
			settings: protocol.AppSettings{Name: "Print relay", Answers: map[string]string{"PRINT_PORT": "631"}, Copies: 1, Tags: []string{"office"}, PrimaryNetwork: appsCluster + "-network-1", PublishPorts: &off,
				Networks: []protocol.AppNetwork{{NetworkID: appsCluster + "-network-1", Service: "relay", Mode: protocol.AppNetworkStatic, Address: "203.0.113.40/24", Gateway: "203.0.113.1"}}},
			copies:     []protocol.AppCopy{running("print-relay", "relay", 4, "", 20000, 0)},
			attachment: &protocol.AppNetworkState{NetworkID: appsCluster + "-network-1", Address: "203.0.113.40/24", MAC: "02:00:00:aa:00:28", Hosts: d.networks[0].Hosts}},
	}
	report := protocol.AppsReport{Generation: 57, Managers: 3, Orchestration: true, SharedNetworkReady: true, Fetches: []protocol.CatalogueStatus{fetched}, OperationApps: map[string]string{},
		Registries: []protocol.AppRegistry{{Server: "registry.example.com:5000", Username: "build-robot"}},
		SwarmNetworks: []protocol.AppSwarmNetworkStatus{
			{ID: "8f3c6a12-4d91-4b88-9c12-1a2b3c4d5e6f", Name: "media-net", Subnet: "10.60.0.0/24", Gateway: "10.60.0.1", CreatedAt: now.Add(-14 * 24 * time.Hour), State: protocol.AppSwarmNetworkReady},
			{ID: "2a7e91b4-8c53-4e20-a611-9f8e7d6c5b4a", Name: "backend-internal", Internal: true, Subnet: "10.61.0.0/24", CreatedAt: now.Add(-7 * 24 * time.Hour), State: protocol.AppSwarmNetworkReady},
		}}
	for i, host := range harbor {
		status := protocol.AppsHostStatus{HostID: host.id, Enabled: true, Node: protocol.AppNodeReady, Address: host.address, Manager: i < 3}
		if i == 4 {
			status = protocol.AppsHostStatus{HostID: host.id, Node: protocol.AppNodeStopped, Address: host.address}
		}
		report.Hosts = append(report.Hosts, status)
	}
	// Application tasks, newest first, as the Controller lists them.
	var tasks []row
	operation := func(id, kind, appID, name, action, status, problem string, minutes int) {
		op := row{"id": id, "host_id": h(1), "kind": kind, "request_id": "request-" + id, "status": status, "created_at": at(minutes).Format(time.RFC3339), "updated_at": at(max(minutes-2, 0)).Format(time.RFC3339), "actor": "fictional-operator"}
		for key, value := range map[string]string{"app_id": appID, "app_name": name, "action": action, "error": problem} {
			if value != "" {
				op[key] = value
			}
		}
		tasks = append(tasks, op)
	}
	for _, in := range installs {
		app := d.application(in.pkg, in.settings, in.desired, at(in.days*1440), at(in.days*1440/3))
		status := protocol.AppStatus{Application: app, State: in.state, Running: len(in.copies), Wanted: in.wanted, PrimaryService: in.pkg.services[0], Copies: in.copies,
			Error: in.problem, Rebalance: in.rebalance, Events: in.events, Failover: failover(in.settings, harbor), PublishedPortsKnown: true}
		if in.older != "" {
			status.Application.Source.Version, status.Application.Source.Digest = in.older, demoDigest(in.pkg.id+"@"+in.older)
			status.UpdateDigest, status.UpdateVersion = in.pkg.digest(), in.pkg.version
		}
		for _, c := range in.copies {
			if !slices.Contains(status.Hosts, c.HostID) {
				status.Hosts = append(status.Hosts, c.HostID)
			}
		}
		slices.Sort(status.Hosts)
		if in.attachment != nil {
			status.Networks = []protocol.AppNetworkState{*in.attachment}
			address, _, _ := strings.Cut(in.attachment.Address, "/")
			status.Copies[0].Network = &protocol.AppContainerNetwork{PrimaryAddress: address, DefaultGateway: "203.0.113.1", Addresses: []protocol.AppContainerAddress{{Network: d.networks[0].Name, Address: in.attachment.Address}}}
			status.Web = []protocol.AppWebAddress{{URL: fmt.Sprintf("http://%s:%d/", address, in.pkg.web.Port)}}
		} else if in.desired == protocol.AppRunning && (in.settings.PublishPorts == nil || *in.settings.PublishPorts) {
			status.PublishedPorts, status.Web = d.published(in.pkg, &in.settings, report.Hosts)
		}
		report.Applications = append(report.Applications, status)
		d.logs[app.ID] = appLogs(in.pkg, status, harbor, now)
		installed := "op-install-" + in.pkg.id
		operation(installed, protocol.AppInstallKind, app.ID, app.Settings.Name, "", "succeeded", "", in.days*1440)
		report.OperationApps[installed] = app.ID
	}
	apps := func(name string) string { return demoUUID("app:" + name) }
	for _, op := range []struct {
		id, kind, name, action, status, problem string
		minutes                                 int
	}{
		{"op-update-atlas", protocol.AppUpdateKind, "Atlas Wiki", "", "succeeded", "", 2900},
		{"op-stop-ledger", protocol.AppPowerKind, "Ledger Books", protocol.AppPowerStop, "succeeded", "", 1500},
		{"op-restart-photos", protocol.AppPowerKind, "Harbor Photos", protocol.AppPowerRestart, "failed", "ml stopped again for using more than its memory limit; the other services run.", 30},
		{"op-update-relay", protocol.AppUpdateKind, "Relay Chat", "", "dispatched", "", 4},
	} {
		operation(op.id, op.kind, apps(op.name), op.name, op.action, op.status, op.problem, op.minutes)
		report.OperationApps[op.id] = apps(op.name)
	}
	// Application backups in the cluster's run history: one that ran this morning, one that failed.
	repository := appsCluster + "-backup-1"
	for i, b := range []struct {
		name, status, problem string
		minutes, host         int
	}{
		{"Atlas Wiki", "succeeded", "", 300, 2},
		{"Harbor Photos", "failed", "Simulated: the share holding its library did not answer in time, so nothing was kept; it runs again.", 1500, 3},
	} {
		id, when := fmt.Sprintf("demo-app-backup-%d", i+1), at(b.minutes).Format(time.RFC3339)
		run := row{"operation_id": id, "kind": protocol.BackupKindAppBackupNow, "app_id": apps(b.name), "repository_id": repository, "host_id": h(b.host), "status": b.status, "updated_at": when}
		if b.problem != "" {
			run["error"] = b.problem
		} else {
			point := id + "-point"
			run["recovery_point_id"] = point
			f.points[appsCluster] = append(f.points[appsCluster], row{"id": point, "repository_id": repository, "cluster_id": appsCluster, "source_kind": protocol.BackupSourceApp, "source_app_id": apps(b.name),
				"source_app_name": b.name, "captured_at": when, "consistency": "stopped", "manifest_sha256": fmt.Sprintf("%x", sha256.Sum256([]byte("fictional:"+point))), "own": true})
		}
		// After the newest run, a VM's failed one, as Core lists them newest first.
		f.runs[appsCluster] = slices.Insert(f.runs[appsCluster], 1, run)
	}
	// A removed application whose data was kept: its tasks keep its name, and Reinstall offers it.
	kept := d.application(quill, protocol.AppSettings{Name: "Quill Docs", Answers: map[string]string{"DOCS_PORT": "8081"}, Storage: []protocol.AppStorage{share("DATA", "quill")}, Copies: 1, Group: "Team"},
		protocol.AppRunning, at(60*1440), at(10*1440))
	// And one added from the operator's own file, which comes back from its kept file.
	scanner := d.application(printRelay, protocol.AppSettings{Name: "Office scanner", Answers: map[string]string{"PRINT_PORT": "6566"}, Copies: 1, Tags: []string{"office"}},
		protocol.AppRunning, at(90*1440), at(30*1440))
	report.Kept = []protocol.AppKept{{Application: kept, RemovedAt: at(3 * 1440)}, {Application: scanner, RemovedAt: at(9 * 1440)}}
	operation("op-remove-quill", protocol.AppRemoveKind, "", "Quill Docs", "", "succeeded", "", 3*1440)
	report.OperationApps["op-remove-quill"] = kept.ID
	operation("op-remove-scanner", protocol.AppRemoveKind, "", "Office scanner", "", "succeeded", "", 9*1440)
	report.OperationApps["op-remove-scanner"] = scanner.ID
	operation("op-host-off", protocol.AppsHostKind, "", "", "", "succeeded", "", 1440)
	slices.SortFunc(tasks, func(a, b row) int { return strings.Compare(b["created_at"].(string), a["created_at"].(string)) })
	f.lists["operations"] = append(tasks, f.lists["operations"]...)

	d.views[appsCluster] = appsView{ClusterID: appsCluster, Connection: "fresh", AppsReport: report}
	for _, cluster := range []string{"cluster-lab", "cluster-meadow"} {
		off := protocol.AppsReport{Generation: 2, Orchestration: true, Applications: []protocol.AppStatus{}, Fetches: []protocol.CatalogueStatus{fetched}}
		for _, host := range d.hosts[cluster] {
			off.Hosts = append(off.Hosts, protocol.AppsHostStatus{HostID: host.id, Node: protocol.AppNodeNone})
		}
		d.views[cluster] = appsView{ClusterID: cluster, Connection: "fresh", AppsReport: off}
	}
	return d
}

func (d *demoApps) application(p demoPackage, s protocol.AppSettings, desired string, created, updated time.Time) protocol.Application {
	app := protocol.Application{ID: demoUUID("app:" + s.Name), Source: protocol.AppSource{Kind: protocol.AppSourceCatalogue, CatalogueID: protocol.OfficialCatalogueID, AppID: p.id, Digest: p.digest(), Version: p.version},
		Compose: p.render(nil), Settings: s, Desired: desired, Revision: 4, DeployedRevision: 4, Digests: map[string]string{}, CreatedAt: created, UpdatedAt: updated}
	if p.id == printRelay.id {
		app.Source = protocol.AppSource{Kind: protocol.AppSourceCustom, Version: p.version}
		app.Logo, app.LogoType = p.logo(), "image/svg+xml"
	}
	for _, service := range p.services {
		image, _ := p.image(service)
		app.Digests[image] = "sha256:" + demoDigest(image)
	}
	return app
}

// published is where Swarm publishes its ports: in ingress mode on every host that runs applications,
// and the web interface's address on each.
func (d *demoApps) published(p demoPackage, s *protocol.AppSettings, hosts []protocol.AppsHostStatus) ([]protocol.AppPublishedPort, []protocol.AppWebAddress) {
	if s != nil && s.PublishPorts != nil && !*s.PublishPorts {
		return nil, nil
	}
	var ports []protocol.AppPublishedPort
	var web []protocol.AppWebAddress
	for _, host := range hosts {
		if !host.Enabled {
			continue
		}
		for _, f := range p.fields {
			if f.Kind != protocol.AppFieldPort {
				continue
			}
			published, _ := strconv.Atoi(answer(s, f))
			target, _, _ := strings.Cut(f.Path, "/")
			port, _ := strconv.Atoi(target)
			ports = append(ports, protocol.AppPublishedPort{Service: f.Service, HostID: host.HostID, Address: host.Address, Published: published, Target: port, Protocol: "tcp", Mode: "ingress"})
			if p.web != nil && f.Service == p.web.Service && port == p.web.Port {
				web = append(web, protocol.AppWebAddress{HostID: host.HostID, URL: fmt.Sprintf("%s://%s:%d%s", p.web.Scheme, host.Address, published, orDefault(p.web.Path, "/"))})
			}
		}
	}
	return ports, web
}

func orDefault(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func failover(s protocol.AppSettings, hosts []demoHost) string {
	local := slices.ContainsFunc(s.Storage, func(st protocol.AppStorage) bool { return st.Target == protocol.AppStorageHost })
	if len(s.HostIDs) != 1 && !local {
		return "Starts on another host if its host fails."
	}
	name := "one host"
	if len(s.HostIDs) == 1 {
		for _, h := range hosts {
			if h.id == s.HostIDs[0] {
				name = h.name
			}
		}
	}
	return "Runs on " + name + " only; no automatic failover."
}

// appLogs are the lines its copies wrote, newest last, as docker service logs prints them.
func appLogs(p demoPackage, status protocol.AppStatus, hosts []demoHost, now time.Time) []demoLog {
	words := map[string][]string{
		"db":     {"checkpoint complete: wrote 312 buffers", "database system is ready to accept connections", "automatic vacuum of table \"pages\" finished"},
		"ml":     {"loading the face recognition model", "worker started with 4 threads", "fatal: out of memory while loading model"},
		"relay":  {"accepted job 1042 for office-printer-2", "printer office-printer-1 is idle", "sent job 1042 (3 pages)"},
		"server": {"GET /api/server/ping 200 2ms", "scheduled library scan finished in 41s", "client connected from 198.51.100.77"},
	}
	general := []string{"GET /healthz 200 3ms", "GET / 200 18ms", "background sync finished in 120ms", "listening on port " + strconv.Itoa(max(webPort(p), 80))}
	var out []demoLog
	for i, c := range status.Copies {
		lines := words[c.Service]
		if lines == nil {
			lines = general
		}
		host := c.HostID
		for _, h := range hosts {
			if h.id == c.HostID {
				host = h.name
			}
		}
		prefix := fmt.Sprintf("%s_%s.%d@%s    | ", status.Application.StackName(), c.Service, i+1, host)
		for n := range 40 {
			out = append(out, demoLog{at: now.Add(-time.Duration(40-n)*90*time.Second - time.Duration(i)*time.Second).UTC(), service: c.Service, text: prefix + lines[(n+i)%len(lines)]})
		}
	}
	if status.Error != "" {
		out = append(out, demoLog{at: now.Add(-20 * time.Minute).UTC(), service: "ml", text: status.Application.StackName() + "_ml.1@" + hosts[0].name + "    | fatal: out of memory while loading model"})
	}
	slices.SortStableFunc(out, func(a, b demoLog) int { return a.at.Compare(b.at) })
	return out
}

func webPort(p demoPackage) int {
	if p.web == nil {
		return 0
	}
	return p.web.Port
}

func (d *demoApps) find(clusterID, id string) (protocol.AppStatus, demoPackage, bool) {
	for _, a := range d.views[clusterID].Applications {
		if a.Application.ID == id {
			p, ok := demoPackageByID(a.Application.Source.AppID)
			if !ok {
				p = printRelay
			}
			return a, p, true
		}
	}
	return protocol.AppStatus{}, demoPackage{}, false
}

// form is Core's describe answer for one package, with the settings given checked and rendered.
func (d *demoApps) form(clusterID string, p demoPackage, current, given *protocol.AppSettings, self string) protocol.AppForm {
	view := d.views[clusterID]
	form := protocol.AppForm{Name: p.name, Summary: p.summary, Scalable: len(p.scale) > 0, Services: slices.Sorted(slices.Values(p.services)), Fields: append([]protocol.AppField{}, p.fields...), PrimaryService: p.services[0],
		StorageTargets: []protocol.AppStorageTarget{{ID: protocol.AppStorageHost, Name: "This host", Kind: "host"}, {ID: clusterID + "-nfs", Name: "media share", Kind: "nfs"}},
		Current:        current, Networks: d.networks, Version: p.version, Web: p.web, PostInstall: p.postInstall, FirstSignIn: p.firstSignIn, ScaleServices: p.scale}
	for _, sn := range view.SwarmNetworks {
		form.SwarmNetworks = append(form.SwarmNetworks, protocol.AppSwarmNetwork{
			ID: sn.ID, Name: sn.Name, Internal: sn.Internal, Attachable: sn.Attachable, MTU: sn.MTU,
			Subnet: sn.Subnet, Gateway: sn.Gateway, IPRange: sn.IPRange, Labels: sn.Labels, CreatedAt: sn.CreatedAt,
		})
	}
	for _, h := range d.hosts[clusterID] {
		enabled := slices.ContainsFunc(view.Hosts, func(s protocol.AppsHostStatus) bool { return s.HostID == h.id && s.Enabled })
		form.Hosts = append(form.Hosts, protocol.AppFormHost{ID: h.id, Name: h.name, Enabled: enabled})
	}
	for _, service := range p.services {
		image, version := p.image(service)
		info := protocol.AppServiceInfo{Service: service, Image: image, Version: version, Scales: p.scales(service)}
		for _, f := range p.fields {
			if f.Service != service {
				continue
			}
			switch f.Kind {
			case protocol.AppFieldPort:
				published, _ := strconv.Atoi(f.Default)
				target, _ := strconv.Atoi(strings.TrimSuffix(f.Path, "/tcp"))
				info.Ports = append(info.Ports, protocol.AppPort{Service: service, Published: published, Target: target, Protocol: "tcp"})
			case protocol.AppFieldStorage:
				info.Folders = append(info.Folders, protocol.AppServiceFolder{Path: f.Path, Variable: f.Variable})
			}
		}
		for _, c := range p.fixedPorts(service) {
			info.Ports = append(info.Ports, protocol.AppPort{Service: service, Published: c.Port, Target: c.Port, Protocol: c.Protocol})
		}
		form.Runs = append(form.Runs, info)
	}
	if p.arm64Only {
		form.Blockers = []string{"Its images are built only for arm64; this cluster's application hosts are amd64."}
	}
	if p.memory > 6144 {
		form.Warnings = []string{fmt.Sprintf("It needs about %d GiB of memory; the hosts have about 6 GiB free for applications.", p.memory/1024)}
	}
	settings := given
	if settings == nil {
		settings = current
	}
	if settings == nil {
		settings = &protocol.AppSettings{Name: p.name, Copies: 1}
	}
	// Core's secret check: a new or changed answer must have its field's format.
	var recorded map[string]string
	if current != nil {
		recorded = current.Answers
	}
	form.Problems = append(form.Problems, apps.SecretProblems(apps.Package{Fields: p.fields}, settings.Answers, recorded)...)
	form.Failover = failover(*settings, d.hosts[clusterID])
	if given != nil || current != nil {
		form.Rendered = p.render(settings)
	}
	if len(p.scale) == 0 {
		form.CopiesBlockers = append(form.CopiesBlockers, protocol.AppCopiesBlocker{Code: protocol.AppCopiesNotScalable, Detail: p.name + " runs one copy."})
	}
	// Core's words: the folders' labels, in one line.
	var onHost []string
	for _, f := range p.fields {
		if slices.ContainsFunc(settings.Storage, func(st protocol.AppStorage) bool {
			return st.Variable == f.Variable && st.Target == protocol.AppStorageHost
		}) {
			onHost = append(onHost, f.Label)
		}
	}
	if len(onHost) > 0 {
		form.CopiesBlockers = append(form.CopiesBlockers, protocol.AppCopiesBlocker{Code: protocol.AppCopiesHostStorage,
			Detail: strings.Join(onHost, ", ") + ` on "This host" keeps every copy on one host; store it on a cluster share to run several copies.`})
	}
	if len(settings.Networks) > 0 {
		form.CopiesBlockers = append(form.CopiesBlockers, protocol.AppCopiesBlocker{Code: protocol.AppCopiesNetworks, Detail: "It has its own address on a network; only one copy can hold it."})
	}
	if len(settings.HostIDs) == 1 {
		form.CopiesBlockers = append(form.CopiesBlockers, protocol.AppCopiesBlocker{Code: protocol.AppCopiesHosts, Detail: "Only one host may run it; allow more hosts to spread copies."})
	}
	// Validate port answers and detect host port conflicts when publishing host ports.
	publish := settings.PublishPorts == nil || *settings.PublishPorts
	if settings.PublishPorts == nil && settings.PrimaryNetwork != "" && settings.PrimaryNetwork != "host" {
		if idx := slices.IndexFunc(view.SwarmNetworks, func(n protocol.AppSwarmNetworkStatus) bool { return n.ID == settings.PrimaryNetwork }); idx >= 0 {
			publish = !view.SwarmNetworks[idx].Internal
		} else {
			publish = false
		}
	}
	usedBy := map[int]protocol.AppStatus{}
	for _, a := range view.Applications {
		if a.Application.ID == self {
			continue
		}
		for _, port := range publishedPorts(a) {
			form.UsedPorts = append(form.UsedPorts, port)
			usedBy[port] = a
		}
	}
	slices.Sort(form.UsedPorts)
	form.UsedPorts = slices.Compact(form.UsedPorts)
	for _, f := range p.fields {
		if f.Kind != protocol.AppFieldPort {
			continue
		}
		val := answer(settings, f)
		if f.Required && val == "" {
			form.Problems = append(form.Problems, fmt.Sprintf("%s needs a value.", f.Label))
			continue
		}
		n, err := strconv.Atoi(val)
		if err != nil || n < 1 || n > 65535 {
			form.Problems = append(form.Problems, fmt.Sprintf("%s must be a port from 1 to 65535.", f.Label))
			continue
		}
		if publish {
			if other, taken := usedBy[n]; taken {
				form.PortConflicts = append(form.PortConflicts, protocol.AppPortConflict{Published: n, Protocol: "tcp", AppID: other.Application.ID, AppName: other.Application.Settings.Name})
				form.Problems = append(form.Problems, fmt.Sprintf("Port %d is already used by another application.", n))
			}
		}
	}
	if publish {
		for _, port := range settings.Advanced.Ports {
			if other, taken := usedBy[port.Published]; taken {
				form.PortConflicts = append(form.PortConflicts, protocol.AppPortConflict{Published: port.Published, Protocol: cmp.Or(port.Protocol, "tcp"), AppID: other.Application.ID, AppName: other.Application.Settings.Name})
				form.Problems = append(form.Problems, fmt.Sprintf("Port %d is already used by another application.", port.Published))
			}
		}
		_, form.Addresses = d.published(p, settings, view.Hosts)
	}
	if given != nil && p.web != nil {
		for _, n := range settings.Networks {
			if n.Service == p.web.Service && n.Mode == protocol.AppNetworkStatic {
				if address, _, _ := strings.Cut(n.Address, "/"); address != "" {
					form.Addresses = append(form.Addresses, protocol.AppWebAddress{URL: fmt.Sprintf("%s://%s:%d%s", p.web.Scheme, address, p.web.Port, orDefault(p.web.Path, "/"))})
				}
			}
		}
	}
	return form
}

func publishedPorts(a protocol.AppStatus) []int {
	var out []int
	for _, p := range a.PublishedPorts {
		if !slices.Contains(out, p.Published) {
			out = append(out, p.Published)
		}
	}
	return out
}

// usage is one host's latest sample of the copies it runs.
func (d *demoApps) usage(hostID string) protocol.AppsUsage {
	u := protocol.AppsUsage{HostID: hostID, Containers: []protocol.AppContainerUsage{}, Volumes: []protocol.AppVolumeUsage{}}
	for _, a := range d.views[appsCluster].Applications {
		stack := a.Application.StackName()
		for i, c := range a.Copies {
			if c.HostID != hostID {
				continue
			}
			u.ObservedAt = d.now.Add(-3 * time.Second).UTC()
			load := float64(3 + (i*7+len(stack))%23)
			usage := protocol.AppContainerUsage{Stack: stack, Service: c.Service, CPUPercent: ptr(load), MemoryUsedBytes: ptr(uint64(96+i*64) * 1024 * 1024), MemoryLimitBytes: ptr(2 * GiB),
				NetRxBytesPerSecond: ptr(load * 9000), NetTxBytesPerSecond: ptr(load * 21000), DiskReadBytesPerSecond: ptr(load * 4000), DiskWriteBytesPerSecond: ptr(load * 2500)}
			// A service with several copies numbers them.
			same := slices.DeleteFunc(slices.Clone(a.Copies), func(o protocol.AppCopy) bool { return o.Service != c.Service })
			if len(same) > 1 {
				usage.Slot = slices.IndexFunc(same, func(o protocol.AppCopy) bool { return o.Task == c.Task }) + 1
			}
			u.Containers = append(u.Containers, usage)
		}
		for _, st := range a.Application.Settings.Storage {
			if st.Target == protocol.AppStorageHost && slices.Contains(a.Hosts, hostID) {
				u.Volumes = append(u.Volumes, protocol.AppVolumeUsage{Stack: stack, Name: strings.ToLower(st.Variable), UsedBytes: 3*GiB + 412*1024*1024, MeasuredAt: d.now.Add(-4 * time.Minute).UTC()})
			}
		}
	}
	return u
}

// history is one application's usage history on one host, the series a host keeps for it.
func (d *demoApps) history(hostID string, a protocol.AppStatus, span string, tier protocol.StatsTier, now time.Time) (protocol.StatsHistory, bool) {
	copies := 0
	for _, c := range a.Copies {
		if c.HostID == hostID {
			copies++
		}
	}
	if copies == 0 {
		return protocol.StatsHistory{}, false
	}
	series := []protocol.StatsSeries{}
	add := func(key, group, label, unit string, base float64) {
		values := make([]*float64, tier.Points)
		for i := range values {
			values[i] = ptr(base * float64(copies) * (1 + 0.15*math.Sin(float64(i)/9) + 0.04*math.Cos(float64(i)/2)))
		}
		series = append(series, protocol.StatsSeries{Key: key, Group: group, Label: label, Unit: unit, Values: values})
	}
	add("cpu.total", "cpu", "CPU", "percent", 6)
	add("memory.used", "memory", "Used", "bytes", 180*1024*1024)
	add("net.rx", "network", "Received", "bytes_per_second", 60000)
	add("net.tx", "network", "Sent", "bytes_per_second", 140000)
	add("disk.read_bytes", "disk", "Read", "bytes_per_second", 30000)
	add("disk.write_bytes", "disk", "Write", "bytes_per_second", 18000)
	start := now.UTC().Truncate(tier.Step).Add(-time.Duration(tier.Points-1) * tier.Step)
	return protocol.StatsHistory{Object: "app", ID: a.Application.ID, HostID: hostID, Range: span, StepSeconds: int(tier.Step / time.Second), Start: start, Series: series}, true
}

// backupFolders are the folders a backup of the application would read.
func (d *demoApps) backupFolders(a protocol.AppStatus, p demoPackage) []protocol.AppBackupFolder {
	out := []protocol.AppBackupFolder{}
	for _, st := range a.Application.Settings.Storage {
		folder := protocol.AppBackupFolder{Variable: st.Variable, Storage: st.Target, Path: st.Path, Size: int64(2+len(st.Variable)) * int64(GiB)}
		for _, f := range p.fields {
			if f.Variable == st.Variable {
				folder.Label, folder.ContainerPath = f.Label, f.Path
			}
		}
		if st.Target == protocol.AppStorageHost {
			folder.HostID = a.Hosts[0]
		} else {
			folder.StorageID, folder.StorageName = st.Target, "media share"
		}
		out = append(out, folder)
	}
	return out
}

// screenshot draws a fictional window in the package's colour; the nth one differs in layout.
func (p demoPackage) screenshot(n int) []byte {
	accent := color.RGBA{0x55, 0x55, 0x55, 0xff}
	fmt.Sscanf(p.color, "#%02x%02x%02x", &accent.R, &accent.G, &accent.B)
	img := image.NewRGBA(image.Rect(0, 0, 960, 600))
	fill := func(r image.Rectangle, c color.Color) { draw.Draw(img, r, &image.Uniform{c}, image.Point{}, draw.Src) }
	fill(img.Bounds(), color.RGBA{0xf4, 0xf5, 0xf7, 0xff})
	fill(image.Rect(0, 0, 960, 56), accent)
	fill(image.Rect(0, 56, 200, 600), color.RGBA{0xe6, 0xe8, 0xec, 0xff})
	for i := range 6 {
		fill(image.Rect(24, 88+i*40, 160, 104+i*40), color.RGBA{0xc8, 0xcc, 0xd3, 0xff})
	}
	columns := 2 + n%3
	width := (960 - 232 - (columns-1)*16) / columns
	for i := range columns * 2 {
		x, y := 232+(i%columns)*(width+16), 88+(i/columns)*240
		fill(image.Rect(x, y, x+width, y+220), color.White)
		fill(image.Rect(x+16, y+16, x+width-16, y+140), color.RGBA{accent.R/2 + 0x70, accent.G/2 + 0x70, accent.B/2 + 0x70, 0xff})
		fill(image.Rect(x+16, y+160, x+width*2/3, y+176), color.RGBA{0xad, 0xb5, 0xbd, 0xff})
	}
	var b bytes.Buffer
	_ = png.Encode(&b, img)
	return b.Bytes()
}

// appsRead answers GET /clusters/{id}/apps and the reads below it.
func (s *Server) appsRead(w http.ResponseWriter, r *http.Request, clusterID string, parts []string) {
	d := s.fixtures.apps
	view := d.views[clusterID]
	if len(parts) == 0 {
		reply(w, 200, view)
		return
	}
	if len(parts) == 1 && parts[0] == "usage" {
		if r.URL.RawQuery != "" {
			fail(w, 400, "usage does not accept query parameters")
			return
		}
		out := protocol.ApplicationUsageSummary{ClusterID: clusterID, Applications: map[string]protocol.CurrentUsage{}}
		for _, a := range view.Applications {
			var cpu float64
			var memory uint64
			for _, h := range view.Hosts {
				for _, c := range d.usage(h.HostID).Containers {
					if c.Stack == a.Application.StackName() {
						cpu += *c.CPUPercent
						memory += *c.MemoryUsedBytes
					}
				}
			}
			out.Applications[a.Application.ID] = protocol.CurrentUsage{ObservedAt: d.now, ValidUntil: d.now.Add(time.Minute), CPUPercent: &cpu, MemoryUsedBytes: &memory}
		}
		reply(w, 200, out)
		return
	}
	if len(parts) == 1 && parts[0] == "catalogue" {
		reply(w, 200, d.catalogue)
		return
	}
	if len(parts) == 4 && parts[0] == "catalogue" && parts[1] == "logos" {
		p, ok := demoPackageByID(parts[3])
		if parts[2] != protocol.OfficialCatalogueID || !ok {
			fail(w, 404, "logo not found")
			return
		}
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "private, max-age=3600")
		w.Header().Set("Content-Security-Policy", "sandbox")
		w.WriteHeader(200)
		_, _ = w.Write(p.logo())
		return
	}
	if len(parts) == 5 && parts[0] == "catalogue" && parts[3] == "screenshots" {
		p, ok := demoPackageByID(parts[2])
		n, err := strconv.Atoi(strings.TrimSuffix(parts[4], ".png"))
		if parts[1] != protocol.OfficialCatalogueID || !ok || err != nil || !strings.HasSuffix(parts[4], ".png") || n < 1 || n > p.screenshots {
			fail(w, 404, "no such screenshot")
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "private, max-age=3600")
		w.WriteHeader(200)
		_, _ = w.Write(p.screenshot(n))
		return
	}
	app, p, ok := d.find(clusterID, parts[0])
	if !ok || len(parts) != 2 {
		fail(w, 404, "demo API route not found")
		return
	}
	switch parts[1] {
	case "logs":
		q := protocol.AppsQuery{ApplicationID: app.Application.ID, Lines: 200, Service: r.URL.Query().Get("service")}
		if raw := r.URL.Query().Get("lines"); raw != "" {
			var err error
			if q.Lines, err = strconv.Atoi(raw); err != nil {
				fail(w, 400, "lines must be a number")
				return
			}
		}
		if raw := r.URL.Query().Get("since"); raw != "" {
			var err error
			if q.Since, err = time.Parse(time.RFC3339, raw); err != nil {
				fail(w, 400, "since must be an RFC 3339 time")
				return
			}
		}
		if err := q.Valid(protocol.AppsRequestLogs); err != nil {
			fail(w, 400, err.Error())
			return
		}
		var lines []string
		for _, l := range d.logs[app.Application.ID] {
			if (q.Service == "" || l.service == q.Service) && !l.at.Before(q.Since) {
				lines = append(lines, l.at.Format(time.RFC3339Nano)+" "+l.text+"\n")
			}
		}
		reply(w, 200, row{"logs": strings.Join(lines[max(0, len(lines)-q.Lines):], "")})
	case "backup-folders":
		reply(w, 200, d.backupFolders(app, p))
	default:
		fail(w, 404, "demo API route not found")
	}
}

// appsQueryPath reports the applications reads asked with a POST body: the describe form and
// file listings.
func appsQueryPath(path string) bool {
	parts := strings.Split(strings.TrimPrefix(path, "/api/v1/"), "/")
	return strings.HasPrefix(path, "/api/v1/clusters/") && len(parts) >= 4 && parts[2] == "apps" &&
		(len(parts) == 4 && parts[3] == "describe" || len(parts) == 5 && parts[4] == "files")
}

// appsQuery answers those reads from the fixtures; it changes nothing.
func (s *Server) appsQuery(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/"), "/")
	clusterID, d := parts[1], s.fixtures.apps
	view, known := d.views[clusterID]
	if !known {
		fail(w, 404, "cluster not found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if parts[3] == "describe" {
		var q protocol.AppsQuery
		if decoder.Decode(&q) != nil {
			fail(w, 400, "invalid JSON request")
			return
		}
		if err := q.Valid(protocol.AppsRequestDescribe); err != nil {
			fail(w, 400, err.Error())
			return
		}
		switch {
		case q.AppID != "":
			p, ok := demoPackageByID(q.AppID)
			if !ok {
				fail(w, 409, "the catalogue has no such app")
				return
			}
			reply(w, 200, d.form(clusterID, p, nil, q.Settings, ""))
		case q.ApplicationID != "":
			app, p, ok := d.find(clusterID, q.ApplicationID)
			for _, k := range view.Kept {
				if k.Application.ID == q.ApplicationID {
					app.Application, ok = k.Application, true
					if p, ok = demoPackageByID(k.Application.Source.AppID); !ok {
						p, ok = printRelay, true
					}
				}
			}
			if !ok {
				fail(w, 409, "no such application")
				return
			}
			form := d.form(clusterID, p, &app.Application.Settings, q.Settings, app.Application.ID)
			form.Version = app.Application.Source.Version
			reply(w, 200, form)
		default:
			form := d.form(clusterID, demoPackage{name: "Custom application", version: "1.0.0", services: []string{"app"}}, nil, q.Settings, "")
			form.Warnings = append(form.Warnings, "The demo does not read pasted files; this form is a fixed example.")
			reply(w, 200, form)
		}
		return
	}
	var files protocol.AppFilesRequest
	if decoder.Decode(&files) != nil {
		fail(w, 400, "invalid JSON request")
		return
	}
	if err := (protocol.AppsQuery{ApplicationID: parts[3], Files: &files}).Valid(protocol.AppsRequestFiles); err != nil {
		fail(w, 400, err.Error())
		return
	}
	app, _, ok := d.find(clusterID, parts[3])
	if !ok {
		fail(w, 409, "no such application")
		return
	}
	volumes := []string{}
	for _, st := range app.Application.Settings.Storage {
		volumes = append(volumes, st.Variable)
	}
	slices.Sort(volumes)
	modified := d.now.Add(-26 * time.Hour).Truncate(time.Minute).UTC()
	folders := map[string][]protocol.StorageFileEntry{
		"":       {{Name: "config", Type: "directory", Modified: modified}, {Name: "logs", Type: "directory", Modified: modified}, {Name: "settings.yaml", Type: "file", Size: 2048, Modified: modified}},
		"config": {{Name: "app.conf", Type: "file", Size: 912, Modified: modified}},
		"logs":   {{Name: "today.log", Type: "file", Size: 48213, Modified: d.now.Add(-time.Minute).Truncate(time.Minute).UTC()}},
	}
	switch entries, found := folders[files.Path]; {
	case files.Operation == "volumes":
		reply(w, 200, protocol.AppFilesResult{Volumes: volumes})
	case files.Operation != "list":
		fail(w, 403, "Read-only simulated demo: folders can be listed, but files cannot be opened or changed.")
	case !slices.Contains(volumes, files.Volume):
		fail(w, 409, "no such declared persistent storage volume")
	case !found:
		fail(w, 409, "no such folder")
	default:
		reply(w, 200, protocol.AppFilesResult{Entries: entries})
	}
}

// hostApps answers GET /hosts/{id}/apps/usage and /hosts/{id}/apps/{app_id}/stats.
func (s *Server) hostApps(w http.ResponseWriter, r *http.Request, host row, parts []string) {
	d := s.fixtures.apps
	if len(parts) == 1 && parts[0] == "usage" {
		reply(w, 200, d.usage(host["id"].(string)))
		return
	}
	if len(parts) != 2 || parts[1] != "stats" {
		fail(w, 404, "demo API route not found")
		return
	}
	span := r.URL.Query().Get("range")
	tier, ok := protocol.StatsRanges[span]
	switch {
	case span == "live":
		fail(w, 400, "applications have no realtime history; use 10m, 24h, 30d or 1y")
		return
	case !ok:
		fail(w, 400, "range must be live, 10m, 24h, 30d or 1y")
		return
	}
	app, _, found := d.find(host["cluster_id"].(string), parts[0])
	history, kept := d.history(host["id"].(string), app, span, tier, s.now())
	if !found || !kept {
		fail(w, 404, "the host has no usage history for this application")
		return
	}
	reply(w, 200, history)
}
