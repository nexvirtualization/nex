// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"encoding/json"
	"net"
	"reflect"
	"strings"
	"testing"
)

func TestAppDNSName(t *testing.T) {
	for name, want := range map[string]string{
		"Radarr":                "radarr",
		" IT Tools / Home ":     "it-tools-home",
		"İT Tools":              "t-tools",
		"日本語":                   "app",
		strings.Repeat("a", 70): strings.Repeat("a", 63),
	} {
		if got := AppDNSName(name); got != want {
			t.Errorf("%q: got %q, want %q", name, got, want)
		}
	}
}

// Storage names become folders of the share relay: an extra folder's name is checked like a
// package storage name, and no name repeats.
func TestAppSettingsStorageNames(t *testing.T) {
	base := func() AppSettings {
		return AppSettings{Name: "Notes", Copies: 1, Storage: []AppStorage{{Variable: "DATA", Target: AppStorageHost}}}
	}
	if err := base().Valid(); err != nil {
		t.Fatal(err)
	}
	for name, mount := range map[string]AppMount{
		"traversal": {Service: "web", Path: "/x", Storage: AppStorage{Variable: "../../etc", Target: "nfs-1"}},
		"slash":     {Service: "web", Path: "/x", Storage: AppStorage{Variable: "a/b", Target: "nfs-1"}},
		"empty":     {Service: "web", Path: "/x", Storage: AppStorage{Target: "nfs-1"}},
		"repeated":  {Service: "web", Path: "/x", Storage: AppStorage{Variable: "data", Target: "nfs-1"}},
	} {
		s := base()
		s.Advanced.Mounts = []AppMount{mount}
		if s.Valid() == nil {
			t.Errorf("%s: accepted %+v", name, mount)
		}
	}
}

// Old source settings cannot disable or redirect the fixed catalogue, and are not retained.
func TestAppsCatalogueIsFixed(t *testing.T) {
	want := []CatalogueSource{{ID: OfficialCatalogueID, Name: "Nex catalogue", URL: "https://raw.githubusercontent.com/nexvirtualization/nex-catalogue/published/v1/", Official: true}}
	for _, record := range []string{
		`{}`,
		`{"generation":7,"catalogues":[]}`,
		`{"catalogues":[{"id":"official","url":"https://example.com/catalogue/","public_key":"old","official":true}]}`,
		`{"catalogues":[{"id":"external","url":"https://example.com/catalogue/"}]}`,
	} {
		var a ClusterApps
		if err := json.Unmarshal([]byte(record), &a); err != nil {
			t.Fatal(err)
		}
		if got := a.Sources(); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: sources = %+v", record, got)
		}
		a.Sources()[0].URL = "https://example.com/"
		if !reflect.DeepEqual(a.Sources(), want) {
			t.Fatal("a caller mutated the official source")
		}
		b, err := json.Marshal(a)
		if err != nil || strings.Contains(string(b), "catalogues") {
			t.Fatalf("retained old source setting: %s, %v", b, err)
		}
	}
	if err := (AppsCommand{ClusterID: "cluster-1"}).Valid("apps-catalogues"); err == nil {
		t.Fatal("accepted removed source mutation command")
	}
}

func TestAppsOnlyOfficialCataloguePackages(t *testing.T) {
	for _, id := range []string{OfficialCatalogueID, "external", "", "../official", "https://example.com"} {
		for _, app := range []string{"notes", "../notes", ""} {
			want := id == OfficialCatalogueID && app == "notes"
			cmd := AppsCommand{ClusterID: "cluster-1", Source: AppSource{Kind: AppSourceCatalogue, CatalogueID: id, AppID: app}, Settings: &AppSettings{Name: "Notes", Copies: 1}}
			if err := cmd.Valid(AppInstallKind); (err == nil) != want {
				t.Errorf("install %q/%q: %v", id, app, err)
			}
			for _, action := range []string{AppsRequestDescribe, AppsRequestAsset} {
				q := AppsQuery{CatalogueID: id, AppID: app}
				if action == AppsRequestAsset {
					q.Path = "screenshots/notes.png"
				}
				if err := q.Valid(action); (err == nil) != want {
					t.Errorf("%s %q/%q: %v", action, id, app, err)
				}
			}
		}
	}
}

func TestAppSettingsRejectsVariableOnExtraPort(t *testing.T) {
	settings := AppSettings{
		Name:   "Notes",
		Copies: 1,
		Advanced: AppAdvanced{
			Ports: []AppPort{{Service: "web", Published: 8080, Target: 80, Variable: "PORT"}},
		},
	}
	err := settings.Valid()
	if err == nil || !strings.Contains(err.Error(), "extra port cannot set a package variable") {
		t.Fatalf("AppSettings.Valid() = %v, want package variable rejection", err)
	}
}

func TestAppFilesRequestValidation(t *testing.T) {
	for _, q := range []AppFilesRequest{
		{Operation: "volumes"}, {Operation: "list", Volume: "CONFIG"},
		{Operation: "read", Volume: "CONFIG", Path: "config/settings.json"},
		{Operation: "write", Volume: "CONFIG", Path: ".env", Content: []byte("KEY=value\n")},
		{Operation: "upload", Volume: "CONFIG", Path: "data", Content: make([]byte, AppFileBytesLimit)},
		{Operation: "write", Volume: "CONFIG", Path: "data", Overwrite: true, DestinationIdentity: "observed"},
		{Operation: "move", Volume: "CONFIG", Path: "old", Destination: "new", Identity: "observed"},
	} {
		if err := q.Valid(); err != nil {
			t.Errorf("valid %s refused: %v", q.Operation, err)
		}
	}
	for _, q := range []AppFilesRequest{
		{Operation: "read", Volume: "CONFIG"}, {Operation: "delete", Volume: "CONFIG", Identity: "observed"},
		{Operation: "read", Volume: "CONFIG", Path: "../secret"}, {Operation: "read", Volume: "CONFIG", Path: "a/../secret"},
		{Operation: "read", Volume: "CONFIG", Path: "/etc/passwd"}, {Operation: "read", Volume: "CONFIG", Path: "a\\secret"},
		{Operation: "read", Volume: "CONFIG", Path: "a\x00secret"}, {Operation: "read", Volume: "CONFIG", Path: strings.Repeat("x", 1025)},
		{Operation: "upload", Volume: "CONFIG", Path: "big", Content: make([]byte, AppFileBytesLimit+1)},
		{Operation: "copy", Volume: "CONFIG", Path: "old", Destination: "new"},
		{Operation: "move", Volume: "CONFIG", Path: "same", Destination: "same", Identity: "observed"},
		{Operation: "write", Volume: "CONFIG", Path: "data", Overwrite: true},
		{Operation: "write", Volume: "CONFIG", Path: "data", DestinationIdentity: "unconfirmed"},
		{Operation: "list", Volume: "CONFIG", Content: []byte("unexpected")},
		{Operation: "execute", Volume: "CONFIG", Path: "data"}, {Operation: "list", Volume: "../CONFIG"},
	} {
		if err := q.Valid(); err == nil {
			t.Errorf("unsafe %s accepted: %+v", q.Operation, q)
		}
	}
}

func TestApplicationHardwarePolicyValidation(t *testing.T) {
	device := VMDevice{Address: "0000:01:00.0", VendorID: "1234", DeviceID: "abcd"}
	binding := func(hosts ...HAApplicationHardwareHost) HAApplicationHardware {
		return HAApplicationHardware{ApplicationID: "11111111-1111-1111-1111-111111111111", Service: "media", Hosts: hosts}
	}
	for name, tc := range map[string]struct {
		hosts []HAApplicationHardwareHost
		valid bool
	}{
		"exact replacement and explicit software fallback": {[]HAApplicationHardwareHost{{HostID: "host-a", Mode: AppHardwareDevices, Devices: []VMDevice{device}}, {HostID: "host-b", Mode: AppHardwareNone}, {HostID: "host-c", Mode: AppHardwareDisallow}}, true},
		"no allowed hosts":                              {nil, true},
		"device mode must select a device":              {[]HAApplicationHardwareHost{{HostID: "host-a", Mode: AppHardwareDevices}}, false},
		"software fallback must not retain a selection": {[]HAApplicationHardwareHost{{HostID: "host-a", Mode: AppHardwareNone, Devices: []VMDevice{device}}}, false},
		"excluded host must not retain a selection":     {[]HAApplicationHardwareHost{{HostID: "host-a", Mode: AppHardwareDisallow, Devices: []VMDevice{device}}}, false},
		"unknown mode":                                  {[]HAApplicationHardwareHost{{HostID: "host-a", Mode: "automatic"}}, false},
		"ambiguous host":                                {[]HAApplicationHardwareHost{{HostID: "host-a", Mode: AppHardwareNone}, {HostID: "host-a", Mode: AppHardwareDisallow}}, false},
		"invalid host":                                  {[]HAApplicationHardwareHost{{HostID: "host\na", Mode: AppHardwareNone}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			p := validPolicy("hardware")
			p.ApplicationHardware = []HAApplicationHardware{binding(tc.hosts...)}
			// Device safety applies even when automatic HA actions are off.
			ha := ClusterHA{Policies: []HAPolicy{p}}
			if err := ha.Valid(); (err == nil) != tc.valid {
				t.Fatalf("Valid() = %v; want valid %v", err, tc.valid)
			}
		})
	}
	p := validPolicy("hardware")
	p.ApplicationHardware = []HAApplicationHardware{binding(HAApplicationHardwareHost{HostID: "host-a", Mode: AppHardwareNone})}
	second := validPolicy("other")
	second.ApplicationHardware = p.ApplicationHardware
	if err := (ClusterHA{Policies: []HAPolicy{p, second}}).Valid(); err == nil {
		t.Fatal("two policies could choose conflicting hardware for the same application service")
	}
	second.ApplicationHardware = []HAApplicationHardware{binding()}
	second.ApplicationHardware[0].Service = "worker"
	if err := (ClusterHA{Policies: []HAPolicy{p, second}}).Valid(); err != nil {
		t.Fatalf("independent service mapping refused: %v", err)
	}
}

func TestApplicationOwnedHardwareValidation(t *testing.T) {
	pci := []VMDevice{{Address: "0000:01:00.0", VendorID: "1234", DeviceID: "abcd"}}
	usb := []VMUSBDevice{{ID: "11111111-1111-4111-8111-111111111111", Name: "Radio", Device: &USBDeviceSelector{VendorID: "1234", ProductID: "abcd"}}}
	for name, tc := range map[string]struct {
		hardware []AppHardware
		valid    bool
	}{
		"PCI only":         {[]AppHardware{{Service: "media", HostID: "host-a", Devices: pci}}, true},
		"USB only":         {[]AppHardware{{Service: "media", HostID: "host-a", USBDevices: usb}}, true},
		"no devices":       {[]AppHardware{{Service: "media", HostID: "host-a"}}, false},
		"no host":          {[]AppHardware{{Service: "media", Devices: pci}}, false},
		"repeated service": {[]AppHardware{{Service: "media", HostID: "host-a", Devices: pci}, {Service: "media", HostID: "host-b", USBDevices: usb}}, false},
		"invalid service":  {[]AppHardware{{Service: "Media", HostID: "host-a", Devices: pci}}, false},
		"invalid USB":      {[]AppHardware{{Service: "media", HostID: "host-a", USBDevices: []VMUSBDevice{{ID: "x", Name: "Radio"}}}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			s := AppSettings{Name: "Media", Copies: 1, Hardware: tc.hardware}
			if err := s.Valid(); (err == nil) != tc.valid {
				t.Fatalf("Valid() = %v; want valid %v", err, tc.valid)
			}
		})
	}
	// A replacement may be USB alone; hardware-free and excluded hosts still take no selections.
	p := validPolicy("fallback")
	p.ApplicationHardware = []HAApplicationHardware{{ApplicationID: "11111111-1111-1111-1111-111111111111", Service: "media", Hosts: []HAApplicationHardwareHost{{HostID: "host-b", Mode: AppHardwareDevices, USBDevices: usb}}}}
	if err := (ClusterHA{Policies: []HAPolicy{p}}).Valid(); err != nil {
		t.Fatal(err)
	}
	p.ApplicationHardware[0].Hosts[0].Mode = AppHardwareNone
	if (ClusterHA{Policies: []HAPolicy{p}}).Valid() == nil {
		t.Fatal("hardware-free host kept USB selections")
	}
}

func TestAppNetworkShape(t *testing.T) {
	base := func(n ...AppNetwork) AppSettings { return AppSettings{Name: "Cam", Copies: 1, Networks: n} }
	good := []AppNetwork{
		{NetworkID: AppMainLAN, Service: "web", Mode: AppNetworkStatic, Address: "192.0.2.10/24", Gateway: "192.0.2.1"},
		{NetworkID: "vlan-1", Service: "web", Mode: AppNetworkStatic, Address: "198.51.100.9/30", NoGateway: true},
		{NetworkID: "private-1", Service: "web", Mode: AppNetworkDHCP},
		{NetworkID: "vlan-2", Service: "web", Mode: AppNetworkDHCP, NoGateway: true},
	}
	if err := base(good...).Valid(); err != nil {
		t.Fatal(err)
	}
	for name, n := range map[string]AppNetwork{
		"no network":         {Service: "web", Mode: AppNetworkDHCP},
		"no service":         {NetworkID: "vlan-1", Mode: AppNetworkDHCP},
		"unknown mode":       {NetworkID: "vlan-1", Service: "web", Mode: "bootp"},
		"dhcp with address":  {NetworkID: "vlan-1", Service: "web", Mode: AppNetworkDHCP, Address: "192.0.2.10/24"},
		"dhcp with gateway":  {NetworkID: "vlan-1", Service: "web", Mode: AppNetworkDHCP, Gateway: "192.0.2.1"},
		"no prefix":          {NetworkID: "vlan-1", Service: "web", Mode: AppNetworkStatic, Address: "192.0.2.10", Gateway: "192.0.2.1"},
		"ipv6":               {NetworkID: "vlan-1", Service: "web", Mode: AppNetworkStatic, Address: "2001:db8::10/64", NoGateway: true},
		"slash 31":           {NetworkID: "vlan-1", Service: "web", Mode: AppNetworkStatic, Address: "192.0.2.10/31", NoGateway: true},
		"network address":    {NetworkID: "vlan-1", Service: "web", Mode: AppNetworkStatic, Address: "192.0.2.0/24", NoGateway: true},
		"broadcast":          {NetworkID: "vlan-1", Service: "web", Mode: AppNetworkStatic, Address: "192.0.2.255/24", NoGateway: true},
		"missing gateway":    {NetworkID: "vlan-1", Service: "web", Mode: AppNetworkStatic, Address: "192.0.2.10/24"},
		"gateway outside":    {NetworkID: "vlan-1", Service: "web", Mode: AppNetworkStatic, Address: "192.0.2.10/24", Gateway: "198.51.100.1"},
		"gateway is address": {NetworkID: "vlan-1", Service: "web", Mode: AppNetworkStatic, Address: "192.0.2.10/24", Gateway: "192.0.2.10"},
		"gateway broadcast":  {NetworkID: "vlan-1", Service: "web", Mode: AppNetworkStatic, Address: "192.0.2.10/24", Gateway: "192.0.2.255"},
		"both gateways":      {NetworkID: "vlan-1", Service: "web", Mode: AppNetworkStatic, Address: "192.0.2.10/24", Gateway: "192.0.2.1", NoGateway: true},
	} {
		if err := base(n).Valid(); err == nil {
			t.Errorf("%s: accepted %+v", name, n)
		}
	}
	if err := base(good[2], good[2]).Valid(); err == nil {
		t.Error("accepted one network twice")
	}
	if err := base(append(good, AppNetwork{NetworkID: "vlan-3", Service: "web", Mode: AppNetworkDHCP})...).Valid(); err == nil || !strings.Contains(err.Error(), "at most 4") {
		t.Errorf("accepted five networks: %v", err)
	}
}

// An attachment's hardware address is fixed by its identity, unicast, locally administered and
// clear of the VM and Docker ranges; its link names fit an interface name.
func TestAppLANIdentity(t *testing.T) {
	app := "11111111-1111-4111-8111-111111111111"
	mac := AppLANMAC(app, "vlan-1")
	hw, err := net.ParseMAC(mac)
	if err != nil || hw[0] != 0x06 || hw[0]&1 != 0 || hw[0]&2 == 0 || hw.String() != mac {
		t.Fatalf("mac %q: %v", mac, err)
	}
	if AppLANMAC(app, "vlan-1") != mac || AppLANMAC(app, "vlan-2") == mac || AppLANMAC("22222222-2222-4222-8222-222222222222", "vlan-1") == mac {
		t.Fatal("the hardware address does not follow the attachment")
	}
	if link := AppLANLink(app, "vlan-1"); len("nxa"+link) > 15 || len(link) != 10 || link == AppLANLink(app, "vlan-2") {
		t.Fatalf("link %q", link)
	}
}

func TestAppNetworkPolicyValidation(t *testing.T) {
	base := AppSettings{Name: "Reader", Copies: 1, PrimaryNetwork: "lan", Networks: []AppNetwork{{NetworkID: "lan", Service: "web", Mode: AppNetworkStatic, Address: "192.0.2.10/24", Gateway: "192.0.2.1"}, {NetworkID: "private", Service: "web", Mode: AppNetworkDHCP, NoGateway: true}}}
	if err := base.Valid(); err != nil {
		t.Fatal(err)
	}
	for _, primary := range []string{"missing", "host"} {
		s := base
		s.PrimaryNetwork = primary
		if err := s.Valid(); err == nil {
			t.Fatalf("accepted primary %q with LAN gateway", primary)
		}
	}
	s := base
	s.Networks = append([]AppNetwork(nil), base.Networks...)
	s.Networks[0].Gateway = ""
	s.Networks[0].NoGateway = true
	if err := s.Valid(); err == nil {
		t.Fatal("accepted route-less primary")
	}
	s.PrimaryNetwork = "host"
	if err := s.Valid(); err != nil {
		t.Fatal(err)
	}
	base.PrimaryNetwork = ""
	if err := base.Valid(); err != nil {
		t.Fatalf("legacy behavior rejected: %v", err)
	}
}

const overhaulAppID = "0b5f3c1e-6a2d-4f0e-9c1b-2d3e4f5a6b7c"

func TestAppsOverhaulCommandShapes(t *testing.T) {
	settings := &AppSettings{Name: "Feeds", Copies: 1}
	install := AppsCommand{ClusterID: "cluster-1", Source: AppSource{Kind: AppSourceCustom}, Compose: "services: {}", Settings: settings}
	for name, tc := range map[string]struct {
		kind string
		c    AppsCommand
		ok   bool
	}{
		"install choosing no ID":      {AppInstallKind, install, true},
		"install proposing an ID":     {AppInstallKind, func() AppsCommand { c := install; c.AppID = overhaulAppID; return c }(), true},
		"install proposing a bad ID":  {AppInstallKind, func() AppsCommand { c := install; c.AppID = "feeds"; return c }(), false},
		"rebalance":                   {AppRebalanceKind, AppsCommand{ClusterID: "cluster-1", AppID: overhaulAppID}, true},
		"rebalance without an app":    {AppRebalanceKind, AppsCommand{ClusterID: "cluster-1"}, false},
		"reinstall as it was":         {AppReinstallKind, AppsCommand{ClusterID: "cluster-1", AppID: overhaulAppID}, true},
		"reinstall with settings":     {AppReinstallKind, AppsCommand{ClusterID: "cluster-1", AppID: overhaulAppID, Settings: settings}, true},
		"reinstall with bad settings": {AppReinstallKind, AppsCommand{ClusterID: "cluster-1", AppID: overhaulAppID, Settings: &AppSettings{Name: "Feeds"}}, false},
	} {
		if err := tc.c.Valid(tc.kind); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAppRedundancyValidation(t *testing.T) {
	good := AppRedundancy{MaxPerHost: 1,
		Update:    AppUpdatePolicy{Order: AppUpdateStartFirst, Parallelism: 1, DelaySeconds: 10, MonitorSeconds: 30, FailureAction: AppUpdateRollback},
		Restart:   AppRestartPolicy{Condition: AppRestartOnFailure, DelaySeconds: 5, MaxAttempts: 3, WindowSeconds: 120},
		Health:    []AppHealthCheck{{Service: "web", HTTPPath: "/health", Port: 8080, IntervalSeconds: 30}, {Service: "db", Command: "pg_isready"}, {Service: "worker", Disable: true}},
		Resources: []AppResources{{Service: "web", CPUMillis: 1500, MemoryMiB: 512, ReserveCPUMillis: 250, ReserveMemoryMiB: 256}},
	}
	for name, tc := range map[string]struct {
		edit func(*AppRedundancy)
		want string
	}{
		"defaults":           {func(r *AppRedundancy) { *r = AppRedundancy{} }, ""},
		"every choice":       {func(*AppRedundancy) {}, ""},
		"copies per host":    {func(r *AppRedundancy) { r.MaxPerHost = AppMaxCopies + 1 }, "copies per host"},
		"update order":       {func(r *AppRedundancy) { r.Update.Order = "sideways" }, "update order"},
		"failure action":     {func(r *AppRedundancy) { r.Update.FailureAction = "retry" }, "roll back"},
		"update delay":       {func(r *AppRedundancy) { r.Update.DelaySeconds = -1 }, "update delay"},
		"restart condition":  {func(r *AppRedundancy) { r.Restart.Condition = "always" }, "on-failure"},
		"restart attempts":   {func(r *AppRedundancy) { r.Restart.MaxAttempts = 101 }, "attempts"},
		"repeated check":     {func(r *AppRedundancy) { r.Health = append(r.Health, AppHealthCheck{Service: "web"}) }, "different service"},
		"command and path":   {func(r *AppRedundancy) { r.Health[0].Command = "true" }, "not both"},
		"path without port":  {func(r *AppRedundancy) { r.Health[0].Port = 0 }, "container port"},
		"port without path":  {func(r *AppRedundancy) { r.Health[1].Port = 80 }, "container port"},
		"relative path":      {func(r *AppRedundancy) { r.Health[0].HTTPPath = "health" }, "starts with /"},
		"control character":  {func(r *AppRedundancy) { r.Health[1].Command = "true\n" }, "printable ASCII"},
		"off with a command": {func(r *AppRedundancy) { r.Health[2].Command = "true" }, "turned off"},
		"check timeout":      {func(r *AppRedundancy) { r.Health[0].TimeoutSeconds = 601 }, "timeout"},
		"tiny CPU":           {func(r *AppRedundancy) { r.Resources[0].CPUMillis = 5 }, "CPU"},
		"tiny memory":        {func(r *AppRedundancy) { r.Resources[0].MemoryMiB = 1 }, "memory"},
		"reservation above":  {func(r *AppRedundancy) { r.Resources[0].ReserveMemoryMiB = 1024 }, "more than its limit"},
		"repeated resources": {func(r *AppRedundancy) { r.Resources = append(r.Resources, AppResources{Service: "web"}) }, "different service"},
		"unnamed service":    {func(r *AppRedundancy) { r.Resources[0].Service = "" }, "different service"},
	} {
		r := good
		r.Health = append([]AppHealthCheck{}, good.Health...)
		r.Resources = append([]AppResources{}, good.Resources...)
		tc.edit(&r)
		err := AppSettings{Name: "Feeds", Copies: 2, Redundancy: &r}.Valid()
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	if (AppSettings{Name: "Feeds", Copies: 1, IgnoredUpdate: "1.2"}).Valid() == nil {
		t.Error("an ignored update that is not a package digest was accepted")
	}
	if err := (AppSettings{Name: "Feeds", Copies: 1, IgnoredUpdate: strings.Repeat("ab", 32)}).Valid(); err != nil {
		t.Error(err)
	}
	// Defaults travel as an empty object, so the record stays small.
	b, _ := json.Marshal(AppSettings{Name: "Feeds", Copies: 1, Redundancy: &AppRedundancy{}})
	if !strings.Contains(string(b), `"redundancy":{}`) {
		t.Fatal(string(b))
	}
}

func TestAppLogFiltersAndFollow(t *testing.T) {
	logs := AppsQuery{ApplicationID: overhaulAppID, Lines: 10, Service: "web"}
	if err := logs.Valid(AppsRequestLogs); err != nil {
		t.Fatal(err)
	}
	logs.Service = "web; id"
	if logs.Valid(AppsRequestLogs) == nil {
		t.Fatal("a malformed service was accepted")
	}
	for name, tc := range map[string]struct {
		a  AppConsole
		ok bool
	}{
		"follow all":          {AppConsole{AppID: overhaulAppID, Logs: &AppLogFollow{}}, true},
		"follow a service":    {AppConsole{AppID: overhaulAppID, Logs: &AppLogFollow{Service: "web", Lines: AppLogLinesLimit}}, true},
		"too many lines":      {AppConsole{AppID: overhaulAppID, Logs: &AppLogFollow{Lines: AppLogLinesLimit + 1}}, false},
		"bad service":         {AppConsole{AppID: overhaulAppID, Logs: &AppLogFollow{Service: "../web"}}, false},
		"logs and a task":     {AppConsole{AppID: overhaulAppID, Task: "abc", Logs: &AppLogFollow{}}, false},
		"logs and a user":     {AppConsole{AppID: overhaulAppID, User: "root", Logs: &AppLogFollow{}}, false},
		"logs without an app": {AppConsole{Logs: &AppLogFollow{}}, false},
	} {
		if err := tc.a.Valid(); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAppRuntimeSettingsValidation(t *testing.T) {
	for name, tc := range map[string]struct {
		res  AppResources
		want string
	}{
		"every choice":            {AppResources{Service: "web", MemoryMiB: 512, SharedMemoryMiB: 512, OpenFiles: 65536, StopSeconds: 3600, Init: true}, ""},
		"bounds":                  {AppResources{Service: "web", SharedMemoryMiB: 16384, OpenFiles: 1024, StopSeconds: 1}, ""},
		"shared memory too large": {AppResources{Service: "web", SharedMemoryMiB: 16385}, "shared memory"},
		"negative shared memory":  {AppResources{Service: "web", SharedMemoryMiB: -1}, "shared memory"},
		"above the memory limit":  {AppResources{Service: "web", MemoryMiB: 256, SharedMemoryMiB: 257}, "memory limit"},
		"too few open files":      {AppResources{Service: "web", OpenFiles: 1023}, "open files"},
		"too many open files":     {AppResources{Service: "web", OpenFiles: 1048577}, "open files"},
		"stop wait too long":      {AppResources{Service: "web", StopSeconds: 3601}, "before stopping"},
		"negative stop wait":      {AppResources{Service: "web", StopSeconds: -1}, "before stopping"},
	} {
		err := AppSettings{Name: "Feeds", Copies: 1, Redundancy: &AppRedundancy{Resources: []AppResources{tc.res}}}.Valid()
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}

func TestAppLookupSettingsValidation(t *testing.T) {
	dns := func(service string, addresses ...string) []AppDNSServer {
		var out []AppDNSServer
		for _, a := range addresses {
			out = append(out, AppDNSServer{Service: service, Address: a})
		}
		return out
	}
	hosts := func(n int) []AppExtraHost {
		var out []AppExtraHost
		for i := range n {
			out = append(out, AppExtraHost{Service: "web", Name: "host" + strings.Repeat("x", i) + ".example.com", Address: "192.0.2.1"})
		}
		return out
	}
	for name, tc := range map[string]struct {
		a    AppAdvanced
		want string
	}{
		"servers":                 {AppAdvanced{DNSServers: append(dns("web", "192.0.2.53", "2001:db8::53", "198.51.100.53"), dns("db", "192.0.2.53")...)}, ""},
		"four servers":            {AppAdvanced{DNSServers: dns("web", "192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4")}, "up to 3 DNS servers"},
		"server name":             {AppAdvanced{DNSServers: dns("web", "dns.example.com")}, "IPv4 or IPv6"},
		"server with a zone":      {AppAdvanced{DNSServers: dns("web", "fe80::1%eth0")}, "IPv4 or IPv6"},
		"server without service":  {AppAdvanced{DNSServers: dns("", "192.0.2.53")}, "DNS servers"},
		"hosts":                   {AppAdvanced{ExtraHosts: []AppExtraHost{{Service: "web", Name: "NAS.example.com", Address: "2001:db8::10"}, {Service: "web", Name: "printer", Address: "192.0.2.9"}}}, ""},
		"32 hosts":                {AppAdvanced{ExtraHosts: hosts(32)}, ""},
		"33 hosts":                {AppAdvanced{ExtraHosts: hosts(33)}, "up to 32 extra host names"},
		"bad host name":           {AppAdvanced{ExtraHosts: []AppExtraHost{{Service: "web", Name: "nas_1", Address: "192.0.2.9"}}}, "host name"},
		"host name with a colon":  {AppAdvanced{ExtraHosts: []AppExtraHost{{Service: "web", Name: "nas:1", Address: "192.0.2.9"}}}, "host name"},
		"host address a name":     {AppAdvanced{ExtraHosts: []AppExtraHost{{Service: "web", Name: "nas", Address: "nas.example.com"}}}, "IPv4 or IPv6"},
		"host given twice":        {AppAdvanced{ExtraHosts: []AppExtraHost{{Service: "web", Name: "nas", Address: "192.0.2.9"}, {Service: "web", Name: "NAS", Address: "192.0.2.10"}}}, "given twice"},
		"same host, two services": {AppAdvanced{ExtraHosts: []AppExtraHost{{Service: "web", Name: "nas", Address: "192.0.2.9"}, {Service: "db", Name: "nas", Address: "192.0.2.9"}}}, ""},
	} {
		err := AppSettings{Name: "Feeds", Copies: 1, Advanced: tc.a}.Valid()
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}
