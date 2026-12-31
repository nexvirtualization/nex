// SPDX-License-Identifier: AGPL-3.0-only
package apps

import (
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// withSharedMemory is a package whose services already mount /dev/shm and set their own lookups.
const withSharedMemory = `x-nex:
  name: Notes
  summary: Shared notes
  category: productivity
  primary_service: web
  options:
    DATA: Database storage
services:
  web:
    image: example/notes:1.2.3
    dns: 203.0.113.53
    extra_hosts: ["old.example.com:203.0.113.1"]
    ulimits:
      nofile: 1024
    volumes:
      - type: tmpfs
        target: /dev/shm
  db:
    image: postgres:17.0
    tmpfs: /dev/shm
    dns: [203.0.113.53]
    volumes: ["${DATA}:/var/lib/postgresql/data", "/dev/shm"]
`

func runtimeSettings(resources ...protocol.AppResources) protocol.AppSettings {
	return protocol.AppSettings{Name: "Notes", Copies: 1, Storage: []protocol.AppStorage{{Variable: "DATA", Target: "nas1"}},
		Redundancy: &protocol.AppRedundancy{Resources: resources}}
}

func TestRenderRuntimeLimits(t *testing.T) {
	got := render(t, withSharedMemory, runtimeSettings(protocol.AppResources{Service: "web", MemoryMiB: 512, SharedMemoryMiB: 256, OpenFiles: 65536, StopSeconds: 30, Init: true}), "h1")
	for key, want := range map[string]string{
		"web:volumes":                 "- type: tmpfs\n  target: /dev/shm\n  tmpfs:\n    size: 268435456",
		"web:ulimits.nofile.soft":     "65536",
		"web:ulimits.nofile.hard":     "65536",
		"web:stop_grace_period":       "30s",
		"web:init":                    "true",
		"web:deploy.resources.limits": "memory: 512M",
		// The service without the settings keeps the package's.
		"db:tmpfs":             "/dev/shm",
		"db:stop_grace_period": "",
		"db:init":              "",
		"db:ulimits":           "",
	} {
		service, path, _ := strings.Cut(key, ":")
		if v := at(t, got, service, strings.Split(path, ".")...); v != want {
			t.Errorf("%s = %q, want %q", key, v, want)
		}
	}
	if v := at(t, got, "db", "volumes"); !strings.Contains(v, `"/dev/shm"`) {
		t.Errorf("db volumes = %q", v)
	}
	if again := render(t, withSharedMemory, runtimeSettings(protocol.AppResources{Service: "web", MemoryMiB: 512, SharedMemoryMiB: 256, OpenFiles: 65536, StopSeconds: 30, Init: true}), "h1"); again != got {
		t.Error("rendering twice gave two files")
	}

	// Every /dev/shm mount of the service is replaced, in either form; its folders stay.
	got = render(t, withSharedMemory, runtimeSettings(protocol.AppResources{Service: "db", SharedMemoryMiB: 1}), "h1")
	if v := at(t, got, "db", "tmpfs"); v != "" {
		t.Errorf("db tmpfs = %q", v)
	}
	volumes := at(t, got, "db", "volumes")
	if strings.Count(volumes, "/dev/shm") != 1 || !strings.Contains(volumes, "size: 1048576") || !strings.Contains(volumes, "/var/lib/postgresql/data") {
		t.Errorf("db volumes = %q", volumes)
	}
	if v := at(t, got, "web", "volumes"); v != "- type: tmpfs\n  target: /dev/shm" {
		t.Errorf("web volumes = %q", v)
	}
}

func TestRenderLookups(t *testing.T) {
	s := runtimeSettings()
	s.Advanced.DNSServers = []protocol.AppDNSServer{{Service: "web", Address: "192.0.2.53"}, {Service: "web", Address: "2001:db8::53"}}
	s.Advanced.ExtraHosts = []protocol.AppExtraHost{{Service: "web", Name: "nas.example.com", Address: "2001:db8::10"}, {Service: "web", Name: "printer", Address: "192.0.2.9"}}
	got := render(t, withSharedMemory, s, "h1")
	for key, want := range map[string]string{
		"web:dns":         "- 192.0.2.53\n- 2001:db8::53",
		"web:extra_hosts": "- nas.example.com:2001:db8::10\n- printer:192.0.2.9",
		// Only the services named are changed.
		"db:dns":         "[203.0.113.53]",
		"db:extra_hosts": "",
	} {
		service, path, _ := strings.Cut(key, ":")
		if v := at(t, got, service, path); v != want {
			t.Errorf("%s = %q, want %q", key, v, want)
		}
	}
	if again := render(t, withSharedMemory, s, "h1"); again != got {
		t.Error("rendering twice gave two files")
	}

	s.Advanced.ExtraHosts = []protocol.AppExtraHost{{Service: "cache", Name: "nas", Address: "192.0.2.9"}}
	if _, err := Render(RenderInput{Compose: withSharedMemory, AppID: id, Settings: s, Hosts: []string{"h1"}}); err == nil || !strings.Contains(err.Error(), "no service cache") {
		t.Fatalf("an unknown service was accepted: %v", err)
	}
}

// Shared memory counts against the copy's memory, so it cannot be above the limit the service
// runs with: the operator's, or the package's own when the operator set none.
func TestRenderRefusesSharedMemoryAboveTheMemoryLimit(t *testing.T) {
	for limit, fits := range map[string]map[int]bool{
		"128M":      {128: true, 129: false},
		"1.5GiB":    {1536: true, 1537: false},
		"134217728": {128: true, 129: false},
		"1g":        {1024: true, 1025: false},
	} {
		compose := strings.Replace(withSharedMemory, "    dns: 203.0.113.53\n", "    dns: 203.0.113.53\n    deploy:\n      resources:\n        limits:\n          memory: "+limit+"\n", 1)
		for size, want := range fits {
			_, err := Render(RenderInput{Compose: compose, AppID: id, Settings: runtimeSettings(protocol.AppResources{Service: "web", SharedMemoryMiB: size}), Hosts: []string{"h1"}})
			if (err == nil) != want || err != nil && !strings.Contains(err.Error(), "shared memory for web is more than its memory limit of "+limit) {
				t.Errorf("%d MiB in %s: %v", size, limit, err)
			}
		}
	}
	// The operator's own limit replaces the package's.
	compose := strings.Replace(withSharedMemory, "    dns: 203.0.113.53\n", "    dns: 203.0.113.53\n    deploy: {resources: {limits: {memory: 128M}}}\n", 1)
	if _, err := Render(RenderInput{Compose: compose, AppID: id, Settings: runtimeSettings(protocol.AppResources{Service: "web", MemoryMiB: 512, SharedMemoryMiB: 256}), Hosts: []string{"h1"}}); err != nil {
		t.Fatal(err)
	}
}
