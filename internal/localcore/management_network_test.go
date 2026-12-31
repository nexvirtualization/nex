// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// callLocalOn serves one local API request as a listener at local accepted it from remote. The
// addresses matter: whether a served call is evidence that a staged management network change
// carries traffic depends entirely on which socket carried it.
func callLocalOn(s *Service, local, remote, cookie, csrf string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "https://core.test/api/local/v1/host", bytes.NewReader(nil))
	r.TLS = &tls.ConnectionState{}
	r.Header.Set("Origin", "https://core.test")
	r.Header.Set("X-CSRF-Token", csrf)
	r.RemoteAddr = remote
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: "__Host-nex_local_session", Value: cookie})
	}
	addr, err := net.ResolveTCPAddr("tcp", local)
	if err != nil {
		panic(err)
	}
	// What net/http itself puts on a served request's context for the accepting listener.
	r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, net.Addr(addr)))
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

// If the Controller is unreachable, an authenticated local API call can prove
// reachability only from a remote caller through the management bridge's address.
// Loopback and an unchanged second NIC could both work even if the change failed.
func TestAuthenticatedLocalCallRecordsManagementConnectivity(t *testing.T) {
	s, cfg := testService(t)
	if err := os.MkdirAll(cfg.AgentStateDir, 0700); err != nil {
		t.Fatal(err)
	}
	applied := time.Now().UTC().Add(-time.Minute)
	path := filepath.Join(cfg.AgentStateDir, "network/management-network.json")
	os.MkdirAll(filepath.Dir(path), 0700)
	plant := func(t *testing.T) {
		t.Helper()
		b, err := json.Marshal(vmhost.ManagementNetworkRecord{
			OperationID: "op-1", Revision: 1, Stage: protocol.ManagementNetworkApplied,
			Spec:          protocol.ManagementNetworkSpec{Interfaces: []protocol.ManagementNIC{{Name: "nex0", MAC: "52:54:00:12:34:56", Mode: "static", Address: "192.0.2.10/24", Gateway: "192.0.2.1", Management: true}}},
			WindowSeconds: 600, AppliedAt: applied, Deadline: applied.Add(10 * time.Minute), UpdatedAt: applied,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}

	plant(t)
	// An unauthenticated call proves nothing about the operator's reachability.
	if w := callLocalOn(s, "192.0.2.10:8443", "192.0.2.200:40000", "", ""); w.Code != 401 {
		t.Fatalf("unauthenticated host call: %d %s", w.Code, w.Body)
	}
	if read(t, path).ConnectivityKind != "" {
		t.Fatal("a rejected call was recorded as connectivity")
	}
	cookie, csrf := loginLocal(t, s)

	for name, tc := range map[string]struct {
		local, remote string
		counts        bool
	}{
		"the host console on loopback":             {"127.0.0.1:8443", "127.0.0.1:40000", false},
		"the management address, from itself":      {"192.0.2.10:8443", "127.0.0.1:40000", false},
		"a second, unchanged NIC":                  {"198.51.100.5:8443", "192.0.2.200:40000", false},
		"the management address, from the network": {"192.0.2.10:8443", "192.0.2.200:40000", true},
	} {
		t.Run(name, func(t *testing.T) {
			plant(t)
			if w := callLocalOn(s, tc.local, tc.remote, cookie, csrf); w.Code != 200 {
				t.Fatalf("host call: %d %s", w.Code, w.Body)
			}
			observed := read(t, path)
			if !tc.counts {
				if observed.ConnectivityKind != "" {
					t.Fatalf("a call that proves nothing was recorded as connectivity: %+v", observed)
				}
				return
			}
			if observed.ConnectivityKind != "local-api" || observed.ConnectivityAt.Before(applied) {
				t.Fatalf("the served call was not recorded as connectivity: %+v", observed)
			}
		})
	}
}

func read(t *testing.T, path string) vmhost.ManagementNetworkRecord {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rec vmhost.ManagementNetworkRecord
	if err = json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	return rec
}
func TestLocalManagementSpecPreservesBondAndIPv6(t *testing.T) {
	root := t.TempDir()
	t.Cleanup(vmhost.ManagementEtcRootForTests(root))
	original := protocol.ManagementNetworkSpec{Interfaces: []protocol.ManagementNIC{{Name: "bond0", BondID: "bond-1", BridgeMAC: "52:54:00:00:00:01", MAC: "02:00:00:00:00:01", Mode: "dhcp", Management: true, IPv6Address: "2001:db8::10/64"}, {Name: "nex1", MAC: "52:54:00:00:00:02", Mode: "disabled", IPv6Address: "2001:db8:1::10/64"}}}
	files, err := vmhost.RenderManagementNetwork(original)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "etc/network"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/network/interfaces"), []byte(*files.Interfaces), 0644); err != nil {
		t.Fatal(err)
	}
	stubHostNICs(t, protocol.NIC{Name: "bond0", MAC: "02:00:00:00:00:01", Kind: "bond"}, protocol.NIC{Name: "nex1", MAC: "52:54:00:00:00:02", Kind: "physical"})
	s, _ := testService(t)
	request := managementNetworkRequest{Spec: &managementChange{Mode: "static", Address: "192.0.2.10/24", Gateway: "192.0.2.1"}}
	result, err := s.managementSpec(request)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Interfaces) != 2 || result.Interfaces[0].BondID != "bond-1" || result.Interfaces[0].BridgeMAC != "52:54:00:00:00:01" || result.Interfaces[0].IPv6Address != "2001:db8::10/64" || result.Interfaces[1].IPv6Address != "2001:db8:1::10/64" {
		t.Fatalf("current interface identity lost: %+v", result.Interfaces)
	}
	if result.Interfaces[0].Address != "192.0.2.10/24" {
		t.Fatal("new management address not retained")
	}
}
func stubHostNICs(t *testing.T, nics ...protocol.NIC) {
	previous := hostNICs
	hostNICs = func() ([]protocol.NIC, error) { return nics, nil }
	t.Cleanup(func() { hostNICs = previous })
}

// writeCurrentManagement installs a Nex-rendered interfaces file for spec under a test /etc.
func writeCurrentManagement(t *testing.T, spec protocol.ManagementNetworkSpec) {
	root := t.TempDir()
	t.Cleanup(vmhost.ManagementEtcRootForTests(root))
	files, err := vmhost.RenderManagementNetwork(spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "etc/network"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/network/interfaces"), []byte(*files.Interfaces), 0644); err != nil {
		t.Fatal(err)
	}
}

func TestLocalManagementMovesToAnotherCard(t *testing.T) {
	writeCurrentManagement(t, protocol.ManagementNetworkSpec{Interfaces: []protocol.ManagementNIC{
		{Name: "nex0", MAC: "52:54:00:00:00:01", Mode: "dhcp", VLAN: 20, IPv6Address: "2001:db8::10/64", Management: true},
		{Name: "nex1", MAC: "52:54:00:00:00:02", Mode: "disabled"},
	}})
	stubHostNICs(t, protocol.NIC{Name: "nex0", MAC: "52:54:00:00:00:01", Kind: "physical", Master: "br0"}, protocol.NIC{Name: "nex1", MAC: "52:54:00:00:00:02", Kind: "physical"})
	s, _ := testService(t)
	spec, err := s.managementSpec(managementNetworkRequest{Spec: &managementChange{Interface: "nex1", Mode: "static", Address: "192.0.2.10/24", Gateway: "192.0.2.1"}})
	if err != nil {
		t.Fatal(err)
	}
	want := []protocol.ManagementNIC{
		{Name: "nex1", MAC: "52:54:00:00:00:02", Mode: "static", VLAN: 20, IPv6Address: "2001:db8::10/64", Address: "192.0.2.10/24", Gateway: "192.0.2.1", Management: true},
		{Name: "nex0", MAC: "52:54:00:00:00:01", Mode: "disabled"},
	}
	if !slices.Equal(spec.Interfaces, want) {
		t.Fatalf("interfaces %+v, want %+v", spec.Interfaces, want)
	}
	if err := vmhost.ValidateManagementNetworkSpec(spec); err != nil {
		t.Fatal(err)
	}
}

// A card that came back under another name: the configured management card no longer exists,
// so it is left out instead of blocking the move.
func TestLocalManagementMovesOffACardThatIsGone(t *testing.T) {
	writeCurrentManagement(t, protocol.ManagementNetworkSpec{Interfaces: []protocol.ManagementNIC{
		{Name: "nex0", MAC: "52:54:00:00:00:01", Mode: "static", Address: "192.0.2.10/24", Gateway: "192.0.2.1", Management: true},
	}})
	stubHostNICs(t, protocol.NIC{Name: "enp3s0", MAC: "52:54:00:00:00:01", Kind: "physical"}, protocol.NIC{Name: "br0", MAC: "52:54:00:00:00:01", Kind: "bridge"})
	s, _ := testService(t)
	spec, err := s.managementSpec(managementNetworkRequest{Spec: &managementChange{Interface: "enp3s0", Mode: "dhcp"}})
	if err != nil {
		t.Fatal(err)
	}
	want := []protocol.ManagementNIC{{Name: "enp3s0", MAC: "52:54:00:00:00:01", Mode: "dhcp", Management: true}}
	if !slices.Equal(spec.Interfaces, want) {
		t.Fatalf("interfaces %+v, want %+v", spec.Interfaces, want)
	}
}

// The bridge keeps an address of its own across the move; one equal to the new card's is dropped.
func TestLocalManagementMoveKeepsTheBridgeAddress(t *testing.T) {
	for _, tc := range []struct{ bridge, card, want string }{
		{"52:54:00:00:00:09", "52:54:00:00:00:02", "52:54:00:00:00:09"},
		{"52:54:00:00:00:02", "52:54:00:00:00:02", ""},
	} {
		writeCurrentManagement(t, protocol.ManagementNetworkSpec{Interfaces: []protocol.ManagementNIC{
			{Name: "nex0", MAC: "52:54:00:00:00:01", BridgeMAC: tc.bridge, Mode: "dhcp", Management: true},
		}})
		stubHostNICs(t, protocol.NIC{Name: "nex1", MAC: tc.card, Kind: "physical"})
		s, _ := testService(t)
		spec, err := s.managementSpec(managementNetworkRequest{Spec: &managementChange{Interface: "nex1", Mode: "dhcp"}})
		if err != nil {
			t.Fatal(err)
		}
		if len(spec.Interfaces) != 1 || spec.Interfaces[0].BridgeMAC != tc.want {
			t.Fatalf("bridge %s card %s: %+v", tc.bridge, tc.card, spec.Interfaces)
		}
	}
}

// A name that now belongs to another card binds management to that card.
func TestLocalManagementRebindsANameToItsCurrentCard(t *testing.T) {
	writeCurrentManagement(t, protocol.ManagementNetworkSpec{Interfaces: []protocol.ManagementNIC{
		{Name: "nex0", MAC: "52:54:00:00:00:01", Mode: "dhcp", Management: true},
	}})
	stubHostNICs(t, protocol.NIC{Name: "nex0", MAC: "52:54:00:00:00:05", Kind: "physical"})
	s, _ := testService(t)
	spec, err := s.managementSpec(managementNetworkRequest{Spec: &managementChange{Interface: "nex0", Mode: "dhcp"}})
	if err != nil {
		t.Fatal(err)
	}
	want := []protocol.ManagementNIC{{Name: "nex0", MAC: "52:54:00:00:00:05", Mode: "dhcp", Management: true}}
	if !slices.Equal(spec.Interfaces, want) {
		t.Fatalf("interfaces %+v, want %+v", spec.Interfaces, want)
	}
}

// Only the card management leaves is dropped when it is gone; any other missing interface
// with settings of its own stays in the configuration, so the host's own check refuses it
// instead of losing its settings.
func TestLocalManagementKeepsOtherMissingInterfaces(t *testing.T) {
	writeCurrentManagement(t, protocol.ManagementNetworkSpec{Interfaces: []protocol.ManagementNIC{
		{Name: "nex0", MAC: "52:54:00:00:00:01", Mode: "dhcp", Management: true},
		{Name: "nex1", MAC: "52:54:00:00:00:02", Mode: "static", Address: "198.51.100.10/24"},
	}})
	stubHostNICs(t, protocol.NIC{Name: "nex0", MAC: "52:54:00:00:00:01", Kind: "physical"})
	s, _ := testService(t)
	for _, card := range []string{"", "nex0"} {
		spec, err := s.managementSpec(managementNetworkRequest{Spec: &managementChange{Interface: card, Mode: "dhcp", DNS: []string{"192.0.2.53"}}})
		if err != nil {
			t.Fatal(err)
		}
		if len(spec.Interfaces) != 2 || spec.Interfaces[1].Address != "198.51.100.10/24" {
			t.Fatalf("interface %q: %+v", card, spec.Interfaces)
		}
	}
}

// Stale unconfigured cards (missing, renamed, mismatched MAC, or now in a bond) carry no settings
// of their own and must not block staging a management address change on the selected interface.
func TestLocalManagementDropsStaleUnconfiguredInterfaces(t *testing.T) {
	setup := func(t *testing.T, current []protocol.ManagementNIC, sysNICs map[string]string, observed ...protocol.NIC) *Service {
		t.Helper()
		root, sys := t.TempDir(), t.TempDir()+"/"
		t.Cleanup(vmhost.ManagementEtcRootForTests(root))
		t.Cleanup(vmhost.NetworkSysfsRootsForTests(sys, t.TempDir()+"/"))
		files, err := vmhost.RenderManagementNetwork(protocol.ManagementNetworkSpec{Interfaces: current})
		if err != nil {
			t.Fatal(err)
		}
		for rel, body := range map[string]string{
			"etc/network/interfaces":               *files.Interfaces,
			"etc/dhcpcd.conf":                      *files.DHCPCD,
			"etc/network/interfaces.d/placeholder": "",
		} {
			path := filepath.Join(root, rel)
			if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(body), 0644); err != nil {
				t.Fatal(err)
			}
		}
		for name, mac := range sysNICs {
			if err := os.MkdirAll(sys+name, 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(sys+name+"/address", []byte(mac+"\n"), 0644); err != nil {
				t.Fatal(err)
			}
		}
		stubHostNICs(t, observed...)
		s, cfg := testService(t)
		if err := os.MkdirAll(cfg.AgentStateDir, 0700); err != nil {
			t.Fatal(err)
		}
		return s
	}

	t.Run("missing unconfigured interface does not block staging on selected card", func(t *testing.T) {
		s := setup(t,
			[]protocol.ManagementNIC{
				{Name: "nex0", MAC: "52:54:00:00:00:01", Mode: "dhcp", Management: true},
				{Name: "nex1", MAC: "52:54:00:00:00:02", Mode: "disabled"},
				{Name: "nex4", MAC: "52:54:00:00:00:05", Mode: "disabled"},
			},
			map[string]string{
				"nex0": "52:54:00:00:00:01",
				"nex1": "52:54:00:00:00:02",
			},
			protocol.NIC{Name: "nex0", MAC: "52:54:00:00:00:01", Kind: "physical", Master: "br0"},
			protocol.NIC{Name: "nex1", MAC: "52:54:00:00:00:02", Kind: "physical"},
		)
		w := callRootSocket(s, "POST", "/api/local/v1/management-network", map[string]any{
			"request_id":     "change-0001",
			"action":         "stage",
			"window_seconds": 120,
			"spec": map[string]any{
				"interface": "nex1",
				"mode":      "static",
				"address":   "192.0.2.10/24",
				"gateway":   "192.0.2.1",
				"dns":       []string{"192.0.2.53"},
			},
		})
		if w.Code != 200 {
			t.Fatalf("stage with missing nex4 failed: %d %s", w.Code, w.Body)
		}
		var got protocol.ManagementNetworkStatus
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		want := []protocol.ManagementNIC{
			{Name: "nex1", MAC: "52:54:00:00:00:02", Mode: "static", Address: "192.0.2.10/24", Gateway: "192.0.2.1", Management: true},
			{Name: "nex0", MAC: "52:54:00:00:00:01", Mode: "disabled"},
		}
		if got.Stage != protocol.ManagementNetworkStaged || got.Spec == nil || !slices.Equal(got.Spec.Interfaces, want) {
			t.Fatalf("staged interfaces = %+v, want %+v", got.Spec, want)
		}
	})

	t.Run("mismatched MAC, bond member, and renamed unconfigured cards are dropped", func(t *testing.T) {
		s := setup(t,
			[]protocol.ManagementNIC{
				{Name: "nex0", MAC: "52:54:00:00:00:01", Mode: "dhcp", Management: true},
				{Name: "nex1", MAC: "52:54:00:00:00:02", Mode: "disabled"},
				{Name: "nex2", MAC: "52:54:00:00:00:03", Mode: "disabled"},
				{Name: "nex3", MAC: "52:54:00:00:00:04", Mode: "disabled"},
				{Name: "nex4", MAC: "52:54:00:00:00:05", Mode: "disabled"},
			},
			map[string]string{
				"nex0":   "52:54:00:00:00:01",
				"nex1":   "52:54:00:00:00:02",
				"nex2":   "52:54:00:00:00:99",
				"nex3":   "52:54:00:00:00:04",
				"enp5s0": "52:54:00:00:00:05",
			},
			protocol.NIC{Name: "nex0", MAC: "52:54:00:00:00:01", Kind: "physical", Master: "br0"},
			protocol.NIC{Name: "nex1", MAC: "52:54:00:00:00:02", Kind: "physical"},
			protocol.NIC{Name: "nex2", MAC: "52:54:00:00:00:99", Kind: "physical"},
			protocol.NIC{Name: "nex3", MAC: "52:54:00:00:00:04", Kind: "physical", Master: "bond0"},
			protocol.NIC{Name: "bond0", MAC: "52:54:00:00:00:04", Kind: "bond"},
			protocol.NIC{Name: "enp5s0", MAC: "52:54:00:00:00:05", Kind: "physical"},
		)
		// Moving onto the renamed card (enp5s0, formerly nex4) must not duplicate its MAC or keep stale entries.
		w := callRootSocket(s, "POST", "/api/local/v1/management-network", map[string]any{
			"request_id":     "change-0002",
			"action":         "stage",
			"window_seconds": 120,
			"spec": map[string]any{
				"interface": "enp5s0",
				"mode":      "dhcp",
			},
		})
		if w.Code != 200 {
			t.Fatalf("stage onto renamed card failed: %d %s", w.Code, w.Body)
		}
		var got protocol.ManagementNetworkStatus
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		want := []protocol.ManagementNIC{
			{Name: "enp5s0", MAC: "52:54:00:00:00:05", Mode: "dhcp", Management: true},
			{Name: "nex0", MAC: "52:54:00:00:00:01", Mode: "disabled"},
			{Name: "nex1", MAC: "52:54:00:00:00:02", Mode: "disabled"},
		}
		if got.Stage != protocol.ManagementNetworkStaged || got.Spec == nil || !slices.Equal(got.Spec.Interfaces, want) {
			t.Fatalf("staged interfaces = %+v, want %+v", got.Spec, want)
		}
	})
}

func TestLocalManagementRefusesACardWithItsOwnConfiguration(t *testing.T) {
	writeCurrentManagement(t, protocol.ManagementNetworkSpec{Interfaces: []protocol.ManagementNIC{
		{Name: "nex0", MAC: "52:54:00:00:00:01", Mode: "dhcp", Management: true},
		{Name: "nex1", MAC: "52:54:00:00:00:02", Mode: "static", Address: "198.51.100.10/24"},
	}})
	stubHostNICs(t, protocol.NIC{Name: "nex0", MAC: "52:54:00:00:00:01", Kind: "physical"}, protocol.NIC{Name: "nex1", MAC: "52:54:00:00:00:02", Kind: "physical"})
	s, _ := testService(t)
	_, err := s.managementSpec(managementNetworkRequest{Spec: &managementChange{Interface: "nex1", Mode: "dhcp"}})
	if err == nil || err.Error() != "nex1 has a configuration of its own; change it from Nex Controller" {
		t.Fatal(err)
	}
}

func TestLocalManagementRefusesAMoveOffABond(t *testing.T) {
	writeCurrentManagement(t, protocol.ManagementNetworkSpec{Interfaces: []protocol.ManagementNIC{
		{Name: "bond0", BondID: "bond-1", BridgeMAC: "52:54:00:00:00:01", MAC: "02:00:00:00:00:01", Mode: "dhcp", Management: true},
	}})
	stubHostNICs(t, protocol.NIC{Name: "bond0", MAC: "02:00:00:00:00:01", Kind: "bond"}, protocol.NIC{Name: "nex1", MAC: "52:54:00:00:00:02", Kind: "physical"})
	s, _ := testService(t)
	_, err := s.managementSpec(managementNetworkRequest{Spec: &managementChange{Interface: "nex1", Mode: "dhcp"}})
	if err == nil || !strings.Contains(err.Error(), "management is on a bond") {
		t.Fatal(err)
	}
}

func TestLocalManagementRefusesACardTheHostDoesNotHave(t *testing.T) {
	writeCurrentManagement(t, protocol.ManagementNetworkSpec{Interfaces: []protocol.ManagementNIC{
		{Name: "nex0", MAC: "52:54:00:00:00:01", Mode: "dhcp", Management: true},
	}})
	stubHostNICs(t, protocol.NIC{Name: "nex0", MAC: "52:54:00:00:00:01", Kind: "physical"}, protocol.NIC{Name: "br0", MAC: "52:54:00:00:00:01", Kind: "bridge"},
		protocol.NIC{Name: "nex2", MAC: "52:54:00:00:00:03", Kind: "physical", Master: "bond0"}, protocol.NIC{Name: "bond0", MAC: "52:54:00:00:00:03", Kind: "bond"})
	s, _ := testService(t)
	for _, name := range []string{"br0", "nex2", "missing"} {
		_, err := s.managementSpec(managementNetworkRequest{Spec: &managementChange{Interface: name, Mode: "dhcp"}})
		if err == nil || err.Error() != name+" is not a network card on this host" {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestLocalManagementStatusListsTheCards(t *testing.T) {
	writeCurrentManagement(t, protocol.ManagementNetworkSpec{Interfaces: []protocol.ManagementNIC{
		{Name: "nex0", MAC: "52:54:00:00:00:01", Mode: "dhcp", Management: true},
	}})
	stubHostNICs(t, protocol.NIC{Name: "nex0", MAC: "52:54:00:00:00:01", Kind: "physical", Master: "br0", State: "up"}, protocol.NIC{Name: "br0", MAC: "52:54:00:00:00:01", Kind: "bridge"},
		protocol.NIC{Name: "nex1", MAC: "52:54:00:00:00:02", Kind: "physical", State: "down"}, protocol.NIC{Name: "nex2", MAC: "52:54:00:00:00:03", Kind: "physical", Master: "bond0"}, protocol.NIC{Name: "bond0", MAC: "52:54:00:00:00:03", Kind: "bond"})
	s, _ := testService(t)
	w := httptest.NewRecorder()
	s.managementNetwork(w, httptest.NewRequest("GET", "/api/local/v1/management-network", nil))
	var got struct {
		Stage   string                          `json:"stage"`
		Current *protocol.ManagementNetworkSpec `json:"current"`
		NICs    []protocol.NIC                  `json:"nics"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Stage != "none" || got.Current == nil || len(got.NICs) != 2 || got.NICs[0].Name != "nex0" || got.NICs[1].Name != "nex1" || got.NICs[1].State != "down" {
		t.Fatalf("status %s", w.Body.String())
	}
}

func TestLocalManagementBondAdmissionRefusesMissingAuthority(t *testing.T) {
	s, cfg := testService(t)
	if err := os.MkdirAll(cfg.AgentStateDir, 0700); err != nil {
		t.Fatal(err)
	}
	spec := protocol.ManagementNetworkSpec{Interfaces: []protocol.ManagementNIC{{Name: "bond0", BondID: "bond-1", MAC: "02:00:00:00:00:01", Mode: "dhcp", Management: true}}}
	_, release, err := s.admitManagementBonds(spec)
	if err == nil {
		release()
		t.Fatal("bond accepted without current cluster authority")
	}
	if !strings.Contains(err.Error(), "authority") {
		t.Fatalf("unexpected refusal: %v", err)
	}
}

func TestLocalManagementCancelAndTimerClearUnpreparedStorageGuard(t *testing.T) {
	s, cfg := testService(t)
	if err := os.MkdirAll(cfg.AgentStateDir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(cfg.AgentStateDir, "network/management-network.json")
	os.MkdirAll(filepath.Dir(path), 0700)
	plant := func(stage string) {
		t.Helper()
		rec := vmhost.ManagementNetworkRecord{OperationID: "change-1", Stage: stage, StorageGuard: "change-1", Spec: protocol.ManagementNetworkSpec{Interfaces: []protocol.ManagementNIC{{Name: "nex0", MAC: "52:54:00:00:00:01", Mode: "dhcp", Management: true}}}}
		data, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	plant(protocol.ManagementNetworkStaged)
	req := httptest.NewRequest("POST", "/", strings.NewReader(`{"request_id":"change-1","action":"cancel","change_id":"change-1"}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.changeManagementNetwork(w, req)
	if w.Code != 200 {
		t.Fatalf("cancel: %d %s", w.Code, w.Body)
	}
	if id, _, _, err := vmhost.BondStorageGuardState(cfg.AgentStateDir); err != nil || id != "" {
		t.Fatalf("cancel retained guard: %s %v", id, err)
	}
	plant(protocol.ManagementNetworkCancelled)
	var bound netip.Addr
	s.managementTick(&bound)
	if id, _, _, err := vmhost.BondStorageGuardState(cfg.AgentStateDir); err != nil || id != "" {
		t.Fatalf("timer retained guard: %s %v", id, err)
	}
	plant(protocol.ManagementNetworkCancelled)
	rec := read(t, path)
	rec.StorageScope = &vmhost.BondStorageScope{ClusterID: "cluster-1", HostID: "host-1", MasterHostID: "host-1", MembershipGeneration: 1}
	data, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.reconcileManagementBondStorage(context.Background()); err == nil {
		t.Fatal("unknown saved scope was accepted")
	}
	if id, _, scoped, err := vmhost.BondStorageGuardState(cfg.AgentStateDir); err != nil || id != "change-1" || !scoped {
		t.Fatalf("failed rejoin cleared guard: %s %v", id, err)
	}
}

func TestLocalManagementTickReconcilesAfterRecoverFailure(t *testing.T) {
	s, cfg := testService(t)
	if err := os.MkdirAll(cfg.AgentStateDir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(cfg.AgentStateDir, "network/management-network.json")
	os.MkdirAll(filepath.Dir(path), 0700)
	rec := vmhost.ManagementNetworkRecord{OperationID: "change-1", Stage: protocol.ManagementNetworkCancelled, StorageGuard: "change-1", Spec: protocol.ManagementNetworkSpec{Interfaces: []protocol.ManagementNIC{{Name: "nex0", MAC: "52:54:00:00:00:01", Mode: "dhcp", Management: true}}}}
	data, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	previous := recoverManagementNetwork
	t.Cleanup(func() { recoverManagementNetwork = previous })
	recoverManagementNetwork = func(context.Context, string) (*vmhost.ManagementNetworkRecord, error) {
		return nil, errors.New("forced recovery failure")
	}
	var bound netip.Addr
	s.managementTick(&bound)
	if id, _, _, err := vmhost.BondStorageGuardState(cfg.AgentStateDir); err != nil || id != "" {
		t.Fatalf("recover failure skipped bond storage reconcile: %s %v", id, err)
	}
}
