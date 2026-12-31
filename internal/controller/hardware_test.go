// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"github.com/nexvirtualization/nex/internal/protocol"
	"strings"
	"testing"
	"time"
)

// The hardware route relays one live observation over the same stats channel as usage
// history, so it refuses in the same ways: no session, unknown host, stale host, a Core too
// old to answer, no channel, no answer, and a reply outside the bounds.
func TestHostHardwareRelay(t *testing.T) {
	oldWait, oldQuery := statsAgentWait, statsQueryWait
	defer func() { statsAgentWait, statsQueryWait = oldWait, oldQuery }()
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	path := "/api/v1/hosts/" + host.HostID + "/hardware"

	cookie := a.cookie
	a.cookie = nil
	a.call("GET", path, nil, nil, 401)
	a.cookie = cookie
	a.call("GET", "/api/v1/hosts/nope/hardware", nil, nil, 404)
	a.call("GET", path, nil, nil, 409) // never reported: stale

	sequence := uint64(0)
	report := func(caps ...string) protocol.ReportResponse {
		sequence++
		now := time.Now().UTC()
		inv := &protocol.Inventory{ObservedAt: now, Hostname: "core", CPUCount: 4, MemoryBytes: 8 << 30}
		return a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: sequence,
			Capabilities: append([]string{}, caps...), Inventory: inv})
	}
	report()

	s := newStatsRelay(t, a, host.HostID, func() protocol.ReportResponse { return report() })

	// The host never dials.
	statsAgentWait = 100 * time.Millisecond
	done := s.query(path)
	s.token()
	s.result(done, 503)
	statsAgentWait = 5 * time.Second

	// reply answers one request the way a Core agent would, checking it asked for /hardware.
	reply := func(body string) {
		t.Helper()
		if req := s.answer(200, body); req.URL.Path != "/hardware" {
			t.Fatalf("agent asked for %q", req.URL.Path)
		}
	}
	good := `{"observed_at":"2026-09-22T10:00:00Z","system":{"vendor":"Example Systems","model":"EX-2200","serial":"EXAMPLE0000001"},"cpu":{"model":"Example CPU E-16","sockets":2},"memory":{"unavailable":true,"reason":"dmidecode is not installed","total_bytes":137438953472},"disks":{"devices":[]},"pci":{"devices":[]},"sensors":{"temperatures":[{"key":"temp.coretemp-0000:00:18.3.1","chip":"coretemp","label":"CPU 0 package","max_celsius":95}]}}`

	done = s.reconnect(path)
	reply(good)
	var hw protocol.HostHardware
	read(t, s.result(done, 200), &hw)
	if hw.HostID != host.HostID || hw.System.Model != "EX-2200" || hw.CPU.Sockets != 2 {
		t.Fatalf("hardware %+v", hw)
	}
	// A section the host could not read keeps its reason and does not fail the relay.
	if !hw.Memory.Unavailable || hw.Memory.TotalBytes != 137438953472 {
		t.Fatalf("memory %+v", hw.Memory)
	}
	if len(hw.Sensors.Temperatures) != 1 || hw.Sensors.Temperatures[0].MaxCelsius == nil {
		t.Fatalf("sensors %+v", hw.Sensors)
	}

	// A reply past the bounds is refused, not relayed.
	done = s.query(path)
	devices := strings.TrimSuffix(strings.Repeat(`{"address":"0000:00:00.0"},`, protocol.HardwareMaxPCIDevices+1), ",")
	reply(`{"observed_at":"2026-09-22T10:00:00Z","pci":{"devices":[` + devices + `]}}`)
	s.result(done, 502)

	// A bundle past its bound is refused; Core's assignable decision and blocker are relayed as given.
	done = s.query(path)
	bundle := `"` + strings.Repeat(`0000:01:00.0","`, protocol.HardwareMaxPCIBundle) + `0000:01:00.1"`
	reply(`{"observed_at":"2026-09-22T10:00:00Z","pci":{"devices":[{"address":"0000:01:00.0","bundle":[` + bundle + `]}]}}`)
	s.result(done, 502)
	done = s.query(path)
	reply(`{"observed_at":"2026-09-22T10:00:00Z","pci":{"devices":[{"address":"0000:01:00.0","iommu_group":14,"driver":"vfio-pci","bundle":["0000:01:00.0","0000:01:00.1"],"assignable":true,"reset_helper":"vendor-reset","assigned_vm_id":"vm-1"},{"address":"0000:00:1f.2","blocker":"the host boots from this controller"}]}}`)
	read(t, s.result(done, 200), &hw)
	if d := hw.PCI.Devices; len(d) != 2 || !d[0].Assignable || len(d[0].Bundle) != 2 || *d[0].IOMMUGroup != 14 || d[0].AssignedVMID != "vm-1" || d[0].ResetHelper != "vendor-reset" || d[1].Assignable || d[1].Blocker == "" {
		t.Fatalf("pci %+v", d)
	}

	// A channel the agent closed is replaced transparently: the read-only query is retried
	// on a fresh channel rather than reported as a failure.
	done = s.reconnect(path)
	reply(good)
	s.result(done, 200)

	// A reply larger than the channel carries is cut off at the byte bound, not buffered.
	// It arrives on a channel this query opened itself, so there is no retry left.
	done = s.reconnect(path)
	reply(`{"observed_at":"2026-09-22T10:00:00Z","system":{"model":"` + strings.Repeat("x", statsBodyLimit+statsHeaderLimit) + `"}}`)
	s.result(done, 502)

	done = s.reconnect(path)
	reply(good)
	s.result(done, 200)

	// A host that stops answering times out.
	statsQueryWait = 100 * time.Millisecond
	s.result(s.query(path), 504)
}
