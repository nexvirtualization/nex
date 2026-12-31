// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// Golden frames, built byte by byte outside Go (field by field, with their own checksums), for the
// attachment hardware address 06:11:22:33:44:55 and host name camera.
const (
	goldenDiscover = "ffffffffffff06112233445508004500014800000000401179a600000000ffffffff00440043013430f70101060001020304000000000000000000000000000000000000000006112233445500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000638253633501013d07010611223344550c0663616d6572613706010333363a3bff00000000000000000000000000000000000000000000000000000000000000"
	goldenSelect   = "ffffffffffff06112233445508004500014800000000401179a600000000ffffffff0044004301343ab20101060005060708000000000000000000000000000000000000000006112233445500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000638253633501033d07010611223344553204c00002323604c00002010c0663616d6572613706010333363a3bff00000000000000000000000000000000000000"
	goldenRenew    = "ffffffffffff061122334455080045000148000000004011f571c0000232c0000201004400430134d87f01010600090a0b0c00000000c000023200000000000000000000000006112233445500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000638253633501033d07010611223344550c0663616d6572613706010333363a3bff00000000000000000000000000000000000000000000000000000000000000"
	// goldenAck is a server's ACK of 192.0.2.50/24 for an hour, router 192.0.2.1, T1 30 and T2 52.5
	// minutes, with a pad option and a second router.
	goldenAck = "0611223344550200005e0001080045000139000000004011f580c0000201c00002320043004401250000020106000d0e0f100000000000000000c0000232c0000201000000000611223344550000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000063825363350105003604c0000201330400000e100104ffffff000308c0000201c00002023a04000007083b0400000c4eff"
)

var dhcpTestMAC = net.HardwareAddr{0x06, 0x11, 0x22, 0x33, 0x44, 0x55}

func TestDHCPEncodeGolden(t *testing.T) {
	for name, c := range map[string]struct {
		m      dhcpMessage
		dst    string
		golden string
	}{
		"discover": {dhcpMessage{Type: dhcpDiscover, XID: 0x01020304, MAC: dhcpTestMAC, Hostname: "camera"}, "255.255.255.255", goldenDiscover},
		"select": {dhcpMessage{Type: dhcpRequest, XID: 0x05060708, MAC: dhcpTestMAC, Hostname: "camera",
			Requested: netip.MustParseAddr("192.0.2.50"), Server: netip.MustParseAddr("192.0.2.1")}, "255.255.255.255", goldenSelect},
		"renew": {dhcpMessage{Type: dhcpRequest, XID: 0x090a0b0c, MAC: dhcpTestMAC, Hostname: "camera", ClientIP: netip.MustParseAddr("192.0.2.50")}, "192.0.2.1", goldenRenew},
	} {
		if got := hex.EncodeToString(encodeDHCPRequest(c.m, netip.MustParseAddr(c.dst))); got != c.golden {
			t.Errorf("%s:\n got %s\nwant %s", name, got, c.golden)
		}
	}
}

func TestDHCPDecodeGolden(t *testing.T) {
	frame, _ := hex.DecodeString(goldenAck)
	m, ok := decodeDHCPReply(frame)
	ones, _ := m.Mask.Size()
	if !ok || m.Type != dhcpAck || m.XID != 0x0d0e0f10 || m.MAC.String() != dhcpTestMAC.String() || m.YourIP != netip.MustParseAddr("192.0.2.50") ||
		ones != 24 || m.Router != netip.MustParseAddr("192.0.2.1") || m.Server != netip.MustParseAddr("192.0.2.1") || m.Lease != 3600 || m.T1 != 1800 || m.T2 != 3150 {
		t.Fatalf("decoded %+v %v", m, ok)
	}
	// A client's own request, a truncated frame and options running past the end are not replies.
	for name, f := range map[string][]byte{"request": mustHex(goldenDiscover), "short": frame[:100], "overrun": append(append([]byte{}, frame[:len(frame)-1]...), 3, 9, 1)} {
		if _, ok := decodeDHCPReply(f); ok {
			t.Errorf("%s decoded", name)
		}
	}
}

func mustHex(s string) []byte {
	b, _ := hex.DecodeString(s)
	return b
}

// dhcpServer answers a client's frames as a DHCP server would, with a lease of lease, and can stop
// answering or refuse.
type dhcpServer struct {
	now     *time.Time
	address string // offered, with its prefix length
	lease   uint32
	silent  bool
	refuse  bool
	sent    []dhcpMessage
	queue   [][]byte
}

func (s *dhcpServer) Send(frame []byte) error {
	m, ok := decodeDHCPRequestForTest(frame)
	if !ok {
		return errors.New("not a request")
	}
	s.sent = append(s.sent, m)
	if s.silent {
		return nil
	}
	p := netip.MustParsePrefix(s.address)
	reply := dhcpOffer
	if m.Type == dhcpRequest {
		reply = dhcpAck
		if s.refuse || m.Requested.IsValid() && m.Requested != p.Addr() || m.ClientIP.IsValid() && m.ClientIP != p.Addr() {
			reply = dhcpNak
		}
	}
	s.queue = append(s.queue, serverReply(byte(reply), m.XID, p, s.lease))
	return nil
}

func (s *dhcpServer) Receive(time.Time) ([]byte, error) {
	if len(s.queue) == 0 {
		return nil, errors.New("timeout")
	}
	f := s.queue[0]
	s.queue = s.queue[1:]
	return f, nil
}

func (s *dhcpServer) Close() error { return nil }

// serverReply builds a reply frame the way the golden ACK is laid out.
func serverReply(kind byte, xid uint32, p netip.Prefix, lease uint32) []byte {
	frame := mustHex(goldenAck)
	bootp := frame[14+20+8:]
	bootp[4], bootp[5], bootp[6], bootp[7] = byte(xid>>24), byte(xid>>16), byte(xid>>8), byte(xid)
	copy(bootp[16:20], p.Addr().AsSlice())
	bootp[242] = kind
	bootp[252], bootp[253], bootp[254], bootp[255] = byte(lease>>24), byte(lease>>16), byte(lease>>8), byte(lease)
	return frame
}

// decodeDHCPRequestForTest reads a client frame by flipping it into a reply's op code.
func decodeDHCPRequestForTest(frame []byte) (dhcpMessage, bool) {
	f := append([]byte{}, frame...)
	f[14+20+2], f[14+20+3] = 0, 68 // destination port 68
	f[14+20+8] = 2
	m, ok := decodeDHCPReply(f)
	if !ok {
		return m, false
	}
	m.ClientIP, _ = netip.AddrFromSlice(f[14+20+8+12 : 14+20+8+16])
	if m.ClientIP.IsUnspecified() {
		m.ClientIP = netip.Addr{}
	}
	for o := f[14+20+8+240:]; len(o) > 1 && o[0] != 255; o = o[2+int(o[1]):] {
		if o[0] == 50 {
			m.Requested, _ = netip.AddrFromSlice(o[2:6])
		}
	}
	return m, true
}

// The client takes a lease (DISCOVER, OFFER, REQUEST, ACK), renews it at T1 with the server that
// gave it, rebinds at T2 with any, gives the address up when the lease runs out with no answer
// and starts again; a new holder asks first for the recorded address.
func TestDHCPClientStates(t *testing.T) {
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	server := &dhcpServer{now: &now, address: "192.0.2.50/24", lease: 3600}
	var saved []dhcpLease
	c := &dhcpClient{lease: dhcpLease{Link: "0123456789", MAC: dhcpTestMAC.String(), Hostname: "camera"}, conn: server, now: func() time.Time { return now }, wait: time.Second, retry: 30 * time.Second,
		save: func(l dhcpLease) { saved = append(saved, l) }}
	if wait := c.step(); wait != 0 {
		t.Fatalf("first lease: wait %v", wait)
	}
	l := c.status()
	if l.Address != "192.0.2.50/24" || l.Gateway != "192.0.2.1" || l.Server != "192.0.2.1" || !l.Expires.Equal(now.Add(time.Hour)) || !l.T1.Equal(now.Add(30*time.Minute)) || len(saved) == 0 {
		t.Fatalf("lease %+v", l)
	}
	if len(server.sent) != 2 || server.sent[0].Type != dhcpDiscover || server.sent[1].Requested != netip.MustParseAddr("192.0.2.50") || server.sent[1].Server != netip.MustParseAddr("192.0.2.1") {
		t.Fatalf("sent %+v", server.sent)
	}
	if wait := c.step(); wait != 30*time.Minute {
		t.Fatalf("bound: wait %v", wait)
	}
	// T1: renewing, with ciaddr, answered.
	now = now.Add(30 * time.Minute)
	c.step()
	if r := server.sent[len(server.sent)-1]; r.Type != dhcpRequest || r.ClientIP != netip.MustParseAddr("192.0.2.50") || r.Requested.IsValid() {
		t.Fatalf("renew %+v", r)
	}
	if l = c.status(); !l.Expires.Equal(now.Add(time.Hour)) {
		t.Fatalf("renewed %+v", l)
	}
	// The server goes away: renewing and rebinding go unanswered and the address is given up at
	// the end of the lease, as RFC 2131 requires.
	server.silent = true
	now = l.T1
	if wait := c.step(); wait <= 0 || c.status().Address == "" {
		t.Fatalf("unanswered renew: %v %+v", wait, c.status())
	}
	now = l.T2
	c.step()
	now = l.Expires
	c.step()
	if l = c.status(); l.Address != "" || !l.Lost || l.Error == "" {
		t.Fatalf("after the lease ran out: %+v", l)
	}
	if wait := c.step(); wait != 30*time.Second || c.status().Address != "" {
		t.Fatalf("no server: wait %v", wait)
	}
	// A server answers again: a new lease.
	server.silent = false
	c.step()
	if l = c.status(); l.Address != "192.0.2.50/24" || l.Lost || l.Error != "" {
		t.Fatalf("new lease %+v", l)
	}

	// A new holder asks for the recorded address first; a refusal is a lost lease, then a new one.
	server.sent = nil
	moved := &dhcpClient{lease: dhcpLease{Link: "0123456789", MAC: dhcpTestMAC.String(), Hostname: "camera", Requested: "192.0.2.50/24"}, conn: server, now: func() time.Time { return now }, wait: time.Second, retry: time.Second}
	moved.step()
	if len(server.sent) != 1 || server.sent[0].Type != dhcpRequest || server.sent[0].Requested != netip.MustParseAddr("192.0.2.50") || server.sent[0].Server.IsValid() || moved.status().Address != "192.0.2.50/24" {
		t.Fatalf("init-reboot sent %+v, lease %+v", server.sent, moved.status())
	}
	server.refuse = true
	other := &dhcpClient{lease: dhcpLease{Link: "0123456789", MAC: dhcpTestMAC.String(), Requested: "192.0.2.77/24"}, conn: server, now: func() time.Time { return now }, wait: time.Second, retry: time.Second}
	other.step()
	if l := other.status(); l.Address != "" || !l.Lost || l.Requested != "" {
		t.Fatalf("refused %+v", l)
	}
	server.refuse = false
	other.step()
	if l := other.status(); l.Address != "192.0.2.50/24" || l.Lost {
		t.Fatalf("after refusal %+v", l)
	}
}

// The host holds the leases the master names it for, reports them, and stops the others.
func TestHoldLeases(t *testing.T) {
	old, oldDir, oldWait := openDHCPConn, AppsDir, dhcpWait
	AppsDir, dhcpWait = t.TempDir(), 10*time.Millisecond
	now := time.Now()
	server := &dhcpServer{now: &now, address: "198.51.100.20/24", lease: 3600}
	openDHCPConn = func(string) (dhcpConn, error) { return server, nil }
	t.Cleanup(func() { openDHCPConn, AppsDir, dhcpWait = old, oldDir, oldWait; holdLeases(nil, nil) })
	links := []protocol.AppsLink{{Name: "0123456789", Bridge: "br0", MAC: dhcpTestMAC.String()}}
	requests := []protocol.AppsLeaseRequest{{Link: "0123456789", Hostname: "camera"}}
	var got []protocol.AppsLeaseStatus
	for i := 0; i < 200; i++ {
		if got = holdLeases(requests, links); len(got) == 1 && got[0].Address != "" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(got) != 1 || got[0].Address != "198.51.100.20/24" || got[0].Gateway != "" {
		t.Fatalf("held %+v", got)
	}
	if recorded := loadLeases()["0123456789"]; recorded.Address != "198.51.100.20/24" {
		t.Fatalf("recorded %+v", recorded)
	}
	before, err := os.Stat(leasesPath())
	if err != nil {
		t.Fatal(err)
	}
	holdLeases(requests, links)
	after, err := os.Stat(leasesPath())
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("unchanged leases rewrote the file: %v", err)
	}
	if got := holdLeases([]protocol.AppsLeaseRequest{{Link: "abcdefabcd"}}, links); len(got) != 1 || got[0].Error == "" {
		t.Fatalf("a lease on no link: %+v", got)
	}
	if len(loadLeases()) != 0 || len(dhcpRunning) != 0 {
		t.Fatal("a lease the master no longer names was kept")
	}
}

func TestHoldNoLeasesDoesNotWrite(t *testing.T) {
	oldDir := AppsDir
	AppsDir = t.TempDir()
	t.Cleanup(func() { AppsDir = oldDir })
	holdLeases(nil, nil)
	if _, err := os.Stat(leasesPath()); !os.IsNotExist(err) {
		t.Fatalf("empty reconciliation created a leases file: %v", err)
	}
	// An existing record must be cleared durably so a restart cannot revive a retired lease.
	if err := os.WriteFile(leasesPath(), []byte(`{"0123456789":{"link":"0123456789"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	holdLeases(nil, nil)
	before, err := os.Stat(leasesPath())
	if err != nil || len(loadLeases()) != 0 {
		t.Fatalf("retired lease was not cleared: %v", err)
	}
	holdLeases(nil, nil)
	after, err := os.Stat(leasesPath())
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("empty leases rewrote the file: %v", err)
	}
}
