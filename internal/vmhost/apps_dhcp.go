// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

// The DHCP client that holds an application's automatic address (RFC 2131, IPv4). The cluster
// master names one host at a time to hold each lease: the host the application runs on. That
// host's Core asks for the address on the attachment's own link, nxa<link>, with the attachment's
// hardware address and client identifier, so the server sees one client wherever the application
// runs. It renews at T1, rebinds at T2 and, when no server answers before the lease ends, gives the
// address up and starts again; the master records each new lease and deploys on it.
//
// Frames are written and read on a packet socket bound to the link: the link has no address of its
// own to send from, and the server's answer to the leased address is the container's.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// DHCP message types (option 53).
const (
	dhcpDiscover = 1
	dhcpOffer    = 2
	dhcpRequest  = 3
	dhcpAck      = 5
	dhcpNak      = 6
)

// dhcpMessage is one DHCP message in the fields this client uses.
type dhcpMessage struct {
	Type     byte
	XID      uint32
	MAC      net.HardwareAddr
	ClientIP netip.Addr // ciaddr, when renewing
	YourIP   netip.Addr // yiaddr, in a reply
	Hostname string
	// Requested (option 50) and Server (option 54).
	Requested, Server netip.Addr
	// From a reply: subnet mask (1), router (3), lease time (51), T1 (58), T2 (59), in seconds.
	Mask          net.IPMask
	Router        netip.Addr
	Lease, T1, T2 uint32
}

var dhcpMagic = []byte{99, 130, 83, 99}

var dhcpBroadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// encodeDHCPRequest builds a client's Ethernet frame: from the attachment's hardware address and
// ciaddr (0.0.0.0 unless renewing or rebinding), to dst, broadcast unless renewing.
func encodeDHCPRequest(m dhcpMessage, dst netip.Addr) []byte {
	bootp := make([]byte, 240, 300)
	bootp[0], bootp[1], bootp[2] = 1, 1, 6 // BOOTREQUEST, Ethernet, 6-byte addresses
	binary.BigEndian.PutUint32(bootp[4:], m.XID)
	src := netip.IPv4Unspecified()
	if m.ClientIP.IsValid() {
		src = m.ClientIP
		copy(bootp[12:16], m.ClientIP.AsSlice())
	}
	copy(bootp[28:34], m.MAC)
	copy(bootp[236:240], dhcpMagic)
	option := func(code byte, value ...byte) { bootp = append(append(bootp, code, byte(len(value))), value...) }
	option(53, m.Type)
	option(61, append([]byte{1}, m.MAC...)...)
	if m.Requested.IsValid() {
		option(50, m.Requested.AsSlice()...)
	}
	if m.Server.IsValid() {
		option(54, m.Server.AsSlice()...)
	}
	if m.Hostname != "" {
		option(12, []byte(m.Hostname)...)
	}
	option(55, 1, 3, 51, 54, 58, 59)
	bootp = append(bootp, 255)
	for len(bootp) < 300 { // the smallest BOOTP message some servers accept
		bootp = append(bootp, 0)
	}

	udp := make([]byte, 8, 8+len(bootp))
	binary.BigEndian.PutUint16(udp[0:], 68)
	binary.BigEndian.PutUint16(udp[2:], 67)
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(bootp)))
	udp = append(udp, bootp...)
	s, d := src.As4(), dst.As4()
	pseudo := append(append(append([]byte{}, s[:]...), d[:]...), 0, 17, udp[4], udp[5])
	binary.BigEndian.PutUint16(udp[6:], dhcpChecksum(append(pseudo, udp...)))

	ip := make([]byte, 20, 20+len(udp))
	ip[0], ip[8], ip[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(ip[2:], uint16(20+len(udp)))
	copy(ip[12:16], s[:])
	copy(ip[16:20], d[:])
	binary.BigEndian.PutUint16(ip[10:], dhcpChecksum(ip))

	frame := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	frame = append(append(frame, m.MAC...), 0x08, 0x00)
	return append(append(frame, ip...), udp...)
}

// dhcpChecksum is the Internet checksum (RFC 1071); a computed zero is sent as all ones.
func dhcpChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	if c := ^uint16(sum); c != 0 {
		return c
	}
	return 0xffff
}

// decodeDHCPReply reads a server's reply from an Ethernet frame; ok is false for anything else.
func decodeDHCPReply(frame []byte) (m dhcpMessage, ok bool) {
	if len(frame) < 14+20+8+240 || frame[12] != 0x08 || frame[13] != 0x00 {
		return m, false
	}
	ip := frame[14:]
	ihl := int(ip[0]&0x0f) * 4
	if ip[0]>>4 != 4 || ihl < 20 || ip[9] != 17 || len(ip) < ihl+8 {
		return m, false
	}
	udp := ip[ihl:]
	if binary.BigEndian.Uint16(udp[2:]) != 68 {
		return m, false
	}
	bootp := udp[8:]
	if len(bootp) < 240 || bootp[0] != 2 || bootp[1] != 1 || bootp[2] != 6 || string(bootp[236:240]) != string(dhcpMagic) {
		return m, false
	}
	m.XID = binary.BigEndian.Uint32(bootp[4:])
	m.YourIP, _ = netip.AddrFromSlice(bootp[16:20])
	m.MAC = net.HardwareAddr(slices.Clone(bootp[28:34]))
	addr := func(v []byte) netip.Addr {
		a, _ := netip.AddrFromSlice(v)
		if len(v) != 4 {
			return netip.Addr{}
		}
		return a
	}
	seconds := func(v []byte) uint32 {
		if len(v) != 4 {
			return 0
		}
		return binary.BigEndian.Uint32(v)
	}
	for o := bootp[240:]; len(o) > 0; {
		code := o[0]
		if code == 255 {
			break
		}
		if code == 0 {
			o = o[1:]
			continue
		}
		if len(o) < 2 || len(o) < 2+int(o[1]) {
			return m, false
		}
		v := o[2 : 2+int(o[1])]
		switch code {
		case 53:
			if len(v) == 1 {
				m.Type = v[0]
			}
		case 1:
			if len(v) == 4 {
				m.Mask = net.IPMask(slices.Clone(v))
			}
		case 3:
			if len(v) >= 4 {
				m.Router = addr(v[:4])
			}
		case 54:
			m.Server = addr(v)
		case 51:
			m.Lease = seconds(v)
		case 58:
			m.T1 = seconds(v)
		case 59:
			m.T2 = seconds(v)
		}
		o = o[2+len(v):]
	}
	return m, m.Type != 0
}

// dhcpConn sends and receives Ethernet frames on one link. Tests replace it.
type dhcpConn interface {
	Send(frame []byte) error
	// Receive returns the next frame, or an error once deadline passes.
	Receive(deadline time.Time) ([]byte, error)
	Close() error
}

// dhcpLease is a lease this host holds, as kept in leases.json across restarts.
type dhcpLease struct {
	Link     string    `json:"link"`
	MAC      string    `json:"mac"`
	Hostname string    `json:"hostname"`
	Address  string    `json:"address,omitempty"` // with its prefix length; empty while none
	Gateway  string    `json:"gateway,omitempty"`
	Server   string    `json:"server,omitempty"`
	T1       time.Time `json:"t1,omitzero"`
	T2       time.Time `json:"t2,omitzero"`
	Expires  time.Time `json:"expires,omitzero"`
	// Requested is the address the master recorded, asked for again first.
	Requested string `json:"requested,omitempty"`
	// Lost says the address it held or asked for was refused or ran out.
	Lost  bool   `json:"lost,omitempty"`
	Error string `json:"error,omitempty"`
}

// dhcpClient holds one lease.
type dhcpClient struct {
	mu    sync.Mutex
	lease dhcpLease
	conn  dhcpConn
	now   func() time.Time
	// wait bounds one exchange; retry is the pause before trying again after no answer.
	wait, retry time.Duration
	// rebooted marks that the recorded address was asked for once (INIT-REBOOT).
	rebooted bool
	save     func(dhcpLease)
}

func (c *dhcpClient) status() dhcpLease {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lease
}

func (c *dhcpClient) set(change func(*dhcpLease)) {
	c.mu.Lock()
	before := c.lease
	change(&c.lease)
	after := c.lease
	c.mu.Unlock()
	if before != after && c.save != nil {
		c.save(after)
	}
}

// step does what the lease needs now and returns how long until it needs something again.
func (c *dhcpClient) step() time.Duration {
	l, now := c.status(), c.now()
	switch {
	case l.Address != "" && now.Before(l.T1):
		return l.T1.Sub(now)
	case l.Address != "" && now.Before(l.Expires):
		address, err := netip.ParsePrefix(l.Address)
		if err != nil {
			c.set(func(l *dhcpLease) { l.Address, l.Gateway, l.Requested = "", "", "" })
			return 0
		}
		// Renewing asks the server that gave the lease; from T2, rebinding asks any.
		server, renew := dhcpBroadcast, now.Before(l.T2)
		if s, err := netip.ParseAddr(l.Server); err == nil && renew {
			server = s
		}
		if reply, ok := c.exchange(dhcpMessage{Type: dhcpRequest, ClientIP: address.Addr()}, server); ok {
			return c.bound(reply, now)
		}
		next := l.T2
		if !renew {
			next = l.Expires
		}
		// RFC 2131 4.4.5: wait half the time left, but at least a minute.
		return max(next.Sub(now)/2, min(time.Minute, next.Sub(now)))
	case l.Address != "":
		// RFC 2131: with no server answering by the end of the lease, the address is given up.
		c.set(func(l *dhcpLease) {
			l.Address, l.Gateway, l.Requested, l.Lost = "", "", "", true
			l.Error = "Its address lease ran out and no DHCP server answered."
		})
		return 0
	}
	// No lease: ask for the recorded address once, then for any.
	if requested, err := netip.ParsePrefix(l.Requested); err == nil && !c.rebooted {
		c.rebooted = true
		if reply, ok := c.exchange(dhcpMessage{Type: dhcpRequest, Requested: requested.Addr()}, dhcpBroadcast); ok {
			return c.bound(reply, now)
		}
		return 0
	}
	offer, ok := c.exchange(dhcpMessage{Type: dhcpDiscover}, dhcpBroadcast)
	if !ok || !offer.YourIP.Is4() || !offer.Server.Is4() {
		c.set(func(l *dhcpLease) {
			if !l.Lost {
				l.Error = "No DHCP server answered."
			}
		})
		return c.retry
	}
	if reply, ok := c.exchange(dhcpMessage{Type: dhcpRequest, Requested: offer.YourIP, Server: offer.Server}, dhcpBroadcast); ok {
		return c.bound(reply, now)
	}
	return c.retry
}

// bound records an ACK, or forgets the lease on a NAK, and returns how long until the next step:
// at once with a lease, which then waits for T1, or after a pause without one.
func (c *dhcpClient) bound(reply dhcpMessage, now time.Time) time.Duration {
	c.set(func(l *dhcpLease) {
		if reply.Type == dhcpNak {
			l.Address, l.Gateway, l.Requested, l.Lost, l.Error = "", "", "", true, "The DHCP server refused the address."
			return
		}
		ones, bits := reply.Mask.Size()
		if reply.Type != dhcpAck || bits != 32 || ones < 8 || ones > 30 || reply.Lease == 0 {
			l.Error = "The DHCP server's answer gave no usable address."
			return
		}
		prefix := netip.PrefixFrom(reply.YourIP, ones)
		if !protocol.AppHostAddress(prefix) {
			l.Error = "The DHCP server's answer gave no usable address."
			return
		}
		lease := time.Duration(reply.Lease) * time.Second
		t1, t2 := lease/2, lease*7/8
		if reply.T1 > 0 && reply.T2 > reply.T1 && time.Duration(reply.T2)*time.Second < lease {
			t1, t2 = time.Duration(reply.T1)*time.Second, time.Duration(reply.T2)*time.Second
		}
		l.Address, l.Server, l.Lost, l.Error = prefix.String(), reply.Server.String(), false, ""
		l.Gateway = ""
		if prefix.Masked().Contains(reply.Router) && reply.Router != reply.YourIP {
			l.Gateway = reply.Router.String()
		}
		l.T1, l.T2, l.Expires = now.Add(t1), now.Add(t2), now.Add(lease)
		l.Requested = l.Address
	})
	// Without a lease, or with an answer it could not use, it waits before asking again.
	if l := c.status(); l.Address == "" || l.Error != "" {
		return c.retry
	}
	return 0
}

// exchange sends one request and waits for the matching reply.
func (c *dhcpClient) exchange(m dhcpMessage, dst netip.Addr) (dhcpMessage, bool) {
	l := c.status()
	m.MAC, _ = net.ParseMAC(l.MAC)
	m.Hostname = l.Hostname
	var xid [4]byte
	_, _ = rand.Read(xid[:])
	m.XID = binary.BigEndian.Uint32(xid[:])
	if c.conn.Send(encodeDHCPRequest(m, dst)) != nil {
		return dhcpMessage{}, false
	}
	deadline := c.now().Add(c.wait)
	for {
		frame, err := c.conn.Receive(deadline)
		if err != nil {
			return dhcpMessage{}, false
		}
		reply, ok := decodeDHCPReply(frame)
		if !ok || reply.XID != m.XID || reply.MAC.String() != m.MAC.String() {
			continue
		}
		if m.Type == dhcpDiscover && reply.Type == dhcpOffer || m.Type == dhcpRequest && (reply.Type == dhcpAck || reply.Type == dhcpNak) {
			return reply, true
		}
	}
}

// packetConn is a packet socket on one link.
type packetConn struct {
	fd    int
	index int
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// openDHCPConn opens a packet socket on a link. Tests replace it.
var openDHCPConn = func(link string) (dhcpConn, error) {
	iface, err := net.InterfaceByName(link)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return nil, err
	}
	if err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: iface.Index}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return &packetConn{fd: fd, index: iface.Index}, nil
}

func (p *packetConn) Send(frame []byte) error {
	to := &unix.SockaddrLinklayer{Ifindex: p.index, Halen: 6}
	copy(to.Addr[:], frame[:6])
	return unix.Sendto(p.fd, frame, 0, to)
}

func (p *packetConn) Receive(deadline time.Time) ([]byte, error) {
	buf := make([]byte, 2048)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return nil, os.ErrDeadlineExceeded
		}
		tv := unix.NsecToTimeval(left.Nanoseconds())
		if err := unix.SetsockoptTimeval(p.fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			return nil, err
		}
		n, from, err := unix.Recvfrom(p.fd, buf, 0)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, err
		}
		// What this host sends itself comes back on a packet socket too.
		if ll, ok := from.(*unix.SockaddrLinklayer); ok && ll.Pkttype == unix.PACKET_OUTGOING {
			continue
		}
		return slices.Clone(buf[:n]), nil
	}
}

func (p *packetConn) Close() error { return unix.Close(p.fd) }

// The leases this host holds, by link, each run by its own client until the master no longer
// names this host to hold it.
var (
	dhcpMu      sync.Mutex
	dhcpRunning = map[string]*dhcpHeld{}
	// dhcpWait and dhcpRetry are the client's timings; tests shorten them.
	dhcpWait, dhcpRetry = 4 * time.Second, 30 * time.Second
)

type dhcpHeld struct {
	client *dhcpClient
	stop   context.CancelFunc
}

func leasesPath() string { return filepath.Join(AppsDir, "leases.json") }

func loadLeases() map[string]dhcpLease {
	out := map[string]dhcpLease{}
	if b, err := readSmall(leasesPath(), 1<<20); err == nil {
		_ = json.Unmarshal(b, &out)
	}
	return out
}

// saveLeasesLocked records the leases this host holds now; dhcpMu is held.
func saveLeasesLocked() {
	all := map[string]dhcpLease{}
	for link, held := range dhcpRunning {
		all[link] = held.client.status()
	}
	b, err := json.Marshal(all)
	if err != nil {
		return
	}
	previous, err := readSmall(leasesPath(), 1<<20)
	if bytes.Equal(previous, b) || len(all) == 0 && os.IsNotExist(err) {
		return
	}
	if os.MkdirAll(AppsDir, 0700) == nil {
		_ = atomicWrite(leasesPath(), b)
	}
}

// holdLeases runs a client for each requested lease, stops the others, and reports each.
func holdLeases(requests []protocol.AppsLeaseRequest, links []protocol.AppsLink) []protocol.AppsLeaseStatus {
	dhcpMu.Lock()
	defer dhcpMu.Unlock()
	recorded := loadLeases()
	wanted := map[string]bool{}
	var out []protocol.AppsLeaseStatus
	for _, r := range requests {
		i := slices.IndexFunc(links, func(l protocol.AppsLink) bool { return l.Name == r.Link })
		if i < 0 || !appsLinkName.MatchString(r.Link) {
			out = append(out, protocol.AppsLeaseStatus{Link: r.Link, Error: "This host keeps no such network attachment."})
			continue
		}
		wanted[r.Link] = true
		held := dhcpRunning[r.Link]
		if held == nil {
			l := recorded[r.Link]
			l.Link, l.MAC, l.Hostname = r.Link, links[i].MAC, r.Hostname
			if l.Address == "" {
				l.Requested = r.Requested
			}
			held = startLeaseLocked(l)
		}
		l := held.client.status()
		out = append(out, protocol.AppsLeaseStatus{Link: r.Link, Address: l.Address, Gateway: l.Gateway, Expires: l.Expires, Lost: l.Lost, Error: l.Error})
	}
	for link, held := range dhcpRunning {
		if !wanted[link] {
			held.stop()
			delete(dhcpRunning, link)
		}
	}
	saveLeasesLocked()
	return out
}

// startLeaseLocked starts a client; dhcpMu is held.
func startLeaseLocked(l dhcpLease) *dhcpHeld {
	ctx, stop := context.WithCancel(context.Background())
	held := &dhcpHeld{stop: stop}
	held.client = &dhcpClient{lease: l, now: time.Now, wait: dhcpWait, retry: dhcpRetry, save: func(dhcpLease) {
		dhcpMu.Lock()
		defer dhcpMu.Unlock()
		if dhcpRunning[l.Link] == held {
			saveLeasesLocked()
		}
	}}
	dhcpRunning[l.Link] = held
	go func() {
		for ctx.Err() == nil {
			if held.client.conn == nil {
				conn, err := openDHCPConn("nxa" + l.Link)
				if err != nil {
					held.client.set(func(l *dhcpLease) { l.Error = fmt.Sprintf("Could not use its network link: %v", err) })
					if !sleepCtx(ctx, held.client.retry) {
						return
					}
					continue
				}
				held.client.conn = conn
				defer conn.Close()
			}
			if !sleepCtx(ctx, held.client.step()) {
				return
			}
		}
	}()
	return held
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// restoreLeases starts again the clients for the leases this host held before it restarted, so
// they are renewed even while the master does not answer.
func restoreLeases() {
	dhcpMu.Lock()
	defer dhcpMu.Unlock()
	for link, l := range loadLeases() {
		if dhcpRunning[link] == nil && appsLinkName.MatchString(link) {
			startLeaseLocked(l)
		}
	}
}
