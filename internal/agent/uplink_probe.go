// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// Uplink detection proves which local NIC carries a cluster VLAN to the cluster master: the master
// listens on its own guest port for the VLAN, the member sends tagged probe frames out each
// candidate NIC, and only a NIC the master actually heard is mapped. Probe frames are broadcast
// with the IEEE local experimental EtherType and carry "NEXUPLINK1", HMAC-SHA256 of the
// candidate's name keyed by the probe's 16-byte token, a length byte and the candidate's name.
const (
	uplinkProbeEtherType  = 0x88B5
	uplinkProbeMagic      = "NEXUPLINK1"
	uplinkProbeCandidates = 8
	uplinkProbeLimit      = 4
	uplinkProbeLifetime   = 15 * time.Second
	uplinkProbeRounds     = 3
	uplinkProbeGap        = 100 * time.Millisecond
	uplinkProbeSettle     = 500 * time.Millisecond
	uplinkDetectInterval  = 5 * time.Minute
)

type uplinkProbeRequest struct {
	Generation uint64   `json:"generation"`
	Candidates []string `json:"candidates"`
}

type uplinkProbeArmed struct {
	ProbeID string `json:"probe_id"`
	Token   string `json:"token"`
}

type uplinkProbeResult struct {
	Uplink string   `json:"uplink"`
	Heard  []string `json:"heard"`
}

// uplinkProbeSend and uplinkProbeListen put probe frames on the wire and take them off it.
// Tests join the two in process.
var uplinkProbeSend = sendUplinkProbe
var uplinkProbeListen = listenUplinkProbe

type uplinkProbe struct {
	networkID, hostID string
	generation        uint64
	candidates        []string
	stop              func() map[string]bool
	expire            *time.Timer
}

// uplinkProbes are the listeners this master has armed. They are process-local: a restart
// drops them and the member simply detects again.
var uplinkProbes = struct {
	sync.Mutex
	byID map[string]*uplinkProbe
}{byID: map[string]*uplinkProbe{}}

// uplinkDetections throttles a member's detection per network: at most once per interval
// unless its candidate NIC set changed. Process-local, like the master's listeners.
var uplinkDetections = struct {
	sync.Mutex
	byKey map[string]uplinkDetection
}{byKey: map[string]uplinkDetection{}}

type uplinkDetection struct {
	at         time.Time
	candidates string
}

func validUplinkCandidates(candidates []string) bool {
	if len(candidates) == 0 || len(candidates) > uplinkProbeCandidates {
		return false
	}
	for i, name := range candidates {
		if !protocol.ValidUplink(name) || slices.Contains(candidates[:i], name) {
			return false
		}
	}
	return true
}

// clusterGuestPort is the master's own port for a cluster VLAN: the 802.1Q device, or the uplink
// itself for an untagged network.
func clusterGuestPort(n protocol.NetworkRegistration) string {
	if n.VLAN == 0 {
		return n.Uplink
	}
	return n.Uplink + "." + strconv.Itoa(n.VLAN)
}

func randomHex(n int) (string, []byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	return hex.EncodeToString(b), b, nil
}

// armUplinkProbe starts listening before it answers, so no frame the member sends after the
// answer can be missed.
func armUplinkProbe(w http.ResponseWriter, r *http.Request, s *Store, member protocol.ClusterMember, applied []protocol.NetworkRegistration, id string) {
	var request uplinkProbeRequest
	if json.NewDecoder(io.LimitReader(r.Body, 1<<12)).Decode(&request) != nil || !validUplinkCandidates(request.Candidates) {
		http.Error(w, "invalid uplink probe", http.StatusBadRequest)
		return
	}
	i := slices.IndexFunc(applied, func(n protocol.NetworkRegistration) bool {
		return n.ID == id && n.Kind == "vlan" && !n.Tombstone
	})
	if i < 0 {
		http.NotFound(w, r)
		return
	}
	network := applied[i]
	if protocol.NetworkGeneration(network) != request.Generation || protocol.LocalUplink(network, member.HostID, s.State.HostID) != "" {
		http.Error(w, "network generation changed or this host already has an uplink", http.StatusConflict)
		return
	}
	probeID, _, err := randomHex(16)
	if err != nil {
		http.Error(w, "uplink probe unavailable", http.StatusServiceUnavailable)
		return
	}
	token, raw, err := randomHex(16)
	if err != nil {
		http.Error(w, "uplink probe unavailable", http.StatusServiceUnavailable)
		return
	}
	uplinkProbes.Lock()
	defer uplinkProbes.Unlock()
	if len(uplinkProbes.byID) >= uplinkProbeLimit {
		http.Error(w, "too many uplink probes in progress", http.StatusServiceUnavailable)
		return
	}
	stop, err := uplinkProbeListen(clusterGuestPort(network), raw)
	if err != nil {
		http.Error(w, "cluster master cannot listen on its guest port for this network", http.StatusServiceUnavailable)
		return
	}
	probe := &uplinkProbe{networkID: id, hostID: member.HostID, generation: request.Generation, candidates: request.Candidates, stop: stop}
	probe.expire = time.AfterFunc(uplinkProbeLifetime, func() {
		uplinkProbes.Lock()
		expired := uplinkProbes.byID[probeID] == probe
		if expired {
			delete(uplinkProbes.byID, probeID)
		}
		uplinkProbes.Unlock()
		if expired {
			probe.stop()
		}
	})
	uplinkProbes.byID[probeID] = probe
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(uplinkProbeArmed{ProbeID: probeID, Token: token})
}

// finishUplinkProbe stops listening and maps the first candidate, in the member's order, whose
// frame the master heard. Nothing heard writes nothing.
func finishUplinkProbe(w http.ResponseWriter, r *http.Request, s *Store, member protocol.ClusterMember, id, probeID string) {
	uplinkProbes.Lock()
	probe := uplinkProbes.byID[probeID]
	if probe == nil || probe.networkID != id || probe.hostID != member.HostID {
		uplinkProbes.Unlock()
		http.NotFound(w, r)
		return
	}
	delete(uplinkProbes.byID, probeID)
	uplinkProbes.Unlock()
	probe.expire.Stop()
	heard := probe.stop()
	result := uplinkProbeResult{Heard: []string{}}
	for _, nic := range probe.candidates {
		if heard[nic] {
			result.Heard = append(result.Heard, nic)
		}
	}
	if len(result.Heard) > 0 {
		result.Uplink = result.Heard[0]
		generation := strconv.FormatUint(probe.generation, 10)
		cmd := protocol.Command{
			OperationID: fmt.Sprintf("%x", sha256.Sum256([]byte("network-map\x00"+id+"\x00"+member.HostID+"\x00"+result.Uplink+"\x00"+generation))),
			Kind:        "network-map",
			ResourceLifecycle: &protocol.ResourceLifecycleRequest{
				Resource: "network", Action: "map", ResourceID: id, ClusterID: s.State.ClusterID, HostID: s.State.HostID,
				ExpectedGeneration: probe.generation,
				HostUplink:         &protocol.HostUplink{HostID: member.HostID, Uplink: result.Uplink, Method: "detected"},
			},
		}
		if err := journalDetectedUplink(r.Context(), s, cmd); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

// journalDetectedUplink records the row a probe proved through the same fences a
// Controller-relayed network-map passes: the authority freeze and the master's cluster check.
func journalDetectedUplink(ctx context.Context, s *Store, cmd protocol.Command) error {
	if err := clusterRegistryCommandWritable(s, cmd); err != nil {
		return err
	}
	finish, err := BeginClusterResourceRemoval(ctx, s, cmd)
	if err != nil {
		return err
	}
	defer finish(true, true)
	return executeClusterResourceLifecycle(ctx, vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)), cmd)
}

// detectClusterUplink is the member's side. nil means the master journalled a row for this host
// and the caller reads the network again; every other outcome is the access error to report.
func detectClusterUplink(ctx context.Context, s *Store, c *http.Client, masterURL string, network protocol.NetworkRegistration) error {
	detecting := clusterConvergeRefusalf("no uplink mapped on this host for VLAN %d; detecting", network.VLAN)
	applied, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedNetworks()
	if err != nil {
		return err
	}
	// A NIC that already carries this or another cluster VLAN here is the likeliest trunk.
	var preferred []string
	for _, n := range applied {
		if n.Tombstone || !protocol.IsClusterSharedNetwork(n) || n.Uplink == "" {
			continue
		}
		if n.ID == network.ID {
			preferred = append([]string{n.Uplink}, preferred...)
		} else {
			preferred = append(preferred, n.Uplink)
		}
	}
	candidates := vmhost.UplinkCandidates(preferred)
	if len(candidates) == 0 {
		return clusterConvergeRefusalf("no link-up NIC or bond on this host to carry VLAN %d; map an uplink", network.VLAN)
	}
	key, set := s.dir+"\x00"+network.ID, strings.Join(candidates, ",")
	uplinkDetections.Lock()
	last, tried := uplinkDetections.byKey[key]
	uplinkDetections.Unlock()
	if tried && last.candidates == set && time.Since(last.at) < uplinkDetectInterval {
		return clusterConvergeRefusalf("no NIC on this host carries VLAN %d to the cluster master; map an uplink", network.VLAN)
	}
	body, err := json.Marshal(uplinkProbeRequest{Generation: network.Generation, Candidates: candidates})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(masterURL, "/")+clusterNetworkPath+network.ID+"/uplink-probe", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	var armed uplinkProbeArmed
	if err = doClusterJSON(c, req, &armed); err != nil {
		return detecting
	}
	token, err := hex.DecodeString(armed.Token)
	if err != nil || len(token) != 16 || armed.ProbeID == "" || strings.ContainsAny(armed.ProbeID, "/\\?#") {
		return detecting
	}
	uplinkDetections.Lock()
	uplinkDetections.byKey[key] = uplinkDetection{at: time.Now(), candidates: set}
	uplinkDetections.Unlock()
	for round := range uplinkProbeRounds {
		if round > 0 && sleepContext(ctx, uplinkProbeGap) != nil {
			return detecting
		}
		for _, nic := range candidates {
			// A NIC that cannot send is simply not heard.
			_ = uplinkProbeSend(nic, network.VLAN, token)
		}
	}
	if sleepContext(ctx, uplinkProbeSettle) != nil {
		return detecting
	}
	req, err = http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(masterURL, "/")+clusterNetworkPath+network.ID+"/uplink-probe/"+armed.ProbeID, nil)
	if err != nil {
		return err
	}
	var result uplinkProbeResult
	if err = doClusterJSON(c, req, &result); err != nil {
		return detecting
	}
	if result.Uplink == "" {
		return clusterConvergeRefusalf("no NIC on this host carries VLAN %d to the cluster master; map an uplink", network.VLAN)
	}
	uplinkDetections.Lock()
	delete(uplinkDetections.byKey, key)
	uplinkDetections.Unlock()
	return nil
}

func doClusterJSON(c *http.Client, req *http.Request, out any) error {
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New(resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(out)
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// uplinkProbeMAC binds a frame to its candidate: HMAC-SHA256 keyed by the probe's token over
// the NIC name. The token itself never crosses the wire, so a guest that hears one candidate's
// broadcast cannot forge a frame for another.
func uplinkProbeMAC(token []byte, nic string) []byte {
	mac := hmac.New(sha256.New, token)
	mac.Write([]byte(nic))
	return mac.Sum(nil)
}

// uplinkProbeFrame builds one broadcast probe frame, tagged when vlan is not zero.
func uplinkProbeFrame(src net.HardwareAddr, vlan int, token []byte, nic string) []byte {
	frame := append([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, src...)
	if vlan != 0 {
		frame = binary.BigEndian.AppendUint16(frame, 0x8100)
		frame = binary.BigEndian.AppendUint16(frame, uint16(vlan))
	}
	frame = binary.BigEndian.AppendUint16(frame, uplinkProbeEtherType)
	frame = append(frame, uplinkProbeMagic...)
	frame = append(frame, uplinkProbeMAC(token, nic)...)
	frame = append(frame, byte(len(nic)))
	frame = append(frame, nic...)
	for len(frame) < 60 {
		frame = append(frame, 0)
	}
	return frame
}

// uplinkProbeName returns the candidate a received frame names when its MAC proves the sender
// held token for that name. The listener's port delivers its VLAN untagged, so a frame still
// tagged is not one of ours.
func uplinkProbeName(frame, token []byte) (string, bool) {
	if len(frame) < 14 || binary.BigEndian.Uint16(frame[12:]) != uplinkProbeEtherType || !bytes.HasPrefix(frame[14:], []byte(uplinkProbeMagic)) {
		return "", false
	}
	rest := frame[14+len(uplinkProbeMagic):]
	if len(rest) < sha256.Size+1 || len(rest) < sha256.Size+1+int(rest[sha256.Size]) {
		return "", false
	}
	name := string(rest[sha256.Size+1 : sha256.Size+1+int(rest[sha256.Size])])
	if !hmac.Equal(rest[:sha256.Size], uplinkProbeMAC(token, name)) {
		return "", false
	}
	return name, true
}

func sendUplinkProbe(nic string, vlan int, token []byte) error {
	iface, err := net.InterfaceByName(nic)
	if err != nil {
		return err
	}
	if len(iface.HardwareAddr) != 6 {
		return errors.New("uplink candidate has no Ethernet address")
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	to := &unix.SockaddrLinklayer{Protocol: htons(uplinkProbeEtherType), Ifindex: iface.Index, Halen: 6}
	copy(to.Addr[:], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	return unix.Sendto(fd, uplinkProbeFrame(iface.HardwareAddr, vlan, token, nic), 0, to)
}

// listenUplinkProbe collects the candidate names of probe frames carrying token that arrive
// on port until the returned stop is called. The port is a bridge member on a real master and
// the bridge consumes its frames before protocol-specific taps run, so the socket taps every
// frame (ETH_P_ALL) behind a kernel filter for the probe EtherType, and ignores frames the port
// sends, such as a guest's on that bridge.
func listenUplinkProbe(port string, token []byte) (func() map[string]bool, error) {
	iface, err := net.InterfaceByName(port)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	if err != nil {
		return nil, err
	}
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 12},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 1, K: uplinkProbeEtherType},
		{Code: unix.BPF_RET | unix.BPF_K, K: 0xffff},
		{Code: unix.BPF_RET | unix.BPF_K},
	}
	err = unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]})
	if err == nil {
		err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: iface.Index})
	}
	if err == nil {
		err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 100000})
	}
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	heard := map[string]bool{}
	var stopped atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for !stopped.Load() {
			n, from, err := unix.Recvfrom(fd, buf, 0)
			if err != nil {
				if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
					continue
				}
				return
			}
			if ll, ok := from.(*unix.SockaddrLinklayer); ok && ll.Pkttype == unix.PACKET_OUTGOING {
				continue
			}
			if name, ok := uplinkProbeName(buf[:n], token); ok {
				heard[name] = true
			}
		}
	}()
	return func() map[string]bool {
		stopped.Store(true)
		<-done
		unix.Close(fd)
		return heard
	}, nil
}
