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
	uplinkProbeLimit      = 16 // each member runs one probe at a time
	uplinkProbeLifetime   = 15 * time.Second
	uplinkProbeRounds     = 3
	uplinkProbeGap        = 100 * time.Millisecond
	uplinkProbeSettle     = 500 * time.Millisecond
	uplinkDetectInterval  = 5 * time.Minute
	// How soon a probe that could not finish runs again, and a shared network's bridge that was not
	// heard once.
	uplinkProbeRetry = 15 * time.Second
	// How soon a shared network's bridge is tested again once it has failed.
	sharedBridgeFailedInterval = time.Minute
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

// uplinkProbeNow is the clock a member's probes repeat on. Tests move it.
var uplinkProbeNow = time.Now

type uplinkProbe struct {
	networkID, hostID string
	generation        uint64
	candidates        []string
	shared            bool
	stop              func() map[string]bool
	expire            *time.Timer
}

// uplinkProbes are the listeners this master has armed. They are process-local: a restart
// drops them and the member simply detects again.
var uplinkProbes = struct {
	sync.Mutex
	byID map[string]*uplinkProbe
}{byID: map[string]*uplinkProbe{}}

// uplinkDetections throttles a member's detection per network: until next unless its candidate NIC
// set changed. finished tells a detection that heard nothing from one that did not end.
// Process-local, like the master's listeners.
var uplinkDetections = struct {
	sync.Mutex
	byKey map[string]uplinkDetection
}{byKey: map[string]uplinkDetection{}}

type uplinkDetection struct {
	next       time.Time
	candidates string
	finished   bool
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
	if json.NewDecoder(io.LimitReader(r.Body, 1<<12)).Decode(&request) != nil || len(request.Candidates) == 0 {
		http.Error(w, "invalid uplink probe", http.StatusBadRequest)
		return
	}
	i := slices.IndexFunc(applied, func(n protocol.NetworkRegistration) bool {
		return n.ID == id && (n.Kind == "vlan" || n.Kind == "shared") && !n.Tombstone
	})
	if i < 0 {
		http.NotFound(w, r)
		return
	}
	network := applied[i]
	shared, port := network.Kind == "shared", clusterGuestPort(network)
	valid := validUplinkCandidates(request.Candidates)
	if shared {
		port = protocol.LocalBridge(network, s.State.HostID)
		bridge := protocol.LocalBridge(network, member.HostID)
		valid = port != "" && bridge != "" && slices.Equal(request.Candidates, []string{bridge})
	}
	if !valid {
		http.Error(w, "invalid uplink probe", http.StatusBadRequest)
		return
	}
	if protocol.NetworkGeneration(network) != request.Generation || protocol.LocalUplink(network, member.HostID, s.State.HostID) != "" {
		http.Error(w, "network generation changed or this host already has an uplink", http.StatusConflict)
		return
	}
	if shared {
		// A test through a dead port would blame the member, so it does not run.
		err := vmhost.CheckSharedBridgeUp(port)
		if err == nil {
			err = vmhost.CheckSharedBridgeLink(port)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusFailedDependency)
			return
		}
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
	stop, err := uplinkProbeListen(port, raw)
	if err != nil {
		http.Error(w, "cluster master cannot listen on its guest port for this network", http.StatusServiceUnavailable)
		return
	}
	probe := &uplinkProbe{networkID: id, hostID: member.HostID, generation: request.Generation, candidates: request.Candidates, shared: shared, stop: stop}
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
// frame the master heard. Nothing heard writes nothing, and neither does a shared network's probe,
// which only tests the bridge the operator chose.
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
	if heard == nil {
		status := http.StatusServiceUnavailable
		if probe.shared {
			status = http.StatusFailedDependency // The master's own bridge went down.
		}
		http.Error(w, "the cluster master stopped listening before the probe finished", status)
		return
	}
	result := uplinkProbeResult{Heard: []string{}}
	for _, nic := range probe.candidates {
		if heard[nic] {
			result.Heard = append(result.Heard, nic)
		}
	}
	if len(result.Heard) > 0 && !probe.shared {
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
	unheard := clusterConvergeRefusalf("no NIC on this host carries VLAN %d to the cluster master; map an uplink", network.VLAN)
	if tried && last.candidates == set && uplinkProbeNow().Before(last.next) {
		if last.finished {
			return unheard
		}
		return detecting
	}
	armed, token, err := armMemberProbe(ctx, c, masterURL, network, candidates)
	if err != nil {
		return detecting
	}
	result, err := finishMemberProbe(ctx, c, masterURL, network, candidates, armed, token)
	wait := uplinkDetectInterval
	if err != nil {
		wait = uplinkProbeRetry
	}
	uplinkDetections.Lock()
	defer uplinkDetections.Unlock()
	uplinkDetections.byKey[key] = uplinkDetection{next: uplinkProbeNow().Add(wait), candidates: set, finished: err == nil}
	if err != nil {
		return detecting
	}
	if result.Uplink == "" {
		return unheard
	}
	delete(uplinkDetections.byKey, key)
	return nil
}

// armMemberProbe asks the master to listen for this host's probe frames. Any error, here or in
// finishMemberProbe, means the test did not run and says nothing about the link.
func armMemberProbe(ctx context.Context, c *http.Client, masterURL string, network protocol.NetworkRegistration, candidates []string) (uplinkProbeArmed, []byte, error) {
	var armed uplinkProbeArmed
	body, err := json.Marshal(uplinkProbeRequest{Generation: network.Generation, Candidates: candidates})
	if err != nil {
		return armed, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(masterURL, "/")+clusterNetworkPath+network.ID+"/uplink-probe", bytes.NewReader(body))
	if err != nil {
		return armed, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if err = doClusterJSON(c, req, &armed); err != nil {
		return armed, nil, err
	}
	token, err := hex.DecodeString(armed.Token)
	if err != nil || len(token) != 16 || armed.ProbeID == "" || strings.ContainsAny(armed.ProbeID, "/\\?#") {
		return armed, nil, errors.New("invalid uplink probe response")
	}
	return armed, token, nil
}

// finishMemberProbe sends the frames and reads which of them the master heard.
func finishMemberProbe(ctx context.Context, c *http.Client, masterURL string, network protocol.NetworkRegistration, candidates []string, armed uplinkProbeArmed, token []byte) (uplinkProbeResult, error) {
	var result uplinkProbeResult
	sent := false
	for round := range uplinkProbeRounds {
		if round > 0 {
			if err := sleepContext(ctx, uplinkProbeGap); err != nil {
				return result, err
			}
		}
		for _, nic := range candidates {
			if uplinkProbeSend(nic, network.VLAN, token) == nil {
				sent = true
			}
		}
	}
	if err := sleepContext(ctx, uplinkProbeSettle); err != nil {
		return result, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(masterURL, "/")+clusterNetworkPath+network.ID+"/uplink-probe/"+armed.ProbeID, nil)
	if err != nil {
		return result, err
	}
	err = doClusterJSON(c, req, &result)
	// Always finish the master's listener, but a local send failure proves no link failure.
	if err == nil && !sent {
		err = errors.New("no uplink probe frame could be sent")
	}
	return result, err
}

// sharedBridgeTests holds what this member last found out about each shared network's bridge, and
// when to test it again. Process-local: after a restart the bridge is simply tested again.
var sharedBridgeTests = struct {
	sync.Mutex
	byKey map[string]sharedBridgeTest
}{byKey: map[string]sharedBridgeTest{}}

type sharedBridgeTest struct {
	between    string // this host's bridge, the master and its bridge
	generation uint64
	next       time.Time
	misses     int   // tests in a row the master did not hear
	refusal    error // why the bridge cannot be used, nil when it can
}

var errSharedBridgeUntested = errors.New("this host's bridge has not been tested yet")

// errMasterBridgeUnusable is the master answering that its own bridge cannot take part in a test.
var errMasterBridgeUnusable = errors.New("the cluster master's own bridge does not work")

// sharedBridgeUnreachable ends the access error of a host the master did not hear.
const sharedBridgeUnreachable = " can't reach the cluster master. Check it is plugged into the same network as the other hosts."

// checkSharedBridge reports why this member cannot use a shared network's bridge: it is missing or
// has no link, or the master heard nothing sent from it twice in a row, so it is plugged into another
// network. Until a test has answered it reports errSharedBridgeUntested; later a test that could not
// run keeps the last answer. With the master left out of the network, or its own bridge not working,
// there is nothing to compare with, and an untested bridge can be used.
func checkSharedBridge(ctx context.Context, s *Store, c *http.Client, masterURL string, network protocol.NetworkRegistration) error {
	membership, err := Membership(s)
	if err != nil {
		return err
	}
	key := s.dir + "\x00" + network.ID
	sharedBridgeTests.Lock()
	test := sharedBridgeTests.byKey[key]
	sharedBridgeTests.Unlock()
	onMaster := protocol.LocalBridge(network, membership.MasterHostID)
	unusable := vmhost.CheckSharedBridgeUp(network.Source)
	if unusable == nil && onMaster != "" {
		unusable = vmhost.CheckSharedBridgeLink(network.Source)
	}
	if unusable != nil {
		test = sharedBridgeTest{refusal: clusterConvergeRefusalf("%s", unusable)}
	} else if onMaster == "" {
		test = sharedBridgeTest{}
	} else {
		between, now := network.Source+"\x00"+membership.MasterHostID+"\x00"+onMaster, uplinkProbeNow()
		if test.between != between {
			test = sharedBridgeTest{between: between, refusal: errSharedBridgeUntested}
		}
		if test.generation != network.Generation || !now.Before(test.next) {
			test.generation, test.next = network.Generation, now.Add(uplinkProbeRetry)
			armed, token, err := armMemberProbe(ctx, c, masterURL, network, []string{network.Source})
			if err != nil && err != errMasterBridgeUnusable && test.refusal == errSharedBridgeUntested {
				// The master is busy or not listening: ask again on the next pass.
				test.next = now
			}
			if err == nil {
				var result uplinkProbeResult
				if result, err = finishMemberProbe(ctx, c, masterURL, network, []string{network.Source}, armed, token); err == nil {
					if len(result.Heard) != 0 {
						test.misses, test.refusal, test.next = 0, nil, now.Add(uplinkDetectInterval)
					} else if test.misses++; test.misses > 1 {
						test.refusal, test.next = clusterConvergeRefusalf("%s", network.Source+sharedBridgeUnreachable), now.Add(sharedBridgeFailedInterval)
					}
				}
			}
			if err == errMasterBridgeUnusable && test.refusal == errSharedBridgeUntested {
				test.refusal = nil
			}
		}
	}
	sharedBridgeTests.Lock()
	sharedBridgeTests.byKey[key] = test
	sharedBridgeTests.Unlock()
	return test.refusal
}

func doClusterJSON(c *http.Client, req *http.Request, out any) error {
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusFailedDependency {
		return errMasterBridgeUnusable
	}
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

// vlanTagPresent is where a socket filter reads whether the kernel took an 802.1Q tag off the
// frame: SKF_AD_OFF + SKF_AD_VLAN_TAG_PRESENT.
const vlanTagPresent = 0xfffff000 + 48

var uplinkProbeFilter = []unix.SockFilter{
	{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: vlanTagPresent},
	{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 3, K: 0},
	{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 12},
	{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 1, K: uplinkProbeEtherType},
	{Code: unix.BPF_RET | unix.BPF_K, K: 0xffff},
	{Code: unix.BPF_RET | unix.BPF_K},
}

func attachUplinkProbeFilter(fd int) error {
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(uplinkProbeFilter)), Filter: &uplinkProbeFilter[0]})
}

// listenUplinkProbe collects the candidate names of probe frames carrying token that arrive
// on port until the returned stop is called. The port is a bridge member on a real master and
// the bridge consumes its frames before protocol-specific taps run, so the socket taps every
// frame (ETH_P_ALL) behind a kernel filter for the probe EtherType, and ignores frames the port
// sends, such as a guest's on that bridge. The kernel keeps an 802.1Q tag beside the frame, not in
// it, so the filter also drops frames of a VLAN this port only passes through. The stop function
// returns nil when the port went away while it listened.
func listenUplinkProbe(port string, token []byte) (func() map[string]bool, error) {
	iface, err := net.InterfaceByName(port)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	if err != nil {
		return nil, err
	}
	err = attachUplinkProbeFilter(fd)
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
				heard = nil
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
