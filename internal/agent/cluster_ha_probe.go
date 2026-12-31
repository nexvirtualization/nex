// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const clusterHAPath = "/api/v1/cluster/ha/"

const haProbeBodyLimit = 1 << 20

// haLeaseKey is a sanlock VM resource key (vmhost.SanlockVMResourceKey). A VM has at most 8 disks.
var haLeaseKey = regexp.MustCompile(`^nexvm-[0-9a-f]{40}$`)

const haMaxLeaseKeys = 8

// clusterHAProbe runs one HA check on hostID and returns its result; an empty hostID or the
// master's own ID runs it here. An error means the host did not answer, so the check is unknown,
// not failed.
var clusterHAProbe = func(ctx context.Context, s *Store, hostID string, req protocol.HAProbeRequest) (protocol.HAProbeResult, error) {
	if hostID == "" || hostID == s.State.HostID {
		return runHAProbe(ctx, s, req)
	}
	var result protocol.HAProbeResult
	timeout := time.Duration(haProbeSeconds(req)+10) * time.Second
	return result, clusterHAPeerCall(ctx, s, hostID, "probe", timeout, req, &result)
}

// clusterHAVMActionTimeout bounds a restart, the dial included: the pass waits for it.
const clusterHAVMActionTimeout = time.Minute

// clusterHAVMAction asks the VM's own host to reset or start it.
var clusterHAVMAction = func(ctx context.Context, s *Store, hostID string, req protocol.HAVMActionRequest) error {
	if hostID == "" || hostID == s.State.HostID {
		ctx, cancel := context.WithTimeout(ctx, clusterHAVMActionTimeout)
		defer cancel()
		return runHAVMAction(ctx, s, req)
	}
	return clusterHAPeerCall(ctx, s, hostID, "vm-action", clusterHAVMActionTimeout, req, nil)
}

// clusterHAPeerCall posts one request to a member over the authenticated cluster peer channel.
// Any transport failure or non-200 answer is an error: the caller treats it as unknown.
func clusterHAPeerCall(ctx context.Context, s *Store, hostID, route string, timeout time.Duration, body, out any) error {
	membership, err := Membership(s)
	if err != nil {
		return err
	}
	member, ok := clusterMemberByID(membership, hostID)
	if !ok || member.PeerOrigin == "" {
		return errors.New("host " + hostID + " has no peer address")
	}
	client, err := ClusterMemberPeerClient(s, member.PeerOrigin, hostID)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	client.Timeout = 0
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(member.PeerOrigin, "/")+clusterHAPath+route, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := client.Do(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		message, _ := io.ReadAll(io.LimitReader(response.Body, 512))
		return fmt.Errorf("host %s answered HTTP %d: %s", hostID, response.StatusCode, strings.TrimSpace(string(message)))
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(response.Body, 1<<16)).Decode(out)
}

// ClusterHAHandler is mounted by ClusterPeerHandler. It serves only the current cluster master,
// and runs exactly the one check or VM action the master asks for.
func ClusterHAHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := AuthenticateClusterMaster(s, r); err != nil {
			http.Error(w, "cluster master rejected", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16))
		var answer any
		var err error
		switch strings.TrimPrefix(r.URL.Path, clusterHAPath) {
		case "probe":
			var req protocol.HAProbeRequest
			if decoder.Decode(&req) != nil {
				http.Error(w, "invalid HA probe", http.StatusBadRequest)
				return
			}
			answer, err = runHAProbe(r.Context(), s, req)
		case "vm-action":
			var req protocol.HAVMActionRequest
			if decoder.Decode(&req) != nil {
				http.Error(w, "invalid HA VM action", http.StatusBadRequest)
				return
			}
			err = runHAVMAction(r.Context(), s, req)
		default:
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, placementError(err), http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(answer)
	})
}

func haProbeSeconds(req protocol.HAProbeRequest) int {
	if req.TimeoutSeconds <= 0 {
		return 5
	}
	return min(req.TimeoutSeconds, 60)
}

// runHAProbe runs one check on this host. A failed check is a result; an error means it could not
// be run at all (bad request, libvirt unreadable).
func runHAProbe(ctx context.Context, s *Store, req protocol.HAProbeRequest) (protocol.HAProbeResult, error) {
	seconds := haProbeSeconds(req)
	switch req.Kind {
	case protocol.HAProbePing, protocol.HAProbeTCP, protocol.HAProbeHTTP, protocol.HAProbeDNS:
		// The master's trigger validation is the one definition of a usable target.
		check := protocol.HATrigger{ID: "probe", Kind: req.Kind, Target: req.Target, ExpectStatus: req.ExpectStatus,
			ExpectText: req.ExpectText, MaxResponseMS: req.MaxResponseMS, SkipTLSVerify: req.SkipTLSVerify,
			IntervalSeconds: 3600, TimeoutSeconds: seconds, Failures: 1, Action: protocol.HAAction{Kind: protocol.HAActionNotify}}
		if err := check.Valid(); err != nil {
			return protocol.HAProbeResult{}, err
		}
	case protocol.HAProbeVM:
		if !uuidLike(req.VMID) {
			return protocol.HAProbeResult{}, errors.New("invalid VM identity")
		}
		if len(req.LeaseKeys) > haMaxLeaseKeys || slices.ContainsFunc(req.LeaseKeys, func(key string) bool { return !haLeaseKey.MatchString(key) }) {
			return protocol.HAProbeResult{}, errors.New("invalid lease keys")
		}
	case protocol.HAProbeHostUsage:
	default:
		return protocol.HAProbeResult{}, errors.New("unknown probe kind")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(seconds)*time.Second)
	defer cancel()
	switch req.Kind {
	case protocol.HAProbePing:
		return haPing(ctx, req.Target, seconds)
	case protocol.HAProbeTCP:
		return haTCP(ctx, req.Target, seconds), nil
	case protocol.HAProbeHTTP:
		return haHTTP(ctx, req, seconds), nil
	case protocol.HAProbeDNS:
		return haDNS(ctx, req.Target, seconds), nil
	case protocol.HAProbeVM:
		state, reason, agentOK, err := vmhost.HAObserveVM(ctx, req.VMID)
		if err != nil {
			return protocol.HAProbeResult{}, err
		}
		detail := "VM is " + state
		if reason != "" {
			detail += " (" + reason + ")"
		}
		held := false
		if state == "running" {
			if held, err = vmhost.HALeasesHeld(ctx, req.VMID, req.LeaseKeys); err != nil {
				return protocol.HAProbeResult{}, err
			}
		}
		return protocol.HAProbeResult{OK: state == "running", Detail: detail, VMState: state, VMReason: reason, AgentOK: agentOK, LeasesHeld: held}, nil
	}
	return haHostUsage(ctx)
}

// haFailure words a failed check for an operator.
func haFailure(err error, seconds int) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return "timed out after " + strconv.Itoa(seconds) + " s"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		if dns.IsTimeout {
			return "timed out after " + strconv.Itoa(seconds) + " s"
		}
		return "name did not resolve"
	}
	return err.Error()
}

func haTCP(ctx context.Context, target string, seconds int) protocol.HAProbeResult {
	start := time.Now()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", target)
	if err != nil {
		return protocol.HAProbeResult{Detail: haFailure(err, seconds)}
	}
	conn.Close()
	return protocol.HAProbeResult{OK: true, Detail: "connected to " + target, ResponseMS: int(time.Since(start).Milliseconds())}
}

func haDNS(ctx context.Context, name string, seconds int) protocol.HAProbeResult {
	start := time.Now()
	addrs, err := net.DefaultResolver.LookupHost(ctx, name)
	if err != nil {
		return protocol.HAProbeResult{Detail: haFailure(err, seconds)}
	}
	return protocol.HAProbeResult{OK: true, Detail: name + " resolves to " + addrs[0], ResponseMS: int(time.Since(start).Milliseconds())}
}

func haHTTP(ctx context.Context, req protocol.HAProbeRequest, seconds int) protocol.HAProbeResult {
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: req.SkipTLSVerify}}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, req.Target, nil)
	if err != nil {
		return protocol.HAProbeResult{Detail: err.Error()}
	}
	start := time.Now()
	response, err := (&http.Client{Transport: transport}).Do(request)
	if err != nil {
		return protocol.HAProbeResult{Detail: haFailure(err, seconds)}
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, haProbeBodyLimit))
	elapsed := int(time.Since(start).Milliseconds())
	result := protocol.HAProbeResult{ResponseMS: elapsed}
	status := response.StatusCode
	switch {
	case err != nil:
		result.Detail = haFailure(err, seconds)
	case req.ExpectStatus != 0 && status != req.ExpectStatus:
		result.Detail = fmt.Sprintf("HTTP %d from %s, expected %d", status, req.Target, req.ExpectStatus)
	case req.ExpectStatus == 0 && (status < 200 || status > 399):
		result.Detail = fmt.Sprintf("HTTP %d from %s", status, req.Target)
	case req.ExpectText != "" && !bytes.Contains(body, []byte(req.ExpectText)):
		result.Detail = "the page does not contain the expected text"
	case req.MaxResponseMS != 0 && elapsed > req.MaxResponseMS:
		result.Detail = fmt.Sprintf("answered in %d ms, over the %d ms limit", elapsed, req.MaxResponseMS)
	default:
		result.OK, result.Detail = true, fmt.Sprintf("HTTP %d from %s", status, req.Target)
	}
	return result
}

// haPing sends one ICMP echo over a raw socket. Nex Core runs as root and its image ships no
// ping binary, so the check is built in; it is IPv4 only (shortcut: add ip6:ipv6-icmp when a
// policy needs an IPv6 target). A name with no IPv4 address and a socket this host cannot use
// are errors, not a failed ping, so the check reads unknown.
func haPing(ctx context.Context, target string, seconds int) (protocol.HAProbeResult, error) {
	addrs, err := net.DefaultResolver.LookupIP(ctx, "ip", strings.Trim(target, "[]"))
	if err != nil {
		return protocol.HAProbeResult{Detail: haFailure(err, seconds)}, nil
	}
	i := slices.IndexFunc(addrs, func(a net.IP) bool { return a.To4() != nil })
	if i < 0 {
		return protocol.HAProbeResult{}, errors.New(target + " has no IPv4 address to ping")
	}
	addr := addrs[i]
	conn, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return protocol.HAProbeResult{}, fmt.Errorf("cannot send ping: %w", err)
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	id := uint16(os.Getpid())
	echo := []byte{8, 0, 0, 0, byte(id >> 8), byte(id), 0, 1, 'n', 'e', 'x', 'h', 'a', 'p', 'n', 'g'}
	binary.BigEndian.PutUint16(echo[2:], icmpChecksum(echo))
	start := time.Now()
	if _, err = conn.WriteTo(echo, &net.IPAddr{IP: addr}); err != nil {
		return protocol.HAProbeResult{}, errors.New("cannot send ping: " + err.Error())
	}
	reply := make([]byte, 1500)
	for {
		n, from, err := conn.ReadFrom(reply)
		if err != nil {
			return protocol.HAProbeResult{Detail: haFailure(err, seconds)}, nil
		}
		if n >= 8 && reply[0] == 0 && binary.BigEndian.Uint16(reply[4:]) == id && from.(*net.IPAddr).IP.Equal(addr) {
			return protocol.HAProbeResult{OK: true, Detail: "ping answered", ResponseMS: int(time.Since(start).Milliseconds())}, nil
		}
	}
}

func icmpChecksum(b []byte) uint16 {
	sum := uint32(0)
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// haHostUsage samples this host's counters twice, one second apart, with the same reader the
// usage history uses, and reports CPU, memory and network as percent of capacity. Network is
// receive plus transmit bits per second over the summed speed of the physical links that are up.
func haHostUsage(ctx context.Context) (protocol.HAProbeResult, error) {
	first, _ := readHostPoints(time.Now(), counters{})
	select {
	case <-ctx.Done():
		return protocol.HAProbeResult{}, ctx.Err()
	case <-time.After(time.Second):
	}
	_, points := readHostPoints(time.Now(), first)
	value := map[string]float64{}
	for _, p := range points {
		value[p.Key] = p.Value
	}
	var result protocol.HAProbeResult
	if cpu, ok := value["cpu.total"]; ok && !math.IsNaN(cpu) {
		result.CPUPercent = cpu
	}
	if total := value["memory.total"]; total > 0 && !math.IsNaN(value["memory.used"]) {
		result.MemoryPercent = 100 * value["memory.used"] / total
	}
	var bitsPerSecond, capacity float64
	ifaces, _ := net.Interfaces()
	for _, i := range ifaces {
		if i.Flags&net.FlagUp == 0 || nicKind(i.Name, i.Flags) != "physical" {
			continue
		}
		speed, err := os.ReadFile("/sys/class/net/" + i.Name + "/speed")
		mbit, _ := strconv.ParseFloat(strings.TrimSpace(string(speed)), 64)
		if err != nil || mbit <= 0 { // an unreadable or unknown (-1) link speed counts no capacity
			continue
		}
		capacity += mbit * 1e6
		for _, dir := range []string{"rx", "tx"} {
			if v := value["net."+i.Name+"."+dir]; !math.IsNaN(v) {
				bitsPerSecond += v * 8
			}
		}
	}
	if capacity > 0 {
		result.NetworkPercent = 100 * bitsPerSecond / capacity
	}
	result.OK = true
	result.Detail = fmt.Sprintf("CPU %.0f%%, memory %.0f%%, network %.0f%%", result.CPUPercent, result.MemoryPercent, result.NetworkPercent)
	return result, nil
}

// runHAVMAction restarts a VM that is defined on this host, through the same admitted vm-power
// path an operator's request takes (the cluster master's start permit included).
func runHAVMAction(ctx context.Context, s *Store, req protocol.HAVMActionRequest) error {
	action := map[string]string{protocol.HAVMReset: "force-reboot", protocol.HAVMStart: "start"}[req.Action]
	if action == "" || !uuidLike(req.VMID) {
		return errors.New("invalid HA VM action")
	}
	if _, err := vmhost.ManagedVMState(ctx, req.VMID); err != nil {
		return errors.New("this host does not own a VM that can be restarted: " + req.VMID)
	}
	op, err := randomPermit()
	if err != nil {
		return err
	}
	return localClusterUpdateGuests{s}.power(ctx, op, req.VMID, action)
}
