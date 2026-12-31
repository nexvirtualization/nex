// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/hmac"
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
	"sync"
	"sync/atomic"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
	"golang.org/x/sys/unix"
)

const privateProbeMagic = "NEXPRIVATE1"

type privateProbeRequest struct {
	Action               string `json:"action"`
	NetworkID            string `json:"network_id"`
	PeerHostID           string `json:"peer_host_id"`
	OperationID          string `json:"operation_id"`
	ProbeID              string `json:"probe_id,omitempty"`
	Token                string `json:"token,omitempty"`
	Generation           uint64 `json:"generation"`
	MembershipGeneration uint64 `json:"membership_generation"`
	EndpointDigest       string `json:"endpoint_digest"`
}

type privateProbeReply struct {
	ProbeID        string `json:"probe_id,omitempty"`
	Token          string `json:"token,omitempty"`
	Heard          bool   `json:"heard,omitempty"`
	PolicyVerified bool   `json:"policy_verified,omitempty"`
	Health         string `json:"health,omitempty"`
}

type privateProbeListener struct {
	request privateProbeRequest
	stop    func() bool
	timer   *time.Timer
}

var privateProbeListeners = struct {
	sync.Mutex
	byID map[string]*privateProbeListener
}{byID: map[string]*privateProbeListener{}}

var privateProbeListen = listenPrivateProbe
var privateProbeSend = sendPrivateProbe

func privateNetworkProbeHandler(s *Store, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if _, err := AuthenticateClusterMaster(s, r); err != nil {
		http.Error(w, "cluster master rejected", http.StatusUnauthorized)
		return
	}
	var request privateProbeRequest
	decoder := json.NewDecoder(io.LimitReader(r.Body, 1<<16))
	if decoder.Decode(&request) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		http.Error(w, "invalid private probe", http.StatusBadRequest)
		return
	}
	reply, err := executePrivateProbe(r.Context(), s, request)
	if err != nil {
		http.Error(w, "private probe unavailable", http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(reply)
}

func executePrivateProbe(ctx context.Context, s *Store, request privateProbeRequest) (privateProbeReply, error) {
	var reply privateProbeReply
	op, err := hex.DecodeString(request.OperationID)
	if err != nil || len(op) != 16 || request.NetworkID == "" || (request.Action != "observe" && (request.PeerHostID == "" || request.PeerHostID == s.State.HostID)) || (request.Action == "observe" && request.PeerHostID != "") {
		return reply, errors.New("invalid private probe identity")
	}
	membership, err := Membership(s)
	if err != nil || membership.Valid() != nil || membership.Generation != request.MembershipGeneration {
		return reply, errors.New("private probe membership changed")
	}
	if request.Action != "observe" {
		peer, ok := clusterMemberByID(membership, request.PeerHostID)
		if !ok || peer.Status != "ready" {
			return reply, errors.New("private probe peer is unavailable")
		}
	}
	networks, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedNetworks()
	if err != nil {
		return reply, err
	}
	var network *protocol.NetworkRegistration
	for i := range networks {
		if networks[i].ID == request.NetworkID && networks[i].Kind == "private" && !networks[i].Tombstone {
			network = &networks[i]
			break
		}
	}
	if network == nil || network.Private == nil || network.ClusterID != membership.ClusterID || protocol.NetworkGeneration(*network) != request.Generation {
		return reply, errors.New("private probe network changed")
	}
	digest, err := privateEndpointDigest(*network.Private, request.Generation, request.MembershipGeneration)
	if err != nil || digest != request.EndpointDigest {
		return reply, errors.New("private probe endpoint set changed")
	}
	localBound, peerBound := false, false
	for _, binding := range network.Private.Bindings {
		localBound = localBound || binding.HostID == s.State.HostID
		peerBound = peerBound || binding.HostID == request.PeerHostID
	}
	if !localBound || (request.Action != "observe" && !peerBound) {
		return reply, errors.New("private probe transport is not mapped")
	}
	bridge, tunnel := vmhost.PrivateNetworkDevices(network.ID)
	if network.Source != bridge {
		return reply, errors.New("private probe bridge changed")
	}
	switch request.Action {
	case "observe":
		if request.ProbeID != "" || request.Token != "" {
			return reply, errors.New("invalid private network observation")
		}
		health, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).VerifyPrivateNetworkCurrent(ctx, network.ID, s.State.HostID, currentPrivateBondAdmission(s, s.State.HostID))
		if err != nil {
			return reply, err
		}
		return privateProbeReply{PolicyVerified: true, Health: health}, nil
	case "arm":
		if request.ProbeID != "" || request.Token != "" {
			return reply, errors.New("invalid private probe arm")
		}
		probeID, _, err := randomHex(16)
		if err != nil {
			return reply, err
		}
		token, raw, err := randomHex(32)
		if err != nil {
			return reply, err
		}
		privateProbeListeners.Lock()
		defer privateProbeListeners.Unlock()
		if len(privateProbeListeners.byID) >= 4 {
			return reply, errors.New("private probe capacity reached")
		}
		stop, err := privateProbeListen(tunnel, raw, network.Private.MTU)
		if err != nil {
			return reply, err
		}
		key := s.dir + "\x00" + probeID
		listener := &privateProbeListener{request: request, stop: stop}
		listener.timer = time.AfterFunc(15*time.Second, func() {
			privateProbeListeners.Lock()
			if privateProbeListeners.byID[key] == listener {
				delete(privateProbeListeners.byID, key)
			} else {
				listener = nil
			}
			privateProbeListeners.Unlock()
			if listener != nil {
				listener.stop()
			}
		})
		privateProbeListeners.byID[key] = listener
		return privateProbeReply{ProbeID: probeID, Token: token}, nil
	case "send":
		token, err := hex.DecodeString(request.Token)
		probeID, idErr := hex.DecodeString(request.ProbeID)
		if err != nil || len(token) != 32 || idErr != nil || len(probeID) != 16 {
			return reply, errors.New("invalid private probe token")
		}
		if err := privateProbeSend(bridge, token, network.Private.MTU); err != nil {
			return reply, err
		}
		return reply, nil
	case "finish":
		probeID, idErr := hex.DecodeString(request.ProbeID)
		if request.Token != "" || idErr != nil || len(probeID) != 16 {
			return reply, errors.New("invalid private probe finish")
		}
		key := s.dir + "\x00" + request.ProbeID
		privateProbeListeners.Lock()
		listener := privateProbeListeners.byID[key]
		if listener != nil && listener.request.NetworkID == request.NetworkID && listener.request.PeerHostID == request.PeerHostID && listener.request.OperationID == request.OperationID && listener.request.Generation == request.Generation && listener.request.MembershipGeneration == request.MembershipGeneration && listener.request.EndpointDigest == request.EndpointDigest {
			delete(privateProbeListeners.byID, key)
			listener.timer.Stop()
		} else {
			listener = nil
		}
		privateProbeListeners.Unlock()
		if listener == nil {
			return reply, errors.New("private probe is absent or expired")
		}
		return privateProbeReply{Heard: listener.stop()}, nil
	default:
		return reply, fmt.Errorf("invalid private probe action")
	}
}

func privateEndpointDigest(network protocol.PrivateNetwork, generation, membershipGeneration uint64) (string, error) {
	return protocol.PrivateNetworkDigest(network, generation, membershipGeneration)
}

// privateProbeFrame fills the entire guest MTU so a small ping cannot prove the path.
func privateProbeFrame(source, token []byte, mtu int) ([]byte, error) {
	if len(source) != 6 || len(token) != 32 || mtu < 1280 || mtu > 65535 {
		return nil, errors.New("invalid private network probe")
	}
	frame := make([]byte, 14+mtu)
	copy(frame[:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(frame[6:12], source)
	binary.BigEndian.PutUint16(frame[12:14], uplinkProbeEtherType)
	copy(frame[14:], privateProbeMagic)
	mac := hmac.New(sha256.New, token)
	mac.Write(frame[:14+len(privateProbeMagic)])
	mac.Write(frame[14+len(privateProbeMagic)+sha256.Size:])
	copy(frame[14+len(privateProbeMagic):], mac.Sum(nil))
	return frame, nil
}

func validPrivateProbeFrame(frame, token []byte, mtu int) bool {
	if len(token) != 32 || mtu < 1280 || mtu > 65535 || len(frame) != 14+mtu || binary.BigEndian.Uint16(frame[12:14]) != uplinkProbeEtherType || !bytes.Equal(frame[14:14+len(privateProbeMagic)], []byte(privateProbeMagic)) {
		return false
	}
	start := 14 + len(privateProbeMagic)
	mac := hmac.New(sha256.New, token)
	mac.Write(frame[:start])
	mac.Write(frame[start+sha256.Size:])
	return hmac.Equal(frame[start:start+sha256.Size], mac.Sum(nil))
}

func sendPrivateProbe(bridge string, token []byte, mtu int) error {
	iface, err := net.InterfaceByName(bridge)
	if err != nil {
		return err
	}
	frame, err := privateProbeFrame(iface.HardwareAddr, token, mtu)
	if err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	to := &unix.SockaddrLinklayer{Protocol: htons(uplinkProbeEtherType), Ifindex: iface.Index, Halen: 6}
	copy(to.Addr[:], frame[:6])
	return unix.Sendto(fd, frame, 0, to)
}

// listenPrivateProbe observes only packets received on this network's VXLAN port.
func listenPrivateProbe(tunnel string, token []byte, mtu int) (func() bool, error) {
	if len(token) != 32 || mtu < 1280 || mtu > 65535 {
		return nil, errors.New("invalid private network probe")
	}
	iface, err := net.InterfaceByName(tunnel)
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
		{Code: unix.BPF_RET | unix.BPF_K, K: 0xffffffff},
		{Code: unix.BPF_RET | unix.BPF_K},
	}
	if err = unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}); err == nil {
		err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: iface.Index})
	}
	if err == nil {
		err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 100000})
	}
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	var stopped, heard atomic.Bool
	token = append([]byte(nil), token...)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, mtu+15)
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
			if validPrivateProbeFrame(buf[:n], token, mtu) {
				heard.Store(true)
			}
		}
	}()
	var once sync.Once
	return func() bool { once.Do(func() { stopped.Store(true); <-done; unix.Close(fd) }); return heard.Load() }, nil
}
