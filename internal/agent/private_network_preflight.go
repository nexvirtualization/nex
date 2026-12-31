// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

type privatePreflightRequest struct {
	Network              protocol.PrivateNetwork `json:"network"`
	MembershipGeneration uint64                  `json:"membership_generation"`
}

type privatePreflightReply struct {
	Digest string `json:"digest,omitempty"`
	Error  string `json:"error,omitempty"`
}

func privatePreflightHandler(s *Store, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if _, err := AuthenticateClusterMaster(s, r); err != nil {
		http.Error(w, "cluster master rejected", http.StatusUnauthorized)
		return
	}
	var request privatePreflightRequest
	decoder := json.NewDecoder(io.LimitReader(r.Body, 1<<16))
	if decoder.Decode(&request) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		http.Error(w, "invalid private preflight", http.StatusBadRequest)
		return
	}
	membership, err := Membership(s)
	if err != nil || membership.Generation != request.MembershipGeneration || request.Network.VNI != 1 {
		http.Error(w, "private preflight authority changed", http.StatusConflict)
		return
	}
	if err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).CheckPrivateTransportBindingCurrent(r.Context(), request.Network, s.State.HostID, currentPrivateBondAdmission(s, s.State.HostID)); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(privatePreflightReply{Error: err.Error()})
		return
	}
	digest, err := protocol.PrivateNetworkDigest(request.Network, 1, membership.Generation)
	if err != nil {
		http.Error(w, "invalid private preflight", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(privatePreflightReply{Digest: digest})
}

// currentPrivateBondAdmission is invoked only after the native operations lock is held.
func currentPrivateBondAdmission(s *Store, hostID string) vmhost.PrivateBondAdmission {
	return func() (vmhost.PrivateNetworkAuthoritySnapshot, func(), error) {
		records, release, err := currentBondAuthority(s)
		if err != nil {
			return vmhost.PrivateNetworkAuthoritySnapshot{}, nil, err
		}
		bonds := map[string]protocol.Bond{}
		for _, r := range records {
			if r.Tombstone || r.Status != "succeeded" {
				continue
			}
			pending := false
			for _, reservation := range r.Reservations {
				if reservation.HostID == hostID && reservation.Status == "pending" {
					pending = true
				}
			}
			if pending {
				continue
			}
			for _, binding := range r.Bond.Bindings {
				if binding.HostID == hostID {
					bonds[r.Bond.ID] = r.Bond
				}
			}
		}
		peer, err := loadClusterPeer(s)
		if err != nil || peer.Membership.Valid() != nil {
			release()
			return vmhost.PrivateNetworkAuthoritySnapshot{}, nil, errors.New("current private membership is unavailable")
		}
		return vmhost.PrivateNetworkAuthoritySnapshot{MembershipGeneration: peer.Membership.Generation, Bonds: bonds}, release, nil
	}
}

// preflightPrivateNetwork obtains host-local checks for every explicitly selected path.
func preflightPrivateNetwork(ctx context.Context, s *Store, membership protocol.ClusterMembership, network protocol.PrivateNetwork) error {
	network.VNI = 1
	if err := protocol.ValidatePrivateNetwork(network); err != nil {
		return err
	}
	digest, err := protocol.PrivateNetworkDigest(network, 1, membership.Generation)
	if err != nil {
		return err
	}
	for _, binding := range network.Bindings {
		member, ok := clusterMemberByID(membership, binding.HostID)
		if !ok || member.Status != "ready" {
			return errors.New("private transport host is not a ready cluster member")
		}
		if member.HostID == s.State.HostID {
			if err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).CheckPrivateTransportBindingCurrent(ctx, network, member.HostID, currentPrivateBondAdmission(s, member.HostID)); err != nil {
				return fmt.Errorf("private transport on host %s: %w", member.HostID, err)
			}
			continue
		}
		if member.PeerOrigin == "" {
			return fmt.Errorf("private transport on host %s is unavailable", member.HostID)
		}
		client, err := ClusterMemberPeerClient(s, member.PeerOrigin, member.HostID)
		if err != nil {
			return fmt.Errorf("private transport on host %s is unavailable", member.HostID)
		}
		body, err := json.Marshal(privatePreflightRequest{Network: network, MembershipGeneration: membership.Generation})
		if err != nil {
			client.CloseIdleConnections()
			return err
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(member.PeerOrigin, "/")+clusterNetworkPath+"private-preflight", bytes.NewReader(body))
		if err != nil {
			client.CloseIdleConnections()
			return err
		}
		request.Header.Set("Content-Type", "application/json")
		response, err := client.Do(request)
		if err != nil {
			client.CloseIdleConnections()
			return fmt.Errorf("private transport on host %s is unavailable", member.HostID)
		}
		var reply privatePreflightReply
		decoder := json.NewDecoder(io.LimitReader(response.Body, 4096))
		decodeErr := decoder.Decode(&reply)
		if decodeErr == nil && decoder.Decode(&struct{}{}) != io.EOF {
			decodeErr = errors.New("trailing response")
		}
		response.Body.Close()
		client.CloseIdleConnections()
		if response.StatusCode != http.StatusOK || decodeErr != nil || reply.Digest != digest {
			if decodeErr == nil && reply.Error != "" && len(reply.Error) <= 256 && !strings.ContainsFunc(reply.Error, unicode.IsControl) {
				return fmt.Errorf("private transport on host %s: %s", member.HostID, reply.Error)
			}
			return fmt.Errorf("private transport on host %s is unavailable", member.HostID)
		}
	}
	current, err := Membership(s)
	if err != nil || current.Generation != membership.Generation || current.MasterHostID != s.State.HostID {
		return errors.New("cluster membership changed during private network preflight")
	}
	for _, binding := range network.Bindings {
		before, beforeOK := clusterMemberByID(membership, binding.HostID)
		after, afterOK := clusterMemberByID(current, binding.HostID)
		if !beforeOK || !afterOK || after.Status != "ready" || before.CertificateSHA256 != after.CertificateSHA256 || before.PeerOrigin != after.PeerOrigin {
			return errors.New("private transport authority changed during preflight")
		}
	}
	return nil
}

func preflightPrivateMap(ctx context.Context, s *Store, membership protocol.ClusterMembership, request protocol.ResourceLifecycleRequest) error {
	if request.PrivateBinding == nil {
		return errors.New("private transport binding is missing")
	}
	networks, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedNetworks()
	if err != nil {
		return err
	}
	for _, network := range networks {
		if network.ID != request.ResourceID || network.Kind != "private" || network.Tombstone || network.Private == nil {
			continue
		}
		if protocol.NetworkGeneration(network) != request.ExpectedGeneration {
			return errors.New("private network generation changed")
		}
		candidate, err := protocol.MapPrivateBinding(*network.Private, *request.PrivateBinding)
		if err != nil {
			return err
		}
		return preflightPrivateNetwork(ctx, s, membership, candidate)
	}
	return errors.New("private network is unavailable")
}
