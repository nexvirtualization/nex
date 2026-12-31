// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

type clusterMACClaims struct {
	ExcludeVMID string   `json:"exclude_vm_id,omitempty"`
	MACs        []string `json:"macs"`
}

var checkNativeMACClaims = vmhost.CheckNativeMACClaims

func localClusterMACClaims(ctx context.Context, s *Store, request clusterPlacementRequest) (clusterPlacementReply, error) {
	membership, err := Membership(s)
	if err != nil || membership.Generation != request.Generation || request.OperationID == "" || len(request.OperationID) > 200 || request.MACClaims == nil || !reflect.DeepEqual(request.Command, protocol.Command{}) {
		return clusterPlacementReply{}, errors.New("invalid current-generation native MAC observation")
	}
	if err := checkNativeMACClaims(ctx, request.MACClaims.ExcludeVMID, request.MACClaims.MACs); err != nil {
		return clusterPlacementReply{}, err
	}
	current, err := Membership(s)
	if err != nil || current.Generation != membership.Generation || current.MasterHostID != membership.MasterHostID {
		return clusterPlacementReply{}, errors.New("membership changed during native MAC observation")
	}
	return clusterPlacementReply{Generation: membership.Generation, OperationID: request.OperationID, MACClaims: request.MACClaims, Accepted: true}, nil
}

func serveClusterMACClaims(w http.ResponseWriter, r *http.Request, s *Store, request clusterPlacementRequest) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	reply, err := localClusterMACClaims(ctx, s, request)
	if err != nil {
		refusePlacement(w, http.StatusConflict, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(reply)
}

// observeClusterMACClaims checks every host that can carry a shared guest network.
// Only the actual owner excludes the VM being edited from its native inventory.
func observeClusterMACClaims(ctx context.Context, s *Store, membership protocol.ClusterMembership, operationID string, vm protocol.VMCreateSpec, previous *protocol.VMCreateSpec, targetNetworks []protocol.NetworkRegistration) error {
	old := map[string]bool{}
	if previous != nil {
		for i, nic := range previous.NICs {
			old[nic.ID+"\x00"+nic.NetworkID+"\x00"+protocol.NICMAC(previous.ID, i, nic)] = true
		}
	}
	macs := []string{}
	for i, nic := range vm.NICs {
		mac := protocol.NICMAC(vm.ID, i, nic)
		if !old[nic.ID+"\x00"+nic.NetworkID+"\x00"+mac] {
			macs = append(macs, mac)
		}
	}
	if len(macs) == 0 {
		return nil
	}
	networks, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedNetworks()
	if err != nil {
		return err
	}
	shared := false
	for _, nic := range vm.NICs {
		resolved := false
		for _, network := range networks {
			if network.ID == nic.NetworkID && !network.Tombstone && network.ClusterID == vm.ClusterID {
				resolved = true
				shared = shared || protocol.IsClusterSharedNetwork(network)
			}
		}
		if !resolved {
			for _, network := range targetNetworks {
				if network.ID == nic.NetworkID && !network.Tombstone && network.ClusterID == vm.ClusterID && network.HostID == vm.HostID && (network.Kind == "bridge" || network.Kind == "network") {
					resolved = true
				}
			}
		}
		if !resolved {
			return errors.New("authoritative network inventory is incomplete for native MAC observation")
		}
	}
	ownerFound := false
	for _, member := range membership.Members {
		if member.Status == "ejected" || (!shared && member.HostID != vm.HostID) {
			continue
		}
		if member.Status != "ready" || member.Generation != membership.Generation {
			return errors.New("required native MAC inventory host is not a current ready member")
		}
		ownerFound = ownerFound || member.HostID == vm.HostID
		if member.ReplicaAckExcluded && member.HostID != vm.HostID {
			// A member recorded behind cannot answer; the guests it last reported keep their addresses.
			if err := recordedClusterMACClaims(s, member.HostID, macs); err != nil {
				return err
			}
			continue
		}
		claims := &clusterMACClaims{MACs: macs}
		if member.HostID == vm.HostID && previous != nil {
			claims.ExcludeVMID = vm.ID
		}
		request := clusterPlacementRequest{Generation: membership.Generation, OperationID: operationID, MACClaims: claims}
		if member.HostID == s.State.HostID {
			if _, err := localClusterMACClaims(ctx, s, request); err != nil {
				return classifyNativeMACRefusal(err)
			}
			continue
		}
		if err := requestClusterMACClaims(ctx, s, member, request); err != nil {
			return err
		}
	}
	if !ownerFound {
		return errors.New("VM owner native MAC inventory is unavailable")
	}
	return nil
}

// recordedClusterMACClaims checks the MACs against the VMs a host last reported to this master.
func recordedClusterMACClaims(s *Store, hostID string, macs []string) error {
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	inventory, reported := state.Inventory[hostID]
	if err != nil || !reported || inventory.HostID != hostID {
		return errors.New("host " + hostID + " is behind the cluster and has never reported its VMs, so its MAC addresses are unknown")
	}
	for _, reportedVM := range inventory.VMs {
		for i, nic := range reportedVM.NICs {
			mac := protocol.NICMAC(reportedVM.ID, i, nic)
			if slices.ContainsFunc(macs, func(claim string) bool { return strings.EqualFold(claim, mac) }) {
				return nicInputRefusal("MAC address " + mac + " is already used by VM " + reportedVM.Name + " on host " + hostID)
			}
		}
	}
	return nil
}

func requestClusterMACClaims(ctx context.Context, s *Store, member protocol.ClusterMember, request clusterPlacementRequest) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	client, err := ClusterMemberPeerClient(s, member.PeerOrigin, member.HostID)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	body, err := json.Marshal(request)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(member.PeerOrigin, "/")+clusterPlacementPath, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := client.Do(req)
	if err != nil {
		return errors.New("required native MAC inventory is unavailable")
	}
	defer response.Body.Close()
	var reply clusterPlacementReply
	decodeErr := json.NewDecoder(io.LimitReader(response.Body, clusterPlacementLimit)).Decode(&reply)
	if decodeErr == nil && response.StatusCode != http.StatusOK && reply.Error != "" {
		refusal := errors.New(placementError(errors.New(reply.Error)))
		if response.StatusCode == http.StatusConflict {
			return classifyNativeMACRefusal(refusal)
		}
		return refusal
	}
	if decodeErr != nil || response.StatusCode != http.StatusOK || !reply.Accepted || reply.Generation != request.Generation || reply.OperationID != request.OperationID || !reflect.DeepEqual(reply.MACClaims, request.MACClaims) {
		return errors.New("required native MAC inventory was not acknowledged; verify Core versions and native domains")
	}
	return nil
}

func classifyNativeMACRefusal(err error) error {
	if err != nil && strings.HasPrefix(err.Error(), "MAC address ") && strings.Contains(err.Error(), " is already used by VM ") {
		return nicInputRefusal(err.Error())
	}
	return err
}
