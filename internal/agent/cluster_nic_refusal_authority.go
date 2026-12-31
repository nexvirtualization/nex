// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func encodeNICRefusals(refusals map[string]clusterNICRefusal) (json.RawMessage, error) {
	if err := validateNICRefusals(refusals); err != nil {
		return nil, err
	}
	if len(refusals) == 0 {
		return nil, nil
	}
	return json.Marshal(refusals)
}

// A rehomed host keeps former-cluster replay fences locally. Only the cluster
// currently granting authority publishes them; returning to that cluster exposes
// the same complete receipts again without retiring any already-sent request.
func nicRefusalsForCluster(refusals map[string]clusterNICRefusal, clusterID string) map[string]clusterNICRefusal {
	for _, receipt := range refusals {
		if receipt.Request.ClusterID != clusterID {
			current := make(map[string]clusterNICRefusal)
			for id, receipt := range refusals {
				if receipt.Request.ClusterID == clusterID {
					current[id] = receipt
				}
			}
			return current
		}
	}
	return refusals
}

func encodeNICRefusalsForCluster(refusals map[string]clusterNICRefusal, clusterID string) (json.RawMessage, error) {
	return encodeNICRefusals(nicRefusalsForCluster(refusals, clusterID))
}

func decodeNICRefusals(raw json.RawMessage) (map[string]clusterNICRefusal, error) {
	refusals := map[string]clusterNICRefusal{}
	if len(raw) != 0 {
		if err := json.Unmarshal(raw, &refusals); err != nil || refusals == nil {
			return nil, errors.New("replicated NIC refusal journal is invalid")
		}
	}
	return refusals, validateNICRefusals(refusals)
}

// The caller holds the VM and peer locks, including for a prospective refusal.
func clusterNICRefusalReplicaFits(s *Store, membership protocol.ClusterMembership, state clusterVMState) error {
	vms, err := clusterVMRecoverySettlementProjection(state)
	if err != nil {
		return err
	}
	if vms == nil {
		vms, err = json.Marshal(state.VMs)
		if err != nil {
			return err
		}
	}
	refusals, err := encodeNICRefusalsForCluster(state.NICRefusals, membership.ClusterID)
	if err != nil {
		return err
	}
	replica, _, err := buildClusterAuthorityReplicaWithNICRefusals(s, membership, vms, refusals)
	if err != nil {
		return err
	}
	peer, err := loadClusterPeer(s)
	if err != nil || !reflect.DeepEqual(peer.Membership, membership) {
		return errors.New("cluster membership changed during NIC refusal reservation")
	}
	return clusterAuthorityReplicaFitsAddressedBodies(s, replica, peer.CAKeyPEM)
}

func confirmNICRefusalReplica(ctx context.Context, s *Store, receipt clusterNICRefusal) error {
	if err := pushReplicasWaitingForBusy(ctx, s); err != nil {
		return err
	}
	replica, digest, err := buildClusterAuthorityReplica(s)
	if err != nil {
		return err
	}
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	peer, peerErr := loadClusterPeer(s)
	state, stateErr := loadClusterVMs(s)
	matches, compareErr := clusterNICRefusalAuthorityMatches(s, state.NICRefusals, replica)
	if errors.Join(peerErr, stateErr, compareErr) != nil || clusterAuthorityWritable(peer) != nil ||
		peer.Membership.MasterHostID != s.State.HostID || !reflect.DeepEqual(peer.Membership, replica.Membership) ||
		peer.AuthorityGeneration == 0 || peer.AuthorityDigest != digest || !matches ||
		!reflect.DeepEqual(state.NICRefusals[receipt.OperationID], receipt) {
		return errors.New("NIC refusal authority changed before acknowledgement")
	}
	// A refusal releases the owner's raw-intent fence. Every survivor not recorded behind must retain it.
	for _, member := range peer.Membership.Members {
		if member.HostID != s.State.HostID && clusterMemberAcknowledges(member) &&
			(member.PeerOrigin == "" || !clusterReplicaPostAckMatches(s, member.HostID, peer.AuthorityGeneration, digest)) {
			return errors.New("every reachable member must acknowledge the exact NIC refusal")
		}
	}
	return nil
}

func mergeNICRefusalReceipts(state *clusterVMState, incoming map[string]clusterNICRefusal) error {
	if state.NICRefusals == nil {
		state.NICRefusals = map[string]clusterNICRefusal{}
	}
	for id, receipt := range incoming {
		if prior, exists := state.NICRefusals[id]; exists && !reflect.DeepEqual(prior, receipt) {
			return errors.New("replicated NIC refusal conflicts with the local receipt")
		}
		state.NICRefusals[id] = receipt
	}
	for _, record := range state.VMs {
		if _, refused := state.NICRefusals[record.CreateOperationID]; record.CreateOperationID != "" && refused {
			return errors.New("replicated NIC refusal conflicts with an accepted create")
		}
		if record.PendingUpdate != nil {
			if _, refused := state.NICRefusals[record.PendingUpdate.OperationID]; refused {
				return errors.New("replicated NIC refusal conflicts with an accepted update")
			}
		}
		for _, admission := range record.NICAdmissions {
			if _, refused := state.NICRefusals[admission.OperationID]; refused {
				return errors.New("replicated NIC refusal conflicts with an accepted reservation")
			}
		}
	}
	return validateNICRefusals(state.NICRefusals)
}
