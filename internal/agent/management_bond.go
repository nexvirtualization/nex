// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
	"path/filepath"
	"reflect"
	"strings"
)

// currentBondAuthority is called under operations.lock and retains the current
// membership, desired authority and reservation locks through native admission.
func currentBondAuthority(s *Store) ([]protocol.BondRegistration, func(), error) {
	if s == nil {
		return nil, nil, errors.New("current bond authority is unavailable")
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	if err != nil || state.Membership.Valid() != nil || clusterAuthorityWritable(state) != nil || bondJoinFrozen(s, state) {
		clusterPeerMu.Unlock()
		return nil, nil, errors.New("current cluster authority is unavailable")
	}
	self, ok := clusterMemberByID(state.Membership, s.State.HostID)
	if !ok || self.Status != "ready" {
		clusterPeerMu.Unlock()
		return nil, nil, errors.New("host is not a ready cluster member")
	}
	var records []protocol.BondRegistration
	var release func()
	if state.Membership.MasterHostID == s.State.HostID {
		clusterBondOutcomeMu.Lock()
		release = func() { clusterBondOutcomeMu.Unlock(); clusterPeerMu.Unlock() }
		records, err = clusterBondAuthorityLocked(s, vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)))
		if err != nil {
			release()
			return nil, nil, err
		}
	} else {
		clusterReplicaMu.Lock()
		release = func() { clusterReplicaMu.Unlock(); clusterPeerMu.Unlock() }
		record, err := loadClusterReplicaUnchecked(s)
		if err != nil || record == nil || !record.Verified || record.Replica.ClusterID != state.Membership.ClusterID || record.Replica.MasterHostID != state.Membership.MasterHostID || record.Replica.MemberHostID != s.State.HostID || record.Replica.Membership.Generation != state.Membership.Generation || record.Replica.Valid() != nil || verifyClusterAuthorityReplica(state.CAPEM, record.Replica) != nil {
			release()
			return nil, nil, errors.New("current signed bond authority is unavailable")
		}
		digest, err := record.Replica.ContentDigest()
		if err != nil || digest != record.Digest {
			release()
			return nil, nil, errors.New("bond authority digest mismatch")
		}
		records = record.Replica.Bonds
	}
	for _, record := range records {
		if record.Bond.ClusterID != state.Membership.ClusterID || record.Bond.Valid() != nil {
			release()
			return nil, nil, errors.New("bond authority is invalid")
		}
	}
	return records, release, nil
}

func AdmitManagementBonds(s *Store, spec protocol.ManagementNetworkSpec) ([]protocol.Bond, func(), error) {
	return admitManagementBonds(s, spec)
}

// The caller holds current cluster authority through the native mutation.
func verifyManagementBondStorageAuthority(s *Store) error {
	operationID, _, hasScope, err := vmhost.BondStorageGuardState(s.dir)
	if err != nil || operationID == "" {
		return err
	}
	if !hasScope {
		return errors.New("management bond storage scope is unavailable")
	}
	scope, err := vmhost.ReadBondStorageScope(s.dir, operationID)
	if err != nil {
		return err
	}
	state, err := loadClusterPeer(s)
	if err != nil || scope.ClusterID != state.Membership.ClusterID || scope.HostID != s.State.HostID || scope.MasterHostID != state.Membership.MasterHostID || scope.MembershipGeneration != state.Membership.Generation {
		return errors.New("management bond storage authority changed after preparation")
	}
	return nil
}

func admitManagementBonds(s *Store, spec protocol.ManagementNetworkSpec) ([]protocol.Bond, func(), error) {
	records, release, err := currentBondAuthority(s)
	if err != nil {
		return nil, nil, err
	}
	if err := verifyManagementBondStorageAuthority(s); err != nil {
		release()
		return nil, nil, err
	}
	var desired []protocol.Bond
	if spec.Bond != nil {
		r := spec.Bond
		if r.Valid() != nil || r.HostID != s.State.HostID {
			release()
			return nil, nil, errors.New("management bond child identity is invalid")
		}
		state, err := loadClusterPeer(s)
		if err != nil {
			release()
			return nil, nil, err
		}
		reservation, err := bondChildReservation(*r, state.Membership.Generation)
		found := false
		for _, record := range records {
			if err == nil && !record.Tombstone && record.Status == "succeeded" && reflect.DeepEqual(record.Bond, r.Bond) {
				for _, current := range record.Reservations {
					found = found || reflect.DeepEqual(current, reservation)
				}
			}
		}
		if !found {
			release()
			return nil, nil, errors.New("management bond does not match current cluster authority")
		}
	}
	for _, nic := range spec.Interfaces {
		if nic.BondID == "" || (!nic.Management && nic.Mode == "disabled" && nic.IPv6Address == "") {
			continue
		}
		matched := false
		for _, r := range records {
			if r.Tombstone || r.Status != "succeeded" || r.Bond.ID != nic.BondID {
				continue
			}
			for _, reservation := range r.Reservations {
				if reservation.HostID == s.State.HostID && reservation.Status == "pending" && (spec.Bond == nil || spec.Bond.OperationID != reservation.OperationID) {
					release()
					return nil, nil, errors.New("management bond has a pending operation")
				}
			}
			for _, binding := range r.Bond.Bindings {
				if binding.HostID == s.State.HostID && binding.Device == nic.Name && strings.EqualFold(binding.MAC, nic.MAC) {
					matched = true
					desired = append(desired, r.Bond)
				}
			}
		}
		if !matched {
			release()
			return nil, nil, errors.New("management bond does not match current cluster authority")
		}
	}
	return desired, release, nil
}

// PrepareManagementBondAdmission performs remote reservation work before the
// native operations lock. The returned callback retains that exact authority
// while the staged transaction applies its files and topology.
func PrepareManagementBondAdmission(ctx context.Context, s *Store, spec protocol.ManagementNetworkSpec) (func(protocol.ManagementNetworkSpec) ([]protocol.Bond, func(), error), error) {
	if spec.Bond == nil {
		return func(candidate protocol.ManagementNetworkSpec) ([]protocol.Bond, func(), error) {
			return admitManagementBonds(s, candidate)
		}, nil
	}
	r := *spec.Bond
	_, release, err := admitManagementBonds(s, spec)
	if err != nil {
		return nil, err
	}
	release()
	membership, err := Membership(s)
	if err != nil {
		return nil, err
	}
	permit, err := prepareLocalBondChild(ctx, s, membership, r)
	if err != nil {
		return nil, err
	}
	return func(candidate protocol.ManagementNetworkSpec) ([]protocol.Bond, func(), error) {
		if candidate.Bond == nil || !reflect.DeepEqual(*candidate.Bond, r) {
			return nil, nil, errors.New("management bond candidate changed")
		}
		engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
		release, err := admitLocalBond(s, engine, r, permit)
		if err != nil {
			return nil, nil, err
		}
		if err := verifyManagementBondStorageAuthority(s); err != nil {
			release()
			return nil, nil, err
		}
		var records []protocol.BondRegistration
		if membership.MasterHostID == s.State.HostID {
			records, err = clusterBondAuthorityLocked(s, engine)
		} else {
			var replica *clusterReplicaRecord
			replica, err = loadClusterReplicaUnchecked(s)
			if err == nil && replica != nil {
				records = replica.Replica.Bonds
			}
		}
		if err != nil {
			release()
			return nil, nil, err
		}
		var desired []protocol.Bond
		for _, record := range records {
			if !record.Tombstone && record.Status == "succeeded" {
				desired = append(desired, record.Bond)
			}
			for _, reservation := range record.Reservations {
				if reservation.HostID == s.State.HostID && reservation.Status == "pending" && reservation.OperationID != r.OperationID {
					release()
					return nil, nil, errors.New("another management bond mutation is pending")
				}
			}
		}
		return desired, release, nil
	}, nil
}
