// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

var retirePrivatePeer = func(ctx context.Context, engine *vmhost.ManagedEngine, cmd protocol.Command, admit func() (func(), error)) (protocol.Result, error) {
	return engine.ExecutePrivatePeerRetirement(ctx, cmd, admit)
}

// reconcileEjectedClusterReferences retires operational references, never membership or
// workload authority. Membership is committed first; this pass is safe to retry after
// a crash and also repairs old completed ejects without another Controller command.
func reconcileEjectedClusterReferences(ctx context.Context, s *Store) error {
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || peer.Membership.Valid() != nil {
		return errors.New("cluster membership is unavailable")
	}
	if peer.Membership.MasterHostID != s.State.HostID || clusterAuthorityWritable(peer) != nil {
		return nil
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	if err := engine.ReconcileHostUplinkRetirements(ctx, func(v *protocol.ResourceLifecycleRequest) (func(), bool, error) {
		clusterPeerMu.Lock()
		current, err := loadClusterPeer(s)
		if err != nil || current.Membership.Valid() != nil {
			clusterPeerMu.Unlock()
			return nil, false, errors.New("cluster membership is unavailable")
		}
		member, known := clusterMemberByID(current.Membership, v.HostUplink.HostID)
		if current.Membership.ClusterID != v.ClusterID || current.Membership.MasterHostID != v.HostID || v.HostID != s.State.HostID || clusterAuthorityWritable(current) != nil || !known || member.Status != "ready" {
			clusterPeerMu.Unlock()
			return nil, false, nil
		}
		return clusterPeerMu.Unlock, true, nil
	}); err != nil {
		return err
	}
	ejected := map[string]bool{}
	for _, member := range peer.Membership.Members {
		if member.Status == "ejected" {
			ejected[member.HostID] = true
		}
	}
	if len(ejected) == 0 {
		return nil
	}
	if err := recordEjectedBondHistory(s, engine); err != nil {
		return err
	}
	bonds, err := engine.AppliedBondsForCluster(s.State.ClusterID)
	if err != nil {
		return err
	}
	for _, registration := range bonds {
		if registration.Tombstone || registration.Bond.ClusterID != peer.Membership.ClusterID {
			continue
		}
		generation := registration.Bond.Generation
		for _, binding := range registration.Bond.Bindings {
			if !ejected[binding.HostID] {
				continue
			}
			op := clusterConvergeOperation("bond-retire-"+binding.HostID, registration.Bond.ID, generation)
			err := engine.RetireBondBinding(ctx, s.State.ClusterID, registration.Bond.ID, binding.HostID, s.State.HostID, op, generation, func() (func(), error) {
				clusterPeerMu.Lock()
				current, err := loadClusterPeer(s)
				if err != nil || current.Membership.Valid() != nil {
					clusterPeerMu.Unlock()
					return nil, errors.New("cluster membership is unavailable")
				}
				member, known := clusterMemberByID(current.Membership, binding.HostID)
				if current.Membership.ClusterID != registration.Bond.ClusterID || current.Membership.MasterHostID != s.State.HostID || clusterAuthorityWritable(current) != nil || !known || member.Status != "ejected" {
					clusterPeerMu.Unlock()
					return nil, vmhost.ErrHostUplinkRetirementDeferred
				}
				clusterBondOutcomeMu.Lock()
				state, err := loadClusterBondOutcomes(s)
				if err != nil {
					clusterBondOutcomeMu.Unlock()
					clusterPeerMu.Unlock()
					return nil, err
				}
				for _, reservation := range state.Reservations {
					if reservation.BondID == registration.Bond.ID && reservation.Status == "pending" {
						clusterBondOutcomeMu.Unlock()
						clusterPeerMu.Unlock()
						return nil, vmhost.ErrHostUplinkRetirementDeferred
					}
				}
				authority, err := clusterBondAuthorityLocked(s, engine)
				if err != nil {
					clusterBondOutcomeMu.Unlock()
					clusterPeerMu.Unlock()
					return nil, err
				}
				for _, record := range authority {
					if record.Bond.ID == registration.Bond.ID {
						registration = record
						break
					}
				}
				if !bondFormerHostsRetired(registration, current.Membership) {
					clusterBondOutcomeMu.Unlock()
					clusterPeerMu.Unlock()
					return nil, vmhost.ErrHostUplinkRetirementDeferred
				}
				key := registration.Bond.ID + ":" + binding.HostID
				if state.EjectedBindings[key] < generation {
					state.EjectedBindings[key] = generation
					if !bondOutcomeReservationFits(state) {
						clusterBondOutcomeMu.Unlock()
						clusterPeerMu.Unlock()
						return nil, vmhost.ErrHostUplinkRetirementDeferred
					}
					if err := saveClusterBondOutcomes(s, state); err != nil {
						clusterBondOutcomeMu.Unlock()
						clusterPeerMu.Unlock()
						return nil, err
					}
				}
				return func() { clusterBondOutcomeMu.Unlock(); clusterPeerMu.Unlock() }, nil
			})
			if errors.Is(err, vmhost.ErrHostUplinkRetirementDeferred) {
				break
			}
			if err != nil {
				return err
			}
			generation++
		}
	}
	networks, err := engine.AppliedNetworks()
	if err != nil {
		return err
	}
	for _, network := range networks {
		if network.Tombstone || network.ClusterID != peer.Membership.ClusterID || network.HostID != s.State.HostID || !protocol.IsClusterSharedNetwork(network) {
			continue
		}
		generation := protocol.NetworkGeneration(network)
		if network.Kind == "private" && network.Private != nil {
			for _, binding := range network.Private.Bindings {
				if !ejected[binding.HostID] {
					continue
				}
				cmd := vmhost.PrivatePeerRetirementCommand(network, binding.HostID, generation)
				result, err := retirePrivatePeer(ctx, engine, cmd, func() (func(), error) {
					clusterPeerMu.Lock()
					current, err := loadClusterPeer(s)
					if err != nil || current.Membership.Valid() != nil {
						clusterPeerMu.Unlock()
						return nil, errors.New("cluster membership is unavailable")
					}
					member, known := clusterMemberByID(current.Membership, binding.HostID)
					if current.Membership.ClusterID != network.ClusterID || current.Membership.MasterHostID != s.State.HostID || clusterAuthorityWritable(current) != nil || !known || member.Status != "ejected" {
						clusterPeerMu.Unlock()
						return nil, vmhost.ErrHostUplinkRetirementDeferred
					}
					clusterStorageMu.Lock()
					storage, err := loadClusterStorage(s)
					clusterStorageMu.Unlock()
					if err != nil {
						clusterPeerMu.Unlock()
						return nil, err
					}
					if storage.Mutations[clusterResourceMutationKey("network", network.ID)] != "" {
						clusterPeerMu.Unlock()
						return nil, vmhost.ErrHostUplinkRetirementDeferred
					}
					return clusterPeerMu.Unlock, nil
				})
				if errors.Is(err, vmhost.ErrHostUplinkRetirementDeferred) {
					break
				}
				if err != nil {
					return err
				}
				if result.Status != "succeeded" {
					return errors.New(result.Error)
				}
				generation++
			}
			continue
		}
		if network.Kind == "shared" {
			if err := retireSharedBridges(ctx, s, engine, network, ejected); err != nil {
				return err
			}
			continue
		}
		for _, row := range network.HostUplinks {
			if !ejected[row.HostID] {
				continue
			}
			// Admission runs after operations.lock, matching managed recovery callbacks.
			cmd := vmhost.HostUplinkRetirementCommand(network, row.HostID, generation)
			result, err := engine.ExecuteHostUplinkRetirement(ctx, cmd, func() (func(), error) {
				clusterPeerMu.Lock()
				current, err := loadClusterPeer(s)
				if err != nil || current.Membership.Valid() != nil {
					clusterPeerMu.Unlock()
					return nil, errors.New("cluster membership is unavailable")
				}
				member, known := clusterMemberByID(current.Membership, row.HostID)
				if current.Membership.ClusterID != network.ClusterID || current.Membership.MasterHostID != s.State.HostID || clusterAuthorityWritable(current) != nil || !known || member.Status != "ejected" {
					clusterPeerMu.Unlock()
					return nil, vmhost.ErrHostUplinkRetirementDeferred
				}
				clusterStorageMu.Lock()
				storage, err := loadClusterStorage(s)
				clusterStorageMu.Unlock()
				if err != nil {
					clusterPeerMu.Unlock()
					return nil, err
				}
				if storage.Mutations[clusterResourceMutationKey("network", network.ID)] != "" {
					clusterPeerMu.Unlock()
					return nil, vmhost.ErrHostUplinkRetirementDeferred
				}
				return clusterPeerMu.Unlock, nil
			})
			if errors.Is(err, vmhost.ErrHostUplinkRetirementDeferred) {
				break
			}
			if err != nil {
				return err
			}
			if result.Status != "succeeded" {
				return errors.New(result.Error)
			}
			generation++
		}
	}
	return pruneEjectedClusterVMInventory(s)
}

// retireSharedBridges keeps the network's identity even when no host is left.
func retireSharedBridges(ctx context.Context, s *Store, engine *vmhost.ManagedEngine, network protocol.NetworkRegistration, ejected map[string]bool) error {
	rows := slices.DeleteFunc(slices.Clone(network.Bridges), func(row protocol.HostBridge) bool { return ejected[row.HostID] })
	if len(rows) == len(network.Bridges) {
		return nil
	}
	ctx = vmhost.WithMasterNetwork(ctx)
	generation := protocol.NetworkGeneration(network)
	operation := fmt.Sprintf("%x", sha256.Sum256([]byte("eject-network-bridges\x00"+network.ClusterID+"\x00"+network.ID+"\x00"+strconv.FormatUint(generation, 10))))
	// As for an uplink, an unresolved change of this network settles first.
	managed, _ := engine.JournalInventory(ctx)
	if slices.ContainsFunc(managed.Outcomes, func(o protocol.ManagedOutcome) bool {
		return o.ID == network.ID && o.OperationID != operation && o.Status == "needs_attention"
	}) {
		return nil
	}
	deferred, release := false, func() {}
	defer func() { release() }()
	// The fence runs after operations.lock, matching managed recovery callbacks, and holds the
	// cluster's authority until the change is saved.
	err := executeClusterResourceLifecycle(vmhost.WithAdmissionFence(ctx, func() error {
		clusterPeerMu.Lock()
		release = clusterPeerMu.Unlock
		current, err := loadClusterPeer(s)
		if err != nil || current.Membership.Valid() != nil {
			return errors.New("cluster membership is unavailable")
		}
		rejoined := slices.ContainsFunc(network.Bridges, func(row protocol.HostBridge) bool {
			member, known := clusterMemberByID(current.Membership, row.HostID)
			return ejected[row.HostID] && (!known || member.Status != "ejected")
		})
		clusterStorageMu.Lock()
		storage, err := loadClusterStorage(s)
		clusterStorageMu.Unlock()
		if err != nil {
			return err
		}
		if rejoined || current.Membership.ClusterID != network.ClusterID || current.Membership.MasterHostID != s.State.HostID || clusterAuthorityWritable(current) != nil ||
			storage.Mutations[clusterResourceMutationKey("network", network.ID)] != "" {
			deferred = true
			return vmhost.ErrHostUplinkRetirementDeferred
		}
		return nil
	}), engine, protocol.Command{
		OperationID: operation,
		Kind:        "network-update",
		ResourceLifecycle: &protocol.ResourceLifecycleRequest{
			Resource: "network", Action: "update", ResourceID: network.ID, ClusterID: network.ClusterID, HostID: s.State.HostID,
			ExpectedGeneration: generation, Bridges: rows,
		},
	})
	if deferred {
		return nil
	}
	return err
}

// A former binding can be ejected after it leaves the desired host list.
func recordEjectedBondHistory(s *Store, engine *vmhost.ManagedEngine) error {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	peer, err := loadClusterPeer(s)
	if err != nil || peer.Membership.Valid() != nil {
		return errors.New("cluster membership is unavailable")
	}
	if peer.Membership.MasterHostID != s.State.HostID || clusterAuthorityWritable(peer) != nil {
		return nil
	}
	clusterBondOutcomeMu.Lock()
	defer clusterBondOutcomeMu.Unlock()
	authority, err := clusterBondAuthorityLocked(s, engine)
	if err != nil {
		return err
	}
	state, err := loadClusterBondOutcomes(s)
	if err != nil {
		return err
	}
	changed := false
	for _, registration := range authority {
		for _, outcome := range registration.MemberAccess {
			member, known := clusterMemberByID(peer.Membership, outcome.HostID)
			if !known || member.Status != "ejected" || outcome.Status != "succeeded" || outcome.Action != "create" && outcome.Action != "update" {
				continue
			}
			key := registration.Bond.ID + ":" + outcome.HostID
			if state.EjectedBindings[key] < outcome.Generation {
				state.EjectedBindings[key] = outcome.Generation
				changed = true
			}
		}
	}
	if !changed || !bondOutcomeReservationFits(state) {
		return nil
	}
	return saveClusterBondOutcomes(s, state)
}

func pruneEjectedClusterVMInventory(s *Store) error {
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	peer, err := loadClusterPeer(s)
	if err != nil || peer.Membership.Valid() != nil {
		return errors.New("cluster membership is unavailable")
	}
	if peer.Membership.MasterHostID != s.State.HostID || clusterAuthorityWritable(peer) != nil {
		return nil
	}
	vms, err := loadClusterVMs(s)
	if err != nil {
		return err
	}
	changed := false
	for hostID := range vms.Inventory {
		if member, known := clusterMemberByID(peer.Membership, hostID); known && member.Status == "ejected" {
			delete(vms.Inventory, hostID)
			changed = true
		}
	}
	if changed {
		return saveClusterVMs(s, vms)
	}
	return nil
}
