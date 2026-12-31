// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"errors"
	"github.com/nexvirtualization/nex/internal/protocol"
)

// VerifyRetiredPrivateNetworks is called with source cluster authority fenced.
// It does not remove devices or change the immutable managed journals.
func (e *ManagedEngine) VerifyRetiredPrivateNetworks(clusterID string, reservations []protocol.PrivateVNIReservation) error {
	return e.verifyRetiredPrivateNetworks(clusterID, "", 0, reservations)
}

// VerifyEjectedPrivateNetworks accepts local cleanup no newer than this authenticated leave.
// It does not turn the source cluster's still-live network into a global retirement.
func (e *ManagedEngine) VerifyEjectedPrivateNetworks(clusterID, hostID string, generation uint64, reservations []protocol.PrivateVNIReservation) error {
	if clusterID == "" || hostID == "" || generation == 0 {
		return errors.New("ejected private network scope is unavailable")
	}
	return e.verifyRetiredPrivateNetworks(clusterID, hostID, generation, reservations)
}

func (e *ManagedEngine) verifyRetiredPrivateNetworks(clusterID, hostID string, generation uint64, reservations []protocol.PrivateVNIReservation) error {
	js, bad := e.readable()
	if len(bad) != 0 {
		return ErrManagedJournalIncomplete
	}
	removed := networkTombstones(js)
	for _, j := range js {
		if j.Command.Kind == "network-register" && j.Command.Network != nil && j.Command.Network.Kind == "private" && j.Command.Network.ClusterID == clusterID && j.Result.Status == "succeeded" {
			matched := false
			for _, reservation := range reservations {
				matched = matched || reservation.NetworkID == j.Command.Network.ID && j.Command.Network.Private != nil && reservation.VNI == j.Command.Network.Private.VNI
			}
			if !matched {
				return errors.New("private network has no source VNI authority")
			}
		}
		if j.Result.Status != "pending" && j.Result.Status != "needs_attention" {
			continue
		}
		if j.Command.Network != nil && j.Command.Network.Kind == "private" || j.Command.ResourceLifecycle != nil && j.Command.ResourceLifecycle.PrivateBinding != nil {
			return errors.New("private network operation is unresolved")
		}
	}
	for _, reservation := range reservations {
		bridge, tunnel := PrivateNetworkDevices(reservation.NetworkID)
		if privateReservationFailed(js, reservation.NetworkID) && !exists(sysNet+bridge) && !exists(sysNet+tunnel) {
			continue
		}
		if tombstone, ok := removed[reservation.NetworkID]; !ok || reservation.Request == nil || reservation.Request.Network == nil || tombstone.ClusterID != reservation.Request.Network.ClusterID {
			return errors.New("private network allocation is not terminally removed")
		}
		found, removedLocally := false, false
		for _, j := range js {
			if j.Command.Network != nil && j.Command.Network.ID == reservation.NetworkID {
				if j.Result.Status == "pending" || j.Result.Status == "needs_attention" {
					return errors.New("private network operation is unresolved")
				}
				if j.Command.Kind == "network-register" && (j.Result.Status == "succeeded" || j.Result.Status == "failed" && j.Stage == "private-cancelled") && j.Command.Network.ClusterID == clusterID && j.Command.Network.Kind == "private" && j.Command.Network.Private != nil && j.Command.Network.Private.VNI == reservation.VNI {
					found = true
				}
			}
			if j.Command.ResourceLifecycle != nil && j.Command.ResourceLifecycle.Resource == "network" && j.Command.ResourceLifecycle.ResourceID == reservation.NetworkID && (j.Result.Status == "pending" || j.Result.Status == "needs_attention") {
				return errors.New("private network lifecycle is unresolved")
			}
			if v := j.Command.ResourceLifecycle; v != nil && v.Resource == "network" && v.Action == "remove" && v.ResourceID == reservation.NetworkID && v.ClusterID == clusterID && j.Result.Status == "succeeded" {
				cleanup := j.EjectCleanup
				if cleanup == nil || hostID != "" && cleanup.ClusterID == clusterID && cleanup.HostID == hostID && cleanup.MembershipGeneration > 0 && cleanup.MembershipGeneration <= generation && cleanup.Resource == "network" && cleanup.ResourceID == reservation.NetworkID {
					removedLocally = true
				}
			}
		}
		if !found || !removedLocally || exists(sysNet+bridge) || exists(sysNet+tunnel) {
			return errors.New("retired private network ownership or native removal cannot be verified")
		}
	}
	for _, n := range appliedNetworkProjection(js) {
		if n.Kind == "private" && n.ClusterID == clusterID && !n.Tombstone {
			return errors.New("a private network is still active")
		}
	}
	return nil
}

// privateReservationFailed reports whether the network's only journals are failed
// registrations: the reservation holds a VNI but nothing was applied or can still run.
// A reservation with no journal may still be executed, so it is not skipped.
func privateReservationFailed(js []managedJournal, networkID string) bool {
	failed := false
	for _, j := range js {
		mine := j.Command.Network != nil && j.Command.Network.ID == networkID || j.Command.ResourceLifecycle != nil && j.Command.ResourceLifecycle.Resource == "network" && j.Command.ResourceLifecycle.ResourceID == networkID
		if !mine {
			continue
		}
		if j.Result.Status != "failed" {
			return false
		}
		failed = true
	}
	return failed
}
