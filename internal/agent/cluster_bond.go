// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"reflect"
	"strconv"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

var executeLocalBond = func(ctx context.Context, s *Store, engine *vmhost.ManagedEngine, command protocol.Command, permit *preparedBondChild) (protocol.Result, error) {
	return engine.ExecuteLocalBond(ctx, command, func() (func(), error) { return admitLocalBond(s, engine, *command.Bond, permit) })
}
var prepareBondChild = prepareLocalBondChild
var loadLocalBondOutcomes = func(engine *vmhost.ManagedEngine) ([]protocol.BondStatus, error) { return engine.LocalBondOutcomes() }
var requiresManagementBondStage = func(ctx context.Context, engine *vmhost.ManagedEngine, bond protocol.Bond, hostID string) (bool, error) {
	return engine.ManagementBondRequired(ctx, bond, hostID)
}

// bondJoinFrozen is evaluated with clusterPeerMu held, so an accepted source
// export cannot race a bond desired or native mutation, including after restart.
func bondJoinFrozen(s *Store, peer clusterPeerState) bool {
	if peer.SourceBondJoin != nil || peer.PendingRehome != nil {
		return true
	}
	if peer.PendingJoin == nil || peer.PendingJoin.Stage == "ready" {
		return false
	}
	return peer.PendingJoin.Status != "failed" || peer.Membership.MasterHostID != s.State.HostID || peer.Membership.ClusterID != s.State.ClusterID
}

func bondChildOperation(bondID, hostID, action string, generation uint64) string {
	sum := sha256.Sum256([]byte("nex-bond-child-v1\x00" + bondID + "\x00" + hostID + "\x00" + action + "\x00" + strconv.FormatUint(generation, 10)))
	return hex.EncodeToString(sum[:])
}

func retiringBondRequest(registration protocol.BondRegistration, hostID string) (protocol.BondRequest, bool) {
	if registration.Tombstone || registration.Previous == nil || !validBondPrevious(registration) {
		return protocol.BondRequest{}, false
	}
	for _, binding := range registration.Bond.Bindings {
		if binding.HostID == hostID {
			return protocol.BondRequest{}, false
		}
	}
	found := false
	for _, binding := range registration.Previous.Bindings {
		found = found || binding.HostID == hostID
	}
	if !found {
		return protocol.BondRequest{}, false
	}
	previous := *registration.Previous
	previous.Generation = registration.Bond.Generation
	request := protocol.BondRequest{OperationID: bondChildOperation(previous.ID, hostID, "remove", previous.Generation), HostID: hostID, Action: "remove", ExpectedGeneration: previous.Generation - 1, Bond: previous}
	return request, request.Valid() == nil
}

func validBondPrevious(registration protocol.BondRegistration) bool {
	if registration.Previous == nil {
		return true
	}
	previous := registration.Previous
	return !registration.Tombstone && previous.Valid() == nil && previous.ID == registration.Bond.ID && previous.ClusterID == registration.Bond.ClusterID && previous.Generation != ^uint64(0) && previous.Generation+1 == registration.Bond.Generation
}

// ExecuteBondCreate normalizes a Controller intent on the current Core master and
// holds master authority through the durable desired journal write.
func ExecuteBondCreate(ctx context.Context, s *Store, command protocol.Command) (protocol.Result, error) {
	result := protocol.Result{OperationID: command.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	if command.Kind != "bond-create" || command.Bond == nil || command.OperationID != command.Bond.OperationID || command.Bond.HostID != s.State.HostID || command.Bond.Bond.ClusterID != s.State.ClusterID {
		result.Error = "Bond requests must go to this cluster's master."
		return result, nil
	}
	membership, err := Membership(s)
	if err != nil {
		result.Error = "Could not read the cluster's host list."
		return result, nil
	}
	raw := *command.Bond
	normalized, err := normalizeBondCreate(raw, membership)
	if err != nil {
		result.Error = err.Error()
		return result, nil
	}
	if err := preflightBondDesiredCapacity(s, membership, normalized); err != nil {
		result.Error = "The cluster's bond list is full or changed meanwhile. Refresh and try again."
		return result, nil
	}
	command.Bond = &normalized
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	result, err = engine.ExecuteMasterBondCreate(ctx, command, func() (func(), error) { return admitMasterBond(s, membership.Generation, raw, normalized) })
	if err != nil || result.Status != "succeeded" {
		return result, err
	}
	registrations, err := ClusterBondInventory(s)
	if err != nil {
		result.Status, result.Error = "needs_attention", "The bond is saved. Waiting for the hosts to apply it."
		return result, nil
	}
	for _, registration := range registrations {
		if registration.OperationID == command.OperationID {
			result.Status, result.Error, result.Bond = registration.Status, registration.Error, &registration
			return result, nil
		}
	}
	result.Status, result.Error = "needs_attention", "The bond is saved, but its record could not be read back."
	return result, nil
}

// ExecuteBondRemove records a tombstone only after the current generation has
// explicit successful native receipts on every selected host.
func ExecuteBondRemove(ctx context.Context, s *Store, command protocol.Command) (protocol.Result, error) {
	result := protocol.Result{OperationID: command.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	if command.Kind != "bond-remove" || command.Bond == nil || command.OperationID != command.Bond.OperationID || command.Bond.Action != "remove" || command.Bond.HostID != s.State.HostID || command.Bond.Bond.ClusterID != s.State.ClusterID || command.Bond.Bond.ID == "" || command.Bond.ExpectedGeneration == 0 || command.Bond.ExpectedGeneration == ^uint64(0) || command.Bond.Bond.Name != "" || command.Bond.Bond.Mode != "" || command.Bond.Bond.Generation != 0 || len(command.Bond.Bond.Bindings) != 0 {
		result.Error = "This bond removal request is not valid."
		return result, nil
	}
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		result.Error = "This host is not the cluster master, or could not confirm it."
		return result, nil
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	var normalized protocol.BondRequest
	if saved, ok := engine.JournaledCommand(command.OperationID); ok && saved.Kind == "bond-remove" && saved.Bond != nil && saved.Bond.Bond.ID == command.Bond.Bond.ID && saved.Bond.ExpectedGeneration == command.Bond.ExpectedGeneration {
		normalized = *saved.Bond
	} else {
		registrations, authorityErr := ClusterBondAuthority(s)
		if authorityErr != nil {
			result.Error = "Could not read the cluster's bonds."
			return result, nil
		}
		for _, registration := range registrations {
			if registration.Bond.ID == command.Bond.Bond.ID && !registration.Tombstone && registration.Bond.Generation == command.Bond.ExpectedGeneration {
				if !bondHostChangeResolved(registration, membership) {
					result.Error = "Wait for the hosts to finish applying this bond before removing it."
					return result, nil
				}
				normalized = *command.Bond
				normalized.Bond = registration.Bond
				normalized.Bond.Generation++
				break
			}
		}
	}
	if normalized.Valid() != nil {
		result.Error = "This bond changed since the page loaded. Refresh and try again."
		return result, nil
	}
	command.Bond = &normalized
	previous := normalized.Bond
	previous.Generation = normalized.ExpectedGeneration
	result, err = engine.ExecuteMasterBondCreate(ctx, command, func() (func(), error) {
		return admitMasterBondChange(s, engine, membership.Generation, normalized, previous)
	})
	if err != nil || result.Status != "succeeded" {
		return result, err
	}
	registrations, err := ClusterBondInventory(s)
	if err == nil {
		for _, registration := range registrations {
			if registration.OperationID == command.OperationID {
				result.Status, result.Error, result.Bond = registration.Status, registration.Error, &registration
				return result, nil
			}
		}
	}
	result.Status, result.Error = "needs_attention", "Removal is saved. Waiting for the hosts to remove the bond."
	return result, nil
}

func ExecuteBondUpdate(ctx context.Context, s *Store, command protocol.Command) (protocol.Result, error) {
	result := protocol.Result{OperationID: command.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	if command.Kind != "bond-update" || command.Bond == nil || command.OperationID != command.Bond.OperationID || command.Bond.Action != "update" || command.Bond.HostID != s.State.HostID || command.Bond.Bond.ClusterID != s.State.ClusterID {
		result.Error = "This bond change request is not valid."
		return result, nil
	}
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		result.Error = "This host is not the cluster master, or could not confirm it."
		return result, nil
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	var normalized protocol.BondRequest
	var previous protocol.Bond
	var replay bool
	if saved, ok := engine.JournaledCommand(command.OperationID); ok && saved.Kind == "bond-update" && saved.Bond != nil {
		raw := saved.Bond.Bond
		raw.Generation = 0
		raw.Bindings = append([]protocol.BondBinding(nil), raw.Bindings...)
		for i := range raw.Bindings {
			raw.Bindings[i].Device, raw.Bindings[i].MAC, raw.Bindings[i].AppliedRevision = "", "", 0
		}
		if saved.Bond.ExpectedGeneration != command.Bond.ExpectedGeneration || !reflect.DeepEqual(raw, command.Bond.Bond) {
			result.Error = "This request reuses the ID of a different bond change."
			return result, nil
		}
		normalized, replay = *saved.Bond, true
		registrations, authorityErr := ClusterBondAuthority(s)
		if authorityErr != nil {
			result.Error = "Could not read the cluster's bonds."
			return result, nil
		}
		for _, registration := range registrations {
			if registration.Bond.ID == normalized.Bond.ID && !registration.Tombstone && registration.Bond.Generation == normalized.ExpectedGeneration {
				previous = registration.Bond
				break
			}
		}
	} else {
		registrations, authorityErr := ClusterBondAuthority(s)
		if authorityErr != nil {
			result.Error = "Could not read the cluster's bonds."
			return result, nil
		}
		for _, registration := range registrations {
			if registration.Bond.ID == command.Bond.Bond.ID && !registration.Tombstone && registration.Bond.Generation == command.Bond.ExpectedGeneration {
				if !bondHostChangeResolved(registration, membership) {
					result.Error = "Wait for the hosts to finish applying this bond before changing it."
					return result, nil
				}
				previous = registration.Bond
				normalized, err = normalizeBondUpdate(*command.Bond, membership, previous)
				break
			}
		}
	}
	if err != nil || normalized.Valid() != nil {
		result.Error = "This bond changed since the page loaded, or the change is not valid. Refresh and try again."
		return result, nil
	}
	if !replay && previous.Valid() == nil {
		if err := preflightBondUpdateCapacity(s, membership, normalized); err != nil {
			result.Error = "The cluster's bond list is full or changed meanwhile. Refresh and try again."
			return result, nil
		}
	}
	command.Bond = &normalized
	result, err = engine.ExecuteMasterBondCreate(ctx, command, func() (func(), error) {
		return admitMasterBondChange(s, engine, membership.Generation, normalized, previous)
	})
	if err != nil || result.Status != "succeeded" {
		return result, err
	}
	registrations, err := ClusterBondInventory(s)
	if err == nil {
		for _, registration := range registrations {
			if registration.OperationID == command.OperationID {
				result.Status, result.Error, result.Bond = registration.Status, registration.Error, &registration
				return result, nil
			}
		}
	}
	result.Status, result.Error = "needs_attention", "The change is saved. Waiting for the hosts to apply it."
	return result, nil
}

func admitMasterBondChange(s *Store, engine *vmhost.ManagedEngine, generation uint64, request protocol.BondRequest, previous protocol.Bond) (func(), error) {
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(s)
	if err != nil || peer.Membership.Generation != generation || peer.Membership.MasterHostID != s.State.HostID || bondJoinFrozen(s, peer) || clusterAuthorityWritable(peer) != nil {
		clusterPeerMu.Unlock()
		return nil, errors.New("bond master authority changed")
	}
	used, err := bondNetworkUsesBond(s, request.Bond.ID)
	if err != nil || used {
		clusterPeerMu.Unlock()
		return nil, errors.New("an unfinished bond network operation uses this bond")
	}
	clusterBondOutcomeMu.Lock()
	bonds, err := clusterBondAuthorityLocked(s, engine)
	if err == nil {
		for _, registration := range bonds {
			if registration.OperationID == request.OperationID && registration.Tombstone == (request.Action == "remove") && reflect.DeepEqual(registration.Bond, request.Bond) {
				return func() { clusterBondOutcomeMu.Unlock(); clusterPeerMu.Unlock() }, nil
			}
		}
	}
	if err := pendingBondReservationsLocked(s); err != nil {
		clusterBondOutcomeMu.Unlock()
		clusterPeerMu.Unlock()
		return nil, err
	}
	if err == nil {
		for _, registration := range bonds {
			if !registration.Tombstone && reflect.DeepEqual(registration.Bond, previous) && bondHostChangeResolved(registration, peer.Membership) {
				return func() { clusterBondOutcomeMu.Unlock(); clusterPeerMu.Unlock() }, nil
			}
		}
	}
	clusterBondOutcomeMu.Unlock()
	clusterPeerMu.Unlock()
	return nil, errors.New("bond state or host outcomes changed before removal")
}

// ReconcileClusterBonds materializes only records in this host's verified current
// authority. Absence from an incomplete or old replica is never a removal.
func ReconcileClusterBonds(ctx context.Context, s *Store) error {
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	bonds, err := localBondAuthority(s)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, registration := range bonds {
		if registration.Bond.Valid() != nil || !validBondPrevious(registration) || !validBondEjectedBindings(registration) || registration.Bond.ClusterID != s.State.ClusterID || registration.Status != "succeeded" || registration.OperationID == "" || seen[registration.Bond.ID] {
			return errors.New("bond authority is incomplete or inconsistent")
		}
		seen[registration.Bond.ID] = true
	}
	outcomes, err := loadLocalBondOutcomes(engine)
	if err != nil {
		return err
	}
	membership, err := Membership(s)
	if err != nil {
		return err
	}
	var errs []error
	for _, registration := range bonds {
		bond := registration.Bond
		bound := false
		for _, binding := range bond.Bindings {
			bound = bound || binding.HostID == s.State.HostID
		}
		retirement, retiring := retiringBondRequest(registration, s.State.HostID)
		if !bound && !retiring {
			continue
		}
		applied, historical, removed, unresolved := false, false, false, false
		for _, outcome := range outcomes {
			if outcome.BondID != bond.ID || outcome.HostID != s.State.HostID || outcome.ClusterID != bond.ClusterID {
				continue
			}
			if outcome.Status == "pending" || outcome.Status == "needs_attention" {
				unresolved = true
			}
			if outcome.Status == "succeeded" && outcome.Action == "create" && (outcome.AppliedRevision == bond.Generation || registration.Tombstone && outcome.AppliedRevision < bond.Generation) {
				applied = true
			}
			if outcome.Status == "succeeded" && outcome.Action == "update" && (outcome.AppliedRevision == bond.Generation || registration.Tombstone && outcome.AppliedRevision < bond.Generation) {
				applied = true
			}
			if outcome.Status == "succeeded" && (outcome.Action == "create" || outcome.Action == "update") && outcome.AppliedRevision < bond.Generation {
				historical = true
			}
			if outcome.Status == "succeeded" && outcome.Action == "remove" && outcome.Generation == bond.Generation {
				removed = true
			}
			if outcome.Status == "failed" && (outcome.Effect == "not-applied" || outcome.Effect == "rolled-back") && outcome.Generation+1 == bond.Generation {
				historical = true
				if registration.Tombstone {
					applied = true
				}
			}
		}
		if unresolved {
			for _, outcome := range outcomes {
				if outcome.BondID == bond.ID && outcome.ClusterID == bond.ClusterID && outcome.HostID == s.State.HostID && outcome.Action == "remove" && outcome.Generation == bond.Generation && (outcome.Status == "pending" || outcome.Status == "needs_attention") {
					request := retirement
					request.OperationID = outcome.OperationID
					if !retiring && registration.Tombstone {
						request = protocol.BondRequest{OperationID: outcome.OperationID, HostID: s.State.HostID, Action: "remove", ExpectedGeneration: bond.Generation - 1, Bond: bond}
					}
					if request.Valid() != nil {
						break
					}
					requiresStage, stageErr := requiresManagementBondStage(ctx, engine, request.Bond, s.State.HostID)
					if stageErr != nil || requiresStage {
						break
					}
					permit, prepareErr := prepareBondChild(ctx, s, membership, request)
					if prepareErr != nil {
						errs = append(errs, prepareErr)
						break
					}
					command, found := engine.JournaledCommand(outcome.OperationID)
					if !found || command.Bond == nil || !reflect.DeepEqual(*command.Bond, request) {
						errs = append(errs, errors.New("interrupted bond removal journal is unavailable or changed"))
						break
					}
					result, recoverErr := executeLocalBond(ctx, s, engine, command, permit)
					if recoverErr != nil {
						errs = append(errs, recoverErr)
					} else if result.Status == "failed" {
						errs = append(errs, fmt.Errorf("bond %s: %s", bond.ID, result.Error))
					}
					break
				}
				if outcome.BondID != bond.ID || outcome.ClusterID != bond.ClusterID || outcome.HostID != s.State.HostID || (outcome.Action != "update" && outcome.Action != "create") || outcome.Generation != bond.Generation || outcome.Status != "pending" && outcome.Status != "needs_attention" {
					continue
				}
				requiresStage, stageErr := requiresManagementBondStage(ctx, engine, bond, s.State.HostID)
				if stageErr != nil || requiresStage {
					break
				}
				expected := bond.Generation - 1
				if outcome.Action == "create" {
					expected = 0
				}
				request := protocol.BondRequest{OperationID: outcome.OperationID, HostID: s.State.HostID, Action: outcome.Action, ExpectedGeneration: expected, Bond: bond}
				permit, prepareErr := prepareBondChild(ctx, s, membership, request)
				if prepareErr != nil {
					errs = append(errs, prepareErr)
					break
				}
				command, found := engine.JournaledCommand(outcome.OperationID)
				if !found || command.Bond == nil || !reflect.DeepEqual(*command.Bond, request) {
					errs = append(errs, errors.New("interrupted bond journal is unavailable or changed"))
					break
				}
				result, recoverErr := executeLocalBond(ctx, s, engine, command, permit)
				if recoverErr != nil {
					errs = append(errs, recoverErr)
				} else if result.Status == "failed" {
					errs = append(errs, fmt.Errorf("bond %s: %s", bond.ID, result.Error))
				}
				break
			}
			errs = append(errs, fmt.Errorf("bond %s has an unresolved local operation", bond.ID))
			continue
		}
		if retiring {
			if removed {
				continue
			}
			if !applied && !historical {
				errs = append(errs, fmt.Errorf("bond %s former host needs native ownership proof", bond.ID))
				continue
			}
			requiresStage, err := engine.ManagementBondRequired(ctx, retirement.Bond, s.State.HostID)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if requiresStage {
				errs = append(errs, fmt.Errorf("bond %s retirement awaits staged management confirmation", bond.ID))
				continue
			}
			retirement = nextBondChildRequest(registration, retirement)
			permit, err := prepareBondChild(ctx, s, membership, retirement)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			result, err := executeLocalBond(ctx, s, engine, protocol.Command{OperationID: retirement.OperationID, Kind: "bond-local-remove", Bond: &retirement}, permit)
			if err != nil {
				errs = append(errs, err)
			} else if result.Status != "succeeded" {
				errs = append(errs, fmt.Errorf("bond %s: %s", bond.ID, result.Error))
			}
			continue
		}
		if registration.Tombstone && (removed || !applied) || !registration.Tombstone && applied {
			continue
		}
		rehomed, err := engine.RetainedBondRehomeAvailable(ctx, bond, s.State.HostID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		requiresStage := false
		if !rehomed {
			requiresStage, err = requiresManagementBondStage(ctx, engine, bond, s.State.HostID)
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		metadataUpdate := false
		if !registration.Tombstone && !applied && historical {
			if _, err := engine.ObserveManagedBondDesired(ctx, bond, s.State.HostID); err != nil {
				// A non-management physical update is admitted by its durable
				// predecessor journal under the local native lock.
			} else {
				requiresStage = false
			}
			metadataUpdate = true
		}
		action, kind, expected := "create", "bond-local-create", uint64(0)
		if registration.Tombstone {
			action, kind, expected = "remove", "bond-local-remove", bond.Generation-1
		} else if metadataUpdate {
			action, kind, expected = "update", "bond-local-update", bond.Generation-1
		} else if bond.Generation != 1 {
			action, kind, expected = "update", "bond-local-update", bond.Generation-1
		}
		if rehomed && !registration.Tombstone {
			kind = "bond-local-rehome"
		}
		request := protocol.BondRequest{OperationID: bondChildOperation(bond.ID, s.State.HostID, action, bond.Generation), HostID: s.State.HostID, Action: action, ExpectedGeneration: expected, Bond: bond}
		request = nextBondChildRequest(registration, request)
		if requiresStage && registration.Tombstone {
			// A removal cannot be confirmed through the management stage, so it
			// must not leave a child reservation that nothing can resolve.
			errs = append(errs, fmt.Errorf("bond %s awaits staged management confirmation", bond.ID))
			continue
		}
		permit, err := prepareBondChild(ctx, s, membership, request)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if requiresStage {
			errs = append(errs, fmt.Errorf("bond %s awaits staged management confirmation", bond.ID))
			continue
		}
		command := protocol.Command{OperationID: request.OperationID, Kind: kind, Bond: &request}
		result, err := executeLocalBond(ctx, s, engine, command, permit)
		if err != nil {
			errs = append(errs, err)
		} else if result.Status != "succeeded" {
			errs = append(errs, fmt.Errorf("bond %s: %s", bond.ID, result.Error))
		}
	}
	return errors.Join(errs...)
}

// BondManagementChanges reports only already-reserved exact child requests that
// need an operator-confirmed management-network transaction on this host.
func BondManagementChanges(ctx context.Context, s *Store) ([]protocol.BondRequest, error) {
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	membership, err := Membership(s)
	if err != nil {
		return nil, err
	}
	var records []protocol.BondRegistration
	if membership.MasterHostID == s.State.HostID {
		records, err = ClusterBondAuthority(s)
	} else {
		records, err = localBondAuthority(s)
	}
	if err != nil {
		return nil, err
	}
	var changes []protocol.BondRequest
	for _, record := range records {
		if record.Tombstone || record.Status != "succeeded" || record.Bond.Valid() != nil {
			continue
		}
		for _, reservation := range record.Reservations {
			if reservation.Status != "pending" || reservation.HostID != s.State.HostID || reservation.Generation != record.Bond.Generation || reservation.MembershipGeneration != membership.Generation || reservation.Action != "create" && reservation.Action != "update" {
				continue
			}
			expected := uint64(0)
			if reservation.Action == "update" {
				expected = record.Bond.Generation - 1
			}
			request := protocol.BondRequest{OperationID: reservation.OperationID, HostID: s.State.HostID, Action: reservation.Action, ExpectedGeneration: expected, Bond: record.Bond}
			want, validationErr := bondChildReservation(request, membership.Generation)
			if validationErr != nil || !reflect.DeepEqual(want, reservation) {
				return nil, errors.New("management bond reservation does not match desired authority")
			}
			required, requiredErr := engine.ManagementBondRequired(ctx, record.Bond, s.State.HostID)
			if requiredErr != nil {
				return nil, requiredErr
			}
			if required && reservation.Action == "update" {
				if _, err := engine.ObserveManagedBondDesired(ctx, record.Bond, s.State.HostID); err == nil {
					required = false
				}
			}
			if required {
				changes = append(changes, request)
			}
		}
	}
	return changes, nil
}

func localBondAuthority(s *Store) ([]protocol.BondRegistration, error) {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil || state.Membership.Valid() != nil || clusterAuthorityWritable(state) != nil {
		return nil, errors.New("current cluster authority is unavailable")
	}
	if state.Membership.MasterHostID == s.State.HostID {
		return ClusterBondAuthority(s)
	}
	clusterReplicaMu.Lock()
	defer clusterReplicaMu.Unlock()
	record, err := loadClusterReplicaUnchecked(s)
	if err != nil || record == nil || !record.Verified || record.Replica.ClusterID != state.Membership.ClusterID || record.Replica.MasterHostID != state.Membership.MasterHostID || record.Replica.MemberHostID != s.State.HostID || record.Replica.Membership.Generation != state.Membership.Generation || record.Replica.Valid() != nil || verifyClusterAuthorityReplica(state.CAPEM, record.Replica) != nil {
		return nil, errors.New("current signed bond authority is unavailable")
	}
	digest, err := record.Replica.ContentDigest()
	if err != nil || digest != record.Digest {
		return nil, errors.New("signed bond authority digest does not match")
	}
	return record.Replica.Bonds, nil
}

// normalizeBondCreate assigns the same Core identities on an exact retry of an operation.
// The caller admits the current master and serializes this with membership changes.
func normalizeBondCreate(request protocol.BondRequest, membership protocol.ClusterMembership) (protocol.BondRequest, error) {
	if request.Action != "create" || request.ExpectedGeneration != 0 || request.OperationID == "" || request.HostID != membership.MasterHostID || membership.Valid() != nil || request.Bond.ClusterID != membership.ClusterID || request.Bond.ID != "" || request.Bond.Generation != 0 {
		return request, errors.New("invalid bond creation intent")
	}
	if err := protocol.ValidateBondCreateIntent(request.Bond); err != nil {
		return request, err
	}
	request.Bond.Bindings = append([]protocol.BondBinding(nil), request.Bond.Bindings...)
	id := sha256.Sum256([]byte("nex-bond-id-v1\x00" + membership.ClusterID + "\x00" + request.OperationID))
	request.Bond.ID = "bond-" + hex.EncodeToString(id[:16])
	request.Bond.Generation = 1
	for i := range request.Bond.Bindings {
		binding := &request.Bond.Bindings[i]
		member, ok := clusterMemberByID(membership, binding.HostID)
		if !ok || member.Status != "ready" || binding.Device != "" || binding.MAC != "" || binding.AppliedRevision != 0 {
			return request, errors.New("bond binding must name a ready host without a supplied device or MAC")
		}
		digest := sha256.Sum256([]byte("nex-bond-host-v1\x00" + request.Bond.ID + "\x00" + binding.HostID))
		binding.Device = "nb" + hex.EncodeToString(digest[:4])
		mac := append(net.HardwareAddr(nil), digest[4:10]...)
		mac[0] = mac[0]&0xfe | 0x02
		binding.MAC = mac.String()
	}
	if err := request.Valid(); err != nil {
		return request, err
	}
	return request, nil
}

func normalizeBondUpdate(request protocol.BondRequest, membership protocol.ClusterMembership, previous protocol.Bond) (protocol.BondRequest, error) {
	if request.Action != "update" || request.OperationID == "" || request.HostID != membership.MasterHostID || membership.Valid() != nil || request.Bond.ID != previous.ID || request.Bond.ClusterID != membership.ClusterID || previous.ClusterID != membership.ClusterID || request.ExpectedGeneration != previous.Generation || request.ExpectedGeneration == ^uint64(0) || request.Bond.Generation != 0 {
		return request, errors.New("This bond change request is not valid.")
	}
	intent := request.Bond
	intent.ID = ""
	if err := protocol.ValidateBondCreateIntent(intent); err != nil {
		return request, err
	}
	request.Bond.Bindings = append([]protocol.BondBinding(nil), request.Bond.Bindings...)
	request.Bond.Generation = previous.Generation + 1
	for i := range request.Bond.Bindings {
		binding := &request.Bond.Bindings[i]
		member, ok := clusterMemberByID(membership, binding.HostID)
		if !ok || member.Status != "ready" {
			return request, errors.New("bond binding must name a ready host")
		}
		found := false
		for _, old := range previous.Bindings {
			if old.HostID == binding.HostID {
				binding.Device, binding.MAC = old.Device, old.MAC
				found = true
				break
			}
		}
		if !found {
			digest := sha256.Sum256([]byte("nex-bond-host-v1\x00" + previous.ID + "\x00" + binding.HostID))
			binding.Device = "nb" + hex.EncodeToString(digest[:4])
			mac := append(net.HardwareAddr(nil), digest[4:10]...)
			mac[0] = mac[0]&0xfe | 0x02
			binding.MAC = mac.String()
		}
	}
	if err := request.Valid(); err != nil {
		return request, err
	}
	return request, nil
}

// admitMasterBond is called after the native operations lock is held and retains the
// master authority lock through the desired journal write.
func admitMasterBond(s *Store, generation uint64, raw, normalized protocol.BondRequest) (func(), error) {
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	if err == nil && state.Membership.Generation == generation && state.Membership.MasterHostID == s.State.HostID && !bondJoinFrozen(s, state) {
		if err = clusterAuthorityWritable(state); err == nil {
			var current protocol.BondRequest
			current, err = normalizeBondCreate(raw, state.Membership)
			if err == nil && reflect.DeepEqual(current, normalized) {
				clusterBondOutcomeMu.Lock()
				bonds, readErr := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedBondsForCluster(s.State.ClusterID)
				if readErr == nil {
					for _, registration := range bonds {
						if registration.OperationID == normalized.OperationID && !registration.Tombstone && reflect.DeepEqual(registration.Bond, normalized.Bond) {
							return func() { clusterBondOutcomeMu.Unlock(); clusterPeerMu.Unlock() }, nil
						}
					}
				}
				if err := pendingBondReservationsLocked(s); err != nil {
					clusterBondOutcomeMu.Unlock()
					clusterPeerMu.Unlock()
					return nil, err
				}
				return func() { clusterBondOutcomeMu.Unlock(); clusterPeerMu.Unlock() }, nil
			}
		}
	}
	clusterPeerMu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("bond creation authority: %w", err)
	}
	return nil, errors.New("bond creation no longer matches current master authority")
}

// admitLocalBond is called under the native operations lock. It retains membership and
// replica locks until the host journal and native operation have both completed.
func admitLocalBond(s *Store, engine *vmhost.ManagedEngine, request protocol.BondRequest, permit *preparedBondChild) (func(), error) {
	if request.Valid() != nil || request.HostID != s.State.HostID || permit == nil {
		return nil, errors.New("bond request is not addressed to this host")
	}
	bound := false
	for _, binding := range request.Bond.Bindings {
		bound = bound || binding.HostID == s.State.HostID
	}
	if !bound {
		return nil, errors.New("bond has no local binding")
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	if err != nil || state.Membership.Valid() != nil || state.Membership.ClusterID != request.Bond.ClusterID {
		clusterPeerMu.Unlock()
		return nil, errors.New("current cluster membership is unavailable")
	}
	if err := clusterAuthorityWritable(state); err != nil {
		clusterPeerMu.Unlock()
		return nil, err
	}
	if bondJoinFrozen(s, state) {
		clusterPeerMu.Unlock()
		return nil, errors.New("bond mutations are frozen during cluster join")
	}
	self, ok := clusterMemberByID(state.Membership, s.State.HostID)
	if !ok || self.Status != "ready" {
		clusterPeerMu.Unlock()
		return nil, errors.New("this host is not a ready cluster member")
	}
	wantReservation, err := bondChildReservation(request, state.Membership.Generation)
	if err != nil || !reflect.DeepEqual(permit.reservation, wantReservation) {
		clusterPeerMu.Unlock()
		return nil, errors.New("bond child permit does not match current authority")
	}
	wantRemoved := request.Action == "remove"
	matches := func(records []protocol.BondRegistration, requireReservation bool) bool {
		seen, matched := map[string]bool{}, false
		for _, record := range records {
			if record.Status != "succeeded" || record.OperationID == "" || record.Bond.Valid() != nil || !validBondPrevious(record) || !validBondEjectedBindings(record) || record.Bond.ClusterID != state.Membership.ClusterID || seen[record.Bond.ID] {
				return false
			}
			seen[record.Bond.ID] = true
			reservations := map[string]bool{}
			for _, reservation := range record.Reservations {
				if reservation.Valid() != nil || reservation.BondID != record.Bond.ID || reservation.Generation > record.Bond.Generation || reservations[reservation.HostID+":"+reservation.OperationID] {
					return false
				}
				reservations[reservation.HostID+":"+reservation.OperationID] = true
				if reservation.Status == "pending" && reservation.Generation != record.Bond.Generation {
					return false
				}
			}
			retirement, retiring := retiringBondRequest(record, request.HostID)
			if record.Tombstone == wantRemoved && reflect.DeepEqual(record.Bond, request.Bond) || retiring && bondRequestsMatchIntent(retirement, request) {
				if !requireReservation {
					matched = true
				} else {
					for _, reservation := range record.Reservations {
						matched = matched || reflect.DeepEqual(reservation, wantReservation)
					}
				}
			}
		}
		return matched
	}
	if state.Membership.MasterHostID == s.State.HostID {
		bonds, err := engine.AppliedBondsForCluster(s.State.ClusterID)
		if err != nil || !matches(bonds, false) {
			clusterPeerMu.Unlock()
			return nil, errors.New("bond does not match current master authority")
		}
		clusterBondOutcomeMu.Lock()
		current, err := loadClusterBondOutcomes(s)
		if err != nil || !reflect.DeepEqual(current.Reservations[request.HostID+":"+request.OperationID], wantReservation) {
			clusterBondOutcomeMu.Unlock()
			clusterPeerMu.Unlock()
			return nil, errors.New("bond child reservation is unavailable")
		}
		return func() { clusterBondOutcomeMu.Unlock(); clusterPeerMu.Unlock() }, nil
	}
	clusterReplicaMu.Lock()
	record, err := loadClusterReplicaUnchecked(s)
	if err == nil && record != nil && record.Verified && record.Replica.ClusterID == state.Membership.ClusterID && record.Replica.MasterHostID == state.Membership.MasterHostID && record.Replica.MemberHostID == s.State.HostID && record.Replica.Membership.Generation == state.Membership.Generation && record.Replica.Valid() == nil && verifyClusterAuthorityReplica(state.CAPEM, record.Replica) == nil {
		digest, digestErr := record.Replica.ContentDigest()
		if digestErr == nil && digest == record.Digest && matches(record.Replica.Bonds, true) {
			return func() { clusterReplicaMu.Unlock(); clusterPeerMu.Unlock() }, nil
		}
	}
	clusterReplicaMu.Unlock()
	clusterPeerMu.Unlock()
	return nil, errors.New("bond does not match current signed cluster authority")
}
