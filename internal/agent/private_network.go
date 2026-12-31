// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

var privateVNIMu sync.Mutex
var errPrivateAdmissionPending = errors.New("private VNI reservation awaits authority confirmation")

// RestorePrivateNetworksAtBoot never opens a member's retained tunnel before it
// has fetched current master authority during reconciliation.
func RestorePrivateNetworksAtBoot(ctx context.Context, dir string) error {
	engine := vmhost.NewManaged(filepath.Join(dir, vmhost.JournalDir))
	needed, err := engine.PrivateNetworkBootNeeded()
	if err != nil || !needed {
		return err
	}
	s, err := OpenStore(dir)
	if err != nil {
		return err
	}
	defer s.Close()
	membership, err := Membership(s)
	if err != nil || membership.Valid() != nil {
		return errors.New("private network boot authority is unavailable")
	}
	if membership.MasterHostID != s.State.HostID {
		return nil
	}
	return reconcileMasterPrivateNetworks(ctx, s, 3*time.Second)
}

func reconcileMasterPrivateNetworks(ctx context.Context, s *Store, perNetworkTimeout time.Duration) error {
	membership, err := Membership(s)
	if err != nil || membership.Valid() != nil {
		return errors.New("private network authority is unavailable")
	}
	if membership.MasterHostID != s.State.HostID {
		return nil
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	networks, err := engine.PrivateNetworksForReconcile()
	retainedOnly := requireClusterAuthorityWritable(s) != nil
	if retainedOnly {
		// A restarted master may restore completed local forwarding, but must not
		// finish an interrupted create, remap or removal with unconfirmed authority.
		networks, err = engine.AppliedNetworks()
	}
	if err != nil {
		return err
	}
	var failures []error
	for _, network := range networks {
		if network.Kind != "private" || network.Tombstone || network.Private == nil || network.ClusterID != membership.ClusterID || network.HostID != s.State.HostID {
			continue
		}
		if retainedOnly && !slices.ContainsFunc(network.Private.Bindings, func(b protocol.PrivateBinding) bool { return b.HostID == s.State.HostID }) {
			continue
		}
		var invalid error
		for _, binding := range network.Private.Bindings {
			if network.Status == "removing" {
				break
			}
			member, ok := clusterMemberByID(membership, binding.HostID)
			if !ok || member.Status != "ready" {
				invalid = errors.New("private network waits for revoked peers to be retired")
				break
			}
		}
		if invalid != nil {
			failures = append(failures, invalid)
			continue
		}
		work, cancel := context.WithTimeout(ctx, perNetworkTimeout)
		work = vmhost.WithPrivateNetworkBondGuard(work, engine, func() (vmhost.PrivateNetworkAuthoritySnapshot, func(), error) {
			snapshot, release, err := currentPrivateBondAdmission(s, s.State.HostID)()
			if err != nil {
				return snapshot, nil, err
			}
			current, err := loadClusterPeer(s)
			if err != nil || current.Membership.MasterHostID != s.State.HostID || current.Membership.ClusterID != membership.ClusterID || snapshot.MembershipGeneration != membership.Generation {
				release()
				return snapshot, nil, errors.New("private network reconciliation authority changed")
			}
			if retainedOnly {
				clusterStorageMu.Lock()
				storage, err := loadClusterStorage(s)
				blocked := err != nil || storage.Mutations[clusterResourceMutationKey("network", network.ID)] != ""
				clusterStorageMu.Unlock()
				if blocked {
					release()
					return snapshot, nil, errors.New("private network has an unresolved mutation")
				}
			}
			retained, err := engine.PrivateNetworksForReconcile()
			if err != nil {
				release()
				return snapshot, nil, err
			}
			for _, desired := range retained {
				if desired.ID != network.ID {
					continue
				}
				for _, binding := range desired.Private.Bindings {
					member, ok := clusterMemberByID(current.Membership, binding.HostID)
					if !ok || member.Status != "ready" {
						release()
						return snapshot, nil, errors.New("private network reconciliation contains a revoked peer")
					}
				}
			}
			return snapshot, release, nil
		})
		var err error
		if !retainedOnly {
			err = engine.ReconcilePrivateNetwork(work, network.ID)
		}
		if err == nil && network.Status != "removing" {
			err = engine.EnsurePrivateNetwork(work, network.ID)
		}
		cancel()
		if err != nil {
			failures = append(failures, fmt.Errorf("reconcile private network %s: %w", network.ID, err))
		}
	}
	return errors.Join(failures...)
}

func privateVNIFile(s *Store) string { return filepath.Join(s.dir, "network/private-vnis.json") }

func loadPrivateVNIs(s *Store) ([]protocol.PrivateVNIReservation, error) {
	b, err := os.ReadFile(privateVNIFile(s))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var reservations []protocol.PrivateVNIReservation
	if err := json.Unmarshal(b, &reservations); err != nil {
		return nil, fmt.Errorf("read private VNI reservations: %w", err)
	}
	if err := validatePrivateVNIs(reservations); err != nil {
		return nil, err
	}
	return reservations, nil
}

// admitPrivateNetwork reserves a VNI on the master and requires each ready member
// to acknowledge that allocation before any native device can be created.
func admitPrivateNetwork(ctx context.Context, s *Store, membership protocol.ClusterMembership, cmd protocol.Command) (protocol.Command, error) {
	if membership.Valid() != nil || membership.MasterHostID != s.State.HostID || membership.ClusterID != s.State.ClusterID || cmd.Network == nil || cmd.Network.HostID != s.State.HostID || cmd.Network.ClusterID != membership.ClusterID {
		return cmd, errors.New("private networks must be registered on the current cluster master")
	}
	if cmd.Network.Private == nil || cmd.Network.Source != "" || cmd.Network.Private.VNI != 0 {
		return cmd, errors.New("private VNI and bridge are allocated by Core")
	}
	for _, binding := range cmd.Network.Private.Bindings {
		if !slices.ContainsFunc(membership.Members, func(member protocol.ClusterMember) bool {
			return member.HostID == binding.HostID && member.Status == "ready"
		}) {
			return cmd, errors.New("private transport binding must name a ready cluster member")
		}
	}
	check := *cmd.Network
	private := *check.Private
	private.VNI = 1
	check.Private = &private
	check.Source, _ = vmhost.PrivateNetworkDevices(check.ID)
	validation := cmd
	validation.Network = &check
	if err := vmhost.ValidateManagedCommand(validation); err != nil {
		return cmd, err
	}
	if err := preflightPrivateNetwork(ctx, s, membership, *cmd.Network.Private); err != nil {
		return cmd, err
	}
	normalized, err := reservePrivateVNIForMembership(s, membership, cmd)
	if err != nil {
		return cmd, err
	}
	if err := confirmPrivateNetworkAuthority(ctx, s, membership, normalized, false); err != nil {
		return cmd, errors.Join(errPrivateAdmissionPending, err)
	}
	return normalized, nil
}

func privateMapCompletionReady(s *Store, engine *vmhost.ManagedEngine, operation string) bool {
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return false
	}
	command, ok := engine.JournaledCommand(operation)
	if !ok || command.Kind != "network-map" || command.ResourceLifecycle == nil || command.ResourceLifecycle.PrivateBinding == nil {
		return false
	}
	v := command.ResourceLifecycle
	settled, err := engine.PrivateNetworkMapSettled(v.ResourceID, operation, v.ExpectedGeneration+1)
	if err != nil || !settled {
		return false
	}
	clusterStorageMu.Lock()
	storage, err := loadClusterStorage(s)
	pending := err != nil || storage.Mutations[clusterResourceMutationKey("network", v.ResourceID)] != ""
	clusterStorageMu.Unlock()
	if pending {
		return false
	}
	networks, err := engine.AppliedNetworks()
	if err != nil {
		return false
	}
	for _, network := range networks {
		if network.ID != v.ResourceID || network.Kind != "private" || network.Tombstone || network.Private == nil || network.ClusterID != membership.ClusterID || network.HostID != s.State.HostID {
			continue
		}
		for _, binding := range network.Private.Bindings {
			if _, err := privateNetworkAccess(s, network.ID, binding.HostID); err != nil {
				return false
			}
		}
		return true
	}
	return false
}

func completedPrivateNetworkMaps(s *Store, engine *vmhost.ManagedEngine) ([]protocol.Result, error) {
	results, err := engine.PrivateNetworkMapOutcomes()
	if err != nil {
		return nil, err
	}
	var ready []protocol.Result
	for _, result := range results {
		if privateMapCompletionReady(s, engine, result.OperationID) {
			ready = append(ready, result)
		}
	}
	return ready, nil
}

// Resume one retained create reservation after a lost Controller or process restart.
func resumePrivateNetworkAdmissions(ctx context.Context, s *Store, engine *vmhost.ManagedEngine) ([]protocol.Result, error) {
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return nil, nil
	}
	reservations, err := loadPrivateVNIs(s)
	if err != nil {
		return nil, err
	}
	applied, err := engine.AppliedNetworks()
	if err != nil {
		return nil, err
	}
	retired, err := retiredPrivateNetworkAllocations(s, reservations)
	if err != nil {
		return nil, err
	}
	outcomes, err := engine.PrivateNetworkRegistrationOutcomes()
	if err != nil {
		return nil, err
	}
	var settled State
	if b, readErr := os.ReadFile(filepath.Join(s.dir, "state.json")); readErr == nil {
		if err := json.Unmarshal(b, &settled); err != nil {
			return nil, err
		}
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return nil, readErr
	}
	var results []protocol.Result
	var failures []error
	for _, reservation := range reservations {
		if err := ctx.Err(); err != nil {
			return results, errors.Join(append(failures, err)...)
		}
		if reservation.Request == nil || reservation.Request.Network == nil || reservation.Request.Network.ClusterID != membership.ClusterID || slices.ContainsFunc(retired, func(v protocol.PrivateVNIReservation) bool { return v.NetworkID == reservation.NetworkID }) || settled.Journal[reservation.OperationID].Status == "succeeded" {
			continue
		}
		outcome, exists := outcomes[reservation.OperationID]
		command, result := outcome.Command, outcome.Result
		if !exists {
			alreadyApplied, conflict := false, false
			for _, n := range applied {
				if n.ID != reservation.NetworkID {
					continue
				}
				if n.Tombstone {
					alreadyApplied = true
					break
				}
				if n.Kind != "private" || n.Private == nil || n.Private.VNI != reservation.VNI {
					failures = append(failures, errors.New("retained private allocation conflicts with applied network"))
					conflict = true
				}
				alreadyApplied = true
			}
			if alreadyApplied || conflict {
				continue
			}
			if reservation.Request.Network.HostID != s.State.HostID {
				result, err = executeRetargetedPrivateReservation(ctx, s, engine, reservation)
			} else {
				result, err = runManagedCommand(ctx, engine, s, *reservation.Request)
			}
			if err != nil {
				failures = append(failures, err)
				continue
			}
			results = append(results, result)
			continue
		}
		if result.Status != "succeeded" {
			continue
		}
		if !slices.ContainsFunc(applied, func(n protocol.NetworkRegistration) bool {
			return n.ID == reservation.NetworkID && n.Kind == "private" && !n.Tombstone
		}) {
			continue
		}
		// The existing authority push loop owns retries; do not push once per network.
		if err := checkPrivateNetworkAuthority(s, membership, command, true); err != nil {
			failures = append(failures, err)
			continue
		}
		results = append(results, result)
	}
	return results, errors.Join(failures...)
}

func guardPrivateNetworkOutcomes(s *Store, outcomes []protocol.ManagedOutcome) []protocol.ManagedOutcome {
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	membership, membershipErr := Membership(s)
	filtered := make([]protocol.ManagedOutcome, 0, len(outcomes))
	for _, outcome := range outcomes {
		if outcome.Kind != "network-register" && outcome.Kind != "network-map" {
			filtered = append(filtered, outcome)
			continue
		}
		command, ok := engine.JournaledCommand(outcome.OperationID)
		if !ok {
			filtered = append(filtered, outcome)
			continue
		}
		if command.Kind == "network-register" && command.Network != nil && command.Network.Kind == "private" {
			if membershipErr == nil && membership.MasterHostID != s.State.HostID {
				continue
			}
			removed, removedErr := engine.NetworkRemoved(command.Network.ID)
			if outcome.Status == "succeeded" && (removedErr != nil || (!removed && (membershipErr != nil || checkPrivateNetworkAuthority(s, membership, command, true) != nil))) {
				outcome.Status, outcome.Error = "needs_attention", "The private network is set up, but the cluster master has not confirmed it yet."
			}
		}
		if command.Kind == "network-map" && command.ResourceLifecycle != nil && command.ResourceLifecycle.PrivateBinding != nil {
			if membershipErr == nil && membership.MasterHostID != s.State.HostID {
				continue
			}
			if outcome.Status == "succeeded" || outcome.Status == "needs_attention" {
				entry := s.State.Journal[outcome.OperationID]
				// A completed Core receipt is history even after the network changes.
				completed := entry.Status == "succeeded" && reflect.DeepEqual(entry.Command, &command)
				if completed || privateMapCompletionReady(s, engine, outcome.OperationID) {
					outcome.Status, outcome.Error = "succeeded", ""
				} else {
					outcome.Status, outcome.Error = "needs_attention", "The private network is added. Waiting for the hosts to apply it and for the cluster master to test the paths."
				}
			}
		}
		filtered = append(filtered, outcome)
	}
	return filtered
}

func confirmPrivateNetworkAuthority(ctx context.Context, s *Store, membership protocol.ClusterMembership, normalized protocol.Command, requireNetwork bool) error {
	pushErr := pushReplicasWaitingForBusy(ctx, s)
	if err := checkPrivateNetworkAuthority(s, membership, normalized, requireNetwork); err != nil {
		return errors.Join(pushErr, err)
	}
	return nil
}

func cancelUnappliedPrivateNetwork(ctx context.Context, s *Store, engine *vmhost.ManagedEngine, cmd protocol.Command) error {
	v := cmd.ResourceLifecycle
	if cmd.Kind != "network-remove" || v == nil || v.Resource != "network" || v.Action != "remove" {
		return nil
	}
	reservations, err := loadPrivateVNIs(s)
	if err != nil {
		return err
	}
	for _, reservation := range reservations {
		if reservation.NetworkID != v.ResourceID || reservation.Request == nil || reservation.Request.Network == nil {
			continue
		}
		original := *reservation.Request
		if original.Network.ClusterID != v.ClusterID || v.HostID != s.State.HostID {
			return errors.New("private removal does not match retained allocation authority")
		}
		normalized := original
		network := *original.Network
		private := *network.Private
		private.VNI = reservation.VNI
		network.Private, network.HostID = &private, v.HostID
		network.Source, _ = vmhost.PrivateNetworkDevices(network.ID)
		normalized.Network = &network
		return engine.CancelUnappliedPrivateNetwork(ctx, original, normalized, v.ExpectedGeneration)
	}
	return engine.RecordAbsentNetworkRemoval(ctx, cmd)
}

func checkPrivateNetworkAuthority(s *Store, membership protocol.ClusterMembership, normalized protocol.Command, requireNetwork bool) error {
	replica, digest, err := buildClusterAuthorityReplica(s)
	if err != nil {
		return errors.New("private VNI authority replica is unavailable")
	}
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || peer.Membership.Valid() != nil || peer.Membership.MasterHostID != s.State.HostID || peer.Membership.Generation != membership.Generation || peer.AuthorityGeneration == 0 || peer.AuthorityDigest != digest || clusterAuthorityWritable(peer) != nil {
		return errors.New("private VNI authority changed before member confirmation")
	}
	for _, member := range peer.Membership.Members {
		if member.HostID == s.State.HostID || !clusterMemberAcknowledges(member) {
			continue
		}
		if member.PeerOrigin == "" || !clusterReplicaPostAckMatches(s, member.HostID, peer.AuthorityGeneration, digest) {
			return errors.New("every reachable cluster member must acknowledge private network authority")
		}
	}
	clusterPeerMu.Lock()
	current, currentErr := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if currentErr != nil || current.AuthorityGeneration != peer.AuthorityGeneration || current.AuthorityDigest != digest || current.Membership.Generation != peer.Membership.Generation || current.Membership.MasterHostID != s.State.HostID || clusterAuthorityWritable(current) != nil {
		return errors.New("private VNI authority changed after member confirmation")
	}
	found := false
	for _, r := range replica.PrivateVNIReservations {
		if r.NetworkID == normalized.Network.ID && r.OperationID == normalized.OperationID && r.VNI == normalized.Network.Private.VNI {
			found = true
			break
		}
	}
	if !found {
		return errors.New("private VNI reservation is absent from confirmed authority")
	}
	if requireNetwork {
		for _, network := range replica.Networks {
			if network.ID == normalized.Network.ID && network.Kind == "private" && network.Source == normalized.Network.Source && network.Private != nil && network.Private.VNI == normalized.Network.Private.VNI && protocol.NetworkGeneration(network) >= protocol.NetworkGeneration(*normalized.Network) && (protocol.NetworkGeneration(network) > protocol.NetworkGeneration(*normalized.Network) || reflect.DeepEqual(network.Private, normalized.Network.Private)) {
				return nil
			}
		}
		return errors.New("private network is absent from confirmed authority")
	}
	return nil
}

func validatePrivateVNIs(reservations []protocol.PrivateVNIReservation) error {
	vnis, networks, operations := map[uint32]bool{}, map[string]bool{}, map[string]bool{}
	for _, r := range reservations {
		digest, err := hex.DecodeString(r.RequestDigest)
		if r.VNI == 0 || r.VNI > 16777215 || r.NetworkID == "" || r.OperationID == "" || err != nil || len(digest) != sha256.Size || r.Request == nil || r.Request.OperationID != r.OperationID || r.Request.Kind != "network-register" || r.Request.Network == nil || r.Request.Network.ID != r.NetworkID || r.Request.Network.Kind != "private" || r.Request.Network.Source != "" || r.Request.Network.Private == nil || r.Request.Network.Private.VNI != 0 || vnis[r.VNI] || networks[r.NetworkID] || operations[r.OperationID] {
			return errors.New("private VNI authority is invalid")
		}
		request, err := json.Marshal(r.Request)
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(request)) != r.RequestDigest {
			return errors.New("private VNI request digest does not match")
		}
		vnis[r.VNI], networks[r.NetworkID], operations[r.OperationID] = true, true, true
	}
	return nil
}

func validatePrivateVNIAuthority(networks []protocol.NetworkRegistration, reservations []protocol.PrivateVNIReservation) error {
	if err := validatePrivateVNIs(reservations); err != nil {
		return err
	}
	for _, network := range networks {
		if network.Private == nil {
			continue
		}
		found := false
		for _, reservation := range reservations {
			if reservation.NetworkID == network.ID && reservation.VNI == network.Private.VNI {
				found = true
				break
			}
		}
		if !found {
			return errors.New("private network has no matching VNI authority")
		}
	}
	return nil
}

func validatePrivateNetworkRetirements(replica protocol.ClusterAuthorityReplica) error {
	if err := validatePrivateVNIs(replica.RetiredPrivateVNIReservations); err != nil {
		return err
	}
	for _, r := range replica.RetiredPrivateVNIReservations {
		if r.Request.Network.ClusterID != replica.ClusterID || !slices.ContainsFunc(replica.PrivateVNIReservations, func(v protocol.PrivateVNIReservation) bool { return reflect.DeepEqual(v, r) }) {
			return errors.New("retired private allocation is absent from retained cluster authority")
		}
		if slices.ContainsFunc(replica.Networks, func(n protocol.NetworkRegistration) bool { return n.ID == r.NetworkID && !n.Tombstone }) {
			return errors.New("retired private allocation still names a live network")
		}
	}
	return nil
}

func savePrivateVNIs(s *Store, reservations []protocol.PrivateVNIReservation) error {
	if err := validatePrivateVNIs(reservations); err != nil {
		return err
	}
	b, err := json.Marshal(reservations)
	if err != nil {
		return err
	}
	return vmhost.AtomicWrite(privateVNIFile(s), b, 0600)
}

// adoptPrivateVNIs keeps local reservations as well as the signed authority; either can
// contain a reservation whose native outcome is uncertain. Conflicts block promotion.
func adoptPrivateVNIs(s *Store, incoming []protocol.PrivateVNIReservation) error {
	if err := validatePrivateVNIs(incoming); err != nil {
		return err
	}
	privateVNIMu.Lock()
	defer privateVNIMu.Unlock()
	local, err := loadPrivateVNIs(s)
	if err != nil {
		return err
	}
	for _, reservation := range incoming {
		found := false
		for _, current := range local {
			if reflect.DeepEqual(current, reservation) {
				found = true
				break
			}
		}
		if !found {
			local = append(local, reservation)
		}
	}
	if len(local) == 0 {
		return nil
	}
	if err := savePrivateVNIs(s, local); err != nil {
		return err
	}
	stored, err := loadClusterReplicaUnchecked(s)
	if err != nil || stored == nil {
		return err
	}
	if !reflect.DeepEqual(stored.Replica.PrivateVNIReservations, incoming) || len(stored.Replica.RetiredPrivateVNIReservations) == 0 {
		return nil
	}
	peer, err := loadClusterPeer(s)
	if err != nil || stored.Replica.ClusterID != s.State.ClusterID || !stored.Verified {
		return errors.New("retired private allocation authority is unavailable")
	}
	if peer.Transfer != nil && stored.Replica.Generation != peer.Transfer.AuthorityGeneration {
		return errors.New("retired private allocation authority changed during adoption")
	}
	if err := verifyClusterAuthorityReplica(peer.CAPEM, stored.Replica); err != nil {
		return err
	}
	if err := validatePrivateNetworkRetirements(stored.Replica); err != nil {
		return err
	}
	retired, err := retiredPrivateNetworkAllocations(s, local)
	if err != nil {
		return err
	}
	for _, r := range stored.Replica.RetiredPrivateVNIReservations {
		if !slices.ContainsFunc(retired, func(v protocol.PrivateVNIReservation) bool { return reflect.DeepEqual(v, r) }) {
			retired = append(retired, r)
		}
	}
	slices.SortFunc(retired, func(a, b protocol.PrivateVNIReservation) int { return strings.Compare(a.NetworkID, b.NetworkID) })
	b, err := json.Marshal(retired)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(retiredPrivateVNIFile(s)), 0700); err != nil {
		return err
	}
	return vmhost.AtomicWrite(retiredPrivateVNIFile(s), b, 0600)
}

func retiredPrivateVNIFile(s *Store) string {
	return filepath.Join(s.dir, "retired/private-vnis", fmt.Sprintf("%x.json", sha256.Sum256([]byte(s.State.ClusterID))))
}

func retiredPrivateNetworkAllocations(s *Store, reservations []protocol.PrivateVNIReservation) ([]protocol.PrivateVNIReservation, error) {
	var retired []protocol.PrivateVNIReservation
	b, err := os.ReadFile(retiredPrivateVNIFile(s))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		if err := json.Unmarshal(b, &retired); err != nil {
			return nil, err
		}
	}
	if err := validatePrivateVNIs(retired); err != nil {
		return nil, err
	}
	for _, r := range retired {
		if r.Request.Network.ClusterID != s.State.ClusterID {
			return nil, errors.New("retired private allocation names another cluster")
		}
		if !slices.ContainsFunc(reservations, func(v protocol.PrivateVNIReservation) bool { return reflect.DeepEqual(v, r) }) {
			return nil, errors.New("retired private allocation conflicts with retained authority")
		}
	}
	applied, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedNetworks()
	if err != nil {
		return nil, err
	}
	for _, n := range applied {
		if !n.Tombstone || n.ClusterID != s.State.ClusterID {
			continue
		}
		for _, r := range reservations {
			if r.NetworkID == n.ID && !slices.ContainsFunc(retired, func(v protocol.PrivateVNIReservation) bool { return reflect.DeepEqual(v, r) }) {
				retired = append(retired, r)
			}
		}
	}
	slices.SortFunc(retired, func(a, b protocol.PrivateVNIReservation) int { return strings.Compare(a.NetworkID, b.NetworkID) })
	return retired, nil
}

// reservePrivateVNI binds a retry to its original request before any native effects.
func reservePrivateVNIForMembership(s *Store, membership protocol.ClusterMembership, cmd protocol.Command) (protocol.Command, error) {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	peer, err := loadClusterPeer(s)
	if err != nil || !reflect.DeepEqual(peer.Membership, membership) || peer.Membership.MasterHostID != s.State.HostID || bondJoinFrozen(s, peer) || clusterAuthorityWritable(peer) != nil {
		return cmd, errors.New("cluster authority changed or a source join is pending")
	}
	return reservePrivateVNI(s, cmd)
}

func reservePrivateVNI(s *Store, cmd protocol.Command) (protocol.Command, error) {
	if cmd.Network == nil || cmd.Network.Private == nil || cmd.Network.ID == "" || cmd.OperationID == "" || cmd.Network.Private.VNI != 0 || cmd.Network.Source != "" {
		return cmd, errors.New("private network allocation requires an unallocated request")
	}
	network := *cmd.Network
	private := *network.Private
	private.VNI = 1
	if err := protocol.ValidatePrivateNetwork(private); err != nil {
		return cmd, err
	}
	b, err := json.Marshal(cmd)
	if err != nil {
		return cmd, err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(b))
	privateVNIMu.Lock()
	defer privateVNIMu.Unlock()
	reservations, err := loadPrivateVNIs(s)
	if err != nil {
		return cmd, err
	}
	history, err := retiredPrivateReservations(s, network.ClusterID, nil)
	if err != nil {
		return cmd, err
	}
	used := make(map[uint32]bool, len(reservations))
	for _, r := range history {
		if r.OperationID == cmd.OperationID || r.NetworkID == network.ID {
			if !slices.ContainsFunc(reservations, func(active protocol.PrivateVNIReservation) bool { return reflect.DeepEqual(active, r) }) {
				return cmd, errors.New("private network or operation ID was retired")
			}
		}
		used[r.VNI] = true
	}
	for _, r := range reservations {
		for _, old := range history {
			if old.VNI == r.VNI && !reflect.DeepEqual(old, r) {
				return cmd, errors.New("private VNI conflicts with retired cluster authority")
			}
		}
		if r.OperationID == cmd.OperationID || r.NetworkID == network.ID {
			if r.OperationID != cmd.OperationID || r.NetworkID != network.ID || r.RequestDigest != digest {
				return cmd, errors.New("private network or operation ID already reserved")
			}
			private.VNI = r.VNI
			network.Source, _ = vmhost.PrivateNetworkDevices(network.ID)
			network.Private, cmd.Network = &private, &network
			return cmd, nil
		}
		used[r.VNI] = true
	}
	var vni uint32 = 1
	for vni <= 16777215 && used[vni] {
		vni++
	}
	if vni > 16777215 {
		return cmd, errors.New("private network VNI space is exhausted")
	}
	var saved protocol.Command
	if err := json.Unmarshal(b, &saved); err != nil {
		return cmd, err
	}
	reservations = append(reservations, protocol.PrivateVNIReservation{NetworkID: network.ID, OperationID: cmd.OperationID, RequestDigest: digest, VNI: vni, Request: &saved})
	if err := savePrivateVNIs(s, reservations); err != nil {
		return cmd, err
	}
	private.VNI = vni
	network.Source, _ = vmhost.PrivateNetworkDevices(network.ID)
	network.Private, cmd.Network = &private, &network
	return cmd, nil
}

// executeRetargetedPrivateReservation replays an adopted immutable allocation on
// the current master without rewriting its original request or VNI digest.
func executeRetargetedPrivateReservation(ctx context.Context, s *Store, engine *vmhost.ManagedEngine, reservation protocol.PrivateVNIReservation) (protocol.Result, error) {
	failed := protocol.Result{OperationID: reservation.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	if err := validatePrivateVNIs([]protocol.PrivateVNIReservation{reservation}); err != nil {
		return failed, err
	}
	original := *reservation.Request
	membership, err := Membership(s)
	if err != nil || membership.Valid() != nil || membership.MasterHostID != s.State.HostID || membership.ClusterID != original.Network.ClusterID || original.Network.HostID == s.State.HostID {
		return failed, errors.New("private retarget requires current promoted master authority")
	}
	if err := clusterRegistryCommandWritable(s, original); err != nil {
		return failed, err
	}
	if err := preflightPrivateNetwork(ctx, s, membership, *original.Network.Private); err != nil {
		return failed, err
	}
	network := *original.Network
	private := *network.Private
	private.VNI = reservation.VNI
	network.Private = &private
	network.HostID = s.State.HostID
	network.Source, _ = vmhost.PrivateNetworkDevices(network.ID)
	effective := original
	effective.Network = &network
	if err := confirmPrivateNetworkAuthority(ctx, s, membership, effective, false); err != nil {
		return failed, errors.Join(errPrivateAdmissionPending, err)
	}
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || peer.Membership.Generation != membership.Generation || peer.Membership.MasterHostID != s.State.HostID || clusterAuthorityWritable(peer) != nil {
		return failed, errors.New("private retarget authority changed")
	}
	evidence := vmhost.PrivateNetworkRetargetEvidence{ClusterID: membership.ClusterID, OriginalHostID: original.Network.HostID, ExecutorHostID: s.State.HostID, MembershipGeneration: membership.Generation, AuthorityGeneration: peer.AuthorityGeneration, AuthorityDigest: peer.AuthorityDigest}
	var pinned vmhost.PrivateNetworkAuthoritySnapshot
	admit := func() (func(), error) {
		snapshot, release, err := currentPrivateBondAdmission(s, s.State.HostID)()
		if err != nil {
			return nil, err
		}
		current, err := loadClusterPeer(s)
		if err != nil || current.Membership.Valid() != nil || current.Membership.MasterHostID != s.State.HostID || current.Membership.Generation != evidence.MembershipGeneration || current.AuthorityGeneration != evidence.AuthorityGeneration || current.AuthorityDigest != evidence.AuthorityDigest || clusterAuthorityWritable(current) != nil {
			release()
			return nil, errors.New("private retarget authority changed before execution")
		}
		privateVNIMu.Lock()
		saved, err := loadPrivateVNIs(s)
		privateVNIMu.Unlock()
		if err != nil || !slices.ContainsFunc(saved, func(v protocol.PrivateVNIReservation) bool { return reflect.DeepEqual(v, reservation) }) {
			release()
			return nil, errors.New("private retarget reservation changed")
		}
		for _, member := range current.Membership.Members {
			if member.HostID != s.State.HostID && clusterMemberAcknowledges(member) && !clusterReplicaPostAckMatches(s, member.HostID, evidence.AuthorityGeneration, evidence.AuthorityDigest) {
				release()
				return nil, errors.New("private retarget awaits current authority acknowledgement")
			}
		}
		pinned = snapshot
		return release, nil
	}
	ctx = vmhost.WithPrivateNetworkBondGuard(ctx, engine, func() (vmhost.PrivateNetworkAuthoritySnapshot, func(), error) {
		if pinned.MembershipGeneration == 0 {
			return vmhost.PrivateNetworkAuthoritySnapshot{}, nil, errors.New("private retarget has no pinned authority")
		}
		return pinned, func() {}, nil
	})
	result, err := engine.ExecuteRetargetedPrivateNetwork(ctx, original, effective, evidence, admit)
	if err == nil && result.Status == "succeeded" {
		if verifyErr := confirmPrivateNetworkAuthority(ctx, s, membership, effective, true); verifyErr != nil {
			result.Status = "needs_attention"
			result.Error = "The private network is set up, but the cluster master has not confirmed it yet."
		}
	}
	return result, err
}
