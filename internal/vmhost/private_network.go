// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

var privateFirewallRun = runInput
var privateNetworkRun = run
var privateFirewallVerify = verifyPrivateFirewall
var privateTransportCheck = CheckPrivateTransport
var privateNewTopologyVerify = verifyPrivateNewTopology
var privateNetworkMu sync.Mutex

type privatePeerRetirementKey struct{}

func PrivatePeerRetirementCommand(network protocol.NetworkRegistration, hostID string, generation uint64) protocol.Command {
	op := fmt.Sprintf("%x", sha256.Sum256([]byte("retire-private-peer\x00"+network.ClusterID+"\x00"+network.ID+"\x00"+hostID+"\x00"+strconv.FormatUint(generation, 10))))
	return protocol.Command{OperationID: op, Kind: "network-map", ResourceLifecycle: &protocol.ResourceLifecycleRequest{Resource: "network", Action: "map", ResourceID: network.ID, ClusterID: network.ClusterID, HostID: network.HostID, ExpectedGeneration: generation, PrivateBinding: &protocol.PrivateBinding{HostID: hostID}}}
}

// ExecutePrivatePeerRetirement limits a revocation to one ejected peer after the
// caller has pinned the current cluster authority under the managed journal lock.
func (e *ManagedEngine) ExecutePrivatePeerRetirement(ctx context.Context, command protocol.Command, admit func() (func(), error)) (protocol.Result, error) {
	v := command.ResourceLifecycle
	if command.Kind != "network-map" || v == nil || v.PrivateBinding == nil || v.PrivateBinding.HostID == v.HostID || v.PrivateBinding.Interface != "" || v.PrivateBinding.Address != "" || v.PrivateBinding.BondID != "" || admit == nil {
		return protocol.Result{OperationID: command.OperationID, Status: "failed", Error: "invalid private peer retirement"}, nil
	}
	var release func()
	deferred := false
	defer func() {
		if release != nil {
			release()
		}
	}()
	guard := func(_ context.Context, js []managedJournal) error {
		for _, j := range js {
			prior := j.Command.ResourceLifecycle
			if j.Command.OperationID != command.OperationID && prior != nil && prior.Resource == "network" && prior.ResourceID == v.ResourceID && (j.Result.Status == "pending" || j.Result.Status == "needs_attention") {
				deferred = true
				return ErrHostUplinkRetirementDeferred
			}
		}
		network, err := managedNetwork(js, v.ResourceID)
		if err != nil {
			return err
		}
		if network.Kind != "private" || network.ClusterID != v.ClusterID || network.HostID != v.HostID || protocol.NetworkGeneration(network) != v.ExpectedGeneration {
			return errors.New("private network authority changed before peer retirement")
		}
		release, err = admit()
		deferred = errors.Is(err, ErrHostUplinkRetirementDeferred)
		return err
	}
	result, err := e.execute(context.WithValue(ctx, privatePeerRetirementKey{}, true), command, nil, nil, nil, guard)
	if deferred {
		return result, ErrHostUplinkRetirementDeferred
	}
	return result, err
}

type privateNetworkProofKey struct{}

type privateNetworkLocalVMKey struct{}
type privateNetworkLocalMembershipKey struct{}
type privateNetworkLocalVM struct {
	VM                   protocol.VMCreateSpec
	Networks             []protocol.NetworkRegistration
	MembershipGeneration uint64
}

// WithPrivateNetworkLocalVM scopes local admission to an exact requested VM definition.
// It carries no claim about reachability of the other transport endpoints.
func WithPrivateNetworkLocalVM(ctx context.Context, vm protocol.VMCreateSpec, networks []protocol.NetworkRegistration, generation uint64) context.Context {
	return context.WithValue(ctx, privateNetworkLocalVMKey{}, privateNetworkLocalVM{vm, networks, generation})
}

func verifyPrivateVMNetwork(ctx context.Context, network protocol.NetworkRegistration, vm protocol.VMCreateSpec) error {
	local, ok := ctx.Value(privateNetworkLocalVMKey{}).(privateNetworkLocalVM)
	if !ok || network.Kind != "private" {
		return verifyNetwork(ctx, network)
	}
	if local.MembershipGeneration == 0 || !reflect.DeepEqual(local.VM, vm) || !slices.ContainsFunc(local.Networks, func(n protocol.NetworkRegistration) bool { return reflect.DeepEqual(n, network) }) {
		return errors.New("private network or VM definition changed before local operation")
	}
	return verifyPrivateVMNetworkGuard(context.WithValue(ctx, privateNetworkLocalMembershipKey{}, local.MembershipGeneration), network)
}

// WithPrivateNetworkProof carries the authenticated, locally checked admission evidence
// into native VM execution without making network calls under the managed journal lock.
func WithPrivateNetworkProof(ctx context.Context, access []protocol.ClusterNetworkAccess) context.Context {
	return context.WithValue(ctx, privateNetworkProofKey{}, slices.Clone(access))
}

func CheckPrivateNetworkProof(network protocol.NetworkRegistration, access protocol.ClusterNetworkAccess) error {
	return verifyPrivateNetworkProof(WithPrivateNetworkProof(context.Background(), []protocol.ClusterNetworkAccess{access}), network)
}

func verifyPrivateNetworkProof(ctx context.Context, network protocol.NetworkRegistration) error {
	if network.Private == nil {
		return errors.New("private network configuration is unavailable")
	}
	proofs, _ := ctx.Value(privateNetworkProofKey{}).([]protocol.ClusterNetworkAccess)
	i := slices.IndexFunc(proofs, func(p protocol.ClusterNetworkAccess) bool {
		return p.NetworkID == network.ID && p.HostID == network.HostID
	})
	if i < 0 {
		return errors.New("private network readiness is not verified")
	}
	p := proofs[i]
	now := time.Now().UTC()
	digest, err := protocol.PrivateNetworkDigest(*network.Private, protocol.NetworkGeneration(network), p.MembershipGeneration)
	if err != nil || (p.State != "ready" && p.State != "degraded") || !p.PolicyVerified || p.Generation != protocol.NetworkGeneration(network) || p.MembershipGeneration == 0 || p.EndpointDigest != digest || p.EffectiveMTU != network.Private.MTU || p.ExpiresAt == nil || !now.Before(*p.ExpiresAt) || p.ObservedAt.IsZero() || p.ObservedAt.After(now) {
		return errors.New("private network readiness is stale or does not match authority")
	}
	peers := map[string]bool{}
	localBound := false
	for _, binding := range network.Private.Bindings {
		if binding.HostID == network.HostID {
			localBound = true
		} else {
			peers[binding.HostID] = true
		}
	}
	if !localBound {
		return errors.New("private network has no local transport binding")
	}
	if len(p.Peers) != len(peers) {
		return errors.New("private network peer verification is incomplete")
	}
	for _, peer := range p.Peers {
		if !peers[peer.HostID] || !peer.Forward || !peer.Reverse || peer.ObservedAt.IsZero() || peer.ObservedAt.After(now) {
			return errors.New("private network peer verification is incomplete")
		}
		delete(peers, peer.HostID)
	}
	if len(peers) != 0 {
		return errors.New("private network peer verification is incomplete")
	}
	return nil
}

func PrivateNetworkDevices(id string) (string, string) {
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(id)))[:10]
	return "npb" + sum, "npv" + sum
}

func mappedPrivateNetwork(network protocol.NetworkRegistration, binding protocol.PrivateBinding) (protocol.NetworkRegistration, error) {
	if network.Kind != "private" || network.Private == nil {
		return network, errors.New("private map requires a private network")
	}
	private, err := protocol.MapPrivateBinding(*network.Private, binding)
	if err != nil {
		return network, err
	}
	network.Private = &private
	return network, nil
}

// RetirePrivatePeer removes a revoked endpoint without detaching guest bridge ports.
// The caller holds the managed journal lock and supplies every locally applied network.
func RetirePrivatePeer(ctx context.Context, current, desired protocol.NetworkRegistration, networks []protocol.NetworkRegistration, hostID, peerID string) error {
	expected, err := mappedPrivateNetwork(current, protocol.PrivateBinding{HostID: peerID})
	if err != nil || current.ID != desired.ID || current.Source != desired.Source || !reflect.DeepEqual(expected.Private, desired.Private) || peerID == hostID {
		return errors.New("invalid private peer retirement")
	}
	return updatePrivatePeers(ctx, current, desired, networks, hostID)
}

// updatePrivatePeers adds and removes remote endpoints of an open tunnel in place, so
// guest bridge ports stay attached while hosts join or change their own transport.
// The caller holds the managed journal lock and supplies every locally applied network.
func updatePrivatePeers(ctx context.Context, current, desired protocol.NetworkRegistration, networks []protocol.NetworkRegistration, hostID string) error {
	privateNetworkMu.Lock()
	defer privateNetworkMu.Unlock()
	peerAddresses := func(from, without protocol.NetworkRegistration) []string {
		var out []string
		for _, binding := range from.Private.Bindings {
			if binding.HostID != hostID && !slices.ContainsFunc(without.Private.Bindings, func(other protocol.PrivateBinding) bool {
				return other.HostID != hostID && privateAddressesEqual(other.Address, binding.Address)
			}) {
				out = append(out, binding.Address)
			}
		}
		return out
	}
	removed, added := peerAddresses(current, desired), peerAddresses(desired, current)
	if len(removed) == 0 && len(added) == 0 {
		return nil
	}
	_, tunnel := PrivateNetworkDevices(current.ID)
	if exists(sysNet+tunnel) && netAttr(tunnel, "ifalias") != "nex-private:"+current.ID {
		return errors.New("private tunnel ownership is unknown")
	}
	updated := slices.Clone(networks)
	index := slices.IndexFunc(updated, func(n protocol.NetworkRegistration) bool { return n.ID == current.ID })
	if index < 0 {
		return errors.New("private network authority is incomplete")
	}
	updated[index] = desired
	if err := applyPrivateFirewall(ctx, updated, hostID); err != nil {
		return err
	}
	if !exists(sysNet + tunnel) {
		return nil
	}
	for _, address := range removed {
		if out, err := privateNetworkRun(ctx, "bridge", "fdb", "flush", "dev", tunnel, "dst", address, "self"); err != nil {
			return closePrivateTunnelsAfterFirewallFailure(updated[index:index+1], fmt.Errorf("retire private peer forwarding: %s", strings.TrimSpace(string(out)+" "+err.Error())))
		}
	}
	for _, address := range added {
		if out, err := privateNetworkRun(ctx, "bridge", "fdb", "append", "00:00:00:00:00:00", "dev", tunnel, "dst", address); err != nil {
			return closePrivateTunnelsAfterFirewallFailure(updated[index:index+1], fmt.Errorf("add private peer forwarding: %s", strings.TrimSpace(string(out)+" "+err.Error())))
		}
	}
	out, err := privateNetworkRun(ctx, "bridge", "-j", "fdb", "show", "dev", tunnel)
	if err != nil {
		return closePrivateTunnelsAfterFirewallFailure(updated[index:index+1], errors.New("private peer change could not be verified"))
	}
	var entries []struct {
		Destination string `json:"dst"`
	}
	if json.Unmarshal(out, &entries) != nil || entries == nil {
		return closePrivateTunnelsAfterFirewallFailure(updated[index:index+1], errors.New("private forwarding table is unreadable"))
	}
	for _, entry := range entries {
		if slices.ContainsFunc(removed, func(address string) bool { return privateAddressesEqual(entry.Destination, address) }) {
			return closePrivateTunnelsAfterFirewallFailure(updated[index:index+1], errors.New("revoked private peer remains in forwarding table"))
		}
	}
	if err := verifyPrivateFloodDestinations(out, desired.Private.Bindings, hostID); err != nil {
		return closePrivateTunnelsAfterFirewallFailure(updated[index:index+1], err)
	}
	return nil
}

// RemovePrivateNetwork closes owned devices before replacing their shared firewall.
func RemovePrivateNetwork(ctx context.Context, network protocol.NetworkRegistration, remaining []protocol.NetworkRegistration, hostID string) error {
	privateNetworkMu.Lock()
	defer privateNetworkMu.Unlock()
	if _, err := privateFirewallRuleset(remaining, hostID); err != nil {
		return err
	}
	for _, other := range remaining {
		if other.ID == network.ID {
			return errors.New("removed private network remains in firewall authority")
		}
	}
	if err := closePrivateNetwork(ctx, network); err != nil {
		return err
	}
	return applyPrivateFirewall(ctx, remaining, hostID)
}

func closePrivateNetwork(ctx context.Context, network protocol.NetworkRegistration) error {
	if err := checkPrivateNetworkRemovable(network); err != nil {
		return err
	}
	bridgeName, tunnelName := PrivateNetworkDevices(network.ID)
	for _, dev := range []string{tunnelName, bridgeName} {
		if exists(sysNet + dev) {
			if out, err := privateNetworkRun(ctx, "ip", "link", "del", dev); err != nil {
				return fmt.Errorf("close private device %s: %s", dev, strings.TrimSpace(string(out)+" "+err.Error()))
			}
			if exists(sysNet + dev) {
				return fmt.Errorf("private device %s did not disappear; firewall retained", dev)
			}
		}
	}
	return nil
}

func checkPrivateNetworkRemovable(network protocol.NetworkRegistration) error {
	if network.ID == "" || network.Private == nil || network.Kind != "private" {
		return errors.New("invalid private network")
	}
	bridgeName, tunnelName := PrivateNetworkDevices(network.ID)
	if network.Source != bridgeName {
		return errors.New("private bridge name does not match network identity")
	}
	for _, dev := range []string{bridgeName, tunnelName} {
		if exists(sysNet+dev) && netAttr(dev, "ifalias") != "nex-private:"+network.ID {
			return fmt.Errorf("private device %s is not owned by this network", dev)
		}
	}
	if exists(sysNet + bridgeName) {
		if !exists(sysNet + bridgeName + "/bridge") {
			return errors.New("private bridge is not a bridge")
		}
		ports, err := os.ReadDir(filepath.Join(sysNet, bridgeName, "brif"))
		if err != nil {
			return fmt.Errorf("inspect private bridge ports: %w", err)
		}
		for _, port := range ports {
			if port.Name() != tunnelName {
				return errors.New("private network still has attached interfaces")
			}
		}
	}
	return nil
}

// PrivateNetworkBootNeeded checks the managed journal before opening agent identity.
// An unreadable journal cannot be attributed to a network, so it does not by itself
// make restore necessary; when a private network is present, restore refuses it.
func (e *ManagedEngine) PrivateNetworkBootNeeded() (bool, error) {
	js, _ := e.readable()
	for _, j := range js {
		if j.Command.Network != nil && j.Command.Network.Kind == "private" && j.Result.Status != "failed" {
			return true, nil
		}
	}
	return false, nil
}

// EnsurePrivateNetwork is called only after the member fetched current master authority.
func (e *ManagedEngine) EnsurePrivateNetwork(ctx context.Context, id string) error {
	applied, err := e.AppliedNetworks()
	if err != nil {
		return err
	}
	for _, network := range applied {
		if network.ID == id && network.Kind == "private" && !network.Tombstone {
			guard, _ := ctx.Value(privateNetworkBondGuardKey{}).(privateNetworkBondGuard)
			if _, err := e.VerifyPrivateNetworkCurrent(ctx, id, network.HostID, guard.admit); err == nil {
				return nil
			}
			break
		}
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	js, bad := e.readable()
	if len(bad) != 0 {
		return ErrManagedJournalIncomplete
	}
	networks, err := privateNetworksForApply(js, id)
	if err != nil {
		return err
	}
	index := slices.IndexFunc(networks, func(n protocol.NetworkRegistration) bool { return n.ID == id })
	if index < 0 {
		return errors.New("private network is not applied")
	}
	network := networks[index]
	localBound := slices.ContainsFunc(network.Private.Bindings, func(b protocol.PrivateBinding) bool { return b.HostID == network.HostID })
	if localBound {
		release, err := acquirePrivateNetworkBondGuard(ctx, network)
		if err != nil {
			return err
		}
		defer release()
	}
	remaining := slices.DeleteFunc(slices.Clone(networks), func(n protocol.NetworkRegistration) bool { return n.ID == id })
	bridge, tunnel := PrivateNetworkDevices(id)
	if exists(sysNet+bridge) || exists(sysNet+tunnel) {
		if err := RemovePrivateNetwork(ctx, network, remaining, network.HostID); err != nil {
			return err
		}
	}
	if !localBound {
		return nil
	}
	return ApplyPrivateNetwork(ctx, network, remaining, network.HostID)
}

// PrivateNetworkMapSettled proves the exact journaled map remains in the projection.
func (e *ManagedEngine) PrivateNetworkMapSettled(id, operation string, generation uint64) (bool, error) {
	js, bad := e.readableShared()
	if len(bad) != 0 {
		return false, ErrManagedJournalIncomplete
	}
	network := networkProjectionShared(js)[id]
	if network.ID == "" || network.Kind != "private" || network.Tombstone || network.Private == nil || protocol.NetworkGeneration(network) < generation {
		return false, nil
	}
	for _, j := range js {
		v := j.Command.ResourceLifecycle
		if j.Command.OperationID == operation && j.Command.Kind == "network-map" && j.Result.Status == "succeeded" && v != nil && v.ResourceID == id && v.PrivateBinding != nil && v.ExpectedGeneration+1 == generation && privateBindingSettled(network.Private.Bindings, *v.PrivateBinding) {
			return true, nil
		}
	}
	return false, nil
}

// PrivateNetworkMapOutcomes returns applied maps whose effects remain in the projection.
func (e *ManagedEngine) PrivateNetworkMapOutcomes() ([]protocol.Result, error) {
	js, bad := e.readableShared()
	if len(bad) != 0 {
		return nil, ErrManagedJournalIncomplete
	}
	networks := networkProjectionShared(js)
	var out []protocol.Result
	for _, j := range js {
		v := j.Command.ResourceLifecycle
		if j.Command.Kind != "network-map" || j.Result.Status != "succeeded" || v == nil || v.PrivateBinding == nil {
			continue
		}
		n := networks[v.ResourceID]
		if n.Kind == "private" && !n.Tombstone && n.Private != nil && protocol.NetworkGeneration(n) >= v.ExpectedGeneration+1 && privateBindingSettled(n.Private.Bindings, *v.PrivateBinding) {
			out = append(out, cloneResult(j.Result))
		}
	}
	return out, nil
}

func privateBindingSettled(bindings []protocol.PrivateBinding, binding protocol.PrivateBinding) bool {
	if binding.HostID != "" && binding.Interface == "" && binding.Address == "" && binding.BondID == "" {
		return !slices.ContainsFunc(bindings, func(row protocol.PrivateBinding) bool { return row.HostID == binding.HostID })
	}
	return slices.Contains(bindings, binding)
}

func (e *ManagedEngine) PrivateNetworkMapFailure(id, operation string) (protocol.Result, bool, error) {
	js, bad := e.readableShared()
	if len(bad) != 0 {
		return protocol.Result{}, false, ErrManagedJournalIncomplete
	}
	for _, j := range js {
		v := j.Command.ResourceLifecycle
		if j.Command.OperationID == operation && j.Command.Kind == "network-map" && v != nil && v.Resource == "network" && v.ResourceID == id && v.PrivateBinding != nil && j.Result.Status == "failed" && j.Stage != "private-applying" {
			return cloneResult(j.Result), true, nil
		}
	}
	return protocol.Result{}, false, nil
}

func (e *ManagedEngine) PrivateNetworksForReconcile() ([]protocol.NetworkRegistration, error) {
	js, bad := e.readableShared()
	if len(bad) != 0 {
		return nil, ErrManagedJournalIncomplete
	}
	networks := map[string]protocol.NetworkRegistration{}
	for _, n := range appliedNetworkProjectionShared(js) {
		networks[n.ID] = n
	}
	for _, j := range js {
		if n := j.Command.Network; j.Command.Kind == "network-register" && n != nil && n.Kind == "private" && (j.Result.Status == "pending" || j.Result.Status == "needs_attention") {
			if _, ok := networks[n.ID]; !ok {
				networks[n.ID] = cloneNetworkRegistration(*n)
			}
		}
		v := j.Command.ResourceLifecycle
		if j.Command.Kind == "network-remove" && v != nil && (j.Result.Status == "pending" || j.Result.Status == "needs_attention") {
			n := networks[v.ResourceID]
			if n.Kind == "private" && !n.Tombstone {
				n.Status = "removing"
				networks[n.ID] = n
			}
		}
		if j.Command.Kind == "network-map" && v != nil && v.PrivateBinding != nil && (j.Result.Status == "pending" || j.Result.Status == "needs_attention") {
			n := networks[v.ResourceID]
			if n.Kind == "private" && !n.Tombstone {
				desired, err := mappedPrivateNetwork(n, *v.PrivateBinding)
				if err != nil {
					return nil, err
				}
				networks[n.ID] = desired
			}
		}
	}
	var out []protocol.NetworkRegistration
	for _, n := range networks {
		if n.Kind == "private" && !n.Tombstone {
			out = append(out, cloneNetworkRegistration(n))
		}
	}
	slices.SortFunc(out, func(a, b protocol.NetworkRegistration) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

func (e *ManagedEngine) ReconcilePrivateNetwork(ctx context.Context, id string) error {
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	js, bad := e.readable()
	if len(bad) != 0 {
		return ErrManagedJournalIncomplete
	}
	for _, j := range js {
		if j.Result.Status != "pending" && j.Result.Status != "needs_attention" {
			continue
		}
		network, err := managedNetwork(js, id)
		registration := j.Command.Kind == "network-register" && j.Command.Network != nil && j.Command.Network.ID == id && j.Command.Network.Kind == "private"
		v := j.Command.ResourceLifecycle
		lifecycle := err == nil && network.Kind == "private" && v != nil && v.Resource == "network" && v.ResourceID == id && v.HostID == network.HostID && v.ClusterID == network.ClusterID
		if registration || lifecycle {
			if registration {
				if err := registrationConflict(js, j.Command); err != nil {
					return err
				}
			}
			if err := e.apply(ctx, &j, js, nil); err != nil {
				j.Result.Status, j.Result.Error = "needs_attention", err.Error()
				j.Result.ObservedAt = time.Now().UTC()
				return errors.Join(err, e.save(j))
			}
			j.Result.Status, j.Result.Error = "succeeded", ""
			j.Result.ObservedAt = time.Now().UTC()
			if err := e.save(j); err != nil {
				return err
			}
		}
	}
	return nil
}

func (e *ManagedEngine) RecordAbsentNetworkRemoval(ctx context.Context, command protocol.Command) error {
	return e.recordAbsentNetworkRemoval(ctx, command, 0)
}

func (e *ManagedEngine) recordAbsentNetworkRemoval(ctx context.Context, command protocol.Command, membership uint64) error {
	if command.Kind != "network-remove" || command.ResourceLifecycle == nil || validateManaged(command) != nil {
		return errors.New("invalid absent network removal")
	}
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		return err
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	js, bad := e.readable()
	if len(bad) != 0 {
		return ErrManagedJournalIncomplete
	}
	v := command.ResourceLifecycle
	id := v.ResourceID
	var known, shared bool
	for _, previous := range js {
		if previous.Command.OperationID == command.OperationID {
			if !reflect.DeepEqual(previous.Command, command) || membership != 0 && (previous.Result.Status != "succeeded" || previous.EjectCleanup != nil) {
				return errors.New("network removal operation ID was already used")
			}
			return nil
		}
		if n := previous.Command.Network; n != nil && n.ID == id {
			known = true
			shared = shared || n.Kind == "shared" && n.ClusterID == v.ClusterID && n.HostID == v.HostID && previous.Result.Status == "succeeded"
		}
		if other := previous.Command.ResourceLifecycle; other != nil && other.Resource == "network" && other.ResourceID == id {
			known = true
		}
	}
	if known {
		if membership == 0 {
			return nil
		}
		// Only a previous eject may have removed this copy while leaving the
		// registration live on the master. Its reapply grant ends with the deletion.
		if !shared {
			return errors.New("the removed network is not a shared network on this host")
		}
		registration := protocol.Command{Network: &protocol.NetworkRegistration{ID: id, ClusterID: v.ClusterID, HostID: v.HostID, Generation: v.ExpectedGeneration}}
		if _, err := eligibleEjectCleanup(js, registration, v.ClusterID, v.HostID, membership); err != nil {
			return err
		}
	}
	if len(networkDependencies(js, id)) != 0 || len(privateMapDependencies(js, id)) != 0 {
		return errors.New("network cannot be removed while referenced by a VM")
	}
	if len(js) >= 10000 {
		return errors.New("this host has too many unfinished tasks; finish or clear them first")
	}
	return e.save(managedJournal{Command: command, Result: protocol.Result{OperationID: command.OperationID, Status: "succeeded", ObservedAt: time.Now().UTC()}})
}

func (e *ManagedEngine) CancelUnappliedPrivateNetwork(ctx context.Context, original, normalized protocol.Command, generation uint64) error {
	if original.Kind != "network-register" || original.Network == nil || original.Network.Private == nil || normalized.Network == nil || original.Network.Kind != "private" || normalized.Network.Private == nil {
		return errors.New("private removal does not match its original registration")
	}
	check := original
	network := *original.Network
	network.HostID = normalized.Network.HostID
	check.Network = &network
	if err := validateNormalizedVMCommand(check, normalized); err != nil {
		return err
	}
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		return err
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	js, bad := e.readable()
	if len(bad) != 0 {
		return ErrManagedJournalIncomplete
	}
	if _, applied := networkProjection(js)[original.Network.ID]; applied {
		return nil
	}
	if _, removed := networkTombstones(js)[original.Network.ID]; removed {
		return nil
	}
	if generation != protocol.NetworkGeneration(*normalized.Network) {
		return errors.New("private removal generation is no longer current")
	}
	journal := managedJournal{Command: normalized, OriginalCommand: &original}
	existing := false
	for _, previous := range js {
		if previous.Command.Network != nil && previous.Command.Network.ID == original.Network.ID && previous.Command.OperationID != original.OperationID {
			return errors.New("private cancellation conflicts with another registration")
		}
		if previous.Command.OperationID != original.OperationID {
			continue
		}
		if !reflect.DeepEqual(previous.Command, normalized) || previous.OriginalCommand != nil && !reflect.DeepEqual(*previous.OriginalCommand, original) {
			return errors.New("private cancellation conflicts with retained registration")
		}
		if previous.Stage == "private-cancelled" {
			return nil
		}
		journal = previous
		existing = true
		break
	}
	if !existing && len(js) >= 10000 {
		return errors.New("this host has too many unfinished tasks; finish or clear them first")
	}
	journal.OriginalCommand = &original
	journal.Stage = "private-cancelled"
	journal.Result = protocol.Result{OperationID: original.OperationID, Status: "failed", Error: "private network setup cancelled because the network is being removed", ObservedAt: time.Now().UTC()}
	return e.save(journal)
}

func privateNetworkForRemoval(js []managedJournal, request protocol.ResourceLifecycleRequest) (protocol.NetworkRegistration, error) {
	network, err := managedNetwork(js, request.ResourceID)
	if err == nil {
		return network, nil
	}
	for _, journal := range js {
		n := journal.Command.Network
		if journal.Command.Kind == "network-register" && journal.Stage == "private-cancelled" && journal.Result.Status == "failed" && n != nil && n.Kind == "private" && n.ID == request.ResourceID && n.ClusterID == request.ClusterID && n.HostID == request.HostID {
			return *n, nil
		}
	}
	return network, err
}

func (e *ManagedEngine) PrivateNetworkRegistrationResult(operation string) (protocol.Command, protocol.Result, bool, error) {
	js, bad := e.readable()
	if len(bad) != 0 {
		return protocol.Command{}, protocol.Result{}, false, ErrManagedJournalIncomplete
	}
	for _, j := range js {
		if j.Command.OperationID == operation && j.Command.Kind == "network-register" && j.Command.Network != nil && j.Command.Network.Kind == "private" {
			return j.Command, j.Result, true, nil
		}
	}
	return protocol.Command{}, protocol.Result{}, false, nil
}

type PrivateNetworkRegistrationOutcome struct {
	Command protocol.Command
	Result  protocol.Result
}

func (e *ManagedEngine) PrivateNetworkRegistrationOutcomes() (map[string]PrivateNetworkRegistrationOutcome, error) {
	js, bad := e.readableShared()
	if len(bad) != 0 {
		return nil, ErrManagedJournalIncomplete
	}
	out := map[string]PrivateNetworkRegistrationOutcome{}
	for _, j := range js {
		if j.Command.Kind == "network-register" && j.Command.Network != nil && j.Command.Network.Kind == "private" {
			out[j.Command.OperationID] = PrivateNetworkRegistrationOutcome{Command: deepCopy(j.Command), Result: cloneResult(j.Result)}
		}
	}
	return out, nil
}

func privateNetworksForApply(js []managedJournal, ids ...string) ([]protocol.NetworkRegistration, error) {
	return privateNetworksForApplyShared(sharedJournalsOf(js), ids...)
}

func privateNetworksForApplyShared(js []*managedJournal, ids ...string) ([]protocol.NetworkRegistration, error) {
	var private []protocol.NetworkRegistration
	for _, n := range appliedNetworkProjectionShared(js) {
		if n.Kind == "private" && !n.Tombstone {
			private = append(private, n)
		}
	}
	for _, j := range js {
		if j.Result.Status != "pending" && j.Result.Status != "needs_attention" {
			continue
		}
		if len(ids) != 0 {
			id := ""
			if j.Command.Network != nil && j.Command.Network.Kind == "private" {
				id = j.Command.Network.ID
			} else if j.Command.ResourceLifecycle != nil && j.Command.ResourceLifecycle.Resource == "network" {
				id = j.Command.ResourceLifecycle.ResourceID
			}
			if !slices.Contains(ids, id) {
				// Keep the port reserved, but never restore peers from an unresolved projection.
				for i, n := range private {
					if n.ID == id && n.Private != nil {
						p := *n.Private
						p.Bindings = slices.DeleteFunc(slices.Clone(p.Bindings), func(b protocol.PrivateBinding) bool { return b.HostID != n.HostID })
						private[i].Private = &p
					}
				}
				continue
			}
		}
		if j.Command.Network != nil && j.Command.Network.Kind == "private" {
			return nil, errors.New("another private network operation requires recovery")
		}
		if j.Command.ResourceLifecycle != nil && j.Command.ResourceLifecycle.Resource == "network" {
			for _, n := range private {
				if n.ID == j.Command.ResourceLifecycle.ResourceID {
					return nil, errors.New("another private network operation requires recovery")
				}
			}
		}
	}
	return private, nil
}

func privateMapDependencies(js []managedJournal, id string) []string {
	return privateMapDependenciesShared(sharedJournalsOf(js), id)
}

func privateMapDependenciesShared(js []*managedJournal, id string) []string {
	dependencies := networkDependenciesShared(js, id)
	for _, j := range js {
		if j.Command.VM == nil || (j.Result.Status != "pending" && j.Result.Status != "needs_attention") {
			continue
		}
		if slices.ContainsFunc(j.Command.VM.NICs, func(n protocol.VMNIC) bool { return n.NetworkID == id }) {
			dependencies = append(dependencies, j.Command.VM.ID)
		}
		if current, err := managedCurrentShared(js, j.Command.VM.ID); err == nil && current.Command.VM != nil && slices.ContainsFunc(current.Command.VM.NICs, func(n protocol.VMNIC) bool { return n.NetworkID == id }) {
			dependencies = append(dependencies, j.Command.VM.ID)
		}
	}
	slices.Sort(dependencies)
	return slices.Compact(dependencies)
}

// ApplyPrivateNetwork creates one new overlay. existing must contain the complete set
// of local private networks whose tunnels are already open.
func ApplyPrivateNetwork(ctx context.Context, network protocol.NetworkRegistration, existing []protocol.NetworkRegistration, hostID string) (err error) {
	privateNetworkMu.Lock()
	defer privateNetworkMu.Unlock()
	if network.ID == "" || network.Private == nil || network.Kind != "private" {
		return errors.New("invalid private network")
	}
	bridgeName, tunnelName := PrivateNetworkDevices(network.ID)
	if network.Source != bridgeName {
		return errors.New("private bridge name does not match network identity")
	}
	if err = privateTransportCheck(*network.Private, hostID); err != nil {
		return err
	}
	var local protocol.PrivateBinding
	for _, binding := range network.Private.Bindings {
		if binding.HostID == hostID {
			local = binding
		}
	}
	if local.HostID == "" {
		return errors.New("private network transport is not mapped on this host")
	}
	out, err := privateNetworkRun(ctx, "ip", "-j", "-d", "link", "show")
	if err != nil {
		return fmt.Errorf("read native network namespace: %w", err)
	}
	var links []struct {
		Name     string `json:"ifname"`
		LinkInfo struct {
			Kind string `json:"info_kind"`
			Data struct {
				ID      *uint32 `json:"id"`
				Local   string  `json:"local"`
				Local6  string  `json:"local6"`
				DstPort *int    `json:"port"`
			} `json:"info_data"`
		} `json:"linkinfo"`
	}
	if err = json.Unmarshal(out, &links); err != nil {
		return fmt.Errorf("read native network namespace: %w", err)
	}
	if links == nil {
		return errors.New("native network namespace is incomplete")
	}
	for _, link := range links {
		if link.LinkInfo.Kind == "vxlan" && link.LinkInfo.Data.ID == nil {
			return errors.New("native VXLAN namespace cannot be inspected")
		}
		if link.Name == bridgeName || link.Name == tunnelName || (link.LinkInfo.Kind == "vxlan" && *link.LinkInfo.Data.ID == network.Private.VNI) {
			return errors.New("private network device or VNI already exists in the native namespace")
		}
		if link.LinkInfo.Kind == "vxlan" {
			owned := false
			for _, prior := range existing {
				_, priorTunnel := PrivateNetworkDevices(prior.ID)
				if prior.Private != nil && priorTunnel == link.Name && prior.Private.VNI == *link.LinkInfo.Data.ID && netAttr(link.Name, "ifalias") == "nex-private:"+prior.ID {
					owned = true
					break
				}
			}
			if !owned {
				data := link.LinkInfo.Data
				if data.DstPort == nil || *data.DstPort == 4789 {
					return errors.New("foreign VXLAN shares the private transport socket")
				}
			}
		}
	}
	desired := append(append([]protocol.NetworkRegistration(nil), existing...), network)
	if err = applyPrivateFirewall(ctx, desired, hostID); err != nil {
		return err
	}
	createdBridge, createdTunnel, tunnelAttempted := false, false, false
	defer func() {
		if err == nil {
			return
		}
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		// A failed or interrupted add may still have created a socket. Never remove
		// its firewall until an operator or reconciliation proves it is closed.
		closed := !tunnelAttempted || createdTunnel
		if createdTunnel {
			if _, e := privateNetworkRun(cleanup, "ip", "link", "del", tunnelName); e != nil || exists(sysNet+tunnelName) {
				closed = false
			}
		}
		if createdBridge {
			if _, e := privateNetworkRun(cleanup, "ip", "link", "del", bridgeName); e != nil || exists(sysNet+bridgeName) {
				closed = false
			}
		}
		if closed {
			if e := applyPrivateFirewall(cleanup, existing, hostID); e != nil {
				err = errors.Join(err, e)
			}
		} else {
			err = errors.Join(err, errors.New("private network rollback incomplete; firewall retained"))
		}
	}()
	call := func(name string, args ...string) error {
		out, e := privateNetworkRun(ctx, name, args...)
		if e != nil {
			return fmt.Errorf("configure private network: %s", strings.TrimSpace(string(out)+" "+e.Error()))
		}
		return nil
	}
	if err = call("ip", "link", "add", bridgeName, "type", "bridge", "stp_state", "0", "forward_delay", "0"); err != nil {
		return err
	}
	createdBridge = true
	if err = call("ip", "link", "set", "dev", bridgeName, "alias", "nex-private:"+network.ID); err != nil {
		return err
	}
	if err = call("ip", "link", "set", "dev", bridgeName, "addrgenmode", "none"); err != nil {
		return err
	}
	tunnelAttempted = true
	if err = call("ip", "link", "add", tunnelName, "type", "vxlan", "id", fmt.Sprint(network.Private.VNI), "dev", local.Interface, "local", local.Address, "dstport", "4789"); err != nil {
		return err
	}
	createdTunnel = true
	if err = call("ip", "link", "set", "dev", tunnelName, "alias", "nex-private:"+network.ID); err != nil {
		return err
	}
	if err = call("ip", "link", "set", "dev", tunnelName, "addrgenmode", "none"); err != nil {
		return err
	}
	for _, peer := range network.Private.Bindings {
		if peer.HostID != hostID {
			if err = call("bridge", "fdb", "append", "00:00:00:00:00:00", "dev", tunnelName, "dst", peer.Address); err != nil {
				return err
			}
		}
	}
	for _, dev := range []string{bridgeName, tunnelName} {
		if err = call("ip", "link", "set", "dev", dev, "mtu", fmt.Sprint(network.Private.MTU)); err != nil {
			return err
		}
	}
	if err = call("ip", "link", "set", "dev", tunnelName, "master", bridgeName); err != nil {
		return err
	}
	if err = call("bridge", "link", "set", "dev", tunnelName, "hairpin", "off"); err != nil {
		return err
	}
	if err = call("ip", "link", "set", "dev", bridgeName, "up"); err != nil {
		return err
	}
	if err = call("ip", "link", "set", "dev", tunnelName, "up"); err != nil {
		return err
	}
	for _, dev := range []string{bridgeName, tunnelName} {
		if err = verifyPrivateNoHostNetwork(ctx, dev); err != nil {
			return err
		}
	}
	if err = privateNewTopologyVerify(ctx, network, hostID); err != nil {
		return err
	}
	return nil
}

func verifyPrivateNoHostNetwork(ctx context.Context, dev string) error {
	out, err := privateNetworkRun(ctx, "ip", "-j", "addr", "show", "dev", dev)
	if err != nil {
		return fmt.Errorf("inspect private device addresses: %w", err)
	}
	var devices []struct {
		Name      string            `json:"ifname"`
		Addresses []json.RawMessage `json:"addr_info"`
	}
	if json.Unmarshal(out, &devices) != nil || len(devices) != 1 || devices[0].Name != dev || devices[0].Addresses == nil || len(devices[0].Addresses) != 0 {
		return errors.New("private device has an address or its addresses cannot be verified")
	}
	for _, family := range []string{"-4", "-6"} {
		out, err = privateNetworkRun(ctx, "ip", "-j", family, "route", "show", "table", "all", "dev", dev)
		if err != nil {
			return fmt.Errorf("inspect private device routes: %w", err)
		}
		var routes []struct {
			Type, Dst, Dev, Table, Protocol, Gateway, Prefsrc, Src string
		}
		if json.Unmarshal(out, &routes) != nil || routes == nil {
			return errors.New("private device has a route or its routes cannot be verified")
		}
		for _, route := range routes {
			// IPv6 installs this local multicast route even with addrgenmode none.
			// The device-scoped query omits dev on current iproute2.
			if family != "-6" || route.Type != "multicast" || route.Dst != "ff00::/8" || (route.Dev != "" && route.Dev != dev) || route.Table != "local" || route.Protocol != "kernel" || route.Gateway != "" || route.Prefsrc != "" || route.Src != "" {
				return errors.New("private device has a route or its routes cannot be verified")
			}
		}
	}
	return nil
}

// privateFirewallRuleset builds one atomic table for the complete local overlay set.
// A caller must close tunnels before omitting them from this set.
func privateFirewallRuleset(networks []protocol.NetworkRegistration, hostID string) (string, error) {
	var rules strings.Builder
	localNetwork := false
	vnis := map[uint32]bool{}
	for _, network := range networks {
		if network.Private == nil {
			return "", errors.New("private firewall requires complete private network definitions")
		}
		n := network.Private
		if err := protocol.ValidatePrivateNetwork(*n); err != nil {
			return "", err
		}
		if vnis[n.VNI] {
			return "", errors.New("private networks have conflicting VNIs")
		}
		vnis[n.VNI] = true
		var local *protocol.PrivateBinding
		for i := range n.Bindings {
			if n.Bindings[i].HostID == hostID {
				local = &n.Bindings[i]
				break
			}
		}
		if local == nil {
			continue
		}
		localNetwork = true
		addr, _ := netip.ParseAddr(local.Address)
		family := "ip6"
		if addr.Is4() {
			family = "ip"
		}
		for _, peer := range n.Bindings {
			if peer.HostID == hostID {
				continue
			}
			fmt.Fprintf(&rules, "    iifname \"%s\" %s saddr %s %s daddr %s meta l4proto udp udp dport 4789 udp length >= 16 @th,64,32 0x08000000 @th,96,24 %d @th,120,8 0 accept\n", local.Interface, family, peer.Address, family, local.Address, n.VNI)
		}
	}
	if localNetwork {
		// VXLAN sockets receive on every local address, including broadcast and IPv6.
		rules.WriteString("    meta l4proto udp udp dport 4789 drop\n")
	}
	return "table inet nex_private {}\ndelete table inet nex_private\ntable inet nex_private {\n  chain owner { counter comment \"Nex Core private networks\"; }\n  chain input {\n    type filter hook input priority filter; policy accept;\n" + rules.String() + "  }\n}\n", nil
}

func applyPrivateFirewall(ctx context.Context, networks []protocol.NetworkRegistration, hostID string) error {
	rules, err := privateFirewallRuleset(networks, hostID)
	if err != nil {
		return closePrivateTunnelsAfterFirewallFailure(networks, err)
	}
	if err := checkPrivateFirewallOwnership(ctx); err != nil {
		return closePrivateTunnelsAfterFirewallFailure(networks, err)
	}
	out, err := privateFirewallRun(ctx, []byte(rules), "nft", "-j", "-e", "-f", "-")
	if err != nil {
		return closePrivateTunnelsAfterFirewallFailure(networks, fmt.Errorf("apply private network firewall: %s", strings.TrimSpace(string(out)+" "+err.Error())))
	}
	if err := privateFirewallVerify(ctx, out, networks, hostID); err != nil {
		return closePrivateTunnelsAfterFirewallFailure(networks, err)
	}
	return nil
}

func closePrivateTunnelsAfterFirewallFailure(networks []protocol.NetworkRegistration, cause error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, network := range networks {
		_, tunnel := PrivateNetworkDevices(network.ID)
		if !exists(sysNet + tunnel) {
			continue
		}
		if netAttr(tunnel, "ifalias") != "nex-private:"+network.ID {
			cause = errors.Join(cause, errors.New("private tunnel ownership is unknown"))
			continue
		}
		if _, err := privateNetworkRun(ctx, "ip", "link", "set", "dev", tunnel, "down"); err != nil {
			cause = errors.Join(cause, errors.New("private tunnel could not be closed"))
			continue
		}
		flags, err := strconv.ParseUint(netAttr(tunnel, "flags"), 0, 32)
		if err != nil || flags&1 != 0 {
			cause = errors.Join(cause, errors.New("private tunnel closure is unverified"))
		}
	}
	return cause
}

// Compare the rules echoed by the atomic transaction with the kernel's complete
// readback; an unreadable or changed table must never authorize a tunnel.
func verifyPrivateFirewall(ctx context.Context, echoed []byte, networks []protocol.NetworkRegistration, hostID string) error {
	readback, err := privateNetworkRun(ctx, "nft", "-j", "list", "table", "inet", "nex_private")
	if err != nil {
		return fmt.Errorf("read private firewall: %w", err)
	}
	parse := func(data []byte) ([]string, bool, error) {
		var doc struct {
			NFTables []map[string]json.RawMessage `json:"nftables"`
		}
		if json.Unmarshal(data, &doc) != nil || doc.NFTables == nil {
			return nil, false, errors.New("private firewall readback is invalid")
		}
		var rules []string
		chainOK := false
		ownerOK := false
		for _, entry := range doc.NFTables {
			if wrapped := entry["add"]; wrapped != nil {
				if json.Unmarshal(wrapped, &entry) != nil {
					return nil, false, errors.New("private firewall readback is invalid")
				}
			}
			if raw := entry["chain"]; raw != nil {
				var chain struct {
					Family, Table, Name, Type, Hook, Policy string
					Priority                                *int `json:"prio"`
				}
				if json.Unmarshal(raw, &chain) != nil {
					return nil, false, errors.New("private firewall chain is unreadable")
				}
				if chain.Family == "inet" && chain.Table == "nex_private" && chain.Name == "input" && chain.Type == "filter" && chain.Hook == "input" && chain.Policy == "accept" && chain.Priority != nil && *chain.Priority == 0 {
					chainOK = true
				}
			}
			if raw := entry["rule"]; raw != nil {
				var rule struct {
					Family, Table, Chain string
					Comment              string
					Expr                 []json.RawMessage `json:"expr"`
				}
				if json.Unmarshal(raw, &rule) != nil || rule.Family != "inet" || rule.Table != "nex_private" || len(rule.Expr) == 0 {
					return nil, false, errors.New("private firewall rule is unreadable")
				}
				if rule.Chain == "owner" && rule.Comment == "Nex Core private networks" {
					ownerOK = true
					continue
				}
				if rule.Chain != "input" {
					return nil, false, errors.New("private firewall has an unexpected rule")
				}
				canonical, e := json.Marshal(rule.Expr)
				if e != nil {
					return nil, false, e
				}
				rules = append(rules, string(canonical))
			}
		}
		return rules, chainOK && ownerOK, nil
	}
	expected, _, err := parse(echoed)
	if err != nil {
		return err
	}
	actual, chainOK, err := parse(readback)
	if err != nil {
		return err
	}
	count := 0
	localNetwork := false
	for _, network := range networks {
		for _, binding := range network.Private.Bindings {
			if binding.HostID == hostID {
				localNetwork = true
				count += len(network.Private.Bindings) - 1
				break
			}
		}
	}
	if localNetwork {
		count++
	}
	if !chainOK || len(expected) != count || !slices.Equal(expected, actual) {
		return errors.New("private firewall readback does not match the installed policy")
	}
	return nil
}

type privateFirewallEntry struct {
	Table *struct {
		Family string `json:"family"`
		Name   string `json:"name"`
	} `json:"table"`
	Rule *struct{ Family, Table, Chain, Comment string } `json:"rule"`
}

func checkPrivateFirewallOwnership(ctx context.Context) error {
	read := func(args ...string) ([]privateFirewallEntry, error) {
		out, err := privateNetworkRun(ctx, "nft", args...)
		if err != nil {
			return nil, fmt.Errorf("inspect private firewall: %w", err)
		}
		var result struct {
			NFTables []privateFirewallEntry `json:"nftables"`
		}
		if json.Unmarshal(out, &result) != nil || result.NFTables == nil {
			return nil, errors.New("private firewall inventory is unreadable")
		}
		return result.NFTables, nil
	}
	tables, err := read("-j", "list", "tables")
	if err != nil {
		return err
	}
	for _, entry := range tables {
		if entry.Table == nil || entry.Table.Family != "inet" || entry.Table.Name != "nex_private" {
			continue
		}
		detail, err := read("-j", "list", "table", "inet", "nex_private")
		if err != nil {
			return err
		}
		for _, row := range detail {
			if row.Rule != nil && row.Rule.Family == "inet" && row.Rule.Table == "nex_private" && row.Rule.Chain == "owner" && row.Rule.Comment == "Nex Core private networks" {
				return nil
			}
		}
		return errors.New("private firewall table is not owned by Nex Core")
	}
	return nil
}

// CheckPrivateTransport checks the saved local binding and MTU; it does not establish
// peer reachability or private-network readiness.
func CheckPrivateTransport(n protocol.PrivateNetwork, hostID string) error {
	if err := protocol.ValidatePrivateNetwork(n); err != nil {
		return err
	}
	var binding *protocol.PrivateBinding
	for i := range n.Bindings {
		if n.Bindings[i].HostID == hostID {
			binding = &n.Bindings[i]
			break
		}
	}
	if binding == nil {
		return errors.New("transport address unavailable: no binding for this host")
	}
	iface, err := net.InterfaceByName(binding.Interface)
	if err != nil {
		return errors.New("transport address unavailable: interface is missing")
	}
	if iface.Flags&net.FlagLoopback != 0 || (!exists(sysNet+iface.Name+"/device") && !exists(sysNet+iface.Name+"/bonding") && !exists(sysNet+iface.Name+"/bridge") && !exists(procVLAN+iface.Name)) {
		return errors.New("transport must be a physical interface, bond, bridge or VLAN")
	}
	if m := master(iface.Name); m != "" && exists(sysNet+m+"/bonding") {
		return fmt.Errorf("transport interface is a member of bond %s", m)
	}
	if err := validatePrivateBondIdentity(exists(sysNet+iface.Name+"/bonding"), netAttr(iface.Name, "ifalias"), binding.BondID); err != nil {
		return err
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return fmt.Errorf("transport address unavailable: %w", err)
	}
	return checkPrivateTransportAddress(n.MTU, *binding, iface.MTU, addrs)
}

func validatePrivateBondIdentity(isBond bool, alias, bondID string) error {
	if bondID != "" && !isBond {
		return errors.New("managed bond transport is not a bond")
	}
	if strings.HasPrefix(alias, "nex-bond:") && bondID == "" {
		return errors.New("owned bond transport must name its managed bond identity")
	}
	return nil
}

// PrivateTransportOptions reports addressed local interfaces without inferring reachability.
func (e *ManagedEngine) PrivateTransportOptions(hostID string) ([]protocol.PrivateTransportOption, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	inFlight.Lock()
	js, bad := e.readableShared()
	running := maps.Clone(inFlight.ids)
	inFlight.Unlock()
	if len(bad) != 0 {
		return nil, ErrManagedJournalIncomplete
	}
	outcomes, err := localBondProjectionShared(js, running)
	if err != nil {
		return nil, err
	}
	var candidates []protocol.BondStatus
	for _, outcome := range outcomes {
		if outcome.HostID == hostID && outcome.Action == "create" && outcome.Status == "succeeded" {
			candidates = append(candidates, outcome)
		}
	}
	bondIDs := map[string]string{}
	if len(candidates) > 0 {
		func() {
			lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
			if err != nil {
				return
			}
			defer unlock(lock)
			lockedJS, err := e.journalsShared()
			if err != nil {
				return
			}
			for _, outcome := range candidates {
				status, err := e.observeManagedBondLockedShared(ctx, lockedJS, outcome.BondID, hostID)
				if err == nil && status.Usable && status.Device == outcome.Device {
					bondIDs[outcome.Device] = outcome.BondID
				}
			}
		}()
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var options []protocol.PrivateTransportOption
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 || strings.HasPrefix(netAttr(iface.Name, "ifalias"), "nex-private:") || (!exists(sysNet+iface.Name+"/device") && !exists(sysNet+iface.Name+"/bonding") && !exists(sysNet+iface.Name+"/bridge") && !exists(procVLAN+iface.Name)) {
			continue
		}
		if m := master(iface.Name); m != "" && exists(sysNet+m+"/bonding") {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			return nil, fmt.Errorf("inspect transport interface %s: %w", iface.Name, err)
		}
		hasAddress := false
		for _, addr := range addrs {
			prefix, err := netip.ParsePrefix(addr.String())
			if err != nil || !prefix.Addr().IsGlobalUnicast() || prefix.Addr().Is4In6() {
				continue
			}
			if err := protocol.ValidatePrivateBinding(protocol.PrivateBinding{HostID: hostID, Interface: iface.Name, Address: prefix.Addr().String()}); err != nil {
				continue
			}
			hasAddress = true
			overhead := 70
			if prefix.Addr().Is4() {
				overhead = 50
			}
			option := protocol.PrivateTransportOption{Interface: iface.Name, Address: prefix.Addr().String(), MTU: iface.MTU, MaxGuestMTU: iface.MTU - overhead, BondID: bondIDs[iface.Name], Eligible: true}
			if strings.HasPrefix(netAttr(iface.Name, "ifalias"), "nex-bond:") && option.BondID == "" {
				option.Eligible, option.Reason = false, "Managed bond health or ownership is unavailable"
			} else if iface.Flags&net.FlagUp == 0 {
				option.Eligible, option.Reason = false, "Interface is down"
			} else if option.MaxGuestMTU < 1280 {
				option.Eligible, option.Reason = false, "Transport MTU is too small"
			}
			options = append(options, option)
		}
		if !hasAddress && bondIDs[iface.Name] != "" {
			options = append(options, protocol.PrivateTransportOption{Interface: iface.Name, MTU: iface.MTU, BondID: bondIDs[iface.Name], Eligible: false, Reason: "Configure address"})
		}
	}
	slices.SortFunc(options, func(a, b protocol.PrivateTransportOption) int {
		if order := strings.Compare(a.Interface, b.Interface); order != 0 {
			return order
		}
		return strings.Compare(a.Address, b.Address)
	})
	return options, nil
}

func (e *ManagedEngine) checkPrivateBondBindingLocked(ctx context.Context, js []managedJournal, network protocol.PrivateNetwork, hostID string) (string, error) {
	for _, binding := range network.Bindings {
		if binding.HostID != hostID || binding.BondID == "" {
			continue
		}
		status, err := e.observeManagedBondLocked(ctx, js, binding.BondID, hostID)
		if err != nil {
			return "", err
		}
		if !status.Usable || status.Device != binding.Interface || (status.Health != "healthy" && status.Health != "degraded") {
			return "", errors.New("private transport bond is unavailable")
		}
		return status.Health, nil
	}
	return "healthy", nil
}

// privateTunnelDetailsMatch checks `ip -j -d link show` output. iproute2 prints the
// destination port as "port" and an IPv6 source as "local6".
func privateTunnelDetailsMatch(out []byte, tunnel string, vni uint32, address, transport string) bool {
	var links []struct {
		Name     string `json:"ifname"`
		LinkInfo struct {
			Kind string `json:"info_kind"`
			Data struct {
				ID      uint32 `json:"id"`
				Link    string `json:"link"`
				Local   string `json:"local"`
				Local6  string `json:"local6"`
				DstPort int    `json:"port"`
			} `json:"info_data"`
		} `json:"linkinfo"`
	}
	if json.Unmarshal(out, &links) != nil || len(links) != 1 {
		return false
	}
	l, d := links[0], links[0].LinkInfo.Data
	return l.Name == tunnel && l.LinkInfo.Kind == "vxlan" && d.ID == vni && privateAddressesEqual(d.Local+d.Local6, address) && d.Link == transport && d.DstPort == 4789
}

// verifyPrivateTopologyRepairing reinstalls the complete verified policy first. Only then
// is this network's owned tunnel, closed by an earlier policy failure, reopened; if the
// topology still does not verify it is closed again.
func verifyPrivateTopologyRepairing(ctx context.Context, network protocol.NetworkRegistration, networks []protocol.NetworkRegistration, hostID string) error {
	if err := applyPrivateFirewall(ctx, networks, hostID); err != nil {
		return err
	}
	_, tunnel := PrivateNetworkDevices(network.ID)
	reopened := false
	if exists(sysNet+tunnel) && netAttr(tunnel, "ifalias") == "nex-private:"+network.ID {
		if flags, err := strconv.ParseUint(netAttr(tunnel, "flags"), 0, 32); err == nil && flags&1 == 0 {
			if out, err := privateNetworkRun(ctx, "ip", "link", "set", "dev", tunnel, "up"); err != nil {
				return fmt.Errorf("reopen private tunnel: %s", strings.TrimSpace(string(out)+" "+err.Error()))
			}
			reopened = true
		}
	}
	err := verifyPrivateTopology(ctx, network, hostID)
	if err != nil && reopened {
		err = closePrivateTunnelsAfterFirewallFailure([]protocol.NetworkRegistration{network}, err)
	}
	return err
}

func verifyPrivateTopology(ctx context.Context, network protocol.NetworkRegistration, hostID string) error {
	return verifyPrivateTopologyPorts(ctx, network, hostID, true)
}

// A newly created bridge has no guest ports and can be checked before libvirt starts.
func verifyPrivateNewTopology(ctx context.Context, network protocol.NetworkRegistration, hostID string) error {
	return verifyPrivateTopologyPorts(ctx, network, hostID, false)
}

func verifyPrivateTopologyPorts(ctx context.Context, network protocol.NetworkRegistration, hostID string, allowGuests bool) error {
	appsHostMu.Lock()
	defer appsHostMu.Unlock()
	bridge, tunnel := PrivateNetworkDevices(network.ID)
	if network.Source != bridge || network.Private == nil || netAttr(bridge, "ifalias") != "nex-private:"+network.ID || netAttr(tunnel, "ifalias") != "nex-private:"+network.ID || !exists(sysNet+bridge+"/bridge") || master(tunnel) != bridge || netAttr(tunnel, "brport/hairpin_mode") != "0" {
		return errors.New("private network owned topology is unavailable")
	}
	for _, dev := range []string{bridge, tunnel} {
		iface, err := net.InterfaceByName(dev)
		if err != nil || iface.Flags&net.FlagUp == 0 || iface.MTU != network.Private.MTU {
			return errors.New("private network device or MTU is unavailable")
		}
		if err := verifyPrivateNoHostNetwork(ctx, dev); err != nil {
			return err
		}
	}
	var local protocol.PrivateBinding
	for _, binding := range network.Private.Bindings {
		if binding.HostID == hostID {
			local = binding
		}
	}
	if local.HostID == "" {
		return errors.New("private tunnel transport device changed")
	}
	out, err := privateNetworkRun(ctx, "ip", "-j", "-d", "link", "show", "dev", tunnel)
	if err != nil {
		return errors.New("private tunnel details are unavailable")
	}
	if !privateTunnelDetailsMatch(out, tunnel, network.Private.VNI, local.Address, local.Interface) {
		return errors.New("private tunnel configuration changed")
	}
	ports, err := os.ReadDir(filepath.Join(sysNet, bridge, "brif"))
	if err != nil {
		return errors.New("private bridge ports are unavailable")
	}
	allowed := map[string]bool{}
	if allowGuests && len(ports) > 1 {
		allowed, err = privateDomainTaps(ctx, bridge)
		if err != nil {
			return err
		}
	}
	foundTunnel := false
	for _, port := range ports {
		if port.Name() == tunnel {
			foundTunnel = true
			continue
		}
		if !allowed[port.Name()] {
			return errors.New("private bridge has an unauthorized port")
		}
	}
	if !foundTunnel {
		return errors.New("private bridge tunnel is missing")
	}
	out, err = privateNetworkRun(ctx, "bridge", "-j", "fdb", "show", "dev", tunnel)
	if err != nil {
		return errors.New("private tunnel forwarding table is unavailable")
	}
	return verifyPrivateFloodDestinations(out, network.Private.Bindings, hostID)
}

func privateDomainTaps(ctx context.Context, bridge string) (map[string]bool, error) {
	allowed, err := privateApplicationPorts(ctx, bridge)
	if err != nil {
		return nil, err
	}
	out, err := managedVirsh(ctx, "list", "--uuid")
	if err != nil {
		return nil, errors.New("private bridge VM inventory is unavailable")
	}
	for _, id := range strings.Fields(string(out)) {
		xmlData, err := managedVirsh(ctx, "dumpxml", id)
		if err != nil {
			return nil, errors.New("private bridge VM inventory is unreadable")
		}
		var domain struct {
			Interfaces []struct {
				Source struct {
					Bridge string `xml:"bridge,attr"`
				} `xml:"source"`
				Target struct {
					Dev string `xml:"dev,attr"`
				} `xml:"target"`
			} `xml:"devices>interface"`
		}
		if xml.Unmarshal(xmlData, &domain) != nil {
			return nil, errors.New("private bridge VM inventory is unreadable")
		}
		for _, iface := range domain.Interfaces {
			if iface.Source.Bridge == bridge && iface.Target.Dev != "" {
				allowed[iface.Target.Dev] = true
			}
		}
	}
	return allowed, nil
}

func verifyPrivateFloodDestinations(data []byte, bindings []protocol.PrivateBinding, hostID string) error {
	var entries []struct {
		MAC         string `json:"mac"`
		Destination string `json:"dst"`
	}
	if json.Unmarshal(data, &entries) != nil || entries == nil {
		return errors.New("private tunnel forwarding table is unreadable")
	}
	var actual, expected []netip.Addr
	for _, entry := range entries {
		if entry.MAC == "00:00:00:00:00:00" {
			address, err := netip.ParseAddr(entry.Destination)
			if err != nil {
				return errors.New("private tunnel forwarding address is unreadable")
			}
			actual = append(actual, address)
		}
	}
	for _, binding := range bindings {
		if binding.HostID != hostID {
			address, err := netip.ParseAddr(binding.Address)
			if err != nil {
				return errors.New("private tunnel expected forwarding address is invalid")
			}
			expected = append(expected, address)
		}
	}
	slices.SortFunc(actual, netip.Addr.Compare)
	slices.SortFunc(expected, netip.Addr.Compare)
	if !slices.Equal(actual, expected) {
		return errors.New("private tunnel forwarding destinations changed")
	}
	return nil
}

func privateAddressesEqual(a, b string) bool {
	left, err := netip.ParseAddr(a)
	if err != nil {
		return false
	}
	right, err := netip.ParseAddr(b)
	return err == nil && left == right
}

func checkPrivateTransportAddress(mtu int, binding protocol.PrivateBinding, pathMTU int, addrs []net.Addr) error {
	source, err := netip.ParseAddr(binding.Address)
	if err != nil {
		return errors.New("transport address unavailable")
	}
	found := false
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err == nil && prefix.Addr() == source {
			found = true
			break
		}
	}
	if !found {
		return errors.New("transport address unavailable: saved address is not assigned to the interface")
	}
	overhead := 70
	if source.Is4() {
		overhead = 50
	}
	if pathMTU < mtu+overhead {
		return fmt.Errorf("transport MTU %d is below required %d", pathMTU, mtu+overhead)
	}
	return nil
}

// PrivateNetworkAuthoritySnapshot binds the operation to current membership and desired bonds.
type PrivateNetworkAuthoritySnapshot struct {
	MembershipGeneration uint64
	Bonds                map[string]protocol.Bond
}
type PrivateBondAdmission func() (PrivateNetworkAuthoritySnapshot, func(), error)

func (e *ManagedEngine) privateBondCurrentLocked(ctx context.Context, js []managedJournal, network protocol.PrivateNetwork, hostID string, admit PrivateBondAdmission) (string, func(), error) {
	if admit == nil {
		return "", nil, errors.New("current private authority is unavailable")
	}
	snapshot, release, err := admit()
	if err != nil {
		return "", nil, err
	}
	if release == nil || snapshot.MembershipGeneration == 0 {
		if release != nil {
			release()
		}
		return "", nil, errors.New("current private authority is invalid")
	}
	for _, binding := range network.Bindings {
		if binding.HostID != hostID || binding.BondID == "" {
			continue
		}
		desired, found := snapshot.Bonds[binding.BondID]
		if !found {
			release()
			return "", nil, errors.New("current bond authority is invalid")
		}
		status, err := e.observeManagedBondCurrentLocked(ctx, js, desired, hostID)
		if err != nil || !status.Usable || status.Device != binding.Interface || (status.Health != "healthy" && status.Health != "degraded") {
			release()
			return "", nil, errors.New("private transport current bond is unavailable")
		}
		return status.Health, release, nil
	}
	return "healthy", release, nil
}

// CheckPrivateTransportBindingCurrent holds current authority throughout native preflight.
func (e *ManagedEngine) CheckPrivateTransportBindingCurrent(ctx context.Context, network protocol.PrivateNetwork, hostID string, admit PrivateBondAdmission) error {
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	js, bad := e.readable()
	if len(bad) != 0 {
		return ErrManagedJournalIncomplete
	}
	_, release, err := e.privateBondCurrentLocked(ctx, js, network, hostID, admit)
	if err != nil {
		return err
	}
	defer release()
	return CheckPrivateTransport(network, hostID)
}

// VerifyPrivateNetworkCurrent verifies current bond authority and topology under one native lock.
func (e *ManagedEngine) VerifyPrivateNetworkCurrent(ctx context.Context, id, hostID string, admit PrivateBondAdmission) (string, error) {
	if !managedOperationsLockHeld(ctx, e.stateDir) {
		lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
		if err != nil {
			return "", err
		}
		defer unlock(lock)
	}
	js, bad := e.readable()
	if len(bad) != 0 {
		return "", ErrManagedJournalIncomplete
	}
	networks, err := privateNetworksForApply(js, id)
	if err != nil {
		return "", err
	}
	index := slices.IndexFunc(networks, func(n protocol.NetworkRegistration) bool { return n.ID == id })
	if index < 0 {
		return "", errors.New("private network is not applied")
	}
	network := networks[index]
	if network.HostID != hostID || network.Private == nil {
		return "", errors.New("private network host is not current")
	}
	health, release, err := e.privateBondCurrentLocked(ctx, js, *network.Private, hostID, admit)
	if err != nil {
		return "", err
	}
	defer release()
	if err = CheckPrivateTransport(*network.Private, hostID); err != nil {
		return "", err
	}
	privateNetworkMu.Lock()
	defer privateNetworkMu.Unlock()
	if err = verifyPrivateTopologyRepairing(ctx, network, networks, hostID); err != nil {
		return "", err
	}
	return health, nil
}

// WithPrivateNetworkBondGuard rechecks current bond authority during native VM
// admission, after the managed operations lock has been acquired.
func WithPrivateNetworkBondGuard(ctx context.Context, engine *ManagedEngine, admit PrivateBondAdmission) context.Context {
	return context.WithValue(ctx, privateNetworkBondGuardKey{}, privateNetworkBondGuard{engine: engine, admit: admit})
}

type privateNetworkBondGuardKey struct{}
type privateNetworkBondGuard struct {
	engine *ManagedEngine
	admit  PrivateBondAdmission
	scope  *privateNetworkAuthorityScope
}

type privateNetworkAuthorityScope struct {
	snapshot PrivateNetworkAuthoritySnapshot
	release  func()
}

func beginPrivateNetworkAuthorityScope(ctx context.Context) (context.Context, func()) {
	guard, ok := ctx.Value(privateNetworkBondGuardKey{}).(privateNetworkBondGuard)
	if !ok {
		return ctx, func() {}
	}
	scope := &privateNetworkAuthorityScope{}
	guard.scope = scope
	return context.WithValue(ctx, privateNetworkBondGuardKey{}, guard), func() {
		if scope.release != nil {
			scope.release()
			scope.release = nil
		}
	}
}
func (scope *privateNetworkAuthorityScope) authority(admit PrivateBondAdmission) (PrivateNetworkAuthoritySnapshot, error) {
	if scope == nil || admit == nil {
		return PrivateNetworkAuthoritySnapshot{}, errors.New("operation-scoped private authority is unavailable")
	}
	if scope.release == nil {
		snapshot, release, err := admit()
		if err != nil {
			return PrivateNetworkAuthoritySnapshot{}, err
		}
		if release == nil || snapshot.MembershipGeneration == 0 {
			if release != nil {
				release()
			}
			return PrivateNetworkAuthoritySnapshot{}, errors.New("private authority lease is unavailable")
		}
		scope.snapshot, scope.release = snapshot, release
	}
	return scope.snapshot, nil
}

func acquirePrivateNetworkBondGuard(ctx context.Context, network protocol.NetworkRegistration) (func(), error) {
	if network.Private == nil {
		return nil, errors.New("private network configuration is unavailable")
	}
	guard, ok := ctx.Value(privateNetworkBondGuardKey{}).(privateNetworkBondGuard)
	if !ok || guard.engine == nil {
		return nil, errors.New("private network authority is unavailable")
	}
	js, bad := guard.engine.readable()
	if len(bad) != 0 {
		return nil, ErrManagedJournalIncomplete
	}
	_, release, err := guard.engine.privateBondCurrentLocked(ctx, js, *network.Private, network.HostID, guard.admit)
	if err != nil {
		return nil, err
	}
	return release, nil
}
func verifyPrivateNetworkBondGuard(ctx context.Context, network protocol.NetworkRegistration) error {
	release, err := acquirePrivateNetworkBondGuard(ctx, network)
	if err != nil {
		return err
	}
	release()
	return nil
}

// verifyPrivateVMNetworkGuard runs under operations.lock immediately before VM
// admission, rechecking both the current bond and complete local topology/policy.
func verifyPrivateVMNetworkGuard(ctx context.Context, network protocol.NetworkRegistration) error {
	guard, ok := ctx.Value(privateNetworkBondGuardKey{}).(privateNetworkBondGuard)
	if !ok || guard.engine == nil || guard.scope == nil || network.Private == nil {
		return errors.New("private network operation-scoped native authority is unavailable")
	}
	js, bad := guard.engine.readable()
	if len(bad) != 0 {
		return ErrManagedJournalIncomplete
	}
	networks, err := privateNetworksForApply(js)
	if err != nil {
		return err
	}
	index := slices.IndexFunc(networks, func(n protocol.NetworkRegistration) bool { return n.ID == network.ID })
	if index < 0 || networks[index].HostID != network.HostID || protocol.NetworkGeneration(networks[index]) != protocol.NetworkGeneration(network) || !reflect.DeepEqual(networks[index].Private, network.Private) {
		return errors.New("private network changed before VM admission")
	}
	snapshot, err := guard.scope.authority(guard.admit)
	if err != nil {
		return err
	}
	proofs, _ := ctx.Value(privateNetworkProofKey{}).([]protocol.ClusterNetworkAccess)
	proofIndex := slices.IndexFunc(proofs, func(p protocol.ClusterNetworkAccess) bool {
		return p.NetworkID == network.ID && p.HostID == network.HostID
	})
	generation, _ := ctx.Value(privateNetworkLocalMembershipKey{}).(uint64)
	if generation == 0 && proofIndex >= 0 {
		generation = proofs[proofIndex].MembershipGeneration
	}
	if generation == 0 || generation != snapshot.MembershipGeneration {
		return errors.New("private network membership changed before VM admission")
	}
	for _, binding := range network.Private.Bindings {
		if binding.HostID != network.HostID || binding.BondID == "" {
			continue
		}
		desired, ok := snapshot.Bonds[binding.BondID]
		if !ok {
			return errors.New("private bond is not current or has a pending operation")
		}
		status, err := guard.engine.observeManagedBondCurrentLocked(ctx, js, desired, network.HostID)
		if err != nil || !status.Usable || status.Device != binding.Interface || (status.Health != "healthy" && status.Health != "degraded") {
			return errors.New("private transport current bond is unavailable")
		}
	}
	if err = CheckPrivateTransport(*network.Private, network.HostID); err != nil {
		return err
	}
	privateNetworkMu.Lock()
	defer privateNetworkMu.Unlock()
	return verifyPrivateTopologyRepairing(ctx, network, networks, network.HostID)
}

// PrivateNetworkRetargetEvidence records the current authority that admitted an
// effective executor without changing the signed original allocation request.
type PrivateNetworkRetargetEvidence struct {
	ClusterID            string `json:"cluster_id"`
	OriginalHostID       string `json:"original_host_id"`
	ExecutorHostID       string `json:"executor_host_id"`
	MembershipGeneration uint64 `json:"membership_generation"`
	AuthorityGeneration  uint64 `json:"authority_generation"`
	AuthorityDigest      string `json:"authority_digest"`
}
type privateNetworkRetargetKey struct{}

func validatePrivateNetworkRetarget(original, effective protocol.Command, evidence PrivateNetworkRetargetEvidence) error {
	if original.Kind != "network-register" || original.Network == nil || original.Network.Private == nil || original.Network.Kind != "private" || original.Network.Private.VNI != 0 || original.Network.Source != "" || effective.Network == nil || effective.Network.Private == nil || effective.Network.Private.VNI == 0 || evidence.ClusterID != original.Network.ClusterID || evidence.OriginalHostID != original.Network.HostID || evidence.ExecutorHostID != effective.Network.HostID || evidence.ExecutorHostID == evidence.OriginalHostID || evidence.MembershipGeneration == 0 || evidence.AuthorityGeneration == 0 {
		return errors.New("invalid private network retarget")
	}
	digest, err := hex.DecodeString(evidence.AuthorityDigest)
	if err != nil || len(digest) != sha256.Size {
		return errors.New("invalid private authority digest")
	}
	copyNetwork := *original.Network
	private := *copyNetwork.Private
	private.VNI = effective.Network.Private.VNI
	copyNetwork.Private = &private
	copyNetwork.Source, _ = PrivateNetworkDevices(copyNetwork.ID)
	copyNetwork.HostID = evidence.ExecutorHostID
	expected := original
	expected.Network = &copyNetwork
	if !reflect.DeepEqual(expected, effective) || validateManaged(effective) != nil {
		return errors.New("private retarget changed immutable request")
	}
	return nil
}

// ExecuteRetargetedPrivateNetwork requires an authority guard before a promoted
// master can execute the exact retained private allocation on itself.
func (e *ManagedEngine) ExecuteRetargetedPrivateNetwork(ctx context.Context, original, effective protocol.Command, evidence PrivateNetworkRetargetEvidence, admit func() (func(), error)) (protocol.Result, error) {
	if admit == nil || validatePrivateNetworkRetarget(original, effective, evidence) != nil {
		return protocol.Result{OperationID: original.OperationID, Status: "failed", Error: "invalid private network retarget"}, nil
	}
	var release func()
	var admissionErr error
	defer func() {
		if release != nil {
			release()
		}
	}()
	guard := func(context.Context, []managedJournal) error { release, admissionErr = admit(); return admissionErr }
	ctx = context.WithValue(ctx, normalizedVMRequestKey{}, original)
	ctx = context.WithValue(ctx, privateNetworkRetargetKey{}, evidence)
	result, err := e.execute(ctx, effective, nil, nil, nil, guard)
	if admissionErr != nil {
		result.Status = "needs_attention"
		result.Error = admissionErr.Error()
		return result, admissionErr
	}
	return result, err
}
