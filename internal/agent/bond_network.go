// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

var bondNetworkMu sync.Mutex
var bondNetworkWorkMu sync.Mutex

// Derived acknowledgement evidence is protected by bondNetworkMu. Membership
// guards already hold clusterPeerMu, so they cannot rebuild authority there.
var bondNetworkAcknowledgements = map[string]bondNetworkAcknowledgement{}

type bondNetworkAcknowledgement struct {
	MembershipGeneration uint64
	AuthorityGeneration  uint64
	AuthorityDigest      string
}

var preflightBondNetworkTransport = preflightPrivateNetwork
var executeBondNetworkPrivateRetarget = executeRetargetedPrivateReservation
var executeBondNetworkVLAN = func(ctx context.Context, engine *vmhost.ManagedEngine, command protocol.Command, admit func() (func(), error)) (protocol.Result, error) {
	return engine.ExecuteBondNetworkVLAN(ctx, command, admit)
}

const bondNetworkReservedGrowth = 512 << 10
const bondNetworkCancellationPending = "Cancel requested. Waiting to learn whether the last step finished on the hosts."
const bondNetworkCancelled = "Cancelled by operator"

type bondNetworkRecord struct {
	Request             protocol.BondNetworkRequest        `json:"request"`
	Operation           protocol.BondNetworkOperation      `json:"operation"`
	Resume              *protocol.BondNetworkResumeRequest `json:"resume,omitempty"`
	Cancel              *protocol.BondNetworkCancelRequest `json:"cancel,omitempty"`
	ReservedGrowthBytes int                                `json:"reserved_growth_bytes"`
}

func bondNetworkChild(parent, kind string) string {
	sum := sha256.Sum256([]byte("nex-bond-network-v1\x00" + parent + "\x00" + kind))
	return hex.EncodeToString(sum[:])
}

func readBondNetworkRecords(s *Store) ([]bondNetworkRecord, error) {
	b, err := os.ReadFile(filepath.Join(s.dir, "network/bond-network-operations.json"))
	if errors.Is(err, os.ErrNotExist) {
		return []bondNetworkRecord{}, nil
	}
	if err != nil || len(b) > protocol.ClusterReplicaLimit {
		return nil, errors.New("bond network operation authority is unavailable")
	}
	return decodeBondNetworkRecords(b)
}

func decodeBondNetworkRecords(raw []byte) ([]bondNetworkRecord, error) {
	var records []bondNetworkRecord
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&records); err != nil || decoder.Decode(new(any)) != io.EOF || len(records) > 1024 {
		return nil, errors.New("invalid bond network operation authority")
	}
	seen := map[string]bool{}
	for _, record := range records {
		operation := record.Operation
		if record.Request.Valid() != nil || record.ReservedGrowthBytes != bondNetworkReservedGrowth || len(operation.Error) > 4096 || operation.OperationID != record.Request.OperationID || operation.ClusterID != record.Request.ClusterID || operation.HostID != record.Request.HostID || operation.Revision == 0 || operation.ObservedAt.IsZero() || seen[operation.OperationID] || operation.Network == nil || operation.Network.ID != "network-"+bondNetworkChild(operation.OperationID, "network-id")[:32] || operation.NetworkID != operation.Network.ID || operation.Network.OperationID != bondNetworkChild(operation.OperationID, "network") || operation.Network.ClusterID != operation.ClusterID || operation.Network.Name != record.Request.Network.Name || operation.Network.Kind != record.Request.Network.Kind || operation.Network.VLAN != record.Request.Network.VLAN || record.Resume != nil && (record.Resume.Valid() != nil || record.Resume.ParentOperationID != operation.OperationID || record.Resume.ClusterID != operation.ClusterID) {
			return nil, errors.New("invalid bond network operation record")
		}
		switch operation.Stage {
		case "bond", "network", "waiting-for-transport-address":
			if operation.Status != "needs_attention" {
				return nil, errors.New("invalid bond network operation status")
			}
		case "completed":
			if operation.Status != "succeeded" {
				return nil, errors.New("invalid bond network completion")
			}
		case "failed":
			if operation.Status != "failed" {
				return nil, errors.New("invalid bond network failure")
			}
		default:
			return nil, errors.New("invalid bond network operation stage")
		}
		if record.Cancel != nil {
			cancel := record.Cancel
			pending := operation.Status == "needs_attention" && (operation.Stage == "bond" || operation.Stage == "network" || operation.Stage == "waiting-for-transport-address") && operation.Error == bondNetworkCancellationPending
			terminal := operation.Stage == "failed" && operation.Status == "failed" && operation.Error == bondNetworkCancelled
			if cancel.Valid() != nil || cancel.ParentOperationID != operation.OperationID || cancel.ClusterID != operation.ClusterID || cancel.ExpectedRevision >= operation.Revision || !pending && !terminal {
				return nil, errors.New("invalid bond network cancellation receipt")
			}
		}
		if record.Resume != nil {
			if operation.Bond == nil || operation.Network.Kind != "private" || len(record.Resume.Bindings) != len(record.Request.Network.Private.Bindings) || record.Resume.ExpectedRevision >= operation.Revision {
				return nil, errors.New("invalid bond network transport receipt")
			}
			for _, transport := range record.Resume.Bindings {
				requested, assigned := false, false
				for _, binding := range record.Request.Network.Private.Bindings {
					requested = requested || binding.HostID == transport.HostID
				}
				for _, binding := range operation.Bond.Bindings {
					assigned = assigned || binding.HostID == transport.HostID && binding.Device == transport.Interface && transport.BondID == operation.Bond.ID
				}
				if !requested || !assigned {
					return nil, errors.New("transport receipt does not match bond authority")
				}
			}
		}
		if operation.Bond != nil {
			if !validBondNetworkChild(record.Request, *operation.Bond) || operation.BondID != operation.Bond.ID {
				return nil, errors.New("invalid bond network child")
			}
		} else if operation.BondID != "" || operation.Stage != "bond" && operation.Stage != "failed" {
			return nil, errors.New("bond network child is missing")
		}
		if operation.Stage == "waiting-for-transport-address" && (operation.Network.Kind != "private" || record.Resume != nil) {
			return nil, errors.New("invalid bond network transport wait")
		}
		if operation.Network.Kind == "private" {
			if operation.Network.Private == nil || record.Request.Network.Private == nil || operation.Network.Private.MTU != record.Request.Network.Private.MTU {
				return nil, errors.New("invalid bond network private draft")
			}
			bindings := record.Request.Network.Private.Bindings
			if record.Resume != nil {
				bindings = record.Resume.Bindings
			}
			if !reflect.DeepEqual(operation.Network.Private.Bindings, bindings) {
				return nil, errors.New("bond network transport receipt changed")
			}
			if operation.Stage == "completed" || record.Cancel != nil && operation.Stage == "failed" && operation.Network.Private.VNI != 0 {
				bridge, _ := vmhost.PrivateNetworkDevices(operation.Network.ID)
				if operation.Network.Private.VNI == 0 || operation.Network.Source != bridge {
					return nil, errors.New("invalid completed private network")
				}
			} else if operation.Network.Private.VNI != 0 || operation.Network.Source != "" {
				return nil, errors.New("unsettled private network has allocated state")
			}
		} else if operation.Network.Private != nil {
			return nil, errors.New("invalid VLAN network draft")
		} else if operation.Stage == "network" || operation.Stage == "completed" {
			if protocol.ValidateVLAN(*operation.Network) != nil {
				return nil, errors.New("invalid VLAN network child")
			}
			found := false
			for _, binding := range operation.Bond.Bindings {
				found = found || binding.Device == operation.Network.Uplink
			}
			if !found {
				return nil, errors.New("VLAN network does not use its bond")
			}
		}
		seen[operation.OperationID] = true
	}
	return records, nil
}

func validBondNetworkChild(request protocol.BondNetworkRequest, bond protocol.Bond) bool {
	id := sha256.Sum256([]byte("nex-bond-id-v1\x00" + request.ClusterID + "\x00" + bondNetworkChild(request.OperationID, "bond")))
	if bond.Valid() != nil || bond.ID != "bond-"+hex.EncodeToString(id[:16]) || bond.ClusterID != request.ClusterID || bond.Generation != 1 || bond.Name != request.Bond.Name || bond.Mode != request.Bond.Mode || len(bond.Bindings) != len(request.Bond.Bindings) {
		return false
	}
	for i, binding := range bond.Bindings {
		raw := request.Bond.Bindings[i]
		digest := sha256.Sum256([]byte("nex-bond-host-v1\x00" + bond.ID + "\x00" + raw.HostID))
		mac := append(net.HardwareAddr(nil), digest[4:10]...)
		mac[0] = mac[0]&0xfe | 0x02
		if binding.HostID != raw.HostID || binding.MTU != raw.MTU || !reflect.DeepEqual(binding.Members, raw.Members) || binding.Device != "nb"+hex.EncodeToString(digest[:4]) || binding.MAC != mac.String() || binding.AppliedRevision != 0 {
			return false
		}
	}
	return true
}

func saveBondNetworkRecords(s *Store, records []bondNetworkRecord) error {
	sort.Slice(records, func(i, j int) bool { return records[i].Operation.OperationID < records[j].Operation.OperationID })
	b, err := json.Marshal(records)
	if err != nil || len(b) > protocol.ClusterReplicaLimit {
		return errors.New("bond network operation authority exceeds its limit")
	}
	delete(bondNetworkAcknowledgements, s.dir)
	return vmhost.AtomicWrite(filepath.Join(s.dir, "network/bond-network-operations.json"), b, 0600)
}

// LoadBondNetworkAuthority returns the complete durable parent intents and receipts.
func LoadBondNetworkAuthority(s *Store) (json.RawMessage, error) {
	records, err := readBondNetworkRecords(s)
	if err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, nil
	}
	return json.Marshal(records)
}

// bondNetworkAuthorityReservedGrowth leaves room for generated child identities,
// explicit transport receipts and terminal outcomes in the signed replica.
func bondNetworkAuthorityReservedGrowth(raw json.RawMessage) (int, error) {
	if len(raw) == 0 {
		return 0, nil
	}
	records, err := decodeBondNetworkRecords(raw)
	if err != nil {
		return 0, err
	}
	reserved := 0
	for _, record := range records {
		if record.Operation.Status == "needs_attention" {
			if record.ReservedGrowthBytes > protocol.ClusterReplicaLimit-reserved {
				return 0, errors.New("bond network result reservation exceeds peer capacity")
			}
			reserved += record.ReservedGrowthBytes
		}
	}
	return reserved, nil
}

// AdoptBondNetworkAuthority installs signed master-owned parents before promotion.
func AdoptBondNetworkAuthority(s *Store, raw json.RawMessage) error {
	if len(raw) == 0 {
		bondNetworkMu.Lock()
		defer bondNetworkMu.Unlock()
		current, err := readBondNetworkRecords(s)
		if err != nil {
			return err
		}
		if len(current) != 0 {
			return errors.New("signed authority omitted local bond network parents")
		}
		return nil
	}
	if len(raw) > protocol.ClusterReplicaLimit {
		return errors.New("bond network authority exceeds its limit")
	}
	incoming, err := decodeBondNetworkRecords(raw)
	if err != nil {
		return err
	}
	for _, record := range incoming {
		if record.Request.ClusterID != s.State.ClusterID {
			return errors.New("bond network authority belongs to another cluster")
		}
	}
	bondNetworkMu.Lock()
	defer bondNetworkMu.Unlock()
	current, err := readBondNetworkRecords(s)
	if err != nil {
		return err
	}
	for _, local := range current {
		found := false
		for _, remote := range incoming {
			if local.Operation.OperationID == remote.Operation.OperationID {
				found = true
				if !reflect.DeepEqual(local.Request, remote.Request) || local.Operation.Revision > remote.Operation.Revision || local.Operation.Revision == remote.Operation.Revision && !reflect.DeepEqual(local, remote) {
					return errors.New("local bond network authority conflicts with signed replica")
				}
			}
		}
		if !found {
			return errors.New("signed bond network authority omitted a local parent")
		}
	}
	return saveBondNetworkRecords(s, incoming)
}

func BondNetworkInventory(s *Store) ([]protocol.BondNetworkOperation, error) {
	bondNetworkMu.Lock()
	defer bondNetworkMu.Unlock()
	records, err := readBondNetworkRecords(s)
	if err != nil {
		return nil, err
	}
	out := make([]protocol.BondNetworkOperation, 0, len(records))
	for _, record := range records {
		operation := record.Operation
		operation.HostID = s.State.HostID
		out = append(out, operation)
	}
	return out, nil
}

func bondNetworkUsesBond(s *Store, bondID string) (bool, error) {
	records, err := readBondNetworkRecords(s)
	if err != nil {
		return false, err
	}
	for _, record := range records {
		id := sha256.Sum256([]byte("nex-bond-id-v1\x00" + record.Request.ClusterID + "\x00" + bondNetworkChild(record.Request.OperationID, "bond")))
		if record.Operation.Status == "needs_attention" && (record.Operation.BondID == bondID || "bond-"+hex.EncodeToString(id[:16]) == bondID) {
			return true, nil
		}
	}
	return false, nil
}

// RefuseActiveBondNetworkParents fences membership until a cancellation's terminal
// revision is replicated. Mutating callers hold clusterPeerMu before this lock.
func RefuseActiveBondNetworkParents(s *Store) error {
	bondNetworkMu.Lock()
	records, err := readBondNetworkRecords(s)
	ack, acknowledged := bondNetworkAcknowledgements[s.dir]
	bondNetworkMu.Unlock()
	if err != nil {
		return err
	}
	cancelled := false
	for _, record := range records {
		if record.Operation.Status == "needs_attention" {
			return errors.New("a bond network operation remains active")
		}
		cancelled = cancelled || record.Cancel != nil
	}
	if !cancelled {
		return nil
	}
	peer, err := loadClusterPeer(s)
	if err != nil || !acknowledged || ack.MembershipGeneration != peer.Membership.Generation || ack.AuthorityGeneration != peer.AuthorityGeneration || ack.AuthorityDigest != peer.AuthorityDigest || peer.Membership.MasterHostID != s.State.HostID {
		return errors.New("a cancelled bond network operation awaits terminal authority replication")
	}
	for _, member := range peer.Membership.Members {
		if member.HostID != s.State.HostID && clusterMemberAcknowledges(member) && !clusterReplicaPostAckMatches(s, member.HostID, ack.AuthorityGeneration, ack.AuthorityDigest) {
			return errors.New("a cancelled bond network operation awaits terminal authority replication")
		}
	}
	return nil
}

// ArchiveTerminalBondNetworkParents is called only during committed rehome,
// while the durable join fence prevents further source authority writes.
func ArchiveTerminalBondNetworkParents(s *Store, oldCluster string) error {
	if err := RefusePendingBondReservations(s); err != nil {
		return err
	}
	return archiveTerminalBondNetworkParents(s, oldCluster)
}

// Eject verifies retained local work before retiring the source's terminal parents.
func archiveTerminalBondNetworkParents(s *Store, oldCluster string) error {
	bondNetworkMu.Lock()
	defer bondNetworkMu.Unlock()
	records, err := readBondNetworkRecords(s)
	if err != nil {
		return err
	}
	if len(records) == 0 {
		return nil
	}
	if oldCluster == "" {
		return errors.New("bond network source cluster is unavailable")
	}
	for _, record := range records {
		if record.Request.ClusterID != oldCluster || record.Operation.Status != "succeeded" && record.Operation.Status != "failed" {
			return errors.New("bond network parent is active or belongs to another cluster")
		}
	}
	type archive struct {
		ClusterID string          `json:"cluster_id"`
		Raw       json.RawMessage `json:"records"`
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, "network/bond-network-operations.json"))
	if err != nil {
		return err
	}
	key := append(append([]byte(oldCluster), 0), raw...)
	path := filepath.Join(s.dir, "retired/bond-network-authority", fmt.Sprintf("%x.json", sha256.Sum256(key)))
	data, err := os.ReadFile(path)
	if err == nil {
		var saved archive
		if json.Unmarshal(data, &saved) != nil || saved.ClusterID != oldCluster || !bytes.Equal(saved.Raw, raw) {
			return errors.New("retired bond network archive conflicts")
		}
		if _, err := decodeBondNetworkRecords(saved.Raw); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	} else {
		data, err = json.Marshal(archive{ClusterID: oldCluster, Raw: raw})
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		if err := vmhost.AtomicWrite(path, data, 0600); err != nil {
			return err
		}
	}
	return saveBondNetworkRecords(s, []bondNetworkRecord{})
}

func validateBondNetworkReplica(records []bondNetworkRecord, bonds []protocol.BondRegistration) error {
	for _, record := range records {
		if record.Operation.Status != "needs_attention" || record.Operation.Bond == nil {
			continue
		}
		found := false
		for _, registration := range bonds {
			if !registration.Tombstone && registration.OperationID == bondNetworkChild(record.Operation.OperationID, "bond") && reflect.DeepEqual(registration.Bond, *record.Operation.Bond) {
				found = true
				break
			}
		}
		if !found {
			return errors.New("active bond network parent has no matching bond authority")
		}
	}
	return nil
}

func ExecuteBondNetworkResume(ctx context.Context, s *Store, command protocol.Command) (protocol.Result, error) {
	result := protocol.Result{OperationID: command.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	if command.Kind != "bond-network-resume" || command.BondNetworkResume == nil || command.BondNetworkResume.OperationID != command.OperationID || command.BondNetworkResume.ClusterID != s.State.ClusterID || command.BondNetworkResume.Valid() != nil {
		result.Error = "This private network address request is not valid."
		return result, nil
	}
	request := *command.BondNetworkResume
	bondNetworkMu.Lock()
	records, err := readBondNetworkRecords(s)
	bondNetworkMu.Unlock()
	if err != nil {
		result.Error = err.Error()
		return result, nil
	}
	var selected *bondNetworkRecord
	for i := range records {
		if records[i].Operation.OperationID == request.ParentOperationID {
			selected = &records[i]
			break
		}
	}
	if selected == nil || selected.Operation.Bond == nil || selected.Operation.Network == nil || selected.Operation.Network.Private == nil {
		result.Error = "This bond and network setup no longer exists."
		return result, nil
	}
	if selected.Resume != nil && selected.Resume.OperationID == request.OperationID {
		if !reflect.DeepEqual(*selected.Resume, request) {
			result.Error = "This request reuses the ID of a different address request."
			return result, nil
		}
		if err := bondNetworkMaster(s, func() error {
			current, err := readBondNetworkRecords(s)
			if err != nil {
				return err
			}
			for _, record := range current {
				if record.Operation.OperationID == request.ParentOperationID && record.Resume != nil && reflect.DeepEqual(*record.Resume, request) {
					result.BondNetwork = &record.Operation
					return nil
				}
			}
			return errors.New("bond network parent changed")
		}); err != nil {
			result.Error = err.Error()
			return result, nil
		}
		result.Status = "needs_attention"
		if ready, err := bondNetworkAuthorityReady(s, request.ParentOperationID, result.BondNetwork.Revision); err == nil && ready {
			result.Status = "succeeded"
		}
		return result, nil
	}
	if selected.Cancel != nil || selected.Operation.Stage != "waiting-for-transport-address" || selected.Operation.Revision != request.ExpectedRevision {
		result.Error = "This bond and network setup changed since the page loaded. Refresh and try again."
		return result, nil
	}
	want := map[string]protocol.BondBinding{}
	for _, binding := range selected.Operation.Bond.Bindings {
		want[binding.HostID] = binding
	}
	hosts := map[string]bool{}
	for _, binding := range selected.Operation.Network.Private.Bindings {
		hosts[binding.HostID] = true
	}
	if len(request.Bindings) != len(hosts) {
		result.Error = "Enter an address for every selected host."
		return result, nil
	}
	for _, binding := range request.Bindings {
		allocated, ok := want[binding.HostID]
		if !ok || !hosts[binding.HostID] || binding.Interface != allocated.Device || binding.BondID != selected.Operation.Bond.ID {
			result.Error = "A host's interface does not match the bond created for it. Refresh and try again."
			return result, nil
		}
	}
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		result.Error = "This host is not the cluster master, or could not confirm it."
		return result, nil
	}
	private := *selected.Operation.Network.Private
	private.Bindings = append([]protocol.PrivateBinding(nil), request.Bindings...)
	if err := preflightBondNetworkTransport(ctx, s, membership, private); err != nil {
		result.Error = err.Error()
		return result, nil
	}
	after := append([]bondNetworkRecord(nil), records...)
	for i := range after {
		if after[i].Operation.OperationID != request.ParentOperationID {
			continue
		}
		after[i].Resume = &request
		network := *after[i].Operation.Network
		network.Private = &private
		after[i].Operation.Network = &network
		after[i].Operation.Stage, after[i].Operation.Revision, after[i].Operation.ObservedAt = "network", after[i].Operation.Revision+1, time.Now().UTC()
	}
	fitsMembership, err := bondNetworkProspectiveFits(s, records, after)
	if err != nil || !reflect.DeepEqual(fitsMembership, membership) {
		result.Error = "The cluster's settings are full or changed meanwhile. Refresh and try again."
		return result, nil
	}
	err = bondNetworkMasterAt(s, &membership, func() error {
		current, err := readBondNetworkRecords(s)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(current, records) {
			return errors.New("bond network authority changed")
		}
		for i := range current {
			record := &current[i]
			if record.Operation.OperationID != request.ParentOperationID {
				continue
			}
			if record.Resume != nil && reflect.DeepEqual(*record.Resume, request) {
				result.BondNetwork = &record.Operation
				return nil
			}
			if !reflect.DeepEqual(*record, *selected) || record.Cancel != nil || record.Operation.Stage != "waiting-for-transport-address" || record.Operation.Revision != request.ExpectedRevision {
				return errors.New("bond network parent changed")
			}
			if err := saveBondNetworkRecords(s, after); err != nil {
				return err
			}
			result.BondNetwork = &after[i].Operation
			return nil
		}
		return errors.New("bond network parent is unavailable")
	})
	if err != nil {
		result.Error = err.Error()
		return result, nil
	}
	result.Status = "needs_attention"
	return result, nil
}

// Called with bondNetworkWorkMu held: it observes admitted work but never starts it.
func settleBondNetworkCancellation(s *Store, record bondNetworkRecord, membership protocol.ClusterMembership) (protocol.BondNetworkOperation, bool, error) {
	next := record.Operation
	settled := false
	switch next.Stage {
	case "waiting-for-transport-address":
		// This durable stage is written only after the bond settled and before
		// transport admission can create a network child.
		settled = true
	case "bond":
		childID := bondNetworkChild(next.OperationID, "bond")
		bonds, err := ClusterBondAuthority(s)
		if err != nil {
			return next, false, err
		}
		for _, registration := range bonds {
			if registration.OperationID != childID {
				continue
			}
			if registration.Tombstone || !validBondNetworkChild(record.Request, registration.Bond) {
				return next, false, errors.New("bond child conflicts with cancellation")
			}
			bond := registration.Bond
			next.Bond, next.BondID = &bond, bond.ID
			settled = bondHostChangeResolved(registration, membership)
			if !settled {
				return next, false, nil
			}
			break
		}
		if next.Bond == nil {
			command, result, exists, err := bondNetworkChildReceipt(s, childID)
			if err != nil {
				return next, false, err
			}
			if exists && (command.Kind != "bond-create" || command.Bond == nil || command.Bond.Action != "create" || !validBondNetworkChild(record.Request, command.Bond.Bond)) {
				return next, false, errors.New("bond child receipt conflicts with cancellation")
			}
			// Desired bond authority is persisted before native child admission.
			settled = !exists || result.Status == "failed"
		}
	case "network":
		engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
		networks, err := engine.AppliedNetworks()
		if err != nil {
			return next, false, err
		}
		for _, network := range networks {
			if network.ID != next.NetworkID {
				continue
			}
			network, err = bondNetworkAppliedChild(s, record, network)
			if err != nil {
				return next, false, err
			}
			next.Network, settled = &network, true
			break
		}
		if !settled {
			command, result, exists, err := bondNetworkChildReceipt(s, next.Network.OperationID)
			if err != nil {
				return next, false, err
			}
			if exists {
				if command.Kind != "network-register" || command.Network == nil || !bondNetworkMatchesNetwork(record, *command.Network) {
					return next, false, errors.New("network child receipt conflicts with cancellation")
				}
				settled = result.Status == "failed"
			} else {
				reservations, err := loadPrivateVNIs(s)
				if err != nil {
					return next, false, err
				}
				reserved := false
				for _, reservation := range reservations {
					reserved = reserved || reservation.OperationID == next.Network.OperationID || reservation.NetworkID == next.NetworkID
				}
				// A private child needs a replicated allocation before effects.
				// An absent VLAN journal on a promoted master proves nothing.
				settled = !reserved && (next.Network.Kind == "private" || next.HostID == s.State.HostID)
			}
		}
	default:
		return next, false, errors.New("bond network cancellation stage is unavailable")
	}
	if settled {
		next.Stage, next.Status, next.Error = "failed", "failed", bondNetworkCancelled
	}
	return next, settled, nil
}

func bondNetworkMatchesNetwork(record bondNetworkRecord, network protocol.NetworkRegistration) bool {
	want := record.Operation.Network
	if want == nil || network.ID != want.ID || network.OperationID != "" && network.OperationID != want.OperationID || network.ClusterID != want.ClusterID || network.Kind != want.Kind || network.Name != want.Name || network.VLAN != want.VLAN || protocol.NetworkGeneration(network) != 1 || network.Tombstone {
		return false
	}
	if network.Kind == "private" {
		return network.Private != nil && want.Private != nil && network.Private.MTU == want.Private.MTU && reflect.DeepEqual(network.Private.Bindings, want.Private.Bindings)
	}
	if network.Private != nil || record.Operation.Bond == nil || network.Source != protocol.GuestBridge(network.Uplink, network.VLAN) {
		return false
	}
	for _, binding := range record.Operation.Bond.Bindings {
		if binding.HostID == network.HostID && binding.Device == network.Uplink {
			return true
		}
	}
	return false
}

func bondNetworkAppliedChild(s *Store, record bondNetworkRecord, network protocol.NetworkRegistration) (protocol.NetworkRegistration, error) {
	command, result, exists, err := bondNetworkChildReceipt(s, record.Operation.Network.OperationID)
	if err != nil {
		return network, err
	}
	if !exists || result.Status != "succeeded" || command.Kind != "network-register" || command.Network == nil || !bondNetworkMatchesNetwork(record, *command.Network) || !bondNetworkMatchesNetwork(record, network) || command.Network.HostID != network.HostID || command.Network.Uplink != network.Uplink || command.Network.Source != network.Source || !reflect.DeepEqual(command.Network.Private, network.Private) {
		return network, errors.New("network child has no matching terminal receipt")
	}
	// AppliedNetworks intentionally omits envelope metadata. Recover it only
	// from the exact terminal child, never from an ID-only inventory match.
	network.OperationID = command.OperationID
	return network, nil
}

func bondNetworkChildReceipt(s *Store, operationID string) (protocol.Command, protocol.Result, bool, error) {
	var receipt struct {
		Command protocol.Command `json:"command"`
		Result  protocol.Result  `json:"result"`
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, vmhost.JournalDir, operationID+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return receipt.Command, receipt.Result, false, nil
	}
	if err != nil || len(raw) > 1<<20 || json.Unmarshal(raw, &receipt) != nil {
		return receipt.Command, receipt.Result, false, errors.New("bond network child receipt is unavailable")
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	command, valid := engine.JournaledCommand(operationID)
	if !valid || !reflect.DeepEqual(command, receipt.Command) || receipt.Result.OperationID != operationID {
		return receipt.Command, receipt.Result, false, errors.New("bond network child receipt is invalid")
	}
	return receipt.Command, receipt.Result, true, nil
}

// CancelBondNetwork durably stops further child admission without deleting children.
func CancelBondNetwork(s *Store, request protocol.BondNetworkCancelRequest) (protocol.Result, error) {
	result := protocol.Result{OperationID: request.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	if request.Valid() != nil || request.ClusterID != s.State.ClusterID || request.ExpectedRevision == ^uint64(0) {
		result.Error = "This cancel request is not valid."
		return result, nil
	}
	bondNetworkWorkMu.Lock()
	defer bondNetworkWorkMu.Unlock()
	bondNetworkMu.Lock()
	before, err := readBondNetworkRecords(s)
	bondNetworkMu.Unlock()
	if err != nil {
		result.Error = err.Error()
		return result, nil
	}
	after := append([]bondNetworkRecord(nil), before...)
	index := -1
	for i := range after {
		if after[i].Operation.OperationID == request.ParentOperationID {
			index = i
			break
		}
	}
	if index < 0 {
		result.Error = "This bond and network setup no longer exists."
		return result, nil
	}
	if after[index].Cancel != nil {
		if !reflect.DeepEqual(*after[index].Cancel, request) {
			result.Error = "This request reuses the ID of a different cancel request."
			return result, nil
		}
		if err := bondNetworkMaster(s, func() error {
			current, err := readBondNetworkRecords(s)
			if err != nil || !reflect.DeepEqual(current, before) {
				return errors.New("bond network parent changed")
			}
			return nil
		}); err != nil {
			result.Error = err.Error()
			return result, nil
		}
		result.Status, result.BondNetwork = "needs_attention", &after[index].Operation
		if ready, err := bondNetworkAuthorityReady(s, request.ParentOperationID, after[index].Operation.Revision); err == nil && ready && after[index].Operation.Status == "failed" {
			result.Status = "succeeded"
		}
		return result, nil
	}
	if after[index].Operation.Status != "needs_attention" || after[index].Operation.Revision != request.ExpectedRevision {
		result.Error = "This bond and network setup is no longer waiting or changed since the page loaded. Refresh and try again."
		return result, nil
	}
	after[index].Cancel = &request
	after[index].Operation.Error = bondNetworkCancellationPending
	after[index].Operation.Revision++
	after[index].Operation.ObservedAt = time.Now().UTC()
	previous, previousErr := json.Marshal(before[index])
	stopped, stoppedErr := json.Marshal(after[index])
	if previousErr != nil || stoppedErr != nil || len(stopped)-len(previous) > after[index].ReservedGrowthBytes {
		result.Error = "There is not enough room left in the cluster's settings to record this cancel."
		return result, nil
	}
	// Stop-only metadata consumes the admitted parent's reserved growth. Reading
	// an unavailable child must not prevent durably inhibiting further dispatch.
	membership, err := Membership(s)
	if err != nil {
		result.Error = err.Error()
		return result, nil
	}
	err = bondNetworkMasterAt(s, &membership, func() error {
		current, err := readBondNetworkRecords(s)
		if err != nil || !reflect.DeepEqual(current, before) {
			return errors.New("bond network parent changed")
		}
		return saveBondNetworkRecords(s, after)
	})
	if err != nil {
		result.Error = err.Error()
		return result, nil
	}
	result.Status, result.BondNetwork = "needs_attention", &after[index].Operation
	record := after[index]
	if next, settled, err := settleBondNetworkCancellation(s, record, membership); err == nil && (settled || !reflect.DeepEqual(next, record.Operation)) {
		if err := saveBondNetworkTransition(s, record, next); err == nil {
			bondNetworkMu.Lock()
			current, readErr := readBondNetworkRecords(s)
			bondNetworkMu.Unlock()
			if readErr == nil {
				for i := range current {
					if current[i].Operation.OperationID == request.ParentOperationID {
						result.BondNetwork = &current[i].Operation
						break
					}
				}
			}
		}
	}
	return result, nil
}

// CompletedBondNetworkResults replays parent and resume receipts only after the
// current signed parent revision is acknowledged by every ready member.
func CompletedBondNetworkResults(s *Store) ([]protocol.Result, error) {
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return nil, err
	}
	bondNetworkMu.Lock()
	records, err := readBondNetworkRecords(s)
	bondNetworkMu.Unlock()
	if err != nil {
		return nil, err
	}
	var results []protocol.Result
	for _, record := range records {
		if record.Resume == nil && record.Cancel == nil && record.Operation.Status != "succeeded" && record.Operation.Status != "failed" {
			continue
		}
		ready, err := bondNetworkAuthorityReady(s, record.Operation.OperationID, record.Operation.Revision)
		if err != nil || !ready {
			continue
		}
		operation := record.Operation
		operation.HostID = s.State.HostID
		if record.Resume != nil {
			results = append(results, protocol.Result{OperationID: record.Resume.OperationID, Status: "succeeded", BondNetwork: &operation, ObservedAt: time.Now().UTC()})
		}
		if record.Cancel != nil {
			status := "needs_attention"
			if operation.Status == "failed" {
				status = "succeeded"
			}
			results = append(results, protocol.Result{OperationID: record.Cancel.OperationID, Status: status, BondNetwork: &operation, ObservedAt: time.Now().UTC()})
		}
		if operation.Status == "succeeded" || operation.Status == "failed" {
			results = append(results, protocol.Result{OperationID: operation.OperationID, Status: operation.Status, Error: operation.Error, BondNetwork: &operation, ObservedAt: time.Now().UTC()})
		}
	}
	return results, nil
}

func bondNetworkMaster(s *Store, fn func() error) error {
	return bondNetworkMasterAt(s, nil, fn)
}

func bondNetworkMasterAt(s *Store, expected *protocol.ClusterMembership, fn func() error) error {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	peer, err := loadClusterPeer(s)
	if err != nil || peer.Membership.Valid() != nil || peer.Membership.MasterHostID != s.State.HostID || peer.Membership.ClusterID != s.State.ClusterID || bondJoinFrozen(s, peer) || expected != nil && !reflect.DeepEqual(peer.Membership, *expected) || clusterAuthorityWritable(peer) != nil {
		return errors.New("current cluster master authority is unavailable")
	}
	bondNetworkMu.Lock()
	defer bondNetworkMu.Unlock()
	return fn()
}

func bondNetworkProspectiveFits(s *Store, before, after []bondNetworkRecord) (protocol.ClusterMembership, error) {
	var empty protocol.ClusterMembership
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return empty, errors.New("current cluster master authority is unavailable")
	}
	replica, _, err := buildClusterAuthorityReplica(s)
	if err != nil || !reflect.DeepEqual(replica.Membership, membership) {
		return empty, errors.New("bond network authority changed")
	}
	var existing []bondNetworkRecord
	if len(replica.BondNetworkOperations) == 0 {
		existing = []bondNetworkRecord{}
	} else if existing, err = decodeBondNetworkRecords(replica.BondNetworkOperations); err != nil {
		return empty, err
	}
	if !reflect.DeepEqual(existing, before) {
		return empty, errors.New("bond network authority changed")
	}
	replica.BondNetworkOperations, err = json.Marshal(after)
	if err != nil {
		return empty, err
	}
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || !reflect.DeepEqual(peer.Membership, membership) || clusterAuthorityReplicaFitsAddressedBodies(s, replica, peer.CAKeyPEM) != nil {
		return empty, errors.New("bond network authority exceeds peer capacity or changed")
	}
	return membership, nil
}

func bondNetworkAuthorityReady(s *Store, operation string, revision uint64) (bool, error) {
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return false, errors.New("current cluster master authority is unavailable")
	}
	replica, digest, err := buildClusterAuthorityReplica(s)
	if err != nil || !reflect.DeepEqual(replica.Membership, membership) {
		return false, errors.New("bond network authority is unavailable")
	}
	records, err := decodeBondNetworkRecords(replica.BondNetworkOperations)
	if err != nil {
		return false, err
	}
	found := false
	for _, record := range records {
		found = found || record.Operation.OperationID == operation && record.Operation.Revision == revision
	}
	if !found {
		return false, errors.New("bond network parent revision changed")
	}
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || clusterAuthorityReplicaFitsAddressedBodies(s, replica, peer.CAKeyPEM) != nil {
		return false, errors.New("bond network authority exceeds peer capacity")
	}
	authority := ClusterAuthorityReport(s)
	if authority == nil || authority.Generation == 0 || authority.Digest != digest {
		return false, nil
	}
	for _, member := range membership.Members {
		if member.HostID != s.State.HostID && clusterMemberAcknowledges(member) && !clusterReplicaPostAckMatches(s, member.HostID, authority.Generation, digest) {
			return false, nil
		}
	}
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	peer, err = loadClusterPeer(s)
	if err != nil || !reflect.DeepEqual(peer.Membership, membership) || peer.AuthorityGeneration != authority.Generation || peer.AuthorityDigest != digest || clusterAuthorityWritable(peer) != nil {
		return false, errors.New("bond network authority changed")
	}
	bondNetworkMu.Lock()
	defer bondNetworkMu.Unlock()
	current, err := readBondNetworkRecords(s)
	if err != nil {
		return false, err
	}
	currentRaw, err := json.Marshal(current)
	if err != nil || !bytes.Equal(currentRaw, replica.BondNetworkOperations) {
		return false, errors.New("bond network authority changed")
	}
	bondNetworkAcknowledgements[s.dir] = bondNetworkAcknowledgement{MembershipGeneration: membership.Generation, AuthorityGeneration: authority.Generation, AuthorityDigest: digest}
	return true, nil
}

func admitBondNetworkVLAN(s *Store, engine *vmhost.ManagedEngine, record bondNetworkRecord, membership protocol.ClusterMembership, authority protocol.ClusterAuthorityRecord) (func(), error) {
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(s)
	if err != nil || !reflect.DeepEqual(peer.Membership, membership) || peer.Membership.MasterHostID != s.State.HostID || peer.AuthorityGeneration != authority.Generation || peer.AuthorityDigest != authority.Digest || bondJoinFrozen(s, peer) || clusterAuthorityWritable(peer) != nil {
		clusterPeerMu.Unlock()
		return nil, errors.New("bond network master authority changed")
	}
	records, err := readBondNetworkRecords(s)
	matched := false
	for _, current := range records {
		matched = matched || reflect.DeepEqual(current, record)
	}
	if err != nil || !matched || record.Operation.Stage != "network" || record.Operation.Bond == nil {
		clusterPeerMu.Unlock()
		return nil, errors.New("bond network parent changed")
	}
	clusterBondOutcomeMu.Lock()
	bonds, err := engine.AppliedBondsForCluster(s.State.ClusterID)
	state, stateErr := loadClusterBondOutcomes(s)
	if err == nil && stateErr == nil {
		for _, registration := range bonds {
			if registration.Tombstone || !reflect.DeepEqual(registration.Bond, *record.Operation.Bond) {
				continue
			}
			for _, outcome := range state.Outcomes {
				if outcome.BondID == registration.Bond.ID {
					registration.MemberAccess = append(registration.MemberAccess, outcome)
				}
			}
			if status, _ := bondHostSettlementWithMembership(registration, membership); status == "succeeded" {
				return func() { clusterBondOutcomeMu.Unlock(); clusterPeerMu.Unlock() }, nil
			}
		}
	}
	clusterBondOutcomeMu.Unlock()
	clusterPeerMu.Unlock()
	return nil, errors.New("bond network native child no longer has settled bond authority")
}

func ExecuteBondNetworkCreate(ctx context.Context, s *Store, command protocol.Command) (protocol.Result, error) {
	result := protocol.Result{OperationID: command.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	if command.Kind != "bond-network-create" || command.BondNetwork == nil || command.BondNetwork.OperationID != command.OperationID || command.BondNetwork.HostID != s.State.HostID || command.BondNetwork.ClusterID != s.State.ClusterID || command.BondNetwork.Valid() != nil {
		result.Error = "This bond and network request is not valid."
		return result, nil
	}
	request := *command.BondNetwork
	bondNetworkMu.Lock()
	before, err := readBondNetworkRecords(s)
	bondNetworkMu.Unlock()
	if err != nil {
		result.Error = err.Error()
		return result, nil
	}
	operation := protocol.BondNetworkOperation{OperationID: request.OperationID, ClusterID: request.ClusterID, HostID: request.HostID, Revision: 1, Stage: "bond", Status: "needs_attention", ObservedAt: time.Now().UTC()}
	network := request.Network
	network.ID = "network-" + bondNetworkChild(request.OperationID, "network-id")[:32]
	network.OperationID = bondNetworkChild(request.OperationID, "network")
	network.Generation = 1
	operation.NetworkID, operation.Network = network.ID, &network
	after := append([]bondNetworkRecord(nil), before...)
	found := false
	for _, record := range before {
		found = found || record.Operation.OperationID == request.OperationID
	}
	if !found {
		after = append(after, bondNetworkRecord{Request: request, Operation: operation, ReservedGrowthBytes: bondNetworkReservedGrowth})
	}
	membership, err := bondNetworkProspectiveFits(s, before, after)
	if err != nil {
		result.Error = err.Error()
		return result, nil
	}
	err = bondNetworkMasterAt(s, &membership, func() error {
		records, err := readBondNetworkRecords(s)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(records, before) {
			return errors.New("bond network authority changed")
		}
		for _, record := range records {
			if record.Operation.OperationID == request.OperationID {
				if !reflect.DeepEqual(record.Request, request) {
					return errors.New("bond network operation identity changed")
				}
				result.BondNetwork = &record.Operation
				return nil
			}
		}
		records = append(records, bondNetworkRecord{Request: request, Operation: operation, ReservedGrowthBytes: bondNetworkReservedGrowth})
		if err := saveBondNetworkRecords(s, records); err != nil {
			return err
		}
		result.BondNetwork = &operation
		return nil
	})
	if err != nil {
		result.Error = err.Error()
		return result, nil
	}
	result.Status = "needs_attention"
	return result, nil
}

func saveBondNetworkTransition(s *Store, before bondNetworkRecord, next protocol.BondNetworkOperation) error {
	if before.Operation.Revision == ^uint64(0) {
		return errors.New("bond network parent revision exhausted")
	}
	bondNetworkMu.Lock()
	current, err := readBondNetworkRecords(s)
	bondNetworkMu.Unlock()
	if err != nil {
		return err
	}
	after := append([]bondNetworkRecord(nil), current...)
	found := false
	for i := range after {
		if after[i].Operation.OperationID != before.Operation.OperationID {
			continue
		}
		if !reflect.DeepEqual(after[i], before) {
			return errors.New("bond network parent changed")
		}
		next.Revision, next.ObservedAt = before.Operation.Revision+1, time.Now().UTC()
		after[i].Operation, found = next, true
	}
	if !found {
		return errors.New("bond network parent is unavailable")
	}
	membership, err := bondNetworkProspectiveFits(s, current, after)
	if err != nil {
		return err
	}
	return bondNetworkMasterAt(s, &membership, func() error {
		records, err := readBondNetworkRecords(s)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(records, current) {
			return errors.New("bond network authority changed")
		}
		for i := range records {
			if records[i].Operation.OperationID != before.Operation.OperationID {
				continue
			}
			if !reflect.DeepEqual(records[i], before) {
				return errors.New("bond network parent changed")
			}
			records[i].Operation = next
			return saveBondNetworkRecords(s, records)
		}
		return errors.New("bond network parent is unavailable")
	})
}

// ReconcileBondNetworks advances durable parents without Controller participation.
func ReconcileBondNetworks(ctx context.Context, s *Store) error {
	if !bondNetworkWorkMu.TryLock() {
		return nil
	}
	defer bondNetworkWorkMu.Unlock()
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return err
	}
	bondNetworkMu.Lock()
	records, err := readBondNetworkRecords(s)
	bondNetworkMu.Unlock()
	if err != nil {
		return err
	}
	var errs []error
	for _, record := range records {
		if record.Operation.Status == "succeeded" || record.Operation.Status == "failed" {
			if record.Cancel != nil {
				// Reestablish derived ACK evidence after a restart or later write.
				_, _ = bondNetworkAuthorityReady(s, record.Operation.OperationID, record.Operation.Revision)
			}
			continue
		}
		if record.Operation.Stage == "waiting-for-transport-address" && record.Cancel == nil {
			continue
		}
		authority := ClusterAuthorityReport(s)
		ready, readyErr := bondNetworkAuthorityReady(s, record.Operation.OperationID, record.Operation.Revision)
		if readyErr != nil {
			errs = append(errs, readyErr)
			continue
		}
		if !ready {
			continue
		}
		after := ClusterAuthorityReport(s)
		if authority == nil || after == nil || authority.Generation != after.Generation || authority.Digest != after.Digest {
			continue
		}
		if record.Cancel != nil {
			next, settled, err := settleBondNetworkCancellation(s, record, membership)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if settled || !reflect.DeepEqual(next, record.Operation) {
				if err := saveBondNetworkTransition(s, record, next); err != nil {
					errs = append(errs, err)
				}
			}
			continue
		}
		switch record.Operation.Stage {
		case "bond":
			request := protocol.BondRequest{OperationID: bondNetworkChild(record.Operation.OperationID, "bond"), HostID: s.State.HostID, Action: "create", Bond: record.Request.Bond}
			normalized, normErr := normalizeBondCreate(request, membership)
			if normErr != nil {
				errs = append(errs, normErr)
				continue
			}
			var result protocol.Result
			inventory, inventoryErr := ClusterBondInventory(s)
			if inventoryErr != nil {
				errs = append(errs, inventoryErr)
				continue
			}
			for _, registration := range inventory {
				if registration.OperationID == request.OperationID && reflect.DeepEqual(registration.Bond, normalized.Bond) {
					copy := registration
					result = protocol.Result{OperationID: request.OperationID, Status: registration.Status, Error: registration.Error, Bond: &copy}
					break
				}
			}
			if result.Bond == nil {
				result, err = ExecuteBondCreate(ctx, s, protocol.Command{OperationID: request.OperationID, Kind: "bond-create", Bond: &request})
				if err != nil {
					errs = append(errs, err)
					continue
				}
			}
			next := record.Operation
			if result.Bond != nil {
				bond := result.Bond.Bond
				next.Bond, next.BondID = &bond, bond.ID
			}
			if result.Status == "failed" && result.Bond == nil && !definiteChildFailure(s, request.OperationID) {
				errs = append(errs, fmt.Errorf("bond child %s refused before a durable record: %s", request.OperationID, result.Error))
				continue
			}
			if result.Status == "failed" {
				next.Stage, next.Status, next.Error = "failed", "failed", resultError(result.Error)
			} else if result.Status == "succeeded" && result.Bond != nil {
				if next.Network == nil {
					errs = append(errs, errors.New("bond network draft is unavailable"))
					continue
				}
				network := *next.Network
				if network.Kind == "private" {
					next.Stage = "waiting-for-transport-address"
				} else {
					for _, binding := range next.Bond.Bindings {
						if binding.HostID == s.State.HostID {
							network.Uplink = binding.Device
						}
					}
					if network.Uplink == "" {
						errs = append(errs, errors.New("current master has no bond uplink"))
						continue
					}
					network.Source = protocol.GuestBridge(network.Uplink, network.VLAN)
					next.Stage = "network"
				}
				next.Network = &network
				next.Error = ""
			} else if next.Bond == nil || reflect.DeepEqual(next.Bond, record.Operation.Bond) {
				continue
			}
			if err := saveBondNetworkTransition(s, record, next); err != nil {
				errs = append(errs, err)
			}
		case "network":
			if record.Operation.Network == nil {
				errs = append(errs, errors.New("bond network draft is unavailable"))
				continue
			}
			network := *record.Operation.Network
			if network.Kind == "vlan" {
				device := ""
				for _, binding := range record.Operation.Bond.Bindings {
					if binding.HostID == s.State.HostID {
						device = binding.Device
						break
					}
				}
				if device == "" {
					errs = append(errs, errors.New("current master has no bond uplink"))
					continue
				}
				if network.Uplink != device {
					network.Uplink, network.Source, network.HostID = device, protocol.GuestBridge(device, network.VLAN), s.State.HostID
					next := record.Operation
					next.Network = &network
					if err := saveBondNetworkTransition(s, record, next); err != nil {
						errs = append(errs, err)
					}
					continue
				}
			}
			network.HostID = s.State.HostID
			engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
			applied, executeErr := engine.AppliedNetworks()
			if executeErr != nil {
				errs = append(errs, executeErr)
				continue
			}
			result := protocol.Result{}
			for _, candidate := range applied {
				if candidate.ID != network.ID || candidate.Tombstone {
					continue
				}
				network, executeErr = bondNetworkAppliedChild(s, record, candidate)
				if executeErr == nil {
					result.Status = "succeeded"
				}
				break
			}
			if executeErr != nil {
				errs = append(errs, executeErr)
				continue
			}
			if result.Status == "" {
				var retarget *protocol.PrivateVNIReservation
				if network.Kind == "private" {
					reservations, readErr := loadPrivateVNIs(s)
					if readErr != nil {
						errs = append(errs, readErr)
						continue
					}
					for i := range reservations {
						reservation := &reservations[i]
						if reservation.OperationID == network.OperationID && reservation.NetworkID == network.ID && reservation.Request != nil && reservation.Request.Network != nil && reservation.Request.Network.HostID != s.State.HostID {
							raw := *reservation.Request.Network
							raw.HostID = s.State.HostID
							if reservation.Request.Kind != "network-register" || reservation.Request.OperationID != network.OperationID || !reflect.DeepEqual(raw, network) {
								executeErr = errors.New("retained private network request conflicts with parent")
								break
							}
							retarget = reservation
						}
					}
					if executeErr != nil {
						errs = append(errs, executeErr)
						continue
					}
				}
				command := protocol.Command{OperationID: network.OperationID, Kind: "network-register", Network: &network}
				if network.Kind == "vlan" {
					result, executeErr = executeBondNetworkVLAN(ctx, engine, command, func() (func(), error) { return admitBondNetworkVLAN(s, engine, record, membership, *authority) })
				} else if retarget != nil {
					result, executeErr = executeBondNetworkPrivateRetarget(ctx, s, engine, *retarget)
				} else {
					result, executeErr = runManagedCommand(ctx, engine, s, command)
				}
				if executeErr != nil {
					errs = append(errs, executeErr)
					continue
				}
			}
			next := record.Operation
			if result.Status == "failed" && !definiteChildFailure(s, network.OperationID) {
				errs = append(errs, fmt.Errorf("network child %s refused before a durable record: %s", network.ID, result.Error))
				continue
			}
			if result.Status == "failed" {
				next.Stage, next.Status, next.Error = "failed", "failed", resultError(result.Error)
			} else if result.Status == "succeeded" {
				applied, appliedErr := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedNetworks()
				if appliedErr != nil {
					errs = append(errs, appliedErr)
					continue
				}
				found := false
				for _, candidate := range applied {
					if candidate.ID != network.ID || candidate.Tombstone {
						continue
					}
					network, appliedErr = bondNetworkAppliedChild(s, record, candidate)
					found = appliedErr == nil
					break
				}
				if !found {
					errs = append(errs, errors.New("network child has no durable applied record"))
					continue
				}
				if network.Kind == "private" {
					verified := network.Private != nil && network.Private.VNI != 0
					if verified {
						for _, binding := range network.Private.Bindings {
							if _, err := privateNetworkAccess(s, network.ID, binding.HostID); err != nil {
								verified = false
								break
							}
						}
					}
					if !verified {
						continue
					}
				}
				next.Network, next.Stage, next.Status, next.Error = &network, "completed", "succeeded", ""
			} else {
				continue
			}
			if err := saveBondNetworkTransition(s, record, next); err != nil {
				errs = append(errs, err)
			}
		default:
			errs = append(errs, errors.New("unknown bond network parent stage"))
		}
	}
	return errors.Join(errs...)
}

// definiteChildFailure reports whether the child's own journal records a failed
// result. A refusal without one came from the admission guard (which runs before
// journal replay) or an unreachable peer, even if a pending journal exists, and
// may succeed on a later pass, so it must not fail the parent.
func definiteChildFailure(s *Store, operationID string) bool {
	data, err := os.ReadFile(filepath.Join(s.dir, vmhost.JournalDir, operationID+".json"))
	if err != nil {
		return false
	}
	var journal struct {
		Result struct {
			Status string `json:"status"`
		} `json:"result"`
	}
	return json.Unmarshal(data, &journal) == nil && journal.Result.Status == "failed"
}
