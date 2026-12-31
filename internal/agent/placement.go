// SPDX-License-Identifier: AGPL-3.0-only
package agent

// Placement is a small, read-only master-to-member peer check. The master never
// trusts Controller inventory for a definition placement.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

const clusterPlacementPath = "/api/v1/cluster/placement"
const clusterPlacementLimit = 128 << 10

type clusterPlacementRequest struct {
	MACClaims   *clusterMACClaims `json:"mac_claims,omitempty"`
	Generation  uint64            `json:"generation"`
	OperationID string            `json:"operation_id"`
	Command     protocol.Command  `json:"command"`
}
type clusterPlacementReply struct {
	MACClaims   *clusterMACClaims              `json:"mac_claims,omitempty"`
	Networks    []protocol.NetworkRegistration `json:"networks,omitempty"`
	Generation  uint64                         `json:"generation"`
	OperationID string                         `json:"operation_id"`
	VMID        string                         `json:"vm_id"`
	VM          protocol.VMCreateSpec          `json:"vm"`
	Storage     []protocol.StorageRegistration `json:"storage"`
	Accepted    bool                           `json:"accepted"`
	Replay      bool                           `json:"replay,omitempty"`
	Error       string                         `json:"error,omitempty"`
}

// placementCommandError identifies the invalid field for both local and peer preflights.
func placementCommandError(cmd protocol.Command) error {
	if cmd.Kind != "vm-create" && cmd.Kind != "vm-update" {
		return errors.New("placement preflight needs a vm-create or vm-update command, not " + cmd.Kind)
	}
	if cmd.VM == nil {
		return errors.New("placement preflight needs a VM payload")
	}
	return vmhost.ValidateManagedCommand(cmd)
}

// localClusterVMPlacement is this host's native placement preflight of cmd. Tests replace it.
var localClusterVMPlacement = func(ctx context.Context, s *Store, generation uint64, operationID string, cmd protocol.Command) (clusterPlacementReply, error) {
	membership, err := Membership(s)
	if err != nil || membership.Generation != generation {
		return clusterPlacementReply{}, errors.New("VM placement preflight is invalid")
	}
	if invalid := placementCommandError(cmd); invalid != nil {
		return clusterPlacementReply{}, fmt.Errorf("VM placement preflight is invalid: %w", invalid)
	}
	if cmd.OperationID != operationID || cmd.VM.HostID != s.State.HostID || cmd.VM.ClusterID != s.State.ClusterID {
		return clusterPlacementReply{}, errors.New("VM placement preflight is invalid")
	}
	// Check the master's record or the member's verified replica before native work.
	// The master checks again, but a drained member should skip the work entirely.
	if err = clusterHostInMaintenance(s, s.State.HostID); err != nil {
		return clusterPlacementReply{}, err
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	journaled, replay := engine.JournaledCommand(cmd.OperationID)
	if engine.VMNormalizationPending(cmd.OperationID) {
		replay = false
	}
	if replay && !reflect.DeepEqual(journaled, cmd) {
		return clusterPlacementReply{}, errors.New("VM placement operation ID has different input")
	}
	if !replay {
		ctx, err = clusterVMCommandExecutionContext(ctx, s, cmd)
		if err != nil {
			return clusterPlacementReply{}, err
		}
	}
	storage, err := engine.CheckVMPlacement(ctx, cmd)
	if err != nil {
		return clusterPlacementReply{}, namedUnregisteredStorage(s, membership, err)
	}
	current, err := Membership(s)
	if err != nil || current.Generation != membership.Generation {
		return clusterPlacementReply{}, errors.New("cluster membership changed during VM placement preflight")
	}
	networks, err := engine.AppliedNetworks()
	if err != nil {
		return clusterPlacementReply{}, err
	}
	// Shared networks come from the master's authority; only referenced host-local
	// registrations are needed for its native MAC observation.
	networks = slices.DeleteFunc(networks, func(network protocol.NetworkRegistration) bool {
		return network.Tombstone || (network.Kind != "bridge" && network.Kind != "network") || !slices.ContainsFunc(cmd.VM.NICs, func(nic protocol.VMNIC) bool { return nic.NetworkID == network.ID })
	})
	return clusterPlacementReply{Generation: generation, OperationID: operationID, VMID: cmd.VM.ID, VM: *cmd.VM, Storage: storage, Networks: networks, Accepted: true, Replay: replay}, nil
}

// namedUnregisteredStorage words a refusal for cluster storage this host has not applied yet, by
// its name in the cluster's registrations as this member holds them, as the master words it.
func namedUnregisteredStorage(s *Store, membership protocol.ClusterMembership, err error) error {
	var missing vmhost.UnregisteredStorage
	if !errors.As(err, &missing) {
		return err
	}
	if replica := verifiedClusterReplica(s, membership); replica != nil {
		for _, registration := range replica.Replica.Storage {
			if registration.ID == missing.ID && protocol.IsClusterSharedStorage(registration) {
				return storageNotReadyEverywhere(registration.Name)
			}
		}
	}
	return err
}

// storageNotReadyEverywhere refuses a VM on cluster storage some host has not applied yet.
func storageNotReadyEverywhere(name string) error {
	return fmt.Errorf("Storage %s takes VMs once every host can use it; try again shortly, or check its access on each host", name)
}

// refusePlacement answers in the one shape the master can decode, so every refusal this
// handler makes reaches the operator as a reason rather than as the master's fallback
// "selected VM host refused placement observation".
func refusePlacement(w http.ResponseWriter, status int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(clusterPlacementReply{Error: placementError(err)})
}

// ClusterPlacementHandler accepts only the current master and returns a fresh,
// bounded native observation tied to the exact command and membership generation.
func ClusterPlacementHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := AuthenticateClusterMaster(s, r); err != nil {
			refusePlacement(w, http.StatusUnauthorized, errors.New("placement peer rejected"))
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			refusePlacement(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
			return
		}
		var request clusterPlacementRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, clusterPlacementLimit))
		if decoder.Decode(&request) != nil || decoder.Decode(new(any)) != io.EOF {
			refusePlacement(w, http.StatusBadRequest, errors.New("invalid placement preflight request body"))
			return
		}
		if request.MACClaims != nil {
			serveClusterMACClaims(w, r, s, request)
			return
		}
		// Answer in the same JSON shape as every other refusal. A plain-text body here left
		// the master unable to decode a reason, so a member's validation refusal reached the
		// operator as "selected VM host refused placement observation".
		if invalid := placementCommandError(request.Command); invalid != nil {
			refusePlacement(w, http.StatusBadRequest, fmt.Errorf("invalid placement preflight: %w", invalid))
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		reply, err := localClusterVMPlacement(ctx, s, request.Generation, request.OperationID, request.Command)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(clusterPlacementReply{Error: placementError(err)})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reply)
	})
}

// placementErrorLimit is the longest refusal reason a cluster master accepts back from a member.
const placementErrorLimit = 240

// placementError is err as one bounded line, as a peer reply carries it.
func placementError(err error) string {
	message := strings.Join(strings.Fields(strings.ReplaceAll(err.Error(), "\x00", " ")), " ")
	if len(message) > placementErrorLimit {
		message = strings.ToValidUTF8(message[:placementErrorLimit], "")
	}
	return message
}

// peerRefusal is the reason in another host's reply. A reason is one line: other text is not shown.
func peerRefusal(reply string) string {
	reply = strings.TrimSpace(reply)
	if strings.ContainsAny(reply, "\r\n\x00") {
		return "selected host placement check failed"
	}
	return placementError(errors.New(reply))
}

func clusterVMPlacement(ctx context.Context, s *Store, membership protocol.ClusterMembership, member protocol.ClusterMember, cmd protocol.Command) (clusterPlacementReply, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	// Every new placement and every definition transition passes here on the master, for a
	// member and for the master's own guests alike, so this is the one refusal that covers
	// them all. It is decided from the master's own membership, never from a mirror.
	if err := clusterMaintenanceRefusal(membership, member.HostID); err != nil {
		return clusterPlacementReply{}, err
	}
	if member.HostID == s.State.HostID {
		return localClusterVMPlacement(ctx, s, membership.Generation, cmd.OperationID, cmd)
	}
	if member.Status != "ready" || member.Generation != membership.Generation || member.PeerOrigin == "" {
		return clusterPlacementReply{}, errors.New("selected VM host is not a ready current member")
	}
	client, err := ClusterMemberPeerClient(s, member.PeerOrigin, member.HostID)
	if err != nil {
		return clusterPlacementReply{}, err
	}
	defer client.CloseIdleConnections()
	body, err := json.Marshal(clusterPlacementRequest{Generation: membership.Generation, OperationID: cmd.OperationID, Command: cmd})
	if err != nil {
		return clusterPlacementReply{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(member.PeerOrigin, "/")+clusterPlacementPath, bytes.NewReader(body))
	if err != nil {
		return clusterPlacementReply{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := client.Do(req)
	if err != nil {
		return clusterPlacementReply{}, errors.New("selected VM host placement observation is unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		var refused clusterPlacementReply
		if json.NewDecoder(io.LimitReader(response.Body, clusterPlacementLimit+1)).Decode(&refused) == nil && refused.Error != "" {
			return clusterPlacementReply{}, errors.New("selected VM host: " + peerRefusal(refused.Error))
		}
		return clusterPlacementReply{}, errors.New("selected VM host refused placement observation")
	}
	var reply clusterPlacementReply
	if json.NewDecoder(io.LimitReader(response.Body, clusterPlacementLimit+1)).Decode(&reply) != nil || !reply.Accepted || reply.Generation != membership.Generation || reply.OperationID != cmd.OperationID || cmd.VM == nil || reply.VMID != cmd.VM.ID || !reflect.DeepEqual(reply.VM, *cmd.VM) {
		return clusterPlacementReply{}, errors.New("selected VM host did not acknowledge exact placement observation")
	}
	return reply, nil
}

// clusterVMPlacementStorageMatches checks the target's shared storage observation against the
// cluster's registrations as this host holds them: the master's own, or a member's verified replica
// when the member places a restore on itself.
func clusterVMPlacementStorageMatches(ctx context.Context, s *Store, reply clusterPlacementReply, vm protocol.VMCreateSpec) error {
	membership, err := Membership(s)
	if err != nil {
		return err
	}
	var storage []protocol.StorageRegistration
	if membership.MasterHostID == s.State.HostID {
		var checks []protocol.Check
		storage, checks = vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
		if !managedVMChecksReady(checks) {
			return vmhost.PlacementUnobserved{Err: errors.New("master storage observation is unavailable")}
		}
	} else if replica := verifiedClusterReplica(s, membership); replica != nil {
		storage = replica.Replica.Storage
	} else {
		return vmhost.PlacementUnobserved{Err: errors.New("this host has no current copy of the cluster's storage registrations")}
	}
	master := map[string]protocol.StorageRegistration{}
	for _, registration := range storage {
		if protocol.IsClusterSharedStorage(registration) {
			master[registration.ID] = registration
		}
	}
	target := map[string]protocol.StorageRegistration{}
	for _, storage := range reply.Storage {
		if storage.ID == "" || target[storage.ID].ID != "" {
			return errors.New("selected VM host returned ambiguous storage observation")
		}
		if protocol.IsClusterSharedStorage(storage) {
			expected, ok := master[storage.ID]
			if !ok || storage.Generation != expected.Generation || storage.Tombstone || (storage.Status != "" && storage.Status != "succeeded") || !vmhost.StorageIdentityMatchesExpected(expected.Identity, storage.Identity) {
				return errors.New("selected VM host returned an unregistered shared storage observation")
			}
		}
		target[storage.ID] = storage
	}
	for _, disk := range vm.Disks {
		expected, shared := master[disk.StorageID]
		if !shared {
			continue
		}
		observed, ok := target[disk.StorageID]
		if !ok || !vmhost.StorageIdentityMatchesExpected(expected.Identity, observed.Identity) {
			return errors.New("selected VM host shared storage observation does not match master registration")
		}
	}
	return nil
}
