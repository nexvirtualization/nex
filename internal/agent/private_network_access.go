// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// Existing VM starts and unchanged-claim edits require the current local path.
// Ownership and storage admission still run separately before native execution.
func privateNetworkLocalVMContext(ctx context.Context, s *Store, spec protocol.VMCreateSpec, update bool) (context.Context, error) {
	if len(spec.NICs) == 0 {
		return ctx, nil
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	current, err := engine.VMDefinition(spec.ID)
	matches := reflect.DeepEqual(current, spec)
	if update {
		matches = protocol.VMNICClaimsEqual(current, spec)
	}
	if err != nil || spec.HostID != s.State.HostID || spec.ClusterID != s.State.ClusterID || !matches {
		return ctx, errors.New("VM definition no longer matches its local owner")
	}
	networks, err := engine.AppliedNetworks()
	if err != nil {
		return ctx, err
	}
	membership, err := Membership(s)
	if err != nil {
		return ctx, err
	}
	admit := func() (vmhost.PrivateNetworkAuthoritySnapshot, func(), error) {
		snapshot, release, err := currentPrivateBondAdmission(s, s.State.HostID)()
		if err != nil {
			return snapshot, nil, err
		}
		// The peer lock held by admission pins membership while checking mutations.
		peer, err := loadClusterPeer(s)
		if err != nil || peer.Membership.Generation != membership.Generation || peer.Membership.MasterHostID != membership.MasterHostID {
			release()
			return snapshot, nil, errors.New("private network authority changed before local operation")
		}
		clusterStorageMu.Lock()
		storage, err := loadClusterStorage(s)
		blocked := err != nil
		for _, nic := range spec.NICs {
			blocked = blocked || storage.Mutations[clusterResourceMutationKey("network", nic.NetworkID)] != ""
		}
		clusterStorageMu.Unlock()
		if blocked {
			release()
			return snapshot, nil, errors.New("VM network has an unresolved mutation")
		}
		return snapshot, release, nil
	}
	for _, nic := range spec.NICs {
		found := false
		for _, network := range networks {
			if network.ID != nic.NetworkID || network.Tombstone {
				continue
			}
			found = true
			if network.Kind == "private" {
				if _, err := engine.VerifyPrivateNetworkCurrent(ctx, network.ID, s.State.HostID, admit); err != nil {
					return ctx, errors.New("private network local transport or policy is unavailable")
				}
			}
			break
		}
		if !found {
			return ctx, errors.New("VM network is not registered on this host")
		}
	}
	ctx = vmhost.WithPrivateNetworkLocalVM(ctx, spec, networks, membership.Generation)
	return vmhost.WithPrivateNetworkBondGuard(ctx, engine, admit), nil
}

func privateNetworkAccess(s *Store, networkID, hostID string) (protocol.ClusterNetworkAccess, error) {
	var zero protocol.ClusterNetworkAccess
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return zero, errors.New("private network authority unavailable")
	}
	member, ok := clusterMemberByID(membership, hostID)
	if !ok || member.Status != "ready" {
		return zero, errors.New("private network host unavailable")
	}
	clusterStorageMu.Lock()
	storage, err := loadClusterStorage(s)
	blocked := err != nil || storage.Mutations[clusterResourceMutationKey("network", networkID)] != ""
	clusterStorageMu.Unlock()
	if blocked {
		return zero, errors.New("private network has an unresolved mutation")
	}
	networks, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedNetworks()
	if err != nil {
		return zero, err
	}
	for _, network := range networks {
		if network.ID != networkID || network.Kind != "private" || network.Tombstone || network.Private == nil {
			continue
		}
		clusterNetworkMu.Lock()
		access := clusterNetworkAccessFor(s)[networkID][hostID]
		clusterNetworkMu.Unlock()
		network.HostID = hostID
		if access.MembershipGeneration != membership.Generation || vmhost.CheckPrivateNetworkProof(network, access) != nil {
			return zero, errors.New("private network path verification is stale or incomplete")
		}
		return access, nil
	}
	return zero, errors.New("private network is not registered")
}

// privateNetworkExecutionContext retrieves master-authorized evidence before entering
// native VM execution, then verifies this host's current topology and policy locally.
func privateNetworkExecutionContext(ctx context.Context, s *Store, spec protocol.VMCreateSpec) (context.Context, error) {
	if len(spec.NICs) == 0 {
		return ctx, nil
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	networks, err := engine.AppliedNetworks()
	if err != nil {
		return ctx, err
	}
	hasPrivate := false
	for _, nic := range spec.NICs {
		found := false
		for _, network := range networks {
			if network.ID != nic.NetworkID || network.Tombstone {
				continue
			}
			found = true
			hasPrivate = hasPrivate || network.Kind == "private"
			break
		}
		if !found {
			return ctx, errors.New("VM network is not registered on this host")
		}
	}
	if !hasPrivate {
		return ctx, nil
	}
	membership, err := Membership(s)
	if err != nil {
		return ctx, errors.New("private network membership is unavailable")
	}
	var proofs []protocol.ClusterNetworkAccess
	seen := map[string]bool{}
	for _, nic := range spec.NICs {
		if seen[nic.NetworkID] {
			continue
		}
		seen[nic.NetworkID] = true
		for _, network := range networks {
			if network.ID != nic.NetworkID || network.Kind != "private" || network.Tombstone {
				continue
			}
			var access protocol.ClusterNetworkAccess
			if membership.MasterHostID == s.State.HostID {
				access, err = privateNetworkAccess(s, network.ID, s.State.HostID)
			} else {
				access, err = fetchPrivateNetworkAccess(ctx, s, network.ID)
			}
			if err != nil || access.MembershipGeneration != membership.Generation || vmhost.CheckPrivateNetworkProof(network, access) != nil {
				return ctx, errors.New("private network access is unavailable or stale")
			}
			if _, err := engine.VerifyPrivateNetworkCurrent(ctx, network.ID, s.State.HostID, currentPrivateBondAdmission(s, s.State.HostID)); err != nil {
				return ctx, errors.New("private network local policy or topology is unavailable")
			}
			current, err := Membership(s)
			if err != nil || current.Generation != membership.Generation || current.MasterHostID != membership.MasterHostID {
				return ctx, errors.New("private network authority changed during admission")
			}
			if err := vmhost.CheckPrivateNetworkProof(network, access); err != nil {
				return ctx, err
			}
			proofs = append(proofs, access)
		}
	}
	ctx = vmhost.WithPrivateNetworkProof(ctx, proofs)
	return vmhost.WithPrivateNetworkBondGuard(ctx, engine, currentPrivateBondAdmission(s, s.State.HostID)), nil
}

func fetchPrivateNetworkAccess(ctx context.Context, s *Store, id string) (protocol.ClusterNetworkAccess, error) {
	var access protocol.ClusterNetworkAccess
	master, err := ClusterMasterURL(s)
	if err != nil {
		return access, err
	}
	client, err := ClusterPeerClient(s, master)
	if err != nil {
		return access, err
	}
	defer client.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(master, "/")+clusterNetworkPath+id+"/private-access", nil)
	if err != nil {
		return access, err
	}
	started := time.Now()
	response, err := client.Do(request)
	if err != nil {
		return access, errors.New("private network authority is unavailable")
	}
	defer response.Body.Close()
	decoder := json.NewDecoder(io.LimitReader(response.Body, 1<<16))
	if response.StatusCode != http.StatusOK || decoder.Decode(&access) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return access, errors.New("private network authority refused access")
	}
	if err := localizePrivateNetworkAccess(&access, response.Header.Get("Date"), started); err != nil {
		return protocol.ClusterNetworkAccess{}, err
	}
	return access, nil
}

// HTTP Date and the grant share the master's clock; anchor remaining validity to
// request start so response latency and second-resolution rounding cannot extend it.
func localizePrivateNetworkAccess(access *protocol.ClusterNetworkAccess, date string, started time.Time) error {
	remote, err := http.ParseTime(date)
	remote = remote.Add(time.Second)
	if err != nil || access.ExpiresAt == nil || !access.ExpiresAt.After(remote) {
		return errors.New("private network authority clock or expiry is unavailable")
	}
	oldest := access.ExpiresAt.Add(-privateObservationLifetime)
	valid := func(observed time.Time) bool {
		return !observed.IsZero() && !observed.Before(oldest) && !observed.After(remote) && observed.Before(*access.ExpiresAt)
	}
	if !valid(access.ObservedAt) {
		return errors.New("private network authority observation is stale or invalid")
	}
	for _, peer := range access.Peers {
		if !valid(peer.ObservedAt) {
			return errors.New("private network peer observation is stale or invalid")
		}
	}
	expires := started.Add(access.ExpiresAt.Sub(remote))
	access.ObservedAt = started.Add(access.ObservedAt.Sub(remote))
	access.ExpiresAt = &expires
	for i := range access.Peers {
		access.Peers[i].ObservedAt = started.Add(access.Peers[i].ObservedAt.Sub(remote))
	}
	return nil
}
