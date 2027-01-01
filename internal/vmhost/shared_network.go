// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// sharedRemovalID identifies a replicated removal even on a host that never pulled
// the registration. A removed network ID cannot be reused.
func sharedRemovalID(cluster, id string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte("removed-shared-network\x00"+cluster+"\x00"+id)))
}

// AdoptAbsentSharedNetworkRemoval records the signed deletion even when the candidate
// never pulled the registration or removed its copy during an earlier eject.
func (e *ManagedEngine) AdoptAbsentSharedNetworkRemoval(ctx context.Context, v protocol.ResourceLifecycleRequest, membership uint64) error {
	if membership == 0 {
		return errors.New("a shared network removal requires the current membership")
	}
	return e.recordAbsentNetworkRemoval(ctx, protocol.Command{
		OperationID: sharedRemovalID(v.ClusterID, v.ResourceID), Kind: "network-remove", ResourceLifecycle: &v,
	}, membership)
}

// ReplicaNetworks includes the shared networks this cluster removed. An ordinary
// network pull can infer removal from absence, but a promotion's last signed replica
// can predate a new registration that a member has already pulled.
func (e *ManagedEngine) ReplicaNetworks(cluster string) ([]protocol.NetworkRegistration, error) {
	js, bad := e.readableShared()
	if len(bad) != 0 {
		return nil, ErrManagedJournalIncomplete
	}
	shared := map[string]bool{}
	removed := map[string]bool{}
	for _, j := range js {
		if j.Result.Status != "succeeded" {
			continue
		}
		if n := j.Command.Network; n != nil && n.Kind == "shared" && n.ClusterID == cluster {
			shared[n.ID] = true
		}
		// An eject removes only this member's copy. A later join can reapply it.
		if v := j.Command.ResourceLifecycle; v != nil && j.Command.Kind == "network-remove" && v.ClusterID == cluster && j.EjectCleanup == nil {
			removed[v.ResourceID] = true
			if j.Command.OperationID == sharedRemovalID(cluster, v.ResourceID) {
				shared[v.ResourceID] = true
			}
		}
	}
	out := []protocol.NetworkRegistration{}
	for _, n := range appliedNetworkProjectionShared(js) {
		if n.Tombstone && n.ClusterID == cluster && shared[n.ID] && removed[n.ID] {
			n.Kind = "shared"
		}
		if protocol.IsClusterSharedNetwork(n) {
			n.MemberAccess = nil
			out = append(out, n)
		}
	}
	return out, nil
}

// CheckSharedBridge says why a shared network cannot use the bridge called name on this host now,
// nil when it can. It only looks: Nex never changes a shared network's bridge.
func CheckSharedBridge(name string) error {
	if !exists(sysNet + name) {
		return errors.New(name + " isn't on this host.")
	}
	if !exists(sysNet + name + "/bridge") {
		return errors.New(name + " isn't a bridge. Tick a bridge on this host.")
	}
	ports, err := bridgePorts(name)
	if err != nil {
		return err
	}
	if reason := protocol.ReservedBridge(name, ports); reason != "" {
		return errors.New(name + " " + reason + ". Tick another bridge.")
	}
	if !slices.ContainsFunc(ports, networkCardPort) {
		return errors.New(name + " has no network card in it. Add one or tick another bridge.")
	}
	return nil
}

// CheckSharedBridgeUp checks placement readiness even when there is no peer to probe.
// The bridge can be down while its ports still have carrier.
func CheckSharedBridgeUp(name string) error {
	if err := CheckSharedBridge(name); err != nil {
		return err
	}
	flags, err := strconv.ParseUint(netAttr(name, "flags"), 0, 32)
	if err != nil {
		return errors.New("Cannot check whether " + name + " is up.")
	}
	if flags&1 == 0 {
		return errors.New(name + " is down. Bring it up on this host.")
	}
	return nil
}

// CheckSharedBridgeLink says that nothing outside this host can be reached through a bridge,
// because no network card, bond or VLAN in it has a link.
func CheckSharedBridgeLink(name string) error {
	ports, err := bridgePorts(name)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(ports, func(port string) bool { return networkCardPort(port) && netAttr(port, "carrier") == "1" }) {
		return errors.New(name + " has no link. Check its cable and switch port.")
	}
	return nil
}

func bridgePorts(name string) ([]string, error) {
	entries, err := os.ReadDir(sysNet + name + "/brif")
	ports := make([]string, len(entries))
	for i, entry := range entries {
		ports[i] = entry.Name()
	}
	return ports, err
}

// networkCardPort tells a network card, bond or VLAN in a bridge from a VM's or container's port.
func networkCardPort(port string) bool {
	return exists(sysNet+port+"/device") || exists(sysNet+port+"/bonding") || exists(procVLAN+port)
}

type masterNetworkKey struct{}

// WithMasterNetwork marks a shared network copied from the master or pruned at eject.
// Neither assigns new bridges on the master. Keep the record even if a local bridge
// is missing or eject removed the last included host.
func WithMasterNetwork(ctx context.Context) context.Context {
	return context.WithValue(ctx, masterNetworkKey{}, true)
}

// checkSharedNetwork refuses a shared network's bridges: one another shared network uses on the
// same host now, or one this host cannot use.
func checkSharedNetwork(ctx context.Context, js []managedJournal, n protocol.NetworkRegistration) error {
	if ctx.Value(masterNetworkKey{}) != nil {
		return nil
	}
	if err := sharedNetworkConflict(js, n); err != nil || n.Source == "" {
		return err
	}
	return CheckSharedBridge(n.Source)
}

// sharedNetworkConflict compares n with the networks as they are after every edit, not as they were
// registered. A host's own bridge network may share the bridge; a cluster VLAN may not.
func sharedNetworkConflict(js []managedJournal, n protocol.NetworkRegistration) error {
	for _, old := range networkProjection(js) {
		if old.ID == n.ID {
			continue
		}
		if old.Kind == "shared" && n.Kind == "shared" {
			for _, row := range n.Bridges {
				if protocol.LocalBridge(old, row.HostID) == row.Bridge {
					return errors.New(row.Bridge + " is already used by shared network " + old.Name + " on the same host. Tick another bridge.")
				}
			}
			continue
		}
		if (old.Kind == "shared" && n.Kind == "vlan" || old.Kind == "vlan" && n.Kind == "shared") && old.Source == n.Source {
			return errors.New("network " + n.Source + " is already registered on this host as " + old.Name)
		}
	}
	return nil
}

// sharedBridgeInUse refuses to change or drop this host's bridge while a VM here uses the network.
func sharedBridgeInUse(js []*managedJournal, current protocol.NetworkRegistration, bridges []protocol.HostBridge) error {
	current.Bridges = bridges
	if current.Source == "" || protocol.LocalBridge(current, current.HostID) == current.Source {
		return nil
	}
	deps := networkDependenciesShared(js, current.ID)
	if len(deps) == 0 {
		return nil
	}
	definitions := currentDefinitionsShared(js)
	for i, id := range deps {
		if v, ok := definitions[id]; ok {
			deps[i] = v.Name
		}
	}
	return errors.New("VM " + strings.Join(deps, ", ") + " on this host uses this network. Move it to another network first.")
}

// CheckSharedNetworkEdit reports why this host would refuse a shared network's new host list,
// without journalling, so a refusal on every converge pass mints no entry.
func (e *ManagedEngine) CheckSharedNetworkEdit(id string, bridges []protocol.HostBridge) error {
	js, bad := e.readableShared()
	if len(bad) != 0 {
		return ErrManagedJournalIncomplete
	}
	current, err := managedNetworkShared(js, id)
	if err != nil {
		return err
	}
	return sharedBridgeInUse(js, current, bridges)
}

// rehomeHostBridges gives this host's row its new host ID when the host was enrolled again.
func rehomeHostBridges(bridges []protocol.HostBridge, from, to string) []protocol.HostBridge {
	i := slices.IndexFunc(bridges, func(row protocol.HostBridge) bool { return row.HostID == from })
	if i < 0 || from == to || slices.ContainsFunc(bridges, func(row protocol.HostBridge) bool { return row.HostID == to }) {
		return bridges
	}
	bridges = slices.Clone(bridges)
	bridges[i].HostID = to
	return bridges
}
