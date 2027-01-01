// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

var (
	localNetworkSourceRe   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)
	discardedFailedNetsMu  sync.Mutex
	discardedFailedNetsVer = 1
)

func init() {
	RegisterHostLocalKind("network-register", validateLocalNetworkRegister)
	RegisterHostLocalKind("network-update", validateLocalNetworkLifecycle)
	RegisterHostLocalKind("network-remove", validateLocalNetworkLifecycle)
	RegisterHostLocalKind("network-map", validateLocalNetworkLifecycle)
	RegisterHostLocalKind("bond-create", validateLocalBondCreate)
	RegisterHostLocalKind("bond-update", validateLocalBondUpdate)
	RegisterHostLocalKind("bond-remove", validateLocalBondRemove)
	RegisterHostLocalKind("bond-network-create", validateLocalBondNetworkCreate)
	RegisterHostLocalKind("bond-network-resume", validateLocalBondNetworkResume)
	RegisterHostLocalKind("bond-network-cancel", validateLocalBondNetworkCancel)
	RegisterHostLocalKind("snapshot-create", validateLocalSnapshotCreate)
	RegisterHostLocalKind("snapshot-revert", validateLocalSnapshotRevert)
	RegisterHostLocalKind("snapshot-delete", validateLocalSnapshotDelete)
	RegisterHostLocalKind("snapshot-metadata", validateLocalSnapshotMetadata)
}

func validateLocalNetworkRegister(s *Store, cmd protocol.Command) bool {
	n := cmd.Network
	if n == nil || n.ID == "" || n.ClusterID != s.State.ClusterID || n.HostID != s.State.HostID || !protocol.ValidResourceName(n.Name) {
		return false
	}
	switch n.Kind {
	case "vlan":
		if n.Private != nil || n.Bridges != nil || protocol.ValidateVLAN(*n) != nil {
			return false
		}
		seen := map[string]bool{}
		for _, row := range n.HostUplinks {
			if row.HostID == n.HostID || row.Uplink == "" || seen[row.HostID] || protocol.ValidateHostUplink(row) != nil {
				return false
			}
			seen[row.HostID] = true
		}
		return true
	case "private":
		if n.Private == nil || n.Uplink != "" || n.VLAN != 0 || n.MTU != 0 || len(n.HostUplinks) != 0 || n.Bridges != nil {
			return false
		}
		p := *n.Private
		if p.VNI == 0 {
			p.VNI = 1
		}
		return protocol.ValidatePrivateNetwork(p) == nil
	case "shared":
		return protocol.ValidateSharedNetwork(*n) == nil
	case "bridge", "network":
		return n.Private == nil && n.Bridges == nil && n.Uplink == "" && n.VLAN == 0 && n.MTU == 0 && len(n.HostUplinks) == 0 && localNetworkSourceRe.MatchString(n.Source)
	default:
		return false
	}
}

func validateLocalNetworkLifecycle(s *Store, cmd protocol.Command) bool {
	l := cmd.ResourceLifecycle
	if l == nil || l.Resource != "network" || l.ClusterID != s.State.ClusterID || l.HostID != s.State.HostID {
		return false
	}
	return protocol.ValidateResourceLifecycle(*l) == nil
}

func validateLocalBondCreate(s *Store, cmd protocol.Command) bool {
	b := cmd.Bond
	return b != nil && b.Action == "create" && b.OperationID == cmd.OperationID &&
		b.HostID == s.State.HostID && b.Bond.ClusterID == s.State.ClusterID &&
		protocol.ValidateBondCreateIntent(b.Bond) == nil
}

func validateLocalBondUpdate(s *Store, cmd protocol.Command) bool {
	b := cmd.Bond
	if b == nil || b.Action != "update" || b.OperationID != cmd.OperationID ||
		b.HostID != s.State.HostID || b.Bond.ClusterID != s.State.ClusterID ||
		b.ExpectedGeneration == 0 || b.ExpectedGeneration == ^uint64(0) || b.Bond.ID == "" {
		return false
	}
	intent := protocol.Bond{ClusterID: b.Bond.ClusterID, Name: b.Bond.Name, Mode: b.Bond.Mode, Bindings: b.Bond.Bindings}
	return protocol.ValidateBondCreateIntent(intent) == nil
}

func validateLocalBondRemove(s *Store, cmd protocol.Command) bool {
	b := cmd.Bond
	return b != nil && b.Action == "remove" && b.OperationID == cmd.OperationID &&
		b.HostID == s.State.HostID && b.Bond.ClusterID == s.State.ClusterID &&
		b.ExpectedGeneration > 0 && b.ExpectedGeneration != ^uint64(0) && b.Bond.ID != ""
}

func validateLocalBondNetworkCreate(s *Store, cmd protocol.Command) bool {
	bn := cmd.BondNetwork
	return bn != nil && bn.OperationID == cmd.OperationID &&
		bn.ClusterID == s.State.ClusterID && bn.HostID == s.State.HostID && bn.Valid() == nil
}

func validateLocalBondNetworkResume(s *Store, cmd protocol.Command) bool {
	r := cmd.BondNetworkResume
	return r != nil && r.OperationID == cmd.OperationID &&
		r.ClusterID == s.State.ClusterID && r.Valid() == nil
}

func validateLocalBondNetworkCancel(s *Store, cmd protocol.Command) bool {
	c := cmd.BondNetworkCancel
	return c != nil && c.OperationID == cmd.OperationID &&
		c.ClusterID == s.State.ClusterID && c.Valid() == nil
}

func validateLocalSnapshotCreate(s *Store, cmd protocol.Command) bool {
	return cmd.VM != nil && cmd.VM.ID != "" && cmd.VM.ClusterID == s.State.ClusterID && cmd.VM.HostID == s.State.HostID &&
		cmd.Snapshot != nil && cmd.Snapshot.ValidFor("snapshot-create") == nil
}

func validateLocalSnapshotRevert(s *Store, cmd protocol.Command) bool {
	return cmd.VM != nil && cmd.VM.ID != "" && cmd.VM.ClusterID == s.State.ClusterID && cmd.VM.HostID == s.State.HostID &&
		cmd.Snapshot != nil && protocol.ValidSnapshotOperationID(cmd.Snapshot.SnapshotID) && cmd.OperationID != cmd.Snapshot.SnapshotID
}

func validateLocalSnapshotDelete(s *Store, cmd protocol.Command) bool {
	if cmd.VM == nil || cmd.VM.ID == "" || cmd.VM.ClusterID != s.State.ClusterID || cmd.VM.HostID != s.State.HostID || cmd.Snapshot == nil {
		return false
	}
	if len(cmd.Snapshot.SnapshotIDs) > 0 {
		return cmd.Snapshot.ValidBulkDelete() == nil && !slices.Contains(cmd.Snapshot.SnapshotIDs, cmd.OperationID)
	}
	return protocol.ValidSnapshotOperationID(cmd.Snapshot.SnapshotID) && cmd.OperationID != cmd.Snapshot.SnapshotID
}

func validateLocalSnapshotMetadata(s *Store, cmd protocol.Command) bool {
	return cmd.VM != nil && cmd.VM.ID != "" && cmd.VM.ClusterID == s.State.ClusterID && cmd.VM.HostID == s.State.HostID &&
		cmd.Snapshot != nil && cmd.Snapshot.ValidFor("snapshot-metadata") == nil
}

// ValidLocalNetworkSource reports whether name is a valid existing bridge or libvirt network name.
func ValidLocalNetworkSource(name string) bool {
	return localNetworkSourceRe.MatchString(name)
}

// NetworkConsumer is a VM or application attached to a network.
type NetworkConsumer struct {
	Kind   string `json:"kind"`
	ID     string `json:"id"`
	Name   string `json:"name"`
	HostID string `json:"host_id,omitempty"`
}

// ClusterNetworkHostRef identifies one cluster member in the cluster networks view.
type ClusterNetworkHostRef struct {
	HostID   string `json:"host_id"`
	Hostname string `json:"hostname"`
	Status   string `json:"status"`
	Master   bool   `json:"master"`
}

// ClusterNetworkEntry is one applied or unapplied network registration with its current consumers.
type ClusterNetworkEntry struct {
	protocol.NetworkRegistration
	UsedBy []NetworkConsumer `json:"used_by"`
}

// ClusterNetworksView is the wire shape of GET /api/local/v1/cluster/networks.
type ClusterNetworksView struct {
	ClusterID             string                          `json:"cluster_id"`
	MasterHostID          string                          `json:"master_host_id"`
	ObservedAt            time.Time                       `json:"observed_at"`
	Hosts                 []ClusterNetworkHostRef         `json:"hosts"`
	Networks              []ClusterNetworkEntry           `json:"networks"`
	BondNetworkOperations []protocol.BondNetworkOperation `json:"bond_network_operations"`
	RequestsError         string                          `json:"requests_error,omitempty"`
}

// HostNetworksHost is one cluster member in the host-local networks view.
type HostNetworksHost struct {
	HostID   string `json:"host_id"`
	Hostname string `json:"hostname"`
	Status   string `json:"status"`
	Master   bool   `json:"master"`
	State    string `json:"state"`
	Error    string `json:"error,omitempty"`
}

// HostNetworksView is the wire shape of GET /api/local/v1/cluster/host-networks.
type HostNetworksView struct {
	ClusterID    string                `json:"cluster_id"`
	MasterHostID string                `json:"master_host_id"`
	ObservedAt   time.Time             `json:"observed_at"`
	Hosts        []HostNetworksHost    `json:"hosts"`
	Networks     []ClusterNetworkEntry `json:"networks"`
}

// HostNetworkInterfacesEntry is one host's observed NICs, bond member choices and private transports.
type HostNetworkInterfacesEntry struct {
	HostID            string                            `json:"host_id"`
	Hostname          string                            `json:"hostname"`
	State             string                            `json:"state"`
	Error             string                            `json:"error,omitempty"`
	ObservedAt        time.Time                         `json:"observed_at"`
	NICs              []protocol.NIC                    `json:"nics"`
	BondMemberChoices []protocol.BondMemberChoice       `json:"bond_member_choices"`
	PrivateTransports []protocol.PrivateTransportOption `json:"private_transports"`
}

// NetworkInterfacesView is the wire shape of GET /api/local/v1/cluster/network-interfaces.
type NetworkInterfacesView struct {
	Hosts []HostNetworkInterfacesEntry `json:"hosts"`
}

// ClusterBondsView is the wire shape of GET /api/local/v1/cluster/bonds.
type ClusterBondsView struct {
	ClusterID     string                      `json:"cluster_id"`
	MasterHostID  string                      `json:"master_host_id"`
	ObservedAt    time.Time                   `json:"observed_at"`
	Bonds         []protocol.BondRegistration `json:"bonds"`
	RequestsError string                      `json:"requests_error,omitempty"`
}

// discardedFailedNetworks records failed network registrations the operator explicitly discarded
// via DELETE /api/local/v1/cluster/networks/{id} without mutating the immutable command journal.
type discardedFailedNetworks struct {
	Version int               `json:"version"`
	Entries map[string]string `json:"entries"` // networkID -> operationID
}

func discardedFailedNetworksPath(s *Store) string {
	return filepath.Join(s.dir, "network/discarded-failed-networks.json")
}

func loadDiscardedFailedNetworks(s *Store) map[string]string {
	discardedFailedNetsMu.Lock()
	defer discardedFailedNetsMu.Unlock()
	b, err := os.ReadFile(discardedFailedNetworksPath(s))
	if err != nil {
		return map[string]string{}
	}
	var rec discardedFailedNetworks
	if json.Unmarshal(b, &rec) != nil || rec.Entries == nil {
		return map[string]string{}
	}
	return rec.Entries
}

func markDiscardedFailedNetwork(s *Store, networkID, operationID string) error {
	discardedFailedNetsMu.Lock()
	defer discardedFailedNetsMu.Unlock()
	rec := discardedFailedNetworks{Version: discardedFailedNetsVer, Entries: map[string]string{}}
	if b, err := os.ReadFile(discardedFailedNetworksPath(s)); err == nil {
		_ = json.Unmarshal(b, &rec)
		if rec.Entries == nil {
			rec.Entries = map[string]string{}
		}
	}
	rec.Version = discardedFailedNetsVer
	rec.Entries[networkID] = operationID
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return writePrivateAtomic(discardedFailedNetworksPath(s), raw)
}

func writePrivateAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".nex-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func isDiscardedFailedNetwork(discarded map[string]string, networkID, operationID string) bool {
	if op, ok := discarded[networkID]; ok {
		return op == "" || op == operationID
	}
	return false
}

func journalEntriesSnapshot(ctx context.Context, s *Store) (map[string]JournalEntry, error) {
	out := map[string]JournalEntry{}
	err := RunOnStore(ctx, s, func(st *Store) {
		for id, entry := range st.State.Journal {
			out[id] = entry
		}
	})
	return out, err
}

func collectNetworkConsumers(s *Store, membership protocol.ClusterMembership) map[string][]NetworkConsumer {
	usedBy := map[string][]NetworkConsumer{}
	seen := map[string]map[string]bool{}
	add := func(netID string, c NetworkConsumer) {
		if netID == "" {
			return
		}
		if seen[netID] == nil {
			seen[netID] = map[string]bool{}
		}
		key := c.Kind + "\x00" + c.ID
		if seen[netID][key] {
			return
		}
		seen[netID][key] = true
		usedBy[netID] = append(usedBy[netID], c)
	}

	clusterVMMu.Lock()
	vmState, vmErr := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if vmErr == nil {
		for _, rec := range vmState.VMs {
			if rec.State == "deleted" {
				continue
			}
			for _, nic := range rec.Spec.NICs {
				add(nic.NetworkID, NetworkConsumer{
					Kind:   "vm",
					ID:     rec.VMID,
					Name:   rec.Spec.Name,
					HostID: rec.HostID,
				})
			}
		}
	}
	// Also include locally observed VMs if not already in cluster VM state.
	if inv := LastInventory(s.dir); inv != nil && inv.Managed != nil {
		for _, vm := range inv.Managed.VMs {
			for _, nic := range vm.NICs {
				add(nic.NetworkID, NetworkConsumer{
					Kind:   "vm",
					ID:     vm.ID,
					Name:   vm.Name,
					HostID: s.State.HostID,
				})
			}
		}
	}
	if membership.Apps != nil {
		for _, app := range membership.Apps.Applications {
			appName := app.Settings.Name
			if appName == "" {
				appName = app.ID
			}
			for _, net := range app.Settings.Networks {
				add(net.NetworkID, NetworkConsumer{
					Kind: "app",
					ID:   app.ID,
					Name: appName,
				})
			}
		}
	}
	for netID := range usedBy {
		sort.Slice(usedBy[netID], func(i, j int) bool {
			if usedBy[netID][i].Kind != usedBy[netID][j].Kind {
				return usedBy[netID][i].Kind < usedBy[netID][j].Kind
			}
			if usedBy[netID][i].Name != usedBy[netID][j].Name {
				return usedBy[netID][i].Name < usedBy[netID][j].Name
			}
			return usedBy[netID][i].ID < usedBy[netID][j].ID
		})
	}
	return usedBy
}

func activeMembershipHosts(membership protocol.ClusterMembership) []ClusterNetworkHostRef {
	hosts := make([]ClusterNetworkHostRef, 0, len(membership.Members))
	for _, m := range membership.Members {
		if m.Status == "ejected" {
			continue
		}
		hosts = append(hosts, ClusterNetworkHostRef{
			HostID:   m.HostID,
			Hostname: m.Hostname,
			Status:   m.Status,
			Master:   m.HostID == membership.MasterHostID,
		})
	}
	return hosts
}

// BuildClusterNetworksView builds the master's GET /api/local/v1/cluster/networks response,
// including failed/pending cluster network registrations (network-failures-v1) and consumers.
func BuildClusterNetworksView(ctx context.Context, s *Store, membership protocol.ClusterMembership) ClusterNetworksView {
	now := time.Now().UTC()
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	rawApplied, _ := engine.AppliedNetworks()
	applied := ClusterNetworkMemberAccess(s, rawApplied)
	usedBy := collectNetworkConsumers(s, membership)
	discarded := loadDiscardedFailedNetworks(s)

	entries := make([]ClusterNetworkEntry, 0, len(applied))
	appliedIDs := map[string]bool{}
	for _, n := range applied {
		appliedIDs[n.ID] = true
		if !protocol.IsClusterSharedNetwork(n) || n.Tombstone {
			continue
		}
		if n.Status == "" {
			n.Status = "succeeded"
		}
		consumers := usedBy[n.ID]
		if consumers == nil {
			consumers = []NetworkConsumer{}
		}
		entries = append(entries, ClusterNetworkEntry{
			NetworkRegistration: n,
			UsedBy:              consumers,
		})
	}

	var reqErr string
	journal, err := journalEntriesSnapshot(ctx, s)
	if err != nil {
		reqErr = err.Error()
	} else {
		// Deterministic order by operation ID.
		opIDs := make([]string, 0, len(journal))
		for id := range journal {
			opIDs = append(opIDs, id)
		}
		sort.Strings(opIDs)
		seenUnapplied := map[string]bool{}
		for _, opID := range opIDs {
			entry := journal[opID]
			if entry.Command == nil || entry.Command.Kind != "network-register" || entry.Command.Network == nil {
				continue
			}
			if entry.Status == "succeeded" {
				continue
			}
			n := *entry.Command.Network
			if !protocol.IsClusterSharedNetwork(n) || appliedIDs[n.ID] || seenUnapplied[n.ID] {
				continue
			}
			if isDiscardedFailedNetwork(discarded, n.ID, opID) {
				continue
			}
			seenUnapplied[n.ID] = true
			n.OperationID = opID
			if entry.Status == "" {
				n.Status = "pending"
			} else {
				n.Status = entry.Status
			}
			n.Error = entry.Error
			consumers := usedBy[n.ID]
			if consumers == nil {
				consumers = []NetworkConsumer{}
			}
			entries = append(entries, ClusterNetworkEntry{
				NetworkRegistration: n,
				UsedBy:              consumers,
			})
		}
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Name != entries[j].Name {
			return entries[i].Name < entries[j].Name
		}
		return entries[i].ID < entries[j].ID
	})

	ops, _ := BondNetworkInventory(s)
	if ops == nil {
		ops = []protocol.BondNetworkOperation{}
	}

	return ClusterNetworksView{
		ClusterID:             membership.ClusterID,
		MasterHostID:          membership.MasterHostID,
		ObservedAt:            now,
		Hosts:                 activeMembershipHosts(membership),
		Networks:              entries,
		BondNetworkOperations: ops,
		RequestsError:         reqErr,
	}
}

// BuildHostNetworksView builds GET /api/local/v1/cluster/host-networks (optional ?host_id=).
func BuildHostNetworksView(ctx context.Context, s *Store, membership protocol.ClusterMembership, filterHostID string) (HostNetworksView, error) {
	members := make([]protocol.ClusterMember, 0, len(membership.Members))
	for _, m := range membership.Members {
		if m.Status == "ejected" {
			continue
		}
		if filterHostID != "" && m.HostID != filterHostID {
			continue
		}
		members = append(members, m)
	}
	if filterHostID != "" && len(members) == 0 {
		return HostNetworksView{}, ErrClusterCommandNotFound
	}

	now := time.Now().UTC()
	usedBy := collectNetworkConsumers(s, membership)
	discarded := loadDiscardedFailedNetworks(s)
	hosts := make([]HostNetworksHost, 0, len(members))
	networks := []ClusterNetworkEntry{}

	for _, m := range members {
		h := HostNetworksHost{
			HostID:   m.HostID,
			Hostname: m.Hostname,
			Status:   m.Status,
			Master:   m.HostID == membership.MasterHostID,
			State:    "fresh",
		}
		if m.HostID == s.State.HostID {
			engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
			applied, _ := engine.AppliedNetworks()
			appliedIDs := map[string]bool{}
			for _, n := range applied {
				appliedIDs[n.ID] = true
				if (n.Kind != "bridge" && n.Kind != "network") || n.Tombstone {
					continue
				}
				if n.Status == "" {
					n.Status = "succeeded"
				}
				consumers := usedBy[n.ID]
				if consumers == nil {
					consumers = []NetworkConsumer{}
				}
				networks = append(networks, ClusterNetworkEntry{
					NetworkRegistration: n,
					UsedBy:              consumers,
				})
			}
			if journal, err := journalEntriesSnapshot(ctx, s); err == nil {
				opIDs := make([]string, 0, len(journal))
				for id := range journal {
					opIDs = append(opIDs, id)
				}
				sort.Strings(opIDs)
				for _, opID := range opIDs {
					entry := journal[opID]
					if entry.Command == nil || entry.Command.Kind != "network-register" || entry.Command.Network == nil {
						continue
					}
					if entry.Status == "succeeded" {
						continue
					}
					n := *entry.Command.Network
					if (n.Kind != "bridge" && n.Kind != "network") || appliedIDs[n.ID] {
						continue
					}
					if isDiscardedFailedNetwork(discarded, n.ID, opID) {
						continue
					}
					n.OperationID = opID
					if entry.Status == "" {
						n.Status = "pending"
					} else {
						n.Status = entry.Status
					}
					n.Error = entry.Error
					consumers := usedBy[n.ID]
					if consumers == nil {
						consumers = []NetworkConsumer{}
					}
					networks = append(networks, ClusterNetworkEntry{
						NetworkRegistration: n,
						UsedBy:              consumers,
					})
				}
			}
			hosts = append(hosts, h)
			continue
		}

		status, _, body, err := PeerHostObservation(ctx, s, m.HostID, "inventory", "")
		if err != nil {
			h.State = "unreachable"
			h.Error = err.Error()
			hosts = append(hosts, h)
			continue
		}
		if status != http.StatusOK {
			h.State = "unreachable"
			h.Error = strings.TrimSpace(string(body))
			if h.Error == "" {
				h.Error = fmt.Sprintf("host returned HTTP %d", status)
			}
			hosts = append(hosts, h)
			continue
		}
		var inv protocol.Inventory
		if err := json.Unmarshal(body, &inv); err != nil {
			h.State = "unreachable"
			h.Error = "The host sent a reply Nex could not read."
			hosts = append(hosts, h)
			continue
		}
		if inv.Managed != nil {
			appliedIDs := map[string]bool{}
			for _, n := range inv.Managed.Networks {
				if (n.Kind != "bridge" && n.Kind != "network") || n.Tombstone {
					continue
				}
				appliedIDs[n.ID] = true
				if n.Status == "" {
					n.Status = "succeeded"
				}
				consumers := usedBy[n.ID]
				if consumers == nil {
					consumers = []NetworkConsumer{}
				}
				networks = append(networks, ClusterNetworkEntry{
					NetworkRegistration: n,
					UsedBy:              consumers,
				})
			}
			for _, outcome := range inv.Managed.Outcomes {
				if outcome.Kind != "network-register" || outcome.Status == "succeeded" || appliedIDs[outcome.ID] {
					continue
				}
				if isDiscardedFailedNetwork(discarded, outcome.ID, outcome.OperationID) {
					continue
				}
				n := protocol.NetworkRegistration{
					ID:          outcome.ID,
					ClusterID:   membership.ClusterID,
					HostID:      m.HostID,
					Name:        outcome.Name,
					Kind:        "bridge",
					OperationID: outcome.OperationID,
					Status:      outcome.Status,
					Error:       outcome.Error,
				}
				consumers := usedBy[n.ID]
				if consumers == nil {
					consumers = []NetworkConsumer{}
				}
				networks = append(networks, ClusterNetworkEntry{
					NetworkRegistration: n,
					UsedBy:              consumers,
				})
			}
		}
		hosts = append(hosts, h)
	}

	sort.Slice(networks, func(i, j int) bool {
		if networks[i].HostID != networks[j].HostID {
			return networks[i].HostID < networks[j].HostID
		}
		if networks[i].Name != networks[j].Name {
			return networks[i].Name < networks[j].Name
		}
		return networks[i].ID < networks[j].ID
	})

	return HostNetworksView{
		ClusterID:    membership.ClusterID,
		MasterHostID: membership.MasterHostID,
		ObservedAt:   now,
		Hosts:        hosts,
		Networks:     networks,
	}, nil
}

// BuildNetworkInterfacesView builds GET /api/local/v1/cluster/network-interfaces (optional ?host_id=).
func BuildNetworkInterfacesView(ctx context.Context, s *Store, membership protocol.ClusterMembership, filterHostID string) (NetworkInterfacesView, error) {
	members := make([]protocol.ClusterMember, 0, len(membership.Members))
	for _, m := range membership.Members {
		if m.Status == "ejected" {
			continue
		}
		if filterHostID != "" && m.HostID != filterHostID {
			continue
		}
		members = append(members, m)
	}
	if filterHostID != "" && len(members) == 0 {
		return NetworkInterfacesView{}, ErrClusterCommandNotFound
	}

	now := time.Now().UTC()
	out := make([]HostNetworkInterfacesEntry, 0, len(members))
	for _, m := range members {
		entry := HostNetworkInterfacesEntry{
			HostID:            m.HostID,
			Hostname:          m.Hostname,
			State:             "fresh",
			ObservedAt:        now,
			NICs:              []protocol.NIC{},
			BondMemberChoices: []protocol.BondMemberChoice{},
			PrivateTransports: []protocol.PrivateTransportOption{},
		}
		if m.HostID == s.State.HostID {
			inv := LastInventory(s.dir)
			if inv != nil {
				if inv.NICs != nil {
					entry.NICs = inv.NICs
				}
				if inv.Managed != nil {
					if inv.Managed.BondMemberChoices != nil {
						entry.BondMemberChoices = inv.Managed.BondMemberChoices
					}
					if inv.Managed.PrivateTransports != nil {
						entry.PrivateTransports = inv.Managed.PrivateTransports
					}
				}
			}
			if len(entry.NICs) == 0 {
				if nics, err := HostNICs(); err == nil && nics != nil {
					entry.NICs = nics
				}
			}
			out = append(out, entry)
			continue
		}
		status, _, body, err := PeerHostObservation(ctx, s, m.HostID, "inventory", "")
		if err != nil {
			entry.State = "unreachable"
			entry.Error = err.Error()
			out = append(out, entry)
			continue
		}
		if status != http.StatusOK {
			entry.State = "unreachable"
			entry.Error = strings.TrimSpace(string(body))
			if entry.Error == "" {
				entry.Error = fmt.Sprintf("host returned HTTP %d", status)
			}
			out = append(out, entry)
			continue
		}
		var inv protocol.Inventory
		if err := json.Unmarshal(body, &inv); err != nil {
			entry.State = "unreachable"
			entry.Error = "The host sent a reply Nex could not read."
			out = append(out, entry)
			continue
		}
		if inv.NICs != nil {
			entry.NICs = inv.NICs
		}
		if inv.Managed != nil {
			if inv.Managed.BondMemberChoices != nil {
				entry.BondMemberChoices = inv.Managed.BondMemberChoices
			}
			if inv.Managed.PrivateTransports != nil {
				entry.PrivateTransports = inv.Managed.PrivateTransports
			}
		}
		out = append(out, entry)
	}
	return NetworkInterfacesView{Hosts: out}, nil
}

// HostObservedNICs fetches observed NICs for hostID (master locally or member via peer observation).
func HostObservedNICs(ctx context.Context, s *Store, hostID string) ([]protocol.NIC, error) {
	if hostID == "" || hostID == s.State.HostID {
		if inv := LastInventory(s.dir); inv != nil && len(inv.NICs) > 0 {
			return inv.NICs, nil
		}
		return HostNICs()
	}
	status, _, body, err := PeerHostObservation(ctx, s, hostID, "inventory", "")
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("host inventory unavailable (HTTP %d)", status)
	}
	var inv protocol.Inventory
	if err := json.Unmarshal(body, &inv); err != nil {
		return nil, errors.New("host returned invalid inventory")
	}
	return inv.NICs, nil
}

// UplinkObserved refuses uplinks the host has not reported as a physical NIC or bond.
func UplinkObserved(nics []protocol.NIC, uplink string) error {
	for _, nic := range nics {
		if nic.Name == uplink {
			if nic.Kind == "" || nic.Kind == "physical" || nic.Kind == "bond" {
				return nil
			}
			return fmt.Errorf("uplink %s is a %s interface; choose a physical NIC or bond", uplink, nic.Kind)
		}
	}
	return fmt.Errorf("uplink %s has not been observed on this host", uplink)
}

// LookupClusterNetwork finds a cluster network on the master: applied first, then unapplied journal entry.
func LookupClusterNetwork(ctx context.Context, s *Store, id string) (net protocol.NetworkRegistration, status string, applied bool, found bool) {
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	appliedNets, _ := engine.AppliedNetworks()
	for _, n := range appliedNets {
		if n.ID == id {
			if n.Tombstone {
				return protocol.NetworkRegistration{}, "", false, false
			}
			st := n.Status
			if st == "" {
				st = "succeeded"
			}
			return n, st, true, true
		}
	}
	discarded := loadDiscardedFailedNetworks(s)
	journal, err := journalEntriesSnapshot(ctx, s)
	if err != nil {
		return protocol.NetworkRegistration{}, "", false, false
	}
	for opID, entry := range journal {
		if entry.Command == nil || entry.Command.Kind != "network-register" || entry.Command.Network == nil || entry.Status == "succeeded" {
			continue
		}
		n := *entry.Command.Network
		if n.ID != id {
			continue
		}
		if isDiscardedFailedNetwork(discarded, n.ID, opID) {
			continue
		}
		n.OperationID = opID
		st := entry.Status
		if st == "" {
			st = "pending"
		}
		n.Status = st
		n.Error = entry.Error
		return n, st, false, true
	}
	return protocol.NetworkRegistration{}, "", false, false
}

// DiscardFailedNetworkRegistration handles DELETE /api/local/v1/cluster/networks/{id} when the
// target is a failed non-private registration (discarded immediately), pending/needs_attention
// non-private registration (409), or an applied host-local bridge/network (409).
// Returns handled=false when the caller should proceed to lifecycle body decoding.
func DiscardFailedNetworkRegistration(ctx context.Context, s *Store, membership protocol.ClusterMembership, networkID string) (handled bool, status int, msg string) {
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	appliedNets, _ := engine.AppliedNetworks()
	for _, n := range appliedNets {
		if n.ID == networkID {
			if n.Tombstone {
				return false, 0, ""
			}
			if n.Kind == "bridge" || n.Kind == "network" {
				return true, http.StatusConflict, "existing bridge and libvirt network registrations cannot be removed here"
			}
			return false, 0, ""
		}
	}

	discarded := loadDiscardedFailedNetworks(s)
	if journal, err := journalEntriesSnapshot(ctx, s); err == nil {
		for opID, entry := range journal {
			if entry.Command == nil || entry.Command.Kind != "network-register" || entry.Command.Network == nil || entry.Status == "succeeded" {
				continue
			}
			n := *entry.Command.Network
			if n.ID != networkID || isDiscardedFailedNetwork(discarded, n.ID, opID) {
				continue
			}
			st := entry.Status
			if st == "" {
				st = "pending"
			}
			if n.Kind == "private" {
				if st == "failed" || st == "needs_attention" {
					return false, 0, ""
				}
				return true, http.StatusConflict, "registration is still pending; wait for it to finish before discarding"
			}
			if st == "failed" {
				if err := markDiscardedFailedNetwork(s, networkID, opID); err != nil {
					return true, http.StatusInternalServerError, "failed to record discarded network"
				}
				return true, http.StatusOK, ""
			}
			if st == "needs_attention" {
				return true, http.StatusConflict, "registration needs attention and cannot be discarded"
			}
			return true, http.StatusConflict, "registration is still pending; wait for it to finish before discarding"
		}
	}

	// Also check member hosts for failed or applied host-local bridge/network registrations.
	for _, m := range membership.Members {
		if m.Status == "ejected" || m.HostID == s.State.HostID {
			continue
		}
		code, _, body, err := PeerHostObservation(ctx, s, m.HostID, "inventory", "")
		if err != nil || code != http.StatusOK {
			continue
		}
		var inv protocol.Inventory
		if json.Unmarshal(body, &inv) != nil || inv.Managed == nil {
			continue
		}
		for _, n := range inv.Managed.Networks {
			if n.ID == networkID && !n.Tombstone && (n.Kind == "bridge" || n.Kind == "network") {
				return true, http.StatusConflict, "existing bridge and libvirt network registrations cannot be removed here"
			}
		}
		for _, outcome := range inv.Managed.Outcomes {
			if outcome.Kind != "network-register" || outcome.ID != networkID || outcome.Status == "succeeded" {
				continue
			}
			if isDiscardedFailedNetwork(discarded, outcome.ID, outcome.OperationID) {
				continue
			}
			if outcome.Status == "failed" {
				if err := markDiscardedFailedNetwork(s, networkID, outcome.OperationID); err != nil {
					return true, http.StatusInternalServerError, "failed to record discarded network"
				}
				return true, http.StatusOK, ""
			}
			if outcome.Status == "needs_attention" {
				return true, http.StatusConflict, "registration needs attention and cannot be discarded"
			}
			return true, http.StatusConflict, "registration is still pending; wait for it to finish before discarding"
		}
	}
	return false, 0, ""
}

// BuildClusterBondsView builds GET /api/local/v1/cluster/bonds including failed/pending bond creates.
func BuildClusterBondsView(ctx context.Context, s *Store, membership protocol.ClusterMembership) ClusterBondsView {
	now := time.Now().UTC()
	out := []protocol.BondRegistration{}
	seen := map[string]bool{}
	var reqErr string

	if inv, err := ClusterBondInventory(s); err == nil {
		for _, b := range inv {
			if b.Bond.ClusterID != membership.ClusterID || b.Bond.Valid() != nil {
				continue
			}
			if b.Tombstone && b.Status == "succeeded" {
				continue
			}
			out = append(out, b)
			if b.OperationID != "" {
				seen[b.OperationID] = true
			}
		}
	} else {
		reqErr = err.Error()
	}

	if journal, err := journalEntriesSnapshot(ctx, s); err == nil {
		opIDs := make([]string, 0, len(journal))
		for id := range journal {
			opIDs = append(opIDs, id)
		}
		sort.Strings(opIDs)
		for _, opID := range opIDs {
			entry := journal[opID]
			if entry.Command == nil || entry.Command.Kind != "bond-create" || entry.Command.Bond == nil {
				continue
			}
			if entry.Status == "succeeded" || seen[opID] {
				continue
			}
			st := entry.Status
			if st == "" {
				st = "pending"
			}
			out = append(out, protocol.BondRegistration{
				Bond:        entry.Command.Bond.Bond,
				OperationID: opID,
				Status:      st,
				Error:       entry.Error,
			})
		}
	} else if reqErr == "" {
		reqErr = err.Error()
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Bond.Name != out[j].Bond.Name {
			return out[i].Bond.Name < out[j].Bond.Name
		}
		if out[i].Bond.ID != out[j].Bond.ID {
			return out[i].Bond.ID < out[j].Bond.ID
		}
		return out[i].OperationID < out[j].OperationID
	})

	return ClusterBondsView{
		ClusterID:     membership.ClusterID,
		MasterHostID:  membership.MasterHostID,
		ObservedAt:    now,
		Bonds:         out,
		RequestsError: reqErr,
	}
}

// ClusterVMOwner looks up a cluster VM's current owner host and spec on the master (falling back
// to the local VM definition when present).
func ClusterVMOwner(s *Store, vmID string) (hostID string, spec *protocol.VMCreateSpec, found bool) {
	if s == nil || vmID == "" {
		return "", nil, false
	}
	clusterVMMu.Lock()
	vmState, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err == nil {
		if rec, ok := vmState.VMs[vmID]; ok && rec.State != "deleted" && rec.HostID != "" {
			cp := rec.Spec
			if cp.ID == "" {
				cp.ID = vmID
			}
			if cp.ClusterID == "" {
				cp.ClusterID = rec.ClusterID
			}
			cp.HostID = rec.HostID
			return rec.HostID, &cp, true
		}
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	if def, err := engine.VMDefinition(vmID); err == nil && def.ID == vmID {
		if def.HostID == "" {
			def.HostID = s.State.HostID
		}
		if def.ClusterID == "" {
			def.ClusterID = s.State.ClusterID
		}
		return def.HostID, &def, true
	}
	return "", nil, false
}

// CheckBackupRestoreStorageReady verifies up-front that target storageID is registered and ready
// on targetHostID when the cluster master has applied storage state. When no storage state exists
// (e.g., isolated unit test harnesses), it returns nil so Core's backup executor decides.
func CheckBackupRestoreStorageReady(s *Store, storageID, targetHostID string) error {
	if s == nil || storageID == "" {
		return nil
	}
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return nil
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	applied, _ := engine.AppliedStorage()
	if len(applied) == 0 {
		return nil
	}
	if targetHostID == "" {
		targetHostID = s.State.HostID
	}
	withAccess := ClusterStorageMemberAccess(s, applied)
	var target *protocol.StorageRegistration
	for i := range withAccess {
		if withAccess[i].ID == storageID && !withAccess[i].Tombstone {
			target = &withAccess[i]
			break
		}
	}
	if target == nil {
		return fmt.Errorf("%w: selected storage is not verified on the selected host and cluster", ErrBackupConflict)
	}
	if target.ZFSProvisioned {
		if len(target.ZFSHostAccess) == 0 && target.HostID == targetHostID && (target.Status == "" || target.Status == "succeeded") {
			return nil
		}
		for _, access := range target.ZFSHostAccess {
			if access.HostID == targetHostID && access.Readable && access.Writable && access.Error == "" && access.Path != "" {
				return nil
			}
		}
		return fmt.Errorf("%w: selected storage is not ready on the target host", ErrBackupConflict)
	}
	if target.HostID == targetHostID {
		if target.Status != "" && target.Status != "succeeded" {
			return fmt.Errorf("%w: selected storage is not ready on the target host", ErrBackupConflict)
		}
		return nil
	}
	if !protocol.IsClusterSharedStorage(*target) {
		return fmt.Errorf("%w: selected storage is local to another host", ErrBackupConflict)
	}
	for _, access := range target.MemberAccess {
		if access.RepositoryID == target.ID && access.HostID == targetHostID &&
			access.Generation == target.Generation && access.Readable && access.Writable &&
			access.QEMUWritable && access.Locking && access.Error == "" {
			return nil
		}
	}
	return fmt.Errorf("%w: selected storage is not ready on the target host", ErrBackupConflict)
}

// ServeStatsEndpoint invokes the agent's internal stats/backup read handler (which serves
// /protection-summary, /backup-files, /backup-catalog, /backup-runs) for the given store.
func ServeStatsEndpoint(s *Store, w http.ResponseWriter, r *http.Request) {
	StatsHandler(s.dir, s).ServeHTTP(w, r)
}

// SetLastInventoryForTest stores a synthetic inventory snapshot for stateDir in tests.
func SetLastInventoryForTest(stateDir string, inv *protocol.Inventory) {
	storeLastInventory(stateDir, inv)
}
