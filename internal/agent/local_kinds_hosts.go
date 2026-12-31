// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"slices"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func init() {
	RegisterHostLocalKind(protocol.SystemDiskReplaceCommandKind, validateHostLocalSystemDiskReplace)
	RegisterHostLocalKind("management-network", validateHostLocalManagementNetwork)
	RegisterHostLocalKind(protocol.ImageUpdateCommandKind, validateHostLocalImageUpdate)
}

func validateHostLocalSystemDiskReplace(s *Store, cmd protocol.Command) bool {
	req := cmd.SystemDiskReplace
	return req != nil && req.HostID == s.State.HostID && req.Valid() == nil
}

func validateHostLocalManagementNetwork(s *Store, cmd protocol.Command) bool {
	req := cmd.ManagementNetwork
	return req != nil && req.HostID == s.State.HostID && req.OperationID == cmd.OperationID && req.Valid() == nil
}

func validateHostLocalImageUpdate(s *Store, cmd protocol.Command) bool {
	req := cmd.ImageUpdate
	return req != nil && req.HostID == s.State.HostID && req.Valid() == nil
}

// ClusterVMOwnerHostID looks up the owning host ID of vmID in the cluster master's durable VM
// records (cluster/vms.json). It returns ("", false, nil) when the VM is not recorded.
func ClusterVMOwnerHostID(s *Store, vmID string) (string, bool, error) {
	if s == nil || vmID == "" {
		return "", false, nil
	}
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	state, err := loadClusterVMs(s)
	if err != nil {
		return "", false, err
	}
	rec, ok := state.VMs[vmID]
	if !ok || rec.HostID == "" {
		return "", false, nil
	}
	return rec.HostID, true, nil
}

// HostBondInterface associates an active host bond device with its cluster bond ID.
type HostBondInterface struct {
	Interface string `json:"interface"`
	BondID    string `json:"bond_id"`
}

// HostBondInterfaces returns this host's active bond bindings from current cluster authority
// (the master's authority on the master, or the verified signed replica on a member).
func HostBondInterfaces(s *Store) []HostBondInterface {
	out := []HostBondInterface{}
	if s == nil || s.State.HostID == "" {
		return out
	}
	records, err := localBondAuthority(s)
	if err != nil {
		return out
	}
	for _, rec := range records {
		if rec.Tombstone || rec.Status != "succeeded" || rec.Bond.ID == "" {
			continue
		}
		for _, b := range rec.Bond.Bindings {
			if b.HostID == s.State.HostID && b.Device != "" {
				out = append(out, HostBondInterface{
					Interface: b.Device,
					BondID:    rec.Bond.ID,
				})
			}
		}
	}
	slices.SortFunc(out, func(a, b HostBondInterface) int {
		if a.Interface != b.Interface {
			if a.Interface < b.Interface {
				return -1
			}
			return 1
		}
		if a.BondID < b.BondID {
			return -1
		}
		if a.BondID > b.BondID {
			return 1
		}
		return 0
	})
	return out
}

// RecordLastInventory stores an inventory snapshot for stateDir; primarily used by tests
// that exercise host observation without running the background probe loop.
func RecordLastInventory(stateDir string, inv *protocol.Inventory) {
	storeLastInventory(stateDir, inv)
}
