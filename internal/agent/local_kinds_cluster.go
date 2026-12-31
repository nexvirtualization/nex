// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/nexvirtualization/nex/internal/nexupdate"
	"github.com/nexvirtualization/nex/internal/protocol"
)

func init() {
	RegisterHostLocalKind("cluster-rename", validateHostLocalClusterRename)
	RegisterHostLocalKind("cluster-maintenance", validateHostLocalClusterMaintenance)
	RegisterHostLocalKind("cluster-host-power", validateHostLocalClusterHostPower)
	RegisterHostLocalKind("cluster-evacuate", validateHostLocalClusterEvacuate)
	RegisterHostLocalKind("cluster-ha", validateHostLocalClusterHA)
	RegisterHostLocalKind("cluster-ha-approval", validateHostLocalClusterHAApproval)
	RegisterHostLocalKind("cluster-recover", validateHostLocalClusterRecover)
	RegisterHostLocalKind("cluster-update", validateHostLocalClusterUpdate)
}

func validateHostLocalClusterRename(s *Store, cmd protocol.Command) bool {
	return cmd.ClusterRename != nil &&
		cmd.ClusterRename.Valid() == nil &&
		protocol.ValidSnapshotOperationID(cmd.OperationID) &&
		cmd.ClusterRename.ClusterID == s.State.ClusterID
}

func validateHostLocalClusterMaintenance(s *Store, cmd protocol.Command) bool {
	return cmd.Cluster != nil &&
		cmd.Cluster.Action == "maintenance" &&
		cmd.Cluster.Valid() == nil &&
		cmd.Cluster.Membership.MasterHostID == s.State.HostID
}

func validateHostLocalClusterHostPower(s *Store, cmd protocol.Command) bool {
	return cmd.Cluster != nil &&
		cmd.Cluster.Action == "host-power" &&
		cmd.Cluster.Valid() == nil &&
		cmd.Cluster.Membership.MasterHostID == s.State.HostID &&
		nexupdate.ValidRequestID(cmd.OperationID)
}

func validateHostLocalClusterEvacuate(s *Store, cmd protocol.Command) bool {
	return cmd.Cluster != nil &&
		cmd.Cluster.Action == "evacuate" &&
		cmd.Cluster.Valid() == nil &&
		cmd.Cluster.Membership.MasterHostID == s.State.HostID
}

func validateHostLocalClusterHA(s *Store, cmd protocol.Command) bool {
	return cmd.ClusterHA != nil &&
		cmd.ClusterHA.Valid() == nil &&
		protocol.ValidSnapshotOperationID(cmd.OperationID) &&
		cmd.ClusterHA.ClusterID == s.State.ClusterID
}

func validateHostLocalClusterHAApproval(s *Store, cmd protocol.Command) bool {
	return cmd.ClusterHAApproval != nil &&
		cmd.ClusterHAApproval.Valid() == nil &&
		protocol.ValidSnapshotOperationID(cmd.OperationID) &&
		cmd.ClusterHAApproval.ClusterID == s.State.ClusterID
}

func validateHostLocalClusterRecover(s *Store, cmd protocol.Command) bool {
	return cmd.Cluster != nil &&
		(cmd.Cluster.Action == protocol.ClusterCommandRecover || cmd.Cluster.Action == protocol.ClusterCommandRecoverCancel) &&
		cmd.Cluster.Valid() == nil &&
		cmd.Cluster.Membership.MasterHostID == s.State.HostID
}

func validateHostLocalClusterUpdate(s *Store, cmd protocol.Command) bool {
	return cmd.Cluster != nil &&
		(cmd.Cluster.Action == "update-rollout" || cmd.Cluster.Action == "update-control") &&
		cmd.Cluster.Valid() == nil &&
		cmd.Cluster.Membership.MasterHostID == s.State.HostID
}

// ClusterHASnapshot returns the cluster master's current HA setting, refusal reasons,
// per-VM status, held approvals and recent events.
func ClusterHASnapshot(s *Store) (ha *protocol.ClusterHA, refusals map[string]string, status []protocol.HAVMStatus, approvals []protocol.HAApproval, events []protocol.HAEvent, err error) {
	refusals = map[string]string{}
	status = []protocol.HAVMStatus{}
	approvals = []protocol.HAApproval{}
	events = []protocol.HAEvent{}
	membership, err := Membership(s)
	if err != nil {
		return nil, refusals, status, approvals, events, err
	}
	if membership.MasterHostID != s.State.HostID {
		return nil, refusals, status, approvals, events, errors.New("only the cluster master holds HA state")
	}
	ha = membership.HA
	if ha == nil {
		if state, stateErr := loadClusterHAState(s); stateErr == nil {
			if state.Approvals != nil {
				approvals = state.Approvals
			}
			if state.Events != nil {
				events = state.Events
			}
		}
		return nil, refusals, status, approvals, events, nil
	}
	vms, vmErr := loadClusterEvacuationVMs(s)
	if vmErr == nil {
		if r := ClusterHARefusalsForCluster(s, membership, vms); r != nil {
			refusals = r
		}
		st, ap, ev := ClusterHAReport(s, membership, vms)
		if st != nil {
			status = st
		}
		if ap != nil {
			approvals = ap
		}
		if ev != nil {
			events = ev
		}
	} else {
		state, stateErr := loadClusterHAState(s)
		if stateErr == nil {
			if state.Approvals != nil {
				approvals = state.Approvals
			}
			if state.Events != nil {
				events = state.Events
			}
		}
	}
	return ha, refusals, status, approvals, events, nil
}

// AppHardwareStatus reports whether this host's application runtime can grant hardware devices.
func AppHardwareStatus() (available bool, reason string) {
	if appHardwareAvailable() {
		return true, ""
	}
	return false, "Core application hardware is unavailable; finish the Core update and upgrade its fallback image, then verify the application runtime is installed"
}

// HostPowerExpiryFor returns the admission expiry already recorded for requestID if a
// cluster-host-power command with that ID is journaled, or zero when it is new.
func HostPowerExpiryFor(ctx context.Context, s *Store, requestID string) time.Time {
	var expires time.Time
	_ = RunOnStore(ctx, s, func(st *Store) {
		entry, ok := st.State.Journal[requestID]
		if ok && entry.Command != nil && entry.Command.Kind == "cluster-host-power" && entry.Command.Cluster != nil {
			expires = entry.Command.Cluster.PowerExpiresAt
		}
	})
	return expires
}

// DetailedJournalOperation extends JournalOperation with the target and action extracted
// from the journaled command on this host.
type DetailedJournalOperation struct {
	HostID      string     `json:"host_id"`
	OperationID string     `json:"operation_id"`
	Kind        string     `json:"kind"`
	Status      string     `json:"status"`
	Error       string     `json:"error"`
	RequestedAt *time.Time `json:"requested_at,omitempty"`
	ObservedAt  *time.Time `json:"observed_at,omitempty"`
	Target      string     `json:"target"`
	Action      string     `json:"action"`
}

// ListJournalDetails returns this host's journal operations newest-first, enriched with
// target and action fields derived from each stored command.
func ListJournalDetails(ctx context.Context, s *Store) ([]DetailedJournalOperation, error) {
	var out []DetailedJournalOperation
	err := RunOnStore(ctx, s, func(st *Store) {
		out = make([]DetailedJournalOperation, 0, len(st.State.Journal))
		for id, entry := range st.State.Journal {
			if entry.Command == nil {
				continue
			}
			target, action := journalCommandSummary(st.State.HostID, entry.Command)
			var reqAt, obsAt *time.Time
			if !entry.RequestedAt.IsZero() {
				t := entry.RequestedAt.UTC()
				reqAt = &t
			}
			if !entry.ObservedAt.IsZero() {
				t := entry.ObservedAt.UTC()
				obsAt = &t
			}
			out = append(out, DetailedJournalOperation{
				HostID:      st.State.HostID,
				OperationID: id,
				Kind:        entry.Command.Kind,
				Status:      entry.Status,
				Error:       entry.Error,
				RequestedAt: reqAt,
				ObservedAt:  obsAt,
				Target:      target,
				Action:      action,
			})
		}
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		ti := time.Time{}
		if out[i].RequestedAt != nil {
			ti = *out[i].RequestedAt
		}
		tj := time.Time{}
		if out[j].RequestedAt != nil {
			tj = *out[j].RequestedAt
		}
		if !ti.Equal(tj) {
			return ti.After(tj)
		}
		return out[i].OperationID > out[j].OperationID
	})
	return out, nil
}

func journalCommandSummary(hostID string, cmd *protocol.Command) (target, action string) {
	if cmd == nil {
		return "", ""
	}
	switch {
	case cmd.Power != nil:
		return cmd.Power.VMID, cmd.Power.Action
	case cmd.Cluster != nil:
		c := cmd.Cluster
		target = c.MemberHostID
		if target == "" {
			target = c.Membership.ClusterID
		}
		switch c.Action {
		case "maintenance":
			if c.Enabled {
				return target, "enter"
			}
			return target, "exit"
		case "host-power":
			if c.Power != nil {
				return target, c.Power.Action
			}
			return target, c.Action
		case "evacuate":
			if c.Evacuation != nil {
				return target, c.Evacuation.Action
			}
			return target, c.Action
		case "migrate", protocol.ClusterVMMigrateConfirmAction:
			if c.Migrate != nil {
				return c.Migrate.VMID, c.Action
			}
			return target, c.Action
		default:
			return target, c.Action
		}
	case cmd.ClusterRename != nil:
		return cmd.ClusterRename.ClusterID, "rename"
	case cmd.ClusterTagColour != nil:
		return cmd.ClusterTagColour.Tag, "colour"
	case cmd.ClusterHA != nil:
		return cmd.ClusterHA.ClusterID, "update"
	case cmd.ClusterHAApproval != nil:
		if cmd.ClusterHAApproval.Approve {
			return cmd.ClusterHAApproval.ApprovalID, "approve"
		}
		return cmd.ClusterHAApproval.ApprovalID, "dismiss"
	case cmd.VM != nil:
		return cmd.VM.ID, cmd.Kind
	case cmd.Storage != nil:
		return cmd.Storage.ID, cmd.Kind
	case cmd.StorageLifecycle != nil:
		return cmd.StorageLifecycle.RepositoryID, cmd.StorageLifecycle.Action
	case cmd.Network != nil:
		return cmd.Network.ID, cmd.Kind
	case cmd.Media != nil:
		return cmd.Media.ID, cmd.Kind
	case cmd.ManagementNetwork != nil:
		return cmd.ManagementNetwork.HostID, cmd.ManagementNetwork.Action
	case cmd.ImageUpdate != nil:
		return cmd.ImageUpdate.HostID, cmd.ImageUpdate.Action
	case cmd.SystemDiskReplace != nil:
		return cmd.SystemDiskReplace.HostID, "replace"
	default:
		return hostID, ""
	}
}
