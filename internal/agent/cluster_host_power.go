// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/nexupdate"
	"github.com/nexvirtualization/nex/internal/protocol"
)

var (
	hostPowerMu     sync.Mutex
	hostPowerTarget = callHostPowerTarget
	// Background pushes hold the single-flight slot almost continuously, so wait for the one in
	// flight instead of giving the whole tick up to it.
	hostPowerPush = pushReplicasWaitingForBusyWithin
)

const hostPowerGrace = 5 * time.Minute

func executeClusterHostPower(ctx context.Context, s *Store, cmd protocol.Command) protocol.Result {
	result := protocol.Result{OperationID: cmd.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	if v := cmd.Cluster; v == nil || v.Action != "host-power" || v.Valid() != nil || v.Membership.MasterHostID != s.State.HostID || !nexupdate.ValidRequestID(cmd.OperationID) {
		result.Error = "invalid cluster host power command"
	} else if err := startClusterHostPower(ctx, s, cmd.OperationID, *v); err != nil {
		result.Error = resultError(err.Error())
	} else {
		result.Status = "succeeded"
	}
	return result
}

func startClusterHostPower(ctx context.Context, s *Store, id string, cmd protocol.ClusterCommand) error {
	hostPowerMu.Lock()
	defer hostPowerMu.Unlock()
	clusterUpdateMu.Lock()
	defer clusterUpdateMu.Unlock()
	membership, err := clusterEvacuationMaster(s)
	if err != nil {
		return err
	}
	member, err := clusterEvacuationHost(membership, cmd.MemberHostID)
	if err != nil {
		return err
	}
	if p := member.Power; p != nil && p.RequestID == cmd.RequestID {
		if p.ID != id || p.Request != *cmd.Power {
			return errors.New("the host power request ID already names different input")
		}
		return nil
	}
	if err := checkHostPowerAdmissionExpiry(time.Now(), cmd.PowerExpiresAt); err != nil {
		return err
	}
	for _, host := range membership.Members {
		if host.Status == "ejected" {
			continue
		}
		if p := host.Power; p != nil && p.Active() && (host.HostID == member.HostID || !hostPowerShutdownAccepted(p)) {
			return errors.New("another host power request is in progress")
		}
	}
	if rollout, err := LoadClusterUpdate(s); err != nil || clusterUpdateActive(rollout) {
		return errors.New("finish the cluster update before powering a host")
	}
	if !cmd.Power.Forced() {
		if hostPowerStopsApps(membership) && !cmd.Power.AllowSwarmDowntime {
			return errors.New("confirm that applications on this host and Swarm scheduling may be interrupted")
		}
		vms, err := loadClusterEvacuationVMs(s)
		if err != nil {
			return err
		}
		for _, record := range vms {
			if ob := record.Evacuation; ob != nil && (record.HostID == member.HostID || ob.OriginHostID == member.HostID) {
				return errors.New("finish the existing evacuation or VM return before powering the host")
			}
		}
	}
	var bootID string
	// Protect the signed record on every ready peer before first admission.
	for _, host := range membership.Members {
		if host.Status == "ejected" {
			continue
		}
		if host.Status != "ready" {
			return errors.New("finish admitting cluster members before starting a host power request")
		}
		if host.HostID != member.HostID && hostPowerShutdownAccepted(host.Power) {
			// This host already proved it could read the power record before dispatch.
			continue
		}
		work, cancel := context.WithTimeout(ctx, 15*time.Second)
		status, err := hostPowerTarget(work, s, host, nil, hostPowerReserveState)
		cancel()
		if err != nil || status.BootID == "" {
			return errors.New("host " + clusterMemberName(host) + " must answer with host power support in every Core boot slot before starting")
		}
		if host.HostID == member.HostID {
			if status.LocalPowerActive {
				return errors.New("a host-local power action is already in progress")
			}
			bootID = status.BootID
		}
	}
	p := protocol.HostPower{ID: id, RequestID: cmd.RequestID, Request: *cmd.Power, BootID: bootID, Stage: "plan"}
	if member.Power != nil {
		p.InventoryFence = member.Power.InventoryFence
	}
	p.HeldMaintenance = !p.Forced() && !member.Maintenance
	if p.Forced() {
		p.Stage = "dispatch"
	}
	return saveHostPower(s, membership, member, p, cmd.PowerExpiresAt)
}

// hostPowerStopsApps reports whether stopping Docker may stop applications: installed ones, or
// removed ones whose stacks Core is still clearing.
func hostPowerStopsApps(m protocol.ClusterMembership) bool {
	return m.Apps != nil && len(m.Apps.Applications)+len(m.Apps.Removals) != 0
}

func hostPowerShutdownAccepted(p *protocol.HostPower) bool {
	return p != nil && p.Stage == "waiting" && (p.Request.Action == "shutdown" || p.Request.Action == "force-shutdown")
}

// saveHostPower replaces the exact observed record and updates maintenance with it. An
// admission surviving a membership change must be rechecked against the new authority.
func saveHostPower(s *Store, membership protocol.ClusterMembership, member protocol.ClusterMember, p protocol.HostPower, admissionExpiry time.Time) error {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil {
		return err
	}
	if err = clusterAuthorityWritable(state); err != nil {
		return err
	}
	if state.Membership.MasterHostID != s.State.HostID || state.Membership.Generation != membership.Generation {
		return errors.New("cluster membership changed while recording host power")
	}
	for i := range state.Membership.Members {
		host := &state.Membership.Members[i]
		if host.HostID != member.HostID || host.Status != "ready" {
			continue
		}
		if host.Power == nil != (member.Power == nil) || host.Power != nil && *host.Power != *member.Power || host.Maintenance != member.Maintenance {
			return errors.New("host power or maintenance changed")
		}
		if !admissionExpiry.IsZero() {
			if err := checkHostPowerAdmissionExpiry(time.Now(), admissionExpiry); err != nil {
				return err
			}
		}
		if host.Power != nil && host.Power.Active() && !p.Active() && !p.Forced() {
			p.InventoryFence = p.ID
		}
		host.Power = &p
		if p.HeldMaintenance {
			if p.Active() && !host.Maintenance {
				host.Maintenance, host.MaintenanceSince = true, time.Now().UTC()
			} else if !p.Active() {
				host.Maintenance, host.MaintenanceSince = false, time.Time{}
			}
		}
		return saveClusterPeer(s, state)
	}
	return errors.New("the selected host is no longer ready")
}

func advanceClusterHostPower(ctx context.Context, s *Store) {
	hostPowerMu.Lock()
	defer hostPowerMu.Unlock()
	membership, err := clusterEvacuationMaster(s)
	if err != nil {
		return
	}
	for _, member := range membership.Members {
		if member.Power == nil || !member.Power.Active() || member.Status != "ready" {
			continue
		}
		work, cancel := context.WithTimeout(ctx, 30*time.Second)
		next := hostPowerAdvance(work, s, membership, member)
		cancel()
		if next != *member.Power {
			_ = saveHostPower(s, membership, member, next, time.Time{})
		}
	}
}

func hostPowerAdvance(ctx context.Context, s *Store, membership protocol.ClusterMembership, member protocol.ClusterMember) protocol.HostPower {
	p := *member.Power
	mode := hostPowerBoot
	if !p.Forced() && p.Stage != "waiting" && p.Stage != "uncertain" {
		mode = hostPowerWorkloads
	}
	status, err := hostPowerTarget(ctx, s, member, nil, mode)
	if err != nil || status.BootID == "" {
		if p.Stage == "waiting" {
			p.Message = "Power action accepted. The host is unreachable."
		}
		return p
	}
	if status.BootID != p.BootID {
		p.InventoryFence = p.ID
		if status.DispatchID == p.ID && (status.Stage == "accepted" || status.Stage == "dispatching") {
			p.Stage, p.Message = "complete", "The host reported a new boot."
		} else {
			p.Stage, p.Message = "failed", "The host restarted before all its VMs were moved off."
		}
		return p
	}
	if p.Stage == "dispatch" && status.DispatchID == p.ID {
		switch status.Stage {
		case "failed", "accepted", "dispatching":
			return hostPowerStepResult(p, status)
		}
	}
	if p.Stage == "waiting" {
		p.Message = "Power action accepted. Waiting for the host to shut down or restart."
		return p
	}
	if p.Stage == "uncertain" {
		return p
	}
	if status.LocalPowerActive {
		p.Stage, p.Message = "failed", "A host-local power action is already in progress."
		return p
	}
	if !p.Forced() && !member.Maintenance {
		p.Stage, p.Message = "failed", "Maintenance ended before the host was drained."
		return p
	}
	if !p.Forced() && hostPowerStopsApps(membership) && !p.Request.AllowSwarmDowntime {
		p.Stage, p.Message = "failed", "Confirm that applications on this host may be interrupted before powering it off or restarting it."
		return p
	}
	if !p.Forced() && !status.VMsKnown {
		p.Message = "Waiting for the host to report its running VMs."
		return p
	}
	if p.Stage == "plan" || p.Stage == "move" {
		next, err := prepareHostPowerVMs(s, membership.HA, member.HostID, p.ID, p.Stage == "plan", status.Running)
		if err != nil {
			p.Message = clusterEvacuationText(err.Error())
		} else {
			p.Stage, p.Message = next, ""
			if next == "drain" {
				p.DrainDeadline = time.Now().UTC().Add(hostPowerGrace)
			}
		}
		return p
	}
	if p.Stage == "drain" && len(status.Running) == 0 {
		p.Stage, p.Message = "dispatch", ""
		return p
	}
	if p.Stage == "drain" && time.Now().After(p.DrainDeadline) {
		p.Stage, p.Message = "failed", "VMs did not stop gracefully. The host was left on."
		return p
	}
	if !p.Forced() {
		if p.Stage == "dispatch" && len(status.Running) > 0 {
			p.Stage, p.DrainDeadline = "drain", time.Now().UTC().Add(hostPowerGrace)
			return p
		}
		if err := checkHostPowerVMWork(s, member.HostID); err != nil {
			p.Message = clusterEvacuationText(err.Error())
			return p
		}
		if p.Stage == "dispatch" {
			_, err := changeClusterVMs(s, func(vms map[string]clusterVMRecord) bool {
				changed := false
				for id, record := range vms {
					if record.HostID == member.HostID && record.State == "running" {
						record.State = "stopped"
						vms[id], changed = record, true
					}
				}
				return changed
			})
			if err != nil {
				p.Message = "Could not save which VMs are stopped, so the power action was not sent."
				return p
			}
		}
	}
	if err := hostPowerPush(ctx, s, clusterEvacuationReplicaPushTO); err != nil {
		p.Message = "Waiting to share the power request with the other hosts: " + clusterEvacuationText(err.Error())
		return p
	}
	status, err = hostPowerTarget(ctx, s, member, &p, hostPowerBoot)
	if err != nil {
		p.Message = clusterEvacuationText(err.Error())
		return p
	}
	return hostPowerStepResult(p, status)
}

func hostPowerStepResult(p protocol.HostPower, status hostPowerTargetStatus) protocol.HostPower {
	p.Message = status.Message
	switch status.Stage {
	case "failed":
		p.Stage = "failed"
		if p.Message == "" {
			p.Message = "The host refused the power action."
		}
	case "accepted":
		p.Stage = "waiting"
	case "dispatching":
		p.Stage = "uncertain"
		p.Message = "The host stopped answering while starting the power action. Nex will not send it again."
	default:
		if p.Stage == "dispatch" && len(status.Running) > 0 && !p.Forced() {
			p.Stage, p.DrainDeadline = "drain", time.Now().UTC().Add(hostPowerGrace)
		}
	}
	return p
}

func hostPowerHAPolicy(ha *protocol.ClusterHA, record clusterVMRecord) (clusterHACover, bool) {
	if ha == nil || !ha.Enabled {
		return clusterHACover{}, false
	}
	return effectiveClusterHAPolicy(*ha, record)
}

func prepareHostPowerVMs(s *Store, ha *protocol.ClusterHA, host, operation string, initial bool, running []string) (string, error) {
	if initial {
		if err := checkHostPowerVMWork(s, host); err != nil {
			return "", err
		}
		_, err := changeClusterVMs(s, func(vms map[string]clusterVMRecord) bool {
			changed := false
			for id, record := range vms {
				if record.HostID == host && record.Evacuation == nil && record.State == "running" && slices.Contains(running, id) {
					if _, covered := hostPowerHAPolicy(ha, record); !covered {
						continue
					}
					record.Evacuation = &clusterVMEvacuation{ID: operation, OriginHostID: host, WasRunning: true, PowerDrain: true}
					vms[id], changed = record, true
				}
			}
			return changed
		})
		return "move", err
	}
	vms, err := loadClusterEvacuationVMs(s)
	if err != nil {
		return "", err
	}
	for _, record := range vms {
		if ob := record.Evacuation; ob != nil && ob.ID == operation && ob.PowerDrain && (record.PendingMigration != nil || ob.Blocked == "" && ob.Stays == "") {
			return "move", nil
		}
	}
	_, err = changeClusterVMs(s, func(vms map[string]clusterVMRecord) bool {
		changed := false
		for id, record := range vms {
			if ob := record.Evacuation; ob != nil && ob.ID == operation && ob.PowerDrain {
				record.Evacuation = nil
				vms[id], changed = record, true
			}
		}
		return changed
	})
	return "drain", err
}

func checkHostPowerVMWork(s *Store, host string) error {
	vms, err := loadClusterEvacuationVMs(s)
	if err != nil {
		return err
	}
	for _, record := range vms {
		if p := record.PendingMigration; p != nil && (p.SourceHostID == host || p.TargetHostID == host) {
			return errors.New("waiting for an in-progress VM move")
		}
		if record.HostID != host {
			continue
		}
		if err := clusterVMMigrationBusy(record); err != nil {
			return err
		}
		if record.PendingUpdate != nil || record.PendingSnapshot != nil || record.PendingRecovery != nil ||
			record.PendingStartOperationID != "" {
			return errors.New("waiting for in-progress VM maintenance")
		}
	}
	clusterBackupAuthorityMu.Lock()
	runs, err := listClusterBackupRuns(s)
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		return errors.New("backup run history is unavailable")
	}
	for _, run := range runs {
		if run.Status == "pending" && (run.HostID == host || vms[run.VMID].HostID == host || vms[run.NewVMID].HostID == host) {
			return errors.New("waiting for in-progress backup or restore work")
		}
	}
	return nil
}
