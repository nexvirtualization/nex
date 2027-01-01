// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"cmp"
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// evacuationPlanner chooses where a host's VMs go from what the master already holds: the
// membership, the VM records, the repositories and networks with the access each member reported.
// Capacity of CPU and memory is not held on the master. The target's own admission decides it, and
// a refusal there makes the engine try the next host.
type evacuationPlanner struct {
	membership protocol.ClusterMembership
	storage    []protocol.StorageRegistration
	networks   []protocol.NetworkRegistration
	vms        map[string]clusterVMRecord
	// local are the host-local networks the master knows of: each exists on one host only.
	local map[string]evacuationLocalNetwork
	// count and dedicated are the VMs and dedicated memory (MiB) on each host, a VM on its way
	// counted at its target.
	count, dedicated map[string]int
}

type evacuationLocalNetwork struct{ hostID, name string }

func newEvacuationPlanner(s *Store, membership protocol.ClusterMembership, vms map[string]clusterVMRecord) (*evacuationPlanner, error) {
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	storage, checks := engine.AppliedStorage()
	if !managedVMChecksReady(checks) {
		return nil, errors.New("master storage observation is unavailable")
	}
	networks, err := engine.AppliedNetworks()
	if err != nil {
		return nil, errors.New("master network observation is unavailable")
	}
	local := map[string]evacuationLocalNetwork{}
	for _, network := range networks {
		if !protocol.IsClusterSharedNetwork(network) {
			local[network.ID] = evacuationLocalNetwork{hostID: network.HostID, name: network.Name}
		}
	}
	// Each member publishes its own registrations in its VM inventory, which is where the master learns
	// what a host-local network is called and that no other host has it.
	clusterVMMu.Lock()
	state, loadErr := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if loadErr != nil {
		return nil, errors.New("cluster VM ownership record is unavailable")
	}
	for hostID, inventory := range state.Inventory {
		for _, network := range inventory.Networks {
			if !protocol.IsClusterSharedNetwork(network) {
				local[network.ID] = evacuationLocalNetwork{hostID: hostID, name: network.Name}
			}
		}
	}
	p := &evacuationPlanner{membership: membership, storage: ClusterStorageMemberAccess(s, storage), networks: ClusterNetworkMemberAccess(s, networks),
		vms: vms, local: local, count: map[string]int{}, dedicated: map[string]int{}}
	for _, record := range vms {
		p.place(record, record.HostID)
		if pending := record.PendingMigration; pending != nil {
			p.count[record.HostID]--
			p.dedicated[record.HostID] -= evacuationDedicatedMiB(record)
			p.place(record, pending.TargetHostID)
		}
	}
	return p, nil
}

func evacuationDedicatedMiB(record clusterVMRecord) int {
	if record.Spec.Memory.Mode == "dedicated" {
		return record.Spec.Memory.SizeMiB
	}
	return 0
}

func (p *evacuationPlanner) place(record clusterVMRecord, host string) {
	p.count[host]++
	p.dedicated[host] += evacuationDedicatedMiB(record)
}

func (p *evacuationPlanner) storageName(id string) string {
	for _, registration := range p.storage {
		if registration.ID == id && registration.Name != "" {
			return registration.Name
		}
	}
	return id
}

// stays is why a VM is not moved at all: it is stopped and either keeps a disk on storage only its
// own host can reach, or no other host can take it. A host restart does not touch a stopped VM, so
// one that cannot move is left where it is and listed, never a reason to hold the evacuation. A
// running VM is always offered to the move engine, which says what it cannot do.
func (p *evacuationPlanner) stays(record clusterVMRecord) string {
	if record.State == "running" || record.State == "starting" {
		return ""
	}
	for _, disk := range record.Spec.Disks {
		if !clusterMigrationStorageShared(p.membership, p.storage, disk.StorageID) {
			return "This stopped VM keeps its disk " + disk.Name + " on storage " + p.storageName(disk.StorageID) + ", which only this host can reach, so it stays here."
		}
	}
	// A refusal about the VM or the moment (a pending snapshot, say) passes by itself: the run waits it out.
	if targets, why, vmLevel := p.candidates(record, nil); len(targets) == 0 && !vmLevel {
		return clusterEvacuationText("This stopped VM stays here: " + evacuationBlockedReason(nil, why))
	}
	return ""
}

// unreachable is why host cannot run the VM, from what the master already holds: a network that only
// the VM's own host has (a host-local registration, whose ID no other host knows), a shared network
// that leaves the host out or has not passed its check there, or an access error the master observed
// for that host. Otherwise a host the master has no observation of is left to the target's own
// admission, which decides in the end and makes the engine try the next host.
func (p *evacuationPlanner) unreachable(record clusterVMRecord, host string) error {
	for _, nic := range record.Spec.NICs {
		if local, ok := p.local[nic.NetworkID]; ok && local.hostID != host {
			return targetRefusal(errors.New(record.Spec.Name + " uses network " + local.name + ", which exists only on " + p.hostLabel(local.hostID)))
		}
	}
	for _, disk := range record.Spec.Disks {
		if !clusterMigrationStorageShared(p.membership, p.storage, disk.StorageID) {
			continue
		}
		for _, registration := range p.storage {
			if registration.ID != disk.StorageID {
				continue
			}
			for _, access := range registration.MemberAccess {
				if access.HostID == host && access.Error != "" && access.Error != clusterStorageAccessAwaiting {
					return targetRefusal(errors.New("host " + host + " cannot reach storage " + p.storageName(disk.StorageID) + ": " + access.Error))
				}
			}
		}
	}
	for _, nic := range record.Spec.NICs {
		i := slices.IndexFunc(p.networks, func(network protocol.NetworkRegistration) bool { return network.ID == nic.NetworkID })
		if i < 0 || !protocol.IsClusterSharedNetwork(p.networks[i]) {
			continue
		}
		if p.networks[i].Kind == "shared" {
			if err := sharedNetworkRefusal(p.membership, p.networks[i], host); err != nil {
				return err
			}
			continue
		}
		for _, access := range p.networks[i].MemberAccess {
			if access.HostID == host && access.Error != "" && access.Error != clusterNetworkAccessAwaiting {
				return targetRefusal(errors.New("host " + p.hostLabel(host) + " cannot use network " + p.networks[i].Name + ": " + access.Error))
			}
		}
	}
	return nil
}

// hostLabel is a host's name for an operator, its hostname when the membership records one.
func (p *evacuationPlanner) hostLabel(hostID string) string {
	if member, ok := clusterMemberByID(p.membership, hostID); ok && member.Hostname != "" {
		return member.Hostname
	}
	return hostID
}

// candidates are the hosts that can take the VM, fewest VMs and least dedicated memory first, minus
// the hosts that already refused it. why says what ruled the others out.
func (p *evacuationPlanner) candidates(record clusterVMRecord, refused []clusterEvacuationRefusal) (hosts []string, why string, vmLevel bool) {
	var reasons []string
	for _, member := range p.membership.Members {
		host := member.HostID
		if member.Status == "ejected" || host == record.HostID || slices.ContainsFunc(refused, func(r clusterEvacuationRefusal) bool { return r.HostID == host }) {
			continue
		}
		refusal := p.unreachable(record, host)
		if err := clusterVMMigrationRefusal(record, p.membership, p.storage, host, false); err != nil {
			refusal = err
		}
		if refusal != nil {
			// A refusal about the VM, not this host (a backup running, a pending snapshot, a move in
			// flight), is the same for every host and passes by itself: it is not blamed on a target.
			vmLevel = vmLevel || !errors.Is(refusal, errClusterVMMigrationTargetRefused)
		}
		switch {
		case refusal == nil:
			hosts = append(hosts, host)
		case !slices.Contains(reasons, refusal.Error()):
			reasons = append(reasons, refusal.Error())
		}
	}
	slices.SortFunc(hosts, func(a, b string) int {
		return cmp.Or(cmp.Compare(p.count[a], p.count[b]), cmp.Compare(p.dedicated[a], p.dedicated[b]), strings.Compare(a, b))
	})
	return hosts, strings.Join(reasons, "; "), vmLevel
}

// evacuationOrder puts running VMs first (their downtime is the one that matters), then by name.
func evacuationOrder(records []clusterVMRecord) []clusterVMRecord {
	ordered := slices.Clone(records)
	slices.SortFunc(ordered, func(a, b clusterVMRecord) int {
		return cmp.Or(cmp.Compare(boolRank(a.State != "running"), boolRank(b.State != "running")),
			strings.Compare(a.Spec.Name, b.Spec.Name), strings.Compare(a.VMID, b.VMID))
	})
	return ordered
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

// plan is what an evacuation of hostID would do now, VM by VM.
func (p *evacuationPlanner) plan(hostID string) []protocol.ClusterEvacuationVM {
	var onHost []clusterVMRecord
	for _, record := range p.vms {
		if record.HostID == hostID && record.ClusterID == p.membership.ClusterID {
			onHost = append(onHost, record)
		}
	}
	out := []protocol.ClusterEvacuationVM{}
	for _, record := range evacuationOrder(onHost) {
		v := protocol.ClusterEvacuationVM{VMID: record.VMID, Name: record.Spec.Name, WasRunning: record.State == "running", State: protocol.ClusterEvacuationVMBlocked}
		switch ob, stays := record.Evacuation, p.stays(record); {
		case record.PendingMigration != nil:
			v.Reason = "VM is being moved to host " + record.PendingMigration.TargetHostID + "; wait for that move to end."
		case ob != nil && ob.OriginHostID != hostID:
			v.Reason = "This VM was moved here by the evacuation of host " + ob.OriginHostID + " and is not back yet; return those VMs first."
		case stays != "":
			v.State, v.Reason = protocol.ClusterEvacuationVMStays, stays
		default:
			targets, why, _ := p.candidates(record, nil)
			if len(targets) == 0 {
				v.Reason = clusterEvacuationText(evacuationBlockedReason(nil, why))
				break
			}
			v.State, v.TargetHostID = protocol.ClusterEvacuationVMPending, targets[0]
			p.place(record, targets[0])
			p.count[hostID]--
			p.dedicated[hostID] -= evacuationDedicatedMiB(record)
		}
		out = append(out, v)
	}
	return out
}

// evacuationBlockedReason is Core's one sentence for a VM no host accepted: the single reason every
// host gave, or each host's own when they differ.
func evacuationBlockedReason(refused []clusterEvacuationRefusal, why string) string {
	var distinct, perHost []string
	for _, refusal := range refused {
		if !slices.Contains(distinct, refusal.Reason) {
			distinct = append(distinct, refusal.Reason)
		}
		perHost = append(perHost, refusal.HostID+": "+refusal.Reason)
	}
	if why != "" {
		if !slices.Contains(distinct, why) {
			distinct = append(distinct, why)
		}
		perHost = append(perHost, why)
	}
	switch {
	case len(distinct) == 0:
		return "No other host can run this VM."
	case len(refused) == 0:
		return why
	case len(distinct) == 1:
		return distinct[0]
	}
	return "No host accepted this VM: " + strings.Join(perHost, "; ")
}

// clusterEvacuationPreview is the plan an evacuation of hostID would follow now, with the running
// guests no evacuation can move. It changes and records nothing.
func clusterEvacuationPreview(ctx context.Context, s *Store, hostID string) (protocol.ClusterEvacuationPreview, error) {
	out := protocol.ClusterEvacuationPreview{HostID: hostID}
	membership, err := clusterEvacuationMaster(s)
	if err != nil {
		return out, err
	}
	member, err := clusterEvacuationHost(membership, hostID)
	if err != nil {
		return out, err
	}
	vms, err := loadClusterEvacuationVMs(s)
	if err != nil {
		return out, err
	}
	planner, err := newEvacuationPlanner(s, membership, vms)
	if err != nil {
		return out, err
	}
	out.VMs = planner.plan(hostID)
	// Running guests that are not cluster VMs (the Controller appliance, for one) keep running
	// where they are. A host that cannot say what runs on it adds nothing here.
	if status, statusErr := clusterUpdatePeerFactory(s).Status(ctx, member); statusErr == nil {
		for _, id := range status.RunningVMs {
			if record, ok := vms[id]; ok && record.HostID == hostID {
				continue
			}
			out.Guests = append(out.Guests, protocol.ClusterEvacuationVM{VMID: id, State: protocol.ClusterEvacuationVMStays, WasRunning: true,
				Reason: "This guest is not a cluster VM, so Core cannot move it. It keeps running on this host until you shut it down."})
		}
	}
	return out, nil
}

// ExecuteClusterEvacuationPreview answers a brokered evacuation-preview request.
func ExecuteClusterEvacuationPreview(ctx context.Context, s *Store, request protocol.ClusterRequest) protocol.ClusterResult {
	result := protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "failed", ObservedAt: time.Now().UTC()}
	if request.Valid() != nil || request.Action != protocol.ClusterEvacuationPreviewAction || request.HostID != s.State.HostID || request.ClusterID != s.State.ClusterID {
		result.Error = "This request was sent to the wrong host."
		return result
	}
	preview, err := clusterEvacuationPreview(ctx, s, request.MemberHostID)
	if err != nil {
		result.Error = resultError(err.Error())
		return result
	}
	result.Status, result.Evacuation = "succeeded", &preview
	return result
}

// ExecuteClusterEvacuate runs a relayed cluster-evacuate command on the master. Each action is a
// desired state: it answers once the evacuation is recorded (the moves follow on the master's own
// ticks), and repeating it is a success.
func ExecuteClusterEvacuate(ctx context.Context, s *Store, cmd protocol.Command) protocol.Result {
	result := protocol.Result{OperationID: cmd.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	v := cmd.Cluster
	if v == nil || v.Action != "evacuate" || v.Valid() != nil {
		result.Error = "evacuation command carries no evacuation request"
		return result
	}
	if v.Membership.MasterHostID != s.State.HostID {
		result.Error = "Only the cluster master can move VMs off a host."
		return result
	}
	// A rollout owns maintenance mode and the VMs of the host it is working on.
	if rollout, err := LoadClusterUpdate(s); err != nil || clusterUpdateActive(rollout) {
		result.Error = "A cluster update is running. Move VMs off this host after it ends."
		return result
	}
	// Held through the change, so a power request is not admitted between this check and it.
	hostPowerMu.Lock()
	defer hostPowerMu.Unlock()
	if membership, err := Membership(s); err == nil {
		if member, ok := clusterMemberByID(membership, v.MemberHostID); ok && member.Power != nil && member.Power.Active() {
			result.Error = "This host is shutting down or restarting. Wait for that to finish."
			return result
		}
	}
	var err error
	switch v.Evacuation.Action {
	case protocol.ClusterEvacuationEvacuate:
		err = evacuateCluster(ctx, s, v.MemberHostID, v.RequestID)
	case protocol.ClusterEvacuationReturn:
		err = returnCluster(ctx, s, v.MemberHostID, v.RequestID, v.Evacuation.ExitMaintenance)
	default:
		err = cancelClusterEvacuation(ctx, s, v.MemberHostID)
	}
	if err != nil {
		result.Error = resultError(err.Error())
		return result
	}
	result.Status = "succeeded"
	return result
}

// clusterEvacuationStatus derives the master's evacuations from the VM records' obligations.
func clusterEvacuationStatus(vms map[string]clusterVMRecord) []protocol.ClusterEvacuation {
	byOrigin := map[string][]clusterVMRecord{}
	for _, record := range vms {
		if ob := record.Evacuation; ob != nil {
			byOrigin[ob.OriginHostID] = append(byOrigin[ob.OriginHostID], record)
		}
	}
	var out []protocol.ClusterEvacuation
	for origin, records := range byOrigin {
		evacuation := protocol.ClusterEvacuation{HostID: origin, State: protocol.ClusterEvacuationDone, VMs: []protocol.ClusterEvacuationVM{}}
		returning, working, blocked := false, false, false
		for _, record := range evacuationOrder(records) {
			if len(evacuation.VMs) == protocol.ClusterEvacuationMaxVMs {
				break
			}
			v := evacuationVMView(record)
			returning = returning || record.Evacuation.Returning
			working = working || v.State == protocol.ClusterEvacuationVMPending || v.State == protocol.ClusterEvacuationVMMoving
			blocked = blocked || v.State == protocol.ClusterEvacuationVMBlocked
			evacuation.VMs = append(evacuation.VMs, v)
		}
		evacuation.Returning = returning
		switch {
		case blocked:
			evacuation.State = protocol.ClusterEvacuationNeedsAttention
			evacuation.Message = "Nothing was shut down. " + evacuationSummary(evacuation.VMs)
		case returning:
			evacuation.State = protocol.ClusterEvacuationReturning
		case working:
			evacuation.State = protocol.ClusterEvacuationMoving
		}
		out = append(out, evacuation)
	}
	slices.SortFunc(out, func(a, b protocol.ClusterEvacuation) int { return strings.Compare(a.HostID, b.HostID) })
	return out
}

func evacuationVMView(record clusterVMRecord) protocol.ClusterEvacuationVM {
	ob := record.Evacuation
	v := protocol.ClusterEvacuationVM{VMID: record.VMID, Name: record.Spec.Name, WasRunning: ob.WasRunning}
	switch pending := record.PendingMigration; {
	case ob.Stays != "":
		v.State, v.Reason = protocol.ClusterEvacuationVMStays, ob.Stays
	case ob.Blocked != "":
		v.State, v.Reason = protocol.ClusterEvacuationVMBlocked, ob.Blocked
	case pending != nil:
		v.State, v.TargetHostID, v.Reason = protocol.ClusterEvacuationVMMoving, pending.TargetHostID, ob.Waiting
	case ob.Returning:
		v.State, v.TargetHostID, v.Reason = protocol.ClusterEvacuationVMPending, ob.OriginHostID, ob.Waiting
	case record.HostID != ob.OriginHostID:
		v.State, v.TargetHostID = protocol.ClusterEvacuationVMMoved, record.HostID
	default:
		v.State, v.Reason = protocol.ClusterEvacuationVMPending, ob.Waiting
	}
	return v
}

// evacuationSummary is "name: reason" for each blocked VM.
func evacuationSummary(vms []protocol.ClusterEvacuationVM) string {
	var parts []string
	for _, v := range vms {
		if v.State == protocol.ClusterEvacuationVMBlocked {
			parts = append(parts, v.Name+": "+v.Reason)
		}
	}
	return strings.Join(parts, " ")
}

// ClusterEvacuationsForCluster is the master's evacuations as it reports them in inventory.
func ClusterEvacuationsForCluster(s *Store) []protocol.ClusterEvacuation {
	vms, err := loadClusterEvacuationVMs(s)
	if err != nil {
		return nil
	}
	return clusterEvacuationStatus(vms)
}
