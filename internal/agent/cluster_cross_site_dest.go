// SPDX-License-Identifier: AGPL-3.0-only
package agent

// The destination master's part of a cross-site move: the read-only plan that suggests where the
// VM's disks and interfaces go, the durable incoming reservation, and the commit that makes the
// VM a normal VM of this cluster owned by the target host.

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// crossSitePlanned is the destination master's answer for one VM: what it would do, and the
// definition and file targets that would carry it out.
type crossSitePlanned struct {
	plan     protocol.CrossSitePlan
	spec     protocol.VMCreateSpec
	targets  []protocol.CrossSiteFileTarget
	blockers []string
}

func (p *crossSitePlanned) block(format string, args ...any) {
	p.blockers = append(p.blockers, fmt.Sprintf(format, args...))
}

// crossSiteDestinationPlan checks the VM described by source against this cluster and its target
// host and chooses storage and networks. storageMap and networkMap are the operator's overrides,
// by source ID. It changes nothing; every refusal is a blocker in Core's words.
func crossSiteDestinationPlan(ctx context.Context, s *Store, membership protocol.ClusterMembership, request protocol.CrossSiteRequest) (out crossSitePlanned) {
	source, hostID := *request.Source, request.DestinationHostID
	out = crossSitePlanned{plan: protocol.CrossSitePlan{ClusterID: membership.ClusterID, HostID: hostID, CoreVersion: clusterVMCoreVersion}}
	defer func() { out.plan.Blockers = out.blockers }()
	member, ok := clusterMemberByID(membership, hostID)
	switch {
	case !ok || member.Status != "ready":
		out.block("Host %s is not a ready member of this cluster.", hostID)
		return out
	case source.ClusterID == membership.ClusterID:
		out.block("The destination is the VM's own cluster; move it to a host of this cluster instead.")
		return out
	}
	out.plan.Hostname = member.Hostname
	if err := crossSiteDestinationVMFree(s, membership, source.VM); err != nil {
		out.block("%s", placementError(err))
		return out
	}
	reply, err := crossSiteHostCall(ctx, s, membership, hostID, crossSiteStep{Step: "plan", OperationID: crossSiteProbeOperation(source.VM.ID), VMID: source.VM.ID, Spec: &source.VM, SourceCPU: source.CPUXML})
	if err != nil {
		if errors.Is(err, errCrossSiteHostUnreachable) {
			out.block("Host %s did not answer. Check that it is running and reachable from this cluster's master.", hostID)
		} else {
			out.block("Host %s cannot take the VM: %s", hostID, placementError(err))
		}
		return out
	}
	if reply.Maintenance {
		out.block("Host %s is in maintenance mode.", hostID)
	}
	out.plan.CoreVersion = cmpOr(reply.CoreVersion, clusterVMCoreVersion)
	// Shared LVM is a copy target of local-disk moves only; cross-site places disks as image files
	// (vmhost.MigrationDiskPaths), so a shared-LVM registration is not offered.
	files := slices.DeleteFunc(slices.Clone(reply.Storage), func(m vmhost.MigrationStorage) bool { return protocol.IsSharedLVM(m.Registration) })
	storage := crossSiteChooseStorage(&out, source, files, request.StorageMap)
	applied, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedNetworks()
	networks := slices.DeleteFunc(reply.Networks, func(n protocol.NetworkRegistration) bool {
		return n.Kind == "shared" && (err != nil || !currentSharedNetwork(applied, n) || sharedBridgePlacement(s, membership, hostID, n) != nil)
	})
	network := crossSiteChooseNetworks(&out, source, networks, request.NetworkMap)
	crossSiteChooseMACs(s, &out, source)
	out.plan.TotalBytes = source.TotalBytes
	if reply.CPUVerdict != "" {
		out.plan.Notices = append(out.plan.Notices, "The destination host's processor does not provide everything of the guest's current CPU ("+reply.CPUVerdict+"). The guest sees the destination host's CPU when it starts.")
	}
	if len(source.Media) != 0 {
		out.plan.Notices = append(out.plan.Notices, "The install media ("+strings.Join(source.Media, ", ")+") is ejected: media belongs to its own cluster.")
	}
	out.plan.Notices = append(out.plan.Notices, "Guest IP addresses, DNS records and firewall rules are not changed by the move. Update them if the destination network uses other addresses.")
	if policies, listErr := ListClusterBackupPolicies(s); listErr == nil {
		for _, policy := range policies {
			if policy.Enabled && !policy.Paused {
				out.plan.BackupPolicies = append(out.plan.BackupPolicies, protocol.CrossSiteChoice{ID: policy.ID, Name: policy.Name})
			}
		}
	}
	if len(out.blockers) != 0 {
		out.plan.Blockers = out.blockers
		return out
	}
	spec, err := crossSiteDestinationSpec(source, hostID, membership.ClusterID, storage, network, out.plan.NICs)
	if err != nil {
		out.block("%s", placementError(err))
		out.plan.Blockers = out.blockers
		return out
	}
	out.spec = spec
	if out.targets, err = crossSiteFileTargets(source, spec.Folder, storage); err != nil {
		out.block("%s", placementError(err))
		out.plan.Blockers = out.blockers
		return out
	}
	admit := clusterVMMigrateStep{Step: "admit", OperationID: crossSiteProbeOperation(source.VM.ID), VMID: spec.ID, Spec: &spec, SnapshotMediaArtifactIDs: []string{}}
	if _, err = clusterVMMigrateCall(ctx, s, membership, hostID, admit); err != nil {
		out.block("Host %s refused the VM: %s", hostID, placementError(err))
	}
	out.plan.Blockers = out.blockers
	return out
}

func cmpOr(value, fallback string) string {
	if value != "" {
		return value
	}
	return fallback
}

// crossSiteProbeOperation names the operation a read-only check runs under on the target host.
func crossSiteProbeOperation(vmID string) string { return "xsite-check-" + vmID[:8] }

// crossSiteDestinationVMFree refuses a VM ID or name this cluster already holds, or has promised
// to another transfer.
func crossSiteDestinationVMFree(s *Store, membership protocol.ClusterMembership, spec protocol.VMCreateSpec) error {
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return errors.New("this cluster's VM records cannot be read")
	}
	if _, exists := state.VMs[spec.ID]; exists {
		return errors.New("a VM with this ID already exists in cluster " + membership.ClusterID + "; a VM cannot be moved onto itself")
	}
	for _, inv := range state.Inventory {
		if slices.ContainsFunc(inv.VMs, func(vm protocol.VMCreateSpec) bool { return vm.ID == spec.ID }) {
			return errors.New("a host of cluster " + membership.ClusterID + " already defines a VM with this ID")
		}
	}
	named := func(other protocol.VMCreateSpec) error {
		if other.ID != spec.ID && other.Name == spec.Name {
			return errors.New("cluster " + membership.ClusterID + " already has a VM named " + spec.Name + ". Rename one of the two VMs before moving this one")
		}
		return nil
	}
	for _, record := range state.VMs {
		if err := named(record.Spec); err != nil {
			return err
		}
	}
	for _, inv := range state.Inventory {
		for _, vm := range inv.VMs {
			if err := named(vm); err != nil {
				return err
			}
		}
	}
	clusterCrossSiteMu.Lock()
	incoming, _ := loadCrossSiteIncomingLocked(s)
	clusterCrossSiteMu.Unlock()
	for _, in := range incoming.Transfers {
		if crossSiteLive(in) {
			if err := named(in.Spec); err != nil {
				return err
			}
		}
	}
	return nil
}

// crossSiteChosenStorage is the destination registration chosen for each source storage ID.
type crossSiteChosenStorage map[string]vmhost.MigrationStorage

// crossSiteChooseStorage maps each storage the VM's disks use to a registration of the target host:
// the operator's override when it is usable, otherwise one of the same kind, then the one with the
// most free space, provided it has room for what is copied there.
func crossSiteChooseStorage(out *crossSitePlanned, source protocol.CrossSiteSourceAnswer, candidates []vmhost.MigrationStorage, override map[string]string) crossSiteChosenStorage {
	chosen := crossSiteChosenStorage{}
	need := map[string]int64{}
	kind := map[string]string{}
	for _, disk := range source.Disks {
		need[disk.StorageID] += disk.Bytes
		kind[disk.StorageID] = disk.StorageKind
	}
	free := map[string]int64{}
	var offered []protocol.CrossSiteChoice
	for _, candidate := range candidates {
		free[candidate.Registration.ID] = int64(candidate.FreeBytes)
		offered = append(offered, protocol.CrossSiteChoice{ID: candidate.Registration.ID, Name: candidate.Registration.Name, Kind: candidate.Registration.Kind, FreeBytes: int64(candidate.FreeBytes)})
	}
	slices.SortFunc(offered, func(a, b protocol.CrossSiteChoice) int { return strings.Compare(a.Name+a.ID, b.Name+b.ID) })
	out.plan.StorageMap = map[string]string{}
	for _, id := range crossSiteSortedKeys(need) {
		ordered := slices.Clone(candidates)
		slices.SortStableFunc(ordered, func(a, b vmhost.MigrationStorage) int {
			sameA, sameB := a.Registration.Kind == kind[id], b.Registration.Kind == kind[id]
			switch {
			case sameA != sameB && sameA:
				return -1
			case sameA != sameB:
				return 1
			case a.FreeBytes != b.FreeBytes && a.FreeBytes > b.FreeBytes:
				return -1
			case a.FreeBytes != b.FreeBytes:
				return 1
			}
			return strings.Compare(a.Registration.Name+a.Registration.ID, b.Registration.Name+b.Registration.ID)
		})
		if want := override[id]; want != "" {
			if i := slices.IndexFunc(ordered, func(m vmhost.MigrationStorage) bool { return m.Registration.ID == want }); i >= 0 {
				ordered = []vmhost.MigrationStorage{ordered[i]}
			} else {
				out.block("Storage %s is not usable on host %s.", want, out.plan.HostID)
				continue
			}
		}
		placed := false
		for _, candidate := range ordered {
			if free[candidate.Registration.ID] < need[id] {
				continue
			}
			free[candidate.Registration.ID] -= need[id]
			chosen[id] = candidate
			out.plan.StorageMap[id] = candidate.Registration.ID
			placed = true
			break
		}
		if !placed {
			out.block("No storage on host %s has room for %s of disks from storage %s.", out.plan.HostID, crossSiteBytesText(need[id]), id)
		}
	}
	for _, disk := range source.Disks {
		row := protocol.CrossSitePlanDisk{Name: disk.Name, SourceStorageID: disk.StorageID, Bytes: disk.Bytes, Candidates: offered}
		if registration, ok := chosen[disk.StorageID]; ok {
			row.StorageID = registration.Registration.ID
		}
		out.plan.Disks = append(out.plan.Disks, row)
	}
	return chosen
}

// crossSiteChooseNetworks maps each network the VM's interfaces use to a network of the target
// host: the operator's override when usable, otherwise the same name and VLAN, then the same VLAN,
// then the first by name. Equal names prove nothing about connectivity, so the operator sees and
// confirms the choice.
func crossSiteChooseNetworks(out *crossSitePlanned, source protocol.CrossSiteSourceAnswer, networks []protocol.NetworkRegistration, override map[string]string) map[string]string {
	var usable []protocol.NetworkRegistration
	for _, network := range networks {
		if !network.Tombstone {
			usable = append(usable, network)
		}
	}
	slices.SortFunc(usable, func(a, b protocol.NetworkRegistration) int { return strings.Compare(a.Name+a.ID, b.Name+b.ID) })
	offered := make([]protocol.CrossSiteChoice, len(usable))
	for i, network := range usable {
		offered[i] = protocol.CrossSiteChoice{ID: network.ID, Name: network.Name, Kind: network.Kind}
	}
	mapping := map[string]string{}
	out.plan.NetworkMap = map[string]string{}
	for _, nic := range source.NICs {
		if _, done := mapping[nic.NetworkID]; done {
			continue
		}
		pick := ""
		if want := override[nic.NetworkID]; want != "" {
			if slices.ContainsFunc(usable, func(n protocol.NetworkRegistration) bool { return n.ID == want }) {
				pick = want
			} else {
				out.block("Network %s is not usable on host %s.", want, out.plan.HostID)
				continue
			}
		}
		for _, match := range []func(protocol.NetworkRegistration) bool{
			func(n protocol.NetworkRegistration) bool { return n.Name == nic.NetworkName && n.VLAN == nic.VLAN },
			func(n protocol.NetworkRegistration) bool { return nic.VLAN != 0 && n.VLAN == nic.VLAN },
			func(protocol.NetworkRegistration) bool { return true },
		} {
			if pick != "" {
				break
			}
			if i := slices.IndexFunc(usable, match); i >= 0 {
				pick = usable[i].ID
			}
		}
		if pick == "" {
			out.block("Host %s has no network the VM's interface on %s can connect to.", out.plan.HostID, cmpOr(nic.NetworkName, nic.NetworkID))
			continue
		}
		mapping[nic.NetworkID] = pick
		out.plan.NetworkMap[nic.NetworkID] = pick
	}
	for i, nic := range source.NICs {
		out.plan.NICs = append(out.plan.NICs, protocol.CrossSitePlanNIC{Index: i, SourceNetworkID: nic.NetworkID, NetworkID: mapping[nic.NetworkID], MAC: nic.MAC, MACKept: true, Candidates: offered})
	}
	return mapping
}

// crossSiteChooseMACs keeps each interface's MAC address unless another VM of this cluster, or an
// arriving one, already uses it; the interface then gets a new one.
func crossSiteChooseMACs(s *Store, out *crossSitePlanned, source protocol.CrossSiteSourceAnswer) {
	taken := map[string]string{}
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		out.block("This cluster's VM records cannot be read.")
		return
	}
	note := func(spec protocol.VMCreateSpec) {
		for _, mac := range crossSiteMACs(spec) {
			taken[mac] = spec.Name
		}
	}
	for _, record := range state.VMs {
		note(record.Spec)
	}
	for _, inv := range state.Inventory {
		for _, vm := range inv.VMs {
			note(vm)
		}
	}
	clusterCrossSiteMu.Lock()
	incoming, _ := loadCrossSiteIncomingLocked(s)
	clusterCrossSiteMu.Unlock()
	for _, in := range incoming.Transfers {
		if in.VMID != source.VM.ID && crossSiteLive(in) {
			note(in.Spec)
		}
	}
	for i := range out.plan.NICs {
		row := &out.plan.NICs[i]
		mac := strings.ToLower(row.MAC)
		holder, clash := taken[mac]
		if !clash {
			taken[mac] = source.VM.Name
			continue
		}
		row.MACKept, row.MACCollision = false, holder
		for {
			var b [3]byte
			if _, err := rand.Read(b[:]); err != nil {
				out.block("A new MAC address cannot be generated.")
				return
			}
			next := fmt.Sprintf("52:54:00:%02x:%02x:%02x", b[0], b[1], b[2])
			if _, used := taken[next]; !used {
				row.MAC, taken[next] = next, source.VM.Name
				break
			}
		}
		out.plan.Notices = append(out.plan.Notices, fmt.Sprintf("Interface %d's MAC address %s is already used by VM %s here, so it gets a new one (%s). The guest sees a new network card.", i+1, mac, holder, row.MAC))
	}
}

// crossSiteDestinationSpec is the definition the VM has in this cluster: the same ID and name,
// the target host, the mapped storage and networks and explicit MAC addresses, and no media.
func crossSiteDestinationSpec(source protocol.CrossSiteSourceAnswer, hostID, clusterID string, storage crossSiteChosenStorage, networks map[string]string, nics []protocol.CrossSitePlanNIC) (protocol.VMCreateSpec, error) {
	spec := source.VM
	spec.ClusterID, spec.HostID = clusterID, hostID
	// Every disk is copied, so the VM takes the first of its folder names no chosen storage holds.
	var err error
	if spec.Folder, err = vmhost.FreeFolderOn(storage, spec.Folder); err != nil {
		return spec, err
	}
	spec.Disks = slices.Clone(spec.Disks)
	for i := range spec.Disks {
		chosen, ok := storage[spec.Disks[i].StorageID]
		if !ok {
			return spec, errors.New("disk " + spec.Disks[i].Name + " has no destination storage")
		}
		spec.Disks[i].StorageID = chosen.Registration.ID
	}
	spec.NICs = slices.Clone(spec.NICs)
	for i := range spec.NICs {
		network, ok := networks[spec.NICs[i].NetworkID]
		if !ok || i >= len(nics) {
			return spec, errors.New("interface " + fmt.Sprint(i+1) + " has no destination network")
		}
		spec.NICs[i].NetworkID, spec.NICs[i].MAC = network, nics[i].MAC
	}
	spec.MediaID, spec.DriversMediaID, spec.StartAfterCreate = "", "", false
	spec.Revision = source.VM.Revision + 1
	return spec, protocol.ValidateVMSpec(spec)
}

// crossSiteFileTargets places every file of the copy on the target host: each disk layer beside the
// others in the chosen storage, each layer rebased onto the next. Firmware files get their staging
// target when the receiving host reserves them.
func crossSiteFileTargets(source protocol.CrossSiteSourceAnswer, folder string, chosen crossSiteChosenStorage) ([]protocol.CrossSiteFileTarget, error) {
	vm := source.VM
	vm.Folder = folder
	layers := map[int]int{}
	for _, file := range source.Files {
		if file.Kind == "disk" {
			layers[file.Disk] = max(layers[file.Disk], file.Layer+1)
		}
	}
	paths := map[int][]string{}
	for disk, count := range layers {
		registration, ok := chosen[source.Disks[disk].StorageID]
		if !ok {
			return nil, errors.New("disk " + source.Disks[disk].Name + " has no destination storage")
		}
		var err error
		if paths[disk], err = vmhost.MigrationDiskPaths(registration.Registration, vm, disk, count); err != nil {
			return nil, err
		}
	}
	targets := make([]protocol.CrossSiteFileTarget, 0, len(source.Files))
	for _, file := range source.Files {
		target := protocol.CrossSiteFileTarget{Index: file.Index, Format: file.Format, Size: file.Bytes}
		if file.Kind == "disk" {
			chain := paths[file.Disk]
			target.Target = chain[file.Layer]
			if file.Layer+1 < len(chain) {
				target.BackingTarget = chain[file.Layer+1]
			}
		}
		targets = append(targets, target)
	}
	return targets, nil
}

func crossSiteSortedKeys(m map[string]int64) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

func crossSiteBytesText(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%d bytes", n)
}

// crossSiteAccept makes the durable incoming reservation: it re-checks the plan, reserves the
// files on the target host and issues the credentials. A retry of the same request answers the
// same transfer with fresh credentials; the earlier ones stop working. A retry once that transfer
// is no longer live starts another (crossSiteTransferFor).
func crossSiteAccept(ctx context.Context, s *Store, request protocol.ClusterRequest) protocol.ClusterResult {
	result := protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "failed", ObservedAt: time.Now().UTC()}
	membership, err := crossSiteMaster(s)
	if err != nil {
		result.Error = placementError(err)
		return result
	}
	body := *request.CrossSite
	source := *body.Source
	if len(source.Blockers) != 0 {
		result.Error = "The source cluster refused the move: " + source.Blockers[0]
		return result
	}
	planned := crossSiteDestinationPlan(ctx, s, membership, body)
	if len(planned.blockers) != 0 {
		result.Error = planned.blockers[0]
		return result
	}
	controlOrigin, controlPin, err := crossSiteHostOrigin(membership, s.State.HostID, s.State.HostID)
	if err != nil {
		result.Error = placementError(err)
		return result
	}
	receiverOrigin, receiverPin, err := crossSiteHostOrigin(membership, s.State.HostID, body.DestinationHostID)
	if err != nil {
		result.Error = placementError(err)
		return result
	}
	token, tokenSHA, err := crossSiteToken()
	if err != nil {
		result.Error = "A transfer credential could not be generated."
		return result
	}
	now := time.Now().UTC()
	expires := now.Add(crossSiteReservationFor(source.TotalBytes))
	// Accepts of one VM are serialized from superseding the others to the target's answer, so an
	// accept never discards the reservation of one still waiting for its answer, and an accept that
	// reuses its request's transfer finds the target's reservation the first one made, or none to
	// renew. Accepts of other VMs do not wait for it.
	unlock, err := crossSiteAcceptLock(ctx, source.VM.ID)
	if err != nil {
		result.Error = placementError(err)
		return result
	}
	defer unlock()
	if err = crossSiteSupersede(ctx, s, request.RequestID, source.VM.ID, membership.Generation); err != nil {
		result.Error = placementError(err)
		return result
	}
	// The reservation's owner exists, on every authority replica, before the target reserves: a
	// reservation whose answer is lost, or whose master fails, is then reclaimed by the record's
	// cancel or expiry.
	in := crossSiteIncoming{RequestID: request.RequestID, TokenSHA256: tokenSHA, VMID: source.VM.ID,
		SourceClusterID: source.ClusterID, SourceHostID: source.HostID, TargetHostID: body.DestinationHostID, Spec: planned.spec,
		SpecSHA256: source.SpecSHA256, StorageMap: planned.plan.StorageMap, NetworkMap: planned.plan.NetworkMap, Files: planned.targets,
		SourceFiles: source.Files, TotalBytes: source.TotalBytes, Stage: crossSiteReserved, CreatedAt: now, ExpiresAt: expires}
	renew, err := crossSiteAdmit(ctx, s, &in, membership.Generation)
	if err == nil {
		err = pushReplicasWaitingForBusy(ctx, s)
	}
	if err != nil {
		result.Error = placementError(err)
		return result
	}
	if rechecked, err := crossSiteRecheck(s, in, membership.Generation); err != nil {
		result.Error = placementError(err)
		return result
	} else if rechecked.Stage != crossSiteReserved {
		result.Error = "the transfer was cancelled before the target host reserved it; ask again"
		return result
	}
	transferID := in.TransferID
	// A transfer the request reuses is only renewed: one the target no longer holds ended there,
	// whatever an older record says, and the next accept takes a new transfer.
	reply, err := crossSiteHostCall(ctx, s, membership, body.DestinationHostID, crossSiteStep{Step: "reserve", OperationID: crossSiteProbeOperation(source.VM.ID), TransferID: transferID,
		VMID: source.VM.ID, Targets: planned.targets, SourceFiles: source.Files, ExpiresAt: expires, Renew: renew})
	if err != nil {
		_, _ = crossSiteCancelIncoming(ctx, s, in, membership.Generation)
		result.Error = "Host " + body.DestinationHostID + " could not reserve the copy: " + placementError(err)
		return result
	}
	if err = crossSiteSaveReserved(s, in, membership.Generation, reply.Targets); err != nil {
		// The target's own names have no room in the replica, or the reservation ended meanwhile:
		// it goes again.
		_, _ = crossSiteCancelIncoming(ctx, s, in, membership.Generation)
		result.Error = placementError(err)
		return result
	}
	result.Status = "succeeded"
	result.CrossSite = &protocol.CrossSiteAnswer{Accept: &protocol.CrossSiteAccept{
		TransferID: transferID, DestinationClusterID: membership.ClusterID, DestinationHostID: body.DestinationHostID,
		Control:  protocol.CrossSiteEndpoint{Origin: controlOrigin, PinSHA256: controlPin, Token: token},
		Members:  crossSiteMembers(membership, s.State.HostID),
		Receiver: protocol.CrossSiteEndpoint{Origin: receiverOrigin, PinSHA256: receiverPin, Token: reply.Token},
		Files:    reply.Targets, StorageMap: planned.plan.StorageMap, NetworkMap: planned.plan.NetworkMap, SpecSHA256: source.SpecSHA256, ExpiresAt: expires,
	}}
	return result
}

// crossSiteTransferFor is the transfer an accept request reserves: on a retry the request's live
// transfer (renew), otherwise a fresh random one, since a host never reserves an ended transfer
// again. A new one is made only when the request has no live one, so it has at most one. A live
// transfer of the VM by another request, saved since this accept superseded the others, refuses it,
// so concurrent accepts of different requests never leave two.
func crossSiteTransferFor(state crossSiteIncomingState, requestID, vmID string) (id string, renew bool, err error) {
	for id, in := range state.Transfers {
		switch {
		case in.VMID != vmID || !crossSiteLive(in):
		case in.RequestID == requestID && in.Stage != crossSiteReserved:
			return "", false, errors.New("this transfer was already accepted and is under way")
		case in.RequestID == requestID:
			return id, true, nil
		default:
			return "", false, errors.New("another transfer of this VM was accepted here at the same time; try again")
		}
	}
	suffix, _, err := randomHex(12)
	return "xs-" + suffix, false, err
}

// crossSiteSaveReserved saves the target's names of the files into the record admitted, only while
// this host is master of term with writable authority and the record still carries the admitted
// token and is reserved: a cancel or expiry may have ended it while the target reserved.
func crossSiteSaveReserved(s *Store, admitted crossSiteIncoming, term uint64, files []protocol.CrossSiteFileTarget) error {
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	if err := crossSiteInTermLocked(s, term); err != nil {
		return err
	}
	_, err := changeCrossSiteIncoming(s, admitted.TransferID, func(r *crossSiteIncoming) error {
		if err := crossSiteStillAdmitted(*r, admitted); err != nil {
			return err
		}
		if r.Stage != crossSiteReserved {
			return errors.New("the transfer was cancelled while the target host reserved it; ask again")
		}
		r.Files = files
		return nil
	})
	return err
}

// crossSiteAccepting holds, per VM, the accept between superseding the others and the target's answer.
// A VM's slot lives only while an accept holds or waits for it.
var crossSiteAccepting = struct {
	sync.Mutex
	slots map[string]*crossSiteAcceptSlot
}{slots: map[string]*crossSiteAcceptSlot{}}

type crossSiteAcceptSlot struct {
	held  chan struct{}
	users int
}

// crossSiteAcceptLock waits for vmID's accept slot until ctx ends; a caller whose context ended while
// it waited is not admitted. It returns the release.
func crossSiteAcceptLock(ctx context.Context, vmID string) (func(), error) {
	crossSiteAccepting.Lock()
	slot := crossSiteAccepting.slots[vmID]
	if slot == nil {
		slot = &crossSiteAcceptSlot{held: make(chan struct{}, 1)}
		crossSiteAccepting.slots[vmID] = slot
	}
	slot.users++
	crossSiteAccepting.Unlock()
	leave := func() {
		crossSiteAccepting.Lock()
		defer crossSiteAccepting.Unlock()
		if slot.users--; slot.users == 0 {
			delete(crossSiteAccepting.slots, vmID)
		}
	}
	select {
	case slot.held <- struct{}{}:
	case <-ctx.Done():
		leave()
		return nil, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		<-slot.held
		leave()
		return nil, err
	}
	return func() { <-slot.held; leave() }, nil
}

// crossSiteAdmit chooses the transfer in reserves and saves its record, sized under the VM lock like
// every growing write (crossSiteSave), only while this host is master of term with writable
// authority. renew is a transfer the request already had. A caller that gave up while this waited,
// or while the write was sized, saves nothing.
func crossSiteAdmit(ctx context.Context, s *Store, in *crossSiteIncoming, term uint64) (renew bool, err error) {
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	if err = crossSiteInTermLocked(s, term); err != nil {
		return false, err
	}
	err = crossSiteSave(ctx, s, func() (*crossSiteOutgoing, *crossSiteIncomingState, error) {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		state, err := loadCrossSiteIncomingLocked(s)
		if err == nil {
			in.TransferID, renew, err = crossSiteTransferFor(state, in.RequestID, in.VMID)
		}
		if err != nil {
			return nil, nil, err
		}
		state.Transfers[in.TransferID] = *in
		return nil, &state, nil
	})
	if errors.Is(err, errCrossSiteReplicaFull) {
		err = errors.New("this cluster's authority replica has no room for another incoming move; wait until moves to this cluster finish, or until settled ones are forgotten after 30 days")
	}
	return renew, err
}

// crossSiteSupersede cancels an unused reservation of the same VM made by an earlier accept request
// and finishes any pending discard of an earlier cancelled transfer, so an operator who tries again
// after a lost answer is not blocked by the first attempt and two reservations are never held at once.
func crossSiteSupersede(ctx context.Context, s *Store, requestID, vmID string, term uint64) error {
	clusterCrossSiteMu.Lock()
	state, err := loadCrossSiteIncomingLocked(s)
	clusterCrossSiteMu.Unlock()
	if err != nil {
		return err
	}
	for _, in := range state.Transfers {
		if in.VMID != vmID || !in.SettledAt.IsZero() || in.Abandoned {
			continue
		}
		switch in.Stage {
		case crossSiteReserved:
			if in.RequestID == requestID {
				continue
			}
		case crossSiteCommitting:
			if in.RequestID == requestID {
				continue
			}
			return errors.New("another transfer of this VM is being committed here")
		case crossSiteCancelled:
		default:
			continue
		}
		if _, err = crossSiteCancelIncoming(ctx, s, in, term); err != nil {
			return err
		}
	}
	return nil
}

// crossSiteReserveFinal replaces the reservation with the files' final sizes once the guest is off.
// It only renews: a target that no longer holds the reservation ended the transfer, which answers
// 410, and the move needs a new accept.
func crossSiteReserveFinal(ctx context.Context, s *Store, admitted crossSiteIncoming, files []protocol.CrossSiteFile, term uint64) (crossSiteFilesReply, error) {
	in, err := crossSiteRecheck(s, admitted, term)
	if err != nil {
		return crossSiteFilesReply{}, err
	}
	membership, err := crossSiteMaster(s)
	if err != nil {
		return crossSiteFilesReply{}, err
	}
	if in.Stage != crossSiteReserved || len(files) != len(in.SourceFiles) {
		return crossSiteFilesReply{}, refuseCrossSite(http.StatusConflict, "the files of this transfer cannot be reserved again now")
	}
	for i, file := range files {
		known := in.SourceFiles[i]
		if file.Index != known.Index || file.Kind != known.Kind || file.Disk != known.Disk || file.Layer != known.Layer || file.Bytes < 0 {
			return crossSiteFilesReply{}, refuseCrossSite(http.StatusConflict, "the files of this transfer differ from the ones accepted")
		}
	}
	var total int64
	for _, file := range files {
		total += file.Bytes
	}
	// The copy starts now, so the reservation runs from now for as long as these bytes may take.
	expires := time.Now().UTC().Add(crossSiteReservationFor(total))
	reply, err := crossSiteHostCall(ctx, s, membership, in.TargetHostID, crossSiteStep{Step: "reserve", OperationID: crossSiteProbeOperation(in.VMID), TransferID: in.TransferID,
		VMID: in.VMID, Targets: in.Files, SourceFiles: files, ExpiresAt: expires, Renew: true})
	if reply.State == crossSiteTargetGone {
		return crossSiteFilesReply{}, refuseCrossSite(http.StatusGone, "host "+in.TargetHostID+" no longer holds this transfer's reservation; cancel the move and start it again")
	}
	if err != nil {
		return crossSiteFilesReply{}, errors.New("the target host could not reserve the copy: " + placementError(err))
	}
	origin, pin, err := crossSiteHostOrigin(membership, s.State.HostID, in.TargetHostID)
	if err != nil {
		return crossSiteFilesReply{}, err
	}
	// A cancel, expiry or commit may have got in while the target reserved: it keeps the record, and
	// the target refuses a reserve that arrives after the discard.
	_, err = updateCrossSiteIncoming(s, in.TransferID, func(r *crossSiteIncoming) error {
		if err := crossSiteStillAdmitted(*r, admitted); err != nil {
			return err
		}
		if r.Stage != crossSiteReserved {
			return refuseCrossSite(http.StatusConflict, "the transfer was cancelled or committed while its files were reserved again")
		}
		r.Files, r.SourceFiles, r.ExpiresAt = reply.Targets, files, expires
		return nil
	})
	return crossSiteFilesReply{Receiver: protocol.CrossSiteEndpoint{Origin: origin, PinSHA256: pin, Token: reply.Token}, Files: reply.Targets}, err
}

// crossSiteCancelIncoming ends a transfer that has not committed: the reservation is cancelled
// first, so no later commit can succeed, then the partial data goes. Cancelled is answered only once
// every required member's copy of the authority holds it, so a successor never resumes the transfer
// after the source let go, and once the target itself discarded the copy, now or before the record
// settled: a target that does not answer, has left the cluster or refuses for an import may hold it
// as a VM's disks. A committed or committing transfer, or one whose import this cluster began,
// cannot be cancelled here.
func crossSiteCancelIncoming(ctx context.Context, s *Store, admitted crossSiteIncoming, term uint64) (crossSiteControlStatus, error) {
	if err := crossSiteInTerm(s, term); err != nil {
		return crossSiteStatusOf(admitted), err
	}
	// The VM record outlives a master change the incoming record did not survive, as when this
	// host adopted an older reserved record: an import it names is finished by committing.
	if begun, err := crossSiteImportBegun(s, admitted); err != nil || begun {
		if err != nil {
			return crossSiteStatusOf(admitted), err
		}
		return crossSiteStatusOf(admitted), refuseCrossSite(http.StatusConflict, "this cluster began importing the VM; it can no longer be cancelled")
	}
	updated, err := updateCrossSiteIncoming(s, admitted.TransferID, func(r *crossSiteIncoming) error {
		if err := crossSiteStillAdmitted(*r, admitted); err != nil {
			return err
		}
		switch r.Stage {
		case crossSiteCommitted:
			return refuseCrossSite(http.StatusConflict, "the VM already moved to this cluster; it can no longer be cancelled")
		case crossSiteCommitting:
			return refuseCrossSite(http.StatusConflict, "this cluster is committing the VM; it can no longer be cancelled")
		}
		r.Stage = crossSiteCancelled
		crossSiteDropDefinition(r)
		return nil
	})
	if err != nil {
		return crossSiteStatusOf(updated), err
	}
	if err = pushReplicasWaitingForBusy(ctx, s); err != nil {
		return crossSiteStatusOf(updated), errors.New("the cancellation is not yet acknowledged by every cluster member: " + placementError(err))
	}
	if updated, err = crossSiteRecheck(s, admitted, term); err != nil {
		return crossSiteStatusOf(updated), err
	}
	if updated.SettledAt.IsZero() {
		if err = crossSiteSettle(ctx, s, updated, "discard"); err != nil {
			return crossSiteStatusOf(updated), errors.New("host " + updated.TargetHostID + " did not discard the copy: " + placementError(err))
		}
	}
	updated, _, _ = readCrossSiteIncoming(s, admitted.TransferID)
	return crossSiteStatusOf(updated), nil
}

// crossSiteInTerm refuses a control request once this host is no longer the master of the term
// (its membership generation) that admitted it.
func crossSiteInTerm(s *Store, term uint64) error {
	membership, err := crossSiteMaster(s)
	if err == nil && membership.Generation != term {
		err = errors.New("this cluster's membership changed while the request was handled; ask again")
	}
	return err
}

// crossSiteStillAdmitted repeats a control request's admission on the record as saved now: it must
// still carry the token the request presented and not be abandoned, which a master change since
// may have made it.
func crossSiteStillAdmitted(r, admitted crossSiteIncoming) error {
	switch {
	case r.TokenSHA256 != admitted.TokenSHA256:
		return refuseCrossSite(http.StatusUnauthorized, "transfer credential rejected")
	case r.Abandoned:
		return refuseCrossSite(http.StatusGone, crossSiteAbandonedText(r))
	}
	return nil
}

// crossSiteRecheck is the record a control request acts on, read again before it reaches the target
// host: in the term that admitted the request and still admitted.
func crossSiteRecheck(s *Store, admitted crossSiteIncoming, term uint64) (crossSiteIncoming, error) {
	if err := crossSiteInTerm(s, term); err != nil {
		return admitted, err
	}
	in, _, err := readCrossSiteIncoming(s, admitted.TransferID)
	if err == nil {
		err = crossSiteStillAdmitted(in, admitted)
	}
	return in, err
}
