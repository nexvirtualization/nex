// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// updateUnusedBond snapshots both physical configurations before changing a
// bond. Management, guest and storage-bearing links use their staged path.
func (e *ManagedEngine) updateUnusedBond(ctx context.Context, j *managedJournal, js []managedJournal) error {
	request := j.Command.Bond
	if request == nil || request.Action != "update" || request.Valid() != nil {
		return errors.New("invalid bond update")
	}
	var desired *protocol.BondBinding
	for i := range request.Bond.Bindings {
		if request.Bond.Bindings[i].HostID == request.HostID {
			desired = &request.Bond.Bindings[i]
			break
		}
	}
	if desired == nil {
		return errors.New("bond has no local binding")
	}
	var prior *managedJournal
	for i := range js {
		old := &js[i]
		if bondOperationConflicts(*old) {
			return errors.New("an unresolved host operation blocks bond update")
		}
		provenRollback := old.Result.Status == "failed" && old.BondRecord != nil && old.BondRecord.Stage == "rolled-back" && old.BondRecord.Mutation != nil && old.BondRecord.Mutation.Before != nil
		provenNotApplied := old.Result.Status == "failed" && old.BondRecord == nil && old.Stage == "validating"
		localReceipt := old.Command.Kind == "bond-local-create" || old.Command.Kind == "bond-local-update" || old.Command.Kind == "bond-local-rehome"
		if localReceipt && (old.Result.Status == "succeeded" || provenRollback || provenNotApplied) && old.Command.Bond != nil && old.Command.Bond.HostID == request.HostID && old.Command.Bond.Bond.ID == request.Bond.ID && old.Command.Bond.Bond.ClusterID == request.Bond.ClusterID && old.Command.Bond.Bond.Generation == request.ExpectedGeneration {
			if prior != nil {
				return errors.New("previous bond receipt is ambiguous")
			}
			prior = old
		}
	}
	if prior == nil {
		return errors.New("previous bond receipt is unavailable")
	}
	previous := prior.Command.Bond.Bond
	if prior.Result.Status == "failed" {
		if prior.BondRecord == nil {
			var last *managedJournal
			for i := range js {
				candidate := &js[i]
				if candidate.Result.Status != "succeeded" || candidate.Command.Bond == nil || candidate.Command.Bond.HostID != request.HostID || candidate.Command.Bond.Bond.ID != request.Bond.ID || candidate.Command.Bond.Bond.ClusterID != request.Bond.ClusterID || candidate.Command.Bond.Bond.Generation >= request.ExpectedGeneration || candidate.Command.Kind != "bond-local-create" && candidate.Command.Kind != "bond-local-update" && candidate.Command.Kind != "bond-local-rehome" {
					continue
				}
				if last == nil || last.Command.Bond.Bond.Generation < candidate.Command.Bond.Bond.Generation {
					last = candidate
				}
			}
			if last == nil {
				return errors.New("prior applied bond receipt is unavailable")
			}
			if _, err := e.observeManagedBondCurrentLocked(ctx, js, last.Command.Bond.Bond, request.HostID); err != nil {
				return err
			}
			previous = last.Command.Bond.Bond
		} else {
			previous = *prior.BondRecord.Mutation.Before
		}
		previous.Generation = request.ExpectedGeneration
		if _, err := e.observeManagedBondDesiredLocked(ctx, js, previous, request.HostID); err != nil {
			return err
		}
	} else {
		if _, err := e.observeManagedBondCurrentLocked(ctx, js, previous, request.HostID); err != nil {
			return err
		}
	}
	observed, err := e.observeManagedBondDesiredLocked(ctx, js, previous, request.HostID)
	if err != nil {
		return err
	}
	var native *managedJournal
	for i := range js {
		if js[i].Command.OperationID == observed.OperationID {
			native = &js[i]
			break
		}
	}
	if native == nil || native.BondRecord == nil || !native.BondRecord.Local || native.BondRecord.Stage != "applied" {
		return errors.New("bond native predecessor is unavailable")
	}
	old := native.BondRecord
	if old.Binding.Device != desired.Device || !strings.EqualFold(old.Binding.MAC, desired.MAC) {
		return errors.New("bond allocated identity changed")
	}
	managementMu.Lock()
	defer managementMu.Unlock()
	management, err := loadManagementRecord(filepath.Dir(e.stateDir))
	if err != nil {
		return err
	}
	if management != nil && (management.Stage == protocol.ManagementNetworkStaged || management.Stage == protocol.ManagementNetworkApplied) {
		return errors.New("an unresolved management network change blocks bond update")
	}
	if required, err := managementBondRequiredLocked(request.Bond, request.HostID); err != nil || required {
		return errors.New("management bond changes require staged confirmation")
	}
	for _, network := range appliedNetworkProjection(js) {
		if network.Private != nil {
			for _, binding := range network.Private.Bindings {
				if binding.BondID == request.Bond.ID || binding.HostID == request.HostID && binding.Interface == old.Binding.Device {
					return errors.New("a private network uses the bond")
				}
				for _, member := range append(slices.Clone(old.Binding.Members), desired.Members...) {
					if binding.HostID == request.HostID && binding.Interface == member.Name {
						return fmt.Errorf("private transport uses member %s", member.Name)
					}
				}
			}
		}
		if network.Source == old.Binding.Device || network.Uplink == old.Binding.Device {
			return errors.New("a network uses the bond")
		}
		for _, uplink := range network.HostUplinks {
			if uplink.HostID == request.HostID && uplink.Uplink == old.Binding.Device {
				return errors.New("a network host mapping uses the bond")
			}
		}
		for _, member := range append(slices.Clone(old.Binding.Members), desired.Members...) {
			if network.Source == member.Name || network.Uplink == member.Name {
				return fmt.Errorf("network uses member %s", member.Name)
			}
			for _, uplink := range network.HostUplinks {
				if uplink.HostID == request.HostID && uplink.Uplink == member.Name {
					return fmt.Errorf("network host mapping uses member %s", member.Name)
				}
			}
		}
	}
	file := filepath.Join(e.networkDir, "interfaces.d", "nex-bond-"+old.Binding.Device)
	config, err := os.ReadFile(file)
	if err != nil || string(config) != old.Config || netAttr(old.Binding.Device, "ifalias") != bondAlias(request.Bond) {
		return errors.New("bond configuration ownership changed")
	}
	upper, err := filepath.Glob(filepath.Join(sysNet, old.Binding.Device, "upper_*"))
	if err != nil || len(upper) != 0 {
		return errors.New("bond has dependent interfaces")
	}
	iface, err := bondInterfaceByName(old.Binding.Device)
	if err != nil {
		return err
	}
	addrs, err := bondInterfaceAddrs(iface)
	if err != nil {
		return errors.New("bond addresses cannot be inspected")
	}
	for _, addr := range addrs {
		ip, ok := addr.(*net.IPNet)
		if !ok || !ip.IP.IsLinkLocalUnicast() {
			return errors.New("bond has host addresses")
		}
	}
	configs, routes, err := inspectBondEnvironment(ctx, e.networkDir)
	if err != nil {
		return err
	}
	if bondRouteUses(routes, old.Binding.Device) {
		return errors.New("bond carries a host route")
	}
	filtered := make([][]byte, 0, len(configs))
	removedOwned := false
	for _, content := range configs {
		if string(content) == old.Config && !removedOwned {
			removedOwned = true
			continue
		}
		if bondConfigUsesMember(content, old.Binding.Device) {
			return errors.New("bond has another host network configuration")
		}
		filtered = append(filtered, content)
	}
	if !removedOwned {
		return errors.New("owned bond configuration is unavailable")
	}
	for _, content := range filtered {
		for _, member := range old.Binding.Members {
			if bondConfigUsesMember(content, member.Name) {
				return errors.New("bond member has another host network configuration")
			}
		}
	}
	members := make([]bondMemberBefore, 0, len(desired.Members))
	for _, member := range desired.Members {
		var priorMember *bondMemberBefore
		for i := range old.Members {
			if old.Members[i].Name == member.Name {
				priorMember = &old.Members[i]
				break
			}
		}
		if priorMember != nil {
			if !strings.EqualFold(priorMember.PermanentMAC, member.PermanentMAC) || master(member.Name) != old.Binding.Device {
				return errors.New("retained member identity or ownership changed")
			}
			members = append(members, *priorMember)
			continue
		}
		before, err := inspectBondMember(ctx, member, filtered, routes)
		if err != nil {
			return err
		}
		members = append(members, before)
	}
	for _, member := range old.Binding.Members {
		if master(member.Name) != old.Binding.Device || bondRouteUses(routes, member.Name) {
			return fmt.Errorf("old member %s has changed ownership or routes", member.Name)
		}
		links, err := filepath.Glob(filepath.Join(sysNet, member.Name, "upper_*"))
		if err != nil {
			return err
		}
		for _, link := range links {
			if filepath.Base(link) != "upper_"+old.Binding.Device {
				return fmt.Errorf("old member %s has dependent interfaces", member.Name)
			}
		}
		iface, err := bondInterfaceByName(member.Name)
		if err != nil {
			return err
		}
		addresses, err := bondInterfaceAddrs(iface)
		if err != nil {
			return fmt.Errorf("member %s addresses cannot be inspected", member.Name)
		}
		for _, address := range addresses {
			ip, ok := address.(*net.IPNet)
			if !ok || !ip.IP.IsLinkLocalUnicast() {
				return fmt.Errorf("member %s has host addresses", member.Name)
			}
		}
	}
	if !observed.Usable {
		return errors.New("previous bond forwarding cannot be verified")
	}
	beforeConfig := old.Config
	mutation := &managementBondMutation{Request: *request, Binding: *desired, Members: members, Before: &previous, BeforeBinding: &old.Binding, BeforeMembers: slices.Clone(old.Members), BeforeConfig: &beforeConfig, Config: bondConfig(request.Bond, *desired), Bridge: managementBridgeConfig{Port: old.Binding.Device}, CandidatePort: desired.Device}
	if err := validateManagementBondMutation(mutation); err != nil {
		return err
	}
	j.BondRecord = &managedBondRecord{Local: true, Binding: *desired, Members: members, Touched: len(members), Stage: "updating", Config: mutation.Config, Mutation: mutation}
	j.Stage = "attaching"
	if err := e.save(*j); err != nil {
		return err
	}
	apply := applyManagementBondMutation
	if mutation.Before.Mode != request.Bond.Mode {
		apply = applyUnusedBondModeChange
	}
	if err := apply(ctx, e, mutation); err != nil {
		rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if rollbackErr := rollbackUnusedBondMutation(rollbackCtx, e, mutation); rollbackErr != nil {
			return errors.Join(ErrBondUncertain, err, rollbackErr)
		}
		j.BondRecord.Stage, j.Stage = "rolled-back", "validating"
		if saveErr := e.save(*j); saveErr != nil {
			return errors.Join(ErrBondUncertain, err, saveErr)
		}
		return err
	}
	status, err := observeBond(ctx, request.Bond, *desired)
	if err != nil {
		return errors.Join(ErrBondUncertain, err)
	}
	status.OperationID, status.Action, status.Status, status.AppliedRevision = j.Command.OperationID, "update", "succeeded", request.Bond.Generation
	j.Result.Bond = &protocol.BondRegistration{Bond: request.Bond, OperationID: j.Command.OperationID, Status: "succeeded", MemberAccess: []protocol.BondStatus{status}}
	j.BondRecord.Stage = "applied"
	return e.save(*j)
}

// bondSettleTimeout bounds how long re-enslaved members may take to renegotiate
// link and LACP state before the changed bond must forward.
var (
	bondSettleTimeout  = 15 * time.Second
	bondSettleInterval = 500 * time.Millisecond
)

func awaitBondUsable(ctx context.Context, bond protocol.Bond, binding protocol.BondBinding) (protocol.BondStatus, error) {
	deadline := time.Now().Add(bondSettleTimeout)
	for {
		status, err := observeBond(ctx, bond, binding)
		if err == nil && status.Usable {
			return status, nil
		}
		if !time.Now().Before(deadline) {
			return status, errors.New("bond is not forwarding")
		}
		select {
		case <-ctx.Done():
			return status, ctx.Err()
		case <-time.After(bondSettleInterval):
		}
	}
}

func rollbackUnusedBondMutation(ctx context.Context, e *ManagedEngine, m *managementBondMutation) error {
	if err := verifyManagementBondRollbackOwnership(ctx, e, m); err != nil {
		return err
	}
	name := m.Binding.Device
	upper, err := filepath.Glob(filepath.Join(sysNet, name, "upper_*"))
	if err != nil || len(upper) != 0 {
		return errors.New("bond acquired dependent interfaces during rollback")
	}
	iface, err := bondInterfaceByName(name)
	if err != nil {
		return err
	}
	addrs, err := bondInterfaceAddrs(iface)
	if err != nil {
		return err
	}
	for _, address := range addrs {
		ip, ok := address.(*net.IPNet)
		if !ok || !ip.IP.IsLinkLocalUnicast() {
			return errors.New("bond acquired host addresses during rollback")
		}
	}
	configs, routes, err := inspectBondEnvironment(ctx, e.networkDir)
	if err != nil {
		return err
	}
	if bondRouteUses(routes, name) {
		return errors.New("bond acquired a host route during rollback")
	}
	seenConfig := false
	for _, config := range configs {
		if !seenConfig && (string(config) == m.Config || m.BeforeConfig != nil && string(config) == *m.BeforeConfig) {
			seenConfig = true
			continue
		}
		if bondConfigUsesMember(config, name) {
			return errors.New("bond acquired another configuration during rollback")
		}
		for _, member := range append(slices.Clone(m.Members), m.BeforeMembers...) {
			if bondConfigUsesMember(config, member.Name) {
				return errors.New("bond member acquired another configuration during rollback")
			}
		}
	}
	if !seenConfig {
		return errors.New("bond configuration is unavailable during rollback")
	}
	seen := map[string]bool{}
	for _, member := range append(slices.Clone(m.Members), m.BeforeMembers...) {
		if seen[member.Name] {
			continue
		}
		seen[member.Name] = true
		if bondRouteUses(routes, member.Name) {
			return errors.New("bond member acquired a host route during rollback")
		}
		links, err := filepath.Glob(filepath.Join(sysNet, member.Name, "upper_*"))
		if err != nil {
			return err
		}
		for _, link := range links {
			if filepath.Base(link) != "upper_"+name {
				return errors.New("bond member acquired another dependency during rollback")
			}
		}
		iface, err := bondInterfaceByName(member.Name)
		if err != nil {
			return err
		}
		addresses, err := bondInterfaceAddrs(iface)
		if err != nil {
			return err
		}
		for _, address := range addresses {
			ip, ok := address.(*net.IPNet)
			if !ok || !ip.IP.IsLinkLocalUnicast() {
				return errors.New("bond member acquired host addresses during rollback")
			}
		}
	}
	if err := managementBondIP(ctx, "link", "set", "dev", name, "down"); err != nil {
		return err
	}
	for member := range seen {
		if master(member) == name {
			if err := managementBondIP(ctx, "link", "set", "dev", member, "down"); err != nil {
				return err
			}
			if err := managementBondIP(ctx, "link", "set", "dev", member, "nomaster"); err != nil {
				return err
			}
		}
	}
	return rollbackManagementBondMutation(ctx, e, m)
}

// Linux bonding requires slaves detached before changing mode. The complete
// predecessor is already durable; every error is handled by the same rollback.
func applyUnusedBondModeChange(ctx context.Context, e *ManagedEngine, m *managementBondMutation) error {
	if err := validateManagementBondMutation(m); err != nil || m.Before == nil || m.BeforeBinding == nil {
		return errors.New("bond mode predecessor is invalid")
	}
	name := m.Binding.Device
	file := filepath.Join(e.networkDir, "interfaces.d", "nex-bond-"+name)
	data, err := os.ReadFile(file)
	if err != nil || string(data) != *m.BeforeConfig || netAttr(name, "ifalias") != bondAlias(m.Request.Bond) {
		return errors.New("bond mode predecessor changed")
	}
	for _, member := range append(slices.Clone(m.Members), m.BeforeMembers...) {
		out, err := managementBondRun(ctx, "ethtool", "-P", member.Name)
		if err != nil || !strings.EqualFold(strings.TrimSpace(strings.TrimPrefix(string(out), "Permanent address:")), member.PermanentMAC) {
			return errors.New("bond member identity changed")
		}
		if owner := master(member.Name); owner != "" && owner != name {
			return errors.New("bond member ownership changed")
		}
	}
	status, err := observeBond(ctx, *m.Before, *m.BeforeBinding)
	if err != nil || !status.Usable {
		return errors.New("previous bond forwarding cannot be verified")
	}
	if err := managementBondIP(ctx, "link", "set", "dev", name, "down"); err != nil {
		return err
	}
	for _, member := range m.BeforeMembers {
		if master(member.Name) != name {
			return errors.New("old bond member ownership changed")
		}
		if err := managementBondIP(ctx, "link", "set", "dev", member.Name, "down"); err != nil {
			return err
		}
		if err := managementBondIP(ctx, "link", "set", "dev", member.Name, "nomaster"); err != nil {
			return err
		}
	}
	args := []string{"link", "set", "dev", name, "type", "bond", "mode", m.Request.Bond.Mode, "miimon", "100"}
	if m.Request.Bond.Mode == "active-backup" {
		args = append(args, "primary_reselect", "failure")
	} else {
		args = append(args, "lacp_active", "1", "lacp_rate", "fast", "xmit_hash_policy", "layer2+3", "min_links", "1")
	}
	if err := managementBondIP(ctx, args...); err != nil {
		return err
	}
	if err := managementBondIP(ctx, "link", "set", "dev", name, "address", m.Binding.MAC, "mtu", fmt.Sprint(m.Binding.MTU)); err != nil {
		return err
	}
	for _, member := range m.Binding.Members {
		if master(member.Name) != "" {
			return errors.New("new bond member is no longer unused")
		}
		if err := managementBondIP(ctx, "link", "set", "dev", member.Name, "down"); err != nil {
			return err
		}
		if err := managementBondIP(ctx, "link", "set", "dev", member.Name, "master", name); err != nil {
			return err
		}
		if err := managementBondIP(ctx, "link", "set", "dev", member.Name, "mtu", fmt.Sprint(m.Binding.MTU), "up"); err != nil {
			return err
		}
	}
	if err := managementBondIP(ctx, "link", "set", "dev", name, "up"); err != nil {
		return err
	}
	status, err = awaitBondUsable(ctx, m.Request.Bond, m.Binding)
	if err != nil {
		return errors.New("updated bond forwarding cannot be verified")
	}
	for _, old := range m.BeforeMembers {
		if slices.ContainsFunc(m.Binding.Members, func(member protocol.BondMember) bool { return member.Name == old.Name }) {
			continue
		}
		if err := restoreManagementMember(ctx, old); err != nil {
			return err
		}
	}
	return AtomicWrite(file, []byte(m.Config), 0644)
}
