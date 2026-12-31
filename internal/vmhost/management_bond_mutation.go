// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// The complete predecessor is saved with the management transaction, before a
// member is detached. Recovery never needs the Controller or a new permit.
type managementBondMutation struct {
	Request              protocol.BondRequest   `json:"request"`
	Binding              protocol.BondBinding   `json:"binding"`
	Members              []bondMemberBefore     `json:"members"`
	BeforeMembers        []bondMemberBefore     `json:"before_members,omitempty"`
	CandidatePort        string                 `json:"candidate_port"`
	CandidatePortCreated bool                   `json:"candidate_port_created,omitempty"`
	Before               *protocol.Bond         `json:"before,omitempty"`
	BeforeBinding        *protocol.BondBinding  `json:"before_binding,omitempty"`
	BeforeConfig         *string                `json:"before_config,omitempty"`
	Config               string                 `json:"config"`
	Bridge               managementBridgeConfig `json:"bridge"`
	Ports                []string               `json:"ports"`
}

var managementRecoverySSH = establishedSSH

func managementBondStorageInterfaces(rec *ManagementNetworkRecord) ([]string, error) {
	if rec == nil || rec.Previous == nil || rec.Previous.Interfaces == nil {
		return nil, errors.New("management bond predecessor is unavailable")
	}
	old, ok := ParseManagementNetworkSpec(*rec.Previous.Interfaces, nil)
	if !ok {
		return nil, errors.New("management bond predecessor is invalid")
	}
	names := []string{managementBridge}
	for _, spec := range []ManagementNetworkSpec{old, rec.Spec} {
		for _, nic := range spec.Interfaces {
			if nic.Management || managementBondRelevant(nic) {
				names = append(names, nic.Name)
			}
		}
	}
	if m := rec.BondMutation; m != nil {
		names = append(names, m.Binding.Device)
		for _, member := range m.Binding.Members {
			names = append(names, member.Name)
		}
		if m.BeforeBinding != nil {
			names = append(names, m.BeforeBinding.Device)
			for _, member := range m.BeforeBinding.Members {
				names = append(names, member.Name)
			}
		}
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}

// ManagementBondNeedsStorage reports whether the staged predecessor or candidate uses a bond.
func ManagementBondNeedsStorage(dir, operationID string) (bool, error) {
	managementMu.Lock()
	defer managementMu.Unlock()
	rec, err := loadManagementRecord(filepath.Clean(dir))
	if err != nil || rec == nil || rec.OperationID != operationID || rec.Stage != protocol.ManagementNetworkStaged || rec.Previous == nil {
		return false, errors.New("staged management transaction is unavailable")
	}
	spec := managementBondAdmissionSpec(deref(rec.Previous.Interfaces), rec.Spec)
	return rec.Spec.Bond != nil || slices.ContainsFunc(spec.Interfaces, managementBondRelevant), nil
}

// ManagementBondStorageInterfaces returns the staged predecessor and candidate
// interfaces whose storage routes must be fenced before apply.
func ManagementBondStorageInterfaces(dir, operationID string) ([]string, error) {
	managementMu.Lock()
	defer managementMu.Unlock()
	rec, err := loadManagementRecord(filepath.Clean(dir))
	if err != nil || rec == nil || rec.OperationID != operationID || rec.Stage != protocol.ManagementNetworkStaged {
		return nil, errors.New("staged management bond transaction is unavailable")
	}
	return managementBondStorageInterfaces(rec)
}

func managementBondStoragePrepared(rec *ManagementNetworkRecord) error {
	if rec.StorageGuard != rec.OperationID || rec.StorageScope == nil || !rec.StorageScope.AuthorityReleased {
		return errors.New("management bond storage preparation is incomplete")
	}
	for _, nfs := range rec.StorageScope.NFS {
		if nfs.Stage != "left" {
			return errors.New("management bond NFS quiescence is incomplete")
		}
	}
	for _, vg := range rec.StorageScope.VolumeGroups {
		if vg.Stage != "left" {
			return errors.New("management bond LVM quiescence is incomplete")
		}
	}
	want, err := managementBondStorageInterfaces(rec)
	if err != nil || !slices.Equal(want, rec.StorageScope.Interfaces) {
		return errors.New("management bond storage scope does not match the staged interfaces")
	}
	return nil
}

func managementMutationBinding(spec ManagementNetworkSpec) (protocol.BondBinding, error) {
	if spec.Bond == nil || spec.Bond.Valid() != nil || spec.Bond.Action == "remove" {
		return protocol.BondBinding{}, errors.New("management bond mutation requires an exact Core child request")
	}
	for _, binding := range spec.Bond.Bond.Bindings {
		if binding.HostID == spec.Bond.HostID {
			nic := managementNIC(spec)
			if nic.Name != binding.Device || nic.BondID != spec.Bond.Bond.ID || !strings.EqualFold(nic.MAC, binding.MAC) {
				return binding, errors.New("management bond mutation must be the selected management uplink")
			}
			for _, member := range binding.Members {
				for _, nic := range spec.Interfaces {
					if nic.Name == member.Name {
						return binding, fmt.Errorf("bond member %s must not be configured separately", member.Name)
					}
				}
			}
			return binding, nil
		}
	}
	return protocol.BondBinding{}, errors.New("management bond has no local binding")
}

// A current remote SSH connection over an unchanged, addressed interface proves
// that a LACP switch change cannot also remove the host's recovery path.
func verifyIndependentBondRecovery(ctx context.Context, previous, desired ManagementNetworkSpec, members []protocol.BondMember) error {
	for _, nic := range previous.Interfaces {
		if nic.Management || !slices.Contains(desired.Interfaces, nic) || slices.ContainsFunc(members, func(m protocol.BondMember) bool { return m.Name == nic.Name }) || master(nic.Name) != "" || netAttr(nic.Name, "carrier") != "1" {
			continue
		}
		iface, err := bondInterfaceByName(nic.Name)
		if err != nil || iface.Flags&net.FlagUp == 0 {
			continue
		}
		addresses, err := bondInterfaceAddrs(iface)
		if err != nil {
			continue
		}
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err != nil || !prefix.Addr().IsGlobalUnicast() || prefix.Addr().IsLinkLocalUnicast() {
				continue
			}
			for _, connection := range managementRecoverySSH() {
				if connection.local.Unmap() != prefix.Addr().Unmap() || !connection.peer.IsGlobalUnicast() || isHostAddress(connection.peer) {
					continue
				}
				family := "-4"
				if connection.peer.Is6() {
					family = "-6"
				}
				data, err := managementBondRun(ctx, "ip", "-j", family, "route", "get", connection.peer.String(), "from", connection.local.String())
				var routes []struct {
					Device    string `json:"dev"`
					Source    string `json:"prefsrc"`
					Multipath any    `json:"multipath"`
				}
				if err == nil && json.Unmarshal(data, &routes) == nil && len(routes) == 1 && routes[0].Device == nic.Name && routes[0].Multipath == nil {
					return nil
				}
			}
		}
	}
	return errors.New("management LACP requires a working SSH recovery connection over an unchanged independent interface")
}

func snapshotManagementBondMutation(ctx context.Context, e *ManagedEngine, previous string, spec ManagementNetworkSpec) (*managementBondMutation, error) {
	if spec.Bond == nil {
		return nil, nil
	}
	binding, err := managementMutationBinding(spec)
	if err != nil {
		return nil, err
	}
	old, ok := ParseManagementNetworkSpec(previous, nil)
	if !ok {
		return nil, errors.New("previous management configuration is unreadable")
	}
	have := parseManagementBridge(previous)
	if have.Port == "" || !exists(filepath.Join(sysNet, managementBridge, "bridge")) || master(have.Port) != managementBridge {
		return nil, errors.New("management bridge uplink cannot be verified")
	}
	if managementNIC(spec).BridgeMAC == "" || !strings.EqualFold(managementNIC(spec).BridgeMAC, netAttr(managementBridge, "address")) {
		return nil, errors.New("management bond conversion must preserve the observed bridge MAC")
	}
	if spec.Bond.Bond.Mode == "802.3ad" {
		if err := verifyIndependentBondRecovery(ctx, old, spec, binding.Members); err != nil {
			return nil, err
		}
	}
	if !exists(filepath.Join(etcRoot, "etc/network/if-pre-up.d/ifenslave")) {
		return nil, errors.New("ifupdown bond hooks are unavailable")
	}
	m := &managementBondMutation{Request: *spec.Bond, Binding: binding, Config: bondConfig(spec.Bond.Bond, binding), Bridge: have, Ports: managementBridgePorts(), CandidatePort: managementPort(managementNIC(spec))}
	m.Bridge.MAC = netAttr(managementBridge, "address")
	if spec.Bond.Action == "create" {
		if err := verifyOldManagementVLAN(have.Port); err != nil {
			return nil, err
		}
	}
	m.CandidatePortCreated = strings.Contains(m.CandidatePort, ".") && !exists(filepath.Join(sysNet, m.CandidatePort))
	if m.CandidatePort != have.Port && strings.Contains(m.CandidatePort, ".") && !m.CandidatePortCreated {
		return nil, errors.New("candidate management VLAN already exists")
	}
	js, err := e.journals()
	if err != nil {
		return nil, err
	}
	if spec.Bond.Action == "update" {
		var current *managedJournal
		var receipt *managedJournal
		for i := range js {
			j := &js[i]
			rolledBack := j.Result.Status == "failed" && j.BondRecord != nil && j.BondRecord.Stage == "rolled-back" && j.BondRecord.Mutation != nil && j.BondRecord.Mutation.Before != nil
			if j.Command.Bond != nil && j.Command.Bond.Bond.ID == spec.Bond.Bond.ID && j.Command.Bond.HostID == spec.Bond.HostID && (j.Result.Status == "succeeded" || rolledBack) && j.Command.Bond.Bond.Generation == spec.Bond.ExpectedGeneration && (j.Command.Kind == "bond-local-create" || j.Command.Kind == "bond-local-update") {
				if receipt != nil {
					return nil, errors.New("previous management bond receipt is ambiguous")
				}
				receipt = j
			}
			if j.BondRecord != nil && j.BondRecord.Local && j.Command.Bond != nil && j.Command.Bond.Bond.ID == spec.Bond.Bond.ID && j.Command.Bond.HostID == spec.Bond.HostID && j.Result.Status == "succeeded" && j.BondRecord.Stage == "applied" && (current == nil || current.Command.Bond.Bond.Generation < j.Command.Bond.Bond.Generation) {
				current = j
			}
		}
		if current == nil || receipt == nil || current.Command.Bond.Bond.Generation > spec.Bond.ExpectedGeneration || current.BondRecord.Binding.Device != binding.Device || master(binding.Device) != managementBridge && !strings.HasPrefix(have.Port, binding.Device+".") {
			return nil, errors.New("previous management bond ownership is unavailable")
		}
		before := receipt.Command.Bond.Bond
		var status protocol.BondStatus
		if receipt.Result.Status == "failed" {
			before = *receipt.BondRecord.Mutation.Before
			before.Generation = spec.Bond.ExpectedGeneration
			status, err = e.observeManagedBondDesiredLocked(ctx, js, before, spec.Bond.HostID)
		} else {
			status, err = e.observeManagedBondCurrentLocked(ctx, js, before, spec.Bond.HostID)
		}
		if err != nil || !status.Usable {
			return nil, errors.New("previous management bond generation has no current native proof")
		}
		file, err := os.ReadFile(filepath.Join(e.networkDir, "interfaces.d", "nex-bond-"+binding.Device))
		if err != nil || !managementBondConfigMatches(e, *current, string(file)) || netAttr(binding.Device, "ifalias") != bondAlias(spec.Bond.Bond) {
			return nil, errors.New("previous management bond configuration changed")
		}
		prior := current.BondRecord.Binding
		config := string(file)
		m.Before, m.BeforeBinding, m.BeforeConfig = &before, &prior, &config
		status, observeErr := observeBond(ctx, before, prior)
		if observeErr != nil || !status.Usable {
			return nil, errors.New("previous management bond native state is unavailable")
		}
		m.BeforeMembers = slices.Clone(current.BondRecord.Members)
		if len(m.BeforeMembers) != len(prior.Members) {
			return nil, errors.New("previous management bond member snapshots are incomplete")
		}
		for i, member := range m.BeforeMembers {
			if member.Name != prior.Members[i].Name || !strings.EqualFold(member.PermanentMAC, prior.Members[i].PermanentMAC) {
				return nil, errors.New("previous management bond member identity changed")
			}
		}
		if current.Command.Bond.Bond.Mode != spec.Bond.Bond.Mode || prior.MTU != binding.MTU {
			for vmID := range currentDefinitions(js) {
				if state, err := managedVirsh(ctx, "domstate", vmID); err != nil || strings.TrimSpace(string(state)) != "shut off" {
					return nil, errors.New("stop or move affected VMs before changing management bond mode or MTU")
				}
			}
		}
	} else if exists(filepath.Join(sysNet, binding.Device)) {
		return nil, errors.New("new management bond device already exists")
	}
	oldRaw, _, _ := strings.Cut(have.Port, ".")
	if m.Before == nil && !slices.ContainsFunc(binding.Members, func(member protocol.BondMember) bool { return member.Name == oldRaw }) {
		return nil, errors.New("management conversion must include the current management uplink")
	}
	configs, routes, err := inspectBondEnvironment(ctx, e.networkDir)
	if err != nil {
		return nil, err
	}
	guests := guestVLANUplinks()
	for _, member := range binding.Members {
		for _, cfg := range configs[1:] {
			if m.BeforeConfig != nil && string(cfg) == *m.BeforeConfig {
				continue
			}
			if bondConfigMentions(string(cfg), member.Name) {
				return nil, fmt.Errorf("member %s has a network configuration dependency", member.Name)
			}
		}
		if len(guests[member.Name]) != 0 {
			return nil, fmt.Errorf("member %s carries guest VLANs (%s); detach and rebind them first", member.Name, strings.Join(guests[member.Name], ", "))
		}
		for _, nic := range old.Interfaces {
			if nic.Name == member.Name && !nic.Management && (nic.Mode != "disabled" || nic.IPv6Address != "") {
				return nil, fmt.Errorf("member %s has host addressing", member.Name)
			}
		}
		if bondRouteUses(routes, member.Name) {
			return nil, fmt.Errorf("member %s carries a route", member.Name)
		}
		if !exists(filepath.Join(sysNet, member.Name, "device")) || netAttr(member.Name, "type") != "1" {
			return nil, fmt.Errorf("member %s is not physical Ethernet", member.Name)
		}
		owner := master(member.Name)
		if owner != "" && owner != binding.Device && !(member.Name == oldRaw && owner == managementBridge) {
			return nil, fmt.Errorf("member %s belongs to %s", member.Name, owner)
		}
		upper, err := filepath.Glob(filepath.Join(sysNet, member.Name, "upper_*"))
		if err != nil {
			return nil, err
		}
		for _, path := range upper {
			name := strings.TrimPrefix(filepath.Base(path), "upper_")
			if name != binding.Device && !(member.Name == oldRaw && (name == managementBridge || name == have.Port)) {
				return nil, fmt.Errorf("member %s has a dependent interface", member.Name)
			}
		}
		out, err := managementBondRun(ctx, "ethtool", "-P", member.Name)
		if err != nil || !strings.EqualFold(strings.TrimSpace(strings.TrimPrefix(string(out), "Permanent address:")), member.PermanentMAC) {
			return nil, fmt.Errorf("member %s permanent identity changed", member.Name)
		}
		iface, err := bondInterfaceByName(member.Name)
		if err != nil || len(iface.HardwareAddr) != 6 || iface.MTU < 576 {
			return nil, fmt.Errorf("member %s predecessor is unreadable", member.Name)
		}
		addrs, err := bondInterfaceAddrs(iface)
		if err != nil {
			return nil, err
		}
		for _, addr := range addrs {
			p, err := netip.ParsePrefix(addr.String())
			if err != nil || !p.Addr().IsLinkLocalUnicast() {
				return nil, fmt.Errorf("member %s has host addresses", member.Name)
			}
		}
		beforeMember := bondMemberBefore{Name: member.Name, PermanentMAC: member.PermanentMAC, MAC: iface.HardwareAddr.String(), MTU: iface.MTU, Up: iface.Flags&net.FlagUp != 0}
		for _, prior := range m.BeforeMembers {
			if prior.Name == member.Name {
				beforeMember = prior
			}
		}
		m.Members = append(m.Members, beforeMember)
	}
	return m, nil
}

func bondConfigMentions(config, name string) bool {
	for _, line := range strings.Split(config, "\n") {
		fields := strings.Fields(strings.SplitN(line, "#", 2)[0])
		for _, field := range fields {
			if field == name || strings.HasPrefix(field, name+".") {
				return true
			}
		}
	}
	return false
}

func managementBondIP(ctx context.Context, args ...string) error {
	_, err := managementBondRun(ctx, "ip", args...)
	return err
}

func managementCandidatePortValid(m *managementBondMutation) bool {
	if m.CandidatePort == m.Binding.Device {
		return true
	}
	raw, tag, ok := strings.Cut(m.CandidatePort, ".")
	if !ok || raw != m.Binding.Device || tag == "" {
		return false
	}
	n, err := strconv.Atoi(tag)
	return err == nil && n >= 1 && n <= 4094 && strconv.Itoa(n) == tag
}
func managementCandidateAlias(m *managementBondMutation) string {
	return "nex-management-bond:" + m.Request.Bond.ID + ":" + strconv.FormatUint(m.Request.Bond.Generation, 10)
}

func managementCandidateOwned(ctx context.Context, m *managementBondMutation) bool {
	alias := netAttr(m.CandidatePort, "ifalias")
	if alias == managementCandidateAlias(m) {
		return true
	}
	if alias != "" || netAttr(m.Binding.Device, "ifalias") != bondAlias(m.Request.Bond) || master(m.CandidatePort) != managementBridge || !m.CandidatePortCreated || !managementCandidatePortValid(m) || !exists(filepath.Join(sysNet, m.CandidatePort, "lower_"+m.Binding.Device)) {
		return false
	}
	output, err := managementBondRun(ctx, "ip", "-d", "-j", "link", "show", "dev", m.CandidatePort)
	if err != nil {
		return false
	}
	var links []struct {
		LinkInfo struct {
			Kind string `json:"info_kind"`
			Data struct {
				ID int `json:"id"`
			} `json:"info_data"`
		} `json:"linkinfo"`
	}
	_, tag, _ := strings.Cut(m.CandidatePort, ".")
	if json.Unmarshal(output, &links) != nil || len(links) != 1 || links[0].LinkInfo.Kind != "vlan" || strconv.Itoa(links[0].LinkInfo.Data.ID) != tag {
		return false
	}
	return managementBondIP(ctx, "link", "set", "dev", m.CandidatePort, "alias", managementCandidateAlias(m)) == nil
}

// The saved predecessor/candidate are the entire authority for destructive
// operations; an unexpected native slave or upper is never detached.
func verifyManagementBondNativeTopology(ctx context.Context, m *managementBondMutation) error {
	name := m.Binding.Device
	if m.CandidatePortCreated && m.CandidatePort != name && exists(filepath.Join(sysNet, m.CandidatePort)) && !managementCandidateOwned(ctx, m) {
		return errors.New("candidate management VLAN ownership changed")
	}
	if !exists(filepath.Join(sysNet, name)) {
		if m.Before != nil {
			return errors.New("previous management bond disappeared")
		}
		return nil
	}
	if netAttr(name, "ifalias") != bondAlias(m.Request.Bond) {
		return errors.New("management bond native ownership changed")
	}
	data, err := os.ReadFile(filepath.Join(sysNet, name, "bonding", "slaves"))
	if err != nil {
		return errors.New("management bond slave inventory is unavailable")
	}
	seen := map[string]bool{}
	for _, slave := range strings.Fields(string(data)) {
		if seen[slave] || !slices.ContainsFunc(m.Members, func(x bondMemberBefore) bool { return x.Name == slave }) && !slices.ContainsFunc(m.BeforeMembers, func(x bondMemberBefore) bool { return x.Name == slave }) || master(slave) != name {
			return errors.New("management bond has an unknown or inconsistent slave")
		}
		seen[slave] = true
	}
	for _, member := range append(slices.Clone(m.Members), m.BeforeMembers...) {
		if master(member.Name) == name && !seen[member.Name] {
			return errors.New("management bond slave inventory is incomplete")
		}
	}
	if owner := master(name); owner != "" && (owner != managementBridge || m.Bridge.Port != name && m.CandidatePort != name) {
		return errors.New("management bond has an unknown native master")
	}
	uppers, err := filepath.Glob(filepath.Join(sysNet, name, "upper_*"))
	if err != nil {
		return err
	}
	for _, path := range uppers {
		upper := strings.TrimPrefix(filepath.Base(path), "upper_")
		if upper == managementBridge && m.Bridge.Port != name && m.CandidatePort != name {
			return errors.New("management bond has an unexpected bridge dependency")
		}
		if upper != managementBridge && upper != m.Bridge.Port && upper != m.CandidatePort {
			return errors.New("management bond has an unknown dependent interface")
		}
	}
	return nil
}

func verifyOldManagementVLAN(port string) error {
	if !strings.Contains(port, ".") || !exists(filepath.Join(sysNet, port)) {
		return nil
	}
	uppers, err := filepath.Glob(filepath.Join(sysNet, port, "upper_*"))
	if err != nil {
		return err
	}
	for _, upper := range uppers {
		if strings.TrimPrefix(filepath.Base(upper), "upper_") != managementBridge {
			return errors.New("previous management VLAN has a dependent interface")
		}
	}
	return nil
}

// A link created just before a crash may exist without its ownership alias.
// Keep it untouched, but allow the still-attached old management path to recover.
func unidentifiedManagementBondCreation(m *managementBondMutation) bool {
	if m == nil || master(m.Bridge.Port) != managementBridge || !strings.EqualFold(netAttr(managementBridge, "address"), m.Bridge.MAC) {
		return false
	}
	name := m.Binding.Device
	if m.Before == nil && exists(filepath.Join(sysNet, name)) && netAttr(name, "ifalias") == "" {
		return true
	}
	return m.CandidatePortCreated && m.CandidatePort != name && exists(filepath.Join(sysNet, m.CandidatePort)) && netAttr(m.CandidatePort, "ifalias") == ""
}

func ensureManagementCandidateVLAN(ctx context.Context, m *managementBondMutation) error {
	if m == nil || m.CandidatePort == m.Binding.Device || !m.CandidatePortCreated {
		return nil
	}
	if exists(filepath.Join(sysNet, m.CandidatePort)) {
		if !managementCandidateOwned(ctx, m) {
			return errors.New("candidate management VLAN ownership changed")
		}
		return nil
	}
	_, tag, _ := strings.Cut(m.CandidatePort, ".")
	if err := managementBondIP(ctx, "link", "add", "link", m.Binding.Device, "name", m.CandidatePort, "type", "vlan", "id", tag); err != nil {
		return err
	}
	return managementBondIP(ctx, "link", "set", "dev", m.CandidatePort, "alias", managementCandidateAlias(m))
}

// Create empty owned links before changing persistent files or the old uplink.
func createManagementBondCandidate(ctx context.Context, m *managementBondMutation) error {
	if m == nil {
		return nil
	}
	if m.Before == nil {
		if exists(filepath.Join(sysNet, m.Binding.Device)) {
			return errors.New("new management bond device appeared after staging")
		}
		if err := managementBondIP(ctx, "link", "add", "name", m.Binding.Device, "type", "bond"); err != nil {
			return err
		}
		if err := managementBondIP(ctx, "link", "set", "dev", m.Binding.Device, "alias", bondAlias(m.Request.Bond)); err != nil {
			return err
		}
	}
	return ensureManagementCandidateVLAN(ctx, m)
}

// Verify all staged ownership before writing the management files or touching a link.
func verifyManagementBondApplyOwnership(ctx context.Context, e *ManagedEngine, m *managementBondMutation) error {
	if m == nil {
		return nil
	}
	if err := validateManagementBondMutation(m); err != nil {
		return err
	}
	if m.Before == nil {
		if err := verifyOldManagementVLAN(m.Bridge.Port); err != nil {
			return err
		}
	}
	name := m.Binding.Device
	if m.Before == nil && exists(filepath.Join(sysNet, name)) {
		return errors.New("new management bond device appeared after staging")
	}
	if err := verifyManagementBondNativeTopology(ctx, m); err != nil {
		return err
	}
	file := filepath.Join(e.networkDir, "interfaces.d", "nex-bond-"+name)
	data, err := os.ReadFile(file)
	if m.Before == nil {
		if err == nil || !errors.Is(err, os.ErrNotExist) {
			return errors.New("new management bond file appeared after staging")
		}
	} else if err != nil || string(data) != *m.BeforeConfig {
		return errors.New("previous management bond file changed after staging")
	}
	for _, member := range append(slices.Clone(m.Members), m.BeforeMembers...) {
		out, err := managementBondRun(ctx, "ethtool", "-P", member.Name)
		if err != nil || !strings.EqualFold(strings.TrimSpace(strings.TrimPrefix(string(out), "Permanent address:")), member.PermanentMAC) {
			return errors.New("management bond member identity changed before apply")
		}
		owner := master(member.Name)
		if owner != "" && owner != name && !(m.Before == nil && member.Name == strings.Split(m.Bridge.Port, ".")[0] && owner == managementBridge) {
			return errors.New("management bond member ownership changed before apply")
		}
	}
	if m.Before != nil {
		status, err := observeBond(ctx, *m.Before, *m.BeforeBinding)
		if err != nil || !status.Usable {
			return errors.New("previous management bond changed before apply")
		}
	}
	return nil
}

func applyManagementBondMutation(ctx context.Context, e *ManagedEngine, m *managementBondMutation) error {
	if m == nil {
		return nil
	}
	if err := validateManagementBondMutation(m); err != nil {
		return err
	}
	name := m.Binding.Device
	for _, member := range append(slices.Clone(m.Members), m.BeforeMembers...) {
		out, err := managementBondRun(ctx, "ethtool", "-P", member.Name)
		if err != nil || !strings.EqualFold(strings.TrimSpace(strings.TrimPrefix(string(out), "Permanent address:")), member.PermanentMAC) {
			return errors.New("management bond member identity changed before apply")
		}
		owner := master(member.Name)
		if owner != "" && owner != name && !(m.Before == nil && member.Name == strings.Split(m.Bridge.Port, ".")[0] && owner == managementBridge) {
			return errors.New("management bond member ownership changed before apply")
		}
	}
	file := filepath.Join(e.networkDir, "interfaces.d", "nex-bond-"+name)
	current, err := os.ReadFile(file)
	if err == nil && string(current) != m.Config && (m.BeforeConfig == nil || string(current) != *m.BeforeConfig) || err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("management bond file ownership changed")
	}
	if !exists(filepath.Join(sysNet, name)) || netAttr(name, "ifalias") != bondAlias(m.Request.Bond) {
		return errors.New("management bond native ownership changed")
	}
	if err := verifyManagementBondNativeTopology(ctx, m); err != nil {
		return err
	}
	if m.Before != nil {
		status, err := observeBond(ctx, *m.Before, *m.BeforeBinding)
		if err != nil || !status.Usable {
			return errors.New("previous management bond changed before apply")
		}
	}
	// The bridge and its guest taps stay in place. Only the selected old uplink
	// is released before it becomes a slave of the new bond.
	if m.Before == nil && exists(filepath.Join(sysNet, m.Bridge.Port)) && master(m.Bridge.Port) == managementBridge {
		if err := verifyOldManagementVLAN(m.Bridge.Port); err != nil {
			return err
		}
		if err := managementBondIP(ctx, "link", "set", "dev", m.Bridge.Port, "nomaster"); err != nil {
			return err
		}
		if strings.Contains(m.Bridge.Port, ".") {
			if err := verifyOldManagementVLAN(m.Bridge.Port); err != nil {
				return err
			}
			if err := managementBondIP(ctx, "link", "delete", "dev", m.Bridge.Port); err != nil {
				return err
			}
		}
	}
	if err := managementBondIP(ctx, "link", "set", "dev", name, "down"); err != nil {
		return err
	}
	modeChanged := m.Before == nil || m.Before.Mode != m.Request.Bond.Mode
	if modeChanged {
		if m.Before != nil {
			for _, member := range m.BeforeMembers {
				if master(member.Name) == name {
					if err := managementBondIP(ctx, "link", "set", "dev", member.Name, "nomaster"); err != nil {
						return err
					}
				}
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
	}
	if err := managementBondIP(ctx, "link", "set", "dev", name, "address", m.Binding.MAC, "mtu", strconv.Itoa(m.Binding.MTU)); err != nil {
		return err
	}
	// New members are installed before retired members are released.
	for _, member := range m.Binding.Members {
		if owner := master(member.Name); owner != "" && owner != name {
			return fmt.Errorf("member %s ownership changed", member.Name)
		}
		if master(member.Name) != name {
			if err := managementBondIP(ctx, "link", "set", "dev", member.Name, "down"); err != nil {
				return err
			}
			if err := managementBondIP(ctx, "link", "set", "dev", member.Name, "master", name); err != nil {
				return err
			}
		}
		if err := managementBondIP(ctx, "link", "set", "dev", member.Name, "mtu", strconv.Itoa(m.Binding.MTU), "up"); err != nil {
			return err
		}
	}
	if err := managementBondIP(ctx, "link", "set", "dev", name, "up"); err != nil {
		return err
	}
	if m.BeforeBinding != nil {
		for _, member := range m.BeforeBinding.Members {
			if slices.ContainsFunc(m.Binding.Members, func(next protocol.BondMember) bool { return next.Name == member.Name }) {
				continue
			}
			if master(member.Name) != name {
				if modeChanged {
					for _, old := range m.BeforeMembers {
						if old.Name == member.Name {
							if err := restoreManagementMember(ctx, old); err != nil {
								return err
							}
						}
					}
					continue
				}
				return errors.New("previous bond member disappeared")
			}
			// The candidate must already forward before removing an old path.
			probe := m.Binding
			probe.Members = slices.Clone(m.Binding.Members)
			for _, old := range m.BeforeBinding.Members {
				if master(old.Name) == name && !slices.ContainsFunc(probe.Members, func(next protocol.BondMember) bool { return next.Name == old.Name }) {
					probe.Members = append(probe.Members, old)
				}
			}
			slices.SortFunc(probe.Members, func(a, b protocol.BondMember) int { return strings.Compare(a.Name, b.Name) })
			probeBond := m.Request.Bond
			probeBond.Bindings = slices.Clone(probeBond.Bindings)
			for i := range probeBond.Bindings {
				if probeBond.Bindings[i].HostID == probe.HostID {
					probeBond.Bindings[i] = probe
				}
			}
			var status protocol.BondStatus
			var err error
			candidateForwarding := false
			deadline := time.Now().Add(bondSettleTimeout)
			for {
				status, err = observeBond(ctx, probeBond, probe)
				candidateForwarding = false
				for _, observed := range status.Members {
					if slices.ContainsFunc(m.Binding.Members, func(next protocol.BondMember) bool { return next.Name == observed.Name }) && observed.Carrier && (m.Request.Bond.Mode != "802.3ad" || observed.Collecting && observed.Distributing) {
						candidateForwarding = true
					}
				}
				if err == nil && status.Usable && candidateForwarding || !time.Now().Before(deadline) {
					break
				}
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(bondSettleInterval):
				}
			}
			if err != nil || !status.Usable || !candidateForwarding {
				return errors.New("replacement bond forwarding is not verified")
			}
			if err := managementBondIP(ctx, "link", "set", "dev", member.Name, "nomaster"); err != nil {
				return err
			}
			for _, old := range m.BeforeMembers {
				if old.Name == member.Name {
					if err := restoreManagementMember(ctx, old); err != nil {
						return err
					}
				}
			}
		}
	}
	if err := AtomicWrite(file, []byte(m.Config), 0644); err != nil {
		return err
	}
	if _, err := awaitBondUsable(ctx, m.Request.Bond, m.Binding); err != nil {
		return errors.New("management bond forwarding is unavailable")
	}
	return nil
}

func validateManagementBondMutation(m *managementBondMutation) error {
	if m.Request.Valid() != nil || m.Request.Action == "remove" || m.Config != bondConfig(m.Request.Bond, m.Binding) || len(m.Members) != len(m.Binding.Members) {
		return errors.New("saved management bond mutation is invalid")
	}
	found := false
	for _, binding := range m.Request.Bond.Bindings {
		found = found || reflect.DeepEqual(binding, m.Binding) && binding.HostID == m.Request.HostID
	}
	if !found || m.Bridge.Port == "" || !managementCandidatePortValid(m) || m.CandidatePortCreated && m.CandidatePort == m.Binding.Device {
		return errors.New("saved management bond binding is invalid")
	}
	if (m.Before == nil) != (m.BeforeBinding == nil) || (m.Before == nil) != (m.BeforeConfig == nil) || m.Before != nil && (m.Before.Valid() != nil || len(m.BeforeMembers) != len(m.BeforeBinding.Members) || *m.BeforeConfig != bondConfig(*m.Before, *m.BeforeBinding)) {
		return errors.New("saved previous management bond is invalid")
	}
	if m.Before != nil {
		matched := false
		for _, binding := range m.Before.Bindings {
			matched = matched || reflect.DeepEqual(binding, *m.BeforeBinding)
		}
		if m.Request.Action != "update" || m.Before.ID != m.Request.Bond.ID || m.Before.ClusterID != m.Request.Bond.ClusterID || m.Before.Generation != m.Request.ExpectedGeneration || m.BeforeBinding.HostID != m.Request.HostID || m.BeforeBinding.Device != m.Binding.Device || !matched {
			return errors.New("saved previous bond identity is invalid")
		}
	}
	for i, member := range m.BeforeMembers {
		mac, err := net.ParseMAC(member.MAC)
		if member.Name != m.BeforeBinding.Members[i].Name || !strings.EqualFold(member.PermanentMAC, m.BeforeBinding.Members[i].PermanentMAC) || err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" || member.MTU < 576 || member.MTU > 65535 {
			return errors.New("saved previous member identity is invalid")
		}
	}
	for i, member := range m.Members {
		mac, err := net.ParseMAC(member.MAC)
		if member.Name != m.Binding.Members[i].Name || member.PermanentMAC != m.Binding.Members[i].PermanentMAC || err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" || member.MTU < 576 {
			return errors.New("saved management member predecessor is invalid")
		}
	}
	return nil
}

func verifyManagementBondRollbackOwnership(ctx context.Context, e *ManagedEngine, m *managementBondMutation) error {
	if m == nil {
		return nil
	}
	if err := validateManagementBondMutation(m); err != nil {
		return err
	}
	name := m.Binding.Device
	data, err := os.ReadFile(filepath.Join(e.networkDir, "interfaces.d", "nex-bond-"+name))
	if err == nil && string(data) != m.Config && (m.BeforeConfig == nil || string(data) != *m.BeforeConfig) || err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("management bond file changed; rollback needs attention")
	}
	if err := verifyManagementBondNativeTopology(ctx, m); err != nil {
		return err
	}
	if !exists(filepath.Join(sysNet, name)) {
		if m.Before != nil {
			return errors.New("previous management bond is missing; rollback needs attention")
		}
		return nil
	}
	if netAttr(name, "ifalias") != bondAlias(m.Request.Bond) {
		return errors.New("management bond owner changed; rollback needs attention")
	}
	for _, member := range append(slices.Clone(m.Members), m.BeforeMembers...) {
		out, err := managementBondRun(ctx, "ethtool", "-P", member.Name)
		if err != nil || !strings.EqualFold(strings.TrimSpace(strings.TrimPrefix(string(out), "Permanent address:")), member.PermanentMAC) {
			return errors.New("management bond member identity changed; rollback needs attention")
		}
		owner := master(member.Name)
		if owner != "" && owner != name && !(m.Before == nil && member.Name == strings.Split(m.Bridge.Port, ".")[0] && owner == managementBridge) {
			return errors.New("management bond member owner changed; rollback needs attention")
		}
	}
	return nil
}

func rollbackManagementBondMutation(ctx context.Context, e *ManagedEngine, m *managementBondMutation) error {
	if m == nil {
		return nil
	}
	if err := validateManagementBondMutation(m); err != nil {
		return err
	}
	name := m.Binding.Device
	file := filepath.Join(e.networkDir, "interfaces.d", "nex-bond-"+name)
	data, err := os.ReadFile(file)
	if err == nil && string(data) != m.Config && (m.BeforeConfig == nil || string(data) != *m.BeforeConfig) || err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("management bond file changed; rollback needs attention")
	}
	if exists(filepath.Join(sysNet, name)) {
		if netAttr(name, "ifalias") != bondAlias(m.Request.Bond) {
			return errors.New("management bond owner changed; rollback needs attention")
		}
		for _, member := range m.Members {
			out, err := managementBondRun(ctx, "ethtool", "-P", member.Name)
			if err != nil || !strings.EqualFold(strings.TrimSpace(strings.TrimPrefix(string(out), "Permanent address:")), member.PermanentMAC) {
				return errors.New("management bond member identity changed; rollback needs attention")
			}
			owner := master(member.Name)
			if owner != "" && owner != name && !(owner == managementBridge && member.Name == m.Bridge.Port) {
				return errors.New("management bond member owner changed; rollback needs attention")
			}
		}
		if m.Before == nil {
			port := m.CandidatePort
			if master(port) == managementBridge {
				if err := managementBondIP(ctx, "link", "set", "dev", port, "nomaster"); err != nil {
					return err
				}
			}
			if port != name && exists(filepath.Join(sysNet, port)) {
				if !m.CandidatePortCreated || !managementCandidateOwned(ctx, m) {
					return errors.New("candidate management VLAN ownership changed")
				}
				if err := managementBondIP(ctx, "link", "delete", "dev", port); err != nil {
					return err
				}
			}
			for _, member := range m.Members {
				if master(member.Name) == name {
					if err := managementBondIP(ctx, "link", "set", "dev", member.Name, "nomaster"); err != nil {
						return err
					}
				}
				state := "down"
				if member.Up {
					state = "up"
				}
				if err := managementBondIP(ctx, "link", "set", "dev", member.Name, "address", member.MAC, "mtu", strconv.Itoa(member.MTU), state); err != nil {
					return err
				}
			}
			if err := managementBondIP(ctx, "link", "delete", "dev", name); err != nil {
				return err
			}
		} else {
			if err := restorePreviousManagementBond(ctx, m); err != nil {
				return err
			}
		}
	}
	if m.BeforeConfig != nil {
		if !exists(filepath.Join(sysNet, name)) {
			return errors.New("previous management bond is missing; rollback needs attention")
		}
		return AtomicWrite(file, []byte(*m.BeforeConfig), 0644)
	}
	if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Confirmed native ownership enters the same local child journal as an unused
// bond. A restart between confirmation and this write replays this exact receipt.
func finalizeManagementBond(e *ManagedEngine, rec *ManagementNetworkRecord) error {
	m := rec.BondMutation
	if m == nil || rec.Stage != protocol.ManagementNetworkApplied && rec.Stage != protocol.ManagementNetworkConfirmed && rec.Stage != protocol.ManagementNetworkRolledBack && rec.Stage != protocol.ManagementNetworkCancelled {
		return nil
	}
	if err := validateManagementBondMutation(m); err != nil {
		return err
	}
	old, err := e.readJournal(m.Request.OperationID + ".json")
	if err == nil {
		if old.Command.Bond == nil || !reflect.DeepEqual(*old.Command.Bond, m.Request) {
			return errors.New("management bond child identity is already in use")
		}
		if old.Result.Status == "succeeded" && rec.Stage != protocol.ManagementNetworkConfirmed || old.Result.Status == "failed" && rec.Stage != protocol.ManagementNetworkRolledBack && rec.Stage != protocol.ManagementNetworkCancelled {
			return errors.New("management bond child terminal outcome changed")
		}
		if old.Result.Status == "succeeded" || old.Result.Status == "failed" {
			return nil // A terminal receipt is immutable; current health is reported separately.
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return errors.New("management bond child journal is unreadable")
	}

	status := protocol.BondStatus{BondID: m.Request.Bond.ID, HostID: m.Request.HostID, OperationID: m.Request.OperationID, Action: m.Request.Action, Status: "failed", Device: m.Binding.Device, Generation: m.Request.Bond.Generation, Mode: m.Request.Bond.Mode, MTU: m.Binding.MTU, Health: "unknown", ObservedAt: time.Now().UTC(), Error: "management bond change was rolled back"}
	stage := "rolled-back"
	if rec.Stage == protocol.ManagementNetworkApplied {
		status.Status, status.Error, stage = "needs_attention", "Management network confirmation required", "pending"
	}
	if rec.Stage == protocol.ManagementNetworkConfirmed {
		var err error
		status, err = observeBond(context.Background(), m.Request.Bond, m.Binding)
		if err != nil || !status.Usable {
			return errors.New("confirmed management bond forwarding cannot be verified")
		}
		status.OperationID, status.Action, status.Status, status.AppliedRevision = m.Request.OperationID, m.Request.Action, "succeeded", m.Request.Bond.Generation
		stage = "applied"
	}
	kind := "bond-local-" + m.Request.Action
	request := m.Request
	record := &managedBondRecord{Local: true, Binding: m.Binding, Members: m.Members, Stage: stage, Config: m.Config}
	if request.Action == "update" {
		record.Mutation = m
	}
	journal := managedJournal{Command: protocol.Command{OperationID: request.OperationID, Kind: kind, Bond: &request}, Stage: "complete", BondRecord: record, Result: protocol.Result{OperationID: request.OperationID, Status: status.Status, Error: status.Error, ObservedAt: status.ObservedAt, Bond: &protocol.BondRegistration{Bond: request.Bond, OperationID: request.OperationID, Status: status.Status, Error: status.Error, MemberAccess: []protocol.BondStatus{status}}}}
	return e.save(journal)
}

func verifyManagementBondReady(ctx context.Context, e *ManagedEngine, rec *ManagementNetworkRecord) error {
	m := rec.BondMutation
	if m == nil {
		return nil
	}
	if err := validateManagementBondMutation(m); err != nil {
		return err
	}
	data, err := os.ReadFile(filepath.Join(e.networkDir, "interfaces.d", "nex-bond-"+m.Binding.Device))
	if err != nil || string(data) != m.Config || netAttr(m.Binding.Device, "ifalias") != bondAlias(m.Request.Bond) || master(managementPort(managementNIC(rec.Spec))) != managementBridge || !strings.EqualFold(netAttr(managementBridge, "address"), managementNIC(rec.Spec).BridgeMAC) {
		return errors.New("management bond ownership or bridge changed before confirmation")
	}
	for _, member := range m.Members {
		out, err := managementBondRun(ctx, "ethtool", "-P", member.Name)
		if err != nil || !strings.EqualFold(strings.TrimSpace(strings.TrimPrefix(string(out), "Permanent address:")), member.PermanentMAC) {
			return errors.New("management bond member identity changed before confirmation")
		}
	}
	status, err := observeBond(ctx, m.Request.Bond, m.Binding)
	if err != nil || !status.Usable {
		return errors.New("management bond forwarding cannot be verified before confirmation")
	}
	return nil
}

func restoreManagementMember(ctx context.Context, member bondMemberBefore) error {
	state := "down"
	if member.Up {
		state = "up"
	}
	return managementBondIP(ctx, "link", "set", "dev", member.Name, "address", member.MAC, "mtu", strconv.Itoa(member.MTU), state)
}

func restorePreviousManagementBond(ctx context.Context, m *managementBondMutation) error {
	name := m.Binding.Device
	for _, member := range append(slices.Clone(m.Members), m.BeforeMembers...) {
		out, err := managementBondRun(ctx, "ethtool", "-P", member.Name)
		if err != nil || !strings.EqualFold(strings.TrimSpace(strings.TrimPrefix(string(out), "Permanent address:")), member.PermanentMAC) {
			return errors.New("management bond member identity changed; rollback needs attention")
		}
		owner := master(member.Name)
		if owner != "" && owner != name {
			return errors.New("management bond member owner changed; rollback needs attention")
		}
	}
	if err := managementBondIP(ctx, "link", "set", "dev", name, "down"); err != nil {
		return err
	}
	for _, member := range append(slices.Clone(m.Members), m.BeforeMembers...) {
		if master(member.Name) == name {
			if err := managementBondIP(ctx, "link", "set", "dev", member.Name, "nomaster"); err != nil {
				return err
			}
		}
	}
	args := []string{"link", "set", "dev", name, "type", "bond", "mode", m.Before.Mode, "miimon", "100"}
	if m.Before.Mode == "active-backup" {
		args = append(args, "primary_reselect", "failure")
	} else {
		args = append(args, "lacp_active", "1", "lacp_rate", "fast", "xmit_hash_policy", "layer2+3", "min_links", "1")
	}
	if err := managementBondIP(ctx, args...); err != nil {
		return err
	}
	if err := managementBondIP(ctx, "link", "set", "dev", name, "address", m.BeforeBinding.MAC, "mtu", strconv.Itoa(m.BeforeBinding.MTU)); err != nil {
		return err
	}
	for _, member := range m.BeforeMembers {
		if master(member.Name) != name {
			if err := managementBondIP(ctx, "link", "set", "dev", member.Name, "down"); err != nil {
				return err
			}
			if err := managementBondIP(ctx, "link", "set", "dev", member.Name, "master", name); err != nil {
				return err
			}
		}
		if err := managementBondIP(ctx, "link", "set", "dev", member.Name, "mtu", strconv.Itoa(m.BeforeBinding.MTU), "up"); err != nil {
			return err
		}
	}
	for _, member := range m.Members {
		if slices.ContainsFunc(m.BeforeMembers, func(old bondMemberBefore) bool { return old.Name == member.Name }) {
			continue
		}
		if master(member.Name) == name {
			if err := managementBondIP(ctx, "link", "set", "dev", member.Name, "nomaster"); err != nil {
				return err
			}
		}
		if err := restoreManagementMember(ctx, member); err != nil {
			return err
		}
	}
	if err := managementBondIP(ctx, "link", "set", "dev", name, "up"); err != nil {
		return err
	}
	if _, err := awaitBondUsable(ctx, *m.Before, *m.BeforeBinding); err != nil {
		return errors.New("previous management bond forwarding cannot be verified")
	}
	return nil
}
