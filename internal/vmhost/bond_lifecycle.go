// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// managedBondRecord records the native predecessor before an operation changes it.
type managedBondRecord struct {
	Local    bool                    `json:"local"`
	Binding  protocol.BondBinding    `json:"binding"`
	Members  []bondMemberBefore      `json:"members"`
	Stage    string                  `json:"stage"`
	Config   string                  `json:"config"`
	Touched  int                     `json:"touched"`
	Mutation *managementBondMutation `json:"mutation,omitempty"`
}

type bondMemberBefore struct {
	Name         string `json:"name"`
	PermanentMAC string `json:"permanent_mac"`
	MAC          string `json:"mac"`
	MTU          int    `json:"mtu"`
	Up           bool   `json:"up"`
}

func validateManagedBondJournal(j managedJournal) error {
	if j.BondRecord == nil {
		return nil
	}
	if !j.BondRecord.Local || j.Command.Bond == nil || j.Command.Kind != "bond-local-create" && j.Command.Kind != "bond-local-update" && j.Command.Kind != "bond-local-remove" {
		return errors.New("invalid local bond record")
	}
	r := j.BondRecord
	remove := j.Command.Kind == "bond-local-remove"
	if r.Touched < 0 || r.Touched > len(r.Members) || len(r.Members) != len(r.Binding.Members) || !remove && r.Config != bondConfig(j.Command.Bond.Bond, r.Binding) {
		return errors.New("invalid bond predecessor")
	}
	bound := remove
	for _, binding := range j.Command.Bond.Bond.Bindings {
		bound = bound || reflect.DeepEqual(binding, r.Binding) && binding.HostID == j.Command.Bond.HostID
	}
	if !bound {
		return errors.New("bond predecessor is not bound to this host")
	}
	for i, member := range r.Members {
		mac, err := net.ParseMAC(member.MAC)
		if member.Name != r.Binding.Members[i].Name || !strings.EqualFold(member.PermanentMAC, r.Binding.Members[i].PermanentMAC) || err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" || member.MTU < 1 || member.MTU > 65535 {
			return errors.New("invalid bond member predecessor")
		}
	}
	if r.Mutation != nil && (j.Command.Kind != "bond-local-update" || validateManagementBondMutation(r.Mutation) != nil || !reflect.DeepEqual(r.Mutation.Request, *j.Command.Bond) || !reflect.DeepEqual(r.Mutation.Binding, r.Binding) || !reflect.DeepEqual(r.Mutation.Members, r.Members) || r.Mutation.Config != r.Config) {
		return errors.New("invalid bond update predecessor")
	}
	switch r.Stage {
	case "creating", "pending", "updating", "applied", "removing", "rolled-back", "removed":
		return nil
	default:
		return errors.New("invalid bond journal stage")
	}
}

// inspectUnusedBondMembers is deliberately restrictive: configuration or topology that
// Core cannot prove unused is left to the staged management/storage transaction.
func inspectUnusedBondMembers(ctx context.Context, bond protocol.Bond, binding protocol.BondBinding, networkDir string) ([]bondMemberBefore, error) {
	if err := bond.Valid(); err != nil {
		return nil, err
	}
	found := false
	for _, desired := range bond.Bindings {
		found = found || reflect.DeepEqual(desired, binding)
	}
	if !found {
		return nil, fmt.Errorf("bond binding is not in the desired record")
	}
	if exists(filepath.Join(sysNet, binding.Device)) {
		return nil, fmt.Errorf("device %s already exists", binding.Device)
	}
	devices, err := os.ReadDir(sysNet)
	if err != nil {
		return nil, fmt.Errorf("host interfaces cannot be inspected: %w", err)
	}
	for _, device := range devices {
		info, err := os.Stat(filepath.Join(sysNet, device.Name()))
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			continue
		}
		address, err := os.ReadFile(filepath.Join(sysNet, device.Name(), "address"))
		if err != nil {
			return nil, fmt.Errorf("interface %s address cannot be inspected: %w", device.Name(), err)
		}
		if strings.EqualFold(strings.TrimSpace(string(address)), binding.MAC) {
			return nil, fmt.Errorf("bond MAC is already in use by %s", device.Name())
		}
	}
	configs, routes, err := inspectBondEnvironment(ctx, networkDir)
	if err != nil {
		return nil, err
	}
	before := make([]bondMemberBefore, 0, len(binding.Members))
	for _, member := range binding.Members {
		current, err := inspectBondMember(ctx, member, configs, routes)
		if err != nil {
			return nil, err
		}
		before = append(before, current)
	}
	return before, nil
}

func inspectBondEnvironment(ctx context.Context, networkDir string) ([][]byte, []map[string]any, error) {
	interfaces, err := os.ReadFile(filepath.Join(networkDir, "interfaces"))
	if err != nil {
		return nil, nil, fmt.Errorf("read host network configuration: %w", err)
	}
	entries, err := os.ReadDir(filepath.Join(networkDir, "interfaces.d"))
	if err != nil {
		return nil, nil, err
	}
	configs := [][]byte{interfaces}
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			return nil, nil, fmt.Errorf("unsupported network configuration entry %s", entry.Name())
		}
		b, err := os.ReadFile(filepath.Join(networkDir, "interfaces.d", entry.Name()))
		if err != nil {
			return nil, nil, err
		}
		configs = append(configs, b)
	}
	sourced := false
	for i, config := range configs {
		for _, line := range strings.Split(string(config), "\n") {
			fields := strings.Fields(line)
			if len(fields) > 0 && (fields[0] == "source" || fields[0] == "source-directory") {
				if len(fields) != 2 || fields[0] == "source" && fields[1] != "/etc/network/interfaces.d/*" || fields[0] == "source-directory" && fields[1] != "/etc/network/interfaces.d" {
					return nil, nil, fmt.Errorf("host network configuration has an unsupported include")
				}
				if i == 0 {
					sourced = true
				}
			}
		}
	}
	if !sourced {
		return nil, nil, fmt.Errorf("host network configuration does not source interfaces.d")
	}
	var allRoutes []map[string]any
	for _, family := range []string{"-4", "-6"} {
		out, err := run(ctx, "ip", "-j", family, "route", "show", "table", "all")
		if err != nil {
			return nil, nil, fmt.Errorf("read host routes: %w", err)
		}
		var routes []map[string]any
		if err := json.Unmarshal(out, &routes); err != nil {
			return nil, nil, fmt.Errorf("decode host routes: %w", err)
		}
		if routes == nil {
			return nil, nil, fmt.Errorf("host route list is missing")
		}
		for _, route := range routes {
			if !bondAutomaticIPv6Route(route) {
				allRoutes = append(allRoutes, route)
			}
		}
	}
	return configs, allRoutes, nil
}

func inspectBondMember(ctx context.Context, member protocol.BondMember, configs [][]byte, routes []map[string]any) (bondMemberBefore, error) {
	if bondRouteUses(routes, member.Name) {
		return bondMemberBefore{}, fmt.Errorf("member %s carries a host route", member.Name)
	}
	path := filepath.Join(sysNet, member.Name)
	if !exists(filepath.Join(path, "device")) || netAttr(member.Name, "type") != "1" || master(member.Name) != "" {
		return bondMemberBefore{}, fmt.Errorf("member %s is not an unused physical Ethernet interface", member.Name)
	}
	upper, err := filepath.Glob(filepath.Join(path, "upper_*"))
	if err != nil || len(upper) != 0 {
		return bondMemberBefore{}, fmt.Errorf("member %s has dependent interfaces", member.Name)
	}
	for _, config := range configs {
		if bondConfigUsesMember(config, member.Name) {
			return bondMemberBefore{}, fmt.Errorf("member %s is referenced by host network configuration", member.Name)
		}
	}
	out, err := run(ctx, "ethtool", "-P", member.Name)
	if err != nil || !strings.EqualFold(strings.TrimSpace(strings.TrimPrefix(string(out), "Permanent address:")), member.PermanentMAC) {
		return bondMemberBefore{}, fmt.Errorf("member %s permanent identity is unavailable or changed", member.Name)
	}
	iface, err := bondInterfaceByName(member.Name)
	if err != nil {
		return bondMemberBefore{}, err
	}
	if len(iface.HardwareAddr) != 6 || iface.HardwareAddr[0]&1 != 0 || iface.HardwareAddr.String() == "00:00:00:00:00:00" {
		return bondMemberBefore{}, fmt.Errorf("member %s current MAC cannot be restored", member.Name)
	}
	addrs, err := bondInterfaceAddrs(iface)
	if err != nil {
		return bondMemberBefore{}, fmt.Errorf("member %s addresses cannot be inspected", member.Name)
	}
	for _, addr := range addrs {
		ip, ok := addr.(*net.IPNet)
		if !ok || ip.IP.To4() != nil || !ip.IP.IsLinkLocalUnicast() {
			return bondMemberBefore{}, fmt.Errorf("member %s has host addresses", member.Name)
		}
	}
	mtu, err := strconv.Atoi(netAttr(member.Name, "mtu"))
	if err != nil || mtu != iface.MTU {
		return bondMemberBefore{}, fmt.Errorf("member %s MTU cannot be verified", member.Name)
	}
	return bondMemberBefore{Name: member.Name, PermanentMAC: member.PermanentMAC, MAC: iface.HardwareAddr.String(), MTU: mtu, Up: iface.Flags&net.FlagUp != 0}, nil
}

// A bare manual stanza does not activate or configure an interface. Keep the
// original file intact so bond removal restores the installer configuration.
func bondConfigUsesMember(config []byte, name string) bool {
	member := regexp.MustCompile(`(^|[^a-zA-Z0-9_-])` + regexp.QuoteMeta(name) + `([^a-zA-Z0-9_-]|$)`)
	manual := false
	for _, line := range strings.Split(string(config), "\n") {
		line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "iface" {
			manual = len(fields) == 4 && fields[1] == name && fields[2] == "inet" && fields[3] == "manual"
			if manual {
				continue
			}
		} else if fields[0] == "auto" || fields[0] == "allow-hotplug" || fields[0] == "source" || fields[0] == "source-directory" {
			manual = false
		} else if manual {
			return true
		}
		if member.MatchString(line) {
			return true
		}
	}
	return false
}

// ManagementBondRequired identifies a selected live br0 uplink. The staged
// management transaction performs the full dependency and recovery checks.
func (e *ManagedEngine) ManagementBondRequired(ctx context.Context, desired protocol.Bond, hostID string) (bool, error) {
	if desired.Valid() != nil {
		return false, errors.New("invalid desired bond")
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return false, err
	}
	defer unlock(lock)
	managementMu.Lock()
	defer managementMu.Unlock()
	return managementBondRequiredLocked(desired, hostID)
}

func managementBondRequiredLocked(desired protocol.Bond, hostID string) (bool, error) {
	if !exists(filepath.Join(sysNet, managementBridge)) {
		return false, nil
	}
	bridge := currentManagementBridge()
	if bridge.Port == "" || !exists(filepath.Join(sysNet, bridge.Port)) || master(bridge.Port) != managementBridge {
		return false, errors.New("management bridge uplink cannot be verified")
	}
	raw, _, _ := strings.Cut(bridge.Port, ".")
	for _, binding := range desired.Bindings {
		if binding.HostID != hostID {
			continue
		}
		if binding.Device == raw {
			return true, nil
		}
		for _, member := range binding.Members {
			if member.Name == raw {
				return true, nil
			}
		}
		return false, nil
	}
	return false, errors.New("bond has no local binding")
}

func inspectManagementBondChoice(name string, configs [][]byte, routes []map[string]any, port string) error {
	if bondRouteUses(routes, name) {
		return errors.New("Interface carries a host route")
	}
	for _, config := range configs[1:] {
		if regexp.MustCompile(`(?m)(^|[^a-zA-Z0-9_-])` + regexp.QuoteMeta(name) + `([^a-zA-Z0-9_-]|$)`).Match(config) {
			return errors.New("Interface has another network configuration")
		}
	}
	interfaces, ok := ParseManagementNetworkSpec(string(configs[0]), nil)
	if !ok {
		return errors.New("Management network configuration cannot be inspected")
	}
	for _, nic := range interfaces.Interfaces {
		if nic.Name == name && !nic.Management && (nic.Mode != "disabled" || nic.IPv6Address != "") {
			return errors.New("Interface has host addressing")
		}
	}
	if len(guestVLANUplinks()[name]) != 0 {
		return errors.New("Guest VLANs use this interface")
	}
	upper, err := filepath.Glob(filepath.Join(sysNet, name, "upper_*"))
	if err != nil {
		return errors.New("Interface dependencies cannot be inspected")
	}
	wantUpper := managementBridge
	if port != name {
		wantUpper = port
	}
	for _, path := range upper {
		if filepath.Base(path) != "upper_"+wantUpper {
			return errors.New("Interface has another dependent link")
		}
	}
	iface, err := bondInterfaceByName(name)
	if err != nil || len(iface.HardwareAddr) != 6 || iface.HardwareAddr[0]&1 != 0 || iface.HardwareAddr.String() == "00:00:00:00:00:00" {
		return errors.New("Interface MAC cannot be restored")
	}
	addrs, err := bondInterfaceAddrs(iface)
	if err != nil {
		return errors.New("Interface addresses cannot be inspected")
	}
	for _, addr := range addrs {
		ip, ok := addr.(*net.IPNet)
		if !ok || ip.IP.To4() != nil || !ip.IP.IsLinkLocalUnicast() {
			return errors.New("Interface has host addresses")
		}
	}
	mtu, err := strconv.Atoi(netAttr(name, "mtu"))
	if err != nil || mtu != iface.MTU {
		return errors.New("Interface MTU cannot be verified")
	}
	return nil
}

// BondMemberChoices reports the same local prerequisites used by unused-member apply.
// Apply repeats them under the native lock; an inventory observation is not a reservation.
func (e *ManagedEngine) BondMemberChoices(ctx context.Context, hostID string) ([]protocol.BondMemberChoice, error) {
	if hostID == "" {
		return nil, errors.New("host identity is unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock(lock)
	js, err := e.journalsShared()
	if err != nil {
		return nil, err
	}
	managementMu.Lock()
	defer managementMu.Unlock()
	block := ""
	for _, j := range js {
		if bondOperationConflictsShared(j) {
			block = "An unresolved host operation must finish first"
			break
		}
	}
	management, err := loadManagementRecord(filepath.Dir(e.stateDir))
	if err != nil {
		block = "Management network state is unavailable"
	}
	if management != nil && (management.Stage == protocol.ManagementNetworkStaged || management.Stage == protocol.ManagementNetworkApplied) {
		block = "A management network change is pending"
	}
	if !exists(filepath.Join(etcRoot, "etc/network/if-pre-up.d/ifenslave")) {
		block = "Bond support is unavailable on this host"
	}
	configs, routes, err := inspectBondEnvironment(ctx, e.networkDir)
	if err != nil {
		block = "Host network configuration or routes cannot be inspected"
	}
	managementPort := ""
	if exists(filepath.Join(sysNet, managementBridge)) {
		bridge := currentManagementBridge()
		if bridge.Port != "" && exists(filepath.Join(sysNet, bridge.Port)) && master(bridge.Port) == managementBridge {
			managementPort = bridge.Port
		}
	}
	entries, err := os.ReadDir(sysNet)
	if err != nil {
		return nil, err
	}
	networks := appliedNetworkProjectionShared(js)
	choices := []protocol.BondMemberChoice{}
	namePattern := regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,14}$`)
	for _, entry := range entries {
		name := entry.Name()
		if !exists(filepath.Join(sysNet, name, "device")) || netAttr(name, "type") != "1" {
			continue
		}
		choice := protocol.BondMemberChoice{Name: name}
		managementRaw, _, _ := strings.Cut(managementPort, ".")
		choice.RequiresStage = managementRaw != "" && managementRaw == name
		if mtu, err := strconv.Atoi(netAttr(name, "mtu")); err == nil && mtu > 0 {
			choice.MTU = mtu
		}
		out, readErr := run(ctx, "ethtool", "-P", name)
		address, ok := strings.CutPrefix(strings.TrimSpace(string(out)), "Permanent address:")
		address = strings.TrimSpace(address)
		mac, parseErr := net.ParseMAC(address)
		if readErr != nil || !ok || parseErr != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" {
			choice.Reason = "Permanent MAC is unavailable"
		} else {
			choice.PermanentMAC = mac.String()
			if block != "" {
				choice.Reason = block
			} else if !namePattern.MatchString(name) {
				choice.Reason = "Interface name is not supported"
			} else {
				for _, network := range networks {
					if (network.Uplink == name || network.Source == name) && !(choice.RequiresStage && network.Kind == "bridge" && network.Source == managementBridge) {
						choice.Reason = "A network uses this interface"
					}
					for _, uplink := range network.HostUplinks {
						if uplink.HostID == hostID && uplink.Uplink == name {
							choice.Reason = "A network uses this interface"
						}
					}
				}
				if choice.Reason == "" {
					if choice.RequiresStage {
						if err := inspectManagementBondChoice(name, configs, routes, managementPort); err != nil {
							choice.Reason = err.Error()
						} else {
							choice.Eligible = true
						}
					} else if _, err := inspectBondMember(ctx, protocol.BondMember{Name: name, PermanentMAC: choice.PermanentMAC}, configs, routes); err != nil {
						choice.Reason = err.Error()
					} else {
						choice.Eligible = true
					}
				}
			}
		}
		choices = append(choices, choice)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return choices, nil
}

func bondOperationConflicts(j managedJournal) bool {
	return bondOperationConflictsShared(&j)
}

func bondOperationConflictsShared(j *managedJournal) bool {
	if j.Result.Status != "pending" && j.Result.Status != "needs_attention" {
		return false
	}
	switch j.Command.Kind {
	case "vm-power", "snapshot-create", "snapshot-delete", "vm-media":
		return false
	default:
		return true
	}
}

// Only kernel IPv6 housekeeping routes are safe on an otherwise unaddressed link.
func bondAutomaticIPv6Route(route map[string]any) bool {
	if route["protocol"] != "kernel" {
		return false
	}
	for _, key := range []string{"gateway", "via", "multipath", "nexthops"} {
		if value, ok := route[key]; ok && value != "" {
			return false
		}
	}
	dst, _ := route["dst"].(string)
	ip, subnet, err := net.ParseCIDR(dst)
	if err != nil {
		ip = net.ParseIP(dst)
	}
	if ip == nil || ip.To4() != nil {
		return false
	}
	kind, _ := route["type"].(string)
	if kind == "multicast" {
		return dst == "ff00::/8" && route["table"] == "local"
	}
	if !ip.IsLinkLocalUnicast() {
		return false
	}
	if kind == "local" {
		return route["table"] == "local" && (subnet == nil || strings.HasSuffix(dst, "/128"))
	}
	if kind != "" && kind != "unicast" {
		return false
	}
	if subnet == nil {
		return false
	}
	ones, _ := subnet.Mask.Size()
	return ones >= 10
}

func bondRouteUses(value any, device string) bool {
	switch v := value.(type) {
	case []map[string]any:
		for _, item := range v {
			if bondRouteUses(item, device) {
				return true
			}
		}
	case []any:
		for _, item := range v {
			if bondRouteUses(item, device) {
				return true
			}
		}
	case map[string]any:
		for key, item := range v {
			if key == "dev" && item == device {
				return true
			}
			if bondRouteUses(item, device) {
				return true
			}
		}
	}
	return false
}

var ErrBondUncertain = errors.New("bond native state requires reconciliation")

var inspectBondMembers = inspectUnusedBondMembers
var observeBond = ObserveBond
var bondInterfaceByName = net.InterfaceByName
var bondInterfaceAddrs = func(iface *net.Interface) ([]net.Addr, error) { return iface.Addrs() }

type localBondExecutionKey struct{}
type masterBondExecutionKey struct{}

// ExecuteMasterBondCreate retains master authority admission while a create,
// update or removal desired journal is written under the native operations lock.
func (e *ManagedEngine) ExecuteMasterBondCreate(ctx context.Context, c protocol.Command, admit func() (func(), error)) (protocol.Result, error) {
	if c.Bond == nil || admit == nil || c.Kind != "bond-create" && c.Kind != "bond-update" && c.Kind != "bond-remove" || c.Kind == "bond-create" && c.Bond.Action != "create" || c.Kind == "bond-update" && c.Bond.Action != "update" || c.Kind == "bond-remove" && c.Bond.Action != "remove" {
		return protocol.Result{OperationID: c.OperationID, Status: "failed", Error: "invalid bond request"}, nil
	}
	var release func()
	defer func() {
		if release != nil {
			release()
		}
	}()
	guard := func(_ context.Context, _ []managedJournal) error {
		var err error
		release, err = admit()
		return err
	}
	return e.execute(context.WithValue(ctx, masterBondExecutionKey{}, true), c, nil, nil, nil, guard)
}

func masterBondExecution(ctx context.Context) bool {
	return ctx.Value(masterBondExecutionKey{}) == true
}

// ExecuteLocalBond admits a host-local mutation under the native lock and retains the
// agent's authority guard through the journal and native operation.
func (e *ManagedEngine) ExecuteLocalBond(ctx context.Context, c protocol.Command, admit func() (func(), error)) (protocol.Result, error) {
	if c.Bond == nil || admit == nil || c.Kind != "bond-local-create" && c.Kind != "bond-local-update" && c.Kind != "bond-local-remove" && c.Kind != "bond-local-rehome" || c.Kind == "bond-local-create" && c.Bond.Action != "create" || c.Kind == "bond-local-update" && c.Bond.Action != "update" || c.Kind == "bond-local-remove" && c.Bond.Action != "remove" || c.Kind == "bond-local-rehome" && c.Bond.Action != "create" && c.Bond.Action != "update" {
		return protocol.Result{OperationID: c.OperationID, Status: "failed", Error: "invalid bond request"}, nil
	}
	var release func()
	defer func() {
		if release != nil {
			release()
		}
	}()
	guard := func(_ context.Context, _ []managedJournal) error {
		var err error
		release, err = admit()
		return err
	}
	return e.execute(context.WithValue(ctx, localBondExecutionKey{}, true), c, nil, nil, nil, guard)
}

func localBondExecution(ctx context.Context) bool { return ctx.Value(localBondExecutionKey{}) == true }

// AppliedBonds projects the latest succeeded bond receipts from the complete host journal.
// Tombstones stay in the projection so adoption cannot revive a removed identity.
func (e *ManagedEngine) AppliedBonds() ([]protocol.BondRegistration, error) {
	js, bad := e.readableShared()
	if len(bad) != 0 {
		return nil, ErrManagedJournalIncomplete
	}
	return appliedBondProjectionShared(js)
}

// AppliedBondsForCluster excludes immutable receipts from former clusters.
func (e *ManagedEngine) AppliedBondsForCluster(clusterID string) ([]protocol.BondRegistration, error) {
	if clusterID == "" {
		return nil, errors.New("bond cluster identity is unavailable")
	}
	js, bad := e.readableShared()
	if len(bad) != 0 {
		return nil, ErrManagedJournalIncomplete
	}
	return appliedBondProjectionForClusterShared(js, clusterID)
}

func appliedBondProjectionForCluster(js []managedJournal, clusterID string) ([]protocol.BondRegistration, error) {
	return appliedBondProjectionForClusterShared(sharedJournalsOf(js), clusterID)
}

func appliedBondProjectionForClusterShared(js []*managedJournal, clusterID string) ([]protocol.BondRegistration, error) {
	var scoped []*managedJournal
	for _, j := range js {
		if j.Command.Bond != nil && j.Command.Bond.Bond.ClusterID == clusterID {
			scoped = append(scoped, j)
		}
	}
	return appliedBondProjectionShared(scoped)
}

// AdoptBondAuthority copies verified master-owned desired receipts before promotion.
// The caller authenticates the signed replica and keeps the transfer record active.
func (e *ManagedEngine) AdoptBondAuthority(ctx context.Context, clusterID, oldMaster string, records []protocol.BondRegistration) error {
	if !filepath.IsAbs(e.stateDir) || filepath.Clean(e.stateDir) == "/" {
		return errors.New("managed state requires an absolute non-root directory")
	}
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		return err
	}
	real, err := filepath.EvalSymlinks(e.stateDir)
	if err != nil || real != e.stateDir {
		return errors.New("managed state must not use symlinks")
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	js, err := e.journals()
	if err != nil {
		return err
	}
	current, err := appliedBondProjectionForCluster(js, clusterID)
	if err != nil {
		return err
	}
	want, have := map[string]protocol.BondRegistration{}, map[string]protocol.BondRegistration{}
	for _, record := range records {
		if record.Bond.Valid() != nil || record.Bond.ClusterID != clusterID || record.Status != "succeeded" || !identifier.MatchString(record.OperationID) {
			return errors.New("replicated bond authority is invalid")
		}
		if _, duplicate := want[record.Bond.ID]; duplicate {
			return errors.New("replicated bond authority contains duplicate identities")
		}
		want[record.Bond.ID] = record
	}
	for _, record := range current {
		next, ok := want[record.Bond.ID]
		if !ok || record.Bond.Generation > next.Bond.Generation || record.Tombstone && record.Bond.Generation != next.Bond.Generation {
			return errors.New("local bond authority conflicts with the replica")
		}
		if record.Bond.Generation == next.Bond.Generation && (!reflect.DeepEqual(record.Bond, next.Bond) || record.Tombstone != next.Tombstone || record.OperationID != next.OperationID) {
			return errors.New("replicated bond generation conflicts with local authority")
		}
		have[record.Bond.ID] = record
	}
	for _, record := range records {
		if old, ok := have[record.Bond.ID]; ok && old.Bond.Generation == record.Bond.Generation {
			continue
		}
		for _, j := range js {
			if j.Command.OperationID == record.OperationID {
				return errors.New("replicated bond operation identity is already in use")
			}
		}
		action, expected := "create", uint64(0)
		if record.Bond.Generation > 1 {
			action, expected = "update", record.Bond.Generation-1
		}
		if record.Tombstone {
			action, expected = "remove", record.Bond.Generation-1
		}
		request := &protocol.BondRequest{OperationID: record.OperationID, HostID: oldMaster, Action: action, ExpectedGeneration: expected, Bond: record.Bond}
		if err := request.Valid(); err != nil {
			return errors.New("replicated bond generation is invalid")
		}
		receipt := record
		receipt.MemberAccess = nil
		j := managedJournal{Command: protocol.Command{OperationID: request.OperationID, Kind: "bond-adopt", Bond: request}, Result: protocol.Result{OperationID: request.OperationID, Status: "succeeded", Bond: &receipt, ObservedAt: time.Now().UTC()}, Stage: "bond-adopted"}
		if err := e.save(j); err != nil {
			return err
		}
		js = append(js, j)
	}
	return nil
}

// LocalBondOutcomes keeps each native receipt distinct, including failed and
// interrupted attempts, so the master can report the actual child outcome.
func (e *ManagedEngine) LocalBondOutcomes() ([]protocol.BondStatus, error) {
	inFlight.Lock()
	js, bad := e.readableShared()
	running := make(map[string]bool, len(inFlight.ids))
	for id, active := range inFlight.ids {
		running[id] = active
	}
	inFlight.Unlock()
	if len(bad) != 0 {
		return nil, ErrManagedJournalIncomplete
	}
	return localBondProjectionShared(js, running)
}

func localBondProjection(js []managedJournal, running map[string]bool) ([]protocol.BondStatus, error) {
	return localBondProjectionShared(sharedJournalsOf(js), running)
}

func localBondProjectionShared(js []*managedJournal, running map[string]bool) ([]protocol.BondStatus, error) {
	out := []protocol.BondStatus{}
	for _, j := range js {
		if j.Command.Kind != "bond-local-create" && j.Command.Kind != "bond-local-update" && j.Command.Kind != "bond-local-remove" && j.Command.Kind != "bond-local-rehome" {
			continue
		}
		r := j.Command.Bond
		if r == nil || r.Valid() != nil || r.OperationID != j.Command.OperationID {
			return nil, errors.New("invalid local bond journal")
		}
		var device string
		for _, binding := range r.Bond.Bindings {
			if binding.HostID == r.HostID {
				device = binding.Device
				break
			}
		}
		if device == "" {
			return nil, errors.New("local bond journal has no host binding")
		}
		status := protocol.BondStatus{BondID: r.Bond.ID, HostID: r.HostID, OperationID: r.OperationID, Action: r.Action, Generation: r.Bond.Generation, Device: device, Status: j.Result.Status, Error: j.Result.Error, Health: "unknown", ObservedAt: j.Result.ObservedAt}
		if j.Result.Status == "pending" && !running[r.OperationID] {
			status.Status, status.Error = "needs_attention", "bond operation was interrupted"
		}
		if j.Result.Status == "failed" {
			switch {
			case j.BondRecord == nil && (j.Stage == "validating" || j.Stage == "removal-refused"):
				status.Effect = "not-applied"
			case j.BondRecord.Stage == "rolled-back" && r.Action == "remove":
				status.Status, status.Error = "needs_attention", "the bond removal was undone; check the bond, then retry"
			case j.BondRecord.Stage == "rolled-back" && r.Action == "update":
				status.Effect = "rolled-back"
			case j.BondRecord.Stage == "rolled-back":
				status.Effect = "not-applied"
			default:
				status.Status, status.Error = "needs_attention", "Core cannot confirm whether the bond change took effect; check the host's network"
			}
		}
		if j.Result.Status == "succeeded" && j.Result.Bond != nil && len(j.Result.Bond.MemberAccess) == 1 {
			status = cloneBondStatus(j.Result.Bond.MemberAccess[0])
			if status.BondID != r.Bond.ID || status.HostID != r.HostID || status.Device != device || status.Generation != r.Bond.Generation || status.AppliedRevision != r.Bond.Generation {
				return nil, errors.New("local bond outcome does not match its request")
			}
			status.OperationID, status.Action, status.Status = r.OperationID, r.Action, "succeeded"
		}
		status.ClusterID = r.Bond.ClusterID
		out = append(out, status)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].OperationID < out[j].OperationID })
	return out, nil
}

// ObserveManagedBond checks the owned local journal and current native forwarding
// state. The agent separately checks that this binding is still authorized.
func (e *ManagedEngine) ObserveManagedBond(ctx context.Context, bondID, hostID string) (protocol.BondStatus, error) {
	unknown := protocol.BondStatus{BondID: bondID, HostID: hostID, Health: "unknown", ObservedAt: time.Now().UTC()}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return unknown, err
	}
	defer unlock(lock)
	js, err := e.journalsShared()
	if err != nil {
		return unknown, err
	}
	return e.observeManagedBondLockedShared(ctx, js, bondID, hostID)
}

// ObserveManagedBondDesired verifies that a metadata-only authority revision still
// names the exact configuration recorded when this host created the bond.
func (e *ManagedEngine) ObserveManagedBondDesired(ctx context.Context, desired protocol.Bond, hostID string) (protocol.BondStatus, error) {
	unknown := protocol.BondStatus{BondID: desired.ID, HostID: hostID, Health: "unknown", ObservedAt: time.Now().UTC()}
	if desired.Valid() != nil {
		return unknown, errors.New("invalid desired bond")
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return unknown, err
	}
	defer unlock(lock)
	js, err := e.journalsShared()
	if err != nil {
		return unknown, err
	}
	return e.observeManagedBondDesiredLockedShared(ctx, js, desired, hostID)
}

func (e *ManagedEngine) observeManagedBondDesiredLocked(ctx context.Context, js []managedJournal, desired protocol.Bond, hostID string) (protocol.BondStatus, error) {
	return e.observeManagedBondDesiredLockedShared(ctx, sharedJournalsOf(js), desired, hostID)
}

func (e *ManagedEngine) observeManagedBondDesiredLockedShared(ctx context.Context, js []*managedJournal, desired protocol.Bond, hostID string) (protocol.BondStatus, error) {
	unknown := protocol.BondStatus{BondID: desired.ID, HostID: hostID, Health: "unknown", ObservedAt: time.Now().UTC()}
	currentNative := false
	for _, j := range js {
		if j.Command.Bond != nil && j.Command.Bond.Bond.ClusterID == desired.ClusterID && j.Command.Bond.Bond.ID == desired.ID && j.Command.Bond.HostID == hostID && j.Result.Status == "succeeded" && j.BondRecord != nil && j.BondRecord.Local && j.BondRecord.Stage == "applied" {
			currentNative = true
		}
	}
	var scoped []*managedJournal
	for _, j := range js {
		if j.Command.Bond == nil || j.Command.Bond.Bond.ID != desired.ID || j.Command.Bond.HostID != hostID {
			continue
		}
		if j.Command.Bond.Bond.ClusterID == desired.ClusterID || !currentNative && j.Command.Bond.Action != "remove" && retainedBondRehomeMatches(e, j.Command.Bond.Bond, desired, hostID) {
			scoped = append(scoped, j)
		}
	}
	status, err := e.observeManagedBondLockedShared(ctx, scoped, desired.ID, hostID)
	if err != nil {
		return unknown, err
	}
	var binding *protocol.BondBinding
	for i := range desired.Bindings {
		if desired.Bindings[i].HostID == hostID {
			binding = &desired.Bindings[i]
			break
		}
	}
	for _, j := range js {
		if j.Command.OperationID == status.OperationID && j.Command.Bond != nil && j.BondRecord != nil {
			old := j.Command.Bond.Bond
			if binding != nil && old.ID == desired.ID && (old.ClusterID == desired.ClusterID || retainedBondRehomeMatches(e, old, desired, hostID)) && old.Mode == desired.Mode && old.Generation <= desired.Generation && reflect.DeepEqual(j.BondRecord.Binding, *binding) {
				return status, nil
			}
		}
	}
	return unknown, errors.New("bond local configuration differs from desired authority")
}

// ObserveManagedBondCurrent also requires the exact desired generation to have
// a durable local native or metadata receipt. The caller authenticates desired.
func (e *ManagedEngine) ObserveManagedBondCurrent(ctx context.Context, desired protocol.Bond, hostID string) (protocol.BondStatus, error) {
	unknown := protocol.BondStatus{BondID: desired.ID, HostID: hostID, Health: "unknown", ObservedAt: time.Now().UTC()}
	if desired.Valid() != nil {
		return unknown, errors.New("invalid desired bond")
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return unknown, err
	}
	defer unlock(lock)
	js, err := e.journalsShared()
	if err != nil {
		return unknown, err
	}
	return e.observeManagedBondCurrentLockedShared(ctx, js, desired, hostID)
}

func (e *ManagedEngine) observeManagedBondCurrentLocked(ctx context.Context, js []managedJournal, desired protocol.Bond, hostID string) (protocol.BondStatus, error) {
	return e.observeManagedBondCurrentLockedShared(ctx, sharedJournalsOf(js), desired, hostID)
}

func (e *ManagedEngine) observeManagedBondCurrentLockedShared(ctx context.Context, js []*managedJournal, desired protocol.Bond, hostID string) (protocol.BondStatus, error) {
	unknown := protocol.BondStatus{BondID: desired.ID, HostID: hostID, Health: "unknown", ObservedAt: time.Now().UTC()}
	status, err := e.observeManagedBondDesiredLockedShared(ctx, js, desired, hostID)
	if err != nil {
		return unknown, err
	}
	var matched *managedJournal
	matchedRank := -1
	for _, j := range js {
		if j.Command.Bond == nil || j.Command.Bond.HostID != hostID || j.Command.Bond.Bond.ID != desired.ID || j.Command.Kind != "bond-local-create" && j.Command.Kind != "bond-local-update" && j.Command.Kind != "bond-local-remove" && j.Command.Kind != "bond-local-rehome" {
			continue
		}
		if j.Command.Bond.Bond.ClusterID != desired.ClusterID && (j.Command.Bond.Action == "remove" || !retainedBondRehomeMatches(e, j.Command.Bond.Bond, desired, hostID)) {
			continue
		}
		if j.Result.Status == "pending" || j.Result.Status == "needs_attention" {
			return unknown, errors.New("bond has an unresolved local operation")
		}
		rank := retainedBondRehomeRank(e, j.Command.Bond.Bond, desired, hostID)
		if reflect.DeepEqual(j.Command.Bond.Bond, desired) {
			rank = int(^uint(0) >> 1)
		}
		if j.Result.Status != "succeeded" || j.Command.Kind == "bond-local-remove" || j.Command.Bond.Bond.Generation != desired.Generation || rank < 0 {
			continue
		}
		if matched != nil && rank < matchedRank {
			continue
		}
		if matched != nil && matchedRank == rank || j.Result.Bond == nil || len(j.Result.Bond.MemberAccess) != 1 {
			return unknown, errors.New("bond current receipt is incomplete or ambiguous")
		}
		receipt := j.Result.Bond.MemberAccess[0]
		if receipt.BondID != desired.ID || receipt.HostID != hostID || receipt.Device != status.Device || receipt.Generation != desired.Generation || receipt.AppliedRevision != desired.Generation || receipt.Status != "succeeded" || receipt.Error != "" {
			return unknown, errors.New("bond current receipt does not match its binding")
		}
		matched, matchedRank = j, rank
	}
	if matched == nil {
		return unknown, errors.New("bond current generation has not been applied")
	}
	status.OperationID, status.Action, status.Generation, status.AppliedRevision = matched.Command.OperationID, matched.Command.Bond.Action, desired.Generation, desired.Generation
	return cloneBondStatus(status), nil
}

// observeManagedBondLocked uses a journal snapshot already protected by the native lock.
func (e *ManagedEngine) observeManagedBondLocked(ctx context.Context, js []managedJournal, bondID, hostID string) (protocol.BondStatus, error) {
	return e.observeManagedBondLockedShared(ctx, sharedJournalsOf(js), bondID, hostID)
}

func (e *ManagedEngine) observeManagedBondLockedShared(ctx context.Context, js []*managedJournal, bondID, hostID string) (protocol.BondStatus, error) {
	unknown := protocol.BondStatus{BondID: bondID, HostID: hostID, Health: "unknown", ObservedAt: time.Now().UTC()}
	var applied *managedJournal
	removedGeneration := uint64(0)
	for _, j := range js {
		if j.Command.Kind != "bond-local-create" && j.Command.Kind != "bond-local-update" && j.Command.Kind != "bond-local-remove" || j.Command.Bond == nil || j.Command.Bond.Bond.ID != bondID || j.Command.Bond.HostID != hostID {
			continue
		}
		if j.Result.Status == "pending" || j.Result.Status == "needs_attention" {
			return unknown, errors.New("bond has an unresolved local operation")
		}
		if j.Result.Status != "succeeded" {
			continue
		}
		if j.Command.Bond.Action == "remove" {
			removedGeneration = max(removedGeneration, j.Command.Bond.Bond.Generation)
			continue
		}
		if j.Command.Bond.Action == "update" && j.BondRecord == nil {
			continue
		}
		if j.BondRecord == nil || !j.BondRecord.Local || j.BondRecord.Stage != "applied" {
			return unknown, errors.New("bond ownership record is incomplete")
		}
		if applied != nil && applied.Command.Bond.Bond.Generation == j.Command.Bond.Bond.Generation {
			return unknown, errors.New("bond ownership generation is ambiguous")
		}
		if applied == nil || applied.Command.Bond.Bond.Generation < j.Command.Bond.Bond.Generation {
			applied = j
		}
	}
	if applied == nil || removedGeneration >= applied.Command.Bond.Bond.Generation {
		return unknown, errors.New("bond is not applied on this host")
	}
	binding := applied.BondRecord.Binding
	path := filepath.Join(e.networkDir, "interfaces.d", "nex-bond-"+binding.Device)
	config, err := os.ReadFile(path)
	if err != nil || !managementBondConfigMatches(e, *applied, string(config)) || netAttr(binding.Device, "ifalias") != bondAlias(applied.Command.Bond.Bond) {
		return unknown, errors.New("bond ownership cannot be verified")
	}
	status, err := observeBond(ctx, applied.Command.Bond.Bond, binding)
	if err != nil {
		return unknown, err
	}
	status.OperationID, status.Action, status.Status, status.AppliedRevision = applied.Command.OperationID, "create", "succeeded", applied.Command.Bond.Bond.Generation
	return cloneBondStatus(status), nil
}

func appliedBondProjection(js []managedJournal) ([]protocol.BondRegistration, error) {
	return appliedBondProjectionShared(sharedJournalsOf(js))
}

func appliedBondProjectionShared(js []*managedJournal) ([]protocol.BondRegistration, error) {
	type bondKey struct{ cluster, id string }
	current := map[bondKey]protocol.BondRegistration{}
	removed := map[bondKey]uint64{}
	seen := map[bondKey]map[uint64]bool{}
	for _, j := range js {
		if j.Command.Kind == "bond-local-create" || j.Command.Kind == "bond-local-update" || j.Command.Kind == "bond-local-remove" || j.Command.Kind == "bond-local-rehome" || j.BondRecord != nil && j.BondRecord.Local {
			continue
		}
		if j.Result.Status != "succeeded" || j.Command.Bond == nil {
			continue
		}
		request, registration := j.Command.Bond, j.Result.Bond
		if request.Valid() != nil || j.Command.OperationID != request.OperationID || registration == nil || registration.Status != "succeeded" || registration.OperationID != request.OperationID || len(registration.Observations) != 0 || !reflect.DeepEqual(registration.Bond, request.Bond) || registration.Tombstone != (request.Action == "remove") {
			return nil, fmt.Errorf("bond journal receipt is inconsistent")
		}
		if registration.Previous != nil && (request.Action != "update" || registration.Previous.Valid() != nil || registration.Previous.ID != request.Bond.ID || registration.Previous.ClusterID != request.Bond.ClusterID || registration.Previous.Generation != request.ExpectedGeneration) {
			return nil, errors.New("bond previous desired authority is inconsistent")
		}
		key := bondKey{request.Bond.ClusterID, request.Bond.ID}
		if seen[key] == nil {
			seen[key] = map[uint64]bool{}
		}
		if seen[key][request.Bond.Generation] {
			return nil, fmt.Errorf("bond journal has duplicate generations")
		}
		seen[key][request.Bond.Generation] = true
		old, exists := current[key]
		if !exists || old.Bond.Generation < request.Bond.Generation {
			current[key] = *registration
		}
		if registration.Tombstone && (removed[key] == 0 || request.Bond.Generation < removed[key]) {
			removed[key] = request.Bond.Generation
		}
	}
	for id, generation := range removed {
		if current[id].Bond.Generation > generation {
			return nil, fmt.Errorf("removed bond identity was reused")
		}
	}
	out := make([]protocol.BondRegistration, 0, len(current))
	for _, registration := range current {
		out = append(out, cloneBondRegistration(registration))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Bond.ClusterID != out[j].Bond.ClusterID {
			return out[i].Bond.ClusterID < out[j].Bond.ClusterID
		}
		return out[i].Bond.ID < out[j].Bond.ID
	})
	return out, nil
}

// recordBondDesired is the master's durable record, distinct from each host's
// native receipt. Membership and peer authority are admitted by the agent first.
func (e *ManagedEngine) recordBondDesired(j *managedJournal, js []managedJournal) error {
	request := j.Command.Bond
	if request == nil || request.Action != "create" && request.Action != "update" && request.Action != "remove" || j.Command.OperationID != request.OperationID {
		return errors.New("unsupported bond desired operation")
	}
	if err := request.Valid(); err != nil {
		return err
	}
	current, err := appliedBondProjectionForCluster(js, request.Bond.ClusterID)
	if err != nil {
		return err
	}
	if request.Action == "update" {
		var previous *protocol.BondRegistration
		for i := range current {
			if current[i].Bond.ID == request.Bond.ID {
				previous = &current[i]
				break
			}
		}
		if previous == nil || previous.Tombstone || previous.Bond.Generation != request.ExpectedGeneration || previous.Bond.ClusterID != request.Bond.ClusterID {
			return errors.New("bond generation changed before update")
		}
		for _, operation := range js {
			if bondOperationConflicts(operation) {
				return errors.New("an unresolved host operation blocks bond update")
			}
		}
		for _, old := range previous.Bond.Bindings {
			for _, binding := range request.Bond.Bindings {
				if old.HostID == binding.HostID && (old.Device != binding.Device || old.MAC != binding.MAC) {
					return errors.New("bond update changed an allocated host identity")
				}
			}
		}
		physicalChange := previous.Bond.Mode != request.Bond.Mode || !reflect.DeepEqual(previous.Bond.Bindings, request.Bond.Bindings)
		if physicalChange {
			for _, network := range appliedNetworkProjection(js) {
				if network.Private != nil {
					for _, transport := range network.Private.Bindings {
						if transport.BondID == previous.Bond.ID {
							return errors.New("a private network still uses the bond")
						}
						for _, binding := range previous.Bond.Bindings {
							if transport.HostID == binding.HostID && transport.Interface == binding.Device {
								return errors.New("a private transport still uses the bond")
							}
						}
					}
				}
				for _, binding := range previous.Bond.Bindings {
					if network.Uplink == binding.Device || network.Source == binding.Device {
						return errors.New("a network still uses the bond")
					}
					for _, uplink := range network.HostUplinks {
						if uplink.HostID == binding.HostID && uplink.Uplink == binding.Device {
							return errors.New("a network host mapping still uses the bond")
						}
					}
				}
			}
		}
		for _, registration := range current {
			if registration.Bond.ID == request.Bond.ID || registration.Tombstone {
				continue
			}
			for _, desired := range request.Bond.Bindings {
				for _, existing := range registration.Bond.Bindings {
					if desired.HostID != existing.HostID {
						continue
					}
					if desired.Device == existing.Device || strings.EqualFold(desired.MAC, existing.MAC) {
						return errors.New("bond device or MAC is already assigned on this host")
					}
					for _, member := range desired.Members {
						for _, used := range existing.Members {
							if member.Name == used.Name || strings.EqualFold(member.PermanentMAC, used.PermanentMAC) {
								return errors.New("bond member is already assigned on this host")
							}
						}
					}
				}
			}
		}
		j.Stage = "bond-desired"
		oldBond := previous.Bond
		j.Result.Bond = &protocol.BondRegistration{Bond: request.Bond, Previous: &oldBond, OperationID: j.Command.OperationID, Status: "succeeded", MemberAccess: []protocol.BondStatus{}}
		return e.save(*j)
	}
	if request.Action == "remove" {
		var previous *protocol.BondRegistration
		for i := range current {
			if current[i].Bond.ID == request.Bond.ID {
				previous = &current[i]
			}
		}
		if previous == nil || previous.Tombstone || previous.Bond.Generation != request.ExpectedGeneration {
			return errors.New("bond generation changed before removal")
		}
		want := request.Bond
		want.Generation = request.ExpectedGeneration
		if !reflect.DeepEqual(want, previous.Bond) {
			return errors.New("bond removal changed desired state")
		}
		for _, operation := range js {
			if bondOperationConflicts(operation) {
				return errors.New("an unresolved host operation blocks bond removal")
			}
		}
		for _, network := range appliedNetworkProjection(js) {
			if network.Private != nil {
				for _, transport := range network.Private.Bindings {
					if transport.BondID == request.Bond.ID {
						return errors.New("a private network still uses the bond")
					}
					for _, binding := range request.Bond.Bindings {
						if transport.HostID == binding.HostID && transport.Interface == binding.Device {
							return errors.New("a private transport still uses the bond")
						}
					}
				}
			}
			for _, binding := range request.Bond.Bindings {
				if network.Uplink == binding.Device || network.Source == binding.Device {
					return errors.New("a network still uses the bond")
				}
				for _, uplink := range network.HostUplinks {
					if uplink.HostID == binding.HostID && uplink.Uplink == binding.Device {
						return errors.New("a network host mapping still uses the bond")
					}
				}
			}
		}
		j.Stage = "bond-desired"
		j.Result.Bond = &protocol.BondRegistration{Bond: request.Bond, OperationID: j.Command.OperationID, Status: "succeeded", Tombstone: true, MemberAccess: []protocol.BondStatus{}}
		return e.save(*j)
	}
	for _, registration := range current {
		if registration.Bond.ID == request.Bond.ID {
			return errors.New("bond identity is already reserved")
		}
		if registration.Tombstone {
			continue
		}
		for _, desired := range request.Bond.Bindings {
			for _, existing := range registration.Bond.Bindings {
				if desired.HostID != existing.HostID {
					continue
				}
				if desired.Device == existing.Device || strings.EqualFold(desired.MAC, existing.MAC) {
					return errors.New("bond device or MAC is already assigned on this host")
				}
				for _, member := range desired.Members {
					for _, used := range existing.Members {
						if member.Name == used.Name || strings.EqualFold(member.PermanentMAC, used.PermanentMAC) {
							return errors.New("bond member is already assigned on this host")
						}
					}
				}
			}
		}
	}
	for _, prior := range js {
		if prior.Command.Bond != nil && prior.Command.Bond.Bond.ClusterID == request.Bond.ClusterID && prior.Command.Bond.Bond.ID == request.Bond.ID && (prior.BondRecord == nil || !prior.BondRecord.Local) {
			return errors.New("bond identity is already reserved")
		}
	}
	j.Stage = "bond-desired"
	j.Result.Bond = &protocol.BondRegistration{Bond: request.Bond, OperationID: j.Command.OperationID, Status: "succeeded", MemberAccess: []protocol.BondStatus{}}
	return e.save(*j)
}

func (e *ManagedEngine) reconcileBondDesired(j managedJournal) (protocol.Result, error) {
	if j.Stage != "bond-desired" || j.BondRecord != nil || j.Command.Bond == nil || j.Command.Bond.Action != "create" && j.Command.Bond.Action != "update" && j.Command.Bond.Action != "remove" || j.Command.Bond.Valid() != nil || j.Command.OperationID != j.Command.Bond.OperationID || j.Result.Bond == nil || !reflect.DeepEqual(j.Result.Bond.Bond, j.Command.Bond.Bond) || j.Result.Bond.OperationID != j.Command.OperationID || j.Result.Bond.Tombstone != (j.Command.Bond.Action == "remove") {
		return j.Result, ErrBondUncertain
	}
	j.Result.Status, j.Result.Error, j.Result.ObservedAt = "succeeded", "", time.Now().UTC()
	j.Result.Bond.Status = "succeeded"
	return j.Result, e.save(j)
}

func bondAlias(b protocol.Bond) string { return "nex-bond:" + b.ID }

func bondConfig(b protocol.Bond, binding protocol.BondBinding) string {
	names := make([]string, 0, len(binding.Members))
	for _, member := range binding.Members {
		names = append(names, member.Name)
	}
	config := fmt.Sprintf("# Nex Core bond %s; do not edit.\nauto %s\niface %s inet manual\n    hwaddress ether %s\n    mtu %d\n    bond-mode %s\n    bond-miimon 100\n    bond-slaves %s\n", b.ID, binding.Device, binding.Device, binding.MAC, binding.MTU, b.Mode, strings.Join(names, " "))
	for _, member := range binding.Members {
		config += fmt.Sprintf("    pre-up test \"$(ethtool -P %s | tr '[:upper:]' '[:lower:]')\" = \"permanent address: %s\"\n", member.Name, strings.ToLower(member.PermanentMAC))
	}
	config += fmt.Sprintf("    pre-up if [ -e /sys/class/net/%s ]; then test \"$(cat /sys/class/net/%s/ifalias)\" = %s; else ip link add name %s type bond && ip link set dev %s alias %s; fi\n", binding.Device, binding.Device, bondAlias(b), binding.Device, binding.Device, bondAlias(b))
	if b.Mode == "active-backup" {
		config += "    bond-primary-reselect failure\n"
	} else {
		config += fmt.Sprintf("    bond-lacp-rate fast\n    bond-xmit-hash-policy layer2+3\n    pre-up ip link set dev %s type bond mode 802.3ad lacp_active 1 min_links 1\n", binding.Device)
	}
	config += fmt.Sprintf("\nallow-%s %s\n", binding.Device, strings.Join(names, " "))
	for _, name := range names {
		config += fmt.Sprintf("\niface %s inet manual\n", name)
	}
	return config
}

func (e *ManagedEngine) localBondOwned(js []managedJournal, bond protocol.Bond, hostID string) bool {
	var applied, removed uint64
	retained := false
	for _, j := range js {
		if j.Result.Status != "succeeded" || j.Command.Bond == nil || j.Command.Bond.Bond.ID != bond.ID || j.Command.Bond.HostID != hostID {
			continue
		}
		if j.Command.Bond.Bond.ClusterID != bond.ClusterID {
			if j.BondRecord != nil && j.BondRecord.Local && j.BondRecord.Stage == "applied" && retainedBondRehomeMatches(e, j.Command.Bond.Bond, bond, hostID) {
				retained = true
			}
			continue
		}
		if j.Command.Kind == "bond-local-remove" {
			removed = max(removed, j.Command.Bond.Bond.Generation)
		} else if j.BondRecord != nil && j.BondRecord.Local && j.BondRecord.Stage == "applied" {
			applied = max(applied, j.Command.Bond.Bond.Generation)
		}
	}
	return applied > removed || applied == 0 && removed == 0 && retained
}

func (e *ManagedEngine) createUnusedBond(ctx context.Context, j *managedJournal, js []managedJournal) error {
	request := j.Command.Bond
	if request == nil || request.Action != "create" && request.Action != "update" || j.Command.OperationID != request.OperationID {
		return errors.New("invalid bond creation")
	}
	if err := request.Valid(); err != nil {
		return err
	}
	var binding *protocol.BondBinding
	for i := range request.Bond.Bindings {
		if request.Bond.Bindings[i].HostID == request.HostID {
			binding = &request.Bond.Bindings[i]
			break
		}
	}
	if binding == nil {
		return errors.New("bond has no binding for this host")
	}
	for _, old := range js {
		if bondOperationConflicts(old) {
			return errors.New("an unresolved host operation blocks bond creation")
		}
	}
	if e.localBondOwned(js, request.Bond, request.HostID) {
		return errors.New("bond already has a local ownership record")
	}
	for _, network := range appliedNetworkProjection(js) {
		for _, member := range binding.Members {
			if network.Uplink == member.Name || network.Source == member.Name {
				return fmt.Errorf("member %s is used by a network", member.Name)
			}
			for _, uplink := range network.HostUplinks {
				if uplink.HostID == request.HostID && uplink.Uplink == member.Name {
					return fmt.Errorf("member %s is used by a network", member.Name)
				}
			}
		}
	}
	managementMu.Lock()
	defer managementMu.Unlock()
	management, err := loadManagementRecord(filepath.Dir(e.stateDir))
	if err != nil {
		return err
	}
	if management != nil && (management.Stage == protocol.ManagementNetworkStaged || management.Stage == protocol.ManagementNetworkApplied) {
		return errors.New("an unresolved management network change blocks bond creation")
	}
	if !exists(filepath.Join(etcRoot, "etc/network/if-pre-up.d/ifenslave")) {
		return errors.New("ifupdown bond hooks are unavailable")
	}
	before, err := inspectBondMembers(ctx, request.Bond, *binding, e.networkDir)
	if err != nil {
		return err
	}
	file := filepath.Join(e.networkDir, "interfaces.d", "nex-bond-"+binding.Device)
	if _, err := os.Lstat(file); !errors.Is(err, os.ErrNotExist) {
		return errors.New("bond configuration file already exists or cannot be inspected")
	}
	j.BondRecord = &managedBondRecord{Local: true, Binding: *binding, Members: before, Stage: "creating", Config: bondConfig(request.Bond, *binding)}
	j.Stage = "attaching"
	if err := e.save(*j); err != nil {
		return err
	}
	args := []string{"link", "add", "name", binding.Device, "type", "bond", "mode", request.Bond.Mode, "miimon", "100"}
	if request.Bond.Mode == "active-backup" {
		args = append(args, "primary_reselect", "failure")
	} else {
		args = append(args, "lacp_active", "1", "lacp_rate", "fast", "xmit_hash_policy", "layer2+3", "min_links", "1")
	}
	apply := func(args ...string) error { _, err := run(ctx, "ip", args...); return err }
	if err := apply(args...); err != nil {
		return fmt.Errorf("create bond: %w", err)
	}
	if err := apply("link", "set", "dev", binding.Device, "alias", bondAlias(request.Bond)); err != nil {
		return errors.Join(ErrBondUncertain, err)
	}
	rollback := func(cause error) error {
		rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if err := e.rollbackUnusedBond(rollbackCtx, j); err != nil {
			return errors.Join(ErrBondUncertain, cause, err)
		}
		j.Stage = "validating"
		return cause
	}
	if err := apply("link", "set", "dev", binding.Device, "address", binding.MAC, "mtu", strconv.Itoa(binding.MTU)); err != nil {
		return rollback(err)
	}
	for i, member := range binding.Members {
		j.BondRecord.Touched = i + 1
		if err := e.save(*j); err != nil {
			return rollback(err)
		}
		if err := apply("link", "set", "dev", member.Name, "down"); err != nil {
			return rollback(err)
		}
		if err := apply("link", "set", "dev", member.Name, "master", binding.Device); err != nil {
			return rollback(err)
		}
		if err := apply("link", "set", "dev", member.Name, "up"); err != nil {
			return rollback(err)
		}
	}
	if err := apply("link", "set", "dev", binding.Device, "up"); err != nil {
		return rollback(err)
	}
	if err := atomicWrite(file, []byte(j.BondRecord.Config)); err != nil {
		return rollback(err)
	}
	if err := os.Chmod(file, 0644); err != nil {
		return rollback(err)
	}
	status, err := observeBond(ctx, request.Bond, *binding)
	if err != nil {
		return rollback(err)
	}
	status.AppliedRevision = request.Bond.Generation
	status.OperationID, status.Action, status.Status = j.Command.OperationID, request.Action, "succeeded"
	j.Result.Bond = &protocol.BondRegistration{Bond: request.Bond, OperationID: j.Command.OperationID, Status: "succeeded", MemberAccess: []protocol.BondStatus{status}}
	j.BondRecord.Stage = "applied"
	return e.save(*j)
}

// rollbackUnusedBond only touches the device whose native alias and owned file match the
// saved intent. Any identity drift or ambiguous owner leaves the operation unresolved.
func (e *ManagedEngine) rollbackUnusedBond(ctx context.Context, j *managedJournal) error {
	if j.BondRecord == nil || j.Command.Bond == nil {
		return ErrBondUncertain
	}
	r := j.BondRecord
	name := r.Binding.Device
	if r.Touched < 0 || r.Touched > len(r.Members) {
		return ErrBondUncertain
	}
	file := filepath.Join(e.networkDir, "interfaces.d", "nex-bond-"+name)
	if data, err := os.ReadFile(file); err == nil {
		if string(data) != r.Config {
			return fmt.Errorf("bond configuration ownership changed")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	configs := []string{filepath.Join(e.networkDir, "interfaces")}
	entries, err := os.ReadDir(filepath.Join(e.networkDir, "interfaces.d"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, entry := range entries {
		if entry.Name() == filepath.Base(file) {
			continue
		}
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("host network configuration cannot be inspected")
		}
		configs = append(configs, filepath.Join(e.networkDir, "interfaces.d", entry.Name()))
	}
	for _, path := range configs {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) > 0 && (fields[0] == "source" || fields[0] == "source-directory") && (len(fields) != 2 || fields[0] == "source" && fields[1] != "/etc/network/interfaces.d/*" || fields[0] == "source-directory" && fields[1] != "/etc/network/interfaces.d") {
				return fmt.Errorf("host network configuration has an unsupported include")
			}
		}
		if bondConfigUsesMember(data, name) {
			return fmt.Errorf("bond has a new host configuration")
		}
		for _, member := range r.Members[:r.Touched] {
			if bondConfigUsesMember(data, member.Name) {
				return fmt.Errorf("member %s has a new host configuration", member.Name)
			}
		}
	}
	for _, family := range []string{"-4", "-6"} {
		out, err := run(ctx, "ip", "-j", family, "route", "show", "table", "all")
		if err != nil {
			return err
		}
		var routes []map[string]any
		if json.Unmarshal(out, &routes) != nil || routes == nil {
			return fmt.Errorf("host routes cannot be inspected")
		}
		for _, route := range routes {
			used := bondRouteUses(route, name)
			for _, member := range r.Members[:r.Touched] {
				used = used || bondRouteUses(route, member.Name)
			}
			if !used {
				continue
			}
			if !bondAutomaticIPv6Route(route) {
				return fmt.Errorf("bond carries a host route")
			}
		}
	}
	if exists(filepath.Join(sysNet, name)) {
		if netAttr(name, "ifalias") != bondAlias(j.Command.Bond.Bond) {
			return fmt.Errorf("bond device ownership is unknown")
		}
		upper, err := filepath.Glob(filepath.Join(sysNet, name, "upper_*"))
		if err != nil || len(upper) != 0 {
			return fmt.Errorf("bond has dependent interfaces")
		}
		iface, err := bondInterfaceByName(name)
		if err != nil {
			return err
		}
		addrs, err := bondInterfaceAddrs(iface)
		if err != nil {
			return err
		}
		for _, addr := range addrs {
			ip, ok := addr.(*net.IPNet)
			if !ok || !ip.IP.IsLinkLocalUnicast() {
				return fmt.Errorf("bond has host addresses")
			}
		}
		data, err := os.ReadFile(filepath.Join(sysNet, name, "bonding/slaves"))
		if err != nil {
			return err
		}
		for _, actual := range strings.Fields(string(data)) {
			known := false
			for _, member := range r.Members[:r.Touched] {
				known = known || member.Name == actual
			}
			if !known {
				return fmt.Errorf("bond has an unexpected member %s", actual)
			}
		}
	}
	for _, member := range r.Members[:r.Touched] {
		out, err := run(ctx, "ethtool", "-P", member.Name)
		if err != nil || !strings.EqualFold(strings.TrimSpace(strings.TrimPrefix(string(out), "Permanent address:")), member.PermanentMAC) {
			return fmt.Errorf("member %s identity is uncertain", member.Name)
		}
		if owner := master(member.Name); owner != "" && (owner != name || !exists(filepath.Join(sysNet, name))) {
			return fmt.Errorf("member %s now belongs to %s", member.Name, owner)
		}
		upper, err := filepath.Glob(filepath.Join(sysNet, member.Name, "upper_*"))
		if err != nil {
			return err
		}
		for _, path := range upper {
			if filepath.Base(path) != "upper_"+name {
				return fmt.Errorf("member %s has a new dependent interface", member.Name)
			}
		}
		iface, err := bondInterfaceByName(member.Name)
		if err != nil {
			return err
		}
		if !strings.EqualFold(iface.HardwareAddr.String(), member.MAC) && !strings.EqualFold(iface.HardwareAddr.String(), r.Binding.MAC) {
			return fmt.Errorf("member %s MAC changed", member.Name)
		}
		if iface.MTU != member.MTU && iface.MTU != r.Binding.MTU {
			return fmt.Errorf("member %s MTU changed", member.Name)
		}
		addrs, err := bondInterfaceAddrs(iface)
		if err != nil {
			return err
		}
		for _, addr := range addrs {
			ip, ok := addr.(*net.IPNet)
			if !ok || !ip.IP.IsLinkLocalUnicast() {
				return fmt.Errorf("member %s has host addresses", member.Name)
			}
		}
	}
	apply := func(args ...string) error { _, err := run(ctx, "ip", args...); return err }
	for _, member := range r.Members[:r.Touched] {
		if master(member.Name) == name {
			if err := apply("link", "set", "dev", member.Name, "down"); err != nil {
				return err
			}
			if err := apply("link", "set", "dev", member.Name, "nomaster"); err != nil {
				return err
			}
		}
		if err := apply("link", "set", "dev", member.Name, "down"); err != nil {
			return err
		}
		if err := apply("link", "set", "dev", member.Name, "address", member.MAC, "mtu", strconv.Itoa(member.MTU)); err != nil {
			return err
		}
		if member.Up {
			if err := apply("link", "set", "dev", member.Name, "up"); err != nil {
				return err
			}
		}
	}
	if exists(filepath.Join(sysNet, name)) {
		if err := apply("link", "del", "dev", name); err != nil {
			return err
		}
	}
	if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	r.Stage = "rolled-back"
	return e.save(*j)
}

// reconcileUnusedBond resolves an interrupted creation without repeating native creation.
func (e *ManagedEngine) reconcileUnusedBond(ctx context.Context, j managedJournal) (protocol.Result, error) {
	managementMu.Lock()
	defer managementMu.Unlock()
	if j.Command.Bond == nil || j.BondRecord == nil || !j.BondRecord.Local {
		return j.Result, ErrBondUncertain
	}
	if err := j.Command.Bond.Valid(); err != nil || j.Command.OperationID != j.Command.Bond.OperationID {
		return j.Result, ErrBondUncertain
	}
	if j.Command.Bond.Action != "remove" {
		bound := false
		for _, desired := range j.Command.Bond.Bond.Bindings {
			bound = bound || reflect.DeepEqual(desired, j.BondRecord.Binding)
		}
		if !bound {
			return j.Result, ErrBondUncertain
		}
	}
	result := j.Result
	result.ObservedAt = time.Now().UTC()
	if j.BondRecord.Mutation != nil && j.BondRecord.Stage == "rolled-back" {
		result.Status, result.Error, j.Stage = "failed", "bond update was rolled back", "validating"
	} else if j.BondRecord.Mutation != nil && j.BondRecord.Stage == "updating" {
		if err := rollbackUnusedBondMutation(ctx, e, j.BondRecord.Mutation); err != nil {
			result.Status, result.Error = "needs_attention", err.Error()
		} else {
			j.BondRecord.Stage, j.Stage = "rolled-back", "validating"
			result.Status, result.Error = "failed", "interrupted bond update was rolled back"
		}
	} else if j.BondRecord.Stage == "applied" {
		file := filepath.Join(e.networkDir, "interfaces.d", "nex-bond-"+j.BondRecord.Binding.Device)
		data, err := os.ReadFile(file)
		if err == nil && string(data) == j.BondRecord.Config && netAttr(j.BondRecord.Binding.Device, "ifalias") == bondAlias(j.Command.Bond.Bond) {
			var status protocol.BondStatus
			status, err = observeBond(ctx, j.Command.Bond.Bond, j.BondRecord.Binding)
			if err == nil {
				status.AppliedRevision = j.Command.Bond.Bond.Generation
				status.OperationID, status.Action, status.Status = j.Command.OperationID, j.Command.Bond.Action, "succeeded"
				result.Status, result.Error = "succeeded", ""
				result.Bond = &protocol.BondRegistration{Bond: j.Command.Bond.Bond, OperationID: j.Command.OperationID, Status: result.Status, MemberAccess: []protocol.BondStatus{status}}
				j.Result = result
				return result, e.save(j)
			}
		}
		result.Status, result.Error = "needs_attention", "Core cannot confirm the bond is set up as requested; check the host's network"
	} else if j.BondRecord.Stage == "creating" {
		if err := e.rollbackUnusedBond(ctx, &j); err != nil {
			result.Status, result.Error = "needs_attention", err.Error()
		} else {
			result.Status, result.Error, j.Stage = "failed", "bond creation was interrupted and rolled back", "validating"
		}
	} else if j.BondRecord.Stage == "rolled-back" || j.BondRecord.Stage == "removed" {
		file := filepath.Join(e.networkDir, "interfaces.d", "nex-bond-"+j.BondRecord.Binding.Device)
		_, statErr := os.Lstat(file)
		if !exists(filepath.Join(sysNet, j.BondRecord.Binding.Device)) && errors.Is(statErr, os.ErrNotExist) {
			if j.Command.Bond.Action == "remove" {
				result.Status, result.Error = "succeeded", ""
				result.Bond = &protocol.BondRegistration{Bond: j.Command.Bond.Bond, OperationID: j.Command.OperationID, Status: result.Status, Tombstone: true, MemberAccess: []protocol.BondStatus{}}
			} else {
				result.Status, result.Error = "failed", "bond creation was interrupted and rolled back"
			}
			j.Stage = "validating"
		} else {
			result.Status, result.Error = "needs_attention", "Core cannot confirm the bond change was undone; check the host's network"
		}
	} else if j.BondRecord.Stage == "removing" && j.Command.Bond.Action == "remove" {
		// Members are restored before the device is deleted, so a device that is already gone
		// means only the owned file may remain.
		err := error(nil)
		if name := j.BondRecord.Binding.Device; !exists(filepath.Join(sysNet, name)) {
			for _, member := range j.BondRecord.Members {
				if master(member.Name) == name {
					err = fmt.Errorf("member %s is still attached to the missing bond", member.Name)
				}
			}
			file := filepath.Join(e.networkDir, "interfaces.d", "nex-bond-"+name)
			if data, readErr := os.ReadFile(file); err == nil && readErr == nil && string(data) != j.BondRecord.Config {
				err = errors.New("bond configuration ownership changed")
			} else if err == nil && readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
				err = readErr
			}
			if err == nil {
				if rmErr := os.Remove(file); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
					err = rmErr
				}
			}
		} else {
			err = e.rollbackUnusedBond(ctx, &j)
		}
		if err != nil {
			result.Status, result.Error = "needs_attention", err.Error()
		} else {
			j.BondRecord.Stage, j.Stage = "removed", "validating"
			result.Status, result.Error = "succeeded", ""
			result.Bond = &protocol.BondRegistration{Bond: j.Command.Bond.Bond, OperationID: j.Command.OperationID, Status: result.Status, Tombstone: true, MemberAccess: []protocol.BondStatus{}}
		}
	} else {
		result.Status, result.Error = "needs_attention", "Core lost track of this bond change; check the host's network"
	}
	j.Result = result
	return result, e.save(j)
}

func (e *ManagedEngine) removeUnusedBond(ctx context.Context, j *managedJournal, js []managedJournal) error {
	request := j.Command.Bond
	if request == nil || request.Action != "remove" || j.Command.OperationID != request.OperationID {
		return errors.New("invalid bond removal")
	}
	if err := request.Valid(); err != nil {
		return err
	}
	var previous *managedJournal
	for i := range js {
		old := &js[i]
		if bondOperationConflicts(*old) {
			return errors.New("an unresolved host operation blocks bond removal")
		}
		if old.Result.Status == "succeeded" && old.BondRecord != nil && old.BondRecord.Local && old.Command.Bond != nil && old.Command.Bond.Bond.ID == request.Bond.ID {
			if old.Command.Bond.Action == "remove" {
				return errors.New("bond has already been removed")
			}
			if old.Command.Bond.Action == "create" || old.Command.Bond.Action == "update" {
				if previous != nil && previous.Command.Bond.Bond.Generation == old.Command.Bond.Bond.Generation {
					return errors.New("bond has ambiguous ownership records")
				}
				if previous == nil || previous.Command.Bond.Bond.Generation < old.Command.Bond.Bond.Generation {
					previous = old
				}
			}
		}
	}
	if previous == nil {
		want := request.Bond
		want.Generation = request.ExpectedGeneration
		provenAbsent := false
		for _, old := range js {
			if old.Result.Status == "failed" && old.Command.Bond != nil && old.Command.Bond.HostID == request.HostID && reflect.DeepEqual(old.Command.Bond.Bond, want) && (old.BondRecord == nil && old.Stage == "validating" || old.BondRecord != nil && old.BondRecord.Stage == "rolled-back" && old.BondRecord.Mutation == nil) {
				provenAbsent = true
			}
		}
		var binding *protocol.BondBinding
		for i := range request.Bond.Bindings {
			if request.Bond.Bindings[i].HostID == request.HostID {
				binding = &request.Bond.Bindings[i]
				break
			}
		}
		if !provenAbsent || binding == nil || exists(filepath.Join(sysNet, binding.Device)) {
			return errors.New("bond ownership record is missing")
		}
		file := filepath.Join(e.networkDir, "interfaces.d", "nex-bond-"+binding.Device)
		if _, err := os.Lstat(file); !errors.Is(err, os.ErrNotExist) {
			return errors.New("absent bond configuration cannot be proven")
		}
		j.Result.Bond = &protocol.BondRegistration{Bond: request.Bond, OperationID: j.Command.OperationID, Status: "succeeded", Tombstone: true, MemberAccess: []protocol.BondStatus{}}
		return e.save(*j)
	}
	if previous.BondRecord == nil || previous.BondRecord.Stage != "applied" {
		return errors.New("bond ownership record is missing")
	}
	old := previous.Command.Bond.Bond
	matches := false
	for _, binding := range request.Bond.Bindings {
		if binding.HostID == request.HostID && reflect.DeepEqual(binding, previous.BondRecord.Binding) {
			matches = true
		}
	}
	clusterMatches := request.Bond.ClusterID == old.ClusterID || retainedBondRehomeMatches(e, old, request.Bond, request.HostID)
	if request.ExpectedGeneration < old.Generation || request.Bond.ID != old.ID || !clusterMatches || request.Bond.Mode != old.Mode || !matches {
		rollbackProof := false
		want := request.Bond
		want.Generation = request.ExpectedGeneration
		for _, failed := range js {
			if failed.Result.Status != "failed" || failed.Command.Bond == nil || failed.Command.Bond.HostID != request.HostID || !reflect.DeepEqual(failed.Command.Bond.Bond, want) {
				continue
			}
			if failed.BondRecord == nil && failed.Stage == "validating" && failed.Command.Kind == "bond-local-update" && clusterMatches && request.Bond.ID == old.ID {
				for _, binding := range request.Bond.Bindings {
					if binding.HostID == request.HostID && binding.Device == previous.BondRecord.Binding.Device && strings.EqualFold(binding.MAC, previous.BondRecord.Binding.MAC) {
						rollbackProof = true
					}
				}
				continue
			}
			if failed.BondRecord == nil || failed.BondRecord.Stage != "rolled-back" || failed.BondRecord.Mutation == nil || failed.BondRecord.Mutation.Before == nil || failed.BondRecord.Mutation.BeforeBinding == nil {
				continue
			}
			prior := *failed.BondRecord.Mutation.Before
			prior.Generation = old.Generation
			rollbackProof = reflect.DeepEqual(prior, old) && reflect.DeepEqual(*failed.BondRecord.Mutation.BeforeBinding, previous.BondRecord.Binding)
		}
		if rollbackProof {
			matches = true
		} else {
			return errors.New("bond identity, mode or local binding changed")
		}
	}
	for _, network := range appliedNetworkProjection(js) {
		if network.Private != nil {
			for _, transport := range network.Private.Bindings {
				if transport.BondID == old.ID || transport.HostID == request.HostID && transport.Interface == previous.BondRecord.Binding.Device {
					return errors.New("a private network still uses the bond")
				}
			}
		}
		if network.Uplink == previous.BondRecord.Binding.Device || network.Source == previous.BondRecord.Binding.Device {
			return errors.New("a network still uses the bond")
		}
		for _, uplink := range network.HostUplinks {
			if uplink.HostID == request.HostID && uplink.Uplink == previous.BondRecord.Binding.Device {
				return errors.New("a network host mapping still uses the bond")
			}
		}
	}
	managementMu.Lock()
	defer managementMu.Unlock()
	management, err := loadManagementRecord(filepath.Dir(e.stateDir))
	if err != nil {
		return err
	}
	if management != nil && (management.Stage == protocol.ManagementNetworkStaged || management.Stage == protocol.ManagementNetworkApplied) {
		return errors.New("an unresolved management network change blocks bond removal")
	}
	// The removal record describes the native predecessor, not the tombstone's content.
	before := &managedBondRecord{Local: true, Binding: previous.BondRecord.Binding, Members: append([]bondMemberBefore(nil), previous.BondRecord.Members...), Touched: len(previous.BondRecord.Members), Stage: "removing", Config: previous.BondRecord.Config}
	j.BondRecord, j.Stage = before, "removing"
	if err := e.save(*j); err != nil {
		return err
	}
	if err := e.rollbackUnusedBond(ctx, j); err != nil {
		return errors.Join(ErrBondUncertain, err)
	}
	j.BondRecord.Stage = "removed"
	j.Result.Bond = &protocol.BondRegistration{Bond: request.Bond, OperationID: j.Command.OperationID, Status: "succeeded", Tombstone: true, MemberAccess: []protocol.BondStatus{}}
	return e.save(*j)
}

// RetireBondBinding records a membership-authorized metadata change without touching native devices.
// The caller holds its membership and child-operation guard until the journal is durable.
func (e *ManagedEngine) RetireBondBinding(ctx context.Context, clusterID, id, hostID, masterID, operation string, generation uint64, admit func() (func(), error)) error {
	if admit == nil || clusterID == "" || !identifier.MatchString(operation) {
		return errors.New("invalid bond retirement")
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	js, bad := e.readable()
	if len(bad) != 0 {
		return ErrManagedJournalIncomplete
	}
	release, err := admit()
	if err != nil {
		return err
	}
	defer release()
	if err := e.refuseActiveBondNetworkParents(); err != nil {
		return err
	}
	records, err := appliedBondProjectionForCluster(js, clusterID)
	if err != nil {
		return err
	}
	var current *protocol.BondRegistration
	for i := range records {
		if records[i].Bond.ID == id {
			current = &records[i]
			break
		}
	}
	if current == nil || current.Tombstone {
		return nil
	}
	if current.Bond.Generation != generation {
		return errors.Join(ErrHostUplinkRetirementDeferred, errors.New("bond generation changed before retirement"))
	}
	next := current.Bond
	bindings := make([]protocol.BondBinding, 0, len(next.Bindings))
	for _, b := range next.Bindings {
		if b.HostID != hostID {
			bindings = append(bindings, b)
		}
	}
	if len(bindings) == len(next.Bindings) {
		return nil
	}
	action := "update"
	if len(bindings) == 0 {
		action = "remove"
	} else {
		next.Bindings = bindings
	}
	next.Generation++
	request := &protocol.BondRequest{OperationID: operation, HostID: masterID, Action: action, ExpectedGeneration: generation, Bond: next}
	// The originating master is the owner of the journal; the guard authenticates that authority.
	if request.Valid() != nil {
		return errors.New("invalid retired bond generation")
	}
	for _, j := range js {
		if j.Command.OperationID == operation {
			return errors.New("bond retirement operation already exists")
		}
	}
	receipt := protocol.BondRegistration{Bond: next, OperationID: operation, Status: "succeeded", Tombstone: action == "remove"}
	j := managedJournal{Command: protocol.Command{OperationID: operation, Kind: "bond-adopt", Bond: request}, Result: protocol.Result{OperationID: operation, Status: "succeeded", Bond: &receipt, ObservedAt: time.Now().UTC()}, Stage: "bond-adopted"}
	return e.save(j)
}

func (e *ManagedEngine) refuseActiveBondNetworkParents() error {
	b, err := os.ReadFile(filepath.Join(filepath.Dir(e.stateDir), "network/bond-network-operations.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || len(b) > protocol.ClusterReplicaLimit {
		return errors.New("bond network authority is unavailable")
	}
	var records []struct {
		Operation struct {
			Status string `json:"status"`
		} `json:"operation"`
	}
	if !strings.HasPrefix(strings.TrimSpace(string(b)), "[") || json.Unmarshal(b, &records) != nil {
		return errors.New("bond network authority is invalid")
	}
	for _, record := range records {
		if record.Operation.Status == "needs_attention" {
			return errors.Join(ErrHostUplinkRetirementDeferred, errors.New("a bond network operation remains active"))
		}
		if record.Operation.Status != "succeeded" && record.Operation.Status != "failed" {
			return errors.New("bond network authority is invalid")
		}
	}
	return nil
}
