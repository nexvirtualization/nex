// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// ObserveBond reports kernel forwarding state, not end-to-end reachability. Missing or
// inconsistent observations return an error rather than asserting that a path is usable.
func ObserveBond(ctx context.Context, bond protocol.Bond, binding protocol.BondBinding) (protocol.BondStatus, error) {
	status := protocol.BondStatus{BondID: bond.ID, HostID: binding.HostID, Device: binding.Device, Generation: bond.Generation, ObservedAt: time.Now().UTC(), Health: "unknown"}
	if err := bond.Valid(); err != nil {
		return status, err
	}
	foundBinding := false
	for _, desired := range bond.Bindings {
		foundBinding = foundBinding || reflect.DeepEqual(desired, binding)
	}
	if !foundBinding {
		return status, fmt.Errorf("bond binding is not in the desired record")
	}
	read := func(path string) (string, error) {
		b, err := os.ReadFile(filepath.Join(sysNet, binding.Device, path))
		return strings.TrimSpace(string(b)), err
	}
	mode, err := read("bonding/mode")
	if err != nil {
		return status, err
	}
	modeFields := strings.Fields(mode)
	if len(modeFields) == 0 || modeFields[0] != bond.Mode {
		return status, fmt.Errorf("bond %s mode differs from its desired state", binding.Device)
	}
	options := map[string]string{"miimon": "100"}
	if bond.Mode == "active-backup" {
		options["primary_reselect"] = "failure"
	} else {
		options["lacp_active"] = "on"
		options["lacp_rate"] = "fast"
		options["xmit_hash_policy"] = "layer2+3"
		options["min_links"] = "1"
	}
	for option, expected := range options {
		value, err := read("bonding/" + option)
		if err != nil {
			return status, err
		}
		fields := strings.Fields(value)
		if len(fields) == 0 || fields[0] != expected {
			return status, fmt.Errorf("bond %s %s differs from its fixed policy", binding.Device, option)
		}
	}
	status.Mode = bond.Mode
	flags, err := read("flags")
	if err != nil {
		return status, err
	}
	bits, err := strconv.ParseUint(flags, 0, 32)
	if err != nil {
		return status, fmt.Errorf("bond %s administrative state is unreadable", binding.Device)
	}
	carrier := "0"
	if bits&1 != 0 {
		carrier, err = read("carrier")
		if err != nil {
			return status, err
		}
	}
	if carrier != "0" && carrier != "1" {
		return status, fmt.Errorf("bond %s carrier state is unreadable", binding.Device)
	}
	mtu, err := read("mtu")
	if err != nil {
		return status, err
	}
	status.MTU, err = strconv.Atoi(mtu)
	if err != nil || status.MTU != binding.MTU {
		return status, fmt.Errorf("bond %s MTU differs from its desired state", binding.Device)
	}
	mac, err := read("address")
	if err != nil || !strings.EqualFold(mac, binding.MAC) {
		return status, fmt.Errorf("bond %s MAC differs from its desired state", binding.Device)
	}
	slaves, err := read("bonding/slaves")
	if err != nil {
		return status, err
	}
	actual := strings.Fields(slaves)
	if len(actual) != len(binding.Members) {
		return status, fmt.Errorf("bond %s member set differs from its desired state", binding.Device)
	}
	if bond.Mode == "active-backup" {
		status.ActiveMember, err = read("bonding/active_slave")
	} else {
		status.Partner, err = read("bonding/ad_partner_mac")
		if err == nil {
			status.Aggregator, err = read("bonding/ad_aggregator")
		}
		if err == nil {
			aggregator, idErr := strconv.ParseUint(status.Aggregator, 10, 16)
			if idErr != nil {
				return status, fmt.Errorf("bond %s has an invalid LACP aggregator", binding.Device)
			}
			if aggregator != 0 {
				partner, parseErr := net.ParseMAC(status.Partner)
				if parseErr != nil || len(partner) != 6 {
					return status, fmt.Errorf("bond %s has an invalid LACP partner", binding.Device)
				}
			}
		}
	}
	if err != nil {
		return status, err
	}
	forwarding := 0
	for _, member := range binding.Members {
		found := false
		for _, name := range actual {
			found = found || name == member.Name
		}
		if !found {
			return status, fmt.Errorf("bond member %s is missing", member.Name)
		}
		out, err := run(ctx, "ethtool", "-P", member.Name)
		if err != nil {
			return status, fmt.Errorf("read permanent address of %s: %w", member.Name, err)
		}
		if !strings.EqualFold(strings.TrimSpace(strings.TrimPrefix(string(out), "Permanent address:")), member.PermanentMAC) {
			return status, fmt.Errorf("bond member %s permanent identity changed", member.Name)
		}
		data, err := os.ReadFile(filepath.Join(sysNet, member.Name, "flags"))
		if err != nil {
			return status, err
		}
		memberFlags, err := strconv.ParseUint(strings.TrimSpace(string(data)), 0, 32)
		if err != nil {
			return status, err
		}
		carrier := "0"
		if memberFlags&1 != 0 {
			data, err = os.ReadFile(filepath.Join(sysNet, member.Name, "carrier"))
			if err != nil {
				return status, err
			}
			carrier = strings.TrimSpace(string(data))
		}
		if carrier != "0" && carrier != "1" {
			return status, fmt.Errorf("invalid carrier for %s", member.Name)
		}
		observed := protocol.BondMemberStatus{Name: member.Name, PermanentMAC: member.PermanentMAC, Carrier: carrier == "1"}
		if bond.Mode == "802.3ad" {
			if status.Aggregator == "0" {
				status.Members = append(status.Members, observed)
				continue
			}
			aggregator, err := os.ReadFile(filepath.Join(sysNet, member.Name, "bonding_slave/ad_aggregator_id"))
			if err != nil {
				return status, err
			}
			if strings.TrimSpace(string(aggregator)) == "N/A" {
				status.Members = append(status.Members, observed)
				continue
			}
			data, err = os.ReadFile(filepath.Join(sysNet, member.Name, "bonding_slave/ad_actor_oper_port_state"))
			if err != nil {
				return status, err
			}
			state, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 8)
			if err != nil {
				return status, err
			}
			observed.Collecting, observed.Distributing = state&16 != 0, state&32 != 0
			partner, err := os.ReadFile(filepath.Join(sysNet, member.Name, "bonding_slave/ad_partner_oper_port_state"))
			if err != nil {
				return status, err
			}
			partnerState, err := strconv.ParseUint(strings.TrimSpace(string(partner)), 10, 8)
			if err != nil {
				return status, err
			}
			if observed.Carrier && observed.Collecting && observed.Distributing && partnerState&8 != 0 && strings.TrimSpace(string(aggregator)) == status.Aggregator && status.Aggregator != "0" && status.Partner != "00:00:00:00:00:00" {
				forwarding++
			}
		} else if observed.Carrier && member.Name == status.ActiveMember {
			forwarding++
		}
		status.Members = append(status.Members, observed)
	}
	status.Usable = forwarding > 0 && bits&1 != 0 && carrier == "1"
	status.Health = "unavailable"
	if status.Usable {
		status.Health = "degraded"
	}
	if bond.Mode == "active-backup" && status.Usable {
		up := 0
		for _, member := range status.Members {
			if member.Carrier {
				up++
			}
		}
		if up == len(binding.Members) {
			status.Health = "healthy"
		}
	} else if status.Usable && forwarding == len(binding.Members) {
		status.Health = "healthy"
	}
	return status, nil
}
