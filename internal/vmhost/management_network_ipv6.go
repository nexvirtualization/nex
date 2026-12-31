// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
)

// applyManagementIPv6 changes only addresses explicitly owned by the staged configurations.
func applyManagementIPv6(ctx context.Context, previous, desired string, rec *ManagementNetworkRecord) error {
	old, _ := ParseManagementNetworkSpec(previous, nil)
	next, _ := ParseManagementNetworkSpec(desired, nil)
	type target struct{ device, address string }
	collect := func(spec ManagementNetworkSpec) map[target]bool {
		out := map[target]bool{}
		for _, nic := range spec.Interfaces {
			if nic.IPv6Address == "" {
				continue
			}
			device := managementPort(nic)
			if nic.Management {
				device = managementBridge
			}
			out[target{device, nic.IPv6Address}] = true
		}
		return out
	}
	before, after := collect(old), collect(next)
	for item := range before {
		if after[item] || !exists(sysNet+item.device) {
			continue
		}
		output, err := run(ctx, "ip", "-j", "-6", "addr", "show", "dev", item.device)
		if err != nil {
			return fmt.Errorf("inspect IPv6 on %s: %w", item.device, err)
		}
		var links []struct {
			AddrInfo []struct {
				Local     string `json:"local"`
				Prefixlen int    `json:"prefixlen"`
			} `json:"addr_info"`
		}
		if err := json.Unmarshal([]byte(output), &links); err != nil {
			return fmt.Errorf("inspect IPv6 on %s: %w", item.device, err)
		}
		want, err := netip.ParsePrefix(item.address)
		if err != nil {
			return err
		}
		present := false
		for _, link := range links {
			for _, addr := range link.AddrInfo {
				ip, err := netip.ParseAddr(addr.Local)
				if err == nil && ip == want.Addr() && addr.Prefixlen == want.Bits() {
					present = true
				}
			}
		}
		if present {
			if _, err := run(ctx, "ip", "-6", "addr", "del", item.address, "dev", item.device); err != nil {
				return fmt.Errorf("remove IPv6 on %s: %w", item.device, err)
			}
		}
	}
	for item := range after {
		if rec != nil && slices.Contains(rec.IPv6CreatedVLANs, item.device) && exists(sysNet+item.device) && !managementIPv6VLANOwned(ctx, rec, item.device) {
			return fmt.Errorf("VLAN %s ownership is unknown", item.device)
		}
		if !exists(sysNet + item.device) {
			if rec != nil && slices.Contains(rec.IPv6CreatedVLANs, item.device) {
				var raw string
				var tag int
				for _, nic := range rec.Spec.Interfaces {
					if managementPort(nic) == item.device {
						raw, tag = nic.Name, nic.VLAN
						break
					}
				}
				if raw == "" || tag == 0 {
					return fmt.Errorf("invalid owned VLAN %s", item.device)
				}
				if _, err := run(ctx, "ip", "link", "set", raw, "up"); err != nil {
					return fmt.Errorf("bring up %s: %w", raw, err)
				}
				if _, err := run(ctx, "ip", "link", "add", "link", raw, "name", item.device, "type", "vlan", "id", fmt.Sprint(tag)); err != nil {
					return fmt.Errorf("create VLAN %s: %w", item.device, err)
				}
				if _, err := run(ctx, "ip", "link", "set", "dev", item.device, "alias", managementIPv6VLANAlias(rec)); err != nil {
					return fmt.Errorf("identify VLAN %s: %w", item.device, err)
				}
			} else if _, err := run(ctx, "ifup", item.device); err != nil {
				return fmt.Errorf("bring up %s: %w", item.device, err)
			}
		}
		if _, err := run(ctx, "ip", "link", "set", item.device, "up"); err != nil {
			return fmt.Errorf("bring up %s: %w", item.device, err)
		}
		if _, err := run(ctx, "ip", "-6", "addr", "replace", item.address, "dev", item.device); err != nil {
			return fmt.Errorf("configure IPv6 on %s: %w", item.device, err)
		}
	}
	return nil
}

func managementIPv6VLANAlias(rec *ManagementNetworkRecord) string {
	return "nex-management-ipv6:" + rec.OperationID
}

// managementIPv6VLANOwned reports whether device is a VLAN this operation created. The alias is
// set by a second command after the link is added, so a crash between the two leaves an
// unaliased VLAN; one that sits on the raw NIC the recorded spec names for it is still ours.
func managementIPv6VLANOwned(ctx context.Context, rec *ManagementNetworkRecord, device string) bool {
	alias := netAttr(device, "ifalias")
	if alias == managementIPv6VLANAlias(rec) {
		return true
	}
	if alias != "" {
		return false
	}
	for _, nic := range rec.Spec.Interfaces {
		if !nic.Management && nic.VLAN != 0 && managementPort(nic) == device && exists(sysNet+device+"/lower_"+nic.Name) {
			output, err := run(ctx, "ip", "-d", "-j", "link", "show", "dev", device)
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
			return json.Unmarshal(output, &links) == nil && len(links) == 1 && links[0].LinkInfo.Kind == "vlan" && links[0].LinkInfo.Data.ID == nic.VLAN
		}
	}
	return false
}

func cleanupManagementIPv6VLANs(ctx context.Context, rec *ManagementNetworkRecord) error {
	for _, device := range rec.IPv6CreatedVLANs {
		if !exists(sysNet + device) {
			continue
		}
		if !managementIPv6VLANOwned(ctx, rec, device) {
			return fmt.Errorf("VLAN %s ownership is unknown", device)
		}
		entries, err := os.ReadDir(sysNet + device)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), "upper_") || entry.Name() == "brport" {
				return fmt.Errorf("VLAN %s has dependent interfaces", device)
			}
		}
		// The transaction owns this entire newly created device, including addresses
		// installed by ifupdown or router advertisements after it was brought up.
		if _, err := run(ctx, "ip", "link", "del", "dev", device); err != nil {
			return fmt.Errorf("remove VLAN %s: %w", device, err)
		}
	}
	return nil
}

func restoreManagementIPv6Links(ctx context.Context, rec *ManagementNetworkRecord) error {
	for _, name := range rec.IPv6RaisedLinks {
		if !slices.ContainsFunc(rec.Spec.Interfaces, func(nic ManagementNIC) bool {
			return nic.Name == name && strings.EqualFold(nic.MAC, netAttr(name, "address"))
		}) {
			return fmt.Errorf("interface %s identity changed", name)
		}
		entries, err := os.ReadDir(sysNet + name)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), "upper_") || entry.Name() == "brport" {
				return fmt.Errorf("interface %s has dependent interfaces", name)
			}
		}
		if _, err := run(ctx, "ip", "link", "set", name, "down"); err != nil {
			return fmt.Errorf("restore %s link state: %w", name, err)
		}
	}
	return nil
}
