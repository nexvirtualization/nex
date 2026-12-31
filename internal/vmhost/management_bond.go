// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type managementBondFile struct {
	Device        string `json:"device"`
	BondID        string `json:"bond_id"`
	Before        string `json:"before"`
	After         string `json:"after"`
	BeforeAddress string `json:"before_address,omitempty"`
	AfterAddress  string `json:"after_address,omitempty"`
}

var managementBondRun = run

func managementBondAddressConfig(base, device, address string) string {
	if address == "" {
		return base
	}
	return strings.Replace(base, "iface "+device+" inet manual\n", "iface "+device+" inet static\n    address "+address+"\n", 1)
}

func managementBondRelevant(nic ManagementNIC) bool {
	return nic.BondID != "" && (nic.Management || nic.Mode != "disabled" || nic.IPv6Address != "")
}

func managementBondAdmissionSpec(previous string, desired ManagementNetworkSpec) ManagementNetworkSpec {
	result := desired
	result.Interfaces = slices.Clone(desired.Interfaces)
	old, ok := ParseManagementNetworkSpec(previous, nil)
	if !ok {
		return result
	}
	for _, nic := range old.Interfaces {
		if managementBondRelevant(nic) && !slices.Contains(result.Interfaces, nic) {
			result.Interfaces = append(result.Interfaces, nic)
		}
	}
	return result
}

// The management render references the bond's one owned inet stanza; it never
// creates a second definition or configures the physical members independently.
func managementBondConfigMatches(e *ManagedEngine, record managedJournal, actual string) bool {
	if record.BondRecord == nil {
		return false
	}
	base := record.BondRecord.Config
	main, err := os.ReadFile(filepath.Join(e.networkDir, "interfaces"))
	if err != nil {
		return actual == base
	}
	spec, ok := ParseManagementNetworkSpec(string(main), nil)
	if !ok {
		return actual == base && !strings.Contains(string(main), "# nex-bond-id "+record.Command.Bond.Bond.ID)
	}
	for _, nic := range spec.Interfaces {
		if nic.BondID == record.Command.Bond.Bond.ID && nic.Name == record.BondRecord.Binding.Device &&
			!nic.Management && nic.VLAN == 0 && nic.Mode == "static" && nic.Address != "" {
			return actual == managementBondAddressConfig(base, nic.Name, nic.Address)
		}
	}
	return actual == base
}

// The caller owns operations.lock and managementMu. Both complete file versions
// are persisted in the management record before either one may be installed.
func snapshotManagementBondFiles(e *ManagedEngine, previous string, desired ManagementNetworkSpec) ([]managementBondFile, error) {
	old, ok := ParseManagementNetworkSpec(previous, nil)
	if !ok {
		return nil, errors.New("previous management bond configuration is unreadable")
	}
	before, after := map[string]ManagementNIC{}, map[string]ManagementNIC{}
	for _, nic := range old.Interfaces {
		if nic.BondID != "" && !nic.Management && nic.VLAN == 0 {
			before[nic.Name] = nic
		}
	}
	for _, nic := range desired.Interfaces {
		if nic.BondID != "" && !nic.Management && nic.VLAN == 0 {
			after[nic.Name] = nic
		}
	}
	js, err := e.journals()
	if err != nil {
		return nil, err
	}
	var changes []managementBondFile
	for device, nic := range after {
		prior := before[device]
		if prior.BondID != "" && prior.BondID != nic.BondID {
			return nil, errors.New("management bond identity changed")
		}
		if prior.Address == nic.Address {
			delete(before, device)
			continue
		}
		change, err := snapshotManagementBondFile(e, js, nic, prior.Address, nic.Address)
		if err != nil {
			return nil, err
		}
		changes = append(changes, change)
		delete(before, device)
	}
	for _, nic := range before {
		if nic.Address != "" {
			change, err := snapshotManagementBondFile(e, js, nic, nic.Address, "")
			if err != nil {
				return nil, err
			}
			changes = append(changes, change)
		}
	}
	slices.SortFunc(changes, func(a, b managementBondFile) int { return strings.Compare(a.Device, b.Device) })
	return changes, nil
}

func managementAddressPresent(data []byte, address string) (bool, error) {
	want, err := netip.ParsePrefix(address)
	if err != nil || !want.Addr().Is4() {
		return false, errors.New("saved bond address is invalid")
	}
	var devices []struct {
		Addresses []struct {
			Family string `json:"family"`
			Local  string `json:"local"`
			Prefix int    `json:"prefixlen"`
		} `json:"addr_info"`
	}
	if json.Unmarshal(data, &devices) != nil || devices == nil || len(devices) > 1 || len(devices) == 1 && devices[0].Addresses == nil {
		return false, errors.New("bond address inventory is unreadable")
	}
	if len(devices) == 0 {
		return false, nil
	}
	for _, current := range devices[0].Addresses {
		if current.Family == "inet" && current.Local == want.Addr().String() && current.Prefix == want.Bits() {
			return true, nil
		}
	}
	return false, nil
}

func snapshotManagementBondFile(e *ManagedEngine, js []managedJournal, nic ManagementNIC, beforeAddress, afterAddress string) (managementBondFile, error) {
	var current *managedJournal
	for i := range js {
		j := &js[i]
		if j.BondRecord == nil || !j.BondRecord.Local || j.Command.Bond == nil || j.Command.Bond.Bond.ID != nic.BondID || j.BondRecord.Binding.Device != nic.Name {
			continue
		}
		if j.Result.Status == "pending" || j.Result.Status == "needs_attention" {
			return managementBondFile{}, errors.New("management bond has an unresolved native operation")
		}
		if j.Result.Status == "succeeded" && (current == nil || j.Command.Bond.Bond.Generation > current.Command.Bond.Bond.Generation) {
			current = j
		}
	}
	if current == nil || current.BondRecord.Stage != "applied" || netAttr(nic.Name, "ifalias") != bondAlias(current.Command.Bond.Bond) {
		return managementBondFile{}, errors.New("management bond ownership cannot be verified")
	}
	path := filepath.Join(e.networkDir, "interfaces.d", "nex-bond-"+nic.Name)
	file, err := os.ReadFile(path)
	if err != nil || !managementBondConfigMatches(e, *current, string(file)) {
		return managementBondFile{}, errors.New("management bond configuration changed")
	}
	return managementBondFile{Device: nic.Name, BondID: nic.BondID, Before: string(file), After: managementBondAddressConfig(current.BondRecord.Config, nic.Name, afterAddress), BeforeAddress: beforeAddress, AfterAddress: afterAddress}, nil
}

func applyManagementBondFiles(ctx context.Context, engine *ManagedEngine, changes []managementBondFile, rollback bool) error {
	for _, change := range changes {
		if !managementNamePattern.MatchString(change.Device) || !identifier.MatchString(change.BondID) || netAttr(change.Device, "ifalias") != "nex-bond:"+change.BondID {
			return errors.New("management bond ownership changed during address configuration")
		}
		path := filepath.Join(engine.networkDir, "interfaces.d", "nex-bond-"+change.Device)
		current, err := os.ReadFile(path)
		if err != nil || string(current) != change.Before && string(current) != change.After {
			return errors.New("management bond file cannot be safely restored")
		}
		file, oldAddress, newAddress := change.After, change.BeforeAddress, change.AfterAddress
		if rollback {
			file, oldAddress, newAddress = change.Before, change.AfterAddress, change.BeforeAddress
		}
		if err := AtomicWrite(path, []byte(file), 0644); err != nil {
			return err
		}
		if oldAddress != "" && oldAddress != newAddress {
			out, err := managementBondRun(ctx, "ip", "-j", "-4", "address", "show", "dev", change.Device)
			if err != nil {
				return err
			}
			present, err := managementAddressPresent(out, oldAddress)
			if err != nil {
				return err
			}
			if present {
				if _, err := managementBondRun(ctx, "ip", "-4", "address", "del", oldAddress, "dev", change.Device); err != nil {
					return fmt.Errorf("remove previous bond address: %w", err)
				}
			}
		}
		if newAddress != "" {
			if _, err := managementBondRun(ctx, "ip", "-4", "address", "replace", newAddress, "dev", change.Device); err != nil {
				return fmt.Errorf("apply bond address: %w", err)
			}
		}
		out, err := managementBondRun(ctx, "ip", "-j", "-4", "address", "show", "dev", change.Device)
		if err != nil {
			return err
		}
		if newAddress != "" {
			present, err := managementAddressPresent(out, newAddress)
			if err != nil || !present {
				return errors.New("new bond address is not confirmed applied")
			}
		}
		if oldAddress != "" && oldAddress != newAddress {
			present, err := managementAddressPresent(out, oldAddress)
			if err != nil || present {
				return errors.New("previous bond address is not confirmed removed")
			}
		}
	}
	return nil
}
