// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"encoding/xml"
	"errors"
	"slices"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// NICPlacement binds one immutable NIC identity to its observed native PCI address.
type NICPlacement struct {
	ID         string            `json:"id"`
	Attributes map[string]string `json:"attributes"`
}

func ValidateNICPlacements(spec protocol.VMCreateSpec, placements []NICPlacement) error {
	ids, slots := map[string]bool{}, map[string]bool{}
	for _, nic := range spec.NICs {
		if !uuidPattern.MatchString(nic.ID) || nic.MAC == "" || ids[nic.ID] {
			return errors.New("network interface identity is unavailable or duplicated")
		}
		ids[nic.ID] = true
	}
	if len(ids) != len(placements) {
		return errors.New("network interface PCI placement is incomplete")
	}
	for _, placement := range placements {
		if !ids[placement.ID] {
			return errors.New("network interface PCI placement does not match the VM")
		}
		delete(ids, placement.ID)
		attrs := make([]xml.Attr, 0, len(placement.Attributes))
		for key, value := range placement.Attributes {
			if !slices.Contains([]string{"type", "domain", "bus", "slot", "function", "multifunction"}, key) {
				return errors.New("unsupported network interface PCI address")
			}
			attrs = append(attrs, xml.Attr{Name: xml.Name{Local: key}, Value: value})
		}
		slot, err := snapshotPCISlot(attrs)
		if err != nil || slots[slot] {
			return errors.New("network interface PCI address is invalid or duplicated")
		}
		slots[slot] = true
	}
	return nil
}

func observeNICPlacements(spec protocol.VMCreateSpec, domain managedDomain) ([]NICPlacement, error) {
	byAlias := map[string]managedNIC{}
	for _, nic := range domain.Devices.Interfaces {
		if nic.Alias == nil || byAlias[nic.Alias.Name].Alias != nil {
			return nil, errors.New("native network interface identity is unavailable or duplicated")
		}
		byAlias[nic.Alias.Name] = nic
	}
	if len(byAlias) != len(spec.NICs) {
		return nil, errors.New("native network interface inventory differs from the VM")
	}
	var placements []NICPlacement
	for _, nic := range spec.NICs {
		observed, ok := byAlias["ua-nex-nic-"+nic.ID]
		if !ok || !strings.EqualFold(observed.MAC.Address, nic.MAC) || observed.Address == nil {
			return nil, errors.New("native network interface identity or address is unavailable")
		}
		attrs := map[string]string{}
		for _, attr := range observed.Address.Attributes {
			if _, exists := attrs[attr.Name.Local]; exists {
				return nil, errors.New("native network interface address is ambiguous")
			}
			attrs[attr.Name.Local] = attr.Value
		}
		placements = append(placements, NICPlacement{ID: nic.ID, Attributes: attrs})
	}
	if err := ValidateNICPlacements(spec, placements); err != nil {
		return nil, err
	}
	return placements, nil
}

func attachNICPlacements(raw []byte, spec protocol.VMCreateSpec, placements []NICPlacement) ([]byte, error) {
	if err := ValidateNICPlacements(spec, placements); err != nil {
		return nil, err
	}
	var domain managedDomain
	if err := xml.Unmarshal(raw, &domain); err != nil {
		return nil, err
	}
	byID := map[string]NICPlacement{}
	for _, placement := range placements {
		byID["ua-nex-nic-"+placement.ID] = placement
	}
	for i := range domain.Devices.Interfaces {
		nic := &domain.Devices.Interfaces[i]
		if nic.Alias == nil {
			return nil, errors.New("network interface alias is unavailable")
		}
		placement, ok := byID[nic.Alias.Name]
		if !ok {
			return nil, errors.New("network interface alias differs from its placement")
		}
		address := &managedAddress{}
		for _, key := range []string{"type", "domain", "bus", "slot", "function", "multifunction"} {
			if value, ok := placement.Attributes[key]; ok {
				address.Attributes = append(address.Attributes, xml.Attr{Name: xml.Name{Local: key}, Value: value})
			}
		}
		nic.Address = address
	}
	return xml.MarshalIndent(domain, "", "  ")
}
