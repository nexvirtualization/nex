// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// PrivateNetworkDigest binds readiness to desired endpoints and both authority generations.
func PrivateNetworkDigest(network PrivateNetwork, generation, membershipGeneration uint64) (string, error) {
	if err := ValidatePrivateNetwork(network); err != nil {
		return "", err
	}
	network.Bindings = slices.Clone(network.Bindings)
	slices.SortFunc(network.Bindings, func(a, b PrivateBinding) int { return strings.Compare(a.HostID, b.HostID) })
	value := struct {
		Network              PrivateNetwork `json:"network"`
		Generation           uint64         `json:"generation"`
		MembershipGeneration uint64         `json:"membership_generation"`
	}{network, generation, membershipGeneration}
	b, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// PrivateTransportOption is a host observation, not proof of peer connectivity.
type PrivateTransportOption struct {
	Interface   string `json:"interface"`
	Address     string `json:"address"`
	MTU         int    `json:"mtu"`
	MaxGuestMTU int    `json:"max_guest_mtu"`
	BondID      string `json:"bond_id,omitempty"`
	Eligible    bool   `json:"eligible"`
	Reason      string `json:"reason,omitempty"`
}

// PrivateNetwork is the cluster master's durable overlay configuration.
type PrivateNetwork struct {
	VNI      uint32           `json:"vni"`
	MTU      int              `json:"mtu"`
	Bindings []PrivateBinding `json:"bindings"`
}

// PrivateBinding identifies the configured outer transport on one host.
type PrivateBinding struct {
	HostID    string `json:"host_id"`
	Interface string `json:"interface"`
	Address   string `json:"address"`
	BondID    string `json:"bond_id,omitempty"`
}

// PrivateVNIReservation keeps an allocated VNI unavailable even after failure or removal.
// RequestDigest binds retries to the original, unallocated command.
type PrivateVNIReservation struct {
	NetworkID     string   `json:"network_id"`
	OperationID   string   `json:"operation_id"`
	RequestDigest string   `json:"request_digest"`
	VNI           uint32   `json:"vni"`
	Request       *Command `json:"request"`
}

var privateInterfaceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`)

// ValidatePrivateBinding permits an explicit empty row to clear one host's map.
func ValidatePrivateBinding(binding PrivateBinding) error {
	if binding.HostID == "" {
		return errors.New("private transport binding needs a host ID")
	}
	if binding.Interface == "" && binding.Address == "" && binding.BondID == "" {
		return nil
	}
	addr, err := netip.ParseAddr(binding.Address)
	if !privateInterfaceName.MatchString(binding.Interface) || err != nil || !addr.IsGlobalUnicast() || addr.Is4In6() {
		return errors.New("each host needs a network port and an IP address (not a name) to carry the private network")
	}
	return nil
}

// MapPrivateBinding returns a new desired map without modifying its caller's slice.
func MapPrivateBinding(network PrivateNetwork, binding PrivateBinding) (PrivateNetwork, error) {
	if err := ValidatePrivateBinding(binding); err != nil {
		return network, err
	}
	network.Bindings = slices.DeleteFunc(slices.Clone(network.Bindings), func(row PrivateBinding) bool { return row.HostID == binding.HostID })
	if binding.Interface != "" {
		network.Bindings = append(network.Bindings, binding)
	}
	slices.SortFunc(network.Bindings, func(a, b PrivateBinding) int { return strings.Compare(a.HostID, b.HostID) })
	if err := ValidatePrivateNetwork(network); err != nil {
		return network, err
	}
	return network, nil
}

// ValidatePrivateNetwork validates an allocated overlay and its explicit host endpoints.
func ValidatePrivateNetwork(n PrivateNetwork) error {
	if n.VNI == 0 || n.VNI > 16777215 || n.MTU < 1280 || n.MTU > 65535 {
		return errors.New("private network needs a VNI of 1 to 16777215 and an MTU of 1280 to 65535")
	}
	hosts := make(map[string]bool, len(n.Bindings))
	addresses := make(map[netip.Addr]bool, len(n.Bindings))
	family := 0
	for _, binding := range n.Bindings {
		addr, err := netip.ParseAddr(binding.Address)
		if ValidatePrivateBinding(binding) != nil || binding.Interface == "" || hosts[binding.HostID] || err != nil || addresses[addr] {
			return errors.New("each host can be listed once, and each needs its own IP address (not a name)")
		}
		version := 6
		if addr.Is4() {
			version = 4
		}
		if family != 0 && family != version {
			return errors.New("host addresses for a private network must all be IPv4 or all be IPv6")
		}
		family = version
		hosts[binding.HostID], addresses[addr] = true, true
	}
	return nil
}
