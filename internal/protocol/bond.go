// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"
)

func BondBindingDigest(binding BondBinding) (string, error) {
	b, err := json.Marshal(binding)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// Bond is the cluster master's desired bond and its host-specific physical bindings.
type Bond struct {
	ID         string        `json:"id"`
	ClusterID  string        `json:"cluster_id"`
	Name       string        `json:"name"`
	Mode       string        `json:"mode"`
	Generation uint64        `json:"generation"`
	Bindings   []BondBinding `json:"bindings"`
}

type BondBinding struct {
	HostID          string       `json:"host_id"`
	Device          string       `json:"device"`
	MAC             string       `json:"mac"`
	MTU             int          `json:"mtu"`
	Members         []BondMember `json:"members"`
	AppliedRevision uint64       `json:"applied_revision,omitempty"`
}

type BondMember struct {
	Name         string `json:"name"`
	PermanentMAC string `json:"permanent_mac"`
}

// BondRequest identifies a durable lifecycle operation; generation checks belong to Core.
type BondRequest struct {
	OperationID        string `json:"operation_id"`
	HostID             string `json:"host_id"`
	Action             string `json:"action"`
	Bond               Bond   `json:"bond"`
	ExpectedGeneration uint64 `json:"expected_generation"`
}

type BondRegistration struct {
	Bond            Bond                   `json:"bond"`
	Previous        *Bond                  `json:"previous,omitempty"`
	OperationID     string                 `json:"operation_id,omitempty"`
	Status          string                 `json:"status"`
	Error           string                 `json:"error,omitempty"`
	Tombstone       bool                   `json:"tombstone,omitempty"`
	MemberAccess    []BondStatus           `json:"member_access"`
	Observations    []BondStatus           `json:"observations,omitempty"`
	Reservations    []BondChildReservation `json:"reservations,omitempty"`
	EjectedBindings map[string]uint64      `json:"ejected_bindings,omitempty"`
}

// BondChildReservation fences one exact host mutation until its terminal outcome is recorded.
const BondChildResultLimit = 64 << 10
const BondChildResultReservation = BondChildResultLimit + 2

type BondChildReservation struct {
	BondID               string      `json:"bond_id"`
	HostID               string      `json:"host_id"`
	OperationID          string      `json:"operation_id"`
	Action               string      `json:"action"`
	Generation           uint64      `json:"generation"`
	MembershipGeneration uint64      `json:"membership_generation"`
	BindingSHA256        string      `json:"binding_sha256"`
	Binding              BondBinding `json:"binding"`
	ReservedResultBytes  int         `json:"reserved_result_bytes"`
	Status               string      `json:"status"`
}

func (r BondChildReservation) Valid() error {
	if !storageOpaqueID.MatchString(r.BondID) || !storageOpaqueID.MatchString(r.HostID) || !storageOpaqueID.MatchString(r.OperationID) || r.Generation == 0 || r.MembershipGeneration == 0 || r.ReservedResultBytes != BondChildResultReservation || !bondBindingDigest.MatchString(r.BindingSHA256) || (r.Action != "create" && r.Action != "update" && r.Action != "remove") || (r.Status != "pending" && r.Status != "completed") || r.Binding.HostID != r.HostID {
		return errors.New("invalid bond child reservation")
	}
	bond := Bond{ID: r.BondID, ClusterID: "reservation", Name: "Reservation", Mode: "active-backup", Generation: r.Generation, Bindings: []BondBinding{r.Binding}}
	digest, err := BondBindingDigest(r.Binding)
	if bond.Valid() != nil || err != nil || digest != r.BindingSHA256 {
		return errors.New("invalid bond child binding")
	}
	return nil
}

// BondStatus is observation, not proof of switch, VLAN or storage reachability.
type BondStatus struct {
	BondID          string             `json:"bond_id"`
	ClusterID       string             `json:"cluster_id,omitempty"`
	HostID          string             `json:"host_id"`
	OperationID     string             `json:"operation_id,omitempty"`
	Action          string             `json:"action,omitempty"`
	Status          string             `json:"status"`
	Device          string             `json:"device"`
	Generation      uint64             `json:"generation"`
	AppliedRevision uint64             `json:"applied_revision,omitempty"`
	ObservedAt      time.Time          `json:"observed_at"`
	Error           string             `json:"error,omitempty"`
	Effect          string             `json:"effect,omitempty"`
	Mode            string             `json:"mode"`
	MTU             int                `json:"mtu"`
	Usable          bool               `json:"usable"`
	Health          string             `json:"health"`
	ActiveMember    string             `json:"active_member,omitempty"`
	Partner         string             `json:"partner,omitempty"`
	Aggregator      string             `json:"aggregator,omitempty"`
	Members         []BondMemberStatus `json:"members"`
}

type BondMemberStatus struct {
	Name         string `json:"name"`
	PermanentMAC string `json:"permanent_mac"`
	Carrier      bool   `json:"carrier"`
	Collecting   bool   `json:"collecting"`
	Distributing bool   `json:"distributing"`
}

// BondMemberChoice is a host observation, refreshed with the managed inventory.
type BondMemberChoice struct {
	Name          string `json:"name"`
	PermanentMAC  string `json:"permanent_mac,omitempty"`
	Eligible      bool   `json:"eligible"`
	Reason        string `json:"reason,omitempty"`
	MTU           int    `json:"mtu,omitempty"`
	RequiresStage bool   `json:"requires_stage,omitempty"`
}

// Valid checks the operation envelope as well as the desired binding.
func (r BondRequest) Valid() error {
	if !storageOpaqueID.MatchString(r.OperationID) || !storageOpaqueID.MatchString(r.HostID) {
		return errors.New("invalid bond operation or host ID")
	}
	switch r.Action {
	case "create":
		if r.ExpectedGeneration != 0 || r.Bond.Generation != 1 {
			return errors.New("new bonds require generation 1 and no previous generation")
		}
	case "update", "remove":
		if r.ExpectedGeneration == 0 || r.Bond.Generation != r.ExpectedGeneration+1 || r.Bond.Generation == 0 {
			return errors.New("bond generation does not follow the expected generation")
		}
	default:
		return errors.New("unknown bond operation")
	}
	return r.Bond.Valid()
}

func validBondMAC(s string) bool {
	hw, err := net.ParseMAC(s)
	return err == nil && len(hw) == 6 && strings.EqualFold(s, hw.String()) && hw[0]&1 == 0 && hw.String() != "00:00:00:00:00:00"
}

var bondInterfaceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,14}$`)
var bondBindingDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Valid rejects ambiguous bindings before any host-side checks or native effects.
func (b Bond) Valid() error { return validateBond(b, true) }

// ValidateBondCreateIntent checks a client request before Core allocates identities.
func ValidateBondCreateIntent(b Bond) error { return validateBond(b, false) }

func validateBond(b Bond, allocated bool) error {
	if !storageOpaqueID.MatchString(b.ClusterID) || !ValidResourceName(b.Name) || allocated && (!storageOpaqueID.MatchString(b.ID) || b.Generation == 0) || !allocated && (b.ID != "" || b.Generation != 0) {
		return errors.New("bond name or ID is not valid; names are 1 to 200 characters (fewer with accented or non-Latin letters), with no slashes or control characters")
	}
	if b.Mode != "active-backup" && b.Mode != "802.3ad" {
		return errors.New("bond mode must be active-backup or 802.3ad")
	}
	if len(b.Bindings) == 0 || len(b.Bindings) > 256 {
		return errors.New("a bond needs 1 to 256 hosts")
	}
	hosts := map[string]bool{}
	totalMembers := 0
	for _, binding := range b.Bindings {
		if !storageOpaqueID.MatchString(binding.HostID) || hosts[binding.HostID] || allocated && (!bondInterfaceName.MatchString(binding.Device) || !validBondMAC(binding.MAC)) || !allocated && (binding.Device != "" || binding.MAC != "" || binding.AppliedRevision != 0) || binding.MTU < 576 || binding.MTU > 65535 {
			return fmt.Errorf("host %q is listed twice in the bond, is not valid, or has an MTU outside 576 to 65535", binding.HostID)
		}
		hosts[binding.HostID] = true
		if len(binding.Members) < 2 || len(binding.Members) > 64 {
			return fmt.Errorf("a bond on host %s needs 2 to 64 network ports", binding.HostID)
		}
		totalMembers += len(binding.Members)
		if totalMembers > 1024 {
			return errors.New("a bond allows at most 1024 network ports across all hosts")
		}
		names, identities := map[string]bool{}, map[string]bool{}
		for _, member := range binding.Members {
			identity := strings.ToLower(member.PermanentMAC)
			if !bondInterfaceName.MatchString(member.Name) || member.Name == binding.Device || names[member.Name] || !validBondMAC(member.PermanentMAC) || identities[identity] {
				return fmt.Errorf("network port %q on host %s is not valid or is chosen twice", member.Name, binding.HostID)
			}
			names[member.Name], identities[identity] = true, true
		}
	}
	return nil
}
