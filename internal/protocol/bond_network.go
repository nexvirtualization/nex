// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"errors"
	"fmt"
	"time"
)

// BondNetworkRequest is one Core-owned compound bond and network intent.
type BondNetworkRequest struct {
	OperationID string              `json:"operation_id"`
	ClusterID   string              `json:"cluster_id"`
	HostID      string              `json:"host_id"`
	Bond        Bond                `json:"bond"`
	Network     NetworkRegistration `json:"network"`
}

// BondNetworkResumeRequest supplies explicit confirmed transport endpoints for a waiting parent.
type BondNetworkResumeRequest struct {
	OperationID       string           `json:"operation_id"`
	ParentOperationID string           `json:"parent_operation_id"`
	ClusterID         string           `json:"cluster_id"`
	ExpectedRevision  uint64           `json:"expected_revision"`
	Bindings          []PrivateBinding `json:"bindings"`
}

// BondNetworkCancelRequest stops further child admission at one exact parent
// revision. Admitted children and their identities remain; uncertain outcomes
// keep the parent needs_attention until authentic terminal evidence is available.
type BondNetworkCancelRequest struct {
	OperationID       string `json:"operation_id"`
	ParentOperationID string `json:"parent_operation_id"`
	ClusterID         string `json:"cluster_id"`
	ExpectedRevision  uint64 `json:"expected_revision"`
}

func (r BondNetworkCancelRequest) Valid() error {
	if !storageOpaqueID.MatchString(r.OperationID) || !storageOpaqueID.MatchString(r.ParentOperationID) || !storageOpaqueID.MatchString(r.ClusterID) || r.ExpectedRevision == 0 || r.ExpectedRevision == ^uint64(0) {
		return errors.New("invalid bond network cancellation request")
	}
	return nil
}

// BondNetworkOperation is the durable parent outcome reported by Core.
type BondNetworkOperation struct {
	OperationID string               `json:"operation_id"`
	ClusterID   string               `json:"cluster_id"`
	HostID      string               `json:"host_id"`
	Revision    uint64               `json:"revision"`
	Stage       string               `json:"stage"`
	Status      string               `json:"status"`
	BondID      string               `json:"bond_id,omitempty"`
	NetworkID   string               `json:"network_id,omitempty"`
	Bond        *Bond                `json:"bond,omitempty"`
	Network     *NetworkRegistration `json:"network,omitempty"`
	Error       string               `json:"error,omitempty"`
	ObservedAt  time.Time            `json:"observed_at"`
}

func (r BondNetworkRequest) Valid() error {
	if !storageOpaqueID.MatchString(r.OperationID) || !storageOpaqueID.MatchString(r.ClusterID) || !storageOpaqueID.MatchString(r.HostID) || r.Bond.ClusterID != r.ClusterID || r.Network.ClusterID != r.ClusterID || r.Network.HostID != r.HostID || !ValidResourceName(r.Network.Name) {
		return errors.New("invalid bond and network parent identity")
	}
	if r.Network.ID != "" && !storageOpaqueID.MatchString(r.Network.ID) || r.Network.OperationID != "" && r.Network.OperationID != r.OperationID || r.Network.Generation > 1 || r.Network.Status != "" && r.Network.Status != "queued" || r.Network.Tombstone || len(r.Network.HostUplinks) != 0 || len(r.Network.MemberAccess) != 0 {
		return errors.New("inline network intent contains allocated or observed state")
	}
	if err := ValidateBondCreateIntent(r.Bond); err != nil {
		return err
	}
	bound := map[string]bool{}
	for _, binding := range r.Bond.Bindings {
		bound[binding.HostID] = true
	}
	switch r.Network.Kind {
	case "vlan":
		if !bound[r.HostID] || r.Network.Private != nil || r.Network.Source != "" || r.Network.Uplink != "" || r.Network.VLAN < 0 || r.Network.VLAN > 4094 {
			return errors.New("inline VLAN needs a master binding and an unallocated uplink")
		}
		if r.Network.MTU != 0 && (r.Network.MTU < MinNICMTU || r.Network.MTU > MaxNICMTU) {
			return fmt.Errorf("VLAN MTU must be between %d and %d", MinNICMTU, MaxNICMTU)
		}
	case "private":
		private := r.Network.Private
		if private == nil || private.VNI != 0 || private.MTU < 1280 || private.MTU > 65535 || r.Network.Source != "" || r.Network.Uplink != "" || r.Network.VLAN != 0 || r.Network.MTU != 0 || len(private.Bindings) == 0 || len(private.Bindings) > 256 {
			return errors.New("invalid inline private network intent")
		}
		seen := map[string]bool{}
		for _, binding := range private.Bindings {
			if !bound[binding.HostID] || seen[binding.HostID] || binding.Interface != "" || binding.Address != "" || binding.BondID != "" {
				return errors.New("private transport must name each selected bond host once")
			}
			seen[binding.HostID] = true
		}
	default:
		return errors.New("inline bond requires a VLAN or private network")
	}
	return nil
}

func (r BondNetworkResumeRequest) Valid() error {
	if !storageOpaqueID.MatchString(r.OperationID) || !storageOpaqueID.MatchString(r.ParentOperationID) || !storageOpaqueID.MatchString(r.ClusterID) || r.ExpectedRevision == 0 || r.ExpectedRevision == ^uint64(0) || len(r.Bindings) == 0 || len(r.Bindings) > 256 {
		return errors.New("invalid bond network resume request")
	}
	seen := map[string]bool{}
	for _, binding := range r.Bindings {
		if ValidatePrivateBinding(binding) != nil || binding.Interface == "" || binding.BondID == "" || seen[binding.HostID] {
			return errors.New("invalid or duplicate transport binding")
		}
		seen[binding.HostID] = true
	}
	return nil
}
