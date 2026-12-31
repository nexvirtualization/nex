// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import "strings"

type RestoreNetworkMapping struct {
	NetworkID string `json:"network_id,omitempty"`
	Skip      bool   `json:"skip,omitempty"`
}

type RestoreNetworkMap map[string]RestoreNetworkMapping

func (m RestoreNetworkMap) Valid() bool {
	if len(m) > 8 {
		return false
	}
	for id, target := range m {
		if strings.TrimSpace(id) == "" || len(id) > 128 || len(target.NetworkID) > 128 ||
			target.Skip == (target.NetworkID != "") || strings.TrimSpace(target.NetworkID) != target.NetworkID {
			return false
		}
	}
	return true
}

type RestoreAdapter struct {
	Recorded   VMNIC                 `json:"recorded"`
	Network    RecoveryNetworkChoice `json:"network"`
	Match      string                `json:"match"`
	TargetMAC  string                `json:"target_mac,omitempty"`
	TargetName string                `json:"target_name,omitempty"`
}
