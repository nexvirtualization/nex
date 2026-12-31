// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func privateNetworkReady(network protocol.NetworkRegistration, host string, membershipGeneration uint64, reportAge, freshness time.Duration) bool {
	if network.Private == nil || reportAge < 0 || reportAge > freshness {
		return false
	}
	// Core omits expired proofs from its report; its wall clock is not Controller time.
	for _, access := range network.MemberAccess {
		if access.NetworkID == network.ID && access.HostID == host && access.Generation == protocol.NetworkGeneration(network) && access.MembershipGeneration == membershipGeneration &&
			(access.State == "ready" || access.State == "degraded") && access.PolicyVerified && access.EndpointDigest != "" && access.EffectiveMTU == network.Private.MTU &&
			access.ExpiresAt != nil && !access.ObservedAt.IsZero() && access.ExpiresAt.After(access.ObservedAt) {
			return true
		}
	}
	return false
}

func (c *Controller) privateNetworkHostsManaged(tx *sql.Tx, cluster, master string, bindings []protocol.PrivateBinding) error {
	hosts := make([]string, 0, len(bindings))
	for _, binding := range bindings {
		hosts = append(hosts, binding.HostID)
	}
	return c.networkHostsManaged(tx, cluster, master, hosts)
}

func (c *Controller) networkHostsManaged(tx *sql.Tx, cluster, master string, selected []string) error {
	for _, host := range append([]string{master}, selected...) {
		if err := c.managedHost(tx, cluster, host); err != nil {
			return err
		}
	}
	return nil
}
