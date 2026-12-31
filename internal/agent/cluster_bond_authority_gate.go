// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"errors"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func replicatedPendingBondRefusal(replica protocol.ClusterAuthorityReplica) error {
	for _, bond := range replica.Bonds {
		for _, reservation := range bond.Reservations {
			if reservation.Valid() != nil || reservation.Status == "pending" {
				return errors.New("a replicated bond child operation remains unresolved; reconcile it before changing the master")
			}
		}
	}
	return nil
}
