// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"errors"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func checkHostPowerAdmissionExpiry(now, expiresAt time.Time) error {
	if !now.Before(expiresAt) {
		return errors.New("host power request expired before admission. Confirm the target again with a new request ID")
	}
	// Allow for a small offset between the Controller and Core clocks when checking
	// the maximum window. The deadline itself still expires at the supplied time.
	if expiresAt.After(now.Add(protocol.HostPowerAdmissionWindow + 15*time.Second)) {
		return errors.New("host power request expiry is too far in the future. Check the Controller and Core clocks")
	}
	return nil
}
