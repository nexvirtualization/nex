// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"sync/atomic"
	"time"

	"github.com/nexvirtualization/nex/internal/version"
)

// HostInventory is the observation the report carries as the host inventory, so the
// host-local status shows exactly what a Controller would be told.
func HostInventory() (NativeInventory, error) {
	return readInventory(version.Version)
}

// controllerLink is a process-scoped observation of the report loop, never durable state:
// when the last report reached the Controller and whether the latest attempt did.
var controllerLink struct {
	reportedAt atomic.Int64
	connected  atomic.Bool
}

func recordControllerReport(ok bool) {
	if ok {
		controllerLink.reportedAt.Store(time.Now().UnixNano())
	}
	controllerLink.connected.Store(ok)
}

// ControllerLink reports whether the latest Controller report succeeded and when the last
// successful one finished (zero before the first).
func ControllerLink() (connected bool, lastReport time.Time) {
	if at := controllerLink.reportedAt.Load(); at != 0 {
		lastReport = time.Unix(0, at)
	}
	return controllerLink.connected.Load(), lastReport
}
