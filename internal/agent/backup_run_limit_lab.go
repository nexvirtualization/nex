//go:build lab

// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"os"
	"time"
)

// Only builds with -tags lab read NEX_BACKUP_RUN_LIMIT. A positive Go duration
// overrides the stalled-run deadline so tests can exercise it in seconds.
func init() {
	if limit, err := time.ParseDuration(os.Getenv("NEX_BACKUP_RUN_LIMIT")); err == nil && limit > 0 {
		stalledRunLimit = limit
	}
}
