// SPDX-License-Identifier: AGPL-3.0-only
package agent

import "github.com/nexvirtualization/nex/internal/vmhost"

// appsDocker runs one docker command against the master's own Docker, over its local socket. The
// master is always a manager, so every swarm-wide action runs here. Tests replace it.
var appsDocker = vmhost.Docker
