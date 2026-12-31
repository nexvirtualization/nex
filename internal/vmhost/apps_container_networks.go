// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

var appNetworkStack = regexp.MustCompile(`^nex-[0-9a-f]{12}$`)
var appNetworkContainer = regexp.MustCompile(`^[0-9a-f]{64}$`)
var appNetworkTask = regexp.MustCompile(`^[a-z0-9]{25}$`)

// Project only the fields we need: full inspect includes application secrets in Config.Env.
const appNetworkInspect = `{"id":{{json .Id}},"running":{{json .State.Running}},"stack":{{json (index .Config.Labels "com.docker.stack.namespace")}},"task":{{json (index .Config.Labels "com.docker.swarm.task.id")}},"node":{{json (index .Config.Labels "com.docker.swarm.node.id")}},"sandbox":{{json .NetworkSettings.SandboxKey}},"networks":{{json .NetworkSettings.Networks}}}`

type appNetworkInspection struct {
	ID                string
	Running           bool
	Stack, Task, Node string
	Sandbox           string
	Networks          map[string]struct{ IPAddress, GlobalIPv6Address string }
}

// Reuse the host ensure pass. Bound time, containers, attachments and output; no partial
// observation is passed off as complete. Errors do not affect Running or stop proofs.
func observeAppContainerNetworks(ctx context.Context, node string) (map[string]protocol.AppContainerNetwork, string) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := Docker(ctx, nil, "ps", "--no-trunc", "--filter", "label=com.docker.stack.namespace", "--filter", "label=com.docker.swarm.task.id", "--format", `{{.ID}} {{.Label "com.docker.stack.namespace"}} {{.Label "com.docker.swarm.task.id"}}`)
	if err != nil || len(out) > 64*1024 {
		return nil, "Could not list container network addresses."
	}
	result := map[string]protocol.AppContainerNetwork{}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) > 64 {
		return nil, "Too many containers to observe all network addresses."
	}
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 {
			return nil, "Invalid container network listing."
		}
		id, stack, task := fields[0], fields[1], fields[2]
		if !appNetworkStack.MatchString(stack) {
			continue
		}
		if !appNetworkContainer.MatchString(id) || !appNetworkTask.MatchString(task) {
			return nil, "Invalid container network identity."
		}
		network := protocol.AppContainerNetwork{ContainerID: id, Addresses: []protocol.AppContainerAddress{}}
		out, err := Docker(ctx, nil, "container", "inspect", "--format", appNetworkInspect, id)
		var inspected appNetworkInspection
		if err != nil || len(out) > 64*1024 || json.Unmarshal(out, &inspected) != nil {
			network.Error = "Could not inspect this container's network addresses."
		} else if inspected.ID != id || inspected.Stack != stack || inspected.Task != task || node == "" || inspected.Node != node || !inspected.Running {
			network.Error = "The running container changed during network observation."
		} else {
			network.Addresses, err = appContainerAddresses(inspected)
			if err != nil {
				network.Error = err.Error()
			} else {
				network.PrimaryAddress, network.DefaultGateway, err = appContainerGateway(ctx, inspected.Sandbox)
				if err != nil {
					network.GatewayError = err.Error()
				}
				if inspected.Sandbox != "" {
					out, err = Docker(ctx, nil, "container", "inspect", "--format", appNetworkInspect, id)
					var current appNetworkInspection
					if err != nil || len(out) > 64*1024 || json.Unmarshal(out, &current) != nil ||
						!current.Running || current.ID != id || current.Stack != stack || current.Task != task || current.Node != node || current.Sandbox != inspected.Sandbox || !maps.Equal(current.Networks, inspected.Networks) {
						network = protocol.AppContainerNetwork{ContainerID: id, Addresses: []protocol.AppContainerAddress{}, Error: "The running container changed during network observation."}
					}
				}
			}
		}
		if _, duplicate := result[task]; duplicate {
			network.Addresses = []protocol.AppContainerAddress{}
			network.Error = "Multiple containers reported the same task."
			network = network.WithoutRoute()
		}
		result[task] = network
	}
	if payload, err := json.Marshal(result); err != nil || len(payload) > 3<<20 {
		return nil, "Container network observation is too large."
	}
	return result, ""
}

func appContainerAddresses(inspected appNetworkInspection) ([]protocol.AppContainerAddress, error) {
	addresses := []protocol.AppContainerAddress{}
	invalid := func() ([]protocol.AppContainerAddress, error) {
		return []protocol.AppContainerAddress{}, fmt.Errorf("Container network addresses were incomplete or invalid.")
	}
	if inspected.Networks == nil || len(inspected.Networks) > 64 {
		return invalid()
	}
	for name, endpoint := range inspected.Networks {
		if name == "" || len(name) > 256 {
			return invalid()
		}
		for _, raw := range []string{endpoint.IPAddress, endpoint.GlobalIPv6Address} {
			if raw == "" {
				continue
			}
			ip, err := netip.ParseAddr(raw)
			if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
				return invalid()
			}
			addresses = append(addresses, protocol.AppContainerAddress{Network: name, Address: ip.Unmap().String()})
		}
	}
	slices.SortFunc(addresses, func(a, b protocol.AppContainerAddress) int {
		if n := strings.Compare(a.Network, b.Network); n != 0 {
			return n
		}
		return strings.Compare(a.Address, b.Address)
	})
	return slices.Compact(addresses), nil
}
