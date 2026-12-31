// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"errors"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// settleVMDiskCache fills the cache modes a vm-create or vm-update left empty, as Core stores them:
// a disk keeps its stored mode, and a new disk gets "none". A redelivered request settles against
// what its first attempt journaled, so it replays even if the VM changed in between.
func settleVMDiskCache(engine *vmhost.ManagedEngine, cmd *protocol.Command) error {
	if cmd.VM == nil || (cmd.Kind != "vm-create" && cmd.Kind != "vm-update") {
		return nil
	}
	var current *protocol.VMCreateSpec
	if request, journaled := engine.JournaledRequest(cmd.OperationID); journaled && request.VM != nil {
		current = request.VM
	} else if cmd.Kind == "vm-update" {
		spec, err := engine.VMDefinition(cmd.VM.ID)
		if err != nil {
			return errors.New("This VM's saved settings can't be read on this host; try again.")
		}
		current = &spec
	}
	vm := *cmd.VM
	protocol.ApplyDiskCache(current, &vm)
	cmd.VM = &vm
	return nil
}
