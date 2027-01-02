// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"errors"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// settleVMSettings fills omitted CPU and disk settings. A redelivered request settles against
// what its first attempt journaled, so it replays even if the VM changed in between.
func settleVMSettings(engine *vmhost.ManagedEngine, cmd *protocol.Command) error {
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
	protocol.KeepUnsentSettings(current, &vm)
	cmd.VM = &vm
	return protocol.ValidateVMSpec(vm)
}
