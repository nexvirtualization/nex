// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// ExecuteBondNetworkVLAN retains the agent's exact master/parent admission
// through the network journal and native bridge operation.
func (e *ManagedEngine) ExecuteBondNetworkVLAN(ctx context.Context, command protocol.Command, admit func() (func(), error)) (protocol.Result, error) {
	if command.Kind != "network-register" || command.Network == nil || command.Network.Kind != "vlan" || protocol.ValidateVLAN(*command.Network) != nil || admit == nil {
		return protocol.Result{OperationID: command.OperationID, Status: "failed", Error: "invalid bond VLAN child"}, nil
	}
	var release func()
	var admissionErr error
	defer func() {
		if release != nil {
			release()
		}
	}()
	guard := func(_ context.Context, _ []managedJournal) error {
		var err error
		release, err = admit()
		if err != nil {
			admissionErr = err
			return err
		}
		if release == nil {
			admissionErr = errors.New("bond VLAN admission has no authority guard")
			return admissionErr
		}
		return nil
	}
	result, err := e.execute(ctx, command, nil, nil, nil, guard)
	if admissionErr != nil && err == nil {
		result.Status = "needs_attention"
	}
	return result, err
}
