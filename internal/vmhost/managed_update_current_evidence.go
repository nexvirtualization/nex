// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"reflect"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// SuccessfulVMCurrentUpdateEvidence proves only the exact current succeeded update.
// Previous is deliberately empty: this proof cannot authorize a revision transition.
func (e *ManagedEngine) SuccessfulVMCurrentUpdateEvidence(ctx context.Context, spec protocol.VMCreateSpec) (VMUpdateEvidence, error) {
	if err := ctx.Err(); err != nil {
		return VMUpdateEvidence{}, err
	}
	js, err := e.journals()
	if err != nil {
		return VMUpdateEvidence{}, err
	}
	if current, ok := currentDefinitions(js)[spec.ID]; !ok || !reflect.DeepEqual(current, spec) {
		return VMUpdateEvidence{}, errors.New("VM update is not the current definition")
	}
	var current *managedJournal
	for i := range js {
		if err := ctx.Err(); err != nil {
			return VMUpdateEvidence{}, err
		}
		j := &js[i]
		candidate := journalVMDefinition(j)
		if candidate == nil || candidate.ID != spec.ID || j.Result.Status == "failed" || candidate.Revision < spec.Revision {
			continue
		}
		if candidate.Revision != spec.Revision || current != nil || j.Command.Kind != "vm-update" || j.Result.Status != "succeeded" || !reflect.DeepEqual(*candidate, spec) || validateManaged(j.Command) != nil {
			return VMUpdateEvidence{}, errors.New("current VM update evidence is ambiguous or unresolved")
		}
		current = j
	}
	if current == nil {
		return VMUpdateEvidence{}, errors.New("no succeeded current VM update evidence")
	}
	return VMUpdateEvidence{OperationID: current.Command.OperationID, Status: "succeeded", Current: spec}, nil
}
