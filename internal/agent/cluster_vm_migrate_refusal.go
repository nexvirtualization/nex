// SPDX-License-Identifier: AGPL-3.0-only
package agent

import "errors"

// errClusterVMMigrationTargetRefused marks a refusal that is about the target host of a move (its
// readiness, maintenance mode, access, placement, its own answer to a step) and not about the VM or
// the moment. A caller that tries other hosts counts only these against a target; every other
// refusal (a backup running, a pending snapshot, a move in flight) is the same whichever host is asked.
var errClusterVMMigrationTargetRefused = errors.New("the target host refused the move")

// clusterVMTargetRefusal is a refusal marked as the target's. Its text is the refusal's own.
type clusterVMTargetRefusal struct{ err error }

func (e *clusterVMTargetRefusal) Error() string { return e.err.Error() }

func (e *clusterVMTargetRefusal) Unwrap() error { return e.err }

func (e *clusterVMTargetRefusal) Is(target error) bool {
	return target == errClusterVMMigrationTargetRefused
}

// targetRefusal marks err as a refusal of the move's target; nil stays nil.
func targetRefusal(err error) error {
	if err == nil || errors.Is(err, errClusterVMMigrationTargetRefused) {
		return err
	}
	return &clusterVMTargetRefusal{err}
}
