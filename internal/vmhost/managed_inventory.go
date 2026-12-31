// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"strings"
)

// ManagedVMInventoryState includes paused domains for inventory publication.
// Use ManagedVMState to prove a running or stopped runtime.
func ManagedVMInventoryState(ctx context.Context, id string) (string, error) {
	if !uuidPattern.MatchString(id) {
		return "", errors.New("invalid VM identity")
	}
	out, err := managedVirsh(ctx, "domstate", id)
	if err != nil {
		return "", err
	}
	switch state := strings.TrimSpace(string(out)); state {
	case "running", "shut off", "paused":
		return state, nil
	case domainAsleep:
		return "running", nil
	default:
		return "", errors.New("cannot confirm the VM's state")
	}
}
