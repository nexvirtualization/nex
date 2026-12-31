// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/xml"
	"errors"
	"slices"
	"strings"
)

// HAObserveVM reports a VM's libvirt state and stop reason ("shut off", "crashed"), and for a
// running VM whether its guest agent answers a ping. It only observes.
func HAObserveVM(ctx context.Context, vmID string) (state, reason string, agentOK bool, err error) {
	if !uuidPattern.MatchString(vmID) {
		return "", "", false, errors.New("invalid VM identity")
	}
	out, err := managedVirsh(ctx, "domstate", "--reason", vmID)
	if err != nil {
		return "", "", false, err
	}
	state, reason, _ = strings.Cut(strings.TrimSpace(string(out)), " (")
	reason = strings.TrimSuffix(reason, ")")
	if state == domainAsleep {
		state = "running"
	}
	return state, reason, state == "running" && guestAgentAnswers(ctx, vmID), nil
}

// HALeasesHeld reports whether the running domain holds every sanlock lease key. It reads the live
// definition: a lease attached to the persistent one after the VM started is not held until the
// VM starts again. Once the domain has stopped libvirt dumps the persistent definition, which has
// no id, and that holds nothing.
func HALeasesHeld(ctx context.Context, vmID string, keys []string) (bool, error) {
	if len(keys) == 0 {
		return true, nil
	}
	b, err := managedVirsh(ctx, "dumpxml", vmID)
	if err != nil {
		return false, errors.New("VM definition cannot be read on this host")
	}
	var domain struct {
		ID      string `xml:"id,attr"`
		Devices struct {
			Leases []managedLease `xml:"lease"`
		} `xml:"devices"`
	}
	if err = xml.Unmarshal(b, &domain); err != nil {
		return false, err
	}
	if domain.ID == "" {
		return false, nil
	}
	for _, key := range keys {
		if !slices.ContainsFunc(domain.Devices.Leases, func(l managedLease) bool { return l.Key == key }) {
			return false, nil
		}
	}
	return true, nil
}
