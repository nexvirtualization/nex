// SPDX-License-Identifier: AGPL-3.0-only
package nexupdate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/nexvirtualization/nex/internal/hostimage"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// WithBootEntries proves all installed system boot partitions, including mirror
// siblings, while excluding native disk/ESP mutations. Ordinary Entries inventory
// tolerates missing disks and cannot establish this admission condition.
func (p hostPlatform) WithBootEntries(ctx context.Context, inspect func([]hostimage.UKIEntry) error) error {
	return p.host.WithBootEntries(ctx, inspect)
}

// CheckApplicationHardware is a read-only readiness probe. Admission must use
// PrepareApplicationHardware: this probe alone cannot exclude a concurrent update.
func (e *Engine) CheckApplicationHardware(ctx context.Context) error {
	return e.reserveStateFormat(ctx, ApplicationHardwareStateFormat, "", applicationHardwareIncompatible, nil)
}

// PrepareApplicationHardware reserves ApplicationHardwareStateFormat before policy or grants can be
// published. The intent survives failed policy saves and is deliberately retained.
// This covers installed system boot entries, not booting arbitrary old media.
func (e *Engine) PrepareApplicationHardware(ctx context.Context) error {
	return e.reserveStateFormat(ctx, ApplicationHardwareStateFormat, vmhost.JournalDir+"/apps-hardware.compat", applicationHardwareIncompatible, nil)
}

// PrepareHostPower reserves HostPowerStateFormat before Core persists host power state.
// The marker remains even after the action completes so rollback cannot discard retained state.
func (e *Engine) PrepareHostPower(ctx context.Context) error {
	return e.reserveStateFormat(ctx, HostPowerStateFormat, HostPowerStateMarker, hostPowerIncompatible, nil)
}

// CheckHostPower probes image compatibility without writing the marker. Use PrepareHostPower
// for admission so a concurrent update cannot invalidate the check.
func (e *Engine) CheckHostPower(ctx context.Context) error {
	return e.reserveStateFormat(ctx, HostPowerStateFormat, "", hostPowerIncompatible, nil)
}

// CheckAppNetworkPolicy probes whether every boot slot reads AppNetworkPolicyStateFormat without
// writing the marker.
func (e *Engine) CheckAppNetworkPolicy(ctx context.Context) error {
	return e.reserveStateFormat(ctx, AppNetworkPolicyStateFormat, "", appNetworkPolicyIncompatible, updateBusy)
}

// PrepareAppNetworkPolicy reserves AppNetworkPolicyStateFormat before a host saves an application
// network policy or receives Swarm nex.policy=1 eligibility.
func (e *Engine) PrepareAppNetworkPolicy(ctx context.Context) error {
	return e.reserveStateFormat(ctx, AppNetworkPolicyStateFormat, AppNetworkPolicyStateMarker, appNetworkPolicyIncompatible, updateBusy)
}

// CheckBuiltInZFS probes whether every boot slot reads BuiltInZFSStateFormat without writing the marker.
func (e *Engine) CheckBuiltInZFS(ctx context.Context) error {
	return e.reserveStateFormat(ctx, BuiltInZFSStateFormat, "", builtInZFSIncompatible, updateBusy)
}

// PrepareBuiltInZFS reserves BuiltInZFSStateFormat before Core provisions a ZFS pool, so neither
// rollback nor boot fallback can start an image without built-in OpenZFS.
func (e *Engine) PrepareBuiltInZFS(ctx context.Context) error {
	return e.reserveStateFormat(ctx, BuiltInZFSStateFormat, BuiltInZFSStateMarker, builtInZFSIncompatible, updateBusy)
}

// AppSwarmNetworksReserved reports whether this host has already written the state_format 13
// marker file (meaning custom Docker Swarm networks were previously admitted on this host).
func (e *Engine) AppSwarmNetworksReserved() bool {
	markerPath := filepath.Join(e.cfg.Root, vmhost.AgentStateDir, AppSwarmNetworksStateMarker)
	info, err := os.Lstat(markerPath)
	return err == nil && info.Mode().IsRegular()
}

// PrepareAppSwarmNetworks reserves AppSwarmNetworksStateFormat before Core commits or replicates
// custom Docker Swarm network records, so neither rollback nor fallback can boot an older image
// that drops those fields. Once the regular marker file is written, guardTarget enforces the
// floor on every update/rollback, so repeated calls (e.g. replica pushes) skip taking the update
// lock and never stall during a subsequent update or check.
func (e *Engine) PrepareAppSwarmNetworks(ctx context.Context) error {
	markerPath := filepath.Join(e.cfg.Root, vmhost.AgentStateDir, AppSwarmNetworksStateMarker)
	if info, err := os.Lstat(markerPath); err == nil && info.Mode().IsRegular() {
		return nil
	}
	return e.reserveStateFormat(ctx, AppSwarmNetworksStateFormat, AppSwarmNetworksStateMarker, appSwarmNetworksIncompatible, updateBusy)
}

// updateBusy is the retryable refusal while an update, check or trial boot holds the slots.
func updateBusy() error {
	return refuse(503, "update_busy", "a Nex Core update or update check is running on this host; try again shortly")
}

func appSwarmNetworksIncompatible() error {
	return refuse(409, "app_swarm_networks_image_incompatible", "custom Docker Swarm networks need a compatible Nex Core in both boot slots; finish the Nex Core update, then update this host again before retrying")
}

func appNetworkPolicyIncompatible() error {
	return refuse(409, "app_network_policy_image_incompatible", "application network policy needs a compatible Nex Core in both boot slots; finish the Nex Core update, then update this host again before retrying")
}

func builtInZFSIncompatible() error {
	return refuse(409, "builtin_zfs_image_incompatible", "creating a ZFS pool needs built-in OpenZFS in both boot slots; finish the Nex Core update, then update this host again before retrying")
}

func hostPowerIncompatible() error {
	return refuse(409, "host_power_image_incompatible", "host power needs a compatible Nex Core in both boot slots; finish the Nex Core update, then update this host again before retrying")
}

func applicationHardwareIncompatible() error {
	return refuse(409, "application_hardware_image_incompatible", "application hardware needs a compatible Nex Core in both boot slots; finish the Nex Core update, then update this host again before retrying")
}

func (e *Engine) reserveStateFormat(ctx context.Context, format int, intent string, unavailable, busy func() error) error {
	return e.withStateFormatBootProof(ctx, format, unavailable, busy, func() error {
		if intent == "" {
			return nil
		}
		return e.persistStateIntent(intent)
	})
}

// withStateFormatBootProof verifies the running image, update records and every
// installed boot entry, and runs change while the update and boot entries are held.
// A non-nil busy is returned instead of unavailable while an update or trial boot is in progress.
func (e *Engine) withStateFormatBootProof(ctx context.Context, format int, unavailable, busy func() error, change func() error) error {
	transient := unavailable
	if busy != nil {
		transient = busy
	}
	if err := e.enter(0); err != nil {
		if busy != nil && isBusy(err) {
			return busy()
		}
		return err
	}
	defer e.leave()
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.load(); err != nil {
		return err
	}
	if e.st.Failure != nil {
		return unavailable()
	}
	if e.active != nil || e.checks != 0 || e.st.Armed != nil {
		return transient()
	}
	switch e.st.Phase {
	case PhaseIdle, PhaseCommitted, PhaseRolledBack, PhaseStaged:
	case PhaseBooted:
		return transient()
	default:
		return unavailable()
	}
	p, ok := e.cfg.Platform.(interface {
		WithBootEntries(context.Context, func([]hostimage.UKIEntry) error) error
	})
	if !ok {
		return unavailable()
	}
	booted, err := e.cfg.Platform.Booted(ctx)
	if err != nil {
		return fmt.Errorf("%w: %v", unavailable(), err)
	}
	if booted.StateFormat < format || booted.MinStateFormat > format || booted.RootHash == "" || booted.Sequence < 1 {
		return unavailable()
	}
	current := recordOfBooted(booted)
	records := []*ReleaseRecord{&current, e.st.Current, e.st.Previous, e.st.Staged}
	for _, r := range records {
		if r != nil && (r.StateFormat < format || r.MinStateFormat > format || r.RootHash == "" || r.Sequence < 1) {
			return unavailable()
		}
	}
	if e.st.Current != nil && (e.st.Current.RootHash != booted.RootHash || e.st.Current.Sequence != booted.Sequence) {
		return unavailable()
	}
	err = p.WithBootEntries(ctx, func(entries []hostimage.UKIEntry) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(entries) == 0 {
			return unavailable()
		}
		currentNodes := map[string]bool{}
		for _, entry := range entries {
			if entry.Counted {
				if entry.Bad() {
					return unavailable()
				}
				return transient()
			}
			known := false
			for _, r := range records {
				if r != nil && entry.RootHash == r.RootHash && entry.Sequence == r.Sequence && entry.Label == r.Label {
					known = true
				}
			}
			if !known {
				return unavailable()
			}
			if _, ok := currentNodes[entry.Node]; !ok {
				currentNodes[entry.Node] = false
			}
			if entry.RootHash == booted.RootHash {
				currentNodes[entry.Node] = true
			}
		}
		for _, found := range currentNodes {
			if !found {
				return unavailable()
			}
		}
		return change()
	})
	var refusal *Error
	switch {
	case err == nil || errors.As(err, &refusal):
		return err
	case errors.Is(err, syscall.EWOULDBLOCK): // a disk or ESP writer holds the boot partitions
		return fmt.Errorf("%w: %v", transient(), err)
	}
	return fmt.Errorf("%w: %v", unavailable(), err)
}

func (e *Engine) persistStateIntent(intent string) error {
	root, err := filepath.Abs(e.cfg.Root)
	if err != nil {
		return err
	}
	agent := filepath.Join(root, vmhost.AgentStateDir)
	path := filepath.Join(agent, intent)
	dir := filepath.Dir(path)
	// Sync through the agent directory even on retries. A previous attempt may
	// have created the intent directory but failed before syncing its parent.
	syncParent := agent
	for {
		_, err := os.Lstat(syncParent)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		syncParent = filepath.Dir(syncParent)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	// Validate the full ancestry. On installed hosts the agent state directory
	// is on writable storage and the immutable root stays outside the sync loop.
	for path := dir; ; path = filepath.Dir(path) {
		st, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return errors.New("unsafe state compatibility directory")
		}
		if path == root {
			break
		}
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		st, e := os.Lstat(path)
		if e != nil {
			return e
		}
		if !st.Mode().IsRegular() {
			return errors.New("unsafe state compatibility intent")
		}
		f, err = os.OpenFile(path, os.O_WRONLY, 0)
	}
	if err != nil {
		return err
	}
	err = f.Sync()
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	for path := dir; ; path = filepath.Dir(path) {
		d, err := os.Open(path)
		if err != nil {
			return err
		}
		err = d.Sync()
		if closeErr := d.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return err
		}
		if path == syncParent {
			return nil
		}
	}
}
