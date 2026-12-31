// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

type snapshotGrowthReconcile func(context.Context, []string, func(string) (protocol.VMCreateSpec, bool), func(string, vmhost.SnapshotGrowthOutcome)) error

func runSnapshotGrowthPass(ctx context.Context, s *Store, discover func(context.Context) ([]string, error), reconcile func(context.Context, []string, []string, func(string) (protocol.VMCreateSpec, bool), func(string, vmhost.SnapshotGrowthOutcome)) error, discoveryBudget, workBudget time.Duration) error {
	scan, cancelScan := context.WithTimeout(ctx, discoveryBudget)
	paused, scanErr := discover(scan)
	cancelScan()
	// An expired scan can still leave durable receipts to reconcile.
	work, cancelWork := context.WithTimeout(ctx, workBudget)
	defer cancelWork()
	return errors.Join(scanErr, withSnapshotGrowthAuthority(work, s, func(ctx context.Context, pending []string, owner func(string) (protocol.VMCreateSpec, bool), report func(string, vmhost.SnapshotGrowthOutcome)) error {
		return reconcile(ctx, paused, pending, owner, report)
	}))
}

func withSnapshotGrowthAuthority(ctx context.Context, s *Store, reconcile snapshotGrowthReconcile) error {
	membership, err := Membership(s)
	if err != nil {
		return err
	}
	// A promoted owner must settle any receipt through the durable grant path.
	receipts, err := loadSnapshotGrowthReceipts(s)
	if err != nil {
		return err
	}
	if membership.MasterHostID != s.State.HostID || len(receipts) != 0 {
		return withMemberSnapshotGrowthAuthority(ctx, s, receipts, reconcile)
	}
	return withLocalSnapshotGrowthAuthority(ctx, s, func(ctx context.Context, owner func(string) (protocol.VMCreateSpec, bool)) error {
		return reconcile(ctx, nil, owner, func(string, vmhost.SnapshotGrowthOutcome) {})
	})
}

func withLocalSnapshotGrowthAuthority(ctx context.Context, s *Store, reconcile func(context.Context, func(string) (protocol.VMCreateSpec, bool)) error) error {
	var release func()
	defer func() {
		if release != nil {
			release()
		}
	}()

	var authorityErr, ownerErr error
	var state clusterVMState
	var membership protocol.ClusterMembership
	err := reconcile(ctx, func(id string) (protocol.VMCreateSpec, bool) {
		if ctx.Err() != nil || authorityErr != nil {
			return protocol.VMCreateSpec{}, false
		}
		if release == nil {
			// The engine already holds its local operation locks here. Never wait
			// for cluster locks in that order. Keep both locks until native
			// recovery returns so no reservation or authority handoff can race it.
			if !clusterVMMu.TryLock() {
				authorityErr = errors.New("cluster VM admission is busy; automatic snapshot capacity recovery will retry")
				return protocol.VMCreateSpec{}, false
			}
			if !clusterPeerMu.TryLock() {
				clusterVMMu.Unlock()
				authorityErr = errors.New("cluster authority is busy; automatic snapshot capacity recovery will retry")
				return protocol.VMCreateSpec{}, false
			}
			release = func() {
				clusterPeerMu.Unlock()
				clusterVMMu.Unlock()
			}
			peer, err := loadClusterPeer(s)
			if err != nil || !snapshotGrowthAuthority(s, peer, s.State.HostID) {
				authorityErr = fmt.Errorf("VM %s: automatic snapshot capacity recovery requires writable cluster master authority on this host; check cluster ownership and any authority transfer", id)
				return protocol.VMCreateSpec{}, false
			}
			membership = peer.Membership
			state, err = loadClusterVMs(s)
			if err != nil {
				authorityErr = fmt.Errorf("VM %s: check the master's VM ownership records: %w", id, err)
				return protocol.VMCreateSpec{}, false
			}
		}
		r := state.VMs[id]
		var start *vmhost.SnapshotGrowthStart
		if r.State == "starting" {
			start = pausedSnapshotGrowthStart(ctx, s, id)
		}
		if r.PendingSnapshotGrowth != "" || !confirmSnapshotGrowthOwner(state, membership.ClusterID, s.State.HostID, id, &r, start) {
			ownerErr = errors.Join(ownerErr, fmt.Errorf("VM %s: snapshot capacity recovery needs a current running owner record with no pending operations; check VM placement and settle pending operations", id))
			return protocol.VMCreateSpec{}, false
		}
		if start != nil && state.VMs[id].State == "starting" {
			state.VMs[id] = r
			if err := saveClusterVMs(s, state); err != nil {
				authorityErr = err
				return protocol.VMCreateSpec{}, false
			}
		}
		return r.Spec, true
	})
	return errors.Join(err, authorityErr, ownerErr)
}

var pausedSnapshotGrowthStart = func(ctx context.Context, s *Store, id string) *vmhost.SnapshotGrowthStart {
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	return engine.PausedSnapshotStartEvidence(ctx, id, s.State.ClusterID, s.State.HostID)
}

// A capacity-paused writer can settle only the exact admitted start. Test the
// rest of the ownership fence on its prospective running record before saving.
func confirmSnapshotGrowthOwner(state clusterVMState, clusterID, owner, id string, r *clusterVMRecord, start *vmhost.SnapshotGrowthStart) bool {
	next := *r
	if next.State == "starting" && start != nil && next.PendingStartOperationID != "" &&
		next.PendingStartOperationID == start.OperationID && next.Epoch == start.Epoch {
		if spec, _, err := clusterVMRecoveryDigests(next.Spec); err == nil && spec == start.SpecSHA256 {
			next.State, next.PendingStartOperationID = "running", ""
		}
	}
	if !snapshotGrowthOwnerMatches(state, clusterID, owner, id, next) {
		return false
	}
	*r = next
	return true
}

func snapshotGrowthOwnerMatches(state clusterVMState, clusterID, owner, id string, r clusterVMRecord) bool {
	return r.VMID == id && r.ClusterID == clusterID &&
		r.HostID == owner && r.Spec.ID == id && r.Spec.HostID == owner && r.Spec.ClusterID == clusterID &&
		r.State == "running" && state.PoweredOff[owner].IsZero() &&
		r.PendingStartOperationID == "" && r.PendingUpdate == nil && r.PendingRecovery == nil &&
		r.PendingSnapshot == nil && r.PendingRecoveryResultSpec == nil &&
		r.PendingMigration == nil && r.PendingCrossSite == nil &&
		r.RecoveryStart == ""
}
