// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// RehomeClusterScope changes only the Core-owned cluster/host scope on eligible journal records.
// Resource IDs, generations, paths and definitions stay intact; callers preflight away VMs
// and remote storage before invoking it, so joining cannot retarget a writable workload.
func RehomeClusterScope(stateDir, clusterID, hostID string) error {
	return rehomeClusterScope(stateDir, clusterID, hostID, false)
}

// RehomeLeavingClusterScope moves an ejected host's local VM definitions and retained
// resources into its new cluster. Repository updates move with their registrations
// because they set the projected scope. The Controller mirrors detach and removal
// tombstones for the original cluster, so those records stay in its scope.
func RehomeLeavingClusterScope(stateDir, clusterID, hostID string) error {
	return rehomeClusterScope(stateDir, clusterID, hostID, true)
}

func rehomeClusterScope(stateDir, clusterID, hostID string, leaving bool) error {
	e := NewManaged(stateDir)
	if _, err := os.Stat(e.stateDir); errors.Is(err, os.ErrNotExist) {
		// A fresh host has no managed journal to re-scope. Joining it must remain a
		// no-op here; the first managed command creates the state directory.
		return nil
	} else if err != nil {
		return err
	}
	real, err := filepath.EvalSymlinks(e.stateDir)
	if err != nil || real != e.stateDir {
		return errors.New("managed state must not use symlinks")
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(context.Background())
	if err != nil {
		return err
	}
	defer unlock(lock)
	if err := e.repairVMScopeCopies(); err != nil {
		return err
	}
	js, err := e.journals()
	if err != nil {
		return err
	}
	for _, j := range js {
		// A settled snapshot is history: the master refuses an eject while its catalog
		// still lists a snapshot of the host's VMs, and the journal never forgets one.
		if snapshotClusterOp(j.Command.Kind) && !j.RecoverySettled {
			return errors.New("managed cluster scope cannot change while a snapshot operation is unresolved")
		}
	}
	deleted := managedDeletedVMs(js)
	for _, j := range js {
		// A terminal import cancellation belongs to the cluster that ejected this host,
		// even if cleanup was already complete and only its receipt remains locally.
		if j.Stage == migrationAbandonedStage {
			continue
		}
		c, changed := j.Command, false
		set := func(cluster, host *string) {
			if *cluster != clusterID || *host != hostID {
				*cluster, *host, changed = clusterID, hostID, true
			}
		}
		// Update every copy. Projections prefer AppliedStorage and DownloadedMedia.
		// A stale storage scope blocks local placement, and readJournal rejects
		// entries whose media copies disagree.
		switch {
		case c.Storage != nil:
			set(&c.Storage.ClusterID, &c.Storage.HostID)
		case c.Network != nil && c.Network.Kind != "private":
			c.Network.Bridges = rehomeHostBridges(c.Network.Bridges, c.Network.HostID, hostID)
			set(&c.Network.ClusterID, &c.Network.HostID)
		case c.Media != nil:
			set(&c.Media.ClusterID, &c.Media.HostID)
		case c.StorageLifecycle != nil && c.StorageLifecycle.Action == "update":
			set(&c.StorageLifecycle.ClusterID, &c.StorageLifecycle.HostID)
		case c.ResourceLifecycle != nil && c.ResourceLifecycle.Bridges != nil:
			c.ResourceLifecycle.Bridges = rehomeHostBridges(c.ResourceLifecycle.Bridges, c.ResourceLifecycle.HostID, hostID)
			set(&c.ResourceLifecycle.ClusterID, &c.ResourceLifecycle.HostID)
		case leaving && c.VM != nil && !snapshotClusterOp(c.Kind):
			set(&c.VM.ClusterID, &c.VM.HostID)
			if c.DiskDetach != nil {
				set(&c.DiskDetach.ClusterID, &c.DiskDetach.HostID)
			}
			if c.DiskAttach != nil {
				set(&c.DiskAttach.ClusterID, &c.DiskAttach.HostID)
			}
		case leaving && c.Power != nil:
			set(&c.Power.ClusterID, &c.Power.HostID)
		case leaving && c.VMMedia != nil:
			set(&c.VMMedia.ClusterID, &c.VMMedia.HostID)
		case leaving && c.DiskDetach != nil:
			set(&c.DiskDetach.ClusterID, &c.DiskDetach.HostID)
		case leaving && c.DiskAttach != nil:
			set(&c.DiskAttach.ClusterID, &c.DiskAttach.HostID)
		}
		// The join precheck rejects hosts with workloads. Startup recovery also runs
		// on hosts with VMs, so it must skip workload entries without aborting.
		if j.AppliedStorage != nil && (c.Storage != nil || (c.StorageLifecycle != nil && c.StorageLifecycle.Action == "update")) {
			set(&j.AppliedStorage.ClusterID, &j.AppliedStorage.HostID)
		}
		if j.DownloadedMedia != nil && c.Media != nil {
			set(&j.DownloadedMedia.ClusterID, &j.DownloadedMedia.HostID)
		}
		// A settled revert stays in its original cluster. Its projection moves
		// with the VM if it supplies the VM's current definition.
		if p := j.CurrentProjection; p != nil && p.Spec.ClusterID != clusterID && !deleted[p.Spec.ID] {
			if cur, err := managedCurrent(js, p.Spec.ID); err == nil && cur.projectionView && cur.Command.OperationID == c.OperationID {
				p.Spec.ClusterID, changed = clusterID, true
			}
		}
		j.Command = c
		if moved := leaving && followVMScope(&j); !changed && !moved {
			continue
		}
		if err = e.save(j); err != nil {
			return err
		}
	}
	return nil
}

// followVMScope keeps the original request in the command's cluster. readJournal
// rejects a mismatch even when the request predates NIC normalization.
func followVMScope(j *managedJournal) bool {
	c, changed := j.Command, false
	if c.VM == nil || c.Kind != "vm-create" && c.Kind != "vm-update" {
		return false
	}
	follow := func(cluster *string, to string) {
		if *cluster != to {
			*cluster, changed = to, true
		}
	}
	if o := j.OriginalCommand; o != nil && o.VM != nil {
		follow(&o.VM.ClusterID, c.VM.ClusterID)
		if o.DiskDetach != nil && c.DiskDetach != nil {
			follow(&o.DiskDetach.ClusterID, c.DiskDetach.ClusterID)
		}
		if o.DiskAttach != nil && c.DiskAttach != nil {
			follow(&o.DiskAttach.ClusterID, c.DiskAttach.ClusterID)
		}
	}
	return changed
}

// repairVMScopeCopies fixes mismatched scopes at startup after a host leaves.
// Only save entries that pass validation so invalid journals still fail on read.
func (e *ManagedEngine) repairVMScopeCopies() error {
	entries, err := os.ReadDir(e.stateDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if appHardwareRecord(name) || !strings.HasSuffix(name, ".json") {
			continue
		}
		if _, err := e.readJournalShared(name); err == nil {
			continue
		}
		var j managedJournal
		b, err := os.ReadFile(filepath.Join(e.stateDir, name))
		if err != nil || json.Unmarshal(b, &j) != nil || !followVMScope(&j) {
			continue
		}
		if b, err = json.Marshal(j); err != nil || decodeAndValidateManagedJournal(name, b, new(managedJournal)) != nil {
			continue
		}
		if err = e.save(j); err != nil {
			return err
		}
	}
	return nil
}

// snapshotClusterOp is true for snapshot mutations that fence leave/join while
// unresolved and are never re-scoped on leave.
func snapshotClusterOp(kind string) bool {
	return kind == "snapshot-create" || kind == "snapshot-revert" || kind == "snapshot-delete"
}

// HandleClusterCommand accepts only reconciliation after the peer endpoint durably admits it.
// A Controller command is never authority to create or replace membership.
func HandleClusterCommand(_ context.Context, _ string, hostID string, cmd protocol.Command) error {
	if cmd.Cluster == nil || cmd.Cluster.Valid() != nil {
		return errors.New("invalid cluster command")
	}
	if cmd.Cluster.Membership.MasterHostID != hostID {
		return errors.New("only the recorded cluster master accepts cluster commands")
	}
	if cmd.Cluster.Action == "member-join" {
		return errors.New("cluster membership is admitted only by the authenticated Core peer endpoint")
	}
	return nil
}
