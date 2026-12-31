// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"path/filepath"
	"slices"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func init() {
	RegisterHostLocalKind("vm-power", validateHostLocalVMPowerAll)
	RegisterHostLocalKind("vm-create", validateHostLocalVMCreate)
	RegisterHostLocalKind("vm-update", validateHostLocalVMUpdate)
	RegisterHostLocalKind("vm-delete", validateHostLocalVMDelete)
	RegisterHostLocalKind("vm-media", validateHostLocalVMMedia)
	RegisterHostLocalKind("vm-release-retained", validateHostLocalVMReleaseRetained)
	RegisterHostLocalKind("snapshot-clone", validateHostLocalSnapshotClone)
	RegisterHostLocalKind("cluster-migrate", validateHostLocalClusterMigrate)
	RegisterHostLocalKind(protocol.CrossSiteKindMigrate, validateHostLocalCrossSiteMigrate)
	RegisterHostLocalKind(protocol.CrossSiteKindCancel, validateHostLocalCrossSiteCancel)
	RegisterHostLocalKind(protocol.CrossSiteKindCleanup, validateHostLocalCrossSiteCleanup)
}

func validateHostLocalVMPowerAll(s *Store, cmd protocol.Command) bool {
	p := cmd.Power
	return p != nil && p.VMID != "" && p.AfterOperationID == "" &&
		p.ClusterID == s.State.ClusterID && p.HostID == s.State.HostID &&
		protocol.ValidPowerAction(p.Action)
}

func validateHostLocalVMCreate(s *Store, cmd protocol.Command) bool {
	return cmd.VM != nil && cmd.VM.ID != "" &&
		cmd.VM.ClusterID == s.State.ClusterID && cmd.VM.HostID == s.State.HostID &&
		protocol.ValidateVMSpec(*cmd.VM) == nil
}

func validateHostLocalVMUpdate(s *Store, cmd protocol.Command) bool {
	return cmd.VM != nil && cmd.VM.ID != "" && cmd.VM.Revision > 0 &&
		cmd.VM.ClusterID == s.State.ClusterID && cmd.VM.HostID == s.State.HostID &&
		protocol.ValidateVMSpec(*cmd.VM) == nil
}

func validateHostLocalVMDelete(s *Store, cmd protocol.Command) bool {
	d := cmd.Delete
	return d != nil && d.VMID != "" &&
		d.ClusterID == s.State.ClusterID && d.HostID == s.State.HostID &&
		d.SnapshotCount >= 0 && d.SnapshotCount <= 32
}

func validateHostLocalVMMedia(s *Store, cmd protocol.Command) bool {
	m := cmd.VMMedia
	return m != nil && m.VMID != "" &&
		m.ClusterID == s.State.ClusterID && m.HostID == s.State.HostID &&
		protocol.ValidMediaAction(m.Action) && protocol.ValidMediaDrive(m.Drive) &&
		(m.Action != "insert" || m.MediaID != "") &&
		(m.Action != "eject" || m.MediaID == "")
}

func validateHostLocalVMReleaseRetained(s *Store, cmd protocol.Command) bool {
	r := cmd.ReleaseRetained
	return r != nil && r.Valid() == nil &&
		r.ClusterID == s.State.ClusterID && r.HostID == s.State.HostID
}

func validateHostLocalSnapshotClone(s *Store, cmd protocol.Command) bool {
	return cmd.VM != nil && cmd.VM.ID != "" &&
		cmd.VM.ClusterID == s.State.ClusterID && cmd.VM.HostID == s.State.HostID &&
		cmd.Snapshot != nil &&
		protocol.ValidSnapshotOperationID(cmd.Snapshot.SnapshotID) &&
		cmd.OperationID != cmd.Snapshot.SnapshotID &&
		len(cmd.Snapshot.SnapshotIDs) == 0 &&
		cmd.Snapshot.Name == "" && cmd.Snapshot.Description == "" &&
		!cmd.Snapshot.StopFirst && !cmd.Snapshot.SafetySnapshot &&
		cmd.Snapshot.Clone != nil && cmd.Snapshot.Clone.Valid() == nil &&
		cmd.Snapshot.Clone.NewVMID != cmd.VM.ID
}

func validateHostLocalClusterMigrate(s *Store, cmd protocol.Command) bool {
	return cmd.Cluster.IsVMMigration() &&
		cmd.Cluster.Membership.MasterHostID == s.State.HostID &&
		cmd.Cluster.Valid() == nil
}

func validateHostLocalCrossSiteMigrate(s *Store, cmd protocol.Command) bool {
	return cmd.Cluster != nil && cmd.Cluster.Action == protocol.CrossSiteActionMigrate &&
		cmd.Cluster.Membership.MasterHostID == s.State.HostID &&
		cmd.Cluster.Valid() == nil
}

func validateHostLocalCrossSiteCancel(s *Store, cmd protocol.Command) bool {
	return cmd.Cluster != nil && cmd.Cluster.Action == protocol.CrossSiteActionCancel &&
		cmd.Cluster.Membership.MasterHostID == s.State.HostID &&
		cmd.Cluster.Valid() == nil
}

func validateHostLocalCrossSiteCleanup(s *Store, cmd protocol.Command) bool {
	return cmd.Cluster != nil && cmd.Cluster.Action == protocol.CrossSiteActionCleanup &&
		cmd.Cluster.Membership.MasterHostID == s.State.HostID &&
		cmd.Cluster.Valid() == nil
}

// ClusterVMLastMigration is the receipt of the most recent cluster move for one VM.
type ClusterVMLastMigration struct {
	OperationID string `json:"operation_id"`
	Status      string `json:"status"`
	Error       string `json:"error,omitempty"`
}

// ClusterVMPendingUpdate is the master's reserved next revision for an in-flight VM edit.
type ClusterVMPendingUpdate struct {
	OperationID string `json:"operation_id"`
	Revision    int    `json:"revision"`
}

// ClusterVMPendingRecovery is the master's reserved snapshot recovery operation for a VM.
type ClusterVMPendingRecovery struct {
	OperationID string `json:"operation_id"`
	Kind        string `json:"kind"`
}

// ClusterVMRecordInfo is a read-only projection of one master-owned cluster VM record.
type ClusterVMRecordInfo struct {
	VMID              string
	ClusterID         string
	HostID            string
	CreateOperationID string
	State             string
	Spec              protocol.VMCreateSpec
	DetectedOS        *protocol.DetectedOS
	PendingMigration  *protocol.ClusterVMMigration
	LastMigration     *ClusterVMLastMigration
	PendingUpdate     *ClusterVMPendingUpdate
	PendingRecovery   *ClusterVMPendingRecovery
	PendingCrossSite  bool
	SnapshotCount     int
	SourceClusterID   string
}

func projectClusterVMRecord(id string, record clusterVMRecord, pendingMove *protocol.ClusterVMMigration) ClusterVMRecordInfo {
	spec := record.Spec
	spec.ID = id
	spec.ClusterID = record.ClusterID
	spec.HostID = record.HostID
	spec.StartAfterCreate = false
	if len(spec.NICs) > 0 {
		nics := slices.Clone(spec.NICs)
		for i, nic := range nics {
			if nic.MAC == "" {
				nics[i].MAC = protocol.NICMAC(id, i, nic)
			}
		}
		spec.NICs = nics
	}
	var detected *protocol.DetectedOS
	if record.DetectedOS != nil {
		d := *record.DetectedOS
		detected = &d
	}
	var lastMig *ClusterVMLastMigration
	if record.LastMigration != nil {
		lastMig = &ClusterVMLastMigration{
			OperationID: record.LastMigration.OperationID,
			Status:      record.LastMigration.Status,
			Error:       record.LastMigration.Error,
		}
	}
	var pendingUpdate *ClusterVMPendingUpdate
	if record.PendingUpdate != nil {
		pendingUpdate = &ClusterVMPendingUpdate{
			OperationID: record.PendingUpdate.OperationID,
			Revision:    record.PendingUpdate.Next.Revision,
		}
	}
	var pendingRecovery *ClusterVMPendingRecovery
	if record.PendingRecovery != nil {
		pendingRecovery = &ClusterVMPendingRecovery{
			OperationID: record.PendingRecovery.OperationID,
			Kind:        record.PendingRecovery.Kind,
		}
	}
	return ClusterVMRecordInfo{
		VMID:              id,
		ClusterID:         record.ClusterID,
		HostID:            record.HostID,
		CreateOperationID: record.CreateOperationID,
		State:             record.State,
		Spec:              spec,
		DetectedOS:        detected,
		PendingMigration:  pendingMove,
		LastMigration:     lastMig,
		PendingUpdate:     pendingUpdate,
		PendingRecovery:   pendingRecovery,
		PendingCrossSite:  record.PendingCrossSite != nil,
		SnapshotCount:     len(record.Snapshots),
		SourceClusterID:   record.SourceClusterID,
	}
}

// ClusterVMRecords returns every master-owned cluster VM record with active migration state.
func ClusterVMRecords(s *Store) ([]ClusterVMRecordInfo, error) {
	_, moves, _, err := ClusterVMOwnerInventory(s)
	if err != nil {
		return nil, err
	}
	moveByVM := make(map[string]protocol.ClusterVMMigration, len(moves))
	for _, m := range moves {
		moveByVM[m.VMID] = m
	}
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return nil, err
	}
	out := make([]ClusterVMRecordInfo, 0, len(state.VMs))
	for id, record := range state.VMs {
		if record.PendingMigration != nil && record.PendingMigration.Stage == clusterVMMigrateImport {
			continue
		}
		var pendingMove *protocol.ClusterVMMigration
		if m, ok := moveByVM[id]; ok {
			copyMove := m
			pendingMove = &copyMove
		}
		out = append(out, projectClusterVMRecord(id, record, pendingMove))
	}
	return out, nil
}

// ClusterVMRecordByID returns one master-owned cluster VM record, or false if unknown.
func ClusterVMRecordByID(s *Store, vmID string) (ClusterVMRecordInfo, bool, error) {
	records, err := ClusterVMRecords(s)
	if err != nil {
		return ClusterVMRecordInfo{}, false, err
	}
	for _, r := range records {
		if r.VMID == vmID {
			return r, true, nil
		}
	}
	return ClusterVMRecordInfo{}, false, nil
}

// ClusterVMOwnerHost returns the master's current owner host ID for vmID.
func ClusterVMOwnerHost(s *Store, vmID string) (string, bool, error) {
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return "", false, err
	}
	record, ok := state.VMs[vmID]
	if !ok || (record.PendingMigration != nil && record.PendingMigration.Stage == clusterVMMigrateImport) {
		return "", false, nil
	}
	return record.HostID, true, nil
}

// ClusterHostMaintenance reports whether the master currently marks hostID in maintenance.
func ClusterHostMaintenance(s *Store, hostID string) bool {
	return clusterHostInMaintenance(s, hostID) != nil
}

// ClusterMasterPlacementResources returns the master's applied storage, networks, and media
// overlaid with cluster member access and ZFS storage projections.
func ClusterMasterPlacementResources(ctx context.Context, s *Store) ([]protocol.StorageRegistration, []protocol.NetworkRegistration, []protocol.Media, error) {
	applied, _ := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).Applied(ctx)
	storage := ClusterStorageMemberAccess(s, applied.Storage)
	storage = ClusterZFSStorageProjection(ctx, s, storage)
	networks := ClusterNetworkMemberAccess(s, applied.Networks)
	media, _ := hostMedia(ctx, s, applied.Storage)
	return storage, networks, media, nil
}
