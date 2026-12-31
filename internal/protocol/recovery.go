// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"errors"
	"slices"
	"time"
)

// Cluster request actions (ClusterRequest.Action) and command actions (ClusterCommand.Action) of
// the guided recovery. Discovery and preflight are read-only; the command is the recovery.
const (
	ClusterRequestRecoveryDiscover  = "recovery-discover"
	ClusterRequestRecoveryPreflight = "recovery-preflight"
	ClusterCommandRecover           = "recover"
	ClusterCommandRecoverCancel     = "recover-cancel"
)

// RecoveryMaxVMs bounds one recovery's selection and its per-VM maps.
const RecoveryMaxVMs = StorageImportMaxVMs

// Core's verdict on a repository's recovery record.
const (
	RecoveryRecordOK           = "ok"
	RecoveryRecordMissing      = "missing"
	RecoveryRecordStale        = "stale"
	RecoveryRecordCorrupt      = "corrupt"
	RecoveryRecordIncompatible = "incompatible"
	RecoveryRecordUnreachable  = "unreachable"
)

// Core's verdict on a recoverable VM. Recovered is a VM an earlier import already brought into
// this cluster and that is still stopped; recovering it only starts it.
const (
	RecoveryVMReady     = "ready"
	RecoveryVMBlocked   = "blocked"
	RecoveryVMUnknown   = "unknown"
	RecoveryVMRecovered = "recovered"
)

// Stages of one VM in a recovery job, in order. A VM ends imported-and-started, left stopped (the
// operator did not ask for a start, or the start failed: Error says which), failed (nothing of it
// changed in this cluster) or cancelled.
const (
	RecoveryStagePending           = "pending"
	RecoveryStageOwnershipRecorded = "ownership-recorded"
	RecoveryStageImported          = "imported"
	RecoveryStageStarting          = "starting"
	RecoveryStageStarted           = "started"
	RecoveryStageLeftStopped       = "left-stopped"
	RecoveryStageFailed            = "failed"
	RecoveryStageCancelled         = "cancelled"
)

// States of a recovery job: running until every VM has ended, then finished, or cancelled.
const (
	RecoveryJobRunning   = "running"
	RecoveryJobFinished  = "finished"
	RecoveryJobCancelled = "cancelled"
)

// RecoveryVMChoice selects one VM for recovery. HostID is the operator's override of the host
// Core chose in its preflight; empty accepts Core's choice.
type RecoveryVMChoice struct {
	VMID   string `json:"vm_id"`
	HostID string `json:"host_id,omitempty"`
}

// RecoveryPlan is what discovery, preflight and recovery are asked about. Discovery reads only
// StorageIDs (empty: every shared repository registered on the cluster master). NetworkMap maps a
// network ID of the cluster that wrote the record to a network of this cluster, for those Core
// could not match by name. AllowUnrecordedVolumes and SnapshotSettlements are the per-VM decisions
// of a storage import. Start asks Core to boot each recovered VM once it is imported.
type RecoveryPlan struct {
	StorageIDs             []string           `json:"storage_ids,omitempty"`
	VMs                    []RecoveryVMChoice `json:"vms,omitempty"`
	NetworkMap             map[string]string  `json:"network_map,omitempty"`
	AllowUnrecordedVolumes []string           `json:"allow_unrecorded_volumes,omitempty"`
	SnapshotSettlements    map[string]string  `json:"snapshot_settlements,omitempty"`
	Start                  bool               `json:"start,omitempty"`
}

func validRecoveryID(id, message string) error {
	if err := requireNonEmptyBoundedID(id, message); err != nil {
		return err
	}
	if !validClusterOperationID(id) {
		return errors.New(message)
	}
	return nil
}

// ValidDiscovery checks a plan used for discovery: only the repositories it names.
func (p RecoveryPlan) ValidDiscovery() error {
	if len(p.StorageIDs) > 64 || len(p.VMs) != 0 || len(p.NetworkMap) != 0 || len(p.AllowUnrecordedVolumes) != 0 || len(p.SnapshotSettlements) != 0 || p.Start {
		return errors.New("a recovery discovery names only the repositories to read")
	}
	seen := map[string]bool{}
	for _, id := range p.StorageIDs {
		if !storageOpaqueID.MatchString(id) || seen[id] {
			return errors.New("recovery repositories must be distinct repository IDs")
		}
		seen[id] = true
	}
	return nil
}

// Valid checks a plan that selects VMs.
func (p RecoveryPlan) Valid() error {
	if len(p.VMs) == 0 || len(p.VMs) > RecoveryMaxVMs || len(p.NetworkMap) > 256 || len(p.AllowUnrecordedVolumes) > RecoveryMaxVMs || len(p.SnapshotSettlements) > RecoveryMaxVMs {
		return errors.New("a recovery selects between 1 and 1024 VMs")
	}
	if err := (RecoveryPlan{StorageIDs: p.StorageIDs}).ValidDiscovery(); err != nil {
		return err
	}
	selected := map[string]bool{}
	for _, choice := range p.VMs {
		if err := validRecoveryID(choice.VMID, "a recovery names VMs by their ID"); err != nil {
			return err
		}
		if choice.HostID != "" {
			if err := validRecoveryID(choice.HostID, "a recovery names hosts by their ID"); err != nil {
				return err
			}
		}
		if selected[choice.VMID] {
			return errors.New("a recovery lists each VM once")
		}
		selected[choice.VMID] = true
	}
	for from, to := range p.NetworkMap {
		if !storageOpaqueID.MatchString(from) || !storageOpaqueID.MatchString(to) {
			return errors.New("recovery network mappings must name network IDs")
		}
	}
	for _, id := range p.AllowUnrecordedVolumes {
		if !selected[id] {
			return errors.New("a recovery decision names a VM that is not selected")
		}
	}
	for id, outcome := range p.SnapshotSettlements {
		if !selected[id] || outcome != SnapshotSettlePivoted && outcome != SnapshotSettleNotPivoted {
			return errors.New("a recovery snapshot settlement names a selected VM and pivoted or not_pivoted")
		}
	}
	return nil
}

// RecoveryExecuteRequest is the operator's recovery of a plan. HostsPoweredOff is the statement
// that every host in PoweredOffHosts, the names Core's preflight listed, is already powered off.
// Core never powers a host off, and refuses while a host it can reach answers, holds a live lease
// or still has a disk of a selected VM open.
type RecoveryExecuteRequest struct {
	RecoveryPlan
	HostsPoweredOff bool     `json:"hosts_powered_off,omitempty"`
	PoweredOffHosts []string `json:"powered_off_hosts,omitempty"`
}

func (r RecoveryExecuteRequest) Valid() error {
	if err := r.RecoveryPlan.Valid(); err != nil {
		return err
	}
	if len(r.PoweredOffHosts) > 256 || !slices.IsSorted(r.PoweredOffHosts) || len(slices.Compact(slices.Clone(r.PoweredOffHosts))) != len(r.PoweredOffHosts) {
		return errors.New("the confirmed powered-off hosts must be a sorted list of distinct names")
	}
	for _, host := range r.PoweredOffHosts {
		if !ValidClusterHostname(host) {
			return errors.New("a confirmed powered-off host needs a valid name")
		}
	}
	if len(r.PoweredOffHosts) != 0 && !r.HostsPoweredOff {
		return errors.New("hosts_powered_off must be true when powered-off hosts are listed")
	}
	return nil
}

// validRecoveryCommand checks the recovery actions of a cluster command, which both go to the
// cluster master: recover carries the request, recover-cancel names the recovery by RecoveryID.
func (c ClusterCommand) validRecoveryCommand() error {
	if err := requireNonEmptyBoundedID(c.Membership.MasterHostID, "a recovery requires the cluster master"); err != nil {
		return err
	}
	if c.Action == ClusterCommandRecoverCancel {
		if c.Recovery != nil {
			return errors.New("a recovery cancel names only the recovery")
		}
		return validRecoveryID(c.RecoveryID, "a recovery cancel names the recovery")
	}
	if c.Recovery == nil || c.RecoveryID != "" {
		return errors.New("a recovery command carries its recovery request")
	}
	return c.Recovery.Valid()
}

// RecoveryRepository is Core's reading of one repository's recovery record. Record is one of the
// RecoveryRecord* verdicts; Detail is Core's own sentence for any verdict but ok. WrittenAt and
// SourceClusterID are the record's own: when it was last written and by which cluster. HostID and
// HostName are the host the repository is attached to, which reads its record. VMs counts the VMs
// waiting to be recovered and RecordedVMs every VM in the record, those already in this cluster
// included. OwnRecord marks a record this cluster wrote of its own VMs, with none to recover: it is
// not one Core found on the storage.
type RecoveryRepository struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Kind            string     `json:"kind"`
	HostID          string     `json:"host_id,omitempty"`
	HostName        string     `json:"host_name,omitempty"`
	Record          string     `json:"record"`
	Detail          string     `json:"detail,omitempty"`
	WrittenAt       *time.Time `json:"written_at,omitempty"`
	SourceClusterID string     `json:"source_cluster_id,omitempty"`
	VMs             int        `json:"vms"`
	RecordedVMs     int        `json:"recorded_vms"`
	OwnRecord       bool       `json:"own_record,omitempty"`
}

// RecoveryNetwork is a network of the cluster that wrote a record. MappedTo is the network of
// this cluster Core matched it to, "" while the operator has to choose.
type RecoveryNetwork struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Kind     string `json:"kind,omitempty"`
	VLAN     int    `json:"vlan,omitempty"`
	MappedTo string `json:"mapped_to,omitempty"`
}

// RecoveryVM is a VM a recovery record names, as Core sees it now. Status is a RecoveryVM*
// verdict; Blockers are Core's specific causes and NextAction what clears them.
// UnrecordedVolumes and NeedsSnapshotSettlement are decisions only the operator can make.
type RecoveryVM struct {
	VMID                    string            `json:"vm_id"`
	Name                    string            `json:"name"`
	FormerHost              string            `json:"former_host,omitempty"`
	SourceClusterID         string            `json:"source_cluster_id,omitempty"`
	StorageIDs              []string          `json:"storage_ids"`
	Status                  string            `json:"status"`
	Blockers                []string          `json:"blockers,omitempty"`
	NextAction              string            `json:"next_action,omitempty"`
	Networks                []RecoveryNetwork `json:"networks,omitempty"`
	UnrecordedVolumes       []string          `json:"unrecorded_volumes,omitempty"`
	NeedsSnapshotSettlement bool              `json:"needs_snapshot_settlement,omitempty"`
	// OwnerHostID is set for a VM that belongs to a member of this cluster which does not answer:
	// recovery relocates it, with the owner confirmed powered off, rather than importing it.
	OwnerHostID string `json:"owner_host_id,omitempty"`
	// FormerHostSameMachine is Core's proof that FormerHost was an earlier installation on a
	// machine now in this cluster, so nothing has to be confirmed about it.
	FormerHostSameMachine bool `json:"former_host_same_machine,omitempty"`
}

// RecoveryDiscovery answers recovery-discover. It is read for one request and stored by no one.
type RecoveryDiscovery struct {
	Repositories []RecoveryRepository `json:"repositories"`
	VMs          []RecoveryVM         `json:"vms"`
	CheckedAt    time.Time            `json:"checked_at"`
}

// Valid bounds what a host may report.
func (d RecoveryDiscovery) Valid() error {
	if len(d.Repositories) > 64 || len(d.VMs) > RecoveryMaxVMs || d.CheckedAt.IsZero() {
		return errors.New("recovery discovery is invalid")
	}
	return nil
}

// RecoveryCheck is one thing Core verified for a VM; Status is passed, failed or warning.
type RecoveryCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// RecoveryChoice names a host or a network of this cluster the operator may choose.
type RecoveryChoice struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// RecoveryNetworkChoice is a network a recovered VM uses: the recorded one, the network Core
// mapped it to and the networks of this cluster the operator may choose instead.
type RecoveryNetworkChoice struct {
	ID       string           `json:"id"`
	Name     string           `json:"name"`
	MappedTo string           `json:"mapped_to,omitempty"`
	Choices  []RecoveryChoice `json:"choices,omitempty"`
}

// RecoveryPreflightVM is Core's plan for one selected VM: the host it will take, the hosts the
// operator may choose instead, its network mapping and what Core checked. Ready is true only when
// every check passed and no blocker remains.
type RecoveryPreflightVM struct {
	VMID        string                  `json:"vm_id"`
	Name        string                  `json:"name"`
	HostID      string                  `json:"host_id,omitempty"`
	HostName    string                  `json:"host_name,omitempty"`
	HostChoices []RecoveryChoice        `json:"host_choices,omitempty"`
	Networks    []RecoveryNetworkChoice `json:"networks,omitempty"`
	Checks      []RecoveryCheck         `json:"checks"`
	Blockers    []string                `json:"blockers,omitempty"`
	Ready       bool                    `json:"ready"`
}

// RecoveryPreflight answers recovery-preflight. PoweredOffHosts are the former hosts of the
// selected VMs the operator must confirm are powered off, by the names their records carry;
// SameNameHosts are those of them whose name a host of this cluster also has, so the operator
// confirms another installation of that name, not the host in this cluster.
// ConfirmationRequired is true when any selected VM still has to be imported and Core has no proof
// that its former host is gone. Ready is true when
// every selected VM is ready.
type RecoveryPreflight struct {
	VMs                  []RecoveryPreflightVM `json:"vms"`
	PoweredOffHosts      []string              `json:"powered_off_hosts"`
	SameNameHosts        []string              `json:"same_name_hosts,omitempty"`
	ConfirmationRequired bool                  `json:"confirmation_required"`
	Ready                bool                  `json:"ready"`
	CheckedAt            time.Time             `json:"checked_at"`
}

// Valid bounds what a host may report.
func (p RecoveryPreflight) Valid() error {
	if len(p.VMs) > RecoveryMaxVMs || len(p.PoweredOffHosts) > 256 || p.CheckedAt.IsZero() {
		return errors.New("recovery preflight is invalid")
	}
	return nil
}

// RecoveryJobVM is one VM of a recovery job: where it goes, its stage and, for a VM that failed
// or was left stopped against the request, Core's reason.
type RecoveryJobVM struct {
	VMID     string `json:"vm_id"`
	Name     string `json:"name"`
	HostID   string `json:"host_id,omitempty"`
	Stage    string `json:"stage"`
	Error    string `json:"error,omitempty"`
	Attempts int    `json:"attempts,omitempty"`
	// OwnerHostID is the unreachable member of this cluster that owned the VM, for a VM Core
	// relocates with the move engine instead of importing it from a record.
	OwnerHostID string `json:"owner_host_id,omitempty"`
}

// RecoveryJob is the cluster master's durable record of one recovery (cluster/recovery.json),
// reported in inventory. A Controller
// replaced mid-recovery shows the same job. ID is the operator's request ID, so a repeated
// request is the same job. CancelRequested is set once the operator cancelled it: no further VM of it
// is begun, and it runs on only until those already begun have ended. Cancellable is Core's answer,
// at the time of the report, to whether cancelling it would end a VM.
type RecoveryJob struct {
	ID               string          `json:"id"`
	ClusterID        string          `json:"cluster_id"`
	State            string          `json:"state"`
	Plan             RecoveryPlan    `json:"plan"`
	PoweredOffHosts  []string        `json:"powered_off_hosts,omitempty"`
	SourceClusterIDs []string        `json:"source_cluster_ids,omitempty"`
	VMs              []RecoveryJobVM `json:"vms"`
	CancelRequested  bool            `json:"cancel_requested,omitempty"`
	Cancellable      bool            `json:"cancellable,omitempty"`
	Error            string          `json:"error,omitempty"`
	CreatedAt        time.Time       `json:"created_at"`
	UpdatedAt        time.Time       `json:"updated_at"`
}

// Valid bounds a job read from disk or reported by a host.
func (j RecoveryJob) Valid() error {
	if validRecoveryID(j.ID, "invalid recovery job") != nil || j.ClusterID == "" || len(j.ClusterID) > 128 || len(j.VMs) == 0 || len(j.VMs) > RecoveryMaxVMs || len(j.Error) > 4096 {
		return errors.New("recovery job is invalid")
	}
	switch j.State {
	case RecoveryJobRunning, RecoveryJobFinished, RecoveryJobCancelled:
	default:
		return errors.New("recovery job has an unknown state")
	}
	for _, vm := range j.VMs {
		switch vm.Stage {
		case RecoveryStagePending, RecoveryStageOwnershipRecorded, RecoveryStageImported, RecoveryStageStarting, RecoveryStageStarted, RecoveryStageLeftStopped, RecoveryStageFailed, RecoveryStageCancelled:
		default:
			return errors.New("recovery job VM has an unknown stage")
		}
		if vm.VMID == "" || len(vm.VMID) > 128 || len(vm.Error) > 4096 {
			return errors.New("recovery job VM is invalid")
		}
	}
	return nil
}

// validRecovery checks the recovery actions of a cluster request, which go to the cluster master.
func (r ClusterRequest) validRecovery() error {
	if r.Recovery == nil || r.MemberHostID != "" || r.MasterURL != "" || r.StorageFiles != nil {
		return errors.New("a recovery request carries only its recovery body")
	}
	switch r.Action {
	case ClusterRequestRecoveryDiscover:
		return r.Recovery.ValidDiscovery()
	case ClusterRequestRecoveryPreflight:
		return r.Recovery.Valid()
	}
	return errors.New("unexpected recovery request")
}
