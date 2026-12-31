// SPDX-License-Identifier: AGPL-3.0-only
package agent

// The source master's part of a cross-site move: the read-only preflight, and the durable job that
// seals the VM, stops it, has its host send the disks to the destination, hands ownership over at
// the destination's durable commit and keeps the non-runnable source copy until the operator removes
// it. The job is resumable from its file and the replicated fence, with no Controller connection.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const (
	// crossSiteStopWait is how long a guest may take to shut down before the move needs the operator.
	crossSiteStopWait = 10 * time.Minute
	// crossSiteContactWait is how long the destination may stay unreachable before the move needs
	// the operator's attention. Core keeps trying either way.
	crossSiteContactWait = 15 * time.Minute
	crossSiteSendRetries = 5
)

// A copy asks the destination for its members every crossSiteMembersEvery, so a long copy still
// knows where to find a new destination master. When each transfer last asked is kept in memory
// only: after a restart the copy asks at once.
var (
	crossSiteMembersEvery = 10 * time.Minute
	crossSiteMembersAsked sync.Map
)

// ExecuteClusterCrossSiteRequest answers one of the three brokered cross-site requests. The source
// preflight and the destination preflight store nothing; accept makes the durable reservation.
func ExecuteClusterCrossSiteRequest(ctx context.Context, s *Store, request protocol.ClusterRequest) protocol.ClusterResult {
	result := protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "failed", ObservedAt: time.Now().UTC()}
	if request.Valid() != nil || request.ClusterID != s.State.ClusterID || request.HostID != s.State.HostID {
		result.Error = "cross-site request is not addressed to this cluster master"
		return result
	}
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		result.Error = errCrossSiteNotMaster.Error()
		return result
	}
	switch request.Action {
	case protocol.CrossSiteActionSourcePreflight:
		answer, answerErr := crossSiteSourceAnswer(ctx, s, membership, request.CrossSite.VMID)
		if answerErr != nil {
			result.Error = placementError(answerErr)
			return result
		}
		result.Status, result.CrossSite = "succeeded", &protocol.CrossSiteAnswer{Source: &answer}
	case protocol.CrossSiteActionDestinationPreflight:
		planned := crossSiteDestinationPlan(ctx, s, membership, *request.CrossSite)
		result.Status, result.CrossSite = "succeeded", &protocol.CrossSiteAnswer{Destination: &planned.plan}
	case protocol.CrossSiteActionAccept:
		return crossSiteAccept(ctx, s, request)
	}
	return result
}

// crossSiteSourceAnswer is the read-only summary of a VM and everything that blocks moving it. An
// error is for a request Core cannot answer at all; a VM that cannot move is a blocker.
func crossSiteSourceAnswer(ctx context.Context, s *Store, membership protocol.ClusterMembership, vmID string) (protocol.CrossSiteSourceAnswer, error) {
	record, err := loadClusterVMMigration(s, vmID)
	if err != nil {
		return protocol.CrossSiteSourceAnswer{}, errors.New("this cluster's VM records cannot be read")
	}
	if record.VMID == "" {
		return protocol.CrossSiteSourceAnswer{}, errors.New("VM " + vmID + " is not a VM of this cluster")
	}
	spec := record.Spec
	answer := protocol.CrossSiteSourceAnswer{ClusterID: membership.ClusterID, HostID: record.HostID, VM: spec, CoreVersion: clusterVMCoreVersion,
		Disks: []protocol.CrossSiteSourceDisk{}, NICs: []protocol.CrossSiteSourceNIC{}, Files: []protocol.CrossSiteFile{}}
	block := func(format string, args ...any) {
		answer.Blockers = append(answer.Blockers, fmt.Sprintf(format, args...))
	}
	if sha, shaErr := crossSiteSpecSHA256(spec); shaErr == nil {
		answer.SpecSHA256 = sha
	}
	if member, ok := clusterMemberByID(membership, record.HostID); ok {
		answer.Hostname = member.Hostname
	}
	if refusal := crossSiteSourceRefusal(s, membership, record); refusal != nil {
		block("%s", placementError(refusal))
	}
	extras, blocker := crossSiteSnapshotFiles(s, record)
	if blocker != "" {
		block("%s", blocker)
	}
	policies := crossSiteVMPolicies(s, vmID)
	answer.BackupPolicies = policies
	for _, id := range []string{spec.MediaID, spec.DriversMediaID} {
		if id != "" {
			answer.Media = append(answer.Media, id)
		}
	}
	answer.SnapshotCount = len(record.Snapshots)
	reply, hostErr := crossSiteHostCall(ctx, s, membership, record.HostID, crossSiteStep{Step: "prepare", OperationID: crossSiteProbeOperation(vmID), VMID: vmID, Spec: &spec, Extras: extras})
	switch {
	case errors.Is(hostErr, errCrossSiteHostUnreachable):
		block("Host %s, which runs the VM, did not answer.", record.HostID)
	case hostErr != nil:
		block("%s", placementError(hostErr))
	default:
		answer.Running = reply.State == "running"
		crossSiteFillSourceAnswer(&answer, spec, reply)
	}
	if cpu, cpuErr := clusterVMMigrationSourceCPU(ctx, s, membership, record.HostID, spec); cpuErr == nil {
		answer.CPUXML = cpu
	}
	if len(spec.Disks) == 0 {
		block("The VM has no disks to copy.")
	} else if len(answer.Blockers) == 0 && len(answer.Files) == 0 {
		block("The VM has no disk files to copy.")
	}
	return answer, nil
}

// crossSiteRecordRefusal is every reason the master's own record of the VM refuses the move now.
func crossSiteRecordRefusal(membership protocol.ClusterMembership, record clusterVMRecord) error {
	if len(record.Spec.Devices) != 0 || len(record.Spec.USBDevices) != 0 {
		return errors.New(protocol.VMHostBoundRefusal)
	}
	member, ok := clusterMemberByID(membership, record.HostID)
	switch {
	case !ok || member.Status != "ready":
		return errors.New("the host that runs the VM is not a ready member of this cluster")
	case record.State != "running" && record.State != "stopped":
		return errors.New("the VM is " + record.State + "; wait until it is running or stopped")
	case record.PendingUpdate != nil || record.PendingRecovery != nil || record.PendingSnapshot != nil || record.PendingStartOperationID != "":
		return errors.New("an operation on the VM is still pending; wait for it to finish")
	case record.LayoutBlocked != "":
		return errors.New(record.LayoutBlocked)
	case record.PendingCrossSite != nil || record.PendingMigration != nil:
		return clusterVMMigrationBusy(record)
	}
	return nil
}

// crossSiteSourceRefusal adds the reasons beyond the record: a kept source copy from an earlier
// move, or a backup or restore of the VM that is pending. It takes the backup lock, so it never
// runs under the VM or cluster locks.
func crossSiteSourceRefusal(s *Store, membership protocol.ClusterMembership, record clusterVMRecord) error {
	if err := crossSiteRecordRefusal(membership, record); err != nil {
		return err
	}
	if crossSiteSourceCopyKept(s, record.VMID) {
		return errors.New("this cluster still holds the source copy from an earlier move of VM " + record.Spec.Name + "; remove that source copy before moving the VM again")
	}
	if busy, err := clusterVMBackupBusy(s, record.VMID, ""); err != nil || busy {
		if err != nil {
			return err
		}
		return errors.New("a backup or restore of the VM is pending; wait for it to finish")
	}
	return nil
}

// crossSiteFillSourceAnswer turns the owner host's observation into the answer's disks, interfaces
// and files, and refuses what a move cannot carry.
func crossSiteFillSourceAnswer(answer *protocol.CrossSiteSourceAnswer, spec protocol.VMCreateSpec, reply crossSiteReply) {
	block := func(format string, args ...any) {
		answer.Blockers = append(answer.Blockers, fmt.Sprintf(format, args...))
	}
	storage := map[string]protocol.StorageRegistration{}
	for _, registration := range reply.SourceStorage {
		storage[registration.ID] = registration
	}
	networks := map[string]protocol.NetworkRegistration{}
	for _, network := range reply.Networks {
		networks[network.ID] = network
	}
	for _, file := range reply.Files {
		answer.Files = append(answer.Files, file.protocolFile())
		answer.TotalBytes += file.Size
	}
	for i, disk := range spec.Disks {
		row := protocol.CrossSiteSourceDisk{Name: disk.Name, SizeGiB: disk.SizeGiB, StorageID: disk.StorageID}
		if registration, ok := storage[disk.StorageID]; ok {
			row.StorageName, row.StorageKind = registration.Name, registration.Kind
		}
		for _, file := range reply.Files {
			if file.Kind == "disk" && file.Disk == i {
				row.Bytes += file.Size
			}
		}
		if row.Bytes == 0 {
			block("Disk %s has no file to copy.", disk.Name)
		}
		// The files and directories the snapshot points keep beside a disk follow it.
		for _, file := range reply.Files {
			if strings.HasPrefix(file.Kind, "snapshot-") && file.Disk == i {
				row.Bytes += file.Size
			}
		}
		answer.Disks = append(answer.Disks, row)
	}
	for i, nic := range spec.NICs {
		row := protocol.CrossSiteSourceNIC{NetworkID: nic.NetworkID, MAC: strings.ToLower(protocol.NICMAC(spec.ID, i, nic)), Model: nic.Model}
		if network, ok := networks[nic.NetworkID]; ok {
			row.NetworkName, row.VLAN = network.Name, network.VLAN
		}
		answer.NICs = append(answer.NICs, row)
	}
}

// crossSiteVMPolicies are the backup policies vmID is in.
func crossSiteVMPolicies(s *Store, vmID string) []protocol.CrossSiteBackupPolicy {
	policies, err := ListClusterBackupPolicies(s)
	if err != nil {
		return nil
	}
	var out []protocol.CrossSiteBackupPolicy
	for _, policy := range policies {
		if slices.Contains(policy.VMIDs, vmID) {
			out = append(out, protocol.CrossSiteBackupPolicy{ID: policy.ID, Name: policy.Name, OnlyVM: len(policy.VMIDs) == 1})
		}
	}
	return out
}

// ExecuteClusterCrossSite runs a cross-site command on the source master as far as it goes now:
// migrate-site starts or resumes the durable job, migrate-site-cancel asks it to cancel before the
// destination commits, and migrate-site-cleanup removes the source copy kept after the move.
// succeeded is a finished action, failed a refusal or a move undone with the VM intact on its source,
// running a move Core is still taking forward by itself, and needs_attention one that waits for the
// operator. The command only records or changes the job; the tick takes every unfinished job
// forward, so no command holds the worker while a guest shuts down or a disk is copied.
func ExecuteClusterCrossSite(ctx context.Context, s *Store, cmd protocol.Command) protocol.Result {
	v := cmd.Cluster
	if v == nil || v.Valid() != nil || !validClusterVMUpdateOperation(cmd.OperationID) || v.CrossSite == nil {
		return crossSiteResult(cmd.OperationID, "failed", "cluster cross-site command carries no valid request")
	}
	want := map[string]string{protocol.CrossSiteActionMigrate: protocol.CrossSiteKindMigrate, protocol.CrossSiteActionCancel: protocol.CrossSiteKindCancel, protocol.CrossSiteActionCleanup: protocol.CrossSiteKindCleanup}
	if cmd.Kind != want[v.Action] {
		return crossSiteResult(cmd.OperationID, "failed", "cluster cross-site command does not match its action")
	}
	if v.Membership.MasterHostID != s.State.HostID {
		return crossSiteResult(cmd.OperationID, "failed", errCrossSiteNotMaster.Error())
	}
	vmID := v.CrossSite.VMID
	switch v.Action {
	case protocol.CrossSiteActionMigrate:
		job, err := loadCrossSiteOutgoing(s, vmID)
		switch {
		case err != nil:
			return crossSiteResult(cmd.OperationID, "failed", "this master's cross-site records cannot be read")
		case job != nil && job.OperationID == cmd.OperationID:
			return crossSiteJobResult(job)
		case job != nil && !job.Done:
			return crossSiteResult(cmd.OperationID, "failed", "VM "+vmID+" is already being moved to another cluster (operation "+job.OperationID+")")
		case job != nil && job.Outcome == "succeeded" && job.SourceCopy == "kept":
			return crossSiteResult(cmd.OperationID, "failed", "this cluster still holds the source copy from an earlier move of VM "+job.Name+" (operation "+job.OperationID+"); remove that source copy before moving the VM again")
		}
		if refusal := beginClusterCrossSite(ctx, s, cmd.OperationID, *v.CrossSite.Accept, vmID); refusal != nil {
			return crossSiteResult(cmd.OperationID, "failed", refusal.Error())
		}
		job, err = loadCrossSiteOutgoing(s, vmID)
		if err != nil || job == nil {
			return crossSiteResult(cmd.OperationID, "needs_attention", "this master's cross-site record of VM "+vmID+" cannot be read")
		}
		return crossSiteJobResult(job)
	case protocol.CrossSiteActionCancel:
		return cancelClusterCrossSite(ctx, s, cmd.OperationID, vmID, v.CrossSite.OperationID)
	}
	return cleanupClusterCrossSite(ctx, s, cmd.OperationID, vmID, v.CrossSite.OperationID)
}

// beginClusterCrossSite checks everything that can be checked without touching the VM, probes the
// destination's control and data endpoints, and only then records the job and seals the VM.
func beginClusterCrossSite(ctx context.Context, s *Store, operationID string, accept protocol.CrossSiteAccept, vmID string) (err error) {
	// A move that never started keeps no fallback cursor of its transfer.
	defer func() {
		if err != nil {
			crossSiteForgetTransfer(accept.TransferID)
		}
	}()
	membership, err := crossSiteMaster(s)
	if err != nil {
		return err
	}
	if accept.DestinationClusterID == membership.ClusterID {
		return errors.New("the destination is this cluster; use a move within the cluster")
	}
	if !accept.ExpiresAt.After(time.Now()) {
		return errors.New("the destination's reservation expired; start the move again")
	}
	answer, err := crossSiteSourceAnswer(ctx, s, membership, vmID)
	if err != nil {
		return err
	}
	switch {
	case len(answer.Blockers) != 0:
		return errors.New(answer.Blockers[0])
	case answer.SpecSHA256 != accept.SpecSHA256 || len(answer.Files) != len(accept.Files):
		return errors.New("VM " + answer.VM.Name + " changed after the preview; start the move again")
	}
	var status crossSiteControlStatus
	code, message, err := crossSiteControl(ctx, &accept, "status", nil, &status)
	switch {
	case err != nil:
		return errors.New("the destination cluster's master at " + accept.Control.Origin + " cannot be reached from this master (" + placementError(err) + "); the VM was not touched")
	case code != http.StatusOK:
		return errors.New("the destination cluster refused the transfer: " + message + "; the VM was not touched")
	case status.Version != protocol.CrossSiteTransferVersion:
		return fmt.Errorf("the destination cluster speaks cross-site transfer protocol %d, this one %d; update Nex Core on the older side; the VM was not touched", status.Version, protocol.CrossSiteTransferVersion)
	case status.Stage != crossSiteReserved:
		return errors.New("the destination's reservation is " + status.Stage + "; start the move again")
	}
	if err = crossSiteProbeReceiver(ctx, accept); err != nil {
		return errors.New("the destination host at " + accept.Receiver.Origin + " cannot be reached from this master's host (" + placementError(err) + "); the VM was not touched")
	}
	job := &crossSiteOutgoing{VMID: vmID, Name: answer.VM.Name, OperationID: operationID, Accept: accept, OwnerHostID: answer.HostID,
		Stage: protocol.CrossSiteStageStopping, WasRunning: answer.Running, Policies: nil, StartedAt: time.Now().UTC()}
	for _, policy := range answer.BackupPolicies {
		job.Policies = append(job.Policies, policy.Name)
	}
	// The tick never steps the job before the VM is sealed, nor settles it as unsealed meanwhile.
	release, claimed := crossSiteClaim(vmID)
	if !claimed {
		return errors.New("the move of VM " + vmID + " is in progress; try again")
	}
	defer release()
	if err = crossSiteCreateOutgoing(s, job); errors.Is(err, errCrossSiteReplicaFull) {
		return errors.New("this cluster's authority replica has no room for another outgoing move; wait until moves from this cluster finish; the VM was not touched")
	} else if errors.Is(err, errCrossSiteSourceCopyKept) {
		return err
	}
	if err != nil {
		return errors.New("the move could not be recorded durably")
	}
	seal := &clusterVMPendingCrossSite{OperationID: operationID, TransferID: accept.TransferID, DestinationClusterID: accept.DestinationClusterID, DestinationHostID: accept.DestinationHostID, Stage: protocol.CrossSiteStageStopping}
	err = changeCrossSiteRecord(s, vmID, func(record clusterVMRecord, exists bool) (*clusterVMRecord, error) {
		if !exists || len(record.Spec.Disks) == 0 || crossSiteRecordRefusal(membership, record) != nil {
			return nil, errors.New("VM " + vmID + " changed before it could be sealed; start the move again")
		}
		record.PendingCrossSite = seal
		return &record, nil
	})
	if errors.Is(err, errClusterVMReplicaFull) {
		err = errors.New("this cluster's authority replica has no room for another outgoing move; wait until moves from this cluster finish; the VM was not touched")
	}
	if err != nil {
		_ = removeCrossSiteOutgoing(s, vmID)
		return err
	}
	return nil
}

var errCrossSiteSourceCopyKept = errors.New("an earlier move's source copy is still kept")

// crossSiteCreateOutgoing saves job, the VM's new move, sized like every growing write (crossSiteSave).
// An earlier move whose source copy is still kept refuses the new move so its cleanup record is never
// overwritten; otherwise the receipt of an earlier ended move is kept apart first.
func crossSiteCreateOutgoing(s *Store, job *crossSiteOutgoing) error {
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	clusterCrossSiteMu.Lock()
	earlier, err := loadCrossSiteOutgoingLocked(s, job.VMID)
	var ended []crossSiteReceipt
	if err == nil && earlier != nil {
		switch {
		case !earlier.Done:
			err = errors.New("VM " + job.VMID + " is already being moved to another cluster (operation " + earlier.OperationID + ")")
		case earlier.Outcome == "succeeded" && earlier.SourceCopy == "kept":
			err = fmt.Errorf("this cluster still holds the source copy from an earlier move of VM %s (operation %s); remove that source copy before moving the VM again: %w", earlier.Name, earlier.OperationID, errCrossSiteSourceCopyKept)
		default:
			if ended, err = loadCrossSiteEndedLocked(s); err == nil {
				err = saveCrossSiteEndedLocked(s, append(ended, crossSiteReceiptOf(earlier)))
			}
		}
	}
	clusterCrossSiteMu.Unlock()
	if err != nil {
		return err
	}
	return crossSiteSave(context.Background(), s, func() (*crossSiteOutgoing, *crossSiteIncomingState, error) { return job, nil, nil })
}

// crossSiteProbeReceiver proves the receiving host answers over its pinned certificate and
// accepts this transfer's data token before the VM is touched.
func crossSiteProbeReceiver(ctx context.Context, accept protocol.CrossSiteAccept) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, accept.Receiver.Origin+"/api/v1/disk-transfer/"+accept.TransferID+"/0", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+accept.Receiver.Token)
	client := crossSiteClient(accept.Receiver.PinSHA256, time.Minute)
	defer client.CloseIdleConnections()
	response, err := client.Do(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("it answered HTTP %d", response.StatusCode)
	}
	return nil
}

func removeCrossSiteOutgoing(s *Store, vmID string) error {
	path, err := crossSiteOutgoingFile(s, vmID)
	if err != nil {
		return err
	}
	clusterCrossSiteMu.Lock()
	defer clusterCrossSiteMu.Unlock()
	if err = os.Remove(path); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// crossSiteDriving are the VMs whose job a drive in this process is taking forward, so the command
// and the tick never run one job twice at once.
var (
	crossSiteDrivingMu sync.Mutex
	crossSiteDriving   = map[string]bool{}
)

// crossSiteClaim claims vmID's job for this caller until release; claimed is false while another holds it.
func crossSiteClaim(vmID string) (release func(), claimed bool) {
	crossSiteDrivingMu.Lock()
	defer crossSiteDrivingMu.Unlock()
	if crossSiteDriving[vmID] {
		return nil, false
	}
	crossSiteDriving[vmID] = true
	return func() {
		crossSiteDrivingMu.Lock()
		delete(crossSiteDriving, vmID)
		crossSiteDrivingMu.Unlock()
	}, true
}

// driveClusterCrossSite takes the VM's job as far as it goes without waiting long: it never blocks
// on a guest that is shutting down or on a copy, but reports that it is running them.
func driveClusterCrossSite(ctx context.Context, s *Store, vmID, operationID string) protocol.Result {
	release, claimed := crossSiteClaim(vmID)
	if !claimed {
		return crossSiteResult(operationID, "running", "the move of VM "+vmID+" is in progress; Core reports its outcome when it settles")
	}
	defer release()
	for range 16 {
		job, err := loadCrossSiteOutgoing(s, vmID)
		if err != nil || job == nil {
			return crossSiteResult(operationID, "needs_attention", "this master's cross-site record of VM "+vmID+" cannot be read")
		}
		if job.OperationID != operationID {
			return crossSiteResult(operationID, "failed", "VM "+vmID+" is being moved by another operation ("+job.OperationID+")")
		}
		next, result := stepClusterCrossSite(ctx, s, job)
		if !next {
			return result
		}
	}
	return crossSiteResult(operationID, "running", "the move of VM "+vmID+" is in progress; Core reports its outcome when it settles")
}

// crossSiteJobResult is the result a job's state answers: its outcome once ended, otherwise the
// attention or the step it is on.
func crossSiteJobResult(job *crossSiteOutgoing) protocol.Result {
	switch {
	case job.Done && job.Outcome == "succeeded":
		return crossSiteResult(job.OperationID, "succeeded", "")
	case job.Done:
		return crossSiteResult(job.OperationID, "failed", job.Error)
	case job.NeedsAttention:
		return crossSiteResult(job.OperationID, "needs_attention", job.Error)
	}
	text := crossSiteStageText(job)
	if job.Error != "" {
		text += ": " + job.Error
	}
	return crossSiteResult(job.OperationID, "running", text)
}

// stepClusterCrossSite performs the next step of job. next says the job advanced and the caller
// should look at it again; otherwise result is its answer for now.
func stepClusterCrossSite(ctx context.Context, s *Store, job *crossSiteOutgoing) (next bool, result protocol.Result) {
	if job.Done {
		return false, crossSiteJobResult(job)
	}
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return false, crossSiteAttention(s, job, errCrossSiteNotMaster.Error())
	}
	owner := job.OwnerHostID
	vmID, op := job.VMID, job.OperationID
	spec := crossSiteJobSpec(s, job)
	step := func(name string) crossSiteStep {
		return crossSiteStep{Step: name, OperationID: op, TransferID: job.Accept.TransferID, VMID: vmID, Spec: &spec}
	}
	updateErr := func(change func(*crossSiteOutgoing)) error {
		updated, err := updateCrossSiteOutgoing(s, vmID, change)
		if err == nil {
			*job = *updated
		}
		return err
	}
	update := func(change func(*crossSiteOutgoing)) bool { return updateErr(change) == nil }
	waiting := func(err error) (bool, protocol.Result) {
		if errors.Is(err, errCrossSiteHostUnreachable) {
			return false, crossSiteResult(op, "running", crossSiteStageText(job)+": host "+owner+" did not answer; Core keeps trying")
		}
		return false, crossSiteAttention(s, job, placementError(err))
	}
	// The sender is asked to abort once a pass, for this move in this term. A cancel asks only
	// after the destination's decision, so a delayed send that registered while the destination was
	// asked is stopped too. Otherwise a copy the destination lost track of is stopped first, on
	// every step, until the owner host acknowledges.
	abort := func() error {
		_, err := crossSiteHostCall(ctx, s, membership, owner, step("abort"))
		return err
	}
	if job.Cancel && job.Stage != protocol.CrossSiteStageCommitted {
		return stepCancelClusterCrossSite(ctx, s, membership.Generation, job, abort)
	}
	if job.AbortSend && abort() == nil {
		_ = crossSiteUpdateSameMove(s, job, membership.Generation, func(j *crossSiteOutgoing) { j.AbortSend = false })
	}
	if job.Refused {
		// The destination's definite refusal waits for the operator; only a cancel goes on.
		return false, crossSiteJobResult(job)
	}
	switch job.Stage {
	case protocol.CrossSiteStageStopping:
		if job.Layout == nil {
			// The guest is touched only once the VM is sealed for this move. A job whose admission
			// never sealed it is settled as refused, as its admission would have been.
			record, err := loadClusterVMMigration(s, vmID)
			if err != nil {
				return waiting(err)
			}
			if record.PendingCrossSite == nil || record.PendingCrossSite.OperationID != op {
				if !update(func(j *crossSiteOutgoing) {
					j.Done, j.Outcome, j.NeedsAttention = true, "failed", false
					j.Error = "The move did not start and VM " + j.Name + " was not changed. Start the move again."
				}) {
					return false, crossSiteResult(op, "running", crossSiteStageText(job)+": the unadmitted move could not be settled; Core tries again")
				}
				return false, crossSiteJobResult(job)
			}
			reply, err := crossSiteHostCall(ctx, s, membership, owner, step("stop"))
			if err != nil {
				return waiting(err)
			}
			if reply.State == "running" {
				if job.StoppingSince.IsZero() {
					update(func(j *crossSiteOutgoing) { j.StoppingSince = time.Now().UTC() })
				}
				// A start time with no room to be saved never counts as a guest that did not stop.
				if !job.StoppingSince.IsZero() && time.Since(job.StoppingSince) > crossSiteStopWait {
					return false, crossSiteAttention(s, job, "VM "+job.Name+" did not shut down in "+crossSiteStopWait.String()+". Shut it down from inside the guest or stop it from its power menu; Core continues once it is off. Cancel the move to keep it running.")
				}
				return false, crossSiteJobResult(job)
			}
			exported := step("export")
			exported.HistoryNativeSHA256 = clusterVMHistoryNative(record)
			var extrasErr error
			if exported.Extras, extrasErr = crossSiteStepExtras(s, vmID); extrasErr != nil {
				return false, crossSiteAttention(s, job, placementError(extrasErr))
			}
			exportReply, err := crossSiteHostCall(ctx, s, membership, owner, exported)
			if err != nil {
				return waiting(err)
			}
			if exportReply.Layout == nil || len(exportReply.Files) != len(job.Accept.Files) {
				return false, crossSiteAttention(s, job, "the stopped VM's files differ from the ones the destination accepted; cancel the move and start it again")
			}
			var total int64
			for i := range exportReply.Files {
				if i < len(job.Accept.Files) {
					exportReply.Files[i].Target, exportReply.Files[i].BackingTarget = job.Accept.Files[i].Target, job.Accept.Files[i].BackingTarget
				}
				total += exportReply.Files[i].Size
			}
			if err = updateErr(func(j *crossSiteOutgoing) {
				j.Layout, j.Files, j.Artifacts, j.Total, j.Bytes, j.NeedsAttention, j.Error = exportReply.Layout, exportReply.Files, exportReply.Artifacts, total, 0, false, ""
				j.CopyChains = nil
				for _, chain := range exportReply.Layout.DiskChains {
					j.CopyChains = append(j.CopyChains, slices.Clone(chain))
				}
				j.CopyExtras = append(vmhost.MigrationStorageFirmware(spec, *exportReply.Layout), crossSiteExtraPaths(exported.Extras)...)
			}); err != nil {
				return false, crossSiteAttention(s, job, "the stopped VM's files could not be recorded ("+placementError(err)+"); cancel the move, which keeps the VM here")
			}
			return true, result
		}
		// The guest is off: reserve the final sizes at the destination, then copy.
		files := make([]protocol.CrossSiteFile, len(job.Files))
		for i, file := range job.Files {
			files[i] = file.protocolFile()
		}
		var reply crossSiteFilesReply
		code, message, err := crossSiteAsk(ctx, s, job, "files", crossSiteFilesRequest{Files: files}, &reply)
		if refusal := crossSiteControlOutcome(s, job, membership.Generation, code, message, err); refusal != nil {
			return false, *refusal
		}
		if len(reply.Files) != len(job.Files) {
			return false, crossSiteAttention(s, job, "the destination reserved a different set of files than the VM has")
		}
		if err = updateErr(func(j *crossSiteOutgoing) {
			j.Accept.Receiver = reply.Receiver
			j.Accept.Files = reply.Files
			for i := range j.Files {
				j.Files[i].Target, j.Files[i].BackingTarget = reply.Files[i].Target, reply.Files[i].BackingTarget
			}
			j.Stage = protocol.CrossSiteStageCopying
		}); err != nil {
			return false, crossSiteAttention(s, job, "the destination's files could not be recorded ("+placementError(err)+"); cancel the move, which keeps the VM here")
		}
		return true, result
	case protocol.CrossSiteStageCopying:
		// Refresh destination members (and the receiver's pinned leaf certificate) periodically or
		// after a pin mismatch. A transfer the destination lost track of (410) stops the copy and
		// keeps the VM sealed until the operator cancels. The refusal and sender abort are saved
		// with the copy's fields dropped so the write never grows; the words follow best-effort.
		refreshCopyStatus := func() (stopped bool, next bool, res protocol.Result) {
			crossSiteMembersAsked.Store(job.Accept.TransferID, time.Now())
			var status crossSiteControlStatus
			if code, message, err := crossSiteAsk(ctx, s, job, "status", nil, &status); err == nil && code == http.StatusGone {
				message = "the destination cluster refused: " + message
				if crossSiteUpdateSameMove(s, job, membership.Generation, func(j *crossSiteOutgoing) {
					j.Refused, j.AbortSend, j.NeedsAttention = true, true, true
					crossSiteDropCopy(j)
				}) != nil {
					crossSiteMembersAsked.Delete(job.Accept.TransferID)
					return true, false, crossSiteJobResult(job)
				}
				_ = crossSiteUpdateSameMove(s, job, membership.Generation, func(j *crossSiteOutgoing) { j.Error = resultError(message) })
				return true, true, crossSiteResult(op, "needs_attention", message)
			}
			return false, false, protocol.Result{}
		}
		if last, ok := crossSiteMembersAsked.Load(job.Accept.TransferID); !ok || time.Since(last.(time.Time)) >= crossSiteMembersEvery {
			if stopped, next, res := refreshCopyStatus(); stopped {
				return next, res
			}
		}
		sentReceiver := job.Accept.Receiver
		send := step("send")
		send.Endpoint, send.Files = &job.Accept.Receiver, job.Files
		reply, err := crossSiteHostCall(ctx, s, membership, owner, send)
		if err != nil {
			return waiting(err)
		}
		progress := reply.Progress
		if progress == nil {
			return false, crossSiteAttention(s, job, "host "+owner+" reported no progress")
		}
		update(func(j *crossSiteOutgoing) { crossSiteRecordProgress(j, *progress) })
		switch progress.State {
		case "done":
			if err = updateErr(func(j *crossSiteOutgoing) { j.Stage = protocol.CrossSiteStageCommitting }); err != nil {
				return false, crossSiteAttention(s, job, "the finished copy could not be recorded ("+placementError(err)+"); cancel the move, which keeps the VM here")
			}
			return true, result
		case "failed":
			// A receiver leaf rotation causes errDiskTransferPin (permanent on the data plane); ask
			// the destination master for fresh members and retry once the receiver pin or origin updates.
			if strings.Contains(progress.Error, errDiskTransferPin.Error()) && job.SendAttempts < crossSiteSendRetries {
				if stopped, next, res := refreshCopyStatus(); stopped {
					return next, res
				}
				if job.Accept.Receiver.PinSHA256 != sentReceiver.PinSHA256 || job.Accept.Receiver.Origin != sentReceiver.Origin {
					update(func(j *crossSiteOutgoing) { j.SendAttempts++ })
					return true, result
				}
			}
			if !progress.Retryable || job.SendAttempts >= crossSiteSendRetries {
				return false, crossSiteAttention(s, job, "the copy failed: "+progress.Error)
			}
			update(func(j *crossSiteOutgoing) { j.SendAttempts++ })
		}
		return false, crossSiteJobResult(job)
	case protocol.CrossSiteStageCommitting:
		return commitClusterCrossSite(ctx, s, membership, job, spec)
	case protocol.CrossSiteStageCommitted:
		return finishClusterCrossSite(ctx, s, membership, job, spec)
	}
	return false, crossSiteAttention(s, job, "the move is in an unknown stage "+job.Stage)
}

// crossSiteJobSpec is the definition the VM has on the source: the sealed record's, or what the job
// remembers once the record is gone.
func crossSiteJobSpec(s *Store, job *crossSiteOutgoing) protocol.VMCreateSpec {
	if record, err := loadClusterVMMigration(s, job.VMID); err == nil && record.VMID != "" {
		return record.Spec
	}
	if job.Layout != nil {
		return job.Layout.Spec
	}
	return protocol.VMCreateSpec{ID: job.VMID, Name: job.Name}
}

// crossSiteRecordProgress notes the send job's progress and measures its rate from successive
// readings; a gap or a reset measures none.
func crossSiteRecordProgress(job *crossSiteOutgoing, progress diskTransferProgress) {
	now := time.Now()
	job.Rate = 0
	if elapsed := now.Sub(job.LastAt); !job.LastAt.IsZero() && elapsed > 0 && elapsed < time.Minute && progress.Bytes > job.LastSum {
		job.Rate = int64(float64(progress.Bytes-job.LastSum) / elapsed.Seconds())
	}
	if progress.BytesPerSecond > 0 {
		job.Rate = progress.BytesPerSecond
	}
	job.Bytes, job.LastAt, job.LastSum = progress.Bytes, now, progress.Bytes
	if progress.Total > 0 {
		job.Total = progress.Total
	}
	job.NeedsAttention, job.Error = false, ""
}

// crossSiteAttention records that the move needs the operator and answers so, with the words saved
// at their bounded length (resultError), or not at all when the record has no room. The VM stays sealed.
func crossSiteAttention(s *Store, job *crossSiteOutgoing, message string) protocol.Result {
	if updated, err := updateCrossSiteOutgoing(s, job.VMID, func(j *crossSiteOutgoing) { j.NeedsAttention, j.Error = true, resultError(message) }); err == nil {
		*job = *updated
	}
	return crossSiteResult(job.OperationID, "needs_attention", message)
}

// crossSiteAsk calls the destination for job and saves where its master answered and the members a
// status answer listed, so a source master change still finds the destination's master. It saves
// only these routing fields, never the token, and only into the same move in the same source term:
// an answer that arrives late must not rewrite another job.
func crossSiteAsk(ctx context.Context, s *Store, job *crossSiteOutgoing, op string, request, out any) (int, string, error) {
	before, beforeErr := Membership(s)
	accept := job.Accept
	code, message, err := crossSiteControl(ctx, &accept, op, request, out)
	// Refresh the receiver's pinned leaf certificate and origin from the destination master's
	// authenticated member list while the copy still uses it.
	if accept.Receiver.Origin != "" {
		if i := slices.IndexFunc(accept.Members, func(m protocol.CrossSiteMember) bool { return m.HostID == accept.DestinationHostID }); i >= 0 {
			accept.Receiver.Origin, accept.Receiver.PinSHA256 = accept.Members[i].Origin, accept.Members[i].PinSHA256
		}
	}
	if beforeErr != nil || accept.Control == job.Accept.Control && accept.Receiver == job.Accept.Receiver && slices.Equal(accept.Members, job.Accept.Members) {
		return code, message, err
	}
	// A save that fails costs only a detour: the next call starts from the master saved before. A
	// member list with no room in the replica is not saved, but the master that answered and any
	// refreshed receiver pin still are; with no room even for that the move needs attention, and a
	// cancel still works.
	control := func(current *crossSiteOutgoing) {
		current.Accept.Control.Origin, current.Accept.Control.PinSHA256 = accept.Control.Origin, accept.Control.PinSHA256
		if current.Accept.Receiver.Origin != "" && accept.Receiver.Origin != "" {
			current.Accept.Receiver.Origin, current.Accept.Receiver.PinSHA256 = accept.Receiver.Origin, accept.Receiver.PinSHA256
		}
	}
	saveErr := crossSiteUpdateSameMove(s, job, before.Generation, func(current *crossSiteOutgoing) {
		control(current)
		current.Accept.Members = accept.Members
	})
	if errors.Is(saveErr, errCrossSiteReplicaFull) {
		saveErr = crossSiteUpdateSameMove(s, job, before.Generation, control)
	}
	if errors.Is(saveErr, errCrossSiteReplicaFull) {
		crossSiteAttention(s, job, "this cluster's authority replica has no room for the destination master's new address ("+accept.Control.Origin+"); Core keeps finding it from the hosts it knows, or cancel the move")
	}
	return code, message, err
}

// crossSiteUpdateSameMove saves change into the job of job's VM (crossSiteSave) only while it is
// still job's move, unfinished, and this host is still master in term, the source term that asked;
// job takes the saved job. The membership lock is held across the check and the save, so a master
// change cannot fall between them.
func crossSiteUpdateSameMove(s *Store, job *crossSiteOutgoing, term uint64, change func(*crossSiteOutgoing)) error {
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	if err := crossSiteInTermLocked(s, term); err != nil {
		return err
	}
	saved, err := changeCrossSiteOutgoing(s, job.VMID, func(current *crossSiteOutgoing) error {
		if current.Done || current.OperationID != job.OperationID || current.Accept.TransferID != job.Accept.TransferID {
			return errors.New("the move changed")
		}
		change(current)
		return nil
	})
	if err == nil {
		*job = *saved
	}
	return err
}

// crossSiteControlOutcome turns a control answer into the job's reaction: nil when it was a success,
// otherwise the result to answer. No answer is waited out and retried; a refusal is the
// destination's definite word and needs the operator. It is recorded only on the same move, while
// this host is master in term, the source term that asked.
func crossSiteControlOutcome(s *Store, job *crossSiteOutgoing, term uint64, code int, message string, err error) *protocol.Result {
	switch {
	case err != nil:
		return crossSiteContactLost(s, job, placementError(err))
	case code == http.StatusOK:
		if !job.ContactLost.IsZero() {
			_, _ = updateCrossSiteOutgoing(s, job.VMID, func(j *crossSiteOutgoing) { j.ContactLost = time.Time{} })
			job.ContactLost = time.Time{}
		}
		return nil
	case code >= 500:
		return crossSiteContactLost(s, job, message)
	}
	message = "the destination cluster refused: " + message
	_ = crossSiteUpdateSameMove(s, job, term, func(j *crossSiteOutgoing) {
		j.Refused, j.NeedsAttention, j.Error = true, true, resultError(message)
	})
	result := crossSiteResult(job.OperationID, "needs_attention", message)
	return &result
}

// crossSiteContactLost keeps the VM sealed and the job retrying while the destination does not
// answer, and asks for the operator once that has lasted.
func crossSiteContactLost(s *Store, job *crossSiteOutgoing, cause string) *protocol.Result {
	if job.ContactLost.IsZero() {
		if updated, err := updateCrossSiteOutgoing(s, job.VMID, func(j *crossSiteOutgoing) { j.ContactLost = time.Now().UTC() }); err == nil {
			*job = *updated
		}
	}
	if time.Since(job.ContactLost) > crossSiteContactWait {
		result := crossSiteAttention(s, job, "the destination cluster has not answered for "+crossSiteContactWait.String()+" ("+cause+"). The VM stays sealed on its source; Core keeps trying, or cancel the move")
		return &result
	}
	result := crossSiteResult(job.OperationID, "running", crossSiteStageText(job)+": the destination did not answer ("+cause+"); Core keeps trying")
	return &result
}

// commitClusterCrossSite hands ownership to the destination. A commit whose answer was lost is
// found by asking the destination for the transfer's status first.
func commitClusterCrossSite(ctx context.Context, s *Store, membership protocol.ClusterMembership, job *crossSiteOutgoing, spec protocol.VMCreateSpec) (bool, protocol.Result) {
	if job.CommitSent {
		var status crossSiteControlStatus
		code, message, err := crossSiteAsk(ctx, s, job, "status", nil, &status)
		// A status answer that the commit is still under way is no progress: it leaves the wait for
		// the destination alone. Any other answer counts as the destination answering.
		if err != nil || code != http.StatusOK || status.Stage != crossSiteCommitting {
			if refusal := crossSiteControlOutcome(s, job, membership.Generation, code, message, err); refusal != nil {
				return false, *refusal
			}
		}
		if status.Committed {
			return true, crossSiteMarkCommitted(s, job)
		}
	}
	request, err := crossSiteCommitFor(s, job, spec)
	if err != nil {
		return false, crossSiteAttention(s, job, placementError(err))
	}
	updated, err := updateCrossSiteOutgoing(s, job.VMID, func(j *crossSiteOutgoing) { j.CommitSent = true })
	if err != nil {
		return false, crossSiteAttention(s, job, "the commit guard could not be saved: "+placementError(err))
	}
	*job = *updated
	// A promoted master must know a commit may have reached the destination before it can cancel.
	if err = pushReplicasWaitingForBusy(ctx, s); err != nil {
		return false, crossSiteAttention(s, job, "the commit guard is not yet acknowledged by every cluster member: "+placementError(err))
	}
	// The destination imports the VM for as long as its host takes; crossSiteControl allows it 20 minutes.
	var status crossSiteControlStatus
	code, message, err := crossSiteAsk(ctx, s, job, "commit", request, &status)
	if refusal := crossSiteControlOutcome(s, job, membership.Generation, code, message, err); refusal != nil {
		return false, *refusal
	}
	if !status.Committed {
		return false, crossSiteResult(job.OperationID, "running", crossSiteStageText(job))
	}
	return true, crossSiteMarkCommitted(s, job)
}

// crossSiteCommitFor is what the destination needs to own the VM: its layout, snapshot points and
// history, the firmware it was sent and the state the guest was in.
func crossSiteCommitFor(s *Store, job *crossSiteOutgoing, spec protocol.VMCreateSpec) (crossSiteCommitRequest, error) {
	if job.Layout == nil {
		return crossSiteCommitRequest{}, errors.New("the stopped VM's layout was not recorded")
	}
	record, err := loadClusterVMMigration(s, job.VMID)
	if err != nil || record.VMID == "" {
		return crossSiteCommitRequest{}, errors.New("the VM's record is not readable")
	}
	request := crossSiteCommitRequest{Version: protocol.CrossSiteTransferVersion, Layout: *job.Layout, Artifacts: job.Artifacts, Snapshots: record.Snapshots,
		DetectedOS: record.DetectedOS, Autostart: record.Autostart, WasRunning: job.WasRunning, SourceCoreVersion: clusterVMCoreVersion}
	if record.SnapshotHistory != nil {
		history, items, err := clusterVMSnapshotHistoryBundle(s, *record.SnapshotHistory)
		if err != nil {
			return request, errors.New("the VM's snapshot history is not readable: " + placementError(err))
		}
		request.History = &history
		for _, digest := range slices.Sorted(maps.Keys(items)) {
			request.HistoryItems = append(request.HistoryItems, protocol.ClusterVMSnapshotHistoryBlob{SHA256: digest, Data: items[digest]})
		}
	}
	return request, nil
}

// crossSiteMarkCommitted records, durably and in the replicated fence, that the destination owns the
// VM. From here the move can only finish: the VM is never started on the source again.
func crossSiteMarkCommitted(s *Store, job *crossSiteOutgoing) protocol.Result {
	// The commit sent the layout and the copy is over, so the job drops them and is never refused
	// for room here.
	updated, err := updateCrossSiteOutgoing(s, job.VMID, func(j *crossSiteOutgoing) {
		j.Stage, j.Outcome, j.SourceCopy, j.Cancel, j.Refused, j.NeedsAttention, j.Error, j.ContactLost = protocol.CrossSiteStageCommitted, "succeeded", "kept", false, false, false, "", time.Time{}
		j.SourceCopyBytes = j.Total
		crossSiteDropCopy(j)
		j.Layout = nil
	})
	if err != nil {
		return crossSiteAttention(s, job, "the destination committed but the move's record could not be saved: "+placementError(err))
	}
	*job = *updated
	err = changeCrossSiteRecord(s, job.VMID, func(record clusterVMRecord, exists bool) (*clusterVMRecord, error) {
		if !exists || record.PendingCrossSite == nil || record.PendingCrossSite.OperationID != job.OperationID {
			return &record, nil
		}
		sealed := *record.PendingCrossSite
		sealed.Stage = protocol.CrossSiteStageCommitted
		record.PendingCrossSite = &sealed
		return &record, nil
	})
	if err != nil {
		return crossSiteAttention(s, job, "the destination committed but the fence could not be updated: "+placementError(err))
	}
	return crossSiteJobResult(job)
}

// finishClusterCrossSite completes a move the destination committed: the VM is released from its
// source host with its disks left in place, leaves the backup policies and then this cluster's
// records. Each part repeats safely, so an interrupted finish resumes.
func finishClusterCrossSite(ctx context.Context, s *Store, membership protocol.ClusterMembership, job *crossSiteOutgoing, spec protocol.VMCreateSpec) (bool, protocol.Result) {
	record, err := loadClusterVMMigration(s, job.VMID)
	if err != nil {
		return false, crossSiteAttention(s, job, "this cluster's VM records cannot be read")
	}
	if record.VMID != "" {
		release := crossSiteStep{Step: "release", OperationID: job.OperationID, TransferID: job.Accept.TransferID, VMID: job.VMID, Spec: &spec}
		if _, err = crossSiteHostCall(ctx, s, membership, job.OwnerHostID, release); err != nil {
			if errors.Is(err, errCrossSiteHostUnreachable) {
				return false, crossSiteResult(job.OperationID, "running", "VM "+job.Name+" moved; waiting for host "+job.OwnerHostID+" to release its copy")
			}
			return false, crossSiteAttention(s, job, "VM "+job.Name+" moved to cluster "+job.Accept.DestinationClusterID+", but host "+job.OwnerHostID+" could not release it: "+placementError(err))
		}
	}
	if err = crossSiteLeaveBackupPolicies(s, job.VMID); err != nil {
		return false, crossSiteAttention(s, job, "VM "+job.Name+" moved, but its backup policies could not be updated: "+placementError(err))
	}
	if record.VMID != "" {
		err = changeCrossSiteRecord(s, job.VMID, func(r clusterVMRecord, exists bool) (*clusterVMRecord, error) {
			if exists && (r.PendingCrossSite == nil || r.PendingCrossSite.OperationID != job.OperationID) {
				return nil, errors.New("the sealed record changed")
			}
			return nil, nil
		})
		if err != nil {
			return false, crossSiteAttention(s, job, "VM "+job.Name+" moved, but this cluster's record of it could not be removed: "+placementError(err))
		}
	}
	updated, err := updateCrossSiteOutgoing(s, job.VMID, func(j *crossSiteOutgoing) { j.Done, j.NeedsAttention, j.Error = true, false, "" })
	if err != nil {
		return false, crossSiteAttention(s, job, "the move's record could not be saved")
	}
	crossSiteForgetTransfer(job.Accept.TransferID)
	*job = *updated
	return false, crossSiteJobResult(job)
}

// crossSiteLeaveBackupPolicies removes the VM from every backup policy of this cluster. A policy
// the VM was alone in is paused rather than deleted. The recovery points stay in their repositories.
func crossSiteLeaveBackupPolicies(s *Store, vmID string) error {
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	state, err := loadClusterBackupPolicies(s)
	if err != nil {
		return err
	}
	changed := false
	for id, policy := range state.Policies {
		if !slices.Contains(policy.VMIDs, vmID) {
			continue
		}
		if len(policy.VMIDs) == 1 {
			if policy.Paused {
				continue
			}
			policy.Paused = true
		} else {
			policy.VMIDs = slices.DeleteFunc(slices.Clone(policy.VMIDs), func(v string) bool { return v == vmID })
			policy.Overrides = slices.DeleteFunc(slices.Clone(policy.Overrides), func(o protocol.BackupPolicyVMOverride) bool { return o.VMID == vmID })
		}
		policy.Revision++
		policy.UpdatedAt = time.Now().UTC()
		state.Policies[id], changed = policy, true
	}
	if !changed {
		return nil
	}
	if err = requireClusterAuthorityWritable(s); err != nil {
		return err
	}
	return saveClusterBackupPolicies(s, state)
}

var errCrossSiteCancelHandled = errors.New("cross-site cancel already answered")

// cancelClusterCrossSite cancels a move before the destination commits. After it, only the
// destination's refusal or the operator's cleanup remain: the VM has moved and cannot come back by
// cancelling. The move and its stage are checked and changed under the write lock so a cancel
// racing a confirmed commit never puts the committed move back into cancelling.
func cancelClusterCrossSite(ctx context.Context, s *Store, operationID, vmID, moveOperationID string) protocol.Result {
	var result *protocol.Result
	var job *crossSiteOutgoing
	clusterVMMu.Lock()
	err := crossSiteSave(context.Background(), s, func() (*crossSiteOutgoing, *crossSiteIncomingState, error) {
		var loadErr error
		if job, loadErr = loadCrossSiteOutgoingLocked(s, vmID); loadErr != nil {
			r := crossSiteResult(operationID, "failed", "this master's cross-site records cannot be read")
			result = &r
			return nil, nil, errCrossSiteCancelHandled
		}
		switch {
		case job == nil:
			r := crossSiteResult(operationID, "failed", "VM "+vmID+" has no cross-site move to cancel")
			result = &r
			return nil, nil, errCrossSiteCancelHandled
		case job.OperationID != moveOperationID:
			r := crossSiteResult(operationID, "failed", "the cross-site move operation no longer matches this request")
			result = &r
			return nil, nil, errCrossSiteCancelHandled
		case job.Done && job.Outcome == "failed":
			r := crossSiteResult(operationID, "succeeded", "")
			result = &r
			return nil, nil, errCrossSiteCancelHandled
		case job.Done || job.Stage == protocol.CrossSiteStageCommitted:
			r := crossSiteResult(operationID, "failed", "VM "+job.Name+" already moved to cluster "+job.Accept.DestinationClusterID+"; the move can no longer be cancelled. Remove the source copy when you no longer need it.")
			result = &r
			return nil, nil, errCrossSiteCancelHandled
		case job.Cancel:
			// A cancel sent again answers the cancellation under way and writes nothing.
			r := crossSiteCancelResult(operationID, job)
			result = &r
			return nil, nil, errCrossSiteCancelHandled
		}
		job.NeedsAttention, job.Error = false, ""
		job.Cancel, job.CancelOperationID, job.Stage = true, operationID, protocol.CrossSiteStageCancelling
		crossSiteDropCopy(job)
		return job, nil, nil
	})
	clusterVMMu.Unlock()
	if result != nil {
		return *result
	}
	if err != nil {
		return crossSiteResult(operationID, "failed", "the cancellation could not be recorded durably")
	}
	return crossSiteCancelResult(operationID, job)
}

// crossSiteCancelResult is the answer for the cancel command: succeeded once the move ended
// cancelled, failed when the destination had committed after all or temporarily refused the
// cancellation while committing.
func crossSiteCancelResult(operationID string, job *crossSiteOutgoing) protocol.Result {
	switch {
	case job.Done && job.Outcome == "failed":
		return crossSiteResult(operationID, "succeeded", "")
	case job.Done || job.Stage == protocol.CrossSiteStageCommitted:
		return crossSiteResult(operationID, "failed", "VM "+job.Name+" already moved to cluster "+job.Accept.DestinationClusterID+"; the move can no longer be cancelled")
	case !job.Cancel:
		return crossSiteResult(operationID, "failed", "cluster "+job.Accept.DestinationClusterID+" refused the cancellation while committing VM "+job.Name+"; try cancelling again if the commit does not finish")
	case job.NeedsAttention:
		return crossSiteResult(operationID, "needs_attention", job.Error)
	}
	return crossSiteResult(operationID, "running", "cancelling the move of VM "+job.Name)
}

// stepCancelClusterCrossSite carries a requested cancellation out. The VM is unsealed only when
// the destination can no longer commit: either it never saw a commit, or it confirmed the
// cancellation. An unreachable destination after a commit was sent is never a licence to unseal.
// Once the owner host confirms its abort, SenderAborted is persisted before the VM is unsealed so a
// retry after a crash finishes without needing the seal to abort again.
func stepCancelClusterCrossSite(ctx context.Context, s *Store, term uint64, job *crossSiteOutgoing, abort func() error) (bool, protocol.Result) {
	if !job.SenderAborted {
		var status crossSiteControlStatus
		code, message, err := crossSiteAsk(ctx, s, job, "cancel", nil, &status)
		switch {
		case err == nil && code == http.StatusConflict:
			// The destination is committing or already committed: return to committing and keep
			// CancelOperationID so the tick settles this cancel operation as retryable.
			if _, updateErr := updateCrossSiteOutgoing(s, job.VMID, func(j *crossSiteOutgoing) {
				j.Cancel, j.Refused, j.NeedsAttention, j.Error, j.Stage = false, false, false, "", protocol.CrossSiteStageCommitting
			}); updateErr != nil {
				return false, crossSiteAttention(s, job, "the move's record could not be saved")
			}
			return true, crossSiteResult(job.OperationID, "running", "the destination already committed; finishing the move")
		case job.CommitSent && (err != nil || code != http.StatusOK || status.Stage != crossSiteCancelled || status.Committed):
			// After a commit may have been sent, only the destination's own authenticated answer that the
			// transfer is cancelled and uncommitted excludes it. Any other outcome, a 401 from a destination
			// that lost its reservation included, keeps the VM sealed.
			return false, crossSiteAttention(s, job, "the move is being cancelled but the destination cluster has not confirmed it did not commit ("+cmpOr(message, placementError(errorOr(err)))+"). The VM stays sealed; check cluster "+job.Accept.DestinationClusterID+" before cancelling again")
		case !job.CommitSent && err == nil && code != http.StatusOK && code < 500 && code != http.StatusUnauthorized && code != http.StatusGone:
			return false, crossSiteAttention(s, job, "the destination cluster refused the cancellation: "+message)
		}
		// Once the VM was exported a copy may be sending, so the move ends only when the owner host
		// acknowledged its abort, whatever the destination answered; until then the cancel needs
		// attention and the step asks again. The attention is saved only into this move, still
		// cancelling, in this term.
		ownerWait := func(message string) (bool, protocol.Result) {
			_ = crossSiteUpdateSameMove(s, job, term, func(j *crossSiteOutgoing) {
				if j.Cancel {
					j.NeedsAttention, j.Error = true, resultError(message)
				}
			})
			return false, crossSiteResult(job.OperationID, "needs_attention", message)
		}
		if err = abort(); err != nil {
			switch {
			case !errors.Is(err, errCrossSiteHostUnreachable):
				return ownerWait("the copy could not be stopped on host " + job.OwnerHostID + ": " + placementError(err))
			case job.Layout != nil || job.AbortSend:
				return ownerWait("the move is being cancelled, but host " + job.OwnerHostID + " did not answer to stop the copy. The VM stays sealed and Core keeps trying; bring the host back online")
			}
		}
		if err = crossSiteUpdateSameMove(s, job, term, func(j *crossSiteOutgoing) {
			if j.Cancel {
				j.SenderAborted, j.AbortSend, j.NeedsAttention, j.Error = true, false, false, ""
			}
		}); err != nil {
			return false, crossSiteAttention(s, job, "the confirmed abort could not be saved: "+placementError(err))
		}
		if !job.SenderAborted {
			return false, crossSiteJobResult(job)
		}
	}
	err := changeCrossSiteRecord(s, job.VMID, func(record clusterVMRecord, exists bool) (*clusterVMRecord, error) {
		if exists && record.PendingCrossSite != nil && record.PendingCrossSite.OperationID == job.OperationID {
			record.PendingCrossSite = nil
		}
		return &record, nil
	})
	if err != nil {
		return false, crossSiteAttention(s, job, "the VM could not be unsealed: "+placementError(err))
	}
	updated, err := updateCrossSiteOutgoing(s, job.VMID, func(j *crossSiteOutgoing) {
		j.Done, j.Outcome, j.NeedsAttention, j.Cancel, j.AbortSend = true, "failed", false, false, false
		j.Error = "The move was cancelled. VM " + j.Name + " stays on host " + j.OwnerHostID + ". Start it when you are ready if it is stopped."
	})
	if err != nil {
		return false, crossSiteAttention(s, job, "the move's record could not be saved")
	}
	crossSiteForgetTransfer(job.Accept.TransferID)
	*job = *updated
	return false, crossSiteJobResult(job)
}

func errorOr(err error) error {
	if err == nil {
		return errors.New("no answer")
	}
	return err
}

// cleanupClusterCrossSite removes the source copy a finished move kept: the disk files, once the
// operator confirmed they are no longer needed as a recovery copy.
func cleanupClusterCrossSite(ctx context.Context, s *Store, operationID, vmID, moveOperationID string) protocol.Result {
	job, err := loadCrossSiteOutgoing(s, vmID)
	switch {
	case err != nil:
		return crossSiteResult(operationID, "failed", "this master's cross-site records cannot be read")
	case job == nil || job.Outcome != "succeeded":
		return crossSiteResult(operationID, "failed", "VM "+vmID+" has no finished cross-site move whose source copy can be removed")
	case job.OperationID != moveOperationID:
		return crossSiteResult(operationID, "failed", "the cross-site move operation no longer matches this request")
	case job.SourceCopy == "removed":
		return crossSiteResult(operationID, "succeeded", "")
	case !job.Done:
		return crossSiteResult(operationID, "failed", "VM "+job.Name+" has not finished moving; its source copy cannot be removed yet")
	}
	membership, err := crossSiteMaster(s)
	if err != nil {
		return crossSiteResult(operationID, "failed", placementError(err))
	}
	cleanup := crossSiteStep{Step: "cleanup", OperationID: operationID, TransferID: job.Accept.TransferID, VMID: vmID, Chains: job.CopyChains, Cleanup: job.CopyExtras}
	if _, err = crossSiteHostCall(ctx, s, membership, job.OwnerHostID, cleanup); err != nil {
		if errors.Is(err, errCrossSiteHostUnreachable) {
			return crossSiteResult(operationID, "failed", "Host "+job.OwnerHostID+" did not answer; try again when it is reachable.")
		}
		return crossSiteResult(operationID, "failed", "Host "+job.OwnerHostID+" could not remove the source copy: "+placementError(err))
	}
	if _, err = updateCrossSiteOutgoing(s, vmID, func(j *crossSiteOutgoing) { j.SourceCopy, j.SourceCopyBytes = "removed", 0 }); err != nil {
		return crossSiteResult(operationID, "failed", "the source copy was removed but the record could not be saved; repeat the request")
	}
	return crossSiteResult(operationID, "succeeded", "")
}

// crossSiteResultGrace is how long after a job ended the tick keeps answering its operation, so a
// result that did not reach the Controller before a restart still does.
const crossSiteResultGrace = 10 * time.Minute

// ReconcileClusterCrossSites is the source master's tick: it takes every unfinished job forward and
// answers each job's operation with the result it stands at, and the operation of a cancellation
// that ended. It also runs the destination side's tick. Only the master does anything.
func ReconcileClusterCrossSites(ctx context.Context, s *Store) []protocol.Result {
	if membership, err := Membership(s); err != nil || membership.MasterHostID != s.State.HostID {
		return nil
	}
	jobs, err := listCrossSiteOutgoing(s)
	if err != nil {
		return nil
	}
	var results []protocol.Result
	for _, job := range jobs {
		if ctx.Err() != nil {
			break
		}
		if !job.Done {
			results = append(results, driveClusterCrossSite(ctx, s, job.VMID, job.OperationID))
			if job, err = loadCrossSiteOutgoing(s, job.VMID); err != nil || job == nil {
				continue
			}
		} else if time.Since(job.UpdatedAt) < crossSiteResultGrace {
			results = append(results, crossSiteJobResult(job))
		}
		if job.CancelOperationID != "" && (job.Done || job.Stage == protocol.CrossSiteStageCommitted || !job.Cancel) {
			results = append(results, crossSiteCancelResult(job.CancelOperationID, job))
			if time.Since(job.UpdatedAt) >= crossSiteResultGrace {
				_, _ = updateCrossSiteOutgoing(s, job.VMID, func(j *crossSiteOutgoing) {
					if !j.Cancel {
						j.CancelOperationID = ""
					}
				})
			}
		}
	}
	ReconcileClusterCrossSiteIncoming(ctx, s)
	return results
}
