// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptrace"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func restoreCopyID(operationID string) string {
	sum := sha256.Sum256([]byte("backup-restore-as-new\x00" + operationID))
	sum[6], sum[8] = sum[6]&15|0x40, sum[8]&63|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

func restoreName(name string, n int) string {
	suffix := "-restored"
	if n > 1 {
		suffix += fmt.Sprintf("-%d", n)
	}
	// Leave room for the restore's ten-byte tag in a 64-byte storage name.
	name = name[:min(len(name), 54-len(suffix))]
	for !utf8.ValidString(name) {
		name = name[:len(name)-1]
	}
	return strings.TrimRight(name, ". ") + suffix
}

func restoreAdvisoryID(recordedID, requestedID string, controllerIDChecked bool) string {
	if controllerIDChecked && protocol.ValidAppID(recordedID) && protocol.ValidAppID(requestedID) {
		return requestedID
	}
	return recordedID
}

func restorePlanAdvisories(before, after protocol.VMCreateSpec) []protocol.BackupAdvisory {
	var notes []protocol.BackupAdvisory
	if before.ID != after.ID && !protocol.ValidAppID(before.ID) {
		notes = append(notes, protocol.BackupAdvisory{Code: "id_unavailable", Subject: "VM ID", Recorded: before.ID, Message: "The backup has no usable VM ID. Use " + after.ID + " for the restored VM."})
	} else if before.ID != after.ID {
		notes = append(notes, protocol.BackupAdvisory{Code: "id_taken", Subject: "VM ID", Recorded: before.ID, Message: "This ID is in use. The copy uses " + after.ID + "."})
	}
	if before.Name != after.Name {
		notes = append(notes, protocol.BackupAdvisory{Code: "name_taken", Subject: "Name", Recorded: before.Name, Message: "That name is in use. The VM is named " + after.Name + "."})
	}
	for i, disk := range after.Disks {
		if disk.Thin == before.Disks[i].Thin {
			continue
		}
		note := protocol.BackupAdvisory{Code: "disk_allocation_changed", Subject: fmt.Sprintf("Disk %d %s", i+1, disk.Name), Recorded: "Thin", Message: "This storage reserves the full disk size. Check the free space."}
		if disk.Thin {
			note.Recorded = "Thick"
			note.Message = "This storage allocates space as the disk grows. Monitor free space."
		}
		notes = append(notes, note)
	}
	for i, nic := range after.NICs {
		if !strings.EqualFold(before.NICs[i].MAC, nic.MAC) {
			notes = append(notes, protocol.BackupAdvisory{Code: "mac_taken", Subject: "Adapter " + before.NICs[i].MAC, Recorded: before.NICs[i].MAC, Message: "The address is in use or a host did not answer. Check the new address " + nic.MAC + "."})
		}
	}
	return notes
}

// placeRestoredVM runs the native checks the master would ask this host for on an admitted
// restore as new: maintenance, capacity, storage and networks, with shared storage matching this
// host's copy of its registration. A refusal is final; Core stopping, a membership change or state
// of this host's own it could not read (its journal, libvirt, its storage registrations) is not. It runs outside restoreAdmissionMu, since storage checks can be
// slow. No VM record is written: the master seeds one from this host's inventory. Tests replace it.
var placeRestoredVM = func(ctx context.Context, s *Store, vm protocol.VMCreateSpec, operationID string) error {
	membership, err := Membership(s)
	if err != nil {
		return err
	}
	placement, err := localClusterVMPlacement(ctx, s, membership.Generation, operationID, protocol.Command{OperationID: operationID, Kind: "vm-create", VM: &vm, NormalizeNICs: len(vm.NICs) != 0})
	if err == nil {
		err = clusterVMPlacementStorageMatches(ctx, s, placement, vm)
	}
	if err == nil {
		return nil
	}
	_, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).Applied(ctx)
	if current, memberErr := Membership(s); ctx.Err() != nil || memberErr != nil || current.Generation != membership.Generation || !managedVMChecksReady(checks) ||
		errors.As(err, new(vmhost.PlacementUnobserved)) {
		return err
	}
	return clusterVMPlacementRefusal(placementError(err))
}

// The caller holds restoreAdmissionMu until the reservation or admission is saved.
func restoreHolders(ctx context.Context, s *Store, spec protocol.VMCreateSpec, operationID string) (clusterVMState, error) {
	records, _, available, err := localClusterVMRecords(s)
	if err != nil {
		return clusterVMState{}, err
	}
	if !available {
		return clusterVMState{}, clusterVMPlacementRefusal("this host has no current copy of the cluster records; restore on another host or once the cluster master answers")
	}
	managed, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).JournalInventory(ctx)
	if !managedVMChecksReady(checks) {
		return clusterVMState{}, errors.New("this host's VM records are unavailable")
	}
	state := clusterVMState{VMs: withoutOwnDeletedVMs(s, records, managed)}
	if state.VMs == nil {
		state.VMs = map[string]clusterVMRecord{}
	}
	// A restore another host could run is refused on a restricted host, whose records may be stale.
	if clusterVMOnSharedStorage(managed, spec) || clusterVMNICsOn(managed.Networks, protocol.IsClusterSharedNetwork, spec) {
		if err := requireClusterStartPath(s); err != nil {
			return clusterVMState{}, clusterVMPlacementRefusal(err.Error())
		}
	}
	membership, err := Membership(s)
	if err != nil {
		return clusterVMState{}, err
	}
	runs, err := restoreClaimRuns(s, membership)
	if err != nil {
		return clusterVMState{}, err
	}
	held := managed.VMs
	for _, deleted := range managed.DeletedVMs {
		// The host journal prevents a new definition with this ID from appearing in inventory.
		// The old name and addresses are free.
		held = append(held, protocol.VMCreateSpec{ID: deleted.ID})
	}
	for _, run := range runs {
		// Other restores hold what they were admitted with until they settle: this host's own, and on
		// the master those its members have reported, while their host is still in the cluster.
		var vm protocol.VMCreateSpec
		if restoreBackupCommand(run.Kind) && run.OperationID != operationID && restoreHostCurrent(membership, run.HostID) &&
			(run.Status == "pending" || run.Status == "needs_attention") {
			if run.AdmittedSpec == nil {
				vm.ID = run.NewVMID
			} else if err := json.Unmarshal(run.AdmittedSpec, &vm); err != nil {
				return clusterVMState{}, err
			}
			if run.Kind == protocol.BackupKindRestoreReplace && vm.ID != "" {
				record := state.VMs[vm.ID]
				record.PendingUpdate = &clusterVMPendingUpdate{Next: vm}
				state.VMs[vm.ID] = record
				continue
			}
			held = append(held, vm)
		}
	}
	for op, clone := range cloneClaims(s) {
		if op != operationID && restoreHostCurrent(membership, clone.Sender) {
			held = append(held, clone.Spec)
		}
	}
	for _, vm := range held {
		if r := state.VMs[vm.ID]; r.Spec.ID == "" {
			r.VMID, r.HostID, r.Spec = vm.ID, s.State.HostID, vm
			state.VMs[vm.ID] = r
		}
	}
	// A VM this host is still creating or changing holds its new name and addresses as a pending
	// update does.
	for _, vm := range localVMAdmissionsOf(s) {
		record, recorded := state.VMs[vm.ID]
		if recorded {
			record.PendingUpdate = &clusterVMPendingUpdate{Next: vm}
		} else {
			record = clusterVMRecord{VMID: vm.ID, HostID: s.State.HostID, Spec: vm}
		}
		state.VMs[vm.ID] = record
	}

	for key, accepted := range restoreClaimsAccepted {
		c := accepted.claim
		if !strings.HasPrefix(key, s.dir+"\x00") || c.OperationID == operationID || !restoreHostCurrent(membership, accepted.hostID) {
			continue
		}
		if slices.ContainsFunc(runs, func(r protocol.BackupRun) bool {
			return r.OperationID == c.OperationID && (backupRunSettled(r.Status) || r.AdmittedSpec != nil)
		}) {
			continue
		}
		vm := protocol.VMCreateSpec{ID: c.VMID, Name: c.Name}
		for _, mac := range c.MACs {
			vm.NICs = append(vm.NICs, protocol.VMNIC{MAC: mac})
		}
		if _, exists := state.VMs[c.VMID]; !exists {
			state.VMs[c.VMID] = clusterVMRecord{VMID: c.VMID, HostID: accepted.hostID, Spec: vm}
		}
	}
	return state, nil
}

// Restores keep recorded adapter identities. A clone starts with its own unassigned
// adapters and an explicit identity that must not change during transfer.
func admitRestoredVM(ctx context.Context, s *Store, spec protocol.VMCreateSpec, operationID, sourceVMID string, peerNames ...string) (protocol.VMCreateSpec, error) {
	state, err := restoreHolders(ctx, s, spec, operationID)
	if err == nil {
		err = clusterRecoveryRecordRefusal(ctx, s, vmDiskStorageIDs(spec))
	}
	if err != nil {
		return spec, err
	}
	if spec.Revision > 0 {
		delete(state.VMs, spec.ID)
	}
	if _, held := state.VMs[spec.ID]; held {
		if sourceVMID == "" || spec.ID == restoreCopyID(operationID) {
			return spec, clusterVMPlacementRefusal("VM ID " + spec.ID + " is already used in the cluster")
		}
		spec.ID = restoreCopyID(operationID)
		if _, held := state.VMs[spec.ID]; held {
			return spec, clusterVMPlacementRefusal("The copy's VM ID is already in use. Start a new restore.")
		}
	}
	names := map[string]bool{}
	for _, name := range peerNames {
		names[name] = true
	}
	for _, record := range state.VMs {
		names[record.Spec.Name] = true
		if record.PendingUpdate != nil {
			names[record.PendingUpdate.Next.Name] = true
		}
	}
	if (sourceVMID == "" || spec.Revision > 0) && names[spec.Name] {
		return spec, clusterVMPlacementRefusal("the name " + spec.Name + " is already used by another VM in the cluster; choose another name")
	}
	base := spec.Name
	for n := 1; names[spec.Name]; n++ {
		spec.Name = restoreName(base, n)
	}
	spec.NICs = slices.Clone(spec.NICs)
	for i, nic := range spec.NICs {
		alone := spec
		alone.NICs = []protocol.VMNIC{nic}
		id, mac := nicSeed(spec.ID, operationID, i)
		if nic.ID == "" {
			spec.NICs[i].ID = id
		}
		if nic.MAC == "" || clusterNICClaimsRefusal(state, alone) != nil {
			spec.NICs[i].MAC = mac
		}
	}
	return spec, nil
}

const clusterRestoreClaimPath = "/api/v1/cluster/restore-claim"

// restoreClaimLosses holds, by state directory and operation, what another host's restore took
// from a claim of this host's that was not confirmed yet: its ID or name (Refusal), or MAC
// addresses. confirmRestoreClaim reads it. Guarded by restoreAdmissionMu. A restart loses it
// harmlessly: a claim that is not confirmed is agreed again, and the other restore refuses it.
var restoreClaimLosses = map[string]protocol.RestoreClaimReply{}

// restoreClaimsAccepted holds, by state directory and operation, the claims this host accepted from
// other hosts, so that a VM the master creates meanwhile cannot take them before the restore's run
// reaches it in that host's inventory. Every host keeps them, so a new master after a handover has
// them too. An accepted claim is held until the run of its operation is on this host with its
// admitted VM, or settled, or this host's records hold its VM, or its host leaves the cluster.
// Guarded by restoreAdmissionMu.
var restoreClaimsAccepted = map[string]acceptedRestoreClaim{}

// localVMAdmissions holds, by state directory and operation, a VM this host admitted locally and is
// still creating or changing: it is in no record and no applied state yet, so restore claims and
// admissions count it as a VM. admitLocalClusterVM adds it with its restore check, and removes it
// on a refusal; the managed worker removes it once the command ends. Guarded by
// restoreAdmissionMu; a restart loses it.
var localVMAdmissions = map[string]protocol.VMCreateSpec{}

func localVMAdmissionsOf(s *Store) []protocol.VMCreateSpec {
	var vms []protocol.VMCreateSpec
	for key, vm := range localVMAdmissions {
		if strings.HasPrefix(key, s.dir+"\x00") {
			vms = append(vms, vm)
		}
	}
	return vms
}

func releaseLocalVMAdmission(s *Store, operationID string) {
	restoreAdmissionMu.Lock()
	delete(localVMAdmissions, s.dir+"\x00"+operationID)
	restoreAdmissionMu.Unlock()
}

// withoutOwnDeletedVMs drops from records the VMs of this host its own journal shows deleted: the
// records learn of a local delete only from this host's next inventory.
func withoutOwnDeletedVMs(s *Store, records map[string]clusterVMRecord, managed *protocol.ManagedState) map[string]clusterVMRecord {
	records = maps.Clone(records)
	for _, outcome := range managed.Outcomes {
		if outcome.Kind == "vm-delete" && outcome.Status == "succeeded" && records[outcome.ID].HostID == s.State.HostID {
			delete(records, outcome.ID)
		}
	}
	return records
}

type acceptedRestoreClaim struct {
	claim  protocol.RestoreClaim
	hostID string
}

// restoreHostCurrent reports whether a restore's host is still in the cluster: a run or claim of a
// host that left holds nothing, since nothing would ever settle it.
func restoreHostCurrent(membership protocol.ClusterMembership, hostID string) bool {
	member, ok := clusterMemberByID(membership, hostID)
	return ok && member.Status != "ejected"
}

// restoreClaimsUnavailable is an answer restoreClaimRefusal cannot give yet: the new VM is not
// refused, and asking again shortly may succeed.
type restoreClaimsUnavailable struct{ error }

// forgetRestoreClaim drops what this host remembers of a settled restore's claim.
func forgetRestoreClaim(s *Store, operationID string) {
	restoreAdmissionMu.Lock()
	delete(restoreClaimLosses, s.dir+"\x00"+operationID)
	restoreAdmissionMu.Unlock()
}

type restoreClaimTaken struct{ field, reason string }

func (e restoreClaimTaken) Error() string { return e.reason }
func (e restoreClaimTaken) Unwrap() error { return clusterVMPlacementRefusal(e.reason) }
func claimRefusal(reply protocol.RestoreClaimReply) error {
	if reply.Taken == "id" || reply.Taken == "name" {
		return restoreClaimTaken{reply.Taken, reply.Refusal}
	}
	return clusterVMPlacementRefusal(reply.Refusal)
}

// agreeRestoreClaim asks every other host of the cluster, master or member, whether a restore's
// VM ID, name and MAC addresses are free there, all at once. A host that cannot be connected to is
// skipped: a host that is down is not restoring. So is a host that accepted the connection but
// gave no answer within clusterPeerClientTimeout: it is hung, and the restore does not wait for
// it. Such a host may use the claim's MAC addresses, so all of them are returned as taken. A host
// that answered with an error is not skipped: the restore waits and asks again on its next drive.
// It returns a refusal, or the addresses to replace.
func agreeRestoreClaim(ctx context.Context, s *Store, spec protocol.VMCreateSpec, operationID string) (map[string]bool, error) {
	claim := protocol.RestoreClaim{OperationID: operationID, VMID: spec.ID, Name: spec.Name}
	for i, nic := range spec.NICs {
		claim.MACs = append(claim.MACs, strings.ToLower(protocol.NICMAC(spec.ID, i, nic)))
	}
	return askRestorePeers(ctx, s, claim)
}

func askRestorePeers(ctx context.Context, s *Store, claim protocol.RestoreClaim) (map[string]bool, error) {
	membership, err := Membership(s)
	if err != nil {
		return nil, err
	}
	replies := make([]protocol.RestoreClaimReply, len(membership.Members))
	failures := make([]error, len(membership.Members))
	silent := make([]bool, len(membership.Members))
	var wg sync.WaitGroup
	for i, member := range membership.Members {
		if member.HostID == s.State.HostID || member.Status != "ready" {
			continue
		}
		wg.Go(func() {
			var err error
			replies[i], err = askRestoreClaim(ctx, s, member, claim)
			var unreachable restoreClaimUnreachable
			var timeout interface{ Timeout() bool }
			switch {
			case errors.As(err, &unreachable):
				log.Printf("restore %s goes ahead without host %s: %v", claim.OperationID, member.HostID, err)
			case errors.As(err, &timeout) && timeout.Timeout():
				silent[i] = true
				log.Printf("restore %s goes ahead without host %s, which did not answer in time: %v", claim.OperationID, member.HostID, err)
			case err != nil:
				failures[i] = fmt.Errorf("host %s did not answer the check of the VM's identity and addresses (%v); Core asks again", cmp.Or(member.Hostname, member.HostID), err)
			}
		})
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err // Core is stopping: the hosts did not answer, so nothing is agreed
	}
	if err := errors.Join(failures...); err != nil {
		return nil, err
	}
	taken := map[string]bool{}
	if slices.Contains(silent, true) {
		for _, mac := range claim.MACs {
			taken[mac] = true
		}
	}
	for _, reply := range replies {
		if reply.Refusal != "" {
			return nil, claimRefusal(reply)
		}
		for _, mac := range reply.MACs {
			taken[strings.ToLower(mac)] = true
		}
	}
	return taken, nil
}

// withdrawRestoreClaim tells every other host it reaches to give up an accepted claim.
func withdrawRestoreClaim(ctx context.Context, s *Store, spec protocol.VMCreateSpec, operationID string) {
	membership, err := Membership(s)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	claim := protocol.RestoreClaim{OperationID: operationID, VMID: spec.ID, Name: spec.Name, Withdraw: true}
	var wg sync.WaitGroup
	for _, member := range membership.Members {
		if member.HostID != s.State.HostID && member.Status == "ready" {
			wg.Go(func() { _, _ = askRestoreClaim(ctx, s, member, claim) })
		}
	}
	wg.Wait()
}

// confirmRestoreClaim confirms an agreed claim of operationID by saving it: a restore moves its run
// to writing, a clone marks its claim confirmed. A claim another host's restore took meanwhile is
// refused; each interface whose address is taken, here or by a host's answer, gets the new address
// the operation gives it instead.
func confirmRestoreClaim(s *Store, operationID string, spec *protocol.VMCreateSpec, taken map[string]bool, save func(protocol.VMCreateSpec) error) error {
	return confirmRestoreMACs(s, operationID, spec, taken, nil, save)
}

func confirmRestoreMACs(s *Store, operationID string, spec *protocol.VMCreateSpec, taken, kept map[string]bool, save func(protocol.VMCreateSpec) error) error {
	restoreAdmissionMu.Lock()
	defer restoreAdmissionMu.Unlock()
	key := s.dir + "\x00" + operationID
	loss := restoreClaimLosses[key]
	if loss.Refusal != "" {
		return claimRefusal(loss)
	}
	for _, mac := range loss.MACs {
		taken[mac] = true
	}
	// The spec changes only once the confirmation is saved, and the loss is kept until then.
	next := *spec
	next.NICs = slices.Clone(spec.NICs)
	for i, nic := range next.NICs {
		mac := strings.ToLower(protocol.NICMAC(next.ID, i, nic))
		if taken[mac] && !kept[mac] {
			_, next.NICs[i].MAC = nicSeed(next.ID, operationID, i)
		}
	}
	if err := save(next); err != nil {
		return err
	}
	delete(restoreClaimLosses, key)
	*spec = next
	return nil
}

// restoreClaimUnreachable is a host that could not be connected to: it has no address yet, or its
// peer port could not be reached at all (refused, no route, no DNS answer, connect timeout).
type restoreClaimUnreachable struct{ error }

// askRestoreClaim posts a claim to one host over the cluster peer channel. Tests replace it.
var askRestoreClaim = func(ctx context.Context, s *Store, member protocol.ClusterMember, claim protocol.RestoreClaim) (protocol.RestoreClaimReply, error) {
	var reply protocol.RestoreClaimReply
	if member.PeerOrigin == "" {
		return reply, restoreClaimUnreachable{errors.New("the host has no peer address yet")}
	}
	// A client this host cannot build is a fault of its own identity, not of the other host.
	client, err := clusterTransferClient(s, member.PeerOrigin, member.HostID)
	if err != nil {
		return reply, err
	}
	defer client.CloseIdleConnections()
	body, err := json.Marshal(claim)
	if err != nil {
		return reply, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(member.PeerOrigin, "/")+clusterRestoreClaimPath, bytes.NewReader(body))
	if err != nil {
		return reply, err
	}
	req.Header.Set("Content-Type", "application/json")
	// A host whose peer port accepted the connection is running, whatever fails after that: its
	// TLS handshake, its certificate or its answer.
	var connected atomic.Bool
	req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{ConnectDone: func(_, _ string, err error) {
		if err == nil {
			connected.Store(true)
		}
	}}))
	response, err := client.Do(req)
	if err != nil && !connected.Load() {
		return reply, restoreClaimUnreachable{err}
	} else if err != nil {
		return reply, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		message, _ := io.ReadAll(io.LimitReader(response.Body, 512))
		return reply, fmt.Errorf("HTTP %d: %s", response.StatusCode, strings.TrimSpace(string(message)))
	}
	return reply, json.NewDecoder(io.LimitReader(response.Body, 1<<16)).Decode(&reply)
}

// serveRestoreClaim answers another host's restore claim. Any ready member may ask.
func serveRestoreClaim(s *Store, w http.ResponseWriter, r *http.Request) {
	member, err := authenticateClusterMember(s, r)
	if err != nil {
		http.Error(w, "restore claim peer rejected", http.StatusUnauthorized)
		return
	}
	if err := clearClusterHostPoweredOff(s, member.HostID); err != nil {
		http.Error(w, "this host could not record that the asking host is running", http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16))
	var claim protocol.RestoreClaim
	if decoder.Decode(&claim) != nil || claim.Valid() != nil {
		http.Error(w, "invalid restore claim", http.StatusBadRequest)
		return
	}
	if claim.Withdraw {
		restoreAdmissionMu.Lock()
		if accepted, ok := restoreClaimsAccepted[s.dir+"\x00"+claim.OperationID]; ok && accepted.hostID == member.HostID {
			delete(restoreClaimsAccepted, s.dir+"\x00"+claim.OperationID)
		}
		restoreAdmissionMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protocol.RestoreClaimReply{})
		return
	}
	reply, err := answerRestoreClaim(r.Context(), s, member.HostID, claim)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(reply)
}

// answerRestoreClaim checks another host's claim against this host's VMs, its copy of the cluster
// records and the unsettled restores it knows of, one at a time with its own admissions. A VM or a
// confirmed restore refuses the ID or name and names the MAC addresses it uses. A restore of this
// host's own that has not confirmed its claim yet gives way to a host with a lower host ID: it
// loses its ID or name, or the shared addresses, and the claim is accepted. Otherwise it refuses.
func answerRestoreClaim(ctx context.Context, s *Store, from string, claim protocol.RestoreClaim) (protocol.RestoreClaimReply, error) {
	restoreAdmissionMu.Lock()
	defer restoreAdmissionMu.Unlock()
	var reply protocol.RestoreClaimReply
	for i := range claim.MACs {
		claim.MACs[i] = strings.ToLower(claim.MACs[i])
	}
	records, _, _, err := localClusterVMRecords(s)
	if err != nil {
		return reply, err
	}
	managed, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).Applied(ctx)
	if !managedVMChecksReady(checks) {
		return reply, errors.New("this host's VM records are unavailable")
	}
	runs, err := listClusterBackupRuns(s)
	if err != nil {
		return reply, err
	}
	membership, err := Membership(s)
	if err != nil {
		return reply, err
	}
	hostname := func(hostID string) string {
		if member, ok := clusterMemberByID(membership, hostID); ok && member.Hostname != "" {
			return member.Hostname
		}
		return hostID
	}
	type holder struct {
		spec      protocol.VMCreateSpec
		restoreOn string // the host of an unsettled restore; empty for a VM
		pending   string // this host's own restore whose claim is not confirmed yet
	}
	var holders []holder
	for _, record := range withoutOwnDeletedVMs(s, records, managed) {
		holders = append(holders, holder{spec: record.Spec})
	}
	for _, vm := range append(managed.VMs, localVMAdmissionsOf(s)...) {
		holders = append(holders, holder{spec: vm})
	}
	for _, run := range runs {
		// The master also holds its members' reported restores. Only a confirmed one counts: the
		// asking host asks that member itself about one that is not.
		var vm protocol.VMCreateSpec
		confirmed := restoreConfirmed(run)
		if !restoreBackupCommand(run.Kind) || run.OperationID == claim.OperationID || run.Status != "pending" && run.Status != "needs_attention" ||
			!confirmed && run.HostID != s.State.HostID || !restoreHostCurrent(membership, run.HostID) || json.Unmarshal(run.AdmittedSpec, &vm) != nil {
			continue
		}
		h := holder{spec: vm, restoreOn: hostname(run.HostID)}
		if !confirmed {
			h.pending = run.OperationID
		}
		holders = append(holders, h)
	}
	for op, clone := range cloneClaims(s) {
		if op == claim.OperationID || !restoreHostCurrent(membership, clone.Sender) {
			continue
		}
		h := holder{spec: clone.Spec, restoreOn: hostname(s.State.HostID)}
		if !clone.Confirmed {
			h.pending = op
		}
		holders = append(holders, h)
	}
	gives := s.State.HostID > from
	losses := map[string]protocol.RestoreClaimReply{}
	for _, h := range holders {
		refusal, macs := restoreClaimClash(h.spec, h.restoreOn, claim)
		field := "name"
		if h.spec.ID == claim.VMID {
			field = "id"
		}
		switch {
		case refusal == "" && len(macs) == 0:
		case h.pending != "" && gives:
			loss := losses[h.pending]
			if refusal != "" {
				loss.Taken = field
				loss.Refusal, _ = restoreClaimClash(protocol.VMCreateSpec{ID: claim.VMID, Name: claim.Name}, hostname(from),
					protocol.RestoreClaim{VMID: h.spec.ID, Name: h.spec.Name})
			}
			loss.MACs = append(loss.MACs, macs...)
			losses[h.pending] = loss
		case refusal != "":
			return protocol.RestoreClaimReply{Refusal: refusal, Taken: field}, nil
		default:
			reply.MACs = append(reply.MACs, macs...)
		}
	}
	// Only an accepted claim takes anything from this host's own restores.
	restoreClaimsAccepted[s.dir+"\x00"+claim.OperationID] = acceptedRestoreClaim{claim: claim, hostID: from}
	for operationID, loss := range losses {
		key := s.dir + "\x00" + operationID
		held := restoreClaimLosses[key]
		held.Refusal = cmp.Or(held.Refusal, loss.Refusal)
		held.Taken = cmp.Or(held.Taken, loss.Taken)
		held.MACs = append(held.MACs, loss.MACs...)
		restoreClaimLosses[key] = held
	}
	return reply, nil
}

func restoreClaimRuns(s *Store, membership protocol.ClusterMembership) ([]protocol.BackupRun, error) {
	runs, err := listClusterBackupRuns(s)
	if err != nil {
		return nil, err
	}
	if membership.MasterHostID != s.State.HostID {
		// A member's run store is the record of its own restores, and only of those; its replica of
		// the master's history has the others'. An unreadable replica only keeps accepted claims
		// held longer, so it refuses nothing.
		runs = slices.DeleteFunc(runs, func(run protocol.BackupRun) bool { return run.HostID != s.State.HostID })
		if recorded, _, err := replicaBackupHistory(s, membership); err == nil {
			for _, run := range recorded {
				if run.HostID != s.State.HostID {
					runs = append(runs, run)
				}
			}
		}
	}
	return runs, nil
}

// restoreClaimRefusal refuses a new VM the master is about to record or a host admits locally, or a
// VM renamed or given new MAC addresses, whose ID, name or MAC address an unsettled restore as new
// or clone holds: a clone this host registers, a restore this host runs, one a member reported (on a member, another host's one its replica of
// the master's history shows), confirmed or not, or a claim this host accepted that no run shows admitted yet
// and no record holds as a VM, while the restore's host is still in the cluster. The caller holds restoreAdmissionMu, so a claim
// this host answers meanwhile sees the VM's record, and passes whether this master is still
// catching up (clusterMasterCatchingUp), read before it took clusterVMMu: until every member has
// reported its restores the answer is restoreClaimsUnavailable, as it is when the runs cannot be read.
func restoreClaimRefusal(s *Store, membership protocol.ClusterMembership, vm protocol.VMCreateSpec, catchingUp bool) error {
	if catchingUp {
		return restoreClaimsUnavailable{errors.New("the cluster master has just started and is still hearing from its hosts; try again shortly")}
	}
	runs, err := restoreClaimRuns(s, membership)
	if err != nil {
		return restoreClaimsUnavailable{err}
	}
	candidate := protocol.RestoreClaim{VMID: vm.ID, Name: vm.Name}
	for i, nic := range vm.NICs {
		candidate.MACs = append(candidate.MACs, strings.ToLower(protocol.NICMAC(vm.ID, i, nic)))
	}
	hostname := func(hostID string) string {
		member, _ := clusterMemberByID(membership, hostID)
		return cmp.Or(member.Hostname, hostID)
	}
	type holder struct {
		spec protocol.VMCreateSpec
		host string
	}
	var holders []holder
	listed := map[string]bool{}
	for _, run := range runs {
		if !restoreBackupCommand(run.Kind) {
			continue
		}
		// A run reported before its admission holds its VM ID only; an accepted claim stays until
		// the run shows what it was admitted with, or settles.
		spec := protocol.VMCreateSpec{ID: run.NewVMID}
		listed[run.OperationID] = listed[run.OperationID] || run.AdmittedSpec != nil || backupRunSettled(run.Status)
		if !backupRunSettled(run.Status) && restoreHostCurrent(membership, run.HostID) &&
			(run.AdmittedSpec == nil || json.Unmarshal(run.AdmittedSpec, &spec) == nil) {
			holders = append(holders, holder{spec, hostname(run.HostID)})
		}
	}
	var recorded map[string]clusterVMRecord
	for key, accepted := range restoreClaimsAccepted {
		if !strings.HasPrefix(key, s.dir+"\x00") {
			continue
		}
		if recorded == nil {
			recorded = recordedClusterVMs(s, membership)
		}
		if _, held := recorded[accepted.claim.VMID]; held || listed[accepted.claim.OperationID] || !restoreHostCurrent(membership, accepted.hostID) {
			delete(restoreClaimsAccepted, key)
			continue
		}
		if accepted.claim.VMID == vm.ID {
			continue // the claim's own VM, being recorded
		}
		spec := protocol.VMCreateSpec{ID: accepted.claim.VMID, Name: accepted.claim.Name}
		for _, mac := range accepted.claim.MACs {
			spec.NICs = append(spec.NICs, protocol.VMNIC{MAC: mac})
		}
		holders = append(holders, holder{spec, hostname(accepted.hostID)})
	}
	for _, clone := range cloneClaims(s) {
		if restoreHostCurrent(membership, clone.Sender) {
			holders = append(holders, holder{clone.Spec, hostname(s.State.HostID)})
		}
	}
	for _, h := range holders {
		refusal, macs := restoreClaimClash(h.spec, h.host, candidate)
		if refusal == "" && len(macs) != 0 {
			refusal = "MAC address " + macs[0] + " is used by a restore in progress on " + h.host
		}
		if refusal != "" {
			return errors.New(refusal)
		}
	}
	return nil
}

// recordedClusterVMs is this host's copy of the cluster's VM records: the master's own, read from
// its saved file, as the caller may hold clusterVMMu, or a member's verified replica. An accepted
// claim whose VM they hold is no longer needed: the VM holds its name and addresses itself. Records
// that cannot be read hold nothing, so the claims stay.
func recordedClusterVMs(s *Store, membership protocol.ClusterMembership) map[string]clusterVMRecord {
	records := map[string]clusterVMRecord{}
	if membership.MasterHostID == s.State.HostID {
		if state, err := loadClusterVMs(s); err == nil {
			records = state.VMs
		}
	} else if replica := verifiedClusterReplica(s, membership); replica != nil {
		_ = json.Unmarshal(replica.Replica.VMs, &records)
	}
	return records
}

// restoreClaimsChanged reports an edit that changes what a restore claim can hold: the VM's name
// or one of its MAC addresses.
func restoreClaimsChanged(previous, next protocol.VMCreateSpec) bool {
	macs := func(vm protocol.VMCreateSpec) []string {
		var out []string
		for i, nic := range vm.NICs {
			out = append(out, strings.ToLower(protocol.NICMAC(vm.ID, i, nic)))
		}
		slices.Sort(out)
		return out
	}
	return previous.Name != next.Name || !slices.Equal(macs(previous), macs(next))
}

// restoreClaimClash says what a claim shares with spec, which a VM holds or, when restoreOn names
// its host, an unsettled restore: a refusal for its ID or name, and the MAC addresses.
func restoreClaimClash(spec protocol.VMCreateSpec, restoreOn string, claim protocol.RestoreClaim) (string, []string) {
	var refusal string
	switch {
	case spec.ID == claim.VMID && restoreOn == "":
		refusal = "VM ID " + claim.VMID + " is already used in the cluster"
	case spec.ID == claim.VMID:
		refusal = "another restore on " + restoreOn + " is already using VM ID " + claim.VMID
	case spec.Name == claim.Name && restoreOn == "":
		refusal = "the name " + claim.Name + " is already used by another VM in the cluster; choose another name"
	case spec.Name == claim.Name:
		refusal = "another restore on " + restoreOn + " is already using the name " + claim.Name + "; choose another name"
	}
	var macs []string
	for i, nic := range spec.NICs {
		if mac := strings.ToLower(protocol.NICMAC(spec.ID, i, nic)); slices.Contains(claim.MACs, mac) {
			macs = append(macs, mac)
		}
	}
	return refusal, macs
}
