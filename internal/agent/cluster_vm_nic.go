// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

type clusterVMNICAdmission struct {
	OperationID string                `json:"operation_id"`
	Request     protocol.VMCreateSpec `json:"request"`
	Normalized  protocol.VMCreateSpec `json:"normalized"`
}

// clusterNICRefusal fences a rejected operation ID even if an earlier request is still in flight.
type clusterNICRefusal = protocol.ClusterNICRefusal

type nicInputRefusal string

func (r nicInputRefusal) Error() string { return string(r) }

type nicAdmissionRefusal struct{ receipt clusterNICRefusal }

func (r nicAdmissionRefusal) Error() string { return r.receipt.Reason }

// localVMRefusal is a refusal by admitLocalClusterVM: this host admitted the operation itself, so
// no master holds a reservation of it, and the refusal needs no master to settle.
type localVMRefusal struct{ error }

func (r localVMRefusal) Unwrap() error { return r.error }

// clusterVMFirstAttempt marks the run of a VM create or change whose request this host saved in
// that run, so no earlier request of the operation can still reach a master. asked lists the
// masters this run asked, itself included while it was the master. A refusal is final without
// being recorded on every host only where no other master could still hold the request.
type clusterVMFirstAttempt struct{ asked []string }

func (a *clusterVMFirstAttempt) ask(master string) {
	if a != nil && !slices.Contains(a.asked, master) {
		a.asked = append(a.asked, master)
	}
}

// settlesOn reports whether master may refuse the operation unrecorded: no other master was asked.
func (a *clusterVMFirstAttempt) settlesOn(master string) bool {
	return a != nil && !slices.ContainsFunc(a.asked, func(asked string) bool { return asked != master })
}

type clusterVMFirstAttemptKey struct{}

func withClusterVMFirstAttempt(ctx context.Context) context.Context {
	return context.WithValue(ctx, clusterVMFirstAttemptKey{}, &clusterVMFirstAttempt{})
}

func clusterVMFirstAttemptOf(ctx context.Context) *clusterVMFirstAttempt {
	attempt, _ := ctx.Value(clusterVMFirstAttemptKey{}).(*clusterVMFirstAttempt)
	return attempt
}

// firstAttemptNICRefusal is the master's refusal of an operation's first attempt, not recorded:
// a reservation or refusal the master already holds for the operation still takes the recorded path.
func firstAttemptNICRefusal(s *Store, operationID, reason string) (clusterNICRefusal, bool) {
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	state, err := loadClusterVMs(s)
	if err != nil {
		return clusterNICRefusal{}, false
	}
	if _, refused := state.NICRefusals[operationID]; refused || nicOperationAccepted(state, operationID) {
		return clusterNICRefusal{}, false
	}
	return clusterNICRefusal{OperationID: operationID, Reason: reason}, true
}

// decodeFirstAttemptRefusal reads the master's unrecorded refusal of a request sent as a first attempt.
func decodeFirstAttemptRefusal(body []byte, vmID, action, operationID string) error {
	var reply clusterVMRequest
	if json.Unmarshal(body, &reply) != nil || reply.RefusalReason == "" || reply.NICRefusal != nil ||
		reply.VMID != vmID || reply.Action != action || reply.OperationID != operationID {
		return nil
	}
	return nicAdmissionRefusal{receipt: clusterNICRefusal{OperationID: operationID, Reason: reply.RefusalReason}}
}

func confirmNICAdmissionRefusal(ctx context.Context, s *Store, command protocol.Command, failure error) error {
	if command.VM == nil || !command.NormalizeNICs || (command.Kind != "vm-create" && command.Kind != "vm-update") {
		return failure
	}
	if errors.As(failure, new(localVMRefusal)) {
		return nicAdmissionRefusal{receipt: clusterNICRefusal{Reason: placementError(failure)}}
	}
	membership, err := Membership(s)
	if err != nil {
		return err
	}
	if membership.MasterHostID == s.State.HostID {
		return localNICInputRefusal(ctx, s, command.OperationID, command.Kind, *command.VM, failure)
	}
	if attempt := clusterVMFirstAttemptOf(ctx); attempt != nil && len(attempt.asked) == 0 {
		reason := placementError(failure)
		if clusterMasterUnreachable(failure) {
			reason = "The cluster master cannot be reached; try again once it is back."
		}
		return nicAdmissionRefusal{receipt: clusterNICRefusal{OperationID: command.OperationID, Reason: reason}}
	}
	master, err := ClusterMasterURL(s)
	if err != nil {
		return err
	}
	client, err := ClusterPeerClient(s, master)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	body, _ := json.Marshal(clusterVMRequest{VMID: command.VM.ID, Action: "nic-refuse", Create: command.Kind == "vm-create", OperationID: command.OperationID, VM: command.VM, NormalizeNICs: true, RefusalReason: placementError(failure)})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(master, "/")+clusterVMPath+command.VM.ID, strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	body, _ = io.ReadAll(io.LimitReader(response.Body, clusterVMSnapshotHistoryRequestLimit))
	if response.StatusCode == http.StatusConflict {
		if refusal := decodeNICInputRefusal(body, s.State.HostID, command.VM.ID, command.OperationID, command.Kind, *command.VM); refusal != nil {
			return refusal
		}
	}
	return errors.New("cluster master did not confirm VM admission refusal: " + placementError(errors.New(string(body))))
}

func confirmNICInputRefusal(ctx context.Context, s *Store, owner, operationID, kind string, request protocol.VMCreateSpec, reason string) (clusterNICRefusal, error) {
	receipt, err := recordNICRefusal(s, owner, operationID, kind, request, reason)
	if err != nil {
		return clusterNICRefusal{}, err
	}
	if err := confirmNICRefusalReplica(ctx, s, receipt); err != nil {
		return clusterNICRefusal{}, err
	}
	return receipt, nil
}

func writeNICInputRefusal(w http.ResponseWriter, r *http.Request, s *Store, owner string, request clusterVMRequest, reason string) {
	if request.RequestVM == nil {
		http.Error(w, "VM NIC refusal has no original request", http.StatusConflict)
		return
	}
	if request.FirstAttempt {
		if receipt, ok := firstAttemptNICRefusal(s, request.OperationID, reason); ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(clusterVMRequest{VMID: request.VMID, Action: request.Action, OperationID: request.OperationID, RefusalReason: receipt.Reason})
			return
		}
	}
	kind := "vm-create"
	if request.Action == "update-reserve" {
		kind = "vm-update"
	}
	receipt, err := confirmNICInputRefusal(r.Context(), s, owner, request.OperationID, kind, *request.RequestVM, reason)
	if err != nil {
		http.Error(w, "the refusal is not on every host yet; Core settles it on its own", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(clusterVMRequest{VMID: request.VMID, Action: request.Action, OperationID: request.OperationID, NICRefusal: &receipt, NICRefusalReplicated: true})
}

func decodeNICInputRefusal(body []byte, owner, vmID, operationID, kind string, raw protocol.VMCreateSpec) error {
	var reply clusterVMRequest
	action := "define"
	if kind == "vm-update" {
		action = "update-reserve"
	}
	if json.Unmarshal(body, &reply) != nil || !reply.NICRefusalReplicated || reply.NICRefusal == nil || reply.Action != action || reply.VMID != vmID || reply.OperationID != operationID ||
		reply.NICRefusal.OperationID != operationID || reply.NICRefusal.OwnerHostID != owner || reply.NICRefusal.Kind != kind || !reflect.DeepEqual(reply.NICRefusal.Request, raw) || validateNICRefusals(map[string]clusterNICRefusal{operationID: *reply.NICRefusal}) != nil {
		return nil
	}
	return nicAdmissionRefusal{receipt: *reply.NICRefusal}
}

func definitiveNICRefusal(err error) (string, bool) {
	var input nicInputRefusal
	if errors.As(err, &input) {
		return input.Error(), true
	}
	return "", false
}

func localNICInputRefusal(ctx context.Context, s *Store, operationID, kind string, raw protocol.VMCreateSpec, failure error) error {
	if clusterVMFirstAttemptOf(ctx).settlesOn(s.State.HostID) {
		if receipt, ok := firstAttemptNICRefusal(s, operationID, placementError(failure)); ok {
			return nicAdmissionRefusal{receipt: receipt}
		}
	}
	// The refusal writer atomically checks that this operation has no accepted reservation.
	receipt, err := confirmNICInputRefusal(ctx, s, s.State.HostID, operationID, kind, raw, placementError(failure))
	if err != nil {
		return err
	}
	return nicAdmissionRefusal{receipt: receipt}
}

func validateNICRefusals(refusals map[string]clusterNICRefusal) error {
	for id, refusal := range refusals {
		if id != refusal.OperationID || refusal.Valid() != nil {
			return errors.New("invalid VM NIC refusal receipt")
		}
	}
	return nil
}

func recordNICRefusal(s *Store, owner, operationID, kind string, request protocol.VMCreateSpec, reason string) (clusterNICRefusal, error) {
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	peer, err := loadClusterPeer(s)
	if err != nil || peer.Membership.Valid() != nil || peer.Membership.MasterHostID != s.State.HostID || clusterAuthorityWritable(peer) != nil {
		return clusterNICRefusal{}, errors.New("cluster VM authority is unavailable")
	}
	member, ok := clusterMemberByID(peer.Membership, owner)
	if !ok || member.Status != "ready" || member.Generation != peer.Membership.Generation || request.HostID != owner || request.ClusterID != peer.Membership.ClusterID {
		return clusterNICRefusal{}, errors.New("NIC refusal owner is not a current member")
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		return clusterNICRefusal{}, err
	}
	if prior, exists := state.NICRefusals[operationID]; exists {
		if prior.OwnerHostID != owner || prior.Kind != kind || !reflect.DeepEqual(prior.Request, request) {
			return clusterNICRefusal{}, errors.New("NIC operation ID has different input")
		}
		return prior, nil
	}
	if nicOperationAccepted(state, operationID) {
		return clusterNICRefusal{}, errors.New("NIC operation already has an accepted reservation")
	}
	receipt := clusterNICRefusal{OperationID: operationID, OwnerHostID: owner, Kind: kind, Request: request, Reason: reason}
	if state.NICRefusals == nil {
		state.NICRefusals = map[string]clusterNICRefusal{}
	}
	state.NICRefusals[operationID] = receipt
	if err := validateNICRefusals(state.NICRefusals); err != nil {
		return clusterNICRefusal{}, err
	}
	if err := clusterNICRefusalReplicaFits(s, peer.Membership, state); err != nil {
		return clusterNICRefusal{}, err
	}
	if err := saveClusterVMs(s, state); err != nil {
		return clusterNICRefusal{}, err
	}
	return receipt, nil
}

func validateNICAdmissions(record clusterVMRecord) error {
	if len(record.NICAdmissions) > 10000 {
		return errors.New("VM NIC reservation journal exceeds its limit")
	}
	operations := map[string]bool{}
	for _, admission := range record.NICAdmissions {
		if !validClusterVMUpdateOperation(admission.OperationID) || operations[admission.OperationID] || admission.Request.ID != record.VMID || admission.Normalized.ID != record.VMID ||
			protocol.ValidateVMSpec(admission.Request) != nil || protocol.ValidateVMSpec(admission.Normalized) != nil || len(admission.Request.NICs) != len(admission.Normalized.NICs) {
			return errors.New("invalid VM NIC reservation receipt")
		}
		operations[admission.OperationID] = true
		copy := admission.Request
		copy.NICs = slices.Clone(admission.Request.NICs)
		if record.PendingUpdate != nil && record.PendingUpdate.OperationID == admission.OperationID &&
			reflect.DeepEqual(admission.Request.NICs, admission.Normalized.NICs) &&
			slices.ContainsFunc(admission.Request.NICs, func(n protocol.VMNIC) bool { return n.ID == "" }) {
			if !reflect.DeepEqual(admission.Request, admission.Normalized) {
				return errors.New("VM NIC reservation changes unrelated fields")
			}
			continue
		}
		seen := map[string]bool{}
		for i, nic := range admission.Normalized.NICs {
			raw := admission.Request.NICs[i]
			// A request keeps the MAC it asked for.
			seedID, seedMAC := nicSeed(admission.Request.ID, admission.OperationID, i)
			if !uuidLike(nic.ID) || nic.ID != strings.ToLower(nic.ID) || nic.MAC == "" || seen[nic.ID] || (raw.ID != "" && (raw.ID != nic.ID || raw.MAC == "")) ||
				(raw.MAC != "" && raw.MAC != nic.MAC) {
				return errors.New("invalid VM NIC reservation receipt")
			}
			if raw.ID == "" {
				if nic.ID != seedID || (raw.MAC == "" && nic.MAC != seedMAC) {
					return errors.New("invalid VM NIC reservation allocation")
				}
			}
			seen[nic.ID] = true
			copy.NICs[i].ID, copy.NICs[i].MAC = nic.ID, nic.MAC
		}
		if !reflect.DeepEqual(copy, admission.Normalized) {
			return errors.New("VM NIC reservation changes unrelated fields")
		}
	}
	return nil
}

func normalizeClusterVMRequest(s *Store, request protocol.VMCreateSpec, previous *protocol.VMCreateSpec, operationID string, create bool) (protocol.VMCreateSpec, error) {
	if err := protocol.ValidateVMSpec(request); err != nil {
		return request, nicInputRefusal(err.Error())
	}
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	state, err := loadClusterVMs(s)
	if err != nil {
		return request, err
	}
	if refusal, exists := state.NICRefusals[operationID]; exists {
		if refusal.OwnerHostID != request.HostID || !reflect.DeepEqual(refusal.Request, request) {
			return request, errors.New("NIC operation ID has different input")
		}
		return request, nicInputRefusal(refusal.Reason)
	}
	record, exists := state.VMs[request.ID]
	for _, admission := range record.NICAdmissions {
		if admission.OperationID == operationID {
			if !reflect.DeepEqual(admission.Request, request) {
				return request, errors.New("NIC reservation operation has different input")
			}
			return admission.Normalized, nil
		}
	}
	if create && exists {
		return request, nicInputRefusal("VM identity is already reserved")
	}
	if !create && (previous == nil || (exists && !clusterVMRecordMatchesSpec(record, *previous))) {
		return request, nicInputRefusal("NIC update needs the current durable VM definition")
	}
	normalized, err := normalizeVMNICs(request, previous, operationID)
	if err != nil {
		return request, nicInputRefusal(err.Error())
	}
	return normalized, nil
}

// recordNICAdmission keeps the receipt only while its operation can still be replayed, and
// proves the replicated authority can hold it before the caller saves. The caller holds the
// VM and peer locks.
func recordNICAdmission(s *Store, membership protocol.ClusterMembership, state *clusterVMState, record *clusterVMRecord, operationID string, request, normalized protocol.VMCreateSpec) error {
	for _, prior := range record.NICAdmissions {
		if prior.OperationID == operationID {
			if !reflect.DeepEqual(prior.Request, request) || !reflect.DeepEqual(prior.Normalized, normalized) {
				return errors.New("NIC reservation operation has different input")
			}
			return nil
		}
	}
	if len(record.NICAdmissions) >= 10000 {
		return errors.New("VM NIC reservation journal is full")
	}
	record.NICAdmissions = append(record.NICAdmissions, clusterVMNICAdmission{OperationID: operationID, Request: request, Normalized: normalized})
	if err := validateNICAdmissions(*record); err != nil {
		return err
	}
	state.VMs[record.VMID] = *record
	return clusterNICRefusalReplicaFits(s, membership, *state)
}

// dropNICAdmission forgets a settled update's receipt: the owner's journal answers a retry of
// that operation, so only the create and a pending update keep one.
func dropNICAdmission(record *clusterVMRecord, operationID string) {
	if operationID != record.CreateOperationID {
		record.NICAdmissions = slices.DeleteFunc(record.NICAdmissions, func(a clusterVMNICAdmission) bool { return a.OperationID == operationID })
	}
}

func verifyNormalizedNICClaims(ctx context.Context, s *Store, membership protocol.ClusterMembership, operationID string, request, normalized protocol.VMCreateSpec, previous *protocol.VMCreateSpec, targetNetworks []protocol.NetworkRegistration) error {
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return err
	}
	for _, prior := range state.VMs[request.ID].NICAdmissions {
		if prior.OperationID == operationID {
			if !reflect.DeepEqual(prior.Request, request) || !reflect.DeepEqual(prior.Normalized, normalized) {
				return errors.New("NIC reservation operation has different input")
			}
			record := state.VMs[request.ID]
			if (record.CreateOperationID == operationID && reflect.DeepEqual(record.Spec, normalized)) ||
				(record.PendingUpdate != nil && record.PendingUpdate.OperationID == operationID && reflect.DeepEqual(record.PendingUpdate.Next, normalized)) ||
				reflect.DeepEqual(record.Spec, normalized) {
				return nil // Only a committed or pending exact definition still holds these claims.
			}
			return errors.New("NIC reservation no longer holds this definition's address claims")
		}
	}
	return observeClusterMACClaims(ctx, s, membership, operationID, normalized, previous, targetNetworks)
}

func clusterVMUpdatePreservesNICClaims(s *Store, previous, next *protocol.VMCreateSpec) bool {
	if previous == nil || next == nil || !protocol.VMNICClaimsEqual(*previous, *next) {
		return false
	}
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	state, err := loadClusterVMs(s)
	return err == nil && clusterVMRecordMatchesSpec(state.VMs[next.ID], *previous)
}

// requireNormalizedNICAdmission refuses a definition that adds or changes NIC identities
// without cluster admission. Adapter settings and other edits retaining the same
// ordered NIC claims have no new identity or address to admit.
func requireNormalizedNICAdmission(record clusterVMRecord, next protocol.VMCreateSpec, normalized bool) error {
	if normalized || protocol.VMNICClaimsEqual(record.Spec, next) {
		return nil
	}
	for _, spec := range []protocol.VMCreateSpec{record.Spec, next} {
		for _, nic := range spec.NICs {
			if nic.ID != "" {
				return errors.New("VM network interface changes need cluster admission")
			}
		}
	}
	return nil
}

// nicSeed derives an unassigned NIC's identity and default MAC from the VM, the operation and
// the NIC's position, so a lost-reply retry and a stored receipt agree without a second record.
func nicSeed(vmID, operationID string, index int) (id, mac string) {
	seed := sha256.Sum256([]byte(vmID + "\x00" + operationID + fmt.Sprintf("\x00nic:%d", index)))
	seed[6], seed[8] = seed[6]&15|0x40, seed[8]&63|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", seed[:4], seed[4:6], seed[6:8], seed[8:10], seed[10:16]), net.HardwareAddr(append([]byte{0x02}, seed[16:21]...)).String()
}

// normalizeVMNICs produces the same proposed identities on a lost-reply retry.
// Admission persists the raw request and this result together before native effects.
func normalizeVMNICs(request protocol.VMCreateSpec, previous *protocol.VMCreateSpec, operationID string) (protocol.VMCreateSpec, error) {
	out := request
	if operationID == "" || request.ID == "" {
		return out, errors.New("NIC normalization needs a VM and operation identity")
	}
	out.NICs = slices.Clone(request.NICs)
	existing := map[string]protocol.VMNIC{}
	legacy := false
	if previous != nil {
		for _, nic := range previous.NICs {
			if nic.ID == "" {
				legacy = true
			} else {
				existing[nic.ID] = nic
			}
		}
	}
	if legacy {
		if len(existing) != 0 || len(request.NICs) != len(previous.NICs) {
			return out, errors.New("save the stopped VM's unchanged interfaces to initialize NIC identity first")
		}
		before := *previous
		before.Revision, before.StartAfterCreate, before.NICs = request.Revision, request.StartAfterCreate, request.NICs
		metadataChanged := !reflect.DeepEqual(before, request)
		if metadataChanged && reflect.DeepEqual(previous.NICs, request.NICs) {
			return out, nil
		}
		current := map[string]protocol.VMNIC{}
		for i, nic := range previous.NICs {
			nic.MAC = protocol.NICMAC(previous.ID, i, nic)
			if _, duplicate := current[nic.MAC]; duplicate {
				return out, errors.New("legacy NIC identity is ambiguous")
			}
			current[nic.MAC] = nic
		}
		for _, nic := range request.NICs {
			old, found := current[nic.MAC]
			if !found || !reflect.DeepEqual(old, nic) {
				return out, errors.New("save the stopped VM's unchanged interfaces to initialize NIC identity first")
			}
			delete(current, nic.MAC)
		}
		if metadataChanged {
			return out, nil
		}
	}
	ids, macs := map[string]bool{}, map[string]bool{}
	for i := range out.NICs {
		nic := &out.NICs[i]
		if nic.ID != "" {
			if _, found := existing[nic.ID]; !found || previous == nil {
				return out, errors.New("NIC identity does not belong to the current VM definition")
			}
			if nic.MAC == "" {
				return out, errors.New("an existing NIC requires its explicit MAC address")
			}
		} else {
			id, mac := nicSeed(request.ID, operationID, i)
			nic.ID = id
			if nic.MAC == "" {
				nic.MAC = mac
			}
		}
		nic.MAC = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(nic.MAC), "-", ":"))
		mac, err := net.ParseMAC(nic.MAC)
		if err != nil || len(mac) != 6 || mac[0]&1 != 0 || nic.MAC == "00:00:00:00:00:00" || ids[nic.ID] || macs[nic.MAC] {
			return out, errors.New("NIC identities and nonzero unicast MAC addresses must be unique")
		}
		ids[nic.ID], macs[nic.MAC] = true, true
	}
	return out, nil
}

// clusterVMConflicts names, by VM, what the operator has to settle between hosts: another member
// that defines a VM with the same ID, or a MAC address another recorded VM also uses. Restores made
// while the master was away can leave either. It is worked out from the records and the members'
// last reports each time, so it clears once the copy is deleted or an address changes.
func clusterVMConflicts(state clusterVMState, members []protocol.ClusterMember) map[string]string {
	conflicts := map[string]string{}
	for _, member := range members {
		for _, vm := range state.Inventory[member.HostID].VMs {
			record, recorded := state.VMs[vm.ID]
			if !clusterVMInventoryMember(member) || !recorded || record.HostID == member.HostID || conflicts[vm.ID] != "" {
				continue
			}
			// The two hosts of a move define its VM until the move settles.
			if p := record.PendingMigration; p != nil && (member.HostID == p.SourceHostID || member.HostID == p.TargetHostID) {
				continue
			}
			conflicts[vm.ID] = fmt.Sprintf("host %s also has a VM with this ID; the cluster keeps this one, and that copy cannot start", cmp.Or(member.Hostname, member.HostID))
		}
	}
	holders := map[string][]string{}
	for id, record := range state.VMs {
		for i, nic := range record.Spec.NICs {
			mac := strings.ToLower(protocol.NICMAC(id, i, nic))
			if !slices.Contains(holders[mac], id) {
				holders[mac] = append(holders[mac], id)
			}
		}
	}
	for _, mac := range slices.Sorted(maps.Keys(holders)) {
		ids := holders[mac]
		slices.Sort(ids)
		for i, id := range ids {
			other := ids[(i+1)%len(ids)]
			if other != id && conflicts[id] == "" {
				conflicts[id] = fmt.Sprintf("MAC address %s is also used by VM %s; change one of them", mac, cmp.Or(state.VMs[other].Spec.Name, other))
			}
		}
	}
	return conflicts
}

// clusterNICClaimsRefusal runs under clusterVMMu with the final durable reservation.
// Committed and uncertain next definitions both retain their address claims.
// Only new claims can conflict, so existing duplicates don't block unchanged definitions.
func clusterNICClaimsRefusal(state clusterVMState, candidate protocol.VMCreateSpec) error {
	claims, own := map[string]bool{}, map[string]bool{}
	for id, record := range state.VMs {
		held := claims
		if id == candidate.ID {
			held = own
		}
		specs := []protocol.VMCreateSpec{record.Spec}
		if record.PendingUpdate != nil {
			specs = append(specs, record.PendingUpdate.Next)
		}
		if record.PendingRecoveryResultSpec != nil {
			specs = append(specs, *record.PendingRecoveryResultSpec)
		}
		for _, spec := range specs {
			for i, nic := range spec.NICs {
				held[strings.ToLower(protocol.NICMAC(spec.ID, i, nic))] = true
			}
		}
	}
	for i, nic := range candidate.NICs {
		mac := strings.ToLower(protocol.NICMAC(candidate.ID, i, nic))
		if claims[mac] && !own[mac] {
			return nicInputRefusal("MAC address is reserved by another cluster VM or pending recovery")
		}
	}
	return nil
}

func nicOperationAccepted(state clusterVMState, operationID string) bool {
	for _, record := range state.VMs {
		if record.CreateOperationID == operationID || (record.PendingUpdate != nil && record.PendingUpdate.OperationID == operationID) ||
			slices.ContainsFunc(record.NICAdmissions, func(accepted clusterVMNICAdmission) bool { return accepted.OperationID == operationID }) {
			return true
		}
	}
	return false
}
