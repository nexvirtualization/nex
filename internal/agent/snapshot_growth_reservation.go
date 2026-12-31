// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const (
	snapshotGrowthExecutionPath = "/api/v1/cluster/snapshot-growth/execution"
	snapshotGrowthStartHeader   = "Nex-Snapshot-Growth-Start"
	snapshotGrowthSequenceFile  = "snapshot-growth-sequence"
)

type snapshotGrowthExecution struct {
	VMID     string                      `json:"vm_id"`
	Token    string                      `json:"token"`
	Sequence uint64                      `json:"sequence"`
	Done     bool                        `json:"done,omitempty"`
	Start    *vmhost.SnapshotGrowthStart `json:"-"`
}

func (req snapshotGrowthExecution) valid() bool {
	token, err := hex.DecodeString(req.Token)
	return req.Sequence != 0 && uuidLike(req.VMID) && err == nil && len(token) == 32 && req.Token == strings.ToLower(req.Token) &&
		(req.Start == nil || !req.Done && validClusterVMUpdateOperation(req.Start.OperationID) && req.Start.Epoch != 0 && len(req.Start.SpecSHA256) == 64)
}

func serveSnapshotGrowthExecution(s *Store, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	owner, err := AuthenticateClusterPeer(s, r)
	if err != nil {
		http.Error(w, "peer rejected", http.StatusUnauthorized)
		return
	}
	var req snapshotGrowthExecution
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
	start := r.Header.Get(snapshotGrowthStartHeader)
	if err != nil || json.Unmarshal(data, &req) != nil ||
		start != "" && (len(start) > 1024 || json.Unmarshal([]byte(start), &req.Start) != nil || req.Start == nil) || !req.valid() {
		http.Error(w, "invalid snapshot growth reservation", http.StatusBadRequest)
		return
	}
	spec, err := snapshotGrowthExecutionOnMaster(r.Context(), s, owner, req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if req.Done {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(spec)
}

func snapshotGrowthExecutionOnMaster(ctx context.Context, s *Store, owner protocol.ClusterMember, req snapshotGrowthExecution) (protocol.VMCreateSpec, error) {
	spec, err := recordSnapshotGrowthExecution(ctx, s, owner, req)
	if err != nil {
		return spec, err
	}
	// A master loss must not erase an acknowledged hold while its member can still
	// extend or resume. Require the existing exact replica acknowledgements before granting it.
	deadline := time.Now().Add(clusterPushBusyWait)
	for {
		if err := pushRequiredClusterAuthorityReplicas(ctx, s, 8*time.Second); err != nil {
			return spec, fmt.Errorf("replicate snapshot growth execution: %w", err)
		}
		replica, digest, err := buildClusterAuthorityReplica(s)
		if err != nil {
			return protocol.VMCreateSpec{}, err
		}
		retry, verifyErr := verifySnapshotGrowthExecutionAcks(ctx, s, owner, req, replica, digest)
		if verifyErr == nil {
			return spec, nil
		}
		if !retry || time.Now().After(deadline) {
			return protocol.VMCreateSpec{}, verifyErr
		}
		select {
		case <-ctx.Done():
			return protocol.VMCreateSpec{}, verifyErr
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func verifySnapshotGrowthExecutionAcks(ctx context.Context, s *Store, owner protocol.ClusterMember, req snapshotGrowthExecution, replica protocol.ClusterAuthorityReplica, digest string) (bool, error) {
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterVMs(s)
	peer, peerErr := loadClusterPeer(s)
	r := state.VMs[req.VMID]
	if err != nil || peerErr != nil || ctx.Err() != nil || !snapshotGrowthAuthority(s, peer, owner.HostID) ||
		!clusterPeerMemberCurrent(peer.Membership, owner) {
		return false, errors.New("snapshot growth authority changed before acknowledgement")
	}
	if !reflect.DeepEqual(peer.Membership, replica.Membership) ||
		peer.AuthorityGeneration == 0 || peer.AuthorityDigest != digest {
		return true, errors.New("snapshot growth authority changed before acknowledgement")
	}
	for _, member := range peer.Membership.Members {
		off := !state.PoweredOff[member.HostID].IsZero() && !clusterHostPoweredOffInvalidatedLocked(s, member.HostID)
		if member.Status == "ready" && member.HostID != s.State.HostID && !off &&
			!clusterReplicaPostAckMatches(s, member.HostID, peer.AuthorityGeneration, digest) {
			return true, errors.New("snapshot growth replica acknowledgement is missing")
		}
	}
	if !req.Done && (r.HostID != owner.HostID || r.PendingSnapshotGrowth != req.Token ||
		r.SnapshotGrowthReplay[owner.HostID] != req.Sequence || !state.PoweredOff[owner.HostID].IsZero()) {
		return false, errors.New("snapshot growth reservation changed before acknowledgement")
	}
	if req.Done && r.VMID != "" && (r.SnapshotGrowthReplay[owner.HostID] < req.Sequence ||
		r.HostID == owner.HostID && r.PendingSnapshotGrowth == req.Token) {
		return false, errors.New("snapshot growth release changed before acknowledgement")
	}
	return false, nil
}

func recordSnapshotGrowthExecution(ctx context.Context, s *Store, owner protocol.ClusterMember, req snapshotGrowthExecution) (protocol.VMCreateSpec, error) {
	var absent protocol.VMCreateSpec
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	if err := ctx.Err(); err != nil {
		return absent, err
	}
	peer, err := loadClusterPeer(s)
	if err != nil || !snapshotGrowthAuthority(s, peer, owner.HostID) ||
		!clusterPeerMemberCurrent(peer.Membership, owner) {
		return absent, errors.New("snapshot growth requires the current writable cluster master and a ready owner")
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		return absent, err
	}
	record := state.VMs[req.VMID]
	last := record.SnapshotGrowthReplay[owner.HostID]
	pending := record.HostID == owner.HostID && record.PendingSnapshotGrowth != ""
	matches := pending && record.PendingSnapshotGrowth == req.Token && last == req.Sequence
	if req.Done {
		if record.VMID == "" || req.Sequence < last || req.Sequence == last && !matches {
			return absent, nil
		}
		if pending && !matches {
			return absent, errors.New("another snapshot growth reservation is still pending")
		}
		if matches {
			record.PendingSnapshotGrowth = ""
		}
	} else {
		if matches && state.PoweredOff[owner.HostID].IsZero() {
			return record.Spec, nil
		}
		if req.Sequence <= last || !confirmSnapshotGrowthOwner(state, peer.Membership.ClusterID, owner.HostID, req.VMID, &record, req.Start) ||
			record.PendingSnapshotGrowth != "" {
			return absent, errors.New("check VM placement and settle pending VM operations before snapshot growth")
		}
		record.PendingSnapshotGrowth = req.Token
	}
	if record.SnapshotGrowthReplay == nil {
		record.SnapshotGrowthReplay = make(map[string]uint64)
	}
	record.SnapshotGrowthReplay[owner.HostID] = req.Sequence
	state.VMs[req.VMID] = record
	if err := clusterVMReplicaFits(s, peer.Membership, state.VMs); err != nil {
		return absent, err
	}
	return record.Spec, saveClusterVMs(s, state)
}

func requestSnapshotGrowthExecution(ctx context.Context, s *Store, req snapshotGrowthExecution) (protocol.VMCreateSpec, error) {
	var spec protocol.VMCreateSpec
	membership, err := Membership(s)
	if err != nil {
		return spec, err
	}
	if membership.MasterHostID == s.State.HostID {
		owner, _ := clusterMemberByID(membership, s.State.HostID)
		return snapshotGrowthExecutionOnMaster(ctx, s, owner, req)
	}
	master, err := ClusterMasterURL(s)
	if err != nil {
		return spec, err
	}
	client, err := ClusterPeerClient(s, master)
	if err != nil {
		return spec, err
	}
	defer client.CloseIdleConnections()
	data, err := json.Marshal(req)
	if err != nil {
		return spec, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(master, "/")+snapshotGrowthExecutionPath, bytes.NewReader(data))
	if err != nil {
		return spec, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if req.Start != nil {
		start, err := json.Marshal(req.Start)
		if err != nil {
			return spec, err
		}
		httpReq.Header.Set(snapshotGrowthStartHeader, string(start))
	}
	reply, err := client.Do(httpReq)
	if err != nil {
		return spec, err
	}
	defer reply.Body.Close()
	if req.Done && reply.StatusCode == http.StatusNoContent {
		return spec, nil
	}
	if reply.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(reply.Body, 1024))
		return spec, fmt.Errorf("master refused snapshot growth (%d): %s", reply.StatusCode, strings.TrimSpace(string(body)))
	}
	if req.Done || json.NewDecoder(io.LimitReader(reply.Body, 1<<20)).Decode(&spec) != nil ||
		spec.ID != req.VMID || spec.HostID != s.State.HostID || spec.ClusterID != membership.ClusterID {
		return protocol.VMCreateSpec{}, errors.New("invalid snapshot growth acknowledgement from master")
	}
	return spec, nil
}

type snapshotGrowthReceipt struct {
	request snapshotGrowthExecution
	path    string
	spec    protocol.VMCreateSpec
}

const snapshotGrowthReceiptPrefix = "snapshot-growth-execution-"

func snapshotGrowthReceiptPath(s *Store, vmID string) string {
	return filepath.Join(s.dir, snapshotGrowthReceiptPrefix+vmID+".json")
}

func loadSnapshotGrowthReceipts(s *Store) (map[string]*snapshotGrowthReceipt, error) {
	files, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	receipts := make(map[string]*snapshotGrowthReceipt)
	for _, file := range files {
		name := file.Name()
		id, specific := strings.CutPrefix(name, snapshotGrowthReceiptPrefix)
		if specific {
			id, specific = strings.CutSuffix(id, ".json")
		}
		if !specific || !uuidLike(id) {
			continue
		}
		path := filepath.Join(s.dir, name)
		receipt := &snapshotGrowthReceipt{path: path}
		data, err := os.ReadFile(path)
		valid := err == nil && json.Unmarshal(data, &receipt.request) == nil && receipt.request.valid()
		if _, exists := receipts[id]; exists || !valid || receipt.request.VMID != id {
			// An invalid or duplicate receipt fences this VM, including across rollback.
			receipt = nil
		}
		receipts[id] = receipt
	}
	return receipts, nil
}

func (receipt *snapshotGrowthReceipt) save(req snapshotGrowthExecution) error {
	data, err := json.Marshal(req)
	if err != nil {
		return err
	}
	if err := vmhost.AtomicWrite(receipt.path, data, 0600); err != nil {
		return err
	}
	receipt.request = req
	return nil
}

func withMemberSnapshotGrowthAuthority(ctx context.Context, s *Store, receipts map[string]*snapshotGrowthReceipt, reconcile snapshotGrowthReconcile) error {
	release := func(receipt *snapshotGrowthReceipt) error {
		req := receipt.request
		if !req.Done {
			req.Done = true
			if err := receipt.save(req); err != nil {
				return err
			}
		}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 12*time.Second)
		defer cancel()
		if _, err := requestSnapshotGrowthExecution(cleanup, s, req); err != nil {
			return fmt.Errorf("release snapshot growth reservation for VM %s; restore connectivity to the cluster master: %w", req.VMID, err)
		}
		if err := os.Remove(receipt.path); err != nil {
			return err
		}
		delete(receipts, req.VMID)
		return nil
	}

	var failures error
	var pending []string
	releases := make(map[string]*snapshotGrowthReceipt)
	for _, id := range slices.Sorted(maps.Keys(receipts)) {
		receipt := receipts[id]
		switch {
		case receipt == nil:
			failures = errors.Join(failures, fmt.Errorf("VM %s snapshot growth reservation receipt is invalid or duplicated", id))
		case receipt.request.Done:
			releases[id] = receipt
		default:
			pending = append(pending, id)
		}
	}
	err := reconcile(ctx, pending, func(id string) (protocol.VMCreateSpec, bool) {
		var absent protocol.VMCreateSpec
		if ctx.Err() != nil || !uuidLike(id) {
			return absent, false
		}
		receipt, exists := receipts[id]
		if exists && receipt == nil {
			return absent, false
		}
		if receipt != nil && receipt.request.Done {
			delete(releases, id)
			if err := release(receipt); err != nil {
				failures = errors.Join(failures, err)
				return absent, false
			}
			exists = false
		}
		if !exists {
			receipt = &snapshotGrowthReceipt{path: snapshotGrowthReceiptPath(s, id)}
			// A failed directory sync can still leave a receipt on disk. Do not
			// overwrite it again during this pass or authorize its VM.
			receipts[id] = nil
			sequence, err := nextSnapshotGrowthSequence(s)
			if err != nil {
				failures = errors.Join(failures, err)
				return absent, false
			}
			token, err := randomPermit()
			if err == nil {
				err = receipt.save(snapshotGrowthExecution{VMID: id, Token: token, Sequence: sequence})
			}
			if err != nil {
				failures = errors.Join(failures, err)
				return absent, false
			}
			receipts[id] = receipt
		}
		if receipt.spec.ID == id {
			return receipt.spec, true
		}
		requestCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		req := receipt.request
		req.Start = pausedSnapshotGrowthStart(requestCtx, s, id)
		spec, err := requestSnapshotGrowthExecution(requestCtx, s, req)
		if err != nil {
			failures = errors.Join(failures, fmt.Errorf("VM %s remains paused; restore access to the cluster master and check pending VM operations: %w", id, err))
			return absent, false
		}
		receipt.spec = spec
		return spec, true
	}, func(id string, outcome vmhost.SnapshotGrowthOutcome) {
		receipt := receipts[id]
		if receipt == nil || receipt.request.Done {
			return
		}
		switch outcome {
		case vmhost.SnapshotGrowthWaiting, vmhost.SnapshotGrowthSettled, vmhost.SnapshotGrowthWriterGone:
			failures = errors.Join(failures, release(receipt))
		}
	})
	for _, id := range slices.Sorted(maps.Keys(releases)) {
		failures = errors.Join(failures, release(releases[id]))
	}
	return errors.Join(err, failures)
}

// Reserve the sequence on disk before creating a receipt. An interrupted write
// can skip a sequence but can never reuse one for a different grant.
func nextSnapshotGrowthSequence(s *Store) (uint64, error) {
	path := filepath.Join(s.dir, snapshotGrowthSequenceFile)
	var sequence uint64
	data, err := os.ReadFile(path)
	if err == nil {
		sequence, err = strconv.ParseUint(string(data), 10, 64)
		if err != nil || sequence == 0 || sequence == ^uint64(0) {
			return 0, errors.New("snapshot growth sequence is invalid or exhausted")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	sequence++
	return sequence, vmhost.AtomicWrite(path, strconv.AppendUint(nil, sequence, 10), 0600)
}

var errVMSnapshotGrowthPending = errors.New("VM snapshot capacity recovery is pending; reconnect its owner to the cluster master")

func snapshotGrowthBlocksVMAction(record clusterVMRecord, action string) bool {
	return record.PendingSnapshotGrowth != "" && action != "stop" && action != "stopped"
}

func snapshotGrowthAuthority(s *Store, state clusterPeerState, owner string) bool {
	m := state.Membership
	member, ok := clusterMemberByID(m, owner)
	return m.Valid() == nil && m.ClusterID == s.State.ClusterID && m.MasterHostID == s.State.HostID &&
		state.CAKeyPEM != "" && ok && member.Status == "ready" && clusterAuthorityWritable(state) == nil
}
