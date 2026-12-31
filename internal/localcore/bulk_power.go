// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

type bulkPowerItem struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	OperationID string `json:"operation_id"`
	Appliance   bool   `json:"appliance"`
	Status      string `json:"status"`
	Error       string `json:"error,omitempty"`
}

type bulkPower struct {
	RequestID string          `json:"request_id"`
	Action    string          `json:"action"`
	Status    string          `json:"status"`
	CreatedAt time.Time       `json:"created_at"`
	Error     string          `json:"error,omitempty"`
	ClusterID string          `json:"cluster_id,omitempty"`
	HostID    string          `json:"host_id,omitempty"`
	Items     []bulkPowerItem `json:"items"`
}

type bulkPowerRequest struct {
	RequestID string   `json:"request_id"`
	Action    string   `json:"action"`
	VMIDs     []string `json:"vm_ids"`
}

// bulkShutdownFollow bounds how long a bulk shutdown follows a guest that has not stopped.
const bulkShutdownFollow = 30 * time.Minute

func (s *Service) bulkPath() string { return filepath.Join(s.cfg.DataDir, "vm-power-all.json") }

func (s *Service) openBulkPower() error {
	s.bulk = map[string]bulkPower{}
	s.bulkActive = map[string]bool{}
	s.bulkErrors = map[string]string{}
	if err := readPrivate(s.bulkPath(), &s.bulk); err != nil && !os.IsNotExist(err) {
		return err
	}
	if s.bulk == nil {
		s.bulk = map[string]bulkPower{}
	}
	return nil
}

func (s *Service) resumeBulkPower() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, op := range s.bulk {
		if op.Status == "running" {
			s.startBulkPowerLocked(id)
		}
	}
}

func (s *Service) startBulkPowerLocked(id string) {
	if s.bulkActive[id] {
		return
	}
	s.bulkActive[id] = true
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() { s.mu.Lock(); delete(s.bulkActive, id); s.mu.Unlock() }()
		s.runBulkPower(id)
	}()
}

func bulkEligible(vm consoleVM, action string) bool {
	if vm.Managed {
		if !vm.PowerAllowed {
			return false
		}
	} else if !vm.ClusterManaged {
		return false
	}
	return action == "start" && vm.State == "shut off" || action == "shutdown" && vm.State == "running"
}

func (s *Service) submitBulkPower(w http.ResponseWriter, r *http.Request) {
	var req bulkPowerRequest
	if !decode(w, r, &req) {
		return
	}
	if !validID.MatchString(req.RequestID) || (req.Action != "start" && req.Action != "shutdown") || len(req.VMIDs) == 0 || len(req.VMIDs) > 256 {
		fail(w, http.StatusBadRequest, "request_id, action and confirmed VM IDs are required")
		return
	}
	ids := slices.Clone(req.VMIDs)
	slices.Sort(ids)
	for i, id := range ids {
		if !clusterRequestID.MatchString(id) || i > 0 && id == ids[i-1] {
			fail(w, http.StatusBadRequest, "invalid or duplicate VM ID")
			return
		}
	}
	s.mu.Lock()
	if old, ok := s.bulk[req.RequestID]; ok {
		oldIDs := make([]string, len(old.Items))
		for i := range old.Items {
			oldIDs[i] = old.Items[i].ID
		}
		slices.Sort(oldIDs)
		if old.Action != req.Action || !slices.Equal(ids, oldIDs) {
			s.mu.Unlock()
			fail(w, http.StatusConflict, "request ID already used with different input")
			return
		}
		if old.Status == "running" && !s.bulkActive[req.RequestID] {
			delete(s.bulkErrors, req.RequestID)
			s.startBulkPowerLocked(req.RequestID)
		}
		if message := s.bulkErrors[req.RequestID]; message != "" {
			old.Status, old.Error = "needs_attention", message
		}
		s.mu.Unlock()
		reply(w, http.StatusOK, old)
		return
	}
	s.mu.Unlock()
	vms, err := s.engine.List(r.Context())
	if err != nil {
		fail(w, http.StatusServiceUnavailable, "VM inventory unavailable")
		return
	}
	managed := s.clusterManagedVMs(r.Context())
	op := bulkPower{RequestID: req.RequestID, Action: req.Action, Status: "running", CreatedAt: time.Now().UTC(), Items: []bulkPowerItem{}}
	for _, vm := range vms {
		row := consoleVM{VM: vm, ClusterManaged: managed[vm.ID]}
		if bulkEligible(row, req.Action) {
			op.Items = append(op.Items, bulkPowerItem{ID: vm.ID, Name: vm.Name, Appliance: vm.Managed, OperationID: bulkItemID(req.RequestID, vm.ID), Status: "pending"})
		}
	}
	found := make([]string, len(op.Items))
	for i := range op.Items {
		found[i] = op.Items[i].ID
	}
	slices.Sort(found)
	if !slices.Equal(ids, found) {
		fail(w, http.StatusConflict, "the list of VMs changed; review the selection and try again")
		return
	}
	for _, item := range op.Items {
		if item.Appliance {
			continue
		}
		handoffAgents.Lock()
		a, agentErr := getHandoffAgent(s.cfg.AgentStateDir)
		if agentErr == nil {
			op.ClusterID, op.HostID = a.store.State.ClusterID, a.store.State.HostID
		}
		handoffAgents.Unlock()
		if agentErr != nil || op.ClusterID == "" || op.HostID == "" {
			fail(w, http.StatusConflict, "enroll this Core before using cluster VM power")
			return
		}
		break
	}
	s.mu.Lock()
	if _, exists := s.bulk[req.RequestID]; exists {
		s.mu.Unlock()
		fail(w, http.StatusConflict, "request ID was concurrently submitted; retry the same request")
		return
	}
	s.bulk[req.RequestID] = op
	if err := savePrivate(s.bulkPath(), s.bulk); err != nil {
		delete(s.bulk, req.RequestID)
		s.mu.Unlock()
		fail(w, http.StatusServiceUnavailable, "the request could not be saved on this host")
		return
	}
	s.startBulkPowerLocked(req.RequestID)
	s.mu.Unlock()
	reply(w, http.StatusAccepted, op)
}

func (s *Service) getBulkPower(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	op, ok := s.bulk[r.PathValue("request_id")]
	op.Items = slices.Clone(op.Items)
	if message := s.bulkErrors[op.RequestID]; message != "" {
		op.Status, op.Error = "needs_attention", message
	}
	s.mu.Unlock()
	if !ok {
		fail(w, http.StatusNotFound, "bulk operation not found")
		return
	}
	reply(w, http.StatusOK, op)
}

func (s *Service) listBulkPower(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	ops := make([]bulkPower, 0, len(s.bulk))
	for _, op := range s.bulk {
		op.Items = slices.Clone(op.Items)
		if message := s.bulkErrors[op.RequestID]; message != "" {
			op.Status, op.Error = "needs_attention", message
		}
		ops = append(ops, op)
	}
	s.mu.Unlock()
	slices.SortFunc(ops, func(a, b bulkPower) int {
		if a.CreatedAt.After(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.Before(b.CreatedAt) {
			return 1
		}
		if a.RequestID < b.RequestID {
			return -1
		}
		if a.RequestID > b.RequestID {
			return 1
		}
		return 0
	})
	if len(ops) > 20 {
		ops = ops[:20]
	}
	reply(w, http.StatusOK, ops)
}

// Each item has its own stable journal key. A restart can safely replay the same command.
func bulkItemID(requestID, vmID string) string {
	h := sha256.Sum256([]byte(requestID + "\x00" + vmID))
	return "bulk-" + hex.EncodeToString(h[:])[:48]
}

func (s *Service) setBulkItem(id string, index int, status, message string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	previous := s.bulk[id]
	if previous.Items[index].Status == status && previous.Items[index].Error == message {
		return true
	}
	op := previous
	op.Items = slices.Clone(op.Items)
	op.Items[index].Status, op.Items[index].Error = status, message
	s.bulk[id] = op
	if err := savePrivate(s.bulkPath(), s.bulk); err != nil {
		s.bulk[id] = previous
		s.bulkErrors[id] = "Progress could not be saved on this host. Try again, or restart Nex Core."
		return false
	}
	return true
}

func (s *Service) bulkIdentityMatches(op bulkPower) (bool, error) {
	handoffAgents.Lock()
	defer handoffAgents.Unlock()
	a, err := getHandoffAgent(s.cfg.AgentStateDir)
	if err != nil {
		return false, err
	}
	return op.HostID != "" && op.ClusterID != "" && a.store.State.HostID == op.HostID && a.store.State.ClusterID == op.ClusterID, nil
}

// An issuing marker can precede a crash before the child journal exists. Check the journal
// first; only a proven-absent operation may be admitted against a fresh local observation.
func (s *Service) resolveBulkItem(ctx context.Context, op bulkPower, index int, item bulkPowerItem) bool {
	id := op.RequestID
	key := bulkItemID(id, item.ID)
	exists := false
	if item.Appliance {
		_, err := s.engine.Operation(ctx, key)
		if err == nil {
			exists = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return s.setBulkItem(id, index, "issuing", "Waiting to check the Controller VM's power request: "+err.Error())
		}
	} else {
		matches, err := s.bulkIdentityMatches(op)
		if err != nil {
			return s.setBulkItem(id, index, "issuing", "Waiting for Nex Core: "+err.Error())
		}
		if !matches {
			return s.setBulkItem(id, index, "needs_attention", "This host's cluster changed after the request was made. Check the VM before trying again.")
		}
		_, err = s.requestCluster(ctx, agent.ClusterCommandRequest{OperationID: key})
		if err == nil {
			return s.setBulkItem(id, index, "submitted", "")
		}
		if !errors.Is(err, agent.ErrClusterCommandNotFound) {
			if s.ctx.Err() != nil {
				return false
			}
			return s.setBulkItem(id, index, "issuing", "Waiting to check the VM's power request: "+err.Error())
		}
	}
	if !exists {
		vms, err := s.engine.List(ctx)
		if s.ctx.Err() != nil {
			return false
		}
		if err != nil {
			return s.setBulkItem(id, index, "issuing", "Waiting for VM inventory: "+err.Error())
		}
		managed := s.clusterManagedVMs(ctx)
		eligible := false
		for _, vm := range vms {
			if vm.ID == item.ID && vm.Managed == item.Appliance && bulkEligible(consoleVM{VM: vm, ClusterManaged: managed[vm.ID]}, op.Action) {
				eligible = true
				break
			}
		}
		if !eligible {
			return s.setBulkItem(id, index, "skipped", "VM is no longer eligible on this host")
		}
	}
	if item.Appliance {
		result, err := s.engine.Power(ctx, key, item.ID, op.Action)
		if s.ctx.Err() != nil {
			return false
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return s.setBulkItem(id, index, "issuing", "Waiting to confirm the Controller VM's power request: "+err.Error())
		}
		if err != nil {
			return s.setBulkItem(id, index, "needs_attention", err.Error())
		}
		if result.Status == "completed" || result.Status == "succeeded" {
			return s.setBulkItem(id, index, "succeeded", "")
		}
		return s.setBulkItem(id, index, "needs_attention", result.Error)
	}
	cmd := protocol.Command{OperationID: key, Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: item.ID, ClusterID: op.ClusterID, HostID: op.HostID, Action: op.Action}}
	_, err := s.requestCluster(ctx, agent.ClusterCommandRequest{Command: &cmd})
	if s.ctx.Err() != nil {
		return false
	}
	if errors.Is(err, agent.ErrClusterCommandInvalid) || errors.Is(err, agent.ErrClusterCommandConflict) {
		return s.setBulkItem(id, index, "failed", err.Error())
	}
	if err != nil {
		return s.setBulkItem(id, index, "issuing", "Waiting to confirm the VM's power request: "+err.Error())
	}
	return s.setBulkItem(id, index, "submitted", "")
}

func (s *Service) runBulkPower(id string) {
	s.mu.Lock()
	op := s.bulk[id]
	op.Items = slices.Clone(op.Items)
	s.mu.Unlock()
	for i, item := range op.Items {
		if s.ctx.Err() != nil {
			return
		}
		if item.Status == "pending" && !s.setBulkItem(id, i, "issuing", "") {
			return
		}
		if item.Status != "pending" && item.Status != "issuing" {
			continue
		}
		ctx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
		ok := s.resolveBulkItem(ctx, op, i, item)
		cancel()
		if !ok {
			return
		}
	}
	for {
		if s.ctx.Err() != nil {
			return
		}
		s.mu.Lock()
		current := s.bulk[id]
		current.Items = slices.Clone(current.Items)
		s.mu.Unlock()
		pending := false
		for i, item := range current.Items {
			if item.Status == "issuing" {
				ctx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
				ok := s.resolveBulkItem(ctx, current, i, item)
				cancel()
				if !ok {
					return
				}
				pending = true
				continue
			}
			if item.Status != "submitted" {
				continue
			}
			matches, err := s.bulkIdentityMatches(current)
			if err != nil {
				pending = true
				continue
			}
			if !matches {
				if !s.setBulkItem(id, i, "needs_attention", "This host's cluster changed after the request was made. Check the VM before trying again.") {
					return
				}
				continue
			}
			ctx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
			response, err := s.requestCluster(ctx, agent.ClusterCommandRequest{OperationID: bulkItemID(id, item.ID)})
			cancel()
			if errors.Is(err, agent.ErrClusterCommandNotFound) {
				if !s.setBulkItem(id, i, "needs_attention", "Nex Core has no record of the accepted power request. Check the VM before trying again.") {
					return
				}
				continue
			}
			if err != nil {
				pending = true
				continue
			}
			switch response.Operation.Status {
			case "succeeded":
				if !s.setBulkItem(id, i, "succeeded", "") {
					return
				}
			case "failed", "needs_attention":
				if response.Operation.Status == "needs_attention" && current.Action == "shutdown" && vmhost.ShutdownStillWaiting(response.Operation.Error) && time.Since(current.CreatedAt) < bulkShutdownFollow {
					// Core is still watching the guest and finishes the task when it stops; the run
					// follows it until bulkShutdownFollow after the request, so a guest that never
					// stops cannot hold the run open forever.
					pending = true
					continue
				}
				if !s.setBulkItem(id, i, response.Operation.Status, response.Operation.Error) {
					return
				}
			default:
				pending = true
			}
		}
		if !pending {
			s.mu.Lock()
			previous := s.bulk[id]
			done := previous
			done.Status = "completed"
			s.bulk[id] = done
			if err := savePrivate(s.bulkPath(), s.bulk); err != nil {
				s.bulk[id] = previous
				s.bulkErrors[id] = "Completion could not be saved on this host. Try again, or restart Nex Core."
			}
			s.mu.Unlock()
			return
		}
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}
