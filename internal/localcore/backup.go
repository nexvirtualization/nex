// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

var backupGenerationRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

func init() {
	registerRoutes(func(s *Service, m *http.ServeMux) {
		m.HandleFunc("GET /api/local/v1/cluster/protection-summary", s.auth(s.clusterProtectionSummary))
		m.HandleFunc("GET /api/local/v1/cluster/backup-repositories/{id}/files", s.auth(s.clusterBackupRepositoryFiles))
		m.HandleFunc("GET /api/local/v1/cluster/backup-catalog/page", s.auth(s.clusterBackupCatalogPage))
		m.HandleFunc("GET /api/local/v1/cluster/backup-runs/page", s.auth(s.clusterBackupRunsPage))
		m.HandleFunc("GET /api/local/v1/cluster/backup-workloads", s.auth(s.clusterBackupWorkloads))
		m.HandleFunc("GET /api/local/v1/cluster/backup-activity", s.auth(s.clusterBackupActivity))
	})
}

type registerBackupRepositoryRequest struct {
	OperationID string                    `json:"operation_id"`
	Repository  protocol.BackupRepository `json:"repository"`
	// ReplaceConfirmation is the existing repository's ID, typed to replace its credential, SFTP host key or S3 certificate pin.
	ReplaceConfirmation string `json:"replace_confirmation,omitempty"`
}

type testBackupRepositoryRequest struct {
	OperationID string `json:"operation_id"`
}

type forgetBackupRepositoryRequest struct {
	OperationID     string `json:"operation_id"`
	Confirmation    string `json:"confirmation"`
	RecoveryPoints  int    `json:"recovery_points"`
	ProtectedPoints int    `json:"protected_points"`
}

type releaseRetainedRequest struct {
	OperationID  string `json:"operation_id"`
	Confirmation string `json:"confirmation"`
}

type orphanCleanupRequest struct {
	OperationID      string   `json:"operation_id"`
	VMIDs            []string `json:"vm_ids"`
	RecoveryPointIDs []string `json:"recovery_point_ids"`
	IncludeProtected bool     `json:"include_protected"`
	Confirmation     string   `json:"confirmation"`
	RecoveryPoints   int      `json:"recovery_points"`
	ProtectedPoints  int      `json:"protected_points"`
}

type backupNowRequest struct {
	OperationID  string `json:"operation_id"`
	RepositoryID string `json:"repository_id"`
	Consistency  string `json:"consistency,omitempty"`
}

type restoreAsNewRequest struct {
	OperationID     string                     `json:"operation_id"`
	RepositoryID    string                     `json:"repository_id"`
	RecoveryPointID string                     `json:"recovery_point_id"`
	NewVMID         string                     `json:"new_vm_id"`
	NewVMName       string                     `json:"new_vm_name,omitempty"`
	NetworkMap      protocol.RestoreNetworkMap `json:"network_map,omitempty"`
	StorageID       string                     `json:"storage_id"`
	HostID          string                     `json:"host_id,omitempty"`
}

var errBackupNotEnrolled = errors.New("Core is not enrolled")

func (s *Service) listBackupRepositories(w http.ResponseWriter, r *http.Request) {
	response, err := s.requestBackup(r.Context(), agent.BackupRequest{List: "repositories"})
	if err != nil {
		writeBackupError(w, err)
		return
	}
	if response.Err != nil {
		writeBackupError(w, response.Err)
		return
	}
	reply(w, http.StatusOK, append([]protocol.BackupRepository{}, response.Repositories...))
}

func (s *Service) registerBackupRepository(w http.ResponseWriter, r *http.Request) {
	var body registerBackupRepositoryRequest
	if !decode(w, r, &body) {
		return
	}
	if !protocol.ValidSnapshotOperationID(body.OperationID) || body.Repository.Valid() != nil || body.Repository.SiteName == "" ||
		(body.Repository.Kind != "" && body.Repository.Kind != protocol.BackupRepoKindNFS && body.Repository.CredentialRef == "") ||
		body.ReplaceConfirmation != "" && body.ReplaceConfirmation != body.Repository.ID {
		fail(w, http.StatusBadRequest, "invalid backup repository request")
		return
	}
	request := protocol.Command{
		OperationID: body.OperationID, Kind: "backup-repository-register", BackupRepository: &body.Repository,
		ReplaceRepository: body.ReplaceConfirmation,
	}
	response, err := s.requestBackup(r.Context(), agent.BackupRequest{Command: &request})
	if err != nil {
		writeBackupError(w, err)
		return
	}
	if response.Err != nil {
		writeBackupError(w, response.Err)
		return
	}
	if response.Result == nil {
		fail(w, http.StatusServiceUnavailable, "backup repository result unavailable")
		return
	}
	if response.Repository == nil {
		reply(w, http.StatusOK, response.Result)
		return
	}
	reply(w, http.StatusOK, response.Repository)
}

// releaseRetainedOriginals deletes the disks and vTPM state restore replace kept beside a VM on its owner host.
func (s *Service) releaseRetainedOriginals(w http.ResponseWriter, r *http.Request) {
	var body releaseRetainedRequest
	if !decode(w, r, &body) {
		return
	}
	vmID := r.PathValue("id")
	// The agent fills in this host and cluster when handled locally.
	req := protocol.VMReleaseRetainedRequest{VMID: vmID, ClusterID: "-", HostID: "-", Confirmation: body.Confirmation}
	if !protocol.ValidSnapshotOperationID(body.OperationID) || req.Valid() != nil {
		fail(w, http.StatusBadRequest, "invalid release retained originals request")
		return
	}
	if owner, clusterID, _, remote := s.memberVMOwner(vmID); remote {
		req.ClusterID = clusterID
		req.HostID = owner
		request := protocol.Command{OperationID: body.OperationID, Kind: "vm-release-retained", ReleaseRetained: &req}
		s.queueHostCommand(w, r, owner, request)
		return
	}
	request := protocol.Command{OperationID: body.OperationID, Kind: "vm-release-retained", ReleaseRetained: &req}
	response, err := s.requestBackup(r.Context(), agent.BackupRequest{Command: &request})
	if err != nil {
		writeBackupError(w, err)
		return
	}
	if response.Err != nil {
		writeBackupError(w, response.Err)
		return
	}
	if response.Result == nil {
		fail(w, http.StatusServiceUnavailable, "release result unavailable")
		return
	}
	reply(w, http.StatusAccepted, response.Result)
}

func (s *Service) testBackupRepository(w http.ResponseWriter, r *http.Request) {
	var body testBackupRepositoryRequest
	if !decode(w, r, &body) {
		return
	}
	id := r.PathValue("id")
	if !protocol.ValidSnapshotOperationID(id) || !protocol.ValidSnapshotOperationID(body.OperationID) {
		fail(w, http.StatusBadRequest, "invalid backup repository or operation ID")
		return
	}
	request := protocol.Command{
		OperationID: body.OperationID, Kind: "backup-repository-test",
		BackupRepository: &protocol.BackupRepository{ID: id},
	}
	response, err := s.requestBackup(r.Context(), agent.BackupRequest{Command: &request})
	if err != nil {
		writeBackupError(w, err)
		return
	}
	if response.Err != nil {
		writeBackupError(w, response.Err)
		return
	}
	if response.Repository == nil {
		if response.Result != nil {
			reply(w, http.StatusOK, response.Result)
			return
		}
		fail(w, http.StatusServiceUnavailable, "backup repository result unavailable")
		return
	}
	reply(w, http.StatusOK, response.Repository)
}

func (s *Service) forgetBackupRepository(w http.ResponseWriter, r *http.Request) {
	var body forgetBackupRepositoryRequest
	if !decode(w, r, &body) {
		return
	}
	req := protocol.ForgetRepositoryRequest{
		RepositoryID: r.PathValue("id"), Confirmation: body.Confirmation,
		RecoveryPoints: body.RecoveryPoints, ProtectedPoints: body.ProtectedPoints,
	}
	if !protocol.ValidSnapshotOperationID(body.OperationID) || req.Valid() != nil {
		fail(w, http.StatusBadRequest, "invalid forget backup repository request")
		return
	}
	request := protocol.Command{OperationID: body.OperationID, Kind: "backup-repository-forget", ForgetRepository: &req}
	response, err := s.requestBackup(r.Context(), agent.BackupRequest{Command: &request})
	if err != nil {
		writeBackupError(w, err)
		return
	}
	if response.Err != nil {
		writeBackupError(w, response.Err)
		return
	}
	if response.Result == nil {
		fail(w, http.StatusServiceUnavailable, "forget backup repository result unavailable")
		return
	}
	reply(w, http.StatusOK, response.Result)
}

func (s *Service) listBackupOrphans(w http.ResponseWriter, r *http.Request) {
	response, err := s.requestBackup(r.Context(), agent.BackupRequest{List: "orphans", RepositoryID: r.PathValue("id")})
	if err == nil {
		err = response.Err
	}
	if err != nil {
		writeBackupError(w, err)
		return
	}
	reply(w, http.StatusOK, response.Orphans)
}

func (s *Service) orphanCleanupResult(w http.ResponseWriter, r *http.Request) {
	response, err := s.requestBackup(r.Context(), agent.BackupRequest{List: "orphan-cleanup", OperationID: r.PathValue("operation_id")})
	if err == nil {
		err = response.Err
	}
	if err != nil {
		writeBackupError(w, err)
		return
	}
	reply(w, http.StatusOK, response.Cleanup)
}

func (s *Service) cleanupOrphanedBackups(w http.ResponseWriter, r *http.Request) {
	var body orphanCleanupRequest
	if !decode(w, r, &body) {
		return
	}
	req := protocol.OrphanCleanupRequest{
		RepositoryID: r.PathValue("id"), VMIDs: body.VMIDs, RecoveryPointIDs: body.RecoveryPointIDs, IncludeProtected: body.IncludeProtected,
		Confirmation: body.Confirmation, RecoveryPoints: body.RecoveryPoints, ProtectedPoints: body.ProtectedPoints,
	}
	if !protocol.ValidSnapshotOperationID(body.OperationID) || req.Valid() != nil {
		fail(w, http.StatusBadRequest, "invalid orphaned backup cleanup request")
		return
	}
	request := protocol.Command{OperationID: body.OperationID, Kind: "backup-orphan-cleanup", OrphanCleanup: &req}
	response, err := s.requestBackup(r.Context(), agent.BackupRequest{Command: &request})
	if err == nil {
		err = response.Err
	}
	if err != nil {
		writeBackupError(w, err)
		return
	}
	if response.Result == nil {
		fail(w, http.StatusServiceUnavailable, "orphaned backup cleanup result unavailable")
		return
	}
	reply(w, http.StatusOK, response.Result)
}

func (s *Service) listBackupCatalog(w http.ResponseWriter, r *http.Request) {
	response, err := s.requestBackup(r.Context(), agent.BackupRequest{List: "catalog"})
	if err != nil {
		writeBackupError(w, err)
		return
	}
	if response.Err != nil {
		writeBackupError(w, response.Err)
		return
	}
	reply(w, http.StatusOK, append([]protocol.BackupRecoveryPoint{}, response.Catalog...))
}

func (s *Service) listBackupRuns(w http.ResponseWriter, r *http.Request) {
	response, err := s.requestBackup(r.Context(), agent.BackupRequest{List: "runs"})
	if err != nil {
		writeBackupError(w, err)
		return
	}
	if response.Err != nil {
		writeBackupError(w, response.Err)
		return
	}
	for i := range response.Runs {
		response.Runs[i].PendingPolicies = nil
	}
	reply(w, http.StatusOK, append([]protocol.BackupRun{}, response.Runs...))
}

func (s *Service) listBackupPolicies(w http.ResponseWriter, r *http.Request) {
	response, err := s.requestBackup(r.Context(), agent.BackupRequest{List: "policies"})
	if err != nil {
		writeBackupError(w, err)
		return
	}
	if response.Err != nil {
		writeBackupError(w, response.Err)
		return
	}
	reply(w, http.StatusOK, append([]protocol.BackupPolicy{}, response.Policies...))
}

type upsertBackupPolicyLocalRequest struct {
	OperationID string `json:"operation_id"`
	// Limits is shadowed so an unknown limit is still refused; use a plain BackupPolicy again
	// when BackupPolicyLimitsRequest goes.
	Policy struct {
		protocol.BackupPolicy
		Limits protocol.BackupPolicyLimitsRequest `json:"limits"`
	} `json:"policy"`
}

type pauseBackupPolicyLocalRequest struct {
	OperationID string `json:"operation_id"`
	Paused      bool   `json:"paused"`
}

type runNowBackupPolicyLocalRequest struct {
	OperationID string `json:"operation_id"`
	VMID        string `json:"vm_id"`
}

func (s *Service) upsertBackupPolicy(w http.ResponseWriter, r *http.Request) {
	var body upsertBackupPolicyLocalRequest
	if !decode(w, r, &body) {
		return
	}
	policy := body.Policy.BackupPolicy
	policy.Limits = body.Policy.Limits.Limits()
	if !protocol.ValidSnapshotOperationID(body.OperationID) || policy.Valid() != nil {
		fail(w, http.StatusBadRequest, "invalid backup policy request")
		return
	}
	request := protocol.Command{
		OperationID: body.OperationID, Kind: "backup-policy-upsert", BackupPolicy: &policy,
	}
	response, err := s.requestBackup(r.Context(), agent.BackupRequest{Command: &request})
	if err != nil {
		writeBackupError(w, err)
		return
	}
	if response.Err != nil {
		writeBackupError(w, response.Err)
		return
	}
	if response.Policy == nil {
		if response.Result != nil {
			reply(w, http.StatusOK, response.Result)
			return
		}
		fail(w, http.StatusServiceUnavailable, "backup policy result unavailable")
		return
	}
	reply(w, http.StatusOK, response.Policy)
}

func (s *Service) pauseBackupPolicy(w http.ResponseWriter, r *http.Request) {
	var body pauseBackupPolicyLocalRequest
	if !decode(w, r, &body) {
		return
	}
	id := r.PathValue("id")
	if !protocol.ValidSnapshotOperationID(id) || !protocol.ValidSnapshotOperationID(body.OperationID) {
		fail(w, http.StatusBadRequest, "invalid backup policy or operation ID")
		return
	}
	request := protocol.Command{
		OperationID: body.OperationID, Kind: "backup-policy-pause",
		BackupPolicy: &protocol.BackupPolicy{ID: id, Paused: body.Paused},
	}
	response, err := s.requestBackup(r.Context(), agent.BackupRequest{Command: &request})
	if err != nil {
		writeBackupError(w, err)
		return
	}
	if response.Err != nil {
		writeBackupError(w, response.Err)
		return
	}
	if response.Policy == nil {
		if response.Result != nil {
			reply(w, http.StatusOK, response.Result)
			return
		}
		fail(w, http.StatusServiceUnavailable, "backup policy result unavailable")
		return
	}
	reply(w, http.StatusOK, response.Policy)
}

func (s *Service) deleteBackupPolicy(w http.ResponseWriter, r *http.Request) {
	var body struct {
		OperationID  string `json:"operation_id"`
		Confirmation string `json:"confirmation"`
	}
	if !decode(w, r, &body) {
		return
	}
	req := protocol.DeleteBackupPolicyRequest{PolicyID: r.PathValue("id"), Confirmation: body.Confirmation}
	if !protocol.ValidSnapshotOperationID(body.OperationID) || req.Valid() != nil || body.Confirmation == "" {
		fail(w, http.StatusBadRequest, "invalid delete backup policy request")
		return
	}
	request := protocol.Command{OperationID: body.OperationID, Kind: "backup-policy-delete", PolicyDelete: &req}
	response, err := s.requestBackup(r.Context(), agent.BackupRequest{Command: &request})
	if err != nil {
		writeBackupError(w, err)
		return
	}
	if response.Err != nil {
		writeBackupError(w, response.Err)
		return
	}
	if response.Result == nil {
		fail(w, http.StatusServiceUnavailable, "backup policy delete result unavailable")
		return
	}
	reply(w, http.StatusOK, response.Result)
}

func (s *Service) runNowBackupPolicy(w http.ResponseWriter, r *http.Request) {
	var body runNowBackupPolicyLocalRequest
	if !decode(w, r, &body) {
		return
	}
	id := r.PathValue("id")
	if !protocol.ValidSnapshotOperationID(id) || !protocol.ValidSnapshotOperationID(body.OperationID) ||
		len(body.VMID) > 128 {
		fail(w, http.StatusBadRequest, "invalid backup policy run-now request")
		return
	}
	request := protocol.Command{
		OperationID: body.OperationID, Kind: "backup-policy-run-now",
		BackupPolicy: &protocol.BackupPolicy{ID: id},
	}
	if body.VMID != "" { // none runs the whole job
		request.VM = &protocol.VMCreateSpec{ID: body.VMID}
	}
	response, err := s.requestBackup(r.Context(), agent.BackupRequest{Command: &request})
	if err != nil {
		writeBackupError(w, err)
		return
	}
	if response.Err != nil {
		writeBackupError(w, response.Err)
		return
	}
	if response.Result == nil {
		fail(w, http.StatusServiceUnavailable, "backup policy run-now result unavailable")
		return
	}
	reply(w, http.StatusAccepted, response.Result)
}

func (s *Service) backupNow(w http.ResponseWriter, r *http.Request) {
	var body backupNowRequest
	if !decode(w, r, &body) {
		return
	}
	vmID := r.PathValue("id")
	if !validID.MatchString(vmID) || !protocol.ValidSnapshotOperationID(body.OperationID) ||
		(protocol.BackupNowRequest{RepositoryID: body.RepositoryID, Consistency: body.Consistency}).Valid() != nil {
		fail(w, http.StatusBadRequest, "invalid VM or backup-now request")
		return
	}
	// Core names the VM's owner from its own records when the VM is not this host's.
	request := protocol.Command{
		OperationID: body.OperationID, Kind: "backup-now",
		VM:     &protocol.VMCreateSpec{ID: vmID},
		Backup: &protocol.BackupNowRequest{RepositoryID: body.RepositoryID, Consistency: body.Consistency},
	}
	response, err := s.requestBackup(r.Context(), agent.BackupRequest{Command: &request})
	if err != nil {
		writeBackupError(w, err)
		return
	}
	if response.Err != nil {
		writeBackupError(w, response.Err)
		return
	}
	if response.Result == nil {
		fail(w, http.StatusServiceUnavailable, "backup operation result unavailable")
		return
	}
	reply(w, http.StatusAccepted, response.Result)
}

func localRestorePolicyGrants() protocol.RestorePolicyGrants {
	return protocol.RestorePolicyGrants{Backup: true, Snapshot: true, HA: true}
}

func (s *Service) previewRestore(w http.ResponseWriter, r *http.Request) {
	var body protocol.RestorePreviewRequest
	if !decode(w, r, &body) {
		return
	}
	if err := body.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	a := s.clusterAgent(w)
	if a == nil {
		return
	}
	extendDeadlines(w, 0, 45*time.Second)
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	preview, err := agent.PreviewRestore(ctx, a.store, protocol.RestorePreviewQuery{Request: body, PolicyGrants: localRestorePolicyGrants()})
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	reply(w, http.StatusOK, preview)
}

func (s *Service) restoreBackupAsNew(w http.ResponseWriter, r *http.Request) {
	var body restoreAsNewRequest
	if !decode(w, r, &body) {
		return
	}
	restore := protocol.RestoreAsNewRequest{
		PolicyGrants: localRestorePolicyGrants(),
		RepositoryID: body.RepositoryID, RecoveryPointID: body.RecoveryPointID,
		NetworkMap: body.NetworkMap, NewVMID: body.NewVMID, NewVMName: body.NewVMName, StorageID: body.StorageID,
		HostID: body.HostID,
	}
	if !protocol.ValidSnapshotOperationID(body.OperationID) || body.OperationID == body.RecoveryPointID ||
		(body.HostID != "" && !validRequestID(body.HostID)) || restore.Valid() != nil {
		fail(w, http.StatusBadRequest, "invalid restore-as-new request")
		return
	}
	if !s.checkBackupRestoreStorageReady(w, restore.HostID, restore.StorageID) {
		return
	}
	request := protocol.Command{OperationID: body.OperationID, Kind: "backup-restore-as-new", Restore: &restore}
	response, err := s.requestBackup(r.Context(), agent.BackupRequest{Command: &request})
	if err != nil {
		writeBackupError(w, err)
		return
	}
	if response.Err != nil {
		writeBackupError(w, response.Err)
		return
	}
	if response.Result == nil {
		fail(w, http.StatusServiceUnavailable, "restore operation result unavailable")
		return
	}
	reply(w, http.StatusAccepted, response.Result)
}

func (s *Service) backupOperation(w http.ResponseWriter, r *http.Request) {
	operationID := r.PathValue("operation_id")
	if !protocol.ValidSnapshotOperationID(operationID) {
		fail(w, http.StatusBadRequest, "invalid operation ID")
		return
	}
	response, err := s.requestBackup(r.Context(), agent.BackupRequest{OperationID: operationID})
	if err != nil {
		writeBackupError(w, err)
		return
	}
	if response.Err != nil {
		writeBackupError(w, response.Err)
		return
	}
	if response.Result == nil {
		fail(w, http.StatusNotFound, "backup operation not found")
		return
	}
	reply(w, http.StatusOK, response.Result)
}

func (s *Service) requestBackup(ctx context.Context, request agent.BackupRequest) (agent.BackupResponse, error) {
	handoffAgents.Lock()
	a, err := getHandoffAgent(s.cfg.AgentStateDir)
	if err == nil && a.hostID != "" {
		startHandoffAgent(s.ctx, s.cfg.AgentStateDir, a)
	}
	if err == nil && a.hostID == "" {
		err = errBackupNotEnrolled
	}
	if err != nil {
		handoffAgents.Unlock()
		return agent.BackupResponse{}, err
	}
	done, requests, hostID := a.done, a.backupRequests, a.hostID
	handoffAgents.Unlock()
	if request.Command != nil {
		cmd := request.Command
		if cmd.Kind == "backup-now" && cmd.VM != nil && cmd.VM.HostID == "" {
			cmd.VM.HostID = hostID
		}
		if cmd.Restore != nil && cmd.Restore.HostID == "" {
			cmd.Restore.HostID = hostID
		}
	}

	request.Reply = make(chan agent.BackupResponse, 1)
	select {
	case requests <- request:
	case <-done:
		return agent.BackupResponse{}, errors.New("Core agent stopped")
	case <-ctx.Done():
		return agent.BackupResponse{}, ctx.Err()
	}
	select {
	case response := <-request.Reply:
		return response, nil
	case <-done:
		return agent.BackupResponse{}, errors.New("Core agent stopped")
	case <-ctx.Done():
		return agent.BackupResponse{}, ctx.Err()
	}
}

func writeBackupError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errBackupNotEnrolled):
		fail(w, http.StatusConflict, "enroll this Core before using backup repositories")
	case errors.Is(err, agent.ErrBackupInvalid):
		fail(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, agent.ErrBackupConflict):
		fail(w, http.StatusConflict, err.Error())
	case errors.Is(err, agent.ErrBackupNotFound), errors.Is(err, agent.ErrBackupRepoNotFound), errors.Is(err, agent.ErrBackupPolicyNotFound), errors.Is(err, agent.ErrSnapshotPolicyNotFound):
		fail(w, http.StatusNotFound, err.Error())
	case agent.BackupRefusalReason(err) != "":
		fail(w, http.StatusConflict, agent.BackupRefusalReason(err))
	default:
		fail(w, http.StatusServiceUnavailable, "backup operation unavailable")
	}
}

func (s *Service) checkBackupRestoreStorageReady(w http.ResponseWriter, targetHostID, storageID string) bool {
	handoffAgents.Lock()
	a, err := getHandoffAgent(s.cfg.AgentStateDir)
	handoffAgents.Unlock()
	if err != nil || a == nil || a.store == nil {
		return true
	}
	if err := agent.CheckBackupRestoreStorageReady(a.store, storageID, targetHostID); err != nil {
		writeBackupError(w, err)
		return false
	}
	return true
}

func (s *Service) serveMasterStatsJSON(w http.ResponseWriter, r *http.Request, a *runningAgent, statsPath string, query url.Values) {
	req := r.Clone(r.Context())
	u := *r.URL
	u.Path = statsPath
	u.RawQuery = query.Encode()
	req.URL = &u
	rec := httptest.NewRecorder()
	agent.ServeStatsEndpoint(a.store, rec, req)
	ct := rec.Header().Get("Content-Type")
	body := rec.Body.Bytes()
	if rec.Code >= 400 && !strings.HasPrefix(ct, "application/json") {
		msg := strings.TrimSpace(string(body))
		if msg == "" {
			msg = http.StatusText(rec.Code)
		}
		fail(w, rec.Code, msg)
		return
	}
	if ct == "" {
		ct = "application/json"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(rec.Code)
	_, _ = w.Write(body)
}

// requireClusterHost verifies that this host is in a cluster: every host answers the backup reads.
func (s *Service) requireClusterHost(w http.ResponseWriter) *runningAgent {
	a := s.clusterAgent(w)
	if a == nil {
		return nil
	}
	if _, err := agent.Membership(a.store); err != nil {
		fail(w, http.StatusConflict, "cluster membership is unavailable")
		return nil
	}
	return a
}

func (s *Service) clusterProtectionSummary(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		fail(w, http.StatusBadRequest, "unexpected query parameters")
		return
	}
	a := s.requireClusterHost(w)
	if a == nil {
		return
	}
	extendDeadlines(w, 0, 45*time.Second)
	s.serveMasterStatsJSON(w, r, a, "/protection-summary", nil)
}

func (s *Service) clusterBackupRepositoryFiles(w http.ResponseWriter, r *http.Request) {
	repoID := r.PathValue("id")
	if !protocol.ValidSnapshotOperationID(repoID) {
		fail(w, http.StatusBadRequest, "invalid backup repository ID")
		return
	}
	q := r.URL.Query()
	for k, vals := range q {
		if (k != "path" && k != "after" && k != "read") || len(vals) != 1 {
			fail(w, http.StatusBadRequest, "invalid backup files query")
			return
		}
	}
	path := q.Get("path")
	after := q.Get("after")
	readVal, hasRead := q["read"]
	if !protocol.ValidBackupExplorerPath(path) || (after != "" && !protocol.ValidBackupExplorerName(after)) || (hasRead && readVal[0] != "1") {
		fail(w, http.StatusBadRequest, "invalid backup files query")
		return
	}
	a := s.requireClusterHost(w)
	if a == nil {
		return
	}
	outQuery := url.Values{}
	outQuery.Set("repository_id", repoID)
	outQuery.Set("path", path)
	if after != "" {
		outQuery.Set("after", after)
	}
	if hasRead {
		outQuery.Set("read", "1")
	}
	extendDeadlines(w, 0, 60*time.Second)
	s.serveMasterStatsJSON(w, r, a, "/backup-files", outQuery)
}

func (s *Service) clusterBackupCatalogPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	for k, vals := range q {
		if (k != "cursor" && k != "generation" && k != "vm_id" && k != "app_id" && k != "repository_id" && k != "search" && k != "restore_test") || len(vals) != 1 {
			fail(w, http.StatusBadRequest, "invalid backup catalog page query")
			return
		}
	}
	cursor := q.Get("cursor")
	generation := q.Get("generation")
	vmID := q.Get("vm_id")
	repoID := q.Get("repository_id")
	search := q.Get("search")
	if len(vmID) > 128 || len(repoID) > 128 || len(search) > 200 ||
		(generation != "" && (cursor == "" || !backupGenerationRe.MatchString(generation))) {
		fail(w, http.StatusBadRequest, "invalid backup catalog page query")
		return
	}
	if cursor != "" {
		if n, err := strconv.Atoi(cursor); err != nil || n < 0 {
			fail(w, http.StatusBadRequest, "invalid backup catalog cursor")
			return
		}
	}
	a := s.requireClusterHost(w)
	if a == nil {
		return
	}
	extendDeadlines(w, 0, 45*time.Second)
	s.serveMasterStatsJSON(w, r, a, "/backup-catalog", q)
}

func (s *Service) clusterBackupRunsPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	for k, vals := range q {
		if (k != "cursor" && k != "generation" && k != "recovery_point_id" && k != "vm_id" && k != "app_id" && k != "limit") || len(vals) != 1 {
			fail(w, http.StatusBadRequest, "invalid backup runs page query")
			return
		}
	}
	cursor := q.Get("cursor")
	generation := q.Get("generation")
	rpID := q.Get("recovery_point_id")
	if len(rpID) > 128 ||
		(generation != "" && (cursor == "" || !backupGenerationRe.MatchString(generation))) {
		fail(w, http.StatusBadRequest, "invalid backup runs page query")
		return
	}
	if cursor != "" {
		if n, err := strconv.Atoi(cursor); err != nil || n < 0 {
			fail(w, http.StatusBadRequest, "invalid backup runs cursor")
			return
		}
	}
	a := s.requireClusterHost(w)
	if a == nil {
		return
	}
	extendDeadlines(w, 0, 45*time.Second)
	s.serveMasterStatsJSON(w, r, a, "/backup-runs", q)
}

func (s *Service) clusterBackupWorkloads(w http.ResponseWriter, r *http.Request) {
	s.clusterBackupSummary(w, r, false)
}

func (s *Service) clusterBackupActivity(w http.ResponseWriter, r *http.Request) {
	s.clusterBackupSummary(w, r, true)
}

// clusterBackupSummary answers the Backups page's workload summary, or its activity, from this
// host's records; Core validates the filters again.
func (s *Service) clusterBackupSummary(w http.ResponseWriter, r *http.Request, activity bool) {
	q := r.URL.Query()
	if _, err := protocol.ParseBackupWorkloadQuery(q, activity); err != nil || q.Has(protocol.BackupMemberFallbackQuery) {
		fail(w, http.StatusBadRequest, "invalid backup summary query")
		return
	}
	a := s.requireClusterHost(w)
	if a == nil {
		return
	}
	path := "/backup-workloads"
	if activity {
		path = "/backup-activity"
	}
	extendDeadlines(w, 0, 45*time.Second)
	s.serveMasterStatsJSON(w, r, a, path, q)
}
