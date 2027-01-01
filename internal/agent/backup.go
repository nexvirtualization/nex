// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const clusterBackupPeerPath = "/api/v1/cluster/backup"

type clusterBackupPeerRequest struct {
	Command     protocol.Command             `json:"command"`
	Repository  protocol.BackupRepository    `json:"repository"`
	SMBIdentity *protocol.SMBStorageIdentity `json:"smb_identity,omitempty"`
	// PointPath is where the application backup the master's run names publishes.
	PointPath string `json:"point_path,omitempty"`
}

type peerSMBCapabilityRequest struct {
	Repository       protocol.BackupRepository   `json:"repository"`
	ExpectedIdentity protocol.SMBStorageIdentity `json:"expected_identity"`
}

type peerSMBCapabilityResponse struct {
	CredentialRef string                      `json:"credential_ref"`
	Identity      protocol.SMBStorageIdentity `json:"identity"`
}

type peerRemoteCapabilityResponse struct {
	CredentialRef string `json:"credential_ref"`
	Fingerprint   string `json:"fingerprint"`
	// Refused is why a Google Drive takes no backup now: it is full or at its daily limit.
	Refused string `json:"refused,omitempty"`
}

// peerBackupAdmitWait is how long a member waits to admit a run it cannot admit at the moment. It
// answers well within the master's clusterPeerClientTimeout: a refusal the master does not get
// leaves the application stopped.
var peerBackupAdmitWait = 5 * time.Second

type clusterBackupPeerResponse struct {
	Result       protocol.Result               `json:"result"`
	Point        *protocol.BackupRecoveryPoint `json:"point,omitempty"`
	Run          *protocol.BackupRun           `json:"run,omitempty"`
	IntentSHA256 string                        `json:"intent_sha256"`
	// Progress is the member's live sample of a run it is still working on.
	Progress *protocol.BackupProgress `json:"progress,omitempty"`
}

// ClusterBackupPeerHandler accepts work and reports owner evidence to the cluster master.
// Storage fencing matches backupRequestUsesStorage: credential delivery, status reads
// and repository-snapshot pages only
// touch local JSON and keep working through a host network change. Routes that prepare
// destinations or run backup/restore/forget work take the bond consumer first.
func ClusterBackupPeerHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := AuthenticateClusterMaster(s, r); err != nil {
			http.Error(w, "cluster master rejected", http.StatusUnauthorized)
			return
		}
		var request BackupRequest
		switch {
		case r.URL.Path == clusterBackupPeerPath+"/credential":
			handlePeerBackupCredential(s, w, r)
			return
		case r.URL.Path == clusterBackupPeerPath+"/forget":
			handlePeerForgetRepository(s, w, r)
			return
		case r.URL.Path == clusterBackupPeerPath+"/retain":
			handlePeerRetainRepositories(s, w, r)
			return
		case r.Method == http.MethodPost && r.URL.Path == clusterBackupPeerPath+"/space":
			handlePeerBackupSpace(s, w, r)
			return
		case r.Method == http.MethodPost && r.URL.Path == clusterBackupPeerPath+"/access":
			var repo protocol.BackupRepository
			decoder := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
			if decoder.Decode(&repo) != nil || repo.Valid() != nil || repo.ClusterID != s.State.ClusterID {
				http.Error(w, "invalid repository access probe", http.StatusBadRequest)
				return
			}
			if !protocol.BackupKindKnown(repo.Kind) {
				http.Error(w, "unsupported repository kind", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(probePeerBackupRepository(r.Context(), s, repo))
			return
		case r.Method == http.MethodPost && r.URL.Path == clusterBackupPeerPath+"/capability/smb3":
			var body peerSMBCapabilityRequest
			decoder := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
			if decoder.Decode(&body) != nil || !validPeerSMBIdentity(body.Repository, &body.ExpectedIdentity) {
				http.Error(w, "invalid SMB repository capability request", http.StatusBadRequest)
				return
			}
			ctx, release, err := vmhost.WithBondStorageConsumer(r.Context(), s.dir)
			if err != nil {
				http.Error(w, "storage is fenced for a host network change", http.StatusConflict)
				return
			}
			defer release()
			prepared, err := preparePeerRepository(ctx, s, body.Repository, &body.ExpectedIdentity)
			if err != nil {
				http.Error(w, "SMB repository capability unavailable", http.StatusConflict)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(peerSMBCapabilityResponse{CredentialRef: prepared.CredentialRef, Identity: *prepared.SMBIdentity})
			return
		// The S3 and SFTP routes are for a master on the previous release.
		case r.Method == http.MethodPost && (r.URL.Path == clusterBackupPeerPath+"/capability/remote" ||
			r.URL.Path == clusterBackupPeerPath+"/capability/s3" || r.URL.Path == clusterBackupPeerPath+"/capability/sftp"):
			var repo protocol.BackupRepository
			decoder := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
			if decoder.Decode(&repo) != nil || !validPeerRemoteIdentity(repo) {
				http.Error(w, "invalid repository capability request", http.StatusBadRequest)
				return
			}
			ctx, release, err := vmhost.WithBondStorageConsumer(r.Context(), s.dir)
			if err != nil {
				http.Error(w, "storage is fenced for a host network change", http.StatusConflict)
				return
			}
			defer release()
			prepared, err := preparePeerRepository(ctx, s, repo, nil)
			if err == nil && repo.Kind == protocol.BackupRepoKindGDrive {
				err = probePeerDrive(ctx, s, prepared)
			}
			var reply peerRemoteCapabilityResponse
			if refusal := driveBackupRefusal(err); refusal != nil {
				reply.Refused = refusal.Error()
			} else if err != nil {
				http.Error(w, "repository capability unavailable", http.StatusConflict)
				return
			} else {
				reply.CredentialRef, reply.Fingerprint = prepared.CredentialRef, prepared.RemoteIdentity.Fingerprint
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(reply)
			return
		case r.Method == http.MethodPost && r.URL.Path == clusterBackupPeerPath:
			var body clusterBackupPeerRequest
			decodeErr := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body)
			// Only an application capture runs at the master's request: a VM is captured, restored
			// and replaced by the host that runs it.
			if decodeErr != nil || body.Command.Kind != protocol.BackupKindAppBackupNow ||
				body.Repository.ID != backupCommandRepositoryID(body.Command) || body.Repository.ClusterID != s.State.ClusterID ||
				(body.Repository.Kind == protocol.BackupRepoKindSMB3 && !validPeerSMBIdentity(body.Repository, body.SMBIdentity)) ||
				(body.Repository.Kind != protocol.BackupRepoKindSMB3 && body.SMBIdentity != nil) ||
				(protocol.BackupKindIsRemote(body.Repository.Kind) && !validPeerRemoteIdentity(body.Repository)) ||
				!protocol.ValidBackupPointPath(body.PointPath, path.Base(body.PointPath)) || !protocol.BackupPointIDOf(path.Base(body.PointPath), body.Command.OperationID) {
				http.Error(w, "invalid backup request", http.StatusBadRequest)
				return
			}
			request.Command, request.PeerRepository, request.PeerSMBIdentity = &body.Command, &body.Repository, body.SMBIdentity
			request.PeerPointPath = body.PointPath
		case r.Method == http.MethodGet && len(r.URL.Path) > len(clusterBackupPeerPath)+1 &&
			strings.HasPrefix(r.URL.Path, clusterBackupPeerPath+"/"):
			request.OperationID = strings.TrimPrefix(r.URL.Path, clusterBackupPeerPath+"/")
			request.PeerStatus = true
			if !protocol.ValidSnapshotOperationID(request.OperationID) {
				http.Error(w, "invalid operation", http.StatusBadRequest)
				return
			}
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		response, err := peerBackupRequest(r.Context(), s, request)
		// A repository in use for a moment, or a copy of the application's record that is a moment
		// behind, is not worth an answer the master acts on: its application is down meanwhile.
		for deadline := time.Now().Add(peerBackupAdmitWait); !request.PeerStatus && err == nil && errors.Is(response.Err, ErrBackupUnavailable) && time.Now().Before(deadline); {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(backupRepositoryRetry):
			}
			response, err = peerBackupRequest(r.Context(), s, request)
		}
		if err != nil || response.Err != nil {
			if request.PeerStatus && errors.Is(response.Err, ErrBackupNotFound) {
				http.Error(w, "backup operation not found", http.StatusNotFound)
				return
			}
			if errors.Is(response.Err, ErrBackupConflict) || errors.Is(response.Err, ErrBackupInvalid) {
				http.Error(w, response.Err.Error(), http.StatusBadRequest)
				return
			}
			http.Error(w, cmp.Or(BackupRefusalReason(response.Err), "backup request unavailable"), http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		peerResponse := clusterBackupPeerResponse{Result: *response.Result, Point: response.Point}
		if stored, err := loadClusterBackupRun(s, response.Result.OperationID); err == nil {
			peerResponse.Run, peerResponse.IntentSHA256 = &stored, stored.IntentSHA256
		} else if receipt, err := loadClusterBackupMetadataReceipt(s, response.Result.OperationID); err == nil {
			peerResponse.IntentSHA256 = receipt.IntentSHA256
		}
		if peerResponse.IntentSHA256 == "" {
			http.Error(w, "backup operation evidence unavailable", http.StatusConflict)
			return
		}
		if progress, ok := backupProgressOf(response.Result.OperationID); request.PeerStatus && ok {
			peerResponse.Progress = &progress
		}
		_ = json.NewEncoder(w).Encode(peerResponse)
	})
}

// BackupRequest enters the same Store owner as Controller commands.
type BackupRequest struct {
	Command                 *protocol.Command
	PeerRepository          *protocol.BackupRepository
	PreviousRepository      *protocol.BackupRepository
	PeerForgetRepositoryID  string
	PeerForgetRepository    *protocol.BackupRepository
	PeerRepositorySnapshots bool
	PeerUnusedCredentials   []string // references to erase here if nothing uses them
	PeerSMBIdentity         *protocol.SMBStorageIdentity
	PeerPointPath           string
	PreparedRepository      *protocol.BackupRepository
	RepositoryMutation      *backupRepositoryMutation
	ReserveOnly             bool
	PeerStatus              bool
	OperationID             string
	List                    string // repositories | catalog (every listed point) | runs | policies | orphans | orphan-cleanup
	RepositoryID            string // orphans
	PolicyID                string
	Pause                   *bool
	RunNowVMID              string
	Reply                   chan BackupResponse
}

type BackupResponse struct {
	Result       *protocol.Result
	Point        *protocol.BackupRecoveryPoint
	Repositories []protocol.BackupRepository
	// UnusedCredentials are the references of credentials this member holds and has no use for.
	UnusedCredentials []string
	Catalog           []protocol.BackupRecoveryPoint
	Runs              []protocol.BackupRun
	Policies          []protocol.BackupPolicy
	Repository        *protocol.BackupRepository
	Policy            *protocol.BackupPolicy
	// SnapshotPolicies and SnapshotPolicy answer the snapshot policy list and commands.
	SnapshotPolicies []protocol.SnapshotPolicy
	SnapshotPolicy   *protocol.SnapshotPolicy
	Orphans          *protocol.BackupOrphanQuery
	Cleanup          *protocol.BackupOrphanCleanup
	Err              error
}

var reserveBackupRun = ReserveClusterBackupRun

func backupCommand(kind string) bool {
	return kind == "backup-now" || kind == "backup-restore-as-new" ||
		kind == protocol.BackupKindRestoreReplace || kind == protocol.BackupKindAppBackupNow || kind == protocol.BackupKindAppRestoreReplace ||
		kind == protocol.BackupKindAppRestoreRecreate
}

func backupMetadataCommand(kind string) bool {
	switch kind {
	case "backup-repository-register", "backup-repository-test", "backup-repository-forget", "backup-orphan-cleanup", "backup-policy-upsert", "backup-policy-pause", "backup-policy-delete",
		"snapshot-policy-upsert", "snapshot-policy-pause", "snapshot-policy-delete",
		"backup-policy-run-now", "backup-protect", "backup-repository-refresh":
		return true
	}
	return false
}

func backupMetadataIntent(cmd protocol.Command) (string, error) {
	raw, err := json.Marshal(cmd)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func backupCommandRepositoryID(cmd protocol.Command) string {
	switch cmd.Kind {
	case protocol.BackupKindBackupNow:
		if cmd.Backup != nil {
			return cmd.Backup.RepositoryID
		}
	case protocol.BackupKindRestoreNew:
		if cmd.Restore != nil {
			return cmd.Restore.RepositoryID
		}
	case protocol.BackupKindRestoreReplace:
		if cmd.RestoreReplace != nil {
			return cmd.RestoreReplace.RepositoryID
		}
	case protocol.BackupKindAppBackupNow:
		if cmd.AppBackup != nil {
			return cmd.AppBackup.RepositoryID
		}
	case protocol.BackupKindAppRestoreReplace:
		if cmd.AppRestoreReplace != nil {
			return cmd.AppRestoreReplace.RepositoryID
		}
	case protocol.BackupKindAppRestoreRecreate:
		if cmd.AppRestoreRecreate != nil {
			return cmd.AppRestoreRecreate.RepositoryID
		}
	}
	return ""
}

func restoreBackupCommand(kind string) bool {
	return kind == protocol.BackupKindRestoreNew || kind == protocol.BackupKindRestoreReplace
}

func backupCommandRecoveryPointID(cmd protocol.Command) string {
	switch cmd.Kind {
	case protocol.BackupKindRestoreNew:
		if cmd.Restore != nil {
			return cmd.Restore.RecoveryPointID
		}
	case protocol.BackupKindRestoreReplace:
		if cmd.RestoreReplace != nil {
			return cmd.RestoreReplace.RecoveryPointID
		}
	}
	return ""
}

func backupCommandTargetHost(cmd protocol.Command) string {
	switch cmd.Kind {
	case protocol.BackupKindBackupNow:
		if cmd.VM != nil {
			return cmd.VM.HostID
		}
	case protocol.BackupKindRestoreNew:
		if cmd.Restore != nil {
			return cmd.Restore.HostID
		}
	}
	return ""
}

func readyBackupTarget(s *Store, hostID string) error {
	if hostID == "" {
		return ErrBackupInvalid
	}
	membership, err := Membership(s)
	if err != nil || membership.ClusterID != s.State.ClusterID {
		return ErrBackupUnavailable
	}
	for _, member := range membership.Members {
		if member.HostID == hostID && member.Status == "ready" {
			return nil
		}
	}
	return ErrBackupUnavailable
}

func backupResult(id string, entry JournalEntry) *protocol.Result {
	observedAt := entry.ObservedAt
	if observedAt.IsZero() {
		observedAt = entry.RequestedAt
	}
	return &protocol.Result{OperationID: id, Status: entry.Status, Error: entry.Error, ObservedAt: observedAt}
}

// A restore request keeps the original preference for exact replay. Busy checks
// and task history must see the identity Core actually reserved instead.
func restoreTargets(s *Store, journal map[string]JournalEntry, history bool) map[string]JournalEntry {
	var resolved map[string]JournalEntry
	for id, entry := range journal {
		if entry.Command == nil || entry.Command.Restore == nil || !history && backupRunSettled(entry.Status) {
			continue
		}
		run, err := loadClusterBackupRun(s, id)
		if err != nil || run.Kind != protocol.BackupKindRestoreNew {
			continue
		}
		command := *entry.Command
		req := *command.Restore
		req.NewVMID = run.NewVMID
		if history && len(run.AdmittedSpec) > 0 {
			var spec protocol.VMCreateSpec
			if json.Unmarshal(run.AdmittedSpec, &spec) == nil {
				req.NewVMName = spec.Name
			}
		}
		command.Restore = &req
		entry.Command = &command
		if resolved == nil {
			resolved = maps.Clone(journal)
		}
		resolved[id] = entry
	}
	if resolved != nil {
		return resolved
	}
	return journal
}

func hasUnsettledBackup(journal map[string]JournalEntry, vmID string) bool {
	for _, entry := range journal {
		if entry.Command == nil || !backupCommand(entry.Command.Kind) {
			continue
		}
		if entry.Status != "pending" && entry.Status != "needs_attention" {
			continue
		}
		if vmID == "" {
			return true
		}
		if entry.Command.VM != nil && entry.Command.VM.ID == vmID {
			return true
		}
		if entry.Command.Restore != nil && entry.Command.Restore.NewVMID == vmID {
			return true
		}
		if entry.Command.RestoreReplace != nil && entry.Command.RestoreReplace.OriginalVMID == vmID {
			return true
		}
	}
	return false
}

func restoreTargetBusy(s *Store, vmID, operationID string) (bool, error) {
	if hasUnsettledBackup(restoreTargets(s, s.State.Journal, false), vmID) {
		return true, nil
	}
	return restoreRunsBusy(s, vmID, operationID)
}

// restoreRunsBusy reports an unfinished run other than operationID's that backs up, replaces or
// restores to vmID.
func restoreRunsBusy(s *Store, vmID, operationID string) (bool, error) {
	runs, err := listClusterBackupRuns(s)
	if err != nil {
		return false, err
	}
	for _, run := range runs {
		if run.OperationID != operationID && (run.Status == "pending" || run.Status == "needs_attention") &&
			(run.VMID == vmID || run.NewVMID == vmID) {
			return true, nil
		}
	}
	return false, nil
}

// listedRestorePoint resolves the point a restore names from the repository's listing.
func listedRestorePoint(s *Store, repositoryID, pointID string) (protocol.BackupRecoveryPoint, error) {
	return checkRestorePoint(listedBackupPoint(s, repositoryID, pointID))
}

// errRestorePointDamaged is the one answer to a restore of a backup that is missing files, its own
// or those of an earlier backup it builds on.
const errRestorePointDamaged = backupPointDamaged("This backup, or an earlier one it needs, is damaged or incomplete. Try another backup.")

// restorePointError gives a damaged point that answer and logs what is wrong with it.
func restorePointError(pointPath string, err error) error {
	if errors.As(err, new(backupPointDamaged)) {
		log.Printf("backup %s cannot be restored: %v", pointPath, err)
		return errRestorePointDamaged
	}
	return err
}

func checkRestorePoint(point protocol.BackupRecoveryPoint, err error) (protocol.BackupRecoveryPoint, error) {
	if err == nil && point.Unrestorable != "" {
		log.Printf("backup %s cannot be restored: %s", point.ID, point.Unrestorable)
		return point, backupRefusal(errRestorePointDamaged)
	}
	return point, err
}

// acceptBackupRequest runs only on Run's Store-owning goroutine.
func acceptBackupRequest(ctx context.Context, s *Store, request BackupRequest) BackupResponse {
	// One VM's run-now is reserved by the VM's own host, with no receipt on the master.
	if request.Command == nil || !backupMetadataCommand(request.Command.Kind) ||
		request.Command.Kind == protocol.BackupKindPolicyRunNow && request.Command.VM != nil {
		return acceptBackupRequestUnrecorded(ctx, s, request)
	}
	cmd := *request.Command
	if !protocol.ValidSnapshotOperationID(cmd.OperationID) || request.OperationID != "" {
		return BackupResponse{Err: ErrBackupInvalid}
	}
	intent, err := backupMetadataIntent(cmd)
	if err != nil {
		return BackupResponse{Err: err}
	}
	if cmd.Kind == "backup-repository-register" && !request.ReserveOnly && request.RepositoryMutation == nil && cmd.BackupRepository != nil {
		repo := *request.Command.BackupRepository
		clusterBackupAuthorityMu.Lock()
		mutation, err := reserveBackupRepositoryMutation(s, repo.ID)
		clusterBackupAuthorityMu.Unlock()
		if err != nil {
			return BackupResponse{Err: err}
		}
		defer mutation.release()
		request.RepositoryMutation = mutation
		if protocol.BackupKindHasCredential(repo.Kind) {
			defer beginBackupCredentialPreparation(s, repo.CredentialRef)()
		}
	}
	clusterBackupAuthorityMu.Lock()
	receipt, err := loadClusterBackupMetadataReceipt(s, cmd.OperationID)
	if err == nil {
		if receipt.Kind != cmd.Kind || receipt.IntentSHA256 != intent {
			clusterBackupAuthorityMu.Unlock()
			return BackupResponse{Err: ErrBackupConflict}
		}
		clusterBackupAuthorityMu.Unlock()
		if cmd.Kind == "backup-repository-forget" && !request.ReserveOnly && receipt.Status != "pending" {
			if err := reconcileCatalogMetadataJournal(s, cmd.OperationID); err != nil {
				return BackupResponse{Err: err}
			}
		}
		if receipt.Status == "pending" && !request.ReserveOnly && cmd.Kind == "backup-policy-delete" {
			return retryPolicyDelete(ctx, s, cmd, receipt)
		}
		if receipt.Status == "pending" && !request.ReserveOnly &&
			(backupCatalogCommand(cmd.Kind) || cmd.Kind == protocol.BackupKindPolicyRunNow) {
			return finishBackupMetadataRequest(ctx, s, request, receipt)
		}
		if receipt.Status == "pending" && cmd.Kind == "backup-repository-register" &&
			request.PreparedRepository != nil && request.RepositoryMutation != nil && !request.ReserveOnly {
			return finishBackupMetadataRequest(ctx, s, request, receipt)
		}
		status := receipt.Status
		if status == "pending" && !request.ReserveOnly {
			status = "needs_attention"
		}
		return BackupResponse{Result: &protocol.Result{OperationID: cmd.OperationID, Status: status, Error: receipt.Error, ObservedAt: receipt.ObservedAt}}
	}
	if !errors.Is(err, os.ErrNotExist) {
		clusterBackupAuthorityMu.Unlock()
		return BackupResponse{Err: err}
	}
	if entry, ok := s.State.Journal[cmd.OperationID]; ok {
		if entry.Command == nil || !reflect.DeepEqual(*entry.Command, cmd) || entry.Status != "pending" {
			clusterBackupAuthorityMu.Unlock()
			return BackupResponse{Err: ErrBackupConflict}
		}
	}
	if _, err := loadClusterBackupRun(s, cmd.OperationID); err == nil {
		clusterBackupAuthorityMu.Unlock()
		return BackupResponse{Err: ErrBackupConflict}
	} else if !errors.Is(err, os.ErrNotExist) {
		clusterBackupAuthorityMu.Unlock()
		return BackupResponse{Err: err}
	}
	if err := masterBackupCluster(s, s.State.ClusterID); err != nil {
		clusterBackupAuthorityMu.Unlock()
		return BackupResponse{Err: err}
	}
	if err := requireClusterAuthorityWritable(s); err != nil {
		clusterBackupAuthorityMu.Unlock()
		return BackupResponse{Err: err}
	}
	if cmd.Kind == "backup-policy-delete" && cmd.PolicyDelete != nil {
		// A pending delete receipt then always means the policy existed, so a retry that finds it gone succeeded.
		if _, err := GetClusterBackupPolicy(s, cmd.PolicyDelete.PolicyID); err != nil {
			clusterBackupAuthorityMu.Unlock()
			return BackupResponse{Err: err}
		}
	}
	receipt = protocol.BackupMetadataReceipt{OperationID: cmd.OperationID, Kind: cmd.Kind,
		IntentSHA256: intent, Status: "pending", ObservedAt: time.Now().UTC()}
	err = saveClusterBackupMetadataReceipt(s, receipt)
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		return BackupResponse{Err: err}
	}
	if request.ReserveOnly {
		return BackupResponse{Result: &protocol.Result{OperationID: cmd.OperationID, Status: "pending", ObservedAt: receipt.ObservedAt}}
	}
	return finishBackupMetadataRequest(ctx, s, request, receipt)
}

func finishBackupMetadataRequest(ctx context.Context, s *Store, request BackupRequest, receipt protocol.BackupMetadataReceipt) BackupResponse {
	response := acceptBackupRequestUnrecorded(ctx, s, request)
	if request.Command.Kind == "backup-repository-register" && request.PreparedRepository != nil && request.PreviousRepository != nil && response.Err != nil {
		// The owner still has native rollback to perform; a failed receipt here
		// would prematurely make the replacement credential retireable.
		return response
	}
	return settleBackupMetadataResponse(s, *request.Command, receipt, response)
}
func backupRegistrationFailure(cmd protocol.Command, err error) BackupResponse {
	status := "failed"
	if errors.Is(err, vmhost.ErrStorageRollbackUncertain) {
		status = "needs_attention"
	}
	return BackupResponse{Err: err, Result: &protocol.Result{
		OperationID: cmd.OperationID, Status: status, Error: err.Error(), ObservedAt: time.Now().UTC(),
	}}
}

func settleBackupMetadataResponse(s *Store, cmd protocol.Command, receipt protocol.BackupMetadataReceipt, response BackupResponse) BackupResponse {
	if response.Result == nil {
		terminal := errors.Is(response.Err, ErrBackupInvalid) || errors.Is(response.Err, ErrBackupNotFound) ||
			errors.Is(response.Err, ErrBackupPolicyNotFound) || errors.Is(response.Err, ErrSnapshotPolicyNotFound) || errors.Is(response.Err, ErrBackupRepoNotFound) ||
			(cmd.Kind == "backup-policy-upsert" || cmd.Kind == "snapshot-policy-upsert") && errors.Is(response.Err, ErrBackupConflict) ||
			cmd.Kind == "backup-policy-upsert" && BackupRefusalReason(response.Err) != ""
		if response.Err != nil && (terminal || cmd.Kind == "backup-repository-refresh") {
			clusterBackupAuthorityMu.Lock()
			writeErr := requireClusterAuthorityWritable(s)
			if writeErr == nil {
				if terminal {
					receipt.Status = "failed"
				}
				receipt.Error, receipt.ObservedAt = response.Err.Error(), time.Now().UTC()
				writeErr = saveClusterBackupMetadataReceipt(s, receipt)
			}
			clusterBackupAuthorityMu.Unlock()
			if writeErr != nil {
				response.Err = errors.Join(response.Err, writeErr)
				return response
			}
		}
		return response
	}
	clusterBackupAuthorityMu.Lock()
	var err error
	// Registration owns its reservation through native cleanup. Its final
	// outcome must remain durable even if authority froze after admission.
	if cmd.Kind != "backup-repository-register" {
		err = requireClusterAuthorityWritable(s)
	}
	if err == nil {
		receipt.Status, receipt.Error, receipt.ObservedAt = response.Result.Status, response.Result.Error, response.Result.ObservedAt
		err = saveClusterBackupMetadataReceipt(s, receipt)
	}
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		response.Err = errors.Join(response.Err, err)
		return response
	}
	if backupCatalogCommand(cmd.Kind) {
		if err := reconcileCatalogMetadataJournal(s, cmd.OperationID); err != nil {
			return BackupResponse{Err: err}
		}
	}
	return response
}

func backupCatalogCommand(kind string) bool {
	return kind == "backup-repository-refresh" || kind == "backup-repository-forget" || kind == "backup-orphan-cleanup" || kind == "backup-protect"
}

// A Core-local exact retry can settle the receipt after the Controller's
// journal reached needs_attention. Keep its reported outcome in step, including
// after a crash between those two durable writes.
func reconcileCatalogMetadataJournal(s *Store, id string) error {
	entry, ok := s.State.Journal[id]
	if !ok || entry.Command == nil ||
		!backupCatalogCommand(entry.Command.Kind) ||
		(entry.Status != "pending" && entry.Status != "needs_attention") {
		return nil
	}
	receipt, err := loadClusterBackupMetadataReceipt(s, id)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return persistenceError{err}
	}
	intent, err := backupMetadataIntent(*entry.Command)
	if err != nil || entry.Command.OperationID != id || receipt.Kind != entry.Command.Kind || receipt.IntentSHA256 != intent {
		return ErrBackupConflict
	}
	if receipt.Status != "succeeded" && receipt.Status != "failed" {
		return nil
	}
	if err := requireClusterAuthorityWritable(s); err != nil {
		return err
	}
	return completeBackgroundManagedCommand(s, managedCompletion{result: protocol.Result{
		OperationID: id, Status: receipt.Status, Error: receipt.Error, ObservedAt: receipt.ObservedAt,
	}, background: true}, nil)
}

func reserveBackupMetadataReceipt(s *Store, cmd protocol.Command) error {
	request := BackupRequest{Command: &cmd, ReserveOnly: true}
	response := acceptBackupRequest(context.Background(), s, request)
	if response.Err != nil {
		return response.Err
	}
	if response.Result == nil || response.Result.Status != "pending" {
		return ErrBackupConflict
	}
	return nil
}

func backupRequestUsesStorage(request BackupRequest) bool {
	if request.Command == nil {
		// PeerRepositorySnapshots only pages local registration JSON, and unused credentials are
		// local files; forget and orphan queries reach native repository storage.
		return request.PeerForgetRepositoryID != "" || request.List == "orphans"
	}
	switch request.Command.Kind {
	case "snapshot-policy-upsert", "snapshot-policy-pause", "snapshot-policy-delete",
		"backup-policy-upsert", "backup-policy-pause", "backup-policy-delete":
		return request.PeerRepository != nil
	}
	return true
}

// backupStatusStatLimit bounds the one repository read a status query makes on Run's goroutine.
const backupStatusStatLimit = 10 * time.Second

func acceptBackupRequestUnrecorded(ctx context.Context, s *Store, request BackupRequest) BackupResponse {
	// Only the branches that reach native repository storage are fenced; list reads and
	// policy edits touch local JSON and must keep working through a host network change.
	if backupRequestUsesStorage(request) {
		var release func()
		var err error
		ctx, release, err = vmhost.WithBondStorageConsumer(ctx, s.dir)
		if err != nil {
			return BackupResponse{Err: err}
		}
		defer release()
	}
	if request.PeerRepositorySnapshots || request.PeerForgetRepositoryID != "" || len(request.PeerUnusedCredentials) > 0 {
		return acceptPeerRepositoryForget(ctx, s, request)
	}
	if request.Command == nil {
		switch request.List {
		case "repositories":
			repos, err := readableBackupRepositories(s)
			if err != nil {
				return BackupResponse{Err: err}
			}
			return BackupResponse{Repositories: repos}
		case "catalog":
			repos, err := readableBackupRepositories(s)
			if err != nil {
				return BackupResponse{Err: err}
			}
			listStaleRepositories(s, repos)
			var points []protocol.BackupRecoveryPoint
			for _, repo := range repos {
				listing, _ := s.backupListing(repo.ID)
				points = append(points, listing.Points...)
			}
			return BackupResponse{Catalog: points}
		case "runs":
			runs, _, err := clusterBackupHistory(s)
			if err != nil {
				return BackupResponse{Err: ErrBackupUnavailable}
			}
			return BackupResponse{Runs: runs}
		case "policies":
			policies, err := ListClusterBackupPolicies(s)
			if errors.Is(err, ErrBackupUnavailable) {
				// A member shows the jobs in its replica, read only.
				var jobs hostBackupJobs
				jobs, err = loadHostBackupJobs(s)
				policies = listedBackupPolicies(jobs.policies)
			}
			if err != nil {
				return BackupResponse{Err: err}
			}
			return BackupResponse{Policies: policies}
		case "snapshot-policies":
			policies, err := ListClusterSnapshotPolicies(s)
			if err != nil {
				return BackupResponse{Err: err}
			}
			return BackupResponse{SnapshotPolicies: policies}
		case "orphans":
			orphans, err := queryBackupOrphans(ctx, s, request.RepositoryID)
			return BackupResponse{Orphans: &orphans, Err: err}
		case "orphan-cleanup":
			cleanup, err := loadOrphanCleanup(s, request.OperationID)
			if errors.Is(err, os.ErrNotExist) {
				err = ErrBackupNotFound
			}
			return BackupResponse{Cleanup: &cleanup, Err: err}
		case "":
			if request.OperationID == "" {
				return BackupResponse{Err: ErrBackupInvalid}
			}
			entry, ok := s.State.Journal[request.OperationID]
			if !ok || entry.Command == nil || !backupCommand(entry.Command.Kind) && entry.Command.Kind != "vm-release-retained" {
				receipt, err := loadClusterBackupMetadataReceipt(s, request.OperationID)
				if err != nil {
					return BackupResponse{Err: ErrBackupNotFound}
				}
				status := receipt.Status
				if status == "pending" && !request.PeerStatus && receipt.Kind != "backup-repository-refresh" {
					status = "needs_attention"
				}
				return BackupResponse{Result: &protocol.Result{OperationID: receipt.OperationID, Status: status, Error: receipt.Error, ObservedAt: receipt.ObservedAt}}
			}
			response := BackupResponse{Result: backupResult(request.OperationID, entry)}
			if entry.Status == "succeeded" && (entry.Command.Kind == protocol.BackupKindBackupNow || entry.Command.Kind == protocol.BackupKindAppBackupNow) {
				if run, err := loadClusterBackupRun(s, request.OperationID); err == nil {
					// A member keeps no listing: it reads the one point its run published, for its master.
					if point, err := listedBackupPoint(s, run.RepositoryID, run.RecoveryPointID); err == nil {
						response.Point = &point
					} else if request.PeerStatus {
						statCtx, cancel := context.WithTimeout(ctx, backupStatusStatLimit)
						if point, err := statBackupPoint(statCtx, s, run.RepositoryID, run.PointPath); err == nil && point.ManifestSHA256 == run.ManifestSHA256 {
							response.Point = &point
						}
						cancel()
					}
				}
			}
			return response
		default:
			return BackupResponse{Err: ErrBackupInvalid}
		}
	}
	cmd := request.Command
	if request.OperationID != "" || !protocol.ValidSnapshotOperationID(cmd.OperationID) {
		return BackupResponse{Err: ErrBackupInvalid}
	}
	if request.PeerRepository != nil {
		if request.RepositoryMutation == nil {
			clusterBackupAuthorityMu.Lock()
			mutation, err := reserveBackupRepositoryMutation(s, request.PeerRepository.ID)
			clusterBackupAuthorityMu.Unlock()
			if err != nil {
				if errors.Is(err, ErrBackupConflict) {
					// Another operation holds the repository, for example the master's access
					// probe. The caller sees a retryable 409, not a permanent refusal.
					err = ErrBackupUnavailable
				}
				return BackupResponse{Err: err}
			}
			defer mutation.release()
			request.RepositoryMutation = mutation
		}
		repo := *request.PeerRepository
		if !protocol.BackupKindKnown(repo.Kind) {
			return BackupResponse{Err: ErrBackupUnavailable}
		}
		if repo.Kind == protocol.BackupRepoKindNFS && repo.Identity == nil ||
			repo.Kind == protocol.BackupRepoKindSMB3 && !validPeerSMBIdentity(repo, request.PeerSMBIdentity) ||
			repo.Kind != protocol.BackupRepoKindSMB3 && request.PeerSMBIdentity != nil ||
			protocol.BackupKindIsRemote(repo.Kind) && !validPeerRemoteIdentity(repo) {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		membership, err := Membership(s)
		if err != nil || membership.MasterHostID == s.State.HostID ||
			repo.Valid() != nil || repo.ClusterID != s.State.ClusterID ||
			backupCommandRepositoryID(*cmd) != repo.ID {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		// An application command names no host: the master chose this one when it reserved the run.
		if !backupCommand(cmd.Kind) || cmd.Kind != protocol.BackupKindAppBackupNow && backupCommandTargetHost(*cmd) != s.State.HostID ||
			(cmd.VM != nil && cmd.VM.ClusterID != s.State.ClusterID) {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		prepared := protocol.BackupRepository{}
		if request.PreparedRepository != nil {
			prepared = *request.PreparedRepository
		} else {
			adopt := repo
			adopt.SMBIdentity = request.PeerSMBIdentity
			prepared, err = prepareBackupRepositoryForAdoption(ctx, s, adopt, request.RepositoryMutation)
			if err != nil {
				return BackupResponse{Err: err}
			}
		}
		if !preparedBackupRepositoryMatches(repo, prepared) {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		if repo.Kind == protocol.BackupRepoKindSMB3 && !samePeerSMBIdentity(request.PeerSMBIdentity, prepared.SMBIdentity) {
			return BackupResponse{Err: ErrBackupConflict}
		}
		if repo.Kind == protocol.BackupRepoKindNFS && !reflect.DeepEqual(prepared.Identity, repo.Identity) {
			return BackupResponse{Err: ErrBackupConflict}
		}
		// The master's access probe writes this file from another goroutine.
		clusterBackupAuthorityMu.Lock()
		err = adoptPeerBackupRepository(s, request, repo, prepared)
		clusterBackupAuthorityMu.Unlock()
		if err != nil {
			return BackupResponse{Err: err}
		}
		// Adoption is durable before run admission, which takes its own repository
		// exclusion and rejects a competing mutation before any native execution.
		request.RepositoryMutation.release()
		request.RepositoryMutation = nil
	} else if backupCommand(cmd.Kind) && cmd.Kind != protocol.BackupKindBackupNow && cmd.Kind != protocol.BackupKindRestoreNew {
		membership, err := Membership(s)
		if err != nil || membership.MasterHostID != s.State.HostID {
			return BackupResponse{Err: ErrBackupUnavailable}
		}
	}
	switch cmd.Kind {
	case "backup-repository-register":
		if cmd.BackupRepository == nil {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		repo := *cmd.BackupRepository
		if repo.ClusterID == "" {
			repo.ClusterID = s.State.ClusterID
		}
		if repo.Valid() != nil || repo.ClusterID == "" {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		if repo.Kind == protocol.BackupRepoKindSMB3 && request.PreviousRepository == nil {
			if previous, err := GetClusterBackupRepository(s, repo.ID); err == nil {
				request.PreviousRepository = &previous
			} else if !errors.Is(err, ErrBackupRepoNotFound) {
				return BackupResponse{Err: err}
			}
		}
		prepared := request.PreparedRepository
		if prepared == nil {
			result, err := prepareBackupRepositoryForRegistration(ctx, s, repo, cmd.OperationID, cmd.ReplaceRepository, request.RepositoryMutation)
			if err != nil {
				return backupRegistrationFailure(*cmd, err)
			}
			prepared = &result
		}
		saved, err := upsertClusterBackupRepositoryPrepared(s, repo, *prepared, cmd.ReplaceRepository != "", request.RepositoryMutation)
		if err != nil {
			if request.PreparedRepository == nil && request.PreviousRepository != nil {
				request.PreparedRepository = prepared
				cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				err = errors.Join(err, rollbackBackupRepositoryRegistration(cleanup, s, request))
			}
			return backupRegistrationFailure(*cmd, err)
		}
		now := time.Now().UTC()
		return BackupResponse{
			Result:     &protocol.Result{OperationID: cmd.OperationID, Status: "succeeded", ObservedAt: now},
			Repository: &saved,
		}
	case "backup-repository-test":
		if cmd.BackupRepository == nil || !protocol.ValidSnapshotOperationID(cmd.BackupRepository.ID) {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		repo := protocol.BackupRepository{}
		var err error
		if request.PreparedRepository != nil {
			repo = *request.PreparedRepository
			err = saveClusterBackupRepositoryAccess(s, repo)
		} else {
			repo, err = TestClusterBackupRepositoryAccess(s, cmd.BackupRepository.ID)
		}
		if err != nil {
			return BackupResponse{Err: err}
		}
		now := time.Now().UTC()
		status, errText := "succeeded", ""
		if repo.Access.Status != "ok" {
			status, errText = "failed", repo.Access.Error
		}
		return BackupResponse{
			Result:     &protocol.Result{OperationID: cmd.OperationID, Status: status, Error: errText, ObservedAt: now},
			Repository: &repo,
		}
	case "backup-repository-forget":
		if cmd.ForgetRepository == nil || cmd.ForgetRepository.Valid() != nil {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		result := protocol.Result{OperationID: cmd.OperationID, Status: "succeeded", ObservedAt: time.Now().UTC()}
		if err := forgetClusterBackupRepository(ctx, s, *cmd.ForgetRepository); err != nil {
			var refusal backupRefusal
			if !errors.As(err, &refusal) {
				return BackupResponse{Err: err}
			}
			result.Status, result.Error = "failed", err.Error()
		}
		return BackupResponse{Result: &result}
	case "backup-orphan-cleanup":
		if cmd.OrphanCleanup == nil || cmd.OrphanCleanup.Valid() != nil {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		result := protocol.Result{OperationID: cmd.OperationID, Status: "succeeded", ObservedAt: time.Now().UTC()}
		cleanup, err := cleanupBackupOrphans(ctx, s, cmd.OperationID, *cmd.OrphanCleanup)
		var refusal backupRefusal
		switch {
		case errors.As(err, &refusal):
			result.Status, result.Error = "failed", err.Error()
		case err != nil:
			return BackupResponse{Err: err}
		case cleanup.Status == "failed":
			result.Status, result.Error = "failed", cleanup.Error
		}
		return BackupResponse{Result: &result}
	case "snapshot-policy-upsert", "snapshot-policy-pause", "snapshot-policy-delete":
		return executeSnapshotPolicyCommand(s, *cmd)
	case "backup-policy-upsert":
		if cmd.BackupPolicy == nil {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		pol := *cmd.BackupPolicy
		if pol.ClusterID == "" {
			pol.ClusterID = s.State.ClusterID
		}
		if pol.Valid() != nil || pol.ClusterID == "" {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		saved, err := UpsertClusterBackupPolicy(s, pol)
		if err != nil {
			return BackupResponse{Err: err}
		}
		return BackupResponse{
			Result: &protocol.Result{OperationID: cmd.OperationID, Status: "succeeded", ObservedAt: time.Now().UTC()},
			Policy: &saved,
		}
	case "backup-policy-delete":
		if cmd.PolicyDelete == nil || cmd.PolicyDelete.Valid() != nil {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		result := protocol.Result{OperationID: cmd.OperationID, Status: "succeeded", ObservedAt: time.Now().UTC()}
		if err := deleteClusterBackupPolicy(s, *cmd.PolicyDelete); err != nil {
			var refusal backupRefusal
			if !errors.As(err, &refusal) {
				return BackupResponse{Err: err}
			}
			result.Status, result.Error = "failed", err.Error()
		}
		return BackupResponse{Result: &result}
	case "backup-policy-pause":
		if cmd.BackupPolicy == nil || !protocol.ValidSnapshotOperationID(cmd.BackupPolicy.ID) {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		saved, err := SetClusterBackupPolicyPaused(s, cmd.BackupPolicy.ID, cmd.BackupPolicy.Paused)
		if err != nil {
			return BackupResponse{Err: err}
		}
		return BackupResponse{
			Result: &protocol.Result{OperationID: cmd.OperationID, Status: "succeeded", ObservedAt: time.Now().UTC()},
			Policy: &saved,
		}
	case "backup-policy-run-now":
		if cmd.BackupPolicy == nil || !protocol.ValidSnapshotOperationID(cmd.BackupPolicy.ID) {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		if cmd.VM == nil {
			// The whole job: its occurrence time is when this request was admitted, so a retry
			// names the same occurrence.
			receipt, err := loadClusterBackupMetadataReceipt(s, cmd.OperationID)
			if err != nil {
				return BackupResponse{Err: err}
			}
			policy, err := RequestClusterBackupPolicyRun(s, cmd.BackupPolicy.ID, receipt.ObservedAt)
			if err != nil {
				return BackupResponse{Err: err}
			}
			// The acknowledgement records the occurrence, which must survive receipt settlement.
			result := protocol.Result{OperationID: cmd.OperationID, Status: "succeeded", ObservedAt: receipt.ObservedAt.UTC().Truncate(time.Second)}
			return BackupResponse{Result: &result, Policy: &policy}
		}
		run, err := ReservePolicyRunNow(s, cmd.BackupPolicy.ID, cmd.VM.ID, cmd.OperationID)
		if err != nil {
			return BackupResponse{Err: err}
		}
		pol := *cmd.BackupPolicy
		if entry, ok := s.State.Journal[cmd.OperationID]; ok && run.Status == "pending" {
			return BackupResponse{Result: backupResult(cmd.OperationID, entry), Policy: &pol}
		}
		return BackupResponse{
			Result: &protocol.Result{OperationID: run.OperationID, Status: run.Status, Error: run.Error, ObservedAt: time.Now().UTC()},
			Policy: &pol,
		}
	case "backup-protect":
		if cmd.BackupProtect == nil || cmd.BackupProtect.Valid() != nil {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		point, err := SetClusterBackupPointProtected(s, *cmd.BackupProtect)
		if err != nil {
			return BackupResponse{Err: err}
		}
		return BackupResponse{
			Result:  &protocol.Result{OperationID: cmd.OperationID, Status: "succeeded", ObservedAt: time.Now().UTC()},
			Catalog: []protocol.BackupRecoveryPoint{point},
		}
	case "backup-repository-refresh":
		if cmd.BackupRefresh == nil || cmd.BackupRefresh.Valid() != nil {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		if err := masterBackupCluster(s, s.State.ClusterID); err != nil {
			return BackupResponse{Err: err}
		}
		listing, err := s.refreshBackupListing(ctx, cmd.BackupRefresh.RepositoryID)
		if err != nil {
			return BackupResponse{Err: err}
		}
		return BackupResponse{
			Result:  &protocol.Result{OperationID: cmd.OperationID, Status: "succeeded", ObservedAt: listing.ListedAt},
			Catalog: listing.Points,
		}
	}
	if cmd.Kind == "vm-release-retained" && cmd.ReleaseRetained != nil {
		// A local caller names only the VM; the release always runs on this host.
		cmd.ReleaseRetained.ClusterID, cmd.ReleaseRetained.HostID = s.State.ClusterID, s.State.HostID
	} else if !backupCommand(cmd.Kind) {
		return BackupResponse{Err: ErrBackupInvalid}
	}
	if old, ok := s.State.Journal[cmd.OperationID]; ok {
		if old.Command == nil || old.Command.Kind != cmd.Kind || !sameBackupRequest(old.Command, cmd) {
			return BackupResponse{Err: ErrBackupConflict}
		}
		if request.PeerRepository != nil && !old.PeerDispatched {
			old.PeerDispatched = true
			s.State.Journal[cmd.OperationID] = old
			if err := s.Save(); err != nil {
				return BackupResponse{Err: persistenceError{err}}
			}
		}
		return BackupResponse{Result: backupResult(cmd.OperationID, old)}
	}
	if request.PeerRepository == nil && restoreBackupCommand(cmd.Kind) {
		if run, err := loadClusterBackupRun(s, cmd.OperationID); err == nil {
			intent, intentErr := backupIntentSHA256(*cmd)
			if intentErr != nil || run.Kind != cmd.Kind || run.IntentSHA256 != intent {
				return BackupResponse{Err: ErrBackupConflict}
			}
			if run.Status != "pending" && run.Status != "needs_attention" {
				return BackupResponse{Result: &protocol.Result{OperationID: cmd.OperationID,
					Status: run.Status, Error: run.Error, ObservedAt: run.UpdatedAt}}
			}
			// An unfinished run with no journal entry, which a change of master leaves, is journaled
			// again and resumes from its stage with the point it was admitted with.
			accepted := protocol.Command{OperationID: cmd.OperationID, Kind: cmd.Kind, Restore: cmd.Restore, RestoreReplace: cmd.RestoreReplace}
			if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{accepted}}); err != nil {
				return BackupResponse{Err: persistenceError{err}}
			}
			return BackupResponse{Result: backupResult(cmd.OperationID, s.State.Journal[cmd.OperationID])}
		} else if !errors.Is(err, os.ErrNotExist) {
			return BackupResponse{Err: err}
		}
	}
	switch cmd.Kind {
	case "backup-now":
		if cmd.Backup == nil || cmd.Backup.Valid() != nil || cmd.VM == nil || cmd.Restore != nil {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		journal := restoreTargets(s, s.State.Journal, false)
		if pendingVMCommand(journal, cmd.VM.ID) != "" || hasUnsettledBackup(journal, cmd.VM.ID) || hasUnsettledSnapshot(journal, cmd.VM.ID) {
			return BackupResponse{Err: backupBusy("this VM has another backup, snapshot or change in progress; wait for it to finish, then try again")}
		}
		vm, err := localBackupVM(s, cmd.VM.ID, cmd.VM.HostID)
		if err != nil {
			return BackupResponse{Err: err}
		}
		repo, err := backupRepositoryRecord(s, cmd.Backup.RepositoryID)
		if err != nil {
			return BackupResponse{Err: err}
		}
		now := time.Now().UTC()
		pointPath := newBackupPointPath(s, repo, protocol.BackupLayoutVMs, vm.Name, vm.ID, cmd.OperationID, now)
		state, stateErr := vmhost.ManagedVMState(ctx, vm.ID)
		if stateErr != nil {
			return BackupResponse{Err: ErrBackupUnavailable}
		}
		if reason := vmhost.RefuseOnlineBackupAdmission(cmd.Backup.EffectiveConsistency(), state); reason != "" {
			return BackupResponse{Err: fmt.Errorf("%w: %s", ErrBackupInvalid, reason)}
		}
		accepted := protocol.Command{OperationID: cmd.OperationID, Kind: cmd.Kind, VM: &vm, Backup: cmd.Backup}
		intent, err := backupIntentSHA256(accepted)
		if err != nil {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		if _, err := reserveBackupRun(s, protocol.BackupRun{
			OperationID: cmd.OperationID, Kind: protocol.BackupKindBackupNow, ClusterID: s.State.ClusterID,
			VMID: vm.ID, HostID: vm.HostID, RepositoryID: cmd.Backup.RepositoryID, RecoveryPointID: path.Base(pointPath),
			PointPath: pointPath, IntentSHA256: intent, Stage: "reserved", Status: "pending", CreatedAt: now,
		}); err != nil {
			return BackupResponse{Err: err}
		}
		if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{accepted}}); err != nil {
			return BackupResponse{Err: persistenceError{err}}
		}
		return BackupResponse{Result: backupResult(cmd.OperationID, s.State.Journal[cmd.OperationID])}
	case "backup-restore-as-new":
		if cmd.Restore == nil || cmd.Restore.Valid() != nil || cmd.Backup != nil || cmd.RestoreReplace != nil || request.PeerRepository != nil {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		if cmd.Restore.HostID != s.State.HostID {
			return BackupResponse{Err: fmt.Errorf("%w: a restore as new runs on the host it restores to; send it to host %s", ErrBackupConflict, cmd.Restore.HostID)}
		}
		accepted := protocol.Command{OperationID: cmd.OperationID, Kind: cmd.Kind, Restore: cmd.Restore}
		if err := ensureBackupRunReserved(s, accepted); err != nil {
			return BackupResponse{Err: err}
		}
		if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{accepted}}); err != nil {
			return BackupResponse{Err: persistenceError{err}}
		}
		return BackupResponse{Result: backupResult(cmd.OperationID, s.State.Journal[cmd.OperationID])}
	case protocol.BackupKindRestoreReplace:
		// The VM's own host runs its replace, master or member, admitted like an edit of the VM.
		if cmd.RestoreReplace == nil || cmd.RestoreReplace.Valid() != nil || cmd.Backup != nil || cmd.Restore != nil || request.PeerRepository != nil {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		if busy, err := restoreTargetBusy(s, cmd.RestoreReplace.OriginalVMID, cmd.OperationID); err != nil {
			return BackupResponse{Err: err}
		} else if busy || pendingVMCommand(restoreTargets(s, s.State.Journal, false), cmd.RestoreReplace.OriginalVMID) != "" {
			return BackupResponse{Err: ErrBackupConflict}
		}
		accepted := protocol.Command{OperationID: cmd.OperationID, Kind: cmd.Kind, RestoreReplace: cmd.RestoreReplace}
		if err := ensureBackupRunReserved(s, accepted); err != nil {
			return BackupResponse{Err: err}
		}
		if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{accepted}}); err != nil {
			return BackupResponse{Err: persistenceError{err}}
		}
		return BackupResponse{Result: backupResult(cmd.OperationID, s.State.Journal[cmd.OperationID])}
	case protocol.BackupKindAppBackupNow:
		if cmd.AppBackup == nil || cmd.AppBackup.Valid() != nil || cmd.VM != nil || cmd.Backup != nil {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		if request.PeerRepository == nil {
			if err := ensureBackupRunReserved(s, *cmd); err != nil {
				return BackupResponse{Err: err}
			}
		} else {
			// A member keeps the run the master reserved, from the command the master sends for it.
			run := protocol.BackupRun{OperationID: cmd.OperationID, Kind: cmd.Kind, ClusterID: s.State.ClusterID, AppID: cmd.AppBackup.AppID,
				HostID: s.State.HostID, RepositoryID: cmd.AppBackup.RepositoryID, RecoveryPointID: path.Base(request.PeerPointPath), PointPath: request.PeerPointPath,
				CaptureMode: cmd.AppBackup.Consistency, AppFolders: cmd.AppBackup.Folders, PolicyID: cmd.AppBackup.PolicyID,
				Stage: "reserved", Status: "pending", CreatedAt: time.Now().UTC()}
			if !reflect.DeepEqual(appBackupCommand(run), *cmd) {
				return BackupResponse{Err: ErrBackupInvalid}
			}
			// The master sends a stopped capture once the application is held; a replica that has
			// not caught up yet is asked again.
			if appBackupStops(run) {
				if _, err := appBackupHeldSince(s, run.AppID, run.OperationID); err != nil {
					return BackupResponse{Err: ErrBackupUnavailable}
				}
			}
			var err error
			if run.IntentSHA256, err = backupIntentSHA256(*cmd); err != nil {
				return BackupResponse{Err: ErrBackupInvalid}
			}
			if _, err := reserveBackupRun(s, run); err != nil {
				return BackupResponse{Err: err}
			}
		}
		if err := applyResponseWithPeer(s, protocol.ReportResponse{Commands: []protocol.Command{*cmd}}, request.PeerRepository != nil); err != nil {
			return BackupResponse{Err: persistenceError{err}}
		}
		return BackupResponse{Result: backupResult(cmd.OperationID, s.State.Journal[cmd.OperationID])}
	case protocol.BackupKindAppRestoreReplace, protocol.BackupKindAppRestoreRecreate:
		// Only the master drives a restore; it asks the member that keeps a volume for each step.
		accepted := protocol.Command{OperationID: cmd.OperationID, Kind: cmd.Kind, AppRestoreReplace: cmd.AppRestoreReplace, AppRestoreRecreate: cmd.AppRestoreRecreate}
		if !appRestoreCommandValid(accepted) || request.PeerRepository != nil {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		if err := ensureBackupRunReserved(s, accepted); err != nil {
			return BackupResponse{Err: err}
		}
		if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{accepted}}); err != nil {
			return BackupResponse{Err: persistenceError{err}}
		}
		return BackupResponse{Result: backupResult(cmd.OperationID, s.State.Journal[cmd.OperationID])}
	case "vm-release-retained":
		if cmd.ReleaseRetained == nil || cmd.ReleaseRetained.Valid() != nil {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		// Core, not the Controller, refuses a release while the VM has unfinished work.
		vmID := cmd.ReleaseRetained.VMID
		if busy, err := restoreTargetBusy(s, vmID, cmd.OperationID); err != nil {
			return BackupResponse{Err: err}
		} else if busy || pendingVMCommand(restoreTargets(s, s.State.Journal, false), vmID) != "" {
			return BackupResponse{Err: ErrBackupConflict}
		}
		if _, err := AdmitClusterVMExecution(ctx, s, *cmd); err != nil {
			return BackupResponse{Err: fmt.Errorf("%w: %s", ErrBackupConflict, err)}
		}
		if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{*cmd}}); err != nil {
			return BackupResponse{Err: persistenceError{err}}
		}
		return BackupResponse{Result: backupResult(cmd.OperationID, s.State.Journal[cmd.OperationID])}
	default:
		return BackupResponse{Err: ErrBackupInvalid}
	}
}

func sameBackupRequest(stored, incoming *protocol.Command) bool {
	if stored == nil || incoming == nil || stored.Kind != incoming.Kind {
		return false
	}
	switch stored.Kind {
	case "backup-now":
		return stored.VM != nil && incoming.VM != nil && stored.VM.ID == incoming.VM.ID &&
			reflect.DeepEqual(stored.Backup, incoming.Backup)
	case "backup-restore-as-new":
		return reflect.DeepEqual(stored.Restore, incoming.Restore)
	case protocol.BackupKindRestoreReplace:
		return reflect.DeepEqual(stored.RestoreReplace, incoming.RestoreReplace)
	case protocol.BackupKindAppBackupNow:
		return reflect.DeepEqual(stored.AppBackup, incoming.AppBackup)
	case protocol.BackupKindAppRestoreReplace, protocol.BackupKindAppRestoreRecreate:
		return reflect.DeepEqual(stored.AppRestoreReplace, incoming.AppRestoreReplace) && reflect.DeepEqual(stored.AppRestoreRecreate, incoming.AppRestoreRecreate)
	case "vm-release-retained":
		return reflect.DeepEqual(stored.ReleaseRetained, incoming.ReleaseRetained)
	default:
		return false
	}
}

// bondStorageFenced reports whether a host network change currently refuses new storage consumers.
func bondStorageFenced(dir string) bool {
	guard, _, _, err := vmhost.BondStorageGuardState(dir)
	return err != nil || guard != ""
}

// A fence refuses this invocation; retained native evidence decides whether an
// interrupted restore can be settled without losing its staging.
func failFencedBackup(dir string, identity State, cmd protocol.Command, observed time.Time, message string) protocol.Result {
	store := &Store{dir: dir, State: identity}
	switch {
	case cmd.Kind == "backup-now" && cmd.VM != nil && cmd.Backup != nil:
		if run, err := loadClusterBackupRun(store, cmd.OperationID); err == nil && run.Stage == "publication" {
			return protocol.Result{OperationID: cmd.OperationID, Status: "needs_attention", Error: message, ObservedAt: observed}
		}
		return failBackupRun(store, cmd, observed, message)
	case cmd.Kind == protocol.BackupKindRestoreNew && cmd.Restore != nil || cmd.Kind == protocol.BackupKindRestoreReplace && cmd.RestoreReplace != nil ||
		cmd.Kind == protocol.BackupKindAppRestoreReplace || cmd.Kind == protocol.BackupKindAppRestoreRecreate:
		// A restore that started resumes from its run; one that never started fails.
		run, err := loadClusterBackupRun(store, cmd.OperationID)
		if err != nil {
			return protocol.Result{OperationID: cmd.OperationID, Status: "needs_attention", Error: message, ObservedAt: observed}
		}
		if run.Stage == "reserved" {
			return settleRestoreRun(store, run, "failed", message)
		}
		return settleRestoreRun(store, run, "needs_attention", message)
	case cmd.Kind == protocol.BackupKindAppBackupNow:
		if run, err := loadClusterBackupRun(store, cmd.OperationID); err == nil && run.Status == "pending" {
			return failAppBackupRun(store, run, observed, message)
		}
	}
	return protocol.Result{OperationID: cmd.OperationID, Status: "failed", Error: message, ObservedAt: observed}
}

func executeBackupCommand(ctx context.Context, dir string, identity State, cmd protocol.Command) (protocol.Result, error) {
	ctx, release, guardErr := vmhost.WithBondStorageConsumer(ctx, dir)
	if guardErr != nil {
		// A restarted command may already have native effects from its previous invocation.
		return failFencedBackup(dir, identity, cmd, time.Now().UTC(), guardErr.Error()), nil
	}
	defer release()
	ctx, untrack := withBackupProgress(ctx, cmd.OperationID)
	defer untrack()
	ctx, unwatch := watchBackupStall(ctx, cmd.OperationID, time.Now())
	defer unwatch()
	store := &Store{dir: dir, State: identity}
	observed := time.Now().UTC()
	var result protocol.Result
	var err error
	switch cmd.Kind {
	case "backup-now":
		result, err = executeBackupNow(ctx, store, cmd, observed)
	case "backup-restore-as-new":
		result, err = executeRestoreAsNew(ctx, store, cmd, observed)
	case protocol.BackupKindRestoreReplace:
		result, err = executeRestoreReplace(ctx, store, cmd, observed)
	case protocol.BackupKindAppBackupNow:
		result, err = executeAppBackupNow(ctx, store, cmd, observed)
	case protocol.BackupKindAppRestoreReplace, protocol.BackupKindAppRestoreRecreate:
		result, err = executeAppRestore(ctx, store, cmd, observed)
	default:
		return protocol.Result{OperationID: cmd.OperationID}, errors.New("unsupported backup operation")
	}
	result.ObservedAt = time.Now().UTC() // The task ended now, not when it started.
	if _, stalled := backupStalledRuns.Load(cmd.OperationID); stalled && err == nil && result.Status != "succeeded" {
		result.Error = backupStalledError(result.Status, result.Error)
	}
	return result, err
}

// ensureBackupRunReserved writes the durable backup/runs/ record before native
// effects. Controller-dispatched backup commands land in the journal via applyResponse
// without acceptBackupRequest, so execution must reserve (idempotently) before settle.
func ensureBackupRunReserved(store *Store, cmd protocol.Command) error {
	membership, err := Membership(store)
	if err != nil {
		return ErrBackupUnavailable
	}
	// A request or a command the Controller queued reaches its run here, after a check of the
	// storage it uses may have found this host idle.
	if _, err := loadClusterBackupRun(store, cmd.OperationID); errors.Is(err, os.ErrNotExist) && storageRemovalRefusal(context.Background(), store, cmd) != "" {
		return storageRemovalConflict{}
	}
	var existing protocol.BackupRun
	if membership.MasterHostID != store.State.HostID && cmd.Kind != protocol.BackupKindBackupNow && !restoreBackupCommand(cmd.Kind) {
		existing, err = loadClusterBackupRun(store, cmd.OperationID)
		tickedApp := cmd.Kind == protocol.BackupKindAppBackupNow &&
			(existing.Kind == protocol.BackupKindScheduled || existing.Kind == protocol.BackupKindPolicyRunNow)
		if err != nil || (existing.Kind != cmd.Kind && !tickedApp) {
			return ErrBackupUnavailable
		}
	} else if restoreBackupCommand(cmd.Kind) {
		existing, _ = loadClusterBackupRun(store, cmd.OperationID)
	}
	intent, err := backupIntentSHA256(cmd)
	if err != nil {
		return ErrBackupInvalid
	}
	run := protocol.BackupRun{
		OperationID: cmd.OperationID, ClusterID: store.State.ClusterID, HostID: backupCommandTargetHost(cmd), IntentSHA256: intent,
		Stage: "reserved", Status: "pending", CreatedAt: time.Now().UTC(),
	}
	switch cmd.Kind {
	case "backup-now":
		if cmd.VM == nil || cmd.Backup == nil {
			return ErrBackupInvalid
		}
		run.Kind = protocol.BackupKindBackupNow
		run.VMID = cmd.VM.ID
		run.RepositoryID = cmd.Backup.RepositoryID
		vm, err := localBackupVM(store, cmd.VM.ID, cmd.VM.HostID)
		if err != nil {
			return err
		}
		repo, err := backupRepositoryRecord(store, run.RepositoryID)
		if err != nil {
			return err
		}
		run.PointPath = newBackupPointPath(store, repo, protocol.BackupLayoutVMs, vm.Name, vm.ID, cmd.OperationID, run.CreatedAt)
		run.RecoveryPointID = path.Base(run.PointPath)
	case "backup-restore-as-new":
		// Reserve the identity and listed point together. A member without this listing
		// binds it on the first drive after refreshing its repository.
		if cmd.Restore == nil || cmd.Restore.HostID != store.State.HostID {
			return ErrBackupInvalid
		}
		run.Kind = protocol.BackupKindRestoreNew
		run.RepositoryID = cmd.Restore.RepositoryID
		run.RecoveryPointID = cmd.Restore.RecoveryPointID
		run.NewVMID = existing.NewVMID
		if existing.OperationID == "" {
			restoreAdmissionMu.Lock()
			defer restoreAdmissionMu.Unlock()
			point, err := listedRestorePoint(store, run.RepositoryID, run.RecoveryPointID)
			if err != nil && !errors.Is(err, errBackupNotListed) {
				return err
			}
			run.NewVMID = cmd.Restore.NewVMID
			if err := reserveRestoreIdentity(context.Background(), store, &run, point, cmd.Restore.HeldVMID, cmd.Restore.ControllerIDChecked); err != nil {
				return err
			}
		}
	case protocol.BackupKindRestoreReplace:
		// The VM's own host reserves and runs a replace, master or member, admitted under the run
		// store's lock (admitRestoreReplace), and binds its point when it starts (bindRestorePoint).
		if cmd.RestoreReplace == nil {
			return ErrBackupInvalid
		}
		run.Kind, run.HostID = protocol.BackupKindRestoreReplace, store.State.HostID
		run.VMID = cmd.RestoreReplace.OriginalVMID
		run.RepositoryID = cmd.RestoreReplace.RepositoryID
		run.RecoveryPointID = cmd.RestoreReplace.RecoveryPointID
	case protocol.BackupKindAppBackupNow:
		if cmd.AppBackup == nil || cmd.AppBackup.Valid() != nil {
			return ErrBackupInvalid
		}
		run.Kind, run.AppID, run.RepositoryID = cmd.Kind, cmd.AppBackup.AppID, cmd.AppBackup.RepositoryID
		run.CaptureMode, run.AppFolders, run.PolicyID = cmp.Or(cmd.AppBackup.Consistency, protocol.BackupCaptureAuto), cmd.AppBackup.Folders, cmd.AppBackup.PolicyID
		if existing, err := loadClusterBackupRun(store, cmd.OperationID); err == nil && existing.AppID == run.AppID {
			// A retry runs on the reserved host: it was chosen from where the application was
			// seen running, which its hold or a host outage since changes. Its folders are the run's
			// own; a different list conflicts through the intent, and is refused by name when an edit
			// since the run was reserved removed one of its folders.
			if membership.MasterHostID == store.State.HostID && !maps.Equal(run.AppFolders, existing.AppFolders) {
				_, apps, err := clusterApps(store)
				if err != nil {
					return ErrBackupUnavailable
				}
				if app, ok := apps.Application(run.AppID); ok {
					if err := refuseUnmappedAppFolders(app, run.AppFolders); err != nil {
						return err
					}
				}
			}
			run.HostID, run.PointPath, run.RecoveryPointID = existing.HostID, existing.PointPath, existing.RecoveryPointID
		} else if membership.MasterHostID == store.State.HostID {
			if run, err = prepareAppBackupRun(store, run); err != nil {
				return err
			}
		}
		// Every application run's intent is that of the command it executes, so the executor can
		// drive any run, ticked or not, as appBackupCommand(run).
		if run.IntentSHA256, err = backupIntentSHA256(appBackupCommand(run)); err != nil {
			return ErrBackupInvalid
		}
		_, err = reserveBackupRun(store, run)
		return err
	case protocol.BackupKindAppRestoreReplace, protocol.BackupKindAppRestoreRecreate:
		if !appRestoreCommandValid(cmd) {
			return ErrBackupInvalid
		}
		run.Kind = cmd.Kind
		if req := cmd.AppRestoreReplace; req != nil {
			run.AppID, run.RepositoryID, run.RecoveryPointID = req.AppID, req.RepositoryID, req.RecoveryPointID
		} else {
			req := *cmd.AppRestoreRecreate
			run.RepositoryID, run.RecoveryPointID, run.AppRecreate = req.RepositoryID, req.RecoveryPointID, &req
		}
		if membership.MasterHostID != store.State.HostID {
			return nil // a member keeps the master's record; the master drives the restore
		}
		if existing, err := loadClusterBackupRun(store, cmd.OperationID); err == nil {
			// A reserved restore is only driven again: its point was fixed when it was reserved.
			if existing.Kind != run.Kind || existing.IntentSHA256 != run.IntentSHA256 {
				return ErrBackupConflict
			}
			return nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if run.AppRecreate != nil {
			if run.AppID, err = prepareAppRecreateRun(store, *run.AppRecreate); err != nil {
				return err
			}
		} else if err := prepareAppRestoreRun(store, *cmd.AppRestoreReplace); err != nil {
			return err
		}
		point, err := listedRestorePoint(store, run.RepositoryID, run.RecoveryPointID)
		if err != nil {
			return err
		}
		run.PointPath, run.ManifestSHA256 = point.Path, point.ManifestSHA256
		run.ForeignSource = !point.Own
		_, err = reserveBackupRun(store, run)
		return err
	default:
		return ErrBackupInvalid
	}
	if existing.OperationID != "" && restoreBackupCommand(cmd.Kind) {
		// A reserved restore keeps the point it was bound to.
		run.PointPath, run.ManifestSHA256 = existing.PointPath, existing.ManifestSHA256
	}
	_, err = reserveBackupRun(store, run)
	return err
}

// backupBusy is a conflict whose text is for the operator as it stands.
type backupBusy string

func (e backupBusy) Error() string      { return string(e) }
func (backupBusy) Is(target error) bool { return target == ErrBackupConflict }

// localBackupVM is the definition of a VM this host backs up. Only the host that holds a VM
// captures it, so no two hosts ever write one VM's chain; anywhere else the refusal names the
// VM's host.
func localBackupVM(s *Store, vmID, hostID string) (protocol.VMCreateSpec, error) {
	vm, err := lookupClusterVMSpec(s, vmID)
	if err == nil && s.State.HostID != "" && hostID == s.State.HostID && vm.HostID == hostID && vm.ClusterID == s.State.ClusterID {
		return vm, nil
	}
	if records, _, _, err := localClusterVMRecords(s); err == nil && records[vmID].HostID != "" && records[vmID].HostID != s.State.HostID {
		return protocol.VMCreateSpec{}, fmt.Errorf("%w: VM %s is on host %s; back it up from that host", ErrBackupConflict, vmID, records[vmID].HostID)
	}
	return protocol.VMCreateSpec{}, ErrBackupUnavailable
}

// newBackupPointPath fixes a new point's repository folder, from Core state, when its run
// is reserved: at names the point (the schedule slot, else the reservation time). A retry of
// a reserved run reads its folder back, as publish, abort and settle do. kind is
// protocol.BackupLayoutVMs or BackupLayoutApps.
func newBackupPointPath(s *Store, repo protocol.BackupRepository, kind, name, id, operationID string, at time.Time) string {
	if run, err := loadClusterBackupRun(s, operationID); err == nil && run.PointPath != "" {
		return run.PointPath
	}
	key := operationID
	if kind == protocol.BackupLayoutVMs {
		// Only a VM's own host captures it, yet a host whose records are stale may run the same
		// scheduled operation as the VM's new host: naming the point for this host keeps their
		// staging folders and points apart.
		key = s.State.HostID + "/" + operationID
	}
	return protocol.BackupPointPath(repo.SiteName, ClusterName(s), s.State.ClusterID, kind, name, id, protocol.BackupPointID(at, key))
}

// backupConsistencyFulfils reports whether a point captured with captured answers a request for
// requested: an online request for a VM that was off is answered by a stopped capture.
func backupConsistencyFulfils(captured, requested string) bool {
	if requested == protocol.BackupCaptureAuto {
		return protocol.ValidBackupConsistency(captured)
	}
	return captured == requested || protocol.BackupConsistencyRunning(requested) && captured == protocol.BackupCaptureStopped
}

// settlePublishedBackupNow settles a point published at the run's reserved path.
func settlePublishedBackupNow(ctx context.Context, store *Store, backend backupRepositoryStorage, repo protocol.BackupRepository, run protocol.BackupRun, cmd protocol.Command, observed time.Time) *protocol.Result {
	result, _, _ := observeBackupPublication(ctx, store, backend, repo, run, cmd, observed)
	return result
}

func observeBackupPublication(ctx context.Context, store *Store, backend backupRepositoryStorage, repo protocol.BackupRepository, run protocol.BackupRun, cmd protocol.Command, observed time.Time) (*protocol.Result, bool, error) {
	reader := backend
	if sessioner, ok := backend.(backupRepositorySessioner); ok {
		session, done, err := sessioner.session(ctx)
		if err != nil {
			result := protocol.Result{OperationID: cmd.OperationID, Status: "needs_attention", Error: err.Error(), ObservedAt: observed}
			return &result, false, err
		}
		defer done()
		reader = session
	}
	persisted, digest, readErr := reader.StatPoint(ctx, run.PointPath)
	if errors.Is(readErr, os.ErrNotExist) {
		return nil, false, nil
	}
	result := protocol.Result{OperationID: cmd.OperationID, Status: "needs_attention", ObservedAt: observed}
	if readErr != nil {
		result.Error = readErr.Error()
		return &result, false, readErr
	}
	if persisted.RecoveryPointID != run.RecoveryPointID ||
		persisted.ClusterID != store.State.ClusterID || persisted.SourceVMID != cmd.VM.ID ||
		!backupConsistencyFulfils(persisted.Consistency, cmd.Backup.EffectiveConsistency()) {
		result.Error = "The saved backup does not match this backup request."
		return &result, true, nil
	}
	if persisted.CBT != nil {
		// Publishing verified the artifacts; the chain they build on is checked by its manifests.
		if _, err := resolveBackupCBT(ctx, reader, run.PointPath, persisted); err != nil {
			result.Error = err.Error()
			if errors.As(err, new(backupPointDamaged)) {
				// The chain is missing or damaged, which no retry repairs: the point goes and
				// the next backup is a full.
				return abortUnverifiedBackupPoint(ctx, store, backend, repo, run, cmd, observed, err), true, nil
			}
			return &result, true, nil
		}
	}
	point := backupPointFromManifest(persisted, repo.ID, run.PointPath, digest)
	intent, _ := backupIntentSHA256(cmd)
	if err := settleClusterBackupRun(ctx, store, protocol.BackupRun{
		OperationID: cmd.OperationID, Kind: protocol.BackupKindBackupNow, ClusterID: store.State.ClusterID,
		VMID: cmd.VM.ID, RepositoryID: repo.ID,
		IntentSHA256: intent, Stage: "published", Status: "succeeded", FullReason: run.FullReason, CreatedAt: observed,
	}, &point); err != nil {
		result.Error = err.Error()
		return &result, true, nil
	}
	result.Status = "succeeded"
	retireBackupIndexes(store, run, persisted)
	return &result, true, nil
}

func abortUnverifiedBackupPoint(ctx context.Context, store *Store, backend backupRepositoryStorage, repo protocol.BackupRepository, run protocol.BackupRun, cmd protocol.Command, observed time.Time, cause error) *protocol.Result {
	result := protocol.Result{OperationID: cmd.OperationID, Status: "needs_attention", ObservedAt: observed}
	if err := backend.Delete(ctx, run.PointPath); err != nil {
		result.Error = err.Error()
		return &result
	}
	dropListedPoint(store, repo.ID, run.PointPath)
	result = failBackupRun(store, cmd, observed, cause.Error()+"; the backup was removed and the next one will be a full backup")
	return &result
}

// backupUnreachableGrace is how long a cut-off backup's repository must stay unreachable, pass
// after pass, before the backup fails unchecked. Run retries every 5 minutes, so a short outage passes.
const backupUnreachableGrace = 15 * time.Minute

// backupUnreachableSince is when each cut-off run's repository was first found unreachable in an
// unbroken series of passes, by state directory and operation. It is kept in memory: a restart
// starts the wait again.
var backupUnreachableSince sync.Map

// backupClock is the wait's clock; time.Now carries a monotonic reading.
var backupClock = time.Now

// backupOutageOutlasted starts or continues the wait of operation id and reports whether its
// repository has now been unreachable for backupUnreachableGrace.
func backupOutageOutlasted(s *Store, id string) bool {
	now := backupClock()
	since, _ := backupUnreachableSince.LoadOrStore(s.dir+"\x00"+id, now)
	return now.Sub(since.(time.Time)) >= backupUnreachableGrace
}

func endBackupOutageWait(s *Store, id string) { backupUnreachableSince.Delete(s.dir + "\x00" + id) }

const backupUnreachableMessage = "The backup stopped before it finished saving, and its repository can't be reached to check it. " +
	"Back up again; if the repository comes back, refresh it to list anything it saved."

func captureStopReason(reason string) string {
	if reason == "" || reason == context.Canceled.Error() {
		return "the backup stopped before it was captured; start it again"
	}
	return reason
}

// prior is the reason the journal holds for the operation; it names the failure when the
// run itself never recorded one.
func reconcilePublishedBackupNow(ctx context.Context, store *Store, cmd protocol.Command, prior string, observed time.Time) protocol.Result {
	result := protocol.Result{OperationID: cmd.OperationID, Status: "needs_attention", ObservedAt: observed}
	run, runErr := loadClusterBackupRun(store, cmd.OperationID)
	repo, err := GetClusterBackupRepository(store, cmd.Backup.RepositoryID)
	var backend backupRepositoryStorage
	if err == nil {
		backend, err = openBackupRepositoryStorage(store, repo)
	}
	if err == nil {
		err = backupRepositoryAnswers(backend)
	}
	// A settled operation no longer needs the capture work left by an interrupted attempt.
	done := func(settled protocol.Result) protocol.Result {
		if settled.Status == "succeeded" || settled.Status == "failed" {
			_ = os.RemoveAll(backupCaptureWorkDir(store, cmd.OperationID))
		}
		return settled
	}
	if runErr == nil && (run.Status == "succeeded" || run.Status == "failed") {
		// The run settled but the journal missed the outcome, for example across a restart.
		result.Status = run.Status
		if run.Status == "failed" {
			result.Error = run.Error
		}
		return done(result)
	}
	// A read error on a run that never reached publication does not replace why it stopped.
	reserved := runErr == nil && run.Stage == "reserved"
	unsettled := run.Status == "pending" || run.Status == "needs_attention"
	// A run is cut off once it may have started saving: at publication, or at any stage when it
	// stalled (run_deadline) or the cluster master changed (authority_transfer).
	cutOff := run.Stage == "publication" || run.Stage == "run_deadline" || run.Stage == "authority_transfer"
	if err == nil {
		err = runErr
	}
	var settled *protocol.Result
	if err == nil {
		var present bool
		var readErr error
		settled, present, readErr = observeBackupPublication(ctx, store, backend, repo, run, cmd, observed)
		if present {
			// A committed point may still be unreadable through its full chain. Hold
			// publication open until it verifies, and never abort a point we found.
			return done(*settled)
		}
		// Something unreadable at the point's path is there to abort; anything else is the
		// repository not answering.
		if readErr != nil && !errors.Is(readErr, ErrBackupConflict) {
			err = readErr
		}
	}
	if err != nil {
		result.Error = err.Error()
		if reserved {
			result.Error = cmp.Or(prior, result.Error)
		}
		// The repository may stay unreachable for good, so a run no capture work still holds
		// fails here rather than waiting on it.
		if !unsettled || !reserved && !cutOff {
			return result
		}
		if reserved {
			// The run records publication before its first repository write.
			return done(failBackupRun(store, cmd, observed, captureStopReason(cmp.Or(run.Error, prior))))
		}
		if !backupOutageOutlasted(store, cmd.OperationID) {
			return result
		}
		// The repository cannot take an abort marker. The marker only stops a save still in
		// progress, and none is: a save runs only inside this host's capture, which Run never
		// reconciles while it runs (liveLocalBackups), and a restart ends it.
		endBackupOutageWait(store, cmd.OperationID)
		return done(failBackupRun(store, cmd, observed, backupUnreachableMessage))
	}
	endBackupOutageWait(store, cmd.OperationID)
	if cutOff && unsettled {
		if err := backend.Abort(ctx, run.PointPath); err != nil {
			result.Error = err.Error()
			return result
		}
		if _, _, err := backend.StatPoint(ctx, run.PointPath); !errors.Is(err, os.ErrNotExist) {
			result.Error = "Could not confirm whether the backup was saved."
			return result
		}
		if run.HostID == store.State.HostID {
			// This host alone could publish the point, and its capture is over.
			if err := backend.ReleaseAbort(ctx, run.PointPath); err != nil {
				result.Error = err.Error()
				return result
			}
		}
		message := cmp.Or(run.Error, "backup publication was interrupted before it finished")
		if run.Stage == "authority_transfer" {
			message = "the cluster master changed while this backup ran; back up again"
		}
		return done(failBackupRun(store, cmd, observed, message))
	}
	if settled != nil {
		if reserved {
			settled.Error = cmp.Or(prior, settled.Error)
		}
		return *settled
	}
	if reserved && unsettled {
		return done(failBackupRun(store, cmd, observed, captureStopReason(cmp.Or(run.Error, prior))))
	}
	result.Error = "The backup was not found in the repository."
	return result
}

// journalBackupSettlement settles a needs_attention command only from terminal cluster evidence.
func journalBackupSettlement(s *Store, entry JournalEntry) (protocol.Result, bool) {
	if entry.Status != "needs_attention" || entry.Command == nil || !backupCommand(entry.Command.Kind) {
		return protocol.Result{}, false
	}
	id := entry.Command.OperationID
	run, err := loadClusterBackupRun(s, id)
	if err == nil && (run.Status == "succeeded" || run.Status == "failed") {
		return protocol.Result{OperationID: id, Status: run.Status, Error: run.Error, ObservedAt: time.Now().UTC()}, true
	}
	return protocol.Result{}, false
}

// demotedBackupNeedsSettlement reports a needs_attention restore or application backup
// journaled here while this host was cluster master. Once another host is master, this host's run
// store is stale and only the master's record of the run can settle it. A VM capture is always
// settled by its own host from its own publication, and a restore as new this host runs is
// settled by its own re-drive.
func demotedBackupNeedsSettlement(s *Store, entry JournalEntry) bool {
	if entry.Status != "needs_attention" || entry.Command == nil || !backupCommand(entry.Command.Kind) || entry.Command.Kind == protocol.BackupKindBackupNow ||
		entry.Command.Kind == protocol.BackupKindRestoreNew && localBackupRun(s, entry.Command.OperationID) ||
		backupCommandVMID(*entry.Command) == "" && entry.Command.Kind != protocol.BackupKindAppBackupNow && entry.Command.Kind != protocol.BackupKindAppRestoreReplace &&
			entry.Command.Kind != protocol.BackupKindAppRestoreRecreate {
		return false
	}
	membership, err := Membership(s)
	return err == nil && membership.ClusterID == s.State.ClusterID && membership.MasterHostID != s.State.HostID
}

// backupCommandVMID is the VM a backup or restore command acts on.
func backupCommandVMID(cmd protocol.Command) string {
	switch {
	case cmd.Kind == protocol.BackupKindBackupNow && cmd.VM != nil && cmd.Backup != nil:
		return cmd.VM.ID
	case cmd.Kind == protocol.BackupKindRestoreNew && cmd.Restore != nil:
		return cmd.Restore.NewVMID
	case cmd.Kind == protocol.BackupKindRestoreReplace && cmd.RestoreReplace != nil:
		return cmd.RestoreReplace.OriginalVMID
	}
	return ""
}

// A restore definition journal may still need reconciliation.
func localBackupWorkRemains(s *Store, cmd protocol.Command, failed bool) bool {
	if cmd.Kind == protocol.BackupKindBackupNow {
		return false
	}
	_, err := os.Lstat(filepath.Join(s.dir, vmhost.JournalDir, cmd.OperationID+".json"))
	return failed && !errors.Is(err, os.ErrNotExist)
}

// settleBackupFromMaster settles a demoted host's restore or application backup entry only from
// the authoritative cluster master: its terminal record of that exact run, or its explicit answer
// that it holds no record of it. Authority moving is not an outcome and neither is an
// unreachable or erroring master. Either way no native work of the command may remain here.
func settleBackupFromMaster(ctx context.Context, s *Store, cmd protocol.Command, prior string) protocol.Result {
	result := protocol.Result{OperationID: cmd.OperationID, Status: "needs_attention", Error: prior, ObservedAt: time.Now().UTC()}
	run, found, err := readMasterBackupRun(ctx, s, cmd.OperationID)
	settled := result
	switch {
	case err != nil:
		return result
	case !found && cmd.Kind == protocol.BackupKindAppBackupNow && !localBackupRun(s, cmd.OperationID):
		return result
	case !found:
		settled.Status, settled.Error = "failed", "The new cluster master has no record of this backup and none is running. Start it again."
	case run.OperationID != cmd.OperationID || run.VMID != backupCommandVMID(cmd) && run.NewVMID != backupCommandVMID(cmd) ||
		cmd.AppBackup != nil && run.AppID != cmd.AppBackup.AppID ||
		cmd.Kind != protocol.BackupKindAppBackupNow && run.Kind != cmd.Kind:
		return result
	case run.Status != "succeeded" && run.Status != "failed":
		return result
	default:
		settled.Status, settled.Error = run.Status, run.Error
	}
	if localBackupWorkRemains(s, cmd, settled.Status == "failed") {
		return result
	}
	if cmd.Kind != protocol.BackupKindAppBackupNow {
		removeRestoreStaging(s, cmd.OperationID)
	} else {
		_ = os.RemoveAll(backupCaptureWorkDir(s, cmd.OperationID))
	}
	return settled
}

// localBackupRun reports a run this host captures, by its own record of the run.
func localBackupRun(s *Store, id string) bool {
	run, err := loadClusterBackupRun(s, id)
	return err == nil && run.HostID == s.State.HostID
}

// readMasterBackupRun reads the cluster master's record of one backup run. found is false only
// when the master answers that it holds no such run.
func readMasterBackupRun(ctx context.Context, s *Store, id string) (run protocol.BackupRun, found bool, err error) {
	master, err := ClusterMasterURL(s)
	if err != nil {
		return run, false, err
	}
	client, err := ClusterPeerClient(s, master)
	if err != nil {
		return run, false, err
	}
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(master, "/")+clusterBackupPeerPath+"/run/"+id, nil)
	if err != nil {
		return run, false, err
	}
	response, err := client.Do(request)
	if err != nil {
		return run, false, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if response.StatusCode == http.StatusNotFound && strings.TrimSpace(string(body)) == backupRunNotFound {
		return run, false, nil
	}
	if err != nil || response.StatusCode != http.StatusOK || json.Unmarshal(body, &run) != nil || run.Valid() != nil {
		return run, false, errors.New("cluster master has no usable record of this backup run")
	}
	return run, true, nil
}

// backupRunNotFound is the cluster master's explicit answer that it holds no such run, which
// no other 404, such as a proxy's, can be mistaken for.
const backupRunNotFound = "backup run not found"

// handlePeerBackupRun serves a cluster member's read of one run; only the cluster master holds it.
func handlePeerBackupRun(s *Store, w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, clusterBackupPeerPath+"/run/")
	if r.Method != http.MethodGet || !protocol.ValidSnapshotOperationID(id) {
		http.Error(w, "invalid backup run request", http.StatusBadRequest)
		return
	}
	if _, err := AuthenticateClusterPeer(s, r); err != nil {
		http.Error(w, "cluster member rejected", http.StatusUnauthorized)
		return
	}
	// A master that is restricted, frozen or handed off is not an authority for "no such run".
	if requireClusterAuthorityWritable(s) != nil {
		http.Error(w, "this host is not accepting cluster authority reads", http.StatusConflict)
		return
	}
	run, err := loadClusterBackupRun(s, id)
	if errors.Is(err, os.ErrNotExist) {
		http.Error(w, backupRunNotFound, http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "backup run unavailable", http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(run)
}

func publishedLocalBackupNeedsReconcile(s *Store, entry JournalEntry) bool {
	app := entry.Command != nil && entry.Command.Kind == protocol.BackupKindAppBackupNow && entry.Command.AppBackup != nil
	if entry.Status != "needs_attention" || entry.Command == nil || !app && (entry.Command.Kind != protocol.BackupKindBackupNow ||
		entry.Command.VM == nil || entry.Command.VM.HostID != s.State.HostID || entry.Command.Backup == nil) {
		return false
	}
	membership, err := Membership(s)
	if err != nil || membership.ClusterID != s.State.ClusterID ||
		app && membership.MasterHostID != s.State.HostID && !entry.PeerDispatched {
		return false
	}
	cmd := *entry.Command
	run, err := loadClusterBackupRun(s, cmd.OperationID)
	if app {
		// An application run is reconciled on the host that captures it.
		return err == nil && run.AppID == cmd.AppBackup.AppID && run.HostID == s.State.HostID &&
			run.RepositoryID == cmd.AppBackup.RepositoryID && run.Status != "missed" && run.Status != "skipped_overlap"
	}
	if err != nil || run.Status != "pending" && run.Status != "needs_attention" && run.Status != "succeeded" && run.Status != "failed" ||
		run.Kind != protocol.BackupKindBackupNow && run.Kind != protocol.BackupKindScheduled && run.Kind != protocol.BackupKindPolicyRunNow ||
		run.RepositoryID != cmd.Backup.RepositoryID || run.VMID != cmd.VM.ID ||
		run.HostID != "" && run.HostID != s.State.HostID {
		return false
	}
	intent, err := backupIntentSHA256(cmd)
	return err == nil && (run.IntentSHA256 == "" || run.IntentSHA256 == intent)
}

func executeBackupNow(ctx context.Context, store *Store, cmd protocol.Command, observed time.Time) (protocol.Result, error) {
	if cmd.VM == nil || cmd.Backup == nil || cmd.Backup.Valid() != nil {
		return protocol.Result{OperationID: cmd.OperationID, Status: "failed", Error: "invalid backup-now command", ObservedAt: observed}, nil
	}
	if err := ensureBackupRunReserved(store, cmd); err != nil {
		return unreservedBackupResult(store, cmd, observed, err), nil
	}
	run, err := loadClusterBackupRun(store, cmd.OperationID)
	if err != nil {
		return unreservedBackupResult(store, cmd, observed, err), nil
	}
	if run.Stage == "publication" || run.Status == "succeeded" || run.Status == "failed" {
		// Reconcile existing publication before any new capture or write check.
		return reconcilePublishedBackupNow(ctx, store, cmd, "", observed), nil
	}
	consistency := cmd.Backup.EffectiveConsistency()
	repo, err := adoptBackupRepository(ctx, store, cmd.Backup.RepositoryID)
	for errors.Is(err, errBackupRepositoryBusy) {
		// Another backup on this host is mounting the repository for the first time.
		select {
		case <-ctx.Done():
			return protocol.Result{OperationID: cmd.OperationID, Status: "needs_attention", Error: ctx.Err().Error(), ObservedAt: observed}, nil
		case <-time.After(backupRepositoryRetry):
		}
		repo, err = adoptBackupRepository(ctx, store, cmd.Backup.RepositoryID)
	}
	if err != nil {
		return failBackupRun(store, cmd, observed, err.Error()), nil
	}
	backend, err := openBackupRepositoryStorage(store, repo)
	if err != nil {
		return failBackupRun(store, cmd, observed, err.Error()), nil
	}
	if err := backend.Verify(ctx); err != nil {
		return failBackupRun(store, cmd, observed, err.Error()), nil
	}
	stagingRoot := backupCaptureWorkDir(store, cmd.OperationID)
	defer os.RemoveAll(stagingRoot)
	if result := settlePublishedBackupNow(ctx, store, backend, repo, run, cmd, observed); result != nil {
		return *result, nil
	}
	engine := vmhost.NewManaged(filepath.Join(store.dir, vmhost.JournalDir))
	vm, err := engine.VMDefinition(cmd.VM.ID)
	if err != nil {
		return failBackupRun(store, cmd, observed, "source VM definition is unavailable"), nil
	}
	state, stateErr := vmhost.ManagedVMState(ctx, vm.ID)
	if stateErr != nil {
		return failBackupRun(store, cmd, observed, "source VM state is unavailable"), nil
	}
	if reason := vmhost.RefuseOnlineBackupAdmission(consistency, state); reason != "" {
		return failBackupRun(store, cmd, observed, reason), nil
	}
	if err := engine.RetireBackupCheckpoints(ctx, vm.ID); err != nil {
		return failBackupRun(store, cmd, observed, err.Error()), nil
	}
	if err := takeBackupSnapshot(ctx, store, engine, cmd, vm); err != nil {
		if ctx.Err() != nil {
			return protocol.Result{OperationID: cmd.OperationID, Status: "needs_attention", Error: ctx.Err().Error(), ObservedAt: observed}, nil
		}
		return failBackupRun(store, cmd, observed, err.Error()), nil
	}
	// Deferred LIFO: snapshot.Close() runs before pruneBackupSnapshots so the snapshot
	// lock and readers are released before any return can start a merge, including failed uploads.
	defer pruneBackupSnapshots(ctx, store, engine, cmd, vm)
	if err := os.MkdirAll(stagingRoot, 0700); err != nil {
		return failBackupRun(store, cmd, observed, err.Error()), nil
	}
	snapshot, err := openBackupSnapshot(engine, ctx, vm.ID, cmd.OperationID, consistency, stagingRoot)
	if err != nil {
		return failBackupRun(store, cmd, observed, err.Error()), nil
	}
	defer snapshot.Close()
	transfer, cancel := watchBackupDiskRoom(ctx, snapshot.Heads, time.Second, vmhost.BackupStagingAvailableBytes)
	defer cancel(nil)
	unregister := registerBackupTransfer(store, cmd.OperationID, transfer, cancel)
	defer unregister()
	manifest, streams, err := prepareSnapshotBackup(transfer, store, engine, backend, &run, snapshot)
	if err != nil {
		if cause := context.Cause(transfer); cause != nil {
			err = cause
		}
		return failBackupRun(store, cmd, observed, captureStopReason(err.Error())), nil
	}
	files := make(map[string]string)
	for _, fw := range manifest.Firmware {
		files[fw.Filename] = filepath.Join(stagingRoot, fw.Filename)
	}
	manifest.References, run.Advisories = backupReferences(ctx, store, engine, snapshot.VM)
	if err := saveBackupPublicationRun(store, cmd, run, observed, "pending", ""); err != nil {
		return failBackupRun(store, cmd, observed, err.Error()), nil
	}
	if drive, ok := backend.(gdriveBackupStorage); ok {
		drive.stagingRoot = stagingRoot
		backend = drive
	}
	_, err = backend.Publish(transfer, run.PointPath, manifest, files, streams...)
	unregister()
	if err != nil {
		if cause := context.Cause(transfer); cause != nil {
			err = errors.Join(cause, err)
		}
		// A conditional write found another object. Aborting the whole prefix
		// would delete that object as well.
		if errors.Is(err, ErrBackupConflict) {
			return failBackupRun(store, cmd, observed, err.Error()), nil
		}
		message := err.Error()
		if context.Cause(transfer) == errBackupCancelled {
			message = protocol.BackupCancelledMessage
		}
		if _, filesystem := backend.(filesystemBackupStorage); filesystem && !errors.Is(err, vmhost.ErrBackupPublishUncertain) {
			return failBackupRun(store, cmd, observed, message), nil
		}
		if saveErr := saveBackupPublicationRun(store, cmd, run, observed, "needs_attention", message); saveErr != nil {
			return protocol.Result{OperationID: cmd.OperationID, Status: "needs_attention", Error: saveErr.Error(), ObservedAt: observed}, nil
		}
		return reconcilePublishedBackupNow(ctx, store, cmd, message, observed), nil
	}
	if settled := settlePublishedBackupNow(ctx, store, backend, repo, run, cmd, observed); settled != nil {
		return *settled, nil
	}
	return protocol.Result{OperationID: cmd.OperationID, Status: "needs_attention", Error: "The saved backup could not be read to check it.", ObservedAt: observed}, nil
}

// admitRestoreSpec decodes a point's captured VM definition and checks it against today's
// rules when a restore is admitted.
func admitRestoreSpec(manifest protocol.BackupManifest) (protocol.VMCreateSpec, error) {
	spec, err := manifest.Spec()
	if err != nil {
		return spec, fmt.Errorf("the backup's VM settings cannot be restored: %w", err)
	}
	return spec, protocol.ValidateRestoreSpec(spec)
}

func failBackupRun(store *Store, cmd protocol.Command, observed time.Time, message string) protocol.Result {
	intent, _ := backupIntentSHA256(cmd)
	if err := SettleClusterBackupRun(store, protocol.BackupRun{
		OperationID: cmd.OperationID, Kind: protocol.BackupKindBackupNow, ClusterID: store.State.ClusterID,
		VMID: cmd.VM.ID, RepositoryID: cmd.Backup.RepositoryID,
		IntentSHA256: intent, Stage: "failed", Status: "failed", Error: message, CreatedAt: observed, UpdatedAt: observed,
	}, nil); err != nil {
		return protocol.Result{OperationID: cmd.OperationID, Status: "needs_attention", Error: err.Error(), ObservedAt: observed}
	}
	removeFailedBackupIndexes(store)
	return protocol.Result{OperationID: cmd.OperationID, Status: "failed", Error: message, ObservedAt: observed}
}

// saveBackupPublicationRun records that publication started (pending) or
// ended uncertain (needs_attention), so a retry never captures again, with what run's capture noted.
func saveBackupPublicationRun(store *Store, cmd protocol.Command, run protocol.BackupRun, observed time.Time, status, message string) error {
	intent, _ := backupIntentSHA256(cmd)
	return SettleClusterBackupRun(store, protocol.BackupRun{
		OperationID: cmd.OperationID, Kind: protocol.BackupKindBackupNow, ClusterID: store.State.ClusterID,
		VMID: cmd.VM.ID, RepositoryID: cmd.Backup.RepositoryID,
		IntentSHA256: intent, Stage: "publication", Status: status, Error: message, CreatedAt: observed, Advisories: run.Advisories, FullReason: run.FullReason, UpdatedAt: observed,
	}, nil)
}

// Failed new/local queue admission is terminal only when no run was persisted.
// Missing records cannot settle peer-admitted or already uncertain execution.
func unreservedBackupResult(store *Store, cmd protocol.Command, observed time.Time, err error) protocol.Result {
	result := protocol.Result{OperationID: cmd.OperationID, Status: "needs_attention", Error: err.Error(), ObservedAt: observed}
	entry, queued := store.State.Journal[cmd.OperationID]
	if queued && (entry.Status != "pending" || entry.PeerDispatched) {
		return result
	}
	if _, loadErr := loadClusterBackupRun(store, cmd.OperationID); errors.Is(loadErr, os.ErrNotExist) {
		result.Status = "failed"
	}
	return result
}

func restoreStagingDir(store *Store, operationID string) string {
	return filepath.Join(store.dir, "backup-restore", operationID)
}

// removeRestoreStaging drops the local artifact copies once a restore settles;
// placement copies them into VM storage, so nothing refers to them afterwards.
func removeRestoreStaging(store *Store, operationID string) {
	_ = os.RemoveAll(restoreStagingDir(store, operationID))
}

func backupFileDigest(ctx context.Context, path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	size, sum, err := vmhost.HashReader(vmhost.TransferProgressFrom(ctx).File(protocol.BackupProgressVerify, f))
	return sum, size, err
}

// adoptPeerBackupRepository saves the master's registration on this member.
// A registration keeps its source for life, so a different one under the same ID is a
// conflict; the master may replace the credential reference (re-registration after loss). Caller holds clusterBackupAuthorityMu.
func adoptPeerBackupRepository(s *Store, request BackupRequest, repo, prepared protocol.BackupRepository) error {
	if backupRepositoryMutationBusy(s, repo.ID, request.RepositoryMutation) {
		return ErrBackupConflict
	}
	state, err := loadClusterBackupRepositories(s)
	if err != nil {
		return err
	}
	oldRepo, hadOldRepo := state.Repositories[repo.ID]
	if hadOldRepo && oldRepo.Kind == protocol.BackupRepoKindSFTP && sameSFTPDestination(oldRepo.SFTPSource, repo.SFTPSource) {
		// The master re-pinned or re-credentialed the destination; the prepared repository verified it.
		oldRepo.SFTPSource, oldRepo.RemoteIdentity = repo.SFTPSource, repo.RemoteIdentity
	}
	if hadOldRepo && oldRepo.Kind == protocol.BackupRepoKindS3 && sameS3Destination(oldRepo.S3Source, repo.S3Source) {
		oldRepo.S3Source = repo.S3Source // a re-pinned certificate; the prepared repository verified it
	}
	if hadOldRepo && (oldRepo.Kind != repo.Kind ||
		!reflect.DeepEqual(oldRepo.Source, repo.Source) || !reflect.DeepEqual(oldRepo.Identity, repo.Identity) ||
		!reflect.DeepEqual(oldRepo.SMBSource, repo.SMBSource) || !reflect.DeepEqual(oldRepo.S3Source, repo.S3Source) ||
		!reflect.DeepEqual(oldRepo.SFTPSource, repo.SFTPSource) || !sameDriveFolder(oldRepo.GDriveSource, repo.GDriveSource) ||
		!reflect.DeepEqual(oldRepo.RemoteIdentity, repo.RemoteIdentity) ||
		repo.Kind == protocol.BackupRepoKindSMB3 && !samePeerSMBIdentity(request.PeerSMBIdentity, oldRepo.SMBIdentity)) {
		return ErrBackupConflict
	}
	state.Repositories[repo.ID] = prepared
	if err := saveClusterBackupRepositories(s, state); err != nil {
		return err
	}
	if hadOldRepo && oldRepo.CredentialRef != repo.CredentialRef {
		return retireSupersededBackupCredentials(s, prepared)
	}
	return nil
}
