// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

type pendingPeerBackup struct {
	store     *Store
	run       protocol.BackupRun
	member    protocol.ClusterMember
	command   protocol.Command
	repo      protocol.BackupRepository
	localRepo protocol.BackupRepository
	client    *http.Client
	observe   bool // the run needs attention: read the member's outcome, never start it
	askFirst  bool // the run has no turn: the member says first whether it already started it
}

type peerBackupCompletion struct {
	run   protocol.BackupRun
	reply clusterBackupPeerResponse
	err   error
	// waiting is why a run its member has not started is queued. It holds no turn, and its
	// application is not stopped for it.
	waiting string
}

type permanentPeerBackupError struct{ error }

// peerBackupRetry spaces repeated observations of one member run. While the member
// keeps giving the same answer the spacing doubles up to peerBackupRetryMax. The cap stays
// short so a member that becomes able to serve the run again is noticed within minutes.
// A run the member never started settles failed once peerBackupStartLimit has passed,
// so a member that cannot serve a repository cannot hold it indefinitely.
const (
	peerBackupRetry      = 30 * time.Second
	peerBackupRetryMax   = 5 * time.Minute
	peerBackupStartLimit = 10 * time.Minute
	// A pending run whose member gives the same non-answer this long needs observation.
	peerBackupSilentLimit = time.Hour
	peerBackupUnreachable = "member unreachable"
)

// peerBackupRunLimit is how long an unsettled backup metadata receipt may hold up a cluster
// master change.
const peerBackupRunLimit = 12 * time.Hour

// stalledRunLimit is how long a run may move no data before the cluster master settles it
// needs_attention. It is longer than backupStallLimit, so the host running the work cancels a
// stall and reports it first; this catches only work that did not stop when cancelled or a host
// that stopped answering. It is not failed: the worker may yet finish, and then its outcome is
// recorded. Only a lab build (-tags lab) can shorten it.
var stalledRunLimit = backupStallLimit + 10*time.Minute

// peerBackoff holds each run's next observation time in memory. Losing it on
// restart only means one extra observation before it backs off again.
type peerBackoff map[string]peerBackoffEntry

type peerBackoffEntry struct {
	next   time.Time
	delay  time.Duration
	answer string
	since  time.Time // when the member first gave this answer
}

func (b peerBackoff) waiting(id string, now time.Time) bool { return now.Before(b[id].next) }

// silent returns the answer a member has kept giving for longer than peerBackupSilentLimit.
func (b peerBackoff) silent(id string, now time.Time) (string, bool) {
	e := b[id]
	return e.answer, e.answer != "" && now.Sub(e.since) > peerBackupSilentLimit
}

// observed schedules the next observation. An empty answer, or one that differs
// from the last, restarts the spacing at peerBackupRetry.
func (b peerBackoff) observed(id, answer string, now time.Time) {
	e := b[id]
	if answer == "" || answer != e.answer || e.delay == 0 {
		e.delay, e.since = peerBackupRetry, now
	} else {
		e.delay = min(2*e.delay, peerBackupRetryMax)
	}
	e.answer, e.next = answer, now.Add(e.delay)
	b[id] = e
}

// skipping adds the runs still waiting to the runs already skipped.
func (b peerBackoff) skipping(skip map[string]bool, now time.Time) map[string]bool {
	merged := map[string]bool{}
	for id := range skip {
		merged[id] = true
	}
	for id := range b {
		if b.waiting(id, now) {
			merged[id] = true
		}
	}
	return merged
}

// peerBackupAnswer classifies what the member gave for a run: "" when it answered
// normally, peerBackupUnreachable for a transport error (its text carries ports and
// timings, so it is never compared), else the member's own error text.
func peerBackupAnswer(c peerBackupCompletion) string {
	if c.err != nil {
		var permanent permanentPeerBackupError
		if !errors.As(c.err, &permanent) {
			return peerBackupUnreachable
		}
		return c.err.Error()
	}
	if c.reply.Result.Status == "needs_attention" {
		return c.reply.Result.Error
	}
	return ""
}

// notePeerBackupAnswer schedules the next observation of a member run and records its answer
// as the reason the run is waiting.
func notePeerBackupAnswer(s *Store, next peerBackoff, c peerBackupCompletion) {
	answer := peerBackupAnswer(c)
	now := time.Now()
	next.observed(c.run.OperationID, answer, now)
	// Never back off past the stalled-run deadline, so it settles when it is due.
	if deadline := backupRunQuietSince(c.run).Add(stalledRunLimit); deadline.After(now) {
		if e := next[c.run.OperationID]; e.next.After(deadline) {
			e.next = deadline
			next[c.run.OperationID] = e
		}
	}
	noteBlocker(s, c.run.OperationID, cmp.Or(answer, c.waiting))
	if memberAppOf(s, c.run).silent {
		noteMemberSilent(s, next, c.run, now)
	}
}

// noteMemberSilent has the other runs of a member that did not answer wait as if each had been
// asked, so they do not hold up the runs of members that do. One that holds its application stopped
// though the member was never sent it is still asked: that lets the application go.
func noteMemberSilent(s *Store, next peerBackoff, asked protocol.BackupRun, now time.Time) {
	runs, err := listClusterBackupRuns(s)
	if err != nil {
		return
	}
	for _, run := range runs {
		if run.OperationID == asked.OperationID || run.HostID != asked.HostID || run.AppID == "" ||
			run.Status != "pending" && run.Status != "needs_attention" || next.waiting(run.OperationID, now) {
			continue
		}
		if _, err := appBackupHeldSince(s, run.AppID, run.OperationID); err == nil && memberAppOf(s, run).unsent {
			continue
		}
		noteMemberApp(s, run, func(app *memberApp) { app.silent = true })
		next.observed(run.OperationID, peerBackupUnreachable, now)
		noteBlocker(s, run.OperationID, peerBackupUnreachable)
	}
}

// errPeerBackupNotStarted marks a member that has no record of the operation. A
// member journals every operation before running it, so the run can settle failed.
var errPeerBackupNotStarted = errors.New("member never started this operation")

// stageNotStarted is the run stage of a failure the member never began; cleanup reads it
// instead of matching the error text.
const stageNotStarted = "not_started"

func notStartedPeerReply(id string, err error) clusterBackupPeerResponse {
	return clusterBackupPeerResponse{
		Result: protocol.Result{OperationID: id, Status: "failed", Error: err.Error(), ObservedAt: time.Now().UTC()},
		Run:    &protocol.BackupRun{Stage: stageNotStarted},
	}
}

func peerBackupNotStarted(err error) bool {
	var permanent permanentPeerBackupError
	return errors.As(err, &permanent) && errors.Is(permanent.error, errPeerBackupNotStarted)
}

type peerBackupCredential struct {
	Repository      protocol.BackupRepository   `json:"repository"`
	Receipt         backupCredentialReceipt     `json:"receipt"`
	RecipientHostID string                      `json:"recipient_host_id"`
	Credentials     protocol.StorageCredentials `json:"credentials"`
}

func exportPeerBackupCredential(s *Store, repo protocol.BackupRepository, recipientHostID string) (peerBackupCredential, error) {
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return peerBackupCredential{}, ErrBackupUnavailable
	}
	if err := requireClusterAuthorityWritable(s); err != nil {
		return peerBackupCredential{}, ErrBackupUnavailable
	}
	member, ok := clusterMemberByID(membership, recipientHostID)
	if !ok || member.Status != "ready" || recipientHostID == s.State.HostID {
		return peerBackupCredential{}, ErrBackupUnavailable
	}
	projection, err := localBackupCredential(s, repo)
	projection.RecipientHostID = recipientHostID
	return projection, err
}

func localBackupCredential(s *Store, repo protocol.BackupRepository) (peerBackupCredential, error) {
	var empty peerBackupCredential
	if !protocol.BackupKindHasCredential(repo.Kind) || repo.ClusterID != s.State.ClusterID {
		return empty, ErrBackupInvalid
	}
	clusterSecretMu.Lock()
	defer clusterSecretMu.Unlock()
	dir, err := backupCredentialDir(s)
	if err != nil {
		return empty, err
	}
	files, _, err := readBackupCredentials(s, dir)
	if err != nil {
		return empty, err
	}
	var projection peerBackupCredential
	for _, file := range files {
		stored := file.stored
		r := stored.Receipt
		if r.Reference != repo.CredentialRef {
			continue
		}
		if r.ClusterID != repo.ClusterID || r.HostID != s.State.HostID || r.RepositoryID != repo.ID || r.Kind != repo.Kind || !r.RetiredAt.IsZero() {
			return empty, errors.New("backup credential receipt scope is invalid")
		}
		projection.Repository, projection.Receipt, projection.Credentials = portablePeerRepository(repo), r, stored.Credentials
	}
	if projection.Receipt.Reference == "" {
		return empty, errors.New("backup credential receipt is unavailable")
	}
	return projection, nil
}

func importPeerBackupCredential(s *Store, projection peerBackupCredential) error {
	repo, receipt := projection.Repository, projection.Receipt
	if repo.Valid() != nil || !protocol.BackupKindHasCredential(repo.Kind) || repo.ClusterID != s.State.ClusterID ||
		repo.CredentialRef != receipt.Reference || repo.ID != receipt.RepositoryID || repo.Kind != receipt.Kind ||
		receipt.ClusterID != repo.ClusterID || receipt.HostID == s.State.HostID || projection.RecipientHostID != s.State.HostID || !receipt.RetiredAt.IsZero() ||
		!protocol.ValidSnapshotOperationID(receipt.RequestID) || !protocol.ValidSnapshotOperationID(receipt.OperationID) {
		return ErrBackupInvalid
	}
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID == s.State.HostID {
		return ErrBackupUnavailable
	}
	self, ok := clusterMemberByID(membership, s.State.HostID)
	if !ok || self.Status != "ready" {
		return ErrBackupUnavailable
	}
	current, err := GetClusterBackupRepository(s, repo.ID)
	// A confirmed replacement may re-pin an S3 certificate; any other source change is a conflict.
	if err == nil && (current.Kind != repo.Kind || !sameS3Destination(current.S3Source, repo.S3Source) || !sameDriveFolder(current.GDriveSource, repo.GDriveSource) ||
		repo.Kind != protocol.BackupRepoKindSFTP && !reflect.DeepEqual(current.RemoteIdentity, repo.RemoteIdentity)) {
		return ErrBackupConflict
	}
	if err != nil && !errors.Is(err, ErrBackupRepoNotFound) {
		return err
	}
	// Recheck the material through the same scope validator used by controller handoff.
	local := receipt
	local.HostID = s.State.HostID
	handoff := protocol.StorageCredentialHandoff{Offer: protocol.StorageCredentialOffer{
		RequestID: local.RequestID, RegistrationRequestID: "backup-credential:" + local.Kind + ":" + local.OperationID,
		ClusterID: local.ClusterID, HostID: local.HostID, RepositoryID: local.RepositoryID,
		ExpiresAt: time.Now().Add(time.Minute),
	}, Credentials: projection.Credentials}
	if _, err := backupCredentialScope(s, handoff); err != nil {
		return ErrBackupInvalid
	}
	clusterSecretMu.Lock()
	defer clusterSecretMu.Unlock()
	path, err := backupCredentialPath(s, local.RequestID)
	if err != nil {
		return err
	}
	if raw, err := readClusterSecret(path); err == nil {
		existing, err := openBackupCredential(s, raw)
		if err != nil || existing.Receipt != local || existing.Credentials != projection.Credentials {
			return ErrBackupConflict
		}
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	raw, err := sealBackupCredential(s, storedBackupCredential{Receipt: local, Credentials: projection.Credentials})
	if err != nil {
		return err
	}
	return writePrivate(path, raw, 0600)
}

// The caller authenticates the current master through the pinned peer channel.
func handlePeerBackupCredential(s *Store, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var projection peerBackupCredential
	decoder := json.NewDecoder(io.LimitReader(r.Body, 128<<10))
	if decoder.Decode(&projection) != nil || importPeerBackupCredential(s, projection) != nil {
		http.Error(w, "backup credential unavailable", http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func handlePeerBackupCredentials(s *Store, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	member, err := AuthenticateClusterPeer(s, r)
	if err != nil {
		http.Error(w, "cluster member rejected", http.StatusUnauthorized)
		return
	}
	state, err := loadClusterBackupRepositories(s)
	if err != nil {
		http.Error(w, "backup credentials unavailable", http.StatusConflict)
		return
	}
	projections := []peerBackupCredential{}
	for _, repo := range state.Repositories {
		if !protocol.BackupKindHasCredential(repo.Kind) {
			continue
		}
		projection, err := exportPeerBackupCredential(s, repo, member.HostID)
		if errors.Is(err, ErrBackupUnavailable) {
			http.Error(w, "backup credentials unavailable", http.StatusConflict)
			return
		}
		if err != nil {
			// One unreadable receipt must not block the join; dispatch delivers per repository.
			log.Printf("backup credential for repository %s cannot be exported: %v", repo.ID, err)
			continue
		}
		projections = append(projections, projection)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(projections)
}

func pullPeerBackupCredentials(ctx context.Context, s *Store, masterURL string) error {
	client, err := ClusterPeerClient(s, masterURL)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(masterURL, "/")+clusterBackupPeerPath+"/credentials", nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return errors.New("cluster backup credentials unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New("cluster backup credentials unavailable")
	}
	var projections []peerBackupCredential
	// Up to 256 repositories, each within the 128 KiB single-credential delivery bound.
	decoder := json.NewDecoder(io.LimitReader(response.Body, 256*128<<10))
	if decoder.Decode(&projections) != nil {
		return errors.New("cluster backup credentials are invalid")
	}
	for _, projection := range projections {
		if err := importPeerBackupCredential(s, projection); err != nil {
			return errors.New("cluster backup credentials are invalid")
		}
	}
	return nil
}

func deliverPeerBackupCredential(ctx context.Context, s *Store, member protocol.ClusterMember, repo protocol.BackupRepository) error {
	projection, err := exportPeerBackupCredential(s, repo, member.HostID)
	if err != nil {
		return err
	}
	client, err := clusterTransferClient(s, member.PeerOrigin, member.HostID)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	body, err := json.Marshal(projection)
	if err != nil {
		return err
	}
	work, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(work, http.MethodPost, strings.TrimRight(member.PeerOrigin, "/")+clusterBackupPeerPath+"/credential", bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return errors.New("member backup credential delivery unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		if permanentPeerStatus(response.StatusCode) {
			return permanentPeerBackupError{errors.New("member backup credential delivery refused")}
		}
		return errors.New("member backup credential delivery refused")
	}
	return nil
}

func peerBackupWorkForCommand(s *Store, cmd protocol.Command, run protocol.BackupRun) (pendingPeerBackup, error) {
	if run.AppID != "" {
		// A member captures an application exactly as the run was reserved, never as requested.
		cmd = appBackupCommand(run)
	}
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID || run.HostID == "" || run.HostID == s.State.HostID {
		return pendingPeerBackup{}, ErrBackupUnavailable
	}
	member, ok := clusterMemberByID(membership, run.HostID)
	if !ok || member.Status != "ready" || member.PeerOrigin == "" {
		return pendingPeerBackup{}, ErrBackupUnavailable
	}
	localRepo, err := GetClusterBackupRepository(s, run.RepositoryID)
	if err != nil {
		return pendingPeerBackup{}, err
	}
	if !protocol.BackupKindKnown(localRepo.Kind) {
		return pendingPeerBackup{}, ErrBackupUnavailable
	}
	if localRepo.Kind == protocol.BackupRepoKindSMB3 {
		if err := requireClusterAuthorityWritable(s); err != nil || !validPeerSMBIdentity(portablePeerRepository(localRepo), localRepo.SMBIdentity) {
			return pendingPeerBackup{}, ErrBackupUnavailable
		}
	}
	if protocol.BackupKindIsRemote(localRepo.Kind) {
		if err := requireClusterAuthorityWritable(s); err != nil || !validPeerRemoteIdentity(portablePeerRepository(localRepo)) {
			return pendingPeerBackup{}, ErrBackupUnavailable
		}
	}
	repo := portablePeerRepository(localRepo)
	client, err := clusterTransferClient(s, member.PeerOrigin, member.HostID)
	if err != nil {
		return pendingPeerBackup{}, err
	}
	return pendingPeerBackup{store: s, run: run, member: member, command: cmd, repo: repo, localRepo: localRepo, client: client}, nil
}

func portablePeerRepository(repo protocol.BackupRepository) protocol.BackupRepository {
	repo.MountPath = ""
	if repo.Kind != protocol.BackupRepoKindNFS {
		repo.Identity = nil
	}
	repo.SMBIdentity = nil
	repo.Access = protocol.StorageAccess{}
	repo.MemberAccess = nil
	return repo
}

// permanentPeerStatus reports whether a member's refusal will not change on retry.
func permanentPeerStatus(status int) bool {
	switch status {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusMethodNotAllowed:
		return true
	}
	return false
}

// repo.Valid checks the kind's source and the remote identity fingerprint format.
func validPeerRemoteIdentity(repo protocol.BackupRepository) bool {
	return protocol.BackupKindIsRemote(repo.Kind) && repo.Valid() == nil && repo.CredentialRef != "" && repo.MountPath == "" && repo.RemoteIdentity != nil
}

// samePeerRepository reports whether two records name the same remote destination and identity.
func samePeerRepository(a, b protocol.BackupRepository) bool {
	return a.Kind == b.Kind && a.CredentialRef == b.CredentialRef && reflect.DeepEqual(a.S3Source, b.S3Source) &&
		reflect.DeepEqual(a.SFTPSource, b.SFTPSource) && reflect.DeepEqual(a.SMBSource, b.SMBSource) &&
		sameDriveFolder(a.GDriveSource, b.GDriveSource) && reflect.DeepEqual(a.RemoteIdentity, b.RemoteIdentity) &&
		(a.SMBIdentity == nil && b.SMBIdentity == nil || samePeerSMBIdentity(a.SMBIdentity, b.SMBIdentity))
}

// preparePeerRepository adopts a credentialed destination the cluster master shares
// with this member; identity is the SMB share's, nil for other kinds.
func preparePeerRepository(ctx context.Context, s *Store, repo protocol.BackupRepository, identity *protocol.SMBStorageIdentity) (protocol.BackupRepository, error) {
	if !validPeerSMBIdentity(repo, identity) && !(validPeerRemoteIdentity(repo) && identity == nil) {
		return protocol.BackupRepository{}, ErrBackupInvalid
	}
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID == s.State.HostID {
		return protocol.BackupRepository{}, ErrBackupUnavailable
	}
	self, ok := clusterMemberByID(membership, s.State.HostID)
	if !ok || self.Status != "ready" {
		return protocol.BackupRepository{}, ErrBackupUnavailable
	}
	clusterBackupAuthorityMu.Lock()
	mutation, err := reserveBackupRepositoryMutation(s, repo.ID)
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		return protocol.BackupRepository{}, err
	}
	defer mutation.release()
	adopt := repo
	adopt.SMBIdentity = identity
	current, err := GetClusterBackupRepository(s, repo.ID)
	if err == nil && !samePeerRepository(current, adopt) {
		return protocol.BackupRepository{}, ErrBackupConflict
	}
	if err != nil && !errors.Is(err, ErrBackupRepoNotFound) {
		return protocol.BackupRepository{}, err
	}
	prepared, err := prepareBackupRepositoryForAdoption(ctx, s, adopt, mutation)
	if err != nil {
		return protocol.BackupRepository{}, err
	}
	if !preparedBackupRepositoryMatches(repo, prepared) || !samePeerRepository(adopt, prepared) {
		return protocol.BackupRepository{}, ErrBackupConflict
	}
	return prepared, nil
}

// preflightPeerSource refuses a run whose destination changed since it was reserved.
func preflightPeerSource(work pendingPeerBackup) error {
	if err := requireClusterAuthorityWritable(work.store); err != nil {
		return permanentPeerBackupError{ErrBackupUnavailable}
	}
	current, err := GetClusterBackupRepository(work.store, work.localRepo.ID)
	if err != nil || !samePeerRepository(current, work.localRepo) {
		return permanentPeerBackupError{ErrBackupConflict}
	}
	return nil
}

// postPeerCapability asks the member to prepare the destination and decodes its reply.
func postPeerCapability(ctx context.Context, work pendingPeerBackup, name, route string, payload, reply any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(work.member.PeerOrigin, "/")+clusterBackupPeerPath+route, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := work.client.Do(request)
	if err != nil {
		return fmt.Errorf("member %s backup capability unavailable", name)
	}
	defer response.Body.Close()
	if permanentPeerStatus(response.StatusCode) {
		return permanentPeerBackupError{fmt.Errorf("member %s backup capability is unsupported or refused", name)}
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("member %s backup capability unavailable", name)
	}
	decoder := json.NewDecoder(io.LimitReader(response.Body, 64<<10))
	if err := decoder.Decode(reply); err != nil {
		var syntax *json.SyntaxError
		var shape *json.UnmarshalTypeError
		if errors.As(err, &syntax) || errors.As(err, &shape) {
			return peerCapabilityChanged(name)
		}
		// A reset or short body says nothing about the member's identity.
		return fmt.Errorf("member %s backup capability unavailable", name)
	}
	return nil
}

func peerCapabilityChanged(name string) error {
	return permanentPeerBackupError{fmt.Errorf("member %s backup capability identity changed", name)}
}

func preflightPeerRemoteRepository(ctx context.Context, work pendingPeerBackup) error {
	if err := preflightPeerSource(work); err != nil {
		return err
	}
	var reply peerRemoteCapabilityResponse
	var name string
	var err error
	switch work.repo.Kind {
	// A member on the previous release answers S3 and SFTP only on their own routes.
	case protocol.BackupRepoKindS3:
		name = "S3"
		err = postPeerCapability(ctx, work, name, "/capability/s3", work.repo, &reply)
	case protocol.BackupRepoKindSFTP:
		name = "SFTP"
		err = postPeerCapability(ctx, work, name, "/capability/sftp", work.repo, &reply)
	default:
		name = "Google Drive"
		err = postPeerCapability(ctx, work, name, "/capability/remote", work.repo, &reply)
	}
	if err != nil {
		return err
	}
	for _, refusal := range driveBackupRefusals {
		if reply.Refused == refusal.Error() {
			return permanentPeerBackupError{refusal}
		}
	}
	if reply.Refused != "" {
		return fmt.Errorf("member %s backup capability unavailable", name)
	}
	if reply.CredentialRef != work.repo.CredentialRef || work.localRepo.RemoteIdentity == nil ||
		reply.Fingerprint != work.localRepo.RemoteIdentity.Fingerprint {
		return peerCapabilityChanged(name)
	}
	if work.repo.Kind == protocol.BackupRepoKindGDrive && backupRunPublishes(work.run) {
		point := work.run.PointPath
		if !protocol.ValidBackupPointPath(point, path.Base(point)) || requireOwnBackupPath(work.store, work.localRepo, point) != nil {
			return permanentPeerBackupError{ErrBackupInvalid}
		}
		backend, err := newGDriveBackupStorage(work.store, work.localRepo)
		if err != nil {
			return err
		}
		return backend.(gdriveBackupStorage).prepareSharedFolders(ctx, point)
	}
	return nil
}

// probePeerDrive checks that a backup can be stored. Adopting the repository does not: a restore
// adopts it too, and needs no upload.
func probePeerDrive(ctx context.Context, s *Store, repo protocol.BackupRepository) error {
	credentials, err := ResolveBackupCredentialForAdoption(s, repo)
	if err != nil {
		return err
	}
	backend, err := newGDriveBackupStorageWithCredential(s, repo, credentials)
	if err != nil {
		return err
	}
	return backend.Probe(ctx)
}

// driveBackupRefusals are the reasons a member may tell the master word for word. Any other error
// text stays on the host it came from.
var driveBackupRefusals = []error{errDriveStorageFull, errDriveUploadLimit}

func driveBackupRefusal(err error) error {
	for _, refusal := range driveBackupRefusals {
		if errors.Is(err, refusal) {
			return refusal
		}
	}
	return nil
}

// verifyBackupReads is backend.Verify for work that only reads: a Drive that takes no backups can still be read.
func verifyBackupReads(ctx context.Context, backend backupRepositoryStorage) error {
	err := backend.Verify(ctx)
	if driveBackupRefusal(err) != nil {
		return nil
	}
	return err
}

func validPeerSMBIdentity(repo protocol.BackupRepository, identity *protocol.SMBStorageIdentity) bool {
	if repo.Kind != protocol.BackupRepoKindSMB3 || repo.Valid() != nil || repo.CredentialRef == "" ||
		repo.SMBSource == nil || repo.MountPath != "" || repo.SMBIdentity != nil || identity == nil ||
		identity.Server != repo.SMBSource.Server || identity.Share != repo.SMBSource.Share || len(identity.MarkerID) != 32 {
		return false
	}
	_, err := hex.DecodeString(identity.MarkerID)
	return err == nil && strings.ToLower(identity.MarkerID) == identity.MarkerID
}

func samePeerSMBIdentity(a, b *protocol.SMBStorageIdentity) bool {
	return a != nil && b != nil && a.Server == b.Server && a.Share == b.Share && a.MarkerID == b.MarkerID
}

func preflightPeerSMBRepository(ctx context.Context, work pendingPeerBackup) error {
	if err := preflightPeerSource(work); err != nil {
		return err
	}
	var reply peerSMBCapabilityResponse
	if err := postPeerCapability(ctx, work, "SMB", "/capability/smb3", peerSMBCapabilityRequest{Repository: work.repo, ExpectedIdentity: *work.localRepo.SMBIdentity}, &reply); err != nil {
		return err
	}
	if reply.CredentialRef != work.repo.CredentialRef || !samePeerSMBIdentity(&reply.Identity, work.localRepo.SMBIdentity) {
		return peerCapabilityChanged("SMB")
	}
	return nil
}

func waitPeerBackupTerminal(ctx context.Context, work pendingPeerBackup) peerBackupCompletion {
	defer relayPeerBackupProgress(work.run.OperationID, nil)
	for {
		result := callPeerBackup(ctx, work)
		var permanent permanentPeerBackupError
		status := result.reply.Result.Status
		if result.err == nil && (status == "succeeded" || status == "failed" || status == "needs_attention") || errors.As(result.err, &permanent) {
			return result
		}
		if result.waiting != "" {
			return result // The Run loop tries again after its backoff.
		}
		// A run the member still has not finished, or a member that stopped answering, settles
		// needs_attention at the deadline so an operator looks at it.
		if reason := stalledPeerBackupReason(work.run, time.Now()); reason != "" && status != "succeeded" {
			result.err = nil
			result.reply = clusterBackupPeerResponse{
				Result: protocol.Result{OperationID: work.run.OperationID, Status: "needs_attention", Error: reason, ObservedAt: time.Now().UTC()},
				Run:    &protocol.BackupRun{OperationID: work.run.OperationID, Status: "needs_attention", Stage: "run_deadline", Error: reason},
			}
			return result
		}
		// Any other error returns: the run stays pending and the Run loop redispatches it after
		// its backoff. Waiting here would hold up a restore's slot for other repositories.
		if result.err != nil {
			return result
		}
		select {
		case <-ctx.Done():
			return peerBackupCompletion{run: work.run, err: ctx.Err()}
		case <-time.After(2 * time.Second):
		}
		work.run = result.run
	}
}

// nextPendingPeerBackup selects one durable member application occurrence per pass. A failed
// peer call leaves the reservation pending for the next pass or a restarted master.
// A member run that needs attention and has no local journal (a scheduled run, or one
// inherited by promotion) is re-observed until the member settles it. A VM is captured only by
// its own host, which settles and reports the run itself; a pending VM run of a host that left
// the cluster needs attention.
func nextPendingPeerBackup(s *Store, notBefore peerBackoff, now time.Time) (pendingPeerBackup, bool) {
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return pendingPeerBackup{}, false
	}
	runs, err := listClusterBackupRuns(s)
	if err != nil {
		log.Printf("member backup runs are unavailable: %v", err)
		return pendingPeerBackup{}, false
	}
	renewMemberAppTurns(s, runs, now)
	for _, run := range slices.Backward(runs) { // oldest first, so turns are given in that order
		if notBefore.waiting(run.OperationID, now) {
			continue
		}
		if run.AppID == "" && run.Status == "pending" && run.HostID != "" && run.HostID != s.State.HostID && backupRunPublishes(run) {
			// A member settles its own VM capture and reports it, however long it is away; only a
			// host that left the cluster never will.
			if _, found := clusterMemberByID(membership, run.HostID); !found {
				settleUnobservableRun(s, run, unobservablePeerBackupReason(membership, s.State.HostID, run, notBefore, now))
			}
			continue
		}
		scheduled := run.Kind == protocol.BackupKindScheduled || run.Kind == protocol.BackupKindPolicyRunNow
		if run.AppID == "" || !(run.Status == "pending" && scheduled ||
			run.Status == "needs_attention" && (scheduled || run.Kind == protocol.BackupKindAppBackupNow)) {
			delete(notBefore, run.OperationID)
			continue
		}
		if entry, ok := s.State.Journal[run.OperationID]; ok && entry.Command != nil &&
			(entry.Command.Kind == protocol.BackupKindAppBackupNow || entry.Command.Kind == protocol.BackupKindPolicyRunNow) {
			continue // The Controller-owned worker dispatches and reconciles this run.
		}
		askFirst := asksMemberFirst(s, run, now)
		if !askFirst && !takeMemberAppTurn(s, run, now) {
			continue // Queued: nothing is stopped or asked of the member yet.
		}
		asked := !memberAppOf(s, run).since.IsZero()
		if reason := stalledPeerBackupReason(run, now); (asked || !askFirst) && reason != "" && run.HostID != "" && run.HostID != s.State.HostID {
			run.Status, run.Stage, run.Error = "needs_attention", "run_deadline", reason
			if err := settleClusterBackupRun(context.Background(), s, run, nil); err != nil {
				log.Printf("member backup occurrence remains unsettled: %v", err)
			}
			delete(notBefore, run.OperationID)
			continue
		}
		if reason := unobservablePeerBackupReason(membership, s.State.HostID, run, notBefore, now); reason != "" {
			settleUnobservableRun(s, run, reason)
			notBefore.observed(run.OperationID, reason, now)
			continue
		}
		work, err := peerBackupWorkForCommand(s, appBackupCommand(run), run)
		if err != nil {
			if run.HostID != "" && run.HostID != s.State.HostID {
				log.Printf("member backup %s cannot be dispatched yet: %v", run.OperationID, err)
			}
			notBefore.observed(run.OperationID, err.Error(), now)
			if reason := unobservablePeerBackupReason(membership, s.State.HostID, run, notBefore, now); reason != "" {
				settleUnobservableRun(s, run, reason)
				notBefore.observed(run.OperationID, reason, now)
			}
			continue
		}
		work.observe, work.askFirst = run.Status == "needs_attention", askFirst
		return work, true
	}
	return pendingPeerBackup{}, false
}

// settleUnobservableRun records that a run's member cannot be observed. A run already
// recorded with this reason is left alone, so it is not rewritten every pass. The error is
// logged and the settlement retried on the next pass.
func settleUnobservableRun(s *Store, run protocol.BackupRun, reason string) {
	if run.Status == "needs_attention" && run.Stage == "peer_dispatch" && run.Error == reason {
		return
	}
	run.Status, run.Stage, run.Error = "needs_attention", "peer_dispatch", reason
	if err := settleClusterBackupRun(context.Background(), s, run, nil); err != nil {
		log.Printf("member backup occurrence remains unsettled: %v", err)
	}
}

// stalledPeerBackupReason explains a pending run that has moved no data for stalledRunLimit,
// or "". The run keeps its reservation, so no second run of the same source starts; the member's
// later result is still recorded.
func stalledPeerBackupReason(run protocol.BackupRun, now time.Time) string {
	if run.Status != "pending" || now.Sub(backupRunQuietSince(run)) <= stalledRunLimit {
		return ""
	}
	return stalledRunReason()
}

func stalledRunReason() string {
	return fmt.Sprintf("the backup has moved no data for %v; the host running it may be stalled or the repository unresponsive. Check that host and the repository; if the backup later completes it is recorded automatically", stalledRunLimit)
}

// runLocalBackupWithDeadline reports a stalled run without giving up ownership of
// its worker. It returns only after the work stops, preserving its late outcome.
func runLocalBackupWithDeadline(ctx context.Context, store *Store, run protocol.BackupRun, work func() managedCompletion, stalled func(managedCompletion)) managedCompletion {
	finished := make(chan managedCompletion, 1)
	go func() { finished <- work() }()
	// The time the run waited its turn is not time it was stalled.
	started := time.Now()
	deadline := func() time.Time {
		quiet := backupRunQuietSince(run)
		if started.After(quiet) {
			quiet = started
		}
		return quiet.Add(stalledRunLimit)
	}
	timer := time.NewTimer(time.Until(deadline()))
	defer timer.Stop()
	for {
		select {
		case completion := <-finished:
			return completion
		case <-ctx.Done():
			return <-finished
		case <-timer.C:
		}
		// Data moved since the timer was set: wait out a full window from the last of it.
		wait := time.Until(deadline())
		if wait <= 0 {
			break
		}
		timer.Reset(wait)
	}
	reason := stalledRunReason()
	run.Status, run.Stage, run.Error = "needs_attention", "run_deadline", reason
	if err := settleClusterBackupRun(context.Background(), store, run, nil); err != nil {
		log.Printf("stalled backup run remains unsettled: %v", err)
	}
	stalled(managedCompletion{result: protocol.Result{OperationID: run.OperationID, Status: "needs_attention", Error: reason, ObservedAt: time.Now().UTC()}, background: true})
	return <-finished
}

// unobservablePeerBackupReason identifies missing owner evidence, never proof that
// execution failed. Keep the reservation and observe only if the owner returns.
func unobservablePeerBackupReason(membership protocol.ClusterMembership, self string, run protocol.BackupRun, notBefore peerBackoff, now time.Time) string {
	member, found := clusterMemberByID(membership, run.HostID)
	switch {
	case run.HostID == "":
	case run.HostID == self:
		return "this host is now the cluster master and holds no local journal of the backup reserved on it; its outcome is unknown"
	case !found:
		return "the member that owned this backup is no longer in the cluster; its outcome is unknown"
	case member.Status != "ready" || member.PeerOrigin == "":
		return "the member that owns this backup cannot be dialed; its outcome is unknown"
	case run.Status == "pending":
		if answer, silent := notBefore.silent(run.OperationID, now); silent {
			return fmt.Sprintf("the member gave no usable answer for %v (%s), so this backup's outcome is unknown; refresh the repository listing", peerBackupSilentLimit, answer)
		}
	}
	return ""
}

// settlePeerBackupCompletion records a scheduled or inherited member run's observed
// outcome on the master. A member with no record of the run never started it.
func settlePeerBackupCompletion(ctx context.Context, s *Store, completion peerBackupCompletion) {
	noteBackupRunWaiting(s, completion.run.OperationID, completion.waiting)
	if completion.waiting != "" {
		return
	}
	if peerBackupNotStarted(completion.err) {
		completion.reply = notStartedPeerReply("", completion.err)
		completion.err = nil
	}
	if completion.err != nil {
		var permanent permanentPeerBackupError
		if !errors.As(completion.err, &permanent) {
			log.Printf("member backup occurrence remains unsettled: %v", completion.err)
		}
		if (errors.As(completion.err, &permanent) || completion.reply.Result.Status == "succeeded") && completion.run.Status != "needs_attention" {
			// Recorded on the run once; re-observing it does not log again.
			run := completion.run
			run.Status, run.Stage, run.Error = "needs_attention", "peer_verification", completion.err.Error()
			if settleErr := settleClusterBackupRun(ctx, s, run, nil); settleErr != nil {
				log.Printf("member backup occurrence remains pending: %v", settleErr)
			}
		}
		return
	}
	status := completion.reply.Result.Status
	if status != "succeeded" && status != "failed" && (status != "needs_attention" || completion.run.Status == status) {
		return
	}
	run := completion.run
	run.Status, run.Error = status, completion.reply.Result.Error
	if completion.reply.Run != nil {
		run.Stage, run.FullReason = completion.reply.Run.Stage, completion.reply.Run.FullReason
		run.SnapshotID, run.SnapshotName, run.SnapshotError = completion.reply.Run.SnapshotID, completion.reply.Run.SnapshotName, completion.reply.Run.SnapshotError
		takePeerAppBackupOutcome(&run, *completion.reply.Run)
	} else {
		run.Stage = status
	}
	if err := settleClusterBackupRun(ctx, s, run, completion.reply.Point); err != nil {
		log.Printf("member backup occurrence remains pending: %v", err)
	}
}

// takePeerAppBackupOutcome records on the master's run what the member's application capture
// reports: the folders it left out, the files that changed and how long the application was stopped.
func takePeerAppBackupOutcome(run *protocol.BackupRun, reported protocol.BackupRun) {
	if run.AppID != "" {
		run.AppSkipped, run.AppChangedFiles, run.AppStoppedSeconds = reported.AppSkipped, reported.AppChangedFiles, reported.AppStoppedSeconds
	}
}

// callPeerBackup reads the member's record of the run and, unless work.observe is
// set, starts the operation when the member has none.
func callPeerBackup(ctx context.Context, work pendingPeerBackup) peerBackupCompletion {
	defer work.client.CloseIdleConnections()
	result := peerBackupCompletion{run: work.run}
	if protocol.BackupKindHasCredential(work.repo.Kind) && (work.command.OperationID != work.run.OperationID || work.repo.ID != work.run.RepositoryID ||
		work.repo.ClusterID != work.run.ClusterID || work.repo.CredentialRef != work.localRepo.CredentialRef) {
		result.err = permanentPeerBackupError{ErrBackupConflict}
		return result
	}
	getCtx, cancelGet := context.WithTimeout(ctx, 10*time.Second)
	defer cancelGet()
	base := strings.TrimRight(work.member.PeerOrigin, "/") + clusterBackupPeerPath
	get, err := http.NewRequestWithContext(getCtx, http.MethodGet, base+"/"+work.run.OperationID, nil)
	if err != nil {
		result.err = err
		return result
	}
	reply, status, err := doPeerBackup(work.client, get)
	relayPeerBackupProgress(work.run.OperationID, &reply)
	if work.run.AppID != "" && ctx.Err() == nil {
		noStart := false
		noteMemberApp(work.store, work.run, func(app *memberApp) {
			app.silent = status == 0
			noStart = status == 0 && app.unsent
			app.unsent = status == http.StatusNotFound || app.unsent && status == http.StatusConflict // or it is starting
		})
		if noStart {
			releaseMemberApp(ctx, work) // The member stopped answering before it was sent the backup.
		}
	}
	if err == nil && reply.Result.Status == "pending" && reply.Result.Error != "" {
		// The member has the run but not started it, as after its restart: its entry says why.
		result.reply = reply
		if result.run, result.err = validatePeerBackupReply(ctx, work, reply); result.err == nil {
			queueMemberApp(work.store, work.run, false, time.Now())
			result.waiting = reply.Result.Error
		}
		return result
	}
	if work.askFirst && (err == nil || status == http.StatusNotFound) && !noteMemberAppAnswer(work.store, work.run, err == nil, time.Now()) {
		result.waiting = waitsForBackupTurn
		return result
	}
	if err == nil {
		result.reply = reply
		result.run, result.err = validatePeerBackupReply(ctx, work, reply)
		return result
	}
	// A run whose folders the member already read is not sent again, which would stop its application.
	observe := work.observe || work.run.Stage == "publication"
	if status != http.StatusNotFound && (status != http.StatusConflict || work.askFirst) || observe {
		if status == http.StatusNotFound {
			releaseMemberSpace(ctx, work)
			if work.command.Kind == protocol.BackupKindAppBackupNow {
				result.reply, result.err = settleLostPeerBackup(ctx, work)
				return result
			}
			err = permanentPeerBackupError{errPeerBackupNotStarted}
		} else if status == http.StatusBadRequest || status == http.StatusUnauthorized || status == http.StatusForbidden {
			err = permanentPeerBackupError{err}
		}
		result.err = err
		return result
	}
	// The member journals an operation before it runs, so after a 404 a refusal here
	// means nothing ran and the reservation can settle failed.
	notStarted := func(err error) error {
		var permanent permanentPeerBackupError
		if status == http.StatusNotFound && errors.As(err, &permanent) {
			return permanentPeerBackupError{fmt.Errorf("%w: %v", errPeerBackupNotStarted, permanent.error)}
		}
		// Only failures before the start request reach here as retryable errors.
		if status == http.StatusNotFound && time.Since(backupRunStartedAt(work.run)) > peerBackupStartLimit {
			return permanentPeerBackupError{fmt.Errorf("%w for %v: %v", errPeerBackupNotStarted, peerBackupStartLimit, err)}
		}
		return err
	}
	if work.run.AppID == "" && backupCommandTargetHost(work.command) != work.member.HostID {
		result.err = notStarted(permanentPeerBackupError{errors.New("the VM is gone or moved off the reserved host before its backup started")})
		return result
	}
	// The member prepares the destination for the preflight and again for the backup.
	requestCtx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	err = nil
	if protocol.BackupKindHasCredential(work.repo.Kind) {
		err = deliverPeerBackupCredential(requestCtx, work.store, work.member, work.localRepo)
	}
	if err == nil {
		switch {
		case work.repo.Kind == protocol.BackupRepoKindSMB3:
			err = preflightPeerSMBRepository(requestCtx, work)
		case protocol.BackupKindIsRemote(work.repo.Kind):
			err = preflightPeerRemoteRepository(requestCtx, work)
		}
	}
	if err == nil {
		// The application is stopped only once the member has room for its backup.
		var space peerBackupSpaceReply
		if err = postPeerBackupSpace(requestCtx, work, &space); err == nil && !space.Reserved {
			releaseMemberApp(ctx, work)
			queueMemberApp(work.store, work.run, status == http.StatusNotFound, time.Now())
			result.waiting = waitsForBackupSpace
			return result
		}
	}
	if err == nil && appBackupStops(work.run) {
		// The member reads the folders only once every host has confirmed the application stopped.
		if err = placeAppBackupHold(requestCtx, work.store, work.run.AppID, work.run.OperationID); err == nil {
			if err = appBackupStopped(work.store, work.run.AppID, work.run.OperationID); err != nil {
				result.err = notStarted(err) // It is stopping: it keeps its turn, its hold and its space.
				if peerBackupNotStarted(result.err) {
					releaseMemberSpace(ctx, work)
				}
				return result
			}
		}
	}
	if err != nil {
		if status == http.StatusNotFound {
			releaseMemberApp(ctx, work)
			releaseMemberSpace(ctx, work)
		}
		result.err = notStarted(err)
		return result
	}
	body, err := json.Marshal(clusterBackupPeerRequest{Command: work.command, Repository: work.repo, SMBIdentity: work.localRepo.SMBIdentity,
		PointPath: work.run.PointPath})
	if err != nil {
		result.err = err
		return result
	}
	post, err := http.NewRequestWithContext(requestCtx, http.MethodPost, base, bytes.NewReader(body))
	if err != nil {
		result.err = err
		return result
	}
	post.Header.Set("Content-Type", "application/json")
	if work.run.AppID != "" {
		noteMemberApp(work.store, work.run, func(app *memberApp) { app.unsent = false })
	}
	var postStatus int
	result.reply, postStatus, result.err = doPeerBackup(work.client, post)
	if result.err != nil && postStatus != 0 && postStatus != http.StatusOK && status == http.StatusNotFound {
		releaseMemberApp(ctx, work) // The member refused it, so nothing runs.
		releaseMemberSpace(ctx, work)
	}
	if result.err != nil && permanentPeerStatus(postStatus) {
		result.err = notStarted(permanentPeerBackupError{result.err})
	}
	if result.err == nil {
		result.run, result.err = validatePeerBackupReply(ctx, work, result.reply)
	}
	return result
}

// settleLostPeerBackup is the outcome of an application backup its member was sent and has no record of
// any more: the point in the repository, or a failure. It is never sent again.
func settleLostPeerBackup(ctx context.Context, work pendingPeerBackup) (reply clusterBackupPeerResponse, err error) {
	run := work.run
	reply.Result = protocol.Result{OperationID: run.OperationID, Status: "failed", ObservedAt: time.Now().UTC(),
		Error: "The backup was not saved, and its host has no record of it."}
	reply.Run = &protocol.BackupRun{Stage: "failed"}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	err = func() error {
		backend, err := openBackupRepositoryStorage(work.store, work.localRepo)
		if err == nil {
			err = backupRepositoryAnswers(backend)
		}
		if err != nil {
			return err
		}
		manifest, digest, err := backend.StatPoint(ctx, run.PointPath)
		if errors.Is(err, os.ErrNotExist) {
			return backend.Abort(ctx, run.PointPath) // which also removes a part that was uploaded
		}
		if err != nil {
			return peerBackupVerificationError(ctx, backend, err, peerBackupUnverified)
		}
		point, published := backupPointFromManifest(manifest, work.localRepo.ID, run.PointPath, digest), appBackupPublished(run, manifest, reply.Result.ObservedAt)
		reply.Result.Status, reply.Result.Error, reply.Run, reply.Point = "succeeded", "", &published, &point
		return verifyPeerBackupPoint(ctx, work, reply)
	}()
	return reply, err
}

// notePeerBackupPublication records on the master's run that the member has copied the
// application's folders, by its own run, which ends the application's hold. It returns the run as
// the master now has it.
func notePeerBackupPublication(ctx context.Context, work pendingPeerBackup, reply clusterBackupPeerResponse) protocol.BackupRun {
	run := work.run
	if run.AppID == "" || run.Status != "pending" || run.Stage == "publication" ||
		reply.Run.Stage != "publication" && reply.Run.Status != "succeeded" {
		return run
	}
	run.Stage = "publication"
	takePeerAppBackupOutcome(&run, *reply.Run)
	if err := settleClusterBackupRun(ctx, work.store, run, nil); err != nil {
		log.Printf("the application of member backup %s stays stopped for now: %v", run.OperationID, err)
		return work.run
	}
	return run
}

// releaseMemberApp gives back what the master holds for a run its member has certainly not
// started: the application runs and others have the turn until the run is tried again.
func releaseMemberApp(ctx context.Context, work pendingPeerBackup) {
	if appBackupStops(work.run) {
		if err := releaseAppBackupHold(context.WithoutCancel(ctx), work.store, work.run.AppID, work.run.OperationID); err != nil {
			log.Printf("the application of member backup %s stays stopped until it is tried again: %v", work.run.OperationID, err)
			return
		}
		appsWake()
	}
	noteBackupTurn(work.store, memberAppTurn(work.run, backupTurnDone), 0, time.Now())
}

// releaseMemberSpace has the member give back the room it keeps for a run it is not sent now. One
// that does not answer keeps it until the reservation ends.
func releaseMemberSpace(ctx context.Context, work pendingPeerBackup) {
	if work.run.AppID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := sendPeerBackupSpace(ctx, work, peerBackupSpaceRequest{Command: work.command, Release: true}, &peerBackupSpaceReply{}); err != nil {
		log.Printf("member backup %s keeps its space reserved for now: %v", work.run.OperationID, err)
	}
}

type peerBackupSpaceRequest struct {
	Command protocol.Command `json:"command"`
	// Release gives back what an earlier request reserved for the command.
	Release bool `json:"release,omitempty"`
}

type peerBackupSpaceReply struct {
	Reserved bool `json:"reserved"`
}

// postPeerBackupSpace asks the member to keep room for the capture it is about to be sent.
func postPeerBackupSpace(ctx context.Context, work pendingPeerBackup, reply *peerBackupSpaceReply) error {
	return sendPeerBackupSpace(ctx, work, peerBackupSpaceRequest{Command: work.command}, reply)
}

func sendPeerBackupSpace(ctx context.Context, work pendingPeerBackup, ask peerBackupSpaceRequest, reply *peerBackupSpaceReply) error {
	body, err := json.Marshal(ask)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(work.member.PeerOrigin, "/")+clusterBackupPeerPath+"/space", bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := work.client.Do(request)
	if err != nil {
		return errors.New("the member did not answer the request for free space")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(response.Body, 4<<10)).Decode(reply) != nil {
		return errors.New("the member did not reserve free space for the backup")
	}
	return nil
}

// handlePeerBackupSpace answers it on the member. The caller authenticated the cluster master.
func handlePeerBackupSpace(s *Store, w http.ResponseWriter, r *http.Request) {
	var body peerBackupSpaceRequest
	if json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body) != nil || body.Command.Kind != protocol.BackupKindAppBackupNow ||
		body.Command.AppBackup == nil || body.Command.AppBackup.Valid() != nil || !protocol.ValidSnapshotOperationID(body.Command.OperationID) {
		http.Error(w, "invalid backup space request", http.StatusBadRequest)
		return
	}
	key, reserved := backupOperationKey{s.dir, body.Command.OperationID}, false
	if body.Release {
		dropBackupSpaceReservation(key)
	} else {
		ctx, release, err := vmhost.WithBondStorageConsumer(r.Context(), s.dir)
		if err != nil {
			http.Error(w, "storage is fenced for a host network change", http.StatusConflict)
			return
		}
		defer release()
		needs := backupSpaceNeeds(ctx, s, body.Command)
		if ctx.Err() != nil {
			return // The master stopped waiting: it would not know of the reservation.
		}
		now := time.Now()
		reserved = claimBackupSpace(key, backupSpaceClaim{needs: needs, since: now, until: now.Add(backupSpaceReservation)})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(peerBackupSpaceReply{Reserved: reserved})
}

// validatePeerBackupReply checks the member's reply and, for a finished application backup, its point.
// It returns the run as the master now has it: a member that no longer reads the application's folders
// is recorded before anything that can take long or fail.
func validatePeerBackupReply(ctx context.Context, work pendingPeerBackup, reply clusterBackupPeerResponse) (protocol.BackupRun, error) {
	if !peerBackupReplyMatches(work, reply) {
		return work.run, permanentPeerBackupError{errors.New("member backup peer returned a different operation")}
	}
	run := notePeerBackupPublication(ctx, work, reply)
	// A member journal that needs attention is authoritative while its run record settles.
	if reply.Run.Status != reply.Result.Status && reply.Result.Status != "needs_attention" {
		if reply.Result.Status == "pending" &&
			(reply.Run.Status == "succeeded" || reply.Run.Status == "failed" || reply.Run.Status == "needs_attention") {
			return run, errors.New("member backup result is settling")
		}
		return run, permanentPeerBackupError{errors.New("member backup peer returned inconsistent status")}
	}
	if work.command.Kind != protocol.BackupKindAppBackupNow || reply.Result.Status != "succeeded" {
		return run, nil
	}
	verifyCtx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	return run, verifyPeerBackupPoint(verifyCtx, work, reply)
}

func peerBackupReplyMatches(work pendingPeerBackup, reply clusterBackupPeerResponse) bool {
	run := reply.Run
	if run == nil || reply.Result.OperationID != work.run.OperationID ||
		reply.IntentSHA256 == "" || reply.IntentSHA256 != work.run.IntentSHA256 ||
		run.OperationID != work.run.OperationID || run.IntentSHA256 != work.run.IntentSHA256 ||
		run.ClusterID != work.run.ClusterID || run.HostID != work.member.HostID ||
		work.run.ManifestSHA256 != "" && run.ManifestSHA256 != work.run.ManifestSHA256 ||
		run.RepositoryID != work.run.RepositoryID || run.RecoveryPointID != work.run.RecoveryPointID ||
		run.VMID != work.run.VMID || run.NewVMID != work.run.NewVMID || run.AppID != work.run.AppID ||
		run.PointPath != work.run.PointPath {
		return false
	}
	if work.run.Kind == protocol.BackupKindScheduled || work.run.Kind == protocol.BackupKindPolicyRunNow {
		return run.Kind == protocol.BackupKindAppBackupNow || run.Kind == work.run.Kind
	}
	return run.Kind == work.run.Kind
}

const peerBackupUnverified = "member backup point failed master repository verification"

func verifyPeerBackupPoint(ctx context.Context, work pendingPeerBackup, reply clusterBackupPeerResponse) error {
	point := reply.Point
	if point == nil || point.ID != work.run.RecoveryPointID || point.RepositoryID != work.run.RepositoryID ||
		point.ClusterID != work.run.ClusterID || point.SourceKey() != backupRunSourceKey(work.run) || point.Path != work.run.PointPath {
		return permanentPeerBackupError{errors.New("member backup point does not match the reserved run")}
	}
	pointPath := point.Path
	backend, err := openBackupRepositoryStorage(work.store, work.localRepo)
	if err != nil {
		return peerBackupVerificationError(ctx, nil, err, peerBackupUnverified)
	}
	if err := backupRepositoryAnswers(backend); err != nil {
		return err
	}
	manifest, digest, err := backend.StatPoint(ctx, pointPath)
	if err != nil {
		return peerBackupVerificationError(ctx, backend, err, peerBackupUnverified)
	}
	// A member predating sizes reports none; the point's size then stays unknown.
	if manifest.RecoveryPointID != point.ID ||
		manifest.ClusterID != point.ClusterID || digest != point.ManifestSHA256 || manifest.SourceVMID != point.SourceVMID ||
		manifest.Kind != point.SourceKind || manifest.SourceAppID != point.SourceAppID ||
		manifest.Consistency != point.Consistency || point.SizeBytes != 0 && point.SizeBytes != manifest.SizeBytes() {
		return permanentPeerBackupError{errors.New(peerBackupUnverified)}
	}
	return nil
}

// peerBackupVerificationError treats a point the master cannot find or read back in a
// reachable repository as a content failure. Only an unreachable repository is retried.
func peerBackupVerificationError(ctx context.Context, backend backupRepositoryStorage, err error, message string) error {
	if errors.Is(err, ErrBackupConflict) || errors.Is(err, ErrBackupInvalid) ||
		backend != nil && ctx.Err() == nil && verifyBackupReads(ctx, backend) == nil {
		return permanentPeerBackupError{errors.New(message)}
	}
	return err
}

func doPeerBackup(client *http.Client, request *http.Request) (clusterBackupPeerResponse, int, error) {
	response, err := client.Do(request)
	if err != nil {
		return clusterBackupPeerResponse{}, 0, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		reason, _ := io.ReadAll(io.LimitReader(response.Body, 512))
		return clusterBackupPeerResponse{}, response.StatusCode, fmt.Errorf("member backup peer refused the request: %s", bytes.TrimSpace(reason))
	}
	var reply clusterBackupPeerResponse
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&reply); err != nil {
		return clusterBackupPeerResponse{}, response.StatusCode, errors.New("member backup peer returned an invalid result")
	}
	return reply, response.StatusCode, nil
}
