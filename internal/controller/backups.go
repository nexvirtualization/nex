// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

type createBackupRepositoryRequest struct {
	RequestID           string                       `json:"request_id"`
	ID                  string                       `json:"id,omitempty"`
	Name                string                       `json:"name"`
	Kind                string                       `json:"kind"`
	Source              protocol.NFSStorageSource    `json:"source"`
	SMBSource           *protocol.SMBStorageSource   `json:"smb_source,omitempty"`
	S3Source            *protocol.BackupS3Source     `json:"s3_source,omitempty"`
	SFTPSource          *protocol.BackupSFTPSource   `json:"sftp_source,omitempty"`
	GDriveSource        *protocol.BackupGDriveSource `json:"gdrive_source,omitempty"`
	CredentialRef       string                       `json:"credential_ref,omitempty"`
	CredentialRequestID string                       `json:"credential_request_id,omitempty"`
	// ReplaceConfirmation is the existing repository's ID, typed to replace its credential, SFTP host key or S3 certificate pin.
	ReplaceConfirmation string `json:"replace_confirmation,omitempty"`
}

type testBackupRepositoryRequest struct {
	RequestID string `json:"request_id"`
}

type forgetBackupRepositoryRequest struct {
	RequestID       string `json:"request_id"`
	Confirmation    string `json:"confirmation"`
	RecoveryPoints  int    `json:"recovery_points"`
	ProtectedPoints int    `json:"protected_points"`
}

// forgetBackupRepositoryIntent includes the path repository so request_id replay cannot
// retarget an accepted forget to another repository with the same body.
type forgetBackupRepositoryIntent struct {
	RequestID       string `json:"request_id"`
	RepositoryID    string `json:"repository_id"`
	Confirmation    string `json:"confirmation"`
	RecoveryPoints  int    `json:"recovery_points"`
	ProtectedPoints int    `json:"protected_points"`
}

type orphanCleanupAPIRequest struct {
	RequestID        string   `json:"request_id"`
	VMIDs            []string `json:"vm_ids"`
	RecoveryPointIDs []string `json:"recovery_point_ids"`
	IncludeProtected bool     `json:"include_protected"`
	Confirmation     string   `json:"confirmation"`
	RecoveryPoints   int      `json:"recovery_points"`
	ProtectedPoints  int      `json:"protected_points"`
}

// orphanCleanupIntent includes the path repository so request_id replay cannot retarget
// an accepted cleanup to another repository with the same body.
type orphanCleanupIntent struct {
	RequestID        string   `json:"request_id"`
	RepositoryID     string   `json:"repository_id"`
	VMIDs            []string `json:"vm_ids"`
	RecoveryPointIDs []string `json:"recovery_point_ids,omitempty"`
	IncludeProtected bool     `json:"include_protected"`
	Confirmation     string   `json:"confirmation"`
	RecoveryPoints   int      `json:"recovery_points"`
	ProtectedPoints  int      `json:"protected_points"`
}

type backupNowAPIRequest struct {
	RequestID    string `json:"request_id"`
	RepositoryID string `json:"repository_id"`
	Consistency  string `json:"consistency,omitempty"`
}

type restoreAsNewAPIRequest struct {
	RequestID       string                     `json:"request_id"`
	HostID          string                     `json:"host_id"`
	RepositoryID    string                     `json:"repository_id"`
	RecoveryPointID string                     `json:"recovery_point_id"`
	NewVMID         string                     `json:"new_vm_id"`
	NewVMName       string                     `json:"new_vm_name,omitempty"`
	NetworkMap      protocol.RestoreNetworkMap `json:"network_map,omitempty"`
	StorageID       string                     `json:"storage_id"`
}

func (c *Controller) listBackupRepositories(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.listClusterBackupInventory(w, r.PathValue("id"), "backup_repositories", func(m *protocol.ManagedState, masterFresh bool) (bool, any) {
		if !m.BackupRepositoriesReported {
			return false, nil
		}
		out := append([]protocol.BackupRepository{}, m.BackupRepositories...)
		for i := range out {
			// Core ages health on its own clock; the Controller only masks a stale master.
			health := &out[i].Health
			if !masterFresh || health.Status == "" {
				health.Status, health.Error, health.Code = "unknown", "", ""
			}
		}
		return true, out
	})
}

func (c *Controller) listBackupCatalog(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.relayBackupInventoryPage(w, r, true)
}

func (c *Controller) listBackupRuns(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.relayBackupInventoryPage(w, r, false)
}

var backupPageGenerationValid = regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString

func (c *Controller) cancelBackupRun(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body *struct{}
	if !decode(w, r, &body) {
		return
	}
	host, id := r.PathValue("id"), r.PathValue("operation_id")
	if body == nil || !protocol.ValidSnapshotOperationID(id) {
		fail(w, 400, "a valid backup operation ID and an empty JSON object are required")
		return
	}

	// Scheduled runs need no Controller operation. Bind the request to the executing
	// host's current cluster and let that Core check the exact operation and stage.
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	var cluster string
	var revoked bool
	err = tx.QueryRow("SELECT cluster_id,revoked FROM active_cluster_hosts WHERE id=?", host).Scan(&cluster, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, 404, "host not found")
		return
	}
	if err != nil {
		fail(w, 500, "host lookup failed")
		return
	}
	if !c.requireAccessTx(w, tx, user, cluster, "backup.cancel") {
		return
	}
	if !c.hostFresh(host, revoked) {
		fail(w, 503, "backup host is offline or not reporting")
		return
	}
	if c.auditWithDetail(tx, user, requestCredential(r), "backup.cancel.request", host, id) != nil || tx.Commit() != nil {
		fail(w, 500, "could not record the request to stop the backup")
		return
	}
	result, ok := c.relayClusterRequest(w, r, protocol.ClusterRequest{
		RequestID: random(), ClusterID: cluster, HostID: host, Action: protocol.BackupCancelAction, BackupOperationID: id,
	})
	if !ok {
		return
	}
	switch {
	case result.Status == "succeeded":
		write(w, 202, map[string]string{"operation_id": id})
	case result.Error == protocol.BackupCancelUnknown:
		fail(w, 404, result.Error)
	default:
		fail(w, 409, result.Error)
	}
}

// freshBackupMaster returns the cluster's master host once it is freshly connected, or answers the
// failure. Only the master answers reads that feed a delete.
func (c *Controller) freshBackupMaster(w http.ResponseWriter, cluster string) (string, bool) {
	var master string
	var revoked bool
	if !nameValid(cluster) {
		fail(w, 404, "cluster not found")
		return "", false
	}
	if err := c.readDB.QueryRow("SELECT p.master_host_id,coalesce(h.revoked,1) FROM clusters p LEFT JOIN hosts h ON h.id=p.master_host_id WHERE p.id=?", cluster).Scan(&master, &revoked); err != nil || master == "" {
		failClusterMaster(w, err)
		return "", false
	}
	if !c.hostFresh(master, revoked) {
		fail(w, 503, "cluster master is offline or not reporting")
		return "", false
	}
	return master, true
}

// backupReadHost picks the host that answers the cluster's backup pages: the master while it
// reports, otherwise the first reporting member by host ID. With the master it also names that
// member as the fallback for a master still starting up. Every host reads the repositories.
func (c *Controller) backupReadHost(w http.ResponseWriter, cluster string) (host, fallback string, ok bool) {
	if !nameValid(cluster) {
		fail(w, 404, "cluster not found")
		return "", "", false
	}
	type candidate struct {
		id      string
		revoked bool
	}
	var master string
	var hosts []candidate
	rows, err := c.readDB.Query(`SELECT p.master_host_id,coalesce(h.id,''),coalesce(h.revoked,1) FROM clusters p
		LEFT JOIN active_cluster_hosts h ON h.cluster_id=p.id WHERE p.id=? ORDER BY h.id<>p.master_host_id,h.id`, cluster)
	if err == nil {
		for rows.Next() {
			var h candidate
			if err = rows.Scan(&master, &h.id, &h.revoked); err != nil {
				break
			}
			hosts = append(hosts, h)
		}
		if err == nil {
			err = rows.Err()
		}
		rows.Close()
	}
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return "", "", false
	}
	if len(hosts) == 0 {
		fail(w, 404, "cluster not found")
		return "", "", false
	}
	var fresh []string
	for _, h := range hosts {
		if c.hostFresh(h.id, h.revoked) {
			fresh = append(fresh, h.id)
		}
	}
	switch {
	case len(fresh) == 0:
		fail(w, 503, "no host of this cluster is reporting")
		return "", "", false
	case fresh[0] == master && len(fresh) > 1:
		return master, fresh[1], true
	}
	return fresh[0], "", true
}

// backupMasterWait is how long a backup read waits for the master to open its channel when a
// member can answer instead: a master that just stopped still counts as reporting until it goes
// stale. A variable so tests can shorten it.
var backupMasterWait = 3 * time.Second

// askBackupRead asks host for a backup read and, when the master cannot be reached or answers
// 503, asks the fallback member once instead.
func (c *Controller) askBackupRead(w http.ResponseWriter, r *http.Request, host, fallback, path string, query url.Values, what string) (int, []byte, string, bool) {
	if fallback == "" {
		return c.askAgent(w, r, host, path, query, what)
	}
	wait, cancel := context.WithTimeout(r.Context(), backupMasterWait)
	defer cancel()
	marked := url.Values{protocol.BackupMemberFallbackQuery: {"1"}}
	for key, values := range query {
		marked[key] = values
	}
	status, body, refusal, ok := c.askAgent(unanswered{http.Header{}}, r.WithContext(wait), host, path, marked, what)
	if (!ok && r.Context().Err() == nil) || ok && status == 503 {
		return c.askAgent(w, r, fallback, path, query, what)
	}
	return status, body, refusal, ok
}

// unanswered drops the failure askAgent would write, so a fallback host can answer instead.
type unanswered struct{ header http.Header }

func (u unanswered) Header() http.Header         { return u.header }
func (u unanswered) Write(b []byte) (int, error) { return len(b), nil }
func (u unanswered) WriteHeader(int)             {}

// relayBackupInventoryPage reads Core-owned history over the enrolled host's
// outbound channel.
func (c *Controller) relayBackupInventoryPage(w http.ResponseWriter, r *http.Request, catalog bool) {
	cluster := r.PathValue("id")
	host, fallback, ok := c.backupReadHost(w, cluster)
	if !ok {
		return
	}
	query := r.URL.Query()
	allowed := []string{"cursor", "generation"}
	path := "/backup-runs"
	if catalog {
		path = "/backup-catalog"
		allowed = append(allowed, "vm_id", "app_id", "repository_id", "search", "restore_test")
	} else {
		allowed = append(allowed, "recovery_point_id", "vm_id", "app_id", "limit")
	}
	for key, values := range query {
		limit := 128
		if key == "search" {
			limit = 200
		}
		if !slices.Contains(allowed, key) || len(values) != 1 || len(values[0]) > limit {
			fail(w, 400, "invalid backup page filter")
			return
		}
	}
	if cursor := query.Get("cursor"); query.Has("cursor") {
		if n, err := strconv.Atoi(cursor); err != nil || n < 0 || !backupPageGenerationValid(query.Get("generation")) {
			fail(w, 400, "invalid backup page cursor")
			return
		}
	} else if query.Has("generation") {
		fail(w, 400, "invalid backup page cursor")
		return
	}
	status, body, _, ok := c.askBackupRead(w, r, host, fallback, path, url.Values(query), "backup history page")
	if !ok {
		return
	}
	if status == 409 && !query.Has("generation") {
		fail(w, 503, "backup history is unavailable right now; try again shortly")
		return
	}
	if msg, ok := map[int]string{
		409: "backup history changed; restart from first page",
		413: "a backup history record exceeds the page limit",
		400: "invalid backup page cursor or filter",
		503: "backup history is unavailable right now; try again shortly",
	}[status]; ok {
		fail(w, status, msg)
		return
	}
	if status != 200 || len(body) > backupRelayPageBytes || !validBackupRelayPage(body, cluster, catalog) {
		fail(w, 502, "the host returned an invalid backup history page")
		return
	}
	if !catalog {
		var err error
		if body, err = c.clearForeignCancelHosts(body, cluster); err != nil {
			fail(w, 500, "the Controller database is unavailable")
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	_, _ = w.Write(body)
}

// clearForeignCancelHosts clears any live cancellation target that is not an active member of
// cluster, leaving the rest of the sample intact and re-marshaling only when modified.
func (c *Controller) clearForeignCancelHosts(body []byte, cluster string) ([]byte, error) {
	var page protocol.BackupRunPage
	if err := json.Unmarshal(body, &page); err != nil {
		return nil, err
	}
	hasTarget := false
	for _, progress := range page.Progress {
		if progress.CancelHostID != "" {
			hasTarget = true
			break
		}
	}
	if !hasTarget {
		return body, nil
	}
	rows, err := c.readDB.Query("SELECT id FROM active_cluster_hosts WHERE cluster_id=?", cluster)
	if err != nil {
		return nil, err
	}
	members := map[string]bool{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		members[id] = true
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	modified := false
	for i := range page.Progress {
		if id := page.Progress[i].CancelHostID; id != "" && !members[id] {
			page.Progress[i].CancelHostID = ""
			modified = true
		}
	}
	if !modified {
		return body, nil
	}
	return json.Marshal(page)
}

const backupRelayPageBytes = 2 << 20

func (c *Controller) listBackupWorkloads(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.relayBackupSummary(w, r, user, false)
}

func (c *Controller) listBackupActivity(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.relayBackupSummary(w, r, user, true)
}

// relayBackupSummary relays the Backups page's workload summary, or its activity, which Core
// derives from the records it keeps; the Controller only checks the query and the answer's bounds.
func (c *Controller) relayBackupSummary(w http.ResponseWriter, r *http.Request, user string, activity bool) {
	cluster := r.PathValue("id")
	query := r.URL.Query()
	// Which workloads have a passed restore test is restore point data, as in the catalog.
	if query.Get("filter") == "never_tested" || query.Get("sort") == "tested" {
		access, err := c.accountAccess(user)
		if err != nil {
			fail(w, 500, "access lookup failed")
			return
		}
		if !access.FullAccess && !c.allowsInCluster(access, "backup.configure", cluster) {
			fail(w, 403, "filtering or sorting by restore tests needs permission to configure backups")
			return
		}
	}
	host, fallback, ok := c.backupReadHost(w, cluster)
	if !ok {
		return
	}
	if query.Has(protocol.BackupMemberFallbackQuery) {
		fail(w, 400, "invalid backup summary query")
		return
	}
	if _, err := protocol.ParseBackupWorkloadQuery(query, activity); err != nil {
		fail(w, 400, "invalid backup summary query")
		return
	}
	path := "/backup-workloads"
	if activity {
		path = "/backup-activity"
	}
	status, body, _, ok := c.askBackupRead(w, r, host, fallback, path, query, "backup summary")
	if !ok {
		return
	}
	if status == 503 || status == 409 {
		fail(w, 503, "backup history is unavailable right now; try again shortly")
		return
	}
	if status != 200 || len(body) > backupRelayPageBytes || !validBackupSummary(body, activity) {
		fail(w, 502, "the host returned an invalid backup summary")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	_, _ = w.Write(body)
}

// validBackupSummary checks only that the answer is the expected shape and bounded.
func validBackupSummary(body []byte, activity bool) bool {
	if activity {
		var out protocol.BackupActivity
		if json.Unmarshal(body, &out) != nil || len(out.Slots) > 200 || out.Workloads < 0 {
			return false
		}
		for _, slot := range out.Slots {
			if len(slot.Items) > protocol.BackupActivitySlotItems || slot.Total < len(slot.Items) || slot.Done < 0 || slot.Failed < 0 || slot.Scheduled < 0 || slot.FailedHidden < 0 {
				return false
			}
		}
		return true
	}
	var page protocol.BackupWorkloadPage
	if json.Unmarshal(body, &page) != nil {
		return false
	}
	counts := page.Counts
	return len(page.Items) <= 100 && page.Total >= len(page.Items) && page.Offset >= 0 &&
		min(counts.All, counts.Failed, counts.Unprotected, counts.NeverTested, counts.Paused, page.Cluster.Workloads, page.Cluster.Points) >= 0
}

// validBackupRelayPage checks the trust boundary only: Core owns cursor and count arithmetic.
// Catalogue points may belong to any cluster sharing the repository; runs are the cluster's own.
func validBackupRelayPage(body []byte, cluster string, catalog bool) bool {
	if catalog {
		var page protocol.BackupCatalogPage
		if json.Unmarshal(body, &page) != nil || !backupPageGenerationValid(page.Generation) {
			return false
		}
		seen := map[string]bool{}
		for _, point := range page.Items {
			if point.Valid() != nil || seen[point.RepositoryID+"/"+point.ID] {
				return false
			}
			seen[point.RepositoryID+"/"+point.ID] = true
		}
		return true
	}
	var page protocol.BackupRunPage
	if json.Unmarshal(body, &page) != nil || !backupPageGenerationValid(page.Generation) || page.AttentionCount < 0 ||
		len(page.Progress) > protocol.MaxBackupRunPageProgress {
		return false
	}
	seen := map[string]bool{}
	for _, run := range page.Items {
		if run.ClusterID != cluster || run.Valid() != nil || seen[run.OperationID] {
			return false
		}
		seen[run.OperationID] = true
	}
	live := map[string]bool{}
	for _, progress := range page.Progress {
		if progress.Valid() != nil || live[progress.OperationID] {
			return false
		}
		live[progress.OperationID] = true
	}
	return true
}

// failClusterMaster answers a failed cluster-master lookup: an unknown cluster is 404.
func failClusterMaster(w http.ResponseWriter, err error) {
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, 404, "cluster not found")
		return
	}
	fail(w, 503, "cluster master is unavailable")
}

func (c *Controller) listClusterBackupInventory(w http.ResponseWriter, cluster, label string, pick func(*protocol.ManagedState, bool) (bool, any)) {
	if !nameValid(cluster) {
		fail(w, 404, "cluster not found")
		return
	}
	var master string
	var raw sql.NullString
	if err := c.readDB.QueryRow("SELECT p.master_host_id,h.inventory FROM clusters p LEFT JOIN hosts h ON h.id=p.master_host_id WHERE p.id=?", cluster).Scan(&master, &raw); err != nil || master == "" {
		failClusterMaster(w, err)
		return
	}
	var inv protocol.Inventory
	if raw.Valid {
		parsed, err := c.invCache.getOrParse(master, raw.String)
		if err != nil {
			fail(w, 500, "inventory lookup failed")
			return
		}
		inv = parsed
	}
	if inv.Managed == nil {
		fail(w, 503, label+" is unavailable from the cluster master")
		return
	}
	c.mu.Lock()
	seen := c.seen[master]
	c.mu.Unlock()
	ok, out := pick(inv.Managed, !seen.IsZero() && time.Since(seen) <= c.cfg.StaleAfter)
	if !ok {
		fail(w, 503, label+" is unavailable from the cluster master")
		return
	}
	write(w, 200, out)
}

func (c *Controller) createBackupRepository(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster := r.PathValue("id")
	var body createBackupRepositoryRequest
	if !decode(w, r, &body) {
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	repoID := body.ID
	if repoID == "" && protocol.BackupKindHasCredential(body.Kind) {
		// The credential receipt is already bound to the caller's repository ID.
		fail(w, 400, "id is required for a destination with a credential")
		return
	}
	if repoID == "" {
		repoID = random()
	}
	repo := protocol.BackupRepository{
		ID: repoID, ClusterID: cluster, Name: body.Name, Kind: body.Kind, Source: body.Source,
		SMBSource: body.SMBSource, S3Source: body.S3Source, SFTPSource: body.SFTPSource, GDriveSource: body.GDriveSource,
		CredentialRef: body.CredentialRef,
	}
	if body.ReplaceConfirmation != "" && body.ReplaceConfirmation != repoID {
		fail(w, 400, "replace_confirmation must be the repository ID")
		return
	}
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if repo.Valid() != nil ||
		(repo.Kind == protocol.BackupRepoKindNFS && (body.CredentialRef != "" || body.CredentialRequestID != "")) ||
		(repo.Kind != protocol.BackupRepoKindNFS && (body.CredentialRef == "" || !protocol.ValidSnapshotOperationID(body.CredentialRequestID))) {
		fail(w, 400, "stable request_id and valid backup repository required")
		return
	}
	c.enqueueBackupRepository(w, cluster, user, requestCredential(r), body.RequestID, "backup-repository-register", &repo, body)
}

func (c *Controller) testBackupRepository(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster, repoID := r.PathValue("id"), r.PathValue("repo_id")
	var body testBackupRepositoryRequest
	if !decode(w, r, &body) {
		return
	}
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if !protocol.ValidSnapshotOperationID(repoID) ||
		body.RequestID == repoID {
		fail(w, 400, "stable request_id distinct from repository id required")
		return
	}
	repo := protocol.BackupRepository{ID: repoID, ClusterID: cluster}
	c.enqueueBackupRepository(w, cluster, user, requestCredential(r), body.RequestID, "backup-repository-test", &repo, body)
}

func (c *Controller) forgetBackupRepository(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster, repoID := r.PathValue("id"), r.PathValue("repo_id")
	var body forgetBackupRepositoryRequest
	if !decode(w, r, &body) {
		return
	}
	req := protocol.ForgetRepositoryRequest{
		RepositoryID: repoID, Confirmation: body.Confirmation,
		RecoveryPoints: body.RecoveryPoints, ProtectedPoints: body.ProtectedPoints,
	}
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if body.RequestID == repoID || req.Valid() != nil {
		fail(w, 400, "stable request_id distinct from repository id, the repository name and the backup counts required")
		return
	}
	intent := forgetBackupRepositoryIntent{
		RequestID: body.RequestID, RepositoryID: repoID, Confirmation: body.Confirmation,
		RecoveryPoints: body.RecoveryPoints, ProtectedPoints: body.ProtectedPoints,
	}
	c.enqueueBackupMasterSync(w, cluster, user, requestCredential(r), body.RequestID, "backup-repository-forget", protocol.Command{
		OperationID: body.RequestID, Kind: "backup-repository-forget", ForgetRepository: &req,
	}, intent, repoID)
}

func (c *Controller) orphanedBackups(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.relayBackupOrphans(w, r, url.Values{"repository_id": {r.PathValue("repo_id")}})
}

func (c *Controller) orphanCleanupResult(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.relayBackupOrphans(w, r, url.Values{"request_id": {r.PathValue("request_id")}})
}

// relayBackupOrphans reads the cluster master's orphan query, or the record of one cleanup.
func (c *Controller) relayBackupOrphans(w http.ResponseWriter, r *http.Request, query url.Values) {
	master, ok := c.freshBackupMaster(w, r.PathValue("id"))
	if !ok {
		return
	}
	for _, id := range query {
		if !protocol.ValidSnapshotOperationID(id[0]) {
			fail(w, 400, "invalid repository or request id")
			return
		}
	}
	status, body, refusal, ok := c.askAgent(w, r, master, "/backup-orphans", query, "orphaned backups query")
	if !ok {
		return
	}
	switch {
	case status == 404:
		fail(w, 404, "not found")
	case status == 409 && refusal != "":
		fail(w, 409, clip(refusal, 512))
	case status == 400:
		fail(w, 400, "invalid orphaned backups request")
	case status != 200:
		fail(w, 503, "cluster master cannot answer orphaned backups now")
	case len(body) > backupRelayPageBytes:
		fail(w, 502, "cluster master returned an invalid orphaned backups response")
	default:
		repoID := r.PathValue("repo_id")
		if query.Has("request_id") {
			var record protocol.BackupOrphanCleanup
			if json.Unmarshal(body, &record) != nil || record.Request.RepositoryID != repoID {
				fail(w, 404, "not found")
				return
			}
		} else if !validBackupOrphanList(body, repoID) {
			fail(w, 502, "cluster master returned an invalid orphaned backups response")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}
}

// validBackupOrphanList checks the trust boundary only: Core owns group contents.
func validBackupOrphanList(body []byte, repoID string) bool {
	var list protocol.BackupOrphanQuery
	return json.Unmarshal(body, &list) == nil && list.RepositoryID == repoID
}

// backupRepositoryFiles relays one page of the read-only repository explorer from the read host.
func (c *Controller) backupRepositoryFiles(w http.ResponseWriter, r *http.Request, user, csrf string) {
	host, fallback, ok := c.backupReadHost(w, r.PathValue("id"))
	if !ok {
		return
	}
	repoID, in := r.PathValue("repo_id"), r.URL.Query()
	for key, values := range in {
		if (key != "path" && key != "after" && key != "read") || len(values) != 1 {
			fail(w, 400, "invalid backup files query")
			return
		}
	}
	path, after, read := in.Get("path"), in.Get("after"), in.Has("read")
	if !protocol.ValidSnapshotOperationID(repoID) || !protocol.ValidBackupExplorerPath(path) ||
		(after != "" && !protocol.ValidBackupExplorerName(after)) || (read && in.Get("read") != "1") {
		fail(w, 400, "invalid backup files query")
		return
	}
	query := url.Values{"repository_id": {repoID}, "path": {path}}
	if after != "" {
		query.Set("after", after)
	}
	if read {
		query.Set("read", "1")
	}
	status, body, refusal, ok := c.askBackupRead(w, r, host, fallback, "/backup-files", query, "backup files query")
	if !ok {
		return
	}
	switch {
	case status == 400:
		fail(w, 400, "invalid backup files request")
	case status == 404:
		fail(w, 404, "not found")
	case (status == 409 || status == 503) && refusal != "":
		fail(w, status, clip(refusal, 512))
	case status == 409:
		fail(w, 409, "repository path conflicts with its stored type")
	case status != 200:
		fail(w, 503, "backup files are unavailable right now; try again shortly")
	case len(body) > backupRelayPageBytes || !validBackupFilesPage(body, repoID, path):
		fail(w, 502, "the host returned an invalid backup files response")
	default:
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}
}

// validBackupFilesPage checks the trust boundary only: Core owns the listing.
func validBackupFilesPage(body []byte, repoID, path string) bool {
	var page protocol.BackupFilesPage
	if json.Unmarshal(body, &page) != nil || page.RepositoryID != repoID || page.Path != path ||
		len(page.Entries) > protocol.BackupExplorerPageSize || (page.Next != "" && !protocol.ValidBackupExplorerName(page.Next)) {
		return false
	}
	for _, entry := range page.Entries {
		if !protocol.ValidBackupExplorerName(entry.Name) || entry.Size < 0 ||
			(entry.Type != protocol.BackupFileDir && entry.Type != protocol.BackupFileFile && entry.Type != protocol.BackupFileOther) {
			return false
		}
	}
	return true
}

func (c *Controller) cleanupOrphanedBackups(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster, repoID := r.PathValue("id"), r.PathValue("repo_id")
	var body orphanCleanupAPIRequest
	if !decode(w, r, &body) {
		return
	}
	req := protocol.OrphanCleanupRequest{
		RepositoryID: repoID, VMIDs: body.VMIDs, RecoveryPointIDs: body.RecoveryPointIDs, IncludeProtected: body.IncludeProtected,
		Confirmation: body.Confirmation, RecoveryPoints: body.RecoveryPoints, ProtectedPoints: body.ProtectedPoints,
	}
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if body.RequestID == repoID || req.Valid() != nil {
		fail(w, 400, "stable request_id distinct from repository id, either the VM ids or the backup ids, the confirmation text and the backup counts required")
		return
	}
	intent := orphanCleanupIntent{
		RequestID: body.RequestID, RepositoryID: repoID, VMIDs: body.VMIDs, RecoveryPointIDs: body.RecoveryPointIDs, IncludeProtected: body.IncludeProtected,
		Confirmation: body.Confirmation, RecoveryPoints: body.RecoveryPoints, ProtectedPoints: body.ProtectedPoints,
	}
	c.enqueueBackupMasterSync(w, cluster, user, requestCredential(r), body.RequestID, "backup-orphan-cleanup", protocol.Command{
		OperationID: body.RequestID, Kind: "backup-orphan-cleanup", OrphanCleanup: &req,
	}, intent, repoID)
}

func (c *Controller) enqueueBackupRepository(w http.ResponseWriter, cluster, user, credential, requestID, kind string, repo *protocol.BackupRepository, payload any) {
	if !nameValid(cluster) {
		fail(w, 404, "cluster not found")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	scope := []string{cluster}
	if kind == "backup-repository-test" {
		scope = append(scope, repo.ID)
	}
	if c.replayResource(w, tx, requestID, kind, payload, scope...) {
		return
	}
	// The register command carries the cluster's site, which names the top folder of new points.
	var master, site string
	if err = tx.QueryRow("SELECT p.master_host_id,s.name FROM clusters p JOIN sites s ON s.id=p.site_id WHERE p.id=?", cluster).Scan(&master, &site); err != nil || master == "" {
		failClusterMaster(w, err)
		return
	}
	if kind == "backup-repository-register" {
		repo.SiteName = site
	}
	if err = c.backupHost(tx, cluster, master); err != nil {
		fail(w, 409, err.Error())
		return
	}
	var held int
	if err = tx.QueryRow("SELECT count(*) FROM managed_resources WHERE id=? OR operation_id=?", requestID, requestID).Scan(&held); err != nil {
		fail(w, 500, "backup identity lookup failed")
		return
	}
	if held > 0 {
		fail(w, 409, "request_id already used for another operation")
		return
	}
	rowID := "backup:" + requestID
	name := repo.Name
	if name == "" {
		name = repo.ID
	}
	cmd := protocol.Command{OperationID: requestID, Kind: kind, BackupRepository: repo}
	if body, ok := payload.(createBackupRepositoryRequest); ok {
		cmd.ReplaceRepository = body.ReplaceConfirmation
	}
	op, err := c.saveResource(tx, user, credential, requestID, cluster, master, name, rowID, cmd, payload)
	if err != nil || tx.Commit() != nil {
		fail(w, 500, "the Controller could not save the backup repository request")
		return
	}
	write(w, 202, resourceResponse(cmd, op))
}

func (c *Controller) backupVMNow(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body backupNowAPIRequest
	if !decode(w, r, &body) {
		return
	}
	req := protocol.BackupNowRequest{RepositoryID: body.RepositoryID, Consistency: body.Consistency}
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if req.Valid() != nil {
		fail(w, 400, "stable request_id and repository_id required")
		return
	}
	c.enqueueVMBackup(w, r.PathValue("id"), user, requestCredential(r), body.RequestID, "backup-now", &req, body)
}

func (c *Controller) restoreBackupAsNew(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster := r.PathValue("id")
	var body restoreAsNewAPIRequest
	if !decode(w, r, &body) {
		return
	}
	req := protocol.RestoreAsNewRequest{
		HostID:       body.HostID,
		RepositoryID: body.RepositoryID, RecoveryPointID: body.RecoveryPointID,
		NetworkMap: body.NetworkMap, NewVMID: body.NewVMID, NewVMName: strings.TrimSpace(body.NewVMName), StorageID: body.StorageID,
	}
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if !nameValid(cluster) || !nameValid(body.HostID) ||
		req.Valid() != nil || body.RequestID == body.RecoveryPointID {
		fail(w, 400, "stable request_id, host_id and restore-as-new fields required")
		return
	}
	c.enqueueRestoreAsNew(w, cluster, body.HostID, user, requestCredential(r), body.RequestID, &req, body)
}

func (c *Controller) enqueueVMBackup(w http.ResponseWriter, vmID, user, credential, requestID, kind string, backup *protocol.BackupNowRequest, payload any) {
	host, cluster, _, _, err := c.vmPlacement(vmID)
	if err != nil {
		c.failMissingVM(w, vmID)
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if !c.requireAccessTx(w, tx, user, cluster, "backup.run") {
		return
	}
	if c.replayResource(w, tx, requestID, kind, payload, cluster, vmID) {
		return
	}
	// The VM's own host runs its backup, master or member, so it never waits for the master.
	if err = c.managedHost(tx, cluster, host); err != nil {
		fail(w, 409, err.Error())
		return
	}
	var pending int
	if err = tx.QueryRow("SELECT count(*) FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id WHERE r.cluster_id=? AND r.name=? AND o.status IN ('queued','dispatched') AND r.kind IN ('vm-update','vm-power','vm-media','vm-delete','vm-disk-detach','vm-disk-migrate','vm-disk-attach','snapshot-create','snapshot-revert','snapshot-delete','snapshot-metadata','snapshot-clone','backup-now','backup-restore-as-new','backup-restore-replace')", cluster, vmID).Scan(&pending); err != nil {
		fail(w, 500, "pending request lookup failed")
		return
	}
	if pending > 0 {
		fail(w, 409, "a change, power, media, delete, snapshot or backup request for this VM is still pending; wait for its task")
		return
	}
	var held int
	if err = tx.QueryRow("SELECT count(*) FROM managed_resources WHERE id=? OR operation_id=?", requestID, requestID).Scan(&held); err != nil {
		fail(w, 500, "backup identity lookup failed")
		return
	}
	if held > 0 {
		fail(w, 409, "request_id already used for another operation")
		return
	}
	vm, err := c.currentManagedVMSpec(tx, host, vmID)
	if err != nil {
		fail(w, 409, err.Error())
		return
	}
	if vm.HostID != host || vm.ClusterID != cluster || vm.ID != vmID {
		fail(w, 409, "the VM is not on the selected host")
		return
	}
	if kind == "backup-now" && len(vm.Disks) == 0 {
		fail(w, 409, "cannot back up a VM with no disks")
		return
	}
	rowID := "backup:" + requestID
	cmd := protocol.Command{OperationID: requestID, Kind: kind, VM: &vm, Backup: backup}
	op, err := c.saveResource(tx, user, credential, requestID, cluster, host, vmID, rowID, cmd, payload)
	if err != nil || tx.Commit() != nil {
		fail(w, 500, "the Controller could not save the backup request")
		return
	}
	write(w, 202, resourceResponse(cmd, op))
}

func restorePolicyGrants(access accountAccess, site, cluster string) protocol.RestorePolicyGrants {
	return protocol.RestorePolicyGrants{
		Backup:   access.allows("backup.configure", site, cluster),
		Snapshot: access.allows("snapshot.policy", site, cluster),
		HA:       access.allows("cluster.configure", site, cluster),
	}
}

func restorePolicyGrantsTx(tx *sql.Tx, user, cluster string) (protocol.RestorePolicyGrants, error) {
	access, err := readAccountAccess(tx, user)
	if err != nil || access.Disabled {
		return protocol.RestorePolicyGrants{}, err
	}
	var site string
	if err = tx.QueryRow("SELECT site_id FROM clusters WHERE id=?", cluster).Scan(&site); err != nil {
		return protocol.RestorePolicyGrants{}, err
	}
	return restorePolicyGrants(access, site, cluster), nil
}

// VM IDs are global in the Controller. Report only a known collision for the
// supplied ID. Core checks the actual point and chooses the restored VM's ID.
func restoreHeldVMID(tx *sql.Tx, cluster, id string) (string, error) {
	if id == "" {
		return "", nil
	}
	var held bool
	err := tx.QueryRow(`SELECT EXISTS (
		SELECT 1 FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id
		WHERE r.id=? AND r.cluster_id!=? AND r.kind='vm-create' AND o.status!='failed'
	) OR EXISTS (
		SELECT 1 FROM appliances WHERE id=? AND cluster_id!=?
	)`, id, cluster, id, cluster).Scan(&held)
	if err != nil || !held {
		return "", err
	}
	return id, nil
}

func (c *Controller) enqueueRestoreAsNew(w http.ResponseWriter, cluster, host, user, credential, requestID string, restore *protocol.RestoreAsNewRequest, payload any) {
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, requestID, "backup-restore-as-new", payload, cluster) {
		return
	}
	// The target host runs the restore, master or member, so it never waits for the master.
	if err = c.managedHost(tx, cluster, host); err != nil {
		fail(w, 409, err.Error())
		return
	}
	// The target host agrees the new VM's ID, name and MAC addresses with the other hosts itself.
	var held int
	if err = tx.QueryRow("SELECT count(*) FROM managed_resources WHERE id=? OR operation_id=?", requestID, requestID).Scan(&held); err != nil {
		fail(w, 500, "backup identity lookup failed")
		return
	}
	if held > 0 {
		fail(w, 409, "request_id already used for another operation")
		return
	}
	// Shared storage access is master-reported; the target host checks it itself when it places
	// the VM, so a restore does not wait for the master.
	if _, err = registeredStorageForHost(tx, restore.StorageID, cluster, host); err != nil {
		fail(w, 409, err.Error())
		return
	}
	rowID := "backup:" + requestID
	restore.HeldVMID, err = restoreHeldVMID(tx, cluster, restore.NewVMID)
	if err != nil {
		fail(w, 500, "the Controller could not check the VM ID")
		return
	}
	restore.ControllerIDChecked = true
	restore.PolicyGrants, err = restorePolicyGrantsTx(tx, user, cluster)
	if err != nil {
		fail(w, 500, "the Controller could not check policy permissions")
		return
	}
	cmd := protocol.Command{OperationID: requestID, Kind: "backup-restore-as-new", Restore: restore}
	op, err := c.saveResource(tx, user, credential, requestID, cluster, host, requestID, rowID, cmd, payload)
	if err != nil || tx.Commit() != nil {
		fail(w, 500, "the Controller could not save the restore request")
		return
	}
	write(w, 202, resourceResponse(cmd, op))
}
