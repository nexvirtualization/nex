// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const backupInventoryPageBytes = 2 << 20

// authorizeBackupRead answers and returns false unless this host is in a cluster and, for a read a
// member can answer instead, the master is not still catching up. Every host answers the reads.
func authorizeBackupRead(w http.ResponseWriter, r *http.Request, s *Store) (url.Values, bool) {
	if s == nil {
		http.Error(w, "backup history unavailable", http.StatusServiceUnavailable)
		return nil, false
	}
	// 409 is reserved for a changed generation between pages.
	if _, err := Membership(s); err != nil {
		http.Error(w, "this host is not in a cluster", http.StatusServiceUnavailable)
		return nil, false
	}
	q := r.URL.Query()
	if q.Get(protocol.BackupMemberFallbackQuery) == "1" && clusterMasterCatchingUp(s) {
		http.Error(w, "the cluster master is catching up with its members; try again shortly", http.StatusServiceUnavailable)
		return nil, false
	}
	return q, true
}

// authorizePage is authorizeBackupRead for the cursor pages, which also need well formed filters
// and cursor.
func authorizePage(w http.ResponseWriter, r *http.Request, s *Store) (q url.Values, cursor int, ok bool) {
	if q, ok = authorizeBackupRead(w, r, s); !ok {
		return nil, 0, false
	}
	limit, err := strconv.Atoi(q.Get("limit"))
	if len(q.Get("search")) > 200 || len(q.Get("vm_id")) > 128 || len(q.Get("app_id")) > 128 || len(q.Get("repository_id")) > 128 ||
		len(q.Get("recovery_point_id")) > 128 || len(q.Get("generation")) > 64 ||
		!slices.Contains([]string{"", protocol.BackupRestoreTestPassed, protocol.BackupRestoreTestFailed, "untested"}, q.Get("restore_test")) ||
		q.Has("limit") && (err != nil || limit < 1 || limit > backupPageItems) {
		http.Error(w, "invalid backup page filter", http.StatusBadRequest)
		return nil, 0, false
	}
	if q.Has("cursor") {
		var err error
		cursor, err = strconv.Atoi(q.Get("cursor"))
		if err != nil || cursor < 0 || q.Get("generation") == "" {
			http.Error(w, "invalid backup page cursor", http.StatusBadRequest)
			return nil, 0, false
		}
	}
	return q, cursor, true
}

// ownedDistinct reports whether every record belongs to the cluster and none repeats.
func ownedDistinct[T any](records []T, clusterID string, key func(T) (cluster, id string)) bool {
	seen := make(map[string]bool, len(records))
	for _, record := range records {
		cluster, id := key(record)
		if cluster != clusterID || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

func serveBackupRunPage(w http.ResponseWriter, r *http.Request, s *Store) {
	q, cursor, ok := authorizePage(w, r, s)
	if !ok {
		return
	}
	// Each page reads the retained records; add an on-disk index if
	// measured page latency exceeds the reverse channel's ten-second deadline.
	runs, _, err := clusterBackupHistory(s)
	if err != nil {
		http.Error(w, "backup history unavailable", http.StatusServiceUnavailable)
		return
	}
	if !ownedDistinct(runs, s.State.ClusterID, func(run protocol.BackupRun) (string, string) { return run.ClusterID, run.OperationID }) {
		http.Error(w, "backup runs are invalid", http.StatusServiceUnavailable)
		return
	}
	// A page generation covers which records exist and their order, not their
	// status, so settlements and protection changes never restart a walk. Run
	// order is fixed by the immutable creation time; forgetting a repository removes
	// its runs, which changes the ID list and so the generation.
	ids := make([]string, len(runs))
	for i, run := range runs {
		ids[i] = run.OperationID
		runs[i].PendingPolicies = nil
		runs[i].ForeignSource = false
	}
	generation := pageGeneration(struct {
		Host string
		Runs []string
	}{s.State.HostID, ids})
	keep := func(run protocol.BackupRun) bool {
		point, vm, app := q.Get("recovery_point_id"), q.Get("vm_id"), q.Get("app_id")
		return (point == "" || run.RecoveryPointID == point) && (vm == "" || run.VMID == vm || run.NewVMID == vm) && (app == "" || run.AppID == app)
	}
	// Live progress rides on every page, so its bytes come out of the page budget.
	progress := backupRunPageProgress(runs)
	reserved := 0
	if len(progress) > 0 {
		b, _ := json.Marshal(progress)
		reserved = len(b)
	}
	servePage(w, q, cursor, generation, runs, keep, reserved, "backup run exceeds page limit", func(items []protocol.BackupRun, total int, next string) any {
		page := protocol.BackupRunPage{Generation: generation, Items: items, Total: total, NextCursor: next, Progress: progress, AnsweredBy: s.State.HostID}
		for _, run := range runs {
			status := run.SummaryStatus()
			if status == "failed" || status == "missed" || status == "needs_attention" {
				page.AttentionCount++
			}
			if run.Kind == protocol.BackupKindBackupNow || run.Kind == protocol.BackupKindScheduled || run.Kind == protocol.BackupKindPolicyRunNow {
				if page.LastBackupRun == nil || run.UpdatedAt.After(page.LastBackupRun.UpdatedAt) {
					page.LastBackupRun = &protocol.BackupRunSummary{Status: status, UpdatedAt: run.UpdatedAt}
				}
			}
		}
		return page
	})
}

// listedBackupPoints is every point of the readable repositories' listings, newest first, with
// the listings and the repositories' lower-case names. The listings hold every cluster's points in
// the shared repositories.
func listedBackupPoints(r *http.Request, s *Store) ([]protocol.BackupRecoveryPoint, []protocol.BackupListingStatus, map[string]string, error) {
	repos, err := readableBackupRepositories(s)
	if err != nil {
		return nil, nil, nil, err
	}
	if listed := listStaleRepositories(s, repos); listed != nil {
		// A walk that takes longer goes on: the page answers from the cache, which shows when
		// each repository was listed, and a repository not listed yet appears on a later read.
		select {
		case <-listed:
		case <-time.After(memberListingWait):
		case <-r.Context().Done():
		}
	}
	repoNames := map[string]string{}
	var points []protocol.BackupRecoveryPoint
	listings := []protocol.BackupListingStatus{}
	for _, repo := range repos {
		repoNames[repo.ID] = strings.ToLower(repo.Name)
		if listing, ok := s.backupListing(repo.ID); ok {
			points = append(points, listing.Points...)
			listings = append(listings, protocol.BackupListingStatus{RepositoryID: repo.ID, ListedAt: listing.ListedAt, Incomplete: listing.Incomplete})
		}
	}
	slices.SortFunc(points, func(x, y protocol.BackupRecoveryPoint) int {
		return cmp.Or(y.CapturedAt.Compare(x.CapturedAt), strings.Compare(x.ID, y.ID), strings.Compare(x.RepositoryID, y.RepositoryID))
	})
	return points, listings, repoNames, nil
}

// ownBackupHistory is the cluster's run history, refused when a record is not the cluster's or
// repeats.
func ownBackupHistory(s *Store) ([]protocol.BackupRun, error) {
	runs, _, err := clusterBackupHistory(s)
	if err == nil && !ownedDistinct(runs, s.State.ClusterID, func(run protocol.BackupRun) (string, string) { return run.ClusterID, run.OperationID }) {
		err = errors.New("backup runs are invalid")
	}
	return runs, err
}

func serveBackupCatalogPage(w http.ResponseWriter, r *http.Request, s *Store) {
	q, cursor, ok := authorizePage(w, r, s)
	if !ok {
		return
	}
	points, listings, repoNames, err := listedBackupPoints(r, s)
	if err != nil {
		http.Error(w, "backup history unavailable", http.StatusServiceUnavailable)
		return
	}
	// Each point carries its latest restore, so a client never works out "tested" itself. The
	// result is only a label: unreadable run history leaves it out rather than hiding the points,
	// unless the request filters by it.
	if runs, err := ownBackupHistory(s); err == nil {
		protocol.ApplyBackupRestoreTests(points, runs)
	} else if q.Get("restore_test") != "" {
		http.Error(w, "backup history unavailable", http.StatusServiceUnavailable)
		return
	}
	// Under the restore_test filter a point's restore test is in it too: a restore finishing
	// between pages changes what the filter keeps.
	ids := make([]string, len(points))
	for i, point := range points {
		ids[i] = point.RepositoryID + "/" + point.ID
		if point.RestoreTest != nil && q.Get("restore_test") != "" {
			ids[i] += "/" + point.RestoreTest.Status
		}
	}
	generation := pageGeneration(struct {
		Host     string
		Listings []protocol.BackupListingStatus
		Points   []string
		Names    map[string]string
	}{s.State.HostID, listings, ids, repoNames})
	search := strings.ToLower(strings.TrimSpace(q.Get("search")))
	keep := func(point protocol.BackupRecoveryPoint) bool {
		if vm := q.Get("vm_id"); vm != "" && point.SourceVMID != vm {
			return false
		}
		if app := q.Get("app_id"); app != "" && point.SourceAppID != app {
			return false
		}
		if repo := q.Get("repository_id"); repo != "" && point.RepositoryID != repo {
			return false
		}
		switch test := point.RestoreTest; q.Get("restore_test") {
		case protocol.BackupRestoreTestPassed, protocol.BackupRestoreTestFailed:
			if test == nil || test.Status != q.Get("restore_test") {
				return false
			}
		case "untested":
			if test != nil && test.Status != protocol.BackupRestoreTestPending {
				return false
			}
		}
		return search == "" || strings.Contains(strings.ToLower(point.SourceVMName), search) || strings.Contains(strings.ToLower(point.SourceVMID), search) ||
			strings.Contains(strings.ToLower(point.SourceAppName), search) || strings.Contains(strings.ToLower(point.SourceAppID), search) ||
			strings.Contains(strings.ToLower(point.ID), search) || strings.Contains(strings.ToLower(point.RepositoryID), search) ||
			strings.Contains(repoNames[point.RepositoryID], search)
	}
	servePage(w, q, cursor, generation, points, keep, 0, "backup point exceeds page limit", func(items []protocol.BackupRecoveryPoint, total int, next string) any {
		page := protocol.BackupCatalogPage{Generation: generation, Listings: listings, Items: items, Total: total, NextCursor: next, OwnBackupTimes: []time.Time{}, AnsweredBy: s.State.HostID}
		// The summary covers only this cluster's points, whatever the filters. The times are the
		// own points of the last 15 days in 15-minute steps, which is exact for any local day and
		// bounded, so a viewer buckets them by its own calendar day.
		cutoff := time.Now().UTC().AddDate(0, 0, -15)
		recent := map[time.Time]bool{}
		for _, point := range points {
			if !point.Own || point.Missing {
				continue
			}
			page.OwnTotal++
			if page.OwnLatestCapturedAt == nil || point.CapturedAt.After(*page.OwnLatestCapturedAt) {
				at := point.CapturedAt.UTC()
				page.OwnLatestCapturedAt = &at
			}
			if point.CapturedAt.After(cutoff) {
				recent[point.CapturedAt.UTC().Truncate(15*time.Minute)] = true
			}
		}
		for at := range recent {
			page.OwnBackupTimes = append(page.OwnBackupTimes, at)
		}
		sort.Slice(page.OwnBackupTimes, func(i, j int) bool { return page.OwnBackupTimes[i].Before(page.OwnBackupTimes[j]) })
		return page
	})
}

func pageGeneration(v any) string {
	b, _ := json.Marshal(v)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// backupPageItems is the most items a cursor page holds; a request's limit may lower it.
const backupPageItems = 64

// pageEnd ends a page of at most limit items that fits the page limit with reserved bytes to spare.
func pageEnd[T any](items []T, start, limit, reserved int) int {
	bytes := 0
	end := start
	for end < len(items) && end-start < limit {
		b, _ := json.Marshal(items[end])
		if bytes+len(b)+1024+reserved > backupInventoryPageBytes {
			break
		}
		bytes += len(b) + 1
		end++
	}
	return end
}

// servePage answers one cursor page of the items that pass keep, leaving reserved bytes for the
// rest of the page. respond builds the endpoint's page around that slice.
func servePage[T any](w http.ResponseWriter, q url.Values, cursor int, generation string, all []T, keep func(T) bool, reserved int, oversize string,
	respond func(items []T, total int, next string) any) {
	if g := q.Get("generation"); g != "" && g != generation {
		http.Error(w, "backup history changed; restart from first page", http.StatusConflict)
		return
	}
	filtered := make([]T, 0, len(all))
	for _, item := range all {
		if keep(item) {
			filtered = append(filtered, item)
		}
	}
	if cursor > len(filtered) {
		http.Error(w, "invalid backup page cursor", http.StatusBadRequest)
		return
	}
	limit := backupPageItems
	if n, err := strconv.Atoi(q.Get("limit")); err == nil {
		limit = n
	}
	end := pageEnd(filtered, cursor, limit, reserved)
	if end == cursor && cursor < len(filtered) {
		http.Error(w, oversize, http.StatusRequestEntityTooLarge)
		return
	}
	next := ""
	if end < len(filtered) {
		next = strconv.Itoa(end)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(respond(filtered[cursor:end], len(filtered), next))
}

// serveBackupSummary answers the Backups page's workload summary, or its activity when activity
// is true, from the records this host keeps: the master's own, or a member's replica.
func serveBackupSummary(w http.ResponseWriter, r *http.Request, s *Store, activity bool) {
	q, ok := authorizeBackupRead(w, r, s)
	if !ok {
		return
	}
	query, err := protocol.ParseBackupWorkloadQuery(q, activity)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	src, err := backupWorkloadSource(r, s)
	if err != nil {
		http.Error(w, "backup history unavailable", http.StatusServiceUnavailable)
		return
	}
	var out any
	if activity {
		answer := protocol.BackupActivityFor(src, query, time.Now())
		answer.AnsweredBy = s.State.HostID
		out = answer
	} else {
		page := protocol.BackupWorkloads(src, query)
		page.AnsweredBy, page.ObservedAt = s.State.HostID, time.Now().UTC()
		out = page
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func backupWorkloadSource(r *http.Request, s *Store) (protocol.BackupWorkloadSource, error) {
	var src protocol.BackupWorkloadSource
	records, _, available, err := localClusterVMRecords(s)
	if err == nil && !available {
		err = errors.New("cluster VM records are unavailable")
	}
	if err != nil {
		return src, err
	}
	for id, record := range records {
		if record.PendingMigration != nil && record.PendingMigration.Stage == clusterVMMigrateImport {
			continue
		}
		os := map[string]string{"linux": "linux", "windows": "mswindows"}[record.Spec.GuestOS]
		if record.DetectedOS != nil && record.DetectedOS.OSID != "" {
			os = record.DetectedOS.OSID
		}
		src.Workloads = append(src.Workloads, protocol.BackupWorkload{
			BackupWorkloadRef: protocol.BackupWorkloadRef{Kind: protocol.BackupWorkloadVM, ID: id, Name: record.Spec.Name, OSID: os}, State: record.State,
		})
	}
	apps, err := appBackupApps(s)
	if err != nil {
		return src, err
	}
	for _, app := range apps.Applications {
		src.Workloads = append(src.Workloads, protocol.BackupWorkload{
			BackupWorkloadRef: protocol.BackupWorkloadRef{Kind: protocol.BackupWorkloadApp, ID: app.ID, Name: app.Settings.Name}, State: app.Desired,
		})
	}
	// A member reads the job definitions from its replica, as its scheduler does.
	jobs, err := loadHostBackupJobs(s)
	if err != nil {
		return src, err
	}
	src.Policies = listedBackupPolicies(jobs.policies)
	if src.Runs, err = ownBackupHistory(s); err != nil {
		return src, err
	}
	src.Points, _, _, err = listedBackupPoints(r, s)
	return src, err
}
