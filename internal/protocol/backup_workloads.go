// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"cmp"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The Backups page summaries: one row per VM and application, and the cluster's backup activity on
// one time axis. Core derives both on the answering host from the records it already keeps, so
// every client shows the same rules for failed, not protected, paused and tested.

const (
	BackupWorkloadVM  = "vm"
	BackupWorkloadApp = "app"
)

// Restore test results of a recovery point: the latest restore of that point from the same
// repository succeeded without error, failed, or has not finished.
const (
	BackupRestoreTestPassed  = "passed"
	BackupRestoreTestFailed  = "failed"
	BackupRestoreTestPending = "pending"
)

// BackupRestoreTest is the latest restore of one recovery point. A finished backup does not prove
// a restore will work; only a passed restore test does.
type BackupRestoreTest struct {
	Status string    `json:"status"`
	At     time.Time `json:"at"`
	Error  string    `json:"error,omitempty"`
}

// BackupWorkloadRef names a VM or an application.
type BackupWorkloadRef struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	Name string `json:"name"`
	// OSID is a VM's detected OS id, else its OS family ("linux", "mswindows").
	OSID string `json:"os_id,omitempty"`
}

type BackupWorkloadPolicy struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Paused is true when the policy is paused or disabled.
	Paused bool `json:"paused"`
}

type BackupWorkloadRun struct {
	Status string    `json:"status"`
	At     time.Time `json:"at"`
	Error  string    `json:"error,omitempty"`
}

// BackupWorkload is one row of the Backups page.
type BackupWorkload struct {
	BackupWorkloadRef
	State        string                `json:"state,omitempty"`
	Policy       *BackupWorkloadPolicy `json:"policy"`
	RepositoryID string                `json:"repository_id,omitempty"`
	LastPointAt  *time.Time            `json:"last_point_at,omitempty"`
	LastRun      *BackupWorkloadRun    `json:"last_run"`
	NextBackupAt *time.Time            `json:"next_backup_at,omitempty"`
	Points       int                   `json:"points"`
	// Tested counts the points whose latest restore passed. RestoreTestedAt is when a restore of
	// any of the workload's backups last passed: once set, the workload counts as tested even
	// after that point is pruned.
	Tested          int        `json:"tested"`
	RestoreTestedAt *time.Time `json:"restore_tested_at,omitempty"`
	SizeBytes       int64      `json:"size_bytes"`
}

type BackupClusterTotals struct {
	Workloads int `json:"workloads"`
	Points    int `json:"points"`
}

type BackupWorkloadCounts struct {
	All         int `json:"all"`
	Failed      int `json:"failed"`
	Unprotected int `json:"unprotected"`
	NeverTested int `json:"never_tested"`
	Paused      int `json:"paused"`
}

// BackupWorkloadPage is one page of rows. Counts cover every parameter except filter, so each
// filter chip shows what choosing it would list.
type BackupWorkloadPage struct {
	Items []BackupWorkload `json:"items"`
	// Offset is where Items start: the requested offset, or the page that holds the focused workload.
	Offset int                  `json:"offset"`
	Total  int                  `json:"total"`
	Counts BackupWorkloadCounts `json:"counts"`
	// Cluster is every workload and restore point of the cluster, whatever the query.
	Cluster    BackupClusterTotals `json:"cluster"`
	AnsweredBy string              `json:"answered_by,omitempty"`
	ObservedAt time.Time           `json:"observed_at"`
}

// Backup activity events.
const (
	BackupEventFull        = "full"
	BackupEventIncremental = "incremental"
	BackupEventFailed      = "failed"
	BackupEventScheduled   = "scheduled"
)

// BackupActivitySlotItems is how many events a slot names; the rest are only counted.
const BackupActivitySlotItems = 3

type BackupActivityItem struct {
	Workload  BackupWorkloadRef `json:"workload"`
	Event     string            `json:"event"`
	At        time.Time         `json:"at"`
	SizeBytes int64             `json:"size_bytes,omitempty"`
	// Tested and RestoreFailed are this point's latest restore; WorkloadTested is the workload's.
	// All three are set only on full and incremental events.
	Tested         bool   `json:"tested,omitempty"`
	RestoreFailed  bool   `json:"restore_failed,omitempty"`
	WorkloadTested bool   `json:"workload_tested,omitempty"`
	Error          string `json:"error,omitempty"`
}

// BackupActivitySlot is one equal time slot with at least one event. Items are the first events
// in the order failed, full, incremental, scheduled, so a failure is never the one left out.
type BackupActivitySlot struct {
	Start        time.Time            `json:"start"`
	End          time.Time            `json:"end"`
	Total        int                  `json:"total"`
	Done         int                  `json:"done"`
	Failed       int                  `json:"failed"`
	Scheduled    int                  `json:"scheduled"`
	FailedHidden int                  `json:"failed_hidden"`
	Items        []BackupActivityItem `json:"items"`
}

type BackupActivity struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
	Now  time.Time `json:"now"`
	// Workloads is how many workloads the query keeps.
	Workloads  int                  `json:"workloads"`
	Slots      []BackupActivitySlot `json:"slots"`
	AnsweredBy string               `json:"answered_by,omitempty"`
}

// BackupWorkloadSource is what the summaries are made from: the cluster's current VMs and
// applications (Kind, ID, Name, OSID and State set), its policies, its run history and the
// repository listings.
type BackupWorkloadSource struct {
	Workloads []BackupWorkload
	Policies  []BackupPolicy
	Runs      []BackupRun
	Points    []BackupRecoveryPoint
}

// BackupWorkloadQuery is a validated summary request.
type BackupWorkloadQuery struct {
	Search, Filter, Kind, Sort, Order string
	// ActiveFrom and ActiveTo keep only workloads with an event in [ActiveFrom, ActiveTo).
	ActiveFrom, ActiveTo time.Time
	Offset, Limit        int
	// Focus is "vm:<id>" or "app:<id>": the answer starts at the page holding that workload when the
	// query lists it.
	Focus string
	// From, To and Slots are the activity's window and slot count.
	From, To time.Time
	Slots    int
}

var (
	backupWorkloadFilters = []string{"all", "failed", "unprotected", "never_tested", "paused"}
	backupWorkloadKinds   = []string{"all", BackupWorkloadVM, BackupWorkloadApp}
	backupWorkloadSorts   = []string{"attention", "name", "kind", "protection", "policy", "last_backup", "result", "next_backup", "points", "tested", "size"}
)

const (
	backupWorkloadMaxLimit   = 100
	backupWorkloadMaxOffset  = 1 << 20
	backupActivityMaxSlots   = 200
	backupActivityMaxWindow  = 31 * 24 * time.Hour
	backupWorkloadMaxSearch  = 200
	backupWorkloadDefaultLim = 20
)

// ParseBackupWorkloadQuery validates the query of the workload summary, or of the activity when
// activity is true.
func ParseBackupWorkloadQuery(q url.Values, activity bool) (BackupWorkloadQuery, error) {
	allowed := []string{"q", "filter", "kind", BackupMemberFallbackQuery}
	if activity {
		allowed = append(allowed, "from", "to", "slots")
	} else {
		allowed = append(allowed, "active_from", "active_to", "sort", "order", "offset", "limit", "focus")
	}
	for key, values := range q {
		if !slices.Contains(allowed, key) || len(values) != 1 {
			return BackupWorkloadQuery{}, errors.New("unknown or repeated query parameter " + key)
		}
	}
	out := BackupWorkloadQuery{
		Search: strings.TrimSpace(q.Get("q")), Filter: cmp.Or(q.Get("filter"), "all"), Kind: cmp.Or(q.Get("kind"), "all"),
		Sort: cmp.Or(q.Get("sort"), "attention"), Order: cmp.Or(q.Get("order"), "asc"), Limit: backupWorkloadDefaultLim,
		Focus: q.Get("focus"),
	}
	if kind, id, ok := strings.Cut(out.Focus, ":"); out.Focus != "" && (!ok || kind != BackupWorkloadVM && kind != BackupWorkloadApp || id == "" || len(id) > 128) {
		return BackupWorkloadQuery{}, errors.New("invalid focus")
	}
	if len(out.Search) > backupWorkloadMaxSearch || !slices.Contains(backupWorkloadFilters, out.Filter) || !slices.Contains(backupWorkloadKinds, out.Kind) ||
		!slices.Contains(backupWorkloadSorts, out.Sort) || out.Order != "asc" && out.Order != "desc" {
		return BackupWorkloadQuery{}, errors.New("invalid search, filter, kind, sort or order")
	}
	number := func(key string, low, high int, into *int) error {
		if !q.Has(key) {
			return nil
		}
		n, err := strconv.Atoi(q.Get(key))
		if err != nil || n < low || n > high {
			return errors.New("invalid " + key)
		}
		*into = n
		return nil
	}
	window := func(fromKey, toKey string, required bool) (time.Time, time.Time, error) {
		if !q.Has(fromKey) && !q.Has(toKey) && !required {
			return time.Time{}, time.Time{}, nil
		}
		from, err1 := time.Parse(time.RFC3339, q.Get(fromKey))
		to, err2 := time.Parse(time.RFC3339, q.Get(toKey))
		if err1 != nil || err2 != nil || !from.Before(to) || to.Sub(from) > backupActivityMaxWindow {
			return time.Time{}, time.Time{}, errors.New("invalid " + fromKey + " and " + toKey)
		}
		return from.UTC(), to.UTC(), nil
	}
	var err error
	if activity {
		out.Slots = 48
		if err = number("slots", 1, backupActivityMaxSlots, &out.Slots); err != nil {
			return BackupWorkloadQuery{}, err
		}
		out.From, out.To, err = window("from", "to", true)
		return out, err
	}
	if err = number("offset", 0, backupWorkloadMaxOffset, &out.Offset); err != nil {
		return BackupWorkloadQuery{}, err
	}
	if err = number("limit", 1, backupWorkloadMaxLimit, &out.Limit); err != nil {
		return BackupWorkloadQuery{}, err
	}
	out.ActiveFrom, out.ActiveTo, err = window("active_from", "active_to", false)
	return out, err
}

func backupPointKey(repositoryID, pointID string) string { return repositoryID + "/" + pointID }

func backupRestoreKind(kind string) bool {
	switch kind {
	case BackupKindRestoreNew, BackupKindRestoreReplace, BackupKindAppRestoreReplace, BackupKindAppRestoreRecreate:
		return true
	}
	return false
}

// A replace tests the target's backup. A restore as new tests the source, not the copy.
func backupRestoredWorkload(run BackupRun) string {
	switch run.Kind {
	case BackupKindRestoreNew:
		return backupWorkloadKey(BackupWorkloadVM, run.SourceVMID)
	case BackupKindRestoreReplace:
		return backupWorkloadKey(BackupWorkloadVM, run.VMID)
	}
	return backupWorkloadKey(BackupWorkloadApp, run.AppID)
}

// IsBackupCaptureKind reports whether kind creates a backup rather than restoring one.
func IsBackupCaptureKind(kind string) bool {
	switch kind {
	case BackupKindBackupNow, BackupKindScheduled, BackupKindPolicyRunNow, BackupKindAppBackupNow:
		return true
	}
	return false
}

// SummaryStatus preserves the outcome in views that omit the detailed run stage.
func (r BackupRun) SummaryStatus() string {
	if r.Status == "failed" && r.Stage == "cancelled" && IsBackupCaptureKind(r.Kind) {
		return "cancelled"
	}
	return r.Status
}

func backupRunFailed(status string) bool {
	return status == "failed" || status == "missed" || status == "needs_attention"
}

// BackupRestoreTests is the latest restore of each point, keyed by repository and point ID.
func BackupRestoreTests(runs []BackupRun) map[string]*BackupRestoreTest {
	out := map[string]*BackupRestoreTest{}
	for _, run := range runs {
		if !backupRestoreKind(run.Kind) || run.RecoveryPointID == "" {
			continue
		}
		key := backupPointKey(run.RepositoryID, run.RecoveryPointID)
		if seen := out[key]; seen != nil && !run.UpdatedAt.After(seen.At) {
			continue
		}
		test := &BackupRestoreTest{Status: BackupRestoreTestPending, At: run.UpdatedAt, Error: run.Error}
		switch {
		case run.Status == "succeeded" && run.Error == "":
			test.Status = BackupRestoreTestPassed
		case run.Status == "succeeded" || run.Status == "failed" || run.Status == "needs_attention":
			test.Status = BackupRestoreTestFailed
		}
		out[key] = test
	}
	return out
}

func workloadRestoreTimes(runs []BackupRun) map[string]*time.Time {
	times := make(map[string]*time.Time)
	for _, run := range runs {
		if run.ForeignSource || !backupRestoreKind(run.Kind) || run.Status != "succeeded" || run.Error != "" {
			continue
		}
		key := backupRestoredWorkload(run)
		if last := times[key]; last == nil || run.UpdatedAt.After(*last) {
			at := run.UpdatedAt
			times[key] = &at
		}
	}
	return times
}

func pointWorkloadKey(point BackupRecoveryPoint) string {
	if point.SourceKind == BackupSourceApp {
		return backupWorkloadKey(BackupWorkloadApp, point.SourceAppID)
	}
	return backupWorkloadKey(BackupWorkloadVM, point.SourceVMID)
}

// ApplyBackupRestoreTests sets both the point result and its workload's latest pass.
func ApplyBackupRestoreTests(points []BackupRecoveryPoint, runs []BackupRun) {
	tests, times := BackupRestoreTests(runs), workloadRestoreTimes(runs)
	for i := range points {
		p := &points[i]
		p.RestoreTest = tests[backupPointKey(p.RepositoryID, p.ID)]
		p.RestoreTestedAt = nil
		if p.Own {
			p.RestoreTestedAt = times[pointWorkloadKey(*p)]
		}
	}
}

type backupEvent struct {
	event         string
	at            time.Time
	size          int64
	tested        bool
	restoreFailed bool
	err           string
}

type backupWorkloadRow struct {
	BackupWorkload
	failed, unprotected, paused bool
	events                      []backupEvent
}

func backupWorkloadKey(kind, id string) string { return kind + "/" + id }

func backupPolicyActive(p BackupPolicy) bool { return p.Enabled && !p.Paused }

// rows builds every workload's row with its flags and its events, newest point first.
func (src BackupWorkloadSource) rows() []*backupWorkloadRow {
	byKey := make(map[string]*backupWorkloadRow, len(src.Workloads))
	out := make([]*backupWorkloadRow, 0, len(src.Workloads))
	for _, w := range src.Workloads {
		row := &backupWorkloadRow{BackupWorkload: BackupWorkload{BackupWorkloadRef: w.BackupWorkloadRef, State: w.State}}
		byKey[backupWorkloadKey(w.Kind, w.ID)] = row
		out = append(out, row)
	}
	// The policy shown is an active one if any covers the workload, then by name.
	chosen := map[string]BackupPolicy{}
	consider := func(key string, p BackupPolicy) {
		if byKey[key] == nil {
			return
		}
		if old, ok := chosen[key]; ok && cmp.Or(
			-cmp.Compare(boolRank(backupPolicyActive(p)), boolRank(backupPolicyActive(old))),
			strings.Compare(p.Name, old.Name), strings.Compare(p.ID, old.ID)) >= 0 {
			return
		}
		chosen[key] = p
	}
	for _, p := range src.Policies {
		for _, id := range p.VMIDs {
			consider(backupWorkloadKey(BackupWorkloadVM, id), p)
		}
		for _, app := range p.Apps {
			consider(backupWorkloadKey(BackupWorkloadApp, app.AppID), p)
		}
	}
	tests := BackupRestoreTests(src.Runs)
	for _, point := range src.Points {
		if !point.Own || point.Missing {
			continue
		}
		row := byKey[pointWorkloadKey(point)]
		if row == nil {
			continue
		}
		event := backupEvent{event: BackupEventFull, at: point.CapturedAt, size: point.SizeBytes}
		if point.BackupType == BackupTypeIncremental {
			event.event = BackupEventIncremental
		}
		if test := tests[backupPointKey(point.RepositoryID, point.ID)]; test != nil {
			event.tested = test.Status == BackupRestoreTestPassed
			event.restoreFailed = test.Status == BackupRestoreTestFailed
			row.Tested += boolRank(event.tested)
		}
		row.Points++
		row.SizeBytes += point.SizeBytes
		if row.LastPointAt == nil || point.CapturedAt.After(*row.LastPointAt) {
			at := point.CapturedAt
			row.LastPointAt = &at
		}
		row.events = append(row.events, event)
	}
	for key, at := range workloadRestoreTimes(src.Runs) {
		if row := byKey[key]; row != nil {
			row.RestoreTestedAt = at
		}
	}
	for _, run := range src.Runs {
		// A run skipped because the previous one was still going says nothing about the workload.
		if !IsBackupCaptureKind(run.Kind) || run.Status == "pending" || run.Status == "skipped_overlap" {
			continue
		}
		key := backupWorkloadKey(BackupWorkloadVM, run.VMID)
		if run.AppID != "" {
			key = backupWorkloadKey(BackupWorkloadApp, run.AppID)
		}
		row := byKey[key]
		if row == nil {
			continue
		}
		status := run.SummaryStatus()
		if row.LastRun == nil || run.UpdatedAt.After(row.LastRun.At) {
			row.LastRun = &BackupWorkloadRun{Status: status, At: run.UpdatedAt, Error: run.Error}
		}
		if backupRunFailed(status) {
			// A missed run is recorded when the scheduler catches up; plot it at the slot it missed.
			at := run.CreatedAt
			if !run.OccurrenceAt.IsZero() {
				at = run.OccurrenceAt
			}
			row.events = append(row.events, backupEvent{event: BackupEventFailed, at: at, err: run.Error})
		}
	}
	for key, row := range byKey {
		p, ok := chosen[key]
		row.unprotected = !ok
		row.failed = row.LastRun != nil && backupRunFailed(row.LastRun.Status)
		if !ok {
			continue
		}
		active := backupPolicyActive(p)
		row.paused = !active
		row.Policy = &BackupWorkloadPolicy{ID: p.ID, Name: p.Name, Paused: !active}
		row.RepositoryID = p.RepositoryID
		if active && p.NextDispatchAt.Year() > 1 {
			at := p.NextDispatchAt
			row.NextBackupAt = &at
			row.events = append(row.events, backupEvent{event: BackupEventScheduled, at: at})
		}
	}
	return out
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (r *backupWorkloadRow) matches(filter string) bool {
	switch filter {
	case "failed":
		return r.failed
	case "unprotected":
		return r.unprotected
	case "never_tested":
		return r.Points > 0 && r.RestoreTestedAt == nil
	case "paused":
		return r.paused
	}
	return true
}

func (r *backupWorkloadRow) visible(q BackupWorkloadQuery) bool {
	if q.Kind != "all" && r.Kind != q.Kind {
		return false
	}
	if s := strings.ToLower(q.Search); s != "" && !strings.Contains(strings.ToLower(r.Name), s) &&
		!strings.Contains(strings.ToLower(r.OSID), s) && (r.Policy == nil || !strings.Contains(strings.ToLower(r.Policy.Name), s)) {
		return false
	}
	if !q.ActiveFrom.IsZero() && !slices.ContainsFunc(r.events, func(e backupEvent) bool {
		return !e.at.Before(q.ActiveFrom) && e.at.Before(q.ActiveTo)
	}) {
		return false
	}
	return true
}

// attention orders failed, then not protected, then paused, then the rest.
func (r *backupWorkloadRow) attention() int {
	switch {
	case r.failed:
		return 0
	case r.unprotected:
		return 1
	case r.paused:
		return 2
	}
	return 3
}

func (r *backupWorkloadRow) protection() int {
	switch {
	case r.unprotected:
		return 0
	case r.paused:
		return 1
	}
	return 2
}

// timeKey sorts a missing time after every real one.
func timeKey(t *time.Time) int64 {
	if t == nil {
		return 1<<63 - 1
	}
	return t.UnixNano()
}

func compareBackupRows(sort string, a, b *backupWorkloadRow) int {
	switch sort {
	case "attention":
		return cmp.Compare(a.attention(), b.attention())
	case "name":
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	case "kind":
		return strings.Compare(a.Kind, b.Kind)
	case "protection":
		return cmp.Compare(a.protection(), b.protection())
	case "policy":
		pa, pb := "\U0010FFFF", "\U0010FFFF"
		if a.Policy != nil {
			pa = strings.ToLower(a.Policy.Name)
		}
		if b.Policy != nil {
			pb = strings.ToLower(b.Policy.Name)
		}
		return strings.Compare(pa, pb)
	case "last_backup":
		return cmp.Compare(timeKey(a.LastPointAt), timeKey(b.LastPointAt))
	case "result":
		rank := func(r *backupWorkloadRow) int {
			switch {
			case r.failed:
				return 0
			case r.LastRun == nil:
				return 2
			}
			return 1
		}
		return cmp.Compare(rank(a), rank(b))
	case "next_backup":
		return cmp.Compare(timeKey(a.NextBackupAt), timeKey(b.NextBackupAt))
	case "points":
		return cmp.Compare(a.Points, b.Points)
	case "tested":
		// Never tested sorts before the oldest test.
		tested := func(r *backupWorkloadRow) int64 {
			if r.RestoreTestedAt == nil {
				return -1 << 63
			}
			return r.RestoreTestedAt.UnixNano()
		}
		return cmp.Compare(tested(a), tested(b))
	case "size":
		return cmp.Compare(a.SizeBytes, b.SizeBytes)
	}
	return 0
}

// BackupWorkloads answers one page of the workload summary.
func BackupWorkloads(src BackupWorkloadSource, q BackupWorkloadQuery) BackupWorkloadPage {
	page := BackupWorkloadPage{Items: []BackupWorkload{}}
	var listed []*backupWorkloadRow
	for _, row := range src.rows() {
		page.Cluster.Workloads++
		page.Cluster.Points += row.Points
		if !row.visible(q) {
			continue
		}
		page.Counts.All++
		page.Counts.Failed += boolRank(row.matches("failed"))
		page.Counts.Unprotected += boolRank(row.matches("unprotected"))
		page.Counts.NeverTested += boolRank(row.matches("never_tested"))
		page.Counts.Paused += boolRank(row.matches("paused"))
		if row.matches(q.Filter) {
			listed = append(listed, row)
		}
	}
	slices.SortFunc(listed, func(a, b *backupWorkloadRow) int {
		c := compareBackupRows(q.Sort, a, b)
		if q.Order == "desc" {
			c = -c
		}
		return cmp.Or(c, strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(a.Kind, b.Kind), strings.Compare(a.ID, b.ID))
	})
	page.Total = len(listed)
	page.Offset = q.Offset
	if i := slices.IndexFunc(listed, func(r *backupWorkloadRow) bool { return r.Kind+":"+r.ID == q.Focus }); i >= 0 {
		page.Offset = i / q.Limit * q.Limit
	}
	for _, row := range listed[min(page.Offset, len(listed)):min(page.Offset+q.Limit, len(listed))] {
		page.Items = append(page.Items, row.BackupWorkload)
	}
	return page
}

var backupEventRank = map[string]int{BackupEventFailed: 0, BackupEventFull: 1, BackupEventIncremental: 2, BackupEventScheduled: 3}

// BackupActivityFor buckets the events of the workloads the query keeps into q.Slots equal slots.
func BackupActivityFor(src BackupWorkloadSource, q BackupWorkloadQuery, now time.Time) BackupActivity {
	out := BackupActivity{From: q.From, To: q.To, Now: now.UTC(), Slots: []BackupActivitySlot{}}
	type slotEvent struct {
		backupEvent
		row *backupWorkloadRow
	}
	span := q.To.Sub(q.From)
	slots := make([][]slotEvent, q.Slots)
	for _, row := range src.rows() {
		if !row.visible(q) || !row.matches(q.Filter) {
			continue
		}
		out.Workloads++
		for _, e := range row.events {
			if e.at.Before(q.From) || !e.at.Before(q.To) {
				continue
			}
			i := min(int(int64(e.at.Sub(q.From))*int64(q.Slots)/int64(span)), q.Slots-1)
			slots[i] = append(slots[i], slotEvent{e, row})
		}
	}
	for i, events := range slots {
		if len(events) == 0 {
			continue
		}
		slices.SortFunc(events, func(a, b slotEvent) int {
			return cmp.Or(cmp.Compare(backupEventRank[a.event], backupEventRank[b.event]), a.at.Compare(b.at), strings.Compare(a.row.ID, b.row.ID))
		})
		slot := BackupActivitySlot{
			Start: q.From.Add(time.Duration(int64(span) * int64(i) / int64(q.Slots))),
			End:   q.From.Add(time.Duration(int64(span) * int64(i+1) / int64(q.Slots))),
			Total: len(events), Items: []BackupActivityItem{},
		}
		for j, e := range events {
			switch e.event {
			case BackupEventFailed:
				slot.Failed++
				if j >= BackupActivitySlotItems {
					slot.FailedHidden++
				}
			case BackupEventScheduled:
				slot.Scheduled++
			default:
				slot.Done++
			}
			if j < BackupActivitySlotItems {
				slot.Items = append(slot.Items, BackupActivityItem{
					Workload: e.row.BackupWorkloadRef, Event: e.event, At: e.at, SizeBytes: e.size, Error: e.err,
					Tested: e.tested, RestoreFailed: e.restoreFailed,
					WorkloadTested: e.row.RestoreTestedAt != nil && (e.event == BackupEventFull || e.event == BackupEventIncremental),
				})
			}
		}
		out.Slots = append(out.Slots, slot)
	}
	return out
}
