// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"time"
)

const (
	BackupKindScheduled    = "backup-scheduled"
	BackupKindPolicyRunNow = "backup-policy-run-now"
	BackupScheduleHourly   = "hourly"
	BackupScheduleDaily    = "daily"
	BackupScheduleWeekly   = "weekly"
	BackupScheduleMonthly  = "monthly"
	BackupMissedCatchUpCap = 8
)

// BackupScheduleRule is one local-time cadence for a policy schedule.
type BackupScheduleRule struct {
	Frequency  string `json:"frequency"`             // hourly | daily | weekly | monthly
	Hour       int    `json:"hour"`                  // 0-23 local; 0 for hourly
	Minute     int    `json:"minute"`                // 0-59 local
	Weekdays   []int  `json:"weekdays,omitempty"`    // 0=Sun..6=Sat; required for weekly
	EveryHours int    `json:"every_hours,omitempty"` // hourly: 1, 2, 3, 4, 6, 8 or 12, counted from local midnight
	MonthDay   int    `json:"month_day,omitempty"`   // monthly: 1-28
}

func (r BackupScheduleRule) Valid() error {
	if r.Hour < 0 || r.Hour > 23 || r.Minute < 0 || r.Minute > 59 {
		return errors.New("schedule time must be an hour of 0 to 23 and a minute of 0 to 59")
	}
	if r.Frequency != BackupScheduleWeekly && len(r.Weekdays) != 0 {
		return errors.New("weekdays can only be set on a weekly schedule")
	}
	if r.Frequency != BackupScheduleHourly && r.EveryHours != 0 || r.Frequency != BackupScheduleMonthly && r.MonthDay != 0 {
		return errors.New("the schedule has settings its frequency does not use")
	}
	switch r.Frequency {
	case BackupScheduleDaily:
	case BackupScheduleHourly:
		if r.Hour != 0 || r.EveryHours < 1 || 24%r.EveryHours != 0 || r.EveryHours > 12 {
			return errors.New("interval must be every 1, 2, 3, 4, 6, 8 or 12 hours")
		}
	case BackupScheduleMonthly:
		if r.MonthDay < 1 || r.MonthDay > 28 {
			return errors.New("day of month must be 1 to 28")
		}
	case BackupScheduleWeekly:
		if len(r.Weekdays) == 0 || len(r.Weekdays) > 7 {
			return errors.New("choose at least one weekday")
		}
		seen := map[int]bool{}
		for _, d := range r.Weekdays {
			if d < 0 || d > 6 || seen[d] {
				return errors.New("each weekday can be chosen only once")
			}
			seen[d] = true
		}
	default:
		return errors.New("frequency must be Daily, Weekly, Monthly or Every few hours")
	}
	return nil
}

// BackupRetention keeps successful points per VM: the latest KeepLatest, and every point
// newer than KeepDays. Either rule alone is enough; with both, a point either keeps stays.
// Age protection is optional. A source's newest point is always kept.
type BackupRetention struct {
	KeepLatest       int           `json:"keep_latest"`
	KeepDays         int           `json:"keep_days,omitempty"`
	ProtectNewerThan time.Duration `json:"protect_newer_than,omitempty"`
}

func (r BackupRetention) Valid() error {
	if r.KeepLatest < 0 || r.KeepLatest > 365 || r.KeepDays < 0 || r.KeepDays > 3650 || r.KeepLatest == 0 && r.KeepDays == 0 {
		return errors.New("keep the latest 1 to 365 backups, or keep backups for 1 to 3650 days")
	}
	if r.ProtectNewerThan < 0 || r.ProtectNewerThan > 365*24*time.Hour {
		return errors.New("protection period must be 0 to 365 days")
	}
	return nil
}

// DefaultBackupsAtOnce is how many of a policy's workloads back up at once when it sets no number.
const DefaultBackupsAtOnce = 2

// BackupPolicyLimits bounds how many of the policy's VMs and applications back up at the same
// time, in total across the cluster. The others stay queued.
type BackupPolicyLimits struct {
	MaxConcurrent int `json:"max_concurrent,omitempty"`
}

// BackupPolicyLimitsRequest is BackupPolicyLimits as the previous release may still send or have
// stored it. Delete it and UnmarshalJSON in the release after 0.10.12.
type BackupPolicyLimitsRequest struct {
	MaxConcurrent        int `json:"max_concurrent,omitempty"`
	MaxConcurrentPerHost int `json:"max_concurrent_per_host,omitempty"`
}

func (r BackupPolicyLimitsRequest) Limits() BackupPolicyLimits {
	return BackupPolicyLimits{MaxConcurrent: cmp.Or(r.MaxConcurrent, r.MaxConcurrentPerHost)}
}

func (l *BackupPolicyLimits) UnmarshalJSON(raw []byte) error {
	var r BackupPolicyLimitsRequest
	if err := json.Unmarshal(raw, &r); err != nil {
		return err
	}
	*l = r.Limits()
	return nil
}

// AtOnce is the number that applies.
func (l BackupPolicyLimits) AtOnce() int { return cmp.Or(l.MaxConcurrent, DefaultBackupsAtOnce) }

func (l BackupPolicyLimits) Valid() error {
	if l.MaxConcurrent < 0 || l.MaxConcurrent > 32 {
		return errors.New("choose 1 to 32 backups at once")
	}
	return nil
}

// BackupPolicyVMOverride adjusts retention or capture for one VM in a policy.
type BackupPolicyVMOverride struct {
	VMID        string           `json:"vm_id"`
	Retention   *BackupRetention `json:"retention,omitempty"`
	CaptureMode string           `json:"capture_mode,omitempty"`
}

func (o BackupPolicyVMOverride) Valid() error {
	if o.VMID == "" || len(o.VMID) > 128 {
		return errors.New("backup policy VM override identity is invalid")
	}
	if o.Retention != nil {
		if err := o.Retention.Valid(); err != nil {
			return err
		}
	}
	if o.CaptureMode != "" && !ValidBackupCaptureMode(o.CaptureMode) {
		return errors.New("the VM's capture mode is not valid")
	}
	return nil
}

// BackupPolicyApp is one application in a policy. Folders holds the operator's decision for each
// storage variable seen; a variable absent from it is undecided, skipped and reported. Empty
// CaptureMode and Retention use the policy's.
type BackupPolicyApp struct {
	AppID       string           `json:"app_id"`
	Folders     map[string]bool  `json:"folders"`
	CaptureMode string           `json:"capture_mode,omitempty"`
	Retention   *BackupRetention `json:"retention,omitempty"`
}

func (a BackupPolicyApp) Valid() error {
	if !ValidAppID(a.AppID) || !validBackupAppFolders(a.Folders) {
		return errors.New("backup policy application is invalid")
	}
	if a.CaptureMode != "" && !ValidBackupAppCaptureMode(a.CaptureMode) {
		return errors.New("the application's capture mode must be Automatic, Stopped only or Online (crash-consistent)")
	}
	if a.Retention != nil {
		return a.Retention.Valid()
	}
	return nil
}

// BackupPolicy is one master-owned job/schedule definition under backup/policies.json. It
// replicates to every host, and each host fires the slots of the VMs it runs.
type BackupPolicy struct {
	ID               string                   `json:"id"`
	ScheduleID       string                   `json:"schedule_id"`
	ClusterID        string                   `json:"cluster_id"`
	Name             string                   `json:"name"`
	Enabled          bool                     `json:"enabled"`
	Paused           bool                     `json:"paused"`
	RepositoryID     string                   `json:"repository_id"`
	CaptureMode      string                   `json:"capture_mode"`
	TimeZone         string                   `json:"time_zone"`
	Rule             BackupScheduleRule       `json:"rule"`
	VMIDs            []string                 `json:"vm_ids"`
	Retention        BackupRetention          `json:"retention"`
	Limits           BackupPolicyLimits       `json:"limits,omitempty"`
	Overrides        []BackupPolicyVMOverride `json:"overrides,omitempty"`
	Apps             []BackupPolicyApp        `json:"apps,omitempty"`
	Revision         uint64                   `json:"revision"`
	ExpectedRevision *uint64                  `json:"expected_revision,omitempty"`
	NextDispatchAt   time.Time                `json:"next_dispatch_at,omitempty"`
	CreatedAt        time.Time                `json:"created_at,omitempty"`
	UpdatedAt        time.Time                `json:"updated_at,omitempty"`
	// RunRequestedAt is the latest operator's run of the whole job; each host runs it once for its
	// own sources as an occurrence at that time.
	RunRequestedAt time.Time `json:"run_requested_at,omitzero"`
}

func (p BackupPolicy) Valid() error {
	// cluster_id may be omitted on create/update requests; Core fills it from the
	// enrolled master identity before durable write (same as BackupRepository).
	if !ValidSnapshotOperationID(p.ID) || !ValidSnapshotOperationID(p.ScheduleID) ||
		(p.ClusterID != "" && len(p.ClusterID) > 128) || !ValidResourceName(p.Name) ||
		!ValidSnapshotOperationID(p.RepositoryID) || p.Revision == 0 {
		return errors.New("policy name or ID is not valid; names are 1 to 200 characters (fewer with accented or non-Latin letters), with no slashes or control characters")
	}
	if !ValidBackupCaptureMode(p.CaptureMode) {
		return errors.New("capture mode is not valid")
	}
	if _, err := time.LoadLocation(p.TimeZone); err != nil || p.TimeZone == "" || len(p.TimeZone) > 64 {
		return errors.New("choose a valid time zone, such as Australia/Sydney")
	}
	if err := p.Rule.Valid(); err != nil {
		return err
	}
	if err := p.Retention.Valid(); err != nil {
		return err
	}
	if err := p.Limits.Valid(); err != nil {
		return err
	}
	if targets := len(p.VMIDs) + len(p.Apps); targets == 0 || targets > 256 {
		return errors.New("choose 1 to 256 VMs and applications to back up")
	}
	seen := map[string]bool{}
	for _, id := range p.VMIDs {
		if id == "" || len(id) > 128 || seen[id] {
			return errors.New("a VM is chosen twice or is not valid")
		}
		seen[id] = true
	}
	seenOverride := map[string]bool{}
	for _, o := range p.Overrides {
		if o.Valid() != nil || seenOverride[o.VMID] || !seen[o.VMID] {
			return errors.New("a VM setting applies to a VM the policy does not back up, or is listed twice")
		}
		seenOverride[o.VMID] = true
	}
	seenApp := map[string]bool{}
	for _, a := range p.Apps {
		if err := a.Valid(); err != nil {
			return err
		}
		if seenApp[a.AppID] || p.EffectiveAppCaptureMode(a.AppID) == BackupCaptureQuiesced {
			return errors.New("an application is chosen twice, or uses Quiesced capture, which applications do not support")
		}
		seenApp[a.AppID] = true
	}
	return nil
}

// BackupOccurrenceID is the durable unique schedule-occurrence/VM operation identity.
func BackupOccurrenceID(scheduleID, vmID string, occurrenceUTC time.Time) string {
	sum := sha256.Sum256([]byte(scheduleID + "\x00" + vmID + "\x00" + occurrenceUTC.UTC().Format(time.RFC3339)))
	return "bso-" + hex.EncodeToString(sum[:14])
}

// BackupAppOccurrenceID is the occurrence identity of an application, distinct from any VM's.
func BackupAppOccurrenceID(scheduleID, appID string, occurrenceUTC time.Time) string {
	return BackupOccurrenceID(scheduleID, BackupAppSourceKey(appID), occurrenceUTC)
}

// BackupScheduleWallTime is the intended local wall clock for a rule.
func BackupScheduleWallTime(rule BackupScheduleRule, loc *time.Location, day time.Time) (time.Time, bool) {
	return wallTimeOn(loc, day, rule.Hour, rule.Minute)
}

func wallTimeOn(loc *time.Location, day time.Time, hour, minute int) (time.Time, bool) {
	y, m, d := day.In(loc).Date()
	local := time.Date(y, m, d, hour, minute, 0, 0, loc)
	// Nonexistent local time (DST spring-forward gap): wall clock does not exist.
	if local.Hour() != hour || local.Minute() != minute {
		return time.Time{}, false
	}
	return local.UTC(), true
}

// dayOccurrences lists the rule's UTC occurrences on one local day, oldest first. Wall times
// that do not exist that day (DST gap) are left out.
func dayOccurrences(rule BackupScheduleRule, loc *time.Location, day time.Time) []time.Time {
	var out []time.Time
	add := func(hour int) {
		if occ, ok := wallTimeOn(loc, day, hour, rule.Minute); ok {
			out = append(out, occ)
		}
	}
	switch rule.Frequency {
	case BackupScheduleHourly:
		for hour := 0; hour < 24; hour += rule.EveryHours {
			add(hour)
		}
	case BackupScheduleMonthly:
		if day.Day() == rule.MonthDay {
			add(rule.Hour)
		}
	case BackupScheduleWeekly:
		if slices.Contains(rule.Weekdays, int(day.Weekday())) {
			add(rule.Hour)
		}
	default:
		add(rule.Hour)
	}
	return out
}

// NextBackupOccurrence returns the next UTC occurrence at or after from (inclusive when exact).
// A nonexistent local time is skipped (caller records missed when that slot was due).
// A repeated local time (fall-back) yields one UTC instant.
func NextBackupOccurrence(rule BackupScheduleRule, timeZone string, from time.Time) (time.Time, error) {
	if err := rule.Valid(); err != nil {
		return time.Time{}, err
	}
	loc, err := time.LoadLocation(timeZone)
	if err != nil {
		return time.Time{}, err
	}
	from = from.UTC()
	cursor := from.In(loc)
	startDay := time.Date(cursor.Year(), cursor.Month(), cursor.Day(), 0, 0, 0, 0, loc)
	for i := 0; i < 400; i++ {
		for _, occ := range dayOccurrences(rule, loc, startDay.AddDate(0, 0, i)) {
			if !occ.Before(from) {
				return occ, nil
			}
		}
	}
	return time.Time{}, errors.New("backup schedule next occurrence not found")
}

// BackupOccurrenceDueSlots lists due UTC occurrences in (after, until] for catch-up accounting.
// Cap limits how many trailing slots are returned so downtime never storms.
func BackupOccurrenceDueSlots(rule BackupScheduleRule, timeZone string, after, until time.Time, cap int) ([]time.Time, error) {
	if cap <= 0 {
		cap = BackupMissedCatchUpCap
	}
	until = until.UTC()
	after = after.UTC()
	if !until.After(after) {
		return nil, nil
	}
	// Only the latest bounded window matters: older occurrences were missed during
	// downtime and must not be dispatched in a later scheduler pass.
	windowStart := until.AddDate(0, 0, -7*(cap+1))
	if after.Before(windowStart) {
		after = windowStart
	}
	var all []time.Time
	cursor := after.Add(time.Second)
	for {
		next, err := NextBackupOccurrence(rule, timeZone, cursor)
		if err != nil {
			return nil, err
		}
		if next.After(until) {
			break
		}
		all = append(all, next)
		cursor = next.Add(time.Second)
	}
	if len(all) > cap {
		all = all[len(all)-cap:]
	}
	return all, nil
}

// RetentionEligiblePrune lists points that would be pruned under the policy for one VM or
// application, named by its BackupRecoveryPoint.SourceKey.
// Protected points, active restore pins, points newer than ProtectNewerThan and the source's
// newest point stay: a host may be building on that point while it cannot reach the master.
// Failed new backups must not call this for prior points.
func RetentionEligiblePrune(points []BackupRecoveryPoint, source string, retention BackupRetention, now time.Time, pinned map[string]bool) (keep, prune []BackupRecoveryPoint) {
	var forSource []BackupRecoveryPoint
	for _, p := range points {
		if p.SourceKey() == source {
			forSource = append(forSource, p)
		}
	}
	sort.Slice(forSource, func(i, j int) bool {
		if !forSource[i].CapturedAt.Equal(forSource[j].CapturedAt) {
			return forSource[i].CapturedAt.After(forSource[j].CapturedAt)
		}
		return forSource[i].ID < forSource[j].ID
	})
	var protected, eligible []BackupRecoveryPoint
	for _, p := range forSource {
		ageProtected := retention.ProtectNewerThan > 0 && !p.CapturedAt.IsZero() && now.Sub(p.CapturedAt) < retention.ProtectNewerThan
		if p.Protected || pinned[p.ID] || ageProtected {
			protected = append(protected, p)
			continue
		}
		eligible = append(eligible, p)
	}
	keep = append(keep, protected...)
	for i, p := range eligible {
		// An unknown capture time cannot show a point is old, so an age rule never prunes it.
		recent := retention.KeepDays > 0 && (p.CapturedAt.IsZero() || now.Sub(p.CapturedAt) < time.Duration(retention.KeepDays)*24*time.Hour)
		if i < retention.KeepLatest || recent || p.ID == forSource[0].ID {
			keep = append(keep, p)
		} else {
			prune = append(prune, p)
		}
	}
	return keep, prune
}

// ClusterBackupAuthority is the paged replica section for master takeover of backup
// repositories, job/schedule definitions, retained runs, receipts and orphan cleanups, and of
// the cluster VMs' snapshot histories. It is replicated in pages bound by
// ClusterBackupManifest. Recovery points are never in it: a promoted master lists each repository.
type ClusterBackupAuthority struct {
	Repositories     []BackupRepository      `json:"repositories,omitempty"`
	Definitions      []BackupPolicy          `json:"definitions,omitempty"`
	History          []BackupRun             `json:"history,omitempty"`
	MetadataReceipts []BackupMetadataReceipt `json:"metadata_receipts,omitempty"`
	OrphanCleanups   []BackupOrphanCleanup   `json:"orphan_cleanups,omitempty"`
	// SnapshotHistories and SnapshotHistoryItems are the cluster VMs' snapshot history manifests
	// and the items they name; a VM record binds its manifest by digest.
	SnapshotHistories    []ClusterVMSnapshotHistory     `json:"snapshot_histories,omitempty"`
	SnapshotHistoryItems []ClusterVMSnapshotHistoryBlob `json:"snapshot_history_items,omitempty"`
	// SnapshotPolicies are the cluster's scheduled-snapshot definitions.
	SnapshotPolicies []SnapshotPolicy `json:"snapshot_policies,omitempty"`
	// NICRefusals retain delayed-request replay fences without growing the signed root.
	NICRefusals []ClusterNICRefusal `json:"nic_refusals,omitempty"`
	// Compact refs are for observation only; derived from Definitions/History.
	Policies []BackupPolicyRef `json:"policies,omitempty"`
	Runs     []BackupRunRef    `json:"runs,omitempty"`
}

const ClusterBackupPageLimit = 256 << 10
const ClusterBackupBundleLimit = 64 << 20

// Core refuses more repositories or policies than these.
const (
	ClusterBackupMaxRepositories = 256
	ClusterBackupMaxDefinitions  = 1000
)

// ClusterBackupManifest binds every byte of a paged authority to the signed replica.
type ClusterBackupManifest struct {
	SHA256           string `json:"sha256"`
	PageCount        int    `json:"page_count"`
	TotalBytes       int    `json:"total_bytes"`
	Repositories     int    `json:"repositories"`
	Definitions      int    `json:"definitions"`
	History          int    `json:"history"`
	MetadataReceipts int    `json:"metadata_receipts"`
	OrphanCleanups   int    `json:"orphan_cleanups"`
	// Omitted while zero, so an authority without snapshot histories keeps its digest.
	SnapshotHistories        int `json:"snapshot_histories,omitempty"`
	SnapshotHistoryItems     int `json:"snapshot_history_items,omitempty"`
	SnapshotPolicies         int `json:"snapshot_policies,omitempty"`
	NICRefusals              int `json:"nic_refusals,omitempty"`
	NICRefusalHistoryVersion int `json:"nic_refusal_history_version,omitempty"`
}

func (m ClusterBackupManifest) Valid() error {
	if !lowerSHA256(m.SHA256) || m.TotalBytes <= 0 ||
		m.Repositories < 0 || m.Repositories > ClusterBackupMaxRepositories || m.Definitions < 0 || m.Definitions > ClusterBackupMaxDefinitions ||
		m.History < 0 || m.MetadataReceipts < 0 || m.OrphanCleanups < 0 || m.SnapshotHistories < 0 || m.SnapshotHistoryItems < 0 || m.SnapshotPolicies < 0 || m.SnapshotPolicies > ClusterSnapshotMaxPolicies || m.NICRefusals < 0 ||
		m.PageCount <= 0 || m.PageCount > m.TotalBytes/5+1 || m.TotalBytes/m.PageCount > ClusterBackupPageLimit ||
		(m.TotalBytes/m.PageCount == ClusterBackupPageLimit && m.TotalBytes%m.PageCount != 0) {
		return errors.New("backup authority manifest exceeds bound or is invalid")
	}
	if m.NICRefusals == 0 && m.NICRefusalHistoryVersion != 0 || m.NICRefusals > 0 && m.NICRefusalHistoryVersion != ClusterNICRefusalHistoryVersion {
		return errors.New("backup authority NIC refusal history version is invalid")
	}
	// Retained records are uncapped, but each is a frame of at least five bytes, so a
	// manifest cannot claim more records than its bytes can hold.
	room := m.TotalBytes / 5
	for _, count := range []int{m.Repositories, m.Definitions, m.History, m.MetadataReceipts, m.OrphanCleanups, m.SnapshotHistories, m.SnapshotHistoryItems, m.SnapshotPolicies, m.NICRefusals} {
		if count > room {
			return errors.New("backup authority manifest exceeds bound or is invalid")
		}
		room -= count
	}
	return nil
}

// BackupPolicyRef is a compact committed policy/schedule reference for observation.
type BackupPolicyRef struct {
	ID         string    `json:"id"`
	ScheduleID string    `json:"schedule_id"`
	Revision   uint64    `json:"revision"`
	Enabled    bool      `json:"enabled"`
	Paused     bool      `json:"paused"`
	Name       string    `json:"name"`
	UpdatedAt  time.Time `json:"updated_at,omitempty"`
}

// DeleteBackupPolicyRequest removes a backup policy definition from the cluster master.
// Confirmation is the policy name. Recovery points, run history and repository data are kept.
type DeleteBackupPolicyRequest struct {
	PolicyID     string `json:"policy_id"`
	Confirmation string `json:"confirmation"`
}

func (r DeleteBackupPolicyRequest) Valid() error {
	if !ValidSnapshotOperationID(r.PolicyID) || len(r.Confirmation) > 256 {
		return errors.New("delete backup policy request is invalid")
	}
	return nil
}

// BackupRunRef is a compact committed or unresolved run reference for observation.
type BackupRunRef struct {
	OperationID  string    `json:"operation_id"`
	OccurrenceID string    `json:"occurrence_id,omitempty"`
	Kind         string    `json:"kind"`
	Status       string    `json:"status"`
	PolicyID     string    `json:"policy_id,omitempty"`
	VMID         string    `json:"vm_id,omitempty"`
	UpdatedAt    time.Time `json:"updated_at,omitempty"`
}

func (a ClusterBackupAuthority) Valid() error {
	if len(a.Repositories) > ClusterBackupMaxRepositories || len(a.Definitions) > ClusterBackupMaxDefinitions || len(a.Policies) > ClusterBackupMaxDefinitions {
		return errors.New("backup authority exceeds bound")
	}
	seenRepo, seenDef, seenHist := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, repo := range a.Repositories {
		if repo.Valid() != nil || seenRepo[repo.ID] {
			return errors.New("backup authority repository is invalid")
		}
		seenRepo[repo.ID] = true
	}
	for _, p := range a.Definitions {
		if p.Valid() != nil || seenDef[p.ID] {
			return errors.New("backup authority policy definition is invalid")
		}
		seenDef[p.ID] = true
	}
	for _, r := range a.History {
		if r.Valid() != nil || seenHist[r.OperationID] {
			return errors.New("backup authority run history is invalid")
		}
		seenHist[r.OperationID] = true
	}
	seenReceipt := map[string]bool{}
	for _, receipt := range a.MetadataReceipts {
		if receipt.Valid() != nil || seenReceipt[receipt.OperationID] {
			return errors.New("backup authority metadata receipt is invalid")
		}
		seenReceipt[receipt.OperationID] = true
	}
	seenCleanup := map[string]bool{}
	for _, cleanup := range a.OrphanCleanups {
		if cleanup.Valid() != nil || seenCleanup[cleanup.OperationID] {
			return errors.New("backup authority orphan cleanup is invalid")
		}
		seenCleanup[cleanup.OperationID] = true
	}
	seenHistory := map[string]bool{}
	for _, history := range a.SnapshotHistories {
		binding, err := history.Binding()
		if err != nil || seenHistory[binding.SHA256] {
			return errors.New("backup authority snapshot history is invalid")
		}
		seenHistory[binding.SHA256] = true
	}
	seenItem := map[string]bool{}
	for _, item := range a.SnapshotHistoryItems {
		if item.Valid() != nil || seenItem[item.SHA256] {
			return errors.New("backup authority snapshot history item is invalid")
		}
		seenItem[item.SHA256] = true
	}
	seenSnapshotPolicy := map[string]bool{}
	if len(a.SnapshotPolicies) > ClusterSnapshotMaxPolicies {
		return errors.New("backup authority exceeds bound")
	}
	for _, p := range a.SnapshotPolicies {
		if p.Valid() != nil || seenSnapshotPolicy[p.ID] {
			return errors.New("backup authority snapshot policy is invalid")
		}
		seenSnapshotPolicy[p.ID] = true
	}
	seenNICRefusal := map[string]bool{}
	for _, receipt := range a.NICRefusals {
		if receipt.Valid() != nil || seenNICRefusal[receipt.OperationID] {
			return errors.New("backup authority NIC refusal receipt is invalid")
		}
		seenNICRefusal[receipt.OperationID] = true
	}
	seenP, seenR := map[string]bool{}, map[string]bool{}
	for _, p := range a.Policies {
		if !ValidSnapshotOperationID(p.ID) || !ValidSnapshotOperationID(p.ScheduleID) || p.Revision == 0 || seenP[p.ID] {
			return errors.New("backup policy ref is invalid")
		}
		seenP[p.ID] = true
	}
	for _, r := range a.Runs {
		if !ValidSnapshotOperationID(r.OperationID) || r.Kind == "" || r.Status == "" || seenR[r.OperationID] {
			return errors.New("backup run ref is invalid")
		}
		if r.OccurrenceID != "" && !ValidSnapshotOperationID(r.OccurrenceID) {
			return errors.New("backup run occurrence ref is invalid")
		}
		seenR[r.OperationID] = true
	}
	return nil
}

// EffectiveRetention returns the per-VM retention or the policy default.
func (p BackupPolicy) EffectiveRetention(vmID string) BackupRetention {
	for _, o := range p.Overrides {
		if o.VMID == vmID && o.Retention != nil {
			return *o.Retention
		}
	}
	return p.Retention
}

func (p BackupPolicy) EffectiveCaptureMode(vmID string) string {
	for _, o := range p.Overrides {
		if o.VMID == vmID && o.CaptureMode != "" {
			return o.CaptureMode
		}
	}
	return p.CaptureMode
}

// EffectiveAppRetention returns the application's retention or the policy default.
func (p BackupPolicy) EffectiveAppRetention(appID string) BackupRetention {
	for _, a := range p.Apps {
		if a.AppID == appID && a.Retention != nil {
			return *a.Retention
		}
	}
	return p.Retention
}

// EffectiveAppCaptureMode returns the application's capture mode or the policy default.
func (p BackupPolicy) EffectiveAppCaptureMode(appID string) string {
	for _, a := range p.Apps {
		if a.AppID == appID && a.CaptureMode != "" {
			return a.CaptureMode
		}
	}
	return p.CaptureMode
}
