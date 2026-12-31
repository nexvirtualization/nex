// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const clusterBackupOrphanCleanupsDir = "backup/orphan-cleanups"

// orphanSizingBudget limits a read of the repository explorer. It must stay under the Core HTTP write
// timeout (30 s) and the Controller's relay wait (10 s).
var orphanSizingBudget = 6 * time.Second

// The cleanup record is rewritten whole, so a long plan saves every few points, not each.
const (
	orphanCheckpointPoints   = 25
	orphanCheckpointInterval = 2 * time.Second
)

// orphanView is a repository's recovery points whose VM or application is not in the master's
// inventory.
type orphanView struct {
	repo        protocol.BackupRepository
	byVM        map[string][]protocol.BackupRecoveryPoint
	byApp       map[string][]protocol.BackupRecoveryPoint
	inUse       map[string]bool // points an unfinished backup or restore run names
	busySources map[string]bool // source keys of the VMs and applications a pending run on the repository names
	warnings    []string
}

func (v orphanView) skipped(point protocol.BackupRecoveryPoint) bool {
	return v.inUse[point.ID] || v.busySources[point.SourceKey()]
}

// backupRunSourceKey is the BackupRecoveryPoint.SourceKey of what a run backs up or restores.
func backupRunSourceKey(run protocol.BackupRun) string {
	if run.AppID != "" {
		return protocol.BackupAppSourceKey(run.AppID)
	}
	return run.VMID
}

// clusterAppIDs is the master's applications, including those still being removed.
func clusterAppIDs(s *Store) (map[string]bool, error) {
	_, apps, err := clusterApps(s)
	if err != nil {
		return nil, fmt.Errorf("%w: the cluster applications cannot be read", ErrBackupConflict)
	}
	ids := map[string]bool{}
	for _, app := range apps.Applications {
		ids[app.ID] = true
	}
	for _, removal := range apps.Removals {
		ids[removal.Application.ID] = true
	}
	return ids, nil
}

// clusterVMIDs is the master's durable VM inventory. A host that is offline still has its VMs
// here, so an outage never makes a VM look absent; a missing inventory is not evidence of
// absence either, so it is refused.
func clusterVMIDs(s *Store) (map[string]bool, error) {
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	if _, err := os.Stat(clusterVMFile(s)); err != nil {
		return nil, fmt.Errorf("%w: the cluster VM inventory is not available on this host", ErrBackupConflict)
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		return nil, fmt.Errorf("%w: the cluster VM inventory cannot be read", ErrBackupConflict)
	}
	ids := make(map[string]bool, len(state.VMs))
	for id := range state.VMs {
		ids[id] = true
	}
	return ids, nil
}

func viewBackupOrphans(ctx context.Context, s *Store, repositoryID string, listed *backupListing) (orphanView, error) {
	view, policies, points, err := snapshotBackupOrphans(ctx, s, repositoryID, listed)
	if err != nil {
		return orphanView{}, err
	}
	// The inventory is read after the listing, so a VM created and backed up in between is
	// never reported as an orphan. It is read outside the authority lock, which clusterVMMu
	// must not be taken under.
	vms, err := clusterVMIDs(s)
	if err != nil {
		return orphanView{}, err
	}
	apps, err := clusterAppIDs(s)
	if err != nil {
		return orphanView{}, err
	}
	for _, policy := range policies {
		for _, id := range policy.VMIDs {
			if policy.RepositoryID == repositoryID && !vms[id] {
				view.warnings = append(view.warnings, fmt.Sprintf("backup job %q still lists VM %s, which is not in the cluster", policy.Name, id))
			}
		}
		for _, app := range policy.Apps {
			if policy.RepositoryID == repositoryID && !apps[app.AppID] {
				view.warnings = append(view.warnings, fmt.Sprintf("backup job %q still lists application %s, which is not in the cluster", policy.Name, app.AppID))
			}
		}
	}
	sort.Strings(view.warnings)
	// Another cluster's points are never this cluster's orphans.
	for _, point := range points {
		if !point.Own || point.Missing {
			continue
		}
		switch {
		case point.SourceKind == protocol.BackupSourceApp && !apps[point.SourceAppID]:
			view.byApp[point.SourceAppID] = append(view.byApp[point.SourceAppID], point)
		case point.SourceKind == "" && !vms[point.SourceVMID]:
			view.byVM[point.SourceVMID] = append(view.byVM[point.SourceVMID], point)
		}
	}
	return view, nil
}

// snapshotBackupOrphans reads the repository's busy state and the points of listed, the fresh
// listing a cleanup made, or else of the repository's last listing.
func snapshotBackupOrphans(ctx context.Context, s *Store, repositoryID string, listed *backupListing) (orphanView, map[string]protocol.BackupPolicy, []protocol.BackupRecoveryPoint, error) {
	if err := orphanAuthority(s); err != nil {
		return orphanView{}, nil, nil, err
	}
	var listing backupListing
	var ok bool
	if listed != nil {
		listing = *listed
	} else if listing, ok = s.backupListing(repositoryID); !ok {
		var err error
		if listing, err = s.refreshBackupListing(ctx, repositoryID); err != nil {
			return orphanView{}, nil, nil, err
		}
	}
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	repos, err := loadClusterBackupRepositories(s)
	if err != nil {
		return orphanView{}, nil, nil, err
	}
	view := orphanView{byVM: map[string][]protocol.BackupRecoveryPoint{}, byApp: map[string][]protocol.BackupRecoveryPoint{},
		busySources: map[string]bool{}}
	if view.repo, ok = repos.Repositories[repositoryID]; !ok {
		return orphanView{}, nil, nil, ErrBackupRepoNotFound
	}
	runs, err := listClusterBackupRuns(s)
	if err != nil {
		return orphanView{}, nil, nil, err
	}
	view.inUse = backupPointsInUse(runs)
	for _, run := range runs {
		if run.RepositoryID == repositoryID && run.Status == "pending" {
			view.busySources[backupRunSourceKey(run)] = true
		}
	}
	policies, err := loadClusterBackupPolicies(s)
	if err != nil {
		return orphanView{}, nil, nil, err
	}
	return view, policies.Policies, listing.Points, nil
}

// queryBackupOrphans is read-only. Sizes come from the listing, which has them from the points' manifests.
func queryBackupOrphans(ctx context.Context, s *Store, repositoryID string) (protocol.BackupOrphanQuery, error) {
	if !protocol.ValidSnapshotOperationID(repositoryID) {
		return protocol.BackupOrphanQuery{}, ErrBackupInvalid
	}
	view, err := viewBackupOrphans(ctx, s, repositoryID, nil)
	if err != nil {
		return protocol.BackupOrphanQuery{}, err
	}
	out := protocol.BackupOrphanQuery{RepositoryID: repositoryID, Groups: []protocol.BackupOrphanGroup{}, Warnings: view.warnings}
	add := func(group protocol.BackupOrphanGroup, points []protocol.BackupRecoveryPoint) {
		group.RecoveryPoints, group.Oldest, group.Newest = len(points), points[0].CapturedAt, points[0].CapturedAt
		for _, point := range points {
			if point.Protected {
				group.ProtectedPoints++
			}
			if view.skipped(point) {
				group.InUse = true
			}
			if point.CapturedAt.Before(group.Oldest) {
				group.Oldest = point.CapturedAt
			}
			if !point.CapturedAt.Before(group.Newest) {
				group.Newest, group.VMName, group.AppName = point.CapturedAt, point.SourceVMName, point.SourceAppName
			}
			if point.SizeBytes == 0 {
				group.SizeUnknownPoints++
			}
			group.SizeBytes += point.SizeBytes
		}
		out.Groups = append(out.Groups, group)
	}
	for vmID, points := range view.byVM {
		add(protocol.BackupOrphanGroup{VMID: vmID}, points)
	}
	for appID, points := range view.byApp {
		add(protocol.BackupOrphanGroup{AppID: appID}, points)
	}
	// VMs first, then applications.
	sort.Slice(out.Groups, func(i, j int) bool {
		return cmp.Or(strings.Compare(out.Groups[i].AppID, out.Groups[j].AppID), strings.Compare(out.Groups[i].VMID, out.Groups[j].VMID)) < 0
	})
	return out, nil
}

// orphanAuthority is checked before every delete, so a cleanup that outlives the cluster's
// authority (or is resumed on a deposed host) stops instead of deleting.
func orphanAuthority(s *Store) error {
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	if err := masterBackupCluster(s, s.State.ClusterID); err != nil {
		return err
	}
	return requireClusterAuthorityWritable(s)
}

func orphanCleanupsPath(s *Store) string {
	return filepath.Join(clusterBackupStoreDir(s), clusterBackupOrphanCleanupsDir)
}

func orphanCleanupPath(s *Store, operationID string) string {
	return filepath.Join(orphanCleanupsPath(s), operationID+".json")
}

func listOrphanCleanups(s *Store) ([]protocol.BackupOrphanCleanup, error) {
	entries, err := os.ReadDir(orphanCleanupsPath(s))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var cleanups []protocol.BackupOrphanCleanup
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		cleanup, err := loadOrphanCleanup(s, strings.TrimSuffix(entry.Name(), ".json"))
		if err != nil {
			return nil, err
		}
		cleanups = append(cleanups, cleanup)
	}
	return cleanups, nil
}

// Foreign selections can disappear from the list before the backend finishes deleting them.
// Recover the original command from its bound cleanup and matching pending receipt.
func pendingForeignBackupCleanups(s *Store) ([]protocol.Command, error) {
	if orphanAuthority(s) != nil {
		return nil, nil
	}
	cleanups, err := listOrphanCleanups(s)
	if err != nil {
		return nil, err
	}
	var commands []protocol.Command
	for _, cleanup := range cleanups {
		if cleanup.Repository == nil || len(cleanup.Request.RecoveryPointIDs) == 0 || !slices.ContainsFunc(cleanup.Points, func(p protocol.BackupOrphanPointResult) bool {
			return p.ClusterID != s.State.ClusterID
		}) {
			continue
		}
		cmd := protocol.Command{OperationID: cleanup.OperationID, Kind: "backup-orphan-cleanup", OrphanCleanup: &cleanup.Request}
		receipt, err := loadClusterBackupMetadataReceipt(s, cmd.OperationID)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		intent, err := backupMetadataIntent(cmd)
		if err == nil && receipt.Kind == cmd.Kind && receipt.IntentSHA256 == intent && receipt.Status == "pending" {
			commands = append(commands, cmd)
		}
	}
	return commands, nil
}

func loadOrphanCleanup(s *Store, operationID string) (protocol.BackupOrphanCleanup, error) {
	var rec protocol.BackupOrphanCleanup
	raw, err := os.ReadFile(orphanCleanupPath(s, operationID))
	if err != nil {
		return rec, err
	}
	if json.Unmarshal(raw, &rec) != nil || rec.OperationID != operationID || rec.Valid() != nil {
		return rec, errors.New("orphaned backup cleanup record is corrupt")
	}
	return rec, nil
}

func saveOrphanCleanup(s *Store, rec protocol.BackupOrphanCleanup) error {
	rec.UpdatedAt = time.Now().UTC()
	// The record is replicated in the cluster authority; one the authority refuses would stop
	// every later publication, so it is never written.
	if err := rec.Valid(); err != nil {
		return err
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	// Capture and page staging hold this lock to keep the backup root stable.
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	if err := os.MkdirAll(filepath.Dir(orphanCleanupPath(s, rec.OperationID)), 0700); err != nil {
		return err
	}
	return vmhost.AtomicWrite(orphanCleanupPath(s, rec.OperationID), raw, 0600)
}

// planOrphanCleanup re-checks the confirmed selection against the master's current state and
// records which points will be deleted and which are skipped, before anything is deleted. It
// plans from listing, the fresh complete listing the cleanup made.
func planOrphanCleanup(ctx context.Context, s *Store, operationID string, req protocol.OrphanCleanupRequest, listing backupListing) (protocol.BackupOrphanCleanup, error) {
	rec := protocol.BackupOrphanCleanup{OperationID: operationID, Request: req, Status: "running", Points: []protocol.BackupOrphanPointResult{}}
	if want := protocol.OrphanCleanupConfirmation(req.RecoveryPoints, req.ProtectedPoints, req.IncludeProtected); req.Confirmation != want {
		return rec, backupRefusal(fmt.Sprintf("type %q to confirm", want))
	}
	var view orphanView
	var selected []protocol.BackupRecoveryPoint
	var err error
	if len(req.RecoveryPointIDs) > 0 {
		view, selected, err = selectBackupPoints(ctx, s, req, listing)
	} else {
		view, selected, err = selectOrphanedPoints(ctx, s, req, listing)
	}
	if err != nil {
		return rec, err
	}
	if view.busySources[""] {
		return rec, backupRefusal("a restore is running on this repository; wait for it to finish")
	}
	rec.Repository = &view.repo
	protected := 0
	for _, point := range selected {
		result := protocol.BackupOrphanPointResult{RecoveryPointID: point.ID, Path: point.Path,
			ClusterID: point.ClusterID, ManifestSHA256: point.ManifestSHA256, Protected: point.Protected, VMID: point.SourceVMID, AppID: point.SourceAppID, Status: "pending"}
		if point.Protected {
			protected++
			if !req.IncludeProtected {
				result.Status, result.Reason = "skipped", "protected"
			}
		}
		if view.skipped(point) {
			result.Status, result.Reason = "skipped", "in use by an unfinished backup or restore"
		}
		rec.Points = append(rec.Points, result)
	}
	if len(req.RecoveryPointIDs) > 0 && protected != req.ProtectedPoints {
		return rec, backupRefusal(fmt.Sprintf("%d of these backups are protected now, not the %d confirmed; review and confirm again", protected, req.ProtectedPoints))
	}
	if len(selected) != req.RecoveryPoints || protected != req.ProtectedPoints {
		return rec, backupRefusal(fmt.Sprintf("these VMs now hold %d orphaned backups (%d protected), not the %d (%d protected) confirmed; review and confirm again",
			len(selected), protected, req.RecoveryPoints, req.ProtectedPoints))
	}
	return rec, saveOrphanCleanup(s, rec)
}

// selectOrphanedPoints is every point of the chosen VMs that are missing from the cluster, newest first per VM.
func selectOrphanedPoints(ctx context.Context, s *Store, req protocol.OrphanCleanupRequest, listing backupListing) (orphanView, []protocol.BackupRecoveryPoint, error) {
	view, err := viewBackupOrphans(ctx, s, req.RepositoryID, &listing)
	if err != nil {
		return view, nil, err
	}
	var selected []protocol.BackupRecoveryPoint
	for _, vmID := range req.VMIDs {
		points := view.byVM[vmID]
		if len(points) == 0 {
			return view, nil, backupRefusal(fmt.Sprintf("VM %s has no orphaned backups in this repository now; review and confirm again", vmID))
		}
		sort.Slice(points, func(i, j int) bool { return points[i].CapturedAt.After(points[j].CapturedAt) })
		selected = append(selected, points...)
	}
	return view, selected, nil
}

// selectBackupPoints selects exact listed backups, regardless of their origin.
func selectBackupPoints(ctx context.Context, s *Store, req protocol.OrphanCleanupRequest, listing backupListing) (orphanView, []protocol.BackupRecoveryPoint, error) {
	view, _, points, err := snapshotBackupOrphans(ctx, s, req.RepositoryID, &listing)
	if err != nil {
		return view, nil, err
	}
	byID := map[string]protocol.BackupRecoveryPoint{}
	for _, point := range points {
		if !point.Missing {
			byID[point.ID] = point
		}
	}
	selected := make([]protocol.BackupRecoveryPoint, 0, len(req.RecoveryPointIDs))
	for _, id := range req.RecoveryPointIDs {
		point, ok := byID[id]
		if !ok {
			return view, nil, backupRefusal(fmt.Sprintf("backup %s is no longer in this repository; review and confirm again", id))
		}
		selected = append(selected, point)
	}
	sort.Slice(selected, func(i, j int) bool { return selected[i].CapturedAt.After(selected[j].CapturedAt) })
	return view, selected, nil
}

// cleanupBackupOrphans deletes the planned points. Its durable plan binds the exact repository
// registration and manifests, so an interrupted request cannot retarget.
func cleanupBackupOrphans(ctx context.Context, s *Store, operationID string, req protocol.OrphanCleanupRequest) (protocol.BackupOrphanCleanup, error) {
	clusterBackupRetentionMu.Lock()
	defer clusterBackupRetentionMu.Unlock()
	rec, err := loadOrphanCleanup(s, operationID)
	var listing backupListing
	if errors.Is(err, os.ErrNotExist) || err == nil && rec.Status == "running" {
		// A request that deletes does so from a fresh, complete listing.
		listed, listErr := s.refreshBackupListing(ctx, req.RepositoryID)
		if listErr == nil && listed.Incomplete {
			listErr = errBackupListingIncomplete
		}
		if listErr != nil {
			return rec, listErr
		}
		listing = listed
	}
	if errors.Is(err, os.ErrNotExist) {
		rec, err = planOrphanCleanup(ctx, s, operationID, req, listing)
	}
	if err != nil {
		return rec, err
	}
	if rec.Request.RepositoryID != req.RepositoryID || rec.Request.IncludeProtected != req.IncludeProtected ||
		rec.Request.Confirmation != req.Confirmation || rec.Request.RecoveryPoints != req.RecoveryPoints ||
		rec.Request.ProtectedPoints != req.ProtectedPoints || !slices.Equal(rec.Request.VMIDs, req.VMIDs) ||
		!slices.Equal(rec.Request.RecoveryPointIDs, req.RecoveryPointIDs) {
		return rec, ErrBackupConflict
	}
	if rec.Status != "running" {
		return rec, nil
	}
	ctx, release := withBackupProgress(ctx, operationID)
	defer release()
	ctx, stop := watchBackupStall(ctx, operationID, time.Now())
	defer stop()
	repo, err := GetClusterBackupRepository(s, req.RepositoryID)
	if err != nil {
		return rec, err
	}
	if rec.Repository == nil || !sameBackupRepositoryRegistration(repo, *rec.Repository) {
		return rec, backupRefusal("the registered backup destination changed; review and confirm again")
	}
	backend, err := openBackupRepositoryStorage(s, repo)
	if err != nil {
		return rec, err
	}
	// The plan is rewritten whole, so progress is checkpointed in batches. A crash repeats at
	// most one batch, and deleting an already deleted point is confirmed, not repeated.
	unsaved, lastSave := 0, time.Now()
	checkpoint := func(force bool) error {
		if unsaved == 0 || !force && unsaved < orphanCheckpointPoints && time.Since(lastSave) < orphanCheckpointInterval {
			return nil
		}
		if err := saveOrphanCleanup(s, rec); err != nil {
			return err
		}
		unsaved, lastSave = 0, time.Now()
		return nil
	}
	loopErr := func() error {
		var pending []int
		for i, point := range rec.Points {
			if point.Status == "pending" {
				pending = append(pending, i)
			}
		}
		for len(pending) > 0 {
			retry := pending[:0]
			deleted := false
			for _, i := range pending {
				if err := ctx.Err(); err != nil {
					return err
				}
				if err := orphanAuthority(s); err != nil {
					return err
				}
				result := &rec.Points[i]
				result.Reason = ""
				err := deleteOrphanedPoint(ctx, s, backend, listing, req, result)
				if errors.Is(err, errBackupHasDependent) {
					result.Reason = resultError(err.Error())
					retry = append(retry, i)
					continue
				}
				if err != nil {
					result.Reason = resultError(err.Error())
					if len(req.RecoveryPointIDs) != 0 && result.ClusterID != s.State.ClusterID {
						// A foreign point may have been hidden before the backend removed its payload.
						// Only this cleanup can resume with the saved target and manifest digest.
						if _, _, _, statErr := statListedPoint(ctx, backend, result.Path); statErr != nil {
							unsaved++
							return fmt.Errorf("could not finish deleting backup %s; retry this operation: %s", result.RecoveryPointID, result.Reason)
						}
					}
					result.Status = "failed"
				} else if result.Status == "deleted" {
					deleted = true
				}
				unsaved++
				if err := checkpoint(false); err != nil {
					return err
				}
			}
			if !deleted {
				for _, i := range retry {
					rec.Points[i].Status = "failed"
					unsaved++
				}
				break
			}
			pending = retry
		}
		return nil
	}()
	if saveErr := checkpoint(true); loopErr == nil {
		loopErr = saveErr
	}
	if loopErr != nil {
		return rec, loopErr
	}
	rec.Status = "succeeded"
	failed := 0
	for i := range rec.Points {
		result := &rec.Points[i]
		// A share can lose a delete it acknowledged when its server loses power, so a delete
		// counts only once the destination confirms the point is gone.
		if result.Status == "deleted" {
			if _, _, err := backend.StatPoint(ctx, result.Path); !errors.Is(err, os.ErrNotExist) {
				result.Status, result.Reason = "failed", "the destination could not confirm the point is gone; run the cleanup again"
			}
		}
		if result.Status == "failed" {
			failed++
		}
	}
	if failed > 0 {
		rec.Status, rec.Error = "failed", fmt.Sprintf("%d backups could not be deleted; review the individual backup results", failed)
	}
	return rec, saveOrphanCleanup(s, rec)
}

func deleteOrphanedPoint(ctx context.Context, s *Store, backend backupRepositoryStorage, listing backupListing, req protocol.OrphanCleanupRequest, result *protocol.BackupOrphanPointResult) error {
	// An orphan's VM may have been re-created since the plan; its points are then no longer
	// orphans. Chosen points are deleted whatever their VM.
	if len(req.RecoveryPointIDs) == 0 {
		vms, err := clusterVMIDs(s)
		if err != nil {
			return err
		}
		if vms[result.VMID] {
			result.Status, result.Reason = "skipped", "the VM exists again"
			return nil
		}
	}
	var point protocol.BackupRecoveryPoint
	for _, listed := range listing.Points {
		if listed.Path == result.Path && !listed.Missing {
			point = listed
		}
	}
	if point.ID == "" {
		// Deleted only when the destination confirms it.
		if _, _, err := backend.StatPoint(ctx, result.Path); errors.Is(err, os.ErrNotExist) {
			// Our regular sweep does not visit another cluster's folders. The
			// saved selection lets us finish only its interrupted deletion.
			if len(req.RecoveryPointIDs) != 0 && result.ClusterID != s.State.ClusterID {
				selected := protocol.BackupRecoveryPoint{RepositoryID: req.RepositoryID, Path: result.Path, ManifestSHA256: result.ManifestSHA256}
				if err := backend.Sweep(context.WithValue(ctx, selectedBackupPoint{}, selected), path.Dir(result.Path)); err != nil {
					return err
				}
			}
			result.Status = "deleted"
			return nil
		} else if err != nil {
			return fmt.Errorf("the destination could not confirm the point is gone: %w", err)
		}
		result.Status, result.Reason = "skipped", "not in the repository listing; refresh the repository and review again"
		return nil
	}
	if len(req.RecoveryPointIDs) != 0 {
		ctx = context.WithValue(ctx, selectedBackupPoint{}, point)
	} else if !point.Own {
		return errBackupNotOwn
	}
	if point.ClusterID != result.ClusterID || point.SourceVMID != result.VMID || point.SourceAppID != result.AppID ||
		point.ManifestSHA256 != result.ManifestSHA256 || point.Protected != result.Protected {
		return backupRefusal("the selected backup changed; review and confirm again")
	}
	err := deleteListedPoint(ctx, s, backend, point, req.IncludeProtected)
	if errors.Is(err, errBackupHasDependent) && len(req.RecoveryPointIDs) != 0 && point.ClusterID == s.State.ClusterID && point.PolicyID == "" {
		// Only confirmed manual deletions may replace a retained child's
		// dependency. Selected children are deleted first by the retry loop.
		bases := map[string]string{}
		for _, child := range listing.Points {
			if child.Chain.ParentID != point.ID || path.Dir(child.Path) != path.Dir(point.Path) ||
				child.ClusterID != point.ClusterID || child.PolicyID != "" || child.Unrestorable != "" ||
				child.Missing || slices.Contains(req.RecoveryPointIDs, child.ID) {
				continue
			}
			digest, mergeErr := rollBackupBase(ctx, s, backend, child)
			if mergeErr != nil {
				return fmt.Errorf("backup is required by %s: consolidation failed: %w", child.ID, mergeErr)
			}
			bases[path.Join(child.Path, child.ManifestSHA256, child.ID)] = digest
		}
		if len(bases) > 0 {
			err = deleteBackupWithBases(ctx, s, backend, point, req.IncludeProtected, bases)
			if err == nil {
				if _, refreshErr := s.listBackupRepository(ctx, backend, req.RepositoryID); refreshErr != nil {
					requestBackupHealthPass(s)
				}
			}
		}
	}
	if errors.Is(err, errBackupPointBusy) {
		result.Status, result.Reason = "skipped", err.Error()
		return nil
	}
	if err != nil {
		return err
	}
	result.Status = "deleted"
	return nil
}

// serveBackupOrphans answers the Controller's read-only queries: the orphans of a repository, or
// the record of one cleanup.
func serveBackupOrphans(w http.ResponseWriter, r *http.Request, s *Store) {
	if s == nil {
		http.Error(w, "backup history unavailable", http.StatusServiceUnavailable)
		return
	}
	var value any
	var err error
	if id := r.URL.Query().Get("request_id"); id != "" {
		if !protocol.ValidSnapshotOperationID(id) {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		value, err = loadOrphanCleanup(s, id)
	} else {
		value, err = queryBackupOrphans(r.Context(), s, r.URL.Query().Get("repository_id"))
	}
	switch {
	case errors.Is(err, os.ErrNotExist), errors.Is(err, ErrBackupRepoNotFound):
		http.Error(w, "not found", http.StatusNotFound)
	case errors.Is(err, ErrBackupInvalid):
		http.Error(w, "invalid request", http.StatusBadRequest)
	case errors.Is(err, ErrBackupConflict):
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
	case err != nil:
		http.Error(w, "cluster master required", http.StatusServiceUnavailable)
	default:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(value)
	}
}
