// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"log"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// backupListing is this host's latest walk of one repository: the master's, or a member's made
// when it answers the catalogue. It is a cache on this host only: it is never replicated, and a
// promoted master lists the repository again.
type backupListing struct {
	RepositoryID string                         `json:"repository_id"`
	ListedAt     time.Time                      `json:"listed_at"`
	Incomplete   bool                           `json:"incomplete,omitempty"`
	Points       []protocol.BackupRecoveryPoint `json:"points"`
}

var errBackupListingIncomplete = backupRefusal("the repository could not be listed completely; no backup is deleted until it can be")

var errBackupNotListed = backupRefusal("the backup is not in the repository's last listing; refresh the repository and try again")

// backupListingMu guards the listing files and backupListingWalks, which records, per file,
// the edits made while a walk is under way so the walk applies them before it saves.
var (
	backupListingMu    sync.Mutex
	backupListingWalks = map[string]*listingWalks{}
)

type listingWalks struct {
	running        int
	started, saved uint64
	edits          []func([]protocol.BackupRecoveryPoint) []protocol.BackupRecoveryPoint
}

func backupListingPath(s *Store, repositoryID string) string {
	return filepath.Join(s.dir, "backup-listings", repositoryID+".json")
}

// refreshBackupListing walks the repository and keeps the result as its listing. An own point
// that a successful run published and the repository no longer holds is listed as missing.
func (s *Store) refreshBackupListing(ctx context.Context, repositoryID string) (backupListing, error) {
	repo, err := GetClusterBackupRepository(s, repositoryID)
	if err != nil {
		return backupListing{}, err
	}
	backend, err := openBackupRepositoryStorage(s, repo)
	if err != nil {
		return backupListing{}, err
	}
	return s.listBackupRepository(ctx, backend, repositoryID)
}

// listBackupRepository is refreshBackupListing through an open backend.
func (s *Store) listBackupRepository(ctx context.Context, backend backupRepositoryStorage, repositoryID string) (backupListing, error) {
	file := backupListingPath(s, repositoryID)
	backupListingMu.Lock()
	walks := backupListingWalks[file]
	if walks == nil {
		walks = &listingWalks{}
		backupListingWalks[file] = walks
	}
	walks.running++
	walks.started++
	order := walks.started
	first := len(walks.edits)
	backupListingMu.Unlock()
	defer func() {
		backupListingMu.Lock()
		if walks.running--; walks.running == 0 {
			delete(backupListingWalks, file)
		}
		backupListingMu.Unlock()
	}()
	listing, err := s.scanBackupListing(ctx, backend, repositoryID)
	if err != nil {
		return backupListing{}, err
	}
	backupListingMu.Lock()
	defer backupListingMu.Unlock()
	// A refresh after consolidation may already have replaced the ancestry
	// this scan observed before the parent disappeared.
	if order < walks.saved {
		if current, ok := readBackupListing(s, repositoryID); ok {
			return current, nil
		}
		return backupListing{}, errBackupListingIncomplete
	}
	for _, edit := range walks.edits[first:] {
		listing.Points = edit(listing.Points)
	}
	if err := writeBackupListing(s, listing); err != nil {
		return listing, err
	}
	walks.saved = order
	return listing, nil
}

// scanBackupListing also lets a restore preview on a member read a point
// listed by the master without changing the member's own listing.
func (s *Store) scanBackupListing(ctx context.Context, backend backupRepositoryStorage, repositoryID string) (backupListing, error) {
	scan, err := scanBackupRepository(ctx, s, backend, repositoryID)
	if err != nil {
		return backupListing{}, err
	}
	listing := backupListing{RepositoryID: repositoryID, ListedAt: time.Now().UTC(), Incomplete: scan.Incomplete, Points: scan.Points}
	recovered := recoveredVMSources(s)
	byPath := map[string]*protocol.BackupRecoveryPoint{}
	for i := range listing.Points {
		point := &listing.Points[i]
		point.Own = point.ClusterID == s.State.ClusterID || point.SourceVMID != "" && recovered[point.SourceVMID] == point.ClusterID
		byPath[point.Path] = point
	}
	// Process parents first. Stored depths are immutable, but the chain
	// presented to operators starts at the most recent consolidated base.
	ordered := slices.Collect(maps.Values(byPath))
	slices.SortFunc(ordered, func(a, b *protocol.BackupRecoveryPoint) int { return cmp.Compare(a.Chain.Depth, b.Chain.Depth) })
	for _, point := range ordered {
		if point.Chain.ParentID == "" || point.Unrestorable != "" {
			continue
		}
		parent := byPath[path.Join(path.Dir(point.Path), point.Chain.ParentID)]
		if parent != nil {
			if parent.Chain.RootID == "" || parent.Chain.Depth >= point.Chain.Depth || parent.SourceVMID != point.SourceVMID || parent.ClusterID != point.ClusterID || parent.PolicyID != point.PolicyID {
				point.Unrestorable = "parent damaged"
				continue
			}
			switch parent.Unrestorable {
			case "":
				point.Chain.RootID, point.Chain.Depth = parent.Chain.RootID, parent.Chain.Depth+1
			case "parent missing":
				point.Unrestorable = "parent missing"
			default:
				point.Unrestorable = "parent damaged"
			}
			continue
		}
		point.Unrestorable = "parent missing"
	}
	// Only the master records that retention deleted a point, so a member marks a point missing
	// only from its replica of the master's history.
	runs, complete, err := clusterBackupHistory(s)
	if err != nil {
		return backupListing{}, err
	}
	if !listing.Incomplete && complete {
		for _, run := range runs {
			if run.RepositoryID == repositoryID && backupRunPublishes(run) && run.Status == "succeeded" && run.ManifestSHA256 != "" &&
				!run.PointDeleted && byPath[run.PointPath] == nil {
				listing.Points = append(listing.Points, missingBackupPoint(run))
			}
		}
	}
	return listing, nil
}

// missingBackupPoint is the listing entry of the point a successful run published.
func missingBackupPoint(run protocol.BackupRun) protocol.BackupRecoveryPoint {
	point := protocol.BackupRecoveryPoint{ID: run.RecoveryPointID, RepositoryID: run.RepositoryID, ClusterID: run.ClusterID,
		Path: run.PointPath, SourceVMID: run.VMID, CapturedAt: run.CreatedAt, ManifestSHA256: run.ManifestSHA256,
		PolicyID: run.PolicyID, Own: true, Missing: true}
	if run.AppID != "" {
		point.SourceKind, point.SourceAppID, point.SourceAppName = protocol.BackupSourceApp, run.AppID, run.AppID
	}
	return point
}

// recoveredVMSources maps each VM guided recovery brought to this cluster to the cluster it
// came from.
func recoveredVMSources(s *Store) map[string]string {
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	state, err := loadClusterVMs(s)
	sources := map[string]string{}
	if err != nil {
		return sources
	}
	for id, record := range state.VMs {
		if record.SourceClusterID != "" {
			sources[id] = record.SourceClusterID
		}
	}
	return sources
}

// readableBackupRepositories are the cluster's repositories as this host knows them: the
// master's list on the master; on a member the registrations in its verified replica, or with
// none its own. Only the master probes health, so a member reports it unknown.
func readableBackupRepositories(s *Store) ([]protocol.BackupRepository, error) {
	membership, err := Membership(s)
	if err != nil {
		return nil, ErrBackupUnavailable
	}
	if membership.MasterHostID == s.State.HostID {
		return ListClusterBackupRepositories(s)
	}
	var repos []protocol.BackupRepository
	found, err := walkReplicaBackupAuthority(s, membership, func(page *protocol.ClusterBackupAuthority) error {
		repos = append(repos, page.Repositories...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !found {
		state, err := loadClusterBackupRepositories(s)
		if err != nil {
			return nil, err
		}
		repos = slices.Collect(maps.Values(state.Repositories))
	}
	repos = slices.DeleteFunc(repos, func(repo protocol.BackupRepository) bool { return repo.ClusterID != membership.ClusterID })
	for i := range repos {
		repos[i].Health.Status, repos[i].MemberAccess = "unknown", nil
	}
	slices.SortFunc(repos, func(x, y protocol.BackupRepository) int { return strings.Compare(x.ID, y.ID) })
	return repos, nil
}

// memberListings are the repositories a member is listing now, by listing file, with when each
// walk started.
var memberListings sync.Map

// memberListingWait bounds how long a catalogue page waits for the listings it starts, so the
// first read after the master stops shows the repositories as they are rather than an old cache.
var memberListingWait = 3 * time.Second

// listStaleRepositories starts, on a member, one background listing of each repository whose
// listing here is missing or older than backupHealthInterval, adopting the replica's registration
// of one this host has not used. It returns a channel closed once those walks end, or nil when it
// started none. The master keeps its own listings current.
func listStaleRepositories(s *Store, repos []protocol.BackupRepository) <-chan struct{} {
	if masterBackupCluster(s, "") == nil {
		return nil
	}
	var walks sync.WaitGroup
	walking := false
	for _, repo := range repos {
		if listing, ok := s.backupListing(repo.ID); ok && time.Since(listing.ListedAt) < backupHealthInterval {
			continue
		}
		file, started := backupListingPath(s, repo.ID), time.Now()
		// A walk stuck on a mount that hung after it answered never returns; past its deadline it
		// no longer holds the repository's listing back.
		if running, ok := memberListings.LoadOrStore(file, started); ok &&
			(time.Since(running.(time.Time)) < backupSweepTimeout || !memberListings.CompareAndSwap(file, running, started)) {
			continue
		}
		walks.Add(1)
		walking = true
		go func() {
			defer walks.Done()
			defer memberListings.CompareAndDelete(file, started)
			ctx, cancel := context.WithTimeout(context.Background(), backupSweepTimeout)
			defer cancel()
			// The walk stops when Core does.
			if runner, ok := storeRunners.Load(s.dir); ok {
				go func() {
					select {
					case <-runner.(*storeRunnerRegistration).done:
						cancel()
					case <-ctx.Done():
					}
				}()
			}
			ctx, release, err := vmhost.WithBondStorageConsumer(ctx, s.dir)
			if err == nil {
				defer release()
				if _, _, err = answeringBackupRepository(ctx, s, repo.ID); err == nil {
					_, err = s.refreshBackupListing(ctx, repo.ID)
				}
			}
			if err != nil {
				log.Printf("backup repository %s could not be listed on this host: %v", repo.ID, err)
			}
		}()
	}
	if !walking {
		return nil
	}
	listed := make(chan struct{})
	go func() { walks.Wait(); close(listed) }()
	return listed
}

// writeBackupListing saves a listing. The caller holds backupListingMu.
func writeBackupListing(s *Store, listing backupListing) error {
	raw, err := json.Marshal(listing)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(backupListingPath(s, listing.RepositoryID)), 0700); err != nil {
		return err
	}
	return vmhost.AtomicWrite(backupListingPath(s, listing.RepositoryID), raw, 0600)
}

// readBackupListing reads the repository's last listing. The caller holds backupListingMu.
func readBackupListing(s *Store, repositoryID string) (backupListing, bool) {
	raw, err := os.ReadFile(backupListingPath(s, repositoryID))
	var listing backupListing
	if err != nil || json.Unmarshal(raw, &listing) != nil || listing.RepositoryID != repositoryID {
		return backupListing{}, false
	}
	return listing, true
}

// backupListing returns the repository's last listing on this host.
func (s *Store) backupListing(repositoryID string) (backupListing, bool) {
	backupListingMu.Lock()
	defer backupListingMu.Unlock()
	return readBackupListing(s, repositoryID)
}

// editListedPoints applies a change Nex made in the repository to its listing, if it has one.
func editListedPoints(s *Store, repositoryID string, edit func([]protocol.BackupRecoveryPoint) []protocol.BackupRecoveryPoint) {
	backupListingMu.Lock()
	defer backupListingMu.Unlock()
	if walks := backupListingWalks[backupListingPath(s, repositoryID)]; walks != nil {
		walks.edits = append(walks.edits, edit)
	}
	if listing, ok := readBackupListing(s, repositoryID); ok {
		listing.Points = edit(listing.Points)
		_ = writeBackupListing(s, listing)
	}
}

// dropListedPoint takes a point Nex deleted out of the repository's listing.
func dropListedPoint(s *Store, repositoryID, pointPath string) {
	editListedPoints(s, repositoryID, func(points []protocol.BackupRecoveryPoint) []protocol.BackupRecoveryPoint {
		return slices.DeleteFunc(points, func(point protocol.BackupRecoveryPoint) bool { return point.Path == pointPath })
	})
}

// addListedPoint lists a point this cluster just published.
func addListedPoint(s *Store, point protocol.BackupRecoveryPoint) {
	point.Own = true
	editListedPoints(s, point.RepositoryID, func(points []protocol.BackupRecoveryPoint) []protocol.BackupRecoveryPoint {
		points = slices.DeleteFunc(points, func(listed protocol.BackupRecoveryPoint) bool { return listed.Path == point.Path })
		if point.Chain.ParentID != "" {
			for _, parent := range points {
				if parent.Path == path.Join(path.Dir(point.Path), point.Chain.ParentID) && parent.Chain.RootID != "" {
					point.Chain.RootID, point.Chain.Depth = parent.Chain.RootID, parent.Chain.Depth+1
					break
				}
			}
		}
		return append(points, point)
	})
}

// listedBackupPoint finds a point in the repository's last listing. It never walks the
// repository: a point published since then needs a refresh.
func listedBackupPoint(s *Store, repositoryID, pointID string) (protocol.BackupRecoveryPoint, error) {
	if !protocol.ValidSnapshotOperationID(repositoryID) || !protocol.ValidSnapshotOperationID(pointID) {
		return protocol.BackupRecoveryPoint{}, ErrBackupInvalid
	}
	listing, _ := s.backupListing(repositoryID)
	return listing.point(pointID)
}

func (listing backupListing) point(pointID string) (protocol.BackupRecoveryPoint, error) {
	for _, point := range listing.Points {
		if point.ID == pointID && !point.Missing {
			return point, nil
		}
	}
	return protocol.BackupRecoveryPoint{}, errBackupNotListed
}

// statBackupPoint reads the one point at pointPath, with no walk of the repository.
func statBackupPoint(ctx context.Context, s *Store, repositoryID, pointPath string) (protocol.BackupRecoveryPoint, error) {
	repo, err := GetClusterBackupRepository(s, repositoryID)
	if err != nil {
		return protocol.BackupRecoveryPoint{}, err
	}
	backend, err := openBackupRepositoryStorage(s, repo)
	if err != nil {
		return protocol.BackupRecoveryPoint{}, err
	}
	manifest, digest, err := statBackupRestoreManifest(ctx, backend, pointPath)
	if err != nil {
		return protocol.BackupRecoveryPoint{}, err
	}
	return backupPointFromManifest(manifest, repositoryID, pointPath, digest), nil
}

// pointsInUse is the points unfinished backup and restore runs name. A run history that
// cannot be read leaves it empty: deleteListedPoint reads the runs again and refuses.
func (s *Store) pointsInUse() map[string]bool {
	runs, _ := listClusterBackupRuns(s)
	return backupPointsInUse(runs)
}

func backupPointsInUse(runs []protocol.BackupRun) map[string]bool {
	inUse := map[string]bool{}
	for _, run := range runs {
		if run.RecoveryPointID != "" && (run.Status == "pending" || run.Status == "needs_attention") {
			inUse[run.RecoveryPointID] = true
		}
	}
	return inUse
}

// backupRunPublishes reports a backup run, which publishes the point at its PointPath; a
// restore run's PointPath is the point it reads.
func backupRunPublishes(run protocol.BackupRun) bool {
	switch run.Kind {
	case protocol.BackupKindBackupNow, protocol.BackupKindScheduled, protocol.BackupKindPolicyRunNow, protocol.BackupKindAppBackupNow:
		return run.PointPath != ""
	}
	return false
}

// markBackupPointDeleted records on the run that published a point that Nex deleted it.
func markBackupPointDeleted(s *Store, repositoryID, pointPath string) error {
	runs, err := listClusterBackupRuns(s)
	if err != nil {
		return err
	}
	for _, run := range runs {
		if run.RepositoryID == repositoryID && backupRunPublishes(run) && run.PointPath == pointPath && run.Status == "succeeded" && !run.PointDeleted {
			run.PointDeleted = true
			if err := saveClusterBackupRun(s, run); err != nil {
				return err
			}
		}
	}
	return nil
}
