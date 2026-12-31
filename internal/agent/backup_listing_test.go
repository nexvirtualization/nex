// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// listingLab is a master of cluster-1 with one NFS repository over a local folder.
type listingLab struct {
	t     *testing.T
	s     *Store
	repo  protocol.BackupRepository
	mount string
}

func newListingLab(t *testing.T) *listingLab {
	t.Helper()
	s := seedBackupMaster(t)
	mount := t.TempDir()
	repo, err := upsertTestBackupRepository(s, protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &listingLab{t: t, s: s, repo: repo, mount: mount}
}

// unreadablePoint leaves a point of this cluster whose manifest does not parse, so the walk is
// incomplete, and returns its folder. A folder made unreadable would not do: root, which CI runs
// as, reads it anyway.
func (l *listingLab) unreadablePoint() string {
	l.t.Helper()
	dir := filepath.Join(l.mount, filepath.FromSlash(testBackupPointPath("cluster-1", "point-unreadable")))
	if err := os.MkdirAll(dir, 0755); err != nil {
		l.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte("{"), 0600); err != nil {
		l.t.Fatal(err)
	}
	return dir
}

// point publishes a point of clusterID's VM vmID at pointPath, captured at, created by policy,
// and returns its manifest digest. cbt marks an incremental (or a chain root).
func (l *listingLab) point(pointPath, clusterID, vmID, policy string, at time.Time, cbt *protocol.BackupCBT) string {
	l.t.Helper()
	seedPublishedPointAt(l.t, l.mount, pointPath, l.repo.ID, clusterID, vmID)
	dir := filepath.Join(l.mount, filepath.FromSlash(pointPath))
	manifest, _, err := vmhost.ReadBackupManifest(dir)
	if err != nil {
		l.t.Fatal(err)
	}
	manifest.CapturedAt, manifest.PolicyID, manifest.CBT = at, policy, cbt
	raw, err := json.Marshal(manifest)
	if err != nil {
		l.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0600); err != nil {
		l.t.Fatal(err)
	}
	_, digest, err := mustOpenBackend(l.t, l.s, l.repo).StatPoint(context.Background(), pointPath)
	if err != nil {
		l.t.Fatal(err)
	}
	return digest
}

func (l *listingLab) has(pointPath string) bool {
	_, err := os.Stat(filepath.Join(l.mount, filepath.FromSlash(pointPath), "manifest.json"))
	return err == nil
}

func (l *listingLab) refresh() backupListing {
	l.t.Helper()
	listing, err := l.s.refreshBackupListing(context.Background(), l.repo.ID)
	if err != nil {
		l.t.Fatal(err)
	}
	return listing
}

func listedPoint(listing backupListing, id string) (protocol.BackupRecoveryPoint, bool) {
	for _, point := range listing.Points {
		if point.ID == id {
			return point, true
		}
	}
	return protocol.BackupRecoveryPoint{}, false
}

var listingRetention = protocol.BackupRetention{KeepLatest: 1}

func TestListingMarksMissingOwnPoint(t *testing.T) {
	l := newListingLab(t)
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	gone, kept, pruned := testBackupPointPath("cluster-1", "point-gone"), testBackupPointPath("cluster-1", "point-kept"), testBackupPointPath("cluster-1", "point-pruned")
	for _, p := range []string{gone, kept, pruned} {
		digest := l.point(p, "cluster-1", "vm-1", "", at, nil)
		run := protocol.BackupRun{OperationID: "op-" + path.Base(p), Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1", VMID: "vm-1",
			RepositoryID: l.repo.ID, RecoveryPointID: path.Base(p), PointPath: p, ManifestSHA256: digest,
			Stage: "published", Status: "succeeded", CreatedAt: at, UpdatedAt: at, PointDeleted: p == pruned}
		if err := saveClusterBackupRun(l.s, run); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.RemoveAll(filepath.Join(l.mount, filepath.FromSlash(gone))); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(l.mount, filepath.FromSlash(pruned))); err != nil {
		t.Fatal(err)
	}
	listing := l.refresh()
	if point, ok := listedPoint(listing, "point-gone"); !ok || !point.Missing || !point.Own || point.Path != gone {
		t.Fatalf("lost own point not listed as missing: %+v (listed %v)", point, ok)
	}
	if point, ok := listedPoint(listing, "point-kept"); !ok || point.Missing {
		t.Fatalf("held point: %+v (listed %v)", point, ok)
	}
	if point, ok := listedPoint(listing, "point-pruned"); ok {
		t.Fatalf("a point Nex deleted is listed: %+v", point)
	}
	if cached, ok := l.s.backupListing(l.repo.ID); !ok || cached.ListedAt.IsZero() || len(cached.Points) != len(listing.Points) {
		t.Fatalf("cached listing %+v (%v)", cached, ok)
	}
}

// An incremental whose parent, or any point below it, the repository no longer lists stays
// listed, marked unrestorable, whichever cluster wrote it.
func TestListingMarksChildUnrestorableWhenParentMissing(t *testing.T) {
	l := newListingLab(t)
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	for _, cluster := range []string{"cluster-1", "cluster-2"} {
		root, child, grandchild := testBackupPointPath(cluster, cluster+"-root"), testBackupPointPath(cluster, cluster+"-child"), testBackupPointPath(cluster, cluster+"-grandchild")
		rootDigest := l.point(root, cluster, "vm-1", "", at, &protocol.BackupCBT{Checkpoint: "checkpoint-root", RootID: path.Base(root)})
		childDigest := l.point(child, cluster, "vm-1", "", at.Add(time.Minute), &protocol.BackupCBT{Checkpoint: "checkpoint-child",
			ParentID: path.Base(root), ParentSHA256: rootDigest, RootID: path.Base(root), Depth: 1})
		l.point(grandchild, cluster, "vm-1", "", at.Add(2*time.Minute), &protocol.BackupCBT{Checkpoint: "checkpoint-grandchild",
			ParentID: path.Base(child), ParentSHA256: childDigest, RootID: path.Base(root), Depth: 2})
		if point, _ := listedPoint(l.refresh(), path.Base(grandchild)); point.Unrestorable != "" {
			t.Fatalf("%s grandchild with its chain is unrestorable: %+v", cluster, point)
		}
		if err := os.RemoveAll(filepath.Join(l.mount, filepath.FromSlash(root))); err != nil {
			t.Fatal(err)
		}
		listing := l.refresh()
		for _, id := range []string{path.Base(child), path.Base(grandchild)} {
			if point, ok := listedPoint(listing, id); !ok || point.Unrestorable != "parent missing" {
				t.Fatalf("%s without its root: %+v (listed %v)", id, point, ok)
			}
		}
		if listing.Incomplete {
			t.Fatalf("%s: a missing parent made the listing incomplete", cluster)
		}
	}
}

func TestRetentionSkipsIncompleteListing(t *testing.T) {
	l := newListingLab(t)
	at := time.Now().UTC().Add(-48 * time.Hour)
	older, newer := testBackupPointPath("cluster-1", "point-older"), testBackupPointPath("cluster-1", "point-newer")
	l.point(older, "cluster-1", "vm-1", "policy-1", at, nil)
	l.point(newer, "cluster-1", "vm-1", "policy-1", at.Add(time.Hour), nil)
	unreadable := l.unreadablePoint()
	err := pruneTestSource(context.Background(), l.s, l.repo.ID, "vm-1", "policy-1", listingRetention, "")
	if !errors.Is(err, errBackupListingIncomplete) {
		t.Fatalf("retention on an incomplete listing: %v", err)
	}
	if !l.has(older) || !l.has(newer) {
		t.Fatal("retention deleted from an incomplete listing")
	}
	if listing, ok := l.s.backupListing(l.repo.ID); !ok || !listing.Incomplete {
		t.Fatalf("listing not marked incomplete: %+v", listing)
	}
	if err := os.RemoveAll(unreadable); err != nil {
		t.Fatal(err)
	}
	if err := pruneTestSource(context.Background(), l.s, l.repo.ID, "vm-1", "policy-1", listingRetention, ""); err != nil {
		t.Fatal(err)
	}
	if l.has(older) || !l.has(newer) {
		t.Fatalf("retention on a complete listing: older %v newer %v", l.has(older), l.has(newer))
	}
}

func TestRetentionKeepsParentsOnInvalidImageAndInUsePoints(t *testing.T) {
	l := newListingLab(t)
	at := time.Now().UTC().Add(-48 * time.Hour)
	root, child := testBackupPointPath("cluster-1", "point-root"), testBackupPointPath("cluster-1", "point-child")
	plain, inUse := testBackupPointPath("cluster-1", "point-plain"), testBackupPointPath("cluster-1", "point-in-use")
	l.point(plain, "cluster-1", "vm-1", "policy-1", at, nil)
	l.point(inUse, "cluster-1", "vm-1", "policy-1", at.Add(time.Minute), nil)
	rootDigest := l.point(root, "cluster-1", "vm-1", "policy-1", at.Add(2*time.Minute), &protocol.BackupCBT{Checkpoint: "checkpoint-root", RootID: "point-root"})
	l.point(child, "cluster-1", "vm-1", "policy-1", at.Add(3*time.Minute), &protocol.BackupCBT{Checkpoint: "checkpoint-child",
		ParentID: "point-root", ParentSHA256: rootDigest, RootID: "point-root", Depth: 1})
	// An unfinished restore names the in-use point.
	if err := saveClusterBackupRun(l.s, protocol.BackupRun{OperationID: "op-restore", Kind: protocol.BackupKindRestoreNew, ClusterID: "cluster-1",
		RepositoryID: l.repo.ID, RecoveryPointID: "point-in-use", NewVMID: "vm-new", Stage: "staging", Status: "pending", CreatedAt: at}); err != nil {
		t.Fatal(err)
	}
	if inUse := l.s.pointsInUse(); !inUse["point-in-use"] || len(inUse) != 1 {
		t.Fatalf("points in use: %v", inUse)
	}
	// The synthetic child has no QCOW2 backing link. Consolidation must
	// report the invalid image and preserve the parent and unrelated pins.
	if err := pruneTestSource(context.Background(), l.s, l.repo.ID, "vm-1", "policy-1", listingRetention, ""); !errors.As(err, new(backupPointDamaged)) {
		t.Fatalf("invalid image did not fail consolidation: %v", err)
	}
	if l.has(plain) || !l.has(inUse) || !l.has(root) || !l.has(child) {
		t.Fatalf("after retention: plain %v in use %v root %v child %v", l.has(plain), l.has(inUse), l.has(root), l.has(child))
	}
	if _, ok := listedPoint(l.refresh(), "point-plain"); ok {
		t.Fatal("deleted point still listed")
	}
	run := protocol.BackupRun{OperationID: "op-restore", Kind: protocol.BackupKindRestoreNew, ClusterID: "cluster-1",
		RepositoryID: l.repo.ID, RecoveryPointID: "point-in-use", NewVMID: "vm-new", Stage: "failed", Status: "failed", CreatedAt: at}
	if err := saveClusterBackupRun(l.s, run); err != nil {
		t.Fatal(err)
	}
	if inUse := l.s.pointsInUse(); len(inUse) != 0 {
		t.Fatalf("a terminal run keeps points in use: %v", inUse)
	}
}

// Two clusters can share a folder name. Each keeps its own points: the manifest names the
// owner, never the folder.
func TestSameFolderNameClustersKeepOwnership(t *testing.T) {
	l := newListingLab(t)
	at := time.Now().UTC().Add(-48 * time.Hour)
	mine, theirs := testBackupPointPath("cluster-1", "point-mine"), testBackupPointPath("cluster-1", "point-theirs")
	l.point(theirs, "cluster-2", "vm-1", "policy-1", at, nil)
	l.point(mine, "cluster-1", "vm-1", "policy-1", at.Add(time.Hour), nil)
	// Retention always keeps a source's newest point, so an own newer point lets it prune the old one.
	newest := testBackupPointPath("cluster-1", "point-newest")
	l.point(newest, "cluster-1", "vm-1", "policy-1", time.Now().UTC(), nil)
	listing := l.refresh()
	if point, _ := listedPoint(listing, "point-theirs"); point.Own || point.ClusterID != "cluster-2" {
		t.Fatalf("another cluster's point in this cluster's folder: %+v", point)
	}
	if point, _ := listedPoint(listing, "point-mine"); !point.Own {
		t.Fatalf("own point: %+v", point)
	}
	if err := pruneTestSource(context.Background(), l.s, l.repo.ID, "vm-1", "policy-1", protocol.BackupRetention{KeepDays: 1}, ""); err != nil {
		t.Fatal(err)
	}
	if !l.has(theirs) {
		t.Fatal("retention deleted another cluster's point that shares the folder name")
	}
	if l.has(mine) || !l.has(newest) {
		t.Fatal("retention kept an expired own point or deleted the newest one")
	}
	req := pointDeleteRequest([]string{"point-theirs"}, 0, false)
	if rec, err := cleanupBackupOrphans(context.Background(), l.s, "delete-selected", req); err != nil || rec.Status != "succeeded" || l.has(theirs) {
		t.Fatalf("explicit deletion: %+v %v", rec, err)
	}
}

// A VM guided recovery brought from another cluster keeps its earlier backups: they are this
// cluster's for retention, though they sit in the former cluster's folder.
func TestRecoveredVMOldPointsAreOwnForRetention(t *testing.T) {
	l := newListingLab(t)
	writeClusterVMRecord(t, l.s, clusterVMRecord{ClusterID: "cluster-1", VMID: "vm-r", HostID: "host-a", State: "stopped",
		SourceClusterID: "cluster-old", Spec: protocol.VMCreateSpec{ID: "vm-r", ClusterID: "cluster-1", HostID: "host-a", Name: "recovered"}})
	at := time.Now().UTC().Add(-48 * time.Hour)
	older, newer := testBackupPointPath("cluster-old", "point-old-1"), testBackupPointPath("cluster-old", "point-old-2")
	other := testBackupPointPath("cluster-old", "point-other-vm")
	// The former cluster's policy made them; the policy that covers the VM here ranks them.
	l.point(older, "cluster-old", "vm-r", "policy-old", at, nil)
	l.point(newer, "cluster-old", "vm-r", "policy-old", at.Add(time.Hour), nil)
	l.point(other, "cluster-old", "vm-other", "policy-old", at, nil)
	listing := l.refresh()
	for id, own := range map[string]bool{"point-old-1": true, "point-old-2": true, "point-other-vm": false} {
		if point, _ := listedPoint(listing, id); point.Own != own {
			t.Fatalf("%s own=%v, want %v", id, point.Own, own)
		}
	}
	if err := pruneTestSource(context.Background(), l.s, l.repo.ID, "vm-r", "policy-1", listingRetention, ""); err != nil {
		t.Fatal(err)
	}
	if l.has(older) || !l.has(newer) || !l.has(other) {
		t.Fatalf("after retention: older %v newer %v other VM %v", l.has(older), l.has(newer), l.has(other))
	}
}

// A status query and a restore admission run on the Run loop: neither walks the repository.
// A status query reads the one point its run published; a restore names a listed point.
func TestBackupStatusAndRestoreAdmissionNeverWalk(t *testing.T) {
	l := newListingLab(t)
	listedAt := l.refresh().ListedAt
	pointPath := testBackupPointPath("cluster-1", "point-1")
	digest := l.point(pointPath, "cluster-1", "vm-1", "", time.Now().UTC().Add(-time.Hour), nil)
	cmd := protocol.Command{OperationID: "op-backup", Kind: protocol.BackupKindBackupNow}
	l.s.State.Journal[cmd.OperationID] = JournalEntry{Command: &cmd, Status: "succeeded"}
	if err := saveClusterBackupRun(l.s, protocol.BackupRun{OperationID: cmd.OperationID, Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1",
		VMID: "vm-1", RepositoryID: l.repo.ID, RecoveryPointID: "point-1", PointPath: pointPath, ManifestSHA256: digest,
		Stage: "published", Status: "succeeded", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	response := acceptBackupRequest(context.Background(), l.s, BackupRequest{OperationID: cmd.OperationID, PeerStatus: true})
	if response.Err != nil || response.Point == nil || response.Point.ID != "point-1" || response.Point.ManifestSHA256 != digest {
		t.Fatalf("status of a succeeded backup: %+v", response)
	}
	if _, err := listedRestorePoint(l.s, l.repo.ID, "point-1"); !errors.Is(err, errBackupNotListed) {
		t.Fatalf("restore of an unlisted point: %v", err)
	}
	if listing, _ := l.s.backupListing(l.repo.ID); !listing.ListedAt.Equal(listedAt) {
		t.Fatal("a status query or restore admission walked the repository")
	}
}

// Settlement lists the published point without walking the repository; one background pass
// then walks it once and applies the retention of every settlement since the last pass.
func TestSettlementQueuesRetentionForOneCoalescedPass(t *testing.T) {
	l := newListingLab(t)
	at := time.Now().UTC().Add(-48 * time.Hour)
	for _, vm := range []string{"vm-1", "vm-2"} {
		l.point(testBackupPointPath("cluster-1", "old-"+vm), "cluster-1", vm, "policy-1", at, nil)
	}
	l.point(testBackupPointPath("cluster-2", "point-foreign"), "cluster-2", "vm-9", "", at, nil)
	listedAt := l.refresh().ListedAt
	// Any walk from here is incomplete and would record a retention failure on the run.
	unreadable := filepath.Join(l.mount, "site", "cluster-2")
	if err := os.Chmod(unreadable, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadable, 0755) })
	for _, vm := range []string{"vm-1", "vm-2"} {
		pointPath := testBackupPointPath("cluster-1", "new-"+vm)
		run := protocol.BackupRun{OperationID: "op-" + vm, Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1", VMID: vm,
			RepositoryID: l.repo.ID, RecoveryPointID: "new-" + vm, PointPath: pointPath, PolicyID: "policy-1", Retention: &listingRetention,
			Stage: "reserved", Status: "pending", CreatedAt: at}
		if err := saveClusterBackupRun(l.s, run); err != nil {
			t.Fatal(err)
		}
		l.point(pointPath, "cluster-1", vm, "policy-1", at.Add(time.Hour), nil)
		point, err := statBackupPoint(context.Background(), l.s, l.repo.ID, pointPath)
		if err != nil {
			t.Fatal(err)
		}
		run.Stage, run.Status = "published", "succeeded"
		if err := settleClusterBackupRun(context.Background(), l.s, run, &point); err != nil {
			t.Fatal(err)
		}
	}
	listing, _ := l.s.backupListing(l.repo.ID)
	if !listing.ListedAt.Equal(listedAt) || listing.Incomplete {
		t.Fatalf("settlement walked the repository: %+v", listing)
	}
	for _, vm := range []string{"vm-1", "vm-2"} {
		if point, ok := listedPoint(listing, "new-"+vm); !ok || !point.Own {
			t.Fatalf("settled point not listed: %+v", point)
		}
		if run, err := loadClusterBackupRun(l.s, "op-"+vm); err != nil || run.Error != "" {
			t.Fatalf("settlement applied retention: %+v %v", run, err)
		}
	}
	if err := os.Chmod(unreadable, 0755); err != nil {
		t.Fatal(err)
	}
	runBackupRetentionPass(context.Background(), l.s)
	for _, vm := range []string{"vm-1", "vm-2"} {
		if l.has(testBackupPointPath("cluster-1", "old-"+vm)) || !l.has(testBackupPointPath("cluster-1", "new-"+vm)) {
			t.Fatalf("retention of %s: old %v new %v", vm, l.has(testBackupPointPath("cluster-1", "old-"+vm)), l.has(testBackupPointPath("cluster-1", "new-"+vm)))
		}
	}
	backupRetentionDue.Lock()
	left := len(backupRetentionDue.runs[l.s.dir])
	backupRetentionDue.Unlock()
	if left != 0 {
		t.Fatalf("one pass left %d settlements queued", left)
	}
}

// The master lists a point a member reports by reading that point, at once, not at the
// end of a health pass that first probes every repository from every host.
func TestReportedMemberPointIsListedAtOnce(t *testing.T) {
	l := newListingLab(t)
	l.refresh()
	membership, err := Membership(l.s)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	pointPath := testBackupPointPath("cluster-1", "member-point")
	digest := l.point(pointPath, "cluster-1", "vm-1", "", at, nil)
	run := protocol.BackupRun{OperationID: "op-member", Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1", VMID: "vm-1", HostID: "member-1",
		RepositoryID: l.repo.ID, RecoveryPointID: "member-point", PointPath: pointPath, ManifestSHA256: digest,
		Stage: "published", Status: "succeeded", CreatedAt: at}
	recordHostBackupRuns(l.s, membership, "member-1", []protocol.BackupRun{run})
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		listing, _ := l.s.backupListing(l.repo.ID)
		if point, ok := listedPoint(listing, "member-point"); ok {
			if !point.Own || point.ManifestSHA256 != digest {
				t.Fatalf("reported point listed as %+v", point)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("a member's reported point waited for a health pass to be listed")
		}
	}
}

// A member's report is listed only for the point it names: another cluster's or another VM's point
// at that path, or a repository with no listing yet, is left to the health pass.
func TestReportedMemberPointMustMatchItsRun(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(*protocol.BackupRun)
	}{
		{"no listing yet", nil},
		{"another VM", func(run *protocol.BackupRun) { run.VMID = "vm-2" }},
		{"another cluster", func(run *protocol.BackupRun) { run.ClusterID = "cluster-2" }},
	} {
		l := newListingLab(t)
		kick := make(chan struct{}, 1)
		backupHealthKicks.Store(l.s.dir, kick)
		if c.edit == nil {
			if err := os.Remove(backupListingPath(l.s, l.repo.ID)); err != nil {
				t.Fatal(err)
			}
		}
		at := time.Now().UTC()
		pointPath := testBackupPointPath("cluster-1", "member-point")
		digest := l.point(pointPath, "cluster-1", "vm-1", "", at, nil)
		run := protocol.BackupRun{OperationID: "op-member", Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1", VMID: "vm-1", HostID: "member-1",
			RepositoryID: l.repo.ID, RecoveryPointID: "member-point", PointPath: pointPath, ManifestSHA256: digest,
			Stage: "published", Status: "succeeded", CreatedAt: at}
		if c.edit != nil {
			c.edit(&run)
		}
		listReportedBackupPoints(l.s, []protocol.BackupRun{run})
		backupHealthKicks.Delete(l.s.dir)
		listing, _ := l.s.backupListing(l.repo.ID)
		if _, ok := listedPoint(listing, "member-point"); ok {
			t.Fatalf("%s: the report listed the point", c.name)
		}
		select {
		case <-kick:
		default:
			t.Fatalf("%s: a report that could not be listed did not ask for a health pass", c.name)
		}
	}
}

// Retention queued before the retention worker starts runs when it starts, not at the next kick.
func TestRetentionWorkerRunsWhatWasQueuedBeforeItStarted(t *testing.T) {
	l := newListingLab(t)
	at := time.Now().UTC().Add(-48 * time.Hour)
	old, fresh := testBackupPointPath("cluster-1", "old"), testBackupPointPath("cluster-1", "new")
	l.point(old, "cluster-1", "vm-1", "policy-1", at, nil)
	l.point(fresh, "cluster-1", "vm-1", "policy-1", at.Add(time.Hour), nil)
	l.refresh()
	point, err := statBackupPoint(context.Background(), l.s, l.repo.ID, fresh)
	if err != nil {
		t.Fatal(err)
	}
	queueBackupRetention(l.s, protocol.BackupRun{OperationID: "op-new", Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1", VMID: "vm-1",
		RepositoryID: l.repo.ID, RecoveryPointID: "new", PointPath: fresh, PolicyID: "policy-1", Retention: &listingRetention,
		Stage: "published", Status: "succeeded", CreatedAt: at}, point)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); RunBackupRetention(ctx, l.s) }()
	defer func() { cancel(); <-done }()
	for deadline := time.Now().Add(5 * time.Second); l.has(old); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("retention queued before the worker started did not run")
		}
	}
}

// A recovered VM's point whose delete was interrupted sits in its former cluster's folder; the
// health sweep finishes it there and leaves that cluster's own leftovers.
func TestSweepFinishesRecoveredVMDeleteInFormerFolder(t *testing.T) {
	l := newListingLab(t)
	writeClusterVMRecord(t, l.s, clusterVMRecord{ClusterID: "cluster-1", VMID: "vm-r", HostID: "host-a", State: "stopped",
		SourceClusterID: "cluster-old", Spec: protocol.VMCreateSpec{ID: "vm-r", ClusterID: "cluster-1", HostID: "host-a", Name: "recovered"}})
	at := time.Now().UTC().Add(-48 * time.Hour)
	for _, id := range []string{"point-mine", "point-kept", "point-theirs"} {
		vm := "vm-r"
		if id == "point-theirs" {
			vm = "vm-other"
		}
		l.point(testBackupPointPath("cluster-old", id), "cluster-old", vm, "", at, nil)
	}
	l.refresh()
	folder := filepath.Join(l.mount, filepath.FromSlash(path.Dir(testBackupPointPath("cluster-old", "point-mine"))))
	for _, id := range []string{"point-mine", "point-theirs"} {
		if err := os.Rename(filepath.Join(folder, id), filepath.Join(folder, backupDeletingPrefix+id)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(folder, backupDeletingPrefix+"point-bare"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := sweepOwnBackupFolders(context.Background(), l.s, l.repo, mustOpenBackend(t, l.s, l.repo)); err != nil {
		t.Fatal(err)
	}
	for name, kept := range map[string]bool{backupDeletingPrefix + "point-mine": false, backupDeletingPrefix + "point-theirs": true,
		backupDeletingPrefix + "point-bare": true, "point-kept": true} {
		if _, err := os.Stat(filepath.Join(folder, name)); (err == nil) != kept {
			t.Fatalf("%s kept=%v, want %v", name, err == nil, kept)
		}
	}
}

// A resumed orphan cleanup lists the repository again before it deletes anything.
func TestOrphanCleanupListsBeforeDeleting(t *testing.T) {
	l := newListingLab(t)
	if err := saveClusterVMs(l.s, clusterVMState{VMs: map[string]clusterVMRecord{}}); err != nil {
		t.Fatal(err)
	}
	gone := testBackupPointPath("cluster-1", "gone-1")
	l.point(gone, "cluster-1", "vm-gone", "", time.Now().UTC().Add(-time.Hour), nil)
	l.refresh()
	req := orphanRequest([]string{"vm-gone"}, 1, 0, false)
	if _, err := planOrphanCleanup(context.Background(), l.s, "op-cleanup", req, testListing(l.s)); err != nil {
		t.Fatal(err)
	}
	l.unreadablePoint()
	if _, err := cleanupBackupOrphans(context.Background(), l.s, "op-cleanup", req); !errors.Is(err, errBackupListingIncomplete) {
		t.Fatalf("cleanup on an incomplete listing: %v", err)
	}
	if !l.has(gone) {
		t.Fatal("cleanup deleted from a stale listing")
	}
}

// editDuringWalk makes an edit to the listing while a walk is under way.
type editDuringWalk struct {
	backupRepositoryStorage
	edit func()
}

func (b editDuringWalk) List(ctx context.Context, dir string) ([]protocol.BackupFileEntry, error) {
	b.edit()
	return b.backupRepositoryStorage.List(ctx, dir)
}

// A walk that started before Nex edited the listing keeps the edits and still saves what it
// found: a deleted point stays out and a protection change stays in.
func TestListingWalkKeepsEditsMadeDuringIt(t *testing.T) {
	l := newListingLab(t)
	at := time.Now().UTC().Add(-time.Hour)
	deleted, kept, fresh := testBackupPointPath("cluster-1", "point-deleted"), testBackupPointPath("cluster-1", "point-kept"), testBackupPointPath("cluster-1", "point-new")
	l.point(deleted, "cluster-1", "vm-1", "", at, nil)
	l.point(kept, "cluster-1", "vm-1", "", at, nil)
	l.refresh()
	l.point(fresh, "cluster-1", "vm-1", "", at, nil)
	backend := editDuringWalk{mustOpenBackend(t, l.s, l.repo), func() {
		dropListedPoint(l.s, l.repo.ID, deleted)
		editListedPoints(l.s, l.repo.ID, func(points []protocol.BackupRecoveryPoint) []protocol.BackupRecoveryPoint {
			for i := range points {
				points[i].Protected = points[i].Protected || points[i].Path == kept
			}
			return points
		})
	}}
	if _, err := l.s.listBackupRepository(context.Background(), backend, l.repo.ID); err != nil {
		t.Fatal(err)
	}
	listing, _ := l.s.backupListing(l.repo.ID)
	if point, ok := listedPoint(listing, "point-deleted"); ok {
		t.Fatalf("a walk older than the delete listed the point again: %+v", point)
	}
	if point, ok := listedPoint(listing, "point-kept"); !ok || !point.Protected {
		t.Fatalf("a walk lost a protection change made during it: %+v", point)
	}
	if _, ok := listedPoint(listing, "point-new"); !ok {
		t.Fatalf("a walk with edits during it was discarded: %+v", listing.Points)
	}
}

// A promoted master has no copy of any listing: it lists the repository itself.
func TestPromotedMasterListsWithoutCatalogTransfer(t *testing.T) {
	l := newListingLab(t)
	at := time.Now().UTC().Add(-time.Hour)
	l.point(testBackupPointPath("cluster-1", "point-1"), "cluster-1", "vm-1", "", at, nil)
	promoted := peerStore(t, "host-b", "cluster-1")
	if err := EnsureClusterMembership(promoted); err != nil {
		t.Fatal(err)
	}
	if err := writeClusterBackupRepositories(promoted, clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{l.repo.ID: l.repo}}); err != nil {
		t.Fatal(err)
	}
	if _, ok := promoted.backupListing(l.repo.ID); ok {
		t.Fatal("a promoted master starts with a listing it never made")
	}
	listing, err := promoted.refreshBackupListing(context.Background(), l.repo.ID)
	if err != nil {
		t.Fatal(err)
	}
	if point, ok := listedPoint(listing, "point-1"); !ok || !point.Own || listing.Incomplete {
		t.Fatalf("promoted master listing: %+v", listing)
	}
}

func TestSharedPointActionsRefuseChangedManifest(t *testing.T) {
	l := newListingLab(t)
	if err := saveClusterVMs(l.s, clusterVMState{VMs: map[string]clusterVMRecord{}}); err != nil {
		t.Fatal(err)
	}
	foreign := testBackupPointPath("cluster-2", "point-foreign")
	l.point(foreign, "cluster-2", "vm-9", "", time.Now().UTC().Add(-time.Hour), nil)
	l.refresh()
	req := protocol.OrphanCleanupRequest{RepositoryID: l.repo.ID, RecoveryPointIDs: []string{"point-foreign"},
		Confirmation: protocol.OrphanCleanupConfirmation(1, 0, false), RecoveryPoints: 1}
	ctx := context.Background()
	if _, err := planOrphanCleanup(ctx, l.s, "op-cleanup", req, testListing(l.s)); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(l.mount, foreign)); err != nil {
		t.Fatal(err)
	}
	l.point(foreign, "cluster-3", "vm-8", "", time.Now().UTC(), nil)
	if _, err := SetClusterBackupPointProtected(l.s, protocol.ProtectRecoveryPointRequest{
		RepositoryID: l.repo.ID, RecoveryPointID: "point-foreign", Protected: true,
	}); err == nil {
		t.Fatal("protection changed a different backup")
	}
	rec, err := cleanupBackupOrphans(ctx, l.s, "op-cleanup", req)
	if err != nil || rec.Status != "failed" || !l.has(foreign) {
		t.Fatalf("cleanup of a different point: %+v %v", rec, err)
	}
}

// A cluster keeps writing and deleting under every site folder its repositories were
// registered with, so a site renamed at the Controller never strands its earlier points.
func TestRenamedSiteKeepsOwnPrefix(t *testing.T) {
	l := newListingLab(t)
	renamed := l.repo
	renamed.SiteName = "Head Office"
	renamed, err := upsertTestBackupRepository(l.s, renamed)
	if err != nil {
		t.Fatal(err)
	}
	for _, point := range []string{testBackupPointPath("cluster-1", "point-1"), "Head Office/cluster-1/vms/app/point-2"} {
		if err := requireOwnBackupPath(l.s, renamed, point); err != nil {
			t.Fatalf("%s: %v", point, err)
		}
	}
	if err := requireOwnBackupPath(l.s, renamed, "elsewhere/cluster-1/vms/app/point-3"); !errors.Is(err, errBackupNotOwn) {
		t.Fatalf("a site this cluster never used: %v", err)
	}
}

// listedTestPoints is every point of the master's cached listings.
func listedTestPoints(s *Store) ([]protocol.BackupRecoveryPoint, error) {
	repos, err := loadClusterBackupRepositories(s)
	var points []protocol.BackupRecoveryPoint
	for id := range repos.Repositories {
		listing, _ := s.backupListing(id)
		points = append(points, listing.Points...)
	}
	return points, err
}

// deleteTestPoint deletes a point as retention does: from a fresh listing, passing over a
// point that is protected or in use.
func deleteTestPoint(ctx context.Context, s *Store, backend backupRepositoryStorage, repositoryID, id string) error {
	listing, err := s.refreshBackupListing(ctx, repositoryID)
	if err != nil {
		return err
	}
	point, ok := listedPoint(listing, id)
	if !ok {
		return nil
	}
	if err := deleteListedPoint(ctx, s, backend, point, false); !errors.Is(err, errBackupPointBusy) {
		return err
	}
	return nil
}

// refreshedPoint lists the repository again and finds a point in it.
func refreshedPoint(ctx context.Context, s *Store, repositoryID, id string) (protocol.BackupRecoveryPoint, error) {
	if _, err := s.refreshBackupListing(ctx, repositoryID); err != nil {
		return protocol.BackupRecoveryPoint{}, err
	}
	return listedBackupPoint(s, repositoryID, id)
}

// pruneTestSource applies one policy's retention to a VM's points as a retention pass does.
func pruneTestSource(ctx context.Context, s *Store, repositoryID, vmID, policyID string, retention protocol.BackupRetention, settling string) error {
	failed := pruneBackupRepository(ctx, s, repositoryID, []protocol.BackupRun{{OperationID: "op-retention", RepositoryID: repositoryID,
		VMID: vmID, PolicyID: policyID, RecoveryPointID: settling, Retention: &retention}})
	return failed["op-retention"]
}

// testListing is repo-1's cached listing.
func testListing(s *Store) backupListing {
	listing, _ := s.backupListing("repo-1")
	return listing
}

// An own point whose manifest reads but whose artifacts are damaged stays listed as
// Unrestorable: damaged, with its incrementals marked behind it. It leaves the listing complete,
// is never counted as a kept generation, cannot be restored, and is deleted the normal way once
// nothing depends on it.
func TestDamagedOwnPointIsListedUnrestorableAndDeletable(t *testing.T) {
	l := newListingLab(t)
	at := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	older, newer := testBackupPointPath("cluster-1", "point-older"), testBackupPointPath("cluster-1", "point-newer")
	damaged, child := testBackupPointPath("cluster-1", "point-damaged"), testBackupPointPath("cluster-1", "point-child")
	l.point(older, "cluster-1", "vm-1", "policy-1", at, nil)
	l.point(newer, "cluster-1", "vm-1", "policy-1", at.Add(time.Hour), nil)
	digest := l.point(damaged, "cluster-1", "vm-1", "policy-1", at.Add(2*time.Hour), &protocol.BackupCBT{Checkpoint: "checkpoint-root", RootID: "point-damaged"})
	l.point(child, "cluster-1", "vm-1", "", at.Add(3*time.Hour), &protocol.BackupCBT{Checkpoint: "checkpoint-child",
		ParentID: "point-damaged", ParentSHA256: digest, RootID: "point-damaged", Depth: 1})
	if err := os.Remove(filepath.Join(l.mount, filepath.FromSlash(damaged), "vda.qcow2")); err != nil {
		t.Fatal(err)
	}
	listing := l.refresh()
	if listing.Incomplete {
		t.Fatal("a damaged own point made the listing incomplete")
	}
	if point, ok := listedPoint(listing, "point-damaged"); !ok || !point.Own || point.Unrestorable != "damaged" || point.ManifestSHA256 != digest {
		t.Fatalf("damaged point = %+v (listed %v)", point, ok)
	}
	if point, _ := listedPoint(listing, "point-child"); point.Unrestorable != "parent damaged" {
		t.Fatalf("incremental of a damaged point = %+v", point)
	}
	if _, err := listedRestorePoint(l.s, l.repo.ID, "point-damaged"); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Fatalf("restore of a damaged point: %v", err)
	}
	if err := pruneTestSource(context.Background(), l.s, l.repo.ID, "vm-1", "policy-1", listingRetention, ""); err != nil {
		t.Fatal(err)
	}
	if l.has(older) || !l.has(newer) || !l.has(damaged) || !l.has(child) {
		t.Fatalf("retention kept older %v, newer %v, damaged %v, child %v", l.has(older), l.has(newer), l.has(damaged), l.has(child))
	}
	remove := func(id string, ids ...string) protocol.Result {
		t.Helper()
		response := acceptBackupRequest(context.Background(), l.s, BackupRequest{Command: ptr(orphanCommand(id, pointDeleteRequest(ids, 0, false)))})
		if response.Err != nil || response.Result == nil {
			t.Fatalf("%s: %+v", id, response)
		}
		return *response.Result
	}
	if result := remove("delete-parent", "point-damaged"); result.Status == "succeeded" || !l.has(damaged) {
		t.Fatalf("a damaged point with an incremental on it was deleted: %+v", result)
	}
	if result := remove("delete-child", "point-child"); result.Status != "succeeded" || l.has(child) {
		t.Fatalf("delete of the incremental: %+v", result)
	}
	if result := remove("delete-damaged", "point-damaged"); result.Status != "succeeded" || l.has(damaged) {
		t.Fatalf("delete of the damaged point: %+v", result)
	}
}

// Retention never counts a point that cannot be restored as a kept generation: with an older
// full, a damaged full, an incremental on it and a new full, keeping two keeps the older full.
func TestRetentionDoesNotCountUnrestorablePoints(t *testing.T) {
	l := newListingLab(t)
	at := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	older, damaged := testBackupPointPath("cluster-1", "point-a"), testBackupPointPath("cluster-1", "point-b")
	child, newest := testBackupPointPath("cluster-1", "point-c"), testBackupPointPath("cluster-1", "point-e")
	l.point(older, "cluster-1", "vm-1", "policy-1", at, nil)
	digest := l.point(damaged, "cluster-1", "vm-1", "policy-1", at.Add(time.Hour), &protocol.BackupCBT{Checkpoint: "checkpoint-b", RootID: "point-b"})
	l.point(child, "cluster-1", "vm-1", "policy-1", at.Add(2*time.Hour), &protocol.BackupCBT{Checkpoint: "checkpoint-c",
		ParentID: "point-b", ParentSHA256: digest, RootID: "point-b", Depth: 1})
	l.point(newest, "cluster-1", "vm-1", "policy-1", at.Add(3*time.Hour), nil)
	if err := os.Remove(filepath.Join(l.mount, filepath.FromSlash(damaged), "vda.qcow2")); err != nil {
		t.Fatal(err)
	}
	l.refresh()
	if err := pruneTestSource(context.Background(), l.s, l.repo.ID, "vm-1", "policy-1", protocol.BackupRetention{KeepLatest: 2}, ""); err != nil {
		t.Fatal(err)
	}
	if !l.has(older) || !l.has(damaged) || !l.has(child) || !l.has(newest) {
		t.Fatalf("retention kept a %v, b %v, c %v, e %v", l.has(older), l.has(damaged), l.has(child), l.has(newest))
	}
}

func TestOversizedBackupHistoryPagesAndMutation(t *testing.T) {
	s := seedBackupMaster(t)
	if err := os.MkdirAll(clusterBackupRunsPath(s), 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	all := make([]protocol.BackupRun, 270)
	for i := range all {
		all[i] = protocol.BackupRun{OperationID: fmt.Sprintf("run-%04d", i), Kind: protocol.BackupKindBackupNow,
			ClusterID: s.State.ClusterID, RepositoryID: "repo-1", Stage: "failed", Status: "failed",
			Error: strings.Repeat("x", 65500), CreatedAt: now.Add(time.Duration(i) * time.Second), UpdatedAt: now.Add(time.Duration(i) * time.Second)}
		b, err := json.Marshal(all[i])
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(clusterBackupRunsPath(s), all[i].OperationID+".json"), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	handler := statsChannelHandler(http.NotFoundHandler(), s)
	var generation, cursor string
	seen := map[string]bool{}
	for {
		query := url.Values{}
		if cursor != "" {
			query.Set("cursor", cursor)
			query.Set("generation", generation)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", "/backup-runs?"+query.Encode(), nil))
		if w.Code != 200 || w.Body.Len() > backupInventoryPageBytes {
			t.Fatalf("page status=%d bytes=%d: %s", w.Code, w.Body.Len(), w.Body.String())
		}
		var page protocol.BackupRunPage
		if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		if page.Total != len(all) || page.AttentionCount != len(all) || len(page.Items) == 0 {
			t.Fatalf("incomplete page: %#v", page)
		}
		if generation == "" {
			generation = page.Generation
		} else if generation != page.Generation {
			t.Fatal("generation changed without source mutation")
		}
		for _, run := range page.Items {
			if seen[run.OperationID] {
				t.Fatalf("duplicate run %s", run.OperationID)
			}
			seen[run.OperationID] = true
		}
		cursor = page.NextCursor
		if cursor == "" {
			break
		}
	}
	if len(seen) != len(all) {
		t.Fatalf("only %d/%d runs traversed", len(seen), len(all))
	}
	// A settlement anywhere in the cluster must not restart a walk.
	all[0].Error, all[0].Status, all[0].UpdatedAt = "changed", "needs_attention", time.Now().UTC()
	b, _ := json.Marshal(all[0])
	if err := os.WriteFile(filepath.Join(clusterBackupRunsPath(s), all[0].OperationID+".json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "/backup-runs?cursor=1&generation="+generation, nil))
	if w.Code != 200 {
		t.Fatalf("settled run restarted the history walk: status=%d", w.Code)
	}
	added := all[0]
	added.OperationID = "run-added"
	b, _ = json.Marshal(added)
	if err := os.WriteFile(filepath.Join(clusterBackupRunsPath(s), added.OperationID+".json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "/backup-runs?cursor=1&generation="+generation, nil))
	if w.Code != 409 {
		t.Fatalf("added run page status=%d: %s", w.Code, w.Body.String())
	}
}

// writeTestListing registers repo-1 and stores points as its listing.
func writeTestListing(t *testing.T, s *Store, points ...protocol.BackupRecoveryPoint) {
	t.Helper()
	if _, err := GetClusterBackupRepository(s, "repo-1"); errors.Is(err, ErrBackupRepoNotFound) {
		if _, err := upsertTestBackupRepository(s, protocol.BackupRepository{ID: "repo-1", ClusterID: s.State.ClusterID, Name: "Primary",
			Kind: protocol.BackupRepoKindNFS, Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: t.TempDir()}); err != nil {
			t.Fatal(err)
		}
	}
	listing := backupListing{RepositoryID: "repo-1", ListedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), Points: points}
	if err := writeBackupListing(s, listing); err != nil {
		t.Fatal(err)
	}
}

func TestBackupCatalogPageFiltersAndMutation(t *testing.T) {
	s := seedBackupMaster(t)
	now := time.Now().UTC()
	points := make([]protocol.BackupRecoveryPoint, 70)
	for i := range points {
		points[i] = protocol.BackupRecoveryPoint{ID: fmt.Sprintf("point-%04d", i), Path: testBackupPointPath(s.State.ClusterID, fmt.Sprintf("point-%04d", i)), RepositoryID: "repo-1", ClusterID: s.State.ClusterID,
			SourceVMID: "vm-1", SourceVMName: "Guest", CapturedAt: now.Add(time.Duration(i) * time.Second),
			Consistency: protocol.BackupCaptureStopped, ManifestSHA256: strings.Repeat("a", 64), Own: true}
	}
	writeTestListing(t, s, points...)
	handler := statsChannelHandler(http.NotFoundHandler(), s)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "/backup-catalog?vm_id=vm-1&search=guest", nil))
	if w.Code != 200 {
		t.Fatalf("catalog page: %d %s", w.Code, w.Body.String())
	}
	var page protocol.BackupCatalogPage
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil || page.Total != 70 || len(page.Items) != 64 || page.NextCursor == "" {
		t.Fatalf("incomplete catalog page: %#v err=%v", page, err)
	}
	if page.Items[0].ID != "point-0069" {
		t.Fatalf("catalog order starts at %s", page.Items[0].ID)
	}
	points[0].Protected = true
	writeTestListing(t, s, points...)
	next := "/backup-catalog?vm_id=vm-1&search=guest&cursor=" + page.NextCursor + "&generation=" + page.Generation
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", next, nil))
	if w.Code != 200 {
		t.Fatalf("protection change restarted the catalog walk: status=%d", w.Code)
	}
	writeTestListing(t, s, append(points[:1:1], points[2:]...)...)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", next, nil))
	if w.Code != 409 {
		t.Fatalf("removed point page status=%d: %s", w.Code, w.Body.String())
	}
}

// Every cluster's points in a shared repository are listed, but the own_* summary
// (count, latest time, recent times) covers only this cluster's points.
func TestBackupCatalogPageListsForeignPointsSummarizesOwn(t *testing.T) {
	s := seedBackupMaster(t)
	now := time.Now().UTC()
	own := protocol.BackupRecoveryPoint{ID: "point-own", Path: testBackupPointPath(s.State.ClusterID, "point-own"), RepositoryID: "repo-1", ClusterID: s.State.ClusterID, SourceVMID: "vm-1",
		CapturedAt:  now.AddDate(0, 0, -20),
		Consistency: protocol.BackupCaptureStopped, ManifestSHA256: strings.Repeat("a", 64), Own: true}
	foreign := protocol.BackupRecoveryPoint{ID: "point-foreign", RepositoryID: "repo-1", ClusterID: "cluster-other", SourceVMID: "vm-9",
		Path: "site-b/cluster-other/vms/vm-9/point-foreign", CapturedAt: now,
		Consistency: protocol.BackupCaptureStopped, ManifestSHA256: strings.Repeat("b", 64)}
	recent := own
	recent.ID, recent.Path, recent.CapturedAt = "point-recent", testBackupPointPath(s.State.ClusterID, "point-recent"), now.AddDate(0, 0, -2).Truncate(time.Second)
	writeTestListing(t, s, own, recent, foreign)
	w := httptest.NewRecorder()
	statsChannelHandler(http.NotFoundHandler(), s).ServeHTTP(w, httptest.NewRequest("GET", "/backup-catalog", nil))
	if w.Code != 200 {
		t.Fatalf("catalog with a foreign point: %d %s", w.Code, w.Body.String())
	}
	var page protocol.BackupCatalogPage
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil || page.Total != 3 || len(page.Items) != 3 {
		t.Fatalf("catalog must list both clusters' points: %#v err=%v", page, err)
	}
	if page.OwnTotal != 2 || page.OwnLatestCapturedAt == nil || !page.OwnLatestCapturedAt.Equal(recent.CapturedAt) {
		t.Fatalf("own summary counted the foreign point: total=%d latest=%v", page.OwnTotal, page.OwnLatestCapturedAt)
	}
	if len(page.OwnBackupTimes) != 1 || page.OwnBackupTimes[0].After(recent.CapturedAt) || recent.CapturedAt.Sub(page.OwnBackupTimes[0]) >= 15*time.Minute {
		t.Fatalf("recent backup times must hold only the own recent point: %v", page.OwnBackupTimes)
	}
	// The summary ignores the page filters.
	w = httptest.NewRecorder()
	statsChannelHandler(http.NotFoundHandler(), s).ServeHTTP(w, httptest.NewRequest("GET", "/backup-catalog?vm_id=vm-9", nil))
	var filtered protocol.BackupCatalogPage
	if err := json.Unmarshal(w.Body.Bytes(), &filtered); err != nil || filtered.Total != 1 || filtered.OwnTotal != 2 {
		t.Fatalf("filtered page changed the own summary: %#v err=%v", filtered, err)
	}
}

func TestManualBackupDeleteRetainsDescendants(t *testing.T) {
	backupRequireTools(t, "qemu-img")
	ctx := context.Background()
	s := seedBackupMaster(t)
	repo, backend := testNFSCBTBackend(t, s)
	root, digest := publishCBTPointForPolicy(t, s, backend, repo, "root", nil, "", 1, "")
	child, digest := publishCBTPointForPolicy(t, s, backend, repo, "child", &root, digest, 1, "")
	leaf, _ := publishCBTPointForPolicy(t, s, backend, repo, "leaf", &child, digest, 1, "")
	req := pointDeleteRequest([]string{"root"}, 0, false)
	rec, err := cleanupBackupOrphans(ctx, s, "delete-root", req)
	if err != nil || rec.Status != "succeeded" {
		t.Fatalf("manual deletion: %+v %v", rec, err)
	}
	listing, _ := s.backupListing(repo.ID)
	base, _ := listedPoint(listing, "child")
	last, _ := listedPoint(listing, "leaf")
	if len(listing.Points) != 2 || base.BackupType != protocol.BackupTypeFull || last.Chain.RootID != "child" || last.Chain.Depth != 1 {
		t.Fatalf("after deletion: %+v", listing)
	}
	if _, err := stageRestorePoint(ctx, backend, testCBTFolder+"/leaf", t.TempDir(), leaf); err != nil {
		t.Fatal(err)
	}
}

type supersededScan struct {
	backupRepositoryStorage
	refresh func()
}

func (b supersededScan) List(context.Context, string) ([]protocol.BackupFileEntry, error) {
	b.refresh()
	return nil, nil
}

func TestSupersededBackupListing(t *testing.T) {
	l := newListingLab(t)
	l.point(testBackupPointPath("cluster-1", "fresh"), "cluster-1", "vm-1", "", time.Now().UTC(), nil)
	backend := supersededScan{mustOpenBackend(t, l.s, l.repo), func() { l.refresh() }}
	if _, err := l.s.listBackupRepository(context.Background(), backend, l.repo.ID); err != nil {
		t.Fatal(err)
	}
	if listing, _ := l.s.backupListing(l.repo.ID); len(listing.Points) != 1 {
		t.Fatalf("older scan overwrote fresh listing: %+v", listing)
	}
}
