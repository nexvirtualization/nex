// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// driveChainVM is a VM whose job publishes to a Drive as Core's capture would: it continues the chain
// backupCBTParent names.
type driveChainVM struct {
	r         *driveTestRepository
	published int
}

func (v *driveChainVM) manifest(t *testing.T, id string) (protocol.BackupManifest, map[string]string) {
	t.Helper()
	disk := filepath.Join(t.TempDir(), "disk.qcow2")
	if err := os.WriteFile(disk, []byte(id), 0600); err != nil {
		t.Fatal(err)
	}
	m := testS3Manifest([]byte(id))
	m.RecoveryPointID, m.PolicyID, m.CapturedAt = id, "policy-1", driveEnv.now().UTC()
	m.CBT = &protocol.BackupCBT{Checkpoint: "nex-cbt-" + id, RootID: id, DiskGeneration: 1}
	return m, map[string]string{"disk.qcow2": disk}
}

func (v *driveChainVM) backup(t *testing.T) (id string, full bool) {
	t.Helper()
	id = fmt.Sprintf("p%02d", v.published)
	v.published++
	m, files := v.manifest(t, id)
	run := testCBTRun(v.r.repo.ID)
	run.OperationID, run.Kind, run.Status, run.Stage, run.HostID = "op-"+id, protocol.BackupKindBackupNow, "pending", "reserved", v.r.s.State.HostID
	run.RecoveryPointID, run.PointPath, run.CreatedAt = id, testCBTFolder+"/"+id, m.CapturedAt
	if err := saveClusterBackupRun(v.r.s, *run); err != nil {
		t.Fatal(err)
	}
	parent, digest, err := backupCBTParent(t.Context(), v.r.s, v.r.backend, run, protocol.VMCreateSpec{ID: m.SourceVMID}, m.DiskIdentitySHA256, 1)
	if err != nil {
		t.Fatal(err)
	}
	if parent.CBT != nil {
		m.CBT.ParentID, m.CBT.ParentSHA256, m.CBT.RootID, m.CBT.Depth = parent.RecoveryPointID, digest, parent.CBT.RootID, parent.CBT.Depth+1
	}
	if run.ManifestSHA256, err = v.r.backend.Publish(t.Context(), run.PointPath, m, files); err != nil {
		t.Fatal(err)
	}
	run.Status, run.Stage = "succeeded", "published"
	if err := saveClusterBackupRun(v.r.s, *run); err != nil {
		t.Fatal(err)
	}
	return id, m.CBT.Depth == 0
}

func (v *driveChainVM) prune(t *testing.T, keep int, settling string) {
	t.Helper()
	if err := pruneTestSource(t.Context(), v.r.s, v.r.repo.ID, "vm-1", "policy-1", protocol.BackupRetention{KeepLatest: keep}, settling); err != nil {
		t.Fatalf("a warning after %s: %v", settling, err)
	}
}

// reads is how many times a file of this name was downloaded.
func (r *driveTestRepository) reads(name string) (n int) {
	defer r.lock()()
	for _, request := range r.fake.requests {
		if id, ok := strings.CutPrefix(request, "download "); ok && r.fake.files[id].Name == name {
			n++
		}
	}
	return n
}

func TestDriveRetentionNeverMerges(t *testing.T) {
	for name, protect := range map[string]string{"chains": "", "protected": "p05"} {
		t.Run(name, func(t *testing.T) {
			r := newDriveTest(t)
			r.fake.advance(-70 * day)
			v := &driveChainVM{r: r}
			parents, fulls, most := map[string]string{}, 0, 0
			for today := range 70 {
				id, full := v.backup(t)
				if full {
					fulls++
				} else {
					parents[id] = fmt.Sprintf("p%02d", today-1)
				}
				if id == protect {
					if err := r.backend.SetProtected(t.Context(), testCBTFolder+"/"+id, true); err != nil {
						t.Fatal(err)
					}
				}
				v.prune(t, 7, id)
				listing, err := r.s.refreshBackupListing(t.Context(), r.repo.ID)
				if err != nil || listing.Incomplete {
					t.Fatalf("%+v, %v", listing, err)
				}
				// What stays is the last 7, the protected one, and all they are built on. Nothing else does.
				want := map[string]bool{}
				keep := func(id string) {
					for ; id != ""; id = parents[id] {
						want[id] = true
					}
				}
				for i := max(0, today-6); i <= today; i++ {
					keep(fmt.Sprintf("p%02d", i))
				}
				if protect != "" && id >= protect {
					keep(protect)
					if today > 12 { // the last seven days no longer hold it, so it is an eighth
						keep(fmt.Sprintf("p%02d", today-6))
					}
				}
				for _, point := range listing.Points {
					if !want[point.ID] || point.Missing || point.Unrestorable != "" {
						t.Fatalf("after %s: %+v", id, point)
					}
				}
				if len(listing.Points) != len(want) {
					t.Fatalf("after %s: %d backups, not %d", id, len(listing.Points), len(want))
				}
				most = max(most, len(want))
				r.fake.advance(day)
			}
			if fulls < 3 || fulls > 4 || protect == "" && most > 37 {
				t.Fatalf("%d fulls, at most %d backups", fulls, most)
			}
			if n := r.reads("disk.qcow2"); n != 0 {
				t.Fatalf("%d downloads of disks", n)
			}
		})
	}

	t.Run("application", func(t *testing.T) {
		r := newDriveTest(t)
		var app protocol.BackupManifest
		for i := range 3 {
			m, files := testAppVolumesPoint(t, r.repo.ID, "cluster-1")
			m.RecoveryPointID, m.PolicyID = fmt.Sprintf("app-%d", i), "policy-1"
			m.CapturedAt = m.CapturedAt.Add(time.Duration(i) * time.Minute)
			if _, err := r.backend.Publish(t.Context(), "site/cluster-1/apps/Radarr/"+m.RecoveryPointID, m, files); err != nil {
				t.Fatal(err)
			}
			app = m
		}
		run := protocol.BackupRun{OperationID: "op-app", RepositoryID: r.repo.ID, AppID: app.SourceAppID, PolicyID: "policy-1", RecoveryPointID: "app-2",
			Retention: &protocol.BackupRetention{KeepLatest: 1}}
		if failed := pruneBackupRepository(t.Context(), r.s, r.repo.ID, []protocol.BackupRun{run}); len(failed) != 0 {
			t.Fatal(failed)
		}
		if listing := testListing(r.s); len(listing.Points) != 1 || listing.Points[0].ID != "app-2" {
			t.Fatalf("%+v", listing.Points)
		}
	})
}

func TestDriveRetentionReadsTheTreeOnce(t *testing.T) {
	t.Run("one fresh listing per deletion", func(t *testing.T) {
		r := newDriveTest(t)
		v := &driveChainVM{r: r}
		const expired = 4
		for range expired {
			v.backup(t)
			r.fake.advance(time.Minute)
		}
		r.fake.advance(31 * day)
		latest, full := v.backup(t)
		if !full {
			t.Fatal("expected a new full backup")
		}
		before := r.listings()
		v.prune(t, 1, latest)
		if listing := testListing(r.s); len(listing.Points) != 1 || listing.Points[0].ID != latest {
			t.Fatalf("expected only %s, got %+v", latest, listing.Points)
		}
		if n := r.listings() - before; n != 1+expired {
			t.Fatalf("%d listings, want one for retention and one per expired backup", n)
		}
	})

	t.Run("needed by a kept one", func(t *testing.T) {
		r := newDriveTest(t)
		v := &driveChainVM{r: r}
		var id string
		// 61 backups on two days, as one chain.
		for range 61 {
			id, _ = v.backup(t)
			r.fake.advance(time.Minute)
		}
		before, renames, deletes := r.listings(), r.fake.count("rename"), r.fake.count("delete")
		v.prune(t, 1, id)
		if n := r.listings() - before; n != 1 || r.fake.count("rename") != renames || r.fake.count("delete") != deletes {
			t.Fatalf("%d listings, %d renames, %d deletes", n, r.fake.count("rename")-renames, r.fake.count("delete")-deletes)
		}
		if listing := testListing(r.s); len(listing.Points) != 61 {
			t.Fatalf("%d backups left", len(listing.Points))
		}
	})

	t.Run("another host published since", func(t *testing.T) {
		r := newDriveTest(t)
		v := &driveChainVM{r: r}
		root, _ := v.backup(t)
		_, digest, err := r.backend.StatPoint(t.Context(), testCBTFolder+"/"+root)
		if err != nil {
			t.Fatal(err)
		}
		r.fake.advance(31 * day)
		latest, full := v.backup(t)
		if !full {
			t.Fatal("the second backup is not a full")
		}
		child, files := v.manifest(t, "other-host")
		child.PolicyID = ""
		child.CBT.ParentID, child.CBT.ParentSHA256, child.CBT.RootID, child.CBT.Depth = root, digest, root, 1
		published := false
		// The first request to list is retention's own listing, which shows nothing built on the root.
		r.fake.inject(&fakeDriveFault{on: "list", skip: 1, times: 1, before: func() {
			published = true
			if _, err := r.otherHost().Publish(t.Context(), testCBTFolder+"/other-host", child, files); err != nil {
				t.Error(err)
			}
		}})
		v.prune(t, 1, latest)
		if _, _, err := r.backend.StatPoint(t.Context(), testCBTFolder+"/"+root); err != nil || !published {
			t.Fatalf("published %t; the backup another host built on: %v", published, err)
		}
	})
}

func TestDriveReplacedManifestCannotReleaseParent(t *testing.T) {
	r := newDriveTest(t)
	v := &driveChainVM{r: r}
	root, _ := v.backup(t)
	r.fake.advance(time.Minute)
	child, full := v.backup(t)
	if full {
		t.Fatal("expected an incremental backup")
	}
	location := testCBTFolder + "/" + root
	m, digest, err := r.backend.StatPoint(t.Context(), location)
	if err != nil {
		t.Fatal(err)
	}
	parent := backupPointFromManifest(m, r.repo.ID, location, digest)
	r.put(testCBTFolder+"/"+child+"/manifest.json", []byte("{}"))
	r.fake.advance(time.Hour)
	if err := deleteListedPoint(t.Context(), r.s, r.otherHost(), parent, false); err == nil || r.stored(location) == 0 {
		t.Fatal("a replacement manifest hid the dependency and allowed deletion")
	}
}
