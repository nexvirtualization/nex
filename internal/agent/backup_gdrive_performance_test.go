// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"strconv"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestDrivePreviewListedFullDoesNotScanRepository(t *testing.T) {
	r := newDriveTest(t)
	id := newChainVM(t, r.s, r.backend).backup(t, 0, "").RecoveryPointID
	h := newAsNewTestHost(t)
	r.signInHost(t, h.s)
	query := protocol.RestorePreviewQuery{Request: protocol.RestorePreviewRequest{
		RequestID: h.cmd.OperationID, HostID: h.s.State.HostID, RepositoryID: r.repo.ID, RecoveryPointID: id,
		NewVMID: h.cmd.Restore.NewVMID, NewVMName: h.cmd.Restore.NewVMName, StorageID: h.cmd.Restore.StorageID,
	}}
	before := r.fake.count("list")
	if _, err := PreviewRestore(t.Context(), h.s, query); err != nil {
		t.Fatal(err)
	}
	if n := r.fake.count("list") - before; n != 1 {
		t.Fatalf("preview of an unlisted backup made %d listing requests", n)
	}

	refreshTestBackupListing(t, h.s)
	before = r.listings()
	if _, err := PreviewRestore(t.Context(), h.s, query); err != nil {
		t.Fatal(err)
	}
	if n := r.listings() - before; n != 0 {
		t.Fatalf("preview of a listed full backup fetched %d repository pages", n)
	}
}

func TestDriveCacheBoundsAndRetirement(t *testing.T) {
	c := driveContentCache{files: map[driveContentKey]driveCachedFile{}}
	key := driveContentKey{"receipt", "root", "manifest"}
	c.store(key, "old", []byte("first"))
	c.store(key, "new", []byte("second"))
	if _, ok := c.load(key, "old"); ok || c.bytes != len("second") {
		t.Fatal("the superseded version stayed in the cache")
	}
	payload := make([]byte, protocol.BackupManifestMaxBytes)
	for i := range driveCacheBytes/len(payload) + 1 {
		c.store(driveContentKey{"another", "other", strconv.Itoa(i)}, "sum", payload)
	}
	if c.bytes > driveCacheBytes {
		t.Fatalf("cached %d bytes", c.bytes)
	}
	c.forget("another")
	if raw, ok := c.load(key, "new"); !ok || string(raw) != "second" || c.bytes != len(raw) {
		t.Fatal("retiring one credential must leave only the other's data")
	}
	c.forget(key.reference)
	for i := range driveCacheFiles + 1 {
		c.store(driveContentKey{"receipt", "root", strconv.Itoa(i)}, "sum", nil)
	}
	if len(c.files) > driveCacheFiles {
		t.Fatalf("cached %d empty files", len(c.files))
	}
}

func BenchmarkDriveSiblingLookups(b *testing.B) {
	for _, count := range []int{1000, 10000} {
		b.Run(strconv.Itoa(count), func(b *testing.B) {
			files := make([]driveFile, count)
			for i := range files {
				id := strconv.Itoa(count - i)
				files[i] = driveFile{ID: id, Name: id, Parents: []string{"parent"}}
			}
			tree := &driveTree{root: &driveRoot{c: &driveClient{env: driveEnv}}, seen: map[string]time.Time{}, children: map[string][]driveFile{}}
			tree.addListing(files)
			for b.Loop() {
				for _, f := range files {
					_, found := tree.named([]driveFile{{ID: "parent"}}, f.Name)
					if len(found) != 1 || found[0].ID != f.ID {
						b.Fatal("wrong sibling")
					}
				}
			}
		})
	}
}
