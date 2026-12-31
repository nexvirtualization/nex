// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// sharedKindRepository is repo-1 registered as one repository kind. put copies a local folder
// tree into the kind's storage and export copies the storage back out to a local folder; root
// is the local folder the kind serves, or "" when it has none (S3 and Google Drive).
type sharedKindRepository struct {
	backend backupRepositoryStorage
	root    string
	put     func(t *testing.T, tree string)
	export  func(t *testing.T) string
}

// sharedRepositoryKinds registers repo-1 of every kind on a seeded master.
var sharedRepositoryKinds = []struct {
	kind     string
	register func(t *testing.T, s *Store) sharedKindRepository
}{
	{protocol.BackupRepoKindNFS, func(t *testing.T, s *Store) sharedKindRepository {
		mount := t.TempDir()
		return localSharedKindRepository(restoreFilesystemTestBackend(t, s, mount), mount)
	}},
	{protocol.BackupRepoKindSMB3, func(t *testing.T, s *Store) sharedKindRepository {
		mount := t.TempDir()
		testBackupMounts.Store(mount, true)
		return localSharedKindRepository(saveSharedKindRepository(t, s, protocol.BackupRepository{
			ID: "repo-1", ClusterID: s.State.ClusterID, SiteName: "site-a", Name: "Share", Kind: protocol.BackupRepoKindSMB3,
			SMBSource:     &protocol.SMBStorageSource{Server: "smb.example.test", Share: "backups"},
			SMBIdentity:   &protocol.SMBStorageIdentity{Server: "smb.example.test", Share: "backups", MarkerID: strings.Repeat("a", 32)},
			CredentialRef: readableRemoteCredential(t, s, protocol.BackupRepoKindSMB3), MountPath: mount,
		}), mount)
	}},
	{protocol.BackupRepoKindSFTP, func(t *testing.T, s *Store) sharedKindRepository {
		root := t.TempDir()
		repo := registerTestSFTPRepository(t, s, root)
		backend, err := openBackupRepositoryStorage(s, repo)
		if err != nil {
			t.Fatal(err)
		}
		return localSharedKindRepository(backend, root)
	}},
	{protocol.BackupRepoKindS3, func(t *testing.T, s *Store) sharedKindRepository {
		fake, endpoint := testS3Endpoint(t)
		const prefix = "shared/"
		source := &protocol.BackupS3Source{Endpoint: endpoint, Bucket: "backups", Prefix: strings.TrimSuffix(prefix, "/")}
		backend := saveSharedKindRepository(t, s, protocol.BackupRepository{
			ID: "repo-1", ClusterID: s.State.ClusterID, SiteName: "site-a", Name: "Bucket", Kind: protocol.BackupRepoKindS3, S3Source: source,
			RemoteIdentity: &protocol.BackupRemoteIdentity{Fingerprint: sha256Hex([]byte(endpoint + "\nbackups\n" + source.Prefix))},
			CredentialRef:  readableRemoteCredential(t, s, protocol.BackupRepoKindS3),
		})
		return sharedKindRepository{backend: backend,
			// Folders exist only through the keys below them, so an empty one is kept as the
			// placeholder object an S3 console creates.
			put: func(t *testing.T, tree string) {
				t.Helper()
				fake.mu.Lock()
				defer fake.mu.Unlock()
				walkBackupTree(t, tree, func(rel string, data []byte, emptyDir bool) {
					if emptyDir {
						fake.objects[prefix+rel+"/"] = nil
					} else if data != nil {
						fake.objects[prefix+rel] = data
					}
				})
			},
			export: func(t *testing.T) string {
				t.Helper()
				dir := t.TempDir()
				fake.mu.Lock()
				defer fake.mu.Unlock()
				for key, data := range fake.objects {
					rel, ok := strings.CutPrefix(key, prefix)
					if !ok {
						continue
					}
					target := filepath.Join(dir, filepath.FromSlash(rel))
					if strings.HasSuffix(rel, "/") {
						if err := os.MkdirAll(target, 0755); err != nil {
							t.Fatal(err)
						}
						continue
					}
					writeBackupTreeFile(t, target, data)
				}
				return dir
			},
		}
	}},
	{protocol.BackupRepoKindGDrive, driveSharedKindRepository},
}

func saveSharedKindRepository(t *testing.T, s *Store, repo protocol.BackupRepository) backupRepositoryStorage {
	t.Helper()
	backupSaveRepos(t, s, repo)
	backend, err := openBackupRepositoryStorage(s, repo)
	if err != nil {
		t.Fatal(err)
	}
	return backend
}

// localSharedKindRepository is a kind that serves a local folder: a filesystem mount or an SFTP root.
func localSharedKindRepository(backend backupRepositoryStorage, root string) sharedKindRepository {
	return sharedKindRepository{backend: backend, root: root,
		put:    func(t *testing.T, tree string) { t.Helper(); copyBackupTree(t, tree, root) },
		export: func(*testing.T) string { return root },
	}
}

// walkBackupTree calls visit with every file's bytes and every empty folder, by slash path.
func walkBackupTree(t *testing.T, tree string, visit func(rel string, data []byte, emptyDir bool)) {
	t.Helper()
	if err := filepath.WalkDir(tree, func(name string, entry fs.DirEntry, err error) error {
		if err != nil || name == tree {
			return err
		}
		rel, err := filepath.Rel(tree, name)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if entry.IsDir() {
			children, err := os.ReadDir(name)
			if err == nil {
				visit(rel, nil, len(children) == 0)
			}
			return err
		}
		data, err := os.ReadFile(name)
		if err == nil {
			visit(rel, data, false)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func copyBackupTree(t *testing.T, tree, dst string) {
	t.Helper()
	walkBackupTree(t, tree, func(rel string, data []byte, emptyDir bool) {
		target := filepath.Join(dst, filepath.FromSlash(rel))
		if data == nil {
			if err := os.MkdirAll(target, 0755); err != nil {
				t.Fatal(err)
			}
			return
		}
		writeBackupTreeFile(t, target, data)
	})
}

func writeBackupTreeFile(t *testing.T, target string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, data, 0600); err != nil {
		t.Fatal(err)
	}
}

// A repository tree reads the same through every kind: a tree published through the filesystem
// kind and copied into each kind is walked, explored and restored identically and keeps its
// protection (in the filesystem JSON marker and the SFTP and S3 line marker), a point published and
// protected through each kind reads back, protected, through the filesystem kind from a copy,
// and every kind refuses traversal (and, where the kind has them, symlinks) the same way.
func TestSharedRepositoryReadsTheSameOnEveryKind(t *testing.T) {
	for _, kind := range sharedRepositoryKinds {
		t.Run(kind.kind, func(t *testing.T) {
			ctx := context.Background()
			s := seedBackupMaster(t)
			repo := kind.register(t, s)
			tree := t.TempDir()
			seedSharedBackupTree(t, s, tree)
			ownPath := sharedTreeOwnPath(s, "point-own")
			if err := os.WriteFile(filepath.Join(tree, filepath.FromSlash(ownPath), protocol.BackupProtectMarkerName), protocol.NewBackupProtectMarker("point-own"), 0644); err != nil {
				t.Fatal(err)
			}
			foreignPath := sharedTreeForeignDir + "/point-foreign"
			if err := writeBackupProtectMarker(filepath.Join(tree, filepath.FromSlash(foreignPath)), true); err != nil {
				t.Fatal(err)
			}
			repo.put(t, tree)
			checkSharedBackupTreeWalk(t, s, repo.backend)

			// Protection travels with the tree, and another cluster's point restores from its own
			// folder with the digest it was published with.
			scan, err := scanBackupRepository(ctx, s, repo.backend, "repo-1")
			if err != nil {
				t.Fatal(err)
			}
			_, published, err := vmhost.ReadBackupManifest(filepath.Join(tree, filepath.FromSlash(foreignPath)))
			if err != nil {
				t.Fatal(err)
			}
			for _, point := range scan.Points {
				if !point.Protected && point.ID != "point-broken" {
					t.Fatalf("point %s protected=%t", point.ID, point.Protected)
				}
				if point.ID != "point-foreign" {
					continue
				}
				if point.ManifestSHA256 != published {
					t.Fatalf("foreign point digest %s, published %s", point.ManifestSHA256, published)
				}
				registered, err := GetClusterBackupRepository(s, "repo-1")
				if err != nil {
					t.Fatal(err)
				}
				restoreReadsPoint(t, s, registered, point)
			}

			// A point this kind publishes reads back through the filesystem kind from a copy.
			pointPath := sharedTreeOwnPath(s, "point-new")
			manifest, files := testSFTPPoint(t, s.State.ClusterID, "point-new")
			digest, err := repo.backend.Publish(ctx, pointPath, manifest, files)
			if err != nil {
				t.Fatal(err)
			}
			if err := repo.backend.SetProtected(ctx, pointPath, true); err != nil {
				t.Fatal(err)
			}
			copied := t.TempDir()
			copyBackupTree(t, repo.export(t), copied)
			reader := restoreFilesystemTestBackend(t, seedBackupMaster(t), copied)
			if _, got, err := reader.StatPoint(ctx, pointPath); err != nil || got != digest {
				t.Fatalf("copied point reads %s, %v; published %s", got, err, digest)
			}
			if protected, err := backupPointProtected(ctx, reader, pointPath); err != nil || !protected {
				t.Fatalf("copied point lost its protection: %t, %v", protected, err)
			}
			restored := t.TempDir()
			if err := reader.CopyPoint(ctx, pointPath, restored, manifest); err != nil {
				t.Fatal(err)
			}
			if data, err := os.ReadFile(filepath.Join(restored, "disk.qcow2")); err != nil || string(data) != "disk" {
				t.Fatalf("copied point restored %q, %v", data, err)
			}

			extras := t.TempDir()
			seedExplorerExtras(t, extras)
			repo.put(t, extras)
			checkBackupExplorer(t, s, "repo-1", kind.kind)
			checkBackupTreeRefusals(t, s, repo.backend)
			if repo.root != "" {
				checkBackupSymlinkRefusals(t, s, repo.backend, repo.root)
			}
		})
	}
}

// On every kind, a destination that holds another cluster's points lists them as foreign; an
// unreadable foreign point is skipped without making the listing incomplete; and only explicit
// actions change a selected point from another cluster.
func TestSharedRepositoryForeignPointsOnEveryKind(t *testing.T) {
	for _, kind := range sharedRepositoryKinds {
		t.Run(kind.kind, func(t *testing.T) {
			ctx := context.Background()
			s := seedBackupMaster(t)
			repo := kind.register(t, s)
			tree := t.TempDir()
			own := sharedTreeOwnPath(s, "point-own")
			seedPublishedPointAt(t, tree, sharedTreeOwnPath(s, "point-own2"), "repo-old", s.State.ClusterID, "vm-1")
			seedPublishedPointAt(t, tree, own, "repo-old", s.State.ClusterID, "vm-1")
			for _, id := range []string{"point-foreign", "point-extra", "point-fbroken"} {
				seedPublishedPointAt(t, tree, sharedTreeForeignDir+"/"+id, "repo-b", sharedTreeForeignCluster, "vm-b")
			}
			foreign := sharedTreeForeignDir + "/point-foreign"
			// The foreign point carries a policy ID this cluster also uses.
			foreignManifest := filepath.Join(tree, filepath.FromSlash(foreign), "manifest.json")
			raw, err := os.ReadFile(foreignManifest)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(foreignManifest, bytes.Replace(raw, []byte(`"source_vm_id"`), []byte(`"policy_id":"pol-1","source_vm_id"`), 1), 0644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(tree, filepath.FromSlash(sharedTreeForeignDir+"/point-fbroken"), "manifest.json"), []byte("{"), 0644); err != nil {
				t.Fatal(err)
			}
			if err := writeBackupProtectMarker(filepath.Join(tree, filepath.FromSlash(foreign)), true); err != nil {
				t.Fatal(err)
			}
			repo.put(t, tree)
			marker, err := repo.backend.Read(ctx, foreign+"/"+protocol.BackupProtectMarkerName, protocol.BackupProtectMarkerMaxBytes)
			if err != nil {
				t.Fatal(err)
			}
			listing, err := s.refreshBackupListing(ctx, "repo-1")
			if err != nil || listing.Incomplete {
				t.Fatalf("listing of a shared repository: %+v, %v", listing, err)
			}
			for id, own := range map[string]bool{"point-own": true, "point-own2": true, "point-foreign": false, "point-extra": false} {
				if point, ok := listedPoint(listing, id); !ok || point.Own != own {
					t.Fatalf("point %s listed %v own %v", id, ok, point.Own)
				}
			}
			if _, ok := listedPoint(listing, "point-fbroken"); ok {
				t.Fatal("an unreadable foreign point was listed")
			}
			point, err := refreshedPoint(ctx, s, "repo-1", "point-foreign")
			if err != nil || point.ClusterID != sharedTreeForeignCluster || point.Path != foreign || !point.Protected || point.PolicyID != "pol-1" {
				t.Fatalf("foreign point %+v, %v", point, err)
			}

			intact := func(what string) {
				t.Helper()
				if _, _, err := repo.backend.StatPoint(ctx, foreign); err != nil {
					t.Fatalf("%s changed another cluster's point: %v", what, err)
				}
				if got, err := repo.backend.Read(ctx, foreign+"/"+protocol.BackupProtectMarkerName, protocol.BackupProtectMarkerMaxBytes); err != nil || string(got) != string(marker) {
					t.Fatalf("%s rewrote another cluster's marker: %q, %v", what, got, err)
				}
				if _, err := refreshedPoint(context.Background(), s, "repo-1", "point-foreign"); err != nil {
					t.Fatalf("%s dropped the foreign listing entry: %v", what, err)
				}
			}
			intact("listing")
			for _, protected := range []bool{false, true} {
				if _, err := SetClusterBackupPointProtected(s, protocol.ProtectRecoveryPointRequest{
					RepositoryID: "repo-1", RecoveryPointID: "point-foreign", Protected: protected}); err != nil {
					t.Fatalf("protect=%t of a foreign point: %v", protected, err)
				}
				if got, err := backupPointProtected(ctx, repo.backend, foreign); err != nil || got != protected {
					t.Fatalf("stored protection = %t, want %t: %v", got, protected, err)
				}
			}
			intact("protect")
			if _, err := SetClusterBackupPointProtected(s, protocol.ProtectRecoveryPointRequest{
				RepositoryID: "repo-1", RecoveryPointID: "point-own", Protected: true}); err != nil {
				t.Fatalf("own nested point not protected: %v", err)
			}
			if protected, err := backupPointProtected(ctx, repo.backend, own); err != nil || !protected {
				t.Fatalf("own nested marker: %t, %v", protected, err)
			}

			// Retention: a foreign point carrying this cluster's policy ID is never ranked or deleted.
			if err := pruneTestSource(ctx, s, "repo-1", "vm-b", "pol-1", protocol.BackupRetention{KeepLatest: 0}, ""); err != nil {
				t.Fatalf("retention ranked another cluster's point: %v", err)
			}
			intact("retention")
			if err := deleteListedPoint(ctx, s, repo.backend, point, false); !errors.Is(err, errBackupPointBusy) {
				t.Fatalf("delete of a foreign point: %v", err)
			}
			intact("prune")
			if err := repo.backend.Delete(ctx, foreign); err == nil {
				t.Fatal("backend deleted a protected backup without opt-in")
			}
			intact("delete")

			// Orphans: the foreign VM is not in this cluster, yet its points are not this cluster's orphans.
			if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{}}); err != nil {
				t.Fatal(err)
			}
			query, err := queryBackupOrphans(ctx, s, "repo-1")
			if err != nil || slices.ContainsFunc(query.Groups, func(g protocol.BackupOrphanGroup) bool { return g.VMID == "vm-b" }) {
				t.Fatalf("foreign points listed as orphans: %+v, %v", query, err)
			}
			response := acceptBackupRequest(ctx, s, BackupRequest{Command: ptr(orphanCommand("clean-foreign", orphanRequest([]string{"vm-b"}, 1, 0, false)))})
			if response.Err != nil || response.Result == nil || response.Result.Status != "failed" {
				t.Fatalf("orphan cleanup of a foreign VM: %+v", response)
			}
			result := protocol.BackupOrphanPointResult{RecoveryPointID: "point-foreign", Path: foreign, VMID: "vm-b", Status: "pending"}
			if err := deleteOrphanedPoint(ctx, s, repo.backend, testListing(s), protocol.OrphanCleanupRequest{RepositoryID: "repo-1"}, &result); !errors.Is(err, errBackupNotOwn) {
				t.Fatalf("orphan delete of a foreign point: %+v, %v", result, err)
			}
			intact("orphan cleanup")

			replace := protocol.Command{OperationID: "replace-foreign", Kind: protocol.BackupKindRestoreReplace,
				RestoreReplace: &protocol.RestoreReplaceRequest{RepositoryID: "repo-1", RecoveryPointID: "point-foreign",
					OriginalVMID: "vm-b", StorageID: "storage-1", ConfirmReplace: true}}
			if err := ensureBackupRunReserved(s, replace); !errors.Is(err, ErrBackupConflict) {
				t.Fatalf("replace without a target VM: %v", err)
			}
			if _, err := loadClusterBackupRun(s, replace.OperationID); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("replace reserved a run without a target VM: %v", err)
			}
			intact("replace")

			// A changed protection count requires a fresh confirmation.
			req := pointDeleteRequest([]string{"point-foreign"}, 0, false)
			var refusal backupRefusal
			if _, err := cleanupBackupOrphans(ctx, s, "delete-selected-foreign", req); !errors.As(err, &refusal) {
				t.Fatalf("explicit deletion of another cluster's backup: %v", err)
			}
			intact("wrong protection count")
			req = pointDeleteRequest([]string{"point-foreign"}, 1, true)
			for range 2 {
				rec, err := cleanupBackupOrphans(ctx, s, "delete-confirmed", req)
				if err != nil || rec.Status != "succeeded" || len(rec.Points) != 1 || rec.Points[0].Status != "deleted" {
					t.Fatalf("confirmed deletion: %+v, %v", rec, err)
				}
			}
			if _, _, err := repo.backend.StatPoint(ctx, foreign); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("deleted point still present: %v", err)
			}
			if _, _, err := repo.backend.StatPoint(ctx, sharedTreeForeignDir+"/point-extra"); err != nil {
				t.Fatalf("unselected point: %v", err)
			}
		})
	}
}

// checkBackupTreeRefusals asserts the List, Read and point-path refusals of the fixture on any kind.
func checkBackupTreeRefusals(t *testing.T, s *Store, backend backupRepositoryStorage) {
	t.Helper()
	ctx := context.Background()
	own := sharedTreeOwnPath(s, "point-own")
	for _, bad := range []string{"../x", "/etc", "site-a/../site-b", "site-a//x", ".", "site-a/"} {
		if _, err := backend.List(ctx, bad); !errors.Is(err, ErrBackupInvalid) {
			t.Fatalf("List(%q): %v", bad, err)
		}
		if _, err := backend.Read(ctx, bad, 10); !errors.Is(err, ErrBackupInvalid) {
			t.Fatalf("Read(%q): %v", bad, err)
		}
	}
	if _, err := backend.Read(ctx, "", 10); !errors.Is(err, ErrBackupInvalid) {
		t.Fatalf("Read of the root: %v", err)
	}
	if _, err := backend.List(ctx, "nope"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing folder: %v", err)
	}
	if _, err := backend.Read(ctx, "nope.json", 10); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
	if _, err := backend.List(ctx, own+"/manifest.json"); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("List of a file: %v", err)
	}
	if _, err := backend.Read(ctx, own+"/manifest.json", 10); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("over-limit read: %v", err)
	}
	if _, _, err := backend.StatPoint(ctx, path.Dir(path.Dir(own))+"/point-own"); !errors.Is(err, ErrBackupInvalid) {
		t.Fatalf("three-segment point path: %v", err)
	}
}

// checkBackupSymlinkRefusals asserts that a kind with symlinks (filesystem, SFTP) shows an in-root
// symlink as other and never follows it: not to list, read, stat, publish or explore.
func checkBackupSymlinkRefusals(t *testing.T, s *Store, backend backupRepositoryStorage, root string) {
	t.Helper()
	ctx := context.Background()
	own := sharedTreeOwnPath(s, "point-own")
	ownDir := path.Dir(own)
	viaAlias := "alias/" + strings.TrimPrefix(own, "site-a/")
	for link, target := range map[string]string{"alias": "site-a", ownDir + "/manifest-link": own + "/manifest.json", ".nex-link": "point-legacy/manifest.json"} {
		if err := os.Symlink(filepath.Join(root, filepath.FromSlash(target)), filepath.Join(root, filepath.FromSlash(link))); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := backend.List(ctx, ownDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name == "manifest-link" && entry.Type != protocol.BackupFileOther || entry.Name == "point-own" && entry.Type != protocol.BackupFileDir {
			t.Fatalf("listing %+v", entries)
		}
	}
	for _, dir := range []string{"alias", path.Dir(viaAlias), ownDir + "/manifest-link"} {
		if _, err := backend.List(ctx, dir); !errors.Is(err, ErrBackupConflict) {
			t.Fatalf("List(%s) followed a symlink: %v", dir, err)
		}
	}
	for _, file := range []string{viaAlias + "/manifest.json", ownDir + "/manifest-link", own} {
		if _, err := backend.Read(ctx, file, protocol.BackupManifestMaxBytes); !errors.Is(err, ErrBackupConflict) {
			t.Fatalf("Read(%s) followed a symlink or read a folder: %v", file, err)
		}
	}
	if _, _, err := backend.StatPoint(ctx, viaAlias); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("StatPoint through a symlinked site folder: %v", err)
	}
	manifest, files := testSFTPPoint(t, s.State.ClusterID, "point-2")
	// Refused (the filesystem kind reports its own error, SFTP ErrBackupConflict), never written.
	if _, err := backend.Publish(ctx, path.Dir(viaAlias)+"/point-2", manifest, files); err == nil {
		t.Fatal("published through a symlinked folder")
	}
	if _, err := os.Lstat(filepath.Join(root, filepath.FromSlash(ownDir), "point-2")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("publish wrote through the symlink: %v", err)
	}
	if page, err := queryBackupFiles(ctx, s, "repo-1", ".nex-link", "", "1"); err != nil || page.Content != nil || len(page.Entries) != 1 ||
		page.Entries[0].Type != protocol.BackupFileOther {
		t.Fatalf("symlinked Nex file was read: %+v, %v", page, err)
	}
	if _, err := queryBackupFiles(ctx, s, "repo-1", "alias", "", ""); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("explorer listed through a symlink: %v", err)
	}
}

// The point leaves the listing before its files are gone. A replay of an explicit
// delete must still finish that point, even when the original cluster is gone.
func TestSharedPointDeleteResumesAfterRename(t *testing.T) {
	for kind, makeCase := range backendCases {
		t.Run(kind, func(t *testing.T) {
			c := makeCase(t)
			const point = "site/other/vms/app/point-a"
			seedRawBackendPoint(t, c, point, "cluster-2")
			ctx := context.Background()
			_, digest, err := c.backend.StatPoint(ctx, point)
			if err != nil {
				t.Fatal(err)
			}
			c.crashMidDelete(t, point)
			req := pointDeleteRequest([]string{"point-a"}, 0, false)
			result := protocol.BackupOrphanPointResult{RecoveryPointID: "point-a", Path: point, ClusterID: "cluster-2", ManifestSHA256: digest, Status: "pending"}
			if err := deleteOrphanedPoint(ctx, c.s, c.backend, backupListing{}, req, &result); err != nil || result.Status != "deleted" {
				t.Fatalf("resume: %+v, %v", result, err)
			}
			if c.has(t, point) || c.has(t, "site/other/vms/app/.deleting-point-a") {
				t.Fatal("interrupted delete left files behind")
			}
		})
	}
}
