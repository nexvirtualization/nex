// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// fixtureRepository copies the committed repository tree testdata/backup-repository/<name> into
// a fresh temporary folder and returns it, so a test can read or change its copy freely.
func fixtureRepository(t *testing.T, name string) string {
	t.Helper()
	source := filepath.Join("testdata", "backup-repository", name)
	if _, err := os.Stat(source); err != nil {
		t.Fatalf("backup repository fixture %s: %v", name, err)
	}
	dest := t.TempDir()
	copyFixtureTree(t, source, dest)
	return dest
}

// copyFixtureTree copies the files and folders under source into the existing folder dest.
func copyFixtureTree(t *testing.T, source, dest string) {
	t.Helper()
	err := filepath.WalkDir(source, func(from string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(source, from)
		if err != nil {
			return err
		}
		to := filepath.Join(dest, rel)
		if entry.IsDir() {
			return os.MkdirAll(to, 0755)
		}
		in, err := os.Open(from)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			out.Close()
			return err
		}
		return out.Close()
	})
	if err != nil {
		t.Fatal(err)
	}
}

const (
	fixtureSite    = "site-fixture"
	fixtureCluster = "cluster-fixture"
	fixtureRepo    = "repo-fixture-1"
)

// fixtureStore is a master of the fixture's cluster with a repository registered over mount.
func fixtureStore(t *testing.T, mount string) (*Store, backupRepositoryStorage) {
	t.Helper()
	s := peerStore(t, "host-fixture-a", fixtureCluster)
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	repo, err := upsertTestBackupRepository(s, protocol.BackupRepository{
		ID: fixtureRepo, ClusterID: fixtureCluster, SiteName: fixtureSite, Name: "Fixture", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/fixture"}, MountPath: mount,
	})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := openBackupRepositoryStorage(s, repo)
	if err != nil {
		t.Fatal(err)
	}
	return s, backend
}

// The v098 fixtures cover VM manifests 1 and 3 and application manifests 2 and 4.
// The first v1 build uses VM 3 and application 4. Add new versions with
// backup_format_fixture_gen_test.go without regenerating committed fixtures.
func TestBackupFixturesListAndVerify(t *testing.T) {
	for _, tc := range []struct {
		name     string
		versions map[int]int
	}{
		{"v098", map[int]int{1: 2, 2: 1, 3: 3, 4: 1}},
		{"v1", map[int]int{3: 5, 4: 2}},
		{"references", map[int]int{3: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) { listAndVerifyFixture(t, tc.name, tc.versions) })
	}
}

func listAndVerifyFixture(t *testing.T, name string, wantVersions map[int]int) {
	mount := fixtureRepository(t, name)
	s, backend := fixtureStore(t, mount)
	scan, err := scanBackupRepository(context.Background(), s, backend, fixtureRepo)
	if err != nil {
		t.Fatal(err)
	}
	if scan.Incomplete || slices.ContainsFunc(scan.Points, func(p protocol.BackupRecoveryPoint) bool { return p.Unrestorable != "" }) {
		t.Fatalf("fixture scan incomplete=%v points %+v", scan.Incomplete, scan.Points)
	}
	// Three scenarios of VM points (two fulls, a full with two incrementals) and two application points.
	want := 7
	if name == "references" {
		want = 1
	}
	if len(scan.Points) != want {
		t.Fatalf("fixture lists %d points, want %d: %+v", len(scan.Points), want, scan.Points)
	}
	versions := map[int]int{}
	for _, point := range scan.Points {
		manifest, digest, err := backend.StatPoint(context.Background(), point.Path)
		if err != nil {
			t.Fatalf("point %s: %v", point.ID, err)
		}
		if err := manifest.Valid(); err != nil {
			t.Fatalf("point %s manifest: %v", point.ID, err)
		}
		if point.ClusterID != fixtureCluster || point.ManifestSHA256 != digest || manifest.ClusterID != fixtureCluster {
			t.Fatalf("point %s identity %+v digest %s", point.ID, point, digest)
		}
		if name == "references" {
			r := manifest.References
			if r == nil || len(r.Networks) != 1 || r.Networks[0].Name != "LAN" || len(r.Storages) != 1 || r.Storages[0].Name != "Local" {
				t.Fatalf("missing recorded resources: %+v", r)
			}
		} else if manifest.References != nil {
			t.Fatalf("frozen point %s unexpectedly has references", point.ID)
		}
		versions[manifest.Version]++
		// The stored files are checked against the manifest without the repository reader.
		for _, artifact := range fixtureArtifacts(manifest) {
			raw, err := os.ReadFile(filepath.Join(mount, filepath.FromSlash(point.Path), filepath.FromSlash(artifact.Filename)))
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(raw)
			if hex.EncodeToString(sum[:]) != artifact.SHA256 || int64(len(raw)) != artifact.Size {
				t.Fatalf("point %s artifact %s does not match its manifest", point.ID, artifact.Filename)
			}
		}
		if len(manifest.Disks) != 0 {
			// A VM point restores: its staged copy passes the checks a restore makes before it writes.
			spec, err := admitRestoreSpec(manifest)
			if err != nil {
				t.Fatalf("point %s spec: %v", point.ID, err)
			}
			src, err := stageRestorePoint(context.Background(), backend, point.Path, t.TempDir(), manifest)
			if err != nil {
				t.Fatalf("point %s staging: %v", point.ID, err)
			}
			if _, err := vmhost.CheckRestoreSource(context.Background(), src, spec); err != nil {
				t.Fatalf("point %s cannot be restored: %v", point.ID, err)
			}
		}
		if manifest.CBT == nil {
			continue
		}
		chain, err := resolveBackupCBT(context.Background(), backend, point.Path, manifest)
		if err != nil {
			t.Fatalf("point %s chain: %v", point.ID, err)
		}
		if len(chain) != manifest.CBT.Depth+1 || chain[len(chain)-1].RecoveryPointID != manifest.CBT.RootID ||
			chain[len(chain)-1].CBT.Depth != 0 || path.Base(point.Path) != manifest.RecoveryPointID {
			t.Fatalf("point %s chain %d long ends at %s, root %s", point.ID, len(chain), chain[len(chain)-1].RecoveryPointID, manifest.CBT.RootID)
		}
	}
	if !fixtureCountsEqual(versions, wantVersions) {
		t.Fatalf("fixture manifest versions %v, want %v", versions, wantVersions)
	}
	depths := []int{}
	for _, point := range scan.Points {
		if point.Chain.RootID != "" {
			depths = append(depths, point.Chain.Depth)
		}
	}
	slices.Sort(depths)
	if name != "references" && !slices.Equal(depths, []int{0, 1, 2}) {
		t.Fatalf("incremental chain depths %v, want [0 1 2]", depths)
	}
}

func fixtureCountsEqual(got, want map[int]int) bool {
	if len(got) != len(want) {
		return false
	}
	for k, v := range want {
		if got[k] != v {
			return false
		}
	}
	return true
}

// fixtureArtifacts lists every file a manifest names: disks, firmware and application folders.
func fixtureArtifacts(manifest protocol.BackupManifest) []protocol.BackupDiskArtifact {
	artifacts := slices.Clone(manifest.Disks)
	for _, fw := range manifest.Firmware {
		artifacts = append(artifacts, protocol.BackupDiskArtifact{Filename: fw.Filename, Size: fw.Size, SHA256: fw.SHA256})
	}
	for _, volume := range manifest.Volumes {
		artifacts = append(artifacts, protocol.BackupDiskArtifact{Filename: volume.Filename, Size: volume.Size, SHA256: volume.SHA256})
	}
	return artifacts
}
