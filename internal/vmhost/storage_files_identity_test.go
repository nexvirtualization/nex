// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// A local repository's identity carries the UUID of the filesystem on the block device its
// covering mount comes from, whatever optional fields the mount has; a mount of anything else
// has none.
func TestLocalFilesystemIdentityReadsTheFilesystemUUID(t *testing.T) {
	var asked []string
	setForTest(t, &localFilesUUID, func(device string) string {
		asked = append(asked, device)
		return "uuid-" + filepath.Base(device)
	})
	mounts := []byte("10 1 8:1 / / rw shared:1 - ext4 /dev/root rw\n" +
		"11 10 9:0 /data /srv/repo rw shared:2 master:3 - xfs /dev/md0 rw\n" +
		"12 10 0:40 / /srv/pool rw - zfs tank/nex rw,xattr\n" +
		"13 10 8:3 / /srv/by\\040label rw - ext4 /dev/disk/by-label/data\\040disk rw\n")
	for path, want := range map[string]struct{ uuid, device string }{
		"/srv/repo/images":   {"uuid-md0", "/dev/md0"},
		"/var/lib/nex":       {"uuid-root", "/dev/root"},
		"/srv/by label/vms":  {"uuid-data disk", "/dev/disk/by-label/data disk"},
		"/srv/pool/datasets": {"", ""},
	} {
		asked = nil
		id, err := localFilesystemIdentity(path, "1234", mounts)
		if err != nil || id.FilesystemUUID != want.uuid || want.device != "" && !slices.Equal(asked, []string{want.device}) || want.device == "" && asked != nil {
			t.Errorf("identity of %s = %+v, %v; blkid asked %v", path, id, err, asked)
		}
	}
}

// A filesystem whose UUID changed is not the one registered.
func TestLocalFilesIdentityVerifiesTheFilesystemUUID(t *testing.T) {
	mounts := []byte("10 1 8:1 / / rw - ext4 /dev/root rw\n11 10 8:2 / /srv/repo rw - xfs /dev/sdb1 rw\n")
	uuid := "0b4e7c1a-5d2f-4c3e-9a8b-7f6e5d4c3b2a"
	access := storageAccess{Path: "/srv/repo", FilesystemID: "1234"}
	setForTest(t, &localFilesInspect, func(protocol.StorageRegistration) (storageAccess, error) { return access, nil })
	setForTest(t, &localFilesMountInfo, func() ([]byte, error) { return mounts, nil })
	setForTest(t, &localFilesUUID, func(string) string { return uuid })
	id, err := observedLocalFilesIdentity(access)
	if err != nil || id.FilesystemUUID != uuid {
		t.Fatalf("observed identity = %+v, %v", id, err)
	}
	stored := protocol.StorageRegistration{Kind: protocol.StorageKindLocal, Path: access.Path, Identity: protocol.StorageIdentity{Local: id}}
	if err := verifyLocalFilesIdentity(stored); err != nil {
		t.Fatal(err)
	}
	uuid = "ffffffff-ffff-4fff-8fff-ffffffffffff"
	if err := verifyLocalFilesIdentity(stored); err == nil {
		t.Fatal("a filesystem with another UUID was accepted")
	}
	uuid = ""
	if err := verifyLocalFilesIdentity(stored); err != nil {
		t.Fatalf("a UUID blkid could not read was taken as a mismatch: %v", err)
	}
	access.FilesystemID, uuid = "5678", id.FilesystemUUID
	if err := verifyLocalFilesIdentity(stored); err != nil {
		t.Fatalf("an XFS disk with a new device number was taken as another filesystem: %v", err)
	}
	xfs := mounts
	mounts = bytes.Replace(mounts, []byte("- xfs"), []byte("- btrfs"), 1)
	if err := verifyLocalFilesIdentity(stored); err == nil {
		t.Fatal("another Btrfs subvolume was accepted")
	}
	mounts = xfs
	uuid = ""
	if err := verifyLocalFilesIdentity(stored); err == nil {
		t.Fatal("another filesystem without a readable UUID was accepted")
	}
	access.FilesystemID, uuid = "1234", "0b4e7c1a-5d2f-4c3e-9a8b-7f6e5d4c3b2a"
	id.FilesystemUUID = ""
	if err := verifyLocalFilesIdentity(stored); err != nil {
		t.Fatalf("a registration without a UUID was refused: %v", err)
	}
}

// Local storage is only added with its filesystem's identity: without it Core could never tell a
// deleted disk from an unmounted one, and storage with kept disks could not be detached again.
func TestLocalStorageNeedsItsFilesystemIdentity(t *testing.T) {
	setForTest(t, &trustedManagedPathFn, func(string) error { return nil })
	path := t.TempDir()
	access := storageAccess{Path: path, FilesystemID: "registered", Available: 100 << 30}
	setForTest(t, &storagePrepareAtFn, func(context.Context, protocol.StorageRegistration, string) (storageAccess, error) { return access, nil })
	setForTest(t, &managedStorageReadyFn, func(context.Context, protocol.StorageRegistration, uint64) (storageAccess, error) { return access, nil })
	mountTestFilesystem(t, "registered")
	setForTest(t, &nativeRun, func(_ context.Context, name string, _ ...string) ([]byte, error) {
		if name == "id" {
			return []byte(strconv.Itoa(os.Getuid())), nil
		}
		return nil, nil
	})
	engine := NewManaged(t.TempDir())
	register := func(id string) protocol.Result {
		t.Helper()
		storage := protocol.StorageRegistration{ID: id, ClusterID: "cluster-1", HostID: "host-1", Name: "Local", Path: path, Kind: protocol.StorageKindLocal}
		r, err := engine.Execute(context.Background(), protocol.Command{OperationID: "register-" + id, Kind: "storage-register", Storage: &storage}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	mounts, inspect := localFilesMountInfo, localFilesInspect
	localFilesMountInfo = func() ([]byte, error) { return nil, errors.New("cannot read") }
	if r := register("unreadable"); r.Status != "failed" || !strings.Contains(r.Error, "Core could not identify the filesystem this folder is on") {
		t.Fatalf("registration without an identity = %+v", r)
	}
	localFilesMountInfo = mounts
	localFilesInspect = func(protocol.StorageRegistration) (storageAccess, error) { return storageAccess{}, errors.New("gone") }
	if r := register("gone"); r.Status != "failed" || !strings.Contains(r.Error, "Core could not identify the filesystem this folder is on") {
		t.Fatalf("registration of a filesystem that went away = %+v", r)
	}
	localFilesInspect = inspect
	if r := register("repo"); r.Status != "succeeded" {
		t.Fatalf("registration = %+v", r)
	}
	j, err := engine.readJournal("register-repo.json")
	if err != nil || !filesystemRecorded(*j.AppliedStorage) {
		t.Fatalf("journal = %+v, %v", j.AppliedStorage, err)
	}
}
