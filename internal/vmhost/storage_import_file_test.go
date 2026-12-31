// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// fileImportLab registers an existing NFS export: the engine's native mount is replaced by a
// directory that is the share's data root, and the IDs it was mounted under are kept.
type fileImportLab struct {
	t        *testing.T
	e        *ManagedEngine
	root     string
	prepared []string
}

func newFileImportLab(t *testing.T) *fileImportLab {
	t.Helper()
	// The share is mounted where Core mounts one, under storageMountRoot/<ID>. The record's own
	// ID is the real directory; the provisional ID Core first mounts under is a link to it.
	mountRoot := t.TempDir()
	setForTest(t, &storageMountRoot, mountRoot)
	l := &fileImportLab{t: t, e: NewManaged(filepath.Join(t.TempDir(), "managed")), root: filepath.Join(mountRoot, fileRecoveryTestRepo)}
	if err := os.MkdirAll(l.e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(l.root, 0700); err != nil {
		t.Fatal(err)
	}
	access := func(id string) storageAccess {
		path := filepath.Join(mountRoot, id)
		if path != l.root {
			if err := os.Symlink(l.root, path); err != nil && !os.IsExist(err) {
				t.Fatal(err)
			}
		}
		return storageAccess{Path: path, Health: "healthy", Available: 2 << 30,
			Observed: protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "nas.example.test", Export: "/vms"}}}
	}
	setForTest(t, &storagePrepareAtFn, func(_ context.Context, s protocol.StorageRegistration, _ string) (storageAccess, error) {
		l.prepared = append(l.prepared, s.ID)
		return access(s.ID), nil
	})
	setForTest(t, &managedStorageReadyFn, func(_ context.Context, s protocol.StorageRegistration, _ uint64) (storageAccess, error) {
		return access(s.ID), nil
	})
	return l
}

func (l *fileImportLab) command(operationID string) protocol.Command {
	return protocol.Command{OperationID: operationID, Kind: "storage-register",
		Storage: &protocol.StorageRegistration{ClusterID: "cluster-1", HostID: "host-1", Name: "Recovered NAS", Kind: protocol.StorageKindNFS,
			Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nas.example.test", Export: "/vms"}}},
		StorageImport: &protocol.StorageImportRequest{Confirmation: "IMPORT nas.example.test:/vms"}}
}

// writeRecord leaves the record of repository repo-nfs on the share, as the cluster that lost it wrote it.
func (l *fileImportLab) writeRecord(edit func(*SharedLVMManifest)) {
	l.t.Helper()
	_, m := fileRecoveryTestManifest(l.t)
	m.WrittenAt = time.Date(2026, 10, 29, 8, 0, 0, 0, time.UTC)
	if edit != nil {
		edit(&m)
	}
	loc := FileRecoveryLocation{Root: l.root, Kind: protocol.StorageKindNFS, Directory: m.Repository.fileDirectory()}
	if err := WriteFileRecovery(context.Background(), loc, m); err != nil {
		l.t.Fatal(err)
	}
}

func (l *fileImportLab) execute(c protocol.Command) protocol.Result {
	l.t.Helper()
	r, err := l.e.Execute(context.Background(), c, nil)
	if err != nil {
		l.t.Fatal(err)
	}
	return r
}

// repositories are the NFS repositories this engine projects, read from a fresh engine so every
// journal is validated again.
func (l *fileImportLab) repositories() []protocol.StorageRegistration {
	l.t.Helper()
	applied, checks := NewManaged(l.e.stateDir).AppliedStorage()
	for _, check := range checks {
		if check.Status != "healthy" {
			l.t.Fatalf("journal re-read: %+v", checks)
		}
	}
	var found []protocol.StorageRegistration
	for _, s := range applied {
		if s.StorageKind() == protocol.StorageKindNFS {
			found = append(found, s)
		}
	}
	return found
}

func TestStorageImportRestoresTheRecordedFileRepositoryIdentity(t *testing.T) {
	l := newFileImportLab(t)
	l.writeRecord(nil)
	c := l.command("import-1")
	if r := l.execute(c); r.Status != "succeeded" {
		t.Fatalf("import = %+v", r)
	}
	found := l.repositories()
	if len(found) != 1 || found[0].ID != fileRecoveryTestRepo || found[0].Generation != 2 || found[0].Name != "Recovered NAS" || found[0].Path != l.root {
		t.Fatalf("imported repositories = %+v", found)
	}
	// The share was mounted under the ID Core allocated to read the record, then again under the
	// restored ID, where the recorded VM paths point.
	if len(l.prepared) != 2 || l.prepared[0] == fileRecoveryTestRepo || l.prepared[0] == "" || l.prepared[1] != fileRecoveryTestRepo {
		t.Fatalf("mounts = %q", l.prepared)
	}
	if r := l.execute(c); r.Status != "succeeded" || len(l.prepared) != 2 || l.repositories()[0].ID != fileRecoveryTestRepo {
		t.Fatalf("replayed import = %+v after %q", r, l.prepared)
	}
	// The same share cannot be imported twice.
	if r := l.execute(l.command("import-2")); r.Status != "failed" || len(l.repositories()) != 1 {
		t.Fatalf("second import of a registered share = %+v", r)
	}
}

// A share this cluster detached holds its old ID only as a tombstone, so importing it again
// restores that ID, above the tombstone's generation so the registration is projected again.
func TestStorageImportAfterDetachRestoresTheFileRepositoryIdentity(t *testing.T) {
	l := newFileImportLab(t)
	l.writeRecord(nil)
	if r := l.execute(l.command("import-1")); r.Status != "succeeded" {
		t.Fatalf("import = %+v", r)
	}
	registered := l.repositories()[0]
	detach := managedJournal{Command: protocol.Command{OperationID: "detach-1", Kind: "storage-detach", StorageLifecycle: &protocol.StorageLifecycleRequest{
		Action: "detach", RepositoryID: registered.ID, ClusterID: registered.ClusterID, HostID: registered.HostID, ExpectedGeneration: registered.Generation}},
		Result: protocol.Result{OperationID: "detach-1", Status: "succeeded"}, Stage: "verified"}
	if err := l.e.save(detach); err != nil {
		t.Fatal(err)
	}
	if got := l.repositories(); len(got) != 0 {
		t.Fatalf("repositories after the detach = %+v", got)
	}
	if r := l.execute(l.command("import-2")); r.Status != "succeeded" {
		t.Fatalf("import after detach = %+v", r)
	}
	// The detach tombstones the repository one generation up, and the new registration sits above it.
	want := registered.Generation + 2
	if got := l.repositories(); len(got) != 1 || got[0].ID != fileRecoveryTestRepo || got[0].Generation != want {
		t.Fatalf("repositories after the second import = %+v, want %s at generation %d", got, fileRecoveryTestRepo, want)
	}
	// Still registered, it cannot be imported again.
	if r := l.execute(l.command("import-3")); r.Status != "failed" || len(l.repositories()) != 1 {
		t.Fatalf("third import = %+v", r)
	}
}

func TestStorageImportOverAnUnclaimedFileRecordIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*fileImportLab)
	}{
		{"no record", func(*fileImportLab) {}},
		{"another share's marker", func(l *fileImportLab) {
			l.writeRecord(nil)
			if err := os.WriteFile(filepath.Join(l.root, FileRecoveryDirectory, fileRecoveryMarkerName), []byte("fedcba9876543210fedcba9876543210"), 0600); err != nil {
				t.Fatal(err)
			}
		}},
		{"damaged record", func(l *fileImportLab) {
			l.writeRecord(nil)
			for slot := range fileRecoverySlotCount {
				if err := os.WriteFile(fileRecoverySlotPath(filepath.Join(l.root, FileRecoveryDirectory), slot), []byte("damaged"), 0600); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{"another directory of the share", func(l *fileImportLab) {
			l.writeRecord(func(m *SharedLVMManifest) {
				m.Repository.NFS.Directory = "other"
				m.VMs[0].Repositories = []SharedLVMManifestRepository{m.Repository}
				m.VMs[0].Layout.Disks = []string{filepath.Join(m.Repository.vmDirectory(m.VMs[0].Spec), "disk-0.qcow2")}
				m.VMs[0].Layout.NVRAM = ""
			})
		}},
		{"ID already used", func(l *fileImportLab) {
			l.writeRecord(nil)
			old := protocol.StorageRegistration{ID: fileRecoveryTestRepo, ClusterID: "cluster-1", HostID: "host-1", Name: "Old", Kind: protocol.StorageKindNFS, Generation: 1,
				Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/old"}}}
			if err := l.e.save(managedJournal{Command: protocol.Command{OperationID: "old-nfs", Kind: "storage-register", Storage: &old},
				Result: protocol.Result{OperationID: "old-nfs", Status: "succeeded"}, AppliedStorage: &old, Stage: "applied"}); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newFileImportLab(t)
			tc.setup(l)
			r := l.execute(l.command("import-1"))
			var imported *protocol.StorageRegistration
			for _, s := range l.repositories() {
				if s.Name == "Recovered NAS" {
					imported = &s
				}
			}
			if tc.name == "no record" {
				if r.Status != "succeeded" || imported == nil || imported.ID == fileRecoveryTestRepo || imported.ID == "" || imported.Generation != 1 || len(l.prepared) != 1 {
					t.Fatalf("import = %+v, repository %+v after %q", r, imported, l.prepared)
				}
				return
			}
			// A record the import did not restore would leave the repository unable to keep its
			// own record, so the registration is refused with the way out.
			if r.Status != "failed" || imported != nil || !strings.Contains(r.Error, FileRecoveryDirectory) {
				t.Fatalf("import over an unclaimed record = %+v, repository %+v", r, imported)
			}
		})
	}
}

// An ordinary registration of a share that holds a recovery record is refused the same way.
func TestFileRegistrationOverAnExistingRecordIsRefused(t *testing.T) {
	l := newFileImportLab(t)
	l.writeRecord(nil)
	c := l.command("register-1")
	c.StorageImport = nil
	if r := l.execute(c); r.Status != "failed" || !strings.Contains(r.Error, "Import existing data") || len(l.repositories()) != 0 {
		t.Fatalf("registration over a record = %+v, %+v", r, l.repositories())
	}
	// A member preparing the master's repository finds the master's own record and is not refused.
	other := filepath.Join(storageMountRoot, "other")
	if err := os.Symlink(l.root, other); err != nil {
		t.Fatal(err)
	}
	share := protocol.StorageRegistration{ID: "other", Kind: protocol.StorageKindNFS, Path: other,
		Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nas.example.test", Export: "/vms"}}}
	if err := refuseUnclaimedFileRecord(context.Background(), share); err == nil {
		t.Fatal("a registration of another ID over the record was allowed")
	}
	member := WithExpectedStorageIdentity(context.Background(), protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "nas.example.test", Export: "/vms"}})
	if err := refuseUnclaimedFileRecord(member, share); err != nil {
		t.Fatalf("member preparation refused: %v", err)
	}
}

// A record a newer Core wrote, or one Core could not read at all, is no proof the share has none:
// the import fails before it commits a new identity, and mounts nothing it keeps.
func TestStorageImportFailsWhenItsFileRecordCannotBeUsed(t *testing.T) {
	l := newFileImportLab(t)
	l.writeRecord(nil)
	writeFileRecoveryTestSlot(t, FileRecoveryLocation{Root: l.root}, 0, 99, fileRecoverySlotFormat+1, []byte("{}"))
	writeFileRecoveryTestSlot(t, FileRecoveryLocation{Root: l.root}, 1, 98, fileRecoverySlotFormat+1, []byte("{}"))
	r := l.execute(l.command("import-1"))
	if r.Status != "failed" || len(l.repositories()) != 0 {
		t.Fatalf("import of a share with a newer record = %+v, %+v", r, l.repositories())
	}
	if want := "this share holds a Nex recovery record written by a newer Nex Core. Update Nex Core on this host, then try again."; r.Error != want {
		t.Fatalf("import error = %q, want %q", r.Error, want)
	}
}

func TestStorageFilesLocalMountIdentityNamespaceRoots(t *testing.T) {
	const mounts = "10 1 8:1 / / rw - ext4 /dev/root rw\n" +
		"11 10 8:2 /data /srv/repo rw - ext4 /dev/data rw\n"
	const namespace = "12 10 0:4 net:[12345] /run/netns/example rw - nsfs nsfs rw\n"
	for _, table := range []string{namespace + mounts, mounts + namespace} {
		id, err := localFilesystemIdentity("/srv/repo/images", "1234", []byte(table))
		if err != nil {
			t.Fatalf("unrelated namespace mount rejected: %v", err)
		}
		if id.FilesystemID != "1234" || id.MountPoint != "/srv/repo" || id.MountRoot != "/data" {
			t.Fatalf("mount identity = %+v", id)
		}
	}
	for _, path := range []string{"/run/netns/example", "/run/netns/example/child"} {
		if _, err := localFilesystemIdentity(path, "1234", []byte(mounts+namespace)); err == nil {
			t.Fatalf("namespace root covering %q accepted", path)
		}
	}
}

func TestStorageFilesLocalMountIdentity(t *testing.T) {
	root := []byte("10 1 8:1 / / rw - ext4 /dev/root rw\n")
	mounted := append(append([]byte{}, root...), []byte("11 10 8:2 /data /srv/repo rw - ext4 /dev/data rw\n")...)
	id, err := localFilesystemIdentity("/srv/repo/images", "1234", mounted)
	if err != nil || id.MountPoint != "/srv/repo" || id.MountRoot != "/data" {
		t.Fatalf("mount identity = %+v, %v", id, err)
	}
	oldInspect, oldMounts := localFilesInspect, localFilesMountInfo
	t.Cleanup(func() { localFilesInspect, localFilesMountInfo = oldInspect, oldMounts })
	access := storageAccess{Path: "/srv/repo/images", FilesystemID: "1234"}
	localFilesInspect = func(protocol.StorageRegistration) (storageAccess, error) { return access, nil }
	localFilesMountInfo = func() ([]byte, error) { return mounted, nil }
	stored := protocol.StorageRegistration{Kind: protocol.StorageKindLocal, Path: access.Path, Identity: protocol.StorageIdentity{Local: id}}
	// The applied registration is journaled and subsequently decoded for adoption.
	raw, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	var adopted protocol.StorageRegistration
	if err := json.Unmarshal(raw, &adopted); err != nil {
		t.Fatal(err)
	}
	if err := verifyLocalFilesIdentity(adopted); err != nil {
		t.Fatal(err)
	}
	access.FilesystemID = "5678"
	if err := verifyLocalFilesIdentity(adopted); err == nil {
		t.Fatal("replacement filesystem accepted")
	}
	access.FilesystemID = "1234"
	localFilesMountInfo = func() ([]byte, error) { return root, nil }
	if err := verifyLocalFilesIdentity(adopted); err == nil {
		t.Fatal("unmounted bind on same filesystem accepted")
	}
	adopted.Identity = protocol.StorageIdentity{}
	if err := verifyLocalFilesIdentity(adopted); err == nil {
		t.Fatal("legacy registration silently rebound")
	}
	if _, err := localFilesystemIdentity(access.Path, "0000000000000000", mounted); err == nil {
		t.Fatal("unavailable filesystem ID accepted")
	}
}

func authoritySharedLVMStorage() protocol.StorageRegistration {
	wwid := "3600508b400105e210000900000490000"
	source := sharedInitializationSource(wwid)
	source.VolumeGroup = "nex_0123456789abcdef0123456789abcdef"
	return protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "member-1", Name: "signed-name", Generation: 7,
		Kind: protocol.StorageKindISCSI, Source: protocol.StorageSource{ISCSI: source}, Path: "/dev/" + source.VolumeGroup,
		Identity: protocol.StorageIdentity{ISCSI: &protocol.ISCSIStorageIdentity{TargetIQN: source.TargetIQN, LUN: source.LUN, WWID: wwid, VolumeGroupUUID: "Xy3abc-1234"}}}
}

func TestAuthoritySharedLVMImportRetriesWithoutFormattingAndRejectsStaleAccess(t *testing.T) {
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	storage := authoritySharedLVMStorage()
	available := false
	setForTest(t, &storagePrepareAtFn, func(ctx context.Context, got protocol.StorageRegistration, _ string) (storageAccess, error) {
		if _, initializing := ctx.Value(iscsiInitializeKey{}).(iscsiInitialization); initializing || got.Source.ISCSI.VolumeGroup != storage.Source.ISCSI.VolumeGroup {
			t.Fatal("authority adoption attempted initialization or changed its signed VG")
		}
		if !available {
			return storageAccess{}, errors.New("native SAN attachment is unavailable")
		}
		return storageAccess{Path: storage.Path, Observed: storage.Identity, Health: "healthy", Available: 2 << 30}, nil
	})
	setForTest(t, &managedStorageReadyFn, func(context.Context, protocol.StorageRegistration, uint64) (storageAccess, error) {
		if !available {
			return storageAccess{}, errors.New("native SAN attachment is unavailable")
		}
		return storageAccess{Path: storage.Path, Observed: storage.Identity, Health: "healthy", Available: 2 << 30}, nil
	})
	if err := e.ImportClusterSharedLVMStorage(context.Background(), "authority-import", storage); err == nil {
		t.Fatal("unproved attachment became a successful authority import")
	}
	if projected, _ := e.AppliedStorage(); len(projected) != 0 {
		t.Fatalf("failed import fabricated an applied repository: %+v", projected)
	}
	available = true
	if err := e.ImportClusterSharedLVMStorage(context.Background(), "authority-import", storage); err != nil {
		t.Fatalf("same-operation retry did not import the restored native attachment: %v", err)
	}
	restarted := NewManaged(e.stateDir)
	projected, _ := restarted.AppliedStorage()
	if len(projected) != 1 || projected[0].ID != storage.ID || projected[0].Generation != storage.Generation || projected[0].Name != storage.Name ||
		!reflect.DeepEqual(projected[0].Source, storage.Source) || !StorageIdentityMatchesExpected(storage.Identity, projected[0].Identity) {
		t.Fatalf("fresh Core projection lost signed completed storage: %+v", projected)
	}
	available = false
	if err := restarted.ImportClusterSharedLVMStorage(context.Background(), "authority-import", storage); err == nil {
		t.Fatal("old successful import concealed a now-unavailable native attachment")
	}
}

func TestAuthoritySharedLVMImportPreservesGenerationIdentityAndTombstones(t *testing.T) {
	for _, scenario := range []string{"older-name", "newer-local-generation", "different-vg", "local-tombstone"} {
		t.Run(scenario, func(t *testing.T) {
			e := NewManaged(filepath.Join(t.TempDir(), "managed"))
			if err := os.MkdirAll(e.stateDir, 0700); err != nil {
				t.Fatal(err)
			}
			desired := authoritySharedLVMStorage()
			current := desired
			current.Name, current.Generation = "stale-name", 3
			if scenario == "newer-local-generation" {
				current.Generation = desired.Generation + 1
			}
			if scenario == "different-vg" {
				source := *current.Source.ISCSI
				source.VolumeGroup = "nex_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
				current.Source.ISCSI = &source
			}
			intent := current
			intent.Path, intent.Identity, intent.Access, intent.Capabilities = "", protocol.StorageIdentity{}, protocol.StorageAccess{}, protocol.StorageCapabilities{}
			if err := e.save(managedJournal{Command: protocol.Command{OperationID: "old-import", Kind: "storage-register", Storage: &intent}, AppliedStorage: &current,
				Result: protocol.Result{OperationID: "old-import", Status: "succeeded", ObservedAt: time.Now().UTC()}}); err != nil {
				t.Fatal(err)
			}
			if scenario == "local-tombstone" {
				if err := e.save(managedJournal{Command: protocol.Command{OperationID: "old-detach", Kind: "storage-detach",
					StorageLifecycle: &protocol.StorageLifecycleRequest{Action: "detach", RepositoryID: current.ID, ClusterID: current.ClusterID, HostID: current.HostID, ExpectedGeneration: current.Generation}},
					Result: protocol.Result{OperationID: "old-detach", Status: "succeeded", ObservedAt: time.Now().UTC()}}); err != nil {
					t.Fatal(err)
				}
			}
			setForTest(t, &storagePrepareAtFn, func(ctx context.Context, _ protocol.StorageRegistration, _ string) (storageAccess, error) {
				if scenario != "older-name" {
					t.Fatal("conflicting authority reached native preparation")
				}
				if _, initializing := ctx.Value(iscsiInitializeKey{}).(iscsiInitialization); initializing {
					t.Fatal("stale metadata adoption tried to format the LUN")
				}
				return storageAccess{Path: desired.Path, Observed: desired.Identity, Health: "healthy", Available: 2 << 30}, nil
			})
			setForTest(t, &managedStorageReadyFn, func(context.Context, protocol.StorageRegistration, uint64) (storageAccess, error) {
				return storageAccess{Path: desired.Path, Observed: desired.Identity, Health: "healthy", Available: 2 << 30}, nil
			})
			err := e.ImportClusterSharedLVMStorage(context.Background(), "new-authority-import", desired)
			if scenario == "older-name" {
				if err != nil {
					t.Fatal(err)
				}
				projected, _ := e.AppliedStorage()
				if len(projected) != 1 || projected[0].Generation != desired.Generation || projected[0].Name != desired.Name {
					t.Fatalf("older member metadata replaced signed authority: %+v", projected)
				}
			} else if err == nil {
				t.Fatalf("%s was overwritten by older/conflicting authority", scenario)
			}
		})
	}
}

// hostImportLab imports existing data on this host's own disks: a ZFS pool or a local
// filesystem. Native commands are fakes; the dataset or filesystem is a directory, dataRoot, and
// every Core attachment of it, under storageMountRoot/<ID>, is a link to it.
type hostImportLab struct {
	t         *testing.T
	e         *ManagedEngine
	dataRoot  string
	poolOn    bool // the pool is imported
	foreign   bool // another system imported the pool last
	lastNode  string
	zdb       string // the configuration of the pool while it is not imported
	commands  []string
	prepared  []protocol.StorageRegistration
	mountedAt map[string]bool
	mount     string // the type and source of the filesystem holding everything, as the mount table lists it
	lsblk     func() string
}

const hostImportUUID = "3f1c2b4a-8d7e-4f6a-9b5c-1e2d3c4b5a69"

func newHostImportLab(t *testing.T) *hostImportLab {
	t.Helper()
	root := t.TempDir()
	setForTest(t, &storageMountRoot, filepath.Join(root, "storage"))
	setForTest(t, &storageUnitRoot, filepath.Join(root, "units"))
	setForTest(t, &fileRecoverySystemVolume, func(string) (bool, error) { return false, nil })
	setForTest(t, &zfsHostID, filepath.Join(root, "hostid"))
	l := &hostImportLab{t: t, e: NewManaged(filepath.Join(root, "managed")), dataRoot: filepath.Join(root, "data"), foreign: true, lastNode: "old-node", mountedAt: map[string]bool{}, mount: "ext4 /dev/sdb1"}
	l.lsblk = func() string { return l.disks("") }
	for _, dir := range []string{l.e.stateDir, l.dataRoot} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	record := func(name string, args []string) {
		l.commands = append(l.commands, name+" "+strings.Join(args, " "))
	}
	setForTest(t, &zfsProvisionRun, func(_ context.Context, name string, args ...string) ([]byte, error) {
		record(name, args)
		switch strings.Join(append([]string{name}, args[:min(len(args), 2)]...), " ") {
		case "zpool list -H":
			if l.poolOn {
				return []byte("rpool\ntank\n"), nil
			}
			return []byte("rpool\n"), nil
		case "zpool import -N":
			if l.foreign && !slices.Contains(args, "-f") {
				return nil, &commandError{message: "zpool failed", stderr: "cannot import 'tank': pool was previously in use from another system.\nLast accessed by " + l.lastNode + " (hostid=1a2b3c4d) at Mon Dec 21 09:00:00 2026\nThe pool can be imported, use 'zpool import -f' to import the pool.\n"}
			}
			l.poolOn = true
		case "zpool export tank":
			l.poolOn = false
		case "zfs mount tank/vms":
		default:
			t.Fatalf("unexpected command %s %q", name, args)
		}
		return nil, nil
	})
	setForTest(t, &nativeRun, func(_ context.Context, name string, args ...string) ([]byte, error) {
		record(name, args)
		switch {
		case name == "zpool" && slices.Equal(args, []string{"import"}):
			return []byte("   pool: tank\n     id: 1111\n  state: ONLINE\n status: The pool was last accessed by another system.\n config:\n\n\ttank  ONLINE\n"), nil
		case name == "zdb":
			return []byte(l.zdb), nil
		case name == "lsblk":
			return []byte(l.lsblk()), nil
		case name == "zfs" && args[0] == "get":
			return []byte("2222\n1000\nyes\n" + l.dataRoot + "\n"), nil
		case name == "zpool" && args[0] == "get":
			return []byte("1111\n"), nil
		case name == "zpool" && args[0] == "list":
			return []byte("ONLINE\n"), nil
		case name == "zfs" && args[0] == "list":
			return []byte("tank\tnex-old\tnone\tno\ntank/vms\tnex-old\t" + l.dataRoot + "\tno\n"), nil
		case name == "systemctl" && (args[0] == "daemon-reload" || args[0] == "enable" || args[0] == "disable"):
			if args[0] != "daemon-reload" {
				l.mountedAt[args[len(args)-1]] = args[0] == "enable"
			}
			if args[0] == "enable" {
				// The filesystem appears at the unit's mount point.
				unit, err := os.ReadFile(filepath.Join(storageUnitRoot, args[len(args)-1]))
				_, where, _ := strings.Cut(string(unit), "Where=")
				where, _, _ = strings.Cut(where, "\n")
				if err != nil || os.RemoveAll(where) != nil || os.Symlink(l.dataRoot, where) != nil {
					t.Fatalf("mount %s: %v", where, err)
				}
			}
			return nil, nil
		case name == "systemctl" && args[0] == "is-active":
			if !l.mountedAt[args[len(args)-1]] {
				return nil, errors.New("inactive")
			}
			return nil, nil
		case name == "systemctl" && args[0] == "start":
			l.mountedAt[args[len(args)-1]] = true
			return nil, nil
		case name == "findmnt" && args[len(args)-2] == "--mountpoint":
			return []byte(hostImportUUID + " " + args[len(args)-1] + "\n"), nil
		}
		t.Fatalf("unexpected command %s %q", name, args)
		return nil, nil
	})
	attach := func(s protocol.StorageRegistration) storageAccess {
		path := s.Path
		if path == "" {
			path = remoteMountPath(s)
		}
		if _, err := os.Stat(path); err != nil {
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.Symlink(l.dataRoot, path) != nil {
				t.Fatalf("attach %s: %v", path, err)
			}
		}
		a := storageAccess{Path: path, FilesystemID: "1234", Health: "healthy", Available: 2 << 30}
		if s.StorageKind() == protocol.StorageKindZFS {
			a.Observed = protocol.StorageIdentity{ZFS: &protocol.ZFSStorageIdentity{PoolGUID: "1111", DatasetGUID: "2222"}}
		}
		return a
	}
	setForTest(t, &storagePrepareAtFn, func(_ context.Context, s protocol.StorageRegistration, _ string) (storageAccess, error) {
		l.prepared = append(l.prepared, s)
		return attach(s), nil
	})
	setForTest(t, &managedStorageReadyFn, func(_ context.Context, s protocol.StorageRegistration, _ uint64) (storageAccess, error) {
		return attach(s), nil
	})
	setForTest(t, &localFilesInspect, func(s protocol.StorageRegistration) (storageAccess, error) { return attach(s), nil })
	mountID := testMountID(t, root)
	setForTest(t, &localFilesMountInfo, func() ([]byte, error) {
		return []byte(mountID + " 25 8:17 / / rw shared:1 - " + l.mount + " rw\n"), nil
	})
	setForTest(t, &localFilesUUID, func(string) string { return hostImportUUID })
	return l
}

// testMountID is the ID of the mount a test's directory lies on.
func testMountID(t *testing.T, dir string) string {
	t.Helper()
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	id, err := qemuProbeMountIDFile(f)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// disks is lsblk's report: the system disk, the filesystem to import on /dev/sdb1, mounted where
// Core's enabled units mount it, and more, further disks.
func (l *hostImportLab) disks(more string) string {
	var mounts []string
	for unit, on := range l.mountedAt {
		if on {
			content, err := os.ReadFile(filepath.Join(storageUnitRoot, unit))
			if err != nil {
				continue
			}
			_, where, _ := strings.Cut(string(content), "Where=")
			where, _, _ = strings.Cut(where, "\n")
			mounts = append(mounts, where)
		}
	}
	return `{"blockdevices":[` + testDisk("/dev/sda", "", "ext4", "55555555-6666-4777-8888-999999999999", "/", "/var") + `,` +
		testDisk("/dev/sdb", "", "ext4", hostImportUUID, mounts...) + more + `]}`
}

// testDisk is a disk with one partition, as lsblk reports it.
func testDisk(path, transport, fstype, uuid string, mounts ...string) string {
	points, _ := json.Marshal(append([]string{}, mounts...))
	return fmt.Sprintf(`{"path":%q,"tran":%q,"mountpoints":[null],"children":[{"path":%q,"fstype":%q,"uuid":%q,"size":1000,"mountpoints":%s}]}`, path, transport, path+"1", fstype, uuid, points)
}

// writeRecord leaves a recovery record of repository id on the data, as the host that lost it wrote it.
func (l *hostImportLab) writeRecord(kind, id string) {
	l.t.Helper()
	l.writeRecordIn("", kind, id)
}

// writeRecordIn leaves the record in a folder of the data.
func (l *hostImportLab) writeRecordIn(folder, kind, id string) {
	l.t.Helper()
	repo := SharedLVMManifestRepository{ID: id, Name: "Old", Generation: 2, Kind: kind}
	loc := FileRecoveryLocation{Root: filepath.Join(l.dataRoot, folder), Kind: kind}
	if err := os.MkdirAll(loc.Root, 0700); err != nil {
		l.t.Fatal(err)
	}
	if kind == protocol.StorageKindLocal {
		repo.FilesystemUUID, loc.FilesystemUUID, loc.MountPoint, loc.MountRoot = hostImportUUID, hostImportUUID, "/", "/"
	} else {
		l.mount = "zfs tank/vms"
		repo.PoolGUID, repo.DatasetGUID, loc.PoolGUID, loc.DatasetGUID = "1111", "2222", "1111", "2222"
	}
	if err := WriteFileRecovery(context.Background(), loc, fileRecoveryTestRecord(repo)); err != nil {
		l.t.Fatal(err)
	}
}

func (l *hostImportLab) zfsImport(operationID string, poweredOff bool) protocol.Command {
	return protocol.Command{OperationID: operationID, Kind: "storage-register",
		Storage: &protocol.StorageRegistration{ClusterID: "cluster-1", HostID: "host-1", Name: "Tank", Kind: protocol.StorageKindZFS,
			Source: protocol.StorageSource{ZFS: &protocol.ZFSStorageSource{Pool: "tank"}}},
		StorageImport: &protocol.StorageImportRequest{Confirmation: "IMPORT tank", FormerHostPoweredOff: poweredOff}}
}

func (l *hostImportLab) localImport(operationID string) protocol.Command {
	return protocol.Command{OperationID: operationID, Kind: "storage-register",
		Storage:       &protocol.StorageRegistration{ClusterID: "cluster-1", HostID: "host-1", Name: "Data disk", Kind: protocol.StorageKindLocal},
		StorageImport: &protocol.StorageImportRequest{Confirmation: "IMPORT " + hostImportUUID, FilesystemUUID: hostImportUUID}}
}

func (l *hostImportLab) execute(ctx context.Context, c protocol.Command) protocol.Result {
	l.t.Helper()
	r, err := l.e.Execute(ctx, c, nil)
	if err != nil {
		l.t.Fatal(err)
	}
	return r
}

func (l *hostImportLab) repositories() []protocol.StorageRegistration {
	l.t.Helper()
	applied, checks := NewManaged(l.e.stateDir).AppliedStorage()
	for _, check := range checks {
		if check.Status != "healthy" {
			l.t.Fatalf("journal re-read: %+v", checks)
		}
	}
	return applied
}

func (l *hostImportLab) ran(prefix string) int {
	n := 0
	for _, c := range l.commands {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

// A pool another system imported last is imported only once the operator confirms that system is
// powered off, and only then with -f; the record on its dataset restores the repository.
func TestZFSImportOfAPoolLastUsedElsewhereNeedsConfirmation(t *testing.T) {
	l := newHostImportLab(t)
	l.writeRecord(protocol.StorageKindZFS, "repo-zfs")
	r := l.execute(context.Background(), l.zfsImport("import-1", false))
	if want := "This pool was last used by host old-node. Confirm that host is powered off, then import again."; r.Status != "failed" || r.Error != want {
		t.Fatalf("unconfirmed import = %+v, want %q", r, want)
	}
	if l.poolOn || len(l.repositories()) != 0 || len(l.prepared) != 0 || l.ran("zpool import -N -o cachefile=/etc/zfs/zpool.cache tank") != 1 {
		t.Fatalf("an unconfirmed import changed something: pool %v, prepared %d, commands %q", l.poolOn, len(l.prepared), l.commands)
	}
	if r := l.execute(context.Background(), l.zfsImport("import-2", true)); r.Status != "succeeded" {
		t.Fatalf("confirmed import = %+v", r)
	}
	found := l.repositories()
	if len(found) != 1 || found[0].ID != "repo-zfs" || found[0].Generation != 2 ||
		!reflect.DeepEqual(*found[0].Source.ZFS, protocol.ZFSStorageSource{Pool: "tank", Dataset: "tank/vms", MountPath: l.dataRoot}) {
		t.Fatalf("imported repositories = %+v", found)
	}
	if !l.poolOn || l.ran("zpool import -N -o cachefile=/etc/zfs/zpool.cache -f tank") != 1 || l.ran("zfs mount tank/vms") != 1 {
		t.Fatalf("commands = %q", l.commands)
	}
}

// After the record restores the repository ID, the import refuses while another host that answers
// reports that ID, and leaves the pool exported as it found it.
func TestStorageImportRefusesAnIDAnotherAnsweringHostReports(t *testing.T) {
	l := newHostImportLab(t)
	l.writeRecord(protocol.StorageKindZFS, "repo-zfs")
	var asked []string
	ctx := WithStorageImportClaim(context.Background(), func(_ context.Context, id string, _ protocol.StorageIdentity) error {
		asked = append(asked, id)
		if id == "" {
			return nil // No other host reports the pool.
		}
		return errors.New("host alpha still reports this repository and answers; import it there, or remove alpha first")
	})
	r := l.execute(ctx, l.zfsImport("import-1", true))
	if r.Status != "failed" || !strings.Contains(r.Error, "host alpha still reports") || !slices.Equal(asked, []string{"", "repo-zfs"}) {
		t.Fatalf("import of a claimed ID = %+v, asked %q", r, asked)
	}
	if l.poolOn || len(l.repositories()) != 0 || l.ran("zpool export tank") != 1 {
		t.Fatalf("the refused import left the pool imported: %q", l.commands)
	}
	// With no claim, the same import goes ahead.
	ctx = WithStorageImportClaim(context.Background(), func(context.Context, string, protocol.StorageIdentity) error { return nil })
	if r := l.execute(ctx, l.zfsImport("import-2", true)); r.Status != "succeeded" || l.repositories()[0].ID != "repo-zfs" {
		t.Fatalf("unclaimed import = %+v", r)
	}
}

// A pool another system imported last is imported with -f only once no other host that answers
// reports a repository on that pool, whatever its ID: the check runs on the pool's GUID first.
func TestZFSForcedImportRefusesAPoolAnotherAnsweringHostReports(t *testing.T) {
	l := newHostImportLab(t)
	l.writeRecord(protocol.StorageKindZFS, "repo-zfs")
	var asked []protocol.StorageIdentity
	ctx := WithStorageImportClaim(context.Background(), func(_ context.Context, id string, identity protocol.StorageIdentity) error {
		if id != "" {
			t.Fatalf("the pool was imported before its claim check (asked for %q)", id)
		}
		asked = append(asked, identity)
		return errors.New("host alpha still reports this storage and answers; power it off or remove it, then try again")
	})
	r := l.execute(ctx, l.zfsImport("import-1", true))
	if r.Status != "failed" || !strings.Contains(r.Error, "host alpha still reports") ||
		!reflect.DeepEqual(asked, []protocol.StorageIdentity{{ZFS: &protocol.ZFSStorageIdentity{PoolGUID: "1111"}}}) {
		t.Fatalf("forced import of a claimed pool = %+v, asked %+v", r, asked)
	}
	if l.poolOn || l.ran("zpool import -N") != 0 || len(l.repositories()) != 0 {
		t.Fatalf("the refused import touched the pool: %q", l.commands)
	}
}

// An unmounted filesystem is mounted under a Core unit keyed by its UUID and enabled for boot, at
// the restored repository's mount point; the first mount, under the allocated ID, is removed.
func TestLocalImportMountsTheFilesystemUnderACoreUnit(t *testing.T) {
	l := newHostImportLab(t)
	l.writeRecord(protocol.StorageKindLocal, "repo-local")
	c := l.localImport("import-1")
	if r := l.execute(context.Background(), c); r.Status != "succeeded" {
		t.Fatalf("import = %+v", r)
	}
	found := l.repositories()
	path := filepath.Join(storageMountRoot, "repo-local")
	if len(found) != 1 || found[0].ID != "repo-local" || found[0].Generation != 2 || found[0].Path != path ||
		found[0].Identity.Local == nil || found[0].Identity.Local.FilesystemUUID != hostImportUUID {
		t.Fatalf("imported repositories = %+v", found)
	}
	unit := systemdMountUnit(path)
	content, err := os.ReadFile(filepath.Join(storageUnitRoot, unit))
	if err != nil || !containsAll(string(content), nexMountMarker, "What=/dev/disk/by-uuid/"+hostImportUUID, "Where="+path, "WantedBy=multi-user.target") {
		t.Fatalf("mount unit = %q, %v", content, err)
	}
	if units, _ := os.ReadDir(storageUnitRoot); len(units) != 1 || !l.mountedAt[unit] || l.ran("systemctl enable --now "+unit) != 1 {
		t.Fatalf("units %v, enabled %v", units, l.mountedAt)
	}
	if r := l.execute(context.Background(), c); r.Status != "succeeded" || len(l.prepared) != 2 {
		t.Fatalf("replayed import = %+v after %d preparations", r, len(l.prepared))
	}
	// A mount that did not start, because the disk appeared late, is started again by recheck.
	l.mountedAt[unit] = false
	startRemoteMount(context.Background(), found[0])
	if !l.mountedAt[unit] || l.ran("systemctl start "+unit) != 1 {
		t.Fatalf("the Core mount was not started again: %q", l.commands)
	}
	// The same filesystem cannot be imported twice.
	if r := l.execute(context.Background(), l.localImport("import-2")); r.Status != "failed" || !strings.Contains(r.Error, "already registered") {
		t.Fatalf("second import = %+v", r)
	}
	// Detaching the repository removes its unit.
	if err := storageDetachAt(context.Background(), found[0], filepath.Join(t.TempDir(), "credentials")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(storageUnitRoot, unit)); !errors.Is(err, os.ErrNotExist) || l.mountedAt[unit] {
		t.Fatalf("detach left the unit: %v", err)
	}
}

// A filesystem the old host registered a folder of keeps its record in that folder: the import
// registers the folder, and keeps it when it moves the mount to the restored ID.
func TestLocalImportRegistersTheFolderThatHoldsTheRecord(t *testing.T) {
	l := newHostImportLab(t)
	l.writeRecordIn("data/vms", protocol.StorageKindLocal, "repo-local")
	for _, ignored := range []string{"lost+found/x/" + FileRecoveryDirectory, "a/b/c/d/" + FileRecoveryDirectory} {
		if err := os.MkdirAll(filepath.Join(l.dataRoot, ignored), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if r := l.execute(context.Background(), l.localImport("import-1")); r.Status != "succeeded" {
		t.Fatalf("import = %+v", r)
	}
	mount := filepath.Join(storageMountRoot, "repo-local")
	if found := l.repositories(); len(found) != 1 || found[0].ID != "repo-local" || found[0].Generation != 2 || found[0].Path != filepath.Join(mount, "data/vms") {
		t.Fatalf("imported repositories = %+v", found)
	}
	if units, _ := os.ReadDir(storageUnitRoot); len(units) != 1 || units[0].Name() != systemdMountUnit(mount) {
		t.Fatalf("units = %v", units)
	}
}

// A filesystem holding several storage folders is refused, naming them, and nothing is left mounted.
func TestLocalImportOfAFilesystemWithSeveralStorageFoldersIsRefused(t *testing.T) {
	l := newHostImportLab(t)
	l.writeRecordIn("a", protocol.StorageKindLocal, "repo-a")
	l.writeRecordIn("b/c", protocol.StorageKindLocal, "repo-c")
	r := l.execute(context.Background(), l.localImport("import-1"))
	if want := "This filesystem holds more than one Nex storage folder: a, b/c. Mount it yourself and import the folder you want by its path."; r.Status != "failed" || r.Error != want {
		t.Fatalf("import = %+v, want %q", r, want)
	}
	if units, _ := os.ReadDir(storageUnitRoot); len(units) != 0 || len(l.repositories()) != 0 || len(l.prepared) != 0 {
		t.Fatalf("a refused import left units %v", units)
	}
}

// A refused local import removes the mount it made.
func TestRefusedLocalImportRemovesItsMount(t *testing.T) {
	l := newHostImportLab(t)
	l.writeRecord(protocol.StorageKindLocal, "repo-local")
	ctx := WithStorageImportClaim(context.Background(), func(context.Context, string, protocol.StorageIdentity) error { return errors.New("claimed") })
	if r := l.execute(ctx, l.localImport("import-1")); r.Status != "failed" || r.Error != "claimed" {
		t.Fatalf("claimed import = %+v", r)
	}
	if units, _ := os.ReadDir(storageUnitRoot); len(units) != 0 || len(l.repositories()) != 0 {
		t.Fatalf("units left behind: %v", units)
	}
}

// A Core restart in the middle of an import retries it from its journal: the pool imported by the
// first attempt is used as it is, and the retry gives one registration.
func TestInterruptedZFSImportRetriesToOneRegistration(t *testing.T) {
	l := newHostImportLab(t)
	l.writeRecord(protocol.StorageKindZFS, "repo-zfs")
	c := l.zfsImport("import-1", true)
	allocated := *c.Storage
	allocated.ID, allocated.Generation = "allocated-1", 1
	l.poolOn = true
	if err := l.e.save(managedJournal{Command: c, Result: protocol.Result{OperationID: c.OperationID, Status: "pending"}, Stage: "validating", AppliedStorage: &allocated}); err != nil {
		t.Fatal(err)
	}
	if r := l.execute(context.Background(), c); r.Status != "succeeded" {
		t.Fatalf("retried import = %+v", r)
	}
	if found := l.repositories(); len(found) != 1 || found[0].ID != "repo-zfs" || l.ran("zpool import") != 0 {
		t.Fatalf("repositories %+v after %q", found, l.commands)
	}
}

// Registering, as new, a directory or dataset that holds a recovery record is refused and points
// to Import existing data.
func TestRegisteringLocalOrZFSStorageOverARecordIsRefused(t *testing.T) {
	for _, kind := range []string{protocol.StorageKindLocal, protocol.StorageKindZFS} {
		t.Run(kind, func(t *testing.T) {
			l := newHostImportLab(t)
			l.writeRecord(kind, "repo-old")
			s := protocol.StorageRegistration{ClusterID: "cluster-1", HostID: "host-1", Name: "Again", Kind: kind, Path: l.dataRoot}
			holder := "directory"
			if kind == protocol.StorageKindZFS {
				s.Path, holder = "", "dataset"
				s.Source.ZFS = &protocol.ZFSStorageSource{Pool: "tank", Dataset: "tank/vms", MountPath: l.dataRoot}
			}
			r := l.execute(context.Background(), protocol.Command{OperationID: "register-1", Kind: "storage-register", Storage: &s})
			if r.Status != "failed" || !strings.HasPrefix(r.Error, "this "+holder+" holds a Nex recovery record") || !strings.Contains(r.Error, "Import existing data") || len(l.repositories()) != 0 {
				t.Fatalf("registration over a record = %+v", r)
			}
		})
	}
}

// Nothing mounted on a local repository's Core mount point is no repository: its empty directory
// lies on the system volume.
func TestCoreMountPointWithNothingMountedIsNotTheRepository(t *testing.T) {
	setForTest(t, &storageMountRoot, t.TempDir())
	s := protocol.StorageRegistration{ID: "repo-local", Kind: protocol.StorageKindLocal, Path: filepath.Join(storageMountRoot, "repo-local")}
	if err := os.Mkdir(s.Path, 0700); err != nil {
		t.Fatal(err)
	}
	if !coreMountMissing(s) {
		t.Fatal("an empty Core mount point passed for the repository")
	}
	s.Path = t.TempDir()
	if coreMountMissing(s) {
		t.Fatal("an operator's own directory was checked as a Core mount point")
	}
}

// An import by UUID asked for directly, never listed by discovery, refuses every filesystem
// discovery leaves out, before it writes a unit, makes a mount or registers anything.
func TestLocalImportRefusesAFilesystemDiscoveryWouldNotList(t *testing.T) {
	const other = "66666666-7777-4888-8999-aaaaaaaaaaaa"
	only := func(disks ...string) string { return `{"blockdevices":[` + strings.Join(disks, ",") + `]}` }
	for name, test := range map[string]struct {
		lsblk string
		fail  error
		want  string
	}{
		"mounted": {lsblk: only(testDisk("/dev/sdb", "", "ext4", hostImportUUID, "/mnt/data")), want: "its disk is in use"},
		"mounted under Core's root without its unit": {lsblk: only(testDisk("/dev/sdb", "", "ext4", hostImportUUID, "STORAGE/stranger")), want: "its disk is in use"},
		"system disk": {lsblk: only(`{"path":"/dev/sda","mountpoints":[null],"children":[{"path":"/dev/sda1","fstype":"ext4","uuid":"` + other + `","mountpoints":["/"]},
			{"path":"/dev/sda2","fstype":"ext4","uuid":"` + hostImportUUID + `","mountpoints":[null]}]}`), want: "its disk is in use"},
		"iSCSI disk":             {lsblk: only(testDisk("/dev/sdb", "iscsi", "ext4", hostImportUUID)), want: "SAN disk"},
		"Fibre Channel disk":     {lsblk: only(testDisk("/dev/sdb", "fc", "xfs", hostImportUUID)), want: "SAN disk"},
		"FCoE disk":              {lsblk: only(testDisk("/dev/sdb", "fcoe", "xfs", hostImportUUID)), want: "SAN disk"},
		"cloned on local disks":  {lsblk: only(testDisk("/dev/sdb", "", "ext4", hostImportUUID), testDisk("/dev/sdc", "", "ext4", hostImportUUID)), want: "more than one device"},
		"cloned on a SAN disk":   {lsblk: only(testDisk("/dev/sdb", "", "ext4", hostImportUUID), testDisk("/dev/sdc", "iscsi", "ext4", hostImportUUID)), want: "more than one device"},
		"cloned from a SAN disk": {lsblk: only(testDisk("/dev/sdb", "iscsi", "ext4", hostImportUUID), testDisk("/dev/sdc", "", "ext4", hostImportUUID)), want: "more than one device"},
		"cloned on a used disk":  {lsblk: only(testDisk("/dev/sdb", "", "ext4", hostImportUUID), testDisk("/dev/sdc", "", "ext4", hostImportUUID, "/")), want: "more than one device"},
		"UUID also on swap":      {lsblk: only(testDisk("/dev/sdb", "", "ext4", hostImportUUID), testDisk("/dev/sdc", "", "swap", hostImportUUID)), want: "more than one device"},
		"Btrfs partly on a SAN":  {lsblk: only(testDisk("/dev/sdb", "", "btrfs", hostImportUUID), testDisk("/dev/sdc", "fc", "btrfs", hostImportUUID)), want: "SAN disk"},
		"swap in use":            {lsblk: only(testDisk("/dev/sdb", "", "swap", hostImportUUID, "[SWAP]")), want: "its disk is in use"},
		"swap beside it": {lsblk: only(`{"path":"/dev/sdb","mountpoints":[null],"children":[{"path":"/dev/sdb1","fstype":"swap","uuid":"` + other + `","mountpoints":["[SWAP]"]},
			{"path":"/dev/sdb2","fstype":"ext4","uuid":"` + hostImportUUID + `","mountpoints":[null]}]}`), want: "its disk is in use"},
		"swap":             {lsblk: only(testDisk("/dev/sdb", "", "swap", hostImportUUID)), want: "only ext4, XFS and Btrfs"},
		"unsupported type": {lsblk: only(testDisk("/dev/sdb", "", "crypto_LUKS", hostImportUUID)), want: "only ext4, XFS and Btrfs"},
		"missing":          {lsblk: only(testDisk("/dev/sdb", "", "ext4", other)), want: "finds no filesystem"},
		"lsblk failed":     {fail: errors.New("lsblk: exit status 1"), want: "could not be checked"},
		"lsblk unreadable": {lsblk: "{", want: "could not be checked"},
	} {
		t.Run(name, func(t *testing.T) {
			l := newHostImportLab(t)
			l.writeRecord(protocol.StorageKindLocal, "repo-local")
			l.lsblk = func() string { return strings.ReplaceAll(test.lsblk, "STORAGE", storageMountRoot) }
			if test.fail != nil {
				run := nativeRun
				setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
					if name == "lsblk" {
						return nil, test.fail
					}
					return run(ctx, name, args...)
				})
			} else if test.lsblk != "{" {
				if found, err := discoverLocalFilesystems(context.Background()); err != nil || slices.ContainsFunc(found, func(c protocol.StorageDiscoveryCandidate) bool { return c.Filesystem.UUID == hostImportUUID }) {
					t.Errorf("discovery lists it: %+v, %v", found, err)
				}
			}
			r := l.execute(context.Background(), l.localImport("import-1"))
			if r.Status != "failed" || !strings.Contains(r.Error, test.want) {
				t.Errorf("import = %+v, want %q", r, test.want)
			}
			l.untouched()
		})
	}
}

// untouched checks that no unit was written, nothing was mounted or unmounted and nothing registered.
func (l *hostImportLab) untouched() {
	l.t.Helper()
	units, _ := os.ReadDir(storageUnitRoot)
	mounts, _ := os.ReadDir(storageMountRoot)
	if len(units) != 0 || len(mounts) != 0 || l.ran("systemctl") != 0 || len(l.repositories()) != 0 {
		l.t.Errorf("a refused import left units %v, mounts %v, commands %q", units, mounts, l.commands)
	}
}

// A filesystem discovery listed and somebody mounted since is refused.
func TestLocalImportRefusesAFilesystemMountedSinceDiscovery(t *testing.T) {
	l := newHostImportLab(t)
	l.writeRecord(protocol.StorageKindLocal, "repo-local")
	if found, err := discoverLocalFilesystems(context.Background()); err != nil || len(found) != 1 || found[0].Filesystem.UUID != hostImportUUID {
		t.Fatalf("discovery = %+v, %v", found, err)
	}
	l.lsblk = func() string {
		return `{"blockdevices":[` + testDisk("/dev/sdb", "", "ext4", hostImportUUID, "/mnt/data") + `]}`
	}
	if r := l.execute(context.Background(), l.localImport("import-1")); r.Status != "failed" || !strings.Contains(r.Error, "its disk is in use") {
		t.Errorf("import = %+v", r)
	}
	l.untouched()
}

// The disks are looked at again before the second mount, under the restored ID.
func TestLocalImportChecksTheDiskAgainBeforeItMountsUnderTheRestoredID(t *testing.T) {
	l := newHostImportLab(t)
	l.writeRecord(protocol.StorageKindLocal, "repo-local")
	l.lsblk = func() string {
		if l.ran("systemctl disable") > 0 {
			return l.disks("," + testDisk("/dev/sdc", "iscsi", "ext4", hostImportUUID))
		}
		return l.disks("")
	}
	if r := l.execute(context.Background(), l.localImport("import-1")); r.Status != "failed" || !strings.Contains(r.Error, "more than one device") {
		t.Fatalf("import = %+v", r)
	}
	if units, _ := os.ReadDir(storageUnitRoot); len(units) != 0 || l.ran("systemctl enable") != 1 || len(l.repositories()) != 0 {
		t.Fatalf("units %v after %q", units, l.commands)
	}
}

// interruptedImport leaves local import c as a Core that stopped after mounting under ids left it.
func (l *hostImportLab) interruptedImport(c protocol.Command, enabledOnly bool, ids ...string) {
	l.t.Helper()
	allocated := *c.Storage
	allocated.ID, allocated.Generation = "allocated-1", 1
	if err := l.e.save(managedJournal{Command: c, Result: protocol.Result{OperationID: c.OperationID, Status: "pending"}, Stage: "validating", AppliedStorage: &allocated}); err != nil {
		l.t.Fatal(err)
	}
	for _, id := range ids {
		if err := mountLocalFilesystem(context.Background(), hostImportUUID, filepath.Join(storageMountRoot, id)); err != nil {
			l.t.Fatal(err)
		}
		if enabledOnly {
			l.mountedAt[systemdMountUnit(filepath.Join(storageMountRoot, id))] = false
		}
	}
	l.commands = nil
}

// A Core restart after either mount of an import retries it to one registration, with one mount,
// whether or not the unit left behind is mounted.
func TestInterruptedLocalImportRetriesToOneRegistration(t *testing.T) {
	for name, ids := range map[string][]string{"allocated ID": {"allocated-1"}, "restored ID": {"repo-local"}, "both": {"allocated-1", "repo-local"}} {
		for _, enabledOnly := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, unmounted %v", name, enabledOnly), func(t *testing.T) {
				l := newHostImportLab(t)
				l.writeRecord(protocol.StorageKindLocal, "repo-local")
				c := l.localImport("import-1")
				l.interruptedImport(c, enabledOnly, ids...)
				if r := l.execute(context.Background(), c); r.Status != "succeeded" {
					t.Fatalf("retried import = %+v", r)
				}
				unit := systemdMountUnit(filepath.Join(storageMountRoot, "repo-local"))
				if units, _ := os.ReadDir(storageUnitRoot); len(units) != 1 || units[0].Name() != unit || !l.mountedAt[unit] {
					t.Fatalf("units %v, enabled %v", units, l.mountedAt)
				}
				if found := l.repositories(); len(found) != 1 || found[0].ID != "repo-local" {
					t.Fatalf("repositories = %+v", found)
				}
			})
		}
	}
}

// A retry is refused, and detaches nothing, while the filesystem is also mounted elsewhere,
// another partition of its disk is in use, or its mount is not one an import left behind.
func TestInterruptedLocalImportRefusesAnyOtherUse(t *testing.T) {
	leftover := "STORAGE/allocated-1"
	for name, test := range map[string]struct {
		mounts []string
		beside string
		edit   func(*hostImportLab, string)
	}{
		"also mounted elsewhere": {mounts: []string{leftover, "/mnt/data"}},
		"partition beside it":    {mounts: []string{leftover}, beside: "/srv/other"},
		"edited unit": {mounts: []string{leftover}, edit: func(l *hostImportLab, unit string) {
			if err := os.WriteFile(unit, append(localMountUnit(hostImportUUID, storageMountRoot+"/allocated-1"), "# mine\n"...), 0600); err != nil {
				l.t.Fatal(err)
			}
		}},
		"registered repository": {mounts: []string{leftover}, edit: func(l *hostImportLab, _ string) {
			s := protocol.StorageRegistration{ID: "allocated-1", ClusterID: "cluster-1", HostID: "host-1", Name: "Registered", Kind: protocol.StorageKindLocal, Generation: 1, Path: storageMountRoot + "/allocated-1"}
			command := s
			command.ID, command.Path, command.Generation = "", l.dataRoot, 0
			if err := l.e.save(managedJournal{Command: protocol.Command{OperationID: "register-1", Kind: "storage-register", Storage: &command}, AppliedStorage: &s,
				Result: protocol.Result{OperationID: "register-1", Status: "succeeded", ObservedAt: time.Now().UTC()}}); err != nil {
				l.t.Fatal(err)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			l := newHostImportLab(t)
			l.writeRecord(protocol.StorageKindLocal, "repo-local")
			c := l.localImport("import-1")
			l.interruptedImport(c, false, "allocated-1")
			unit := systemdMountUnit(filepath.Join(storageMountRoot, "allocated-1"))
			if test.edit != nil {
				test.edit(l, filepath.Join(storageUnitRoot, unit))
			}
			before := len(l.repositories())
			points, _ := json.Marshal(test.mounts)
			beside, _ := json.Marshal([]string{test.beside})
			l.lsblk = func() string {
				return strings.ReplaceAll(`{"blockdevices":[{"path":"/dev/sdb","mountpoints":[null],"children":[{"path":"/dev/sdb1","fstype":"ext4","uuid":"`+hostImportUUID+`","mountpoints":`+string(points)+`},
					{"path":"/dev/sdb2","fstype":"ext4","uuid":"66666666-7777-4888-8999-aaaaaaaaaaaa","mountpoints":`+string(beside)+`}]}]}`, "STORAGE", storageMountRoot)
			}
			if r := l.execute(context.Background(), c); r.Status != "failed" || !strings.Contains(r.Error, "in use") && !strings.Contains(r.Error, "another mount unit") {
				t.Fatalf("retried import = %+v", r)
			}
			if l.ran("systemctl") != 0 || !l.mountedAt[unit] || len(l.repositories()) != before {
				t.Fatalf("a refused retry ran %q", l.commands)
			}
		})
	}
}

// A record Core could not reach is no proof there is none: neither an import nor a new
// registration goes on without it.
func TestLocalRegistrationFailsWhileItsRecordCannotBeReached(t *testing.T) {
	for name, uuid := range map[string]string{"UUID unreadable": "", "another filesystem at the path": hostImportUUID} {
		for _, imported := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, import %v", name, imported), func(t *testing.T) {
				l := newHostImportLab(t)
				l.writeRecord(protocol.StorageKindLocal, "repo-local")
				asked := 0
				setForTest(t, &localFilesUUID, func(string) string {
					if asked++; asked > 1 && uuid != "" {
						return fileRecoveryTestUUID // Replaced after its identity was observed.
					}
					return uuid
				})
				c := l.localImport("import-1")
				if !imported {
					c.StorageImport, c.Storage.Path = nil, l.dataRoot
				}
				if r := l.execute(context.Background(), c); r.Status != "failed" || !strings.Contains(r.Error, "could not be read") || len(l.repositories()) != 0 {
					t.Fatalf("result = %+v", r)
				}
			})
		}
	}
}
