// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const (
	diskTransferTestVM     = "12345678-1234-4234-8234-123456789012"
	diskTransferTestFolder = "guest-" + diskTransferTestVM
	diskTransferTestVG     = "nex_0123456789abcdef0123456789abcdef"
)

func diskTransferTestRepositories(t *testing.T) (string, []protocol.StorageRegistration) {
	t.Helper()
	root := t.TempDir()
	lvm := protocol.StorageRegistration{ID: "san", Kind: protocol.StorageKindISCSI, Path: "/dev/" + diskTransferTestVG,
		Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: diskTransferTestVG}}}
	return root, []protocol.StorageRegistration{{ID: "local", Kind: protocol.StorageKindLocal, Path: root}, lvm}
}

func TestDiskTransferTargetAllowed(t *testing.T) {
	root, repositories := diskTransferTestRepositories(t)
	vmDir := filepath.Join(root, "nex/vms", diskTransferTestFolder)
	if err := os.MkdirAll(vmDir, 0700); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "nex/vms", "other-22222222-2222-4222-8222-222222222222")); err != nil {
		t.Fatal(err)
	}
	tombstoned := slices.Clone(repositories)
	tombstoned[0].Tombstone = true
	good := filepath.Join(vmDir, "disk-0.qcow2")
	if s, err := DiskTransferTargetAllowed(repositories, good); err != nil || s.ID != "local" {
		t.Fatalf("registered VM file refused: %v", err)
	}
	if _, err := DiskTransferTargetAllowed(repositories, filepath.Join(root, "nex/vms", "new-33333333-3333-4333-8333-333333333333", "new.qcow2")); err != nil {
		t.Fatalf("file of a VM directory that does not exist yet refused: %v", err)
	}
	for name, c := range map[string]struct {
		repositories []protocol.StorageRegistration
		target       string
	}{
		"relative":          {repositories, "disk.qcow2"},
		"not canonical":     {repositories, vmDir + "/../" + diskTransferTestFolder + "/disk.qcow2"},
		"outside":           {repositories, filepath.Join(outside, "disk.qcow2")},
		"not a VM":          {repositories, filepath.Join(root, "nex/vms", "not-a-vm", "disk.qcow2")},
		"a folder by ID":    {repositories, filepath.Join(root, "nex/vms", diskTransferTestVM, "disk.qcow2")},
		"nested":            {repositories, filepath.Join(vmDir, "snapshots", "disk.qcow2")},
		"part file":         {repositories, good + ".part"},
		"odd name":          {repositories, filepath.Join(vmDir, "disk 0")},
		"dot name":          {repositories, vmDir + "/.."},
		"symlinked VM":      {repositories, filepath.Join(root, "nex/vms", "other-22222222-2222-4222-8222-222222222222", "disk.qcow2")},
		"tombstone":         {tombstoned, good},
		"no repository":     {nil, good},
		"volume missing":    {repositories, "/dev/" + diskTransferTestVG + "/nex-" + diskTransferTestVM + "-disk-0"},
		"unregistered VG":   {repositories, "/dev/nex_ffffffffffffffffffffffffffffffff/nex-" + diskTransferTestVM + "-disk-0"},
		"not a Nex volume":  {repositories, "/dev/" + diskTransferTestVG + "/other"},
		"volume no VG list": {nil, "/dev/" + diskTransferTestVG + "/nex-" + diskTransferTestVM + "-disk-0"},
	} {
		if _, err := DiskTransferTargetAllowed(c.repositories, c.target); err == nil {
			t.Errorf("%s: target %q was accepted", name, c.target)
		}
	}
}

func TestDiskTransferSourceAllowed(t *testing.T) {
	root, repositories := diskTransferTestRepositories(t)
	vmDir := filepath.Join(root, "nex/vms", diskTransferTestFolder)
	if err := os.MkdirAll(filepath.Join(vmDir, "snapshots"), 0700); err != nil {
		t.Fatal(err)
	}
	write := func(path string) string {
		t.Helper()
		if err := os.WriteFile(path, []byte("data"), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	disk, nested := write(filepath.Join(vmDir, "disk-0.qcow2")), write(filepath.Join(vmDir, "snapshots", "point.qcow2"))
	elsewhere := write(filepath.Join(t.TempDir(), "disk.qcow2"))
	link := filepath.Join(vmDir, "link.qcow2")
	if err := os.Symlink(elsewhere, link); err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{disk, nested} {
		if err := DiskTransferSourceAllowed(repositories, source); err != nil {
			t.Errorf("source %s refused: %v", source, err)
		}
	}
	for name, source := range map[string]string{
		"outside":      elsewhere,
		"symlink":      link,
		"missing":      filepath.Join(vmDir, "gone.qcow2"),
		"directory":    filepath.Join(vmDir, "snapshots"),
		"VM directory": vmDir,
		"not a VM":     write(filepath.Join(root, "nex/vms", "stray.qcow2")),
		"relative":     "disk.qcow2",
		"volume":       "/dev/" + diskTransferTestVG + "/nex-" + diskTransferTestVM + "-disk-0",
	} {
		if err := DiskTransferSourceAllowed(repositories, source); err == nil {
			t.Errorf("%s: source %q was accepted", name, source)
		}
	}
}

func TestDiskTransferRebaseNamesBackingAndImage(t *testing.T) {
	var calls []string
	setForTest(t, &nativeRun, func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil, nil
	})
	if err := DiskTransferRebase(context.Background(), "/s/nex/vms/vm/head.qcow2.part", "/s/nex/vms/vm/base.qcow2"); err != nil {
		t.Fatal(err)
	}
	want := "qemu-img rebase -u -f qcow2 -F qcow2 -b /s/nex/vms/vm/base.qcow2 /s/nex/vms/vm/head.qcow2.part"
	if len(calls) != 1 || calls[0] != want {
		t.Fatalf("rebase ran %v, want %q", calls, want)
	}
}

func TestDiskTransferOpenBlockRefusesWhatIsNotAVMVolume(t *testing.T) {
	for _, path := range []string{filepath.Join(t.TempDir(), "file"), "/dev/null", "/dev/" + diskTransferTestVG + "/nex-" + diskTransferTestVM + "-disk-0"} {
		if f, err := DiskTransferOpenBlock(path, true); err == nil {
			f.Close()
			t.Errorf("%s was opened as a VM volume", path)
		}
	}
}

func TestDiskTransferShapes(t *testing.T) {
	dir := "/storage/nex/vms/" + diskTransferTestFolder
	for dir, want := range map[string]bool{dir: true, dir + "/": false, "/storage/" + diskTransferTestFolder: false, "nex/vms/" + diskTransferTestFolder: false,
		"/storage/nex/vms/" + diskTransferTestVM: false, "/storage/nex/vms/../x-" + diskTransferTestVM: false, "/storage/nex/vms/guest-12345678": false} {
		if diskTransferDirShape(dir) != want {
			t.Errorf("diskTransferDirShape(%q) = %t, want %t", dir, !want, want)
		}
	}
	for path, want := range map[string]bool{dir + "/disk-0.qcow2": true, dir + "/nvram.fd": true, dir + "/a.part": false, dir + "/a/b": false} {
		if diskTransferFileShape(path) != want {
			t.Errorf("diskTransferFileShape(%q) = %t, want %t", path, !want, want)
		}
	}
}

func TestReserveDiskTransferSpaceChecksTheRepositoryReadiness(t *testing.T) {
	root := t.TempDir()
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	s := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "host-1", Name: "Local", Path: root}
	journal := managedJournal{Command: protocol.Command{OperationID: "storage-1", Kind: "storage-register", Storage: &s}, Result: protocol.Result{OperationID: "storage-1", Status: "succeeded"}, Stage: "defined"}
	if err := e.save(journal); err != nil {
		t.Fatal(err)
	}
	setForTest(t, &managedStorageReadyFn, func(_ context.Context, _ protocol.StorageRegistration, required uint64) (storageAccess, error) {
		if required > 1000 {
			return storageAccess{}, errors.New("insufficient free storage including reserve")
		}
		return storageAccess{Path: root, Available: 1000}, nil
	})
	if err := e.ReserveDiskTransferSpace(context.Background(), "repo-1", 900); err != nil {
		t.Fatalf("space that fits was refused: %v", err)
	}
	if err := e.ReserveDiskTransferSpace(context.Background(), "repo-1", 2000); err == nil {
		t.Fatal("space that does not fit was accepted")
	}
	if err := e.ReserveDiskTransferSpace(context.Background(), "other", 1); err == nil {
		t.Fatal("an unregistered repository was accepted")
	}
}

// A host that never held a VM on its repository has no nex folder: the receiver makes nex,
// nex/vms and then the VM's directory, as a new VM would, and still makes nothing outside the
// repository.
func TestCreateDiskTransferDirMakesTheRepositoryVMDirectoryToo(t *testing.T) {
	root := t.TempDir()
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	s := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "host-1", Name: "Local", Path: root, Kind: protocol.StorageKindLocal}
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "storage-1", Kind: "storage-register", Storage: &s}, Result: protocol.Result{OperationID: "storage-1", Status: "succeeded"}, Stage: "defined"}); err != nil {
		t.Fatal(err)
	}
	setForTest(t, &managedStorageReadyFn, func(context.Context, protocol.StorageRegistration, uint64) (storageAccess, error) {
		return storageAccess{Path: root}, nil
	})
	// The temporary directory's ancestors are not root-owned; the real folder walk runs below it.
	var checked []string
	setForTest(t, &trustedManagedPathFn, func(path string) error {
		checked = append(checked, path)
		return nil
	})
	vmDir := filepath.Join(root, "nex/vms", diskTransferTestFolder)
	if created, err := e.CreateDiskTransferDir(context.Background(), "repo-1", vmDir); err != nil || !created {
		t.Fatalf("a repository without a nex folder = created %v, %v", created, err)
	}
	for _, dir := range []string{filepath.Join(root, "nex"), filepath.Join(root, "nex/vms"), vmDir} {
		if info, err := os.Lstat(dir); err != nil || !info.IsDir() || info.Mode().Perm() != 0711 {
			t.Fatalf("%s was not made as a VM directory is: %v", dir, err)
		}
	}
	// One that exists is accepted, but this call did not make it.
	if created, err := e.CreateDiskTransferDir(context.Background(), "repo-1", vmDir); err != nil || created {
		t.Fatalf("an existing VM directory = created %v, %v", created, err)
	}
	checked = nil
	for _, dir := range []string{
		filepath.Join(root, "other", diskTransferTestFolder),
		filepath.Join(root, "nex/vms", diskTransferTestVM),
		filepath.Join(filepath.Dir(root), "nex/vms", diskTransferTestFolder),
		filepath.Join(root, "nex/vms", "not-a-uuid"),
		filepath.Join(vmDir, diskTransferTestFolder),
	} {
		if _, err := e.CreateDiskTransferDir(context.Background(), "repo-1", dir); err == nil {
			t.Fatalf("directory %s outside the repository's VM directories was made", dir)
		}
	}
	if _, err := e.CreateDiskTransferDir(context.Background(), "other-repo", vmDir); err == nil || len(checked) != 0 {
		t.Fatalf("an unregistered repository was accepted: %v, walked %v", err, checked)
	}
}
