// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func lifecycleLocalStorage(id, path string) protocol.StorageRegistration {
	return protocol.StorageRegistration{ID: id, ClusterID: "cluster-1", HostID: "host-1", Name: id, Path: path}
}

func lifecycleCommand(op, kind string, v protocol.StorageLifecycleRequest) protocol.Command {
	return protocol.Command{OperationID: op, Kind: kind, StorageLifecycle: &v}
}

func lifecyclePtr(s protocol.StorageRegistration) *protocol.StorageRegistration { return &s }

func lifecycleMedia(id, cluster, host, storage string) protocol.Media {
	return protocol.Media{ID: id, ClusterID: cluster, HostID: host, StorageID: storage, Name: "disc.iso", SizeBytes: 40 << 10,
		SHA256: "0000000000000000000000000000000000000000000000000000000000000000"}
}

// This uses mocked ZFS and QEMU commands; it exercises journal behavior, not a real mount.
func TestStorageLifecycleAllowsIndependentRechecksAndGenerationChain(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	e := NewManaged(filepath.Join(root, "state", "managed"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	oldRun := nativeRun
	t.Cleanup(func() { nativeRun = oldRun })
	nativeRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch name {
		case "zfs":
			return []byte("dataset-guid\n2147483648\nyes\n/tmp\n"), nil
		case "zpool":
			if len(args) > 0 && args[0] == "list" {
				return []byte("ONLINE\n"), nil
			}
			return []byte("pool-guid\n"), nil
		case "findmnt":
			return []byte("pool/dataset zfs\n"), nil
		case "id":
			return []byte(strconv.Itoa(os.Getuid()) + "\n"), nil
		default:
			return nil, nil
		}
	}
	base := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "host-1", Name: "repo-1", Kind: protocol.StorageKindZFS, Source: protocol.StorageSource{ZFS: &protocol.ZFSStorageSource{Pool: "pool", Dataset: "dataset", MountPath: "/tmp"}}, Path: "/tmp", Generation: 1}
	requested := base
	requested.Path = ""
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "register-1", Kind: "storage-register", Storage: &requested}, Result: protocol.Result{OperationID: "register-1", Status: "succeeded"}, AppliedStorage: &base}); err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"recheck-1", "recheck-2"} {
		request := protocol.StorageLifecycleRequest{Action: "recheck", RepositoryID: "repo-1", ClusterID: "cluster-1", HostID: "host-1"}
		if result, err := e.Execute(ctx, lifecycleCommand(op, "storage-recheck", request), nil); err != nil || result.Status != "succeeded" {
			t.Fatalf("%s = %+v, %v", op, result, err)
		}
	}
	for generation, name := range []string{"first", "second"} {
		next := base
		next.Name, next.Path = name, ""
		request := protocol.StorageLifecycleRequest{Action: "update", RepositoryID: "repo-1", ClusterID: "cluster-1", HostID: "host-1", ExpectedGeneration: uint64(generation + 1), Registration: &next}
		if result, err := e.Execute(ctx, lifecycleCommand("update-"+name, "storage-update", request), nil); err != nil || result.Status != "succeeded" {
			t.Fatalf("update %d = %+v, %v", generation+1, result, err)
		}
	}
	got, _ := e.Applied(ctx)
	if len(got.Storage) != 1 || got.Storage[0].Generation != 3 || got.Storage[0].Name != "second" {
		t.Fatalf("applied storage = %+v", got.Storage)
	}
}

func TestStorageDetachReleasesAttachedCredential(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	storage := filepath.Join(root, "storage")
	if err := os.Mkdir(storage, 0711); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(root, "state")
	e := NewManaged(filepath.Join(state, "managed"))
	handoff := testCredentialHandoff()
	receipt, err := SaveStorageCredential(state, handoff)
	if err != nil {
		t.Fatal(err)
	}
	s := lifecycleLocalStorage("repo-1", storage)
	s.CredentialReceipt, s.CredentialRequestID = receipt.Receipt, handoff.Offer.RegistrationRequestID
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := bindCredentialReceipt(state, receipt.Receipt, s.ID, s.ClusterID, s.HostID, s.CredentialRequestID); err != nil {
		t.Fatal(err)
	}
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "register-1", Kind: "storage-register", Storage: &s}, Result: protocol.Result{OperationID: "register-1", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	retire := func(op string) protocol.Command {
		return protocol.Command{OperationID: op, Kind: "storage-credential-retire", CredentialRetire: &protocol.StorageCredentialRetireRequest{Receipt: receipt.Receipt, ClusterID: "cluster-1", HostID: "host-1"}}
	}
	if result, err := e.Execute(ctx, retire("retire-in-use"), nil); err != nil || result.Status != "failed" || !strings.Contains(result.Error, "attached") {
		t.Fatalf("in-use retire = %+v, %v", result, err)
	}
	detach := protocol.StorageLifecycleRequest{Action: "detach", RepositoryID: "repo-1", ClusterID: "cluster-1", HostID: "host-1", ExpectedGeneration: 1}
	if result, err := e.Execute(ctx, lifecycleCommand("detach-1", "storage-detach", detach), nil); err != nil || result.Status != "succeeded" {
		t.Fatalf("detach = %+v, %v", result, err)
	}
	retired, err := os.ReadFile(credentialPath(state, handoff.Offer.RequestID))
	if err != nil || strings.Contains(string(retired), handoff.Credentials.Secret) || !strings.Contains(string(retired), `"status":"retired"`) {
		t.Fatalf("detach did not retire the attached credential %q: %v", retired, err)
	}
	if _, err = os.Stat(filepath.Join(state, credentialDirectory, receipt.Receipt)); !os.IsNotExist(err) {
		t.Fatalf("mount credential remains after detach: %v", err)
	}
	if result, err := e.Execute(ctx, retire("retire-after-detach"), nil); err != nil || result.Status != "succeeded" {
		t.Fatalf("retire after detach = %+v, %v", result, err)
	}
}

func TestStorageProjectionPreservesRemoteCredentialOnMetadataRename(t *testing.T) {
	for _, tc := range []struct {
		name   string
		kind   string
		source protocol.StorageSource
	}{
		{"SMB", protocol.StorageKindSMB, protocol.StorageSource{SMB: &protocol.SMBStorageSource{Server: "files.example.test", Share: "vms"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "host-1", Name: "before", Kind: tc.kind, Source: tc.source, Path: "/var/lib/nex/storage/repo-1", Generation: 1, CredentialReceipt: "receipt-1", CredentialPresent: true, CredentialRequestID: "request-1"}
			next := current
			next.Name, next.Generation = "after", 2
			js := []managedJournal{
				{Command: protocol.Command{Kind: "storage-register", Storage: &current}, Result: protocol.Result{Status: "succeeded"}},
				{Command: protocol.Command{Kind: "storage-update", StorageLifecycle: &protocol.StorageLifecycleRequest{Action: "update", RepositoryID: current.ID, ClusterID: current.ClusterID, HostID: current.HostID, ExpectedGeneration: 1, Registration: &protocol.StorageRegistration{Name: "after", Kind: tc.kind, Source: tc.source}}}, Result: protocol.Result{Status: "succeeded"}, AppliedStorage: &next},
			}
			got := storageProjection(js)[current.ID]
			if got.CredentialReceipt != "receipt-1" || !got.CredentialPresent || got.CredentialRequestID != "request-1" || !storageCredentialAttached(js, "receipt-1") {
				t.Fatalf("metadata rename lost cleanup protection: %+v", got)
			}
		})
	}
}

func TestStorageRegistrationConflictsCoverUncertainAndObservedAliases(t *testing.T) {
	remote := func(id, server string) protocol.StorageRegistration {
		return protocol.StorageRegistration{ID: id, ClusterID: "cluster-1", HostID: "host-1", Name: id, Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: server, Export: "/vms"}}}
	}
	for _, status := range []string{"pending", "needs_attention"} {
		t.Run(status, func(t *testing.T) {
			old := remote("first", "nfs.example.test")
			js := []managedJournal{{Command: protocol.Command{OperationID: "first", Kind: "storage-register", Storage: &old}, Result: protocol.Result{Status: status}}}
			if err := registrationConflict(js, protocol.Command{OperationID: "second", Kind: "storage-register", Storage: lifecyclePtr(remote("second", "nfs.example.test"))}); err == nil {
				t.Fatal("uncertain remote registration released its source")
			}
			old.Identity = protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/vms", FilesystemID: "fs-1"}}
			alias := remote("alias", "other.example.test")
			alias.Source.NFS.Export = "/other"
			alias.Identity = protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "other.example.test", Export: "/other", FilesystemID: "fs-1"}}
			js[0].Command.Storage = &old
			if err := registrationConflict(js, protocol.Command{OperationID: "alias", Kind: "storage-register", Storage: &alias}); err == nil {
				t.Fatal("uncertain remote registration released an observed backing identity")
			}
		})
	}
	for _, tc := range []struct {
		name      string
		old, next protocol.StorageRegistration
	}{
		{"NFS filesystem alias", protocol.StorageRegistration{ID: "nfs-1", Name: "nfs-1", Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "one.example.test", Export: "/vms"}}, Identity: protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "one.example.test", Export: "/vms", FilesystemID: "fs-1"}}}, protocol.StorageRegistration{ID: "nfs-2", Name: "nfs-2", Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "two.example.test", Export: "/other"}}, Identity: protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "two.example.test", Export: "/other", FilesystemID: "fs-1"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			js := []managedJournal{{Command: protocol.Command{Kind: "storage-register", Storage: &tc.old}, Result: protocol.Result{Status: "succeeded"}}}
			if err := registrationConflict(js, protocol.Command{OperationID: "alias", Kind: "storage-register", Storage: &tc.next}); err == nil {
				t.Fatal("observed backing alias accepted")
			}
		})
	}
}

func TestCredentialRotationSafeRejectsUncertainStorageUsers(t *testing.T) {
	v := managedTestVM()
	fakeCommand(t, "virsh", `if [ "$3" = domstate ]; then printf 'shut off\n'; fi`)
	for _, tc := range []struct {
		name  string
		entry managedJournal
	}{
		{"needs attention disk", managedJournal{Command: protocol.Command{Kind: "vm-update", VM: &v}, Result: protocol.Result{Status: "needs_attention"}}},
		{"needs attention media", managedJournal{Command: protocol.Command{Kind: "vm-media", VMMedia: &protocol.VMMediaRequest{VMID: v.ID}}, Result: protocol.Result{Status: "needs_attention"}}},
		{"uncertain ISO import", managedJournal{Command: protocol.Command{Kind: "iso-import", Media: &protocol.Media{StorageID: v.Disks[0].StorageID}}, Result: protocol.Result{Status: "needs_attention"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := credentialRotationSafe(context.Background(), append([]managedJournal{{Command: protocol.Command{Kind: "vm-create", VM: &v}, Result: protocol.Result{Status: "succeeded"}}}, tc.entry), v.Disks[0].StorageID); err == nil {
				t.Fatal("credential rotation accepted an uncertain storage user")
			}
		})
	}
}

func TestLocalPathChangeIsNotMetadataOnly(t *testing.T) {
	root := t.TempDir()
	first, second := filepath.Join(root, "one"), filepath.Join(root, "two")
	if err := os.Mkdir(first, 0711); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(second, 0711); err != nil {
		t.Fatal(err)
	}
	e := NewManaged(filepath.Join(root, "state", "managed"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	current := lifecycleLocalStorage("repo-1", first)
	current.Generation = 1
	v := managedTestVM()
	v.Disks[0].StorageID = current.ID
	for _, j := range []managedJournal{
		{Command: protocol.Command{OperationID: "register-1", Kind: "storage-register", Storage: &current}, Result: protocol.Result{OperationID: "register-1", Status: "succeeded"}},
		{Command: protocol.Command{OperationID: "vm-1", Kind: "vm-create", VM: &v}, Result: protocol.Result{OperationID: "vm-1", Status: "succeeded"}},
	} {
		if err := e.save(j); err != nil {
			t.Fatal(err)
		}
	}
	next := lifecycleLocalStorage("repo-1", second)
	request := protocol.StorageLifecycleRequest{Action: "update", RepositoryID: current.ID, ClusterID: current.ClusterID, HostID: current.HostID, ExpectedGeneration: 1, Registration: &next}
	result, err := e.Execute(context.Background(), lifecycleCommand("move-local", "storage-update", request), nil)
	if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "cannot update while used") {
		t.Fatalf("local path change was treated as metadata-only: %+v, %v", result, err)
	}
}

func TestRetainedSnapshotBlocksStorageSourceChangeAfterVMEdit(t *testing.T) {
	root := t.TempDir()
	e := NewManaged(filepath.Join(root, "state", "managed"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	current := lifecycleLocalStorage("repo-1", "/srv/snapshot-dependency-test")
	current.Generation = 1
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "register-1", Kind: "storage-register", Storage: &current}, Result: protocol.Result{OperationID: "register-1", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	vm := managedTestVM()
	vm.Disks[0].StorageID = current.ID
	command, snapshot, reservation := managedRecoveryEntryForTest(vm, "snapshot-1")
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(vm)
	if err != nil {
		t.Fatal(err)
	}
	snapshot.Dependencies = &dependencies
	reservation.IntentSHA256, err = managedSnapshotIntentDigest(command, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.save(managedJournal{Command: command, Snapshot: &snapshot, Result: protocol.Result{OperationID: command.OperationID, Status: "succeeded"}, Stage: "defined",
		RecoveryReservation: &reservation, RecoveryStage: "completed", RecoveryOutcome: "completed", RecoverySettled: true}); err != nil {
		t.Fatal(err)
	}
	updated := vm
	updated.Revision++
	updated.Disks = []protocol.VMDisk{{StorageID: "repo-elsewhere", Name: "system", SizeGiB: 20, Bus: "virtio", BootOrder: 2}}
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "vm-edit", Kind: "vm-update", VM: &updated}, Result: protocol.Result{OperationID: "vm-edit", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	next := protocol.StorageRegistration{ID: "repo-1", ClusterID: current.ClusterID, HostID: current.HostID, Name: current.Name,
		Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/exports"}}}
	setForTest(t, &nativeRun, func(context.Context, string, ...string) ([]byte, error) {
		return nil, errors.New("unexpected NFS mount effect")
	})
	request := protocol.StorageLifecycleRequest{Action: "update", RepositoryID: current.ID, ClusterID: current.ClusterID, HostID: current.HostID, ExpectedGeneration: 1, Registration: &next}
	result, err := e.Execute(context.Background(), lifecycleCommand("move-snapshot-repo", "storage-update", request), nil)
	if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "cannot update while used") {
		t.Fatalf("storage source changed underneath a retained snapshot: %+v, %v", result, err)
	}
}

// Unattached ISOs on a directory-backed share do not block detaching the share, while a VM
// still holding an ISO on that share (or an offline mount while a VM holds an ISO) must block
// detach until the VM ejects it.
func TestRemovedISOIsNotAStorageDependency(t *testing.T) {
	repoDir := t.TempDir()
	isoBody := writeTestISO(t, filepath.Join(repoDir, "disc.iso"))
	repo := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "host-1", Name: "shared", Path: repoDir,
		Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/exports"}}, Generation: 1}
	isoID := protocol.MediaIDForFile(repo.ID, "disc.iso")
	js := []managedJournal{
		{Command: protocol.Command{OperationID: "reg", Kind: "storage-register", Storage: &repo}, AppliedStorage: &repo, Result: protocol.Result{OperationID: "reg", Status: "succeeded"}},
	}
	// An unattached ISO sitting on the share does not block detaching the repository.
	if got := storageDependencies(js, repo.ID); len(got) != 0 {
		t.Fatalf("an unattached ISO blocked detach: %v", got)
	}
	vm := protocol.VMCreateSpec{
		ID: "11111111-1111-4111-8111-111111111111", ClusterID: "cluster-1", HostID: "host-1", Name: "guest", MediaID: isoID,
		CPU: protocol.VMCPU{Count: 1, Model: "host-passthrough"}, Memory: protocol.VMMemory{Mode: "dedicated", SizeMiB: 512},
		Disks: []protocol.VMDisk{{StorageID: "other-storage", Name: "system", SizeGiB: 1, Bus: "virtio", BootOrder: 1}},
		Boot:  protocol.VMBoot{Firmware: "bios"},
	}
	js = append(js, managedJournal{
		Command: protocol.Command{OperationID: "vm", Kind: "vm-create", VM: &vm},
		Result:  protocol.Result{OperationID: "vm", Status: "succeeded"},
	})
	if got := storageDependencies(js, repo.ID); len(got) != 1 || !strings.Contains(got[0], isoID) || !strings.Contains(got[0], vm.ID) {
		t.Fatalf("a VM-attached ISO must block detach: %v", got)
	}
	// Offline/missing mount while a VM holds an ISO must fail closed rather than allowing detach.
	if err := os.RemoveAll(repoDir); err != nil {
		t.Fatal(err)
	}
	if got := storageDependencies(js, repo.ID); len(got) == 0 || !strings.Contains(got[0], vm.ID) {
		t.Fatalf("offline mount with a VM-attached ISO failed open: %v", got)
	}
	// Once the VM ejects the ISO, detach is allowed again.
	ejected := vm
	ejected.MediaID, ejected.Revision = "", 1
	js = append(js, managedJournal{
		Command: protocol.Command{OperationID: "eject", Kind: "vm-update", VM: &ejected},
		Result:  protocol.Result{OperationID: "eject", Status: "succeeded"},
	})
	if got := storageDependencies(js, repo.ID); len(got) != 0 {
		t.Fatalf("after VM ejected ISO, detach was still blocked: %v", got)
	}
	// A retained snapshot taken while the ISO was attached keeps needing it after the eject.
	if err := os.MkdirAll(repoDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "disc.iso"), isoBody, 0644); err != nil {
		t.Fatal(err)
	}
	js = append(js, managedJournal{
		Command:         protocol.Command{OperationID: "snap", Kind: "snapshot-create", VM: &vm},
		Result:          protocol.Result{OperationID: "snap", Status: "succeeded"},
		RecoverySettled: true, RecoveryStage: "completed", RecoveryOutcome: "completed",
	})
	if got := storageDependencies(js, repo.ID); !slices.ContainsFunc(got, func(d string) bool { return strings.Contains(d, "ISO "+isoID+" (snapshot of VM "+vm.ID) }) {
		t.Fatalf("a retained snapshot's ISO did not block detach: %v", got)
	}
	// A recheck (stale-handle repair) is not held up by retained snapshots' references.
	if got := storageContentDependencies(js, repo.ID); len(got) != 0 {
		t.Fatalf("a retained snapshot's ISO blocked a recheck: %v", got)
	}
}

// The dry run and the real refusal are one function, as CheckNetworkRemoval and the network
// teardown are: a leave that prechecks must not be able to drift from the detach it precedes.
func TestCheckStorageDetachReportsTheDependencyWithoutJournalling(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	e := NewManaged(filepath.Join(root, "state", "managed"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	repo := lifecycleLocalStorage("repo-1", filepath.Join(root, "srv"))
	writeTestISO(t, filepath.Join(repo.Path, "disc.iso"))
	isoID := protocol.MediaIDForFile(repo.ID, "disc.iso")
	vm := protocol.VMCreateSpec{
		ID: "11111111-1111-4111-8111-111111111111", ClusterID: repo.ClusterID, HostID: repo.HostID, Name: "guest", MediaID: isoID,
		CPU: protocol.VMCPU{Count: 1, Model: "host-passthrough"}, Memory: protocol.VMMemory{Mode: "dedicated", SizeMiB: 512},
		Disks: []protocol.VMDisk{{StorageID: "other-storage", Name: "system", SizeGiB: 1, Bus: "virtio", BootOrder: 1}},
		Boot:  protocol.VMBoot{Firmware: "bios"},
	}
	for _, j := range []managedJournal{
		{Command: protocol.Command{OperationID: "reg", Kind: "storage-register", Storage: &repo}, Result: protocol.Result{OperationID: "reg", Status: "succeeded"}},
		{Command: protocol.Command{OperationID: "vm", Kind: "vm-create", VM: &vm}, Result: protocol.Result{OperationID: "vm", Status: "succeeded"}},
	} {
		if err := e.save(j); err != nil {
			t.Fatal(err)
		}
	}
	before, err := os.ReadDir(e.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	err = e.CheckStorageDetach(ctx, repo.ID)
	if err == nil || !strings.Contains(err.Error(), "storage cannot detach while used by ISO "+isoID) || !strings.Contains(err.Error(), vm.ID) {
		t.Fatalf("CheckStorageDetach = %v", err)
	}
	after, err := os.ReadDir(e.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("the precheck journalled: %d entries before, %d after", len(before), len(after))
	}
	// The real detach refuses in exactly the same words, so the two cannot drift.
	result, err := e.Execute(ctx, lifecycleCommand("det", "storage-detach", protocol.StorageLifecycleRequest{
		Action: "detach", RepositoryID: repo.ID, ClusterID: repo.ClusterID, HostID: repo.HostID, ExpectedGeneration: 1}), nil)
	if err != nil || result.Status == "succeeded" {
		t.Fatalf("detach with an ISO on it: %+v %v", result, err)
	}
	if result.Error != err2s(e.CheckStorageDetach(ctx, repo.ID)) {
		t.Fatalf("precheck %q and detach %q disagree", err2s(e.CheckStorageDetach(ctx, repo.ID)), result.Error)
	}
}

func err2s(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// A refused registration must not leave its plaintext credential behind until a client retires it.
func TestFailedStorageRegistrationReleasesCredential(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "state")
	e := NewManaged(filepath.Join(state, "managed"))
	handoff := testCredentialHandoff()
	receipt, err := SaveStorageCredential(state, handoff)
	if err != nil {
		t.Fatal(err)
	}
	s := lifecycleLocalStorage("repo-1", e.stateDir)
	s.CredentialReceipt, s.CredentialRequestID = receipt.Receipt, handoff.Offer.RegistrationRequestID
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	result, err := e.Execute(context.Background(), protocol.Command{OperationID: "register-1", Kind: "storage-register", Storage: &s}, nil)
	if err != nil || result.Status != "failed" {
		t.Fatalf("registration = %+v, %v", result, err)
	}
	if _, err = os.Stat(filepath.Join(state, credentialDirectory, receipt.Receipt)); !os.IsNotExist(err) {
		t.Fatalf("credential remains after a failed registration: %v", err)
	}
	if _, err = SaveStorageCredential(state, handoff); err == nil {
		t.Fatal("failed browser registration handoff was reusable after retirement")
	}
}

// Native preparation is simulated; credential cleanup, replay admission and the
// managed storage projection exercise the durable member registration boundary.
func TestClusterStorageCredentialRetryAfterFailedPreparation(t *testing.T) {
	for _, retire := range []bool{false, true} {
		name := "recover"
		if retire {
			name = "explicit-retirement"
		}
		t.Run(name, func(t *testing.T) {
			state := filepath.Join(t.TempDir(), "state")
			e := NewManaged(filepath.Join(state, "managed"))
			path := t.TempDir()
			const generation = 7
			s := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "member-1", Generation: generation, Kind: protocol.StorageKindSMB, Source: protocol.StorageSource{SMB: &protocol.SMBStorageSource{Server: "files.example.test", Share: "vms"}}}
			credentials := testCredentialHandoff().Credentials
			receipt, err := SaveClusterStorageCredential(state, s.ClusterID, s.HostID, s.ID, generation, credentials)
			if err != nil {
				t.Fatal(err)
			}
			s.CredentialReceipt, s.CredentialRequestID = receipt, ClusterStorageCredentialRequestID(s.ID, generation)
			identity := protocol.StorageIdentity{SMB: &protocol.SMBStorageIdentity{Server: "files.example.test", Share: "vms", MarkerID: "0123456789abcdef0123456789abcdef"}}
			access := storageAccess{Path: path, Observed: identity, Health: "healthy", Available: 2 << 30}
			oldPrepare, oldReady := storagePrepareAtFn, managedStorageReadyFn
			t.Cleanup(func() { storagePrepareAtFn, managedStorageReadyFn = oldPrepare, oldReady })
			serverAvailable := false
			storagePrepareAtFn = func(context.Context, protocol.StorageRegistration, string) (storageAccess, error) {
				got, err := ClusterStorageCredential(state, receipt)
				if err != nil || got != credentials {
					t.Fatal("member preparation could not read the exact delivered credential")
				}
				if !serverAvailable {
					return storageAccess{}, errors.New("SMB server temporarily unavailable")
				}
				return access, nil
			}
			managedStorageReadyFn = func(context.Context, protocol.StorageRegistration, uint64) (storageAccess, error) {
				return access, nil
			}
			ctx := WithClusterStorageExpectation(context.Background(), identity, generation)
			command := protocol.Command{OperationID: "member-register-first", Kind: "storage-register", Storage: &s}
			result, err := e.Execute(ctx, command, nil)
			if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "temporarily unavailable") {
				t.Fatalf("first preparation = %+v, %v", result, err)
			}
			if _, err = os.Stat(filepath.Join(state, credentialDirectory, receipt)); !os.IsNotExist(err) {
				t.Fatalf("failed preparation left a member secret: %v", err)
			}
			if retire {
				command := protocol.Command{OperationID: "retire-member-handoff", Kind: "storage-credential-retire", CredentialRetire: &protocol.StorageCredentialRetireRequest{Receipt: receipt, ClusterID: s.ClusterID, HostID: s.HostID}}
				if result, err = e.Execute(ctx, command, nil); err != nil || result.Status != "succeeded" {
					t.Fatalf("explicit retirement = %+v, %v", result, err)
				}
				// The master hands the password over again; the retired receipt stays unusable.
				renewed, err := SaveClusterStorageCredential(state, s.ClusterID, s.HostID, s.ID, generation, credentials)
				if err != nil || renewed == receipt {
					t.Fatalf("master handoff after retirement = %q, %v", renewed, err)
				}
				if _, err = ClusterStorageCredential(state, receipt); err == nil {
					t.Fatal("retired peer receipt still reads a credential")
				}
				return
			}
			changed := credentials
			changed.Secret += "-changed"
			if _, err = SaveClusterStorageCredential(state, s.ClusterID, s.HostID, s.ID, generation, changed); err == nil {
				t.Fatal("same generation accepted different credentials")
			}
			replayed, err := SaveClusterStorageCredential(state, s.ClusterID, s.HostID, s.ID, generation, credentials)
			if err != nil || replayed != receipt {
				t.Fatalf("same-generation handoff retry = %q, %v", replayed, err)
			}
			serverAvailable = true
			command.OperationID = "member-register-retry"
			if result, err = e.Execute(ctx, command, nil); err != nil || result.Status != "succeeded" {
				t.Fatalf("recovered preparation = %+v, %v", result, err)
			}
			applied, checks := e.AppliedStorage()
			if len(applied) != 1 || applied[0].ID != s.ID || applied[0].Generation != generation || applied[0].CredentialReceipt != receipt || !applied[0].CredentialPresent {
				t.Fatalf("recovered member projection = %+v, checks = %+v", applied, checks)
			}
		})
	}
}

// sanlock keeps a joined lease lockspace's file open, so stopping the mount of an
// unused NFS repository failed with only "Job failed" until the detach left the lockspace first.
func TestNFSDetachLeavesLeaseLockspaceBeforeUnmount(t *testing.T) {
	oldRun, oldMount, oldUnit, oldLeaver := nativeRun, storageMountRoot, storageUnitRoot, nfsLockspaceLeaver
	t.Cleanup(func() {
		nativeRun, storageMountRoot, storageUnitRoot, nfsLockspaceLeaver = oldRun, oldMount, oldUnit, oldLeaver
	})
	root := t.TempDir()
	storageMountRoot, storageUnitRoot = filepath.Join(root, "mounts"), filepath.Join(root, "units")
	nfsLockspaceLeaver = filepath.Join(root, "stop-nfs-lockspaces.py")
	if err := os.MkdirAll(storageUnitRoot, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nfsLockspaceLeaver, nil, 0600); err != nil {
		t.Fatal(err)
	}
	repo := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "host-1", Name: "shared", Generation: 1,
		Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/exports"}}}
	repo.Path = remoteMountPath(repo)
	_, unitPath := remoteUnitPath(repo)
	// As run reports it: the exit status, and the script's stderr.
	exitStatus := func(code int) error {
		stderr := "cannot leave sanlock lockspace " + repo.Path + "/.nex-sanlock/lockspace: (5, 'Sanlock lockspace remove failure', 'Input/output error')\n"
		return &commandError{message: "/usr/bin/python3 failed: exit status " + strconv.Itoa(code), stderr: stderr, err: exec.Command("sh", "-c", "exit "+strconv.Itoa(code)).Run()}
	}
	var calls []string
	joined, leaveExit, otherUser := true, 0, false
	nativeRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch {
		case name == "/usr/bin/python3":
			if !slices.Equal(args, []string{nfsLockspaceLeaver, "--root", repo.Path, "--timeout", "30"}) {
				t.Fatalf("lockspace leave ran %v, want the layer's script for the repository mount", args)
			}
			calls = append(calls, "leave")
			if leaveExit != 0 {
				return nil, exitStatus(leaveExit)
			}
			joined = false
		case name == "systemctl" && len(args) > 0 && args[0] == "disable":
			calls = append(calls, "unmount")
			if joined || otherUser {
				return nil, errors.New(`systemctl failed: exit status 1: Job failed. See "journalctl -xe" for details.`)
			}
		case name == "journalctl":
			return []byte("umount.nfs4: " + repo.Path + ": target is busy\n"), nil
		}
		return nil, nil
	}
	detach := func(op string) protocol.Result {
		t.Helper()
		e := NewManaged(filepath.Join(t.TempDir(), "managed"))
		if err := os.MkdirAll(e.stateDir, 0700); err != nil {
			t.Fatal(err)
		}
		requested := repo
		requested.Path = ""
		if err := e.save(managedJournal{Command: protocol.Command{OperationID: "reg", Kind: "storage-register", Storage: &requested}, AppliedStorage: &repo, Result: protocol.Result{OperationID: "reg", Status: "succeeded"}}); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(unitPath, []byte(nexMountMarker+"[Mount]\n"), 0600); err != nil {
			t.Fatal(err)
		}
		_, layerErr := os.Stat(nfsLockspaceLeaver)
		calls, joined = nil, layerErr == nil
		request := protocol.StorageLifecycleRequest{Action: "detach", RepositoryID: repo.ID, ClusterID: repo.ClusterID, HostID: repo.HostID, ExpectedGeneration: 1}
		result, err := e.Execute(context.Background(), lifecycleCommand(op, "storage-detach", request), nil)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}

	if result := detach("detach-unused"); result.Status != "succeeded" || !slices.Equal(calls, []string{"leave", "unmount"}) {
		t.Fatalf("unused NFS detach = %+v after %v, want the lockspace left before the unmount", result, calls)
	}
	if _, err := os.Stat(unitPath); !os.IsNotExist(err) {
		t.Fatalf("mount unit remains after detach: %v", err)
	}

	for code, want := range map[int]string{
		2: "storage cannot detach while this host still holds a lease on it",
		1: "storage cannot detach: could not leave its disk-lease area on this host: cannot leave sanlock lockspace " + repo.Path + "/.nex-sanlock/lockspace: (5, 'Sanlock lockspace remove failure', 'Input/output error')",
	} {
		leaveExit = code
		if result := detach("detach-leave-" + strconv.Itoa(code)); result.Status != "failed" || result.Error != want || !slices.Equal(calls, []string{"leave"}) {
			t.Fatalf("detach when leaving exits %d = %+v after %v, want %q and the mount untouched", code, result, calls, want)
		}
		if _, err := os.Stat(unitPath); err != nil {
			t.Fatalf("refused detach removed the mount unit: %v", err)
		}
	}

	leaveExit, otherUser = 0, true
	result := detach("detach-busy")
	if result.Status != "failed" || !strings.HasPrefix(result.Error, "storage could not be unmounted on this host; stop anything using it and try again: ") || !strings.Contains(result.Error, "target is busy") {
		t.Fatalf("failed unmount = %+v, want a sentence saying what Nex was doing and the unit's own reason", result)
	}

	// A host without the nex-cluster layer has no sanlock: nothing to leave.
	otherUser = false
	if err := os.Remove(nfsLockspaceLeaver); err != nil {
		t.Fatal(err)
	}
	if result := detach("detach-no-layer"); result.Status != "succeeded" || !slices.Equal(calls, []string{"unmount"}) {
		t.Fatalf("detach without the layer = %+v after %v, want only the unmount", result, calls)
	}
}
