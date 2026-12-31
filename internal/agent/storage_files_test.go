// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
	"golang.org/x/sys/unix"
)

func TestStorageFilesBrowseInspectDelete(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "folder"), 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "folder", "disk")
	if err := os.WriteFile(file, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	req := protocol.StorageFilesRequest{StorageID: "repo-1", Action: "list"}
	list, err := storageFilesAt(t.Context(), root, req, 1)
	if err != nil || len(list.Entries) != 1 || list.Entries[0].Name != "folder" {
		t.Fatalf("list: %+v %v", list, err)
	}
	// Each entry names its numeric owner and group, which the install form offers as the app's user.
	var owner unix.Stat_t
	if err := unix.Stat(filepath.Join(root, "folder"), &owner); err != nil {
		t.Fatal(err)
	}
	if uid, gid := list.Entries[0].UID, list.Entries[0].GID; uid == nil || gid == nil || *uid != owner.Uid || *gid != owner.Gid {
		t.Fatalf("owner %v:%v, want %d:%d", uid, gid, owner.Uid, owner.Gid)
	}
	open, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	req.Action, req.Path = "inspect", "folder"
	inspection, err := storageFilesAt(t.Context(), root, req, 1)
	if err != nil || len(inspection.Entries) != 1 || inspection.Activity == nil || inspection.Activity.Local != "in_use" || inspection.Activity.Remote != "unknown" {
		t.Fatalf("inspection: %+v %v", inspection, err)
	}
	req.Action, req.Confirm, req.Identity = "delete", "wrong", inspection.Entries[0].Identity
	if _, err := storageFilesAt(t.Context(), root, req, 1); err == nil {
		t.Fatal("wrong confirmation accepted")
	}
	req.Confirm = req.Path
	if _, err := storageFilesAt(t.Context(), root, req, 2); err == nil {
		t.Fatal("different generation accepted")
	}
	result, err := storageFilesAt(t.Context(), root, req, 1)
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("delete: %+v %v", result, err)
	}
	if _, err := os.Stat(filepath.Join(root, "folder")); !os.IsNotExist(err) {
		t.Fatalf("directory remains: %v", err)
	}
}

// A new folder is made only inside the repository, once, and never among Nex's own folders.
func TestStorageFilesMakeFolder(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "media"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	mkdir := func(path string) (protocol.StorageFilesResult, error) {
		return storageFilesAt(t.Context(), root, protocol.StorageFilesRequest{StorageID: "repo-1", Action: "mkdir", Path: path}, 1)
	}
	for _, path := range []string{"media/films", "nex-photos"} {
		if result, err := mkdir(path); err != nil || result.Status != "succeeded" {
			t.Fatalf("mkdir %s: %+v %v", path, result, err)
		}
	}
	if st, err := os.Stat(filepath.Join(root, "media", "films")); err != nil || !st.IsDir() {
		t.Fatalf("folder not made: %v", err)
	}
	for name, path := range map[string]string{"existing": "media/films", "missing parent": "none/films", "through a link": "link/films",
		"nex folder": "nex/vms/films", "nex folder case": "Nex", "control name": "media/.nex-lock", "escape": "../films", "root": ""} {
		if _, err := mkdir(path); err == nil {
			t.Errorf("%s: made %q", name, path)
		}
	}
	if _, err := os.Stat("/etc/films"); err == nil {
		t.Fatal("followed a link out of the repository")
	}
}

func TestStorageFilesListOmitsNexControlEntries(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{".nex-storage-marker", ".nex-peer-lock", "disk.img"} {
		if err := os.WriteFile(filepath.Join(root, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{".nex-sanlock", ".nex-recovery", "nex"} {
		if err := os.Mkdir(filepath.Join(root, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	list, err := storageFilesAt(t.Context(), root, protocol.StorageFilesRequest{StorageID: "repo-1", Action: "list"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range list.Entries {
		names = append(names, entry.Name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"disk.img", "nex"}) {
		t.Fatalf("listed %v", names)
	}
}

func TestStorageFilesPreflightAndIdentity(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "tree"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "tree", "normal"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "tree", ".nex-peer-lock"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	req := protocol.StorageFilesRequest{StorageID: "repo-1", Action: "inspect", Path: "tree"}
	inspection, err := storageFilesAt(t.Context(), root, req, 1)
	if err != nil {
		t.Fatal(err)
	}
	req.Action, req.Confirm, req.Identity = "delete", "tree", inspection.Entries[0].Identity
	if _, err := storageFilesAt(t.Context(), root, req, 1); err == nil {
		t.Fatal("control descendant accepted")
	}
	if _, err := os.Stat(filepath.Join(root, "tree", "normal")); err != nil {
		t.Fatal("preflight deleted content", err)
	}
	if err := os.Remove(filepath.Join(root, "tree", ".nex-peer-lock")); err != nil {
		t.Fatal(err)
	}
	if _, err := storageFilesAt(t.Context(), root, req, 1); err == nil {
		t.Fatal("changed directory identity accepted")
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(root, "tree", "link")); err != nil {
		t.Fatal(err)
	}
	req.Action, req.Path, req.Confirm, req.Identity = "inspect", "tree/link", "", ""
	if _, err := storageFilesAt(t.Context(), root, req, 1); err == nil {
		t.Fatal("symlink accepted")
	}
	req.Path = "../escape"
	if _, err := storageFilesAt(t.Context(), root, req, 1); err == nil {
		t.Fatal("traversal accepted")
	}
}

func TestStorageControlAllowsRepositoryMountsInsideNexState(t *testing.T) {
	mounts := []byte("10 1 8:1 / / rw - ext4 /dev/example rw\n" +
		"11 10 0:42 / /var/lib/nex/storage/repo-nfs rw - nfs4 nas.example.test:/share rw\n" +
		"12 10 8:1 /srv/vms /var/lib/nex/storage/repo-local rw - ext4 /dev/example rw\n" +
		"13 10 8:1 /var/lib/nex/core-local /var/lib/nex/storage/repo-alias rw - ext4 /dev/example rw\n" +
		// An application share folder on the NFS repository, bound for its containers.
		"14 10 0:42 /nex/apps/app-1/data /var/lib/nex/apps/binds/app-1/data rw - nfs4 nas.example.test:/share rw\n")
	controls := []string{"/var/lib/nex/agent", "/etc/nex", "/var/lib/nex", "/run/nex", "/usr/lib/nex"}
	for _, target := range []string{"/var/lib/nex/storage/repo-nfs", "/var/lib/nex/storage/repo-nfs/nex/iso", "/var/lib/nex/storage/repo-local/folder"} {
		if err := refuseStorageControl(mounts, target, controls...); err != nil {
			t.Errorf("repository path %s refused: %v", target, err)
		}
	}
	for _, target := range []string{"/var/lib/nex/agent", "/var/lib/nex/agent/journal", "/var/lib/nex/core-local", "/var/lib/nex",
		"/var/lib/nex/storage", "/var/lib/nex/storage/repo-alias/tls.key", "/var/lib/nex/storage/unmounted", "/"} {
		if err := refuseStorageControl(mounts, target, controls...); err == nil {
			t.Errorf("control path %s accepted", target)
		}
	}
}

// Nex state on its own filesystem, such as core-local or the image store, shows up in the mount
// table only as a mount below /var/lib/nex, so a repository that binds it must be refused too.
func TestStorageControlRefusesBindsOfSeparatelyMountedNexState(t *testing.T) {
	mounts := []byte("10 1 8:1 / / rw - ext4 /dev/example rw\n" +
		"11 10 8:3 / /var/lib/nex/core-local rw - ext4 /dev/example-local rw\n" +
		"12 10 8:4 / /var/lib/nex/image rw - ext4 /dev/example-image rw\n" +
		"13 10 0:42 / /var/lib/nex/storage/repo-nfs rw - nfs4 nas.example.test:/share rw\n" +
		"14 10 8:3 / /var/lib/nex/storage/repo-core-local rw - ext4 /dev/example-local rw\n" +
		"15 10 8:4 /layers /var/lib/nex/storage/repo-image rw - ext4 /dev/example-image rw\n")
	controls := []string{"/var/lib/nex/agent", "/etc/nex", "/var/lib/nex", "/run/nex", "/usr/lib/nex"}
	for _, target := range []string{"/var/lib/nex/storage/repo-nfs", "/var/lib/nex/storage/repo-nfs/nex/iso"} {
		if err := refuseStorageControl(mounts, target, controls...); err != nil {
			t.Errorf("repository path %s refused: %v", target, err)
		}
	}
	for _, target := range []string{"/var/lib/nex/storage/repo-core-local", "/var/lib/nex/storage/repo-core-local/tls.key",
		"/var/lib/nex/storage/repo-image/layer.raw"} {
		if err := refuseStorageControl(mounts, target, controls...); err == nil {
			t.Errorf("bind of Nex state %s accepted", target)
		}
	}
}

func TestStorageMountOverlapRejectsBindAliases(t *testing.T) {
	mounts := []byte("10 1 8:1 / / rw - ext4 /dev/example rw\n11 10 8:1 /var/lib/nex /mnt/alias rw - ext4 /dev/example rw\n12 10 8:2 / /mnt/other rw - ext4 /dev/other rw\n")
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"/mnt/alias/jobs", "/var/lib/nex", true},
		{"/mnt/alias", "/var/lib/nex/jobs", true},
		{"/mnt/other/jobs", "/var/lib/nex", false},
		{"/", "/var/lib/nex", true},
	} {
		got, err := storageMountOverlap(mounts, tc.a, tc.b, storageMountRoot)
		if err != nil || got != tc.want {
			t.Fatalf("%s and %s: %v %v", tc.a, tc.b, got, err)
		}
	}
	if _, err := storageMountOverlap([]byte("bad\n"), "/a", "/b", storageMountRoot); err == nil {
		t.Fatal("malformed mount table accepted")
	}
}

func TestStorageMountOverlapWithNamespaceMount(t *testing.T) {
	// nsfs reports a namespace identifier as its root, not an absolute path.
	mounts := "10 1 8:1 / / rw - ext4 /dev/example rw\n" +
		"11 10 0:42 / /mnt/share rw - nfs4 nas.example.test:/share rw\n" +
		"12 10 8:1 /var/lib/nex /mnt/alias rw - ext4 /dev/example rw\n"
	namespace := "13 10 0:4 net:[12345] /run/docker/netns/example rw shared:1 - nsfs nsfs rw\n"
	for _, table := range []string{namespace + mounts, mounts + namespace} {
		for _, tc := range []struct {
			a, b string
			want bool
		}{
			{"/mnt/share/folder", "/var/lib/nex", false},
			{"/mnt/alias/jobs", "/var/lib/nex", true},
			{"/mnt/alias", "/var/lib/nex/jobs", true},
			{"/run/docker/netns/example-other", "/var/lib/nex", false},
		} {
			got, err := storageMountOverlap([]byte(table), tc.a, tc.b, storageMountRoot)
			if err != nil || got != tc.want {
				t.Errorf("%s and %s: overlap=%v, err=%v; want %v", tc.a, tc.b, got, err, tc.want)
			}
		}
		for _, tc := range [][2]string{
			{"/run/docker/netns/example", "/var/lib/nex"},
			{"/mnt/share", "/run/docker/netns/example"},
		} {
			if _, err := storageMountOverlap([]byte(table), tc[0], tc[1], storageMountRoot); err == nil {
				t.Errorf("non-path root covering %s or %s accepted", tc[0], tc[1])
			}
		}
	}
	for _, entry := range []string{
		"14 10 8:1 relative /mnt/share rw - ext4 /dev/example rw\n",
		"14 10 8:1 / relative rw - ext4 /dev/example rw\n",
	} {
		if _, err := storageMountOverlap([]byte(mounts+entry), "/mnt/share/folder", "/var/lib/nex", storageMountRoot); err == nil {
			t.Errorf("malformed mount path accepted: %s", entry)
		}
	}
}

func TestStorageDirectoryIdentityIncludesNamesWithUnchangedStat(t *testing.T) {
	st := unix.Stat_t{Dev: 1, Ino: 2, Mode: unix.S_IFDIR}
	before := storageDirectoryNamesIdentity(&st, "repo", 1, "tree", []string{"normal", ".nex-peer-lock"})
	after := storageDirectoryNamesIdentity(&st, "repo", 1, "tree", []string{"normal"})
	if before == after {
		t.Fatal("directory membership change did not invalidate identity")
	}
	reordered := storageDirectoryNamesIdentity(&st, "repo", 1, "tree", []string{".nex-peer-lock", "normal"})
	if before != reordered {
		t.Fatal("directory entry order changed identity")
	}
}

// Only names Nex itself writes (they start with ".nex-", or are its revert and restore temporaries) are control state; a user file that merely
// contains ".nex-" is listed and can be inspected.
func TestStorageFilesKeepsUserNamesContainingNexMarker(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{".nex-storage-marker", "report.nex-2024.txt", "x.qcow2.nex-revert-1.tmp", "x.qcow2.nex-revert-1.previous", "tpm.nex-restore-2"} {
		if err := os.WriteFile(filepath.Join(root, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	req := protocol.StorageFilesRequest{StorageID: "repo-1", Action: "list"}
	list, err := storageFilesAt(t.Context(), root, req, 1)
	if err != nil || len(list.Entries) != 1 || list.Entries[0].Name != "report.nex-2024.txt" {
		t.Fatalf("list: %+v %v", list, err)
	}
	req.Action, req.Path = "inspect", "report.nex-2024.txt"
	if _, err := storageFilesAt(t.Context(), root, req, 1); err != nil {
		t.Fatalf("user file not inspectable: %v", err)
	}
	for _, control := range []string{".nex-storage-marker", "x.qcow2.nex-revert-1.tmp", "x.qcow2.nex-revert-1.previous", "tpm.nex-restore-2"} {
		req.Path = control
		if _, err := storageFilesAt(t.Context(), root, req, 1); err == nil {
			t.Fatalf("control file %s inspectable", control)
		}
	}
}

// vmFilesLab is a cluster master with one repository on a temporary folder.
type vmFilesLab struct {
	t    *testing.T
	s    *Store
	repo protocol.StorageRegistration
	root string
}

func newVMFilesLab(t *testing.T, kind string, vms map[string]clusterVMRecord) *vmFilesLab {
	t.Helper()
	l := &vmFilesLab{t: t, s: peerStore(t, "master-1", "cluster-1"), root: t.TempDir()}
	if err := saveClusterPeer(l.s, clusterPeerState{Membership: protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "master-1", Generation: 1,
		Members: []protocol.ClusterMember{{HostID: "master-1", Hostname: "m1", Status: "ready", Generation: 1, CertificateSHA256: strings.Repeat("a", 64)},
			{HostID: "member-1", Hostname: "m2", Status: "ready", Generation: 1, CertificateSHA256: strings.Repeat("b", 64)}}}}); err != nil {
		t.Fatal(err)
	}
	l.records(vms)
	startTestCore(t, l.s, "member-1")
	l.repo = protocol.StorageRegistration{ID: "repo-files", ClusterID: "cluster-1", HostID: "master-1", Name: "Files", Kind: kind, Path: l.root, Generation: 1}
	if kind == protocol.StorageKindNFS {
		// The master keeps a record on every share, with or without VMs.
		setAgentSeam(t, &readClusterFileRecord, func(context.Context, vmhost.FileRecoveryLocation) (*vmhost.SharedLVMManifest, error) {
			return &vmhost.SharedLVMManifest{ClusterID: "cluster-1"}, nil
		})
		l.repo.Source.NFS = &protocol.NFSStorageSource{Server: "192.0.2.20", Export: "/srv/nfs"}
	}
	requested := l.repo
	if kind != protocol.StorageKindLocal {
		requested.Path = "" // Core chooses where a share is mounted.
	}
	command := protocol.Command{OperationID: "register-files", Kind: "storage-register", Storage: &requested}
	raw, err := json.Marshal(map[string]any{"command": command, "applied_storage": l.repo, "stage": "registered",
		"result": protocol.Result{OperationID: command.OperationID, Status: "succeeded", ObservedAt: time.Now().UTC()}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(l.s.dir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(l.s.dir, vmhost.JournalDir, command.OperationID+".json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(vmhost.StorageFilesAccessForTests())
	return l
}

// records saves the cluster's VM records, with member-1's report that it deleted some VMs.
func (l *vmFilesLab) records(vms map[string]clusterVMRecord, deleted ...string) {
	l.t.Helper()
	if err := saveClusterVMs(l.s, clusterVMState{VMs: vms, Inventory: reportedInventory("member-1", deleted...)}); err != nil {
		l.t.Fatal(err)
	}
}

func reportedInventory(host string, deleted ...string) map[string]clusterVMInventory {
	return map[string]clusterVMInventory{host: {HostID: host, Generation: 1, CloneVMs: []string{}, Deleted: deleted}}
}

// startTestCore stands in for a Core of s that has just started and heard from hosts since.
func startTestCore(t *testing.T, s *Store, heard ...string) {
	t.Helper()
	stopped := make(chan struct{})
	close(stopped)
	runner := &storeRunnerRegistration{done: stopped, started: time.Now()}
	storeRunners.Store(s.dir, runner)
	t.Cleanup(func() { storeRunners.CompareAndDelete(s.dir, runner) })
	for _, host := range heard {
		noteMemberInventory(s, host)
	}
}

func (l *vmFilesLab) file(path string) string {
	l.t.Helper()
	full := filepath.Join(l.root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
		l.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte("disk"), 0600); err != nil {
		l.t.Fatal(err)
	}
	return full
}

func (l *vmFilesLab) journal(name string, command protocol.Command, status string) {
	l.t.Helper()
	command.OperationID = name
	raw, err := json.Marshal(map[string]any{"command": command, "result": protocol.Result{OperationID: name, Status: status, ObservedAt: time.Now().UTC()}, "stage": "allocating"})
	if err != nil {
		l.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(l.s.dir, vmhost.JournalDir, name+".json"), raw, 0600); err != nil {
		l.t.Fatal(err)
	}
}

// identity inspects path as the API does, reading open files with stat.
func (l *vmFilesLab) identity(path string, stat func(string, *unix.Stat_t) error) string {
	l.t.Helper()
	previous := statOpenFile
	statOpenFile = stat
	defer func() { statOpenFile = previous }()
	inspected, err := storageFilesAt(l.t.Context(), l.root, protocol.StorageFilesRequest{StorageID: l.repo.ID, Action: "inspect", Path: path}, 1)
	if err != nil {
		l.t.Fatalf("inspect %s: %v", path, err)
	}
	return inspected.Entries[0].Identity
}

func (l *vmFilesLab) request(ctx context.Context, path, identity string) protocol.ClusterResult {
	return ExecuteStorageFilesRequest(ctx, l.s, protocol.ClusterRequest{RequestID: "delete-files", ClusterID: "cluster-1", HostID: l.s.State.HostID, Action: "storage-files",
		StorageFiles: &protocol.StorageFilesRequest{StorageID: l.repo.ID, Action: "delete", Path: path, Confirm: path, Identity: identity}})
}

// delete inspects path and deletes it as the API does; it wants the refusal, or success for "".
func (l *vmFilesLab) delete(path, refusal string) {
	l.t.Helper()
	res := l.request(l.t.Context(), path, l.identity(path, statOpenFile))
	_, statErr := os.Stat(filepath.Join(l.root, path))
	if refusal == "" {
		if res.Status != "succeeded" || res.StorageFiles == nil || res.StorageFiles.Status != "succeeded" || !os.IsNotExist(statErr) {
			l.t.Fatalf("delete %s: %+v %v", path, res, statErr)
		}
		return
	}
	if res.Status != "failed" || !strings.Contains(res.Error, refusal) || statErr != nil {
		l.t.Fatalf("delete %s: %+v %v, want %q", path, res, statErr, refusal)
	}
}

func filesVMSpec(id, storage string) protocol.VMCreateSpec {
	return protocol.VMCreateSpec{Folder: "web-" + id, ID: id, ClusterID: "cluster-1", HostID: "master-1", Name: "web", GuestOS: "linux",
		CPU: protocol.VMCPU{Count: 1, Model: "host-model"}, Memory: protocol.VMMemory{Mode: "maximum", SizeMiB: 512},
		Disks: []protocol.VMDisk{{StorageID: storage, Name: "os", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 1}}, Boot: protocol.VMBoot{Firmware: "bios", Machine: "q35"}}
}

const vmFilesRefusal = "A VM is using these files. Delete the VM instead."

// A stopped VM still needs its disks for the next start.
func TestStorageFilesKeepsAnExistingVMsFiles(t *testing.T) {
	const kept, gone, creating = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333"
	l := newVMFilesLab(t, protocol.StorageKindLocal, map[string]clusterVMRecord{})
	disk := l.file("nex/vms/web-" + kept + "/disk-0.qcow2")
	seedAgentStorageAndVM(t, l.s, l.repo, filesVMSpec(kept, l.repo.ID), []string{disk})
	l.file("nex/vms/old-" + gone + "/disk-0.qcow2")
	l.file("nex/vms/other/readme")
	l.file("backups/readme")
	l.delete("nex/vms/web-"+kept, vmFilesRefusal)
	l.delete("nex/vms/web-"+kept+"/disk-0.qcow2", vmFilesRefusal)
	upper := "nex/vms/WEB-" + strings.ToUpper(kept)
	l.file(upper + "/disk-0.qcow2")
	l.delete(upper, vmFilesRefusal)
	// The VM got its folder's plain name; one Core numbered around holds nothing of it.
	l.file("nex/vms/web-1-" + kept + "/disk-0.qcow2")
	l.delete("nex/vms/web-1-"+kept, "")
	l.delete("nex/vms", "one at a time")

	// A VM deleted with its disks kept is how the operator frees that space, even with an old task
	// for it that never settled.
	old := filesVMSpec(gone, l.repo.ID)
	old.Folder = "old-" + gone
	l.journal("create-gone", protocol.Command{Kind: "vm-create", VM: &old}, "succeeded")
	l.delete("nex/vms/old-"+gone, vmFilesRefusal)
	old.Revision = 2
	l.journal("update-gone", protocol.Command{Kind: "vm-update", VM: &old}, "needs_attention")
	l.journal("delete-gone", protocol.Command{Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: gone, ClusterID: "cluster-1", HostID: "master-1"}}, "succeeded")
	l.delete("nex/vms/old-"+gone+"/disk-0.qcow2", "")
	l.delete("nex/vms/old-"+gone, "")
	l.delete("nex/vms/other", "")
	l.delete("backups", "")

	l.file("nex/vms/new-" + creating + "/disk-0.qcow2")
	unfinished := filesVMSpec(creating, l.repo.ID)
	l.journal("create-new", protocol.Command{Kind: "vm-create", VM: &unfinished}, "pending")
	l.delete("nex/vms/new-"+creating, "has not finished")
}

// The Controller's disks hold its database even while the appliance is off.
func TestStorageFilesKeepsTheControllersDisks(t *testing.T) {
	const id = "44444444-4444-4444-8444-444444444444"
	l := newVMFilesLab(t, protocol.StorageKindLocal, map[string]clusterVMRecord{})
	for _, dir := range []string{"nex/controller", "nex/Controller"} {
		l.file(dir + "/" + id + "/controller.qcow2")
		for _, path := range []string{dir + "/" + id + "/controller.qcow2", dir + "/" + id, dir} {
			l.delete(path, "Nex keeps the Controller's disks here. They cannot be deleted in Files.")
		}
	}
}

// A member has no cluster records: its own journal decides for its local storage.
func TestStorageFilesOnAMembersLocalStorage(t *testing.T) {
	const kept, elsewhere = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	l := newVMFilesLab(t, protocol.StorageKindLocal, map[string]clusterVMRecord{})
	l.onMember()
	disk := l.file("nex/vms/web-1-" + kept + "/disk-0.qcow2")
	spec := filesVMSpec(kept, l.repo.ID)
	spec.Folder = "web-1-" + kept
	seedAgentStorageAndVM(t, l.s, l.repo, spec, []string{disk})
	l.file("nex/vms/web-" + kept + "/disk-0.qcow2")
	l.file("nex/vms/web-" + elsewhere + "/disk-0.qcow2")
	l.delete("nex/vms/web-1-"+kept, vmFilesRefusal)
	l.delete("nex/vms/web-"+kept, "")
	l.delete("nex/vms/web-"+elsewhere, "")
}

// onMember makes this host a member, which holds no cluster VM records.
func (l *vmFilesLab) onMember() {
	l.t.Helper()
	peer, err := loadClusterPeer(l.s)
	if err != nil {
		l.t.Fatal(err)
	}
	peer.Membership.MasterHostID = "member-1"
	if err := errors.Join(saveClusterPeer(l.s, peer), os.Remove(clusterVMFile(l.s))); err != nil {
		l.t.Fatal(err)
	}
}

// A member does not know the VM a move is copying onto its own storage until the copy is done.
func TestStorageFilesKeepsAVMThatIsArriving(t *testing.T) {
	const arriving, other = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	stubDiskTransferHost(t)
	l := newVMFilesLab(t, protocol.StorageKindLocal, map[string]clusterVMRecord{})
	l.onMember()
	folder := "nex/vms/web-" + arriving
	target := filepath.Join(l.root, folder, "disk-0.qcow2")
	if _, err := createDiskTransferReservation(l.s, diskTransferReservation{TransferID: "move-1", Files: []diskTransferFile{{Target: target, Size: 4, Format: "qcow2"}}}); err != nil {
		t.Fatal(err)
	}
	l.file(folder + "/disk-0.qcow2.part")
	l.file("nex/vms/old-" + other + "/disk-0.qcow2")
	l.delete(folder, "has not finished")
	l.delete(folder+"/disk-0.qcow2.part", "has not finished")
	l.delete("nex/vms/old-"+other, "")
	if err := finishDiskTransfer(l.s, "move-1"); err != nil {
		t.Fatal(err)
	}
	l.delete(folder, "")
	if err := os.MkdirAll(diskTransferReceiverDir(l.s, "move-2"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(diskTransferReceiverDir(l.s, "move-2"), "reservation.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	l.file(folder + "/disk-0.qcow2")
	l.delete(folder, "cannot read this host's disk transfers")
}

// Until recovery, only the storage recovery record protects this VM from deletion.
func TestStorageFilesKeepsAVMWaitingToBeRecovered(t *testing.T) {
	const waiting, gone, stale = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333"
	for _, member := range []bool{false, true} {
		l := newVMFilesLab(t, protocol.StorageKindLocal, map[string]clusterVMRecord{})
		if member {
			l.onMember()
		}
		var record *vmhost.SharedLVMManifest
		var readErr error
		setAgentSeam(t, &clusterFileRecordLocation, func(repo protocol.StorageRegistration) (vmhost.FileRecoveryLocation, error) {
			return vmhost.FileRecoveryLocation{Root: repo.Path, Kind: protocol.StorageKindLocal}, nil
		})
		setAgentSeam(t, &readClusterFileRecord, func(context.Context, vmhost.FileRecoveryLocation) (*vmhost.SharedLVMManifest, error) {
			return record, readErr
		})
		folder := func(id string) string {
			l.file("nex/vms/web-" + id + "/disk-0.qcow2")
			return "nex/vms/web-" + id
		}
		listed := func(cluster, id string, pending bool) *vmhost.SharedLVMManifest {
			return &vmhost.SharedLVMManifest{ClusterID: cluster, VMs: []vmhost.SharedLVMManifestVM{{Spec: filesVMSpec(id, l.repo.ID), Pending: pending}}}
		}
		l.journal("delete-gone", protocol.Command{Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: gone, ClusterID: "cluster-1", HostID: "master-1"}}, "succeeded")

		record = listed("cluster-1", waiting, true)
		l.delete(folder(waiting), "waiting to be recovered")
		l.delete(folder(stale), "")
		record = listed("old-cluster", waiting, false)
		l.delete(folder(waiting), "Another cluster's recovery record")
		// The master's own entry of a VM it no longer has is out of date; a member cannot tell.
		record = listed("cluster-1", stale, false)
		if member {
			l.delete(folder(stale), vmFilesRefusal)
		} else {
			l.delete(folder(stale), "")
		}
		record = listed("cluster-1", gone, false)
		l.delete(folder(gone), "")
		// A deletion here says nothing about another cluster's VM, which may have come from a backup.
		record = listed("old-cluster", gone, false)
		l.delete(folder(gone), "Another cluster's recovery record")
		record, readErr = nil, vmhost.ErrFileRecoveryStalled
		l.delete(folder(waiting), "cannot read this storage's recovery record")
		l.delete(folder(gone), "cannot read this storage's recovery record")
		if member {
			continue
		}
		// Nor does a VM restored under the same ID onto other storage, or one another host deleted.
		restored := filesVMSpec(waiting, "other-repo")
		restored.HostID = "member-1"
		l.records(map[string]clusterVMRecord{waiting: {ClusterID: "cluster-1", VMID: waiting, HostID: "member-1", State: "stopped", Epoch: 1, Spec: restored}}, stale)
		l.delete(folder(waiting), "cannot read this storage's recovery record")
		l.delete(folder(stale), "cannot read this storage's recovery record")
		record, readErr = listed("cluster-1", waiting, true), nil
		l.delete(folder(waiting), "waiting to be recovered")
		record = listed("old-cluster", waiting, false)
		l.delete(folder(waiting), "Another cluster's recovery record")
		record = nil
		l.delete(folder(waiting), "recovery record is missing")
		record = listed("cluster-1", stale, false)
		l.delete(folder(waiting), "")
	}
}

// A remote writer can outlive a restart of the master, so its clone claim must be durable.
func TestStorageFilesKeepsACloneAnotherHostIsWriting(t *testing.T) {
	const cloned = "11111111-1111-4111-8111-111111111111"
	l := newVMFilesLab(t, protocol.StorageKindNFS, map[string]clusterVMRecord{})
	folder := "nex/vms/copy-" + cloned
	l.file(folder + "/disk-0.qcow2")
	membership, err := Membership(l.s)
	if err != nil {
		t.Fatal(err)
	}
	report := func(clones string) {
		t.Helper()
		var inv clusterVMInventory
		if err := json.Unmarshal([]byte(`{"host_id":"member-1","generation":1`+clones+`}`), &inv); err != nil {
			t.Fatal(err)
		}
		if err := recordClusterVMInventory(l.s, membership, inv); err != nil && !errors.Is(err, errClusterVMInventoryIncomplete) {
			t.Fatal(err)
		}
	}
	key := l.s.dir + "\x00clone-1"
	restoreAdmissionMu.Lock()
	restoreClaimsAccepted[key] = acceptedRestoreClaim{claim: protocol.RestoreClaim{OperationID: "clone-1", VMID: cloned, Name: "copy"}, hostID: "member-1"}
	restoreAdmissionMu.Unlock()
	l.delete(folder, "has not finished")
	restoreAdmissionMu.Lock()
	delete(restoreClaimsAccepted, key)
	restoreAdmissionMu.Unlock()
	startTestCore(t, l.s)
	l.delete(folder, "host m2 has not reported its VMs yet")
	report(`,"clone_vms":["` + cloned + `"]`)
	l.delete(folder, "has not finished")
	// A host that cannot read one of its clones reports none of them.
	report(`,"clone_vms":null`)
	l.delete(folder, "host m2 has not reported its unfinished clones. Check its clones in Activity, then try again.")
	report(`,"clone_vms":[]`)
	// A report for an earlier membership may be from before the clone.
	peer, err := loadClusterPeer(l.s)
	if err != nil {
		t.Fatal(err)
	}
	peer.Membership.Generation = 2
	if err := saveClusterPeer(l.s, peer); err != nil {
		t.Fatal(err)
	}
	l.delete(folder, "host m2 has not reported its VMs yet")
	peer.Membership.Generation = 1
	if err := saveClusterPeer(l.s, peer); err != nil {
		t.Fatal(err)
	}
	l.delete(folder, "")

	// Nothing on a host that left the cluster finishes a clone for it.
	report(`,"clone_vms":["` + cloned + `"]`)
	l.file(folder + "/disk-0.qcow2")
	peer.Membership.Members[1].Status = "ejected"
	if err := saveClusterPeer(l.s, peer); err != nil {
		t.Fatal(err)
	}
	l.delete(folder, "")
}

// The layout of a VM that keeps originals does not say where they are, so no folder of its ID is free.
func TestStorageFilesKeepsTheOriginalsOfAnotherHostsVM(t *testing.T) {
	const id = "11111111-1111-4111-8111-111111111111"
	l := newVMFilesLab(t, protocol.StorageKindNFS, nil)
	spec := filesVMSpec(id, l.repo.ID)
	spec.HostID = "member-1"
	layout := fileLayoutUnder(l.root, spec)
	record := clusterVMRecord{ClusterID: "cluster-1", VMID: id, HostID: "member-1", State: "stopped", Epoch: 1, Spec: spec, Layout: &layout, LayoutBlocked: clusterVMLayoutBlockedRetained}
	folder := "nex/vms/before-" + id
	l.file(folder + "/retained/replace-1/disk-0.qcow2")
	l.records(map[string]clusterVMRecord{id: record})
	l.delete(folder, "If the VM has retained originals, release them first, then try again.")
	record.LayoutBlocked = ""
	l.records(map[string]clusterVMRecord{id: record})
	l.delete(folder, "")
}

// A damaged clone claim counted as no claim.
func TestStorageFilesKeepsACloneWhoseClaimCannotBeRead(t *testing.T) {
	const cloned = "11111111-1111-4111-8111-111111111111"
	for _, member := range []bool{false, true} {
		l := newVMFilesLab(t, protocol.StorageKindLocal, map[string]clusterVMRecord{})
		if member {
			l.onMember()
		}
		folder, dir := "nex/vms/copy-"+cloned, cloneStagingDir(l.s, "clone-1")
		l.file(folder + "/disk-0.qcow2")
		write := func(name, content string) {
			t.Helper()
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
		}
		reported := func() []string {
			t.Helper()
			inv, err := localClusterVMInventory(t.Context(), l.s, 1)
			if err != nil {
				t.Fatal(err)
			}
			return inv.CloneVMs
		}
		if got := reported(); got == nil || len(got) != 0 {
			t.Fatalf("a host without clones reports %#v", got)
		}
		if err := errors.Join(writeCloneJSON(l.s, dir, "sender.json", "master-1"), writeCloneJSON(l.s, dir, "claim.json", cloneClaim{Spec: filesVMSpec(cloned, l.repo.ID)})); err != nil {
			t.Fatal(err)
		}
		l.delete(folder, "has not finished")
		if got := reported(); !slices.Equal(got, []string{cloned}) {
			t.Fatalf("a host writing a clone reports %#v", got)
		}
		for _, damaged := range []string{"claim.json", "sender.json"} {
			whole, err := os.ReadFile(filepath.Join(dir, damaged))
			if err != nil {
				t.Fatal(err)
			}
			write(damaged, "{")
			l.delete(folder, "cannot read an unfinished clone")
			if got := reported(); got != nil {
				t.Fatalf("a host with a damaged %s reports %#v", damaged, got)
			}
			write(damaged, string(whole))
		}
		// The discard of a clone whose claim is damaged frees the other files.
		write("claim.json", "{")
		if err := discardClone(t.Context(), l.s, "clone-1", "master-1", nil, true); err != nil {
			t.Fatal(err)
		}
		if !exists(filepath.Join(l.root, folder, "disk-0.qcow2")) {
			t.Fatal("the discard removed files nothing proves are the clone's")
		}
		l.delete(folder, "")
		l.file(folder + "/disk-0.qcow2")
		// A removal that was cut short can leave the claim alone.
		if err := writeCloneJSON(l.s, dir, "claim.json", cloneClaim{Spec: filesVMSpec(cloned, l.repo.ID)}); err != nil {
			t.Fatal(err)
		}
		l.delete(folder, "has not finished")
		if err := errors.Join(os.RemoveAll(cloneStagingBaseDir(l.s)), os.WriteFile(cloneStagingBaseDir(l.s), nil, 0600)); err != nil {
			t.Fatal(err)
		}
		l.delete(folder, "cannot read an unfinished clone")
		if err := os.Remove(cloneStagingBaseDir(l.s)); err != nil {
			t.Fatal(err)
		}
		l.delete(folder, "")
	}
}

// A restore that stopped for a VM deleted since then held the files the operator chose to keep.
func TestStorageFilesFreesADeletedVMsUnfinishedRestore(t *testing.T) {
	const gone, elsewhere = "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333"
	run := func(l *vmFilesLab, status, kind, host, vm string) {
		t.Helper()
		run := protocol.BackupRun{OperationID: "restore-1", Kind: kind, ClusterID: "cluster-1", HostID: host, RepositoryID: "backups", RecoveryPointID: "point-1",
			Stage: "defining", Status: status, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
		if kind == protocol.BackupKindRestoreNew {
			run.NewVMID = vm
		} else {
			run.VMID = vm
		}
		if err := saveClusterBackupRun(l.s, run); err != nil {
			t.Fatal(err)
		}
	}
	for _, kind := range []string{protocol.BackupKindRestoreReplace, protocol.BackupKindRestoreNew} {
		l := newVMFilesLab(t, protocol.StorageKindLocal, map[string]clusterVMRecord{})
		l.journal("delete-gone", protocol.Command{Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: gone, ClusterID: "cluster-1", HostID: "master-1"}}, "succeeded")
		l.file("nex/vms/web-" + gone + "/disk-0.qcow2")
		run(l, "pending", kind, "master-1", gone)
		l.delete("nex/vms/web-"+gone, "has not finished")
		// The same ID can still come back on a host that never deleted it.
		run(l, "needs_attention", kind, "member-1", gone)
		l.delete("nex/vms/web-"+gone, "has not finished")
		run(l, "needs_attention", kind, "master-1", gone)
		l.delete("nex/vms/web-"+gone, "")

		// On shared storage another host may have deleted the VM; its report says so.
		l = newVMFilesLab(t, protocol.StorageKindNFS, map[string]clusterVMRecord{})
		l.file("nex/vms/web-" + elsewhere + "/disk-0.qcow2")
		run(l, "needs_attention", kind, "member-1", elsewhere)
		l.delete("nex/vms/web-"+elsewhere, "has not finished")
		l.records(map[string]clusterVMRecord{}, elsewhere)
		l.delete("nex/vms/web-"+elsewhere, "")

		// A host that only stopped answering may still finish; an ejected one never does.
		for _, storage := range []string{protocol.StorageKindLocal, protocol.StorageKindNFS} {
			l = newVMFilesLab(t, storage, map[string]clusterVMRecord{})
			l.file("nex/vms/web-" + elsewhere + "/disk-0.qcow2")
			member := func(status string, silent bool) {
				t.Helper()
				peer, err := loadClusterPeer(l.s)
				if err != nil {
					t.Fatal(err)
				}
				peer.Membership.Members[1].Status = status
				peer.SilentSince = nil
				if silent {
					peer.SilentSince = map[string]clusterMemberSilence{"member-1": {Since: time.Now().UTC().Add(-24 * time.Hour), Last: time.Now().UTC()}}
				}
				if err := saveClusterPeer(l.s, peer); err != nil {
					t.Fatal(err)
				}
			}
			run(l, "needs_attention", kind, "member-1", elsewhere)
			member("ready", true)
			want := "has not finished"
			if storage == protocol.StorageKindNFS {
				want = "is not answering"
			}
			l.delete("nex/vms/web-"+elsewhere, want)
			member("ejected", false)
			run(l, "pending", kind, "member-1", elsewhere)
			l.delete("nex/vms/web-"+elsewhere, "has not finished")
			run(l, "needs_attention", kind, "member-1", elsewhere)
			l.delete("nex/vms/web-"+elsewhere, "")
		}
	}
}

func TestVMUsesFolder(t *testing.T) {
	const id = "11111111-1111-4111-8111-111111111111"
	spec := filesVMSpec(id, "repo-files")
	layout := vmhost.MigrationLayout{Spec: spec, Disks: []string{"/srv/files/nex/vms/web-" + id + "/disk-0.qcow2"}}
	stale, kept, chained := layout, layout, layout
	stale.Spec.Revision = 7
	kept.Retained = []vmhost.MigrationRetained{{Path: "/srv/files/nex/vms/web-2-" + id + "/disk-0.qcow2", StorageID: "repo-files"}}
	chained.DiskChains = [][]string{{layout.Disks[0], "/srv/files/nex/vms/web-2-" + id + "/disk-0.qcow2"}}
	for _, c := range []struct {
		name            string
		layout          *vmhost.MigrationLayout
		snapshots       bool
		storage, folder string
		want            error
	}{
		{"its own folder", nil, false, "repo-files", "web-" + id, errVMFilesInUse},
		{"another spelling", nil, false, "repo-files", "WEB-" + strings.ToUpper(id), errVMFilesInUse},
		{"a sibling", &layout, true, "repo-files", "web-2-" + id, nil},
		{"a sibling holding a retained file", &kept, false, "repo-files", "web-2-" + id, errVMFilesInUse},
		{"a sibling holding a snapshot layer", &chained, false, "repo-files", "web-2-" + id, errVMFilesInUse},
		{"a sibling, no layout", nil, false, "repo-files", "web-2-" + id, errVMFilesUnknown},
		{"a sibling, layout of an earlier definition", &stale, false, "repo-files", "web-2-" + id, errVMFilesUnknown},
		{"left on the repository it moved from", &layout, false, "repo-old", "web-" + id, nil},
		{"left there, with snapshots", &layout, true, "repo-old", "web-" + id, errVMFilesUnknown},
	} {
		if got := vmUsesFolder(spec, c.layout, c.snapshots, c.storage, c.folder); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// The share is read before the cluster's locks are taken, so one that hangs holds up nothing else.
func TestStorageFilesReadsTheShareWithoutLocks(t *testing.T) {
	const gone = "22222222-2222-4222-8222-222222222222"
	l := newVMFilesLab(t, protocol.StorageKindNFS, map[string]clusterVMRecord{})
	other, err := os.CreateTemp("/dev/shm", "nex-other-storage-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(other.Name())
	defer other.Close()
	for _, path := range []string{"nex/vms/old-" + gone + "/disk-0.qcow2", "nex/detached/0123456789abcdef.qcow2"} {
		file := l.file(path)
		read := make(chan struct{}, 1)
		previous := statOpenFile
		statOpenFile = func(name string, st *unix.Stat_t) error {
			switch target, _ := os.Readlink(name); target {
			case other.Name():
				t.Error("read an open file of another storage")
			case file:
				read <- struct{}{}
			}
			return previous(name, st)
		}
		held, err := os.Open(file)
		if err != nil {
			t.Fatal(err)
		}
		inspected := l.identity(path, previous)
		restoreAdmissionMu.Lock()
		clusterVMMu.Lock()
		clusterPeerMu.Lock()
		done := make(chan protocol.ClusterResult, 1)
		go func() { done <- l.request(t.Context(), path, inspected) }()
		select {
		case <-read:
		case <-time.After(10 * time.Second):
			t.Errorf("%s: the open files were not read while the locks were held", path)
		}
		clusterPeerMu.Unlock()
		clusterVMMu.Unlock()
		restoreAdmissionMu.Unlock()
		if res := <-done; res.Status != "succeeded" {
			t.Errorf("delete %s: %+v", path, res)
		}
		held.Close()
		statOpenFile = previous
	}
}

func TestStorageFilesDeleteStopsWithItsRequest(t *testing.T) {
	l := newVMFilesLab(t, protocol.StorageKindLocal, map[string]clusterVMRecord{})
	full := l.file("notes/readme")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if res := l.request(ctx, "notes", l.identity("notes", statOpenFile)); res.Status != "failed" || !strings.Contains(res.Error, "took too long") {
		t.Fatalf("delete after its time ran out: %+v", res)
	}
	if _, err := os.Stat(full); err != nil {
		t.Fatal(err)
	}
}

// On shared storage the VM may belong to another host, which only the cluster master knows.
func TestStorageFilesKeepsAnotherHostsVMFiles(t *testing.T) {
	const kept, gone = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	spec := filesVMSpec(kept, "repo-files")
	spec.HostID = "member-1"
	record := clusterVMRecord{ClusterID: "cluster-1", VMID: kept, HostID: "member-1", State: "stopped", Epoch: 1, Spec: spec}
	l := newVMFilesLab(t, protocol.StorageKindNFS, map[string]clusterVMRecord{kept: record})
	l.file("nex/vms/web-" + kept + "/disk-0.qcow2")
	l.file("nex/vms/old-" + gone + "/disk-0.qcow2")
	l.file("nex/vms/web-1-" + kept + "/disk-0.qcow2")
	l.delete("nex/vms/web-"+kept, vmFilesRefusal)
	l.delete("nex/vms/web-1-"+kept, "cannot tell whether a VM still needs this folder")
	record.Layout = &vmhost.MigrationLayout{Spec: spec, Disks: []string{l.root + "/nex/vms/web-" + kept + "/disk-0.qcow2"}}
	moving := record
	moving.PendingMigration = &clusterVMPendingMigration{}
	l.records(map[string]clusterVMRecord{kept: moving})
	l.delete("nex/vms/web-1-"+kept, "has not finished")
	l.records(map[string]clusterVMRecord{kept: record})
	l.delete("nex/vms/web-1-"+kept, "")

	peer, err := loadClusterPeer(l.s)
	if err != nil {
		t.Fatal(err)
	}
	peer.SilentSince = map[string]clusterMemberSilence{"member-1": {Since: time.Now()}}
	if err := saveClusterPeer(l.s, peer); err != nil {
		t.Fatal(err)
	}
	l.delete("nex/vms/old-"+gone, "Host m2 is not answering")
	peer.SilentSince, peer.Membership.MasterHostID = nil, "member-1"
	if err := saveClusterPeer(l.s, peer); err != nil {
		t.Fatal(err)
	}
	l.delete("nex/vms/old-"+gone, "from the cluster master")
	peer.Membership.MasterHostID = "master-1"
	if err := saveClusterPeer(l.s, peer); err != nil {
		t.Fatal(err)
	}
	l.delete("nex/vms/old-"+gone, "")
}

// A running VM's open files are refused wherever they are; another program's are not.
func TestStorageFilesKeepsFilesARunningVMHasOpen(t *testing.T) {
	l := newVMFilesLab(t, protocol.StorageKindLocal, map[string]clusterVMRecord{})
	shell, err := os.ReadFile("/bin/sh")
	if err != nil {
		t.Fatal(err)
	}
	hold := func(program, path string) (release func()) {
		t.Helper()
		binary := filepath.Join(t.TempDir(), program)
		if err := os.WriteFile(binary, shell, 0700); err != nil {
			t.Fatal(err)
		}
		file, err := os.Open(l.file(path))
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		cmd := exec.Command(binary, "-c", "echo ready; read line")
		cmd.ExtraFiles = []*os.File{file}
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		release = func() { stdin.Close(); _ = cmd.Wait() }
		if _, err := stdout.Read(make([]byte, 5)); err != nil {
			release()
			t.Fatal(err)
		}
		return release
	}
	release := hold("qemu-system-x86_64", "isos/install.iso")
	l.delete("isos/install.iso", "A running VM is using these files.")
	l.delete("isos", "A running VM is using these files.")
	release()
	l.delete("isos", "")
	release = hold("qemu-system-x86_64", "nex/vms/loose/disk-0.qcow2")
	l.delete("nex/vms/loose", vmFilesRefusal)
	release()
	release = hold("editor", "notes/readme")
	l.delete("notes", "")
	release()
}

// Discovery reads the repositories of the agent that was asked, wherever it keeps its state.
func TestDiscoverLocalStorageReadsItsOwnRepositories(t *testing.T) {
	l := newVMFilesLab(t, protocol.StorageKindLocal, map[string]clusterVMRecord{})
	discover := func() string {
		return DiscoverLocalStorage(t.Context(), l.s, protocol.StorageDiscoveryRequest{RequestID: "discover-1", ClusterID: "cluster-1", HostID: "master-1", Kind: protocol.StorageKindZFS}).Status
	}
	if got := discover(); got != "succeeded" {
		t.Fatal(got)
	}
	if err := os.WriteFile(filepath.Join(l.s.dir, vmhost.JournalDir, "broken.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := discover(); got != "failed" {
		t.Fatalf("discovery with unreadable repositories %s", got)
	}
}
