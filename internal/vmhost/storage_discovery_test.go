// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/nexvirtualization/nex/internal/protocol"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func request(kind string) protocol.StorageDiscoveryRequest {
	return protocol.StorageDiscoveryRequest{RequestID: "discover-1", ClusterID: "cluster-1", HostID: "host-1", Kind: kind, Server: "storage.example.test"}
}
func TestDiscoverStorageListsOnlyExistingDirectories(t *testing.T) {
	oldSafe := discoveryLocalSafe
	discoveryLocalSafe = func(string) error { return nil }
	t.Cleanup(func() { discoveryLocalSafe = oldSafe })
	root := t.TempDir()
	if err := os.Chmod(root, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "safe"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	g := DiscoverStorage(context.Background(), t.TempDir(), protocol.StorageDiscoveryRequest{RequestID: "discover-1", ClusterID: "cluster-1", HostID: "host-1", Kind: protocol.StorageKindLocal, Path: root})
	if g.Status != "succeeded" || len(g.Candidates) != 2 {
		t.Fatalf("%+v", g)
	}
}
func TestDiscoverStorageRejectsLocalRootSymlink(t *testing.T) {
	root := t.TempDir()
	link := filepath.Join(root, "link")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	g := DiscoverStorage(context.Background(), t.TempDir(), protocol.StorageDiscoveryRequest{RequestID: "discover-1", ClusterID: "cluster-1", HostID: "host-1", Kind: protocol.StorageKindLocal, Path: link})
	if g.Status != "failed" {
		t.Fatalf("%+v", g)
	}
}
func TestDiscoverStorageNativeSources(t *testing.T) {
	old := nativeRun
	t.Cleanup(func() { nativeRun = old })
	var calls [][]string
	nativeRun = func(_ context.Context, n string, a ...string) ([]byte, error) {
		calls = append(calls, append([]string{n}, a...))
		switch n {
		case "id":
			return []byte("64055\n"), nil
		case "showmount":
			return []byte("Export list:\n/exports/vms *\n"), nil
		case "smbclient":
			i := slices.Index(a, "-A")
			if !strings.HasPrefix(a[i+1], "/dev/shm/") {
				t.Fatal("credential file is not on tmpfs:", a[i+1])
			}
			info, e := os.Stat(a[i+1])
			if e != nil || info.Mode().Perm() != 0600 {
				t.Fatal("credential file")
			}
			return []byte("Disk|vms|storage\n"), nil
		case "iscsiadm":
			return []byte("198.51.100.10:3260,1 iqn.2026-09.test:store\n"), nil
		}
		return nil, errors.New("unexpected")
	}
	for _, k := range []string{protocol.StorageKindNFS, protocol.StorageKindSMB, protocol.StorageKindISCSI} {
		g := DiscoverStorage(context.Background(), t.TempDir(), request(k))
		if g.Status != "succeeded" || len(g.Candidates) != 1 {
			t.Fatalf("%s: %+v", k, g)
		}
	}
	nfsDirectory := request(protocol.StorageKindNFS)
	nfsDirectory.Path = "/exports/vms"
	nativeRun = func(_ context.Context, n string, a ...string) ([]byte, error) {
		if n == "id" {
			return []byte("64055\n"), nil
		}
		if n == "nfs-ls" {
			if len(a) != 1 || !strings.Contains(a[0], "?uid=64055&gid=64055") {
				t.Fatalf("nfs-ls args %q", a)
			}
			return []byte("-rw-r--r-- 1 1000 1000 8 file\ndrwxrwxrwx 2 1000 1000 8 Team VMs\n"), nil
		}
		return nil, errors.New("unexpected")
	}
	g := DiscoverStorage(context.Background(), t.TempDir(), nfsDirectory)
	if g.Status != "succeeded" || len(g.Candidates) != 1 || g.Candidates[0].Source.NFS.Directory != "Team VMs" {
		t.Fatalf("NFS directory discovery %+v", g)
	}
	iscsi := false
	for _, c := range calls {
		if c[0] == "iscsiadm" {
			iscsi = true
			if !slices.Contains(c, "nonpersistent") || slices.Contains(c, "--login") {
				t.Fatalf("%q", c)
			}
		}
		if c[0] == "smbclient" {
			_, e := os.Stat(c[slices.Index(c, "-A")+1])
			if !errors.Is(e, os.ErrNotExist) {
				t.Fatal("credential retained")
			}
		}
	}
	if !iscsi {
		t.Fatal("iscsi discovery was not invoked")
	}
}

func TestDiscoverSMBDirectoriesSupportsSpacesWithoutCommandParsing(t *testing.T) {
	oldRun := nativeRun
	t.Cleanup(func() { nativeRun = oldRun })
	nativeRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch name {
		case "smbclient":
			if slices.Contains(args, "ls "+smbMarkerName) {
				if !slices.Contains(args, "-D") || !slices.Contains(args, "Team VMs; quit/Finance VMs") || slices.ContainsFunc(args, func(v string) bool { return strings.Contains(v, "; quit") && strings.Contains(v, "ls ") }) {
					t.Fatalf("SMB marker probe interpolated the directory into -c: %q", args)
				}
				return []byte("  " + smbMarkerName + "                 A       32  Wed Jan 1 00:00:00 2026\n"), nil
			}
			if !slices.Contains(args, "//storage.example.test/VM Files$") || !slices.Contains(args, "Team VMs; quit") || !slices.Contains(args, "-D") || !slices.Contains(args, "-c") || !slices.Contains(args, "ls") {
				t.Fatalf("SMB directory was not passed as a separate argument: %q", args)
			}
			return []byte("  Finance VMs                          D        0  Wed Jan 1 00:00:00 2026\n"), nil
		}
		return nil, errors.New("unexpected native command")
	}
	r := request(protocol.StorageKindSMB)
	r.Path = "/VM Files$/Team VMs; quit"
	g := DiscoverStorage(context.Background(), t.TempDir(), r)
	if g.Status != "succeeded" || len(g.Candidates) != 1 || g.Candidates[0].Path != "/VM Files$/Team VMs; quit/Finance VMs" || !g.Candidates[0].Existing {
		t.Fatalf("SMB directory discovery %+v", g)
	}
}

func TestDiscoverSMBWritesDomainAndLeavesNonMarkerFoldersUnmarked(t *testing.T) {
	oldRun := nativeRun
	t.Cleanup(func() { nativeRun = oldRun })
	var auth []byte
	nativeRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name != "smbclient" {
			return nil, errors.New("unexpected native command")
		}
		i := slices.Index(args, "-A")
		b, err := os.ReadFile(args[i+1])
		if err != nil {
			t.Fatal(err)
		}
		auth = b
		if slices.Contains(args, "-L") {
			return []byte("Disk|vms|storage\nDisk|media|storage\n"), nil
		}
		if slices.Contains(args, "ls "+smbMarkerName) {
			if slices.Contains(args, "//storage.example.test/vms") {
				return []byte("  " + smbMarkerName + "                 A       32  Wed Jan 1 00:00:00 2026\n"), nil
			}
			return nil, errors.New("no marker")
		}
		return nil, errors.New("unexpected smbclient")
	}
	r := request(protocol.StorageKindSMB)
	r.Credentials = &protocol.StorageCredentials{Username: "operator", Secret: "secret", Domain: "example-domain"}
	g := DiscoverStorage(context.Background(), t.TempDir(), r)
	if g.Status != "succeeded" || len(g.Candidates) != 2 || !g.Candidates[0].Existing || g.Candidates[1].Existing || g.Candidates[1].Path != "/media" {
		t.Fatalf("SMB existing discovery %+v", g)
	}
	if string(auth) != "username=operator\npassword=secret\ndomain=example-domain\n" {
		t.Fatalf("SMB auth file %q", auth)
	}
}

func TestDiscoverStorageCancellationIsReported(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	g := DiscoverStorage(ctx, t.TempDir(), request(protocol.StorageKindNFS))
	if g.Status != "cancelled" {
		t.Fatalf("%+v", g)
	}
}

func TestDiscoverNFSEncodesSelectedExportBeforeAddingQEMUQuery(t *testing.T) {
	oldRun := nativeRun
	t.Cleanup(func() { nativeRun = oldRun })
	nativeRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "id" {
			return []byte("64055\n"), nil
		}
		if name == "nfs-ls" {
			if len(args) != 1 || args[0] != "nfs://nfs.example.test/exports/vms%3Fuid=attacker%23fragment?uid=64055&gid=64055" {
				t.Fatalf("nfs-ls URL = %q", args)
			}
			return []byte("drwxrwxrwx discovered\n"), nil
		}
		return nil, errors.New("unexpected native command")
	}
	g := DiscoverStorage(context.Background(), t.TempDir(), protocol.StorageDiscoveryRequest{RequestID: "discover-1", ClusterID: "cluster-1", HostID: "host-1", Kind: protocol.StorageKindNFS, Server: "nfs.example.test", Path: "/exports/vms?uid=attacker#fragment"})
	if g.Status != "succeeded" {
		t.Fatalf("encoded NFS discovery = %+v", g)
	}
}
func TestDiscoverStorageRejectsUnsafeInput(t *testing.T) {
	g := DiscoverStorage(context.Background(), t.TempDir(), protocol.StorageDiscoveryRequest{RequestID: "discover-1", ClusterID: "cluster-1", HostID: "host-1", Kind: protocol.StorageKindNFS, Server: "bad;server"})
	if g.Status != "failed" {
		t.Fatalf("%+v", g)
	}
}

// An import scan lists mounted directories with whether each holds a recovery record, and the
// unmounted ext4, XFS and Btrfs filesystems on disks that hold nothing mounted, never on the
// system disk, a SAN disk or a cloned filesystem. It mounts nothing.
func TestDiscoverLocalImportListsUnmountedFilesystems(t *testing.T) {
	setForTest(t, &discoveryLocalSafe, func(string) error { return nil })
	t.Cleanup(FileRecoveryBackingForTests())
	root := t.TempDir()
	for _, dir := range []string{"recorded", "plain"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0755); err != nil {
			t.Fatal(err)
		}
	}
	recorded := FileRecoveryLocation{Root: filepath.Join(root, "recorded"), Kind: protocol.StorageKindLocal, FilesystemUUID: hostImportUUID}
	if err := WriteFileRecovery(context.Background(), recorded, fileRecoveryTestRecord(SharedLVMManifestRepository{ID: "repo-local", Name: "Old", Generation: 1, Kind: protocol.StorageKindLocal, FilesystemUUID: hostImportUUID})); err != nil {
		t.Fatal(err)
	}
	const (
		data   = "11111111-2222-4333-8444-555555555555"
		raid   = "22222222-3333-4444-8555-666666666666"
		clone  = "33333333-4444-4555-8666-777777777777"
		btrfs  = "44444444-5555-4666-8777-888888888888"
		system = "55555555-6666-4777-8888-999999999999"
	)
	lsblk := `{"blockdevices":[
	 {"path":"/dev/sda","fstype":null,"mountpoints":[null],"children":[
	  {"path":"/dev/sda1","fstype":"vfat","uuid":"ABCD-1234","mountpoints":["/boot/efi"]},
	  {"path":"/dev/sda2","fstype":"ext4","uuid":"` + system + `","mountpoints":[null]}]},
	 {"path":"/dev/sdb","fstype":null,"mountpoints":[null],"children":[
	  {"path":"/dev/sdb1","fstype":"ext4","uuid":"` + data + `","label":"vmdata","size":1000,"mountpoints":[null]},
	  {"path":"/dev/sdb2","fstype":"linux_raid_member","mountpoints":[null],"children":[
	   {"path":"/dev/md0","fstype":"xfs","uuid":"` + raid + `","size":2000,"mountpoints":[null]}]},
	  {"path":"/dev/sdb3","fstype":"ext4","uuid":"` + clone + `","mountpoints":[null]},
	  {"path":"/dev/sdb4","fstype":"btrfs","uuid":"` + btrfs + `","mountpoints":[null]}]},
	 {"path":"/dev/sdc","fstype":null,"mountpoints":[null],"children":[
	  {"path":"/dev/sdc1","fstype":"linux_raid_member","mountpoints":[null],"children":[
	   {"path":"/dev/md0","fstype":"xfs","uuid":"` + raid + `","size":2000,"mountpoints":[null]}]},
	  {"path":"/dev/sdc2","fstype":"ext4","uuid":"` + clone + `","mountpoints":[null]},
	  {"path":"/dev/sdc3","fstype":"btrfs","uuid":"` + btrfs + `","mountpoints":[null]}]},
	 {"path":"/dev/sdd","fstype":"ext4","uuid":"66666666-7777-4888-8999-aaaaaaaaaaaa","tran":"iscsi","mountpoints":[null]}]}`
	setForTest(t, &nativeRun, func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name != "lsblk" {
			t.Fatalf("an import scan ran %s %q", name, args)
		}
		return []byte(lsblk), nil
	})
	r := request(protocol.StorageKindLocal)
	r.Server, r.Path, r.Import = "", root, true
	got := DiscoverStorage(context.Background(), t.TempDir(), r)
	if got.Status != "succeeded" || protocol.ValidateStorageDiscoveryResult(got) != nil {
		t.Fatalf("scan = %+v", got)
	}
	marked := map[string]bool{}
	var filesystems []protocol.LocalFilesystem
	for _, c := range got.Candidates {
		if c.Filesystem != nil {
			filesystems = append(filesystems, *c.Filesystem)
		} else {
			marked[filepath.Base(c.Path)] = c.RecoveryRecord
		}
	}
	if !marked["recorded"] || marked["plain"] || len(marked) != 3 {
		t.Fatalf("mounted candidates = %v", marked)
	}
	want := []protocol.LocalFilesystem{{UUID: data, Type: "ext4", Label: "vmdata", SizeBytes: 1000}, {UUID: raid, Type: "xfs", SizeBytes: 2000}, {UUID: btrfs, Type: "btrfs"}}
	if !slices.Equal(filesystems, want) {
		t.Fatalf("unmounted filesystems = %+v, want %+v", filesystems, want)
	}
}

// An import scan lists the pools zpool import finds, with whether another system imported each
// last and that system's name, and the repository ID a Nex pool's name carries.
func TestDiscoverZFSImportListsImportablePools(t *testing.T) {
	setForTest(t, &discoveryMounts, func() (*os.File, error) { return os.Open(os.DevNull) })
	listing := `   pool: nex-repo-old
     id: 15452438339848474389
  state: ONLINE
 status: The pool was last accessed by another
	system.
 action: The pool can be imported using its name or numeric identifier and
	the '-f' flag.
   see: https://openzfs.github.io/openzfs-docs/msg/ZFS-8000-EY
 config:

	nex-repo-old  ONLINE
	  mirror-0    ONLINE
	    sdb       ONLINE
	    sdc       ONLINE

   pool: backup
     id: 1234
  state: DEGRADED
 status: One or more devices are missing from the system.
 config:

	backup  DEGRADED
	  sdd   ONLINE
`
	setForTest(t, &nativeRun, func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch name + " " + args[0] {
		case "zpool import":
			if len(args) != 1 {
				t.Fatalf("a scan imported a pool: %q", args)
			}
			return []byte(listing), nil
		case "zdb -e":
			return []byte("MOS Configuration:\n        version: 5000\n        name: 'nex-repo-old'\n        hostid: 439041101\n        hostname: 'old-node'\n        comment: '" + zfsMachineComment(439041101, testMachine) + "'\n"), nil
		}
		t.Fatalf("unexpected command %s %q", name, args)
		return nil, nil
	})
	setMachine(t, testMachine)
	r := request(protocol.StorageKindZFS)
	r.Server, r.Import = "", true
	got := DiscoverStorage(context.Background(), t.TempDir(), r)
	if got.Status != "succeeded" || protocol.ValidateStorageDiscoveryResult(got) != nil || len(got.Candidates) != 2 {
		t.Fatalf("scan = %+v", got)
	}
	want := []protocol.ZFSImportablePool{
		{Name: "nex-repo-old", GUID: "15452438339848474389", State: "ONLINE", LastHostname: "old-node", SameMachine: true, Foreign: true, NexRepositoryID: "repo-old"},
		{Name: "backup", GUID: "1234", State: "DEGRADED"},
	}
	for i, c := range got.Candidates {
		if c.ZFSPool == nil || *c.ZFSPool != want[i] || c.Source.ZFS == nil || c.Source.ZFS.Pool != want[i].Name {
			t.Fatalf("pool %d = %+v, want %+v", i, c, want[i])
		}
	}
	// No pool to import is an empty answer, not a failure.
	setForTest(t, &nativeRun, func(context.Context, string, ...string) ([]byte, error) {
		return nil, errors.New("zpool failed: exit status 1: no pools available to import")
	})
	if got := DiscoverStorage(context.Background(), t.TempDir(), r); got.Status != "succeeded" || len(got.Candidates) != 0 {
		t.Fatalf("scan without pools = %+v", got)
	}
}

// The scan's limit bounds what it lists, not what can be imported.
func TestLocalFilesystemPastTheDiscoveryLimitIsImportable(t *testing.T) {
	setForTest(t, &storageUnitRoot, t.TempDir())
	var disks []string
	uuid := func(i int) string { return fmt.Sprintf("%08d-2222-4333-8444-555555555555", i) }
	for i := range discoveryLimit + 1 {
		disks = append(disks, testDisk(fmt.Sprintf("/dev/sd%d", i), "", "ext4", uuid(i)))
	}
	setForTest(t, &nativeRun, func(context.Context, string, ...string) ([]byte, error) {
		return []byte(`{"blockdevices":[` + strings.Join(disks, ",") + `]}`), nil
	})
	if found, err := discoverLocalFilesystems(context.Background()); err != nil || len(found) != discoveryLimit {
		t.Fatalf("discovery listed %d, %v", len(found), err)
	}
	if err := localFilesystemImportable(context.Background(), nil, uuid(discoveryLimit), filepath.Join(storageMountRoot, "repo-1")); err != nil {
		t.Fatal(err)
	}
}

// Discovery offered folders and datasets the host already uses, and a dataset once per mount.
func TestDiscoverStorageListsOnlyNewSources(t *testing.T) {
	setForTest(t, &discoveryLocalSafe, func(string) error { return nil })
	root := t.TempDir()
	if err := os.Chmod(root, 0755); err != nil {
		t.Fatal(err)
	}
	dirs, extraMounts := []string{"data/nex", "data/other disk", "database", "old"}, ""
	for i := range discoveryLimit + 1 { // What is in use does not take the place of what is new.
		dirs = append(dirs, fmt.Sprintf("data/a%d", i))
		extraMounts += fmt.Sprintf("tank/used /mnt/used%d zfs rw 0 0\n", i)
	}
	for _, dir := range dirs {
		if err := os.MkdirAll(filepath.Join(root, dir), 0755); err != nil {
			t.Fatal(err)
		}
	}
	mounts := filepath.Join(t.TempDir(), "mounts")
	lines := "/dev/sda1 / ext4 rw 0 0\n/dev/sdb1 " + root + "/data ext4 rw 0 0\n/dev/sdc1 " + root + `/data/other\040disk ext4 rw 0 0
` + extraMounts + `tank/used /var/lib/nex/storage/used zfs rw 0 0
tank/used /tank/used zfs rw 0 0
tank/used/child /tank/used/child zfs rw 0 0
tank/new /var/lib/nex/storage/new zfs rw 0 0
tank/new /tank/new zfs rw 0 0
`
	if err := os.WriteFile(mounts, []byte(lines), 0600); err != nil {
		t.Fatal(err)
	}
	setForTest(t, &discoveryMounts, func() (*os.File, error) { return os.Open(mounts) })
	journal := filepath.Join(t.TempDir(), JournalDir)
	if err := os.Mkdir(journal, 0700); err != nil {
		t.Fatal(err)
	}
	for _, s := range []protocol.StorageRegistration{
		{ID: "data", Kind: protocol.StorageKindLocal, Path: filepath.Join(root, "data")},
		{ID: "used", Kind: protocol.StorageKindZFS, Source: protocol.StorageSource{ZFS: &protocol.ZFSStorageSource{Pool: "tank", Dataset: "tank/used", MountPath: "/tank/used"}}},
	} {
		s.ClusterID, s.HostID, s.Name = "cluster-1", "host-1", s.ID
		op := "register-" + s.ID
		raw, err := json.Marshal(managedJournal{Command: protocol.Command{OperationID: op, Kind: "storage-register", Storage: &s}, AppliedStorage: &s, Stage: "registered",
			Result: protocol.Result{OperationID: op, Status: "succeeded", ObservedAt: time.Now().UTC()}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(journal, op+".json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	paths := func(kind, path string) []string {
		t.Helper()
		got := DiscoverStorage(context.Background(), journal, protocol.StorageDiscoveryRequest{RequestID: "discover-1", ClusterID: "cluster-1", HostID: "host-1", Kind: kind, Path: path})
		if got.Status != "succeeded" {
			t.Fatalf("%s %s: %+v", kind, path, got)
		}
		var out []string
		for _, c := range got.Candidates {
			out = append(out, c.Path)
		}
		return out
	}
	if got, want := paths(protocol.StorageKindLocal, root), []string{root, root + "/database", root + "/old"}; !slices.Equal(got, want) {
		t.Errorf("folders %q, want %q", got, want)
	}
	// Another disk mounted inside the repository is storage of its own.
	if got, want := paths(protocol.StorageKindLocal, root+"/data"), []string{root + "/data/other disk"}; !slices.Equal(got, want) {
		t.Errorf("folders in the repository %q, want %q", got, want)
	}
	if got, want := paths(protocol.StorageKindZFS, ""), []string{"/tank/used/child", "/tank/new"}; !slices.Equal(got, want) {
		t.Errorf("datasets %q, want %q", got, want)
	}
	if err := os.WriteFile(filepath.Join(journal, "broken.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := DiscoverStorage(context.Background(), journal, protocol.StorageDiscoveryRequest{RequestID: "discover-1", ClusterID: "cluster-1", HostID: "host-1", Kind: protocol.StorageKindZFS}); got.Status != "failed" || len(got.Candidates) != 0 {
		t.Errorf("unreadable registrations: %+v", got)
	}
}
