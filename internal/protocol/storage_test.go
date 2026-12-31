// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func storageRegistration(kind string) StorageRegistration {
	s := StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "host-1", Name: "VMs", Kind: kind, Generation: 1}
	switch kind {
	case StorageKindLocal:
		s.Path = "/var/lib/nex/vms"
	case StorageKindNFS:
		s.Source.NFS = &NFSStorageSource{Server: "nfs.example.test", Export: "/exports/vms"}
	case StorageKindZFS:
		s.Source.ZFS = &ZFSStorageSource{Pool: "tank", Dataset: "tank/vms", MountPath: "/tank/vms"}
	case StorageKindSMB:
		s.Source.SMB = &SMBStorageSource{Server: "files.example.test", Share: "vms"}
	case StorageKindISCSI:
		s.Source.ISCSI = &ISCSIStorageSource{Portal: "iscsi.example.test:3260", TargetIQN: "iqn.2026-09.test:nex.vms", LUN: 0, WWID: "3600508b400105e210000900000490000", Mode: ISCSIModeSharedLVM, VolumeGroup: "nex_0123456789abcdef0123456789abcdef"}
	}
	return s
}

func TestValidateStorageRegistration(t *testing.T) {
	for _, kind := range []string{StorageKindLocal, StorageKindNFS, StorageKindZFS, StorageKindSMB, StorageKindISCSI} {
		t.Run(kind, func(t *testing.T) {
			if err := ValidateStorageRegistration(storageRegistration(kind), false); err != nil {
				t.Fatalf("valid %s repository rejected: %v", kind, err)
			}
		})
	}
	pathOnly := StorageRegistration{ID: "old-local", Path: "/var/lib/libvirt/images", OperationID: "old-operation"}
	if pathOnly.StorageKind() != StorageKindLocal || ValidateStorageRegistration(pathOnly, false) != nil {
		t.Fatal("path-only local registration was not accepted")
	}
	localWithSpace := pathOnly
	localWithSpace.Path = "/var/lib/libvirt/vm images"
	if err := ValidateStorageRegistration(localWithSpace, false); err != nil {
		t.Fatalf("ZFS mount validation changed local path behavior: %v", err)
	}
	stored := storageRegistration(StorageKindNFS)
	stored.Path = "/var/lib/nex/storage/repo-1"
	if ValidateStorageRegistration(stored, false) == nil || ValidateStoredStorageRegistration(stored, false) != nil {
		t.Fatal("resolved Core mount path did not stay separate from registration input")
	}
	storedISCSI := storageRegistration(StorageKindISCSI)
	storedISCSI.Path = "/dev/" + storedISCSI.Source.ISCSI.VolumeGroup
	if ValidateStorageRegistration(storedISCSI, false) == nil || ValidateStoredStorageRegistration(storedISCSI, false) != nil {
		t.Fatal("iSCSI mount path was accepted from client or rejected from Core state")
	}
	cases := []struct {
		name string
		edit func(*StorageRegistration)
	}{
		{"unknown kind", func(s *StorageRegistration) { s.Kind = "ceph" }},
		{"local root", func(s *StorageRegistration) { s.Path = "/" }},
		{"two sources", func(s *StorageRegistration) {
			s.Source.NFS = &NFSStorageSource{Server: "nfs.example.test", Export: "/vms"}
		}},
		{"nfs traversal", func(s *StorageRegistration) {
			s.Kind, s.Path, s.Source = StorageKindNFS, "", StorageSource{NFS: &NFSStorageSource{Server: "nfs.example.test", Export: "/vms/../bad"}}
		}},
		{"smb shell fragment", func(s *StorageRegistration) {
			s.Kind, s.Path, s.Source = StorageKindSMB, "", StorageSource{SMB: &SMBStorageSource{Server: "files.example.test;bad", Share: "vms"}}
		}},
		{"iscsi missing volume group", func(s *StorageRegistration) {
			s.Kind, s.Path, s.Source = StorageKindISCSI, "", StorageSource{ISCSI: &ISCSIStorageSource{Portal: "iscsi.example.test:3260", TargetIQN: "iqn.2026-09.test:vms", Mode: ISCSIModeSharedLVM}}
		}},
		{"zfs unit percent", func(s *StorageRegistration) {
			s.Kind, s.Path, s.Source = StorageKindZFS, "", StorageSource{ZFS: &ZFSStorageSource{Pool: "tank", Dataset: "tank/vms", MountPath: "/tank/%vms"}}
		}},
		{"zfs unit backslash", func(s *StorageRegistration) {
			s.Kind, s.Path, s.Source = StorageKindZFS, "", StorageSource{ZFS: &ZFSStorageSource{Pool: "tank", Dataset: "tank/vms", MountPath: "/tank/\\vms"}}
		}},
		{"zfs unit whitespace", func(s *StorageRegistration) {
			s.Kind, s.Path, s.Source = StorageKindZFS, "", StorageSource{ZFS: &ZFSStorageSource{Pool: "tank", Dataset: "tank/vms", MountPath: "/tank/vm store"}}
		}},
		{"zfs unit control", func(s *StorageRegistration) {
			s.Kind, s.Path, s.Source = StorageKindZFS, "", StorageSource{ZFS: &ZFSStorageSource{Pool: "tank", Dataset: "tank/vms", MountPath: "/tank/vm\tstore"}}
		}},
		{"zfs unit escape", func(s *StorageRegistration) {
			s.Kind, s.Path, s.Source = StorageKindZFS, "", StorageSource{ZFS: &ZFSStorageSource{Pool: "tank", Dataset: "tank/vms", MountPath: "/tank/vm\x1bstore"}}
		}},
		{"zfs unit vertical tab", func(s *StorageRegistration) {
			s.Kind, s.Path, s.Source = StorageKindZFS, "", StorageSource{ZFS: &ZFSStorageSource{Pool: "tank", Dataset: "tank/vms", MountPath: "/tank/vm\vstore"}}
		}},
		{"zfs unit delete", func(s *StorageRegistration) {
			s.Kind, s.Path, s.Source = StorageKindZFS, "", StorageSource{ZFS: &ZFSStorageSource{Pool: "tank", Dataset: "tank/vms", MountPath: "/tank/vm\x7fstore"}}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := storageRegistration(StorageKindLocal)
			c.edit(&s)
			if err := ValidateStorageRegistration(s, false); err == nil {
				t.Fatal("invalid storage registration accepted")
			}
		})
	}
}

func TestStorageSubdirectoryValidationAllowsNamesAndRejectsTraversalControls(t *testing.T) {
	for _, directory := range []string{"discovered", "team/vms", "Team VMs/2026", "r-n-x-0"} {
		if !storageSubdirectory(directory) {
			t.Fatalf("safe directory %q rejected", directory)
		}
	}
	for _, directory := range []string{".", "..", "../x", "x/../y", "/x", "x\\y", "x\x00y", "x\ny", "x\ry", "x\ty"} {
		if storageSubdirectory(directory) {
			t.Fatalf("unsafe directory %q accepted", directory)
		}
	}
}

func TestStorageRegistrationAllowsSMBNamesWithSpacesAndHiddenSuffix(t *testing.T) {
	s := storageRegistration(StorageKindSMB)
	s.Source.SMB.Share = "VM Files$"
	s.Source.SMB.Directory = "Team VMs/2026"
	if err := ValidateStorageRegistration(s, false); err != nil {
		t.Fatalf("safe SMB name rejected: %v", err)
	}
	for _, share := range []string{"../vms", "vms/share", "vms\\share", "vms%share", "vms\nshare", " VM Files$", "VM Files$ ", `VM "Files$"`} {
		s.Source.SMB.Share = share
		if err := ValidateStorageRegistration(s, false); err == nil {
			t.Fatalf("unsafe SMB share accepted: %q", share)
		}
	}
}

func TestValidSMBShareCountsUnicodeCharacters(t *testing.T) {
	for _, name := range []string{strings.Repeat("界", 254), "١ Team share$"} {
		if !ValidSMBShare(name) {
			t.Fatalf("valid SMB share rejected: %q", name)
		}
	}
	for _, name := range []string{strings.Repeat("界", 255), "a\xff", "$admin", ""} {
		if ValidSMBShare(name) {
			t.Fatalf("invalid SMB share accepted: %q", name)
		}
	}
}

func TestValidateStorageDiscoveryAllowsSelectedNamesWithSpaces(t *testing.T) {
	for _, v := range []StorageDiscoveryRequest{
		{RequestID: "discover-1", ClusterID: "cluster-1", HostID: "host-1", Kind: StorageKindNFS, Server: "nfs.example.test", Path: "/Team Shares/VM Disks"},
		{RequestID: "discover-1", ClusterID: "cluster-1", HostID: "host-1", Kind: StorageKindSMB, Server: "files.example.test", Path: "/Team Shares$/VM Disks"},
	} {
		if err := ValidateStorageDiscovery(v); err != nil {
			t.Fatalf("safe selected path rejected: %v", err)
		}
	}
}

func TestValidateStorageLifecycle(t *testing.T) {
	base := StorageLifecycleRequest{RepositoryID: "repo-1", ClusterID: "cluster-1", HostID: "host-1"}
	for _, c := range []struct {
		name string
		v    StorageLifecycleRequest
		ok   bool
	}{
		{"update", StorageLifecycleRequest{Action: "update", RepositoryID: base.RepositoryID, ClusterID: base.ClusterID, HostID: base.HostID, ExpectedGeneration: 1, Registration: ptr(storageRegistration(StorageKindNFS))}, true},
		{"recheck", StorageLifecycleRequest{Action: "recheck", RepositoryID: base.RepositoryID, ClusterID: base.ClusterID, HostID: base.HostID}, true},
		{"detach", StorageLifecycleRequest{Action: "detach", RepositoryID: base.RepositoryID, ClusterID: base.ClusterID, HostID: base.HostID, ExpectedGeneration: 1}, true},
		{"recheck changes config", StorageLifecycleRequest{Action: "recheck", RepositoryID: base.RepositoryID, ClusterID: base.ClusterID, HostID: base.HostID, Registration: ptr(storageRegistration(StorageKindNFS))}, false},
		{"detach no generation", StorageLifecycleRequest{Action: "detach", RepositoryID: base.RepositoryID, ClusterID: base.ClusterID, HostID: base.HostID}, false},
		{"register uses the Command.Storage shape", StorageLifecycleRequest{Action: "register", RepositoryID: base.RepositoryID, ClusterID: base.ClusterID, HostID: base.HostID}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := ValidateStorageLifecycle(c.v)
			if (err == nil) != c.ok {
				t.Fatalf("valid=%t, err=%v", c.ok, err)
			}
		})
	}
}

func ptr[T any](v T) *T { return &v }

func TestValidateStorageCredentialRetire(t *testing.T) {
	if err := ValidateStorageCredentialRetire(StorageCredentialRetireRequest{Receipt: "receipt-1", ClusterID: "cluster-1", HostID: "host-1"}); err != nil {
		t.Fatalf("valid credential retirement rejected: %v", err)
	}
	if err := ValidateStorageCredentialRetire(StorageCredentialRetireRequest{Receipt: "receipt/1", ClusterID: "cluster-1", HostID: "host-1"}); err == nil {
		t.Fatal("unsafe credential receipt accepted")
	}
	command, err := json.Marshal(Command{Kind: "storage-credential-retire", CredentialRetire: &StorageCredentialRetireRequest{Receipt: "receipt-1", ClusterID: "cluster-1", HostID: "host-1"}})
	if err != nil || strings.Contains(string(command), "secret") {
		t.Fatalf("credential retirement command carries secret material: %s", command)
	}
}

func TestStorageDiscoveryIsScopedAndNeverCarriesSecretsInResults(t *testing.T) {
	v := StorageDiscoveryRequest{RequestID: "discover-1", ClusterID: "cluster-1", HostID: "host-1", Kind: StorageKindSMB, Server: "files.example.test", Credentials: &StorageCredentials{Username: "operator", Secret: "secret", Domain: "example-domain"}}
	if err := ValidateStorageDiscovery(v); err != nil {
		t.Fatal(err)
	}
	v.Credentials.Domain = "bad;domain"
	if err := ValidateStorageDiscovery(v); err == nil {
		t.Fatal("unsafe discovery domain accepted")
	}
	v.Credentials.Domain = "example-domain"
	v.Server = "bad;server"
	if err := ValidateStorageDiscovery(v); err == nil {
		t.Fatal("unsafe discovery server accepted")
	}
	b, err := json.Marshal(StorageDiscoveryResult{RequestID: "discover-1", Status: "succeeded", Candidates: []StorageDiscoveryCandidate{{Kind: StorageKindSMB, Source: StorageSource{SMB: &SMBStorageSource{Server: "files.example.test", Share: "vms"}}}}})
	if err != nil || strings.Contains(string(b), "secret") {
		t.Fatalf("discovery result leaks a credential: %s", b)
	}
}

// An import scan applies to Local and ZFS storage, and what it reports is bounded and printable.
func TestStorageImportScanAndItsResults(t *testing.T) {
	for kind, valid := range map[string]bool{StorageKindLocal: true, StorageKindZFS: true, StorageKindNFS: false, StorageKindISCSI: false} {
		v := StorageDiscoveryRequest{RequestID: "discover-1", ClusterID: "cluster-1", HostID: "host-1", Kind: kind, Server: "storage.example.test", Import: true}
		if err := ValidateStorageDiscovery(v); (err == nil) != valid {
			t.Errorf("%s import scan = %v, want valid %v", kind, err, valid)
		}
	}
	pool := ZFSImportablePool{Name: "nex-repo-1", GUID: "15452438339848474389", State: "ONLINE", LastHostname: "old-node", Foreign: true, NexRepositoryID: "repo-1"}
	filesystem := LocalFilesystem{UUID: "3f1c2b4a-8d7e-4f6a-9b5c-1e2d3c4b5a69", Type: "ext4", Label: "vmdata", SizeBytes: 1 << 40}
	result := func(edit func(*ZFSImportablePool, *LocalFilesystem)) StorageDiscoveryResult {
		p, f := pool, filesystem
		edit(&p, &f)
		return StorageDiscoveryResult{RequestID: "discover-1", Status: "succeeded", Candidates: []StorageDiscoveryCandidate{{Kind: StorageKindZFS, ZFSPool: &p}, {Kind: StorageKindLocal, Filesystem: &f}}}
	}
	if err := ValidateStorageDiscoveryResult(result(func(*ZFSImportablePool, *LocalFilesystem) {})); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*ZFSImportablePool, *LocalFilesystem){
		"pool name":        func(p *ZFSImportablePool, _ *LocalFilesystem) { p.Name = "tank;rm" },
		"host name":        func(p *ZFSImportablePool, _ *LocalFilesystem) { p.LastHostname = "old\nnode" },
		"repository ID":    func(p *ZFSImportablePool, _ *LocalFilesystem) { p.NexRepositoryID = "../x" },
		"filesystem UUID":  func(_ *ZFSImportablePool, f *LocalFilesystem) { f.UUID = "disk-1" },
		"filesystem type":  func(_ *ZFSImportablePool, f *LocalFilesystem) { f.Type = "vfat" },
		"filesystem label": func(_ *ZFSImportablePool, f *LocalFilesystem) { f.Label = "\x1b[2J" },
	} {
		if ValidateStorageDiscoveryResult(result(edit)) == nil {
			t.Errorf("a result with a bad %s was accepted", name)
		}
	}
	many := StorageDiscoveryResult{RequestID: "discover-1", Status: "succeeded", Candidates: make([]StorageDiscoveryCandidate, MaxStorageDiscoveryCandidates+1)}
	if ValidateStorageDiscoveryResult(many) == nil {
		t.Error("an unbounded result was accepted")
	}
}

func TestSMBMarkerIdentityIsCoreObserved(t *testing.T) {
	stored := storageRegistration(StorageKindSMB)
	stored.Identity.SMB = &SMBStorageIdentity{Server: "files.example.test", Share: "vms"}
	if err := ValidateStoredStorageRegistration(stored, false); err != nil {
		t.Fatalf("SMB identity without marker rejected: %v", err)
	}
	stored.Identity.SMB.MarkerID = "0123456789abcdef0123456789abcdef"
	if err := ValidateStoredStorageRegistration(stored, false); err != nil {
		t.Fatalf("valid Core SMB marker rejected: %v", err)
	}
	stored.Identity.SMB.MarkerID = "0123456789ABCDEF0123456789abcdef"
	if err := ValidateStoredStorageRegistration(stored, false); err == nil {
		t.Fatal("invalid SMB marker accepted")
	}
	stored.Identity.SMB.MarkerID = "0123456789abcdef0123456789abcdef"
	if err := ValidateStorageRegistration(stored, false); err == nil {
		t.Fatal("client registration supplied Core-observed SMB identity")
	}
}

func TestValidZFSLayoutAcceptsThreeWayMirrorAndRAIDZ3(t *testing.T) {
	for _, tc := range []struct {
		layout  string
		devices int
		want    bool
	}{
		{"mirror", 1, false}, {"mirror", 2, true}, {"mirror", 3, true}, {"mirror", 4, false},
		{"raidz3", 4, false}, {"raidz3", 5, true}, {"raidz3", 9, true},
		{"raidz1", 2, false}, {"raidz2", 4, true}, {"single", 1, true}, {"striped_mirrors", 5, false},
	} {
		if got := ValidZFSLayout(tc.layout, tc.devices); got != tc.want {
			t.Fatalf("ValidZFSLayout(%q, %d) = %v", tc.layout, tc.devices, got)
		}
	}
}

func testZFSProvisionDevice(name string) ZFSProvisionDevice {
	return ZFSProvisionDevice{ByID: "/dev/disk/by-id/" + name, Serial: name, SizeBytes: 1 << 30, Fingerprint: strings.Repeat("a", 64)}
}

// A hot spare is erased and passed to zpool like any other selected disk, but it satisfies
// no part of the layout: two data disks and a spare are a mirror, not a three-way mirror.
func TestValidateZFSProvisionCountsSparesApartFromTheLayout(t *testing.T) {
	request := ZFSProvisionRequest{Name: "storage", ClusterID: "cluster-1", Scope: "host", Hosts: []ZFSProvisionHost{{
		HostID:  "host-1",
		Layout:  "mirror",
		Devices: []ZFSProvisionDevice{testZFSProvisionDevice("disk-1"), testZFSProvisionDevice("disk-2")},
		Spares:  []ZFSProvisionDevice{testZFSProvisionDevice("disk-3")},
	}}}
	if err := ValidateZFSProvision(request); err != nil {
		t.Fatalf("a mirror with a spare was refused: %v", err)
	}
	// Spares must not pad a short data set into a valid layout: those cases pass if spares
	// were counted toward the layout check.
	for name, bad := range map[string]ZFSProvisionRequest{
		"mirror with one data disk and a spare": {
			Name: "storage", ClusterID: "cluster-1", Scope: "host", Hosts: []ZFSProvisionHost{{
				HostID: "host-1", Layout: "mirror",
				Devices: []ZFSProvisionDevice{testZFSProvisionDevice("disk-1")},
				Spares:  []ZFSProvisionDevice{testZFSProvisionDevice("disk-2")},
			}},
		},
		"raidz1 with two data disks and a spare": {
			Name: "storage", ClusterID: "cluster-1", Scope: "host", Hosts: []ZFSProvisionHost{{
				HostID: "host-1", Layout: "raidz1",
				Devices: []ZFSProvisionDevice{testZFSProvisionDevice("disk-1"), testZFSProvisionDevice("disk-2")},
				Spares:  []ZFSProvisionDevice{testZFSProvisionDevice("disk-3")},
			}},
		},
	} {
		if ValidateZFSProvision(bad) == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
	reused := request
	reused.Hosts[0].Spares = []ZFSProvisionDevice{testZFSProvisionDevice("disk-2")}
	if ValidateZFSProvision(reused) == nil {
		t.Fatal("the same disk was accepted as both a mirror member and a spare")
	}
	unconfirmed := request
	spare := testZFSProvisionDevice("disk-4")
	spare.EraseConfirmation = "/dev/disk/by-id/disk-1"
	unconfirmed.Hosts[0].Spares = []ZFSProvisionDevice{spare}
	if ValidateZFSProvision(unconfirmed) == nil {
		t.Fatal("a spare was accepted with an erase confirmation naming another disk")
	}
}

func TestZFSReplaceRequestValidation(t *testing.T) {
	valid := ZFSReplaceRequest{OperationID: "op-1", RepositoryID: "zfs-1", ClusterID: "cluster-1", HostID: "host-1", OldDevice: "/dev/disk/by-id/disk-1-part1", Device: testZFSProvisionDevice("disk-9")}
	if err := valid.Valid(); err != nil {
		t.Fatalf("a well-formed replacement was refused: %v", err)
	}
	for name, mutate := range map[string]func(*ZFSReplaceRequest){
		"no operation":        func(r *ZFSReplaceRequest) { r.OperationID = "" },
		"path operation":      func(r *ZFSReplaceRequest) { r.OperationID = "../../../../etc/cron.d/nex" },
		"slash operation":     func(r *ZFSReplaceRequest) { r.OperationID = "op/../evil" },
		"no repository":       func(r *ZFSReplaceRequest) { r.RepositoryID = "" },
		"no host":             func(r *ZFSReplaceRequest) { r.HostID = "" },
		"unstable old device": func(r *ZFSReplaceRequest) { r.OldDevice = "/dev/sdb" },
		// A pool leaf is a partition of the disk it sits on, so naming that disk as the
		// replacement is the failed disk itself.
		"same disk": func(r *ZFSReplaceRequest) { r.Device = testZFSProvisionDevice("disk-1") },
		"same whole disk": func(r *ZFSReplaceRequest) {
			r.OldDevice, r.Device = "/dev/disk/by-id/disk-9", testZFSProvisionDevice("disk-9")
		},
		"no fingerprint":     func(r *ZFSReplaceRequest) { r.Device.Fingerprint = "" },
		"wrong confirmation": func(r *ZFSReplaceRequest) { r.Device.EraseConfirmation = "/dev/disk/by-id/other" },
	} {
		request := valid
		mutate(&request)
		if request.Valid() == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
}

func TestStorageFilesRequestValidation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		request StorageFilesRequest
		valid   bool
	}{
		{"root listing", StorageFilesRequest{StorageID: "repo", Action: "list"}, true},
		{"relative activity", StorageFilesRequest{StorageID: "repo", Action: "inspect", Path: "dir/file"}, true},
		{"confirmed deletion", StorageFilesRequest{StorageID: "repo", Action: "delete", Path: "dir/file", Confirm: "dir/file", Identity: "token"}, true},
		{"absolute path", StorageFilesRequest{StorageID: "repo", Action: "list", Path: "/etc"}, false},
		{"escape", StorageFilesRequest{StorageID: "repo", Action: "list", Path: "../etc"}, false},
		{"unclean path", StorageFilesRequest{StorageID: "repo", Action: "list", Path: "dir/../file"}, false},
		{"backslash", StorageFilesRequest{StorageID: "repo", Action: "list", Path: `dir\file`}, false},
		{"root deletion", StorageFilesRequest{StorageID: "repo", Action: "delete", Identity: "token"}, false},
		{"missing identity", StorageFilesRequest{StorageID: "repo", Action: "delete", Path: "file", Confirm: "file"}, false},
		{"wrong confirmation", StorageFilesRequest{StorageID: "repo", Action: "delete", Path: "dir/file", Confirm: "file", Identity: "token"}, false},
		{"new folder", StorageFilesRequest{StorageID: "repo", Action: "mkdir", Path: "dir/films"}, true},
		{"new folder at root", StorageFilesRequest{StorageID: "repo", Action: "mkdir"}, false},
		{"new folder with confirmation", StorageFilesRequest{StorageID: "repo", Action: "mkdir", Path: "films", Confirm: "films"}, false},
		{"new folder with identity", StorageFilesRequest{StorageID: "repo", Action: "mkdir", Path: "films", Identity: "token"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.request.Valid() == nil; got != tc.valid {
				t.Fatalf("valid = %v, want %v", got, tc.valid)
			}
		})
	}
}

func TestStorageFilesVolumeActions(t *testing.T) {
	vm := "nex-0a1b2c3d-disk0"
	cases := []struct {
		name    string
		request StorageFilesRequest
		valid   bool
	}{
		{"list volumes", StorageFilesRequest{Action: "volumes"}, true},
		{"delete named volume", StorageFilesRequest{Action: "delete-volume", Path: "old_data", Confirm: "old_data"}, true},
		{"delete Nex volume", StorageFilesRequest{Action: "delete-volume", Path: vm, Confirm: vm}, true},
		{"list with path", StorageFilesRequest{Action: "volumes", Path: "x"}, false},
		{"list with confirmation", StorageFilesRequest{Action: "volumes", Confirm: "x"}, false},
		{"wrong confirmation", StorageFilesRequest{Action: "delete-volume", Path: "a", Confirm: "b"}, false},
		{"identity", StorageFilesRequest{Action: "delete-volume", Path: "a", Confirm: "a", Identity: "i"}, false},
	}
	for _, name := range []string{"", ".", "..", "-lv", "a/b", "a b", "[lvmlock]", strings.Repeat("a", 129)} {
		cases = append(cases, struct {
			name    string
			request StorageFilesRequest
			valid   bool
		}{"bad name " + name, StorageFilesRequest{Action: "delete-volume", Path: name, Confirm: name}, false})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.request.StorageID = "s1"
			if got := tc.request.Valid() == nil; got != tc.valid {
				t.Fatalf("valid = %v, want %v", got, tc.valid)
			}
		})
	}
	if !StorageVolumeAction("volumes") || !StorageVolumeAction("delete-volume") || StorageVolumeAction("delete") {
		t.Fatal("StorageVolumeAction misclassifies actions")
	}
}

func TestStorageImportVMsRequestPlacement(t *testing.T) {
	const vm = "11111111-1111-4111-8111-111111111111"
	tooMany := map[string]string{}
	for i := 0; i <= StorageImportMaxVMs; i++ {
		tooMany[fmt.Sprintf("%08x-1111-4111-8111-111111111111", i)] = "host-1"
	}
	for _, tc := range []struct {
		name    string
		request StorageImportVMsRequest
		valid   bool
	}{
		{name: "network map only", request: StorageImportVMsRequest{NetworkMap: map[string]string{"old-net": "new-net"}}, valid: true},
		{name: "spread", request: StorageImportVMsRequest{Placement: StorageImportSpread}, valid: true},
		{name: "same host name with override", request: StorageImportVMsRequest{Placement: StorageImportSameHostname, HostMap: map[string]string{vm: "host-1"}}, valid: true},
		{name: "manual", request: StorageImportVMsRequest{Placement: StorageImportManual, HostMap: map[string]string{vm: "host-1"}}, valid: true},
		{name: "unrecorded volumes accepted", request: StorageImportVMsRequest{AllowUnrecordedVolumes: []string{vm}}, valid: true},
		{name: "snapshot settlement", request: StorageImportVMsRequest{SnapshotSettlements: map[string]string{vm: SnapshotSettlePivoted}}, valid: true},
		{name: "unknown snapshot settlement", request: StorageImportVMsRequest{SnapshotSettlements: map[string]string{vm: "abandon"}}},
		{name: "snapshot settlement key is not a VM ID", request: StorageImportVMsRequest{SnapshotSettlements: map[string]string{"db": SnapshotSettleNotPivoted}}},
		{name: "manual without hosts", request: StorageImportVMsRequest{Placement: StorageImportManual}},
		{name: "unknown placement", request: StorageImportVMsRequest{Placement: "pack"}},
		{name: "host map key is not a VM ID", request: StorageImportVMsRequest{HostMap: map[string]string{"web": "host-1"}}},
		{name: "host map value is not a host ID", request: StorageImportVMsRequest{HostMap: map[string]string{vm: "host 1"}}},
		{name: "unrecorded entry is not a VM ID", request: StorageImportVMsRequest{AllowUnrecordedVolumes: []string{"../vm"}}},
		{name: "too many VMs", request: StorageImportVMsRequest{Placement: StorageImportManual, HostMap: tooMany}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.request.StorageID = "repo-1"
			if err := tc.request.Valid(); (err == nil) != tc.valid {
				t.Fatalf("Valid() = %v, want valid %v", err, tc.valid)
			}
		})
	}
}

// An NFS or SMB repository is imported with the typed server:export or //server/share, no LUN size
// and no client-chosen ID; an iSCSI confirmation does not import a share.
func TestStorageImportRequestFileRepositories(t *testing.T) {
	nfs := StorageRegistration{ClusterID: "cluster-1", HostID: "host-1", Name: "NAS", Kind: StorageKindNFS,
		Source: StorageSource{NFS: &NFSStorageSource{Server: "nas.example.test", Export: "/exports/vms"}}}
	smb := StorageRegistration{ClusterID: "cluster-1", HostID: "host-1", Name: "Files", Kind: StorageKindSMB,
		Source: StorageSource{SMB: &SMBStorageSource{Server: "files.example.test", Share: "vms"}}}
	withID := nfs
	withID.ID = "client-repo"
	const uuid = "3f1c2b4a-8d7e-4f6a-9b5c-1e2d3c4b5a69"
	pool := StorageRegistration{ClusterID: "cluster-1", HostID: "host-1", Name: "Tank", Kind: StorageKindZFS, Source: StorageSource{ZFS: &ZFSStorageSource{Pool: "tank"}}}
	dataset, mountPath := pool, pool
	dataset.Source.ZFS = &ZFSStorageSource{Pool: "tank", Dataset: "tank/vms"}
	mountPath.Source.ZFS = &ZFSStorageSource{Pool: "tank", MountPath: "/tank/vms"}
	unmounted := StorageRegistration{ClusterID: "cluster-1", HostID: "host-1", Name: "Data disk", Kind: StorageKindLocal}
	mounted := unmounted
	mounted.Path = "/srv/vms"
	for _, tc := range []struct {
		name    string
		s       StorageRegistration
		request StorageImportRequest
		valid   bool
	}{
		{name: "NFS", s: nfs, request: StorageImportRequest{Confirmation: "IMPORT nas.example.test:/exports/vms"}, valid: true},
		{name: "SMB", s: smb, request: StorageImportRequest{Confirmation: "IMPORT //files.example.test/vms"}, valid: true},
		{name: "NFS with the SMB form", s: nfs, request: StorageImportRequest{Confirmation: "IMPORT //nas.example.test/exports/vms"}},
		{name: "SMB with the NFS form", s: smb, request: StorageImportRequest{Confirmation: "IMPORT files.example.test:vms"}},
		{name: "another export", s: nfs, request: StorageImportRequest{Confirmation: "IMPORT nas.example.test:/exports/other"}},
		{name: "another share", s: smb, request: StorageImportRequest{Confirmation: "IMPORT //files.example.test/other"}},
		{name: "no typed text", s: nfs, request: StorageImportRequest{Confirmation: "IMPORT "}},
		{name: "initialize text", s: nfs, request: StorageImportRequest{Confirmation: "INITIALIZE nas.example.test:/exports/vms"}},
		{name: "a LUN size", s: nfs, request: StorageImportRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "IMPORT nas.example.test:/exports/vms"}},
		{name: "client repository ID", s: withID, request: StorageImportRequest{Confirmation: "IMPORT nas.example.test:/exports/vms"}},
		{name: "ZFS pool", s: pool, request: StorageImportRequest{Confirmation: "IMPORT tank"}, valid: true},
		{name: "ZFS pool from a powered-off host", s: pool, request: StorageImportRequest{Confirmation: "IMPORT tank", FormerHostPoweredOff: true}, valid: true},
		{name: "ZFS dataset", s: dataset, request: StorageImportRequest{Confirmation: "IMPORT tank"}, valid: true},
		{name: "ZFS dataset as the pool", s: dataset, request: StorageImportRequest{Confirmation: "IMPORT tank/vms"}},
		{name: "ZFS mount path", s: mountPath, request: StorageImportRequest{Confirmation: "IMPORT tank"}},
		{name: "ZFS filesystem UUID", s: pool, request: StorageImportRequest{Confirmation: "IMPORT tank", FilesystemUUID: uuid}},
		{name: "unmounted filesystem", s: unmounted, request: StorageImportRequest{Confirmation: "IMPORT " + uuid, FilesystemUUID: uuid}, valid: true},
		{name: "unmounted filesystem typed by path", s: unmounted, request: StorageImportRequest{Confirmation: "IMPORT /srv/vms", FilesystemUUID: uuid}},
		{name: "uppercase UUID", s: unmounted, request: StorageImportRequest{Confirmation: "IMPORT " + strings.ToUpper(uuid), FilesystemUUID: strings.ToUpper(uuid)}},
		{name: "not a UUID", s: unmounted, request: StorageImportRequest{Confirmation: "IMPORT disk-1", FilesystemUUID: "disk-1"}},
		{name: "UUID and path", s: mounted, request: StorageImportRequest{Confirmation: "IMPORT " + uuid, FilesystemUUID: uuid}},
		{name: "neither UUID nor path", s: unmounted, request: StorageImportRequest{Confirmation: "IMPORT "}},
		{name: "mounted directory", s: mounted, request: StorageImportRequest{Confirmation: "IMPORT /srv/vms"}, valid: true},
		{name: "another directory", s: mounted, request: StorageImportRequest{Confirmation: "IMPORT /srv/other"}},
		{name: "local powered-off confirmation", s: mounted, request: StorageImportRequest{Confirmation: "IMPORT /srv/vms", FormerHostPoweredOff: true}, valid: true},
		{name: "NFS powered-off confirmation", s: nfs, request: StorageImportRequest{Confirmation: "IMPORT nas.example.test:/exports/vms", FormerHostPoweredOff: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateStorageRegistrationRequest(tc.s, nil, &tc.request); (err == nil) != tc.valid {
				t.Fatalf("import request = %v, want valid %v", err, tc.valid)
			}
		})
	}
}

func TestRecordedFileSourcesAreCheckedLikeRegistrations(t *testing.T) {
	for name, tc := range map[string]struct {
		nfs   NFSStorageSource
		valid bool
	}{
		"export":         {NFSStorageSource{Server: "nas.example.test", Export: "/vms"}, true},
		"subdirectory":   {NFSStorageSource{Server: "nas.example.test", Export: "/vms", Directory: "nex/vms"}, true},
		"relative":       {NFSStorageSource{Server: "nas.example.test", Export: "vms"}, false},
		"escaping":       {NFSStorageSource{Server: "nas.example.test", Export: "/vms", Directory: "../x"}, false},
		"absolute":       {NFSStorageSource{Server: "nas.example.test", Export: "/vms", Directory: "/x"}, false},
		"server options": {NFSStorageSource{Server: "nas.example.test;rm", Export: "/vms"}, false},
	} {
		if got := ValidNFSStorageSource(tc.nfs); got != tc.valid {
			t.Errorf("NFS %s = %v, want %v", name, got, tc.valid)
		}
	}
	if !ValidSMBStorageSource(SMBStorageSource{Server: "files.example.test", Share: "vms", Directory: "nex"}) || ValidSMBStorageSource(SMBStorageSource{Server: "files.example.test", Share: "a/b"}) {
		t.Error("recorded SMB sources are not checked like registrations")
	}
}

func TestSelectedISCSIDiscoveryValidatesTypedTargetWithoutCHAP(t *testing.T) {
	base := StorageDiscoveryRequest{RequestID: "discover-1", ClusterID: "cluster-1", HostID: "host-1", Kind: StorageKindISCSI, Server: "iscsi.example.test", TargetIQN: "iqn.2026-09.test:chosen"}
	if err := ValidateStorageDiscovery(base); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"iqn.2026-09.test:chosen", "eui.0011223344556677", "naa.5001020304050607"} {
		v := base
		v.TargetIQN = target
		if err := ValidateStorageDiscovery(v); err != nil {
			t.Fatalf("valid target %q rejected: %v", target, err)
		}
	}
	for _, target := range []string{"chosen", "iqn.bad/target", "iqn.bad\\target", "iqn.bad\ttarget", "iqn.bad\nvalue", "iqn." + strings.Repeat("a", 220), "iqn." + strings.Repeat("a", 220) + "\x7f"} {
		v := base
		v.TargetIQN = target
		if err := ValidateStorageDiscovery(v); err == nil {
			t.Fatalf("invalid target %q accepted", target)
		}
	}
	for _, length := range []int{223, 224} {
		v := base
		v.TargetIQN = "iqn." + strings.Repeat("a", length-4)
		if err := ValidateStorageDiscovery(v); (err == nil) != (length == 223) {
			t.Fatalf("IQN length boundary wrong at %d bytes: %v", length, err)
		}
	}
	v := base
	v.Kind = StorageKindNFS
	if err := ValidateStorageDiscovery(v); err == nil {
		t.Fatal("selected iSCSI target accepted for another backend")
	}
	v = base
	v.Credentials = &StorageCredentials{Username: "chap", Secret: "fixture-secret"}
	if err := ValidateStorageDiscovery(v); err == nil {
		t.Fatal("CHAP accepted for selected-target inspection")
	}
	listing := v
	listing.TargetIQN = ""
	if err := ValidateStorageDiscovery(listing); err == nil {
		t.Fatal("CHAP accepted for target listing")
	}
	listing.Credentials = nil
	if err := ValidateStorageDiscovery(listing); err != nil {
		t.Fatal(err)
	}
	v.Kind = StorageKindSMB
	if err := ValidateStorageDiscovery(v); err == nil {
		t.Fatal("an iSCSI target was accepted on SMB")
	}
	v.TargetIQN = ""
	if err := ValidateStorageDiscovery(v); err != nil {
		t.Fatal("iSCSI CHAP limit incorrectly constrained SMB credentials")
	}
	v = base
	for _, credentials := range []StorageCredentials{
		{Username: "chap"}, {Secret: "fixture-secret"}, {Username: "chap", Secret: "fixture-secret", Domain: "domain"},
		{Username: "chap", Secret: "bad\nsecret"}, {Username: "bad\x00user", Secret: "fixture-secret"},
		{Username: "chap", Secret: strings.Repeat("s", 256)},
	} {
		v.Credentials = &credentials
		if err := ValidateStorageDiscovery(v); err == nil {
			t.Fatal("invalid iSCSI credentials accepted")
		}
	}
}

func TestValidateStorageDiscoveryResultBoundsISCSIObservations(t *testing.T) {
	vg := "nex_0123456789abcdef0123456789abcdef"
	ok := StorageDiscoveryResult{Status: "succeeded", ISCSILUNs: []ISCSILUNDiscovery{{LUN: 0, WWID: "5001", FilesystemUUID: "12345678-1234-4234-8234-123456789012", FilesystemType: "ext4", Error: "fine"}, {LUN: 1},
		{LUN: 2, FilesystemType: "LVM2_member", VolumeGroup: vg, LeasesChecked: true, LeaseHostIDs: []uint64{1, ClusterSanlockMaxHostID}}, {LUN: 3, VolumeGroup: vg}}}
	if err := ValidateStorageDiscoveryResult(ok); err != nil {
		t.Fatal(err)
	}
	many := func(n int) []ISCSILUNDiscovery {
		luns := make([]ISCSILUNDiscovery, n)
		for i := range luns {
			luns[i].LUN = uint64(i)
		}
		return luns
	}
	if ValidateStorageDiscoveryResult(StorageDiscoveryResult{Status: "succeeded", ISCSILUNs: many(64)}) != nil || ValidateStorageDiscoveryResult(StorageDiscoveryResult{Status: "succeeded", ISCSILUNs: many(65)}) == nil {
		t.Fatal("LUN count bound is not exactly 64")
	}
	for name, v := range map[string]StorageDiscoveryResult{
		"failed with luns":   {Status: "failed", ISCSILUNs: many(1)},
		"duplicate lun":      {Status: "succeeded", ISCSILUNs: []ISCSILUNDiscovery{{LUN: 2}, {LUN: 2}}},
		"long wwid":          {Status: "succeeded", ISCSILUNs: []ISCSILUNDiscovery{{WWID: strings.Repeat("a", 256)}}},
		"long uuid":          {Status: "succeeded", ISCSILUNs: []ISCSILUNDiscovery{{FilesystemUUID: strings.Repeat("a", 256)}}},
		"long type":          {Status: "succeeded", ISCSILUNs: []ISCSILUNDiscovery{{FilesystemType: strings.Repeat("a", 64)}}},
		"long lun error":     {Status: "succeeded", ISCSILUNs: []ISCSILUNDiscovery{{Error: strings.Repeat("a", 512)}}},
		"control in uuid":    {Status: "succeeded", ISCSILUNs: []ISCSILUNDiscovery{{FilesystemUUID: "a\nb"}}},
		"non-ascii in error": {Status: "succeeded", ISCSILUNs: []ISCSILUNDiscovery{{Error: "caf\u00e9"}}},
		"long result error":  {Status: "failed", Error: strings.Repeat("a", 512)},
		"foreign VG name":    {Status: "succeeded", ISCSILUNs: []ISCSILUNDiscovery{{VolumeGroup: "vg0"}}},
		"leases without VG":  {Status: "succeeded", ISCSILUNs: []ISCSILUNDiscovery{{LeasesChecked: true, LeaseHostIDs: []uint64{1}}}},
		"unread lease IDs":   {Status: "succeeded", ISCSILUNs: []ISCSILUNDiscovery{{VolumeGroup: vg, LeaseHostIDs: []uint64{1}}}},
		"host ID zero":       {Status: "succeeded", ISCSILUNs: []ISCSILUNDiscovery{{VolumeGroup: vg, LeasesChecked: true, LeaseHostIDs: []uint64{0}}}},
		"host ID too large":  {Status: "succeeded", ISCSILUNs: []ISCSILUNDiscovery{{VolumeGroup: vg, LeasesChecked: true, LeaseHostIDs: []uint64{ClusterSanlockMaxHostID + 1}}}},
		"duplicate host ID":  {Status: "succeeded", ISCSILUNs: []ISCSILUNDiscovery{{VolumeGroup: vg, LeasesChecked: true, LeaseHostIDs: []uint64{3, 3}}}},
	} {
		if ValidateStorageDiscoveryResult(v) == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestSystemDiskReplaceRequestValidation(t *testing.T) {
	valid := SystemDiskReplaceRequest{HostID: "host-1", RequestID: "req-0001", Device: ZFSProvisionDevice{
		ByID: "/dev/disk/by-id/ata-NEW", Serial: "NEW1", SizeBytes: 1 << 40, Fingerprint: strings.Repeat("a", 64)}}
	if err := valid.Valid(); err != nil {
		t.Fatal(err)
	}
	confirmed := valid
	confirmed.Device.EraseConfirmation = valid.Device.ByID
	if err := confirmed.Valid(); err != nil {
		t.Fatalf("a typed erase confirmation naming the disk was refused: %v", err)
	}
	for name, mutate := range map[string]func(*SystemDiskReplaceRequest){
		"no host":             func(r *SystemDiskReplaceRequest) { r.HostID = "" },
		"path host":           func(r *SystemDiskReplaceRequest) { r.HostID = "../host" },
		"no request":          func(r *SystemDiskReplaceRequest) { r.RequestID = "" },
		"path request":        func(r *SystemDiskReplaceRequest) { r.RequestID = "../../../../etc/cron.d/nex" },
		"slash request":       func(r *SystemDiskReplaceRequest) { r.RequestID = "req/../evil" },
		"short request":       func(r *SystemDiskReplaceRequest) { r.RequestID = "req-001" },
		"long request":        func(r *SystemDiskReplaceRequest) { r.RequestID = strings.Repeat("a", 65) },
		"not a by-id path":    func(r *SystemDiskReplaceRequest) { r.Device.ByID = "/dev/sdb" },
		"no serial":           func(r *SystemDiskReplaceRequest) { r.Device.Serial = "" },
		"no size":             func(r *SystemDiskReplaceRequest) { r.Device.SizeBytes = 0 },
		"no fingerprint":      func(r *SystemDiskReplaceRequest) { r.Device.Fingerprint = "" },
		"short fingerprint":   func(r *SystemDiskReplaceRequest) { r.Device.Fingerprint = "abc" },
		"wrong confirmation":  func(r *SystemDiskReplaceRequest) { r.Device.EraseConfirmation = "/dev/disk/by-id/other" },
		"newline in the path": func(r *SystemDiskReplaceRequest) { r.Device.ByID = "/dev/disk/by-id/ata-NEW\n" },
	} {
		r := valid
		mutate(&r)
		if err := r.Valid(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// A claim check sent before a forced pool import names no repository, only the pool; no other
// step, and no claim check without a pool GUID, may leave the repository out.
func TestRecoveryClaimCheckBeforeAForcedImportNamesOnlyThePool(t *testing.T) {
	pool := &StorageIdentity{ZFS: &ZFSStorageIdentity{PoolGUID: "123"}}
	for name, c := range map[string]struct {
		step RecoveryRecordStep
		ok   bool
	}{
		"pool only":        {RecoveryRecordStep{Step: RecoveryClaimCheck, ClusterID: "cluster-1", Identity: pool}, true},
		"repository":       {RecoveryRecordStep{Step: RecoveryClaimCheck, ClusterID: "cluster-1", StorageID: "repo-1", Identity: pool}, true},
		"no pool GUID":     {RecoveryRecordStep{Step: RecoveryClaimCheck, ClusterID: "cluster-1", Identity: &StorageIdentity{ZFS: &ZFSStorageIdentity{DatasetGUID: "456"}}}, false},
		"local filesystem": {RecoveryRecordStep{Step: RecoveryClaimCheck, ClusterID: "cluster-1", Identity: &StorageIdentity{Local: &LocalStorageIdentity{FilesystemUUID: "fs-1"}}}, false},
		"record read":      {RecoveryRecordStep{Step: RecoveryRecordRead, ClusterID: "cluster-1", Generation: 1}, false},
		"no cluster":       {RecoveryRecordStep{Step: RecoveryClaimCheck, Identity: pool}, false},
	} {
		if err := c.step.Valid(); (err == nil) != c.ok {
			t.Fatalf("%s: Valid() = %v, want ok %v", name, err, c.ok)
		}
	}
}
