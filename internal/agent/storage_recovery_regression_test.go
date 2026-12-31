// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestStorageRecoveryBridgeGuestTap(t *testing.T) {
	old := bondStorageNetDir
	defer func() { bondStorageNetDir = old }()
	bondStorageNetDir = t.TempDir()
	for _, p := range []string{"br0/bridge", "br0/lower_eth0", "br0/lower_vnet0", "eth0/device", "vnet0"} {
		if err := os.MkdirAll(filepath.Join(bondStorageNetDir, p), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(bondStorageNetDir, "vnet0", "tun_flags"), []byte("0x1002\n"), 0600); err != nil {
		t.Fatal(err)
	}
	uses, err := bondStorageDeviceUses("br0", map[string]bool{"eth0": true}, map[string]bool{})
	if err != nil || !uses {
		t.Fatalf("bridge with guest TAP: %v %v", uses, err)
	}
	if err := os.Remove(filepath.Join(bondStorageNetDir, "vnet0", "tun_flags")); err != nil {
		t.Fatal(err)
	}
	if _, err := bondStorageDeviceUses("br0", map[string]bool{"eth0": true}, map[string]bool{}); err == nil {
		t.Fatal("unknown virtual lower accepted")
	}
}

func TestStorageRecoveryGroupedISCSISessions(t *testing.T) {
	session := func(address, sid string) string {
		return "Current Portal: " + address + ":3260,1\nPersistent Portal: " + address + ":3260,1\nIface Transport: tcp\nSID: " + sid + "\niSCSI Connection State: LOGGED IN\niSCSI Session State: LOGGED_IN\nInternal iscsid Session State: NO CHANGE\n"
	}
	output := "Target: iqn.example:storage (non-flash)\n" + session("192.0.2.20", "1") + session("192.0.2.21", "2")
	source := &protocol.ISCSIStorageSource{Portal: "192.0.2.20", TargetIQN: "iqn.example:storage"}
	got, err := bondStorageSessionAddresses(context.Background(), []byte(output), source)
	if err != nil || len(got) != 2 {
		t.Fatalf("grouped sessions: %v %v", got, err)
	}
	output = strings.Replace(output, "SID: 2", "SID: 1", 1)
	if _, err := bondStorageSessionAddresses(context.Background(), []byte(output), source); err == nil {
		t.Fatal("duplicate SID accepted")
	}
}

func TestStorageRecoveryUnpreparedStagedFence(t *testing.T) {
	s := testStore(t)
	rec := vmhost.ManagementNetworkRecord{OperationID: "op", Stage: protocol.ManagementNetworkStaged}
	data, _ := json.Marshal(rec)
	if err := os.WriteFile(filepath.Join(s.dir, "network/management-network.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	_, release, err := vmhost.WithBondStorageConsumer(context.Background(), s.dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := vmhost.BeginBondStorageGuard(ctx, s.dir, "op"); err == nil {
		t.Fatal("undrained consumer accepted")
	}
	_ = ReconcileBondStorageChange(context.Background(), s)
	if _, admittedRelease, err := vmhost.WithBondStorageConsumer(context.Background(), s.dir); err == nil {
		admittedRelease()
		t.Fatal("active consumer fence cleared")
	}
	release()
	if err := ReconcileBondStorageChange(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	_, release, err = vmhost.WithBondStorageConsumer(context.Background(), s.dir)
	if err != nil {
		t.Fatalf("abandoned unprepared fence: %v", err)
	}
	release()
}

func TestStorageRecoveryMembershipAndPendingBackup(t *testing.T) {
	s := seedBackupMaster(t)
	if err := os.MkdirAll(filepath.Join(s.dir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	membership, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := currentBondStorageBackupAuthority(context.Background(), s, membership)
	if err != nil {
		t.Fatal(err)
	}
	rec := vmhost.ManagementNetworkRecord{OperationID: "op", StorageGuard: "op", StorageScope: &vmhost.BondStorageScope{ClusterID: membership.ClusterID, HostID: s.State.HostID, MasterHostID: membership.MasterHostID, MembershipGeneration: membership.Generation, BackupAuthorityDigest: authority.Digest}}
	data, _ := json.Marshal(rec)
	if err := os.WriteFile(filepath.Join(s.dir, "network/management-network.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	peer, err := loadClusterPeer(s)
	if err != nil {
		t.Fatal(err)
	}
	peer.Membership.Generation++
	for i := range peer.Membership.Members {
		peer.Membership.Members[i].Generation = peer.Membership.Generation
	}
	if err := saveClusterPeer(s, peer); err != nil {
		t.Fatal(err)
	}
	run := protocol.BackupRun{OperationID: "scheduled", Kind: protocol.BackupKindBackupNow, ClusterID: membership.ClusterID, RepositoryID: "backup", HostID: s.State.HostID, Stage: "running", Status: "pending", CreatedAt: time.Now().UTC()}
	if err := saveClusterBackupRun(s, run); err != nil {
		t.Fatal(err)
	}
	if err := RecoverBondStorageChange(context.Background(), s, "op"); err != nil {
		t.Fatalf("ordinary authority advancement blocked recovery: %v", err)
	}
}

func TestStorageRecoveryMultipleDNSMountAddresses(t *testing.T) {
	oldLookup, oldRun, oldDir := bondStorageLookup, bondStorageRun, bondStorageNetDir
	defer func() { bondStorageLookup, bondStorageRun, bondStorageNetDir = oldLookup, oldRun, oldDir }()
	bondStorageNetDir = t.TempDir()
	if err := os.MkdirAll(filepath.Join(bondStorageNetDir, "eth0", "device"), 0700); err != nil {
		t.Fatal(err)
	}
	bondStorageLookup = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.11")}, nil
	}
	bondStorageRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch {
		case name == "findmnt":
			return []byte(`{"filesystems":[{"fstype":"nfs4","options":"rw,addr=192.0.2.11"}]}`), nil
		case strings.Contains(strings.Join(args, " "), "rule show"):
			return []byte(`[{"priority":0,"src":"all","table":"local"},{"priority":32766,"src":"all","table":"main"}]`), nil
		case strings.Contains(strings.Join(args, " "), "route show"):
			return []byte(`[]`), nil
		default:
			return []byte(`[{"dev":"eth0","prefsrc":"192.0.2.1"}]`), nil
		}
	}
	nfs := protocol.StorageRegistration{ID: "nfs", Kind: protocol.StorageKindNFS, Path: "/mnt/storage", Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export"}}, Identity: protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/export", FilesystemID: "fs"}}}
	got, err := affectedBondStorage(context.Background(), []protocol.StorageRegistration{nfs}, []string{"eth0"})
	if err != nil || len(got) != 1 {
		t.Fatalf("multi-address mounted endpoint: %v %v", got, err)
	}
}

func TestStorageRecoveryForeignMountNamespace(t *testing.T) {
	root, proc := t.TempDir(), t.TempDir()
	oldProc, oldMount, oldNS := bondStorageProcDir, bondStorageMountInfo, bondStorageSameMountNS
	defer func() { bondStorageProcDir, bondStorageMountInfo, bondStorageSameMountNS = oldProc, oldMount, oldNS }()
	bondStorageProcDir = proc
	bondStorageSameMountNS = func(string) (bool, error) { return false, nil }
	bondStorageMountInfo = func() ([]byte, error) {
		return []byte("1 0 0:1 / / rw - rootfs rootfs rw\n2 1 0:42 / " + root + " rw - nfs server:/export rw\n"), nil
	}
	dir := filepath.Join(proc, "1")
	if err := os.MkdirAll(filepath.Join(dir, "fd"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mountinfo"), []byte("1 0 0:1 / / rw - rootfs rootfs rw\n2 1 0:42 / /foreign rw - nfs server:/export rw\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "maps"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	fd := filepath.Join(dir, "fd", "0")
	if err := os.Symlink("/dev/null", fd); err != nil {
		t.Fatal(err)
	}
	check := func() error { return checkBondStorageOpenFiles(context.Background(), []string{root}, nil) }
	if err := check(); err != nil {
		t.Fatalf("unrelated host-namespace descriptor: %v", err)
	}
	if err := os.Remove(fd); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/foreign/disk", fd); err != nil {
		t.Fatal(err)
	}
	if err := check(); err == nil {
		t.Fatal("foreign-namespace affected descriptor accepted")
	}
	if err := os.Remove(fd); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "maps"), []byte("1000-2000 r--p 0000 00:42 1 /foreign/disk\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := check(); err == nil {
		t.Fatal("foreign-namespace affected mapping accepted")
	}
	if err := os.WriteFile(filepath.Join(dir, "maps"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	// A detached mount is absent from mountinfo, but an open file still pins its filesystem.
	if err := os.WriteFile(filepath.Join(dir, "mountinfo"), []byte("1 0 0:1 / / rw - rootfs rootfs rw\n"), 0600); err != nil {
		t.Fatal(err)
	}
	image := filepath.Join(root, "disk")
	if err := os.WriteFile(image, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(image, fd); err != nil {
		t.Fatal(err)
	}
	if err := check(); err == nil {
		t.Fatal("detached affected descriptor accepted")
	}
	if err := os.Remove(fd); err != nil {
		t.Fatal(err)
	}
	device, err := bondStorageFilesystemDevice(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "maps"), []byte("1000-2000 r--p 0000 "+device+" 1 /detached/disk\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := check(); err == nil {
		t.Fatal("detached affected mapping accepted")
	}
}

func TestStorageRecoveryRemoteDNSRoutes(t *testing.T) {
	s := seedBackupMaster(t)
	repo := protocol.BackupRepository{ID: "backup-1", ClusterID: "cluster-1", Name: "Backup", Kind: protocol.BackupRepoKindSFTP, CredentialRef: "receipt-1", SFTPSource: &protocol.BackupSFTPSource{Host: "backup.example.test", Root: "/backups", HostKeySHA256: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, RemoteIdentity: &protocol.BackupRemoteIdentity{Fingerprint: strings.Repeat("b", 64)}}
	if err := saveClusterBackupRepositories(s, clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{repo.ID: repo}}); err != nil {
		t.Fatal(err)
	}
	membership, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := currentBondStorageBackupAuthority(context.Background(), s, membership)
	if err != nil {
		t.Fatal(err)
	}
	oldLookup, oldRun, oldDir := bondStorageLookup, bondStorageRun, bondStorageNetDir
	defer func() { bondStorageLookup, bondStorageRun, bondStorageNetDir = oldLookup, oldRun, oldDir }()
	bondStorageNetDir = t.TempDir()
	for _, iface := range []string{"eth0", "eth1"} {
		if err := os.MkdirAll(filepath.Join(bondStorageNetDir, iface, "device"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	rotated, changed := false, false
	bondStorageLookup = func(context.Context, string, string) ([]netip.Addr, error) {
		if rotated {
			return []netip.Addr{netip.MustParseAddr("192.0.2.21"), netip.MustParseAddr("2001:db8::21")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("192.0.2.20"), netip.MustParseAddr("2001:db8::20")}, nil
	}
	bondStorageRun = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		switch {
		case strings.Contains(strings.Join(args, " "), "rule show"):
			return []byte(`[{"priority":0,"src":"all","table":"local"},{"priority":32766,"src":"all","table":"main"}]`), nil
		case strings.Contains(strings.Join(args, " "), "route show"):
			return []byte(`[]`), nil
		default:
			src, dev := "192.0.2.1", "eth1"
			if strings.Contains(args[len(args)-1], ":") {
				src = "2001:db8::1"
				if changed {
					dev = "eth0"
				}
			}
			return []byte(`[{"dev":"` + dev + `","prefsrc":"` + src + `"}]`), nil
		}
	}
	saved, _, err := prepareBondStorageBackups(context.Background(), s, authority, []string{"eth0"}, nil)
	if err != nil || len(saved) != 1 || saved[0].Affected {
		t.Fatalf("unaffected dual-stack backup: %v %v", saved, err)
	}
	scope := &vmhost.BondStorageScope{Interfaces: []string{"eth0"}, BackupRepositories: saved, BackupAuthorityDigest: authority.Digest}
	repo.Name = "Renamed remote backup"
	repo.SFTPSource = &protocol.BackupSFTPSource{Host: "rotated.example.test", Root: "/backups", HostKeySHA256: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
	if err := saveClusterBackupRepositories(s, clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{repo.ID: repo}}); err != nil {
		t.Fatal(err)
	}
	rotated = true
	if err := verifyBondStorageBackups(context.Background(), s, membership, scope); err != nil {
		t.Fatalf("unaffected DNS rotation: %v", err)
	}
	changed = true
	if err := verifyBondStorageBackups(context.Background(), s, membership, scope); err == nil {
		t.Fatal("new affected IPv6 route escaped the saved scope")
	}
}

func TestStorageRecoveryAuthorityPeerQuery(t *testing.T) {
	master := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	member := peerStore(t, "member-1", "solo-1")
	joinPeerMember(t, master, member)
	serveMasterPeer(t, master, member, BondStorageAuthorityPeerHandler(master))
	membership, err := Membership(member)
	if err != nil {
		t.Fatal(err)
	}
	run := protocol.BackupRun{OperationID: "scheduled", Kind: protocol.BackupKindBackupNow, ClusterID: membership.ClusterID, RepositoryID: "backup", HostID: member.State.HostID, Stage: "running", Status: "pending", CreatedAt: time.Now().UTC()}
	if err := saveClusterBackupRun(master, run); err != nil {
		t.Fatal(err)
	}
	if _, err := currentBondStorageBackupAuthority(context.Background(), member, membership); err == nil {
		t.Fatal("preparation ignored pending master work")
	}
	if _, err := readBondStorageBackupAuthority(context.Background(), member, membership, true); err != nil {
		t.Fatalf("authenticated recovery lookup blocked by pending work: %v", err)
	}
	repo := protocol.BackupRepository{ID: "backup-1", ClusterID: membership.ClusterID, Name: "Old name", Kind: protocol.BackupRepoKindSFTP, CredentialRef: "receipt-1", SFTPSource: &protocol.BackupSFTPSource{Host: "192.0.2.20", Root: "/backups", HostKeySHA256: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, RemoteIdentity: &protocol.BackupRemoteIdentity{Fingerprint: strings.Repeat("b", 64)}}
	if err := saveClusterBackupRepositories(member, clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{repo.ID: repo}}); err != nil {
		t.Fatal(err)
	}
	saved := vmhost.BondStorageBackupRepository{Repository: repo, Address: "192.0.2.20", Affected: true}
	repo.Name = "Renamed on master"
	if err := saveClusterBackupRepositories(master, clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{repo.ID: repo}}); err != nil {
		t.Fatal(err)
	}
	oldDir, oldRun, oldVerify := bondStorageNetDir, bondStorageRun, bondStorageVerifyBackup
	defer func() { bondStorageNetDir, bondStorageRun, bondStorageVerifyBackup = oldDir, oldRun, oldVerify }()
	bondStorageNetDir = t.TempDir()
	if err := os.MkdirAll(filepath.Join(bondStorageNetDir, "eth0", "device"), 0700); err != nil {
		t.Fatal(err)
	}
	bondStorageRun = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		switch {
		case strings.Contains(strings.Join(args, " "), "rule show"):
			return []byte(`[{"priority":0,"src":"all","table":"local"},{"priority":32766,"src":"all","table":"main"}]`), nil
		case strings.Contains(strings.Join(args, " "), "route show"):
			return []byte(`[]`), nil
		default:
			return []byte(`[{"dev":"eth0","prefsrc":"192.0.2.1"}]`), nil
		}
	}
	bondStorageVerifyBackup = func(context.Context, *Store, protocol.BackupRepository) error { return nil }
	scope := &vmhost.BondStorageScope{Interfaces: []string{"eth0"}, BackupRepositories: []vmhost.BondStorageBackupRepository{saved}}
	if err := verifyBondStorageBackups(context.Background(), member, membership, scope); err != nil {
		t.Fatalf("pending work and name metadata lag blocked member recovery: %v", err)
	}
	unauthorized := httptest.NewRecorder()
	BondStorageAuthorityPeerHandler(master).ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, clusterBondStorageAuthorityPeerPath+"?recovery=1", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated recovery status: %d", unauthorized.Code)
	}
}
