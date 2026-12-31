// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestMountBackupPreviewNFSUsesIsolatedReadOnlyOptions(t *testing.T) {
	setForTest(t, &storageMountRoot, t.TempDir())
	setForTest(t, &trustedManagedPathFn, func(string) error { return nil })
	repo := protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Backups", Kind: protocol.BackupRepoKindNFS,
		Source:   protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"},
		Identity: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/export/backups", FilesystemID: "nfs4:7f000001:801:1:2"},
	}
	const options = "soft,timeo=15,retrans=1,nosharecache,ro,nosuid,nodev,noexec"
	var path, device string
	setForTest(t, &nativeRun, func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch name {
		case "mount":
			path = args[len(args)-1]
			for option := range strings.SplitSeq(options, ",") {
				if !strings.Contains(","+args[3]+",", ","+option+",") {
					t.Fatalf("temporary mount missing %s", option)
				}
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			device = linuxDevice(info.Sys().(*syscall.Stat_t).Dev)
			return nil, nil
		case "findmnt":
			return []byte("nfs.example.test:/export/backups nfs4 " + options + " " + path), nil
		default:
			t.Fatalf("unexpected native call: %s", name)
			return nil, nil
		}
	})
	setForTest(t, &readNFSVolumes, func(string) ([]byte, error) {
		return []byte("NV SERVER PORT DEV FSID FSC\nv4 7f000001 801 " + device + " 1:2 no\n"), nil
	})
	mounted, release, err := MountBackupRepositoryForPreview(t.Context(), repo, protocol.StorageCredentials{})
	if err != nil || mounted != path {
		t.Fatalf("temporary mount: %s, %v", mounted, err)
	}
	if err := verifyRemoteMount(t.Context(), path, "nfs.example.test:/export/backups", "nfs4", []string{"hard"}); err == nil {
		t.Fatal("writable mount verification accepted preview options")
	}
	release()
	if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Fatalf("temporary mount directory retained: %v", err)
	}
	repo.Identity.FilesystemID = "nfs4:7f000001:801:2:3"
	if path, _, err := MountBackupRepositoryForPreview(t.Context(), repo, protocol.StorageCredentials{}); err == nil || path != "" {
		t.Fatalf("preview accepted a different NFS filesystem: %s, %v", path, err)
	}
	if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Fatalf("failed mount directory retained: %v", err)
	}
}

func TestMountBackupPreviewSMBReadOnlyAndPrivate(t *testing.T) {
	setForTest(t, &storageMountRoot, t.TempDir())
	setForTest(t, &trustedManagedPathFn, func(string) error { return nil })
	marker := strings.Repeat("a", 32)
	repo := protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Backups", Kind: protocol.BackupRepoKindSMB3, CredentialRef: "receipt-1",
		SMBSource:   &protocol.SMBStorageSource{Server: "smb.example.test", Share: "backups"},
		SMBIdentity: &protocol.SMBStorageIdentity{Server: "smb.example.test", Share: "backups", MarkerID: marker},
	}
	var path, auth string
	setForTest(t, &nativeRun, func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch name {
		case "mount":
			path = args[len(args)-1]
			_, rest, _ := strings.Cut(args[3], "credentials=")
			auth, _, _ = strings.Cut(rest, ",")
			if !strings.Contains(args[3], ",ro,") || auth == "" || strings.Contains(strings.Join(args, " "), "preview-secret") {
				t.Fatal("SMB mount did not keep its credential private and require read-only access")
			}
			body, err := exec.Command("cat", auth).Output()
			if err != nil || string(body) != "username=operator\npassword=preview-secret\n" {
				t.Fatalf("mount helper could not open its private credential: %v", err)
			}
			return nil, os.WriteFile(filepath.Join(path, smbMarkerName), []byte(marker), 0600)
		case "findmnt":
			return []byte("//smb.example.test/backups cifs ro,nosuid,nodev,noexec,vers=3.1.1,seal,cache=strict,uid=0,gid=0,file_mode=0600,dir_mode=0700 " + path), nil
		default:
			t.Fatalf("unexpected native call: %s", name)
			return nil, nil
		}
	})
	mounted, release, err := MountBackupRepositoryForPreview(t.Context(), repo, protocol.StorageCredentials{Username: "operator", Secret: "preview-secret"})
	if err != nil || mounted != path {
		t.Fatalf("temporary mount: %s, %v", mounted, err)
	}
	if _, err := os.Stat(auth); !os.IsNotExist(err) {
		t.Fatalf("credential still available after mount: %v", err)
	}
	// The fake native mount placed the fixture on the local mountpoint.
	if err := os.Remove(filepath.Join(path, smbMarkerName)); err != nil {
		t.Fatal(err)
	}
	release()
	if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Fatalf("temporary mount directory retained: %v", err)
	}
}
