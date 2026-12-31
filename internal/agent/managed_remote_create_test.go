// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// The periodic pass must settle interrupted shared-storage creates even without peers.
func TestSingleHostClusterSettlesAnInterruptedCreateOnSharedStorage(t *testing.T) {
	const (
		interrupted = "creation was interrupted before the VM existed; create it again"
		vg          = "nex_0123456789abcdef0123456789abcdef"
	)
	nfs, zfsPath := labSharedStorage(t), t.TempDir()
	lvm := protocol.StorageRegistration{ID: nfs.ID, ClusterID: nfs.ClusterID, HostID: nfs.HostID, Name: "SAN", Kind: protocol.StorageKindISCSI, Generation: 1, Path: "/dev/" + vg,
		Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: "san.example.test", TargetIQN: "iqn.2026-10.test:shared", LUN: 1,
			WWID: "3600508b400105e210000900000490000", Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: vg}},
		Identity: protocol.StorageIdentity{ISCSI: &protocol.ISCSIStorageIdentity{TargetIQN: "iqn.2026-10.test:shared", LUN: 1, WWID: "3600508b400105e210000900000490000", VolumeGroupUUID: "Xy3abc-1234"}}}
	zfs := protocol.StorageRegistration{ID: nfs.ID, ClusterID: nfs.ClusterID, HostID: nfs.HostID, Name: "Tank", Kind: protocol.StorageKindZFS, Generation: 1, Path: zfsPath,
		Source:   protocol.StorageSource{ZFS: &protocol.ZFSStorageSource{Pool: "tank", Dataset: "vms", MountPath: zfsPath}},
		Identity: protocol.StorageIdentity{ZFS: &protocol.ZFSStorageIdentity{PoolGUID: "1111", DatasetGUID: "2222"}}}
	for _, tc := range []struct {
		name, stage    string
		storage        protocol.StorageRegistration
		unowned        bool
		undefined      bool // libvirt has no such VM, although Core was about to define it
		status, reason string
	}{
		{name: "NFS, the VM was defined", stage: "defining", storage: nfs, status: "succeeded"},
		{name: "NFS, the VM was defined, no owner record", stage: "defining", storage: nfs, unowned: true, status: "needs_attention", reason: "The cluster master does not confirm that this host owns the VM. Core will check again"},
		{name: "shared LVM, the VM was never defined", stage: "allocating", storage: lvm, status: "failed", reason: interrupted},
		{name: "shared LVM, never defined, no owner record", stage: "allocating", storage: lvm, unowned: true, status: "needs_attention", reason: interrupted + "; Core will retry removing its unfinished files"},
		{name: "shared LVM, interrupted before it was defined", stage: "defining", storage: lvm, undefined: true, status: "failed", reason: interrupted},
		{name: "NFS, interrupted at its start", stage: "starting", storage: nfs, status: "succeeded"},
		{name: "ZFS of this host alone, the VM was defined", stage: "defining", storage: zfs, status: "succeeded"},
		{name: "ZFS of this host alone, the VM was never defined", stage: "defining", storage: zfs, undefined: true, status: "failed", reason: interrupted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := peerStore(t, "master-1", "cluster-1")
			t.Cleanup(vmhost.ManagedStorageReadyForTests())
			setAgentSeam(t, &managedTickInterval, 100*time.Millisecond)
			if err := EnsureClusterMembership(s); err != nil {
				t.Fatal(err)
			}
			writeAppliedClusterStorage(t, s, tc.storage)
			vm := *clusterVMTestSpec("77777777-7777-4777-8777-777777777777", "master-1")
			vm.Disks[0].Thin = tc.storage.Kind == protocol.StorageKindZFS // it has no thick disks
			if !tc.unowned {
				writeClusterVMRecord(t, s, clusterVMRecord{ClusterID: "cluster-1", VMID: vm.ID, HostID: "master-1", State: "stopped", Spec: vm})
			}
			disk := filepath.Join(tc.storage.Path, protocol.NexShareVMsDir, vm.Folder, "disk.qcow2")
			domain := "<domain type='kvm'><uuid>" + vm.ID + "</uuid><devices><disk type='file' device='disk'><source file='" + disk + "'/><target dev='vda'/></disk><graphics type='vnc'><listen type='socket'/></graphics></devices></domain>"
			defined := ""
			if tc.stage != "allocating" && !tc.undefined {
				defined = vm.ID
			}
			if tc.storage.Kind != protocol.StorageKindISCSI {
				if err := os.MkdirAll(filepath.Dir(disk), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(disk, nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			bin := t.TempDir()
			for name, script := range map[string]string{
				"virsh": "[ -n '" + defined + "' ] || case \" $* \" in *' list '*) ;; *) exit 1;; esac\ncase \" $* \" in\n*' list '*) echo '" + defined + "';;\n*' domstate '*) echo 'shut off';;\n*' dominfo '*) echo 'Autostart: disable';;\n*' dumpxml '*) echo \"" + domain + "\";;\nesac\n",
				"qemu-img": "image='{\"filename\":\"" + disk + "\",\"format\":\"qcow2\",\"virtual-size\":1073741824}'\n" +
					"case \" $* \" in *' --backing-chain '*) echo \"[$image]\";; *) echo \"$image\";; esac\n",
				"lvs": "", "lvchange": "",
			} {
				if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script), 0700); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
			journal, err := json.Marshal(map[string]any{
				"command": protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm},
				"result":  protocol.Result{OperationID: "create", Status: "pending", ObservedAt: time.Now().UTC().Add(-2 * time.Minute)},
				"stage":   tc.stage, "created_files": []string{disk}, "disks": []string{disk}, "targets": []string{"vda"}, "domain": []byte(domain),
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, "create.json"), journal, 0600); err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				managedWorker(ctx, s.dir, s.State, make(chan protocol.Command), make(chan managedCompletion, 16))
			}()
			defer func() { cancel(); <-done }()
			got := protocol.Result{Status: "pending"}
			for deadline := time.Now().Add(15 * time.Second); got.Status == "pending" && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
				for _, entry := range journalEntries(t, s) {
					if entry.Command.OperationID == "create" {
						got = entry.Result
					}
				}
			}
			if got.Status != tc.status || got.Error != tc.reason {
				t.Fatalf("the periodic pass left the create %s: %q, want %s: %q", got.Status, got.Error, tc.status, tc.reason)
			}
			if _, err := os.Stat(disk); tc.storage.Kind == protocol.StorageKindZFS && os.IsNotExist(err) != tc.undefined {
				t.Fatalf("disk after settling: %v", err)
			}
		})
	}
}
