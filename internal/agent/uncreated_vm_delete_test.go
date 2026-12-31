// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// A VM whose creation never finished can be deleted whatever the master records about it, except that
// its files on shared storage go only from the host that owns it.
func TestDeleteOfAnUncreatedVMIsAdmitted(t *testing.T) {
	for _, tc := range []struct {
		name     string
		journal  bool
		owner    string
		starting bool
		wipe     bool
		refusal  string
	}{
		{name: "owned, with disks", journal: true, owner: "master-1", wipe: true},
		{name: "owned, its start never answered", journal: true, owner: "master-1", starting: true, wipe: true},
		{name: "no owner record, disks kept", journal: true},
		{name: "no owner record, with disks", journal: true, wipe: true, refusal: "without deleting its disks"},
		{name: "owned by another host", journal: true, owner: "member-2", refusal: "owned by host member-2"},
		{name: "never recorded anywhere", wipe: true},
		{name: "not here, owned by another host", owner: "member-2", refusal: "owned by host member-2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := peerStore(t, "master-1", "cluster-1")
			if err := EnsureClusterMembership(s); err != nil {
				t.Fatal(err)
			}
			writeAppliedClusterStorage(t, s, labSharedStorage(t))
			vm := *clusterVMTestSpec("77777777-7777-4777-8777-777777777777", "master-1")
			if tc.owner != "" {
				record := clusterVMRecord{ClusterID: "cluster-1", VMID: vm.ID, HostID: tc.owner, State: "defined", Epoch: 1, Spec: vm}
				record.Spec.HostID = tc.owner
				if tc.starting {
					record.State, record.PendingStartOperationID = "starting", "create"
				}
				writeClusterVMRecord(t, s, record)
			}
			if tc.journal {
				journal, err := json.Marshal(map[string]any{
					"command": protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm},
					"result":  protocol.Result{OperationID: "create", Status: "needs_attention", Error: "interrupted"},
					"stage":   "allocating", "created_files": []string{"/srv/disk.qcow2"}, "disks": []string{"/srv/disk.qcow2"}, "targets": []string{"vda"},
				})
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, "create.json"), journal, 0600); err != nil {
					t.Fatal(err)
				}
			}
			finish, err := AdmitClusterVMExecution(context.Background(), s, protocol.Command{OperationID: "delete", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: vm.ID, ClusterID: "cluster-1", HostID: "master-1", DeleteDisks: tc.wipe}})
			if tc.refusal == "" && (err != nil || finish == nil) || tc.refusal != "" && (err == nil || !strings.Contains(err.Error(), tc.refusal)) {
				t.Fatalf("admission = %v, want %q", err, tc.refusal)
			}
		})
	}
}

// A creation that finishes between admission and the operations lock needs the ordinary admission.
func TestUncreatedVMDeleteFenceRefusesAFinishedCreation(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(s.dir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	vm := *clusterVMTestSpec("77777777-7777-4777-8777-777777777777", "master-1")
	for status, refusal := range map[string]string{"needs_attention": "", "succeeded": "has just finished"} {
		journal, err := json.Marshal(map[string]any{
			"command": protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm},
			"result":  protocol.Result{OperationID: "create", Status: status},
			"stage":   "defined", "disks": []string{"/srv/disk.qcow2"}, "targets": []string{"vda"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, "create.json"), journal, 0600); err != nil {
			t.Fatal(err)
		}
		if err := uncreatedVMDeleteFence(s, vm.ID); refusal == "" && err != nil || refusal != "" && (err == nil || !strings.Contains(err.Error(), refusal)) {
			t.Fatalf("%s creation: fence = %v, want %q", status, err, refusal)
		}
	}
}
