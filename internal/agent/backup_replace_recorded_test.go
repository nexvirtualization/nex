// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestRestoreReplaceRecordedAdapters(t *testing.T) {
	stubRestoreNativeNetwork(t)
	h := newReplaceTestHost(t, "shut off")
	n := protocol.NetworkRegistration{ID: "lan", Name: "LAN", ClusterID: h.s.State.ClusterID, HostID: h.s.State.HostID, Kind: "bridge", Source: "br0"}
	writeAppliedClusterNetwork(t, h.s, n)
	nic := protocol.VMNIC{ID: "11111111-aaaa-4111-8111-111111111111", Model: "virtio", MAC: "52:54:00:00:00:01", MTU: 1400, NetworkID: n.ID, DisableRXChecksumOffload: true}
	held := protocol.VMNIC{ID: "22222222-bbbb-4222-8222-222222222222", Model: "e1000", MAC: "52:54:00:00:00:02", NetworkID: n.ID}
	h.vm.NICs = []protocol.VMNIC{nic}
	h.vm.NICs[0].MTU = 1500
	writeSnapshotTestVMJournalWithDisk(t, h.s, h.vm, filepath.Join(t.TempDir(), "vda.qcow2"))
	other := clusterVMTestSpec("22222222-2222-4222-8222-222222222222", "host-b")
	other.Name = "Other"
	other.NICs = []protocol.VMNIC{held}
	if err := saveClusterVMs(h.s, clusterVMState{VMs: map[string]clusterVMRecord{other.ID: {ClusterID: other.ClusterID, HostID: other.HostID, VMID: other.ID, Spec: *other}}}); err != nil {
		t.Fatal(err)
	}
	editPointManifest(t, h.s, "repo-1", "point-1", func(m *protocol.BackupManifest) {
		captured, err := m.Spec()
		if err != nil {
			t.Fatal(err)
		}
		captured.NICs = []protocol.VMNIC{nic, held, {NetworkID: "gone", Model: "virtio", MAC: "52:54:00:00:00:03"}}
		m.CapturedSpec, err = json.Marshal(captured)
		if err != nil {
			t.Fatal(err)
		}
		m.SpecSHA256 = sha256Hex(m.CapturedSpec)
	})
	h.defineErr = errors.New("try again")
	if result := h.run(t); result.Status != "needs_attention" {
		t.Fatalf("definition: %+v", result)
	}
	admitted := h.admitted(t)
	if len(admitted.NICs) != 2 || admitted.NICs[0] != nic || admitted.NICs[1].ID != held.ID || admitted.NICs[1].MAC == held.MAC || admitted.NICs[1].MAC == "" {
		t.Fatalf("replaced adapters: %+v", admitted.NICs)
	}
	h.defineErr = nil
	result, err := reconcileRestoreReplaceAttention(t.Context(), h.s.dir, h.s.State, h.cmd)
	if err != nil || result.Status != "succeeded" || result.Error != "" || h.writes != 1 || !slices.Equal(h.admitted(t).NICs, admitted.NICs) {
		t.Fatalf("retry: %+v, %v", result, err)
	}
	run, err := loadClusterBackupRun(h.s, h.cmd.OperationID)
	if err != nil || run.Error != "" {
		t.Fatalf("run: %+v, %v", run, err)
	}
	for _, code := range []string{"mac_taken", "network_unmatched"} {
		if !slices.ContainsFunc(run.Advisories, func(a protocol.BackupAdvisory) bool { return a.Code == code }) {
			t.Fatalf("missing %s: %+v", code, run.Advisories)
		}
	}
}

func TestRestoreReplaceNetworkMap(t *testing.T) {
	stubRestoreNativeNetwork(t)
	h := newReplaceTestHost(t, "shut off")
	writeAppliedClusterNetwork(t, h.s, protocol.NetworkRegistration{ID: "lan", Name: "LAN", ClusterID: h.s.State.ClusterID, HostID: h.s.State.HostID, Kind: "bridge", Source: "br0"})
	captured := *h.vm
	captured.Name = "Old name"
	captured.NICs = []protocol.VMNIC{{Model: "virtio", MAC: "52:54:00:01:02:03", NetworkID: "old"}}
	req := *h.cmd.RestoreReplace
	req.NetworkMap = protocol.RestoreNetworkMap{"old": {NetworkID: "lan"}}
	engine := vmhost.NewManaged(filepath.Join(h.s.dir, vmhost.JournalDir))
	next, adapters, notes, err := prepareRestoreReplace(t.Context(), h.s, engine, *h.vm, captured, protocol.BackupManifest{References: &protocol.BackupReferences{}}, req)
	if err != nil || next.Name != h.vm.Name || next.ID != h.vm.ID || len(next.NICs) != 1 || next.NICs[0].NetworkID != "lan" || len(adapters) != 1 || adapters[0].Match != "mapped" || !slices.ContainsFunc(notes, func(a protocol.BackupAdvisory) bool { return a.Code == "network_mapped" }) {
		t.Fatalf("mapping: %+v, %+v, %+v, %v", next, adapters, notes, err)
	}
	req.NetworkMap["old"] = protocol.RestoreNetworkMapping{NetworkID: "lan", Skip: true}
	if req.Valid() == nil {
		t.Fatal("accepted both a network and skip")
	}
}

func TestRestoreReplaceDropsNetworkThatDisappearsWhileWriting(t *testing.T) {
	stubRestoreNativeNetwork(t)
	h := newReplaceTestHost(t, "shut off")
	n := protocol.NetworkRegistration{ID: "lan", Name: "LAN", ClusterID: h.s.State.ClusterID, HostID: h.s.State.HostID, Kind: "bridge", Source: "nex-rest-absent"}
	writeAppliedClusterNetwork(t, h.s, n)
	editPointManifest(t, h.s, "repo-1", "point-1", func(m *protocol.BackupManifest) {
		captured, err := m.Spec()
		if err != nil {
			t.Fatal(err)
		}
		captured.NICs = []protocol.VMNIC{{NetworkID: n.ID, Model: "virtio", MAC: "52:54:00:00:00:01"}}
		m.CapturedSpec, err = json.Marshal(captured)
		if err != nil {
			t.Fatal(err)
		}
		m.SpecSHA256 = sha256Hex(m.CapturedSpec)
	})
	write := restoreWrite
	restoreWrite = func(engine *vmhost.ManagedEngine, ctx context.Context, operationID string, spec protocol.VMCreateSpec, source vmhost.RestoreSource) (vmhost.RestoreOutputs, error) {
		if len(spec.NICs) != 1 || spec.NICs[0].NetworkID != n.ID {
			t.Fatalf("network unavailable before writing: %+v", spec.NICs)
		}
		restoreNativeNetwork = vmhost.CheckRestoreNetwork
		return write(engine, ctx, operationID, spec, source)
	}
	if result := h.run(t); result.Status != "succeeded" || len(h.defines) != 1 {
		t.Fatalf("restore: %+v", result)
	}
	run, err := loadClusterBackupRun(h.s, h.cmd.OperationID)
	if err != nil || len(h.admitted(t).NICs) != 0 || !slices.ContainsFunc(run.Advisories, func(note protocol.BackupAdvisory) bool { return note.Code == "network_unavailable" }) {
		t.Fatalf("restore did not drop the unavailable network: %+v, %v", run, err)
	}
}
