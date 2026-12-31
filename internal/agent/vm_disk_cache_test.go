// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const diskCacheVMID = "11111111-1111-4111-8111-111111111111"

// diskCacheLab is one host and its managed engine.
type diskCacheLab struct {
	s      *Store
	engine *vmhost.ManagedEngine
}

func newDiskCacheLab(t *testing.T) *diskCacheLab {
	t.Helper()
	lab := &diskCacheLab{s: peerStore(t, "host-1", "cluster-1")}
	lab.engine = vmhost.NewManaged(filepath.Join(lab.s.dir, vmhost.JournalDir))
	return lab
}

func (l *diskCacheLab) settle(t *testing.T, cmd protocol.Command) (protocol.Command, error) {
	t.Helper()
	err := settleVMDiskCache(l.engine, &cmd)
	return cmd, err
}

// seedVM records a defined VM on local storage whose disks carry the given cache modes.
func (l *diskCacheLab) seedVM(t *testing.T, caches ...string) protocol.VMCreateSpec {
	t.Helper()
	dir := t.TempDir()
	storage := protocol.StorageRegistration{ID: "repo-local", ClusterID: "cluster-1", HostID: "host-1", Name: "Local", Path: dir, Kind: protocol.StorageKindLocal}
	vm := *clusterVMTestSpec(diskCacheVMID, "host-1")
	vm.Disks, vm.Revision = nil, 0
	var paths []string
	for i, cache := range caches {
		vm.Disks = append(vm.Disks, protocol.VMDisk{StorageID: storage.ID, Name: "disk" + string(rune('a'+i)), SizeGiB: 1, Bus: "virtio", Thin: true, Cache: cache})
		paths = append(paths, filepath.Join(dir, "nex/vms", diskCacheVMID, "disk-"+string(rune('0'+i))+".qcow2"))
	}
	vm.Disks[0].BootOrder = 1
	seedAgentStorageAndVM(t, l.s, storage, vm, paths)
	return vm
}

func diskCaches(v *protocol.VMCreateSpec) []string {
	var out []string
	for _, d := range v.Disks {
		out = append(out, d.Cache)
	}
	return out
}

func diskCacheCreate(operationID string, caches ...string) protocol.Command {
	vm := clusterVMTestSpec(diskCacheVMID, "host-1")
	vm.Disks = nil
	for i, cache := range caches {
		vm.Disks = append(vm.Disks, protocol.VMDisk{StorageID: "repo-1", Name: "disk" + string(rune('a'+i)), SizeGiB: 1, Bus: "virtio", Cache: cache})
	}
	vm.Disks[0].BootOrder = 1
	return protocol.Command{OperationID: operationID, Kind: "vm-create", VM: vm}
}

func TestSettleVMDiskCacheDefaultsNewDisksToNone(t *testing.T) {
	lab := newDiskCacheLab(t)
	raw := diskCacheCreate("create-1", "", "writeback")
	settled, err := lab.settle(t, raw)
	if err != nil || !slices.Equal(diskCaches(settled.VM), []string{"none", "writeback"}) {
		t.Fatalf("create settled to %v, %v", diskCaches(settled.VM), err)
	}
	if raw.VM.Disks[0].Cache != "" {
		t.Fatal("settling rewrote the request the host journal keeps")
	}
}

func TestSettleVMDiskCacheKeepsStoredValueForOlderClients(t *testing.T) {
	lab := newDiskCacheLab(t)
	stored := lab.seedVM(t, "none", "writeback")
	edit := stored
	edit.Disks = slices.Clone(stored.Disks)
	edit.Disks[0].Cache, edit.Disks[1].Cache = "", ""
	edit.Revision, edit.Description = 1, "web front end"
	settled, err := lab.settle(t, protocol.Command{OperationID: "edit-older-client", Kind: "vm-update", VM: &edit})
	if err != nil || !slices.Equal(diskCaches(settled.VM), []string{"none", "writeback"}) {
		t.Fatalf("an edit without the field settled to %v, %v", diskCaches(settled.VM), err)
	}
	if changes, err := protocol.NeedsStop(stored, *settled.VM); err != nil || len(changes) != 0 {
		t.Fatalf("an edit without the field needs a stop for %v, %v", changes, err)
	}
}

// The host journal keeps the raw request, so a resubmission compares equal there; the engine
// compares the settled one, so the retry must settle as the first attempt did.
func TestRetriedCreateWithoutCacheReplays(t *testing.T) {
	lab := newDiskCacheLab(t)
	raw := diskCacheCreate("create-retried", "")
	first, err := lab.settle(t, raw)
	if err != nil || first.VM.Disks[0].Cache != "none" {
		t.Fatalf("first attempt = %v, %v", diskCaches(first.VM), err)
	}
	if !commandsEqualForReplay(&raw, &raw) {
		t.Fatal("the raw request no longer replays")
	}
	journal, err := json.Marshal(map[string]any{
		"command": first,
		"result":  protocol.Result{OperationID: first.OperationID, Status: "pending", ObservedAt: time.Now().UTC()},
		"stage":   "validating",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(filepath.Join(lab.s.dir, vmhost.JournalDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(lab.s.dir, vmhost.JournalDir, first.OperationID+".json"), journal, 0o600); err != nil {
		t.Fatal(err)
	}
	retry, err := lab.settle(t, raw)
	if err != nil || !reflect.DeepEqual(retry, first) {
		t.Fatalf("the retry settled to %v, %v; first attempt %v", diskCaches(retry.VM), err, diskCaches(first.VM))
	}
}

// A disk created before cache modes existed keeps no mode, so its domain keeps libvirt's default
// (the vmhost render writes no cache attribute for an empty mode).
func TestPreChangeVMKeepsItsDefinitionAfterAnUnrelatedEdit(t *testing.T) {
	lab := newDiskCacheLab(t)
	stored := lab.seedVM(t, "")
	edit := stored
	edit.Revision, edit.Description = 1, "renamed in the notes"
	settled, err := lab.settle(t, protocol.Command{OperationID: "edit-pre-change", Kind: "vm-update", VM: &edit})
	if err != nil || !slices.Equal(diskCaches(settled.VM), []string{""}) {
		t.Fatalf("an unrelated edit settled to %v, %v", diskCaches(settled.VM), err)
	}
}

func TestDetachedDiskAttachGetsNoCache(t *testing.T) {
	lab := newDiskCacheLab(t)
	stored := lab.seedVM(t, "")
	previous := inspectDetachedDiskForStorage
	inspectDetachedDiskForStorage = func(_ context.Context, st protocol.StorageRegistration, id, _ string) (vmhost.DetachedDiskInspection, error) {
		return vmhost.DetachedDiskInspection{Path: vmhost.DetachedDiskFilePath(st.Path, id), SizeGiB: 2, Thin: true}, nil
	}
	t.Cleanup(func() { inspectDetachedDiskForStorage = previous })
	attach := protocol.Command{OperationID: "attach-1", Kind: "vm-disk-attach", DiskAttach: &protocol.VMDiskAttachRequest{
		VMID: stored.ID, ClusterID: "cluster-1", HostID: "host-1", StorageID: "repo-local", DetachedID: "0123456789abcdef", Name: "extra", Bus: "virtio",
	}}
	update, err := ClusterVMDiskCommand(context.Background(), lab.s, attach)
	if err != nil {
		t.Fatal(err)
	}
	settled, err := lab.settle(t, update)
	if err != nil || !slices.Equal(diskCaches(settled.VM), []string{"", "none"}) {
		t.Fatalf("attach settled to %v, %v", diskCaches(settled.VM), err)
	}
}

func TestCloneKeepsAPreChangeDisksEmptyCache(t *testing.T) {
	source := *clusterVMTestSpec(diskCacheVMID, "host-1")
	source.Disks = []protocol.VMDisk{{StorageID: "repo-1", Name: "os", SizeGiB: 1, Bus: "virtio", BootOrder: 1}, {StorageID: "repo-1", Name: "data", SizeGiB: 1, Bus: "virtio", Cache: "writeback"}}
	copied, err := vmhost.BuildRestoreAsNewSpec(source, protocol.RestoreAsNewRequest{
		RepositoryID: "repo-1", RecoveryPointID: "point-1", NewVMID: "22222222-2222-4222-8222-222222222222", NewVMName: "Copy", StorageID: "repo-2",
	}, "cluster-1", "host-1")
	if err != nil || !slices.Equal(diskCaches(&copied), []string{"", "writeback"}) {
		t.Fatalf("a copy's disks = %v, %v", diskCaches(&copied), err)
	}
}

// Without the stored definition an update cannot tell its existing disks from new ones, so it
// is refused rather than giving every disk the default.
func TestSettleVMDiskCacheRefusesAnUpdateItCannotRead(t *testing.T) {
	lab := newDiskCacheLab(t)
	update := diskCacheCreate("edit-unreadable", "")
	update.Kind, update.VM.Revision = "vm-update", 1
	_, err := lab.settle(t, update)
	if err == nil || err.Error() != "This VM's saved settings can't be read on this host; try again." {
		t.Fatalf("an update without a readable definition = %v", err)
	}
}
