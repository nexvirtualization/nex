// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// releaseRetainedLab is a VM on local storage whose second revision detached an original disk.
type releaseRetainedLab struct {
	e              *ManagedEngine
	vm             protocol.VMCreateSpec
	live, original string
}

func newReleaseRetainedLab(t *testing.T, domstate string) releaseRetainedLab {
	t.Helper()
	storageRoot := t.TempDir()
	vm := managedTestVM()
	vmDir := filepath.Join(storageRoot, "nex/vms", vm.Folder)
	if err := os.MkdirAll(vmDir, 0700); err != nil {
		t.Fatal(err)
	}
	live, original := filepath.Join(vmDir, "live.qcow2"), filepath.Join(vmDir, "original.qcow2")
	for _, path := range []string{live, original} {
		if err := os.WriteFile(path, []byte("qcow2"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	previousReady := managedStorageReadyFn
	managedStorageReadyFn = func(_ context.Context, _ protocol.StorageRegistration, _ uint64) (storageAccess, error) {
		return storageAccess{Path: storageRoot, Total: 1 << 40, Available: 1 << 40}, nil
	}
	t.Cleanup(func() { managedStorageReadyFn = previousReady })
	t.Setenv("VMHOST_STATE", domstate)
	t.Setenv("VMHOST_VM_ID", vm.ID)
	fakeCommand(t, "virsh", `case "$3" in domstate) echo "$VMHOST_STATE";; list) printf '%s\n' "$VMHOST_VM_ID";; *) exit 2;; esac`)
	e := managedTestEngine(filepath.Join(t.TempDir(), "state"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	storage := protocol.StorageRegistration{ID: "s", ClusterID: vm.ClusterID, HostID: vm.HostID, Path: storageRoot, Kind: protocol.StorageKindLocal}
	first, second := vm, vm
	first.Revision, second.Revision = 0, 1
	for _, j := range []managedJournal{
		{Command: protocol.Command{OperationID: "storage-1", Kind: "storage-register", Storage: &storage}, Result: protocol.Result{Status: "succeeded"}, AppliedStorage: &storage},
		{Command: protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: &first}, Result: protocol.Result{Status: "succeeded"}, Stage: "defined",
			Disks: []string{original}, DiskChains: [][]string{{original}}, Targets: []string{"vda"}},
		{Command: protocol.Command{OperationID: "replace-1", Kind: "vm-update", VM: &second}, Result: protocol.Result{Status: "succeeded"}, Stage: "defined",
			Disks: []string{live}, DiskChains: [][]string{{live}}, Targets: []string{"vda"}, Retained: []string{original, live}},
	} {
		j.Result.OperationID = j.Command.OperationID
		if err := e.save(j); err != nil {
			t.Fatal(err)
		}
	}
	return releaseRetainedLab{e: e, vm: vm, live: live, original: original}
}

func (l releaseRetainedLab) release(t *testing.T, op, confirmation string) protocol.Result {
	t.Helper()
	r, err := l.e.Execute(context.Background(), protocol.Command{OperationID: op, Kind: "vm-release-retained",
		ReleaseRetained: &protocol.VMReleaseRetainedRequest{VMID: l.vm.ID, ClusterID: l.vm.ClusterID, HostID: l.vm.HostID, Confirmation: confirmation}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func fileExists(path string) bool { _, err := os.Lstat(path); return err == nil }

func TestReleaseRetainedOriginalsDeletesOnlyDetachedFiles(t *testing.T) {
	l := newReleaseRetainedLab(t, "shut off")
	// The VM lives on, so its lease file stays.
	lease, err := SanlockVMResourcePath(filepath.Dir(filepath.Dir(filepath.Dir(l.live))), l.vm.ID, "s")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(lease), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lease, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if !fileExists(lease) {
			t.Fatal("releasing retained originals removed the VM's lease file")
		}
	}()
	if r := l.release(t, "release-wrong-name", "other"); r.Status != "failed" || !strings.Contains(r.Error, "VM's name") || !fileExists(l.original) {
		t.Fatalf("wrong confirmation: %+v", r)
	}
	if r := l.release(t, "release-1", l.vm.Name); r.Status != "succeeded" {
		t.Fatalf("release failed: %+v", r)
	}
	if fileExists(l.original) || !fileExists(l.live) {
		t.Fatalf("original present=%v live present=%v", fileExists(l.original), fileExists(l.live))
	}
	if again := l.release(t, "release-1", l.vm.Name); again.Status != "succeeded" {
		t.Fatalf("replay of the same request changed: %+v", again)
	}
	if r := l.release(t, "release-2", l.vm.Name); r.Status != "succeeded" {
		t.Fatalf("a release with nothing left to remove = %+v", r)
	}
}

// A snapshot may still need a kept original, so the host refuses the release while one exists.
func TestReleaseRetainedRefusedWhileTheVMHasASnapshot(t *testing.T) {
	l := newReleaseRetainedLab(t, "shut off")
	command, snapshot, reservation := managedRecoveryEntryForTest(l.vm, "snapshot-1")
	if err := l.e.save(managedJournal{
		Command: command, Snapshot: &snapshot,
		Result: protocol.Result{OperationID: command.OperationID, Status: "succeeded"}, Stage: "defined",
		RecoveryReservation: &reservation, RecoveryStage: "completed", RecoveryOutcome: "completed", RecoverySettled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if r := l.release(t, "release-1", l.vm.Name); r.Status != "failed" || !strings.Contains(r.Error, "retained snapshots") || !fileExists(l.original) {
		t.Fatalf("release with a snapshot: %+v, original present=%v", r, fileExists(l.original))
	}
}

// A kept original removed outside Core is released like one that is there: the release
// succeeds and the VM is no longer reported with kept originals.
func TestReleaseRetainedClearsAnOriginalAlreadyGone(t *testing.T) {
	l := newReleaseRetainedLab(t, "shut off")
	if err := os.Remove(l.original); err != nil {
		t.Fatal(err)
	}
	if r := l.release(t, "release-gone", l.vm.Name); r.Status != "succeeded" {
		t.Fatalf("release of a removed original = %+v", r)
	}
	if got, _ := l.e.Applied(context.Background()); slices.Contains(got.RetainedOriginals, l.vm.ID) || !fileExists(l.live) {
		t.Fatalf("after the release: reported %v, live disk present %v", got.RetainedOriginals, fileExists(l.live))
	}
}

// The host reports a VM with kept originals until a release removes them, and never reports a
// VM whose only kept path is a disk it still runs on: the list must not ask about nothing.
func TestAppliedReportsRetainedOriginalsUntilReleased(t *testing.T) {
	l := newReleaseRetainedLab(t, "shut off")
	reported := func() bool {
		got, _ := l.e.Applied(context.Background())
		return slices.Contains(got.RetainedOriginals, l.vm.ID)
	}
	if !reported() {
		t.Fatal("kept original disk was not reported")
	}
	if r := l.release(t, "release-1", l.vm.Name); r.Status != "succeeded" {
		t.Fatalf("release failed: %+v", r)
	}
	if reported() {
		t.Fatal("released VM is still reported with kept originals")
	}

	live := newReleaseRetainedLab(t, "shut off")
	js, err := live.e.journals()
	if err != nil {
		t.Fatal(err)
	}
	for _, j := range js {
		if j.Command.OperationID == "replace-1" {
			j.Retained = []string{live.live}
			if err := live.e.save(j); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got, _ := live.e.Applied(context.Background()); len(got.RetainedOriginals) != 0 {
		t.Fatalf("a disk the VM still uses was reported as kept: %v", got.RetainedOriginals)
	}
}

func TestReleaseRetainedOriginalsRefusesRunningVM(t *testing.T) {
	l := newReleaseRetainedLab(t, "running")
	if r := l.release(t, "release-running", l.vm.Name); r.Status != "failed" || !strings.Contains(r.Error, "stop the VM") || !fileExists(l.original) {
		t.Fatalf("running VM: %+v", r)
	}
}

func (l releaseRetainedLab) delete(t *testing.T, op string, wipe bool) protocol.Result {
	t.Helper()
	r, err := l.e.Execute(context.Background(), protocol.Command{OperationID: op, Kind: "vm-delete",
		Delete: &protocol.VMDeleteRequest{VMID: l.vm.ID, ClusterID: l.vm.ClusterID, HostID: l.vm.HostID, DeleteDisks: wipe}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// Release enforces the VM's cluster and host and refuses while a change of the VM is unfinished,
// as delete does, rather than relying on the cluster's admission alone.
func TestReleaseRetainedRefusesForeignRequestAndUnresolvedChange(t *testing.T) {
	l := newReleaseRetainedLab(t, "shut off")
	foreign := protocol.Command{OperationID: "release-foreign", Kind: "vm-release-retained",
		ReleaseRetained: &protocol.VMReleaseRetainedRequest{VMID: l.vm.ID, ClusterID: l.vm.ClusterID, HostID: "other-host", Confirmation: l.vm.Name}}
	if r, err := l.e.Execute(context.Background(), foreign, nil); err != nil || r.Status != "failed" || !strings.Contains(r.Error, "cluster or host") || !fileExists(l.original) {
		t.Fatalf("foreign host release: %+v %v", r, err)
	}
	pending := l.vm
	pending.Revision = 2
	if err := l.e.save(managedJournal{Command: protocol.Command{OperationID: "edit-pending", Kind: "vm-update", VM: &pending},
		Result: protocol.Result{OperationID: "edit-pending", Status: "needs_attention"}, Stage: "defining"}); err != nil {
		t.Fatal(err)
	}
	if r := l.release(t, "release-blocked", l.vm.Name); r.Status != "failed" || !strings.Contains(r.Error, "is unfinished") || !fileExists(l.original) {
		t.Fatalf("release beside an unfinished edit: %+v", r)
	}
}

func TestRetainedOnlyRepositoryReleaseIsBoundToProducerAndResource(t *testing.T) {
	vm := managedTestVM()
	vm.Disks[0].StorageID = "current"
	store := protocol.StorageRegistration{ID: "original", Kind: protocol.StorageKindLocal, Path: t.TempDir()}
	path := filepath.Join(store.Path, "nex/vms", vm.Folder, "original.qcow2")
	producer := func(id string, revision int) managedJournal {
		v := vm
		v.Revision = revision
		j := managedJournal{Command: protocol.Command{OperationID: id, Kind: "vm-update", VM: &v},
			Result: protocol.Result{Status: "succeeded"}}
		j.Retained = []string{path}
		return j
	}
	release := func(id, producer string) managedJournal {
		return managedJournal{Command: protocol.Command{OperationID: id, Kind: "vm-release-retained",
			ReleaseRetained: &protocol.VMReleaseRetainedRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Confirmation: vm.Name}},
			Result: protocol.Result{Status: "succeeded"}, RetainedReleaseProducers: []string{producer}, Retained: []string{path}}
	}
	js := append(lvmTestJournals(store), producer("retain-old", 1), release("release-old", "retain-old"))
	scannedStorageMonitor(t, storageProjection(js)[store.ID])
	if err := storageDetachRefusal(js, store.ID); err != nil {
		t.Fatalf("old bound release did not clear its own dependency: %v", err)
	}
	js = append(js, producer("retain-reused", 2))
	if err := storageDetachRefusal(js, store.ID); err == nil {
		t.Fatal("old path receipt cleared a reused resource's later repository dependency")
	}
	js = append(js, release("release-old-replay", "retain-old"))
	if err := storageDetachRefusal(js, store.ID); err == nil {
		t.Fatal("redelivering an old receipt cleared later ownership")
	}
	js = append(js, release("release-reused", "retain-reused"))
	if err := storageDetachRefusal(js, store.ID); err != nil {
		t.Fatalf("new producer's exact release did not clear retained-only repository: %v", err)
	}
}

// The detach check runs under the operations lock, so it reads the storage monitor's last scan and
// never the share: a server that stops answering after that scan cannot hold the lock. Without a
// complete scan it fails closed for a VM's ISO.
func TestStorageDetachReadsTheMonitorsScanNotTheShare(t *testing.T) {
	vm := managedTestVM()
	vm.Disks[0].StorageID = "current"
	store := protocol.StorageRegistration{ID: "original", Kind: protocol.StorageKindLocal, Path: t.TempDir()}
	js := append(lvmTestJournals(store), managedJournal{Command: protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm},
		Result: protocol.Result{Status: "succeeded"}})
	previous := mediaMonitor.Swap(nil)
	t.Cleanup(func() { mediaMonitor.Store(previous) })
	if err := storageDetachRefusal(js, store.ID); err == nil || !strings.Contains(err.Error(), "storage scan unavailable") {
		t.Fatalf("a detach with no scan of the repository did not fail closed: %v", err)
	}
	scannedStorageMonitor(t, storageProjection(js)[store.ID])
	if err := os.Chmod(store.Path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(store.Path, 0o755) })
	if err := storageDetachRefusal(js, store.ID); err != nil {
		t.Fatalf("the detach check read the share instead of the monitor's scan: %v", err)
	}
}

// An ISO found past the monitor's last scan, as a VM attaches one copied in after it, makes that
// scan stale: the detach check must not read it as proof the repository holds no ISO in use.
func TestAnISOFoundPastTheScanKeepsItsRepositoryAttached(t *testing.T) {
	store := protocol.StorageRegistration{ID: "original", Kind: protocol.StorageKindLocal, Path: t.TempDir()}
	js := lvmTestJournals(store)
	scannedStorageMonitor(t, storageProjection(js)[store.ID])
	writeTestISO(t, filepath.Join(store.Path, "nex", "iso", "new.iso"))
	vm := managedTestVM()
	vm.Disks[0].StorageID = "current"
	vm.MediaID = protocol.MediaIDForFile(store.ID, "nex/iso/new.iso")
	if _, _, _, err := resolveMediaPath(context.Background(), js, vm.MediaID); err != nil {
		t.Fatalf("the new ISO did not resolve: %v", err)
	}
	js = append(js, managedJournal{Command: protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, Result: protocol.Result{Status: "succeeded"}})
	if err := storageDetachRefusal(js, store.ID); err == nil {
		t.Fatal("the repository detached under a VM's ISO newer than the last scan")
	}
}

// A scan already running can miss an ISO a VM attaches from the last scan's cache (the file
// briefly renamed, say), so resolving an ISO for use marks the repository's scan incomplete even
// on a cache hit.
func TestResolvingAnISOFromTheCacheMarksItsScanIncomplete(t *testing.T) {
	store := protocol.StorageRegistration{ID: "original", Kind: protocol.StorageKindLocal, Path: t.TempDir()}
	writeTestISO(t, filepath.Join(store.Path, "nex", "iso", "cached.iso"))
	js := lvmTestJournals(store)
	repo := storageProjection(js)[store.ID]
	mon := scannedStorageMonitor(t, repo)
	id := protocol.MediaIDForFile(store.ID, "nex/iso/cached.iso")
	if cached, _ := mon.Media([]protocol.StorageRegistration{repo}); len(cached) != 1 || cached[0].ID != id {
		t.Fatalf("the scan did not list the ISO: %+v", cached)
	}
	if _, _, _, err := resolveMediaPath(context.Background(), js, id); err != nil {
		t.Fatal(err)
	}
	if _, scanned := mon.Media([]protocol.StorageRegistration{repo}); len(scanned) != 0 {
		t.Fatalf("a cache hit left the repository's scan complete: %v", scanned)
	}
}
