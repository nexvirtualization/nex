// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// fakeMigrateCopy is the lab's disk-transfer data plane: what each host was asked to do for a
// copy and how far the copy has got. The data plane itself is tested in disk_transfer_test.go.
type fakeMigrateCopy struct {
	// layers is the number of layers in each copied disk's chain; zero is one.
	layers        int
	localFirmware bool
	// running is how many status readings still answer running once the send started.
	running int
	// targets are the storages each host offers; a host without an entry offers one.
	targets  map[string][]vmhost.MigrationStorage
	reserved map[string][]diskTransferFile // "host:transfer"
	sent     map[string]int                // transfer -> readings left before it is done
	complete map[string]bool

	reserves, sends      int
	lastReserved         []diskTransferFile
	lastKept             []string
	lastReserveExpiresAt time.Time
	sourceDeleted        []string
	targetDeleted        []string
	installed            []string
	precreated           []string
	migrated             *clusterVMCopy
	dependencies         []protocol.ClusterVMSnapshotDependencies
	releasedFirmware     []string
	// installedCopies are the paths the target built snapshot firmware copies at; installFails is
	// why it cannot.
	installedCopies []string
	installFails    error
}

func (c *fakeMigrateCopy) init() {
	if c.reserved == nil {
		c.reserved, c.sent, c.complete = map[string][]diskTransferFile{}, map[string]int{}, map[string]bool{}
	}
}

func labCopyStorage(id string, free uint64) vmhost.MigrationStorage {
	return vmhost.MigrationStorage{Registration: protocol.StorageRegistration{ID: id, Name: "Storage " + id, Kind: protocol.StorageKindLocal, Path: "/srv/" + id}, FreeBytes: free}
}

func (f *fakeMigrateLibvirt) disks(_ context.Context, s *Store, step clusterVMMigrateStep) (clusterVMMigrateDisks, error) {
	if err := f.step(s, step.Step); err != nil {
		return clusterVMMigrateDisks{}, err
	}
	host, id := s.State.HostID, step.Copy.TransferID
	f.mu.Lock()
	defer f.mu.Unlock()
	c := &f.copy
	c.init()
	var reply clusterVMMigrateDisks
	switch step.Step {
	case "disk-sizes":
		for _, disk := range step.Copy.Disks {
			source := vmhost.MigrationDiskSource{
				Index: disk.Index, VirtualBytes: 10 << 30,
				Storage: protocol.StorageRegistration{ID: step.Spec.Disks[disk.Index].StorageID, Name: "Source disks", Kind: protocol.StorageKindLocal, Path: "/srv/source"},
			}
			for k := range max(c.layers, 1) {
				path := fmt.Sprintf("/srv/source/nex/vms/%s/disk-%d.qcow2", step.Spec.Folder, disk.Index)
				if k > 0 {
					path = fmt.Sprintf("/srv/source/nex/vms/%s/disk-%d.layer-%d.qcow2", step.Spec.Folder, disk.Index, k)
				}
				source.Layers = append(source.Layers, vmhost.MigrationDiskLayer{Path: path, Bytes: 1 << 30})
			}
			reply.Sources = append(reply.Sources, source)
		}
		if reply.LocalFirmware = c.localFirmware; c.localFirmware {
			reply.FirmwareFiles = []string{"/srv/source/nex/vms/" + step.Spec.Folder + "/nvram.fd"}
			if id != "" {
				reply.Firmware = []protocol.BackupFirmwareArtifact{{Kind: "nvram", Filename: "nvram", SHA256: strings.Repeat("a", 64), Size: 540672}}
			}
		}
		for _, extra := range step.Copy.Extras {
			reply.Extras = append(reply.Extras, vmhost.MigrationExtra{Path: extra.Path, Bytes: 540672})
		}
	case "disk-targets":
		reply.Targets = c.targets[host]
		if reply.Targets == nil {
			reply.Targets = []vmhost.MigrationStorage{labCopyStorage("local-t1", 100<<30)}
		}
	case "disk-reserve":
		c.reserves++
		c.reserved[host+":"+id] = slices.Clone(step.Copy.Files)
		c.lastReserved, c.lastKept, c.lastReserveExpiresAt = slices.Clone(step.Copy.Files), slices.Clone(step.Copy.Kept), step.ExpiresAt
		reply.Token, reply.Files = "token", slices.Clone(step.Copy.Files)
	case "disk-send":
		c.sends++
		if _, ok := c.sent[id]; !ok {
			c.sent[id] = c.running
		}
	case "disk-status":
		left, ok := c.sent[id]
		switch {
		case !ok:
		case left > 0:
			c.sent[id] = left - 1
			reply.Progress = &diskTransferProgress{State: "running", Bytes: 1 << 30, Total: 4 << 30}
		default:
			c.complete[id] = true
			reply.Progress = &diskTransferProgress{State: "done", Bytes: 4 << 30, Total: 4 << 30}
		}
	case "disk-abort":
		delete(c.sent, id)
	case "disk-install":
		if c.installFails != nil {
			return reply, c.installFails
		}
		reply.Manifests = map[string]vmhost.SnapshotFirmwareManifest{}
		for _, extra := range step.Copy.Extras {
			reply.Manifests[extra.Target] = vmhost.SnapshotFirmwareManifest{Exists: true, SHA256: strings.Repeat("b", 64)}
			c.installedCopies = append(c.installedCopies, extra.Target)
		}
	case "disk-finish":
		delete(c.reserved, host+":"+id)
	}
	return reply, nil
}

// forget is a source that lost its sender job, as a restart of its Core does.
func (f *fakeMigrateLibvirt) forgetSend() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.copy.sent = map[string]int{}
}

// copyImported is what a target checks before it takes copied disks: every file arrived, and
// the layout it is given names the copied heads.
func (f *fakeMigrateLibvirt) copyImported(s *Store, step clusterVMMigrateStep) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := &f.copy
	c.init()
	if len(step.Copy.Files) != 0 && !c.complete[step.Copy.TransferID] {
		return errors.New("the disks are still being copied to this host")
	}
	for _, disk := range step.Copy.Disks {
		if step.Layout.Disks[disk.Index] != disk.TargetChain[0] || !slices.Equal(step.Layout.DiskChains[disk.Index], disk.TargetChain) {
			return errors.New("the layout does not name the copied disk " + disk.TargetChain[0])
		}
		if step.Live {
			c.precreated = append(c.precreated, disk.TargetChain[0])
		}
	}
	if step.Copy.LocalFirmware {
		c.installed = append(c.installed, s.State.HostID)
	}
	return nil
}

func (f *fakeMigrateLibvirt) copyReleased(s *Store, step clusterVMMigrateStep) {
	if step.Copy != nil {
		f.mu.Lock()
		f.copy.sourceDeleted = append(f.copy.sourceDeleted, s.State.HostID)
		f.copy.releasedFirmware = step.Copy.SourceFirmware
		f.mu.Unlock()
	}
}

func (f *fakeMigrateLibvirt) copyAborted(s *Store, step clusterVMMigrateStep) {
	if step.Copy != nil {
		f.mu.Lock()
		f.copy.init()
		f.copy.targetDeleted = append(f.copy.targetDeleted, s.State.HostID)
		delete(f.copy.reserved, s.State.HostID+":"+step.Copy.TransferID)
		delete(f.copy.complete, step.Copy.TransferID)
		f.mu.Unlock()
	}
}

// newCopyLab is a migrateLab whose VM keeps its first disk on storage only its owner holds.
func newCopyLab(t *testing.T, owner, state string) *migrateLab {
	t.Helper()
	l := newMigrateLab(t, owner, state)
	setAgentSeam(t, &clusterVMCopyPollWindow, 0)
	record := l.record()
	record.Spec.Disks[0].StorageID = "local-1"
	writeClusterVMRecord(t, l.master, record)
	return l
}

func indexOfCall(calls []string, call string) int { return slices.Index(calls, call) }

// The target checks the repositories the disks are copied to before anything is, so it is told them.
func TestClusterVMMigrateAdmitNamesTheCopiedDisks(t *testing.T) {
	l := newCopyLab(t, "master-1", "stopped")
	down := l.intercept.Load().(func(string, *http.Request))
	var admitted atomic.Pointer[clusterVMMigrateStep]
	l.intercept.Store(func(host string, r *http.Request) {
		down(host, r)
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		var step clusterVMMigrateStep
		if json.Unmarshal(body, &step) == nil && step.Step == "admit" {
			admitted.Store(&step)
		}
	})
	if result := l.move("move-1", "member-1"); result.Status != "succeeded" {
		t.Fatalf("move = %+v", result)
	}
	if step := admitted.Load(); step == nil || !slices.Equal(clusterVMCopyTargetIDs(step.Copy), []string{"local-t1"}) {
		t.Fatalf("admission = %+v", step)
	}
}

func TestClusterVMMigrateCopiesTheLocalDisksOfAStoppedVM(t *testing.T) {
	l := newCopyLab(t, "master-1", "stopped")
	l.libvirt.copy.layers = 3
	l.libvirt.during = func(host, step string) {
		record := l.record()
		switch {
		case step == "disk-reserve" && (record.PendingMigration == nil || record.PendingMigration.Copy == nil || record.PendingMigration.Stage != clusterVMMigrateCopyDisks):
			t.Errorf("a host was asked to reserve before the plan was recorded: %+v", record.PendingMigration)
		case step == "release" && host == "master-1" && record.HostID != "member-1":
			t.Error("the source deleted its copies before the cutover was recorded")
		}
	}
	result := l.move("move-1", "member-1")
	if result.Status != "succeeded" {
		t.Fatalf("move = %+v", result)
	}
	record := l.record()
	head := "/srv/local-t1/nex/vms/" + labVMAFolder + "/disk-0.qcow2"
	if record.HostID != "member-1" || record.PendingMigration != nil || record.Spec.Disks[0].StorageID != "local-t1" ||
		record.Layout == nil || record.Layout.Disks[0] != head || len(record.Layout.DiskChains[0]) != 3 {
		t.Fatalf("record after the move = %+v layout %+v", record, record.Layout)
	}
	c := &l.libvirt.copy
	if c.reserves != 1 || c.sends != 1 || !slices.Equal(c.sourceDeleted, []string{"master-1"}) || len(c.targetDeleted) != 0 || len(c.lastReserved) != 3 {
		t.Fatalf("copy = reserves %d sends %d source deleted %v target deleted %v files %d", c.reserves, c.sends, c.sourceDeleted, c.targetDeleted, len(c.lastReserved))
	}
	// Every layer travels, each backed by the next on the target.
	if first := c.lastReserved[0]; first.Source != "/srv/source/nex/vms/"+labVMAFolder+"/disk-0.qcow2" || first.Target != head ||
		first.BackingTarget != "/srv/local-t1/nex/vms/"+labVMAFolder+"/disk-0.layer-1.qcow2" || c.lastReserved[2].BackingTarget != "" {
		t.Fatalf("files = %+v", c.lastReserved)
	}
	calls := l.libvirt.calls
	// The first disk-status is the probe that tells a resumed copy (the source still has its job)
	// from a new one; the status that ends the stage comes after the send, before the import.
	order := []string{"master-1:disk-sizes", "member-1:disk-targets", "master-1:disk-status", "member-1:disk-reserve", "master-1:disk-send", "member-1:import", "master-1:release", "member-1:disk-finish"}
	for i := 1; i < len(order); i++ {
		if indexOfCall(calls, order[i-1]) < 0 || indexOfCall(calls, order[i]) < 0 || indexOfCall(calls, order[i-1]) > indexOfCall(calls, order[i]) {
			t.Fatalf("%s did not precede %s in %v", order[i-1], order[i], calls)
		}
	}
	lastStatus := -1
	for i, call := range calls {
		if call == "master-1:disk-status" {
			lastStatus = i
		}
	}
	if lastStatus < indexOfCall(calls, "master-1:disk-send") || lastStatus > indexOfCall(calls, "member-1:import") {
		t.Fatalf("the copy was not confirmed done between the send and the import: %v", calls)
	}
}

func TestClusterVMMigrateCopiesOnlyTheDisksTheTargetCannotReach(t *testing.T) {
	l := newCopyLab(t, "master-1", "stopped")
	record := l.record()
	record.Spec.Disks = []protocol.VMDisk{{StorageID: "repo-1", Name: "system", SizeGiB: 1, Bus: "virtio", BootOrder: 1}, {StorageID: "local-1", Name: "data", SizeGiB: 1, Bus: "virtio"}}
	writeClusterVMRecord(t, l.master, record)
	if result := l.move("move-1", "member-1"); result.Status != "succeeded" {
		t.Fatalf("move = %+v", result)
	}
	record = l.record()
	shared := "/nex/vms/" + labVMAFolder + "/disk-0.qcow2"
	if record.Spec.Disks[0].StorageID != "repo-1" || record.Spec.Disks[1].StorageID != "local-t1" ||
		!strings.HasSuffix(record.Layout.Disks[0], shared) || strings.Contains(record.Layout.Disks[0], "local-t1") ||
		record.Layout.Disks[1] != "/srv/local-t1/nex/vms/"+labVMAFolder+"/disk-1.qcow2" {
		t.Fatalf("mixed move record = %+v layout %+v", record.Spec.Disks, record.Layout.Disks)
	}
	if len(l.libvirt.copy.lastReserved) != 1 {
		t.Fatalf("files = %+v, want only the local disk", l.libvirt.copy.lastReserved)
	}
	// The folder of the disk left in place is named to the reservation, which writes beside it.
	if want := []string{filepath.Dir(record.Layout.Disks[0])}; !slices.Equal(l.libvirt.copy.lastKept, want) {
		t.Fatalf("kept folders = %q, want %q", l.libvirt.copy.lastKept, want)
	}
}

func TestClusterVMMigrateUndoesACopyThatFailsBeforeCutover(t *testing.T) {
	l := newCopyLab(t, "master-1", "stopped")
	l.libvirt.fail["member-1:import"] = errors.New("target refused the VM")
	result := l.move("move-1", "member-1")
	if result.Status != "failed" || !strings.Contains(result.Error, "target refused the VM") {
		t.Fatalf("move = %+v", result)
	}
	record, c := l.record(), &l.libvirt.copy
	if record.HostID != "master-1" || record.PendingMigration != nil || record.Spec.Disks[0].StorageID != "local-1" || l.libvirt.state("master-1", labVMA) != "shut off" {
		t.Fatalf("a failed copy changed the source: %+v", record)
	}
	if !slices.Equal(c.targetDeleted, []string{"member-1"}) || len(c.sourceDeleted) != 0 || len(c.reserved) != 0 || l.libvirt.called("master-1:disk-abort") == 0 {
		t.Fatalf("copy cleanup: target deleted %v source deleted %v reserved %v calls %v", c.targetDeleted, c.sourceDeleted, c.reserved, l.libvirt.calls)
	}
}

func TestClusterVMMigrateRefusedReservationLeavesTheSourceAlone(t *testing.T) {
	l := newCopyLab(t, "master-1", "stopped")
	l.libvirt.fail["member-1:disk-reserve"] = errors.New("the storage is full")
	result := l.move("move-1", "member-1")
	if result.Status != "failed" || !strings.Contains(result.Error, "the storage is full") {
		t.Fatalf("move = %+v", result)
	}
	if record := l.record(); record.HostID != "master-1" || record.PendingMigration != nil || len(l.libvirt.copy.sourceDeleted) != 0 || l.libvirt.called("master-1:disk-send") != 0 {
		t.Fatalf("a refused reservation = %+v", record)
	}
}

// The plan and the transfer survive a master restart: a drive that finds the source still
// sending only watches it.
func TestClusterVMMigrateResumesACopyAfterAMasterRestart(t *testing.T) {
	l := newCopyLab(t, "master-1", "stopped")
	l.libvirt.copy.running = 2
	result := l.move("move-1", "member-1")
	if result.Status != "running" || !strings.Contains(result.Error, "copying the disks of VM "+labVMA) {
		t.Fatalf("first drive = %+v", result)
	}
	if record := l.record(); record.PendingMigration == nil || record.PendingMigration.Stage != clusterVMMigrateCopyDisks {
		t.Fatalf("the copy is not recorded: %+v", record.PendingMigration)
	}
	l.reconcile()
	if l.record().HostID != "master-1" {
		t.Fatal("the VM moved before its disks arrived")
	}
	l.reconcile()
	if record := l.record(); record.HostID != "member-1" || record.PendingMigration != nil {
		t.Fatalf("record after the copy finished = %+v", record)
	}
	if c := l.libvirt.copy; c.reserves != 1 || c.sends != 1 {
		t.Fatalf("the transfer was started again: reserves %d sends %d", c.reserves, c.sends)
	}
}

func TestClusterVMMigrateRestartsASenderThatLostItsJob(t *testing.T) {
	l := newCopyLab(t, "master-1", "stopped")
	l.libvirt.copy.running = 1
	if result := l.move("move-1", "member-1"); result.Status != "running" {
		t.Fatalf("first drive = %+v", result)
	}
	l.libvirt.forgetSend()
	l.reconcile()
	l.reconcile()
	if record := l.record(); record.HostID != "member-1" || record.PendingMigration != nil {
		t.Fatalf("record = %+v", record)
	}
	if c := l.libvirt.copy; c.reserves != 2 || c.sends != 2 {
		t.Fatalf("reserves %d sends %d, want the reservation renewed and the send resumed", c.reserves, c.sends)
	}
}

func TestClusterVMMigrateLiveCopiesBackingLayersThenTheActiveLayer(t *testing.T) {
	l := newCopyLab(t, "master-1", "running")
	l.libvirt.copy.layers = 2
	result := l.move("move-1", "member-1")
	if result.Status != "succeeded" {
		t.Fatalf("move = %+v", result)
	}
	c := &l.libvirt.copy
	if len(c.lastReserved) != 1 || !strings.HasSuffix(c.lastReserved[0].Source, "disk-0.layer-1.qcow2") {
		t.Fatalf("a live move sends only the read-only layers: %+v", c.lastReserved)
	}
	head := "/srv/local-t1/nex/vms/" + labVMAFolder + "/disk-0.qcow2"
	if !slices.Equal(c.precreated, []string{head}) || c.migrated == nil || len(c.migrated.Disks) != 1 || c.migrated.Disks[0].Device != "vda" {
		t.Fatalf("precreated %v migrate copy %+v", c.precreated, c.migrated)
	}
	if !slices.Equal(c.sourceDeleted, []string{"master-1"}) || l.record().HostID != "member-1" {
		t.Fatalf("source deleted %v record %+v", c.sourceDeleted, l.record())
	}
}

func TestClusterVMMigrateInstallsHostLocalFirmwareOnTheTarget(t *testing.T) {
	l := newCopyLab(t, "master-1", "stopped")
	l.libvirt.copy.localFirmware = true
	if result := l.move("move-1", "member-1"); result.Status != "succeeded" {
		t.Fatalf("move = %+v", result)
	}
	c := &l.libvirt.copy
	if !slices.Equal(c.installed, []string{"member-1"}) || len(c.lastReserved) != 2 || c.lastReserved[1].Format != "raw" {
		t.Fatalf("installed %v files %+v", c.installed, c.lastReserved)
	}
	if layout := l.record().Layout; layout == nil || !layout.LocalFirmware || layout.NVRAM != "" || layout.TPM != "" {
		t.Fatalf("layout = %+v", layout)
	}
	// The variable store the source kept in the VM's directory is deleted with its disks.
	if want := []string{"/srv/source/nex/vms/" + labVMAFolder + "/nvram.fd"}; !slices.Equal(c.releasedFirmware, want) {
		t.Fatalf("source firmware files released = %v, want %v", c.releasedFirmware, want)
	}
}

func TestClusterVMMigrateRefusesDisksNoStorageOfTheTargetCanHold(t *testing.T) {
	l := newCopyLab(t, "master-1", "stopped")
	l.libvirt.copy.targets = map[string][]vmhost.MigrationStorage{"member-1": {labCopyStorage("local-t1", 1<<20)}}
	result := l.move("move-1", "member-1")
	if result.Status != "failed" || !strings.Contains(result.Error, "has no storage that can hold") {
		t.Fatalf("move = %+v", result)
	}
	if l.record().PendingMigration != nil || l.libvirt.called("member-1:disk-reserve") != 0 {
		t.Fatal("the move went on without room")
	}
}

func TestClusterVMMigrateHonoursTheOperatorsStorageChoice(t *testing.T) {
	both := []vmhost.MigrationStorage{labCopyStorage("local-t1", 100<<30), labCopyStorage("local-t2", 50<<30)}
	for _, tc := range []struct{ name, choice, want, refusal string }{
		{name: "default", want: "local-t1"},
		{name: "chosen", choice: "local-t2", want: "local-t2"},
		{name: "not offered", choice: "local-t9", refusal: "local-t9 cannot hold the disks"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newCopyLab(t, "master-1", "stopped")
			l.libvirt.copy.targets = map[string][]vmhost.MigrationStorage{"member-1": both}
			cmd := l.command("move-1", "member-1")
			if tc.choice != "" {
				cmd.Cluster.Migrate.StorageMap = map[string]string{"local-1": tc.choice}
			}
			result := l.run(cmd)
			if tc.refusal != "" {
				if result.Status != "failed" || !strings.Contains(result.Error, tc.refusal) || l.record().PendingMigration != nil {
					t.Fatalf("move = %+v", result)
				}
				return
			}
			if got := l.record().Spec.Disks[0].StorageID; result.Status != "succeeded" || got != tc.want {
				t.Fatalf("move = %+v storage %q", result, got)
			}
		})
	}
}

func TestClusterVMMigrateRefusesToCopyDisksFromAPoweredOffHost(t *testing.T) {
	l := newCopyLab(t, "member-1", "stopped")
	result := l.moveConfirmedOff("move-1", "master-1")
	if result.Status != "failed" || !strings.Contains(result.Error, "cannot be moved while that host is powered off") {
		t.Fatalf("move = %+v", result)
	}
}

// A VM whose owner never answers gets an answer from the preview within its window: Core says the
// host does not answer and what can be done, instead of waiting on the host.
func TestClusterVMMovePreviewDoesNotWaitForAnOwnerThatNeverAnswers(t *testing.T) {
	setAgentSeam(t, &osHostname, func() (string, error) { return strings.Repeat("h", 187) + ".example.test", nil })
	l := newCopyLab(t, "master-1", "stopped")
	l.libvirt.silent = map[string]bool{"master-1": true}
	previousProbe, previousWindow := clusterVMPreviewProbeWindow, clusterVMPreviewWindow
	clusterVMPreviewProbeWindow, clusterVMPreviewWindow = 50*time.Millisecond, 5*time.Second
	t.Cleanup(func() { clusterVMPreviewProbeWindow, clusterVMPreviewWindow = previousProbe, previousWindow })
	started := time.Now()
	result := ExecuteClusterVMMovePreview(context.Background(), l.master, protocol.ClusterRequest{RequestID: "preview-1", ClusterID: "cluster-1", HostID: "master-1",
		Action: protocol.ClusterVMMovePreviewAction, VMMove: &protocol.ClusterVMMovePreviewRequest{VMID: labVMA, TargetHostID: "member-1"}})
	if took := time.Since(started); took > 2*time.Second {
		t.Fatalf("the preview took %s to say the owner does not answer", took)
	}
	if result.Status != "succeeded" || result.VMMove == nil || !strings.Contains(result.VMMove.Blocker, "does not answer") ||
		!strings.Contains(result.VMMove.Blocker, "powered off") || !strings.Contains(result.VMMove.Blocker, "Recover VMs") || len(result.VMMove.Copies) != 0 {
		t.Fatalf("preview = %+v; details = %+v", result, result.VMMove)
	}
}

func TestClusterVMMovePreviewPreservesAnOwnersRefusal(t *testing.T) {
	l := newCopyLab(t, "master-1", "stopped")
	l.libvirt.fail["master-1:observe"] = errors.New("owner observation refused")
	result := ExecuteClusterVMMovePreview(context.Background(), l.master, protocol.ClusterRequest{RequestID: "preview-1", ClusterID: "cluster-1", HostID: "master-1",
		Action: protocol.ClusterVMMovePreviewAction, VMMove: &protocol.ClusterVMMovePreviewRequest{VMID: labVMA, TargetHostID: "member-1"}})
	if result.Status != "succeeded" || result.VMMove == nil || !strings.Contains(result.VMMove.Blocker, "owner observation refused") || strings.Contains(result.VMMove.Blocker, "does not answer") || len(result.VMMove.Copies) != 0 {
		t.Fatalf("preview = %+v; details = %+v", result, result.VMMove)
	}
}

func TestClusterVMMovePreviewSaysWhatTheMoveCopies(t *testing.T) {
	request := func(target string) protocol.ClusterRequest {
		return protocol.ClusterRequest{RequestID: "preview-1", ClusterID: "cluster-1", HostID: "master-1", Action: protocol.ClusterVMMovePreviewAction,
			VMMove: &protocol.ClusterVMMovePreviewRequest{VMID: labVMA, TargetHostID: target}}
	}
	l := newCopyLab(t, "master-1", "stopped")
	l.libvirt.copy.targets = map[string][]vmhost.MigrationStorage{"member-1": {labCopyStorage("local-t1", 100<<30), labCopyStorage("local-t2", 50<<30)}}
	result := ExecuteClusterVMMovePreview(context.Background(), l.master, request("member-1"))
	if result.Status != "succeeded" || result.VMMove == nil || result.VMMove.Blocker != "" || len(result.VMMove.Copies) != 1 {
		t.Fatalf("preview = %+v", result)
	}
	copied := result.VMMove.Copies[0]
	if copied.SourceStorageID != "local-1" || copied.Target.ID != "local-t1" || len(copied.Choices) != 2 || copied.Bytes != 1<<30 || !slices.Equal(copied.Disks, []string{"disk"}) {
		t.Fatalf("copy = %+v", copied)
	}
	if l.record().PendingMigration != nil || l.libvirt.called("member-1:disk-reserve") != 0 {
		t.Fatal("a preview changed something")
	}
	if blocked := ExecuteClusterVMMovePreview(context.Background(), l.master, request("master-1")); blocked.VMMove == nil || !strings.Contains(blocked.VMMove.Blocker, "is already on host master-1") {
		t.Fatalf("blocked preview = %+v", blocked)
	}
	shared := newMigrateLab(t, "master-1", "stopped")
	if answer := ExecuteClusterVMMovePreview(context.Background(), shared.master, request("member-1")); answer.VMMove == nil || answer.VMMove.Blocker != "" || len(answer.VMMove.Copies) != 0 {
		t.Fatalf("a VM on shared storage copies nothing: %+v", answer)
	}
}

func labCopyVolumes(id string, free uint64) vmhost.MigrationStorage {
	storage := labCopyStorage(id, free)
	storage.Registration.Path = "/dev/nex_0123456789abcdef0123456789abcdef"
	storage.Registration.Kind = protocol.StorageKindISCSI
	storage.Registration.Source = protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: "nex_0123456789abcdef0123456789abcdef"}}
	return storage
}

func TestChooseClusterVMCopyStorage(t *testing.T) {
	source := protocol.StorageRegistration{ID: "src", Name: "src", Kind: protocol.StorageKindLocal}
	nfs := labCopyStorage("nfs-1", 900<<30)
	nfs.Registration.Kind = protocol.StorageKindNFS
	same := labCopyStorage("mounted-here-too", 900<<30)
	same.Registration.Kind = protocol.StorageKindNFS
	same.Registration.Identity = protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "nas.example.test", Export: "/e", FilesystemID: "fs"}}
	shared := source
	shared.Identity = same.Registration.Identity
	san := labCopyVolumes("san", 900<<30)
	candidates := []vmhost.MigrationStorage{nfs, labCopyStorage("small", 1<<20), labCopyStorage("b", 50<<30), labCopyStorage("a", 80<<30), same}
	for _, tc := range []struct {
		name        string
		source      protocol.StorageRegistration
		candidates  []vmhost.MigrationStorage
		needVolumes int64
		override    string
		want        string
		fits        []string
		err         string
	}{
		{name: "same kind first then most free", source: source, want: "a", fits: []string{"a", "b", "mounted-here-too", "nfs-1"}},
		{name: "never the storage the source reads", source: shared, want: "a", fits: []string{"a", "b", "nfs-1"}},
		{name: "override", source: source, override: "b", want: "b", fits: []string{"a", "b", "mounted-here-too", "nfs-1"}},
		{name: "override too small", source: source, override: "small", err: "cannot hold"},
		{name: "shared LVM after the source's kind", source: source, candidates: append(slices.Clone(candidates), san), want: "a", fits: []string{"a", "b", "mounted-here-too", "nfs-1", "san"}},
		{name: "shared LVM when it is the only storage", source: source, candidates: []vmhost.MigrationStorage{san}, want: "san", fits: []string{"san"}},
		{name: "shared LVM when the operator asks", source: source, candidates: append(slices.Clone(candidates), san), override: "san", want: "san", fits: []string{"a", "b", "mounted-here-too", "nfs-1", "san"}},
		{name: "volumes hold every layer fully allocated", source: source, candidates: []vmhost.MigrationStorage{labCopyVolumes("san", 100<<30)}, needVolumes: 200 << 30, err: "no storage that can hold"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool := tc.candidates
			if pool == nil {
				pool = candidates
			}
			needVolumes := tc.needVolumes
			if needVolumes == 0 {
				needVolumes = 10 << 30
			}
			chosen, fits, err := chooseClusterVMCopyStorage(tc.source, 10<<30, needVolumes, pool, tc.override)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want %q", err, tc.err)
				}
				return
			}
			var ids []string
			for _, fit := range fits {
				ids = append(ids, fit.Registration.ID)
			}
			if err != nil || chosen.Registration.ID != tc.want || !slices.Equal(ids, tc.fits) {
				t.Fatalf("chosen %q fits %v err %v", chosen.Registration.ID, ids, err)
			}
		})
	}
	if _, _, err := chooseClusterVMCopyStorage(source, 10<<30, 10<<30, candidates[1:2], ""); err == nil || !strings.Contains(err.Error(), "no storage that can hold") {
		t.Fatalf("err = %v", err)
	}
}

func TestClusterVMMigrationLayoutNamesTheCopiedDisks(t *testing.T) {
	layout := vmhost.MigrationLayout{Disks: []string{"/shared/d0", "/src/d1"}, DiskChains: [][]string{{"/shared/d0"}, {"/src/d1", "/src/d1-base"}}, NVRAM: "/srv/source/nex/vms/vm/nvram.fd", TPM: "/srv/source/nex/vms/vm/tpm.img"}
	p := &clusterVMPendingMigration{Layout: &layout}
	if got := clusterVMMigrationLayout(p); !slices.Equal(got.Disks, layout.Disks) || got.NVRAM != layout.NVRAM || clusterVMMigrationTPM(p) != layout.TPM {
		t.Fatalf("a move without a copy changes the layout: %+v", got)
	}
	p.Copy = &clusterVMCopy{LocalFirmware: true, Disks: []clusterVMCopyDisk{{Index: 1, TargetChain: []string{"/dst/d1", "/dst/d1-base"}}}}
	got := clusterVMMigrationLayout(p)
	if !slices.Equal(got.Disks, []string{"/shared/d0", "/dst/d1"}) || !slices.Equal(got.DiskChains[1], []string{"/dst/d1", "/dst/d1-base"}) || !got.LocalFirmware {
		t.Fatalf("layout = %+v", got)
	}
	// Firmware that travels, even from the share being copied, is not named by the old host's paths.
	if got.NVRAM != "" || got.TPM != "" || clusterVMMigrationTPM(p) != "" {
		t.Fatalf("the target layout still names the source's firmware: nvram %q tpm %q", got.NVRAM, got.TPM)
	}
	if layout.Disks[1] != "/src/d1" || layout.DiskChains[1][0] != "/src/d1" || layout.NVRAM == "" || layout.TPM == "" {
		t.Fatal("the source layout was modified")
	}
}

// stubHistoryRehome replaces vmhost's rewrite of snapshot history with one that moves the point
// paths from /vm/ to /moved/ and the captured disks to storage local-t1, and returns what the
// master asked it for.
func stubHistoryRehome(t *testing.T, refusal error) *vmhost.SnapshotRehome {
	t.Helper()
	previousFiles, previousRehome, previousDescriptor := clusterVMHistoryFiles, clusterVMRehomeHistory, clusterVMRehomedDescriptor
	t.Cleanup(func() {
		clusterVMHistoryFiles, clusterVMRehomeHistory, clusterVMRehomedDescriptor = previousFiles, previousRehome, previousDescriptor
	})
	var asked vmhost.SnapshotRehome
	clusterVMHistoryFiles = func(protocol.ClusterVMSnapshotHistory, []protocol.ClusterVMSnapshotHistoryBlob) ([]vmhost.SnapshotHistoryFile, []string, []string, error) {
		return nil, nil, nil, nil
	}
	clusterVMRehomeHistory = func(history protocol.ClusterVMSnapshotHistory, items []protocol.ClusterVMSnapshotHistoryBlob, r vmhost.SnapshotRehome) (protocol.ClusterVMSnapshotHistory, []protocol.ClusterVMSnapshotHistoryBlob, map[string]protocol.VMCreateSpec, error) {
		asked = r
		if refusal != nil {
			return protocol.ClusterVMSnapshotHistory{}, nil, nil, refusal
		}
		data := map[string][]byte{}
		for _, item := range items {
			data[item.SHA256] = item.Data
		}
		moved := history
		moved.Points = nil
		out := slices.Clone(items)
		specs := map[string]protocol.VMCreateSpec{}
		for _, point := range history.Points {
			changed := bytes.ReplaceAll(data[point.SHA256], []byte("/vm/"), []byte("/moved/"))
			out = append(out, protocol.ClusterVMSnapshotHistoryBlob{SHA256: clusterBackupHash(changed), Data: changed})
			moved.Points = append(moved.Points, protocol.ClusterVMSnapshotHistoryItem{ID: point.ID, SHA256: clusterBackupHash(changed)})
			spec := *clusterVMTestSpec(labVMA, "master-1")
			spec.Disks[0].StorageID = r.Storage["local-1"].ID
			specs[point.ID] = spec
		}
		moved.NativeSHA256 = protocol.ClusterVMSnapshotHistoryNativeSHA256(moved.Current, moved.Points)
		return moved, out, specs, nil
	}
	clusterVMRehomedDescriptor = func(descriptor protocol.ClusterVMSnapshot, captured protocol.VMCreateSpec) (protocol.ClusterVMSnapshot, error) {
		dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(captured)
		descriptor.Dependencies = &dependencies
		return descriptor, err
	}
	return &asked
}

func bindLabSnapshotPoint(t *testing.T, l *migrateLab) protocol.ClusterVMSnapshotHistoryBinding {
	t.Helper()
	record := l.record()
	captured := record.Spec
	record.Snapshots = []protocol.ClusterVMSnapshot{labSnapshotDescriptor(t, clusterVMRecord{VMID: record.VMID, Spec: captured}, "point-1")}
	bindSnapshotMediaHistoryForTest(t, l.master, &record, captured, false)
	writeClusterVMRecord(t, l.master, record)
	return *record.SnapshotHistory
}

// A VM's snapshot points move with its copied disks: the target is given the history rewritten
// for its storage, and the master binds the rewritten history, with the catalog it implies, in
// the one write that cuts the VM over.
func TestClusterVMMigrateMovesSnapshotPointsWithCopiedDisks(t *testing.T) {
	l := newCopyLab(t, "master-1", "stopped")
	l.libvirt.copy.layers = 2
	old := bindLabSnapshotPoint(t, l)
	asked := stubHistoryRehome(t, nil)
	l.libvirt.during = func(host, step string) {
		if step == "import" && l.record().SnapshotHistory.SHA256 != old.SHA256 {
			t.Error("the master bound the rewritten history before the cutover")
		}
	}
	result := l.move("move-1", "member-1")
	if result.Status != "succeeded" {
		t.Fatalf("move = %+v", result)
	}
	after := l.record()
	if after.SnapshotHistory == nil || after.SnapshotHistory.SHA256 == old.SHA256 {
		t.Fatalf("the cutover did not bind the moved history: %+v", after.SnapshotHistory)
	}
	history, err := loadClusterVMSnapshotHistory(l.master, after.SnapshotHistory.SHA256)
	if err != nil || history.NativeSHA256 != after.SnapshotHistory.NativeSHA256 || missingClusterVMSnapshotHistoryItems(l.master, history) != nil {
		t.Fatalf("the moved history is not stored: %v", err)
	}
	if ids := after.Snapshots[0].Dependencies.StorageIDs; !slices.Equal(ids, []string{"local-t1"}) || !slices.Equal(l.libvirt.copy.dependencies[0].StorageIDs, []string{"local-t1"}) {
		t.Fatalf("catalog dependencies %v, target admission %v", ids, l.libvirt.copy.dependencies)
	}
	if got := l.libvirt.native["member-1:"+labVMA]; got != history.NativeSHA256 {
		t.Fatalf("the target adopted history %q, want %q", got, history.NativeSHA256)
	}
	target := "/srv/local-t1/nex/vms/" + labVMAFolder
	if asked.Storage["local-1"].ID != "local-t1" || asked.Paths["/srv/source/nex/vms/"+labVMAFolder] != target || asked.Paths["/srv/source/nex/vms/"+labVMAFolder+"/disk-0.layer-1.qcow2"] != target+"/disk-0.layer-1.qcow2" {
		t.Fatalf("rehome request = %+v", asked)
	}
}

func TestClusterVMMigrateRefusesSnapshotPointsItCannotRehomeBeforeCopying(t *testing.T) {
	l := newCopyLab(t, "master-1", "stopped")
	old := bindLabSnapshotPoint(t, l)
	stubHistoryRehome(t, errors.New("the revert of point point-1 binds a digest Core cannot recompute"))
	result := l.move("move-1", "member-1")
	if result.Status != "failed" || !strings.Contains(result.Error, "cannot recompute") {
		t.Fatalf("move = %+v", result)
	}
	if record := l.record(); record.SnapshotHistory.SHA256 != old.SHA256 || record.PendingMigration != nil || l.libvirt.called("member-1:disk-reserve") != 0 {
		t.Fatalf("a refused history changed the VM or started the copy: %+v", record)
	}
}

// The target's refusals, a CPU that cannot run the guest among them, come before the first byte of
// a copy, in the move and in its preview.
func TestClusterVMMigrateChecksTheTargetBeforeCopyingAnyDisk(t *testing.T) {
	l := newCopyLab(t, "master-1", "running")
	previous := clusterNativeCompareXML
	clusterNativeCompareXML = func(context.Context, string, string) error {
		return errors.New("the target's CPU cannot run this guest's CPU")
	}
	t.Cleanup(func() { clusterNativeCompareXML = previous })
	preview := ExecuteClusterVMMovePreview(context.Background(), l.master, protocol.ClusterRequest{RequestID: "preview-1", ClusterID: "cluster-1", HostID: "master-1",
		Action: protocol.ClusterVMMovePreviewAction, VMMove: &protocol.ClusterVMMovePreviewRequest{VMID: labVMA, TargetHostID: "member-1"}})
	if preview.VMMove == nil || !strings.Contains(preview.VMMove.Blocker, "cannot run this guest's CPU") || len(preview.VMMove.Copies) != 0 {
		t.Fatalf("preview = %+v", preview.VMMove)
	}
	result := l.move("move-1", "member-1")
	if result.Status != "failed" || !strings.Contains(result.Error, "cannot run this guest's CPU") {
		t.Fatalf("move = %+v", result)
	}
	c := &l.libvirt.copy
	if c.reserves != 0 || c.sends != 0 || l.record().PendingMigration != nil || l.record().Spec.Disks[0].StorageID != "local-1" {
		t.Fatalf("the copy began before the target was checked: reserves %d sends %d record %+v", c.reserves, c.sends, l.record())
	}
}

// A running VM whose disks have no backing layer has nothing for the data plane to send: libvirt
// fills the layers the target pre-creates, so no sender is started, but the target still reserves
// so that what it makes for the move is recorded.
func TestClusterVMMigrateLiveCopyOfSingleLayerDisksSendsNothing(t *testing.T) {
	l := newCopyLab(t, "master-1", "running")
	result := l.move("move-1", "member-1")
	if result.Status != "succeeded" {
		t.Fatalf("move = %+v", result)
	}
	c := &l.libvirt.copy
	head := "/srv/local-t1/nex/vms/" + labVMAFolder + "/disk-0.qcow2"
	if c.reserves != 1 || c.sends != 0 || !slices.Equal(c.precreated, []string{head}) || !slices.Equal(c.sourceDeleted, []string{"master-1"}) {
		t.Fatalf("reserves %d sends %d precreated %v source deleted %v", c.reserves, c.sends, c.precreated, c.sourceDeleted)
	}
}

const labCopyVolumeGroup = "/dev/nex_0123456789abcdef0123456789abcdef"

// The cluster's shared LVM can be a target: each layer is a volume the receiver makes and fills, the
// disk's chain names them, and the VM's disk is then on the shared storage.
func TestClusterVMMigrateCopiesDisksOntoSharedLVM(t *testing.T) {
	for _, state := range []string{"stopped", "running"} {
		t.Run(state, func(t *testing.T) {
			l := newCopyLab(t, "master-1", state)
			l.libvirt.copy.layers = 2
			l.libvirt.copy.targets = map[string][]vmhost.MigrationStorage{"member-1": {labCopyVolumes("san", 900<<30)}}
			if result := l.move("move-1", "member-1"); result.Status != "succeeded" {
				t.Fatalf("move = %+v", result)
			}
			head, base := labCopyVolumeGroup+"/nex-"+labVMA+"-disk0", labCopyVolumeGroup+"/nex-"+labVMA+"-disk0-layer1"
			record, c := l.record(), &l.libvirt.copy
			if record.HostID != "member-1" || record.Spec.Disks[0].StorageID != "san" || record.Layout == nil ||
				!slices.Equal(record.Layout.DiskChains[0], []string{head, base}) || record.Layout.Disks[0] != head {
				t.Fatalf("record after the move = %+v layout %+v", record.Spec.Disks, record.Layout)
			}
			// A running VM keeps its active layer for libvirt to fill; the receiver makes the others.
			wantFiles := 2
			if state == "running" {
				wantFiles = 1
			}
			if len(c.lastReserved) != wantFiles {
				t.Fatalf("files = %+v, want %d", c.lastReserved, wantFiles)
			}
			for _, file := range c.lastReserved {
				if !strings.HasPrefix(file.Target, labCopyVolumeGroup+"/") || file.VirtualBytes != 10<<30 || file.Format != "qcow2" {
					t.Fatalf("file = %+v, want a qcow2 volume of 10 GiB virtual size", file)
				}
			}
			if last := c.lastReserved[len(c.lastReserved)-1]; last.Target != base || last.BackingTarget != "" {
				t.Fatalf("base layer = %+v", last)
			}
			if state == "running" && !slices.Equal(c.precreated, []string{head}) {
				t.Fatalf("precreated = %v, want the head volume %s", c.precreated, head)
			}
		})
	}
}

// UEFI variables and a TPM that travel onto shared LVM live in volumes there, named in the layout.
func TestClusterVMMigrateCarriesFirmwareOntoSharedLVM(t *testing.T) {
	l := newCopyLab(t, "master-1", "stopped")
	l.libvirt.copy.localFirmware = true
	l.libvirt.copy.targets = map[string][]vmhost.MigrationStorage{"member-1": {labCopyVolumes("san", 900<<30)}}
	record := l.record()
	record.Spec.Boot.Firmware, record.Spec.Boot.TPM = "uefi", protocol.TPM20
	writeClusterVMRecord(t, l.master, record)
	if result := l.move("move-1", "member-1"); result.Status != "succeeded" {
		t.Fatalf("move = %+v", result)
	}
	layout := l.record().Layout
	if layout == nil || layout.TPM != labCopyVolumeGroup+"/nex-"+labVMA+"-tpm" || layout.NVRAM != "" || !layout.LocalFirmware {
		t.Fatalf("layout = %+v", layout)
	}
	if !slices.Equal(l.libvirt.copy.installed, []string{"member-1"}) {
		t.Fatalf("installed = %v", l.libvirt.copy.installed)
	}
}

// On a share, nvram.fd and the TPM container belong beside the first disk in the VM's folder.
func TestClusterVMMigrateCarriesFirmwareOntoAShare(t *testing.T) {
	l := newCopyLab(t, "master-1", "stopped")
	l.libvirt.copy.localFirmware = true
	nfs := labCopyStorage("nfs-1", 900<<30)
	nfs.Registration.Kind = protocol.StorageKindNFS
	l.libvirt.copy.targets = map[string][]vmhost.MigrationStorage{"member-1": {nfs}}
	record := l.record()
	record.Spec.Boot.Firmware, record.Spec.Boot.TPM = "uefi", protocol.TPM20
	writeClusterVMRecord(t, l.master, record)
	if result := l.move("move-1", "member-1"); result.Status != "succeeded" {
		t.Fatalf("move = %+v", result)
	}
	dir := "/srv/nfs-1/nex/vms/" + labVMAFolder
	layout := l.record().Layout
	if layout == nil || layout.TPM != dir+"/tpm.img" || layout.NVRAM != "" || !layout.LocalFirmware || layout.Disks[0] != dir+"/disk-0.qcow2" {
		t.Fatalf("layout = %+v", layout)
	}
	if !slices.Equal(l.libvirt.copy.installed, []string{"member-1"}) {
		t.Fatalf("installed = %v", l.libvirt.copy.installed)
	}
	if want := []string{"/srv/source/nex/vms/" + labVMAFolder + "/nvram.fd"}; !slices.Equal(l.libvirt.copy.releasedFirmware, want) {
		t.Fatalf("source firmware files released = %v, want %v", l.libvirt.copy.releasedFirmware, want)
	}
}

// labSnapshotFirmwareCopy makes the history name one NVRAM copy of point-1 beside the source's first
// disk, as a capture of a UEFI VM on file storage leaves it.
func labSnapshotFirmwareCopy(t *testing.T) vmhost.SnapshotHistoryFile {
	t.Helper()
	file := vmhost.SnapshotHistoryFile{
		Path: "/srv/source/nex/vms/" + labVMAFolder + "/snapshot-point-1-nvram", Kind: "nvram", Point: "point-1", Source: "/srv/source/nex/vms/" + labVMAFolder + "/nvram.fd", Bytes: 540672,
	}
	clusterVMHistoryFiles = func(protocol.ClusterVMSnapshotHistory, []protocol.ClusterVMSnapshotHistoryBlob) ([]vmhost.SnapshotHistoryFile, []string, []string, error) {
		return []vmhost.SnapshotHistoryFile{file}, nil, nil, nil
	}
	return file
}

// Snapshot points move onto shared LVM with the disks: the points' firmware copies travel staged and
// the target builds them as volumes, whose manifests the master records before it binds the history
// rewritten for them.
func TestClusterVMMigrateMovesSnapshotPointsOntoSharedLVM(t *testing.T) {
	l := newCopyLab(t, "master-1", "stopped")
	l.libvirt.copy.layers = 2
	l.libvirt.copy.targets = map[string][]vmhost.MigrationStorage{"member-1": {labCopyVolumes("san", 900<<30)}}
	bindLabSnapshotPoint(t, l)
	asked := stubHistoryRehome(t, nil)
	file := labSnapshotFirmwareCopy(t)
	l.libvirt.during = func(host, step string) {
		if step != "import" {
			return
		}
		if plan := l.record().PendingMigration.Copy; plan.Rehome == nil || len(plan.Rehome.Manifests) != 1 {
			t.Errorf("the firmware copies' manifests were not recorded before the import: %+v", plan.Rehome)
		}
	}
	if result := l.move("move-1", "member-1"); result.Status != "succeeded" {
		t.Fatalf("move = %+v", result)
	}
	c := &l.libvirt.copy
	copyVolume, err := vmhost.SnapshotFirmwareTarget(labCopyVolumes("san", 0).Registration, labVMA, file, "")
	if err != nil {
		t.Fatal(err)
	}
	// The two layers, then the staged copy.
	if len(c.lastReserved) != 3 || c.lastReserved[2].Size != 540672 || c.lastReserved[2].Format != "raw" {
		t.Fatalf("files = %+v", c.lastReserved)
	}
	if !slices.Equal(c.installedCopies, []string{copyVolume}) || !strings.HasPrefix(copyVolume, labCopyVolumeGroup+"/") {
		t.Fatalf("firmware copies built at %v, want the volume %s", c.installedCopies, copyVolume)
	}
	if asked.Check || asked.Paths[file.Path] != copyVolume || len(asked.Manifests) != 1 || !asked.Manifests[copyVolume].Exists || asked.Storage["local-1"].ID != "san" {
		t.Fatalf("rehome request = %+v", asked)
	}
	if got := asked.Paths[file.Source]; got != "" {
		t.Fatalf("the VM has no firmware of its own here, but its store was mapped to %s", got)
	}
	if calls := l.libvirt.calls; indexOfCall(calls, "member-1:disk-install") < indexOfCall(calls, "master-1:disk-send") || indexOfCall(calls, "member-1:disk-install") > indexOfCall(calls, "member-1:import") {
		t.Fatalf("the copies were not built between the send and the import: %v", calls)
	}
}

// The VM's own firmware store the points were taken from is, on shared LVM, its volume.
func TestClusterVMMigrateMapsTheStoreOfSnapshotPointsToTheVolumeOnSharedLVM(t *testing.T) {
	l := newCopyLab(t, "master-1", "stopped")
	l.libvirt.copy.localFirmware = true
	l.libvirt.copy.targets = map[string][]vmhost.MigrationStorage{"member-1": {labCopyVolumes("san", 900<<30)}}
	record := l.record()
	record.Spec.Boot.Firmware = "uefi"
	writeClusterVMRecord(t, l.master, record)
	bindLabSnapshotPoint(t, l)
	asked := stubHistoryRehome(t, nil)
	file := labSnapshotFirmwareCopy(t)
	if result := l.move("move-1", "member-1"); result.Status != "succeeded" {
		t.Fatalf("move = %+v", result)
	}
	if got, want := asked.Paths[file.Source], labCopyVolumeGroup+"/nex-"+labVMA+"-nvram"; got != want {
		t.Fatalf("the store %s moved to %q, want %q", file.Source, got, want)
	}
}

// File storage keeps firmware copies beside the disks without converting their format.
func TestClusterVMMigrateBuildsSnapshotFirmwareCopiesBesideTheCopiedDisks(t *testing.T) {
	l := newCopyLab(t, "master-1", "stopped")
	bindLabSnapshotPoint(t, l)
	asked := stubHistoryRehome(t, nil)
	file := labSnapshotFirmwareCopy(t)
	if result := l.move("move-1", "member-1"); result.Status != "succeeded" {
		t.Fatalf("move = %+v", result)
	}
	want := "/srv/local-t1/nex/vms/" + labVMAFolder + "/snapshot-point-1-nvram"
	if c := &l.libvirt.copy; !slices.Equal(c.installedCopies, []string{want}) || asked.Paths[file.Path] != "" {
		t.Fatalf("firmware copies built at %v, paths %v", c.installedCopies, asked.Paths)
	}
}

// A target that cannot build a firmware copy ends the move with the VM intact on its source, and
// what the target made is removed.
func TestClusterVMMigrateUndoesTheMoveWhenTheTargetCannotBuildAFirmwareCopy(t *testing.T) {
	l := newCopyLab(t, "master-1", "stopped")
	l.libvirt.copy.targets = map[string][]vmhost.MigrationStorage{"member-1": {labCopyVolumes("san", 900<<30)}}
	l.libvirt.copy.installFails = errors.New("cannot make the volume for the NVRAM copy of point-1")
	old := bindLabSnapshotPoint(t, l)
	stubHistoryRehome(t, nil)
	labSnapshotFirmwareCopy(t)
	result := l.move("move-1", "member-1")
	if result.Status != "failed" || !strings.Contains(result.Error, "cannot make the volume for the NVRAM copy") {
		t.Fatalf("move = %+v", result)
	}
	record := l.record()
	if record.HostID != "master-1" || record.PendingMigration != nil || record.SnapshotHistory.SHA256 != old.SHA256 || record.Spec.Disks[0].StorageID != "local-1" ||
		!slices.Equal(l.libvirt.copy.targetDeleted, []string{"member-1"}) {
		t.Fatalf("record = %+v, target deleted %v", record, l.libvirt.copy.targetDeleted)
	}
}

func TestAllHostMigrationPreflightRetry(t *testing.T) {
	l := newMigrateLabOf(t, 2, "master-1", "stopped")
	req := protocol.ClusterRequest{RequestID: "check", HostID: "master-1", ClusterID: "cluster-1", Action: protocol.ClusterVMMovePreviewAction, VMMove: &protocol.ClusterVMMovePreviewRequest{VMID: labVMA, AllHosts: true}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	aborted := ExecuteClusterVMMovePreview(ctx, l.master, req)
	if aborted.VMMove == nil || len(aborted.VMMove.Targets) != 3 {
		t.Fatalf("missing targets: %+v", aborted)
	}
	for _, target := range aborted.VMMove.Targets {
		if !target.Unchecked || target.Blocker == "" {
			t.Fatal(target)
		}
	}
	l.libvirt.fail["member-1:admit"] = errors.New("target capacity unavailable")
	result := ExecuteClusterVMMovePreview(context.Background(), l.master, req)
	if result.VMMove == nil || len(result.VMMove.Targets) != 3 {
		t.Fatalf("missing retry results: %+v", result)
	}
	for _, target := range result.VMMove.Targets {
		switch target.TargetHostID {
		case "member-1":
			if !strings.Contains(target.Blocker, "target capacity unavailable") {
				t.Fatal(target)
			}
		case "member-2":
			if target.Blocker != "" || target.Unchecked {
				t.Fatal(target)
			}
		case "master-1":
			if target.Blocker == "" {
				t.Fatal(target)
			}
		default:
			t.Fatal(target)
		}
	}
	if l.libvirt.called("master-1:observe") != 1 || l.record().PendingMigration != nil {
		t.Fatalf("retry changed ownership or repeated observation: %v", l.libvirt.calls)
	}
}

func TestMigrationPreviewChecksStoppedSourceCheckpoints(t *testing.T) {
	l := newMigrateLabOf(t, 2, "member-1", "stopped")
	const check = "member-1:check-stopped-checkpoints"
	req := protocol.ClusterRequest{RequestID: "checkpoint-check", HostID: "master-1", ClusterID: "cluster-1", Action: protocol.ClusterVMMovePreviewAction,
		VMMove: &protocol.ClusterVMMovePreviewRequest{VMID: labVMA, TargetHostID: "master-1"}}
	const reason = "cannot prove ownership of native checkpoint"
	l.libvirt.fail[check] = errors.New(reason)
	result := ExecuteClusterVMMovePreview(context.Background(), l.master, req)
	if answer := result.VMMove; answer == nil || !strings.Contains(answer.Blocker, reason) || answer.Unchecked {
		t.Fatalf("single-target preview = %+v", answer)
	}

	req.VMMove.TargetHostID, req.VMMove.AllHosts = "", true
	result = ExecuteClusterVMMovePreview(context.Background(), l.master, req)
	if result.VMMove == nil || len(result.VMMove.Targets) != 3 {
		t.Fatalf("missing all-host results: %+v", result)
	}
	for _, target := range result.VMMove.Targets {
		if target.TargetHostID != "member-1" && (!strings.Contains(target.Blocker, reason) || target.Unchecked) {
			t.Fatalf("all-host preview = %+v", target)
		}
	}
	if l.libvirt.called(check) != 2 || l.libvirt.called("master-1:admit") != 0 || l.libvirt.called("member-2:admit") != 0 || l.record().PendingMigration != nil {
		t.Fatalf("previews repeated the check, admitted a target or recorded a move: %v", l.libvirt.calls)
	}

	req.VMMove.TargetHostID, req.VMMove.AllHosts = "master-1", false
	delete(l.libvirt.fail, check)
	result = ExecuteClusterVMMovePreview(context.Background(), l.master, req)
	if answer := result.VMMove; answer == nil || answer.Unchecked || answer.Blocker != "" {
		t.Fatalf("retry with verified checkpoints = %+v", answer)
	}

	l.libvirt.set("member-1", labVMA, "running")
	l.libvirt.fail[check] = errors.New(reason)
	checks := l.libvirt.called(check)
	result = ExecuteClusterVMMovePreview(context.Background(), l.master, req)
	if answer := result.VMMove; answer == nil || !answer.Live || answer.Unchecked || answer.Blocker != "" || l.libvirt.called(check) != checks {
		t.Fatalf("running VM preview = %+v, calls = %v", answer, l.libvirt.calls)
	}
}

func TestMigrationPreviewCheckpointPeerDeadline(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	clusterVMMigrateNative = nativeClusterVMMigrate{}
	holdHardwareOperationsLock(t, l.member.dir)
	setAgentSeam(t, &clusterVMPreviewProbeWindow, 40*time.Millisecond)

	membership, err := Membership(l.master)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	reply, err := clusterVMMigrateCall(ctx, l.master, membership, "member-1", clusterVMMigrateStep{
		Step: clusterVMMigrateCheckStoppedCheckpoints, OperationID: "preview-checkpoint-deadline", VMID: labVMA,
	})
	if err == nil || reply.Error != context.DeadlineExceeded.Error() || ctx.Err() != nil {
		t.Fatalf("held operations lock: peer reply = %+v, error = %v, caller context = %v", reply, err, ctx.Err())
	}
}

func TestMigrationPreflightTargetDeadline(t *testing.T) {
	l := newMigrateLabOf(t, 2, "master-1", "stopped")
	release := make(chan struct{})
	defer close(release)
	l.intercept.Store(func(host string, r *http.Request) {
		if host == "member-1" && r.URL.Path == clusterVMMigratePath {
			select {
			case <-release:
			case <-r.Context().Done():
			}
			panic(http.ErrAbortHandler)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	result := ExecuteClusterVMMovePreview(ctx, l.master, protocol.ClusterRequest{RequestID: "slow-target", HostID: "master-1", ClusterID: "cluster-1", Action: protocol.ClusterVMMovePreviewAction, VMMove: &protocol.ClusterVMMovePreviewRequest{VMID: labVMA, AllHosts: true}})
	if time.Since(start) > 2*time.Second || result.VMMove == nil || len(result.VMMove.Targets) != 3 {
		t.Fatalf("deadline or target coverage: %+v", result)
	}
	for _, target := range result.VMMove.Targets {
		if target.TargetHostID == "member-1" && (!target.Unchecked || target.Blocker == "") {
			t.Fatalf("silent target: %+v", target)
		}
	}
	if l.record().PendingMigration != nil {
		t.Fatal("preflight recorded a move")
	}
}

func TestMigrationPreviewSourceProcessor(t *testing.T) {
	for _, setup := range []struct {
		name string
		lab  func(*testing.T, string, string) *migrateLab
	}{{"shared", newMigrateLab}, {"copy", newCopyLab}} {
		t.Run(setup.name, func(t *testing.T) {
			l := setup.lab(t, "master-1", "running")
			clusterVMMigrationSourceCPU = clusterVMSourceCPU
			old := clusterHostCPU
			t.Cleanup(func() { clusterHostCPU = old })
			for _, observation := range []struct {
				cpu string
				err error
			}{{"", errors.New("unavailable")}, {"", nil}, {labSourceCPU, nil}} {
				clusterHostCPU = func(context.Context, string) (string, error) { return observation.cpu, observation.err }
				req := protocol.ClusterRequest{RequestID: "cpu-check", HostID: "master-1", ClusterID: "cluster-1", Action: protocol.ClusterVMMovePreviewAction, VMMove: &protocol.ClusterVMMovePreviewRequest{VMID: labVMA, TargetHostID: "member-1"}}
				result := ExecuteClusterVMMovePreview(context.Background(), l.master, req)
				missing := observation.cpu == ""
				if result.VMMove == nil || result.VMMove.Unchecked != missing || (result.VMMove.Blocker != "") != missing {
					t.Fatalf("observation %+v: %+v", observation, result.VMMove)
				}
				source, target := clusterVMMigrateHostVersions("preview-cpu-check", "master-1", "member-1")
				if source != "" || target != "" {
					t.Fatalf("preview recorded versions %q and %q", source, target)
				}
			}
		})
	}
}

// startClusterVMCopy attaches a fixed caller deadline to its disk-reserve step so a target
// queued behind stalled storage checks that deadline instead of computing a fresh TTL on arrival.
func TestClusterVMMigrateDiskReserveCarriesCallerDeadline(t *testing.T) {
	l := newCopyLab(t, "master-1", "stopped")
	now := time.Now().UTC().Truncate(time.Second)
	setDiskTransferClock(t, now)
	result := l.move("move-deadline", "member-1")
	if result.Status != "succeeded" {
		t.Fatalf("move = %+v", result)
	}
	want := now.Add(clusterVMCopyReservationTTL)
	if !l.libvirt.copy.lastReserveExpiresAt.Equal(want) {
		t.Fatalf("disk-reserve ExpiresAt = %v, want %v", l.libvirt.copy.lastReserveExpiresAt, want)
	}
}

func TestClusterVMMigrateUndoEjectedTargetCopySafety(t *testing.T) {
	t.Run("target-local copy settles after target ejection", func(t *testing.T) {
		l := newCopyLab(t, "master-1", "stopped")
		record := l.record()
		next := record.Spec
		next.HostID, next.Revision = "member-1", record.Spec.Revision+1
		next.Disks = slices.Clone(next.Disks)
		next.Disks[0].StorageID = "local-t1"
		record.PendingMigration = &clusterVMPendingMigration{
			OperationID: "move-local-eject", SourceHostID: "master-1", TargetHostID: "member-1",
			Stage: clusterVMMigrateAbortTarget, Next: next, SourceUndone: true,
			Copy: &clusterVMCopy{
				TransferID: clusterVMCopyTransferID("move-local-eject"),
				Disks:      []clusterVMCopyDisk{{Index: 0, SourceStorageID: "local-1", TargetStorageID: "local-t1", TargetChain: []string{"/srv/local-t1/nex/vms/vm/disk-0.qcow2"}}},
				Display:    []protocol.ClusterVMMoveCopy{{SourceStorageID: "local-1", Target: protocol.ClusterVMMoveStorage{ID: "local-t1", Kind: protocol.StorageKindLocal}}},
			},
		}
		record.LastMigration = &clusterVMMigrationOutcome{OperationID: "move-local-eject", Status: "failed", Error: "target off"}
		writeClusterVMRecord(t, l.master, record)

		peer := peerState(t, l.master)
		peer.Membership = nextClusterMembership(peer.Membership, "master-1", "member-1")
		if err := saveClusterPeer(l.master, peer); err != nil {
			t.Fatal(err)
		}
		l.powerOff("member-1")
		l.reconcile()
		if got := l.record(); got.PendingMigration != nil {
			t.Fatalf("target-local copy abort-target did not settle after target ejection: %+v", got.PendingMigration)
		}
	})

	for _, tc := range []struct {
		name   string
		kind   string
		target string
		chain  string
	}{
		{"shared NFS target stays fail-closed", protocol.StorageKindNFS, "nfs-1", "/mnt/nfs-1/nex/vms/vm/disk-0.qcow2"},
		{"shared LVM target stays fail-closed", protocol.StorageKindISCSI, "lvm-1", "/dev/vg-shared/nex-vm-disk0"},
		{"untyped target display stays fail-closed", "", "local-t1", "/srv/local-t1/nex/vms/vm/disk-0.qcow2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newCopyLab(t, "master-1", "stopped")
			record := l.record()
			next := record.Spec
			next.HostID, next.Revision = "member-1", record.Spec.Revision+1
			next.Disks = slices.Clone(next.Disks)
			next.Disks[0].StorageID = tc.target
			record.PendingMigration = &clusterVMPendingMigration{
				OperationID: "move-shared-eject", SourceHostID: "master-1", TargetHostID: "member-1",
				Stage: clusterVMMigrateAbortTarget, Next: next, SourceUndone: true,
				Copy: &clusterVMCopy{
					TransferID: clusterVMCopyTransferID("move-shared-eject"),
					Disks:      []clusterVMCopyDisk{{Index: 0, SourceStorageID: "local-1", TargetStorageID: tc.target, TargetChain: []string{tc.chain}}},
					Display:    []protocol.ClusterVMMoveCopy{{SourceStorageID: "local-1", Target: protocol.ClusterVMMoveStorage{ID: tc.target, Kind: tc.kind}}},
				},
			}
			record.LastMigration = &clusterVMMigrationOutcome{OperationID: "move-shared-eject", Status: "failed", Error: "target off"}
			writeClusterVMRecord(t, l.master, record)

			peer := peerState(t, l.master)
			peer.Membership = nextClusterMembership(peer.Membership, "master-1", "member-1")
			if err := saveClusterPeer(l.master, peer); err != nil {
				t.Fatal(err)
			}
			l.powerOff("member-1")
			l.reconcile()
			got := l.record()
			if got.PendingMigration == nil || got.PendingMigration.TargetUndone {
				t.Fatalf("unsafe copy target was settled after target ejection: %+v", got.PendingMigration)
			}
		})
	}
}
