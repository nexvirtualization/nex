// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestLeaveBondSharedLVMOnlySelectedAndRequiresObservedRelease(t *testing.T) {
	for _, tc := range []struct {
		name          string
		busy, remains bool
		wantError     bool
	}{
		{"released", false, false, false}, {"in use", true, true, true}, {"uncertain", false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSharedLVMHost()
			setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
				if name == "vgchange" && strings.Join(args, " ") == "--lockstop "+testVolumeGroup {
					h.calls = append(h.calls, name+" "+strings.Join(args, " "))
					if tc.busy {
						return nil, errors.New("active LV")
					}
					if !tc.remains {
						h.lockspace = ""
					}
					return nil, nil
				}
				return h.run(ctx, name, args...)
			})
			err := LeaveBondSharedLVM(context.Background(), testVolumeGroup)
			if (err != nil) != tc.wantError || !h.ran("vgchange --lockstop "+testVolumeGroup) {
				t.Fatalf("error=%v, calls=%v", err, h.calls)
			}
		})
	}
	if err := LeaveBondSharedLVM(context.Background(), "invalid"); err == nil {
		t.Fatal("invalid group accepted")
	}
}

func TestLeaveBondNFSSanlockRejectsUnsafeTarget(t *testing.T) {
	for _, cfg := range []SanlockLockspaceConfig{{}, {Lockspace: "valid", LocalHostID: 1, LeasePath: "/tmp/other"}} {
		if err := LeaveBondNFSSanlock(context.Background(), cfg); err == nil {
			t.Fatal("unsafe target accepted")
		}
	}
}

func TestLeaveBondNFSSanlockRefusesBusyAndWaitsForRelease(t *testing.T) {
	if _, err := os.Stat("/usr/bin/python3"); err != nil {
		t.Skip("requires Linux Python")
	}
	dir := t.TempDir()
	module := `
import os
state = os.environ["FAKE_SANLOCK_STATE"]
def inq_lockspace(name, host, path, offset=0, wait=False):
    assert name == b"space" and host == 4 and path == "/storage/.nex-sanlock/lockspace"
    return not os.path.exists(state)
def rem_lockspace(name, host, path, offset=0, wait=False, unused=False):
    assert name == b"space" and host == 4 and path == "/storage/.nex-sanlock/lockspace"
    assert wait and unused
    if os.environ.get("FAKE_SANLOCK_BUSY"): raise RuntimeError("busy")
    open(state, "w").close()
`
	if err := os.WriteFile(filepath.Join(dir, "sanlock.py"), []byte(module), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PYTHONPATH", dir)
	t.Setenv("FAKE_SANLOCK_STATE", filepath.Join(dir, "released"))
	cfg := SanlockLockspaceConfig{Lockspace: "space", LeasePath: "/storage/.nex-sanlock/lockspace", LocalHostID: 4}
	t.Setenv("FAKE_SANLOCK_BUSY", "1")
	if err := LeaveBondNFSSanlock(context.Background(), cfg); err == nil {
		t.Fatal("busy lockspace was reported released")
	}
	t.Setenv("FAKE_SANLOCK_BUSY", "")
	if err := LeaveBondNFSSanlock(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if err := LeaveBondNFSSanlock(context.Background(), cfg); err != nil {
		t.Fatal("repeat leave:", err)
	}
}

func TestBondStorageGuardPersistsBeforeDrainingAndFencesRejoin(t *testing.T) {
	dir := t.TempDir()
	if err := saveManagementRecord(dir, &ManagementNetworkRecord{OperationID: "operation"}); err != nil {
		t.Fatal(err)
	}
	ctx, release, err := WithBondStorageConsumer(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- BeginBondStorageGuard(context.Background(), dir, "operation") }()
	deadline := time.Now().Add(time.Second)
	for {
		managementMu.Lock()
		rec, err := loadManagementRecord(dir)
		managementMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if rec.StorageGuard == "operation" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("guard not persisted")
		}
		time.Sleep(time.Millisecond)
	}
	if _, _, err := WithBondStorageConsumer(context.Background(), dir); err == nil {
		t.Fatal("new consumer accepted")
	}
	if _, nestedRelease, err := WithBondStorageConsumer(ctx, dir); err != nil {
		t.Fatal("nested consumer refused:", err)
	} else {
		nestedRelease()
	}
	select {
	case err := <-done:
		t.Fatalf("guard passed active consumer: %v", err)
	default:
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, _, err := WithBondStorageConsumer(ctx, dir); err == nil {
		t.Fatal("released token bypassed persisted fence")
	}
	if err := BeginBondStorageGuard(context.Background(), dir, "other"); err == nil {
		t.Fatal("different operation reused guard")
	}
}

func TestCancelOnlyUnpreparedBondStorageGuard(t *testing.T) {
	dir := t.TempDir()
	if err := saveManagementRecord(dir, &ManagementNetworkRecord{OperationID: "op", StorageGuard: "op", StorageScope: &BondStorageScope{ClusterID: "cluster"}}); err != nil {
		t.Fatal(err)
	}
	if err := CancelUnpreparedBondStorageGuard(context.Background(), dir, "op"); err == nil {
		t.Fatal("cleared a saved scope")
	}
	if err := saveManagementRecord(dir, &ManagementNetworkRecord{OperationID: "op", StorageGuard: "op"}); err != nil {
		t.Fatal(err)
	}
	if err := CancelUnpreparedBondStorageGuard(context.Background(), dir, "op"); err != nil {
		t.Fatal(err)
	}
	record, err := loadManagementRecord(dir)
	if err != nil || record.StorageGuard != "" {
		t.Fatalf("unprepared guard retained: %+v %v", record, err)
	}
}

func TestBondStorageRecoveryKeepsFenceUntilVerified(t *testing.T) {
	dir := t.TempDir()
	if err := saveManagementRecord(dir, &ManagementNetworkRecord{OperationID: "operation"}); err != nil {
		t.Fatal(err)
	}
	if err := BeginBondStorageGuard(context.Background(), dir, "operation"); err != nil {
		t.Fatal(err)
	}
	if err := recoverBondStorageGuard(context.Background(), dir, "operation", func(context.Context) error { return errors.New("rejoin failed") }); err == nil {
		t.Fatal("failed rejoin cleared guard")
	}
	if _, _, err := WithBondStorageConsumer(context.Background(), dir); err == nil {
		t.Fatal("failed recovery admitted consumer")
	}
	if err := recoverBondStorageGuard(context.Background(), dir, "operation", func(ctx context.Context) error {
		_, release, err := WithBondStorageConsumer(ctx, dir)
		if err == nil {
			release()
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	_, release, err := WithBondStorageConsumer(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	release()
}

func TestBondStorageGuardCancellationStaysFenced(t *testing.T) {
	dir := t.TempDir()
	if err := saveManagementRecord(dir, &ManagementNetworkRecord{OperationID: "operation"}); err != nil {
		t.Fatal(err)
	}
	_, release, err := WithBondStorageConsumer(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := BeginBondStorageGuard(ctx, dir, "operation"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled drain: %v", err)
	}
	release()
	if _, _, err := WithBondStorageConsumer(context.Background(), dir); err == nil {
		t.Fatal("canceled drain reopened storage")
	}
	if err := BeginBondStorageGuard(context.Background(), dir, "operation"); err != nil {
		t.Fatal("exact recovery:", err)
	}
}

func TestBondStorageScopeRequiresSavedMaster(t *testing.T) {
	dir := t.TempDir()
	if err := saveManagementRecord(dir, &ManagementNetworkRecord{OperationID: "op", StorageGuard: "op"}); err != nil {
		t.Fatal(err)
	}
	scope := BondStorageScope{ClusterID: "cluster", HostID: "host", MembershipGeneration: 1}
	if err := QuiesceBondStorage(context.Background(), dir, "op", scope, func(context.Context) error { t.Fatal("released without saved master"); return nil }); err == nil {
		t.Fatal("accepted scope without master identity")
	}
}

func TestBondStorageScopeRequiresSavedWatchdog(t *testing.T) {
	dir := t.TempDir()
	if err := saveManagementRecord(dir, &ManagementNetworkRecord{OperationID: "op", StorageGuard: "op"}); err != nil {
		t.Fatal(err)
	}
	scope := BondStorageScope{ClusterID: "cluster", HostID: "host", MasterHostID: "host", MembershipGeneration: 1, VolumeGroups: []BondStorageVolumeGroup{{Name: testVolumeGroup}}}
	if err := QuiesceBondStorage(context.Background(), dir, "op", scope, func(context.Context) error { t.Fatal("released without saved watchdog"); return nil }); err == nil || err.Error() != "storage scope needs the recorded watchdog identity" {
		t.Fatalf("expected missing watchdog refusal, got %v", err)
	}
}

func TestBondStorageFileRepositoryScopeSurvivesRecovery(t *testing.T) {
	dir := t.TempDir()
	if err := saveManagementRecord(dir, &ManagementNetworkRecord{OperationID: "op", StorageGuard: "op"}); err != nil {
		t.Fatal(err)
	}
	scope := BondStorageScope{ClusterID: "cluster", HostID: "host", MasterHostID: "host", MembershipGeneration: 1, FileRepositories: []BondStorageFileRepository{{RepositoryID: "repo", RepositoryGeneration: 1, Kind: protocol.StorageKindSMB, Path: "/mnt/share", Identity: protocol.StorageIdentity{SMB: &protocol.SMBStorageIdentity{Server: "smb.example.test", Share: "share", FilesystemID: "fs"}}}}}
	if err := QuiesceBondStorage(context.Background(), dir, "op", scope, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	saved, err := ReadBondStorageScope(dir, "op")
	if err != nil || len(saved.FileRepositories) != 1 || saved.FileRepositories[0].Path != "/mnt/share" {
		t.Fatalf("saved scope = %+v, %v", saved, err)
	}
	if err := RejoinBondStorage(context.Background(), dir, "op", func(context.Context) error { return errors.New("identity changed") }, func(context.Context) error { return nil }); err == nil {
		t.Fatal("changed identity cleared guard")
	}
	if err := RejoinBondStorage(context.Background(), dir, "op", func(context.Context) error { return nil }, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
}

func TestBondStorageScopePersistsLeaveAndRejoin(t *testing.T) {
	dir := t.TempDir()
	if err := saveManagementRecord(dir, &ManagementNetworkRecord{OperationID: "op", StorageGuard: "op"}); err != nil {
		t.Fatal(err)
	}
	h := newSharedLVMHost()
	started := h.lockspace
	setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "lvs" && slices.Contains(args, "lv_name,lv_uuid,lv_active_locally,lv_tags,lv_device_open") {
			return []byte(""), nil
		}
		if name == "vgchange" && len(args) == 2 && args[1] == testVolumeGroup {
			switch args[0] {
			case "--lockstop":
				h.lockspace = ""
				return nil, nil
			case "--lockstart":
				h.lockspace = started
				return nil, nil
			}
		}
		return h.run(ctx, name, args...)
	})
	scope := BondStorageScope{ClusterID: "cluster", HostID: "host", MasterHostID: "host", MembershipGeneration: 1, Watchdog: &protocol.ClusterHostWatchdog{Kind: protocol.ClusterWatchdogSoftware, Device: "watchdog0", TimeoutSeconds: 30}, VolumeGroups: []BondStorageVolumeGroup{{Name: testVolumeGroup, RepositoryID: "storage", RepositoryGeneration: 1, Identity: protocol.StorageIdentity{ISCSI: &protocol.ISCSIStorageIdentity{TargetIQN: "iqn.example:test", WWID: "test", VolumeGroupUUID: testVolumeGroupUUID}}}}}
	if err := QuiesceBondStorage(context.Background(), dir, "op", scope, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	rec, err := loadManagementRecord(dir)
	if err != nil || rec.StorageScope == nil || !rec.StorageScope.AuthorityReleased || rec.StorageScope.VolumeGroups[0].Stage != "left" {
		t.Fatalf("leave not durable: %+v %v", rec, err)
	}
	different := BondStorageScope{ClusterID: "cluster", HostID: "host", MasterHostID: "host", MembershipGeneration: 1}
	if err := QuiesceBondStorage(context.Background(), dir, "op", different, func(context.Context) error { return nil }); err == nil {
		t.Fatal("scope changed on retry")
	}
	h.lockspace = strings.Replace(started, testVolumeGroupUUID, "different-uuid", 1)
	if err := RejoinBondStorage(context.Background(), dir, "op", func(context.Context) error { return nil }, func(context.Context) error { return nil }); err == nil {
		t.Fatal("rejoined a different volume group lockspace")
	}
	h.lockspace = ""
	if err := RejoinBondStorage(context.Background(), dir, "op", func(context.Context) error { return nil }, func(context.Context) error { return errors.New("watchdog unavailable") }); err == nil {
		t.Fatal("unverified authority cleared guard")
	}
	rec, err = loadManagementRecord(dir)
	if err != nil || rec.StorageGuard != "op" || rec.StorageScope.VolumeGroups[0].Stage != "rejoined" {
		t.Fatalf("rejoin not durable: %+v %v", rec, err)
	}
	if err := RejoinBondStorage(context.Background(), dir, "op", func(context.Context) error { return nil }, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	rec, err = loadManagementRecord(dir)
	if err != nil || rec.StorageGuard != "" || rec.StorageScope != nil {
		t.Fatalf("verified recovery retained guard: %+v %v", rec, err)
	}
}

func TestQuiesceBondStorageDoesNotRearmClearedGuard(t *testing.T) {
	dir := t.TempDir()
	if err := saveManagementRecord(dir, &ManagementNetworkRecord{OperationID: "op"}); err != nil {
		t.Fatal(err)
	}
	scope := BondStorageScope{ClusterID: "cluster", HostID: "host", MasterHostID: "host", MembershipGeneration: 1, FileRepositories: []BondStorageFileRepository{{RepositoryID: "repo", RepositoryGeneration: 1, Kind: protocol.StorageKindSMB, Path: "/mnt/share", Identity: protocol.StorageIdentity{SMB: &protocol.SMBStorageIdentity{Server: "smb.example.test", Share: "share", FilesystemID: "fs"}}}}}
	if err := QuiesceBondStorage(context.Background(), dir, "op", scope, func(context.Context) error { t.Fatal("released without a fence"); return nil }); err == nil {
		t.Fatal("quiesce re-armed a cleared guard")
	}
	if rec, err := loadManagementRecord(dir); err != nil || rec.StorageGuard != "" || rec.StorageScope != nil {
		t.Fatalf("quiesce changed the record: %+v %v", rec, err)
	}
}

func TestBondStorageUserProof(t *testing.T) {
	const vmID = "11111111-1111-4111-8111-111111111111"
	dir := t.TempDir()
	managedDir := filepath.Join(dir, JournalDir)
	if err := os.Mkdir(managedDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := saveManagementRecord(dir, &ManagementNetworkRecord{OperationID: "op", StorageGuard: "op"}); err != nil {
		t.Fatal(err)
	}
	engine := NewManaged(managedDir)
	save := func(j managedJournal) {
		t.Helper()
		if err := engine.save(j); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(managedDir, j.Command.OperationID+".json")
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var decoded managedJournal
		if err := json.Unmarshal(data, &decoded); err != nil {
			t.Fatal(err)
		}
		decodedJournals.Store(path, decodedJournal{sum: maphash.Bytes(journalHashSeed, data), journal: &decoded})
		t.Cleanup(func() { decodedJournals.Delete(path) })
	}
	selected := protocol.StorageRegistration{ID: "selected", Kind: protocol.StorageKindNFS, Path: "/mnt/selected", Generation: 1, Identity: protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/x", FilesystemID: "fs"}}}
	other := protocol.StorageRegistration{ID: "other", Kind: protocol.StorageKindLocal, Path: "/mnt/other", Generation: 1}
	for i, item := range []protocol.StorageRegistration{selected, other} {
		op := []string{"storage-a", "storage-b"}[i]
		save(managedJournal{Command: protocol.Command{OperationID: op, Kind: "storage-register", Storage: &item}, Result: protocol.Result{OperationID: op, Status: "succeeded"}})
	}
	spec := protocol.VMCreateSpec{ID: vmID, Disks: []protocol.VMDisk{{StorageID: "other"}}}
	save(managedJournal{Command: protocol.Command{OperationID: "vm-a", Kind: "vm-create", VM: &spec}, Result: protocol.Result{OperationID: "vm-a", Status: "succeeded"}})
	oldVirsh, oldIdle, oldChain, oldCanonical := bondStorageVirsh, bondStorageJobIdle, bondStorageImageChain, bondStorageCanonicalPath
	defer func() {
		bondStorageVirsh, bondStorageJobIdle, bondStorageImageChain, bondStorageCanonicalPath = oldVirsh, oldIdle, oldChain, oldCanonical
	}()
	bondStorageImageChain = func(_ context.Context, path string) ([]string, error) { return []string{path}, nil }
	bondStorageCanonicalPath = func(path string) (string, error) { return path, nil }
	state, source, missing, idle := "running", "/mnt/other/disk", false, true
	observedID := vmID
	bondStorageJobIdle = func(context.Context, string) bool { return idle }
	bondStorageVirsh = func(_ context.Context, args ...string) ([]byte, error) {
		switch args[0] {
		case "list":
			return []byte(observedID), nil
		case "domstate":
			return []byte(state), nil
		case "dumpxml":
			if missing {
				return nil, errors.New("unavailable")
			}
			return []byte(`<domain><uuid>` + observedID + `</uuid><devices><disk type="file" device="disk"><source file="` + source + `"/></disk></devices></domain>`), nil
		}
		return nil, errors.New("unexpected")
	}
	check := func(context.Context) error { return nil }
	run := func() error {
		_, err := engine.SnapshotBondStorageUsers(context.Background(), dir, "op", []protocol.StorageRegistration{selected}, nil, check)
		return err
	}
	if err := run(); err != nil {
		t.Fatalf("unaffected running VM: %v", err)
	}
	bondStorageImageChain = func(_ context.Context, path string) ([]string, error) {
		return []string{path, "/mnt/selected/backing"}, nil
	}
	if err := run(); err == nil {
		t.Fatal("affected backing chain accepted")
	}
	bondStorageImageChain = func(_ context.Context, path string) ([]string, error) { return []string{path}, nil }
	bondStorageCanonicalPath = func(path string) (string, error) {
		if path == "/mnt/other/disk" {
			return "/mnt/selected/disk", nil
		}
		return path, nil
	}
	if err := run(); err == nil {
		t.Fatal("affected alias accepted")
	}
	bondStorageCanonicalPath = func(path string) (string, error) { return path, nil }
	source = "/mnt/selected/disk"
	if err := run(); err == nil {
		t.Fatal("affected running VM accepted")
	}
	state = "shut off"
	if err := run(); err != nil {
		t.Fatalf("stopped affected VM: %v", err)
	}
	observedID = "22222222-2222-4222-8222-222222222222"
	if err := run(); err == nil {
		t.Fatal("unmanaged affected VM accepted")
	}
	observedID = vmID
	idle = false
	if err := run(); err == nil {
		t.Fatal("unknown domain job accepted")
	}
	idle = true
	missing = true
	if err := run(); err == nil {
		t.Fatal("missing XML accepted")
	}
	missing = false
	source = "/unregistered/disk"
	if err := run(); err == nil {
		t.Fatal("unknown source accepted")
	}
	source = "/mnt/selected/disk"
	spec.Disks[0].StorageID = "selected"
	save(managedJournal{Command: protocol.Command{OperationID: "pending", Kind: "vm-update", VM: &spec}, Result: protocol.Result{OperationID: "pending", Status: "pending"}})
	if err := run(); err == nil {
		t.Fatal("pending affected operation accepted")
	}
}

func TestBondStorageDomainPathsIgnoreHostLocalFirmware(t *testing.T) {
	const vmID = "11111111-1111-4111-8111-111111111111"
	setForTest(t, &firmwareVariablesDir, "/var/lib/libvirt/qemu/nvram")
	setForTest(t, &backupTPMStateRoot, "/var/lib/libvirt/swtpm")
	domain := func(nvram string) []byte {
		return []byte(`<domain><uuid>` + vmID + `</uuid><os><nvram>` + nvram + `</nvram></os><devices>` +
			`<disk type="file" device="disk"><source file="/mnt/selected/disk"/></disk>` +
			`<tpm model="tpm-crb"><backend type="emulator" version="2.0"><source type="dir" path="/var/lib/libvirt/swtpm/` + vmID + `/tpm2"/></backend></tpm></devices></domain>`)
	}
	paths, err := bondStorageDomainPaths(domain("/var/lib/libvirt/qemu/nvram/"+vmID+"_VARS.fd"), vmID)
	if err != nil || len(paths) != 1 || paths[0] != "/mnt/selected/disk" {
		t.Fatalf("host-local firmware must not be a storage source: %v %v", paths, err)
	}
	paths, err = bondStorageDomainPaths(domain("/mnt/selected/nvram/"+vmID+"_VARS.fd"), vmID)
	if err != nil || len(paths) != 2 {
		t.Fatalf("shared NVRAM must stay a storage source: %v %v", paths, err)
	}
}

func TestStoppedBondJournalPaths(t *testing.T) {
	const vmID = "11111111-1111-4111-8111-111111111111"
	path := lvmVolumePath(testVolumeGroup, lvmDiskName(vmID, 0))
	js := []managedJournal{
		{Command: protocol.Command{Kind: "vm-create", VM: &protocol.VMCreateSpec{ID: vmID}}, Result: protocol.Result{Status: "succeeded"}, Disks: []string{path, path + "/extra"}},
	}
	paths := stoppedBondJournalPaths(js)
	if !paths[path] || len(paths) != 1 {
		t.Fatalf("unexpected proven paths: %v", paths)
	}
}

func TestInspectBondStorageLVMPathWithoutLockspace(t *testing.T) {
	host := newSharedLVMHost()
	host.lockspace = ""
	setForTest(t, &nativeRun, host.run)
	storage := sharedLVMTestRegistration()
	storage.Identity.ISCSI = &protocol.ISCSIStorageIdentity{TargetIQN: storage.Source.ISCSI.TargetIQN, LUN: storage.Source.ISCSI.LUN, WWID: storage.Source.ISCSI.WWID, VolumeGroupUUID: testVolumeGroupUUID}
	if err := InspectBondStorageLVMPath(context.Background(), storage); err != nil {
		t.Fatalf("valid path without lockspace: %v", err)
	}
	storage.Identity.ISCSI.VolumeGroupUUID = "different"
	if err := InspectBondStorageLVMPath(context.Background(), storage); err == nil {
		t.Fatal("accepted changed volume group UUID")
	}
}

func TestBondStorageVolumeSnapshotAndReplay(t *testing.T) {
	const vm = "11111111-1111-4111-8111-111111111111"
	name := lvmDiskName(vm, 0)
	foreign := "foreign"
	active, exclusive, uuid := true, true, "lv-uuid"
	foreignActive := false
	opened, tagged, noLock := false, false, false
	var calls []string
	setForTest(t, &nativeRun, func(_ context.Context, command string, args ...string) ([]byte, error) {
		calls = append(calls, command+" "+strings.Join(args, " "))
		switch command {
		case "lvs":
			a, f := 0, 0
			if active {
				a = 1
			}
			if foreignActive {
				f = 1
			}
			tag, open := "", 0
			if tagged {
				tag = "foreign"
			}
			if opened {
				open = 1
			}
			return fmt.Appendf(nil, "%s|%s|%d|%s|%d\n%s|foreign-uuid|%d||0\n", name, uuid, a, tag, open, foreign, f), nil
		case "lvmlockctl":
			output := "info=ls vg_name=" + testVolumeGroup + " lm_type=sanlock create_done=1 create_fail=0\n"
			if active && !noLock {
				mode := "sh"
				if exclusive {
					mode = "ex"
				}
				output += "info=r name=" + uuid + " type=lv mode=" + mode + "\n"
			}
			if foreignActive {
				output += "info=r name=foreign-uuid type=lv mode=sh\n"
			}
			return []byte(output), nil
		case "lvchange":
			switch args[1] {
			case "n":
				active, exclusive = false, false
			case "ey":
				active, exclusive = true, true
			case "sy":
				active, exclusive = true, false
			default:
				return nil, errors.New("unexpected activation")
			}
			return nil, nil
		}
		return nil, errors.New("unexpected native call")
	})
	known := map[string]bool{lvmVolumePath(testVolumeGroup, name): true}
	foreignActive = true
	if _, err := SnapshotBondStorageVolumes(context.Background(), testVolumeGroup, known); err == nil {
		t.Fatal("foreign active volume accepted")
	}
	foreignActive = false
	for _, unsafe := range []struct {
		name string
		set  func(bool)
	}{
		{"open", func(v bool) { opened = v }},
		{"tagged", func(v bool) { tagged = v }},
		{"missing lock", func(v bool) { noLock = v }},
	} {
		t.Run(unsafe.name, func(t *testing.T) {
			unsafe.set(true)
			defer unsafe.set(false)
			if _, err := SnapshotBondStorageVolumes(context.Background(), testVolumeGroup, known); err == nil {
				t.Fatal("unsafe volume accepted")
			}
		})
	}
	volumes, err := SnapshotBondStorageVolumes(context.Background(), testVolumeGroup, known)
	if err != nil || len(volumes) != 1 || volumes[0].Name != name || volumes[0].UUID != uuid || volumes[0].Mode != "ey" {
		t.Fatalf("snapshot = %+v, %v", volumes, err)
	}
	vg := BondStorageVolumeGroup{Name: testVolumeGroup, Volumes: volumes}
	if err := changeBondStorageVolumes(context.Background(), vg, false); err != nil || active {
		t.Fatalf("deactivate: active=%v err=%v", active, err)
	}
	if err := changeBondStorageVolumes(context.Background(), vg, false); err != nil {
		t.Fatalf("deactivate replay: %v", err)
	}
	uuid = "different"
	if err := changeBondStorageVolumes(context.Background(), vg, true); err == nil || active {
		t.Fatal("reactivated changed volume identity")
	}
	uuid = "lv-uuid"
	if err := changeBondStorageVolumes(context.Background(), vg, true); err != nil || !active || !exclusive {
		t.Fatalf("restore: active=%v exclusive=%v err=%v", active, exclusive, err)
	}
	if err := changeBondStorageVolumes(context.Background(), vg, true); err != nil {
		t.Fatalf("restore replay: %v", err)
	}
	exclusive = false
	shared, err := SnapshotBondStorageVolumes(context.Background(), testVolumeGroup, known)
	if err != nil || len(shared) != 1 || shared[0].Mode != "sy" {
		t.Fatalf("shared lock snapshot = %+v, %v", shared, err)
	}
	vg.Volumes = shared
	if err := changeBondStorageVolumes(context.Background(), vg, false); err != nil {
		t.Fatalf("deactivate shared volume: %v", err)
	}
	if err := changeBondStorageVolumes(context.Background(), vg, true); err != nil || !active || exclusive {
		t.Fatalf("restore shared volume: active=%v exclusive=%v err=%v", active, exclusive, err)
	}
	for _, call := range calls {
		if strings.HasPrefix(call, "lvchange ") && !strings.HasSuffix(call, testVolumeGroup+"/"+name) {
			t.Fatalf("changed unrelated volume: %s", call)
		}
	}
}
