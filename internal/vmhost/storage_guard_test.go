// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestStorageStartupGuardRefusesUnavailableAndForeignDisks(t *testing.T) {
	var d domainXML
	if err := xml.Unmarshal([]byte(`<domain><uuid>11111111-1111-4111-8111-111111111111</uuid><devices><disk type="file" device="disk"><source file="/var/lib/storage/nex/vms/guest-11111111-1111-4111-8111-111111111111/disk-0.qcow2"/></disk></devices></domain>`), &d); err != nil {
		t.Fatal(err)
	}
	s := protocol.StorageRegistration{ID: "repo-one", Kind: "local", Path: "/var/lib/storage", Generation: 1}
	js := []managedJournal{{Command: protocol.Command{Kind: "storage-register", Storage: &s}, Result: protocol.Result{Status: "succeeded"}}}
	calls := 0
	verify := func(_ context.Context, got protocol.StorageRegistration) error {
		calls++
		if got.ID != s.ID {
			t.Fatalf("wrong repository: %s", got.ID)
		}
		return nil
	}
	if err := checkStorageStartup(context.Background(), d, js, verify); err != nil || calls != 1 {
		t.Fatalf("ready repository: %v, probes %d", err, calls)
	}
	if err := checkStorageStartup(context.Background(), d, js, func(context.Context, protocol.StorageRegistration) error { return errors.New("mount missing") }); err == nil {
		t.Fatal("unavailable repository admitted at libvirt startup")
	}
	if err := checkStorageStartup(context.Background(), d, nil, verify); err == nil {
		t.Fatal("unregistered managed disk admitted")
	}
	for _, other := range []string{"22222222-2222-4222-8222-222222222222", "11111111-1111-4111-8111-111111111112"} {
		d.UUID = other
		if err := checkStorageStartup(context.Background(), d, js, verify); err == nil {
			t.Fatalf("VM %s was admitted with another VM's disk", other)
		}
	}
	for _, invalid := range []string{"", "not-a-uuid", ".."} {
		d.UUID = invalid
		if err := checkStorageStartup(context.Background(), d, js, verify); err == nil {
			t.Fatal("disk admitted without valid VM identity")
		}
	}
	d.UUID = "11111111-1111-4111-8111-111111111111"
	d.Devices.Disks[0].Source.File = "/var/lib/storage-other/nex/vms/guest-11111111-1111-4111-8111-111111111111/disk.qcow2"
	if err := checkStorageStartup(context.Background(), d, js, verify); err == nil {
		t.Fatal("repository path prefix collision admitted")
	}
	js = append(js, managedJournal{Command: protocol.Command{VM: &protocol.VMCreateSpec{ID: d.UUID}}})
	d.Devices.Disks[0].Source.File = "/var/lib/unmanaged/disk.qcow2"
	if err := checkStorageStartup(context.Background(), d, js, verify); err == nil {
		t.Fatal("managed VM bypassed checks by changing its disk path")
	}
}

func TestStorageStartupGuardUsesMostSpecificRepository(t *testing.T) {
	const vm = "11111111-1111-4111-8111-111111111111"
	parent := protocol.StorageRegistration{ID: "parent", Kind: "local", Path: "/var/lib/libvirt/images", Generation: 1}
	nested := protocol.StorageRegistration{ID: "nested", Kind: "local", Path: "/var/lib/libvirt/images/placement-lab", Generation: 1}
	js := []managedJournal{
		{Command: protocol.Command{Kind: "storage-register", Storage: &parent}, Result: protocol.Result{Status: "succeeded"}},
		{Command: protocol.Command{Kind: "storage-register", Storage: &nested}, Result: protocol.Result{Status: "succeeded"}},
	}
	path := "/var/lib/libvirt/images/placement-lab/nex/vms/" + protocol.StorageFolder("guest", vm) + "/disk-0.qcow2"
	repository, err := storageStartupRepository(path, storageProjection(js))
	if err != nil || repository.ID != nested.ID {
		t.Fatalf("nested repository = %#v, %v", repository, err)
	}
	if repository, err = storageStartupRepository("/var/lib/libvirt/images/nex/vms/"+protocol.StorageFolder("guest", vm)+"/disk-0.qcow2", storageProjection(js)); err != nil || repository.ID != parent.ID {
		t.Fatalf("parent repository = %#v, %v", repository, err)
	}
	if repository, err = storageStartupRepository(path, map[string]protocol.StorageRegistration{
		"parent-one": {ID: "parent-one", Path: parent.Path},
		"parent-two": {ID: "parent-two", Path: parent.Path},
		"nested":     nested,
	}); err != nil || repository.ID != nested.ID {
		t.Fatalf("nested repository with ambiguous parent = %#v, %v", repository, err)
	}
	if _, err = storageStartupRepository(path, map[string]protocol.StorageRegistration{
		"one": {ID: "one", Path: nested.Path},
		"two": {ID: "two", Path: nested.Path},
	}); err == nil {
		t.Fatal("ambiguous equal repository roots admitted")
	}

	var d domainXML
	if err = xml.Unmarshal([]byte(`<domain><uuid>`+vm+`</uuid><devices><disk type="file" device="disk"><source file="`+path+`"/></disk></devices></domain>`), &d); err != nil {
		t.Fatal(err)
	}
	verified := []string{}
	if err = checkStorageStartup(context.Background(), d, js, func(_ context.Context, got protocol.StorageRegistration) error {
		verified = append(verified, got.ID)
		return nil
	}); err != nil || len(verified) != 1 || verified[0] != nested.ID {
		t.Fatalf("nested startup = %v, verified %v", err, verified)
	}
	d.UUID = "22222222-2222-4222-8222-222222222222"
	if err = checkStorageStartup(context.Background(), d, js, func(context.Context, protocol.StorageRegistration) error { return nil }); err == nil {
		t.Fatal("nested repository admitted another VM disk")
	}
	d.UUID = vm
	if err = checkStorageStartup(context.Background(), d, js, func(_ context.Context, got protocol.StorageRegistration) error {
		if got.ID != nested.ID {
			t.Fatalf("unavailable check used parent repository %q", got.ID)
		}
		return errors.New("nested repository unavailable")
	}); err == nil {
		t.Fatal("unavailable nested repository admitted through its parent")
	}
}

func TestStorageStartupDiskRefusesAliases(t *testing.T) {
	path := filepath.Join(t.TempDir(), "disk.qcow2")
	if err := os.WriteFile(path, []byte("disk"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := startupDiskFile(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, path+"-symlink"); err != nil {
		t.Fatal(err)
	}
	if err := startupDiskFile(path + "-symlink"); err == nil {
		t.Fatal("symlink admitted")
	}
	if err := os.Link(path, path+"-hardlink"); err != nil {
		t.Fatal(err)
	}
	if err := startupDiskFile(path); err == nil {
		t.Fatal("hardlink alias admitted")
	}
}

func TestClusterVMStartPermitIsSingleUse(t *testing.T) {
	state := t.TempDir()
	const vm = "11111111-1111-4111-8111-111111111111"
	if _, err := consumeClusterVMStartPermit(state, vm); err == nil {
		t.Fatal("shared VM started without a Core permit")
	}
	if err := WriteClusterVMStartPermit(state, vm, strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	if _, err := consumeClusterVMStartPermit(state, vm); err != nil {
		t.Fatal(err)
	}
	if _, err := consumeClusterVMStartPermit(state, vm); err == nil {
		t.Fatal("stale permit admitted a second local/autostart execution")
	}
	if err := WriteClusterVMStartPermit(state, vm, strings.Repeat("b", 64)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clusterVMStartPermitPath(state, vm), []byte(`{"VMID":"`+vm+`","Permit":"`+strings.Repeat("b", 64)+`","BootID":"11111111-1111-4111-8111-111111111111"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := consumeClusterVMStartPermit(state, vm); err == nil {
		t.Fatal("permit from another boot was admitted")
	}
}

func TestClusterVMStartPermitRejectsSameBootStaleEpoch(t *testing.T) {
	state := t.TempDir()
	const vm = "11111111-1111-4111-8111-111111111111"
	if err := WriteClusterVMStartPermitAdmission(state, "cluster-1", "host-a", vm, 1, strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	stale, err := os.ReadFile(clusterVMStartPermitPath(state, vm))
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteClusterVMStartPermitAdmission(state, "cluster-1", "host-a", vm, 2, strings.Repeat("b", 64)); err != nil {
		t.Fatal(err)
	}
	// Simulate a same-boot process crash restoring an older private permit after
	// the master has issued a newer epoch.  The current admission record wins.
	if err := os.WriteFile(clusterVMStartPermitPath(state, vm), stale, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := consumeClusterVMStartPermit(state, vm); err == nil {
		t.Fatal("same-boot stale epoch permit was admitted")
	}
}

func TestStorageGuardPreservesIndependentApplianceWithoutJournal(t *testing.T) {
	ctx := context.Background()
	state := t.TempDir()
	// The appliance keeps its files in nex/controller, outside every managed VM directory.
	dir := "/var/lib/libvirt/images/nex/controller/5fd4c1fa-5c4c-43cf-91c2-8f42ef87db8d/"
	for _, disks := range []string{
		`<disk type="file" device="disk"><source file="` + dir + `controller.qcow2"/></disk>`,
		`<disk type="file" device="disk"><source file="` + dir + `system-` + strings.Repeat("a", 64) + `.img"/></disk><disk type="file" device="disk"><source file="` + dir + `controller-data.qcow2"/></disk>`,
	} {
		appliance := `<domain><uuid>5fd4c1fa-5c4c-43cf-91c2-8f42ef87db8d</uuid><devices>` + disks + `<disk type="file" device="cdrom"><source file="` + dir + `seed.iso"/></disk></devices></domain>`
		if err := StorageGuard(ctx, state, strings.NewReader(appliance)); err != nil {
			t.Fatal(err)
		}
	}
	if err := StorageGuard(ctx, state, strings.NewReader(`<domain><uuid>11111111-1111-4111-8111-111111111111</uuid><devices><disk type="file" device="disk"><source file="/var/lib/storage/nex/vms/guest-11111111/disk.qcow2"/></disk></devices></domain>`)); err == nil {
		t.Fatal("managed disk started after journal loss")
	}
	for _, input := range []string{`<domain`, `<other/>`, strings.Repeat("x", (1<<20)+1)} {
		if err := StorageGuard(ctx, state, strings.NewReader(input)); err == nil {
			t.Fatal("invalid domain input admitted")
		}
	}
}

func TestStorageGuardRefusesUnresolvedSnapshotStateBeforeManagedVMStart(t *testing.T) {
	const vmID = "11111111-1111-4111-8111-111111111111"
	for _, tc := range []struct {
		name    string
		journal managedJournal
		want    string
	}{
		{
			name:    "local snapshot intent",
			journal: snapshotGuardJournal(vmID, "snapshot-intent", false),
			want:    "snapshot task for this VM is unfinished",
		},
		{
			name:    "master snapshot reservation and local intent",
			journal: snapshotGuardJournal(vmID, "snapshot-reservation", true),
			want:    "snapshot task for this VM is unfinished",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := t.TempDir()
			e := NewManaged(filepath.Join(state, JournalDir))
			if err := os.MkdirAll(e.stateDir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := e.save(storageGuardRegistrationJournal()); err != nil {
				t.Fatal(err)
			}
			if err := e.save(tc.journal); err != nil {
				t.Fatal(err)
			}
			domain := `<domain><uuid>` + vmID + `</uuid><devices><disk type="file" device="disk"><source file="/srv/nex/vms/` + protocol.StorageFolder("guest", vmID) + `/disk-0.qcow2"/><target dev="vda"/></disk></devices></domain>`
			js, err := e.journals()
			if err != nil {
				t.Fatal(err)
			}
			var parsed domainXML
			if err := xml.Unmarshal([]byte(domain), &parsed); err != nil {
				t.Fatal(err)
			}
			probes := 0
			err = checkStorageStartup(t.Context(), parsed, js, func(context.Context, protocol.StorageRegistration) error {
				probes++
				return nil
			})
			if err == nil || !strings.Contains(err.Error(), tc.want) || probes != 0 {
				t.Fatalf("startup recovery refusal=%v, repository probes=%d", err, probes)
			}
			err = StorageGuard(t.Context(), state, strings.NewReader(domain))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("managed VM start with unresolved snapshot state: %v", err)
			}
		})
	}
}

func TestStorageGuardAllowsSettledSnapshotIntent(t *testing.T) {
	const vmID = "11111111-1111-4111-8111-111111111111"
	j := snapshotGuardJournal(vmID, "snapshot-settled", true)
	j.Result = protocol.Result{OperationID: "snapshot-settled", Status: "succeeded"}
	j.RecoveryStage = "completed"
	j.RecoveryOutcome = "completed"
	j.RecoverySettled = true
	var parsed domainXML
	if err := xml.Unmarshal([]byte(`<domain><uuid>`+vmID+`</uuid><devices><disk type="file" device="disk"><source file="/srv/nex/vms/`+protocol.StorageFolder("guest", vmID)+`/disk-0.qcow2"/><target dev="vda"/></disk></devices></domain>`), &parsed); err != nil {
		t.Fatal(err)
	}
	probes := 0
	if err := checkStorageStartup(t.Context(), parsed, []managedJournal{storageGuardRegistrationJournal(), j}, func(context.Context, protocol.StorageRegistration) error {
		probes++
		return nil
	}); err != nil || probes != 1 {
		t.Fatalf("settled snapshot startup = %v, repository probes = %d", err, probes)
	}
}

func storageGuardRegistrationJournal() managedJournal {
	registration := protocol.StorageRegistration{ID: "local-repository", ClusterID: "p", HostID: "h", Name: "Local", Kind: "local", Path: "/srv", Generation: 1}
	return managedJournal{
		Command: protocol.Command{OperationID: "storage-registration", Kind: "storage-register", Storage: &registration},
		Result:  protocol.Result{OperationID: "storage-registration", Status: "succeeded"},
		Stage:   "registered",
	}
}

func snapshotGuardJournal(vmID, operationID string, reserved bool) managedJournal {
	vm := managedTestVM()
	vm.ID = vmID
	vm.Folder = testVMFolder(vm)
	vm.Disks[0].StorageID = "local-repository"
	command, snapshot, reservation := managedRecoveryEntryForTest(vm, operationID)
	journal := managedJournal{
		Command: command, Snapshot: &snapshot,
		Result: protocol.Result{OperationID: operationID, Status: "needs_attention"},
		Stage:  "snapshot-reserved", RecoveryStage: "local-intent",
	}
	if reserved {
		journal.RecoveryReservation = &reservation
		journal.RecoveryStage = "reserved"
	}
	return journal
}

// Admission sends a private-network NIC to the master, so a restricted host's hook treats it as
// shared even when every disk is local; a NIC on a host-local bridge is not.
func TestStorageGuardRefusesAPrivateNetworkGuestOnARestrictedHost(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Dir(filepath.Join(dir, "cluster/peer.json")), 0700)
	if err := os.WriteFile(filepath.Join(dir, "cluster/peer.json"), []byte(`{"Restricted":{"Reason":"this host's cluster authority was superseded"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	e := NewManaged(filepath.Join(dir, JournalDir))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	bridge, _ := PrivateNetworkDevices("private-1")
	private := protocol.NetworkRegistration{ID: "private-1", ClusterID: "p", HostID: "h", Name: "Private", Kind: "private", Source: bridge, Generation: 1, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450}}
	for _, j := range []managedJournal{storageGuardRegistrationJournal(), {
		Command: protocol.Command{OperationID: "private-registration", Kind: "network-register", Network: &private},
		Result:  protocol.Result{OperationID: "private-registration", Status: "succeeded"},
	}} {
		if err := e.save(j); err != nil {
			t.Fatal(err)
		}
	}
	domain := func(bridge string) string {
		const vm = "11111111-1111-4111-8111-111111111111"
		return `<domain><uuid>` + vm + `</uuid><devices><disk type="file" device="disk"><source file="/srv/nex/vms/` + protocol.StorageFolder("guest", vm) + `/disk-0.qcow2"/><target dev="vda"/></disk><interface type="bridge"><source bridge="` + bridge + `"/></interface></devices></domain>`
	}
	err := StorageGuard(t.Context(), dir, strings.NewReader(domain(bridge)))
	if err == nil || !strings.Contains(err.Error(), "restricted") {
		t.Fatalf("a restricted host started a local-disk guest on a private network: %v", err)
	}
	if err = StorageGuard(t.Context(), dir, strings.NewReader(domain("br0"))); err != nil && strings.Contains(err.Error(), "restricted") {
		t.Fatalf("a restricted host refused a host-local network guest for its restriction: %v", err)
	}
}

// A read-only CD-ROM ISO stored on cluster-shared NFS/SMB storage must still have its repository
// verified at startup, but must not make a local-disk guest require a shared execution permit or
// trigger shared-guest restriction. Conversely, a shared writable disk must still require a permit
// even when a CD-ROM on the same shared repository appears before it in the domain XML.
func TestStorageGuardSharedISOOnLocalDiskVMDoesNotRequireExecutionPermit(t *testing.T) {
	dir := t.TempDir()
	localRoot := filepath.Join(dir, "local-storage")
	sharedRoot := filepath.Join(dir, "nfs-storage")
	const vm = "11111111-1111-4111-8111-111111111111"

	localDisk := filepath.Join(localRoot, "nex/vms", protocol.StorageFolder("guest", vm), "disk-0.qcow2")
	sharedDisk := filepath.Join(sharedRoot, "nex/vms", protocol.StorageFolder("guest", vm), "disk-0.qcow2")
	sharedISO := filepath.Join(sharedRoot, "isos", "ubuntu.iso")
	for _, p := range []string{localDisk, sharedDisk, sharedISO} {
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("image"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	e := NewManaged(filepath.Join(dir, JournalDir))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	localReg := protocol.StorageRegistration{ID: "local-repo", ClusterID: "p", HostID: "h", Name: "Local", Kind: "local", Path: localRoot, Generation: 1}
	sharedIntent := protocol.StorageRegistration{
		ID: "nfs-repo", ClusterID: "p", HostID: "h", Name: "Shared NFS", Kind: protocol.StorageKindNFS, Generation: 1,
		Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/isos"}},
	}
	sharedReg := sharedIntent
	sharedReg.Path = sharedRoot
	for _, j := range []managedJournal{
		{Command: protocol.Command{OperationID: "reg-local", Kind: "storage-register", Storage: &localReg}, Result: protocol.Result{OperationID: "reg-local", Status: "succeeded"}, Stage: "registered"},
		{Command: protocol.Command{OperationID: "reg-nfs", Kind: "storage-register", Storage: &sharedIntent}, AppliedStorage: &sharedReg, Result: protocol.Result{OperationID: "reg-nfs", Status: "succeeded"}, Stage: "registered"},
	} {
		if err := e.save(j); err != nil {
			t.Fatal(err)
		}
	}

	localWithSharedISO := `<domain><uuid>` + vm + `</uuid><devices>` +
		`<disk type="file" device="disk"><source file="` + localDisk + `"/><target dev="vda"/></disk>` +
		`<disk type="file" device="cdrom"><source file="` + sharedISO + `"/><target dev="sda"/><readonly/></disk>` +
		`</devices></domain>`

	verified := map[string]int{}
	verifyOK := func(_ context.Context, s protocol.StorageRegistration) error {
		verified[s.ID]++
		return nil
	}
	if err := storageGuard(t.Context(), dir, strings.NewReader(localWithSharedISO), verifyOK); err != nil {
		t.Fatalf("local-disk VM with shared ISO refused without permit: %v", err)
	}
	if verified[localReg.ID] != 1 || verified[sharedReg.ID] != 1 {
		t.Fatalf("expected both local and shared ISO repositories to be verified once, got %v", verified)
	}

	// A shared CD-ROM missing <readonly/> is treated fail-closed as shared writable media.
	writableSharedCDROM := `<domain><uuid>` + vm + `</uuid><devices>` +
		`<disk type="file" device="disk"><source file="` + localDisk + `"/><target dev="vda"/></disk>` +
		`<disk type="file" device="cdrom"><source file="` + sharedISO + `"/><target dev="sda"/></disk>` +
		`</devices></domain>`
	if err := storageGuard(t.Context(), dir, strings.NewReader(writableSharedCDROM), verifyOK); err == nil || !strings.Contains(err.Error(), "start this shared-storage VM through Nex Core") {
		t.Fatalf("non-readonly shared cdrom did not require a Core execution permit: %v", err)
	}

	// An omitted device attribute defaults to "disk" in libvirt and must still require a permit.
	omittedDeviceSharedDisk := `<domain><uuid>` + vm + `</uuid><devices>` +
		`<disk type="file"><source file="` + sharedDisk + `"/><target dev="vda"/></disk>` +
		`</devices></domain>`
	if err := storageGuard(t.Context(), dir, strings.NewReader(omittedDeviceSharedDisk), verifyOK); err == nil || !strings.Contains(err.Error(), "start this shared-storage VM through Nex Core") {
		t.Fatalf("shared disk with omitted device attribute bypassed Core execution permit: %v", err)
	}

	// Unsupported writable device types ("lun", "floppy") on a managed VM must fail closed.
	for _, devType := range []string{"lun", "floppy"} {
		badDevice := `<domain><uuid>` + vm + `</uuid><devices>` +
			`<disk type="file" device="disk"><source file="` + localDisk + `"/><target dev="vda"/></disk>` +
			`<disk type="file" device="` + devType + `"><source file="` + sharedDisk + `"/><target dev="vdb"/></disk>` +
			`</devices></domain>`
		if err := storageGuard(t.Context(), dir, strings.NewReader(badDevice), verifyOK); err == nil || !strings.Contains(err.Error(), "not a disk or CD drive") {
			t.Fatalf("managed VM with device=%q was not refused fail-closed: %v", devType, err)
		}
	}

	// If the shared ISO repository is unavailable, startup must still be blocked.
	if err := storageGuard(t.Context(), dir, strings.NewReader(localWithSharedISO), func(_ context.Context, s protocol.StorageRegistration) error {
		if s.ID == sharedReg.ID {
			return errors.New("nfs mount missing")
		}
		return nil
	}); err == nil || !strings.Contains(err.Error(), "storage is unavailable or was replaced") {
		t.Fatalf("local-disk VM with unavailable shared ISO was not blocked: %v", err)
	}

	// A shared writable disk must still demand a Core execution permit, even when a CD-ROM
	// from the same shared repository appears before it in the XML.
	sharedDiskAfterSharedISO := `<domain><uuid>` + vm + `</uuid><devices>` +
		`<disk type="file" device="cdrom"><source file="` + sharedISO + `"/><target dev="sda"/><readonly/></disk>` +
		`<disk type="file" device="disk"><source file="` + sharedDisk + `"/><target dev="vda"/></disk>` +
		`</devices></domain>`
	if err := storageGuard(t.Context(), dir, strings.NewReader(sharedDiskAfterSharedISO), verifyOK); err == nil || !strings.Contains(err.Error(), "start this shared-storage VM through Nex Core") {
		t.Fatalf("shared-disk VM after shared ISO did not require a Core execution permit: %v", err)
	}
	if err := WriteClusterVMStartPermit(dir, vm, strings.Repeat("c", 64)); err != nil {
		t.Fatal(err)
	}
	if err := storageGuard(t.Context(), dir, strings.NewReader(sharedDiskAfterSharedISO), verifyOK); err != nil {
		t.Fatalf("shared-disk VM with valid Core execution permit was refused: %v", err)
	}

	// A shared LVM block disk paired with a read-only shared NFS ISO must still require a permit.
	iscsiIntent := protocol.StorageRegistration{
		ID: "iscsi-repo", ClusterID: "p", HostID: "h", Name: "Shared iSCSI", Kind: protocol.StorageKindISCSI, Generation: 1,
		Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{
			Portal: "192.0.2.20:3260", TargetIQN: "iqn.2026-01.example.test:lun0", WWID: "36001405aabbccdd1122334455667788",
			Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: lvmTestVG,
		}},
	}
	iscsiApplied := iscsiIntent
	iscsiApplied.Path = "/dev/" + lvmTestVG
	if err := e.save(managedJournal{
		Command: protocol.Command{OperationID: "reg-iscsi", Kind: "storage-register", Storage: &iscsiIntent}, AppliedStorage: &iscsiApplied,
		Result: protocol.Result{OperationID: "reg-iscsi", Status: "succeeded"}, Stage: "registered",
	}); err != nil {
		t.Fatal(err)
	}
	sharedBlockWithISO := `<domain><uuid>` + vm + `</uuid><devices>` +
		`<disk type="file" device="cdrom"><source file="` + sharedISO + `"/><target dev="sda"/><readonly/></disk>` +
		`<disk type="block" device="disk"><source dev="/dev/` + lvmTestVG + `/nex-` + vm + `-disk0"/><target dev="vda"/></disk>` +
		`</devices></domain>`
	if err := storageGuard(t.Context(), dir, strings.NewReader(sharedBlockWithISO), verifyOK); err == nil || !strings.Contains(err.Error(), "start this shared-storage VM through Nex Core") {
		t.Fatalf("shared LVM block VM with shared ISO did not require a Core execution permit: %v", err)
	}

	// On a restricted host, a local-disk VM with only a shared read-only ISO is still local,
	// whereas a shared-disk VM is refused for host restriction.
	os.MkdirAll(filepath.Dir(filepath.Join(dir, "cluster/peer.json")), 0700)
	if err := os.WriteFile(filepath.Join(dir, "cluster/peer.json"), []byte(`{"Restricted":{"Reason":"this host's cluster authority was superseded"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := storageGuard(t.Context(), dir, strings.NewReader(localWithSharedISO), verifyOK); err != nil {
		t.Fatalf("restricted host refused local-disk VM with shared ISO: %v", err)
	}
	if err := storageGuard(t.Context(), dir, strings.NewReader(sharedDiskAfterSharedISO), verifyOK); err == nil || !strings.Contains(err.Error(), "restricted") {
		t.Fatalf("restricted host did not refuse shared-disk VM: %v", err)
	}
}

func writeGuardClusterReplica(t *testing.T, dir string, membership protocol.ClusterMembership, verified bool) {
	t.Helper()
	record := clusterReplicaRecord{
		Verified: verified,
		Replica: protocol.ClusterAuthorityReplica{
			ClusterID:    membership.ClusterID,
			MasterHostID: membership.MasterHostID,
			Membership:   membership,
		},
	}
	b, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, clusterReplicaFileName), b, 0600); err != nil {
		t.Fatal(err)
	}
}

func writeGuardClusterRecords(t *testing.T, dir, hostID string, membership protocol.ClusterMembership) {
	t.Helper()
	b, err := json.Marshal(map[string]string{"host_id": hostID})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "state.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	b, err = json.Marshal(map[string]any{"Membership": membership})
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Dir(filepath.Join(dir, "cluster/peer.json")), 0700)
	if err = os.WriteFile(filepath.Join(dir, "cluster/peer.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
}

// libvirt starts its autostart domains at boot, before Core's agent runs, so no
// agent-side admission sees them. This hook is the only early gate they pass.
func TestClusterHostDrainedRefusesManagedStart(t *testing.T) {
	dir := t.TempDir()
	if err := clusterHostDrained(dir); err != nil {
		t.Fatalf("a host that is in no cluster was refused: %v", err)
	}
	running := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "host-a", Generation: 1, Members: []protocol.ClusterMember{
		{HostID: "host-a", Hostname: "host-a", CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
	}}
	writeGuardClusterRecords(t, dir, "host-a", running)
	if err := clusterHostDrained(dir); err != nil {
		t.Fatalf("a host that is not drained was refused: %v", err)
	}
	drained := running
	drained.Members = []protocol.ClusterMember{{HostID: "host-a", Hostname: "host-a", CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready", Maintenance: true}}
	writeGuardClusterRecords(t, dir, "host-a", drained)
	err := clusterHostDrained(dir)
	if err == nil || !strings.Contains(err.Error(), "maintenance mode") {
		t.Fatalf("drained refusal = %v", err)
	}
	// Another host's drain is not this host's.
	writeGuardClusterRecords(t, dir, "host-b", drained)
	if err = clusterHostDrained(dir); err != nil {
		t.Fatalf("a host was refused for another host's drain: %v", err)
	}
	// A present but unreadable membership record fails closed.
	os.MkdirAll(filepath.Dir(filepath.Join(dir, "cluster/peer.json")), 0700)
	if err = os.WriteFile(filepath.Join(dir, "cluster/peer.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = clusterHostDrained(dir); err == nil {
		t.Fatal("an unreadable cluster membership record allowed a managed start")
	}
}

// A host's command journal in state.json can legitimately exceed the 4 MiB cluster-peer limit;
// the libvirt start hook must still read host_id for both normal starts and maintenance refusals,
// while failing closed on corrupt state.json.
func TestClusterHostDrainedReadsHostIDFromLargeStateJSON(t *testing.T) {
	dir := t.TempDir()
	running := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "host-a", Generation: 1, Members: []protocol.ClusterMember{
		{HostID: "host-a", Hostname: "host-a", CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
	}}
	writeGuardClusterRecords(t, dir, "host-a", running)

	largeState, err := json.Marshal(map[string]any{
		"host_id": "host-a",
		"journal": map[string]any{
			"op-large": map[string]any{
				"status":  "succeeded",
				"payload": strings.Repeat("x", clusterStateJSONLimit+65536),
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(largeState) <= clusterStateJSONLimit {
		t.Fatalf("test fixture is not larger than clusterStateJSONLimit: %d", len(largeState))
	}
	if err = os.WriteFile(filepath.Join(dir, "state.json"), largeState, 0600); err != nil {
		t.Fatal(err)
	}
	if err = clusterHostDrained(dir); err != nil {
		t.Fatalf("a valid host with a large state.json was refused: %v", err)
	}

	drained := running
	drained.Members = []protocol.ClusterMember{{HostID: "host-a", Hostname: "host-a", CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready", Maintenance: true}}
	peer, err := json.Marshal(map[string]any{"Membership": drained})
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Dir(filepath.Join(dir, "cluster/peer.json")), 0700)
	if err = os.WriteFile(filepath.Join(dir, "cluster/peer.json"), peer, 0600); err != nil {
		t.Fatal(err)
	}
	if err = clusterHostDrained(dir); err == nil || !strings.Contains(err.Error(), "maintenance mode") {
		t.Fatalf("a drained host with a large state.json was not refused for maintenance: %v", err)
	}

	for name, bad := range map[string]string{
		"truncated": "{",
		"empty":     "",
		"null":      "null",
		"trailing":  `{"host_id":"host-a"}garbage`,
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(bad), 0600); err != nil {
				t.Fatal(err)
			}
			if err := clusterHostDrained(dir); err == nil || !strings.Contains(err.Error(), "identity record") {
				t.Fatalf("corrupt state.json (%s) result = %v", name, err)
			}
		})
	}
}

// A member's own cluster/peer.json membership is stale after join; the libvirt hook must read
// the verified authority replica for the drain flag.
func TestClusterHostDrainedReadsMemberReplica(t *testing.T) {
	dir := t.TempDir()
	peerMembership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "host-a", Generation: 4, Members: []protocol.ClusterMember{
		{HostID: "host-a", Hostname: "host-a", CertificateSHA256: strings.Repeat("a", 64), Generation: 4, Status: "ready"},
		{HostID: "host-b", Hostname: "host-b", CertificateSHA256: strings.Repeat("b", 64), Generation: 4, Status: "ready"},
	}}
	writeGuardClusterRecords(t, dir, "host-b", peerMembership)
	replicaMembership := peerMembership
	replicaMembership.Members[1].Maintenance = true
	writeGuardClusterReplica(t, dir, replicaMembership, true)
	if err := clusterHostDrained(dir); err == nil || !strings.Contains(err.Error(), "maintenance mode") {
		t.Fatalf("member replica drain refusal = %v", err)
	}
	// An unverified replica does not override the member's own stale membership.
	if err := os.Remove(filepath.Join(dir, clusterReplicaFileName)); err != nil {
		t.Fatal(err)
	}
	writeGuardClusterReplica(t, dir, replicaMembership, false)
	if err := clusterHostDrained(dir); err != nil {
		t.Fatalf("an unverified replica overrode peer membership: %v", err)
	}
}

// The whole point of the hook: a managed local-storage domain, the shape the shared-storage
// gate above it never sees, is refused on a drained host.
func TestStorageGuardRefusesAManagedGuestOnADrainedHost(t *testing.T) {
	dir := t.TempDir()
	const vm = "11111111-1111-4111-8111-111111111111"
	writeGuardClusterRecords(t, dir, "host-a", protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "host-a", Generation: 1, Members: []protocol.ClusterMember{
		{HostID: "host-a", Hostname: "host-a", CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready", Maintenance: true},
	}})
	domain := `<domain><uuid>` + vm + `</uuid><devices><disk type="file" device="disk"><source file="/var/lib/storage/nex/vms/` + protocol.StorageFolder("guest", vm) + `/disk.qcow2"/></disk></devices></domain>`
	err := StorageGuard(t.Context(), dir, strings.NewReader(domain))
	if err == nil || !strings.Contains(err.Error(), "maintenance mode") {
		t.Fatalf("a drained host started a managed guest: %v", err)
	}
}

// A restricted host starts no guest another host could also start: a direct virsh start or a
// libvirt autostart of a shared-storage guest is refused here, in the restriction's own words,
// before its repository is touched. A local guest conflicts with no one, and an independent
// appliance is not Core's to refuse.
func TestStorageGuardRefusesOnlySharedGuestsOnARestrictedHost(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Dir(filepath.Join(dir, "cluster/peer.json")), 0700)
	if err := os.WriteFile(filepath.Join(dir, "cluster/peer.json"), []byte(`{"Restricted":{"Reason":"this host's cluster authority was superseded"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	e := NewManaged(filepath.Join(dir, JournalDir))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	intent := protocol.StorageRegistration{ID: "shared-repository", ClusterID: "p", HostID: "h", Name: "Shared", Kind: protocol.StorageKindNFS, Generation: 1,
		Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/exports"}}}
	applied := intent
	applied.Path = "/srv-shared"
	for _, j := range []managedJournal{storageGuardRegistrationJournal(), {
		Command: protocol.Command{OperationID: "shared-registration", Kind: "storage-register", Storage: &intent}, AppliedStorage: &applied,
		Result: protocol.Result{OperationID: "shared-registration", Status: "succeeded"}, Stage: "registered",
	}} {
		if err := e.save(j); err != nil {
			t.Fatal(err)
		}
	}
	domain := func(vm, root string) string {
		return `<domain><uuid>` + vm + `</uuid><devices><disk type="file" device="disk"><source file="` + root + `/nex/vms/` + protocol.StorageFolder("guest", vm) + `/disk-0.qcow2"/><target dev="vda"/></disk></devices></domain>`
	}
	err := StorageGuard(t.Context(), dir, strings.NewReader(domain("22222222-2222-4222-8222-222222222222", "/srv-shared")))
	if err == nil || !strings.Contains(err.Error(), "restricted") {
		t.Fatalf("a restricted host started a shared-storage guest: %v", err)
	}
	if err = StorageGuard(t.Context(), dir, strings.NewReader(domain("11111111-1111-4111-8111-111111111111", "/srv"))); err != nil && strings.Contains(err.Error(), "restricted") {
		t.Fatalf("a restricted host refused a local guest for its restriction: %v", err)
	}
	appliance := `<domain><uuid>appliance</uuid><devices><disk type="file" device="disk"><source file="/var/lib/libvirt/images/nex/controller/5fd4c1fa-5c4c-43cf-91c2-8f42ef87db8d/controller.qcow2"/></disk></devices></domain>`
	if err = StorageGuard(t.Context(), dir, strings.NewReader(appliance)); err != nil {
		t.Fatalf("a restricted host refused an unmanaged appliance: %v", err)
	}
}

// Native libvirt autostart remains off on every pass; Core keeps desired intent in the VM spec.
func TestSetManagedVMAutostartAlwaysSuppressesWithoutRewritingTheDefinition(t *testing.T) {
	dir := t.TempDir()
	calls := filepath.Join(dir, "virsh-calls")
	fakeCommand(t, "virsh", `echo "$@" >> `+calls+`; case "$3" in dominfo) echo 'Autostart: disable';; esac; exit 0`)
	e := NewManaged(filepath.Join(dir, JournalDir))
	if err := os.MkdirAll(filepath.Join(dir, JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	v := protocol.VMCreateSpec{ID: "11111111-1111-4111-8111-111111111111", Autostart: true}
	if err := e.SetManagedVMAutostart(t.Context(), v); err != nil {
		t.Fatalf("suppress: %v", err)
	}
	if err := e.SetManagedVMAutostart(t.Context(), v); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	b, err := os.ReadFile(calls)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 4 || !strings.Contains(lines[0], "autostart --disable") || !strings.Contains(lines[1], "dominfo") ||
		!strings.Contains(lines[2], "autostart --disable") || !strings.Contains(lines[3], "dominfo") {
		t.Fatalf("virsh calls = %q", lines)
	}
	if !v.Autostart {
		t.Fatal("the suppression rewrote the caller's definition")
	}
}

func TestSetManagedVMAutostartRefusesUnconfirmedNativeFlag(t *testing.T) {
	for name, info := range map[string]string{"enabled": "Autostart: enable", "missing": "Name: guest", "malformed": "Autostart: perhaps"} {
		t.Run(name, func(t *testing.T) {
			fakeCommand(t, "virsh", `case "$3" in
autostart) exit 0;;
dominfo) echo '`+info+`';;
*) exit 2;; esac`)
			e := NewManaged(filepath.Join(t.TempDir(), JournalDir))
			v := protocol.VMCreateSpec{ID: "11111111-1111-4111-8111-111111111111", Autostart: true}
			if err := e.SetManagedVMAutostart(t.Context(), v); err == nil || !strings.Contains(err.Error(), "autostart is off") {
				t.Fatalf("unconfirmed native autostart result: %v", err)
			}
		})
	}
}

// A restarted master with ready members starts its guests again: only a recorded restriction
// refuses a start, never the boot itself.
func TestClusterHostRestrictedAdmitsRestartedMasterWithReadyPeer(t *testing.T) {
	dir := t.TempDir()
	membership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "host-a", Generation: 1, Members: []protocol.ClusterMember{
		{HostID: "host-a", Hostname: "host-a", CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
		{HostID: "host-b", Hostname: "host-b", CertificateSHA256: strings.Repeat("b", 64), Generation: 1, Status: "ready"},
	}}
	peer, err := json.Marshal(map[string]any{"Membership": membership})
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Dir(filepath.Join(dir, "cluster/peer.json")), 0700)
	if err = os.WriteFile(filepath.Join(dir, "cluster/peer.json"), peer, 0600); err != nil {
		t.Fatal(err)
	}
	if err = clusterHostRestricted(dir); err != nil {
		t.Fatalf("an unrestricted restarted master was refused: %v", err)
	}
}
