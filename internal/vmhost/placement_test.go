// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestPlacementRejectsUnreadableNativeDomain(t *testing.T) {
	fakeCommand(t, "virsh", `case "$*" in
*'list --all --uuid'*) echo '22222222-2222-4222-8222-222222222222' ;;
*'list --all --name'*) echo other ;;
*dumpxml*) echo '<domain><devices>' ;;
*) exit 1 ;;
esac`)
	if err := placementLibvirtConflict(context.Background(), protocol.VMCreateSpec{ID: "11111111-1111-4111-8111-111111111111", Name: "guest"}); !errors.As(err, new(PlacementUnobserved)) {
		t.Fatalf("unreadable native VM inventory = %v, want PlacementUnobserved", err)
	}
	fakeCommand(t, "virsh", `exit 1`) // libvirt not answering
	if err := placementLibvirtConflict(context.Background(), protocol.VMCreateSpec{ID: "11111111-1111-4111-8111-111111111111", Name: "guest"}); !errors.As(err, new(PlacementUnobserved)) {
		t.Fatalf("libvirt not answering = %v, want PlacementUnobserved", err)
	}
}

func TestPlacementRejectsMACStillLiveAfterUnplug(t *testing.T) {
	fakeCommand(t, "virsh", `case "$*" in
*'list --all --uuid'*) echo '22222222-2222-4222-8222-222222222222' ;;
*'list --all --name'*) echo other ;;
*'dumpxml'*'--inactive'*) echo '<domain><name>other</name><uuid>22222222-2222-4222-8222-222222222222</uuid><devices/></domain>' ;;
*dumpxml*) echo '<domain><name>other</name><uuid>22222222-2222-4222-8222-222222222222</uuid><devices><interface><mac address="52:54:00:aa:bb:cc"/></interface></devices></domain>' ;;
*) exit 1 ;;
esac`)
	v := protocol.VMCreateSpec{ID: "11111111-1111-4111-8111-111111111111", Name: "guest", NICs: []protocol.VMNIC{{MAC: "52:54:00:aa:bb:cc"}}}
	if err := placementLibvirtConflict(context.Background(), v); err == nil || !strings.Contains(err.Error(), "MAC address") {
		t.Fatalf("accepted MAC still present in live XML: %v", err)
	}
}

func TestNativeMACClaimsRefusesMalformedRequestsAndUnreadableInventory(t *testing.T) {
	if err := CheckNativeMACClaims(context.Background(), "", []string{"01:00:00:00:00:00"}); err == nil {
		t.Fatal("accepted multicast address")
	}
	fakeCommand(t, "virsh", `case "$*" in
*'list --all --uuid'*) echo '22222222-2222-4222-8222-222222222222' ;;
*dumpxml*) echo '<domain><devices>' ;;
*) exit 1 ;;
esac`)
	if err := CheckNativeMACClaims(context.Background(), "", []string{"52:54:00:aa:bb:cc"}); err == nil {
		t.Fatal("accepted unreadable native inventory")
	}
}

func TestCheckVMMigratePlacementRejectsImportedNameAndMACConflicts(t *testing.T) {
	for _, source := range []string{"journal", "libvirt"} {
		for _, conflict := range []string{"name", "explicit MAC", "derived MAC"} {
			t.Run(source+"/"+conflict, func(t *testing.T) {
				e, spec, storage := placementEngine(t)
				placementNative(t, storage, func(uint64) error { return nil })
				spec.NICs = []protocol.VMNIC{{NetworkID: "net-1", Model: "virtio"}}
				network := protocol.NetworkRegistration{ID: "net-1", ClusterID: spec.ClusterID, HostID: spec.HostID, Name: "LAN", Kind: "network", Source: "default"}
				if err := e.save(managedJournal{Command: protocol.Command{OperationID: "network", Kind: "network-register", Network: &network}, Result: protocol.Result{OperationID: "network", Status: "succeeded"}}); err != nil {
					t.Fatal(err)
				}
				other := spec
				other.ID, other.Name = "22222222-2222-4222-8222-222222222222", "Existing guest"
				other.Folder = testVMFolder(other)
				other.NICs = []protocol.VMNIC{{NetworkID: "net-1", Model: "virtio", MAC: "52:54:00:aa:bb:cc"}}
				want := "MAC address "
				switch conflict {
				case "name":
					spec.Name, want = other.Name, "VM name "
				case "explicit MAC":
					spec.NICs[0].MAC = other.NICs[0].MAC
				case "derived MAC":
					other.NICs[0].MAC = protocol.DerivedMAC(spec.ID, 0)
				}
				if source == "journal" {
					if err := e.save(managedJournal{Command: protocol.Command{OperationID: "existing", Kind: "vm-create", VM: &other}, Result: protocol.Result{OperationID: "existing", Status: "succeeded"}}); err != nil {
						t.Fatal(err)
					}
				}
				t.Setenv("CONFLICT_SOURCE", source)
				t.Setenv("EXISTING_VM_ID", other.ID)
				t.Setenv("EXISTING_VM_NAME", other.Name)
				t.Setenv("EXISTING_VM_MAC", other.NICs[0].MAC)
				calls := filepath.Join(t.TempDir(), "calls")
				t.Setenv("VIRSH_CALLS", calls)
				fakeCommand(t, "virsh", `printf '%s\n' "$*" >> "$VIRSH_CALLS"
case "$*" in
*domcapabilities*) echo '<domainCapabilities><domain>kvm</domain><arch>x86_64</arch><os supported="yes"/></domainCapabilities>' ;;
*net-list*) echo default ;;
*'list --all --uuid'*) [ "$CONFLICT_SOURCE" != libvirt ] || echo "$EXISTING_VM_ID" ;;
*'list --all --name'*) [ "$CONFLICT_SOURCE" != libvirt ] || echo "$EXISTING_VM_NAME" ;;
*dumpxml*) printf '<domain><name>%s</name><uuid>%s</uuid><devices><interface><mac address="%s"/></interface></devices></domain>' "$EXISTING_VM_NAME" "$EXISTING_VM_ID" "$EXISTING_VM_MAC" ;;
*) exit 1 ;;
esac`)
				if _, err := e.CheckVMMigratePlacement(context.Background(), "import-1", spec, nil, nil); err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("imported %s conflict = %v, want %q", conflict, err, want)
				}
				if _, ok := e.JournaledCommand(MigrationJournalID("import-1")); ok {
					t.Fatal("refused import recorded a VM definition")
				}
				log, err := os.ReadFile(calls)
				if err != nil || strings.Contains(string(log), " define ") {
					t.Fatalf("refused import changed libvirt: %s, %v", log, err)
				}
			})
		}
	}
}

func TestCheckVMMigratePlacementDistinguishesProvenanceAndArtifacts(t *testing.T) {
	for _, tc := range []struct {
		name           string
		currentNetwork string
		storageID      string
		mediaID        string
		currentMedia   string
		physicalMedia  bool
		unknownMedia   bool
		admitted       bool
		wantError      string
	}{
		{name: "historical attachments absent", currentNetwork: "net-current", storageID: "s", mediaID: "snapshot-media-missing"},
		{name: "current network absent", currentNetwork: "net-missing", storageID: "s", wantError: "network is not registered"},
		{name: "snapshot storage absent", currentNetwork: "net-current", storageID: "snapshot-storage-missing", wantError: "storage snapshot-storage-missing"},
		{name: "physical snapshot media absent", currentNetwork: "net-current", storageID: "s", mediaID: "snapshot-media-missing", physicalMedia: true, wantError: "snapshot backing ISO snapshot-media-missing"},
		{name: "staged arrival loses backing ISO", currentNetwork: "net-current", storageID: "s", mediaID: "snapshot-media-missing", physicalMedia: true, admitted: true, wantError: "snapshot backing ISO snapshot-media-missing"},
		{name: "snapshot artifact proof absent", currentNetwork: "net-current", storageID: "s", unknownMedia: true, wantError: "did not say which ISOs"},
		{name: "current media absent", currentNetwork: "net-current", storageID: "s", currentMedia: "current-media-missing", wantError: "ISO"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, spec, storage := placementEngine(t)
			placementNative(t, storage, func(uint64) error { return nil })
			spec.NICs = []protocol.VMNIC{{NetworkID: tc.currentNetwork, Model: "virtio"}}
			spec.MediaID = tc.currentMedia
			if tc.admitted {
				id := MigrationJournalID("import-history")
				if err := e.save(managedJournal{Command: protocol.Command{OperationID: id, Kind: "vm-create", VM: &spec}, Result: protocol.Result{OperationID: id, Status: "succeeded"}}); err != nil {
					t.Fatal(err)
				}
			}
			network := protocol.NetworkRegistration{ID: "net-current", ClusterID: spec.ClusterID, HostID: spec.HostID, Name: "LAN", Kind: "network", Source: "default"}
			if err := e.save(managedJournal{Command: protocol.Command{OperationID: "network", Kind: "network-register", Network: &network}, Result: protocol.Result{OperationID: "network", Status: "succeeded"}}); err != nil {
				t.Fatal(err)
			}
			fakeCommand(t, "virsh", `case "$*" in
*domcapabilities*) echo '<domainCapabilities><domain>kvm</domain><arch>x86_64</arch><os supported="yes"/></domainCapabilities>' ;;
*net-list*) echo default ;;
*'list --all --uuid'*|*'list --all --name'*) ;;
*) exit 1 ;;
esac`)
			points := []protocol.ClusterVMSnapshotDependencies{{
				StorageIDs: []string{tc.storageID},
				NetworkIDs: []string{"net-historical"},
				MediaIDs:   []string{},
			}}
			if tc.mediaID != "" {
				points[0].MediaIDs = append(points[0].MediaIDs, tc.mediaID)
			}
			before, err := json.Marshal(points)
			if err != nil {
				t.Fatal(err)
			}
			mediaArtifacts := []string{}
			if tc.physicalMedia {
				mediaArtifacts = append(mediaArtifacts, tc.mediaID)
			}
			if tc.unknownMedia {
				mediaArtifacts = nil
			}
			got, err := e.CheckVMMigratePlacement(context.Background(), "import-history", spec, points, mediaArtifacts)
			if tc.wantError == "" {
				if err != nil || len(got) != 1 || got[0].ID != storage.ID {
					t.Fatalf("migration placement = %#v, %v", got, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("migration placement = %v, want %q", err, tc.wantError)
			}
			after, err := json.Marshal(points)
			if err != nil {
				t.Fatal(err)
			}
			if string(before) != string(after) {
				t.Fatal("migration placement changed snapshot dependencies")
			}
			if _, ok := e.JournaledCommand(MigrationJournalID("import-history")); ok != tc.admitted {
				t.Fatal("migration placement recorded a VM definition")
			}
		})
	}
}

func placementEngine(t *testing.T) (*ManagedEngine, protocol.VMCreateSpec, protocol.StorageRegistration) {
	t.Helper()
	e := startEngine(t)
	v := managedTestVM()
	v.NICs, v.MediaID, v.Boot = nil, "", protocol.VMBoot{Firmware: "bios"}
	s := protocol.StorageRegistration{ID: "s", ClusterID: v.ClusterID, HostID: v.HostID, Path: t.TempDir()}
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "storage", Kind: "storage-register", Storage: &s}, Result: protocol.Result{OperationID: "storage", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	return e, v, s
}

func placementNative(t *testing.T, s protocol.StorageRegistration, ready func(uint64) error) {
	t.Helper()
	lowMemoryHost(t, 65536)
	old := managedStorageReadyFn
	managedStorageReadyFn = func(_ context.Context, got protocol.StorageRegistration, required uint64) (storageAccess, error) {
		if got.ID != s.ID {
			return storageAccess{}, errors.New("wrong storage")
		}
		if err := ready(required); err != nil {
			return storageAccess{}, err
		}
		return storageAccess{Path: s.Path, Available: 1 << 40, Total: 2 << 40, Health: "healthy"}, nil
	}
	t.Cleanup(func() { managedStorageReadyFn = old })
	fakeCommand(t, "virsh", `case "$*" in
*domcapabilities*) printf '%s\n' '<domainCapabilities><domain>kvm</domain><arch>x86_64</arch><os supported="yes"></os></domainCapabilities>' ;;
*domstate*) printf '%s\n' 'shut off' ;;
esac`)
}

func TestCheckVMPlacementCreateIsReadOnlyAndReplays(t *testing.T) {
	e, v, s := placementEngine(t)
	placementNative(t, s, func(uint64) error { return nil })
	cmd := protocol.Command{OperationID: "place-create", Kind: "vm-create", VM: &v}
	before, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	beforeJSON, _ := json.Marshal(before)
	storage, err := e.CheckVMPlacement(context.Background(), cmd)
	if err != nil || len(storage) != 1 || storage[0].ID != s.ID || storage[0].Access.AvailableBytes == nil || storage[0].Access.ObservedAt.IsZero() {
		t.Fatalf("placement = %#v, %v", storage, err)
	}
	if _, err = os.Stat(filepath.Join(s.Path, "nex/vms", v.Folder)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("placement allocated a VM directory: %v", err)
	}
	after, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	afterJSON, _ := json.Marshal(after)
	if string(beforeJSON) != string(afterJSON) {
		t.Fatal("placement changed the managed journal")
	}
	if err = e.save(managedJournal{Command: cmd, Result: protocol.Result{OperationID: cmd.OperationID, Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	if _, err = e.CheckVMPlacement(context.Background(), cmd); err != nil {
		t.Fatalf("successful replay refused: %v", err)
	}
}

func TestCheckVMPlacementRejectsMissingReferenceAndCapacity(t *testing.T) {
	e, v, s := placementEngine(t)
	placementNative(t, s, func(uint64) error { return nil })
	missing := v
	missing.Disks = append([]protocol.VMDisk(nil), v.Disks...)
	missing.Disks[0].StorageID = "missing"
	if _, err := e.CheckVMPlacement(context.Background(), protocol.Command{OperationID: "missing", Kind: "vm-create", VM: &missing}); err == nil {
		t.Fatal("missing storage accepted")
	}
	missingNetwork := v
	missingNetwork.NICs = []protocol.VMNIC{{NetworkID: "missing", Model: "virtio"}}
	if _, err := e.CheckVMPlacement(context.Background(), protocol.Command{OperationID: "missing-network", Kind: "vm-create", VM: &missingNetwork}); err == nil || !strings.Contains(err.Error(), "network is not registered") {
		t.Fatal("missing network accepted")
	}
	missingMedia := v
	missingMedia.MediaID = "missing-media"
	if _, err := e.CheckVMPlacement(context.Background(), protocol.Command{OperationID: "missing-media", Kind: "vm-create", VM: &missingMedia}); err == nil || !strings.Contains(err.Error(), "ISO is not available on this host") {
		t.Fatal("missing media accepted")
	}
	old := managedStorageReadyFn
	managedStorageReadyFn = func(context.Context, protocol.StorageRegistration, uint64) (storageAccess, error) {
		return storageAccess{}, errors.New("insufficient free storage including reserve")
	}
	t.Cleanup(func() { managedStorageReadyFn = old })
	if _, err := e.CheckVMPlacement(context.Background(), protocol.Command{OperationID: "capacity", Kind: "vm-create", VM: &v}); err == nil {
		t.Fatal("insufficient storage accepted")
	}
	wrongScope := v
	wrongScope.ClusterID = "other-cluster"
	managedStorageReadyFn = old
	if _, err := e.CheckVMPlacement(context.Background(), protocol.Command{OperationID: "wrong-scope", Kind: "vm-create", VM: &wrongScope}); err == nil || !strings.Contains(err.Error(), "scope") {
		t.Fatal("mismatched storage scope accepted")
	}
	tooManyCPUs := v
	tooManyCPUs.CPU.Count = runtime.NumCPU() + 1
	if _, err := e.CheckVMPlacement(context.Background(), protocol.Command{OperationID: "cpu", Kind: "vm-create", VM: &tooManyCPUs}); err == nil || !strings.Contains(err.Error(), "too few CPUs") {
		t.Fatal("unsupported CPU capacity accepted")
	}
	if _, err := e.CheckVMPlacement(context.Background(), protocol.Command{OperationID: "wrong-kind", Kind: "vm-power"}); err == nil {
		t.Fatal("non-placement command accepted")
	}
}

func TestCheckVMPlacementReplaysFailedAndRejectsChangedInput(t *testing.T) {
	e, v, s := placementEngine(t)
	placementNative(t, s, func(uint64) error { return nil })
	cmd := protocol.Command{OperationID: "failed", Kind: "vm-create", VM: &v}
	if err := e.save(managedJournal{Command: cmd, Result: protocol.Result{OperationID: cmd.OperationID, Status: "failed"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.CheckVMPlacement(context.Background(), cmd); err != nil {
		t.Fatalf("failed replay preflight = %v", err)
	}
	result, err := e.Execute(context.Background(), cmd, nil)
	if err != nil || result.Status != "failed" {
		t.Fatalf("failed replay outcome = %#v, %v", result, err)
	}
	changed := cmd
	changedVM := v
	changedVM.Description = "changed"
	changed.VM = &changedVM
	if _, err := e.CheckVMPlacement(context.Background(), changed); err == nil || !strings.Contains(err.Error(), "different input") {
		t.Fatalf("changed replay = %v", err)
	}
}

func TestCheckVMPlacementUpdateOnlyReservesNewDisks(t *testing.T) {
	e, v, s := placementEngine(t)
	var required []uint64
	placementNative(t, s, func(bytes uint64) error { required = append(required, bytes); return nil })
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "create", Kind: "vm-create", VM: &v}, Result: protocol.Result{OperationID: "create", Status: "succeeded"}, Disks: []string{filepath.Join(s.Path, "nex/vms", v.Folder, "disk-0.qcow2")}, Targets: []string{"vda"}, MediaTarget: "sda", DriversTarget: "sdb"}); err != nil {
		t.Fatal(err)
	}
	next := v
	next.Revision, next.Description = 1, "changed"
	if _, err := e.CheckVMPlacement(context.Background(), protocol.Command{OperationID: "update", Kind: "vm-update", VM: &next}); err != nil {
		t.Fatal(err)
	}
	for _, bytes := range required {
		if bytes != 0 {
			t.Fatalf("existing disk requested new free capacity: %d", bytes)
		}
	}
}

func TestCheckVMPlacementRejectsIncompleteUpdateLayout(t *testing.T) {
	e, v, s := placementEngine(t)
	placementNative(t, s, func(uint64) error { return nil })
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "create", Kind: "vm-create", VM: &v}, Result: protocol.Result{OperationID: "create", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	next := v
	next.Revision = 1
	if _, err := e.CheckVMPlacement(context.Background(), protocol.Command{OperationID: "update", Kind: "vm-update", VM: &next}); err == nil || !strings.Contains(err.Error(), "record of the VM's disks is incomplete") {
		t.Fatalf("incomplete layout = %v", err)
	}
}

func TestCheckVMPlacementHonorsCancellationWhileLocked(t *testing.T) {
	e, v, _ := placementEngine(t)
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer unlock(lock)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = e.CheckVMPlacement(ctx, protocol.Command{OperationID: "cancel", Kind: "vm-create", VM: &v}); !errors.Is(err, context.Canceled) {
		t.Fatalf("placement lock cancellation = %v", err)
	}
}

// Placement is capped at 20s on the host. A multi-GiB ISO on remote storage cannot be
// fully hashed in that window; preflight only checks presence and recorded size, and
// Execute still verifies the digest before defining the guest.
func TestCheckVMPlacementMediaUsesPresenceNotDigest(t *testing.T) {
	e, v, s := placementEngine(t)
	placementNative(t, s, func(uint64) error { return nil })
	path := filepath.Join(s.Path, "nex/iso", "media-1.iso")
	body := writeTestISO(t, path, 32774)
	media := protocol.Media{
		ID: protocol.MediaIDForFile(s.ID, "nex/iso/media-1.iso"), ClusterID: v.ClusterID, HostID: v.HostID, StorageID: s.ID,
		Name: "media-1.iso", File: "nex/iso/media-1.iso", SizeBytes: int64(len(body)),
		SHA256: "0000000000000000000000000000000000000000000000000000000000000000",
	}
	withMedia := v
	withMedia.MediaID = media.ID
	withMedia.Boot = protocol.VMBoot{Firmware: "bios", MediaBootOrder: 1}
	withMedia.Disks = append([]protocol.VMDisk(nil), v.Disks...)
	withMedia.Disks[0].BootOrder = 2
	if _, err := e.CheckVMPlacement(context.Background(), protocol.Command{OperationID: "place-media", Kind: "vm-create", VM: &withMedia}); err != nil {
		t.Fatalf("placement hashed or rejected a present ISO: %v", err)
	}
	if err := os.WriteFile(path, body[:len(body)-1], 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := e.CheckVMPlacement(context.Background(), protocol.Command{OperationID: "place-media-size", Kind: "vm-create", VM: &withMedia}); err == nil || !strings.Contains(err.Error(), "ISO is not available on this host") {
		t.Fatalf("truncated ISO = %v", err)
	}
}

// A create whose second repository already holds the VM's folder removes the folder it made on the
// first and fails as never started, so the same create can run again once the leftover is gone.
func TestCreateRefusedOnALaterRepositoryLeavesNoFolder(t *testing.T) {
	e, v, s := placementEngine(t)
	second := protocol.StorageRegistration{ID: "s2", ClusterID: v.ClusterID, HostID: v.HostID, Path: t.TempDir()}
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "storage-2", Kind: "storage-register", Storage: &second}, Result: protocol.Result{OperationID: "storage-2", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	setForTest(t, &trustedManagedPathFn, func(string) error { return nil })
	setForTest(t, &managedStorageReadyFn, func(_ context.Context, got protocol.StorageRegistration, _ uint64) (storageAccess, error) {
		return storageAccess{Path: got.Path, Available: 1 << 40, Total: 2 << 40, Health: "healthy"}, nil
	})
	lowMemoryHost(t, 65536)
	fakeCommand(t, "virsh", `case "$*" in
*domcapabilities*) printf '%s\n' '<domainCapabilities><domain>kvm</domain><arch>x86_64</arch><os supported="yes"></os></domainCapabilities>' ;;
esac`)
	v.Disks = append(v.Disks, protocol.VMDisk{StorageID: second.ID, Name: "data", SizeGiB: 1, Bus: "virtio"})
	leftover := filepath.Join(second.Path, "nex/vms", v.Folder)
	if err := os.MkdirAll(leftover, 0711); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(leftover, "disk-1.qcow2"), []byte("leftover"), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := e.Execute(context.Background(), protocol.Command{OperationID: "create", Kind: "vm-create", VM: &v}, nil)
	if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "already has files in the folder") {
		t.Fatalf("create into a taken folder = %+v, %v", result, err)
	}
	if _, err := os.Stat(filepath.Join(s.Path, "nex/vms", v.Folder)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the folder made on the first repository was left: %v", err)
	}
	if j, err := e.readJournal("create.json"); err != nil || j.Stage != "validating" {
		t.Fatalf("journal stage %q, %v", j.Stage, err)
	}
	if ids, err := e.NeverCreatedVMs(); err != nil || !slices.Contains(ids, v.ID) {
		t.Fatalf("never created = %v, %v", ids, err)
	}
}

// Create saves stage "allocating" before its first VM-specific effect (the exclusive disk
// directory), so a journal still at "validating" proves nothing VM-specific exists. An exact
// retry of such an interrupted create must not strand the VM ID and name as needs_attention
// for ever; it must settle as a definite failure that frees the name.
func TestInterruptedCreateAtValidatingSettlesAsProvenFailure(t *testing.T) {
	root := t.TempDir()
	e := NewManaged(filepath.Join(root, "state"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	v := managedTestVM()
	c := protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: &v}
	if err := e.save(managedJournal{Command: c, Result: protocol.Result{OperationID: c.OperationID, Status: "pending"}, Stage: "validating"}); err != nil {
		t.Fatal(err)
	}
	r, err := e.Execute(context.Background(), c, nil)
	if err != nil || r.Status != "failed" {
		t.Fatalf("interrupted create at validating = %+v, %v; want a definite failed result", r, err)
	}
	js, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	other := managedTestVM()
	other.ID = "22222222-2222-4222-8222-222222222222"
	other.Folder = testVMFolder(other)
	if err := vmConflict(js, other); err != nil {
		t.Fatalf("a create that provably did nothing still reserves its name: %v", err)
	}
}

// A refusal journaled before execution is the operation's final answer; a
// redelivery returns it instead of executing, and a second record keeps the first.
func TestRecordedRefusalIsReturnedOnRedelivery(t *testing.T) {
	e := NewManaged(filepath.Join(t.TempDir(), "state"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	v := managedTestVM()
	c := protocol.Command{OperationID: "create-refused", Kind: "vm-create", VM: &v}
	if err := e.RecordRefusal(context.Background(), c, "cluster master request failed: EOF"); err != nil {
		t.Fatal(err)
	}
	if err := e.RecordRefusal(context.Background(), c, "later reason"); err != nil {
		t.Fatal(err)
	}
	r, err := e.Execute(context.Background(), c, nil)
	if err != nil || r.Status != "failed" || r.Error != "cluster master request failed: EOF" {
		t.Fatalf("redelivered refused create = %+v, %v", r, err)
	}
	state, _ := e.Applied(context.Background())
	if ids, err := e.NeverCreatedVMs(); len(state.VMs) != 0 || err != nil || !slices.Equal(ids, []string{v.ID}) {
		t.Fatalf("a refused create must be reported as never created: VMs %+v never created %v %v", state.VMs, ids, err)
	}
}

// A replaced or restarted Controller never re-sends the interrupted create, so
// the periodic observation must settle it without a retry and report the VM as never created.
func TestInterruptedCreateAtValidatingSettlesWithoutRetry(t *testing.T) {
	e := NewManaged(filepath.Join(t.TempDir(), "state"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	v := managedTestVM()
	c := protocol.Command{OperationID: "create-interrupted", Kind: "vm-create", VM: &v}
	old := time.Now().UTC().Add(-2 * time.Minute)
	if err := e.save(managedJournal{Command: c, Result: protocol.Result{OperationID: c.OperationID, Status: "needs_attention", ObservedAt: old}, Stage: "validating"}); err != nil {
		t.Fatal(err)
	}
	state, _ := e.Applied(context.Background())
	if ids, err := e.NeverCreatedVMs(); err != nil || !slices.Equal(ids, []string{v.ID}) {
		t.Fatalf("interrupted unallocated create was not settled as never created: %+v / %v %v", state.Outcomes, ids, err)
	}
	if r, _ := e.Execute(context.Background(), c, nil); r.Status != "failed" || r.Error != errCreateInterruptedUnallocated {
		t.Fatalf("settled create replays as %+v", r)
	}
}
