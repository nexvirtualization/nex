// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// A clone's disk is the content at the point, written from the point's layer where it lies as
// one image with no backing file: what the guest wrote after the point stays out, and the source
// chain is only read.
func TestCloneWritesThePointsContentAsOneIndependentImage(t *testing.T) {
	for _, tool := range []string{"qemu-img", "qemu-io"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	ctx := context.Background()
	source := t.TempDir()
	base, overlay := filepath.Join(source, "point.qcow2"), filepath.Join(source, "after-point.qcow2")
	for _, args := range [][]string{
		{"qemu-img", "create", "-q", "-f", "qcow2", base, "1G"},
		{"qemu-io", "-c", "write -P 0x5a 0 64k", base},
		{"qemu-img", "create", "-q", "-f", "qcow2", "-b", base, "-F", "qcow2", overlay},
		{"qemu-io", "-c", "write -P 0xa5 0 4k", overlay},
	} {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %v %s", args, err, out)
		}
	}
	spec := protocol.VMCreateSpec{ID: "22222222-2222-4222-8222-222222222222", Disks: []protocol.VMDisk{{StorageID: "repo-1", SizeGiB: 1, Bus: "virtio", Thin: true}}}
	sources, err := CheckRestoreSource(ctx, RestoreSource{Dir: t.TempDir(), Images: []string{base}}, spec)
	if err != nil || len(sources) != 1 || sources[0] != base {
		t.Fatalf("sources = %v, %v", sources, err)
	}
	out := filepath.Join(t.TempDir(), "disk-0.qcow2")
	if err := writeRestoreDisk(ctx, sources[0], out, spec.Disks[0]); err != nil {
		t.Fatal(err)
	}
	info, err := exec.Command("qemu-img", "info", "--output=json", out).Output()
	if err != nil {
		t.Fatal(err)
	}
	var image map[string]any
	if json.Unmarshal(info, &image) != nil || image["backing-filename"] != nil || image["format"] != "qcow2" {
		t.Fatalf("clone image is not independent: %s", info)
	}
	// Equal to the point, different from what the guest wrote afterwards.
	if out, err := exec.Command("qemu-img", "compare", base, out).CombinedOutput(); err != nil {
		t.Fatalf("clone differs from the point: %v %s", err, out)
	}
	if out, err := exec.Command("qemu-img", "compare", overlay, out).CombinedOutput(); err == nil {
		t.Fatalf("clone holds data written after the point: %s", out)
	}
	if _, err := os.Stat(base); err != nil {
		t.Fatal(err)
	}
	// A disk whose size is not the one the clone's settings give it is refused before any write.
	spec.Disks[0].SizeGiB = 2
	if _, err := CheckRestoreSource(ctx, RestoreSource{Dir: t.TempDir(), Images: []string{base}}, spec); err == nil {
		t.Fatal("a point of another size was accepted")
	}
}

// A stopped VM's shared LVM volumes are inactive, so a clone must activate them before it reads
// the point's chain (planning) and copies it (staging), and give them back afterwards. A running
// VM already holds its volumes: the clone neither activates nor releases them.
func TestHoldCloneSourceActivatesAStoppedSourceAndNeverARunningOne(t *testing.T) {
	vm := managedTestVM()
	vm.Disks = []protocol.VMDisk{{StorageID: "lvm", Name: "system", SizeGiB: 8, Bus: "virtio"}}
	storage := sharedLVMTestRegistration()
	storage.ID, storage.ClusterID, storage.HostID, storage.Generation = "lvm", vm.ClusterID, vm.HostID, 1
	storage.Source.ISCSI.VolumeGroup = lvmTestVG
	requested, applied := storage, storage
	applied.Path = "/dev/" + lvmTestVG
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, j := range []managedJournal{
		{Command: protocol.Command{OperationID: "storage-seed", Kind: "storage-register", Storage: &requested}, AppliedStorage: &applied, Result: protocol.Result{OperationID: "storage-seed", Status: "succeeded"}},
		{Command: protocol.Command{OperationID: "create-seed", Kind: "vm-create", VM: &vm}, Result: protocol.Result{OperationID: "create-seed", Status: "succeeded"}},
	} {
		if err := e.save(j); err != nil {
			t.Fatal(err)
		}
	}
	disk := "nex-" + vm.ID + "-disk0"
	t.Setenv("VMHOST_VM_ID", vm.ID)
	fakeCommand(t, "virsh", `case "$3" in list) printf '%s\n' "$VMHOST_VM_ID";; domstate) echo "$VMHOST_STATE";; *) exit 2;; esac`)

	t.Setenv("VMHOST_STATE", "shut off")
	volumes := map[string]bool{disk: false}
	fakeLVM(t, volumes)
	if err := e.HoldCloneSource(context.Background(), vm.ID); err != nil || !volumes[disk] {
		t.Fatalf("a stopped source's volume was not activated for the read: %v %v", err, volumes)
	}
	if e.ReleaseCloneSource(context.Background(), vm.ID); volumes[disk] {
		t.Fatalf("the volume the clone activated was not released: %v", volumes)
	}

	t.Setenv("VMHOST_STATE", "running")
	volumes = map[string]bool{disk: true}
	calls := fakeLVM(t, volumes)
	if err := e.HoldCloneSource(context.Background(), vm.ID); err != nil {
		t.Fatal(err)
	}
	e.ReleaseCloneSource(context.Background(), vm.ID)
	for _, call := range *calls {
		if strings.HasPrefix(call, "lvchange") {
			t.Fatalf("a running source's volumes were changed: %v", *calls)
		}
	}
	if !volumes[disk] {
		t.Fatalf("a running source's volume was released: %v", volumes)
	}
}

// cloneSourceLab is a stopped VM on shared LVM whose settled capture recorded its disks under
// the given targets, with libvirt and qemu-img faked. qemu-img fails to open a chain, or to
// copy one, while every LVM volume is inactive, as a stopped VM's volumes are.
type cloneSourceLab struct {
	e       *ManagedEngine
	vm      protocol.VMCreateSpec
	target  protocol.ClusterVMSnapshot
	volumes map[string]bool
	// content is the layer each recorded target's disk holds at the point.
	content map[string]string
}

func newCloneSourceLab(t *testing.T, recorded []string) *cloneSourceLab {
	t.Helper()
	dir := t.TempDir()
	vm := managedTestVM()
	vm.Boot.Firmware, vm.NICs, vm.MediaID, vm.CPU.Count = "bios", nil, "", 1
	vm.Disks = []protocol.VMDisk{
		{StorageID: "s", Name: "system", SizeGiB: 1, Bus: "virtio", BootOrder: 2},
		{StorageID: "s", Name: "data", SizeGiB: 2, Bus: "virtio"},
	}
	e := NewManaged(filepath.Join(dir, "managed"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	lvm := sharedLVMTestRegistration()
	lvm.ID, lvm.ClusterID, lvm.HostID, lvm.Generation = "s", vm.ClusterID, vm.HostID, 1
	lvm.Source.ISCSI.VolumeGroup = lvmTestVG
	lvmApplied := lvm
	lvmApplied.Path = "/dev/" + lvmTestVG
	repo := protocol.StorageRegistration{ID: "repo-1", ClusterID: vm.ClusterID, HostID: vm.HostID, Generation: 1, Path: filepath.Join(dir, "repo"), Kind: protocol.StorageKindLocal}
	for _, j := range []managedJournal{
		{Command: protocol.Command{OperationID: "storage-s", Kind: "storage-register", Storage: &lvm}, AppliedStorage: &lvmApplied, Result: protocol.Result{OperationID: "storage-s", Status: "succeeded"}},
		{Command: protocol.Command{OperationID: "storage-repo", Kind: "storage-register", Storage: &repo}, Result: protocol.Result{OperationID: "storage-repo", Status: "succeeded"}},
	} {
		if err := e.save(j); err != nil {
			t.Fatal(err)
		}
	}

	command, capture, reservation := managedRecoveryEntryForTest(vm, "snapshot-target")
	domain := managedDomain{Type: "kvm", UUID: vm.ID}
	for i := range capture.Before.Disks {
		capture.Before.Disks[i].Target, capture.ExpectedAfter.Disks[i].Target = recorded[i], recorded[i]
		domain.Devices.Disks = append(domain.Devices.Disks, managedDisk{Type: "file", Device: "disk", Driver: driverXML{Type: "qcow2"},
			Source: &sourceXML{File: capture.Before.Disks[i].Source}, Target: targetXML{Dev: recorded[i]}})
	}
	var err error
	if capture.BeforeDomain, err = xml.Marshal(domain); err != nil {
		t.Fatal(err)
	}
	if capture.Before.DefinitionSHA256, err = snapshotDefinitionDigest(capture.BeforeDomain); err != nil {
		t.Fatal(err)
	}
	capture.ExpectedAfter.DefinitionSHA256 = capture.Before.DefinitionSHA256
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(vm)
	if err != nil {
		t.Fatal(err)
	}
	capture.Dependencies = &dependencies
	// libvirt's metadata: the capture's overlay for each recorded target, over the layer that
	// holds the point's content, and the definition it saved, which names that layer.
	content := map[string]string{}
	var disks strings.Builder
	for i, name := range recorded {
		overlay, base := filepath.Join(dir, "overlay-"+name), capture.Before.Disks[i].Source
		content[name] = base
		capture.ExpectedAfter.Disks[i].Source, capture.ExpectedAfter.Disks[i].Layers = overlay, []string{overlay, base}
		chain := fmt.Sprintf(`[{"filename":%q,"format":"qcow2","backing-filename":%q,"full-backing-filename":%q},{"filename":%q,"format":"qcow2"}]`, overlay, base, base, base)
		if err := os.WriteFile(overlay+".chain", []byte(chain), 0600); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&disks, `<disk name=%q snapshot="external"><driver type="qcow2"/><source file=%q/></disk>`, name, overlay)
	}
	native := []byte(`<domainsnapshot><name>` + managedSnapshotNativeName(command.OperationID) + `</name><state>shutoff</state><memory snapshot="no"/><disks>` + disks.String() + `</disks>` + string(capture.BeforeDomain) + `</domainsnapshot>`)
	nativeXML := filepath.Join(dir, "native.xml")
	if err := os.WriteFile(nativeXML, native, 0600); err != nil {
		t.Fatal(err)
	}
	capture.NativeXMLSHA256 = sha256Hex(native)
	if reservation.IntentSHA256, err = managedSnapshotIntentDigest(command, capture); err != nil {
		t.Fatal(err)
	}
	capture.ObservedAfter = cloneSnapshotObservation(&capture.ExpectedAfter)
	if err = e.saveSnapshotJournal(managedJournal{Command: command, Snapshot: &capture, RecoveryReservation: &reservation,
		RecoveryStage: "completed", RecoveryOutcome: "completed", RecoverySettled: true,
		Result: protocol.Result{OperationID: command.OperationID, Status: "succeeded"}, Stage: "snapshot-completed"}); err != nil {
		t.Fatal(err)
	}
	target, err := managedSnapshotDescriptor(command, reservation, capture)
	if err != nil {
		t.Fatal(err)
	}

	flag := filepath.Join(dir, "volumes-active")
	t.Setenv("CLONE_NATIVE_XML", nativeXML)
	t.Setenv("CLONE_VOLUMES_ACTIVE", flag)
	t.Setenv("VMHOST_VM_ID", vm.ID)
	fakeCommand(t, "virsh", `case "$3" in list) printf '%s\n' "$VMHOST_VM_ID";; domstate) echo "shut off";; snapshot-dumpxml) cat "$CLONE_NATIVE_XML";;
domcapabilities) printf '%s\n' '<domainCapabilities><domain>kvm</domain><arch>x86_64</arch><os supported="yes"></os></domainCapabilities>';; *) exit 2;; esac`)
	fakeCommand(t, "qemu-img", `for a; do last=$a; done
inactive() { [ -e "$CLONE_VOLUMES_ACTIVE" ] || { echo "the volume is not active" >&2; exit 1; }; }
case "$1" in
convert) inactive; : > "$last";;
info) case "$last $*" in
*/overlay-*) inactive; cat "$last.chain";;
*--backing-chain*) inactive; printf '[{"filename":"%s","format":"qcow2"}]' "$last";;
*/disk-0.qcow2*) printf '{"virtual-size":1073741824}';;
*/disk-1.qcow2*) printf '{"virtual-size":2147483648}';;
*) exit 1;; esac;;
*) exit 2;; esac`)
	setForTest(t, &layerBytes, func(string) (int64, error) { return 1 << 20, nil })

	setForTest(t, &managedStorageReadyFn, func(_ context.Context, s protocol.StorageRegistration, _ uint64) (storageAccess, error) {
		return storageAccess{Path: storageRegistrationPath(s)}, nil
	})
	lowMemoryHost(t, 16384)
	volumes := map[string]bool{lvmDiskName(vm.ID, 0): false, lvmDiskName(vm.ID, 1): false}
	fakeLVM(t, volumes)
	lvmRun := nativeRun
	setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		out, err := lvmRun(ctx, name, args...)
		if name == "lvchange" {
			active := false
			for _, on := range volumes {
				active = active || on
			}
			if active {
				err = errors.Join(err, os.WriteFile(flag, nil, 0600))
			} else {
				err = errors.Join(err, os.Remove(flag))
			}
		}
		return out, err
	})
	return &cloneSourceLab{e: e, vm: vm, target: target, volumes: volumes, content: content}
}

// A stopped VM's shared LVM volumes are inactive, so planning must activate them
// before it reads the point's chain, and give them back.
func TestSnapshotCloneActivatesAStoppedSharedLVMSourceBeforeReadingIt(t *testing.T) {
	lab := newCloneSourceLab(t, []string{"vda", "vdb"})
	plan, err := lab.e.PlanSnapshotClone(context.Background(), lab.target)
	if err != nil {
		t.Fatalf("plan of a stopped shared-LVM source: %v", err)
	}
	if len(plan.Disks) != 2 || len(plan.Disks[0]) != 1 || plan.Disks[0][0].Bytes != 1<<20 {
		t.Fatalf("plan disks = %+v", plan.Disks)
	}
	if lab.volumes[lvmDiskName(lab.vm.ID, 0)] || lab.volumes[lvmDiskName(lab.vm.ID, 1)] {
		t.Fatalf("planning left the source's volumes active: %v", lab.volumes)
	}
}

// A disk added or removed since creation leaves the recorded targets different from the
// definition's positional names; each clone disk must hold the content of its recorded target.
func TestPlanSnapshotCloneMapsDisksByTheCapturesRecordedTargets(t *testing.T) {
	lab := newCloneSourceLab(t, []string{"vdb", "vda"})
	plan, err := lab.e.PlanSnapshotClone(context.Background(), lab.target)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Disks) != 2 || plan.Disks[0][0].Path != lab.content["vdb"] || plan.Disks[1][0].Path != lab.content["vda"] {
		t.Fatalf("disks = %+v, want the content of vdb then vda", plan.Disks)
	}
}

// A clone takes a point's content only from metadata Core can prove is the point's: libvirt
// metadata changed outside Core can name a layer this VM does not own, and is refused as a
// revert of the same point would refuse it.
func TestPlanSnapshotCloneRefusesPointMetadataChangedOutsideCore(t *testing.T) {
	lab := newCloneSourceLab(t, []string{"vda", "vdb"})
	path := os.Getenv("CLONE_NATIVE_XML")
	native, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// An overlay that reads through a layer of some other image, named where vda's was.
	overlay := filepath.Join(filepath.Dir(path), "overlay-foreign")
	chain := fmt.Sprintf(`[{"filename":%q,"format":"qcow2","backing-filename":"/elsewhere/foreign.qcow2","full-backing-filename":"/elsewhere/foreign.qcow2"},{"filename":"/elsewhere/foreign.qcow2","format":"qcow2"}]`, overlay)
	if err = os.WriteFile(overlay+".chain", []byte(chain), 0600); err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(native), "overlay-vda", "overlay-foreign", 1)
	if tampered == string(native) {
		t.Fatal("the fixture's metadata names no vda overlay")
	}
	if err = os.WriteFile(path, []byte(tampered), 0600); err != nil {
		t.Fatal(err)
	}
	if plan, err := lab.e.PlanSnapshotClone(context.Background(), lab.target); err == nil {
		t.Fatalf("clone planned from changed point metadata: disks %+v", plan.Disks)
	}
}

func TestSnapshotCloneAcceptsTheNameOfADeletedVM(t *testing.T) {
	fakeCommand(t, "virsh", `case "$3" in list) ;; *) exit 2;; esac`)
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	old := managedTestVM()
	old.Name = "copy of guest"
	spec := managedTestVM()
	spec.ID, spec.Name = "22222222-2222-4222-8222-222222222222", "copy of guest"
	spec.Folder = testVMFolder(spec)
	create := managedJournal{Command: protocol.Command{OperationID: "create-old", Kind: "vm-create", VM: &old}, Result: protocol.Result{OperationID: "create-old", Status: "succeeded"}, Stage: "defined"}
	if err := e.cloneTargetAbsent(context.Background(), []managedJournal{create}, spec); err == nil {
		t.Fatal("the name of a live VM was accepted")
	}
	deleted := managedJournal{Command: protocol.Command{OperationID: "delete-old", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: old.ID, ClusterID: old.ClusterID, HostID: old.HostID}},
		Result: protocol.Result{OperationID: "delete-old", Status: "succeeded"}}
	if err := e.cloneTargetAbsent(context.Background(), []managedJournal{create, deleted}, spec); err != nil {
		t.Fatalf("the name of a deleted VM was refused: %v", err)
	}
}

// The host a clone goes to checks, when it reserves the copy and before anything is sent, that it
// can promise the clone's dedicated memory as well as its storage room.
func TestSnapshotCloneSpecRefusesMemoryTheHostCannotPromise(t *testing.T) {
	fakeCommand(t, "virsh", `case "$3" in list) ;; *) exit 2;; esac`)
	setForTest(t, &managedStorageReadyFn, func(_ context.Context, s protocol.StorageRegistration, _ uint64) (storageAccess, error) {
		return storageAccess{Path: storageRegistrationPath(s)}, nil
	})
	lowMemoryHost(t, 65536) // 64 GiB, of which Core keeps 2 GiB
	e := startEngine(t)
	held := managedTestVM()
	held.ID, held.Name, held.NICs, held.MediaID = "33333333-3333-4333-8333-333333333333", "held", nil, ""
	held.Memory, held.Folder = protocol.VMMemory{Mode: "dedicated", SizeMiB: 60 * 1024}, testVMFolder(held)
	repo := protocol.StorageRegistration{ID: "local", ClusterID: held.ClusterID, HostID: held.HostID, Generation: 1, Path: t.TempDir(), Kind: protocol.StorageKindLocal}
	for _, j := range []managedJournal{
		{Command: protocol.Command{OperationID: "storage-local", Kind: "storage-register", Storage: &repo}, Result: protocol.Result{OperationID: "storage-local", Status: "succeeded"}},
		{Command: protocol.Command{OperationID: "create-held", Kind: "vm-create", VM: &held}, Result: protocol.Result{OperationID: "create-held", Status: "succeeded"}},
	} {
		if err := e.save(j); err != nil {
			t.Fatal(err)
		}
	}
	source := managedTestVM()
	source.CPU.Count, source.NICs = 1, nil
	source.Memory = protocol.VMMemory{Mode: "dedicated", SizeMiB: 4096}
	req := protocol.SnapshotCloneRequest{NewVMID: "22222222-2222-4222-8222-222222222222", NewVMName: "copy", StorageID: "local"}
	if _, err := e.SnapshotCloneSpec(context.Background(), source, req, held.ClusterID, held.HostID, nil); err == nil || !strings.Contains(err.Error(), "has 2.0 GiB of memory left for dedicated VMs; this needs 4.0 GiB") {
		t.Fatalf("a clone the host cannot promise memory for = %v", err)
	}
}

func TestCloneDefinitionRefusesAReassignedBridge(t *testing.T) {
	l := newRestoreLab(t)
	n := sharedNet("shared-1", "Office", on(l.vm.HostID, "br8"))
	n.ClusterID, n.HostID, n.Source = l.vm.ClusterID, l.vm.HostID, "br8"
	if err := l.e.save(managedJournal{Command: registerNetwork("network-1", n), Result: protocol.Result{OperationID: "network-1", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	l.vm.NICs = []protocol.VMNIC{{NetworkID: n.ID, Model: "virtio", MAC: "52:54:00:12:34:56"}}
	out, err := l.e.RestorePlan("clone-1", l.vm)
	if err != nil {
		t.Fatal(err)
	}
	out.CloneBridges = map[string]string{n.ID: "br7"}
	if err = l.e.RestoreDefine(t.Context(), "clone-1", out, false); err == nil || !strings.Contains(err.Error(), "shared bridge changed") {
		t.Fatalf("reassigned bridge at definition: %v", err)
	}
	if _, saved, err := l.e.RestoredOutputs("clone-1"); err != nil || saved {
		t.Fatalf("saved a definition with another bridge: %v, %v", saved, err)
	}
}

func cloneSpecJournals() []managedJournal {
	register := func(kind string, c protocol.Command) managedJournal {
		c.Kind = kind
		return managedJournal{Command: c, Result: protocol.Result{Status: "succeeded"}}
	}
	return []managedJournal{
		register("storage-register", protocol.Command{Storage: &protocol.StorageRegistration{ID: "local", ClusterID: "c", HostID: "h", Name: "local", Kind: protocol.StorageKindLocal, Path: "/srv/local"}}),
		register("storage-register", protocol.Command{Storage: &protocol.StorageRegistration{ID: "lun", ClusterID: "c", HostID: "h", Name: "lun", Kind: protocol.StorageKindISCSI, Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{
			Portal: "iscsi.example.test", TargetIQN: "iqn.2026-01.example:vm", WWID: "3600508b400105e210000900000490000", Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: "nexvg"}}}}),
		register("network-register", protocol.Command{Network: &protocol.NetworkRegistration{ID: "lan", ClusterID: "c", HostID: "h", Name: "lan"}}),
		register("network-register", protocol.Command{Network: &protocol.NetworkRegistration{ID: "excluded", Name: "Office", ClusterID: "c", HostID: "h", Kind: "shared", Bridges: []protocol.HostBridge{{HostID: "other", Bridge: "br0"}}}}),
		register("network-register", protocol.Command{Network: &protocol.NetworkRegistration{ID: "overlay", ClusterID: "c", HostID: "h", Name: "overlay", Kind: "private"}}),
	}
}

func TestShapeCloneSpecFitsProvisioningAndKeepsNetworksWithNewIdentity(t *testing.T) {
	js := cloneSpecJournals()
	source := []protocol.VMNIC{{ID: "11111111-1111-4111-8111-111111111111", NetworkID: "lan", Model: "virtio", MAC: "52:54:00:aa:bb:cc"}}
	newSpec := func(storage string) protocol.VMCreateSpec {
		spec := managedTestVM()
		spec.Disks = []protocol.VMDisk{{Name: "root", SizeGiB: 8, Bus: "virtio", Thin: true, StorageID: storage, BootOrder: 1}}
		spec.Boot.MediaBootOrder = 0
		return spec
	}
	spec := newSpec("lun")
	if err := shapeCloneSpec(js, &spec, source, nil); err != nil {
		t.Fatal(err)
	}
	if spec.Disks[0].Thin {
		t.Fatal("a thin source disk stayed thin on shared LVM, which cannot hold one")
	}
	if len(spec.NICs) != 1 || spec.NICs[0].NetworkID != "lan" || spec.NICs[0].ID != "" || spec.NICs[0].MAC != "" {
		t.Fatalf("NICs = %+v, want the source's network with no identity", spec.NICs)
	}
	spec = newSpec("local")
	if err := shapeCloneSpec(js, &spec, source, []string{""}); err != nil {
		t.Fatal(err)
	}
	if !spec.Disks[0].Thin || len(spec.NICs) != 0 {
		t.Fatalf("thin %v NICs %+v: local storage keeps thin and an emptied network leaves the adapter out", spec.Disks[0].Thin, spec.NICs)
	}
	if err := shapeCloneSpec(js, &spec, source, []string{"lan", "lan"}); err == nil {
		t.Fatal("a network list of the wrong length was accepted")
	}
	if err := shapeCloneSpec(js, &spec, source, []string{"nowhere"}); err == nil {
		t.Fatal("an unregistered network was accepted")
	}
	// A copy on another host keeps only the source's networks that host has.
	if err := shapeCloneSpec(js, &spec, source, []string{"excluded"}); err == nil {
		t.Fatal("an explicit mapping to a shared network without a local bridge was accepted")
	}
	elsewhere := []protocol.VMNIC{{NetworkID: "source-host-only", Model: "virtio"}, {NetworkID: "excluded", Model: "virtio"}, source[0]}
	if err := shapeCloneSpec(js, &spec, elsewhere, nil); err != nil || len(spec.NICs) != 1 || spec.NICs[0].NetworkID != "lan" {
		t.Fatalf("NICs = %+v, %v: want only the adapter on a network this host has", spec.NICs, err)
	}
}

// Like restore as new, a clone never joins a private network: it needs admission proof tied to a
// running cluster operation. A source adapter on one is left out; naming one is refused.
func TestShapeCloneSpecLeavesOutPrivateNetworks(t *testing.T) {
	js := cloneSpecJournals()
	source := []protocol.VMNIC{{NetworkID: "lan", Model: "virtio"}, {NetworkID: "overlay", Model: "virtio"}}
	spec := managedTestVM()
	spec.Disks = []protocol.VMDisk{{Name: "root", SizeGiB: 8, Bus: "virtio", Thin: true, StorageID: "local", BootOrder: 1}}
	spec.Boot.MediaBootOrder = 0
	if err := shapeCloneSpec(js, &spec, source, nil); err != nil {
		t.Fatal(err)
	}
	if len(spec.NICs) != 1 || spec.NICs[0].NetworkID != "lan" {
		t.Fatalf("NICs = %+v, want only the adapter on the ordinary network", spec.NICs)
	}
	if err := shapeCloneSpec(js, &spec, source, []string{"lan", "overlay"}); err == nil {
		t.Fatal("a private network chosen for the copy was accepted")
	}
}
