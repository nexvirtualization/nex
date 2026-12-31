// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"encoding/json"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// rehomeLab is the exported history of a VM whose points snapshot-a (root) to snapshot-c (current)
// the master holds, over NFS-style paths under /srv/nex/vms, each with an NVRAM and a TPM copy.
type rehomeLab struct {
	vm      protocol.VMCreateSpec
	history protocol.ClusterVMSnapshotHistory
	items   []protocol.ClusterVMSnapshotHistoryBlob
	rehome  SnapshotRehome
}

func rehomeManifest(name string, size int64) managedSnapshotFileManifest {
	return managedSnapshotFileManifest{Exists: true, SHA256: strings.Repeat("b", 64),
		Files: []managedSnapshotFileMetadata{{RelativePath: name, SHA256: strings.Repeat("a", 64), Size: size, Mode: 0600}}}
}

func rehomePointXML(id, parent string, capture managedSnapshotRecord) string {
	point := `<domainsnapshot><name>` + managedSnapshotNativeName(id) + `</name><state>shutoff</state>`
	if parent != "" {
		point += `<parent><name>` + managedSnapshotNativeName(parent) + `</name></parent>`
	}
	point += `<creationTime>1700000000</creationTime><memory snapshot='no'/><disks>`
	for _, d := range capture.ExpectedAfter.Disks {
		point += `<disk name='` + d.Target + `' snapshot='external' type='file'><driver type='qcow2'/><source file='` + d.Source + `'/></disk>`
	}
	return point + `</disks>` + strings.ReplaceAll(string(capture.BeforeDomain), `"`, `'`) + `</domainsnapshot>`
}

func newRehomeLab(t *testing.T, vm protocol.VMCreateSpec, ids ...string) rehomeLab {
	t.Helper()
	return buildRehomeLab(t, vm, false, ids...)
}

// buildRehomeLab is newRehomeLab; with uefi the saved definitions also hold the UEFI variable store
// the points' firmware copies keep.
func buildRehomeLab(t *testing.T, vm protocol.VMCreateSpec, uefi bool, ids ...string) rehomeLab {
	t.Helper()
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(vm)
	if err != nil {
		t.Fatal(err)
	}
	history := protocol.ClusterVMSnapshotHistory{VMID: vm.ID, Points: []protocol.ClusterVMSnapshotHistoryItem{}, Journals: []protocol.ClusterVMSnapshotHistoryItem{}}
	blobs := map[string][]byte{}
	add := func(list *[]protocol.ClusterVMSnapshotHistoryItem, id string, b []byte) {
		digest := sha256Hex(b)
		*list = append(*list, protocol.ClusterVMSnapshotHistoryItem{ID: id, SHA256: digest})
		blobs[digest] = b
	}
	snapshots, parent := filepath.Join("/srv/nex/vms", vm.Folder, "snapshots"), ""
	for _, id := range ids {
		command, capture, reservation := managedRecoveryEntryForTest(vm, id)
		if uefi {
			capture = rehomeUEFIDomain(t, capture, vm.ID)
		}
		capture.Dependencies = &dependencies
		capture.Firmware = []managedSnapshotFirmwareArtifact{
			{Kind: "nvram", SourcePath: "/var/lib/libvirt/qemu/nvram/" + vm.ID + "_VARS.fd", SnapshotPath: filepath.Join(snapshots, id+"-nvram.fd"),
				SourceManifest: rehomeManifest("nvram.fd", 540672), SnapshotManifest: rehomeManifest("nvram.fd", 540672)},
			{Kind: "swtpm", SourcePath: "/var/lib/libvirt/swtpm/" + vm.ID, SnapshotPath: filepath.Join(snapshots, id+"-swtpm"),
				SourceManifest: rehomeManifest("tpm2-00.permall", 4096), SnapshotManifest: rehomeManifest("tpm2-00.permall", 4096)},
		}
		capture.ObservedAfter = cloneSnapshotObservation(&capture.ExpectedAfter)
		native := rehomePointXML(id, parent, capture)
		capture.NativeXMLSHA256 = sha256Hex([]byte(native))
		if reservation.IntentSHA256, err = managedSnapshotIntentDigest(command, capture); err != nil {
			t.Fatal(err)
		}
		journal, err := json.Marshal(managedJournal{
			Command: command, Snapshot: &capture, RecoveryReservation: &reservation,
			RecoveryStage: "completed", RecoveryOutcome: "completed", RecoverySettled: true,
			Result: protocol.Result{OperationID: id, Status: "succeeded"}, Stage: "snapshot-completed", Domain: capture.BeforeDomain,
		})
		if err != nil {
			t.Fatal(err)
		}
		add(&history.Points, id, []byte(native))
		add(&history.Journals, id, journal)
		history.Current, parent = id, id
	}
	history.NativeSHA256 = protocol.ClusterVMSnapshotHistoryNativeSHA256(history.Current, history.Points)
	return rehomeLab{vm: vm, history: history, items: rebindBlobs(blobs)}
}

func rehomeStorage(id string) protocol.StorageRegistration {
	return protocol.StorageRegistration{ID: id, ClusterID: "p", HostID: "h2", Name: id, Path: "/mnt/new", Kind: protocol.StorageKindLocal, Generation: 4,
		Identity: protocol.StorageIdentity{Local: &protocol.LocalStorageIdentity{FilesystemUUID: "uuid-new", FilesystemID: "fsid-new", MountPoint: "/mnt/new", MountRoot: "/"}}}
}

// rehomeIdentity is the digest the new host's Core binds to registration, derived the way the
// host derives it from the storage it observes.
func rehomeIdentity(t *testing.T, registration protocol.StorageRegistration) string {
	t.Helper()
	fsid := registration.Identity.Local.FilesystemID
	digest, err := snapshotStorageIdentityDigest(registration, storageAccess{Path: registration.Path, Identity: "local:" + registration.Path + ":fsid=" + fsid, FilesystemID: fsid})
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

// move moves the storage of ids (old ID -> new ID) and every path under /srv/nex/vms that keep
// does not hold back to /mnt/new/nex/vms.
func (l *rehomeLab) move(t *testing.T, ids map[string]string, keep func(string) bool) {
	t.Helper()
	_, _, listed, err := SnapshotHistoryFiles(l.history, l.items)
	if err != nil {
		t.Fatal(err)
	}
	l.rehome = SnapshotRehome{Storage: map[string]protocol.StorageRegistration{}, Paths: map[string]string{}}
	for old, id := range ids {
		l.rehome.Storage[old] = rehomeStorage(id)
	}
	for _, p := range listed {
		if rest, ok := strings.CutPrefix(p, "/srv/nex/vms/"); ok && (keep == nil || !keep(p)) {
			l.rehome.Paths[p] = "/mnt/new/nex/vms/" + rest
		}
	}
}

// rehomeCheck checks point id of a rehomed history as the VM's next host reads it: moved[i] says
// whether disk i's storage moved to s2.
func rehomeCheck(t *testing.T, l rehomeLab, journals map[string]managedJournal, points map[string][]byte, specs map[string]protocol.VMCreateSpec, id string, moved []bool) {
	t.Helper()
	capture, spec := journals[id], specs[id]
	identity := rehomeIdentity(t, rehomeStorage("s2"))
	if !reflect.DeepEqual(*capture.Command.VM, spec) {
		t.Fatalf("point %s captured VM %+v, spec %+v", id, *capture.Command.VM, spec)
	}
	if err := validateManagedSnapshotReservation(capture.Command, *capture.Snapshot, *capture.RecoveryReservation); err != nil {
		t.Fatalf("point %s reservation: %v", id, err)
	}
	_, original, _ := managedRecoveryEntryForTest(l.vm, id)
	observed := map[string][2]managedSnapshotObservation{
		"before":   {capture.Snapshot.Before, original.Before},
		"expected": {capture.Snapshot.ExpectedAfter, original.ExpectedAfter},
		"observed": {*capture.Snapshot.ObservedAfter, original.ExpectedAfter},
	}
	for i, disk := range spec.Disks {
		want := l.vm.Disks[i].StorageID
		if moved[i] {
			want = "s2"
		}
		if disk.StorageID != want {
			t.Fatalf("point %s disk %d is on %s, want %s", id, i, disk.StorageID, want)
		}
		for name, o := range observed {
			got := o[0].Disks[i]
			if !moved[i] {
				if !reflect.DeepEqual(got, o[1].Disks[i]) {
					t.Fatalf("point %s %s disk %d changed though its storage did not move: %+v", id, name, i, got)
				}
				continue
			}
			if got.StorageID != "s2" || got.StorageGeneration != 4 || got.StorageIdentitySHA256 != identity {
				t.Fatalf("point %s %s disk %d binds %+v", id, name, i, got)
			}
			for _, p := range append([]string{got.Source}, got.Layers...) {
				if !strings.HasPrefix(p, "/mnt/new/nex/vms/") {
					t.Fatalf("point %s %s disk %d keeps %s", id, name, i, p)
				}
			}
			if !strings.Contains(string(points[id]), got.Source) && name == "expected" {
				t.Fatalf("point %s metadata does not name the moved overlay %s", id, got.Source)
			}
		}
	}
	var dependencies []managedSnapshotStorageDependency
	for _, dependency := range original.StorageDependencies {
		if _, ok := l.rehome.Storage[dependency.StorageID]; ok {
			dependency = managedSnapshotStorageDependency{StorageID: "s2", Generation: 4, IdentitySHA256: identity, SnapshotArtifactPath: l.rehome.Paths[dependency.SnapshotArtifactPath]}
		}
		dependencies = append(dependencies, dependency)
	}
	slices.SortFunc(dependencies, func(a, b managedSnapshotStorageDependency) int { return strings.Compare(a.StorageID, b.StorageID) })
	if !reflect.DeepEqual(capture.Snapshot.StorageDependencies, dependencies) {
		t.Fatalf("point %s storage dependencies %+v, want %+v", id, capture.Snapshot.StorageDependencies, dependencies)
	}
	if want, err := protocol.ClusterVMSnapshotDependenciesForSpec(spec); err != nil || !reflect.DeepEqual(*capture.Snapshot.Dependencies, want) {
		t.Fatalf("point %s dependencies %+v, want %+v (%v)", id, capture.Snapshot.Dependencies, want, err)
	}
	for _, f := range capture.Snapshot.Firmware {
		wantSource := "/var/lib/libvirt/swtpm/" + l.vm.ID
		if f.Kind == "nvram" {
			wantSource = "/var/lib/libvirt/qemu/nvram/" + l.vm.ID + "_VARS.fd"
		}
		wantCopy := "/mnt/new/nex/vms/" + l.vm.Folder + "/snapshots/" + id + "-swtpm"
		if f.Kind == "nvram" {
			wantCopy = "/mnt/new/nex/vms/" + l.vm.Folder + "/snapshots/" + id + "-nvram.fd"
		}
		// The copies are byte-identical, so the manifests stay the ones the capture recorded.
		if f.SourcePath != wantSource || f.SnapshotPath != wantCopy || !snapshotManifestsEqual(f.SnapshotManifest, f.SourceManifest) || !f.SnapshotManifest.Exists {
			t.Fatalf("point %s firmware %+v", id, f)
		}
	}
	if capture.Snapshot.NativeXMLSHA256 != sha256Hex(points[id]) {
		t.Fatalf("point %s native digest is not its metadata's", id)
	}
	for old := range l.rehome.Paths {
		if strings.Contains(string(points[id]), old) || strings.Contains(string(capture.Snapshot.BeforeDomain), old) {
			t.Fatalf("point %s still names %s", id, old)
		}
	}
}

func TestRehomeSnapshotHistoryMovesAPointToTheNewStorage(t *testing.T) {
	l := newRehomeLab(t, managedTestVM(), "snap-a")
	l.move(t, map[string]string{"s": "s2"}, nil)
	history, items, specs, err := RehomeSnapshotHistory(l.history, l.items, l.rehome)
	if err != nil {
		t.Fatal(err)
	}
	journals, points := stageReboundHistory(t, history, items)
	if history.Current != "snap-a" || len(specs) != 1 {
		t.Fatalf("history %+v specs %d", history, len(specs))
	}
	rehomeCheck(t, l, journals, points, specs, "snap-a", []bool{true})
	// Nothing of the old storage is left anywhere the history names a path or a storage.
	_, storages, paths, err := SnapshotHistoryFiles(history, items)
	if err != nil || !slices.Equal(storages, []string{"s2"}) {
		t.Fatalf("storages %v, err %v", storages, err)
	}
	for _, p := range paths {
		if strings.HasPrefix(p, "/srv/") {
			t.Fatalf("rehomed history still names %s", p)
		}
	}
	// A revert of the point in the new place binds a descriptor the master can derive.
	descriptor, err := RehomedSnapshotDescriptor(protocol.ClusterVMSnapshot{ID: "snap-a", VMID: l.vm.ID, Name: "recovery test", CreatedAt: journals["snap-a"].Snapshot.CreatedAt,
		SpecSHA256: l.history.Points[0].SHA256, DiskIdentitySHA256: l.history.Points[0].SHA256, Dependencies: &protocol.ClusterVMSnapshotDependencies{StorageIDs: []string{"s"}, NetworkIDs: []string{}, MediaIDs: []string{}}}, specs["snap-a"])
	reservation := journals["snap-a"].RecoveryReservation
	if err != nil || descriptor.SpecSHA256 != reservation.SpecSHA256 || descriptor.DiskIdentitySHA256 != reservation.DiskIdentitySHA256 ||
		!reflect.DeepEqual(descriptor.Dependencies.StorageIDs, []string{"s2"}) {
		t.Fatalf("descriptor %+v err %v", descriptor, err)
	}
}

func TestRehomeSnapshotHistoryMovesAChainOfPoints(t *testing.T) {
	l := newRehomeLab(t, managedTestVM(), "snap-a", "snap-b", "snap-c")
	l.move(t, map[string]string{"s": "s2"}, nil)
	history, items, specs, err := RehomeSnapshotHistory(l.history, l.items, l.rehome)
	if err != nil {
		t.Fatal(err)
	}
	journals, points := stageReboundHistory(t, history, items)
	if history.Current != "snap-c" || len(history.Points) != 3 || len(specs) != 3 {
		t.Fatalf("history %+v", history)
	}
	for _, id := range []string{"snap-a", "snap-b", "snap-c"} {
		rehomeCheck(t, l, journals, points, specs, id, []bool{true})
	}
	// The points' parents are kept: only paths moved.
	if !strings.Contains(string(points["snap-c"]), "<parent><name>"+managedSnapshotNativeName("snap-b")+"</name></parent>") {
		t.Fatalf("point snap-c lost its parent: %s", points["snap-c"])
	}
}

func TestRehomeSnapshotHistoryKeepsDisksOnStorageThatDidNotMove(t *testing.T) {
	vm := managedTestVM()
	vm.Disks = []protocol.VMDisk{{StorageID: "s", Name: "system", SizeGiB: 20, Bus: "virtio", BootOrder: 2}, {StorageID: "u", Name: "data", SizeGiB: 10, Bus: "virtio"}}
	l := newRehomeLab(t, vm, "snap-a", "snap-b")
	l.move(t, map[string]string{"s": "s2"}, func(p string) bool {
		return strings.Contains(p, "disk-1") || strings.HasSuffix(p, "-1.qcow2") || strings.HasSuffix(p, "-u.qcow2")
	})
	history, items, specs, err := RehomeSnapshotHistory(l.history, l.items, l.rehome)
	if err != nil {
		t.Fatal(err)
	}
	journals, points := stageReboundHistory(t, history, items)
	for _, id := range []string{"snap-a", "snap-b"} {
		rehomeCheck(t, l, journals, points, specs, id, []bool{true, false})
		if deps := journals[id].Snapshot.Dependencies.StorageIDs; !slices.Equal(deps, []string{"s2", "u"}) {
			t.Fatalf("point %s dependencies %v", id, deps)
		}
	}
	_, storages, _, err := SnapshotHistoryFiles(history, items)
	if err != nil || !slices.Equal(storages, []string{"s2", "u"}) {
		t.Fatalf("storages %v, err %v", storages, err)
	}
}

func TestRehomeSnapshotHistoryIsDeterministicAndIdempotent(t *testing.T) {
	l := newRehomeLab(t, managedTestVM(), "snap-a", "snap-b")
	l.move(t, map[string]string{"s": "s2"}, nil)
	history, items, specs, err := RehomeSnapshotHistory(l.history, l.items, l.rehome)
	if err != nil {
		t.Fatal(err)
	}
	reversed := slices.Clone(l.items)
	slices.Reverse(reversed)
	again, againItems, againSpecs, err := RehomeSnapshotHistory(l.history, reversed, l.rehome)
	if err != nil || !reflect.DeepEqual(again, history) || !reflect.DeepEqual(againItems, items) || !reflect.DeepEqual(againSpecs, specs) {
		t.Fatalf("a retry rehomed differently: %v", err)
	}
	twice, twiceItems, twiceSpecs, err := RehomeSnapshotHistory(history, items, l.rehome)
	if err != nil || !reflect.DeepEqual(twice, history) || !reflect.DeepEqual(twiceItems, items) || !reflect.DeepEqual(twiceSpecs, specs) {
		t.Fatalf("rehoming a rehomed history changed it: %v", err)
	}
}

func TestRehomeSnapshotHistoryWithNothingMovedChangesNothing(t *testing.T) {
	l := newRehomeLab(t, managedTestVM(), "snap-a", "snap-b")
	history, items, _, err := RehomeSnapshotHistory(l.history, l.items, SnapshotRehome{})
	if err != nil || !reflect.DeepEqual(history, l.history) || !reflect.DeepEqual(items, l.items) {
		t.Fatalf("an unmoved history changed: %v", err)
	}
}

func TestRehomeSnapshotHistoryRefusesWhatItCannotRebind(t *testing.T) {
	l := newRehomeLab(t, managedTestVM(), "snap-a")
	l.move(t, map[string]string{"s": "s2"}, nil)
	disk := "/srv/nex/vms/" + l.vm.Folder + "/disk-0.qcow2"
	snapshots := "/srv/nex/vms/" + l.vm.Folder + "/snapshots/"
	for _, tc := range []struct {
		name   string
		mutate func(*SnapshotRehome)
		want   []string
	}{
		{"a layer with no new location", func(r *SnapshotRehome) { delete(r.Paths, disk) }, []string{"snap-a", l.vm.ID, disk, "no new location"}},
		{"an overlay with no new location", func(r *SnapshotRehome) { delete(r.Paths, snapshots+"snap-a-0.qcow2") }, []string{"snap-a", snapshots + "snap-a-0.qcow2", "no new location"}},
		{"a snapshot directory with no new location", func(r *SnapshotRehome) { delete(r.Paths, snapshots+"snap-a-s.qcow2") }, []string{"snap-a", "no new location"}},
		{"moved paths whose storage has no new registration", func(r *SnapshotRehome) { r.Storage = nil }, []string{"snap-a", "no new registration"}},
		{"a storage that cannot be bound", func(r *SnapshotRehome) {
			r.Storage["s"] = protocol.StorageRegistration{ID: "s2", ClusterID: "p", HostID: "h2", Path: "/mnt/new", Kind: protocol.StorageKindLocal}
		}, []string{"s2", "identity"}},
		{"a relative new location", func(r *SnapshotRehome) { r.Paths[disk] = "disk-0.qcow2" }, []string{disk}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := SnapshotRehome{Storage: maps.Clone(l.rehome.Storage), Paths: maps.Clone(l.rehome.Paths)}
			tc.mutate(&r)
			_, _, _, err := RehomeSnapshotHistory(l.history, l.items, r)
			if err == nil {
				t.Fatal("the history was rehomed")
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("error %q does not name %q", err, want)
				}
			}
		})
	}
}

func TestRehomeSnapshotHistoryTakesTheHostsIdentityDigest(t *testing.T) {
	l := newRehomeLab(t, managedTestVM(), "snap-a")
	l.move(t, map[string]string{"s": "s2"}, nil)
	registration := rehomeStorage("s2")
	registration.Identity = protocol.StorageIdentity{}
	l.rehome.Storage["s"] = registration
	if _, _, _, err := RehomeSnapshotHistory(l.history, l.items, l.rehome); err == nil {
		t.Fatal("bound a local storage whose filesystem identity is unknown")
	}
	identity := rehomeIdentity(t, rehomeStorage("s2"))
	l.rehome.Identities = map[string]string{"s2": identity}
	history, items, _, err := RehomeSnapshotHistory(l.history, l.items, l.rehome)
	if err != nil {
		t.Fatal(err)
	}
	journals, _ := stageReboundHistory(t, history, items)
	if got := journals["snap-a"].Snapshot.Before.Disks[0].StorageIdentitySHA256; got != identity {
		t.Fatalf("identity %s, want the host's %s", got, identity)
	}
}

func TestSnapshotHistoryFilesListsWhatTheHistoryNeeds(t *testing.T) {
	vm := managedTestVM()
	l := newRehomeLab(t, vm, "snap-a")
	files, storages, paths, err := SnapshotHistoryFiles(l.history, l.items)
	if err != nil {
		t.Fatal(err)
	}
	snapshots := "/srv/nex/vms/" + vm.Folder + "/snapshots/"
	want := []SnapshotHistoryFile{
		{Path: snapshots + "snap-a-nvram.fd", Kind: "nvram", Bytes: 540672, Point: "snap-a", Source: "/var/lib/libvirt/qemu/nvram/" + vm.ID + "_VARS.fd"},
		{Path: snapshots + "snap-a-swtpm", Kind: "tpm", Tree: true, Bytes: 4096, Point: "snap-a", Source: "/var/lib/libvirt/swtpm/" + vm.ID},
	}
	if !reflect.DeepEqual(files, want) || !slices.Equal(storages, []string{"s"}) || !slices.IsSorted(paths) {
		t.Fatalf("files %+v storages %v paths %v", files, storages, paths)
	}
	for _, p := range []string{
		"/srv/nex/vms/" + vm.Folder + "/disk-0.qcow2", snapshots + "snap-a-0.qcow2", snapshots + "snap-a-s.qcow2",
		snapshots + "snap-a-nvram.fd", "/var/lib/libvirt/qemu/nvram/" + vm.ID + "_VARS.fd",
	} {
		if !slices.Contains(paths, p) {
			t.Fatalf("paths %v lack %s", paths, p)
		}
	}
}

// A revert journal follows the capture it reverted to: its bindings of the point are the rehomed
// capture's, and it still passes the journal validator the adoption reads it with.
func TestRehomeSnapshotHistoryCarriesRevertJournals(t *testing.T) {
	m := newMovingSnapshotVM(t)
	items := rebindBlobs(m.items)
	_, _, listed, err := SnapshotHistoryFiles(m.history, items)
	if err != nil {
		t.Fatal(err)
	}
	r := SnapshotRehome{Storage: map[string]protocol.StorageRegistration{"s": rehomeStorage("s2")}, Paths: map[string]string{}}
	for _, p := range listed {
		if rest, ok := strings.CutPrefix(p, "/srv/nex/vms/"); ok {
			r.Paths[p] = "/mnt/new/nex/vms/" + rest
		}
	}
	history, rehomed, specs, err := RehomeSnapshotHistory(m.history, items, r)
	if err != nil {
		t.Fatal(err)
	}
	journals, points := stageReboundHistory(t, history, rehomed)

	identity := rehomeIdentity(t, rehomeStorage("s2"))
	revert := journals["snapshot-revert-op"]
	record := revert.SnapshotRevert
	captured := journals["snapshot-target"]
	var captureDigest string
	for _, it := range history.Journals {
		if it.ID == "snapshot-target" {
			captureDigest = it.SHA256
		}
	}
	descriptor, err := RehomedSnapshotDescriptor(m.descriptor, specs["snapshot-target"])
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(*revert.Command.Snapshot.Target, descriptor) || record.TargetSnapshotSHA256 != managedSnapshotDescriptorDigest(descriptor) ||
		descriptor.SpecSHA256 != captured.RecoveryReservation.SpecSHA256 || descriptor.DiskIdentitySHA256 != captured.RecoveryReservation.DiskIdentitySHA256 {
		t.Fatalf("revert target descriptor %+v, want %+v", revert.Command.Snapshot.Target, descriptor)
	}
	if record.TargetJournalSHA256 != captureDigest || record.ObservedTargetNativeXMLSHA256 != sha256Hex(points["snapshot-target"]) {
		t.Fatalf("revert binds capture journal %s and metadata %s", record.TargetJournalSHA256, record.ObservedTargetNativeXMLSHA256)
	}
	for _, spec := range []protocol.VMCreateSpec{*revert.Command.VM, record.CapturedSpec, record.ResultSpec, revert.CurrentProjection.Spec} {
		if spec.Disks[0].StorageID != "s2" {
			t.Fatalf("revert VM still on %s", spec.Disks[0].StorageID)
		}
	}
	for name, o := range map[string]managedSnapshotObservation{"before": record.Before, "target before": record.TargetBefore, "target": record.Target, "observed": *record.ObservedAfter} {
		d := o.Disks[0]
		if d.StorageID != "s2" || d.StorageGeneration != 4 || d.StorageIdentitySHA256 != identity || !strings.HasPrefix(d.Source, "/mnt/new/nex/vms/") {
			t.Fatalf("revert %s observation %+v", name, d)
		}
	}
	if !strings.HasPrefix(revert.CurrentProjection.Disks[0], "/mnt/new/nex/vms/") || !strings.HasPrefix(revert.Disks[0], "/mnt/new/nex/vms/") {
		t.Fatalf("revert layout %v %v", revert.CurrentProjection.Disks, revert.Disks)
	}
	_, storages, paths, err := SnapshotHistoryFiles(history, rehomed)
	if err != nil || !slices.Equal(storages, []string{"s2"}) {
		t.Fatalf("storages %v err %v", storages, err)
	}
	for _, p := range paths {
		if strings.HasPrefix(p, "/srv/") {
			t.Fatalf("rehomed history still names %s", p)
		}
	}
	twice, twiceItems, _, err := RehomeSnapshotHistory(history, rehomed, r)
	if err != nil || !reflect.DeepEqual(twice, history) || !reflect.DeepEqual(twiceItems, rehomed) {
		t.Fatalf("rehoming the rehomed revert history changed it: %v", err)
	}
}

func TestSnapshotRehomerMovesPathsInXML(t *testing.T) {
	h, err := newSnapshotRehomer(SnapshotRehome{Paths: map[string]string{
		"/srv/a/disk.qcow2": "/mnt/b/disk.qcow2", "/srv/a/x&y.qcow2": "/mnt/b/x&y.qcow2", "/srv/nv": "/mnt/nv",
	}})
	if err != nil {
		t.Fatal(err)
	}
	doc := `<domain><os><nvram template='/usr/share/OVMF/VARS.fd'>/srv/nv/VARS.fd</nvram></os><devices>` +
		`<disk><source file="/srv/a/disk.qcow2"/><target dev='vda'/></disk>` +
		`<disk><source file='/srv/a/x&amp;y.qcow2'/></disk>` +
		`<tpm><backend type='emulator'><source type='dir' path='/srv/nv/tpm'/></backend></tpm>` +
		`<disk><source dev='/srv/a/other'/></disk></devices></domain>`
	want := `<domain><os><nvram template='/usr/share/OVMF/VARS.fd'>/mnt/nv/VARS.fd</nvram></os><devices>` +
		`<disk><source file="/mnt/b/disk.qcow2"/><target dev='vda'/></disk>` +
		`<disk><source file='/mnt/b/x&amp;y.qcow2'/></disk>` +
		`<tpm><backend type='emulator'><source type='dir' path='/mnt/nv/tpm'/></backend></tpm>` +
		`<disk><source dev='/srv/a/other'/></disk></devices></domain>`
	got, err := h.xml([]byte(doc))
	if err != nil || string(got) != want {
		t.Fatalf("moved %s, err %v", got, err)
	}
	if again, err := h.xml(got); err != nil || string(again) != want {
		t.Fatalf("a rehomed document moved again: %s, err %v", again, err)
	}
}
