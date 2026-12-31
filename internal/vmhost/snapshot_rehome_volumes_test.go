// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"encoding/json"
	"encoding/xml"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// rehomeUEFIDomain gives a capture's saved definition the UEFI variable store its firmware
// artifacts copy.
func rehomeUEFIDomain(t *testing.T, capture managedSnapshotRecord, vmID string) managedSnapshotRecord {
	t.Helper()
	var domain managedDomain
	if err := xml.Unmarshal(capture.BeforeDomain, &domain); err != nil {
		t.Fatal(err)
	}
	domain.OS.Firmware = "efi"
	domain.OS.setNVRAM("/var/lib/libvirt/qemu/nvram/" + vmID + "_VARS.fd")
	var err error
	if capture.BeforeDomain, err = xml.Marshal(domain); err != nil {
		t.Fatal(err)
	}
	if capture.Before.DefinitionSHA256, err = snapshotDefinitionDigest(capture.BeforeDomain); err != nil {
		t.Fatal(err)
	}
	capture.ExpectedAfter.DefinitionSHA256 = capture.Before.DefinitionSHA256
	return capture
}

// rehomeFileManifest is the manifest of a firmware copy kept as a file or tree, as the lab records it.
func rehomeFileManifest(kind string) SnapshotFirmwareManifest {
	if kind == "tpm" {
		return rehomeManifest("tpm2-00.permall", 4096)
	}
	return rehomeManifest("nvram.fd", 540672)
}

// rehomeVolumeManifest is the manifest of the same copy once it lies in a volume.
func rehomeVolumeManifest(kind string) SnapshotFirmwareManifest {
	if kind == "tpm" {
		return rehomeManifest("tpm2-00.permall", 4100)
	}
	return SnapshotFirmwareManifest{Exists: true, SHA256: strings.Repeat("e", 64),
		Files: []managedSnapshotFileMetadata{{RelativePath: "root", SHA256: strings.Repeat("d", 64), Size: 589824}}}
}

// rehomeVolumePath is the logical volume a path of the file-storage lab takes on shared LVM.
func rehomeVolumePath(vm, p string) string {
	switch {
	case strings.HasSuffix(p, "-s.qcow2"): // a point's snapshot directory
		return "/dev/" + lvmTestVG
	case strings.HasSuffix(p, "_VARS.fd"):
		return lvmVolumePath(lvmTestVG, lvmNVRAMName(vm))
	case p == "/var/lib/libvirt/swtpm/"+vm:
		return lvmVolumePath(lvmTestVG, lvmVolumeName(vm, "tpm"))
	case strings.HasPrefix(p, "/var/lib/libvirt/"):
		return lvmVolumePath(lvmTestVG, lvmVolumeName(vm, strings.TrimPrefix(filepath.Base(p), vm+"_")))
	}
	rest, ok := strings.CutPrefix(p, "/srv/nex/vms/")
	if !ok {
		return ""
	}
	return lvmVolumePath(lvmTestVG, lvmVolumeName(vm, strings.TrimSuffix(strings.ReplaceAll(strings.TrimPrefix(rest, vm+"/"), "/", "-"), ".qcow2")))
}

// onVolumes plans the move of the lab's VM from file storage onto the shared LVM registration the way
// the engine does: every path the history names has a volume, a firmware copy lies where
// SnapshotFirmwareTarget puts it and has the manifest the converted copy would have.
func (l rehomeLab) onVolumes(t *testing.T) SnapshotRehome {
	t.Helper()
	files, _, paths, err := SnapshotHistoryFiles(l.history, l.items)
	if err != nil {
		t.Fatal(err)
	}
	r := SnapshotRehome{
		Storage: map[string]protocol.StorageRegistration{"s": lvmTestStorage()}, Identities: map[string]string{"lvm": strings.Repeat("c", 64)},
		Paths: map[string]string{}, Manifests: map[string]SnapshotFirmwareManifest{},
	}
	for _, p := range paths {
		if to := rehomeVolumePath(l.vm.ID, p); to != "" {
			r.Paths[p] = to
		}
	}
	for _, f := range files {
		target, err := SnapshotFirmwareTarget(lvmTestStorage(), l.vm.ID, f, "")
		if err != nil {
			t.Fatal(err)
		}
		r.Paths[f.Path], r.Manifests[target] = target, rehomeVolumeManifest(f.Kind)
	}
	return r
}

// undo is the move that takes a history moved by r back onto the lab's file storage; manifests are
// those of the copies once they are files again.
func (r SnapshotRehome) undo(manifests map[string]SnapshotFirmwareManifest) SnapshotRehome {
	back := SnapshotRehome{
		Storage:    map[string]protocol.StorageRegistration{"lvm": {ID: "s", Kind: protocol.StorageKindLocal, Generation: 1}},
		Identities: map[string]string{"s": sha256Hex([]byte("storage:s"))},
		Paths:      map[string]string{},
		Manifests:  manifests,
	}
	for _, from := range slices.Sorted(maps.Keys(r.Paths)) {
		if _, taken := back.Paths[r.Paths[from]]; !taken {
			back.Paths[r.Paths[from]] = from
		}
	}
	return back
}

// undoManifests are the manifests of the lab's own firmware copies, by their file paths.
func undoManifests(t *testing.T, l rehomeLab) map[string]SnapshotFirmwareManifest {
	t.Helper()
	files, _, _, err := SnapshotHistoryFiles(l.history, l.items)
	if err != nil {
		t.Fatal(err)
	}
	manifests := map[string]SnapshotFirmwareManifest{}
	for _, f := range files {
		manifests[f.Path] = rehomeFileManifest(f.Kind)
	}
	return manifests
}

// edit replaces journal id with what mutate makes of it, with the intent digest its reservation
// binds derived again.
func (l *rehomeLab) edit(t *testing.T, id string, mutate func(*managedJournal)) {
	t.Helper()
	i := slices.IndexFunc(l.history.Journals, func(it protocol.ClusterVMSnapshotHistoryItem) bool { return it.ID == id })
	if i < 0 {
		t.Fatalf("history has no journal %s", id)
	}
	old := l.history.Journals[i].SHA256
	var j managedJournal
	for _, blob := range l.items {
		if blob.SHA256 == old {
			if err := json.Unmarshal(blob.Data, &j); err != nil {
				t.Fatal(err)
			}
		}
	}
	mutate(&j)
	var err error
	if j.Snapshot != nil {
		j.RecoveryReservation.IntentSHA256, err = managedSnapshotIntentDigest(j.Command, *j.Snapshot)
	} else {
		j.RecoveryReservation.IntentSHA256, err = managedSnapshotRevertIntentDigest(j.Command, *j.SnapshotRevert)
	}
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(j)
	if err != nil {
		t.Fatal(err)
	}
	l.items = slices.DeleteFunc(slices.Clone(l.items), func(blob protocol.ClusterVMSnapshotHistoryBlob) bool { return blob.SHA256 == old })
	l.items = append(l.items, protocol.ClusterVMSnapshotHistoryBlob{SHA256: sha256Hex(b), Data: b})
	slices.SortFunc(l.items, func(a, b protocol.ClusterVMSnapshotHistoryBlob) int { return strings.Compare(a.SHA256, b.SHA256) })
	l.history.Journals = slices.Clone(l.history.Journals)
	l.history.Journals[i].SHA256 = sha256Hex(b)
}

// rehomedStores lists the stores a saved definition names: each disk as "type location" and the
// UEFI variable store as "nvram type format location".
func rehomedStores(t *testing.T, doc []byte) []string {
	t.Helper()
	var domain managedDomain
	if err := xml.Unmarshal(doc, &domain); err != nil {
		t.Fatal(err)
	}
	var stores []string
	for _, disk := range domain.Devices.Disks {
		stores = append(stores, disk.Type+" "+diskFile(disk))
	}
	if n := domain.OS.NVRAM; n != nil {
		stores = append(stores, "nvram "+storeType(n.Type)+" "+n.Format+" "+n.location())
	}
	return stores
}

func storeType(t string) string {
	if t == "" {
		return "file"
	}
	return t
}

func TestRehomeSnapshotHistoryMovesFilesOntoSharedLVM(t *testing.T) {
	l := buildRehomeLab(t, managedTestVM(), true, "snap-a", "snap-b")
	r := l.onVolumes(t)
	history, items, specs, err := RehomeSnapshotHistory(l.history, l.items, r)
	if err != nil {
		t.Fatal(err)
	}
	journals, points := stageReboundHistory(t, history, items)
	vm := l.vm.ID
	nvram, tpm := lvmVolumePath(lvmTestVG, lvmNVRAMName(vm)), lvmVolumePath(lvmTestVG, lvmVolumeName(vm, "tpm"))
	for _, id := range []string{"snap-a", "snap-b"} {
		j := journals[id]
		capture := *j.Snapshot
		if err := validateManagedSnapshotReservation(j.Command, capture, *j.RecoveryReservation); err != nil {
			t.Fatalf("point %s reservation: %v", id, err)
		}
		if !reflect.DeepEqual(*j.Command.VM, specs[id]) || specs[id].Disks[0].StorageID != "lvm" {
			t.Fatalf("point %s captured VM %+v", id, specs[id])
		}
		// A copy that became a volume has the manifest of the converted copy, and so has its source.
		wantFirmware := []managedSnapshotFirmwareArtifact{
			{Kind: "nvram", SourcePath: nvram, SnapshotPath: snapshotNVRAMVolume(lvmTestVG, vm, id, ""),
				SourceManifest: rehomeVolumeManifest("nvram"), SnapshotManifest: rehomeVolumeManifest("nvram")},
			{Kind: "swtpm", SourcePath: tpm, SnapshotPath: snapshotTPMVolume(lvmTestVG, vm, id, ""),
				SourceManifest: rehomeVolumeManifest("tpm"), SnapshotManifest: rehomeVolumeManifest("tpm")},
		}
		if !reflect.DeepEqual(capture.Firmware, wantFirmware) {
			t.Fatalf("point %s firmware %+v, want %+v", id, capture.Firmware, wantFirmware)
		}
		// Every document reads as libvirt holds the volumes: block disks, a qcow2 block UEFI store.
		stores := []string{"block " + capture.Before.Disks[0].Source, "nvram block qcow2 " + nvram}
		var native managedNativeSnapshotXML
		if err := xml.Unmarshal(points[id], &native); err != nil {
			t.Fatal(err)
		}
		saved := []byte(native.savedDefinition())
		for name, doc := range map[string][]byte{"captured": capture.BeforeDomain, "current": j.Domain, "saved": saved} {
			if got := rehomedStores(t, doc); !slices.Equal(got, stores) {
				t.Fatalf("point %s %s definition names %v, want %v", id, name, got, stores)
			}
		}
		if len(native.Disks) != 1 || native.Disks[0].Type != "block" || native.Disks[0].Source.Dev != capture.ExpectedAfter.Disks[0].Source || !isVolumePath(native.Disks[0].Source.Dev) {
			t.Fatalf("point %s metadata disks %+v", id, native.Disks)
		}
		// The definition, native metadata and intent digests are the ones the new documents have.
		digest, err := snapshotDefinitionDigest(capture.BeforeDomain)
		savedDigest, savedErr := snapshotDefinitionDigest(saved)
		if err != nil || savedErr != nil || digest != savedDigest || digest != capture.Before.DefinitionSHA256 ||
			digest != capture.ExpectedAfter.DefinitionSHA256 || digest != capture.ObservedAfter.DefinitionSHA256 {
			t.Fatalf("point %s definition digests %s (%v) saved %s (%v), journal %s %s %s", id, digest, err, savedDigest, savedErr,
				capture.Before.DefinitionSHA256, capture.ExpectedAfter.DefinitionSHA256, capture.ObservedAfter.DefinitionSHA256)
		}
		if capture.NativeXMLSHA256 != sha256Hex(points[id]) {
			t.Fatalf("point %s native digest is not its metadata's", id)
		}
		for _, doc := range [][]byte{points[id], capture.BeforeDomain, j.Domain} {
			if strings.Contains(string(doc), "/srv/") || strings.Contains(string(doc), "/var/lib/libvirt") || strings.Contains(string(doc), "type='file'") || strings.Contains(string(doc), `type="file"`) {
				t.Fatalf("point %s still has file storage in %s", id, doc)
			}
		}
	}
	// What the history needs of the new host now are volumes.
	files, storages, paths, err := SnapshotHistoryFiles(history, items)
	if err != nil || !slices.Equal(storages, []string{"lvm"}) {
		t.Fatalf("storages %v, err %v", storages, err)
	}
	var wantFiles []SnapshotHistoryFile
	for _, id := range []string{"snap-a", "snap-b"} {
		wantFiles = append(wantFiles,
			SnapshotHistoryFile{Path: snapshotNVRAMVolume(lvmTestVG, vm, id, ""), Kind: "nvram", Bytes: 589824, Point: id, Source: nvram, Volume: true},
			SnapshotHistoryFile{Path: snapshotTPMVolume(lvmTestVG, vm, id, ""), Kind: "tpm", Bytes: 4100, Point: id, Source: tpm, Volume: true})
	}
	slices.SortFunc(wantFiles, func(a, b SnapshotHistoryFile) int { return strings.Compare(a.Path, b.Path) })
	if !reflect.DeepEqual(files, wantFiles) {
		t.Fatalf("files %+v, want %+v", files, wantFiles)
	}
	for _, p := range paths {
		if !strings.HasPrefix(p, "/dev/") {
			t.Fatalf("converted history still names %s", p)
		}
	}
	// A converted history rehomes to itself, with the plan that converted it.
	again, againItems, againSpecs, err := RehomeSnapshotHistory(history, items, r)
	if err != nil || !reflect.DeepEqual(again, history) || !reflect.DeepEqual(againItems, items) || !reflect.DeepEqual(againSpecs, specs) {
		t.Fatalf("rehoming a converted history changed it: %v", err)
	}
}

func TestRehomeSnapshotHistoryRoundTripsBetweenFilesAndVolumes(t *testing.T) {
	l := buildRehomeLab(t, managedTestVM(), true, "snap-a")
	r := l.onVolumes(t)
	onVolumes, volumeItems, _, err := RehomeSnapshotHistory(l.history, l.items, r)
	if err != nil {
		t.Fatal(err)
	}
	back := r.undo(undoManifests(t, l))
	history, items, _, err := RehomeSnapshotHistory(onVolumes, volumeItems, back)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(history, l.history) || !reflect.DeepEqual(items, l.items) {
		t.Fatalf("a history moved onto volumes and back differs from the original:\n%+v\n%+v", history, l.history)
	}
	// A history already in file form rehomes to itself under the plan that converts it back.
	again, againItems, _, err := RehomeSnapshotHistory(history, items, back)
	if err != nil || !reflect.DeepEqual(again, history) || !reflect.DeepEqual(againItems, items) {
		t.Fatalf("rehoming a restored history changed it: %v", err)
	}
}

func TestRehomeSnapshotHistoryNeedsTheConvertedCopysManifest(t *testing.T) {
	l := buildRehomeLab(t, managedTestVM(), true, "snap-a")
	r := l.onVolumes(t)
	target := snapshotNVRAMVolume(lvmTestVG, l.vm.ID, "snap-a", "")
	delete(r.Manifests, target)
	_, _, _, err := RehomeSnapshotHistory(l.history, l.items, r)
	if err == nil {
		t.Fatal("the history was converted without the manifest of a converted copy")
	}
	for _, want := range []string{"snap-a", target, "manifest"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not name %q", err, want)
		}
	}
	// A check does not know the manifest yet: the copy moves and keeps the one it had.
	r.Check = true
	history, items, _, err := RehomeSnapshotHistory(l.history, l.items, r)
	if err != nil {
		t.Fatal(err)
	}
	journals, _ := stageReboundHistory(t, history, items)
	firmware := journals["snap-a"].Snapshot.Firmware
	if firmware[0].SnapshotPath != target || !snapshotManifestsEqual(firmware[0].SnapshotManifest, rehomeFileManifest("nvram")) ||
		!snapshotManifestsEqual(firmware[0].SourceManifest, rehomeFileManifest("nvram")) {
		t.Fatalf("checked NVRAM copy %+v", firmware[0])
	}
	if !snapshotManifestsEqual(firmware[1].SnapshotManifest, rehomeVolumeManifest("tpm")) {
		t.Fatalf("a copy with a known manifest was not rebound: %+v", firmware[1])
	}
}

func TestRehomeSnapshotHistoryRefusesACopyThatDiffersFromItsSource(t *testing.T) {
	l := buildRehomeLab(t, managedTestVM(), true, "snap-a")
	l.edit(t, "snap-a", func(j *managedJournal) { j.Snapshot.Firmware[0].SourceManifest = rehomeManifest("nvram.fd", 1) })
	for _, check := range []bool{false, true} {
		r := l.onVolumes(t)
		r.Check = check
		_, _, _, err := RehomeSnapshotHistory(l.history, l.items, r)
		if err == nil {
			t.Fatalf("converted a copy that differs from its source (check %v)", check)
		}
		for _, want := range []string{"snap-a", "UEFI", "differs from the state it was taken from", "file and volume"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error %q does not name %q", err, want)
			}
		}
	}
	// Only the conversion is refused: the same history moves to other file storage.
	l.move(t, map[string]string{"s": "s2"}, nil)
	if _, _, _, err := RehomeSnapshotHistory(l.history, l.items, l.rehome); err != nil {
		t.Fatal(err)
	}
}

func TestRehomeSnapshotHistoryRebindsRevertFirmwareBetweenFilesAndVolumes(t *testing.T) {
	m := newMovingSnapshotVM(t)
	vm := m.moved.ID
	live := "/var/lib/libvirt/qemu/nvram/" + vm + "_VARS.fd"
	copyPath := "/srv/nex/vms/" + vm + "/snapshots/snapshot-target-nvram.fd"
	original := managedSnapshotRevertFirmware{Kind: "nvram", SourcePath: live, TargetPath: copyPath, TemporaryPath: live + ".revert.tmp", PreviousPath: live + ".revert.previous",
		BeforeManifest: rehomeManifest("before.fd", 540672), TargetManifest: rehomeFileManifest("nvram")}
	l := rehomeLab{vm: m.moved, history: m.history, items: rebindBlobs(m.items)}
	l.edit(t, "snapshot-revert-op", func(j *managedJournal) { j.SnapshotRevert.Firmware = []managedSnapshotRevertFirmware{original} })

	r := l.onVolumes(t)
	target := snapshotNVRAMVolume(lvmTestVG, vm, "snapshot-target", "")
	r.Paths[copyPath], r.Manifests[target] = target, rehomeVolumeManifest("nvram")
	history, items, _, err := RehomeSnapshotHistory(l.history, l.items, r)
	if err != nil {
		t.Fatal(err)
	}
	journals, _ := stageReboundHistory(t, history, items)
	record := journals["snapshot-revert-op"].SnapshotRevert
	// The copy and the revert's stores follow Paths; the target's manifest follows the copy, and
	// the state the revert replaced stays as it was.
	want := managedSnapshotRevertFirmware{Kind: "nvram", SourcePath: lvmVolumePath(lvmTestVG, lvmNVRAMName(vm)), TargetPath: target,
		TemporaryPath: r.Paths[live+".revert.tmp"], PreviousPath: r.Paths[live+".revert.previous"],
		BeforeManifest: original.BeforeManifest, TargetManifest: rehomeVolumeManifest("nvram")}
	if len(record.Firmware) != 1 || !reflect.DeepEqual(record.Firmware[0], want) {
		t.Fatalf("revert firmware %+v, want %+v", record.Firmware, want)
	}
	for name, doc := range map[string][]byte{"before": record.BeforeDomain, "target": record.TargetDomain, "observed": record.ObservedDomain,
		"projection": journals["snapshot-revert-op"].CurrentProjection.Domain} {
		stores := rehomedStores(t, doc)
		if len(stores) == 0 || slices.ContainsFunc(stores, func(s string) bool { return !strings.HasPrefix(s, "block /dev/") }) {
			t.Fatalf("revert %s definition names %v", name, stores)
		}
	}
	again, againItems, _, err := RehomeSnapshotHistory(history, items, r)
	if err != nil || !reflect.DeepEqual(again, history) || !reflect.DeepEqual(againItems, items) {
		t.Fatalf("rehoming the converted revert history changed it: %v", err)
	}

	// And back onto files: the target is the file copy again with its first manifest.
	back, backItems, _, err := RehomeSnapshotHistory(history, items, r.undo(map[string]SnapshotFirmwareManifest{copyPath: original.TargetManifest}))
	if err != nil {
		t.Fatal(err)
	}
	journals, _ = stageReboundHistory(t, back, backItems)
	record = journals["snapshot-revert-op"].SnapshotRevert
	if len(record.Firmware) != 1 || !reflect.DeepEqual(record.Firmware[0], original) {
		t.Fatalf("restored revert firmware %+v, want %+v", record.Firmware, original)
	}
	for name, doc := range map[string][]byte{"before": record.BeforeDomain, "target": record.TargetDomain, "observed": record.ObservedDomain} {
		stores := rehomedStores(t, doc)
		if len(stores) == 0 || slices.ContainsFunc(stores, func(s string) bool { return !strings.HasPrefix(s, "file /srv/nex/vms/") }) {
			t.Fatalf("restored revert %s definition names %v", name, stores)
		}
	}
}

// A document changes the type of a disk, backing store or NVRAM store with its path, and keeps every
// other byte; a move that keeps the form changes the path only.
func TestSnapshotRehomerRetypesStoresInXML(t *testing.T) {
	vm := managedTestVM().ID
	lv := func(name string) string { return lvmVolumePath(lvmTestVG, lvmVolumeName(vm, name)) }
	moves := map[string]string{
		"/srv/a/d.qcow2": lv("disk0"), "/srv/a/base.qcow2": lv("base"), "/var/lib/libvirt/qemu/nvram/x_VARS.fd": lv("nvram"),
		lv("old"): lv("new"), "/srv/a/p.qcow2": "/mnt/b/p.qcow2",
	}
	for _, tc := range []struct {
		name  string
		moves map[string]string
		doc   string
		want  string
	}{
		{"file disk and backing store become volumes", moves,
			`<domain><devices><disk type='file' device='disk'><driver name='qemu' type='qcow2'/><source file='/srv/a/d.qcow2' index='2'/>` +
				`<backingStore type='file'><format type='qcow2'/><source file='/srv/a/base.qcow2'/><backingStore/></backingStore><target dev='vda' bus='virtio'/></disk></devices></domain>`,
			`<domain><devices><disk type='block' device='disk'><driver name='qemu' type='qcow2'/><source dev='` + lv("disk0") + `' index='2'/>` +
				`<backingStore type='block'><format type='qcow2'/><source dev='` + lv("base") + `'/><backingStore/></backingStore><target dev='vda' bus='virtio'/></disk></devices></domain>`},
		{"volume disk and backing store become files", invertMoves(moves),
			`<domain><devices><disk type="block" device="disk"><driver name="qemu" type="qcow2"></driver><source dev="` + lv("disk0") + `"></source>` +
				`<backingStore type="block"><format type="qcow2"></format><source dev="` + lv("base") + `"></source></backingStore></disk></devices></domain>`,
			`<domain><devices><disk type="file" device="disk"><driver name="qemu" type="qcow2"></driver><source file="/srv/a/d.qcow2"></source>` +
				`<backingStore type="file"><format type="qcow2"></format><source file="/srv/a/base.qcow2"></source></backingStore></disk></devices></domain>`},
		{"a saved volume loses discard when moved to a file", invertMoves(moves),
			`<disk type='block'><source dev='` + lv("disk0") + `'/><driver type='qcow2' discard='unmap' cache='none'/></disk>`,
			`<disk type='file'><source file='/srv/a/d.qcow2'/><driver type='qcow2' cache='none'/></disk>`},
		{"a file NVRAM store becomes a qcow2 volume and keeps its template", moves,
			`<os><nvram template='/usr/share/OVMF/VARS.fd' templateFormat='raw' format='raw'>/var/lib/libvirt/qemu/nvram/x_VARS.fd</nvram></os>`,
			`<os><nvram type='block' template='/usr/share/OVMF/VARS.fd' templateFormat='raw' format='qcow2'><source dev='` + lv("nvram") + `'/></nvram></os>`},
		{"a volume NVRAM store becomes a file and keeps its template", invertMoves(moves),
			"<os><nvram template='/usr/share/OVMF/VARS.fd' templateFormat='raw' type='block' format='qcow2'>\n      <source dev='" + lv("nvram") + "'/>\n    </nvram></os>",
			`<os><nvram template='/usr/share/OVMF/VARS.fd' templateFormat='raw'>/var/lib/libvirt/qemu/nvram/x_VARS.fd</nvram></os>`},
		{"a bare NVRAM element in a document with double quotes", moves,
			`<domain type="kvm"><os><nvram>/var/lib/libvirt/qemu/nvram/x_VARS.fd</nvram></os></domain>`,
			`<domain type="kvm"><os><nvram type="block" format="qcow2"><source dev="` + lv("nvram") + `"/></nvram></os></domain>`},
		{"a move that keeps the form changes only the path", moves,
			`<domain><disk type='block'><source dev='` + lv("old") + `'/></disk><nvram type='block' format='qcow2'><source dev='` + lv("old") + `'/></nvram>` +
				`<disk type='file'><source file='/srv/a/p.qcow2'/></disk></domain>`,
			`<domain><disk type='block'><source dev='` + lv("new") + `'/></disk><nvram type='block' format='qcow2'><source dev='` + lv("new") + `'/></nvram>` +
				`<disk type='file'><source file='/mnt/b/p.qcow2'/></disk></domain>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, err := newSnapshotRehomer(SnapshotRehome{Paths: tc.moves})
			if err != nil {
				t.Fatal(err)
			}
			got, err := h.xml([]byte(tc.doc))
			if err != nil || string(got) != tc.want {
				t.Fatalf("moved\n%s\nwant\n%s\nerr %v", got, tc.want, err)
			}
			if again, err := h.xml(got); err != nil || string(again) != tc.want {
				t.Fatalf("a rehomed document moved again: %s, err %v", again, err)
			}
		})
	}
}

func invertMoves(moves map[string]string) map[string]string {
	inverse := make(map[string]string, len(moves))
	for from, to := range moves {
		inverse[to] = from
	}
	return inverse
}

func TestSnapshotFirmwareTarget(t *testing.T) {
	vm := managedTestVM().ID
	nvram, tpm := SnapshotHistoryFile{Path: "/old/x", Kind: "nvram", Point: "snap-a"}, SnapshotHistoryFile{Path: "/old/y", Kind: "tpm", Tree: true, Point: "snap-a"}
	dir := "/mnt/new/nex/vms/" + vm
	for _, tc := range []struct {
		name string
		s    protocol.StorageRegistration
		file SnapshotHistoryFile
		dir  string
		want string
	}{
		{"an NVRAM volume on shared LVM", lvmTestStorage(), nvram, "", snapshotNVRAMVolume(lvmTestVG, vm, "snap-a", "")},
		{"a TPM container on shared LVM", lvmTestStorage(), tpm, dir, snapshotTPMVolume(lvmTestVG, vm, "snap-a", "")},
		{"an NVRAM file in a VM directory", rehomeStorage("s2"), nvram, dir, dir + "/snapshot-snap-a-nvram"},
		{"a TPM tree in a VM directory", protocol.StorageRegistration{ID: "n", Kind: protocol.StorageKindNFS}, tpm, dir, dir + "/snapshot-snap-a-swtpm"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := SnapshotFirmwareTarget(tc.s, vm, tc.file, tc.dir)
			if err != nil || got != tc.want {
				t.Fatalf("target %q, want %q (err %v)", got, tc.want, err)
			}
		})
	}
	for _, tc := range []struct {
		name string
		s    protocol.StorageRegistration
		vm   string
		file SnapshotHistoryFile
		dir  string
	}{
		{"an unknown kind", rehomeStorage("s2"), vm, SnapshotHistoryFile{Kind: "disk", Point: "snap-a"}, dir},
		{"no point", rehomeStorage("s2"), vm, SnapshotHistoryFile{Kind: "nvram"}, dir},
		{"a point that is not a name", rehomeStorage("s2"), vm, SnapshotHistoryFile{Kind: "nvram", Point: "a/b"}, dir},
		{"a relative VM directory", rehomeStorage("s2"), vm, nvram, "nex/vms/" + vm},
		{"a storage of neither kind", protocol.StorageRegistration{ID: "i", Kind: protocol.StorageKindISCSI}, vm, nvram, dir},
		{"a VM with no volume name", lvmTestStorage(), "not-a-vm", nvram, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := SnapshotFirmwareTarget(tc.s, tc.vm, tc.file, tc.dir); err == nil {
				t.Fatalf("target %q for %s", got, tc.name)
			}
		})
	}
}
