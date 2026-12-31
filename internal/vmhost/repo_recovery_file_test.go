// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const fileRecoveryTestRepo = "repo-nfs"

// fileRecoveryTestManifest is a record of one VM whose disk lies on an NFS repository, and where
// its data root is.
func fileRecoveryTestManifest(t *testing.T) (FileRecoveryLocation, SharedLVMManifest) {
	t.Helper()
	repo := SharedLVMManifestRepository{ID: fileRecoveryTestRepo, Name: "NAS", Generation: 2, Kind: protocol.StorageKindNFS,
		NFS: &protocol.NFSStorageSource{Server: "nas.example.test", Export: "/vms"}}
	return FileRecoveryLocation{Root: t.TempDir(), Kind: protocol.StorageKindNFS}, fileRecoveryTestRecord(repo)
}

// fileRecoveryTestRecord is repo's record of one VM whose disk and UEFI variables lie on it.
func fileRecoveryTestRecord(repo SharedLVMManifestRepository) SharedLVMManifest {
	vm := managedTestVM()
	vm.Disks[0].StorageID = repo.ID
	vm.Folder = protocol.StorageFolder(vm.Name, vm.ID)
	dir := repo.vmDirectory(vm)
	return SharedLVMManifest{Format: SharedLVMManifestFormatFiles, ClusterID: "cluster-1", WrittenAt: time.Date(2026, 10, 29, 8, 0, 0, 0, time.UTC), Repository: repo,
		Networks: []SharedLVMManifestNetwork{{ID: "net-1", Name: "LAN", Kind: "bridge", Source: "br0"}},
		VMs: []SharedLVMManifestVM{{Spec: vm, Layout: MigrationLayout{Spec: vm, Disks: []string{filepath.Join(dir, "disk-0.qcow2")}, NVRAM: filepath.Join(dir, "nvram.fd")},
			Repositories: []SharedLVMManifestRepository{repo}, LastHostHostname: "node1"}},
	}
}

const fileRecoveryTestUUID = "0b4e7c1a-5d2f-4c3e-9a8b-7f6e5d4c3b2a"

func fileRecoveryLocalRegistration(path string) protocol.StorageRegistration {
	return protocol.StorageRegistration{ID: "repo-local", Name: "Data disk", Kind: protocol.StorageKindLocal, Path: path,
		Identity: protocol.StorageIdentity{Local: &protocol.LocalStorageIdentity{FilesystemUUID: fileRecoveryTestUUID, FilesystemID: "1234", MountPoint: path, MountRoot: "/"}}}
}

func fileRecoveryZFSRegistration(path string) protocol.StorageRegistration {
	return protocol.StorageRegistration{ID: "repo-zfs", Name: "Tank", Kind: protocol.StorageKindZFS, Path: path,
		Identity: protocol.StorageIdentity{ZFS: &protocol.ZFSStorageIdentity{PoolGUID: "1111", DatasetGUID: "2222"}}}
}

// fileRecoveryRepository is the identity a record gives registration s.
func fileRecoveryRepository(s protocol.StorageRegistration) SharedLVMManifestRepository {
	r := SharedLVMManifestRepository{ID: s.ID, Name: s.Name, Generation: 1, Kind: s.StorageKind()}
	if s.Identity.Local != nil {
		r.FilesystemUUID = s.Identity.Local.FilesystemUUID
	}
	if s.Identity.ZFS != nil {
		r.PoolGUID, r.DatasetGUID = s.Identity.ZFS.PoolGUID, s.Identity.ZFS.DatasetGUID
	}
	return r
}

func fileRecoveryTestRead(t *testing.T, loc FileRecoveryLocation) *SharedLVMManifest {
	t.Helper()
	m, err := ReadFileRecovery(context.Background(), loc)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// writeFileRecoveryTestSlot plants a slot file as another Core, or a failing disk, could leave it.
func writeFileRecoveryTestSlot(t *testing.T, loc FileRecoveryLocation, slot int, sequence uint64, slotFormat uint32, raw []byte) {
	t.Helper()
	var payload bytes.Buffer
	z := gzip.NewWriter(&payload)
	if _, err := z.Write(raw); err != nil || z.Close() != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload.Bytes())
	header := make([]byte, fileRecoveryHeader)
	copy(header, fileRecoveryMagic)
	binary.BigEndian.PutUint32(header[8:], slotFormat)
	binary.BigEndian.PutUint64(header[12:], sequence)
	binary.BigEndian.PutUint64(header[20:], uint64(payload.Len()))
	copy(header[28:], sum[:])
	if err := os.WriteFile(fileRecoverySlotPath(loc.directory(), slot), append(header, payload.Bytes()...), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestFileRecoveryRoundTripsThroughAlternatingSlots(t *testing.T) {
	ctx := context.Background()
	loc, first := fileRecoveryTestManifest(t)
	if m := fileRecoveryTestRead(t, loc); m != nil {
		t.Fatalf("a share without a record = %v", m)
	}
	if err := WriteFileRecovery(ctx, loc, first); err != nil {
		t.Fatal(err)
	}
	marker, err := readFileRecoveryMarker(loc.directory())
	if err != nil || !fileMarkerID.MatchString(marker) {
		t.Fatalf("the NFS repository has no Core-owned marker: %q, %v", marker, err)
	}
	want := first
	want.Repository.MarkerID = marker
	sameManifest(t, fileRecoveryTestRead(t, loc), want)

	second := first
	second.WrittenAt = first.WrittenAt.Add(time.Hour)
	second.VMs = []SharedLVMManifestVM{}
	if err := WriteFileRecovery(ctx, loc, second); err != nil {
		t.Fatal(err)
	}
	second.Repository.MarkerID = marker
	sameManifest(t, fileRecoveryTestRead(t, loc), second)
	// The second copy went to the other slot, leaving the first intact until a third replaces it.
	for slot := range fileRecoverySlotCount {
		if s, err := readFileRecoverySlot(fileRecoverySlotPath(loc.directory(), slot)); err != nil || !s.valid() || s.sequence != uint64(slot+1) {
			t.Fatalf("slot %d = %+v, %v; want sequence %d", slot, s, err, slot+1)
		}
	}
	// The marker is created once and kept.
	if err := WriteFileRecovery(ctx, loc, first); err != nil {
		t.Fatal(err)
	}
	if again, _ := readFileRecoveryMarker(loc.directory()); again != marker {
		t.Fatalf("marker changed from %s to %s", marker, again)
	}
	for _, name := range []string{fileRecoveryMarkerName + ".tmp", fileRecoverySlotName(0) + ".tmp", fileRecoverySlotName(1) + ".tmp"} {
		if _, err := os.Lstat(filepath.Join(loc.directory(), name)); err == nil {
			t.Fatalf("%s was left behind", name)
		}
	}
}

func TestFileRecoverySMBRecordUsesTheShareMarker(t *testing.T) {
	ctx := context.Background()
	loc, m := fileRecoveryTestManifest(t)
	const marker = "0123456789abcdef0123456789abcdef"
	loc.Kind, loc.Directory, loc.MarkerID = protocol.StorageKindSMB, "vms", marker
	m.Repository.Kind, m.Repository.NFS = protocol.StorageKindSMB, nil
	m.Repository.SMB = &protocol.SMBStorageSource{Server: "files.example.test", Share: "nex", Directory: "vms"}
	vm := m.VMs[0]
	dir := m.Repository.vmDirectory(vm.Spec)
	vm.Layout.Disks, vm.Layout.NVRAM, vm.Repositories = []string{filepath.Join(dir, "disk-0.qcow2")}, "", []SharedLVMManifestRepository{m.Repository}
	m.VMs = []SharedLVMManifestVM{vm}
	if err := WriteFileRecovery(ctx, loc, m); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(loc.directory(), fileRecoveryMarkerName)); err == nil {
		t.Fatal("an SMB repository keeps the share's own marker, not a second one")
	}
	if got := fileRecoveryTestRead(t, loc); got == nil || got.Repository.MarkerID != marker || got.Repository.SMB.Directory != "vms" {
		t.Fatalf("read = %+v", got)
	}
	// The same record under another share's marker belongs to another repository.
	loc.MarkerID = "fedcba9876543210fedcba9876543210"
	if _, err := ReadFileRecovery(ctx, loc); !errors.Is(err, ErrFileRecoveryInvalid) {
		t.Fatalf("a record under another share marker = %v", err)
	}
}

func TestFileRecoveryTornWriteKeepsThePreviousCopy(t *testing.T) {
	ctx := context.Background()
	loc, first := fileRecoveryTestManifest(t)
	if err := WriteFileRecovery(ctx, loc, first); err != nil {
		t.Fatal(err)
	}
	second := first
	second.WrittenAt = first.WrittenAt.Add(time.Hour)
	second.VMs = []SharedLVMManifestVM{}
	if err := WriteFileRecovery(ctx, loc, second); err != nil {
		t.Fatal(err)
	}
	marker, _ := readFileRecoveryMarker(loc.directory())
	first.Repository.MarkerID = marker
	newest := fileRecoverySlotPath(loc.directory(), 1)
	raw, err := os.ReadFile(newest)
	if err != nil {
		t.Fatal(err)
	}
	for name, damaged := range map[string][]byte{
		"cut short":     raw[:len(raw)/2],
		"header only":   raw[:fileRecoveryHeader],
		"bit flipped":   append(slices.Clone(raw[:len(raw)-1]), raw[len(raw)-1]^0xff),
		"empty":         {},
		"trailing data": append(slices.Clone(raw), 0),
	} {
		if err := os.WriteFile(newest, damaged, 0600); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		sameManifest(t, fileRecoveryTestRead(t, loc), first)
	}
	// The next write replaces the damaged slot and becomes the newest.
	third := first
	third.WrittenAt = first.WrittenAt.Add(2 * time.Hour)
	if err := WriteFileRecovery(ctx, loc, third); err != nil {
		t.Fatal(err)
	}
	third.Repository.MarkerID = marker
	sameManifest(t, fileRecoveryTestRead(t, loc), third)
}

func TestFileRecoveryRefusesUnusableRecords(t *testing.T) {
	ctx := context.Background()
	loc, m := fileRecoveryTestManifest(t)
	if err := WriteFileRecovery(ctx, loc, m); err != nil {
		t.Fatal(err)
	}
	marker, _ := readFileRecoveryMarker(loc.directory())
	m.Repository.MarkerID = marker
	encode := func(change func(map[string]any)) []byte {
		raw, _ := json.Marshal(m)
		var fields map[string]any
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		change(fields)
		raw, _ = json.Marshal(fields)
		return raw
	}
	for _, test := range []struct {
		name string
		slot uint32
		raw  []byte
		want error
	}{
		{name: "not JSON", slot: fileRecoverySlotFormat, raw: []byte("not json"), want: ErrFileRecoveryInvalid},
		{name: "unknown field", slot: fileRecoverySlotFormat, raw: encode(func(f map[string]any) { f["extra"] = 1 }), want: ErrFileRecoveryIncompatible},
		{name: "absolute-path format 3", slot: fileRecoverySlotFormat, raw: encode(func(f map[string]any) { f["format"] = 3 }), want: ErrFileRecoveryInvalid},
		{name: "newer format", slot: fileRecoverySlotFormat, raw: encode(func(f map[string]any) { f["format"] = SharedLVMManifestFormatFiles + 1; f["extra"] = 1 }), want: ErrFileRecoveryIncompatible},
		{name: "newer slot framing", slot: fileRecoverySlotFormat + 1, raw: encode(func(map[string]any) {}), want: ErrFileRecoveryIncompatible},
		{name: "foreign marker", slot: fileRecoverySlotFormat, raw: encode(func(f map[string]any) {
			f["repository"].(map[string]any)["marker_id"] = "fedcba9876543210fedcba9876543210"
		}), want: ErrFileRecoveryForeign},
		{name: "no marker", slot: fileRecoverySlotFormat, raw: encode(func(f map[string]any) { delete(f["repository"].(map[string]any), "marker_id") }), want: ErrFileRecoveryForeign},
		{name: "another directory", slot: fileRecoverySlotFormat, raw: encode(func(f map[string]any) {
			f["repository"].(map[string]any)["nfs"].(map[string]any)["directory"] = "elsewhere"
		}), want: ErrFileRecoveryForeign},
		{name: "another kind", slot: fileRecoverySlotFormat, raw: encode(func(f map[string]any) {
			f["repository"] = map[string]any{"id": fileRecoveryTestRepo, "name": "NAS", "generation": 2, "kind": "smb", "smb": map[string]any{"server": "nas.example.test", "share": "vms"}, "marker_id": marker}
		}), want: ErrFileRecoveryForeign},
	} {
		t.Run(test.name, func(t *testing.T) {
			for slot := range fileRecoverySlotCount {
				writeFileRecoveryTestSlot(t, loc, slot, uint64(10+slot), test.slot, test.raw)
			}
			got, err := ReadFileRecovery(ctx, loc)
			if !errors.Is(err, test.want) || got != nil {
				t.Fatalf("read = %v, %v; want %v", got, err, test.want)
			}
		})
	}
	t.Run("no valid copy", func(t *testing.T) {
		for slot := range fileRecoverySlotCount {
			if err := os.WriteFile(fileRecoverySlotPath(loc.directory(), slot), []byte("garbage"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if got, err := ReadFileRecovery(ctx, loc); !errors.Is(err, ErrFileRecoveryInvalid) || got != nil {
			t.Fatalf("read = %v, %v", got, err)
		}
	})
	t.Run("marker replaced", func(t *testing.T) {
		writeFileRecoveryTestSlot(t, loc, 0, 20, fileRecoverySlotFormat, encode(func(map[string]any) {}))
		if got := fileRecoveryTestRead(t, loc); got == nil {
			t.Fatal("the unmodified record is unusable")
		}
		if err := os.WriteFile(filepath.Join(loc.directory(), fileRecoveryMarkerName), []byte("fedcba9876543210fedcba9876543210"), 0600); err != nil {
			t.Fatal(err)
		}
		if got, err := ReadFileRecovery(ctx, loc); !errors.Is(err, ErrFileRecoveryInvalid) || got != nil {
			t.Fatalf("a record under another marker = %v, %v", got, err)
		}
	})
}

// Core's own record, damaged or in a format it no longer reads, is replaced by the next write, which
// keeps its files. One of another repository or a newer Core, or that nothing proves to be Core's own,
// is left byte for byte.
func TestFileRecoveryWriteReplacesOnlyItsOwnUnusableRecord(t *testing.T) {
	const other = "fedcba9876543210fedcba9876543210"
	repository := func(f map[string]any) map[string]any { return f["repository"].(map[string]any) }
	for _, test := range []struct {
		name   string
		edit   func(map[string]any)
		damage bool
		stored bool
		marker string
		keep   error
	}{
		{name: "older format", edit: func(f map[string]any) { f["format"] = 3 }},
		{name: "older format without an ID", edit: func(f map[string]any) { f["format"] = 3; delete(repository(f), "id") }, keep: ErrFileRecoveryUnproven},
		{name: "another type", stored: true, edit: func(f map[string]any) { f["vms"] = "none" }, keep: ErrFileRecoveryIncompatible},
		{name: "refused value", stored: true, edit: func(f map[string]any) { f["cluster_id"] = "" }, keep: ErrFileRecoveryIncompatible},
		{name: "a newer Core's field and a refused value", stored: true, edit: func(f map[string]any) { f["extra"] = 1; f["cluster_id"] = "" }, keep: ErrFileRecoveryIncompatible},
		{name: "damaged copies under the stored marker", damage: true, stored: true},
		{name: "damaged copies without a stored marker", damage: true, keep: ErrFileRecoveryUnproven},
		{name: "damaged copies under another marker", damage: true, stored: true, marker: other, keep: ErrFileRecoveryUnproven},
		{name: "damaged copies without a marker", damage: true, stored: true, marker: "none", keep: ErrFileRecoveryUnproven},
		{name: "older format of another repository", edit: func(f map[string]any) { f["format"] = 3; repository(f)["id"] = "repo-other" }, keep: ErrFileRecoveryForeign},
		{name: "readable record of another repository", edit: func(f map[string]any) { repository(f)["id"] = "repo-other" }, keep: ErrFileRecoveryForeign},
		{name: "another marker", marker: other, keep: ErrFileRecoveryForeign},
		{name: "older format under another marker", edit: func(f map[string]any) { f["format"] = 3; repository(f)["marker_id"] = other }, keep: ErrFileRecoveryForeign},
		{name: "newer format", edit: func(f map[string]any) { f["format"] = SharedLVMManifestFormatFiles + 1 }, keep: ErrFileRecoveryIncompatible},
		{name: "a newer Core's field", edit: func(f map[string]any) { f["extra"] = 1 }, keep: ErrFileRecoveryIncompatible},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			loc, m := fileRecoveryTestManifest(t)
			loc.ID = m.Repository.ID
			if test.stored {
				loc.MarkerStore = filepath.Join(t.TempDir(), "markers", loc.ID)
			}
			if err := WriteFileRecovery(ctx, loc, m); err != nil {
				t.Fatal(err)
			}
			held := fileRecoveryTestRead(t, loc)
			raw, _ := json.Marshal(held)
			var fields map[string]any
			if err := json.Unmarshal(raw, &fields); err != nil {
				t.Fatal(err)
			}
			if test.edit != nil {
				test.edit(fields)
			}
			raw, _ = json.Marshal(fields)
			for slot := range fileRecoverySlotCount {
				writeFileRecoveryTestSlot(t, loc, slot, uint64(10+slot), fileRecoverySlotFormat, raw)
				if test.damage {
					if err := os.WriteFile(fileRecoverySlotPath(loc.directory(), slot), []byte("damaged"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			marker := filepath.Join(loc.directory(), fileRecoveryMarkerName)
			switch test.marker {
			case "":
			case "none":
				if err := os.Remove(marker); err != nil {
					t.Fatal(err)
				}
			default:
				if err := os.WriteFile(marker, []byte(test.marker), 0600); err != nil {
					t.Fatal(err)
				}
			}
			files := func(prefix string) (all []byte) {
				for slot := range fileRecoverySlotCount {
					b, err := os.ReadFile(filepath.Join(loc.directory(), prefix+fileRecoverySlotName(slot)))
					if err != nil {
						t.Fatal(err)
					}
					all = append(all, b...)
				}
				return all
			}
			before := files("")
			err := WriteFileRecovery(ctx, loc, m)
			if test.keep != nil {
				if !errors.Is(err, test.keep) || !bytes.Equal(files(""), before) {
					t.Fatalf("write = %v; want %v and the record untouched", err, test.keep)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			sameManifest(t, fileRecoveryTestRead(t, loc), *held)
			if !bytes.Equal(files(fileRecoveryKeptPrefix), before) {
				t.Fatal("the replaced files were not kept")
			}
		})
	}
}

// The newest copy cannot be used, the one before it can: the read returns that one, and the write
// lands on the other slot, so no moment leaves the storage without it.
func TestFileRecoveryNeverWritesOverItsOnlyReadableCopy(t *testing.T) {
	ctx := context.Background()
	for _, test := range []struct {
		name string
		edit func(map[string]any)
		want error
	}{
		{name: "older format", edit: func(f map[string]any) { f["format"] = 3 }},
		{name: "refused value", edit: func(f map[string]any) { f["cluster_id"] = "" }, want: ErrFileRecoveryIncompatible},
	} {
		t.Run(test.name, func(t *testing.T) {
			loc, m := fileRecoveryTestManifest(t)
			loc.ID = m.Repository.ID
			if err := WriteFileRecovery(ctx, loc, m); err != nil {
				t.Fatal(err)
			}
			held := fileRecoveryTestRead(t, loc)
			readable, err := os.ReadFile(fileRecoverySlotPath(loc.directory(), 0))
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(held)
			var fields map[string]any
			if err := json.Unmarshal(raw, &fields); err != nil {
				t.Fatal(err)
			}
			test.edit(fields)
			raw, _ = json.Marshal(fields)
			writeFileRecoveryTestSlot(t, loc, 1, 9, fileRecoverySlotFormat, raw)
			got, err := ReadFileRecovery(ctx, loc)
			if !errors.Is(err, test.want) || err == nil && !reflect.DeepEqual(got, held) {
				t.Fatalf("read = %v, %v; want %v", got, err, test.want)
			}
			if err := WriteFileRecovery(ctx, loc, m); !errors.Is(err, test.want) {
				t.Fatalf("write = %v; want %v", err, test.want)
			}
			if now, err := os.ReadFile(fileRecoverySlotPath(loc.directory(), 0)); err != nil || !bytes.Equal(now, readable) {
				t.Fatalf("the readable copy was written over: %v", err)
			}
		})
	}
}

// Two clusters share an export. One finding the other's damaged record has no proof it is its own.
func TestFileRecoveryLeavesTheDamagedRecordOfAnotherCluster(t *testing.T) {
	ctx := context.Background()
	loc, m := fileRecoveryTestManifest(t)
	loc.ID, loc.MarkerStore = m.Repository.ID, filepath.Join(t.TempDir(), "marker")
	if err := WriteFileRecovery(ctx, loc, m); err != nil {
		t.Fatal(err)
	}
	slot := fileRecoverySlotPath(loc.directory(), 0)
	raw, err := os.ReadFile(slot)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0xff
	if err := os.WriteFile(slot, raw, 0600); err != nil {
		t.Fatal(err)
	}
	second := m
	second.ClusterID, second.Repository.ID, second.VMs = "cluster-2", "repo-second", nil
	secondLoc := loc
	secondLoc.ID, secondLoc.MarkerStore = second.Repository.ID, filepath.Join(t.TempDir(), "marker")
	if err := WriteFileRecovery(ctx, secondLoc, second); !errors.Is(err, ErrFileRecoveryUnproven) {
		t.Fatalf("the other cluster's write = %v", err)
	}
	if now, err := os.ReadFile(slot); err != nil || !bytes.Equal(now, raw) {
		t.Fatalf("the damaged record changed: %v", err)
	}
	if err := WriteFileRecovery(ctx, loc, m); err != nil {
		t.Fatalf("its own cluster's write = %v", err)
	}
}

// Reading a record of the repository's own is enough to know a later damaged one.
func TestFileRecoveryKeepsTheMarkerOfARecordItRead(t *testing.T) {
	ctx := context.Background()
	loc, m := fileRecoveryTestManifest(t)
	loc.ID = m.Repository.ID
	if err := WriteFileRecovery(ctx, loc, m); err != nil {
		t.Fatal(err)
	}
	other := loc
	other.ID, other.MarkerStore = "repo-other", filepath.Join(t.TempDir(), "marker")
	fileRecoveryTestRead(t, other)
	if keptFileRecoveryMarker(other) != "" {
		t.Fatal("another repository's marker was kept as this one's")
	}
	loc.MarkerStore = filepath.Join(t.TempDir(), "marker")
	fileRecoveryTestRead(t, loc)
	if marker, err := readFileRecoveryMarker(loc.directory()); err != nil || keptFileRecoveryMarker(loc) != marker {
		t.Fatalf("kept marker = %q, want %q, %v", keptFileRecoveryMarker(loc), marker, err)
	}
}

// A write built while the record could not be read lists none of its waiting VMs.
func TestFileRecoveryFreshWriteRefusesAReadableRecord(t *testing.T) {
	loc, m := fileRecoveryTestManifest(t)
	loc.ID, loc.Fresh = m.Repository.ID, true
	if err := WriteFileRecovery(context.Background(), loc, m); err != nil {
		t.Fatal(err)
	}
	held := fileRecoveryTestRead(t, loc)
	m.VMs = nil
	if err := WriteFileRecovery(context.Background(), loc, m); !errors.Is(err, ErrFileRecoveryChanged) {
		t.Fatalf("write = %v", err)
	}
	sameManifest(t, fileRecoveryTestRead(t, loc), *held)
}

// A slot a newer Core framed is never written over, even beside an older copy this Core can read.
func TestFileRecoveryKeepsANewerSlotBesideAReadableCopy(t *testing.T) {
	loc, m := fileRecoveryTestManifest(t)
	if err := WriteFileRecovery(context.Background(), loc, m); err != nil {
		t.Fatal(err)
	}
	writeFileRecoveryTestSlot(t, loc, 1, 2, fileRecoverySlotFormat+1, []byte("{}"))
	if _, err := ReadFileRecovery(context.Background(), loc); !errors.Is(err, ErrFileRecoveryIncompatible) {
		t.Fatalf("read = %v", err)
	}
	if err := WriteFileRecovery(context.Background(), loc, m); !errors.Is(err, ErrFileRecoveryIncompatible) {
		t.Fatalf("write = %v", err)
	}
}

func TestFileRecoveryConfinesEveryPathToTheVMDirectory(t *testing.T) {
	_, m := fileRecoveryTestManifest(t)
	vm := m.VMs[0]
	dir := m.Repository.vmDirectory(vm.Spec)
	otherVM := protocol.VMCreateSpec{ID: "00000000-0000-4000-8000-000000000000", Folder: "guest-00000000-0000-4000-8000-000000000000"}
	if err := m.Valid(); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"another VM":              filepath.Join(m.Repository.vmDirectory(otherVM), "disk-0.qcow2"),
		"another repository":      filepath.Join("repo-other", "nex/vms", vm.Spec.Folder, "disk-0.qcow2"),
		"an absolute path":        filepath.Join("/var/lib/nex/storage", dir, "disk-0.qcow2"),
		"outside the data root":   "/etc/passwd",
		"traversal":               dir + "/../../../etc/passwd",
		"a leading traversal":     "../" + dir + "/disk-0.qcow2",
		"the directory itself":    dir,
		"a bare file name":        "disk-0.qcow2",
		"a sibling by prefix":     dir + "-copy/disk-0.qcow2",
		"a logical volume":        lvmVolumePath(lvmTestVG, lvmDiskName(vm.Spec.ID, 0)),
		"another directory level": filepath.Join(fileRecoveryTestRepo, "other", "nex/vms", vm.Spec.Folder, "disk-0.qcow2"),
		"a folder by ID":          filepath.Join(fileRecoveryTestRepo, "nex/vms", vm.Spec.ID, "disk-0.qcow2"),
	} {
		for field, set := range map[string]func(*SharedLVMManifestVM){
			"disk":       func(v *SharedLVMManifestVM) { v.Layout.Disks = []string{path} },
			"chain":      func(v *SharedLVMManifestVM) { v.Layout.DiskChains = [][]string{{path}} },
			"NVRAM":      func(v *SharedLVMManifestVM) { v.Layout.NVRAM = path },
			"TPM":        func(v *SharedLVMManifestVM) { v.Layout.TPM = path },
			"unrecorded": func(v *SharedLVMManifestVM) { v.UnrecordedVolumes = []string{path} },
		} {
			bad := m
			bad.VMs = slices.Clone(m.VMs)
			set(&bad.VMs[0])
			if err := bad.Valid(); err == nil {
				t.Errorf("a record naming %s as a %s was accepted: %q", name, field, path)
			}
		}
	}
	// The VM's recorded folder is untrusted too: one that escapes or names another VM confines nothing.
	id := m.VMs[0].Spec.ID
	for _, folder := range []string{"", "../guest-" + id, "guest/x-" + id, "guest", "guest-12345678", "guest-12345678-1234-4234-8234-123456789013"} {
		bad := m
		bad.VMs = slices.Clone(m.VMs)
		bad.VMs[0].Spec.Folder, bad.VMs[0].Layout.Spec.Folder = folder, folder
		bad.VMs[0].Layout.Disks = []string{filepath.Join(fileRecoveryTestRepo, "nex/vms", folder, "disk-0.qcow2")}
		bad.VMs[0].Layout.NVRAM = ""
		if err := bad.Valid(); err == nil {
			t.Errorf("a record with folder %q was accepted", folder)
		}
	}
	// The path is relative to the data root, so the share's directory is not part of it.
	m.Repository.NFS.Directory = "nex"
	m.VMs[0].Repositories = []SharedLVMManifestRepository{m.Repository}
	if err := m.Valid(); err != nil {
		t.Errorf("paths relative to the repository's data root were refused: %v", err)
	}
}

func TestSharedManifestFormatFollowsTheRepositoryHoldingIt(t *testing.T) {
	_, file := fileRecoveryTestManifest(t)
	file.Format = SharedLVMManifestFormatCompact
	if err := file.Valid(); err == nil {
		t.Error("a file repository's record in the shared LVM format was accepted")
	}
	lvm := manifestTestManifest(time.Date(2026, 10, 29, 8, 0, 0, 0, time.UTC))
	lvm.Format = SharedLVMManifestFormatFiles
	if err := lvm.Valid(); err == nil {
		t.Error("a shared LVM manifest was accepted in the file repository format")
	}
	if lvm.RequiredFormat() != SharedLVMManifestFormatCompact || file.RequiredFormat() != SharedLVMManifestFormatFiles {
		t.Errorf("required formats = %d, %d", lvm.RequiredFormat(), file.RequiredFormat())
	}
	// A VM on shared LVM and NFS is recorded in the volume group's manifest too, in its format.
	nfs := file.Repository
	vm := lvm.VMs[0]
	vm.Spec.Folder = protocol.StorageFolder(vm.Spec.Name, vm.Spec.ID)
	vm.Spec.Disks = append(vm.Spec.Disks, protocol.VMDisk{StorageID: nfs.ID, Name: "data", SizeGiB: 10, Bus: "virtio"})
	vm.Layout.Spec = vm.Spec
	vm.Layout.Disks = append(vm.Layout.Disks, filepath.Join(nfs.vmDirectory(vm.Spec), "disk-1.qcow2"))
	vm.Repositories = append(vm.Repositories, nfs)
	lvm.VMs = []SharedLVMManifestVM{vm}
	lvm.Format = SharedLVMManifestFormatCompact
	if err := lvm.Valid(); err != nil {
		t.Fatal(err)
	}
	// The file path is still confined.
	lvm.VMs[0].Layout.Disks[1] = "/etc/passwd"
	if err := lvm.Valid(); err == nil {
		t.Error("a mixed VM's file path outside its VM directory was accepted")
	}
}

func TestFileRecoveryLocationNamesTheRepositoryIdentity(t *testing.T) {
	setForTest(t, &fileRecoverySystemVolume, func(string) (bool, error) { return false, nil })
	nfs := protocol.StorageRegistration{ID: "repo-nfs", Kind: protocol.StorageKindNFS, Path: "/srv/shares/repo-nfs",
		Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nas.example.test", Export: "/exports", Directory: "vms"}}}
	loc, err := FileRecoveryLocationOf(nfs)
	if err != nil || loc.Root != nfs.Path || loc.Directory != "vms" || loc.MarkerID != "" || loc.Kind != protocol.StorageKindNFS {
		t.Fatalf("NFS location = %+v, %v", loc, err)
	}
	smb := protocol.StorageRegistration{ID: "repo-smb", Kind: protocol.StorageKindSMB, Path: "/var/lib/nex/storage/repo-smb",
		Source:   protocol.StorageSource{SMB: &protocol.SMBStorageSource{Server: "files.example.test", Share: "nex"}},
		Identity: protocol.StorageIdentity{SMB: &protocol.SMBStorageIdentity{Server: "files.example.test", Share: "nex", MarkerID: "0123456789abcdef0123456789abcdef"}}}
	if loc, err = FileRecoveryLocationOf(smb); err != nil || loc.MarkerID != smb.Identity.SMB.MarkerID {
		t.Fatalf("SMB location = %+v, %v", loc, err)
	}
	smb.Identity.SMB.MarkerID = ""
	if _, err = FileRecoveryLocationOf(smb); err == nil {
		t.Error("an SMB repository without a recorded marker has a record location")
	}
	local, zfs := fileRecoveryLocalRegistration("/srv/data"), fileRecoveryZFSRegistration("/tank/nex")
	if loc, err = FileRecoveryLocationOf(local); err != nil || loc.Root != "/srv/data" || loc.FilesystemUUID != fileRecoveryTestUUID || loc.MarkerID != "" {
		t.Fatalf("local location = %+v, %v", loc, err)
	}
	if loc, err = FileRecoveryLocationOf(zfs); err != nil || loc.PoolGUID != "1111" || loc.DatasetGUID != "2222" || loc.MarkerID != "" {
		t.Fatalf("ZFS location = %+v, %v", loc, err)
	}
	noUUID, noDataset := local, zfs
	noUUID.Identity.Local = &protocol.LocalStorageIdentity{FilesystemID: "1234", MountPoint: "/srv/data", MountRoot: "/"}
	noDataset.Identity.ZFS = &protocol.ZFSStorageIdentity{PoolGUID: "1111"}
	for name, registration := range map[string]protocol.StorageRegistration{
		"unmounted":                  {ID: "x", Kind: protocol.StorageKindNFS, Source: nfs.Source},
		"relative":                   {ID: "z", Kind: protocol.StorageKindNFS, Path: "vms", Source: nfs.Source},
		"local without a UUID":       noUUID,
		"ZFS without a dataset GUID": noDataset,
		"iSCSI":                      {ID: "i", Kind: protocol.StorageKindISCSI, Path: "/srv/lun"},
	} {
		if _, err := FileRecoveryLocationOf(registration); err == nil {
			t.Errorf("%s repository has a record location", name)
		}
	}
}

func TestFileRecoveryAccessIsBoundedWhenTheShareStalls(t *testing.T) {
	setForTest(t, &fileRecoveryTimeout, 50*time.Millisecond)
	root := t.TempDir()
	started, release := make(chan struct{}), make(chan struct{})
	begin := time.Now()
	_, err := fileRecoveryIO(context.Background(), root, func(context.Context) (int, error) {
		close(started)
		<-release
		return 1, nil
	})
	if !errors.Is(err, ErrFileRecoveryStalled) || time.Since(begin) > 5*time.Second {
		t.Fatalf("a stalled access = %v after %v", err, time.Since(begin))
	}
	<-started
	// Later accesses of the same share fail within the bound instead of queuing behind the stall.
	begin = time.Now()
	if _, err := ReadFileRecovery(context.Background(), FileRecoveryLocation{Root: root}); !errors.Is(err, ErrFileRecoveryStalled) || time.Since(begin) > 5*time.Second {
		t.Fatalf("an access behind the stall = %v after %v", err, time.Since(begin))
	}
	// So does a caller whose own context has ended.
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ReadFileRecovery(ended, FileRecoveryLocation{Root: root}); !errors.Is(err, ErrFileRecoveryStalled) {
		t.Fatalf("an access of a cancelled caller = %v", err)
	}
	// Another share is not held up by it.
	if _, err := ReadFileRecovery(context.Background(), FileRecoveryLocation{Root: t.TempDir()}); err != nil {
		t.Fatalf("another share = %v", err)
	}
	close(release)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if _, err := ReadFileRecovery(context.Background(), FileRecoveryLocation{Root: root}); err == nil {
			break
		} else if time.Now().After(deadline) || !strings.Contains(err.Error(), ErrFileRecoveryStalled.Error()) {
			t.Fatalf("the share did not recover after its access finished: %v", err)
		}
	}
}

// A VM on NFS storage whose leases are prepared saves Core's storage lease in its definitions. Its
// record names the lease root-relative, like every path: it accepts exactly the lease Core
// derives, as Core writes it and as libvirt reports it once made relative, and nothing like it.
func TestFileRecoveryAcceptsOnlyTheNFSStorageLeaseCoreDerives(t *testing.T) {
	_, m := fileRecoveryTestManifest(t)
	vm := m.VMs[0]
	const root = "/var/lib/nex/storage/repo-nfs"
	derive := func(vmID string) managedLease {
		built, err := BuildSanlockVMLeases(vmID, []SanlockVMRepository{{RepositoryID: m.Repository.ID, Lockspace: protocol.ClusterStorageLeaseLockspaceName(m.ClusterID, m.Repository.ID), Path: root}})
		if err != nil || len(built) != 1 {
			t.Fatal(err)
		}
		return managedLease{Lockspace: built[0].Lockspace, Key: built[0].Key, Target: sanlockLeaseTarget{Path: built[0].Path, Offset: built[0].Offset}}
	}
	core, other := derive(vm.Spec.ID), derive("00000000-0000-4000-8000-000000000000")
	named, err := recordLeasePath(m.Repository.ID, vm.Spec.ID)
	if err != nil || filepath.Join(root, strings.TrimPrefix(named, m.Repository.ID)) != core.Target.Path {
		t.Fatalf("recorded lease %q, %v; Core's %q", named, err, core.Target.Path)
	}
	plain := vm.Spec
	plain.NICs, plain.MediaID = nil, ""
	domain, err := managedDomainXML(plain, nil, vm.Layout.Disks, []string{"vda"}, "sda", "", "sdb", "", vm.Layout.NVRAM, []managedLease{core})
	if err != nil {
		t.Fatal(err)
	}
	coreLease := regexp.MustCompile(`(?s)<lease>.*</lease>`).Find(domain)
	if coreLease == nil {
		t.Fatalf("Core wrote no lease: %s", domain)
	}
	entry := func(lease string) SharedLVMManifestVM {
		saved := strings.Replace(string(domain), string(coreLease), lease, 1)
		journal, err := json.Marshal(managedJournal{Command: protocol.Command{OperationID: "point-1", Kind: "snapshot-create", VM: &vm.Spec}, Disks: vm.Layout.Disks, Domain: []byte(saved)})
		if err != nil {
			t.Fatal(err)
		}
		point := []byte(`<domainsnapshot><name>point-1</name><disks><disk name="vda"><source file="` + vm.Layout.Disks[0] + `"/></disk></disks>` + saved + `</domainsnapshot>`)
		history := &protocol.ClusterVMSnapshotHistory{VMID: vm.Spec.ID, Current: "point-1",
			Points:   []protocol.ClusterVMSnapshotHistoryItem{{ID: "point-1", SHA256: sha256Hex(point)}},
			Journals: []protocol.ClusterVMSnapshotHistoryItem{{ID: "point-1", SHA256: sha256Hex(journal)}}}
		history.NativeSHA256 = protocol.ClusterVMSnapshotHistoryNativeSHA256(history.Current, history.Points)
		out := vm
		out.SnapshotHistory = history
		out.SnapshotHistoryItems = []protocol.ClusterVMSnapshotHistoryBlob{{SHA256: sha256Hex(point), Data: point}, {SHA256: sha256Hex(journal), Data: journal}}
		return out
	}
	lease := func(lockspace, key, target string) string {
		return "<lease>\n  <lockspace>" + lockspace + "</lockspace>\n  <key>" + key + "</key>\n  <target " + target + "/>\n</lease>"
	}
	roots := map[string]string{m.Repository.ID: root}
	for name, saved := range map[string]string{
		"as Core writes it":     string(coreLease),
		"as libvirt reports it": lease(core.Lockspace, core.Key, `path='`+core.Target.Path+`'`),
		"from another cluster":  lease(protocol.ClusterStorageLeaseLockspaceName("cluster-2", m.Repository.ID), core.Key, `path='`+core.Target.Path+`'`),
	} {
		relative, err := RelativeRecoveryVM(entry(saved), roots)
		if err != nil {
			t.Errorf("the storage lease %s was refused: %v", name, err)
			continue
		}
		var point []byte
		for _, item := range relative.SnapshotHistoryItems {
			if bytes.HasPrefix(item.Data, []byte("<domainsnapshot>")) {
				point = item.Data
			}
		}
		record := m
		record.VMs = []SharedLVMManifestVM{relative}
		if err := record.Valid(); err != nil || !bytes.Contains(point, []byte(named)) || bytes.Contains(point, []byte(root)) {
			t.Errorf("the storage lease %s is not recorded root-relative: %v", name, err)
		}
	}
	for name, saved := range map[string]string{
		"Core's absolute file":    lease(core.Lockspace, core.Key, `path='`+core.Target.Path+`'`),
		"another VM's key":        lease(core.Lockspace, other.Key, `path='`+named+`'`),
		"another VM's file":       lease(core.Lockspace, core.Key, `path='`+strings.TrimPrefix(other.Target.Path, root+"/")+`'`),
		"another repository":      lease(core.Lockspace, core.Key, `path='`+strings.Replace(named, m.Repository.ID, "repo-other", 1)+`'`),
		"a host file":             lease(core.Lockspace, core.Key, `path='/etc/shadow'`),
		"an invalid lockspace":    lease("host/lockspace", core.Key, `path='`+named+`'`),
		"another offset":          lease(core.Lockspace, core.Key, `path='`+named+`' offset='1048576'`),
		"an unknown lease detail": strings.Replace(lease(core.Lockspace, core.Key, `path='`+named+`'`), "</lease>", "<path>/etc/shadow</path></lease>", 1),
	} {
		record := m
		record.VMs = []SharedLVMManifestVM{entry(saved)}
		if err := record.Valid(); err == nil {
			t.Errorf("a storage lease naming %s was accepted: %s", name, saved)
		}
	}
}

func TestFileRecoveryRoundTripsOnLocalAndZFSRepositories(t *testing.T) {
	ctx := context.Background()
	t.Cleanup(FileRecoveryBackingForTests())
	setForTest(t, &fileRecoverySystemVolume, func(string) (bool, error) { return false, nil })
	for name, registration := range map[string]protocol.StorageRegistration{
		"local directory": fileRecoveryLocalRegistration(t.TempDir()),
		"ZFS dataset":     fileRecoveryZFSRegistration(t.TempDir()),
	} {
		t.Run(name, func(t *testing.T) {
			loc, err := FileRecoveryLocationOf(registration)
			if err != nil {
				t.Fatal(err)
			}
			m := fileRecoveryTestRecord(fileRecoveryRepository(registration))
			if err := WriteFileRecovery(ctx, loc, m); err != nil {
				t.Fatal(err)
			}
			marker, err := readFileRecoveryMarker(loc.directory())
			if err != nil || !fileMarkerID.MatchString(marker) {
				t.Fatalf("the repository has no Core-owned marker: %q, %v", marker, err)
			}
			m.Repository.MarkerID = marker
			sameManifest(t, fileRecoveryTestRead(t, loc), m)

			// A record is read only where the kind and identity it names are the location's.
			for field, change := range map[string]func(*FileRecoveryLocation){
				"filesystem UUID": func(l *FileRecoveryLocation) { l.FilesystemUUID = "ffffffff-ffff-4fff-8fff-ffffffffffff" },
				"pool GUID":       func(l *FileRecoveryLocation) { l.PoolGUID = "9999" },
				"dataset GUID":    func(l *FileRecoveryLocation) { l.DatasetGUID = "9999" },
				"kind":            func(l *FileRecoveryLocation) { l.Kind = protocol.StorageKindNFS },
			} {
				other := loc
				change(&other)
				if got, err := ReadFileRecovery(ctx, other); !errors.Is(err, ErrFileRecoveryInvalid) || got != nil {
					t.Errorf("a record read under another %s = %v, %v", field, got, err)
				}
				if err := WriteFileRecovery(ctx, other, m); err == nil {
					t.Errorf("a record was written under another %s", field)
				}
			}
			if err := os.WriteFile(filepath.Join(loc.directory(), fileRecoveryMarkerName), []byte("fedcba9876543210fedcba9876543210"), 0600); err != nil {
				t.Fatal(err)
			}
			if got, err := ReadFileRecovery(ctx, loc); !errors.Is(err, ErrFileRecoveryInvalid) || got != nil {
				t.Fatalf("a record under another marker = %v, %v", got, err)
			}
		})
	}
}

// recoveryBackingLab is a local or ZFS repository at a temporary directory, with the host's mount
// table, blkid and the ZFS commands faked. id is what is really mounted there.
type recoveryBackingLab struct {
	root     string
	mounts   string
	uuid     string
	pool     string
	dataset  string
	probeErr error
}

func newRecoveryBackingLab(t *testing.T, kind string) (*recoveryBackingLab, FileRecoveryLocation, SharedLVMManifest) {
	t.Helper()
	setForTest(t, &fileRecoverySystemVolume, func(string) (bool, error) { return false, nil })
	l := &recoveryBackingLab{root: filepath.Join(t.TempDir(), "data"), uuid: fileRecoveryTestUUID, pool: "1111", dataset: "2222"}
	if err := os.Mkdir(l.root, 0700); err != nil {
		t.Fatal(err)
	}
	registration, filesystem := fileRecoveryLocalRegistration(l.root), "xfs /dev/sdb1"
	if kind == protocol.StorageKindZFS {
		registration, filesystem = fileRecoveryZFSRegistration(l.root), "zfs tank/vms"
	}
	l.mounts = testMountID(t, l.root) + " 25 8:17 / " + l.root + " rw shared:1 - " + filesystem + " rw\n"
	setForTest(t, &localFilesMountInfo, func() ([]byte, error) { return []byte("25 1 8:1 / / rw - ext4 /dev/sda1 rw\n" + l.mounts), nil })
	setForTest(t, &localFilesUUID, func(device string) string {
		if device != "/dev/sdb1" {
			return "55555555-6666-4777-8888-999999999999"
		}
		return l.uuid
	})
	setForTest(t, &nativeRun, func(_ context.Context, name string, args ...string) ([]byte, error) {
		if l.probeErr != nil {
			return nil, l.probeErr
		}
		switch name + " " + args[0] + " " + args[len(args)-1] {
		case "zfs get tank/vms":
			return []byte(l.dataset + "\n1000\nyes\n" + l.root + "\n"), nil
		case "zpool get tank":
			return []byte(l.pool + "\n"), nil
		case "zpool list tank":
			return []byte("ONLINE\n"), nil
		}
		t.Errorf("unexpected command %s %q", name, args)
		return nil, errors.New("unexpected command")
	})
	loc, err := FileRecoveryLocationOf(registration)
	if err != nil {
		t.Fatal(err)
	}
	return l, loc, fileRecoveryTestRecord(fileRecoveryRepository(registration))
}

// A record is read and written only on the filesystem or dataset its registration recorded. On
// anything else at the path, Core creates nothing, and says the record is unavailable, never that
// it is missing or damaged.
func TestFileRecoveryRefusesAnotherFilesystemAtTheRoot(t *testing.T) {
	ctx := context.Background()
	mountGone := func(l *recoveryBackingLab) { l.mounts = "" }
	for name, test := range map[string]struct {
		kind   string
		change func(*recoveryBackingLab)
	}{
		"local filesystem replaced": {protocol.StorageKindLocal, func(l *recoveryBackingLab) { l.uuid = "ffffffff-ffff-4fff-8fff-ffffffffffff" }},
		"local UUID unreadable":     {protocol.StorageKindLocal, func(l *recoveryBackingLab) { l.uuid = "" }},
		"local mount missing":       {protocol.StorageKindLocal, func(l *recoveryBackingLab) { l.mounts = strings.Replace(l.mounts, " "+l.root+" ", " / ", 1) }},
		"local mount root changed":  {protocol.StorageKindLocal, func(l *recoveryBackingLab) { l.mounts = strings.Replace(l.mounts, " / ", " /other ", 1) }},
		"local mount detached":      {protocol.StorageKindLocal, mountGone},
		"ZFS pool replaced":         {protocol.StorageKindZFS, func(l *recoveryBackingLab) { l.pool = "9999" }},
		"ZFS dataset replaced":      {protocol.StorageKindZFS, func(l *recoveryBackingLab) { l.dataset = "9999" }},
		"ZFS dataset not mounted":   {protocol.StorageKindZFS, func(l *recoveryBackingLab) { l.mounts = strings.Replace(l.mounts, "zfs tank/vms", "ext4 /dev/sda1", 1) }},
		"ZFS dataset detached":      {protocol.StorageKindZFS, mountGone},
		"ZFS commands fail":         {protocol.StorageKindZFS, func(l *recoveryBackingLab) { l.probeErr = errors.New("zfs: exit status 1") }},
	} {
		t.Run(name, func(t *testing.T) {
			l, loc, m := newRecoveryBackingLab(t, test.kind)
			intact := *l
			test.change(l)
			refused := func(what string, err error) {
				t.Helper()
				if err == nil || errors.Is(err, ErrFileRecoveryInvalid) || l.probeErr == nil && !errors.Is(err, ErrFileRecoveryUnmounted) {
					t.Errorf("%s = %v", what, err)
				}
			}
			refused("write", WriteFileRecovery(ctx, loc, m))
			if left, _ := os.ReadDir(l.root); len(left) != 0 {
				t.Errorf("the refused write left %v", left)
			}
			got, err := ReadFileRecovery(ctx, loc)
			if refused("read", err); got != nil {
				t.Error("a refused read returned a record")
			}

			// With the repository's own filesystem back, its record is written and read again; a
			// record that is there is not read while the filesystem is another.
			*l = intact
			if err := WriteFileRecovery(ctx, loc, m); err != nil {
				t.Fatal(err)
			}
			if got := fileRecoveryTestRead(t, loc); got == nil || got.Repository.ID != m.Repository.ID {
				t.Fatalf("record = %+v", got)
			}
			test.change(l)
			got, err = ReadFileRecovery(ctx, loc)
			if refused("read over a record", err); got != nil {
				t.Error("a refused read returned a record")
			}
		})
	}
}

// Another filesystem that takes the path in the middle of a write is never written to, and the
// write is not acknowledged.
func TestFileRecoveryWriteIsNotAcknowledgedWhenTheMountIsSwapped(t *testing.T) {
	for _, kind := range []string{protocol.StorageKindLocal, protocol.StorageKindZFS} {
		t.Run(kind, func(t *testing.T) {
			l, loc, m := newRecoveryBackingLab(t, kind)
			sync, swapped := syncFileRecoveryDirectory, false
			setForTest(t, &syncFileRecoveryDirectory, func(path string) error {
				if !swapped { // After the marker, before the record.
					swapped = true
					if err := os.Rename(l.root, l.root+".was"); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(l.root, 0700); err != nil {
						t.Fatal(err)
					}
				}
				return sync(path)
			})
			if err := WriteFileRecovery(context.Background(), loc, m); !errors.Is(err, ErrFileRecoveryUnmounted) {
				t.Errorf("write over a swapped mount = %v", err)
			}
			if left, _ := os.ReadDir(l.root); !swapped || len(left) != 0 {
				t.Errorf("swapped %v; the other filesystem was written: %v", swapped, left)
			}
		})
	}
}

// A probe that does not answer is a stalled access, within the same bound.
func TestFileRecoveryBoundsAStalledProbe(t *testing.T) {
	_, loc, m := newRecoveryBackingLab(t, protocol.StorageKindZFS)
	setForTest(t, &fileRecoveryTimeout, 50*time.Millisecond)
	ended := make(chan struct{})
	setForTest(t, &nativeRun, func(ctx context.Context, _ string, _ ...string) ([]byte, error) {
		<-ctx.Done()
		defer close(ended)
		return nil, ctx.Err()
	})
	begin := time.Now()
	if err := WriteFileRecovery(context.Background(), loc, m); err == nil || errors.Is(err, ErrFileRecoveryInvalid) || time.Since(begin) > 5*time.Second {
		t.Errorf("a stalled probe = %v after %v", err, time.Since(begin))
	}
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Error("the probe was left running")
	}
}

// Leaving the machine on the pool is part of the bounded write: a pool that stops answering then
// must not hold the write, and what waits on it, for ever.
func TestFileRecoveryBoundsTheMachineItLeavesOnAPool(t *testing.T) {
	_, loc, m := newRecoveryBackingLab(t, protocol.StorageKindZFS)
	setMachine(t, testMachine)
	setForTest(t, &zfsHostID, filepath.Join(t.TempDir(), "hostid"))
	if err := os.WriteFile(zfsHostID, []byte{1, 2, 3, 4}, 0600); err != nil {
		t.Fatal(err)
	}
	setForTest(t, &fileRecoveryTimeout, 500*time.Millisecond)
	release, probe, hung := make(chan struct{}), nativeRun, make(chan struct{})
	setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "zfs" && slices.Equal(args[:min(len(args), 5)], []string{"list", "-H", "-o", "name", loc.Root}) {
			close(hung)
			<-release
			return nil, errors.New("released")
		}
		return probe(ctx, name, args...)
	})
	done := make(chan error, 1)
	go func() { done <- WriteFileRecovery(context.Background(), loc, m) }()
	<-hung
	select {
	case err := <-done:
		if !errors.Is(err, ErrFileRecoveryStalled) {
			t.Errorf("write = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("the write waits for a pool that does not answer")
	}
	close(release)
	// The access in the background has ended once the next one gets its turn.
	setForTest(t, &nativeRun, probe)
	if _, err := ReadFileRecovery(context.Background(), loc); err != nil {
		t.Error(err)
	}
}

// A directory registered on its own disk whose disk is not mounted is not storage on the system
// volume, even when the bare directory left at its path is.
func TestFileRecoveryOfAMissingMountOnTheSystemVolumeIsUnavailable(t *testing.T) {
	l, _, _ := newRecoveryBackingLab(t, protocol.StorageKindLocal)
	setForTest(t, &fileRecoverySystemVolume, func(string) (bool, error) { return true, nil })
	registration := fileRecoveryLocalRegistration(l.root)
	if _, err := FileRecoveryLocationOf(registration); !errors.Is(err, ErrFileRecoverySystemVolume) {
		t.Errorf("storage registered on the system volume = %v", err)
	}
	l.mounts = ""
	if _, err := FileRecoveryLocationOf(registration); !errors.Is(err, ErrFileRecoveryUnmounted) {
		t.Errorf("storage whose disk is not mounted = %v", err)
	}
	// The same filesystem, mounted at another point after an update, is still the system volume.
	registration.Identity.Local.FilesystemUUID = "55555555-6666-4777-8888-999999999999"
	if _, err := FileRecoveryLocationOf(registration); !errors.Is(err, ErrFileRecoverySystemVolume) {
		t.Errorf("storage on the system volume under another mount = %v", err)
	}
}

func TestFileRecoveryKeepsNoRecordOnTheSystemDataVolume(t *testing.T) {
	setForTest(t, &localFilesMountInfo, func() ([]byte, error) {
		return []byte("25 1 8:1 / /var rw - ext4 /dev/sda1 rw\n26 1 8:1 / /srv/system rw - ext4 /dev/sda1 rw\n"), nil
	})
	if _, err := FileRecoveryLocationOf(fileRecoveryLocalRegistration("/var")); !errors.Is(err, ErrFileRecoverySystemVolume) {
		t.Errorf("a local directory on /var's filesystem = %v", err)
	}
	setForTest(t, &fileRecoverySystemVolume, func(path string) (bool, error) { return path == "/srv/system", nil })
	if _, err := FileRecoveryLocationOf(fileRecoveryLocalRegistration("/srv/system")); !errors.Is(err, ErrFileRecoverySystemVolume) {
		t.Errorf("a local directory on the system data volume = %v", err)
	}
	// A dataset or a filesystem Core mounts is its own filesystem: found on /var's, it is not
	// mounted, and its record is unavailable, never absent.
	core := fileRecoveryLocalRegistration(filepath.Join(storageMountRoot, "repo-local", "vms"))
	setForTest(t, &fileRecoverySystemVolume, func(path string) (bool, error) { return path == "/tank/vms" || path == core.Path, nil })
	for _, registration := range []protocol.StorageRegistration{fileRecoveryZFSRegistration("/tank/vms"), core} {
		if _, err := FileRecoveryLocationOf(registration); !errors.Is(err, ErrFileRecoveryUnmounted) {
			t.Errorf("%s repository %s on /var's filesystem = %v", registration.Kind, registration.Path, err)
		}
	}
	if _, err := FileRecoveryLocationOf(fileRecoveryZFSRegistration("/tank/other")); err != nil {
		t.Errorf("a mounted dataset = %v", err)
	}
	if _, err := FileRecoveryLocationOf(fileRecoveryLocalRegistration("/srv/data")); err != nil {
		t.Errorf("a local directory on its own disk = %v", err)
	}
	// A share is never on it, and Core does not stat a share that may have stopped answering.
	nfs := protocol.StorageRegistration{ID: "repo-nfs", Kind: protocol.StorageKindNFS, Path: "/srv/system",
		Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nas.example.test", Export: "/exports"}}}
	if _, err := FileRecoveryLocationOf(nfs); err != nil {
		t.Errorf("an NFS repository = %v", err)
	}
}

// fileRecoveryHistoryVM is a UEFI VM with one snapshot point, all on local repository repo, as
// the host whose data root of repo is /srv holds it: every path absolute under that root, and the
// history bound to that host's registration (fileRecoveryLocalRegistration).
func fileRecoveryHistoryVM(t *testing.T, repo SharedLVMManifestRepository) SharedLVMManifestVM {
	t.Helper()
	return fileRecoveryHistoryOf(t, managedTestVM(), repo)
}

// fileRecoveryHistoryOf is fileRecoveryHistoryVM for vm; a BIOS VM has no firmware copy and a
// complete definition.
func fileRecoveryHistoryOf(t *testing.T, vm protocol.VMCreateSpec, repo SharedLVMManifestRepository) SharedLVMManifestVM {
	t.Helper()
	uefi := vm.Boot.Firmware == "uefi"
	vm.Disks = slices.Clone(vm.Disks)
	vm.Disks[0].StorageID = repo.ID
	dir := filepath.Join("/srv/nex/vms", vm.Folder)
	command, capture, reservation := managedRecoveryEntryForTest(vm, "snap-a")
	var err error
	if uefi {
		var domain managedDomain
		if err := xml.Unmarshal(capture.BeforeDomain, &domain); err != nil {
			t.Fatal(err)
		}
		domain.OS.Firmware = "efi"
		domain.OS.setNVRAM(filepath.Join(dir, "nvram.fd"))
		capture.BeforeDomain, err = xml.Marshal(domain)
	} else {
		capture.BeforeDomain, err = testDomainXML(vm, nil, []string{capture.Before.Disks[0].Source}, "")
	}
	if err != nil {
		t.Fatal(err)
	}
	if capture.Before.DefinitionSHA256, err = snapshotDefinitionDigest(capture.BeforeDomain); err != nil {
		t.Fatal(err)
	}
	capture.ExpectedAfter.DefinitionSHA256 = capture.Before.DefinitionSHA256
	identity := rehomeIdentity(t, fileRecoveryLocalRegistration("/srv"))
	capture.StorageDependencies[0].SnapshotArtifactPath, capture.StorageDependencies[0].IdentitySHA256 = dir, identity
	capture.Before.Disks[0].StorageIdentitySHA256, capture.ExpectedAfter.Disks[0].StorageIdentitySHA256 = identity, identity
	capture.ObservedAfter = cloneSnapshotObservation(&capture.ExpectedAfter)
	capture.Firmware = []managedSnapshotFirmwareArtifact{{Kind: "nvram", SourcePath: filepath.Join(dir, "nvram.fd"), SnapshotPath: filepath.Join(dir, "snapshots", "snap-a-nvram.fd"),
		SourceManifest: rehomeManifest("nvram.fd", 540672), SnapshotManifest: rehomeManifest("nvram.fd", 540672)}}
	nvram := filepath.Join(dir, "nvram.fd")
	if !uefi {
		capture.Firmware, nvram = nil, ""
	}
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(vm)
	if err != nil {
		t.Fatal(err)
	}
	capture.Dependencies = &dependencies
	point := []byte(rehomePointXML("snap-a", "", capture))
	capture.NativeXMLSHA256 = sha256Hex(point)
	if reservation.IntentSHA256, err = managedSnapshotIntentDigest(command, capture); err != nil {
		t.Fatal(err)
	}
	head := capture.ExpectedAfter.Disks[0]
	journal, err := json.Marshal(managedJournal{
		Command: command, Snapshot: &capture, RecoveryReservation: &reservation,
		RecoveryStage: "completed", RecoveryOutcome: "completed", RecoverySettled: true,
		Result: protocol.Result{OperationID: "snap-a", Status: "succeeded"}, Stage: "snapshot-completed",
		Disks: []string{head.Source}, DiskChains: [][]string{head.Layers}, Domain: capture.BeforeDomain,
	})
	if err != nil {
		t.Fatal(err)
	}
	history := &protocol.ClusterVMSnapshotHistory{VMID: vm.ID, Current: "snap-a",
		Points: []protocol.ClusterVMSnapshotHistoryItem{{ID: "snap-a", SHA256: sha256Hex(point)}}, Journals: []protocol.ClusterVMSnapshotHistoryItem{{ID: "snap-a", SHA256: sha256Hex(journal)}}}
	history.NativeSHA256 = protocol.ClusterVMSnapshotHistoryNativeSHA256(history.Current, history.Points)
	_, media, drivers := managedTargets(vm)
	return SharedLVMManifestVM{Spec: vm, Repositories: []SharedLVMManifestRepository{repo}, LastHostHostname: "node1",
		Layout:          MigrationLayout{Spec: vm, Disks: []string{head.Source}, DiskChains: [][]string{head.Layers}, Targets: []string{head.Target}, MediaTarget: media, DriversTarget: drivers, NVRAM: nvram},
		SnapshotHistory: history, SnapshotHistoryItems: rebindBlobs(map[string][]byte{sha256Hex(point): point, sha256Hex(journal): journal})}
}

// recordVMPaths lists every layout path of v and whether any history item names one under prefix.
func recordVMPaths(v SharedLVMManifestVM, prefix string) ([]string, bool) {
	paths := slices.Concat(v.Layout.Disks, []string{v.Layout.NVRAM})
	for _, chain := range v.Layout.DiskChains {
		paths = append(paths, chain...)
	}
	named := false
	for _, item := range v.SnapshotHistoryItems {
		named = named || bytes.Contains(item.Data, []byte(prefix))
	}
	return paths, named
}

// A VM on a local directory is recorded with root-relative paths, and resolves back to itself on
// its own host and under another root on another: the history items move with it, their digests
// and the definitions' and intents' digests recomputed, and the history reads as a new host reads it.
func TestRecoveryVMPathsAreRootRelativeAndResolveUnderAnotherRoot(t *testing.T) {
	original := fileRecoveryLocalRegistration("/srv")
	original.ID = "s"
	repo := fileRecoveryRepository(original)
	host := fileRecoveryHistoryVM(t, repo)
	before := slices.Clone(host.SnapshotHistoryItems)
	relative, err := RelativeRecoveryVM(host, map[string]string{"s": "/srv"})
	if err != nil {
		t.Fatal(err)
	}
	dir := "s/nex/vms/" + host.Spec.Folder + "/"
	paths, absolute := recordVMPaths(relative, "/srv/")
	for _, p := range paths {
		if !strings.HasPrefix(p, dir) {
			t.Errorf("recorded path %q is not under %s", p, dir)
		}
	}
	if absolute || relative.SnapshotHistory.Valid() != nil || relative.SnapshotHistory.Points[0].SHA256 == host.SnapshotHistory.Points[0].SHA256 {
		t.Fatalf("recorded history %+v still names the host's root or keeps its digests", relative.SnapshotHistory)
	}
	record := fileRecoveryTestRecord(repo)
	record.VMs = []SharedLVMManifestVM{relative}
	if err := record.Valid(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(host.SnapshotHistoryItems, before) || !strings.HasPrefix(host.Layout.Disks[0], "/srv/") {
		t.Fatal("the host's copy of the VM was changed")
	}

	back, err := ResolveRecoveryVM(relative, map[string]protocol.StorageRegistration{"s": original})
	if err != nil || !reflect.DeepEqual(back, host) {
		t.Fatalf("resolved on its own root = %+v, %v; want the VM as its host holds it", back.SnapshotHistory, err)
	}

	other := fileRecoveryLocalRegistration("/mnt/other")
	other.ID, other.Generation, other.Identity.Local.FilesystemID = "s", 4, "5678"
	moved, err := ResolveRecoveryVM(relative, map[string]protocol.StorageRegistration{"s": other})
	if err != nil {
		t.Fatal(err)
	}
	paths, stale := recordVMPaths(moved, "/srv/")
	_, unresolved := recordVMPaths(moved, `'`+dir)
	for _, p := range paths {
		if !strings.HasPrefix(p, "/mnt/other/nex/vms/"+host.Spec.Folder+"/") {
			t.Errorf("resolved path %q is not under the new root", p)
		}
	}
	if stale || unresolved {
		t.Fatal("the resolved history still names the old root or a record path")
	}
	journals, points := stageReboundHistory(t, *moved.SnapshotHistory, moved.SnapshotHistoryItems)
	capture := journals["snap-a"].Snapshot
	if digest, err := snapshotDefinitionDigest(capture.BeforeDomain); err != nil || digest != capture.Before.DefinitionSHA256 || capture.NativeXMLSHA256 != sha256Hex(points["snap-a"]) ||
		!bytes.Contains(capture.BeforeDomain, []byte("/mnt/other/nex/vms/"+host.Spec.Folder+"/nvram.fd")) ||
		!strings.HasPrefix(capture.Firmware[0].SnapshotPath, "/mnt/other/") || capture.StorageDependencies[0].SnapshotArtifactPath != "/mnt/other/nex/vms/"+host.Spec.Folder {
		t.Fatalf("resolved capture %+v", capture)
	}
	// The points are bound to the importing registration, not to the one they were taken on.
	identity := rehomeIdentity(t, other)
	for _, o := range []managedSnapshotObservation{capture.Before, capture.ExpectedAfter, *capture.ObservedAfter} {
		if d := o.Disks[0]; d.StorageGeneration != 4 || d.StorageIdentitySHA256 != identity {
			t.Errorf("a resolved observation is bound to generation %d, identity %s", d.StorageGeneration, d.StorageIdentitySHA256)
		}
	}
	if d := capture.StorageDependencies[0]; d.Generation != 4 || d.IdentitySHA256 != identity {
		t.Errorf("the resolved dependency is bound to generation %d, identity %s", d.Generation, d.IdentitySHA256)
	}
}

func TestRecoveryVMPathsOutsideTheVMFolderAreRefused(t *testing.T) {
	repo := fileRecoveryRepository(fileRecoveryLocalRegistration("/srv"))
	repo.ID = "s"
	host := fileRecoveryHistoryVM(t, repo)
	roots := map[string]string{"s": "/srv"}
	folder := host.Spec.Folder
	for name, path := range map[string]string{
		"another VM's folder": "/srv/nex/vms/guest-00000000-0000-4000-8000-000000000000/disk-0.qcow2",
		"outside nex/vms":     "/srv/nex/detached/disk-0.qcow2",
		"another root":        "/mnt/other/nex/vms/" + folder + "/disk-0.qcow2",
		"a traversal":         "/srv/nex/vms/" + folder + "/../guest/disk-0.qcow2",
	} {
		bad := host
		bad.Layout.Disks = []string{path}
		if _, err := RelativeRecoveryVM(bad, roots); err == nil {
			t.Errorf("a disk on %s was recorded: %q", name, path)
		}
	}
	for name, roots := range map[string]map[string]string{
		"no root":         {},
		"the system root": {"s": "/"},
		"a relative root": {"s": "srv"},
	} {
		if _, err := RelativeRecoveryVM(host, roots); err == nil {
			t.Errorf("a VM was recorded with %s", name)
		}
	}
	repos := map[string]protocol.StorageRegistration{"s": fileRecoveryLocalRegistration("/srv")}
	relative, err := RelativeRecoveryVM(host, roots)
	if err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"a traversal":         "s/nex/vms/" + folder + "/../../../../etc/passwd",
		"another VM's folder": "s/nex/vms/guest-00000000-0000-4000-8000-000000000000/disk-0.qcow2",
		"an absolute path":    "/srv/nex/vms/" + folder + "/disk-0.qcow2",
		"another repository":  "other/nex/vms/" + folder + "/disk-0.qcow2",
	} {
		bad := relative
		bad.Layout.Disks = []string{path}
		if _, err := ResolveRecoveryVM(bad, repos); err == nil {
			t.Errorf("a recorded disk on %s was resolved: %q", name, path)
		}
	}
	// So is a history that names the host's absolute paths.
	bad := relative
	bad.SnapshotHistory, bad.SnapshotHistoryItems = host.SnapshotHistory, host.SnapshotHistoryItems
	if _, err := ResolveRecoveryVM(bad, repos); err == nil {
		t.Error("a recorded history naming absolute paths was resolved")
	}
	if _, err := ResolveRecoveryVM(relative, nil); err == nil {
		t.Error("a record was resolved without its repository's data root")
	}
}

// A VM wholly on shared LVM names no file path, so its entry is recorded and resolved unchanged.
func TestRecoveryVMPathsLeaveSharedLVMAlone(t *testing.T) {
	vm := manifestTestManifest(time.Date(2026, 10, 29, 8, 0, 0, 0, time.UTC)).VMs[0]
	if got, err := RelativeRecoveryVM(vm, nil); err != nil || !reflect.DeepEqual(got, vm) {
		t.Errorf("relative shared LVM entry = %+v, %v", got, err)
	}
	if got, err := ResolveRecoveryVM(vm, nil); err != nil || !reflect.DeepEqual(got, vm) {
		t.Errorf("resolved shared LVM entry = %+v, %v", got, err)
	}
}

// The history rewrite carries revert journals: a revert names its capture journal's and point's
// new digests, and moving the paths back restores the history byte for byte. (This fixture keeps
// some layers outside the VM's folder, so its whole data root moves.)
func TestRecoveryHistoryPathsCarryRevertJournals(t *testing.T) {
	m := newMovingSnapshotVM(t)
	items := rebindBlobs(m.items)
	host, named := "/srv", "s"
	relative, relativeItems, err := recordPathMover(map[string]string{host: named}).recordHistory(m.history, items, map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	data := map[string][]byte{}
	for _, item := range relativeItems {
		if bytes.Contains(item.Data, []byte("/srv/")) {
			t.Fatalf("a recorded history item still names the host's root: %s", item.Data)
		}
		data[item.SHA256] = item.Data
	}
	journals, points := map[string]string{}, map[string]string{}
	for _, it := range relative.Journals {
		journals[it.ID] = it.SHA256
	}
	for _, it := range relative.Points {
		points[it.ID] = it.SHA256
	}
	var revert managedJournal
	if err := json.Unmarshal(data[journals["snapshot-revert-op"]], &revert); err != nil {
		t.Fatal(err)
	}
	if revert.SnapshotRevert.TargetJournalSHA256 != journals["snapshot-target"] || revert.SnapshotRevert.ObservedTargetNativeXMLSHA256 != points["snapshot-target"] {
		t.Fatalf("the recorded revert binds %s and %s", revert.SnapshotRevert.TargetJournalSHA256, revert.SnapshotRevert.ObservedTargetNativeXMLSHA256)
	}
	back, backItems, err := recordPathMover(map[string]string{named: host}).recordHistory(relative, relativeItems, map[string]string{})
	if err != nil || !reflect.DeepEqual(back, m.history) || !reflect.DeepEqual(backItems, items) {
		t.Fatalf("the history did not move back to itself: %v", err)
	}
	// Under another root its bindings are recomputed and a new host reads it.
	other, otherItems, err := recordPathMover(map[string]string{named: "/mnt/other"}).recordHistory(relative, relativeItems, map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	rebound, reboundItems, _, err := RehomeSnapshotHistory(other, otherItems, SnapshotRehome{})
	if err != nil {
		t.Fatal(err)
	}
	stageReboundHistory(t, rebound, reboundItems)
}
