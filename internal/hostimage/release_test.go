// SPDX-License-Identifier: AGPL-3.0-only
package hostimage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// editRelease replaces one file of a release directory and keeps its manifest consistent with it (nil removes it),
// so the release is as well-formed as a real one except for what the test changed.
func editRelease(t *testing.T, dir, name string, content []byte) {
	t.Helper()
	var m Manifest
	b, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, filepath.FromSlash(name))
	if content == nil {
		delete(m.Files, name)
		err = os.Remove(p)
	} else {
		sum := sha256.Sum256(content)
		m.Files[name] = ManifestFile{SHA256: hex.EncodeToString(sum[:]), Size: int64(len(content))}
		err = os.WriteFile(p, content, 0o644)
	}
	if err != nil {
		t.Fatal(err)
	}
	if b, err = json.Marshal(m); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "manifest.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// A release that Install, Repair or an update could not place is refused when it is read, or by the boot method's
// own check, before any disk is touched.
func TestBadReleaseIsRefusedBeforeAnythingIsWritten(t *testing.T) {
	uki := "nex-core_r1_1.efi"
	for _, c := range []struct {
		name string
		boot BootMethod
		edit func(t *testing.T, dir string)
	}{
		{"UKI is not a PE image", BIOS, func(t *testing.T, dir string) { editRelease(t, dir, uki, []byte("not a PE file")) }},
		{"UKI names another root hash", BIOS, func(t *testing.T, dir string) {
			editRelease(t, dir, uki, syntheticUKI("r1", 1, 1, strings.Repeat("c", 64)))
		}},
		{"UKI command line cannot be rendered", BIOS, func(t *testing.T, dir string) {
			rel, err := ReadRelease(dir)
			if err != nil {
				t.Fatal(err)
			}
			editRelease(t, dir, uki, syntheticUKI("r1", 1, 1, rel.Manifest.RootHash+" $(evil)"))
		}},
		{"UEFI loader file missing", UEFI, func(t *testing.T, dir string) { editRelease(t, dir, "esp/EFI/BOOT/grubx64.efi", nil) }},
		{"UEFI hand-over missing", UEFI, func(t *testing.T, dir string) { editRelease(t, dir, "esp/EFI/debian/grub.cfg", nil) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			sandbox(t)
			dir := makeRelease(t, "r1", 1, 1, 8)
			c.edit(t, dir)
			disk := sparseDisk(t, testDisk)
			blank := make([]byte, MiB) // a laid-out disk has its GPT in the first MiB
			for name, run := range map[string]func(*Writer, Options) error{
				"install": func(w *Writer, o Options) error { return w.Install(context.Background(), o) },
				"repair":  func(w *Writer, o Options) error { return w.Repair(context.Background(), o) },
			} {
				rec := &recorder{}
				err := run(&Writer{Runner: rec, Boot: c.boot}, Options{Layout: LayoutSingle, Disks: []string{disk}, ImageDir: dir})
				if err == nil {
					t.Errorf("%s accepted the release", name)
				}
				if len(rec.calls) != 0 || !bytes.Equal(diskHead(t, disk, MiB), blank) {
					t.Errorf("%s wrote before it refused the release: %v", name, rec.calls)
				}
			}
		})
	}
}

// A release the slot write refuses must not cost the retained previous version its boot entry.
func TestStageSlotRefusalKeepsTheRollbackTarget(t *testing.T) {
	eachBoot(t, func(t *testing.T, boot BootMethod) {
		r := newRig(t, boot, LayoutSingle, 1)
		ctx := context.Background()
		rel2 := r.release(2)
		if _, err := r.host.StageSlot(ctx, rel2, r.rels[1].Manifest.RootHash, 1); err != nil {
			t.Fatal(err)
		}
		if err := r.host.Arm(ctx, rel2); err != nil {
			t.Fatal(err)
		}
		// Release 2 is running now; release 1 is the rollback target. Release 3 does not fit the slot.
		rel3 := r.release(3)
		if err := os.Truncate(rel3.Erofs(), 1<<40); err != nil {
			t.Skipf("no sparse files that large: %v", err)
		}
		before := readTable(t, r.disks[0])
		if _, err := r.host.StageSlot(ctx, rel3, rel2.Manifest.RootHash, 2); err == nil || !strings.Contains(err.Error(), "does not fit") {
			t.Fatalf("stage of an oversized release: %v", err)
		}
		if !reflect.DeepEqual(readTable(t, r.disks[0]), before) {
			t.Error("the refused stage changed the partition table")
		}
		seqs := map[int]bool{}
		for _, e := range r.entries(0) {
			seqs[e.Sequence] = true
		}
		if !seqs[1] || !seqs[2] {
			t.Errorf("entries after the refused stage: %v (the rollback target must stay)", seqs)
		}
	})
}
