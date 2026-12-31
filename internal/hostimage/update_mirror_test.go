// SPDX-License-Identifier: AGPL-3.0-only
package hostimage

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Reproduce a successful update performed while only the boot disk was discovered.
// The other mirror members still have release 1 in A and an empty B.
func laggingMirror(t *testing.T, boot BootMethod) *updateRig {
	t.Helper()
	r := newRig(t, boot, LayoutRAID1, 4)
	all := r.disks
	r.disks = all[3:]
	rel2 := r.release(2)
	if _, err := r.host.StageSlot(context.Background(), rel2, r.rels[1].Manifest.RootHash, 1); err != nil {
		t.Fatal(err)
	}
	if err := r.host.Arm(context.Background(), rel2); err != nil {
		t.Fatal(err)
	}
	r.disks = all
	r.host.W.nodeDisk = func(node string) (string, error) { return strings.TrimSuffix(node, "1"), nil }
	r.host.Running = func() (string, error) { return all[3], nil }
	for _, path := range all {
		table := readTable(t, path)
		part, _ := table.Find(DataLabel)
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.WriteAt([]byte("keep-data"), table.Offset(part))
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, path := range all {
			table := readTable(t, path)
			if got := readPart(t, path, table, DataLabel, len("keep-data")); string(got) != "keep-data" {
				t.Errorf("data partition changed: %q", got)
			}
		}
	})
	return r
}

func TestStageRepairsLaggingSystemMirrors(t *testing.T) {
	eachBoot(t, func(t *testing.T, boot BootMethod) {
		r := laggingMirror(t, boot)
		rel3 := r.release(3)
		if _, err := r.host.StageSlot(context.Background(), rel3, r.rels[2].Manifest.RootHash, 2); err != nil {
			t.Fatal(err)
		}
		r.wantDefaults(2, 2, 2, 2)
		for _, path := range r.disks {
			d, err := OpenDisk(path, false)
			if err != nil {
				t.Fatal(err)
			}
			for _, seq := range []int{2, 3} {
				slot, ok, err := slotSelected(d, r.rels[seq].Manifest.RootHash)
				if err != nil || !ok {
					t.Fatalf("release %d missing: %v", seq, err)
				}
				table, err := d.ReadTable()
				if err != nil {
					t.Fatal(err)
				}
				if _, err := r.host.W.sourceSlot(d, table, slot); err != nil {
					t.Fatal(err)
				}
			}
			d.Close()
		}
		if err := r.host.Arm(context.Background(), rel3); err != nil {
			t.Fatal(err)
		}
		r.wantDefaults(3, 3, 3, 3)
	})
}

func TestInterruptedMirrorRepairCanRetry(t *testing.T) {
	eachBoot(t, func(t *testing.T, boot BootMethod) {
		for _, point := range []string{"slot.invalidated", "slot.written", "converge.files", "converge.env", "converge.entries", "stage.pruned"} {
			t.Run(point, func(t *testing.T) {
				r := laggingMirror(t, boot)
				rel3 := r.release(3)
				withCrash(t, point, 1)
				if _, err := r.host.StageSlot(context.Background(), rel3, r.rels[2].Manifest.RootHash, 2); err == nil {
					t.Fatal("repair did not stop")
				}
				crashPoint = nil
				for i := range r.disks {
					if seq := r.defaultSequence(i); seq != 1 && seq != 2 {
						t.Fatalf("unexpected boot sequence %d", seq)
					}
				}
				if _, err := r.host.StageSlot(context.Background(), rel3, r.rels[2].Manifest.RootHash, 2); err != nil {
					t.Fatal(err)
				}
				r.wantDefaults(2, 2, 2, 2)
				if err := r.host.Arm(context.Background(), rel3); err != nil {
					t.Fatal(err)
				}
				r.wantDefaults(3, 3, 3, 3)
			})
		}
	})
}

func TestMirrorRepairRefusesCorruptRunningSourceBeforeWriting(t *testing.T) {
	eachBoot(t, func(t *testing.T, boot BootMethod) {
		r := laggingMirror(t, boot)
		tb := readTable(t, r.disks[3])
		p, _ := tb.Find("nex-root-b")
		f, err := os.OpenFile(r.disks[3], os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.WriteAt([]byte("broken"), tb.Offset(p))
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		before := make([][]byte, 4)
		for i, path := range r.disks {
			before[i] = diskHead(t, path, MiB)
		}
		rel3 := r.release(3)
		if _, err := r.host.StageSlot(context.Background(), rel3, r.rels[2].Manifest.RootHash, 2); err == nil {
			t.Fatal("corrupt source accepted")
		}
		for i, path := range r.disks {
			if !bytes.Equal(before[i], diskHead(t, path, MiB)) {
				t.Errorf("disk %d changed", i)
			}
		}
		r.wantDefaults(1, 1, 1)
	})
}

func TestUpdateCannotTreatUnreadableMirrorAsSingleDisk(t *testing.T) {
	r := newRig(t, BIOS, LayoutRAID1, 2)
	fakeBIOSSystem(t, "disk0.img1", "", map[string]string{"disk0.img1": r.esp(0)})
	bootDisk := filepath.Join(devDir, "disk0.img")
	if err := os.Remove(bootDisk); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(r.disks[0], bootDisk); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(mdDevice()); err != nil {
		t.Fatal(err)
	}
	h := &Host{W: r.host.W, Running: func() (string, error) { return bootDisk, nil }}
	before := diskHead(t, r.disks[0], MiB)
	if disks, nodes, err := h.openVerifiedInventory(); err == nil {
		closeAll(disks)
		t.Fatalf("missing mirror inventory silently admitted %v", nodes)
	}
	if _, err := h.StageSlot(context.Background(), r.release(2), r.rels[1].Manifest.RootHash, 1); err == nil {
		t.Fatal("stage accepted incomplete inventory")
	}
	if !bytes.Equal(before, diskHead(t, r.disks[0], MiB)) {
		t.Fatal("stage wrote the boot disk")
	}
}

func TestMirrorRepairRefusesOppositeSlotAssignment(t *testing.T) {
	eachBoot(t, func(t *testing.T, boot BootMethod) {
		r := laggingMirror(t, boot)
		root, verity, _ := SlotIDs(r.rels[2].Manifest.RootHash)
		d, err := OpenDisk(r.disks[0], true)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.SetPartitionIDs(map[int]GUID{2: root, 3: verity}); err != nil {
			t.Fatal(err)
		}
		d.Close()
		before := make([][]byte, len(r.disks))
		for i, path := range r.disks {
			before[i] = diskHead(t, path, MiB)
		}
		if _, err := r.host.StageSlot(context.Background(), r.release(3), r.rels[2].Manifest.RootHash, 2); err == nil {
			t.Fatal("opposite assignments accepted")
		}
		for i, path := range r.disks {
			if !bytes.Equal(before[i], diskHead(t, path, MiB)) {
				t.Errorf("disk %d changed", i)
			}
		}
	})
}

func TestMirrorRepairKeepsFallbacksWithoutARunningBootEntry(t *testing.T) {
	eachBoot(t, func(t *testing.T, boot BootMethod) {
		r := laggingMirror(t, boot)
		entry := filepath.Join(r.esp(3), "nex/b.cfg")
		b, err := os.ReadFile(entry)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(entry); err != nil {
			t.Fatal(err)
		}
		rel3 := r.release(3)
		if _, err := r.host.StageSlot(context.Background(), rel3, r.rels[2].Manifest.RootHash, 2); err == nil {
			t.Fatal("missing running boot entry accepted")
		}
		r.wantDefaults(1, 1, 1, 1)
		if err := os.WriteFile(entry, b, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := r.host.StageSlot(context.Background(), rel3, r.rels[2].Manifest.RootHash, 2); err != nil {
			t.Fatal(err)
		}
		r.wantDefaults(2, 2, 2, 2)
	})
}

func TestBootCompatibilityInspectsEveryPartitionUnderLocks(t *testing.T) {
	eachBoot(t, func(t *testing.T, boot BootMethod) {
		r := newRig(t, boot, "raid1", 2)
		called := false
		err := r.host.WithBootEntries(context.Background(), func(entries []UKIEntry) error {
			called = true
			if len(entries) != 2 || entries[0].RootHash != r.rels[1].Manifest.RootHash || entries[1].RootHash != entries[0].RootHash {
				t.Fatalf("entries = %+v", entries)
			}
			if unlock, err := lockDisks(context.Background(), 0); err == nil {
				unlock()
				t.Fatal("disk writers were not excluded during the callback")
			}
			return nil
		})
		if err != nil || !called {
			t.Fatalf("called=%v err=%v", called, err)
		}
		rel := r.release(2)
		if _, err := r.host.StageSlot(context.Background(), rel, r.rels[1].Manifest.RootHash, 1); err != nil {
			t.Fatal(err)
		}
		if err := r.host.Arm(context.Background(), rel); err != nil {
			t.Fatal(err)
		}
		if err := r.host.WithBootEntries(context.Background(), func(entries []UKIEntry) error {
			if len(entries) != 4 {
				t.Fatalf("fallbacks missing from proof: %+v", entries)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(r.esp(1), "nex/a.cfg")); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(r.esp(1), "nex/b.cfg")); err != nil {
			t.Fatal(err)
		}
		called = false
		err = r.host.WithBootEntries(context.Background(), func([]UKIEntry) error { called = true; return nil })
		if err == nil || called {
			t.Fatalf("empty sibling boot partition admitted: called=%v err=%v", called, err)
		}
	})
}

func TestBootCompatibilityPropagatesPersistenceFailure(t *testing.T) {
	r := newRig(t, BIOS, "single", 1)
	r.host.ESPs = nil
	r.host.Running = func() (string, error) { return r.disks[0], nil }
	want := errors.New("persist failed")
	if err := r.host.WithBootEntries(context.Background(), func([]UKIEntry) error { return want }); !errors.Is(err, want) {
		t.Fatal(err)
	}
}

func TestBootCompatibilityRequiresCompleteMirrorInventory(t *testing.T) {
	for _, failure := range []string{"", "missing member", "unreadable member", "missing sysfs partition", "degraded", "malformed degraded", "missing count", "resynchronizing"} {
		t.Run(failure, func(t *testing.T) {
			sandbox(t)
			oldSys, oldDev := sysClassBlock, devDir
			sysClassBlock, devDir = filepath.Join(t.TempDir(), "class"), t.TempDir()
			t.Cleanup(func() { sysClassBlock, devDir = oldSys, oldDev })
			if err := os.MkdirAll(sysClassBlock, 0755); err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			write := func(path, content string) {
				t.Helper()
				if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			for name, value := range map[string]string{"raid_disks": "2", "degraded": "0", "sync_action": "idle"} {
				write(filepath.Join(dir, name), value)
			}
			devices := t.TempDir()
			for _, disk := range []string{"sda", "sdb"} {
				part := disk + "6"
				write(filepath.Join(dir, "dev-"+part, "state"), "in_sync")
				actual := filepath.Join(devices, disk, part)
				write(filepath.Join(actual, "partition"), "6")
				if err := os.Symlink(actual, filepath.Join(sysClassBlock, part)); err != nil {
					t.Fatal(err)
				}
			}
			switch failure {
			case "missing member":
				os.RemoveAll(filepath.Join(dir, "dev-sdb6"))
			case "unreadable member":
				os.Remove(filepath.Join(dir, "dev-sdb6", "state"))
			case "missing sysfs partition":
				os.Remove(filepath.Join(sysClassBlock, "sdb6"))
			case "degraded":
				write(filepath.Join(dir, "degraded"), "1")
			case "malformed degraded":
				write(filepath.Join(dir, "degraded"), "unknown")
			case "missing count":
				os.Remove(filepath.Join(dir, "raid_disks"))
			case "resynchronizing":
				write(filepath.Join(dir, "sync_action"), "recover")
			}
			disks, err := compatibleMirrorDisks(dataArray{dir: dir})
			if failure == "" {
				if err != nil || len(disks) != 2 {
					t.Fatalf("disks=%v err=%v", disks, err)
				}
			} else if err == nil {
				t.Fatalf("incomplete mirror admitted: %v", disks)
			}
		})
	}
}

func TestBootCompatibilityCannotTreatUnreadableMirrorAsSingleDisk(t *testing.T) {
	r := newRig(t, BIOS, LayoutRAID1, 2)
	h := &Host{W: r.host.W, Running: func() (string, error) { return r.disks[0], nil }}
	if _, err := h.compatibilityESPs(); err == nil {
		t.Fatal("missing mirror inventory silently admitted the running disk alone")
	}
}
