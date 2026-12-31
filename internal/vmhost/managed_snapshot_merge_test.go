// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestSharedLVMSnapshotMergeColdCapacityRefusalAndRetry(t *testing.T) {
	ctx := context.Background()
	vmID := managedTestVM().ID
	base := lvmDiskName(vmID, 0)
	first := lvmVolumeName(vmID, "snap-first-vda")
	second := lvmVolumeName(vmID, "snap-second-vdb")
	topA := lvmVolumeName(vmID, "snap-top-vda")
	topB := lvmVolumeName(vmID, "snap-top-vdb")
	path := func(name string) string { return lvmVolumePath(lvmTestVG, name) }
	t.Setenv("MERGE_BASE", path(base))
	t.Setenv("MERGE_FIRST", path(first))
	t.Setenv("MERGE_SECOND", path(second))
	t.Setenv("MERGE_TOP_A", path(topA))
	t.Setenv("MERGE_TOP_B", path(topB))
	commitLog := filepath.Join(t.TempDir(), "commits")
	t.Setenv("MERGE_COMMIT_LOG", commitLog)
	fakeCommand(t, "virsh", `echo "shut off"`)
	fakeCommand(t, "qemu-img", `
case "$1" in
measure) echo '{"fully-allocated":12288}';;
commit) echo "$4" >> "$MERGE_COMMIT_LOG";;
info)
  if [ "$3" != --backing-chain ]; then
    echo '{"virtual-size":8192}'
    exit
  fi
  case "$5" in
    "$MERGE_TOP_A") parent="$MERGE_FIRST";;
    "$MERGE_TOP_B") parent="$MERGE_SECOND";;
    "$MERGE_FIRST") parent="$MERGE_BASE";;
    *) exit 1;;
  esac
  printf '[{"filename":"%s","format":"qcow2","backing-filename":"%s"},{"filename":"%s","format":"qcow2"}]\n' "$5" "$parent" "$parent"
  ;;
esac`)
	sizes := map[string]int{base: 12288, first: 4096, second: 4096}
	full := true
	var extended []string
	setForTest(t, &nativeRun, func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		last := args[len(args)-1]
		_, volume, _ := strings.Cut(last, "/")
		switch cmd {
		case "blockdev":
			return []byte(strconv.Itoa(sizes[filepath.Base(last)])), nil
		case "vgs":
			return []byte("4096"), nil
		case "lvs":
			if volume == "" {
				return []byte(topA + "|1\n" + topB + "|1\n" + first + "|1\n"), nil
			}
			return []byte(strconv.Itoa(sizes[volume])), nil
		case "lvextend":
			if volume == second && full {
				return nil, errors.New("insufficient free space")
			}
			extended = append(extended, volume)
			sizes[volume] = 12288
			return nil, nil
		}
		t.Fatalf("unexpected native call %s %v", cmd, args)
		return nil, nil
	})
	a := managedSnapshotDeleteOverlay{Path: path(topA), Parent: path(first), Target: "vda", Merge: "layer"}
	b := managedSnapshotDeleteOverlay{Path: path(topB), Parent: path(second), Target: "vdb", Merge: "layer"}
	record := &managedSnapshotDeleteRecord{TargetOverlays: []managedSnapshotDeleteOverlay{a, b}}
	if err := mergeSnapshotDeleteLayers(ctx, vmID, record); err == nil || !strings.Contains(err.Error(), "insufficient free space") {
		t.Fatalf("expected capacity refusal, got %v", err)
	}
	if _, err := os.Stat(commitLog); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("commit ran before all destinations fit: %v", err)
	}

	full = false
	for _, overlay := range []managedSnapshotDeleteOverlay{a, b, {Path: path(first), Parent: path(base)}} {
		if err := commitSnapshotLayer(ctx, overlay); err != nil {
			t.Fatal(err)
		}
	}
	if got := strings.Join(extended, ","); got != first+","+second {
		t.Fatalf("extensions = %s", got)
	}
	if data, err := os.ReadFile(commitLog); err != nil || string(data) != a.Path+"\n"+b.Path+"\n"+path(first)+"\n" {
		t.Fatalf("commit log = %q, %v", data, err)
	}
}

func TestSharedLVMSnapshotMergeResumedActiveCapacityBeforePivot(t *testing.T) {
	vmID := managedTestVM().ID
	top := lvmVolumePath(lvmTestVG, lvmVolumeName(vmID, "snap-top-vda"))
	base := lvmVolumePath(lvmTestVG, lvmVolumeName(vmID, "snap-base-vda"))
	t.Setenv("MERGE_VM", vmID)
	t.Setenv("MERGE_TOP", top)
	t.Setenv("MERGE_BASE", base)
	log := filepath.Join(t.TempDir(), "merge")
	t.Setenv("MERGE_LOG", log)
	fakeCommand(t, "virsh", `
case "$3" in
dumpxml)
  printf '<domain><uuid>%s</uuid><devices><disk type="block" device="disk"><source dev="%s"/><target dev="vda"/></disk></devices></domain>' "$MERGE_VM" "$MERGE_TOP"
  ;;
blockjob)
  if [ "$6" = --raw ]; then
    printf 'type=Active Block Commit\ncur=1\nend=1\n'
  else
    echo pivot >> "$MERGE_LOG"
    echo 'stop after pivot attempt' >&2
    exit 1
  fi
  ;;
blockcommit) echo unexpected-start >> "$MERGE_LOG"; exit 1;;
esac`)
	fakeCommand(t, "qemu-img", `
case "$1 $3" in
'info --backing-chain')
  printf '[{"filename":"%s","format":"qcow2","backing-filename":"%s"},{"filename":"%s","format":"qcow2"}]\n' "$MERGE_TOP" "$MERGE_BASE" "$MERGE_BASE";;
info*) echo '{"virtual-size":8192}';;
measure*) echo '{"fully-allocated":12288}';;
esac`)
	refreshed := false
	setForTest(t, &nativeRun, func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		switch cmd {
		case "blockdev":
			if refreshed {
				return []byte("12288"), nil
			}
			return []byte("4096"), nil
		case "lvchange":
			if args[0] != "--refresh" || args[1] != strings.TrimPrefix(base, "/dev/") {
				t.Fatalf("unexpected refresh: %v", args)
			}
			refreshed = true
			return nil, nil
		case "vgs", "lvs":
			return []byte("4096"), nil
		case "lvextend":
			if args[len(args)-1] != strings.TrimPrefix(base, "/dev/") {
				t.Fatalf("extended the wrong volume: %v", args)
			}
			return nil, os.WriteFile(log, []byte("extended\n"), 0600)
		}
		t.Fatalf("unexpected native call %s %v", cmd, args)
		return nil, nil
	})
	if _, err := mergeSnapshotLayerLive(context.Background(), vmID, managedSnapshotDeleteOverlay{Path: top, Parent: base, Target: "vda"}, "active"); err == nil || !strings.Contains(err.Error(), "stop after pivot attempt") {
		t.Fatalf("expected pivot attempt, got %v", err)
	}
	if data, err := os.ReadFile(log); err != nil || string(data) != "extended\npivot\n" {
		t.Fatalf("merge log = %q, %v", data, err)
	}
}
