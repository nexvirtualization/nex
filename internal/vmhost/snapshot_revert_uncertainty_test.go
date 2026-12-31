// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// The disk/native commands are simulated; firmware and the mixed VM's file tip retain actual
// disposable bytes. Populated tips are seeded explicitly, not evidence of a guest-start flow.
func populatedOrphanRevert(t *testing.T) (*orphanLab, managedSnapshotRevertRecord, MigrationLayout, []string, map[string][]byte) {
	t.Helper()
	l, record, layout := mixedOrphanRevert(t)
	command := protocol.Command{OperationID: "snapshot-revert-1", VM: &l.vm}
	var tips []string
	for _, disk := range record.Target.Disks {
		tip, err := snapshotRevertTip(command, disk)
		if err != nil {
			t.Fatal(err)
		}
		l.image(tip, disk.Source)
		tips = append(tips, tip)
		if _, _, volume := lvmVolumeOf(tip); !volume {
			if err := os.WriteFile(tip, []byte("populated reverted guest disk"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	l.write("written", strings.Join(tips, "\n")+"\n")
	source, target := filepath.Join(l.dir, "nvram.fd"), filepath.Join(l.dir, "snapshot-snapshot-p-nvram")
	temporary, previous := source+".nex-revert-snapshot-revert-1.tmp", source+".nex-revert-snapshot-revert-1.previous"
	payloads := map[string][]byte{source: []byte("point variables"), target: []byte("point variables"), temporary: []byte("point variables"), previous: []byte("previous variables")}
	for path, data := range payloads {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	before, err := managedSnapshotManifest(context.Background(), previous)
	if err != nil {
		t.Fatal(err)
	}
	point, err := managedSnapshotManifest(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	record.Firmware = []managedSnapshotRevertFirmware{{Kind: "nvram", SourcePath: source, TargetPath: target,
		TemporaryPath: temporary, PreviousPath: previous, BeforeManifest: before, TargetManifest: point}}
	return l, record, layout, tips, payloads
}

func assertOrphanRevertRemainsPending(t *testing.T, l *orphanLab, record managedSnapshotRevertRecord, layout MigrationLayout, tips []string,
	payloads map[string][]byte, intent []byte, reservation protocol.ClusterVMRecoveryReservation, history *protocol.ClusterVMSnapshotHistory, message string) {
	t.Helper()
	var volumes []string
	for name := range l.volumes {
		volumes = append(volumes, name)
	}
	for _, path := range slices.Concat(tips, record.ReplacedHeads) {
		if _, _, volume := lvmVolumeOf(path); !volume && l.exists(path) {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			payloads[path] = data
		}
	}
	previousNative := nativeRun
	var mutations []string
	setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "lvremove" || name == "lvrename" {
			mutations = append(mutations, name+" "+strings.Join(args, " "))
		}
		return previousNative(ctx, name, args...)
	})
	out, err := l.target.ResolveOrphanSnapshot(context.Background(), "move-1", l.vm, layout, reservation, intent, history, "")
	if err == nil || !strings.Contains(err.Error(), message) || out.Outcome != "" || out.Journal != nil {
		t.Fatalf("uncertain revert settled or failed before intended inspection: outcome=%q err=%v", out.Outcome, err)
	}
	if len(mutations) != 0 {
		t.Fatalf("uncertain revert mutated native volumes: %v", mutations)
	}
	for _, name := range volumes {
		if _, exists := l.volumes[name]; !exists {
			t.Fatalf("uncertain revert removed volume %s", name)
		}
	}
	for path, before := range payloads {
		if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
			t.Fatalf("uncertain revert changed disk/firmware bytes at %s: %q, %v", filepath.Base(path), after, err)
		}
	}
	pending, err := os.ReadFile(filepath.Join(migrationHistoryDir(l.target.stateDir, "move-1"), reservation.OperationID+".json"))
	if err != nil || !bytes.Equal(pending, intent) {
		t.Fatalf("uncertain revert replaced its pending local intent: %v", err)
	}
}

func repairOrphanRevert(t *testing.T, l *orphanLab, tips []string, chains []byte) {
	t.Helper()
	l.write("chains", string(chains))
	l.write("raw", "")
	for _, tip := range tips {
		if !l.exists(tip) {
			// The interrupted, unused peer is explicitly repaired before the retry.
			if _, name, volume := lvmVolumeOf(tip); volume {
				l.volumes[name] = true
			} else if err := os.WriteFile(tip, []byte("repaired empty qcow2 peer"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	fakeCommand(t, "qemu-img", orphanImages)
}

func TestOrphanSnapshotRevertPreservesWrittenTipsOnInspectionFailure(t *testing.T) {
	for _, failedDisk := range []int{0, 1} {
		for _, peer := range []string{"ready", "missing", "unformatted"} {
			for _, fault := range []string{"head io", "parent io", "head metadata", "parent metadata", "non-qcow parent", "unexpected chain"} {
				t.Run([]string{"LVM first", "file first"}[failedDisk]+"/"+peer+"/"+fault, func(t *testing.T) {
					l, record, layout, tips, payloads := populatedOrphanRevert(t)
					chains, err := os.ReadFile(filepath.Join(l.images, "chains"))
					if err != nil {
						t.Fatal(err)
					}
					other := 1 - failedDisk
					var raw []string
					switch peer {
					case "missing":
						l.remove(tips[other])
					case "unformatted":
						raw = append(raw, tips[other])
					}
					failedPath := tips[failedDisk]
					if strings.Contains(fault, "parent") {
						failedPath = record.Target.Disks[failedDisk].Source
					}
					t.Setenv("VMHOST_FAILED_IMAGE", failedPath)
					message := "injected inspection failure"
					script := orphanImages
					switch fault {
					case "head io", "parent io":
						script = `for last; do :; done
if [ "$1" = info ] && [ "$last" = "$VMHOST_FAILED_IMAGE" ]; then echo 'injected inspection failure' >&2; exit 1; fi
` + script
					case "head metadata", "parent metadata":
						message = "external data files"
						script = strings.Replace(script, `out="$out${out:+,}$entry}"`, `[ "$p" = "$VMHOST_FAILED_IMAGE" ] && entry="$entry,\"format-specific\":{\"data\":{\"data-file\":\"/outside/host-file\"}}"
    out="$out${out:+,}$entry}"`, 1)
					case "non-qcow parent":
						message = "Image is not in qcow2 format"
						raw = append(raw, failedPath)
					case "unexpected chain":
						message = "retained"
						old := tips[failedDisk] + " " + record.Target.Disks[failedDisk].Source + "\n"
						replacement := tips[failedDisk] + " " + record.Before.Disks[failedDisk].Source + "\n"
						l.write("chains", strings.Replace(string(chains), old, replacement, 1))
					}
					l.write("raw", strings.Join(raw, "\n")+"\n")
					fakeCommand(t, "qemu-img", script)
					intent, reservation, _ := l.operation("snapshot-revert", "snapshot-p", record, &record.ResultSpec)
					history := l.stage()
					assertOrphanRevertRemainsPending(t, l, record, layout, tips, payloads, intent, reservation, history, message)
					repairOrphanRevert(t, l, tips, chains)
					out := l.resolve(layout, reservation, intent, history)
					if out.Outcome != "completed" || !slices.Equal(out.Layout.Disks, tips) {
						t.Fatalf("repaired inspection did not complete the same revert: %+v", out)
					}
				})
			}
		}
	}
}

func TestOrphanSnapshotRevertPreservesPopulatedTipWithMissingPeer(t *testing.T) {
	for _, absentDisk := range []int{0, 1} {
		for _, peer := range []string{"missing", "unformatted"} {
			for _, allocation := range []string{"guest data", "guest zeroes"} {
				t.Run([]string{"missing LVM", "missing file"}[absentDisk]+"/"+peer+"/"+allocation, func(t *testing.T) {
					l, record, layout, tips, payloads := populatedOrphanRevert(t)
					chains, err := os.ReadFile(filepath.Join(l.images, "chains"))
					if err != nil {
						t.Fatal(err)
					}
					if peer == "missing" {
						l.remove(tips[absentDisk])
					} else {
						l.write("raw", tips[absentDisk]+"\n")
					}
					extent := `"depth":0,"present":true,"zero":false,"data":true`
					if allocation == "guest zeroes" {
						// Allocated zero/discard clusters deliberately mask inherited bytes.
						// data=false must not make that depth-0 guest change disposable.
						extent = `"depth":0,"present":true,"zero":true,"data":false`
					}
					fakeCommand(t, "qemu-img", strings.Replace(orphanImages, `"depth":0`, extent, 1))
					intent, reservation, _ := l.operation("snapshot-revert", "snapshot-p", record, &record.ResultSpec)
					history := l.stage()
					assertOrphanRevertRemainsPending(t, l, record, layout, tips, payloads, intent, reservation, history, "kept disk data the VM wrote")
					repairOrphanRevert(t, l, tips, chains)
					if out := l.resolve(layout, reservation, intent, history); out.Outcome != "completed" || !slices.Equal(out.Layout.Disks, tips) {
						t.Fatalf("repaired peer did not complete the same revert: %+v", out)
					}
				})
			}
		}
	}
}
