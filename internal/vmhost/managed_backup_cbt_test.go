// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestDiskGenerationBumpBreaksContinuity(t *testing.T) {
	const vmID = "11111111-1111-4111-8111-111111111111"
	env := newDetachedFileEnv(t, 100<<30)
	vm := testDetachedVMSpec(vmID, "vm-a", env.repoID, []protocol.VMDisk{
		{StorageID: env.repoID, Name: "os", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 1},
		{StorageID: env.repoID, Name: "data", SizeGiB: 10, Bus: "virtio", Thin: true, BootOrder: 0},
	})
	d0 := filepath.Join(env.repoRoot, "nex/vms", vm.Folder, "disk-0.qcow2")
	d1 := filepath.Join(env.repoRoot, "nex/vms", vm.Folder, "disk-1.qcow2")
	writeFakeQcow2(t, d0, 10<<30, "")
	writeFakeQcow2(t, d1, 10<<30, "")
	env.seedVM(t, vm, []string{d0, d1}, []string{"vda", "vdb"}, nil, "shut off")
	before, err := env.engine.DiskGeneration(vmID)
	if err != nil {
		t.Fatal(err)
	}
	next := vm
	next.Disks, next.Revision = vm.Disks[:1], 1
	detach := protocol.Command{OperationID: "op-detach", Kind: "vm-update", VM: &next,
		DiskDetach: &protocol.VMDiskDetachRequest{VMID: vmID, ClusterID: "cluster-1", HostID: "host-1", DiskName: "data", DetachedID: "abcdef0123456789"}}
	for range 2 { // the replay of a settled change is no new change
		if res, err := env.engine.Execute(context.Background(), detach, nil); err != nil || res.Status != "succeeded" {
			t.Fatalf("detach: %+v %v", res, err)
		}
	}
	if after, err := env.engine.DiskGeneration(vmID); err != nil || after != before+1 {
		t.Fatalf("disk generation after a detach = %d (before %d): %v", after, before, err)
	}

	vmRef := &protocol.VMCreateSpec{ID: vmID}
	backupCreate := managedJournal{Command: protocol.Command{OperationID: protocol.BackupSnapshotID("run-1"), Kind: "snapshot-create", VM: vmRef,
		Snapshot: &protocol.VMSnapshotRequest{Name: "Backup 1", Origin: protocol.SnapshotOriginBackup, OriginID: "run-1"}}}
	js := []managedJournal{backupCreate}
	prune := protocol.Command{OperationID: protocol.BackupSnapshotPruneID("run-2", backupCreate.Command.OperationID), Kind: "snapshot-delete", VM: vmRef,
		Snapshot: &protocol.VMSnapshotRequest{SnapshotID: backupCreate.Command.OperationID}}
	for _, tc := range []struct {
		name  string
		c     protocol.Command
		runID string
		want  string
	}{
		{"backup snapshot", backupCreate.Command, "", ""},
		{"backup snapshot prune", prune, "run-2", ""},
		{"prune named for another run", prune, "run-3", vmID},
		{"prune outside a backup run", prune, "", vmID},
		{"operator delete of a backup snapshot", protocol.Command{OperationID: "op-delete", Kind: "snapshot-delete", VM: vmRef,
			Snapshot: &protocol.VMSnapshotRequest{SnapshotID: backupCreate.Command.OperationID}}, "run-2", vmID},
		{"operator snapshot", protocol.Command{OperationID: "op-snap", Kind: "snapshot-create", VM: vmRef, Snapshot: &protocol.VMSnapshotRequest{Name: "mine"}}, "", vmID},
		{"revert", protocol.Command{OperationID: "op-revert", Kind: "snapshot-revert", VM: vmRef, Snapshot: &protocol.VMSnapshotRequest{SnapshotID: "op-snap"}}, "", vmID},
		{"resize", protocol.Command{OperationID: "op-resize", Kind: "vm-update", VM: vmRef}, "", vmID},
		{"power", protocol.Command{OperationID: "op-power", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vmID}}, "", ""},
	} {
		if got := diskGenerationVM(js, tc.c, tc.runID); got != tc.want {
			t.Errorf("%s bumps the disk generation of %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestCheckpointInventoryRejectsPartialVirshOutput(t *testing.T) {
	const vmID = "5fd4c1fa-5c4c-43cf-91c2-8f42ef87db8d"
	for _, tc := range []struct{ name, script string }{
		{"skipped XML", `printf '\n'; echo 'checkpoint XML lookup failed' >&2`},
		{"output cap", `awk 'BEGIN {for (i=0; i<70000; i++) printf "nex-cbt-%08d\n", i; print ""}'`},
		{"stderr cap", `printf '\n'; head -c 1048577 /dev/zero >&2`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeCommand(t, "virsh", tc.script)
			if names, err := nativeCheckpointNames(context.Background(), vmID); err == nil {
				t.Fatalf("accepted partial inventory with %d rows", len(names))
			}
		})
	}
}

func TestCheckpointInventoryConfirmsSocketEOFWithCleanRetry(t *testing.T) {
	const vmID = "5fd4c1fa-5c4c-43cf-91c2-8f42ef87db8d"
	for _, tc := range []struct {
		name, first, retry string
		wantRetry, accept  bool
	}{
		{"same inventory", "", "", true, true},
		{"changed inventory", "", `printf 'nex-cbt-foreign\n'`, true, false},
		{"second EOF", "", `eof`, true, false},
		{"second lookup failed", "", `echo 'checkpoint XML lookup failed' >&2`, true, false},
		{"second invocation failed", "", `exit 1`, true, false},
		{"same incomplete framing", `exit 0`, `exit 0`, true, false},
		{"other stderr with EOF", `echo 'checkpoint XML lookup failed' >&2`, "", false, false},
		{"first invocation failed", `exit 1`, "", false, false},
		{"first invocation signaled", `kill -TERM "$$"`, "", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attempt := filepath.Join(t.TempDir(), "attempt")
			t.Setenv("FIRST_ATTEMPT", attempt)
			fakeCommand(t, "virsh", `
eof() {
  cat >&2 <<'EOF'
2026-11-20 10:18:38.467+0000: 353945: info : libvirt version: 11.3.0, package: 11.3.0-3+deb13u3+nex5 (Debian)
2026-11-20 10:18:38.467+0000: 353945: info : hostname: core.example.test
2026-11-20 10:18:38.467+0000: 353945: error : virNetSocketReadWire:1782 : End of file while reading data: Input/output error
EOF
}
printf 'nex-cbt-head\n'
if [ -f "$FIRST_ATTEMPT" ]; then
  touch "$FIRST_ATTEMPT.retry"
  `+tc.retry+`
else
  touch "$FIRST_ATTEMPT"
  eof
  `+tc.first+`
fi
printf '\n'
`)
			names, err := nativeCheckpointNames(context.Background(), vmID)
			if (err == nil) != tc.accept || tc.accept && !slices.Equal(names, []string{"nex-cbt-head"}) {
				t.Fatalf("inventory = %q, error = %v", names, err)
			}
			if _, err := os.Stat(attempt + ".retry"); (err == nil) != tc.wantRetry {
				t.Fatalf("retry receipt error = %v", err)
			}
		})
	}
}

// A VM Core never counted on this host starts at generation 1 when it is first backed up, so
// later backups can be incremental instead of full forever.
func TestBackupDiskGenerationCountsAnUncountedVMOnce(t *testing.T) {
	e := NewManaged(t.TempDir())
	for i := 0; i < 2; i++ {
		if generation, err := e.BackupDiskGeneration(context.Background(), "vm-uncounted"); err != nil || generation != 1 {
			t.Fatalf("call %d: generation %d, %v; want 1", i+1, generation, err)
		}
	}
	if generation, err := e.DiskGeneration("vm-uncounted"); err != nil || generation != 1 {
		t.Fatalf("stored generation %d, %v; want 1", generation, err)
	}
}

func seedBackupCheckpoint(t *testing.T, e *ManagedEngine, vmID, name, source string) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{name: map[string]any{
		"sources": map[string]string{"vda": source}, "operation_id": "run-1", "scope": "scope", "publishing": true,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.checkpointJournal(vmID), raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestRetireBackupCheckpoints(t *testing.T) {
	for _, tc := range []struct {
		name, state, extra, refusal string
		metadata                    bool
	}{
		{name: "running", state: "running"},
		{name: "stopped", state: "shut off", metadata: true},
		{name: "unowned", state: "running", extra: "nex-cbt-foreign"},
		{name: "running with a lost bitmap", state: "running", metadata: true,
			refusal: "error: internal error: bitmap 'nex-cbt-owned' not found in backing chain of 'vda'"},
		{name: "running with another failure", state: "running",
			refusal: "error: Timed out during operation: cannot acquire state change lock"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := NewManaged(t.TempDir())
			vmID := managedTestVM().ID
			seedBackupCheckpoint(t, e, vmID, "nex-cbt-owned", "/images/disk.qcow2")
			deleted := filepath.Join(t.TempDir(), "deleted")
			t.Setenv("DELETED", deleted)
			t.Setenv("EXTRA", tc.extra)
			t.Setenv("REFUSAL", tc.refusal)
			fakeCommand(t, "virsh", `case "$3" in
domstate) echo '`+tc.state+`';;
checkpoint-list)
    if [ ! -f "$DELETED" ]; then echo nex-cbt-owned; fi
    if [ -n "$EXTRA" ]; then echo "$EXTRA"; fi
    echo;;
checkpoint-dumpxml) printf '<domaincheckpoint><name>%s</name><domain><uuid>%s</uuid><devices><disk device="disk" type="file"><source file="/images/disk.qcow2"/><target dev="vda"/></disk></devices></domain><disks><disk name="vda" checkpoint="bitmap" bitmap="%s"/></disks></domaincheckpoint>' "$5" "$4" "$5";;
checkpoint-delete)
    if [ -n "$REFUSAL" ] && [ "$6" != --metadata ]; then echo "$REFUSAL" >&2; exit 1; fi
    echo "$*" >> "$DELETED";;
*) exit 2;; esac`)
			err := e.RetireBackupCheckpoints(t.Context(), vmID)
			if tc.refusal != "" && !tc.metadata {
				if err == nil || !strings.Contains(err.Error(), "state change lock") || fileExists(deleted) || !fileExists(e.checkpointJournal(vmID)) {
					t.Fatalf("another failure was not reported as is: %v", err)
				}
				return
			}
			if tc.extra != "" {
				if !errors.Is(err, errUnownedCheckpoint) || fileExists(deleted) || !fileExists(e.checkpointJournal(vmID)) {
					t.Fatalf("mixed checkpoint inventory changed or accepted: %v", err)
				}
				return
			}
			if err != nil || fileExists(e.checkpointJournal(vmID)) {
				t.Fatalf("retirement left a journal or failed: %v", err)
			}
			if err := e.RetireBackupCheckpoints(t.Context(), vmID); err != nil {
				t.Fatal(err)
			}
			want := "--connect qemu:///system checkpoint-delete " + vmID + " nex-cbt-owned"
			if tc.metadata {
				want += " --metadata"
			}
			if got, err := os.ReadFile(deleted); err != nil || strings.TrimSpace(string(got)) != want {
				t.Fatalf("deleted %q, want %q: %v", got, want, err)
			}
		})
	}
}

func TestHeldRegionsIncludeZeroesAndExcludeInheritedBlocks(t *testing.T) {
	requireQemuNBD(t)
	base := filepath.Join(t.TempDir(), "base.qcow2")
	overlay := base + ".overlay"
	qemuTool(t, "", "qemu-img", "create", "-q", "-f", "qcow2", base, "1M")
	qemuTool(t, "", "qemu-io", "-c", "write -P 7 0 1M", base)
	qemuTool(t, "", "qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", base, overlay)
	qemuTool(t, "", "qemu-io", "-c", "write -P 8 64k 64k", "-c", "write -z 256k 64k", overlay)
	if err := os.Remove(base); err != nil {
		t.Fatal(err)
	}
	got, err := heldRegions(t.Context(), overlay, BackupDiskSource{Bytes: 1 << 20})
	want := []BackupRegion{{64 << 10, 64 << 10}, {256 << 10, 64 << 10}}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("layer holds %v, want %v: %v", got, want, err)
	}
}

func TestHeldRegionsRefuseIncompleteMaps(t *testing.T) {
	for _, row := range []string{
		`[]`,
		`[{"start":0,"length":1048576}]`,
		`[{"start":65536,"length":983040,"present":true}]`,
		`[{"start":0,"length":65536,"present":false}]`,
		`[{"start":0,"length":1114112,"present":true}]`,
	} {
		fakeCommand(t, "qemu-img", `echo '`+row+`'`)
		if got, err := heldRegions(t.Context(), "layer", BackupDiskSource{Bytes: 1 << 20}); err == nil {
			t.Fatalf("%s accepted as %v", row, got)
		}
	}
}
