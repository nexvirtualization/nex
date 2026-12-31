// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestSnapshotGrowthRequiresIsolatedWritableENOSPC(t *testing.T) {
	const noSpace = `{"io-status":"nospace","inserted":{"file":"/dev/vg/head","drv":"qcow2","ro":false,"image":{"virtual-size":1073741824}}}`
	const second = `{"io-status":"nospace","inserted":{"file":"/dev/vg/second","drv":"qcow2","ro":false,"image":{"virtual-size":1073741824}}}`
	for _, tc := range []struct {
		name, report string
		want         []string
	}{
		{"one failure", `[` + noSpace + `,{"io-status":"ok"}]`, []string{"/dev/vg/head"}},
		{"two failed disks", `[` + noSpace + `,` + second + `]`, []string{"/dev/vg/head", "/dev/vg/second"}},
		{"healthy", `[{"io-status":"ok"}]`, nil},
		{"generic error", `[{"io-status":"failed"}]`, nil},
		{"mixed errors", `[` + noSpace + `,{"io-status":"failed"}]`, nil},
		{"one head on two disks", `[` + noSpace + `,` + noSpace + `]`, nil},
		{"missing flags", `[{"io-status":"nospace","inserted":{"file":"/dev/vg/head","drv":"qcow2","image":{"virtual-size":1073741824}}}]`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var blocks []snapshotGrowthBlock
			if err := json.Unmarshal([]byte(tc.report), &blocks); err != nil {
				t.Fatal(err)
			}
			heads, err := snapshotGrowthFailedHeads(blocks)
			var files []string
			for _, head := range heads {
				files = append(files, head.File)
			}
			if (tc.want != nil) != (err == nil) || !slices.Equal(files, tc.want) {
				t.Fatalf("heads = %v, error = %v", files, err)
			}
		})
	}
}

func TestSnapshotGrowthLVRequiresExplicitOptInAndExclusiveSanlock(t *testing.T) {
	for _, tc := range []struct {
		report string
		tagged bool
		fail   bool
	}{
		{"lv-id|1024|1|1|linear|sanlock|other,nex-snapshot-growable", true, false},
		{"lv-id|1024|1|1|linear|sanlock|", false, false},
		{"lv-id|1024|1|0|linear|sanlock|nex-snapshot-growable", false, true},
		{"lv-id|1024|0|1|linear|sanlock|nex-snapshot-growable", false, true},
		{"lv-id|1024|1||linear|sanlock|nex-snapshot-growable", false, true},
		{"lv-id|1024|1|1|linear||nex-snapshot-growable", false, true},
		{"lv-id|1024|1|1|thin|sanlock|nex-snapshot-growable", false, true},
		{"lv-id|unknown|1|1|linear|sanlock|nex-snapshot-growable", false, true},
		{"lv-id|1024|1|1|linear|sanlock|nex-snapshot-growable\nsecond-row", false, true},
	} {
		lv, err := parseSnapshotGrowthLV(tc.report)
		if lv.Tagged != tc.tagged || (err != nil) != tc.fail || tc.tagged && (lv.Bytes != 1024 || lv.UUID != "lv-id") {
			t.Errorf("%q: LV = %+v, error = %v", tc.report, lv, err)
		}
	}
}

func TestSnapshotGrowthRepeatedENOSPC(t *testing.T) {
	const gib = 1 << 30
	const extent = 4 << 20
	binding := snapshotGrowthIntent{
		Boot: "boot", Runtime: "1:12", Domain: "3", Target: "vda", Path: "/dev/vg/head",
		LV: "lv-id", Revision: 1, Full: 200*gib + extent,
	}
	for _, sizes := range [][2]uint64{
		{3 * gib, 5 * gib}, {5 * gib, 7 * gib},
		{200 * gib, binding.Full}, {binding.Full, 0},
	} {
		binding.Before = sizes[0]
		got, err := binding.plan(nil, extent)
		if err != nil || got.Before != sizes[0] || got.After != sizes[1] {
			t.Fatalf("LV at %d: plan = %+v, error = %v", sizes[0], got, err)
		}
	}
}

func TestSnapshotGrowthReplaysInterruptedExtension(t *testing.T) {
	const gib = 1 << 30
	const extent = 4 << 20
	saved := snapshotGrowthIntent{
		Boot: "boot", Runtime: "1:12", Domain: "3", Target: "vda", Path: "/dev/vg/head",
		LV: "lv-id", Revision: 1, Before: 3 * gib, After: 5 * gib, Full: 200 * gib,
	}
	data, err := json.Marshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	for _, bytes := range []uint64{saved.Before, saved.After} {
		current := saved
		current.Before, current.After = bytes, 0
		got, err := current.plan(data, extent)
		if err != nil || got != saved {
			t.Fatalf("LV at %d: replay = %+v, error = %v", bytes, got, err)
		}
	}
	current := saved
	current.Before, current.After = 4*gib, 0
	if _, err := current.plan(data, extent); err == nil {
		t.Fatal("accepted size outside receipt endpoints")
	}
	current.Before, current.Runtime = saved.After, "1:13"
	if got, err := current.plan(data, extent); err != nil || got.Before != 5*gib || got.After != 7*gib {
		t.Fatalf("reused stale runtime receipt: %+v, error = %v", got, err)
	}
}

func TestSnapshotGrowthRejectsOversizedReceipt(t *testing.T) {
	const gib = 1 << 30
	current := snapshotGrowthIntent{Runtime: "1:12", Before: 3 * gib, Full: 200 * gib}
	saved := current
	saved.After = 6 * gib
	data, err := json.Marshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := current.plan(data, 4<<20); err == nil {
		t.Fatal("accepted a receipt that exceeds one growth increment")
	}
	saved.After = 0
	data, err = json.Marshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	current.Before = current.Full
	if _, err := current.plan(data, 4<<20); err == nil {
		t.Fatal("accepted a receipt with no authorized target")
	}
}

func TestSnapshotGrowthFullBytesRoundsMeasuredCapacity(t *testing.T) {
	fakeCommand(t, "qemu-img", `printf '{"fully-allocated":4097}'`)
	oldRun := nativeRun
	t.Cleanup(func() { nativeRun = oldRun })
	nativeRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name != "vgs" || args[len(args)-1] != "vg-example" {
			t.Fatalf("unexpected command %s %v", name, args)
		}
		return []byte("4096\n"), nil
	}
	ctx := context.Background()
	if got, extent, err := lvmFullImageReserve(ctx, "vg-example", 2048); err != nil || got != 8192 || extent != 4096 {
		t.Fatalf("capacity = %d, error = %v", got, err)
	}
	if _, _, err := lvmFullImageReserve(ctx, "vg-example", 0); err == nil {
		t.Fatal("accepted missing virtual size")
	}
	fakeCommand(t, "qemu-img", `printf '{"fully-allocated":18446744073709551615}'`)
	if _, _, err := lvmFullImageReserve(ctx, "vg-example", math.MaxUint64); err == nil {
		t.Fatal("accepted overflowing extent rounding")
	}
}

func TestSnapshotGrowthSkipsOperatorPause(t *testing.T) {
	fakeCommand(t, "virsh", `if [ "$3" = domstate ]; then printf 'paused (user)\n'; else exit 1; fi`)
	vm := protocol.VMCreateSpec{ID: "3d05a2de-6458-4b5e-962a-28232d05ee34", HostID: "host", ClusterID: "cluster"}
	js := []managedJournal{{
		Command: protocol.Command{Kind: "vm-create", VM: &vm},
		Result:  protocol.Result{Status: "succeeded"},
	}}
	got, err := snapshotGrowthObserve(context.Background(), js, vm)
	if err != nil || got.Path != "" {
		t.Fatalf("operator pause returned binding %+v, error %v", got, err)
	}
}

func TestSnapshotGrowthBindsFailedHeadToManagedSnapshot(t *testing.T) {
	const vg = "nex_0123456789abcdef0123456789abcdef"
	const snapshot = "operation-example"
	vm := protocol.VMCreateSpec{
		ID: "3d05a2de-6458-4b5e-962a-28232d05ee34", HostID: "host", ClusterID: "cluster",
		Disks: []protocol.VMDisk{{StorageID: "repository", SizeGiB: 4}},
	}
	path, err := snapshotOverlayPath("/dev/"+vg, vm.ID, snapshot, "vda")
	if err != nil {
		t.Fatal(err)
	}
	storage := protocol.StorageRegistration{
		ID: "repository", Kind: protocol.StorageKindISCSI,
		Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: vg}},
	}
	success := protocol.Result{Status: "succeeded"}
	js := []managedJournal{
		{Command: protocol.Command{Kind: "storage-register", Storage: &storage}, Result: success},
		{Command: protocol.Command{Kind: "vm-create", VM: &vm}, Result: success,
			Targets: []string{"vda"}, Disks: []string{path}, MediaTarget: "sda"},
		{Command: protocol.Command{OperationID: snapshot, Kind: "snapshot-create", VM: &vm}, Result: success,
			RecoverySettled: true, Snapshot: &managedSnapshotRecord{
				GrowableVolumes: true,
				ExpectedAfter: managedSnapshotObservation{Disks: []managedSnapshotDiskObservation{
					{Target: "vda", Source: path, StorageID: storage.ID},
				}},
			}},
	}
	t.Setenv("NEX_TEST_GROWTH_HEAD", path)
	t.Setenv("NEX_TEST_GROWTH_VM", vm.ID)
	t.Setenv("NEX_TEST_GROWTH_LIVE_HEAD", path)
	fakeCommand(t, "virsh", `
case "$3" in
  domstate) printf 'paused (I/O error)\n';;
  qemu-monitor-command)
    case "$5" in
      *query-status*) printf '{"return":{"status":"io-error"}}';;
      *query-block*) printf '{"return":[%s{"io-status":"nospace","inserted":{"file":"%s","drv":"qcow2","ro":false,"image":{"virtual-size":4294967296}}}]}' "$NEX_TEST_GROWTH_OTHER" "$NEX_TEST_GROWTH_HEAD";;
      *query-jobs*) printf '{"return":[]}';;
      *) exit 1;;
    esac;;
  dumpxml)
    printf '<domain id="6"><uuid>%s</uuid><devices><disk type="block" device="disk"><driver type="qcow2" error_policy="stop"/><source dev="%s"/><target dev="vda"/></disk></devices></domain>' "$NEX_TEST_GROWTH_VM" "$NEX_TEST_GROWTH_LIVE_HEAD";;
  domjobinfo) printf 'Job type: None\n';;
  *) exit 1;;
esac`)
	ctx := context.Background()
	got, err := snapshotGrowthObserve(ctx, js, vm)
	if err != nil || got.Path != path || got.Domain != "6" || got.Virtual != 4<<30 || got.Target != "vda" {
		t.Fatalf("binding = %+v, error = %v", got, err)
	}
	// ENOSPC on a second disk must not prevent growth of this one.
	t.Setenv("NEX_TEST_GROWTH_OTHER", `{"io-status":"nospace","inserted":{"file":"/dev/vg/other","drv":"qcow2","ro":false,"image":{"virtual-size":4294967296}}},`)
	if got, err := snapshotGrowthObserve(ctx, js, vm); err != nil || got.Path != path {
		t.Fatalf("paused on two disks: binding = %+v, error = %v", got, err)
	}
	t.Setenv("NEX_TEST_GROWTH_OTHER", "")
	t.Setenv("NEX_TEST_GROWTH_LIVE_HEAD", path+"-different")
	if got, err := snapshotGrowthObserve(ctx, js, vm); err == nil || got.Path != "" {
		t.Fatalf("accepted a different live head: %+v, error = %v", got, err)
	}
	js[2].Snapshot.GrowableVolumes = false
	if got, err := snapshotGrowthObserve(ctx, js, vm); err != nil || got.Path != "" {
		t.Fatalf("accepted an ordinary snapshot: %+v, error = %v", got, err)
	}
	other := vm
	other.HostID = "other-host"
	if got, err := snapshotGrowthObserve(ctx, js, other); err == nil || got.Path != "" {
		t.Fatalf("accepted a different owner: %+v, error = %v", got, err)
	}
}

func TestSnapshotGrowthRequiresKernelAndQEMUCapacity(t *testing.T) {
	const path = "/dev/vg/head"
	fakeCommand(t, "virsh", `
[ "$3" = qemu-monitor-command ] || exit 1
printf '{"return":[{"file":"/dev/vg/head","drv":"host_device","ro":false,"image":{"virtual-size":%s}}]}' "$NEX_TEST_GROWTH_QEMU_BYTES"
`)
	oldRun := nativeRun
	t.Cleanup(func() { nativeRun = oldRun })
	kernel := "4096"
	nativeRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name != "blockdev" || len(args) != 2 || args[0] != "--getsize64" || args[1] != path {
			t.Fatalf("unexpected command %s %v", name, args)
		}
		return []byte(kernel), nil
	}
	ctx := context.Background()
	t.Setenv("NEX_TEST_GROWTH_QEMU_BYTES", "2048")
	if err := snapshotGrowthCapacityVisible(ctx, "vm", path, 4096, 4096); err == nil {
		t.Fatal("accepted a stale QEMU capacity")
	}
	if err := snapshotGrowthCapacityVisible(ctx, "vm", path, 4096, 2048); err != nil {
		t.Fatalf("refused the cached pre-extension QEMU capacity: %v", err)
	}
	t.Setenv("NEX_TEST_GROWTH_QEMU_BYTES", "4096")
	kernel = "2048"
	if err := snapshotGrowthCapacityVisible(ctx, "vm", path, 4096, 4096); err == nil {
		t.Fatal("accepted a stale device mapper capacity")
	}
	kernel = "4096"
	if err := snapshotGrowthCapacityVisible(ctx, "vm", path, 4096, 4096); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotGrowthFailedExtensionRetiresOnlyUnchangedReceipt(t *testing.T) {
	const path = "/dev/vg/head"
	fakeCommand(t, "virsh", `
[ "$3" = qemu-monitor-command ] || exit 1
case "$5" in *query-named-block-nodes*) ;; *) exit 1;; esac
printf '{"return":[{"file":"/dev/vg/head","drv":"host_device","ro":false,"image":{"virtual-size":%s}}]}' "$NEX_TEST_GROWTH_QEMU_BYTES"
`)
	oldRun := nativeRun
	t.Cleanup(func() { nativeRun = oldRun })
	for _, tc := range []struct {
		name, kernel, qemu string
		bindingChanged     bool
		released           bool
	}{
		{"unchanged", "4096", "4096", false, true},
		{"binding changed", "4096", "4096", true, false},
		{"kernel grew", "8192", "4096", false, false},
		{"QEMU grew", "4096", "8192", false, false},
		{"QEMU unreadable", "4096", "", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("NEX_TEST_GROWTH_QEMU_BYTES", tc.qemu)
			nativeRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name != "blockdev" || len(args) != 2 || args[0] != "--getsize64" || args[1] != path {
					t.Fatalf("unexpected command %s %v", name, args)
				}
				return []byte(tc.kernel), nil
			}
			receipt := filepath.Join(t.TempDir(), "growth.intent")
			if err := atomicWrite(receipt, []byte("{}")); err != nil {
				t.Fatal(err)
			}
			intent := snapshotGrowthIntent{Path: path, Before: 4096, After: 8192}
			outcome, err := settleUnappliedSnapshotGrowth(context.Background(), "vm", receipt, intent, func() error {
				if tc.bindingChanged {
					return errors.New("LV or writer changed")
				}
				return nil
			})
			_, statErr := os.Stat(receipt)
			if tc.released && (outcome != SnapshotGrowthWaiting || err != nil || !errors.Is(statErr, os.ErrNotExist)) ||
				!tc.released && (outcome != SnapshotGrowthUncertain || err == nil || statErr != nil) {
				t.Fatalf("settlement outcome = %v, error = %v, receipt lookup = %v", outcome, err, statErr)
			}
		})
	}
}

func TestSnapshotGrowthRefreshesInterruptedMappingBeforeResume(t *testing.T) {
	const vg = "nex_0123456789abcdef0123456789abcdef"
	const volume = "nex-3d05a2de-6458-4b5e-962a-28232d05ee34-disk0"
	const path = "/dev/" + vg + "/" + volume
	receipt := filepath.Join(t.TempDir(), "growth.intent")
	if err := os.WriteFile(receipt, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEX_TEST_GROWTH_RECEIPT", receipt)
	t.Setenv("NEX_TEST_GROWTH_HEAD", path)
	fakeCommand(t, "virsh", `
case "$3" in
  qemu-monitor-command)
    case "$5" in *query-named-block-nodes*) ;; *) exit 1;; esac
    printf '{"return":[{"file":"%s","drv":"host_device","ro":false,"image":{"virtual-size":4096}}]}' "$NEX_TEST_GROWTH_HEAD";;
  resume) [ -f "$NEX_TEST_GROWTH_RECEIPT" ] && [ "$NEX_TEST_GROWTH_RESUME" = yes ];;
  *) exit 1;;
esac`)
	oldRun := nativeRun
	t.Cleanup(func() { nativeRun = oldRun })
	kernel := "4096"
	confirmed := 0
	nativeRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch name {
		case "blockdev":
			return []byte(kernel), nil
		case "lvchange":
			if confirmed != 1 || len(args) != 2 || args[0] != "--refresh" || args[1] != vg+"/"+volume {
				t.Fatalf("unexpected refresh: %v, confirmations = %d", args, confirmed)
			}
			kernel = "8192"
			return nil, nil
		default:
			t.Fatalf("unexpected command %s %v", name, args)
			return nil, nil
		}
	}
	intent := snapshotGrowthIntent{Path: path, Before: 4096, After: 8192, Full: 8192}
	confirm := func() error {
		confirmed++
		return nil
	}
	if err := resumeSnapshotGrowth(context.Background(), "vm", receipt, intent, confirm); err == nil || confirmed != 2 {
		t.Fatalf("interrupted resume error = %v, confirmations = %d", err, confirmed)
	}
	if _, err := os.Stat(receipt); err != nil {
		t.Fatalf("interrupted resume lost its receipt: %v", err)
	}
	t.Setenv("NEX_TEST_GROWTH_RESUME", "yes")
	if err := resumeSnapshotGrowth(context.Background(), "vm", receipt, intent, confirm); err != nil || confirmed != 3 {
		t.Fatalf("retry resume error = %v, confirmations = %d", err, confirmed)
	}
	if _, err := os.Stat(receipt); !os.IsNotExist(err) {
		t.Fatalf("acknowledged resume did not retire receipt: %v", err)
	}
}

func TestSnapshotGrowthSettlementRequiresWriterOrResumeEvidence(t *testing.T) {
	runtime, err := snapshotGrowthProcessIdentity(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEX_TEST_GROWTH_PID", strconv.Itoa(os.Getpid()))
	fakeCommand(t, "virsh", `
case "$5" in
  *query-block*) printf '{"return":%s}' "$NEX_TEST_GROWTH_BLOCKS";;
  *query-status*) printf '{"return":{"status":"%s"}}' "$NEX_TEST_GROWTH_STATUS";;
  *query-cpus-fast*) printf '{"return":[{"cpu-index":0,"thread-id":%s}]}' "$NEX_TEST_GROWTH_PID";;
  *query-named-block-nodes*) printf '{"return":[{"file":"/dev/vg/head","drv":"host_device","ro":false,"image":{"virtual-size":4096}}]}';;
  *) exit 1;;
esac`)
	oldRun := nativeRun
	t.Cleanup(func() { nativeRun = oldRun })
	kernel := "4096"
	nativeRun = func(_ context.Context, name string, _ ...string) ([]byte, error) {
		if name != "blockdev" {
			t.Fatalf("unexpected command %s", name)
		}
		return []byte(kernel), nil
	}
	ctx := context.Background()
	intent := snapshotGrowthIntent{Boot: "boot", Writer: runtime, Runtime: runtime, Path: "/dev/vg/head", Before: 4096, After: 8192}
	t.Setenv("NEX_TEST_GROWTH_STATUS", "io-error")
	t.Setenv("NEX_TEST_GROWTH_BLOCKS", "[]")
	if outcome, err := observeSnapshotGrowthSettlement(ctx, "vm", "boot", intent); err != nil || outcome != SnapshotGrowthUncertain {
		t.Fatalf("paused writer settled: %v, %v", outcome, err)
	}
	t.Setenv("NEX_TEST_GROWTH_STATUS", "running")
	if outcome, err := observeSnapshotGrowthSettlement(ctx, "vm", "boot", intent); err == nil || outcome != SnapshotGrowthUncertain {
		t.Fatalf("running writer without extended capacity settled: %v, %v", outcome, err)
	}
	kernel = "8192"
	if outcome, err := observeSnapshotGrowthSettlement(ctx, "vm", "boot", intent); err != nil || outcome != SnapshotGrowthSettled {
		t.Fatalf("confirmed resumed writer did not settle: %v, %v", outcome, err)
	}
	t.Setenv("NEX_TEST_GROWTH_STATUS", "io-error")
	t.Setenv("NEX_TEST_GROWTH_BLOCKS", `[{"io-status":"ok","inserted":{"file":"/dev/vg/head","drv":"qcow2","ro":false}},{"io-status":"nospace","inserted":{"file":"/dev/vg/second","drv":"qcow2","ro":false,"image":{"virtual-size":16384}}}]`)
	if outcome, err := observeSnapshotGrowthSettlement(ctx, "vm", "boot", intent); err != nil || outcome != SnapshotGrowthSettled {
		t.Fatalf("lost resume followed by ENOSPC on second disk did not settle previous head: %v, %v", outcome, err)
	}
	if outcome, err := observeSnapshotGrowthSettlement(ctx, "vm", "next-boot", intent); err != nil || outcome != SnapshotGrowthWriterGone {
		t.Fatalf("a writer from the previous boot was not retired: %v, %v", outcome, err)
	}
}

func TestSnapshotGrowthReconcilesPendingVMOutsidePausedList(t *testing.T) {
	const id = "3d05a2de-6458-4b5e-962a-28232d05ee34"
	dir := t.TempDir()
	intentPath := filepath.Join(dir, "snapshot-growth-"+id+".intent")
	data, err := json.Marshal(snapshotGrowthIntent{Boot: "previous-boot", Runtime: "1:12", Before: 4096, After: 8192})
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicWrite(intentPath, data); err != nil {
		t.Fatal(err)
	}
	fakeCommand(t, "virsh", `[ "$3" = list ] && [ "$5" = --state-paused ]`)
	engine := NewManaged(dir)
	for _, want := range []SnapshotGrowthOutcome{SnapshotGrowthWriterGone, SnapshotGrowthWaiting} {
		var outcomes []SnapshotGrowthOutcome
		err := engine.ReconcileSnapshotVolumeGrowth(context.Background(), []string{id}, func(string) (protocol.VMCreateSpec, bool) {
			t.Fatal("settlement should not acquire a new grant")
			return protocol.VMCreateSpec{}, false
		}, func(vmID string, outcome SnapshotGrowthOutcome) {
			if vmID != id {
				t.Fatalf("outcome reported for VM %s", vmID)
			}
			outcomes = append(outcomes, outcome)
		})
		if err != nil || len(outcomes) != 1 || outcomes[0] != want {
			t.Fatalf("pending VM outcome = %v, want %v, error = %v", outcomes, want, err)
		}
	}
}

func TestSnapshotGrowthTimeoutGivesBothPendingWritersATurn(t *testing.T) {
	const first = "3d05a2de-6458-4b5e-962a-28232d05ee34"
	const second = "8e769949-7b82-49cd-8fa2-903f734ec264"
	engine := NewManaged(t.TempDir())
	boot, err := readKernelBootID()
	if err != nil {
		t.Fatal(err)
	}
	writer, err := snapshotGrowthProcessIdentity(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	intent, err := json.Marshal(snapshotGrowthIntent{Boot: boot, Writer: writer, Runtime: writer, Before: 4096, After: 8192})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{first, second} {
		if err := atomicWrite(filepath.Join(engine.stateDir, "snapshot-growth-"+id+".intent"), intent); err != nil {
			t.Fatal(err)
		}
	}
	fakeCommand(t, "virsh", `
case "$3" in
  list) exit 0;;
  qemu-monitor-command) exec /bin/sleep 10;;
  *) exit 1;;
esac`)
	reconcile := engine.SnapshotGrowthReconciler()
	for _, want := range []string{first, second, first} {
		ctx, cancel := context.WithTimeout(context.Background(), 180*time.Millisecond)
		var visited []string
		err := reconcile(ctx, nil, []string{first, second}, func(string) (protocol.VMCreateSpec, bool) {
			t.Fatal("a timed-out observation must not authorize native work")
			return protocol.VMCreateSpec{}, false
		}, func(id string, outcome SnapshotGrowthOutcome) {
			visited = append(visited, id)
			if outcome != SnapshotGrowthUncertain {
				t.Fatalf("writer %s lost its fence: %v", id, outcome)
			}
		})
		expired := ctx.Err()
		cancel()
		if err == nil || expired != context.DeadlineExceeded || !slices.Equal(visited, []string{want}) {
			t.Fatalf("pass for %s visited %v, context %v, error %v", want, visited, expired, err)
		}
	}
}

func TestSnapshotGrowthStartWitnessSurvivesAgentDeathBeforeNativeReturn(t *testing.T) {
	switch os.Getenv("NEX_TEST_START_ROLE") {
	case "agent":
		// TestMain prepends its deny-by-default virsh stub in each subprocess.
		t.Setenv("PATH", os.Getenv("NEX_TEST_START_PATH"))
		state := os.Getenv("NEX_TEST_START_STATE")
		managedMeminfo = filepath.Join(state, "meminfo")
		if err := os.WriteFile(managedMeminfo, []byte("MemAvailable: 8388608 kB\n"), 0600); err != nil {
			t.Fatal(err)
		}
		engine := NewManaged(filepath.Join(state, JournalDir))
		vm, err := engine.VMDefinition(os.Getenv("NEX_TEST_GROWTH_VM"))
		if err != nil {
			t.Fatal(err)
		}
		if err := engine.powerVM(context.Background(), protocol.VMPowerRequest{Action: "start", VMID: vm.ID}, &vm); err != nil {
			t.Fatal(err)
		}
		t.Fatal("agent received the native result before the injected death")
	case "native":
		state := os.Getenv("NEX_TEST_START_STATE")
		id, raw := os.Getenv("NEX_TEST_GROWTH_VM"), os.Getenv("NEX_TEST_GROWTH_XML")
		js, err := NewManaged(filepath.Join(state, JournalDir)).journals()
		if err != nil {
			t.Fatal(err)
		}
		if err := prepareSnapshotStart(state, []byte(raw), id, true, js); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(state, "prepare-done"), nil, 0600); err != nil {
			t.Fatal(err)
		}
		waitForSnapshotStartFile(t, filepath.Join(state, "agent-dead"))
		if err := observeStorageGuardStarted(state, state, "compact-guest", strings.NewReader(raw)); err == nil {
			t.Fatal("expected the injected status read failure in the started hook")
		}
		if err := os.WriteFile(filepath.Join(state, "started-done"), nil, 0600); err != nil {
			t.Fatal(err)
		}
		return
	}
	state := t.TempDir()
	engine := NewManaged(filepath.Join(state, JournalDir))
	if err := os.Mkdir(engine.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	vm := managedTestVM()
	storage := sharedLVMTestRegistration()
	storage.ID, storage.ClusterID, storage.HostID = vm.Disks[0].StorageID, vm.ClusterID, vm.HostID
	applied := storage
	applied.Path = "/dev/" + testVolumeGroup
	const snap = "compact-snapshot"
	command, snapshot, reservation := managedRecoveryEntryForTest(vm, snap)
	target := snapshot.ExpectedAfter.Disks[0].Target
	head, err := snapshotOverlayPath(applied.Path, vm.ID, snap, target)
	if err != nil {
		t.Fatal(err)
	}
	snapshot.GrowableVolumes = true
	disk := &snapshot.ExpectedAfter.Disks[0]
	disk.Source, disk.Layers[0] = head, head
	reservation.IntentSHA256, err = managedSnapshotIntentDigest(command, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	const operation = "start-with-lost-master-ack"
	const name = "compact-guest"
	const domainID = 6
	const permit = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	raw := fmt.Sprintf(`<domain type="kvm" id="%d"><name>%s</name><uuid>%s</uuid><memory unit="KiB">1048576</memory><currentMemory unit="KiB">1048576</currentMemory><devices><disk type="block" device="disk"><driver type="qcow2" error_policy="stop"/><source dev="%s"/><target dev="%s"/></disk><channel type="unix"><target type="virtio" name="org.qemu.guest_agent.0" state="disconnected"/></channel><graphics type="vnc"><listen type="socket"/></graphics></devices></domain>`, domainID, name, vm.ID, head, target)
	for _, journal := range []managedJournal{
		{Command: protocol.Command{OperationID: "register", Kind: "storage-register", Storage: &storage}, Result: protocol.Result{OperationID: "register", Status: "succeeded"}, AppliedStorage: &applied},
		{Command: protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, Result: protocol.Result{OperationID: "create", Status: "succeeded"}, Disks: []string{head}, Targets: []string{target}, Domain: []byte(raw)},
		{Command: command, Result: protocol.Result{OperationID: snap, Status: "succeeded"}, RecoverySettled: true, RecoveryReservation: &reservation,
			RecoveryStage: "completed", RecoveryOutcome: "completed", Snapshot: &snapshot},
	} {
		if err := engine.save(journal); err != nil {
			t.Fatal(err)
		}
	}
	js, err := engine.journals()
	if err != nil {
		t.Fatal(err)
	}

	statusPath := filepath.Join(state, name+".xml")
	setNativeStatus := func(pid int, raw string) {
		t.Helper()
		status := fmt.Sprintf(`<domstatus state="running" reason="booted" pid="%d">%s</domstatus>`, pid, raw)
		if err := os.WriteFile(statusPath, []byte(status), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("NEX_TEST_GROWTH_PAUSE", "shut off")
	t.Setenv("NEX_TEST_GROWTH_HEAD", head)
	t.Setenv("NEX_TEST_GROWTH_VM", vm.ID)
	t.Setenv("NEX_TEST_GROWTH_XML", raw)
	t.Setenv("NEX_TEST_START_STATE", state)
	t.Setenv("NEX_TEST_START_BINARY", os.Args[0])
	fakeCommand(t, "virsh", `
case "$3" in
  start) NEX_TEST_START_ROLE=native exec "$NEX_TEST_START_BINARY" -test.run='^TestSnapshotGrowthStartWitnessSurvivesAgentDeathBeforeNativeReturn$';;
  domstate) printf '%s\n' "$NEX_TEST_GROWTH_PAUSE";;
  domjobinfo) printf 'Job type: None\n';;
  dumpxml) printf '%s\n' "$NEX_TEST_GROWTH_XML";;
  qemu-monitor-command)
    case "$5" in
      *query-cpus-fast*) printf '{"return":[{"cpu-index":0,"thread-id":%s}]}' "$NEX_TEST_GROWTH_PID";;
      *query-status*) printf '{"return":{"status":"io-error"}}';;
      *query-jobs*) printf '{"return":[]}';;
      *query-block*) printf '{"return":[{"io-status":"nospace","inserted":{"file":"%s","drv":"qcow2","ro":false,"image":{"virtual-size":21474836480}}}]}' "$NEX_TEST_GROWTH_HEAD";;
      *) exit 1;;
    esac;;
  *) exit 1;;
esac`)
	t.Setenv("NEX_TEST_START_PATH", os.Getenv("PATH"))
	started := func(raw string) error {
		return observeStorageGuardStarted(state, state, name, strings.NewReader(raw))
	}
	prepare := func(raw string) error { return prepareSnapshotStart(state, []byte(raw), vm.ID, true, js) }
	publish := func(spec protocol.VMCreateSpec, epoch uint64, op string) {
		t.Helper()
		if err := WriteBoundClusterVMStartPermitAdmission(state, spec, epoch, permit, op); err != nil {
			t.Fatal(err)
		}
	}
	read := func() snapshotStartWriter {
		t.Helper()
		var witness snapshotStartWriter
		data, err := os.ReadFile(snapshotStartWriterPath(state, vm.ID))
		if !errors.Is(err, os.ErrNotExist) && (err != nil || json.Unmarshal(data, &witness) != nil) {
			t.Fatalf("read witness: %s, %v", data, err)
		}
		return witness
	}
	evidence := func() *SnapshotGrowthStart {
		restarted := NewManaged(filepath.Join(state, JournalDir))
		return restarted.pausedSnapshotStartEvidence(context.Background(), vm.ID, vm.ClusterID, vm.HostID, state)
	}
	// Ordinary shared starts still require exactly one permit and leave no proof.
	if err := WriteClusterVMStartPermitAdmission(state, vm.ClusterID, vm.HostID, vm.ID, 5, permit); err != nil {
		t.Fatal(err)
	}
	setNativeStatus(os.Getpid(), raw)
	if err := prepare(raw); err != nil {
		t.Fatal(err)
	}
	if err := started(raw); err != nil || read().Writer != "" {
		t.Fatalf("unbound start produced writer proof: %v", err)
	}
	if err := prepare(raw); err == nil {
		t.Fatal("ordinary retry reused a consumed permit")
	}
	// Stale spec and missing effects cannot create proof for the newly admitted operation.
	stale := vm
	stale.Revision++
	publish(stale, 6, operation)
	if err := prepare(raw); err != nil || read().OperationID != "" {
		t.Fatalf("stale definition produced a witness: %v", err)
	}
	publish(vm, 6, operation)
	staleNative := strings.Replace(raw, "1048576", "2097152", 1)
	if err := prepare(staleNative); err != nil || read().OperationID != "" {
		t.Fatalf("stale definition at launch produced a witness: %v", err)
	}
	publish(vm, 6, "test-negative-controls")
	if err := started(raw); err != nil || read().OperationID != "" {
		t.Fatalf("unconsumed admission produced a witness: %v", err)
	}
	if err := prepare(raw); err != nil {
		t.Fatal(err)
	}
	wrongDomain := strings.Replace(raw, `id="6"`, `id="7"`, 1)
	if err := started(wrongDomain); err != nil || read().Writer != "" {
		t.Fatalf("different launch produced writer evidence: %v", err)
	}
	setNativeStatus(os.Getpid(), wrongDomain)
	if err := started(raw); err == nil || read().Writer != "" {
		t.Fatalf("stale libvirt status produced writer proof: %v", err)
	}
	if err := os.Remove(statusPath); err != nil {
		t.Fatal(err)
	}
	if err := started(raw); err == nil || read().Writer != "" {
		t.Fatalf("missing native effects produced writer proof: %v", err)
	}
	// Admit the operation under test once. Recovery must use this consumed permit.
	if err := WriteBoundClusterVMStartPermitAdmission(state, vm, 7, strings.Repeat("b", 64), operation); err != nil {
		t.Fatal(err)
	}
	agent := exec.Command(os.Args[0], "-test.run=^TestSnapshotGrowthStartWitnessSurvivesAgentDeathBeforeNativeReturn$")
	agent.Env = append(os.Environ(), "NEX_TEST_START_ROLE=agent")
	log, err := os.Create(filepath.Join(state, "native.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	agent.Stdout, agent.Stderr = log, log
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	defer agent.Process.Kill()
	waitForSnapshotStartFile(t, filepath.Join(state, "prepare-done"))
	witness := read()
	digest, _, err := rehomedSpecDigests(vm)
	boot, bootErr := readKernelBootID()
	if err != nil || bootErr != nil || witness.OperationID != operation || witness.Epoch != 7 ||
		witness.Boot != boot || witness.SpecSHA256 != digest || witness.Writer != "" {
		t.Fatalf("prelaunch binding = %+v, expected operation, epoch, boot and definition before QEMU exists", witness)
	}
	if err := agent.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	var reset *exec.ExitError
	if err := agent.Wait(); !errors.As(err, &reset) || reset.ExitCode() != -1 {
		t.Fatalf("agent did not die while awaiting virsh: %v", err)
	}
	writer := exec.Command("/bin/sleep", "60")
	if err := writer.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = writer.Process.Kill(); _ = writer.Wait() })
	t.Setenv("NEX_TEST_GROWTH_PID", strconv.Itoa(writer.Process.Pid))
	if err := os.WriteFile(filepath.Join(state, "agent-dead"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	waitForSnapshotStartFile(t, filepath.Join(state, "started-done"))
	if read().Writer != "" {
		t.Fatal("failed started hook recorded a writer")
	}
	t.Setenv("NEX_TEST_GROWTH_PAUSE", "paused (I/O error)")
	if got := evidence(); got != nil {
		t.Fatalf("missing native status proved a start: %+v", got)
	}
	setNativeStatus(os.Getpid(), raw)
	if got := evidence(); got != nil {
		t.Fatalf("unrelated native process proved a start: %+v", got)
	}
	setNativeStatus(writer.Process.Pid, raw)
	t.Setenv("NEX_TEST_GROWTH_PAUSE", "paused (user)")
	if got := evidence(); got != nil {
		t.Fatalf("operator pause proved a start: %+v", got)
	}
	t.Setenv("NEX_TEST_GROWTH_PAUSE", "paused (I/O error)")
	active := strings.Replace(raw, `state="disconnected"`, `state="connected"`, 1)
	active = strings.Replace(active, `<currentMemory unit="KiB">1048576`, `<currentMemory unit="KiB">524288`, 1)
	t.Setenv("NEX_TEST_GROWTH_XML", active)
	if got := evidence(); got == nil || got.OperationID != operation || got.Epoch != 7 || got.SpecSHA256 != digest {
		t.Fatalf("restarted agent could not prove the exact capacity-paused writer: %+v", got)
	}
	t.Setenv("NEX_TEST_GROWTH_XML", staleNative)
	if got := evidence(); got != nil {
		t.Fatalf("changed definition proved an incomplete start: %+v", got)
	}
	t.Setenv("NEX_TEST_GROWTH_XML", wrongDomain)
	if got := evidence(); got != nil {
		t.Fatalf("different domain ID proved an incomplete start: %+v", got)
	}
	t.Setenv("NEX_TEST_GROWTH_XML", active)
	if err := started(raw); err != nil || read().Writer == "" {
		t.Fatalf("healthy started hook failed to bind the launch: %v", err)
	}
	if got := evidence(); got == nil || got.OperationID != operation {
		t.Fatalf("completed witness lost its start: %+v", got)
	}
	t.Setenv("NEX_TEST_GROWTH_XML", staleNative)
	if got := evidence(); got != nil {
		t.Fatalf("stale native definition proved a start: %+v", got)
	}
	t.Setenv("NEX_TEST_GROWTH_XML", raw)
	t.Setenv("NEX_TEST_GROWTH_PID", strconv.Itoa(os.Getpid()))
	if got := evidence(); got != nil {
		t.Fatalf("different live process for the same VM and definition proved a start: %+v", got)
	}
}

func waitForSnapshotStartFile(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	log, _ := os.ReadFile(filepath.Join(filepath.Dir(path), "native.log"))
	t.Fatalf("timed out awaiting %s: %s", filepath.Base(path), log)
}

func TestSnapshotGrowthConditionThroughAppliedInventory(t *testing.T) {
	dir := t.TempDir()
	owner := NewManaged(dir)
	reporter := NewManaged(dir)
	condition := func() (status, detail string) {
		t.Helper()
		_, checks := reporter.Applied(context.Background())
		for _, check := range checks {
			if check.Name == "snapshot-capacity" {
				return check.Status, check.Error
			}
		}
		t.Fatal("missing snapshot capacity check")
		return "", ""
	}
	if status, detail := condition(); status != "healthy" || detail != "" {
		t.Fatalf("initial condition = %s, %q", status, detail)
	}
	owner.recordSnapshotGrowthPause("vm-one", "Test guest", "Test storage", 0)
	if status, detail := condition(); status != "failed" || !strings.Contains(detail, "Test guest") || strings.Contains(detail, "bytes") {
		t.Fatalf("unmeasured pause = %s, %q", status, detail)
	}
	owner.recordSnapshotGrowthPause("vm-one", "Test guest", "Test storage", 4194304)
	if status, detail := condition(); status != "failed" || !strings.Contains(detail, "4194304 more bytes") {
		t.Fatalf("measured pause = %s, %q", status, detail)
	}
	owner.recordSnapshotGrowthPause("vm-two", "Other guest", "Test storage", 0)
	owner.retainPausedSnapshotGrowthVMs([]string{"vm-one"})
	if status, detail := condition(); status != "failed" || strings.Contains(detail, "Other guest") {
		t.Fatalf("remaining pause = %s, %q", status, detail)
	}
	owner.clearSnapshotGrowthPause("vm-one")
	if status, detail := condition(); status != "healthy" || detail != "" {
		t.Fatalf("recovered condition = %s, %q", status, detail)
	}
}

func TestSnapshotGrowthConditionClearsOnObservedEndOfPause(t *testing.T) {
	const id = "3d05a2de-6458-4b5e-962a-28232d05ee34"
	engine := NewManaged(t.TempDir())
	engine.recordSnapshotGrowthPause(id, "Test guest", "Test storage", 4096)
	fakeCommand(t, "virsh", `
[ "$3" = list ] && [ "$5" = --state-paused ] || exit 1
case "$NEX_TEST_PAUSED_LIST" in
  failed) exit 1;;
  paused) printf '3d05a2de-6458-4b5e-962a-28232d05ee34\n';;
esac`)
	reconcile := func() error {
		return engine.ReconcileSnapshotVolumeGrowth(context.Background(), nil, func(string) (protocol.VMCreateSpec, bool) {
			t.Fatal("list probe must not request growth authority")
			return protocol.VMCreateSpec{}, false
		}, func(string, SnapshotGrowthOutcome) {})
	}
	t.Setenv("NEX_TEST_PAUSED_LIST", "failed")
	if err := reconcile(); err == nil || engine.snapshotGrowthCheck(time.Now()).Status != "failed" {
		t.Fatalf("failed native list lost the condition: %v", err)
	}
	t.Setenv("NEX_TEST_PAUSED_LIST", "paused")
	if err := reconcile(); err == nil || engine.snapshotGrowthCheck(time.Now()).Status != "failed" {
		t.Fatalf("listed VM with unavailable state lost the condition: %v", err)
	}
	t.Setenv("NEX_TEST_PAUSED_LIST", "running")
	if err := reconcile(); err != nil || engine.snapshotGrowthCheck(time.Now()).Status != "healthy" {
		t.Fatalf("successful native list did not clear the condition: %v", err)
	}
}

func TestUnsettledGrowthStillReconcilesIndependentPausedVMs(t *testing.T) {
	const pending = "3d05a2de-6458-4b5e-962a-28232d05ee34"
	const other = "8e769949-7b82-49cd-8fa2-903f734ec264"
	dir := t.TempDir()
	engine := NewManaged(dir)
	engine.recordSnapshotGrowthPause(other, "Recovered guest", "SAN", 4096)
	if err := atomicWrite(filepath.Join(dir, "snapshot-growth-"+pending+".intent"), []byte("incomplete")); err != nil {
		t.Fatal(err)
	}
	fakeCommand(t, "virsh", `
case "$3" in
  list) printf '%s\n' "$NEX_TEST_PAUSED_VM";;
  domstate) printf 'paused (user)\n';;
  *) exit 1;;
esac`)
	t.Setenv("NEX_TEST_PAUSED_VM", other)
	var attempted []string
	err := engine.ReconcileSnapshotVolumeGrowth(context.Background(), []string{pending}, func(string) (protocol.VMCreateSpec, bool) {
		t.Fatal("a user pause or invalid receipt cannot admit native growth")
		return protocol.VMCreateSpec{}, false
	}, func(id string, outcome SnapshotGrowthOutcome) {
		attempted = append(attempted, id)
		if id == pending && outcome != SnapshotGrowthUncertain || id == other && outcome != SnapshotGrowthWaiting {
			t.Fatalf("unexpected growth settlement for %s: %v", id, outcome)
		}
	})
	if !slices.Equal(attempted, []string{other, pending}) {
		t.Fatalf("independent VM was not checked before the uncertain receipt: %v", attempted)
	}
	if err == nil || !strings.Contains(err.Error(), "invalid snapshot growth receipt") {
		t.Fatalf("lost receipt error: %v", err)
	}
	if check := engine.snapshotGrowthCheck(time.Now()); strings.Contains(check.Error, "Recovered guest") {
		t.Fatalf("unsettled receipt prevented inventory reconciliation: %+v", check)
	}
}
