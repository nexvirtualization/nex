// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// captureRig drives CreateStoppedSnapshot against a scripted libvirt that moves the disk heads on
// a native snapshot create, so a test sees which capture Core took and what it asked libvirt.
type captureRig struct {
	e       *ManagedEngine
	command protocol.Command
	reserve func(context.Context, protocol.Command, string, time.Time) (protocol.ClusterVMRecoveryReservation, error)
	log     string
}

// newCaptureRig scripts a guest in state ("running" or "shut off"). agent is "up" or "down" for
// the guest agent's ping; freeze is "ok" or "fail" for a quiesced create; thaw is "ok" or
// "unconfirmed" for the thaw that follows a failed freeze.
func newCaptureRig(t *testing.T, operationID, state, agent, freeze, thaw string) *captureRig {
	t.Helper()
	e, _, command, reserve, _, disk, persistent := stoppedSnapshotTestFixture(t, operationID)
	return scriptedCaptureRig(t, e, command, reserve, disk, persistent, state, agent, freeze, thaw)
}

func scriptedCaptureRig(t *testing.T, e *ManagedEngine, command protocol.Command, reserve func(context.Context, protocol.Command, string, time.Time) (protocol.ClusterVMRecoveryReservation, error), disk string, persistent []byte, state, agent, freeze, thaw string) *captureRig {
	t.Helper()
	dir := t.TempDir()
	rig := &captureRig{e: e, command: command, reserve: reserve, log: filepath.Join(dir, "virsh.log")}
	write := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	t.Setenv("VMHOST_CAPTURE_STATE", write("state", state+"\n"))
	t.Setenv("VMHOST_CAPTURE_DOMAIN", write("domain.xml", string(persistent)))
	t.Setenv("VMHOST_CAPTURE_AFTER", filepath.Join(dir, "after.xml"))
	t.Setenv("VMHOST_CAPTURE_NATIVE", filepath.Join(dir, "native.xml"))
	t.Setenv("VMHOST_CAPTURE_CREATED", filepath.Join(dir, "created"))
	t.Setenv("VMHOST_CAPTURE_NAME", managedSnapshotNativeName(command.OperationID))
	t.Setenv("VMHOST_CAPTURE_LOG", rig.log)
	t.Setenv("VMHOST_CAPTURE_AGENT", agent)
	t.Setenv("VMHOST_CAPTURE_FREEZE", freeze)
	t.Setenv("VMHOST_CAPTURE_THAW", thaw)
	t.Setenv("VMHOST_CAPTURE_CHECKPOINT", filepath.Join(dir, "checkpoint.xml"))
	fakeCommand(t, "virsh", `echo "$*" >> "$VMHOST_CAPTURE_LOG"
case "$3" in
domstate) cat "$VMHOST_CAPTURE_STATE";;
checkpoint-list) [ -e "$VMHOST_CAPTURE_CHECKPOINT" ] && echo nex-cbt-backup; echo;;
checkpoint-dumpxml) cat "$VMHOST_CAPTURE_CHECKPOINT";;
checkpoint-delete) [ "$5 $6" = "nex-cbt-backup --metadata" ] || exit 2; rm "$VMHOST_CAPTURE_CHECKPOINT";;
dominfo) echo 'Autostart: disable';;
dumpxml) cat "$VMHOST_CAPTURE_DOMAIN";;
snapshot-list) [ -e "$VMHOST_CAPTURE_CREATED" ] && echo "$VMHOST_CAPTURE_NAME"; exit 0;;
snapshot-dumpxml) [ -e "$VMHOST_CAPTURE_CREATED" ] || { echo "error: Domain snapshot not found" >&2; exit 1; }; cat "$VMHOST_CAPTURE_NATIVE";;
qemu-agent-command)
  case "$7" in
  *guest-ping*) [ "$VMHOST_CAPTURE_AGENT" = up ] || { echo "error: Guest agent is not responding" >&2; exit 1; }; echo '{"return":{}}';;
  *guest-fsfreeze-status*) [ "$VMHOST_CAPTURE_THAW" = ok ] || { echo "error: Guest agent is not responding" >&2; exit 1; }
    if [ -e "$VMHOST_CAPTURE_LOG.frozen" ]; then echo '{"return":"frozen"}'; else echo '{"return":"thawed"}'; fi;;
  *) exit 3;;
  esac;;
domfsthaw) [ "$VMHOST_CAPTURE_THAW" = ok ] || { echo "error: Guest agent is not responding" >&2; exit 1; }; rm -f "$VMHOST_CAPTURE_LOG.frozen"; echo 'Thawed 1 filesystem(s)';;
snapshot-create-as)
  if [ -e "$VMHOST_CAPTURE_CHECKPOINT" ] && grep -q 'shut off' "$VMHOST_CAPTURE_STATE"; then
    echo "error: Operation not supported: support for offline external snapshots while checkpoint exists was not yet implemented" >&2; exit 1
  fi
  case " $* " in
  *" --quiesce "*) [ "$VMHOST_CAPTURE_FREEZE" != interrupted ] || { touch "$VMHOST_CAPTURE_LOG.frozen"; rm "$VMHOST_CAPTURE_STATE"; exit 1; }
     [ "$VMHOST_CAPTURE_FREEZE" != other ] || { echo "error: cannot create the new layer: No space left on device" >&2; exit 1; }
     [ "$VMHOST_CAPTURE_FREEZE" = ok ] || { echo "error: guest agent command failed: unable to execute QEMU agent command 'guest-fsfreeze-freeze': the agent did not answer" >&2; exit 1; };;
  esac
  if [ -n "$VMHOST_WRITE_DURING_CAPTURE" ]; then echo updated >> "$VMHOST_WRITE_DURING_CAPTURE"; fi
  cp "$VMHOST_CAPTURE_AFTER" "$VMHOST_CAPTURE_DOMAIN"; touch "$VMHOST_CAPTURE_CREATED";;
*) exit 2;;
esac`)
	// Work out where libvirt would put the new layer, and what the domain and the native
	// snapshot record look like once it has.
	ctx := context.Background()
	js, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	current, err := managedCurrent(js, command.VM.ID)
	if err != nil {
		t.Fatal(err)
	}
	record, _, _, err := e.snapshotIntent(ctx, command, js, current, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	overlay := record.ExpectedAfter.Disks[0].Source
	write("after.xml", strings.Replace(string(persistent), disk, overlay, 1))
	write("native.xml", `<domainsnapshot><name>`+managedSnapshotNativeName(command.OperationID)+`</name><state>disk-snapshot</state>`+
		`<creationTime>1792087507</creationTime><memory snapshot='no'/><disks><disk name='`+record.ExpectedAfter.Disks[0].Target+`' snapshot='external' type='file'>`+
		`<source file='`+overlay+`'/></disk></disks>`+string(persistent)+`</domainsnapshot>`)
	t.Setenv("VMHOST_CAPTURE_OVERLAY", overlay)
	fakeCommand(t, "qemu-img", `case "$*" in
*--backing-chain*)
  case "$*" in
  *"$VMHOST_CAPTURE_OVERLAY"*) printf '[{"filename":"%s","format":"qcow2","backing-filename":"%s"},{"filename":"%s","format":"qcow2"}]\n' "$VMHOST_CAPTURE_OVERLAY" "$VMHOST_SNAPSHOT_DISK" "$VMHOST_SNAPSHOT_DISK";;
  *) printf '[{"filename":"%s","format":"qcow2"}]\n' "$VMHOST_SNAPSHOT_DISK";;
  esac;;
*) exit 2;;
esac`)
	return rig
}

func (r *captureRig) calls(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile(r.log)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

func (r *captureRig) count(t *testing.T, fragment string) int {
	t.Helper()
	n := 0
	for _, call := range r.calls(t) {
		if strings.Contains(call, fragment) {
			n++
		}
	}
	return n
}

// create runs the operation and returns its result and the evidence it settled.
func (r *captureRig) create(t *testing.T) (protocol.Result, protocol.ClusterVMRecoveryEvidence) {
	t.Helper()
	return r.createWithContext(t, t.Context())
}

func (r *captureRig) createWithContext(t *testing.T, ctx context.Context) (protocol.Result, protocol.ClusterVMRecoveryEvidence) {
	t.Helper()
	var evidence protocol.ClusterVMRecoveryEvidence
	result, err := r.e.CreateStoppedSnapshot(ctx, r.command, r.reserve,
		func(_ context.Context, got protocol.ClusterVMRecoveryEvidence) error { evidence = got; return nil })
	if err != nil {
		t.Fatal(err)
	}
	return result, evidence
}

// Core, not the operator, decides the capture, and records the one it actually took.
func TestSnapshotCaptureFollowsTheVMAndItsGuestAgent(t *testing.T) {
	for _, tc := range []struct {
		name, state, agent, freeze string
		capture                    string
		quiesces                   bool
	}{
		{"a stopped VM is captured stopped", "shut off", "down", "ok", protocol.SnapshotCaptureStopped, false},
		{"a running VM with an answering agent is quiesced", "running", "up", "ok", protocol.SnapshotCaptureQuiesced, true},
		{"a running VM without an agent is crash-consistent", "running", "down", "ok", protocol.SnapshotCaptureCrash, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newCaptureRig(t, "snapshot-capture", tc.state, tc.agent, tc.freeze, "ok")
			result, evidence := rig.create(t)
			if result.Status != "succeeded" || evidence.Outcome != "completed" || evidence.Snapshot == nil {
				t.Fatalf("result=%+v evidence=%+v", result, evidence)
			}
			if got := evidence.Snapshot; got.Capture != tc.capture || got.CaptureNote != "" {
				t.Fatalf("capture = %q note %q, want %q with no note", got.Capture, got.CaptureNote, tc.capture)
			}
			if got := rig.count(t, "--quiesce") > 0; got != tc.quiesces {
				t.Fatalf("quiesced create = %v, want %v:\n%s", got, tc.quiesces, strings.Join(rig.calls(t), "\n"))
			}
			if (rig.count(t, "guest-ping") > 0) != (tc.state == "running") {
				t.Fatalf("the agent was pinged for a %s VM: %v", tc.state, rig.calls(t))
			}
			if rig.count(t, "snapshot-create-as") != 1 || rig.count(t, "domfsthaw") != 0 {
				t.Fatalf("an uneventful capture made %d creates and %d thaws", rig.count(t, "snapshot-create-as"), rig.count(t, "domfsthaw"))
			}
		})
	}
}

// The agent answered its ping, then the freeze failed: Core confirms the guest is thawed, takes
// a crash capture in the same operation and records why.
func TestSnapshotQuiesceFailureFallsBackToACrashCaptureOnAThawedGuest(t *testing.T) {
	rig := newCaptureRig(t, "snapshot-fallback", "running", "up", "fail", "ok")
	result, evidence := rig.create(t)
	if result.Status != "succeeded" || evidence.Snapshot == nil {
		t.Fatalf("result=%+v evidence=%+v", result, evidence)
	}
	got := evidence.Snapshot
	if got.Capture != protocol.SnapshotCaptureCrash || !strings.HasPrefix(got.CaptureNote, "Quiesce failed") || !strings.Contains(got.CaptureNote, "guest-fsfreeze-freeze") || len(got.CaptureNote) > protocol.SnapshotCaptureNoteLimit {
		t.Fatalf("fallback entry = %q / %q", got.Capture, got.CaptureNote)
	}
	if rig.count(t, "--quiesce") != 1 || rig.count(t, "snapshot-create-as") != 2 {
		t.Fatalf("want one quiesced attempt then one plain create:\n%s", strings.Join(rig.calls(t), "\n"))
	}
	// The thaw is confirmed before the second create, never after it.
	var thaw, second int
	for i, call := range rig.calls(t) {
		if strings.Contains(call, "domfsthaw") {
			thaw = i
		}
		if strings.Contains(call, "snapshot-create-as") && !strings.Contains(call, "--quiesce") {
			second = i
		}
	}
	if thaw == 0 || thaw > second {
		t.Fatalf("the crash capture ran before the thaw was confirmed:\n%s", strings.Join(rig.calls(t), "\n"))
	}
	if state, _ := os.ReadFile(os.Getenv("VMHOST_CAPTURE_STATE")); strings.TrimSpace(string(state)) != "running" {
		t.Fatalf("the guest is %q after the fallback", state)
	}
}

// Core cannot retire the operation until it confirms the guest has thawed.
func TestSnapshotQuiesceFailureWithAnUnconfirmedThawTakesNoCapture(t *testing.T) {
	previous := snapshotThawRetryDelay
	snapshotThawRetryDelay = time.Millisecond
	t.Cleanup(func() { snapshotThawRetryDelay = previous })
	rig := newCaptureRig(t, "snapshot-frozen", "running", "up", "fail", "unconfirmed")
	result, evidence := rig.create(t)
	if result.Status != "needs_attention" || !strings.Contains(result.Error, "may still be frozen") || evidence.Outcome != "" || evidence.Snapshot != nil {
		t.Fatalf("result=%+v evidence=%+v", result, evidence)
	}
	if rig.count(t, "snapshot-create-as") != 1 || rig.count(t, "domfsthaw") != snapshotThawAttempts {
		t.Fatalf("want one create and %d bounded thaw attempts:\n%s", snapshotThawAttempts, strings.Join(rig.calls(t), "\n"))
	}
	if _, err := os.Stat(os.Getenv("VMHOST_CAPTURE_CREATED")); !os.IsNotExist(err) {
		t.Fatal("a snapshot exists although the guest's thaw was never confirmed")
	}
	t.Setenv("VMHOST_CAPTURE_THAW", "ok")
	if result, evidence = rig.create(t); result.Status != "failed" || evidence.Outcome != "failed-before-effects" || rig.count(t, "snapshot-create-as") != 1 {
		t.Fatalf("thawed retry = %+v, %+v", result, evidence)
	}
}

// A quiesced create that fails for a reason other than the guest agent would fail the same way
// without --quiesce: it is not retried as a crash capture and no thaw is tried.
func TestQuiesceFailureNotFromTheAgentIsNotRetriedAsACrashCapture(t *testing.T) {
	rig := newCaptureRig(t, "snapshot-other", "running", "up", "other", "ok")
	result, evidence := rig.create(t)
	if result.Status != "failed" || evidence.Outcome != "failed-before-effects" || evidence.Snapshot != nil || !strings.Contains(result.Error, "No space left") {
		t.Fatalf("result=%+v evidence=%+v", result, evidence)
	}
	if rig.count(t, "snapshot-create-as") != 1 || rig.count(t, "domfsthaw") != 0 {
		t.Fatalf("a non-agent failure was retried or thawed:\n%s", strings.Join(rig.calls(t), "\n"))
	}
}

// The wait for the thaw after a failed freeze is a window in which a running UEFI guest can write
// its variables. The crash capture that follows must not run over a copy of them that no longer
// matches the guest, so the capture fails before taking any snapshot and the copy goes.
func TestQuiesceFallbackFailsWhenTheGuestWritesItsVariablesWhileThawing(t *testing.T) {
	e, command, reserve, settle, nvram, copied, created := runningUEFISnapshotFixture(t, "snapshot-fallback-uefi")
	log := filepath.Join(t.TempDir(), "virsh.log")
	t.Setenv("VMHOST_CAPTURE_LOG", log)
	fakeCommand(t, "virsh", `echo "$*" >> "$VMHOST_CAPTURE_LOG"
case "$3" in
domstate) echo running;;
dominfo) echo 'Autostart: disable';;
dumpxml) printf '%s' "$VMHOST_SNAPSHOT_DOMAIN";;
snapshot-list) ;;
domfsthaw) echo BootNext >> "$VMHOST_SNAPSHOT_NVRAM"; echo 'Thawed 1 filesystem(s)';;
qemu-agent-command)
  case "$*" in
  *guest-ping*) echo '{"return":{}}';;
  *guest-fsfreeze-status*) echo '{"return":"thawed"}';;
  *) exit 3;;
  esac;;
snapshot-create-as)
  if [ -e "$VMHOST_CAPTURE_CHECKPOINT" ] && grep -q 'shut off' "$VMHOST_CAPTURE_STATE"; then
    echo "error: Operation not supported: support for offline external snapshots while checkpoint exists was not yet implemented" >&2; exit 1
  fi
  case " $* " in
  *" --quiesce "*) echo "error: guest agent command failed: unable to execute QEMU agent command 'guest-fsfreeze-freeze'" >&2; exit 1;;
  esac
  touch "$VMHOST_SNAPSHOT_CREATED"; exit 1;;
*) exit 2;;
esac`)
	result, err := e.CreateStoppedSnapshot(context.Background(), command, reserve, settle)
	if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "changed while the snapshot was taken") {
		t.Fatalf("capture whose variable store changed during the thaw = %+v, %v", result, err)
	}
	if b, _ := os.ReadFile(nvram); !strings.Contains(string(b), "BootNext") {
		t.Fatal("the fake guest never wrote its variable store during the thaw")
	}
	if _, err := os.Stat(created); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the crash capture ran over a stale variable store copy")
	}
	if _, err := os.Stat(copied); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the stale variable store copy was kept: %v", err)
	}
}

// The guest agent ping that decides the capture can take seconds, and a running UEFI guest can
// write its variables meanwhile. The firmware re-check runs after the ping, so the native call
// never runs over a copy that no longer matches the guest.
func TestSnapshotCaptureFailsWhenTheGuestWritesItsVariablesDuringTheAgentPing(t *testing.T) {
	e, command, reserve, settle, nvram, copied, created := runningUEFISnapshotFixture(t, "snapshot-ping-uefi")
	fakeCommand(t, "virsh", `case "$3" in
domstate) echo running;;
dominfo) echo 'Autostart: disable';;
dumpxml) printf '%s' "$VMHOST_SNAPSHOT_DOMAIN";;
snapshot-list) ;;
qemu-agent-command) echo BootNext >> "$VMHOST_SNAPSHOT_NVRAM"; echo '{"return":{}}';;
snapshot-create-as) touch "$VMHOST_SNAPSHOT_CREATED"; exit 1;;
*) exit 2;;
esac`)
	result, err := e.CreateStoppedSnapshot(context.Background(), command, reserve, settle)
	if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "changed while the snapshot was taken") {
		t.Fatalf("capture whose variable store changed during the agent ping = %+v, %v", result, err)
	}
	if b, _ := os.ReadFile(nvram); !strings.Contains(string(b), "BootNext") {
		t.Fatal("the fake guest never wrote its variable store during the ping")
	}
	if _, err := os.Stat(created); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the capture ran over a stale variable store copy")
	}
	if _, err := os.Stat(copied); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the stale variable store copy was kept: %v", err)
	}
}

// A point named after an instant records that instant as its created time, however long the
// create waited for the VM's operation lock after the name was chosen.
func TestSnapshotCreateRecordsTheCreatedTimeItsCallerChose(t *testing.T) {
	rig := newCaptureRig(t, "snapshot-created-at", "shut off", "down", "ok", "ok")
	chosen := time.Date(2026, 10, 20, 13, 4, 5, 0, time.UTC)
	var reserved time.Time
	reserve := rig.reserve
	rig.reserve = func(ctx context.Context, command protocol.Command, intent string, created time.Time) (protocol.ClusterVMRecoveryReservation, error) {
		reserved = created
		return reserve(ctx, command, intent, created)
	}
	var evidence protocol.ClusterVMRecoveryEvidence
	result, err := rig.e.CreateStoppedSnapshot(WithSnapshotCreatedAt(context.Background(), chosen), rig.command, rig.reserve,
		func(_ context.Context, got protocol.ClusterVMRecoveryEvidence) error { evidence = got; return nil })
	if err != nil || result.Status != "succeeded" || evidence.Snapshot == nil {
		t.Fatalf("result=%+v err=%v evidence=%+v", result, err, evidence)
	}
	if !evidence.Snapshot.CreatedAt.Equal(chosen) || !reserved.Equal(chosen) {
		t.Fatalf("created time = %v, reserved at %v, want %v", evidence.Snapshot.CreatedAt, reserved, chosen)
	}
}

// libvirt refuses snapshots of stopped VMs with backup checkpoints. Core must
// drop checkpoint metadata before taking a snapshot, including for a clone.
func TestStoppedSnapshotOfAVMWithABackupCheckpoint(t *testing.T) {
	rig := newCaptureRig(t, "snapshot-checkpoint", "shut off", "down", "ok", "ok")
	disk := os.Getenv("VMHOST_SNAPSHOT_DISK")
	checkpoint := `<domaincheckpoint><name>nex-cbt-backup</name><disks><disk name='vda' checkpoint='bitmap' bitmap='nex-cbt-backup'/></disks>` +
		os.Getenv("VMHOST_SNAPSHOT_DOMAIN") + `</domaincheckpoint>`
	if err := os.WriteFile(os.Getenv("VMHOST_CAPTURE_CHECKPOINT"), []byte(checkpoint), 0600); err != nil {
		t.Fatal(err)
	}
	seedBackupCheckpoint(t, rig.e, rig.command.VM.ID, "nex-cbt-backup", disk)
	result, evidence := rig.create(t)
	if result.Status != "succeeded" || evidence.Snapshot == nil {
		t.Fatalf("result=%+v calls=%v", result, rig.calls(t))
	}
	if _, err := os.Stat(rig.e.checkpointJournal(rig.command.VM.ID)); !os.IsNotExist(err) {
		t.Fatalf("Core still records the dropped checkpoint: %v", err)
	}
}

// A checkpoint Nex did not make is left alone, and the snapshot is refused with the reason.
func TestStoppedSnapshotLeavesACheckpointNexDidNotMake(t *testing.T) {
	rig := newCaptureRig(t, "snapshot-foreign-checkpoint", "shut off", "down", "ok", "ok")
	checkpoint := `<domaincheckpoint><name>nex-cbt-backup</name><disks><disk name='vda' checkpoint='bitmap' bitmap='nex-cbt-backup'/></disks>` +
		os.Getenv("VMHOST_SNAPSHOT_DOMAIN") + `</domaincheckpoint>`
	if err := os.WriteFile(os.Getenv("VMHOST_CAPTURE_CHECKPOINT"), []byte(checkpoint), 0600); err != nil {
		t.Fatal(err)
	}
	result, evidence := rig.create(t)
	if result.Status != "failed" || result.Error != errUnownedCheckpoint.Error() || evidence.Snapshot != nil {
		t.Fatalf("result=%+v calls=%v", result, rig.calls(t))
	}
	if slices.ContainsFunc(rig.calls(t), func(call string) bool {
		return strings.Contains(call, "checkpoint-delete") || strings.Contains(call, "snapshot-create")
	}) {
		t.Fatalf("Core changed the VM: %v", rig.calls(t))
	}
}

func TestQuiesceFallbackNoteIsOneBoundedLine(t *testing.T) {
	cause := &commandError{message: "virsh failed: exit status 1: error: " + strings.Repeat("é\n", 400)}
	note := quiesceFallbackNote(cause)
	if len(note) > protocol.SnapshotCaptureNoteLimit || strings.ContainsAny(note, "\r\n") || !strings.HasPrefix(note, "Quiesce failed") ||
		!protocol.ValidSnapshotCapture(protocol.SnapshotCaptureCrash, note) {
		t.Fatalf("note %q (%d bytes)", note, len(note))
	}
}

func TestStoppedSnapshotRequiresUEFIVariables(t *testing.T) {
	e, command, reserve, _, nvram, _, _ := runningUEFISnapshotFixture(t, "snapshot-missing-vars")
	rig := scriptedCaptureRig(t, e, command, reserve, os.Getenv("VMHOST_SNAPSHOT_DISK"), []byte(os.Getenv("VMHOST_SNAPSHOT_DOMAIN")), "shut off", "down", "ok", "ok")
	if err := os.Remove(nvram); err != nil {
		t.Fatal(err)
	}
	result, _ := rig.create(t)
	if result.Status != "failed" || result.Error != errNoFirmwareVariables.Error() || rig.count(t, "snapshot-create-as") != 0 {
		t.Fatalf("result=%+v calls=%v", result, rig.calls(t))
	}
	if err := os.WriteFile(nvram, []byte("restored boot entries"), 0600); err != nil {
		t.Fatal(err)
	}
	result, evidence := rig.create(t)
	if result.Status != "succeeded" || evidence.Snapshot == nil || rig.count(t, "snapshot-create-as") != 1 {
		t.Fatalf("retry=%+v evidence=%+v", result, evidence)
	}
}

func TestReservedSnapshotWithMissingFirmware(t *testing.T) {
	for _, phase := range []string{"before", "after"} {
		t.Run(phase, func(t *testing.T) {
			e, command, reserve, _, nvram, _, _ := runningUEFISnapshotFixture(t, "snapshot-old-vars")
			rig := scriptedCaptureRig(t, e, command, reserve, os.Getenv("VMHOST_SNAPSHOT_DISK"), []byte(os.Getenv("VMHOST_SNAPSHOT_DOMAIN")), "shut off", "down", "ok", "ok")
			ctx := context.Background()
			js, err := e.journals()
			if err != nil {
				t.Fatal(err)
			}
			current, err := managedCurrent(js, command.VM.ID)
			if err != nil {
				t.Fatal(err)
			}
			record, _, _, err := e.snapshotIntent(ctx, command, js, current, time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(nvram); err != nil {
				t.Fatal(err)
			}
			record.Firmware[0].SourceManifest = managedSnapshotFileManifest{}
			digest, err := managedSnapshotIntentDigest(command, record)
			if err != nil {
				t.Fatal(err)
			}
			reservation, err := reserve(ctx, command, digest, record.CreatedAt)
			if err != nil {
				t.Fatal(err)
			}
			j := managedJournal{Command: command, Snapshot: &record, RecoveryReservation: &reservation,
				RecoveryStage: "reserved", Stage: "snapshot-reserved", Disks: current.Disks, DiskChains: current.DiskChains,
				Result: protocol.Result{OperationID: command.OperationID, Status: "pending"}}
			if err := e.saveSnapshotJournal(j); err != nil {
				t.Fatal(err)
			}
			status, outcome := "failed", "failed-before-effects"
			if phase == "after" {
				t.Setenv("VMHOST_CAPTURE_DOMAIN", os.Getenv("VMHOST_CAPTURE_AFTER"))
				if err := os.WriteFile(os.Getenv("VMHOST_CAPTURE_CREATED"), nil, 0600); err != nil {
					t.Fatal(err)
				}
				status, outcome = "succeeded", "completed"
			}
			result, evidence := rig.create(t)
			if result.Status != status || evidence.Outcome != outcome || evidence.Reservation != reservation || rig.count(t, "snapshot-create-as") != 0 {
				t.Fatalf("result=%+v evidence=%+v calls=%v", result, evidence, rig.calls(t))
			}
		})
	}
}

func TestInterruptedBackupFreezeChecksThawBeforeSettling(t *testing.T) {
	delay := snapshotThawRetryDelay
	snapshotThawRetryDelay = 0
	t.Cleanup(func() { snapshotThawRetryDelay = delay })
	for _, thaw := range []string{"thawed", "frozen", "unconfirmed", "pivoted", "startup"} {
		t.Run(thaw, func(t *testing.T) {
			const run = "run-1"
			rig := newCaptureRig(t, protocol.BackupSnapshotID(run), "running", "up", "interrupted", "ok")
			rig.command.Snapshot.Origin, rig.command.Snapshot.OriginID = protocol.SnapshotOriginBackup, run
			ctx := WithBackupCapture(t.Context(), "quiesced")
			if result, _ := rig.createWithContext(t, ctx); result.Status != "needs_attention" {
				t.Fatalf("interrupted capture = %+v", result)
			}
			if err := os.WriteFile(os.Getenv("VMHOST_CAPTURE_STATE"), []byte("running\n"), 0600); err != nil {
				t.Fatal(err)
			}
			want := 1
			switch thaw {
			case "pivoted":
				t.Setenv("VMHOST_CAPTURE_DOMAIN", os.Getenv("VMHOST_CAPTURE_AFTER"))
				if err := os.WriteFile(os.Getenv("VMHOST_CAPTURE_CREATED"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "thawed":
				if err := os.Remove(rig.log + ".frozen"); err != nil {
					t.Fatal(err)
				}
				want = 0
			case "unconfirmed":
				t.Setenv("VMHOST_CAPTURE_THAW", thaw)
				want = snapshotThawAttempts
			}
			restarted := NewManaged(rig.e.stateDir)
			restarted.observeChains = rig.e.observeChains
			rig.e = restarted
			if thaw == "startup" {
				vm := rig.command.VM
				rig.e.ThawInterruptedSnapshots(ctx, vm.ClusterID, "another-host")
				if rig.count(t, "guest-fsfreeze-status") != 0 {
					t.Fatal("startup checked a guest on another host")
				}
				rig.e.ThawInterruptedSnapshots(ctx, vm.ClusterID, vm.HostID)
				if rig.count(t, "domfsthaw") != 1 {
					t.Fatal("thaw waited for snapshot settlement")
				}
			}
			result, evidence := rig.createWithContext(t, ctx)
			if rig.count(t, "snapshot-create-as") != 1 || rig.count(t, "domfsthaw") != want || rig.count(t, "guest-fsfreeze-status") == 0 {
				t.Fatalf("unexpected recovery result %+v, thaws %d, expected %d", result, rig.count(t, "domfsthaw"), want)
			}
			if thaw == "pivoted" {
				if result.Status != "succeeded" || evidence.Outcome != "completed" {
					t.Fatalf("pivoted recovery = %+v, %+v", result, evidence)
				}
			} else if thaw == "unconfirmed" {
				if result.Status != "needs_attention" || evidence.Outcome != "" || !strings.Contains(result.Error, "frozen") {
					t.Fatalf("unconfirmed thaw = %+v, %+v", result, evidence)
				}
			} else if result.Status != "failed" || evidence.Outcome != "failed-before-effects" {
				t.Fatalf("recovery = %+v, %+v", result, evidence)
			}
		})
	}
}

func TestBackupSnapshotHonoursCaptureMode(t *testing.T) {
	for _, tc := range []struct {
		mode, state, agent, freeze, want, refusal string
	}{
		{"quiesced", "running", "down", "ok", "", "responding guest agent"},
		{"quiesced", "running", "up", "fail", "", "could not freeze"},
		{"quiesced", "running", "up", "ok", "quiesced", ""},
		{"crash", "running", "up", "ok", "crash", ""},
		{"auto", "running", "up", "fail", "crash", ""},
		{"stopped", "running", "down", "ok", "", "shut down"},
		{"auto", "shut off", "down", "ok", "stopped", ""},
	} {
		t.Run(tc.mode+"-"+tc.agent+"-"+tc.freeze, func(t *testing.T) {
			const run = "run-1"
			rig := newCaptureRig(t, protocol.BackupSnapshotID(run), tc.state, tc.agent, tc.freeze, "ok")
			rig.command.Snapshot.Origin, rig.command.Snapshot.OriginID = protocol.SnapshotOriginBackup, run
			result, evidence := rig.createWithContext(t, WithBackupCapture(t.Context(), tc.mode))
			if tc.refusal != "" {
				if result.Status != "failed" || !strings.Contains(result.Error, tc.refusal) || evidence.Snapshot != nil {
					t.Fatalf("wanted refusal %q, got %+v", tc.refusal, result)
				}
				if tc.freeze == "fail" {
					if rig.count(t, "domfsthaw") != 1 || rig.count(t, "snapshot-create-as") != 1 {
						t.Fatalf("failed freeze bypassed thaw or attempted another snapshot: %v", rig.calls(t))
					}
				} else if rig.count(t, "snapshot-create-as") != 0 {
					t.Fatal("attempted snapshot after admission failure")
				}
				return
			}
			if result.Status != "succeeded" || evidence.Snapshot == nil || evidence.Snapshot.Capture != tc.want {
				t.Fatalf("wanted %s, got %+v, %+v", tc.want, result, evidence)
			}
			vmID := rig.command.VM.ID
			snapshot, err := rig.e.OpenBackupSnapshot(t.Context(), vmID, run, tc.mode, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer snapshot.Close()
			disk, head := os.Getenv("VMHOST_SNAPSHOT_DISK"), os.Getenv("VMHOST_CAPTURE_OVERLAY")
			if !snapshot.CreatedAt.Equal(evidence.Snapshot.CreatedAt) || snapshot.Consistency != tc.want || len(snapshot.Disks) != 1 || snapshot.Disks[0].Source != disk ||
				len(snapshot.Layers) != 1 || !slices.Equal(snapshot.Layers[0], []string{disk}) || !slices.Equal(snapshot.Heads, []string{head}) {
				t.Fatalf("unexpected backup source: %+v", snapshot)
			}
			if lock, err := tryManagedSnapshotOperationLock(t.Context(), rig.e.stateDir, vmID); err == nil {
				managedSnapshotUnlock(lock)
				t.Fatal("snapshot deletion could start while reading")
			}
			if got, err := rig.e.recoverSnapshotVolume(t.Context(), vmID, true, nil); err != nil || got != SnapshotGrowthWaiting {
				t.Fatalf("backup blocked writable volume growth: %v, %v", got, err)
			}
			snapshot.Close()
			lock, err := tryManagedSnapshotOperationLock(t.Context(), rig.e.stateDir, vmID)
			if err != nil {
				t.Fatalf("snapshot lock retained after close: %v", err)
			}
			if got, err := rig.e.recoverSnapshotVolume(t.Context(), vmID, true, nil); err != nil || got != SnapshotGrowthUncertain {
				t.Fatalf("growth overlapped an exclusive operation: %v, %v", got, err)
			}
			managedSnapshotUnlock(lock)
			if tc.want == "crash" {
				if _, err := rig.e.OpenBackupSnapshot(t.Context(), vmID, run, "quiesced", t.TempDir()); err == nil {
					t.Fatal("replayed a crash snapshot for a quiesced backup")
				}
			}
		})
	}
}

func TestBackupSnapshotFirmwareMatchesItsDisks(t *testing.T) {
	for _, change := range []string{"nvram", "swtpm", "after"} {
		t.Run(change, func(t *testing.T) {
			const runID = "firmware-run"
			id := protocol.BackupSnapshotID(runID)
			e, _, command, reserve, _, disk, _ := stoppedSnapshotTestFixture(t, id)
			newFakeTPMHost(t)
			setForTest(t, &firmwareVariablesDir, t.TempDir())
			vm := command.VM
			vm.Boot.Firmware, vm.Boot.TPM = "uefi", protocol.TPM20
			command.Snapshot.Origin, command.Snapshot.OriginID = protocol.SnapshotOriginBackup, runID
			domain, err := testDomainXML(*vm, nil, []string{disk}, "")
			if err != nil {
				t.Fatal(err)
			}
			seed, err := e.readJournal(id + "-seed.json")
			if err != nil {
				t.Fatal(err)
			}
			seed.Command.VM, seed.Domain = vm, domain
			if err := e.save(seed); err != nil {
				t.Fatal(err)
			}
			nvram := firmwareVariablesPath(vm.ID)
			container := managedTPMContainerPath(*vm, seed.Disks)
			if err := createTPMContainer(t.Context(), container, false); err != nil {
				t.Fatal(err)
			}
			if err := mountTPMContainer(t.Context(), container, vm.ID); err != nil {
				t.Fatal(err)
			}
			tpm := filepath.Join(tpmStateDir(vm.ID), "tpm2", "tpm2-00.permall")
			write := func(value string) {
				t.Helper()
				writeTPMState(t, tpmStateDir(vm.ID), value)
				if err := os.WriteFile(nvram, []byte(value), 0600); err != nil {
					t.Fatal(err)
				}
			}
			write("before")
			t.Setenv("VMHOST_WRITE_DURING_CAPTURE", map[string]string{"nvram": nvram, "swtpm": tpm}[change])
			rig := scriptedCaptureRig(t, e, command, reserve, disk, domain, "running", "up", "ok", "ok")
			result, _ := rig.createWithContext(t, WithBackupCapture(t.Context(), "quiesced"))
			if result.Status != "succeeded" {
				t.Fatalf("the native snapshot did not settle: %+v", result)
			}
			write("after")
			dir := t.TempDir()
			snapshot, err := e.OpenBackupSnapshot(t.Context(), vm.ID, runID, "quiesced", dir)
			if change != "after" {
				if err == nil || !strings.Contains(err.Error(), "firmware or TPM") {
					t.Fatalf("backup after %s changed during capture: %v", change, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer snapshot.Close()
			if len(snapshot.Firmware) != 2 {
				t.Fatalf("missing firmware artifacts: %+v", snapshot.Firmware)
			}
			if got, err := os.ReadFile(filepath.Join(dir, "nvram")); err != nil || string(got) != "before" {
				t.Fatalf("staged variable store: %q, %v", got, err)
			}
			got, err := run(t.Context(), "tar", "-xOf", filepath.Join(dir, "swtpm.tar"), "swtpm-tree/tpm2/tpm2-00.permall")
			if err != nil || string(got) != "before" {
				t.Fatalf("staged TPM state: %q, %v", got, err)
			}
		})
	}
}

func TestOpenBackupSnapshotRefusesNonTopFrozenLayer(t *testing.T) {
	const runID = "non-top-run"
	rig := newCaptureRig(t, protocol.BackupSnapshotID(runID), "running", "down", "ok", "ok")
	rig.command.Snapshot.Origin, rig.command.Snapshot.OriginID = protocol.SnapshotOriginBackup, runID
	result, _ := rig.createWithContext(t, WithBackupCapture(t.Context(), protocol.BackupCaptureAuto))
	if result.Status != "succeeded" {
		t.Fatalf("snapshot failed: %+v", result)
	}
	// Simulate another snapshot layer inserted between the backup snapshot and the active head.
	disk := os.Getenv("VMHOST_SNAPSHOT_DISK")
	overlay := os.Getenv("VMHOST_CAPTURE_OVERLAY")
	rig.e.observeChains = func(context.Context, []managedJournal, managedJournal) ([][]string, error) {
		return [][]string{{overlay, overlay + ".newer", disk}}, nil
	}
	if _, err := rig.e.OpenBackupSnapshot(t.Context(), rig.command.VM.ID, runID, protocol.BackupCaptureAuto, t.TempDir()); err == nil || !strings.Contains(err.Error(), "beneath the VM's writable disks") {
		t.Fatalf("expected non-top frozen layer refusal, got %v", err)
	}
}

func TestBackupSnapshotSharedLockBlocksDeleteWhileAllowingVolumeRecovery(t *testing.T) {
	const runID = "lock-run"
	rig := newCaptureRig(t, protocol.BackupSnapshotID(runID), "running", "down", "ok", "ok")
	rig.command.Snapshot.Origin, rig.command.Snapshot.OriginID = protocol.SnapshotOriginBackup, runID
	result, evidence := rig.createWithContext(t, WithBackupCapture(t.Context(), protocol.BackupCaptureAuto))
	if result.Status != "succeeded" || evidence.Snapshot == nil {
		t.Fatalf("snapshot failed: %+v, %+v", result, evidence)
	}
	vmID := rig.command.VM.ID
	snap, err := rig.e.OpenBackupSnapshot(t.Context(), vmID, runID, protocol.BackupCaptureAuto, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()

	// Volume growth recovery runs alongside a shared backup reader lock.
	if got, err := rig.e.recoverSnapshotVolume(t.Context(), vmID, true, nil); err != nil || got != SnapshotGrowthWaiting {
		t.Fatalf("recoverSnapshotVolume under LOCK_SH = %v, %v", got, err)
	}
	// Snapshot deletion requires LOCK_EX and must block while the backup reader holds LOCK_SH.
	delCtx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	delCmd := protocol.Command{
		OperationID: "delete-blocked",
		Kind:        "snapshot-delete",
		VM:          rig.command.VM,
		Snapshot:    &protocol.VMSnapshotRequest{SnapshotID: protocol.BackupSnapshotID(runID), Target: evidence.Snapshot},
	}
	_, delErr := rig.e.DeleteSnapshot(delCtx, delCmd, func(ctx context.Context, cmd protocol.Command, intent string) (protocol.ClusterVMRecoveryReservation, error) {
		return rig.reserve(ctx, cmd, intent, time.Now().UTC())
	}, func(context.Context, protocol.ClusterVMRecoveryEvidence) error {
		t.Fatal("delete settled while backup held LOCK_SH")
		return nil
	})
	if !errors.Is(delErr, context.DeadlineExceeded) {
		t.Fatalf("DeleteSnapshot under LOCK_SH returned %v, want context.DeadlineExceeded", delErr)
	}
}
