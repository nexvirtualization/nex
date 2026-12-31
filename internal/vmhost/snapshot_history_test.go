// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// snapshotLab fakes one host's libvirt snapshot store: points/<name> holds each point's
// metadata, current the current point, defined and state the domain. Like libvirt 11.3 it
// refuses a redefine whose parent is missing, rewrites a parent when a child's metadata is
// deleted, moves the current point to the parent of a deleted current point, and refuses to
// undefine a domain with points unless --snapshots-metadata is given.
type snapshotLab struct{ dir string }

const snapshotLabVirsh = `lab="$VMHOST_SNAPSHOT_LAB"
note() { echo "$*" >> "$lab/log"; }
parent_of() { tr -d '\n' < "$1" | sed -n 's:.*<parent> *<name>\([^<]*\)</name>.*:\1:p'; }
case "$3" in
list) cat "$lab/defined" 2>/dev/null; exit 0;;
domstate) [ -f "$lab/defined" ] || { echo "error: failed to get domain '$4'" >&2; exit 1; }; cat "$lab/state";;
domjobinfo) echo "Job type:         None";;
dumpxml) echo "<domain type='kvm'><uuid>$4</uuid><devices/></domain>";;
snapshot-list) ls "$lab/points";;
checkpoint-list) printf '\n';;
snapshot-dumpxml) cat "$lab/points/$5";;
snapshot-current)
  if [ "$5" = --name ]; then
    if [ -s "$lab/current" ]; then cat "$lab/current"; else echo "error: domain has no current snapshot" >&2; exit 1; fi
  else note "current $5"; printf '%s' "$5" > "$lab/current"; fi;;
snapshot-create)
  name=$(tr -d '\n' < "$7" | sed -n 's:^ *<domainsnapshot> *<name>\([^<]*\)</name>.*:\1:p')
  parent=$(parent_of "$7")
  if [ -n "$parent" ] && [ ! -f "$lab/points/$parent" ]; then echo "error: parent $parent for moment $name not found" >&2; exit 1; fi
  note "redefine $name"; cp "$7" "$lab/points/$name";;
snapshot-delete)
  note "delete $5 $6"
  parent=$(parent_of "$lab/points/$5")
  rm "$lab/points/$5"
  [ -f "$lab/points/$parent" ] && echo "<!-- child deleted -->" >> "$lab/points/$parent"
  [ "$(cat "$lab/current" 2>/dev/null)" = "$5" ] && printf '%s' "$parent" > "$lab/current"
  exit 0;;
undefine)
  note "undefine $*"
  case "$*" in
  *--snapshots-metadata*) rm -f "$lab/points/"* "$lab/current";;
  *) if [ -n "$(ls "$lab/points")" ]; then echo "error: Requested operation is not valid: cannot delete inactive domain with snapshots" >&2; exit 1; fi;;
  esac
  rm -f "$lab/defined";;
migrate) note migrate; echo "error: operation failed: job 'migration out' unexpectedly failed" >&2; exit 1;;
*) note "unexpected $*"; exit 2;;
esac`

func newSnapshotLab(t *testing.T, vmID, state string) snapshotLab {
	t.Helper()
	lab := snapshotLab{dir: t.TempDir()}
	if err := os.Mkdir(filepath.Join(lab.dir, "points"), 0700); err != nil {
		t.Fatal(err)
	}
	lab.write(t, "defined", vmID)
	lab.write(t, "state", state)
	return lab
}

// use points the fake virsh at this host's store.
func (lab snapshotLab) use(t *testing.T) {
	t.Setenv("VMHOST_SNAPSHOT_LAB", lab.dir)
}

func (lab snapshotLab) write(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(lab.dir, name), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func (lab snapshotLab) read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(lab.dir, name))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(b)
}

func (lab snapshotLab) log(t *testing.T) []string {
	return strings.Split(strings.TrimSpace(lab.read(t, "log")), "\n")
}

func labPoint(snapshotID, parent string, domain []byte) string {
	point := `<domainsnapshot><name>` + managedSnapshotNativeName(snapshotID) + `</name><state>shutoff</state>`
	if parent != "" {
		point += `<parent><name>` + managedSnapshotNativeName(parent) + `</name></parent>`
	}
	return point + `<creationTime>1700000000</creationTime><memory snapshot='no'/><disks><disk name='vda' snapshot='external' type='file'>` +
		`<driver type='qcow2'/><source file='/srv/nex/vms/` + snapshotID + `.qcow2'/></disk></disks>` + string(domain) + `</domainsnapshot>`
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// settledCaptureForTest journals a settled capture of vm as snapshotID.
func settledCaptureForTest(t *testing.T, e *ManagedEngine, vm protocol.VMCreateSpec, snapshotID string) {
	t.Helper()
	command, capture, reservation := managedRecoveryEntryForTest(vm, snapshotID)
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(vm)
	if err != nil {
		t.Fatal(err)
	}
	capture.Dependencies = &dependencies
	if reservation.IntentSHA256, err = managedSnapshotIntentDigest(command, capture); err != nil {
		t.Fatal(err)
	}
	capture.ObservedAfter = cloneSnapshotObservation(&capture.ExpectedAfter)
	if err := e.saveSnapshotJournal(managedJournal{
		Command: command, Snapshot: &capture, RecoveryReservation: &reservation,
		RecoveryStage: "completed", RecoveryOutcome: "completed", RecoverySettled: true,
		Result: protocol.Result{OperationID: snapshotID, Status: "succeeded"}, Stage: "snapshot-completed",
	}); err != nil {
		t.Fatal(err)
	}
}

// movingSnapshotVM is a VM on its source host with the point snapshot-target, its child point
// snapshot-child, and a completed revert to snapshot-target the master is settling, so the
// target point carries revert disks and is current.
type movingSnapshotVM struct {
	source              *ManagedEngine
	sourceLab           snapshotLab
	revert              managedJournal
	descriptor          protocol.ClusterVMSnapshot
	targetXML, childXML string
	history             protocol.ClusterVMSnapshotHistory
	items               map[string][]byte
	moved               protocol.VMCreateSpec
	layout              MigrationLayout
	domain              []byte
}

func newMovingSnapshotVM(t *testing.T) movingSnapshotVM {
	t.Helper()
	fakeCommand(t, "virsh", snapshotLabVirsh)
	var m movingSnapshotVM
	m.source, m.revert, m.descriptor = managedSnapshotRevertFixture(t)
	captured := m.revert.SnapshotRevert.CapturedSpec
	settledCaptureForTest(t, m.source, captured, "snapshot-child")
	m.sourceLab = newSnapshotLab(t, captured.ID, "shut off")
	m.sourceLab.use(t)
	m.targetXML = labPoint("snapshot-target", "", m.revert.SnapshotRevert.TargetDomain)
	m.childXML = labPoint("snapshot-child", "snapshot-target", m.revert.SnapshotRevert.TargetDomain)
	m.sourceLab.write(t, "points/nex-snapshot-target", m.targetXML)
	m.sourceLab.write(t, "points/nex-snapshot-child", m.childXML)
	m.sourceLab.write(t, "current", "nex-snapshot-target")
	m.revert.SnapshotRevert.ObservedTargetNativeXMLSHA256 = sha256Hex([]byte(m.targetXML))
	if err := m.source.saveSnapshotJournal(m.revert); err != nil {
		t.Fatal(err)
	}
	var err error
	if m.history, m.items, err = m.source.SnapshotHistory(context.Background(), captured.ID, m.revert.Command.OperationID); err != nil {
		t.Fatal(err)
	}
	m.moved = m.revert.SnapshotRevert.ResultSpec
	m.moved.HostID, m.moved.Revision = "h2", m.moved.Revision+1
	targets, media, drivers := managedTargets(m.moved)
	m.layout = MigrationLayout{Spec: m.moved, Disks: m.revert.Disks, DiskChains: m.revert.DiskChains, Targets: targets, MediaTarget: media, DriversTarget: drivers}
	m.domain = m.revert.SnapshotRevert.ObservedDomain
	return m
}

func newSnapshotTarget(t *testing.T, vmID, state string) (*ManagedEngine, snapshotLab) {
	t.Helper()
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	if err := os.Mkdir(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	lab := newSnapshotLab(t, vmID, state)
	lab.use(t)
	return e, lab
}

func TestSnapshotHistoryExportCarriesThePointsAndTheSettlingJournal(t *testing.T) {
	m := newMovingSnapshotVM(t)
	vmID := m.moved.ID
	if _, _, err := m.source.SnapshotHistory(context.Background(), vmID, ""); err == nil {
		t.Fatal("exported a history while the revert awaits its settlement")
	}
	ids := func(items []protocol.ClusterVMSnapshotHistoryItem) []string {
		out := []string{}
		for _, item := range items {
			out = append(out, item.ID)
		}
		return out
	}
	if got := ids(m.history.Points); !slices.Equal(got, []string{"snapshot-child", "snapshot-target"}) {
		t.Fatalf("points %v", got)
	}
	if got := ids(m.history.Journals); !slices.Equal(got, []string{"snapshot-child", "snapshot-revert-op", "snapshot-target"}) {
		t.Fatalf("journals %v", got)
	}
	if m.history.Current != "snapshot-target" || m.history.Valid() != nil {
		t.Fatalf("history %+v valid=%v", m.history, m.history.Valid())
	}
	// The settling journal travels as the bytes the master settles: its receipt.
	raw, err := readSmall(filepath.Join(m.source.stateDir, "snapshot-revert-op.json"), managedSnapshotJournalLimit)
	if err != nil || m.history.Journals[1].SHA256 != sha256Hex(raw) || !bytes.Equal(m.items[sha256Hex(raw)], raw) {
		t.Fatalf("revert journal item differs from the settling journal: err=%v", err)
	}
	native, err := m.source.SnapshotHistoryNative(context.Background(), vmID)
	if err != nil || native != m.history.NativeSHA256 {
		t.Fatalf("native digest %q err=%v, history %q", native, err, m.history.NativeSHA256)
	}
	// The layout the master records with the settlement is the one the revert leaves.
	if _, err := m.source.MigrationLayout(context.Background(), vmID, false, ""); err == nil {
		t.Fatal("exported a layout while the revert awaits its settlement")
	}
	layout, err := m.source.MigrationLayout(context.Background(), vmID, false, m.revert.Command.OperationID)
	if err != nil || !slices.Equal(layout.Disks, m.revert.CurrentProjection.Disks) || layout.Spec.Revision != m.revert.SnapshotRevert.ResultSpec.Revision {
		t.Fatalf("settlement layout %+v err=%v", layout, err)
	}
}

func TestSnapshotHistoryAdoptedOnTheNewHost(t *testing.T) {
	ctx := context.Background()
	m := newMovingSnapshotVM(t)
	vmID := m.moved.ID
	target, lab := newSnapshotTarget(t, vmID, "running")
	if err := target.StageSnapshotHistory("move-1", m.items); err != nil {
		t.Fatal(err)
	}
	// A first attempt adopted the history but never recorded the arrival.
	pending := managedJournal{
		Command: protocol.Command{OperationID: MigrationJournalID("move-1"), Kind: "vm-update", VM: &m.moved},
		Result:  protocol.Result{OperationID: MigrationJournalID("move-1"), Status: "pending"}, Stage: "migrating-in",
		Disks: m.layout.Disks, DiskChains: m.layout.DiskChains, Targets: m.layout.Targets,
		MediaTarget: m.layout.MediaTarget, DriversTarget: m.layout.DriversTarget, Domain: m.domain,
	}
	if err := target.save(pending); err != nil {
		t.Fatal(err)
	}
	if err := target.adoptSnapshotHistory(ctx, "move-1", &pending, m.history); err != nil {
		t.Fatal(err)
	}
	revertPath := filepath.Join(target.stateDir, "snapshot-revert-op.json")
	settledOnce, err := os.ReadFile(revertPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := target.AdoptMigratedVM(ctx, "move-1", m.moved, m.layout, m.domain, &m.history); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"nex-snapshot-target": m.targetXML, "nex-snapshot-child": m.childXML} {
		if got := lab.read(t, "points/"+name); got != want || m.sourceLab.read(t, "points/"+name) != want {
			t.Fatalf("%s on the new host:\n%s\nwant the source's bytes:\n%s", name, got, want)
		}
	}
	log := lab.log(t)
	if lab.read(t, "current") != "nex-snapshot-target" || slices.Index(log, "redefine nex-snapshot-target") > slices.Index(log, "redefine nex-snapshot-child") {
		t.Fatalf("current %q, calls %q", lab.read(t, "current"), log)
	}
	if n := len(slices.DeleteFunc(slices.Clone(log), func(call string) bool { return !strings.HasPrefix(call, "current ") })); n != 1 {
		t.Fatalf("made a point current %d times; a repeat clears the current point's revert disks: %q", n, log)
	}
	if settled, err := os.ReadFile(revertPath); err != nil || !bytes.Equal(settled, settledOnce) {
		t.Fatalf("replay rewrote the installed revert journal: err=%v", err)
	}
	revert, err := target.readJournal("snapshot-revert-op.json")
	if err != nil || !revert.RecoverySettled || revert.Result.Status != "succeeded" {
		t.Fatalf("settling revert installed as %+v err=%v", revert, err)
	}
	for _, id := range []string{"snapshot-target", "snapshot-child"} {
		want, _ := os.ReadFile(filepath.Join(m.source.stateDir, id+".json"))
		if got, err := os.ReadFile(filepath.Join(target.stateDir, id+".json")); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("capture journal %s not installed byte for byte: err=%v", id, err)
		}
	}
	arrival, err := target.readJournal(MigrationJournalID("move-1") + ".json")
	if err != nil || arrival.Result.Status != "succeeded" || arrival.SnapshotAdoption == nil || arrival.SnapshotAdoption.Epoch != 2 ||
		arrival.SnapshotAdoption.Native["snapshot-target"] != sha256Hex([]byte(m.targetXML)) {
		t.Fatalf("arrival %+v err=%v", arrival.SnapshotAdoption, err)
	}
	if _, err := os.Stat(migrationHistoryDir(target.stateDir, "move-1")); !os.IsNotExist(err) {
		t.Fatalf("staged history kept after the adoption: %v", err)
	}
	// A replay of the succeeded adoption re-stages the history first; that copy goes too.
	if err := target.StageSnapshotHistory("move-1", m.items); err != nil {
		t.Fatal(err)
	}
	if _, err := target.AdoptMigratedVM(ctx, "move-1", m.moved, m.layout, m.domain, &m.history); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(migrationHistoryDir(target.stateDir, "move-1")); !os.IsNotExist(err) {
		t.Fatalf("staged history kept after a replayed adoption: %v", err)
	}
	js, err := target.journals()
	if err != nil {
		t.Fatal(err)
	}
	if cur, err := managedCurrent(js, vmID); err != nil || cur.Command.OperationID != MigrationJournalID("move-1") {
		t.Fatalf("current definition %s err=%v", cur.Command.OperationID, err)
	}
	// Revert and delete work here: the capture journal and the adopted metadata bind the point.
	source, err := target.snapshotRevertSource(js, m.descriptor)
	if err != nil {
		t.Fatal(err)
	}
	if digest, err := target.verifiedSnapshotRevertTargetDigest(ctx, js, source); err != nil || digest != sha256Hex([]byte(m.targetXML)) {
		t.Fatalf("revert target digest %q err=%v", digest, err)
	}
	if _, adopted, err := nativeSnapshotPoints(ctx, vmID); err != nil || !strings.Contains(string(adopted["snapshot-child"]), "<name>nex-snapshot-target</name>") ||
		strings.Contains(string(adopted["snapshot-target"]), "<parent>") {
		t.Fatalf("delete does not see the adopted points' tree: %v", err)
	}
	// A new owner epoch takes precedence over the source's higher operation order.
	lab.write(t, "points/nex-snapshot-target", strings.Replace(m.targetXML, "</disks>", "</disks><revertDisks/>", 1))
	here := managedJournal{
		Command: protocol.Command{OperationID: "revert-here", Kind: "snapshot-revert", VM: &m.moved, Snapshot: &protocol.VMSnapshotRequest{SnapshotID: "snapshot-target"}},
		Result:  protocol.Result{Status: "succeeded"}, RecoveryStage: "completed", RecoveryOutcome: "completed", RecoverySettled: true,
		RecoveryReservation: &protocol.ClusterVMRecoveryReservation{Epoch: 3, OwnerOperationOrder: 1},
		SnapshotRevert:      &managedSnapshotRevertRecord{ObservedTargetNativeXMLSHA256: sha256Hex([]byte(lab.read(t, "points/nex-snapshot-target")))},
	}
	if _, err := target.verifiedSnapshotRevertTargetDigest(ctx, append(js, here), source); err != nil {
		t.Fatalf("revert since the move not taken as the latest: %v", err)
	}
	if _, err := target.verifiedSnapshotRevertTargetDigest(ctx, js, source); err == nil {
		t.Fatal("changed metadata accepted against the adopted binding")
	}
}

// A move can carry two unsettled journals when it resolves a dead owner's
// capture and also carries the VM's last settlement receipt.
func TestSnapshotHistoryWithTwoUnsettledJournalsIsAdopted(t *testing.T) {
	m := newMovingSnapshotVM(t)
	child, err := m.source.readJournal("snapshot-child.json")
	if err != nil {
		t.Fatal(err)
	}
	child.RecoverySettled, child.Result.Status = false, "pending"
	raw, err := json.Marshal(child)
	if err != nil {
		t.Fatal(err)
	}
	history, items := m.history, maps.Clone(m.items)
	history.Journals = slices.Clone(history.Journals)
	delete(items, history.Journals[0].SHA256)
	history.Journals[0].SHA256, items[sha256Hex(raw)] = sha256Hex(raw), raw
	target, _ := newSnapshotTarget(t, m.moved.ID, "shut off")
	if err := target.StageSnapshotHistory("move-1", items); err != nil {
		t.Fatal(err)
	}
	if _, err := target.AdoptMigratedVM(context.Background(), "move-1", m.moved, m.layout, m.domain, &history); err != nil {
		t.Fatalf("adoption: %v", err)
	}
	for _, id := range []string{"snapshot-child", "snapshot-revert-op"} {
		if j, err := target.readJournal(id + ".json"); err != nil || !j.RecoverySettled || j.Result.Status != "succeeded" {
			t.Fatalf("%s installed as settled=%v status=%q err=%v", id, j.RecoverySettled, j.Result.Status, err)
		}
	}
}

// Carry only the latest revert per point so repeated reverts cannot exhaust
// the history's journal limit and block settlement.
func TestSnapshotHistoryExportsOnlyTheLatestRevertToAPoint(t *testing.T) {
	m := newMovingSnapshotVM(t)
	markSnapshotSettled(&m.revert)
	if err := m.source.saveSnapshotJournal(m.revert); err != nil {
		t.Fatal(err)
	}
	later := m.revert
	command := later.Command
	command.OperationID = "snapshot-revert-later"
	reservation := *later.RecoveryReservation
	reservation.OperationID, reservation.OwnerOperationOrder = command.OperationID, reservation.OwnerOperationOrder+1
	var err error
	if reservation.IntentSHA256, err = managedSnapshotRevertIntentDigest(command, *later.SnapshotRevert); err != nil {
		t.Fatal(err)
	}
	later.Command, later.RecoveryReservation, later.Result.OperationID = command, &reservation, command.OperationID
	if err = m.source.saveSnapshotJournal(later); err != nil {
		t.Fatal(err)
	}
	history, _, err := m.source.SnapshotHistory(context.Background(), m.moved.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, item := range history.Journals {
		ids = append(ids, item.ID)
	}
	if !slices.Equal(ids, []string{"snapshot-child", "snapshot-revert-later", "snapshot-target"}) {
		t.Fatalf("journals %v", ids)
	}
}

func TestSnapshotHistoryCorruptItemIsNeverInstalled(t *testing.T) {
	for _, corruption := range []string{"staged bytes", "invalid journal"} {
		t.Run(corruption, func(t *testing.T) {
			m := newMovingSnapshotVM(t)
			target, lab := newSnapshotTarget(t, m.moved.ID, "running")
			history, items := m.history, maps.Clone(m.items)
			child := history.Journals[0]
			if corruption == "staged bytes" {
				if err := target.StageSnapshotHistory("move-1", items); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(migrationHistoryDir(target.stateDir, "move-1"), child.SHA256), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				bad := bytes.Replace(items[child.SHA256], []byte(`"snapshot_id":"snapshot-child"`), []byte(`"snapshot_id":"snapshot-other"`), 1)
				delete(items, child.SHA256)
				items[sha256Hex(bad)] = bad
				history.Journals = slices.Clone(history.Journals)
				history.Journals[0].SHA256 = sha256Hex(bad)
				if err := target.StageSnapshotHistory("move-1", items); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := target.AdoptMigratedVM(context.Background(), "move-1", m.moved, m.layout, m.domain, &history); err == nil {
				t.Fatal("adopted a corrupt history")
			}
			js, err := target.journals()
			if err != nil || len(js) != 1 || js[0].Command.OperationID != MigrationJournalID("move-1") || js[0].Result.Status != "pending" {
				t.Fatalf("journals after the refusal: %d err=%v", len(js), err)
			}
			if lab.read(t, "log") != "" || lab.read(t, "points/nex-snapshot-target") != "" {
				t.Fatalf("libvirt changed: %q", lab.read(t, "log"))
			}
		})
	}
}

// Aborting an arrival must also clear the installed snapshot journals
// because this host no longer defines the VM.
func TestAbortedArrivalArchivesTheAdoptedHistory(t *testing.T) {
	ctx := context.Background()
	m := newMovingSnapshotVM(t)
	target, lab := newSnapshotTarget(t, m.moved.ID, "shut off")
	if err := target.StageSnapshotHistory("move-1", m.items); err != nil {
		t.Fatal(err)
	}
	if _, err := target.AdoptMigratedVM(ctx, "move-1", m.moved, m.layout, m.domain, &m.history); err != nil {
		t.Fatal(err)
	}
	if err := target.AbortMigratedVM(ctx, "move-1", m.moved.ID); err != nil {
		t.Fatal(err)
	}
	js, err := target.journals()
	if err != nil || len(js) != 0 || lab.read(t, "points/nex-snapshot-target") != "" || lab.read(t, "defined") != "" {
		t.Fatalf("left %d journals, err=%v, log %q", len(js), err, lab.log(t))
	}
}

// libvirt refuses to undefine a domain with snapshot metadata, so releasing a moved VM with
// points failed and the source kept defining it.
func TestReleaseMigratedVMDropsSnapshotMetadata(t *testing.T) {
	m := newMovingSnapshotVM(t)
	if err := os.WriteFile(snapshotDetachedPath(m.source.stateDir, m.moved.ID), []byte(`{"points":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	// The source settled its revert before the move.
	markSnapshotSettled(&m.revert)
	if err := m.source.saveSnapshotJournal(m.revert); err != nil {
		t.Fatal(err)
	}
	if err := m.source.ReleaseMigratedVM(context.Background(), "move-1", m.moved.ID, false); err != nil {
		t.Fatal(err)
	}
	js, err := m.source.journals()
	if err != nil || len(js) != 0 || m.sourceLab.read(t, "points/nex-snapshot-child") != "" || m.sourceLab.read(t, "defined") != "" {
		t.Fatalf("left %d journals, err=%v, log %q", len(js), err, m.sourceLab.log(t))
	}
	if _, err := os.Stat(snapshotDetachedPath(m.source.stateDir, m.moved.ID)); !os.IsNotExist(err) {
		t.Fatalf("detached metadata kept after the release: %v", err)
	}
}

func TestLiveMigrationDetachesSnapshotsAndRestoresThemOnFailure(t *testing.T) {
	ctx := context.Background()
	fakeCommand(t, "virsh", snapshotLabVirsh)
	e, lab := newSnapshotTarget(t, managedTestVM().ID, "running")
	vmID := managedTestVM().ID
	domain := []byte("<domain/>")
	root := labPoint("snapshot-root", "", domain)
	child := labPoint("snapshot-leaf", "snapshot-root", domain)
	lab.write(t, "points/nex-snapshot-root", root)
	lab.write(t, "points/nex-snapshot-leaf", child)
	lab.write(t, "current", "nex-snapshot-leaf")
	native, err := e.SnapshotHistoryNative(ctx, vmID)
	if err != nil || native == "" {
		t.Fatalf("native %q err=%v", native, err)
	}
	if err := e.MigrateVMLive(ctx, vmID, "qemu+tls://target/system", "tcp://target", domain, strings.Repeat("0", 64), nil); err == nil || lab.read(t, "log") != "" {
		t.Fatalf("migrated points the cluster master does not hold: err=%v log=%q", err, lab.read(t, "log"))
	}
	if err := e.MigrateVMLive(ctx, vmID, "qemu+tls://target/system", "tcp://target", domain, native, nil); err == nil {
		t.Fatal("the failed migration was reported as done")
	}
	log := lab.log(t)
	leaf, rootDelete, migrate := slices.Index(log, "delete nex-snapshot-leaf --metadata"), slices.Index(log, "delete nex-snapshot-root --metadata"), slices.Index(log, "migrate")
	if leaf < 0 || rootDelete < leaf || migrate < rootDelete {
		t.Fatalf("detached out of order or not before migrating: %q", log)
	}
	if lab.read(t, "points/nex-snapshot-root") != root || lab.read(t, "points/nex-snapshot-leaf") != child || lab.read(t, "current") != "nex-snapshot-leaf" {
		t.Fatalf("points not restored as they were: current %q, log %q", lab.read(t, "current"), log)
	}
	if _, err := os.Stat(snapshotDetachedPath(e.stateDir, vmID)); !os.IsNotExist(err) {
		t.Fatalf("detached metadata kept after restoring it: %v", err)
	}
	if err := e.AttachSnapshotMetadata(ctx, vmID); err != nil {
		t.Fatal(err)
	}
}

// A move interrupted between detaching and migrating, with the parent already rewritten by the
// child's delete and the current point moved, is restored from the saved bytes.
func TestAttachSnapshotMetadataRestoresAPartialDetach(t *testing.T) {
	ctx := context.Background()
	fakeCommand(t, "virsh", snapshotLabVirsh)
	e, lab := newSnapshotTarget(t, managedTestVM().ID, "running")
	vmID := managedTestVM().ID
	root := labPoint("snapshot-root", "", []byte("<domain/>"))
	leaf := labPoint("snapshot-leaf", "snapshot-root", []byte("<domain/>"))
	saved := detachedSnapshotMetadata{Current: "snapshot-leaf", Points: []detachedSnapshotPoint{{ID: "snapshot-root", XML: []byte(root)}, {ID: "snapshot-leaf", XML: []byte(leaf)}}}
	b, _ := json.Marshal(saved)
	if err := os.WriteFile(snapshotDetachedPath(e.stateDir, vmID), b, 0600); err != nil {
		t.Fatal(err)
	}
	lab.write(t, "points/nex-snapshot-root", root+"<!-- child deleted -->\n")
	lab.write(t, "current", "nex-snapshot-root")
	if err := e.AttachSnapshotMetadata(ctx, vmID); err != nil {
		t.Fatal(err)
	}
	if lab.read(t, "points/nex-snapshot-root") != root || lab.read(t, "points/nex-snapshot-leaf") != leaf || lab.read(t, "current") != "nex-snapshot-leaf" {
		t.Fatalf("restored root %q current %q", lab.read(t, "points/nex-snapshot-root"), lab.read(t, "current"))
	}
}

// orphanCaptureForTest is the intent journal of a capture of vm's disk base into overlay, as its
// owner saved it before reserving, with the reservation the master holds and vm's layout.
func orphanCaptureForTest(t *testing.T, vm protocol.VMCreateSpec, base, overlay string, firmware []managedSnapshotFirmwareArtifact) ([]byte, protocol.ClusterVMRecoveryReservation, MigrationLayout) {
	t.Helper()
	command := protocol.Command{OperationID: "snapshot-orphan", Kind: "snapshot-create", VM: &vm, Snapshot: &protocol.VMSnapshotRequest{Name: "orphan", Description: "<before upgrade>"}}
	targets, media, drivers := managedTargets(vm)
	disk := managedDisk{Type: "file", Device: "disk", Driver: driverXML{Type: "qcow2"}, Source: &sourceXML{File: base}, Target: targetXML{Dev: targets[0]}}
	artifactPath := filepath.Dir(overlay)
	if _, _, ok := lvmVolumeOf(base); ok {
		disk.Type, disk.Source = "block", &sourceXML{Dev: base}
	}
	domain := managedDomain{Type: "kvm", UUID: vm.ID}
	domain.Devices.Disks = []managedDisk{disk}
	beforeDomain, err := xml.Marshal(domain)
	if err != nil {
		t.Fatal(err)
	}
	definition, err := snapshotDefinitionDigest(beforeDomain)
	if err != nil {
		t.Fatal(err)
	}
	observation := func(source string, layers ...string) managedSnapshotObservation {
		return managedSnapshotObservation{DomainState: "running", DefinitionSHA256: definition, Disks: []managedSnapshotDiskObservation{{
			Target: targets[0], StorageID: vm.Disks[0].StorageID, StorageGeneration: 1, StorageIdentitySHA256: strings.Repeat("a", 64), Source: source, Layers: layers,
		}}}
	}
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(vm)
	if err != nil {
		t.Fatal(err)
	}
	record := managedSnapshotRecord{
		SnapshotID: command.OperationID, Name: "orphan", Description: command.Snapshot.Description, CreatedAt: time.Unix(1700000000, 0).UTC(),
		BeforeDomain: beforeDomain, Before: observation(base, base), ExpectedAfter: observation(overlay, overlay, base), Firmware: firmware,
		StorageDependencies: []managedSnapshotStorageDependency{{StorageID: vm.Disks[0].StorageID, Generation: 1, IdentitySHA256: strings.Repeat("a", 64), SnapshotArtifactPath: artifactPath}},
		Dependencies:        &dependencies,
	}
	intent, err := json.Marshal(managedJournal{
		Command: command, Snapshot: &record, Stage: "snapshot-local-intent", RecoveryStage: "local-intent",
		Result: protocol.Result{OperationID: command.OperationID, Status: "pending", ObservedAt: record.CreatedAt},
		Disks:  []string{base}, DiskChains: [][]string{{base}}, Domain: beforeDomain,
	})
	if err != nil {
		t.Fatal(err)
	}
	intentDigest, err := managedSnapshotIntentDigest(command, record)
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := json.Marshal(vm)
	disks, _ := json.Marshal(vm.Disks)
	reservation := protocol.ClusterVMRecoveryReservation{
		OperationID: command.OperationID, Kind: "snapshot-create", OwnerOperationOrder: 7, ClusterID: vm.ClusterID, VMID: vm.ID, OwnerHostID: vm.HostID,
		Epoch: 4, SpecRevision: vm.Revision, SpecSHA256: sha256Hex(spec), DiskIdentitySHA256: sha256Hex(disks), IntentSHA256: intentDigest,
	}
	return intent, reservation, MigrationLayout{Spec: vm, Disks: []string{base}, DiskChains: [][]string{{base}}, Targets: targets, MediaTarget: media, DriversTarget: drivers}
}

const orphanQemuImg = `for last; do :; done
case "$1" in
map) case " $VMHOST_WRITTEN " in
  *" $last "*) echo '[{"start":0,"length":65536,"depth":0,"present":true,"zero":false,"data":true}]';;
  *) echo '[{"start":0,"length":65536,"depth":1,"present":false,"zero":true,"data":false}]';;
  esac;;
info) case "$*" in
  *--backing-chain*) printf '[{"filename":"%s","format":"qcow2","backing-filename":"%s"},{"filename":"%s","format":"qcow2"}]' "$last" "$VMHOST_BASE" "$VMHOST_BASE";;
  *) if [ "$last" = "$VMHOST_BASE" ]; then
       printf '{"filename":"%s","format":"qcow2"}' "$last"
     else
       printf '{"filename":"%s","format":"qcow2","backing-filename":"%s"}' "$last" "$VMHOST_BASE"
     fi;;
  esac;;
*) exit 2;;
esac`

// The dead-owner rule: a capture its owner left unsettled took effect when the guest wrote
// into its new layer, and is discarded, layers and firmware copies, when every layer is empty.
func TestOrphanSnapshotResolvesFromSharedStorage(t *testing.T) {
	for _, tc := range []struct {
		name        string
		lvm, uefi   bool
		written     bool
		wantOutcome string
	}{
		{"nfs written", false, false, true, "completed"},
		{"nfs empty", false, false, false, "failed-before-effects"},
		{"nfs uefi written", false, true, true, "completed"},
		{"nfs uefi empty", false, true, false, "failed-before-effects"},
		{"lvm written", true, false, true, "completed"},
		{"lvm empty", true, false, false, "failed-before-effects"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			vm := managedTestVM()
			vm.NICs, vm.MediaID = nil, ""
			dir := filepath.Join(t.TempDir(), "nex/vms", vm.Folder)
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			base := filepath.Join(dir, "disk-0.qcow2")
			overlay, err := snapshotOverlayPath(dir, vm.ID, "snapshot-orphan", "vda")
			if err != nil {
				t.Fatal(err)
			}
			volumes := map[string]bool{}
			if tc.lvm {
				vm.Disks[0].StorageID = "lvm"
				base = lvmVolumePath(lvmTestVG, lvmDiskName(vm.ID, 0))
				if overlay, err = snapshotOverlayPath("/dev/"+lvmTestVG, vm.ID, "snapshot-orphan", "vda"); err != nil {
					t.Fatal(err)
				}
				volumes[filepath.Base(base)], volumes[filepath.Base(overlay)] = true, false
				fakeLVM(t, volumes)
			} else if err := os.WriteFile(overlay, []byte("qcow2"), 0600); err != nil {
				t.Fatal(err)
			}
			var firmware []managedSnapshotFirmwareArtifact
			copyPath := filepath.Join(dir, "snapshot-snapshot-orphan-nvram")
			if tc.uefi {
				source := filepath.Join(dir, "nvram.fd")
				for _, path := range []string{source, copyPath} {
					if err := os.WriteFile(path, []byte("variables"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				manifest, err := managedSnapshotManifest(ctx, source)
				if err != nil {
					t.Fatal(err)
				}
				firmware = []managedSnapshotFirmwareArtifact{{Kind: "nvram", SourcePath: source, SnapshotPath: copyPath, SourceManifest: manifest}}
			}
			intent, reservation, layout := orphanCaptureForTest(t, vm, base, overlay, firmware)
			t.Setenv("VMHOST_BASE", base)
			if tc.written {
				t.Setenv("VMHOST_WRITTEN", overlay)
			}
			fakeCommand(t, "qemu-img", orphanQemuImg)
			fakeCommand(t, "virsh", snapshotLabVirsh)
			moved := vm
			moved.HostID, moved.Revision = "h2", vm.Revision+1
			target, lab := newSnapshotTarget(t, vm.ID, "shut off")
			if tc.lvm {
				registerOrphanTestLVM(t, target, vm)
			}
			var out OrphanSnapshotResolution
			for range 2 { // a repeat gives the same answer
				again, err := target.ResolveOrphanSnapshot(ctx, "move-1", vm, layout, reservation, intent, nil, "")
				if err != nil {
					t.Fatal(err)
				}
				if out.Journal != nil && (!bytes.Equal(again.Journal, out.Journal) || !reflect.DeepEqual(again.Evidence, out.Evidence)) {
					t.Fatal("a repeated resolution answered differently")
				}
				out = again
			}
			if out.Outcome != tc.wantOutcome || out.Evidence.Outcome != tc.wantOutcome || out.Evidence.JournalSHA256 != sha256Hex(out.Journal) {
				t.Fatalf("outcome %q evidence %+v", out.Outcome, out.Evidence)
			}
			layerKept := volumes[filepath.Base(overlay)]
			if !tc.lvm {
				_, statErr := os.Stat(overlay)
				layerKept = statErr == nil
			}
			_, copyErr := os.Stat(copyPath)
			if !tc.written {
				if _, ok := volumes[filepath.Base(overlay)]; ok || !tc.lvm && layerKept || tc.uefi && !os.IsNotExist(copyErr) ||
					out.History != nil || out.Items != nil || !slices.Equal(out.Layout.Disks, layout.Disks) {
					t.Fatalf("discarded capture left layer=%v copy=%v history=%+v layout=%v", layerKept, copyErr, out.History, out.Layout.Disks)
				}
				return
			}
			if !tc.lvm && !layerKept || out.Evidence.Snapshot == nil || !slices.Equal(out.Layout.Disks, []string{overlay}) ||
				!slices.Equal(out.Layout.DiskChains[0], []string{overlay, base}) {
				t.Fatalf("capture that took effect: layout %v evidence %+v", out.Layout, out.Evidence)
			}
			// The master binds the history; the next host adopts the point as any other.
			native := resolvedItem(t, out, "snapshot-orphan")
			if out.History.Current != "snapshot-orphan" || len(out.History.Points) != 1 || len(out.History.Journals) != 1 ||
				out.History.Journals[0].SHA256 != sha256Hex(out.Journal) {
				t.Fatalf("history after the capture: %+v", out.History)
			}
			adoptResolution(t, target, out, moved)
			if lab.read(t, "points/nex-snapshot-orphan") != string(native) || lab.read(t, "current") != "nex-snapshot-orphan" {
				t.Fatalf("point not adopted: %q", lab.log(t))
			}
			settled, err := target.readJournal("snapshot-orphan.json")
			if err != nil || !settled.RecoverySettled || settled.Result.Status != "succeeded" || settled.Snapshot.NativeXMLSHA256 != sha256Hex(native) ||
				tc.uefi && !settled.Snapshot.Firmware[0].SnapshotManifest.Exists {
				t.Fatalf("capture journal %+v err=%v", settled.Snapshot, err)
			}
			var parsed managedNativeSnapshotXML
			if err := xml.Unmarshal(native, &parsed); err != nil || parsed.State != "disk-snapshot" || parsed.Description != "<before upgrade>" ||
				len(parsed.Disks) != 1 || parsed.Disks[0].Source.File+parsed.Disks[0].Source.Dev != overlay {
				t.Fatalf("point metadata %+v err=%v:\n%s", parsed, err, native)
			}
		})
	}
}

// If the owner stops before formatting the volume as qcow2, no disk can
// have switched to it. Recovery can discard the unwritten layer and capture.
func TestSnapshotLayerWrittenTreatsAnUnformattedLayerAsNotWritten(t *testing.T) {
	fakeCommand(t, "qemu-img", `case "$VMHOST_MAP" in
unformatted) echo "qemu-img: Could not open '$6': Image is not in qcow2 format" >&2; exit 1;;
broken) echo "qemu-img: Could not open '$6': Permission denied" >&2; exit 1;;
*) echo "[{\"start\":0,\"length\":65536,\"depth\":1},{\"start\":65536,\"length\":65536,\"depth\":$VMHOST_MAP}]";;
esac`)
	for _, tc := range []struct {
		mapped       string
		written, err bool
	}{{"0", true, false}, {"1", false, false}, {"unformatted", false, false}, {"broken", false, true}} {
		t.Setenv("VMHOST_MAP", tc.mapped)
		written, err := snapshotLayerWritten(context.Background(), "/dev/vg/layer")
		if written != tc.written || (err != nil) != tc.err {
			t.Fatalf("%s: written=%v err=%v", tc.mapped, written, err)
		}
	}
}

// resolvedItem is the metadata of point id in the history a resolution left.
func resolvedItem(t *testing.T, out OrphanSnapshotResolution, id string) []byte {
	t.Helper()
	for _, point := range out.History.Points {
		for _, item := range out.Items {
			if point.ID == id && item.SHA256 == point.SHA256 {
				return item.Data
			}
		}
	}
	t.Fatalf("point %s is not among the resolution's new items", id)
	return nil
}

// adoptResolution stages what a resolution added to the history and adopts the VM moved with
// it, as the master's import step does next.
func adoptResolution(t *testing.T, e *ManagedEngine, out OrphanSnapshotResolution, moved protocol.VMCreateSpec) {
	t.Helper()
	items := map[string][]byte{}
	for _, item := range out.Items {
		items[item.SHA256] = item.Data
	}
	if err := e.StageSnapshotHistory("move-1", items); err != nil {
		t.Fatal(err)
	}
	if _, err := e.AdoptMigratedVM(context.Background(), "move-1", moved, out.Layout, []byte("<domain/>"), out.History); err != nil {
		t.Fatal(err)
	}
}

// orphanImages fakes qemu-img over an image table in $VMHOST_IMAGES: chains holds one
// "<image> <backing>" line per image, raw the images that carry no qcow2 header, written the
// images a guest wrote into, log each commit.
// A commit empties its image, as qemu-img commit does, and every image ends at 4 KiB.
const orphanImages = `images="$VMHOST_IMAGES"
for last; do :; done
case "$1" in
info)
  out=; p="$last"
  while [ -n "$p" ]; do
    case " $* " in *" --backing-chain "*) ;; *) single=true;; esac
    b=$(awk -v p="$p" '$1 == p { print $2 }' "$images/chains")
    f=qcow2; grep -qxF "$p" "$images/raw" 2>/dev/null && f=raw
    if [ "$f" = raw ]; then
      case " $* " in *" -f qcow2 "*) echo "qemu-img: Could not open '$p': Image is not in qcow2 format" >&2; exit 1;; esac
    fi
    entry="{\"filename\":\"$p\",\"format\":\"$f\",\"virtual-size\":1073741824"
    [ -n "$b" ] && entry="$entry,\"backing-filename\":\"$b\""
    out="$out${out:+,}$entry}"
    p="$b"
    [ "$single" = true ] && break
  done
  if [ "$single" = true ]; then echo "$out"; else echo "[$out]"; fi;;
map) if grep -qxF "$last" "$images/written" 2>/dev/null; then echo '[{"start":0,"length":65536,"depth":0}]'; else echo '[{"start":0,"length":65536,"depth":1}]'; fi;;
commit) echo "commit $last" >> "$images/log"; grep -vxF "$last" "$images/written" > "$images/kept"; mv "$images/kept" "$images/written";;
rebase) echo "rebase $last $6" >> "$images/log"; awk -v p="$last" -v b="$6" '$1 == p { print $1, b; next } { print }' "$images/chains" > "$images/rechained"; mv "$images/rechained" "$images/chains";;
measure) echo '{"fully-allocated":1074003968}';;
check) echo '{"image-end-offset": 4096}';;
*) exit 2;;
esac`

// orphanLab is a stopped VM whose owner died during a snapshot operation, with the history the
// cluster master holds for it, and the host it is being relocated to (target).
type orphanLab struct {
	t        *testing.T
	vm       protocol.VMCreateSpec
	target   *ManagedEngine
	lvm      bool
	dir      string
	images   string
	volumes  map[string]bool
	points   map[string][]byte
	journals map[string][]byte
	current  string
}

func newOrphanLab(t *testing.T, lvm bool) *orphanLab {
	t.Helper()
	l := &orphanLab{t: t, vm: managedTestVM(), lvm: lvm, images: t.TempDir(), volumes: map[string]bool{}, points: map[string][]byte{}, journals: map[string][]byte{}}
	l.vm.NICs, l.vm.MediaID, l.vm.Revision = nil, "", 3
	l.dir = filepath.Join(t.TempDir(), "nex/vms", l.vm.Folder)
	if err := os.MkdirAll(l.dir, 0700); err != nil {
		t.Fatal(err)
	}
	if lvm {
		l.vm.Disks[0].StorageID = "lvm"
		fakeLVM(t, l.volumes)
		runLVM := nativeRun
		setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if (name == "lvs" && slices.Contains(args, "lv_size")) || (name == "blockdev" && slices.Contains(args, "--getsize64")) {
				return []byte("1077936128"), nil
			}
			return runLVM(ctx, name, args...)
		})
	}
	l.write("chains", "")
	l.write("written", "")
	t.Setenv("VMHOST_IMAGES", l.images)
	fakeCommand(t, "qemu-img", orphanImages)
	fakeCommand(t, "virsh", snapshotLabVirsh)
	l.target, _ = newSnapshotTarget(t, l.vm.ID, "shut off")
	if lvm {
		registerOrphanTestLVM(t, l.target, l.vm)
	}
	return l
}

func (l *orphanLab) write(name, content string) {
	l.t.Helper()
	if err := os.WriteFile(filepath.Join(l.images, name), []byte(content), 0600); err != nil {
		l.t.Fatal(err)
	}
}

// layer is the path of a layer named name, as an operation names it on the lab's storage.
func (l *orphanLab) layer(operation string) string {
	l.t.Helper()
	root := l.dir
	if l.lvm {
		root = "/dev/" + lvmTestVG
	}
	path, err := snapshotOverlayPath(root, l.vm.ID, operation, "vda")
	if err != nil {
		l.t.Fatal(err)
	}
	return path
}

// image puts an image on the lab's storage over backing ("" for none).
func (l *orphanLab) image(path, backing string) {
	l.t.Helper()
	chains, err := os.ReadFile(filepath.Join(l.images, "chains"))
	if err != nil {
		l.t.Fatal(err)
	}
	l.write("chains", string(chains)+path+" "+backing+"\n")
	if _, name, ok := lvmVolumeOf(path); ok {
		l.volumes[name] = true
	} else if err := os.WriteFile(path, []byte("qcow2"), 0600); err != nil {
		l.t.Fatal(err)
	}
}

func (l *orphanLab) exists(path string) bool {
	if _, name, ok := lvmVolumeOf(path); ok {
		_, found := l.volumes[name]
		return found
	}
	_, err := os.Stat(path)
	return err == nil
}

func (l *orphanLab) remove(path string) {
	if _, name, ok := lvmVolumeOf(path); ok {
		delete(l.volumes, name)
	} else if err := os.Remove(path); err != nil {
		l.t.Fatal(err)
	}
}

func (l *orphanLab) domain(source string) []byte {
	disk := managedDisk{Type: "file", Device: "disk", Driver: driverXML{Type: "qcow2"}, Source: &sourceXML{File: source}, Target: targetXML{Dev: "vda"}}
	if _, _, ok := lvmVolumeOf(source); ok {
		disk.Type, disk.Source = "block", &sourceXML{Dev: source}
	}
	domain := managedDomain{Type: "kvm", Name: l.vm.Name, UUID: l.vm.ID}
	domain.Devices.Disks = []managedDisk{disk}
	if l.vm.Boot.TPMEnabled() {
		domain.Devices.TPM = emulatedTPM()
	}
	raw, err := xml.Marshal(domain)
	if err != nil {
		l.t.Fatal(err)
	}
	return raw
}

// observation is the stopped VM on the disk chain layers.
func (l *orphanLab) observation(layers ...string) managedSnapshotObservation {
	l.t.Helper()
	digest, err := snapshotDefinitionDigest(l.domain(layers[0]))
	if err != nil {
		l.t.Fatal(err)
	}
	return managedSnapshotObservation{DomainState: "shut off", DefinitionSHA256: digest, Disks: []managedSnapshotDiskObservation{{
		Target: "vda", StorageID: l.vm.Disks[0].StorageID, StorageGeneration: 1, StorageIdentitySHA256: strings.Repeat("a", 64), Source: layers[0], Layers: layers,
	}}}
}

// point records the point id, taken over the disk saved and leaving the VM on layer.
func (l *orphanLab) point(id, parent, layer, saved string) {
	kind, attr := "file", "file"
	if l.lvm {
		kind, attr = "block", "dev"
	}
	x := "<domainsnapshot>\n  <name>nex-" + id + "</name>\n  <state>shutoff</state>\n"
	if parent != "" {
		x += "  <parent>\n    <name>nex-" + parent + "</name>\n  </parent>\n"
	}
	x += "  <creationTime>1700000000</creationTime>\n  <memory snapshot='no'/>\n  <disks>\n    <disk name='vda' snapshot='external' type='" + kind +
		"'>\n      <driver type='qcow2'/>\n      <source " + attr + "='" + layer + "'/>\n    </disk>\n  </disks>\n  " + string(l.domain(saved)) + "\n</domainsnapshot>\n"
	l.points[id] = []byte(x)
	l.journal(protocol.Command{OperationID: id, Kind: "snapshot-create"})
}

func (l *orphanLab) journal(command protocol.Command) {
	raw, err := json.Marshal(managedJournal{Command: command})
	if err != nil {
		l.t.Fatal(err)
	}
	l.journals[command.OperationID] = raw
}

// stage is the history the master holds, staged on the target by the move's history steps.
func (l *orphanLab) stage() *protocol.ClusterVMSnapshotHistory {
	l.t.Helper()
	history := &protocol.ClusterVMSnapshotHistory{VMID: l.vm.ID, Current: l.current, Points: snapshotHistoryItems(l.points), Journals: snapshotHistoryItems(l.journals)}
	history.NativeSHA256 = protocol.ClusterVMSnapshotHistoryNativeSHA256(history.Current, history.Points)
	items := map[string][]byte{}
	for _, b := range slices.Concat(slices.Collect(maps.Values(l.points)), slices.Collect(maps.Values(l.journals))) {
		items[sha256Hex(b)] = b
	}
	if err := l.target.StageSnapshotHistory("move-1", items); err != nil {
		l.t.Fatal(err)
	}
	return history
}

// operation is the command of a revert or delete of point id, its intent journal as the owner
// saved it before reserving, and the master's reservation.
func (l *orphanLab) operation(kind, id string, record any, result *protocol.VMCreateSpec) ([]byte, protocol.ClusterVMRecoveryReservation, protocol.Command) {
	l.t.Helper()
	target := protocol.ClusterVMSnapshot{ID: id, VMID: l.vm.ID, Name: id, CreatedAt: time.Unix(1700000000, 0).UTC(), SpecRevision: 2,
		SpecSHA256: strings.Repeat("a", 64), DiskIdentitySHA256: strings.Repeat("b", 64)}
	vm := l.vm
	command := protocol.Command{OperationID: kind + "-1", Kind: kind, VM: &vm, Snapshot: &protocol.VMSnapshotRequest{SnapshotID: id, Target: &target}}
	j := managedJournal{Command: command, RecoveryStage: "local-intent", Stage: kind + "-local-intent",
		Result: protocol.Result{OperationID: command.OperationID, Status: "pending", ObservedAt: time.Unix(1700000100, 0).UTC()}}
	var intent string
	var err error
	var before managedSnapshotObservation
	switch record := record.(type) {
	case managedSnapshotRevertRecord:
		record.TargetSnapshotSHA256 = managedSnapshotDescriptorDigest(target)
		j.SnapshotRevert, before = &record, record.Before
		intent, err = managedSnapshotRevertIntentDigest(command, record)
	case managedSnapshotDeleteRecord:
		record.TargetSnapshotSHA256 = managedSnapshotDescriptorDigest(target)
		j.SnapshotDelete, before = &record, record.Before
		intent, err = managedSnapshotDeleteIntentDigest(command, record)
	}
	if err != nil {
		l.t.Fatal(err)
	}
	j.Disks, j.DiskChains = snapshotObservationProjection(before)
	j.Domain = l.domain(before.Disks[0].Source)
	raw, err := json.Marshal(j)
	if err != nil {
		l.t.Fatal(err)
	}
	spec, _ := json.Marshal(vm)
	disks, _ := json.Marshal(vm.Disks)
	reservation := protocol.ClusterVMRecoveryReservation{
		OperationID: command.OperationID, Kind: kind, OwnerOperationOrder: 7, ClusterID: vm.ClusterID, VMID: vm.ID, OwnerHostID: vm.HostID, Epoch: 4,
		SpecRevision: vm.Revision, SpecSHA256: sha256Hex(spec), DiskIdentitySHA256: sha256Hex(disks), IntentSHA256: intent,
		TargetSnapshotID: id, TargetSnapshotSHA256: managedSnapshotDescriptorDigest(target),
	}
	if result != nil {
		b, _ := json.Marshal(result)
		reservation.ResultSpecSHA256 = sha256Hex(b)
	}
	if err = reservation.Valid(); err != nil {
		l.t.Fatal(err)
	}
	return raw, reservation, command
}

func (l *orphanLab) layout(layers ...string) MigrationLayout {
	targets, media, drivers := managedTargets(l.vm)
	return MigrationLayout{Spec: l.vm, Disks: []string{layers[0]}, DiskChains: [][]string{layers}, Targets: targets, MediaTarget: media, DriversTarget: drivers}
}

// resolve runs the move's resolve step twice, as a master whose reply was lost does, and
// requires the same answer both times.
func (l *orphanLab) resolve(layout MigrationLayout, reservation protocol.ClusterVMRecoveryReservation, intent []byte, history *protocol.ClusterVMSnapshotHistory) OrphanSnapshotResolution {
	l.t.Helper()
	return l.resolveSettled("", layout, reservation, intent, history)
}

// resolveSettled is resolve with the operator's outcome for the delete.
func (l *orphanLab) resolveSettled(settlement string, layout MigrationLayout, reservation protocol.ClusterVMRecoveryReservation, intent []byte, history *protocol.ClusterVMSnapshotHistory) OrphanSnapshotResolution {
	l.t.Helper()
	var out OrphanSnapshotResolution
	for range 2 {
		again, err := l.target.ResolveOrphanSnapshot(context.Background(), "move-1", l.vm, layout, reservation, intent, history, settlement)
		if err != nil {
			l.t.Fatal(err)
		}
		if out.Journal != nil && (!bytes.Equal(again.Journal, out.Journal) || !reflect.DeepEqual(again, out)) {
			l.t.Fatal("a repeated resolution answered differently")
		}
		out = again
	}
	if out.Evidence.JournalSHA256 != sha256Hex(out.Journal) || out.Evidence.Outcome != out.Outcome || out.Evidence.Valid() != nil {
		l.t.Fatalf("evidence %+v", out.Evidence)
	}
	return out
}

// The dead-owner rule for a revert, at every point its owner can stop. libvirt's revert on
// NFS creates the new layers before it removes any head it replaces, so a head gone means the
// revert took effect and is finished. Core's on shared LVM may replace no head at all (a VM on its
// capture's own layer), so there the layers named for the revert decide: once each lies over the
// point's disk the revert is finished. Otherwise it is undone, layers and firmware alike.
func TestOrphanSnapshotRevertResolvesFromSharedStorage(t *testing.T) {
	const libvirtTip = "6f1c2a8e-1234-4abc-8def-0123456789ab"
	for _, tc := range []struct {
		name string
		lvm  bool
		// onCapture is a VM on shared LVM running on its current point's own layer, which the
		// revert replaces no head of: the usual case after a capture.
		onCapture bool
		// stop is how far the owner got: 1 firmware staged (NFS) or the new volume created but not
		// yet a layer over the point (LVM), 2 new layer created, 3 head removed (NFS), 4 firmware
		// swapped (the revert completed on the owner, unsettled), 5 replaced head removed (LVM).
		stop int
		// unformatted is a new LVM volume the owner stopped before writing its qcow2 header to.
		unformatted bool
		want        string
	}{
		{"nfs reserved", false, false, 0, false, "failed-before-effects"},
		{"nfs firmware staged", false, false, 1, false, "failed-before-effects"},
		{"nfs new layer created", false, false, 2, false, "failed-before-effects"},
		{"nfs replaced head removed", false, false, 3, false, "completed"},
		{"nfs firmware swapped", false, false, 4, false, "completed"},
		{"lvm reserved", true, false, 0, false, "failed-before-effects"},
		{"lvm new volume without a qcow2 header", true, false, 1, true, "failed-before-effects"},
		{"lvm new layer defined, firmware swapped", true, false, 4, false, "completed"},
		{"lvm replaced head removed", true, false, 5, false, "completed"},
		{"lvm on the capture's layer, reserved", true, true, 0, false, "failed-before-effects"},
		{"lvm on the capture's layer, revert completed", true, true, 4, false, "completed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newOrphanLab(t, tc.lvm)
			base := filepath.Join(l.dir, "disk-0.qcow2")
			if tc.lvm {
				l.vm.Boot.TPM = protocol.TPM20
				base = lvmVolumePath(lvmTestVG, lvmDiskName(l.vm.ID, 0))
			}
			// snapshot-p was taken over the VM's disk, snapshot-c over snapshot-p's layer, and
			// the VM runs on: snapshot-c's layer on NFS, on shared LVM a layer an earlier revert
			// to snapshot-c put over snapshot-p's layer, which this revert replaces.
			layerP, layerC, head := l.layer("snapshot-p"), l.layer("snapshot-c"), l.layer("snapshot-c")
			l.image(base, "")
			l.image(layerP, base)
			l.image(layerC, layerP)
			var replaced []string
			if tc.lvm && !tc.onCapture {
				head = l.layer("revert-0")
				l.image(head, layerP)
				replaced = []string{head}
			}
			l.point("snapshot-p", "", layerP, base)
			l.point("snapshot-c", "snapshot-p", layerC, layerP)
			l.current = "snapshot-c"
			var firmware []managedSnapshotRevertFirmware
			nvram, copied := filepath.Join(l.dir, "nvram.fd"), filepath.Join(l.dir, "snapshot-snapshot-p-nvram")
			if !tc.lvm {
				for path, content := range map[string]string{nvram: "variables now", copied: "variables at snapshot-p"} {
					if err := os.WriteFile(path, []byte(content), 0600); err != nil {
						t.Fatal(err)
					}
				}
				before, err := managedSnapshotManifest(context.Background(), nvram)
				if err != nil {
					t.Fatal(err)
				}
				point, err := managedSnapshotManifest(context.Background(), copied)
				if err != nil {
					t.Fatal(err)
				}
				firmware = []managedSnapshotRevertFirmware{{Kind: "nvram", SourcePath: nvram, TargetPath: copied,
					TemporaryPath: nvram + ".nex-revert-snapshot-revert-1.tmp", PreviousPath: nvram + ".nex-revert-snapshot-revert-1.previous",
					BeforeManifest: before, TargetManifest: point}}
			} else {
				// The VM's NVRAM volume and TPM container swap by name with volumes of the point and
				// of the revert. The fakes give every NVRAM volume one image and every container an
				// empty tree, so here only the names tell the states apart.
				setForTest(t, &tpmMountSource, func(string) (string, error) { return "", nil })
				setForTest(t, &tpmScratchRoot, t.TempDir())
				image := filepath.Join(t.TempDir(), "nvram")
				if err := os.WriteFile(image, make([]byte, 4096), 0600); err != nil {
					t.Fatal(err)
				}
				setForTest(t, &openVolume, func(string, int) (*os.File, error) { return os.Open(image) })
				nvram = lvmVolumePath(lvmTestVG, lvmNVRAMName(l.vm.ID))
				for _, state := range []struct {
					kind, source string
					named        func(vg, vmID, operationID, role string) string
				}{{"nvram", nvram, snapshotNVRAMVolume}, {"swtpm", MigrationTPMContainer(lvmVolumePath(lvmTestVG, lvmVolumeName(l.vm.ID, "tpm")), "earlier-move"), snapshotTPMVolume}} {
					point := state.named(lvmTestVG, l.vm.ID, "snapshot-p", "")
					l.volumes[filepath.Base(state.source)], l.volumes[filepath.Base(point)] = true, true
					manifest, err := managedSnapshotManifest(context.Background(), state.source)
					if err != nil {
						t.Fatal(err)
					}
					firmware = append(firmware, managedSnapshotRevertFirmware{Kind: state.kind, SourcePath: state.source, TargetPath: point,
						TemporaryPath: state.named(lvmTestVG, l.vm.ID, "snapshot-revert-1", ""), PreviousPath: state.named(lvmTestVG, l.vm.ID, "snapshot-revert-1", "prev-"),
						BeforeManifest: manifest, TargetManifest: manifest})
				}
			}
			captured := l.vm
			captured.Revision = 2
			result, err := protocol.ClusterVMSnapshotRevertSpec(captured, l.vm)
			if err != nil {
				t.Fatal(err)
			}
			chain := []string{head, layerP, base}
			record := managedSnapshotRevertRecord{
				TargetSnapshotID: "snapshot-p", TargetJournalSHA256: strings.Repeat("c", 64), TargetNativeXMLSHA256: sha256Hex(l.points["snapshot-p"]),
				TargetNativeIdentity:  &managedSnapshotNativeIdentity{CreationTime: "1700000000"},
				CurrentSnapshotBefore: "nex-snapshot-c", CreatedAt: time.Unix(1700000100, 0).UTC(), ResultSpec: result, CapturedSpec: captured,
				BeforeDomain: l.domain(head), Before: l.observation(chain...), TargetDomain: l.domain(base),
				TargetBefore: l.observation(base), Target: l.observation(base), Firmware: firmware, ReplacedHeads: replaced,
			}
			intent, reservation, command := l.operation("snapshot-revert", "snapshot-p", record, &result)
			history := l.stage()
			tip := filepath.Join(l.dir, "disk-0."+libvirtTip)
			if tc.lvm {
				if tip, err = snapshotRevertTip(command, record.Target.Disks[0]); err != nil {
					t.Fatal(err)
				}
			}
			rename := func(from, to string) {
				if _, fromName, ok := lvmVolumeOf(from); ok {
					_, toName, _ := lvmVolumeOf(to)
					l.volumes[toName] = l.volumes[fromName]
					delete(l.volumes, fromName)
				} else if err := os.Rename(from, to); err != nil {
					t.Fatal(err)
				}
			}
			if tc.stop >= 1 {
				for _, artifact := range firmware {
					if _, name, ok := lvmVolumeOf(artifact.TemporaryPath); ok {
						l.volumes[name] = true
					} else if err := os.WriteFile(artifact.TemporaryPath, []byte("variables at snapshot-p"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if tc.stop >= 2 {
				l.image(tip, base)
			} else if tc.lvm && tc.stop == 1 {
				l.image(tip, "")
				if tc.unformatted {
					l.write("raw", tip+"\n")
				}
			}
			if tc.stop >= 3 && !tc.lvm || tc.stop >= 5 {
				l.remove(head)
			}
			if tc.stop >= 4 {
				for _, artifact := range firmware {
					rename(artifact.SourcePath, artifact.PreviousPath)
					rename(artifact.TemporaryPath, artifact.SourcePath)
				}
			}
			layout := l.layout(chain...)
			out := l.resolve(layout, reservation, intent, history)
			if out.Outcome != tc.want {
				t.Fatalf("outcome %q, want %q", out.Outcome, tc.want)
			}
			nvramNow, _ := os.ReadFile(nvram)
			// Either way the staged state is gone and nothing is left set aside: an undone
			// revert put it back, a finished one removed it.
			for _, artifact := range firmware {
				if l.exists(artifact.TemporaryPath) || l.exists(artifact.PreviousPath) || !l.exists(artifact.SourcePath) || !l.exists(artifact.TargetPath) {
					t.Errorf("%s after the revert: staged=%v set aside=%v VM's=%v point's=%v", artifact.Kind, l.exists(artifact.TemporaryPath),
						l.exists(artifact.PreviousPath), l.exists(artifact.SourcePath), l.exists(artifact.TargetPath))
				}
			}
			if tc.want == "failed-before-effects" {
				if !reflect.DeepEqual(out.Layout, layout) || out.History != history || out.Items != nil || l.exists(tip) || !l.exists(head) ||
					!tc.lvm && string(nvramNow) != "variables now" {
					t.Fatalf("undone revert left layout %+v history %+v tip=%v head=%v nvram=%q", out.Layout, out.History, l.exists(tip), l.exists(head), nvramNow)
				}
				return
			}
			if !reflect.DeepEqual(out.Evidence.ResultSpec, &result) || !reflect.DeepEqual(out.Layout.Spec, result) ||
				!slices.Equal(out.Layout.Disks, []string{tip}) || !slices.Equal(out.Layout.DiskChains[0], []string{tip, base}) || l.exists(head) != tc.onCapture || !l.exists(tip) {
				t.Fatalf("finished revert: layout %+v evidence %+v head=%v", out.Layout, out.Evidence, l.exists(head))
			}
			if !tc.lvm && string(nvramNow) != "variables at snapshot-p" || out.Layout.NVRAM != nvram || tc.lvm && out.Layout.TPM != firmware[1].SourcePath {
				t.Fatalf("firmware after the finished revert: %q layout %q, %q", nvramNow, out.Layout.NVRAM, out.Layout.TPM)
			}
			// The point is current; on NFS its metadata records the new layer as libvirt does.
			if out.History.Current != "snapshot-p" || !slices.Contains(out.History.Journals, protocol.ClusterVMSnapshotHistoryItem{ID: command.OperationID, SHA256: sha256Hex(out.Journal)}) {
				t.Fatalf("history after the revert %+v", out.History)
			}
			var point managedNativeSnapshotXML
			if !tc.lvm {
				if err := xml.Unmarshal(resolvedItem(t, out, "snapshot-p"), &point); err != nil || len(point.RevertDisks) != 1 || point.RevertDisks[0].Source.File != tip {
					t.Fatalf("snapshot-p metadata after the revert: %+v %v", point.RevertDisks, err)
				}
			} else if len(out.Items) != 1 {
				t.Fatalf("a revert on shared LVM changed point metadata: %d new items", len(out.Items))
			}
			var settled managedJournal
			if err := json.Unmarshal(out.Journal, &settled); err != nil || settled.RecoveryStage != "completed" || settled.CurrentProjection == nil ||
				!slices.Equal(settled.CurrentProjection.Disks, []string{tip}) {
				t.Fatalf("revert journal %+v err=%v", settled, err)
			}
			if tc.lvm {
				want := firmware[1].SourcePath
				if settled.TPMContainer != want {
					t.Fatalf("orphan revert lost migrated TPM container: %q, want %q", settled.TPMContainer, want)
				}
				markSnapshotSettled(&settled)
				if got := vmTPMContainer([]managedJournal{settled}, l.vm.ID); got != want {
					t.Fatalf("current TPM after orphan revert = %q, want migration container %q", got, want)
				}
			}
		})
	}
}

func TestOrphanSnapshotRevertPreservesNICPlacements(t *testing.T) {
	nicID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	placements := []NICPlacement{{ID: nicID, Attributes: map[string]string{
		"type": "pci", "domain": "0x0000", "bus": "0x04", "slot": "0x01", "function": "0x0",
	}}}

	withNIC := func(raw []byte) []byte {
		t.Helper()
		var d managedDomain
		if err := xml.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		nic := managedNIC{Type: "bridge", Alias: &aliasXML{Name: "ua-nex-nic-" + nicID},
			Address: &managedAddress{Attributes: []xml.Attr{
				{Name: xml.Name{Local: "type"}, Value: "pci"},
				{Name: xml.Name{Local: "domain"}, Value: "0x0000"},
				{Name: xml.Name{Local: "bus"}, Value: placements[0].Attributes["bus"]},
				{Name: xml.Name{Local: "slot"}, Value: placements[0].Attributes["slot"]},
				{Name: xml.Name{Local: "function"}, Value: "0x0"},
			}}}
		nic.MAC.Address = "52:54:00:aa:bb:cc"
		d.Devices.Interfaces = []managedNIC{nic}
		out, err := xml.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	for _, tc := range []struct {
		name      string
		recompute bool
	}{
		{"from prior layout", false},
		{"from result domain", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newOrphanLab(t, false)
			l.vm.NICs = []protocol.VMNIC{{ID: nicID, NetworkID: "n", Model: "virtio", MAC: "52:54:00:aa:bb:cc"}}
			base := filepath.Join(l.dir, "disk-0.qcow2")
			layerP, layerC, head := l.layer("snapshot-p"), l.layer("snapshot-c"), l.layer("snapshot-c")
			l.image(base, "")
			l.image(layerP, base)
			l.image(layerC, layerP)
			l.point("snapshot-p", "", layerP, base)
			l.point("snapshot-c", "snapshot-p", layerC, layerP)
			l.current = "snapshot-c"
			nvram, copied := filepath.Join(l.dir, "nvram.fd"), filepath.Join(l.dir, "snapshot-snapshot-p-nvram")
			for path, content := range map[string]string{nvram: "variables now", copied: "variables at snapshot-p"} {
				if err := os.WriteFile(path, []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			beforeManifest, err := managedSnapshotManifest(context.Background(), nvram)
			if err != nil {
				t.Fatal(err)
			}
			pointManifest, err := managedSnapshotManifest(context.Background(), copied)
			if err != nil {
				t.Fatal(err)
			}
			firmware := []managedSnapshotRevertFirmware{{Kind: "nvram", SourcePath: nvram, TargetPath: copied,
				TemporaryPath: nvram + ".nex-revert-snapshot-revert-1.tmp", PreviousPath: nvram + ".nex-revert-snapshot-revert-1.previous",
				BeforeManifest: beforeManifest, TargetManifest: pointManifest}}
			captured := l.vm
			captured.Revision = 2
			result, err := protocol.ClusterVMSnapshotRevertSpec(captured, l.vm)
			if err != nil {
				t.Fatal(err)
			}
			chain := []string{head, layerP, base}
			beforeDomain, targetDomain := l.domain(head), l.domain(base)
			beforeObs, targetBeforeObs, targetObs := l.observation(chain...), l.observation(base), l.observation(base)
			if tc.recompute {
				beforeDomain, targetDomain = withNIC(beforeDomain), withNIC(targetDomain)
				var digestErr error
				if beforeObs.DefinitionSHA256, digestErr = snapshotDefinitionDigest(beforeDomain); digestErr != nil {
					t.Fatal(digestErr)
				}
				if targetBeforeObs.DefinitionSHA256, digestErr = snapshotDefinitionDigest(targetDomain); digestErr != nil {
					t.Fatal(digestErr)
				}
				targetObs.DefinitionSHA256 = targetBeforeObs.DefinitionSHA256
			}
			record := managedSnapshotRevertRecord{
				TargetSnapshotID: "snapshot-p", TargetJournalSHA256: strings.Repeat("c", 64), TargetNativeXMLSHA256: sha256Hex(l.points["snapshot-p"]),
				TargetNativeIdentity:  &managedSnapshotNativeIdentity{CreationTime: "1700000000"},
				CurrentSnapshotBefore: "nex-snapshot-c", CreatedAt: time.Unix(1700000100, 0).UTC(), ResultSpec: result, CapturedSpec: captured,
				BeforeDomain: beforeDomain, Before: beforeObs, TargetDomain: targetDomain,
				TargetBefore: targetBeforeObs, Target: targetObs, Firmware: firmware,
			}
			if tc.recompute {
				record.ResultDomain, err = snapshotRevertResultDomain(record)
				if err != nil {
					t.Fatal(err)
				}
			}
			intent, reservation, command := l.operation("snapshot-revert", "snapshot-p", record, &result)
			history := l.stage()
			tip := filepath.Join(l.dir, "disk-0.6f1c2a8e-1234-4abc-8def-0123456789ab")
			if tc.recompute {
				// ResultDomain selects Core tips, not libvirt's UUID overlays.
				if tip, err = snapshotRevertTip(command, record.Target.Disks[0]); err != nil {
					t.Fatal(err)
				}
			}
			l.image(tip, base)
			l.remove(head)
			if err := os.WriteFile(firmware[0].TemporaryPath, []byte("variables at snapshot-p"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(firmware[0].SourcePath, firmware[0].PreviousPath); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(firmware[0].TemporaryPath, firmware[0].SourcePath); err != nil {
				t.Fatal(err)
			}
			layout := l.layout(chain...)
			if tc.recompute {
				// Stale prior placements must be replaced by the result-domain observation.
				layout.NICPlacements = []NICPlacement{{ID: nicID, Attributes: map[string]string{
					"type": "pci", "domain": "0x0000", "bus": "0x07", "slot": "0x02", "function": "0x0",
				}}}
			} else {
				layout.NICPlacements = append([]NICPlacement(nil), placements...)
			}
			out := l.resolve(layout, reservation, intent, history)
			if out.Outcome != "completed" {
				t.Fatalf("outcome %q", out.Outcome)
			}
			if err := ValidateNICPlacements(out.Layout.Spec, out.Layout.NICPlacements); err != nil {
				t.Fatalf("rebuilt layout lost usable NIC placements: %v (%+v)", err, out.Layout.NICPlacements)
			}
			if !reflect.DeepEqual(out.Layout.NICPlacements, placements) {
				t.Fatalf("NIC placements = %#v, want %#v", out.Layout.NICPlacements, placements)
			}
			if out.Layout.GuestTiming == nil {
				t.Fatal("rebuilt layout dropped GuestTiming from the result domain")
			}
		})
	}
}

// A delete only consolidates and drops metadata, so whatever its owner managed before it
// stopped the delete is finished: the current point's layer is committed into its parent
// (again, harmlessly, when the owner already did) and removed, and the point, its journals and
// its layers leave the history.
func TestOrphanSnapshotDeleteIsFinishedFromSharedStorage(t *testing.T) {
	for _, tc := range []struct {
		name string
		// stop is how far the owner got: 1 committed, 2 layer removed after the metadata.
		stop int
	}{{"reserved", 0}, {"committed", 1}, {"layer removed", 2}} {
		t.Run("current "+tc.name, func(t *testing.T) {
			l := newOrphanLab(t, false)
			base, layerP, layerC := filepath.Join(l.dir, "disk-0.qcow2"), l.layer("snapshot-p"), l.layer("snapshot-c")
			l.image(base, "")
			l.image(layerP, base)
			l.image(layerC, layerP)
			l.write("written", layerC+"\n")
			l.point("snapshot-p", "", layerP, base)
			l.point("snapshot-c", "snapshot-p", layerC, layerP)
			l.journal(protocol.Command{OperationID: "revert-0", Kind: "snapshot-revert", Snapshot: &protocol.VMSnapshotRequest{SnapshotID: "snapshot-c"}})
			l.current = "snapshot-c"
			chain := []string{layerC, layerP, base}
			record := managedSnapshotDeleteRecord{
				TargetSnapshotID: "snapshot-c", TargetNativeXMLSHA256: sha256Hex(l.points["snapshot-c"]),
				TargetNativeIdentity:  &managedSnapshotNativeIdentity{CreationTime: "1700000000", ParentName: "nex-snapshot-p"},
				CurrentSnapshotBefore: "nex-snapshot-c", WasCurrent: true, CreatedAt: time.Unix(1700000100, 0).UTC(),
				BeforeDomain: l.domain(layerC), Before: l.observation(chain...),
				TargetOverlays: []managedSnapshotDeleteOverlay{{Target: "vda", Path: layerC, Parent: layerP}},
				ParentSources:  []managedSnapshotDeleteOverlay{{Target: "vda", Path: layerP}},
			}
			intent, reservation, _ := l.operation("snapshot-delete", "snapshot-c", record, nil)
			history := l.stage()
			if tc.stop >= 1 {
				l.write("written", "")
			}
			if tc.stop >= 2 {
				l.remove(layerC)
			}
			out := l.resolve(l.layout(chain...), reservation, intent, history)
			commits, _ := os.ReadFile(filepath.Join(l.images, "log"))
			if out.Outcome != "completed" || !slices.Equal(out.Layout.Disks, []string{layerP}) || !slices.Equal(out.Layout.DiskChains[0], []string{layerP, base}) ||
				l.exists(layerC) || (tc.stop < 2) != strings.Contains(string(commits), "commit "+layerC) {
				t.Fatalf("finished delete: outcome %q layout %+v layer=%v commits %q", out.Outcome, out.Layout, l.exists(layerC), commits)
			}
			if out.History.Current != "snapshot-p" || len(out.History.Points) != 1 || out.History.Points[0].ID != "snapshot-p" ||
				len(out.History.Journals) != 1 || out.History.Journals[0].ID != "snapshot-p" || len(out.Items) != 0 {
				t.Fatalf("history after the delete %+v, %d new items", out.History, len(out.Items))
			}
		})
	}
	// snapshot-q, a leaf the VM left by reverting to snapshot-p, is deleted while not current:
	// only its metadata, the layer nothing names any longer and its capture's firmware copies
	// go; snapshot-p's copies and the VM's own NVRAM and TPM container stay.
	for _, storage := range []string{"NFS", "shared LVM"} {
		lvm := storage == "shared LVM"
		t.Run("not current on "+storage, func(t *testing.T) {
			l := newOrphanLab(t, lvm)
			base := filepath.Join(l.dir, "disk-0.qcow2")
			nvram, tpm := filepath.Join(l.dir, "nvram.fd"), filepath.Join(l.dir, "tpm.img")
			copies := func(id string) []string {
				return []string{filepath.Join(l.dir, "snapshot-"+id+"-nvram"), filepath.Join(l.dir, "snapshot-"+id+"-swtpm")}
			}
			if lvm {
				base = lvmVolumePath(lvmTestVG, lvmDiskName(l.vm.ID, 0))
				nvram, tpm = lvmVolumePath(lvmTestVG, lvmNVRAMName(l.vm.ID)), lvmVolumePath(lvmTestVG, lvmVolumeName(l.vm.ID, "tpm"))
				copies = func(id string) []string {
					return []string{snapshotNVRAMVolume(lvmTestVG, l.vm.ID, id, ""), snapshotTPMVolume(lvmTestVG, l.vm.ID, id, "")}
				}
			}
			layerP, layerQ, tip := l.layer("snapshot-p"), l.layer("snapshot-q"), l.layer("revert-0")
			l.image(base, "")
			l.image(layerP, base)
			l.image(layerQ, layerP)
			l.image(tip, base)
			l.point("snapshot-p", "", layerP, base)
			l.point("snapshot-q", "snapshot-p", layerQ, layerP)
			manifest := managedSnapshotFileManifest{Exists: true, SHA256: strings.Repeat("a", 64),
				Files: []managedSnapshotFileMetadata{{RelativePath: "root", SHA256: strings.Repeat("b", 64), Size: 5}}}
			for _, id := range []string{"snapshot-p", "snapshot-q"} {
				paths := copies(id)
				raw, err := json.Marshal(managedJournal{Command: protocol.Command{OperationID: id, Kind: "snapshot-create"}, Snapshot: &managedSnapshotRecord{SnapshotID: id,
					Firmware: []managedSnapshotFirmwareArtifact{
						{Kind: "nvram", SourcePath: nvram, SnapshotPath: paths[0], SourceManifest: manifest, SnapshotManifest: manifest},
						{Kind: "swtpm", SourcePath: tpm, SnapshotPath: paths[1], SourceManifest: manifest, SnapshotManifest: manifest},
					}}})
				if err != nil {
					t.Fatal(err)
				}
				l.journals[id] = raw
			}
			for _, path := range slices.Concat([]string{nvram, tpm}, copies("snapshot-p"), copies("snapshot-q")) {
				if _, name, ok := lvmVolumeOf(path); ok {
					l.volumes[name] = false
				} else if strings.HasSuffix(path, "-swtpm") {
					writeTPMState(t, path, "state")
				} else if err := os.WriteFile(path, []byte("state"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			l.points["snapshot-p"] = withRevertDisks(l.points["snapshot-p"], l.observation(tip, base).Disks)
			l.current = "snapshot-p"
			chain := []string{tip, base}
			record := managedSnapshotDeleteRecord{
				TargetSnapshotID: "snapshot-q", TargetNativeXMLSHA256: sha256Hex(l.points["snapshot-q"]),
				TargetNativeIdentity:  &managedSnapshotNativeIdentity{CreationTime: "1700000000", ParentName: "nex-snapshot-p"},
				CurrentSnapshotBefore: "nex-snapshot-p", CreatedAt: time.Unix(1700000100, 0).UTC(),
				BeforeDomain: l.domain(tip), Before: l.observation(chain...),
				TargetOverlays: []managedSnapshotDeleteOverlay{{Target: "vda", Path: layerQ, Parent: base}},
			}
			intent, reservation, _ := l.operation("snapshot-delete", "snapshot-q", record, nil)
			layout := l.layout(chain...)
			out := l.resolve(layout, reservation, intent, l.stage())
			if out.Outcome != "completed" || !reflect.DeepEqual(out.Layout, layout) || l.exists(layerQ) || !l.exists(layerP) || !l.exists(tip) ||
				out.History.Current != "snapshot-p" || len(out.History.Points) != 1 || len(out.History.Journals) != 1 {
				t.Fatalf("delete of a point not current: outcome %q layout %+v history %+v layerQ=%v", out.Outcome, out.Layout, out.History, l.exists(layerQ))
			}
			for _, path := range copies("snapshot-q") {
				if l.exists(path) {
					t.Errorf("the deleted point's firmware copy %s is still there", path)
				}
			}
			for _, path := range slices.Concat([]string{nvram, tpm}, copies("snapshot-p")) {
				if !l.exists(path) {
					t.Errorf("%s, not the deleted point's, was removed", path)
				}
			}
		})
	}
}

// The owner of a delete that merged the layer a running VM wrote into may have pivoted the VM
// onto the parent, and the guest may have written there since: the stale layer is never
// committed over it, and the resolution is refused.
func TestOrphanSnapshotDeleteOfTheCurrentPointByDomainState(t *testing.T) {
	for _, state := range []string{"running", "shut off"} {
		t.Run(state, func(t *testing.T) {
			l := newOrphanLab(t, false)
			base, layerP, layerC := filepath.Join(l.dir, "disk-0.qcow2"), l.layer("snapshot-p"), l.layer("snapshot-c")
			l.image(base, "")
			l.image(layerP, base)
			l.image(layerC, layerP)
			l.write("written", layerC+"\n")
			l.point("snapshot-p", "", layerP, base)
			l.point("snapshot-c", "snapshot-p", layerC, layerP)
			l.current = "snapshot-c"
			chain := []string{layerC, layerP, base}
			before := l.observation(chain...)
			before.DomainState = state
			record := managedSnapshotDeleteRecord{
				TargetSnapshotID: "snapshot-c", TargetNativeXMLSHA256: sha256Hex(l.points["snapshot-c"]),
				TargetNativeIdentity:  &managedSnapshotNativeIdentity{CreationTime: "1700000000", ParentName: "nex-snapshot-p"},
				CurrentSnapshotBefore: "nex-snapshot-c", WasCurrent: true, CreatedAt: time.Unix(1700000100, 0).UTC(),
				BeforeDomain: l.domain(layerC), Before: before,
				TargetOverlays: []managedSnapshotDeleteOverlay{{Target: "vda", Path: layerC, Parent: layerP}},
				ParentSources:  []managedSnapshotDeleteOverlay{{Target: "vda", Path: layerP}},
			}
			intent, reservation, _ := l.operation("snapshot-delete", "snapshot-c", record, nil)
			history := l.stage()
			if state == "shut off" {
				out := l.resolve(l.layout(chain...), reservation, intent, history)
				commits, _ := os.ReadFile(filepath.Join(l.images, "log"))
				if out.Outcome != "completed" || !strings.Contains(string(commits), "commit "+layerC) || l.exists(layerC) {
					t.Fatalf("stopped VM's delete: outcome %q commits %q layer=%v", out.Outcome, commits, l.exists(layerC))
				}
				return
			}
			_, err := l.target.ResolveOrphanSnapshot(context.Background(), "move-1", l.vm, l.layout(chain...), reservation, intent, history, "")
			if err == nil || !strings.Contains(err.Error(), "its running VM wrote into") {
				t.Fatalf("a live active merge was not refused for the pivot: %v", err)
			}
			if commits, _ := os.ReadFile(filepath.Join(l.images, "log")); strings.Contains(string(commits), "commit") || !l.exists(layerC) {
				t.Fatalf("the stale layer was committed over the parent: %q", commits)
			}
		})
	}
}

// The operator tells Core what the dead owner of a live active-merge delete did, and Core finishes
// the delete by it. pivoted: the parent holds the data and the guest's later writes, so nothing is
// committed and the old top layer stays as a retained file of the VM. not_pivoted: the top layer
// is committed into the parent and goes. Either way the VM ends on the parent, the point is gone
// and a repeat of the resolution gives the same answer.
func TestOrphanSnapshotDeleteOfTheCurrentPointIsSettledByTheOperator(t *testing.T) {
	deleteOfCurrent := func(t *testing.T, state string) (*orphanLab, []string, string, string, []byte, protocol.ClusterVMRecoveryReservation) {
		l := newOrphanLab(t, false)
		base, layerP, layerC := filepath.Join(l.dir, "disk-0.qcow2"), l.layer("snapshot-p"), l.layer("snapshot-c")
		l.image(base, "")
		l.image(layerP, base)
		l.image(layerC, layerP)
		l.write("written", layerC+"\n")
		l.point("snapshot-p", "", layerP, base)
		l.point("snapshot-c", "snapshot-p", layerC, layerP)
		l.current = "snapshot-c"
		chain := []string{layerC, layerP, base}
		before := l.observation(chain...)
		before.DomainState = state
		record := managedSnapshotDeleteRecord{
			TargetSnapshotID: "snapshot-c", TargetNativeXMLSHA256: sha256Hex(l.points["snapshot-c"]),
			TargetNativeIdentity:  &managedSnapshotNativeIdentity{CreationTime: "1700000000", ParentName: "nex-snapshot-p"},
			CurrentSnapshotBefore: "nex-snapshot-c", WasCurrent: true, CreatedAt: time.Unix(1700000100, 0).UTC(),
			BeforeDomain: l.domain(layerC), Before: before,
			TargetOverlays: []managedSnapshotDeleteOverlay{{Target: "vda", Path: layerC, Parent: layerP}},
			ParentSources:  []managedSnapshotDeleteOverlay{{Target: "vda", Path: layerP}},
		}
		intent, reservation, _ := l.operation("snapshot-delete", "snapshot-c", record, nil)
		return l, chain, layerC, layerP, intent, reservation
	}
	commits := func(l *orphanLab) string {
		raw, _ := os.ReadFile(filepath.Join(l.images, "log"))
		return string(raw)
	}
	t.Run("pivoted", func(t *testing.T) {
		l, chain, layerC, layerP, intent, reservation := deleteOfCurrent(t, "running")
		if !OrphanDeleteNeedsSettlement(intent) {
			t.Fatal("a live active merge was not reported as needing the operator")
		}
		out := l.resolveSettled(protocol.SnapshotSettlePivoted, l.layout(chain...), reservation, intent, l.stage())
		if out.Outcome != "completed" || strings.Contains(commits(l), "commit") || !l.exists(layerC) || !l.exists(layerP) ||
			out.Layout.Disks[0] != layerP || !slices.Equal(out.Layout.Retained, []MigrationRetained{{Path: layerC, StorageID: l.vm.Disks[0].StorageID}}) ||
			out.History.Current != "snapshot-p" || len(out.History.Points) != 1 {
			t.Fatalf("pivoted: outcome %q commits %q layout %+v history %+v", out.Outcome, commits(l), out.Layout, out.History)
		}
	})
	t.Run("not pivoted", func(t *testing.T) {
		l, chain, layerC, _, intent, reservation := deleteOfCurrent(t, "running")
		out := l.resolveSettled(protocol.SnapshotSettleNotPivoted, l.layout(chain...), reservation, intent, l.stage())
		if out.Outcome != "completed" || !strings.Contains(commits(l), "commit "+layerC) || l.exists(layerC) ||
			out.Layout.Disks[0] != chain[1] || len(out.Layout.Retained) != 0 || out.History.Current != "snapshot-p" || len(out.History.Points) != 1 {
			t.Fatalf("not pivoted: outcome %q commits %q layout %+v history %+v", out.Outcome, commits(l), out.Layout, out.History)
		}
	})
	t.Run("refused without or with a wrong settlement", func(t *testing.T) {
		l, chain, layerC, _, intent, reservation := deleteOfCurrent(t, "running")
		for settlement, want := range map[string]string{"": "Settle interrupted snapshot delete", "maybe": "takes no such settlement"} {
			_, err := l.target.ResolveOrphanSnapshot(context.Background(), "move-1", l.vm, l.layout(chain...), reservation, intent, l.stage(), settlement)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("settlement %q: %v, want %q", settlement, err, want)
			}
		}
		if strings.Contains(commits(l), "commit") || !l.exists(layerC) {
			t.Fatalf("a refused resolution changed storage: %q", commits(l))
		}
	})
	t.Run("a stopped VM takes none", func(t *testing.T) {
		l, chain, _, _, intent, reservation := deleteOfCurrent(t, "shut off")
		if OrphanDeleteNeedsSettlement(intent) {
			t.Fatal("a stopped VM's delete was reported as needing the operator")
		}
		_, err := l.target.ResolveOrphanSnapshot(context.Background(), "move-1", l.vm, l.layout(chain...), reservation, intent, l.stage(), protocol.SnapshotSettlePivoted)
		if err == nil || !strings.Contains(err.Error(), "takes no such settlement") || strings.Contains(commits(l), "commit") {
			t.Fatalf("a settlement of a delete that needs none: %v", err)
		}
	})
}

// The owner merges and pivots a running VM's disks one at a time, so a dead owner may leave vda
// on its parent and vdb on its top layer, which no single outcome describes. not_pivoted would
// commit vda's stale top over the guest's later writes on the parent, so only pivoted is taken:
// nothing is committed and both old top layers stay as retained files.
func TestOrphanSnapshotDeleteOfLiveLayersOnTwoDisksTakesOnlyPivoted(t *testing.T) {
	l := newOrphanLab(t, false)
	data := l.vm.Disks[0]
	data.Name, data.BootOrder = "data", 0
	l.vm.Disks = append(l.vm.Disks, data)
	targets := []string{"vda", "vdb"}
	bases := []string{filepath.Join(l.dir, "disk-0.qcow2"), filepath.Join(l.dir, "disk-1.qcow2")}
	var parents, tops []string
	for i, target := range targets {
		parent, err := snapshotOverlayPath(l.dir, l.vm.ID, "snapshot-p", target)
		if err != nil {
			t.Fatal(err)
		}
		top, err := snapshotOverlayPath(l.dir, l.vm.ID, "snapshot-c", target)
		if err != nil {
			t.Fatal(err)
		}
		l.image(bases[i], "")
		l.image(parent, bases[i])
		l.image(top, parent)
		parents, tops = append(parents, parent), append(tops, top)
	}
	l.write("written", tops[0]+"\n"+tops[1]+"\n")
	domain := func(paths []string) []byte {
		var d managedDomain
		if err := xml.Unmarshal(l.domain(paths[0]), &d); err != nil {
			t.Fatal(err)
		}
		d.Devices.Disks = append(d.Devices.Disks, managedDisk{Type: "file", Device: "disk", Driver: driverXML{Type: "qcow2"},
			Source: &sourceXML{File: paths[1]}, Target: targetXML{Dev: "vdb"}})
		raw, err := xml.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	point := func(id, parent string, layers, saved []string) {
		x := "<domainsnapshot><name>nex-" + id + "</name><state>shutoff</state>"
		if parent != "" {
			x += "<parent><name>nex-" + parent + "</name></parent>"
		}
		x += "<creationTime>1700000000</creationTime><memory snapshot='no'/><disks>"
		for i, target := range targets {
			x += "<disk name='" + target + "' snapshot='external' type='file'><driver type='qcow2'/><source file='" + layers[i] + "'/></disk>"
		}
		l.points[id] = []byte(x + "</disks>" + string(domain(saved)) + "</domainsnapshot>")
		l.journal(protocol.Command{OperationID: id, Kind: "snapshot-create"})
	}
	point("snapshot-p", "", parents, bases)
	point("snapshot-c", "snapshot-p", tops, parents)
	l.current = "snapshot-c"
	before := managedSnapshotObservation{DomainState: "running"}
	var err error
	if before.DefinitionSHA256, err = snapshotDefinitionDigest(domain(tops)); err != nil {
		t.Fatal(err)
	}
	record := managedSnapshotDeleteRecord{
		TargetSnapshotID: "snapshot-c", TargetNativeXMLSHA256: sha256Hex(l.points["snapshot-c"]),
		TargetNativeIdentity:  &managedSnapshotNativeIdentity{CreationTime: "1700000000", ParentName: "nex-snapshot-p"},
		CurrentSnapshotBefore: "nex-snapshot-c", WasCurrent: true, CreatedAt: time.Unix(1700000100, 0).UTC(),
		BeforeDomain: domain(tops),
	}
	for i, target := range targets {
		before.Disks = append(before.Disks, managedSnapshotDiskObservation{Target: target, StorageID: l.vm.Disks[i].StorageID, StorageGeneration: 1,
			StorageIdentitySHA256: strings.Repeat("a", 64), Source: tops[i], Layers: []string{tops[i], parents[i], bases[i]}})
		record.TargetOverlays = append(record.TargetOverlays, managedSnapshotDeleteOverlay{Target: target, Path: tops[i], Parent: parents[i], Merge: "active"})
		record.ParentSources = append(record.ParentSources, managedSnapshotDeleteOverlay{Target: target, Path: parents[i]})
	}
	record.Before = before
	intent, reservation, _ := l.operation("snapshot-delete", "snapshot-c", record, nil)
	disks, chains := snapshotObservationProjection(before)
	managed, media, drivers := managedTargets(l.vm)
	layout := MigrationLayout{Spec: l.vm, Disks: disks, DiskChains: chains, Targets: managed, MediaTarget: media, DriversTarget: drivers}
	commits := func() string {
		raw, _ := os.ReadFile(filepath.Join(l.images, "log"))
		return string(raw)
	}

	if !OrphanDeleteNeedsSettlement(intent) || OrphanDeleteSettlementRefusal(intent, protocol.SnapshotSettlePivoted) != nil {
		t.Fatal("a two-disk live delete was not offered pivoted")
	}
	if err := OrphanDeleteSettlementRefusal(intent, protocol.SnapshotSettleNotPivoted); err == nil || !strings.Contains(err.Error(), "on 2 disks") {
		t.Fatalf("the master would record not_pivoted for a two-disk live delete: %v", err)
	}
	for _, settlement := range []string{"", protocol.SnapshotSettleNotPivoted} {
		_, err := l.target.ResolveOrphanSnapshot(context.Background(), "move-1", l.vm, layout, reservation, intent, l.stage(), settlement)
		if err == nil || !strings.Contains(err.Error(), "Settle it as pivoted") {
			t.Fatalf("settlement %q: %v", settlement, err)
		}
	}
	if strings.Contains(commits(), "commit") || !l.exists(tops[0]) || !l.exists(tops[1]) {
		t.Fatalf("a refused resolution changed storage: %q", commits())
	}
	out := l.resolveSettled(protocol.SnapshotSettlePivoted, layout, reservation, intent, l.stage())
	retained := []MigrationRetained{{Path: tops[0], StorageID: l.vm.Disks[0].StorageID}, {Path: tops[1], StorageID: l.vm.Disks[1].StorageID}}
	if out.Outcome != "completed" || strings.Contains(commits(), "commit") || !l.exists(tops[0]) || !l.exists(tops[1]) ||
		!slices.Equal(out.Layout.Disks, parents) || !slices.Equal(out.Layout.Retained, retained) || out.History.Current != "snapshot-p" || len(out.History.Points) != 1 {
		t.Fatalf("pivoted: outcome %q commits %q layout %+v history %+v", out.Outcome, commits(), out.Layout, out.History)
	}
}

// A middle point is deleted by the new owner as the old one would have: its layer is committed
// into the layer below it, the layer over it is pointed at that layer, the retained point that sat
// on it is rewritten (its saved head and its parent), and the layer goes. Repeating the
// resolution finds all of it done.
func TestOrphanSnapshotDeleteOfAMiddlePointPointsItsChildAtTheLayerBelow(t *testing.T) {
	l := newOrphanLab(t, false)
	base, layerP, layerM, layerC := filepath.Join(l.dir, "disk-0.qcow2"), l.layer("snapshot-p"), l.layer("snapshot-m"), l.layer("snapshot-c")
	l.image(base, "")
	l.image(layerP, base)
	l.image(layerM, layerP)
	l.image(layerC, layerM)
	l.write("written", layerM+"\n")
	l.point("snapshot-p", "", layerP, base)
	l.point("snapshot-m", "snapshot-p", layerM, layerP)
	l.point("snapshot-c", "snapshot-m", layerC, layerM)
	l.current = "snapshot-c"
	chain := []string{layerC, layerM, layerP, base}
	record := managedSnapshotDeleteRecord{
		TargetSnapshotID: "snapshot-m", TargetNativeXMLSHA256: sha256Hex(l.points["snapshot-m"]),
		TargetNativeIdentity:  &managedSnapshotNativeIdentity{CreationTime: "1700000000", ParentName: "nex-snapshot-p"},
		CurrentSnapshotBefore: "nex-snapshot-c", CreatedAt: time.Unix(1700000100, 0).UTC(),
		BeforeDomain: l.domain(layerC), Before: l.observation(chain...),
		TargetOverlays:  []managedSnapshotDeleteOverlay{{Target: "vda", Path: layerM, Parent: layerP, Merge: "layer", Children: []string{layerC}}},
		RewrittenPoints: []string{"snapshot-c"},
	}
	intent, reservation, _ := l.operation("snapshot-delete", "snapshot-m", record, nil)
	out := l.resolve(l.layout(chain...), reservation, intent, l.stage())
	log, _ := os.ReadFile(filepath.Join(l.images, "log"))
	if out.Outcome != "completed" || !slices.Equal(out.Layout.Disks, []string{layerC}) || !slices.Equal(out.Layout.DiskChains[0], []string{layerC, layerP, base}) ||
		l.exists(layerM) || !l.exists(layerP) || !l.exists(layerC) || !strings.Contains(string(log), "commit "+layerM) || !strings.Contains(string(log), "rebase "+layerC+" "+layerP) {
		t.Fatalf("middle delete: outcome %q layout %+v layer=%v log %q", out.Outcome, out.Layout, l.exists(layerM), log)
	}
	if out.History.Current != "snapshot-c" || len(out.History.Points) != 2 || out.History.Points[0].ID != "snapshot-c" || out.History.Points[1].ID != "snapshot-p" ||
		len(out.History.Journals) != 2 || len(out.Items) != 1 {
		t.Fatalf("history after the delete %+v, %d new items", out.History, len(out.Items))
	}
	for _, raw := range out.Items {
		point := string(raw.Data)
		if !strings.Contains(point, "<name>nex-snapshot-c</name>") || !strings.Contains(point, "<name>nex-snapshot-p</name>") || strings.Contains(point, "nex-snapshot-m") ||
			!strings.Contains(point, layerP) || strings.Contains(point, layerM) {
			t.Fatalf("the retained point was not rewritten for the delete:\n%s", point)
		}
	}
}

// A point's disks can lie in a volume group the current definition no longer uses; activating
// the VM must activate them too, or a revert to the point cannot open them.
func TestActivateVMVolumesCoversEveryRevisionsVolumeGroups(t *testing.T) {
	calls := fakeLVM(t, map[string]bool{})
	other := lvmTestStorage()
	other.ID, other.Path, other.Source.ISCSI.VolumeGroup = "lvm-old", "/dev/nex_fedcba9876543210fedcba9876543210", "nex_fedcba9876543210fedcba9876543210"
	js := append(lvmTestJournals(lvmTestStorage()), lvmTestJournals(other)...)
	vm := managedTestVM()
	captured := vm
	captured.Disks = []protocol.VMDisk{{StorageID: "lvm-old", Name: "system", SizeGiB: 8, Bus: "virtio", BootOrder: 1}}
	vm.Disks = []protocol.VMDisk{{StorageID: "lvm", Name: "system", SizeGiB: 8, Bus: "virtio", BootOrder: 1}}
	js = append(js, managedJournal{Command: protocol.Command{OperationID: "snapshot-old", Kind: "snapshot-create", VM: &captured}})
	if err := activateVMVolumes(context.Background(), js, vm, "ey"); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(*calls, func(call string) bool { return strings.HasSuffix(call, " "+other.Source.ISCSI.VolumeGroup) }) {
		t.Fatalf("the point's volume group was not activated: %q", *calls)
	}
}

// A live move that failed while its source was powered off leaves the metadata detached; the
// returned host restores it once the guest is shut off, never while it may still be migrating.
func TestDetachedSnapshotMetadataIsRestoredOnceTheGuestIsShutOff(t *testing.T) {
	ctx := context.Background()
	fakeCommand(t, "virsh", snapshotLabVirsh)
	vmID := managedTestVM().ID
	e, lab := newSnapshotTarget(t, vmID, "running")
	root := labPoint("snapshot-root", "", []byte("<domain/>"))
	b, _ := json.Marshal(detachedSnapshotMetadata{Current: "snapshot-root", Points: []detachedSnapshotPoint{{ID: "snapshot-root", XML: []byte(root)}}})
	if err := os.WriteFile(snapshotDetachedPath(e.stateDir, vmID), b, 0600); err != nil {
		t.Fatal(err)
	}
	if err := e.AttachDetachedSnapshotMetadata(ctx); err != nil || lab.read(t, "points/nex-snapshot-root") != "" {
		t.Fatalf("restored the metadata of a running guest: err=%v log %q", err, lab.read(t, "log"))
	}
	lab.write(t, "state", "shut off")
	if err := e.AttachDetachedSnapshotMetadata(ctx); err != nil {
		t.Fatal(err)
	}
	if lab.read(t, "points/nex-snapshot-root") != root || lab.read(t, "current") != "nex-snapshot-root" {
		t.Fatalf("metadata not restored: log %q", lab.read(t, "log"))
	}
	if _, err := os.Stat(snapshotDetachedPath(e.stateDir, vmID)); !os.IsNotExist(err) {
		t.Fatalf("detached metadata kept after restoring it: %v", err)
	}
}

// mixedOrphanRevert is a Core-driven revert of a VM with one LVM and one file disk.
// Its previous revert heads are not named by the point metadata.
func mixedOrphanRevert(t *testing.T) (*orphanLab, managedSnapshotRevertRecord, MigrationLayout) {
	t.Helper()
	l := newOrphanLab(t, true)
	l.vm.Boot.Firmware = "bios"
	fileDisk := l.vm.Disks[0]
	fileDisk.Name, fileDisk.BootOrder = "data", 0
	fileDisk.StorageID = "files"
	l.vm.Disks = append(l.vm.Disks, fileDisk)
	bases := []string{lvmVolumePath(lvmTestVG, lvmDiskName(l.vm.ID, 0)), filepath.Join(l.dir, "disk-1.qcow2")}
	domain := func(paths []string) []byte {
		var d managedDomain
		if err := xml.Unmarshal(l.domain(paths[0]), &d); err != nil {
			t.Fatal(err)
		}
		d.Devices.Disks = append(d.Devices.Disks, managedDisk{Type: "file", Device: "disk", Driver: driverXML{Type: "qcow2"},
			Source: &sourceXML{File: paths[1]}, Target: targetXML{Dev: "vdb"}})
		raw, err := xml.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	observation := func(paths []string, backing bool) managedSnapshotObservation {
		out := managedSnapshotObservation{DomainState: "shut off"}
		var err error
		if out.DefinitionSHA256, err = snapshotDefinitionDigest(domain(paths)); err != nil {
			t.Fatal(err)
		}
		for i, path := range paths {
			layers := []string{path}
			if backing {
				layers = append(layers, bases[i])
			}
			out.Disks = append(out.Disks, managedSnapshotDiskObservation{Target: []string{"vda", "vdb"}[i], StorageID: l.vm.Disks[i].StorageID,
				StorageGeneration: 1, StorageIdentitySHA256: strings.Repeat("a", 64), Source: path, Layers: layers})
		}
		return out
	}
	target := observation(bases, false)
	previous := protocol.Command{OperationID: "revert-0", VM: &l.vm}
	heads, overlays := []string{}, []string{}
	for _, disk := range target.Disks {
		l.image(disk.Source, "")
		head, err := snapshotRevertTip(previous, disk)
		if err != nil {
			t.Fatal(err)
		}
		overlay, err := snapshotRevertTip(protocol.Command{OperationID: "snapshot-p", VM: &l.vm}, disk)
		if err != nil {
			t.Fatal(err)
		}
		l.image(head, disk.Source)
		l.image(overlay, disk.Source)
		heads, overlays = append(heads, head), append(overlays, overlay)
	}
	l.points["snapshot-p"] = []byte(`<domainsnapshot><name>nex-snapshot-p</name><state>shutoff</state><creationTime>1700000000</creationTime>` +
		`<memory snapshot='no'/><disks><disk name='vda' snapshot='external' type='block'><driver type='qcow2'/><source dev='` + overlays[0] + `'/></disk>` +
		`<disk name='vdb' snapshot='external' type='file'><driver type='qcow2'/><source file='` + overlays[1] + `'/></disk></disks>` + string(domain(bases)) + `</domainsnapshot>`)
	l.journal(protocol.Command{OperationID: "snapshot-p", Kind: "snapshot-create"})
	l.current = "snapshot-p"
	captured := l.vm
	captured.Revision = 2
	result, err := protocol.ClusterVMSnapshotRevertSpec(captured, l.vm)
	if err != nil {
		t.Fatal(err)
	}
	before := observation(heads, true)
	record := managedSnapshotRevertRecord{TargetSnapshotID: "snapshot-p", TargetJournalSHA256: strings.Repeat("c", 64),
		TargetNativeXMLSHA256: sha256Hex(l.points["snapshot-p"]), TargetNativeIdentity: &managedSnapshotNativeIdentity{CreationTime: "1700000000"},
		CurrentSnapshotBefore: "nex-snapshot-p", CreatedAt: time.Unix(1700000100, 0).UTC(), ResultSpec: result, CapturedSpec: captured,
		BeforeDomain: domain(heads), Before: before, TargetDomain: domain(bases), TargetBefore: target, Target: target,
		ReplacedHeads: []string{heads[1], heads[0]}}
	disks, chains := snapshotObservationProjection(before)
	return l, record, MigrationLayout{Spec: l.vm, Disks: disks, DiskChains: chains, Targets: []string{"vda", "vdb"}}
}

func TestOrphanMixedStorageRevertRelocation(t *testing.T) {
	for _, stop := range []string{"both tips ready", "file missing", "volume missing", "file unformatted", "cleanup interrupted"} {
		t.Run(stop, func(t *testing.T) {
			l, record, layout := mixedOrphanRevert(t)
			l.vm.Memory.SizeMiB = 4096
			record.ResultSpec.Memory = l.vm.Memory
			layout.Spec = l.vm
			before := parseDomain(t, record.BeforeDomain)
			before.Memory = memoryXML{Unit: "MiB", Value: 4096}
			var err error
			record.BeforeDomain, err = xml.Marshal(before)
			if err != nil {
				t.Fatal(err)
			}
			record.Before.DefinitionSHA256 = mustSnapshotDefinitionDigest(t, record.BeforeDomain)
			record.ResultDomain, err = snapshotRevertResultDomain(record)
			if err != nil {
				t.Fatal(err)
			}
			intent, reservation, command := l.operation("snapshot-revert", "snapshot-p", record, &record.ResultSpec)
			history := l.stage()
			var tips []string
			for i, disk := range record.Target.Disks {
				tip, err := snapshotRevertTip(command, disk)
				if err != nil {
					t.Fatal(err)
				}
				tips = append(tips, tip)
				if stop == "file missing" && i == 1 || stop == "volume missing" && i == 0 {
					continue
				}
				parent := disk.Source
				l.image(tip, parent)
				if i == 1 && stop == "file unformatted" {
					l.write("raw", tip+"\n")
				}
			}
			if stop == "cleanup interrupted" {
				lvm := nativeRun
				nativeRun = func(ctx context.Context, name string, args ...string) ([]byte, error) {
					if name == "lvremove" {
						return nil, errors.New("interrupted cleanup")
					}
					return lvm(ctx, name, args...)
				}
				_, err := l.target.ResolveOrphanSnapshot(context.Background(), "move-1", l.vm, layout, reservation, intent, history, "")
				nativeRun = lvm
				if err == nil || l.exists(record.ReplacedHeads[0]) || !l.exists(record.ReplacedHeads[1]) {
					t.Fatalf("cleanup did not stop between the file and volume heads: %v", err)
				}
			}
			out := l.resolve(layout, reservation, intent, history)
			completed := stop == "both tips ready" || stop == "cleanup interrupted"
			if completed {
				if out.Outcome != "completed" || !slices.Equal(out.Layout.Disks, tips) || out.History.Current != "snapshot-p" {
					t.Fatalf("mixed revert did not complete: %+v", out)
				}
				var settled managedJournal
				if err := json.Unmarshal(out.Journal, &settled); err != nil {
					t.Fatal(err)
				}
				if got := parseDomain(t, settled.Domain).Memory; got.Value != 4096 || got.Unit != "MiB" {
					t.Fatalf("orphan recovery restored captured RAM instead of recorded current RAM: %+v", got)
				}
			} else if out.Outcome != "failed-before-effects" || !reflect.DeepEqual(out.Layout, layout) {
				t.Fatalf("partial mixed revert was not rolled back: %+v", out)
			}
			for i, tip := range tips {
				if l.exists(tip) != completed || l.exists(record.Before.Disks[i].Source) == completed || !l.exists(record.Target.Disks[i].Source) {
					t.Fatalf("wrong disk %d retained after %s: tip=%v before=%v", i, out.Outcome, l.exists(tip), l.exists(record.Before.Disks[i].Source))
				}
			}
		})
	}
}
