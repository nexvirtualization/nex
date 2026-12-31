// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// relocatedVirsh is a libvirt that keeps one stopped domain and its points under $RELOCATED.
const relocatedVirsh = `lab="$RELOCATED"
case "$3" in
domstate) [ -f "$lab/domain" ] || { echo "error: failed to get domain '$4'" >&2; exit 1; }; echo 'shut off';;
dominfo) echo 'Autostart: disable';;
domjobinfo) echo 'Job type:         None';;
autostart) ;;
list) [ -f "$lab/domain" ] && sed -n 's:.*<uuid>\([^<]*\)</uuid>.*:\1:p' "$lab/domain"; exit 0;;
define) cp "$4" "$lab/domain";;
dumpxml) cat "$lab/domain";;
checkpoint-list) ;;
snapshot-list) ls "$lab/points";;
snapshot-dumpxml) cat "$lab/points/$5";;
snapshot-create) name=$(tr -d '\n' < "$7" | sed -n 's:^ *<domainsnapshot> *<name>\([^<]*\)</name>.*:\1:p'); cp "$7" "$lab/points/$name";;
snapshot-current) if [ "$5" = --name ]; then cat "$lab/current" 2>/dev/null || { echo "error: domain has no current snapshot" >&2; exit 1; }; else printf '%s' "$5" > "$lab/current"; fi;;
*) echo "unexpected $*" >&2; exit 2;;
esac`

// relocatedLab is a stopped VM with one snapshot point and a branch an earlier revert left, as
// real qcow2 files written under one data root and then moved to another.
type relocatedLab struct {
	t                  *testing.T
	vm                 protocol.VMCreateSpec
	old, root, dir     string
	base, head, branch string // under root
	registration       protocol.StorageRegistration
	recorded           SharedLVMManifestVM
	engine             *ManagedEngine
	operation          string
	contents           map[string][]byte // every image's logical contents before the move
}

func relocationTool(t *testing.T, name string, args ...string) []byte {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v: %s", name, args, err, out)
	}
	return out
}

// contentsOf is the logical contents of image, read through its backing chain.
func (l *relocatedLab) contentsOf(image string) []byte {
	l.t.Helper()
	raw := filepath.Join(l.t.TempDir(), "contents")
	relocationTool(l.t, "qemu-img", "convert", "-f", "qcow2", "-O", "raw", image, raw)
	b, err := os.ReadFile(raw)
	if err != nil {
		l.t.Fatal(err)
	}
	return b
}

func newRelocatedLab(t *testing.T) *relocatedLab {
	t.Helper()
	for _, tool := range []string{"qemu-img", "qemu-io"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not installed")
		}
	}
	l := &relocatedLab{t: t, vm: managedTestVM(), contents: map[string][]byte{}}
	l.vm.NICs, l.vm.MediaID, l.vm.Boot.Firmware, l.vm.Revision = nil, "", "bios", 1
	top := t.TempDir()
	l.old, l.root = filepath.Join(top, "old"), filepath.Join(top, "new")
	folder := func(root string) string { return filepath.Join(root, protocol.NexShareVMsDir, l.vm.Folder) }
	l.dir = folder(l.root)

	original := fileRecoveryLocalRegistration("/srv")
	original.ID = "s"
	recorded := fileRecoveryHistoryOf(t, l.vm, fileRecoveryRepository(original))
	recorded.Layout.Retained = []MigrationRetained{{Path: filepath.Join("/srv", protocol.NexShareVMsDir, l.vm.Folder, "snapshots", "branch.qcow2"), StorageID: "s"}}
	var err error
	if l.recorded, err = RelativeRecoveryVM(recorded, map[string]string{"s": "/srv"}); err != nil {
		t.Fatal(err)
	}
	base, head, branch := filepath.Join(folder(l.old), "disk-0.qcow2"), filepath.Join(folder(l.old), "snapshots", "snap-a-0.qcow2"), filepath.Join(folder(l.old), "snapshots", "branch.qcow2")
	if err := os.MkdirAll(filepath.Dir(head), 0700); err != nil {
		t.Fatal(err)
	}
	relocationTool(t, "qemu-img", "create", "-q", "-f", "qcow2", base, "4M")
	relocationTool(t, "qemu-io", "-c", "write -P 0x11 0 1M", "-c", "write -P 0x12 2M 64k", base)
	for layer, pattern := range map[string]string{head: "0x21", branch: "0x31"} {
		relocationTool(t, "qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", base, layer)
		relocationTool(t, "qemu-io", "-c", "write -P "+pattern+" 512k 128k", layer)
	}
	for _, image := range []string{base, head, branch} {
		l.contents[strings.TrimPrefix(image, l.old)] = l.contentsOf(image)
	}
	// The repository now answers under another root only.
	if err := os.Rename(l.old, l.root); err != nil {
		t.Fatal(err)
	}
	moved := func(p string) string { return l.root + strings.TrimPrefix(p, l.old) }
	l.base, l.head, l.branch = moved(base), moved(head), moved(branch)

	l.registration = fileRecoveryLocalRegistration(l.root)
	l.registration.ID, l.registration.ClusterID, l.registration.HostID = "s", l.vm.ClusterID, l.vm.HostID
	l.registration.Generation, l.registration.Identity.Local.FilesystemID = 4, "5678"
	stubStorageReady(t, storageAccess{Path: l.root, Identity: "local:" + l.root + ":fsid=5678", FilesystemID: "5678", Total: 1 << 40, Available: 1 << 40, Health: "healthy"})
	l.engine = migrationEngine(t)
	registered := l.registration
	registered.Identity = protocol.StorageIdentity{}
	saveMigrationJournal(t, l.engine, managedJournal{Command: protocol.Command{OperationID: "storage-1", Kind: "storage-register", Storage: &registered}, AppliedStorage: &l.registration})
	l.operation = "storage-import-" + l.vm.ID + "-012345abcdef"

	state := t.TempDir()
	if err := os.Mkdir(filepath.Join(state, "points"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RELOCATED", state)
	fakeCommand(t, "virsh", relocatedVirsh)
	return l
}

func (l *relocatedLab) resolve() SharedLVMManifestVM {
	l.t.Helper()
	vm, err := ResolveRecoveryVM(l.recorded, map[string]protocol.StorageRegistration{"s": l.registration})
	if err != nil {
		l.t.Fatal(err)
	}
	return vm
}

// adopt imports the recorded VM as the cluster master's import step does.
func (l *relocatedLab) adopt() error {
	l.t.Helper()
	vm := l.resolve()
	items := map[string][]byte{}
	for _, item := range vm.SnapshotHistoryItems {
		items[item.SHA256] = item.Data
	}
	if err := l.engine.StageSnapshotHistory(l.operation, items); err != nil {
		l.t.Fatal(err)
	}
	_, err := l.engine.AdoptMigratedVM(context.Background(), l.operation, vm.Spec, vm.Layout, nil, vm.SnapshotHistory)
	return err
}

func (l *relocatedLab) backing(image string) string {
	l.t.Helper()
	var info struct {
		Backing string `json:"backing-filename"`
	}
	if err := json.Unmarshal(relocationTool(l.t, "qemu-img", "info", "-U", "--output=json", image), &info); err != nil {
		l.t.Fatal(err)
	}
	return info.Backing
}

// requireIntact fails unless every image reads as it did before the move, over its own base here.
func (l *relocatedLab) requireIntact() {
	l.t.Helper()
	for _, image := range []string{l.base, l.head, l.branch} {
		if !bytes.Equal(l.contentsOf(image), l.contents[strings.TrimPrefix(image, l.root)]) {
			l.t.Errorf("%s reads differently after the import", image)
		}
		relocationTool(l.t, "qemu-img", "check", "-q", image)
	}
	for _, layer := range []string{l.head, l.branch} {
		if chain, err := observeManagedDiskChain(context.Background(), layer); err != nil || !slices.Equal(chain, []string{layer, l.base}) {
			l.t.Errorf("chain of %s = %v, %v", layer, chain, err)
		}
	}
}

// A repository attached at another root holds layers that name the old one. The import points them,
// the ones only a point's branch uses included, at the same files here, and the point still reverts.
func TestImportUnderAnotherRootKeepsTheDiskChainAndRevertsItsPoint(t *testing.T) {
	l := newRelocatedLab(t)
	stray := filepath.Join(l.dir, "stray.qcow2")
	if err := os.WriteFile(stray, []byte("QFI\xfbnot an image"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := l.adopt(); err != nil {
		t.Fatal(err)
	}
	l.requireIntact()
	if b, _ := os.ReadFile(stray); string(b) != "QFI\xfbnot an image" {
		t.Fatalf("a file the VM does not name was changed: %q", b)
	}

	capture, err := l.engine.readJournal("snap-a.json")
	if err != nil {
		t.Fatal(err)
	}
	descriptor, err := managedSnapshotDescriptor(capture.Command, *capture.RecoveryReservation, *capture.Snapshot)
	if err != nil {
		t.Fatal(err)
	}
	vm := l.vm
	command := protocol.Command{OperationID: "revert-1", Kind: "snapshot-revert", VM: &vm, Snapshot: &protocol.VMSnapshotRequest{SnapshotID: "snap-a", Target: &descriptor}}
	settled := ""
	result, err := l.engine.RevertStoppedSnapshot(context.Background(), command,
		func(_ context.Context, command protocol.Command, intent string, captured protocol.VMCreateSpec) (protocol.ClusterVMRecoveryReservation, error) {
			spec, disks, err := rehomedSpecDigests(*command.VM)
			result, revertErr := protocol.ClusterVMSnapshotRevertSpec(captured, *command.VM)
			resultSpec, _, resultErr := rehomedSpecDigests(result)
			return protocol.ClusterVMRecoveryReservation{OperationID: command.OperationID, Kind: command.Kind, OwnerOperationOrder: 9, ClusterID: vm.ClusterID, VMID: vm.ID,
				OwnerHostID: vm.HostID, Epoch: 2, SpecRevision: vm.Revision, SpecSHA256: spec, DiskIdentitySHA256: disks, IntentSHA256: intent, TargetSnapshotID: "snap-a",
				TargetSnapshotSHA256: managedSnapshotDescriptorDigest(descriptor), ResultSpecSHA256: resultSpec}, errors.Join(err, revertErr, resultErr)
		},
		func(_ context.Context, evidence protocol.ClusterVMRecoveryEvidence) error {
			settled = evidence.Outcome
			return nil
		})
	if err != nil || result.Status != "succeeded" || settled != "completed" {
		t.Fatalf("revert after the import = %+v, settled %q, %v", result, settled, err)
	}
	reverted, err := managedSnapshotExternalPath(l.dir, "revert-1", "vda")
	if err != nil {
		t.Fatal(err)
	}
	if chain, err := observeManagedDiskChain(context.Background(), reverted); err != nil || !slices.Equal(chain, []string{reverted, l.base}) {
		t.Fatalf("reverted chain = %v, %v", chain, err)
	}
	// qemu-io reports a pattern that does not match and still exits 0.
	if out := relocationTool(t, "qemu-io", "-r", "-c", "read -P 0x11 0 1M", "-c", "read -P 0x12 2M 64k", reverted); bytes.Contains(out, []byte("failed")) {
		t.Fatalf("the reverted disk does not hold what the point saved: %s", out)
	}
}

// An import that stops between two layers leaves each naming its base at the old or the new root,
// and the next attempt finishes the rest.
func TestImportUnderAnotherRootResumesAfterEachRelinkedLayer(t *testing.T) {
	l := newRelocatedLab(t)
	real, err := exec.LookPath("qemu-img")
	if err != nil {
		t.Fatal(err)
	}
	budget := filepath.Join(t.TempDir(), "budget")
	t.Setenv("RELOCATED_BUDGET", budget)
	fakeCommand(t, "qemu-img", `if [ "$1" = rebase ]; then
  left=$(cat "$RELOCATED_BUDGET"); [ "$left" -gt 0 ] || { echo stopped >&2; exit 1; }
  echo $((left - 1)) > "$RELOCATED_BUDGET"
fi
exec '`+real+`' "$@"`)
	for _, left := range []string{"0", "1"} {
		if err := os.WriteFile(budget, []byte(left), 0600); err != nil {
			t.Fatal(err)
		}
		if err := l.adopt(); err == nil && left == "0" {
			t.Fatal("the import succeeded without relinking its layers")
		} else if err == nil {
			t.Fatal("the import succeeded with one layer still naming the old root")
		}
	}
	if err := os.WriteFile(budget, []byte("1"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := l.adopt(); err != nil {
		t.Fatal(err)
	}
	l.requireIntact()
	if left, _ := os.ReadFile(budget); strings.TrimSpace(string(left)) != "0" {
		t.Fatalf("the resumed import relinked %s layers too few", left)
	}
}

// Nothing is rewritten when the files do not form the recorded chain, name something other than
// the VM's own file here, or are held by another process.
func TestImportUnderAnotherRootRefusesWithoutRewriting(t *testing.T) {
	for name, spoil := range map[string]func(*relocatedLab){
		"base missing": func(l *relocatedLab) {
			if err := os.Remove(l.base); err != nil {
				l.t.Fatal(err)
			}
		},
		"base is a link": func(l *relocatedLab) {
			elsewhere := filepath.Join(l.t.TempDir(), "elsewhere.qcow2")
			if err := errors.Join(os.Rename(l.base, elsewhere), os.Symlink(elsewhere, l.base)); err != nil {
				l.t.Fatal(err)
			}
		},
		"head names another VM's file": func(l *relocatedLab) {
			relocationTool(l.t, "qemu-img", "rebase", "-u", "-f", "qcow2", "-F", "qcow2", "-b", "/srv/nex/vms/another/disk-0.qcow2", l.head)
		},
		"head names another layer": func(l *relocatedLab) {
			relocationTool(l.t, "qemu-img", "rebase", "-u", "-f", "qcow2", "-F", "qcow2", "-b", filepath.Join(l.old, "nex/vms", l.vm.Folder, "snapshots/branch.qcow2"), l.head)
		},
		"head in use": func(l *relocatedLab) {
			// The guest's process holds the head for writing.
			guest := exec.Command("qemu-io", "-c", "sleep 60000", `json:{"driver":"qcow2","file.driver":"file","file.filename":"`+l.head+`","backing":null}`)
			if err := guest.Start(); err != nil {
				l.t.Fatal(err)
			}
			l.t.Cleanup(func() { _ = guest.Process.Kill(); _ = guest.Wait() })
			info, err := os.Stat(l.head)
			if err != nil {
				l.t.Fatal(err)
			}
			held := fmt.Sprintf(":%d ", info.Sys().(*syscall.Stat_t).Ino)
			for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
				if locks, err := os.ReadFile("/proc/locks"); err != nil || time.Now().After(deadline) {
					l.t.Fatalf("the image was never locked: %v", err)
				} else if strings.Contains(string(locks), held) {
					break
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			l := newRelocatedLab(t)
			spoil(l)
			before := l.backing(l.head)
			if err := l.adopt(); err == nil {
				t.Fatal("the import succeeded")
			}
			if after := l.backing(l.head); after != before {
				t.Errorf("the head's backing file was rewritten from %s to %s", before, after)
			}
			if _, err := l.engine.VMDefinition(l.vm.ID); err == nil {
				t.Error("the refused VM is defined")
			}
		})
	}
}

// Every backing name is checked against the record before the first write, also for an unfinished
// snapshot operation, whose layers can differ from the layout's chains. A file the record does not
// name is left alone.
func TestRelinkFollowsOnlyTheRecord(t *testing.T) {
	relink := func(l *relocatedLab, pending *managedJournal, retained []MigrationRetained, chains [][]string) error {
		js, err := l.engine.journals()
		if err != nil {
			l.t.Fatal(err)
		}
		spec := l.resolve().Spec
		if retained != nil {
			spec.Disks = nil // A removed disk's files can be the only ones on their repository.
		}
		return relinkImportedLayers(context.Background(), js, spec, nil, pending, retained, chains)
	}
	stored := func(layers ...string) managedSnapshotObservation {
		return managedSnapshotObservation{Disks: []managedSnapshotDiskObservation{{StorageID: "s", Source: layers[0], Layers: layers}}}
	}
	t.Run("a pending operation's layer over another file", func(t *testing.T) {
		l := newRelocatedLab(t)
		relocationTool(t, "qemu-img", "rebase", "-u", "-f", "qcow2", "-F", "qcow2", "-b", filepath.Join(l.old, "nex/vms", l.vm.Folder, "snapshots/branch.qcow2"), l.head)
		before := l.backing(l.head)
		pending := &managedJournal{Snapshot: &managedSnapshotRecord{Before: stored(l.base), ExpectedAfter: stored(l.head, l.base)}}
		if err := relink(l, pending, nil, nil); err == nil || l.backing(l.head) != before {
			t.Fatalf("the layer names %s, was %s: %v", l.backing(l.head), before, err)
		}
	})
	t.Run("a merged layer's child names the next one down", func(t *testing.T) {
		l := newRelocatedLab(t)
		pending := &managedJournal{Snapshot: &managedSnapshotRecord{Before: stored(l.base), ExpectedAfter: stored(l.head, l.dir+"/snapshots/merged.qcow2", l.base)}}
		if err := relink(l, pending, nil, nil); err != nil || l.backing(l.head) != l.base {
			t.Fatalf("the layer names %s: %v", l.backing(l.head), err)
		}
	})
	t.Run("an unfinished revert's new layer", func(t *testing.T) {
		l := newRelocatedLab(t)
		pending := &managedJournal{SnapshotRevert: &managedSnapshotRevertRecord{Before: stored(l.head, l.base), TargetBefore: stored(l.base), Target: stored(l.base)}}
		if err := relink(l, pending, nil, nil); err != nil || l.backing(l.branch) != l.base {
			t.Fatalf("the new layer names %s: %v", l.backing(l.branch), err)
		}
	})
	t.Run("a retained file", func(t *testing.T) {
		l := newRelocatedLab(t)
		retained := []MigrationRetained{{Path: l.branch, StorageID: "s"}, {Path: l.base, StorageID: "s"}}
		if err := relink(l, nil, retained, nil); err != nil || l.backing(l.branch) != l.base {
			t.Fatalf("the retained file names %s: %v", l.backing(l.branch), err)
		}
	})
	t.Run("a file the record does not name", func(t *testing.T) {
		l := newRelocatedLab(t)
		before := l.backing(l.branch)
		if err := relink(l, nil, nil, [][]string{{l.head, l.base}}); err != nil || l.backing(l.head) != l.base || l.backing(l.branch) != before {
			t.Fatalf("head names %s, the other file %s: %v", l.backing(l.head), l.backing(l.branch), err)
		}
	})
}

// Only the header changes, within its first block, so a power loss cannot tear guest data.
func TestRelinkChangesOnlyTheFirstBlock(t *testing.T) {
	l := newRelocatedLab(t)
	before, err := os.ReadFile(l.head)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.adopt(); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(l.head)
	if err != nil || len(after) != len(before) || !bytes.Equal(after[4096:], before[4096:]) {
		t.Fatalf("the relink changed more than the header: %d bytes, was %d, %v", len(after), len(before), err)
	}
}

// A revert the old owner left pending is bound to the importing registration and to the rebound
// point, its reservation included, so it resolves here; on the registration it was recorded for
// nothing changes.
func TestPendingRevertIsBoundToTheImportingRegistration(t *testing.T) {
	l := newRelocatedLab(t)
	original := fileRecoveryLocalRegistration("/srv")
	original.ID = "s"
	host := fileRecoveryHistoryOf(t, l.vm, fileRecoveryRepository(original))
	journals, points := stageReboundHistory(t, *host.SnapshotHistory, host.SnapshotHistoryItems)
	capture := journals["snap-a"]
	descriptor, err := managedSnapshotDescriptor(capture.Command, *capture.RecoveryReservation, *capture.Snapshot)
	if err != nil {
		t.Fatal(err)
	}
	vm := l.vm
	result, err := protocol.ClusterVMSnapshotRevertSpec(vm, vm)
	if err != nil {
		t.Fatal(err)
	}
	head := capture.Snapshot.ExpectedAfter.Disks[0].Source
	current, err := testDomainXML(vm, nil, []string{head}, "")
	if err != nil {
		t.Fatal(err)
	}
	before := *cloneSnapshotObservation(&capture.Snapshot.ExpectedAfter)
	before.DefinitionSHA256 = mustSnapshotDefinitionDigest(t, current)
	record := managedSnapshotRevertRecord{TargetSnapshotID: "snap-a", TargetSnapshotSHA256: managedSnapshotDescriptorDigest(descriptor),
		TargetJournalSHA256: host.SnapshotHistory.Journals[0].SHA256, TargetNativeXMLSHA256: sha256Hex(points["snap-a"]), CurrentSnapshotBefore: "nex-snap-a",
		CreatedAt: time.Unix(1700000100, 0).UTC(), CapturedSpec: vm, ResultSpec: result, BeforeDomain: current, TargetDomain: capture.Snapshot.BeforeDomain,
		Before: before, TargetBefore: capture.Snapshot.Before, Target: capture.Snapshot.Before}
	command := protocol.Command{OperationID: "revert-1", Kind: "snapshot-revert", VM: &vm, Snapshot: &protocol.VMSnapshotRequest{SnapshotID: "snap-a", Target: &descriptor}}
	digest, err := managedSnapshotRevertIntentDigest(command, record)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := json.Marshal(managedJournal{Command: command, SnapshotRevert: &record, RecoveryStage: "local-intent", Stage: "snapshot-revert-local-intent",
		Disks: []string{head}, DiskChains: [][]string{before.Disks[0].Layers}, Domain: current, Result: protocol.Result{OperationID: "revert-1", Status: "pending"}})
	if err != nil {
		t.Fatal(err)
	}
	spec, disks, _ := rehomedSpecDigests(vm)
	resultSpec, _, _ := rehomedSpecDigests(result)
	host.PendingOperation = &SharedLVMManifestPending{Intent: intent, ResultSpec: &result, Reservation: protocol.ClusterVMRecoveryReservation{
		OperationID: "revert-1", Kind: "snapshot-revert", OwnerOperationOrder: 9, ClusterID: vm.ClusterID, VMID: vm.ID, OwnerHostID: vm.HostID, Epoch: 2,
		SpecRevision: vm.Revision, SpecSHA256: spec, DiskIdentitySHA256: disks, IntentSHA256: digest, TargetSnapshotID: "snap-a",
		TargetSnapshotSHA256: record.TargetSnapshotSHA256, ResultSpecSHA256: resultSpec}}
	if l.recorded, err = RelativeRecoveryVM(host, map[string]string{"s": "/srv"}); err != nil {
		t.Fatal(err)
	}
	back, err := ResolveRecoveryVM(l.recorded, map[string]protocol.StorageRegistration{"s": original})
	if err != nil || back.PendingOperation.Reservation != host.PendingOperation.Reservation || !bytes.Equal(back.PendingOperation.Intent, intent) {
		t.Fatalf("the pending revert changed on its own registration: %v", err)
	}

	moved := l.resolve()
	items := map[string][]byte{}
	for _, item := range moved.SnapshotHistoryItems {
		items[item.SHA256] = item.Data
	}
	if err := l.engine.StageSnapshotHistory(l.operation, items); err != nil {
		t.Fatal(err)
	}
	p := moved.PendingOperation
	out, err := l.engine.ResolveOrphanSnapshot(context.Background(), l.operation, moved.Spec, moved.Layout, p.Reservation, p.Intent, moved.SnapshotHistory, "")
	if err != nil {
		t.Fatal(err)
	}
	if out.Evidence.Reservation != p.Reservation || out.Outcome != "failed-before-effects" {
		t.Fatalf("the pending revert resolved as %+v", out.Evidence)
	}
	var settled managedJournal
	if err := json.Unmarshal(out.Journal, &settled); err != nil {
		t.Fatal(err)
	}
	revert, identity := settled.SnapshotRevert, rehomeIdentity(t, l.registration)
	for _, o := range []managedSnapshotObservation{revert.Before, revert.TargetBefore, revert.Target} {
		if d := o.Disks[0]; d.StorageGeneration != 4 || d.StorageIdentitySHA256 != identity {
			t.Errorf("the pending revert is bound to generation %d, identity %s", d.StorageGeneration, d.StorageIdentitySHA256)
		}
	}
	if revert.TargetJournalSHA256 != moved.SnapshotHistory.Journals[0].SHA256 {
		t.Error("the pending revert names the capture journal as it was before the import")
	}
	l.requireIntact()
}
