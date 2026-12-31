// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestSnapshotRevertPreservesNICSlotAndRejectsCapturedConflict(t *testing.T) {
	captured := managedTestVM()
	captured.Boot.Firmware = "bios"
	captured.NICs[0].MAC = "52:54:00:aa:bb:cc"
	networks := []protocol.NetworkRegistration{{ID: captured.NICs[0].NetworkID, Kind: "bridge", Source: "br0"}}
	path := filepath.Join(t.TempDir(), "disk.qcow2")
	target, err := testDomainXML(captured, networks, []string{path}, "")
	if err != nil {
		t.Fatal(err)
	}
	current := captured
	current.NICs = slices.Clone(captured.NICs)
	current.NICs[0].ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	currentXML, err := testDomainXML(current, networks, []string{path}, "")
	if err != nil {
		t.Fatal(err)
	}
	slot := `<address type="pci" domain="0x0000" bus="0x03" slot="0x01" function="0x0"/>`
	currentXML = []byte(strings.Replace(string(currentXML), "</interface>", slot+"</interface>", 1))
	targets, _, _ := managedTargets(captured)
	obs := managedSnapshotObservation{Disks: []managedSnapshotDiskObservation{{Target: targets[0], Source: path, Layers: []string{path}}}}
	record := managedSnapshotRevertRecord{CapturedSpec: captured, ResultSpec: current, BeforeDomain: currentXML, TargetDomain: target, TargetBefore: obs, Target: obs}
	result, err := snapshotRevertResultDomain(record)
	if err != nil || !strings.Contains(string(result), slot) {
		t.Fatalf("revert lost the current NIC address: %v\n%s", err, result)
	}
	record.TargetDomain = []byte(strings.Replace(string(target), "</devices>", `<controller type="pci">`+slot+`</controller></devices>`, 1))
	if _, err = snapshotRevertResultDomain(record); err == nil {
		t.Fatal("accepted a captured device occupying the current NIC slot")
	}
}

func TestSnapshotRevertAfterVolumeMovesToFile(t *testing.T) {
	vm := managedTestVM()
	vm.Boot.Firmware = "bios"
	vm.NICs = nil
	vm.Disks = append(vm.Disks, protocol.VMDisk{Name: "data", StorageID: "files", SizeGiB: 1, Bus: "virtio", Thin: true})
	volume := lvmVolumePath(lvmTestVG, lvmDiskName(vm.ID, 0))
	files := []string{"/mnt/new/system.qcow2", "/mnt/new/data.qcow2"}
	captured, err := testDomainXML(vm, nil, []string{volume, files[1]}, "")
	if err != nil {
		t.Fatal(err)
	}
	h, err := newSnapshotRehomer(SnapshotRehome{Paths: map[string]string{volume: files[0]}})
	if err != nil {
		t.Fatal(err)
	}
	target, err := h.domain(captured)
	if err != nil {
		t.Fatal(err)
	}
	current, err := testDomainXML(vm, nil, files, "")
	if err != nil {
		t.Fatal(err)
	}
	targets, _, _ := managedTargets(vm)
	var obs managedSnapshotObservation
	for i, file := range files {
		obs.Disks = append(obs.Disks, managedSnapshotDiskObservation{Target: targets[i], Source: file, Layers: []string{file}})
	}
	result, err := snapshotRevertResultDomain(managedSnapshotRevertRecord{
		CapturedSpec: vm, ResultSpec: vm, BeforeDomain: current, TargetDomain: target, TargetBefore: obs, Target: obs,
	})
	if err != nil {
		t.Fatal(err)
	}
	disks := parseDomain(t, result).Devices.Disks
	if disks[0].Driver.Discard != "" || disks[1].Driver.Discard != "unmap" {
		t.Fatalf("reverted discard for thick and thin files = %q, %q", disks[0].Driver.Discard, disks[1].Driver.Discard)
	}
}

// This exercises the definition sent to virsh, not just the policy's Go spec.
func TestSnapshotRecoveryPolicyDefinesCurrentResources(t *testing.T) {
	for _, storage := range []string{"files", "mixed"} {
		for _, inserted := range []bool{false, true} {
			t.Run(storage+"/media="+map[bool]string{false: "ejected", true: "inserted"}[inserted], func(t *testing.T) {
				root := t.TempDir()
				captured := managedTestVM()
				captured.Boot.Firmware = "bios"
				captured.NICs[0].MAC = "52:54:00:00:00:01"
				captured.NICs[0].NetworkID = "removed-network"
				captured.MediaID = "removed-iso"
				captured.DriversMediaID = "removed-drivers"
				base := filepath.Join(root, "base.qcow2")
				paths := []string{base}
				if storage == "mixed" {
					captured.Disks = append(captured.Disks, protocol.VMDisk{Name: "data", StorageID: "s", SizeGiB: 1, Bus: "virtio"})
					paths = append(paths, lvmVolumePath(lvmTestVG, lvmDiskName(captured.ID, 1)))
					fakeLVM(t, map[string]bool{filepath.Base(paths[1]): false})
				}
				oldNetwork := []protocol.NetworkRegistration{{ID: "removed-network", Kind: "bridge", Source: "br-source-old"}}
				capturedXML, err := testDomainXMLWithDrivers(captured, oldNetwork, paths, filepath.Join(root, "removed.iso"), filepath.Join(root, "removed-drivers.iso"))
				if err != nil {
					t.Fatal(err)
				}
				if storage == "mixed" {
					// A 0.11.0-pre1 master copied the LV driver when moving disk 0 to a file.
					capturedXML = []byte(strings.Replace(string(capturedXML), `<driver `, `<driver discard="unmap" `, 1))
				}
				current := captured
				current.Name, current.Revision = "current-name", captured.Revision+1
				current.CPU.Count, current.CPU.Sockets, current.CPU.Cores, current.CPU.Threads = 4, 1, 2, 2
				current.CPU.Model = "host-model"
				current.Memory.SizeMiB = 4096
				current.NICs = []protocol.VMNIC{{NetworkID: "current-network", MAC: "52:54:00:00:00:02", Model: "virtio", MTU: 1400}, {NetworkID: "current-network", MAC: "52:54:00:00:00:03", Model: "e1000e"}}
				current.MediaID, current.DriversMediaID = "", ""
				iso, drivers := "", ""
				if inserted {
					current.MediaID, iso = "current-iso", filepath.Join(root, "current.iso")
					current.DriversMediaID, drivers = "current-drivers", filepath.Join(root, "current-drivers.iso")
				}
				networks := []protocol.NetworkRegistration{{ID: "current-network", Kind: "bridge", Source: "br-destination"}, {ID: "current-network", Kind: "bridge", Source: "br-destination"}}
				current.Disks = append(append([]protocol.VMDisk(nil), captured.Disks...), protocol.VMDisk{Name: "added", StorageID: "s", SizeGiB: 1, Bus: "virtio"})
				added := filepath.Join(root, "added.qcow2")
				if err := os.WriteFile(added, []byte("keep detached data"), 0600); err != nil {
					t.Fatal(err)
				}
				currentXML, err := testDomainXMLWithDrivers(current, networks, append(append([]string(nil), paths...), added), iso, drivers)
				if err != nil {
					t.Fatal(err)
				}
				result, err := protocol.ClusterVMSnapshotRevertSpec(captured, current)
				if err != nil {
					t.Fatal(err)
				}
				targets, _, _ := managedTargets(captured)
				observation := managedSnapshotObservation{}
				for i, path := range paths {
					observation.Disks = append(observation.Disks, managedSnapshotDiskObservation{Target: targets[i], Source: path, Layers: []string{path}})
				}
				record := managedSnapshotRevertRecord{CapturedSpec: captured, ResultSpec: result, BeforeDomain: currentXML, TargetDomain: capturedXML, TargetBefore: observation, Target: observation}
				record.ResultDomain, err = snapshotRevertResultDomain(record)
				if err != nil {
					t.Fatal(err)
				}
				command := protocol.Command{OperationID: "policy-revert", Kind: "snapshot-revert", VM: &current, Snapshot: &protocol.VMSnapshotRequest{SnapshotID: "policy-point"}}
				native := orphanSnapshotNativeXML(managedSnapshotRecord{SnapshotID: "policy-point", BeforeDomain: capturedXML, Before: observation, ExpectedAfter: observation}, "")
				defined := filepath.Join(root, "defined.xml")
				t.Setenv("POLICY_NATIVE", string(native))
				t.Setenv("POLICY_DEFINED", defined)
				fakeCommand(t, "virsh", `case "$3" in
snapshot-dumpxml) printf '%s' "$POLICY_NATIVE";;
define) cp "$4" "$POLICY_DEFINED";;
snapshot-current) ;;
*) exit 2;;
esac`)
				fakeCommand(t, "qemu-img", `if [ "$1" = measure ]; then printf '{"fully-allocated":21474836480}'; exit 0; fi
[ "$1" = create ] || exit 2
case "$9" in /dev/*) ;; *) : > "$9";; esac`)
				if err := runNativeSnapshotRevert(context.Background(), command, record); err != nil {
					t.Fatal(err)
				}
				raw, err := os.ReadFile(defined)
				if err != nil {
					t.Fatal(err)
				}
				got, now, old := parseDomain(t, raw), parseDomain(t, currentXML), parseDomain(t, capturedXML)
				if storage == "mixed" && (old.Devices.Disks[0].Driver.Discard != "unmap" ||
					got.Devices.Disks[0].Driver.Discard != "" || got.Devices.Disks[1].Driver.Discard != "unmap") {
					t.Fatalf("reverted discard must protect the thick file and pass through on the LV: %s", raw)
				}
				if !reflect.DeepEqual(got.CPU, now.CPU) || got.VCPU != now.VCPU || !reflect.DeepEqual(got.Memory, now.Memory) || !reflect.DeepEqual(got.Devices.Interfaces, now.Devices.Interfaces) {
					t.Fatalf("native definition restored historical operator resources: %s", raw)
				}
				if !reflect.DeepEqual(got.OS, old.OS) || got.Name != current.Name || len(got.Devices.Disks) != len(old.Devices.Disks) {
					t.Fatalf("recovery hardware/layout changed: %s", raw)
				}
				if strings.Contains(string(raw), "removed.iso") || strings.Contains(string(raw), "removed-drivers.iso") || strings.Contains(string(raw), "br-source-old") {
					t.Fatalf("historical attachment executed: %s", raw)
				}
				if diskFile(*cdromDrives(got)[protocol.InstallDrive]) != iso || diskFile(*cdromDrives(got)[protocol.DriversDrive]) != drivers {
					t.Fatalf("current media selection was not preserved: %s", raw)
				}
				for i, disk := range observation.Disks {
					tip, err := snapshotRevertTip(command, disk)
					if err != nil || diskFile(got.Devices.Disks[i]) != tip {
						t.Fatalf("disk did not revert over captured head: %s", raw)
					}
				}
				if data, err := os.ReadFile(added); err != nil || string(data) != "keep detached data" {
					t.Fatalf("detached disk data lost: %q %v", data, err)
				}
			})
		}
	}
}

func TestSnapshotPolicyReconcilesDefinedTipsWithoutNativeReissue(t *testing.T) {
	for _, stage := range []string{"reserved", "before-define", "before-define-current", "before-define-prior-revert", "after-define", "after-marker", "reservation-ack"} {
		t.Run(stage, func(t *testing.T) {
			e, command, resultSpec, reservation, logPath := snapshotRevertStageFixture(t, snapshotRevertStage{alreadyCurrent: stage == "before-define-current" || stage == "before-define-prior-revert"})
			j, err := e.readJournal(command.OperationID + ".json")
			if err != nil {
				t.Fatal(err)
			}
			if stage == "before-define-prior-revert" {
				prior := command
				prior.OperationID = "prior-revert"
				head, err := snapshotRevertTip(prior, j.SnapshotRevert.Target.Disks[0])
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(head, []byte("previous revert data"), 0600); err != nil {
					t.Fatal(err)
				}
				j.SnapshotRevert.Before.Disks[0].Source = head
				j.SnapshotRevert.Before.Disks[0].Layers[0] = head
				j.SnapshotRevert.BeforeDomain = mustRevertDomainXML(t, j.SnapshotRevert.BeforeDomain, command.VM.Name, head)
				j.Domain = slices.Clone(j.SnapshotRevert.BeforeDomain)
				j.Disks, j.DiskChains = snapshotObservationProjection(j.SnapshotRevert.Before)
				current, err := e.readJournal("current-update.json")
				if err != nil {
					t.Fatal(err)
				}
				current.Domain, current.Disks, current.DiskChains = j.Domain, j.Disks, j.DiskChains
				if err := e.save(current); err != nil {
					t.Fatal(err)
				}
				t.Setenv("VMHOST_REVERT_BEFORE_XML", string(j.Domain))
				t.Setenv("VMHOST_REVERT_CURRENT_HEAD", head)
			}
			j.SnapshotRevert.ResultDomain, err = snapshotRevertResultDomain(*j.SnapshotRevert)
			if err != nil {
				t.Fatal(err)
			}
			intent, err := managedSnapshotRevertIntentDigest(command, *j.SnapshotRevert)
			if err != nil {
				t.Fatal(err)
			}
			reservation.IntentSHA256 = intent
			j.RecoveryReservation = &reservation
			if stage != "reserved" {
				j.RecoveryStage, j.Stage = "native", "snapshot-revert-native"
			}
			if stage == "reservation-ack" {
				j.RecoveryStage, j.Stage, j.RecoveryReservation = "local-intent", "snapshot-revert-local-intent", nil
			}
			tip, err := snapshotRevertTip(command, j.SnapshotRevert.Target.Disks[0])
			if err != nil {
				t.Fatal(err)
			}
			defined, marker := filepath.Join(e.stateDir, "native-defined.xml"), filepath.Join(e.stateDir, "native-current")
			t.Setenv("POLICY_DEFINED", defined)
			t.Setenv("POLICY_MARKER", marker)
			t.Setenv("VMHOST_REVERT_HEAD", tip)
			if stage == "after-define" || stage == "after-marker" {
				if err := os.WriteFile(defined, mustRevertDomainXML(t, j.SnapshotRevert.ResultDomain, resultSpec.Name, tip), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(tip, []byte("already defined; never truncate"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if stage == "after-marker" {
				if err := os.WriteFile(marker, nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			fakeCommand(t, "virsh", `case "$3" in
domstate) echo 'shut off';;
dominfo) echo 'Autostart: disable';;
dumpxml) if [ -f "$POLICY_DEFINED" ]; then cat "$POLICY_DEFINED"; else printf '%s' "$VMHOST_REVERT_BEFORE_XML"; fi;;
snapshot-dumpxml) cat "$VMHOST_REVERT_TARGET_XML";;
snapshot-current) if [ "$5" != --name ]; then touch "$POLICY_MARKER"; elif [ -f "$POLICY_MARKER" ]; then echo "$VMHOST_REVERT_TARGET_SNAPSHOT"; else echo "$VMHOST_REVERT_CURRENT_SNAPSHOT"; fi;;
define) echo define >> "$VMHOST_REVERT_LOG"; cp "$4" "$POLICY_DEFINED";;
list) ;;
*) exit 2;;
esac`)
			fakeCommand(t, "qemu-img", `if [ "$1" = create ]; then echo create >> "$VMHOST_REVERT_LOG"; : > "$9"; exit 0; fi
if [ "$1" = check ]; then exit 0; fi
if [ "$1" = info ] && [ "$3" = --backing-chain ]; then
 head="$VMHOST_REVERT_CURRENT_HEAD"; [ -f "$POLICY_DEFINED" ] && head="$VMHOST_REVERT_HEAD"
 printf '[{"filename":"%s","format":"qcow2","backing-filename":"%s","full-backing-filename":"%s"},{"filename":"%s","format":"qcow2"}]' "$head" "$VMHOST_REVERT_BASE" "$VMHOST_REVERT_BASE" "$VMHOST_REVERT_BASE"; exit 0
fi
if [ "$1" = info ]; then printf '{"format":"qcow2"}'; exit 0; fi
exit 2`)
			if err := e.saveSnapshotJournal(j); err != nil {
				t.Fatal(err)
			}
			reserves, settles := 0, 0
			reserve := func(context.Context, protocol.Command, string, protocol.VMCreateSpec) (protocol.ClusterVMRecoveryReservation, error) {
				reserves++
				return reservation, nil
			}
			settle := func(_ context.Context, evidence protocol.ClusterVMRecoveryEvidence) error {
				settles++
				if evidence.ResultSpec == nil || !reflect.DeepEqual(*evidence.ResultSpec, resultSpec) {
					return errors.New("wrong result")
				}
				return nil
			}
			for range 2 {
				result, err := e.RevertStoppedSnapshot(context.Background(), command, reserve, settle)
				if err != nil || result.Status != "succeeded" {
					t.Fatalf("revert=%+v err=%v", result, err)
				}
			}
			calls, _ := os.ReadFile(logPath)
			want := 1
			if stage == "after-define" || stage == "after-marker" {
				want = 0
			}
			if strings.Count(string(calls), "create") != want || strings.Count(string(calls), "define") != want || settles != 1 || reserves != map[bool]int{true: 1, false: 0}[stage == "reservation-ack"] {
				t.Fatalf("replayed native work: %s reserves=%d settles=%d", calls, reserves, settles)
			}
			if want == 0 {
				if data, _ := os.ReadFile(tip); string(data) != "already defined; never truncate" {
					t.Fatal("replay truncated a defined tip")
				}
			}
		})
	}
}

func TestSnapshotMediaArtifactRemovalDistinguishesProvenance(t *testing.T) {
	for _, overlay := range []bool{false, true} {
		t.Run(map[bool]string{false: "provenance", true: "physical-overlay"}[overlay], func(t *testing.T) {
			e, command, _, _, _ := snapshotRevertStageFixture(t, snapshotRevertStage{})
			js, err := e.journals()
			if err != nil {
				t.Fatal(err)
			}
			var capture managedJournal
			for _, j := range js {
				if j.Command.Kind == "snapshot-create" {
					capture = j
				}
			}
			capture.Command.VM.MediaID = "old-media"
			raw, err := os.ReadFile(os.Getenv("VMHOST_REVERT_TARGET_XML"))
			if err != nil {
				t.Fatal(err)
			}
			if overlay {
				_, media, _ := managedTargets(*capture.Command.VM)
				raw = []byte(strings.Replace(string(raw), `<disk name="`+media+`" snapshot="no"/>`, `<disk name="`+media+`" snapshot="external"><driver type="qcow2"/><source file="/storage/old.iso.overlay"/></disk>`, 1))
				raw = []byte(strings.Replace(string(raw), `<alias name="`+cdromInstallAlias+`"></alias>`, `<source file="/storage/old.iso"/><alias name="`+cdromInstallAlias+`"></alias>`, 1))
			}
			ids, err := SnapshotMediaArtifactIDs(raw, *capture.Command.VM)
			if err != nil || overlay && !reflect.DeepEqual(ids, []string{"old-media"}) || !overlay && len(ids) != 0 {
				t.Fatalf("physical artifact identity=%v err=%v", ids, err)
			}
			if err := os.WriteFile(os.Getenv("VMHOST_REVERT_TARGET_XML"), raw, 0600); err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(raw)
			adopt := managedJournal{Command: protocol.Command{Kind: "vm-migrate-in", VM: command.VM}, SnapshotAdoption: &managedSnapshotAdoption{Epoch: 100, Native: map[string]string{capture.Command.OperationID: hex.EncodeToString(sum[:])}}, Result: protocol.Result{Status: "succeeded"}}
			err = e.snapshotMediaArtifactRefusal(context.Background(), []managedJournal{capture, adopt}, "old-media")
			if (err != nil) != overlay {
				t.Fatalf("artifact removal refusal=%v, physical overlay=%v", err, overlay)
			}
			if overlay {
				return
			}
			// Unknown native metadata must not turn an artifact inspection failure into permission.
			if err := os.WriteFile(os.Getenv("VMHOST_REVERT_TARGET_XML"), []byte("invalid"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := e.snapshotMediaArtifactRefusal(context.Background(), []managedJournal{capture, adopt}, "old-media"); err == nil {
				t.Fatal("uninspectable retained point allowed ISO removal")
			}
			if err := e.snapshotMediaArtifactRefusal(context.Background(), nil, "old-media"); err != nil {
				t.Fatal("ordinary ISO removal queried unrelated native snapshot state")
			}
		})
	}
}

func TestSnapshotPolicyResultDomainIsIntentBound(t *testing.T) {
	e, command, _, _, _ := snapshotRevertStageFixture(t, snapshotRevertStage{})
	j, err := e.readJournal(command.OperationID + ".json")
	if err != nil {
		t.Fatal(err)
	}
	j.SnapshotRevert.ResultDomain, err = snapshotRevertResultDomain(*j.SnapshotRevert)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := managedSnapshotRevertIntentDigest(command, *j.SnapshotRevert); err != nil {
		t.Fatal(err)
	}
	changed, err := editElements(string(j.SnapshotRevert.ResultDomain), "vcpu", func(string) (string, error) { return "<vcpu>7</vcpu>", nil })
	if err != nil {
		t.Fatal(err)
	}
	j.SnapshotRevert.ResultDomain = []byte(changed)
	if _, err := managedSnapshotRevertIntentDigest(command, *j.SnapshotRevert); err == nil {
		t.Fatal("changed executable CPU was not bound to intent")
	}
}

// Captures are seeded in the native simulator; both reverts and subsequent
// deletions run the real engine against its disk chains and guest-visible data.
func TestSnapshotDetachedAddedDiskSurvivesPointDeletion(t *testing.T) {
	for _, finish := range []string{"keep-disks", "release"} {
		t.Run(finish, func(t *testing.T) {
			ctx := context.Background()
			lab := newSimDeleteLab(t, 0, false)
			points := map[string]protocol.ClusterVMSnapshot{}
			order := uint64(10)
			capture := func(id string) {
				t.Helper()
				js, err := lab.e.journals()
				if err != nil {
					t.Fatal(err)
				}
				cur, err := managedCurrent(js, lab.vm.ID)
				if err != nil {
					t.Fatal(err)
				}
				before, _, raw, err := lab.e.observeManagedSnapshot(ctx, js, cur, false)
				if err != nil {
					t.Fatal(err)
				}
				spec := lab.vm
				command := protocol.Command{OperationID: id, Kind: "snapshot-create", VM: &spec, Snapshot: &protocol.VMSnapshotRequest{Name: id}}
				deps, err := protocol.ClusterVMSnapshotDependenciesForSpec(spec)
				if err != nil {
					t.Fatal(err)
				}
				after := *cloneSnapshotObservation(&before)
				definition := string(raw)
				for i, disk := range before.Disks {
					tip, err := snapshotOverlayPath(filepath.Join(lab.dir, "snapshots"), spec.ID, id, disk.Target)
					if err != nil {
						t.Fatal(err)
					}
					lab.host.addImage(tip, disk.Source, nil)
					after.Disks[i].Source = tip
					after.Disks[i].Layers = append([]string{tip}, disk.Layers...)
					var swapped bool
					definition, swapped = swapDefinitionDisk(definition, disk.Source, tip)
					if !swapped {
						t.Fatal("capture did not replace its writable disk")
					}
				}
				record := managedSnapshotRecord{SnapshotID: id, Name: id, CreatedAt: time.Now().UTC(), BeforeDomain: raw,
					Before: before, ExpectedAfter: after, ObservedAfter: &after, Dependencies: &deps,
					StorageDependencies: []managedSnapshotStorageDependency{{StorageID: "s", Generation: 1,
						IdentitySHA256: before.Disks[0].StorageIdentitySHA256, SnapshotArtifactPath: filepath.Join(lab.dir, "snapshots")}}}
				parent := strings.TrimPrefix(lab.host.load().Current, "nex-")
				native := orphanSnapshotNativeXML(record, parent)
				lab.host.update(func(h *simHost) {
					h.Persistent, h.Current = definition, managedSnapshotNativeName(id)
					h.Snapshots[h.Current] = string(native)
				})
				record.NativeXMLSHA256, err = managedSnapshotXMLDigest(ctx, spec.ID, managedSnapshotNativeName(id), record)
				if err != nil {
					t.Fatal(err)
				}
				_, _, reservation := managedRecoveryEntryForTest(spec, id)
				order++
				reservation.OwnerOperationOrder = order
				reservation.IntentSHA256, err = managedSnapshotIntentDigest(command, record)
				if err != nil {
					t.Fatal(err)
				}
				j := managedJournal{Command: command, Snapshot: &record, RecoveryReservation: &reservation,
					RecoveryStage: "completed", RecoveryOutcome: "completed", RecoverySettled: true,
					Result: protocol.Result{OperationID: id, Status: "succeeded"}, Stage: "snapshot-completed"}
				j.Disks, j.DiskChains = snapshotObservationProjection(after)
				j.Domain = []byte(definition)
				j.Targets, j.MediaTarget, j.DriversTarget = managedTargets(spec)
				if err := lab.e.saveSnapshotJournal(j); err != nil {
					t.Fatal(err)
				}
				if err := lab.e.updateSnapshotCurrentProjection(ctx, j, []byte(definition)); err != nil {
					t.Fatal(err)
				}
				points[id], err = managedSnapshotDescriptor(command, reservation, record)
				if err != nil {
					t.Fatal(err)
				}
			}
			revert := func(id string) managedJournal {
				t.Helper()
				spec, descriptor := lab.vm, points[id]
				command := protocol.Command{OperationID: "revert-" + id, Kind: "snapshot-revert", VM: &spec,
					Snapshot: &protocol.VMSnapshotRequest{SnapshotID: id, Target: &descriptor}}
				result, err := lab.e.RevertStoppedSnapshot(ctx, command,
					func(ctx context.Context, command protocol.Command, intent string, captured protocol.VMCreateSpec) (protocol.ClusterVMRecoveryReservation, error) {
						r, err := lab.reserve(ctx, command, intent)
						if err != nil {
							return r, err
						}
						order++
						r.Kind, r.OwnerOperationOrder = "snapshot-revert", order
						next, err := protocol.ClusterVMSnapshotRevertSpec(captured, *command.VM)
						if err != nil {
							return r, err
						}
						body, _ := json.Marshal(next)
						hash := sha256.Sum256(body)
						r.ResultSpecSHA256 = hex.EncodeToString(hash[:])
						return r, nil
					}, func(context.Context, protocol.ClusterVMRecoveryEvidence) error { return nil })
				if err != nil || result.Status != "succeeded" {
					t.Fatalf("revert %s: %+v %v", id, result, err)
				}
				j, err := lab.e.readJournal(command.OperationID + ".json")
				if err != nil {
					t.Fatal(err)
				}
				lab.vm = j.SnapshotRevert.ResultSpec
				return j
			}

			capture("point-a")
			js, err := lab.e.journals()
			if err != nil {
				t.Fatal(err)
			}
			cur, err := managedCurrent(js, lab.vm.ID)
			if err != nil {
				t.Fatal(err)
			}
			addedBase := filepath.Join(lab.dir, "added.qcow2")
			lab.host.addImage(addedBase, "", map[int]int{1: 0x31})
			lab.vm.Disks = append(slices.Clone(lab.vm.Disks), protocol.VMDisk{Name: "added", StorageID: "s", SizeGiB: 1, Bus: "virtio"})
			lab.vm.Revision++
			cur.Command = protocol.Command{OperationID: "add-disk", Kind: "vm-update", VM: &lab.vm}
			cur.Result = protocol.Result{OperationID: "add-disk", Status: "succeeded"}
			cur.Disks = append(cur.Disks, addedBase)
			cur.DiskChains = append(cur.DiskChains, []string{addedBase})
			cur.Targets, cur.MediaTarget, cur.DriversTarget = managedTargets(lab.vm)
			cur.Domain, err = testDomainXML(lab.vm, nil, cur.Disks, "")
			if err != nil {
				t.Fatal(err)
			}
			if err := lab.e.save(cur); err != nil {
				t.Fatal(err)
			}
			lab.host.update(func(h *simHost) { h.Persistent = string(cur.Domain) })
			capture("point-b")
			b := revert("point-b")
			detachedTip := b.Disks[1]
			lab.host.update(func(h *simHost) { h.Images[detachedTip].Clusters["9"] = 0x79 })
			a := revert("point-a")
			if !slices.Contains(a.Retained, detachedTip) || !slices.Contains(a.Retained, addedBase) || a.RetainedStorage[detachedTip] != "s" {
				t.Fatalf("revert did not durably retain detached data: %+v", a.Retained)
			}
			for _, id := range []string{"point-a", "point-b"} {
				lab.mustDelete(id)
				host := lab.host.load()
				if !lab.exists(detachedTip) || !lab.exists(addedBase) || host.read(detachedTip, 9) != 0x79 || host.read(detachedTip, 1) != 0x31 {
					t.Fatalf("deleting %s destroyed detached disk data", id)
				}
			}
			js, err = lab.e.journals()
			if err != nil {
				t.Fatal(err)
			}
			cur, err = managedCurrent(js, lab.vm.ID)
			if err != nil {
				t.Fatal(err)
			}
			if _, blocked := migrationRetainedResources(js, cur); blocked == nil || !hasRetainedOriginals(js, lab.vm.ID) {
				t.Fatal("retained snapshot data disappeared from release or migration authority")
			}
			if finish == "keep-disks" {
				result, err := lab.e.Execute(ctx, protocol.Command{OperationID: "delete-keep", Kind: "vm-delete",
					Delete: &protocol.VMDeleteRequest{VMID: lab.vm.ID, ClusterID: lab.vm.ClusterID, HostID: lab.vm.HostID}}, nil)
				if err != nil || result.Status != "succeeded" || !lab.exists(detachedTip) || !lab.exists(addedBase) {
					t.Fatalf("keep-disks VM delete lost detached data: %+v %v", result, err)
				}
			} else {
				result, err := lab.e.Execute(ctx, protocol.Command{OperationID: "release-detached", Kind: "vm-release-retained",
					ReleaseRetained: &protocol.VMReleaseRetainedRequest{VMID: lab.vm.ID, ClusterID: lab.vm.ClusterID, HostID: lab.vm.HostID, Confirmation: lab.vm.Name}}, nil)
				if err != nil || result.Status != "succeeded" || lab.exists(detachedTip) || lab.exists(addedBase) {
					t.Fatalf("explicit retained release did not release detached data: %+v %v", result, err)
				}
				js, err = lab.e.journals()
				if _, blocked := migrationRetainedResources(js, cur); err != nil || blocked != nil || hasRetainedOriginals(js, lab.vm.ID) {
					t.Fatalf("released snapshot data still blocks migration: %v", err)
				}
			}
		})
	}
}
