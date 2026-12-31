// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestNormalizedVMCommandBindsRequestAndResult(t *testing.T) {
	v := managedTestVM()
	v.NICs = []protocol.VMNIC{{NetworkID: "n", Model: "virtio"}}
	raw := protocol.Command{OperationID: "identity-op", Kind: "vm-create", VM: &v, NormalizeNICs: true}
	assigned := v
	assigned.NICs = []protocol.VMNIC{{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", NetworkID: "n", Model: "virtio", MAC: "52:54:00:aa:bb:cc"}}
	normalized := raw
	normalized.VM = &assigned
	if err := validateNormalizedVMCommand(raw, normalized); err != nil {
		t.Fatal(err)
	}
	changed := assigned
	changed.Name = "different"
	bad := normalized
	bad.VM = &changed
	if err := validateNormalizedVMCommand(raw, bad); err == nil {
		t.Fatal("normalization changed an unrelated field")
	}
	e := NewManaged(t.TempDir())
	j := managedJournal{Command: normalized, OriginalCommand: &raw, Result: protocol.Result{OperationID: raw.OperationID, Status: "succeeded"}, Stage: "defined"}
	if err := e.save(j); err != nil {
		t.Fatal(err)
	}
	if request, ok := e.JournaledRequest(raw.OperationID); !ok || request.VM == nil || request.VM.NICs[0].ID != "" {
		t.Fatalf("journal did not retain the original request: %+v", request)
	}
	got, err := e.ExecuteNormalized(context.Background(), raw, normalized, nil)
	if err != nil || got.Status != "succeeded" {
		t.Fatalf("exact replay: %+v, %v", got, err)
	}
	other := v
	other.Description = "different request"
	changedRaw := raw
	changedRaw.VM = &other
	changedNormalized := assigned
	changedNormalized.Description = other.Description
	bad.VM = &changedNormalized
	got, err = e.ExecuteNormalized(context.Background(), changedRaw, bad, nil)
	if err != nil || got.Status != "failed" || !strings.Contains(got.Error, "different input") {
		t.Fatalf("changed request replay: %+v, %v", got, err)
	}
}

func TestVMNormalizationReservationSurvivesRetry(t *testing.T) {
	v := managedTestVM()
	v.NICs = []protocol.VMNIC{{NetworkID: "n", Model: "virtio"}}
	raw := protocol.Command{OperationID: "normalize-pending", Kind: "vm-create", VM: &v, NormalizeNICs: true}
	assigned := v
	assigned.NICs = []protocol.VMNIC{{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", NetworkID: "n", Model: "virtio", MAC: "52:54:00:aa:bb:cc"}}
	normalized := raw
	normalized.VM = &assigned
	e := NewManaged(t.TempDir())
	if saved, err := e.ReserveVMNormalization(context.Background(), raw); err != nil || !saved {
		t.Fatalf("first save = %v, %v", saved, err)
	}
	if saved, err := e.ReserveVMNormalization(context.Background(), raw); err != nil || saved {
		t.Fatalf("a repeated save of the same request = %v, %v", saved, err)
	}
	if !e.VMNormalizationPending(raw.OperationID) {
		t.Fatal("raw normalization request was not retained")
	}
	commands, err := e.PendingVMNormalizations()
	if err != nil || len(commands) != 1 || commands[0].VM.NICs[0].MAC != "" {
		t.Fatalf("pending request = %+v, %v", commands, err)
	}
	if result, err := e.Execute(context.Background(), raw, nil); err != nil || result.Status != "failed" {
		t.Fatalf("unadmitted normalization executed: %+v, %v", result, err)
	}
	changed := v
	changed.Name = "different"
	different := raw
	different.VM = &changed
	if _, err := e.ReserveVMNormalization(context.Background(), different); err == nil {
		t.Fatal("accepted changed input for a reserved operation")
	}
	if _, err := e.ExecuteNormalized(context.Background(), raw, normalized, nil); err != nil {
		t.Fatal(err)
	}
	request, ok := e.JournaledRequest(raw.OperationID)
	if !ok || request.VM.NICs[0].ID != "" || e.VMNormalizationPending(raw.OperationID) {
		t.Fatalf("raw and normalized journal transition was not durable: %+v", request)
	}
	effective, ok := e.JournaledCommand(raw.OperationID)
	if !ok || effective.VM.NICs[0].ID != assigned.NICs[0].ID {
		t.Fatalf("normalized result was not retained: %+v", effective)
	}
}

// The reservation a NIC-normalized create or update saves before admission is not an earlier
// execution: the admission fence still runs, under the operations lock, before it advances.
func TestAdmissionFenceRunsForAReservedNormalization(t *testing.T) {
	v := managedTestVM()
	v.NICs = []protocol.VMNIC{{NetworkID: "n", Model: "virtio"}}
	raw := protocol.Command{OperationID: "normalize-fenced", Kind: "vm-create", VM: &v, NormalizeNICs: true}
	assigned := v
	assigned.NICs = []protocol.VMNIC{{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", NetworkID: "n", Model: "virtio", MAC: "52:54:00:aa:bb:cc"}}
	normalized := raw
	normalized.VM = &assigned
	e := NewManaged(t.TempDir())
	if _, err := e.ReserveVMNormalization(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	fenced := WithAdmissionFence(context.Background(), func() error { return errors.New("VM is being moved") })
	result, err := e.ExecuteNormalized(fenced, raw, normalized, nil)
	if err != nil || result.Status != "failed" || result.Error != "VM is being moved" || !e.VMNormalizationPending(raw.OperationID) {
		t.Fatalf("normalized command past a failing admission fence = %+v, %v", result, err)
	}
}

func TestVMNormalizationRefusalFinalizesOnlyExactPendingRequest(t *testing.T) {
	v := managedTestVM()
	command := protocol.Command{OperationID: "normalize-refusal", Kind: "vm-create", VM: &v, NormalizeNICs: true}
	e := NewManaged(t.TempDir())
	if _, err := e.ReserveVMNormalization(context.Background(), command); err != nil {
		t.Fatal(err)
	}
	changed := v
	changed.Name = "different"
	wrong := command
	wrong.VM = &changed
	if _, err := e.RejectVMNormalization(context.Background(), wrong, "refused"); err == nil {
		t.Fatal("a different request finalized the reservation")
	}
	result, err := e.RejectVMNormalization(context.Background(), command, "refused")
	if err != nil || result.Status != "failed" || e.VMNormalizationPending(command.OperationID) {
		t.Fatalf("refusal = %+v, %v", result, err)
	}
	if _, err := e.RejectVMNormalization(context.Background(), command, "refused"); err != nil {
		t.Fatalf("exact refusal replay: %v", err)
	}
}

// Core builds some vm-update commands itself (a media change, the CPU vendor pin) from the
// current definition. They keep its NICs, so they need no identity admission; one that changes
// a NIC still does.
func TestCoreDerivedUpdateKeepsNICIdentityWithoutAdmission(t *testing.T) {
	const gate = "network adapter changes must go through the cluster master"
	v := managedTestVM()
	v.NICs = []protocol.VMNIC{{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", NetworkID: "n", Model: "virtio", MAC: "52:54:00:aa:bb:cc"}}
	e := NewManaged(t.TempDir())
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "create", Kind: "vm-create", VM: &v}, Result: protocol.Result{OperationID: "create", Status: "succeeded"}, Stage: "defined"}); err != nil {
		t.Fatal(err)
	}
	derived := v
	derived.Revision, derived.Description = v.Revision+1, "ejected"
	if got, err := e.Execute(context.Background(), protocol.Command{OperationID: "derived", Kind: "vm-update", VM: &derived}, nil); err != nil || got.Error == gate {
		t.Fatalf("derived update refused: %+v, %v", got, err)
	}
	changed := derived
	changed.Revision = derived.Revision + 1
	changed.NICs = []protocol.VMNIC{{ID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", NetworkID: "n", Model: "virtio", MAC: "52:54:00:aa:bb:dd"}}
	if got, err := e.Execute(context.Background(), protocol.Command{OperationID: "changed", Kind: "vm-update", VM: &changed}, nil); err != nil || got.Error != gate {
		t.Fatalf("unadmitted NIC identity change accepted: %+v, %v", got, err)
	}
}

func TestAppliedDoesNotReportNormalizationReservationAsInterrupted(t *testing.T) {
	v := managedTestVM()
	v.NICs = []protocol.VMNIC{{NetworkID: "n", Model: "virtio"}}
	e := NewManaged(t.TempDir())
	if _, err := e.ReserveVMNormalization(context.Background(), protocol.Command{OperationID: "awaiting-master", Kind: "vm-create", VM: &v, NormalizeNICs: true}); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.Applied(context.Background()); len(got.Outcomes) != 0 {
		t.Fatalf("reservation reported as interrupted: %+v", got.Outcomes)
	}
}

// A running guest takes device additions, removals and media changes; everything else waits
// for a stop, and a disk's storage, size and provisioning never change.
func TestNeedsStopClassifiesEdits(t *testing.T) {
	cur := managedTestVM()
	cur.NICs = []protocol.VMNIC{{NetworkID: "n", Model: "virtio"}, {NetworkID: "n", Model: "e1000e", MAC: "52:54:00:aa:bb:cc"}}
	hot := cur
	// Ejecting the ISO keeps the CD drive in the boot order; only the media changes.
	hot.Description, hot.GuestOS, hot.Autostart, hot.MediaID, hot.Tags = "notes", "windows", true, "", []string{"web"}
	hot.Disks = append(hot.Disks, protocol.VMDisk{StorageID: "s", Name: "data", SizeGiB: 5, Bus: "scsi"})
	// The first interface is dropped and the second, named by its MAC, keeps its settings.
	hot.NICs = []protocol.VMNIC{{NetworkID: "n", Model: "e1000e", MAC: "52:54:00:aa:bb:cc"}, {NetworkID: "n", Model: "virtio"}}
	if stops, err := protocol.NeedsStop(cur, hot); err != nil || len(stops) != 0 {
		t.Fatalf("hot edit classified %v %v", stops, err)
	}
	for name, mutate := range map[string]func(*protocol.VMCreateSpec){
		"name":       func(v *protocol.VMCreateSpec) { v.Name = "other" },
		"cpu":        func(v *protocol.VMCreateSpec) { v.CPU.Count = 4 },
		"memory":     func(v *protocol.VMCreateSpec) { v.Memory.SizeMiB = 4096 },
		"firmware":   func(v *protocol.VMCreateSpec) { v.Boot.Firmware = "bios" },
		"media boot": func(v *protocol.VMCreateSpec) { v.Boot.MediaBootOrder = 2; v.Disks[0].BootOrder = 1 },
		"disk bus":   func(v *protocol.VMCreateSpec) { v.Disks[0].Bus = "sata" },
		"disk boot":  func(v *protocol.VMCreateSpec) { v.Disks[0].BootOrder = 3 },
		"sata add": func(v *protocol.VMCreateSpec) {
			v.Disks = append(v.Disks, protocol.VMDisk{StorageID: "s", Name: "x", SizeGiB: 1, Bus: "sata"})
		},
		"nic model": func(v *protocol.VMCreateSpec) { v.NICs[1].Model = "virtio" },
		"nic mtu":   func(v *protocol.VMCreateSpec) { v.NICs[0].MAC = protocol.DerivedMAC(v.ID, 0); v.NICs[0].MTU = 9000 },
	} {
		next := cur
		next.Disks = append([]protocol.VMDisk{}, cur.Disks...)
		next.NICs = append([]protocol.VMNIC{}, cur.NICs...)
		mutate(&next)
		if stops, err := protocol.NeedsStop(cur, next); err != nil || len(stops) == 0 {
			t.Fatalf("%s: not classified as stop-first: %v %v", name, stops, err)
		}
	}
	grown := cur
	grown.Disks = append([]protocol.VMDisk{}, cur.Disks...)
	grown.Disks[0].SizeGiB += 20
	if stops, err := protocol.NeedsStop(cur, grown); err != nil || len(stops) != 0 {
		t.Fatalf("disk growth classified %v %v", stops, err)
	}
	for name, mutate := range map[string]func(*protocol.VMCreateSpec){
		"shrink":  func(v *protocol.VMCreateSpec) { v.Disks[0].SizeGiB = 1 },
		"storage": func(v *protocol.VMCreateSpec) { v.Disks[0].StorageID = "other" },
		"thin":    func(v *protocol.VMCreateSpec) { v.Disks[0].Thin = true },
	} {
		next := cur
		next.Disks = append([]protocol.VMDisk{}, cur.Disks...)
		mutate(&next)
		if _, err := protocol.NeedsStop(cur, next); err == nil {
			t.Fatalf("%s: immutable disk field accepted", name)
		}
	}
}

// Existing disks keep their paths and targets by name, a new disk lands on the first unused
// file index and the next free target letter, and a removed disk's file is retained.
func TestManagedUpdateLayoutKeepsExistingDisks(t *testing.T) {
	dir := t.TempDir()
	s := protocol.StorageRegistration{ID: "s", Path: dir}
	js := []managedJournal{{Command: protocol.Command{Kind: "storage-register", Storage: &s}, Result: protocol.Result{Status: "succeeded"}}}
	cur := managedTestVM()
	cur.Disks = []protocol.VMDisk{{StorageID: "s", Name: "system", SizeGiB: 20, Bus: "virtio", BootOrder: 2}, {StorageID: "s", Name: "old", SizeGiB: 5, Bus: "sata"}}
	vmDir := filepath.Join(dir, "nex/vms", cur.Folder)
	curJ := managedJournal{Command: protocol.Command{Kind: "vm-create", VM: &cur}, Disks: []string{filepath.Join(vmDir, "disk-0.qcow2"), filepath.Join(vmDir, "disk-1.qcow2")}, Targets: []string{"vda", "sda"}, MediaTarget: "sdb"}
	// A retained file from an earlier removal must not be reused.
	os.MkdirAll(vmDir, 0755)
	os.WriteFile(filepath.Join(vmDir, "disk-2.qcow2"), nil, 0600)
	next := cur
	next.Disks = []protocol.VMDisk{{StorageID: "s", Name: "data", SizeGiB: 10, Bus: "scsi"}, {StorageID: "s", Name: "system", SizeGiB: 20, Bus: "virtio", BootOrder: 2}}
	l, err := managedUpdateLayout(context.Background(), js, curJ, next)
	if err != nil {
		t.Fatal(err)
	}
	if l.Disks[1] != curJ.Disks[0] || l.Targets[1] != "vda" || l.Disks[0] != filepath.Join(vmDir, "disk-3.qcow2") || l.Targets[0] != "sdc" || l.MediaTarget != "sdb" {
		t.Fatalf("layout %+v", l)
	}
	if len(l.New) != 1 || l.New[0] != 0 || len(l.Retained) != 1 || l.Retained[0] != curJ.Disks[1] {
		t.Fatalf("new %v retained %v", l.New, l.Retained)
	}
	if len(l.Targets_) != 1 || l.Targets_[0].Bytes != (4<<30)+(10<<30) {
		t.Fatalf("targets %+v", l.Targets_)
	}
}

// The current definition is the highest succeeded revision, and Applied reports it once.
func TestManagedCurrentAndAppliedFollowRevisions(t *testing.T) {
	e := managedTestEngine(t.TempDir())
	os.MkdirAll(e.stateDir, 0700)
	v0 := managedTestVM()
	v1, v2, failed := v0, v0, v0
	v1.Revision, v1.Description = 1, "first edit"
	v2.Revision, v2.Description, v2.Tags = 2, "second edit", []string{"prod", "web"}
	failed.Revision, failed.Description = 3, "never landed"
	for op, entry := range map[string]managedJournal{
		"op-create": {Command: protocol.Command{OperationID: "op-create", Kind: "vm-create", VM: &v0}, Result: protocol.Result{OperationID: "op-create", Status: "succeeded"}, Disks: []string{"/d0"}},
		"op-1":      {Command: protocol.Command{OperationID: "op-1", Kind: "vm-update", VM: &v1}, Result: protocol.Result{OperationID: "op-1", Status: "succeeded"}, Disks: []string{"/d0"}, Targets: []string{"vda"}, MediaTarget: "sda"},
		"op-2":      {Command: protocol.Command{OperationID: "op-2", Kind: "vm-update", VM: &v2}, Result: protocol.Result{OperationID: "op-2", Status: "succeeded"}, Disks: []string{"/d0"}, Targets: []string{"vda"}, MediaTarget: "sda"},
		"op-3":      {Command: protocol.Command{OperationID: "op-3", Kind: "vm-update", VM: &failed}, Result: protocol.Result{OperationID: "op-3", Status: "failed"}},
	} {
		_ = op
		if err := e.save(entry); err != nil {
			t.Fatal(err)
		}
	}
	js, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	cur, err := managedCurrent(js, v0.ID)
	if err != nil || cur.Command.VM.Revision != 2 || cur.Command.VM.Description != "second edit" {
		t.Fatalf("current %+v %v", cur.Command.VM, err)
	}
	applied, _ := e.Applied(context.Background())
	if len(applied.VMs) != 1 || applied.VMs[0].Revision != 2 || strings.Join(applied.VMs[0].Tags, ",") != "prod,web" {
		t.Fatalf("applied %+v", applied.VMs)
	}
	// Creation journals predate target names; they are derived the way creation assigned them.
	entry := js[0]
	for _, j := range js {
		if j.Command.Kind == "vm-create" {
			entry = j
		}
	}
	if len(entry.Targets) != 0 {
		t.Fatal("fixture should lack targets")
	}
	only := []managedJournal{entry}
	if cur, err = managedCurrent(only, v0.ID); err != nil || cur.Targets[0] != "vda" || cur.MediaTarget != "sda" || cur.DriversTarget != "sdb" {
		t.Fatalf("derived targets %+v %v", cur, err)
	}
}

// The live path attaches what the persistent definition lacks, detaches what it should not
// have, swaps media on the CD drive, and never touches devices already in place.
func TestManagedApplyLiveReconcilesDevices(t *testing.T) {
	calls := filepath.Join(t.TempDir(), "calls")
	fragments := filepath.Join(t.TempDir(), "fragments")
	t.Setenv("MANAGED_CALLS", calls)
	t.Setenv("MANAGED_FRAGMENTS", fragments)
	cur := managedTestVM()
	cur.NICs = []protocol.VMNIC{{NetworkID: "n", Model: "virtio"}, {NetworkID: "n", Model: "e1000e", MAC: "52:54:00:aa:bb:cc"}}
	nets := []protocol.NetworkRegistration{{Kind: "bridge", Source: "br0"}, {Kind: "bridge", Source: "br0"}}
	actual, err := managedDomainXML(cur, nets, []string{"/vm/disk-0.qcow2"}, []string{"vda"}, "sda", "/iso/old.iso", "sdb", "", firmwareVariablesPath(cur.ID))
	if err != nil {
		t.Fatal(err)
	}
	actualPath := filepath.Join(t.TempDir(), "actual.xml")
	os.WriteFile(actualPath, actual, 0600)
	// The new SCSI disk at sdc needs its controller's thread 29 before anything is attached.
	var threaded managedDomain
	xml.Unmarshal(actual, &threaded)
	withIOThreads(&threaded, []int{1, 29})
	withThread, _ := xml.Marshal(threaded)
	threadedPath := filepath.Join(t.TempDir(), "threaded.xml")
	os.WriteFile(threadedPath, withThread, 0600)
	fakeCommand(t, "virsh", `echo "$@" >> "$MANAGED_CALLS"
case "$*" in
*dumpxml*--inactive*) cat "`+actualPath+`";;
*dumpxml*) cat "${MANAGED_LIVE_XML:-`+actualPath+`}";;
*iothreadadd*) cp "`+threadedPath+`" "`+actualPath+`";;
*attach-device*) cat "$5" >> "$MANAGED_FRAGMENTS"; echo >> "$MANAGED_FRAGMENTS";;
esac`)
	next := cur
	next.Disks = append(next.Disks, protocol.VMDisk{StorageID: "s", Name: "data", SizeGiB: 5, Bus: "scsi"})
	next.NICs = []protocol.VMNIC{{NetworkID: "n", Model: "e1000e", MAC: "52:54:00:aa:bb:cc"}, {NetworkID: "n", Model: "virtio", MAC: "52:54:00:00:00:01"}}
	// The driver disc drive keeps sdb across the edit, the way managedUpdateLayout reserves it,
	// so the new disk takes the next free SATA letter rather than renaming a device.
	expected, err := managedDomainXML(next, nets, []string{"/vm/disk-0.qcow2", "/vm/disk-1.qcow2"}, []string{"vda", "sdc"}, "sda", "", "sdb", "", firmwareVariablesPath(next.ID))
	if err != nil {
		t.Fatal(err)
	}
	e := managedTestEngine(t.TempDir())
	os.MkdirAll(e.stateDir, 0700)
	if err = e.applyLive(context.Background(), cur.ID, expected, "", "", nil); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(calls)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	want := []string{"dumpxml", "dumpxml", "iothreadadd " + cur.ID + " 29 --live --config", "dumpxml", "dumpxml", "attach-device", "attach-device", "attach-device", "detach-device", "dumpxml", "change-media"}
	if len(lines) != len(want) {
		t.Fatalf("calls:\n%s", b)
	}
	for i, line := range lines {
		if !strings.Contains(line, want[i]) {
			t.Fatalf("call %d %q, want %s", i, line, want[i])
		}
	}
	if !strings.Contains(lines[10], "sda --force --live --config --eject") {
		t.Fatalf("media eject argv: %s", lines[10])
	}
	if !strings.HasSuffix(lines[5], "--persistent") || !strings.HasSuffix(lines[8], "--persistent") {
		t.Fatalf("device operations must persist: %s", b)
	}
	attached, _ := os.ReadFile(fragments)
	hotplugged := strings.SplitN(string(attached), "\n", 3)
	if first := hotplugged[0]; !strings.HasPrefix(first, "<controller ") || !strings.Contains(first, `index="0"`) || !strings.Contains(first, `iothread="29"`) {
		t.Fatalf("first hotplug must attach the new disk's own SCSI controller: %q", first)
	}
	if disk := hotplugged[1]; !strings.Contains(disk, `<address type="drive" controller="0"`) || !strings.Contains(disk, `rotation_rate="1"`) {
		t.Fatalf("hot-added SCSI disk must sit on its own controller as an SSD: %q", disk)
	}
	// The guest can empty its own tray: the live drive is then already in the wanted state
	// and virsh refuses an eject on it, so only the persistent definition is changed.
	livePath := filepath.Join(t.TempDir(), "live.xml")
	live, err := managedDomainXML(cur, nets, []string{"/vm/disk-0.qcow2"}, []string{"vda"}, "sda", "", "sdb", "", firmwareVariablesPath(cur.ID))
	if err != nil {
		t.Fatal(err)
	}
	var liveDomain managedDomain
	xml.Unmarshal(live, &liveDomain)
	withIOThreads(&liveDomain, []int{1, 29})
	live, _ = xml.Marshal(liveDomain)
	os.WriteFile(livePath, live, 0600)
	t.Setenv("MANAGED_LIVE_XML", livePath)
	os.Remove(calls)
	if err = e.applyLive(context.Background(), cur.ID, expected, "", "", nil); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(calls)
	media := ""
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.Contains(line, "change-media") {
			media = line
		}
	}
	if !strings.Contains(media, "sda --force --config --eject") || strings.Contains(media, "--live") {
		t.Fatalf("eject of a tray the guest already emptied: %q", b)
	}
	var got managedDomain
	xml.Unmarshal(expected, &got)
	if got.Devices.Disks[1].Target.Dev != "sdc" || got.Devices.Disks[2].Device != "cdrom" || got.Devices.Disks[2].Source != nil {
		t.Fatalf("expected definition %+v", got.Devices.Disks)
	}
}

func TestManagedAutomaticIOTuning(t *testing.T) {
	v := managedTestVM()
	v.NICs = append(v.NICs, protocol.VMNIC{NetworkID: "n", Model: "e1000e", MAC: "52:54:00:aa:bb:cc"})
	v.Disks = append(v.Disks, protocol.VMDisk{StorageID: "s", Name: "scsi", SizeGiB: 1, Bus: "scsi"}, protocol.VMDisk{StorageID: "s", Name: "sata", SizeGiB: 1, Bus: "sata"})
	nets := []protocol.NetworkRegistration{{Kind: "bridge", Source: "br0"}, {Kind: "bridge", Source: "br0"}}
	for _, count := range []int{1, 2, 4, 8} {
		v.CPU.Count = count
		b, err := testDomainXML(v, nets, []string{"/virtio", "/scsi", "/sata"}, "")
		if err != nil {
			t.Fatal(err)
		}
		var d managedDomain
		if err := xml.Unmarshal(b, &d); err != nil {
			t.Fatal(err)
		}
		queues := min(count, 4)
		if d.IOThreads != 2 || d.Devices.Disks[0].Driver.IOThread != 1 || d.Devices.Disks[1].Driver.IOThread != 0 || d.Devices.Disks[2].Driver.IOThread != 0 || controllerIOThread(d.Devices.Controllers[0]) != 27 || nicQueues(d.Devices.Interfaces[0]) != queues || d.Devices.Interfaces[1].Driver != nil {
			t.Fatalf("%d vCPUs: generated device tuning differs: %s", count, b)
		}
		if count == 1 && d.Devices.Interfaces[0].Driver != nil {
			t.Fatalf("one-vCPU interface must use libvirt's single queue: %s", b)
		}
	}
	v.Disks = v.Disks[2:]
	b, err := testDomainXML(v, nets, []string{"/sata"}, "")
	if err != nil {
		t.Fatal(err)
	}
	var d managedDomain
	xml.Unmarshal(b, &d)
	if d.IOThreads != 0 {
		t.Fatalf("SATA-only VM should not allocate IOThreads: %s", b)
	}
}

func TestSharedLVMDiscardAcrossPre1Upgrade(t *testing.T) {
	for _, bus := range []string{"virtio", "scsi", "sata"} {
		t.Run(bus, func(t *testing.T) {
			v := managedTestVM()
			v.Disks[0].Bus = bus
			v.NICs = nil
			path := lvmVolumePath(testVolumeGroup, lvmDiskName(v.ID, 0))
			targets, media, drivers := managedTargets(v)
			next, err := renderManagedDomainXML(true, v, nil, []string{path}, targets, media, "", drivers, "", firmwareVariablesPath(v.ID))
			if err != nil {
				t.Fatal(err)
			}
			var current managedDomain
			if err := xml.Unmarshal(next, &current); err != nil {
				t.Fatal(err)
			}
			disk := current.Devices.Disks[0]
			if disk.Driver.Discard != "unmap" || !growableSnapshotDomain(current) {
				t.Fatalf("expected discard and compact snapshot support, got %+v", disk)
			}

			// A 0.11.0-pre1 definition lacks discard. A freshly rendered destination
			// must still match the existing disk, and a live edit must keep its tuning.
			old := []byte(strings.Replace(string(next), ` discard="unmap"`, "", 1))
			if err := validateManagedDefinition(old, next); err != nil {
				t.Fatal(err)
			}
			if err := validateManagedLiveDevices(old, next); err != nil {
				t.Fatal(err)
			}
			if err := validateManagedDefinition(next, old); err != nil {
				t.Fatal(err)
			}
			if err := validateManagedLiveDevices(next, old); err != nil {
				t.Fatal(err)
			}
			var previous managedDomain
			if err := xml.Unmarshal(old, &previous); err != nil {
				t.Fatal(err)
			}
			live, err := preserveLiveTuning(next, previous)
			if err != nil || strings.Contains(string(live), `discard=`) || !growableSnapshotDomain(previous) {
				t.Fatalf("changed pre1 disk tuning or snapshot eligibility: %s, %v", live, err)
			}

			point := managedSnapshotObservation{Disks: []managedSnapshotDiskObservation{{Target: targets[0], Source: path}}}
			reverted, err := snapshotRevertResultDomain(managedSnapshotRevertRecord{
				CapturedSpec: v, ResultSpec: v, BeforeDomain: next, TargetDomain: old, TargetBefore: point, Target: point,
			})
			if err != nil || strings.Contains(string(reverted), `discard=`) {
				t.Fatalf("revert lost the captured pre1 disk policy: %s, %v", reverted, err)
			}
		})
	}
}

// Every VirtIO disk has its own I/O thread and every SCSI disk its own controller and thread.
// Threads are numbered from the disk's target so a disk keeps its thread as others come and go;
// SCSI controllers are numbered from 0 without gaps, which libvirt would fill with its own. SATA
// and SCSI disks show as SSDs. Among file-backed disks, only thin disks pass TRIM through.
func TestManagedDiskPerDiskThreadsSSDAndTrim(t *testing.T) {
	v := managedTestVM()
	v.Disks = []protocol.VMDisk{
		{StorageID: "s", Name: "a", SizeGiB: 1, Bus: "virtio", Thin: true},
		{StorageID: "s", Name: "b", SizeGiB: 1, Bus: "virtio"},
		{StorageID: "s", Name: "c", SizeGiB: 1, Bus: "scsi", Thin: true},
		{StorageID: "s", Name: "d", SizeGiB: 1, Bus: "sata"},
		{StorageID: "s", Name: "e", SizeGiB: 1, Bus: "scsi"},
	}
	b, err := managedDomainXML(v, []protocol.NetworkRegistration{{Kind: "bridge", Source: "br0"}}, []string{"/a", "/b", "/c", "/d", "/e"}, []string{"vda", "vdb", "sda", "sdb", "sdc"}, "sdd", "", "sde", "", firmwareVariablesPath(v.ID))
	if err != nil {
		t.Fatal(err)
	}
	var d managedDomain
	if err := xml.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	if d.IOThreads != 4 || !slices.Equal(ioThreadIDs(d), []int{1, 2, 27, 29}) {
		t.Fatalf("want one I/O thread per VirtIO disk and SCSI controller: %s", b)
	}
	for i, want := range []struct {
		thread, rotation int
		discard, address string
	}{{1, 0, "unmap", ""}, {2, 0, "", ""}, {0, 1, "unmap", "0"}, {0, 1, "", ""}, {0, 1, "", "1"}} {
		disk := d.Devices.Disks[i]
		if disk.Driver.IOThread != want.thread || disk.Target.RotationRate != want.rotation || disk.Driver.Discard != want.discard || disk.Address.attr("controller") != want.address {
			t.Fatalf("disk %s: %+v, want %+v: %s", disk.Target.Dev, disk, want, b)
		}
	}
	scsi := map[int]int{}
	for _, c := range d.Devices.Controllers {
		if c.Type == "scsi" {
			scsi[controllerIndex(c)] = controllerIOThread(c)
		}
	}
	if len(scsi) != 2 || scsi[0] != 27 || scsi[1] != 29 {
		t.Fatalf("want one virtio-scsi controller per SCSI disk: %s", b)
	}
	if err := validateManagedDefinition(b, b); err != nil {
		t.Fatalf("rendered definition does not validate against itself: %v", err)
	}
	if err := validateManagedLiveDevices(b, b); err != nil {
		t.Fatalf("rendered definition does not validate as live devices: %v", err)
	}
	moved := strings.Replace(string(b), `controller="1"`, `controller="0"`, 1)
	if err := validateManagedDefinition([]byte(moved), b); err == nil {
		t.Fatal("SCSI disk on another controller accepted")
	}
	// A SCSI disk that is not sda still takes controller 0: a SATA disk on sda, or both CD drives.
	for _, layout := range []struct{ targets []string }{{[]string{"sda", "sdb"}}, {[]string{"vda", "sdc"}}} {
		v.Disks = []protocol.VMDisk{{StorageID: "s", Name: "a", SizeGiB: 1, Bus: "sata"}, {StorageID: "s", Name: "b", SizeGiB: 1, Bus: "scsi"}}
		media, drivers := "sdc", "sdd"
		if layout.targets[0] == "vda" {
			v.Disks[0].Bus = "virtio"
			media, drivers = "sda", "sdb"
		}
		b, err := managedDomainXML(v, []protocol.NetworkRegistration{{Kind: "bridge", Source: "br0"}}, []string{"/a", "/b"}, layout.targets, media, "", drivers, "", firmwareVariablesPath(v.ID))
		if err != nil {
			t.Fatal(err)
		}
		d = managedDomain{}
		xml.Unmarshal(b, &d)
		var indexes []int
		for _, c := range d.Devices.Controllers {
			if c.Type == "scsi" {
				indexes = append(indexes, controllerIndex(c))
			}
		}
		if !slices.Equal(indexes, []int{0}) || d.Devices.Disks[1].Address.attr("controller") != "0" {
			t.Fatalf("SCSI disk at %s must use controller 0: %s", layout.targets[1], b)
		}
	}
}

func TestManagedLiveEditPreservesExistingTuning(t *testing.T) {
	v := managedTestVM()
	v.CPU.Count = 4
	v.Disks = append(v.Disks, protocol.VMDisk{StorageID: "s", Name: "new", SizeGiB: 1, Bus: "virtio"})
	v.NICs = append(v.NICs, protocol.VMNIC{NetworkID: "n", Model: "virtio", MAC: "52:54:00:aa:bb:cc"})
	nets := []protocol.NetworkRegistration{{Kind: "bridge", Source: "br0"}, {Kind: "bridge", Source: "br0"}}
	paths := []string{lvmVolumePath(testVolumeGroup, lvmDiskName(v.ID, 0)), lvmVolumePath(testVolumeGroup, lvmDiskName(v.ID, 1))}
	expected, err := testDomainXML(v, nets, paths, "")
	if err != nil {
		t.Fatal(err)
	}
	old := v
	old.Disks, old.NICs = old.Disks[:1], old.NICs[:1]
	current, err := testDomainXML(old, nets[:1], paths[:1], "")
	if err != nil {
		t.Fatal(err)
	}
	var got managedDomain
	xml.Unmarshal(current, &got)
	got.IOThreads, got.IOThreadIDs = 0, nil
	got.Devices.Disks[0].Driver.IOThread = 0
	got.Devices.Disks[0].Driver.Discard = ""
	got.Devices.Interfaces[0].Driver = nil
	updated, err := preserveLiveTuning(expected, got)
	if err != nil {
		t.Fatal(err)
	}
	var want managedDomain
	xml.Unmarshal(updated, &want)
	if want.Devices.Disks[0].Driver.Discard != "" || want.Devices.Disks[1].Driver.Discard != "unmap" {
		t.Fatalf("only the newly attached LV should gain discard: %s", updated)
	}
	if want.IOThreads != 1 || !hasIOThread(want, 2) || want.Devices.Disks[0].Driver.IOThread != 0 || want.Devices.Disks[1].Driver.IOThread != 2 || want.Devices.Interfaces[0].Driver != nil || nicQueues(want.Devices.Interfaces[1]) != 4 {
		t.Fatalf("existing devices changed or new defaults missing: %s", updated)
	}
	// A VM whose disks share one unnamed thread keeps it, and the new disk gains its own.
	got.IOThreads = 1
	got.Devices.Disks[0].Driver.IOThread = 1
	updated, err = preserveLiveTuning(expected, got)
	if err != nil {
		t.Fatal(err)
	}
	want = managedDomain{}
	xml.Unmarshal(updated, &want)
	if want.IOThreads != 2 || !slices.Equal(ioThreadIDs(want), []int{1, 2}) || want.Devices.Disks[0].Driver.IOThread != 1 || want.Devices.Disks[1].Driver.IOThread != 2 {
		t.Fatalf("shared thread lost or new disk thread missing: %s", updated)
	}
	got.Devices.Disks[0].Source.Dev = "/different"
	if _, err := preserveLiveTuning(expected, got); err == nil {
		t.Fatal("changed existing disk source accepted")
	}

	v.Disks[0].Bus = "scsi"
	v.Disks[1].Bus = "scsi"
	scsi, err := managedDomainXML(v, nets, []string{"/old", "/new"}, []string{"sda", "sdd"}, "sdb", "", "sdc", "", firmwareVariablesPath(v.ID))
	if err != nil {
		t.Fatal(err)
	}
	old.Disks[0].Bus = "scsi"
	current, err = testDomainXML(old, nets[:1], []string{"/old"}, "")
	if err != nil {
		t.Fatal(err)
	}
	got = managedDomain{}
	xml.Unmarshal(current, &got)
	got.IOThreads, got.IOThreadIDs = 0, nil
	got.Devices.Controllers[0].Driver, got.Devices.Controllers[0].Index = nil, nil
	got.Devices.Disks[0].Target.RotationRate = 0
	updated, err = preserveLiveTuning(scsi, got)
	if err != nil {
		t.Fatal(err)
	}
	want = managedDomain{}
	xml.Unmarshal(updated, &want)
	var controllers []managedController
	for _, c := range want.Devices.Controllers {
		if c.Type == "scsi" {
			controllers = append(controllers, c)
		}
	}
	if len(controllers) != 2 || controllerIOThread(controllers[0]) != 0 || controllerIndex(controllers[1]) != 1 || controllerIOThread(controllers[1]) != 30 ||
		want.IOThreads != 1 || !hasIOThread(want, 30) || want.Devices.Disks[0].Address.attr("controller") != "0" || want.Devices.Disks[1].Address.attr("controller") != "1" {
		t.Fatalf("existing SCSI controller changed while running, or the new disk lacks its own: %s", updated)
	}
	if want.Devices.Disks[0].Target.RotationRate != 0 || want.Devices.Disks[1].Target.RotationRate != 1 {
		t.Fatalf("attached disk's SSD flag changed while running: %s", updated)
	}

	// A disk removed live leaves its controller and thread on the running VM. The next live edit
	// keeps both and still validates, and a new SCSI disk reuses that empty controller.
	v.Disks = []protocol.VMDisk{{StorageID: "s", Name: "keep", SizeGiB: 1, Bus: "scsi"}, {StorageID: "s", Name: "gone", SizeGiB: 1, Bus: "scsi"}}
	running, err := managedDomainXML(v, nets, []string{"/keep", "/gone"}, []string{"sda", "sdb"}, "sdc", "", "sdd", "", firmwareVariablesPath(v.ID))
	if err != nil {
		t.Fatal(err)
	}
	got = managedDomain{}
	xml.Unmarshal(running, &got)
	got.Devices.Disks = slices.Delete(got.Devices.Disks, 1, 2) // sdb detached; controller 1 and thread 28 stay
	persistent, _ := xml.Marshal(got)
	kept := v
	kept.Disks = v.Disks[:1]
	expected, err = managedDomainXML(kept, nets, []string{"/keep"}, []string{"sda"}, "sdc", "", "sdd", "", firmwareVariablesPath(v.ID))
	if err != nil {
		t.Fatal(err)
	}
	if updated, err = preserveLiveTuning(expected, got); err != nil {
		t.Fatal(err)
	}
	if err := validateManagedDefinition(persistent, updated); err != nil {
		t.Fatalf("leftover controller or thread broke the next live edit: %v\n%s", err, updated)
	}
	added := kept
	added.Disks = append(slices.Clone(kept.Disks), protocol.VMDisk{StorageID: "s", Name: "new", SizeGiB: 1, Bus: "scsi"})
	expected, err = managedDomainXML(added, nets, []string{"/keep", "/new"}, []string{"sda", "sde"}, "sdc", "", "sdd", "", firmwareVariablesPath(v.ID))
	if err != nil {
		t.Fatal(err)
	}
	if updated, err = preserveLiveTuning(expected, got); err != nil {
		t.Fatal(err)
	}
	want = managedDomain{}
	xml.Unmarshal(updated, &want)
	indexes := map[int]int{}
	for _, c := range want.Devices.Controllers {
		if c.Type == "scsi" {
			indexes[controllerIndex(c)] = controllerIOThread(c)
		}
	}
	if len(indexes) != 2 || indexes[0] != 27 || indexes[1] != 28 || want.Devices.Disks[1].Address.attr("controller") != "1" ||
		!slices.Equal(ioThreadIDs(want), []int{27, 28}) {
		t.Fatalf("new SCSI disk must reuse the empty controller and its thread: %s", updated)
	}
	if err := validateManagedLiveDevices(updated, updated); err != nil {
		t.Fatalf("reused controller does not validate: %v", err)
	}

	// Swapping disks in one live edit: sdb is still attached until it is detached, so the new
	// disk must not take its controller.
	got = managedDomain{}
	xml.Unmarshal(running, &got)
	if updated, err = preserveLiveTuning(expected, got); err != nil {
		t.Fatal(err)
	}
	want = managedDomain{}
	xml.Unmarshal(updated, &want)
	indexes = map[int]int{}
	for _, c := range want.Devices.Controllers {
		if c.Type == "scsi" {
			indexes[controllerIndex(c)] = controllerIOThread(c)
		}
	}
	if len(indexes) != 3 || indexes[2] != 31 || want.Devices.Disks[1].Address.attr("controller") != "2" {
		t.Fatalf("new SCSI disk took the controller of a disk the same edit removes: %s", updated)
	}
}

func TestManagedLiveObservationRejectsConfigOnlyHotplug(t *testing.T) {
	var d managedDomain
	d.IOThreads = 2
	d.IOThreadIDs = &managedIOThreadIDs{Threads: []managedIOThread{{ID: 2}}}
	if !hasIOThread(d, 1) || !hasIOThread(d, 2) || hasIOThread(d, 3) {
		t.Fatal("implicit IOThread IDs were not normalized")
	}
	d.IOThreads = 1
	if hasIOThread(d, 1) || !hasIOThread(d, 2) {
		t.Fatal("explicit non-default IOThread ID mistaken for ID 1")
	}
	v := managedTestVM()
	v.CPU.Count = 4
	b, err := testDomainXML(v, []protocol.NetworkRegistration{{Kind: "bridge", Source: "br0"}}, []string{"/disk"}, "")
	if err != nil {
		t.Fatal(err)
	}
	var actual managedDomain
	xml.Unmarshal(b, &actual)
	if err := validateManagedDefinition(b, b); err != nil {
		t.Fatalf("persistent definition should match before a partial live attach: %v", err)
	}
	actual.Devices.Interfaces[0].Driver.Queues = 1
	live, _ := xml.Marshal(actual)
	if err := validateManagedLiveDevices(live, b); err == nil {
		t.Fatal("inactive-only NIC queue change accepted as a complete live edit")
	}
	actual.Devices.Interfaces[0].Driver.Queues = 4
	actual.Devices.Disks[0].Driver.IOThread = 0
	live, _ = xml.Marshal(actual)
	if err := validateManagedLiveDevices(live, b); err == nil {
		t.Fatal("inactive-only disk IOThread change accepted as a complete live edit")
	}
	actual.Devices.Disks[0].Driver.IOThread = 1
	actual.IOThreadIDs = &managedIOThreadIDs{Threads: []managedIOThread{{ID: 2}}}
	live, _ = xml.Marshal(actual)
	if err := validateManagedLiveDevices(live, b); err == nil {
		t.Fatal("thread count without ID 1 accepted")
	}
	actual.IOThreadIDs = nil
	actual.Devices.Interfaces = append(actual.Devices.Interfaces, managedNIC{}) // an unplug still pending
	live, _ = xml.Marshal(actual)
	if err := validateManagedLiveDevices(live, b); err != nil {
		t.Fatalf("pending extra live device should be harmless: %v", err)
	}
}

func TestManagedObserveDefinitionRejectsConfigOnlyLiveHotplug(t *testing.T) {
	dir := t.TempDir()
	v := managedTestVM()
	v.Disks = nil // No storage fixtures are needed to exercise the observer's live-device check.
	v.CPU.Count = 4
	expected, err := managedDomainXML(v, []protocol.NetworkRegistration{{Kind: "bridge", Source: "br0"}}, nil, nil, "sda", "", "sdb", "", firmwareVariablesPath(v.ID))
	if err != nil {
		t.Fatal(err)
	}
	var actual managedDomain
	xml.Unmarshal(expected, &actual)
	actual.Devices.Interfaces[0].Driver.Queues = 1
	live, _ := xml.Marshal(actual)
	for name, body := range map[string][]byte{"persistent.xml": expected, "live.xml": live} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("MANAGED_DIR", dir)
	fakeCommand(t, "virsh", `case "$3" in
dominfo) echo 'Autostart: disable';;
domstate) echo running;;
dumpxml) case "$*" in *--inactive*) cat "$MANAGED_DIR/persistent.xml";; *) cat "$MANAGED_DIR/live.xml";; esac;;
esac`)
	e := managedTestEngine(filepath.Join(dir, "state"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	j := managedJournal{Command: protocol.Command{Kind: "vm-update", VM: &v}, Domain: expected}
	if err := e.observeDefinition(context.Background(), j, "running"); err == nil || !strings.Contains(err.Error(), "running VM network queues") {
		t.Fatalf("observer accepted an inactive-only queue change: %v", err)
	}
}

func TestManagedLibvirtNetworkSourceNormalization(t *testing.T) {
	v := managedTestVM()
	expected, err := testDomainXML(v, []protocol.NetworkRegistration{{Kind: "network", Source: "default"}}, []string{"/disk"}, "")
	if err != nil {
		t.Fatal(err)
	}
	var resolved managedDomain
	xml.Unmarshal(expected, &resolved)
	resolved.Devices.Interfaces[0].Source.Bridge = "virbr0" // libvirt resolves the network's current bridge in live XML.
	b, _ := xml.Marshal(resolved)
	if err := validateManagedLiveDevices(b, expected); err != nil {
		t.Fatalf("resolved bridge changed a managed network NIC: %v", err)
	}
	if err := validateManagedDefinition(b, expected); err != nil {
		t.Fatalf("resolved bridge changed persistent ownership: %v", err)
	}
	if _, err := preserveLiveTuning(expected, resolved); err != nil {
		t.Fatalf("resolved bridge blocked a live edit: %v", err)
	}
	resolved.Devices.Interfaces[0].Source.Network = "other"
	b, _ = xml.Marshal(resolved)
	if err := validateManagedLiveDevices(b, expected); err == nil {
		t.Fatal("different managed network accepted")
	}
}

func TestManagedApplyLiveRetriesPartialIOThreadAdd(t *testing.T) {
	dir := t.TempDir()
	v := managedTestVM()
	v.Disks = []protocol.VMDisk{{StorageID: "s", Name: "old", SizeGiB: 1, Bus: "sata"}}
	nets := []protocol.NetworkRegistration{{Kind: "bridge", Source: "br0"}}
	initial, err := managedDomainXML(v, nets, []string{"/old"}, []string{"sda"}, "sdb", "", "sdc", "", firmwareVariablesPath(v.ID))
	if err != nil {
		t.Fatal(err)
	}
	var threaded managedDomain
	xml.Unmarshal(initial, &threaded)
	threaded.IOThreads = 1
	withThread, _ := xml.Marshal(threaded)
	v.Disks = append(v.Disks, protocol.VMDisk{StorageID: "s", Name: "new", SizeGiB: 1, Bus: "virtio"})
	expected, err := managedDomainXML(v, nets, []string{"/old", "/new"}, []string{"sda", "vda"}, "sdb", "", "sdc", "", firmwareVariablesPath(v.ID))
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{"initial.xml": initial, "threaded.xml": withThread} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("MANAGED_DIR", dir)
	fakeCommand(t, "virsh", `echo "$@" >> "$MANAGED_DIR/calls"
case "$*" in
*dumpxml*--inactive*) if [ -e "$MANAGED_DIR/config" ]; then cat "$MANAGED_DIR/threaded.xml"; else cat "$MANAGED_DIR/initial.xml"; fi;;
*dumpxml*) if [ -e "$MANAGED_DIR/live" ]; then cat "$MANAGED_DIR/threaded.xml"; else cat "$MANAGED_DIR/initial.xml"; fi;;
*iothreadadd*)
  case "$*" in *--config*) touch "$MANAGED_DIR/config";; esac
  case "$*" in *--live*)
    if [ ! -e "$MANAGED_DIR/failed" ]; then touch "$MANAGED_DIR/failed"; exit 1; fi
    touch "$MANAGED_DIR/live";;
  esac;;
esac`)
	e := managedTestEngine(filepath.Join(dir, "state"))
	os.MkdirAll(e.stateDir, 0700)
	if err := e.applyLive(context.Background(), v.ID, expected, "", "", nil); err == nil || !strings.Contains(err.Error(), "cannot confirm") {
		t.Fatalf("partial IOThread add must remain uncertain: %v", err)
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
	if strings.Contains(string(calls), "attach-device") {
		t.Fatalf("disk attached before IOThread existed on both sides: %s", calls)
	}
	if err := e.applyLive(context.Background(), v.ID, expected, "", "", nil); err != nil {
		t.Fatal(err)
	}
	calls, _ = os.ReadFile(filepath.Join(dir, "calls"))
	if strings.Count(string(calls), "iothreadadd") != 2 || strings.Count(string(calls), "attach-device") != 1 || !strings.Contains(string(calls), "iothreadadd "+v.ID+" 1 --live\n") {
		t.Fatalf("retry did not complete only the missing live side before attach: %s", calls)
	}
}

// detach-device --persistent drops an interface from the persistent
// definition at once, but the live device stays until the guest acknowledges the unplug. An edit
// that hot-plugs an interface with that address fails at validation, before any disk is allocated
// or device attached, so it is a plain failure rather than needs_attention; once the guest
// releases the interface the same edit succeeds.
func TestManagedUpdateRefusesMACStillLive(t *testing.T) {
	dir := t.TempDir()
	kept, pending := "52:54:00:aa:bb:02", "52:54:00:aa:bb:01"
	cur := managedTestVM()
	cur.MediaID, cur.Boot = "", protocol.VMBoot{Firmware: "bios"}
	cur.Disks[0].BootOrder = 1
	cur.Memory.Mode = "maximum"
	cur.NICs = []protocol.VMNIC{{NetworkID: "n", Model: "virtio", MAC: kept}}
	net := protocol.NetworkRegistration{ID: "n", ClusterID: "p", HostID: "h", Kind: "network", Source: "default"}
	next := cur
	next.Revision = 1
	next.NICs = []protocol.VMNIC{{NetworkID: "n", Model: "virtio", MAC: kept}, {NetworkID: "n", Model: "virtio", MAC: pending}}
	nets := []protocol.NetworkRegistration{net, net}
	persistent, err := managedDomainXML(cur, nets[:1], []string{"/vm/disk-0.qcow2"}, []string{"vda"}, "sda", "", "sdb", "", firmwareVariablesPath(cur.ID))
	if err != nil {
		t.Fatal(err)
	}
	after, err := managedDomainXML(next, nets, []string{"/vm/disk-0.qcow2"}, []string{"vda"}, "sda", "", "sdb", "", firmwareVariablesPath(next.ID))
	if err != nil {
		t.Fatal(err)
	}
	paths := map[string][]byte{"persistent.xml": persistent, "after.xml": after}
	for name, b := range paths {
		if err = os.WriteFile(filepath.Join(dir, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	calls := filepath.Join(dir, "calls")
	t.Setenv("MANAGED_CALLS", calls)
	t.Setenv("MANAGED_DIR", dir)
	// The live domain still holds the pending interface until the test releases it.
	t.Setenv("MANAGED_LIVE", filepath.Join(dir, "after.xml"))
	fakeCommand(t, "virsh", `echo "$@" >> "$MANAGED_CALLS"
case "$*" in
*domstate*) echo running;;
*net-list*) echo default;;
*dominfo*) echo "Autostart:      disable";;
*attach-device*) touch "$MANAGED_DIR/attached";;
*dumpxml*--inactive*) if [ -e "$MANAGED_DIR/attached" ]; then cat "$MANAGED_DIR/after.xml"; else cat "$MANAGED_DIR/persistent.xml"; fi;;
*dumpxml*) if [ -e "$MANAGED_DIR/attached" ]; then cat "$MANAGED_DIR/after.xml"; else cat "$MANAGED_LIVE"; fi;;
esac`)
	e := managedTestEngine(filepath.Join(dir, "state"))
	os.MkdirAll(e.stateDir, 0700)
	for _, entry := range []managedJournal{
		{Command: protocol.Command{OperationID: "op-net", Kind: "network-register", Network: &net}, Result: protocol.Result{OperationID: "op-net", Status: "succeeded"}},
		{Command: protocol.Command{OperationID: "op-create", Kind: "vm-create", VM: &cur}, Result: protocol.Result{OperationID: "op-create", Status: "succeeded"}, Domain: persistent, Disks: []string{"/vm/disk-0.qcow2"}, Targets: []string{"vda"}, MediaTarget: "sda", DriversTarget: "sdb"},
	} {
		if err = e.save(entry); err != nil {
			t.Fatal(err)
		}
	}
	r, err := e.Execute(context.Background(), protocol.Command{OperationID: "op-add", Kind: "vm-update", VM: &next}, nil)
	want := "network interface MAC " + pending + " is still attached to the running VM; wait for the guest to release it or stop the VM, then save again"
	if err != nil || r.Status != "failed" || r.Error != want {
		t.Fatalf("add of a MAC the guest has not released: %+v %v", r, err)
	}
	b, _ := os.ReadFile(calls)
	for _, effect := range []string{"attach-device", "detach-device", "change-media", "autostart"} {
		if strings.Contains(string(b), effect) {
			t.Fatalf("a refused edit must not touch the VM: %s", b)
		}
	}
	js, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	for _, j := range js {
		if j.Command.OperationID == "op-add" && (j.Stage == "allocating" || j.Stage == "attaching" || len(j.Domain) != 0) {
			t.Fatalf("a refused edit must stop at validation: stage %q", j.Stage)
		}
	}
	// The guest released the interface: the next edit at the same revision passes validation and
	// attaches the interface once. This unit harness has no registered storage repository (that
	// needs root-owned mounts and the libvirt-qemu user), so the edit's final disk observation
	// cannot succeed here; the storage error it stops at proves the MAC check let it through.
	t.Setenv("MANAGED_LIVE", filepath.Join(dir, "persistent.xml"))
	os.Remove(calls)
	if r, err = e.Execute(context.Background(), protocol.Command{OperationID: "op-retry", Kind: "vm-update", VM: &next}, nil); err != nil || r.Error != "storage is not registered on this host" {
		t.Fatalf("retry after release: %+v %v", r, err)
	}
	b, _ = os.ReadFile(calls)
	if strings.Count(string(b), "attach-device") != 1 {
		t.Fatalf("retry after release must attach once: %s", b)
	}
}

// A vm-update that failed or needs_attention reserved nothing: Applied does not treat either
// as the current definition, the revision they named is still the next one the Controller
// sends, and the retry must reach the edit instead of the reservation.
func TestManagedUnappliedUpdateDoesNotReserveRevision(t *testing.T) {
	v0 := managedTestVM()
	v1 := v0
	v1.Revision, v1.Description = 1, "first try"
	for _, tc := range []struct {
		name  string
		entry managedJournal
	}{
		{"failed", managedJournal{Command: protocol.Command{OperationID: "op-1", Kind: "vm-update", VM: &v1}, Result: protocol.Result{OperationID: "op-1", Status: "failed", Error: "VM is running; stop it first"}, Stage: "validating"}},
		{"needs_attention", managedJournal{Command: protocol.Command{OperationID: "op-1", Kind: "vm-update", VM: &v1}, Result: protocol.Result{OperationID: "op-1", Status: "needs_attention", Error: "VM CPU or machine changed"}, Stage: "defining", Domain: []byte("<domain/>"), Disks: []string{"/d0"}, Targets: []string{"vda"}, MediaTarget: "sda"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := managedTestEngine(t.TempDir())
			os.MkdirAll(e.stateDir, 0700)
			for _, entry := range []managedJournal{
				{Command: protocol.Command{OperationID: "op-create", Kind: "vm-create", VM: &v0}, Result: protocol.Result{OperationID: "op-create", Status: "succeeded"}, Disks: []string{"/d0"}, Targets: []string{"vda"}, MediaTarget: "sda"},
				tc.entry,
			} {
				if err := e.save(entry); err != nil {
					t.Fatal(err)
				}
			}
			fakeCommand(t, "virsh", "echo crashed")
			retry := v1
			retry.Description = "second try"
			r, err := e.Execute(context.Background(), protocol.Command{OperationID: "op-2", Kind: "vm-update", VM: &retry}, nil)
			if err != nil || r.Status != "failed" || !strings.HasPrefix(r.Error, "VM is crashed") {
				t.Fatalf("retry did not reach the edit: %+v %v", r, err)
			}
		})
	}
}

// An edit a dead agent process left at defining, attaching or defined is settled on report the
// way a re-sent operation would be: a matching persistent definition means it succeeded, in
// the state the edit left the guest.
func TestAppliedPromotesInterruptedEdit(t *testing.T) {
	e := managedTestEngine(t.TempDir())
	os.MkdirAll(e.stateDir, 0700)
	v0 := managedTestVM()
	v1 := v0
	v1.Revision, v1.Description = 1, "edited"
	create := managedJournal{Command: protocol.Command{OperationID: "op-create", Kind: "vm-create", VM: &v0}, Result: protocol.Result{OperationID: "op-create", Status: "succeeded"}, Stage: "defined", Disks: []string{"/d0"}, Targets: []string{"vda"}, MediaTarget: "sda"}
	edit := managedJournal{Command: protocol.Command{OperationID: "op-1", Kind: "vm-update", VM: &v1}, Result: protocol.Result{OperationID: "op-1", Status: "pending", ObservedAt: time.Now().Add(-2 * time.Minute)}, Stage: "defined", Domain: []byte("<domain/>"), Disks: []string{"/d0"}, Targets: []string{"vda"}, MediaTarget: "sda"}
	for _, entry := range []managedJournal{create, edit} {
		if err := e.save(entry); err != nil {
			t.Fatal(err)
		}
	}
	var states []string
	e.observe = func(_ context.Context, j managedJournal, state string) error {
		states = append(states, j.Command.OperationID+":"+state)
		return nil
	}
	fakeCommand(t, "virsh", "printf '%s\\n' "+v0.ID)
	got, _ := e.Applied(context.Background())
	if len(states) != 1 || states[0] != "op-1:shut off" || len(got.Outcomes) != 2 || got.Outcomes[0].Status != "succeeded" || got.Outcomes[1].Status != "succeeded" || len(got.VMs) != 1 || got.VMs[0].Revision != 1 {
		t.Fatalf("interrupted edit not promoted: %v %+v", states, got)
	}
	saved, err := e.readJournal("op-1.json")
	if err != nil || saved.Result.Status != "succeeded" || saved.Stage != "defined" || saved.Result.Error != "" {
		t.Fatalf("promotion not durable: %+v %v", saved, err)
	}
	// An edit interrupted while attaching devices left the guest running.
	edit.Command.OperationID, edit.Result.OperationID, edit.Stage, edit.Result.Status = "op-2", "op-2", "attaching", "needs_attention"
	v2 := v1
	v2.Revision = 2
	edit.Command.VM = &v2
	if err := e.save(edit); err != nil {
		t.Fatal(err)
	}
	if got, _ = e.Applied(context.Background()); len(states) != 2 || states[1] != "op-2:running" || got.VMs[0].Revision != 2 {
		t.Fatalf("attaching edit not promoted: %v %+v", states, got)
	}
}

func TestDiskEditsRefuseToOrphanFirmwareBeforeNativeEffects(t *testing.T) {
	for _, firmware := range []string{"uefi", "tpm"} {
		for _, edit := range []string{"reorder", "remove-first"} {
			t.Run(firmware+"/"+edit, func(t *testing.T) {
				current := managedTestVM()
				current.Boot.Firmware, current.Boot.TPM = "bios", protocol.TPMNone
				if firmware == "uefi" {
					current.Boot.Firmware = "uefi"
				} else {
					current.Boot.TPM = protocol.TPM20
				}
				current.Disks = append(current.Disks, protocol.VMDisk{Name: "data", StorageID: "other", SizeGiB: 2, Bus: "virtio"})
				next := current
				next.Revision++
				next.Disks = []protocol.VMDisk{current.Disks[1]}
				if edit == "reorder" {
					next.Disks = append(next.Disks, current.Disks[0])
				}
				cur := managedJournal{Command: protocol.Command{Kind: "vm-create", VM: &current}, Result: protocol.Result{Status: "succeeded"},
					Disks: []string{"/repository-a/system.qcow2", "/repository-b/data.qcow2"}, Targets: []string{"vda", "vdb"}}
				j := managedJournal{Command: protocol.Command{Kind: "vm-update", VM: &next}}
				log := filepath.Join(t.TempDir(), "calls")
				t.Setenv("VMHOST_LOG", log)
				fakeCommand(t, "virsh", `echo "$3" >> "$VMHOST_LOG"; exit 1`)
				err := managedTestEngine(t.TempDir()).update(context.Background(), &j, []managedJournal{cur})
				if err == nil || !strings.Contains(err.Error(), "storage cannot change") {
					t.Fatalf("unsafe edit accepted: %v", err)
				}
				if fileExists(log) || len(j.Disks) != 0 || j.Stage != "" {
					t.Fatal("refused firmware move produced native or allocation effects")
				}
			})
		}
	}
}

func TestFirmwareAdditionReservesCapacityWithoutAddingDisks(t *testing.T) {
	current, js, _ := nfsTPMTestVM(t)
	current.Boot.Firmware, current.Boot.TPM = "bios", protocol.TPMNone
	cur := js[1]
	cur.Command.VM = &current
	cur.Targets, cur.MediaTarget, cur.DriversTarget = []string{"vda"}, "sda", "sdb"
	next := current
	next.Boot.Firmware, next.Boot.TPM = "uefi", protocol.TPM20
	layout, err := managedUpdateLayout(context.Background(), js, cur, next)
	want := uint64(4<<30) + nvramVolumeBytes + tpmContainerBytes
	if err != nil || len(layout.New) != 0 || len(layout.Targets_) != 1 || layout.Targets_[0].Bytes != want {
		t.Fatalf("firmware admission layout %+v: %v; want %d", layout, err, want)
	}
}

func TestSameRepositoryFirstDiskRemovalPreservesFirmwareState(t *testing.T) {
	current, js, container := nfsTPMTestVM(t)
	current.Disks = append(current.Disks, protocol.VMDisk{StorageID: current.Disks[0].StorageID, Name: "data", SizeGiB: 2, Bus: "virtio"})
	cur := js[1]
	cur.Command.VM = &current
	cur.TPMContainer = MigrationTPMContainer(container, "arrival")
	cur.Disks = append(cur.Disks, filepath.Join(filepath.Dir(cur.Disks[0]), "disk-1.qcow2"))
	cur.Targets = []string{"vda", "vdb"}
	next := current
	next.Revision++
	next.Disks = []protocol.VMDisk{current.Disks[1]}
	if err := validateFirmwareDiskEdit(current, next); err != nil {
		t.Fatal(err)
	}
	layout, err := managedUpdateLayout(context.Background(), js, cur, next)
	if err != nil || len(layout.New) != 0 || len(layout.Disks) != 1 || layout.Disks[0] != cur.Disks[1] {
		t.Fatalf("same-repository disk removal %+v: %v", layout, err)
	}
	nextJournal := managedJournal{Command: protocol.Command{Kind: "vm-update", VM: &next}, Result: protocol.Result{Status: "succeeded"},
		Disks: layout.Disks, TPMContainer: cur.TPMContainer}
	if got := vmTPMContainer(append(js, cur, nextJournal), current.ID); got != cur.TPMContainer {
		t.Fatalf("disk removal reset TPM container to %q", got)
	}
	nets := make([]protocol.NetworkRegistration, len(next.NICs))
	expected, err := managedDomainXML(next, nets, layout.Disks, layout.Targets, "sda", "", "sdb", "", managedNVRAMPath(next, layout.Disks))
	if err != nil {
		t.Fatal(err)
	}
	original, err := managedDomainXML(current, nets, cur.Disks, cur.Targets, "sda", "", "sdb", "", filepath.Join(filepath.Dir(cur.Disks[0]), "nvram.nex-restore-existing.fd"))
	if err != nil {
		t.Fatal(err)
	}
	carried, err := carryFirmwareVariables(expected, original)
	var domain managedDomain
	if err != nil || xml.Unmarshal(carried, &domain) != nil || domain.OS.NVRAM.location() != filepath.Join(filepath.Dir(cur.Disks[0]), "nvram.nex-restore-existing.fd") {
		t.Fatalf("disk removal discarded NVRAM: %s (%v)", carried, err)
	}
}

// Growth reserves the added space on the disk's storage and is refused while a snapshot
// overlay sits on the disk.
func TestManagedUpdateLayoutReservesDiskGrowth(t *testing.T) {
	dir := t.TempDir()
	s := protocol.StorageRegistration{ID: "s", Path: dir}
	js := []managedJournal{{Command: protocol.Command{Kind: "storage-register", Storage: &s}, Result: protocol.Result{Status: "succeeded"}}}
	cur := managedTestVM()
	cur.Disks = []protocol.VMDisk{{StorageID: "s", Name: "system", SizeGiB: 20, Bus: "virtio", BootOrder: 2}}
	path := filepath.Join(dir, "nex/vms", cur.Folder, "disk-0.qcow2")
	curJ := managedJournal{Command: protocol.Command{Kind: "vm-create", VM: &cur}, Disks: []string{path}, Targets: []string{"vda"}, MediaTarget: "sdb"}
	next := cur
	next.Disks = []protocol.VMDisk{{StorageID: "s", Name: "system", SizeGiB: 30, Bus: "virtio", BootOrder: 2}}
	l, err := managedUpdateLayout(context.Background(), js, curJ, next)
	if err != nil || len(l.New) != 0 || len(l.Targets_) != 1 || l.Targets_[0].Bytes != (4<<30)+(10<<30) {
		t.Fatalf("layout %+v %v", l, err)
	}
	curJ.DiskChains = [][]string{{path, path + ".base"}}
	if _, err = managedUpdateLayout(context.Background(), js, curJ, next); err == nil || !strings.Contains(err.Error(), "snapshots") {
		t.Fatalf("grew a disk with a snapshot overlay: %v", err)
	}
}

// growDisks enlarges a stopped disk image once and leaves an already-large image alone.
func TestGrowDisksIsIdempotent(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img not installed")
	}
	path := filepath.Join(t.TempDir(), "disk-0.qcow2")
	if out, err := exec.Command("qemu-img", "create", "-f", "qcow2", path, "1G").CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	prev := managedTestVM()
	prev.Disks = []protocol.VMDisk{{StorageID: "s", Name: "system", SizeGiB: 1, Bus: "virtio", Thin: true}}
	next := prev
	next.Disks = []protocol.VMDisk{{StorageID: "s", Name: "system", SizeGiB: 2, Bus: "virtio", Thin: true}}
	for range 2 {
		if err := growDisks(context.Background(), prev.ID, prev, next, []string{path}, []string{"vda"}, false); err != nil {
			t.Fatal(err)
		}
		if got, err := diskVirtualBytes(context.Background(), prev.ID, path, "vda", false); err != nil || got != 2<<30 {
			t.Fatalf("size %d %v", got, err)
		}
	}
}

// A running guest's thick file disk cannot be preallocated while QEMU holds the image, so the
// grow is refused before any disk of the edit changes; thin disks still grow live.
func TestGrowDisksRefusesLiveThickFileDisk(t *testing.T) {
	prev := managedTestVM()
	prev.Disks = []protocol.VMDisk{
		{StorageID: "s", Name: "system", SizeGiB: 1, Bus: "virtio", Thin: true},
		{StorageID: "s", Name: "data", SizeGiB: 1, Bus: "virtio"},
	}
	next := prev
	next.Disks = []protocol.VMDisk{
		{StorageID: "s", Name: "system", SizeGiB: 2, Bus: "virtio", Thin: true},
		{StorageID: "s", Name: "data", SizeGiB: 2, Bus: "virtio"},
	}
	// No virsh or qemu-img runs: the refusal comes before the first disk is touched.
	err := growDisks(context.Background(), prev.ID, prev, next, []string{"/var/lib/nex/a.qcow2", "/var/lib/nex/b.qcow2"}, []string{"vda", "vdb"}, true)
	if err == nil || !strings.Contains(err.Error(), "shut the VM down to grow a thick disk") {
		t.Fatalf("live thick grow not refused: %v", err)
	}
}

func TestRecordVMMediaBumpsRevision(t *testing.T) {
	e := NewManaged(t.TempDir())
	vm := managedTestVM()
	vm.MediaID = ""
	vm.NICs = []protocol.VMNIC{{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", NetworkID: "n", Model: "virtio", MAC: "52:54:00:aa:bb:cc"}}
	if err := e.save(managedJournal{
		Command: protocol.Command{OperationID: "op-create", Kind: "vm-create", VM: &vm},
		Result:  protocol.Result{OperationID: "op-create", Status: "succeeded"},
		Stage:   "defined",
	}); err != nil {
		t.Fatal(err)
	}
	readRev := func() (int, string) {
		t.Helper()
		js, err := e.journals()
		if err != nil {
			t.Fatal(err)
		}
		cur, err := managedCurrent(js, vm.ID)
		if err != nil {
			t.Fatal(err)
		}
		return cur.Command.VM.Revision, cur.Command.VM.MediaID
	}

	insert := protocol.VMMediaRequest{VMID: vm.ID, Action: "insert", MediaID: "iso-1"}
	if err := e.recordVMMedia(context.Background(), insert); err != nil {
		t.Fatal(err)
	}
	if rev, media := readRev(); rev != 1 || media != "iso-1" {
		t.Fatalf("after insert: rev=%d media=%q, want 1 iso-1", rev, media)
	}
	// Replay of the same media state must not bump Revision again.
	if err := e.recordVMMedia(context.Background(), insert); err != nil {
		t.Fatal(err)
	}
	if rev, _ := readRev(); rev != 1 {
		t.Fatalf("after replay insert: rev=%d, want 1", rev)
	}
	eject := protocol.VMMediaRequest{VMID: vm.ID, Action: "eject"}
	if err := e.recordVMMedia(context.Background(), eject); err != nil {
		t.Fatal(err)
	}
	if rev, media := readRev(); rev != 2 || media != "" {
		t.Fatalf("after eject: rev=%d media=%q, want 2 empty", rev, media)
	}
}

// A VM keeps the folder recorded at create whatever it is renamed to: a disk added after a rename
// lands in that folder, and an edit naming another folder, including that of a VM whose ID shares
// its first digits, is refused.
func TestVMFolderIsKeptByEdits(t *testing.T) {
	v := managedTestVM()
	v.Name = "Web server"
	v.Folder = protocol.StorageFolder(v.Name, v.ID)
	dir := t.TempDir()
	s := protocol.StorageRegistration{ID: "s", Path: dir}
	cur := v
	curJ := managedJournal{Command: protocol.Command{OperationID: "create", Kind: "vm-create", VM: &cur}, Result: protocol.Result{OperationID: "create", Status: "succeeded"},
		Disks: []string{filepath.Join(dir, "nex/vms", cur.Folder, "disk-0.qcow2")}, Targets: []string{"vda"}, MediaTarget: "sda"}
	js := []managedJournal{{Command: protocol.Command{Kind: "storage-register", Storage: &s}, Result: protocol.Result{Status: "succeeded"}}, curJ}
	renamed := cur
	renamed.Name, renamed.Revision = "Database", 1
	renamed.Disks = append(renamed.Disks, protocol.VMDisk{StorageID: "s", Name: "data", SizeGiB: 1, Bus: "virtio"})
	l, err := managedUpdateLayout(context.Background(), js, curJ, renamed)
	if err != nil || l.Disks[1] != filepath.Join(dir, "nex/vms", cur.Folder, "disk-1.qcow2") {
		t.Fatalf("a disk added after a rename = %q, %v", l.Disks, err)
	}
	other := renamed
	other.Folder = "Database-12345678-0000-4000-8000-000000000000"
	if err := validateManaged(protocol.Command{OperationID: "into-another", Kind: "vm-update", VM: &other}); err == nil {
		t.Fatal("an edit naming the folder of a VM whose ID shares its first digits was accepted")
	} else if !strings.Contains(err.Error(), "storage folder") {
		t.Fatalf("an edit naming another VM's folder was refused for another reason: %v", err)
	}
	other.Folder = "Database-" + v.ID
	j := managedJournal{Command: protocol.Command{OperationID: "move-folder", Kind: "vm-update", VM: &other}}
	if err := NewManaged(t.TempDir()).update(context.Background(), &j, js); err == nil || !strings.Contains(err.Error(), "storage folder never changes") {
		t.Fatalf("an edit naming another folder = %v", err)
	}
}

func TestNormalizationRefusalReplayRequiresExactUnappliedRequest(t *testing.T) {
	e := startEngine(t)
	v := managedTestVM()
	command := protocol.Command{OperationID: "refused", Kind: "vm-create", VM: &v, NormalizeNICs: true}
	if err := e.RecordRefusal(context.Background(), command, "member capability unavailable"); err != nil {
		t.Fatal(err)
	}
	if result, ok := e.VMNormalizationRefusal(command); !ok || result.Status != "failed" || result.Error != "member capability unavailable" {
		t.Fatalf("exact local refusal lost: %+v, %v", result, ok)
	}
	other := v
	other.Description = "different request"
	changed := command
	changed.VM = &other
	if _, ok := e.VMNormalizationRefusal(changed); ok {
		t.Fatal("replayed another request's refusal")
	}
	command.OperationID = "pending"
	if _, err := e.ReserveVMNormalization(context.Background(), command); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.VMNormalizationRefusal(command); ok {
		t.Fatal("pending intent treated as a refusal")
	}
	if _, err := e.RejectVMNormalization(context.Background(), command, "capacity unavailable"); err != nil {
		t.Fatal(err)
	}
	if result, ok := e.VMNormalizationRefusal(command); !ok || result.Error != "capacity unavailable" {
		t.Fatalf("master refusal lost: %+v, %v", result, ok)
	}
}

func TestNormalizedLegacyMetadataPreservesUnchangedInterfaces(t *testing.T) {
	for _, mac := range []string{"", "52:54:00:aa:bb:cc"} {
		v := managedTestVM()
		v.Revision, v.Description, v.NICs[0].MAC = 1, "Updated description", mac
		command := protocol.Command{OperationID: "metadata", Kind: "vm-update", VM: &v, NormalizeNICs: true}
		if err := validateNormalizedVMCommand(command, command); err != nil {
			t.Fatalf("unchanged legacy interface refused: %v", err)
		}
		command.Kind, v.Revision = "vm-create", 0
		if err := validateNormalizedVMCommand(command, command); err == nil {
			t.Fatal("new VM allowed without assigned identities")
		}
	}
}

func TestStartIgnoresUnadmittedNormalization(t *testing.T) {
	e := startEngine(t)
	calls := startLibvirt(t)
	lowMemoryHost(t, 65536)
	t.Setenv("VMHOST_STATE", "shut off")
	v := managedTestVM()
	v.NICs = nil
	storage := protocol.StorageRegistration{ID: "s", ClusterID: v.ClusterID, HostID: v.HostID, Name: "Local", Kind: protocol.StorageKindLocal, Path: t.TempDir(), Generation: 1}
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "storage", Kind: "storage-register", Storage: &storage}, Result: protocol.Result{OperationID: "storage", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	stubStorageReady(t, storageAccess{Path: storage.Path, Total: 2 << 40, Available: 1 << 40, Health: "healthy"})
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "created", Kind: "vm-create", VM: &v}, Result: protocol.Result{OperationID: "created", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	next := v
	next.Revision++
	next.NICs = []protocol.VMNIC{{NetworkID: "not-admitted", Model: "virtio"}}
	if _, err := e.ReserveVMNormalization(context.Background(), protocol.Command{OperationID: "unadmitted", Kind: "vm-update", VM: &next, NormalizeNICs: true}); err != nil {
		t.Fatal(err)
	}
	result, err := e.Execute(context.Background(), protocol.Command{OperationID: "start", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: v.ID, ClusterID: v.ClusterID, HostID: v.HostID, Action: "start"}}, nil)
	if err != nil || result.Status != "succeeded" || !strings.Contains(calls(), "start "+v.ID) {
		t.Fatalf("unchanged VM start blocked by unadmitted edit: %+v, %v", result, err)
	}
	if !e.VMNormalizationPending("unadmitted") {
		t.Fatal("start changed the pending edit")
	}
}

func TestLiveNICDetachOmitsPersistentPCIAddress(t *testing.T) {
	e := startEngine(t)
	actual := `<domain><devices><interface type="bridge"><mac address="52:54:00:aa:bb:cc"/><alias name="ua-nex-nic-a"/><address type="pci" domain="0x0000" bus="0x01" slot="0x00" function="0x0"/></interface><disk device="cdrom"><target dev="sda" bus="sata"/></disk></devices></domain>`
	path := filepath.Join(t.TempDir(), "actual.xml")
	if err := os.WriteFile(path, []byte(actual), 0600); err != nil {
		t.Fatal(err)
	}
	fragment := filepath.Join(t.TempDir(), "detached.xml")
	t.Setenv("DETACHED_XML", fragment)
	fakeCommand(t, "virsh", `case "$*" in
*dumpxml*) cat "`+path+`";;
*detach-device*) cat "$5" > "$DETACHED_XML"; if grep -q '<address' "$5"; then exit 1; fi;;
esac`)
	expected := []byte(`<domain><devices><disk device="cdrom"><target dev="sda" bus="sata"/></disk></devices></domain>`)
	if err := e.applyLive(context.Background(), managedTestVM().ID, expected, "", "", nil); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(fragment)
	if err != nil || strings.Contains(string(data), "<address") || !strings.Contains(string(data), "52:54:00:aa:bb:cc") || !strings.Contains(string(data), "ua-nex-nic-a") {
		t.Fatalf("unsafe detach identity: %s, %v", data, err)
	}
}

func TestNICAddressesResetAcrossMachineTopologyChange(t *testing.T) {
	v := managedTestVM()
	v.NICs = []protocol.VMNIC{{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", NetworkID: "net", Model: "virtio", MAC: "52:54:00:aa:bb:cc"}}
	for _, tc := range []struct{ current, next string }{
		{"pc-q35-9.2", "pc-i440fx-9.2"},
		{"pc-i440fx-9.2", "pc-q35-9.2"},
		{"pc-q35-9.2", "q35"},
		{"pc-i440fx-9.2", "pc-i440fx-9.2"},
	} {
		t.Run(tc.current+" to "+tc.next, func(t *testing.T) {
			expected := []byte(`<domain><os><type machine="` + tc.next + `">hvm</type></os><devices><interface><mac address="52:54:00:aa:bb:cc"/><alias name="ua-nex-nic-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"/></interface></devices></domain>`)
			var got managedDomain
			if err := xml.Unmarshal([]byte(`<domain><os><type machine="`+tc.current+`">hvm</type></os><devices><interface><mac address="52:54:00:aa:bb:cc"/><alias name="ua-nex-nic-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"/><address type="pci" domain="0x0000" bus="0x05" slot="0x00" function="0x0"/></interface></devices></domain>`), &got); err != nil {
				t.Fatal(err)
			}
			updated, err := preserveNICAddresses(expected, got, v)
			if err != nil {
				t.Fatal(err)
			}
			var domain managedDomain
			if err := xml.Unmarshal(updated, &domain); err != nil {
				t.Fatal(err)
			}
			preserved := domain.Devices.Interfaces[0].Address != nil
			if preserved != (q35Machine(tc.current) == q35Machine(tc.next)) {
				t.Fatalf("PCI address preserved=%v for target %s", preserved, tc.next)
			}
		})
	}
}

func TestLocalBondOwnershipFollowsSettledLifecycle(t *testing.T) {
	e := startEngine(t)
	bond := protocol.Bond{ID: "bond", ClusterID: "cluster"}
	journal := func(action, status, cluster string, generation uint64) managedJournal {
		record := bond
		record.ClusterID, record.Generation = cluster, generation
		stage := "applied"
		if action == "remove" {
			stage = "removed"
		}
		return managedJournal{Command: protocol.Command{Kind: "bond-local-" + action, Bond: &protocol.BondRequest{HostID: "host", Action: action, Bond: record}}, Result: protocol.Result{Status: status}, BondRecord: &managedBondRecord{Local: true, Stage: stage}}
	}
	created := journal("create", "succeeded", "cluster", 1)
	removed := journal("remove", "succeeded", "cluster", 2)
	for _, tc := range []struct {
		name    string
		history []managedJournal
		owned   bool
	}{
		{"created", []managedJournal{created}, true},
		{"retired", []managedJournal{removed, created}, false},
		{"readded", []managedJournal{removed, journal("update", "succeeded", "cluster", 3), created}, true},
		{"failed removal", []managedJournal{created, journal("remove", "failed", "cluster", 2)}, true},
		{"foreign removal", []managedJournal{created, journal("remove", "succeeded", "another-cluster", 2)}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if owned := e.localBondOwned(tc.history, bond, "host"); owned != tc.owned {
				t.Fatalf("ownership=%v, want %v", owned, tc.owned)
			}
		})
	}
}

func TestNICUpdatePlacementRefusesBeforeReservation(t *testing.T) {
	for _, tc := range []struct{ name, state, want string }{
		{"running legacy", "running", "stop the VM before normalizing"},
		{"combined normalization", "shut off", "separate stopped revision"},
		{"live MAC reuse", "running", "cannot reuse the MAC"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := startEngine(t)
			v := managedTestVM()
			v.Disks = nil
			v.NICs = []protocol.VMNIC{{NetworkID: "net", Model: "virtio", MAC: "52:54:00:aa:bb:cc"}}
			next := v
			next.Revision++
			next.NICs = append([]protocol.VMNIC(nil), v.NICs...)
			next.NICs[0].ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
			if tc.name == "combined normalization" {
				next.Description = "updated"
			}
			if tc.name == "live MAC reuse" {
				v.NICs[0].ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
			}
			fakeCommand(t, "virsh", `case "$3" in domstate) echo '`+tc.state+`';; *) exit 1;; esac`)
			_, err := e.checkVMUpdatePlacement(context.Background(), []managedJournal{{Command: protocol.Command{OperationID: "create", Kind: "vm-create", VM: &v}, Result: protocol.Result{Status: "succeeded"}}}, next)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("placement refusal=%v, want %q", err, tc.want)
			}
		})
	}
}

func TestMediaEjectPlacementDoesNotRequireNetworkReadiness(t *testing.T) {
	e := startEngine(t)
	before := managedTestVM()
	before.Disks = nil
	after := protocol.ApplyVMMedia(before, "eject", protocol.InstallDrive, "")
	after.Revision++
	fakeCommand(t, "virsh", `case "$3" in domstate) echo running;; dumpxml) echo '<domain><devices/></domain>';; *) exit 1;; esac`)
	journal := managedJournal{Command: protocol.Command{OperationID: "create", Kind: "vm-create", VM: &before}, Result: protocol.Result{Status: "succeeded"}}
	if !MediaEjectOnly(before, after) {
		t.Fatal("exact eject not identified")
	}
	if _, err := e.checkVMUpdatePlacement(context.Background(), []managedJournal{journal}, after); err != nil {
		t.Fatalf("unrelated network readiness blocked eject: %v", err)
	}
	after.Description = "also changed"
	if MediaEjectOnly(before, after) {
		t.Fatal("combined edit bypassed network readiness")
	}
	if _, err := e.checkVMUpdatePlacement(context.Background(), []managedJournal{journal}, after); err == nil || !strings.Contains(err.Error(), "network is not registered") {
		t.Fatalf("combined edit skipped network readiness: %v", err)
	}
}

func TestPrivateRemovalDependencyRefusalIsDefinitive(t *testing.T) {
	e := newRemovalEngine(t)
	restore := NetworkSysfsRootsForTests(t.TempDir()+string(os.PathSeparator), t.TempDir())
	defer restore()
	bridge, _ := PrivateNetworkDevices("private-b")
	network := protocol.NetworkRegistration{ID: "private-b", Name: "Private B", ClusterID: "cluster", HostID: "host", Kind: "private", Source: bridge, Generation: 1, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "host", Interface: "eth0", Address: "192.0.2.1"}}}}
	other := network
	other.ID, other.Source = "private-a", ""
	other.Source, _ = PrivateNetworkDevices(other.ID)
	for _, journal := range []managedJournal{
		{Command: protocol.Command{OperationID: "registered", Kind: "network-register", Network: &network}, Result: protocol.Result{OperationID: "registered", Status: "succeeded"}},
		{Command: protocol.Command{OperationID: "other-pending", Kind: "network-register", Network: &other}, Result: protocol.Result{OperationID: "other-pending", Status: "needs_attention"}},
	} {
		if err := e.save(journal); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.CheckNetworkRemoval(context.Background(), network.ID); err == nil || !strings.Contains(err.Error(), "another private network operation") {
		t.Fatalf("precheck missed dependency: %v", err)
	}
	result, err := e.Execute(context.Background(), removeNetwork("remove-b", network, 1), nil)
	if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "another private network operation") {
		t.Fatalf("effect-free dependency refusal was not final: %+v, %v", result, err)
	}
	journal, err := e.readJournal("remove-b.json")
	if err != nil || journal.Stage != "removal-refused" {
		t.Fatalf("refusal persisted effect stage: %+v, %v", journal, err)
	}
}

func TestVMUpdateClusterConfirmationIsExactAndRestartSafe(t *testing.T) {
	ctx := context.Background()
	e := NewManaged(t.TempDir())
	previous := managedTestVM()
	next := previous
	next.Revision, next.CPU.Model, next.CPU.VendorID = previous.Revision+1, "qemu64-v1", protocol.GuestCPUVendorIntel
	create := protocol.Command{OperationID: "create", Kind: "vm-create", VM: &previous}
	pin := protocol.Command{OperationID: "pin", Kind: "vm-update", VM: &next}
	for _, command := range []protocol.Command{create, pin} {
		if err := e.save(managedJournal{Command: command, Result: protocol.Result{OperationID: command.OperationID, Status: "succeeded"}}); err != nil {
			t.Fatal(err)
		}
	}
	if confirmed, err := e.VMUpdateClusterConfirmed(pin); err != nil || confirmed {
		t.Fatalf("native success was mistaken for a cluster receipt: %t, %v", confirmed, err)
	}
	if err := e.ConfirmVMUpdateCluster(ctx, pin); err != nil {
		t.Fatal(err)
	}
	e = NewManaged(e.stateDir)
	if confirmed, err := e.VMUpdateClusterConfirmed(pin); err != nil || !confirmed {
		t.Fatalf("restart lost the exact cluster receipt: %t, %v", confirmed, err)
	}
	if err := e.ConfirmVMUpdateCluster(ctx, pin); err != nil {
		t.Fatalf("exact receipt retry was not idempotent: %v", err)
	}
	changed := pin
	changedSpec := next
	changedSpec.Name += "-changed"
	changed.VM = &changedSpec
	if confirmed, err := e.VMUpdateClusterConfirmed(changed); err == nil || confirmed {
		t.Fatalf("receipt accepted changed command: %t, %v", confirmed, err)
	}
	if err := e.ConfirmVMUpdateCluster(ctx, changed); err == nil {
		t.Fatal("receipt could be persisted for changed command")
	}
	newer := next
	newer.Revision++
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "newer", Kind: "vm-update", VM: &newer}, Result: protocol.Result{OperationID: "newer", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.ConfirmVMUpdateCluster(ctx, pin); err == nil {
		t.Fatal("stale receipt could confirm a superseded definition")
	}
}

func TestVMUpdateClusterConfirmationRejectsUnsettledNativeResults(t *testing.T) {
	for _, status := range []string{"pending", "needs_attention", "failed"} {
		t.Run(status, func(t *testing.T) {
			e := NewManaged(t.TempDir())
			spec := managedTestVM()
			spec.Revision, spec.CPU.Model, spec.CPU.VendorID = 1, "qemu64-v1", protocol.GuestCPUVendorIntel
			pin := protocol.Command{OperationID: "pin", Kind: "vm-update", VM: &spec}
			if err := e.save(managedJournal{Command: pin, Result: protocol.Result{OperationID: pin.OperationID, Status: status}}); err != nil {
				t.Fatal(err)
			}
			if confirmed, err := e.VMUpdateClusterConfirmed(pin); err == nil || confirmed {
				t.Fatalf("%s native result accepted a receipt: %t, %v", status, confirmed, err)
			}
			if err := e.ConfirmVMUpdateCluster(context.Background(), pin); err == nil {
				t.Fatalf("%s native result could be confirmed", status)
			}
		})
	}
}

func TestCurrentUpdateEvidenceWithoutPredecessorFailsClosed(t *testing.T) {
	for _, scenario := range []string{"current", "failed", "uncertain", "duplicate", "newer pending", "newer succeeded", "different spec", "deleted", "cancelled"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			e := NewManaged(dir)
			spec := managedTestVM()
			spec.Revision = 7
			cmd := protocol.Command{OperationID: "current-update", Kind: "vm-update", VM: &spec}
			write := func(name string, c protocol.Command, status string) {
				t.Helper()
				b, err := json.Marshal(map[string]any{"command": c, "result": protocol.Result{OperationID: c.OperationID, Status: status}})
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, name+".json"), b, 0600); err != nil {
					t.Fatal(err)
				}
			}
			status := "succeeded"
			switch scenario {
			case "failed":
				status = "failed"
			case "uncertain":
				status = "needs_attention"
			}
			write("current-update", cmd, status)
			want := spec
			ctx := context.Background()
			switch scenario {
			case "duplicate":
				cmd.OperationID = "duplicate"
				write("duplicate", cmd, "succeeded")
			case "newer pending", "newer succeeded":
				newer := spec
				newer.Revision++
				cmd.OperationID, cmd.VM = "newer", &newer
				status := "pending"
				if scenario == "newer succeeded" {
					status = "succeeded"
				}
				write("newer", cmd, status)
			case "different spec":
				want.Name += " edited"
			case "deleted":
				write("delete", protocol.Command{OperationID: "delete", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: spec.ID, ClusterID: spec.ClusterID, HostID: spec.HostID}}, "succeeded")
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			got, err := e.SuccessfulVMCurrentUpdateEvidence(ctx, want)
			if scenario != "current" {
				if err == nil {
					t.Fatal("unproven current definition accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.OperationID != "current-update" || got.Status != "succeeded" || got.Previous.ID != "" || !reflect.DeepEqual(got.Current, spec) {
				t.Fatalf("unexpected evidence: %+v", got)
			}
		})
	}
}

func TestManagedCreateChecksMACWithNativeInputAddresses(t *testing.T) {
	for _, input := range []struct {
		name string
		xml  string
	}{
		{"pci", `<input type="mouse" bus="virtio"><address type="pci" domain="0x0000" bus="0x00" slot="0x04" function="0x0"/></input>`},
		{"usb-hub", `<input type="tablet" bus="usb"><address type="usb" bus="0" port="1.2"/></input>`},
	} {
		for _, conflict := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/conflict=%t", input.name, conflict), func(t *testing.T) {
				lowMemoryHost(t, 16384)
				e := startEngine(t)
				v := managedTestVM()
				v.CPU.Count = 1
				// No disks or media are needed to exercise native-domain MAC admission.
				v.Disks, v.MediaID = nil, ""
				v.Boot = protocol.VMBoot{Firmware: "bios"}
				v.NICs[0].MAC = "52:54:00:11:22:33"
				mac := v.NICs[0].MAC
				if !conflict {
					mac = "52:54:00:11:22:44"
				}
				domain := fmt.Sprintf(`<domain><name>native-guest</name><uuid>87654321-4321-4321-8321-210987654321</uuid><devices><interface type="network"><mac address="%s"/></interface>%s</devices></domain>`, mac, input.xml)
				xmlPath := filepath.Join(t.TempDir(), "native.xml")
				if err := os.WriteFile(xmlPath, []byte(domain), 0600); err != nil {
					t.Fatal(err)
				}
				t.Setenv("NATIVE_DOMAIN_XML", xmlPath)
				fakeCommand(t, "virsh", `case "$3" in
net-list) printf 'default\n';;
domcapabilities) printf '%s\n' '<domainCapabilities><domain>kvm</domain><arch>x86_64</arch><os supported="yes"/></domainCapabilities>';;
list) case "$5" in --uuid) printf '87654321-4321-4321-8321-210987654321\n';; --name) printf 'native-guest\n';; *) exit 2;; esac;;
dumpxml) cat "$NATIVE_DOMAIN_XML";;
define) exit 1;;
*) exit 2;;
esac`)
				n := protocol.NetworkRegistration{ID: "n", ClusterID: v.ClusterID, HostID: v.HostID, Kind: "network", Source: "default"}
				js := []managedJournal{{Command: protocol.Command{Kind: "network-register", Network: &n}, Result: protocol.Result{Status: "succeeded"}}}
				j := managedJournal{Command: protocol.Command{OperationID: "create", Kind: "vm-create", VM: &v}, Stage: "validating"}
				err := e.create(context.Background(), &j, js)
				if conflict {
					want := "MAC address " + mac + " is already used by VM native-guest on this host"
					if err == nil || err.Error() != want || j.Stage != "validating" {
						t.Fatalf("duplicate MAC admission: error %v, stage %q; want %q before allocation", err, j.Stage, want)
					}
				} else if err == nil || !strings.Contains(err.Error(), "cannot confirm the VM's settings were saved") || j.Stage != "defining" {
					// The deliberate define refusal proves a distinct MAC passes admission
					// without pretending this fixture implements a working hypervisor.
					t.Fatalf("distinct MAC did not reach definition: error %v, stage %q", err, j.Stage)
				}
			})
		}
	}
}

// checkDriveNames fails when two drives of a definition share a name or a SATA slot. libvirt puts a
// SATA drive in the slot of the last letter of its name, whatever comes before it, and refuses a
// definition that uses a slot twice. The simulated virsh accepts one.
func checkDriveNames(t *testing.T, domain managedDomain) {
	t.Helper()
	names, slots := map[string]bool{}, map[byte]string{}
	for _, disk := range domain.Devices.Disks {
		dev := disk.Target.Dev
		if names[dev] {
			t.Fatalf("two drives are named %s", dev)
		}
		names[dev] = true
		if disk.Target.Bus != "sata" {
			continue
		}
		slot := dev[len(dev)-1]
		if slots[slot] != "" {
			t.Fatalf("SATA drives %s and %s share a slot", slots[slot], dev)
		}
		slots[slot] = dev
	}
}

// A VirtIO disk changed to SATA kept the name vda, which libvirt puts in the slot of the CD drive
// sda, so it refused the definition.
func TestDiskChangedToSATATakesAFreeSlot(t *testing.T) {
	ctx := context.Background()
	env, _, _ := newCreateEnv(t, protocol.StorageKindLocal)
	vm := createSpec(env.repoID, "off", "")
	if r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, nil); err != nil || r.Status != "succeeded" {
		t.Fatalf("create = %+v, %v", r, err)
	}
	for i, step := range []struct{ bus, want string }{{"sata", "sdc"}, {"scsi", "sdc"}, {"virtio", "vda"}, {"sata", "sdc"}} {
		vm.Revision++
		vm.Disks = slices.Clone(vm.Disks)
		vm.Disks[0].Bus = step.bus
		next := vm
		if r, err := env.engine.Execute(ctx, protocol.Command{OperationID: fmt.Sprintf("edit-%d", i), Kind: "vm-update", VM: &next}, nil); err != nil || r.Status != "succeeded" {
			t.Fatalf("change to %s = %+v, %v", step.bus, r, err)
		}
		domain, err := dumpManagedDomain(ctx, vm.ID, false)
		if err != nil {
			t.Fatal(err)
		}
		checkDriveNames(t, domain)
		var got []string
		for _, disk := range domain.Devices.Disks {
			got = append(got, disk.Target.Dev+" "+disk.Target.Bus)
		}
		if want := []string{step.want + " " + step.bus, "sda sata", "sdb sata"}; !slices.Equal(got, want) {
			t.Fatalf("drives after the change to %s = %v, want %v", step.bus, got, want)
		}
	}
}

// Every change of bus ends with drive names libvirt accepts, also on a VM an earlier version left
// with a disk named for another bus. A disk that stays on its bus keeps its name.
func TestDiskBusChangesKeepDriveNamesApart(t *testing.T) {
	type disk struct{ name, target, bus, next, want string }
	for _, tc := range []struct {
		name           string
		media, drivers string
		disks          []disk
		snapshot       bool
		refused        string
	}{
		{name: "three disks to SATA", media: "sda", drivers: "sdb", disks: []disk{
			{"a", "vda", "virtio", "sata", "sdc"}, {"b", "vdb", "virtio", "sata", "sdd"}, {"c", "vdc", "virtio", "sata", "sde"}}},
		{name: "two disks trade buses", media: "sdb", drivers: "sdc", disks: []disk{
			{"a", "vda", "virtio", "sata", "sdd"}, {"b", "sda", "sata", "virtio", "vdb"}}},
		{name: "SCSI to SATA and back", media: "sdc", drivers: "sdd", disks: []disk{
			{"a", "sda", "scsi", "sata", "sda"}, {"b", "sdb", "sata", "scsi", "sdb"}}},
		{name: "VirtIO to SCSI", media: "sda", drivers: "sdb", disks: []disk{{"a", "vda", "virtio", "scsi", "sdc"}}},
		{name: "SCSI disk still named vda", media: "sda", drivers: "sdb", disks: []disk{{"a", "vda", "scsi", "sata", "sdc"}}},
		{name: "SCSI disk named vda goes back", media: "sda", drivers: "sdb", disks: []disk{{"a", "vda", "scsi", "virtio", "vda"}}},
		{name: "VirtIO disk still named sda", media: "sdb", drivers: "sdc", disks: []disk{
			{"a", "sda", "virtio", "virtio", "sda"}, {"b", "vda", "virtio", "sata", "sdd"}}},
		{name: "SATA disk still named vdc", media: "sda", drivers: "sdb", disks: []disk{
			{"a", "vdc", "sata", "sata", "vdc"}, {"b", "sdc", "scsi", "sata", "sdd"}, {"c", "", "", "sata", "sde"}}},
		{name: "nothing changes", media: "sda", drivers: "sdb", disks: []disk{
			{"a", "vda", "scsi", "scsi", "vda"}, {"b", "sdc", "virtio", "virtio", "sdc"}, {"c", "vdd", "sata", "sata", "vdd"}}},
		{name: "snapshots keep the name", media: "sda", drivers: "sdb", snapshot: true, disks: []disk{{"a", "vda", "virtio", "scsi", "vda"}}},
		{name: "snapshots and SATA", media: "sda", drivers: "sdb", snapshot: true, disks: []disk{{"a", "vda", "virtio", "sata", ""}},
			refused: "this VM has snapshots; delete them before changing disk a to SATA"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			storage := protocol.StorageRegistration{ID: "s", Path: t.TempDir()}
			js := []managedJournal{{Command: protocol.Command{Kind: "storage-register", Storage: &storage}, Result: protocol.Result{Status: "succeeded"}}}
			was := managedTestVM()
			was.NICs, was.Disks = nil, nil
			next := was
			next.Revision++
			cur := managedJournal{Command: protocol.Command{Kind: "vm-create", VM: &was}, MediaTarget: tc.media, DriversTarget: tc.drivers}
			var want []string
			for i, d := range tc.disks {
				spec := protocol.VMDisk{StorageID: "s", Name: d.name, SizeGiB: 1, Bus: d.bus}
				if d.target != "" {
					was.Disks = append(was.Disks, spec)
					cur.Targets, cur.Disks = append(cur.Targets, d.target), append(cur.Disks, fmt.Sprintf("/vm/disk-%d.qcow2", i))
				}
				spec.Bus = d.next
				next.Disks, want = append(next.Disks, spec), append(want, d.want)
			}
			if tc.snapshot {
				js = append(js, managedJournal{Command: protocol.Command{OperationID: "point", Kind: "snapshot-create", VM: &was, Snapshot: &protocol.VMSnapshotRequest{}},
					RecoverySettled: true, RecoveryStage: "completed", RecoveryOutcome: "completed", Result: protocol.Result{Status: "succeeded"}})
			}
			layout, err := managedUpdateLayout(context.Background(), js, cur, next)
			if tc.refused != "" {
				if err == nil || err.Error() != tc.refused {
					t.Fatalf("layout = %v, %v", layout.Targets, err)
				}
				return
			}
			if err != nil || !slices.Equal(layout.Targets, want) {
				t.Fatalf("names = %v, %v; want %v", layout.Targets, err, want)
			}
			raw, err := managedDomainXML(next, nil, layout.Disks, layout.Targets, layout.MediaTarget, "", layout.DriversTarget, "", "/nvram")
			var domain managedDomain
			if err != nil || xml.Unmarshal(raw, &domain) != nil {
				t.Fatal(err)
			}
			checkDriveNames(t, domain)
		})
	}
}

// An interrupted change that an earlier version named drives for is named again when it is finished.
func TestFinishedDiskBusChangeNamesNewDisksAgain(t *testing.T) {
	ctx := context.Background()
	env, _, _ := newCreateEnv(t, protocol.StorageKindLocal)
	vm := createSpec(env.repoID, "off", "")
	if r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, nil); err != nil || r.Status != "succeeded" {
		t.Fatalf("create = %+v, %v", r, err)
	}
	j, err := env.engine.readJournal("create.json")
	if err != nil {
		t.Fatal(err)
	}
	next := vm
	next.Revision++
	next.Disks = slices.Clone(vm.Disks)
	next.Disks[0].Bus = "sata"
	data := next.Disks[0]
	data.Name, data.BootOrder = "data", 0
	next.Disks = append(next.Disks, data)
	path := filepath.Join(filepath.Dir(j.Disks[0]), "disk-1.qcow2")
	j.Command = protocol.Command{OperationID: "edit", Kind: "vm-update", VM: &next}
	j.Disks, j.Targets, j.DiskChains = append(j.Disks, path), []string{"vda", "sdc"}, append(j.DiskChains, []string{path})
	j.Stage, j.Result = "defining", protocol.Result{OperationID: "edit", Status: "needs_attention", ObservedAt: time.Now().UTC()}
	if j.Domain, err = managedDomainXML(next, nil, j.Disks, j.Targets, "sda", "", "sdb", "", "/nvram"); err != nil {
		t.Fatal(err)
	}
	if err := env.engine.save(j); err != nil {
		t.Fatal(err)
	}
	if r, err := env.engine.Execute(WithFinishUpdate(ctx, true), j.Command, nil); err != nil || r.Status != "succeeded" {
		t.Fatalf("finish = %+v, %v", r, err)
	}
	domain, err := dumpManagedDomain(ctx, vm.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	checkDriveNames(t, domain)
}

// A definition libvirt answers with an error is settled at once, so the cluster master can release
// the change and the VM can start. After a lost connection libvirt may still save the definition.
func TestRefusedDefinitionSettlesAtOnce(t *testing.T) {
	const refusal = "unsupported configuration: Found duplicate drive address"
	line := func(source, text string) string {
		return "2026-10-16 02:59:39.706+0000: 383760: error : " + source + ":170 : " + text + "\n"
	}
	for _, tc := range []struct{ name, stderr, state, status, reason string }{
		{"refused", line("virNetClientProgramDispatchError", refusal) + "error: " + refusal, "shut off", "failed", "The change was not saved. The VM keeps its previous settings. The host said: " + refusal},
		{"connection lost", line("virNetSocketReadWire", "End of file while reading data") + "error: Disconnected from qemu:///system due to end of file",
			"shut off", "needs_attention", "Core cannot confirm the VM's new settings were saved; check the VM on its host before retrying"},
		{"refused, but the VM is not as it was", line("virNetClientProgramDispatchError", refusal) + "error: " + refusal, "crashed", "needs_attention", errDefineRefused.Error() + ": virsh failed: exit status 1: error: " + refusal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			env, _, _ := newCreateEnv(t, protocol.StorageKindLocal)
			vm := createSpec(env.repoID, "off", "")
			if r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, nil); err != nil || r.Status != "succeeded" {
				t.Fatalf("create = %+v, %v", r, err)
			}
			native, err := exec.LookPath("virsh")
			if err != nil {
				t.Fatal(err)
			}
			answer := filepath.Join(t.TempDir(), "stderr")
			if err := os.WriteFile(answer, []byte(tc.stderr+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			fakeCommand(t, "virsh", `case " $* " in *' define '*) echo '`+tc.state+`' > '`+filepath.Join(env.domainDir, vm.ID+".state")+`'; cat '`+answer+`' >&2; exit 1;; *) exec '`+native+`' "$@";; esac`)
			var logged bytes.Buffer
			log.SetOutput(&logged)
			t.Cleanup(func() { log.SetOutput(os.Stderr) })
			next := vm
			next.Revision++
			next.Disks = slices.Clone(vm.Disks)
			next.Disks[0].Bus = "sata"
			r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "edit", Kind: "vm-update", VM: &next}, nil)
			if err != nil || r.Status != tc.status || r.Error != tc.reason {
				t.Fatalf("change = %+v, %v; want %s %q", r, err, tc.status, tc.reason)
			}
			lines := strings.Split(tc.stderr, "\n")
			if want := lines[len(lines)-1]; !strings.Contains(logged.String(), want) {
				t.Fatalf("the log does not hold %q: %s", want, logged.String())
			}
			if _, err := env.engine.FailedVMUpdateEvidence(ctx, vm.ID, "edit", next); (err == nil) != (tc.status == "failed") {
				t.Fatalf("evidence that releases the change: %v", err)
			}
		})
	}
}

// A Secure Boot change the host cannot make is refused before the edit starts, so the reason is
// kept and the cluster master can release the change. Left at a later stage, every edit after it
// was refused.
func TestRefusedSecureBootChangeReleasesTheVM(t *testing.T) {
	ctx := context.Background()
	env, _, _ := newCreateEnv(t, protocol.StorageKindLocal)
	vm := createSpec(env.repoID, "on", "")
	if r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, nil); err != nil || r.Status != "succeeded" {
		t.Fatalf("create = %+v, %v", r, err)
	}
	path := filepath.Join(env.domainDir, vm.ID+".xml")
	domain := readTestFile(t, path)
	file := regexp.MustCompile(`(?s)<nvram.*?</nvram>`)
	if !file.MatchString(domain) {
		t.Fatalf("no variable store in %s", domain)
	}
	volume := `<nvram type="block" format="qcow2"><source dev="` + lvmVolumePath(lvmTestVG, lvmNVRAMName(vm.ID)) + `"></source></nvram>`
	if err := os.WriteFile(path, []byte(file.ReplaceAllString(domain, volume)), 0600); err != nil {
		t.Fatal(err)
	}
	next := vm
	next.Revision++
	next.Disks = slices.Clone(vm.Disks)
	next.Disks[0].Bus, next.Boot.SecureBoot = "sata", protocol.SecureBootOff
	next.Disks = append(next.Disks, protocol.VMDisk{StorageID: env.repoID, Name: "data", SizeGiB: 1, Bus: "virtio", Thin: true, Cache: "none"})
	r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "edit", Kind: "vm-update", VM: &next}, nil)
	if err != nil || r.Status != "failed" || !strings.Contains(r.Error, "Secure Boot cannot be changed") {
		t.Fatalf("change = %+v, %v", r, err)
	}
	if _, err := env.engine.FailedVMUpdateEvidence(ctx, vm.ID, "edit", next); err != nil {
		t.Fatalf("the refused change is never released: %v", err)
	}
	if fileExists(filepath.Join(storageVMFolder(env.repoRoot, vm), "disk-1.qcow2")) {
		t.Fatal("the refused change left a new disk")
	}
}

// A failed write of the Secure Boot variables leaves the VM as it was, and the edit settles.
func TestFailedSecureBootWriteReleasesTheVM(t *testing.T) {
	ctx := context.Background()
	env, _, _ := newCreateEnv(t, protocol.StorageKindLocal)
	vm := createSpec(env.repoID, "on", "")
	if r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, nil); err != nil || r.Status != "succeeded" {
		t.Fatalf("create = %+v, %v", r, err)
	}
	fakeCommand(t, "virt-fw-vars", "echo 'no space left' >&2; exit 1")
	next := vm
	next.Revision++
	next.Boot.SecureBoot = protocol.SecureBootOff
	r, err := env.engine.Execute(ctx, protocol.Command{OperationID: "edit", Kind: "vm-update", VM: &next}, nil)
	if err != nil || r.Status != "failed" || !strings.HasSuffix(r.Error, "The host said: no space left") {
		t.Fatalf("change = %+v, %v", r, err)
	}
	if _, err := env.engine.FailedVMUpdateEvidence(ctx, vm.ID, "edit", next); err != nil {
		t.Fatalf("the failed change is never released: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(storageVMFolder(env.repoRoot, vm), ".*secure-boot-*")); len(left) != 0 {
		t.Fatalf("temporary variables left: %v", left)
	}
}
