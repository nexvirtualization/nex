// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func crossSitePolicies(t *testing.T, s *Store) {
	t.Helper()
	nightly, solo := testPolicy(), testPolicy()
	nightly.ID, nightly.ScheduleID, nightly.Name, nightly.ClusterID, nightly.VMIDs = "nightly", "sch-nightly", "Nightly", "cluster-src", []string{crossSiteLabVM, labVMB}
	solo.ID, solo.ScheduleID, solo.Name, solo.ClusterID, solo.VMIDs = "solo", "sch-solo", "Solo", "cluster-src", []string{crossSiteLabVM}
	state := clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{"nightly": nightly, "solo": solo}}
	if err := saveClusterBackupPolicies(s, state); err != nil {
		t.Fatal(err)
	}
}

func TestCrossSiteSourcePreflightSummarisesTheVM(t *testing.T) {
	l := newCrossSiteLab(t, "running")
	crossSitePolicies(t, l.src)
	answer := l.sourceAnswer()
	spec := l.host.specs[crossSiteLabVM]
	wantSHA, _ := crossSiteSpecSHA256(spec)
	if len(answer.Blockers) != 0 || !answer.Running || answer.ClusterID != "cluster-src" || answer.HostID != "src-1" || answer.SpecSHA256 != wantSHA {
		t.Fatalf("answer = %+v", answer)
	}
	if len(answer.Files) != 2 || answer.TotalBytes != 8<<20 || answer.Files[1].Layer != 1 || answer.Files[0].Kind != "disk" || answer.Files[0].Format != "qcow2" {
		t.Fatalf("files = %+v total %d", answer.Files, answer.TotalBytes)
	}
	if d := answer.Disks[0]; d.StorageID != "src-store" || d.StorageName != "Source store" || d.StorageKind != "local" || d.Bytes != 8<<20 {
		t.Fatalf("disk = %+v", d)
	}
	if n := answer.NICs[0]; n.NetworkName != "Office LAN" || n.VLAN != 10 || n.MAC != strings.ToLower(protocol.NICMAC(crossSiteLabVM, 0, spec.NICs[0])) {
		t.Fatalf("nic = %+v", n)
	}
	if got := answer.BackupPolicies; len(got) != 2 || got[0].ID != "nightly" || got[0].OnlyVM || got[1].ID != "solo" || !got[1].OnlyVM {
		t.Fatalf("policies = %+v", got)
	}
	if answer.CPUXML != labSourceCPU || answer.CoreVersion != clusterVMCoreVersion {
		t.Fatalf("cpu %q version %q", answer.CPUXML, answer.CoreVersion)
	}
}

func TestCrossSiteSourcePreflightNamesWhatBlocksTheMove(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*clusterVMRecord)
		want   string
	}{
		"an update is pending": {func(r *clusterVMRecord) { r.PendingUpdate = &clusterVMPendingUpdate{OperationID: "u"} }, "operation on the VM is still pending"},
		"physical devices": {func(r *clusterVMRecord) {
			r.Spec.Devices = []protocol.VMDevice{{Address: "0000:0a:00.0", VendorID: "10de", DeviceID: "2204"}}
		}, protocol.VMHostBoundRefusal},
		"a local move is pending": {func(r *clusterVMRecord) {
			r.PendingMigration = &clusterVMPendingMigration{OperationID: "m", TargetHostID: "x"}
		}, "being moved"},
		"the VM is still being made": {func(r *clusterVMRecord) { r.State = "defined" }, "wait until it is running or stopped"},
		"a cross-site move is under way": {func(r *clusterVMRecord) {
			r.PendingCrossSite = &clusterVMPendingCrossSite{OperationID: "other"}
		}, "being moved to another cluster"},
	} {
		t.Run(name, func(t *testing.T) {
			l := newCrossSiteLab(t, "running")
			record, _ := l.srcRecord()
			tc.change(&record)
			writeClusterVMRecord(t, l.src, record)
			answer := l.sourceAnswer()
			if len(answer.Blockers) == 0 || !strings.Contains(answer.Blockers[0], tc.want) {
				t.Fatalf("blockers = %v, want %q", answer.Blockers, tc.want)
			}
		})
	}
	l := newCrossSiteLab(t, "running")
	result := l.request(l.src, protocol.CrossSiteActionSourcePreflight, protocol.CrossSiteRequest{VMID: labVMB})
	if result.Status != "failed" || !strings.Contains(result.Error, "is not a VM of this cluster") {
		t.Fatalf("unknown VM = %+v", result)
	}
}

func TestCrossSiteSourceRefusesDevicesEvenWhenAnOlderDestinationAccepts(t *testing.T) {
	for _, tc := range []struct {
		name    string
		devices []protocol.VMDevice
		usb     []protocol.VMUSBDevice
	}{
		{name: "PCI", devices: []protocol.VMDevice{{Address: "0000:0a:00.0", VendorID: "10de", DeviceID: "2204"}}},
		{name: "USB device", usb: []protocol.VMUSBDevice{{ID: "radio", Name: "Radio", Device: &protocol.USBDeviceSelector{VendorID: "1234", ProductID: "abcd"}}}},
		{name: "USB port", usb: []protocol.VMUSBDevice{{ID: "radio", Name: "Radio", Port: &protocol.USBPortSelector{Controller: "0000:00:14.0", VendorID: "8086", DeviceID: "1234", RootHub: "usb2:00", Ports: "2"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newCrossSiteLab(t, "stopped")
			record, _ := l.srcRecord()
			record.Spec.Devices, record.Spec.USBDevices = tc.devices, tc.usb
			writeClusterVMRecord(t, l.src, record)
			source := l.sourceAnswer()
			if !slices.Contains(source.Blockers, protocol.VMHostBoundRefusal) {
				t.Fatalf("preflight did not refuse host-bound VM: %v", source.Blockers)
			}
			source.VM.Devices, source.VM.USBDevices = nil, nil
			source.Blockers = nil
			reservation := l.accept("accept-1", source)
			if reservation.Status != "succeeded" || reservation.CrossSite == nil || reservation.CrossSite.Accept == nil {
				t.Fatalf("older destination reservation = %+v", reservation)
			}
			result := l.migrate("move-1", *reservation.CrossSite.Accept)
			if result.Status != "failed" || result.Error != protocol.VMHostBoundRefusal {
				t.Fatalf("migrate = %+v", result)
			}
			if after, _ := l.srcRecord(); after.PendingCrossSite != nil || l.host.called("shutdown") != 0 || l.host.called("export") != 0 {
				t.Fatal("a refused move touched the VM")
			}
			if job, err := loadCrossSiteOutgoing(l.src, crossSiteLabVM); err != nil || job != nil {
				t.Fatalf("refused move recorded a job: %+v, %v", job, err)
			}
		})
	}
}

func TestCrossSiteDestinationPlanSuggestsStorageNetworksAndMACs(t *testing.T) {
	l := newCrossSiteLab(t, "running")
	source, plan := l.preflight(nil, nil)
	if len(plan.Blockers) != 0 || plan.ClusterID != "cluster-dst" || plan.HostID != "dst-1" || plan.TotalBytes != source.TotalBytes {
		t.Fatalf("plan = %+v", plan)
	}
	// The same kind comes first even though the shared store has more room; same name and VLAN
	// first for the network.
	if plan.StorageMap["src-store"] != "dst-local" || plan.NetworkMap["src-lan"] != "dst-lan" || plan.Disks[0].StorageID != "dst-local" || len(plan.Disks[0].Candidates) != 2 {
		t.Fatalf("mapping = %+v %+v %+v", plan.StorageMap, plan.NetworkMap, plan.Disks)
	}
	if nic := plan.NICs[0]; !nic.MACKept || nic.MAC != source.NICs[0].MAC || nic.MACCollision != "" || len(nic.Candidates) != 2 {
		t.Fatalf("nic = %+v", nic)
	}
	if len(plan.Notices) == 0 || !strings.Contains(strings.Join(plan.Notices, " "), "IP addresses") {
		t.Fatalf("notices = %v", plan.Notices)
	}
	// An override names another usable storage and network.
	_, plan = l.preflight(map[string]string{"src-store": "dst-nfs"}, map[string]string{"src-lan": "dst-dmz"})
	if len(plan.Blockers) != 0 || plan.StorageMap["src-store"] != "dst-nfs" || plan.NetworkMap["src-lan"] != "dst-dmz" {
		t.Fatalf("override plan = %+v", plan)
	}
	_, plan = l.preflight(map[string]string{"src-store": "nowhere"}, nil)
	if len(plan.Blockers) == 0 || !strings.Contains(plan.Blockers[0], "not usable on host dst-1") {
		t.Fatalf("unknown storage = %v", plan.Blockers)
	}
}

func TestCrossSiteDestinationPlanChecksMACsSpaceCPUAndIdentity(t *testing.T) {
	t.Run("a MAC another VM uses is changed", func(t *testing.T) {
		l := newCrossSiteLab(t, "running")
		source := l.sourceAnswer()
		other := *clusterVMTestSpec(labVMB, "dst-1")
		other.ClusterID, other.Name = "cluster-dst", "Existing guest"
		other.NICs = []protocol.VMNIC{{NetworkID: "dst-lan", Model: "virtio", MAC: source.NICs[0].MAC}}
		writeClusterVMRecord(t, l.dst, clusterVMRecord{ClusterID: "cluster-dst", VMID: labVMB, HostID: "dst-1", State: "stopped", Epoch: 1, Spec: other})
		plan := l.plan(source, nil, nil)
		nic := plan.NICs[0]
		if nic.MACKept || nic.MACCollision != "Existing guest" || nic.MAC == source.NICs[0].MAC || !strings.HasPrefix(nic.MAC, "52:54:00:") {
			t.Fatalf("collision verdict = %+v", nic)
		}
	})
	t.Run("no storage with room", func(t *testing.T) {
		l := newCrossSiteLab(t, "running")
		l.host.storage[0].FreeBytes, l.host.storage[1].FreeBytes = 1<<20, 2<<20
		plan := l.plan(l.sourceAnswer(), nil, nil)
		if len(plan.Blockers) == 0 || !strings.Contains(plan.Blockers[0], "has room for") {
			t.Fatalf("blockers = %v", plan.Blockers)
		}
	})
	t.Run("a host without networks", func(t *testing.T) {
		l := newCrossSiteLab(t, "running")
		l.host.hostNetworks["dst-1"] = nil
		plan := l.plan(l.sourceAnswer(), nil, nil)
		if len(plan.Blockers) == 0 || !strings.Contains(plan.Blockers[0], "has no network") {
			t.Fatalf("blockers = %v", plan.Blockers)
		}
	})
	t.Run("the processor does not provide the guest's CPU", func(t *testing.T) {
		l := newCrossSiteLab(t, "running")
		l.host.cpuVerdict = errors.New("the host lacks avx512")
		plan := l.plan(l.sourceAnswer(), nil, nil)
		if len(plan.Blockers) != 0 || !strings.Contains(strings.Join(plan.Notices, " "), "avx512") {
			t.Fatalf("plan = %+v", plan)
		}
	})
	t.Run("the VM already exists here", func(t *testing.T) {
		l := newCrossSiteLab(t, "running")
		source := l.sourceAnswer()
		existing := source.VM
		existing.ClusterID, existing.HostID = "cluster-dst", "dst-1"
		writeClusterVMRecord(t, l.dst, clusterVMRecord{ClusterID: "cluster-dst", VMID: crossSiteLabVM, HostID: "dst-1", State: "stopped", Epoch: 1, Spec: existing})
		plan := l.plan(source, nil, nil)
		if len(plan.Blockers) == 0 || !strings.Contains(plan.Blockers[0], "already exists") {
			t.Fatalf("blockers = %v", plan.Blockers)
		}
	})
	t.Run("the destination is the VM's own cluster", func(t *testing.T) {
		l := newCrossSiteLab(t, "running")
		source := l.sourceAnswer()
		source.ClusterID = "cluster-dst"
		plan := l.plan(source, nil, nil)
		if len(plan.Blockers) == 0 || !strings.Contains(plan.Blockers[0], "own cluster") {
			t.Fatalf("blockers = %v", plan.Blockers)
		}
	})
	t.Run("an unknown host", func(t *testing.T) {
		l := newCrossSiteLab(t, "running")
		source := l.sourceAnswer()
		result := l.request(l.dst, protocol.CrossSiteActionDestinationPreflight, protocol.CrossSiteRequest{DestinationHostID: "nope", Source: &source})
		if result.Status != "succeeded" || len(result.CrossSite.Destination.Blockers) == 0 {
			t.Fatalf("result = %+v", result)
		}
	})
}

func TestCrossSiteAcceptIsIdempotentAndRotatesCredentials(t *testing.T) {
	l := newCrossSiteLab(t, "running")
	first := l.mustAccept("accept-1")
	second := l.mustAccept("accept-1")
	if first.TransferID != second.TransferID || first.Control.Token == second.Control.Token || first.Receiver.Token == second.Receiver.Token {
		t.Fatalf("a retry must name the same transfer with fresh credentials: %+v %+v", first, second)
	}
	for _, token := range []string{first.Control.Token, first.Receiver.Token} {
		if strings.Contains(first.Control.Origin+first.Receiver.Origin+first.TransferID, token) {
			t.Fatal("a credential leaked into an address")
		}
	}
	var status crossSiteControlStatus
	if code, _, err := crossSiteControl(context.Background(), &first, "status", nil, &status); err != nil || code != http.StatusUnauthorized {
		t.Fatalf("the replaced credential answered %d, %v", code, err)
	}
	if code, _, err := crossSiteControl(context.Background(), &second, "status", nil, &status); err != nil || code != http.StatusOK || status.Stage != crossSiteReserved || status.Version != protocol.CrossSiteTransferVersion {
		t.Fatalf("the current credential answered %d %+v, %v", code, status, err)
	}
	in, found, err := readCrossSiteIncoming(l.dst, first.TransferID)
	if err != nil || !found || in.TokenSHA256 != crossSiteTokenSHA256(second.Control.Token) || strings.Contains(in.TokenSHA256, second.Control.Token) {
		t.Fatalf("the reservation stores %+v", in)
	}
	// The files carry the destination's own targets, rebased layer onto layer.
	if len(first.Files) != 2 || first.Files[0].Target != "/srv/dst/nex/vms/"+crossSiteLabFolder+"/disk-0.qcow2" || first.Files[0].BackingTarget != first.Files[1].Target || first.Files[1].BackingTarget != "" {
		t.Fatalf("file targets = %+v", first.Files)
	}
	// Another request ID supersedes the unused reservation instead of being blocked by it.
	third := l.mustAccept("accept-2")
	if third.TransferID == first.TransferID {
		t.Fatal("a new request must make a new transfer")
	}
	if old, _, _ := readCrossSiteIncoming(l.dst, first.TransferID); old.Stage != crossSiteCancelled {
		t.Fatalf("the superseded reservation is %s", old.Stage)
	}
}

func TestCrossSiteAcceptRefusesWhatThePreviewBlocked(t *testing.T) {
	l := newCrossSiteLab(t, "running")
	source := l.sourceAnswer()
	source.Blockers = []string{"VM Billing has a pending snapshot."}
	if result := l.accept("accept-1", source); result.Status != "failed" || !strings.Contains(result.Error, "pending snapshot") {
		t.Fatalf("accept with a blocked source = %+v", result)
	}
	l.host.storage = nil
	if result := l.accept("accept-2", l.sourceAnswer()); result.Status != "failed" || !strings.Contains(result.Error, "has room for") {
		t.Fatalf("accept without storage = %+v", result)
	}
}

// A running VM moves to another cluster: it is sealed on the source at every step, stopped, copied
// at its final sizes, committed by the destination and started there, and the source keeps a
// non-runnable copy and leaves its backup policies.
func TestCrossSiteMoveOfARunningVMCompletes(t *testing.T) {
	l := newCrossSiteLab(t, "running")
	crossSitePolicies(t, l.src)
	accept := l.mustAccept("accept-1")
	l.host.during = func(call string) {
		if call == "shutdown" || call == "export" || call == "release" {
			record, ok := l.srcRecord()
			if !ok || record.PendingCrossSite == nil || record.PendingCrossSite.OperationID != "move-1" || clusterVMMigrationBusy(record) == nil {
				t.Errorf("the VM was not sealed on the source at %s: %+v", call, record.PendingCrossSite)
			}
		}
	}
	if result := l.migrate("move-1", accept); result.Status != "running" {
		t.Fatalf("migrate = %+v", result)
	}
	if record, _ := l.srcRecord(); record.PendingCrossSite == nil || record.PendingCrossSite.TransferID != accept.TransferID || record.PendingCrossSite.DestinationClusterID != "cluster-dst" {
		t.Fatalf("the fence = %+v", record.PendingCrossSite)
	}
	job := l.run(l.src, crossSiteEnded)
	if job.Outcome != "succeeded" || job.SourceCopy != "kept" || job.Stage != protocol.CrossSiteStageCommitted || job.Error != "" {
		t.Fatalf("job = %+v", job)
	}
	if got := l.results["move-1"]; got.Status != "succeeded" {
		t.Fatalf("operation result = %+v", got)
	}
	// The destination owns the VM under its own identity: same ID and name, mapped storage and
	// network, the MAC kept.
	record, ok := l.dstRecord()
	spec := l.host.specs[crossSiteLabVM]
	if !ok || record.HostID != "dst-1" || record.ClusterID != "cluster-dst" || record.PendingMigration != nil || record.Spec.Name != "Billing" || record.Spec.ClusterID != "cluster-dst" ||
		record.Spec.Disks[0].StorageID != "dst-local" || record.Spec.NICs[0].NetworkID != "dst-lan" || record.Spec.NICs[0].MAC != strings.ToLower(protocol.NICMAC(crossSiteLabVM, 0, spec.NICs[0])) ||
		!record.Autostart || record.LastMigration == nil || record.LastMigration.OperationID != accept.TransferID || record.Layout == nil || record.Layout.DiskChains[0][1] != accept.Files[1].Target {
		t.Fatalf("destination record = %+v", record)
	}
	if l.libvirt.state("dst-1", crossSiteLabVM) != "running" || l.host.called("start") != 1 {
		t.Fatalf("the guest was not started on the destination once: %q", l.libvirt.state("dst-1", crossSiteLabVM))
	}
	// The source holds no VM any more, and nothing can bring a record back from its inventory.
	if _, ok := l.srcRecord(); ok || l.libvirt.state("src-1", crossSiteLabVM) != "absent" || !crossSiteSourceCopyKept(l.src, crossSiteLabVM) {
		t.Fatalf("source still holds the VM: record %t state %q", ok, l.libvirt.state("src-1", crossSiteLabVM))
	}
	// The copy was reserved at the sizes the stopped guest had.
	final := l.plane.reserved[len(l.plane.reserved)-1]
	if len(final) != 2 || final[0].Size != 5<<20 || final[1].Size != 5<<20 || job.Total != 10<<20 {
		t.Fatalf("final reservation = %+v total %d", final, job.Total)
	}
	sent := l.plane.sends[accept.TransferID]
	if len(sent.Files) != 2 || sent.Token == accept.Receiver.Token || sent.Files[0].Source != "/srv/src/nex/vms/"+crossSiteLabFolder+"/disk-0.qcow2" || sent.Endpoint != accept.Receiver.Origin {
		t.Fatalf("send job = %+v", sent)
	}
	// Backup policies: the VM leaves a shared policy; a policy it was alone in is paused.
	policies, err := loadClusterBackupPolicies(l.src)
	if err != nil || len(policies.Policies["nightly"].VMIDs) != 1 || policies.Policies["nightly"].VMIDs[0] != labVMB || policies.Policies["nightly"].Paused ||
		!policies.Policies["solo"].Paused || policies.Policies["nightly"].Revision != 2 {
		t.Fatalf("policies = %+v, %v", policies, err)
	}
	// What each master reports for display.
	out := ClusterVMCrossSiteReport(l.src)
	if len(out) != 1 || out[0].Direction != "outgoing" || !out[0].Committed || out[0].Cancellable || out[0].SourceCopy != "kept" || out[0].DestinationClusterID != "cluster-dst" || out[0].Stage != protocol.CrossSiteStageCommitted {
		t.Fatalf("source report = %+v", out)
	}
	if in := ClusterVMCrossSiteReport(l.dst); len(in) != 0 {
		t.Fatalf("destination report = %+v", in)
	}
	if owners, _, _, err := ClusterVMOwnerInventory(l.dst); err != nil || len(owners) != 1 || owners[0].VMID != crossSiteLabVM || owners[0].HostID != "dst-1" {
		t.Fatalf("destination owners = %+v, %v", owners, err)
	}
	if owners, _, _, err := ClusterVMOwnerInventory(l.src); err != nil || len(owners) != 0 {
		t.Fatalf("source owners = %+v, %v", owners, err)
	}
	if again := l.migrate("move-1", accept); again.Status != "succeeded" {
		t.Fatalf("a redelivered command must answer the outcome: %+v", again)
	}
}

func TestCrossSiteMoveOfAStoppedVMStartsNothingAndCarriesFirmware(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.host.uefi = true
	spec := l.host.specs[crossSiteLabVM]
	spec.Boot = protocol.VMBoot{Firmware: "uefi", Machine: "q35"}
	l.host.specs[crossSiteLabVM] = spec
	record, _ := l.srcRecord()
	record.Spec = spec
	writeClusterVMRecord(t, l.src, record)
	accept := l.mustAccept("accept-1")
	if len(accept.Files) != 3 || !strings.HasSuffix(accept.Files[2].Target, "/nvram") {
		t.Fatalf("firmware was not reserved: %+v", accept.Files)
	}
	l.migrate("move-1", accept)
	job := l.run(l.src, crossSiteEnded)
	if job.Outcome != "succeeded" || l.host.called("shutdown") != 0 || l.host.called("start") != 0 || l.host.called("install") != 1 || len(job.Artifacts) != 1 {
		t.Fatalf("job %+v shutdowns %d starts %d installs %d", job, l.host.called("shutdown"), l.host.called("start"), l.host.called("install"))
	}
	if l.libvirt.state("dst-1", crossSiteLabVM) != "shut off" {
		t.Fatalf("a VM that was stopped before the move was started: %q", l.libvirt.state("dst-1", crossSiteLabVM))
	}
}

func TestCrossSiteTPMInstallPreservesPowerIntent(t *testing.T) {
	for _, state := range []string{"running", "stopped"} {
		t.Run(state, func(t *testing.T) {
			lab := newCrossSiteLab(t, state)
			lab.host.uefi, lab.host.tpm = true, true
			spec := lab.host.specs[crossSiteLabVM]
			spec.Boot = protocol.VMBoot{Firmware: "uefi", Machine: "q35", TPM: protocol.TPM20}
			lab.host.specs[crossSiteLabVM] = spec
			record, _ := lab.srcRecord()
			record.Spec = spec
			writeClusterVMRecord(t, lab.src, record)
			lab.host.during = func(call string) {
				if call == "install" {
					if lab.libvirt.state("src-1", crossSiteLabVM) != "shut off" {
						t.Error("firmware installation preceded source shutdown")
					}
					if source, ok := lab.srcRecord(); !ok || source.PendingCrossSite == nil || clusterVMMigrationBusy(source) == nil {
						t.Error("source was not sealed during firmware installation")
					}
				}
				if call == "start" {
					source, ok := lab.srcRecord()
					if !ok || source.PendingCrossSite == nil || clusterVMMigrationBusy(source) == nil || lab.libvirt.state("src-1", crossSiteLabVM) != "shut off" {
						t.Error("destination started without a stopped, sealed source")
					}
				}
			}
			accept := lab.mustAccept("accept-1")
			if result := lab.migrate("move-1", accept); result.Status != "running" {
				t.Fatalf("migrate = %+v", result)
			}
			job := lab.run(lab.src, crossSiteEnded)
			if job.Outcome != "succeeded" || len(job.Artifacts) != 2 || job.Artifacts[0].Kind != "nvram" || job.Artifacts[1].Kind != "swtpm" {
				t.Fatalf("firmware transfer = %+v", job)
			}
			if !slices.Equal(lab.host.installed, []string{crossSiteLabVM}) || !slices.Equal(lab.host.liveInstalls, []bool{false}) {
				t.Errorf("stopped TPM state was not installed: VMs %v, live installs %v", lab.host.installed, lab.host.liveInstalls)
			}
			wasRunning := state == "running"
			wantStarts, wantState := 0, "shut off"
			if wasRunning {
				wantStarts, wantState = 1, "running"
			}
			if job.WasRunning != wasRunning || lab.host.called("start") != wantStarts || lab.libvirt.state("dst-1", crossSiteLabVM) != wantState {
				t.Fatalf("original power intent lost: WasRunning %v, starts %d, destination %q", job.WasRunning, lab.host.called("start"), lab.libvirt.state("dst-1", crossSiteLabVM))
			}
			if _, ok := lab.dstRecord(); !ok || lab.libvirt.state("src-1", crossSiteLabVM) != "absent" {
				t.Fatal("move did not leave exclusive destination ownership")
			}
			if again := lab.migrate("move-1", accept); again.Status != "succeeded" || lab.host.called("install") != 1 || lab.host.called("start") != wantStarts {
				t.Fatalf("replay repeated import or start: %+v", again)
			}
		})
	}
}

func TestCrossSiteCleanupRemovesTheSourceCopy(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	if result := l.cleanup("clean-0"); result.Status != "failed" {
		t.Fatalf("cleanup without a move = %+v", result)
	}
	l.migrate("move-1", l.mustAccept("accept-1"))
	l.run(l.src, crossSiteEnded)
	if len(l.host.removed) != 0 {
		t.Fatalf("the source copy went before the operator asked: %v", l.host.removed)
	}
	if result := l.cleanup("clean-1"); result.Status != "succeeded" {
		t.Fatalf("cleanup = %+v", result)
	}
	if len(l.host.removed) != 1 || len(l.host.removed[0]) != 2 {
		t.Fatalf("removed = %v", l.host.removed)
	}
	job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
	if job.SourceCopy != "removed" || len(ClusterVMCrossSiteReport(l.src)) != 0 {
		t.Fatalf("job = %+v report %+v", job, ClusterVMCrossSiteReport(l.src))
	}
	if result := l.cleanup("clean-2"); result.Status != "succeeded" || l.host.called("remove") != 1 {
		t.Fatalf("a repeated cleanup = %+v, removals %d", result, l.host.called("remove"))
	}
}

func TestCrossSiteReportOmitsStaleTransferRate(t *testing.T) {
	l := newCrossSiteLab(t, "running")
	accept := l.mustAccept("accept-1")
	l.plane.hold = true
	l.migrate("move-1", accept)
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
	check := func(stage string, age time.Duration, want int64) {
		t.Helper()
		_, err := updateCrossSiteOutgoing(l.src, crossSiteLabVM, func(job *crossSiteOutgoing) {
			job.Stage, job.Rate, job.LastAt = stage, 48000000, time.Now().Add(-age)
		})
		if err != nil {
			t.Fatal(err)
		}
		report := ClusterVMCrossSiteReport(l.src)
		if len(report) != 1 || report[0].BytesPerSecond != want || report[0].Bytes == 0 {
			t.Fatalf("stage %q sample age %v: want rate %d with progress, got %+v", stage, age, want, report)
		}
	}
	check(protocol.CrossSiteStageCopying, time.Second, 48000000)
	check(protocol.CrossSiteStageCopying, time.Minute, 0)
	check(protocol.CrossSiteStageCommitting, time.Second, 0)
}

func TestCrossSiteCancelBeforeCommitRestoresTheSource(t *testing.T) {
	l := newCrossSiteLab(t, "running")
	accept := l.mustAccept("accept-1")
	l.plane.hold = true
	l.migrate("move-1", accept)
	job := l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
	if job.Bytes == 0 || job.Total != 10<<20 {
		t.Fatalf("no progress reported while copying: %+v", job)
	}
	if out := ClusterVMCrossSiteReport(l.src); len(out) != 1 || !out[0].Cancellable || out[0].Committed || out[0].Bytes != job.Bytes {
		t.Fatalf("report = %+v", out)
	}
	if result := l.cancel("cancel-1"); result.Status != "running" {
		t.Fatalf("cancel = %+v", result)
	}
	results := l.tick(l.src)
	job, _ = loadCrossSiteOutgoing(l.src, crossSiteLabVM)
	if !job.Done || job.Outcome != "failed" || !strings.Contains(job.Error, "cancelled") {
		t.Fatalf("job = %+v", job)
	}
	if results["move-1"].Status != "failed" || results["cancel-1"].Status != "succeeded" {
		t.Fatalf("results = %+v", results)
	}
	record, ok := l.srcRecord()
	if !ok || record.PendingCrossSite != nil || clusterVMMigrationBusy(record) != nil || record.HostID != "src-1" {
		t.Fatalf("the source was not restored: %+v", record)
	}
	in, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID)
	if in.Stage != crossSiteCancelled || in.SettledAt.IsZero() || !contains(l.plane.aborted, accept.TransferID) {
		t.Fatalf("the destination kept the reservation: %+v aborted %v", in, l.plane.aborted)
	}
	if _, ok := l.dstRecord(); ok || len(l.host.released) != 0 {
		t.Fatal("a cancelled move left a VM on the destination or released the source")
	}
	// The destination refuses a commit that arrives after the cancel.
	var status crossSiteControlStatus
	code, message, err := crossSiteControl(context.Background(), &accept, "commit", crossSiteCommitRequest{Version: protocol.CrossSiteTransferVersion}, &status)
	if err != nil || code != http.StatusGone || !strings.Contains(message, "cancelled") {
		t.Fatalf("late commit = %d %q %v", code, message, err)
	}
	// A cancelled move may be started again.
	l.plane.hold = false
	l.migrate("move-2", l.mustAccept("accept-2"))
	if job := l.run(l.src, crossSiteEnded); job.Outcome != "succeeded" {
		t.Fatalf("the second attempt = %+v", job)
	}
}

func TestCrossSiteCancelAfterCommitIsRefused(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.migrate("move-1", l.mustAccept("accept-1"))
	l.run(l.src, crossSiteEnded)
	result := l.cancel("cancel-1")
	if result.Status != "failed" || !strings.Contains(result.Error, "already moved") {
		t.Fatalf("cancel after the destination committed = %+v", result)
	}
	if _, ok := l.dstRecord(); !ok {
		t.Fatal("the committed VM is gone")
	}
}

func TestCrossSiteLostCommitReplyIsReconciledFromTheDestination(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.dropCommitReply = true
	l.migrate("move-1", l.mustAccept("accept-1"))
	job := l.run(l.src, func(j *crossSiteOutgoing) bool { return j.CommitSent })
	if job.Done || job.Stage == protocol.CrossSiteStageCommitted {
		t.Fatalf("the source cannot know the commit happened: %+v", job)
	}
	if _, ok := l.dstRecord(); !ok {
		t.Fatal("the destination did not process the commit")
	}
	if record, ok := l.srcRecord(); !ok || record.PendingCrossSite == nil {
		t.Fatal("the source let go before the destination acknowledged")
	}
	l.dropCommitReply = false
	job = l.run(l.src, crossSiteEnded)
	if job.Outcome != "succeeded" || l.libvirt.called("dst-1:import") != 1 {
		t.Fatalf("job %+v imports %d", job, l.libvirt.called("dst-1:import"))
	}
}

func TestCrossSiteSourceMasterRestartResumesTheCopy(t *testing.T) {
	l := newCrossSiteLab(t, "running")
	accept := l.mustAccept("accept-1")
	l.plane.hold = true
	l.migrate("move-1", accept)
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
	// Core restarts: nothing is in memory but the durable record and the fence.
	restarted := &Store{dir: l.src.dir, State: l.src.State}
	l.plane.hold = false
	job := l.run(restarted, crossSiteEnded)
	if job.Outcome != "succeeded" || l.host.called("shutdown") != 1 {
		t.Fatalf("job %+v shutdowns %d", job, l.host.called("shutdown"))
	}
}

func TestCrossSiteRetriesTheCopyAndThenNeedsAttention(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.plane.fail = true
	l.migrate("move-1", l.mustAccept("accept-1"))
	job := l.run(l.src, func(j *crossSiteOutgoing) bool { return j.NeedsAttention })
	if job.SendAttempts != crossSiteSendRetries || !strings.Contains(job.Error, "link down") {
		t.Fatalf("job = %+v", job)
	}
	if record, ok := l.srcRecord(); !ok || record.PendingCrossSite == nil {
		t.Fatal("a failed copy unsealed the VM")
	}
	// The link comes back: the operator's cancel is the way out, and the copy never started anything there.
	l.plane.fail = false
	if result := l.cancel("cancel-1"); result.Status != "running" {
		t.Fatalf("cancel = %+v", result)
	}
	l.tick(l.src)
	if job, _ = loadCrossSiteOutgoing(l.src, crossSiteLabVM); !job.Done || job.Outcome != "failed" {
		t.Fatalf("job = %+v", job)
	}
}

func TestCrossSiteGuestThatDoesNotStopNeedsAttentionAndIsNeverForced(t *testing.T) {
	l := newCrossSiteLab(t, "running")
	l.host.honorShutdown = false
	l.migrate("move-1", l.mustAccept("accept-1"))
	results := l.tick(l.src)
	if results["move-1"].Status != "running" {
		t.Fatalf("results = %+v", results)
	}
	if _, err := updateCrossSiteOutgoing(l.src, crossSiteLabVM, func(j *crossSiteOutgoing) { j.StoppingSince = time.Now().Add(-time.Hour) }); err != nil {
		t.Fatal(err)
	}
	if results = l.tick(l.src); results["move-1"].Status != "needs_attention" || !strings.Contains(results["move-1"].Error, "did not shut down") {
		t.Fatalf("results = %+v", results)
	}
	if l.libvirt.state("src-1", crossSiteLabVM) != "running" || l.host.called("export") != 0 {
		t.Fatal("Core forced or copied a running guest")
	}
	if result := l.cancel("cancel-1"); result.Status != "running" {
		t.Fatalf("cancel = %+v", result)
	}
	l.tick(l.src)
	if record, ok := l.srcRecord(); !ok || record.PendingCrossSite != nil || l.libvirt.state("src-1", crossSiteLabVM) != "running" {
		t.Fatalf("cancel did not leave the guest running and unsealed: %+v", record)
	}
}

func TestCrossSiteRefusesAVMThatChangedSinceThePreview(t *testing.T) {
	l := newCrossSiteLab(t, "running")
	accept := l.mustAccept("accept-1")
	record, _ := l.srcRecord()
	record.Spec.Description = "edited after the preview"
	writeClusterVMRecord(t, l.src, record)
	result := l.migrate("move-1", accept)
	if result.Status != "failed" || !strings.Contains(result.Error, "changed after the preview") {
		t.Fatalf("migrate = %+v", result)
	}
	if after, _ := l.srcRecord(); after.PendingCrossSite != nil || l.host.called("shutdown") != 0 {
		t.Fatal("a refused move touched the VM")
	}
}

func TestCrossSiteProbesTheDestinationBeforeTouchingTheVM(t *testing.T) {
	l := newCrossSiteLab(t, "running")
	accept := l.mustAccept("accept-1")
	bad := accept
	bad.Receiver.Token = strings.Repeat("x", 43)
	if result := l.migrate("move-1", bad); result.Status != "failed" || !strings.Contains(result.Error, "VM was not touched") {
		t.Fatalf("a destination host that refuses the data token = %+v", result)
	}
	unreachable := accept
	unreachable.Control.Origin, unreachable.Members = "https://127.0.0.1:1", nil
	if result := l.migrate("move-2", unreachable); result.Status != "failed" || !strings.Contains(result.Error, "cannot be reached") {
		t.Fatalf("an unreachable destination = %+v", result)
	}
	expired := accept
	expired.ExpiresAt = time.Now().Add(-time.Minute)
	if result := l.migrate("move-3", expired); result.Status != "failed" || !strings.Contains(result.Error, "expired") {
		t.Fatalf("an expired reservation = %+v", result)
	}
	if record, _ := l.srcRecord(); record.PendingCrossSite != nil || l.host.called("shutdown") != 0 {
		t.Fatal("a refused move touched the VM")
	}
	if job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM); job != nil {
		t.Fatalf("a refused move left a job: %+v", job)
	}
}

func TestCrossSiteDestinationRefusalWaitsForTheOperator(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.libvirt.fail["dst-1:import"] = errors.New("machine type q35 is not available")
	accept := l.mustAccept("accept-1")
	l.migrate("move-1", accept)
	job := l.run(l.src, func(j *crossSiteOutgoing) bool { return j.NeedsAttention })
	if !job.Refused || !strings.Contains(job.Error, "machine type q35") {
		t.Fatalf("job = %+v", job)
	}
	if _, ok := l.dstRecord(); ok {
		t.Fatal("a refused import left a record on the destination")
	}
	imports := l.libvirt.called("dst-1:import")
	l.tick(l.src)
	if l.libvirt.called("dst-1:import") != imports {
		t.Fatal("Core kept retrying a definite refusal")
	}
	if record, ok := l.srcRecord(); !ok || record.PendingCrossSite == nil {
		t.Fatal("the source let go of a VM the destination refused")
	}
	// The destination confirms it can still be cancelled, so the operator gets the VM back.
	if result := l.cancel("cancel-1"); result.Status != "running" {
		t.Fatalf("cancel = %+v", result)
	}
	l.tick(l.src)
	if job, _ = loadCrossSiteOutgoing(l.src, crossSiteLabVM); !job.Done || job.Outcome != "failed" {
		t.Fatalf("job = %+v", job)
	}
	if record, _ := l.srcRecord(); record.PendingCrossSite != nil {
		t.Fatal("the VM stayed sealed after the destination confirmed the cancel")
	}
}

func TestCrossSiteUnreachableDestinationAfterCommitIsNeverALicenceToUnseal(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.dropCommitReply = true
	l.migrate("move-1", l.mustAccept("accept-1"))
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.CommitSent })
	l.dropCommitReply = false
	job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
	// Cancel while the destination cannot be asked: the commit may have happened.
	accept := job.Accept
	accept.Control.Origin, accept.Members = "https://127.0.0.1:1", nil
	if _, err := updateCrossSiteOutgoing(l.src, crossSiteLabVM, func(j *crossSiteOutgoing) { j.Accept = accept }); err != nil {
		t.Fatal(err)
	}
	if result := l.cancel("cancel-1"); result.Status != "running" {
		t.Fatalf("cancel = %+v", result)
	}
	results := l.tick(l.src)
	if results["move-1"].Status != "needs_attention" && results["cancel-1"].Status != "needs_attention" {
		t.Fatalf("results = %+v", results)
	}
	if record, ok := l.srcRecord(); !ok || record.PendingCrossSite == nil {
		t.Fatal("the VM was unsealed without the destination's word")
	}
}

func TestCrossSiteControlRouteAuthenticatesEveryRequest(t *testing.T) {
	l := newCrossSiteLab(t, "running")
	other := l.mustAccept("accept-other")
	accept := l.mustAccept("accept-1")
	var status crossSiteControlStatus
	for name, tampered := range map[string]func(*protocol.CrossSiteAccept){
		"no token":                 func(a *protocol.CrossSiteAccept) { a.Control.Token = "" },
		"a wrong token":            func(a *protocol.CrossSiteAccept) { a.Control.Token = strings.Repeat("z", 43) },
		"the data token":           func(a *protocol.CrossSiteAccept) { a.Control.Token = a.Receiver.Token },
		"another transfer's token": func(a *protocol.CrossSiteAccept) { a.Control.Token = other.Control.Token },
		"an unknown transfer":      func(a *protocol.CrossSiteAccept) { a.TransferID = "xs-doesnotexist" },
	} {
		a := accept
		tampered(&a)
		for _, op := range []string{"status", "files", "commit", "cancel"} {
			if code, _, err := crossSiteControl(context.Background(), &a, op, struct{}{}, &status); err != nil || code != http.StatusUnauthorized {
				t.Errorf("%s on %s answered %d, %v", name, op, code, err)
			}
		}
	}
	// Nothing was changed by the refused requests.
	if in, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID); in.Stage != crossSiteReserved {
		t.Fatalf("the reservation is %s", in.Stage)
	}
	// A pin that does not match the destination's certificate gets no connection at all. The member
	// list, which names the same host with its real pin, is left out.
	pinned := accept
	pinned.Control.PinSHA256, pinned.Members = strings.Repeat("0", 64), nil
	if _, _, err := crossSiteControl(context.Background(), &pinned, "status", nil, &status); err == nil {
		t.Fatal("a certificate other than the pinned one was trusted")
	}
}

func TestCrossSiteCommitRefusesUnknownProtocolVersions(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	var status crossSiteControlStatus
	code, message, err := crossSiteControl(context.Background(), &accept, "commit", crossSiteCommitRequest{Version: 99}, &status)
	if err != nil || code != http.StatusConflict || !strings.Contains(message, "protocol") {
		t.Fatalf("version mismatch = %d %q %v", code, message, err)
	}
}

// Expiry must recheck the reservation after a concurrent commit. Discarding it mid-import
// would delete the VM's disks.
func TestCrossSiteExpiryLeavesAReservationACommitTook(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	if _, err := updateCrossSiteIncoming(l.dst, accept.TransferID, func(r *crossSiteIncoming) error {
		r.Stage, r.ExpiresAt = crossSiteCommitting, time.Now().Add(-time.Minute)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	l.plane.reservations[accept.TransferID] = fakeCrossSiteReservation{expires: time.Now().Add(-time.Second)}
	crossSiteExpire(context.Background(), l.dst, accept.TransferID)
	ReconcileClusterCrossSiteIncoming(context.Background(), l.dst)
	if in, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID); in.Stage != crossSiteCommitting || !in.SettledAt.IsZero() || len(l.plane.aborted) != 0 {
		t.Fatalf("a committing transfer: stage %s, settled %v, aborted %v", in.Stage, in.SettledAt, l.plane.aborted)
	}
}

// Record the transfer before reserving on the target so a lost reply still leaves
// an owner that can reclaim the reservation.
func TestCrossSiteAcceptWhoseReserveAnswerIsLostDiscardsTheReservation(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.plane.loseReserve = true
	if result := l.accept("accept-1", l.sourceAnswer()); result.Status != "failed" {
		t.Fatalf("accept = %+v", result)
	}
	clusterCrossSiteMu.Lock()
	state, err := loadCrossSiteIncomingLocked(l.dst)
	clusterCrossSiteMu.Unlock()
	if err != nil || len(state.Transfers) != 1 || len(l.plane.reservations) != 0 {
		t.Fatalf("records %+v (%v), reservations left %v", state.Transfers, err, l.plane.reservations)
	}
	for id, in := range state.Transfers {
		if in.Stage != crossSiteCancelled || in.SettledAt.IsZero() || !contains(l.plane.aborted, id) {
			t.Fatalf("transfer %s: stage %s, settled %v, aborted %v", id, in.Stage, in.SettledAt, l.plane.aborted)
		}
	}
	// Retrying a cancelled request needs a fresh transfer ID because the target rejects ended IDs.
	l.plane.loseReserve = false
	accept := l.mustAccept("accept-1")
	again := l.mustAccept("accept-1")
	cancelled, _, _ := readCrossSiteIncoming(l.dst, l.plane.aborted[0])
	if accept.TransferID == l.plane.aborted[0] || again.TransferID != accept.TransferID || cancelled.Stage != crossSiteCancelled {
		t.Fatalf("retry reserved %s then %s after cancelled %s (now %s)", accept.TransferID, again.TransferID, l.plane.aborted[0], cancelled.Stage)
	}
	// After retention prunes the cancelled transfer, a promoted master must reuse the active
	// transfer on retry without discarding it.
	clusterCrossSiteMu.Lock()
	state, err = loadCrossSiteIncomingLocked(l.dst)
	if err == nil {
		delete(state.Transfers, l.plane.aborted[0])
		err = saveCrossSiteIncomingLocked(l.dst, state)
	}
	clusterCrossSiteMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	promoted := l.mustAccept("accept-1")
	active, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID)
	if promoted.TransferID != accept.TransferID || active.Stage != crossSiteReserved || len(l.plane.aborted) != 1 {
		t.Fatalf("after promotion the retry reserved %s (active %s is %s), aborted %v", promoted.TransferID, accept.TransferID, active.Stage, l.plane.aborted)
	}
}

// Retry an unacknowledged finish on commit or tick so the target releases its reservation.
func TestCrossSiteFinishIsAskedUntilTheTargetAcknowledges(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.plane.finishFails = 2
	accept := l.mustAccept("accept-1")
	l.migrate("move-1", accept)
	if job := l.run(l.src, crossSiteEnded); job.Outcome != "succeeded" {
		t.Fatalf("move = %+v", job)
	}
	if in, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID); in.Stage != crossSiteCommitted || !in.SettledAt.IsZero() || len(l.plane.finished) != 0 {
		t.Fatalf("after a refused finish: stage %s, settled %v, finished %v", in.Stage, in.SettledAt, l.plane.finished)
	}
	var status crossSiteControlStatus
	if code, _, err := crossSiteControl(context.Background(), &accept, "commit", crossSiteCommitRequest{Version: protocol.CrossSiteTransferVersion}, &status); err != nil || code != http.StatusOK || !status.Committed {
		t.Fatalf("repeated commit = %d %+v %v", code, status, err)
	}
	ReconcileClusterCrossSiteIncoming(context.Background(), l.dst)
	if in, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID); in.SettledAt.IsZero() || !slices.Equal(l.plane.finished, []string{accept.TransferID}) {
		t.Fatalf("after the tick: settled %v, finished %v", in.SettledAt, l.plane.finished)
	}
}

// Cancellation during final sizing must win. A late renewal would overwrite the cancelled
// record and leave the target reservation without an owner.
func TestCrossSiteFinalReserveAfterACancelLeavesTheCancelledRecord(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	in, _, err := readCrossSiteIncoming(l.dst, accept.TransferID)
	if err != nil {
		t.Fatal(err)
	}
	reserve := crossSiteCreateReservation
	t.Cleanup(func() { crossSiteCreateReservation = reserve })
	crossSiteCreateReservation = func(s *Store, r diskTransferReservation) (string, error) {
		if _, cancelErr := crossSiteCancelIncoming(context.Background(), l.dst, in, l.term()); cancelErr != nil {
			t.Error(cancelErr)
		}
		return reserve(s, r)
	}
	files := slices.Clone(in.SourceFiles)
	files[0].Bytes++
	if _, err = crossSiteReserveFinal(context.Background(), l.dst, in, files, l.term()); err == nil {
		t.Fatal("a renewal after the cancel was accepted")
	}
	// The cancelled record settled when the target discarded the copy, which leaves it no file list.
	if after, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID); after.Stage != crossSiteCancelled || len(after.SourceFiles) != 0 || !after.ExpiresAt.Equal(in.ExpiresAt) {
		t.Fatalf("the cancelled record was rewritten: stage %s, files %+v, expiry %v", after.Stage, after.SourceFiles, after.ExpiresAt)
	}
}

// A successor may inherit the VM before the committed transfer reaches replicas.
// Its tick must commit and request finish so the target releases the reservation.
func TestCrossSiteTickFinishesATransferWhoseVMIsRecorded(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	l.migrate("move-1", accept)
	if job := l.run(l.src, crossSiteEnded); job.Outcome != "succeeded" {
		t.Fatalf("move = %+v", job)
	}
	if _, err := updateCrossSiteIncoming(l.dst, accept.TransferID, func(r *crossSiteIncoming) error {
		r.Stage, r.SettledAt = crossSiteCommitting, time.Time{}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	l.plane.finished = nil
	ReconcileClusterCrossSiteIncoming(context.Background(), l.dst)
	if in, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID); in.Stage != crossSiteCommitted || in.SettledAt.IsZero() || !slices.Equal(l.plane.finished, []string{accept.TransferID}) {
		t.Fatalf("after the tick: stage %s, settled %v, finished %v", in.Stage, in.SettledAt, l.plane.finished)
	}
}

// When a tick completes the commit, restart the guest if it was running before the move.
func TestCrossSiteTickRecoveryStartsAGuestThatWasRunning(t *testing.T) {
	l := newCrossSiteLab(t, "running")
	accept := l.mustAccept("accept-1")
	l.migrate("move-1", accept)
	if job := l.run(l.src, crossSiteEnded); job.Outcome != "succeeded" || l.host.called("start") != 1 {
		t.Fatalf("move = %+v, starts %d", job, l.host.called("start"))
	}
	// The master stopped after recording the VM and before committing the transfer.
	if _, err := updateCrossSiteIncoming(l.dst, accept.TransferID, func(r *crossSiteIncoming) error {
		r.Stage, r.StartPending, r.StartAttempts, r.SettledAt = crossSiteCommitting, false, 0, time.Time{}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	l.libvirt.set("dst-1", crossSiteLabVM, "shut off")
	ReconcileClusterCrossSiteIncoming(context.Background(), l.dst)
	if in, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID); in.Stage != crossSiteCommitted || in.StartPending || l.host.called("start") != 2 || l.libvirt.state("dst-1", crossSiteLabVM) != "running" {
		t.Fatalf("after the tick: stage %s, start pending %v, starts %d, state %q", in.Stage, in.StartPending, l.host.called("start"), l.libvirt.state("dst-1", crossSiteLabVM))
	}
}

// The source releases the VM on committed, so wait until replicas hold the VM record.
// Until a push succeeds, commit returns 503 and status reports committing.
func TestCrossSiteCommittedReportedOnceTheVMRecordIsReplicated(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	l.migrate("move-1", accept)
	if job := l.run(l.src, crossSiteEnded); job.Outcome != "succeeded" {
		t.Fatalf("move = %+v", job)
	}
	// The import recorded the VM; the push that carries it has not been acknowledged.
	if _, err := updateCrossSiteIncoming(l.dst, accept.TransferID, func(r *crossSiteIncoming) error {
		r.Stage, r.SettledAt = crossSiteCommitting, time.Time{}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	previous := clusterPushBusyWait
	clusterPushBusyWait = 200 * time.Millisecond
	clusterReplicaMu.Lock()
	clusterReplicaPushing[l.dst.dir] = true
	clusterReplicaMu.Unlock()
	t.Cleanup(func() {
		clusterPushBusyWait = previous
		clusterReplicaMu.Lock()
		delete(clusterReplicaPushing, l.dst.dir)
		clusterReplicaMu.Unlock()
	})
	var status crossSiteControlStatus
	if code, message, err := crossSiteControl(context.Background(), &accept, "commit", crossSiteCommitRequest{Version: protocol.CrossSiteTransferVersion}, &status); err != nil || code != http.StatusServiceUnavailable {
		t.Fatalf("commit without the push = %d %q %v", code, message, err)
	}
	if code, message, err := crossSiteControl(context.Background(), &accept, "status", nil, &status); err != nil || code != http.StatusOK || status.Committed || status.Stage != crossSiteCommitting {
		t.Fatalf("status without the push = %d %q %+v %v", code, message, status, err)
	}
	clusterReplicaMu.Lock()
	delete(clusterReplicaPushing, l.dst.dir)
	clusterReplicaMu.Unlock()
	ReconcileClusterCrossSiteIncoming(context.Background(), l.dst)
	if code, message, err := crossSiteControl(context.Background(), &accept, "status", nil, &status); err != nil || code != http.StatusOK || !status.Committed {
		t.Fatalf("status after the push = %d %q %+v, %v", code, message, status, err)
	}
}

// A departed target needs no finish. A silent member still owes an acknowledgement.
func TestCrossSiteFinishSettlesForATargetThatLeftTheCluster(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.plane.finishFails = 1
	accept := l.mustAccept("accept-1")
	l.migrate("move-1", accept)
	if job := l.run(l.src, crossSiteEnded); job.Outcome != "succeeded" {
		t.Fatalf("move = %+v", job)
	}
	if in, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID); !in.SettledAt.IsZero() {
		t.Fatal("a finish the member did not acknowledge was settled")
	}
	in, err := updateCrossSiteIncoming(l.dst, accept.TransferID, func(r *crossSiteIncoming) error { r.TargetHostID = "dst-ejected"; return nil })
	if err != nil {
		t.Fatal(err)
	}
	crossSiteSettle(context.Background(), l.dst, in, "finish")
	if in, _, _ = readCrossSiteIncoming(l.dst, accept.TransferID); in.SettledAt.IsZero() || len(l.plane.finished) != 0 {
		t.Fatalf("settled %v, finished %v", in.SettledAt, l.plane.finished)
	}
}

func TestCrossSiteSealedVMRefusesEveryOtherOperation(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.plane.hold = true
	accept := l.mustAccept("accept-1")
	l.migrate("move-1", accept)
	record, _ := l.srcRecord()
	if err := clusterVMMigrationBusy(record); err == nil || !strings.Contains(err.Error(), "being moved to another cluster") {
		t.Fatalf("busy = %v", err)
	}
	for _, action := range []string{"define", "start", "reboot", "force-reboot", "wake", "media", "delete-check", "release"} {
		if !clusterVMMigrationGuarded(action) {
			t.Errorf("%s is not guarded", action)
		}
	}
	next := record.Spec
	next.Revision++
	if err := reserveClusterVMUpdate(&record, "src-1", "update-1", next); err == nil || !strings.Contains(err.Error(), "being moved to another cluster") {
		t.Fatalf("an edit of a sealed VM = %v", err)
	}
	if err := clusterVMMigrationRefusal(record, protocol.ClusterMembership{}, nil, "other-host", false); err == nil || !strings.Contains(err.Error(), "being moved to another cluster") {
		t.Fatalf("a local move of a sealed VM = %v", err)
	}
	// A second move of the same VM is refused while the first is under way.
	if result := l.migrate("move-2", accept); result.Status != "failed" || !strings.Contains(result.Error, "already being moved") {
		t.Fatalf("second move = %+v", result)
	}
	// The move guard must always allow stops.
	if clusterVMMigrationGuarded("shutdown") || clusterVMMigrationGuarded("force-stop") {
		t.Fatal("a sealed guest cannot be stopped")
	}
}

func TestCrossSiteWithoutAHostThatAnswersKeepsTheVMSealed(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.migrate("move-1", l.mustAccept("accept-1"))
	l.host.failRelease = errors.New("libvirt is busy")
	l.dropCommitReply = false
	job := l.run(l.src, func(j *crossSiteOutgoing) bool { return j.NeedsAttention })
	if job.Stage != protocol.CrossSiteStageCommitted || !strings.Contains(job.Error, "could not release") {
		t.Fatalf("job = %+v", job)
	}
	if record, ok := l.srcRecord(); !ok || record.PendingCrossSite == nil || record.PendingCrossSite.Stage != protocol.CrossSiteStageCommitted {
		t.Fatalf("the fence after the commit = %+v", record.PendingCrossSite)
	}
	if got := ClusterVMCrossSiteReport(l.src); len(got) != 1 || !got[0].Committed || !got[0].NeedsAttention || got[0].Cancellable {
		t.Fatalf("report = %+v", got)
	}
	l.host.failRelease = nil
	job = l.run(l.src, crossSiteEnded)
	if job.Outcome != "succeeded" {
		t.Fatalf("job = %+v", job)
	}
}

// stubCrossSiteHistory replaces the snapshot history rewrites with ones that need no real capture
// journals: the points keep files as the host lists them, the destination rebinding keeps the
// points' bytes, and the rehoming moves every path of the points from /vm/ to /moved/ and the
// captured disks to the storage it was asked to bind. It returns what the destination master
// asked the rehoming for.
func stubCrossSiteHistory(t *testing.T, files []vmhost.SnapshotHistoryFile) *vmhost.SnapshotRehome {
	t.Helper()
	previousFiles, previousRebind, previousRehome, previousDescriptor := clusterVMHistoryFiles, rebindClusterStorageImportHistory, clusterVMRehomeHistory, clusterVMRehomedDescriptor
	t.Cleanup(func() {
		clusterVMHistoryFiles, rebindClusterStorageImportHistory, clusterVMRehomeHistory, clusterVMRehomedDescriptor = previousFiles, previousRebind, previousRehome, previousDescriptor
	})
	var asked vmhost.SnapshotRehome
	clusterVMHistoryFiles = func(protocol.ClusterVMSnapshotHistory, []protocol.ClusterVMSnapshotHistoryBlob) ([]vmhost.SnapshotHistoryFile, []string, []string, error) {
		return files, []string{"src-store"}, nil, nil
	}
	rebindClusterStorageImportHistory = rebindForTest
	clusterVMRehomeHistory = func(history protocol.ClusterVMSnapshotHistory, items []protocol.ClusterVMSnapshotHistoryBlob, r vmhost.SnapshotRehome) (protocol.ClusterVMSnapshotHistory, []protocol.ClusterVMSnapshotHistoryBlob, map[string]protocol.VMCreateSpec, error) {
		asked = r
		data := map[string][]byte{}
		for _, item := range items {
			data[item.SHA256] = item.Data
		}
		moved := history
		moved.Points = nil
		out := slices.Clone(items)
		specs := map[string]protocol.VMCreateSpec{}
		for _, point := range history.Points {
			changed := bytes.ReplaceAll(data[point.SHA256], []byte("/vm/"), []byte("/moved/"))
			out = append(out, protocol.ClusterVMSnapshotHistoryBlob{SHA256: clusterBackupHash(changed), Data: changed})
			moved.Points = append(moved.Points, protocol.ClusterVMSnapshotHistoryItem{ID: point.ID, SHA256: clusterBackupHash(changed)})
			spec := *clusterVMTestSpec(crossSiteLabVM, "dst-1")
			spec.Disks = []protocol.VMDisk{{StorageID: r.Storage["src-store"].ID, Name: "system", SizeGiB: 8, Bus: "virtio", BootOrder: 1}}
			specs[point.ID] = spec
		}
		moved.NativeSHA256 = protocol.ClusterVMSnapshotHistoryNativeSHA256(moved.Current, moved.Points)
		return moved, out, specs, nil
	}
	clusterVMRehomedDescriptor = func(descriptor protocol.ClusterVMSnapshot, captured protocol.VMCreateSpec) (protocol.ClusterVMSnapshot, error) {
		dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(captured)
		descriptor.Dependencies = &dependencies
		return descriptor, err
	}
	return &asked
}

// crossSiteUEFITPMVM makes the lab's VM one with UEFI variables and a TPM, and a snapshot point
// whose history lists files as the host keeps them.
func crossSiteUEFITPMVM(t *testing.T, l *crossSiteLab, files []vmhost.SnapshotHistoryFile) *vmhost.SnapshotRehome {
	t.Helper()
	l.host.uefi, l.host.tpm = true, true
	spec := l.host.specs[crossSiteLabVM]
	spec.Boot = protocol.VMBoot{Firmware: "uefi", Machine: "q35", TPM: protocol.TPM20}
	l.host.specs[crossSiteLabVM] = spec
	record, _ := l.srcRecord()
	record.Spec = spec
	record.Snapshots = []protocol.ClusterVMSnapshot{labSnapshotDescriptor(t, record, "point-1")}
	bindSnapshotMediaHistoryForTest(t, l.src, &record, spec, false)
	writeClusterVMRecord(t, l.src, record)
	return stubCrossSiteHistory(t, files)
}

// A snapshot point that keeps copies of the UEFI variables and the TPM state moves with the VM: the
// copies are listed in the preview, staged by the source host in a neutral form and sent beside the
// disks, built by the destination host in the form its storage keeps them in, and the points are
// rehomed onto the paths they land on with the manifests of the built copies. The source keeps its
// copies until the operator removes the copy.
func TestCrossSiteMoveCarriesTheFirmwareCopiesOfSnapshotPoints(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	dir := "/srv/src/nex/vms/" + crossSiteLabFolder
	nvramCopy, tpmCopy := dir+"/snapshot-point-1-nvram", dir+"/snapshot-point-1-swtpm"
	l.host.extras = []vmhost.MigrationExtra{{Path: nvramCopy, Bytes: 540}, {Path: tpmCopy, Bytes: 4096, Tree: true}}
	asked := crossSiteUEFITPMVM(t, l, []vmhost.SnapshotHistoryFile{
		{Path: nvramCopy, Kind: "nvram", Point: "point-1", Source: "/old/host/nvram"},
		{Path: tpmCopy, Kind: "tpm", Tree: true, Point: "point-1", Source: "/old/host/swtpm"},
	})

	source := l.sourceAnswer()
	if len(source.Blockers) != 0 || len(source.Files) != 6 || source.SnapshotCount != 1 {
		t.Fatalf("source answer = %+v", source)
	}
	for i, want := range []string{"disk", "disk", "nvram", "swtpm", "snapshot-nvram", "snapshot-tpm"} {
		if source.Files[i].Kind != want {
			t.Fatalf("file %d is %s, want %s: %+v", i, source.Files[i].Kind, want, source.Files)
		}
	}
	if nvram, tpm := source.Files[4], source.Files[5]; nvram.Point != "point-1" || nvram.Disk != 0 || nvram.Bytes != 540 || tpm.Point != "point-1" || tpm.Bytes != 4096 {
		t.Fatalf("snapshot files = %+v %+v", nvram, tpm)
	}
	// The copies follow the disk, so the destination counts them in the room it needs.
	if want := 2*(4<<20) + 540 + 4096; source.Disks[0].Bytes != int64(want) {
		t.Fatalf("disk bytes = %d, want %d", source.Disks[0].Bytes, want)
	}

	accept := l.mustAccept("accept-1")
	if len(accept.Files) != 6 || !strings.HasSuffix(accept.Files[4].Target, "/stage/snapshot-4") || !strings.HasSuffix(accept.Files[5].Target, "/stage/snapshot-5.tar") {
		t.Fatalf("reserved files = %+v", accept.Files)
	}
	l.migrate("move-1", accept)
	job := l.run(l.src, crossSiteEnded)
	if job.Outcome != "succeeded" || job.Error != "" {
		t.Fatalf("job = %+v", job)
	}
	sent := l.plane.sends[accept.TransferID]
	if len(sent.Files) != 6 || !strings.HasSuffix(sent.Files[4].Source, "/snapshot-4") || sent.Files[4].Size != 512 || !strings.HasSuffix(sent.Files[5].Source, "/snapshot-5.tar") || sent.Files[5].Size != 2048 {
		t.Fatalf("send job = %+v", sent.Files)
	}
	target := "/srv/dst/nex/vms/" + crossSiteLabFolder
	if !slices.Equal(l.host.snapshotExports, []string{"nvram:" + nvramCopy, "tpm:" + tpmCopy}) ||
		!slices.Equal(l.host.snapshotInstalls, []string{"nvram:snapshot-4->" + target + "/snapshot-point-1-nvram", "tpm:snapshot-5->" + target + "/snapshot-point-1-swtpm"}) {
		t.Fatalf("staged %v, built %v", l.host.snapshotExports, l.host.snapshotInstalls)
	}
	if asked.Check || asked.Storage["src-store"].ID != "dst-local" || asked.Paths[dir] != target || asked.Paths[dir+"/disk-0.qcow2"] != target+"/disk-0.qcow2" ||
		len(asked.Manifests) != 2 || !asked.Manifests[target+"/snapshot-point-1-nvram"].Exists || asked.Paths[nvramCopy] != target+"/snapshot-point-1-nvram" ||
		asked.Paths["/old/host/nvram"] != target+"/nvram.fd" || asked.Paths["/old/host/swtpm"] != target+"/tpm.img" {
		t.Fatalf("rehome request = %+v", asked)
	}
	record, ok := l.dstRecord()
	if !ok || record.SnapshotHistory == nil || len(record.Snapshots) != 1 || record.Snapshots[0].Dependencies == nil || !slices.Equal(record.Snapshots[0].Dependencies.StorageIDs, []string{"dst-local"}) {
		t.Fatalf("destination record = %+v", record)
	}
	// Nothing of the source goes before the operator asks, then the copies go with the disks.
	if len(l.host.removed) != 0 || len(l.host.removedExtras) != 0 {
		t.Fatalf("the source copy went before the operator asked: %v %v", l.host.removed, l.host.removedExtras)
	}
	if result := l.cleanup("clean-1"); result.Status != "succeeded" || !slices.Equal(l.host.removedExtras, []string{nvramCopy, tpmCopy}) || len(l.host.removed) != 1 {
		t.Fatalf("cleanup = %+v removed %v %v", result, l.host.removed, l.host.removedExtras)
	}
}

// A move whose destination refused it after building the firmware copies of its snapshot points
// has the destination remove them when the move is cancelled; the source's copies stay.
func TestCrossSiteCancelRemovesTheFirmwareCopiesTheDestinationBuilt(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	dir := "/srv/src/nex/vms/" + crossSiteLabFolder
	tpmCopy := dir + "/snapshot-point-1-swtpm"
	l.host.extras = []vmhost.MigrationExtra{{Path: tpmCopy, Bytes: 4096, Tree: true}}
	crossSiteUEFITPMVM(t, l, []vmhost.SnapshotHistoryFile{{Path: tpmCopy, Kind: "tpm", Tree: true, Point: "point-1"}})
	l.libvirt.fail["dst-1:import"] = errors.New("machine type q35 is not available")
	l.migrate("move-1", l.mustAccept("accept-1"))
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.NeedsAttention })
	if len(l.host.snapshotInstalls) != 1 || len(l.host.snapshotRemoved) != 0 {
		t.Fatalf("built %v, removed %v", l.host.snapshotInstalls, l.host.snapshotRemoved)
	}
	if result := l.cancel("cancel-1"); result.Status != "running" {
		t.Fatalf("cancel = %+v", result)
	}
	l.tick(l.src)
	if !slices.Equal(l.host.snapshotRemoved, []string{"/srv/dst/nex/vms/" + crossSiteLabFolder + "/snapshot-point-1-swtpm"}) || len(l.host.removed) != 0 || len(l.host.removedExtras) != 0 {
		t.Fatalf("removed on the destination %v, on the source %v %v", l.host.snapshotRemoved, l.host.removed, l.host.removedExtras)
	}
}

// Cancellation removes the variable store and TPM container recorded in the reservation.
// Leaving them behind would block a retry on the same storage.
func TestCrossSiteCancelRemovesTheFirmwareTheDestinationInstalled(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.host.uefi, l.host.tpm = true, true
	spec := l.host.specs[crossSiteLabVM]
	spec.Boot = protocol.VMBoot{Firmware: "uefi", Machine: "q35", TPM: protocol.TPM20}
	l.host.specs[crossSiteLabVM] = spec
	record, _ := l.srcRecord()
	record.Spec = spec
	writeClusterVMRecord(t, l.src, record)
	l.libvirt.fail["dst-1:import"] = errors.New("machine type q35 is not available")
	accept := l.mustAccept("accept-1")
	l.migrate("move-1", accept)
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.NeedsAttention })
	dir := "/srv/dst/nex/vms/" + crossSiteLabFolder
	installed := []string{dir + "/nvram.fd", dir + "/tpm.img"}
	if len(l.host.firmware) != 2 || l.host.firmware[installed[0]] == "" || l.host.firmware[installed[1]] == "" {
		t.Fatalf("installed firmware %v", l.host.firmware)
	}
	if result := l.cancel("cancel-1"); result.Status != "running" {
		t.Fatalf("cancel = %+v", result)
	}
	l.tick(l.src)
	if in, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID); in.SettledAt.IsZero() || !slices.Equal(l.host.discarded, installed) || len(l.host.firmware) != 0 {
		t.Fatalf("discard: settled %v, removed %v, left %v", in.SettledAt, l.host.discarded, l.host.firmware)
	}
	if len(l.host.removed) != 0 || len(l.host.removedExtras) != 0 {
		t.Fatalf("the source copy went: %v %v", l.host.removed, l.host.removedExtras)
	}
	delete(l.libvirt.fail, "dst-1:import")
	l.migrate("move-2", l.mustAccept("accept-2"))
	if job := l.run(l.src, crossSiteEnded); job.Outcome != "succeeded" {
		t.Fatalf("the next move = %+v", job)
	}
}

// Cancellation must preserve a pre-existing store. A planned install path proves no ownership.
func TestCrossSiteCancelLeavesFirmwareTheInstallFound(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.host.uefi, l.host.tpm = true, true
	spec := l.host.specs[crossSiteLabVM]
	spec.Boot = protocol.VMBoot{Firmware: "uefi", Machine: "q35", TPM: protocol.TPM20}
	l.host.specs[crossSiteLabVM] = spec
	record, _ := l.srcRecord()
	record.Spec = spec
	writeClusterVMRecord(t, l.src, record)
	dir := "/srv/dst/nex/vms/" + crossSiteLabFolder
	found := map[string]string{dir + "/nvram.fd": "an-earlier-move", dir + "/tpm.img": "an-earlier-move"}
	maps.Copy(l.host.firmware, found)
	accept := l.mustAccept("accept-1")
	l.migrate("move-1", accept)
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.NeedsAttention })
	if result := l.cancel("cancel-1"); result.Status != "running" {
		t.Fatalf("cancel = %+v", result)
	}
	l.tick(l.src)
	l.tick(l.dst)
	if in, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID); in.SettledAt.IsZero() || !contains(l.plane.aborted, accept.TransferID) {
		t.Fatalf("discard: settled %v, aborted %v", in.SettledAt, l.plane.aborted)
	}
	if !maps.Equal(l.host.firmware, found) || len(l.host.discarded) != 0 {
		t.Fatalf("the found firmware went: left %v, removed %v", l.host.firmware, l.host.discarded)
	}
}

// A VM on shared LVM moves: its volumes are activated for the copy, sent whole into files of the
// destination's storage, and released afterwards; its variable store and TPM container on shared
// storage travel as the plain firmware files; and the source copy, volumes included, stays until
// the operator removes it.
func TestCrossSiteMoveOfAVMOnSharedLVMSendsItsVolumes(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.host.lvm, l.host.sharedFirmware = true, true
	l.host.storage = l.host.storage[:1]
	spec := l.host.specs[crossSiteLabVM]
	spec.Boot = protocol.VMBoot{Firmware: "uefi", Machine: "q35", TPM: protocol.TPM20}
	l.host.uefi, l.host.tpm = true, true
	l.host.specs[crossSiteLabVM] = spec
	record, _ := l.srcRecord()
	record.Spec = spec
	writeClusterVMRecord(t, l.src, record)

	source := l.sourceAnswer()
	if len(source.Blockers) != 0 || len(source.Files) != 4 || source.Disks[0].StorageKind != protocol.StorageKindISCSI {
		t.Fatalf("source answer = %+v", source)
	}
	accept := l.mustAccept("accept-1")
	target := "/srv/dst/nex/vms/" + crossSiteLabFolder
	if accept.Files[0].Target != target+"/disk-0.qcow2" || accept.Files[1].Target != target+"/disk-0.layer-1.qcow2" || accept.Files[0].Format != "qcow2" {
		t.Fatalf("a volume must land in a file of the destination's storage: %+v", accept.Files)
	}
	l.migrate("move-1", accept)
	job := l.run(l.src, crossSiteEnded)
	if job.Outcome != "succeeded" || job.Error != "" || len(job.Artifacts) != 2 {
		t.Fatalf("job = %+v", job)
	}
	sent := l.plane.sends[accept.TransferID]
	if len(sent.Files) != 4 || sent.Files[0].Source != "/dev/nex_vg/nex-"+crossSiteLabVM+"-disk0" || sent.Files[1].Source != "/dev/nex_vg/nex-"+crossSiteLabVM+"-snap-1" {
		t.Fatalf("send job = %+v", sent.Files)
	}
	// The volumes were readable for the copy and are given back once it is done, before the
	// source lets the VM go.
	activated, deactivated, released := -1, -1, -1
	for i, call := range l.host.calls {
		switch call {
		case "activate":
			activated = i
		case "deactivate":
			deactivated = i
		case "release":
			released = i
		}
	}
	if activated < 0 || deactivated < activated || released < deactivated || l.host.called("deactivate") != 1 {
		t.Fatalf("calls = %v", l.host.calls)
	}
	if len(l.host.removed) != 0 || len(l.host.removedExtras) != 0 {
		t.Fatalf("a volume went before the operator asked: %v %v", l.host.removed, l.host.removedExtras)
	}
	if result := l.cleanup("clean-1"); result.Status != "succeeded" {
		t.Fatalf("cleanup = %+v", result)
	}
	volume := func(name string) string { return "/dev/nex_vg/nex-" + crossSiteLabVM + "-" + name }
	if len(l.host.removed) != 1 || !slices.Equal(l.host.removed[0], []string{volume("disk0"), volume("snap-1")}) || !slices.Equal(l.host.removedExtras, []string{volume("nvram"), volume("tpm")}) {
		t.Fatalf("removed %v %v", l.host.removed, l.host.removedExtras)
	}
}

// Cancelling a copy of volumes gives them back, and the VM stays on its source.
func TestCrossSiteCancelOfAVolumeCopyReleasesTheVolumes(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.host.lvm = true
	l.host.storage = l.host.storage[:1]
	accept := l.mustAccept("accept-1")
	l.plane.hold = true
	l.migrate("move-1", accept)
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
	if l.host.called("activate") == 0 || l.host.called("deactivate") != 0 {
		t.Fatalf("calls = %v", l.host.calls)
	}
	l.cancel("cancel-1")
	l.tick(l.src)
	record, ok := l.srcRecord()
	if !ok || record.PendingCrossSite != nil || l.host.called("deactivate") != 1 || len(l.host.removed) != 0 {
		t.Fatalf("record %+v calls %v", record.PendingCrossSite, l.host.calls)
	}
}

// Firmware copies of snapshot points that lie in volumes of shared LVM move too: the source host
// stages each from its volume (reading them active), the destination builds them in the form its
// file storage keeps them in, and the history is rehomed onto the new paths with the manifests of
// the copies built there, the store the points were taken from now being the VM's own.
func TestCrossSiteMovesSnapshotFirmwareCopiesThatLieInVolumes(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.host.lvm = true
	l.host.storage = l.host.storage[:1]
	volume := func(suffix string) string { return "/dev/nex_vg/nex-" + crossSiteLabVM + "-" + suffix }
	nvramCopy, tpmCopy := volume("snap-abcdef012345-nvram"), volume("snap-abcdef012345-swtpm")
	l.host.extras = []vmhost.MigrationExtra{{Path: nvramCopy, Bytes: 4 << 20}, {Path: tpmCopy, Bytes: 16 << 20}}
	asked := crossSiteUEFITPMVM(t, l, []vmhost.SnapshotHistoryFile{
		{Path: nvramCopy, Kind: "nvram", Point: "point-1", Source: volume("nvram"), Volume: true},
		{Path: tpmCopy, Kind: "tpm", Point: "point-1", Source: volume("tpm"), Volume: true},
	})
	answer := l.sourceAnswer()
	if len(answer.Blockers) != 0 || len(answer.Files) != 6 {
		t.Fatalf("source answer = %+v", answer)
	}
	accept := l.mustAccept("accept-1")
	l.migrate("move-1", accept)
	job := l.run(l.src, crossSiteEnded)
	if job.Outcome != "succeeded" || job.Error != "" {
		t.Fatalf("job = %+v", job)
	}
	target := "/srv/dst/nex/vms/" + crossSiteLabFolder
	if !slices.Equal(l.host.snapshotExports, []string{"nvram:" + nvramCopy, "tpm:" + tpmCopy}) ||
		!slices.Equal(l.host.snapshotInstalls, []string{"nvram:snapshot-4->" + target + "/snapshot-point-1-nvram", "tpm:snapshot-5->" + target + "/snapshot-point-1-swtpm"}) {
		t.Fatalf("staged %v, built %v", l.host.snapshotExports, l.host.snapshotInstalls)
	}
	// The volumes are read active: before the first copy is staged, and not given back until the
	// disks are sent.
	activated, exported := -1, -1
	for i, call := range l.host.calls {
		if call == "activate" && activated < 0 {
			activated = i
		}
		if call == "export-snapshot" && exported < 0 {
			exported = i
		}
	}
	if activated < 0 || exported < activated {
		t.Fatalf("calls = %v", l.host.calls)
	}
	if asked.Check || len(asked.Manifests) != 2 || asked.Paths[nvramCopy] != target+"/snapshot-point-1-nvram" || asked.Paths[tpmCopy] != target+"/snapshot-point-1-swtpm" ||
		asked.Paths[volume("nvram")] != target+"/nvram.fd" || asked.Paths[volume("tpm")] != target+"/tpm.img" {
		t.Fatalf("rehome request = %+v", asked)
	}
	if result := l.cleanup("clean-1"); result.Status != "succeeded" || !slices.Equal(l.host.removedExtras, []string{nvramCopy, tpmCopy}) {
		t.Fatalf("cleanup = %+v removed %v", result, l.host.removedExtras)
	}
}

// A point whose firmware copy the destination cannot build refuses the move at the commit, with the
// VM intact on its source.
func TestCrossSiteSnapshotFirmwareThatCannotBeBuiltIsRefusedByTheDestination(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	dir := "/srv/src/nex/vms/" + crossSiteLabFolder
	nvramCopy := dir + "/snapshot-point-1-nvram"
	l.host.extras = []vmhost.MigrationExtra{{Path: nvramCopy, Bytes: 540}}
	crossSiteUEFITPMVM(t, l, []vmhost.SnapshotHistoryFile{{Path: nvramCopy, Kind: "nvram", Point: "point-1"}})
	l.host.installSnapshotFails = errors.New("no room for the copy")
	l.migrate("move-1", l.mustAccept("accept-1"))
	job := l.run(l.src, func(j *crossSiteOutgoing) bool { return j.NeedsAttention })
	if !job.Refused || !strings.Contains(job.Error, "no room for the copy") {
		t.Fatalf("job = %+v", job)
	}
	if _, ok := l.dstRecord(); ok {
		t.Fatal("a refused commit left a record on the destination")
	}
	if record, ok := l.srcRecord(); !ok || record.PendingCrossSite == nil || len(l.host.released) != 0 {
		t.Fatal("the source let go of a VM the destination refused")
	}
}

// Every abort asks the host to abandon any hold on the VM's volumes, including one whose job
// record never saw the export; for a VM on file storage nothing is held and no volume is touched.
func TestCrossSiteAbortAbandonsVolumesOnlyWhereACopyHoldsThem(t *testing.T) {
	l := newCrossSiteLab(t, "running")
	accept := l.mustAccept("accept-1")
	l.plane.hold = true
	l.migrate("move-1", accept)
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
	l.cancel("cancel-1")
	l.tick(l.src)
	if l.host.called("abandon") != 1 || l.host.called("deactivate") != 0 || l.host.called("activate") != 0 {
		t.Fatalf("calls = %v", l.host.calls)
	}
}

// Accepts of one request that arrive together share one transfer: the transfer is chosen under
// the lock that saves it, so they never make two active reservations of the same VM.
func TestCrossSiteConcurrentAcceptsOfOneRequestShareATransfer(t *testing.T) {
	l := newCrossSiteLab(t, "running")
	source := l.sourceAnswer()
	var wg sync.WaitGroup
	results := make([]protocol.ClusterResult, 4)
	for i := range results {
		wg.Add(1)
		go func() { defer wg.Done(); results[i] = l.accept("accept-1", source) }()
	}
	wg.Wait()
	clusterCrossSiteMu.Lock()
	state, err := loadCrossSiteIncomingLocked(l.dst)
	clusterCrossSiteMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	active := 0
	for _, in := range state.Transfers {
		if in.RequestID == "accept-1" && in.Stage != crossSiteCancelled {
			active++
		}
	}
	if active != 1 {
		t.Fatalf("concurrent accepts made %d active transfers: %+v", active, state.Transfers)
	}
}

// A status answer that the commit is still under way is no progress: a commit that keeps failing
// reaches needs_attention instead of having its wait reset by every status poll in between.
func TestCrossSiteCommittingStatusDoesNotResetTheContactWait(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.plane.hold = true
	accept := l.mustAccept("accept-1")
	l.migrate("move-1", accept)
	job := l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying && j.Bytes > 0 })
	l.plane.hold = false
	// The destination is mid-commit and cannot replicate, so status says committing and a commit
	// answers 503.
	if _, err := updateCrossSiteIncoming(l.dst, accept.TransferID, func(r *crossSiteIncoming) error { r.Stage = crossSiteCommitting; return nil }); err != nil {
		t.Fatal(err)
	}
	previous := clusterPushBusyWait
	clusterPushBusyWait = 50 * time.Millisecond
	clusterReplicaMu.Lock()
	clusterReplicaPushing[l.dst.dir] = true
	clusterReplicaMu.Unlock()
	t.Cleanup(func() {
		clusterPushBusyWait = previous
		clusterReplicaMu.Lock()
		delete(clusterReplicaPushing, l.dst.dir)
		clusterReplicaMu.Unlock()
	})
	lost := time.Now().UTC().Add(-time.Hour)
	updated, err := updateCrossSiteOutgoing(l.src, job.VMID, func(j *crossSiteOutgoing) { j.CommitSent, j.ContactLost = true, lost })
	if err != nil {
		t.Fatal(err)
	}
	record, _ := l.srcRecord()
	membership, _ := Membership(l.src)
	advanced, result := commitClusterCrossSite(context.Background(), l.src, membership, updated, record.Spec)
	if advanced || result.Status != "needs_attention" {
		t.Fatalf("a commit failing for an hour = %v, %+v", advanced, result)
	}
	// A destination that answers reserved is answering: the wait starts again, so a commit that
	// then fails briefly is still running, not needing the operator.
	if _, err = updateCrossSiteIncoming(l.dst, accept.TransferID, func(r *crossSiteIncoming) error { r.Stage = crossSiteReserved; return nil }); err != nil {
		t.Fatal(err)
	}
	if updated, err = updateCrossSiteOutgoing(l.src, job.VMID, func(j *crossSiteOutgoing) { j.NeedsAttention, j.Error, j.ContactLost = false, "", lost }); err != nil {
		t.Fatal(err)
	}
	if advanced, result = commitClusterCrossSite(context.Background(), l.src, membership, updated, record.Spec); advanced || result.Status != "running" {
		t.Fatalf("a commit failing just after the destination answered = %v, %+v", advanced, result)
	}
}

// Concurrent requests for the same VM can hold at most one active reservation.
func TestCrossSiteConcurrentAcceptsOfDifferentRequestsLeaveOneReservation(t *testing.T) {
	l := newCrossSiteLab(t, "running")
	source := l.sourceAnswer()
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Add(1)
		go func() { defer wg.Done(); l.accept(fmt.Sprintf("accept-%d", i), source) }()
	}
	wg.Wait()
	clusterCrossSiteMu.Lock()
	state, err := loadCrossSiteIncomingLocked(l.dst)
	clusterCrossSiteMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	active := 0
	for _, in := range state.Transfers {
		if in.Stage == crossSiteReserved || in.Stage == crossSiteCommitting {
			active++
		}
	}
	if active > 1 {
		t.Fatalf("concurrent accepts left %d active reservations", active)
	}
}

// A crash after renewal can leave the master with a stale deadline. Only the target can
// expire the copy. Until then the master records the deadline in the target's refusal.
func TestCrossSiteExpiryKeepsAReservationTheReceiverRenewed(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	renewed := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	reservation := l.plane.reservations[accept.TransferID]
	reservation.expires = renewed
	l.plane.reservations[accept.TransferID] = reservation
	if _, err := updateCrossSiteIncoming(l.dst, accept.TransferID, func(r *crossSiteIncoming) error { r.ExpiresAt = time.Now().Add(-time.Minute); return nil }); err != nil {
		t.Fatal(err)
	}
	ReconcileClusterCrossSiteIncoming(context.Background(), l.dst)
	in, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID)
	if in.Stage != crossSiteReserved || !in.ExpiresAt.Equal(renewed) || len(l.plane.aborted) != 0 {
		t.Fatalf("stage %s, expires %v (renewed %v), aborted %v", in.Stage, in.ExpiresAt, renewed, l.plane.aborted)
	}
	var status crossSiteControlStatus
	if code, _, _ := crossSiteControl(context.Background(), &accept, "status", nil, &status); code != http.StatusOK || status.Stage != crossSiteReserved {
		t.Fatalf("status = %d %+v", code, status)
	}
	reservation.expires = time.Now().Add(-time.Second)
	l.plane.reservations[accept.TransferID] = reservation
	if _, err := updateCrossSiteIncoming(l.dst, accept.TransferID, func(r *crossSiteIncoming) error { r.ExpiresAt = reservation.expires; return nil }); err != nil {
		t.Fatal(err)
	}
	ReconcileClusterCrossSiteIncoming(context.Background(), l.dst)
	ReconcileClusterCrossSiteIncoming(context.Background(), l.dst)
	if in, _, _ = readCrossSiteIncoming(l.dst, accept.TransferID); in.Stage != crossSiteCancelled || in.SettledAt.IsZero() || !slices.Equal(l.plane.aborted, []string{accept.TransferID}) {
		t.Fatalf("stage %s, settled %v, aborted %v", in.Stage, in.SettledAt, l.plane.aborted)
	}
}

// A crash after the target aborted an expired reservation and before this master recorded it repeats
// the request, which finds no reservation and settles.
func TestCrossSiteExpiryRepeatedAfterTheReceiverAbortedSettles(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	if err := l.plane.abort(l.dst, accept.TransferID); err != nil {
		t.Fatal(err)
	}
	if _, err := updateCrossSiteIncoming(l.dst, accept.TransferID, func(r *crossSiteIncoming) error { r.ExpiresAt = time.Now().Add(-time.Minute); return nil }); err != nil {
		t.Fatal(err)
	}
	ReconcileClusterCrossSiteIncoming(context.Background(), l.dst)
	if in, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID); in.Stage != crossSiteCancelled || in.SettledAt.IsZero() {
		t.Fatalf("stage %s, settled %v", in.Stage, in.SettledAt)
	}
}

// After a possible commit, only confirmed cancellation unseals the source. Replicas keep
// that confirmation across master changes for crossSiteRetention. After expiry the VM stays sealed.
func TestCrossSiteCancelAfterCommitSentUnsealsOnASettledRecord(t *testing.T) {
	for _, pruned := range []bool{false, true} {
		l := newCrossSiteLab(t, "stopped")
		l.plane.hold = true
		accept := l.mustAccept("accept-1")
		l.migrate("move-1", accept)
		l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
		if _, err := updateCrossSiteOutgoing(l.src, crossSiteLabVM, func(j *crossSiteOutgoing) { j.CommitSent = true }); err != nil {
			t.Fatal(err)
		}
		in, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID)
		if _, err := crossSiteCancelIncoming(context.Background(), l.dst, in, l.term()); err != nil {
			t.Fatal(err)
		}
		if pruned {
			if _, err := updateCrossSiteIncoming(l.dst, accept.TransferID, func(r *crossSiteIncoming) error {
				r.SettledAt = time.Now().Add(-crossSiteRetention - time.Hour)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			ReconcileClusterCrossSiteIncoming(context.Background(), l.dst)
		}
		// The destination master changes: the successor holds only the replica.
		payload := crossSitePayload(t, l.dst)
		putIncomingFile(t, l.dst, nil)
		restoreCrossSiteReplica(t, l.dst, payload)
		l.cancel("cancel-1")
		l.tick(l.src)
		job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
		record, _ := l.srcRecord()
		if unsealed := job.Done && job.Outcome == "failed" && record.PendingCrossSite == nil; unsealed == pruned || pruned && !job.NeedsAttention {
			t.Fatalf("pruned %v: job %+v, seal %+v", pruned, job, record.PendingCrossSite)
		}
	}
}

// A former destination master has stale records. All control calls must return 503 without writes.
func TestCrossSiteControlAnswersOnlyOnTheMaster(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(l.dst)
	if err == nil {
		state.Membership.MasterHostID = "dst-2"
		err = saveClusterPeer(l.dst, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	before := incomingFile(t, l.dst)
	var status crossSiteControlStatus
	for _, op := range []string{"status", "cancel"} {
		if code, message, err := crossSiteControl(context.Background(), &accept, op, nil, &status); err != nil || code != http.StatusServiceUnavailable {
			t.Fatalf("%s on a demoted host = %d %q %v", op, code, message, err)
		}
	}
	if after := incomingFile(t, l.dst); string(after) != string(before) || len(l.plane.aborted) != 0 {
		t.Fatalf("a demoted host changed its records or discarded: aborted %v", l.plane.aborted)
	}
}

// Replicate cancellation before confirming it so a successor cannot resume a transfer
// the source has released.
func TestCrossSiteCancelAnswersOnlyOnceReplicated(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	previous := clusterPushBusyWait
	clusterPushBusyWait = 200 * time.Millisecond
	clusterReplicaMu.Lock()
	clusterReplicaPushing[l.dst.dir] = true
	clusterReplicaMu.Unlock()
	t.Cleanup(func() {
		clusterPushBusyWait = previous
		clusterReplicaMu.Lock()
		delete(clusterReplicaPushing, l.dst.dir)
		clusterReplicaMu.Unlock()
	})
	var status crossSiteControlStatus
	if code, message, err := crossSiteControl(context.Background(), &accept, "cancel", nil, &status); err != nil || code != http.StatusServiceUnavailable || len(l.plane.aborted) != 0 {
		t.Fatalf("cancel without the push = %d %q %v, aborted %v", code, message, err, l.plane.aborted)
	}
	clusterReplicaMu.Lock()
	delete(clusterReplicaPushing, l.dst.dir)
	clusterReplicaMu.Unlock()
	if code, message, err := crossSiteControl(context.Background(), &accept, "cancel", nil, &status); err != nil || code != http.StatusOK || status.Stage != crossSiteCancelled || !contains(l.plane.aborted, accept.TransferID) {
		t.Fatalf("cancel after the push = %d %q %+v %v, aborted %v", code, message, status, err, l.plane.aborted)
	}
}

type abandonCountingHost struct {
	crossSiteHost
	abandoned *atomic.Int32
}

func (h abandonCountingHost) abandon(context.Context, *Store, protocol.VMCreateSpec) error {
	h.abandoned.Add(1)
	return nil
}

func (abandonCountingHost) discardExport(*Store, string) error { return nil }

// A draining sender can still read the volumes. Keep the hold across abort timeouts
// until an abort observes the sender exit.
func TestCrossSiteAbortKeepsTheVolumeHoldWhileTheSenderDrains(t *testing.T) {
	const id = "xs-hold"
	l, _, release := stuckDiskTransferSender(t, id)
	var abandoned atomic.Int32
	native := crossSiteNative
	crossSiteNative = abandonCountingHost{crossSiteHost: native, abandoned: &abandoned}
	t.Cleanup(func() { crossSiteNative = native })
	step := crossSiteStep{Step: "abort", OperationID: "move-1", VMID: crossSiteLabVM, TransferID: id, Spec: &protocol.VMCreateSpec{ID: crossSiteLabVM}}
	if _, err := crossSiteStepLocal(shortAbortContext(t), l.sender, step); err == nil || abandoned.Load() != 0 {
		t.Fatalf("abort beside the draining sender = %v, hold ended %d times", err, abandoned.Load())
	}
	release()
	if _, err := crossSiteStepLocal(context.Background(), l.sender, step); err != nil || abandoned.Load() != 1 {
		t.Fatalf("abort after the sender exited = %v, hold ended %d times", err, abandoned.Load())
	}
}

// Write the final record outside the registry lock so other aborts can proceed.
// Keep the sender registered through the write so a concurrent abort can remove the record.
func TestDiskTransferStalledFinalWriteBlocksNoOtherAbort(t *testing.T) {
	const id = "xs-final"
	l, _, release := stuckDiskTransferSender(t, id)
	settle := diskTransferSettle
	entered, held := make(chan struct{}), make(chan struct{})
	var once sync.Once
	diskTransferSettle = func(d *diskTransferSender, s *Store, aborted bool, err error) {
		if d.job.TransferID != id {
			settle(d, s, aborted, err)
			return
		}
		once.Do(func() {
			close(entered)
			<-held
		})
		settle(d, s, aborted, err)
	}
	t.Cleanup(func() { diskTransferSettle = settle })
	unhold := sync.OnceFunc(func() { close(held) })
	t.Cleanup(unhold)
	release()
	<-entered
	requirePromptAbort(t, l.sender, "xs-other")
	final := make(chan error, 1)
	go func() { final <- abortDiskTransferSend(context.Background(), l.sender, id) }()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		diskTransferSenders.Lock()
		d := diskTransferSenders.m[diskTransferKey(l.sender, id)]
		aborted := d != nil && d.aborted
		diskTransferSenders.Unlock()
		if d == nil {
			t.Fatal("the sender left the registry before its record was settled")
		}
		if aborted {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the abort did not reach the sender")
		}
	}
	unhold()
	if err := <-final; err != nil {
		t.Fatal(err)
	}
	diskTransferSenders.Lock()
	_, registered := diskTransferSenders.m[diskTransferKey(l.sender, id)]
	diskTransferSenders.Unlock()
	if _, err := os.Stat(diskTransferSendPath(l.sender, id)); registered || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("after the aborted sender exited: registered %v, record %v", registered, err)
	}
}

// stallDiskTransferHook stalls the first call that wants to until release, then lets every call
// through, and reports through entered when the stall began.
func stallDiskTransferHook(t *testing.T) (stall func() bool, entered <-chan struct{}, release func()) {
	t.Helper()
	in, held := make(chan struct{}), make(chan struct{})
	var once sync.Once
	stall = func() bool {
		stalled := false
		once.Do(func() {
			close(in)
			<-held
			stalled = true
		})
		return stalled
	}
	release = sync.OnceFunc(func() { close(held) })
	t.Cleanup(release)
	return stall, in, release
}

func requirePromptAbort(t *testing.T, s *Store, id string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	answer := make(chan error, 1)
	go func() { answer <- abortDiskTransferSend(ctx, s, id) }()
	select {
	case err := <-answer:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("another transfer's abort waited on the stalled I/O")
	}
}

// With no sender, hold the transfer ID during record removal to block a restart.
// Release the registry lock so unrelated aborts can proceed.
func TestDiskTransferStalledRecordRemovalBlocksNoOtherAbort(t *testing.T) {
	const id = "xs-removing"
	l := newDiskTransferLab(t, nil)
	source, _ := l.source("disk.img", 3000)
	files := []diskTransferFile{{Index: 0, Source: source, Target: l.target("disk.img"), Size: 3000, Format: "raw"}}
	job := l.job(id, l.reserve(id, files), files)
	if err := mkdirDiskTransferState(l.sender, diskTransferRoot(l.sender)); err != nil {
		t.Fatal(err)
	}
	if err := writeDiskTransferJSON(diskTransferSendPath(l.sender, id), diskTransferSendRecord{Job: job, Progress: diskTransferProgress{State: "failed", Retryable: true}}); err != nil {
		t.Fatal(err)
	}
	stall, entered, release := stallDiskTransferHook(t)
	settle := diskTransferSettle
	diskTransferSettle = func(d *diskTransferSender, s *Store, aborted bool, err error) {
		if d.job.TransferID == id {
			stall()
		}
		settle(d, s, aborted, err)
	}
	t.Cleanup(func() { diskTransferSettle = settle })
	go func() { _ = abortDiskTransferSend(context.Background(), l.sender, id) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the record was not removed as a sender's exit")
	}
	requirePromptAbort(t, l.sender, "xs-other")
	if err := startDiskTransferSend(l.sender, job); err == nil {
		t.Fatal("a start was admitted while the abort removed the record")
	}
	release()
	if err := abortDiskTransferSend(context.Background(), l.sender, id); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(diskTransferSendPath(l.sender, id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("record after the abort: %v", err)
	}
}

// Hold only the transfer ID during directory sync so other aborts can proceed.
// An abort of this transfer takes effect when sync returns.
func TestDiskTransferStalledStartSyncBlocksNoOtherAbort(t *testing.T) {
	const id = "xs-starting"
	l := newDiskTransferLab(t, nil)
	source, _ := l.source("disk.img", 3000)
	files := []diskTransferFile{{Index: 0, Source: source, Target: l.target("disk.img"), Size: 3000, Format: "raw"}}
	job := l.job(id, l.reserve(id, files), files)
	stall, entered, release := stallDiskTransferHook(t)
	sync := diskTransferSyncDir
	diskTransferSyncDir = func(dir string) error {
		stall()
		return sync(dir)
	}
	t.Cleanup(func() { diskTransferSyncDir = sync })
	started := make(chan error, 1)
	go func() { started <- startDiskTransferSend(l.sender, job) }()
	<-entered
	requirePromptAbort(t, l.sender, "xs-other")
	if err := abortDiskTransferSend(shortAbortContext(t), l.sender, id); err == nil {
		t.Fatal("the abort answered while the start was still syncing")
	}
	release()
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	if err := abortDiskTransferSend(context.Background(), l.sender, id); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(diskTransferSendPath(l.sender, id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("record after the aborted start: %v", err)
	}
}

// After failover to a stale replica, a receipt or pending import blocks discard of the
// imported disks. Even if only the target's import mark survives, it must refuse discard.
func TestCrossSiteAbandonedDiscardNeverTakesAnImport(t *testing.T) {
	for _, evidence := range []string{"receipt", "pending import", "target mark"} {
		t.Run(evidence, func(t *testing.T) {
			l := newCrossSiteLab(t, "stopped")
			older := crossSitePayload(t, l.dst)
			l.plane.finishFails = 1000
			accept := l.mustAccept("accept-1")
			id := accept.TransferID
			lineage := crossSitePayload(t, l.dst)
			otherTerm(l, lineage, func() {
				l.migrate("move-1", accept)
				if job := l.run(l.src, crossSiteEnded); job.Outcome != "succeeded" {
					t.Fatalf("move = %+v", job)
				}
			})
			if !l.plane.imported(id) {
				t.Fatal("the import did not mark the target's reservation")
			}
			record, _ := l.dstRecord()
			switch evidence {
			case "pending import":
				record.LastMigration = &clusterVMMigrationOutcome{OperationID: "move-later", Status: "succeeded"}
				record.PendingMigration = &clusterVMPendingMigration{OperationID: id, TargetHostID: "dst-1", Stage: clusterVMMigrateImport, Next: record.Spec}
			case "target mark":
				record.LastMigration = &clusterVMMigrationOutcome{OperationID: "move-later", Status: "succeeded"}
			}
			writeClusterVMRecord(t, l.dst, record)
			if evidence != "target mark" {
				_ = l.plane.markImport(l.dst, id, l.plane.importing[id], false)
			}
			restoreCrossSiteReplica(t, l.dst, older)
			ReconcileClusterCrossSiteIncoming(context.Background(), l.dst)
			ReconcileClusterCrossSiteIncoming(context.Background(), l.dst)
			in, _, _ := readCrossSiteIncoming(l.dst, id)
			if contains(l.plane.aborted, id) || !in.Abandoned || !in.SettledAt.IsZero() {
				t.Fatalf("aborted %v, abandoned %v, settled %v", l.plane.aborted, in.Abandoned, in.SettledAt)
			}
		})
	}
}

// A lost commit reply and handback from a stale replica can leave an imported VM marked
// reserved. Skip expiry and return 409 to cancel with commit_sent so the source commits
// instead of unsealing a second copy.
func TestCrossSiteAdoptedReservedRecordKeepsTheImportItsVMRecordNames(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	id := accept.TransferID
	lineage := crossSitePayload(t, l.dst)
	l.dropCommitReply = true
	l.migrate("move-1", accept)
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.CommitSent })
	l.dropCommitReply = false
	restoreCrossSiteReplica(t, l.dst, otherTerm(l, lineage, func() {}))
	in, err := updateCrossSiteIncoming(l.dst, id, func(r *crossSiteIncoming) error { r.ExpiresAt = time.Now().Add(-time.Minute); return nil })
	if err != nil || in.Stage != crossSiteReserved {
		t.Fatalf("adopted record %s, %v", in.Stage, err)
	}
	l.plane.mu.Lock()
	expired := l.plane.reservations[id]
	expired.expires = time.Now().Add(-time.Minute)
	l.plane.reservations[id] = expired
	l.plane.mu.Unlock()
	ReconcileClusterCrossSiteIncoming(context.Background(), l.dst)
	if contains(l.plane.aborted, id) {
		t.Fatal("expiry discarded a transfer the VM record names")
	}
	if result := l.cancel("cancel-1"); result.Status != "running" {
		t.Fatalf("cancel = %+v", result)
	}
	if job := l.run(l.src, crossSiteEnded); job.Outcome != "succeeded" || contains(l.plane.aborted, id) {
		t.Fatalf("move = %+v, aborted %v", job, l.plane.aborted)
	}
	if _, ok := l.dstRecord(); !ok {
		t.Fatal("the destination lost the VM")
	}
}

// A stale replica can outlive the target's ended mark. Files and accept retries may only
// renew an existing reservation. If it's gone, the next retry needs a new transfer.
func TestCrossSiteRenewalNeverRemakesAReservationTheTargetEnded(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	id := accept.TransferID
	in, _, _ := readCrossSiteIncoming(l.dst, id)
	l.plane.mu.Lock()
	delete(l.plane.reservations, id)
	reserved := len(l.plane.reserved)
	l.plane.mu.Unlock()
	var reply crossSiteFilesReply
	if code, message, err := crossSiteControl(context.Background(), &accept, "files", crossSiteFilesRequest{Files: in.SourceFiles}, &reply); err != nil || code != http.StatusGone {
		t.Fatalf("files = %d %q %v", code, message, err)
	}
	if retry := l.accept("accept-1", l.sourceAnswer()); retry.Status != "failed" {
		t.Fatalf("accept retry = %+v", retry)
	}
	if len(l.plane.reserved) != reserved || !l.plane.valid(id).IsZero() {
		t.Fatalf("reservations made %d (were %d), transfer valid until %v", len(l.plane.reserved), reserved, l.plane.valid(id))
	}
	if next := l.mustAccept("accept-1"); next.TransferID == id {
		t.Fatalf("the next accept reused transfer %s", id)
	}
}

// Even a copying job from an older replica may have sent a commit. Set commit_sent on
// adoption so cancellation keeps the VM sealed if the destination is silent.
func TestCrossSiteAdoptedJobAtAnyStageWaitsForTheDestination(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.plane.hold = true
	l.migrate("move-1", l.mustAccept("accept-1"))
	copying := *l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
	restoreCrossSiteReplica(t, l.src, crossSiteReplicated{Jobs: []*crossSiteOutgoing{&copying}})
	if _, err := updateCrossSiteOutgoing(l.src, crossSiteLabVM, func(j *crossSiteOutgoing) {
		j.Accept.Control.Origin, j.Accept.Members = "https://127.0.0.1:1", nil
	}); err != nil {
		t.Fatal(err)
	}
	if result := l.cancel("cancel-1"); result.Status == "succeeded" {
		t.Fatalf("cancel = %+v", result)
	}
	l.tick(l.src)
	job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
	if record, ok := l.srcRecord(); job == nil || job.Done || !job.CommitSent || !ok || record.PendingCrossSite == nil {
		t.Fatalf("job = %+v, sealed %v", job, ok && record.PendingCrossSite != nil)
	}
}

// Commit, cancel and files must recheck admission after waiting across a term change.
// A commit for an abandoned record returns 410 before contacting the target.
func TestCrossSiteControlRequestsActOnlyInTheTermThatAdmittedThem(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	id := accept.TransferID
	in, _, _ := readCrossSiteIncoming(l.dst, id)
	term := l.term()
	if _, err := crossSiteCancelIncoming(context.Background(), l.dst, in, term-1); err == nil {
		t.Fatal("a cancel admitted in an earlier term was carried out")
	}
	if _, err := crossSiteReserveFinal(context.Background(), l.dst, in, in.SourceFiles, term-1); err == nil {
		t.Fatal("files admitted in an earlier term were reserved")
	}
	// A commit waiting behind another commit while the term changes, and then while the record is
	// abandoned, answers for the change when it resumes, and the target sees nothing of it. The change
	// is made once the route admitted the commit in its term.
	admitted := make(chan struct{}, 1)
	crossSiteControlAdmitted = func(op string) {
		if op == "commit" {
			admitted <- struct{}{}
		}
	}
	t.Cleanup(func() { crossSiteControlAdmitted = func(string) {} })
	waitingCommit := func(change func(), wantCode int, wantMessage string) {
		t.Helper()
		calls, reserved := targetCalls(l), len(l.plane.reserved)
		crossSiteCommitMu.Lock()
		unlock := sync.OnceFunc(crossSiteCommitMu.Unlock)
		defer unlock()
		type answer struct {
			code    int
			message string
		}
		answered := make(chan answer, 1)
		go func() {
			var status crossSiteControlStatus
			code, message, _ := crossSiteControl(context.Background(), &accept, "commit", crossSiteCommitRequest{Version: protocol.CrossSiteTransferVersion}, &status)
			answered <- answer{code, message}
		}()
		deadline := time.After(time.Minute)
		select {
		case <-admitted:
		case got := <-answered:
			t.Fatalf("commit answered %d %q before the route admitted it", got.code, got.message)
		case <-deadline:
			t.Fatal("the route did not admit the commit")
		}
		change()
		unlock()
		select {
		case got := <-answered:
			if got.code != wantCode || got.message != wantMessage {
				t.Fatalf("commit answered %d %q, want %d %q", got.code, got.message, wantCode, wantMessage)
			}
		case <-deadline:
			t.Fatal("the commit did not answer")
		}
		if targetCalls(l) != calls || len(l.plane.reserved) != reserved || l.plane.imported(id) || l.plane.ended(id) {
			t.Fatalf("the target saw the commit: calls %d (were %d), reservations %d, marked %v", targetCalls(l), calls, len(l.plane.reserved), l.plane.imported(id))
		}
	}
	waitingCommit(func() { nextTerm(t, l.dst) }, http.StatusServiceUnavailable, "this cluster's membership changed while the request was handled; ask again")
	if _, err := crossSiteCancelIncoming(context.Background(), l.dst, in, term); err == nil {
		t.Fatal("a cancel admitted before the term changed was carried out")
	}
	term = l.term()
	waitingCommit(func() { restoreCrossSiteIncoming(t, l.dst) }, http.StatusGone, crossSiteAbandonedText(in))
	if _, err := crossSiteCancelIncoming(context.Background(), l.dst, in, term); err == nil {
		t.Fatal("a cancel admitted before the abandonment was carried out")
	}
	reserved := len(l.plane.reserved)
	if _, err := crossSiteReserveFinal(context.Background(), l.dst, in, in.SourceFiles, term); err == nil || len(l.plane.reserved) != reserved {
		t.Fatalf("files admitted before the abandonment = %v, reservations %d (were %d)", err, len(l.plane.reserved), reserved)
	}
	if after, _, _ := readCrossSiteIncoming(l.dst, id); after.Stage != crossSiteReserved || !after.Abandoned || contains(l.plane.aborted, id) {
		t.Fatalf("record %s abandoned %v, aborted %v", after.Stage, after.Abandoned, l.plane.aborted)
	}
}

// targetCalls is how many native calls the lab's hosts made.
func targetCalls(l *crossSiteLab) int {
	l.host.mu.Lock()
	defer l.host.mu.Unlock()
	return len(l.host.calls)
}

// Like files and commit, cancel needs an extended peer write deadline so the reply
// can reach the source after a slow push and discard.
func TestCrossSiteSlowCancelIsAnswered(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	server := httptest.NewUnstartedServer(ClusterPeerHandler(l.dst))
	config, err := ClusterPeerTLSConfig(l.dst)
	if err != nil {
		t.Fatal(err)
	}
	server.TLS, server.Config.WriteTimeout = config, 100*time.Millisecond
	server.StartTLS()
	t.Cleanup(server.Close)
	abort := crossSiteAbortTransfer
	setAgentSeam(t, &crossSiteAbortTransfer, func(ctx context.Context, s *Store, id string) error {
		time.Sleep(150 * time.Millisecond)
		return abort(ctx, s, id)
	})
	accept.Control.Origin, accept.Members = server.URL, nil
	var status crossSiteControlStatus
	if code, message, err := crossSiteControl(context.Background(), &accept, "cancel", nil, &status); err != nil || code != http.StatusOK || status.Stage != crossSiteCancelled {
		t.Fatalf("cancel = %d %q %+v %v", code, message, status, err)
	}
}

// Bound each status probe and rotate the fallback so a hung host cannot starve the master.
// Try distinct pins even when they share an origin.
func TestCrossSiteFallbackReachesTheMasterPastHungHosts(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	master := accept.Members[0]
	hang := func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }
	hung := []protocol.CrossSiteMember{pinnedListener(t, "dst-7", hang), pinnedListener(t, "dst-8", hang), pinnedListener(t, "dst-9", hang)}
	setAgentSeam(t, &crossSiteFind, 200*time.Millisecond)
	setAgentSeam(t, &crossSiteProbe, 60*time.Millisecond)
	reached := false
	for range len(hung) + 1 {
		a := accept
		a.Control.Origin, a.Control.PinSHA256 = hung[0].Origin, hung[0].PinSHA256
		a.Members = append(slices.Clone(hung), master)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		var status crossSiteControlStatus
		code, _, err := crossSiteControl(ctx, &a, "status", nil, &status)
		cancel()
		if reached = err == nil && code == http.StatusOK && a.Control.Origin == master.Origin; reached {
			break
		}
	}
	if !reached {
		t.Fatal("the master was never reached past the hung hosts")
	}
	a := accept
	a.Control.PinSHA256, a.Members = strings.Repeat("0", 64), []protocol.CrossSiteMember{master}
	var status crossSiteControlStatus
	if code, message, err := crossSiteControl(context.Background(), &a, "status", nil, &status); err != nil || code != http.StatusOK {
		t.Fatalf("the master listed with its pin at an origin already asked = %d %q %v", code, message, err)
	}
}

// Certificate pins are case-insensitive hexadecimal.
func TestCrossSiteUpperCasePinMatches(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	accept.Control.PinSHA256, accept.Members = strings.ToUpper(accept.Control.PinSHA256), nil
	var status crossSiteControlStatus
	if code, message, err := crossSiteControl(context.Background(), &accept, "status", nil, &status); err != nil || code != http.StatusOK {
		t.Fatalf("status = %d %q %v", code, message, err)
	}
}

// A definitive 410 during copy stops the sender and leaves the VM sealed for the operator.
// Cancellation can unseal it because no commit was sent.
func TestCrossSiteCopyStopsOnADestinationThatLostTheTransfer(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.plane.hold = true
	l.migrate("move-1", l.mustAccept("accept-1"))
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
	setAgentSeam(t, &crossSiteMembersEvery, 0)
	restoreCrossSiteIncoming(t, l.dst)
	l.tick(l.src)
	job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
	if record, ok := l.srcRecord(); job == nil || !job.Refused || !job.NeedsAttention || job.Done || !ok || record.PendingCrossSite == nil {
		t.Fatalf("job = %+v", job)
	}
	// The sender stops on the 410; the VM stays sealed.
	if !contains(l.plane.aborted, job.Accept.TransferID) {
		t.Fatal("the copy went on sending after the destination's 410")
	}
	l.cancel("cancel-1")
	l.tick(l.src)
	if record, ok := l.srcRecord(); !ok || record.PendingCrossSite != nil {
		t.Fatal("the operator's cancel did not unseal the VM")
	}
}

// Keep only reply data in settled records because replicas retain them for 30 days.
// Reject an oversized accept before saving it.
func TestCrossSiteSettledRecordsAreCompactAndAcceptsNeedRoom(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	var status crossSiteControlStatus
	if code, message, err := crossSiteControl(context.Background(), &accept, "cancel", nil, &status); err != nil || code != http.StatusOK {
		t.Fatalf("cancel = %d %q %v", code, message, err)
	}
	in, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID)
	raw, err := crossSiteReplicaPayload(l.dst)
	if err != nil {
		t.Fatal(err)
	}
	if in.SettledAt.IsZero() || in.Spec.ID != "" || in.Files != nil || in.SourceFiles != nil || in.StorageMap != nil || in.NetworkMap != nil || strings.Contains(string(raw), `"spec"`) || strings.Contains(string(raw), `"files"`) {
		t.Fatalf("settled record = %+v, replicated %s", in, raw)
	}
	if code, _, err := crossSiteControl(context.Background(), &accept, "status", nil, &status); err != nil || code != http.StatusOK || status.Stage != crossSiteCancelled {
		t.Fatalf("status of the settled record = %d %+v %v", code, status, err)
	}

	// A second ready member gives the replica a body to size; a record already fills it.
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(l.dst)
	if err == nil {
		membership := &peer.Membership
		membership.Members = append(membership.Members, protocol.ClusterMember{HostID: "dst-2", CertificateSHA256: strings.Repeat("b", 64),
			Generation: membership.Generation, Status: "ready", ObservedAt: time.Now().UTC(), PeerOrigin: "https://127.0.0.1:1"})
		err = saveClusterPeer(l.dst, peer)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	clusterCrossSiteMu.Lock()
	state, err := loadCrossSiteIncomingLocked(l.dst)
	if err == nil {
		state.Transfers["xs-full"] = crossSiteIncoming{TransferID: "xs-full", VMID: "44444444-4444-4444-8444-444444444444", Stage: crossSiteCancelled, SettledAt: time.Now().UTC(),
			StorageMap: map[string]string{"filler": strings.Repeat("a", protocol.ClusterReplicaLimit)}}
		err = saveCrossSiteIncomingLocked(l.dst, state)
	}
	clusterCrossSiteMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	result := l.accept("accept-2", l.sourceAnswer())
	clusterCrossSiteMu.Lock()
	state, _ = loadCrossSiteIncomingLocked(l.dst)
	clusterCrossSiteMu.Unlock()
	saved := slices.ContainsFunc(slices.Collect(maps.Values(state.Transfers)), func(r crossSiteIncoming) bool { return r.RequestID == "accept-2" })
	if result.Status != "failed" || !strings.Contains(result.Error, "no room") || saved {
		t.Fatalf("accept = %+v, saved %v", result, saved)
	}
}

// A late reply may update routing only for the same move and must never overwrite the token.
func TestCrossSiteLateRefreshSavesOnlyTheSameMovesRouting(t *testing.T) {
	f := newFollowLab(t, "stopped")
	f.start()
	f.demote(f.b)
	stale := f.job()
	if _, err := updateCrossSiteOutgoing(f.src, crossSiteLabVM, func(j *crossSiteOutgoing) { j.OperationID = "move-2" }); err != nil {
		t.Fatal(err)
	}
	var status crossSiteControlStatus
	_, _, _ = crossSiteAsk(context.Background(), f.src, stale, "status", nil, &status)
	if job := f.job(); job.Accept.Control.Origin != f.dstURL {
		t.Fatalf("another move's routing was rewritten: %+v", job.Accept.Control)
	}
	kept := "kept-" + strings.Repeat("k", 40)
	if _, err := updateCrossSiteOutgoing(f.src, crossSiteLabVM, func(j *crossSiteOutgoing) {
		j.OperationID, j.Accept.Control.Token = stale.OperationID, kept
	}); err != nil {
		t.Fatal(err)
	}
	_, _, _ = crossSiteAsk(context.Background(), f.src, stale, "status", nil, &status)
	if job := f.job(); job.Accept.Control.Origin != f.b.Origin || job.Accept.Control.Token != kept {
		t.Fatalf("the same move's routing = %+v", job.Accept.Control)
	}
}

// nextTerm moves the destination master into a new membership generation, as a master change that
// hands the cluster back does.
func nextTerm(t *testing.T, s *Store) {
	t.Helper()
	editPeerState(t, s, func(peer *clusterPeerState) {
		peer.Membership.Generation++
		for i := range peer.Membership.Members {
			peer.Membership.Members[i].Generation = peer.Membership.Generation
		}
	})
}

// Replicate an import-related discard refusal and report it for attention. Cancellation
// returns 503 even on a silent retry until the target confirms discard.
func TestCrossSiteImportRefusalOutlivesRetries(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	id := accept.TransferID
	if err := l.plane.markImport(l.dst, id, "attempt-1", true); err != nil {
		t.Fatal(err)
	}
	var status crossSiteControlStatus
	if code, message, err := crossSiteControl(context.Background(), &accept, "cancel", nil, &status); err != nil || code != http.StatusServiceUnavailable {
		t.Fatalf("cancel refused by the target = %d %q %v", code, message, err)
	}
	in, _, _ := readCrossSiteIncoming(l.dst, id)
	replicated := crossSitePayload(t, l.dst)
	if in.Stage != crossSiteCancelled || !in.ImportRefused || len(replicated.Incoming) != 1 || !replicated.Incoming[0].ImportRefused {
		t.Fatalf("record %+v, replicated %+v", in, replicated.Incoming)
	}
	report := ClusterVMCrossSiteReport(l.dst)
	if !slices.ContainsFunc(report, func(r protocol.ClusterVMCrossSite) bool { return r.TransferID == id && r.NeedsAttention }) {
		t.Fatalf("report = %+v", report)
	}
	abort := crossSiteAbortTransfer
	crossSiteAbortTransfer = func(context.Context, *Store, string) error { return errCrossSiteHostUnreachable }
	code, message, err := crossSiteControl(context.Background(), &accept, "cancel", nil, &status)
	crossSiteAbortTransfer = abort
	if err != nil || code != http.StatusServiceUnavailable {
		t.Fatalf("cancel retried while the target does not answer = %d %q %v", code, message, err)
	}
	_ = l.plane.markImport(l.dst, id, "attempt-1", false)
	if code, message, err := crossSiteControl(context.Background(), &accept, "cancel", nil, &status); err != nil || code != http.StatusOK || status.Stage != crossSiteCancelled {
		t.Fatalf("cancel once the target discarded = %d %q %v", code, message, err)
	}
	if in, _, _ = readCrossSiteIncoming(l.dst, id); in.SettledAt.IsZero() {
		t.Fatal("the discarded transfer was not settled")
	}
}

// If a master change abandons the commit during marking, send neither import nor undo.
// Undo could clear a mark the successor needs.
func TestCrossSiteCommitStopsWhenItsRecordIsAbandoned(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	id := accept.TransferID
	mark := crossSiteMarkImport
	crossSiteMarkImport = func(s *Store, transfer, attempt string, begun bool) error {
		err := mark(s, transfer, attempt, begun)
		if begun {
			restoreCrossSiteIncoming(t, l.dst)
		}
		return err
	}
	t.Cleanup(func() { crossSiteMarkImport = mark })
	l.migrate("move-1", accept)
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.CommitSent })
	if in, _, _ := readCrossSiteIncoming(l.dst, id); crossSiteRecorded(l.dst, in) || l.libvirt.state("dst-1", crossSiteLabVM) != "absent" {
		t.Fatalf("the commit imported the VM after its record was abandoned (guest %q)", l.libvirt.state("dst-1", crossSiteLabVM))
	}
	if !l.plane.imported(id) {
		t.Fatal("the abandoned commit undid the import mark")
	}
}

// A missing reservation needs a 410 directing the source to cancel and restart.
// The source would retry a 503 indefinitely.
func TestCrossSiteFilesOnAnEndedReservationIsGone(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	in, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID)
	l.plane.mu.Lock()
	delete(l.plane.reservations, accept.TransferID)
	l.plane.mu.Unlock()
	var reply crossSiteFilesReply
	code, message, err := crossSiteControl(context.Background(), &accept, "files", crossSiteFilesRequest{Files: in.SourceFiles}, &reply)
	if err != nil || code != http.StatusGone || !strings.Contains(message, "cancel the move") {
		t.Fatalf("files = %d %q %v", code, message, err)
	}
}

// A stalled accept blocks only its own VM. Skip queued requests whose callers gave up.
func TestCrossSiteStalledReserveHoldsOnlyItsVM(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	source := l.sourceAnswer()
	other := source
	other.VM.ID, other.VM.Name = "44444444-4444-4444-8444-444444444444", "Payroll"
	other.VM.Folder = strings.ReplaceAll(other.VM.Folder, crossSiteLabVM, other.VM.ID)
	stalled, release := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	reserve := crossSiteCreateReservation
	crossSiteCreateReservation = func(s *Store, r diskTransferReservation) (string, error) {
		if first.CompareAndSwap(false, true) {
			close(stalled)
			<-release
		}
		return reserve(s, r)
	}
	t.Cleanup(func() { crossSiteCreateReservation = reserve })
	stalledAccept := make(chan protocol.ClusterResult, 1)
	go func() { stalledAccept <- l.accept("accept-1", source) }()
	<-stalled
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	answered := make(chan protocol.ClusterResult, 1)
	go func() { answered <- l.accept("accept-other", other) }()
	select {
	case result := <-answered:
		if result.Status != "succeeded" {
			t.Fatalf("accept of another VM = %+v", result)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("an accept of another VM waited for the stalled target")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	retry := ExecuteClusterCrossSiteRequest(ctx, l.dst, protocol.ClusterRequest{RequestID: "accept-1", ClusterID: "cluster-dst", HostID: "dst-1", Action: protocol.CrossSiteActionAccept,
		CrossSite: &protocol.CrossSiteRequest{DestinationHostID: "dst-1", Source: &source}})
	cancel()
	close(release)
	<-stalledAccept
	if retry.Status != "failed" {
		t.Fatalf("a queued accept whose caller gave up = %+v", retry)
	}
}

// Count a retry as a replacement so it fits even when there's no room for a new transfer.
func TestCrossSiteAcceptRoomCountsTheUpsert(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	in, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID)
	addReadyMember(t, l.dst, "dst-2")
	fresh := in
	fresh.TransferID = "xs-another"
	fill, largest := replicaFiller(t, l.dst)
	fill(largest(fresh) + 512)
	if incomingFits(t, l.dst, fresh) || !incomingFits(t, l.dst, in) {
		t.Fatalf("at the edge: a new record fits %v, the retry fits %v", incomingFits(t, l.dst, fresh), incomingFits(t, l.dst, in))
	}
}

// If the master changes after the probe, follow the 503 to the new master within
// the same commit or cancel call.
func TestCrossSiteHandoverAfterTheProbeFollowsTheHint(t *testing.T) {
	f := newFollowLab(t, "stopped")
	accept := f.mustAccept("accept-1")
	f.demote(f.b)
	former := f.demoted.Load()
	f.demoted.Store(nil)
	// A answers the probe as master and the request as the member it became.
	a := pinnedListener(t, "dst-a", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			ClusterPeerHandler(f.dst).ServeHTTP(w, r)
			return
		}
		ClusterPeerHandler(former).ServeHTTP(w, r)
	})
	accept.Control.Origin, accept.Control.PinSHA256, accept.Members = a.Origin, a.PinSHA256, nil
	var status crossSiteControlStatus
	if code, message, err := crossSiteControl(context.Background(), &accept, "cancel", nil, &status); err != nil || code != http.StatusOK || status.Stage != crossSiteCancelled {
		t.Fatalf("cancel = %d %q %v", code, message, err)
	}
	if accept.Control.Origin != f.b.Origin || f.bAsked.Load() == 0 {
		t.Fatalf("control %+v, B asked %d times", accept.Control, f.bAsked.Load())
	}
}

// Rotate fallback hosts per transfer so alternating requests cannot strand one transfer
// at the same hung host.
func TestCrossSiteFallbackRotatesPerTransfer(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	master := accept.Members[0]
	hang := func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }
	hung := []protocol.CrossSiteMember{pinnedListener(t, "dst-7", hang), pinnedListener(t, "dst-8", hang)}
	previousFind, previousProbe := crossSiteFind, crossSiteProbe
	crossSiteFind, crossSiteProbe = 900*time.Millisecond, 500*time.Millisecond
	t.Cleanup(func() { crossSiteFind, crossSiteProbe = previousFind, previousProbe })
	reached := map[string]bool{}
	for range 2 {
		for _, transfer := range []string{accept.TransferID, "xs-taking-turns"} {
			a := accept
			a.TransferID = transfer
			a.Control.Origin, a.Control.PinSHA256 = hung[0].Origin, hung[0].PinSHA256
			a.Members = []protocol.CrossSiteMember{hung[1], master}
			_, _, err := crossSiteControl(context.Background(), &a, "status", nil, nil)
			reached[transfer] = reached[transfer] || err == nil && a.Control.Origin == master.Origin
		}
	}
	if !reached[accept.TransferID] || !reached["xs-taking-turns"] {
		t.Fatalf("reached the master: %v", reached)
	}
}

// Ignore late refusals after the VM changes jobs or the source master's term ends.
func TestCrossSiteLateRefusalRefusesOnlyTheSameMove(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.plane.hold = true
	l.migrate("move-1", l.mustAccept("accept-1"))
	stale := *l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
	membership, err := Membership(l.src)
	if err != nil {
		t.Fatal(err)
	}
	refused := func() bool {
		job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
		return job.Refused || job.NeedsAttention
	}
	if _, err = updateCrossSiteOutgoing(l.src, crossSiteLabVM, func(j *crossSiteOutgoing) { j.OperationID = "move-2" }); err != nil {
		t.Fatal(err)
	}
	job := stale
	crossSiteControlOutcome(l.src, &job, membership.Generation, http.StatusGone, "lost", nil)
	if refused() {
		t.Fatal("a late refusal refused another move")
	}
	if _, err = updateCrossSiteOutgoing(l.src, crossSiteLabVM, func(j *crossSiteOutgoing) { j.OperationID = stale.OperationID }); err != nil {
		t.Fatal(err)
	}
	job = stale
	crossSiteControlOutcome(l.src, &job, membership.Generation-1, http.StatusGone, "lost", nil)
	if refused() {
		t.Fatal("a refusal asked in an earlier source term was recorded")
	}
	job = stale
	crossSiteControlOutcome(l.src, &job, membership.Generation, http.StatusGone, "lost", nil)
	if !refused() || !job.Refused {
		t.Fatal("the same move's refusal was not recorded")
	}
}

// Replicate undo before sending it. After a lost reply, the next commit must finish undo
// and use a fresh attempt ID so a delayed undo cannot clear the new import mark.
func TestCrossSiteLateUndoNeverClearsAResumedImport(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	id := accept.TransferID
	mark := crossSiteMarkImport
	var marks, undos atomic.Int32
	var late func() error
	lateErr, marked := errors.New("the late undo was not sent"), ""
	crossSiteMarkImport = func(s *Store, transfer, attempt string, begun bool) error {
		switch {
		case begun && marks.Add(1) == 1:
			// The first import's answer is lost, so the commit undoes it.
			_ = mark(s, transfer, attempt, true)
			return errCrossSiteHostUnreachable
		case begun:
			err := mark(s, transfer, attempt, true)
			lateErr = late()
			l.plane.mu.Lock()
			marked = l.plane.importing[transfer]
			l.plane.mu.Unlock()
			return err
		case undos.Add(1) == 1:
			// The undo's answer is lost, and the undo itself arrives later.
			late = func() error { return mark(s, transfer, attempt, false) }
			return errCrossSiteHostUnreachable
		}
		return mark(s, transfer, attempt, begun)
	}
	t.Cleanup(func() { crossSiteMarkImport = mark })
	l.migrate("move-1", accept)
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.CommitSent })
	first, _, _ := readCrossSiteIncoming(l.dst, id)
	replicated := slices.ContainsFunc(crossSitePayload(t, l.dst).Incoming, func(r crossSiteIncoming) bool { return r.TransferID == id && r.ImportUndoing })
	if first.Stage != crossSiteCommitting || first.ImportAttempt == "" || !first.ImportUndoing || !replicated {
		t.Fatalf("record after the lost undo: %s attempt %q undoing %v, replicated %v", first.Stage, first.ImportAttempt, first.ImportUndoing, replicated)
	}
	l.run(l.src, func(j *crossSiteOutgoing) bool {
		return j.Stage == protocol.CrossSiteStageCommitted || j.Done || j.NeedsAttention
	})
	if lateErr == nil || marked == "" || marked == first.ImportAttempt {
		t.Fatalf("late undo = %v, marked %q (first attempt %q)", lateErr, marked, first.ImportAttempt)
	}
	if in, _, _ := readCrossSiteIncoming(l.dst, id); in.Stage != crossSiteCommitted || in.ImportUndoing || in.ImportAttempt != marked {
		t.Fatalf("record after the commit: %s attempt %q undoing %v", in.Stage, in.ImportAttempt, in.ImportUndoing)
	}
}

// freezeAuthority freezes s's cluster authority for a master change (frozen), or thaws it.
func freezeAuthority(t *testing.T, s *Store, frozen bool) {
	t.Helper()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	peer, err := loadClusterPeer(s)
	if err == nil {
		peer.Transfer = nil
		if frozen {
			peer.Transfer = &clusterTransferRecord{Frozen: true}
		}
		err = saveClusterPeer(s, peer)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// Guard both the 410 and sender abort against a change of move. Save both or retry
// the refresh on the next pass. Apply the same guard when clearing an acknowledged abort.
func TestCrossSiteRefusalAndSenderAbortAreSavedTogether(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.plane.hold = true
	l.migrate("move-1", l.mustAccept("accept-1"))
	job := l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
	setAgentSeam(t, &crossSiteMembersEvery, time.Hour)
	crossSiteMembersAsked.Delete(job.Accept.TransferID)
	restoreCrossSiteIncoming(t, l.dst)
	freezeAuthority(t, l.src, true)
	l.tick(l.src)
	job, _ = loadCrossSiteOutgoing(l.src, crossSiteLabVM)
	if _, asked := crossSiteMembersAsked.Load(job.Accept.TransferID); job.Refused || job.AbortSend || asked {
		t.Fatalf("after the refused save: refused %v, abort %v, refresh waits %v", job.Refused, job.AbortSend, asked)
	}
	freezeAuthority(t, l.src, false)
	abort := crossSiteAbortTransfer
	crossSiteAbortTransfer = func(ctx context.Context, s *Store, id string) error {
		if s == l.src {
			return errors.New("the host restarted")
		}
		return abort(ctx, s, id)
	}
	t.Cleanup(func() { crossSiteAbortTransfer = abort })
	l.tick(l.src)
	if job, _ = loadCrossSiteOutgoing(l.src, crossSiteLabVM); !job.Refused || !job.AbortSend {
		t.Fatalf("after the refresh asked again: refused %v, abort %v", job.Refused, job.AbortSend)
	}
	// The source master changes term while the owner host aborts: the acknowledgement is not saved.
	crossSiteAbortTransfer = func(ctx context.Context, s *Store, id string) error {
		if s == l.src {
			nextTerm(t, l.src)
		}
		return abort(ctx, s, id)
	}
	l.tick(l.src)
	if job, _ = loadCrossSiteOutgoing(l.src, crossSiteLabVM); !job.AbortSend || !contains(l.plane.aborted, job.Accept.TransferID) {
		t.Fatalf("after an abort acknowledged in another term: abort %v, aborted %v", job.AbortSend, l.plane.aborted)
	}
}

// Retry the sender abort on every pass. Cancellation must wait for the owner's acknowledgement.
func TestCrossSiteCancelWaitsForTheSenderAbort(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.plane.hold = true
	l.migrate("move-1", l.mustAccept("accept-1"))
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
	setAgentSeam(t, &crossSiteMembersEvery, 0)
	restoreCrossSiteIncoming(t, l.dst)
	abort := crossSiteAbortTransfer
	var silent atomic.Bool
	silent.Store(true)
	crossSiteAbortTransfer = func(ctx context.Context, s *Store, id string) error {
		if s == l.src && silent.Load() {
			return errCrossSiteHostUnreachable
		}
		return abort(ctx, s, id)
	}
	t.Cleanup(func() { crossSiteAbortTransfer = abort })
	l.tick(l.src)
	l.cancel("cancel-1")
	l.tick(l.src)
	job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
	if record, ok := l.srcRecord(); job.Done || !job.AbortSend || !ok || record.PendingCrossSite == nil {
		t.Fatalf("cancel while the owner does not answer: done %v, abort %v, sealed %v", job.Done, job.AbortSend, ok && record.PendingCrossSite != nil)
	}
	silent.Store(false)
	job = l.run(l.src, crossSiteEnded)
	if record, ok := l.srcRecord(); job.Outcome != "failed" || job.AbortSend || !ok || record.PendingCrossSite != nil || !contains(l.plane.aborted, job.Accept.TransferID) {
		t.Fatalf("after the acknowledged abort: %+v, sealed %v", job, ok && record.PendingCrossSite != nil)
	}
}

// A failed preflight must release the fallback cursor created by the status probe.
func TestCrossSiteFailedPreflightKeepsNoFallbackCursor(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	silent := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }
	accept.Members = append(accept.Members, pinnedListener(t, "dst-x", silent), pinnedListener(t, "dst-y", silent))
	accept.Receiver.Origin = "https://127.0.0.1:1"
	if result := l.migrate("move-1", accept); result.Status != "failed" || !strings.Contains(result.Error, "cannot be reached") {
		t.Fatalf("migrate = %+v", result)
	}
	if _, kept := crossSiteFallback.Load(accept.TransferID); kept {
		t.Fatal("the failed preflight kept a fallback cursor")
	}
}

// After a lost 409, retry a completed rollback with a fresh import attempt.
// Repeating the abort would require the fence the rollback already released.
func TestCrossSiteCompletedUndoLetsTheNextCommitImport(t *testing.T) {
	for _, successor := range []bool{false, true} {
		t.Run(map[bool]string{false: "same master", true: "successor adopts after the fence release"}[successor], func(t *testing.T) {
			l := newCrossSiteLab(t, "stopped")
			accept := l.mustAccept("accept-1")
			id := accept.TransferID
			mark := crossSiteMarkImport
			var marks atomic.Int32
			crossSiteMarkImport = func(s *Store, transfer, attempt string, begun bool) error {
				if begun && marks.Add(1) == 1 {
					return errors.New("the host refused the import")
				}
				return mark(s, transfer, attempt, begun)
			}
			t.Cleanup(func() { crossSiteMarkImport = mark })
			l.dropCommitReply = true
			l.migrate("move-1", accept)
			l.run(l.src, func(j *crossSiteOutgoing) bool { return j.CommitSent })
			l.dropCommitReply = false
			if successor {
				// A successor takes the records from the replica the undo left; the VM records carry on.
				replica := crossSitePayload(t, l.dst)
				putIncomingFile(t, l.dst, nil)
				restoreCrossSiteReplica(t, l.dst, replica)
			}
			first, _, _ := readCrossSiteIncoming(l.dst, id)
			if _, fenced := l.dstRecord(); first.ImportUndoing || first.ImportAttempt != "" || fenced {
				t.Fatalf("after the completed undo: attempt %q undoing %v, fenced %v", first.ImportAttempt, first.ImportUndoing, fenced)
			}
			job := l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Done || j.NeedsAttention })
			if job.Outcome != "succeeded" || marks.Load() != 2 {
				t.Fatalf("move = %+v after %d marks", job, marks.Load())
			}
		})
	}
}

// Even if saving the 410 and abort_send failed, cancellation must wait for the owner's
// acknowledgement before unsealing a VM whose copy may still be sending.
func TestCrossSiteCancelAbortsTheSenderWithoutAbortSend(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.plane.hold = true
	l.migrate("move-1", l.mustAccept("accept-1"))
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
	setAgentSeam(t, &crossSiteMembersEvery, 0)
	restoreCrossSiteIncoming(t, l.dst)
	freezeAuthority(t, l.src, true)
	l.tick(l.src)
	freezeAuthority(t, l.src, false)
	if job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM); job.Refused || job.AbortSend {
		t.Fatalf("after the refused save: refused %v, abort %v", job.Refused, job.AbortSend)
	}
	abort := crossSiteAbortTransfer
	var silent atomic.Bool
	silent.Store(true)
	crossSiteAbortTransfer = func(ctx context.Context, s *Store, id string) error {
		if s == l.src && silent.Load() {
			return errCrossSiteHostUnreachable
		}
		return abort(ctx, s, id)
	}
	t.Cleanup(func() { crossSiteAbortTransfer = abort })
	l.cancel("cancel-1")
	l.tick(l.src)
	job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
	if record, ok := l.srcRecord(); job.Done || !job.Cancel || !ok || record.PendingCrossSite == nil {
		t.Fatalf("cancel while the owner does not answer: done %v, cancel %v, sealed %v", job.Done, job.Cancel, ok && record.PendingCrossSite != nil)
	}
	silent.Store(false)
	job = l.run(l.src, crossSiteEnded)
	if record, ok := l.srcRecord(); job.Outcome != "failed" || !ok || record.PendingCrossSite != nil || !contains(l.plane.aborted, job.Accept.TransferID) {
		t.Fatalf("after the acknowledged abort: %+v, sealed %v", job, ok && record.PendingCrossSite != nil)
	}
}

// Name the silent owner in the attention message while Core keeps retrying cancellation.
func TestCrossSiteCancelWaitingOnTheOwnerNeedsAttention(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.plane.hold = true
	l.migrate("move-1", l.mustAccept("accept-1"))
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
	setAgentSeam(t, &crossSiteMembersEvery, 0)
	restoreCrossSiteIncoming(t, l.dst)
	abort := crossSiteAbortTransfer
	crossSiteAbortTransfer = func(ctx context.Context, s *Store, id string) error {
		if s == l.src {
			return errCrossSiteHostUnreachable
		}
		return abort(ctx, s, id)
	}
	t.Cleanup(func() { crossSiteAbortTransfer = abort })
	l.tick(l.src)
	result := l.cancel("cancel-1")
	results := l.tick(l.src)
	job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
	if job.Done || !job.Cancel || !job.NeedsAttention || !strings.Contains(job.Error, "host src-1") || results["move-1"].Status != "needs_attention" {
		t.Fatalf("cancel %+v, then job done %v cancel %v attention %v %q, result %+v", result, job.Done, job.Cancel, job.NeedsAttention, job.Error, results["move-1"])
	}
	report := ClusterVMCrossSiteReport(l.src)
	if len(report) != 1 || !report[0].NeedsAttention || !report[0].Cancellable {
		t.Fatalf("report = %+v", report)
	}
}

// A freeze or term change after the target confirms undo blocks the completion write.
// Keep the fence and pending undo intact for the next commit.
func TestCrossSiteUndoAcknowledgementWaitsForTheAdmittedTerm(t *testing.T) {
	for _, change := range []string{"frozen", "term"} {
		t.Run(change, func(t *testing.T) {
			l := newCrossSiteLab(t, "stopped")
			accept := l.mustAccept("accept-1")
			mark := crossSiteMarkImport
			var marks atomic.Int32
			var changed atomic.Bool
			crossSiteMarkImport = func(s *Store, transfer, attempt string, begun bool) error {
				if begun && marks.Add(1) == 1 {
					return errors.New("the host refused the import")
				}
				err := mark(s, transfer, attempt, begun)
				if !begun && changed.CompareAndSwap(false, true) {
					if change == "frozen" {
						freezeAuthority(t, l.dst, true)
					} else {
						editPeerState(t, l.dst, func(peer *clusterPeerState) { peer.Membership.Generation++ })
					}
				}
				return err
			}
			t.Cleanup(func() { crossSiteMarkImport = mark })
			l.migrate("move-1", accept)
			l.run(l.src, func(j *crossSiteOutgoing) bool { return j.CommitSent })
			in, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID)
			if _, fenced := l.dstRecord(); !in.ImportUndoing || in.ImportAttempt == "" || !fenced {
				t.Fatalf("after the undo acknowledged in a changed term: attempt %q undoing %v, fenced %v", in.ImportAttempt, in.ImportUndoing, fenced)
			}
			if change == "frozen" {
				freezeAuthority(t, l.dst, false)
				if job := l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Done || j.NeedsAttention }); job.Outcome != "succeeded" {
					t.Fatalf("move after the thaw = %+v", job)
				}
			}
		})
	}
}

// One acknowledged sender abort suffices for this cancellation pass even if a second
// call would time out.
func TestCrossSiteCancelReusesThePassesSenderAbort(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.plane.hold = true
	l.migrate("move-1", l.mustAccept("accept-1"))
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
	setAgentSeam(t, &crossSiteMembersEvery, 0)
	restoreCrossSiteIncoming(t, l.dst)
	abort := crossSiteAbortTransfer
	var counting atomic.Bool
	var calls atomic.Int32
	crossSiteAbortTransfer = func(ctx context.Context, s *Store, id string) error {
		switch {
		case s != l.src:
		case !counting.Load():
			return errors.New("the host restarted")
		case calls.Add(1) > 1:
			return errCrossSiteHostUnreachable
		}
		return abort(ctx, s, id)
	}
	t.Cleanup(func() { crossSiteAbortTransfer = abort })
	l.tick(l.src)
	if job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM); !job.AbortSend {
		t.Fatalf("after the failed abort: %+v", job)
	}
	l.cancel("cancel-1")
	counting.Store(true)
	l.tick(l.src)
	job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
	if record, ok := l.srcRecord(); !job.Done || job.Outcome != "failed" || !ok || record.PendingCrossSite != nil || calls.Load() != 1 {
		t.Fatalf("after the acknowledged abort: done %v %q, sealed %v, aborts %d", job.Done, job.Error, ok && record.PendingCrossSite != nil, calls.Load())
	}
}

// Record a silent owner only for the same cancelling move under writable authority
// in the same term. A repeated cancel must preserve the warning.
func TestCrossSiteOwnerWaitAttentionNeedsTheTerm(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.plane.hold = true
	l.migrate("move-1", l.mustAccept("accept-1"))
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
	abort := crossSiteAbortTransfer
	var freeze atomic.Bool
	freeze.Store(true)
	crossSiteAbortTransfer = func(ctx context.Context, s *Store, id string) error {
		if s != l.src {
			return abort(ctx, s, id)
		}
		if freeze.Load() {
			freezeAuthority(t, l.src, true)
		}
		return errCrossSiteHostUnreachable
	}
	t.Cleanup(func() { crossSiteAbortTransfer = abort })
	l.cancel("cancel-1")
	l.tick(l.src)
	if job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM); job.Done || !job.Cancel || job.NeedsAttention {
		t.Fatalf("after the freeze: done %v cancel %v attention %v %q", job.Done, job.Cancel, job.NeedsAttention, job.Error)
	}
	freeze.Store(false)
	freezeAuthority(t, l.src, false)
	l.tick(l.src)
	if job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM); !job.NeedsAttention || !strings.Contains(job.Error, "host src-1") {
		t.Fatalf("after the thaw: attention %v %q", job.NeedsAttention, job.Error)
	}
	result := l.cancel("cancel-2")
	if job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM); !job.NeedsAttention || !strings.Contains(job.Error, "host src-1") || result.Status != "needs_attention" {
		t.Fatalf("after the cancel sent again: attention %v %q, result %+v", job.NeedsAttention, job.Error, result)
	}
}

// Keep a draining sender registered until exit so a repeated abort cannot acknowledge early.
func TestDiskTransferRepeatedAbortWaitsForTheSender(t *testing.T) {
	l, _, release := stuckDiskTransferSender(t, "xs-draining")
	first := make(chan error, 1)
	go func() { first <- abortDiskTransferSend(context.Background(), l.sender, "xs-draining") }()
	second := make(chan error, 1)
	go func() { second <- abortDiskTransferSend(context.Background(), l.sender, "xs-draining") }()
	select {
	case err := <-first:
		t.Fatalf("an abort answered %v before the sender exited", err)
	case err := <-second:
		t.Fatalf("the repeated abort answered %v before the sender exited", err)
	case <-time.After(200 * time.Millisecond):
	}
	release()
	if err := errors.Join(<-first, <-second); err != nil {
		t.Fatal(err)
	}
	diskTransferSenders.Lock()
	_, registered := diskTransferSenders.m[diskTransferKey(l.sender, "xs-draining")]
	diskTransferSenders.Unlock()
	if registered {
		t.Fatal("the sender stayed registered after it exited")
	}
}

// A late failure must not add an unbudgeted error to a successful start record.
func TestCrossSiteLateStartResultChangesNothing(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	saved, err := updateCrossSiteIncoming(l.dst, accept.TransferID, func(r *crossSiteIncoming) error {
		r.Stage, r.CommittedAt, r.WasRunning, r.StartPending, r.StartAttempts = crossSiteCommitted, time.Now().UTC(), true, false, 1
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// The late attempt's start fails: it asks a host that is not a member.
	stale := saved
	stale.StartPending, stale.StartAttempts, stale.TargetHostID = true, 0, "dst-gone"
	crossSiteStartIncoming(context.Background(), l.dst, stale)
	if in, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID); in.StartPending || in.StartAttempts != 1 || in.StartError != "" {
		t.Fatalf("after the late start result: pending %v attempts %d error %q", in.StartPending, in.StartAttempts, in.StartError)
	}
}

// stuckDiskTransferSender starts a real sender for transfer id whose source read does not return,
// whatever its context, until release is called; it then fails.
func stuckDiskTransferSender(t *testing.T, id string) (l *diskTransferLab, job diskTransferSendJob, release func()) {
	t.Helper()
	l = newDiskTransferLab(t, nil)
	source, _ := l.source("disk.img", 3000)
	files := []diskTransferFile{{Index: 0, Source: source, Target: l.target("disk.img"), Size: 3000, Format: "raw"}}
	job = l.job(id, l.reserve(id, files), files)
	entered, held := make(chan struct{}), make(chan struct{})
	open := diskTransferOpenSource
	diskTransferOpenSource = func(diskTransferFile) (*os.File, int64, error) {
		close(entered)
		<-held
		return nil, 0, errors.New("the read failed")
	}
	t.Cleanup(func() { diskTransferOpenSource = open })
	var once sync.Once
	release = func() { once.Do(func() { close(held) }) }
	t.Cleanup(release)
	if err := startDiskTransferSend(l.sender, job); err != nil {
		t.Fatal(err)
	}
	<-entered
	return l, job, release
}

// A timed-out send can register while cancellation waits for the destination.
// Abort after the destination decides so the sender stops before the VM is unsealed.
func TestCrossSiteCancelAbortsAfterTheDestinationDecides(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.plane.hold = true
	l.migrate("move-1", l.mustAccept("accept-1"))
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
	if _, err := updateCrossSiteOutgoing(l.src, crossSiteLabVM, func(j *crossSiteOutgoing) { j.AbortSend = true }); err != nil {
		t.Fatal(err)
	}
	abort := crossSiteAbortTransfer
	var sending atomic.Bool
	sending.Store(true)
	crossSiteAbortTransfer = func(ctx context.Context, s *Store, id string) error {
		// The destination's discard is where the cancel waits; the delayed send registers then.
		sending.Store(s == l.dst)
		return abort(ctx, s, id)
	}
	t.Cleanup(func() { crossSiteAbortTransfer = abort })
	l.cancel("cancel-1")
	l.tick(l.src)
	job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
	record, ok := l.srcRecord()
	if !job.Done || job.Outcome != "failed" || !ok || record.PendingCrossSite != nil {
		t.Fatalf("after the cancel: done %v %q, sealed %v", job.Done, job.Error, ok && record.PendingCrossSite != nil)
	}
	if sending.Load() {
		t.Fatal("the VM was unsealed while a send registered after the sender abort")
	}
}

// A stuck read can outlast every abort. Bound each wait by its context and report the
// sender as draining on restart. Exit clears both the record and registration.
func TestDiskTransferStuckSenderAbortsDoNotPileUp(t *testing.T) {
	l, job, release := stuckDiskTransferSender(t, "xs-stuck")
	for range 5 {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		answer := make(chan error, 1)
		go func() { answer <- abortDiskTransferSend(ctx, l.sender, "xs-stuck") }()
		select {
		case err := <-answer:
			if err == nil {
				t.Fatal("an abort answered before the sender exited")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("an abort waited past its context")
		}
		cancel()
	}
	if err := startDiskTransferSend(l.sender, job); err == nil || !strings.Contains(err.Error(), "draining") {
		t.Fatalf("a start beside the draining sender = %v", err)
	}
	final := make(chan error, 1)
	go func() { final <- abortDiskTransferSend(context.Background(), l.sender, "xs-stuck") }()
	release()
	if err := <-final; err != nil {
		t.Fatal(err)
	}
	diskTransferSenders.Lock()
	_, registered := diskTransferSenders.m[diskTransferKey(l.sender, "xs-stuck")]
	diskTransferSenders.Unlock()
	if _, err := os.Stat(diskTransferSendPath(l.sender, "xs-stuck")); registered || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("after the sender exited: registered %v, record %v", registered, err)
	}
}

// When overlapping starts share an attempt, a late success clears the error and pending
// start without lowering the attempt count.
func TestCrossSiteConfirmedStartClearsAnOverlappingFailure(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept := l.mustAccept("accept-1")
	admitted, err := updateCrossSiteIncoming(l.dst, accept.TransferID, func(r *crossSiteIncoming) error {
		r.Stage, r.CommittedAt, r.WasRunning, r.StartPending, r.StartAttempts = crossSiteCommitted, time.Now().UTC(), true, true, 0
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = updateCrossSiteIncoming(l.dst, accept.TransferID, func(r *crossSiteIncoming) error {
		r.StartAttempts, r.StartError = 1, "The VM was moved but could not be started: busy"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	crossSiteStartIncoming(context.Background(), l.dst, admitted)
	if in, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID); in.StartPending || in.StartError != "" || in.StartAttempts != 1 {
		t.Fatalf("after the confirmed start: pending %v attempts %d error %q", in.StartPending, in.StartAttempts, in.StartError)
	}
}

// The owner wait's attention is saved only while the job is still cancelling: the destination
// committed after all while the owner host was asked, and the job went back to committing.
func TestCrossSiteOwnerWaitAttentionNeedsTheCancel(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.plane.hold = true
	l.migrate("move-1", l.mustAccept("accept-1"))
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
	abort := crossSiteAbortTransfer
	crossSiteAbortTransfer = func(ctx context.Context, s *Store, id string) error {
		if s != l.src {
			return abort(ctx, s, id)
		}
		if _, err := updateCrossSiteOutgoing(l.src, crossSiteLabVM, func(j *crossSiteOutgoing) {
			j.Cancel, j.Stage = false, protocol.CrossSiteStageCommitting
		}); err != nil {
			t.Error(err)
		}
		return errors.New("the copy is busy")
	}
	t.Cleanup(func() { crossSiteAbortTransfer = abort })
	l.cancel("cancel-1")
	l.tick(l.src)
	if job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM); job.Cancel || job.NeedsAttention {
		t.Fatalf("after the cancel ended during the owner wait: cancel %v attention %v %q", job.Cancel, job.NeedsAttention, job.Error)
	}
}

func TestCrossSiteCompletionDoesNotReseedSourceOwner(t *testing.T) {
	for _, owner := range []string{"master-1", "member-1"} {
		for _, scenario := range []string{"kept", "removed", "uncached", "cancelled-then-removed"} {
			t.Run(owner+"/"+scenario, func(t *testing.T) {
				peers := newTransferLab(t, 1)
				l := newCrossSiteLabOn(t, "stopped", peers.host("master-1"), owner)
				record, _ := l.srcRecord()
				writeClusterVMInventory(t, l.src, owner, []protocol.VMCreateSpec{record.Spec})
				stale := mustLoadClusterVMs(t, l.src).Inventory[owner]
				stale.Observed = map[string]string{record.VMID: "shut off"}
				stale.DetectedOS = map[string]protocol.DetectedOS{record.VMID: {OS: "Linux", ObservedAt: time.Now().UTC()}}
				state := mustLoadClusterVMs(t, l.src)
				state.Inventory[owner] = stale
				if err := saveClusterVMs(l.src, state); err != nil {
					t.Fatal(err)
				}
				membership, err := Membership(l.src)
				if err != nil {
					t.Fatal(err)
				}
				if scenario == "cancelled-then-removed" {
					l.plane.hold = true
					l.migrate("cancelled-move", l.mustAccept("cancelled-accept"))
					l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
					if result := l.cancel("cancel-1"); result.Status != "running" {
						t.Fatalf("cancel = %+v", result)
					}
					l.run(l.src, crossSiteEnded)
					l.plane.hold = false
				}
				if scenario == "uncached" {
					l.plane.hold = true
				}
				l.migrate("move-1", l.mustAccept("accept-1"))
				if scenario == "uncached" {
					l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
					state := mustLoadClusterVMs(t, l.src)
					delete(state.Inventory, owner)
					if err := saveClusterVMs(l.src, state); err != nil {
						t.Fatal(err)
					}
					l.plane.hold = false
				}
				if job := l.run(l.src, crossSiteEnded); job.Outcome != "succeeded" {
					t.Fatalf("move = %+v", job)
				}
				if scenario != "kept" {
					if result := l.cleanup("cleanup-1"); result.Status != "succeeded" {
						t.Fatalf("cleanup = %+v", result)
					}
				}
				// Reload the persisted inventory guard as an agent restart would.
				if err := l.src.Close(); err != nil {
					t.Fatal(err)
				}
				reopened, err := OpenStore(l.src.dir)
				if err != nil {
					t.Fatal(err)
				}
				reopened.State = l.src.State
				l.src = reopened
				t.Cleanup(func() { _ = reopened.Close() })
				other := "master-1"
				if owner == other {
					other = "member-1"
				}
				reports := []clusterVMInventory{
					{HostID: other, Generation: membership.Generation},
					stale, // Collected before release, delivered after settlement and restart.
					{HostID: owner, Generation: membership.Generation},
				}
				if scenario == "uncached" {
					reports[0], reports[1] = reports[1], reports[0]
				}
				if scenario == "kept" {
					reports = reports[:2] // Exercise a real owner retiring a still-active guard below.
				}
				for _, report := range reports {
					if err := recordClusterVMInventory(l.src, membership, report); err != nil {
						t.Fatal(err)
					}
					inv := mustLoadClusterVMs(t, l.src).Inventory[owner]
					if len(inv.VMs) != 0 || len(inv.Observed) != 0 || len(inv.DetectedOS) != 0 {
						t.Fatalf("departed VM facts remain after report from %s", report.HostID)
					}
					if _, exists := l.srcRecord(); exists {
						t.Fatalf("report from %s resurrected the departed owner", report.HostID)
					}
					if err := crossSiteDestinationVMFree(l.src, membership, record.Spec); err != nil {
						t.Fatalf("return admission after report from %s: %v", report.HostID, err)
					}
				}
				// A real return establishes ownership before native inventory is published.
				// The prior deletion guard must not hide that VM or weaken duplicate checks.
				writeClusterVMRecord(t, l.src, record)
				if err := recordClusterVMInventory(l.src, membership, stale); err != nil {
					t.Fatal(err)
				}
				state = mustLoadClusterVMs(t, l.src)
				if _, exists := state.VMs[record.VMID]; !exists || len(state.Inventory[owner].VMs) != 1 {
					t.Fatal("a legitimately returned VM was hidden")
				}
				if err := crossSiteDestinationVMFree(l.src, membership, record.Spec); err == nil {
					t.Fatal("a real existing owner passed duplicate-ID admission")
				}
				if scenario != "kept" {
					if result := l.cleanup("cleanup-replay-after-return"); result.Status != "succeeded" {
						t.Fatalf("old cleanup replay = %+v", result)
					}
					if _, exists := l.srcRecord(); !exists {
						t.Fatal("old cleanup replay removed returned ownership")
					}
				}
			})
		}
	}
}
