// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// rebindLab is the exported history of a VM with two NICs and an inserted ISO: the root point
// snapshot-p and its current child snapshot-c, as the old cluster p took them.
type rebindLab struct {
	vm      protocol.VMCreateSpec
	history protocol.ClusterVMSnapshotHistory
	items   []protocol.ClusterVMSnapshotHistoryBlob
	rebind  SnapshotRebind
}

func newRebindLab(t *testing.T) rebindLab {
	t.Helper()
	fakeCommand(t, "virsh", snapshotLabVirsh)
	vm := managedTestVM()
	vm.Boot.Firmware = "bios"
	vm.NICs = []protocol.VMNIC{{NetworkID: "net-lan", Model: "virtio"}, {NetworkID: "net-dmz", Model: "e1000e", MAC: "52:54:00:aa:bb:cc"}}
	e, lab := newSnapshotTarget(t, vm.ID, "shut off")
	targets, media, drivers := managedTargets(vm)
	nets := []protocol.NetworkRegistration{{Kind: "bridge", Source: "br-old"}, {Kind: "network", Source: "old-net"}}
	parent := ""
	for _, id := range []string{"snapshot-p", "snapshot-c"} {
		command, capture, reservation := managedRecoveryEntryForTest(vm, id)
		domain, err := managedDomainXML(vm, nets, []string{capture.Before.Disks[0].Source}, targets, media, "/srv/iso/install.iso", drivers, "", "")
		if err != nil {
			t.Fatal(err)
		}
		capture.BeforeDomain = domain
		if capture.Before.DefinitionSHA256, err = snapshotDefinitionDigest(domain); err != nil {
			t.Fatal(err)
		}
		capture.ExpectedAfter.DefinitionSHA256 = capture.Before.DefinitionSHA256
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
			Result: protocol.Result{OperationID: id, Status: "succeeded"}, Stage: "snapshot-completed", Domain: domain,
		}); err != nil {
			t.Fatal(err)
		}
		// libvirt renders the saved definition with single quotes and a libvirt network's port.
		native := strings.ReplaceAll(string(domain), `"`, `'`)
		native = strings.Replace(native, `<source network='old-net'></source>`, `<source network='old-net' portid='5f0c1e' bridge='virbr0'/>`, 1)
		lab.write(t, "points/"+managedSnapshotNativeName(id), labPoint(id, parent, []byte(native)))
		parent = id
	}
	lab.write(t, "current", managedSnapshotNativeName("snapshot-c"))
	history, items, err := e.SnapshotHistory(context.Background(), vm.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	return rebindLab{vm: vm, history: history, items: rebindBlobs(items), rebind: SnapshotRebind{
		ClusterID:  "p-new",
		NetworkMap: map[string]string{"net-lan": "lan2", "net-dmz": "dmz2"},
		Networks: map[string]protocol.NetworkRegistration{
			"lan2": {ID: "lan2", ClusterID: "p-new", Kind: "network", Source: "lan-net"},
			"dmz2": {ID: "dmz2", ClusterID: "p-new", Kind: "bridge", Source: "br-dmz"},
		},
	}}
}

func rebindBlobs(items map[string][]byte) []protocol.ClusterVMSnapshotHistoryBlob {
	out := []protocol.ClusterVMSnapshotHistoryBlob{}
	for _, digest := range slices.Sorted(maps.Keys(items)) {
		out = append(out, protocol.ClusterVMSnapshotHistoryBlob{SHA256: digest, Data: items[digest]})
	}
	return out
}

// stageReboundHistory checks a rebound history and its items as a VM's next host would, reading
// every journal with the journal validator, and returns the journals and the point metadata.
func stageReboundHistory(t *testing.T, history protocol.ClusterVMSnapshotHistory, items []protocol.ClusterVMSnapshotHistoryBlob) (map[string]managedJournal, map[string][]byte) {
	t.Helper()
	if err := history.Valid(); err != nil {
		t.Fatalf("rebound history %+v: %v", history, err)
	}
	blobs := map[string][]byte{}
	for _, item := range items {
		if err := item.Valid(); err != nil {
			t.Fatal(err)
		}
		blobs[item.SHA256] = item.Data
	}
	staged := &ManagedEngine{stateDir: t.TempDir()}
	journals := map[string]managedJournal{}
	for _, it := range history.Journals {
		raw, ok := blobs[it.SHA256]
		if !ok {
			t.Fatalf("rebound journal %s has no item", it.ID)
		}
		if err := os.WriteFile(filepath.Join(staged.stateDir, it.ID+".json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
		j, err := staged.readJournal(it.ID + ".json")
		if err != nil {
			t.Fatalf("rebound journal %s refused: %v", it.ID, err)
		}
		journals[it.ID] = j
	}
	points := map[string][]byte{}
	for _, it := range history.Points {
		if points[it.ID] = blobs[it.SHA256]; points[it.ID] == nil {
			t.Fatalf("rebound point %s has no item", it.ID)
		}
	}
	return journals, points
}

func TestRebindSnapshotHistoryMovesThePointsToTheNewCluster(t *testing.T) {
	l := newRebindLab(t)
	history, items, specs, err := RebindSnapshotHistory(l.history, l.items, l.rebind)
	if err != nil {
		t.Fatal(err)
	}
	journals, points := stageReboundHistory(t, history, items)
	if history.Current != "snapshot-c" || len(specs) != 2 {
		t.Fatalf("history %+v specs %d", history, len(specs))
	}
	lan, dmz := protocol.DerivedMAC(l.vm.ID, 0), "52:54:00:aa:bb:cc"
	for _, id := range []string{"snapshot-p", "snapshot-c"} {
		capture, spec := journals[id], specs[id]
		if !reflect.DeepEqual(*capture.Command.VM, spec) || spec.ClusterID != "p-new" || spec.HostID != l.vm.HostID ||
			spec.MediaID != "" || spec.NICs[0].NetworkID != "lan2" || spec.NICs[1].NetworkID != "dmz2" || spec.NICs[1].MAC != dmz {
			t.Fatalf("point %s captured VM %+v", id, spec)
		}
		if err := validateManagedSnapshotReservation(capture.Command, *capture.Snapshot, *capture.RecoveryReservation); err != nil {
			t.Fatalf("point %s reservation: %v", id, err)
		}
		if want, _ := protocol.ClusterVMSnapshotDependenciesForSpec(spec); !reflect.DeepEqual(*capture.Snapshot.Dependencies, want) ||
			!slices.Equal(want.NetworkIDs, []string{"dmz2", "lan2"}) || len(want.MediaIDs) != 0 {
			t.Fatalf("point %s dependencies %+v", id, capture.Snapshot.Dependencies)
		}
		// The revert's checks of the point's saved definition against its capture pass.
		var native managedNativeSnapshotXML
		if err := xml.Unmarshal(points[id], &native); err != nil {
			t.Fatal(err)
		}
		saved := []byte(native.savedDefinition())
		savedDigest, err := snapshotDefinitionDigest(saved)
		if err != nil || savedDigest != capture.Snapshot.Before.DefinitionSHA256 || validateSavedDefinition(saved, capture.Snapshot.BeforeDomain) != nil {
			t.Fatalf("point %s saved definition differs from its capture: %v", id, validateSavedDefinition(saved, capture.Snapshot.BeforeDomain))
		}
		if capture.Snapshot.NativeXMLSHA256 != sha256Hex(points[id]) {
			t.Fatalf("point %s native digest is not its metadata's", id)
		}
		for name, definition := range map[string][]byte{"saved": saved, "captured": capture.Snapshot.BeforeDomain, "current": capture.Domain} {
			var domain managedDomain
			if err := xml.Unmarshal(definition, &domain); err != nil {
				t.Fatal(err)
			}
			nics := map[string]managedNIC{}
			for _, nic := range domain.Devices.Interfaces {
				nics[nic.MAC.Address] = nic
			}
			if nics[lan].Type != "network" || nics[lan].Source.Network != "lan-net" || nics[lan].Source.Bridge != "" ||
				nics[dmz].Type != "bridge" || nics[dmz].Source.Bridge != "br-dmz" || nics[dmz].Source.Network != "" {
				t.Fatalf("point %s %s interfaces %+v", id, name, domain.Devices.Interfaces)
			}
			for _, disk := range domain.Devices.Disks {
				if disk.Device == "cdrom" && disk.Source != nil {
					t.Fatalf("point %s %s keeps ISO %+v", id, name, disk.Source)
				}
			}
		}
		current := spec
		current.HostID, current.Name, current.Revision = "h-new", "renamed", spec.Revision+3
		if _, err := protocol.ClusterVMSnapshotRevertSpec(spec, current); err != nil {
			t.Fatalf("point %s revert in the new cluster refused: %v", id, err)
		}
	}
}

func TestRebindSnapshotHistoryIsDeterministicAndIdempotent(t *testing.T) {
	l := newRebindLab(t)
	history, items, specs, err := RebindSnapshotHistory(l.history, l.items, l.rebind)
	if err != nil {
		t.Fatal(err)
	}
	reversed := slices.Clone(l.items)
	slices.Reverse(reversed)
	again, againItems, againSpecs, err := RebindSnapshotHistory(l.history, reversed, l.rebind)
	if err != nil || !reflect.DeepEqual(again, history) || !reflect.DeepEqual(againItems, items) || !reflect.DeepEqual(againSpecs, specs) {
		t.Fatalf("a retry rebound differently: %v", err)
	}
	twice, twiceItems, twiceSpecs, err := RebindSnapshotHistory(history, items, l.rebind)
	if err != nil || !reflect.DeepEqual(twice, history) || !reflect.DeepEqual(twiceItems, items) || !reflect.DeepEqual(twiceSpecs, specs) {
		t.Fatalf("rebinding a rebound history changed it: %v", err)
	}
}

func TestRebindSnapshotHistoryPreservesUnmappedHistoricalNetworks(t *testing.T) {
	l := newRebindLab(t)
	delete(l.rebind.NetworkMap, "net-dmz")
	delete(l.rebind.Networks, "dmz2")
	history, items, specs, err := RebindSnapshotHistory(l.history, l.items, l.rebind)
	if err != nil {
		t.Fatal(err)
	}
	journals, points := stageReboundHistory(t, history, items)
	for id, spec := range specs {
		if spec.NICs[1] != l.vm.NICs[1] || spec.NICs[0].NetworkID != "lan2" || protocol.ValidateVMSpec(spec) != nil {
			t.Fatalf("historical NIC provenance was lost: %+v", spec.NICs)
		}
		capture := journals[id]
		if err := validateManagedSnapshotReservation(capture.Command, *capture.Snapshot, *capture.RecoveryReservation); err != nil {
			t.Fatal(err)
		}
		dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(spec)
		if err != nil || !reflect.DeepEqual(capture.Snapshot.Dependencies, &dependencies) || !slices.Contains(dependencies.NetworkIDs, "net-dmz") {
			t.Fatalf("capture dependencies were rewritten to hide history: %+v (%v)", dependencies, err)
		}
		var native managedNativeSnapshotXML
		if err := xml.Unmarshal(points[id], &native); err != nil {
			t.Fatal(err)
		}
		if err := validateSavedDefinition([]byte(native.savedDefinition()), capture.Snapshot.BeforeDomain); err != nil {
			t.Fatal(err)
		}
		var domain managedDomain
		if err := xml.Unmarshal(capture.Snapshot.BeforeDomain, &domain); err != nil {
			t.Fatal(err)
		}
		if domain.Devices.Interfaces[1].Source.Network != "old-net" {
			t.Fatalf("unmapped native interface lost its provenance: %+v", domain.Devices.Interfaces)
		}
		current := spec
		current.NICs = []protocol.VMNIC{{NetworkID: "lan2", Model: "virtio"}}
		current.Revision++
		result, err := protocol.ClusterVMSnapshotRevertSpec(spec, current)
		if err != nil || !reflect.DeepEqual(result.NICs, current.NICs) {
			t.Fatalf("revert revived an unmapped historical NIC: %+v (%v)", result.NICs, err)
		}
	}
	twice, twiceItems, twiceSpecs, err := RebindSnapshotHistory(history, items, l.rebind)
	if err != nil || !reflect.DeepEqual(twice, history) || !reflect.DeepEqual(twiceItems, items) || !reflect.DeepEqual(twiceSpecs, specs) {
		t.Fatalf("rebinding preserved provenance was not idempotent: %v", err)
	}
}

func TestRebindSnapshotHistoryRefusesUnavailableMappedNetwork(t *testing.T) {
	l := newRebindLab(t)
	delete(l.rebind.Networks, "dmz2")
	if _, _, _, err := RebindSnapshotHistory(l.history, l.items, l.rebind); err == nil || !strings.Contains(err.Error(), "dmz2") {
		t.Fatalf("unavailable explicit mapping was accepted: %v", err)
	}
}

// A revert journal keeps its bytes: it validates against its own content, and the adoption on the
// VM's next host binds the points' metadata afresh.
func TestRebindSnapshotHistoryKeepsRevertJournals(t *testing.T) {
	m := newMovingSnapshotVM(t)
	history, items, specs, err := RebindSnapshotHistory(m.history, rebindBlobs(m.items), SnapshotRebind{ClusterID: "p-new"})
	if err != nil {
		t.Fatal(err)
	}
	journals, _ := stageReboundHistory(t, history, items)
	if !reflect.DeepEqual(history.Journals[1], m.history.Journals[1]) || journals["snapshot-revert-op"].Command.Kind != "snapshot-revert" {
		t.Fatalf("revert journal changed: %+v", history.Journals[1])
	}
	// Points that hold no network or ISO keep their metadata.
	if !reflect.DeepEqual(history.Points, m.history.Points) {
		t.Fatalf("points %+v", history.Points)
	}
	for _, id := range []string{"snapshot-child", "snapshot-target"} {
		current := specs[id]
		current.Revision++
		if journals[id].Command.VM.ClusterID != "p-new" {
			t.Fatalf("point %s still in cluster %s", id, journals[id].Command.VM.ClusterID)
		}
		if _, err := protocol.ClusterVMSnapshotRevertSpec(specs[id], current); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRebindSnapshotHistoryIgnoresDeceptiveXMLComments(t *testing.T) {
	l := newRebindLab(t)
	mutate := func(raw []byte) []byte {
		doc := string(raw)
		// Comments are legal XML data. They must not replace the real source or MAC.
		for _, quote := range []string{`"`, "'"} {
			doc = strings.Replace(doc, "<mac address="+quote, `<!-- <mac address="52:54:00:aa:bb:cc"/> --><mac address=`+quote, 1)
			doc = strings.ReplaceAll(doc, "<source network="+quote, `<!-- <source network="decoy"/> --><source network=`+quote)
			doc = strings.ReplaceAll(doc, "<source file="+quote, `<!-- <source file="/decoy.iso"/> --><source file=`+quote)
		}
		doc = strings.Replace(doc, "<devices>", `<devices><!-- <interface type="bridge"><mac address="52:54:00:aa:bb:cc"/><source bridge="decoy"/></interface> -->`, 1)
		doc = strings.ReplaceAll(doc, "<interface type=", "<interface type = ")
		doc = strings.ReplaceAll(doc, "<mac address=", "<mac address = ")
		for _, quote := range []string{`"`, "'"} {
			doc = strings.ReplaceAll(doc, "device="+quote+"cdrom"+quote, "snapshot="+quote+" > "+quote+" device = "+quote+"cdrom"+quote)
		}
		return []byte(doc)
	}
	for i := range l.items {
		old := l.items[i].SHA256
		raw := l.items[i].Data
		if strings.HasPrefix(string(raw), "<") {
			raw = mutate(raw)
		} else {
			var journal managedJournal
			if err := json.Unmarshal(raw, &journal); err != nil {
				t.Fatal(err)
			}
			journal.Domain = mutate(journal.Domain)
			journal.Snapshot.BeforeDomain = mutate(journal.Snapshot.BeforeDomain)
			var err error
			if raw, err = json.Marshal(journal); err != nil {
				t.Fatal(err)
			}
		}
		digest := sha256Hex(raw)
		l.items[i] = protocol.ClusterVMSnapshotHistoryBlob{SHA256: digest, Data: raw}
		for _, list := range [][]protocol.ClusterVMSnapshotHistoryItem{l.history.Points, l.history.Journals} {
			for j := range list {
				if list[j].SHA256 == old {
					list[j].SHA256 = digest
				}
			}
		}
	}
	l.history.NativeSHA256 = protocol.ClusterVMSnapshotHistoryNativeSHA256(l.history.Current, l.history.Points)
	history, items, _, err := RebindSnapshotHistory(l.history, l.items, l.rebind)
	if err != nil {
		t.Fatal(err)
	}
	journals, points := stageReboundHistory(t, history, items)
	for id, journal := range journals {
		var point managedNativeSnapshotXML
		if err := xml.Unmarshal(points[id], &point); err != nil {
			t.Fatal(err)
		}
		for _, raw := range [][]byte{journal.Domain, journal.Snapshot.BeforeDomain, []byte(point.savedDefinition())} {
			domain := parseDomain(t, raw)
			if domain.Devices.Interfaces[0].Source.Network != "lan-net" || domain.Devices.Interfaces[1].Source.Bridge != "br-dmz" {
				t.Fatalf("comments diverted NIC mapping: %+v", domain.Devices.Interfaces)
			}
			for _, disk := range domain.Devices.Disks {
				if disk.Device == "cdrom" && disk.Source != nil {
					t.Fatalf("comments retained an old ISO: %+v", disk.Source)
				}
			}
			if !strings.Contains(string(raw), "<!--") {
				t.Fatal("valid comments were discarded")
			}
		}
	}
}

func TestRebindSnapshotHistoryProtectsISOBackedArtifacts(t *testing.T) {
	l := newRebindLab(t)
	_, mediaTarget, _ := managedTargets(l.vm)
	for i, point := range l.history.Points {
		for j := range l.items {
			if l.items[j].SHA256 != point.SHA256 {
				continue
			}
			raw := []byte(strings.Replace(string(l.items[j].Data), "</disks>",
				`<disk name="`+mediaTarget+`" snapshot="external"><source file="/vm/old-cd-overlay.qcow2"/></disk></disks>`, 1))
			digest := sha256Hex(raw)
			l.items[j] = protocol.ClusterVMSnapshotHistoryBlob{SHA256: digest, Data: raw}
			l.history.Points[i].SHA256 = digest
			break
		}
	}
	l.history.NativeSHA256 = protocol.ClusterVMSnapshotHistoryNativeSHA256(l.history.Current, l.history.Points)
	if _, _, _, err := RebindSnapshotHistory(l.history, l.items, l.rebind); err == nil || !strings.Contains(err.Error(), "ISO-backed CD overlays") {
		t.Fatalf("import erased actual ISO-backed artifact dependencies: %v", err)
	}
}

// A saved storage lease names the old cluster's lockspace, which the new cluster does not have:
// the rebound definition carries none, and Core adds this cluster's when it starts the VM.
func TestRebindDefinitionDropsTheOldClustersStorageLease(t *testing.T) {
	v := protocol.VMCreateSpec{ID: "12345678-1234-4234-8234-123456789012", Name: "lease-test", CPU: protocol.VMCPU{Count: 1, Model: "host-passthrough"}, Memory: protocol.VMMemory{Mode: "maximum", SizeMiB: 512}, Boot: protocol.VMBoot{Firmware: "bios"}}
	path, err := SanlockVMResourcePath("/var/lib/nex/storage/repo-nfs", v.ID, "repo-nfs")
	if err != nil {
		t.Fatal(err)
	}
	lease := managedLease{Lockspace: protocol.ClusterStorageLeaseLockspaceName("old-cluster", "repo-nfs"), Key: "nexvm-old", Target: sanlockLeaseTarget{Path: path}}
	body, err := managedDomainXML(v, nil, nil, nil, "sda", "", "sdb", "", "", []managedLease{lease})
	if err != nil {
		t.Fatal(err)
	}
	rebound, err := rebindDefinition(string(body), nil)
	if err != nil {
		t.Fatal(err)
	}
	var domain managedDomain
	if err := xml.Unmarshal([]byte(rebound), &domain); err != nil || domain.UUID != v.ID || strings.Contains(rebound, "<lease") {
		t.Fatalf("rebound definition (%v): %s", err, rebound)
	}
}
