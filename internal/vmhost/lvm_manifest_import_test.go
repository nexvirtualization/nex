// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func manifestImportDomain(v SharedLVMManifestVM) []byte {
	return fmt.Appendf(nil, `<domain type="kvm"><uuid>%s</uuid><os><loader readonly="yes">/usr/share/OVMF/OVMF_CODE.fd</loader><nvram>%s-nvram</nvram></os><devices><disk type="block" device="disk"><source dev="%s"/></disk><disk type="block" device="disk"><source dev="%s"/></disk><disk type="file" device="cdrom"><source file="/former/installation.iso"/></disk></devices></domain>`, v.Spec.ID, v.Layout.Disks[0], v.Layout.Disks[0], v.Layout.Disks[1])
}

func manifestImportFixture(kind string) (SharedLVMManifest, managedJournal) {
	m := manifestTestManifest(time.Date(2026, 10, 22, 8, 0, 0, 0, time.UTC))
	v := &m.VMs[0]
	repo := v.Repositories[0]
	repo.ID, repo.VolumeGroup, repo.VolumeGroupUUID = "repo-2", "nex_fedcba9876543210fedcba9876543210", "uuid-2"
	v.Repositories = append(v.Repositories, repo)
	disk := v.Spec.Disks[0]
	disk.Name, disk.StorageID, disk.BootOrder = "data", repo.ID, 0
	v.Spec.Disks = append(v.Spec.Disks, disk)
	v.Layout.Spec = v.Spec
	v.Layout.Disks = append(v.Layout.Disks, lvmVolumePath(repo.VolumeGroup, lvmDiskName(v.Spec.ID, 1)))
	v.Layout.DiskChains = [][]string{{v.Layout.Disks[0]}, {v.Layout.Disks[1]}}
	v.Layout.Targets = []string{"vda", "vdb"}
	observation := managedSnapshotObservation{DomainState: "shut off"}
	for i, path := range v.Layout.Disks {
		observation.Disks = append(observation.Disks, managedSnapshotDiskObservation{Target: v.Layout.Targets[i], StorageID: v.Spec.Disks[i].StorageID, Source: path, Layers: []string{path, path + "-base"}})
	}
	domain := manifestImportDomain(*v)
	journal := managedJournal{Command: protocol.Command{OperationID: "operation-1", Kind: kind, VM: &v.Spec}, Disks: v.Layout.Disks, DiskChains: v.Layout.DiskChains, Domain: domain}
	firmware := v.Layout.Disks[0] + "-nvram"
	switch kind {
	case "snapshot-create":
		journal.Snapshot = &managedSnapshotRecord{SnapshotID: "operation-1", Before: observation, ExpectedAfter: observation, ObservedAfter: &observation, BeforeDomain: domain,
			Firmware: []managedSnapshotFirmwareArtifact{{Kind: "nvram", SourcePath: firmware, SnapshotPath: firmware + "-point"}}}
		for _, repo := range v.Repositories {
			journal.Snapshot.StorageDependencies = append(journal.Snapshot.StorageDependencies, managedSnapshotStorageDependency{StorageID: repo.ID, Generation: repo.Generation, SnapshotArtifactPath: "/dev/" + repo.VolumeGroup})
		}
	case "snapshot-revert":
		journal.SnapshotRevert = &managedSnapshotRevertRecord{ResultSpec: v.Spec, CapturedSpec: v.Spec, Before: observation, TargetBefore: observation, Target: observation, ObservedAfter: &observation,
			BeforeDomain: domain, TargetDomain: domain, ObservedDomain: domain, ReplacedHeads: []string{v.Layout.Disks[0] + "-old"},
			Firmware: []managedSnapshotRevertFirmware{{Kind: "nvram", SourcePath: firmware, TargetPath: firmware + "-point", TemporaryPath: firmware + "-temporary", PreviousPath: firmware + "-previous"}}}
	case "snapshot-delete":
		overlay := managedSnapshotDeleteOverlay{Target: "vda", Path: v.Layout.Disks[0], Parent: v.Layout.Disks[0] + "-base", Children: []string{v.Layout.Disks[0] + "-child"}, Merge: "layer"}
		journal.SnapshotDelete = &managedSnapshotDeleteRecord{Before: observation, ObservedAfter: &observation, BeforeDomain: domain, ObservedDomain: domain,
			TargetOverlays: []managedSnapshotDeleteOverlay{overlay}, ParentSources: []managedSnapshotDeleteOverlay{overlay}, MediaOverlays: []managedSnapshotDeleteOverlay{overlay}, DiscardedOverlays: []managedSnapshotDeleteOverlay{overlay}, UnlinkedPaths: []string{v.Layout.Disks[1] + "-removed"}}
	}
	return m, journal
}

func manifestImportHistory(t *testing.T, m *SharedLVMManifest, journal managedJournal) {
	t.Helper()
	v := &m.VMs[0]
	data, err := json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	point := []byte(`<domainsnapshot><name>point-1</name><disks><disk name="vda"><source dev="` + v.Layout.Disks[0] + `"/></disk></disks>` + string(manifestImportDomain(*v)) + `</domainsnapshot>`)
	digest := func(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
	history := &protocol.ClusterVMSnapshotHistory{VMID: v.Spec.ID, Current: "point-1",
		Points:   []protocol.ClusterVMSnapshotHistoryItem{{ID: "point-1", SHA256: digest(point)}},
		Journals: []protocol.ClusterVMSnapshotHistoryItem{{ID: "operation-1", SHA256: digest(data)}}}
	history.NativeSHA256 = protocol.ClusterVMSnapshotHistoryNativeSHA256(history.Current, history.Points)
	v.SnapshotHistory = history
	v.SnapshotHistoryItems = []protocol.ClusterVMSnapshotHistoryBlob{{SHA256: digest(point), Data: point}, {SHA256: digest(data), Data: data}}
}

func TestSharedLVMManifestImportAcceptsOwnedMultiLUNSnapshotHistory(t *testing.T) {
	for _, kind := range []string{"snapshot-create", "snapshot-revert", "snapshot-delete"} {
		t.Run(kind, func(t *testing.T) {
			m, journal := manifestImportFixture(kind)
			manifestImportHistory(t, &m, journal)
			if err := ValidateSharedLVMManifestImport(m.VMs[0]); err != nil {
				t.Fatal(err)
			}
			if err := m.Valid(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSharedLVMManifestImportRejectsSnapshotHistoryEscapePaths(t *testing.T) {
	cases := []struct {
		name, kind string
		mutate     func(*managedJournal, string)
	}{
		{"capture source", "snapshot-create", func(j *managedJournal, path string) { j.Snapshot.ExpectedAfter.Disks[1].Source = path }},
		{"capture backing layer", "snapshot-create", func(j *managedJournal, path string) { j.Snapshot.Before.Disks[0].Layers = []string{path} }},
		{"capture firmware source", "snapshot-create", func(j *managedJournal, path string) { j.Snapshot.Firmware[0].SourcePath = path }},
		{"capture firmware snapshot", "snapshot-create", func(j *managedJournal, path string) { j.Snapshot.Firmware[0].SnapshotPath = path }},
		{"capture artifact directory", "snapshot-create", func(j *managedJournal, path string) { j.Snapshot.StorageDependencies[0].SnapshotArtifactPath = path }},
		{"revert target", "snapshot-revert", func(j *managedJournal, path string) { j.SnapshotRevert.Target.Disks[0].Source = path }},
		{"revert replaced head", "snapshot-revert", func(j *managedJournal, path string) { j.SnapshotRevert.ReplacedHeads = []string{path} }},
		{"revert temporary firmware", "snapshot-revert", func(j *managedJournal, path string) { j.SnapshotRevert.Firmware[0].TemporaryPath = path }},
		{"revert previous firmware", "snapshot-revert", func(j *managedJournal, path string) { j.SnapshotRevert.Firmware[0].PreviousPath = path }},
		{"delete target", "snapshot-delete", func(j *managedJournal, path string) { j.SnapshotDelete.TargetOverlays[0].Path = path }},
		{"delete parent", "snapshot-delete", func(j *managedJournal, path string) { j.SnapshotDelete.ParentSources[0].Parent = path }},
		{"delete child", "snapshot-delete", func(j *managedJournal, path string) { j.SnapshotDelete.TargetOverlays[0].Children = []string{path} }},
		{"delete media", "snapshot-delete", func(j *managedJournal, path string) { j.SnapshotDelete.MediaOverlays[0].Path = path }},
		{"delete discarded", "snapshot-delete", func(j *managedJournal, path string) { j.SnapshotDelete.DiscardedOverlays[0].Path = path }},
		{"delete already unlinked", "snapshot-delete", func(j *managedJournal, path string) { j.SnapshotDelete.UnlinkedPaths = []string{path} }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			for _, path := range []string{"/host/unrelated-file", "/dev/nex_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/nex-" + managedTestVM().ID + "-disk-0", "/dev/" + lvmTestVG + "/nex-00000000-0000-0000-0000-000000000000-disk-0", "/dev/" + lvmTestVG + "/../unrelated-file"} {
				m, journal := manifestImportFixture(test.kind)
				manifestImportHistory(t, &m, journal)
				if err := m.Valid(); err != nil {
					t.Fatalf("unmodified snapshot fixture is invalid: %v", err)
				}
				test.mutate(&journal, path)
				manifestImportHistory(t, &m, journal)
				if err := ValidateSharedLVMManifestImport(m.VMs[0]); err == nil {
					t.Fatalf("accepted an unsafe %s: %q", test.name, path)
				}
				if err := m.Valid(); err == nil {
					t.Fatalf("manifest validation accepted an unsafe %s: %q", test.name, path)
				}
			}
		})
	}
}

func TestSharedLVMManifestImportValidatesUUIDBoundTPMRuntimeSource(t *testing.T) {
	for _, source := range []string{"", "own", "sibling", "host"} {
		t.Run(source, func(t *testing.T) {
			m, journal := manifestImportFixture("snapshot-create")
			manifestImportHistory(t, &m, journal)
			if err := ValidateSharedLVMManifestImport(m.VMs[0]); err != nil {
				t.Fatalf("unmodified TPM fixture is invalid: %v", err)
			}
			var domain managedDomain
			if err := xml.Unmarshal(journal.Snapshot.BeforeDomain, &domain); err != nil {
				t.Fatal(err)
			}
			domain.Devices.TPM = &managedTPM{}
			domain.Devices.TPM.Backend.Type = "emulator"
			if source != "" {
				path := filepath.Join(backupTPMStateRoot, m.VMs[0].Spec.ID, "tpm2")
				if source == "sibling" {
					path = filepath.Join(backupTPMStateRoot, "00000000-0000-0000-0000-000000000000", "tpm2")
				} else if source == "host" {
					path = filepath.Join(t.TempDir(), "tpm2")
				}
				domain.Devices.TPM.Backend.Source = &managedTPMSource{Type: "dir", Path: path}
			}
			var err error
			if journal.Snapshot.BeforeDomain, err = xml.Marshal(domain); err != nil {
				t.Fatal(err)
			}
			manifestImportHistory(t, &m, journal)
			err = ValidateSharedLVMManifestImport(m.VMs[0])
			if (err == nil) != (source == "" || source == "own") {
				t.Fatalf("TPM source %q validation: %v", source, err)
			}
		})
	}
}

func TestSharedLVMManifestImportRejectsUnvalidatedDefinitionEffects(t *testing.T) {
	cases := map[string]func(string) string{
		"filesystem": func(s string) string {
			return strings.Replace(s, "</devices>", `<filesystem type="mount" accessmode="passthrough"><source dir="/etc"/><target dir="host-config"/></filesystem></devices>`, 1)
		},
		"host device": func(s string) string {
			return strings.Replace(s, "</devices>", `<hostdev mode="subsystem" type="pci"><source><address domain="0" bus="1" slot="0" function="0"/></source></hostdev></devices>`, 1)
		},
		"nested backing source": func(s string) string {
			return strings.Replace(s, "</disk>", `<backingStore type="file"><source file="/etc/shadow"/><backingStore/></backingStore></disk>`, 1)
		},
		"external data file": func(s string) string {
			return strings.Replace(s, "</disk>", `<dataStore type="file"><source file="/etc/shadow"/></dataStore></disk>`, 1)
		},
		"disk source child": func(s string) string {
			return strings.Replace(s, "<source dev=", `<source><host name="host.example.test"/></source><source dev=`, 1)
		},
		"source attribute": func(s string) string {
			return strings.Replace(s, "<source dev=", `<source socket="/run/host.sock" dev=`, 1)
		},
		"qemu command": func(s string) string {
			return strings.Replace(s, "</domain>", `<qemu:commandline xmlns:qemu="http://libvirt.org/schemas/domain/qemu/1.0"><qemu:arg value="-kernel"/><qemu:arg value="/etc/shadow"/></qemu:commandline></domain>`, 1)
		},
		"namespaced device": func(s string) string {
			return strings.Replace(s, "</devices>", `<x:disk xmlns:x="urn:untrusted" type="file" device="disk"><source file="/etc/shadow"/></x:disk></devices>`, 1)
		},
		"emulator": func(s string) string {
			return strings.Replace(s, "</devices>", `<emulator>/tmp/untrusted-qemu</emulator></devices>`, 1)
		},
		"TPM profile source": func(s string) string {
			return strings.Replace(s, "</devices>", `<tpm model="tpm-crb"><backend type="emulator" version="2.0"><profile name="default-v1" source="/etc/shadow"/></backend></tpm></devices>`, 1)
		},
		"loader":          func(s string) string { return strings.Replace(s, "/usr/share/OVMF/OVMF_CODE.fd", "/etc/shadow", 1) },
		"writable loader": func(s string) string { return strings.Replace(s, `readonly="yes"`, `readonly="no"`, 1) },
		"nvram template":  func(s string) string { return strings.Replace(s, "<nvram>", `<nvram template="/etc/shadow">`, 1) },
		"direct kernel":   func(s string) string { return strings.Replace(s, "</os>", `<kernel>/etc/shadow</kernel></os>`, 1) },
		"static security identity": func(s string) string {
			return strings.Replace(s, "</domain>", `<seclabel type="static" model="dac" relabel="yes"><label>0:0</label></seclabel></domain>`, 1)
		},
		"host lease": func(s string) string {
			return strings.Replace(s, "</devices>", `<lease><lockspace>host</lockspace><key>vm</key><target path="/etc/shadow" offset="0"/></lease></devices>`, 1)
		},
		"duplicate devices": func(s string) string {
			return strings.Replace(s, "</domain>", `<devices><filesystem type="mount"><source dir="/etc"/></filesystem></devices></domain>`, 1)
		},
		"doctype":                func(s string) string { return `<!DOCTYPE domain SYSTEM "file:///etc/shadow">` + s },
		"processing instruction": func(s string) string { return strings.Replace(s, "</devices>", `<?qemu untrusted?></devices>`, 1) },
		"trailing domain":        func(s string) string { return s + `<domain type="kvm"><devices/></domain>` },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			m, journal := manifestImportFixture("snapshot-create")
			journal.Snapshot.BeforeDomain = []byte(mutate(string(journal.Snapshot.BeforeDomain)))
			manifestImportHistory(t, &m, journal)
			if err := ValidateSharedLVMManifestImport(m.VMs[0]); err == nil {
				t.Fatal("import accepted an unvalidated executable definition")
			}
			if err := m.Valid(); err == nil {
				t.Fatal("manifest accepted an unvalidated executable definition")
			}
		})
	}
}

func TestSharedLVMManifestImportAcceptsAndRebindsNativeExpandedUEFIAndTPM(t *testing.T) {
	m, journal := manifestImportFixture("snapshot-create")
	native, err := os.ReadFile("testdata/created-domain-uefi.xml")
	if err != nil {
		t.Fatal(err)
	}
	v := m.VMs[0]
	domain := strings.ReplaceAll(string(native), "private-id-034", v.Spec.ID)
	domain = strings.Replace(domain, `<source file='/var/lib/libvirt/images/nex-managed-qa-ypotasv6/nex-vms/`+v.Spec.ID+`/disk.qcow2'/>`, `<source dev='`+v.Layout.Disks[0]+`'/><backingStore type='block' index='1'><format type='qcow2'/><source dev='`+v.Layout.Disks[0]+`-base'/><backingStore/></backingStore>`, 1)
	domain = strings.Replace(domain, "<disk type='file' device='disk'>", "<disk type='block' device='disk'>", 1)
	domain = strings.Replace(domain, "/var/lib/libvirt/qemu/nvram/managed-vm-qa-uefi-ypotasv6_VARS.fd", v.Layout.Disks[0]+"-nvram", 1)
	domain = strings.Replace(domain, "<channel type='unix'>", "<channel type='unix'><source mode='bind' path='/var/lib/libvirt/qemu/channel/target/domain-7-example/org.qemu.guest_agent.0'/>", 1)
	domain = strings.Replace(domain, "<listen type='socket'/>", "<listen type='socket' socket='/var/lib/libvirt/qemu/domain-7-example/vnc.sock'/>", 1)
	domain = strings.Replace(domain, "</devices>", `<tpm model='tpm-crb'><backend type='emulator' version='2.0'><profile name='default-v1'/><source type='dir' path='`+filepath.Join(backupTPMStateRoot, v.Spec.ID, "tpm2")+`'/></backend></tpm></devices>`, 1)
	domain = strings.Replace(domain, "</domain>", `<seclabel type='dynamic' model='dac' relabel='yes'><label>+64055:+64055</label><imagelabel>+64055:+64055</imagelabel></seclabel><seclabel type='dynamic' model='apparmor' relabel='yes'><label>libvirt-`+v.Spec.ID+`</label></seclabel><metadata><app:state xmlns:app='urn:example:metadata'><app:filesystem path='/inert/application/data'/></app:state></metadata></domain>`, 1)
	journal.Domain, journal.Snapshot.BeforeDomain = []byte(domain), []byte(domain)
	manifestImportHistory(t, &m, journal)
	if err := ValidateSharedLVMManifestImport(m.VMs[0]); err != nil {
		t.Fatal(err)
	}
	if err := m.Valid(); err != nil {
		t.Fatal(err)
	}
	before := parseDomain(t, []byte(domain))
	rebound, err := rebindDefinition(domain, map[string]protocol.NetworkRegistration{
		before.Devices.Interfaces[0].MAC.Address: {Kind: "bridge", Source: "br-recovered"},
	})
	if err != nil {
		t.Fatal(err)
	}
	after := parseDomain(t, []byte(rebound))
	if after.OS.Firmware != before.OS.Firmware || after.OS.NVRAM == nil || after.OS.NVRAM.location() != before.OS.NVRAM.location() ||
		after.Devices.TPM == nil || after.Devices.TPM.Model != before.Devices.TPM.Model || after.Devices.TPM.Backend.Source == nil ||
		*after.Devices.TPM.Backend.Source != *before.Devices.TPM.Backend.Source || after.Devices.Interfaces[0].Source.Bridge != "br-recovered" {
		t.Fatalf("native firmware, TPM or network configuration was lost: %+v", after)
	}
	if !strings.Contains(rebound, "<loader readonly='yes' secure='yes' type='pflash' format='raw'>/usr/share/OVMF/OVMF_CODE_4M.ms.fd</loader>") ||
		!strings.Contains(rebound, "<app:filesystem path='/inert/application/data'/>") || !strings.Contains(rebound, "<backingStore type='block' index='1'>") {
		t.Fatalf("native firmware, backing chain or inert metadata changed: %s", rebound)
	}
	for _, disk := range after.Devices.Disks {
		if disk.Device == "cdrom" && disk.Source != nil {
			t.Fatal("rebound native definition retained the old ISO")
		}
	}
	for _, runtime := range []string{"domain-7-example", "<seclabel", "+64055"} {
		if strings.Contains(rebound, runtime) {
			t.Fatalf("rebound native definition retained old runtime state %q", runtime)
		}
	}
}

func TestSharedLVMManifestImportValidatesEntireNativeSnapshotXML(t *testing.T) {
	for name, mutate := range map[string]func(string) string{
		"snapshot memory file": func(s string) string {
			return strings.Replace(s, "<domainsnapshot>", `<domainsnapshot><memory snapshot="external" file="/etc/shadow"/>`, 1)
		},
		"inactive domain filesystem": func(s string) string {
			return strings.Replace(s, "</domainsnapshot>", `<inactiveDomain type="kvm"><devices><filesystem type="mount"><source dir="/etc"/></filesystem></devices></inactiveDomain></domainsnapshot>`, 1)
		},
		"domain qemu attribute": func(s string) string {
			return strings.Replace(s, `<domain type="kvm">`, `<domain type="kvm" xmlns:qemu="http://libvirt.org/schemas/domain/qemu/1.0" qemu:override="yes">`, 1)
		},
		"duplicate saved definition": func(s string) string {
			return strings.Replace(s, "</domainsnapshot>", `<domain type="kvm"><devices/></domain></domainsnapshot>`, 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			m, journal := manifestImportFixture("snapshot-create")
			manifestImportHistory(t, &m, journal)
			v := &m.VMs[0]
			old := v.SnapshotHistory.Points[0].SHA256
			for i := range v.SnapshotHistoryItems {
				if v.SnapshotHistoryItems[i].SHA256 == old {
					raw := []byte(mutate(string(v.SnapshotHistoryItems[i].Data)))
					digest := sha256Hex(raw)
					v.SnapshotHistoryItems[i] = protocol.ClusterVMSnapshotHistoryBlob{SHA256: digest, Data: raw}
					v.SnapshotHistory.Points[0].SHA256 = digest
				}
			}
			v.SnapshotHistory.NativeSHA256 = protocol.ClusterVMSnapshotHistoryNativeSHA256(v.SnapshotHistory.Current, v.SnapshotHistory.Points)
			if err := ValidateSharedLVMManifestImport(*v); err == nil {
				t.Fatal("import accepted unvalidated snapshot metadata")
			}
			if err := m.Valid(); err == nil {
				t.Fatal("manifest accepted unvalidated snapshot metadata")
			}
		})
	}
}
