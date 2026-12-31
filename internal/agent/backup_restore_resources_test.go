// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestRestoreResourcesMedia(t *testing.T) {
	s := seedBackupMaster(t)
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	req := restoreNICRequest()
	host := s.State.HostID
	target := protocol.StorageRegistration{ID: req.StorageID, Name: "Data", HostID: host, ClusterID: s.State.ClusterID, Kind: "local", Path: t.TempDir()}
	writeAppliedClusterStorage(t, s, target)
	iso := make([]byte, 40<<10)
	copy(iso[32769:], "CD001")
	for _, name := range []string{"install.iso", "drivers.iso"} {
		if err := os.WriteFile(filepath.Join(target.Path, name), iso, 0600); err != nil {
			t.Fatal(err)
		}
	}
	captured := *clusterVMTestSpec(schedVM1, host)
	captured.Disks[0].BootOrder = 0
	captured.Boot.MediaBootOrder = 1
	captured.MediaID = "old"
	captured.DriversMediaID = protocol.MediaIDForFile(target.ID, "drivers.iso")
	manifest := protocol.BackupManifest{References: &protocol.BackupReferences{
		Storages: []protocol.BackupStorageReference{{ID: "repo-1", Name: "Data"}},
		Media:    []protocol.BackupMediaReference{{ID: "old", Name: "install.iso"}, {ID: captured.DriversMediaID, Name: "new.iso"}},
	}}
	spec := mustBuildRestoreSpec(t, captured, req, host)
	id, notes := restoreResources(t.Context(), s, engine, manifest, captured, &spec)
	if id != target.ID || len(notes) != 0 || spec.MediaID != protocol.MediaIDForFile(target.ID, "install.iso") || spec.DriversMediaID != captured.DriversMediaID || spec.Boot.MediaBootOrder != 1 || spec.Disks[0].BootOrder != 0 || protocol.ValidateVMSpec(spec) != nil {
		t.Fatalf("recovered %s: %+v, %+v", id, spec, notes)
	}
	blockStorageRemoval(s, target.ID, "detach")
	spec = mustBuildRestoreSpec(t, captured, req, host)
	id, _ = restoreResources(t.Context(), s, engine, manifest, captured, &spec)
	unblockStorageRemoval(s, target.ID, "detach")
	if id != "" || spec.MediaID != "" || spec.DriversMediaID != "" {
		t.Fatalf("used storage being removed: %s, %+v", id, spec)
	}
	manifest.References.Media[0].Name = "drivers.iso"
	spec = mustBuildRestoreSpec(t, captured, req, host)
	_, notes = restoreResources(t.Context(), s, engine, manifest, captured, &spec)
	if spec.MediaID != "" || spec.DriversMediaID != captured.DriversMediaID || len(notes) != 1 || notes[0].Code != "media_missing" {
		t.Fatalf("name took the driver disc from its exact match: %+v, %+v", spec, notes)
	}
	manifest.References.Media[0].Name = "install.iso"
	for _, name := range []string{"install.iso", "drivers.iso"} {
		if err := os.Remove(filepath.Join(target.Path, name)); err != nil {
			t.Fatal(err)
		}
	}
	spec = mustBuildRestoreSpec(t, captured, req, host)
	_, notes = restoreResources(t.Context(), s, engine, manifest, captured, &spec)
	if len(notes) != 2 || notes[0].Code != "media_missing" || notes[0].Recorded != "install.iso" || notes[1].Code != "media_missing" || spec.MediaID != "" || spec.DriversMediaID != "" || spec.Boot.MediaBootOrder != 0 || spec.Disks[0].BootOrder != 1 || protocol.ValidateVMSpec(spec) != nil {
		t.Fatalf("missing media: %+v, %+v", spec, notes)
	}
}

func TestRestoreResourcesPlacementAndState(t *testing.T) {
	s := seedBackupMaster(t)
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	host := s.State.HostID
	captured := *clusterVMTestSpec(schedVM1, host)
	captured.Boot = protocol.VMBoot{Firmware: "uefi", SecureBoot: protocol.SecureBootOn, TPM: protocol.TPM20}
	captured.Tags = []string{"lab"}
	captured.Disks = append(captured.Disks, protocol.VMDisk{StorageID: "repo-2", Name: "data", SizeGiB: 2, Bus: "virtio"})
	for id, name := range map[string]string{"repo-1": "Renamed", "other": "Data"} {
		writeAppliedClusterStorage(t, s, protocol.StorageRegistration{ID: id, Name: name, HostID: host, ClusterID: s.State.ClusterID, Kind: "local", Path: t.TempDir()})
	}
	manifest := protocol.BackupManifest{References: &protocol.BackupReferences{
		Storages:   []protocol.BackupStorageReference{{ID: "repo-1", Name: "Data"}, {ID: "repo-2", Name: "Files"}},
		TagColours: map[string]string{"lab": "#aabbcc"},
	}}
	req := restoreNICRequest()
	spec := mustBuildRestoreSpec(t, captured, req, host)
	id, notes := restoreResources(t.Context(), s, engine, manifest, captured, &spec)
	if id != "repo-1" || spec.Disks[0].StorageID != req.StorageID || spec.Disks[1].StorageID != req.StorageID || spec.Boot != captured.Boot || len(notes) != 4 {
		t.Fatalf("storage %q, %+v, notes %+v", id, spec, notes)
	}
	for code, want := range map[string]string{"storage_differs": "Files", "tag_colour_recorded": "#aabbcc", "nvram_missing": "Secure Boot", "tpm_missing": "BitLocker"} {
		if !slices.ContainsFunc(notes, func(n protocol.BackupAdvisory) bool {
			return n.Code == code && strings.Contains(n.Recorded+" "+n.Message, want)
		}) {
			t.Errorf("missing %s: %+v", code, notes)
		}
	}
	captured.Disks = captured.Disks[:1]
	manifest.References = nil
	manifest.Firmware = []protocol.BackupFirmwareArtifact{{Kind: "nvram"}, {Kind: "swtpm"}}
	spec = mustBuildRestoreSpec(t, captured, req, host)
	id, notes = restoreResources(t.Context(), s, engine, manifest, captured, &spec)
	if id != "repo-1" || len(notes) != 1 || notes[0].Code != "storage_differs" {
		t.Fatalf("storage %q, notes %+v", id, notes)
	}
}

func TestRestoreDiskAllocationAdvisory(t *testing.T) {
	for _, thin := range []bool{true, false} {
		before := protocol.VMCreateSpec{Disks: []protocol.VMDisk{{Name: "data", Thin: thin}}}
		after := protocol.VMCreateSpec{Disks: []protocol.VMDisk{{Name: "data", Thin: !thin}}}
		notes := restorePlanAdvisories(before, after)
		if len(notes) != 1 || notes[0].Code != "disk_allocation_changed" || !strings.Contains(notes[0].Subject, "data") {
			t.Fatalf("unreported disk change: %+v", notes)
		}
	}
}
