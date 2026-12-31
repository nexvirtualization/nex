// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestBackupReferences(t *testing.T) {
	s := seedBackupMaster(t)
	vm := *clusterVMTestSpec(schedVM1, s.State.HostID)
	vm.Tags = []string{"lab"}
	vm.Devices = []protocol.VMDevice{{Address: "0000:01:00.0", VendorID: "1234", DeviceID: "1234", Name: "Graphics"}}
	vm.USBDevices = []protocol.VMUSBDevice{
		{ID: "token", Name: "Key", Device: &protocol.USBDeviceSelector{VendorID: "1111", ProductID: "2222"}},
		{ID: "port", Name: "Port", Port: &protocol.USBPortSelector{Controller: "0000:00:14.0", VendorID: "3333", DeviceID: "4444", RootHub: "usb2:01", Ports: "1.2"}},
	}
	peer, err := loadClusterPeer(s)
	if err != nil {
		t.Fatal(err)
	}
	peer.Membership.Members[0].Hostname = "node-a"
	peer.Membership.TagColours = map[string]string{"lab": "#aabbcc", "other": "#eeff00"}
	peer.Membership.HA = &protocol.ClusterHA{Policies: []protocol.HAPolicy{haPolicy("restart", haDirect(vm.ID))}}
	if err := saveClusterPeer(s, peer); err != nil {
		t.Fatal(err)
	}
	osInfo := protocol.DetectedOS{OS: "Linux", ObservedAt: time.Now().UTC()}
	if _, err := retainLocalDetectedOS(s, []protocol.VMCreateSpec{vm}, map[string]protocol.DetectedOS{vm.ID: osInfo}); err != nil {
		t.Fatal(err)
	}
	job := testPolicy()
	job.VMIDs = []string{vm.ID}
	job.Overrides = []protocol.BackupPolicyVMOverride{{VMID: vm.ID, CaptureMode: protocol.BackupCaptureAuto}}
	if err := saveClusterBackupPolicies(s, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{job.ID: job}}); err != nil {
		t.Fatal(err)
	}
	snap := testSnapshotPolicy("snap", 3, vm.ID)
	snap.ClusterID = s.State.ClusterID
	if err := saveClusterSnapshotPolicies(s, clusterSnapshotPoliciesState{Policies: map[string]protocol.SnapshotPolicy{snap.ID: snap}}); err != nil {
		t.Fatal(err)
	}
	storage := protocol.StorageRegistration{ID: vm.Disks[0].StorageID, ClusterID: s.State.ClusterID, HostID: s.State.HostID, Name: "Data", Path: t.TempDir(), Kind: "local"}
	writeAppliedClusterStorage(t, s, storage)
	body := make([]byte, 40<<10)
	copy(body[32769:], "CD001")
	for _, name := range []string{"install.iso", "drivers.iso"} {
		if err := os.WriteFile(filepath.Join(storage.Path, name), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	vm.MediaID = protocol.MediaIDForFile(storage.ID, "install.iso")
	vm.DriversMediaID = protocol.MediaIDForFile(storage.ID, "drivers.iso")
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	bridge, _ := vmhost.PrivateNetworkDevices("net-c")
	for _, n := range []protocol.NetworkRegistration{
		{ID: "net-a", Name: "LAN", Kind: "bridge", Source: "br0"},
		{ID: "net-b", Name: "DMZ", Kind: "vlan", Source: protocol.GuestBridge("eth1", 30), VLAN: 30, Uplink: "eth1", MTU: 1500},
		{ID: "net-c", Name: "Isolated", Kind: "private", Source: bridge, Private: &protocol.PrivateNetwork{VNI: 4567, MTU: 1450}},
	} {
		n.ClusterID, n.HostID = s.State.ClusterID, s.State.HostID
		writeAppliedClusterNetwork(t, s, n)
		vm.NICs = append(vm.NICs, protocol.VMNIC{NetworkID: n.ID, Model: "virtio"})
	}
	if err := protocol.ValidateVMSpec(vm); err != nil {
		t.Fatal(err)
	}
	engine := vmhost.NewManaged(dir)
	r, notes := backupReferences(t.Context(), s, engine, vm)
	if len(notes) != 0 {
		t.Fatalf("unexpected heads-ups: %+v", notes)
	}
	if len(r.Networks) != 3 || r.Networks[0].Source != "br0" || r.Networks[1].VLAN != 30 || r.Networks[1].Uplink != "eth1" || r.Networks[2].MTU != 1450 ||
		len(r.Storages) != 1 || r.Storages[0].Name != "Data" || len(r.Media) != 2 || r.Media[0].Name == r.Media[1].Name {
		t.Fatalf("resources: %+v", r)
	}
	if len(r.Devices) != 3 || r.Devices[0].Host != "node-a" || *r.Devices[0].PCI != vm.Devices[0] || *r.Devices[1].USB.Device != *vm.USBDevices[0].Device || *r.Devices[2].USB.Port != *vm.USBDevices[1].Port {
		t.Fatalf("devices: %+v", r.Devices)
	}
	if len(r.Policies.Backup) != 1 || r.Policies.Backup[0].Name != job.Name || *r.Policies.Backup[0].Override != job.Overrides[0] || !slices.Equal(r.Policies.Snapshot, []string{snap.Name}) || !slices.Equal(r.Policies.HA, []string{"restart"}) || len(r.TagColours) != 1 || r.TagColours["lab"] != "#aabbcc" || r.DetectedOS == nil || r.DetectedOS.OS != "Linux" {
		t.Fatalf("cluster settings: %+v", r)
	}
	raw, err := json.Marshal(r)
	if err != nil || strings.Contains(string(raw), "vni") || strings.Contains(string(raw), storage.Path) {
		t.Fatalf("references leaked local details: %s (%v)", raw, err)
	}
	if err := os.WriteFile(clusterSnapshotPoliciesPath(s), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	r, notes = backupReferences(t.Context(), s, engine, vm)
	if len(notes) != 1 || notes[0].Code != "references_missing" || notes[0].Subject != "snapshot policies" || len(r.Policies.Backup) != 1 || len(r.Networks) != 3 {
		t.Fatalf("partial lookup: %+v, %+v", r, notes)
	}
}

func TestBackupReferenceFailureStillPublishes(t *testing.T) {
	// This VM's journal names a disk storage ID absent from the host registrations.
	lab, cmd, result := endToEndBackup(t, nil)
	run, err := loadClusterBackupRun(lab.s, cmd.OperationID)
	if err != nil || result.Status != "succeeded" || run.Status != "succeeded" || len(run.Advisories) != 1 || run.Advisories[0].Code != "references_missing" {
		t.Fatalf("capture: %+v, run: %+v, %v", result, run, err)
	}
	repo, err := backupRepositoryRecord(lab.s, run.RepositoryID)
	if err != nil {
		t.Fatal(err)
	}
	manifest, digest, err := vmhost.ReadBackupManifest(filepath.Join(repo.MountPath, run.PointPath))
	if err != nil || manifest.References == nil || digest != run.ManifestSHA256 {
		t.Fatalf("published references: %+v, digest %s, %v", manifest.References, digest, err)
	}
}

func TestBackupReferencesExcludeInheritedHA(t *testing.T) {
	s := seedBackupMaster(t)
	peer, err := loadClusterPeer(s)
	if err != nil {
		t.Fatal(err)
	}
	peer.Membership.HA = &protocol.ClusterHA{
		Policies:        []protocol.HAPolicy{haPolicy("tagged", haTags("lab")), haPolicy("default")},
		DefaultPolicyID: "default",
	}
	if err := saveClusterPeer(s, peer); err != nil {
		t.Fatal(err)
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	vm := clusterVMTestSpec(schedVM1, s.State.HostID)
	for _, tags := range [][]string{nil, {"lab"}} {
		vm.Tags = tags
		refs, _ := backupReferences(t.Context(), s, engine, *vm)
		if len(refs.Policies.HA) != 0 {
			t.Errorf("tags %v: recorded inherited HA policy %v as an assignment", tags, refs.Policies.HA)
		}
	}
}
