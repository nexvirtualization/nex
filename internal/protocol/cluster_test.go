// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestClusterCommandRejectsStaleOrUnboundMember(t *testing.T) {
	m := ClusterMembership{ClusterID: "cluster-1", MasterHostID: "master-1", Generation: 2, Members: []ClusterMember{{HostID: "master-1", Hostname: "master-1", CertificateSHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", Generation: 2, Status: "ready"}, {HostID: "member-1", Hostname: "member-1", CertificateSHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", Generation: 2, Status: "ready"}}}
	if err := (ClusterCommand{RequestID: "join-1", Action: "member-join", Membership: m, ExpectedVersion: 2}).Valid(); err != nil {
		t.Fatalf("valid cluster command: %v", err)
	}
	if err := (ClusterCommand{RequestID: "join-1", Action: "member-join", Membership: m, ExpectedVersion: 1}).Valid(); err == nil {
		t.Fatal("stale membership generation accepted")
	}
	m.Members[1].CertificateSHA256 = "unbound"
	if err := (ClusterCommand{RequestID: "join-1", Action: "member-join", Membership: m}).Valid(); err == nil {
		t.Fatal("unbound member certificate accepted")
	}
}

func TestClusterCommandBindsMigrationConfirmationToItsAction(t *testing.T) {
	cmd := ClusterCommand{RequestID: "confirm-1", Membership: ClusterMembership{MasterHostID: "master-1"},
		Migrate: &ClusterVMMigrateRequest{VMID: "vm-1", TargetHostID: "member-1"}}
	attestation := ClusterVMMigrateAttestation{OperationID: "move-1", HostIDs: []string{"member-1"}}
	for _, tc := range []struct {
		action      string
		attestation ClusterVMMigrateAttestation
		valid       bool
	}{
		{action: "migrate", valid: true},
		{action: "migrate", attestation: attestation},
		{action: ClusterVMMigrateConfirmAction},
		{action: ClusterVMMigrateConfirmAction, attestation: attestation, valid: true},
	} {
		cmd.Action, cmd.Migrate.ConfirmPoweredOff = tc.action, tc.attestation
		if err := cmd.Valid(); (err == nil) != tc.valid {
			t.Fatalf("action %q with attestation %+v, expected valid=%v, got %v", tc.action, tc.attestation, tc.valid, err)
		}
	}
}

func TestReplicaAckExclusionIsBackwardCompatibleAndSigned(t *testing.T) {
	member := ClusterMember{HostID: "member-1", Status: "ready"}
	encoded, err := json.Marshal(member)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "replica_ack_excluded") {
		t.Fatalf("false value changed canonical JSON: %s", encoded)
	}
	var decoded ClusterMember
	if err = json.Unmarshal([]byte(`{"host_id":"member-1","status":"ready"}`), &decoded); err != nil || decoded.ReplicaAckExcluded {
		t.Fatalf("member without the field did not default to mandatory ACK: %#v, %v", decoded, err)
	}

	base := ClusterAuthorityReplica{Membership: ClusterMembership{ClusterID: "cluster-1", MasterHostID: "member-2", Generation: 4,
		Members: []ClusterMember{{HostID: "member-1", Status: "ready"}, {HostID: "member-2", Status: "ready"}}}}
	before, err := base.ContentDigest()
	if err != nil {
		t.Fatal(err)
	}
	base.Membership.Members[0].ReplicaAckExcluded = true
	after, err := base.ContentDigest()
	if err != nil {
		t.Fatal(err)
	}
	if before == after {
		t.Fatal("authority replica digest did not bind replica ACK exclusion")
	}
}

func TestSnapshotAdmissionRefusalIsBoundedAndCannotComplete(t *testing.T) {
	reservation := ClusterVMRecoveryReservation{
		OperationID: "snapshot_1", Kind: "snapshot-create", OwnerOperationOrder: 1, ClusterID: "cluster-1", VMID: "11111111-1111-4111-8111-111111111111",
		OwnerHostID: "host-a", Epoch: 1, SpecSHA256: strings.Repeat("a", 64), DiskIdentitySHA256: strings.Repeat("b", 64),
		IntentSHA256: strings.Repeat("c", 64), AdmissionRefusal: "name-in-use",
	}
	if err := reservation.Valid(); err != nil {
		t.Fatalf("valid name denial: %v", err)
	}
	evidence := ClusterVMRecoveryEvidence{Reservation: reservation, Outcome: "failed-before-effects", JournalSHA256: strings.Repeat("d", 64)}
	if err := evidence.Valid(); err != nil {
		t.Fatalf("valid no-effect denial evidence: %v", err)
	}
	evidence.Outcome = "completed"
	if err := evidence.Valid(); err == nil {
		t.Fatal("denied snapshot admission accepted completed native evidence")
	}
	for _, mutate := range []func(*ClusterVMRecoveryReservation){
		func(r *ClusterVMRecoveryReservation) { r.AdmissionRefusal = "unknown" },
		func(r *ClusterVMRecoveryReservation) { r.Kind = "snapshot-revert" },
	} {
		invalid := reservation
		mutate(&invalid)
		if err := invalid.Valid(); err == nil {
			t.Fatalf("invalid refusal reservation accepted: %#v", invalid)
		}
	}
}

func TestClusterVMSnapshotDependenciesAreCanonicalAndBounded(t *testing.T) {
	spec := validSpec()
	spec.Disks = append(spec.Disks, VMDisk{StorageID: "storage-z", Name: "data", SizeGiB: 4, Bus: "virtio", BootOrder: 3})
	spec.NICs = append(spec.NICs, VMNIC{NetworkID: "network-a", Model: "virtio"})
	spec.DriversMediaID = "media-b"
	got, err := ClusterVMSnapshotDependenciesForSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	want := ClusterVMSnapshotDependencies{
		StorageIDs: []string{"s", "storage-z"},
		NetworkIDs: []string{"n", "network-a"},
		MediaIDs:   []string{"m", "media-b"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("dependencies = %#v, want %#v", got, want)
	}
	empty := spec
	empty.MediaID, empty.DriversMediaID, empty.NICs = "", "", nil
	got, err = ClusterVMSnapshotDependenciesForSpec(empty)
	if err != nil || got.MediaIDs == nil || got.NetworkIDs == nil || len(got.MediaIDs) != 0 || len(got.NetworkIDs) != 0 {
		t.Fatalf("empty dependency sets must remain explicit: %#v (%v)", got, err)
	}

	for _, tc := range []struct {
		deps  ClusterVMSnapshotDependencies
		valid bool
	}{
		{ClusterVMSnapshotDependencies{StorageIDs: []string{"z", "a"}}, false},
		{ClusterVMSnapshotDependencies{NetworkIDs: []string{"n", "n"}}, false},
		{ClusterVMSnapshotDependencies{MediaIDs: []string{"bad/id"}}, false},
		{ClusterVMSnapshotDependencies{StorageIDs: []string{}, NetworkIDs: nil, MediaIDs: []string{}}, false},
		{ClusterVMSnapshotDependencies{StorageIDs: []string{"repo-1"}, NetworkIDs: []string{}, MediaIDs: []string{}}, true},
	} {
		if (tc.deps.Valid() == nil) != tc.valid {
			t.Fatalf("dependency validity mismatch: %#v", tc.deps)
		}
	}
}

func TestClusterJoinCommandRequiresTheWholeInvitation(t *testing.T) {
	join := ClusterCommand{RequestID: "join-1", Action: "join", MemberHostID: "member-1", MasterURL: "https://master.example.test", ClusterCAPEM: "-----BEGIN CERTIFICATE-----", Invitation: "invitation", PeerOrigin: "https://member.example.test"}
	// A join carries no membership record: the joining host is not a member yet.
	if err := join.Valid(); err != nil {
		t.Fatalf("valid cluster join: %v", err)
	}
	for name, mutate := range map[string]func(*ClusterCommand){
		"no request":      func(c *ClusterCommand) { c.RequestID = "" },
		"no member":       func(c *ClusterCommand) { c.MemberHostID = "" },
		"long member":     func(c *ClusterCommand) { c.MemberHostID = string(make([]byte, 129)) },
		"no master":       func(c *ClusterCommand) { c.MasterURL = "" },
		"no CA":           func(c *ClusterCommand) { c.ClusterCAPEM = "" },
		"no invitation":   func(c *ClusterCommand) { c.Invitation = "" },
		"long invitation": func(c *ClusterCommand) { c.Invitation = string(make([]byte, 8193)) },
		"long origin":     func(c *ClusterCommand) { c.PeerOrigin = string(make([]byte, 513)) },
		"unknown action":  func(c *ClusterCommand) { c.Action = "leave" },
	} {
		invalid := join
		mutate(&invalid)
		if err := invalid.Valid(); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestClusterStorageLeaseRequiresStableDistinctHostIDsAndExactNFSIdentity(t *testing.T) {
	identity := StorageIdentity{NFS: &NFSStorageIdentity{Server: "nfs.example.test", Export: "/exports/vms", FilesystemID: "0:42"}}
	lease := &ClusterStorageLeaseConfig{
		Repositories: []ClusterStorageLeaseRepository{{RepositoryID: "repo-1", RepositoryGeneration: 3, RepositoryIdentity: identity,
			Lockspace: ClusterStorageLeaseLockspaceName("cluster-1", "repo-1")}},
		AuthorityRepositoryID: "repo-1", IOTimeoutSeconds: 10, HostDeadSeconds: 60, FenceTimeoutSeconds: 120,
	}
	membership := ClusterMembership{ClusterID: "cluster-1", MasterHostID: "master-1", Generation: 4,
		StorageLease: lease,
		Members: []ClusterMember{
			{HostID: "master-1", Hostname: "master-1", SanlockHostID: 1, CertificateSHA256: strings.Repeat("a", 64), Generation: 4, Status: "ready"},
			{HostID: "member-1", Hostname: "member-1", SanlockHostID: 2, CertificateSHA256: strings.Repeat("b", 64), Generation: 4, Status: "ready"},
		},
	}
	if err := membership.Valid(); err != nil {
		t.Fatalf("valid lease membership rejected: %v", err)
	}
	for name, change := range map[string]func(*ClusterMembership){
		"duplicate host lease ID":    func(m *ClusterMembership) { m.Members[1].SanlockHostID = 1 },
		"out of range host lease ID": func(m *ClusterMembership) { m.Members[1].SanlockHostID = ClusterSanlockMaxHostID + 1 },
		"missing host lease ID":      func(m *ClusterMembership) { m.Members[1].SanlockHostID = 0 },
		"non-NFS repository": func(m *ClusterMembership) {
			m.StorageLease.Repositories[0].RepositoryIdentity = StorageIdentity{SMB: &SMBStorageIdentity{Server: "files.example.test", Share: "vms", FilesystemID: "1"}}
		},
		"wrong lockspace": func(m *ClusterMembership) { m.StorageLease.Repositories[0].Lockspace = "client-path" },
		"unsorted repositories": func(m *ClusterMembership) {
			m.StorageLease.Repositories = append(m.StorageLease.Repositories,
				ClusterStorageLeaseRepository{RepositoryID: "repo-0", RepositoryGeneration: 1, RepositoryIdentity: identity, Lockspace: ClusterStorageLeaseLockspaceName("cluster-1", "repo-0")})
		},
		"bound shorter than dead interval": func(m *ClusterMembership) { m.StorageLease.FenceTimeoutSeconds = 59 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := membership
			bad.Members = append([]ClusterMember(nil), membership.Members...)
			copyLease := *lease
			bad.StorageLease = &copyLease
			change(&bad)
			if bad.Valid() == nil {
				t.Fatal("unsafe lease membership accepted")
			}
		})
	}
}

// Every host's watchdog report crosses the cluster's own mTLS, so the master bounds it before it
// records it: the classification is a closed set and the strings are bounded.
func TestAWatchdogReportIsBounded(t *testing.T) {
	if err := (ClusterHostWatchdog{Kind: ClusterWatchdogHardware, Device: "watchdog0", TimeoutSeconds: 30}).Valid(); err != nil {
		t.Fatalf("a valid watchdog report was refused: %v", err)
	}
	for name, report := range map[string]ClusterHostWatchdog{
		"an unsupported kind":  {Kind: "titanium"},
		"an empty kind":        {},
		"a newline in a field": {Kind: ClusterWatchdogHardware, Driver: "iTCO\nwdt"},
		"an absurd timeout":    {Kind: ClusterWatchdogHardware, TimeoutSeconds: 99999},
	} {
		if report.Valid() == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
}

func TestVMSnapshotRequestAndCatalogDescriptorAreBounded(t *testing.T) {
	request := VMSnapshotRequest{Name: "before-upgrade", Description: "pre-upgrade checkpoint"}
	if err := request.Valid(); err != nil {
		t.Fatalf("valid snapshot request refused: %v", err)
	}
	for name, bad := range map[string]VMSnapshotRequest{
		"empty name":       {},
		"padded name":      {Name: " snapshot"},
		"long name":        {Name: strings.Repeat("x", 65)},
		"long description": {Name: "valid", Description: strings.Repeat("x", 513)},
		"NUL name":         {Name: "bad\x00name"},
	} {
		t.Run(name, func(t *testing.T) {
			if bad.Valid() == nil {
				t.Fatal("invalid snapshot metadata was accepted")
			}
		})
	}
	descriptor := ClusterVMSnapshot{
		ID: "operation-1", VMID: "11111111-1111-4111-8111-111111111111", Name: request.Name,
		Description: request.Description, CreatedAt: time.Now().UTC(), SpecRevision: 2,
		SpecSHA256: strings.Repeat("a", 64), DiskIdentitySHA256: strings.Repeat("b", 64),
	}
	if err := descriptor.Valid(); err != nil {
		t.Fatalf("valid snapshot descriptor refused: %v", err)
	}
	badDescriptor := descriptor
	badDescriptor.ID = "../snapshot"
	if badDescriptor.Valid() == nil {
		t.Fatal("path-like snapshot ID was accepted")
	}
	if err := (VMSnapshotRequest{Description: "only a note"}).ValidFor("snapshot-create"); err != nil {
		t.Fatalf("a create with no name asks Core to name it: %v", err)
	}
	if (VMSnapshotRequest{SnapshotID: "snap-1"}).ValidFor("snapshot-create") == nil || (VMSnapshotRequest{}).Valid() == nil {
		t.Fatal("an unnamed request must stay refused where a stored name is required")
	}
	digest, err := ClusterVMSnapshotDescriptorSHA256(descriptor)
	if err != nil {
		t.Fatal(err)
	}
	captured := descriptor
	captured.Capture, captured.CaptureNote = SnapshotCaptureCrash, "Freeze failed"
	if err := captured.Valid(); err != nil {
		t.Fatalf("recorded capture refused: %v", err)
	}
	if capturedDigest, _ := ClusterVMSnapshotDescriptorSHA256(captured); capturedDigest == digest {
		t.Fatal("the capture is not part of the descriptor digest")
	}
	if raw, _ := json.Marshal(descriptor); strings.Contains(string(raw), "capture") {
		t.Fatal("an entry recorded before captures must omit both fields")
	}
	for name, bad := range map[string]ClusterVMSnapshot{
		"unknown capture":   {Capture: "memory"},
		"note with nothing": {CaptureNote: "why"},
		"long note":         {Capture: SnapshotCaptureCrash, CaptureNote: strings.Repeat("x", SnapshotCaptureNoteLimit+1)},
		"NUL note":          {Capture: SnapshotCaptureCrash, CaptureNote: "bad\x00note"},
	} {
		entry := descriptor
		entry.Capture, entry.CaptureNote = bad.Capture, bad.CaptureNote
		if entry.Valid() == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestClusterVMSnapshotRevertSpecPreservesCurrentOperationalSettings(t *testing.T) {
	captured := validSpec()
	captured.Name = "old-name"
	captured.Description = "old description"
	captured.Tags = []string{"old"}
	captured.Autostart = true
	captured.CPU.Count = 2
	captured.Memory.SizeMiB = 4096
	captured.Revision = 1
	captured.NICs = []VMNIC{{NetworkID: "old-network", Model: "e1000", MAC: "52:54:00:00:00:01"}}
	captured.MediaID, captured.DriversMediaID = "old-install", "old-drivers"
	captured.Boot.SecureBoot = SecureBootOn

	current := validSpec()
	current.Name = "renamed"
	current.Description = "current description"
	current.Tags = []string{"current", "operator"}
	current.Autostart = false
	current.StartAfterCreate = true
	current.CPU.Count = 4
	current.Memory.SizeMiB = 8192
	current.Revision = 3
	current.NICs = []VMNIC{{NetworkID: "current-network", Model: "virtio", MAC: "52:54:00:00:00:02", MTU: 9000}}
	current.MediaID, current.DriversMediaID = "", ""
	current.Disks = append(current.Disks, VMDisk{StorageID: "s", Name: "later", SizeGiB: 10, Bus: "virtio", BootOrder: 3})

	got, err := ClusterVMSnapshotRevertSpec(captured, current)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != current.ID || got.ClusterID != current.ClusterID || got.HostID != current.HostID || got.Name != current.Name ||
		got.Description != current.Description || !reflect.DeepEqual(got.Tags, current.Tags) || got.Autostart != current.Autostart ||
		got.StartAfterCreate != current.StartAfterCreate || got.Revision != current.Revision+1 {
		t.Fatalf("revert changed current identity/presentation fields: %#v", got)
	}
	if !reflect.DeepEqual(got.Disks, captured.Disks) || got.Boot != captured.Boot || got.GuestOS != captured.GuestOS {
		t.Fatalf("revert did not restore captured disks and boot profile: %#v", got)
	}
	if !reflect.DeepEqual(got.CPU, current.CPU) || got.Memory != current.Memory || !reflect.DeepEqual(got.NICs, current.NICs) ||
		got.MediaID != current.MediaID || got.DriversMediaID != current.DriversMediaID {
		t.Fatalf("revert changed current allocation or attachments: %#v", got)
	}
	if _, err := ClusterVMSnapshotRevertSpec(captured, func() VMCreateSpec { v := current; v.ID = "other"; return v }()); err == nil {
		t.Fatal("revert accepted a captured spec for another VM")
	}
}

// Physical devices are host hardware: a revert keeps the ones the VM holds now, whatever the point held.
func TestClusterVMSnapshotRevertSpecKeepsCurrentDevices(t *testing.T) {
	graphics := VMDevice{Address: "0000:0a:00.0", VendorID: "10de", DeviceID: "2204"}
	audio := VMDevice{Address: "0000:0a:00.1", VendorID: "10de", DeviceID: "10f0"}
	nic := VMDevice{Address: "0000:03:00.0", VendorID: "8086", DeviceID: "1521"}
	for name, test := range map[string]struct{ captured, current []VMDevice }{
		"none to some":    {nil, []VMDevice{graphics, audio}},
		"some to none":    {[]VMDevice{graphics, audio}, nil},
		"one to another":  {[]VMDevice{nic}, []VMDevice{graphics, audio}},
		"same devices":    {[]VMDevice{graphics}, []VMDevice{graphics}},
		"different count": {[]VMDevice{graphics, audio}, []VMDevice{graphics}},
	} {
		captured, current := validSpec(), validSpec()
		captured.Devices, current.Devices = test.captured, test.current
		current.Revision = 2
		got, err := ClusterVMSnapshotRevertSpec(captured, current)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !slices.Equal(got.Devices, current.Devices) {
			t.Errorf("%s: revert result holds %+v, want the current %+v", name, got.Devices, current.Devices)
		}
		if err := ValidateClusterVMSnapshotRevertResult(captured, current, got); err != nil {
			t.Errorf("%s: recorded result rejected: %v", name, err)
		}
	}
}

func TestValidateClusterVMSnapshotRevertResultKeepsRecordedIntent(t *testing.T) {
	captured, current := validSpec(), validSpec()
	captured.CPU.Count, captured.Memory.SizeMiB = 2, 4096
	captured.NICs = []VMNIC{{NetworkID: "old-network", Model: "e1000"}}
	captured.MediaID, captured.DriversMediaID = "old-install", "old-drivers"
	current.Revision = 4
	current.MediaID, current.DriversMediaID = "current-install", ""
	result, err := ClusterVMSnapshotRevertSpec(captured, current)
	if err != nil {
		t.Fatal(err)
	}
	for _, capturedAllocation := range []bool{false, true} {
		recorded := result
		if capturedAllocation {
			recorded.CPU, recorded.Memory = captured.CPU, captured.Memory
			recorded.NICs = captured.NICs
			recorded.MediaID, recorded.DriversMediaID = captured.MediaID, captured.DriversMediaID
		}
		if err := ValidateClusterVMSnapshotRevertResult(captured, current, recorded); err != nil {
			t.Fatalf("recorded result was reinterpreted: %v", err)
		}
		for name, mutate := range map[string]func(*VMCreateSpec){
			"placement": func(v *VMCreateSpec) { v.HostID = "other-host" },
			"revision":  func(v *VMCreateSpec) { v.Revision++ },
			"disk identity": func(v *VMCreateSpec) {
				v.Disks = []VMDisk{{StorageID: "other-storage", Name: "system", SizeGiB: 20, Bus: "virtio", BootOrder: 2}}
			},
			"firmware":   func(v *VMCreateSpec) { v.Boot.Firmware = "bios" },
			"allocation": func(v *VMCreateSpec) { v.Memory.SizeMiB = 16384 },
			"attachment": func(v *VMCreateSpec) { v.MediaID = "unrecorded-install" },
		} {
			tampered := recorded
			mutate(&tampered)
			if err := ValidateClusterVMSnapshotRevertResult(captured, current, tampered); err == nil {
				t.Errorf("accepted modified recorded %s (captured allocation %t)", name, capturedAllocation)
			}
		}
	}
}

func TestRecordedSnapshotRevertWithExplicitlyEmptyCapturedNICs(t *testing.T) {
	captured, current := validSpec(), validSpec()
	captured.NICs = []VMNIC{}
	captured.CPU.Count = 2
	current.Revision = 4
	recorded, err := ClusterVMSnapshotRevertSpec(captured, current)
	if err != nil {
		t.Fatal(err)
	}
	recorded.CPU = captured.CPU
	recorded.Memory = captured.Memory
	// The admitted full-configuration policy copied an empty capture with append-to-nil.
	recorded.NICs = nil
	recorded.MediaID, recorded.DriversMediaID = captured.MediaID, captured.DriversMediaID
	if err := ValidateClusterVMSnapshotRevertResult(captured, current, recorded); err != nil {
		t.Fatalf("genuine recorded result with an empty captured NIC inventory was rejected: %v", err)
	}
}

func TestVMSnapshotRevertRequestBindsCurrentTargetDescriptor(t *testing.T) {
	descriptor := ClusterVMSnapshot{
		ID: "snap-old", VMID: "11111111-1111-4111-8111-111111111111", Name: "renamed-point",
		CreatedAt: time.Now().UTC(), SpecRevision: 2, SpecSHA256: strings.Repeat("a", 64), DiskIdentitySHA256: strings.Repeat("b", 64),
		Dependencies: &ClusterVMSnapshotDependencies{StorageIDs: []string{"repo-1"}, NetworkIDs: []string{}, MediaIDs: []string{}},
	}
	request := VMSnapshotRequest{SnapshotID: descriptor.ID, Target: &descriptor}
	if err := request.ValidFor("snapshot-revert"); err != nil {
		t.Fatalf("valid revert target refused: %v", err)
	}
	if err := request.ValidFor("snapshot-delete"); err != nil {
		t.Fatalf("valid delete target refused: %v", err)
	}
	bad := request
	bad.Target = nil
	if bad.ValidFor("snapshot-revert") == nil {
		t.Fatal("revert target without its current catalog descriptor accepted")
	}
	if bad.ValidFor("snapshot-delete") == nil {
		t.Fatal("delete target without its current catalog descriptor accepted")
	}
	bad = request
	changed := descriptor
	changed.ID = "snap-other"
	bad.Target = &changed
	if bad.ValidFor("snapshot-revert") == nil {
		t.Fatal("descriptor ID mismatch accepted")
	}
	if request.Valid() == nil {
		t.Fatal("revert payload accepted as a create request")
	}
	withName := request
	withName.Name = "named"
	if withName.ValidFor("snapshot-revert") == nil {
		t.Fatal("revert accepted a create name")
	}
	if withName.ValidFor("snapshot-delete") == nil {
		t.Fatal("delete accepted a create name")
	}
	metadata := VMSnapshotRequest{SnapshotID: descriptor.ID, Name: "renamed-point", Description: "catalog note"}
	if err := metadata.ValidFor("snapshot-metadata"); err != nil {
		t.Fatalf("valid metadata update refused: %v", err)
	}
	metadata.Target = &descriptor
	if metadata.ValidFor("snapshot-metadata") == nil {
		t.Fatal("metadata update accepted a target")
	}
}

func TestClusterVMRecoveryRevertReservationAndEvidenceAreBound(t *testing.T) {
	reservation := ClusterVMRecoveryReservation{
		OperationID: "revert-op", Kind: "snapshot-revert", OwnerOperationOrder: 8, ClusterID: "cluster-1",
		VMID: "11111111-1111-4111-8111-111111111111", OwnerHostID: "host-a", Epoch: 2, SpecRevision: 3,
		SpecSHA256: strings.Repeat("a", 64), DiskIdentitySHA256: strings.Repeat("b", 64), IntentSHA256: strings.Repeat("c", 64),
		TargetSnapshotID: "snap-old", TargetSnapshotSHA256: strings.Repeat("d", 64), ResultSpecSHA256: strings.Repeat("e", 64),
	}
	if err := reservation.Valid(); err != nil {
		t.Fatalf("valid revert reservation refused: %v", err)
	}
	result := validSpec()
	result.ID = reservation.VMID
	result.ClusterID = reservation.ClusterID
	result.HostID = reservation.OwnerHostID
	result.Revision = 4
	specSHA, _, err := snapshotSpecDigests(result)
	if err != nil {
		t.Fatal(err)
	}
	reservation.ResultSpecSHA256 = specSHA
	evidence := ClusterVMRecoveryEvidence{Reservation: reservation, Outcome: "completed", JournalSHA256: strings.Repeat("f", 64), ResultSpec: &result}
	if err := evidence.Valid(); err != nil {
		t.Fatalf("valid revert result refused: %v", err)
	}
	changed := result
	changed.Name = "unrequested name"
	evidence.ResultSpec = &changed
	if evidence.Valid() == nil {
		t.Fatal("result spec differing from the reserved digest was accepted")
	}
	evidence = ClusterVMRecoveryEvidence{Reservation: reservation, Outcome: "failed-before-effects", JournalSHA256: strings.Repeat("f", 64)}
	if err := evidence.Valid(); err != nil {
		t.Fatalf("valid no-effect revert evidence refused: %v", err)
	}
	for name, mutate := range map[string]func(*ClusterVMRecoveryReservation){
		"missing target":        func(r *ClusterVMRecoveryReservation) { r.TargetSnapshotID = "" },
		"missing target digest": func(r *ClusterVMRecoveryReservation) { r.TargetSnapshotSHA256 = "" },
		"missing result digest": func(r *ClusterVMRecoveryReservation) { r.ResultSpecSHA256 = "" },
		"zero owner order":      func(r *ClusterVMRecoveryReservation) { r.OwnerOperationOrder = 0 },
	} {
		bad := reservation
		mutate(&bad)
		if bad.Valid() == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestClusterVMRecoveryDeleteReservationAndEvidenceAreBound(t *testing.T) {
	reservation := ClusterVMRecoveryReservation{
		OperationID: "delete-op", Kind: "snapshot-delete", OwnerOperationOrder: 9, ClusterID: "cluster-1",
		VMID: "11111111-1111-4111-8111-111111111111", OwnerHostID: "host-a", Epoch: 2, SpecRevision: 3,
		SpecSHA256: strings.Repeat("a", 64), DiskIdentitySHA256: strings.Repeat("b", 64), IntentSHA256: strings.Repeat("c", 64),
		TargetSnapshotID: "snap-old", TargetSnapshotSHA256: strings.Repeat("d", 64),
	}
	if err := reservation.Valid(); err != nil {
		t.Fatalf("valid delete reservation refused: %v", err)
	}
	evidence := ClusterVMRecoveryEvidence{Reservation: reservation, Outcome: "completed", JournalSHA256: strings.Repeat("f", 64)}
	if err := evidence.Valid(); err != nil {
		t.Fatalf("valid completed delete evidence refused: %v", err)
	}
	withSnapshot := evidence
	withSnapshot.Snapshot = &ClusterVMSnapshot{
		ID: "snap-old", VMID: reservation.VMID, Name: "point", CreatedAt: time.Now().UTC(),
		SpecSHA256: strings.Repeat("a", 64), DiskIdentitySHA256: strings.Repeat("b", 64),
	}
	if withSnapshot.Valid() == nil {
		t.Fatal("completed delete accepted a catalog descriptor")
	}
	withResult := evidence
	result := validSpec()
	withResult.ResultSpec = &result
	if withResult.Valid() == nil {
		t.Fatal("completed delete accepted a result VM definition")
	}
	evidence = ClusterVMRecoveryEvidence{Reservation: reservation, Outcome: "failed-before-effects", JournalSHA256: strings.Repeat("f", 64)}
	if err := evidence.Valid(); err != nil {
		t.Fatalf("valid no-effect delete evidence refused: %v", err)
	}
	for name, mutate := range map[string]func(*ClusterVMRecoveryReservation){
		"missing target":        func(r *ClusterVMRecoveryReservation) { r.TargetSnapshotID = "" },
		"missing target digest": func(r *ClusterVMRecoveryReservation) { r.TargetSnapshotSHA256 = "" },
		"result digest present": func(r *ClusterVMRecoveryReservation) { r.ResultSpecSHA256 = strings.Repeat("e", 64) },
		"zero owner order":      func(r *ClusterVMRecoveryReservation) { r.OwnerOperationOrder = 0 },
		"same operation ID":     func(r *ClusterVMRecoveryReservation) { r.OperationID = r.TargetSnapshotID },
	} {
		bad := reservation
		mutate(&bad)
		if bad.Valid() == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func snapshotSpecDigests(spec VMCreateSpec) (string, string, error) {
	if err := ValidateVMSpec(spec); err != nil {
		return "", "", err
	}
	b, err := json.Marshal(spec)
	if err != nil {
		return "", "", err
	}
	d, err := json.Marshal(spec.Disks)
	if err != nil {
		return "", "", err
	}
	specHash, diskHash := sha256.Sum256(b), sha256.Sum256(d)
	return hex.EncodeToString(specHash[:]), hex.EncodeToString(diskHash[:]), nil
}

func TestJoinAbandonRequestRequiresOnlyHostClusterAndOperation(t *testing.T) {
	valid := ClusterRequest{RequestID: "join-1", ClusterID: "source-1", HostID: "member-1", Action: "join-abandon"}
	if err := valid.Valid(); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*ClusterRequest){
		func(r *ClusterRequest) { r.RequestID = "" },
		func(r *ClusterRequest) { r.ClusterID = "" },
		func(r *ClusterRequest) { r.HostID = "" },
		func(r *ClusterRequest) { r.MemberHostID = "other" },
		func(r *ClusterRequest) { r.MasterURL = "https://master.example.test" },
		func(r *ClusterRequest) { r.StorageFiles = &StorageFilesRequest{} },
	} {
		request := valid
		change(&request)
		if err := request.Valid(); err == nil {
			t.Fatalf("invalid join abandonment accepted: %+v", request)
		}
	}
}

func TestSnapshotRevertFlagsApplyOnlyToRevert(t *testing.T) {
	target := ClusterVMSnapshot{
		ID: "snap-old", VMID: "11111111-1111-4111-8111-111111111111", Name: "point",
		CreatedAt: time.Now().UTC(), SpecRevision: 2, SpecSHA256: strings.Repeat("a", 64), DiskIdentitySHA256: strings.Repeat("b", 64),
		Dependencies: &ClusterVMSnapshotDependencies{StorageIDs: []string{"repo-1"}, NetworkIDs: []string{}, MediaIDs: []string{}},
	}
	revert := VMSnapshotRequest{SnapshotID: target.ID, Target: &target, StopFirst: true, SafetySnapshot: true}
	if err := revert.ValidFor("snapshot-revert"); err != nil {
		t.Fatalf("a revert may stop the VM and keep a safety snapshot: %v", err)
	}
	for _, kind := range []string{"snapshot-delete", "snapshot-create", "snapshot-metadata"} {
		request := revert
		if kind != "snapshot-delete" {
			request = VMSnapshotRequest{Name: "x", StopFirst: true}
		}
		if err := request.ValidFor(kind); err == nil {
			t.Fatalf("%s must refuse the revert-only flags", kind)
		}
	}
}

func TestVMSnapshotBulkDeleteValidation(t *testing.T) {
	target := ClusterVMSnapshot{
		ID: "snap-1", VMID: "11111111-1111-4111-8111-111111111111", Name: "point",
		CreatedAt: time.Now().UTC(), SpecRevision: 2, SpecSHA256: strings.Repeat("a", 64), DiskIdentitySHA256: strings.Repeat("b", 64),
		Dependencies: &ClusterVMSnapshotDependencies{StorageIDs: []string{"repo-1"}, NetworkIDs: []string{}, MediaIDs: []string{}},
	}
	clone := &SnapshotCloneRequest{NewVMID: "22222222-2222-4222-8222-222222222222", NewVMName: "copy", StorageID: "repo-1"}
	validBulk := VMSnapshotRequest{SnapshotIDs: []string{"snap-1", "snap-2"}}
	if err := validBulk.ValidBulkDelete(); err != nil {
		t.Fatalf("valid bulk delete refused: %v", err)
	}
	if validBulk.ValidFor("snapshot-delete") == nil {
		t.Fatal("ValidFor(snapshot-delete) must require a bound single target and refuse bulk snapshot_ids")
	}
	thirtyTwo := make([]string, 32)
	for i := range thirtyTwo {
		thirtyTwo[i] = "snap-" + string(rune('a'+i%26)) + string(rune('0'+i/26))
	}
	if err := (VMSnapshotRequest{SnapshotIDs: thirtyTwo}).ValidBulkDelete(); err != nil {
		t.Fatalf("32 distinct snapshot IDs refused: %v", err)
	}
	if (VMSnapshotRequest{Name: "create", SnapshotIDs: []string{"snap-1"}}).Valid() == nil {
		t.Fatal("Valid() accepted non-empty snapshot_ids")
	}
	if (VMSnapshotRequest{SnapshotIDs: []string{"snap-1"}}).ValidFor("snapshot-create") == nil {
		t.Fatal("snapshot-create accepted snapshot_ids")
	}
	if (VMSnapshotRequest{SnapshotID: target.ID, Target: &target, SnapshotIDs: []string{"snap-1"}}).ValidFor("snapshot-revert") == nil {
		t.Fatal("snapshot-revert accepted snapshot_ids")
	}
	if (VMSnapshotRequest{SnapshotID: target.ID, Target: &target, SnapshotIDs: []string{"snap-1"}}).ValidFor("snapshot-delete") == nil {
		t.Fatal("single-target snapshot-delete accepted snapshot_ids")
	}
	if (VMSnapshotRequest{SnapshotID: target.ID, Target: &target, Clone: clone, SnapshotIDs: []string{"snap-1"}}).ValidFor("snapshot-clone") == nil {
		t.Fatal("snapshot-clone accepted snapshot_ids")
	}
	if (VMSnapshotRequest{SnapshotID: target.ID, Name: "renamed", SnapshotIDs: []string{"snap-1"}}).ValidFor("snapshot-metadata") == nil {
		t.Fatal("snapshot-metadata accepted snapshot_ids")
	}
	for name, bad := range map[string]VMSnapshotRequest{
		"empty":        {},
		"both ids":     {SnapshotID: "snap-1", SnapshotIDs: []string{"snap-2"}},
		"with target":  {SnapshotIDs: []string{"snap-1"}, Target: &target},
		"33 ids":       {SnapshotIDs: append(slices.Clone(thirtyTwo), "snap-extra")},
		"duplicate id": {SnapshotIDs: []string{"snap-1", "snap-1"}},
		"invalid id":   {SnapshotIDs: []string{"snap-1", "../bad"}},
		"empty item":   {SnapshotIDs: []string{""}},
		"with name":    {SnapshotIDs: []string{"snap-1"}, Name: "x"},
		"with desc":    {SnapshotIDs: []string{"snap-1"}, Description: "x"},
		"with clone":   {SnapshotIDs: []string{"snap-1"}, Clone: clone},
		"stop first":   {SnapshotIDs: []string{"snap-1"}, StopFirst: true},
		"safety snap":  {SnapshotIDs: []string{"snap-1"}, SafetySnapshot: true},
	} {
		if bad.ValidBulkDelete() == nil {
			t.Errorf("%s was accepted by ValidBulkDelete", name)
		}
	}
}

func TestClusterMaintenanceCommandValid(t *testing.T) {
	valid := ClusterCommand{RequestID: "req-1", Action: "maintenance", MemberHostID: "member-2", Enabled: true, Membership: ClusterMembership{MasterHostID: "master-1"}}
	if err := valid.Valid(); err != nil {
		t.Fatalf("a well-formed maintenance command was refused: %v", err)
	}
	// Disabling carries no membership either, and an expected generation is optional.
	exit := valid
	exit.Enabled, exit.ExpectedVersion = false, 7
	if err := exit.Valid(); err != nil {
		t.Fatalf("exit was refused: %v", err)
	}
	for name, bad := range map[string]ClusterCommand{
		"no request":  {Action: "maintenance", MemberHostID: "member-2", Membership: ClusterMembership{MasterHostID: "master-1"}},
		"no master":   {RequestID: "req-1", Action: "maintenance", MemberHostID: "member-2"},
		"no member":   {RequestID: "req-1", Action: "maintenance", Membership: ClusterMembership{MasterHostID: "master-1"}},
		"long master": {RequestID: "req-1", Action: "maintenance", MemberHostID: "member-2", Membership: ClusterMembership{MasterHostID: strings.Repeat("m", 129)}},
		"long member": {RequestID: "req-1", Action: "maintenance", MemberHostID: strings.Repeat("h", 129), Membership: ClusterMembership{MasterHostID: "master-1"}},
	} {
		if err := bad.Valid(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// Every other action keeps its full membership requirement.
	if err := (ClusterCommand{RequestID: "req-1", Action: "member-join", Membership: ClusterMembership{MasterHostID: "master-1"}}).Valid(); err == nil {
		t.Error("a member-join without a valid membership was accepted")
	}
}

func TestClusterCommandValidatesPromotion(t *testing.T) {
	if err := (ClusterCommand{RequestID: "r1", Action: "promote", MemberHostID: "member-1", FenceConfirmed: true}).Valid(); err != nil {
		t.Fatalf("promote was refused: %v", err)
	}
	if err := (ClusterCommand{RequestID: "r4", Action: "promote"}).Valid(); err == nil {
		t.Fatal("a promote command without a member was accepted")
	}
}

func TestReplicaContentDigestIgnoresPerMemberSecrets(t *testing.T) {
	replica := ClusterAuthorityReplica{
		ClusterID: "cluster-1", MasterHostID: "master-1", Generation: 4, MemberHostID: "member-1",
		Membership: ClusterMembership{ClusterID: "cluster-1", MasterHostID: "master-1", Generation: 2},
		VMs:        json.RawMessage(`{}`),
	}
	base, err := replica.ContentDigest()
	if err != nil {
		t.Fatal(err)
	}
	// The cluster CA key is sealed per member, so two members of one generation must still
	// report the same digest.
	addressed := replica
	addressed.MemberHostID = "member-2"
	addressed.CAKeyWrapped = &ClusterWrappedKey{Ciphertext: "aaaa"}
	other, err := addressed.ContentDigest()
	if err != nil {
		t.Fatal(err)
	}
	if other != base {
		t.Fatal("per-member sealed material changed the replica's content digest")
	}
}

func TestClusterCommandValidatesASnapshotSettlement(t *testing.T) {
	valid := ClusterCommand{RequestID: "settle-1", Action: "snapshot-settle", Membership: ClusterMembership{MasterHostID: "master-1"},
		SnapshotSettle: &ClusterVMSnapshotSettleRequest{VMID: "11111111-1111-4111-8111-111111111111", Outcome: SnapshotSettlePivoted}}
	if err := valid.Valid(); err != nil {
		t.Fatalf("valid settlement: %v", err)
	}
	valid.SnapshotSettle.Outcome = SnapshotSettleNotPivoted
	if err := valid.Valid(); err != nil {
		t.Fatalf("valid settlement: %v", err)
	}
	for name, mutate := range map[string]func(*ClusterCommand){
		"no request ID": func(c *ClusterCommand) { c.RequestID = "" },
		"no master":     func(c *ClusterCommand) { c.Membership.MasterHostID = "" },
		"no settlement": func(c *ClusterCommand) { c.SnapshotSettle = nil },
		"no VM": func(c *ClusterCommand) {
			c.SnapshotSettle = &ClusterVMSnapshotSettleRequest{Outcome: SnapshotSettlePivoted}
		},
		"another outcome": func(c *ClusterCommand) {
			c.SnapshotSettle = &ClusterVMSnapshotSettleRequest{VMID: "vm-1", Outcome: "maybe"}
		},
		"no outcome": func(c *ClusterCommand) { c.SnapshotSettle = &ClusterVMSnapshotSettleRequest{VMID: "vm-1"} },
	} {
		bad := valid
		mutate(&bad)
		if bad.Valid() == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestClusterTagColourRequestValid(t *testing.T) {
	for _, v := range []ClusterTagColourRequest{
		{ClusterID: "c1", Tag: "arr", Colour: "#8e4ec6"},
		{ClusterID: "c1", Tag: "arr"},
	} {
		check(t, fmt.Sprintf("%+v", v), v.Valid(), true)
	}
	for _, v := range []ClusterTagColourRequest{
		{ClusterID: "c1", Tag: "Arr", Colour: "#8e4ec6"},
		{ClusterID: "c1", Tag: "", Colour: "#8e4ec6"},
		{ClusterID: "c1", Tag: strings.Repeat("a", 33), Colour: "#8e4ec6"},
		{ClusterID: "c1", Tag: "arr", Colour: "#8E4EC6"},
		{ClusterID: "c1", Tag: "arr", Colour: "8e4ec6"},
		{ClusterID: "c1", Tag: "arr", Colour: "#8e4ec"},
		{Tag: "arr", Colour: "#8e4ec6"},
	} {
		check(t, fmt.Sprintf("%+v", v), v.Valid(), false)
	}
}

func TestValidTagColours(t *testing.T) {
	colours := map[string]string{}
	for i := range ClusterTagColoursMax {
		colours[fmt.Sprintf("tag-%d", i)] = "#8e4ec6"
	}
	check(t, "256 entries", ValidTagColours(colours), true)
	colours["one-more"] = "#8e4ec6"
	check(t, "257 entries", ValidTagColours(colours), false)
	check(t, "bad key", ValidTagColours(map[string]string{"Arr": "#8e4ec6"}), false)
	check(t, "bad value", ValidTagColours(map[string]string{"arr": "#8E4EC6"}), false)
	check(t, "empty value", ValidTagColours(map[string]string{"arr": ""}), false)

	membership := ClusterMembership{ClusterID: "c1", MasterHostID: "h1", Generation: 1, Members: []ClusterMember{{HostID: "h1", CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"}}}
	check(t, "membership without colours", membership.Valid(), true)
	membership.TagColours = map[string]string{"arr": "#8e4ec6"}
	check(t, "membership with colours", membership.Valid(), true)
	membership.TagColours["arr"] = "purple"
	check(t, "membership with a bad colour", membership.Valid(), false)
}

func transferMembership() ClusterMembership {
	return ClusterMembership{ClusterID: "cluster-1", MasterHostID: "host-a", Generation: 3, Members: []ClusterMember{
		{HostID: "host-a", Hostname: "host-a", CertificateSHA256: strings.Repeat("a", 64), Generation: 3, Status: "ready"},
		{HostID: "host-b", Hostname: "host-b", CertificateSHA256: strings.Repeat("b", 64), Generation: 3, Status: "ready"},
	}}
}

func transferNotice() ClusterAuthorityNotice {
	return ClusterAuthorityNotice{
		ClusterID: "cluster-1", OperationID: "op-1", Action: "promote", FromHostID: "host-a",
		ToHostID: "host-b", TargetHostID: "host-b", AuthorityGeneration: 7,
		Membership: transferMembership(), IssuedAt: time.Unix(1700000000, 0).UTC(), Signature: "c2ln",
	}
}

func TestClusterAuthorityNoticeValidMatrix(t *testing.T) {
	if err := transferNotice().Valid(); err != nil {
		t.Fatalf("a complete notice was refused: %v", err)
	}
	cases := map[string]func(*ClusterAuthorityNotice){
		"no cluster":    func(n *ClusterAuthorityNotice) { n.ClusterID = "" },
		"no operation":  func(n *ClusterAuthorityNotice) { n.OperationID = "" },
		"wrong action":  func(n *ClusterAuthorityNotice) { n.Action = "demote" },
		"no issuer":     func(n *ClusterAuthorityNotice) { n.FromHostID = "" },
		"no addressee":  func(n *ClusterAuthorityNotice) { n.ToHostID = "" },
		"no target":     func(n *ClusterAuthorityNotice) { n.TargetHostID = "" },
		"no generation": func(n *ClusterAuthorityNotice) { n.AuthorityGeneration = 0 },
		"unsigned":      func(n *ClusterAuthorityNotice) { n.Signature = "" },
		"long cluster":  func(n *ClusterAuthorityNotice) { n.ClusterID = strings.Repeat("p", 129) },
		"long host":     func(n *ClusterAuthorityNotice) { n.ToHostID = strings.Repeat("h", 129) },
	}
	for name, break_ := range cases {
		notice := transferNotice()
		break_(&notice)
		if err := notice.Valid(); err == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
}

// Every field a host acts on is inside the signature, so a notice cannot be re-addressed,
// renumbered or given another membership in transit.
func TestClusterAuthorityNoticeSigningBytesCoverEveryDecision(t *testing.T) {
	base, err := transferNotice().SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	changes := map[string]func(*ClusterAuthorityNotice){
		"cluster":    func(n *ClusterAuthorityNotice) { n.ClusterID = "cluster-2" },
		"operation":  func(n *ClusterAuthorityNotice) { n.OperationID = "op-2" },
		"action":     func(n *ClusterAuthorityNotice) { n.Action = "eject" },
		"issuer":     func(n *ClusterAuthorityNotice) { n.FromHostID = "host-c" },
		"addressee":  func(n *ClusterAuthorityNotice) { n.ToHostID = "host-c" },
		"target":     func(n *ClusterAuthorityNotice) { n.TargetHostID = "host-c" },
		"generation": func(n *ClusterAuthorityNotice) { n.AuthorityGeneration = 8 },
		"membership": func(n *ClusterAuthorityNotice) { n.Membership.MasterHostID = "host-b" },
		"member row": func(n *ClusterAuthorityNotice) { n.Membership.Members[1].Status = "ejected" },
		"issued at":  func(n *ClusterAuthorityNotice) { n.IssuedAt = n.IssuedAt.Add(time.Second) },
	}
	for name, change := range changes {
		notice := transferNotice()
		notice.Membership.Members = append([]ClusterMember(nil), notice.Membership.Members...)
		change(&notice)
		b, err := notice.SigningBytes()
		if err != nil {
			t.Fatal(err)
		}
		if string(b) == string(base) {
			t.Fatalf("changing the %s left the signed bytes identical", name)
		}
	}
	// The signature itself is never part of what it signs.
	signed := transferNotice()
	signed.Signature = "another"
	b, err := signed.SigningBytes()
	if err != nil || string(b) != string(base) {
		t.Fatalf("the signature is inside its own signed bytes (%v)", err)
	}
}

func TestClusterTransferRequestValidMatrix(t *testing.T) {
	notice := transferNotice()
	for _, action := range []string{"activate", "repoint", "leave"} {
		request := ClusterTransferRequest{OperationID: "op-1", Action: action, Notice: notice}
		if err := request.Valid(); err != nil {
			t.Fatalf("%s was refused: %v", action, err)
		}
		mismatched := request
		mismatched.Notice.OperationID = "op-2"
		if err := mismatched.Valid(); err == nil {
			t.Fatalf("%s accepted a notice for another operation", action)
		}
		unsigned := request
		unsigned.Notice.Signature = ""
		if err := unsigned.Valid(); err == nil {
			t.Fatalf("%s accepted an unsigned notice", action)
		}
	}
	// An abort carries no notice: it asks a host what it did, and the answer is its own.
	if err := (ClusterTransferRequest{OperationID: "op-1", Action: "abort"}).Valid(); err != nil {
		t.Fatalf("abort was refused: %v", err)
	}
	if err := (ClusterTransferRequest{OperationID: "op-1", Action: "promote"}).Valid(); err == nil {
		t.Fatal("an unknown transfer action was accepted")
	}
	if err := (ClusterTransferRequest{Action: "abort"}).Valid(); err == nil {
		t.Fatal("a transfer without an operation was accepted")
	}
}

func TestClusterCommandTransferActions(t *testing.T) {
	for _, action := range []string{"master-change", "eject", "transfer-cancel"} {
		command := ClusterCommand{RequestID: "r", Action: action, MemberHostID: "host-b", Membership: ClusterMembership{MasterHostID: "host-a"}}
		if err := command.Valid(); err != nil {
			t.Fatalf("%s was refused: %v", action, err)
		}
		withoutMaster := command
		withoutMaster.Membership = ClusterMembership{}
		if err := withoutMaster.Valid(); err == nil {
			t.Fatalf("%s was accepted without the cluster master", action)
		}
		withoutTarget := command
		withoutTarget.MemberHostID = ""
		if err := withoutTarget.Valid(); err == nil {
			t.Fatalf("%s was accepted without a target host", action)
		}
	}
	// The existing actions keep their own rules.
	if err := (ClusterCommand{RequestID: "r", Action: "member-join", Membership: transferMembership()}).Valid(); err != nil {
		t.Fatalf("member-join changed: %v", err)
	}
	if err := (ClusterCommand{RequestID: "r", Action: "handover"}).Valid(); err == nil {
		t.Fatal("an invented cluster command action was accepted")
	}
}
