// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"strings"
	"testing"
)

func sharedLVMRegistration() StorageRegistration {
	return StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "host-1", Name: "SAN", Kind: StorageKindISCSI, Generation: 1,
		Source: StorageSource{ISCSI: &ISCSIStorageSource{Portal: "san.example.test:3260", TargetIQN: "iqn.2026-10.test:nex.shared", LUN: 1,
			WWID: "3600508b400105e210000900000490000", Mode: ISCSIModeSharedLVM, VolumeGroup: "nex_0123456789abcdef0123456789abcdef"}}}
}

func TestSharedLVMRegistrationValidation(t *testing.T) {
	s := sharedLVMRegistration()
	if err := ValidateStorageRegistration(s, false); err != nil {
		t.Fatalf("member import of a shared volume group rejected: %v", err)
	}
	if !IsSharedLVM(s) || !IsClusterSharedStorage(s) {
		t.Fatal("shared LVM is not cluster-shared storage")
	}
	stored := s
	stored.Path = "/dev/" + s.Source.ISCSI.VolumeGroup
	if ValidateStorageRegistration(stored, false) == nil || ValidateStoredStorageRegistration(stored, false) != nil {
		t.Fatal("volume group path was accepted from a client or rejected from Core state")
	}
	stored.Path = "/var/lib/nex/storage/repo-1"
	if ValidateStoredStorageRegistration(stored, false) == nil {
		t.Fatal("stored shared LVM accepted a path other than its volume group")
	}
	for name, edit := range map[string]func(*ISCSIStorageSource){
		"omitted mode":    func(v *ISCSIStorageSource) { v.Mode = "" },
		"exclusive mode":  func(v *ISCSIStorageSource) { v.Mode = "exclusive" },
		"no volume group": func(v *ISCSIStorageSource) { v.VolumeGroup = "" },
		"foreign group":   func(v *ISCSIStorageSource) { v.VolumeGroup = "vg_data" },
		"unknown mode":    func(v *ISCSIStorageSource) { v.Mode = "clustered" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := sharedLVMRegistration()
			edit(bad.Source.ISCSI)
			if ValidateStorageRegistration(bad, false) == nil {
				t.Fatal("invalid shared LVM source accepted")
			}
		})
	}
	withCHAP := sharedLVMRegistration()
	withCHAP.CredentialReceipt = "receipt-1"
	if ValidateStorageRegistration(withCHAP, false) == nil {
		t.Fatal("shared LVM accepted a CHAP credential its members could never receive")
	}
}

func TestSharedLVMRegistrationRequestNeedsInitializationOrImport(t *testing.T) {
	request := sharedLVMRegistration()
	request.ID, request.Generation, request.Source.ISCSI.VolumeGroup = "", 0, ""
	wwid := request.Source.ISCSI.WWID
	initialization := &StorageInitializationRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "INITIALIZE " + wwid}
	if err := ValidateStorageRegistrationRequest(request, initialization, nil); err != nil {
		t.Fatalf("confirmed shared LVM initialization rejected: %v", err)
	}
	if ValidateStorageRegistrationRequest(request, nil, nil) == nil {
		t.Fatal("shared LVM registered without initializing or importing the LUN")
	}
	named := request
	source := *request.Source.ISCSI
	source.VolumeGroup = "nex_0123456789abcdef0123456789abcdef"
	named.Source.ISCSI = &source
	if ValidateStorageRegistrationRequest(named, nil, nil) == nil || ValidateStorageRegistrationRequest(named, initialization, nil) == nil {
		t.Fatal("a client named the volume group Core generates")
	}
	for name, change := range map[string]func(*StorageInitializationRequest){
		"wrong confirmation": func(i *StorageInitializationRequest) { i.Confirmation = "INITIALIZE other" },
		"no size":            func(i *StorageInitializationRequest) { i.ExpectedSizeBytes = 0 },
	} {
		bad := *initialization
		change(&bad)
		if ValidateStorageRegistrationRequest(request, &bad, nil) == nil {
			t.Fatalf("%s accepted", name)
		}
	}

	// An import names the volume group inspection found; Core still assigns the repository ID.
	imported := &StorageImportRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "IMPORT " + wwid}
	if err := ValidateStorageRegistrationRequest(named, nil, imported); err != nil {
		t.Fatalf("confirmed import rejected: %v", err)
	}
	if ValidateStorageRegistrationRequest(named, initialization, imported) == nil {
		t.Fatal("one request both erased and imported a LUN")
	}
	withID := named
	withID.ID = "client-repo"
	for name, tc := range map[string]struct {
		s StorageRegistration
		i StorageImportRequest
	}{
		"initialize confirmation": {named, StorageImportRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "INITIALIZE " + wwid}},
		"other LUN confirmation":  {named, StorageImportRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "IMPORT other"}},
		"no size":                 {named, StorageImportRequest{Confirmation: "IMPORT " + wwid}},
		"client repository ID":    {withID, *imported},
		"no volume group":         {request, *imported},
	} {
		if ValidateStorageRegistrationRequest(tc.s, nil, &tc.i) == nil {
			t.Fatalf("import with %s accepted", name)
		}
	}
	// Member import keeps working: the master's repository carries its ID and volume group.
	if err := ValidateStorageRegistrationRequest(sharedLVMRegistration(), nil, nil); err != nil {
		t.Fatalf("member import refused: %v", err)
	}
}

func TestSharedLVMUpdatePreservesInitializationIdentity(t *testing.T) {
	for _, change := range []string{"rename", "into-shared", "out-of-shared", "volume-group", "portal", "additional-portals", "target", "lun", "wwid", "credentials"} {
		t.Run(change, func(t *testing.T) {
			current, next := sharedLVMRegistration(), sharedLVMRegistration()
			next.Name = "Renamed SAN"
			request := StorageLifecycleRequest{Action: "update", RepositoryID: current.ID, ClusterID: current.ClusterID, HostID: current.HostID, ExpectedGeneration: 1}
			switch change {
			case "into-shared":
				current = storageRegistration(StorageKindNFS)
			case "out-of-shared":
				next = storageRegistration(StorageKindNFS)
				next.ID = current.ID
			case "volume-group":
				next.Source.ISCSI.VolumeGroup = "nex_ffffffffffffffffffffffffffffffff"
			case "portal":
				next.Source.ISCSI.Portal = "other-san.example.test"
			case "additional-portals":
				next.Source.ISCSI.AdditionalPortals = []string{"san-b.example.test:3260"}
			case "target":
				next.Source.ISCSI.TargetIQN = "iqn.2026-10.test:other"
			case "lun":
				next.Source.ISCSI.LUN++
			case "wwid":
				next.Source.ISCSI.WWID += "1"
			case "credentials":
				request.CredentialReceipt = "receipt-1"
			}
			request.Registration = &next
			err := ValidateStorageUpdate(current, request)
			if (err == nil) != (change == "rename") {
				t.Fatalf("update %s: %v", change, err)
			}
		})
	}
}

func TestISCSIAdditionalPortalValidation(t *testing.T) {
	for name, tc := range map[string]struct {
		primary string
		portals []string
		valid   bool
	}{
		"single path":      {"san.example.test:3260", nil, true},
		"two paths":        {"san.example.test:3260", []string{"192.0.2.20:3260"}, true},
		"four paths":       {"san.example.test", []string{"192.0.2.20:3260", "198.51.100.20:3260", "san-b.example.test:3261"}, true},
		"five paths":       {"san.example.test:3260", []string{"192.0.2.20:3260", "192.0.2.21:3260", "192.0.2.22:3260", "192.0.2.23:3260"}, false},
		"duplicate":        {"san.example.test:3260", []string{"192.0.2.20:3260", "192.0.2.20:3260"}, false},
		"primary repeated": {"san.example.test:3260", []string{"san.example.test:3260"}, false},
		"primary default":  {"SAN.example.test", []string{"san.example.test:3260"}, false},
		"no port":          {"san.example.test:3260", []string{"192.0.2.20"}, false},
		"uppercase":        {"san.example.test:3260", []string{"SAN-B.example.test:3260"}, false},
		"padded port":      {"san.example.test:3260", []string{"192.0.2.20:03260"}, false},
		"port zero":        {"san.example.test:3260", []string{"192.0.2.20:0"}, false},
		"bad host":         {"san.example.test:3260", []string{"san_b.example.test:3260"}, false},
		"empty":            {"san.example.test:3260", []string{""}, false},
		"ipv6":             {"san.example.test:3260", []string{"2001:db8::1:3260"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			s := sharedLVMRegistration()
			s.Source.ISCSI.Portal, s.Source.ISCSI.AdditionalPortals = tc.primary, tc.portals
			if err := ValidateStorageRegistration(s, false); (err == nil) != tc.valid {
				t.Fatalf("portals %q: %v", tc.portals, err)
			}
		})
	}
}

func TestStorageInitializationResultValidation(t *testing.T) {
	valid := func() StorageInitializationResult {
		storage := sharedLVMRegistration()
		return StorageInitializationResult{OperationID: "initialize-1", ClusterID: storage.ClusterID, HostID: storage.HostID,
			Name: storage.Name, Status: "needs_attention", Error: "write interrupted\ninspect the recorded outcome",
			Stage: "initializing", Source: storage.Source, ExpectedSizeBytes: 1 << 40}
	}
	for _, state := range []struct {
		status, stage string
		unnamed       bool
	}{
		{"pending", "validating", false},
		{"needs_attention", "initializing", true},
		{"failed", "", true},
	} {
		result := valid()
		result.Status, result.Stage = state.status, state.stage
		if state.unnamed {
			result.Source.ISCSI.VolumeGroup = ""
		}
		if err := result.Valid(); err != nil {
			t.Fatalf("recoverable result status=%s stage=%s: %v", state.status, state.stage, err)
		}
		if state.unnamed && result.Source.ISCSI.VolumeGroup != "" {
			t.Fatal("validation invented a recorded volume group")
		}
	}
	bounded := valid()
	bounded.OperationID, bounded.ClusterID, bounded.HostID = strings.Repeat("i", 128), strings.Repeat("p", 128), strings.Repeat("h", 128)
	bounded.Name, bounded.Error = strings.Repeat("n", 200), strings.Repeat("e", 4096)
	bounded.Source.ISCSI.TargetIQN = "iqn." + strings.Repeat("t", 219)
	bounded.Source.ISCSI.Portal, bounded.Source.ISCSI.WWID = strings.Repeat("p", 253), strings.Repeat("w", 255)
	bounded.Source.ISCSI.LUN = 0
	if err := bounded.Valid(); err != nil {
		t.Fatalf("bounded observation or LUN zero refused: %v", err)
	}
	for name, change := range map[string]func(*StorageInitializationResult){
		"missing operation": func(r *StorageInitializationResult) { r.OperationID = "" },
		"invalid cluster":   func(r *StorageInitializationResult) { r.ClusterID = "../cluster" },
		"long host":         func(r *StorageInitializationResult) { r.HostID = strings.Repeat("h", 129) },
		"missing name":      func(r *StorageInitializationResult) { r.Name = " " },
		"long name":         func(r *StorageInitializationResult) { r.Name = strings.Repeat("n", 201) },
		"control name":      func(r *StorageInitializationResult) { r.Name = "SAN\nother" },
		"long error":        func(r *StorageInitializationResult) { r.Error = strings.Repeat("e", 4097) },
		"completed status":  func(r *StorageInitializationResult) { r.Status = "succeeded" },
		"unknown status":    func(r *StorageInitializationResult) { r.Status = "unknown" },
		"unknown stage":     func(r *StorageInitializationResult) { r.Stage = "formatting" },
		"no size":           func(r *StorageInitializationResult) { r.ExpectedSizeBytes = 0 },
		"no source":         func(r *StorageInitializationResult) { r.Source = StorageSource{} },
		"mixed source": func(r *StorageInitializationResult) {
			r.Source.NFS = &NFSStorageSource{Server: "nfs.example.test", Export: "/repo"}
		},
		"omitted mode":   func(r *StorageInitializationResult) { r.Source.ISCSI.Mode = "" },
		"exclusive mode": func(r *StorageInitializationResult) { r.Source.ISCSI.Mode = "exclusive" },
		"foreign group":  func(r *StorageInitializationResult) { r.Source.ISCSI.VolumeGroup = "vg_data" },
		"long target":    func(r *StorageInitializationResult) { r.Source.ISCSI.TargetIQN = "iqn." + strings.Repeat("t", 220) },
		"long portal":    func(r *StorageInitializationResult) { r.Source.ISCSI.Portal = strings.Repeat("p", 254) },
		"long WWID":      func(r *StorageInitializationResult) { r.Source.ISCSI.WWID = strings.Repeat("w", 256) },
	} {
		t.Run(name, func(t *testing.T) {
			result := valid()
			change(&result)
			if result.Valid() == nil {
				t.Fatal("invalid initialization recovery result was admitted")
			}
		})
	}
}

func TestISCSIRegistrationTargetValidation(t *testing.T) {
	for _, tc := range []struct {
		name, target string
		valid        bool
	}{
		{"223 bytes", "iqn." + strings.Repeat("a", 219), true},
		{"224 bytes", "iqn." + strings.Repeat("a", 220), false},
		{"control", "iqn.test:\vtarget", false},
		{"delete", "iqn.test:\x7ftarget", false},
		{"unicode", "iqn.test:tárget", false},
		{"slash", "iqn.test:/target", false},
		{"backslash", "iqn.test:\\target", false},
		{"space", "iqn.test: target", false},
		{"prefix", "target.example.test", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := sharedLVMRegistration()
			s.Source.ISCSI.TargetIQN = tc.target
			if err := ValidateStorageRegistration(s, false); (err == nil) != tc.valid {
				t.Fatalf("registration target acceptance = %v, want %v: %v", err == nil, tc.valid, err)
			}
			if err := ValidateStoredStorageRegistration(s, false); (err == nil) != tc.valid {
				t.Fatalf("stored registration target acceptance = %v, want %v: %v", err == nil, tc.valid, err)
			}
			s.ID, s.Generation, s.Source.ISCSI.VolumeGroup = "", 0, ""
			i := &StorageInitializationRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "INITIALIZE " + s.Source.ISCSI.WWID}
			if err := ValidateStorageRegistrationRequest(s, i, nil); (err == nil) != tc.valid {
				t.Fatalf("initialization target acceptance = %v, want %v: %v", err == nil, tc.valid, err)
			}
		})
	}
}

func TestStorageInitializationResultRetainsOnlyPrewriteFailedTargets(t *testing.T) {
	for _, target := range []string{"iqn." + strings.Repeat("a", 220), "iqn.test:\vtarget", "iqn.test:tárget"} {
		for _, status := range []string{"failed", "pending", "needs_attention"} {
			for _, stage := range []string{"", "validating", "initializing"} {
				s := sharedLVMRegistration()
				s.Source.ISCSI.TargetIQN = target
				r := StorageInitializationResult{OperationID: "initialize-1", ClusterID: s.ClusterID, HostID: s.HostID, Name: s.Name,
					Status: status, Stage: stage, Error: "invalid iSCSI storage source", Source: s.Source, ExpectedSizeBytes: 1 << 40}
				want := status == "failed" && stage == "validating"
				if err := r.Valid(); (err == nil) != want {
					t.Fatalf("target %q status %s stage %s acceptance = %v, want %v: %v", target, status, stage, err == nil, want, err)
				}
				if r.Source.ISCSI.TargetIQN != target {
					t.Fatal("validation changed the recorded target")
				}
			}
		}
	}
	for name, change := range map[string]func(*StorageInitializationResult){
		"unsafe target": func(r *StorageInitializationResult) { r.Source.ISCSI.TargetIQN = "iqn.test:/target" },
		"bad portal":    func(r *StorageInitializationResult) { r.Source.ISCSI.Portal = "../portal" },
		"bad WWID":      func(r *StorageInitializationResult) { r.Source.ISCSI.WWID = "" },
		"bad mode":      func(r *StorageInitializationResult) { r.Source.ISCSI.Mode = "" },
		"bad group":     func(r *StorageInitializationResult) { r.Source.ISCSI.VolumeGroup = "foreign" },
		"mixed source":  func(r *StorageInitializationResult) { r.Source.NFS = &NFSStorageSource{} },
	} {
		t.Run(name, func(t *testing.T) {
			s := sharedLVMRegistration()
			s.Source.ISCSI.TargetIQN = "iqn." + strings.Repeat("a", 220)
			r := StorageInitializationResult{OperationID: "initialize-1", ClusterID: s.ClusterID, HostID: s.HostID, Name: s.Name,
				Status: "failed", Stage: "validating", Source: s.Source, ExpectedSizeBytes: 1 << 40}
			change(&r)
			if r.Valid() == nil {
				t.Fatal("historical failure allowance bypassed non-target validation")
			}
		})
	}
}
