// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func validSnapshotPolicy() SnapshotPolicy {
	return SnapshotPolicy{
		ID: "pol-1", Name: "Nightly", Enabled: true, TimeZone: "Europe/Berlin", Revision: 1, Keep: 7,
		Rule: BackupScheduleRule{Frequency: BackupScheduleDaily, Hour: 3}, VMIDs: []string{"vm-1", "vm-2"},
	}
}

func TestSnapshotPolicyValidation(t *testing.T) {
	if err := validSnapshotPolicy().Valid(); err != nil {
		t.Fatalf("valid policy refused: %v", err)
	}
	for name, mutate := range map[string]func(*SnapshotPolicy){
		"keep 0":               func(p *SnapshotPolicy) { p.Keep = 0 },
		"keep above the limit": func(p *SnapshotPolicy) { p.Keep = SnapshotPolicyKeepMax + 1 },
		"unknown time zone":    func(p *SnapshotPolicy) { p.TimeZone = "Mars/Olympus" },
		"empty time zone":      func(p *SnapshotPolicy) { p.TimeZone = "" },
		"bad rule":             func(p *SnapshotPolicy) { p.Rule.Minute = 60 },
		"weekly without days":  func(p *SnapshotPolicy) { p.Rule.Frequency = BackupScheduleWeekly },
		"no VMs":               func(p *SnapshotPolicy) { p.VMIDs = nil },
		"duplicate VM":         func(p *SnapshotPolicy) { p.VMIDs = []string{"vm-1", "vm-1"} },
		"too many VMs":         func(p *SnapshotPolicy) { p.VMIDs = make([]string, SnapshotPolicyMaxVMs+1) },
		"no revision":          func(p *SnapshotPolicy) { p.Revision = 0 },
		"bad ID":               func(p *SnapshotPolicy) { p.ID = "../x" },
		"empty name":           func(p *SnapshotPolicy) { p.Name = "" },
		"run for another VM": func(p *SnapshotPolicy) {
			p.Runs = []SnapshotPolicyVMRun{{VMID: "vm-9", OperationID: "sso-1", Status: SnapshotRunPending, Slot: time.Unix(1, 0)}}
		},
		"run with bad status": func(p *SnapshotPolicy) {
			p.Runs = []SnapshotPolicyVMRun{{VMID: "vm-1", OperationID: "sso-1", Status: "done", Slot: time.Unix(1, 0)}}
		},
		"prune for another VM": func(p *SnapshotPolicy) {
			p.Prunes = []SnapshotPolicyPrune{{VMID: "vm-9", SnapshotID: "s", OperationID: "ssp-1"}}
		},
		"overlong prune error": func(p *SnapshotPolicy) { p.PruneError = strings.Repeat("x", 513) },
		"two prunes for one VM": func(p *SnapshotPolicy) {
			p.Prunes = []SnapshotPolicyPrune{{VMID: "vm-1", SnapshotID: "s1", OperationID: "ssp-1"}, {VMID: "vm-1", SnapshotID: "s1", OperationID: "ssp-2"}}
		},
		"overlong run error": func(p *SnapshotPolicy) {
			p.Runs = []SnapshotPolicyVMRun{{VMID: "vm-1", OperationID: "sso-1", Status: SnapshotRunPending, Slot: time.Unix(1, 0), Error: strings.Repeat("x", SnapshotRunErrorMax+1)}}
		},
		// The bound is the encoded size an authority page holds, not the raw bytes.
		"run error escaping past the bound": func(p *SnapshotPolicy) {
			p.Runs = []SnapshotPolicyVMRun{{VMID: "vm-1", OperationID: "sso-1", Status: SnapshotRunPending, Slot: time.Unix(1, 0), Error: strings.Repeat("<", SnapshotRunErrorMax/6+1)}}
		},
		"prune error escaping past the bound": func(p *SnapshotPolicy) { p.PruneError = strings.Repeat(`"`, 257) },
	} {
		policy := validSnapshotPolicy()
		mutate(&policy)
		if policy.Valid() == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if (DeleteSnapshotPolicyRequest{PolicyID: "pol-1", Confirmation: "Nightly"}).Valid() != nil || (DeleteSnapshotPolicyRequest{PolicyID: "../x"}).Valid() == nil {
		t.Fatal("delete request validation")
	}
}

func TestSnapshotOriginIsPartOfTheCreateAndTheCatalogEntry(t *testing.T) {
	for origin, id := range map[string]string{"": "", SnapshotOriginSchedule: "pol-1", SnapshotOriginBackup: "run-1"} {
		if !ValidSnapshotOrigin(origin, id) {
			t.Errorf("origin %q/%q refused", origin, id)
		}
	}
	for _, pair := range [][2]string{{"", "pol-1"}, {SnapshotOriginSchedule, ""}, {SnapshotOriginSchedule, "../x"}, {SnapshotOriginBackup, ""}, {SnapshotOriginBackup, "a/b"}, {"manual", "run-1"}} {
		if ValidSnapshotOrigin(pair[0], pair[1]) {
			t.Errorf("origin %q/%q accepted", pair[0], pair[1])
		}
	}
	if err := (VMSnapshotRequest{Origin: SnapshotOriginSchedule, OriginID: "pol-1"}).ValidFor("snapshot-create"); err != nil {
		t.Fatalf("scheduled create: %v", err)
	}
	if err := (VMSnapshotRequest{Origin: SnapshotOriginSchedule}).ValidFor("snapshot-create"); err == nil {
		t.Fatal("scheduled create without a policy was accepted")
	}
	point := ClusterVMSnapshot{ID: "snap-1", VMID: "vm-1", Name: "a", CreatedAt: time.Unix(1, 0).UTC(), SpecSHA256: strings.Repeat("a", 64), DiskIdentitySHA256: strings.Repeat("b", 64)}
	manual, err := ClusterVMSnapshotDescriptorSHA256(point)
	if err != nil {
		t.Fatal(err)
	}
	point.Origin, point.OriginID = SnapshotOriginSchedule, "pol-1"
	scheduled, err := ClusterVMSnapshotDescriptorSHA256(point)
	if err != nil || scheduled == manual {
		t.Fatalf("the descriptor digest must cover the origin: %v", err)
	}
	point.OriginID = ""
	if point.Valid() == nil {
		t.Fatal("scheduled entry without its policy was accepted")
	}
}

func TestSnapshotOperationIDsAreStablePerSlot(t *testing.T) {
	slot := time.Date(2026, 10, 21, 3, 0, 0, 0, time.UTC)
	a := SnapshotOccurrenceID("pol-1", "vm-1", slot)
	if a != SnapshotOccurrenceID("pol-1", "vm-1", slot.In(time.FixedZone("x", 7200))) || !ValidSnapshotOperationID(a) {
		t.Fatalf("occurrence ID = %q", a)
	}
	for _, other := range []string{SnapshotOccurrenceID("pol-2", "vm-1", slot), SnapshotOccurrenceID("pol-1", "vm-2", slot), SnapshotOccurrenceID("pol-1", "vm-1", slot.Add(24*time.Hour))} {
		if other == a {
			t.Fatal("distinct slots share an operation ID")
		}
	}
	p := SnapshotPruneID("pol-1", "vm-1", "snap-1", slot)
	if !ValidSnapshotOperationID(p) || p == SnapshotPruneID("pol-1", "vm-1", "snap-1", slot.Add(24*time.Hour)) || p == SnapshotPruneID("pol-1", "vm-1", "snap-2", slot) {
		t.Fatalf("prune ID = %q", p)
	}
}

// A policy at every bound, with a run and a retention delete for each of 256 VMs of the longest
// IDs and times with the widest offset, is one authority frame: it must fit a page, or every save
// of the cluster's authority fails and scheduling stops cluster-wide.
func TestSnapshotPolicyAtItsBoundsFitsAnAuthorityPage(t *testing.T) {
	zone := time.FixedZone("", 5*3600+1800)
	at := time.Date(2026, 10, 21, 3, 0, 0, 123456789, zone)
	policy := validSnapshotPolicy()
	policy.ID, policy.ClusterID, policy.Name = strings.Repeat("p", 64), strings.Repeat("q", 128), strings.Repeat("n", 200)
	policy.TimeZone, policy.Rule = "America/Argentina/Buenos_Aires", BackupScheduleRule{Frequency: BackupScheduleDaily, Hour: 3}
	policy.NextDispatchAt, policy.LastDispatchAt, policy.CreatedAt, policy.UpdatedAt = at, at, at, at
	policy.PruneError = strings.Repeat("e", 512)
	policy.VMIDs, policy.Runs, policy.Prunes = nil, nil, nil
	for i := range SnapshotPolicyMaxVMs {
		vm := fmt.Sprintf("%0128d", i)
		policy.VMIDs = append(policy.VMIDs, vm)
		policy.Runs = append(policy.Runs, SnapshotPolicyVMRun{
			VMID: vm, Slot: at, OperationID: fmt.Sprintf("%064d", i), Status: SnapshotRunDispatched,
			Error: strings.Repeat("r", SnapshotRunErrorMax), Missed: 99999, FirstAttemptAt: at, UpdatedAt: at,
		})
		policy.Prunes = append(policy.Prunes, SnapshotPolicyPrune{VMID: vm, SnapshotID: fmt.Sprintf("%064d", i), OperationID: fmt.Sprintf("%064d", i+1000), DispatchedAt: at})
	}
	if err := policy.Valid(); err != nil {
		t.Fatalf("policy at its bounds: %v", err)
	}
	raw, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw)+5 > ClusterBackupPageLimit {
		t.Fatalf("a policy at its bounds is %d bytes, past one %d byte page", len(raw)+5, ClusterBackupPageLimit)
	}
}

func TestClusterBackupAuthorityCarriesSnapshotPolicies(t *testing.T) {
	policy := validSnapshotPolicy()
	if err := (ClusterBackupAuthority{SnapshotPolicies: []SnapshotPolicy{policy}}).Valid(); err != nil {
		t.Fatalf("authority with a policy: %v", err)
	}
	if (ClusterBackupAuthority{SnapshotPolicies: []SnapshotPolicy{policy, policy}}).Valid() == nil {
		t.Fatal("duplicate policy was accepted")
	}
	policy.Keep = 0
	if (ClusterBackupAuthority{SnapshotPolicies: []SnapshotPolicy{policy}}).Valid() == nil {
		t.Fatal("invalid policy was accepted")
	}
	manifest := ClusterBackupManifest{SHA256: strings.Repeat("a", 64), PageCount: 1, TotalBytes: 100, SnapshotPolicies: 1}
	if err := manifest.Valid(); err != nil {
		t.Fatalf("manifest: %v", err)
	}
	manifest.SnapshotPolicies = ClusterSnapshotMaxPolicies + 1
	if manifest.Valid() == nil {
		t.Fatal("manifest above the policy bound was accepted")
	}
	manifest.SnapshotPolicies = -1
	if manifest.Valid() == nil {
		t.Fatal("negative policy count was accepted")
	}
}

func TestBackupSnapshotIDsDeriveFromTheRunAndAreValid(t *testing.T) {
	a, b := BackupSnapshotID("run-1"), BackupSnapshotID("run-2")
	if a == b || a != BackupSnapshotID("run-1") || !ValidSnapshotOperationID(a) {
		t.Fatalf("snapshot IDs %q %q", a, b)
	}
	p := BackupSnapshotPruneID("run-1", a)
	if p == BackupSnapshotPruneID("run-2", a) || p == BackupSnapshotPruneID("run-1", b) || p == a || !ValidSnapshotOperationID(p) {
		t.Fatalf("prune ID %q", p)
	}
	run := BackupRun{OperationID: "run-1", Kind: BackupKindBackupNow, ClusterID: "cluster", RepositoryID: "repo", Stage: "reserved", Status: "pending",
		CreatedAt: time.Now(), SnapshotID: a, SnapshotName: "Backup 2026-10-21 03:00:00 UTC", SnapshotError: "x"}
	if err := run.Valid(); err != nil {
		t.Fatal(err)
	}
	run.SnapshotID = "../x"
	if run.Valid() == nil {
		t.Fatal("a snapshot ID that is not an operation ID was accepted")
	}
}
