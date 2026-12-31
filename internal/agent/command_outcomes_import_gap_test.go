// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestImportGapCommandOutcomeFamilies(t *testing.T) {
	kinds := []string{"apps-host", "app-install", "app-update", "app-power", "app-remove", "app-move", "cluster-join", "cluster-maintenance", "cluster-update", "cluster-transfer", "cluster-promote", "cluster-migrate", "cluster-migrate-site", "cluster-migrate-site-cancel", "cluster-migrate-site-cleanup", "cluster-evacuate", "cluster-recover", "cluster-snapshot-settle", "cluster-controller-handover", "cluster-rename", "cluster-ha", "cluster-ha-approval", "snapshot-policy-upsert", "snapshot-policy-pause", "snapshot-policy-delete", "storage-zfs-provision", "storage-zfs-replace", "storage-import-vms", "host-image-update", "host-system-disk-replace", "bond-create", "bond-update", "bond-remove", "bond-network-create", "bond-network-resume", "bond-network-cancel", "network-remove", "network-update", "network-map", "vm-delete", "management-network"}
	for _, kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			for _, status := range []string{"pending", "running", "needs_attention", "failed", "succeeded"} {
				cmd := protocol.Command{OperationID: "core-operation", Kind: kind}
				journal := map[string]JournalEntry{cmd.OperationID: {Command: &cmd, Status: status, Error: "Core detail", Acknowledged: true}}
				got := commandOutcomes(journal, nil)
				wantStatus := status
				if status == "pending" {
					wantStatus = "queued"
				}
				if len(got) != 1 || got[0].Kind != kind || got[0].OperationID != cmd.OperationID || got[0].Status != wantStatus || got[0].Error != "Core detail" {
					t.Fatalf("%s: %+v", status, got)
				}
				if !reflect.DeepEqual(got, commandOutcomes(journal, nil)) {
					t.Fatal("unstable replay")
				}
				native := []protocol.ManagedOutcome{{OperationID: cmd.OperationID, Kind: kind, Status: "needs_attention", Error: "engine authority"}}
				want := slices.Clone(native)
				if status == "pending" {
					want[0].Status, want[0].Error = "queued", "Core detail" // it still runs here again
				}
				if merged := commandOutcomes(journal, native); !reflect.DeepEqual(merged, want) {
					t.Fatalf("replaced authoritative engine outcome: %+v", merged)
				}
			}
		})
	}
}

func TestImportGapCommandOutcomeExcludesInternalWork(t *testing.T) {
	for _, tc := range []struct {
		kind, id string
		peer     bool
	}{
		{"cluster-member-join", "internal", false}, {"cluster-storage-reconcile", "internal", false},
		{"vm-update", vmhost.MigrationJournalID("move"), false}, {"app-power", "peer", true}, {"refresh-inventory", "internal", false},
	} {
		cmd := protocol.Command{OperationID: tc.id, Kind: tc.kind}
		journal := map[string]JournalEntry{tc.id: {Command: &cmd, Status: "succeeded", PeerDispatched: tc.peer}}
		if got := commandOutcomes(journal, nil); len(got) != 0 {
			t.Fatalf("internal journal leaked: %+v", got)
		}
		if tc.peer {
			if got := commandOutcomes(journal, []protocol.ManagedOutcome{{OperationID: tc.id, Kind: tc.kind, Status: "succeeded"}}); len(got) != 0 {
				t.Fatalf("peer engine outcome leaked: %+v", got)
			}
		}
	}
}

func TestImportGapCommandOutcomeResourceMetadata(t *testing.T) {
	cases := []struct {
		cmd      protocol.Command
		id, name string
	}{
		{protocol.Command{Kind: "app-power", Apps: &protocol.AppsCommand{AppID: "app-id"}}, "app-id", ""},
		{protocol.Command{Kind: "app-install", Apps: &protocol.AppsCommand{}}, "", ""},
		{protocol.Command{Kind: "snapshot-policy-upsert", SnapshotPolicy: &protocol.SnapshotPolicy{ID: "policy-id", Name: "Daily"}}, "policy-id", "Daily"},
		{protocol.Command{Kind: "snapshot-policy-delete", DeleteSnapPolicy: &protocol.DeleteSnapshotPolicyRequest{PolicyID: "policy-id"}}, "policy-id", ""},
		{protocol.Command{Kind: "storage-zfs-provision", ZFSProvision: &protocol.ZFSProvisionRequest{Name: "Archive"}}, "", "Archive"},
		{protocol.Command{Kind: "storage-zfs-replace", ZFSReplace: &protocol.ZFSReplaceRequest{RepositoryID: "repo-id"}}, "repo-id", ""},
		{protocol.Command{Kind: "storage-import-vms", StorageImportVMs: &protocol.StorageImportVMsRequest{StorageID: "repo-id"}}, "repo-id", ""},
		{protocol.Command{Kind: "host-image-update", ImageUpdate: &protocol.ImageUpdateRequest{HostID: "host-id"}}, "host-id", ""},
		{protocol.Command{Kind: "host-system-disk-replace", SystemDiskReplace: &protocol.SystemDiskReplaceRequest{HostID: "host-id"}}, "host-id", ""},
		{protocol.Command{Kind: "cluster-migrate", Cluster: &protocol.ClusterCommand{Action: "migrate"}}, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.cmd.Kind, func(t *testing.T) {
			tc.cmd.OperationID = "core-op"
			got := commandOutcomes(map[string]JournalEntry{"core-op": {Command: &tc.cmd, Status: "running"}}, nil)
			if len(got) != 1 || got[0].ID != tc.id || got[0].Name != tc.name || got[0].Status != "running" {
				t.Fatalf("resource identity invented or lost: %+v", got)
			}
		})
	}
}

func TestImportGapHistoricalOutcomeTimes(t *testing.T) {
	requested := time.Date(2026, 11, 13, 1, 2, 3, 0, time.UTC)
	observed := requested.Add(time.Minute)
	cmd := protocol.Command{OperationID: "historical-network", Kind: "network-register", Network: &protocol.NetworkRegistration{ID: "network-id"}}
	journal := map[string]JournalEntry{cmd.OperationID: {Command: &cmd, Status: "failed", RequestedAt: requested, ObservedAt: observed, Acknowledged: true}}
	for _, native := range [][]protocol.ManagedOutcome{nil, {{OperationID: cmd.OperationID, Kind: cmd.Kind, Status: "failed"}}} {
		got := commandOutcomes(journal, native)
		if len(got) != 1 || !got[0].RequestedAt.Equal(requested) || !got[0].ObservedAt.Equal(observed) {
			t.Fatalf("original history time lost: %+v", got)
		}
	}
	newer := observed.Add(time.Hour)
	native := []protocol.ManagedOutcome{{OperationID: cmd.OperationID, Kind: cmd.Kind, Status: "failed", ObservedAt: newer}}
	if got := commandOutcomes(journal, native); !got[0].ObservedAt.Equal(newer) {
		t.Fatalf("stale outer journal replaced native event date: %+v", got)
	}

}

func TestPowerOutcomeTargetJournalExport(t *testing.T) {
	for _, status := range []string{"pending", "failed", "succeeded"} {
		cmd := protocol.Command{OperationID: "power-op", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: "vm-a", Action: "start"}}
		journal := map[string]JournalEntry{cmd.OperationID: {Command: &cmd, Status: status, Acknowledged: true}}
		for _, native := range [][]protocol.ManagedOutcome{nil, {{OperationID: cmd.OperationID, Kind: cmd.Kind, ID: "vm-a", Status: status}}} {
			got := commandOutcomes(journal, native)
			wantStatus := status
			if status == "pending" && native == nil {
				wantStatus = "queued"
			}
			if len(got) != 1 || got[0].ID != "vm-a" || got[0].Action != "start" || got[0].Status != wantStatus {
				t.Fatalf("journal target/status lost: %+v", got)
			}
		}
	}
	legacy := commandOutcomes(nil, []protocol.ManagedOutcome{{OperationID: "legacy:start", Kind: "vm-power", ID: "vm-a", Status: "failed"}})
	if len(legacy) != 1 || legacy[0].Action != "" {
		t.Fatalf("legacy action inferred: %+v", legacy)
	}
}
