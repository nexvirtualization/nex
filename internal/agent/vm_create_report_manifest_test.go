// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestSharedLVMCreateReportWaitsForOuterCompletion(t *testing.T) {
	s := testStore(t)
	spec := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	command := protocol.Command{OperationID: "create-manifest", Kind: "vm-create", VM: spec}
	storage := []protocol.StorageRegistration{{ID: spec.Disks[0].StorageID, Kind: protocol.StorageKindISCSI,
		Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Mode: protocol.ISCSIModeSharedLVM}}}}
	// A worker still awaiting the receipt is progress; a stopped one keeps its reason.
	for status, want := range map[string]protocol.ManagedOutcome{
		"pending":         {Status: "queued"},
		"needs_attention": {Status: "needs_attention", Error: "manifest receipt pending"},
		"succeeded":       {Status: "succeeded"},
	} {
		t.Run(status, func(t *testing.T) {
			s.State.Journal[command.OperationID] = JournalEntry{Command: &command, Status: status, Error: "manifest receipt pending"}
			native := []protocol.ManagedOutcome{{OperationID: command.OperationID, Kind: "vm-create", ID: spec.ID, Status: "succeeded"}}
			outcomes := confirmClusterVMUpdateOutcomes(context.Background(), s, commandOutcomes(s.State.Journal, native), storage)
			if len(outcomes) != 1 || outcomes[0].Status != want.Status || outcomes[0].Error != want.Error {
				t.Fatalf("outer status %q reported as %+v, want %s %q", status, outcomes, want.Status, want.Error)
			}
		})
	}
}

func TestSnapshotCloneReportDoesNotExposeInnerCreate(t *testing.T) {
	command := protocol.Command{OperationID: "clone-manifest", Kind: "snapshot-clone", VM: clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")}
	journal := map[string]JournalEntry{command.OperationID: {Command: &command, Status: "needs_attention", Error: "manifest receipt pending"}}
	native := []protocol.ManagedOutcome{{OperationID: command.OperationID, Kind: "vm-create", ID: "cloned-guest", Status: "succeeded"}}
	outcomes := commandOutcomes(journal, native)
	if len(outcomes) != 1 || outcomes[0].Kind != "snapshot-clone" || outcomes[0].Status != "needs_attention" {
		t.Fatalf("inner create obscured outer clone outcome: %+v", outcomes)
	}
}

func TestVMDeleteReportWaitsForOuterCompletion(t *testing.T) {
	s := testStore(t)
	command := protocol.Command{OperationID: "delete-manifest", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: "deleted-guest"}}
	storage := []protocol.StorageRegistration{{ID: "shared-repo", Kind: protocol.StorageKindISCSI,
		Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Mode: protocol.ISCSIModeSharedLVM}}}}
	for status, want := range map[string]string{"pending": "queued", "needs_attention": "needs_attention", "succeeded": "succeeded"} {
		t.Run(status, func(t *testing.T) {
			s.State.Journal[command.OperationID] = JournalEntry{Command: &command, Status: status, Error: "manifest receipt pending"}
			native := []protocol.ManagedOutcome{{OperationID: command.OperationID, Kind: "vm-delete", ID: command.Delete.VMID, Status: "succeeded"}}
			outcomes := confirmClusterVMUpdateOutcomes(context.Background(), s, commandOutcomes(s.State.Journal, native), storage)
			if len(outcomes) != 1 || outcomes[0].Status != want {
				t.Fatalf("outer status %q reported as %+v, want %s", status, outcomes, want)
			}
		})
	}
}

func TestSharedLVMUpdateReportRequiresRecoveryConfirmation(t *testing.T) {
	l := newManifestLab(t)
	spec := manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan")
	record := settledManifestRecord(spec)
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{spec.ID: record}})
	command := protocol.Command{OperationID: "update-manifest", Kind: "vm-update", VM: &spec}
	l.s.State.Journal[command.OperationID] = JournalEntry{Command: &command, Status: "needs_attention"}
	report := func() []protocol.ManagedOutcome {
		native := []protocol.ManagedOutcome{{OperationID: command.OperationID, Kind: "vm-update", ID: spec.ID, Status: "succeeded"}}
		return confirmClusterVMUpdateOutcomes(context.Background(), l.s, commandOutcomes(l.s.State.Journal, native), []protocol.StorageRegistration{l.repo})
	}
	native := []protocol.ManagedOutcome{{OperationID: command.OperationID, Kind: command.Kind, ID: spec.ID, Status: "succeeded"}}
	if outcomes := confirmClusterVMUpdateOutcomes(context.Background(), l.s, commandOutcomes(l.s.State.Journal, native), nil); outcomes[0].Status != "needs_attention" {
		t.Fatalf("missing storage bypassed update recovery confirmation: %+v", outcomes)
	}
	// The owner definition matches, but native inventory cannot prove a recovery layout yet.
	if outcomes := report(); len(outcomes) != 1 || outcomes[0].Status != "needs_attention" || l.s.State.Journal[command.OperationID].Status != "needs_attention" {
		t.Fatalf("matching owner definition bypassed recovery confirmation: %+v", outcomes)
	}
	entry := l.s.State.Journal[command.OperationID]
	entry.Status = "succeeded" // The worker's finalizer has received durable confirmation.
	l.s.State.Journal[command.OperationID] = entry
	if outcomes := report(); len(outcomes) != 1 || outcomes[0].Status != "succeeded" {
		t.Fatalf("confirmed update remained uncertain: %+v", outcomes)
	}
}

func TestSharedLVMCreateDeleteReportRetriesRecoveryConfirmation(t *testing.T) {
	for _, kind := range []string{"vm-create", "vm-delete"} {
		t.Run(kind, func(t *testing.T) {
			_, member, server, _ := cpuPeerPair(t)
			spec := manifestSpec(manifestVMA, member.State.ClusterID, member.State.HostID, "net-lan")
			if kind == "vm-create" {
				spec.CPU.Model = "qemu64"
				spec.CPU.Features = []protocol.CPUFeature{{Name: "sse4.2", Policy: "require"}}
			}
			writeSnapshotTestVMJournalWithDisk(t, member, &spec, filepath.Join(t.TempDir(), "disk.qcow2"))
			original := spec
			if kind == "vm-create" {
				original.CPU.Features = nil
			}
			command := protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: &original}
			repo := sharedClusterStorage()
			repo.ClusterID, repo.HostID = member.State.ClusterID, member.State.HostID
			writeAppliedClusterStorage(t, member, repo)
			if kind == "vm-delete" {
				command = protocol.Command{OperationID: "delete-1", Kind: kind, Delete: &protocol.VMDeleteRequest{VMID: spec.ID, ClusterID: spec.ClusterID, HostID: spec.HostID}}
				writeManagedJournal(t, filepath.Join(member.dir, vmhost.JournalDir), command.OperationID, command)
			}
			nativePath := filepath.Join(member.dir, vmhost.JournalDir, command.OperationID+".json")
			before, err := os.ReadFile(nativePath)
			if err != nil {
				t.Fatal(err)
			}
			bin := t.TempDir()
			script := "#!/bin/sh\ncase \" $* \" in\n*' list '*) echo '" + spec.ID + "';;\n*' domstate '*) echo 'shut off';;\n*' snapshot-list '*) :;;\n*' dominfo '*) echo 'Autostart: disable';;\n*' dumpxml '*) echo '<domain><os><nvram>/tmp/test-vars.fd</nvram></os></domain>';;\n*) echo 'unexpected native command' >&2; exit 1;;\nesac\n"
			if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			member.State.Journal[command.OperationID] = JournalEntry{Command: &command, Status: "needs_attention", Error: "manifest receipt lost", Acknowledged: true}
			if kind == "vm-create" {
				entry := member.State.Journal[command.OperationID]
				entry.ResolvedCPU = &spec.CPU
				member.State.Journal[command.OperationID] = entry
			}
			attempts := 0
			server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var inv clusterVMInventory
				if r.URL.Path != clusterVMPath+"inventory" || json.NewDecoder(r.Body).Decode(&inv) != nil || inv.RecoveryVMID != spec.ID {
					t.Errorf("wrong recovery confirmation request: %s, %+v", r.URL.Path, inv)
					w.WriteHeader(400)
					return
				}
				if kind == "vm-create" {
					if _, ok := inv.Layouts[spec.ID]; !ok {
						t.Error("created VM layout omitted")
					}
				} else if !slices.Contains(inv.Deleted, spec.ID) {
					t.Error("deleted VM tombstone omitted")
				}
				attempts++
				if attempts > 1 {
					w.Header().Set(clusterVMRecoveryManifestHeader, spec.ID)
				}
				w.WriteHeader(http.StatusOK)
			})
			report := func(storage []protocol.StorageRegistration) []protocol.ManagedOutcome {
				native := []protocol.ManagedOutcome{{OperationID: command.OperationID, Kind: kind, ID: spec.ID, Status: "succeeded"}}
				return confirmClusterVMUpdateOutcomes(context.Background(), member, commandOutcomes(member.State.Journal, native), storage)
			}
			if outcomes := report(nil); outcomes[0].Status != "needs_attention" || attempts != 0 {
				t.Fatalf("missing storage leaked success: %+v, attempts %d", outcomes, attempts)
			}
			entry := member.State.Journal[command.OperationID]
			different := command
			if kind == "vm-create" {
				changed := spec
				changed.Name += " changed"
				different.VM = &changed
			} else {
				changed := *command.Delete
				changed.DeleteDisks = !changed.DeleteDisks
				different.Delete = &changed
			}
			entry.Command = &different
			member.State.Journal[command.OperationID] = entry
			if outcomes := report([]protocol.StorageRegistration{repo}); outcomes[0].Status != "needs_attention" || attempts != 0 {
				t.Fatalf("different native command was confirmed: %+v, attempts %d", outcomes, attempts)
			}
			entry.Command = &command
			member.State.Journal[command.OperationID] = entry
			if outcomes := report([]protocol.StorageRegistration{repo}); outcomes[0].Status != "needs_attention" || attempts != 1 {
				t.Fatalf("missing receipt: %+v, attempts %d", outcomes, attempts)
			}
			if outcomes := report([]protocol.StorageRegistration{repo}); outcomes[0].Status != "succeeded" || member.State.Journal[command.OperationID].Status != "succeeded" || member.State.Journal[command.OperationID].Acknowledged || attempts != 2 {
				t.Fatalf("receipt retry: %+v, attempts %d", outcomes, attempts)
			}
			if err := member.Save(); err != nil {
				t.Fatal(err)
			}
			persisted, err := os.ReadFile(filepath.Join(member.dir, "state.json"))
			var saved State
			if err != nil || json.Unmarshal(persisted, &saved) != nil || saved.Journal[command.OperationID].Status != "succeeded" {
				t.Fatalf("recovered completion was not durable: %v", err)
			}
			after, err := os.ReadFile(nativePath)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("confirmation changed the native journal: %v", err)
			}
		})
	}
}

func TestLocalNativeCreateDeleteWithoutOuterJournalStillReportsSuccess(t *testing.T) {
	s := testStore(t)
	native := []protocol.ManagedOutcome{{OperationID: "local-create", Kind: "vm-create", ID: manifestVMA, Status: "succeeded"}, {OperationID: "local-delete", Kind: "vm-delete", ID: manifestVMB, Status: "succeeded"}}
	for _, outcome := range confirmClusterVMUpdateOutcomes(context.Background(), s, native, nil) {
		if outcome.Status != "succeeded" {
			t.Fatalf("local native completion changed: %+v", outcome)
		}
	}
}
