// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func failedClusterImportForEject(t *testing.T) (*recoveryLab, protocol.VMCreateSpec) {
	t.Helper()
	l := newRecoveryLab(t)
	vm := recoveryVM(manifestVMA, "")
	l.attach(vm)
	l.libvirt.fail["member-1:import"] = errors.New("native import failed")
	l.libvirt.fail["member-1:abort"] = errors.New("native abort outcome unknown")
	l.importVMs(protocol.StorageImportVMsRequest{Placement: protocol.StorageImportManual, HostMap: map[string]string{manifestVMA: "member-1"}})
	fence := clusterVMRecords(t, l.master)[manifestVMA]
	if !clusterStorageImportFenced(fence, clusterStorageImportOperation(vm, l.master.State.ClusterID)) || fence.PendingMigration.Resolving {
		t.Fatalf("actual failed import did not leave its provisional fence: %+v", fence)
	}
	return l, fence.Spec
}

func TestClusterEjectAbandonsAnUnreachableProvisionalImportAndAllowsReassignment(t *testing.T) {
	l, spec := failedClusterImportForEject(t)
	l.drop("member-1", labPoweredOff)
	result := ExecuteClusterTransfer(context.Background(), l.master, transferCommand("eject-failed-import", "eject", "member-1", "master-1"))
	membership := peerState(t, l.master).Membership
	if target, _ := clusterMemberByID(membership, "member-1"); target.Status != "ejected" {
		t.Fatalf("actual eject did not remove the unreachable target: %+v, %+v", result, target)
	}
	if fence := clusterVMRecords(t, l.master)[manifestVMA]; !clusterStorageImportFenced(fence, "") {
		t.Fatal("membership cutover lost provisional cleanup provenance before retry")
	}
	if clusterHostPoweredOff(l.master, "member-1") {
		t.Fatal("ejection inferred powered off from an unanswered connection")
	}
	refreshImportInventoriesAfterEject(t, l)
	l.importVMs(protocol.StorageImportVMsRequest{Placement: protocol.StorageImportManual, HostMap: map[string]string{manifestVMA: "member-2"}})
	l.requireImported(recoveryVM(manifestVMA, ""), "member-2")

	// The target comes back holding its pre-eject, verified provisional replica. Its
	// own reconciliation seals that operation before it takes any new cluster identity.
	bin := t.TempDir()
	script := "#!/bin/sh\nshift 2\ncase \"$1\" in\n list) exit 0 ;;\n domstate) echo 'error: failed to get domain' >&2; exit 1 ;;\nesac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	// The simulated returning host has no joined lockspace or owned iSCSI session.
	for name, body := range map[string]string{
		"lvmlockctl": "#!/bin/sh\n[ \"$*\" = '--info --dump' ]\n",
		"iscsiadm":   "#!/bin/sh\nexit 1\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	delete(l.libvirt.fail, "member-1:abort")
	clusterVMMigrateNative = importEjectCleanupLibvirt{recoveryLibvirt{l.libvirt}}
	member := l.host("member-1")
	oldCluster := member.State.ClusterID
	l.drop("member-1", "")
	ConvergeClusterAuthority(context.Background(), member, time.Second)
	// Its stale certificate cannot obtain authority for the now reassigned VM.
	if status, _ := peerVMRequest(t, member, clusterVMRequest{VMID: spec.ID, Action: "start"}); status == http.StatusOK {
		t.Fatal("ejected host obtained start authority for the reassigned VM")
	}
	_ = ResumeClusterLeave(context.Background(), member)
	if member.State.ClusterID == oldCluster {
		t.Fatalf("returning host did not finish its exact provisional cleanup: %+v", peerState(t, member).Transfer)
	}
	if l.libvirt.called("member-1:abort") < 2 {
		t.Fatal("returning host did not retry the native import abort locally")
	}
}

// Ejection advances membership. Surviving hosts must publish their network inventory at
// that generation before placement can trust it, just as their next real heartbeat does.
func refreshImportInventoriesAfterEject(t *testing.T, l *recoveryLab) {
	t.Helper()
	membership := peerState(t, l.master).Membership
	for _, member := range membership.Members {
		if member.Status != "ready" {
			continue
		}
		inventory := clusterVMInventoryOf(t, l.master, member.HostID)
		inventory.Generation, inventory.ObservedAt = membership.Generation, time.Now().UTC()
		if err := recordClusterVMInventory(l.master, membership, inventory); err != nil && !errors.Is(err, errClusterVMInventoryIncomplete) {
			t.Fatalf("surviving host %s could not publish its new-generation inventory: %v", member.HostID, err)
		}
	}
}

func TestClusterEjectDoesNotAbandonSnapshotResolution(t *testing.T) {
	for _, resolved := range []bool{false, true} {
		t.Run(map[bool]string{false: "resolving", true: "resolved"}[resolved], func(t *testing.T) {
			l := newRecoveryLab(t)
			vm := importPendingDelete(t, recoveryVM(manifestVMA, ""), 1)
			l.attach(vm)
			l.libvirt.fail["member-1:resolve"] = context.DeadlineExceeded
			if resolved {
				delete(l.libvirt.fail, "member-1:resolve")
				l.libvirt.onResolve = importDeleteResolution
				l.libvirt.fail["member-1:import"] = errors.New("import failed after settlement")
			}
			l.importVMs(protocol.StorageImportVMsRequest{Placement: protocol.StorageImportManual, HostMap: map[string]string{manifestVMA: "member-1"}, SnapshotSettlements: map[string]string{manifestVMA: protocol.SnapshotSettlePivoted}})
			if resolved && l.libvirt.called("member-1:import") != 1 {
				t.Fatalf("completed resolution did not reach native import: %+v", l.pending())
			}
			before := clusterVMRecords(t, l.master)[manifestVMA]
			// Storage imports keep Resolving latched even after the target completed
			// resolution; Resolved belongs to the ordinary relocation state machine.
			if before.PendingMigration == nil || !before.PendingMigration.Resolving {
				t.Fatalf("fixture did not reach the actual requested resolution state: %+v", before)
			}
			l.drop("member-1", labPoweredOff)
			result := ExecuteClusterTransfer(context.Background(), l.master, transferCommand("eject-resolving-import", "eject", "member-1", "master-1"))
			if result.Status == "succeeded" || !strings.Contains(result.Error, "owns cluster VM records") {
				t.Fatalf("snapshot effects were abandoned: %+v", result)
			}
			if after := clusterVMRecords(t, l.master)[manifestVMA]; after.PendingMigration == nil || after.PendingMigration.OperationID != before.PendingMigration.OperationID {
				t.Fatal("refused ejection discarded uncertain snapshot effects")
			}
		})
	}
}

func TestClusterEjectProvisionalImportKeepsOrdinaryInventoryAndOwnerChecks(t *testing.T) {
	for _, refusal := range []string{"stale inventory", "ordinary shared owner"} {
		t.Run(refusal, func(t *testing.T) {
			l, _ := failedClusterImportForEject(t)
			if refusal == "ordinary shared owner" {
				writeClusterVMRecord(t, l.master, settledManifestRecord(manifestSpec(manifestVMB, "cluster-1", "member-1", "net-lan")))
			} else {
				clusterVMMu.Lock()
				state, err := loadClusterVMs(l.master)
				if err == nil {
					inventory := state.Inventory["member-1"]
					inventory.Generation--
					state.Inventory["member-1"] = inventory
					err = saveClusterVMs(l.master, state)
				}
				clusterVMMu.Unlock()
				if err != nil {
					t.Fatal(err)
				}
			}
			result := ExecuteClusterTransfer(context.Background(), l.master, transferCommand("eject-refused-import", "eject", "member-1", "master-1"))
			want := "current VM inventory"
			if refusal == "ordinary shared owner" {
				want = "owns cluster VM records"
			}
			if result.Status == "succeeded" || !strings.Contains(result.Error, want) {
				t.Fatalf("eject bypassed %s: %+v", refusal, result)
			}
			if _, exists := clusterVMRecords(t, l.master)[manifestVMA]; !exists {
				t.Fatal("refusal retired the provisional fence")
			}
		})
	}
}

type importEjectReplyLostLibvirt struct {
	recoveryLibvirt
	onImport func(*Store, clusterVMMigrateStep)
}

func (f importEjectReplyLostLibvirt) importVM(ctx context.Context, s *Store, step clusterVMMigrateStep) ([]protocol.StorageRegistration, []byte, string, error) {
	storage, domain, tpm, err := f.recoveryLibvirt.importVM(ctx, s, step)
	if err != nil {
		return nil, nil, "", err
	}
	f.onImport(s, step)
	return storage, domain, tpm, context.DeadlineExceeded
}

type importEjectCleanupLibvirt struct{ recoveryLibvirt }

func (f importEjectCleanupLibvirt) abort(ctx context.Context, s *Store, step clusterVMMigrateStep) error {
	if err := f.recoveryLibvirt.abort(ctx, s, step); err != nil {
		return err
	}
	return vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AbortMigratedVM(ctx, step.OperationID, step.VMID)
}

func writeProvisionalNativeImport(t *testing.T, s *Store, op string, spec protocol.VMCreateSpec) {
	t.Helper()
	id := vmhost.MigrationJournalID(op)
	body, err := json.Marshal(map[string]any{
		"command": protocol.Command{OperationID: id, Kind: "vm-update", VM: &spec},
		"result":  protocol.Result{OperationID: id, Status: "succeeded"},
		"stage":   "defined", "cluster_import_operation_id": op,
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, id+".json"), body, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestClusterEjectAbandonsAnObservedStoppedProvisionalAdoption(t *testing.T) {
	l := newRecoveryLab(t)
	vm := recoveryVM(manifestVMA, "")
	l.attach(vm)
	var imported clusterVMMigrateStep
	clusterVMMigrateNative = importEjectReplyLostLibvirt{recoveryLibvirt: recoveryLibvirt{l.libvirt}, onImport: func(s *Store, step clusterVMMigrateStep) {
		imported = step
		writeProvisionalNativeImport(t, s, step.OperationID, *step.Spec)
	}}
	l.libvirt.fail["member-1:abort"] = errors.New("abort reply unavailable")
	l.importVMs(protocol.StorageImportVMsRequest{Placement: protocol.StorageImportManual, HostMap: map[string]string{manifestVMA: "member-1"}})
	if imported.Spec == nil || l.libvirt.state("member-1", manifestVMA) != "shut off" {
		t.Fatal("native stopped adoption did not happen before its lost reply")
	}
	inventory := clusterVMInventoryOf(t, l.master, "member-1")
	inventory.VMs = []protocol.VMCreateSpec{*imported.Spec}
	inventory.Observed = map[string]string{manifestVMA: "shut off"}
	inventory.Layouts = map[string]vmhost.MigrationLayout{manifestVMA: *imported.Layout}
	membership := peerState(t, l.master).Membership
	if err := recordClusterVMInventory(l.master, membership, inventory); err != nil {
		t.Fatal(err)
	}
	if clusterVMRecords(t, l.master)[manifestVMA].Layout == nil {
		t.Fatal("actual inventory did not retain the provisional native layout")
	}
	l.drop("member-1", labPoweredOff)
	result := ExecuteClusterTransfer(context.Background(), l.master, transferCommand("eject-adopted-import", "eject", "member-1", "master-1"))
	if target, _ := clusterMemberByID(peerState(t, l.master).Membership, "member-1"); target.Status != "ejected" {
		t.Fatalf("matching stopped arrival still pinned its lost host: %+v", result)
	}
	clusterVMMigrateNative = recoveryLibvirt{l.libvirt}
	refreshImportInventoriesAfterEject(t, l)
	l.importVMs(protocol.StorageImportVMsRequest{Placement: protocol.StorageImportManual, HostMap: map[string]string{manifestVMA: "member-2"}})
	l.requireImported(vm, "member-2")
}

func TestEjectedClusterImportRequiresItsVerifiedCleanupAuthority(t *testing.T) {
	for _, invalid := range []string{"corrupt replica", "missing replica", "unverified replica", "tampered signed replica", "digest mismatch", "invalid signed sections"} {
		t.Run(invalid, func(t *testing.T) {
			l, spec := failedClusterImportForEject(t)
			member := l.host("member-1")
			op := clusterVMRecords(t, l.master)[manifestVMA].PendingMigration.OperationID
			writeProvisionalNativeImport(t, member, op, spec)
			// Native abandonment would otherwise succeed: a refusal must come from
			// the invalid retained proof, not an unavailable libvirt observation.
			bin := t.TempDir()
			script := "#!/bin/sh\nshift 2\ncase \"$1\" in\n list) echo '" + spec.ID + "' ;;\n domstate) echo 'shut off' ;;\n *) exit 1 ;;\nesac\n"
			if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte(script), 0755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			replica, err := loadClusterReplica(member)
			if err != nil || replica == nil {
				t.Fatalf("real import fence has no retained authority: %+v, %v", replica, err)
			}
			switch invalid {
			case "missing replica":
				if err := os.Remove(clusterReplicaFile(member)); err != nil {
					t.Fatal(err)
				}
			case "corrupt replica":
				if err := os.WriteFile(clusterReplicaFile(member), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			default:
				switch invalid {
				case "unverified replica":
					replica.Verified = false
				case "tampered signed replica":
					var records map[string]clusterVMRecord
					if err := json.Unmarshal(replica.Replica.VMs, &records); err != nil {
						t.Fatal(err)
					}
					record := records[spec.ID]
					record.Epoch++
					records[spec.ID] = record
					if replica.Replica.VMs, err = json.Marshal(records); err != nil {
						t.Fatal(err)
					}
					if replica.Replica.Sections, err = replica.Replica.SectionDigests(); err != nil {
						t.Fatal(err)
					}
					if replica.Digest, err = replica.Replica.ContentDigest(); err != nil {
						t.Fatal(err)
					}
					// Keep exact cluster/member/native-spec bindings and valid section/digest
					// metadata: only the original CA signature now exposes the mutation.
					if err := replica.Replica.Valid(); err != nil {
						t.Fatalf("tampering accidentally invalidated the schema: %v", err)
					}
				case "digest mismatch":
					replica.Digest = strings.Repeat("0", 64)
				case "invalid signed sections":
					replica.Replica.Sections = nil
					signer, err := clusterCASigner(l.master)
					if err != nil {
						t.Fatal(err)
					}
					if err := signClusterAuthorityReplica(signer, &replica.Replica); err != nil {
						t.Fatal(err)
					}
					if replica.Digest, err = replica.Replica.ContentDigest(); err != nil {
						t.Fatal(err)
					}
				}
				if err := saveClusterReplica(member, *replica); err != nil {
					t.Fatal(err)
				}
			}
			engine := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir))
			journalPath := filepath.Join(member.dir, vmhost.JournalDir, vmhost.MigrationJournalID(op)+".json")
			journalBefore, err := os.ReadFile(journalPath)
			if err != nil {
				t.Fatal(err)
			}
			oldCluster := member.State.ClusterID
			before := l.libvirt.called("member-1:abort")
			leave := &clusterTransferRecord{}
			if err := reinitializeOwnCluster(context.Background(), member, leave); err == nil {
				t.Fatal("missing exact cleanup authority admitted native rehome")
			}
			journalAfter, err := os.ReadFile(journalPath)
			if err != nil || !bytes.Equal(journalBefore, journalAfter) {
				t.Fatalf("refusal wrote a native cancellation receipt: %v", err)
			}
			if member.State.ClusterID != oldCluster || leave.NewClusterID != "" {
				t.Fatal("refusal changed the returning host's cluster identity")
			}
			if current, err := engine.VMDefinition(spec.ID); err != nil || current.ClusterID != spec.ClusterID || l.libvirt.called("member-1:abort") != before {
				t.Fatalf("refusal changed the existing native VM: %+v, %v", current, err)
			}
		})
	}
	t.Run("ordinary local VM", func(t *testing.T) {
		s := peerStore(t, "member-1", "cluster-1")
		spec := manifestSpec(manifestVMA, s.State.ClusterID, s.State.HostID, "net-lan")
		spec.Revision = 0
		writeJournaledCommand(t, s, protocol.Command{OperationID: "ordinary-local-create", Kind: "vm-create", VM: &spec})
		if err := cleanupEjectedClusterImports(context.Background(), s, vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))); err != nil {
			t.Fatalf("ordinary local guest needed foreign import authority: %v", err)
		}
	})
}

func TestClusterStorageImportOperationIsScopedToItsDestinationCluster(t *testing.T) {
	vm := recoveryVM(manifestVMA, "")
	old := clusterStorageImportOperation(vm, "old-destination")
	next := clusterStorageImportOperation(vm, "new-destination")
	if old == next || old != clusterStorageImportOperation(vm, "old-destination") {
		t.Fatal("import identity is not stable within and distinct between destination clusters")
	}
}

func TestClusterEjectRefusesConflictingOrActiveProvisionalInventory(t *testing.T) {
	for _, conflict := range []string{"definition mismatch", "running"} {
		t.Run(conflict, func(t *testing.T) {
			l, spec := failedClusterImportForEject(t)
			inventory := clusterVMInventoryOf(t, l.master, "member-1")
			inventory.Observed = map[string]string{spec.ID: "shut off"}
			if conflict == "definition mismatch" {
				spec.Name = "unrelated-definition"
			} else {
				inventory.Observed[spec.ID] = "running"
			}
			inventory.VMs = []protocol.VMCreateSpec{spec}
			if err := recordClusterVMInventory(l.master, peerState(t, l.master).Membership, inventory); err != nil {
				t.Fatal(err)
			}
			result := ExecuteClusterTransfer(context.Background(), l.master, transferCommand("eject-unsafe-arrival", "eject", "member-1", "master-1"))
			if result.Status == "succeeded" || !strings.Contains(result.Error, "owns cluster VM records") {
				t.Fatalf("unsafe arrival observation allowed ejection: %+v", result)
			}
		})
	}
}
