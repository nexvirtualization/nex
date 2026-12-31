// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestPermanentNICMACRequiresValidPhysicalAddress(t *testing.T) {
	if got := parsePermanentNICMAC("Permanent address: 52:54:00:AA:BB:CC\n"); got != "52:54:00:aa:bb:cc" {
		t.Fatalf("permanent address = %q", got)
	}
	for _, output := range []string{"", "Permanent address: 00:00:00:00:00:00", "Permanent address: 01:00:00:00:00:01", "Address: 52:54:00:aa:bb:cc"} {
		if got := parsePermanentNICMAC(output); got != "" {
			t.Fatalf("accepted invalid permanent address %q", output)
		}
	}
}

func TestDefinitiveNICRefusalClassification(t *testing.T) {
	for _, tc := range []struct {
		err      error
		definite bool
	}{
		{nicInputRefusal("reserved"), true},
		{classifyNativeMACRefusal(errors.New("MAC address 02:00:00:00:00:01 is already used by VM guest on this host")), true},
		{classifyNativeMACRefusal(errors.New("native inventory unavailable")), false},
	} {
		if _, got := definitiveNICRefusal(tc.err); got != tc.definite {
			t.Fatalf("%v: definite=%v", tc.err, got)
		}
	}
}

func TestNICChecksumMemberCreateAndUpdate(t *testing.T) {
	for _, tc := range []struct {
		name          string
		before, after bool
	}{
		{name: "enable", after: true},
		{name: "retain", before: true, after: true},
		{name: "disable", before: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			master, member, _, _ := cpuPeerPair(t)
			placementPeer(t, master, member)
			previous := clusterVMTestSpec(labVMA, member.State.HostID)
			previous.ClusterID = master.State.ClusterID
			previous.NICs = []protocol.VMNIC{{NetworkID: "net", Model: "virtio", MAC: "52:54:00:12:34:56", DisableRXChecksumOffload: tc.before}}
			for range 2 {
				if err := clusterVMDefineRequestPeer(context.Background(), member, *previous, "checksum-member-create"); err != nil {
					t.Fatalf("member create/retry: %v", err)
				}
			}
			next := *previous
			next.Revision, next.Autostart = 1, true
			next.NICs = append([]protocol.VMNIC(nil), previous.NICs...)
			next.NICs[0].DisableRXChecksumOffload = tc.after
			for range 2 {
				if err := clusterVMUpdateRequestPeer(context.Background(), member, next.ID, "update-reserve", "checksum-member-update", previous, &next, nil); err != nil {
					t.Fatalf("member update/retry: %v", err)
				}
			}
			evidence := vmhost.VMUpdateEvidence{OperationID: "checksum-member-update", Status: "succeeded", Previous: *previous, Current: next}
			if err := clusterVMUpdateRequestPeer(context.Background(), member, next.ID, "update-commit", evidence.OperationID, nil, nil, &evidence); err != nil {
				t.Fatalf("member commit: %v", err)
			}
			state, err := loadClusterVMs(master)
			if err != nil || !clusterVMRecordMatchesSpec(state.VMs[next.ID], next) || state.VMs[next.ID].PendingUpdate != nil {
				t.Fatalf("master lost the member's checksum policy: %+v, %v", state.VMs[next.ID], err)
			}
		})
	}
}

func TestNICChecksumMasterJournalAndNormalization(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	record := l.record()
	record.Spec.NICs = []protocol.VMNIC{{Model: "virtio", NetworkID: "net", DisableRXChecksumOffload: true}}
	normalized, err := normalizeVMNICs(record.Spec, nil, "checksum-identity")
	if err != nil || normalized.NICs[0].ID == "" || !normalized.NICs[0].DisableRXChecksumOffload {
		t.Fatalf("normalization lost policy: %+v %v", normalized, err)
	}
	record.Spec = normalized
	writeClusterVMRecord(t, l.master, record)
	state, err := loadClusterVMs(l.master)
	restored := state.VMs[record.VMID]
	if err != nil || !restored.Spec.NICs[0].DisableRXChecksumOffload || restored.Spec.NICs[0].ID != normalized.NICs[0].ID {
		t.Fatalf("master durable record lost policy: %+v %v", restored, err)
	}
}

func TestNICChecksumUpdateWithOfflineUnrelatedMember(t *testing.T) {
	for _, owner := range []string{"master-1", "member-1"} {
		for _, policy := range []struct {
			name          string
			before, after bool
		}{{"enable", false, true}, {"disable", true, false}, {"preserve", true, true}} {
			t.Run(owner+"/"+policy.name, func(t *testing.T) {
				l := newMigrateLabOf(t, 2, owner, "stopped")
				if owner == "member-1" {
					storage, checks := vmhost.NewManaged(filepath.Join(l.member.dir, vmhost.JournalDir)).AppliedStorage()
					if !managedVMChecksReady(checks) {
						t.Fatalf("member storage fixture is unavailable: %+v", checks)
					}
					placementPeer(t, l.master, l.member, storage...)
				}
				record := l.record()
				record.Spec.NICs = []protocol.VMNIC{{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", NetworkID: "net", Model: "virtio", MAC: "52:54:00:12:34:56", DisableRXChecksumOffload: policy.before}}
				writeClusterVMRecord(t, l.master, record)
				previous := record.Spec
				next := previous
				next.Revision++
				next.Description = "local edit with an unrelated peer offline"
				next.NICs = append([]protocol.VMNIC(nil), previous.NICs...)
				next.NICs[0].DisableRXChecksumOffload = policy.after
				l.powerOff("member-2")
				var err error
				const operationID = "offline-checksum-update"
				for range 2 {
					if owner == "master-1" {
						err = clusterVMLocalUpdate(l.master, next.ID, "update-reserve", operationID, &previous, &next, nil)
					} else {
						err = clusterVMUpdateRequestPeer(context.Background(), l.member, next.ID, "update-reserve", operationID, &previous, &next, nil)
					}
					if err != nil {
						t.Fatalf("unchanged-claim reserve/retry: %v", err)
					}
				}
				wrong := next
				wrong.Description = "different request with the same operation ID"
				if owner == "master-1" {
					err = clusterVMLocalUpdate(l.master, next.ID, "update-reserve", operationID, &previous, &wrong, nil)
				} else {
					err = clusterVMUpdateRequestPeer(context.Background(), l.member, next.ID, "update-reserve", operationID, &previous, &wrong, nil)
				}
				if err == nil {
					t.Fatal("conflicting operation input was accepted")
				}
				evidence := vmhost.VMUpdateEvidence{OperationID: operationID, Status: "succeeded", Previous: previous, Current: next}
				if owner == "master-1" {
					err = clusterVMLocalUpdate(l.master, next.ID, "update-commit", operationID, nil, nil, &evidence)
				} else {
					err = clusterVMUpdateRequestPeer(context.Background(), l.member, next.ID, "update-commit", operationID, nil, nil, &evidence)
				}
				if err != nil {
					t.Fatalf("commit: %v", err)
				}
				state, err := loadClusterVMs(l.master)
				if err != nil || !clusterVMRecordMatchesSpec(state.VMs[next.ID], next) || state.VMs[next.ID].PendingUpdate != nil {
					t.Fatalf("durable checksum result: %+v %v", state.VMs[next.ID], err)
				}
				if clusterVMUpdatePreservesNICClaims(l.master, &previous, &next) {
					t.Fatal("stale prior definition qualified for offline admission")
				}
				changed := next
				changed.Revision++
				changed.NICs = append([]protocol.VMNIC(nil), next.NICs...)
				changed.NICs[0].MAC = "52:54:00:12:34:57"
				if requireNormalizedNICAdmission(state.VMs[next.ID], changed, false) == nil {
					t.Fatal("changed address claim bypassed normalization")
				}
				if clusterVMUpdatePreservesNICClaims(l.master, &next, &changed) {
					t.Fatal("changed address claim qualified for offline admission")
				}
			})
		}
	}
}

func TestExistingOwnerUpdateReplaySurvivesIncompleteMemberInventory(t *testing.T) {
	s, previous := failedStartInventoryFixture(t)
	if err := clusterVMLocal(s, previous.ID, "define", nil, true, &previous, nil); err != nil {
		t.Fatal(err)
	}
	next := previous
	next.Revision++
	next.Description = "owner update remains usable with an offline peer"
	const operationID = "offline-owner-replay"
	if err := clusterVMLocalUpdate(s, next.ID, "update-reserve", operationID, &previous, &next, nil); err != nil {
		t.Fatal(err)
	}
	command := protocol.Command{OperationID: operationID, Kind: "vm-update", VM: &next}
	journal, err := json.Marshal(map[string]any{"command": command, "result": protocol.Result{OperationID: operationID, Status: "needs_attention"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, operationID+".json"), journal, 0600); err != nil {
		t.Fatal(err)
	}
	peer, err := loadClusterPeer(s)
	if err != nil {
		t.Fatal(err)
	}
	peer.Membership.Members = append(peer.Membership.Members, protocol.ClusterMember{HostID: "offline-member", Hostname: "offline-member", CertificateSHA256: strings.Repeat("a", 64), Generation: peer.Membership.Generation, Status: "ready", PeerOrigin: "https://127.0.0.1:1"})
	if err := saveClusterPeer(s, peer); err != nil {
		t.Fatal(err)
	}
	if err := PublishClusterVMInventory(context.Background(), s); !errors.Is(err, errClusterVMInventoryIncomplete) {
		t.Fatalf("fixture did not reproduce incomplete global inventory: %v", err)
	}
	finish, err := AdmitClusterVMExecution(context.Background(), s, command)
	if err != nil || finish == nil {
		t.Fatalf("known owner update replay refused: %v", err)
	}
}
