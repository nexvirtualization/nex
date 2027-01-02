// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// claimTestHosts are two members, host-a and host-b, of one cluster whose master neither can
// reach. Each asks the other directly: askRestoreClaim is routed to the other's answer.
func claimTestHosts(t *testing.T) map[string]*Store {
	t.Helper()
	hosts := map[string]*Store{}
	for _, id := range []string{"host-a", "host-b"} {
		s := peerStore(t, id, "cluster-1")
		membership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "host-m", Generation: 1}
		for _, member := range []string{"host-m", "host-a", "host-b"} {
			membership.Members = append(membership.Members, protocol.ClusterMember{HostID: member, Hostname: member + ".example.test",
				CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"})
		}
		if err := saveClusterPeer(s, clusterPeerState{Membership: membership}); err != nil {
			t.Fatal(err)
		}
		hosts[id] = s
	}
	stubAskRestoreClaim(t, func(_ context.Context, s *Store, member protocol.ClusterMember, claim protocol.RestoreClaim) (protocol.RestoreClaimReply, error) {
		target := hosts[member.HostID]
		if target == nil {
			return protocol.RestoreClaimReply{}, restoreClaimUnreachable{errors.New("host is powered off")}
		}
		return answerRestoreClaim(context.Background(), target, s.State.HostID, claim)
	})
	return hosts
}

func stubAskRestoreClaim(t *testing.T, ask func(context.Context, *Store, protocol.ClusterMember, protocol.RestoreClaim) (protocol.RestoreClaimReply, error)) {
	t.Helper()
	previous := askRestoreClaim
	t.Cleanup(func() { askRestoreClaim = previous })
	askRestoreClaim = ask
}

func TestRestoreReplacementClaimsOnlyNewAddressesWithPreviousPeer(t *testing.T) {
	h := newReplaceTestHost(t, "shut off")
	peer, err := loadClusterPeer(h.s)
	if err != nil {
		t.Fatal(err)
	}
	peer.Membership.Members = append(peer.Membership.Members, protocol.ClusterMember{HostID: "host-b", Hostname: "host-b", CertificateSHA256: strings.Repeat("b", 64), Generation: peer.Membership.Generation, Status: "ready"})
	if err := saveClusterPeer(h.s, peer); err != nil {
		t.Fatal(err)
	}
	current := *h.vm
	current.NICs = []protocol.VMNIC{{Model: "virtio", MAC: "52:54:00:00:00:01"}}
	next := current
	next.NICs = append(slices.Clone(current.NICs), protocol.VMNIC{Model: "virtio", MAC: "52:54:00:00:00:02"})
	run, err := loadClusterBackupRun(h.s, h.cmd.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	var claims []protocol.RestoreClaim
	holder := claimTestVM(schedVM2, "A pending VM", next.NICs[1].MAC)
	stubAskRestoreClaim(t, func(_ context.Context, _ *Store, _ protocol.ClusterMember, claim protocol.RestoreClaim) (protocol.RestoreClaimReply, error) {
		claims = append(claims, claim)
		if len(claims) == 1 {
			// Simulate a temporary-name collision. The previous release does not
			// return the Taken field when an identity conflicts.
			return protocol.RestoreClaimReply{Refusal: "the name is already used"}, nil
		}
		if refusal, _ := restoreClaimClash(current, "", claim); refusal != "" {
			return protocol.RestoreClaimReply{Refusal: refusal}, nil
		}
		_, macs := restoreClaimClash(holder, "host-b", claim)
		return protocol.RestoreClaimReply{MACs: macs}, nil
	})
	if err := confirmReplacement(t.Context(), h.s, &run, &next, current); err != nil {
		t.Fatal(err)
	}
	if len(claims) != 2 || claims[0].VMID == claims[1].VMID || claims[0].Name == claims[1].Name || claims[1].OperationID != run.OperationID || !slices.Equal(claims[1].MACs, []string{holder.NICs[0].MAC}) {
		t.Fatalf("peer claims: %+v", claims)
	}
	if next.ID != current.ID || next.Name != current.Name || next.NICs[0] != current.NICs[0] || next.NICs[1].MAC == holder.NICs[0].MAC || next.NICs[1].MAC == "" || run.Stage != restoreWriting {
		t.Fatalf("settled claim: %+v %+v", next, run)
	}
}

func TestRestoreExplicitCopyDoesNotReportIdentityConflict(t *testing.T) {
	h := newAsNewTestHost(t)
	req := h.cmd.Restore
	repo, err := GetClusterBackupRepository(h.s, req.RepositoryID)
	if err != nil {
		t.Fatal(err)
	}
	req.RecoveryPointID = "recorded-point"
	seedPublishedPointNICs(t, repo.MountPath, testBackupPointPath(h.s.State.ClusterID, req.RecoveryPointID), repo.ID, h.s.State.ClusterID, cloneSourceVM, protocol.BackupCaptureStopped, nil)
	refreshTestBackupListing(t, h.s)
	req.NewVMID, req.ControllerIDChecked = cloneNewVM, true
	q := protocol.RestorePreviewQuery{Request: protocol.RestorePreviewRequest{RequestID: h.cmd.OperationID, HostID: req.HostID, RepositoryID: req.RepositoryID, RecoveryPointID: req.RecoveryPointID, StorageID: req.StorageID}, ControllerIDChecked: true}
	p, err := PreviewRestore(t.Context(), h.s, q)
	if err != nil || p.VMID != cloneSourceVM || !p.OriginalID {
		t.Fatalf("preview without an explicit ID: %+v %v", p, err)
	}
	q.Request.NewVMID = req.NewVMID
	p, err = PreviewRestore(t.Context(), h.s, q)
	idTaken := func(a protocol.BackupAdvisory) bool { return a.Code == "id_taken" }
	if err != nil || p.VMID != cloneNewVM || p.Mode != "copy" || slices.ContainsFunc(p.Advisories, idTaken) {
		t.Fatalf("preview of an explicit copy: %+v %v", p, err)
	}
	result, err := executeRestoreAsNew(t.Context(), h.s, h.cmd, time.Now().UTC())
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("explicit copy: %+v %v", result, err)
	}
	run, err := loadClusterBackupRun(h.s, h.cmd.OperationID)
	if err != nil || run.NewVMID != cloneNewVM || slices.ContainsFunc(run.Advisories, idTaken) {
		t.Fatalf("explicit copy run: %+v %v", run, err)
	}
}

func claimTestVM(id, name, mac string) protocol.VMCreateSpec {
	vm := *clusterVMTestSpec(id, "")
	vm.Name = name
	vm.NICs = []protocol.VMNIC{{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", NetworkID: "net-lan", Model: "virtio", MAC: mac}}
	return vm
}

// claimRestore saves a restore run that admitted vm on s and has not confirmed its claim yet.
func claimRestore(t *testing.T, s *Store, operationID string, vm protocol.VMCreateSpec) protocol.BackupRun {
	t.Helper()
	vm.HostID = s.State.HostID
	raw, err := json.Marshal(vm)
	if err != nil {
		t.Fatal(err)
	}
	run := protocol.BackupRun{OperationID: operationID, Kind: protocol.BackupKindRestoreNew, ClusterID: "cluster-1", HostID: s.State.HostID,
		RepositoryID: "repo-1", RecoveryPointID: "point-1", NewVMID: vm.ID, AdmittedSpec: raw, Stage: restoreStaging, Status: "pending",
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if err := saveClusterBackupRun(s, run); err != nil {
		t.Fatal(err)
	}
	return run
}

// confirmClaimRun confirms a restore run's claim the way driveRestoreAsNew does, saving the run.
func confirmClaimRun(s *Store, run *protocol.BackupRun, vm *protocol.VMCreateSpec, taken map[string]bool) error {
	return confirmRestoreClaim(s, run.OperationID, vm, taken, func(next protocol.VMCreateSpec) error {
		raw, err := json.Marshal(next)
		if err == nil {
			run.AdmittedSpec = raw
			err = noteRestoreStage(s, run, restoreWriting)
		}
		return err
	})
}

// claimDrive is one host's restore, stepped the way driveRestoreAsNew steps it: claim (admission
// saved the run), agree (ask the other hosts) and confirm.
type claimDrive struct {
	s     *Store
	vm    protocol.VMCreateSpec
	run   protocol.BackupRun
	taken map[string]bool
	err   error
}

func (d *claimDrive) step(t *testing.T, step string) {
	t.Helper()
	switch step {
	case "claim":
		d.run = claimRestore(t, d.s, "restore-"+d.s.State.HostID, d.vm)
	case "agree":
		d.taken, d.err = agreeRestoreClaim(context.Background(), d.s, d.vm, d.run.OperationID)
	case "confirm":
		if d.err == nil {
			d.err = confirmClaimRun(d.s, &d.run, &d.vm, d.taken)
		}
		if d.err != nil {
			// A refused drive settles its run failed only here, after its agreement returned.
			d.run.Status = "failed"
			if err := saveClusterBackupRun(d.s, d.run); err != nil {
				t.Fatal(err)
			}
		}
	}
	var refused clusterVMPlacementRefusal
	if d.err != nil && !errors.As(d.err, &refused) {
		t.Fatalf("%s on %s: %v", step, d.s.State.HostID, d.err)
	}
}

// interleavings lists every order of two hosts' claim, agree and confirm steps.
func interleavings(a, b int) [][]int {
	if a == 0 && b == 0 {
		return [][]int{nil}
	}
	var out [][]int
	if a > 0 {
		for _, rest := range interleavings(a-1, b) {
			out = append(out, append([]int{0}, rest...))
		}
	}
	if b > 0 {
		for _, rest := range interleavings(a, b-1) {
			out = append(out, append([]int{1}, rest...))
		}
	}
	return out
}

// Two hosts restoring at the same time, with no master to ask, agree directly. Whatever order
// their steps run in, a clashing ID or name is confirmed on exactly one host; the other fails before
// writing. Clashing MAC addresses never fail either restore: one of them takes new addresses.
func TestRestoreClaimsOfTwoHostsAgreeInEveryOrder(t *testing.T) {
	const mac, otherMAC = "52:54:00:aa:bb:cc", "52:54:00:aa:bb:dd"
	for _, tc := range []struct {
		name   string
		a, b   protocol.VMCreateSpec
		oneWin bool
	}{
		{"same VM ID", claimTestVM("22222222-2222-4222-8222-222222222222", "copy-a", mac),
			claimTestVM("22222222-2222-4222-8222-222222222222", "copy-b", otherMAC), true},
		{"same name", claimTestVM("22222222-2222-4222-8222-222222222222", "restored", mac),
			claimTestVM("33333333-3333-4333-8333-333333333333", "restored", otherMAC), true},
		{"same MAC", claimTestVM("22222222-2222-4222-8222-222222222222", "copy-a", mac),
			claimTestVM("33333333-3333-4333-8333-333333333333", "copy-b", mac), false},
	} {
		for _, order := range interleavings(3, 3) {
			hosts := claimTestHosts(t)
			drives := []*claimDrive{{s: hosts["host-a"], vm: tc.a}, {s: hosts["host-b"], vm: tc.b}}
			steps := []int{0, 0}
			for _, host := range order {
				drives[host].step(t, []string{"claim", "agree", "confirm"}[steps[host]])
				steps[host]++
			}
			confirmed := 0
			for _, d := range drives {
				if d.err == nil {
					confirmed++
				}
			}
			switch {
			case tc.oneWin && confirmed != 1:
				t.Fatalf("%s, order %v: %d restores confirmed (%v, %v)", tc.name, order, confirmed, drives[0].err, drives[1].err)
			case !tc.oneWin && (confirmed != 2 || drives[0].vm.NICs[0].MAC == drives[1].vm.NICs[0].MAC):
				t.Fatalf("%s, order %v: %d confirmed, MACs %s and %s", tc.name, order, confirmed, drives[0].vm.NICs[0].MAC, drives[1].vm.NICs[0].MAC)
			}
			for _, d := range drives {
				if d.err != nil && !strings.Contains(d.err.Error(), "another restore on host-") {
					t.Fatalf("%s, order %v: refusal %q does not name the other host", tc.name, order, d.err)
				}
				if run, err := loadClusterBackupRun(d.s, d.run.OperationID); err != nil || (d.err == nil) != (run.Stage == restoreWriting) {
					t.Fatalf("%s, order %v: run %+v %v", tc.name, order, run, err)
				} else if d.err == nil && !strings.Contains(string(run.AdmittedSpec), d.vm.NICs[0].MAC) {
					t.Fatalf("%s, order %v: the run did not keep the new MAC address: %s", tc.name, order, run.AdmittedSpec)
				}
			}
		}
	}
}

// A host answers from its VMs and its own restores: a VM or a confirmed restore refuses the ID or
// name and names its MAC addresses; its own unconfirmed restore refuses a host with a higher host
// ID and gives way to a lower one. The master's copy of another member's restore counts only once
// that restore is confirmed.
func TestRestoreClaimAnswer(t *testing.T) {
	const mac = "52:54:00:aa:bb:cc"
	claim := func(name string) protocol.RestoreClaim {
		return protocol.RestoreClaim{OperationID: "restore-asker", VMID: "22222222-2222-4222-8222-222222222222", Name: name, MACs: []string{mac}}
	}
	t.Run("VM", func(t *testing.T) {
		s := claimTestHosts(t)["host-b"]
		vm := claimTestVM("33333333-3333-4333-8333-333333333333", "web", mac)
		vm.HostID = "host-b"
		autostartVirsh(t, vm.ID)
		writeAppliedClusterVMSpec(t, s, vm)
		if reply, err := answerRestoreClaim(context.Background(), s, "host-a", claim("web")); err != nil || reply.Refusal != "the name web is already used by another VM in the cluster; choose another name" {
			t.Fatalf("name held by a VM = %+v, %v", reply, err)
		}
		if reply, err := answerRestoreClaim(context.Background(), s, "host-a", claim("other")); err != nil || reply.Refusal != "" || len(reply.MACs) != 1 || reply.MACs[0] != mac {
			t.Fatalf("MAC held by a VM = %+v, %v", reply, err)
		}
	})
	t.Run("confirmed restore", func(t *testing.T) {
		s := claimTestHosts(t)["host-b"]
		run := claimRestore(t, s, "restore-b", claimTestVM("33333333-3333-4333-8333-333333333333", "web", mac))
		run.Stage = restoreWriting
		if err := saveClusterBackupRun(s, run); err != nil {
			t.Fatal(err)
		}
		// host-a has priority, but a confirmed claim is never given up.
		if reply, err := answerRestoreClaim(context.Background(), s, "host-a", claim("web")); err != nil ||
			reply.Refusal != "another restore on host-b.example.test is already using the name web; choose another name" {
			t.Fatalf("name held by a confirmed restore = %+v, %v", reply, err)
		}
	})
	t.Run("unconfirmed restore", func(t *testing.T) {
		hosts := claimTestHosts(t)
		a, b := hosts["host-a"], hosts["host-b"]
		claimRestore(t, a, "restore-a", claimTestVM("33333333-3333-4333-8333-333333333333", "web", mac))
		// host-a has priority over host-b: it refuses.
		if reply, err := answerRestoreClaim(context.Background(), a, "host-b", claim("web")); err != nil || !strings.Contains(reply.Refusal, "another restore on host-a.example.test") {
			t.Fatalf("host-a's answer = %+v, %v", reply, err)
		}
		if reply, err := answerRestoreClaim(context.Background(), a, "host-b", claim("other")); err != nil || reply.Refusal != "" || len(reply.MACs) != 1 {
			t.Fatalf("host-a's answer on a MAC address = %+v, %v", reply, err)
		}
		// host-b gives way to host-a: its claim loses the name and the address, and host-a's is accepted.
		run := claimRestore(t, b, "restore-b", claimTestVM("44444444-4444-4444-8444-444444444444", "web", mac))
		if reply, err := answerRestoreClaim(context.Background(), b, "host-a", claim("web")); err != nil || reply.Refusal != "" || len(reply.MACs) != 0 {
			t.Fatalf("host-b's answer = %+v, %v", reply, err)
		}
		var vm protocol.VMCreateSpec
		_ = json.Unmarshal(run.AdmittedSpec, &vm)
		err := confirmClaimRun(b, &run, &vm, map[string]bool{})
		var refused clusterVMPlacementRefusal
		if !errors.As(err, &refused) || err.Error() != "another restore on host-a.example.test is already using the name web; choose another name" {
			t.Fatalf("host-b's confirmation after giving way = %v", err)
		}
	})
	t.Run("member's restore on the master", func(t *testing.T) {
		s := claimTestHosts(t)["host-b"]
		run := claimRestore(t, s, "restore-c", claimTestVM("33333333-3333-4333-8333-333333333333", "web", mac))
		run.HostID = "host-m" // reported by another member
		if err := saveClusterBackupRun(s, run); err != nil {
			t.Fatal(err)
		}
		if reply, err := answerRestoreClaim(context.Background(), s, "host-a", claim("web")); err != nil || reply.Refusal != "" || len(reply.MACs) != 0 {
			t.Fatalf("a member's unconfirmed restore = %+v, %v", reply, err)
		}
		run.Stage = restoreDefining
		if err := saveClusterBackupRun(s, run); err != nil {
			t.Fatal(err)
		}
		if reply, err := answerRestoreClaim(context.Background(), s, "host-a", claim("web")); err != nil || !strings.Contains(reply.Refusal, "another restore on host-m") {
			t.Fatalf("a member's confirmed restore = %+v, %v", reply, err)
		}
		// A host that left the cluster never settles its run, so the run holds nothing.
		run.HostID = "host-gone"
		if err := saveClusterBackupRun(s, run); err != nil {
			t.Fatal(err)
		}
		if reply, err := answerRestoreClaim(context.Background(), s, "host-a", claim("web")); err != nil || reply.Refusal != "" || len(reply.MACs) != 0 {
			t.Fatalf("a departed host's restore = %+v, %v", reply, err)
		}
	})
}

// A host that cannot be connected to is skipped: the restore goes ahead with the hosts that answered.
func TestRestoreClaimGoesAheadWithoutAnUnreachableHost(t *testing.T) {
	hosts := claimTestHosts(t)
	delete(hosts, "host-b") // powered off
	a := hosts["host-a"]
	vm := claimTestVM("22222222-2222-4222-8222-222222222222", "web", "52:54:00:aa:bb:cc")
	run := claimRestore(t, a, "restore-a", vm)
	taken, err := agreeRestoreClaim(context.Background(), a, vm, run.OperationID)
	if err != nil || len(taken) != 0 {
		t.Fatalf("agreement without host-b = %v, %v", taken, err)
	}
	if err := confirmClaimRun(a, &run, &vm, taken); err != nil {
		t.Fatal(err)
	}
}

// A restore refused by another host fails before it writes anything. One a reached host answers with
// an error waits and writes nothing. One whose host stops while it asks writes
// nothing and asks again on the next drive; one stopped while writing keeps its claim and VM and
// never asks again.
func TestRestoreAsNewAgreesItsClaimBeforeWriting(t *testing.T) {
	addHost := func(t *testing.T, s *Store) {
		t.Helper()
		clusterPeerMu.Lock()
		state, err := loadClusterPeer(s)
		clusterPeerMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		state.Membership.Members = append(state.Membership.Members, protocol.ClusterMember{HostID: "host-b", Hostname: "host-b",
			CertificateSHA256: strings.Repeat("b", 64), Generation: state.Membership.Generation, Status: "ready"})
		if err := saveClusterPeer(s, state); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("held ID and name", func(t *testing.T) {
		h := newAsNewTestHost(t)
		addHost(t, h.s)
		stubAskRestoreClaim(t, func(_ context.Context, _ *Store, _ protocol.ClusterMember, c protocol.RestoreClaim) (protocol.RestoreClaimReply, error) {
			if c.VMID == h.cmd.Restore.NewVMID {
				return protocol.RestoreClaimReply{Refusal: "ID in use", Taken: "id"}, nil
			}
			if c.Name == "restored" || c.Name == "restored-restored" {
				return protocol.RestoreClaimReply{Refusal: "name in use", Taken: "name"}, nil
			}
			return protocol.RestoreClaimReply{}, nil
		})
		result, err := executeRestoreAsNew(t.Context(), h.s, h.cmd, time.Now().UTC())
		run, e := loadClusterBackupRun(h.s, h.cmd.OperationID)
		var saved protocol.VMCreateSpec
		if err != nil || e != nil || result.Status != "succeeded" || result.Error != "" || h.writes != 1 || json.Unmarshal(run.AdmittedSpec, &saved) != nil || saved.ID != restoreCopyID(h.cmd.OperationID) || saved.ID != run.NewVMID || saved.Name != "restored-restored-2" {
			t.Fatalf("settled %v, saved %+v %v %v", result, saved, e, err)
		}
		if err := ensureBackupRunReserved(h.s, h.cmd); err != nil {
			t.Fatalf("retry: %v", err)
		}
	})
	t.Run("refused", func(t *testing.T) {
		h := newAsNewTestHost(t)
		addHost(t, h.s)
		stubAskRestoreClaim(t, func(context.Context, *Store, protocol.ClusterMember, protocol.RestoreClaim) (protocol.RestoreClaimReply, error) {
			return protocol.RestoreClaimReply{Refusal: "another restore on host-b is already using the name restored; choose another name"}, nil
		})
		result, err := executeRestoreAsNew(context.Background(), h.s, h.cmd, time.Now().UTC())
		if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "another restore on host-b") || h.writes != 0 {
			t.Fatalf("refused restore = %+v, %v (writes %d)", result, err, h.writes)
		}
	})
	t.Run("answered with an error", func(t *testing.T) {
		h := newAsNewTestHost(t)
		addHost(t, h.s)
		stubAskRestoreClaim(t, func(context.Context, *Store, protocol.ClusterMember, protocol.RestoreClaim) (protocol.RestoreClaimReply, error) {
			return protocol.RestoreClaimReply{}, errors.New("HTTP 409: this host's VM records are unavailable")
		})
		result, err := executeRestoreAsNew(context.Background(), h.s, h.cmd, time.Now().UTC())
		if err != nil || result.Status != "needs_attention" || !strings.Contains(result.Error, "host-b did not answer") || h.writes != 0 {
			t.Fatalf("restore a host answered with an error = %+v, %v (writes %d)", result, err, h.writes)
		}
		if run, err := loadClusterBackupRun(h.s, h.cmd.OperationID); err != nil || run.Stage != restoreStaging {
			t.Fatalf("the claim must stay unconfirmed: %+v %v", run, err)
		}
	})
	t.Run("stopped while writing", func(t *testing.T) {
		h := newAsNewTestHost(t)
		addHost(t, h.s)
		asked := 0
		stubAskRestoreClaim(t, func(context.Context, *Store, protocol.ClusterMember, protocol.RestoreClaim) (protocol.RestoreClaimReply, error) {
			asked++
			return protocol.RestoreClaimReply{}, nil
		})
		ctx, cancel := context.WithCancel(context.Background())
		var written []protocol.VMCreateSpec
		restoreWrite = func(_ *vmhost.ManagedEngine, _ context.Context, _ string, spec protocol.VMCreateSpec, _ vmhost.RestoreSource) (vmhost.RestoreOutputs, error) {
			written = append(written, spec)
			if len(written) == 1 {
				cancel() // Core stops during the write
				return vmhost.RestoreOutputs{}, context.Canceled
			}
			return vmhost.RestoreOutputs{Spec: spec}, nil
		}
		if result, err := executeRestoreAsNew(ctx, h.s, h.cmd, time.Now().UTC()); err != nil || result.Status != "needs_attention" {
			t.Fatalf("restore stopped while writing = %+v, %v", result, err)
		}
		if run, err := loadClusterBackupRun(h.s, h.cmd.OperationID); err != nil || run.Stage != restoreWriting {
			t.Fatalf("the confirmed claim must stay at writing: %+v %v", run, err)
		}
		// Another host's restore now wants the same name: a confirmed claim does not give way.
		if reply, err := answerRestoreClaim(context.Background(), h.s, "a-lower-host", protocol.RestoreClaim{OperationID: "restore-other",
			VMID: "33333333-3333-4333-8333-333333333333", Name: "restored"}); err != nil || reply.Refusal == "" {
			t.Fatalf("a confirmed claim answered %+v, %v", reply, err)
		}
		if result, err := reconcileRestoreAsNewAttention(context.Background(), h.s.dir, h.s.State, h.cmd); err != nil || result.Status != "succeeded" {
			t.Fatalf("re-drive = %+v, %v", result, err)
		}
		if asked != 1 || len(written) != 2 || !reflect.DeepEqual(written[0], written[1]) {
			t.Fatalf("the re-drive asked again (%d asks) or changed the VM: %+v", asked, written)
		}
	})
	// A written restore that goes back to writing keeps its claim: its re-drive does not ask again.
	countAsks := func(t *testing.T) *int {
		asked := new(int)
		stubAskRestoreClaim(t, func(context.Context, *Store, protocol.ClusterMember, protocol.RestoreClaim) (protocol.RestoreClaimReply, error) {
			*asked++
			return protocol.RestoreClaimReply{}, nil
		})
		return asked
	}
	t.Run("disk size changed at shutdown", func(t *testing.T) {
		h := newAsNewTestHost(t)
		addHost(t, h.s)
		asked := countAsks(t)
		ctx, cancel := context.WithCancel(context.Background())
		defines := 0
		restoreDefine = func(*vmhost.ManagedEngine, context.Context, string, vmhost.RestoreOutputs, bool) error {
			if defines++; defines == 1 {
				cancel()
				return vmhost.ErrDiskSizeChanged
			}
			return nil
		}
		if result, err := executeRestoreAsNew(ctx, h.s, h.cmd, time.Now().UTC()); err != nil || result.Status != "needs_attention" {
			t.Fatalf("restore whose disk changed at shutdown = %+v, %v", result, err)
		}
		if run, err := loadClusterBackupRun(h.s, h.cmd.OperationID); err != nil || run.Stage != restoreWriting {
			t.Fatalf("the written restore must go back to writing: %+v %v", run, err)
		}
		if result, err := reconcileRestoreAsNewAttention(context.Background(), h.s.dir, h.s.State, h.cmd); err != nil || result.Status != "succeeded" {
			t.Fatalf("re-drive = %+v, %v", result, err)
		}
		if *asked != 1 || h.writes != 2 {
			t.Fatalf("re-drive asked %d times and wrote %d times, want once and twice", *asked, h.writes)
		}
	})
	t.Run("lost its VM ID after writing", func(t *testing.T) {
		h := newAsNewTestHost(t)
		addHost(t, h.s)
		asked := countAsks(t)
		restoreDefine = func(*vmhost.ManagedEngine, context.Context, string, vmhost.RestoreOutputs, bool) error {
			if _, err := loadClusterVMs(h.s); err == nil {
				other := claimTestVM(h.cmd.Restore.NewVMID, "copy", "52:54:00:aa:bb:09")
				other.HostID = "host-b"
				writeClusterVMRecord(t, h.s, clusterVMRecord{ClusterID: "cluster-1", VMID: other.ID, HostID: other.HostID, State: "stopped", Epoch: 1, Spec: other})
			}
			return nil
		}
		discards := 0
		previous := restoreDiscardUnused
		t.Cleanup(func() { restoreDiscardUnused = previous })
		restoreDiscardUnused = func(*vmhost.ManagedEngine, context.Context, string, protocol.VMCreateSpec, protocol.VMCreateSpec) error {
			if discards++; discards == 1 {
				return errors.New("the copy is busy")
			}
			return nil
		}
		if result, err := executeRestoreAsNew(context.Background(), h.s, h.cmd, time.Now().UTC()); err != nil || result.Status != "needs_attention" {
			t.Fatalf("restore that lost its VM ID = %+v, %v", result, err)
		}
		if run, err := loadClusterBackupRun(h.s, h.cmd.OperationID); err != nil || run.Stage != restoreWriting {
			t.Fatalf("the written restore must go back to writing: %+v %v", run, err)
		}
		if result, err := reconcileRestoreAsNewAttention(context.Background(), h.s.dir, h.s.State, h.cmd); err != nil || result.Status != "failed" ||
			!strings.Contains(result.Error, "nothing was kept") {
			t.Fatalf("re-drive = %+v, %v", result, err)
		}
		if *asked != 1 {
			t.Fatalf("re-drive asked %d times, want once", *asked)
		}
	})
	t.Run("re-driven", func(t *testing.T) {
		h := newAsNewTestHost(t)
		addHost(t, h.s)
		ctx, cancel := context.WithCancel(context.Background())
		var asked []protocol.RestoreClaim
		stubAskRestoreClaim(t, func(_ context.Context, _ *Store, _ protocol.ClusterMember, claim protocol.RestoreClaim) (protocol.RestoreClaimReply, error) {
			asked = append(asked, claim)
			cancel() // Core stops while the hosts answer
			return protocol.RestoreClaimReply{}, nil
		})
		if result, err := executeRestoreAsNew(ctx, h.s, h.cmd, time.Now().UTC()); err != nil || result.Status != "needs_attention" || h.writes != 0 {
			t.Fatalf("restore stopped while agreeing = %+v, %v (writes %d)", result, err, h.writes)
		}
		if run, err := loadClusterBackupRun(h.s, h.cmd.OperationID); err != nil || run.AdmittedSpec == nil || run.Stage != restoreStaging {
			t.Fatalf("the unconfirmed claim was not kept: %+v %v", run, err)
		}
		h.defineErr = errors.New("libvirt is restarting")
		if result, err := reconcileRestoreAsNewAttention(context.Background(), h.s.dir, h.s.State, h.cmd); err != nil || result.Status != "needs_attention" || h.writes != 1 {
			t.Fatalf("re-drive = %+v, %v (writes %d)", result, err, h.writes)
		}
		h.defineErr = nil
		if result, err := reconcileRestoreAsNewAttention(context.Background(), h.s.dir, h.s.State, h.cmd); err != nil || result.Status != "succeeded" {
			t.Fatalf("re-drive of the written restore = %+v, %v", result, err)
		}
		if len(asked) != 2 || asked[0].OperationID != h.cmd.OperationID || asked[0].VMID != asked[1].VMID || asked[0].Name != "restored" {
			t.Fatalf("the claim must be agreed once per drive until it is confirmed: %+v", asked)
		}
	})
}

// The claim travels over the cluster's peer channel: one member asks another, and the master,
// directly, with the master's own records in its answer.
func TestRestoreClaimPeerRoute(t *testing.T) {
	t.Cleanup(vmhost.ManagedStorageReadyForTests())
	lab := promotionLab(t, 2)
	master, one, two := lab.host("master-1"), lab.host("member-1"), lab.host("member-2")
	for _, host := range []string{"master-1", "member-1"} {
		setMemberPeerOrigin(t, two, host, lab.origin[host]) // as the master's replicated membership gives it
	}
	membership, err := Membership(two)
	if err != nil {
		t.Fatal(err)
	}
	claimRestore(t, one, "restore-one", claimTestVM("33333333-3333-4333-8333-333333333333", "web", "52:54:00:aa:bb:cc"))
	held := claimTestVM("44444444-4444-4444-8444-444444444444", "db", "52:54:00:aa:bb:dd")
	held.HostID = master.State.HostID
	writeClusterVMRecord(t, master, clusterVMRecord{ClusterID: "cluster-1", VMID: held.ID, HostID: held.HostID, State: "stopped", Epoch: 1, Spec: held})
	ask := func(hostID, name string) (protocol.RestoreClaimReply, error) {
		member, _ := clusterMemberByID(membership, hostID)
		return askRestoreClaim(context.Background(), two, member, protocol.RestoreClaim{OperationID: "restore-two",
			VMID: "22222222-2222-4222-8222-222222222222", Name: name, MACs: []string{"52:54:00:aa:bb:dd"}})
	}
	if reply, err := ask("member-1", "web"); err != nil || !strings.Contains(reply.Refusal, "already using the name web") {
		t.Fatalf("member-1 (priority) on its unconfirmed name = %+v, %v", reply, err)
	}
	if reply, err := ask("master-1", "db"); err != nil || !strings.Contains(reply.Refusal, "the name db is already used") {
		t.Fatalf("the master on a recorded name = %+v, %v", reply, err)
	}
	if reply, err := ask("master-1", "new"); err != nil || reply.Refusal != "" || len(reply.MACs) != 1 {
		t.Fatalf("the master on a recorded MAC address = %+v, %v", reply, err)
	}
	// A host whose peer port cannot be reached is unreachable. A reached host that answers with an
	// error, too slowly, or with the wrong certificate, and a fault of the asking host's own
	// identity, are not; agreeRestoreClaim skips only the one too slow to answer (a timeout).
	var unreachable restoreClaimUnreachable
	lab.drop("member-1", "!restore-claim")
	if _, err := ask("member-1", "web"); err == nil || errors.As(err, &unreachable) {
		t.Fatalf("an error answer = %v, want an answered failure", err)
	}
	lab.drop("member-1", "")
	at := func(origin string) error {
		member, _ := clusterMemberByID(membership, "member-1")
		member.PeerOrigin = origin
		_, err := askRestoreClaim(context.Background(), two, member, protocol.RestoreClaim{OperationID: "restore-two",
			VMID: "22222222-2222-4222-8222-222222222222", Name: "web"})
		return err
	}
	if err := at(lab.origin["master-1"]); err == nil || errors.As(err, &unreachable) {
		t.Fatalf("a host with another host's certificate = %v, want an answered failure", err)
	}
	stalled, err := net.Listen("tcp", "127.0.0.1:0") // accepts, then never says anything
	if err != nil {
		t.Fatal(err)
	}
	defer stalled.Close()
	go func() {
		for conn, err := stalled.Accept(); err == nil; conn, err = stalled.Accept() {
			defer conn.Close()
		}
	}()
	previous := clusterPeerClientTimeout
	clusterPeerClientTimeout = 300 * time.Millisecond
	err = at("https://" + stalled.Addr().String())
	clusterPeerClientTimeout = previous
	var timeout interface{ Timeout() bool }
	if err == nil || errors.As(err, &unreachable) || !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("a host that stalls = %v, want a timeout", err)
	}
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	if err := at("https://" + closed.Addr().String()); !errors.As(err, &unreachable) {
		t.Fatalf("a host whose peer port refuses = %v, want unreachable", err)
	}
	if err := at(""); !errors.As(err, &unreachable) {
		t.Fatalf("a host with no peer address = %v, want unreachable", err)
	}
	editPeerState(t, two, func(state *clusterPeerState) { state.CAPEM = "not a CA" })
	if _, err := ask("member-1", "web"); err == nil || errors.As(err, &unreachable) {
		t.Fatalf("an asking host with a broken identity = %v, want a failure of its own", err)
	}
}

// The master admits a new VM and a restore as new one at a time: a VM it creates cannot take the
// ID, name or MAC address of a member's unsettled restore, reported or only agreed, and a claim it
// answers sees the VMs it created.
func TestMasterCreateRespectsRestoreClaims(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	membership := placementMembership(t, s, 1)
	create := func(id, name, mac string) error {
		vm := clusterVMTestSpec(id, s.State.HostID)
		vm.Name = name
		vm.NICs = []protocol.VMNIC{{NetworkID: "net-1", Model: "virtio", MAC: mac}}
		return clusterVMLocalPlacementBound(s, vm.ID, "define", "create-"+id, 0, nil, true, vm, nil, &clusterPlacementReply{Generation: membership.Generation})
	}
	run := claimRestore(t, s, "restore-b", claimTestVM("33333333-3333-4333-8333-333333333333", "web", "52:54:00:aa:bb:01"))
	run.HostID = "member-b" // reported by the member, not confirmed yet
	if err := saveClusterBackupRun(s, run); err != nil {
		t.Fatal(err)
	}
	if err := create("44444444-4444-4444-8444-444444444444", "web", "52:54:00:aa:bb:02"); err == nil || !strings.Contains(err.Error(), "another restore on member-b is already using the name web") {
		t.Fatalf("a create under a reported restore's name = %v", err)
	}
	if err := create("44444444-4444-4444-8444-444444444444", "app", "52:54:00:aa:bb:01"); err == nil || !strings.Contains(err.Error(), "restore in progress") {
		t.Fatalf("a create with a reported restore's MAC address = %v", err)
	}
	if reply, err := answerRestoreClaim(context.Background(), s, "member-b", protocol.RestoreClaim{OperationID: "restore-c",
		VMID: "55555555-5555-4555-8555-555555555555", Name: "db"}); err != nil || reply.Refusal != "" {
		t.Fatalf("the master's answer = %+v, %v", reply, err)
	}
	if err := create("44444444-4444-4444-8444-444444444444", "db", "52:54:00:aa:bb:03"); err == nil || !strings.Contains(err.Error(), "already using the name db") {
		t.Fatalf("a create under an agreed claim's name = %v", err)
	}
	// A member's run the master recorded before its admission holds its VM ID, and does not end
	// the claim the master accepted for it.
	reserved := protocol.BackupRun{OperationID: "restore-e", Kind: protocol.BackupKindRestoreNew, ClusterID: "cluster-1", HostID: "member-b",
		RepositoryID: "repo-1", RecoveryPointID: "point-1", NewVMID: "77777777-7777-4777-8777-777777777777", Stage: "reserved", Status: "pending",
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if err := saveClusterBackupRun(s, reserved); err != nil {
		t.Fatal(err)
	}
	if reply, err := answerRestoreClaim(context.Background(), s, "member-b", protocol.RestoreClaim{OperationID: "restore-e",
		VMID: reserved.NewVMID, Name: "cache"}); err != nil || reply.Refusal != "" {
		t.Fatalf("the master's answer = %+v, %v", reply, err)
	}
	for range 2 {
		if err := create("44444444-4444-4444-8444-444444444444", "cache", "52:54:00:aa:bb:05"); err == nil || !strings.Contains(err.Error(), "already using the name cache") {
			t.Fatalf("a create under an agreed claim whose run was recorded before admission = %v", err)
		}
	}
	if err := create(reserved.NewVMID, "other", "52:54:00:aa:bb:06"); err == nil || !strings.Contains(err.Error(), "already using VM ID") {
		t.Fatalf("a create of a reserved restore's VM ID = %v", err)
	}
	// A create waits while a restore is being admitted or answered.
	restoreAdmissionMu.Lock()
	created := make(chan error, 1)
	go func() { created <- create("44444444-4444-4444-8444-444444444444", "app", "52:54:00:aa:bb:04") }()
	select {
	case err := <-created:
		restoreAdmissionMu.Unlock()
		t.Fatalf("a create went ahead during a restore's admission: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	restoreAdmissionMu.Unlock()
	if err := <-created; err != nil {
		t.Fatal(err)
	}
	if reply, err := answerRestoreClaim(context.Background(), s, "member-b", protocol.RestoreClaim{OperationID: "restore-d",
		VMID: "66666666-6666-4666-8666-666666666666", Name: "app"}); err != nil || !strings.Contains(reply.Refusal, "the name app is already used") {
		t.Fatalf("a claim on a created VM's name = %+v, %v", reply, err)
	}
}

// A VM on local storage is created or renamed by its own host's admission, with no master round
// trip. A restore as new holds its name there too: on the master, a member's reported
// restore or a claim it accepted; on a member, its own restore or a claim it accepted.
func TestLocalCreateAndRenameRespectRestoreClaims(t *testing.T) {
	// This host has no KVM device; the native checks pass, and can look at the claims meanwhile.
	var duringPlacement func(s *Store)
	previous := localClusterVMPlacement
	t.Cleanup(func() { localClusterVMPlacement = previous })
	localClusterVMPlacement = func(_ context.Context, s *Store, _ uint64, _ string, _ protocol.Command) (clusterPlacementReply, error) {
		if duringPlacement != nil {
			duringPlacement(s)
		}
		return clusterPlacementReply{}, nil
	}
	admit := func(s *Store, kind string, vm protocol.VMCreateSpec) error {
		finish, err := AdmitClusterVMExecution(context.Background(), s, protocol.Command{OperationID: kind + "-" + vm.Name, Kind: kind, VM: &vm})
		if finish != nil {
			_ = finish(protocol.Result{Status: "succeeded"}, nil)
		}
		return err
	}
	check := func(t *testing.T, s *Store, restoredOn string) {
		local, shared := autostartFixture(t, s, false, false)
		autostartVirsh(t, local.ID, shared.ID)
		create := func(name string) error {
			vm := *clusterVMTestSpec("44444444-4444-4444-8444-444444444444", s.State.HostID)
			vm.ClusterID, vm.Name, vm.Disks[0].StorageID = s.State.ClusterID, name, local.Disks[0].StorageID
			return admit(s, "vm-create", vm)
		}
		// While a local create is being defined, its name holds against restores: another host's
		// claim and this host's own admission. The managed worker releases it when the command ends.
		claim := protocol.RestoreClaim{OperationID: "restore-late", VMID: "77777777-7777-4777-8777-777777777777", Name: "free"}
		var answer protocol.RestoreClaimReply
		var answerErr, admitErr error
		placed := false
		duringPlacement = func(s *Store) {
			placed = true
			answer, answerErr = answerRestoreClaim(context.Background(), s, "host-c", claim)
			restoreAdmissionMu.Lock()
			_, admitErr = admitRestoredVM(context.Background(), s, claimTestVM(claim.VMID, "free", "52:54:00:aa:bb:09"), "restore-own-late", "")
			restoreAdmissionMu.Unlock()
		}
		if membership, err := Membership(s); err != nil || membership.MasterHostID != s.State.HostID {
			// A member's managed worker asks its master first; here it releases as the worker would.
			if err := create("free"); err != nil {
				t.Fatalf("a create under a free name = %v", err)
			}
			releaseLocalVMAdmission(s, "vm-create-free")
		} else {
			// The managed worker runs it whole: admission, the native create (which fails without
			// libvirt here) and the release.
			free := *clusterVMTestSpec("44444444-4444-4444-8444-444444444444", s.State.HostID)
			free.ClusterID, free.Name, free.Disks[0].StorageID = s.State.ClusterID, "free", local.Disks[0].StorageID
			result, err := runManagedCommand(context.Background(), vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)), s,
				protocol.Command{OperationID: "vm-create-free", Kind: "vm-create", VM: &free})
			if !placed || strings.Contains(result.Error, "restore") || err != nil && strings.Contains(err.Error(), "restore") {
				t.Fatalf("a create under a free name did not pass its restore check: %+v, %v", result, err)
			}
		}
		duringPlacement = nil
		if answerErr != nil || answer.Refusal != "the name free is already used by another VM in the cluster; choose another name" {
			t.Fatalf("a claim answered while a create of its name is defined = %+v, %v", answer, answerErr)
		}
		if admitErr == nil || !strings.Contains(admitErr.Error(), "the name free is already used") {
			t.Fatalf("a restore admitted while a create of its name is defined = %v", admitErr)
		}
		if held := localVMAdmissionsOf(s); len(held) != 0 {
			t.Fatalf("a finished create still holds its name: %+v", held)
		}
		if err := create("web"); err == nil || !strings.Contains(err.Error(), "another restore on "+restoredOn+" is already using the name web") {
			t.Fatalf("a local create under a restore's name = %v", err)
		}
		renamed := local
		renamed.Name = "web"
		if err := admit(s, "vm-update", renamed); err == nil || !strings.Contains(err.Error(), "already using the name web") {
			t.Fatalf("a local rename to a restore's name = %v", err)
		}
		writeManagedJournal(t, filepath.Join(s.dir, vmhost.JournalDir), "net-local-op", protocol.Command{OperationID: "net-local-op", Kind: "network-register",
			Network: &protocol.NetworkRegistration{ID: "net-local", ClusterID: s.State.ClusterID, HostID: s.State.HostID, Name: "Local", Kind: "bridge", Source: "br0"}})
		readdressed := local
		readdressed.NICs = []protocol.VMNIC{{ID: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", NetworkID: "net-local", Model: "virtio", MAC: "52:54:00:aa:bb:01"}}
		if err := admit(s, "vm-update", readdressed); err == nil || !strings.Contains(err.Error(), "MAC address 52:54:00:aa:bb:01 is used by a restore in progress on "+restoredOn) {
			t.Fatalf("a local MAC address change to a restore's address = %v", err)
		}
		if reply, err := answerRestoreClaim(context.Background(), s, "host-c", protocol.RestoreClaim{OperationID: "restore-c",
			VMID: "55555555-5555-4555-8555-555555555555", Name: "db"}); err != nil || reply.Refusal != "" {
			t.Fatalf("the answer to another host's claim = %+v, %v", reply, err)
		}
		if err := create("db"); err == nil || !strings.Contains(err.Error(), "another restore on host-c is already using the name db") {
			t.Fatalf("a local create under an accepted claim's name = %v", err)
		}
	}
	t.Run("master", func(t *testing.T) {
		s := peerStore(t, "host-a", "cluster-1")
		membership := placementMembership(t, s, 1)
		membership.Members = append(membership.Members, protocol.ClusterMember{HostID: "host-c", Hostname: "host-c", CertificateSHA256: strings.Repeat("c", 64), Generation: 1, Status: "ready"})
		if err := saveClusterPeer(s, clusterPeerState{Membership: membership}); err != nil {
			t.Fatal(err)
		}
		run := claimRestore(t, s, "restore-b", claimTestVM("33333333-3333-4333-8333-333333333333", "web", "52:54:00:aa:bb:01"))
		run.HostID = "member-b" // reported by the member
		if err := saveClusterBackupRun(s, run); err != nil {
			t.Fatal(err)
		}
		check(t, s, "member-b")
	})
	t.Run("member", func(t *testing.T) {
		s := peerStore(t, "host-b", "cluster-1")
		membership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "host-m", Generation: 1}
		for _, id := range []string{"host-m", "host-b", "host-c"} {
			membership.Members = append(membership.Members, protocol.ClusterMember{HostID: id, Hostname: id, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"})
		}
		if err := saveClusterPeer(s, clusterPeerState{Membership: membership}); err != nil {
			t.Fatal(err)
		}
		replica := clusterReplicaRecord{Verified: true}
		replica.Replica.ClusterID, replica.Replica.MemberHostID, replica.Replica.Membership, replica.Replica.VMs = "cluster-1", "host-b", membership, json.RawMessage("{}")
		if err := saveClusterReplica(s, replica); err != nil {
			t.Fatal(err)
		}
		claimRestore(t, s, "restore-b", claimTestVM("33333333-3333-4333-8333-333333333333", "web", "52:54:00:aa:bb:01"))
		check(t, s, "host-b")
	})
}

// A host's records learn of its own deletes from its own journal at once, so its answer to a claim
// drops them. A VM the master recorded for the asking host still holds: the asking host
// does not have it until its create succeeds, so only the records know it.
func TestRestoreClaimAnswerDropsOnlyItsOwnDeletedVMs(t *testing.T) {
	c := peerStore(t, "host-c", "cluster-1")
	membership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "host-c", Generation: 1}
	for _, id := range []string{"host-a", "host-b", "host-c"} {
		membership.Members = append(membership.Members, protocol.ClusterMember{HostID: id, Hostname: id, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"})
	}
	if err := saveClusterPeer(c, clusterPeerState{Membership: membership}); err != nil {
		t.Fatal(err)
	}
	onB := claimTestVM("33333333-3333-4333-8333-333333333333", "web", "52:54:00:aa:bb:01")
	onC := claimTestVM("44444444-4444-4444-8444-444444444444", "db", "52:54:00:aa:bb:02")
	onB.ClusterID, onB.HostID, onC.ClusterID, onC.HostID = "cluster-1", "host-b", "cluster-1", "host-c"
	if err := saveClusterVMs(c, clusterVMState{VMs: map[string]clusterVMRecord{
		onB.ID: {ClusterID: "cluster-1", VMID: onB.ID, HostID: "host-b", Spec: onB},
		onC.ID: {ClusterID: "cluster-1", VMID: onC.ID, HostID: "host-c", Spec: onC}}}); err != nil {
		t.Fatal(err)
	}
	journal := filepath.Join(c.dir, vmhost.JournalDir)
	if err := os.MkdirAll(journal, 0700); err != nil {
		t.Fatal(err)
	}
	writeManagedJournal(t, journal, "create", protocol.Command{OperationID: "create", Kind: "vm-create", VM: &onC})
	writeManagedJournal(t, journal, "delete", protocol.Command{OperationID: "delete", Kind: "vm-delete",
		Delete: &protocol.VMDeleteRequest{VMID: onC.ID, ClusterID: "cluster-1", HostID: "host-c"}})
	claim := func(name, mac string) protocol.RestoreClaim {
		return protocol.RestoreClaim{OperationID: "restore-" + name, VMID: "55555555-5555-4555-8555-555555555555", Name: name, MACs: []string{mac}}
	}
	if reply, err := answerRestoreClaim(context.Background(), c, "host-b", claim("db", onC.NICs[0].MAC)); err != nil || reply.Refusal != "" || len(reply.MACs) != 0 {
		t.Fatalf("host-b's claim of a name host-c just deleted = %+v, %v", reply, err)
	}
	// host-b's create of web through the master is recorded but still being defined on host-b.
	if reply, err := answerRestoreClaim(context.Background(), c, "host-b", claim("web", onB.NICs[0].MAC)); err != nil ||
		reply.Refusal != "the name web is already used by another VM in the cluster; choose another name" {
		t.Fatalf("host-b's claim of the name of its own VM the master recorded = %+v, %v", reply, err)
	}
}

// A member holds a claim it accepted from another host until its replica of the master's history
// shows that restore admitted or settled; its own run store never has another host's runs.
func TestMemberReleasesAnAcceptedClaimFromItsReplica(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	backupSeedNFSRepo(t, master)
	membership, err := Membership(member)
	if err != nil {
		t.Fatal(err)
	}
	vm := claimTestVM("33333333-3333-4333-8333-333333333333", "db", "52:54:00:aa:bb:01")
	if reply, err := answerRestoreClaim(context.Background(), member, "master-1", protocol.RestoreClaim{OperationID: "restore-m", VMID: vm.ID, Name: vm.Name}); err != nil || reply.Refusal != "" {
		t.Fatalf("the member's answer = %+v, %v", reply, err)
	}
	refusal := func(name string) error {
		other := *clusterVMTestSpec("44444444-4444-4444-8444-444444444444", "member-1")
		other.Name = name
		restoreAdmissionMu.Lock()
		defer restoreAdmissionMu.Unlock()
		return restoreClaimRefusal(member, membership, other, false)
	}
	if err := refusal("db"); err == nil || !strings.Contains(err.Error(), "already using the name db") {
		t.Fatalf("a member's VM under an accepted claim's name = %v", err)
	}
	restoreRun := func(id, hostID, repositoryID, status string, vm protocol.VMCreateSpec) protocol.BackupRun {
		return protocol.BackupRun{OperationID: id, Kind: protocol.BackupKindRestoreNew, ClusterID: "cluster-1", HostID: hostID,
			RepositoryID: repositoryID, RecoveryPointID: "point-1", NewVMID: vm.ID, AdmittedSpec: mustJSON(t, vm), Stage: restoreCommitting, Status: status,
			CreatedAt: time.Now().UTC()}
	}
	// The replica's history holds another host's unsettled restore. The member's own runs are its
	// own store's: an unsettled one holds even in a repository the replica does not list, and a
	// settled one holds nothing while the replica still shows it unsettled.
	other := restoreRun("restore-x", "master-1", "repo-1", "pending", claimTestVM("55555555-5555-4555-8555-555555555555", "cache", "52:54:00:aa:bb:02"))
	own := restoreRun("restore-own", "member-1", "repo-elsewhere", "pending", claimTestVM("66666666-6666-4666-8666-666666666666", "own", "52:54:00:aa:bb:03"))
	done := restoreRun("restore-done", "member-1", "repo-1", "pending", claimTestVM("77777777-7777-4777-8777-777777777777", "done", "52:54:00:aa:bb:04"))
	doneHere := done
	doneHere.Status = "succeeded"
	for _, saved := range []struct {
		s   *Store
		run protocol.BackupRun
	}{{master, other}, {master, done}, {master, restoreRun("restore-m", "master-1", "repo-1", "succeeded", vm)}, {member, own}, {member, doneHere}} {
		if err := saveClusterBackupRun(saved.s, saved.run); err != nil {
			t.Fatal(err)
		}
	}
	if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if replica, err := loadClusterReplica(member); err != nil || replica == nil || replica.Replica.BackupManifest == nil {
		t.Fatalf("the member has no replica of the master's backup history: %v", err)
	}
	restoreAdmissionMu.Lock()
	holders, err := restoreHolders(t.Context(), member, protocol.VMCreateSpec{}, "next")
	restoreAdmissionMu.Unlock()
	if _, held := holders.VMs[vm.ID]; err != nil || held {
		t.Fatalf("settled peer claim still held: %+v %v", holders, err)
	}
	if err := refusal("cache"); err == nil || !strings.Contains(err.Error(), "already using the name cache") {
		t.Fatalf("a member's VM under the name of a restore its replica shows unsettled = %v", err)
	}
	if err := refusal("own"); err == nil || !strings.Contains(err.Error(), "already using the name own") {
		t.Fatalf("a member's VM under the name of its own unsettled restore = %v", err)
	}
	if err := refusal("done"); err != nil {
		t.Fatalf("a member's settled restore the replica still shows unsettled holds its name: %v", err)
	}
	if err := refusal("db"); err != nil {
		t.Fatalf("a claim whose restore the replica shows settled still holds its name: %v", err)
	}
}

// A member's create or clone reaches the master's admission over the peer channel, where a restore
// in progress holds its name, and waits while a restore is being admitted.
func TestMemberCreateThroughMasterRespectsRestoreClaims(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	csr, err := ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = CreateClusterJoinOffer(master, "https://master.example.test", member.State.HostID, csr); err != nil {
		t.Fatal(err)
	}
	config, err := ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(ClusterPeerHandler(master))
	server.TLS = config
	server.StartTLS()
	defer server.Close()
	ca, offer, err := CreateClusterJoinOffer(master, server.URL, member.State.HostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	if err = JoinClusterPeer(context.Background(), member, server.URL, ca, offer); err != nil {
		t.Fatalf("join peer: %v", err)
	}
	placementPeer(t, master, member)
	claimRestore(t, master, "restore-m", claimTestVM("33333333-3333-4333-8333-333333333333", "web", "52:54:00:aa:bb:01"))
	create := func(name string) error {
		spec := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", member.State.HostID)
		spec.Name = name
		return clusterVMDefineRequestPeer(context.Background(), member, *spec, "create-"+name)
	}
	if err := create("web"); err == nil || !strings.Contains(err.Error(), "already using the name web") {
		t.Fatalf("a member's create under a restore's name = %v", err)
	}
	// A master that has just started answers that it cannot tell yet, which is not a refusal.
	stopped := make(chan struct{})
	close(stopped)
	reg := &storeRunnerRegistration{done: stopped, started: time.Now()}
	storeRunners.Store(master.dir, reg)
	if err := create("early"); err == nil || errors.As(err, new(clusterVMPlacementRefusal)) || !strings.Contains(err.Error(), "try again shortly") {
		t.Fatalf("a member's create while the master is catching up = %v, want a retryable answer", err)
	}
	storeRunners.CompareAndDelete(master.dir, reg)
	restoreAdmissionMu.Lock()
	created := make(chan error, 1)
	go func() { created <- create("app") }()
	select {
	case err := <-created:
		restoreAdmissionMu.Unlock()
		t.Fatalf("a member's create went ahead during a restore's admission: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	restoreAdmissionMu.Unlock()
	if err := <-created; err != nil {
		t.Fatal(err)
	}
}

// A member reports its restore as new again when its stage moves, so the master sees what it was
// admitted with and when its claim is confirmed.
func TestRestoreAsNewRunReportedAgainWhenItsStageMoves(t *testing.T) {
	held := protocol.BackupRun{OperationID: "restore-r", Kind: protocol.BackupKindRestoreNew, HostID: "member-b", NewVMID: "77777777-7777-4777-8777-777777777777",
		RepositoryID: "repo-1", Stage: "reserved", Status: "pending"}
	recorded := map[string]protocol.BackupRun{held.OperationID: held}
	if backupRunUnreported(held, recorded, nil) {
		t.Fatal("an unchanged run was reported again")
	}
	for _, stage := range []string{restoreStaging, restoreWriting} {
		run := held
		run.Stage = stage
		if !backupRunUnreported(run, recorded, nil) {
			t.Fatalf("a run that moved to %s was not reported again", stage)
		}
	}
}

// Only a refusal of the native checks fails a restore for good: Core stopping, or a journal it
// cannot read, leaves it to be driven again.
func TestRestorePlacementRefusesOnlyForGood(t *testing.T) {
	place := placeRestoredVM // the real check, before the test host replaces it
	h := newAsNewTestHost(t)
	vm := claimTestVM("33333333-3333-4333-8333-333333333333", "web", "52:54:00:aa:bb:01")
	vm.HostID, vm.ClusterID = h.s.State.HostID, h.s.State.ClusterID
	var refused clusterVMPlacementRefusal
	if err := place(context.Background(), h.s, vm, "restore-p"); !errors.As(err, &refused) {
		t.Fatalf("a VM on a network this host lacks = %v, want a refusal", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := place(ctx, h.s, vm, "restore-p"); err == nil || errors.As(err, &refused) {
		t.Fatalf("placement while Core stops = %v, want a retryable error", err)
	}
	if os.Geteuid() == 0 {
		return // root reads any file
	}
	journal := filepath.Join(h.s.dir, vmhost.JournalDir)
	if err := os.Chmod(journal, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(journal, 0700)
	if err := place(context.Background(), h.s, vm, "restore-p"); err == nil || errors.As(err, &refused) {
		t.Fatalf("placement with an unreadable journal = %v, want a retryable error", err)
	}
}

// A rename or a new MAC address, a storage import, and any of them on a master still hearing from
// its hosts after a restart, wait for restores as new; a restore of a host that left holds nothing.
func TestMasterChangesRespectRestoreClaims(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	membership := placementMembership(t, s, 1)
	vm := clusterVMTestSpec("44444444-4444-4444-8444-444444444444", s.State.HostID)
	vm.Name = "app"
	vm.NICs = []protocol.VMNIC{{NetworkID: "net-1", Model: "virtio", MAC: "52:54:00:aa:bb:04"}}
	create := func(v *protocol.VMCreateSpec) error {
		return clusterVMLocalPlacementBound(s, v.ID, "define", "create-"+v.Name, 0, nil, true, v, nil, &clusterPlacementReply{Generation: membership.Generation})
	}
	if err := create(vm); err != nil {
		t.Fatal(err)
	}
	run := claimRestore(t, s, "restore-b", claimTestVM("33333333-3333-4333-8333-333333333333", "web", "52:54:00:aa:bb:01"))
	run.HostID = "member-b"
	if err := saveClusterBackupRun(s, run); err != nil {
		t.Fatal(err)
	}
	update := func(op string, edit func(*protocol.VMCreateSpec)) error {
		next := *vm
		next.Revision++
		next.NICs = slices.Clone(vm.NICs)
		edit(&next)
		return clusterVMLocalUpdatePlacement(s, vm.ID, "update-reserve", op, vm, &next, nil, &clusterPlacementReply{Generation: membership.Generation, VM: next})
	}
	if err := update("rename-web", func(v *protocol.VMCreateSpec) { v.Name = "web" }); err == nil || !strings.Contains(err.Error(), "already using the name web") {
		t.Fatalf("a rename to a restore's name = %v", err)
	}
	if err := update("mac-web", func(v *protocol.VMCreateSpec) { v.NICs[0].MAC = "52:54:00:aa:bb:01" }); err == nil || !strings.Contains(err.Error(), "restore in progress") {
		t.Fatalf("a new MAC address a restore uses = %v", err)
	}
	imported := claimTestVM("55555555-5555-4555-8555-555555555555", "web", "52:54:00:aa:bb:09")
	imported.ClusterID, imported.HostID = s.State.ClusterID, s.State.HostID
	if _, err := fenceClusterStorageImport(s, "import-web", imported, 1); err == nil || !strings.Contains(err.Error(), "VM web cannot be imported yet") {
		t.Fatalf("an import under a restore's name = %v", err)
	}
	imported.Name, imported.NICs[0].MAC = "db", "52:54:00:aa:bb:01" // the backup kept the source's address
	if _, err := fenceClusterStorageImport(s, "import-db", imported, 1); err == nil || !strings.Contains(err.Error(), "restore in progress") {
		t.Fatalf("an import with a restore's MAC address = %v", err)
	}
	// A master that has just started waits until its members have reported their restores.
	stopped := make(chan struct{})
	close(stopped)
	reg := &storeRunnerRegistration{done: stopped, started: time.Now()}
	storeRunners.Store(s.dir, reg)
	if !clusterMasterCatchingUp(s) {
		t.Fatal("the test master is not catching up")
	}
	fresh := clusterVMTestSpec("66666666-6666-4666-8666-666666666666", s.State.HostID)
	fresh.Name = "fresh"
	if err := create(fresh); !errors.As(err, new(restoreClaimsUnavailable)) || !strings.Contains(err.Error(), "try again shortly") {
		t.Fatalf("a create while the master is catching up = %v", err)
	}
	if err := update("rename-catching-up", func(v *protocol.VMCreateSpec) { v.Name = "app2" }); !errors.As(err, new(restoreClaimsUnavailable)) {
		t.Fatalf("a rename while the master is catching up = %v", err)
	}
	storeRunners.CompareAndDelete(s.dir, reg)
	if reply, err := answerRestoreClaim(context.Background(), s, "member-b", protocol.RestoreClaim{OperationID: "restore-z",
		VMID: "88888888-8888-4888-8888-888888888888", Name: "zed"}); err != nil || reply.Refusal != "" {
		t.Fatalf("the master's answer = %+v, %v", reply, err)
	}
	// A host that left the cluster never settles its restore, so neither its run nor a claim the
	// master accepted from it holds anything.
	editPeerState(t, s, func(state *clusterPeerState) {
		for i := range state.Membership.Members {
			if state.Membership.Members[i].HostID == "member-b" {
				state.Membership.Members[i].Status = "ejected"
			}
		}
	})
	web := clusterVMTestSpec("77777777-7777-4777-8777-777777777777", s.State.HostID)
	web.Name = "web"
	if err := create(web); err != nil {
		t.Fatalf("a create under a departed host's restore name = %v", err)
	}
	zed := clusterVMTestSpec("99999999-9999-4999-8999-999999999999", s.State.HostID)
	zed.Name = "zed"
	if err := create(zed); err != nil {
		t.Fatalf("a create under a departed host's accepted claim = %v", err)
	}
	if err := update("mac-after-eject", func(v *protocol.VMCreateSpec) { v.NICs[0].MAC = "52:54:00:aa:bb:01" }); err != nil {
		t.Fatalf("a departed host's restore MAC address = %v", err)
	}
}

// A restore of a host that left the cluster does not hold its name against a new restore.
func TestRestoreOfADepartedHostHoldsNothing(t *testing.T) {
	h := newAsNewTestHost(t)
	gone := claimRestore(t, h.s, "restore-gone", claimTestVM("33333333-3333-4333-8333-333333333333", "restored", "52:54:00:aa:bb:01"))
	gone.HostID, gone.Stage = "host-gone", restoreWriting
	if err := saveClusterBackupRun(h.s, gone); err != nil {
		t.Fatal(err)
	}
	if result, err := executeRestoreAsNew(context.Background(), h.s, h.cmd, time.Now().UTC()); err != nil || result.Status != "succeeded" {
		t.Fatalf("restore under a departed host's restore name = %+v, %v", result, err)
	}
}

// The master replaces a member's pending restore run with each later stage it reports, so it holds
// the admitted VM and the MAC addresses its confirmation replaced.
func TestMasterRecordsARestoreRunsLaterStage(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	backupSeedNFSRepo(t, master)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	vm := claimTestVM("33333333-3333-4333-8333-333333333333", "web", "52:54:00:aa:bb:01")
	vm.HostID = "member-1"
	reserved := protocol.BackupRun{OperationID: "restore-r", Kind: protocol.BackupKindRestoreNew, ClusterID: "cluster-1", HostID: "member-1",
		RepositoryID: "repo-1", RecoveryPointID: "point-1", NewVMID: vm.ID, Stage: "reserved", Status: "pending", CreatedAt: time.Now().UTC()}
	recordHostBackupRuns(master, membership, "member-1", []protocol.BackupRun{reserved})
	_, vm.NICs[0].MAC = nicSeed(vm.ID, reserved.OperationID, 0) // the confirmation replaced the address
	confirmed := reserved
	confirmed.Stage, confirmed.AdmittedSpec = restoreWriting, mustJSON(t, vm)
	recordHostBackupRuns(master, membership, "member-1", []protocol.BackupRun{confirmed})
	// An older inventory post arriving late must not release the confirmed VM's reservations.
	recordHostBackupRuns(master, membership, "member-1", []protocol.BackupRun{reserved})
	held, err := loadClusterBackupRun(master, reserved.OperationID)
	var spec protocol.VMCreateSpec
	if err != nil || held.Stage != restoreWriting || json.Unmarshal(held.AdmittedSpec, &spec) != nil || spec.NICs[0].MAC != vm.NICs[0].MAC {
		t.Fatalf("the master's copy = %+v, %v", held, err)
	}
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// silentMasterURL serves a master that accepts connections and never answers. It holds every
// connection open until the test ends: one it dropped would be closed by the garbage collector,
// and the reset reads as a master that is down at once, not one that does not answer.
func silentMasterURL(t *testing.T) string {
	t.Helper()
	u, _ := silentMaster(t)
	return u
}

func silentMaster(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var accepted atomic.Int32
	var held []net.Conn
	accepting := make(chan struct{})
	go func() {
		defer close(accepting)
		for {
			conn, err := silent.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			held = append(held, conn)
		}
	}()
	t.Cleanup(func() {
		silent.Close()
		<-accepting
		for _, conn := range held {
			conn.Close()
		}
	})
	return "https://" + silent.Addr().String(), &accepted
}

// A VM on local storage is deleted by its own host without the master. The host sends its
// inventory as soon as the delete succeeds, so the master's records, which other hosts' restores
// ask, free the VM's name and MAC addresses at once. It sends it in the background: a
// master that does not answer never holds the host's VM commands.
func TestLocalDeleteReachesTheMastersRecordsAtOnce(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	local, shared := autostartFixture(t, member, false, false)
	autostartVirsh(t, local.ID, shared.ID)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	records := map[string]clusterVMRecord{}
	for _, vm := range []protocol.VMCreateSpec{local, shared} {
		records[vm.ID] = clusterVMRecord{ClusterID: "cluster-1", VMID: vm.ID, HostID: member.State.HostID, State: "stopped", Epoch: 1, Spec: vm}
	}
	if err := saveClusterVMs(master, clusterVMState{VMs: records}); err != nil {
		t.Fatal(err)
	}
	replica := clusterReplicaRecord{Verified: true}
	replica.Replica.ClusterID, replica.Replica.MemberHostID, replica.Replica.Membership, replica.Replica.VMs = "cluster-1", member.State.HostID, membership, mustJSON(t, records)
	if err := saveClusterReplica(member, replica); err != nil {
		t.Fatal(err)
	}
	cmd := protocol.Command{OperationID: "delete-local", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: local.ID, ClusterID: "cluster-1", HostID: member.State.HostID}}
	finish, err := AdmitClusterVMExecution(context.Background(), member, cmd)
	if err != nil {
		t.Fatal(err)
	}
	writeManagedJournal(t, filepath.Join(member.dir, vmhost.JournalDir), cmd.OperationID, cmd)
	silent := silentMasterURL(t)
	peer, err := loadClusterPeer(member)
	if err != nil {
		t.Fatal(err)
	}
	reachable := peer.MasterURL
	peer.MasterURL = silent
	if err := saveClusterPeer(member, peer); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if err := finish(protocol.Result{OperationID: cmd.OperationID, Status: "succeeded"}, nil); err != nil {
		t.Fatal(err)
	}
	if held := time.Since(started); held > time.Second {
		t.Fatalf("the delete's finish waited %v on a master that does not answer", held)
	}
	peer.MasterURL = reachable
	if err := saveClusterPeer(member, peer); err != nil {
		t.Fatal(err)
	}
	// The host's managed worker sends the inventory a finished delete asks for, once.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		managedWorker(ctx, member.dir, member.State, make(chan protocol.Command), make(chan managedCompletion))
	}()
	defer func() { cancel(); <-done }()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, started := clusterVMInventoryKicks.Load(member.dir); started {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the managed worker takes no inventory requests")
		}
	}
	if err := finish(protocol.Result{OperationID: cmd.OperationID, Status: "succeeded"}, nil); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		state, err := loadClusterVMs(master)
		if err != nil {
			t.Fatal(err)
		}
		if _, kept := state.VMs[local.ID]; !kept {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the master still records the VM its host deleted")
		}
	}
}

// A local create sends inventory immediately so a clone can verify the VM's recorded
// owner without waiting up to a minute for the next report.
func TestLocalCreateReachesTheMastersRecordsAtOnce(t *testing.T) {
	// Stub the native placement checks so the test can run without KVM.
	previous := localClusterVMPlacement
	t.Cleanup(func() { localClusterVMPlacement = previous })
	localClusterVMPlacement = func(context.Context, *Store, uint64, string, protocol.Command) (clusterPlacementReply, error) {
		return clusterPlacementReply{}, nil
	}
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	local, shared := autostartFixture(t, master, false, false)
	if err := os.Remove(filepath.Join(master.dir, vmhost.JournalDir, "create-"+shared.ID+".json")); err != nil {
		t.Fatal(err)
	}
	autostartVirsh(t, local.ID)
	// The master records its own inventory once every member has reported.
	if err := publishClusterVMInventory(context.Background(), member, false, ""); err != nil {
		t.Fatal(err)
	}
	cmd := protocol.Command{OperationID: "create-local", Kind: "vm-create", VM: &local}
	finish, err := AdmitClusterVMExecution(context.Background(), master, cmd)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		managedWorker(ctx, master.dir, master.State, make(chan protocol.Command), make(chan managedCompletion))
	}()
	defer func() { cancel(); <-done }()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, started := clusterVMInventoryKicks.Load(master.dir); started {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the managed worker takes no inventory requests")
		}
	}
	if err := finish(protocol.Result{OperationID: cmd.OperationID, Status: "succeeded"}, nil); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		state, err := loadClusterVMs(master)
		if err != nil {
			t.Fatal(err)
		}
		if record, found := state.VMs[local.ID]; found && record.HostID == master.State.HostID {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the master has no record of the VM it has just created")
		}
	}
}

// A member's delete of a VM on its own storage asked the master's retained release on
// every delete, so a master that was down left it needing attention. It is deleted by its host alone.
func TestLocalDeleteNeedsNoMaster(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	local, shared := autostartFixture(t, member, false, false)
	autostartVirsh(t, local.ID, shared.ID)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	record := clusterVMRecord{ClusterID: "cluster-1", VMID: local.ID, HostID: member.State.HostID, State: "stopped", Epoch: 1, Spec: local}
	saveReplica := func(record clusterVMRecord) {
		t.Helper()
		replica := clusterReplicaRecord{Verified: true}
		replica.Replica.ClusterID, replica.Replica.MemberHostID, replica.Replica.Membership = "cluster-1", member.State.HostID, membership
		replica.Replica.VMs = mustJSON(t, map[string]clusterVMRecord{local.ID: record})
		if err := saveClusterReplica(member, replica); err != nil {
			t.Fatal(err)
		}
	}
	// A master that refuses every connection.
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	peer, err := loadClusterPeer(member)
	if err != nil {
		t.Fatal(err)
	}
	peer.MasterURL = "https://" + closed.Addr().String()
	if err := saveClusterPeer(member, peer); err != nil {
		t.Fatal(err)
	}
	engine := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir))
	deleteCmd := func(op string) protocol.Command {
		return protocol.Command{OperationID: op, Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: local.ID, ClusterID: "cluster-1", HostID: member.State.HostID}}
	}
	saveReplica(record)
	// The test host has no disks to delete, so the native delete itself fails: it is reached.
	result, err := runManagedCommand(context.Background(), engine, member, deleteCmd("delete-local"))
	if err != nil || result.Status == "needs_attention" || strings.Contains(result.Error, closed.Addr().String()) {
		t.Fatalf("delete with the master down = %+v, %v", result, err)
	}
}

// If the master never answered and the delete never reached the engine, retry only
// after another delete removes the VM. The missing VM settles the first delete as failed.
func TestDeleteThatNeverRanSettlesOnceItsVMIsGone(t *testing.T) {
	member := peerStore(t, "member-1", "cluster-1")
	local, shared := autostartFixture(t, member, false, false)
	autostartVirsh(t, local.ID, shared.ID)
	engine := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir))
	cmd := protocol.Command{OperationID: "delete-early", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: local.ID, ClusterID: "cluster-1", HostID: member.State.HostID}}
	member.State.Journal = map[string]JournalEntry{cmd.OperationID: {Command: &cmd, Status: "needs_attention", Error: "the cluster master did not answer", ObservedAt: time.Now().Add(-2 * defaultsInterval)}}
	if got := nextManagedCommand(member.State.Journal, "", managedCommandRecoveryRetry(member)); got != "" {
		t.Fatalf("a delete of a VM still on its host was driven again by itself: %q", got)
	}
	later := protocol.Command{OperationID: "delete-later", Kind: "vm-delete", Delete: cmd.Delete}
	writeManagedJournal(t, filepath.Join(member.dir, vmhost.JournalDir), later.OperationID, later)
	if got := nextManagedCommand(member.State.Journal, "", managedCommandRecoveryRetry(member)); got != cmd.OperationID {
		t.Fatalf("the earlier delete was not driven again once its VM was gone: %q", got)
	}
	if result, err := runManagedCommand(context.Background(), engine, member, cmd); err != nil || result.Status != "failed" || !strings.Contains(result.Error, "already deleted") {
		t.Fatalf("the earlier delete driven again = %+v, %v", result, err)
	}
}

// The inventory loop reports stops immediately so an unresponsive master can't
// block the managed worker or the VM tasks queued behind the stop.
func TestStopNeverWaitsOnTheMasterAndIsReportedAtOnce(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	local, shared := autostartFixture(t, member, false, false)
	autostartVirsh(t, local.ID, shared.ID)
	records := map[string]clusterVMRecord{local.ID: {ClusterID: "cluster-1", VMID: local.ID, HostID: member.State.HostID, State: "running", Epoch: 2, Spec: local}}
	if err := saveClusterVMs(master, clusterVMState{VMs: records}); err != nil {
		t.Fatal(err)
	}
	silent := silentMasterURL(t)
	peer, err := loadClusterPeer(member)
	if err != nil {
		t.Fatal(err)
	}
	reachable := peer.MasterURL
	peer.MasterURL = silent
	if err := saveClusterPeer(member, peer); err != nil {
		t.Fatal(err)
	}
	stop := protocol.Command{OperationID: "stop-local", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: local.ID, ClusterID: "cluster-1", HostID: member.State.HostID, Action: "force-stop"}}
	started := time.Now()
	finish, err := AdmitClusterVMExecution(context.Background(), member, stop)
	if err == nil {
		err = finish(protocol.Result{OperationID: stop.OperationID, Status: "succeeded"}, nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	if held := time.Since(started); held > time.Second {
		t.Fatalf("the force-stop waited %v on a master that does not answer", held)
	}
	peer.MasterURL = reachable
	if err := saveClusterPeer(member, peer); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		managedWorker(ctx, member.dir, member.State, make(chan protocol.Command), make(chan managedCompletion))
	}()
	defer func() { cancel(); <-done }()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, started := clusterVMInventoryKicks.Load(member.dir); started {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the managed worker takes no inventory requests")
		}
	}
	if err := finish(protocol.Result{OperationID: stop.OperationID, Status: "succeeded"}, nil); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		state, err := loadClusterVMs(master)
		if err != nil {
			t.Fatal(err)
		}
		if state.VMs[local.ID].State == "stopped" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the master still records the stopped VM as %s", state.VMs[local.ID].State)
		}
	}
}

// The managed worker's tick asked a master that does not answer, for each guest it
// found shut off, while the host's VM tasks waited behind it. The tick hands those reports to the
// inventory loop and, once that loop has found the master silent, skips the passes that ask it.
func TestFrozenMasterDoesNotHoldAMembersVMTasksAtItsTick(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	local, shared := autostartFixture(t, member, false, false)
	autostartVirsh(t, local.ID, shared.ID)
	silent := silentMasterURL(t)
	peer, err := loadClusterPeer(member)
	if err != nil {
		t.Fatal(err)
	}
	peer.MasterURL = silent
	if err := saveClusterPeer(member, peer); err != nil {
		t.Fatal(err)
	}
	interval := managedTickInterval
	managedTickInterval = 100 * time.Millisecond
	t.Cleanup(func() { managedTickInterval = interval })
	ctx, cancel := context.WithCancel(context.Background())
	commands, completed := make(chan protocol.Command), make(chan managedCompletion)
	done := make(chan struct{})
	go func() {
		defer close(done)
		managedWorker(ctx, member.dir, member.State, commands, completed)
	}()
	defer func() { cancel(); <-done }()
	// The tick right after the master stops answering can still wait on it, until the loop's
	// first pass finds it silent.
	for deadline := time.Now().Add(40 * time.Second); lastClusterMasterUnreachable(member) == nil; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the inventory loop did not find the master silent")
		}
	}
	// From then on, each task is one the worker answers itself at once, so its wait is the worker's.
	probe := protocol.Command{OperationID: "probe", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: local.ID, ClusterID: "cluster-1", HostID: "another-host", Action: "start"}}
	for ticks := time.Now().Add(10 * managedTickInterval); time.Now().Before(ticks); time.Sleep(managedTickInterval / 2) {
		started := time.Now()
		select {
		case commands <- probe:
		case <-time.After(5 * time.Second): // a master call holds it for a peer timeout, 15 s
			t.Fatalf("the worker took no task for %v while its master does not answer", time.Since(started))
		}
		<-completed
	}
	if _, queued := clusterVMStopReports.Load(member.dir + "/" + local.ID); !queued {
		t.Fatal("the tick did not hand the shut-off guest's report to the inventory loop")
	}
}

// Members hold no repository reservations on the master. Releasing them serially
// would delay every VM task, even a force stop, by one timeout per unresponsive request.
func TestFrozenMasterDoesNotHoldAMembersVMTaskAfterItRuns(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	local, shared := autostartFixture(t, member, false, false)
	autostartVirsh(t, local.ID, shared.ID)
	silent := silentMasterURL(t)
	peer, err := loadClusterPeer(member)
	if err != nil {
		t.Fatal(err)
	}
	peer.MasterURL = silent
	if err := saveClusterPeer(member, peer); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	commands, completed := make(chan protocol.Command), make(chan managedCompletion)
	done := make(chan struct{})
	go func() {
		defer close(done)
		managedWorker(ctx, member.dir, member.State, commands, completed)
	}()
	defer func() { cancel(); <-done }()
	stop := func(operationID string) {
		t.Helper()
		started := time.Now()
		commands <- protocol.Command{OperationID: operationID, Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: local.ID, ClusterID: "cluster-1", HostID: member.State.HostID, Action: "force-stop"}}
		select {
		case completion := <-completed:
			if completion.err != nil || completion.result.Status != "succeeded" {
				t.Fatalf("force stop = %+v, %v", completion.result, completion.err)
			}
		case <-time.After(5 * time.Second): // a master call holds it for a peer timeout, 15 s
			t.Fatalf("the force stop waited %v on a master that does not answer", time.Since(started))
		}
	}
	stop("stop-frozen")
}

// A VM a member had just restored could not be deleted while the master's history still
// showed the restore pending, which it learns only from the member's next report. The member's
// delete of a VM on its own storage reads its own run store, and a member reports a settled run
// to the master at once.
func TestVMJustRestoredOnAMemberDeletesAtOnce(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	local, shared := autostartFixture(t, member, false, false)
	autostartVirsh(t, local.ID, shared.ID)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	records := map[string]clusterVMRecord{local.ID: {ClusterID: "cluster-1", VMID: local.ID, HostID: member.State.HostID, State: "stopped", Epoch: 1, Spec: local}}
	if err := saveClusterVMs(master, clusterVMState{VMs: records}); err != nil {
		t.Fatal(err)
	}
	replica := clusterReplicaRecord{Verified: true}
	replica.Replica.ClusterID, replica.Replica.MemberHostID, replica.Replica.Membership, replica.Replica.VMs = "cluster-1", member.State.HostID, membership, mustJSON(t, records)
	if err := saveClusterReplica(member, replica); err != nil {
		t.Fatal(err)
	}
	restore := protocol.BackupRun{OperationID: "restore-1", Kind: protocol.BackupKindRestoreNew, ClusterID: "cluster-1", HostID: member.State.HostID,
		RepositoryID: "repo-1", RecoveryPointID: "point-1", NewVMID: local.ID, Stage: "writing", Status: "pending", CreatedAt: time.Now().UTC()}
	for _, s := range []*Store{master, member} {
		if err := saveClusterBackupRun(s, restore); err != nil {
			t.Fatal(err)
		}
	}
	kick := make(chan struct{}, 1)
	clusterVMInventoryKicks.Store(member.dir, kick)
	defer clusterVMInventoryKicks.CompareAndDelete(member.dir, kick)
	finished := restore
	finished.Status = "succeeded"
	if err := SettleClusterBackupRun(member, finished, nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-kick:
	default:
		t.Fatal("the member did not report its settled restore to the master at once")
	}
	engine := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir))
	cmd := protocol.Command{OperationID: "delete-restored", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: local.ID, ClusterID: "cluster-1", HostID: member.State.HostID}}
	// The test host has no disks to delete, so the native delete itself fails: it is reached.
	if result, err := runManagedCommand(context.Background(), engine, member, cmd); err != nil || strings.Contains(result.Error, "backup or restore") || result.Status == "needs_attention" {
		t.Fatalf("delete of the restored VM = %+v, %v", result, err)
	}
}
