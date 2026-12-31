// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// What a member says of its unusable record decides what the master may do with it. One that says
// neither replaceable nor foreign has no proof either way.
func TestOwnersCorruptRecordIsForeignOnlyWhenItSaysSo(t *testing.T) {
	stubFileRecords(t)
	lab := newOwnerRecordLab(t, 1, memberRepositoryRoot)
	for _, test := range []struct {
		reply protocol.RecoveryRecordReadReply
		want  error
	}{
		{protocol.RecoveryRecordReadReply{}, vmhost.ErrFileRecoveryUnproven},
		{protocol.RecoveryRecordReadReply{Foreign: true}, vmhost.ErrFileRecoveryForeign},
		{protocol.RecoveryRecordReadReply{Replaceable: true}, vmhost.ErrFileRecoveryInvalid},
	} {
		test.reply.Status = protocol.RecoveryRecordCorrupt
		setAgentSeam(t, &clusterRecoveryRecordCall, func(context.Context, *Store, string, protocol.RecoveryRecordStep) ([]byte, error) {
			return json.Marshal(test.reply)
		})
		_, err := readClusterRecoveryRecordOf(context.Background(), lab.master, lab.repos["member-1"])
		if !errors.Is(err, test.want) || clusterRecoveryRecordReplaceable(err) != test.reply.Replaceable || errors.Is(err, vmhost.ErrFileRecoveryForeign) != test.reply.Foreign {
			t.Errorf("reply %+v = %v, want %v", test.reply, err, test.want)
		}
	}
}

// The owner answers all three kinds of unusable record so the master can tell them apart, and a
// write refused over one the master has not read since says the same.
func TestOwnerTellsTheMasterWhoseRecordItHolds(t *testing.T) {
	for _, unusable := range []error{vmhost.ErrFileRecoveryForeign, vmhost.ErrFileRecoveryUnproven, vmhost.ErrFileRecoveryIncompatible} {
		records := stubFileRecords(t)
		lab := newOwnerRecordLab(t, 1, memberRepositoryRoot)
		ctx, repo := context.Background(), lab.repos["member-1"]
		record := lab.vm(manifestVMA, "member-1")
		lab.save(record)
		writeClusterStorageManifests(ctx, lab.master)
		records.mu.Lock()
		records.unusable = unusable
		records.mu.Unlock()
		if _, err := readClusterRecoveryRecordOf(ctx, lab.master, repo); !errors.Is(err, unusable) {
			t.Errorf("read = %v, want %v", err, unusable)
		}
		record.Autostart = true
		lab.save(record)
		want := clusterRecoveryRecordProblem(repo, unusable).Error()
		if err := confirmClusterStorageManifest(ctx, lab.master, manifestVMA, true); err == nil || err.Error() != want {
			t.Errorf("change = %v, want %q", err, want)
		}
	}
}

// The master could not use the record, then it can be read after all: nothing may be written before
// Core has seen the VMs that wait in it.
func TestFreshRecordNeverReplacesOneThatCanBeRead(t *testing.T) {
	records := stubFileRecords(t)
	lab := newOwnerRecordLab(t, 1, memberRepositoryRoot)
	ctx, repo := context.Background(), lab.repos["member-1"]
	lab.save(lab.vm(manifestVMA, "member-1"))
	waiting := formerFileVM(manifestVMB, "net-old-lan")
	identity := clusterStorageManifestRepository(repo)
	waiting.Repositories = []vmhost.SharedLVMManifestRepository{identity}
	records.put(t, repo.Path, vmhost.SharedLVMManifest{Format: vmhost.SharedLVMManifestFormatFiles, ClusterID: "cluster-1", Repository: identity, VMs: []vmhost.SharedLVMManifestVM{waiting}})
	before := records.byRoot[repo.Path]
	runtime := clusterStorageManifestRuntimeFor(lab.master)
	runtime.setCopy(clusterRecoveryKey(repo), nil) // as an earlier reading that found none usable left it
	if err := confirmClusterStorageManifest(ctx, lab.master, manifestVMA, true); !errors.Is(err, vmhost.ErrFileRecoveryChanged) {
		t.Fatalf("change = %v", err)
	}
	if !bytes.Equal(records.byRoot[repo.Path], before) {
		t.Fatal("the readable record was written over")
	}
	if manifest, err := loadClusterStorageManifest(ctx, lab.master, runtime, repo); err != nil || !slices.Equal(manifestVMIDs(*manifest), []string{manifestVMB}) {
		t.Fatalf("the next pass starts from %+v, %v", manifest, err)
	}
}

// A member's reading of its own record that failed for a moment clears on the regular pass, with
// no question from the master.
func TestOwnedRecordProblemClearsOnTheRegularPass(t *testing.T) {
	records := stubFileRecords(t)
	lab := newOwnerRecordLab(t, 1, memberRepositoryRoot)
	ctx, member, repo := context.Background(), lab.host("member-1"), lab.repos["member-1"]
	lab.save(lab.vm(manifestVMA, "member-1"))
	writeClusterStorageManifests(ctx, lab.master)
	health := func() string {
		return ownedRecoveryManifests(member, []protocol.StorageRegistration{repo})[0].Access.Status
	}
	records.unusable = errors.New("input/output error")
	if _, err := readClusterRecoveryRecordOf(ctx, lab.master, repo); err == nil || health() != "degraded" {
		t.Fatalf("a failed read = %v, storage %s", err, health())
	}
	writeClusterStorageManifests(ctx, member)
	if health() != "degraded" {
		t.Fatal("a problem that lasts was cleared")
	}
	records.unusable = nil
	writeClusterStorageManifests(ctx, member)
	if health() != "healthy" {
		t.Fatal("the storage stays degraded over a read that works again")
	}
}

// Another cluster's record may list a VM under an ID this cluster once deleted: that VM is not the
// one deleted here, and this record is the only place that knows it.
func TestAnotherClustersVMKeepsItsEntryWhenItsIDWasDeletedHere(t *testing.T) {
	ctx := context.Background()
	l := newFileRecordLab(t, false)
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{"master-1": {HostID: "master-1", Deleted: []string{manifestVMA}}}})
	l.records.put(t, fileRepoRoot, vmhost.SharedLVMManifest{Format: vmhost.SharedLVMManifestFormatFiles, ClusterID: "old-cluster", Repository: clusterStorageManifestRepository(l.repo), VMs: []vmhost.SharedLVMManifestVM{formerFileVM(manifestVMA, "net-old-lan")}})
	writeClusterStorageManifests(ctx, l.s)
	if stored := l.stored(); stored.ClusterID != "cluster-1" || len(stored.VMs) != 1 || !stored.VMs[0].Pending {
		t.Fatalf("stored record = %+v", stored)
	}
	// The deletion here is still confirmed: the entry that waits is not of the VM deleted.
	if err := confirmClusterStorageManifest(ctx, l.s, manifestVMA, true); err != nil {
		t.Fatalf("the deletion here = %v", err)
	}
}

// A cloned machine identity, reported by two hosts at once, proves nothing about either; a report
// from before a reinstall does not count against the new one.
func TestMachineReportedByTwoHostsProvesNothing(t *testing.T) {
	now := time.Now()
	state := clusterVMState{Inventory: map[string]clusterVMInventory{
		"host-a": {HostID: "host-a", Machine: "same", ObservedAt: now},
		"host-b": {HostID: "host-b", Machine: "same", ObservedAt: now},
		"host-c": {HostID: "host-c", Machine: "other", ObservedAt: now},
		"former": {HostID: "former", Machine: "other", ObservedAt: now.Add(-2 * clusterStorageManifestInterval)},
	}}
	for host, want := range map[string]string{"host-a": "", "host-b": "", "host-c": "other", "former": ""} {
		if got := clusterHostMachine(state, host); got != want {
			t.Errorf("machine of %s = %q, want %q", host, got, want)
		}
	}
}

// A probe that ran out of time says so whatever error the dial gave.
func TestRecoveryProbeCutShortIsNeverAnAnswer(t *testing.T) {
	setAgentSeam(t, &clusterRecoveryProbeTimeout, 10*time.Millisecond)
	setAgentSeam(t, &clusterRecoveryHostAnswers, func(ctx context.Context, _ string) (bool, error) {
		<-ctx.Done()
		return false, errors.New("lookup host-a: i/o timeout")
	})
	if answers, err := clusterRecoveryProbeHost(context.Background(), "host-a"); answers || !errors.Is(err, errClusterRecoveryProbeCut) {
		t.Fatalf("probe = %v, %v", answers, err)
	}
	unresolved := errors.New("the name does not resolve here")
	setAgentSeam(t, &clusterRecoveryProbeTimeout, time.Minute)
	setAgentSeam(t, &clusterRecoveryHostAnswers, func(context.Context, string) (bool, error) { return false, unresolved })
	if _, err := clusterRecoveryProbeHost(context.Background(), "host-a"); !errors.Is(err, unresolved) {
		t.Fatalf("a probe that failed in time = %v", err)
	}
}

// A create delivered again and refused before it runs leaves no permit for a later start to use.
func TestBlockedCreateReplayLeavesNoStartPermit(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	other, local := autostartFixture(t, s, false, false)
	sharedVMFixtureIdentity(t, s)
	keepNoFileRecoveryRecords(t)
	local.StartAfterCreate = true
	t.Setenv("NEX_TEST_STATE", "shut off")
	autostartVirsh(t, other.ID, local.ID)
	permit := filepath.Join(s.dir, "cluster/vm-permits", local.ID+".json")
	admitted := false
	setAgentSeam(t, &joinClusterVMStorageLease, func(ctx context.Context, _ *Store, _ protocol.VMCreateSpec, _ []protocol.StorageRegistration, _ bool) (context.Context, error) {
		if _, err := os.Stat(permit); err != nil {
			return ctx, nil // The admission joins it too, before the permit.
		}
		admitted = true
		return nil, errors.New("the storage lease is not available")
	})
	command := protocol.Command{OperationID: "create-" + local.ID, Kind: "vm-create", VM: &local}
	writeManagedJournal(t, filepath.Join(s.dir, vmhost.JournalDir), command.OperationID, command)
	if err := clusterVMLocal(s, local.ID, "define", nil, true, &local, nil); err != nil {
		t.Fatal(err)
	}
	result, err := runManagedCommand(context.Background(), vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)), s, command)
	if err != nil || result.Status != "needs_attention" || !strings.Contains(result.Error, "storage lease is not available") {
		t.Fatalf("replay = %+v, %v", result, err)
	}
	if !admitted {
		t.Fatal("the replay was refused before it got a permit, so this proves nothing")
	}
	if _, err := os.Stat(permit); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the permit stayed: %v", err)
	}
}
