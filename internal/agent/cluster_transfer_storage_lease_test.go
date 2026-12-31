// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

type transferStorageLeaseLab struct {
	*transferLab
	owner string
	calls []string
	fault func(string, bool) (vmhost.SanlockAuthorityStatus, error, bool)
}

func newTransferStorageLeaseLab(test *testing.T) *transferStorageLeaseLab {
	test.Helper()
	lab := &transferStorageLeaseLab{transferLab: newTransferLab(test, 1), owner: "master-1"}
	master := lab.host("master-1")
	state := peerState(test, master)
	for index := range state.Membership.Members {
		member := &state.Membership.Members[index]
		member.Watchdog = &protocol.ClusterHostWatchdog{Kind: protocol.ClusterWatchdogSoftware, Device: "watchdog0", TimeoutSeconds: 30}
		member.SanlockHostGeneration = 1
	}
	state.Membership.StorageLease = labStorageLease("cluster-1", "repo-1")
	state.Membership.StorageLease.HostDeadSeconds = 60
	state.Membership.StorageLease.FenceTimeoutSeconds = 60
	if err := saveClusterPeer(master, state); err != nil {
		test.Fatal(err)
	}
	memberState := peerState(test, lab.host("member-1"))
	memberState.Membership = state.Membership
	if err := saveClusterPeer(lab.host("member-1"), memberState); err != nil {
		test.Fatal(err)
	}
	resourceHosts, observed, verified := map[string]string{}, map[string]bool{}, map[string]bool{}
	storage := labSharedStorage(test)
	storage.Access = protocol.StorageAccess{Status: "ready", Readable: true, Writable: true}
	for _, host := range lab.hosts {
		local := storage
		local.HostID, local.Path = host.State.HostID, test.TempDir()
		writeAppliedClusterStorage(test, host, local)
		resource, err := vmhost.SanlockAuthorityLease("cluster-1", state.Membership.StorageLease.Repositories[0].Lockspace, local.Path)
		if err != nil {
			test.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(resource.Path), 0700); err != nil {
			test.Fatal(err)
		}
		if err := os.WriteFile(resource.Path, nil, 0600); err != nil {
			test.Fatal(err)
		}
		resourceHosts[resource.Path] = host.State.HostID
		clusterStorageMu.Lock()
		access := clusterStorageAccess(host)
		access[storage.ID] = map[string]protocol.ClusterStorageAccess{}
		for _, other := range lab.hosts {
			if other != host {
				access[storage.ID][other.State.HostID] = protocol.ClusterStorageAccess{
					RepositoryID: storage.ID, HostID: other.State.HostID, Generation: storage.Generation,
					Identity: storage.Identity.String(), Readable: true, Writable: true, QEMUWritable: true, Locking: true,
				}
			}
		}
		clusterStorageMu.Unlock()
	}
	oldSet, oldEnsure := setSanlockAuthorityLease, ensureSanlockAuthorityResource
	oldRunning, oldReady := checkSanlockWatchdogRunning, checkSanlockWatchdogReady
	oldAccess, oldJoin := validateClusterLeaseStorageAccess, ensureClusterLeaseLockspace
	test.Cleanup(func() {
		setSanlockAuthorityLease, ensureSanlockAuthorityResource = oldSet, oldEnsure
		checkSanlockWatchdogRunning, checkSanlockWatchdogReady = oldRunning, oldReady
		validateClusterLeaseStorageAccess, ensureClusterLeaseLockspace = oldAccess, oldJoin
	})
	checkSanlockWatchdogRunning = func(context.Context, protocol.ClusterHostWatchdog) (int, error) { return 1, nil }
	checkSanlockWatchdogReady = func(_ context.Context, watchdog protocol.ClusterHostWatchdog) (vmhost.SanlockWatchdogStatus, error) {
		return vmhost.SanlockWatchdogStatus{Device: watchdog.Device, Kind: watchdog.Kind, OwnerPID: 1, DeviceOpen: true}, nil
	}
	validateClusterLeaseStorageAccess = func(_ context.Context, registration protocol.StorageRegistration) (protocol.StorageRegistration, error) {
		observed[registration.Path] = true
		return registration, nil
	}
	ensureClusterLeaseLockspace = func(_ context.Context, config vmhost.SanlockLockspaceConfig) (uint64, string, uint64, error) {
		return config.LocalHostID, "HOST_LIVE", 1, nil
	}
	ensureSanlockAuthorityResource = func(_ context.Context, config vmhost.SanlockResourceConfig) error {
		if config.Initialize || config.MasterAuthorized || resourceHosts[config.Path] == "" {
			test.Error("handover attempted to initialize or replace its authority resource", config)
			return errors.New("invalid authority resource")
		}
		verified[config.Path] = true
		return nil
	}
	setSanlockAuthorityLease = func(_ context.Context, resource vmhost.SanlockResource, hold bool) (vmhost.SanlockAuthorityStatus, error) {
		host := resourceHosts[resource.Path]
		if host == "" || !observed[filepath.Dir(filepath.Dir(resource.Path))] || hold && !verified[resource.Path] {
			test.Error("native lease request skipped applied identity or resource verification", host, hold)
		}
		delete(observed, filepath.Dir(filepath.Dir(resource.Path)))
		delete(verified, resource.Path)
		writers := lab.masters()
		if len(writers) > 1 || len(writers) == 1 && writers[0] != lab.owner {
			test.Error("authority writers do not match the exclusive native owner", writers, lab.owner)
		}
		if record := peerState(test, lab.host(host)).Transfer; record != nil && !clusterTransferTerminal(record.Stage) && (record.Role == "source" || record.Stage == "activate") && !record.Frozen {
			test.Error("native transfer request was not durably frozen", record)
		}
		action := "release"
		if hold {
			action = "hold"
		}
		lab.calls = append(lab.calls, host+":"+action)
		if lab.fault != nil {
			if status, err, handled := lab.fault(host, hold); handled {
				return status, err
			}
		}
		if hold {
			if lab.owner != "" && lab.owner != host {
				return vmhost.SanlockAuthorityStatus{State: vmhost.SanlockAuthorityUnknown}, errors.New("another host holds the authority resource")
			}
			lab.owner = host
			return vmhost.SanlockAuthorityStatus{State: vmhost.SanlockAuthorityHeld, OwnerPID: 1}, nil
		}
		if lab.owner == host {
			lab.owner = ""
		}
		return vmhost.SanlockAuthorityStatus{State: vmhost.SanlockAuthorityReleased}, nil
	}
	pushReplicas(test, master)
	lab.calls = nil
	return lab
}

func (lab *transferStorageLeaseLab) transfer() protocol.Result {
	return ExecuteClusterTransfer(context.Background(), lab.host("master-1"), transferCommand("op-native-lease", "master-change", "member-1", "master-1"))
}

func (lab *transferStorageLeaseLab) cancel() protocol.Result {
	return ExecuteClusterTransfer(context.Background(), lab.host("master-1"), transferCommand("cancel-native-lease", "transfer-cancel", "member-1", "master-1"))
}

func (lab *transferStorageLeaseLab) restartSource(test *testing.T) *Store {
	test.Helper()
	source := lab.host("master-1")
	ClearClusterReplicaStateForTest(source)
	if err := source.Save(); err != nil {
		test.Fatal(err)
	}
	if err := source.Close(); err != nil {
		test.Fatal(err)
	}
	restarted, err := OpenStore(source.dir)
	if err != nil {
		test.Fatal(err)
	}
	test.Cleanup(func() { _ = restarted.Close() })
	return restarted
}

func TestClusterTransferStorageLeaseHandover(test *testing.T) {
	lab := newTransferStorageLeaseLab(test)
	if result := lab.transfer(); result.Status != "succeeded" {
		test.Fatal(result)
	}
	if !reflect.DeepEqual(lab.calls, []string{"master-1:release", "member-1:hold"}) || lab.owner != "member-1" {
		test.Fatal("native lease did not move in order", lab.calls, lab.owner)
	}
	lab.requireSingleMaster("after native handover", lab.owner)
	for _, host := range lab.hosts {
		AdvanceClusterAuthorityTransfer(context.Background(), host, 5*time.Second)
	}
	completedCalls := len(lab.calls)
	for _, host := range lab.hosts {
		if record := peerState(test, host).Transfer; record == nil || record.Stage != "done" {
			test.Fatal("transfer did not complete", record)
		}
		AdvanceClusterAuthorityTransfer(context.Background(), host, 5*time.Second)
	}
	if len(lab.calls) != completedCalls {
		test.Fatal("terminal history was reset or replayed", lab.calls)
	}
}

func TestClusterTransferStorageLeaseReleaseMustBeConfirmed(test *testing.T) {
	for _, outcome := range []vmhost.SanlockAuthorityState{vmhost.SanlockAuthorityHeld, vmhost.SanlockAuthorityUnknown, vmhost.SanlockAuthorityReleased} {
		test.Run(string(outcome), func(test *testing.T) {
			lab := newTransferStorageLeaseLab(test)
			lab.fault = func(host string, hold bool) (vmhost.SanlockAuthorityStatus, error, bool) {
				if host != "master-1" || hold {
					return vmhost.SanlockAuthorityStatus{}, nil, false
				}
				if outcome != vmhost.SanlockAuthorityHeld {
					lab.owner = ""
				}
				var err error
				if outcome == vmhost.SanlockAuthorityReleased {
					err = errors.New("release response was interrupted")
				}
				return vmhost.SanlockAuthorityStatus{State: outcome}, err, true
			}
			if result := lab.transfer(); result.Status == "succeeded" {
				test.Fatal("unconfirmed release completed", result)
			}
			record := peerState(test, lab.host("master-1")).Transfer
			if record == nil || !record.Frozen || record.HandedOff || record.Notice != nil || record.Stage != "activate" || len(lab.calls) != 1 {
				test.Fatal("unconfirmed release authorized a target", record, lab.calls)
			}
			lab.requireNoWriter("after ambiguous release")
			if err := holdClusterStorageAuthorityLease(context.Background(), lab.host("master-1")); err != nil || len(lab.calls) != 1 {
				test.Fatal("a late replica push reacquired frozen source authority", err, lab.calls)
			}
			lab.fault = nil
			AdvanceClusterAuthorityTransfer(context.Background(), lab.restartSource(test), 5*time.Second)
			lab.requireSingleMaster("after release retry from disk", "member-1")
			if lab.owner != "member-1" {
				test.Fatal("retry did not move native ownership", lab.owner)
			}
		})
	}
}

func TestClusterTransferStorageLeaseActivationMustBeConfirmed(test *testing.T) {
	for _, settle := range []bool{false, true} {
		test.Run(map[bool]string{false: "refused", true: "held-with-lost-response"}[settle], func(test *testing.T) {
			lab := newTransferStorageLeaseLab(test)
			lab.fault = func(host string, hold bool) (vmhost.SanlockAuthorityStatus, error, bool) {
				if host != "member-1" || !hold {
					return vmhost.SanlockAuthorityStatus{}, nil, false
				}
				if settle {
					lab.owner = host
				}
				return vmhost.SanlockAuthorityStatus{State: vmhost.SanlockAuthorityUnknown}, errors.New("native acquisition is uncertain"), true
			}
			if result := lab.transfer(); result.Status != "needs_attention" {
				test.Fatal(result)
			}
			lab.requireNoWriter("after unconfirmed activation")
			if target := peerState(test, lab.host("member-1")); target.Membership.MasterHostID != "master-1" || target.Transfer == nil || !target.Transfer.Frozen {
				test.Fatal("unconfirmed native acquisition exposed writable authority", target.Transfer)
			}
			lab.fault = nil
			AdvanceClusterAuthorityTransfer(context.Background(), lab.restartSource(test), 5*time.Second)
			lab.requireSingleMaster("after activation retry from disk", "member-1")
			if lab.owner != "member-1" {
				test.Fatal("activation retry lost the exclusive native resource", lab.owner)
			}
		})
	}
}

func TestClusterTransferStorageLeaseInterruptedActivationReply(test *testing.T) {
	for _, interruption := range []string{"!" + clusterTransferPath, clusterTransferPath} {
		test.Run(interruption, func(test *testing.T) {
			lab := newTransferStorageLeaseLab(test)
			lab.drop("member-1", interruption)
			if result := lab.transfer(); result.Status != "needs_attention" {
				test.Fatal(result)
			}
			if record := peerState(test, lab.host("master-1")).Transfer; !record.Frozen || !record.HandedOff {
				test.Fatal("lost activation reply unfroze the source", record)
			}
			lab.drop("member-1", "")
			AdvanceClusterAuthorityTransfer(context.Background(), lab.restartSource(test), 5*time.Second)
			lab.requireSingleMaster("after interrupted reply reconciliation", "member-1")
			if lab.owner != "member-1" {
				test.Fatal("native owner did not match recovered master", lab.owner)
			}
		})
	}
}

func TestClusterTransferStorageLeaseCancelRequiresBothNativeConfirmations(test *testing.T) {
	lab := newTransferStorageLeaseLab(test)
	previous := clusterTransferFailSavePeerAfterVMAdopt
	clusterTransferFailSavePeerAfterVMAdopt = func() error { return errors.New("activation commit refused") }
	test.Cleanup(func() { clusterTransferFailSavePeerAfterVMAdopt = previous })
	if result := lab.transfer(); result.Status != "needs_attention" || lab.owner != "member-1" {
		test.Fatal("did not reach frozen acquired target", result, lab.owner)
	}
	clusterTransferFailSavePeerAfterVMAdopt = previous
	lab.requireNoWriter("after adoption failure")
	setLabStorageLease(test, lab.host("member-1"), nil)
	for _, failingHost := range []string{"member-1", "master-1"} {
		lab.fault = func(host string, hold bool) (vmhost.SanlockAuthorityStatus, error, bool) {
			if host == failingHost && hold == (host == "master-1") {
				return vmhost.SanlockAuthorityStatus{State: vmhost.SanlockAuthorityUnknown}, nil, true
			}
			return vmhost.SanlockAuthorityStatus{}, nil, false
		}
		if result := lab.cancel(); result.Status == "succeeded" {
			test.Fatal("cancellation ignored native uncertainty", failingHost, result)
		}
		if source := peerState(test, lab.host("master-1")).Transfer; !source.Frozen || !source.HandedOff {
			test.Fatal("failed cancellation restored source authority", source)
		}
		lab.requireNoWriter("after unconfirmed cancellation")
	}
	lab.fault = nil
	lab.drop("member-1", clusterTransferPath)
	if result := lab.cancel(); result.Status == "succeeded" {
		test.Fatal("lost abort reply was taken as permission to unfreeze", result)
	}
	lab.requireNoWriter("after lost abort reply")
	lab.drop("member-1", "")
	if result := lab.cancel(); result.Status != "succeeded" || lab.owner != "master-1" {
		test.Fatal("cancellation did not reacquire the source resource", result, lab.owner, lab.calls)
	}
	lab.requireSingleMaster("after confirmed native cancellation", "master-1")
}

func TestClusterTransferStorageLeaseRejectsChangedNativeIdentity(test *testing.T) {
	lab := newTransferStorageLeaseLab(test)
	access := validateClusterLeaseStorageAccess
	validateClusterLeaseStorageAccess = func(ctx context.Context, registration protocol.StorageRegistration) (protocol.StorageRegistration, error) {
		if registration.HostID == "member-1" && peerState(test, lab.host("master-1")).Transfer != nil && peerState(test, lab.host("master-1")).Transfer.HandedOff {
			return registration, errors.New("mount identity changed")
		}
		return access(ctx, registration)
	}
	if result := lab.transfer(); result.Status != "needs_attention" {
		test.Fatal(result)
	}
	if strings.Contains(strings.Join(lab.calls, ","), "member-1:hold") {
		test.Fatal("target acquired an unverified repository", lab.calls)
	}
	lab.requireNoWriter("after native identity changed")
}

func TestClusterTransferStorageLeaseRequiresNativePreparation(test *testing.T) {
	for _, failure := range []string{"watchdog", "host-generation", "resource"} {
		test.Run(failure, func(test *testing.T) {
			lab := newTransferStorageLeaseLab(test)
			lab.drop("member-1", "!"+clusterTransferPath)
			if result := lab.transfer(); result.Status != "needs_attention" {
				test.Fatal(result)
			}
			switch failure {
			case "watchdog":
				checkSanlockWatchdogReady = func(context.Context, protocol.ClusterHostWatchdog) (vmhost.SanlockWatchdogStatus, error) {
					return vmhost.SanlockWatchdogStatus{}, errors.New("wdmd is not holding the watchdog")
				}
			case "host-generation":
				ensureClusterLeaseLockspace = func(_ context.Context, config vmhost.SanlockLockspaceConfig) (uint64, string, uint64, error) {
					return config.LocalHostID, "HOST_LIVE", 2, nil
				}
			case "resource":
				ensureSanlockAuthorityResource = func(context.Context, vmhost.SanlockResourceConfig) error {
					return errors.New("authority resource is missing")
				}
			}
			lab.drop("member-1", "")
			AdvanceClusterAuthorityTransfer(context.Background(), lab.host("master-1"), 5*time.Second)
			if strings.Contains(strings.Join(lab.calls, ","), "member-1:hold") || lab.owner != "" {
				test.Fatal("target bypassed native preparation", failure, lab.calls, lab.owner)
			}
			if target := peerState(test, lab.host("member-1")).Transfer; target == nil || !target.Frozen || target.Stage != "activate" {
				test.Fatal("target preparation refusal lost its freeze", target)
			}
			lab.requireNoWriter("after native preparation refusal")
		})
	}
}

func TestClusterTransferStorageLeaseFencedCancellationMustReacquire(test *testing.T) {
	lab := newTransferStorageLeaseLab(test)
	lab.drop("member-1", "!"+clusterTransferPath)
	if result := lab.transfer(); result.Status != "needs_attention" {
		test.Fatal(result)
	}
	lab.powerOff("member-1")
	stubClusterSanlockHostState(test, func(string, uint64) (string, error) { return "HOST_DEAD", nil })
	lab.fault = func(host string, hold bool) (vmhost.SanlockAuthorityStatus, error, bool) {
		return vmhost.SanlockAuthorityStatus{State: vmhost.SanlockAuthorityUnknown}, nil, host == "master-1" && hold
	}
	command := cancelCommand("cancel-fenced-lease", "master-1", "member-1", []string{"member-1"})
	if result := ExecuteClusterTransfer(context.Background(), lab.host("master-1"), command); result.Status == "succeeded" {
		test.Fatal("power-off proof bypassed native reacquisition", result)
	}
	lab.requireNoWriter("after unconfirmed fenced reacquisition")
	lab.fault = nil
	if result := ExecuteClusterTransfer(context.Background(), lab.host("master-1"), command); result.Status != "succeeded" || lab.owner != "master-1" {
		test.Fatal("fenced cancellation did not reacquire source authority", result, lab.owner)
	}
	lab.requireSingleMaster("after confirmed fenced reacquisition", "master-1")
}

func TestClusterTransferStorageLeaseAbsentNeedsNoNativeCalls(test *testing.T) {
	lab := newTransferLab(test, 1)
	previous := setSanlockAuthorityLease
	setSanlockAuthorityLease = func(context.Context, vmhost.SanlockResource, bool) (vmhost.SanlockAuthorityStatus, error) {
		test.Error("storage-free transfer called the native lease engine")
		return vmhost.SanlockAuthorityStatus{}, errors.New("unexpected native call")
	}
	test.Cleanup(func() { setSanlockAuthorityLease = previous })
	if result := ExecuteClusterTransfer(context.Background(), lab.host("master-1"), transferCommand("no-native-lease", "master-change", "member-1", "master-1")); result.Status != "succeeded" {
		test.Fatal(result)
	}
	lab.requireSingleMaster("after storage-free handover", "member-1")
}

func TestClusterTransferStorageLeaseUnpreparedRefusesBeforeFreeze(test *testing.T) {
	lab := newTransferStorageLeaseLab(test)
	source := lab.host("master-1")
	lease := peerState(test, source).Membership.StorageLease
	lease.PreparedGeneration = 0
	setLabStorageLease(test, source, lease)
	result := lab.transfer()
	if result.Status != "failed" || !strings.Contains(result.Error, "not prepared") {
		test.Fatal("unprepared transfer was not refused before freezing", result)
	}
	if record := peerState(test, source).Transfer; record != nil && !clusterTransferTerminal(record.Stage) {
		test.Fatal("unprepared transfer retained a freeze", record)
	}
	if len(lab.calls) != 0 || lab.owner != "master-1" {
		test.Fatal("unprepared refusal changed native ownership", lab.calls, lab.owner)
	}
	lab.requireSingleMaster("after unprepared admission refusal", "master-1")
}

func TestClusterTransferStorageLeaseCancelBeforeReleaseNeedsNoReacquisition(test *testing.T) {
	lab := newTransferStorageLeaseLab(test)
	source := lab.host("master-1")
	record := &clusterTransferRecord{OperationID: "pre-release-freeze", Action: "promote", Role: "source", TargetHostID: "member-1", Stage: "replicate", Status: "needs_attention", Frozen: true}
	if err := saveClusterTransfer(source, record); err != nil {
		test.Fatal(err)
	}
	// Preserve cancellation of a pre-release freeze recorded by an older build.
	lease := peerState(test, source).Membership.StorageLease
	lease.PreparedGeneration = 0
	setLabStorageLease(test, source, lease)
	if result := lab.cancel(); result.Status != "succeeded" {
		test.Fatal("pre-release cancellation unnecessarily required native preparation", result)
	}
	if len(lab.calls) != 0 || lab.owner != "master-1" {
		test.Fatal("pre-release cancellation changed native ownership", lab.calls, lab.owner)
	}
	lab.requireSingleMaster("after pre-release cancellation", "master-1")
}

func TestClusterTransferStorageLeaseContentionDoesNotRetainTransferExclusion(test *testing.T) {
	lab := newTransferStorageLeaseLab(test)
	source := lab.host("master-1")
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	var blocked atomic.Bool
	access := validateClusterLeaseStorageAccess
	validateClusterLeaseStorageAccess = func(ctx context.Context, registration protocol.StorageRegistration) (protocol.StorageRegistration, error) {
		if blocked.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
		return access(ctx, registration)
	}
	var checkpointErr error
	go func() {
		checkpointErr = holdClusterStorageAuthorityLease(context.Background(), source)
		close(done)
	}()
	defer func() { unblock(); <-done }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		test.Fatal("checkpoint did not enter native lease inspection")
	}
	result := make(chan protocol.Result, 1)
	go func() { result <- lab.transfer() }()
	select {
	case transfer := <-result:
		if transfer.Status != "needs_attention" || !strings.Contains(transfer.Error, "lease change is already in progress") {
			test.Fatal("contention did not retain a retryable freeze", transfer)
		}
	case <-time.After(3 * time.Second):
		unblock()
		<-result
		test.Fatal("lease mutex contention retained transfer exclusion")
	}
	lab.requireNoWriter("during a contended native checkpoint")
	if record := peerState(test, source).Transfer; record == nil || !record.Frozen || record.Stage != "activate" || record.HandedOff {
		test.Fatal("contention changed the release boundary", record)
	}
	go func() { result <- lab.cancel() }()
	select {
	case cancelled := <-result:
		if cancelled.Status == "succeeded" || !strings.Contains(cancelled.Error, "lease change is already in progress") {
			test.Fatal("contended cancellation did not preserve the freeze", cancelled)
		}
	case <-time.After(3 * time.Second):
		unblock()
		<-result
		test.Fatal("lease mutex contention retained cancellation exclusion")
	}
	lab.requireNoWriter("after contended cancellation")
	unblock()
	<-done
	if checkpointErr != nil {
		test.Fatal("checkpoint did not settle after inspection resumed", checkpointErr)
	}
	if cancelled := lab.cancel(); cancelled.Status != "succeeded" || lab.owner != "master-1" {
		test.Fatal("cancellation did not safely reacquire after contention", cancelled, lab.owner)
	}
	lab.requireSingleMaster("after contended cancellation recovered", "master-1")
	command := transferCommand("after-lease-contention", "master-change", "member-1", "master-1")
	if transfer := ExecuteClusterTransfer(context.Background(), source, command); transfer.Status != "succeeded" || lab.owner != "member-1" {
		test.Fatal("subsequent native transfer did not recover", transfer, lab.owner)
	}
	lab.requireSingleMaster("after recovered native handover", "member-1")
}

func TestClusterTransferStorageLeaseReselectionBeforeFreezeRefuses(test *testing.T) {
	lab := newTransferStorageLeaseLab(test)
	source := lab.host("master-1")
	observed := peerState(test, source).Membership
	if observed.StorageLease.PreparedGeneration == 0 {
		test.Fatal("admission snapshot was not prepared")
	}
	selected := labStorageLease("cluster-1", "repo-1", "repo-2")
	selected.PreparedGeneration = 0
	if err := setClusterStorageLeaseSelection(source, observed, selected); err != nil {
		test.Fatal(err)
	}
	record := &clusterTransferRecord{OperationID: "reselected-before-freeze", Action: "promote", Role: "source", TargetHostID: "member-1", Stage: "freeze", Status: "pending", Frozen: true}
	if err := saveClusterTransfer(source, record); err == nil || !strings.Contains(err.Error(), "not prepared") {
		test.Fatal("freeze accepted a selection changed after admission", err)
	}
	if state := peerState(test, source); state.Transfer != nil || state.Membership.StorageLease.PreparedGeneration != 0 || len(state.Membership.StorageLease.Repositories) != 2 {
		test.Fatal("refused freeze changed the new lease selection or created a transfer", state.Transfer, state.Membership.StorageLease)
	}
	if err := requireClusterAuthorityWritable(source); err != nil || len(lab.calls) != 0 || lab.owner != "master-1" {
		test.Fatal("refused freeze changed source authority", err, lab.calls, lab.owner)
	}
	lab.requireSingleMaster("after reselection before freeze", "master-1")
}
