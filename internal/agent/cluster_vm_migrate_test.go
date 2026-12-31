// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// fakeMigrateLibvirt tracks migration steps and domain states ("running", "shut off"
// or absent) separately for each host.
type fakeMigrateLibvirt struct {
	mu      sync.Mutex
	domains map[string]map[string]string
	// locks are lvmlockd's view of each VM's shared LVM volumes: per host, "ey" or "sy".
	locks   map[string]map[string]string
	calls   []string
	storage protocol.StorageRegistration
	// fail makes "host:step" fail on that host; onMigrate, when set, replaces what a live
	// migration does to both hosts' libvirt.
	fail      map[string]error
	onMigrate func(source, vmID string)
	// during runs before each step, with the master record as the step sees it.
	during func(host, step string)
	// unplugged are the running guests ("host:vmID") a live migration left without their
	// console clipboard channel, which QEMU cannot migrate; activate plugs it back.
	unplugged map[string]bool
	// chains are the backing chains of disk heads whose chain a test sets; an import whose
	// layout records another chain is refused, as the target's managed engine refuses it.
	chains map[string][]string
	// withoutTPM are the hosts whose Core predates TPM containers: their import confirms none.
	withoutTPM map[string]bool
	// silent are the hosts that never answer an observation: it waits for its context to end.
	silent map[string]bool
	// tpmSteps records "host:step:container" for import confirmations and cleanup.
	// Live release removes the source container, while abort removes the incoming one.
	tpmSteps []string
	// staged are the snapshot history items each host holds for a move; native is each
	// "host:vmID"'s libvirt snapshot history digest ("" without points). onResolve, when set,
	// is what a target finds on shared storage for a dead owner's pending snapshot.
	staged    map[string]map[string][]byte
	native    map[string]string
	onResolve func(step clusterVMMigrateStep) vmhost.OrphanSnapshotResolution
	// sampled counts the progress readings sources answered; a "host:progress" fail entry
	// answers as a source that predates the step does.
	sampled int
	// media are target ISO registrations available to satisfy actual snapshot artifacts.
	media map[string][]string
	// copy is the lab's disk-transfer data plane (cluster_vm_migrate_disks_test.go).
	copy fakeMigrateCopy
}

func newFakeMigrateLibvirt(t *testing.T, storage protocol.StorageRegistration) *fakeMigrateLibvirt {
	f := &fakeMigrateLibvirt{domains: map[string]map[string]string{}, locks: map[string]map[string]string{}, storage: storage, fail: map[string]error{}, unplugged: map[string]bool{}, withoutTPM: map[string]bool{}}
	setAgentSeam(t, &clusterVMMigrateNative, clusterVMMigrateHost(f))
	// The lab's hosts all show the same processor and each provides it to the others.
	previousSourceCPU, previousCompare := clusterVMMigrationSourceCPU, clusterNativeCompareXML
	clusterVMMigrationSourceCPU = func(_ context.Context, _ *Store, _ protocol.ClusterMembership, _ string, spec protocol.VMCreateSpec) (string, error) {
		if spec.CPU.Model != "host-model" && spec.CPU.Model != "host-passthrough" {
			return "", nil
		}
		return labSourceCPU, nil
	}
	clusterNativeCompareXML = func(context.Context, string, string) error { return nil }
	t.Cleanup(func() { clusterVMMigrationSourceCPU, clusterNativeCompareXML = previousSourceCPU, previousCompare })
	return f
}

// lock activates vmID's volumes on host in mode as lvmlockd would: an exclusive lock
// excludes every other host, and a shared one any host holding them exclusively.
func (f *fakeMigrateLibvirt) lock(host, vmID, mode string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for other, held := range f.locks[vmID] {
		if other != host && (mode == "ey" || held == "ey") {
			return errors.New("cannot activate the VM's volumes on this host; another host may be running it")
		}
	}
	if f.locks[vmID] == nil {
		f.locks[vmID] = map[string]string{}
	}
	f.locks[vmID][host] = mode
	return nil
}

func (f *fakeMigrateLibvirt) unlock(host, vmID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.locks[vmID], host)
}

func (f *fakeMigrateLibvirt) held(host, vmID string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.locks[vmID][host]
}

func (f *fakeMigrateLibvirt) set(host, vmID, state string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.domains[host] == nil {
		f.domains[host] = map[string]string{}
	}
	if state == "" {
		delete(f.domains[host], vmID)
	} else {
		f.domains[host][vmID] = state
	}
}

func (f *fakeMigrateLibvirt) state(host, vmID string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if state, ok := f.domains[host][vmID]; ok {
		return state
	}
	return "absent"
}

func (f *fakeMigrateLibvirt) step(s *Store, name string) error {
	host := s.State.HostID
	if f.during != nil {
		f.during(host, name)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, host+":"+name)
	return f.fail[host+":"+name]
}

func (f *fakeMigrateLibvirt) called(call string) int {
	return countCall(&f.mu, &f.calls, call)
}

func (f *fakeMigrateLibvirt) observe(ctx context.Context, s *Store, vmID string) (string, error) {
	if f.silent[s.State.HostID] {
		<-ctx.Done()
		return "", errClusterVMMigrateUnreachable
	}
	if err := f.step(s, "observe"); err != nil {
		return "", err
	}
	return f.state(s.State.HostID, vmID), nil
}

func (f *fakeMigrateLibvirt) checkStoppedCheckpoints(_ context.Context, s *Store, _ string) error {
	return f.step(s, clusterVMMigrateCheckStoppedCheckpoints)
}

func (f *fakeMigrateLibvirt) jobIdle(_ context.Context, s *Store, _ string) error {
	return f.step(s, "job-idle")
}

func (f *fakeMigrateLibvirt) export(_ context.Context, s *Store, step clusterVMMigrateStep) (vmhost.MigrationLayout, error) {
	if err := f.step(s, "export"); err != nil {
		return vmhost.MigrationLayout{}, err
	}
	layout := vmhost.MigrationLayout{Spec: *step.Spec, MediaTarget: "sda", DriversTarget: "sdb"}
	for i := range step.Spec.Disks {
		disk := fmt.Sprintf("%s/nex/vms/%s/disk-%d.qcow2", f.storage.Path, step.Spec.Folder, i)
		layout.Disks, layout.DiskChains = append(layout.Disks, disk), append(layout.DiskChains, []string{disk})
		layout.Targets = append(layout.Targets, "vd"+string(rune('a'+i)))
	}
	if step.Spec.Boot.TPMEnabled() {
		layout.TPM = f.storage.Path + "/nex/vms/" + step.Spec.Folder + "/tpm.img"
	}
	return layout, nil
}

func (f *fakeMigrateLibvirt) share(_ context.Context, s *Store, step clusterVMMigrateStep) error {
	if err := f.step(s, "share"); err != nil {
		return err
	}
	return f.lock(s.State.HostID, step.VMID, "sy")
}

func (f *fakeMigrateLibvirt) admit(_ context.Context, s *Store, step clusterVMMigrateStep) ([]protocol.StorageRegistration, error) {
	if err := f.step(s, "admit"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.copy.dependencies = step.SnapshotDependencies
	f.mu.Unlock()
	for _, id := range step.SnapshotMediaArtifactIDs {
		if !slices.Contains(f.media[s.State.HostID], id) {
			return nil, errors.New("target placement refused: snapshot ISO artifact " + id + " is unavailable")
		}
	}
	storage := f.storage
	storage.HostID = s.State.HostID
	return []protocol.StorageRegistration{storage}, nil
}

func (f *fakeMigrateLibvirt) importVM(_ context.Context, s *Store, step clusterVMMigrateStep) ([]protocol.StorageRegistration, []byte, string, error) {
	if err := f.step(s, "import"); err != nil {
		return nil, nil, "", err
	}
	if step.Copy != nil {
		if err := f.copyImported(s, step); err != nil {
			return nil, nil, "", err
		}
	}
	for i, head := range step.Layout.Disks {
		if chain, ok := f.chains[head]; ok && !slices.Equal(chain, step.Layout.DiskChains[i]) {
			return nil, nil, "", errors.New("disk " + step.Spec.Disks[i].Name + " of VM " + step.VMID + " does not match the layout its owner recorded; inspect the disk before moving the VM")
		}
	}
	storage := f.storage
	storage.HostID = s.State.HostID
	// The target activates the volumes shared for the import and releases them once defined.
	if err := f.lock(s.State.HostID, step.VMID, "sy"); err != nil {
		return nil, nil, "", err
	}
	tpm := step.Layout.TPM
	if step.Live {
		tpm = vmhost.MigrationTPMContainer(tpm, step.OperationID)
	}
	if f.withoutTPM[s.State.HostID] {
		tpm = ""
	}
	f.mu.Lock()
	f.tpmSteps = append(f.tpmSteps, s.State.HostID+":import:"+tpm)
	f.mu.Unlock()
	if step.Live {
		return []protocol.StorageRegistration{storage}, []byte("<domain/>"), tpm, nil
	}
	f.set(s.State.HostID, step.VMID, "shut off")
	f.unlock(s.State.HostID, step.VMID)
	return []protocol.StorageRegistration{storage}, nil, tpm, f.adoptHistory(s.State.HostID, step)
}

func (f *fakeMigrateLibvirt) migrate(_ context.Context, s *Store, step clusterVMMigrateStep) error {
	source := s.State.HostID
	f.mu.Lock()
	f.calls = append(f.calls, source+":detach")
	f.unplugged[source+":"+step.VMID] = true
	f.copy.migrated = step.Copy
	f.mu.Unlock()
	err := f.step(s, "migrate")
	f.mu.Lock()
	if f.native[source+":"+step.VMID] != step.HistoryNativeSHA256 {
		err = errors.New("the VM's snapshot points differ from the history the cluster master holds")
	}
	f.mu.Unlock()
	if f.onMigrate != nil {
		f.onMigrate(source, step.VMID)
	} else if err == nil {
		target := strings.TrimSuffix(strings.TrimPrefix(step.Destination, "qemu+tls://"), "/system")
		f.set(source, step.VMID, "")
		f.set(target, step.VMID, "running")
		f.mu.Lock()
		delete(f.unplugged, source+":"+step.VMID)
		f.unplugged[target+":"+step.VMID] = true
		f.mu.Unlock()
	}
	return err
}

// progress answers like libvirt's job query without recording a call: it runs beside migrate.
func (f *fakeMigrateLibvirt) progress(_ context.Context, s *Store, _ string) (protocol.ClusterVMMigrationProgress, error) {
	if f.during != nil {
		f.during(s.State.HostID, "progress")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.fail[s.State.HostID+":progress"]; err != nil {
		return protocol.ClusterVMMigrationProgress{}, err
	}
	f.sampled++
	return protocol.ClusterVMMigrationProgress{ProcessedBytes: 1 << 30, RemainingBytes: 3 << 30, TotalBytes: 4 << 30}, nil
}

func (f *fakeMigrateLibvirt) adopt(_ context.Context, s *Store, step clusterVMMigrateStep) error {
	if err := f.step(s, "adopt"); err != nil {
		return err
	}
	return f.adoptHistory(s.State.HostID, step)
}

// history stages the step's items on the host, as the target's managed engine does.
func (f *fakeMigrateLibvirt) history(_ context.Context, s *Store, step clusterVMMigrateStep) error {
	if err := f.step(s, "history"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.staged == nil {
		f.staged = map[string]map[string][]byte{}
	}
	if f.staged[s.State.HostID] == nil {
		f.staged[s.State.HostID] = map[string][]byte{}
	}
	for _, item := range step.HistoryItems {
		if item.Valid() != nil {
			return errors.New("history item is corrupt")
		}
		f.staged[s.State.HostID][item.SHA256] = item.Data
	}
	return nil
}

// adoptHistory re-establishes the step's history on host from its staged items: every item
// must have been staged, and the host's points then equal the manifest's.
func (f *fakeMigrateLibvirt) adoptHistory(host string, step clusterVMMigrateStep) error {
	if step.History == nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, item := range append(slices.Clone(step.History.Points), step.History.Journals...) {
		if _, ok := f.staged[host][item.SHA256]; !ok {
			return errors.New("snapshot history item " + item.SHA256 + " was not staged")
		}
	}
	if f.native == nil {
		f.native = map[string]string{}
	}
	f.native[host+":"+step.VMID] = step.History.NativeSHA256
	return nil
}

func (f *fakeMigrateLibvirt) resolve(_ context.Context, s *Store, step clusterVMMigrateStep) (vmhost.OrphanSnapshotResolution, error) {
	if err := f.step(s, "resolve"); err != nil {
		return vmhost.OrphanSnapshotResolution{}, err
	}
	if f.onResolve == nil {
		return vmhost.OrphanSnapshotResolution{}, errors.New("no pending snapshot to resolve")
	}
	return f.onResolve(step), nil
}

func (f *fakeMigrateLibvirt) release(_ context.Context, s *Store, step clusterVMMigrateStep) error {
	if err := f.step(s, "release"); err != nil {
		return err
	}
	f.copyReleased(s, step)
	if step.Live {
		f.mu.Lock()
		f.tpmSteps = append(f.tpmSteps, s.State.HostID+":release:own")
		f.mu.Unlock()
	}
	switch f.state(s.State.HostID, step.VMID) {
	case "running":
		return errors.New("still running")
	case "shut off":
		f.set(s.State.HostID, step.VMID, "")
	}
	f.unlock(s.State.HostID, step.VMID)
	return nil
}

func (f *fakeMigrateLibvirt) activate(_ context.Context, s *Store, step clusterVMMigrateStep) error {
	if err := f.step(s, "activate"); err != nil {
		return err
	}
	if key := s.State.HostID + ":" + step.VMID; f.state(s.State.HostID, step.VMID) == "running" {
		f.mu.Lock()
		if f.unplugged[key] {
			delete(f.unplugged, key)
			f.calls = append(f.calls, s.State.HostID+":attach")
		}
		f.mu.Unlock()
	}
	return f.lock(s.State.HostID, step.VMID, "ey")
}

func (f *fakeMigrateLibvirt) deactivate(_ context.Context, s *Store, step clusterVMMigrateStep) error {
	if err := f.step(s, "deactivate"); err != nil {
		return err
	}
	if state := f.state(s.State.HostID, step.VMID); state != "shut off" && state != "absent" {
		return errors.New("VM is not confirmed shut off; its volumes stay active")
	}
	f.unlock(s.State.HostID, step.VMID)
	return nil
}

func (f *fakeMigrateLibvirt) abort(_ context.Context, s *Store, step clusterVMMigrateStep) error {
	if err := f.step(s, "abort"); err != nil {
		return err
	}
	f.copyAborted(s, step)
	if step.Live && step.Layout != nil && step.Layout.TPM != "" {
		f.mu.Lock()
		f.tpmSteps = append(f.tpmSteps, s.State.HostID+":abort:"+vmhost.MigrationTPMContainer(step.Layout.TPM, step.OperationID))
		f.mu.Unlock()
	}
	if f.state(s.State.HostID, step.VMID) == "shut off" {
		f.set(s.State.HostID, step.VMID, "")
	}
	f.unlock(s.State.HostID, step.VMID)
	return nil
}

// migrateLab is a master and one member over real peer listeners, sharing one NFS
// repository, with VM labVMA recorded on owner.
type migrateLab struct {
	*transferLab
	master, member *Store
	libvirt        *fakeMigrateLibvirt
	// down are the hosts powered off: their peer listener drops every connection unanswered.
	down sync.Map
}

func newMigrateLab(t *testing.T, owner, state string) *migrateLab {
	t.Helper()
	return newMigrateLabOf(t, 1, owner, state)
}

// newMigrateLabOf is a migrateLab of the master and members member-1 to member-<members>.
func newMigrateLabOf(t *testing.T, members int, owner, state string) *migrateLab {
	t.Helper()
	lab := newTransferLab(t, members)
	l := &migrateLab{transferLab: lab, master: lab.host("master-1"), member: lab.host("member-1")}
	// A powered-off host sends no HTTP response at all; any answer is a running host.
	lab.intercept.Store(func(host string, _ *http.Request) {
		if _, off := l.down.Load(host); off {
			panic(http.ErrAbortHandler)
		}
	})
	storage := labSharedStorage(t)
	stubClusterSanlockHostState(t, func(string, uint64) (string, error) { return "HOST_DEAD", nil })
	setAgentSeam(t, &startClusterLVMLockspace, func(context.Context, string) error { return nil })
	// Model only host-native watchdog, NFS, and sanlock observations. Selection,
	// member acceptance, prepared-generation fencing, and replica ACKs stay real.
	previousHold, previousSet := holdClusterStorageAuthorityLease, setSanlockAuthorityLease
	previousRunning, previousReady := checkSanlockWatchdogRunning, checkSanlockWatchdogReady
	previousAccess, previousJoin := validateClusterLeaseStorageAccess, ensureClusterLeaseLockspace
	holdClusterStorageAuthorityLease = func(context.Context, *Store) error { return nil }
	setSanlockAuthorityLease = func(context.Context, vmhost.SanlockResource, bool) (vmhost.SanlockAuthorityStatus, error) {
		return vmhost.SanlockAuthorityStatus{State: vmhost.SanlockAuthorityReleased}, nil
	}
	checkSanlockWatchdogRunning = func(context.Context, protocol.ClusterHostWatchdog) (int, error) { return 1, nil }
	checkSanlockWatchdogReady = func(_ context.Context, watchdog protocol.ClusterHostWatchdog) (vmhost.SanlockWatchdogStatus, error) {
		return vmhost.SanlockWatchdogStatus{Device: watchdog.Device, Kind: watchdog.Kind, OwnerPID: 1, DeviceOpen: true}, nil
	}
	validateClusterLeaseStorageAccess = func(_ context.Context, registration protocol.StorageRegistration) (protocol.StorageRegistration, error) {
		return registration, nil
	}
	ensureClusterLeaseLockspace = func(_ context.Context, config vmhost.SanlockLockspaceConfig) (uint64, string, uint64, error) {
		return config.LocalHostID, "HOST_LIVE", 1, nil
	}
	t.Cleanup(func() {
		holdClusterStorageAuthorityLease, setSanlockAuthorityLease = previousHold, previousSet
		checkSanlockWatchdogRunning, checkSanlockWatchdogReady = previousRunning, previousReady
		validateClusterLeaseStorageAccess, ensureClusterLeaseLockspace = previousAccess, previousJoin
	})
	storage.Access = protocol.StorageAccess{Status: "ready", Readable: true, Writable: true}
	for _, host := range lab.hosts {
		peer, err := loadClusterPeer(host)
		if err != nil {
			t.Fatal(err)
		}
		for i := range peer.Membership.Members {
			peer.Membership.Members[i].Watchdog = &protocol.ClusterHostWatchdog{Kind: protocol.ClusterWatchdogSoftware, Device: "watchdog0", TimeoutSeconds: 30}
		}
		if err := saveClusterPeer(host, peer); err != nil {
			t.Fatal(err)
		}
		local := storage
		local.HostID = host.State.HostID
		writeAppliedClusterStorage(t, host, local)
		clusterStorageMu.Lock()
		accesses := clusterStorageAccess(host)
		accesses[storage.ID] = map[string]protocol.ClusterStorageAccess{}
		for _, observer := range lab.hosts {
			if observer != host {
				accesses[storage.ID][observer.State.HostID] = protocol.ClusterStorageAccess{
					RepositoryID: storage.ID, HostID: observer.State.HostID, Generation: storage.Generation,
					Identity: storage.Identity.String(), Readable: true, Writable: true, QEMUWritable: true, Locking: true,
				}
			}
		}
		clusterStorageMu.Unlock()
	}
	lease := labStorageLease("cluster-1", storage.ID)
	lease.HostDeadSeconds, lease.FenceTimeoutSeconds = 60, 60
	setLabStorageLease(t, l.master, lease)
	// Earlier joins otherwise lack later members' certificate pins. Model the
	// normal inventory membership refresh before these ready peers exchange RPCs.
	membership, err := Membership(l.master)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range lab.hosts[1:] {
		local, err := Membership(host)
		if err != nil {
			t.Fatal(err)
		}
		if local.Generation < membership.Generation {
			if err := updateClusterVMMembership(host, membership); err != nil {
				t.Fatal(err)
			}
		}
	}
	l.libvirt = newFakeMigrateLibvirt(t, storage)
	record := labOwnedVM(labVMA, owner)
	record.State = state
	writeClusterVMRecord(t, l.master, record)
	libvirtState := "shut off"
	if state == "running" {
		libvirtState = "running"
		// A running guest holds its shared LVM volumes exclusively.
		if err := l.libvirt.lock(owner, labVMA, "ey"); err != nil {
			t.Fatal(err)
		}
	}
	l.libvirt.set(owner, labVMA, libvirtState)
	setAgentSeam(t, &clusterVMMigrateTargetHost, func(member protocol.ClusterMember) (string, error) { return member.HostID, nil })
	return l
}

// powerOff also frees host's volume locks, as lvmlockd does once its lease has expired, which
// a move away from a powered-off host checks first.
func (l *migrateLab) powerOff(hostID string) {
	l.down.Store(hostID, true)
	l.transferLab.powerOff(hostID)
	l.libvirt.mu.Lock()
	for _, held := range l.libvirt.locks {
		delete(held, hostID)
	}
	l.libvirt.mu.Unlock()
}

func (l *migrateLab) powerOn(hostID string) {
	l.down.Delete(hostID)
	l.transferLab.powerOn(hostID)
}

func (l *migrateLab) command(operationID, target string) protocol.Command {
	return protocol.Command{OperationID: operationID, Kind: "cluster-migrate",
		Cluster: &protocol.ClusterCommand{RequestID: "request-" + operationID, Action: "migrate", Membership: protocol.ClusterMembership{MasterHostID: "master-1"},
			Migrate: &protocol.ClusterVMMigrateRequest{VMID: labVMA, TargetHostID: target}}}
}

func (l *migrateLab) confirmation(operationID, target, move string, hosts ...string) protocol.Command {
	cmd := l.command(operationID, target)
	cmd.Cluster.Action = protocol.ClusterVMMigrateConfirmAction
	cmd.Cluster.Migrate.ConfirmPoweredOff = protocol.ClusterVMMigrateAttestation{OperationID: move, HostIDs: hosts}
	return cmd
}

// move runs the migrate command and, for a live move, waits for the background transfer and
// answers with the result it reported.
func (l *migrateLab) move(operationID, target string) protocol.Result {
	return l.run(l.command(operationID, target))
}

// moveConfirmedOff is a move whose request confirms the VM's owner powered off.
func (l *migrateLab) moveConfirmedOff(operationID, target string) protocol.Result {
	cmd := l.command(operationID, target)
	cmd.Cluster.Migrate.SourcePoweredOff = true
	return l.run(cmd)
}

func (l *migrateLab) run(cmd protocol.Command) protocol.Result {
	l.t.Helper()
	transferred := make(chan protocol.Result, 1)
	result := ExecuteClusterVMMigrate(context.Background(), l.master, cmd, func(r protocol.Result) { transferred <- r })
	if !strings.Contains(result.Error, "is in progress") {
		return result
	}
	select {
	case result = <-transferred:
	case <-time.After(10 * time.Second):
		l.t.Fatalf("the live transfer reported no result: %+v", result)
	}
	l.awaitTransfer()
	return result
}

// reconcile runs one master tick's reconciliation and waits for any transfer it started.
func (l *migrateLab) reconcile() []protocol.Result {
	l.t.Helper()
	ended := ReconcileClusterVMMigrations(context.Background(), l.master, nil)
	l.awaitTransfer()
	return ended
}

// awaitTransfer waits until no live transfer holds labVMA's move.
func (l *migrateLab) awaitTransfer() {
	l.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		clusterVMMigrateClaimMu.Lock()
		claimed := clusterVMMigrateClaims[labVMA]
		clusterVMMigrateClaimMu.Unlock()
		if !claimed {
			return
		}
		if time.Now().After(deadline) {
			l.t.Fatal("a live transfer did not settle")
		}
	}
}

func (l *migrateLab) record() clusterVMRecord {
	l.t.Helper()
	return clusterVMRecords(l.t, l.master)[labVMA]
}

func TestClusterVMMigrateRefusesWhatCannotMove(t *testing.T) {
	for _, tc := range []struct {
		name, target, want string
		mutate             func(*clusterVMRecord)
	}{
		{name: "same host", target: "master-1", want: "is already on host master-1"},
		{name: "not a member", target: "member-9", want: "target host member-9 is not a ready cluster member"},
		{name: "pending update", target: "member-1", want: "has a pending snapshot, update or recovery", mutate: func(r *clusterVMRecord) {
			next := r.Spec
			next.Revision++
			r.PendingUpdate = &clusterVMPendingUpdate{OperationID: "update-1", Next: next}
		}},
		{name: "starting", target: "member-1", want: "is starting", mutate: func(r *clusterVMRecord) { r.State, r.PendingStartOperationID = "starting", "start-1" }},
		{name: "another move", target: "member-1", want: "is already being migrated (operation other-move)", mutate: func(r *clusterVMRecord) {
			r.PendingMigration = &clusterVMPendingMigration{OperationID: "other-move", SourceHostID: "master-1", TargetHostID: "member-1", Stage: clusterVMMigratePrepare}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newMigrateLab(t, "master-1", "stopped")
			record := l.record()
			if tc.mutate != nil {
				tc.mutate(&record)
				writeClusterVMRecord(t, l.master, record)
			}
			result := l.move("move-1", tc.target)
			if result.Status != "failed" || !strings.Contains(result.Error, tc.want) {
				t.Fatalf("move = %+v, want a refusal containing %q", result, tc.want)
			}
			if got := l.record(); got.HostID != "master-1" || got.Epoch != record.Epoch || (tc.mutate == nil && got.PendingMigration != nil) {
				t.Fatalf("a refused move changed the record: %+v", got)
			}
			if l.libvirt.called("member-1:import") != 0 {
				t.Fatal("a refused move reached the target")
			}
		})
	}
}

func TestClusterVMMigrateRefusesAGuestThatIsNeitherRunningNorShutOff(t *testing.T) {
	l := newMigrateLab(t, "master-1", "running")
	l.libvirt.set("master-1", labVMA, "paused")
	result := l.move("move-1", "member-1")
	if result.Status != "failed" || !strings.Contains(result.Error, "is paused on host master-1") {
		t.Fatalf("move = %+v", result)
	}
	if got := l.record(); got.PendingMigration != nil || got.LastMigration == nil || got.LastMigration.Status != "failed" || got.HostID != "master-1" {
		t.Fatalf("refused move record = %+v", got)
	}
}

// A stopped VM is relocated: the target defines it, the owner and a new epoch change only at
// cutover, the source drops its definition, and the master then admits a start only from the
// new owner.
func TestClusterVMMigrateRelocatesAStoppedVM(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	l.libvirt.during = func(host, step string) {
		if step == "import" || step == "export" {
			if got := l.record(); got.HostID != "master-1" || got.Epoch != 7 {
				t.Errorf("%s on %s saw the owner already changed: %+v", step, host, got)
			}
		}
	}
	result := l.move("move-1", "member-1")
	if result.Status != "succeeded" {
		t.Fatalf("move = %+v", result)
	}
	got := l.record()
	if got.HostID != "member-1" || got.Spec.HostID != "member-1" || got.Spec.Revision != 1 || got.Epoch != 8 || got.State != "stopped" || got.PendingMigration != nil {
		t.Fatalf("relocated record = %+v", got)
	}
	if l.libvirt.state("member-1", labVMA) != "shut off" || l.libvirt.state("master-1", labVMA) != "absent" || l.libvirt.called("member-1:migrate") != 0 {
		t.Fatalf("libvirt after relocation: %v %v", l.libvirt.domains, l.libvirt.calls)
	}
	if again := l.move("move-1", "member-1"); again.Status != "succeeded" || l.libvirt.called("member-1:import") != 1 {
		t.Fatalf("a redelivered move ran again: %+v %v", again, l.libvirt.calls)
	}
	permit, epoch := "", uint64(0)
	if err := clusterVMRequestPeerBound(context.Background(), l.master, labVMA, "start", "start-old-owner", 0, &permit, false, nil, &epoch); err == nil {
		t.Fatal("the old owner was admitted to start the moved VM")
	}
	if err := clusterVMRequestPeerBound(context.Background(), l.member, labVMA, "start", "start-new-owner", 0, &permit, false, nil, &epoch); err != nil || epoch != 9 {
		t.Fatalf("the new owner's start = %v (epoch %d)", err, epoch)
	}
}

// A target takes a storage-import or cross-site operation for an import from another cluster,
// which re-creates the VM's lease files. A move request may not name one, or a move
// within the cluster could reset the lease of a VM another cluster still runs.
func TestClusterVMMigrateRefusesAnImportOperationID(t *testing.T) {
	for _, op := range []string{"storage-import-" + labVMA + "-0123456789ab", "xs-0123456789abcdef01234567"} {
		l := newMigrateLab(t, "master-1", "stopped")
		if result := l.move(op, "member-1"); result.Status != "failed" || !strings.Contains(result.Error, "reserved for VM imports") {
			t.Fatalf("move %s = %+v", op, result)
		}
		if got := l.record(); got.HostID != "master-1" || got.PendingMigration != nil || l.libvirt.called("member-1:import") != 0 {
			t.Fatalf("move %s reached the target: %+v %v", op, got, l.libvirt.calls)
		}
	}
}

// Right after a relocation the master holds the source's snapshot from before the move; the new
// owner's inventory is still accepted, because the source confirmed it released the VM.
func TestClusterVMMigrateNewOwnerInventoryIsAcceptedRightAfterRelocation(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	writeClusterVMInventory(t, l.master, "master-1", []protocol.VMCreateSpec{labSpec(labVMA, "master-1")})
	writeClusterVMInventory(t, l.master, "member-1", nil)
	if result := l.move("move-1", "member-1"); result.Status != "succeeded" {
		t.Fatalf("move = %+v", result)
	}
	membership, err := Membership(l.master)
	if err != nil {
		t.Fatal(err)
	}
	inv := clusterVMInventory{HostID: "member-1", Generation: membership.Generation, VMs: []protocol.VMCreateSpec{l.record().Spec}, Observed: map[string]string{labVMA: "shut off"}}
	if err := recordClusterVMInventory(l.master, membership, inv); err != nil {
		t.Fatalf("new owner's inventory refused: %v", err)
	}
}

// reportLayout has host, labVMA's owner, publish its inventory with the VM's disk layout, the
// head's backing files after the head, as each host's periodic publication does.
func (l *migrateLab) reportLayout(host string, backing ...string) {
	l.t.Helper()
	membership, err := Membership(l.master)
	if err != nil {
		l.t.Fatal(err)
	}
	record, observed := l.record(), "shut off"
	if record.State == "running" {
		observed = "running"
	}
	spec := record.Spec
	disk := l.libvirt.storage.Path + "/nex/vms/" + labVMAFolder + "/disk-0.qcow2"
	layout := vmhost.MigrationLayout{Spec: spec, Disks: []string{disk}, DiskChains: [][]string{append([]string{disk}, backing...)}, Targets: []string{"vda"}, MediaTarget: "sda", DriversTarget: "sdb"}
	inv := clusterVMInventory{HostID: host, Generation: membership.Generation, VMs: []protocol.VMCreateSpec{spec},
		Storage: map[string]protocol.StorageIdentity{l.libvirt.storage.ID: l.libvirt.storage.Identity}, Observed: map[string]string{labVMA: observed},
		Layouts: map[string]vmhost.MigrationLayout{labVMA: layout}}
	if record.SnapshotHistory != nil {
		inv.LayoutHistories = map[string]string{labVMA: record.SnapshotHistory.NativeSHA256}
	}
	if err = recordClusterVMInventory(l.master, membership, inv); err != nil {
		l.t.Fatal(err)
	}
}

// The master keeps an owner's reported layout on the VM's record, which the authority replica
// carries; a layout it already holds changes nothing, so the replica is not signed again.
func TestClusterVMLayoutIsRecordedOnTheReplicatedRecordWhenItChanges(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	ConvergeClusterAuthority(context.Background(), l.member, 5*time.Second)
	l.reportLayout("master-1")
	pushReplicas(t, l.master)
	recorded, generation := l.record().Layout, peerState(t, l.master).AuthorityGeneration
	if recorded == nil || !slices.Equal(recorded.DiskChains[0], recorded.Disks) {
		t.Fatalf("the master's own layout was not recorded: %+v", l.record())
	}
	l.reportLayout("master-1")
	pushReplicas(t, l.master)
	if got := peerState(t, l.master).AuthorityGeneration; got != generation {
		t.Fatalf("an unchanged layout advanced the authority generation from %d to %d", generation, got)
	}
	backing := l.libvirt.storage.Path + "/nex/vms/" + labVMAFolder + "/base.qcow2"
	l.reportLayout("master-1", backing)
	pushReplicas(t, l.master)
	if got := l.record().Layout; got == nil || len(got.DiskChains[0]) != 2 || got.DiskChains[0][1] != backing {
		t.Fatalf("a changed layout was not recorded: %+v", got)
	}
	if peerState(t, l.master).AuthorityGeneration == generation {
		t.Fatal("a changed layout was not replicated")
	}
	if inv := clusterVMInventoryOf(t, l.master, "master-1"); inv.Layouts != nil {
		t.Fatalf("the inventory snapshot keeps a second copy of the layouts: %+v", inv.Layouts)
	}
}

// The master that owns a VM on shared storage dies and a member is promoted with the master
// confirmed powered off. The promoted master relocates the VM from the layout the old master
// recorded on the VM's record and the replica carried; the target still refuses that layout
// while it does not match the disk's actual backing chain.
func TestClusterVMMigratePromotedMasterRelocatesTheDeadMastersVM(t *testing.T) {
	l := newMigrateLab(t, "master-1", "running")
	ConvergeClusterAuthority(context.Background(), l.member, 5*time.Second)
	l.reportLayout("master-1")
	pushReplicas(t, l.master)
	l.powerOff("master-1")
	if result := ExecuteClusterPromotion(context.Background(), l.member, promoteCommand("promote-1", "member-1")); result.Status != "succeeded" {
		t.Fatalf("promotion = %#v", result)
	}
	writeAppliedClusterStorage(t, l.member, l.libvirt.storage)
	replicated := clusterVMRecords(t, l.member)[labVMA]
	if replicated.HostID != "master-1" || replicated.Layout == nil {
		t.Fatalf("the promoted master's record of the old master's VM = %+v", replicated)
	}
	move := func(operationID string) protocol.Result {
		cmd := l.command(operationID, "member-1")
		cmd.Cluster.Membership.MasterHostID = "member-1"
		return ExecuteClusterVMMigrate(context.Background(), l.member, cmd, nil)
	}

	head := replicated.Layout.Disks[0]
	l.libvirt.chains = map[string][]string{head: {head, l.libvirt.storage.Path + "/nex/vms/" + labVMAFolder + "/base.qcow2"}}
	if result := move("move-stale"); result.Status != "failed" || !strings.Contains(result.Error, "does not match the layout its owner recorded") {
		t.Fatalf("relocation from a layout that does not match the disk = %+v", result)
	}
	if got := clusterVMRecords(t, l.member)[labVMA]; got.HostID != "master-1" || got.Epoch != replicated.Epoch || l.libvirt.state("member-1", labVMA) != "absent" {
		t.Fatalf("a refused relocation changed the VM: %+v, libvirt %v", got, l.libvirt.domains)
	}

	l.libvirt.chains = nil
	if result := move("move-1"); result.Status != "succeeded" {
		t.Fatalf("relocation of the dead master's VM = %+v", result)
	}
	got := clusterVMRecords(t, l.member)[labVMA]
	if got.HostID != "member-1" || got.State != "stopped" || got.Epoch != replicated.Epoch+1 || l.libvirt.state("member-1", labVMA) != "shut off" {
		t.Fatalf("relocated record = %+v, libvirt %v", got, l.libvirt.domains)
	}
	if got.Layout == nil || !slices.Equal(got.Layout.Disks, replicated.Layout.Disks) || got.Layout.Spec.HostID != "member-1" {
		t.Fatalf("the new owner's layout = %+v", got.Layout)
	}
}

// The recovery path for a dead owner: refused until an operator confirms it powered off, then
// relocated from its last reported layout; its stale definition is removed when it returns.
func TestClusterVMMigrateRelocatesAFencedVMAfterConfirmedPowerOff(t *testing.T) {
	l := newMigrateLab(t, "member-1", "running")
	l.reportLayout("member-1")
	l.powerOff("member-1")
	if result := l.move("move-1", "master-1"); result.Status != "failed" || !strings.Contains(result.Error, "has not been confirmed powered off") {
		t.Fatalf("unconfirmed relocation = %+v", result)
	}
	if err := recordClusterHostsPoweredOff(l.master, []string{"member-1"}); err != nil {
		t.Fatal(err)
	}
	result := l.move("move-2", "master-1")
	if result.Status != "succeeded" {
		t.Fatalf("confirmed relocation = %+v", result)
	}
	got := l.record()
	if got.HostID != "master-1" || got.State != "stopped" || got.Epoch != 8 || got.PendingMigration == nil || got.PendingMigration.Stage != clusterVMMigrateReleaseSource {
		t.Fatalf("fenced relocation record = %+v", got)
	}
	if l.libvirt.called("member-1:import") != 0 || l.libvirt.state("master-1", labVMA) != "shut off" {
		t.Fatalf("relocation steps = %v", l.libvirt.calls)
	}
	// The new owner may start it while the old host is still off.
	permit, epoch := "", uint64(0)
	if err := clusterVMLocalBound(l.master, labVMA, "start", "start-1", 0, &permit, false, nil, &epoch); err != nil {
		t.Fatalf("the new owner could not start the relocated VM: %v", err)
	}
	if err := clusterVMLocalBound(l.master, labVMA, "stopped", "start-1", epoch, nil, false, nil, nil); err != nil {
		t.Fatal(err)
	}
	// The old host returns with its stale definition, which the master's tick removes.
	l.powerOn("member-1")
	l.libvirt.set("member-1", labVMA, "shut off")
	l.reconcile()
	if got := l.record(); got.PendingMigration != nil || l.libvirt.state("member-1", labVMA) != "absent" {
		t.Fatalf("returned host was not released: %+v %v", got, l.libvirt.domains)
	}
}

// With the master alive and a member dead, the move itself carries the operator's confirmation
// that the member is powered off. Core relies on it only while the member sends no answer and
// holds no live storage lease; it then records the host powered off and relocates the VM without
// starting it. The returning host cannot start the VM and drops its stale definition.
func TestClusterVMMigrateRelocatesFromADeadMemberConfirmedOffWithTheMove(t *testing.T) {
	l := newMigrateLab(t, "member-1", "running")
	l.reportLayout("member-1")
	hostID := memberRow(t, l.master, "member-1").SanlockHostID
	leaseState, read := "HOST_LIVE", []string{}
	stubClusterSanlockHostState(t, func(lockspace string, id uint64) (string, error) {
		if id != hostID {
			return "", errors.New("read another host's lease")
		}
		read = append(read, lockspace)
		return leaseState, nil
	})
	l.powerOff("member-1")
	if result := l.move("move-1", "master-1"); result.Status != "failed" || !strings.Contains(result.Error, "has not been confirmed powered off") {
		t.Fatalf("unconfirmed relocation = %+v", result)
	}
	for _, state := range []string{"HOST_LIVE", "HOST_FAIL"} {
		leaseState = state
		result := l.moveConfirmedOff("move-"+state, "master-1")
		if result.Status != "failed" || !strings.Contains(result.Error, "holds a live storage lease") {
			t.Fatalf("confirmed relocation with a %s lease = %+v", state, result)
		}
	}
	leaseState = "HOST_UNKNOWN"
	if result := l.moveConfirmedOff("move-unknown", "master-1"); result.Status != "failed" || !strings.Contains(result.Error, "retry in about 2 minutes") {
		t.Fatalf("confirmed relocation with an unknown lease = %+v", result)
	}
	if got := l.record(); got.HostID != "member-1" || got.Epoch != 7 || clusterHostPoweredOff(l.master, "member-1") || l.libvirt.called("master-1:import") != 0 {
		t.Fatalf("a refused confirmation changed something: %+v %v", got, l.libvirt.calls)
	}

	leaseState = "HOST_DEAD"
	if result := l.moveConfirmedOff("move-2", "master-1"); result.Status != "succeeded" {
		t.Fatalf("confirmed relocation = %+v", result)
	}
	got := l.record()
	if got.HostID != "master-1" || got.State != "stopped" || got.Epoch != 8 || got.PendingMigration == nil || got.PendingMigration.Stage != clusterVMMigrateReleaseSource {
		t.Fatalf("relocated record = %+v", got)
	}
	if !clusterHostPoweredOff(l.master, "member-1") || !slices.Contains(read, protocol.ClusterStorageLeaseLockspaceName("cluster-1", "repo-1")) {
		t.Fatalf("confirmation not recorded or lease not read: %v", read)
	}
	if l.libvirt.state("master-1", labVMA) != "shut off" || l.libvirt.called("member-1:import") != 0 {
		t.Fatalf("relocation steps = %v %v", l.libvirt.domains, l.libvirt.calls)
	}

	l.powerOn("member-1")
	l.libvirt.set("member-1", labVMA, "shut off")
	permit, epoch := "", uint64(0)
	if err := clusterVMRequestPeerBound(context.Background(), l.member, labVMA, "start", "start-returned", 0, &permit, false, nil, &epoch); err == nil {
		t.Fatal("the returning host was admitted to start the relocated VM")
	}
	l.reconcile()
	if got := l.record(); got.PendingMigration != nil || l.libvirt.state("member-1", labVMA) != "absent" || clusterHostPoweredOff(l.master, "member-1") {
		t.Fatalf("returned host was not released: %+v %v", got, l.libvirt.domains)
	}
}

// A live move clears the old owner's inventory entry for this VM. If the new owner dies before reporting,
// relocation uses the layout from the move once the operator confirms the host is off.
func TestClusterVMMigrateRelocatesAVMWhoseNewOwnerDiedBeforeReportingIt(t *testing.T) {
	l := newMigrateLab(t, "master-1", "running")
	l.reportLayout("master-1")
	writeClusterVMInventory(t, l.master, "member-1", nil)
	if result := l.move("move-1", "member-1"); result.Status != "succeeded" {
		t.Fatalf("live move = %+v", result)
	}
	for i := 0; i < 3 && l.record().PendingMigration != nil; i++ {
		l.reconcile()
	}
	if got := l.record(); got.HostID != "member-1" || got.PendingMigration != nil {
		t.Fatalf("moved record = %+v", got)
	}
	stubClusterSanlockHostState(t, func(string, uint64) (string, error) { return "HOST_DEAD", nil })
	l.powerOff("member-1")
	if result := l.moveConfirmedOff("move-2", "master-1"); result.Status != "succeeded" {
		t.Fatalf("confirmed relocation from the new owner that never reported = %+v", result)
	}
	if got := l.record(); got.HostID != "master-1" || l.libvirt.state("master-1", labVMA) != "shut off" {
		t.Fatalf("relocated record = %+v, libvirt %v", got, l.libvirt.domains)
	}
}

// A VM on shared LVM is covered by lvmlockd's sanlock lockspace for its volume group, where the
// host has its cluster sanlock host ID; a lease there that is not dead or free refuses the move,
// whether the owner was confirmed off by the move or earlier by promotion.
func TestClusterVMMigrateReadsTheSharedLVMLockspaceOfAPoweredOffOwner(t *testing.T) {
	l := newMigrateLab(t, "member-1", "running")
	const vg = "nex_0123456789abcdef0123456789abcdef"
	writeAppliedClusterStorage(t, l.master, protocol.StorageRegistration{ID: "repo-lvm", ClusterID: "cluster-1", HostID: "master-1", Name: "SAN", Kind: protocol.StorageKindISCSI, Generation: 1, Path: "/dev/" + vg,
		Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: "san.example.test", TargetIQN: "iqn.2026-10.test:shared", LUN: 1,
			WWID: "3600508b400105e210000900000490000", Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: vg}}})
	record := l.record()
	record.Spec.Disks = append(record.Spec.Disks, protocol.VMDisk{StorageID: "repo-lvm", Name: "data", SizeGiB: 1, Bus: "virtio"})
	writeClusterVMRecord(t, l.master, record)
	hostID := memberRow(t, l.master, "member-1").SanlockHostID
	leaseState, read := "HOST_FAIL", []string{}
	stubClusterSanlockHostState(t, func(lockspace string, id uint64) (string, error) {
		if id != hostID {
			return "", errors.New("read another host's lease")
		}
		if lockspace != "lvm_"+vg {
			return "HOST_DEAD", nil
		}
		read = append(read, lockspace)
		return leaseState, nil
	})
	l.powerOff("member-1")
	if result := l.moveConfirmedOff("move-1", "master-1"); result.Status != "failed" || !strings.Contains(result.Error, "holds a live storage lease") {
		t.Fatalf("confirmed relocation with a live LVM lease = %+v", result)
	}
	if !slices.Equal(read, []string{"lvm_" + vg}) || clusterHostPoweredOff(l.master, "member-1") {
		t.Fatalf("lockspaces read = %v", read)
	}
	if err := recordClusterHostsPoweredOff(l.master, []string{"member-1"}); err != nil {
		t.Fatal(err)
	}
	leaseState, read = "HOST_LIVE", nil
	if result := l.move("move-promoted", "master-1"); result.Status != "failed" || !strings.Contains(result.Error, "holds a live storage lease") || !slices.Equal(read, []string{"lvm_" + vg}) {
		t.Fatalf("relocation after an earlier confirmation with a live LVM lease = %+v, read %v", result, read)
	}
	// A free lease passes the check; the move then needs the layout the member last reported.
	leaseState = "HOST_FREE"
	if result := l.moveConfirmedOff("move-2", "master-1"); result.Status != "failed" || !strings.Contains(result.Error, "has no disk layout recorded") || !clusterHostPoweredOff(l.master, "member-1") {
		t.Fatalf("confirmed relocation with a free LVM lease = %+v", result)
	}
}

// The confirmation is refused when the owner answers, and for the master's own VMs, which a
// running master cannot confirm powered off; neither changes the VM or records anything.
func TestClusterVMMigrateRefusesAPoweredOffConfirmationCoreCanContradict(t *testing.T) {
	for _, tc := range []struct{ name, owner, target, want string }{
		{name: "owner answers", owner: "member-1", target: "master-1", want: "answers over the cluster network, so it is not powered off"},
		{name: "master's own VM", owner: "master-1", target: "member-1", want: "a cluster master is confirmed powered off by promoting another member, not with source_powered_off"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newMigrateLab(t, tc.owner, "running")
			l.reportLayout(tc.owner)
			stubClusterSanlockHostState(t, func(string, uint64) (string, error) { return "HOST_DEAD", nil })
			result := l.moveConfirmedOff("move-1", tc.target)
			if result.Status != "failed" || !strings.Contains(result.Error, tc.want) {
				t.Fatalf("move = %+v, want a refusal containing %q", result, tc.want)
			}
			if got := l.record(); got.HostID != tc.owner || got.Epoch != 7 || clusterHostPoweredOff(l.master, tc.owner) || l.libvirt.state(tc.owner, labVMA) != "running" || l.libvirt.called(tc.target+":import") != 0 {
				t.Fatalf("a refused confirmation changed something: %+v %v", got, l.libvirt.calls)
			}
		})
	}
}

// A running VM migrates live. The owner and epoch change only once the target runs it and the
// source no longer does; the steps run in order and each stage is durable before its step.
func TestClusterVMMigrateLiveStageSequence(t *testing.T) {
	l := newMigrateLab(t, "master-1", "running")
	stages := map[string]string{}
	l.libvirt.during = func(host, step string) {
		got := l.record()
		if got.PendingMigration != nil && step != "observe" {
			stages[host+":"+step] = got.PendingMigration.Stage
		}
		if step == "migrate" && (got.HostID != "master-1" || got.Epoch != 7) {
			t.Errorf("the owner changed before the guest moved: %+v", got)
		}
	}
	result := l.move("move-1", "member-1")
	if result.Status != "succeeded" {
		t.Fatalf("live move = %+v", result)
	}
	for call, want := range map[string]string{
		"master-1:export": clusterVMMigratePrepare, "master-1:share": clusterVMMigrateTargetPrepared, "member-1:import": clusterVMMigrateTargetPrepared, "master-1:migrate": clusterVMMigrateMigrating,
		"member-1:adopt": clusterVMMigrateReleaseSource, "master-1:release": clusterVMMigrateReleaseSource, "member-1:activate": clusterVMMigrateReleaseSource,
	} {
		if stages[call] != want {
			t.Errorf("%s ran at stage %q, want %q", call, stages[call], want)
		}
	}
	got := l.record()
	if got.HostID != "member-1" || got.Epoch != 8 || got.State != "running" || got.PendingMigration != nil || got.Spec.HostID != "member-1" {
		t.Fatalf("migrated record = %+v", got)
	}
}

// After an interruption the master decides only from both hosts' libvirt: a guest running on
// both is never cut over and the migration is never issued twice; the outcome follows what
// libvirt shows once it settles.
func TestClusterVMMigrateLiveSettlesFromObservationAfterInterruption(t *testing.T) {
	for _, tc := range []struct {
		name           string
		source, target string // libvirt after the interrupted migration, before it settles
		settle         func(f *fakeMigrateLibvirt)
		owner, status  string
	}{
		{name: "running on both, then target", source: "running", target: "paused",
			settle: func(f *fakeMigrateLibvirt) { f.set("master-1", labVMA, ""); f.set("member-1", labVMA, "running") }, owner: "member-1"},
		{name: "running on both, then source", source: "running", target: "running",
			settle: func(f *fakeMigrateLibvirt) { f.set("member-1", labVMA, "") }, owner: "master-1", status: "failed"},
		{name: "running on neither, then moved", source: "shut off", target: "shut off",
			settle: func(f *fakeMigrateLibvirt) { f.set("master-1", labVMA, "") }, owner: "member-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newMigrateLab(t, "master-1", "running")
			l.libvirt.onMigrate = func(string, string) {
				l.libvirt.set("master-1", labVMA, tc.source)
				l.libvirt.set("member-1", labVMA, tc.target)
			}
			l.libvirt.fail["master-1:migrate"] = errors.New("migration connection lost")
			result := l.move("move-1", "member-1")
			if result.Status != "running" {
				t.Fatalf("ambiguous live move = %+v", result)
			}
			if got := l.record(); got.HostID != "master-1" || got.Epoch != 7 || got.PendingMigration == nil || got.PendingMigration.Stage != clusterVMMigrateMigrating {
				t.Fatalf("ambiguous move changed the owner: %+v", got)
			}
			if again := l.move("move-1", "member-1"); again.Status != "running" || l.libvirt.called("master-1:migrate") != 1 {
				t.Fatalf("a redelivered command re-issued the migration: %+v %v", again, l.libvirt.calls)
			}
			tc.settle(l.libvirt)
			l.reconcile()
			got := l.record()
			if got.HostID != tc.owner || got.PendingMigration != nil || l.libvirt.called("master-1:migrate") != 1 {
				t.Fatalf("settled record = %+v, calls %v", got, l.libvirt.calls)
			}
			if tc.status == "failed" && (got.LastMigration == nil || got.LastMigration.Status != "failed" || l.libvirt.called("member-1:abort") != 1) {
				t.Fatalf("an undone move left no failure receipt or target cleanup: %+v %v", got, l.libvirt.calls)
			}
			if tc.owner == "member-1" && got.Epoch != 8 {
				t.Fatalf("cutover epoch = %d", got.Epoch)
			}
		})
	}
}

// A failed live migration that left the guest on the source is undone on the target, and the
// VM keeps its owner and epoch.
func TestClusterVMMigrateLiveFailureIsUndoneOnTheTarget(t *testing.T) {
	l := newMigrateLab(t, "master-1", "running")
	l.libvirt.onMigrate = func(string, string) {}
	l.libvirt.fail["master-1:migrate"] = errors.New("target refused the incoming guest")
	result := l.move("move-1", "member-1")
	if result.Status != "failed" || !strings.Contains(result.Error, "target refused the incoming guest") {
		t.Fatalf("failed live move = %+v", result)
	}
	got := l.record()
	if got.HostID != "master-1" || got.Epoch != 7 || got.PendingMigration != nil || l.libvirt.called("member-1:abort") != 1 || l.libvirt.called("master-1:activate") != 1 {
		t.Fatalf("failed live move = %+v, calls %v", got, l.libvirt.calls)
	}
}

func TestClusterVMMigrateFailedLiveMoveRemovesInactiveTarget(t *testing.T) {
	for _, source := range []string{"master-1", "member-1"} {
		t.Run(source, func(t *testing.T) {
			l := newMigrateLab(t, source, "running")
			target := "member-1"
			if source == target {
				target = "master-1"
			}
			before := l.record()
			l.libvirt.onMigrate = func(string, string) { l.libvirt.set(target, labVMA, "shut off") }
			l.libvirt.fail[source+":migrate"] = errors.New("target refused the incoming guest")
			l.libvirt.fail[target+":job-idle"] = errors.New("incoming migration is still ending")
			if result := l.move("move-1", target); result.Status != "running" || l.record().PendingMigration == nil {
				t.Fatalf("unfinished native job settled the move: %+v", result)
			}
			l.awaitTransfer()
			if l.libvirt.called(target+":abort") != 0 || l.libvirt.held(source, labVMA) != "sy" {
				t.Fatal("rollback raced an unfinished incoming migration")
			}
			delete(l.libvirt.fail, target+":job-idle")
			ended := l.reconcile()
			got := l.record()
			if len(ended) != 1 || ended[0].Status != "failed" || got.PendingMigration != nil ||
				got.HostID != source || got.Epoch != before.Epoch || !sameJSON(t, got.Spec, before.Spec) {
				t.Fatalf("ended migration left the original VM locked or changed: %+v %+v", ended, got)
			}
			if l.libvirt.state(target, labVMA) != "absent" || l.libvirt.state(source, labVMA) != "running" ||
				l.libvirt.held(source, labVMA) != "ey" || l.libvirt.held(target, labVMA) != "" {
				t.Fatalf("rollback did not restore exclusive source execution: %v", l.libvirt.calls)
			}
			l.libvirt.inOrder(t, source+":detach", source+":migrate", target+":abort", source+":attach")
			for _, action := range []string{"define", "delete-check"} {
				if err := clusterVMRequestPeerBound(context.Background(), l.host(source), labVMA, action, "after-failure-"+action, 0, nil, false, &got.Spec, nil); err != nil {
					t.Fatalf("%s remained blocked after failure: %v", action, err)
				}
			}
			if replay := l.move("move-1", target); replay.Status != "failed" || l.libvirt.called(source+":migrate") != 1 {
				t.Fatalf("failed request replay launched another migration: %+v", replay)
			}
			l.libvirt.onMigrate = nil
			delete(l.libvirt.fail, source+":migrate")
			if retry := l.move("move-2", target); retry.Status != "succeeded" || l.record().HostID != target {
				t.Fatalf("new migration stayed blocked after rollback: %+v", retry)
			}
			l.awaitTransfer()
		})
	}
}

// A TPM VM moves like any other. A relocation mounts the TPM
// container the VM had; a live move leaves it with the per-operation container the target
// filled from the migration stream, which the record names from cutover, and the source drops
// its own container. A failed live move removes the target's incoming container.
func TestClusterVMMigrateMovesATPMVM(t *testing.T) {
	own := func(l *migrateLab) string { return l.libvirt.storage.Path + "/nex/vms/" + labVMAFolder + "/tpm.img" }
	withTPM := func(l *migrateLab) {
		record := l.record()
		record.Spec.Boot.TPM = protocol.TPM20
		writeClusterVMRecord(t, l.master, record)
	}
	t.Run("stopped", func(t *testing.T) {
		l := newMigrateLab(t, "master-1", "stopped")
		withTPM(l)
		if result := l.move("move-1", "member-1"); result.Status != "succeeded" {
			t.Fatalf("move = %+v", result)
		}
		if got := l.record(); got.HostID != "member-1" || got.Layout == nil || got.Layout.TPM != own(l) || !slices.Equal(l.libvirt.tpmSteps, []string{"member-1:import:" + own(l)}) {
			t.Fatalf("relocated TPM VM = %+v, TPM steps %v", got.Layout, l.libvirt.tpmSteps)
		}
	})
	t.Run("live", func(t *testing.T) {
		l := newMigrateLab(t, "master-1", "running")
		withTPM(l)
		if result := l.move("move-1", "member-1"); result.Status != "succeeded" {
			t.Fatalf("move = %+v", result)
		}
		incoming := vmhost.MigrationTPMContainer(own(l), "move-1")
		if got := l.record(); got.HostID != "member-1" || got.Layout == nil || got.Layout.TPM != incoming || incoming == own(l) ||
			!slices.Equal(l.libvirt.tpmSteps, []string{"member-1:import:" + incoming, "master-1:release:own"}) {
			t.Fatalf("live-moved TPM VM = %+v, TPM steps %v", got.Layout, l.libvirt.tpmSteps)
		}
	})
	t.Run("failed live", func(t *testing.T) {
		l := newMigrateLab(t, "master-1", "running")
		withTPM(l)
		l.libvirt.onMigrate = func(string, string) {}
		l.libvirt.fail["master-1:migrate"] = errors.New("target refused the incoming guest")
		if result := l.move("move-1", "member-1"); result.Status != "failed" {
			t.Fatalf("move = %+v", result)
		}
		incoming := vmhost.MigrationTPMContainer(own(l), "move-1")
		if got := l.record(); got.HostID != "master-1" || !slices.Contains(l.libvirt.tpmSteps, "member-1:abort:"+incoming) || slices.Contains(l.libvirt.tpmSteps, "master-1:release:own") {
			t.Fatalf("failed live move of a TPM VM = %+v, TPM steps %v", got, l.libvirt.tpmSteps)
		}
	})
}

// Between an Intel and an AMD host a VM moves live only when its guest already sees the fixed
// Intel vendor. A stopped move of a portable cluster CPU gives it that vendor; a running guest that
// lacks it, or copies its host's CPU, is refused before any host changes anything, with one short
// line that leads with what to do.
func TestClusterVMMigrateBetweenCPUVendors(t *testing.T) {
	previous := clusterMigrationHostVendor
	t.Cleanup(func() { clusterMigrationHostVendor = previous })
	hosts := map[string]string{"master-1": "Intel"}
	clusterMigrationHostVendor = func(_ context.Context, _ *Store, _ protocol.ClusterMembership, host string) (string, error) {
		if hosts[host] == "" {
			return "", errors.New("member CPU vendor could not be established")
		}
		return hosts[host], nil
	}
	withCPU := func(l *migrateLab, model, vendor string) {
		record := l.record()
		record.Spec.CPU.Model, record.Spec.CPU.VendorID = model, vendor
		writeClusterVMRecord(t, l.master, record)
	}
	for _, tc := range []struct {
		name, state, model, vendor string
		target                     string
		wantVendor, refusal        string
	}{
		{name: "stopped named model gets the fixed vendor", state: "stopped", model: "qemu64", target: "AMD", wantVendor: protocol.GuestCPUVendorIntel},
		{name: "stopped host model is kept", state: "stopped", model: "host-model", target: "AMD"},
		{name: "stopped vendor-specific named model is kept", state: "stopped", model: "EPYC", target: "AMD"},
		{name: "stopped move between Intel hosts is kept", state: "stopped", model: "qemu64", target: "Intel"},
		{name: "running guest with the fixed vendor moves live", state: "running", model: "qemu64", vendor: protocol.GuestCPUVendorIntel, target: "AMD", wantVendor: protocol.GuestCPUVendorIntel},
		{name: "fixed vendor does not need the physical vendor", state: "running", model: "qemu64", vendor: protocol.GuestCPUVendorIntel, wantVendor: protocol.GuestCPUVendorIntel},
		{name: "running named model without it is refused", state: "running", model: "qemu64", target: "AMD", refusal: "^Shut this VM down and start it again once to move it live between Intel and AMD hosts, or move it while it is off$"},
		{name: "running host passthrough is refused", state: "running", model: "host-passthrough", target: "AMD", refusal: "^Shut this VM down and set its CPU model to Cluster CPU baseline"},
		{name: "running vendor-specific named model is refused", state: "running", model: "EPYC", target: "AMD", refusal: "^Shut this VM down and set its CPU model to Cluster CPU baseline"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hosts["member-1"] = tc.target
			l := newMigrateLab(t, "master-1", tc.state)
			withCPU(l, tc.model, tc.vendor)
			result := l.move("move-1", "member-1")
			got := l.record()
			if tc.refusal != "" {
				if result.Status != "failed" || !regexp.MustCompile(tc.refusal).MatchString(result.Error) || got.HostID != "master-1" || got.Spec.CPU.VendorID != tc.vendor || l.libvirt.called("member-1:import") != 0 || l.libvirt.called("master-1:migrate") != 0 {
					t.Fatalf("refused move = %+v, record %+v, calls %v", result, got.Spec.CPU, l.libvirt.calls)
				}
				return
			}
			if result.Status != "succeeded" || got.HostID != "member-1" || got.Spec.CPU.Model != tc.model || got.Spec.CPU.VendorID != tc.wantVendor {
				t.Fatalf("move = %+v, CPU after it %+v", result, got.Spec.CPU)
			}
		})
	}
}

// A target whose Core predates TPM containers would define the VM with an empty TPM of its
// own; its import confirms no TPM container, so the move is refused and undone there.
func TestClusterVMMigrateRefusesATargetThatDoesNotCarryTheTPM(t *testing.T) {
	for _, state := range []string{"stopped", "running"} {
		t.Run(state, func(t *testing.T) {
			l := newMigrateLab(t, "master-1", state)
			record := l.record()
			record.Spec.Boot.TPM = protocol.TPM20
			writeClusterVMRecord(t, l.master, record)
			l.libvirt.withoutTPM["member-1"] = true
			result := l.move("move-1", "member-1")
			if result.Status != "failed" || !strings.Contains(result.Error, "did not confirm it carries the VM's TPM state") {
				t.Fatalf("move to a target without TPM containers = %+v", result)
			}
			if got := l.record(); got.HostID != "master-1" || got.Epoch != record.Epoch || l.libvirt.called("member-1:abort") != 1 || l.libvirt.called("master-1:migrate") != 0 {
				t.Fatalf("refused TPM move = %+v, calls %v", got, l.libvirt.calls)
			}
		})
	}
}

// An unanswering source is never evidence the guest left it: the move waits, and the operator's
// powered-off confirmation, re-requesting the same move, is what lets it cut over.
func TestClusterVMMigrateUnreachableSourceNeverAuthorizesTheTarget(t *testing.T) {
	l := newMigrateLab(t, "member-1", "running")
	l.libvirt.onMigrate = func(source, vmID string) {
		l.libvirt.set("master-1", vmID, "running")
		l.powerOff("member-1")
	}
	l.libvirt.fail["member-1:migrate"] = errors.New("connection lost")
	if result := l.move("move-1", "master-1"); result.Status != "needs_attention" || !strings.Contains(result.Error, "host member-1 is not answering") {
		t.Fatalf("move with an unanswering source = %+v", result)
	}
	l.reconcile()
	if got := l.record(); got.HostID != "member-1" || got.PendingMigration == nil {
		t.Fatalf("an unanswering source let the target take the VM: %+v", got)
	}
	if result := l.run(l.confirmation("confirm-1", "master-1", "move-1", "member-1")); result.Status != "succeeded" || !clusterHostPoweredOff(l.master, "member-1") {
		t.Fatalf("confirmation of the dead source = %+v", result)
	}
	l.reconcile()
	if got := l.record(); got.HostID != "master-1" || got.State != "running" || got.PendingMigration == nil || got.PendingMigration.Stage != clusterVMMigrateReleaseSource {
		t.Fatalf("confirmed-off source did not cut over: %+v", got)
	}
}

// A relocation whose target answer was lost keeps its record and finishes from the tick; the
// target's import is safe to repeat.
func TestClusterVMMigrateRelocationResumesAfterALostTargetReply(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	l.drop("member-1", clusterVMMigratePath)
	if result := l.move("move-1", "member-1"); result.Status != "needs_attention" {
		t.Fatalf("move with lost target replies = %+v", result)
	}
	if got := l.record(); got.HostID != "master-1" || got.PendingMigration == nil || got.PendingMigration.Stage != clusterVMMigrateTargetDefined {
		t.Fatalf("interrupted relocation record = %+v", got)
	}
	l.drop("member-1", "")
	l.reconcile()
	if got := l.record(); got.HostID != "member-1" || got.PendingMigration != nil || l.libvirt.state("member-1", labVMA) != "shut off" {
		t.Fatalf("resumed relocation = %+v %v", got, l.libvirt.domains)
	}
}

// While a move is recorded the VM's owner cannot start or update it, and no second move
// begins; once the owner has moved and the target holds the VM, the new owner can start it.
func TestClusterVMMigrateSerializesOtherTransitions(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	record := l.record()
	record.PendingMigration = &clusterVMPendingMigration{OperationID: "move-1", SourceHostID: "master-1", TargetHostID: "member-1", Stage: clusterVMMigrateTargetDefined}
	writeClusterVMRecord(t, l.master, record)
	permit, epoch := "", uint64(0)
	if err := clusterVMLocalBound(l.master, labVMA, "start", "start-1", 0, &permit, false, nil, &epoch); err == nil || !strings.Contains(err.Error(), "is being moved to host member-1") {
		t.Fatalf("start during a move = %v", err)
	}
	next := record.Spec
	next.Revision++
	if err := reserveClusterVMUpdate(&record, "master-1", "update-1", next); err == nil {
		t.Fatal("an update was reserved during a move")
	}
	snapshot := clusterVMRequest{VMID: labVMA, Action: "snapshot-reserve", OperationID: "snapshot-1", VM: &record.Spec,
		Snapshot: &protocol.VMSnapshotRequest{Name: "during-move"}, SnapshotCreatedAt: time.Now().UTC(), IntentSHA256: strings.Repeat("a", 64), OwnerOperationOrder: 1}
	clusterVMMu.Lock()
	_, err := reserveClusterVMSnapshotLocked(l.master, "master-1", snapshot)
	clusterVMMu.Unlock()
	if err == nil || !strings.Contains(err.Error(), "is being moved to host member-1") {
		t.Fatalf("snapshot during a move = %v", err)
	}
	if result := l.move("move-2", "member-1"); result.Status != "failed" || !strings.Contains(result.Error, "already being migrated") {
		t.Fatalf("second move = %+v", result)
	}
	record = l.record()
	record.HostID, record.Spec.HostID, record.PendingMigration.Stage, record.PendingMigration.Adopted = "member-1", "member-1", clusterVMMigrateReleaseSource, true
	record.PendingMigration.Activated = true
	writeClusterVMRecord(t, l.master, record)
	if err := clusterVMRequestPeerBound(context.Background(), l.member, labVMA, "start", "start-2", 0, &permit, false, nil, &epoch); err != nil {
		t.Fatalf("the new owner could not start after cutover: %v", err)
	}
}

// While a move is recorded both hosts define the VM; owner seeding leaves it to the move
// instead of refusing the whole cluster's inventory as a duplicate owner.
func TestClusterVMOwnerSeedingLeavesAMovingVMToTheMove(t *testing.T) {
	l := newMigrateLab(t, "master-1", "running")
	record := l.record()
	moved := record.Spec
	moved.HostID, moved.Revision = "member-1", record.Spec.Revision+1
	membership, err := Membership(l.master)
	if err != nil {
		t.Fatal(err)
	}
	writeClusterVMInventory(t, l.master, "master-1", []protocol.VMCreateSpec{record.Spec})
	writeClusterVMInventory(t, l.master, "member-1", []protocol.VMCreateSpec{moved})
	var seeded clusterVMState
	seed := func() error {
		clusterVMMu.Lock()
		defer clusterVMMu.Unlock()
		state, err := loadClusterVMs(l.master)
		if err != nil {
			t.Fatal(err)
		}
		err = seedClusterVMOwners(l.master, membership, &state, "member-1", clusterMasterSharedStorage(l.master))
		seeded = state
		return err
	}
	// Without a move, the other host's report holds only that VM: its record keeps its owner.
	if err := seed(); err != nil || seeded.VMs[labVMA].HostID != "master-1" || seeded.VMs[labVMA].Spec.Revision != record.Spec.Revision {
		t.Fatalf("a VM defined on two hosts without a move: %v, record %+v", err, seeded.VMs[labVMA])
	}
	record.PendingMigration = &clusterVMPendingMigration{OperationID: "move-1", SourceHostID: "master-1", TargetHostID: "member-1", Stage: clusterVMMigrateMigrating, Next: moved}
	writeClusterVMRecord(t, l.master, record)
	if err := seed(); err != nil {
		t.Fatalf("owner seeding refused a VM that is being moved: %v", err)
	}
}

// A failed move whose target still owes its undo leaves the VM its source's: the target's stale
// report is still left to the move, and the owner's own observation settles the VM's state.
func TestClusterVMOwnerSeedingHearsTheOwnerOfAFailedMoveStillUndoingItsTarget(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	record := l.record()
	moved := record.Spec
	moved.HostID, moved.Revision = "member-1", record.Spec.Revision+1
	record.PendingMigration = &clusterVMPendingMigration{OperationID: "move-1", SourceHostID: "master-1", TargetHostID: "member-1", Stage: clusterVMMigrateAbortTarget, Next: moved}
	writeClusterVMRecord(t, l.master, record)
	writeClusterVMInventory(t, l.master, "master-1", []protocol.VMCreateSpec{record.Spec})
	writeClusterVMInventory(t, l.master, "member-1", []protocol.VMCreateSpec{moved})
	membership, err := Membership(l.master)
	if err != nil {
		t.Fatal(err)
	}
	clusterVMMu.Lock()
	state, err := loadClusterVMs(l.master)
	if err == nil {
		inventory := state.Inventory["master-1"]
		inventory.Observed = map[string]string{labVMA: "running"}
		state.Inventory["master-1"] = inventory
		err = seedClusterVMOwners(l.master, membership, &state, "master-1", clusterMasterSharedStorage(l.master))
	}
	clusterVMMu.Unlock()
	if err != nil {
		t.Fatalf("owner seeding during the target's undo: %v", err)
	}
	if got := state.VMs[labVMA]; got.HostID != "master-1" || got.State != "running" {
		t.Fatalf("the owner's observation was not heard: %+v", got)
	}
}

// A live move of a running VM on shared LVM: the guest holds its volumes exclusively, and
// lvmlockd grants the target its shared activation only after the source converts to shared.
func TestClusterVMMigrateLiveSharesTheSourceVolumesBeforeTheTargetImports(t *testing.T) {
	l := newMigrateLab(t, "master-1", "running")
	if result := l.move("move-1", "member-1"); result.Status != "succeeded" {
		t.Fatalf("live move of an exclusively held guest = %+v, calls %v", result, l.libvirt.calls)
	}
	if l.libvirt.held("member-1", labVMA) != "ey" || l.libvirt.held("master-1", labVMA) != "" {
		t.Fatalf("volume locks after the move: %v", l.libvirt.locks)
	}
}

// A failed live move of a guest that has since stopped on its source releases the source's
// volumes instead of holding them exclusively, which would refuse its start anywhere else.
func TestClusterVMMigrateFailedLiveMoveReleasesAStoppedSourceVolumes(t *testing.T) {
	l := newMigrateLab(t, "master-1", "running")
	l.libvirt.onMigrate = func(source, vmID string) { l.libvirt.set(source, vmID, "shut off") }
	l.libvirt.fail["master-1:migrate"] = errors.New("guest stopped during the migration")
	if result := l.move("move-1", "member-1"); result.Status != "failed" {
		t.Fatalf("failed live move = %+v", result)
	}
	if l.libvirt.called("master-1:activate") != 0 || l.libvirt.called("master-1:deactivate") != 1 || l.libvirt.held("master-1", labVMA) != "" {
		t.Fatalf("source volumes after the failed move: %v, calls %v", l.libvirt.locks, l.libvirt.calls)
	}
}

// A guest that shut itself down still holds its volumes exclusively on its owner until the
// owner's own pass releases them. A stopped relocation has the owner release them before the
// target activates them; an owner that refuses keeps the VM, and the target imports nothing.
func TestClusterVMMigrateStoppedRelocationReleasesTheSourceVolumesFirst(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	if err := l.libvirt.lock("master-1", labVMA, "ey"); err != nil {
		t.Fatal(err)
	}
	if result := l.move("move-1", "member-1"); result.Status != "succeeded" {
		t.Fatalf("relocation of a guest still holding its volumes = %+v, calls %v", result, l.libvirt.calls)
	}
	if l.libvirt.called("master-1:deactivate") != 1 || l.libvirt.held("master-1", labVMA) != "" || l.libvirt.held("member-1", labVMA) != "" {
		t.Fatalf("volume locks after the relocation: %v, calls %v", l.libvirt.locks, l.libvirt.calls)
	}

	l = newMigrateLab(t, "master-1", "stopped")
	l.libvirt.fail["master-1:deactivate"] = errors.New("VM is not confirmed shut off; its volumes stay active")
	if result := l.move("move-1", "member-1"); result.Status != "failed" || !strings.Contains(result.Error, "not confirmed shut off") {
		t.Fatalf("relocation the owner refused to release = %+v", result)
	}
	if got := l.record(); got.HostID != "master-1" || got.PendingMigration != nil || l.libvirt.called("member-1:import") != 0 {
		t.Fatalf("a refused release moved the VM: %+v, calls %v", got, l.libvirt.calls)
	}
}

// A source that died during a live move is confirmed powered off by re-requesting the same move
// with the confirmation, and the move then settles from the target alone: a target that never
// received the guest fails the move, leaving the VM fenced on its owner to be relocated; a
// target holding the finished migration's definition takes the VM stopped.
func TestClusterVMMigrateSettlesALiveMoveWhoseSourceIsConfirmedOff(t *testing.T) {
	for _, tc := range []struct{ name, target, owner, status, state string }{
		{name: "target never received it", target: "", owner: "member-1", status: "failed", state: "running"},
		{name: "target holds the finished migration", target: "shut off", owner: "master-1", status: "succeeded", state: "stopped"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newMigrateLab(t, "member-1", "running")
			l.libvirt.onMigrate = func(_, vmID string) {
				l.libvirt.set("master-1", vmID, tc.target)
				l.powerOff("member-1")
			}
			l.libvirt.fail["member-1:migrate"] = errors.New("connection lost")
			if result := l.move("move-1", "master-1"); result.Status != "needs_attention" || !strings.Contains(result.Error, "host member-1 is not answering") {
				t.Fatalf("move whose source died = %+v", result)
			}
			if result := l.run(l.confirmation("confirm-1", "master-1", "move-1", "member-1")); result.Status != "succeeded" {
				t.Fatalf("confirmation of the dead source = %+v", result)
			}
			ended := l.reconcile()
			got := l.record()
			if got.HostID != tc.owner || got.State != tc.state || got.LastMigration == nil || got.LastMigration.Status != tc.status || clusterVMMigrationBusy(got) != nil {
				t.Fatalf("settled record = %+v, calls %v", got, l.libvirt.calls)
			}
			if len(ended) != 1 || ended[0].OperationID != "move-1" || ended[0].Status != tc.status {
				t.Fatalf("the settled move was not reported: %+v", ended)
			}
			if tc.status == "failed" && (got.PendingMigration != nil || l.libvirt.called("master-1:abort") != 1) {
				t.Fatalf("the failed move was not undone on the target: %+v %v", got, l.libvirt.calls)
			}
		})
	}
}

// A target that died during a move keeps the move recorded until the operator confirms it
// powered off by naming the target and the exact move. The move then fails and the VM stays
// usable on its source; the undo still runs
// when the target answers again.
func TestClusterVMMigrateFailsAMoveWhoseTargetIsConfirmedOff(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	l.libvirt.during = func(host, step string) {
		if host == "member-1" && step == "import" {
			l.libvirt.set("member-1", labVMA, "shut off")
			l.powerOff("member-1")
		}
	}
	l.libvirt.fail["member-1:import"] = errors.New("host lost power")
	if result := l.move("move-1", "member-1"); result.Status != "needs_attention" {
		t.Fatalf("move with a vanished target = %+v", result)
	}
	l.libvirt.during = nil
	// Only the operator can say that host is powered off: the tick keeps the move needing attention.
	if ended := l.reconcile(); len(ended) != 1 || ended[0].Status != "needs_attention" || l.record().PendingMigration == nil || clusterVMMigrationBusy(l.record()) == nil {
		t.Fatalf("a silent, unconfirmed target settled the move: %+v %+v", ended, l.record())
	}
	leaseState := "HOST_LIVE"
	stubClusterSanlockHostState(t, func(string, uint64) (string, error) { return leaseState, nil })
	if result := l.run(l.confirmation("confirm-1", "member-1", "move-1", "member-1")); result.Status != "failed" || !strings.Contains(result.Error, "VM "+labVMA+" host member-1 may still be running: it holds a live storage lease") || clusterHostPoweredOff(l.master, "member-1") {
		t.Fatalf("confirmation of a target holding a live lease = %+v", result)
	}
	leaseState = "HOST_DEAD"
	confirm := l.confirmation("confirm-2", "member-1", "move-1", "member-1")
	if admitted := acceptClusterCommand(l.master, ClusterCommandRequest{Command: &confirm}); admitted.Err != nil || admitted.Operation.Status != "pending" {
		t.Fatalf("host-local confirmation was not journaled: %+v", admitted)
	}
	if target, action := journalCommandSummary(l.master.State.HostID, &confirm); target != labVMA || action != "migrate-confirm" {
		t.Fatalf("wrong journal summary for the confirmation: %s %s", target, action)
	}
	// A previous Core reads the same journal and ignores the new payload field.
	// Its worker only runs VM moves with action "migrate".
	var previous struct {
		Journal map[string]struct {
			Command struct {
				Cluster struct{ Action string }
			}
		}
	}
	raw, err := os.ReadFile(filepath.Join(l.master.dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &previous); err != nil {
		t.Fatal(err)
	}
	if got := previous.Journal[confirm.OperationID].Command.Cluster.Action; got != "migrate-confirm" {
		t.Fatalf("previous Core can read the confirmation as a regular move: %q", got)
	}
	confirmed := l.run(confirm)
	if confirmed.Status != "succeeded" || !clusterHostPoweredOff(l.master, "member-1") {
		t.Fatalf("confirmation of the dead target = %+v", confirmed)
	}
	if ended := l.reconcile(); len(ended) != 1 || ended[0].Status != "failed" {
		t.Fatalf("the failed move was not reported once: %+v", ended)
	}
	got := l.record()
	if got.HostID != "master-1" || got.Epoch != 7 || got.LastMigration == nil || got.LastMigration.Status != "failed" ||
		got.PendingMigration == nil || got.PendingMigration.Stage != clusterVMMigrateAbortTarget || clusterVMMigrationBusy(got) != nil {
		t.Fatalf("record after the target was confirmed off = %+v", got)
	}
	if _, moves, _, err := ClusterVMOwnerInventory(l.master); err != nil || len(moves) != 1 || moves[0].Stage != clusterVMMigrateAbortTarget || !moves[0].SourceUndone || moves[0].TargetUndone {
		t.Fatalf("abort-target move not exposed with undo flags: %+v %v", moves, err)
	}
	if ended := l.reconcile(); len(ended) != 0 {
		t.Fatalf("the failure was reported again: %+v", ended)
	}
	if result := l.move("move-1", "member-1"); result.Status != "failed" {
		t.Fatalf("redelivered failed move = %+v", result)
	}
	l.powerOn("member-1")
	l.reconcile()
	if got := l.record(); got.PendingMigration != nil || l.libvirt.state("member-1", labVMA) != "absent" {
		t.Fatalf("the returned target was not undone: %+v %v", got, l.libvirt.domains)
	}

	// Lose the command result after the atomic write. The original move has
	// already ended and the returned host has cleared its powered-off state.
	if err := l.master.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := OpenStore(l.master.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restarted.Close() })
	l.master = restarted
	if got := restarted.State.Journal[confirm.OperationID]; got.Status != "pending" || clusterHostPoweredOff(restarted, "member-1") {
		t.Fatalf("expected an interrupted confirmation and a returned host, got %+v", got)
	}
	completeJournal(restarted, nil, time.Second)
	if got := restarted.State.Journal[confirm.OperationID]; got.Status != "succeeded" || got.Error != "" || !got.ObservedAt.Equal(confirmed.ObservedAt) {
		t.Fatalf("journal did not recover the exact confirmation: %+v", got)
	}
	if got := l.run(confirm); got.Status != "succeeded" || !got.ObservedAt.Equal(confirmed.ObservedAt) || clusterHostPoweredOff(restarted, "member-1") {
		t.Fatalf("replay did not recover the exact result without marking the returned host off: %+v", got)
	}
	changed := l.confirmation(confirm.OperationID, "member-1", "move-1", "member-1")
	changed.Cluster.Migrate.StorageMap = map[string]string{"other-store": "target-store"}
	if got := l.run(changed); got.Status != "failed" || !strings.Contains(got.Error, "used with different input") {
		t.Fatalf("changed replay was accepted: %+v", got)
	}
}

// A powered-off confirmation for a move under way is refused while the host it names answers,
// and records nothing; a powered-off move naming another target is a second move, refused.
func TestClusterVMMigrateRefusesAMoveConfirmationWhileItsHostsAnswer(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	record := l.record()
	record.PendingMigration = &clusterVMPendingMigration{OperationID: "move-1", SourceHostID: "master-1", TargetHostID: "member-1", Stage: clusterVMMigrateTargetDefined, Next: record.Spec}
	writeClusterVMRecord(t, l.master, record)
	if result := l.run(l.confirmation("confirm-1", "member-1", "move-1", "member-1")); result.Status != "failed" || !strings.Contains(result.Error, "host member-1 answers over the cluster network") || clusterHostPoweredOff(l.master, "member-1") {
		t.Fatalf("confirmation while the target answers = %+v", result)
	}
	if result := l.moveConfirmedOff("confirm-2", "master-1"); result.Status != "failed" || !strings.Contains(result.Error, "already being migrated") {
		t.Fatalf("confirmation naming another target = %+v", result)
	}
	if got := l.record(); got.PendingMigration == nil || got.PendingMigration.OperationID != "move-1" || got.PendingMigration.Stage != clusterVMMigrateTargetDefined {
		t.Fatalf("a refused confirmation changed the move: %+v", got)
	}
}

func TestClusterVMMigrateAttestsOnlyNamedParticipants(t *testing.T) {
	l := newMigrateLabOf(t, 3, "member-1", "running")
	record := l.record()
	record.PendingMigration = &clusterVMPendingMigration{OperationID: "move-1", SourceHostID: "member-1", TargetHostID: "member-2", Stage: clusterVMMigrateMigrating, Next: record.Spec}
	writeClusterVMRecord(t, l.master, record)
	l.powerOff("member-2")
	attest := func(target, move string, hosts ...string) protocol.Result {
		return l.run(l.confirmation("confirm-1", target, move, hosts...))
	}
	for _, tc := range []struct {
		target, move, want string
		hosts              []string
	}{
		{"member-2", "move-old", "interrupted move changed", []string{"member-2"}},
		{"member-3", "move-1", "interrupted move changed", []string{"member-2"}},
		{"member-2", "move-1", "not a member participant", []string{"master-1"}},
		{"member-2", "move-1", "not a member participant", []string{"member-3"}},
		{"member-2", "move-1", "host member-1 answers", []string{"member-1"}},
		{"member-2", "move-1", "host member-1 answers", []string{"member-2", "member-1"}},
	} {
		if result := attest(tc.target, tc.move, tc.hosts...); result.Status != "failed" || !strings.Contains(result.Error, tc.want) {
			t.Fatalf("confirmation %+v returned %+v", tc, result)
		}
		if len(clusterHostsPoweredOff(l.master)) != 0 {
			t.Fatal("a refused confirmation recorded a host powered off")
		}
	}
	if result := l.moveConfirmedOff("unnamed", "member-2"); result.Status != "failed" || !strings.Contains(result.Error, "already being migrated") || len(clusterHostsPoweredOff(l.master)) != 0 {
		t.Fatalf("a powered-off move without named hosts confirmed the move: %+v", result)
	}
	l.powerOff("member-1")
	leaseState := "HOST_LIVE"
	stubClusterSanlockHostState(t, func(string, uint64) (string, error) { return leaseState, nil })
	if result := attest("member-2", "move-1", "member-2"); result.Status != "failed" || !strings.Contains(result.Error, "live storage lease") || len(clusterHostsPoweredOff(l.master)) != 0 {
		t.Fatalf("confirmation of a target holding a live lease was accepted: %+v", result)
	}
	leaseState = "HOST_DEAD"
	if result := attest("member-2", "move-1", "member-2"); result.Status != "succeeded" || !clusterHostPoweredOff(l.master, "member-2") || clusterHostPoweredOff(l.master, "member-1") {
		t.Fatalf("confirmation did not record exactly the named target: %+v", result)
	}
	if got := l.record(); got.HostID != record.HostID || got.PendingMigration.OperationID != "move-1" || got.PendingMigration.Stage != clusterVMMigrateMigrating {
		t.Fatalf("confirmation changed the move: %+v", got)
	}
}

func TestClusterVMMigrateAttestationRejectsStageChangeDuringProbe(t *testing.T) {
	l := newMigrateLab(t, "master-1", "running")
	record := l.record()
	record.PendingMigration = &clusterVMPendingMigration{OperationID: "move-1", SourceHostID: "master-1", TargetHostID: "member-1", Stage: clusterVMMigrateMigrating, Next: record.Spec}
	writeClusterVMRecord(t, l.master, record)
	l.powerOff("member-1")
	stubClusterSanlockHostState(t, func(string, uint64) (string, error) {
		record.PendingMigration.Stage = clusterVMMigrateReleaseSource
		writeClusterVMRecord(t, l.master, record)
		return "HOST_DEAD", nil
	})
	cmd := l.confirmation("confirm-1", "member-1", "move-1", "member-1")
	if result := l.run(cmd); result.Status != "failed" || !strings.Contains(result.Error, "interrupted move changed") || clusterHostPoweredOff(l.master, "member-1") {
		t.Fatalf("confirmation was recorded for a move that advanced during checks: %+v", result)
	}
	if result := l.run(cmd); result.Status != "failed" || !strings.Contains(result.Error, "interrupted move changed") {
		t.Fatalf("confirmation accepted a move already at release-source: %+v", result)
	}
}

func TestClusterVMMigrateAttestationRequiresAnAuthenticatedProbe(t *testing.T) {
	l := newMigrateLab(t, "master-1", "running")
	record := l.record()
	record.PendingMigration = &clusterVMPendingMigration{OperationID: "move-1", SourceHostID: "master-1", TargetHostID: "member-1", Stage: clusterVMMigrateMigrating, Next: record.Spec}
	writeClusterVMRecord(t, l.master, record)
	peer := peerState(t, l.master)
	peer.CertificatePEM = ""
	if err := saveClusterPeer(l.master, peer); err != nil {
		t.Fatal(err)
	}
	result := l.run(l.confirmation("confirm-1", "member-1", "move-1", "member-1"))
	if result.Status != "failed" || !strings.Contains(result.Error, "authenticated cluster peer probe is unavailable for host member-1") || clusterHostPoweredOff(l.master, "member-1") {
		t.Fatalf("confirmation accepted without a peer probe: %+v", result)
	}
}

func TestClusterVMMigrateAttestationRefusesPeerThatClosesAfterTLS(t *testing.T) {
	l := newMigrateLab(t, "master-1", "running")
	record := l.record()
	record.PendingMigration = &clusterVMPendingMigration{OperationID: "move-1", SourceHostID: "master-1", TargetHostID: "member-1", Stage: clusterVMMigrateMigrating, Next: record.Spec}
	writeClusterVMRecord(t, l.master, record)
	l.transferLab.intercept.Store(func(host string, r *http.Request) {
		if host == "member-1" && r.URL.Path == clusterVMMigratePath {
			panic(http.ErrAbortHandler)
		}
	})
	result := l.run(l.confirmation("confirm-1", "member-1", "move-1", "member-1"))
	if result.Status != "failed" || !strings.Contains(result.Error, "host member-1 answers") || clusterHostPoweredOff(l.master, "member-1") {
		t.Fatalf("authenticated peer disconnect was treated as silence: %+v", result)
	}
}

func TestClusterVMMigrateAttestationRecoversPublishedReceipt(t *testing.T) {
	l := newMigrateLab(t, "master-1", "running")
	record := l.record()
	record.PendingMigration = &clusterVMPendingMigration{OperationID: "move-1", SourceHostID: "master-1", TargetHostID: "member-1", Stage: clusterVMMigrateMigrating, Next: record.Spec}
	writeClusterVMRecord(t, l.master, record)
	l.powerOff("member-1")
	save := saveClusterHostsPoweredOff
	t.Cleanup(func() { saveClusterHostsPoweredOff = save })
	saveClusterHostsPoweredOff = func(s *Store, state clusterVMState) error {
		if err := save(s, state); err != nil {
			return err
		}
		return errors.New("post-rename directory sync failed")
	}
	cmd := l.confirmation("confirm-1", "member-1", "move-1", "member-1")
	clusterVMMu.Lock()
	observeClusterHostLivenessLocked(l.master, "member-1")
	clusterVMMu.Unlock()
	syncDir := syncClusterVMMigrationConfirmation
	setAgentSeam(t, &syncClusterVMMigrationConfirmation, func(string) error { return errors.New("directory sync failed again") })
	first := l.run(cmd)
	if first.Status != "needs_attention" || !clusterHostPoweredOff(l.master, "member-1") {
		t.Fatalf("published receipt failed to apply its liveness proof: %+v", first)
	}
	syncClusterVMMigrationConfirmation = syncDir
	retry := l.run(cmd)
	if retry.Status != "succeeded" || !clusterHostPoweredOff(l.master, "member-1") {
		t.Fatalf("published receipt failed to settle: first=%+v retry=%+v", first, retry)
	}
	saveClusterHostsPoweredOff = save
	if err := clearClusterHostPoweredOff(l.master, "member-1"); err != nil {
		t.Fatal(err)
	}
	if result := l.run(cmd); result.Status != "succeeded" || !result.ObservedAt.Equal(retry.ObservedAt) || clusterHostPoweredOff(l.master, "member-1") {
		t.Fatalf("replaying the receipt revived a superseded power-off confirmation: %+v", result)
	}
}

func TestClusterVMMigrateAttestationRefusesDiskCopy(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	record := l.record()
	record.PendingMigration = &clusterVMPendingMigration{OperationID: "move-1", SourceHostID: "master-1", TargetHostID: "member-1", Stage: clusterVMMigrateCopyDisks, Next: record.Spec}
	writeClusterVMRecord(t, l.master, record)
	l.powerOff("member-1")
	if result := l.run(l.confirmation("confirm-1", "member-1", "move-1", "member-1")); result.Status != "failed" || !strings.Contains(result.Error, "while Core is copying disks") {
		t.Fatalf("disk copy accepted a powered-off confirmation: %+v", result)
	}
	state, err := loadClusterVMs(l.master)
	if err != nil || len(state.PoweredOff) != 0 || len(state.MigrationConfirmations) != 0 || !reflect.DeepEqual(state.VMs[labVMA].PendingMigration, record.PendingMigration) {
		t.Fatalf("confirmation changed durable state during disk copy: %+v, %v", state, err)
	}
}

// A failed live move stays recorded until the source has taken its still running guest's volumes
// back exclusively and plugged its console clipboard channel back in.
func TestClusterVMMigrateFailedLiveMoveWaitsForTheSourceToRecover(t *testing.T) {
	l := newMigrateLab(t, "master-1", "running")
	l.libvirt.onMigrate = func(string, string) {}
	l.libvirt.fail["master-1:migrate"] = errors.New("target refused the incoming guest")
	l.libvirt.fail["master-1:activate"] = errors.New("a migration job is still active")
	if result := l.move("move-1", "member-1"); result.Status != "needs_attention" || !strings.Contains(result.Error, "has not yet taken its guest's volumes back exclusively or restored its console clipboard channel") {
		t.Fatalf("failed live move whose source did not recover = %+v", result)
	}
	if got := l.record(); got.HostID != "master-1" || got.PendingMigration == nil || l.libvirt.held("master-1", labVMA) != "sy" {
		t.Fatalf("a failed live move ended before its source recovered: %+v, locks %v", got, l.libvirt.locks)
	}
	delete(l.libvirt.fail, "master-1:activate")
	if ended := l.reconcile(); len(ended) != 1 || ended[0].OperationID != "move-1" || ended[0].Status != "failed" {
		t.Fatalf("the failed move was not reported once its source recovered: %+v", ended)
	}
	if got := l.record(); got.HostID != "master-1" || got.Epoch != 7 || got.PendingMigration != nil || l.libvirt.held("master-1", labVMA) != "ey" || l.libvirt.called("master-1:attach") != 1 {
		t.Fatalf("source after the failed move = %+v, locks %v, calls %v", got, l.libvirt.locks, l.libvirt.calls)
	}
}

// A host that answers, with any HTTP status, is running: it is never taken as unreachable, and
// an operator's earlier powered-off confirmation no longer lets its VM move without it.
func TestClusterVMMigrateNeverTakesAnAnsweringHostAsPoweredOff(t *testing.T) {
	l := newMigrateLab(t, "member-1", "running")
	l.reportLayout("member-1")
	if err := recordClusterHostsPoweredOff(l.master, []string{"member-1"}); err != nil {
		t.Fatal(err)
	}
	l.drop("member-1", "!"+clusterVMMigratePath)
	result := l.move("move-1", "master-1")
	if result.Status != "failed" || !strings.Contains(result.Error, "HTTP 503") {
		t.Fatalf("move away from an answering host = %+v", result)
	}
	if got := l.record(); got.HostID != "member-1" || clusterHostPoweredOff(l.master, "member-1") {
		t.Fatalf("an answering host stayed confirmed off: %+v", got)
	}
}

// A step may take longer than the peer client's own bound; only the step's context bounds it.
func TestClusterVMMigrateStepOutlastsThePeerClientTimeout(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	setAgentSeam(t, &clusterPeerClientTimeout, 40*time.Millisecond)
	l.libvirt.during = func(host, step string) {
		if host == "member-1" && step == "import" {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if result := l.move("move-1", "member-1"); result.Status != "succeeded" {
		t.Fatalf("slow import = %+v", result)
	}
}

// The master's worker answers a live move at once and goes on with other commands while the
// transfer runs; the transfer's result reaches the operation when it settles.
func TestClusterVMMigrateLiveTransferLeavesTheMasterWorkerFree(t *testing.T) {
	fakeLibvirtTLSHost(t)
	l := newMigrateLab(t, "master-1", "running")
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	l.libvirt.during = func(host, step string) {
		if step == "migrate" {
			<-release
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	commands := make(chan protocol.Command, 1)
	results := make(chan managedCompletion, 1)
	done := make(chan struct{})
	go func() { defer close(done); managedWorker(ctx, l.master.dir, l.master.State, commands, results) }()
	defer func() { unblock(); cancel(); <-done; l.awaitTransfer() }()
	next := func(what string) managedCompletion {
		t.Helper()
		select {
		case completion := <-results:
			return completion
		case <-time.After(10 * time.Second):
			t.Fatalf("worker blocked waiting for %s", what)
		}
		return managedCompletion{}
	}
	commands <- l.command("move-1", "member-1")
	if got := next("the move's answer"); got.background || got.result.OperationID != "move-1" || got.result.Status != "running" || !strings.Contains(got.result.Error, "in progress") {
		t.Fatalf("move answer = %+v", got)
	}
	commands <- protocol.Command{OperationID: "other", Kind: "storage-register", Storage: &protocol.StorageRegistration{HostID: "host-2", Path: "/var/lib/libvirt/images"}}
	if got := next("another command"); got.background || got.result.OperationID != "other" {
		t.Fatalf("other command = %+v", got)
	}
	unblock()
	if got := next("the transfer's result"); !got.background || got.result.OperationID != "move-1" || got.result.Status != "succeeded" {
		t.Fatalf("transfer result = %+v", got)
	}
	if got := l.record(); got.HostID != "member-1" || got.PendingMigration != nil {
		t.Fatalf("record after the transfer = %+v", got)
	}
}

type blockingMigrationProgress struct {
	clusterVMMigrateHost
	entered  chan struct{}
	unblock  chan struct{}
	finished chan struct{}
}

func (b blockingMigrationProgress) progress(context.Context, *Store, string) (protocol.ClusterVMMigrationProgress, error) {
	close(b.entered)
	<-b.unblock // Model a native job query that does not honor cancellation.
	close(b.finished)
	return protocol.ClusterVMMigrationProgress{ProcessedBytes: 100, TotalBytes: 1000}, nil
}

func TestClusterVMMigrationProgressStopDoesNotWaitForDisconnectedProbe(t *testing.T) {
	l := newMigrateLab(t, "master-1", "running")
	previous, interval := clusterVMMigrateNative, clusterVMMigrateProgressInterval
	b := blockingMigrationProgress{clusterVMMigrateHost: previous, entered: make(chan struct{}), unblock: make(chan struct{}), finished: make(chan struct{})}
	clusterVMMigrateNative, clusterVMMigrateProgressInterval = b, time.Millisecond
	t.Cleanup(func() {
		clusterVMMigrateNative, clusterVMMigrateProgressInterval = previous, interval
	})
	membership, err := Membership(l.master)
	if err != nil {
		t.Fatal(err)
	}
	record := l.record()
	record.PendingMigration = &clusterVMPendingMigration{OperationID: "move-1", SourceHostID: "master-1"}
	stop := watchClusterVMMigrationProgress(context.Background(), l.master, membership, record)
	select {
	case <-b.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("progress query did not start")
	}
	stopped := make(chan struct{})
	go func() { stop(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		close(b.unblock)
		t.Fatal("progress query blocked transfer completion")
	}
	close(b.unblock)
	<-b.finished
	clusterVMMigrateProgressMu.Lock()
	_, retained := clusterVMMigrateProgress["move-1"]
	clusterVMMigrateProgressMu.Unlock()
	if retained {
		t.Fatal("stopped observation survived completion")
	}
}

func TestClusterVMMigrationRateUsesProcessedBytesAndElapsedTime(t *testing.T) {
	previous := protocol.ClusterVMMigrationProgress{ProcessedBytes: 100, RemainingBytes: 900, TotalBytes: 1000}
	for _, tc := range []struct {
		name      string
		processed uint64
		total     uint64
		elapsed   time.Duration
		want      uint64
	}{
		{"dirty pages repeated", 500, 2000, 2 * time.Second, 200},
		{"actual fractional elapsed", 400, 1000, 1500 * time.Millisecond, 200},
		{"stalled", 100, 1000, time.Second, 0},
		{"counter reset", 10, 1000, time.Second, 0},
		{"unknown counters", 500, 0, time.Second, 0},
		{"same instant", 500, 1000, 0, 0},
		{"backwards clock", 500, 1000, -time.Second, 0},
		{"expired baseline", 500, 1000, clusterVMMigrateProgressStale + time.Nanosecond, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current := protocol.ClusterVMMigrationProgress{ProcessedBytes: tc.processed, RemainingBytes: 900, TotalBytes: tc.total}
			if got := clusterVMMigrationRate(previous, current, tc.elapsed); got != tc.want {
				t.Fatalf("rate = %d, want %d", got, tc.want)
			}
		})
	}
	if got := clusterVMMigrationRate(protocol.ClusterVMMigrationProgress{}, previous, time.Second); got != 0 {
		t.Fatalf("first observation rate = %d", got)
	}
	reset := protocol.ClusterVMMigrationProgress{ProcessedBytes: 10, TotalBytes: 1000}
	next := protocol.ClusterVMMigrationProgress{ProcessedBytes: 210, TotalBytes: 1000}
	if got := clusterVMMigrationRate(reset, next, time.Second); got != 200 {
		t.Fatalf("new baseline rate = %d", got)
	}
}

// A live move answers running while libvirt copies the guest, and the master reports the
// source's migration progress with the move only while the transfer runs.
func TestClusterVMMigrateLiveMoveRunsWithSourceProgress(t *testing.T) {
	l := newMigrateLab(t, "member-1", "running")
	migrating, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer func() { unblock(); l.awaitTransfer() }()
	l.libvirt.during = func(host, step string) {
		if step == "migrate" {
			close(migrating)
			<-release
		}
		if step == "progress" {
			// A peer query can take longer than an in-process timer tick.
			time.Sleep(25 * time.Millisecond)
		}
	}
	progress := func() *protocol.ClusterVMMigrationProgress {
		t.Helper()
		_, moves, _, err := ClusterVMOwnerInventory(l.master)
		if err != nil || len(moves) != 1 || moves[0].Stage != clusterVMMigrateMigrating {
			t.Fatalf("moves while migrating = %+v, %v", moves, err)
		}
		return moves[0].Progress
	}
	transferred := make(chan protocol.Result, 1)
	result := ExecuteClusterVMMigrate(context.Background(), l.master, l.command("move-1", "master-1"), func(r protocol.Result) { transferred <- r })
	if result.Status != "running" || !strings.Contains(result.Error, "live migration") {
		t.Fatalf("live move answer = %+v", result)
	}
	<-migrating
	// The tick finds the transfer under way and answers it word for word as the launch did.
	if ended := ReconcileClusterVMMigrations(context.Background(), l.master, nil); len(ended) != 1 || ended[0].Status != "running" || ended[0].Error != result.Error {
		t.Fatalf("tick during the transfer = %+v", ended)
	}
	for deadline := time.Now().Add(10 * time.Second); progress() == nil; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the master reported no progress while migrating")
		}
	}
	if got := progress(); got.ProcessedBytes != 1<<30 || got.RemainingBytes != 3<<30 || got.TotalBytes != 4<<30 || got.ObservedAt.IsZero() {
		t.Fatalf("progress = %+v", got)
	}
	unblock()
	select {
	case result = <-transferred:
	case <-time.After(10 * time.Second):
		t.Fatal("the live transfer reported no result")
	}
	l.awaitTransfer()
	clusterVMMigrateProgressMu.Lock()
	left := len(clusterVMMigrateProgress)
	clusterVMMigrateProgressMu.Unlock()
	if result.Status != "succeeded" || l.record().HostID != "master-1" || left != 0 {
		t.Fatalf("transfer result = %+v, owner %s, %d progress readings left", result, l.record().HostID, left)
	}
}

func TestClusterVMMigratePromotionRetainsEveryAcknowledgedPhaseAndRefusesUnreplicatedEffects(t *testing.T) {
	for _, phase := range []struct{ stage, step string }{
		{clusterVMMigratePrepare, "export"},
		{clusterVMMigrateTargetDefined, "import"},
		{clusterVMMigrateTargetPrepared, "share"},
		{clusterVMMigrateMigrating, "migrate"},
		{clusterVMMigrateReleaseSource, "adopt"},
		{clusterVMMigrateAbortTarget, "abort"},
	} {
		t.Run(phase.stage, func(t *testing.T) {
			l := newMigrateLabOf(t, 2, "member-1", "stopped")
			candidate := l.host("member-2")
			ConvergeClusterAuthority(context.Background(), candidate, 5*time.Second)
			l.reportLayout("member-1")
			record := l.record()
			next := record.Spec
			next.HostID, next.Revision = "member-2", next.Revision+1
			record.PendingMigration = &clusterVMPendingMigration{
				OperationID: "move-1", SourceHostID: "member-1", TargetHostID: "member-2",
				Stage: phase.stage, Next: next, Layout: record.Layout,
			}
			if phase.stage == clusterVMMigrateTargetPrepared || phase.stage == clusterVMMigrateMigrating || phase.stage == clusterVMMigrateReleaseSource {
				record.State, record.PendingMigration.Live = "running", true
				record.PendingMigration.TargetDomain = []byte("<domain/>")
				l.libvirt.set("member-1", labVMA, "running")
			}
			if phase.stage == clusterVMMigrateMigrating || phase.stage == clusterVMMigrateReleaseSource {
				l.libvirt.set("member-1", labVMA, "")
				l.libvirt.set("member-2", labVMA, "running")
			}
			if phase.stage == clusterVMMigrateReleaseSource {
				record.HostID, record.Spec, record.Epoch = next.HostID, next, record.Epoch+1
			}
			initial := record.Spec
			initial.Revision = 0
			writeAppliedClusterVMSpec(t, l.host(record.HostID), initial)
			if record.Spec.Revision != 0 {
				op := "owner-update-" + labVMA
				journal, err := json.Marshal(map[string]any{
					"command": protocol.Command{OperationID: op, Kind: "vm-update", VM: &record.Spec},
					"result":  protocol.Result{OperationID: op, Status: "succeeded"},
				})
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(l.host(record.HostID).dir, vmhost.JournalDir, op+".json"), journal, 0600); err != nil {
					t.Fatal(err)
				}
			}
			writeClusterVMRecord(t, l.master, record)
			pushReplicas(t, l.master)
			replica, err := loadClusterReplica(candidate)
			if err != nil || replica == nil {
				t.Fatalf("missing acknowledged replica: %v", err)
			}
			var replicated map[string]clusterVMRecord
			if err := json.Unmarshal(replica.Replica.VMs, &replicated); err != nil || replicated[labVMA].PendingMigration.Stage != phase.stage {
				t.Fatalf("phase not durable on promotion candidate: %v", err)
			}
			// A new pre-effect state must not use acknowledgements for the older copy.
			record.PendingMigration.Resolving = true
			writeClusterVMRecord(t, l.master, record)
			l.drop("member-1", clusterReplicaPath)
			membership, _ := Membership(l.master)
			before := l.libvirt.called("member-1:" + phase.step)
			_, err = clusterVMMigrateCall(context.Background(), l.master, membership, "member-1", clusterVMMigrateStep{
				Step: phase.step, OperationID: "move-1", VMID: labVMA, Spec: &record.Spec,
			})
			if !errors.Is(err, errClusterVMMigrateReplica) || l.libvirt.called("member-1:"+phase.step) != before {
				t.Fatalf("unreplicated native effect: %v", err)
			}
			l.drop("member-1", "")
			l.powerOff("master-1")
			if result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("promote-1", "member-2")); result.Status != "succeeded" {
				t.Fatalf("promotion at %s: %+v", phase.stage, result)
			}
			adopted := clusterVMRecords(t, candidate)[labVMA].PendingMigration
			if adopted == nil || adopted.Stage != phase.stage || adopted.OperationID != "move-1" {
				t.Fatalf("promotion lost migration phase: %+v", adopted)
			}
		})
	}
}

// A background replica push in flight delays the move's replica confirmation instead of
// leaving the move needs_attention with "cluster authority replica push already in progress".
func TestClusterVMMigrateReplicaConfirmWaitsForBackgroundPush(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	record := l.record()
	next := record.Spec
	next.HostID, next.Revision = "member-1", next.Revision+1
	record.PendingMigration = &clusterVMPendingMigration{
		OperationID: "move-1", SourceHostID: "master-1", TargetHostID: "member-1",
		Stage: clusterVMMigratePrepare, Next: next, Layout: record.Layout,
	}
	writeClusterVMRecord(t, l.master, record)
	clusterReplicaMu.Lock()
	clusterReplicaPushing[l.master.dir] = true
	clusterReplicaMu.Unlock()
	time.AfterFunc(600*time.Millisecond, func() {
		clusterReplicaMu.Lock()
		delete(clusterReplicaPushing, l.master.dir)
		clusterReplicaMu.Unlock()
	})
	if err := confirmClusterVMMigrationReplica(context.Background(), l.master, labVMA, "move-1"); err != nil {
		t.Fatalf("move confirmation did not wait for the background push: %v", err)
	}
}

// SMB and NFS without a storage lease have no exclusive-writer fence, so a VM never moves in place
// on them. Its disks are copied instead (the source stays the only writer until the cutover, and
// the target never gets the storage the source reads), which needs its owner to answer; a snapshot
// point whose storage holds none of the VM's copied disks has nowhere to go and is refused.
func TestClusterVMMigrateRejectsSMBAndUnleasedNFSIncludingSnapshotOnlyDependencies(t *testing.T) {
	for _, kind := range []string{protocol.StorageKindSMB, protocol.StorageKindNFS} {
		for _, snapshotOnly := range []bool{false, true} {
			for _, poweredOff := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/snapshot=%t/off=%t", kind, snapshotOnly, poweredOff), func(t *testing.T) {
					l := newMigrateLab(t, "master-1", "stopped")
					membership, _ := Membership(l.master)
					record := l.record()
					unsafe := l.libvirt.storage
					unsafe.ID, unsafe.Kind = "unfenced", kind
					storage := []protocol.StorageRegistration{l.libvirt.storage, unsafe}
					if snapshotOnly {
						record.Snapshots = []protocol.ClusterVMSnapshot{{ID: "point-a", Name: "point-a", Dependencies: &protocol.ClusterVMSnapshotDependencies{StorageIDs: []string{unsafe.ID}}}}
					} else {
						record.Spec.Disks[0].StorageID = unsafe.ID
					}
					err := clusterVMMigrationRefusal(record, membership, storage, "member-1", poweredOff)
					if copied := !snapshotOnly && !poweredOff; copied != (err == nil) {
						t.Fatalf("refusal = %v, want a refusal unless the unfenced disk is copied from a running owner", err)
					}
					if !snapshotOnly && clusterMigrationStorageShared(membership, storage, unsafe.ID) {
						t.Fatal("unfenced storage counted as cluster-shared")
					}
				})
			}
		}
	}
}

func TestClusterVMMigrateChecksSnapshotOnlyStorageIdentityAndGeneration(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	historyStorage := l.libvirt.storage
	historyStorage.ID = "history-repository"
	writeAppliedClusterStorage(t, l.master, historyStorage)
	record := l.record()
	record.Snapshots = []protocol.ClusterVMSnapshot{{Dependencies: &protocol.ClusterVMSnapshotDependencies{StorageIDs: []string{historyStorage.ID}}}}
	for _, mutate := range []func(*protocol.StorageRegistration){
		func(storage *protocol.StorageRegistration) { storage.Generation++ },
		func(storage *protocol.StorageRegistration) { storage.Identity = protocol.StorageIdentity{} },
	} {
		observed := historyStorage
		mutate(&observed)
		if err := clusterVMMigrationStorageMatches(context.Background(), l.master, []protocol.StorageRegistration{l.libvirt.storage, observed}, record, record.Spec); err == nil {
			t.Fatal("snapshot-only repository mismatch was accepted")
		}
	}
	if err := clusterVMMigrationStorageMatches(context.Background(), l.master, []protocol.StorageRegistration{l.libvirt.storage}, record, record.Spec); err == nil {
		t.Fatal("missing snapshot-only repository was accepted")
	}
}

func TestClusterVMMigrateRetargetedOrphanRerunsAdmissionBeforeHistoryOrResolve(t *testing.T) {
	l := newMigrateLabOf(t, 2, "member-1", "stopped")
	l.pendingOrphanCreate()
	record := l.record()
	next := record.Spec
	next.HostID, next.Revision = "master-1", next.Revision+1
	record.PendingMigration = &clusterVMPendingMigration{OperationID: "move-old", SourceHostID: "member-1", TargetHostID: "master-1", Stage: clusterVMMigrateTargetDefined, Next: next, Layout: record.Layout, Resolving: true}
	writeClusterVMRecord(t, l.master, record)
	l.libvirt.fail["member-2:admit"] = errors.New("target network is unavailable")
	result := l.move("move-new", "member-2")
	if result.Status != "needs_attention" || l.libvirt.called("member-2:admit") == 0 || l.libvirt.called("member-2:history") != 0 || l.libvirt.called("member-2:resolve") != 0 {
		t.Fatalf("retarget skipped full admission: %+v, calls %v", result, l.libvirt.calls)
	}
	if got := l.record(); got.PendingMigration == nil || got.PendingMigration.OperationID != "move-new" || !got.PendingMigration.Resolving || got.PendingRecovery == nil {
		t.Fatalf("refused retarget lost recovery fence: %+v", got)
	}
}

func TestClusterVMOwnerInventoryReportsRetargetRecoveryOnlyFromDurableResolutionState(t *testing.T) {
	for _, stage := range []string{clusterVMMigratePrepare, clusterVMMigrateTargetDefined, clusterVMMigrateTargetPrepared, clusterVMMigrateMigrating, clusterVMMigrateReleaseSource, clusterVMMigrateAbortTarget} {
		for _, resolving := range []bool{false, true} {
			for _, resolved := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/resolving=%t/resolved=%t", stage, resolving, resolved), func(t *testing.T) {
					l := newMigrateLab(t, "member-1", "stopped")
					record := l.record()
					record.PendingMigration = &clusterVMPendingMigration{OperationID: "move-1", SourceHostID: "member-1", TargetHostID: "master-1", Stage: stage, Resolving: resolving, Resolved: resolved}
					writeClusterVMRecord(t, l.master, record)
					owners, moves, reported, err := ClusterVMOwnerInventory(l.master)
					if err != nil || !reported || len(owners) != 1 {
						t.Fatalf("durable owner projection = %+v, %t, %v", owners, reported, err)
					}
					want := stage == clusterVMMigrateTargetDefined && (resolving || resolved)
					if len(moves) != 1 || moves[0].Retargetable != want {
						t.Fatalf("retarget recovery projection = %+v, want %t", moves, want)
					}
					raw, err := json.Marshal(moves[0])
					if err != nil {
						t.Fatal(err)
					}
					var wire map[string]any
					if err := json.Unmarshal(raw, &wire); err != nil {
						t.Fatal(err)
					}
					if value, present := wire["retargetable"]; present != want || (present && value != true) {
						t.Fatalf("optional recovery permission = %s, want present=%t", raw, want)
					}
				})
			}
		}
	}
}

func TestClusterVMMigrateSourceLossAfterCutoverStillActivatesTargetAndRetainsCleanup(t *testing.T) {
	l := newMigrateLab(t, "member-1", "running")
	l.libvirt.during = func(host, step string) {
		if host == "master-1" && step == "adopt" {
			l.powerOff("member-1")
		}
	}
	result := l.move("move-1", "master-1")
	got := l.record()
	if result.Status != "succeeded" || got.PendingMigration == nil || !got.PendingMigration.Activated || l.libvirt.called("master-1:activate") != 1 {
		t.Fatalf("source loss prevented target activation: %+v, record %+v, calls %v", result, got, l.libvirt.calls)
	}
	if err := clusterVMLocalBound(l.master, labVMA, "delete-check", "delete-1", 0, nil, false, &got.Spec, nil); err == nil {
		t.Fatal("delete discarded unfinished source cleanup")
	}
}

func TestClusterVMMigrateBlocksDefinitionAndDeleteUntilTargetActivation(t *testing.T) {
	l := newMigrateLab(t, "master-1", "running")
	l.libvirt.fail["member-1:activate"] = errors.New("target activation incomplete")
	result := l.move("move-1", "member-1")
	if result.Status != "running" {
		t.Fatalf("incomplete activation: %+v", result)
	}
	got := l.record()
	next := got.Spec
	next.Revision++
	if err := reserveClusterVMUpdate(&got, "member-1", "update-1", next); err == nil {
		t.Fatal("definition update admitted before target activation")
	}
	for _, action := range []string{"media", "delete-check", "define"} {
		if err := clusterVMRequestPeerBound(context.Background(), l.member, labVMA, action, "concurrent-"+action, 0, nil, false, &got.Spec, nil); err == nil {
			t.Fatalf("%s admitted before target activation", action)
		}
	}
	delete(l.libvirt.fail, "member-1:activate")
	l.reconcile()
	if got := l.record(); got.PendingMigration != nil {
		t.Fatalf("activation retry did not settle the migration: %+v", got)
	}
}

func TestClusterVMMigrateAnsweredHostFailsClosedWhenPoweredOffClearCannotPersist(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	if err := recordClusterHostsPoweredOff(l.master, []string{"member-1"}); err != nil {
		t.Fatal(err)
	}
	epochs := clusterHostLivenessEpochs(l.master, []string{"member-1"})
	previous := saveClusterHostsPoweredOff
	setAgentSeam(t, &saveClusterHostsPoweredOff, func(*Store, clusterVMState) error { return errors.New("powered-off journal unavailable") })
	membership, _ := Membership(l.master)
	if _, err := clusterVMMigrateObserve(context.Background(), l.master, membership, "member-1", "move-1", labVMA); err == nil || errors.Is(err, errClusterVMMigrateUnreachable) {
		t.Fatalf("an answering host with an undurable clear was accepted: %v", err)
	}
	if clusterHostPoweredOff(l.master, "member-1") {
		t.Fatal("failed persistence still excused an answering host")
	}
	saveClusterHostsPoweredOff = previous
	if err := recordClusterHostsPoweredOffIfUnchanged(l.master, []string{"member-1"}, epochs); err == nil {
		t.Fatal("a stale probe reconfirmed a host heard from since the probe")
	}
}

func TestClusterVMOwnerPruningRetainsUnfinishedMigrationAfterDeleteEvidence(t *testing.T) {
	record := labOwnedVM(labVMA, "member-1")
	record.PendingMigration = &clusterVMPendingMigration{OperationID: "move-1", SourceHostID: "master-1", TargetHostID: "member-1", Stage: clusterVMMigrateReleaseSource, Adopted: true, Activated: true}
	state := clusterVMState{VMs: map[string]clusterVMRecord{labVMA: record}, Inventory: map[string]clusterVMInventory{"member-1": {HostID: "member-1", Deleted: []string{labVMA}}}}
	if pruned := pruneClusterVMOwners(&state, "member-1"); len(pruned) != 0 || state.VMs[labVMA].PendingMigration == nil {
		t.Fatal("delete evidence discarded outstanding migration cleanup")
	}
}

func TestClusterVMMigrateWaitsForMemberNativeLeaseAdmission(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	memberHostID := memberRow(t, l.master, "member-1").SanlockHostID
	previous := ensureClusterLeaseLockspace
	ensureClusterLeaseLockspace = func(ctx context.Context, config vmhost.SanlockLockspaceConfig) (uint64, string, uint64, error) {
		if config.LocalHostID == memberHostID {
			return 0, "", 0, errors.New("member has not joined its configured lockspace")
		}
		return previous(ctx, config)
	}
	t.Cleanup(func() { ensureClusterLeaseLockspace = previous })
	if result := l.move("move-1", "member-1"); result.Status != "running" || !strings.HasPrefix(result.Error, "waiting for every required cluster member to acknowledge the move record: ") {
		t.Fatalf("move without the member's native lease admission = %+v", result)
	}
	if l.libvirt.called("master-1:export") != 0 || l.libvirt.called("member-1:import") != 0 {
		t.Fatalf("host effects preceded native lease admission: %v", l.libvirt.calls)
	}
	if pending := l.record().PendingMigration; pending == nil || pending.Stage != clusterVMMigratePrepare {
		t.Fatalf("unacknowledged migration intent was not retained: %+v", pending)
	}
	ensureClusterLeaseLockspace = previous
	if ended := l.reconcile(); len(ended) != 1 || ended[0].Status != "succeeded" || l.record().PendingMigration != nil {
		t.Fatalf("move did not recover after native lease admission: %+v %+v", ended, l.record())
	}
}

// A move waits for a silent bystander only within the grace; once it is recorded behind the move
// completes without it, and the bystander takes the new owner from the replica when it returns.
func TestClusterVMMigrateDoesNotWaitForABystanderRecordedBehind(t *testing.T) {
	l := newMigrateLabOf(t, 2, "master-1", "stopped")
	l.powerOff("member-2")
	if result := l.move("move-1", "member-1"); result.Status != "running" || !strings.HasPrefix(result.Error, "waiting for every required cluster member to acknowledge the move record") {
		t.Fatalf("a move went ahead without a bystander silent within the grace: %+v", result)
	}
	if l.libvirt.called("master-1:export") != 0 {
		t.Fatalf("host effects preceded the bystander's acknowledgement: %v", l.libvirt.calls)
	}
	silenceMembers(t, l.master, "member-2")
	pushReplicas(t, l.master) // records it behind; the move's next pass starts from that membership
	if ended := l.reconcile(); len(ended) != 1 || ended[0].Status != "succeeded" {
		t.Fatalf("a move waited for a bystander silent past the grace: %+v %+v", ended, l.record())
	}
	if got := l.record(); got.HostID != "member-1" || got.PendingMigration != nil || !memberRow(t, l.master, "member-2").ReplicaAckExcluded {
		t.Fatalf("moved record = %+v", got)
	}
	l.powerOn("member-2")
	pushReplicas(t, l.master)
	held, err := loadClusterReplica(l.host("member-2"))
	if err != nil || held == nil {
		t.Fatalf("the returning bystander holds no replica: %v", err)
	}
	var vms map[string]clusterVMRecord
	if err := json.Unmarshal(held.Replica.VMs, &vms); err != nil || vms[labVMA].HostID != "member-1" {
		t.Fatalf("the returning bystander did not take the new owner: %v %+v", err, vms[labVMA])
	}
}

// A bystander recorded behind that answers again without taking the replica is waited for.
func TestClusterVMMigrateWaitsForABystanderBehindThatAnswersWithoutTakingTheReplica(t *testing.T) {
	l := newMigrateLabOf(t, 2, "master-1", "stopped")
	pushReplicas(t, l.master)
	markMembersBehind(t, l.master, "member-2")
	l.drop("member-2", "POST:!"+clusterReplicaPath)
	if result := l.move("move-1", "member-1"); result.Status != "running" || !strings.HasPrefix(result.Error, "waiting for every required cluster member to acknowledge the move record") {
		t.Fatalf("a move went ahead past an answering bystander that did not take the replica: %+v", result)
	}
	if l.libvirt.called("master-1:export") != 0 {
		t.Fatalf("host effects preceded the bystander's acknowledgement: %v", l.libvirt.calls)
	}
	l.drop("member-2", "")
	if ended := l.reconcile(); len(ended) != 1 || ended[0].Status != "succeeded" {
		t.Fatalf("the move did not complete once the bystander took the replica: %+v %+v", ended, l.record())
	}
}

// A bystander that missed a move holds the old owner, but it is not promoted while the move's target
// answers (the target acknowledged the move, so its authority is newer), and while the target does
// not answer the promotion needs it confirmed powered off, so no host runs the guest it moved.
func TestClusterVMMigrateBystanderThatMissedAMoveIsNotPromotedOverItsTarget(t *testing.T) {
	l := newMigrateLabOf(t, 3, "member-1", "running")
	candidate := l.host("member-3")
	ConvergeClusterAuthority(context.Background(), candidate, 5*time.Second)
	pushReplicas(t, l.master)
	l.powerOff("member-3")
	silenceMembers(t, l.master, "member-3")
	pushReplicas(t, l.master)
	if result := l.move("move-1", "member-2"); result.Status != "succeeded" || l.record().HostID != "member-2" {
		t.Fatalf("live move past a bystander recorded behind = %+v", result)
	}
	l.powerOff("master-1")
	l.powerOn("member-3")
	if result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("promote-1", "member-3")); result.Status != "failed" || !strings.Contains(result.Error, "newer cluster authority") {
		t.Fatalf("a bystander that missed the move was promoted over its answering target: %+v", result)
	}
	l.powerOff("member-1")
	l.powerOff("member-2")
	if result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("promote-2", "member-3")); result.Status != "failed" || !strings.Contains(result.Error, "member-2") {
		t.Fatalf("a bystander that missed the move was promoted without its target confirmed off: %+v", result)
	}
}

// A cross-site move shares the gate: it waits for the VM's owner, even recorded behind, and not a
// bystander recorded behind.
func TestClusterVMCrossSiteMoveWaitsForItsOwnerNotABystanderBehind(t *testing.T) {
	l := newMigrateLabOf(t, 2, "member-1", "stopped")
	record := l.record()
	record.PendingCrossSite = &clusterVMPendingCrossSite{OperationID: "move-1", TransferID: "transfer-1", DestinationClusterID: "cluster-2", DestinationHostID: "remote-1", Stage: protocol.CrossSiteStageStopping}
	writeClusterVMRecord(t, l.master, record)
	l.powerOff("member-2")
	silenceMembers(t, l.master, "member-2")
	if err := confirmClusterVMMigrationReplica(context.Background(), l.master, labVMA, "move-1"); err != nil {
		t.Fatalf("a cross-site move waited for a bystander recorded behind: %v", err)
	}
	l.powerOff("member-1")
	silenceMembers(t, l.master, "member-1", "member-2")
	pushReplicas(t, l.master)
	if err := confirmClusterVMMigrationReplica(context.Background(), l.master, labVMA, "move-1"); !errors.Is(err, errClusterVMMigrateReplica) || !memberRow(t, l.master, "member-1").ReplicaAckExcluded {
		t.Fatalf("a cross-site move went ahead without its owner recorded behind: %v", err)
	}
}

// A cluster master that cannot write its own authority is not waiting for a member: the move needs
// attention, and it does the same nothing on the hosts as an unacknowledged replica.
func TestClusterVMMigrateUnwritableAuthorityNeedsAttention(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	command := l.command("move-1", "member-1")
	if _, err := beginClusterVMMigration(context.Background(), l.master, command.OperationID, *command.Cluster.Migrate); err != nil {
		t.Fatal(err)
	}
	peer := peerState(t, l.master)
	peer.Transfer = &clusterTransferRecord{Frozen: true}
	if err := saveClusterPeer(l.master, peer); err != nil {
		t.Fatal(err)
	}
	outcome := driveClusterVMMigration(context.Background(), l.master, labVMA, command.OperationID, nil)
	if outcome.Status != "needs_attention" || !strings.HasPrefix(outcome.Error, "the cluster master cannot read or write its cluster authority: ") {
		t.Fatalf("move on an unwritable authority = %+v", outcome)
	}
	if l.libvirt.called("master-1:export") != 0 || l.libvirt.called("member-1:import") != 0 {
		t.Fatalf("host effects on an unwritable authority: %v", l.libvirt.calls)
	}
}

func TestClusterVMMigrateRefreshesOnlyAcknowledgedNativeMembershipProofs(t *testing.T) {
	for _, change := range []string{"native-proof", "membership-generation", "watchdog-bound"} {
		t.Run(change, func(t *testing.T) {
			l := newMigrateLab(t, "master-1", "stopped")
			command := l.command("move-1", "member-1")
			if _, err := beginClusterVMMigration(context.Background(), l.master, command.OperationID, *command.Cluster.Migrate); err != nil {
				t.Fatal(err)
			}
			planned, err := Membership(l.master)
			if err != nil {
				t.Fatal(err)
			}
			// Native proof changes arise from the real prepare/POST-ACK path.
			// The other cases change independent planning inputs before that push.
			if change != "native-proof" {
				peer := peerState(t, l.master)
				if change == "membership-generation" {
					peer.Membership.Generation++
				} else {
					for i := range peer.Membership.Members {
						watchdog := *peer.Membership.Members[i].Watchdog
						watchdog.TimeoutSeconds = 60
						peer.Membership.Members[i].Watchdog = &watchdog
					}
				}
				if err := saveClusterPeer(l.master, peer); err != nil {
					t.Fatal(err)
				}
			}
			record := l.record()
			_, err = clusterVMMigrateCall(context.Background(), l.master, planned, "master-1", clusterVMMigrateStep{
				Step: "export", OperationID: command.OperationID, VMID: labVMA, Spec: &record.Spec,
			})
			if change == "native-proof" {
				if err != nil || l.libvirt.called("master-1:export") != 1 {
					t.Fatalf("exact-acknowledged native proof refresh blocked export: %v %v", err, l.libvirt.calls)
				}
				before, ok := clusterMemberByID(planned, "member-1")
				if !ok || memberRow(t, l.master, "member-1").SanlockHostGeneration <= before.SanlockHostGeneration {
					t.Fatal("test did not exercise native proof convergence")
				}
			} else if !errors.Is(err, errClusterVMMigrateReplica) || l.libvirt.called("master-1:export") != 0 {
				t.Fatalf("changed planning inputs reused the old move plan: %v %v", err, l.libvirt.calls)
			}
		})
	}
}

func TestClusterVMMigrateRestartWaitsForNativeJobBeforeRollback(t *testing.T) {
	for _, finishesOnTarget := range []bool{false, true} {
		t.Run(fmt.Sprintf("finishes-on-target=%t", finishesOnTarget), func(t *testing.T) {
			l := newMigrateLab(t, "member-1", "running")
			l.reportLayout("member-1")
			record := l.record()
			next := record.Spec
			next.HostID, next.Revision = "master-1", next.Revision+1
			record.PendingMigration = &clusterVMPendingMigration{
				OperationID: "move-1", SourceHostID: "member-1", TargetHostID: "master-1",
				Live: true, Stage: clusterVMMigrateMigrating, Next: next, Layout: record.Layout, TargetDomain: []byte("<domain/>"),
			}
			writeClusterVMRecord(t, l.master, record)
			pushReplicas(t, l.master)
			// A new Store and empty replica observations model a restarted master.
			// The source's independent libvirt job survives its old HTTP request.
			if err := l.master.Save(); err != nil {
				t.Fatal(err)
			}
			if err := l.master.Close(); err != nil {
				t.Fatal(err)
			}
			ClearClusterReplicaStateForTest(l.master)
			restarted, err := OpenStore(l.master.dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = restarted.Close() })
			l.master = restarted
			for _, uncertain := range []string{"outgoing migration is active", "native job state is unknown", "job query failed", "peer disappears before job query"} {
				l.libvirt.fail["member-1:job-idle"] = errors.New(uncertain)
				if uncertain == "peer disappears before job query" {
					delete(l.libvirt.fail, "member-1:job-idle")
					l.libvirt.during = func(host, step string) {
						if host == "member-1" && step == "observe" {
							l.down.Store(host, true)
						}
					}
				}
				// Only a host that sends no answer needs the operator; any answer keeps Core waiting.
				want := "running"
				if uncertain == "peer disappears before job query" {
					want = "needs_attention"
				}
				if ended := l.reconcile(); len(ended) != 1 || ended[0].Status != want || (want == "needs_attention") != strings.Contains(ended[0].Error, "host member-1 is not answering") {
					t.Fatalf("uncertain native job settled the move: %+v", ended)
				}
				got := l.record()
				if got.HostID != "member-1" || got.Epoch != record.Epoch || got.PendingMigration == nil || got.PendingMigration.Stage != clusterVMMigrateMigrating {
					t.Fatalf("uncertain native job changed durable ownership: %+v", got)
				}
				if l.libvirt.called("master-1:abort") != 0 || l.libvirt.called("member-1:activate") != 0 || l.libvirt.called("member-1:deactivate") != 0 {
					t.Fatalf("rollback raced an uncertain native transfer: %v", l.libvirt.calls)
				}
				l.libvirt.during = nil
				l.down.Delete("member-1")
			}
			delete(l.libvirt.fail, "member-1:job-idle")
			owner, status := "member-1", "failed"
			if finishesOnTarget {
				l.libvirt.set("member-1", labVMA, "")
				l.libvirt.set("master-1", labVMA, "running")
				owner, status = "master-1", "succeeded"
			}
			ended := l.reconcile()
			if got := l.record(); len(ended) != 1 || ended[0].Status != status || got.HostID != owner || got.PendingMigration != nil {
				t.Fatalf("settled native transfer did not converge: %+v %+v", ended, got)
			}
			if l.libvirt.called("member-1:migrate") != 0 {
				t.Fatal("restarted master reissued the native migration")
			}
			if !finishesOnTarget && l.libvirt.called("member-1:job-idle") != 4 {
				t.Fatalf("rollback lacked a successful native idle observation: %v", l.libvirt.calls)
			}
		})
	}
}

func TestClusterVMMigratePeerRequiresMasterAndValidIdentity(t *testing.T) {
	l := newMigrateLabOf(t, 2, "member-1", "running")
	for _, tc := range []struct {
		name, caller, vmID, step, nativeCall string
		nativeErr                            error
		status, queries                      int
	}{
		{name: "fence-non-master", caller: "member-2", vmID: labVMA, step: "fence-idle", nativeCall: "job-idle", status: http.StatusUnauthorized},
		{name: "fence-invalid-vm", caller: "master-1", vmID: "invalid", step: "fence-idle", nativeCall: "job-idle", status: http.StatusConflict},
		{name: "unknown-native-job", caller: "master-1", vmID: labVMA, step: "fence-idle", nativeCall: "job-idle", nativeErr: errors.New("native job unknown"), status: http.StatusConflict, queries: 1},
		{name: "idle", caller: "master-1", vmID: labVMA, step: "fence-idle", nativeCall: "job-idle", status: http.StatusOK, queries: 1},
		{name: "checkpoint-non-master", caller: "member-2", vmID: labVMA, step: clusterVMMigrateCheckStoppedCheckpoints, nativeCall: clusterVMMigrateCheckStoppedCheckpoints, status: http.StatusUnauthorized},
		{name: "checkpoint-invalid-vm", caller: "master-1", vmID: "invalid", step: clusterVMMigrateCheckStoppedCheckpoints, nativeCall: clusterVMMigrateCheckStoppedCheckpoints, status: http.StatusConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			call := "member-1:" + tc.nativeCall
			if tc.nativeErr != nil {
				l.libvirt.fail[call] = tc.nativeErr
			} else {
				delete(l.libvirt.fail, call)
			}
			var client *http.Client
			var err error
			if tc.caller == "master-1" {
				client, err = ClusterMemberPeerClient(l.host(tc.caller), l.origin["member-1"], "member-1")
			} else {
				clusterPeerMu.Lock()
				state, loadErr := loadClusterPeer(l.host(tc.caller))
				clusterPeerMu.Unlock()
				if loadErr != nil {
					t.Fatal(loadErr)
				}
				var certificateSHA256 string
				for _, member := range state.Membership.Members {
					if member.HostID == "member-1" {
						certificateSHA256 = member.CertificateSHA256
						break
					}
				}
				client, err = clusterMTLSClient(l.host(tc.caller), state, "member-1", certificateSHA256)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseIdleConnections()
			body := fmt.Sprintf(`{"step":%q,"operation_id":"job-query","vm_id":%q}`, tc.step, tc.vmID)
			request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, l.origin["member-1"]+clusterVMMigratePath, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			before := l.libvirt.called(call)
			response, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
			if queries := l.libvirt.called(call) - before; response.StatusCode != tc.status || queries != tc.queries {
				t.Fatalf("%s: HTTP %d, native calls %d", tc.step, response.StatusCode, queries)
			}
			if l.record().PendingMigration != nil || l.libvirt.called("member-1:activate") != 0 || l.libvirt.called("member-1:abort") != 0 {
				t.Fatal("peer step changed VM or cluster migration authority")
			}
		})
	}
}

func TestClusterVMRetainedOwnerObservationInvalidatesReplicatedOfflineLayout(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	t.Cleanup(vmhost.ManagedStorageReadyForTests())
	autostartVirsh(t, labVMA)
	record := l.record()
	initial := record.Spec
	record.Spec.Revision++
	writeClusterVMRecord(t, l.master, record)
	writeAppliedClusterVMSpec(t, l.member, initial)
	active := filepath.Join(l.libvirt.storage.Path, "nex/vms", labVMAFolder, "disk-0.qcow2")
	journal, err := json.Marshal(map[string]any{
		"command": protocol.Command{OperationID: "retaining-edit", Kind: "vm-update", VM: &record.Spec},
		"result":  protocol.Result{OperationID: "retaining-edit", Status: "succeeded"},
		"disks":   []string{active}, "disk_chains": [][]string{{active}}, "targets": []string{"vda"},
		"media_target": "sda", "drivers_target": "sdb",
		"retained": []string{filepath.Join(l.libvirt.storage.Path, "previous-disk.qcow2")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(l.member.dir, vmhost.JournalDir, "retaining-edit.json"), journal, 0600); err != nil {
		t.Fatal(err)
	}
	// A prior owner observation can predate support for explicit retained blockers.
	l.reportLayout("member-1")
	cached := *l.record().Layout
	membership, _ := Membership(l.master)
	owner, err := localClusterVMInventory(context.Background(), l.member, membership.Generation)
	if err != nil || owner.LayoutBlocked[labVMA] != clusterVMLayoutBlockedRetained {
		t.Fatalf("native retained edit did not produce an explicit owner blocker: %+v %v", owner.LayoutBlocked, err)
	}
	publish := func(inv clusterVMInventory) {
		t.Helper()
		body, err := marshalClusterVMInventory(inv)
		if err != nil {
			t.Fatal(err)
		}
		if reason, explicit := inv.LayoutBlocked[labVMA]; explicit && reason == "" {
			var decoded clusterVMInventory
			if err := json.Unmarshal(body, &decoded); err != nil {
				t.Fatal(err)
			}
			if cleared, exists := decoded.LayoutBlocked[labVMA]; !exists || cleared != "" {
				t.Fatal("JSON omitted explicit empty-string layout clearance")
			}
		}
		client, err := ClusterPeerClient(l.member, l.origin["master-1"])
		if err != nil {
			t.Fatal(err)
		}
		defer client.CloseIdleConnections()
		request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, l.origin["master-1"]+clusterVMPath+"inventory", strings.NewReader(string(body)))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			t.Fatalf("owner inventory refused: HTTP %d", response.StatusCode)
		}
	}
	// Optional layouts may overflow the body. The safety marker must still arrive.
	oversized := cached
	oversized.Disks = []string{strings.Repeat("x", protocol.ClusterReplicaLimit)}
	owner.Layouts = map[string]vmhost.MigrationLayout{labVMA: oversized}
	publish(owner)
	if got := l.record(); got.Layout != nil || got.LayoutBlocked != clusterVMLayoutBlockedRetained {
		t.Fatalf("owner refusal retained an older usable layout: %+v", got)
	}
	pushReplicas(t, l.master)
	replica, err := loadClusterReplica(l.member)
	if err != nil || replica == nil {
		t.Fatalf("owner blocker was not replicated: %v", err)
	}
	var copied map[string]clusterVMRecord
	if err := json.Unmarshal(replica.Replica.VMs, &copied); err != nil || copied[labVMA].Layout != nil || copied[labVMA].LayoutBlocked != clusterVMLayoutBlockedRetained {
		t.Fatalf("signed authority lost the layout blocker: %+v %v", copied[labVMA], err)
	}
	// Older peers and optional omission cannot clear the durable negative fact.
	owner.Layouts, owner.LayoutHistories, owner.LayoutBlocked = nil, nil, nil
	publish(owner)
	if l.record().LayoutBlocked == "" {
		t.Fatal("an omitted layout blocker re-enabled the cached layout")
	}
	owner.Layouts = map[string]vmhost.MigrationLayout{labVMA: cached}
	owner.LayoutHistories = map[string]string{labVMA: ""}
	publish(owner)
	if l.record().LayoutBlocked == "" {
		t.Fatal("an older peer's layout cleared a blocker without explicit native clearance")
	}
	owner.LayoutBlocked = map[string]string{labVMA: ""}
	owner.Layouts = map[string]vmhost.MigrationLayout{labVMA: oversized}
	publish(owner)
	if l.record().LayoutBlocked == "" {
		t.Fatal("clearance without an accepted usable layout cleared the blocker")
	}
	l.powerOff("member-1")
	if result := l.moveConfirmedOff("blocked-move", "master-1"); result.Status != "failed" || !strings.Contains(result.Error, "retains original") {
		t.Fatalf("offline relocation reused a pre-retention layout: %+v", result)
	}
	if l.libvirt.called("master-1:import") != 0 {
		t.Fatal("retained originals permitted offline target import")
	}
	l.powerOn("member-1")
	// Only a successful release receipt bound to this retaining edit allows the
	// native owner to publish a new usable layout.
	release, err := json.Marshal(map[string]any{
		"command": protocol.Command{OperationID: "release-original", Kind: "vm-release-retained",
			ReleaseRetained: &protocol.VMReleaseRetainedRequest{
				VMID: labVMA, ClusterID: record.ClusterID, HostID: record.HostID, Confirmation: record.Spec.Name,
			}},
		"result":                     protocol.Result{OperationID: "release-original", Status: "succeeded"},
		"retained":                   []string{filepath.Join(l.libvirt.storage.Path, "previous-disk.qcow2")},
		"retained_release_producers": []string{"retaining-edit"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(l.member.dir, vmhost.JournalDir, "release-original.json"), release, 0600); err != nil {
		t.Fatal(err)
	}
	owner, err = localClusterVMInventory(context.Background(), l.member, membership.Generation)
	_, explicitlyClear := owner.LayoutBlocked[labVMA]
	if err != nil || !explicitlyClear || owner.LayoutBlocked[labVMA] != "" || len(owner.Layouts) != 1 {
		t.Fatalf("native post-release observation was not usable: %+v %+v %v", owner.LayoutBlocked, owner.Layouts, err)
	}
	publish(owner)
	if got := l.record(); got.Layout == nil || got.LayoutBlocked != "" {
		t.Fatalf("usable post-release layout did not clear the blocker: %+v", got)
	}
	l.powerOff("member-1")
	if result := l.moveConfirmedOff("released-move", "master-1"); result.Status != "succeeded" || l.record().HostID != "master-1" {
		t.Fatalf("post-release layout did not permit relocation: %+v %+v", result, l.record())
	}
}

func stageClusterVMMigrateSourceRequest(t *testing.T, l *migrateLab, operationID string) (clusterVMRecord, clusterVMMigrateStep) {
	t.Helper()
	source, target := l.record().HostID, l.master.State.HostID
	l.reportLayout(source)
	record := l.record()
	next := record.Spec
	next.HostID, next.Revision = target, next.Revision+1
	record.PendingMigration = &clusterVMPendingMigration{
		OperationID: operationID, SourceHostID: source, TargetHostID: target, Live: true,
		Stage: clusterVMMigrateMigrating, Next: next, Layout: record.Layout, TargetDomain: []byte("<domain/>"),
	}
	writeClusterVMRecord(t, l.master, record)
	pushReplicas(t, l.master)
	return record, clusterVMMigrateStep{
		Step: "migrate", OperationID: operationID, VMID: record.VMID, Live: true,
		Spec: &record.Spec, Domain: record.PendingMigration.TargetDomain,
		Destination: "qemu+tls://" + target + "/system", MigrateURI: "tcp://" + target,
	}
}

func TestClusterVMMigrateRestartWaitsForAcceptedPrelaunchHandler(t *testing.T) {
	l := newMigrateLab(t, "member-1", "running")
	record, step := stageClusterVMMigrateSourceRequest(t, l, "accepted-move")
	accepted, resume := make(chan struct{}), make(chan struct{})
	var acceptedOnce, resumeOnce sync.Once
	unblock := func() { resumeOnce.Do(func() { close(resume) }) }
	defer unblock()
	l.libvirt.during = func(host, action string) {
		if host == "member-1" && action == "migrate" {
			acceptedOnce.Do(func() { close(accepted) })
			<-resume
		}
	}
	membership, _ := Membership(l.master)
	requestCtx, cancelRequest := context.WithCancel(context.Background())
	defer cancelRequest()
	lostRequest := make(chan error, 1)
	go func() {
		_, err := clusterVMMigrateCall(requestCtx, l.master, membership, "member-1", step)
		lostRequest <- err
	}()
	select {
	case <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("source did not accept its migration request")
	}
	cancelRequest()
	select {
	case err := <-lostRequest:
		if err == nil {
			t.Fatal("the master did not lose its accepted request")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the lost master request did not stop waiting")
	}
	if err := l.master.Save(); err != nil {
		t.Fatal(err)
	}
	if err := l.master.Close(); err != nil {
		t.Fatal(err)
	}
	ClearClusterReplicaStateForTest(l.master)
	restarted, err := OpenStore(l.master.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restarted.Close() })
	l.master = restarted
	if ended := l.reconcile(); len(ended) != 1 || ended[0].Status != "running" {
		t.Fatalf("accepted prelaunch request permitted rollback: %+v", ended)
	}
	got := l.record()
	if got.PendingMigration == nil || got.PendingMigration.Stage != clusterVMMigrateMigrating || got.HostID != record.HostID || got.Epoch != record.Epoch {
		t.Fatalf("restart cleared accepted migration intent: %+v", got)
	}
	if l.libvirt.called("master-1:abort") != 0 || l.libvirt.called("member-1:activate") != 0 || l.libvirt.called("member-1:job-idle") != 0 {
		t.Fatalf("native idle bypassed the accepted source handler: %v", l.libvirt.calls)
	}
	duplicate := make(chan error, 1)
	current, _ := Membership(l.master)
	go func() {
		_, err := clusterVMMigrateCall(context.Background(), restarted, current, "member-1", step)
		duplicate <- err
	}()
	unblock()
	select {
	case err := <-duplicate:
		if err != nil {
			t.Fatalf("exact accepted request did not replay its outcome: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("accepted request did not finish after its handler was released")
	}
	l.libvirt.during = nil
	if l.libvirt.called("member-1:migrate") != 1 {
		t.Fatalf("accepted request launched more than once: %v", l.libvirt.calls)
	}
	if ended := l.reconcile(); len(ended) != 1 || ended[0].Status != "succeeded" || l.record().HostID != "master-1" || l.record().PendingMigration != nil {
		t.Fatalf("finished source handler did not converge: %+v %+v", ended, l.record())
	}
	if _, err := clusterVMMigrateLocal(context.Background(), l.member, step); err != nil || l.libvirt.called("member-1:migrate") != 1 {
		t.Fatalf("completed request was not durably idempotent: %v", err)
	}
	changed := step
	changed.Domain = []byte("<domain changed='yes'/>")
	if _, err := clusterVMMigrateLocal(context.Background(), l.member, changed); err == nil || l.libvirt.called("member-1:migrate") != 1 {
		t.Fatal("changed request reused a completed source migration receipt")
	}
}

func TestClusterVMMigrateIdleFenceRejectsLateSourceRequestAfterReopen(t *testing.T) {
	l := newMigrateLab(t, "member-1", "running")
	_, step := stageClusterVMMigrateSourceRequest(t, l, "delayed-move")
	if ended := l.reconcile(); len(ended) != 1 || ended[0].Status != "failed" || l.record().PendingMigration != nil {
		t.Fatalf("idle source did not settle with an operation fence: %+v %+v", ended, l.record())
	}
	// Model the already-sent source RPC arriving only after idle and rollback.
	client, err := ClusterMemberPeerClient(l.master, l.origin["member-1"], "member-1")
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	body, err := json.Marshal(step)
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, l.origin["member-1"]+clusterVMMigratePath, strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusConflict || l.libvirt.called("member-1:migrate") != 0 {
		t.Fatalf("late source request crossed idle fence: HTTP %d %v", response.StatusCode, l.libvirt.calls)
	}
	if err := l.member.Save(); err != nil {
		t.Fatal(err)
	}
	if err := l.member.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenStore(l.member.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	if _, err := clusterVMMigrateLocal(context.Background(), reopened, step); err == nil || l.libvirt.called("member-1:migrate") != 0 {
		t.Fatal("reopened source forgot its durable no-launch fence")
	}
}

func TestClusterVMMigrateUnknownSourceClaimNeedsDefinitiveHandlerAndNativeEnd(t *testing.T) {
	for _, priorProcess := range []bool{false, true} {
		t.Run(fmt.Sprintf("prior-process=%t", priorProcess), func(t *testing.T) {
			l := newMigrateLab(t, "member-1", "running")
			_, step := stageClusterVMMigrateSourceRequest(t, l, "interrupted-move")
			instance, err := clusterVMMigrateSourceProcess()
			if err != nil {
				t.Fatal(err)
			}
			if priorProcess {
				instance = "previous-source-process"
			}
			body, err := json.Marshal(step)
			if err != nil {
				t.Fatal(err)
			}
			state := clusterVMMigrateSourceState{
				Active:  &clusterVMMigrateSourceReceipt{OperationID: step.OperationID, Digest: fmt.Sprintf("%x", sha256.Sum256(body)), Instance: instance},
				Results: map[string]clusterVMMigrateSourceReceipt{},
			}
			if err := saveClusterVMMigrateSource(l.member, labVMA, state); err != nil {
				t.Fatal(err)
			}
			fence := clusterVMMigrateStep{Step: "fence-idle", OperationID: step.OperationID, VMID: labVMA}
			if priorProcess {
				l.libvirt.fail["member-1:job-idle"] = errors.New("native migration is still active")
			}
			if _, err := clusterVMMigrateLocal(context.Background(), l.member, fence); err == nil {
				t.Fatal("unknown handler or active native job was acknowledged idle")
			}
			if _, err := clusterVMMigrateLocal(context.Background(), l.member, step); err == nil || l.libvirt.called("member-1:migrate") != 0 {
				t.Fatal("an interrupted accepted source request launched again")
			}
			if !priorProcess {
				if l.libvirt.called("member-1:job-idle") != 0 {
					t.Fatal("native idle was used to excuse an unknown same-process handler")
				}
				return
			}
			delete(l.libvirt.fail, "member-1:job-idle")
			if _, err := clusterVMMigrateLocal(context.Background(), l.member, fence); err != nil {
				t.Fatalf("dead process plus explicit native idle did not settle its claim: %v", err)
			}
			if _, err := clusterVMMigrateLocal(context.Background(), l.member, step); err == nil || l.libvirt.called("member-1:migrate") != 0 {
				t.Fatal("fencing an interrupted request made it launchable")
			}
			saved, err := loadClusterVMMigrateSource(l.member, labVMA)
			if err != nil || saved.Active != nil || !saved.Results[step.OperationID].Fenced {
				t.Fatalf("interrupted launch was not durably fenced: %+v %v", saved, err)
			}
		})
	}
}

func TestClusterVMMigrateIdleFencePersistenceFailureKeepsIntent(t *testing.T) {
	l := newMigrateLab(t, "member-1", "running")
	_, step := stageClusterVMMigrateSourceRequest(t, l, "unwritten-fence")
	blocker := filepath.Join(l.member.dir, "cluster/vm-source-claims", labVMA+".json")
	l.libvirt.during = func(host, action string) {
		if host == "member-1" && action == "job-idle" {
			if err := os.MkdirAll(blocker, 0700); err != nil {
				t.Error(err)
			}
		}
	}
	if ended := l.reconcile(); len(ended) != 1 || ended[0].Status != "running" || l.record().PendingMigration == nil {
		t.Fatalf("undurable idle fence settled the move: %+v %+v", ended, l.record())
	}
	if l.libvirt.called("master-1:abort") != 0 || l.libvirt.called("member-1:activate") != 0 {
		t.Fatal("failed fence persistence authorized destructive rollback")
	}
	if _, err := clusterVMMigrateLocal(context.Background(), l.member, step); err == nil || l.libvirt.called("member-1:migrate") != 0 {
		t.Fatal("unreadable source claim state permitted a late migration launch")
	}
	l.libvirt.during = nil
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if ended := l.reconcile(); len(ended) != 1 || ended[0].Status != "failed" || l.record().PendingMigration != nil {
		t.Fatalf("idle fencing did not recover after persistence was restored: %+v %+v", ended, l.record())
	}
}

// Synthetic host state proves admission ordering and ownership, not physical ISO-chain access.
func TestClusterVMMigrateAdmitsActualSnapshotISOBeforeCutover(t *testing.T) {
	for _, state := range []string{"running", "stopped"} {
		for _, mode := range []string{"missing-artifact", "available-artifact", "historical-only"} {
			t.Run(state+"/"+mode, func(t *testing.T) {
				l := newMigrateLab(t, "master-1", state)
				record := l.record()
				captured := record.Spec
				captured.MediaID = "old-installer"
				record.Snapshots = []protocol.ClusterVMSnapshot{labSnapshotDescriptor(t, clusterVMRecord{VMID: record.VMID, Spec: captured}, "media-point")}
				bindSnapshotMediaHistoryForTest(t, l.master, &record, captured, mode != "historical-only")
				writeClusterVMRecord(t, l.master, record)
				l.libvirt.native = map[string]string{"master-1:" + record.VMID: record.SnapshotHistory.NativeSHA256}
				if mode == "available-artifact" {
					l.libvirt.media = map[string][]string{"member-1": {"old-installer"}}
				}
				result := l.move("move-artifact", "member-1")
				after := l.record()
				if mode == "missing-artifact" {
					if result.Status != "failed" || !strings.Contains(result.Error, "snapshot ISO artifact old-installer") {
						t.Fatalf("missing physical ISO did not refuse admission: %+v", result)
					}
					if after.HostID != record.HostID || after.Epoch != record.Epoch || after.State != record.State ||
						l.libvirt.called("master-1:share") != 0 || l.libvirt.called("member-1:import") != 0 || l.libvirt.called("master-1:migrate") != 0 {
						t.Fatalf("ISO refusal followed migration effects: record %+v, calls %v", after, l.libvirt.calls)
					}
					return
				}
				if result.Status != "succeeded" || after.HostID != "member-1" || after.Epoch != record.Epoch+1 {
					t.Fatalf("admitted ISO history could not move: %+v, %+v", result, after)
				}
				if len(after.Snapshots) != 1 || !slices.Equal(after.Snapshots[0].Dependencies.MediaIDs, []string{"old-installer"}) {
					t.Fatalf("placement rewrote capture provenance: %+v", after.Snapshots)
				}
			})
		}
	}
}

// Windows relocation needs the guest timing layout even when admission first
// settles a dead owner's pending snapshot.
func TestClusterVMMigrateRelocatesAWindowsVMWithAnOrphanSnapshot(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	windows := l.record()
	windows.Spec.GuestOS = "windows"
	writeClusterVMRecord(t, l.master, windows)
	l.pendingOrphanCreate()
	var timing vmhost.GuestTiming
	if err := json.Unmarshal([]byte(`{"hyperv":{"mode":"custom","relaxed":{"state":"on"},"vapic":{"state":"on"},"spinlocks":{"state":"on","retries":8191},"vpindex":{"state":"on"},"synic":{"state":"on"},"stimer":{"state":"on"}},"clock":{"offset":"localtime","timers":[{"name":"hypervclock","present":"yes"}]}}`), &timing); err != nil {
		t.Fatal(err)
	}
	record := l.record()
	record.Layout.GuestTiming = &timing
	writeClusterVMRecord(t, l.master, record)
	resolve := l.libvirt.onResolve
	l.libvirt.onResolve = func(step clusterVMMigrateStep) vmhost.OrphanSnapshotResolution {
		resolution := resolve(step)
		resolution.Layout.GuestTiming = &timing
		return resolution
	}
	l.powerOff("member-1")
	if result := l.moveConfirmedOff("move-windows", "master-1"); result.Status != "succeeded" {
		t.Fatalf("Windows relocation with a pending snapshot = %+v, calls %v", result, l.libvirt.calls)
	}
	if got := l.record(); got.HostID != "master-1" || got.PendingRecovery != nil {
		t.Fatalf("record after the relocation = %+v", got)
	}
}

func TestClusterVMMigrateSettlementWaitsForReturningSource(t *testing.T) {
	l := newMigrateLab(t, "member-1", "running")
	l.libvirt.onMigrate = func(_, vmID string) {
		l.libvirt.set("master-1", vmID, "shut off")
		l.powerOff("member-1")
	}
	l.libvirt.fail["member-1:migrate"] = errors.New("connection lost")
	if result := l.move("move-1", "master-1"); result.Status != "needs_attention" {
		t.Fatalf("interrupted initial move: %+v", result)
	}
	if result := l.run(l.confirmation("confirm-1", "master-1", "move-1", "member-1")); result.Status != "succeeded" {
		t.Fatalf("confirmation of silent source: %+v", result)
	}
	l.powerOn("member-1")
	l.transferLab.intercept.Store(func(host string, r *http.Request) {
		if host == "member-1" && r.URL.Path == clusterVMMigratePath {
			panic(http.ErrAbortHandler)
		}
	})
	l.reconcile()
	got := l.record()
	if got.HostID != "member-1" || got.PendingMigration == nil || clusterHostPoweredOff(l.master, "member-1") {
		t.Fatalf("move settled after source answered TLS: owner=%q pending=%t off=%t", got.HostID, got.PendingMigration != nil, clusterHostPoweredOff(l.master, "member-1"))
	}
}

func TestClusterVMOwnerInventoryExposesAbortTargetUndoFlags(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		sourceUndone, targetUndone bool
	}{
		{"neither", false, false},
		{"source-only", true, false},
		{"target-only", false, true},
		{"both", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newMigrateLab(t, "member-1", "stopped")
			record := l.record()
			record.PendingMigration = &clusterVMPendingMigration{
				OperationID: "move-abort", SourceHostID: "member-1", TargetHostID: "master-1",
				Stage: clusterVMMigrateAbortTarget, SourceUndone: tc.sourceUndone, TargetUndone: tc.targetUndone,
			}
			writeClusterVMRecord(t, l.master, record)
			owners, moves, reported, err := ClusterVMOwnerInventory(l.master)
			if err != nil || !reported || len(owners) != 1 || len(moves) != 1 {
				t.Fatalf("inventory = owners:%d moves:%+v reported:%t err:%v", len(owners), moves, reported, err)
			}
			got := moves[0]
			if got.VMID != labVMA || got.OperationID != "move-abort" || got.Stage != clusterVMMigrateAbortTarget ||
				got.SourceUndone != tc.sourceUndone || got.TargetUndone != tc.targetUndone || got.Retargetable {
				t.Fatalf("unexpected abort-target move: %+v", got)
			}
			raw, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			var wire map[string]any
			if err := json.Unmarshal(raw, &wire); err != nil {
				t.Fatal(err)
			}
			if _, present := wire["source_undone"]; present != tc.sourceUndone {
				t.Fatalf("source_undone wire = %s, want present=%t", raw, tc.sourceUndone)
			}
			if _, present := wire["target_undone"]; present != tc.targetUndone {
				t.Fatalf("target_undone wire = %s, want present=%t", raw, tc.targetUndone)
			}
		})
	}
}

func TestClusterVMMigrateUndoSettlesEjectedTargetWithoutCopy(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	record := l.record()
	next := record.Spec
	next.HostID, next.Revision = "member-1", record.Spec.Revision+1
	record.PendingMigration = &clusterVMPendingMigration{
		OperationID: "move-ejected", SourceHostID: "master-1", TargetHostID: "member-1",
		Stage: clusterVMMigrateAbortTarget, Next: next, SourceUndone: true,
	}
	record.LastMigration = &clusterVMMigrationOutcome{OperationID: "move-ejected", Status: "failed", Error: "target off"}
	writeClusterVMRecord(t, l.master, record)

	// Mark member-1 ejected in membership (its row remains with status="ejected").
	peer := peerState(t, l.master)
	peer.Membership = nextClusterMembership(peer.Membership, "master-1", "member-1")
	if err := saveClusterPeer(l.master, peer); err != nil {
		t.Fatal(err)
	}
	l.powerOff("member-1")
	l.reconcile()
	if got := l.record(); got.PendingMigration != nil {
		t.Fatalf("no-copy abort-target was not settled after target ejection: %+v", got.PendingMigration)
	}
	if l.libvirt.called("member-1:abort") != 0 {
		t.Fatalf("master tried to call ejected target: %v", l.libvirt.calls)
	}
}

func shortAbortContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	t.Cleanup(cancel)
	return ctx
}

// A timed-out abort must leave staged files and source disks intact while the sender
// can still read them. Abort and release can clean up once the sender exits.
func TestClusterVMCopyAbortKeepsTheFilesWhileTheSenderDrains(t *testing.T) {
	const id = "mv-draining"
	l, job, release := stuckDiskTransferSender(t, id)
	staged := filepath.Join(clusterVMCopySourceDir(l.sender, id), "nvram")
	if err := os.MkdirAll(filepath.Dir(staged), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged, []byte("vars"), 0600); err != nil {
		t.Fatal(err)
	}
	n := nativeClusterVMMigrate{}
	if _, err := n.disks(shortAbortContext(t), l.sender, clusterVMMigrateStep{Step: "disk-abort", Copy: &clusterVMCopy{TransferID: id}}); err == nil {
		t.Fatal("the abort answered while the sender was draining")
	}
	releaseStep := clusterVMMigrateStep{VMID: diskTransferTestVM, Copy: &clusterVMCopy{TransferID: id, Disks: []clusterVMCopyDisk{{SourceChain: []string{job.Files[0].Source}}}}}
	if err := n.releaseCopiedDisks(shortAbortContext(t), l.sender, releaseStep); err == nil {
		t.Fatal("the release answered while the sender was draining")
	}
	for _, path := range []string{job.Files[0].Source, staged} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("%s after the timed-out aborts: %v", path, err)
		}
	}
	release()
	if _, err := n.disks(context.Background(), l.sender, clusterVMMigrateStep{Step: "disk-abort", Copy: &clusterVMCopy{TransferID: id}}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(staged)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staged files after the sender exited: %v", err)
	}
	if err := n.releaseCopiedDisks(context.Background(), l.sender, releaseStep); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(job.Files[0].Source); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("source disk after the release that saw the sender exit: %v", err)
	}
}

// The master keeps the undo record and retries abort until the source confirms the copy stopped.
func TestClusterVMMigrateKeepsTheUndoUntilTheSourceStopsTheCopy(t *testing.T) {
	l := newCopyLab(t, "master-1", "stopped")
	l.libvirt.fail["member-1:import"] = errors.New("target refused the VM")
	l.libvirt.fail["master-1:disk-abort"] = errors.New("the sender of disk transfer has not stopped yet; ask again")
	if result := l.move("move-1", "member-1"); result.Status != "failed" {
		t.Fatalf("move = %+v", result)
	}
	if p := l.record().PendingMigration; p == nil || p.Stage != clusterVMMigrateAbortTarget {
		t.Fatalf("the undo was not kept while the source's abort failed: %+v", p)
	}
	l.reconcile()
	if l.record().PendingMigration == nil {
		t.Fatal("the undo was cleared while the source's abort still failed")
	}
	l.libvirt.mu.Lock()
	delete(l.libvirt.fail, "master-1:disk-abort")
	l.libvirt.mu.Unlock()
	l.reconcile()
	if record := l.record(); record.PendingMigration != nil || record.HostID != "master-1" || l.libvirt.called("master-1:disk-abort") < 3 {
		t.Fatalf("after the source's abort: %+v, source aborts %d", record.PendingMigration, l.libvirt.called("master-1:disk-abort"))
	}
}

// An operator can confirm a silent source is powered off in place of its abort reply.
// The target must still acknowledge its own undo before the master clears the move.
func TestClusterVMMigrateUndoAcceptsASourceConfirmedPoweredOff(t *testing.T) {
	l := newMigrateLabOf(t, 3, "member-1", "stopped")
	setAgentSeam(t, &clusterVMCopyPollWindow, 0)
	record := l.record()
	record.Spec.Disks[0].StorageID = "local-1"
	writeClusterVMRecord(t, l.master, record)
	l.libvirt.fail["member-2:import"] = errors.New("target refused the VM")
	l.libvirt.fail["member-1:disk-abort"] = errors.New("the sender of disk transfer has not stopped yet; ask again")
	if result := l.move("move-1", "member-2"); result.Status != "failed" {
		t.Fatalf("move = %+v", result)
	}
	if p := l.record().PendingMigration; p == nil || p.Stage != clusterVMMigrateAbortTarget {
		t.Fatalf("the undo was not kept while the source's abort failed: %+v", p)
	}
	l.powerOff("member-1")
	l.reconcile()
	if l.record().PendingMigration == nil {
		t.Fatal("the undo was cleared while the source was silent and not confirmed powered off")
	}
	if result := l.move("move-2", "member-2"); result.Status != "failed" || !strings.Contains(result.Error, "is confirmed powered off") {
		t.Fatalf("a new move beside the undo = %+v", result)
	}
	if result := l.run(l.confirmation("confirm-1", "member-2", "move-1", "member-2")); result.Status != "failed" || !strings.Contains(result.Error, "not a member participant") {
		t.Fatalf("confirming the target of the undo = %+v", result)
	}
	if result := l.run(l.confirmation("confirm-2", "member-2", "move-1", "member-1")); result.Status != "succeeded" || !clusterHostPoweredOff(l.master, "member-1") {
		t.Fatalf("confirming the silent source = %+v", result)
	}
	l.reconcile()
	if record := l.record(); record.PendingMigration != nil || record.HostID != "member-1" {
		t.Fatalf("after the source was confirmed powered off: %+v on %s", record.PendingMigration, record.HostID)
	}
	l.powerOn("member-1")
	// The returning host's first answer clears the confirmation.
	if err := clearClusterHostPoweredOff(l.master, "member-1"); err != nil {
		t.Fatal(err)
	}
	l.libvirt.mu.Lock()
	delete(l.libvirt.fail, "member-2:import")
	delete(l.libvirt.fail, "member-1:disk-abort")
	l.libvirt.mu.Unlock()
	if result := l.move("move-3", "member-2"); result.Status != "succeeded" || l.record().HostID != "member-2" {
		t.Fatalf("the VM's next move = %+v", result)
	}
}

// A TLS handshake proves the source is back even if it drops the disk-abort request.
// Core must clear the power-off confirmation and keep the undo pending.
func TestClusterVMMigrateUndoWaitsForASourceThatAnswersTLS(t *testing.T) {
	l := newMigrateLabOf(t, 3, "member-1", "stopped")
	setAgentSeam(t, &clusterVMCopyPollWindow, 0)
	record := l.record()
	record.Spec.Disks[0].StorageID = "local-1"
	writeClusterVMRecord(t, l.master, record)
	l.libvirt.fail["member-2:import"] = errors.New("target refused the VM")
	l.libvirt.fail["member-1:disk-abort"] = errors.New("the sender of disk transfer has not stopped yet; ask again")
	if result := l.move("move-1", "member-2"); result.Status != "failed" {
		t.Fatalf("move = %+v", result)
	}
	l.powerOff("member-1")
	if result := l.run(l.confirmation("confirm-1", "member-2", "move-1", "member-1")); result.Status != "succeeded" || !clusterHostPoweredOff(l.master, "member-1") {
		t.Fatalf("confirming the silent source = %+v", result)
	}
	// Back on: its TLS handshake completes, and l.down still drops each request before a reply.
	l.transferLab.powerOn("member-1")
	l.reconcile()
	if p := l.record().PendingMigration; p == nil || p.Stage != clusterVMMigrateAbortTarget {
		t.Fatalf("the undo was cleared on a source that answered over TLS: %+v", p)
	}
	if clusterHostPoweredOff(l.master, "member-1") {
		t.Fatal("a source that answered over TLS stayed confirmed powered off")
	}
	if err := recordClusterHostsPoweredOff(l.master, []string{"member-1"}); err != nil {
		t.Fatal(err)
	}
	membership, err := Membership(l.master)
	if err != nil {
		t.Fatal(err)
	}
	if err := clusterVMCopyAbortSource(context.Background(), l.master, membership, l.record()); err == nil || errors.Is(err, errClusterVMMigrateUnreachable) {
		t.Fatalf("source abort after a TLS answer = %v", err)
	}
	if clusterHostPoweredOff(l.master, "member-1") {
		t.Fatal("the source abort kept the confirmation of a host that answered over TLS")
	}
}

// Once the target confirms undo it may go offline. Only the source's abort needs a retry.
func TestClusterVMMigrateUndoDoesNotWaitForATargetThatConfirmedIt(t *testing.T) {
	l := newMigrateLabOf(t, 3, "member-1", "stopped")
	setAgentSeam(t, &clusterVMCopyPollWindow, 0)
	record := l.record()
	record.Spec.Disks[0].StorageID = "local-1"
	writeClusterVMRecord(t, l.master, record)
	l.libvirt.fail["member-2:import"] = errors.New("target refused the VM")
	l.libvirt.fail["member-1:disk-abort"] = errors.New("the sender of disk transfer has not stopped yet; ask again")
	if result := l.move("move-1", "member-2"); result.Status != "failed" {
		t.Fatalf("move = %+v", result)
	}
	if p := l.record().PendingMigration; p == nil || p.Stage != clusterVMMigrateAbortTarget || !p.TargetUndone || p.SourceUndone {
		t.Fatalf("the undo after the target confirmed it = %+v", p)
	}
	targetAborts, sourceAborts := l.libvirt.called("member-2:abort"), l.libvirt.called("member-1:disk-abort")
	// Silent past the grace period, it is recorded behind, as any silent member is.
	l.powerOff("member-2")
	if err := recordClusterMembersBehind(l.master, []string{"member-2"}); err != nil {
		t.Fatal(err)
	}
	l.libvirt.mu.Lock()
	delete(l.libvirt.fail, "member-1:disk-abort")
	l.libvirt.mu.Unlock()
	l.reconcile()
	if record := l.record(); record.PendingMigration != nil || record.HostID != "member-1" {
		t.Fatalf("the undo waited for the silent target: %+v", record.PendingMigration)
	}
	if l.libvirt.called("member-2:abort") != targetAborts || l.libvirt.called("member-1:disk-abort") != sourceAborts+1 {
		t.Fatalf("target aborts %d (was %d), source aborts %d (was %d)", l.libvirt.called("member-2:abort"), targetAborts, l.libvirt.called("member-1:disk-abort"), sourceAborts)
	}
}

// Save the target's reply before asking the source. Otherwise a restart could
// repeat the target's undo after the source has already answered.
func TestClusterVMMigrateUndoStopsWhenTheTargetAnswerIsNotSaved(t *testing.T) {
	l := newMigrateLabOf(t, 3, "member-1", "stopped")
	setAgentSeam(t, &clusterVMCopyPollWindow, 0)
	record := l.record()
	record.Spec.Disks[0].StorageID = "local-1"
	writeClusterVMRecord(t, l.master, record)
	l.libvirt.fail["member-2:import"] = errors.New("target refused the VM")
	l.libvirt.fail["member-1:disk-abort"] = errors.New("the sender of disk transfer has not stopped yet; ask again")
	if result := l.move("move-1", "member-2"); result.Status != "failed" {
		t.Fatalf("move = %+v", result)
	}
	// As after a target that was powered off when the move failed: its part is still owed.
	if err := updateClusterVMMigration(l.master, labVMA, "move-1", func(r *clusterVMRecord) { r.PendingMigration.TargetUndone = false }); err != nil {
		t.Fatal(err)
	}
	l.libvirt.mu.Lock()
	delete(l.libvirt.fail, "member-1:disk-abort")
	l.libvirt.mu.Unlock()
	// A record the save refuses (a revert result with no reservation) makes every save of the VM
	// records fail while it is there; it is written past that check.
	const blocker = "77777777-7777-4777-8777-777777777777"
	breakSaves := func(broken bool) {
		clusterVMMu.Lock()
		defer clusterVMMu.Unlock()
		state, err := loadClusterVMs(l.master)
		if err == nil {
			delete(state.VMs, blocker)
			if broken {
				refused := state.VMs[labVMA]
				refused.VMID, refused.PendingMigration, refused.PendingRecoveryResultSpec = blocker, nil, &refused.Spec
				state.VMs[blocker] = refused
			}
			var b []byte
			if b, err = json.Marshal(state); err == nil {
				err = vmhost.AtomicWrite(clusterVMFile(l.master), b, 0600)
			}
			deleteClusterVMPoweredOffCache(l.master.dir)
		}
		if err != nil {
			t.Error(err)
		}
	}
	sourceAborts := l.libvirt.called("member-1:disk-abort")
	l.libvirt.during = func(host, step string) {
		if host == "member-2" && step == "abort" {
			breakSaves(true)
		}
	}
	l.reconcile()
	l.libvirt.during = nil
	breakSaves(false)
	if l.libvirt.called("member-1:disk-abort") != sourceAborts {
		t.Fatal("the source was asked although the target's answer was not saved")
	}
	if p := l.record().PendingMigration; p == nil || p.Stage != clusterVMMigrateAbortTarget || p.TargetUndone || p.SourceUndone {
		t.Fatalf("the undo after the failed save: %+v", p)
	}
	l.reconcile()
	if record := l.record(); record.PendingMigration != nil || record.HostID != "member-1" {
		t.Fatalf("the undo once its saves work: %+v on %s", record.PendingMigration, record.HostID)
	}
}

// The target's confirmed undo is durable before the source is asked to stop the copy. The
// master stops while the source's disk-abort runs, comes back with the record as it was on disk,
// and finds the target powered off: the undo goes on with the source alone and clears. Before the
// fix the record on disk did not hold the target's answer, so the undo waited for the target.
func TestClusterVMMigrateUndoKeepsTheTargetAnswerAcrossARestart(t *testing.T) {
	l := newMigrateLabOf(t, 3, "member-1", "stopped")
	setAgentSeam(t, &clusterVMCopyPollWindow, 0)
	record := l.record()
	record.Spec.Disks[0].StorageID = "local-1"
	writeClusterVMRecord(t, l.master, record)
	l.libvirt.fail["member-2:import"] = errors.New("target refused the VM")
	var onDisk *clusterVMState
	l.libvirt.during = func(host, step string) {
		if host != "member-1" || step != "disk-abort" || onDisk != nil {
			return
		}
		clusterVMMu.Lock()
		state, err := loadClusterVMs(l.master)
		clusterVMMu.Unlock()
		if err != nil {
			t.Error(err)
		}
		onDisk = &state
	}
	if result := l.move("move-1", "member-2"); result.Status != "failed" {
		t.Fatalf("move = %+v", result)
	}
	if onDisk == nil {
		t.Fatal("the source was not asked to stop the copy")
	}
	l.libvirt.during = nil
	// The master restarts from the record it had while the source's abort ran.
	clusterVMMu.Lock()
	err := saveClusterVMs(l.master, *onDisk)
	clusterVMMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	targetAborts := l.libvirt.called("member-2:abort")
	l.powerOff("member-2")
	if err := recordClusterMembersBehind(l.master, []string{"member-2"}); err != nil {
		t.Fatal(err)
	}
	l.reconcile()
	if record := l.record(); record.PendingMigration != nil || record.HostID != "member-1" || record.LastMigration == nil || record.LastMigration.Status != "failed" {
		t.Fatalf("the undo after the restart: %+v %+v", record.PendingMigration, record.LastMigration)
	}
	if l.libvirt.called("member-2:abort") != targetAborts {
		t.Fatal("the target was asked again for the undo it confirmed")
	}
}

// Both admission and import need the master's private network readiness evidence
// before the target can verify placement.
func TestMigrateAdmitGathersPrivateNetworkEvidence(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	bridge, _ := vmhost.PrivateNetworkDevices("private-1")
	writeAppliedClusterNetwork(t, member, protocol.NetworkRegistration{ID: "private-1", ClusterID: member.State.ClusterID, HostID: member.State.HostID, Kind: "private", Source: bridge, Generation: 1,
		Private: &protocol.PrivateNetwork{VNI: 1, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: master.State.HostID, Interface: "eth0", Address: "192.0.2.1"}, {HostID: member.State.HostID, Interface: "eth0", Address: "192.0.2.2"}}}})
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", member.State.HostID)
	vm.ClusterID = member.State.ClusterID
	vm.NICs = []protocol.VMNIC{{NetworkID: "private-1", Model: "virtio"}}
	_, err := nativeClusterVMMigrate{}.admit(context.Background(), member, clusterVMMigrateStep{Step: "admit", OperationID: "op-move", VMID: vm.ID, Spec: vm})
	if err == nil || strings.Contains(err.Error(), "readiness is not verified") || !strings.Contains(err.Error(), "private network access is unavailable or stale") {
		t.Fatalf("admit = %v", err)
	}
}

// A refusal is marked as the target's by type, its text is unchanged, and the marking survives wrapping.
func TestTargetRefusalKeepsTheTextAndIsFoundThroughWrapping(t *testing.T) {
	base := errors.New("target placement refused: no memory")
	marked := targetRefusal(base)
	if marked.Error() != base.Error() || !errors.Is(marked, errClusterVMMigrationTargetRefused) || !errors.Is(marked, base) {
		t.Fatalf("marked = %v", marked)
	}
	if !errors.Is(fmt.Errorf("step failed: %w", marked), errClusterVMMigrationTargetRefused) {
		t.Fatal("the marking was lost by wrapping")
	}
	if targetRefusal(nil) != nil || errors.Is(base, errClusterVMMigrationTargetRefused) || targetRefusal(marked) != marked {
		t.Fatal("nil, unmarked or already marked errors are not handled")
	}
	// The replica and unreachable sentinels stay recognisable under the marking.
	if !errors.Is(targetRefusal(errClusterVMMigrateUnreachable), errClusterVMMigrateUnreachable) {
		t.Fatal("the marking hid the underlying error")
	}
}

// The checks the master makes about the target itself are the target's; the ones about the VM are not.
func TestMigrationRefusalClassifiesTargetAndVMChecks(t *testing.T) {
	membership := protocol.ClusterMembership{MasterHostID: "master-1", Generation: 1, Members: []protocol.ClusterMember{
		{HostID: "master-1", Status: "ready", Generation: 1},
		{HostID: "busy", Status: "ready", Generation: 1, PeerOrigin: "https://192.0.2.2:8443", Maintenance: true},
		{HostID: "down", Status: "pending", Generation: 1, PeerOrigin: "https://192.0.2.3:8443"},
		{HostID: "free", Status: "ready", Generation: 1, PeerOrigin: "https://192.0.2.4:8443"},
	}}
	record := clusterVMRecord{VMID: labVMA, HostID: "master-1"}
	for target, want := range map[string]string{"busy": "target host busy is in maintenance mode", "down": "target host down is not a ready cluster member"} {
		err := clusterVMMigrationRefusal(record, membership, nil, target, false)
		if err == nil || err.Error() != want || !errors.Is(err, errClusterVMMigrationTargetRefused) {
			t.Errorf("%s: %v, want the target's refusal %q", target, err, want)
		}
	}
	record.PendingStartOperationID = "op-start"
	err := clusterVMMigrationRefusal(record, membership, nil, "free", false)
	if err == nil || errors.Is(err, errClusterVMMigrationTargetRefused) {
		t.Fatalf("a starting VM was held against the target: %v", err)
	}
	// A host that is itself ruled out says so first, even when the VM has a refusal of its own.
	other := clusterVMMigrationRefusal(record, membership, nil, "busy", false)
	if other == nil || !errors.Is(other, errClusterVMMigrationTargetRefused) {
		t.Fatalf("a target check must come before the VM's: %v", other)
	}
}

// failClusterVMMigration and an abort record the classification on the outcome, which is what survives
// a restart and the peer boundary.
func TestFailedMoveOutcomeRecordsWhoRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		cause error
		want  bool
	}{
		"target": {targetRefusal(errors.New("target placement refused: no memory")), true},
		"VM":     {errors.New("VM is starting; wait for it to settle"), false},
	} {
		t.Run(name, func(t *testing.T) {
			l := newMigrateLab(t, "master-1", "stopped")
			record := l.record()
			record.PendingMigration = &clusterVMPendingMigration{OperationID: "move-1", SourceHostID: "master-1", TargetHostID: "member-1", Stage: clusterVMMigratePrepare, Next: record.Spec}
			writeClusterVMRecord(t, l.master, record)
			outcome := failClusterVMMigration(l.master, record, tc.cause)
			if outcome.Status != "failed" || outcome.TargetRefused != tc.want {
				t.Fatalf("outcome = %+v", outcome)
			}
			if last := l.record().LastMigration; last == nil || last.TargetRefused != tc.want {
				t.Fatalf("recorded receipt = %+v", last)
			}
		})
	}
}

const labSourceCPU = `<cpu><model>SourceCPU-v1</model><vendor>Intel</vendor></cpu>`

// compareCalls replaces the target's processor comparison and records what it was asked.
func compareCalls(t *testing.T, answer error) *[]string {
	t.Helper()
	var calls []string
	clusterNativeCompareXML = func(_ context.Context, cpu, machine string) error {
		calls = append(calls, machine+" "+cpu)
		return answer
	}
	return &calls
}

func TestClusterVMMigrateLiveHostModelChecksTheTargetProcessor(t *testing.T) {
	for _, model := range []string{"host-model", "host-passthrough"} {
		t.Run(model+" refused", func(t *testing.T) {
			l := newMigrateLab(t, "master-1", "running")
			record := l.record()
			record.Spec.CPU.Model = model
			writeClusterVMRecord(t, l.master, record)
			calls := compareCalls(t, errors.New("does not provide avx512f"))
			result := l.move("move-1", "member-1")
			got := l.record()
			if result.Status != "failed" || strings.Contains(result.Error, "member-1") || !strings.Contains(result.Error, "'s processor does not provide avx512f") ||
				!strings.Contains(result.Error, "stop the VM to move it, or use a cluster CPU baseline") {
				t.Fatalf("incompatible processor = %+v", result)
			}
			if got.HostID != "master-1" || got.Epoch != record.Epoch || l.libvirt.called("member-1:import") != 0 || l.libvirt.called("master-1:migrate") != 0 || l.libvirt.called("master-1:share") != 0 {
				t.Fatalf("refused move changed hosts: %+v, calls %v", got, l.libvirt.calls)
			}
			if len(*calls) != 1 || (*calls)[0] != "q35 "+labSourceCPU {
				t.Fatalf("compare calls = %q", *calls)
			}
		})
	}
	t.Run("compatible", func(t *testing.T) {
		l := newMigrateLab(t, "master-1", "running")
		calls := compareCalls(t, nil)
		result := l.move("move-1", "member-1")
		if result.Status != "succeeded" || l.record().HostID != "member-1" || len(*calls) != 1 {
			t.Fatalf("compatible live move = %+v, compare calls %q", result, *calls)
		}
	})
}

func TestClusterVMMigrateStoppedHostModelIsNotChecked(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	calls := compareCalls(t, errors.New("does not provide avx512f"))
	if result := l.move("move-1", "member-1"); result.Status != "succeeded" || l.record().HostID != "member-1" || len(*calls) != 0 {
		t.Fatalf("stopped move = %+v, compare calls %q", result, *calls)
	}
}

func TestClusterVMMigrateLiveNamedCPUIsNotChecked(t *testing.T) {
	l := newMigrateLab(t, "master-1", "running")
	record := l.record()
	record.Spec.CPU.Model = "qemu64"
	writeClusterVMRecord(t, l.master, record)
	calls := compareCalls(t, errors.New("does not provide avx512f"))
	if result := l.move("move-1", "member-1"); result.Status != "succeeded" || len(*calls) != 0 {
		t.Fatalf("named CPU move = %+v, compare calls %q", result, *calls)
	}
}

func TestClusterVMMigrateRefusesWhenTheSourceProcessorCannotBeRead(t *testing.T) {
	l := newMigrateLab(t, "master-1", "running")
	calls := compareCalls(t, nil)
	clusterVMMigrationSourceCPU = func(context.Context, *Store, protocol.ClusterMembership, string, protocol.VMCreateSpec) (string, error) {
		return "", errors.New("cannot read the processor of host master-1, which runs this VM; try again")
	}
	result := l.move("move-1", "member-1")
	if result.Status != "failed" || !strings.Contains(result.Error, "cannot read the processor") || l.record().HostID != "master-1" || len(*calls) != 0 || l.libvirt.called("master-1:migrate") != 0 {
		t.Fatalf("unreadable source processor = %+v, calls %v", result, l.libvirt.calls)
	}
}

// The versions are reported beside the move and never compared.
func TestClusterVMMigrateReportsCoreVersionsAndNeverRefusesOnThem(t *testing.T) {
	setAgentSeam(t, &clusterVMCoreVersion, "9.9.9-test")
	l := newMigrateLab(t, "master-1", "running")
	compareCalls(t, nil)
	if result := l.move("move-1", "member-1"); result.Status != "succeeded" {
		t.Fatalf("move = %+v", result)
	}
	if source, target := clusterVMMigrateHostVersions("move-1", "master-1", "member-1"); source != "9.9.9-test" || target != "9.9.9-test" {
		t.Fatalf("recorded versions = %q, %q", source, target)
	}
	recordClusterVMMigrateVersion("move-2", "master-1", "1.2.0")
	recordClusterVMMigrateVersion("move-2", "member-1", "1.3.0")
	record := l.record()
	record.PendingMigration = &clusterVMPendingMigration{OperationID: "move-2", SourceHostID: "master-1", TargetHostID: "member-1", Stage: clusterVMMigrateTargetDefined}
	writeClusterVMRecord(t, l.master, record)
	_, moves, ok, err := ClusterVMOwnerInventory(l.master)
	if err != nil || !ok || len(moves) != 1 || moves[0].SourceCoreVersion != "1.2.0" || moves[0].TargetCoreVersion != "1.3.0" {
		t.Fatalf("reported moves = %+v, %v, %v", moves, ok, err)
	}
}

func manifestMoveCommand(record clusterVMRecord) protocol.Command {
	return protocol.Command{OperationID: "move-1", Kind: "cluster-migrate", Cluster: &protocol.ClusterCommand{
		RequestID: "request-move-1", Action: "migrate", Membership: protocol.ClusterMembership{MasterHostID: "master-1"},
		Migrate: &protocol.ClusterVMMigrateRequest{VMID: record.VMID, TargetHostID: record.HostID},
	}}
}

func TestClusterVMMigrateManifestFailureReplayAndRestartConverge(t *testing.T) {
	ctx := context.Background()
	l := newManifestLab(t)
	second := l.secondRepository()
	record := releasingManifestRecord(l.repo.ID)
	record.Spec.Disks = append(record.Spec.Disks, protocol.VMDisk{StorageID: second.ID, Name: "data", SizeGiB: 1, Bus: "virtio"})
	layout := manifestLayout(record.Spec)
	disk := second.Path + "/nex-" + record.VMID + "-disk1"
	layout.Disks = append(layout.Disks, disk)
	layout.DiskChains = append(layout.DiskChains, []string{disk})
	layout.Targets = append(layout.Targets, "vdb")
	record.Layout = &layout
	record.PendingMigration.Next = record.Spec
	previous := layout
	previous.Spec.HostID = record.PendingMigration.SourceHostID
	record.PendingMigration.Layout = &previous
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})
	native := newFakeMigrateLibvirt(t, l.repo)
	write := writeClusterStorageManifest
	unavailable := true
	writeClusterStorageManifest = func(ctx context.Context, vg string, manifest vmhost.SharedLVMManifest) error {
		if unavailable && vg == second.Source.ISCSI.VolumeGroup {
			return errors.New("second manifest LUN is unavailable")
		}
		return write(ctx, vg, manifest)
	}

	command := manifestMoveCommand(record)
	for attempt := range 2 {
		if got := ExecuteClusterVMMigrate(ctx, l.s, command, nil); got.Status != "running" {
			t.Fatalf("attempt %d completed without every LUN: %+v", attempt, got)
		}
		if got := l.records()[record.VMID]; got.PendingMigration == nil || got.LastMigration == nil || got.LastMigration.Status != "succeeded" {
			t.Fatalf("attempt %d lost its durable completion driver: %+v", attempt, got)
		}
	}
	membership, err := Membership(l.s)
	if err != nil {
		t.Fatal(err)
	}
	inv := clusterVMInventory{HostID: record.HostID, Generation: membership.Generation, VMs: []protocol.VMCreateSpec{record.Spec},
		Storage:  map[string]protocol.StorageIdentity{l.repo.ID: l.repo.Identity, second.ID: second.Identity},
		Observed: map[string]string{record.VMID: "shut off"}, Layouts: map[string]vmhost.MigrationLayout{record.VMID: layout},
		LayoutHistories: map[string]string{record.VMID: ""}}
	if err := recordClusterVMInventory(l.s, membership, inv); err != nil {
		t.Fatal(err)
	}
	if got := l.records()[record.VMID]; got.PendingMigration == nil {
		t.Fatal("owner inventory erased the manifest retry driver")
	}
	clusterStorageManifestRuntimes.Delete(l.s.dir)
	restarted := &Store{dir: l.s.dir, State: l.s.State}
	if got := ReconcileClusterVMMigrations(ctx, restarted, nil); len(got) != 1 || got[0].Status != "running" {
		t.Fatalf("restart completed without every LUN: %+v", got)
	}
	unavailable = false
	if got := ReconcileClusterVMMigrations(ctx, restarted, nil); len(got) != 1 || got[0].OperationID != command.OperationID || got[0].Status != "succeeded" {
		t.Fatalf("master tick did not settle the recovered move: %+v", got)
	}
	if got := l.records()[record.VMID]; got.PendingMigration != nil || got.HostID != record.HostID || got.Epoch != record.Epoch {
		t.Fatalf("recovery repeated cutover or left the move pending: %+v", got)
	}
	first, other := l.stored(), l.volumes.get(t, second.Source.ISCSI.VolumeGroup)
	if len(first.VMs) != 1 || len(other.VMs) != 1 || !sameJSON(t, first.VMs[0], other.VMs[0]) || !sameJSON(t, first.VMs[0].Layout, layout) {
		t.Fatalf("completion did not persist the same moved VM on every LUN: %+v, %+v", first.VMs, other.VMs)
	}
	if len(native.calls) != 0 {
		t.Fatalf("manifest recovery repeated host-native migration effects: %v", native.calls)
	}
}

func TestClusterVMMigrateCompletedReceiptDoesNotReopenOnManifestFailure(t *testing.T) {
	ctx := context.Background()
	l := newManifestLab(t)
	record := releasingManifestRecord(l.repo.ID)
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})
	if got := ExecuteClusterVMMigrate(ctx, l.s, manifestMoveCommand(record), nil); got.Status != "succeeded" {
		t.Fatalf("initial completion = %+v", got)
	}
	clusterStorageManifestRuntimes.Delete(l.s.dir)
	reads := 0
	readClusterStorageManifest = func(context.Context, string) (*vmhost.SharedLVMManifest, error) {
		reads++
		return nil, errors.New("manifest LUN became unavailable after completion")
	}
	for _, status := range []string{"succeeded", "failed"} {
		t.Run(status, func(t *testing.T) {
			current := l.records()[record.VMID]
			current.LastMigration.Status = status
			if status == "failed" {
				current.LastMigration.Error = "the original move was refused"
			}
			l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: current}})
			if got := ExecuteClusterVMMigrate(ctx, l.s, manifestMoveCommand(record), nil); got.Status != status || got.Error != current.LastMigration.Error {
				t.Fatalf("command replay reopened a terminal receipt: %+v", got)
			}
			if got := driveClusterVMMigration(ctx, l.s, record.VMID, "move-1", nil); got.Status != status || got.Error != current.LastMigration.Error {
				t.Fatalf("driver replay reopened a terminal receipt: %+v", got)
			}
		})
	}
	if reads != 0 {
		t.Fatalf("terminal receipt replay tried to reconfirm the manifest %d times", reads)
	}
	if got := ReconcileClusterVMMigrations(ctx, l.s, nil); len(got) != 0 {
		t.Fatalf("terminal replay left an unfinished move: %+v", got)
	}
}

func TestClusterVMMigrateManifestWaitsForAdoptionAndActivation(t *testing.T) {
	for _, live := range []bool{false, true} {
		for _, adopted := range []bool{false, true} {
			for _, activated := range []bool{false, true} {
				t.Run(fmt.Sprintf("live=%t/adopted=%t/activated=%t", live, adopted, activated), func(t *testing.T) {
					l := newManifestLab(t)
					record := releasingManifestRecord(l.repo.ID)
					record.PendingMigration.Live, record.PendingMigration.Adopted, record.PendingMigration.Activated = live, adopted, activated
					l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})
					err := confirmClusterStorageManifest(context.Background(), l.s, record.VMID, false)
					if adopted && activated {
						if err != nil {
							t.Fatal(err)
						}
					} else if err == nil || errors.Is(err, errClusterStorageManifestNotApplicable) {
						t.Fatal("unfinished target activation received a settled manifest receipt")
					}
				})
			}
		}
	}
}
